//! # Hydra NVMe disk driver (wave15 GE, diagnostics stick D2)
//!
//! Drives one NVMe controller (PCI class 01:08:02) from Ring 3, in an address space of its
//! own. The controller's registers (`BAR0`) and its MSI-X table are device memory the
//! supervisor granted; the queues, a PRP list page and a bounce buffer are DMA memory this
//! driver allocates (in its IOMMU domain when the IOMMU is on: the kernel attached the
//! controller to this driver's endpoint).
//!
//! The supervisor starts it with `bar0=<phys>` and, when the controller has MSI-X and the
//! kernel routed a vector to this driver, `irq=<line> msix=<table>:<address>:<data>`;
//! without it completion is polled. `boot_part=<GUID>` names the boot partition (the pool
//! view, see `hydra_rt::blockunits`).
//!
//! One admin queue and one I/O queue pair, one command in flight at a time on each (the
//! requests come one at a time). Every active namespace with 512- or 4096-byte blocks and
//! no metadata is a disk (unit `1 + i`).
//!
//! Requests on [`ENDPOINT_NVME_DISK`] are the block protocol (4 KiB blocks, data in the
//! service window at byte offset `args[2]`): `MSG_BLOCK_READ`, `_WRITE`, `_READV`, `_FLUSH`,
//! `_GET_SIZE`; and `MSG_BLOCK_NVME`: one admin command from the window, only if the allow
//! list (`fs/nvmecmd.rs`) passes it (else `EPERM`). Lent pages (`args[2]` = `u64::MAX`) are
//! answered `EOPNOTSUPP` (the caller sends the request through the window).
//!
//! A controller that misbehaves (a completion with a command ID or queue ID that is not the
//! one waited for, no completion, a fatal status) must not crash the driver: stray entries
//! are counted and skipped, a command that does not complete in time fails with `EIO`
//! and the controller is reset and its queues made again.

#![no_std]
#![no_main]

extern crate alloc;

use alloc::vec::Vec;
use core::sync::atomic::{fence, Ordering};

use hydra_rt::protocol::{
    BLOCK_READV_MAX, BLOCK_READV_TABLE, ENDPOINT_NVME_DISK, MSG_BLOCK_FLUSH, MSG_BLOCK_GET_SIZE, MSG_BLOCK_NVME, MSG_BLOCK_READ, MSG_BLOCK_READV,
    MSG_BLOCK_REPLY, MSG_BLOCK_WRITE,
};
use hydra_rt::{println, sys, Message, Server, WINDOW_SIZE};
use hydra_rt::protocol::{MSG_POWER_REPLY, MSG_POWER_RESUME, MSG_POWER_SUSPEND}; // w26-p

#[path = "../../ahci-driver/src/iostat.rs"]
mod iostat;
#[path = "../../../../src/fs/nvmecmd.rs"]
mod nvmecmd;

use nvmecmd::{AdminCmd, AdminOut, Cqe, CtrlInfo, NsInfo, Ring};

hydra_rt::entry!(main);

const BLOCK: usize = 4096;

// Controller registers
const REG_VS: usize = 0x08;
const REG_INTMS: usize = 0x0C;
const REG_CC: usize = 0x14;
const REG_CSTS: usize = 0x1C;
const REG_AQA: usize = 0x24;
const REG_ASQ: usize = 0x28;
const REG_ACQ: usize = 0x30;

const CSTS_RDY: u32 = 1 << 0;
const CSTS_CFS: u32 = 1 << 1;
const CC_EN: u32 = 1 << 0;
// w26-p: the shutdown notification (CC.SHN) and its status (CSTS.SHST)
const CC_SHN_MASK: u32 = 3 << 14;
const CC_SHN_NORMAL: u32 = 1 << 14;
const CSTS_SHST_MASK: u32 = 3 << 2;
const CSTS_SHST_DONE: u32 = 2 << 2;

/// Entries per queue (each queue is one 4 KiB page or less).
const QSIZE: u16 = 64;

// DMA memory layout (4 KiB pages)
const ASQ_OFF: usize = 0x0000;
const ACQ_OFF: usize = 0x1000;
const IOSQ_OFF: usize = 0x2000;
const IOCQ_OFF: usize = 0x3000;
const PRPL_OFF: usize = 0x4000;
const BUF_OFF: usize = 0x5000;
/// The bounce buffer: one full service window.
const BUF_LEN: usize = WINDOW_SIZE;
const DMA_LEN: usize = BUF_OFF + BUF_LEN;

/// Command time limits: I/O (a flush of a large cache may take seconds) and pass-through.
const IO_TIMEOUT_MS: u64 = 30_000;
const ADMIN_TIMEOUT_MS: u64 = 10_000;

const EIO: i64 = -5;
const EINVAL: i64 = -22;
const ENOSYS: i64 = -38;
const EOPNOTSUPP: i64 = -95;
/// `args[2]` of a request whose data is in pages the caller lent.
const OFFSET_LENT: u64 = u64::MAX;

/// A time limit in milliseconds, measured with the 100 Hz uptime clock.
struct Deadline {
    end: u64,
}

impl Deadline {
    fn after_ms(ms: u64) -> Self {
        let now = sys::uptime_ticks();
        let end = now + ms.div_ceil(10) + 1;
        // w26-p review 2: within a sleep message's budget, no wait goes past its end
        // (every wait of a step past it still gets a tick)
        let budget = BUDGET_END.load(Ordering::Relaxed);
        Self { end: if budget != 0 { end.min(budget.max(now + 1)) } else { end } }
    }
    fn expired(&self) -> bool {
        sys::uptime_ticks() >= self.end
    }
}

/// A command's failure.
#[derive(Clone, Copy, Debug)]
enum Fail {
    /// The controller completed it with an error status (the completion).
    Status(Cqe),
    /// No (matching) completion in time, or a fatal controller status.
    NoAnswer(&'static str),
}

/// One namespace in use.
struct Ns {
    nsid: u32,
    info: NsInfo,
}

/// The controller.
struct Ctrl {
    regs: *mut u8,
    dstrd: u8,
    /// Ready timeout (CAP.TO, in 500 ms units).
    to: u64,
    mqes: u16,
    irq: Option<u8>,
    mem: *mut u8,
    mem_phys: u64,
    asq: Ring,
    acq: Ring,
    iosq: Ring,
    iocq: Ring,
    next_cid: u16,
    info: CtrlInfo,
    max_xfer: usize,
    ns: Vec<Ns>,
    /// Completions skipped because they were not the one waited for (a broken controller).
    strays: u32,
    /// Controller resets after a failure.
    resets: u32,
    /// The controller reads all ones (surprise removal or a dead device): no more resets.
    gone: bool,
    /// Pass-through refusals by the controller logged so far.
    refused_logged: u32,
    io_ready: bool,
}

impl Ctrl {
    fn read32(&self, r: usize) -> u32 {
        unsafe { core::ptr::read_volatile(self.regs.add(r) as *const u32) }
    }
    fn write32(&self, r: usize, v: u32) {
        unsafe { core::ptr::write_volatile(self.regs.add(r) as *mut u32, v) }
    }
    fn write64(&self, r: usize, v: u64) {
        self.write32(r, v as u32);
        self.write32(r + 4, (v >> 32) as u32);
    }
    fn at(&self, off: usize) -> *mut u8 {
        unsafe { self.mem.add(off) }
    }

    /// Waits until `CSTS.RDY` equals `want` (up to CAP.TO). All ones is a device that is
    /// gone: no waiting for it (wave15 GE review).
    fn wait_ready(&mut self, want: bool) -> bool {
        let d = Deadline::after_ms(self.to.clamp(1, 120) * 500);
        loop {
            let csts = self.read32(REG_CSTS);
            if csts == 0xFFFF_FFFF {
                self.gone = true;
                return false;
            }
            if (csts & CSTS_RDY != 0) == want {
                return true;
            }
            if d.expired() {
                return false;
            }
            sys::sleep_ms(1);
        }
    }

    /// Disables the controller, sets up the admin queue and enables it again.
    fn enable(&mut self) -> Result<(), &'static str> {
        if self.read32(REG_CC) & CC_EN != 0 {
            self.write32(REG_CC, self.read32(REG_CC) & !CC_EN);
        }
        if !self.wait_ready(false) {
            return Err("the controller does not stop");
        }
        unsafe { core::ptr::write_bytes(self.mem, 0, BUF_OFF) };
        self.asq = Ring::new(QSIZE);
        self.acq = Ring::new(QSIZE);
        self.iosq = Ring::new(QSIZE);
        self.iocq = Ring::new(QSIZE);
        self.io_ready = false;
        self.write32(REG_AQA, ((QSIZE as u32 - 1) << 16) | (QSIZE as u32 - 1));
        self.write64(REG_ASQ, self.mem_phys + ASQ_OFF as u64);
        self.write64(REG_ACQ, self.mem_phys + ACQ_OFF as u64);
        // Interrupts masked in pin/MSI mode (MSI-X vectors have their own masks)
        self.write32(REG_INTMS, 0xFFFF_FFFF);
        // I/O CQ entry 16 bytes (2^4), SQ entry 64 bytes (2^6), 4 KiB pages, NVM command set
        let cc = (4 << 20) | (6 << 16) | CC_EN;
        fence(Ordering::SeqCst);
        self.write32(REG_CC, cc);
        if !self.wait_ready(true) {
            return Err("the controller does not become ready");
        }
        if self.read32(REG_CSTS) & CSTS_CFS != 0 {
            return Err("controller fatal status");
        }
        Ok(())
    }

    /// Writes submission entry for `c` into queue `io` (else admin) and rings its doorbell;
    /// returns its command ID.
    fn submit(&mut self, io: bool, opcode: u8, nsid: u32, prp1: u64, prp2: u64, cdw: [u32; 6]) -> u16 {
        self.next_cid = self.next_cid.wrapping_add(1);
        if self.next_cid == 0 || self.next_cid == 0xFFFF {
            self.next_cid = 1;
        }
        let cid = self.next_cid;
        let (off, ring) = if io { (IOSQ_OFF, &mut self.iosq) } else { (ASQ_OFF, &mut self.asq) };
        let at = off + ring.at as usize * 64;
        ring.advance();
        let tail = ring.at;
        let e = unsafe { core::slice::from_raw_parts_mut(self.mem.add(at) as *mut u32, 16) };
        e.fill(0);
        e[0] = opcode as u32 | (cid as u32) << 16;
        e[1] = nsid;
        e[6] = prp1 as u32;
        e[7] = (prp1 >> 32) as u32;
        e[8] = prp2 as u32;
        e[9] = (prp2 >> 32) as u32;
        e[10..16].copy_from_slice(&cdw);
        fence(Ordering::SeqCst);
        self.write32(nvmecmd::doorbell(io as u16, false, self.dstrd), tail as u32);
        cid
    }

    /// Waits for the completion of command `cid` on queue `io` (else admin).
    fn complete(&mut self, io: bool, cid: u16, ms: u64) -> Result<Cqe, Fail> {
        let d = Deadline::after_ms(ms);
        let mut spins = 0u32;
        loop {
            let (off, ring) = if io { (IOCQ_OFF, self.iocq) } else { (ACQ_OFF, self.acq) };
            let mut raw = [0u8; 16];
            for (i, b) in raw.iter_mut().enumerate() {
                *b = unsafe { core::ptr::read_volatile(self.mem.add(off + ring.at as usize * 16 + i)) };
            }
            let e = Cqe::from_bytes(&raw);
            if e.phase == ring.phase {
                fence(Ordering::SeqCst);
                let r = if io { &mut self.iocq } else { &mut self.acq };
                r.advance();
                let head = r.at;
                self.write32(nvmecmd::doorbell(io as u16, true, self.dstrd), head as u32);
                if e.matches(cid, io as u16) {
                    return if e.ok() { Ok(e) } else { Err(Fail::Status(e)) };
                }
                // A stray completion (an older command's that timed out, or a broken
                // controller): skipped
                self.strays = self.strays.saturating_add(1);
                if self.strays <= 4 {
                    println!("[nvme-driver] stray completion (command {} queue {}, waiting for {} on {}): skipped", e.cid, e.sq_id, cid, io as u8);
                }
                // (a controller posting strays without end must not keep this loop going)
                if d.expired() {
                    return Err(Fail::NoAnswer("command timed out (stray completions only)"));
                }
                continue;
            }
            let csts = self.read32(REG_CSTS);
            if csts == 0xFFFF_FFFF {
                self.gone = true;
                return Err(Fail::NoAnswer("the controller is gone"));
            }
            if csts & CSTS_CFS != 0 {
                return Err(Fail::NoAnswer("controller fatal status"));
            }
            if d.expired() {
                return Err(Fail::NoAnswer("command timed out"));
            }
            match self.irq {
                Some(irq) => {
                    let _ = sys::irq_wait(irq, 2);
                }
                None => {
                    spins += 1;
                    if spins < 64 {
                        core::hint::spin_loop();
                    } else {
                        sys::yield_now();
                    }
                }
            }
        }
    }

    /// Runs one command and waits for it.
    #[allow(clippy::too_many_arguments)]
    fn run(&mut self, io: bool, opcode: u8, nsid: u32, prp1: u64, prp2: u64, cdw: [u32; 6], ms: u64) -> Result<Cqe, Fail> {
        let cid = self.submit(io, opcode, nsid, prp1, prp2, cdw);
        self.complete(io, cid, ms)
    }

    /// The PRP pointers for `len` bytes of the bounce buffer at `buf_off` (page aligned),
    /// the PRP list written when needed.
    fn buf_prps(&self, buf_off: usize, len: usize) -> (u64, u64) {
        let base = self.mem_phys + (BUF_OFF + buf_off) as u64;
        let (p1, p2, list) = nvmecmd::prps(base, len, self.mem_phys + PRPL_OFF as u64);
        if !list.is_empty() {
            let l = unsafe { core::slice::from_raw_parts_mut(self.at(PRPL_OFF) as *mut u64, 512) };
            for (i, v) in list.iter().take(512).enumerate() {
                l[i] = *v;
            }
        }
        (p1, p2)
    }

    /// An admin command reading `len` bytes (at most 64 KiB) into the bounce buffer.
    /// The buffer is cleared first: what the controller does not write must not be an
    /// earlier command's data (a Get Features answer is copied out whole).
    fn admin(&mut self, c: &AdminCmd, len: usize) -> Result<Cqe, Fail> {
        let len = len.min(BUF_LEN);
        if len > 0 {
            // SAFETY: the bounce buffer is BUF_LEN bytes at BUF_OFF of this driver's DMA memory
            unsafe { core::ptr::write_bytes(self.at(BUF_OFF), 0, len) };
            fence(Ordering::SeqCst);
        }
        let (p1, p2) = if len > 0 { self.buf_prps(0, len) } else { (0, 0) };
        self.run(false, c.opcode, c.nsid, p1, p2, [c.cdw10, c.cdw11, c.cdw12, c.cdw13, c.cdw14, c.cdw15], ADMIN_TIMEOUT_MS)
    }

    /// The bounce buffer's first `len` bytes.
    fn buf(&self, len: usize) -> &[u8] {
        unsafe { core::slice::from_raw_parts(self.at(BUF_OFF), len) }
    }

    /// Identify `cns` for `nsid` into a copy.
    fn identify(&mut self, cns: u8, nsid: u32) -> Result<Vec<u8>, Fail> {
        self.admin(&AdminCmd::identify(cns, nsid), 4096)?;
        fence(Ordering::SeqCst);
        Ok(self.buf(4096).to_vec())
    }

    /// Makes the I/O queue pair (completion queue 1 on vector 0, submission queue 1).
    fn make_io_queues(&mut self) -> Result<(), Fail> {
        // Number of Queues: one of each (Set Features 07h, 0's based)
        let _ = self.run(false, nvmecmd::op::SET_FEATURES, 0, 0, 0, [0x07, 0, 0, 0, 0, 0], ADMIN_TIMEOUT_MS);
        let size = (QSIZE.min(self.mqes.saturating_add(1)).max(2)) as u32;
        self.iosq = Ring::new(size as u16);
        self.iocq = Ring::new(size as u16);
        let ien = if self.irq.is_some() { 2 } else { 0 };
        self.run(false, nvmecmd::op::CREATE_CQ, 0, self.mem_phys + IOCQ_OFF as u64, 0, [(size - 1) << 16 | 1, ien | 1, 0, 0, 0, 0], ADMIN_TIMEOUT_MS)?;
        self.run(false, nvmecmd::op::CREATE_SQ, 0, self.mem_phys + IOSQ_OFF as u64, 0, [(size - 1) << 16 | 1, 1 << 16 | 1, 0, 0, 0, 0], ADMIN_TIMEOUT_MS)?;
        self.io_ready = true;
        Ok(())
    }

    /// Resets the controller after a command got no answer, and makes the queues again.
    fn recover(&mut self) {
        self.resets += 1;
        if self.resets > 20 || self.gone {
            if self.gone && self.resets == 1 {
                println!("[nvme-driver] the controller reads all ones (removed or dead): no reset");
            }
            return;
        }
        println!("[nvme-driver] resetting the controller (reset {})", self.resets);
        match self.enable() {
            Ok(()) => {
                if let Err(e) = self.make_io_queues() {
                    println!("[nvme-driver] the I/O queues cannot be made again: {:?}", e);
                }
            }
            Err(e) => println!("[nvme-driver] the controller does not come back: {}", e),
        }
    }

    /// Learns the controller and its namespaces.
    fn probe(&mut self) -> Result<(), &'static str> {
        let id = self.identify(nvmecmd::cns::CONTROLLER, 0).map_err(|_| "Identify Controller failed")?;
        self.info = CtrlInfo::parse(&id).ok_or("Identify Controller: short")?;
        self.max_xfer = self.info.max_transfer(BUF_LEN);
        self.make_io_queues().map_err(|_| "the I/O queues cannot be made")?;
        let mut ids = match self.identify(nvmecmd::cns::ACTIVE_NS, 0) {
            Ok(l) => nvmecmd::ns_list(&l),
            Err(_) => Vec::new(),
        };
        if ids.is_empty() {
            // NVMe 1.0 controllers have no active list: namespaces 1..=NN
            ids = (1..=self.info.nn.min(16)).collect();
        }
        for nsid in ids.into_iter().take(16) {
            let Ok(d) = self.identify(nvmecmd::cns::NAMESPACE, nsid) else { continue };
            match NsInfo::parse(&d) {
                Some(info) if info.meta == 0 && BLOCK % info.block_size as usize == 0 => self.ns.push(Ns { nsid, info }),
                Some(info) => println!("[nvme-driver] namespace {}: {}-byte blocks with {} bytes of metadata: not used", nsid, info.block_size, info.meta),
                None => {}
            }
        }
        Ok(())
    }

    fn spb(&self, d: usize) -> u64 {
        (BLOCK / self.ns[d].info.block_size as usize) as u64
    }

    /// Reads or writes `count` 4 KiB blocks of namespace `d` at `block` to or from `data`.
    fn blocks(&mut self, d: usize, block: u64, count: usize, data: &mut [u8], write: bool) -> Result<(), &'static str> {
        if !self.io_ready {
            return Err("no I/O queue");
        }
        let spb = self.spb(d);
        let nsid = self.ns[d].nsid;
        let run = (self.max_xfer / BLOCK).max(1);
        for (i, chunk) in data[..count * BLOCK].chunks_mut(run * BLOCK).enumerate() {
            let lba = (block + (i * run) as u64) * spb;
            let n = (chunk.len() / BLOCK) as u64 * spb;
            if lba + n > self.ns[d].info.blocks {
                return Err("past the end of the namespace");
            }
            if write {
                unsafe { core::ptr::copy_nonoverlapping(chunk.as_ptr(), self.at(BUF_OFF), chunk.len()) };
            }
            let (p1, p2) = self.buf_prps(0, chunk.len());
            let opc = if write { nvmecmd::io::WRITE } else { nvmecmd::io::READ };
            let cdw = [lba as u32, (lba >> 32) as u32, (n - 1) as u32, 0, 0, 0];
            match self.run(true, opc, nsid, p1, p2, cdw, IO_TIMEOUT_MS) {
                Ok(_) => {}
                Err(Fail::Status(e)) => {
                    println!("[nvme-driver] {} at {} failed: status {:#x}", if write { "write" } else { "read" }, lba, e.status);
                    return Err("the controller reported an error");
                }
                Err(Fail::NoAnswer(m)) => {
                    println!("[nvme-driver] {} at {}: {}; retrying after a reset", if write { "write" } else { "read" }, lba, m);
                    self.recover();
                    let (p1, p2) = self.buf_prps(0, chunk.len());
                    self.run(true, opc, nsid, p1, p2, cdw, IO_TIMEOUT_MS).map_err(|_| "no answer")?;
                }
            }
            if !write {
                fence(Ordering::SeqCst);
                unsafe { core::ptr::copy_nonoverlapping(self.at(BUF_OFF), chunk.as_mut_ptr(), chunk.len()) };
            }
        }
        Ok(())
    }

    fn flush(&mut self, d: usize) -> Result<(), &'static str> {
        if !self.io_ready {
            return Err("no I/O queue");
        }
        let nsid = self.ns[d].nsid;
        match self.run(true, nvmecmd::io::FLUSH, nsid, 0, 0, [0; 6], IO_TIMEOUT_MS) {
            Ok(_) => Ok(()),
            Err(Fail::Status(_)) => Err("the controller reported an error"),
            Err(Fail::NoAnswer(m)) => {
                self.recover();
                Err(m)
            }
        }
    }

    /// One pass-through admin command (already checked against the allow list) reading
    /// `len` bytes.
    fn passthrough(&mut self, c: &AdminCmd, len: usize) -> Result<AdminOut, Option<AdminOut>> {
        if len > nvmecmd::DATA_MAX {
            return Err(None);
        }
        match self.admin(c, len) {
            Ok(e) => {
                fence(Ordering::SeqCst);
                Ok(AdminOut { result: e.dw0, status: 0 })
            }
            Err(Fail::Status(e)) => {
                if self.refused_logged < 4 {
                    self.refused_logged += 1;
                    println!("[nvme-driver] {} (opcode {:#x}, cdw10 {:#x}) ended with status {:#x}", nvmecmd::name(c), c.opcode, c.cdw10, e.status);
                }
                Err(Some(AdminOut { result: e.dw0, status: e.status }))
            }
            Err(Fail::NoAnswer(m)) => {
                println!("[nvme-driver] {} (opcode {:#x}): {}", nvmecmd::name(c), c.opcode, m);
                self.recover();
                Err(None)
            }
        }
    }
}

/// The namespaces, for the unit logic shared with the other block drivers.
struct Set(Ctrl);

impl hydra_rt::blockunits::DiskSet for Set {
    fn count(&self) -> usize {
        self.0.ns.len()
    }
    fn blocks(&self, disk: usize) -> u64 {
        self.0.ns[disk].info.blocks / self.0.spb(disk)
    }
    fn read(&mut self, disk: usize, block: u64, buf: &mut [u8]) -> Result<(), &'static str> {
        let count = buf.len() / BLOCK;
        self.0.blocks(disk, block, count, buf, false)
    }
}

fn reply(status: i64, value: u64) -> Message {
    Message::new(MSG_BLOCK_REPLY as u64, [status as u64, value, 0, 0])
}

/// Value of a `key=<number>` argument (decimal or `0x` hex).
fn arg(args: &[&str], key: &str) -> Option<u64> {
    let v = args.iter().find_map(|a| a.strip_prefix(key)?.strip_prefix('='))?;
    match v.strip_prefix("0x") {
        Some(h) => u64::from_str_radix(h, 16).ok(),
        None => v.parse().ok(),
    }
}

/// `text` into `out`, space padded.
fn put_text(out: &mut [u8], text: &str) {
    out.fill(b' ');
    let n = text.len().min(out.len());
    out[..n].copy_from_slice(&text.as_bytes()[..n]);
}

fn main(args: &[&str]) {
    let Some(bar0) = arg(args, "bar0") else {
        println!("[nvme-driver] no controller given (bar0=...)");
        return;
    };
    let regs = match sys::physmap(bar0, 0x2000) {
        Ok(r) => r,
        Err(e) => {
            println!("[nvme-driver] cannot map the registers at {:#x}: error {}", bar0, e);
            return;
        }
    };
    let cap = unsafe { core::ptr::read_volatile(regs as *const u64) };
    if cap == u64::MAX {
        println!("[nvme-driver] the controller does not answer");
        return;
    }
    let mpsmin = (cap >> 48) & 0xF;
    if mpsmin != 0 {
        println!("[nvme-driver] the controller's smallest page is {} KiB: not supported", 4 << mpsmin);
        return;
    }
    if (cap >> 37) & 1 == 0 {
        println!("[nvme-driver] the controller has no NVM command set");
        return;
    }
    // MSI-X: vector 0 of the table, the message the kernel chose
    let mut irq = None;
    if let (Some(line), Some(spec)) = (arg(args, "irq"), args.iter().find_map(|a| a.strip_prefix("msix="))) {
        let parts: Vec<u64> = spec.split(':').filter_map(|p| u64::from_str_radix(p.trim_start_matches("0x"), 16).ok()).collect();
        if let [table, addr, data] = parts[..] {
            let page = table & !0xFFF;
            match sys::physmap(page, 0x1000) {
                Ok(t) => {
                    let t = unsafe { t.add((table - page) as usize) };
                    // SAFETY: the table's first entry, in the granted page
                    unsafe {
                        core::ptr::write_volatile(t as *mut u32, addr as u32);
                        core::ptr::write_volatile(t.add(4) as *mut u32, 0);
                        core::ptr::write_volatile(t.add(8) as *mut u32, data as u32);
                        core::ptr::write_volatile(t.add(12) as *mut u32, 0);
                    }
                    match sys::irq_register(line as u8) {
                        Ok(()) => irq = Some(line as u8),
                        Err(e) => println!("[nvme-driver] cannot take interrupt line {}: error {}; polling", line, e),
                    }
                }
                Err(e) => println!("[nvme-driver] cannot map the MSI-X table: error {}; polling", e),
            }
        }
    }
    let (mem, mem_phys) = match sys::dma_alloc(DMA_LEN) {
        Ok(m) => m,
        Err(e) => {
            println!("[nvme-driver] no DMA memory: error {}", e);
            return;
        }
    };
    let mut c = Ctrl {
        regs,
        dstrd: ((cap >> 32) & 0xF) as u8,
        to: (cap >> 24) & 0xFF,
        mqes: (cap & 0xFFFF) as u16,
        irq,
        mem,
        mem_phys,
        asq: Ring::new(QSIZE),
        acq: Ring::new(QSIZE),
        iosq: Ring::new(QSIZE),
        iocq: Ring::new(QSIZE),
        next_cid: 0,
        info: CtrlInfo::default(),
        max_xfer: BLOCK,
        ns: Vec::new(),
        strays: 0,
        resets: 0,
        gone: false,
        refused_logged: 0,
        io_ready: false,
    };
    if c.dstrd > 4 {
        println!("[nvme-driver] doorbell stride {} beyond the mapped registers", c.dstrd);
        return;
    }
    let vs = c.read32(REG_VS);
    if let Err(e) = c.enable() {
        println!("[nvme-driver] {}", e);
        return;
    }
    if let Err(e) = c.probe() {
        println!("[nvme-driver] {}", e);
        return;
    }
    println!(
        "[nvme-driver] NVMe {}.{} at {:#x}: '{}' serial '{}' firmware '{}', {} namespace(s) in use, transfers up to {} KiB, {}",
        vs >> 16,
        (vs >> 8) & 0xFF,
        bar0,
        c.info.model,
        c.info.serial,
        c.info.firmware,
        c.ns.len(),
        c.max_xfer / 1024,
        if c.irq.is_some() { "MSI-X interrupt" } else { "polled" }
    );
    for n in &c.ns {
        println!("[nvme-driver] namespace {}: {} MiB, {}-byte blocks", n.nsid, n.info.blocks * n.info.block_size as u64 / (1024 * 1024), n.info.block_size);
    }
    let mut set = Set(c);
    // `nopool`: the pool is another driver's (the kernel knows)
    let units = if args.contains(&"nopool") {
        hydra_rt::blockunits::Units { pool: None }
    } else {
        hydra_rt::blockunits::Units::choose(args, &mut set, "nvme-driver")
    };
    let mut server = match Server::register(ENDPOINT_NVME_DISK) {
        Ok(s) => s,
        Err(e) => {
            println!("[nvme-driver] cannot register on endpoint {:#x}: error {}", ENDPOINT_NVME_DISK, e);
            return;
        }
    };
    let mut stats = iostat::IoStats::new("nvme-driver");
    let mut asleep = false; // w26-p
    server.serve_ids(|srv, _id, msg| {
    if let Some(r) = power_msg(&mut asleep, &mut set, &msg) {
        return r; // w26-p
    }
    match msg.label as u32 {
        MSG_BLOCK_READ | MSG_BLOCK_WRITE if msg.args[2] == OFFSET_LENT => reply(EOPNOTSUPP, 0),
        MSG_BLOCK_READ | MSG_BLOCK_WRITE => {
            let (block, count, offset) = (msg.args[0], msg.args[1] as usize, msg.args[2] as usize);
            let write = msg.label as u32 == MSG_BLOCK_WRITE;
            if count == 0 || offset % BLOCK != 0 || offset.checked_add(count.saturating_mul(BLOCK)).map_or(true, |e| e > WINDOW_SIZE) {
                return reply(EINVAL, 0);
            }
            let (d, at) = match units.map(msg.args[3], block, count as u64, write, &set) {
                Ok(m) => m,
                Err(e) => return reply(e, 0),
            };
            let t = stats.start();
            let result = set.0.blocks(d, at, count, &mut srv.window()[offset..], write);
            stats.done(t, (count * BLOCK) as u64, write);
            match result {
                Ok(()) => reply(0, count as u64),
                Err(e) => {
                    println!("[nvme-driver] {} of {} blocks at {} (namespace {}) failed: {}", if write { "write" } else { "read" }, count, at, d, e);
                    reply(EIO, 0)
                }
            }
        }
        MSG_BLOCK_READV => {
            let n = msg.args[0] as usize;
            if n == 0 || n > BLOCK_READV_MAX {
                return reply(EINVAL, 0);
            }
            let window = srv.window();
            let mut runs = [[0u64; 3]; BLOCK_READV_MAX];
            let mut total = 0u64;
            for (i, r) in runs[..n].iter_mut().enumerate() {
                for (k, v) in r.iter_mut().enumerate() {
                    let at = BLOCK_READV_TABLE + (i * 3 + k) * 8;
                    *v = u64::from_le_bytes(window[at..at + 8].try_into().unwrap());
                }
                let (count, offset) = (r[1] as usize, r[2] as usize);
                if count == 0 || offset % BLOCK != 0 || offset.checked_add(count.saturating_mul(BLOCK)).map_or(true, |e| e > BLOCK_READV_TABLE) {
                    return reply(EINVAL, 0);
                }
                total += count as u64;
            }
            let t = stats.start();
            for r in &runs[..n] {
                let (d, at) = match units.map(msg.args[1], r[0], r[1], false, &set) {
                    Ok(m) => m,
                    Err(e) => return reply(e, 0),
                };
                if let Err(e) = set.0.blocks(d, at, r[1] as usize, &mut window[r[2] as usize..], false) {
                    println!("[nvme-driver] vectored read failed: {}", e);
                    return reply(EIO, 0);
                }
            }
            stats.done(t, total * BLOCK as u64, false);
            reply(0, total)
        }
        MSG_BLOCK_FLUSH => {
            let d = match units.disk_of(msg.args[3], &set) {
                Ok(d) => d,
                Err(e) => return reply(e, 0),
            };
            match set.0.flush(d) {
                Ok(()) => reply(0, 0),
                Err(e) => {
                    println!("[nvme-driver] flush failed: {}", e);
                    reply(EIO, 0)
                }
            }
        }
        MSG_BLOCK_GET_SIZE => {
            let unit = msg.args[3];
            let d = match units.disk_of(unit, &set) {
                Ok(d) => d,
                Err(e) => return reply(e, 0),
            };
            let blocks = units.blocks_of(unit, &set);
            let w = srv.window();
            let c = &set.0;
            put_text(&mut w[..40], &c.info.model);
            units.describe(unit, w, c.ns[d].info.block_size, false);
            // The NVMe facts the kernel shows in sysfs (see `fs/blockdev.rs`): serial (20
            // bytes at 64), firmware (8 at 84), namespace ID at 92, controller ID at 96, PCI
            // vendor at 98, temperature thresholds (kelvin) at 100 and 102
            put_text(&mut w[64..84], &c.info.serial);
            put_text(&mut w[84..92], &c.info.firmware);
            w[92..96].copy_from_slice(&c.ns[d].nsid.to_le_bytes());
            w[96..98].copy_from_slice(&c.info.cntlid.to_le_bytes());
            w[98..100].copy_from_slice(&c.info.vid.to_le_bytes());
            w[100..102].copy_from_slice(&c.info.wctemp.to_le_bytes());
            w[102..104].copy_from_slice(&c.info.cctemp.to_le_bytes());
            Message::new(MSG_BLOCK_REPLY as u64, [0, blocks, 1, 1])
        }
        // One admin command, checked against the allow list here (the kernel checks too, but
        // this driver is what reaches the controller)
        MSG_BLOCK_NVME => {
            if let Err(e) = units.disk_of(msg.args[3], &set) {
                return reply(e, 0);
            }
            let w = srv.window();
            let Some(cmd) = AdminCmd::from_bytes(&w[nvmecmd::WIN_CMD..nvmecmd::WIN_CMD + 32]) else { return reply(EINVAL, 0) };
            let room = (msg.args[1] as usize).min(nvmecmd::DATA_MAX);
            let bytes = match nvmecmd::allowed(&cmd, room) {
                Ok(b) => b,
                Err(e) => {
                    println!("[nvme-driver] refused {} (opcode {:#x}, cdw10 {:#x}): not on the allow list", nvmecmd::name(&cmd), cmd.opcode, cmd.cdw10);
                    return reply(e, 0);
                }
            };
            w[nvmecmd::WIN_OUT..nvmecmd::WIN_OUT + 16].fill(0);
            match set.0.passthrough(&cmd, bytes) {
                Ok(out) => {
                    let n = bytes.min(room);
                    w[nvmecmd::WIN_DATA..nvmecmd::WIN_DATA + n].copy_from_slice(set.0.buf(n));
                    w[nvmecmd::WIN_OUT..nvmecmd::WIN_OUT + 16].copy_from_slice(&out.to_bytes());
                    Message::new(MSG_BLOCK_REPLY as u64, [0, n as u64, out.result as u64, 0])
                }
                Err(Some(out)) => {
                    w[nvmecmd::WIN_OUT..nvmecmd::WIN_OUT + 16].copy_from_slice(&out.to_bytes());
                    Message::new(MSG_BLOCK_REPLY as u64, [EIO as u64, 0, out.result as u64, out.status as u64])
                }
                Err(None) => reply(EIO, 0),
            }
        }
        _ => reply(ENOSYS, 0),
    }})
}

// w26-p begin: system sleep (docs/sleep-power.md)
/// Review 2: the most a `MSG_POWER_SUSPEND` takes here (the kernel waits a little longer:
/// `acpi_s5::driver_sleep_limits`, checked against this by a host test): the flushes get
/// the first [`FLUSH_BUDGET_MS`] (one not done by then refuses the sleep), the normal
/// shutdown at most [`SHUTDOWN_MS`], the disable the rest.
pub const SUSPEND_BUDGET_MS: u64 = 22_000;
/// See [`SUSPEND_BUDGET_MS`].
const FLUSH_BUDGET_MS: u64 = 8_000;
/// See [`SUSPEND_BUDGET_MS`] (as Linux's shutdown timeout default).
const SHUTDOWN_MS: u64 = 10_000;
/// Review 2: the most a `MSG_POWER_RESUME` takes here (the enable, CAP.TO bounded by it,
/// and the I/O queues' commands).
pub const WAKE_BUDGET_MS: u64 = 30_000;
/// The end (uptime ticks) of the sleep message's budget being worked through, 0 none:
/// every [`Deadline`] ends by then.
static BUDGET_END: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);

/// Sets the budget's end `ms` after `start` (uptime ticks), 0: none.
fn budget_until(start: u64, ms: u64) {
    BUDGET_END.store(if ms == 0 { 0 } else { start + ms.div_ceil(10) }, Ordering::Relaxed);
}

/// `MSG_POWER_SUSPEND`: every namespace flushed, then the controller disabled (CC.EN = 0:
/// no DMA after the reply). `MSG_POWER_RESUME`: enabled again with fresh admin and I/O
/// queues (S3 reset it; the kernel put its PCI and MSI-X set-up back). Another request
/// while asleep waits for the machine to be back, then resumes the same way first.
fn power_msg(asleep: &mut bool, set: &mut Set, msg: &Message) -> Option<Message> {
    let preply = |s: i64| Message::new(MSG_POWER_REPLY as u64, [s as u64, 0, 0, 0]);
    let c = &mut set.0;
    match msg.label as u32 {
        MSG_POWER_SUSPEND => {
            if msg.args[0] == 1 {
                println!("[nvme-driver] suspend refused (test switch)");
                return Some(preply(-16));
            }
            let start = sys::uptime_ticks();
            // Review 1: a flush that fails gives the sleep up (nothing stopped yet). Test
            // code 2 (`flushfail=nvme_driver`): as if the first one failed. Review 2: the
            // flushes within FLUSH_BUDGET_MS together
            budget_until(start, FLUSH_BUDGET_MS);
            for d in 0..c.ns.len() {
                let r = if msg.args[0] == 2 && d == 0 { Err("test switch (flushfail)") } else { c.flush(d) };
                if let Err(e) = r {
                    budget_until(0, 0);
                    println!("[nvme-driver] suspend: flush of namespace {} failed: {}: the sleep is refused", c.ns[d].nsid, e);
                    return Some(preply(-5));
                }
            }
            // A normal shutdown first (CC.SHN 01, until CSTS.SHST says complete, at most 10 s,
            // as Linux's `nvme_disable_ctrl(shutdown)`): the drive writes its own state away
            budget_until(start, SUSPEND_BUDGET_MS);
            c.write32(REG_CC, (c.read32(REG_CC) & !CC_SHN_MASK) | CC_SHN_NORMAL);
            let shn = Deadline::after_ms(SHUTDOWN_MS);
            while c.read32(REG_CSTS) & CSTS_SHST_MASK != CSTS_SHST_DONE && !shn.expired() {
                sys::sleep_ms(10);
            }
            if c.read32(REG_CSTS) & CSTS_SHST_MASK != CSTS_SHST_DONE {
                println!("[nvme-driver] suspend: the shutdown did not complete in 10 s (CSTS {:#x}); disabling anyway", c.read32(REG_CSTS));
            }
            c.write32(REG_CC, c.read32(REG_CC) & !CC_EN & !CC_SHN_MASK);
            if !c.wait_ready(false) {
                println!("[nvme-driver] suspend: the controller does not stop");
                budget_until(sys::uptime_ticks(), WAKE_BUDGET_MS);
                let mut on = true;
                wake(c, &mut on);
                budget_until(0, 0);
                return Some(preply(-5));
            }
            budget_until(0, 0);
            *asleep = true;
            println!("[nvme-driver] suspended: controller disabled");
            Some(preply(0))
        }
        MSG_POWER_RESUME => {
            budget_until(sys::uptime_ticks(), WAKE_BUDGET_MS);
            let r = if *asleep { wake(c, asleep) } else { 0 };
            budget_until(0, 0);
            Some(preply(r))
        }
        _ if *asleep => {
            sys::power_wait();
            wake(c, asleep);
            None
        }
        _ => None,
    }
}

fn wake(c: &mut Ctrl, asleep: &mut bool) -> i64 {
    *asleep = false;
    let r: Result<(), &'static str> = c.enable().and_then(|_| c.make_io_queues().map_err(|_| "the I/O queues cannot be made"));
    match r {
        Ok(()) => {
            println!("[nvme-driver] resumed");
            0
        }
        Err(e) => {
            println!("[nvme-driver] resume failed: {}", e);
            -5
        }
    }
}
// w26-p end
