//! # Hydra's virtio-gpu driver (wave 14, Group V)
//!
//! Drives a virtio 1.x graphics adapter (QEMU's `virtio-vga`, `virtio-vga-gl`) from ring 3,
//! in an address space of its own, through the modern PCI transport: the kernel reads the
//! virtio capabilities from configuration space and starts it with the physical addresses
//! of the register regions (`common=`, `notify=` with `mult=`, `isr=`, `device=`) and, when
//! the adapter has MSI-X, `irq=<line> msix=<table>:<address>:<data>`. Its queues (control
//! and cursor) and command buffers are DMA memory in its own IOMMU domain (`--iommu`:
//! QEMU's `iommu_platform=on`, `VIRTIO_F_ACCESS_PLATFORM` accepted).
//!
//! **Its only client is display-server** (`MSG_GPU_*`, `src/ipc/protocol.rs`), which keeps
//! the DRM layer, decides every resource id and can make every resource again. The driver
//! keeps only what a device reset loses anyway (the resources' widths, what scanout 0
//! shows): **a reset** (the kernel resets the device when the console takes the screen back;
//! a restart of this driver resets it too) is noticed at the next call, the device is set up
//! again with a new **generation**, and display-server creates its resources again.
//!
//! Requests, each answered `MSG_GPU_REPLY [status, a, b, generation]`:
//! - `INFO`, `MODE i`, `EDID offset`: the display (scanout 0) and its modes (the preferred
//!   size from `GET_DISPLAY_INFO`, then the EDID's);
//! - `ALLOC size`: buffer memory (contiguous DMA memory, shared with display-server, which
//!   hands it to programs as dumb buffers);
//! - `RES_CREATE`, `RES_DESTROY`: 2D host resources over such memory;
//! - `PRESENT`: what scanout 0 shows, and the damaged part transferred and flushed
//!   (answered when the host has done it: the page flip's real completion);
//! - `CURSOR`: the hardware cursor on the cursor queue;
//! - `RESET`: the device goes back to its VGA side;
//! - 3D (virgl): `STAGING` (DMA memory shared with display-server, where it builds the
//!   commands) and `CMD` (runs one of them: contexts, 3D resources and their backing,
//!   transfers, command submissions, capability sets; fenced, so answered when the host has
//!   finished the work).

#![no_std]
#![no_main]

extern crate alloc;

mod cmd;
mod virtq;

use alloc::collections::BTreeMap;
use alloc::vec::Vec;

use hydra_rt::mem::MemObj;
use hydra_rt::protocol::{
    ENDPOINT_DISPLAY_DEV, ENDPOINT_GPU_DEV, GPU_F_EDID, GPU_F_VIRGL, MSG_GPU_ALLOC, MSG_GPU_CURSOR, MSG_GPU_EDID, MSG_GPU_INFO, MSG_GPU_MODE, MSG_GPU_PRESENT, MSG_GPU_REPLY,
    MSG_GPU_CMD, MSG_GPU_RESET, MSG_GPU_RES_CREATE, MSG_GPU_RES_DESTROY, MSG_GPU_STAGING,
};
use hydra_rt::{println, sys, Message, Server};

use cmd::{Mode, Rect};
use virtq::{Buf, Vq};

hydra_rt::entry!(main);

const EIO: i64 = -5;
const EAGAIN: i64 = -11;
const ENOENT: i64 = -2;
const EINVAL: i64 = -22;
const ETIMEDOUT: i64 = -110;

// Common configuration registers (virtio 1.x, 4.1.4.3)
const C_DFSELECT: usize = 0;
const C_DF: usize = 4;
const C_GFSELECT: usize = 8;
const C_GF: usize = 12;
const C_MSIX_CONFIG: usize = 16;
const C_STATUS: usize = 20;
const C_Q_SELECT: usize = 22;
const C_Q_SIZE: usize = 24;
const C_Q_MSIX: usize = 26;
const C_Q_ENABLE: usize = 28;
const C_Q_NOFF: usize = 30;
const C_Q_DESC: usize = 32;
const C_Q_DRIVER: usize = 40;
const C_Q_DEVICE: usize = 48;

const S_ACK: u8 = 1;
const S_DRIVER: u8 = 2;
const S_DRIVER_OK: u8 = 4;
const S_FEATURES_OK: u8 = 8;
const S_NEEDS_RESET: u8 = 64;
const NO_VECTOR: u16 = 0xFFFF;

/// Queue sizes used (at most what the device offers).
const CTRL_QSIZE: u16 = 64;
const CURSOR_QSIZE: u16 = 16;
/// Command slots: a command and its answer per 4 KiB.
const SLOTS: usize = 16;
const SLOT: usize = 4096;
const RESP_OFF: usize = 2048;
/// DMA memory: two pages of queues, then the slots.
const DMA_LEN: usize = 2 * 4096 + SLOTS * SLOT;
/// The largest buffer (`LX_MEM_DMA`'s limit): modes must fit one.
const MAX_BUF: u64 = 16 << 20;
/// How long a batch may take (10 ms ticks).
const WAIT_TICKS: u64 = 200;
/// How long a 3D command may take (the host renders it first; llvmpipe can be slow).
const WAIT_TICKS_3D: u64 = 2000;
/// The 3D staging memory.
const STAGING: usize = 1 << 20;

/// Value of a `key=<number>` argument (decimal or `0x` hex).
fn arg(args: &[&str], key: &str) -> Option<u64> {
    let v = args.iter().find_map(|a| a.strip_prefix(key)?.strip_prefix('='))?;
    match v.strip_prefix("0x") {
        Some(h) => u64::from_str_radix(h, 16).ok(),
        None => v.parse().ok(),
    }
}

/// Maps one page of registers at physical `phys` (granted by the supervisor).
fn map_regs(phys: u64) -> Result<*mut u8, i64> {
    let base = sys::physmap(phys & !0xFFF, 4096)?;
    // SAFETY: the offset lies inside the mapped page
    Ok(unsafe { base.add((phys & 0xFFF) as usize) })
}

struct Regs {
    common: *mut u8,
    notify: *mut u8,
    mult: u32,
    device: *mut u8,
}

impl Regs {
    fn r8(&self, off: usize) -> u8 {
        // SAFETY: inside the mapped common configuration
        unsafe { core::ptr::read_volatile(self.common.add(off)) }
    }
    fn w8(&self, off: usize, v: u8) {
        // SAFETY: as `r8`
        unsafe { core::ptr::write_volatile(self.common.add(off), v) }
    }
    fn r16(&self, off: usize) -> u16 {
        // SAFETY: as `r8`
        unsafe { core::ptr::read_volatile(self.common.add(off) as *const u16) }
    }
    fn w16(&self, off: usize, v: u16) {
        // SAFETY: as `r8`
        unsafe { core::ptr::write_volatile(self.common.add(off) as *mut u16, v) }
    }
    fn r32(&self, off: usize) -> u32 {
        // SAFETY: as `r8`
        unsafe { core::ptr::read_volatile(self.common.add(off) as *const u32) }
    }
    fn w32(&self, off: usize, v: u32) {
        // SAFETY: as `r8`
        unsafe { core::ptr::write_volatile(self.common.add(off) as *mut u32, v) }
    }
    fn w64(&self, off: usize, v: u64) {
        self.w32(off, v as u32);
        self.w32(off + 4, (v >> 32) as u32);
    }
    fn status(&self) -> u8 {
        self.r8(C_STATUS)
    }
    fn dev32(&self, off: usize) -> u32 {
        // SAFETY: inside the mapped device configuration
        unsafe { core::ptr::read_volatile(self.device.add(off) as *const u32) }
    }
}

struct Gpu {
    regs: Regs,
    irq: Option<u8>,
    dma: *mut u8,
    dma_dev: u64,
    ctrl: Vq,
    cursor: Vq,
    /// Queue notification offsets (in multiples of `mult`).
    noff: [u16; 2],
    /// Set up and running (cleared by a reset).
    ready: bool,
    /// The generation: starts at a value unique to this instance (pid and uptime), so a
    /// restarted driver never answers a generation display-server has already seen.
    gen: u64,
    features: u64,
    /// Scanout 0's preferred size and the EDID.
    preferred: (u32, u32),
    edid: Vec<u8>,
    modes: Vec<Mode>,
    /// Width of each live resource (for the transfer offsets).
    res: BTreeMap<u32, (u32, u32)>,
    /// What scanout 0 shows: (resource, rectangle).
    scanout: Option<(u32, Rect)>,
    stats: Stats,
    /// 3D: the staging memory (our view, device address) and the fence counter.
    staging: Option<(MemObj, *mut u8, u64)>,
    fence: u64,
    /// The current batch's time limit.
    wait_ticks: u64,
}

#[derive(Default, Clone, Copy)]
struct Stats {
    batches: u64,
    presents: u64,
    wait_ns_max: u64,
    resets_seen: u64,
}

// SAFETY: one thread
unsafe impl Send for Gpu {}

impl Gpu {
    /// A reset the driver did not make (the kernel's, for the console) or a device in error.
    fn lost(&self) -> bool {
        let s = self.regs.status();
        s & S_DRIVER_OK == 0 || s & S_NEEDS_RESET != 0
    }

    /// Resets the device and sets it up (features, queues, interrupts): a new generation.
    fn init(&mut self) -> Result<(), i64> {
        let r = &self.regs;
        r.w8(C_STATUS, 0);
        for _ in 0..1000 {
            if r.status() == 0 {
                break;
            }
            sys::yield_now();
        }
        r.w8(C_STATUS, S_ACK);
        r.w8(C_STATUS, S_ACK | S_DRIVER);
        r.w32(C_DFSELECT, 0);
        let lo = r.r32(C_DF) as u64;
        r.w32(C_DFSELECT, 1);
        let hi = r.r32(C_DF) as u64;
        let offered = lo | hi << 32;
        if offered & cmd::F_VERSION_1 == 0 {
            println!("[gpu-driver] the device is not a virtio 1.x device (features {:#x})", offered);
            return Err(EIO);
        }
        let want = offered & (cmd::F_VERSION_1 | cmd::F_ACCESS_PLATFORM | cmd::F_EDID | cmd::F_VIRGL);
        r.w32(C_GFSELECT, 0);
        r.w32(C_GF, want as u32);
        r.w32(C_GFSELECT, 1);
        r.w32(C_GF, (want >> 32) as u32);
        r.w8(C_STATUS, S_ACK | S_DRIVER | S_FEATURES_OK);
        if r.status() & S_FEATURES_OK == 0 {
            println!("[gpu-driver] the device refused features {:#x}", want);
            return Err(EIO);
        }
        self.features = want;
        r.w16(C_MSIX_CONFIG, NO_VECTOR);
        self.ctrl.reset();
        self.cursor.reset();
        for (q, vq) in [(0u16, &self.ctrl), (1u16, &self.cursor)] {
            r.w16(C_Q_SELECT, q);
            let max = r.r16(C_Q_SIZE);
            if max < vq.size {
                println!("[gpu-driver] queue {} holds only {} entries", q, max);
                return Err(EIO);
            }
            r.w16(C_Q_SIZE, vq.size);
            let (d, a, u) = vq.addrs();
            r.w64(C_Q_DESC, d);
            r.w64(C_Q_DRIVER, a);
            r.w64(C_Q_DEVICE, u);
            if self.irq.is_some() {
                r.w16(C_Q_MSIX, 0);
                if r.r16(C_Q_MSIX) == NO_VECTOR {
                    println!("[gpu-driver] queue {}: no MSI-X vector; polling", q);
                }
            }
            self.noff[q as usize] = r.r16(C_Q_NOFF);
            r.w16(C_Q_ENABLE, 1);
        }
        r.w8(C_STATUS, S_ACK | S_DRIVER | S_FEATURES_OK | S_DRIVER_OK);
        self.ready = true;
        self.gen += 1;
        self.res.clear();
        self.scanout = None;
        // The display and its modes
        let info = self.run(&[(cmd::get_display_info(), cmd::DISPLAY_INFO_LEN)])?;
        if let Some(d) = cmd::parse_display_info(&info[0]) {
            if let Some(&(_, w, h)) = d.first() {
                if w > 0 && h > 0 {
                    self.preferred = (w, h);
                }
            }
        }
        if self.features & cmd::F_EDID != 0 {
            if let Ok(e) = self.run(&[(cmd::get_edid(0), cmd::EDID_RESP_LEN)]) {
                self.edid = cmd::parse_edid_resp(&e[0]).unwrap_or_default();
            }
        }
        self.modes = cmd::mode_list(self.preferred, &self.edid, MAX_BUF, 8192);
        Ok(())
    }

    /// Ready to take commands: set up again after a reset.
    fn ensure(&mut self) -> Result<(), i64> {
        if self.ready && !self.lost() {
            return Ok(());
        }
        if self.ready {
            self.stats.resets_seen += 1;
        }
        self.ready = false;
        self.init()
    }

    fn notify(&self, q: u16) {
        let off = self.noff[q as usize] as usize * self.regs.mult as usize;
        // SAFETY: inside the mapped notification region
        unsafe { core::ptr::write_volatile(self.regs.notify.add(off) as *mut u16, q) };
    }

    /// Waits until queue `q` has used everything given to it.
    fn wait(&mut self, q: u16, n: usize) -> Result<(), i64> {
        let t0 = sys::uptime_ticks();
        let mut done = 0;
        let mut spins = 0u32;
        loop {
            let vq = if q == 0 { &mut self.ctrl } else { &mut self.cursor };
            while vq.take_used().is_some() {
                done += 1;
            }
            if done >= n {
                vq.batch_done();
                return Ok(());
            }
            if self.lost() {
                self.ready = false;
                return Err(EAGAIN);
            }
            if sys::uptime_ticks() > t0 + self.wait_ticks {
                println!("[gpu-driver] queue {}: {} of {} commands not answered in {} s", q, n - done, n, self.wait_ticks / 100);
                self.ready = false;
                return Err(ETIMEDOUT);
            }
            match self.irq {
                Some(line) if spins > 64 => {
                    let _ = sys::irq_wait(line, 1);
                }
                _ => {
                    spins += 1;
                    if spins > 2000 {
                        sys::sleep_ms(1);
                    } else {
                        sys::yield_now();
                    }
                }
            }
        }
    }

    fn slot(&self, i: usize) -> (*mut u8, u64) {
        let off = 2 * 4096 + i * SLOT;
        // SAFETY: inside the DMA memory
        (unsafe { self.dma.add(off) }, self.dma_dev + off as u64)
    }

    /// Runs control commands `cmds` (each with its answer's size) as one batch; the answers.
    fn run(&mut self, cmds: &[(Vec<u8>, usize)]) -> Result<Vec<Vec<u8>>, i64> {
        if cmds.len() > SLOTS || cmds.iter().any(|(c, r)| c.len() > RESP_OFF || *r > SLOT - RESP_OFF) {
            return Err(EINVAL);
        }
        for (i, (c, r)) in cmds.iter().enumerate() {
            let (p, dev) = self.slot(i);
            // SAFETY: the slot's command and answer parts
            unsafe {
                core::ptr::copy_nonoverlapping(c.as_ptr(), p, c.len());
                core::ptr::write_bytes(p.add(RESP_OFF), 0, *r);
            }
            self.ctrl.add(&[Buf { addr: dev, len: c.len() as u32, write: false }, Buf { addr: dev + RESP_OFF as u64, len: *r as u32, write: true }]).ok_or(EINVAL)?;
        }
        self.ctrl.publish();
        self.notify(0);
        let t0 = now_ns();
        self.wait(0, cmds.len())?;
        let dt = now_ns().saturating_sub(t0);
        self.stats.wait_ns_max = self.stats.wait_ns_max.max(dt);
        self.stats.batches += 1;
        let mut out = Vec::with_capacity(cmds.len());
        for (i, (_, r)) in cmds.iter().enumerate() {
            let (p, _) = self.slot(i);
            let mut v = alloc::vec![0u8; *r];
            // SAFETY: the slot's answer part
            unsafe { core::ptr::copy_nonoverlapping(p.add(RESP_OFF), v.as_mut_ptr(), *r) };
            out.push(v);
        }
        Ok(out)
    }

    /// Runs `cmds` and fails with the first error answer.
    fn run_ok(&mut self, cmds: &[(Vec<u8>, usize)]) -> Result<(), i64> {
        for a in self.run(cmds)? {
            let e = cmd::errno_of(cmd::resp_type(&a));
            if e != 0 {
                return Err(e);
            }
        }
        Ok(())
    }

    /// One cursor-queue command (no answer part).
    fn run_cursor(&mut self, c: Vec<u8>) -> Result<(), i64> {
        let (p, dev) = self.slot(SLOTS - 1);
        // SAFETY: the last slot (not used by a control batch at the same time: one thread)
        unsafe { core::ptr::copy_nonoverlapping(c.as_ptr(), p, c.len()) };
        self.cursor.add(&[Buf { addr: dev, len: c.len() as u32, write: false }]).ok_or(EINVAL)?;
        self.cursor.publish();
        self.notify(1);
        self.wait(1, 1)
    }

    fn create(&mut self, res: u32, w: u32, h: u32, format: u32, addr: u64) -> Result<(), i64> {
        if res == 0 || w == 0 || h == 0 || w > 16384 || h > 16384 || (format != cmd::FORMAT_B8G8R8X8 && format != cmd::FORMAT_B8G8R8A8) {
            return Err(EINVAL);
        }
        let len = w as u64 * 4 * h as u64;
        if len > u32::MAX as u64 {
            return Err(EINVAL);
        }
        self.run_ok(&[(cmd::resource_create_2d(res, format, w, h), cmd::HDR), (cmd::attach_backing(res, &[(addr, len as u32)]), cmd::HDR)])?;
        self.res.insert(res, (w, h));
        Ok(())
    }

    fn destroy(&mut self, res: u32) -> Result<(), i64> {
        if self.res.remove(&res).is_none() {
            return Err(ENOENT);
        }
        if self.scanout.is_some_and(|(r, _)| r == res) {
            self.scanout = None;
        }
        self.run_ok(&[(cmd::detach_backing(res), cmd::HDR), (cmd::resource_unref(res), cmd::HDR)])
    }

    fn present(&mut self, res: u32, x: u32, y: u32, w: u32, h: u32, damage: Rect) -> Result<(), i64> {
        if res == 0 {
            if self.scanout.take().is_some() {
                self.run_ok(&[(cmd::set_scanout(0, 0, &Rect::default()), cmd::HDR)])?;
            }
            return Ok(());
        }
        let &(rw, rh) = self.res.get(&res).ok_or(ENOENT)?;
        let scan = Rect::new(x, y, w, h);
        if scan.is_empty() || x as u64 + w as u64 > rw as u64 || y as u64 + h as u64 > rh as u64 {
            return Err(EINVAL);
        }
        let mut cmds = Vec::new();
        let changed = self.scanout != Some((res, scan));
        if changed {
            cmds.push((cmd::set_scanout(0, res, &scan), cmd::HDR));
        }
        // The damage, on the screen, then in the resource
        let d = if changed { Rect::new(0, 0, w, h) } else { damage.clip(&Rect::new(0, 0, w, h)) };
        if !d.is_empty() {
            let r = Rect::new(d.x + x, d.y + y, d.w, d.h);
            cmds.push((cmd::transfer_to_host_2d(res, &r, rw, 0), cmd::HDR));
            cmds.push((cmd::resource_flush(res, &r, 0), cmd::HDR));
        }
        if cmds.is_empty() {
            return Ok(());
        }
        let r = self.run_ok(&cmds);
        if r.is_ok() {
            self.scanout = Some((res, scan));
            self.stats.presents += 1;
        } else if changed {
            self.scanout = None;
        }
        r
    }

    fn cursor(&mut self, res: u32, x: i32, y: i32, hot: (u32, u32), changed: bool) -> Result<(), i64> {
        if res == 0 {
            return self.run_cursor(cmd::cursor(true, 0, x, y, 0, 0, 0));
        }
        let &(w, h) = self.res.get(&res).ok_or(ENOENT)?;
        if changed {
            self.run_ok(&[(cmd::transfer_to_host_2d(res, &Rect::new(0, 0, w, h), w, 0), cmd::HDR)])?;
        }
        self.run_cursor(cmd::cursor(changed, 0, x, y, res, hot.0, hot.1))
    }

    /// 3D: the staging memory, made once: display-server's handle to it and its device
    /// address.
    fn staging(&mut self) -> Result<(u32, u64), i64> {
        if self.staging.is_none() {
            let (obj, dev) = MemObj::dma(STAGING as u64)?;
            let p = obj.map(0, STAGING as u64, hydra_rt::mem::PROT_RW)?;
            self.staging = Some((obj, p, dev));
        }
        let (obj, _, dev) = self.staging.as_ref().ok_or(EIO)?;
        Ok((obj.share(ENDPOINT_DISPLAY_DEV)?, *dev))
    }

    /// 3D: runs the command at `off` (`len` bytes) of the staging memory, its answer at
    /// `resp` (`rlen` bytes). Only the 3D commands and those 3D resources need; the fenced
    /// ones are answered when the host has done the work. `(errno, answer type)`.
    fn cmd3d(&mut self, off: usize, len: usize, resp: usize, rlen: usize) -> Result<(i64, u32), i64> {
        let (_, p, dev) = self.staging.as_ref().map(|(o, p, d)| (o.handle(), *p, *d)).ok_or(EINVAL)?;
        let inside = |o: usize, l: usize| o.checked_add(l).is_some_and(|e| e <= STAGING);
        if len < cmd::HDR || rlen < cmd::HDR || !inside(off, len) || !inside(resp, rlen) || (off < resp + rlen && resp < off + len) {
            return Err(EINVAL);
        }
        // SAFETY: inside the staging memory (checked above)
        let ty = unsafe { core::ptr::read_volatile(p.add(off) as *const u32) };
        let fenced = matches!(ty, cmd::CMD_SUBMIT_3D | cmd::CMD_TRANSFER_TO_HOST_3D | cmd::CMD_TRANSFER_FROM_HOST_3D);
        let allowed = fenced
            || matches!(
                ty,
                cmd::CMD_CTX_CREATE
                    | cmd::CMD_CTX_DESTROY
                    | cmd::CMD_CTX_ATTACH_RESOURCE
                    | cmd::CMD_CTX_DETACH_RESOURCE
                    | cmd::CMD_RESOURCE_CREATE_3D
                    | cmd::CMD_RESOURCE_ATTACH_BACKING
                    | cmd::CMD_RESOURCE_DETACH_BACKING
                    | cmd::CMD_RESOURCE_UNREF
                    | cmd::CMD_GET_CAPSET_INFO
                    | cmd::CMD_GET_CAPSET
            );
        if !allowed || self.features & cmd::F_VIRGL == 0 {
            return Err(EINVAL);
        }
        // SAFETY: as above (flags at +4, fence id at +8)
        unsafe {
            if fenced {
                self.fence += 1;
                core::ptr::write_volatile(p.add(off + 4) as *mut u32, cmd::FLAG_FENCE);
                core::ptr::write_volatile(p.add(off + 8) as *mut u64, self.fence);
            } else {
                core::ptr::write_volatile(p.add(off + 4) as *mut u32, 0);
            }
            core::ptr::write_bytes(p.add(resp), 0, rlen);
        }
        self.ctrl.add(&[Buf { addr: dev + off as u64, len: len as u32, write: false }, Buf { addr: dev + resp as u64, len: rlen as u32, write: true }]).ok_or(EINVAL)?;
        self.ctrl.publish();
        self.notify(0);
        self.wait_ticks = WAIT_TICKS_3D;
        let r = self.wait(0, 1);
        self.wait_ticks = WAIT_TICKS;
        r?;
        self.stats.batches += 1;
        // SAFETY: the answer, inside the staging memory
        let rt = unsafe { core::ptr::read_volatile(p.add(resp) as *const u32) };
        Ok((cmd::errno_of(rt), rt))
    }

    fn reset(&mut self) {
        self.regs.w8(C_STATUS, 0);
        self.ready = false;
        self.res.clear();
        self.scanout = None;
    }
}

/// Nanoseconds for the statistics (the wall clock).
fn now_ns() -> u64 {
    let (s, ns) = sys::clock();
    s.wrapping_mul(1_000_000_000).wrapping_add(ns as u64)
}

fn reply(args: [u64; 4]) -> Message {
    Message::new(MSG_GPU_REPLY as u64, args)
}

fn main(args: &[&str]) {
    let (Some(common), Some(notify), Some(isr), Some(device)) = (arg(args, "common"), arg(args, "notify"), arg(args, "isr"), arg(args, "device")) else {
        println!("[gpu-driver] no adapter given (common=, notify=, isr=, device=)");
        return;
    };
    let _ = isr;
    let mult = arg(args, "mult").unwrap_or(0) as u32;
    let map = |p: u64| match map_regs(p) {
        Ok(a) => Some(a),
        Err(e) => {
            println!("[gpu-driver] cannot map registers at {:#x}: error {}", p, e);
            None
        }
    };
    let (Some(c), Some(n), Some(d)) = (map(common), map(notify), map(device)) else { return };
    let regs = Regs { common: c, notify: n, mult, device: d };
    // MSI-X: vector 0 of the table, the message the kernel chose
    let mut irq = None;
    if let (Some(line), Some(spec)) = (arg(args, "irq"), args.iter().find_map(|a| a.strip_prefix("msix="))) {
        let parts: Vec<u64> = spec.split(':').filter_map(|p| u64::from_str_radix(p.trim_start_matches("0x"), 16).ok()).collect();
        if let [table, addr, data] = parts[..] {
            if let Some(t) = map(table) {
                // SAFETY: the table's first entry, in the granted page
                unsafe {
                    core::ptr::write_volatile(t as *mut u32, addr as u32);
                    core::ptr::write_volatile(t.add(4) as *mut u32, 0);
                    core::ptr::write_volatile(t.add(8) as *mut u32, data as u32);
                    core::ptr::write_volatile(t.add(12) as *mut u32, 0);
                }
                match sys::irq_register(line as u8) {
                    Ok(()) => irq = Some(line as u8),
                    Err(e) => println!("[gpu-driver] cannot take interrupt line {}: error {}; polling", line, e),
                }
            }
        }
    }
    let (dma, dma_dev) = match sys::dma_alloc(DMA_LEN) {
        Ok(m) => m,
        Err(e) => {
            println!("[gpu-driver] no DMA memory: error {}", e);
            return;
        }
    };
    // SAFETY: the first two pages of our DMA memory, one queue each
    let (ctrl, cursor) = unsafe { (Vq::new(CTRL_QSIZE, dma, dma_dev), Vq::new(CURSOR_QSIZE, dma.add(4096), dma_dev + 4096)) };
    let mut gpu = Gpu {
        regs,
        irq,
        dma,
        dma_dev,
        ctrl,
        cursor,
        noff: [0; 2],
        ready: false,
        gen: sys::getpid() << 40 ^ sys::uptime_ticks() << 8,
        features: 0,
        preferred: (1280, 800),
        edid: Vec::new(),
        modes: Vec::new(),
        res: BTreeMap::new(),
        scanout: None,
        stats: Stats::default(),
        staging: None,
        fence: 0,
        wait_ticks: WAIT_TICKS,
    };
    if let Err(e) = gpu.init() {
        println!("[gpu-driver] the adapter did not start: error {}", e);
        gpu.reset();
        return;
    }
    // Nothing shows yet: the VGA side (the console, the boot logo) until display-server's
    // first picture; the setup above changed no scanout
    let scanouts = gpu.regs.dev32(8);
    let capsets = gpu.regs.dev32(12);
    println!(
        "[gpu-driver] virtio-gpu {}: features {:#x} ({}{}{}), {} scanout(s), {} capset(s), display {}x{}, {} modes, EDID {} bytes, {}",
        args.iter().find_map(|a| a.strip_prefix("dev=")).unwrap_or("?"),
        gpu.features,
        if gpu.features & cmd::F_VIRGL != 0 { "virgl " } else { "2D " },
        if gpu.features & cmd::F_EDID != 0 { "EDID " } else { "" },
        if gpu.features & cmd::F_ACCESS_PLATFORM != 0 { "IOMMU" } else { "" },
        scanouts,
        capsets,
        gpu.preferred.0,
        gpu.preferred.1,
        gpu.modes.len(),
        gpu.edid.len(),
        if irq.is_some() { "MSI-X" } else { "polled" }
    );
    // Reset again: the VGA side shows until a session's first picture (a set-up virtio
    // side does not show anything, but a reset device is the console's known state)
    gpu.reset();
    let mut server = match Server::register(ENDPOINT_GPU_DEV) {
        Ok(s) => s,
        Err(e) => {
            println!("[gpu-driver] cannot register on endpoint {:#x}: error {}", ENDPOINT_GPU_DEV, e);
            return;
        }
    };
    // w26-p: the sleep (no command is sent while asleep: no DMA; restarted after S3)
    let mut power = sys::PowerGate::default();
    server.serve(|_, msg| match power.before(msg, "gpu-driver", MSG_GPU_REPLY, || 0) {
        Some(r) => r,
        None => handle(&mut gpu, msg),
    })
}

fn handle(gpu: &mut Gpu, msg: &Message) -> Message {
    let a = msg.args;
    let label = msg.label as u32;
    if label == MSG_GPU_RESET {
        gpu.reset();
        return reply([0, 0, 0, gpu.gen]);
    }
    if label == MSG_GPU_STAGING {
        return match gpu.staging() {
            Ok((h, dev)) => reply([0, h as u64, dev, gpu.gen]),
            Err(e) => reply([e as u64, 0, 0, gpu.gen]),
        };
    }
    if label == MSG_GPU_ALLOC {
        // No device access: the memory only
        return match alloc_buf(a[0]) {
            Ok((h, dev)) => reply([0, h as u64, dev, gpu.gen]),
            Err(e) => reply([e as u64, 0, 0, gpu.gen]),
        };
    }
    if let Err(e) = gpu.ensure() {
        return reply([e as u64, 0, 0, gpu.gen]);
    }
    let r: Result<[u64; 2], i64> = match label {
        MSG_GPU_INFO => {
            let capsets = if gpu.features & cmd::F_VIRGL != 0 { gpu.regs.dev32(12) as u64 & 0xFF } else { 0 };
            let flags = (gpu.features & cmd::F_VIRGL != 0) as u64 * GPU_F_VIRGL | (!gpu.edid.is_empty()) as u64 * GPU_F_EDID | (gpu.modes.len() as u64 & 0xFF) << 8 | capsets << 16;
            Ok([flags, (gpu.preferred.0 as u64) << 32 | gpu.preferred.1 as u64])
        }
        MSG_GPU_MODE => match gpu.modes.get(a[0] as usize) {
            Some(m) => Ok([(m.w as u64) << 32 | m.h as u64, m.mhz as u64]),
            None => Err(ENOENT),
        },
        MSG_GPU_EDID => {
            let off = a[0] as usize;
            let mut b = [0u8; 16];
            if off < gpu.edid.len() {
                let n = (gpu.edid.len() - off).min(16);
                b[..n].copy_from_slice(&gpu.edid[off..off + n]);
            }
            return reply([0, gpu.edid.len() as u64, u64::from_le_bytes(b[..8].try_into().unwrap()), u64::from_le_bytes(b[8..].try_into().unwrap())]);
        }
        MSG_GPU_RES_CREATE => gpu.create(a[0] as u32, (a[1] >> 32) as u32, a[1] as u32, a[2] as u32, a[3]).map(|()| [0, 0]),
        MSG_GPU_RES_DESTROY => gpu.destroy(a[0] as u32).map(|()| [0, 0]),
        MSG_GPU_PRESENT => gpu.present(a[0] as u32, (a[1] >> 32) as u32, a[1] as u32, (a[2] >> 32) as u32, a[2] as u32, cmd::unpack_damage(a[3])).map(|()| [0, 0]),
        MSG_GPU_CMD => gpu.cmd3d(a[0] as usize, a[1] as usize, a[2] as usize, a[3] as usize).map(|(e, t)| [e as u64, t as u64]),
        MSG_GPU_CURSOR => gpu.cursor(a[0] as u32, (a[1] >> 32) as i32, a[1] as u32 as i32, ((a[2] >> 32) as u32, a[2] as u32), a[3] & 1 != 0).map(|()| [0, 0]),
        _ => Err(EINVAL),
    };
    match r {
        Ok([x, y]) => reply([0, x, y, gpu.gen]),
        Err(e) => reply([e as u64, 0, 0, gpu.gen]),
    }
}

/// New buffer memory of `size` bytes for display-server: contiguous DMA memory in our
/// domain, shared with it; its handle there and the device address. Our own handle goes
/// (display-server's handle and the programs' mappings keep the memory).
fn alloc_buf(size: u64) -> Result<(u32, u64), i64> {
    if size == 0 || size > MAX_BUF {
        return Err(EINVAL);
    }
    let (obj, dev): (MemObj, u64) = MemObj::dma(size)?;
    let h = obj.share(ENDPOINT_DISPLAY_DEV)?;
    Ok((h, dev))
}
