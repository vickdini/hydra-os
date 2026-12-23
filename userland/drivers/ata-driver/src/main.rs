//! # Hydra ATA disk driver
//!
//! Drives the primary master IDE/ATA disk from Ring 3, in an address space of its own:
//! port I/O for commands and polled PIO transfers, bus-master DMA through a bounce buffer
//! when the controller supports it. Interrupts stay off (nIEN): completion is polled.
//!
//! The supervisor starts it with the controller's ports: `io=<base> ctrl=<port>` and,
//! when the PCI IDE controller can bus-master, `bm=<base>` (the kernel enumerates PCI and
//! enables bus mastering).
//!
//! Requests on [`ENDPOINT_BLOCK_DEV`] (blocks are 4 KiB; data is in the service window at
//! byte offset `args[2]`):
//! - `MSG_BLOCK_READ [block, count, offset]`, `MSG_BLOCK_WRITE [block, count, offset]`;
//! - `MSG_BLOCK_READV [runs]`: up to 32 runs `[block, count, offset]` from the table at
//!   `BLOCK_READV_TABLE` in the window, read one after the other (IDE has no command
//!   queueing; the caller still saves a request per run);
//! - `MSG_BLOCK_FLUSH`: flush the disk's write cache;
//! - `MSG_BLOCK_GET_SIZE`: reply `[0, blocks, lba48, dma]`, the model (40 bytes) in the window.
//!
//! Replies are `MSG_BLOCK_REPLY [status (0 or -errno), blocks transferred]`.

#![no_std]
#![no_main]

extern crate alloc;

use hydra_rt::port::{inb, inw, outb, outl, outw};
use hydra_rt::protocol::{
    BLOCK_READV_MAX, BLOCK_READV_TABLE, ENDPOINT_BLOCK_DEV, MSG_BLOCK_FLUSH, MSG_BLOCK_GET_SIZE, MSG_BLOCK_READ, MSG_BLOCK_READV,
    MSG_BLOCK_REPLY, MSG_BLOCK_WRITE,
};
use hydra_rt::{println, sys, Message, Server, WINDOW_SIZE};
use hydra_rt::protocol::{MSG_POWER_REPLY, MSG_POWER_RESUME, MSG_POWER_SUSPEND}; // w26-p

#[path = "../../ahci-driver/src/iostat.rs"]
mod iostat;

hydra_rt::entry!(main);

const SECTOR: usize = 512;
const BLOCK: usize = 4096;
const SECTORS_PER_BLOCK: u64 = (BLOCK / SECTOR) as u64;
/// Blocks per ATA command: the 28-bit commands' sector count register holds up to 255
/// sectors; the 48-bit ones take 16 bits, and a command is then a whole window run.
const MAX_RUN: usize = 31;
const MAX_RUN_LBA48: usize = 64;

const CMD_READ_SECTORS: u8 = 0x20;
const CMD_READ_SECTORS_EXT: u8 = 0x24;
const CMD_WRITE_SECTORS: u8 = 0x30;
const CMD_WRITE_SECTORS_EXT: u8 = 0x34;
const CMD_READ_DMA: u8 = 0xC8;
const CMD_READ_DMA_EXT: u8 = 0x25;
const CMD_WRITE_DMA: u8 = 0xCA;
const CMD_WRITE_DMA_EXT: u8 = 0x35;
const CMD_CACHE_FLUSH: u8 = 0xE7;
const CMD_CACHE_FLUSH_EXT: u8 = 0xEA;
const CMD_IDENTIFY: u8 = 0xEC;

const STATUS_ERR: u8 = 0x01;
const STATUS_DRQ: u8 = 0x08;
const STATUS_DF: u8 = 0x20;
const STATUS_BSY: u8 = 0x80;

const BM_COMMAND: u16 = 0;
const BM_STATUS: u16 = 2;
const BM_PRDT: u16 = 4;
const BM_CMD_START: u8 = 0x01;
const BM_CMD_TO_MEMORY: u8 = 0x08;
const BM_STATUS_ACTIVE: u8 = 0x01;
const BM_STATUS_ERROR: u8 = 0x02;
const BM_STATUS_IRQ: u8 = 0x04;

/// Pages in the DMA bounce buffer: one command of [`MAX_RUN_LBA48`] blocks fits.
const DMA_PAGES: usize = 64;

const EIO: i64 = -5;
const EINVAL: i64 = -22;

/// Polls a condition with a time limit (30 s), checking the clock only now and then.
struct Deadline {
    polls: u64,
    end: u64,
}

impl Deadline {
    /// Creates a new deadline timer instance.
    ///
    /// # Returns
    /// Newly initialized [`Deadline`] structure.
    fn new() -> Self {
        Self { polls: 0, end: 0 }
    }

    /// Checks whether the deadline timeout (30 seconds) has expired.
    ///
    /// # Returns
    /// `true` if deadline has passed, `false` otherwise.
    fn expired(&mut self) -> bool {
        self.polls += 1;
        if self.polls % 4096 != 0 {
            return false;
        }
        let now = sys::uptime_ticks();
        if self.end == 0 {
            self.end = now + 3000;
        }
        now >= self.end
    }
}

/// Task-file registers of one channel.
///
/// Every port access is slow in a virtual machine (a VM exit; inside WSL2's nested KVM
/// tens of microseconds), so a command writes only the registers that change.
struct Ports {
    io: u16,
    ctrl: u16,
    /// The slave drive of the channel (drive select bit 4).
    slave: bool,
    /// The drive/head register's value since the last write (0xFF: unknown).
    selected: core::cell::Cell<u8>,
}

impl Ports {
    /// Delays execution by at least 400 nanoseconds by reading the control port 4 times.
    fn delay_400ns(&self) {
        for _ in 0..4 {
            inb(self.ctrl);
        }
    }

    /// Issues an ATA software reset to the channel and waits for BSY to clear.
    fn soft_reset(&self) {
        self.selected.set(0xFF);
        outb(self.ctrl, 0x04 | 0x02); // SRST, interrupts off
        self.delay_400ns();
        outb(self.ctrl, 0x02);
        for _ in 0..10 {
            self.delay_400ns();
        }
        let _ = self.wait_not_busy();
    }

    /// Polls the status register until the BSY bit clears or deadline expires.
    ///
    /// # Returns
    /// Final status register byte on success.
    ///
    /// # Errors
    /// Static error string if timeout occurs.
    fn wait_not_busy(&self) -> Result<u8, &'static str> {
        let mut d = Deadline::new();
        while !d.expired() {
            let s = inb(self.ctrl);
            if s & STATUS_BSY == 0 {
                return Ok(s);
            }
            core::hint::spin_loop();
        }
        Err("timeout waiting for BSY to clear")
    }

    /// Polls the status register until DRQ is set and BSY is clear.
    ///
    /// # Returns
    /// `Ok(())` on success.
    ///
    /// # Errors
    /// Static error string if timeout or device fault occurs.
    fn wait_data_ready(&self) -> Result<(), &'static str> {
        let mut d = Deadline::new();
        while !d.expired() {
            let s = inb(self.ctrl);
            if s & STATUS_ERR != 0 {
                return Err("device error");
            }
            if s & STATUS_DF != 0 {
                return Err("device fault");
            }
            if s & STATUS_BSY == 0 && s & STATUS_DRQ != 0 {
                return Ok(());
            }
            core::hint::spin_loop();
        }
        Err("timeout waiting for DRQ")
    }

    /// Selects the drive and loads the address and count registers for a command.
    ///
    /// # Arguments
    /// * `lba` - Logical block address.
    /// * `count` - Sector count.
    /// * `lba48` - Whether to issue 48-bit LBA command registers.
    fn setup(&self, lba: u64, count: u16, lba48: bool) {
        let select = if lba48 { 0x40 } else { 0xE0 | ((lba >> 24) & 0x0F) as u8 } | if self.slave { 0x10 } else { 0 };
        if self.selected.get() != select {
            outb(self.io + 6, select);
            self.delay_400ns();
            self.selected.set(select);
        }
        if lba48 {
            outb(self.io + 2, (count >> 8) as u8);
            outb(self.io + 3, (lba >> 24) as u8);
            outb(self.io + 4, (lba >> 32) as u8);
            outb(self.io + 5, (lba >> 40) as u8);
        } else {
            outb(self.io + 1, 0);
        }
        outb(self.io + 2, count as u8);
        outb(self.io + 3, lba as u8);
        outb(self.io + 4, (lba >> 8) as u8);
        outb(self.io + 5, (lba >> 16) as u8);
    }
}

/// Bus-master DMA engine of the channel, with its PRD table and bounce buffer.
struct BusMaster {
    base: u16,
    prdt: *mut u32,
    prdt_phys: u64,
    buf: *mut u8,
    buf_phys: u64,
    /// Whether the controller holds the PRD table's address and its command and status
    /// registers are clear (as each successful transfer leaves them).
    primed: bool,
}

impl BusMaster {
    /// Initializes the bus-master DMA controller and allocates PRDT/buffer memory.
    ///
    /// # Arguments
    /// * `base` - Bus-master I/O base port.
    ///
    /// # Returns
    /// `Some(BusMaster)` on success, `None` if allocation fails or exceeds 32-bit physical limit.
    fn new(base: u16) -> Option<Self> {
        let (mem, phys) = sys::dma_alloc((DMA_PAGES + 1) * 4096).ok()?;
        if phys + ((DMA_PAGES as u64 + 1) * 4096) > 0x1_0000_0000 {
            return None; // PRD entries hold 32-bit addresses
        }
        Some(Self { base, prdt: mem as *mut u32, prdt_phys: phys, buf: unsafe { mem.add(4096) }, buf_phys: phys + 4096, primed: false })
    }

    /// Describes `bytes` of the bounce buffer, one entry per page (none crosses 64 KiB).
    ///
    /// # Arguments
    /// * `bytes` - Total transfer size in bytes.
    fn build_prdt(&self, bytes: usize) {
        let pages = (bytes + 4095) / 4096;
        for i in 0..pages {
            let len = (bytes - i * 4096).min(4096) as u32;
            let last = if i + 1 == pages { 0x8000_0000u32 } else { 0 };
            unsafe {
                core::ptr::write_volatile(self.prdt.add(i * 2), (self.buf_phys + (i * 4096) as u64) as u32);
                core::ptr::write_volatile(self.prdt.add(i * 2 + 1), len | last);
            }
        }
    }
}

/// The disk.
struct Disk {
    ports: Ports,
    model: [u8; 40],
    sectors: u64,
    lba48: bool,
    dma: Option<BusMaster>,
    dma_failures: u32,
    /// The channel's interrupt line, when this driver receives it: a DMA transfer then
    /// waits for the completion interrupt instead of polling the status register.
    irq: Option<u8>,
    /// Whether the device's interrupt is enabled (nIEN clear). Left on between DMA
    /// transfers; port I/O polls, and the interrupts it raises only make a later DMA wait
    /// look at the status once more.
    ints_on: bool,
}

impl Disk {
    /// Identifies the drive `ports` select; `None` if there is no ATA disk there.
    ///
    /// # Arguments
    /// * `ports` - Channel task-file port registers.
    ///
    /// # Returns
    /// `Some(Disk)` if an ATA hard drive is detected, or `None`.
    fn probe(ports: Ports) -> Option<Self> {
        outb(ports.ctrl, 0x02); // interrupts off
        outb(ports.io + 6, if ports.slave { 0xB0 } else { 0xA0 });
        ports.delay_400ns();
        for r in 2..6 {
            outb(ports.io + r, 0);
        }
        outb(ports.io + 7, CMD_IDENTIFY);
        ports.delay_400ns();
        let status = inb(ports.io + 7);
        if status == 0 || status == 0xFF || ports.wait_not_busy().is_err() {
            return None;
        }
        let (mid, high) = (inb(ports.io + 4), inb(ports.io + 5));
        if (mid == 0x14 && high == 0xEB) || (mid == 0x69 && high == 0x96) {
            return None; // ATAPI (optical) device
        }
        ports.wait_data_ready().ok()?;
        let mut id = [0u16; 256];
        for w in id.iter_mut() {
            *w = inw(ports.io);
        }
        let mut model = [b' '; 40];
        for (i, w) in id[27..47].iter().enumerate() {
            model[i * 2] = (*w >> 8) as u8;
            model[i * 2 + 1] = *w as u8;
        }
        let lba48 = id[83] & (1 << 10) != 0;
        let sectors = if lba48 {
            id[100] as u64 | (id[101] as u64) << 16 | (id[102] as u64) << 32 | (id[103] as u64) << 48
        } else {
            id[60] as u64 | (id[61] as u64) << 16
        };
        (sectors != 0).then_some(Self { ports, model, sectors, lba48, dma: None, dma_failures: 0, irq: None, ints_on: false })
    }

    /// Returns the drive model string trimmed of trailing spaces.
    ///
    /// # Returns
    /// Drive model name as a string slice.
    fn model_str(&self) -> &str {
        let len = self.model.iter().rposition(|&b| b != b' ' && b != 0).map_or(0, |i| i + 1);
        core::str::from_utf8(&self.model[..len]).unwrap_or("ATA disk")
    }

    /// Determines whether 48-bit LBA addressing must be used for `lba`.
    ///
    /// # Arguments
    /// * `lba` - Logical block address.
    ///
    /// # Returns
    /// `true` if 48-bit commands should be issued, `false` for 28-bit.
    fn use_lba48(&self, lba: u64) -> bool {
        !(lba < 0x1000_0000 && !self.lba48)
    }

    /// Moves `count` sectors at `lba` by DMA.
    ///
    /// # Arguments
    /// * `lba` - Logical block address.
    /// * `count` - Number of sectors to transfer.
    /// * `data` - Sector data buffer.
    /// * `write` - `true` for write, `false` for read.
    ///
    /// # Returns
    /// `Ok(())` on success.
    ///
    /// # Errors
    /// Static error string on DMA or device fault.
    fn dma_transfer(&mut self, lba: u64, count: u16, data: &mut [u8], write: bool) -> Result<(), &'static str> {
        let lba48 = self.use_lba48(lba);
        let wants_ints = self.irq.is_some();
        let bm = self.dma.as_mut().ok_or("no DMA")?;
        let bytes = count as usize * SECTOR;
        if write {
            unsafe { core::ptr::copy_nonoverlapping(data.as_ptr(), bm.buf, bytes) };
        }
        bm.build_prdt(bytes);
        // After a successful transfer the engine is stopped, its status clear, the PRD
        // table's address loaded and the drive not busy: only a first or failed one sets
        // them up again
        if !bm.primed {
            outb(bm.base + BM_COMMAND, 0);
            outb(bm.base + BM_STATUS, BM_STATUS_ERROR | BM_STATUS_IRQ);
            outl(bm.base + BM_PRDT, bm.prdt_phys as u32);
            self.ports.wait_not_busy()?;
        }
        bm.primed = false;
        let (base, direction) = (bm.base, if write { 0 } else { BM_CMD_TO_MEMORY });
        outb(base + BM_COMMAND, direction);
        self.ports.setup(lba, count, lba48);
        let cmd = match (write, lba48) {
            (false, false) => CMD_READ_DMA,
            (false, true) => CMD_READ_DMA_EXT,
            (true, false) => CMD_WRITE_DMA,
            (true, true) => CMD_WRITE_DMA_EXT,
        };
        // The completion interrupt, when waited for (nIEN clear); it stays on
        if self.ints_on != wants_ints {
            outb(self.ports.ctrl, if wants_ints { 0x00 } else { 0x02 });
            self.ints_on = wants_ints;
        }
        outb(self.ports.io + 7, cmd);
        outb(base + BM_COMMAND, direction | BM_CMD_START);
        let mut d = Deadline::new();
        let result = loop {
            let st = inb(base + BM_STATUS);
            if st & BM_STATUS_ERROR != 0 {
                break Err("DMA transfer error");
            }
            if st & BM_STATUS_ACTIVE == 0 || st & BM_STATUS_IRQ != 0 {
                break Ok(());
            }
            if d.expired() {
                break Err("DMA transfer timed out");
            }
            match self.irq {
                // Up to 20 ms, then the status is checked again (an interrupt counted
                // for an earlier transfer returns at once)
                Some(irq) => {
                    let _ = sys::irq_wait(irq, 2);
                }
                None => core::hint::spin_loop(),
            }
        };
        outb(base + BM_COMMAND, 0);
        let status = self.ports.wait_not_busy()?;
        outb(base + BM_STATUS, BM_STATUS_ERROR | BM_STATUS_IRQ);
        result?;
        if status & (STATUS_ERR | STATUS_DF) != 0 {
            return Err("device error after DMA");
        }
        let bm = self.dma.as_mut().ok_or("no DMA")?;
        bm.primed = true;
        if !write {
            unsafe { core::ptr::copy_nonoverlapping(bm.buf, data.as_mut_ptr(), bytes) };
        }
        Ok(())
    }

    /// Moves `count` sectors at `lba` with port I/O.
    ///
    /// # Arguments
    /// * `lba` - Logical block address.
    /// * `count` - Number of sectors to transfer.
    /// * `data` - Sector data buffer.
    /// * `write` - `true` for write, `false` for read.
    ///
    /// # Returns
    /// `Ok(())` on success.
    ///
    /// # Errors
    /// Static error string on timeout or device fault.
    fn pio_transfer(&mut self, lba: u64, count: u16, data: &mut [u8], write: bool) -> Result<(), &'static str> {
        self.ports.wait_not_busy()?;
        let lba48 = self.use_lba48(lba);
        self.ports.setup(lba, count, lba48);
        let cmd = match (write, lba48) {
            (false, false) => CMD_READ_SECTORS,
            (false, true) => CMD_READ_SECTORS_EXT,
            (true, false) => CMD_WRITE_SECTORS,
            (true, true) => CMD_WRITE_SECTORS_EXT,
        };
        outb(self.ports.io + 7, cmd);
        for sector in data[..count as usize * SECTOR].chunks_mut(SECTOR) {
            self.ports.wait_data_ready()?;
            for word in sector.chunks_mut(2) {
                if write {
                    outw(self.ports.io, word[0] as u16 | (word[1] as u16) << 8);
                } else {
                    let w = inw(self.ports.io);
                    word[0] = w as u8;
                    word[1] = (w >> 8) as u8;
                }
            }
            self.ports.delay_400ns();
        }
        if write {
            self.ports.wait_not_busy()?;
        }
        Ok(())
    }

    /// One command: DMA if available (port I/O after a DMA failure, and from then on
    /// after repeated ones), retried once after a reset.
    ///
    /// # Arguments
    /// * `lba` - Logical block address.
    /// * `count` - Number of sectors to transfer.
    /// * `data` - Sector data buffer.
    /// * `write` - `true` for write, `false` for read.
    ///
    /// # Returns
    /// `Ok(())` on success.
    ///
    /// # Errors
    /// Static error string on persistent failure.
    fn transfer(&mut self, lba: u64, count: u16, data: &mut [u8], write: bool) -> Result<(), &'static str> {
        if lba + count as u64 > self.sectors {
            return Err("past the end of the disk");
        }
        if self.dma.is_some() {
            match self.dma_transfer(lba, count, data, write) {
                Ok(()) => return Ok(()),
                Err(e) => {
                    self.ports.soft_reset();
                    self.ints_on = false;
                    self.dma_failures += 1;
                    println!("[ata-driver] DMA failed ({}); retrying with port I/O", e);
                    if self.dma_failures >= 3 {
                        println!("[ata-driver] DMA failing repeatedly; using port I/O");
                        self.dma = None;
                    }
                }
            }
        }
        self.pio_transfer(lba, count, data, write).or_else(|_| {
            self.ports.soft_reset();
            self.ints_on = false;
            self.pio_transfer(lba, count, data, write)
        })
    }

    /// Flushes write cache to disk media.
    ///
    /// # Returns
    /// `Ok(())` on success.
    ///
    /// # Errors
    /// Static error string on flush failure.
    fn flush(&mut self) -> Result<(), &'static str> {
        let once = |p: &Ports, ext: bool| -> Result<(), &'static str> {
            p.wait_not_busy()?;
            outb(p.io + 7, if ext { CMD_CACHE_FLUSH_EXT } else { CMD_CACHE_FLUSH });
            p.delay_400ns();
            p.wait_not_busy().map(|_| ())
        };
        once(&self.ports, self.lba48).or_else(|_| {
            self.ports.soft_reset();
            self.ints_on = false;
            once(&self.ports, self.lba48)
        })
    }

    /// Reads or writes `count` 4 KiB blocks at `block` to or from `data`.
    ///
    /// # Arguments
    /// * `block` - 4 KiB block index.
    /// * `count` - Number of 4 KiB blocks.
    /// * `data` - Block data buffer.
    /// * `write` - `true` for write, `false` for read.
    ///
    /// # Returns
    /// `Ok(())` on success.
    ///
    /// # Errors
    /// Static error string on transfer failure.
    fn blocks(&mut self, block: u64, count: usize, data: &mut [u8], write: bool) -> Result<(), &'static str> {
        let run = if self.lba48 { MAX_RUN_LBA48 } else { MAX_RUN };
        for (i, chunk) in data[..count * BLOCK].chunks_mut(run * BLOCK).enumerate() {
            let lba = (block + (i * run) as u64) * SECTORS_PER_BLOCK;
            self.transfer(lba, (chunk.len() / SECTOR) as u16, chunk, write)?;
        }
        Ok(())
    }
}

/// Constructs a block service reply message.
///
/// # Arguments
/// * `status` - Status code (0 for success or negative error code).
/// * `value` - Return value (e.g. transferred count).
///
/// # Returns
/// Constructed [`Message`].
fn reply(status: i64, value: u64) -> Message {
    Message::new(MSG_BLOCK_REPLY as u64, [status as u64, value, 0, 0])
}

/// Value of a `key=<number>` argument (decimal or `0x` hex).
///
/// # Arguments
/// * `args` - Program argument list.
/// * `key` - Argument key name.
///
/// # Returns
/// Parsed integer value if found, or `None`.
fn arg(args: &[&str], key: &str) -> Option<u64> {
    let v = args.iter().find_map(|a| a.strip_prefix(key)?.strip_prefix('='))?;
    match v.strip_prefix("0x") {
        Some(h) => u64::from_str_radix(h, 16).ok(),
        None => v.parse().ok(),
    }
}

/// The driver's disks, for the unit logic shared with the other block drivers.
struct Set(alloc::vec::Vec<Disk>, usize);

impl hydra_rt::blockunits::DiskSet for Set {
    fn count(&self) -> usize {
        self.0.len()
    }
    fn blocks(&self, disk: usize) -> u64 {
        self.0[disk].sectors / SECTORS_PER_BLOCK
    }
    fn read(&mut self, disk: usize, block: u64, buf: &mut [u8]) -> Result<(), &'static str> {
        let count = buf.len() / BLOCK;
        self.switch(disk).blocks(block, count, buf, false)
    }
}

impl Set {
    /// Disk `d`. When another drive was used before (it may share the channel), the
    /// channel's drive select, DMA engine and interrupt enable are set up again.
    fn switch(&mut self, d: usize) -> &mut Disk {
        if self.1 != d {
            let disk = &mut self.0[d];
            disk.ports.selected.set(0xFF);
            disk.ints_on = false;
            outb(disk.ports.ctrl, 0x02);
            if let Some(bm) = disk.dma.as_mut() {
                bm.primed = false;
            }
            self.1 = d;
        }
        &mut self.0[d]
    }
}

/// Driver entry point: probes both IDE channels (master and slave each), registers the
/// service and serves block requests (units: see `hydra_rt::blockunits`).
///
/// # Arguments
/// * `args` - Command-line argument strings.
fn main(args: &[&str]) {
    if let Err(e) = sys::iopl() {
        println!("[ata-driver] no I/O port access: error {}", e);
        return;
    }
    let io = arg(args, "io").unwrap_or(0x1F0) as u16;
    let ctrl = arg(args, "ctrl").unwrap_or(0x3F6) as u16;
    let bm = arg(args, "bm").map(|b| b as u16);
    // The given channel, then the other legacy one (secondary: 0x170/0x376, bus master + 8)
    let mut channels = alloc::vec![(io, ctrl, bm)];
    if io == 0x1F0 && arg(args, "one_channel").is_none() {
        channels.push((0x170, 0x376, bm.map(|b| b + 8)));
    }
    let mut disks = alloc::vec::Vec::new();
    for (io, ctrl, bm) in channels {
        for slave in [false, true] {
            let Some(mut disk) = Disk::probe(Ports { io, ctrl, slave, selected: core::cell::Cell::new(0xFF) }) else {
                continue;
            };
            disk.dma = bm.and_then(BusMaster::new);
            // The channel's interrupt (14: primary, 15: secondary) for DMA completions
            let irq = if io == 0x170 { 15 } else { 14 };
            if disk.dma.is_some() && (disks.iter().any(|d: &Disk| d.irq == Some(irq)) || sys::irq_register(irq).is_ok()) {
                disk.irq = Some(irq);
            }
            println!(
                "[ata-driver] disk {} ({:#x} {}): '{}': {} MiB, LBA{}, {}",
                disks.len(),
                io,
                if slave { "slave" } else { "master" },
                disk.model_str(),
                disk.sectors * SECTOR as u64 / (1024 * 1024),
                if disk.lba48 { 48 } else { 28 },
                match (disk.dma.is_some(), disk.irq.is_some()) {
                    (true, true) => "bus-master DMA, interrupt-driven",
                    (true, false) => "bus-master DMA, polled",
                    _ => "port I/O",
                }
            );
            disks.push(disk);
        }
    }
    if disks.is_empty() {
        println!("[ata-driver] no ATA disk at {:#x}", io);
        return;
    }
    let mut set = Set(disks, usize::MAX);
    let units = hydra_rt::blockunits::Units::choose(args, &mut set, "ata-driver");
    let mut server = match Server::register(ENDPOINT_BLOCK_DEV) {
        Ok(s) => s,
        Err(e) => {
            println!("[ata-driver] cannot register on endpoint {:#x}: error {}", ENDPOINT_BLOCK_DEV, e);
            return;
        }
    };
    let mut stats = iostat::IoStats::new("ata-driver");
    let mut asleep = false; // w26-p
    server.serve(|srv, msg| {
    if let Some(r) = power_msg(&mut asleep, &mut set, &msg) {
        return r; // w26-p
    }
    match msg.label as u32 {
        MSG_BLOCK_READ | MSG_BLOCK_WRITE => {
            let (block, count, offset) = (msg.args[0], msg.args[1] as usize, msg.args[2] as usize);
            let write = msg.label as u32 == MSG_BLOCK_WRITE;
            if count == 0 || offset % BLOCK != 0 || offset + count * BLOCK > WINDOW_SIZE {
                return reply(EINVAL, 0);
            }
            let (d, at) = match units.map(msg.args[3], block, count as u64, write, &set) {
                Ok(m) => m,
                Err(e) => return reply(e, 0),
            };
            let t = stats.start();
            let result = set.switch(d).blocks(at, count, &mut srv.window()[offset..], write);
            stats.done(t, (count * BLOCK) as u64, write);
            match result {
                Ok(()) => reply(0, count as u64),
                Err(e) => {
                    println!("[ata-driver] {} of {} blocks at {} (disk {}) failed: {}", if write { "write" } else { "read" }, count, at, d, e);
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
            let mut disk = 0;
            for (i, r) in runs[..n].iter_mut().enumerate() {
                for (k, v) in r.iter_mut().enumerate() {
                    let at = BLOCK_READV_TABLE + (i * 3 + k) * 8;
                    *v = u64::from_le_bytes(window[at..at + 8].try_into().unwrap());
                }
                let (block, count, offset) = (r[0], r[1] as usize, r[2] as usize);
                if count == 0 || offset % BLOCK != 0 || offset + count * BLOCK > BLOCK_READV_TABLE {
                    return reply(EINVAL, 0);
                }
                match units.map(msg.args[1], block, count as u64, false, &set) {
                    Ok((d, at)) => {
                        disk = d;
                        r[0] = at;
                    }
                    Err(e) => return reply(e, 0),
                }
                total += count as u64;
            }
            let t = stats.start();
            let mut result = Ok(());
            let dk = set.switch(disk);
            for r in &runs[..n] {
                result = dk.blocks(r[0], r[1] as usize, &mut window[r[2] as usize..], false);
                if result.is_err() {
                    break;
                }
            }
            stats.done(t, total * BLOCK as u64, false);
            match result {
                Ok(()) => reply(0, total),
                Err(e) => {
                    println!("[ata-driver] vectored read of {} runs failed: {}", n, e);
                    reply(EIO, 0)
                }
            }
        }
        MSG_BLOCK_FLUSH => {
            let d = match units.disk_of(msg.args[3], &set) {
                Ok(d) => d,
                Err(e) => return reply(e, 0),
            };
            match set.switch(d).flush() {
                Ok(()) => reply(0, 0),
                Err(e) => {
                    println!("[ata-driver] cache flush failed: {}", e);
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
            w[..40].copy_from_slice(&set.0[d].model);
            units.describe(unit, w, SECTOR as u32, false);
            Message::new(MSG_BLOCK_REPLY as u64, [0, blocks, set.0[d].lba48 as u64, set.0[d].dma.is_some() as u64])
        }
        _ => reply(-38, 0),
    }})
}

// w26-p begin: system sleep (docs/sleep-power.md)
/// `MSG_POWER_SUSPEND`: every disk's write cache flushed (no command runs after the
/// reply). `MSG_POWER_RESUME`: each channel reset (the drives were reset by S3; the next
/// command sets the drive select, DMA engine and interrupts again). Another request while
/// asleep waits for the machine to be back, then resumes the same way first.
fn power_msg(asleep: &mut bool, set: &mut Set, msg: &Message) -> Option<Message> {
    let preply = |s: i64| Message::new(MSG_POWER_REPLY as u64, [s as u64, 0, 0, 0]);
    match msg.label as u32 {
        MSG_POWER_SUSPEND => {
            if msg.args[0] == 1 {
                println!("[ata-driver] suspend refused (test switch)");
                return Some(preply(-16));
            }
            for d in 0..set.0.len() {
                if let Err(e) = set.switch(d).flush() {
                    println!("[ata-driver] suspend: cache flush of disk {} failed: {}", d, e);
                }
            }
            *asleep = true;
            println!("[ata-driver] suspended");
            Some(preply(0))
        }
        MSG_POWER_RESUME => {
            if *asleep {
                wake(set);
                *asleep = false;
            }
            Some(preply(0))
        }
        _ if *asleep => {
            sys::power_wait();
            wake(set);
            *asleep = false;
            None
        }
        _ => None,
    }
}

fn wake(set: &mut Set) {
    for d in set.0.iter_mut() {
        d.ports.soft_reset();
        d.ints_on = false;
    }
    set.1 = usize::MAX;
    println!("[ata-driver] resumed");
}
// w26-p end
