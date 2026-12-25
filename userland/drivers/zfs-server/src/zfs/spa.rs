//! # Storage Pool Allocator (SPA)
//!
//! ## Subsystem Role & Architecture
//! The Storage Pool Allocator (SPA) is the bottom layer of Hydra's OpenZFS implementation.
//! It abstracts physical storage into a virtual device ([`Vdev`]), manages block allocation
//! via a persistent space bitmap, maintains an in-memory physical frame cache ([`BlockCache`]),
//! and controls the uberblock ring for atomic commit semantics.
//!
//! ## Crash Consistency & Transaction Groups
//! Blocks freed in transaction group N are still referenced by uberblock N-1, so they are
//! only returned to the allocator after uberblock N is on disk, and only reach the on-disk
//! bitmap in the commit of txg N+1. A crash can therefore leak blocks allocated by an
//! unfinished commit, but never hands out a block the last valid uberblock still uses.
//!
//! ## Key Types & Interfaces
//! - [`Vdev`]: The disk under the pool, driven by the Ring 3 disk driver (`ata-driver`), or
//!   a RAM disk.
//! - [`BlockCache`]: LRU physical frame cache avoiding redundant device read cycles.
//! - [`Spa`]: Storage Pool Allocator controlling allocation cursors, bitmaps, and labels.
//! - [`DiskContents`]: Detection state for disk inspection prior to pool import.
//!
//! ## Concurrency & Hardware Semantics
//! The kernel has no disk driver of its own. Requests to the disk driver are calls to its
//! service ([`crate::ipc::service::call`]), which run the driver in the caller's place, so
//! they may be made with the file system's locks held. Allocations and frees are staged
//! in transaction groups and committed atomically.

use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::vec::Vec;
use spin::Mutex;
use x86_64::structures::paging::{PhysFrame, Size4KiB};

use super::types::{Fletcher4, Uberblock, VdevLabel, BlockPointer, UBERBLOCK_RING, ZFS_BLOCK_SIZE};
use crate::ipc::protocol::{
    BLOCK_READV_MAX, BLOCK_READV_TABLE, ENDPOINT_BLOCK_DEV, MSG_BLOCK_FLUSH, MSG_BLOCK_GET_SIZE, MSG_BLOCK_READ, MSG_BLOCK_READV,
    MSG_BLOCK_REPLY, MSG_BLOCK_WRITE, MSG_BLOCK_WRITEV,
};
use crate::ipc::service;
use crate::memory::frame_allocator::{alloc_user_frame, frame_ref_dec, FRAME_ALLOCATOR};

/// Logical block size in bytes for SPA allocations (4 KiB).
pub const BLOCK: u64 = ZFS_BLOCK_SIZE as u64;
/// Disk sector size the pool is laid out in.
const SECTOR: u64 = 512;
/// Largest number of consecutive blocks gathered into one disk request (one disk driver
/// window).
pub(crate) const MAX_RUN: usize = crate::ipc::service::WINDOW_PAGES as usize;
/// Size of the RAM-backed pool used when no ATA disk is present.
const RAM_POOL_BYTES: u64 = 64 * 1024 * 1024;
/// Blocks read in one disk request around a block that is not cached ([`Spa::read_around`]).
const READ_AROUND: usize = 16;
/// Default cap on cached blocks (128 MiB of frames), and the least the kernel may set.
const CACHE_BLOCKS: usize = 32 * 1024;
/// Cap on cached blocks of pools opened from now on ([`set_cache_blocks`]).
static CACHE_CAP: core::sync::atomic::AtomicUsize = core::sync::atomic::AtomicUsize::new(CACHE_BLOCKS);

/// The first-boot setup this pool was last given a new GUID for (`new_guid=<id>`; 0:
/// none asked). See [`Spa::adjust`].
static NEW_GUID_FOR: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);

/// Asks for a new pool GUID at the next import, once per `id` (the kernel's hash of the
/// first-boot settings file `\hydra\setup.conf`): two computers installed from one image
/// must not have the same pool.
pub fn set_new_guid_for(id: u64) {
    NEW_GUID_FOR.store(id, core::sync::atomic::Ordering::Relaxed);
}

/// Where in block 0, after the label, the id of the last [`set_new_guid_for`] applied is
/// kept (a magic, then the id; outside the label's checksum).
const GUID_STAMP_AT: usize = 2048;
const GUID_STAMP_MAGIC: u64 = 0x4459_5247_5545_4e47; // "GNEUGRYD"

/// Sets how many blocks the block cache of pools opened from now on may hold (at least
/// [`CACHE_BLOCKS`]). The kernel sizes it from the RAM: Firefox alone maps 150 MB of
/// libraries at every start, more than 128 MiB, so an LRU cache that size kept nothing.
///
/// # Arguments
/// * `blocks` - Cache capacity in 4 KiB blocks.
pub fn set_cache_blocks(blocks: usize) {
    CACHE_CAP.store(blocks.max(CACHE_BLOCKS), core::sync::atomic::Ordering::Relaxed);
}

/// Returns the 4 KiB contents of a frame through the identity map.
///
/// # Arguments
/// * `frame` - Physical frame containing 4 KiB of memory.
///
/// # Returns
/// Mutable static reference to the 4096-byte array in identity-mapped memory.
pub fn frame_bytes(frame: PhysFrame<Size4KiB>) -> &'static mut [u8; ZFS_BLOCK_SIZE] {
    unsafe { &mut *(frame.start_address().as_u64() as *mut [u8; ZFS_BLOCK_SIZE]) }
}

/// Where the pool's blocks live.
enum Backend {
    /// The disk, through the disk driver program.
    Driver,
    /// Memory, when there is no disk.
    Ram(*mut u8),
    /// wave15 GR: the live stick's pool copied into RAM (`toram.rs`), the stick below it.
    Mem(alloc::boxed::Box<super::toram::MemDisk>),
}

/// What the disk driver reported about the pool's disk (`disks`, `zpool status`).
#[derive(Clone)]
pub struct DiskInfo {
    /// Drive model.
    pub model: String,
    /// Size in 512-byte sectors.
    pub sectors: u64,
    /// Whether the driver uses 48-bit addressing.
    pub lba48: bool,
    /// Whether the driver uses bus-master DMA.
    pub dma: bool,
}

static DISK_INFO: Mutex<Option<DiskInfo>> = Mutex::new(None);

/// The pool's disk, if the pool is on one.
///
/// # Returns
/// Cloned [`DiskInfo`] if a disk is attached and queried, or `None`.
pub fn disk_info() -> Option<DiskInfo> {
    DISK_INFO.lock().clone()
}

/// wave15 GR: what `disk_info` reports from now on (the pool copied into RAM, or a restarted
/// server's RAM copy).
pub fn set_disk_info(info: Option<DiskInfo>) {
    *DISK_INFO.lock() = info;
}

/// The disk driver's service window (starting the driver if it is not running).
///
/// # Returns
/// Mutable slice referencing the shared memory window to the disk driver on success,
/// or an error message if the driver cannot be revived.
fn driver_window() -> Result<&'static mut [u8], &'static str> {
    if let Some(w) = service::window(ENDPOINT_BLOCK_DEV) {
        return Ok(w);
    }
    crate::task::supervisor::revive(ENDPOINT_BLOCK_DEV);
    service::window(ENDPOINT_BLOCK_DEV).ok_or("ZFS: the disk driver is not running")
}

/// How long a disk request may take (60 s, Linux's limit for a cache flush; the generic
/// 5 s call timeout failed commits whenever the host took longer to flush its file). The
/// driver's own waits give up after 30 s each; the kernel's calls to this server wait
/// 120 s, so the layers time out from the bottom up.
const DISK_TIMEOUT_TICKS: u64 = 6000;

/// Sends a request to the disk driver; returns its reply or an error message.
///
/// # Arguments
/// * `label` - IPC message protocol label.
/// * `args` - IPC message payload arguments.
/// * `what` - Context description for error reporting.
///
/// # Returns
/// IPC response message on success, or an error string on failure.
fn driver_request(label: u32, args: [u64; 4], what: &'static str) -> Result<crate::ipc::Message, &'static str> {
    match service::call(ENDPOINT_BLOCK_DEV, crate::ipc::Message::with_args(label, args), DISK_TIMEOUT_TICKS) {
        Ok(r) if r.label == MSG_BLOCK_REPLY && (r.args[0] as i64) >= 0 => Ok(r),
        Ok(_) => Err(what),
        Err(_) => Err("ZFS: the disk driver did not answer"),
    }
}

/// Lends the buffer of a single read or write to the disk driver (a page grant: the disk's
/// DMA goes straight to or from it) instead of copying it through the window. Cleared for
/// good when the driver or the kernel does not take grants ([`grant_request`]).
static GRANTS_OK: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(true);

/// `args[2]` (the window offset) of a read or write whose data is in the lent pages.
const OFFSET_LENT: u64 = u64::MAX;

/// Reads or writes `buf` (whole blocks at `block`) with the buffer lent to the disk driver.
///
/// # Returns
/// `Some(result)` when the driver did the request on the lent pages (or failed it);
/// `None` when it must go through the window instead (grants not taken, or not for this
/// buffer).
fn grant_request(label: u32, block: u64, addr: u64, len: usize, write: bool) -> Option<Result<(), &'static str>> {
    use core::sync::atomic::Ordering::Relaxed;
    // The disk's DMA needs word-aligned addresses
    if !GRANTS_OK.load(Relaxed) || addr % 2 != 0 || len > service::WINDOW_SIZE {
        return None;
    }
    let n = (len / ZFS_BLOCK_SIZE) as u64;
    let request = crate::ipc::Message::with_args(label, [block, n, OFFSET_LENT, 0]);
    match service::call_grant(ENDPOINT_BLOCK_DEV, request, DISK_TIMEOUT_TICKS, addr, len as u64, !write) {
        Ok(r) if r.label == MSG_BLOCK_REPLY && r.args[0] == 0 => Some(Ok(())),
        // EINVAL: a driver that does not know lent data (it takes the offset as a window
        // offset and refuses it); ENOSYS: a kernel without grants
        Ok(r) if r.label == MSG_BLOCK_REPLY && r.args[0] as i64 == -22 => {
            GRANTS_OK.store(false, Relaxed);
            None
        }
        Err(-38) => {
            GRANTS_OK.store(false, Relaxed);
            None
        }
        // EOPNOTSUPP: not for this buffer (out of the adapter's reach); EINVAL, EFAULT,
        // EBUSY from the kernel: the pages could not be lent this time
        Ok(r) if r.label == MSG_BLOCK_REPLY && r.args[0] as i64 == -95 => None,
        Err(-22) | Err(-14) | Err(-16) => None,
        Ok(_) => Some(Err(if write { "ZFS: disk write failed" } else { "ZFS: disk read failed" })),
        Err(_) => Some(Err("ZFS: the disk driver did not answer")),
    }
}

/// The disk driver serves vectored reads (`MSG_BLOCK_READV`); cleared when it answers
/// one with `ENOSYS` (an older driver).
static READV_OK: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(true);

/// w27-f: the disk driver serves vectored writes (`MSG_BLOCK_WRITEV`); cleared when it
/// answers one with `ENOSYS` (IDE, NVMe, USB storage, an older AHCI driver).
static WRITEV_OK: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(true);

/// The block device under the pool.
pub struct Vdev {
    backend: Backend,
    /// Total addressable 4 KiB logical blocks on this virtual device.
    pub total_blocks: u64,
}

unsafe impl Send for Vdev {}

impl Vdev {
    /// Opens the disk through the disk driver (started at the hardware takeover), or a RAM
    /// disk if there is none.
    ///
    /// # Returns
    /// Initialized [`Vdev`] instance backed by the disk driver or memory.
    pub fn open() -> Self {
        if service::is_online(ENDPOINT_BLOCK_DEV) {
            match Self::query_driver() {
                Ok(blocks) => return Self { backend: Backend::Driver, total_blocks: blocks },
                Err(e) => crate::println!("[!] {}", e),
            }
        }
        let pages = (RAM_POOL_BYTES / BLOCK) as usize;
        let base = FRAME_ALLOCATOR
            .lock()
            .allocate_contiguous_frames(pages)
            .map(|f| f.start_address().as_u64() as *mut u8)
            .unwrap_or(core::ptr::null_mut());
        if !base.is_null() {
            unsafe { core::ptr::write_bytes(base, 0, RAM_POOL_BYTES as usize) };
        }
        Self {
            backend: Backend::Ram(base),
            total_blocks: if base.is_null() { 0 } else { RAM_POOL_BYTES / BLOCK },
        }
    }

    /// Asks the disk driver about its disk; returns its size in blocks.
    ///
    /// # Returns
    /// Number of addressable 4 KiB logical blocks on the physical drive on success,
    /// or an error message on IPC failure.
    fn query_driver() -> Result<u64, &'static str> {
        let reply = driver_request(MSG_BLOCK_GET_SIZE, [0; 4], "ZFS: the disk driver cannot size the disk")?;
        let window = driver_window()?;
        let model = core::str::from_utf8(&window[..40]).unwrap_or("").trim_end_matches(|c: char| c == ' ' || c == '\0');
        *DISK_INFO.lock() = Some(DiskInfo {
            model: String::from(model),
            sectors: reply.args[1] * (BLOCK / SECTOR),
            lba48: reply.args[2] != 0,
            dma: reply.args[3] != 0,
        });
        Ok(reply.args[1])
    }

    /// Returns true if this virtual device is a disk rather than RAM.
    ///
    /// # Returns
    /// `true` if backed by `Backend::Driver`, or `false` if backed by `Backend::Ram`.
    pub fn is_hardware_backed(&self) -> bool {
        // wave15 GR: a disk's pool copied into RAM counts as the disk (never formatted)
        matches!(self.backend, Backend::Driver | Backend::Mem(_))
    }

    /// wave8 GZ: a RAM disk of `blocks` 4 KiB blocks at `base` as it is (not zeroed): the
    /// host tests import the same memory again after a simulated kill.
    ///
    /// # Safety
    /// `base` must stay valid for `blocks * 4096` bytes while the vdev is used.
    pub unsafe fn ram_at(base: *mut u8, blocks: u64) -> Self {
        Self { backend: Backend::Ram(base), total_blocks: blocks }
    }

    // wave15 GR begin
    /// The pool copied into RAM ([`super::toram`]) as a device (a restarted server's, or
    /// the host tests'): its size is the RAM disk's.
    pub fn mem(disk: super::toram::MemDisk) -> Self {
        let total_blocks = disk.total();
        Self { backend: Backend::Mem(alloc::boxed::Box::new(disk)), total_blocks }
    }

    /// From now on the pool runs on `disk`, this device (the stick) below it.
    pub fn run_on(&mut self, mut disk: super::toram::MemDisk) {
        let total_blocks = self.total_blocks;
        let stick = core::mem::replace(self, Self { backend: Backend::Ram(core::ptr::null_mut()), total_blocks: 0 });
        disk.set_lower(Some(alloc::boxed::Box::new(stick)));
        *self = Self { backend: Backend::Mem(alloc::boxed::Box::new(disk)), total_blocks };
    }

    /// The disk driver's disk of `total_blocks` blocks without asking the driver (a restarted
    /// server's stick below its RAM copy: the stick may be gone).
    pub fn stick(total_blocks: u64) -> Self {
        Self { backend: Backend::Driver, total_blocks }
    }

    /// The RAM disk, if the pool runs on one.
    pub fn mem_disk(&self) -> Option<&super::toram::MemDisk> {
        match &self.backend {
            Backend::Mem(d) => Some(d),
            _ => None,
        }
    }

    /// wave25 GL: the RAM disk, to change (the background copy).
    pub fn mem_disk_mut(&mut self) -> Option<&mut super::toram::MemDisk> {
        match &mut self.backend {
            Backend::Mem(d) => Some(d),
            _ => None,
        }
    }

    /// Whether reading neighbours of a block in the same request pays ([`Spa::read_around`]):
    /// a disk, or a RAM copy with the stick below for some blocks.
    fn reads_from_disk(&self) -> bool {
        match &self.backend {
            Backend::Driver => true,
            Backend::Mem(d) => !d.is_full(),
            Backend::Ram(_) => false,
        }
    }

    /// The pool freed `block` for good: a RAM copy gives its memory back.
    pub fn discard(&mut self, block: u64) {
        if let Backend::Mem(d) = &mut self.backend {
            d.discard(block);
        }
    }
    // wave15 GR end

    /// Reads `count` consecutive blocks starting at `block` into `buf`.
    ///
    /// # Arguments
    /// * `block` - Logical block index to begin reading from.
    /// * `buf` - Destination byte buffer whose length is a multiple of `ZFS_BLOCK_SIZE`.
    ///
    /// # Returns
    /// `Ok(())` on successful read, or an error string if out of bounds or read fails.
    pub fn read(&self, block: u64, buf: &mut [u8]) -> Result<(), &'static str> {
        let count = buf.len() / ZFS_BLOCK_SIZE;
        if block + count as u64 > self.total_blocks {
            return Err("ZFS: block read past end of vdev");
        }
        match &self.backend {
            Backend::Ram(base) => unsafe {
                core::ptr::copy_nonoverlapping(base.add((block * BLOCK) as usize), buf.as_mut_ptr(), buf.len());
                Ok(())
            },
            Backend::Mem(d) => d.read(block, buf), // wave15 GR
            Backend::Driver => {
                let run = service::WINDOW_SIZE;
                for (i, chunk) in buf.chunks_mut(run).enumerate() {
                    let n = (chunk.len() / ZFS_BLOCK_SIZE) as u64;
                    let at = block + (i * run / ZFS_BLOCK_SIZE) as u64;
                    if let Some(r) = grant_request(MSG_BLOCK_READ, at, chunk.as_mut_ptr() as u64, chunk.len(), false) {
                        r?;
                        continue;
                    }
                    driver_request(MSG_BLOCK_READ, [at, n, 0, 0], "ZFS: disk read failed")?;
                    chunk.copy_from_slice(&driver_window()?[..chunk.len()]);
                }
                Ok(())
            }
        }
    }

    /// Reads several runs of blocks, each `(first block, buffer of whole blocks)`: as many
    /// as fit in one vectored driver request (`MSG_BLOCK_READV`: up to
    /// [`BLOCK_READV_MAX`] runs and the window's data area) go in one request, which the
    /// driver may have in flight at once; a run that fits in no such request, and every
    /// run when the driver lacks vectored reads, is read on its own.
    ///
    /// # Returns
    /// `Ok(())` when every run was read, or the first error.
    pub fn read_runs(&self, runs: &mut [(u64, Vec<u8>)]) -> Result<(), &'static str> {
        let vectored = matches!(self.backend, Backend::Driver) && READV_OK.load(core::sync::atomic::Ordering::Relaxed);
        let mut i = 0;
        while i < runs.len() {
            // The runs that fit together from i on
            let mut n = 0;
            let mut bytes = 0;
            while vectored && i + n < runs.len() && n < BLOCK_READV_MAX && bytes + runs[i + n].1.len() <= BLOCK_READV_TABLE {
                bytes += runs[i + n].1.len();
                n += 1;
            }
            if n < 2 {
                let (block, buf) = &mut runs[i];
                self.read(*block, buf)?;
                i += 1;
                continue;
            }
            let group = &mut runs[i..i + n];
            let mut total = 0u64;
            for r in group.iter() {
                if r.0 + (r.1.len() / ZFS_BLOCK_SIZE) as u64 > self.total_blocks {
                    return Err("ZFS: block read past end of vdev");
                }
            }
            {
                let window = driver_window()?;
                let mut off = 0usize;
                for (k, (block, buf)) in group.iter().enumerate() {
                    let count = (buf.len() / ZFS_BLOCK_SIZE) as u64;
                    let entry = [*block, count, off as u64];
                    for (j, v) in entry.iter().enumerate() {
                        let at = BLOCK_READV_TABLE + (k * 3 + j) * 8;
                        window[at..at + 8].copy_from_slice(&v.to_le_bytes());
                    }
                    off += buf.len();
                    total += count;
                }
            }
            let request = crate::ipc::Message::with_args(MSG_BLOCK_READV, [n as u64, 0, 0, 0]);
            match service::call(ENDPOINT_BLOCK_DEV, request, DISK_TIMEOUT_TICKS) {
                Ok(r) if r.label == MSG_BLOCK_REPLY && r.args[0] == 0 && r.args[1] == total => {
                    let window = driver_window()?;
                    let mut off = 0usize;
                    for (_, buf) in group.iter_mut() {
                        let len = buf.len();
                        buf.copy_from_slice(&window[off..off + len]);
                        off += len;
                    }
                }
                r => {
                    // A driver without vectored reads (ENOSYS: no more vectored requests
                    // to it) or one that failed: each run on its own
                    if matches!(r, Ok(ref m) if m.label == MSG_BLOCK_REPLY && m.args[0] as i64 == -38) {
                        READV_OK.store(false, core::sync::atomic::Ordering::Relaxed);
                    }
                    for (block, buf) in group.iter_mut() {
                        self.read(*block, buf)?;
                    }
                }
            }
            i += n;
        }
        Ok(())
    }

    /// w27-f: writes several runs of blocks, each `(first block, whole blocks)`: as many as
    /// fit in one vectored driver request (`MSG_BLOCK_WRITEV`, the limits of
    /// [`Vdev::read_runs`]) go in one request, in flight at once where the disk queues
    /// (AHCI NCQ); the rest, and every run when the driver lacks vectored writes or one
    /// failed, one by one ([`Vdev::write`]). The blocks of a transaction group were written
    /// one request after the other, each waiting for the disk: with ~60 fsyncs in a
    /// `docker run`, each a commit of ~8 scattered writes and 2 flushes, the waits added up
    /// (docs/nuc-fixes-w27.md item 2).
    ///
    /// # Returns
    /// `Ok(())` when every run was written, or the first error.
    pub fn write_runs(&mut self, runs: &[(u64, Vec<u8>)]) -> Result<(), &'static str> {
        let vectored = matches!(self.backend, Backend::Driver) && WRITEV_OK.load(core::sync::atomic::Ordering::Relaxed);
        let mut i = 0;
        while i < runs.len() {
            let mut n = 0;
            let mut bytes = 0;
            while vectored && i + n < runs.len() && n < BLOCK_READV_MAX && bytes + runs[i + n].1.len() <= BLOCK_READV_TABLE {
                bytes += runs[i + n].1.len();
                n += 1;
            }
            if n < 2 {
                let (block, buf) = &runs[i];
                self.write(*block, buf)?;
                i += 1;
                continue;
            }
            let group = &runs[i..i + n];
            for r in group {
                if r.0 + (r.1.len() / ZFS_BLOCK_SIZE) as u64 > self.total_blocks {
                    return Err("ZFS: block write past end of vdev");
                }
            }
            let mut total = 0u64;
            {
                let window = driver_window()?;
                let mut off = 0usize;
                for (k, (block, buf)) in group.iter().enumerate() {
                    let count = (buf.len() / ZFS_BLOCK_SIZE) as u64;
                    window[off..off + buf.len()].copy_from_slice(buf);
                    let entry = [*block, count, off as u64];
                    for (j, v) in entry.iter().enumerate() {
                        let at = BLOCK_READV_TABLE + (k * 3 + j) * 8;
                        window[at..at + 8].copy_from_slice(&v.to_le_bytes());
                    }
                    off += buf.len();
                    total += count;
                }
            }
            let t0 = crate::commitstat::now_us();
            let request = crate::ipc::Message::with_args(MSG_BLOCK_WRITEV, [n as u64, 0, 0, 0]);
            match service::call(ENDPOINT_BLOCK_DEV, request, DISK_TIMEOUT_TICKS) {
                Ok(r) if r.label == MSG_BLOCK_REPLY && r.args[0] == 0 && r.args[1] == total => {
                    crate::commitstat::write(total, crate::commitstat::now_us().saturating_sub(t0));
                }
                r => {
                    if matches!(r, Ok(ref m) if m.label == MSG_BLOCK_REPLY && m.args[0] as i64 == -38) {
                        WRITEV_OK.store(false, core::sync::atomic::Ordering::Relaxed);
                    }
                    for (block, buf) in group {
                        self.write(*block, buf)?;
                    }
                }
            }
            i += n;
        }
        Ok(())
    }

    /// Writes `buf` (a whole number of blocks) starting at `block`.
    ///
    /// # Arguments
    /// * `block` - Logical block index to begin writing to.
    /// * `buf` - Source byte buffer whose length is a multiple of `ZFS_BLOCK_SIZE`.
    ///
    /// # Returns
    /// `Ok(())` on successful write, or an error string if out of bounds or write fails.
    pub fn write(&mut self, block: u64, buf: &[u8]) -> Result<(), &'static str> {
        let count = buf.len() / ZFS_BLOCK_SIZE;
        if block + count as u64 > self.total_blocks {
            return Err("ZFS: block write past end of vdev");
        }
        match &mut self.backend {
            Backend::Ram(base) => unsafe {
                core::ptr::copy_nonoverlapping(buf.as_ptr(), base.add((block * BLOCK) as usize), buf.len());
                Ok(())
            },
            Backend::Mem(d) => d.write(block, buf), // wave15 GR: RAM only, never the stick
            Backend::Driver => {
                let run = service::WINDOW_SIZE;
                for (i, chunk) in buf.chunks(run).enumerate() {
                    let n = (chunk.len() / ZFS_BLOCK_SIZE) as u64;
                    let at = block + (i * run / ZFS_BLOCK_SIZE) as u64;
                    let t0 = crate::commitstat::now_us(); // w27-f
                    if let Some(r) = grant_request(MSG_BLOCK_WRITE, at, chunk.as_ptr() as u64, chunk.len(), true) {
                        r?;
                        crate::commitstat::write(n, crate::commitstat::now_us().saturating_sub(t0));
                        continue;
                    }
                    driver_window()?[..chunk.len()].copy_from_slice(chunk);
                    driver_request(MSG_BLOCK_WRITE, [at, n, 0, 0], "ZFS: disk write failed")?;
                    crate::commitstat::write(n, crate::commitstat::now_us().saturating_sub(t0));
                }
                Ok(())
            }
        }
    }

    /// Flushes the disk's write cache to non-volatile storage.
    ///
    /// # Returns
    /// `Ok(())` on successful flush, or an error string if disk cache flush failed.
    pub fn flush(&mut self) -> Result<(), &'static str> {
        match &self.backend {
            Backend::Driver => {
                let t0 = crate::commitstat::now_us(); // w27-f
                let r = driver_request(MSG_BLOCK_FLUSH, [0; 4], "ZFS: disk cache flush failed").map(|_| ());
                crate::commitstat::flush(crate::commitstat::now_us().saturating_sub(t0));
                r
            }
            Backend::Ram(_) | Backend::Mem(_) => Ok(()), // wave15 GR
        }
    }
}

struct CacheEntry {
    frame: PhysFrame<Size4KiB>,
    last_use: u64,
    /// Read around another block, not checked yet: its checksum is checked against the
    /// block pointer the first time it is used ([`Spa::read_bp`]).
    unverified: bool,
}

/// Bounded cache of on-disk blocks, stored in physical frames.
pub struct BlockCache {
    map: BTreeMap<u64, CacheEntry>,
    clock: u64,
    capacity: usize,
    /// Number of successful block cache lookups.
    pub hits: u64,
    /// Number of cache lookup misses requiring disk reads.
    pub misses: u64,
}

impl BlockCache {
    /// Creates a new physical frame block cache with the specified capacity cap.
    ///
    /// # Arguments
    /// * `capacity` - Maximum number of cached blocks to retain before evictions.
    ///
    /// # Returns
    /// Initialized [`BlockCache`] instance.
    fn new(capacity: usize) -> Self {
        Self {
            map: BTreeMap::new(),
            clock: 0,
            capacity,
            hits: 0,
            misses: 0,
        }
    }

    /// Looks up a cached frame by block index and updates its recency timestamp.
    ///
    /// # Arguments
    /// * `block` - Logical block index to retrieve.
    ///
    /// # Returns
    /// `Some(PhysFrame)` containing the block data if cached, or `None`.
    fn get(&mut self, block: u64) -> Option<PhysFrame<Size4KiB>> {
        self.clock += 1;
        let clock = self.clock;
        self.map.get_mut(&block).map(|e| {
            e.last_use = clock;
            e.frame
        })
    }

    /// Whether `block` is cached but not checked yet (see [`CacheEntry::unverified`]).
    fn unverified(&self, block: u64) -> bool {
        self.map.get(&block).is_some_and(|e| e.unverified)
    }

    /// Keeps a block read around another one, unchecked, unless it is cached already. It
    /// is the first to go when the cache is full (never used: oldest).
    fn put_unverified(&mut self, block: u64, data: &[u8; ZFS_BLOCK_SIZE]) {
        if self.map.contains_key(&block) {
            return;
        }
        if self.map.len() >= self.capacity {
            self.evict();
        }
        if let Some(frame) = alloc_user_frame() {
            frame_bytes(frame).copy_from_slice(data);
            self.map.insert(block, CacheEntry { frame, last_use: 0, unverified: true });
        }
    }

    /// Stores a copy of `data` for `block`.
    ///
    /// # Arguments
    /// * `block` - Logical block index to store.
    /// * `data` - Raw 4 KiB block payload.
    fn put(&mut self, block: u64, data: &[u8; ZFS_BLOCK_SIZE]) {
        self.clock += 1;
        if let Some(e) = self.map.get_mut(&block) {
            frame_bytes(e.frame).copy_from_slice(data);
            e.last_use = self.clock;
            e.unverified = false;
            return;
        }
        if self.map.len() >= self.capacity {
            self.evict();
        }
        if let Some(frame) = alloc_user_frame() {
            frame_bytes(frame).copy_from_slice(data);
            self.map.insert(block, CacheEntry { frame, last_use: self.clock, unverified: false });
        }
    }

    /// Drops the least recently used eighth of the cache.
    fn evict(&mut self) {
        let mut ages: Vec<u64> = self.map.values().map(|e| e.last_use).collect();
        ages.sort_unstable();
        let cutoff = ages[ages.len() / 8];
        let victims: Vec<u64> = self.map.iter().filter(|(_, e)| e.last_use <= cutoff).map(|(&k, _)| k).collect();
        for k in victims {
            if let Some(e) = self.map.remove(&k) {
                frame_ref_dec(e.frame);
            }
        }
    }

    /// Evicts a specific block from the cache and releases its physical frame.
    ///
    /// # Arguments
    /// * `block` - Logical block index to invalidate.
    fn invalidate(&mut self, block: u64) {
        if let Some(e) = self.map.remove(&block) {
            frame_ref_dec(e.frame);
        }
    }

    /// Returns the number of blocks currently held in the block cache.
    ///
    /// # Returns
    /// Number of active cache entries.
    pub fn len(&self) -> usize {
        self.map.len()
    }

    /// wave15 GR: holds at most `capacity` blocks from now on (the least used go now).
    pub fn shrink(&mut self, capacity: usize) {
        self.capacity = capacity.max(1);
        while self.map.len() > self.capacity {
            self.evict();
        }
    }

    /// Discards every cached block (forces later reads to come from the device).
    pub fn clear(&mut self) {
        for (_, e) in core::mem::take(&mut self.map) {
            frame_ref_dec(e.frame);
        }
    }
}

/// What a device holds before import ([`Spa::probe`]).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum DiskContents {
    /// Disk appears completely zeroed or unpartitioned.
    Blank,
    /// Disk contains a valid OpenZFS pool label.
    Pool,
    /// Disk contains foreign signatures or unsupported filesystem formats.
    Other,
}

/// Storage Pool Allocator.
pub struct Spa {
    /// Virtual block device providing raw storage.
    pub vdev: Vdev,
    /// On-disk pool configuration label.
    pub label: VdevLabel,
    /// In-memory cache of clean and dirty block frames.
    pub cache: BlockCache,
    bitmap: Vec<u64>,
    dirty_bitmap_blocks: BTreeMap<u64, ()>,
    pending_free: Vec<u64>,
    alloc_cursor: u64,
    /// Total count of blocks currently allocated in the space bitmap.
    pub allocated_blocks: u64,
    /// Human-readable pool name as a fixed-length null-padded byte array.
    pub pool_name: [u8; 32],
}

impl Spa {
    /// Creates an empty storage pool allocator with allocated bitmaps and cursor at `label.data_start`.
    ///
    /// # Arguments
    /// * `vdev` - Virtual block device for the pool.
    /// * `label` - Validated virtual device configuration label.
    ///
    /// # Returns
    /// In-memory initialized [`Spa`] struct.
    fn empty(vdev: Vdev, label: VdevLabel) -> Self {
        let words = ((label.total_blocks + 63) / 64) as usize;
        Self {
            vdev,
            label,
            cache: BlockCache::new(CACHE_CAP.load(core::sync::atomic::Ordering::Relaxed)),
            bitmap: alloc::vec![0u64; words],
            dirty_bitmap_blocks: BTreeMap::new(),
            pending_free: Vec::new(),
            alloc_cursor: label.data_start,
            allocated_blocks: 0,
            pool_name: label.pool_name,
        }
    }

    /// Lays out a brand-new pool on `vdev`. The caller commits the first uberblock.
    ///
    /// # Arguments
    /// * `vdev` - Virtual block device to format.
    /// * `name` - Pool name string.
    ///
    /// # Returns
    /// Formatted [`Spa`] instance on success, or an error message on failure.
    pub fn create(mut vdev: Vdev, name: &str) -> Result<Self, &'static str> {
        let total = vdev.total_blocks;
        if total < 256 {
            return Err("ZFS: device too small for a pool");
        }
        let bitmap_blocks = (total + BLOCK * 8 - 1) / (BLOCK * 8);
        let mut pool_name = [0u8; 32];
        let n = name.len().min(31);
        pool_name[..n].copy_from_slice(&name.as_bytes()[..n]);
        let mut label = VdevLabel {
            magic: super::types::VDEV_LABEL_MAGIC,
            version: super::types::POOL_VERSION,
            pool_guid: unsafe { core::arch::x86_64::_rdtsc() } ^ 0x4859_4452_4150_4f4f,
            total_blocks: total,
            bitmap_start: 1 + UBERBLOCK_RING,
            bitmap_blocks,
            ub_start: 1,
            ub_count: UBERBLOCK_RING,
            data_start: 1 + UBERBLOCK_RING + bitmap_blocks,
            pool_name,
            checksum: Fletcher4::default(),
        };
        label.seal();

        // Write the label and clear the uberblock ring and bitmap region
        let mut block = [0u8; ZFS_BLOCK_SIZE];
        unsafe {
            core::ptr::copy_nonoverlapping(&label as *const VdevLabel as *const u8, block.as_mut_ptr(), core::mem::size_of::<VdevLabel>());
        }
        vdev.write(0, &block)?;
        let zeros = alloc::vec![0u8; ZFS_BLOCK_SIZE * MAX_RUN];
        let mut b = 1;
        while b < label.data_start {
            let n = ((label.data_start - b) as usize).min(MAX_RUN);
            vdev.write(b, &zeros[..n * ZFS_BLOCK_SIZE])?;
            b += n as u64;
        }

        let mut spa = Self::empty(vdev, label);
        for blk in 0..label.data_start {
            spa.mark(blk, true);
        }
        spa.allocated_blocks = label.data_start;
        spa.fence_tail();
        Ok(spa)
    }

    /// Probes block 0 of a device to determine its contents: nothing (all zeros), a pool
    /// label, or foreign data. Read errors are retried; returns `None` if device read fails.
    ///
    /// # Arguments
    /// * `vdev` - Virtual block device to inspect.
    ///
    /// # Returns
    /// `Some(DiskContents)` indicating detected format, or `None` if device reads fail.
    pub fn probe(vdev: &Vdev) -> Option<DiskContents> {
        let mut block = [0u8; ZFS_BLOCK_SIZE];
        for _ in 0..3 {
            if vdev.read(0, &mut block).is_ok() {
                if block.iter().all(|&b| b == 0) {
                    return Some(DiskContents::Blank);
                }
                let label: VdevLabel = unsafe { core::ptr::read_unaligned(block.as_ptr() as *const VdevLabel) };
                return Some(if label.magic == super::types::VDEV_LABEL_MAGIC { DiskContents::Pool } else { DiskContents::Other });
            }
        }
        None
    }

    /// Opens an existing pool, returning it with its newest valid uberblock, or hands the
    /// device back if it holds no valid pool.
    ///
    /// # Arguments
    /// * `vdev` - Virtual block device to inspect and mount.
    ///
    /// # Returns
    /// Tuple of `(Spa, Uberblock)` on success, or `Err(vdev)` on failure.
    pub fn open(vdev: Vdev) -> Result<(Self, Uberblock), Vdev> {
        let mut block = [0u8; ZFS_BLOCK_SIZE];
        if vdev.read(0, &mut block).is_err() {
            return Err(vdev);
        }
        let label: VdevLabel = unsafe { core::ptr::read_unaligned(block.as_ptr() as *const VdevLabel) };
        if !label.is_valid() || label.total_blocks > vdev.total_blocks {
            return Err(vdev);
        }

        let mut best: Option<Uberblock> = None;
        for slot in 0..label.ub_count {
            if vdev.read(label.ub_start + slot, &mut block).is_err() {
                continue;
            }
            let ub: Uberblock = unsafe { core::ptr::read_unaligned(block.as_ptr() as *const Uberblock) };
            if ub.is_valid() && best.map_or(true, |b| ub.txg > b.txg) {
                best = Some(ub);
            }
        }
        let ub = match best {
            Some(ub) => ub,
            None => return Err(vdev),
        };

        let mut spa = Self::empty(vdev, label);
        let mut buf = alloc::vec![0u8; ZFS_BLOCK_SIZE * MAX_RUN];
        let mut b = 0u64;
        while b < label.bitmap_blocks {
            let n = ((label.bitmap_blocks - b) as usize).min(MAX_RUN);
            if spa.vdev.read(label.bitmap_start + b, &mut buf[..n * ZFS_BLOCK_SIZE]).is_err() {
                return Err(spa.vdev);
            }
            for (i, word) in buf[..n * ZFS_BLOCK_SIZE].chunks_exact(8).enumerate() {
                let idx = (b as usize * ZFS_BLOCK_SIZE / 8) + i;
                if idx < spa.bitmap.len() {
                    spa.bitmap[idx] = u64::from_le_bytes(word.try_into().unwrap());
                }
            }
            b += n as u64;
        }
        // Bits past the end that an earlier commit wrote (fenced in memory) are not blocks
        let tail_bits = label.total_blocks % 64;
        if tail_bits != 0 {
            let last = spa.bitmap.len() - 1;
            spa.bitmap[last] &= !(!0u64 << tail_bits);
        }
        if let Err(e) = spa.adjust() {
            crate::println!("[!] OpenZFS: {}", e);
        }
        let tail = spa.bitmap.len() as u64 * 64 - spa.label.total_blocks;
        spa.fence_tail();
        spa.allocated_blocks = spa.bitmap.iter().map(|w| w.count_ones() as u64).sum::<u64>() - tail;
        Ok((spa, ub))
    }

    /// At import, before anything is written: grows the pool to the whole device when the
    /// device became larger (the pool image of an installation written to a larger
    /// partition), and gives the pool a new GUID when asked ([`set_new_guid_for`]).
    ///
    /// Growth puts a new, larger allocation bitmap at the end of the device (in the space
    /// gained, so nothing in use moves): the bitmap is written and flushed first, then the
    /// label that points to it. A crash in between leaves the old label, which still
    /// describes the old, intact pool. The old bitmap's blocks stay marked in use.
    fn adjust(&mut self) -> Result<(), &'static str> {
        let mut block0 = [0u8; ZFS_BLOCK_SIZE];
        self.vdev.read(0, &mut block0)?;
        let mut label = self.label;
        let mut changed = false;

        let old_total = label.total_blocks;
        let new_total = self.vdev.total_blocks;
        if new_total > old_total && self.vdev.is_hardware_backed() {
            let need = (new_total + BLOCK * 8 - 1) / (BLOCK * 8);
            // Worth it from 64 MiB on, and only if the new bitmap fits in the space gained
            if new_total - old_total >= 16384 && new_total - old_total > need {
                let words = ((new_total + 63) / 64) as usize;
                let mut bitmap = alloc::vec![0u64; need as usize * ZFS_BLOCK_SIZE / 8];
                bitmap[..self.bitmap.len()].copy_from_slice(&self.bitmap);
                let start = new_total - need;
                for b in start..new_total {
                    bitmap[(b / 64) as usize] |= 1 << (b % 64);
                }
                let mut buf = alloc::vec![0u8; ZFS_BLOCK_SIZE * MAX_RUN];
                let mut b = 0u64;
                while b < need {
                    let n = ((need - b) as usize).min(MAX_RUN);
                    for (i, word) in buf[..n * ZFS_BLOCK_SIZE].chunks_exact_mut(8).enumerate() {
                        let idx = b as usize * ZFS_BLOCK_SIZE / 8 + i;
                        // Past the device's end (the last word's tail) counts as used on disk
                        let mut w = bitmap[idx];
                        if idx == words - 1 && new_total % 64 != 0 {
                            w |= !0u64 << (new_total % 64);
                        }
                        word.copy_from_slice(&w.to_le_bytes());
                    }
                    self.vdev.write(start + b, &buf[..n * ZFS_BLOCK_SIZE])?;
                    b += n as u64;
                }
                self.vdev.flush()?;
                bitmap.truncate(words);
                self.bitmap = bitmap;
                label.total_blocks = new_total;
                label.bitmap_start = start;
                label.bitmap_blocks = need;
                changed = true;
                crate::println!("[+] OpenZFS: the pool grew from {} MiB to {} MiB (its partition is larger)", old_total * BLOCK >> 20, new_total * BLOCK >> 20);
            }
        }

        let want = NEW_GUID_FOR.load(core::sync::atomic::Ordering::Relaxed);
        let stamp = |b: &[u8], at: usize| u64::from_le_bytes(b[at..at + 8].try_into().unwrap());
        let stamped = stamp(&block0, GUID_STAMP_AT) == GUID_STAMP_MAGIC && stamp(&block0, GUID_STAMP_AT + 8) == want;
        if want != 0 && !stamped {
            let old = label.pool_guid;
            label.pool_guid = unsafe { core::arch::x86_64::_rdtsc() } ^ old.rotate_left(17) ^ want ^ 0x4859_4452_4150_4f4f;
            block0[GUID_STAMP_AT..GUID_STAMP_AT + 8].copy_from_slice(&GUID_STAMP_MAGIC.to_le_bytes());
            block0[GUID_STAMP_AT + 8..GUID_STAMP_AT + 16].copy_from_slice(&want.to_le_bytes());
            changed = true;
            crate::println!("[+] OpenZFS: new pool GUID {:#018x} (first boot of this installation)", label.pool_guid);
        }

        if changed {
            label.seal();
            unsafe {
                core::ptr::copy_nonoverlapping(&label as *const VdevLabel as *const u8, block0.as_mut_ptr(), core::mem::size_of::<VdevLabel>());
            }
            self.vdev.write(0, &block0)?;
            self.vdev.flush()?;
            self.label = label;
        }
        Ok(())
    }

    /// Sets or clears the allocation bit for `block` in the allocation bitmap.
    ///
    /// # Arguments
    /// * `block` - Logical block index to update.
    /// * `used` - `true` to mark allocated, `false` to mark free.
    fn mark(&mut self, block: u64, used: bool) {
        let (w, bit) = ((block / 64) as usize, block % 64);
        if used {
            self.bitmap[w] |= 1 << bit;
        } else {
            self.bitmap[w] &= !(1 << bit);
        }
        self.dirty_bitmap_blocks.insert(block / (BLOCK * 8), ());
    }

    /// Checks whether `block` is currently marked as allocated in the bitmap.
    ///
    /// # Arguments
    /// * `block` - Logical block index to test.
    ///
    /// # Returns
    /// `true` if the block is currently allocated, or `false` if free.
    fn is_used(&self, block: u64) -> bool {
        self.bitmap[(block / 64) as usize] & (1 << (block % 64)) != 0
    }

    // wave15 GR begin
    /// Whether `block` is allocated (the copy into RAM takes these); `false` past the end.
    pub fn block_used(&self, block: u64) -> bool {
        block < self.label.total_blocks && self.is_used(block)
    }

    /// The pool runs from RAM: the block cache only duplicates it, so it shrinks to its least
    /// size (the RAM goes to programs).
    pub fn shrink_cache(&mut self) {
        self.cache.shrink(CACHE_BLOCKS);
    }
    // wave15 GR end

    /// Allocates one data block, scanning the bitmap a word at a time from the cursor.
    ///
    /// # Returns
    /// Allocated logical block number on success, or an error string if pool is full.
    pub fn alloc(&mut self) -> Result<u64, &'static str> {
        let words = self.bitmap.len();
        let start_word = (self.alloc_cursor.max(self.label.data_start) / 64) as usize % words;
        for i in 0..=words {
            let w = (start_word + i) % words;
            let word = self.bitmap[w];
            if word != u64::MAX {
                let b = w as u64 * 64 + (!word).trailing_zeros() as u64;
                self.mark(b, true);
                self.allocated_blocks += 1;
                self.alloc_cursor = b + 1;
                return Ok(b);
            }
        }
        Err("ZFS: pool is out of space")
    }

    /// Marks the bits past the end of the device in the last bitmap word as used so the
    /// allocator never returns them (in memory only; not counted as allocated).
    fn fence_tail(&mut self) {
        let total = self.label.total_blocks;
        if total % 64 != 0 {
            let last = self.bitmap.len() - 1;
            self.bitmap[last] |= !0u64 << (total % 64);
        }
    }

    /// Schedules a block to be freed once the current transaction group is on disk.
    ///
    /// # Arguments
    /// * `block` - Logical block index to free after next commit.
    pub fn free_deferred(&mut self, block: u64) {
        if block >= self.label.data_start {
            self.pending_free.push(block);
        }
    }

    /// Reads a block, verifying it against its block pointer, via the cache.
    ///
    /// # Arguments
    /// * `bp` - Block pointer identifying the physical block and expected checksum.
    ///
    /// # Returns
    /// Physical frame holding verified block contents on success, or an error string.
    pub fn read_bp(&mut self, bp: &BlockPointer) -> Result<PhysFrame<Size4KiB>, &'static str> {
        if self.cache.unverified(bp.block) {
            // Read around another block: checked now, against its pointer
            let frame = self.cache.get(bp.block).ok_or("ZFS: block cache")?;
            if Fletcher4::compute(&frame_bytes(frame)[..bp.lsize as usize]) == bp.checksum {
                if let Some(e) = self.cache.map.get_mut(&bp.block) {
                    e.unverified = false;
                }
                self.cache.hits += 1;
                return Ok(frame);
            }
            // Not what the pointer wants (it was not this block's contents): read it again
            self.cache.invalidate(bp.block);
        } else if let Some(frame) = self.cache.get(bp.block) {
            self.cache.hits += 1;
            return Ok(frame);
        }
        self.cache.misses += 1;
        let mut data = [0u8; ZFS_BLOCK_SIZE];
        if !self.read_around(bp.block, &mut data) {
            self.vdev.read(bp.block, &mut data)?;
        }
        if Fletcher4::compute(&data[..bp.lsize as usize]) != bp.checksum {
            // wave14 GR begin: loud, with the block (run B's corruption was found only by chance)
            crate::println!("[!!!] OpenZFS: CHECKSUM ERROR in pool block {} ({} bytes): the disk holds other data", bp.block, bp.lsize);
            // wave14 GR end
            return Err("ZFS Checksum verification failed (silent data corruption detected)");
        }
        self.cache.put(bp.block, &data);
        self.cache.get(bp.block).ok_or("ZFS: out of memory for block cache")
    }

    /// Reads the aligned run of [`READ_AROUND`] blocks holding `block` in one disk request
    /// (a disk request costs about the same for 1 block as for 16: under nested
    /// virtualization ~0.8 ms, nearly all of it the request itself), copies `block` to
    /// `out` and keeps the others unchecked in the cache: metadata written in one
    /// transaction group (dnodes, indirect blocks, directories) lies together on disk.
    ///
    /// # Returns
    /// Whether it read (`false`: not a disk, or the read failed; read `block` alone).
    fn read_around(&mut self, block: u64, out: &mut [u8; ZFS_BLOCK_SIZE]) -> bool {
        if !self.vdev.reads_from_disk() {
            // (wave15 GR: not for a pool wholly in RAM either)
            return false;
        }
        let first = block & !(READ_AROUND as u64 - 1);
        let end = (first + READ_AROUND as u64).min(self.vdev.total_blocks);
        if end <= block {
            return false;
        }
        let mut buf = alloc::vec![0u8; ZFS_BLOCK_SIZE * (end - first) as usize];
        if self.vdev.read(first, &mut buf).is_err() {
            return false;
        }
        for b in first..end {
            let data: &[u8; ZFS_BLOCK_SIZE] = buf[((b - first) as usize) * ZFS_BLOCK_SIZE..][..ZFS_BLOCK_SIZE].try_into().unwrap();
            if b == block {
                out.copy_from_slice(data);
            } else {
                self.cache.put_unverified(b, data);
            }
        }
        true
    }

    /// Reads the blocks of `bps` that are not cached yet, near ones in one disk request (up
    /// to a driver window), and caches each whose checksum matches. A block
    /// that fails is left out: [`Self::read_bp`] reads it again and reports the error.
    ///
    /// # Arguments
    /// * `bps` - Block pointers about to be read.
    pub fn prefetch(&mut self, bps: &[BlockPointer]) {
        let mut want: Vec<&BlockPointer> = bps.iter().filter(|bp| !bp.is_hole() && !self.cache.map.contains_key(&bp.block)).collect();
        if want.len() < 2 {
            return; // one block: read_bp reads it as cheaply
        }
        want.sort_unstable_by_key(|bp| bp.block);
        want.dedup_by_key(|bp| bp.block);
        // Runs: the wanted blocks within a driver window of each other in one run (a
        // request costs about the same whatever its size, so the blocks in between come
        // along, kept unchecked as by read_around); the runs then go to the driver
        // together, as few vectored requests as they fit in (Vdev::read_runs)
        let mut spans: Vec<(usize, usize)> = Vec::new(); // (first index in want, wanted blocks)
        let mut runs: Vec<(u64, Vec<u8>)> = Vec::new();
        let mut i = 0;
        while i < want.len() {
            let start = want[i].block;
            let mut n = 1;
            while i + n < want.len() && want[i + n].block < start + MAX_RUN as u64 && want[i + n].block - want[i + n - 1].block <= READ_AROUND as u64 {
                n += 1;
            }
            let len = (want[i + n - 1].block - start + 1) as usize;
            spans.push((i, n));
            runs.push((start, alloc::vec![0u8; len * ZFS_BLOCK_SIZE]));
            i += n;
        }
        if self.vdev.read_runs(&mut runs).is_err() {
            return;
        }
        for (&(i, n), (start, run)) in spans.iter().zip(runs.iter()) {
            let start = *start;
            let len = run.len() / ZFS_BLOCK_SIZE;
            self.cache.misses += n as u64;
            let mut next = 0;
            for b in 0..len {
                let data: &[u8; ZFS_BLOCK_SIZE] = run[b * ZFS_BLOCK_SIZE..(b + 1) * ZFS_BLOCK_SIZE].try_into().unwrap();
                let block = start + b as u64;
                if next < n && want[i + next].block == block {
                    let bp = want[i + next];
                    next += 1;
                    if Fletcher4::compute(&data[..bp.lsize as usize]) == bp.checksum {
                        self.cache.put(block, data);
                    }
                } else {
                    self.cache.put_unverified(block, data);
                }
            }
        }
    }

    /// Writes a batch of freshly allocated blocks, coalescing consecutive block numbers
    /// into multi-block device writes, and caches them.
    ///
    /// # Arguments
    /// * `blocks` - List of `(block_number, frame)` pairs to write and cache.
    ///
    /// # Returns
    /// `Ok(())` on successful writes, or an error string on I/O failure.
    pub fn write_blocks(&mut self, mut blocks: Vec<(u64, PhysFrame<Size4KiB>)>) -> Result<(), &'static str> {
        blocks.sort_unstable_by_key(|(b, _)| *b);
        // (w27-f: the runs go to the disk together, Vdev::write_runs, a vectored request's
        // worth at a time: at most that much is copied before it is written)
        let mut runs: Vec<(u64, Vec<u8>)> = Vec::new();
        let mut pending = 0usize;
        let mut i = 0;
        while i < blocks.len() {
            let start = blocks[i].0;
            let mut run: Vec<u8> = Vec::new();
            let mut n = 0;
            while i < blocks.len() && blocks[i].0 == start + n as u64 && n < MAX_RUN {
                run.extend_from_slice(frame_bytes(blocks[i].1));
                self.cache.put(blocks[i].0, frame_bytes(blocks[i].1));
                i += 1;
                n += 1;
            }
            if !runs.is_empty() && (runs.len() == BLOCK_READV_MAX || pending + run.len() > BLOCK_READV_TABLE) {
                self.vdev.write_runs(&runs)?;
                runs.clear();
                pending = 0;
            }
            pending += run.len();
            runs.push((start, run));
        }
        self.vdev.write_runs(&runs)
    }

    /// Finishes a transaction group: persists dirty bitmap blocks, writes the uberblock,
    /// then releases blocks freed during the group.
    ///
    /// # Arguments
    /// * `ub` - Active uberblock updated with allocation count and written to disk.
    ///
    /// # Returns
    /// `Ok(())` on successful commit, or an error string on flush/write failure.
    pub fn commit(&mut self, ub: &mut Uberblock) -> Result<(), &'static str> {
        // Blocks stay dirty until written, so a failed commit is redone by the next one
        let dirty: Vec<u64> = self.dirty_bitmap_blocks.keys().copied().collect();
        for idx in dirty {
            let mut block = [0u8; ZFS_BLOCK_SIZE];
            let first_word = idx as usize * ZFS_BLOCK_SIZE / 8;
            for (i, chunk) in block.chunks_exact_mut(8).enumerate() {
                if let Some(w) = self.bitmap.get(first_word + i) {
                    chunk.copy_from_slice(&w.to_le_bytes());
                }
            }
            self.vdev.write(self.label.bitmap_start + idx, &block)?;
            self.dirty_bitmap_blocks.remove(&idx);
        }
        self.vdev.flush()?;

        ub.allocated_blocks = self.allocated_blocks;
        ub.seal();
        let mut block = [0u8; ZFS_BLOCK_SIZE];
        unsafe {
            core::ptr::copy_nonoverlapping(ub as *const Uberblock as *const u8, block.as_mut_ptr(), core::mem::size_of::<Uberblock>());
        }
        self.vdev.write(self.label.ub_start + ub.txg % self.label.ub_count, &block)?;
        self.vdev.flush()?;

        // The new uberblock is durable: blocks freed in this group may now be reused
        let freed = core::mem::take(&mut self.pending_free);
        for b in freed {
            if b < self.label.total_blocks && self.is_used(b) {
                self.mark(b, false);
                self.allocated_blocks -= 1;
                self.cache.invalidate(b);
                self.vdev.discard(b); // wave15 GR: a RAM copy gives the block's memory back
            }
        }
        Ok(())
    }

    /// Returns the pool name as a UTF-8 string slice.
    ///
    /// # Returns
    /// UTF-8 string slice representing the pool name.
    pub fn pool_name_str(&self) -> &str {
        let len = self.pool_name.iter().position(|&b| b == 0).unwrap_or(self.pool_name.len());
        core::str::from_utf8(&self.pool_name[..len]).unwrap_or("hydrapool")
    }

    /// Returns the total capacity of the pool in bytes.
    ///
    /// # Returns
    /// Total capacity in bytes.
    pub fn total_capacity_bytes(&self) -> u64 {
        self.label.total_blocks * BLOCK
    }

    /// Returns the total number of bytes currently allocated in the pool.
    ///
    /// # Returns
    /// Total allocated bytes across the pool.
    pub fn allocated_bytes(&self) -> u64 {
        self.allocated_blocks * BLOCK
    }

    /// Returns the remaining free space in the pool in bytes.
    ///
    /// # Returns
    /// Free unallocated capacity in bytes.
    pub fn free_bytes(&self) -> u64 {
        self.total_capacity_bytes().saturating_sub(self.allocated_bytes())
    }

    /// Returns true if the pool's virtual device is backed by physical hardware.
    ///
    /// # Returns
    /// `true` if the underlying vdev is hardware-backed, or `false` if RAM-backed.
    pub fn is_hardware_backed(&self) -> bool {
        self.vdev.is_hardware_backed()
    }
}
