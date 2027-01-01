//! # Disks as the kernel sees them, below the pool
//!
//! Every disk the block drivers found, the pool's included: what the Linux block devices
//! (`/dev/sdX`, [`crate::compat::linux::blockdev`]) read and write. A block driver serves
//! several disks on its endpoint, addressed by unit (`args[3]`, see `hydra_rt::blockunits`
//! and `ipc/protocol.rs`): unit 0 is the pool view the ZFS file server uses, unit `1 + i`
//! the driver's disk `i` whole. This module uses only the whole-disk units.
//!
//! The ZFS file server calls the same driver through the same window without taking the
//! kernel's window lock, but only while it serves a request, and every request comes
//! from a kernel task that holds the file server's window. So a call here first takes the
//! file server's window, then the driver's: the two never overlap.
//!
//! Disk I/O is in bytes; the drivers move 4 KiB blocks, so partial blocks are read,
//! changed and written back. Nothing is cached: a write is on its way to the disk when
//! the call returns ([`flush`] empties the disk's own write cache).
//! w23-u: except a Linux program's writes to a USB disk ([`write_buffered`]), gathered
//! and written in larger pieces at the latest a second later, at `fsync`, `sync` or the
//! writer's close.

use alloc::string::String;
use alloc::vec::Vec;
use spin::Mutex;

use super::gpt;
use crate::ipc::protocol::{ENDPOINT_BLOCK_DEV, ENDPOINT_ZFS_SERVER, MSG_BLOCK_FLUSH, MSG_BLOCK_GET_SIZE, MSG_BLOCK_READ, MSG_BLOCK_REPLY, MSG_BLOCK_WRITE};
use crate::ipc::service;
use crate::ipc::Message;

/// Block size of the driver protocol.
pub const BLOCK: u64 = 4096;

const EIO: i64 = -5;
const EBUSY: i64 = -16;
const EAGAIN: i64 = -11; // wave16 GM
const ENODEV: i64 = -19;
const EINVAL: i64 = -22;
const ENOSPC: i64 = -28;

/// The block driver endpoints, in the order their disks are named (`sda`, `sdb`, ...).
/// A new block driver (USB storage) adds its endpoint here.
/// (wave15 GE: the NVMe disks last, so that the `sdX` names and numbers stay as they were.)
pub const ENDPOINTS: &[u32] = &[ENDPOINT_BLOCK_DEV, crate::ipc::protocol::ENDPOINT_USB_DISK, crate::ipc::protocol::ENDPOINT_NVME_DISK];

/// Longest a disk request may take (60 s, as the ZFS file server allows).
const DISK_TIMEOUT_TICKS: u64 = 6000;

/// One partition, as the kernel currently knows it (read from the table, or changed by
/// `BLKPG`).
#[derive(Clone, Debug)]
pub struct Partition {
    /// Partition number (1-based).
    pub number: u32,
    /// First byte on the disk.
    pub start: u64,
    /// Length in bytes.
    pub len: u64,
    /// What the partition table says about it (`None` for one added by `BLKPG` that the
    /// table does not have).
    pub entry: Option<gpt::Part>,
}

/// A disk.
#[derive(Clone, Debug)]
pub struct Disk {
    /// Linux name (`sda`).
    pub name: String,
    /// Driver endpoint.
    pub endpoint: u32,
    /// Whole-disk unit on that endpoint (`1 + i`).
    pub unit: u64,
    /// Size in bytes.
    pub bytes: u64,
    /// Logical sector size.
    pub sector_size: u32,
    /// Drive model.
    pub model: String,
    /// Removable media (USB sticks).
    pub removable: bool,
    /// The pool's bytes on this disk (`start..end`), if the pool is on it.
    pub pool: Option<(u64, u64)>,
    /// The partition table kind and disk GUID, if the disk has a table.
    pub table: Option<(gpt::Kind, gpt::Guid)>,
    /// The partitions.
    pub parts: Vec<Partition>,
    /// Changes of the partition list (Linux `diskseq`-like; device files compare it).
    pub generation: u64,
    /// wave15 GE: an NVMe namespace (`nvme0n1`): what its controller said.
    pub nvme: Option<NvmeFacts>,
    // wave16 GM begin
    /// Unique among every disk this boot (a disk plugged in again is a new one): open
    /// device files check it ([`alive`]).
    pub id: u64,
    /// Unplugged: the entry stays so the indexes of the others stay, but nothing reaches
    /// the driver for it any more.
    pub gone: bool,
    /// A USB disk's generation in the USB driver's list (`MSG_BLOCK_LIST`): another one
    /// under the same number is another disk.
    pub usb_gen: u32,
    // wave16 GM end
}

// wave15 GE begin
/// An NVMe namespace's controller facts (from the driver's `MSG_BLOCK_GET_SIZE` answer).
#[derive(Clone, Debug, Default)]
pub struct NvmeFacts {
    /// Controller serial number.
    pub serial: String,
    /// Firmware revision.
    pub firmware: String,
    /// The namespace ID.
    pub nsid: u32,
    /// Controller ID.
    pub cntlid: u16,
    /// PCI vendor ID.
    pub vid: u16,
    /// Warning and critical composite temperatures (kelvin, 0: not reported).
    pub wctemp: u16,
    /// (the critical one)
    pub cctemp: u16,
}

/// Whether `endpoint` is the NVMe driver's.
pub fn is_nvme(endpoint: u32) -> bool {
    endpoint == crate::ipc::protocol::ENDPOINT_NVME_DISK
}

/// The Linux name of partition `n` of disk `disk`: `sda1`, `nvme0n1p1`.
pub fn part_name(disk: &str, n: u32) -> String {
    if disk.ends_with(|c: char| c.is_ascii_digit()) {
        alloc::format!("{}p{}", disk, n)
    } else {
        alloc::format!("{}{}", disk, n)
    }
}

/// The ordinal of disk `idx` among the disks of its kind (SCSI disks `sdX`, NVMe
/// namespaces): its device numbers' base (`minor = 16 * ordinal + partition`).
pub fn ordinal(idx: usize) -> usize {
    let d = DISKS.lock();
    let Some(me) = d.get(idx) else { return idx };
    let nv = is_nvme(me.endpoint);
    // wave16 GM: a SCSI disk's number comes from its name (sdb: 1), so disks that come and
    // go do not renumber the others
    if !nv {
        return sd_index(&me.name).unwrap_or(idx);
    }
    d[..idx].iter().filter(|x| is_nvme(x.endpoint) == nv).count()
}

/// The index of the `k`th disk of a kind (`nvme`: NVMe namespaces, else SCSI disks).
pub fn by_ordinal(nvme: bool, k: usize) -> Option<usize> {
    let d = DISKS.lock();
    // wave16 GM: SCSI disks by their name's number; unplugged ones are not there
    if !nvme {
        return d.iter().position(|x| !x.gone && !is_nvme(x.endpoint) && sd_index(&x.name) == Some(k));
    }
    d.iter().enumerate().filter(|(_, x)| is_nvme(x.endpoint) == nvme).nth(k).map(|(i, _)| i)
}

// wave16 GM begin
/// The number of a SCSI disk name (`sda` 0, `sdz` 25, `sdaa` 26), the inverse of
/// [`disk_name`].
pub fn sd_index(name: &str) -> Option<usize> {
    let b = name.strip_prefix("sd")?.as_bytes();
    let l = |c: u8| c.is_ascii_lowercase().then(|| (c - b'a') as usize);
    match b {
        [a] => l(*a),
        [a, b2] => Some((l(*a)? + 1) * 26 + l(*b2)?),
        _ => None,
    }
}

/// The first SCSI disk name no present disk has (`taken`: the names in use), as Linux
/// gives a disk plugged in the lowest free letter.
pub fn free_sd_name(taken: &[String]) -> String {
    (0..26 * 27).map(disk_name).find(|n| !taken.iter().any(|t| t == n)).unwrap_or_else(|| disk_name(0))
}

/// Whether disk `idx` is still the disk `id` (not unplugged): what an open device file
/// checks before each request.
pub fn alive(idx: usize, id: u64) -> bool {
    DISKS.lock().get(idx).is_some_and(|d| d.id == id && !d.gone)
}

/// Disk ids, unique per boot.
static NEXT_ID: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(1);

fn new_id() -> u64 {
    NEXT_ID.fetch_add(1, core::sync::atomic::Ordering::Relaxed)
}
// wave16 GM end

/// Runs one NVMe admin command on the controller of disk `idx` and reads up to
/// `data.len()` bytes into `data`. Checked against the allow list
/// ([`super::nvmecmd::allowed`]) here and in the driver. When the pool is on that
/// controller, the command goes through zfs-server (the driver's window is shared, see
/// `via_zfs`). Returns the completion and the bytes read; a command the controller refused
/// is `Err((EIO, Some(completion)))`.
pub fn nvme_admin(idx: usize, cmd: &super::nvmecmd::AdminCmd, data: &mut [u8]) -> Result<(super::nvmecmd::AdminOut, usize), (i64, Option<super::nvmecmd::AdminOut>)> {
    use super::nvmecmd::{allowed, AdminOut, DATA_MAX, WIN_CMD, WIN_DATA, WIN_OUT};
    use super::zfs::fsproto::{FS_RAW_NVME, FS_REPLY};
    use crate::ipc::protocol::MSG_BLOCK_NVME;
    const EAGAIN: i64 = -11;
    const ENXIO: i64 = -6;
    const ENOSYS: i64 = -38;
    let room = data.len().min(DATA_MAX);
    let want = allowed(cmd, room).map_err(|e| (e, None))?.min(room);
    let (endpoint, unit) = {
        let d = DISKS.lock();
        let d = d.get(idx).ok_or((ENODEV, None))?;
        (d.endpoint, d.unit)
    };
    if !is_nvme(endpoint) {
        return Err((-25, None)); // ENOTTY
    }
    let shared = DISKS.lock().iter().any(|d| d.endpoint == endpoint && d.pool.is_some());
    let finish = |status: i64, n: u64, w: &[u8], data: &mut [u8]| {
        let out = AdminOut::from_bytes(&w[WIN_OUT..WIN_OUT + 16]).unwrap_or_default();
        if status < 0 {
            return Err((status, (status == EIO && out.status != 0).then_some(out)));
        }
        let n = (n as usize).min(want);
        data[..n].copy_from_slice(&w[WIN_DATA..WIN_DATA + n]);
        Ok((out, n))
    };
    if shared {
        if !service::is_online(ENDPOINT_ZFS_SERVER) {
            return Err((EAGAIN, None));
        }
        let _zfs = service::hold_window(ENDPOINT_ZFS_SERVER);
        if let Some(w) = service::window(ENDPOINT_ZFS_SERVER) {
            w[WIN_CMD..WIN_CMD + 32].copy_from_slice(&cmd.to_bytes());
            let how = (endpoint as u64) << 32 | (unit & 0x7FFF_FFFF) << 1;
            let r = service::call(ENDPOINT_ZFS_SERVER, Message::with_args(FS_RAW_NVME, [want as u64, 0, 0, how]), DISK_TIMEOUT_TICKS);
            let (status, n) = match r {
                Ok(m) if m.label == FS_REPLY => (m.args[0] as i64, m.args[1]),
                _ => (EIO, 0),
            };
            if !matches!(status, ENXIO | ENOSYS) {
                let Some(w) = service::window(ENDPOINT_ZFS_SERVER) else { return Err((ENODEV, None)) };
                return finish(status, n, w, data);
            }
        }
    }
    let r = call_raw(endpoint, MSG_BLOCK_NVME, [0, want as u64, 0, unit], |w| {
        w[WIN_CMD..WIN_CMD + 32].copy_from_slice(&cmd.to_bytes());
    });
    match r {
        Ok((status, n, w)) => finish(status, n, &w, data),
        Err(e) => Err((e, None)),
    }
}
// wave15 GE end

impl Disk {
    /// Whether the byte range `start..end` overlaps the pool.
    pub fn touches_pool(&self, start: u64, end: u64) -> bool {
        self.pool.map_or(false, |(a, b)| start < b && end > a)
    }

    /// The partition numbered `n`.
    pub fn part(&self, n: u32) -> Option<&Partition> {
        self.parts.iter().find(|p| p.number == n)
    }
}

/// The disks, in name order.
static DISKS: Mutex<Vec<Disk>> = Mutex::new(Vec::new());

/// A copy of the disk list.
pub fn disks() -> Vec<Disk> {
    DISKS.lock().clone()
}

/// A copy of disk `idx`.
pub fn disk(idx: usize) -> Option<Disk> {
    DISKS.lock().get(idx).cloned()
}

/// Linux name of the `n`th disk: `sda`..`sdz`, `sdaa`...
pub fn disk_name(n: usize) -> String {
    let mut s = String::from("sd");
    if n >= 26 {
        s.push((b'a' + (n / 26 - 1) as u8) as char);
    }
    s.push((b'a' + (n % 26) as u8) as char);
    s
}

// wave17 GB begin: USB disk requests that do not stall the system
//
// A request to a block driver is a hand-off ([`service::call`]): only the driver runs until it
// answers, and every other CPU's kernel entries wait, as the caller may hold kernel locks. A
// disk answers in microseconds to milliseconds; a USB stick may take hundreds of milliseconds
// per command and seconds for a flush, and a copy to it sends them back to back: the whole
// system stalled with it (the USB input task, a kernel task, did not run: the mouse froze).
// A Linux program's read, write or flush of a block device holds no kernel lock (its device
// calls run outside the descriptor table's lock): those requests to the USB driver are
// queued calls ([`service::call_queued_uninterruptible`]) when made inside [`queued_io`],
// unless the pool is on a USB disk (the file server then uses the same window under the
// kernel's hold of its own window, see the module documentation).

/// Tasks inside [`queued_io`].
static QUEUED_IO: Mutex<Vec<u64>> = Mutex::new(Vec::new());

/// Runs `f` (a block device read, write or flush for a Linux program, holding no kernel
/// lock) with its USB disk requests made as queued calls.
pub fn queued_io<R>(f: impl FnOnce() -> R) -> R {
    let me = crate::task::SCHEDULER.lock().current_task_id().0;
    QUEUED_IO.lock().push(me);
    let r = f();
    let mut q = QUEUED_IO.lock();
    if let Some(i) = q.iter().rposition(|&t| t == me) {
        q.swap_remove(i);
    }
    r
}

/// Whether a disk of driver `endpoint` holds the pool (zfs-server then uses the driver's
/// window too). Asked once per request (review 1: the answer may change in the middle).
fn pool_on(endpoint: u32) -> bool {
    DISKS.lock().iter().any(|d| d.endpoint == endpoint && d.pool.is_some())
}

/// Whether the current task's request to `endpoint` (`pooled`: [`pool_on`]) may be a queued
/// call.
fn queued_now(endpoint: u32, pooled: bool) -> bool {
    if endpoint != crate::ipc::protocol::ENDPOINT_USB_DISK || pooled || QUEUED_IO.lock().is_empty() {
        return false;
    }
    let me = crate::task::SCHEDULER.lock().current_task_id().0;
    QUEUED_IO.lock().contains(&me)
}

/// [`call`] as a queued call: the driver's window held quietly (other kernel code goes on),
/// the call not ended by a signal. If it ends without an answer (the deadline) the window
/// stays held until the driver is done with the request (it may still copy data out of the
/// window), or gone (at most twice the deadline).
fn call_queued<R>(endpoint: u32, label: u32, args: [u64; 4], with: impl FnOnce(&mut [u8]), after: impl FnOnce(&Message, &[u8]) -> R) -> Result<R, i64> {
    let _own = service::hold_window_queued(endpoint);
    let window = service::window(endpoint).ok_or(ENODEV)?;
    with(window);
    let r = service::call_queued_uninterruptible(endpoint, Message::with_args(label, args), DISK_TIMEOUT_TICKS);
    if r.is_err() {
        // (bounded: a driver that answers nothing for minutes is restarted by the supervisor,
        // which ends its requests)
        let me = crate::task::SCHEDULER.lock().current_task_id().0;
        let end = crate::arch::pit::ticks() + 2 * DISK_TIMEOUT_TICKS;
        while service::abandoned_by(endpoint, me) && crate::arch::pit::ticks() < end {
            crate::task::sleep_ms(10);
        }
    }
    let r = r?;
    if r.label != MSG_BLOCK_REPLY {
        return Err(EIO);
    }
    if (r.args[0] as i64) < 0 {
        return Err(r.args[0] as i64);
    }
    let window = service::window(endpoint).ok_or(ENODEV)?;
    Ok(after(&r, window))
}
/// The windows a hand-off call to driver `endpoint` takes (`pooled`: [`pool_on`]). With the
/// pool on one of its disks: the file server's, then the driver's (zfs-server fills the
/// driver's window for the pool's requests). Otherwise only the driver's: the file server
/// does not use it, and holding the file server's window while a slow stick works stopped
/// every file request meanwhile (review 1); before that, taking it first and then waiting
/// for the driver's (held by a queued caller for seconds) deadlocked: the driver could not
/// answer (fusefatfs's last flush at exit against fatbench's raw write, 2026-12-16).
fn hold_windows(endpoint: u32, pooled: bool) -> (service::WindowGuard, Option<service::WindowGuard>) {
    if pooled {
        let zfs = service::hold_window(ENDPOINT_ZFS_SERVER);
        (zfs, Some(service::hold_window(endpoint)))
    } else {
        (service::hold_window(endpoint), None)
    }
}
// wave17 GB end

/// Calls block driver `endpoint` with the file server's window and its own held; `with`
/// fills the window before the call, `after` reads it afterwards.
fn call<R>(endpoint: u32, label: u32, args: [u64; 4], with: impl FnOnce(&mut [u8]), after: impl FnOnce(&Message, &[u8]) -> R) -> Result<R, i64> {
    if !service::is_online(endpoint) {
        return Err(ENODEV);
    }
    let pooled = pool_on(endpoint); // (once: review 1)
    if queued_now(endpoint, pooled) {
        return call_queued(endpoint, label, args, with, after); // wave17 GB
    }
    let _held = hold_windows(endpoint, pooled); // wave17 GB
    let window = service::window(endpoint).ok_or(ENODEV)?;
    with(window);
    let r = service::call(endpoint, Message::with_args(label, args), DISK_TIMEOUT_TICKS)?;
    if r.label != MSG_BLOCK_REPLY {
        return Err(EIO);
    }
    if (r.args[0] as i64) < 0 {
        return Err(r.args[0] as i64);
    }
    let window = service::window(endpoint).ok_or(ENODEV)?;
    Ok(after(&r, window))
}

// wave14 GR begin
/// The disk request through zfs-server when the disk is the one it uses
/// ([`super::zfs::fsproto::FS_RAW_BLOCK`]): zfs-server attached that driver's window too and
/// fills it for its own requests at any time (those of vfs-server's clients), so the kernel
/// must not write there itself. NUC run B: the boot log and a file being written overwrote
/// each other in the window (28 KiB of the log held the file; a pool block failed its
/// checksum). `None`: not zfs-server's disk, or no zfs-server (or an older one): the caller
/// uses the driver directly (nothing else uses the window then).
fn via_zfs(endpoint: u32, unit: u64, block: u64, buf: &mut [u8], write: bool) -> Option<Result<(), i64>> {
    use super::zfs::fsproto::{FS_RAW_BLOCK, FS_REPLY, RAW_MAX};
    const ENXIO: i64 = -6;
    const ENOSYS: i64 = -38;
    const EAGAIN: i64 = -11;
    // (review: the disk zfs-server was seen to use: while zfs-server is not online, during
    // a restart, it may still use that window; requests for that disk wait for it)
    static ZFS_DISK: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);
    let tag = 1 << 63 | (endpoint as u64);
    if !service::is_online(ENDPOINT_ZFS_SERVER) {
        if ZFS_DISK.load(core::sync::atomic::Ordering::Relaxed) == tag {
            return Some(Err(EAGAIN));
        }
        return None;
    }
    let _zfs = service::hold_window(ENDPOINT_ZFS_SERVER);
    let window = service::window(ENDPOINT_ZFS_SERVER)?;
    for (i, chunk) in buf.chunks_mut(RAW_MAX).enumerate() {
        let at = block + (i * RAW_MAX) as u64 / BLOCK;
        if write {
            window[..chunk.len()].copy_from_slice(chunk);
        }
        let how = (endpoint as u64) << 32 | (unit & 0x7FFF_FFFF) << 1 | write as u64;
        let r = service::call(ENDPOINT_ZFS_SERVER, Message::with_args(FS_RAW_BLOCK, [chunk.len() as u64, 0, at, how]), DISK_TIMEOUT_TICKS);
        let status = match r {
            Ok(m) if m.label == FS_REPLY => m.args[0] as i64,
            _ => -5,
        };
        match status {
            0 => {
                if !write {
                    chunk.copy_from_slice(&window[..chunk.len()]);
                }
                ZFS_DISK.store(tag, core::sync::atomic::Ordering::Relaxed);
                static SAID: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);
                if !SAID.swap(true, core::sync::atomic::Ordering::Relaxed) {
                    crate::kprintln!("[blockdev] disk {} unit {}: requests go through zfs-server (its disk)", endpoint, unit);
                }
            }
            // (the first request tells: not its disk, or a server without these requests)
            ENXIO | ENOSYS if i == 0 => return None,
            e => return Some(Err(if e < 0 { e } else { -5 })),
        }
    }
    Some(Ok(()))
}
// wave14 GR end

/// w23-u: the most bytes of one request to block driver `endpoint`: the window, but for the
/// USB driver 240 KiB, two of its SCSI commands (it sends at most 120 KiB in one, as Linux's
/// usb-storage): a 256 KiB request was three commands, the last of 16 KiB, and a slow stick
/// takes about as long for a small command as for a large one.
fn io_max(endpoint: u32) -> usize {
    if endpoint == crate::ipc::protocol::ENDPOINT_USB_DISK {
        240 * 1024
    } else {
        service::WINDOW_SIZE
    }
}

/// Reads whole blocks of a disk from `block` into `buf` (a multiple of [`BLOCK`] long).
fn read_blocks(endpoint: u32, unit: u64, block: u64, buf: &mut [u8]) -> Result<(), i64> {
    if let Some(r) = via_zfs(endpoint, unit, block, buf, false) {
        return r;
    }
    let max = io_max(endpoint); // w23-u
    for (i, chunk) in buf.chunks_mut(max).enumerate() {
        let at = block + (i * max) as u64 / BLOCK;
        let n = chunk.len() as u64 / BLOCK;
        call(endpoint, MSG_BLOCK_READ, [at, n, 0, unit], |_| {}, |_, w| chunk.copy_from_slice(&w[..chunk.len()]))?;
    }
    Ok(())
}

/// Writes whole blocks of a disk from `data` at `block`.
fn write_blocks(endpoint: u32, unit: u64, block: u64, data: &[u8]) -> Result<(), i64> {
    // wave14 GR: (the data is copied: `via_zfs` takes a buffer it may fill)
    let mut copy = data.to_vec();
    if let Some(r) = via_zfs(endpoint, unit, block, &mut copy, true) {
        return r;
    }
    let max = io_max(endpoint); // w23-u
    for (i, chunk) in data.chunks(max).enumerate() {
        let at = block + (i * max) as u64 / BLOCK;
        let n = chunk.len() as u64 / BLOCK;
        call(endpoint, MSG_BLOCK_WRITE, [at, n, 0, unit], |w| w[..chunk.len()].copy_from_slice(chunk), |_, _| ())?;
    }
    Ok(())
}

/// Endpoint, unit and size of disk `idx`.
fn target(idx: usize) -> Result<(u32, u64, u64), i64> {
    target_as(idx, false)
}

/// [`target`]; `eject` true: also a disk being powered off ([`eject`]'s own request).
fn target_as(idx: usize, eject: bool) -> Result<(u32, u64, u64), i64> {
    let d = DISKS.lock();
    let d = d.get(idx).ok_or(ENODEV)?;
    if d.gone {
        return Err(ENODEV); // wave16 GM: unplugged (its unit may name another disk by now)
    }
    // (w23-u review 1: a USB disk powered off by `eject` takes no more requests: they would
    // only fail later, a gathered write's error lost at close)
    // (review 2: and one being powered off: see [`eject`])
    if d.endpoint == crate::ipc::protocol::ENDPOINT_USB_DISK && (EJECTED.lock().contains(&d.id) || (!eject && EJECTING.lock().contains(&d.id))) {
        return Err(ENODEV);
    }
    Ok((d.endpoint, d.unit, d.bytes))
}

// wave16 GM begin
/// Runs `f` with disk `idx`'s endpoint and unit word. A USB disk's unit word carries the
/// disk's generation ([`super::usblist::unit_word`]): the USB driver refuses (`ENODEV`) a
/// request whose number holds another disk now. After a restart of the USB driver its
/// numbers may name other disks, so no request goes out (a new one, or one again) before
/// the kernel made its disk list again with the new driver ([`usb_rescan`], which keeps a
/// stick it can tell for sure under its new number: [`usb_rebind`]); a request that failed
/// because the driver went away waits for that too (at most 15 s), then runs again with the
/// disk's number then. A disk pulled out or not recognised again fails (`ENODEV`).
fn with_target<R>(idx: usize, f: impl FnMut(u32, u64) -> Result<R, i64>) -> Result<R, i64> {
    with_target_in(idx, true, f)
}

/// [`with_target`]; `wait` false: no waiting for the driver or a rescan (one try, `EAGAIN`
/// while the USB driver is away or restarted).
fn with_target_in<R>(idx: usize, wait: bool, f: impl FnMut(u32, u64) -> Result<R, i64>) -> Result<R, i64> {
    with_target_as(idx, wait, false, f)
}

/// [`with_target_in`]; `eject` true: [`eject`]'s own request (see [`target_as`]).
fn with_target_as<R>(idx: usize, wait: bool, eject: bool, mut f: impl FnMut(u32, u64) -> Result<R, i64>) -> Result<R, i64> {
    let (ep, unit, _) = target_as(idx, eject)?;
    if ep != crate::ipc::protocol::ENDPOINT_USB_DISK {
        return f(ep, unit);
    }
    if !wait {
        if !service::is_online(ep) || usb_restarted() {
            return Err(EAGAIN);
        }
        let g = DISKS.lock().get(idx).map_or(0, |d| d.usb_gen);
        return f(ep, super::usblist::unit_word(unit, g));
    }
    let hz = crate::arch::pit::frequency_hz().max(1);
    let deadline = crate::arch::pit::ticks() + 15 * hz;
    let mut last = EIO;
    let mut again = false;
    loop {
        // The driver away or restarted: wait for the disk list made with the new one
        while !service::is_online(ep) || usb_restarted() {
            if crate::arch::pit::ticks() >= deadline {
                return Err(if again { last } else { ENODEV });
            }
            if service::is_online(ep) {
                crate::compat::linux::devices::usb_rescan_soon();
            }
            crate::task::sleep_ms(100);
        }
        let server = service::server_of(ep);
        let word = {
            let d = DISKS.lock();
            let d = d.get(idx).ok_or(ENODEV)?;
            if d.gone {
                return Err(ENODEV);
            }
            super::usblist::unit_word(d.unit, d.usb_gen)
        };
        if again {
            crate::kprintln!("[disks] USB disk request again after the driver's restart (disk {})", idx);
        }
        match f(ep, word) {
            Ok(r) => return Ok(r),
            Err(e) => {
                if service::is_online(ep) && service::server_of(ep) == server {
                    return Err(e); // (the disk's own error, or another disk under its number)
                }
                last = e;
                again = true;
            }
        }
    }
}
// wave16 GM end

/// Reads `buf.len()` bytes of disk `idx` at byte `offset` (any alignment); returns the
/// bytes read (fewer at the end of the disk). w23-u: what a USB disk's gathered writes
/// ([`write_buffered`]) hold is read from them.
pub fn read_at(idx: usize, offset: u64, buf: &mut [u8]) -> Result<usize, i64> {
    match wb_hold(idx, true) {
        Some(g) => wb_read(&g, offset, buf),
        None => read_direct(idx, offset, buf),
    }
}

/// [`read_at`] from the disk itself.
fn read_direct(idx: usize, offset: u64, buf: &mut [u8]) -> Result<usize, i64> {
    let (ep, _, bytes) = target(idx)?;
    if offset >= bytes {
        return Ok(0);
    }
    let len = (buf.len() as u64).min(bytes - offset) as usize;
    let mut done = 0usize;
    while done < len {
        let pos = offset + done as u64;
        let first = pos / BLOCK;
        let skip = (pos % BLOCK) as usize;
        // Aligned middle part straight into the caller's buffer, a window at a time
        if skip == 0 && len - done >= BLOCK as usize {
            let n = ((len - done) / BLOCK as usize * BLOCK as usize).min(io_max(ep)); // w23-u
            with_target(idx, |ep, unit| read_blocks(ep, unit, first, &mut buf[done..done + n]))?;
            if ep == crate::ipc::protocol::ENDPOINT_USB_DISK {
                io_count(idx, |s| (s.disk_reads, s.read_bytes) = (s.disk_reads + 1, s.read_bytes + n as u64)); // w23-u
            }
            done += n;
            continue;
        }
        let mut tmp = [0u8; BLOCK as usize];
        with_target(idx, |ep, unit| read_blocks(ep, unit, first, &mut tmp))?;
        if ep == crate::ipc::protocol::ENDPOINT_USB_DISK {
            io_count(idx, |s| (s.disk_reads, s.read_bytes) = (s.disk_reads + 1, s.read_bytes + BLOCK)); // w23-u
        }
        let n = (BLOCK as usize - skip).min(len - done);
        buf[done..done + n].copy_from_slice(&tmp[skip..skip + n]);
        done += n;
    }
    Ok(done)
}

/// Writes `data` to disk `idx` at byte `offset` (any alignment; partial blocks are read
/// first). Writes touching the pool are refused (`EBUSY`). w23-u: on the disk when it
/// returns (a USB disk's gathered writes are written first).
pub fn write_at(idx: usize, offset: u64, data: &[u8]) -> Result<usize, i64> {
    match wb_hold(idx, false) {
        Some(g) => {
            wb_with(&g, |e| e.ahead.clear());
            wb_drain(&g)?;
            write_direct(idx, offset, data)
        }
        None => write_direct(idx, offset, data),
    }
}

/// [`write_at`] to the disk itself.
fn write_direct(idx: usize, offset: u64, data: &[u8]) -> Result<usize, i64> {
    let (ep, _, bytes) = target(idx)?;
    if offset >= bytes {
        return if data.is_empty() { Ok(0) } else { Err(ENOSPC) };
    }
    let len = (data.len() as u64).min(bytes - offset) as usize;
    if disk(idx).map_or(false, |d| d.touches_pool(offset, offset + len as u64)) {
        return Err(EBUSY);
    }
    let mut done = 0usize;
    while done < len {
        let pos = offset + done as u64;
        let first = pos / BLOCK;
        let skip = (pos % BLOCK) as usize;
        if skip == 0 && len - done >= BLOCK as usize {
            let n = ((len - done) / BLOCK as usize * BLOCK as usize).min(io_max(ep)); // w23-u
            with_target(idx, |ep, unit| write_blocks(ep, unit, first, &data[done..done + n]))?;
            if ep == crate::ipc::protocol::ENDPOINT_USB_DISK {
                io_count(idx, |s| (s.disk_writes, s.write_bytes) = (s.disk_writes + 1, s.write_bytes + n as u64)); // w23-u
            }
            done += n;
            continue;
        }
        let n = (BLOCK as usize - skip).min(len - done);
        with_target(idx, |ep, unit| {
            let mut tmp = [0u8; BLOCK as usize];
            read_blocks(ep, unit, first, &mut tmp)?;
            tmp[skip..skip + n].copy_from_slice(&data[done..done + n]);
            write_blocks(ep, unit, first, &tmp)
        })?;
        // w23-u: a read and a write of a whole block for part of it
        if ep == crate::ipc::protocol::ENDPOINT_USB_DISK {
            io_count(idx, |s| (s.disk_reads, s.read_bytes, s.disk_writes, s.write_bytes) = (s.disk_reads + 1, s.read_bytes + BLOCK, s.disk_writes + 1, s.write_bytes + BLOCK));
        }
        done += n;
    }
    Ok(done)
}

// w23-u begin: gathered writes of USB disks
//
// Every write of a Linux program to a block device used to go to the disk before the call
// returned, a 512-byte write as a read and a write of a whole 4 KiB block. mkfs.fat writes a
// FAT one sector at a time: on the NUC (2026-12-21) `mkfs.fat -F32` of a 3.8 GB USB 2 stick
// made about 30,000 USB commands and took 2-3 minutes (Linux: seconds, its page cache gathers
// them). Now a program's writes to a USB disk (not holding the pool) are gathered in runs
// (`super::wbuf`: at most [`WB_RUNS`] of up to [`WB_MAX`] bytes, [`WB_TOTAL`] together), each
// written as one request when a write does not fit, at `fsync`, `sync`, the writer's close, a
// direct write, or [`WB_AGE_NS`] after the first write (the `blk-writeback` task). Reads of
// the disk see the runs. Aligned writes of [`WB_DIRECT_MIN`] or more go to the disk at once,
// as before. A failed run's error is told to the next write or flush of the disk (as Linux's
// writeback errors at fsync). Small reads one after another are read ahead ([`WB_AHEAD`],
// dropped at any write of the disk).

/// Most bytes a run gathers (1 MiB).
const WB_MAX: usize = 1 << 20;
/// Most runs of a disk (a FAT driver writes file data, a FAT sector and a directory entry).
const WB_RUNS: usize = 16;
/// Most bytes of a disk's runs together (4 MiB).
const WB_TOTAL: usize = 4 << 20;
/// (review 1) Bytes all USB disks' runs hold together before a write drains its own disk's
/// first: 12 MiB (with 8 USB disks at most, the bound is 12 MiB plus one disk's 4 MiB and
/// each disk's 240 KiB of read-ahead).
const WB_ALL: usize = 12 << 20;
/// A run is written at the latest this long after its first write (1 s).
const WB_AGE_NS: u64 = 1_000_000_000;
/// Read ahead of small reads one after another (240 KiB: two USB commands).
const WB_AHEAD: usize = 240 * 1024;
/// Block-aligned writes at least this long are not gathered (256 KiB).
const WB_DIRECT_MIN: usize = 256 * 1024;

/// A disk's requests and bytes since the last [`write_report`].
#[derive(Clone, Copy, Default)]
struct IoStat {
    /// Program writes, bytes, when the first came (ns).
    writes: u64,
    bytes: u64,
    first_ns: u64,
    /// Disk requests (read, write: one per driver call), their bytes, cache flushes.
    disk_reads: u64,
    read_bytes: u64,
    disk_writes: u64,
    write_bytes: u64,
    flushes: u64,
}

static IOSTAT: Mutex<Vec<(usize, IoStat)>> = Mutex::new(Vec::new());

/// Adds to disk `idx`'s counts.
fn io_count(idx: usize, f: impl FnOnce(&mut IoStat)) {
    let mut v = IOSTAT.lock();
    let i = match v.iter().position(|e| e.0 == idx) {
        Some(i) => i,
        None => {
            v.push((idx, IoStat::default()));
            v.len() - 1
        }
    };
    f(&mut v[i].1);
}

/// A disk's runs.
struct WbDisk {
    idx: usize,
    /// The disk's id (a stick plugged in later under the same index is another disk).
    id: u64,
    runs: super::wbuf::Runs,
    /// Read ahead of small reads one after another.
    ahead: super::wbuf::Ahead,
    /// Held by a task reading, writing or flushing the disk ([`WbGuard`]).
    busy: bool,
    /// When the runs got their first write (ns).
    since: u64,
    /// The error of a run the `blk-writeback` task failed to write (0: none).
    err: i64,
}

static WB: Mutex<Vec<WbDisk>> = Mutex::new(Vec::new());
static WB_TASK: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);

/// The id of disk `idx` if its writes are gathered: a USB disk not holding the pool.
fn wb_eligible(idx: usize) -> Option<u64> {
    let d = DISKS.lock();
    let d = d.get(idx)?;
    (d.endpoint == crate::ipc::protocol::ENDPOINT_USB_DISK && d.pool.is_none() && !d.gone && !ejected(d.id)).then_some(d.id)
}

/// Disk `idx`'s run held by this task: no other task reads, writes or flushes the disk
/// meanwhile.
struct WbGuard {
    idx: usize,
}

impl Drop for WbGuard {
    fn drop(&mut self) {
        if let Some(e) = WB.lock().iter_mut().find(|e| e.idx == self.idx) {
            e.busy = false;
        }
    }
}

/// Takes disk `idx`'s run (waiting while another task has it). `None` when the disk's writes
/// are not gathered, or (`create` false) it never had a run.
fn wb_hold(idx: usize, create: bool) -> Option<WbGuard> {
    let id = wb_eligible(idx)?;
    let mut looks = 0u32;
    loop {
        {
            let mut w = WB.lock();
            // (w23-u review 2: a disk being powered off meanwhile gathers nothing more: its
            // writes go straight to it, and fail (`ENODEV`), instead of waiting here and then
            // being lost)
            if ejected(id) {
                return None;
            }
            match w.iter().position(|e| e.idx == idx) {
                None if !create => return None,
                None => {
                    w.push(WbDisk { idx, id, runs: wb_runs(), ahead: super::wbuf::Ahead::new(), busy: true, since: 0, err: 0 });
                    return Some(WbGuard { idx });
                }
                Some(p) if !w[p].busy => {
                    if w[p].id != id {
                        // (another disk now: the pulled one's writes are lost with it)
                        if !w[p].runs.is_empty() {
                            crate::kprintln!("[blockdev] disk {}: {} KiB of gathered writes lost (the disk was pulled out)", idx, w[p].runs.bytes() / 1024);
                        }
                        w[p] = WbDisk { idx, id, runs: wb_runs(), ahead: super::wbuf::Ahead::new(), busy: false, since: 0, err: 0 };
                        if !create {
                            return None;
                        }
                    }
                    w[p].busy = true;
                    return Some(WbGuard { idx });
                }
                Some(_) => {}
            }
        }
        // (as the kernel's window wait: yielding first, then short sleeps)
        looks += 1;
        if looks < 1024 {
            crate::task::yield_now();
        } else {
            crate::task::sleep_until_ns(crate::arch::pit::now_ns() + 250_000);
        }
    }
}

/// Takes disk `idx`'s run if it holds gathered writes and no task has it (no waiting).
fn wb_try_hold(idx: usize) -> Option<WbGuard> {
    let mut w = WB.lock();
    let e = w.iter_mut().find(|e| e.idx == idx && !e.busy && !e.runs.is_empty())?;
    if ejected(e.id) {
        return None;
    }
    e.busy = true;
    Some(WbGuard { idx })
}

fn wb_runs() -> super::wbuf::Runs {
    super::wbuf::Runs::new(WB_MAX, WB_RUNS, WB_TOTAL)
}

/// Runs `f` on the held runs.
fn wb_with<R>(g: &WbGuard, f: impl FnOnce(&mut WbDisk) -> R) -> R {
    let mut w = WB.lock();
    let e = w.iter_mut().find(|e| e.idx == g.idx).expect("held run");
    f(e)
}

/// Writes the held runs to the disk and empties them. Their blocks written only in part are
/// read first. A failed run is dropped (`EAGAIN`, the USB driver restarting, keeps the runs
/// not written yet); a failure of the `blk-writeback` task's earlier write is told here once.
fn wb_drain(g: &WbGuard) -> Result<(), i64> {
    let err = wb_with(g, |e| core::mem::replace(&mut e.err, 0));
    let runs = wb_with(g, |e| e.runs.take());
    wb_write_runs(g, runs, err)
}

/// Writes `runs` (taken from the held set) to the disk; `err` an earlier failure to tell.
fn wb_write_runs(g: &WbGuard, mut runs: Vec<super::wbuf::Run>, err: i64) -> Result<(), i64> {
    let idx = g.idx;
    wb_with(g, |e| e.ahead.clear());
    let mut first_err = 0;
    while !runs.is_empty() {
        let mut run = runs.remove(0);
        let r = (|| {
            for b in run.partial() {
                let mut tmp = alloc::vec![0u8; BLOCK as usize];
                read_direct(idx, b * BLOCK, &mut tmp)?;
                run.fill(b, &tmp);
            }
            write_direct(idx, run.start * BLOCK, &run.data).map(|_| ())
        })();
        match r {
            Ok(()) => {}
            Err(EAGAIN) => {
                // (nothing gathered meanwhile: the runs were held)
                runs.insert(0, run);
                wb_with(g, |e| {
                    e.runs.restore(runs);
                    // (review 1: the earlier failure kept for the next write or flush)
                    if err < 0 {
                        e.err = err;
                    } else if first_err < 0 {
                        e.err = first_err;
                    }
                });
                return Err(EAGAIN);
            }
            Err(e) => {
                crate::kprintln!("[blockdev] disk {}: {} KiB of gathered writes at block {} could not be written: errno {}", idx, run.bytes() / 1024, run.start, -e);
                if first_err == 0 {
                    first_err = e;
                }
            }
        }
    }
    match (err, first_err) {
        (e, _) if e < 0 => Err(e),
        (_, e) if e < 0 => Err(e),
        _ => Ok(()),
    }
}

/// [`read_at`] with disk `idx`'s runs held: the disk, then what the runs hold over it.
fn wb_read(g: &WbGuard, offset: u64, buf: &mut [u8]) -> Result<usize, i64> {
    let (_, _, bytes) = target(g.idx)?;
    if offset >= bytes {
        return Ok(0);
    }
    let n = (buf.len() as u64).min(bytes - offset) as usize;
    let (covered, ahead) = wb_with(g, |e| (e.runs.covers(offset, n), e.ahead.get(offset, &mut buf[..n])));
    if !covered && !ahead {
        match wb_with(g, |e| e.ahead.plan(offset, n, WB_AHEAD, bytes)) {
            Some((at, len)) => {
                let mut data = alloc::vec![0u8; len];
                read_direct(g.idx, at, &mut data)?;
                wb_with(g, |e| {
                    e.ahead.set(at, data);
                    e.ahead.get(offset, &mut buf[..n])
                });
            }
            None => {
                read_direct(g.idx, offset, &mut buf[..n])?;
            }
        }
    }
    wb_with(g, |e| {
        e.ahead.seen(offset, n);
        e.runs.overlay(offset, &mut buf[..n])
    });
    Ok(n)
}

/// A Linux program's write (`write`, `pwrite` of `/dev/sdX`, `/dev/sdXN`, a mapped device's
/// disk): as [`write_at`], but a USB disk's write may be gathered and reach the disk later
/// (see above); [`flush`] writes it.
pub fn write_buffered(idx: usize, offset: u64, data: &[u8]) -> Result<usize, i64> {
    let (_, _, bytes) = target(idx)?;
    if offset >= bytes {
        return if data.is_empty() { Ok(0) } else { Err(ENOSPC) };
    }
    let Some(g) = wb_hold(idx, true) else { return write_at(idx, offset, data) };
    let len = (data.len() as u64).min(bytes - offset) as usize;
    let data = &data[..len];
    io_count(idx, |s| {
        if s.writes == 0 {
            s.first_ns = crate::arch::pit::now_ns();
        }
        s.writes += 1;
        s.bytes += len as u64;
    });
    let err = wb_with(&g, |e| {
        e.ahead.clear();
        core::mem::replace(&mut e.err, 0)
    });
    if err < 0 {
        return Err(err);
    }
    if offset % BLOCK == 0 && len % BLOCK as usize == 0 && len >= WB_DIRECT_MIN {
        wb_drain(&g)?;
        return write_direct(idx, offset, data);
    }
    // (review 1: all disks together hold at most WB_ALL: past it, review 2: the runs of the
    // disk that gathered first go out (taken only if no task holds them, never waited for:
    // two writers could wait for each other's disk); this disk's when that is this one or
    // busy)
    if WB.lock().iter().map(|e| e.runs.bytes()).sum::<usize>() >= WB_ALL {
        let oldest = {
            let w = WB.lock();
            w.iter().filter(|e| !e.runs.is_empty()).min_by_key(|e| e.since).map(|e| e.idx)
        };
        match oldest.filter(|&o| o != idx).and_then(wb_try_hold) {
            Some(o) => match wb_drain(&o) {
                Ok(()) | Err(EAGAIN) => {}
                Err(e) => wb_with(&o, |w| w.err = e), // (told to that disk's next write or flush)
            },
            None => wb_drain(&g)?,
        }
    }
    loop {
        match wb_with(&g, |e| {
            let was = e.runs.is_empty();
            let r = e.runs.put(offset, data);
            if r.is_ok() && was {
                e.since = crate::arch::pit::now_ns();
            }
            r
        }) {
            Ok(()) => break,
            Err(super::wbuf::Need::Drain) => wb_drain(&g)?,
            // (review 1: a write larger than a run: the runs first, then it as it is)
            Err(super::wbuf::Need::TooBig) => {
                wb_drain(&g)?;
                return write_direct(idx, offset, data);
            }
            Err(super::wbuf::Need::WriteRun(i)) => {
                let run = wb_with(&g, |e| e.runs.take_run(i));
                wb_write_runs(&g, alloc::vec![run], 0)?;
            }
            Err(super::wbuf::Need::Block(b)) => {
                let mut tmp = alloc::vec![0u8; BLOCK as usize];
                read_direct(idx, b * BLOCK, &mut tmp)?;
                wb_with(&g, |e| e.runs.fill(b, &tmp, offset, len));
            }
        }
    }
    drop(g);
    if !WB_TASK.swap(true, core::sync::atomic::Ordering::AcqRel) {
        crate::task::spawn("blk-writeback", wb_task, crate::task::TaskPriority::Normal);
    }
    Ok(len)
}

/// Writes the runs older than [`WB_AGE_NS`]; ends when no run is left.
fn wb_task() {
    use core::sync::atomic::Ordering;
    loop {
        crate::task::sleep_ms(200);
        let now = crate::arch::pit::now_ns();
        let due: Vec<usize> = WB.lock().iter().filter(|e| !e.runs.is_empty() && now.saturating_sub(e.since) >= WB_AGE_NS).map(|e| e.idx).collect();
        for idx in due {
            // (a kernel task holding no lock: queued calls)
            queued_io(|| match wb_hold(idx, false) {
                Some(g) => match wb_drain(&g) {
                    Ok(()) | Err(EAGAIN) => {}
                    Err(e) => wb_with(&g, |w| w.err = e),
                },
                None => {
                    // (the disk is gone: what it gathered goes with it)
                    let mut w = WB.lock();
                    if let Some(i) = w.iter().position(|e| e.idx == idx && !e.busy) {
                        let lost = w[i].runs.bytes();
                        w.swap_remove(i);
                        drop(w);
                        crate::kprintln!("[blockdev] disk {}: gone with {} KiB of gathered writes", idx, lost / 1024);
                    }
                }
            });
        }
        let left = || WB.lock().iter().any(|e| !e.runs.is_empty());
        if !left() {
            WB_TASK.store(false, Ordering::Release);
            if !left() || WB_TASK.swap(true, Ordering::AcqRel) {
                break;
            }
        }
    }
    crate::task::exit();
}

/// Logs what the program writes of disk `idx` (`name`, `/dev/sdXN`) cost since the last
/// report, when a device file written to is closed: `[blockdev] sdb1: closed after writing:
/// ...` (program writes, disk requests and bytes, cache flushes).
pub fn write_report(idx: usize, name: &str) {
    let s = {
        let mut v = IOSTAT.lock();
        match v.iter().position(|e| e.0 == idx) {
            Some(i) => core::mem::take(&mut v[i].1),
            None => return,
        }
    };
    let ms = if s.writes > 0 { crate::arch::pit::now_ns().saturating_sub(s.first_ns) / 1_000_000 } else { 0 };
    crate::kprintln!(
        "[blockdev] {}: closed after writing: {} writes ({} KiB) in {} ms; disk requests: {} writes ({} KiB), {} reads ({} KiB), {} cache flushes",
        name,
        s.writes,
        s.bytes / 1024,
        ms,
        s.disk_writes,
        s.write_bytes / 1024,
        s.disk_reads,
        s.read_bytes / 1024,
        s.flushes
    );
}
// w23-u end

/// Writes zeros over `len` bytes at `offset` (`BLKZEROOUT`, `BLKDISCARD`).
pub fn zero_range(idx: usize, offset: u64, len: u64) -> Result<(), i64> {
    let chunk = alloc::vec![0u8; service::WINDOW_SIZE];
    let mut done = 0u64;
    while done < len {
        let n = (len - done).min(chunk.len() as u64) as usize;
        write_at(idx, offset + done, &chunk[..n])?;
        done += n as u64;
    }
    Ok(())
}

// w31-s begin: discards (TRIM)
/// Whether disk `idx` takes discards, by disk id: the most bytes one request names, 0 for
/// none (asked of the driver once per disk, [`crate::ipc::protocol::MSG_BLOCK_DISCARD`]
/// with a count of 0).
static DISCARD_MAX: Mutex<Vec<(u64, u64)>> = Mutex::new(Vec::new());

/// The most bytes disk `idx` discards in one request, 0 when it takes no discards (no TRIM,
/// no UNMAP, or a driver without discards). Asked of the driver the first time (without
/// waiting for a USB driver that is away: 0 then, asked again later).
pub fn discard_max(idx: usize) -> u64 {
    use crate::ipc::protocol::MSG_BLOCK_DISCARD;
    let Some(id) = DISKS.lock().get(idx).filter(|d| !d.gone).map(|d| d.id) else { return 0 };
    if let Some(&(_, m)) = DISCARD_MAX.lock().iter().find(|(i, _)| *i == id) {
        return m;
    }
    let r = with_target_in(idx, false, |ep, unit| call(ep, MSG_BLOCK_DISCARD, [0, 0, 0, unit], |_| {}, |r, _| r.args[1]));
    let m = match r {
        Ok(blocks) => blocks.saturating_mul(BLOCK),
        // (review 1: only "no discards" is remembered; anything else is asked again)
        Err(-95) | Err(-38) => 0, // EOPNOTSUPP, ENOSYS (a driver without MSG_BLOCK_DISCARD)
        Err(_) => return 0,
    };
    let mut c = DISCARD_MAX.lock();
    if c.len() > 64 {
        c.remove(0);
    }
    c.push((id, m));
    m
}

/// [`discard_max`] as far as it is known, without asking the driver (0 when not known yet):
/// for the sysfs records, made while the file server's window may be held.
pub fn discard_max_known(idx: usize) -> u64 {
    let Some(id) = DISKS.lock().get(idx).filter(|d| !d.gone).map(|d| d.id) else { return 0 };
    DISCARD_MAX.lock().iter().find(|(i, _)| *i == id).map_or(0, |&(_, m)| m)
}

/// [`discard_max_known`] of the disk with id `id`.
pub fn discard_max_of_id(id: u64) -> u64 {
    DISCARD_MAX.lock().iter().find(|(i, _)| *i == id).map_or(0, |&(_, m)| m)
}

/// Discards `len` bytes at `offset` of disk `idx` (`BLKDISCARD`, a mapped device's
/// discard): the whole 4 KiB blocks inside the range (a discard is a hint: the parts of
/// blocks at the ends stay, as a disk with a larger discard granularity does on Linux).
/// `EOPNOTSUPP` when the disk takes no discards; `EBUSY` for a range touching the pool.
/// Gathered writes are written first (a later write-back must not bring back what was
/// discarded).
pub fn discard(idx: usize, offset: u64, len: u64) -> Result<(), i64> {
    use crate::ipc::protocol::MSG_BLOCK_DISCARD;
    const EOPNOTSUPP: i64 = -95;
    let max = discard_max(idx);
    if max == 0 {
        return Err(EOPNOTSUPP);
    }
    let (_, _, bytes) = target(idx)?;
    let end = offset.checked_add(len).ok_or(EINVAL)?;
    if end > bytes {
        return Err(EINVAL);
    }
    if disk(idx).map_or(false, |d| d.touches_pool(offset, end)) {
        return Err(EBUSY);
    }
    if let Some(g) = wb_hold(idx, false) {
        wb_with(&g, |e| e.ahead.clear());
        wb_drain(&g)?;
    }
    let (mut first, last) = (offset.div_ceil(BLOCK), end / BLOCK);
    let per = (max / BLOCK).max(1);
    while first < last {
        let n = (last - first).min(per);
        with_target(idx, |ep, unit| call(ep, MSG_BLOCK_DISCARD, [first, n, 0, unit], |_| {}, |_, _| ()))?;
        first += n;
    }
    Ok(())
}
// w31-s end

/// Empties the write cache of disk `idx` (w23-u: its gathered writes written first).
pub fn flush(idx: usize) -> Result<(), i64> {
    if let Some(g) = wb_hold(idx, false) {
        wb_drain(&g)?;
    }
    io_count(idx, |s| s.flushes += 1);
    with_target(idx, |ep, unit| call(ep, MSG_BLOCK_FLUSH, [0, 0, 0, unit], |_| {}, |_, _| ())) // wave16 GM: a restarted USB driver
}

// w23-u begin
/// "Powers off" USB disk `idx` (udisks2's PowerOff through the USB device's sysfs `remove`):
/// its gathered writes written, then the USB driver flushes the cache, stops the unit,
/// disables the port and forgets the device (`MSG_BLOCK_EJECT`). The disk leaves the list
/// at the next rescan, as if unplugged. `EINVAL` for a disk that is not a USB disk or holds
/// the pool. A disk powered off already: nothing more (udisks2's PowerOff stops the unit
/// through `SG_IO` and then writes `remove`; `eject` sends START STOP UNIT with LoEj).
pub fn eject(idx: usize) -> Result<(), i64> {
    let d = disk(idx).ok_or(ENODEV)?;
    if d.gone || EJECTED.lock().contains(&d.id) {
        return Ok(());
    }
    if d.endpoint != crate::ipc::protocol::ENDPOINT_USB_DISK || d.pool.is_some() {
        return Err(EINVAL);
    }
    // (review 2: the gathered writes written out with the disk's run held, so nothing is
    // gathered meanwhile; then, still holding it, the disk marked as being powered off before
    // the driver's request (up to 15 s): from then on every other read or write fails
    // (`ENODEV`) and none is gathered, so none can be reported done and then lost)
    let g = wb_hold(idx, false);
    if let Some(g) = &g {
        wb_drain(g)?;
    }
    {
        let mut e = EJECTING.lock();
        if e.contains(&d.id) {
            return Ok(()); // (another task is powering it off)
        }
        e.push(d.id);
    }
    drop(g);
    io_count(idx, |s| s.flushes += 1);
    let r = with_target_as(idx, true, true, |ep, unit| call(ep, crate::ipc::protocol::MSG_BLOCK_EJECT, [0, 0, 0, unit], |_| {}, |_, _| ()));
    if r.is_ok() {
        let mut e = EJECTED.lock();
        if e.len() >= 64 {
            e.remove(0);
        }
        e.push(d.id);
    }
    EJECTING.lock().retain(|&x| x != d.id);
    r?;
    // (review 1: its gathered-write entry goes, written out above; review 2: anything still
    // in it is said, as the `blk-writeback` task does)
    WB.lock().retain(|e| {
        if e.idx != idx || e.busy {
            return true;
        }
        if !e.runs.is_empty() {
            crate::kprintln!("[blockdev] disk {}: {} KiB of gathered writes lost (the disk was powered off)", idx, e.runs.bytes() / 1024);
        }
        false
    });
    Ok(())
}

/// Whether disk `idx` was powered off by [`eject`].
pub fn powered_off(idx: usize) -> bool {
    disk(idx).is_some_and(|d| EJECTED.lock().contains(&d.id))
}

/// Whether disk `id` is powered off, or being powered off, by [`eject`].
fn ejected(id: u64) -> bool {
    EJECTED.lock().contains(&id) || EJECTING.lock().contains(&id)
}

/// The disks [`eject`] is powering off now (the driver's request running).
static EJECTING: Mutex<Vec<u64>> = Mutex::new(Vec::new());

/// The disks (`Disk::id`) [`eject`] powered off (the newest 64).
static EJECTED: Mutex<Vec<u64>> = Mutex::new(Vec::new());
// w23-u end

// wave16 GM begin
/// [`flush`] without waiting for a USB driver that went away or restarted (`EAGAIN` then):
/// for a device file's close.
pub fn flush_nowait(idx: usize) -> Result<(), i64> {
    // w23-u: the gathered writes too (kept for the change task's flush while the driver is away)
    if let Ok((ep, _, _)) = target(idx) {
        if ep == crate::ipc::protocol::ENDPOINT_USB_DISK && (!service::is_online(ep) || usb_restarted()) {
            return Err(EAGAIN);
        }
    }
    if let Some(g) = wb_hold(idx, false) {
        wb_drain(&g)?;
    }
    io_count(idx, |s| s.flushes += 1);
    with_target_in(idx, false, |ep, unit| call(ep, MSG_BLOCK_FLUSH, [0, 0, 0, unit], |_| {}, |_, _| ()))
}
// wave16 GM end

/// Empties the write cache of every disk but the pool's (the file server flushes that
/// one at its commits). wave16 GM: not waiting for a USB driver that restarts: such a
/// disk's flush is left to the change task (`devices::flush_later`), which waits.
pub fn flush_all() {
    let n = DISKS.lock().len();
    for i in 0..n {
        if disk(i).map_or(false, |d| d.pool.is_none() && !d.gone) && flush_nowait(i) == Err(EAGAIN) {
            if let Some(d) = disk(i) {
                crate::compat::linux::devices::flush_later(i, d.id);
            }
        }
    }
}

/// Reads the partition table of disk `idx`.
fn read_table(idx: usize, bytes: u64) -> Option<gpt::Table> {
    let mut read = |off: u64, buf: &mut [u8]| read_at(idx, off, buf).map_or(false, |n| n == buf.len());
    gpt::read_table(&mut read, bytes)
}

/// The partitions of a table.
fn partitions(t: &Option<gpt::Table>) -> Vec<Partition> {
    t.as_ref().map_or_else(Vec::new, |t| {
        t.parts.iter().filter(|p| p.number <= 15).map(|p| Partition { number: p.number, start: p.start, len: p.len, entry: Some(p.clone()) }).collect()
    })
}

/// Finds the disks of every block driver (at boot, once the file server runs).
pub fn scan() {
    let mut found: Vec<Disk> = Vec::new();
    for &ep in ENDPOINTS {
        for unit in 1..=32u64 {
            let info = call(ep, MSG_BLOCK_GET_SIZE, [0, 0, 0, unit], |_| {}, |r, w| {
                let model = core::str::from_utf8(&w[..40]).unwrap_or("").trim_end_matches(|c: char| c == ' ' || c == '\0');
                let sector = u32::from_le_bytes(w[40..44].try_into().unwrap());
                let flags = u32::from_le_bytes(w[44..48].try_into().unwrap());
                let pool_base = u64::from_le_bytes(w[48..56].try_into().unwrap());
                let pool_blocks = u64::from_le_bytes(w[56..64].try_into().unwrap());
                (r.args[1], String::from(model.trim()), sector, flags, pool_base, pool_blocks)
            });
            // USB disk numbers can have gaps (a stick unplugged): look at all of them
            let Ok((blocks, model, sector, flags, pool_base, pool_blocks)) = info else {
                if ep == crate::ipc::protocol::ENDPOINT_USB_DISK && unit < 8 {
                    continue;
                }
                break;
            };
            let pool = (flags & 2 != 0).then_some((pool_base * BLOCK, (pool_base + pool_blocks) * BLOCK));
            // wave15 GE: an NVMe namespace's facts follow the description (see nvme-driver)
            let nvme = if is_nvme(ep) {
                call(ep, MSG_BLOCK_GET_SIZE, [0, 0, 0, unit], |_| {}, |_, w| {
                    let t = |a: usize, b: usize| String::from(core::str::from_utf8(&w[a..b]).unwrap_or("").trim_end_matches(|c: char| c == ' ' || c == '\0'));
                    let h = |a: usize| u16::from_le_bytes([w[a], w[a + 1]]);
                    NvmeFacts { serial: t(64, 84), firmware: t(84, 92), nsid: u32::from_le_bytes(w[92..96].try_into().unwrap()), cntlid: h(96), vid: h(98), wctemp: h(100), cctemp: h(102) }
                })
                .ok()
            } else {
                None
            };
            let name = match &nvme {
                Some(f) => alloc::format!("nvme0n{}", f.nsid),
                None => disk_name(found.iter().filter(|d| d.nvme.is_none()).count()),
            };
            found.push(Disk {
                nvme,
                name,
                endpoint: ep,
                unit,
                bytes: blocks * BLOCK,
                sector_size: if sector == 0 { 512 } else { sector },
                model,
                removable: flags & 1 != 0,
                pool,
                table: None,
                parts: Vec::new(),
                generation: 1,
                // wave16 GM begin
                id: new_id(),
                gone: false,
                usb_gen: 0,
                // wave16 GM end
            });
        }
    }
    // wave16 GM begin: the USB disks' generations, and the list's generation the hot-plug
    // checks start from
    // (and the driver they belong to: another one later is a restart, `usb_restarted`)
    let server = service::server_of(crate::ipc::protocol::ENDPOINT_USB_DISK);
    if let Ok((gen, list)) = usb_list() {
        for d in found.iter_mut().filter(|d| d.endpoint == crate::ipc::protocol::ENDPOINT_USB_DISK) {
            if let Some(r) = list.iter().find(|r| r.disk as u64 + 1 == d.unit) {
                d.usb_gen = r.generation;
            }
        }
        USB_SERVER.store(server, core::sync::atomic::Ordering::Release);
        USB_GEN_SEEN.store(gen, core::sync::atomic::Ordering::Release);
    } else {
        USB_GEN_SEEN.store(u64::MAX, core::sync::atomic::Ordering::Release);
    }
    // wave16 GM end
    *DISKS.lock() = found.clone();
    for (i, d) in found.iter().enumerate() {
        let t = read_table(i, d.bytes);
        let trim = discard_max(i) > 0; // w31-s: asked once, here
        let mut all = DISKS.lock();
        all[i].table = t.as_ref().map(|t| (t.kind, t.disk_guid));
        all[i].parts = partitions(&t);
        crate::kprintln!(
            "[disks] {}: '{}' {} MiB on endpoint {:#x} unit {}, {} partitions{}{}",
            d.name,
            d.model,
            d.bytes >> 20,
            d.endpoint,
            d.unit,
            all[i].parts.len(),
            match d.pool {
                Some((a, b)) => alloc::format!(", the pool at {}..{} MiB", a >> 20, b >> 20),
                None => String::new(),
            },
            if trim { ", discards" } else { "" }
        );
    }
}

// wave16 GM begin
pub use super::usblist::{usb_diff, usb_rebind, UsbListed};

/// The USB driver's disk list generation the disk list was last made from (`u64::MAX`:
/// not yet; the hot-plug checks start once the boot scan set it).
pub static USB_GEN_SEEN: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(u64::MAX);

/// The USB driver (its task: `service::server_of`) the disk list was last made with. Another
/// one answering means it restarted: its numbers may name other disks now.
static USB_SERVER: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);

/// Whether the USB driver restarted since the disk list was last made: no USB disk request
/// goes out before [`usb_rescan`] made it again ([`with_target`]; the hot-plug task looks).
pub fn usb_restarted() -> bool {
    use core::sync::atomic::Ordering;
    let ep = crate::ipc::protocol::ENDPOINT_USB_DISK;
    USB_GEN_SEEN.load(Ordering::Acquire) != u64::MAX && service::is_online(ep) && service::server_of(ep) != USB_SERVER.load(Ordering::Acquire)
}

/// The USB driver's disks and its list generation.
fn usb_list() -> Result<(u64, Vec<UsbListed>), i64> {
    call(crate::ipc::protocol::ENDPOINT_USB_DISK, crate::ipc::protocol::MSG_BLOCK_LIST, [0; 4], |_| {}, |r, w| {
        let rec = crate::ipc::protocol::BLOCK_LIST_RECORD;
        let n = (r.args[1] as usize).min(w.len() / rec);
        (r.args[2], super::usblist::parse_usb_list(w, n, rec))
    })
}

/// wave18 GB: the USB driver's disk list as its records (`compat::linux::hwinfo::capture_usb`),
/// made like the rescan's (a queued call inside [`queued_io`]: the hot-plug task's).
pub fn usb_list_records() -> Result<Vec<u8>, i64> {
    call(crate::ipc::protocol::ENDPOINT_USB_DISK, crate::ipc::protocol::MSG_BLOCK_LIST, [0; 4], |_| {}, |r, w| {
        let rec = crate::ipc::protocol::BLOCK_LIST_RECORD;
        let n = (r.args[1] as usize).min(w.len() / rec);
        w[..n * rec].to_vec()
    })
}

/// A disk's `MSG_BLOCK_GET_SIZE` answer: blocks, model, sector size, flags, pool base and
/// blocks.
fn describe(ep: u32, word: u64) -> Result<(u64, String, u32, u32, u64, u64), i64> {
    call(ep, MSG_BLOCK_GET_SIZE, [0, 0, 0, word], |_| {}, |r, w| {
        let model = core::str::from_utf8(&w[..40]).unwrap_or("").trim_end_matches(|c: char| c == ' ' || c == '\0');
        let sector = u32::from_le_bytes(w[40..44].try_into().unwrap());
        let flags = u32::from_le_bytes(w[44..48].try_into().unwrap());
        let pool_base = u64::from_le_bytes(w[48..56].try_into().unwrap());
        let pool_blocks = u64::from_le_bytes(w[56..64].try_into().unwrap());
        (r.args[1], String::from(model.trim()), sector, flags, pool_base, pool_blocks)
    })
}

/// Failed looks at listed USB disks: `(disk, generation, tries)` ([`super::usblist::note_failure`]).
static USB_FAILS: Mutex<Vec<(u32, u32, u32)>> = Mutex::new(Vec::new());

/// Rescans in a row that left a listed disk to look at again (the hot-plug task waits
/// longer before the next).
pub static USB_INCOMPLETE: core::sync::atomic::AtomicU32 = core::sync::atomic::AtomicU32::new(0);

/// The partition table of a USB disk read through its unit word `word` (the generation
/// in it: never another disk's) without [`with_target`]'s waits: the rescan's own reads.
fn table_of_word(word: u64, bytes: u64) -> Option<gpt::Table> {
    let ep = crate::ipc::protocol::ENDPOINT_USB_DISK;
    let mut read = |off: u64, buf: &mut [u8]| {
        let Some(end) = off.checked_add(buf.len() as u64).filter(|&e| e <= bytes) else { return false };
        let first = off / BLOCK;
        let mut tmp = alloc::vec![0u8; ((end.div_ceil(BLOCK) - first) * BLOCK) as usize];
        if read_blocks(ep, word, first, &mut tmp).is_err() {
            return false;
        }
        let skip = (off - first * BLOCK) as usize;
        buf.copy_from_slice(&tmp[skip..skip + buf.len()]);
        true
    };
    gpt::read_table(&mut read, bytes)
}

/// Rescans done ([`usb_rescan`] finished).
pub static USB_RESCANS: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);

/// The USB disks plugged in or pulled out since the list was last made (or all of them
/// looked at again after a restart of the USB driver): those gone are marked so (their
/// open device files fail from now on), the new ones get the lowest free `sdX` name and
/// their partition table read. Returns the indexes `(added, removed)`, or `None` when the
/// USB driver does not answer (restarting: try again later).
pub fn usb_rescan() -> Option<(Vec<usize>, Vec<usize>)> {
    use crate::ipc::protocol::ENDPOINT_USB_DISK;
    use core::sync::atomic::Ordering;
    let server = service::server_of(ENDPOINT_USB_DISK);
    let (gen, list) = usb_list().ok()?;
    super::usblist::forget_failures(&mut USB_FAILS.lock(), &list, None);
    // (w23-u review 2: a disk that was powered off is gone, whatever the list says: the same
    // stick plugged in again before this look must not pair with it, or all its I/O would
    // stay ENODEV. It is marked gone first and never takes part in the diff below.)
    let mut removed = Vec::new();
    {
        let ejected = EJECTED.lock().clone();
        let mut all = DISKS.lock();
        for (i, d) in all.iter_mut().enumerate() {
            if d.endpoint == ENDPOINT_USB_DISK && !d.gone && ejected.contains(&d.id) {
                d.gone = true;
                removed.push(i);
            }
        }
    }
    let known: Vec<(usize, u64, u32)> = DISKS.lock().iter().enumerate().filter(|(_, d)| d.endpoint == ENDPOINT_USB_DISK && !d.gone).map(|(i, d)| (i, d.unit, d.usb_gen)).collect();
    let pairs: Vec<(u64, u32)> = known.iter().map(|k| (k.1, k.2)).collect();
    let (mut gone, mut new) = usb_diff(&pairs, &list);
    // The USB driver restarted (or numbered the disks anew): a disk listed under another
    // number with the same strong generation (a real serial number, in the same place:
    // usb-driver's `identity.rs`), the same size and model is the same disk: it keeps its
    // name and its open files, only its number changes. Any other disk is a new one.
    for (g, n) in usb_rebind(&pairs, &list, &gone, &new) {
        let idx = known[g].0;
        let r = list[n];
        let word = super::usblist::unit_word(r.disk as u64 + 1, r.generation);
        let Ok((blocks, model, ..)) = describe(ENDPOINT_USB_DISK, word) else { continue };
        // (review 2: and the same partition table and disk GUID: sticks with a cloned
        // serial are not kept as one)
        let t = table_of_word(word, blocks * BLOCK).map(|t| (t.kind, t.disk_guid));
        let mut all = DISKS.lock();
        if super::usblist::same_disk(all[idx].bytes, &all[idx].model, blocks * BLOCK, &model) && all[idx].table == t {
            crate::kprintln!("[disks] {}: '{}' is USB disk {} now (was {}): kept", all[idx].name, all[idx].model, r.disk, all[idx].unit - 1);
            all[idx].unit = r.disk as u64 + 1;
            gone.retain(|&x| x != g);
            new.retain(|&x| x != n);
        }
    }
    {
        let mut all = DISKS.lock();
        for &g in &gone {
            let idx = known[g].0;
            all[idx].gone = true;
            removed.push(idx);
        }
    }
    // (w23-u review 1: the gone disks' empty gathered-write entries freed; one still holding
    // writes is left to the `blk-writeback` task, which says what was lost)
    WB.lock().retain(|e| !removed.contains(&e.idx) || e.busy || !e.runs.is_empty());
    // The known disks are right for this driver now: requests may go out again (the new
    // disks' tables below are read through them). A driver that went away meanwhile: look
    // again later.
    if service::server_of(ENDPOINT_USB_DISK) != server {
        return Some((Vec::new(), removed));
    }
    USB_SERVER.store(server, Ordering::Release);
    let mut added = Vec::new();
    let mut complete = true;
    for n in new {
        let r = list[n];
        let unit = r.disk as u64 + 1;
        let word = super::usblist::unit_word(unit, r.generation);
        let Ok((blocks, model, sector, flags, pool_base, pool_blocks)) = describe(ENDPOINT_USB_DISK, word) else {
            // (looked at again at the next look; after DESCRIBE_TRIES failures left out
            // until the list changes: review 2, no endless looks)
            if super::usblist::note_failure(&mut USB_FAILS.lock(), r.disk, r.generation) {
                crate::kprintln!("[disks] USB disk {}: no size after {} tries: left out", r.disk, super::usblist::DESCRIBE_TRIES);
            } else {
                complete = false;
            }
            continue;
        };
        super::usblist::forget_failures(&mut USB_FAILS.lock(), &list, Some((r.disk, r.generation)));
        let idx = {
            let mut all = DISKS.lock();
            let taken: Vec<String> = all.iter().filter(|d| !d.gone && d.nvme.is_none()).map(|d| d.name.clone()).collect();
            all.push(Disk {
                nvme: None,
                name: free_sd_name(&taken),
                endpoint: ENDPOINT_USB_DISK,
                unit,
                bytes: blocks * BLOCK,
                sector_size: if sector == 0 { 512 } else { sector },
                model,
                removable: flags & 1 != 0,
                pool: (flags & 2 != 0).then_some((pool_base * BLOCK, (pool_base + pool_blocks) * BLOCK)),
                table: None,
                parts: Vec::new(),
                generation: 1,
                id: new_id(),
                gone: false,
                usb_gen: r.generation,
            });
            all.len() - 1
        };
        // (review 2: through the unit word, not `read_at`: a restart of the driver now
        // must not make this task wait for the rescan only it can run)
        let t = table_of_word(word, blocks * BLOCK);
        {
            let mut all = DISKS.lock();
            all[idx].table = t.as_ref().map(|t| (t.kind, t.disk_guid));
            all[idx].parts = partitions(&t);
        }
        added.push(idx);
    }
    // (a disk that did not answer: the list generation stays unseen, so the next look
    // tries it again, a little later each time)
    if complete {
        USB_GEN_SEEN.store(gen, Ordering::Release);
        USB_INCOMPLETE.store(0, Ordering::Relaxed);
    } else {
        USB_INCOMPLETE.fetch_add(1, Ordering::Relaxed);
    }
    USB_RESCANS.fetch_add(1, Ordering::AcqRel);
    for &i in &removed {
        if let Some(d) = disk(i) {
            crate::kprintln!("[disks] {}: '{}' removed (USB disk {})", d.name, d.model, d.unit - 1);
        }
    }
    for &i in &added {
        if let Some(d) = disk(i) {
            let trim = discard_max(i) > 0; // w31-s
            crate::kprintln!("[disks] {}: '{}' {} MiB plugged in (USB disk {}), {} partitions{}", d.name, d.model, d.bytes >> 20, d.unit - 1, d.parts.len(), if trim { ", discards" } else { "" });
        }
    }
    Some((added, removed))
}
// wave16 GM end

/// Reads disk `idx`'s partition table again (`BLKRRPART`). A disk holding the pool is
/// busy (as Linux answers for a disk with a partition in use).
pub fn reread(idx: usize) -> Result<(), i64> {
    let d = disk(idx).ok_or(ENODEV)?;
    // (w23-u: nor one powered off by `eject`, whose rescan has not run yet: `eject` asks for a
    // rescan right after its SCSI eject; an empty table here would make that rescan announce
    // the disk's removal without its partitions, and udisks2 kept a stale `sdX1`)
    if d.gone || EJECTED.lock().contains(&d.id) {
        return Err(ENODEV); // wave16 GM
    }
    if d.pool.is_some() {
        return Err(EBUSY);
    }
    let t = read_table(idx, d.bytes);
    let mut all = DISKS.lock();
    let d = all.get_mut(idx).ok_or(ENODEV)?;
    d.table = t.as_ref().map(|t| (t.kind, t.disk_guid));
    d.parts = partitions(&t);
    d.generation += 1;
    Ok(())
}

/// `BLKPG` add (`op` 1), delete (2) or resize (3) of partition `number` of disk `idx`
/// (bytes `start`, `len`).
pub fn blkpg(idx: usize, op: u32, number: u32, start: u64, len: u64) -> Result<(), i64> {
    let mut all = DISKS.lock();
    let d = all.get_mut(idx).ok_or(ENODEV)?;
    // (wave15 GE: deleting or resizing a number past 15 is ENXIO, as for any missing one:
    // parted deletes 1..128 before it writes a GPT)
    if number == 0 || (number > 15 && op == 1) {
        return Err(EINVAL);
    }
    let pos = d.parts.iter().position(|p| p.number == number);
    if let Some(p) = pos {
        if d.pool.map_or(false, |(a, b)| d.parts[p].start < b && d.parts[p].start + d.parts[p].len > a) {
            return Err(EBUSY);
        }
    }
    match op {
        1 => {
            if pos.is_some() {
                return Err(-16);
            }
            if start % 512 != 0 || len == 0 || start + len > d.bytes || d.parts.iter().any(|p| start < p.start + p.len && start + len > p.start) {
                return Err(EINVAL);
            }
            d.parts.push(Partition { number, start, len, entry: None });
            d.parts.sort_by_key(|p| p.number);
        }
        2 => {
            let p = pos.ok_or(-6)?; // ENXIO
            d.parts.remove(p);
        }
        3 => {
            let p = pos.ok_or(-6)?;
            if d.parts[p].start != start || start + len > d.bytes {
                return Err(EINVAL);
            }
            d.parts[p].len = len;
        }
        _ => return Err(EINVAL),
    }
    d.generation += 1;
    Ok(())
}

// wave15 GD begin: ATA commands (SMART, IDENTIFY) for the diagnostics tools
/// Runs one ATA command on disk `idx` (an AHCI disk; USB disks: `EOPNOTSUPP` until the USB
/// driver passes commands through) and reads up to `data.len()` bytes into `data`. The
/// command is checked against the allow list first ([`super::atacmd::allowed`]); the driver
/// checks again. For the disk zfs-server uses, the command goes through zfs-server (the
/// driver's window is shared, see `via_zfs`). Returns the registers the command left and
/// the bytes read; a command the disk refused is `Err((EIO, Some(registers)))`.
pub fn ata_command(idx: usize, tf: &super::atacmd::TaskFile, data: &mut [u8]) -> Result<(super::atacmd::TaskOut, usize), (i64, Option<super::atacmd::TaskOut>)> {
    use super::atacmd::{allowed, TaskOut, DATA_MAX, WIN_DATA, WIN_TF_IN, WIN_TF_OUT};
    use super::zfs::fsproto::{FS_RAW_ATA, FS_REPLY};
    use crate::ipc::protocol::MSG_BLOCK_ATA;
    const EOPNOTSUPP: i64 = -95;
    const EAGAIN: i64 = -11;
    const ENXIO: i64 = -6;
    const ENOSYS: i64 = -38;
    let want = allowed(tf).map_err(|e| (e, None))?;
    if want > data.len() || want > DATA_MAX {
        return Err((EINVAL, None));
    }
    let (endpoint, unit) = {
        let d = DISKS.lock();
        let d = d.get(idx).ok_or((ENODEV, None))?;
        (d.endpoint, d.unit)
    };
    if endpoint != ENDPOINT_BLOCK_DEV {
        return Err((EOPNOTSUPP, None));
    }
    let shared = DISKS.lock().iter().any(|d| d.endpoint == endpoint && d.pool.is_some());
    let finish = |status: i64, n: u64, w: &[u8], data: &mut [u8]| {
        let out = TaskOut::from_bytes(&w[WIN_TF_OUT..WIN_TF_OUT + 16]).unwrap_or_default();
        if status < 0 {
            return Err((status, (status == EIO && out.status != 0).then_some(out)));
        }
        let n = (n as usize).min(want);
        data[..n].copy_from_slice(&w[WIN_DATA..WIN_DATA + n]);
        Ok((out, n))
    };
    // Through zfs-server when it may be using the driver's window
    if service::is_online(ENDPOINT_ZFS_SERVER) {
        let _zfs = service::hold_window(ENDPOINT_ZFS_SERVER);
        if let Some(w) = service::window(ENDPOINT_ZFS_SERVER) {
            // (the registers left are not cleared here: the driver clears them, and a store of
            // ours could be taken for what is there after the call, the window being
            // changed by another program behind the compiler's back)
            w[WIN_TF_IN..WIN_TF_IN + 16].copy_from_slice(&tf.to_bytes());
            let how = (endpoint as u64) << 32 | (unit & 0x7FFF_FFFF) << 1;
            let r = service::call(ENDPOINT_ZFS_SERVER, Message::with_args(FS_RAW_ATA, [want as u64, 0, 0, how]), DISK_TIMEOUT_TICKS);
            let (status, n) = match r {
                Ok(m) if m.label == FS_REPLY => (m.args[0] as i64, m.args[1]),
                _ => (EIO, 0),
            };
            match status {
                ENXIO | ENOSYS => {}
                s => {
                    let Some(w) = service::window(ENDPOINT_ZFS_SERVER) else { return Err((ENODEV, None)) };
                    return finish(s, n, w, data);
                }
            }
        }
    } else if shared {
        // zfs-server restarting: its window use may still be under way
        return Err((EAGAIN, None));
    }
    // The driver directly (zfs-server does not use it)
    let r = call_raw(endpoint, MSG_BLOCK_ATA, [0, want as u64, 0, unit], |w| {
        w[WIN_TF_IN..WIN_TF_IN + 16].copy_from_slice(&tf.to_bytes());
    });
    match r {
        Ok((status, n, w)) => finish(status, n, &w, data),
        Err(e) => Err((e, None)),
    }
}

/// Calls block driver `endpoint` as [`call`] does, but returns the reply's status (also a
/// negative one) and bytes with a copy of the window's first `4096 + 64 KiB` bytes.
fn call_raw(endpoint: u32, label: u32, args: [u64; 4], with: impl FnOnce(&mut [u8])) -> Result<(i64, u64, Vec<u8>), i64> {
    if !service::is_online(endpoint) {
        return Err(ENODEV);
    }
    let _held = hold_windows(endpoint, pool_on(endpoint)); // wave17 GB
    let window = service::window(endpoint).ok_or(ENODEV)?;
    with(window);
    let r = service::call(endpoint, Message::with_args(label, args), DISK_TIMEOUT_TICKS)?;
    if r.label != MSG_BLOCK_REPLY {
        return Err(EIO);
    }
    let window = service::window(endpoint).ok_or(ENODEV)?;
    let keep = (super::atacmd::WIN_DATA + super::atacmd::DATA_MAX).min(window.len());
    Ok((r.args[0] as i64, r.args[1], window[..keep].to_vec()))
}
// wave15 GD end
