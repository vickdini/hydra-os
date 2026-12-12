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

/// Calls block driver `endpoint` with the file server's window and its own held; `with`
/// fills the window before the call, `after` reads it afterwards.
fn call<R>(endpoint: u32, label: u32, args: [u64; 4], with: impl FnOnce(&mut [u8]), after: impl FnOnce(&Message, &[u8]) -> R) -> Result<R, i64> {
    if !service::is_online(endpoint) {
        return Err(ENODEV);
    }
    let _zfs = service::hold_window(ENDPOINT_ZFS_SERVER);
    let _own = service::hold_window(endpoint);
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

/// Reads whole blocks of a disk from `block` into `buf` (a multiple of [`BLOCK`] long).
fn read_blocks(endpoint: u32, unit: u64, block: u64, buf: &mut [u8]) -> Result<(), i64> {
    if let Some(r) = via_zfs(endpoint, unit, block, buf, false) {
        return r;
    }
    let max = service::WINDOW_SIZE;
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
    let max = service::WINDOW_SIZE;
    for (i, chunk) in data.chunks(max).enumerate() {
        let at = block + (i * max) as u64 / BLOCK;
        let n = chunk.len() as u64 / BLOCK;
        call(endpoint, MSG_BLOCK_WRITE, [at, n, 0, unit], |w| w[..chunk.len()].copy_from_slice(chunk), |_, _| ())?;
    }
    Ok(())
}

/// Endpoint, unit and size of disk `idx`.
fn target(idx: usize) -> Result<(u32, u64, u64), i64> {
    let d = DISKS.lock();
    let d = d.get(idx).ok_or(ENODEV)?;
    if d.gone {
        return Err(ENODEV); // wave16 GM: unplugged (its unit may name another disk by now)
    }
    Ok((d.endpoint, d.unit, d.bytes))
}

// wave16 GM begin
/// Runs `f` with disk `idx`'s endpoint and unit. A USB disk's request that failed because
/// the USB driver went away (killed, restarting) is not lost: it waits (at most 15 s) for
/// the new driver and the kernel's next look at the disks ([`usb_rescan`], which keeps the
/// same stick: [`usb_rebind`]), then runs again with the disk's number then. A disk pulled
/// out meanwhile fails (`ENODEV`).
fn with_target<R>(idx: usize, mut f: impl FnMut(u32, u64) -> Result<R, i64>) -> Result<R, i64> {
    use core::sync::atomic::Ordering;
    let (ep, mut unit, _) = target(idx)?;
    if ep != crate::ipc::protocol::ENDPOINT_USB_DISK {
        return f(ep, unit);
    }
    let hz = crate::arch::pit::frequency_hz().max(1);
    let deadline = crate::arch::pit::ticks() + 15 * hz;
    loop {
        let server = service::server_of(ep);
        let scans = USB_RESCANS.load(Ordering::Acquire);
        let e = match f(ep, unit) {
            Ok(r) => return Ok(r),
            Err(e) => e,
        };
        if service::is_online(ep) && service::server_of(ep) == server {
            return Err(e); // (the disk's own error)
        }
        // The driver is gone or another one answers: wait for it and for a look at the
        // disks (3 s online without one: its disk list did not change, go on)
        let mut online_since = None;
        loop {
            let now = crate::arch::pit::ticks();
            if now >= deadline {
                return Err(e);
            }
            crate::task::sleep_ms(100);
            if !service::is_online(ep) {
                online_since = None;
                continue;
            }
            let since = *online_since.get_or_insert(now);
            if USB_RESCANS.load(Ordering::Acquire) != scans || now - since >= 3 * hz {
                break;
            }
        }
        unit = target(idx)?.1;
        crate::kprintln!("[disks] USB disk request again after the driver's restart (disk {})", idx);
    }
}
// wave16 GM end

/// Reads `buf.len()` bytes of disk `idx` at byte `offset` (any alignment); returns the
/// bytes read (fewer at the end of the disk).
pub fn read_at(idx: usize, offset: u64, buf: &mut [u8]) -> Result<usize, i64> {
    let (_, _, bytes) = target(idx)?;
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
            let n = ((len - done) / BLOCK as usize * BLOCK as usize).min(service::WINDOW_SIZE);
            with_target(idx, |ep, unit| read_blocks(ep, unit, first, &mut buf[done..done + n]))?;
            done += n;
            continue;
        }
        let mut tmp = [0u8; BLOCK as usize];
        with_target(idx, |ep, unit| read_blocks(ep, unit, first, &mut tmp))?;
        let n = (BLOCK as usize - skip).min(len - done);
        buf[done..done + n].copy_from_slice(&tmp[skip..skip + n]);
        done += n;
    }
    Ok(done)
}

/// Writes `data` to disk `idx` at byte `offset` (any alignment; partial blocks are read
/// first). Writes touching the pool are refused (`EBUSY`).
pub fn write_at(idx: usize, offset: u64, data: &[u8]) -> Result<usize, i64> {
    let (_, _, bytes) = target(idx)?;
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
            let n = ((len - done) / BLOCK as usize * BLOCK as usize).min(service::WINDOW_SIZE);
            with_target(idx, |ep, unit| write_blocks(ep, unit, first, &data[done..done + n]))?;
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
        done += n;
    }
    Ok(done)
}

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

/// Empties the write cache of disk `idx`.
pub fn flush(idx: usize) -> Result<(), i64> {
    with_target(idx, |ep, unit| call(ep, MSG_BLOCK_FLUSH, [0, 0, 0, unit], |_| {}, |_, _| ())) // wave16 GM: a restarted USB driver
}

/// Empties the write cache of every disk but the pool's (the file server flushes that
/// one at its commits).
pub fn flush_all() {
    let n = DISKS.lock().len();
    for i in 0..n {
        if disk(i).map_or(false, |d| d.pool.is_none()) {
            let _ = flush(i);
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
    if let Ok((gen, list)) = usb_list() {
        for d in found.iter_mut().filter(|d| d.endpoint == crate::ipc::protocol::ENDPOINT_USB_DISK) {
            if let Some(r) = list.iter().find(|r| r.disk as u64 + 1 == d.unit) {
                d.usb_gen = r.generation;
            }
        }
        USB_GEN_SEEN.store(gen, core::sync::atomic::Ordering::Relaxed);
    }
    // wave16 GM end
    *DISKS.lock() = found.clone();
    for (i, d) in found.iter().enumerate() {
        let t = read_table(i, d.bytes);
        let mut all = DISKS.lock();
        all[i].table = t.as_ref().map(|t| (t.kind, t.disk_guid));
        all[i].parts = partitions(&t);
        crate::kprintln!(
            "[disks] {}: '{}' {} MiB on endpoint {:#x} unit {}, {} partitions{}",
            d.name,
            d.model,
            d.bytes >> 20,
            d.endpoint,
            d.unit,
            all[i].parts.len(),
            match d.pool {
                Some((a, b)) => alloc::format!(", the pool at {}..{} MiB", a >> 20, b >> 20),
                None => String::new(),
            }
        );
    }
}

// wave16 GM begin
/// One USB disk of the USB driver's list (`MSG_BLOCK_LIST`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct UsbListed {
    /// Its number (`unit - 1`).
    pub disk: u32,
    /// Its generation (another disk under the same number has another one).
    pub generation: u32,
    /// 4 KiB blocks (0: no medium).
    pub blocks: u64,
    /// The medium answered (flags bit 2).
    pub ready: bool,
}

/// The USB driver's disk list generation the disk list was last made from (`u64::MAX`:
/// not yet; the hot-plug checks start once the boot scan set it).
pub static USB_GEN_SEEN: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(u64::MAX);

/// The records of a `MSG_BLOCK_LIST` reply window (`n` records).
pub fn parse_usb_list(w: &[u8], n: usize) -> Vec<UsbListed> {
    let rec = crate::ipc::protocol::BLOCK_LIST_RECORD;
    (0..n)
        .filter_map(|i| {
            let r = w.get(i * rec..(i + 1) * rec)?;
            Some(UsbListed {
                disk: u32::from_le_bytes(r[0..4].try_into().ok()?),
                generation: u32::from_le_bytes(r[4..8].try_into().ok()?),
                blocks: u64::from_le_bytes(r[8..16].try_into().ok()?),
                ready: r[23] & 4 != 0,
            })
        })
        .collect()
}

/// The USB driver's disks and its list generation.
fn usb_list() -> Result<(u64, Vec<UsbListed>), i64> {
    call(crate::ipc::protocol::ENDPOINT_USB_DISK, crate::ipc::protocol::MSG_BLOCK_LIST, [0; 4], |_| {}, |r, w| {
        let n = (r.args[1] as usize).min(w.len() / crate::ipc::protocol::BLOCK_LIST_RECORD);
        (r.args[2], parse_usb_list(w, n))
    })
}

/// What a USB disk list says about the USB disks the kernel knows (`known`: `(unit,
/// generation)` of each present one): the known ones no longer listed with a medium (by
/// index into `known`), and the listed ones with a medium that are new (by index into
/// `list`).
pub fn usb_diff(known: &[(u64, u32)], list: &[UsbListed]) -> (Vec<usize>, Vec<usize>) {
    let usable = |r: &&UsbListed| r.ready && r.blocks > 0;
    let gone = known.iter().enumerate().filter(|(_, k)| !list.iter().filter(usable).any(|r| r.disk as u64 + 1 == k.0 && r.generation == k.1)).map(|(i, _)| i).collect();
    let new = list.iter().enumerate().filter(|(_, r)| usable(r) && !known.iter().any(|k| r.disk as u64 + 1 == k.0 && r.generation == k.1)).map(|(i, _)| i).collect();
    (gone, new)
}

/// Of [`usb_diff`]'s answer (`gone` into `known`, `new` into `list`): the pairs that are one
/// disk under a new number, `(gone index, new index)`: the same generation (a generation
/// names one stick in one place), each used once.
pub fn usb_rebind(known: &[(u64, u32)], list: &[UsbListed], gone: &[usize], new: &[usize]) -> Vec<(usize, usize)> {
    let mut out: Vec<(usize, usize)> = Vec::new();
    for &g in gone {
        if let Some(&n) = new.iter().find(|&&n| list[n].generation == known[g].1 && !out.iter().any(|p| p.1 == n)) {
            out.push((g, n));
        }
    }
    out
}

/// Rescans done ([`usb_rescan`] finished): a USB disk request that failed while the USB
/// driver restarted waits for the next one.
pub static USB_RESCANS: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);

/// The USB disks plugged in or pulled out since the list was last made: those gone are
/// marked so (their open device files fail from now on), the new ones get the lowest free
/// `sdX` name and their partition table read. Returns the indexes `(added, removed)`, or
/// `None` when the USB driver does not answer (restarting: try again later).
pub fn usb_rescan() -> Option<(Vec<usize>, Vec<usize>)> {
    use crate::ipc::protocol::ENDPOINT_USB_DISK;
    let (gen, list) = usb_list().ok()?;
    let known: Vec<(usize, u64, u32)> = DISKS.lock().iter().enumerate().filter(|(_, d)| d.endpoint == ENDPOINT_USB_DISK && !d.gone).map(|(i, d)| (i, d.unit, d.usb_gen)).collect();
    let pairs: Vec<(u64, u32)> = known.iter().map(|k| (k.1, k.2)).collect();
    let (mut gone, mut new) = usb_diff(&pairs, &list);
    // The USB driver restarted (or numbered the disks anew): a disk listed under another
    // number with the same generation (the stick in the same place: the driver's
    // `disk_identity`) and the same size is the same disk: it keeps its name and its open
    // files, only its number changes
    {
        let mut all = DISKS.lock();
        let pairs = usb_rebind(&pairs, &list, &gone, &new);
        for &(g, n) in &pairs {
            let idx = known[g].0;
            if all[idx].bytes == list[n].blocks * BLOCK {
                crate::kprintln!("[disks] {}: '{}' is USB disk {} now (was {}): kept", all[idx].name, all[idx].model, list[n].disk, all[idx].unit - 1);
                all[idx].unit = list[n].disk as u64 + 1;
                gone.retain(|&x| x != g);
                new.retain(|&x| x != n);
            }
        }
    }
    let mut removed = Vec::new();
    {
        let mut all = DISKS.lock();
        for g in gone {
            let idx = known[g].0;
            all[idx].gone = true;
            removed.push(idx);
        }
    }
    let mut added = Vec::new();
    for n in new {
        let r = list[n];
        let unit = r.disk as u64 + 1;
        let info = call(ENDPOINT_USB_DISK, MSG_BLOCK_GET_SIZE, [0, 0, 0, unit], |_| {}, |r, w| {
            let model = core::str::from_utf8(&w[..40]).unwrap_or("").trim_end_matches(|c: char| c == ' ' || c == '\0');
            let sector = u32::from_le_bytes(w[40..44].try_into().unwrap());
            let flags = u32::from_le_bytes(w[44..48].try_into().unwrap());
            let pool_base = u64::from_le_bytes(w[48..56].try_into().unwrap());
            let pool_blocks = u64::from_le_bytes(w[56..64].try_into().unwrap());
            (r.args[1], String::from(model.trim()), sector, flags, pool_base, pool_blocks)
        });
        let Ok((blocks, model, sector, flags, pool_base, pool_blocks)) = info else { continue };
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
        let bytes = blocks * BLOCK;
        let t = read_table(idx, bytes);
        {
            let mut all = DISKS.lock();
            all[idx].table = t.as_ref().map(|t| (t.kind, t.disk_guid));
            all[idx].parts = partitions(&t);
        }
        added.push(idx);
    }
    USB_GEN_SEEN.store(gen, core::sync::atomic::Ordering::Relaxed);
    USB_RESCANS.fetch_add(1, core::sync::atomic::Ordering::AcqRel);
    for &i in &removed {
        if let Some(d) = disk(i) {
            crate::kprintln!("[disks] {}: '{}' removed (USB disk {})", d.name, d.model, d.unit - 1);
        }
    }
    for &i in &added {
        if let Some(d) = disk(i) {
            crate::kprintln!("[disks] {}: '{}' {} MiB plugged in (USB disk {}), {} partitions", d.name, d.model, d.bytes >> 20, d.unit - 1, d.parts.len());
        }
    }
    Some((added, removed))
}
// wave16 GM end

/// Reads disk `idx`'s partition table again (`BLKRRPART`). A disk holding the pool is
/// busy (as Linux answers for a disk with a partition in use).
pub fn reread(idx: usize) -> Result<(), i64> {
    let d = disk(idx).ok_or(ENODEV)?;
    if d.gone {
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
    let _zfs = service::hold_window(ENDPOINT_ZFS_SERVER);
    let _own = service::hold_window(endpoint);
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
