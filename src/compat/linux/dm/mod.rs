//! # The device mapper (wave 20, group 20-K)
//!
//! Linux's device-mapper for the Linux layer: `/dev/mapper/control` (misc 10:236) takes the
//! `DM_*` ioctls libdevmapper sends (create, load a table, suspend/resume, remove, rename,
//! status, deps, list), and each mapped device is a block device `dm-<n>` (253:n) whose
//! sectors go through its table's targets: `linear`, `zero`, `error` and `crypt`
//! ([`table`], [`crypt`]). So cryptsetup works as on Linux — `cryptsetup bitlkOpen` /
//! `luksOpen` — and with it udisks2's Unlock and Lock (libblockdev's crypto plugin), which
//! is how Dolphin and the device notifier open a BitLocker stick (docs/bitlocker.md).
//!
//! What it shows: `/dev/dm-<n>`, `/dev/mapper/<name>`, `/sys/devices/virtual/block/dm-<n>`
//! (`dm/name`, `dm/uuid`, `slaves`, the backing devices' `holders`), `/run/udev/data/b253:<n>`
//! with what udev's dm rules and blkid would say (`DM_NAME`, `DM_UUID`, `ID_FS_*` of the
//! decrypted volume), and "add" / "change" / "remove" uevents ([`super::devices`]). No udev
//! rules run on Hydra: libdevmapper's udev cookie is completed by libdevmapper itself (no
//! `DM_UEVENT_GENERATED_FLAG`), and the nodes exist before the ioctl returns.
//!
//! I/O: a request takes the live table (waiting while the device is suspended), maps each
//! piece to its target and the backing device (a disk or partition of
//! [`crate::fs::blockdev`], or another mapped device), and en- or decrypts whole crypt
//! sectors (a write that covers part of a sector reads and decrypts it first; writes to one
//! device are serialized for that). No lock is held across a disk request but the device's
//! write lock (a sleeping lock).
//!
//! Keys: given in the table line (hex) or (w31-s) named there as a kernel keyring key,
//! `:<size>:logon:<desc>` or `:<size>:user:<desc>` (cryptsetup's LUKS2 way): the key is
//! fetched from lx-sec with the loading task's keyrings ([`crate::lx::sec::kernel_key`],
//! `MSG_LX_KEY_PAYLOAD`), so a key the caller cannot find or has revoked is refused; the table
//! then shows the keyring name, as Linux. When the device is removed, the `cryptsetup:...`
//! logon keys of that name owned by the remover's user are invalidated unless another table
//! names them (Hydra-only: cryptsetup leaves
//! them in the activating thread's keyring, a udisksd worker's until it ends). Keys are kept only in the target ([`crypt::Secret`],
//! zeroed when the table goes), shown only to `CAP_SYS_ADMIN` through `DM_TABLE_STATUS` with
//! `DM_STATUS_TABLE_FLAG` (as Linux, cryptsetup's `status --dump-volume-key` needs it); the
//! ioctl buffers are wiped after use; nothing is logged.
//!
//! AES (w31-s): AES-NI when the CPU has it ([`aesni`]; boot word `aesni=off` forces the
//! software AES), logged once as `[dm] crypt: AES-NI` or `[dm] crypt: software AES`.
//!
//! Discards (w31-s): `BLKDISCARD` on a mapped device, and `queue/discard_max_bytes`, as
//! Linux: only when every target takes them (`crypt` only with `allow_discards`), down to
//! the disk's TRIM/UNMAP ([`blockdev::discard`]); `BLKSECDISCARD`/`BLKZEROOUT` are
//! `EOPNOTSUPP`.

pub mod aesni; // w31-s
pub mod claim; // w21-u
pub mod crypt;
pub mod ioctl;
pub mod table;

use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};

use super::chardev::{makedev, CharDevice};
use super::types::LinuxStat;
use super::vfs::{copy_in, copy_out};
use crate::fs::blockdev;
use crate::task::wait::WaitSet;
use ioctl as io;

/// Block major of mapped devices (`device-mapper` in `/proc/devices`).
pub const DM_MAJOR: u64 = 253;
/// Misc minor of `/dev/mapper/control`.
pub const CONTROL_MINOR: u64 = 236;
/// Most mapped devices at once.
const MAX_DEVS: usize = 256;
/// Deepest stack of mapped devices.
const MAX_DEPTH: u32 = 8;
/// Bytes en- or decrypted per piece (bounds the kernel buffer of one request).
const CHUNK: usize = 256 * 1024;

const EPERM: i64 = -1;
const EINTR: i64 = -4;
const EIO: i64 = -5;
const ENXIO: i64 = -6;
const EBADF: i64 = -9;
const EACCES: i64 = -13;
const EFAULT: i64 = -14;
const ENOTBLK: i64 = -15;
const EBUSY: i64 = -16;
const ENODEV: i64 = -19;
const EINVAL: i64 = -22;
const ENOTTY: i64 = -25;
const ENOSPC: i64 = -28;
const EROFS: i64 = -30;
const EOPNOTSUPP: i64 = -95; // w31-s

// ---------------------------------------------------------------------------------------
// Tables

/// Where a target's sectors are.
#[derive(Clone)]
enum Backing {
    /// Disk `disk` (still the disk `id`) from byte `start`, `len` bytes (a partition or the
    /// whole disk).
    Disk { disk: usize, id: u64, start: u64, len: u64, rdev: u64 },
    /// Mapped device `minor` (still the device `id`).
    Dm { minor: u32, id: u64, rdev: u64 },
}

impl Backing {
    fn rdev(&self) -> u64 {
        match self {
            Backing::Disk { rdev, .. } | Backing::Dm { rdev, .. } => *rdev,
        }
    }

    /// Size in bytes.
    fn len(&self) -> u64 {
        match self {
            Backing::Disk { len, .. } => *len,
            Backing::Dm { minor, id, .. } => device_bytes(*minor, *id).unwrap_or(0),
        }
    }

    /// Reads all of `buf` at `off`.
    fn read(&self, off: u64, buf: &mut [u8], depth: u32) -> Result<(), i64> {
        if off.checked_add(buf.len() as u64).map_or(true, |e| e > self.len()) {
            return Err(EIO);
        }
        match self {
            Backing::Disk { disk, id, start, .. } => {
                if !blockdev::alive(*disk, *id) {
                    return Err(EIO);
                }
                let n = blockdev::queued_io(|| blockdev::read_at(*disk, start + off, buf))?;
                if n != buf.len() {
                    return Err(EIO);
                }
                Ok(())
            }
            Backing::Dm { minor, id, .. } => {
                let n = dev_read(*minor, *id, off, buf, depth + 1)?;
                if n != buf.len() {
                    return Err(EIO);
                }
                Ok(())
            }
        }
    }

    /// Writes all of `data` at `off`.
    fn write(&self, off: u64, data: &[u8], depth: u32) -> Result<(), i64> {
        if off.checked_add(data.len() as u64).map_or(true, |e| e > self.len()) {
            return Err(EIO);
        }
        match self {
            Backing::Disk { disk, id, start, .. } => {
                if !blockdev::alive(*disk, *id) {
                    return Err(EIO);
                }
                // w23-u: gathered like a program's writes (the mapped device's flush and close
                // write them: `dev_flush`)
                let n = blockdev::queued_io(|| blockdev::write_buffered(*disk, start + off, data))?;
                if n != data.len() {
                    return Err(EIO);
                }
                Ok(())
            }
            Backing::Dm { minor, id, .. } => {
                let n = dev_write(*minor, *id, off, data, depth + 1)?;
                if n != data.len() {
                    return Err(EIO);
                }
                Ok(())
            }
        }
    }

    /// w31-s: whether discards reach the disk below (it takes them; a mapped device: its
    /// table passes them). `ask`: the driver may be asked (else what is known).
    fn discards(&self, depth: u32, ask: bool) -> bool {
        match self {
            Backing::Disk { disk, id, .. } => {
                blockdev::alive(*disk, *id) && if ask { blockdev::discard_max(*disk) > 0 } else { blockdev::discard_max_known(*disk) > 0 }
            }
            // (the table as it is: no waiting for a suspended device)
            Backing::Dm { minor, id, .. } => depth < MAX_DEPTH && live_table(*minor, *id).is_some_and(|t| t.discards(depth + 1, ask)),
        }
    }

    /// w31-s: discards `len` bytes at `off`.
    fn discard(&self, off: u64, len: u64, depth: u32) -> Result<(), i64> {
        if off.checked_add(len).map_or(true, |e| e > self.len()) {
            return Err(EIO);
        }
        match self {
            Backing::Disk { disk, id, start, .. } => {
                if !blockdev::alive(*disk, *id) {
                    return Err(EIO);
                }
                blockdev::queued_io(|| blockdev::discard(*disk, start + off, len))
            }
            Backing::Dm { minor, id, .. } => dev_discard(*minor, *id, off, len, depth + 1),
        }
    }

    /// Empties the write caches below.
    fn flush(&self, depth: u32) -> Result<(), i64> {
        match self {
            Backing::Disk { disk, id, .. } => {
                if !blockdev::alive(*disk, *id) {
                    return Err(EIO);
                }
                blockdev::queued_io(|| blockdev::flush(*disk))
            }
            Backing::Dm { minor, id, .. } => dev_flush(*minor, *id, depth + 1),
        }
    }
}

/// What a loaded target does.
enum Kind {
    Linear { dev: Backing, offset: u64 },
    Zero,
    Error,
    Crypt { dev: Backing, params: table::CryptParams, c: crypt::Crypter },
}

struct Target {
    start: u64,
    len: u64,
    kind: Kind,
}

/// A loaded table.
struct Table {
    targets: Vec<Target>,
    /// Size in sectors.
    sectors: u64,
    /// Loaded with `DM_READONLY_FLAG`.
    ro: bool,
    /// Logical block size: the largest crypt sector (512 without crypt targets).
    block: u32,
    /// Serializes writes (a partial crypt sector is read, changed and written back).
    wlock: crate::sync::YieldLock<()>,
}

impl Table {
    /// The block devices it maps to (each once).
    fn deps(&self) -> Vec<u64> {
        let mut v = Vec::new();
        for t in &self.targets {
            let r = match &t.kind {
                Kind::Linear { dev, .. } | Kind::Crypt { dev, .. } => dev.rdev(),
                _ => continue,
            };
            if !v.contains(&r) {
                v.push(r);
            }
        }
        v
    }

    /// w21-u: what was found of each device it maps to (for [`claim::recheck`]).
    fn seen(&self) -> Vec<claim::Seen> {
        let mut v = Vec::new();
        for t in &self.targets {
            let (dev, offset) = match &t.kind {
                Kind::Linear { dev, offset } => (dev, *offset),
                Kind::Crypt { dev, params, .. } => (dev, params.offset),
                _ => continue,
            };
            v.push(match dev {
                Backing::Disk { disk, id, start, len, rdev } => {
                    claim::Seen::Disk { disk: *disk, part: claim::part_of(*rdev), id: *id, start: *start, len: *len }
                }
                Backing::Dm { minor, id, .. } => claim::Seen::Dm { minor: *minor, id: *id, need: offset.saturating_add(t.len).saturating_mul(512) },
            });
        }
        v
    }

    fn uses_dm(&self, minor: u32) -> bool {
        self.targets.iter().any(|t| matches!(&t.kind, Kind::Linear { dev: Backing::Dm { minor: m, .. }, .. } | Kind::Crypt { dev: Backing::Dm { minor: m, .. }, .. } if *m == minor))
    }

    /// The status text of each target (`table`: `DM_STATUS_TABLE_FLAG`).
    fn status(&self, table: bool) -> Vec<(u64, u64, &'static str, String)> {
        let num = |r: u64| alloc::format!("{}:{}", (r >> 8) & 0xfff, (r & 0xff) | ((r >> 12) & 0xfff00));
        self.targets
            .iter()
            .map(|t| match &t.kind {
                Kind::Linear { dev, offset } => (t.start, t.len, "linear", if table { alloc::format!("{} {}", num(dev.rdev()), offset) } else { String::new() }),
                Kind::Zero => (t.start, t.len, "zero", String::new()),
                Kind::Error => (t.start, t.len, "error", String::new()),
                Kind::Crypt { dev, params, .. } => (t.start, t.len, "crypt", if table { table::crypt_status(params, &num(dev.rdev())) } else { String::new() }),
            })
            .collect()
    }

    /// Reads `buf` at byte `off` (clipped to the size); the bytes read.
    fn read(&self, off: u64, buf: &mut [u8], depth: u32) -> Result<usize, i64> {
        let size = self.sectors * 512;
        if off >= size {
            return Ok(0);
        }
        let n = (buf.len() as u64).min(size - off) as usize;
        let mut done = 0usize;
        while done < n {
            let pos = off + done as u64;
            let t = self.target_at(pos).ok_or(EIO)?;
            let rel = pos - t.start * 512;
            let m = ((t.start + t.len) * 512 - pos).min((n - done) as u64) as usize;
            let part = &mut buf[done..done + m];
            match &t.kind {
                Kind::Zero => part.fill(0),
                Kind::Error => return Err(EIO),
                Kind::Linear { dev, offset } => dev.read(offset * 512 + rel, part, depth)?,
                Kind::Crypt { dev, params, c } => crypt_read(c, params, dev, rel, part, depth)?,
            }
            done += m;
        }
        Ok(n)
    }

    /// Writes `data` at byte `off` (clipped to the size; `ENOSPC` past it); the bytes written.
    fn write(&self, off: u64, data: &[u8], depth: u32) -> Result<usize, i64> {
        let size = self.sectors * 512;
        if off >= size {
            return if data.is_empty() { Ok(0) } else { Err(ENOSPC) };
        }
        if self.ro {
            return Err(EROFS);
        }
        let n = (data.len() as u64).min(size - off) as usize;
        let _w = self.wlock.lock();
        let mut done = 0usize;
        while done < n {
            let pos = off + done as u64;
            let t = self.target_at(pos).ok_or(EIO)?;
            let rel = pos - t.start * 512;
            let m = ((t.start + t.len) * 512 - pos).min((n - done) as u64) as usize;
            let part = &data[done..done + m];
            match &t.kind {
                Kind::Zero => {}
                Kind::Error => return Err(EIO),
                Kind::Linear { dev, offset } => dev.write(offset * 512 + rel, part, depth)?,
                Kind::Crypt { dev, params, c } => crypt_write(c, params, dev, rel, part, depth)?,
            }
            done += m;
        }
        Ok(n)
    }

    /// w31-s: whether the table passes discards, as Linux's device-mapper decides a device's
    /// discard limits: every target must take them — `zero` (drops them), `linear` over a
    /// device that takes them, `crypt` only with `allow_discards` (Linux's default: no
    /// discards through dm-crypt, they tell which blocks are free) over such a device;
    /// `error` never.
    fn discards(&self, depth: u32, ask: bool) -> bool {
        !self.ro
            && !self.targets.is_empty()
            && self.targets.iter().all(|t| match &t.kind {
                Kind::Zero => true,
                Kind::Error => false,
                Kind::Linear { dev, .. } => dev.discards(depth, ask),
                Kind::Crypt { dev, params, .. } => params.flags.contains(&"allow_discards") && dev.discards(depth, ask),
            })
    }

    /// w31-s: discards `len` bytes at byte `off` (512-byte aligned, inside; the table passes
    /// discards: [`Table::discards`]). A crypt target's range is its backing device's at the
    /// same place (crypt sectors partly inside are discarded as whole ones below only where
    /// the disk's 4 KiB blocks are wholly inside, [`blockdev::discard`]).
    fn discard(&self, off: u64, len: u64, depth: u32) -> Result<(), i64> {
        let size = self.sectors * 512;
        if off.checked_add(len).map_or(true, |e| e > size) {
            return Err(EINVAL);
        }
        if !self.discards(depth, true) {
            return Err(EOPNOTSUPP);
        }
        let _w = self.wlock.lock();
        let mut done = 0u64;
        while done < len {
            let pos = off + done;
            let t = self.target_at(pos).ok_or(EIO)?;
            let rel = pos - t.start * 512;
            let m = ((t.start + t.len) * 512 - pos).min(len - done);
            match &t.kind {
                Kind::Zero => {}
                Kind::Error => return Err(EIO),
                Kind::Linear { dev, offset } => dev.discard(offset * 512 + rel, m, depth)?,
                Kind::Crypt { dev, params, .. } => dev.discard(params.offset * 512 + rel, m, depth)?,
            }
            done += m;
        }
        Ok(())
    }

    fn flush(&self, depth: u32) -> Result<(), i64> {
        let mut seen: Vec<u64> = Vec::new();
        for t in &self.targets {
            if let Kind::Linear { dev, .. } | Kind::Crypt { dev, .. } = &t.kind {
                if !seen.contains(&dev.rdev()) {
                    seen.push(dev.rdev());
                    dev.flush(depth)?;
                }
            }
        }
        Ok(())
    }

    /// The target holding byte `pos`.
    fn target_at(&self, pos: u64) -> Option<&Target> {
        let s = pos / 512;
        let i = self.targets.partition_point(|t| t.start + t.len <= s);
        self.targets.get(i).filter(|t| t.start <= s)
    }
}

/// Reads `buf` at byte `rel` of a crypt target: whole crypt sectors from the device, each
/// decrypted, the asked part copied.
fn crypt_read(c: &crypt::Crypter, p: &table::CryptParams, dev: &Backing, rel: u64, buf: &mut [u8], depth: u32) -> Result<(), i64> {
    let cs = c.sector_size as u64;
    let a = rel - rel % cs;
    let e = (rel + buf.len() as u64).div_ceil(cs) * cs;
    // (plaintext: wiped on every way out, an early error's too)
    let mut tmp = crypt::Secret::new(alloc::vec![0u8; ((e - a) as usize).min(CHUNK)]);
    let mut at = a;
    while at < e {
        let len = ((e - at) as usize).min(CHUNK);
        let t = &mut tmp.bytes_mut()[..len];
        dev.read(p.offset * 512 + at, t, depth)?;
        for (k, sec) in t.chunks_exact_mut(cs as usize).enumerate() {
            let s512 = p.iv_offset.wrapping_add((at + k as u64 * cs) / 512);
            c.decrypt_sector(c.iv_sector(s512), sec);
        }
        // the part of [at, at+len) inside [rel, rel+buf.len())
        let from = at.max(rel);
        let to = (at + len as u64).min(rel + buf.len() as u64);
        if from < to {
            buf[(from - rel) as usize..(to - rel) as usize].copy_from_slice(&t[(from - at) as usize..(to - at) as usize]);
        }
        at += len as u64;
    }
    Ok(())
}

/// Writes `data` at byte `rel` of a crypt target: crypt sectors only partly covered are read
/// and decrypted first; each sector encrypted, the whole range written.
fn crypt_write(c: &crypt::Crypter, p: &table::CryptParams, dev: &Backing, rel: u64, data: &[u8], depth: u32) -> Result<(), i64> {
    let cs = c.sector_size as u64;
    let end = rel + data.len() as u64;
    let a = rel - rel % cs;
    let e = end.div_ceil(cs) * cs;
    // (plaintext: wiped on every way out, an early error's too)
    let mut tmp = crypt::Secret::new(alloc::vec![0u8; ((e - a) as usize).min(CHUNK)]);
    let mut at = a;
    while at < e {
        let len = ((e - at) as usize).min(CHUNK);
        let t = &mut tmp.bytes_mut()[..len];
        let last = at + len as u64 - cs;
        // the first and last sectors of this piece, when the data does not cover them
        for s in [at, last] {
            if s < rel || s + cs > end {
                let o = (s - at) as usize;
                let sec = &mut t[o..o + cs as usize];
                dev.read(p.offset * 512 + s, sec, depth)?;
                c.decrypt_sector(c.iv_sector(p.iv_offset.wrapping_add(s / 512)), sec);
            }
        }
        let from = at.max(rel);
        let to = (at + len as u64).min(end);
        t[(from - at) as usize..(to - at) as usize].copy_from_slice(&data[(from - rel) as usize..(to - rel) as usize]);
        for (k, sec) in t.chunks_exact_mut(cs as usize).enumerate() {
            let s512 = p.iv_offset.wrapping_add((at + k as u64 * cs) / 512);
            c.encrypt_sector(c.iv_sector(s512), sec);
        }
        dev.write(p.offset * 512 + at, t, depth)?;
        at += len as u64;
    }
    Ok(())
}

// ---------------------------------------------------------------------------------------
// Mapped devices

struct Mapped {
    minor: u32,
    /// Unique per device this boot (also its `diskseq`).
    id: u64,
    name: String,
    uuid: String,
    live: Option<Arc<Table>>,
    inactive: Option<Arc<Table>>,
    suspended: bool,
    event_nr: u32,
    /// Open block device files.
    opens: u32,
    /// Requests running on the live table (a suspend waits for them).
    inflight: Arc<AtomicU32>,
    /// `DM_DEFERRED_REMOVE`: removed when the last opener closes.
    deferred: bool,
}

static DEVS: spin::Mutex<Vec<Mapped>> = spin::Mutex::new(Vec::new());

/// w21-u: held by `BLKPG` across its [`holds`] check and the partition change, and by
/// `DM_TABLE_LOAD` from its re-check of the devices until the table is stored (see
/// [`claim`]). A sleeping lock: `BLKPG` writes the partition records.
static PARTS: crate::sync::YieldLock<()> = crate::sync::YieldLock::new(());

/// The partition guard (see [`PARTS`]).
pub fn part_guard() -> crate::sync::YieldGuard<'static, ()> {
    PARTS.lock()
}

/// What is there now, for [`claim::recheck`]: the disks, and the mapped devices given (locked).
struct NowIs<'a>(&'a [Mapped]);

impl claim::Now for NowIs<'_> {
    fn disk(&self, disk: usize, part: u32) -> Option<(u64, u64, u64)> {
        let d = blockdev::disk(disk).filter(|d| !d.gone)?;
        if part == 0 {
            Some((d.id, 0, d.bytes))
        } else {
            d.part(part).map(|p| (d.id, p.start, p.len))
        }
    }
    fn dm(&self, minor: u32) -> Option<(u64, Option<u64>)> {
        self.0.iter().find(|m| m.minor == minor).map(|m| (m.id, m.live.as_ref().map(|t| t.sectors * 512)))
    }
}
/// Device ids (from 1 << 32: apart from the disks' `diskseq`).
static NEXT_ID: AtomicU64 = AtomicU64::new(1 << 32);

/// `(minor, name, uuid)` of the mapped devices (the device tree keeps their entries).
pub fn live() -> Vec<(u32, String, String)> {
    DEVS.lock().iter().map(|d| (d.minor, d.name.clone(), d.uuid.clone())).collect()
}

/// Whether block device `rdev` (as `stat` encodes it) is mapped by a device's table, live or
/// loaded (review 1: `BLKPG` may not delete or resize a partition under a mapping, `EBUSY`
/// as Linux's `bd_claim`).
pub fn holds(rdev: u64) -> bool {
    DEVS.lock().iter().any(|m| m.live.iter().chain(m.inactive.iter()).any(|t| t.deps().contains(&rdev)))
}

/// The minor of the mapped device named `name` (`/dev/mapper/<name>`).
pub fn minor_by_name(name: &str) -> Option<u32> {
    DEVS.lock().iter().find(|d| d.name == name).map(|d| d.minor)
}

/// `/proc/partitions` rows of the mapped devices with a table: `(major, minor, bytes, name)`.
pub fn partition_rows() -> Vec<(u64, u64, u64, String)> {
    DEVS.lock().iter().filter_map(|d| d.live.as_ref().map(|t| (DM_MAJOR, d.minor as u64, t.sectors * 512, alloc::format!("dm-{}", d.minor)))).collect()
}

fn device_bytes(minor: u32, id: u64) -> Option<u64> {
    DEVS.lock().iter().find(|d| d.minor == minor && d.id == id).map(|d| d.live.as_ref().map_or(0, |t| t.sectors * 512))
}

/// The live table of device `minor` (still `id`) for a request, counted in flight; waits
/// while the device is suspended (as Linux queues the request). `None` table: `ENXIO`.
/// Review 1: the wait ends with `EINTR` when the caller is killed (Linux's wait is
/// uninterruptible but killable; other signals wait on, a read is not cut short by them).
fn begin_io(minor: u32, id: u64) -> Result<(Arc<Table>, Arc<AtomicU32>), i64> {
    let mut waited = 0u32;
    loop {
        {
            let d = DEVS.lock();
            let Some(m) = d.iter().find(|d| d.minor == minor && d.id == id) else { return Err(ENXIO) };
            let Some(t) = m.live.clone() else { return Err(ENXIO) };
            if !m.suspended {
                m.inflight.fetch_add(1, Ordering::AcqRel);
                return Ok((t, m.inflight.clone()));
            }
        }
        if super::proc::fatal_signal_pending() {
            return Err(EINTR);
        }
        waited = waited.saturating_add(1);
        crate::task::sleep_ms(if waited < 100 { 2 } else { 20 });
    }
}

fn dev_read(minor: u32, id: u64, off: u64, buf: &mut [u8], depth: u32) -> Result<usize, i64> {
    if depth > MAX_DEPTH {
        return Err(EIO);
    }
    let (t, n) = begin_io(minor, id)?;
    let r = t.read(off, buf, depth);
    n.fetch_sub(1, Ordering::AcqRel);
    r
}

fn dev_write(minor: u32, id: u64, off: u64, data: &[u8], depth: u32) -> Result<usize, i64> {
    if depth > MAX_DEPTH {
        return Err(EIO);
    }
    let (t, n) = begin_io(minor, id)?;
    let r = t.write(off, data, depth);
    n.fetch_sub(1, Ordering::AcqRel);
    r
}

/// w31-s: discards `len` bytes at `off` of mapped device `minor`.
fn dev_discard(minor: u32, id: u64, off: u64, len: u64, depth: u32) -> Result<(), i64> {
    if depth > MAX_DEPTH {
        return Err(EIO);
    }
    let (t, n) = begin_io(minor, id)?;
    let r = t.discard(off, len, depth);
    n.fetch_sub(1, Ordering::AcqRel);
    r
}

/// w31-s: the most bytes one discard of mapped device `minor` names (`queue/discard_max_bytes`):
/// 0 when its table passes none, else 4 GiB (what Linux's dm-crypt shows, its bios' limit;
/// a `BLKDISCARD` may be larger, it is split below). From what is known of the disks below
/// (no driver asked: for the sysfs records).
pub fn discard_max_bytes(minor: u32) -> u64 {
    let Some(id) = DEVS.lock().iter().find(|d| d.minor == minor).map(|d| d.id) else { return 0 };
    match live_table(minor, id) {
        Some(t) if t.discards(0, false) => 1 << 32,
        _ => 0,
    }
}

/// w31-s: mapped device `minor`'s live table, suspended or not (for looking at it only).
fn live_table(minor: u32, id: u64) -> Option<Arc<Table>> {
    DEVS.lock().iter().find(|d| d.minor == minor && d.id == id).and_then(|m| m.live.clone())
}

fn dev_flush(minor: u32, id: u64, depth: u32) -> Result<(), i64> {
    if depth > MAX_DEPTH {
        return Err(EIO);
    }
    let (t, n) = begin_io(minor, id)?;
    let r = t.flush(depth);
    n.fetch_sub(1, Ordering::AcqRel);
    r
}

/// The backing of block device `rdev`: a disk or partition, or a mapped device (with a table).
fn backing_of(rdev: u64) -> Result<Backing, i64> {
    let (major, minor) = ((rdev >> 8) & 0xFFF, (rdev & 0xFF) | ((rdev >> 12) & 0xFFF00));
    match major {
        super::blockdev::SD_MAJOR | super::blockdev::NVME_BLK_MAJOR => {
            let (k, part) = ((minor / 16) as usize, (minor % 16) as u32);
            let disk = blockdev::by_ordinal(major == super::blockdev::NVME_BLK_MAJOR, k).ok_or(ENXIO)?;
            let d = blockdev::disk(disk).filter(|d| !d.gone).ok_or(ENXIO)?;
            let (start, len) = if part == 0 { (0, d.bytes) } else { d.part(part).map(|p| (p.start, p.len)).ok_or(ENXIO)? };
            Ok(Backing::Disk { disk, id: d.id, start, len, rdev })
        }
        DM_MAJOR => {
            let devs = DEVS.lock();
            let m = devs.iter().find(|d| d.minor as u64 == minor).ok_or(ENXIO)?;
            if m.live.is_none() {
                return Err(ENXIO);
            }
            Ok(Backing::Dm { minor: m.minor, id: m.id, rdev })
        }
        _ => Err(ENODEV),
    }
}

/// The device a table line names (`major:minor` or a path, resolved in the caller's root).
fn resolve_dev(d: &table::DevRef) -> Result<Backing, i64> {
    let rdev = match d {
        table::DevRef::Number(a, b) => makedev(*a as u64, *b as u64),
        table::DevRef::Path(p) => {
            let ino = super::vfs::resolve(0, p.as_bytes(), true)?;
            let a = crate::fs::ZfsClient::getattr(ino)?;
            if a.mode & 0o170000 != 0o060000 {
                return Err(ENOTBLK);
            }
            a.rdev
        }
    };
    backing_of(rdev)
}

/// Builds a table from `DM_TABLE_LOAD`'s targets.
fn build_table(raw: Vec<io::RawTarget>, ro: bool) -> Result<Table, i64> {
    // (the parameter texts may hold a key: every one is parsed and wiped before an error
    // returns, review 1)
    let mut parsed = Vec::with_capacity(raw.len());
    for (start, len, ty, params) in raw {
        let mut p = params;
        let r = table::parse_target(start, len, &ty, &p);
        crypt::wipe(unsafe { p.as_bytes_mut() });
        p.clear();
        parsed.push((ty, r));
    }
    let mut specs = Vec::with_capacity(parsed.len());
    for (ty, r) in parsed {
        specs.push(r.map_err(|why| {
            say_refused(&ty, why);
            EINVAL
        })?);
    }
    let sectors = table::check_layout(&specs).map_err(|why| {
        say_refused("table", why);
        EINVAL
    })?;
    let mut targets = Vec::new();
    let mut block = 512u32;
    for s in specs {
        let kind = match s.kind {
            table::Kind::Zero => Kind::Zero,
            table::Kind::Error => Kind::Error,
            table::Kind::Linear { dev, offset } => {
                let b = resolve_dev(&dev)?;
                if offset.checked_add(s.len).and_then(|e| e.checked_mul(512)).map_or(true, |e| e > b.len()) {
                    say_refused("linear", "device too small");
                    return Err(EINVAL);
                }
                Kind::Linear { dev: b, offset }
            }
            table::Kind::Crypt(mut p) => {
                // w31-s: a key of the kernel keyring, from the loading caller's keyrings (as
                // Linux's dm-crypt: its errno, e.g. ENOKEY, fails the load; the payload must
                // be the size the table says)
                if let Some(k) = &p.keyring {
                    let key = crypt::Secret::new(crate::lx::sec::kernel_key(&k.ktype, &k.desc).map_err(|e| {
                        say_refused("crypt", "the keyring key was not found");
                        e
                    })?);
                    if key.bytes().len() != k.size as usize {
                        say_refused("crypt", "the keyring key's size does not match");
                        return Err(EINVAL);
                    }
                    p.key = key;
                }
                let b = resolve_dev(&p.dev)?;
                if p.offset.checked_add(s.len).and_then(|e| e.checked_mul(512)).map_or(true, |e| e > b.len()) {
                    say_refused("crypt", "device too small");
                    return Err(EINVAL);
                }
                let c = crypt::Crypter::new(&p.spec, p.key.bytes(), p.sector_size, p.iv_large).map_err(|why| {
                    say_refused("crypt", why);
                    EINVAL
                })?;
                block = block.max(p.sector_size);
                // w31-s: which AES the crypt targets use, said once
                static SAID_AES: AtomicBool = AtomicBool::new(false);
                if !SAID_AES.swap(true, Ordering::Relaxed) {
                    crate::kprintln!("[dm] crypt: {}", if c.uses_aesni() { "AES-NI" } else { "software AES (no AES-NI)" });
                }
                Kind::Crypt { dev: b, params: p, c }
            }
        };
        targets.push(Target { start: s.start, len: s.len, kind });
    }
    Ok(Table { targets, sectors, ro, block, wlock: crate::sync::YieldLock::new(()) })
}

/// Says why a table was refused (once per reason; never the parameters, they may hold a key).
fn say_refused(what: &str, why: &'static str) {
    static SAID: spin::Mutex<Vec<(String, &'static str)>> = spin::Mutex::new(Vec::new());
    let mut said = SAID.lock();
    if said.len() < 32 && !said.iter().any(|(w, y)| w == what && *y == why) {
        said.push((String::from(what), why));
        crate::kprintln!("[dm] table refused: {}: {}", what, why);
    }
}

// ---------------------------------------------------------------------------------------
// The device tree and uevents

/// What a mapped device looks like now, its file system probed (reads through the table).
fn node_of(minor: u32) -> Option<super::devices::DmNode> {
    let (id, name, uuid, live, suspended) = {
        let d = DEVS.lock();
        let m = d.iter().find(|d| d.minor == minor)?;
        (m.id, m.name.clone(), m.uuid.clone(), m.live.clone(), m.suspended)
    };
    let fs = match &live {
        Some(t) if !suspended && t.sectors > 0 => {
            let mut read = |off: u64, buf: &mut [u8]| {
                off.checked_add(buf.len() as u64).is_some_and(|e| e <= t.sectors * 512) && dev_read(minor, id, off, buf, 0).is_ok_and(|n| n == buf.len())
            };
            super::fsprobe::probe(&mut read)
        }
        _ => None,
    };
    Some(super::devices::DmNode {
        minor,
        name,
        uuid,
        sectors: live.as_ref().map_or(0, |t| t.sectors),
        ro: live.as_ref().is_some_and(|t| t.ro),
        suspended,
        block: live.as_ref().map_or(512, |t| t.block),
        diskseq: id,
        slaves: live.as_ref().map_or_else(Vec::new, |t| t.deps()),
        fs,
    })
}

/// Review 1: the device tree's writer. Creating, removing and renaming a device hold it
/// over the change and its entries (a minor or name freed by a remove is not reused before
/// the old entries are gone; a stale "add" never lands after a "remove"); a lone publish
/// holds it too. A sleeping lock: the entries are pool files.
static TREE: crate::sync::YieldLock<()> = crate::sync::YieldLock::new(());

/// Writes device `minor`'s entries and announces `action` for it.
fn publish(minor: u32, action: &'static str) {
    let _t = TREE.lock();
    publish_in(minor, action);
}

/// [`publish`] with [`TREE`] held.
fn publish_in(minor: u32, action: &'static str) {
    if !super::devices::has_linux_root() {
        return;
    }
    let Some(n) = node_of(minor) else { return };
    let usec = crate::arch::pit::ticks() * 10_000;
    super::devices::dm_write(&n, usec);
    super::devices::dm_announce(action, super::devices::dm_record(&n, usec));
}

/// A device that went: its entries removed, "remove" announced ([`TREE`] held).
fn unpublish(gone: &Mapped) {
    if !super::devices::has_linux_root() {
        return;
    }
    let slaves = gone.live.as_ref().map_or_else(Vec::new, |t| t.deps());
    let usec = crate::arch::pit::ticks() * 10_000;
    let n = super::devices::DmNode {
        minor: gone.minor,
        name: gone.name.clone(),
        uuid: gone.uuid.clone(),
        sectors: 0,
        ro: false,
        suspended: false,
        block: 512,
        diskseq: gone.id,
        slaves: slaves.clone(),
        fs: None,
    };
    super::devices::dm_unwrite(gone.minor, &gone.name, &gone.uuid, &slaves);
    super::devices::dm_announce("remove", super::devices::dm_record(&n, usec));
}

// ---------------------------------------------------------------------------------------
// The control device

/// Whether the caller has `CAP_SYS_ADMIN` (in the first user namespace).
fn admin() -> bool {
    crate::task::with_current_task_mut(|t| t.caps.effective & (1u64 << 21) != 0 && !t.caps.in_userns).unwrap_or(false)
}

/// Opens `/dev/mapper/control`.
pub fn control_open(_flags: u32) -> Result<Arc<dyn CharDevice>, i64> {
    Ok(Arc::new(Control))
}

struct Control;

impl CharDevice for Control {
    fn read(&self, _buf: &mut [u8]) -> i64 {
        EINVAL
    }
    fn ioctl(&self, cmd: u64, arg: u64) -> i64 {
        let Some(nr) = io::command(cmd) else { return ENOTTY };
        if !admin() {
            return EACCES;
        }
        control_ioctl(nr, arg)
    }
    fn poll_events(&self) -> u32 {
        0
    }
    fn add_wait_queues(&self, _waits: &mut WaitSet) {}
    fn rdev(&self) -> u64 {
        makedev(10, CONTROL_MINOR)
    }
    fn path(&self) -> String {
        String::from("/dev/mapper/control")
    }
    fn set_nonblock(&self, _on: bool) {}
    fn nonblock(&self) -> bool {
        false
    }
}

/// One device-mapper ioctl: the parameter block is read, the command run, and the block
/// (header and results) written back; the kernel's copy is wiped.
fn control_ioctl(nr: u32, arg: u64) -> i64 {
    let head = match copy_in(arg, io::HEADER) {
        Ok(h) => h,
        Err(_) => return EFAULT,
    };
    let size = u32::from_le_bytes([head[12], head[13], head[14], head[15]]) as usize;
    // Linux: the version is written back even when it does not suit
    let mut v = [0u8; 12];
    for (i, x) in io::VERSION.iter().enumerate() {
        v[4 * i..4 * i + 4].copy_from_slice(&x.to_le_bytes());
    }
    let user_major = u32::from_le_bytes([head[0], head[1], head[2], head[3]]);
    let user_minor = u32::from_le_bytes([head[4], head[5], head[6], head[7]]);
    if copy_out(arg, &v).is_err() {
        return EFAULT;
    }
    if user_major != io::VERSION[0] || user_minor > io::VERSION[1] {
        return EINVAL;
    }
    if nr == io::CMD_VERSION {
        return 0;
    }
    if size < io::HEADER || size > io::MAX_DATA {
        return EINVAL;
    }
    let mut buf = match copy_in(arg, size) {
        Ok(b) => b,
        Err(_) => return EFAULT,
    };
    let r = match io::parse_header(&buf) {
        Ok(mut h) => {
            h.version = io::VERSION;
            let r = run(nr, &mut h, &mut buf);
            if r == 0 {
                let n = (h.data_size as usize).min(buf.len()).max(io::HEADER);
                io::write_header(&mut buf, &h);
                if copy_out(arg, &buf[..n]).is_err() { EFAULT } else { 0 }
            } else {
                r
            }
        }
        Err(e) => e,
    };
    crypt::wipe(&mut buf);
    r
}

/// The device a command names: by UUID, else by name, else by device number. As Linux's
/// `__find_device_hash_cell` (review 1): only one of them may be given; more is "no such
/// device" (`ENXIO`, Linux logs "Invalid ioctl structure").
fn find(devs: &[Mapped], h: &io::Header) -> Result<usize, i64> {
    let i = if !h.uuid.is_empty() {
        if !h.name.is_empty() || h.dev != 0 {
            return Err(ENXIO);
        }
        devs.iter().position(|d| d.uuid == h.uuid)
    } else if !h.name.is_empty() {
        if h.dev != 0 {
            return Err(ENXIO);
        }
        devs.iter().position(|d| d.name == h.name)
    } else if h.dev != 0 {
        let (major, minor) = ((h.dev >> 8) & 0xfff, (h.dev & 0xff) | ((h.dev >> 12) & 0xfff00));
        if major != DM_MAJOR {
            return Err(ENXIO);
        }
        devs.iter().position(|d| d.minor as u64 == minor)
    } else {
        return Err(EINVAL);
    };
    i.ok_or(ENXIO)
}

/// Fills `h` with device `m`'s status (Linux's `__dev_status`).
fn dev_status(m: &Mapped, h: &mut io::Header) {
    h.flags &= !(io::SUSPEND_FLAG | io::READONLY_FLAG | io::ACTIVE_PRESENT_FLAG | io::INACTIVE_PRESENT_FLAG | io::DEFERRED_REMOVE);
    if m.suspended {
        h.flags |= io::SUSPEND_FLAG;
    }
    if m.deferred {
        h.flags |= io::DEFERRED_REMOVE;
    }
    h.dev = makedev(DM_MAJOR, m.minor as u64);
    h.open_count = m.opens as i32;
    h.event_nr = m.event_nr;
    h.target_count = 0;
    if let Some(t) = &m.live {
        if h.flags & io::QUERY_INACTIVE_TABLE_FLAG == 0 {
            if t.ro {
                h.flags |= io::READONLY_FLAG;
            }
            h.target_count = t.targets.len() as u32;
        }
        h.flags |= io::ACTIVE_PRESENT_FLAG;
    }
    if let Some(t) = &m.inactive {
        if h.flags & io::QUERY_INACTIVE_TABLE_FLAG != 0 {
            if t.ro {
                h.flags |= io::READONLY_FLAG;
            }
            h.target_count = t.targets.len() as u32;
        }
        h.flags |= io::INACTIVE_PRESENT_FLAG;
    }
    h.name = m.name.clone();
    h.uuid = m.uuid.clone();
}

/// The table a status-like command reads (`DM_QUERY_INACTIVE_TABLE_FLAG`: the inactive one).
fn query_table(m: &Mapped, h: &io::Header) -> Option<Arc<Table>> {
    if h.flags & io::QUERY_INACTIVE_TABLE_FLAG != 0 { m.inactive.clone() } else { m.live.clone() }
}

/// Puts result records after the header: `data_start` is the header's end; `data_size`
/// covers them unless the buffer was too small (`DM_BUFFER_FULL_FLAG`, the caller retries).
fn put_results(h: &mut io::Header, buf: &mut Vec<u8>, out: io::Out, used: Option<usize>) {
    h.data_start = io::HEADER as u32;
    let n = out.buf.len().min(buf.len() - io::HEADER);
    buf[io::HEADER..io::HEADER + n].copy_from_slice(&out.buf[..n]);
    if out.full {
        h.flags |= io::BUFFER_FULL_FLAG;
    } else {
        h.data_size = (io::HEADER + used.unwrap_or(out.buf.len())) as u32;
    }
}

/// Runs command `nr` on header `h` (results into `buf`); 0 or an errno.
fn run(nr: u32, h: &mut io::Header, buf: &mut Vec<u8>) -> i64 {
    let cap = buf.len() - io::HEADER;
    h.flags &= !(io::BUFFER_FULL_FLAG | io::UEVENT_GENERATED_FLAG);
    match nr {
        io::CMD_REMOVE_ALL => {
            let ids: Vec<u32> = DEVS.lock().iter().map(|d| d.minor).collect();
            for minor in ids {
                let _ = remove(minor, false);
            }
            h.data_size = io::HEADER as u32;
            0
        }
        io::CMD_LIST_DEVICES => {
            let list: Vec<(u64, String, u32, String)> = {
                let d = DEVS.lock();
                let mut v: Vec<_> = d
                    .iter()
                    .filter(|m| (h.name.is_empty() || m.name == h.name) && (h.uuid.is_empty() || m.uuid == h.uuid))
                    .map(|m| (makedev(DM_MAJOR, m.minor as u64), m.name.clone(), m.event_nr, m.uuid.clone()))
                    .collect();
                v.sort_by(|a, b| a.1.cmp(&b.1));
                v
            };
            let mut out = io::Out::new(cap);
            io::name_list(&mut out, &list, h.flags & io::UUID_FLAG != 0);
            put_results(h, buf, out, None);
            0
        }
        io::CMD_LIST_VERSIONS => {
            let mut out = io::Out::new(cap);
            io::versions(&mut out, table::TARGETS);
            put_results(h, buf, out, None);
            0
        }
        io::CMD_GET_TARGET_VERSION => {
            let at = h.data_start as usize;
            let name = if at >= io::HEADER && at < buf.len() { io::cstr(&buf[at..]).unwrap_or_default() } else { String::new() };
            let Some(t) = table::TARGETS.iter().find(|(n, _)| *n == name) else { return EINVAL };
            let mut out = io::Out::new(cap);
            io::versions(&mut out, core::slice::from_ref(t));
            put_results(h, buf, out, None);
            0
        }
        io::CMD_DEV_CREATE => create(h),
        io::CMD_DEV_REMOVE => {
            let minor = {
                let d = DEVS.lock();
                match find(&d, h) {
                    Ok(i) => d[i].minor,
                    Err(e) => return e,
                }
            };
            match remove(minor, h.flags & io::DEFERRED_REMOVE != 0) {
                Ok(()) => {
                    h.flags &= !io::DEFERRED_REMOVE;
                    0
                }
                Err(e) => e,
            }
        }
        io::CMD_DEV_RENAME => rename(h, buf),
        io::CMD_DEV_SUSPEND => {
            if h.flags & io::SUSPEND_FLAG != 0 {
                suspend(h)
            } else {
                resume(h)
            }
        }
        io::CMD_DEV_STATUS | io::CMD_DEV_WAIT | io::CMD_DEV_ARM_POLL | io::CMD_DEV_SET_GEOMETRY => {
            let d = DEVS.lock();
            let i = match find(&d, h) {
                Ok(i) => i,
                Err(e) => return e,
            };
            dev_status(&d[i], h);
            if nr == io::CMD_DEV_WAIT {
                // (the info status of each target, as Linux's dev_wait answers)
                let t = query_table(&d[i], h);
                drop(d);
                if let Some(t) = t {
                    let st = t.status(false);
                    let mut out = io::Out::new(cap);
                    let used = io::status(&mut out, &st);
                    put_results(h, buf, out, Some(used));
                }
            }
            0
        }
        io::CMD_TABLE_LOAD => load(h, buf),
        io::CMD_TABLE_CLEAR => {
            let mut d = DEVS.lock();
            let i = match find(&d, h) {
                Ok(i) => i,
                Err(e) => return e,
            };
            let old = d[i].inactive.take();
            dev_status(&d[i], h);
            h.flags &= !io::INACTIVE_PRESENT_FLAG;
            drop(d);
            if old.is_some() {
                drop(old);
                retry_deferred(); // (review 1)
            }
            0
        }
        io::CMD_TABLE_DEPS => {
            let d = DEVS.lock();
            let i = match find(&d, h) {
                Ok(i) => i,
                Err(e) => return e,
            };
            dev_status(&d[i], h);
            let deps = query_table(&d[i], h).map_or_else(Vec::new, |t| t.deps());
            drop(d);
            let mut out = io::Out::new(cap);
            io::deps(&mut out, &deps);
            put_results(h, buf, out, None);
            0
        }
        io::CMD_TABLE_STATUS => {
            let d = DEVS.lock();
            let i = match find(&d, h) {
                Ok(i) => i,
                Err(e) => return e,
            };
            dev_status(&d[i], h);
            let t = query_table(&d[i], h);
            drop(d);
            if let Some(t) = t {
                let st = t.status(h.flags & io::STATUS_TABLE_FLAG != 0);
                let mut out = io::Out::new(cap);
                let used = io::status(&mut out, &st);
                h.target_count = st.len() as u32;
                put_results(h, buf, out, Some(used));
                // (a table text holds the key: the kernel's copies go now)
                for (_, _, _, mut s) in st {
                    crypt::wipe(unsafe { s.as_bytes_mut() });
                }
            } else {
                h.data_size = io::HEADER as u32;
            }
            0
        }
        io::CMD_TARGET_MSG => EINVAL,
        _ => ENOTTY,
    }
}

fn create(h: &mut io::Header) -> i64 {
    if !io::valid_name(&h.name) || !io::valid_uuid(&h.uuid) {
        return EINVAL;
    }
    let _t = TREE.lock();
    let minor = {
        let mut d = DEVS.lock();
        if d.iter().any(|m| m.name == h.name) || (!h.uuid.is_empty() && d.iter().any(|m| m.uuid == h.uuid)) {
            return EBUSY;
        }
        if d.len() >= MAX_DEVS {
            return ENXIO;
        }
        let minor = if h.flags & io::PERSISTENT_DEV_FLAG != 0 {
            let (major, minor) = ((h.dev >> 8) & 0xfff, (h.dev & 0xff) | ((h.dev >> 12) & 0xfff00));
            if major != DM_MAJOR || minor >= MAX_DEVS as u64 {
                return EINVAL;
            }
            if d.iter().any(|m| m.minor as u64 == minor) {
                return EBUSY;
            }
            minor as u32
        } else {
            match (0..MAX_DEVS as u32).find(|n| !d.iter().any(|m| m.minor == *n)) {
                Some(n) => n,
                None => return ENXIO,
            }
        };
        d.push(Mapped {
            minor,
            id: NEXT_ID.fetch_add(1, Ordering::Relaxed),
            name: h.name.clone(),
            uuid: h.uuid.clone(),
            live: None,
            inactive: None,
            // (Linux: a new device is suspended until its first resume)
            suspended: true,
            event_nr: 0,
            opens: 0,
            inflight: Arc::new(AtomicU32::new(0)),
            deferred: false,
        });
        let m = d.last().unwrap();
        dev_status(m, h);
        minor
    };
    publish_in(minor, "add");
    0
}

/// Removes device `minor` (`EBUSY` while open or mapped by another device; `deferred`:
/// then when the last opener closes).
fn remove(minor: u32, deferred: bool) -> Result<(), i64> {
    let keys = remove_in(minor, deferred)?;
    // w31-s: the volume keys cryptsetup left in the keyring for this device go too
    // (`lx::sec::drop_volume_key`, in the remover's context, no lock held: Linux keeps them in
    // the activating thread's keyring until that thread ends; udisksd's workers live on after
    // the lock). A deferred remove done by the last closer (`DmFile::drop`) drops them with
    // the closer's uid, so only its owner's keys go; one done by `retry_deferred` (a holding
    // table went) leaves them, as Linux does.
    // (review 1: not while another device's table names the same key: a cloned LUKS header
    // has the same UUID. This does not cover a clone between its add_key and its table load:
    // the key is fetched before that table is in DEVS, so a remove of the original in that
    // window can still make the clone's load ENOKEY; cryptsetup reports it and the open can
    // be repeated. Two volumes with one UUID are already ambiguous to udev and udisks.)
    let named = |desc: &str| {
        DEVS.lock().iter().any(|m| {
            m.live.iter().chain(m.inactive.iter()).any(|t| {
                t.targets.iter().any(|t| matches!(&t.kind, Kind::Crypt { params, .. } if params.keyring.as_ref().is_some_and(|k| k.desc == desc)))
            })
        })
    };
    for desc in keys {
        if !named(&desc) {
            crate::lx::sec::drop_volume_key(&desc);
        }
    }
    // (review 1: a table that went may have held a device whose deferred remove waits)
    retry_deferred();
    Ok(())
}

/// Removes the devices whose deferred remove waits (no opener left) but failed while
/// another device's table held them: called when a table goes (a remove, a resume's swap,
/// a cleared inactive table). Each is tried once a call (a success tries the rest again).
fn retry_deferred() {
    let waiting: Vec<u32> = DEVS.lock().iter().filter(|m| m.deferred && m.opens == 0).map(|m| m.minor).collect();
    for minor in waiting {
        if remove_in(minor, false).is_ok() {
            return retry_deferred();
        }
    }
}

/// [`remove`] without the retry of deferred removes. w31-s: returns the descriptions of the
/// logon keys its crypt targets' keys came from (none when the remove is only marked).
fn remove_in(minor: u32, deferred: bool) -> Result<Vec<String>, i64> {
    let _t = TREE.lock();
    let gone = {
        let mut d = DEVS.lock();
        let i = d.iter().position(|m| m.minor == minor).ok_or(ENXIO)?;
        let held = d.iter().any(|m| m.live.as_ref().is_some_and(|t| t.uses_dm(minor)) || m.inactive.as_ref().is_some_and(|t| t.uses_dm(minor)));
        if d[i].opens > 0 || held || d[i].inflight.load(Ordering::Acquire) > 0 {
            if deferred && !held {
                d[i].deferred = true;
                return Ok(Vec::new());
            }
            return Err(EBUSY);
        }
        d.remove(i)
    };
    unpublish(&gone);
    let mut keys = Vec::new();
    for t in gone.live.iter().chain(gone.inactive.iter()) {
        for k in t.targets.iter().filter_map(|t| match &t.kind {
            Kind::Crypt { params, .. } => params.keyring.as_ref(),
            _ => None,
        }) {
            if k.ktype == "logon" && !keys.contains(&k.desc) {
                keys.push(k.desc.clone());
            }
        }
    }
    Ok(keys)
}

fn rename(h: &mut io::Header, buf: &[u8]) -> i64 {
    let at = h.data_start as usize;
    if at < io::HEADER || at >= buf.len() {
        return EINVAL;
    }
    let Some(new) = io::cstr(&buf[at..]) else { return EINVAL };
    let set_uuid = h.flags & io::UUID_FLAG != 0;
    let _t = TREE.lock();
    let (minor, old_name, old_uuid) = {
        let mut d = DEVS.lock();
        let i = match find(&d, h) {
            Ok(i) => i,
            Err(e) => return e,
        };
        if set_uuid {
            if !io::valid_uuid(&new) || new.is_empty() {
                return EINVAL;
            }
            if !d[i].uuid.is_empty() {
                return EPERM; // (Linux: a UUID is set once)
            }
            if d.iter().any(|m| m.uuid == new) {
                return EBUSY;
            }
        } else {
            if !io::valid_name(&new) {
                return EINVAL;
            }
            if d.iter().any(|m| m.name == new) {
                return EBUSY;
            }
        }
        let (old_name, old_uuid) = (d[i].name.clone(), d[i].uuid.clone());
        if set_uuid {
            d[i].uuid = new;
        } else {
            d[i].name = new;
        }
        d[i].event_nr = d[i].event_nr.wrapping_add(1);
        dev_status(&d[i], h);
        (d[i].minor, old_name, old_uuid)
    };
    // (the old name's links go, the new ones come with the change)
    if super::devices::has_linux_root() {
        super::devices::dm_unwrite_links(minor, &old_name, &old_uuid);
    }
    publish_in(minor, "change");
    0
}

fn suspend(h: &mut io::Header) -> i64 {
    let (minor, n) = {
        let mut d = DEVS.lock();
        let i = match find(&d, h) {
            Ok(i) => i,
            Err(e) => return e,
        };
        d[i].suspended = true;
        (d[i].minor, d[i].inflight.clone())
    };
    // Requests already running finish first (at most 60 s, a slow stick's retries)
    let mut waited = 0;
    while n.load(Ordering::Acquire) > 0 && waited < 6000 {
        crate::task::sleep_ms(10);
        waited += 1;
    }
    let d = DEVS.lock();
    match d.iter().find(|m| m.minor == minor) {
        Some(m) => {
            dev_status(m, h);
            0
        }
        None => ENXIO,
    }
}

fn resume(h: &mut io::Header) -> i64 {
    // A new table on a running device: suspended around the swap, as Linux does
    let drain = {
        let mut d = DEVS.lock();
        let i = match find(&d, h) {
            Ok(i) => i,
            Err(e) => return e,
        };
        let m = &mut d[i];
        if m.inactive.is_some() && !m.suspended {
            m.suspended = true;
            Some(m.inflight.clone())
        } else {
            None
        }
    };
    if let Some(n) = drain {
        let mut waited = 0;
        while n.load(Ordering::Acquire) > 0 && waited < 6000 {
            crate::task::sleep_ms(10);
            waited += 1;
        }
    }
    let minor = {
        let mut d = DEVS.lock();
        let i = match find(&d, h) {
            Ok(i) => i,
            Err(e) => return e,
        };
        let m = &mut d[i];
        if !m.suspended {
            dev_status(m, h);
            return 0;
        }
        if let Some(t) = m.inactive.take() {
            m.live = Some(t);
            m.event_nr = m.event_nr.wrapping_add(1);
        }
        m.suspended = false;
        dev_status(m, h);
        m.minor
    };
    publish(minor, "change");
    retry_deferred(); // (review 1: the old table may have held one)
    0
}

fn load(h: &mut io::Header, buf: &mut Vec<u8>) -> i64 {
    // The device first (its name or UUID), then the targets
    {
        let d = DEVS.lock();
        if let Err(e) = find(&d, h) {
            return e;
        }
    }
    let raw = match io::parse_targets(buf, h.data_start as usize, h.target_count) {
        Ok(r) => r,
        Err(e) => return e,
    };
    let t = match build_table(raw, h.flags & io::READONLY_FLAG != 0) {
        Ok(t) => t,
        Err(e) => return e,
    };
    // w21-u (LOW 1): the devices checked again, and the table stored, with partitions
    // unchangeable (`BLKPG` waits for the guard) and the mapped devices locked
    // (the disks first, without the spin lock: blockdev's own lock is taken)
    let _parts = PARTS.lock();
    let (disks, dms): (Vec<claim::Seen>, Vec<claim::Seen>) = t.seen().into_iter().partition(|x| matches!(x, claim::Seen::Disk { .. }));
    let refused = |e: i64| {
        say_refused("table", if e == claim::EINVAL { "device too small" } else { "device changed while loading" });
        e
    };
    if let Err(e) = claim::recheck(&disks, &NowIs(&[])) {
        return refused(e);
    }
    let mut d = DEVS.lock();
    if let Err(e) = claim::recheck(&dms, &NowIs(&d)) {
        return refused(e);
    }
    let i = match find(&d, h) {
        Ok(i) => i,
        Err(e) => return e,
    };
    // (a table mapping the device onto itself, or onto one stacked on it, is refused)
    let me = d[i].minor;
    let mut stack = alloc::vec![me];
    while let Some(m) = stack.pop() {
        if t.uses_dm(m) {
            return EINVAL;
        }
        for x in d.iter() {
            if x.live.as_ref().is_some_and(|lt| lt.uses_dm(m)) && !stack.contains(&x.minor) && x.minor != me {
                stack.push(x.minor);
            }
        }
    }
    d[i].inactive = Some(Arc::new(t));
    dev_status(&d[i], h);
    0
}

// ---------------------------------------------------------------------------------------
// Mapped devices as block device files

/// Opens block device `dm-<minor>`.
pub fn open(minor: u64, flags: u32) -> Result<Arc<dyn CharDevice>, i64> {
    let acc = flags & 3;
    let mut d = DEVS.lock();
    let m = d.iter_mut().find(|m| m.minor as u64 == minor).ok_or(ENXIO)?;
    if m.deferred {
        return Err(ENXIO);
    }
    if acc != 0 && m.live.as_ref().is_some_and(|t| t.ro) {
        return Err(EACCES);
    }
    m.opens += 1;
    Ok(Arc::new(DmFile {
        minor: m.minor,
        id: m.id,
        pos: spin::Mutex::new(0),
        read: acc != 1,
        write: acc != 0,
        nonblock: AtomicBool::new(flags & 0o4000 != 0),
        dirty: AtomicBool::new(false),
    }))
}

/// An open mapped device.
struct DmFile {
    minor: u32,
    id: u64,
    pos: spin::Mutex<u64>,
    read: bool,
    write: bool,
    nonblock: AtomicBool,
    dirty: AtomicBool,
}

impl Drop for DmFile {
    fn drop(&mut self) {
        let (minor, id, dirty) = (self.minor, self.id, self.dirty.load(Ordering::Relaxed));
        let deferred = {
            let mut d = DEVS.lock();
            match d.iter_mut().find(|m| m.minor == minor && m.id == id) {
                Some(m) => {
                    m.opens = m.opens.saturating_sub(1);
                    m.deferred && m.opens == 0
                }
                None => false,
            }
        };
        if dirty || deferred {
            // After the descriptor table's lock (a flush and the probe are disk requests)
            crate::fs::fd::after_close(alloc::boxed::Box::new(move || {
                if deferred {
                    let _ = remove(minor, false);
                    return;
                }
                let _ = dev_flush(minor, id, 0);
                // (as udev's watch rule: the written device is looked at again)
                if DEVS.lock().iter().any(|m| m.minor == minor && m.id == id && !m.suspended) {
                    publish(minor, "change");
                }
            }));
        }
    }
}

impl DmFile {
    fn bytes(&self) -> u64 {
        device_bytes(self.minor, self.id).unwrap_or(0)
    }
    fn put(arg: u64, v: &[u8]) -> i64 {
        copy_out(arg, v).map_or_else(|e| e, |_| 0)
    }
}

impl CharDevice for DmFile {
    fn lock_access(&self) -> (bool, bool) {
        (self.read, self.write)
    }
    fn read(&self, buf: &mut [u8]) -> i64 {
        let at = *self.pos.lock();
        let r = self.pread(buf, at).unwrap_or(EIO);
        if r > 0 {
            *self.pos.lock() = at + r as u64;
        }
        r
    }
    fn write(&self, data: &[u8]) -> i64 {
        let at = *self.pos.lock();
        let r = self.pwrite(data, at).unwrap_or(EIO);
        if r > 0 {
            *self.pos.lock() = at + r as u64;
        }
        r
    }
    fn pread(&self, buf: &mut [u8], offset: u64) -> Option<i64> {
        if !self.read {
            return Some(EBADF);
        }
        if buf.is_empty() {
            return Some(0);
        }
        Some(match dev_read(self.minor, self.id, offset, buf, 0) {
            Ok(n) => n as i64,
            Err(e) => e,
        })
    }
    fn pwrite(&self, data: &[u8], offset: u64) -> Option<i64> {
        if !self.write {
            return Some(EBADF);
        }
        if data.is_empty() {
            return Some(0);
        }
        Some(match dev_write(self.minor, self.id, offset, data, 0) {
            Ok(n) => {
                self.dirty.store(true, Ordering::Relaxed);
                n as i64
            }
            Err(e) => e,
        })
    }
    fn seek(&self, offset: i64, whence: u32) -> Option<i64> {
        let mut pos = self.pos.lock();
        let len = self.bytes();
        let base = match whence {
            0 => 0i64,
            1 => *pos as i64,
            2 => len as i64,
            3 | 4 => {
                return Some(if offset < 0 || offset as u64 >= len {
                    ENXIO
                } else {
                    let v = if whence == 3 { offset as u64 } else { len };
                    *pos = v;
                    v as i64
                });
            }
            _ => return Some(EINVAL),
        };
        let new = base + offset;
        if new < 0 {
            return Some(EINVAL);
        }
        *pos = new as u64;
        Some(new)
    }
    fn ioctl(&self, cmd: u64, arg: u64) -> i64 {
        let (len, block, ro) = {
            let d = DEVS.lock();
            match d.iter().find(|m| m.minor == self.minor && m.id == self.id) {
                Some(m) => (m.live.as_ref().map_or(0, |t| t.sectors * 512), m.live.as_ref().map_or(512, |t| t.block), m.live.as_ref().is_some_and(|t| t.ro)),
                None => return ENXIO,
            }
        };
        match cmd {
            0x8008_1272 => Self::put(arg, &len.to_le_bytes()),       // BLKGETSIZE64
            0x1260 => Self::put(arg, &(len / 512).to_le_bytes()),     // BLKGETSIZE
            0x1268 => Self::put(arg, &block.to_le_bytes()),           // BLKSSZGET
            0x127B | 0x1278 => Self::put(arg, &block.max(4096).to_le_bytes()), // BLKPBSZGET, BLKIOMIN
            0x8008_1270 => Self::put(arg, &4096u32.to_le_bytes()),    // BLKBSZGET
            0x1279 | 0x127A => Self::put(arg, &0u32.to_le_bytes()),   // BLKIOOPT, BLKALIGNOFF
            0x125E => Self::put(arg, &(ro as u32).to_le_bytes()),     // BLKROGET
            0x125D => 0,                                              // BLKROSET
            0x127C => Self::put(arg, &0u32.to_le_bytes()),            // BLKDISCARDZEROES
            0x127E => Self::put(arg, &0u16.to_le_bytes()),            // BLKROTATIONAL
            0x8008_1280 => Self::put(arg, &self.id.to_le_bytes()),    // BLKGETDISKSEQ
            0x1262 | 0x1264 => 0,                                     // BLKRASET, BLKFRASET
            0x1263 | 0x1265 => Self::put(arg, &256u64.to_le_bytes()), // BLKRAGET, BLKFRAGET
            0x1261 => dev_flush(self.minor, self.id, 0).map_or_else(|e| e, |_| 0), // BLKFLSBUF
            0x125F | 0x1269 => EINVAL,                                // BLKRRPART, BLKPG: no partitions
            // w31-s: BLKDISCARD through the table (EOPNOTSUPP when it passes none: a crypt
            // target without allow_discards, as Linux); BLKSECDISCARD, BLKZEROOUT: EOPNOTSUPP
            0x1277 => {
                if !self.write {
                    return EBADF;
                }
                let Ok(raw) = copy_in(arg, 16) else { return -14 };
                let off = u64::from_le_bytes(raw[0..8].try_into().unwrap());
                let n = u64::from_le_bytes(raw[8..16].try_into().unwrap());
                if off % 512 != 0 || n % 512 != 0 || off.checked_add(n).map_or(true, |e| e > len) {
                    return EINVAL;
                }
                match dev_discard(self.minor, self.id, off, n, 0) {
                    Ok(()) => 0,
                    Err(e) => e,
                }
            }
            0x127D | 0x127F => -95,
            0x0301 => {
                // HDIO_GETGEO
                let mut g = [0u8; 16];
                g[0] = 255;
                g[1] = 63;
                g[2..4].copy_from_slice(&((len / 512 / (255 * 63)).min(0xFFFF) as u16).to_le_bytes());
                Self::put(arg, &g)
            }
            0x8004_1284 | 0x8004_1285 => Self::put(arg, &0u32.to_le_bytes()),
            _ => ENOTTY,
        }
    }
    fn poll_events(&self) -> u32 {
        0x5
    }
    fn add_wait_queues(&self, _waits: &mut WaitSet) {}
    fn rdev(&self) -> u64 {
        makedev(DM_MAJOR, self.minor as u64)
    }
    fn path(&self) -> String {
        alloc::format!("/dev/dm-{}", self.minor)
    }
    fn set_nonblock(&self, on: bool) {
        self.nonblock.store(on, Ordering::Relaxed);
    }
    fn nonblock(&self) -> bool {
        self.nonblock.load(Ordering::Relaxed)
    }
    fn fsync(&self) -> Option<i64> {
        Some(dev_flush(self.minor, self.id, 0).map_or_else(|e| e, |_| 0))
    }
    fn stat(&self) -> LinuxStat {
        let mut st = LinuxStat::default();
        st.st_dev = 6;
        st.st_ino = self.rdev() | 0x2_0000_0000;
        st.st_mode = 0o060660;
        st.st_nlink = 1;
        st.st_gid = 6;
        st.st_rdev = self.rdev();
        st.st_blksize = 4096;
        st
    }
}

/// Whether `dev` (as `stat` numbers it) is a mapped device's.
pub fn is_dm(dev: u64) -> bool {
    (dev >> 8) & 0xfff == DM_MAJOR
}
