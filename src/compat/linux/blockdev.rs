//! # Linux block devices: `/dev/sdX` and `/dev/sdXN`
//!
//! The disks of [`crate::fs::blockdev`] as SCSI disk devices (major 8, minor `16 * disk +
//! partition`), so partitioning and formatting tools work on them: `sfdisk`, `sgdisk`,
//! `parted`, `mkfs.vfat`, `dd`, `blkid`, `lsblk`, `wipefs`, `efibootmgr`.
//!
//! An open device file reads and writes the disk directly (no page cache: every write is
//! on its way to the disk when it returns, so `O_DIRECT` and `fsync` need nothing more
//! than the disk's cache flush). A partition's place is fixed when it is opened, as on
//! Linux.
//!
//! The ioctls these programs use: sizes and sector sizes (`BLKGETSIZE64`, `BLKGETSIZE`,
//! `BLKSSZGET`, `BLKPBSZGET`, `BLKBSZGET`, `BLKIOMIN`, `BLKIOOPT`, `BLKALIGNOFF`),
//! `BLKROGET`, `HDIO_GETGEO`, `BLKFLSBUF`, `BLKZEROOUT` (zeros written), `BLKDISCARD` (w31-s:
//! a real discard, TRIM or UNMAP, on a disk that takes them; `EOPNOTSUPP` on the others, as
//! Linux: `queue/discard_max_bytes` says which), `BLKSECDISCARD` (`EOPNOTSUPP`),
//! `BLKRRPART` (read the partition table again) and `BLKPG` (add, delete or resize one
//! partition). After either of the last two the device files, sysfs and udev records are
//! rewritten ([`super::devices::refresh_block_tree`]).
//!
//! The disk holding the running pool is visible and readable; writes that would touch
//! the pool are refused (`EBUSY`), as is re-reading its partition table. Its other
//! partitions (the EFI system partition of an installed system) can be written.

use alloc::string::String;
use alloc::sync::Arc;
use spin::Mutex;

use super::chardev::{makedev, CharDevice};
use super::types::LinuxStat;
use super::vfs::{copy_in, copy_out};
use crate::fs::blockdev;
use crate::task::wait::WaitSet;

const EBADF: i64 = -9;
const ENXIO: i64 = -6;
const EINVAL: i64 = -22;
const EACCES: i64 = -13;
const ENOTTY: i64 = -25;
const EIO: i64 = -5;
const EBUSY: i64 = -16;

// w23-u: open flags (`O_SYNC` includes `O_DSYNC`'s bit)
const O_DIRECT: u32 = 0o40000;
const O_DSYNC: u32 = 0o10000;

/// Major number of SCSI disks.
pub const SD_MAJOR: u64 = 8;

// wave15 GE begin
/// Major of NVMe namespaces and their partitions (Linux's `blkext`).
pub const NVME_BLK_MAJOR: u64 = 259;
/// Major of the NVMe controller character devices (`/dev/nvme0`; dynamic on Linux).
pub const NVME_CHR_MAJOR: u64 = 241;
// wave15 GE end

/// Device number of partition `part` (0: the whole disk) of disk `disk` (wave15 GE: an
/// NVMe namespace's under major 259; each kind numbered on its own, 16 minors a disk).
pub fn rdev(disk: usize, part: u32) -> u64 {
    let major = if blockdev::disk(disk).is_some_and(|d| d.nvme.is_some()) { NVME_BLK_MAJOR } else { SD_MAJOR };
    makedev(major, blockdev::ordinal(disk) as u64 * 16 + part as u64)
}

// wave16 GD begin
/// `/proc/partitions` from `(major, minor, size in bytes, name)` rows: Linux's layout
/// (`major minor  #blocks  name`, 1 KiB blocks).
pub fn format_partitions(rows: &[(u64, u64, u64, String)]) -> String {
    let mut s = String::from("major minor  #blocks  name\n\n");
    for (major, minor, bytes, name) in rows {
        s.push_str(&alloc::format!("{:4} {:7} {:10} {}\n", major, minor, bytes / 1024, name));
    }
    s
}

/// `/proc/partitions`: every disk, then its partitions.
pub fn partitions_text() -> String {
    let mut rows = alloc::vec::Vec::new();
    for (i, d) in blockdev::disks().iter().enumerate() {
        if d.gone {
            continue; // wave16 GM
        }
        let dev = rdev(i, 0);
        let (major, minor) = ((dev >> 8) & 0xfff, (dev & 0xff) | ((dev >> 12) & 0xfff00));
        rows.push((major, minor, d.bytes, d.name.clone()));
        for p in &d.parts {
            if p.number < 16 {
                rows.push((major, minor + p.number as u64, p.len, blockdev::part_name(&d.name, p.number)));
            }
        }
    }
    rows.extend(super::dm::partition_rows()); // w20-k
    format_partitions(&rows)
}
// wave16 GD end

/// An open disk or partition.
pub struct BlockFile {
    disk: usize,
    /// wave16 GM: the disk's id when opened (a disk pulled out fails its device files).
    id: u64,
    part: u32,
    /// The partition's first byte on the disk and its length (the whole disk: 0, size).
    start: u64,
    len: u64,
    pos: Mutex<u64>,
    read: bool,
    write: bool,
    nonblock: core::sync::atomic::AtomicBool,
    /// Written to: when the last descriptor closes, udev's records are written again (a
    /// new file system shows, as udev's `watch` rule does it on Linux).
    dirty: core::sync::atomic::AtomicBool,
    /// w23-u: opened with `O_DIRECT`, `O_SYNC` or `O_DSYNC`: every write is on its way to the
    /// disk when it returns (else a USB disk's writes are gathered: `blockdev::write_buffered`).
    direct: bool,
}

impl Drop for BlockFile {
    fn drop(&mut self) {
        if self.dirty.load(core::sync::atomic::Ordering::Relaxed) {
            // wave16 GM: what was written reaches the medium (the disk's write cache is
            // emptied: SYNCHRONIZE CACHE on a USB disk) when the writer closes it, e.g. a FUSE
            // file system unmounted; not waiting for a USB driver that restarts. The
            // records and the "change" event come from the change task.
            // w18-d: after the descriptor table's lock is released (the flush is a driver
            // call: a slow USB stick held every thread of the process back meanwhile)
            let (disk, id, part) = (self.disk, self.id, self.part);
            crate::fs::fd::after_close(alloc::boxed::Box::new(move || {
                // (a queued call: no lock is held here, other tasks need not wait, 18-B)
                if blockdev::alive(disk, id) && blockdev::queued_io(|| blockdev::flush_nowait(disk)) == Err(-11) {
                    super::devices::flush_later(disk, id); // (review 2: done once it is back)
                }
                // w23-u: what the writes cost (kernel log)
                if let Some(d) = blockdev::disk(disk) {
                    let name = if part == 0 { d.name.clone() } else { blockdev::part_name(&d.name, part) };
                    blockdev::write_report(disk, &name);
                }
                super::devices::written_closed(disk, part); // wave16 GM
            }));
        }
    }
}

/// Opens block device `rdev`; `None` if it is not one of ours.
pub fn open(rdev: u64, flags: u32) -> Option<Result<Arc<dyn CharDevice>, i64>> {
    let (major, minor) = ((rdev >> 8) & 0xFFF, (rdev & 0xFF) | ((rdev >> 12) & 0xFFF00));
    // w20-k: the device mapper's dm-N
    if major == super::dm::DM_MAJOR {
        return Some(super::dm::open(minor, flags));
    }
    if major != SD_MAJOR && major != NVME_BLK_MAJOR {
        return None;
    }
    let (k, part) = ((minor / 16) as usize, (minor % 16) as u32);
    let Some(disk) = blockdev::by_ordinal(major == NVME_BLK_MAJOR, k) else { return Some(Err(ENXIO)) };
    let Some(d) = blockdev::disk(disk) else { return Some(Err(ENXIO)) };
    let (start, len) = if part == 0 {
        (0, d.bytes)
    } else {
        match d.part(part) {
            Some(p) => (p.start, p.len),
            None => return Some(Err(ENXIO)),
        }
    };
    let acc = flags & 3;
    Some(Ok(Arc::new(BlockFile {
        disk,
        id: d.id, // wave16 GM
        part,
        start,
        len,
        pos: Mutex::new(0),
        read: acc != 1,
        write: acc != 0,
        nonblock: core::sync::atomic::AtomicBool::new(flags & 0o4000 != 0),
        dirty: core::sync::atomic::AtomicBool::new(false),
        direct: flags & (O_DIRECT | O_DSYNC) != 0, // w23-u
    })))
}

/// Whether the caller has `CAP_SYS_ADMIN` (in the first user namespace: wave15 GD).
fn admin() -> bool {
    crate::task::with_current_task_mut(|t| t.caps.effective & (1u64 << 21) != 0 && !t.caps.in_userns).unwrap_or(false)
}

impl BlockFile {
    fn put_u64(arg: u64, v: u64) -> i64 {
        copy_out(arg, &v.to_le_bytes()).map_or_else(|e| e, |_| 0)
    }

    fn put_u32(arg: u64, v: u32) -> i64 {
        copy_out(arg, &v.to_le_bytes()).map_or_else(|e| e, |_| 0)
    }

    /// Rewrites the device files after the partition list changed.
    fn changed(&self) {
        super::devices::refresh_block_tree();
    }

    /// The `[start, len]` pair of `BLKDISCARD`/`BLKZEROOUT`, as bytes of this device
    /// (checked: aligned, inside), or the errno.
    fn range(&self, arg: u64) -> Result<(u64, u64), i64> {
        if !self.write {
            return Err(EBADF);
        }
        let Ok(raw) = copy_in(arg, 16) else { return Err(-14) };
        let off = u64::from_le_bytes(raw[0..8].try_into().unwrap());
        let len = u64::from_le_bytes(raw[8..16].try_into().unwrap());
        if off % 512 != 0 || len % 512 != 0 || off.checked_add(len).map_or(true, |e| e > self.len) {
            return Err(EINVAL);
        }
        Ok((off, len))
    }

    /// w31-s: `BLKDISCARD`: the range discarded on a disk that takes discards, `EOPNOTSUPP`
    /// on the others (as Linux; nothing written).
    fn discard(&self, arg: u64) -> i64 {
        let (off, len) = match self.range(arg) {
            Ok(r) => r,
            Err(e) => return e,
        };
        if blockdev::discard_max(self.disk) == 0 {
            return -95; // EOPNOTSUPP
        }
        match blockdev::discard(self.disk, self.start + off, len) {
            Ok(()) => {
                self.dirty.store(true, core::sync::atomic::Ordering::Relaxed);
                0
            }
            Err(e) => e,
        }
    }

    /// `BLKZEROOUT`: the range written as zeros.
    fn zero(&self, arg: u64) -> i64 {
        let (off, len) = match self.range(arg) {
            Ok(r) => r,
            Err(e) => return e,
        };
        match blockdev::zero_range(self.disk, self.start + off, len) {
            Ok(()) => {
                self.dirty.store(true, core::sync::atomic::Ordering::Relaxed);
                0
            }
            Err(e) => e,
        }
    }

    /// `BLKPG`: `struct blkpg_ioctl_arg { int op, flags, datalen; void *data; }` with
    /// `struct blkpg_partition { long long start, length; int pno; char devname[64],
    /// volname[64]; }`.
    fn blkpg(&self, arg: u64) -> i64 {
        if !admin() {
            return EACCES;
        }
        if self.part != 0 {
            return EINVAL;
        }
        let Ok(a) = copy_in(arg, 24) else { return -14 };
        let op = u32::from_le_bytes(a[0..4].try_into().unwrap());
        let data = u64::from_le_bytes(a[16..24].try_into().unwrap());
        let Ok(p) = copy_in(data, 20) else { return -14 };
        let start = i64::from_le_bytes(p[0..8].try_into().unwrap());
        let len = i64::from_le_bytes(p[8..16].try_into().unwrap());
        let pno = i32::from_le_bytes(p[16..20].try_into().unwrap());
        if start < 0 || len < 0 || pno <= 0 {
            return EINVAL;
        }
        // w20-k (review 1): a partition a mapped device reads (an unlocked BitLocker volume)
        // is not deleted or resized under it (Linux: the claim makes it busy)
        // (w21-u: under the partition guard, so a table being loaded cannot pass the check
        // and then map the old range: `dm::load` checks again under it)
        let _parts = super::dm::part_guard();
        if (op == 2 || op == 3) && pno <= 15 && super::dm::holds(rdev(self.disk, pno as u32)) {
            return EBUSY;
        }
        match blockdev::blkpg(self.disk, op, pno as u32, start as u64, len as u64) {
            Ok(()) => {
                self.changed();
                0
            }
            Err(e) => e,
        }
    }
}

impl CharDevice for BlockFile {
    // wave16 GD: the open's access mode, for record locks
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
        if !blockdev::alive(self.disk, self.id) {
            return Some(EIO); // wave16 GM: pulled out
        }
        if offset >= self.len || buf.is_empty() {
            return Some(0);
        }
        let n = (buf.len() as u64).min(self.len - offset) as usize;
        // wave17 GB: a program's read holds no kernel lock: a USB disk's requests are queued
        // calls (the system goes on while a slow stick works)
        Some(match blockdev::queued_io(|| blockdev::read_at(self.disk, self.start + offset, &mut buf[..n])) {
            Ok(n) => n as i64,
            Err(e) => e,
        })
    }

    fn pwrite(&self, data: &[u8], offset: u64) -> Option<i64> {
        if !self.write {
            return Some(EBADF);
        }
        if !blockdev::alive(self.disk, self.id) {
            return Some(EIO); // wave16 GM: pulled out
        }
        if data.is_empty() {
            return Some(0);
        }
        if offset >= self.len {
            return Some(-28); // ENOSPC
        }
        let n = (data.len() as u64).min(self.len - offset) as usize;
        // wave17 GB: as in `pread`
        // w23-u: gathered (a USB disk's small writes become a few large ones) unless direct
        let w = |at: u64, d: &[u8]| if self.direct { blockdev::write_at(self.disk, at, d) } else { blockdev::write_buffered(self.disk, at, d) };
        Some(match blockdev::queued_io(|| w(self.start + offset, &data[..n])) {
            Ok(n) => {
                self.dirty.store(true, core::sync::atomic::Ordering::Relaxed);
                n as i64
            }
            Err(e) => e,
        })
    }

    fn seek(&self, offset: i64, whence: u32) -> Option<i64> {
        let mut pos = self.pos.lock();
        let base = match whence {
            0 => 0i64,
            1 => *pos as i64,
            2 => self.len as i64,
            // SEEK_DATA / SEEK_HOLE: all data
            3 => {
                return Some(if offset < 0 || offset as u64 >= self.len { ENXIO } else {
                    *pos = offset as u64;
                    offset
                });
            }
            4 => {
                return Some(if offset < 0 || offset as u64 >= self.len { ENXIO } else {
                    *pos = self.len;
                    self.len as i64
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
        if !blockdev::alive(self.disk, self.id) {
            return EIO; // wave16 GM: pulled out
        }
        let ssz = blockdev::disk(self.disk).map_or(512, |d| d.sector_size);
        match cmd {
            // BLKGETSIZE64
            0x8008_1272 => Self::put_u64(arg, self.len),
            // BLKGETSIZE: 512-byte sectors (unsigned long)
            0x1260 => Self::put_u64(arg, self.len / 512),
            // BLKSSZGET (int), BLKPBSZGET, BLKIOMIN (unsigned int)
            0x1268 => Self::put_u32(arg, ssz),
            0x127B | 0x1278 => Self::put_u32(arg, ssz.max(4096)),
            // BLKBSZGET (int; the size_t-numbered request)
            0x8008_1270 => Self::put_u32(arg, 4096),
            // BLKIOOPT, BLKALIGNOFF
            0x1279 | 0x127A => Self::put_u32(arg, 0),
            // BLKROGET
            0x125E => Self::put_u32(arg, 0),
            // BLKROSET: accepted, nothing changes
            0x125D => 0,
            // BLKDISCARDZEROES (unsigned int), BLKROTATIONAL (unsigned short)
            0x127C => Self::put_u32(arg, 0),
            0x127E => copy_out(arg, &0u16.to_le_bytes()).map_or_else(|e| e, |_| 0),
            // BLKGETDISKSEQ (u64)
            0x8008_1280 => Self::put_u64(arg, self.id), // wave16 GM: unique per plug-in
            // BLKRASET/BLKFRASET: accepted; BLKRAGET/BLKFRAGET: 256 sectors
            0x1262 | 0x1264 => 0,
            0x1263 | 0x1265 => Self::put_u64(arg, 256),
            // BLKFLSBUF: no buffers of our own; the disk's cache is flushed
            0x1261 => blockdev::flush(self.disk).map_or_else(|e| e, |_| 0),
            // BLKRRPART
            0x125F => {
                if self.part != 0 {
                    return EINVAL;
                }
                if !admin() {
                    return EACCES;
                }
                // (w21-u, review 1 L1: not while a mapped device reads one of its partitions,
                // as Linux refuses a rescan of a disk whose partitions are in use; under the
                // partition guard, like BLKPG). A mapping of the whole disk (part 0) is not
                // counted: a rescan replaces partition records only, the disk's own device
                // number, start and length stay, so such a table still maps what it checked
                // (Linux's bdev_disk_changed likewise refuses only for open partitions).
                let _parts = super::dm::part_guard();
                if (1..=15u32).any(|p| super::dm::holds(rdev(self.disk, p))) {
                    return EBUSY;
                }
                match blockdev::reread(self.disk) {
                    Ok(()) => {
                        self.changed();
                        0
                    }
                    Err(e) => e,
                }
            }
            // BLKPG
            0x1269 => self.blkpg(arg),
            // w31-s: BLKDISCARD: a real discard where the disk takes them (TRIM, UNMAP), else
            // EOPNOTSUPP as Linux (w23-u: mkfs.exfat discards the whole device first and goes
            // on without; written as zeros it took 5.5 minutes on a 3.8 GB stick). Before
            // w31-s other disks got zeros written. BLKSECDISCARD: no disk here has it
            0x1277 => self.discard(arg),
            0x127D => match self.range(arg) {
                Ok(_) => -95,
                Err(e) => e,
            },
            // BLKZEROOUT
            0x127F => self.zero(arg),
            // HDIO_GETGEO: struct hd_geometry { u8 heads, sectors; u16 cylinders; unsigned long start; }
            0x0301 => {
                let sectors = self.len / 512;
                let cyl = (sectors / (255 * 63)).min(0xFFFF) as u16;
                let mut g = [0u8; 16];
                g[0] = 255;
                g[1] = 63;
                g[2..4].copy_from_slice(&cyl.to_le_bytes());
                g[8..16].copy_from_slice(&(self.start / 512).to_le_bytes());
                copy_out(arg, &g).map_or_else(|e| e, |_| 0)
            }
            // BLKGETZONESZ, BLKGETNRZONES: not zoned
            0x8004_1284 | 0x8004_1285 => Self::put_u32(arg, 0),
            // wave15 GE: the NVMe ioctls (an NVMe namespace's)
            c if crate::fs::nvmecmd::claims(c) => nvme::ioctl(self.disk, self.part, c, arg),
            // wave15 GD: SG_IO, HDIO_DRIVE_CMD/TASK, HDIO_GET_IDENTITY, SCSI_IOCTL_*
            c if diag::claims(c) => diag::ioctl(self.disk, self.part, self.write, c, arg),
            // w23-u: CDROMEJECT on a whole disk, as Linux's SCSI disks take it (START STOP
            // UNIT with LoEj): `eject`'s first try (udisks2's Eject)
            // (review 1: as Linux, only through a file opened for writing, or with CAP_SYS_RAWIO)
            0x5309 if self.part == 0 => {
                if !self.write && !diag::rawio() {
                    return -1; // EPERM
                }
                diag::eject(self.disk)
            }
            _ => ENOTTY,
        }
    }

    fn poll_events(&self) -> u32 {
        0x5
    }

    fn add_wait_queues(&self, _waits: &mut WaitSet) {}

    fn rdev(&self) -> u64 {
        rdev(self.disk, self.part)
    }

    fn path(&self) -> String {
        let name = blockdev::disk(self.disk).map_or_else(|| String::from("sd?"), |d| d.name);
        if self.part == 0 {
            alloc::format!("/dev/{}", name)
        } else {
            alloc::format!("/dev/{}", blockdev::part_name(&name, self.part))
        }
    }

    fn set_nonblock(&self, on: bool) {
        self.nonblock.store(on, core::sync::atomic::Ordering::Relaxed);
    }

    fn nonblock(&self) -> bool {
        self.nonblock.load(core::sync::atomic::Ordering::Relaxed)
    }

    fn fsync(&self) -> Option<i64> {
        if !blockdev::alive(self.disk, self.id) {
            return Some(EIO); // wave16 GM: pulled out
        }
        Some(blockdev::queued_io(|| blockdev::flush(self.disk)).map_or_else(|e| e, |_| 0)) // wave17 GB: as in `pread`
    }

    fn stat(&self) -> LinuxStat {
        let mut st = LinuxStat::default();
        st.st_dev = 6; // devtmpfs
        st.st_ino = self.rdev() | 0x2_0000_0000;
        st.st_mode = 0o060660;
        st.st_nlink = 1;
        st.st_gid = 6; // disk
        st.st_rdev = self.rdev();
        st.st_blksize = 4096;
        st
    }
}

// wave15 GE begin: NVMe (diagnostics stick D2)
/// The NVMe ioctls: `NVME_IOCTL_ID` (a namespace's ID), `NVME_IOCTL_ADMIN_CMD` and
/// `NVME_IOCTL_ADMIN64_CMD` (one admin command: `CAP_SYS_ADMIN` in the first user namespace,
/// `EPERM` without it; the allow list of [`crate::fs::nvmecmd::allowed`], here and again
/// in the driver; the return value is the NVMe status, as Linux's). I/O pass-through,
/// resets and rescans are refused (`EPERM`). On the namespaces (`/dev/nvme0n1`, not their
/// partitions) and on the controller (`/dev/nvme0`, [`NvmeCtrl`]).
pub mod nvme {
    use alloc::string::String;
    use alloc::sync::Arc;

    use super::super::chardev::{makedev, CharDevice};
    use super::super::types::LinuxStat;
    use super::super::vfs::{copy_in, copy_out};
    use crate::fs::blockdev;
    use crate::fs::nvmecmd as nv;
    use crate::task::wait::WaitSet;

    const EPERM: i64 = -1;
    const EIO: i64 = -5;
    const ENXIO: i64 = -6;
    const ENOTTY: i64 = -25;

    /// Whether the caller has `CAP_SYS_ADMIN` in the first user namespace.
    fn admin() -> bool {
        crate::task::with_current_task_mut(|t| t.caps.effective & (1u64 << 21) != 0 && !t.caps.in_userns).unwrap_or(false)
    }

    /// Says once per opcode/value that a command was refused.
    fn refused(c: &nv::AdminCmd) {
        static SAID: spin::Mutex<alloc::vec::Vec<(u8, u8)>> = spin::Mutex::new(alloc::vec::Vec::new());
        let key = (c.opcode, c.cdw10 as u8);
        let mut said = SAID.lock();
        if said.len() < 64 && !said.contains(&key) {
            said.push(key);
            crate::kprintln!(
                "[blockdev] NVMe {} (opcode {:#x}, cdw10 {:#x}) refused: only Identify, the health logs and Get Features pass (diagnostics D2 allow list)",
                nv::name(c),
                c.opcode,
                c.cdw10
            );
        }
    }

    /// One NVMe ioctl on disk `disk` (`part` 0: the whole namespace; `ctrl`: through the
    /// controller's device).
    pub fn ioctl_on(disk: usize, part: u32, ctrl: bool, cmd: u64, arg: u64) -> i64 {
        let Some(d) = blockdev::disk(disk) else { return ENXIO };
        let Some(f) = d.nvme else { return ENOTTY };
        match cmd {
            nv::NVME_IOCTL_ID if ctrl => ENOTTY,
            nv::NVME_IOCTL_ID => f.nsid as i64,
            nv::NVME_IOCTL_ADMIN_CMD | nv::NVME_IOCTL_ADMIN64_CMD => {
                if !admin() {
                    return EPERM;
                }
                if part != 0 {
                    return ENOTTY;
                }
                let wide = cmd == nv::NVME_IOCTL_ADMIN64_CMD;
                let raw = match copy_in(arg, nv::passthru_len(wide)) {
                    Ok(r) => r,
                    Err(e) => return e,
                };
                let p = match nv::parse_passthru(&raw, wide) {
                    Ok(p) => p,
                    Err(e) => return e,
                };
                let mut buf = alloc::vec![0u8; p.data_len as usize];
                let (out, n, status) = match blockdev::nvme_admin(disk, &p.cmd, &mut buf) {
                    Ok((out, n)) => (out, n, 0i64),
                    Err((EPERM, _)) => {
                        refused(&p.cmd);
                        return EPERM;
                    }
                    Err((EIO, Some(out))) => (out, 0, out.status as i64),
                    Err((e, _)) => return e,
                };
                if n > 0 {
                    if let Err(e) = copy_out(p.addr, &buf[..n]) {
                        return e;
                    }
                }
                let at = arg + nv::result_offset(wide) as u64;
                let r = if wide { copy_out(at, &(out.result as u64).to_le_bytes()) } else { copy_out(at, &out.result.to_le_bytes()) };
                if let Err(e) = r {
                    return e;
                }
                status
            }
            _ => EPERM,
        }
    }

    /// One NVMe ioctl on a namespace's block device.
    pub fn ioctl(disk: usize, part: u32, cmd: u64, arg: u64) -> i64 {
        ioctl_on(disk, part, false, cmd, arg)
    }

    /// `/dev/nvme0`: the controller's character device (its first namespace's disk carries
    /// the commands; admin commands are the controller's).
    pub struct NvmeCtrl {
        disk: usize,
        nonblock: core::sync::atomic::AtomicBool,
    }

    /// Opens controller `minor` (only controller 0 exists).
    pub fn open(minor: u64, flags: u32) -> Result<Arc<dyn CharDevice>, i64> {
        if minor != 0 {
            return Err(ENXIO);
        }
        let disk = blockdev::by_ordinal(true, 0).ok_or(ENXIO)?;
        Ok(Arc::new(NvmeCtrl { disk, nonblock: core::sync::atomic::AtomicBool::new(flags & 0o4000 != 0) }))
    }

    impl CharDevice for NvmeCtrl {
        fn read(&self, _buf: &mut [u8]) -> i64 {
            -22
        }
        fn ioctl(&self, cmd: u64, arg: u64) -> i64 {
            if nv::claims(cmd) {
                ioctl_on(self.disk, 0, true, cmd, arg)
            } else {
                ENOTTY
            }
        }
        fn poll_events(&self) -> u32 {
            0
        }
        fn add_wait_queues(&self, _waits: &mut WaitSet) {}
        fn rdev(&self) -> u64 {
            makedev(super::NVME_CHR_MAJOR, 0)
        }
        fn path(&self) -> String {
            String::from("/dev/nvme0")
        }
        fn set_nonblock(&self, on: bool) {
            self.nonblock.store(on, core::sync::atomic::Ordering::Relaxed);
        }
        fn nonblock(&self) -> bool {
            self.nonblock.load(core::sync::atomic::Ordering::Relaxed)
        }
        fn stat(&self) -> LinuxStat {
            let mut st = LinuxStat::default();
            st.st_dev = 6;
            st.st_ino = self.rdev() | 0x2_0000_0000;
            st.st_mode = 0o020600;
            st.st_nlink = 1;
            st.st_rdev = self.rdev();
            st.st_blksize = 4096;
            st
        }
    }
}
// wave15 GE end

// wave15 GD begin: the disk health tools' ioctls (diagnostics stick D1)
/// `SG_IO` (SCSI commands: ATA PASS-THROUGH (12/16) sent to the disk, INQUIRY, READ
/// CAPACITY, TEST UNIT READY, REQUEST SENSE answered here), `HDIO_DRIVE_CMD`,
/// `HDIO_DRIVE_TASK`, `HDIO_GET_IDENTITY`, `SG_GET_VERSION_NUM`, `SCSI_IOCTL_GET_IDLUN` and
/// `SCSI_IOCTL_GET_BUS_NUMBER`, on whole disks.
///
/// ATA commands need `CAP_SYS_RAWIO` (`EPERM` without it) and pass the allow list of
/// [`crate::fs::atacmd::allowed`] (read-only and status commands; `EPERM` for others, said
/// in the kernel log), here and again in the disk driver.
mod diag {
    use alloc::vec::Vec;

    use super::{copy_in, copy_out, ENOTTY};
    use crate::fs::atacmd::{self as ata, SgResult, CHECK_CONDITION};
    use crate::fs::blockdev;

    const EPERM: i64 = -1;
    const EIO: i64 = -5;
    const EINVAL: i64 = -22;
    const EOPNOTSUPP: i64 = -95;

    /// Whether `cmd` is one of these ioctls.
    pub fn claims(cmd: u64) -> bool {
        matches!(cmd, ata::SG_IO | ata::SG_GET_VERSION_NUM | ata::HDIO_DRIVE_CMD | ata::HDIO_DRIVE_TASK | ata::HDIO_GET_IDENTITY | ata::SCSI_IOCTL_GET_IDLUN | ata::SCSI_IOCTL_GET_BUS_NUMBER)
    }

    /// Whether the caller has `CAP_SYS_RAWIO` in the first user namespace (capabilities
    /// held only inside a user namespace do not reach hardware).
    pub fn rawio() -> bool {
        crate::task::with_current_task_mut(|t| t.caps.effective & (1u64 << 17) != 0 && !t.caps.in_userns).unwrap_or(false)
    }

    /// Says once per command code that a command was refused (the tool's own message may
    /// be vague).
    fn refused(disk: usize, tf: &ata::TaskFile) {
        static SAID: spin::Mutex<Vec<(u8, u8)>> = spin::Mutex::new(Vec::new());
        let key = (tf.command, tf.feature as u8);
        let mut said = SAID.lock();
        if said.len() < 64 && !said.contains(&key) {
            said.push(key);
            crate::kprintln!(
                "[blockdev] disk {}: {} (command {:#x}, feature {:#x}) refused: only read-only and status commands pass (diagnostics D1 allow list)",
                disk,
                ata::name(tf),
                tf.command,
                tf.feature
            );
        }
    }

    /// One ATA command through `blockdev`, refusals said.
    fn run(disk: usize, tf: &ata::TaskFile, data: &mut [u8]) -> Result<(ata::TaskOut, usize), (i64, Option<ata::TaskOut>)> {
        let r = blockdev::ata_command(disk, tf, data);
        if let Err((EPERM, _)) = r {
            refused(disk, tf);
        }
        r
    }

    /// The facts the SCSI emulation shows for disk `disk`.
    fn facts(disk: usize) -> ata::DiskFacts {
        let d = blockdev::disk(disk);
        ata::DiskFacts {
            model: d.as_ref().map_or_else(alloc::string::String::new, |d| d.model.clone()),
            serial: alloc::format!("HYDRA{}", disk),
            revision: alloc::string::String::new(),
            bytes: d.as_ref().map_or(0, |d| d.bytes),
            sector_size: d.as_ref().map_or(512, |d| d.sector_size),
            removable: d.as_ref().map_or(false, |d| d.removable),
            ata: d.as_ref().map_or(false, |d| d.endpoint == crate::ipc::protocol::ENDPOINT_BLOCK_DEV),
        }
    }

    /// `write`: the file was opened for writing (the SCSI commands that change the disk's
    /// state need it, or `CAP_SYS_RAWIO`, as Linux's `blk_verify_command`).
    pub fn ioctl(disk: usize, part: u32, write: bool, cmd: u64, arg: u64) -> i64 {
        match cmd {
            ata::SG_GET_VERSION_NUM => copy_out(arg, &ata::SG_VERSION.to_le_bytes()).map_or_else(|e| e, |_| 0),
            // dev_id = id | lun << 8 | channel << 16 | host << 24; host_unique_id
            ata::SCSI_IOCTL_GET_IDLUN => {
                let mut v = [0u8; 8];
                v[0..4].copy_from_slice(&(((disk as u32) & 0xFF) << 24).to_le_bytes());
                v[4..8].copy_from_slice(&(disk as u32).to_le_bytes());
                copy_out(arg, &v).map_or_else(|e| e, |_| 0)
            }
            ata::SCSI_IOCTL_GET_BUS_NUMBER => copy_out(arg, &(disk as u32).to_le_bytes()).map_or_else(|e| e, |_| 0),
            // (partitions: as Linux, these are the whole disk's)
            _ if part != 0 => ENOTTY,
            ata::SG_IO => sg_io(disk, write, arg),
            ata::HDIO_GET_IDENTITY => {
                let tf = ata::TaskFile { command: ata::op::IDENTIFY, ..Default::default() };
                let mut id = [0u8; 512];
                match run(disk, &tf, &mut id) {
                    Ok(_) => copy_out(arg, &id).map_or_else(|e| e, |_| 0),
                    Err((EOPNOTSUPP, _)) => ENOTTY,
                    Err((e, _)) => e,
                }
            }
            ata::HDIO_DRIVE_CMD => {
                // (a null argument asks whether the ioctl exists)
                if arg == 0 {
                    return 0;
                }
                if !rawio() {
                    return EPERM;
                }
                let Ok(a) = copy_in(arg, 4) else { return -14 };
                let (tf, bytes) = ata::drive_cmd([a[0], a[1], a[2], a[3]]);
                let mut buf = alloc::vec![0u8; bytes];
                match run(disk, &tf, &mut buf) {
                    Ok((out, n)) => {
                        if let Err(e) = copy_out(arg, &ata::drive_cmd_reply(&out)) {
                            return e;
                        }
                        if n > 0 {
                            if let Err(e) = copy_out(arg + 4, &buf[..n]) {
                                return e;
                            }
                        }
                        0
                    }
                    Err((e, Some(out))) => {
                        let _ = copy_out(arg, &ata::drive_cmd_reply(&out));
                        e
                    }
                    Err((e, None)) => e,
                }
            }
            ata::HDIO_DRIVE_TASK => {
                if !rawio() {
                    return EPERM;
                }
                let Ok(a) = copy_in(arg, 7) else { return -14 };
                let tf = ata::drive_task([a[0], a[1], a[2], a[3], a[4], a[5], a[6]]);
                // (non-data commands only)
                if ata::allowed(&tf).map_or(false, |n| n != 0) {
                    return EINVAL;
                }
                match run(disk, &tf, &mut []) {
                    Ok((out, _)) => copy_out(arg, &ata::drive_task_reply(&out)).map_or_else(|e| e, |_| 0),
                    Err((e, Some(out))) => {
                        let _ = copy_out(arg, &ata::drive_task_reply(&out));
                        e
                    }
                    Err((e, None)) => e,
                }
            }
            _ => ENOTTY,
        }
    }

    /// `SG_IO` with a version 3 header.
    /// w23-u: an eject (START STOP UNIT with LoEj, `CDROMEJECT`) of disk `disk`: a USB disk
    /// (not the pool's) is powered off (`blockdev::eject`); other disks only answer.
    pub fn eject(disk: usize) -> i64 {
        if !blockdev::disk(disk).is_some_and(|d| d.endpoint == crate::ipc::protocol::ENDPOINT_USB_DISK && d.pool.is_none()) {
            return 0;
        }
        let r = blockdev::queued_io(|| blockdev::eject(disk));
        crate::kprintln!("[blockdev] disk {}: ejected: {}", disk, if r.is_ok() { "powered off" } else { "failed" });
        super::super::devices::usb_rescan_soon();
        r.map_or(EIO, |_| 0)
    }

    fn sg_io(disk: usize, write: bool, arg: u64) -> i64 {
        let Ok(raw) = copy_in(arg, ata::SG_HDR_LEN) else { return -14 };
        let h = match ata::parse_sg_hdr(&raw) {
            Ok(h) => h,
            Err(e) => return e,
        };
        let Ok(cdb) = copy_in(h.cmdp, h.cmd_len as usize) else { return -14 };
        let wants_data = matches!(h.dxfer_direction, ata::SG_DXFER_FROM_DEV | ata::SG_DXFER_TO_FROM_DEV) && h.dxferp != 0;
        let room = if wants_data { (h.dxfer_len as usize).min(ata::DATA_MAX) } else { 0 };
        let mut res = SgResult::default();
        let mut sense: Vec<u8> = Vec::new();
        let mut data: Vec<u8> = Vec::new();
        let t0 = crate::arch::pit::now_ns();
        match cdb[0] {
            ata::ATA_16 | ata::ATA_12 => {
                if !rawio() {
                    return EPERM;
                }
                match ata::parse_sat(&cdb) {
                    Err(e) => sense = ata::sense_of(e).to_vec(),
                    // (wave15 GD review) the CDB's transfer length must fit the caller's buffer
                    Ok(req) if ata::sat_cdb_bytes(&cdb, &req.tf).is_some_and(|n| n > room) => {
                        sense = ata::sense_of(ata::SatErr::InvalidField).to_vec()
                    }
                    Ok(req) => {
                        let mut buf = alloc::vec![0u8; room];
                        match run(disk, &req.tf, &mut buf) {
                            Ok((out, n)) => {
                                buf.truncate(n);
                                data = buf;
                                if req.ck_cond {
                                    sense = ata::sense_ata(&out, req.tf.ext, false).to_vec();
                                }
                            }
                            Err((EIO, Some(out))) => sense = ata::sense_ata(&out, req.tf.ext, true).to_vec(),
                            Err((EPERM, _)) => return EPERM,
                            Err((EINVAL, _)) => sense = ata::sense_of(ata::SatErr::InvalidField).to_vec(),
                            // a USB disk: its driver does not pass ATA commands through yet
                            Err((EOPNOTSUPP, _)) => sense = ata::sense_of(ata::SatErr::InvalidOpcode).to_vec(),
                            Err((e, _)) => return e,
                        }
                    }
                }
            }
            // w23-u: what `eject` (udisks2's Eject: Solid's eject of a removable stick) and
            // udisks2's PowerOff send: PREVENT ALLOW MEDIUM REMOVAL accepted; SYNCHRONIZE
            // CACHE empties the disk's cache; START STOP UNIT with LoEj and Start clear on a
            // USB disk powers it off (`blockdev::eject`: the stick leaves as if unplugged),
            // any other START STOP UNIT is accepted as it is
            // (review 1: the eject and the cache flush only through a file opened for writing, or
            // with CAP_SYS_RAWIO, as Linux)
            0x35 | 0x1B if !write && !rawio() => return EPERM,
            0x1E => {}
            // (review 2: a disk powered off already has nothing to write: done, as its
            // cache was flushed before it was stopped)
            0x35 if blockdev::powered_off(disk) => {}
            0x35 => {
                if blockdev::queued_io(|| blockdev::flush(disk)).is_err() {
                    return EIO;
                }
            }
            0x1B if cdb.len() >= 6 && cdb[4] & 0x03 == 0x02 => {
                let r = eject(disk);
                if r != 0 {
                    return r;
                }
            }
            0x1B => {}
            _ => match ata::scsi_emulated(&cdb, &facts(disk)) {
                Ok(mut v) => {
                    v.truncate(ata::alloc_len(&cdb).min(room));
                    data = v;
                }
                Err(e) => sense = ata::sense_of(e).to_vec(),
            },
        }
        if !data.is_empty() {
            if let Err(e) = copy_out(h.dxferp, &data) {
                return e;
            }
        }
        if !sense.is_empty() {
            res.status = CHECK_CONDITION;
            let n = sense.len().min(h.mx_sb_len as usize);
            if n > 0 && h.sbp != 0 {
                if let Err(e) = copy_out(h.sbp, &sense[..n]) {
                    return e;
                }
                res.sb_len_wr = n as u8;
            }
        }
        res.resid = if wants_data { (h.dxfer_len as usize).saturating_sub(data.len()) as i32 } else { 0 };
        res.duration_ms = ((crate::arch::pit::now_ns() - t0) / 1_000_000) as u32;
        copy_out(arg + 64, &res.to_bytes()).map_or_else(|e| e, |_| 0)
    }
}
// wave15 GD end
