//! `blockdev.rs`: `/dev/sdX` and `/dev/sdXN` as device files over the fake disks
//! (`fake::DISKS`): open, read/write/seek at the partition's place, the block ioctls,
//! permissions, and the device tree rewritten after partition changes.

mod common;

use hydra_hosttests_t28::compat::linux::blockdev::{self, rdev, SD_MAJOR};
use hydra_hosttests_t28::compat::linux::chardev::{makedev, CharDevice};
use hydra_hosttests_t28::fake::{self, Partition};
use std::sync::Arc;

const EBADF: i64 = -9;
const ENXIO: i64 = -6;
const EINVAL: i64 = -22;
const EACCES: i64 = -13;
const EFAULT: i64 = -14;
const ENOTTY: i64 = -25;
const CAP_SYS_ADMIN: u64 = 1 << 21;
const MIB: u64 = 1 << 20;

/// A 4 MiB disk `sda` whose partition 1 is at 1 MiB, 2 MiB long.
fn disk() -> usize {
    let i = fake::add_disk("sda", 4 * MIB);
    fake::with_disk(i, |d| {
        d.disk.parts.push(Partition { number: 1, start: MIB, len: 2 * MIB, entry: None });
        d.disk.model = "QEMU HARDDISK".into();
    });
    i
}

fn open(disk: usize, part: u32, flags: u32) -> Arc<dyn CharDevice> {
    blockdev::open(rdev(disk, part), flags).expect("ours").expect("opens")
}

fn p<T>(v: &mut [T]) -> u64 {
    v.as_mut_ptr() as u64
}

#[test]
fn device_numbers() {
    assert_eq!(rdev(0, 0), makedev(SD_MAJOR, 0));
    assert_eq!(rdev(1, 2), makedev(8, 18));
    assert_eq!(rdev(16, 1), makedev(8, 257));
}

#[test]
fn open_finds_disks_and_partitions() {
    let d = disk();
    // Another major: not ours
    assert!(blockdev::open(makedev(9, 0), 0).is_none());
    // No such disk or partition
    assert_eq!(blockdev::open(rdev(5, 0), 0).unwrap().err(), Some(ENXIO));
    assert_eq!(blockdev::open(rdev(d, 2), 0).unwrap().err(), Some(ENXIO));
    let whole = open(d, 0, 0o4000);
    assert!(whole.nonblock());
    whole.set_nonblock(false);
    assert!(!whole.nonblock());
    assert_eq!(whole.path(), "/dev/sda");
    assert_eq!(open(d, 1, 0).path(), "/dev/sda1");
    assert_eq!(whole.rdev(), makedev(8, 0));
    assert_eq!(whole.poll_events(), 0x5);
    let mut ws = hydra_hosttests_t28::task::wait::WaitSet::new();
    whole.add_wait_queues(&mut ws);
    assert!(ws.queues.is_empty());
    let st = open(d, 1, 0).stat();
    assert_eq!(st.st_mode, 0o060660);
    assert_eq!(st.st_rdev, makedev(8, 1));
    assert_eq!(st.st_ino, makedev(8, 1) | 0x2_0000_0000);
    assert_eq!((st.st_dev, st.st_gid, st.st_nlink, st.st_blksize), (6, 6, 1, 4096));
}

#[test]
fn partition_reads_and_writes_are_offset() {
    let d = disk();
    fake::with_disk(d, |fd| {
        fd.data[MIB as usize..MIB as usize + 4].copy_from_slice(b"PART");
        fd.data[0..4].copy_from_slice(b"DISK");
    });
    let part = open(d, 1, 2); // O_RDWR
    let mut b = [0u8; 4];
    assert_eq!(part.read(&mut b), 4);
    assert_eq!(&b, b"PART");
    // The position moved: the next read continues
    assert_eq!(part.read(&mut b), 4);
    assert_eq!(b, [0; 4]);
    assert_eq!(part.seek(0, 0), Some(0));
    assert_eq!(part.write(b"new!"), 4);
    assert_eq!(fake::with_disk(d, |fd| fd.data[MIB as usize..MIB as usize + 4].to_vec()), b"new!");
    // pread past the end: 0; empty buffers: 0
    assert_eq!(part.pread(&mut b, 2 * MIB), Some(0));
    assert_eq!(part.pread(&mut [], 0), Some(0));
    // A read at the end is cut short
    let mut big = vec![0u8; 8192];
    assert_eq!(part.pread(&mut big, 2 * MIB - 100), Some(100));
    // Writes past the end: ENOSPC; at the end cut short; empty: 0
    assert_eq!(part.pwrite(b"x", 2 * MIB), Some(-28));
    assert_eq!(part.pwrite(&big, 2 * MIB - 10), Some(10));
    assert_eq!(part.pwrite(&[], 0), Some(0));
    // The whole disk sees the start
    let whole = open(d, 0, 0);
    assert_eq!(whole.pread(&mut b, 0), Some(4));
    assert_eq!(&b, b"DISK");
}

#[test]
fn access_modes_are_enforced() {
    let d = disk();
    let ro = open(d, 0, 0); // O_RDONLY
    assert_eq!(ro.write(b"x"), EBADF);
    assert_eq!(ro.pwrite(b"x", 0), Some(EBADF));
    let wo = open(d, 0, 1); // O_WRONLY
    let mut b = [0u8; 1];
    assert_eq!(wo.read(&mut b), EBADF);
    assert_eq!(wo.pread(&mut b, 0), Some(EBADF));
    // BLKDISCARD needs write access
    let mut range = [0u64, 512];
    assert_eq!(ro.ioctl(0x1277, p(&mut range)), EBADF);
}

#[test]
fn disk_errors_pass_through() {
    let d = disk();
    let f = open(d, 0, 2);
    fake::with_disk(d, |fd| fd.fail = Some(-5));
    let mut b = [0u8; 4];
    assert_eq!(f.read(&mut b), -5);
    assert_eq!(f.write(b"abcd"), -5);
    assert_eq!(f.fsync(), Some(-5));
    assert_eq!(f.ioctl(0x1261, 0), -5);
    let mut range = [0u64, 512];
    assert_eq!(f.ioctl(0x127F, p(&mut range)), -5);
    // Position unchanged by failures
    assert_eq!(f.seek(0, 1), Some(0));
}

#[test]
fn seek_whences() {
    let d = disk();
    let f = open(d, 1, 0);
    assert_eq!(f.seek(100, 0), Some(100));
    assert_eq!(f.seek(50, 1), Some(150));
    assert_eq!(f.seek(-10, 2), Some((2 * MIB - 10) as i64));
    assert_eq!(f.seek(-1, 0), Some(EINVAL));
    assert_eq!(f.seek(0, 9), Some(EINVAL));
    // SEEK_DATA: all data; SEEK_HOLE: the end
    assert_eq!(f.seek(4096, 3), Some(4096));
    assert_eq!(f.seek(-1, 3), Some(ENXIO));
    assert_eq!(f.seek(2 * MIB as i64, 3), Some(ENXIO));
    assert_eq!(f.seek(4096, 4), Some(2 * MIB as i64));
    assert_eq!(f.seek(0, 1), Some(2 * MIB as i64));
    assert_eq!(f.seek(-5, 4), Some(ENXIO));
    assert_eq!(f.seek(2 * MIB as i64, 4), Some(ENXIO));
}

#[test]
fn size_and_geometry_ioctls() {
    let d = disk();
    fake::with_disk(d, |fd| fd.disk.sector_size = 4096);
    let f = open(d, 1, 0);
    let mut v = [0u64; 2];
    assert_eq!(f.ioctl(0x8008_1272, p(&mut v)), 0);
    assert_eq!(v[0], 2 * MIB);
    assert_eq!(f.ioctl(0x1260, p(&mut v)), 0);
    assert_eq!(v[0], 2 * MIB / 512);
    let mut u = [0u32; 2];
    for (cmd, want) in [(0x1268, 4096), (0x127B, 4096), (0x1278, 4096), (0x8008_1270, 4096), (0x1279, 0), (0x127A, 0), (0x125E, 0), (0x127C, 0), (0x8004_1284, 0), (0x8004_1285, 0)] {
        u[0] = 0xdead;
        assert_eq!(f.ioctl(cmd, p(&mut u)), 0, "cmd {cmd:#x}");
        assert_eq!(u[0], want, "cmd {cmd:#x}");
    }
    let mut s = [0xFFFFu16];
    assert_eq!(f.ioctl(0x127E, p(&mut s)), 0);
    assert_eq!(s[0], 0);
    assert_eq!(f.ioctl(0x8008_1280, p(&mut v)), 0);
    assert_eq!(v[0], d as u64 + 1);
    assert_eq!(f.ioctl(0x1263, p(&mut v)), 0);
    assert_eq!(v[0], 256);
    assert_eq!(f.ioctl(0x1262, 0), 0);
    assert_eq!(f.ioctl(0x125D, 0), 0);
    // HDIO_GETGEO: 255 heads, 63 sectors, start in sectors
    let mut g = [0u8; 16];
    assert_eq!(f.ioctl(0x0301, p(&mut g)), 0);
    assert_eq!((g[0], g[1]), (255, 63));
    assert_eq!(u16::from_le_bytes([g[2], g[3]]), (2 * MIB / 512 / (255 * 63)) as u16);
    assert_eq!(u64::from_le_bytes(g[8..16].try_into().unwrap()), MIB / 512);
    // Small sector size: physical size at least 4096
    fake::with_disk(d, |fd| fd.disk.sector_size = 512);
    assert_eq!(f.ioctl(0x1268, p(&mut u)), 0);
    assert_eq!(u[0], 512);
    assert_eq!(f.ioctl(0x127B, p(&mut u)), 0);
    assert_eq!(u[0], 4096);
    // Faults and unknown requests
    assert_eq!(f.ioctl(0x8008_1272, fake::BAD_PTR), EFAULT);
    assert_eq!(f.ioctl(0x1268, 0), EFAULT);
    assert_eq!(f.ioctl(0x127E, 0), EFAULT);
    assert_eq!(f.ioctl(0x0301, 0), EFAULT);
    assert_eq!(f.ioctl(0x4242, 0), ENOTTY);
}

#[test]
fn flush_and_fsync() {
    let d = disk();
    let f = open(d, 0, 0);
    fake::DISK_OPS.with_borrow_mut(|v| v.clear());
    assert_eq!(f.ioctl(0x1261, 0), 0);
    assert_eq!(f.fsync(), Some(0));
    assert_eq!(fake::DISK_OPS.with_borrow(|v| v.clone()), vec![format!("flush {d}"), format!("flush {d}")]);
}

#[test]
fn discard_and_zeroout_write_zeros() {
    let d = disk();
    fake::with_disk(d, |fd| fd.data[MIB as usize..MIB as usize + 2048].fill(0xEE));
    let f = open(d, 1, 2);
    let mut range = [512u64, 1024];
    assert_eq!(f.ioctl(0x127F, p(&mut range)), 0);
    let data = fake::with_disk(d, |fd| fd.data[MIB as usize..MIB as usize + 2048].to_vec());
    assert!(data[..512].iter().all(|&b| b == 0xEE));
    assert!(data[512..1536].iter().all(|&b| b == 0));
    assert!(data[1536..].iter().all(|&b| b == 0xEE));
    // Unaligned, past the end, overflowing, faulting
    for r in [[1u64, 512], [0, 100], [2 * MIB, 512], [u64::MAX - 511, 1024]] {
        let mut r = r;
        assert_eq!(f.ioctl(0x1277, p(&mut r)), EINVAL, "{r:?}");
    }
    assert_eq!(f.ioctl(0x127D, fake::BAD_PTR), EFAULT);
}

#[test]
fn rereading_the_partition_table() {
    let d = disk();
    let f = open(d, 0, 0);
    // Needs CAP_SYS_ADMIN, and the whole disk
    fake::CAPS.set(Some(0));
    assert_eq!(f.ioctl(0x125F, 0), EACCES);
    fake::CAPS.set(None);
    assert_eq!(f.ioctl(0x125F, 0), EACCES);
    fake::CAPS.set(Some(CAP_SYS_ADMIN));
    assert_eq!(open(d, 1, 0).ioctl(0x125F, 0), EINVAL);
    fake::DISK_OPS.with_borrow_mut(|v| v.clear());
    assert_eq!(f.ioctl(0x125F, 0), 0);
    assert_eq!(fake::DISK_OPS.with_borrow(|v| v.clone()), vec![format!("reread {d}")]);
    fake::with_disk(d, |fd| fd.fail = Some(-16));
    assert_eq!(f.ioctl(0x125F, 0), -16);
    fake::with_disk(d, |fd| fd.fail = None);
    // w21-u (review 1, L1): not while a mapped device reads one of its partitions (EBUSY,
    // the disk not asked), asked under the partition guard
    {
        use hydra_hosttests_t28::compat::linux::{blockdev::rdev, dm};
        dm::HELD.lock().push(rdev(d, 3));
        fake::DISK_OPS.with_borrow_mut(|v| v.clear());
        let taken = dm::GUARD_TAKEN.load(core::sync::atomic::Ordering::Relaxed);
        assert_eq!(f.ioctl(0x125F, 0), -16);
        assert!(fake::DISK_OPS.with_borrow(|v| v.is_empty()));
        assert!(dm::GUARD_TAKEN.load(core::sync::atomic::Ordering::Relaxed) > taken);
        assert_eq!(dm::ASKED_UNGUARDED.load(core::sync::atomic::Ordering::Relaxed), 0);
        dm::HELD.lock().retain(|&r| r != rdev(d, 3));
        assert_eq!(f.ioctl(0x125F, 0), 0);
    }
    // wave15 GD: CAP_SYS_ADMIN held only inside a user namespace is not enough
    fake::IN_USERNS.set(true);
    assert_eq!(f.ioctl(0x125F, 0), EACCES);
    fake::IN_USERNS.set(false);
    fake::CAPS.set(Some(0));
}

// wave15 GD: ATA pass-through needs CAP_SYS_RAWIO outside user namespaces
#[test]
fn ata_pass_through_needs_rawio_outside_user_namespaces() {
    const CAP_SYS_RAWIO: u64 = 1 << 17;
    const HDIO_DRIVE_CMD: u64 = 0x031F;
    let d = disk();
    let f = open(d, 0, 0);
    // IDENTIFY (0xEC), one sector
    let mut buf = vec![0u8; 4 + 512];
    buf[..4].copy_from_slice(&[0xEC, 0, 0, 1]);
    fake::CAPS.set(Some(0));
    assert_eq!(f.ioctl(HDIO_DRIVE_CMD, p(&mut buf)), -1);
    fake::CAPS.set(Some(CAP_SYS_RAWIO));
    fake::IN_USERNS.set(true);
    assert_eq!(f.ioctl(HDIO_DRIVE_CMD, p(&mut buf)), -1);
    fake::IN_USERNS.set(false);
    // with the capability the command reaches the disk layer (none on the host: EOPNOTSUPP)
    assert_ne!(f.ioctl(HDIO_DRIVE_CMD, p(&mut buf)), -1);
    fake::CAPS.set(Some(0));
}

#[test]
fn blkpg_adds_and_removes_partitions() {
    let d = disk();
    let f = open(d, 0, 2);
    // struct blkpg_partition { start, length, pno, devname[64], volname[64] }
    let mut part = vec![0u8; 20 + 128];
    part[0..8].copy_from_slice(&(3 * MIB as i64).to_le_bytes());
    part[8..16].copy_from_slice(&(MIB as i64).to_le_bytes());
    part[16..20].copy_from_slice(&2i32.to_le_bytes());
    let mut arg = [0u8; 24];
    arg[0..4].copy_from_slice(&1u32.to_le_bytes()); // BLKPG_ADD_PARTITION
    arg[16..24].copy_from_slice(&(part.as_mut_ptr() as u64).to_le_bytes());

    fake::CAPS.set(Some(0));
    assert_eq!(f.ioctl(0x1269, p(&mut arg)), EACCES);
    fake::CAPS.set(Some(CAP_SYS_ADMIN));
    assert_eq!(open(d, 1, 0).ioctl(0x1269, p(&mut arg)), EINVAL);
    fake::DISK_OPS.with_borrow_mut(|v| v.clear());
    assert_eq!(f.ioctl(0x1269, p(&mut arg)), 0);
    assert_eq!(fake::DISK_OPS.with_borrow(|v| v.clone()), vec![format!("blkpg {d} 1 2 {} {}", 3 * MIB, MIB)]);
    // Bad arguments: negative start, negative length, partition 0
    for (off, bytes) in [(0usize, (-1i64).to_le_bytes().to_vec()), (8, (-1i64).to_le_bytes().to_vec()), (16, 0i32.to_le_bytes().to_vec())] {
        let mut bad = part.clone();
        bad[off..off + bytes.len()].copy_from_slice(&bytes);
        let mut a = arg;
        a[16..24].copy_from_slice(&(bad.as_mut_ptr() as u64).to_le_bytes());
        assert_eq!(f.ioctl(0x1269, p(&mut a)), EINVAL);
    }
    // Faults on the argument and on the partition record
    assert_eq!(f.ioctl(0x1269, fake::BAD_PTR), EFAULT);
    let mut a = arg;
    a[16..24].copy_from_slice(&fake::BAD_PTR.to_le_bytes());
    assert_eq!(f.ioctl(0x1269, p(&mut a)), EFAULT);
    // The disk refuses
    fake::with_disk(d, |fd| fd.fail = Some(-16));
    assert_eq!(f.ioctl(0x1269, p(&mut arg)), -16);
    fake::with_disk(d, |fd| fd.fail = None);
    // w20-k (review 1): a partition a mapped device reads is not deleted or resized (EBUSY,
    // before the disk is asked); adding is not refused
    use hydra_hosttests_t28::compat::linux::{blockdev::rdev, dm};
    dm::HELD.lock().push(rdev(d, 2));
    fake::DISK_OPS.with_borrow_mut(|v| v.clear());
    for op in [2u32, 3] {
        let mut a = arg;
        a[0..4].copy_from_slice(&op.to_le_bytes());
        assert_eq!(f.ioctl(0x1269, p(&mut a)), -16);
    }
    assert!(fake::DISK_OPS.with_borrow(|v| v.is_empty()));
    dm::HELD.lock().retain(|&r| r != rdev(d, 2));
    let mut a = arg;
    a[0..4].copy_from_slice(&2u32.to_le_bytes());
    let taken = dm::GUARD_TAKEN.load(core::sync::atomic::Ordering::Relaxed);
    assert_eq!(f.ioctl(0x1269, p(&mut a)), 0);
    // w21-u (20-K review LOW 1): the check and the change happen under the partition guard
    // (a table load re-checks its devices under it), and the guard is let go afterwards
    assert_eq!(dm::GUARD_TAKEN.load(core::sync::atomic::Ordering::Relaxed), taken + 1);
    assert_eq!(dm::ASKED_UNGUARDED.load(core::sync::atomic::Ordering::Relaxed), 0);
    assert!(dm::GUARD.try_lock().is_some());
    fake::CAPS.set(Some(0));
}

/// After a write, closing the last descriptor rewrites the block device records in the
/// Linux root (`devices::refresh_block_tree`), as udev's watch rule does on Linux.
#[test]
fn closing_a_written_device_rewrites_the_udev_records() {
    let _g = common::serial(); // devices' LINUX_ROOT is global
    let root = fake::fs_mkdir_p("/linux");
    assert!(root > 0);
    let d = disk();
    hydra_hosttests_t28::compat::linux::devices::populate("/linux").expect("populate");
    // A FAT32 file system appears on partition 1
    let f = open(d, 1, 2);
    let mut boot = vec![0u8; 512];
    boot[82..87].copy_from_slice(b"FAT32");
    boot[0x43..0x47].copy_from_slice(&0x1234_ABCDu32.to_le_bytes());
    boot[0x47..0x52].copy_from_slice(b"MYSTICK    ");
    boot[510] = 0x55;
    boot[511] = 0xAA;
    assert_eq!(f.write(&boot), 512);
    let before = fake::fs_text("/linux/run/udev/data/b8:1");
    assert!(!before.contains("ID_FS_TYPE"), "{before}");
    drop(f);
    // (wave16 GM: from the change task, the close does not wait for it)
    assert!(fake::spawned("uevent-change") > 0);
    assert!(!fake::fs_text("/linux/run/udev/data/b8:1").contains("ID_FS_TYPE"));
    hydra_hosttests_t28::compat::linux::devices::run_changes();
    let after = fake::fs_text("/linux/run/udev/data/b8:1");
    assert!(after.contains("E:ID_FS_TYPE=vfat\n"), "{after}");
    assert!(after.contains("E:ID_FS_UUID=1234-ABCD\n"), "{after}");
    assert!(after.contains("E:ID_FS_LABEL=MYSTICK\n"), "{after}");
    // A read-only open that wrote nothing does not rewrite
    let n = fake::with_fs(|fs| fs.ops.get("write").copied().unwrap_or(0));
    drop(open(d, 1, 0));
    assert_eq!(fake::with_fs(|fs| fs.ops.get("write").copied().unwrap_or(0)), n);
}

// wave16 GD: /proc/partitions
#[test]
fn proc_partitions_text() {
    let t = blockdev::format_partitions(&[(8, 0, 4 * MIB, "sda".into()), (8, 1, 2 * MIB, "sda1".into()), (259, 0, 1 << 30, "nvme0n1".into())]);
    assert!(t.starts_with("major minor  #blocks  name\n\n"));
    assert!(t.contains("   8       0       4096 sda\n"));
    assert!(t.contains("   8       1       2048 sda1\n"));
    assert!(t.ends_with(" 259       0    1048576 nvme0n1\n"));
    let d = disk();
    let full = blockdev::partitions_text();
    let name = fake::with_disk(d, |x| x.disk.name.clone());
    assert!(full.contains(&format!(" {}\n", name)) && full.contains(&format!(" {}1\n", name)), "{full}");
}

// w23-u: a USB stick does not discard (Linux: queue/discard_max_bytes 0, EOPNOTSUPP), so
// mkfs.exfat goes on at once instead of zeros written over the whole stick; BLKZEROOUT still
// writes zeros (w31-s: other disks discard for real when they can, else refuse too)
#[test]
fn removable_disks_refuse_discard() {
    let d = disk();
    fake::with_disk(d, |fd| {
        fd.disk.removable = true;
        fd.data[..512].fill(0xAA);
    });
    let f = open(d, 0, 2);
    let mut range = [0u64, 512];
    assert_eq!(f.ioctl(0x1277, p(&mut range)), -95);
    assert_eq!(f.ioctl(0x127D, p(&mut range)), -95);
    assert_eq!(fake::with_disk(d, |fd| fd.data[0]), 0xAA);
    assert_eq!(f.ioctl(0x127F, p(&mut range)), 0);
    assert_eq!(fake::with_disk(d, |fd| fd.data[0]), 0);
    // w31-s: other disks without discards refuse it too (Linux), a disk with them discards
    let e = disk();
    let g = open(e, 0, 2);
    fake::with_disk(e, |fd| fd.data[..512].fill(0xAA));
    assert_eq!(g.ioctl(0x1277, p(&mut range)), -95);
    assert_eq!(fake::with_disk(e, |fd| fd.data[0]), 0xAA);
    fake::blockdev::DISCARDING.with_borrow_mut(|v| v.push(e));
    let mut r2 = [4096u64, 8192];
    assert_eq!(g.ioctl(0x1277, p(&mut r2)), 0);
    assert!(fake::DISK_OPS.with_borrow(|v| v.contains(&format!("discard {e} 4096 8192"))));
    assert_eq!(fake::with_disk(e, |fd| fd.data[4096]), 0xDD);
    assert_eq!(fake::with_disk(e, |fd| fd.data[0]), 0xAA);
    // BLKSECDISCARD: no disk has it
    assert_eq!(g.ioctl(0x127D, p(&mut r2)), -95);
    fake::blockdev::DISCARDING.with_borrow_mut(|v| v.clear());
}

// w23-u: `eject` (udisks2's Eject) sends START STOP UNIT with LoEj through SG_IO: a USB disk
// is powered off (`blockdev::eject`); a stop without LoEj, PREVENT ALLOW and other disks'
// START STOP UNIT only answer
#[test]
fn eject_through_sg_io_powers_usb_disks_off() {
    use hydra_hosttests_t28::ipc::protocol::ENDPOINT_USB_DISK;
    let sg = |f: &Arc<dyn CharDevice>, cdb: [u8; 6]| {
        let mut cdb = cdb;
        let mut h = [0u8; 88];
        h[0..4].copy_from_slice(&(b'S' as i32).to_le_bytes());
        h[4..8].copy_from_slice(&(-1i32).to_le_bytes());
        h[8] = 6;
        h[24..32].copy_from_slice(&p(&mut cdb).to_le_bytes());
        f.ioctl(0x2285, p(&mut h))
    };
    let usb = disk();
    fake::with_disk(usb, |fd| {
        fd.disk.removable = true;
        fd.disk.endpoint = ENDPOINT_USB_DISK;
        fd.disk.unit = 1;
    });
    let ata = disk();
    let f = open(usb, 0, 2);
    let g = open(ata, 0, 2);
    fake::DISK_OPS.with_borrow_mut(|v| v.clear());
    // (review 1: the eject and the cache flush not through a read-only file)
    let ro = open(usb, 0, 0);
    assert_eq!(sg(&ro, [0x1B, 0, 0, 0, 0x02, 0]), -1);
    assert_eq!(sg(&ro, [0x35, 0, 0, 0, 0, 0]), -1);
    assert_eq!(sg(&ro, [0x1E, 0, 0, 0, 0, 0]), 0);
    assert_eq!(fake::DISK_OPS.with_borrow(|v| v.clone()), Vec::<String>::new());
    assert_eq!(sg(&f, [0x1E, 0, 0, 0, 0, 0]), 0);
    assert_eq!(sg(&f, [0x1B, 0, 0, 0, 0x00, 0]), 0);
    assert_eq!(sg(&f, [0x1B, 0, 0, 0, 0x01, 0]), 0);
    assert_eq!(sg(&g, [0x1B, 0, 0, 0, 0x02, 0]), 0);
    assert_eq!(fake::DISK_OPS.with_borrow(|v| v.clone()), Vec::<String>::new());
    assert_eq!(sg(&f, [0x1B, 0, 0, 0, 0x02, 0]), 0);
    assert_eq!(fake::DISK_OPS.with_borrow(|v| v.clone()), vec![format!("eject {usb}")]);
    fake::DISK_OPS.with_borrow_mut(|v| v.clear());
    assert_eq!(sg(&g, [0x35, 0, 0, 0, 0, 0]), 0);
    assert_eq!(fake::DISK_OPS.with_borrow(|v| v.clone()), vec![format!("flush {ata}")]);
    // (review 2: SYNCHRONIZE CACHE to a disk powered off already: done, nothing sent)
    fake::DISK_OPS.with_borrow_mut(|v| v.clear());
    assert_eq!(sg(&f, [0x35, 0, 0, 0, 0, 0]), 0);
    assert_eq!(fake::DISK_OPS.with_borrow(|v| v.clone()), Vec::<String>::new());
}

// w23-u: CDROMEJECT on a USB disk powers it off too (eject's first try); not on a partition
#[test]
fn cdromeject_powers_usb_disks_off() {
    use hydra_hosttests_t28::ipc::protocol::ENDPOINT_USB_DISK;
    let usb = disk();
    fake::with_disk(usb, |fd| {
        fd.disk.removable = true;
        fd.disk.endpoint = ENDPOINT_USB_DISK;
        fd.disk.unit = 1;
    });
    fake::DISK_OPS.with_borrow_mut(|v| v.clear());
    // (review 1: not through a read-only file)
    assert_eq!(open(usb, 0, 0).ioctl(0x5309, 0), -1);
    assert_eq!(open(usb, 1, 2).ioctl(0x5309, 0), ENOTTY);
    assert_eq!(open(usb, 0, 2).ioctl(0x5309, 0), 0);
    assert_eq!(fake::DISK_OPS.with_borrow(|v| v.clone()), vec![format!("eject {usb}")]);
}
