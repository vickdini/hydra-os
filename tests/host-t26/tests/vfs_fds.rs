//! vfs.rs: descriptor calls (dup, fcntl, close_range, lseek, getdents64, statfs, fsync,
//! fstat of every kind of descriptor).
mod common;
use common::*;
use std::sync::Arc;

#[test]
fn dup_family() {
    let _e = setup();
    memfs::mkfile("/f", b"");
    let fd = open("/f", O_RDONLY | O_CLOEXEC);
    let d = sys(32, &[fd as u64]);
    assert!(d > fd);
    assert!(Arc::ptr_eq(&vnode(fd), &vnode(d)));
    assert!(!task::with_current_fds_mut(|f| f.cloexec(d as usize)));
    assert_eq!(sys(32, &[500]), EBADF);
    assert_eq!(sys(33, &[fd as u64, 40]), 40);
    assert_eq!(sys(33, &[500, 41]), EBADF);
    // dup3: same fd is EINVAL; O_CLOEXEC sets the flag
    assert_eq!(sys(292, &[fd as u64, fd as u64, 0]), EINVAL);
    assert_eq!(sys(292, &[fd as u64, 50, O_CLOEXEC]), 50);
    assert!(task::with_current_fds_mut(|f| f.cloexec(50)));
    assert_eq!(sys(292, &[500, 51, 0]), EBADF);
    // A full table
    lx::limits::NOFILE.set(1);
    assert_eq!(sys(32, &[fd as u64]), -24);
}

#[test]
fn fcntl_descriptor_flags() {
    let _e = setup();
    memfs::mkfile("/f", b"");
    let fd = open("/f", O_RDWR) as u64;
    assert_eq!(sys(72, &[fd, 1, 0]), 0); // F_GETFD
    assert_eq!(sys(72, &[fd, 2, 1]), 0); // F_SETFD
    assert_eq!(sys(72, &[fd, 1, 0]), 1);
    let d = sys(72, &[fd, 0, 10]); // F_DUPFD
    assert_eq!(d, 10);
    let d2 = sys(72, &[fd, 1030, 10]); // F_DUPFD_CLOEXEC
    assert_eq!(d2, 11);
    assert!(task::with_current_fds_mut(|f| f.cloexec(11)));
    assert_eq!(sys(72, &[fd, 0, 5000]), EINVAL);
    assert_eq!(sys(72, &[999, 1, 0]), EBADF);
    // F_GETFL / F_SETFL of a pool file
    assert_eq!(sys(72, &[fd, 3, 0]), 2);
    assert_eq!(sys(72, &[fd, 4, O_APPEND | O_NONBLOCK | O_TRUNC]), 0);
    assert_eq!(sys(72, &[fd, 3, 0]), (2 | O_APPEND | O_NONBLOCK) as i64);
    // Unknown commands are not ours
    assert_eq!(sys_opt(72, &[fd, 9999, 0]), None);
}

#[test]
fn fcntl_seals_and_server_pipes() {
    let _e = setup();
    let m = lx::memfd::MemFd::new("m");
    let fd = install(FileDescriptor::MemFd { memfd: m.clone(), flags: 2 }) as u64;
    assert_eq!(sys(72, &[fd, 1034, 0]), 0);
    assert_eq!(sys(72, &[fd, 1033, 0x8]), 0);
    assert_eq!(sys(72, &[fd, 1034, 0]), 0x8);
    assert_eq!(sys(72, &[fd, 1033, 0x1]), 0); // F_SEAL_SEAL
    assert_eq!(sys(72, &[fd, 1033, 0x2]), EPERM);
    assert_eq!(sys(72, &[fd, 1033, 0x8]), 0); // already set: fine
    memfs::mkfile("/f", b"");
    let ffd = open("/f", O_RDONLY) as u64;
    assert_eq!(sys(72, &[ffd, 1034, 0]), EINVAL);
    assert_eq!(sys(72, &[ffd, 1033, 1]), EINVAL);
    // F_GETPIPE_SZ on a linux-server pipe goes to the server
    let d: Arc<dyn lx::chardev::CharDevice> = Arc::new(lx::chardev::TestDev::server(16, Some(1)));
    let sfd = install(FileDescriptor::Device(d)) as u64;
    hydra_hosttests_t26::fake::lx::ANSWER.set(65536);
    assert_eq!(sys(72, &[sfd, 1032, 0]), 65536);
    assert_eq!(hydra_hosttests_t26::fake::lx::calls()[0], (0x6782, [sfd, 1032, 0, 0, 0, 0]));
}

#[test]
fn fcntl_record_locks_go_to_locks() {
    let _e = setup();
    memfs::mkfile("/f", b"0123456789");
    let fd = open("/f", O_RDWR) as u64;
    let fl = buf(32);
    write(fl, &[1u8, 0, 0, 0]); // F_WRLCK, SEEK_SET, start 0, len 0
    assert_eq!(sys(72, &[fd, 6, fl]), 0);
    // An OFD lock conflicts with the process's POSIX lock (another owner)
    assert_eq!(sys(72, &[fd, 37, fl]), EAGAIN);
}

// wave16 GD begin (review 16-D 8): locks on a block device are kept per device and go with
// the descriptor (two writers of /dev/sdb1 no longer both get the lock).
#[test]
fn fcntl_locks_on_devices() {
    let _e = setup();
    let rdev = lx::chardev::makedev(8, 17);
    let a: Arc<dyn lx::chardev::CharDevice> = Arc::new(lx::chardev::TestDev::new("/dev/sdb1", rdev));
    let b: Arc<dyn lx::chardev::CharDevice> = Arc::new(lx::chardev::TestDev::new("/dev/sdb1", rdev));
    let fa = install(FileDescriptor::Device(a)) as u64;
    let fb = install(FileDescriptor::Device(b)) as u64;
    let fl = buf(32);
    write(fl, &[1u8, 0, 0, 0]); // F_WRLCK, SEEK_SET, start 0, len 0
    assert_eq!(sys(72, &[fa, 37, fl]), 0); // F_OFD_SETLK
    assert_eq!(sys(72, &[fb, 37, fl]), EAGAIN);
    // Closing the holder frees the device
    task::with_current_fds_mut(|f| f.close(fa as usize)).unwrap();
    assert_eq!(sys(72, &[fb, 37, fl]), 0);
    // A device without a number is still refused as before
    let z: Arc<dyn lx::chardev::CharDevice> = Arc::new(lx::chardev::TestDev::new("/dev/x", 0));
    let fz = install(FileDescriptor::Device(z)) as u64;
    assert!(sys(72, &[fz, 37, fl]) < 0);
}

// (review 16-D N1) a read-only open of a device cannot take a write lock (EBADF, as on Linux);
// a process that ends (close_all, not close) leaves no flock or OFD lock behind
#[test]
fn device_locks_follow_access_and_go_at_exit() {
    let _e = setup();
    let rdev = lx::chardev::makedev(8, 18);
    let mut ro = lx::chardev::TestDev::new("/dev/sdb2", rdev);
    ro.access = (true, false);
    let ro: Arc<dyn lx::chardev::CharDevice> = Arc::new(ro);
    let fro = install(FileDescriptor::Device(ro)) as u64;
    let fl = buf(32);
    write(fl, &[1u8, 0, 0, 0]); // F_WRLCK
    assert_eq!(sys(72, &[fro, 37, fl]), EBADF);
    write(fl, &[0u8, 0, 0, 0]); // F_RDLCK
    assert_eq!(sys(72, &[fro, 37, fl]), 0);
    write(fl, &[2u8, 0, 0, 0]); // F_UNLCK
    assert_eq!(sys(72, &[fro, 37, fl]), 0);
    // flock LOCK_EX by one open, then the process ends
    let a: Arc<dyn lx::chardev::CharDevice> = Arc::new(lx::chardev::TestDev::new("/dev/sdb2", rdev));
    let fa = install(FileDescriptor::Device(a)) as u64;
    assert_eq!(lx::locks::flock(fa, 2 | 4), 0);
    let b: Arc<dyn lx::chardev::CharDevice> = Arc::new(lx::chardev::TestDev::new("/dev/sdb2", rdev));
    let held = b.clone();
    let fb0 = install(FileDescriptor::Device(b.clone())) as u64;
    assert_eq!(lx::locks::flock(fb0, 2 | 4), EAGAIN, "another open is refused while it lives");
    task::with_current_fds_mut(|f| f.close_all());
    // another open (a new process's) gets it now
    let fb = install(FileDescriptor::Device(held)) as u64;
    drop(b);
    assert_eq!(lx::locks::flock(fb, 2 | 4), 0);
}
// wave16 GD end

// w21-p: F_GETFL of a device gives the open's access mode where the device keeps it (a /proc
// file opened O_RDONLY: VS Code's main process stopped on O_RDWR), O_RDWR where it does not
#[test]
fn fcntl_getfl_of_devices_shows_the_access_mode() {
    let _e = setup();
    for (access, want) in [((true, false), 0), ((false, true), 1), ((true, true), 2)] {
        let mut d = lx::chardev::TestDev::new("/proc/self/status", 0);
        d.access = access;
        let d: Arc<dyn lx::chardev::CharDevice> = Arc::new(d);
        let fd = install(FileDescriptor::Device(d)) as u64;
        assert_eq!(sys(72, &[fd, 3, 0]), want, "{access:?}");
        let dup = sys(32, &[fd]) as u64;
        assert_eq!(sys(72, &[dup, 3, 0]), want, "dup of {access:?}");
        assert_eq!(sys(72, &[fd, 4, 0o4000]), 0); // F_SETFL O_NONBLOCK
        assert_eq!(sys(72, &[dup, 3, 0]), want | 0o4000);
    }
}

// w21-p: fstatfs of a /proc descriptor (lx-proc's snapshot, a device) says proc, as statfs by
// path does (systemd's proc_mounted() checks /proc/ by descriptor: "/proc/ is not mounted")
#[test]
fn fstatfs_of_proc_devices_says_proc() {
    let _e = setup();
    let b = buf(120);
    let magic_of = |name: &str| {
        let d: Arc<dyn lx::chardev::CharDevice> = Arc::new(lx::chardev::TestDev::new(name, 0));
        let fd = install(FileDescriptor::Device(d)) as u64;
        assert_eq!(sys(138, &[fd, b]), 0);
        i64::from_le_bytes(read(b, 8).try_into().unwrap())
    };
    assert_eq!(magic_of("/proc"), 0x9fa0);
    assert_eq!(magic_of("/proc/self/status"), 0x9fa0);
    assert_eq!(magic_of("/sys/class/net"), 0x6265_6572);
    // devices elsewhere and nameless objects keep the pool's figures
    assert_eq!(magic_of("/dev/null"), 0x2fc1_2fc1);
    assert_eq!(magic_of("socket:[12]"), 0x2fc1_2fc1);
}

#[test]
fn close_range_call() {
    let _e = setup();
    memfs::mkfile("/f", b"");
    let fds: Vec<i64> = (0..5).map(|_| open("/f", O_RDONLY)).collect();
    assert_eq!(sys(436, &[fds[1] as u64, fds[2] as u64, 4]), 0); // CLOEXEC
    assert!(task::with_current_fds_mut(|f| f.cloexec(fds[1] as usize) && f.cloexec(fds[2] as usize) && !f.cloexec(fds[3] as usize)));
    assert_eq!(sys(436, &[fds[3] as u64, u32::MAX as u64, 0]), 0);
    assert!(desc(fds[3]).is_none() && desc(fds[4]).is_none());
    assert!(desc(fds[2]).is_some());
    assert_eq!(sys(436, &[5, 4, 0]), EINVAL);
    assert_eq!(sys(436, &[0, 4, 1]), EINVAL);
}

#[test]
fn lseek_files_and_directories() {
    let _e = setup();
    memfs::mkfile("/f", b"0123456789");
    let fd = open("/f", O_RDONLY) as u64;
    assert_eq!(sys(8, &[fd, 4, 0]), 4);
    assert_eq!(sys(8, &[fd, 2, 1]), 6);
    assert_eq!(sys(8, &[fd, (-3i64) as u64, 2]), 7);
    assert_eq!(sys(8, &[fd, (-30i64) as u64, 0]), EINVAL);
    assert_eq!(sys(8, &[fd, 3, 3]), 3); // SEEK_DATA
    assert_eq!(sys(8, &[fd, 10, 3]), -6);
    assert_eq!(sys(8, &[fd, 3, 4]), 10); // SEEK_HOLE
    assert_eq!(sys(8, &[fd, 11, 4]), -6);
    assert_eq!(sys(8, &[fd, 0, 9]), EINVAL);
    // A directory: only rewinds and telldir cookies
    memfs::mkdir_p("/d");
    let dfd = open("/d", O_RDONLY) as u64;
    assert_eq!(sys(8, &[dfd, 5, 0]), 5);
    assert_eq!(sys(8, &[dfd, 0, 1]), 5);
    assert_eq!(sys(8, &[dfd, 1, 1]), EINVAL);
    assert_eq!(sys(8, &[dfd, 0, 2]), EINVAL);
    // A device with positions; one without; something else
    let mut dev = lx::chardev::TestDev::new("/proc/1/mem", 0);
    dev.seek_result = Some(4096);
    let d: Arc<dyn lx::chardev::CharDevice> = Arc::new(dev);
    let devfd = install(FileDescriptor::Device(d)) as u64;
    assert_eq!(sys(8, &[devfd, 4096, 0]), 4096);
    let d2: Arc<dyn lx::chardev::CharDevice> = Arc::new(lx::chardev::TestDev::new("/dev/x", 0));
    let devfd2 = install(FileDescriptor::Device(d2)) as u64;
    assert_eq!(sys_opt(8, &[devfd2, 0, 0]), None);
    // A file whose inode went away
    memfs::with(|fs| fs.inodes.remove(&vnode(fd as i64).lock().ino));
    assert_eq!(sys(8, &[fd, 0, 0]), ENOENT);
}

#[test]
fn getdents_lists_a_directory() {
    let _e = setup();
    memfs::mkdir_p("/d/sub");
    memfs::mkfile("/d/a", b"");
    memfs::mklink("/d/l", "a");
    let fd = open("/d", O_RDONLY | O_DIRECTORY);
    let names = list_dir(fd);
    assert_eq!(names, vec![".", "..", "a", "l", "sub"]);
    // Again at the end: 0
    assert_eq!(sys(217, &[fd as u64, buf(4096), 4096]), 0);
    // Rewind and read with a tiny buffer: EINVAL
    sys(8, &[fd as u64, 0, 0]);
    assert_eq!(sys(217, &[fd as u64, buf(8), 8]), EINVAL);
    // Record layout: d_ino, d_off, reclen, type
    let b = buf(4096);
    let n = sys(217, &[fd as u64, b, 4096]);
    let data = read(b, n as usize);
    let reclen = u16::from_le_bytes([data[16], data[17]]) as usize;
    assert_eq!(reclen, 24);
    assert_eq!(data[18], 4); // DT_DIR for "."
    assert_eq!(i64::from_le_bytes(data[8..16].try_into().unwrap()), 1);
    // Bad descriptors
    assert_eq!(sys(217, &[(-1i64) as u64, b, 4096]), EBADF);
    assert_eq!(sys(217, &[300, b, 4096]), EBADF);
    let c = install(FileDescriptor::ConsoleIn);
    assert_eq!(sys(217, &[c as u64, b, 4096]), ENOTDIR);
    memfs::mkfile("/file", b"");
    let ffd = open("/file", O_RDONLY);
    assert_eq!(sys(217, &[ffd as u64, b, 4096]), ENOTDIR);
    // A bad buffer
    sys(8, &[fd as u64, 0, 0]);
    assert_eq!(sys(217, &[fd as u64, 16, 4096]), EFAULT);
    memfs::fail("readdir", -5);
    assert_eq!(sys(217, &[fd as u64, b, 4096]), -5);
}

// (wave13 GKW: `getdents_of_proc` went with the kernel's /proc code: lx-proc lists /proc and serves walks from its directories (kwproc, procrest in the VM))

// (wave13 GKW: `getdents_of_proc_directories` went with the kernel's /proc listings)

// (wave13 GKW: `proc_directory_as_dirfd` went with the kernel's /proc code: lx-proc lists /proc and serves walks from its directories (kwproc, procrest in the VM))

#[test]
fn statfs_reports_the_file_system() {
    let _e = setup();
    memfs::mkfile("/f", b"");
    let b = buf(120);
    assert_eq!(sys(137, &[cstr("/f"), b]), 0);
    let v = read(b, 120);
    let q = |i: usize| i64::from_le_bytes(v[i * 8..i * 8 + 8].try_into().unwrap());
    assert_eq!(q(0), 0x2fc1_2fc1);
    assert_eq!(q(1), 4096);
    assert_eq!(q(2), 1_000_000);
    assert_eq!(q(3), 500_000);
    assert_eq!(i32::from_le_bytes(v[56..60].try_into().unwrap()), lx::fanotify::POOL_FSID[0]);
    assert_eq!(q(8), 255);
    let magic = |p: &str| {
        assert_eq!(sys(137, &[cstr(p), b]), 0);
        i64::from_le_bytes(read(b, 8).try_into().unwrap())
    };
    assert_eq!(magic("/proc/self/status"), 0x9fa0);
    assert_eq!(magic("/dev/pts/0"), 0x1cd1);
    assert_eq!(magic("/dev/ptmx"), 0x1cd1);
    assert_eq!(magic("/sys/class"), 0x6265_6572);
    assert_eq!(magic("/sys/fs/cgroup/x"), 0x6367_7270);
    assert_eq!(magic("/sys/firmware/efi/efivars"), 0xde5e_81e4);
    assert_eq!(sys(137, &[cstr(""), b]), ENOENT);
    assert_eq!(sys(137, &[cstr("/f"), 16]), EFAULT);
    hydra_hosttests_t26::fake::zfs_server::UP.set(false);
    assert_eq!(sys(137, &[cstr("/f"), b]), -5);
}

#[test]
fn sync_calls() {
    let _e = setup();
    memfs::mkfile("/f", b"");
    assert_eq!(sys(162, &[]), 0);
    assert_eq!(hydra_hosttests_t26::fake::counter("sync"), 1);
    assert_eq!(hydra_hosttests_t26::fake::counter("blockdev_flush"), 1);
    let fd = open("/f", O_RDWR) as u64;
    assert_eq!(sys(74, &[fd]), 0);
    assert_eq!(sys(75, &[fd]), 0);
    assert_eq!(sys(74, &[(-1i64) as u64]), EBADF);
    assert_eq!(sys(74, &[333]), EBADF);
    // A pipe has no fsync; syncfs takes it
    let p = hydra_hosttests_t26::fs::pipe::PipeBuffer::new();
    let pfd = install(FileDescriptor::PipeRead(p)) as u64;
    assert_eq!(sys(74, &[pfd]), EINVAL);
    assert_eq!(sys(306, &[pfd]), 0);
    // A device with its own fsync
    let mut dev = lx::chardev::TestDev::new("/dev/sda", 0);
    dev.fsync_result = Some(-5);
    let d: Arc<dyn lx::chardev::CharDevice> = Arc::new(dev);
    let dfd = install(FileDescriptor::Device(d)) as u64;
    assert_eq!(sys(74, &[dfd]), -5);
    // A failed write-back
    memfs::fail("sync", -5);
    assert_eq!(sys(74, &[fd]), -5);
}
