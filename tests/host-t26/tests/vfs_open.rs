//! vfs.rs: `open` (flags, creation, permissions, special files).
mod common;
use common::*;

#[test]
fn create_applies_umask_and_owner() {
    let _e = setup();
    memfs::mkdir_p("/tmp");
    memfs::chmod(memfs::lookup("/tmp").unwrap(), 0o777);
    become_user(1000);
    let fd = openat(AT_FDCWD, "/tmp/new", O_CREAT | O_WRONLY, 0o666);
    assert!(fd >= 0, "{}", fd);
    let ino = memfs::lookup("/tmp/new").unwrap();
    let a = memfs::attr(ino);
    assert_eq!(a.mode, 0o100644);
    assert_eq!((a.uid, a.gid), (1000, 1000));
    // creat(path, 0444) still returns a writable descriptor
    let fd2 = sys(85, &[cstr("/tmp/ro"), 0o444]);
    assert!(fd2 >= 0);
    assert!(vnode(fd2).lock().writable());
    assert_eq!(memfs::attr(memfs::lookup("/tmp/ro").unwrap()).mode, 0o100444);
    // The open file records the path, offset 0, the access mode
    let f = vnode(fd);
    let f = f.lock();
    assert_eq!(f.path, "/tmp/new");
    assert_eq!(f.flags & 3, 1);
    assert!(!f.is_dir);
    assert_eq!(memfs::refs(ino), 1);
}

#[test]
fn create_flags() {
    let _e = setup();
    memfs::mkfile("/f", b"data");
    memfs::mkdir_p("/d");
    assert_eq!(openat(AT_FDCWD, "/f", O_CREAT | O_EXCL | O_WRONLY, 0o600), EEXIST);
    assert!(openat(AT_FDCWD, "/f", O_CREAT | O_WRONLY, 0o600) >= 0);
    // A trailing slash names a directory, which O_CREAT does not make
    assert_eq!(openat(AT_FDCWD, "/g/", O_CREAT | O_WRONLY, 0o600), EISDIR);
    // Missing parent
    assert_eq!(openat(AT_FDCWD, "/none/g", O_CREAT | O_WRONLY, 0o600), ENOENT);
    // O_TMPFILE is not supported
    assert_eq!(openat(AT_FDCWD, "/d", 0o20200000 | O_RDWR, 0o600), EOPNOTSUPP);
    // O_CREAT through a dangling symlink creates its target
    memfs::mklink("/d/link", "target");
    let fd = openat(AT_FDCWD, "/d/link", O_CREAT | O_WRONLY, 0o600);
    assert!(fd >= 0, "{}", fd);
    assert!(memfs::lookup("/d/target").is_some());
    // ... but not with O_EXCL (the link itself exists)
    memfs::mklink("/d/link2", "target2");
    assert_eq!(openat(AT_FDCWD, "/d/link2", O_CREAT | O_EXCL | O_WRONLY, 0o600), EEXIST);
    // An absolute dangling target
    memfs::mklink("/d/link3", "/d/abs-target");
    assert!(openat(AT_FDCWD, "/d/link3", O_CREAT | O_WRONLY, 0o600) >= 0);
    assert!(memfs::lookup("/d/abs-target").is_some());
    // A creation loop
    memfs::mklink("/d/l1", "l2");
    memfs::mklink("/d/l2", "l1");
    assert_eq!(openat(AT_FDCWD, "/d/l1", O_CREAT | O_WRONLY, 0o600), ELOOP);
}

#[test]
fn file_type_checks() {
    let _e = setup();
    memfs::mkfile("/f", b"");
    memfs::mkdir_p("/d");
    memfs::mklink("/l", "/f");
    assert_eq!(open("/f", O_RDONLY | O_DIRECTORY), ENOTDIR);
    assert_eq!(open("/d", O_WRONLY), EISDIR);
    assert_eq!(open("/d", O_RDWR), EISDIR);
    let dfd = open("/d", O_RDONLY);
    assert!(vnode(dfd).lock().is_dir);
    assert_eq!(open("/l", O_RDONLY | O_NOFOLLOW), ELOOP);
    // O_PATH opens the link itself
    let p = open("/l", O_PATH | O_NOFOLLOW);
    assert!(p >= 0);
    assert_eq!(vnode(p).lock().ino, memfs::lookup("/l").unwrap());
    assert!(!vnode(p).lock().readable());
}

#[test]
fn truncate_and_cloexec_flags() {
    let _e = setup();
    let ino = memfs::mkfile("/f", b"0123456789");
    let fd = open("/f", O_WRONLY | O_TRUNC | O_CLOEXEC);
    assert!(fd >= 0);
    assert_eq!(memfs::data(ino).len(), 0);
    assert!(task::with_current_fds_mut(|f| f.cloexec(fd as usize)));
    // O_TRUNC with O_RDONLY does not truncate (but asks for write permission)
    memfs::with(|fs| fs.write(ino, 0, b"abc").unwrap());
    let fd2 = open("/f", O_RDONLY | O_TRUNC);
    assert!(fd2 >= 0);
    assert_eq!(memfs::data(ino).len(), 3);
    // Kept flags
    let fd3 = open("/f", O_RDWR | O_APPEND | O_NONBLOCK | O_CREAT);
    assert_eq!(vnode(fd3).lock().flags, (O_RDWR | O_APPEND | O_NONBLOCK) as u32);
}

#[test]
fn permission_checks_on_open() {
    let _e = setup();
    let secret = memfs::mkfile("/secret", b"s");
    memfs::chmod(secret, 0o600);
    let mine = memfs::mkfile("/mine", b"m");
    memfs::chown(mine, 1000, 1000);
    memfs::chmod(mine, 0o400);
    let ro_dir = memfs::mkdir_p("/rodir");
    memfs::chmod(ro_dir, 0o755);
    become_user(1000);
    assert_eq!(open("/secret", O_RDONLY), EACCES);
    assert!(open("/mine", O_RDONLY) >= 0);
    assert_eq!(open("/mine", O_WRONLY), EACCES);
    assert_eq!(open("/mine", O_RDONLY | O_TRUNC), EACCES);
    assert_eq!(openat(AT_FDCWD, "/rodir/x", O_CREAT | O_WRONLY, 0o600), EACCES);
    // The path is noted for access policies either way
    assert!(lx::abac::NOTED.with_borrow(|n| n.iter().any(|(i, p)| *i == secret && p == "/secret")));
    // Group and other bits
    let g = memfs::mkfile("/grp", b"g");
    memfs::chown(g, 0, 1000);
    memfs::chmod(g, 0o640);
    assert!(open("/grp", O_RDONLY) >= 0);
    let o = memfs::mkfile("/oth", b"o");
    memfs::chmod(o, 0o604);
    assert!(open("/oth", O_RDONLY) >= 0);
    // A supplementary group
    let s = memfs::mkfile("/supp", b"x");
    memfs::chown(s, 0, 2000);
    memfs::chmod(s, 0o060);
    assert_eq!(open("/supp", O_RDONLY), EACCES);
    lx::proc::with(task::SELF_PID, |p| p.groups.push(2000));
    assert!(open("/supp", O_RDWR) >= 0);
}

#[test]
fn root_and_execute_permission() {
    let _e = setup();
    let f = memfs::mkfile("/noexec", b"#!");
    memfs::chmod(f, 0o644);
    let d = memfs::mkdir_p("/dir");
    memfs::chmod(d, 0o000);
    // root reads and writes anything
    memfs::chmod(f, 0o000);
    assert!(open("/noexec", O_RDWR) >= 0);
    // ... and searches any directory
    memfs::mkfile("/dir/x", b"");
    assert!(stat("/dir/x").is_ok());
    // execute needs an x bit (access(X_OK))
    assert_eq!(sys(21, &[cstr("/noexec"), 1]), EACCES);
    memfs::chmod(f, 0o100);
    assert_eq!(sys(21, &[cstr("/noexec"), 1]), 0);
}

#[test]
fn access_policies_take_away() {
    let _e = setup();
    let f = memfs::mkfile("/f", b"");
    memfs::chmod(f, 0o666);
    become_user(1000);
    lx::abac::policy(true, false);
    assert_eq!(open("/f", O_RDONLY), EACCES);
}

#[test]
fn landlock_on_open() {
    let _e = setup();
    memfs::mkfile("/f", b"abc");
    memfs::mkdir_p("/d");
    lx::landlock::refuse(lx::landlock::WRITE_FILE);
    assert!(open("/f", O_RDONLY) >= 0);
    assert_eq!(open("/f", O_WRONLY), EACCES);
    // Making a file needs MAKE_REG
    lx::landlock::refuse(lx::landlock::MAKE_REG);
    assert_eq!(openat(AT_FDCWD, "/d/new", O_CREAT | O_WRONLY, 0o600), EACCES);
    // TRUNCATE refused: open works, ftruncate later fails
    lx::landlock::refuse(lx::landlock::TRUNCATE);
    let fd = open("/f", O_WRONLY);
    assert!(fd >= 0);
    assert!(vnode(fd).lock().no_truncate);
    assert_eq!(sys(77, &[fd as u64, 0]), EACCES);
    assert_eq!(open("/f", O_WRONLY | O_TRUNC), EACCES);
    // Files outside the pool are checked too
    lx::landlock::refuse(lx::landlock::READ_FILE);
    assert_eq!(open("/dev/zero", O_RDONLY), EACCES); // (13-C: /proc is lx-proc's, a device stands in)
    lx::landlock::refuse(lx::landlock::READ_DIR);
    assert_eq!(open("/d", O_RDONLY), EACCES);
}

#[test]
fn pseudo_files_open_by_name() {
    let _e = setup();
    let fd = open("/dev/null", O_RDWR);
    match desc(fd) {
        Some(FileDescriptor::File { path, readable, writable, shown, .. }) => {
            assert_eq!(path, "/dev/null");
            assert!(readable && writable);
            assert!(shown.is_none());
        }
        _ => panic!(),
    }
    let ro = open("/dev/zero", O_RDONLY); // (13-C: /proc is lx-proc's)
    match desc(ro) {
        Some(FileDescriptor::File { readable, writable, .. }) => assert!(readable && !writable),
        _ => panic!(),
    }
    // cgroup.procs: only root may write
    become_user(1000);
    assert_eq!(open("/sys/fs/cgroup/cgroup.procs", O_WRONLY), EACCES);
    assert!(open("/sys/fs/cgroup/cgroup.procs", O_RDONLY) >= 0);
}

#[test]
fn device_control_on_named_devices() {
    let _e = setup();
    lx::bpf::deny(lx::bpf::DEV_CHAR, 1, 3);
    assert_eq!(open("/dev/null", O_RDONLY), EPERM);
    assert!(open("/dev/zero", O_RDONLY) >= 0);
    let checks = lx::bpf::CHECKS.with_borrow(|c| c.clone());
    assert!(checks.contains(&(lx::bpf::DEV_CHAR, 1, 5, lx::bpf::DEV_READ)));
}

// (wave13 GKW: `per_process_proc_files_are_captured` went with the kernel's /proc code: lx-proc follows magic links, `lx::magic` re-opens the objects (kwproc in the VM))

// (wave13 GKW: `magic_links_reopen` went with the kernel's /proc code: lx-proc follows magic links, `lx::magic` re-opens the objects (kwproc in the VM))

// (wave13 GKW: `reopen_pipes_and_memfds` went with the kernel's /proc code: lx-proc follows magic links, `lx::magic` re-opens the objects (kwproc in the VM))

// (wave13 GKW: `proc_mem_opens_a_device` went with the kernel's /proc code: lx-proc follows magic links, `lx::magic` re-opens the objects (kwproc in the VM))

#[test]
fn read_only_mounts_and_efivars() {
    let _e = setup();
    // An efivars name opens the variable (here: the firmware has none -> ENOENT)
    memfs::mkdir_p("/sys/firmware/efi/efivars");
    let r = open("/sys/firmware/efi/efivars/Boot0000-8be4df61-93ca-11d2-aa0d-00e098032b8c", O_RDONLY);
    assert!(r < 0);
}

#[test]
fn descriptor_table_full() {
    let _e = setup();
    memfs::mkfile("/f", b"");
    lx::limits::NOFILE.set(1);
    let fd = open("/f", O_RDONLY);
    assert_eq!(fd, 0);
    assert_eq!(open("/f", O_RDONLY), -24);
}

// wave24 24-O review 1: the kernel's own open is made again when the reference is refused for a
// newer object under the number (a few times; then ENOENT, as for a file removed meanwhile)
#[test]
fn a_refused_reference_makes_the_open_again() {
    use core::sync::atomic::Ordering;
    let _e = setup();
    memfs::mkfile("/f", b"data");
    fake::fd::REFUSE_CHECKED.store(3, Ordering::Release);
    let fd = openat(AT_FDCWD, "/f", O_RDONLY, 0);
    assert!(fd >= 0, "{}", fd);
    assert_eq!(fake::fd::REFUSE_CHECKED.load(Ordering::Acquire), 0);
    fake::fd::REFUSE_CHECKED.store(100, Ordering::Release);
    assert_eq!(openat(AT_FDCWD, "/f", O_RDONLY, 0), ENOENT);
    assert_eq!(fake::fd::REFUSE_CHECKED.load(Ordering::Acquire), 92, "eight tries");
    fake::fd::REFUSE_CHECKED.store(0, Ordering::Release);
}
