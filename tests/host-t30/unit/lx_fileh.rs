//! Tests of `src/lx/fileh.rs` (wave 7, Group 7-2): the file service's calls (shapes, claims,
//! routing entries), the call context from the descriptor table, both forwarding paths with
//! the redirect to the kernel, the handle operations and the change notes.

use super::*;
use crate::ipc::protocol::*;
use crate::lx::tests::{frame, handler, notes, seen, start, world};
use crate::lx::{entry, entry_svc, fast_entry, forward, obj, set_forwarding, Fast};
use std::sync::atomic::AtomicU64 as StdAtomicU64;
use std::sync::Arc as StdArc;

/// Every global of this file back to its boot state (`lx::tests::reset_all`).
pub(crate) fn reset() {
    for c in CLAIMED.iter() {
        c.store(0, Ordering::Release);
    }
    for m in TO_KERNEL.iter() {
        m.0.store(0, Ordering::Release);
        m.1.store(0, Ordering::Release);
    }
    for c in [&SERVED, &TO_KERNEL_CALLS, &KEPT, &NOTES] {
        c.store(0, Ordering::Release);
    }
    for c in KEPT_BY.iter() {
        c.store(0, Ordering::Release);
    }
    crate::fake::FS_FLAGS.store(0, Ordering::Release);
}

fn vnode(ino: u64, dir: bool, path: &str) -> FileDescriptor {
    let v = crate::fs::Vnode { path: path.into(), ino, is_dir: dir, offset: 77, flags: 0o2, mnt: 5, ..Default::default() };
    FileDescriptor::Vnode(StdArc::new(crate::sync::YieldLock::new(v)))
}

/// A path in user memory (the copy-in table copies it).
fn p() -> u64 {
    crate::fake::user_space_on();
    static PATH: &[u8] = b"/etc/hosts\0";
    PATH.as_ptr() as u64
}

/// Room for output in user memory.
fn o() -> u64 {
    crate::fake::user_space_on();
    let v: &'static mut [u8] = Box::leak(vec![0u8; 8192].into_boxed_slice());
    v.as_mut_ptr() as u64
}

/// Claims `nr` for the file service as vfs-server would.
fn claim_nr(nr: u64) {
    assert_eq!(ctl(svc::host_of(LXS_VFS), LX_FH_CLAIM, nr, 1, 0), 0);
}

// ----------------------------------------------------------------------
// Shapes, claims, entries
// ----------------------------------------------------------------------

#[test]
fn every_moved_number_has_its_shape() {
    assert_eq!(shape(4), Some(Shape::Path));
    assert_eq!(shape(257), Some(Shape::At0));
    assert_eq!(shape(332), Some(Shape::At0));
    assert_eq!(shape(316), Some(Shape::At0At2));
    assert_eq!(shape(266), Some(Shape::At1));
    assert_eq!(shape(217), Some(Shape::Handle));
    // read, write, fstat, close stay with the kernel's handles
    for nr in [0, 1, 5, 3, 8, 9, 72] {
        assert_eq!(shape(nr), None, "{nr}");
    }
}

#[test]
fn a_call_goes_to_the_file_service_only_once_claimed() {
    let _sim = world();
    assert_eq!(entry(4), 0);
    claim_nr(4);
    let e = entry(4);
    assert_ne!(e & T_VFS, 0);
    assert_ne!(e & T_SERVER, 0);
    assert_eq!(entry_svc(e), LXS_VFS);
    assert!(claimed(4));
    // given back
    assert_eq!(ctl(svc::host_of(LXS_VFS), LX_FH_CLAIM, 4, 0, 0), 0);
    assert_eq!(entry(4), 0);
    // a number that is not a file-service call
    assert_eq!(ctl(svc::host_of(LXS_VFS), LX_FH_CLAIM, 0, 1, 0), EINVAL);
}

#[test]
fn claims_route_after_set_forwarding() {
    // wave9 G9-C / wave10 G10-C: the file service has no switch back
    let _sim = world();
    assert_eq!(entry_for(6), 0, "not claimed");
    claim_nr(6);
    assert_ne!(entry(6), 0);
    set_forwarding();
    assert_ne!(entry(6), 0);
    assert_ne!(entry_for(6), 0);
}

#[test]
fn only_the_file_service_may_use_the_operations() {
    let _sim = world();
    assert_eq!(ctl(LXS_LINUX, LX_FH_CLAIM, 4, 1, 0), EPERM);
    assert_eq!(ctl(svc::host_of(LXS_VFS), 99, 0, 0, 0), EINVAL);
    // a request that is not the service's own
    assert_eq!(ctl(svc::host_of(LXS_VFS), LX_FH_SEEK, 1 << LX_REQ_SVC_SHIFT, 3, 0), ESRCH);
}

// ----------------------------------------------------------------------
// The call context
// ----------------------------------------------------------------------

#[test]
fn paths_join_lexically() {
    assert_eq!(join_path("/home/u", b"a/b"), "/home/u/a/b");
    assert_eq!(join_path("/home/u", b"../x/./y//"), "/home/x/y");
    assert_eq!(join_path("/home/u", b"/etc/hosts"), "/etc/hosts");
    assert_eq!(join_path("/", b".."), "/");
    assert_eq!(join_path("/a", b""), "/a");
}

#[test]
fn plain_objects_are_pool_objects() {
    assert!(plain_ino(0));
    assert!(plain_ino(34));
    assert!(!plain_ino(u64::MAX));
    assert!(!plain_ino(u64::MAX - 1));
    assert!(!plain_ino(1 << 62 | 5));
}

#[test]
fn the_context_comes_from_the_table() {
    let mut t = crate::fs::FdTable::new();
    t.root_ino = 3;
    t.root_mnt = 1;
    t.cwd_ino = 40;
    t.cwd_mnt = 2;
    t.umask = 0o027;
    t.set_fd(3, Some(vnode(50, true, "/d")));
    t.set_fd(4, Some(vnode(60, false, "/d/f")));
    t.set_fd(5, Some(FileDescriptor::File { path: "/proc/1".into(), readable: true, writable: false }));
    let mut c = LxCall::EMPTY;
    c.args = [3, 0, 5, 0, 0, 0];
    let held = fill(&mut c, &t, Shape::At0At2, true).unwrap().unwrap();
    assert_eq!((c.root, c.root_mnt, c.cwd, c.cwd_mnt, c.umask), (3, 1, 40, 2, 0o027));
    assert_eq!((c.at_kind, c.at_ino, c.at_mnt, c.fh_off, c.fh_flags), (LX_AT_DIR, 50, 5, 77, 0o2));
    assert_eq!(c.at2_kind, LX_AT_OTHER);
    assert!(held[0].is_some() && held[1].is_none());
    assert_eq!(c.fs_flags & LX_FS_FOREIGN, 0);
    // AT_FDCWD, a file, a bad number
    let mut c = LxCall::EMPTY;
    c.args = [(-100i64) as u64, 4, 0, 0, 0, 0];
    fill(&mut c, &t, Shape::At0, true).unwrap().unwrap();
    assert_eq!(c.at_kind, LX_AT_CWD);
    fill(&mut c, &t, Shape::At1, true).unwrap().unwrap();
    assert_eq!((c.at_kind, c.at_ino), (LX_AT_FILE, 60));
    c.args[0] = 900;
    fill(&mut c, &t, Shape::At0, true).unwrap().unwrap();
    assert_eq!(c.at_kind, LX_AT_OTHER);
    c.args[0] = (-5i64) as u64;
    fill(&mut c, &t, Shape::At0, true).unwrap().unwrap();
    assert_eq!(c.at_kind, LX_AT_OTHER);
}

#[test]
fn a_call_on_something_else_than_a_handle_stays_in_the_kernel() {
    let mut t = crate::fs::FdTable::new();
    t.set_fd(5, Some(FileDescriptor::File { path: "/proc/1".into(), readable: true, writable: false }));
    t.set_fd(6, Some(vnode(1 << 62 | 9, false, "/fuse/f")));
    let mut c = LxCall::EMPTY;
    c.args[0] = 5;
    assert!(fill(&mut c, &t, Shape::Handle, true).unwrap().is_none());
    c.args[0] = 6;
    assert!(fill(&mut c, &t, Shape::Handle, true).unwrap().is_none());
    c.args[0] = 7;
    assert!(fill(&mut c, &t, Shape::Handle, true).unwrap().is_none());
}

#[test]
fn foreign_roots_and_busy_files_are_marked() {
    let mut t = crate::fs::FdTable::new();
    t.root_ino = u64::MAX;
    let v = vnode(70, true, "/x");
    if let FileDescriptor::Vnode(f) = &v {
        f.lock().foreign = Some((1, 2, 3));
    }
    t.set_fd(3, Some(v.clone()));
    let mut c = LxCall::EMPTY;
    c.args[0] = 3;
    fill(&mut c, &t, Shape::At0, true).unwrap().unwrap();
    // (wave13 GKW: a handle in another root and namespace is a walk start there)
    assert_eq!(c.fs_flags & LX_FS_FOREIGN, 0);
    assert_eq!(c.at_kind, LX_AT_DIR);
    assert_eq!((c.mnt_ns, c.root, c.root_mnt), (1, 2, 3));
    // The lock-free path never waits for an open file's lock
    if let FileDescriptor::Vnode(f) = &v {
        let _g = f.lock();
        assert!(fill(&mut c, &t, Shape::At0, false).is_err());
    }
}

#[test]
fn the_callers_state_becomes_flags() {
    let _sim = world();
    let mut c = LxCall::EMPTY;
    assert_eq!(fs_flags_global(&mut c), 0);
    crate::fake::FS_FLAGS.store(31, Ordering::Release);
    // (wave9 G9-C: fanotify/inotify bits never: the kernel has no instances of its own)
    assert_eq!(fs_flags_global(&mut c), LX_FS_LANDLOCK | LX_FS_ABAC);
    // wave9 G6b-3: the domain's id travels with the call; ABAC only for a caller with a subject
    assert_eq!(c.ll_dom, 7);
    crate::fake::FS_FLAGS.store(31 | 32, Ordering::Release);
    assert_eq!(fs_flags_global(&mut c), LX_FS_LANDLOCK);
    crate::fake::FS_FLAGS.store(0, Ordering::Release);
    assert_eq!(fs_flags_global(&mut c), 0);
    assert_eq!(c.ll_dom, 0);
    // a table the service cannot have (no generation)
    c.mnt_ns = 4;
    assert_eq!(fs_flags_global(&mut c), LX_FS_MOUNTS);
}

// wave7 G7-7 begin
#[test]
fn callers_with_mounts_carry_their_tables_generation() {
    let _sim = world();
    crate::fake::MNT_TABLES.lock().clear();
    let mut c = LxCall::EMPTY;
    // The initial namespace: FUSE mounts no longer keep calls in the kernel
    crate::fake::FS_FLAGS.store(16, Ordering::Release);
    assert_eq!(fs_flags_global(&mut c), 0);
    assert_eq!(c.mnt_gen, 0);
    crate::fake::MNT_TABLES.lock().push((0, 9, 0, alloc::vec![]));
    assert_eq!(fs_flags_global(&mut c), 0);
    assert_eq!(c.mnt_gen, 9);
    // A namespace the service can be given (listed), and one it cannot (not listed)
    crate::fake::MNT_TABLES.lock().push((5, 12, 1, alloc::vec![]));
    c.mnt_ns = 5;
    assert_eq!(fs_flags_global(&mut c), 0);
    assert_eq!(c.mnt_gen, 12);
    c.mnt_ns = 6;
    assert_eq!(fs_flags_global(&mut c), LX_FS_MOUNTS);
    crate::fake::FS_FLAGS.store(0, Ordering::Release);
    crate::fake::MNT_TABLES.lock().clear();
}

#[test]
fn a_namespace_in_a_mount_is_not_kept_by_the_kernel_any_more() {
    let _sim = world();
    let mut c = LxCall::EMPTY;
    c.nr = 4;
    c.mnt_ns = 5;
    c.root_mnt = 1;
    c.cwd_mnt = 3;
    assert!(!kernel_only(&c));
    // The initial namespace's mounts are FUSE ones: the kernel's
    c.mnt_ns = 0;
    assert!(kernel_only(&c));
}

#[test]
fn the_service_gets_a_copy_of_a_mount_table() {
    use crate::compat::linux::mount::VfsMount;
    use crate::ipc::protocol::{LxMntHead, LxMntRec, LX_FH_MNTTAB};
    let _sim = world();
    let h = svc::host_of(LXS_VFS);
    let mounts = alloc::vec![
        VfsMount { kind: 1, flags: 0, parent: 0, mountpoint: 0, root: 34, dev: 0 },
        VfsMount::default(),
        VfsMount { kind: 2, flags: 1, parent: 1, mountpoint: 40, root: 77, dev: 0x811 },
    ];
    crate::fake::MNT_TABLES.lock().push((7, 21, 1, mounts));
    let hl = core::mem::size_of::<LxMntHead>();
    let rl = core::mem::size_of::<LxMntRec>();
    let mut buf = alloc::vec![0u8; hl + 4 * rl];
    assert_eq!(ctl(h, LX_FH_MNTTAB, 7, buf.as_mut_ptr() as u64, 4), 3);
    let head: LxMntHead = unsafe { core::ptr::read_unaligned(buf.as_ptr() as *const LxMntHead) };
    assert_eq!(head, LxMntHead { gen: 21, root: 1, n: 3 });
    let rec = |i: usize| -> LxMntRec { unsafe { core::ptr::read_unaligned(buf.as_ptr().add(hl + i * rl) as *const LxMntRec) } };
    assert_eq!(rec(0), LxMntRec { kind: 1, flags: 0, parent: 0, pad: 0, mountpoint: 0, root: 34 });
    assert_eq!(rec(1), LxMntRec::default());
    assert_eq!(rec(2), LxMntRec { kind: 2, flags: 1, parent: 1, pad: 0x811, mountpoint: 40, root: 77 });
    // Less room: the head says how many there are, only `cap` records written
    let mut small = alloc::vec![0xAAu8; hl + rl + 4];
    assert_eq!(ctl(h, LX_FH_MNTTAB, 7, small.as_mut_ptr() as u64, 1), 3);
    assert_eq!(&small[hl + rl..], &[0xAA; 4]);
    // No such namespace; a bad buffer; another service
    assert_eq!(ctl(h, LX_FH_MNTTAB, 8, buf.as_mut_ptr() as u64, 4), ESRCH);
    assert_eq!(ctl(h, LX_FH_MNTTAB, 7, 8, 4), EFAULT);
    assert_eq!(ctl(h + 1, LX_FH_MNTTAB, 7, buf.as_mut_ptr() as u64, 4), EPERM);
    crate::fake::MNT_TABLES.lock().clear();
}
// wave7 G7-7 end

// ----------------------------------------------------------------------
// Forwarding
// ----------------------------------------------------------------------

#[test]
fn a_claimed_path_call_is_answered_by_the_file_service() {
    let sim = world();
    claim_nr(4);
    let calls = seen();
    let c2 = calls.clone();
    start(&sim, LXS_VFS, 400, 1, true, handler(move |s| {
        c2.lock().unwrap().push(s.call);
        (0, 0)
    }));
    crate::task::with_current_fds_mut(|t| {
        t.cwd_ino = 44;
        t.umask = 0o077;
    });
    crate::world::bkl_enter();
    assert_eq!(forward(&frame(4, [p(), o(), 0, 0, 0, 0])), Some(0));
    let c = calls.lock().unwrap()[0];
    assert_eq!((c.nr, c.svc, c.cwd, c.umask, c.at_kind), (4, LXS_VFS as u32, 44, 0o077, LX_AT_CWD));
    assert_eq!(c.ngroups, 2);
    assert_eq!(SERVED.load(Ordering::Relaxed), 1);
    // And on the lock-free path
    crate::world::bkl_exit();
    match fast_entry(&frame(4, [p(), o(), 0, 0, 0, 0])) {
        Some(Fast::Call(0)) => {}
        _ => panic!("not answered on the lock-free path"),
    }
    assert_eq!(calls.lock().unwrap().len(), 2);
    assert_eq!(calls.lock().unwrap()[1].cwd, 44);
}

#[test]
fn a_redirect_to_the_kernel_lets_the_kernel_answer_once() {
    let sim = world();
    claim_nr(262);
    let n = StdArc::new(StdAtomicU64::new(0));
    let n2 = n.clone();
    start(&sim, LXS_VFS, 400, 1, true, handler(move |_| {
        n2.fetch_add(1, Ordering::AcqRel);
        (LX_REDIRECT_KERNEL, LX_REPLY_REDIRECT)
    }));
    // Lock-free path: not answered, and the ordinary path does not ask again
    assert!(fast_entry(&frame(262, [(-100i64) as u64, p(), o(), 0, 0, 0])).is_none());
    crate::world::bkl_enter();
    assert_eq!(forward(&frame(262, [(-100i64) as u64, p(), o(), 0, 0, 0])), None);
    assert_eq!(n.load(Ordering::Acquire), 1);
    // The ordinary path alone
    assert_eq!(forward(&frame(262, [(-100i64) as u64, p(), o(), 0, 0, 0])), None);
    assert_eq!(n.load(Ordering::Acquire), 2);
    assert_eq!(TO_KERNEL_CALLS.load(Ordering::Relaxed), 2);
}

#[test]
fn a_stale_mark_for_another_call_is_not_taken() {
    let _sim = world();
    set_mark(100, 262);
    assert!(!take_mark(100, 4));
    // (taking clears it)
    assert!(!take_mark(100, 262));
    set_mark(100, 262);
    assert!(!take_mark(101, 262));
    assert!(take_mark(100, 262));
}

#[test]
fn another_service_may_redirect_to_the_kernel_too() {
    let sim = world();
    start(&sim, LXS_TEST, 300, 1, true, handler(|_| (0, LX_REPLY_REDIRECT)));
    crate::world::bkl_enter();
    assert_eq!(forward(&frame(LX_TEST_NR, [LX_TEST_REDIRECT, 0, 0, 0, 0, 0])), None);
    crate::world::bkl_exit();
    assert!(fast_entry(&frame(LX_TEST_NR, [LX_TEST_REDIRECT, 0, 0, 0, 0, 0])).is_none());
}

#[test]
fn calls_on_handles_go_to_the_service_and_the_rest_to_the_kernel() {
    let sim = world();
    claim_nr(217);
    let calls = seen();
    let c2 = calls.clone();
    start(&sim, LXS_VFS, 400, 1, true, handler(move |s| {
        c2.lock().unwrap().push(s.call);
        (24, 0)
    }));
    let (dir, pipe) = crate::task::with_current_fds_mut(|t| {
        let d = t.alloc_fd(vnode(90, true, "/usr")).unwrap();
        let p = t.alloc_fd(FileDescriptor::File { path: "/proc".into(), readable: true, writable: false }).unwrap();
        (d, p)
    });
    match fast_entry(&frame(217, [dir as u64, o(), 4096, 0, 0, 0])) {
        Some(Fast::Call(24)) => {}
        _ => panic!("getdents64 on a directory handle not forwarded"),
    }
    let c = calls.lock().unwrap()[0];
    assert_eq!((c.at_kind, c.at_ino, c.fh_off), (LX_AT_DIR, 90, 77));
    // Not a handle: the kernel, at once and without asking again
    assert!(fast_entry(&frame(217, [pipe as u64, o(), 4096, 0, 0, 0])).is_none());
    crate::world::bkl_enter();
    assert_eq!(forward(&frame(217, [pipe as u64, o(), 4096, 0, 0, 0])), None);
    assert_eq!(forward(&frame(217, [55, o(), 4096, 0, 0, 0])), None);
    assert_eq!(calls.lock().unwrap().len(), 1);
    assert_eq!(forward(&frame(217, [dir as u64, o(), 4096, 0, 0, 0])), Some(24));
}

#[test]
fn without_the_service_the_kernel_answers() {
    let _sim = world();
    claim_nr(4);
    crate::world::bkl_enter();
    // (wave13 GKW: errors, no kernel walk to fall back to)
    assert_eq!(forward(&frame(4, [p(), o(), 0, 0, 0, 0])), Some(-5));
    crate::world::bkl_exit();
    assert!(fast_entry(&frame(4, [p(), o(), 0, 0, 0, 0])).is_none());
    assert!(GIVEN_UP.load(Ordering::Relaxed) >= 1);
}

// ----------------------------------------------------------------------
// The handle operations
// ----------------------------------------------------------------------

fn desc(ino: u64, dir: bool, kind: u32, at: i32, path: &[u8], flags: u32) -> LxFhDesc {
    let mut d = LxFhDesc::EMPTY;
    d.ino = ino;
    d.mnt = 9;
    d.is_dir = dir as u32;
    d.path_kind = kind;
    d.at_fd = at;
    d.flags = flags;
    d.path[..path.len()].copy_from_slice(path);
    d.path_len = path.len() as u32;
    d
}

#[test]
fn install_makes_a_handle_with_its_shown_path() {
    let _sim = world();
    let mut t = crate::fs::FdTable::new();
    t.cwd_path = "/home/u".into();
    let fd = install_in(&mut t, &desc(12, false, LX_FHP_CWD, 0, b"a/../b.txt", 0o2 | 0o2000000 | 0o100)).unwrap();
    match t.get(fd) {
        Some(FileDescriptor::Vnode(f)) => {
            let f = f.lock();
            assert_eq!((f.ino, f.mnt, f.is_dir, f.path.as_str()), (12, 9, false, "/home/u/b.txt"));
            // O_CREAT is not kept; the access mode is
            assert_eq!(f.flags, 0o2);
        }
        _ => panic!("no handle"),
    }
    assert!(t.cloexec.contains(&fd));
    assert!(crate::fake::rec(|r| r.open_refs.contains(&12)));
    let d = install_in(&mut t, &desc(13, true, LX_FHP_AT, fd as i32, b"x", 0)).unwrap();
    assert!(matches!(t.get(d), Some(FileDescriptor::Vnode(f)) if f.lock().path == "/home/u/b.txt/x"));
    assert!(!t.cloexec.contains(&d));
    let a = install_in(&mut t, &desc(14, false, LX_FHP_ABS, 0, b"/etc//hosts", 0)).unwrap();
    assert!(matches!(t.get(a), Some(FileDescriptor::Vnode(f)) if f.lock().path == "/etc/hosts"));
    assert_eq!(install_in(&mut t, &desc(15, false, LX_FHP_AT, 600, b"x", 0)), Err(EBADF));
    assert_eq!(install_in(&mut t, &desc(15, false, LX_FHP_AT, -3, b"x", 0)), Err(EBADF));
    assert_eq!(install_in(&mut t, &desc(15, false, 7, 0, b"x", 0)), Err(EINVAL));
    assert_eq!(install_in(&mut t, &desc(u64::MAX, false, LX_FHP_ABS, 0, b"/x", 0)), Err(EINVAL));
    t.max = t.fds.len();
    for slot in t.fds.iter_mut() {
        if slot.is_none() {
            *slot = Some(FileDescriptor::File { path: "/x".into(), readable: true, writable: false });
        }
    }
    assert_eq!(install_in(&mut t, &desc(16, false, LX_FHP_ABS, 0, b"/x", 0)), Err(EMFILE));
}

#[test]
fn chdir_seek_and_info() {
    let _sim = world();
    let mut t = crate::fs::FdTable::new();
    t.cwd_path = "/home".into();
    assert_eq!(chdir_in(&mut t, &desc(30, true, LX_FHP_CWD, 0, b"u", 0)), Ok(()));
    assert_eq!((t.cwd_ino, t.cwd_mnt, t.cwd_path.as_str()), (30, 9, "/home/u"));
    assert_eq!(chdir_in(&mut t, &desc(31, false, LX_FHP_CWD, 0, b"f", 0)), Err(EINVAL));
    t.set_fd(3, Some(vnode(50, true, "/d")));
    t.set_fd(4, Some(FileDescriptor::File { path: "/proc".into(), readable: true, writable: false }));
    assert_eq!(seek_in(&t, 3, 1234), Ok(()));
    let i = info_in(&t, 3).unwrap();
    assert_eq!((i.ino, i.off, i.mnt, i.kind, i.flags), (50, 1234, 5, LX_AT_DIR, 0o2));
    assert_eq!(info_in(&t, 4).unwrap().kind, LX_AT_OTHER);
    assert_eq!(info_in(&t, 9).map(|_| ()), Err(EBADF));
    assert_eq!(info_in(&t, (-1i64) as u64).map(|_| ()), Err(EBADF));
    assert_eq!(seek_in(&t, 4, 1), Err(EINVAL));
    assert_eq!(seek_in(&t, 9, 1), Err(EBADF));
    assert_eq!(seek_in(&t, (-1i64) as u64, 1), Err(EBADF));
}

#[test]
fn the_service_installs_and_seeks_for_the_caller_it_serves() {
    let sim = world();
    claim_nr(257);
    claim_nr(217);
    let out = StdArc::new(StdAtomicU64::new(0));
    let o2 = out.clone();
    start(&sim, LXS_VFS, 400, 1, true, handler(move |s| {
        if s.call.nr == 257 {
            let d = desc(21, false, LX_FHP_ABS, 0, b"/tmp/f", 0o2000000);
            (obj::obj_ctl(LX_FH_INSTALL, s.call.id, &d as *const LxFhDesc as u64, 0), 0)
        } else {
            assert_eq!(obj::obj_ctl(LX_FH_SEEK, s.call.id, s.call.args[0], 999), 0);
            let mut info = LxFhInfo::default();
            assert_eq!(obj::obj_ctl(LX_FH_INFO, s.call.id, s.call.args[0], &mut info as *mut LxFhInfo as u64), 0);
            o2.store(info.off, Ordering::Release);
            (0, 0)
        }
    }));
    crate::world::bkl_enter();
    let fd = forward(&frame(257, [(-100i64) as u64, p(), 0, 0, 0, 0])).unwrap();
    assert!(fd >= 0);
    let path = crate::task::with_current_fds_mut(|t| match t.get(fd as usize) {
        Some(FileDescriptor::Vnode(f)) => f.lock().path.clone(),
        _ => String::new(),
    });
    assert_eq!(path, "/tmp/f");
    assert_eq!(forward(&frame(217, [fd as u64, p(), 100, 0, 0, 0])), Some(0));
    assert_eq!(out.load(Ordering::Acquire), 999);
}

#[test]
fn chdir_through_the_service() {
    let sim = world();
    claim_nr(80);
    start(&sim, LXS_VFS, 400, 1, true, handler(move |s| {
        let d = desc(33, true, LX_FHP_CWD, 0, b"sub", 0);
        (obj::obj_ctl(LX_FH_CHDIR, s.call.id, &d as *const LxFhDesc as u64, 0), 0)
    }));
    crate::world::bkl_enter();
    assert_eq!(forward(&frame(80, [p(), 0, 0, 0, 0, 0])), Some(0));
    let cwd = crate::task::with_current_fds_mut(|t| (t.cwd_ino, t.cwd_path.clone()));
    assert_eq!(cwd, (33, "/sub".into()));
}

#[test]
fn changes_reach_the_kernels_caches() {
    let _sim = world();
    let h = svc::host_of(LXS_VFS);
    let size = 4096u64;
    assert_eq!(ctl(h, LX_FH_CHANGED, 7, LX_FHC_TRUNC, &size as *const u64 as u64), 0);
    assert_eq!(ctl(h, LX_FH_CHANGED, 7, LX_FHC_NAMES | LX_FHC_ATTR, 0), 0);
    assert_eq!(ctl(h, LX_FH_CHANGED, 0, LX_FHC_ALL_ATTRS, 0), 0);
    assert_eq!(ctl(h, LX_FH_CHANGED, 7, LX_FHC_TRUNC, 0), EFAULT);
    assert_eq!(ctl(h, LX_FH_CHANGED, 8, LX_FHC_GONE, 0), 0);
    let (t, f) = crate::fake::rec(|r| (r.fs_truncated.clone(), r.fs_forgot.clone()));
    assert_eq!(t, vec![(7, 4096), (8, u64::MAX)]);
    // (an unlinked object's attributes go too)
    assert_eq!(f, vec![(7, 3), (u64::MAX, 1), (7, 3), (u64::MAX, 2), (8, 3)]);
}

#[test]
fn the_kernels_changes_are_noted_for_the_service() {
    let sim = world();
    // Offline: nothing
    kernel_changed(5);
    assert_eq!(NOTES.load(Ordering::Relaxed), 0);
    let s = start(&sim, LXS_VFS, 400, 1, true, handler(|_| (0, 0)));
    kernel_changed(5);
    kernel_changed(0);
    assert_eq!(NOTES.load(Ordering::Relaxed), 2);
    let n = notes(s.x);
    assert!(n.contains(&[LX_NOTE_FSCHANGE, 5, 0, 0]));
    assert!(n.contains(&[LX_NOTE_FSCHANGE, 0, 0, 0]));
    assert!(summary().contains("notes 2"));
}

/// w31-m: a change of an object whose last note is still unread posts none (dpkg's 4 KiB
/// writes of one file filled the 4096-entry ring with its notes); a note the service read,
/// or is reading, does not count; nor does another object's.
#[test]
fn repeated_changes_of_one_object_share_an_unread_note() {
    let sim = world();
    let s = start(&sim, LXS_VFS, 400, 1, true, handler(|_| (0, 0)));
    let base = s.x.notes.load(Ordering::Acquire) as *mut u64;
    // SAFETY: the ring header in the host's window (the test plays the service's reader)
    let set_tail = |t: u64| unsafe { core::ptr::write_volatile(base.add(1), t) };
    let (h0, _) = head_tail(base);
    // the ring is empty: the first note lands at the tail (the service may read it at once),
    // so the second change posts too; the rest merge into that second, unread note
    for _ in 0..1002 {
        kernel_changed(5);
    }
    assert_eq!(notes(s.x).iter().filter(|n| **n == [LX_NOTE_FSCHANGE, 5, 0, 0]).count(), 2);
    assert_eq!(NOTES.load(Ordering::Relaxed), 2);
    assert_eq!(NOTES_MERGED.load(Ordering::Relaxed), 1000);
    assert_eq!(head_tail(base).0, h0 + 2);
    // the service reached that note (tail = its position: maybe being read): a new one
    set_tail(h0 + 1);
    kernel_changed(5);
    assert_eq!(head_tail(base).0, h0 + 3, "posted");
    // read past all: at the tail again, then one more, then merged
    set_tail(h0 + 3);
    kernel_changed(5);
    kernel_changed(5);
    kernel_changed(5);
    assert_eq!(head_tail(base).0, h0 + 5);
    // another object's note in between: the last note is not 5's any more
    kernel_changed(6);
    kernel_changed(5);
    assert_eq!(head_tail(base).0, h0 + 7);
    let n = notes(s.x);
    assert_eq!(&n[n.len() - 3..], &[[LX_NOTE_FSCHANGE, 5, 0, 0], [LX_NOTE_FSCHANGE, 6, 0, 0], [LX_NOTE_FSCHANGE, 5, 0, 0]]);
    // a ring made again (a restarted service: head and tail back at 0) never merges with a
    // position of the old one: the entry there is checked
    kernel_changed(7);
    let (h, _) = head_tail(base);
    unsafe {
        let e = (base as u64 + (LX_NOTES_ENTRY_OFF - LX_NOTES_OFF) as u64 + ((h - 1) % LX_NOTES) * 32) as *mut u64;
        core::ptr::write_volatile(e.add(1), 99); // the entry now says another object
    }
    kernel_changed(7);
    assert_eq!(head_tail(base).0, h + 1, "posted: the entry at the remembered place is not 7's");
    assert!(summary().contains("(merged 1001)"), "{}", summary());
}

fn head_tail(base: *mut u64) -> (u64, u64) {
    // SAFETY: the ring header in the host's window
    unsafe { (core::ptr::read_volatile(base), core::ptr::read_volatile(base.add(1))) }
}

#[test]
fn chroot_and_pivot_root_move_roots() {
    let sim = world();
    let mut t = crate::fs::FdTable::new();
    assert_eq!(chroot_in(&mut t, &desc(70, true, LX_FHP_ABS, 0, b"/jail", 0)), Ok(()));
    assert_eq!((t.root_ino, t.root_mnt), (70, 9));
    assert_eq!(chroot_in(&mut t, &desc(71, false, LX_FHP_ABS, 0, b"/f", 0)), Err(EINVAL));
    // pivot_root of one table: root at the old root, cwd elsewhere
    t.cwd_ino = 5;
    t.cwd_path = "/x".into();
    assert!(reroot_table(&mut t, (70, 9), (80, 2)));
    assert_eq!((t.root_ino, t.root_mnt, t.cwd_ino, t.cwd_path.as_str()), (80, 2, 5, "/x"));
    assert!(!reroot_table(&mut t, (70, 9), (81, 2)));
    // Through the service: process 100 in namespace 0 (the running task)
    crate::compat::linux::proc::PROCS.lock().get_mut(&100).unwrap().pid = 100;
    let h = svc::host_of(LXS_VFS);
    let arg = [0u64, 0, 90, 3];
    assert_eq!(ctl(h, LX_FH_REROOT, 0, arg.as_ptr() as u64, 0), 1);
    let roots = crate::task::with_current_fds_mut(|t| (t.root_ino, t.root_mnt, t.cwd_ino, t.cwd_path.clone()));
    assert_eq!(roots, (90, 3, 90, "/".into()));
    // Another namespace: nobody
    assert_eq!(ctl(h, LX_FH_REROOT, 7, arg.as_ptr() as u64, 0), 0);
    let bad = [0u64, 0, u64::MAX, 3];
    assert_eq!(ctl(h, LX_FH_REROOT, 0, bad.as_ptr() as u64, 0), EINVAL);
    assert_eq!(ctl(h, LX_FH_REROOT, 0, 8, 0), EFAULT);
    drop(sim);
}

// wave7 G7-6: a restarted vfs-server lists the live mount namespaces
#[test]
fn the_live_mount_namespaces_are_listed() {
    let sim = world();
    {
        let mut p = crate::compat::linux::proc::PROCS.lock();
        let base = p.get(&100).unwrap().clone();
        for (pid, mnt, zombie) in [(101u64, 7u64, false), (102, 7, false), (103, 9, true), (104, 12, false)] {
            let mut q = base.clone();
            q.pid = pid;
            q.ns.mnt = mnt;
            q.zombie = zombie;
            p.insert(pid, q);
        }
    }
    let h = svc::host_of(LXS_VFS);
    let mut buf = [u64::MAX; 8];
    // 0 (process 100), 7 once, not 9 (only a zombie), 12
    assert_eq!(ctl(h, LX_FH_NSLIST, buf.as_mut_ptr() as u64, 8, 0), 3);
    assert_eq!(&buf[..4], &[0, 7, 12, u64::MAX]);
    // Less room: the count still says how many there are
    let mut one = [u64::MAX; 2];
    assert_eq!(ctl(h, LX_FH_NSLIST, one.as_mut_ptr() as u64, 1, 0), 3);
    assert_eq!(one, [0, u64::MAX]);
    assert_eq!(ctl(h, LX_FH_NSLIST, 0, 0, 0), 3);
    assert_eq!(ctl(h, LX_FH_NSLIST, 8, 4, 0), EFAULT);
    // Only the file service's host
    assert_eq!(ctl(svc::host_of(LXS_VFS) + 1, LX_FH_NSLIST, buf.as_mut_ptr() as u64, 8, 0), EPERM);
    drop(sim);
}

#[test]
fn the_proc_directory_is_not_a_handle() {
    let mut t = crate::fs::FdTable::new();
    t.set_fd(3, Some(vnode(50, true, "/proc")));
    let mut c = LxCall::EMPTY;
    c.args[0] = 3;
    assert!(fill(&mut c, &t, Shape::Handle, true).unwrap().is_none());
    fill(&mut c, &t, Shape::At0, true).unwrap().unwrap();
    assert_eq!(c.at_kind, LX_AT_OTHER);
}

#[test]
fn lookups_from_the_trees_served_by_name_are_the_kernels() {
    assert!(pseudo_path("/proc"));
    assert!(pseudo_path("/proc/self/fd"));
    // (wave10 GV2: /sys and /dev are pool trees vfs-server walks)
    assert!(!pseudo_path("/dev/pts"));
    assert!(!pseudo_path("/sys/fs/cgroup"));
    assert!(!pseudo_path("/devices"));
    assert!(!pseudo_path("/home/dev"));
    assert!(!pseudo_path("/procs"));
    let mut t = crate::fs::FdTable::new();
    t.cwd_path = "/proc/self".into();
    t.set_fd(3, Some(vnode(50, true, "/proc/sys")));
    let mut c = LxCall::EMPTY;
    c.args[0] = 3;
    fill(&mut c, &t, Shape::At0, true).unwrap().unwrap();
    // (wave13 GKW: a working directory under /proc is lx-proc's, `PROC_CWD`, and relative
    // calls from it go there; a path shown there alone keeps nothing in the kernel)
    assert_eq!(c.fs_flags & LX_FS_FOREIGN, 0);
    assert_eq!(c.at_kind, LX_AT_OTHER);
    t.cwd_ino = PROC_CWD;
    let mut c = LxCall::EMPTY;
    c.args[0] = 3;
    assert!(fill(&mut c, &t, Shape::At0, false).is_err());
    fill(&mut c, &t, Shape::At0, true).unwrap().unwrap();
    assert_eq!(c.fs_flags & LX_FS_FOREIGN, 0);
}

// wave10 GV2 begin
#[test]
fn handles_in_sys_and_dev_are_pool_handles_with_their_tree() {
    use super::fstree::*;
    let mut t = crate::fs::FdTable::new();
    t.cwd_path = "/sys/fs/cgroup/user.slice".into();
    t.set_fd(3, Some(vnode(50, true, "/sys/class")));
    t.set_fd(4, Some(vnode(51, false, "/dev/shm/x")));
    t.set_fd(5, Some(vnode(52, false, "/etc/hosts")));
    let mut c = LxCall::EMPTY;
    c.args[0] = 3;
    fill(&mut c, &t, Shape::At0, true).unwrap().unwrap();
    assert_eq!(c.fs_flags & LX_FS_FOREIGN, 0);
    assert_eq!(c.at_kind, LX_AT_DIR);
    assert_eq!(c.at_ino, 50);
    assert_eq!(at_of(c.fh_flags), TREE_SYS);
    assert_eq!(c.fh_flags & 3, 2, "the open flags are kept");
    assert_eq!(cwd_of(c.fs_flags), TREE_CGROUP);
    let mut c = LxCall::EMPTY;
    c.args[0] = 4;
    fill(&mut c, &t, Shape::Handle, true).unwrap().unwrap();
    assert_eq!((c.at_kind, at_of(c.fh_flags)), (LX_AT_FILE, TREE_DEV));
    let mut c = LxCall::EMPTY;
    c.args[0] = 5;
    fill(&mut c, &t, Shape::Handle, true).unwrap().unwrap();
    assert_eq!(at_of(c.fh_flags), TREE_POOL);
}

#[test]
fn a_device_answer_is_coded_apart_from_handles_and_errors() {
    let mut c = LxCall::EMPTY;
    c.nr = 257;
    let rdev = (136u64 << 8) | 3;
    let r = dev_answer(&c, (LX_REDIR_DEV as u64, rdev));
    assert!(r < -4200);
    assert_eq!(dev_decode(r), Some((rdev, false)));
    assert_eq!(fh_decode(r), None, "not a handle");
    let r = dev_answer(&c, (LX_REDIR_DEV as u64, (8 << 8) | LX_REDIR_DEV_BLOCK));
    assert_eq!(dev_decode(r), Some((8 << 8, true)));
    // the largest number Linux encodes (12-bit major, 20-bit minor)
    let big = 0xFFF_FFFF_FFFFu64 & ((1 << 40) - 1);
    assert_eq!(dev_decode(dev_answer(&c, (LX_REDIR_DEV as u64, big))), Some((big, false)));
    // (beyond the payload, or not an open: the kernel answers)
    assert_eq!(dev_answer(&c, (LX_REDIR_DEV as u64, 1 << 41)), LX_TO_KERNEL);
    c.nr = 4;
    assert_eq!(dev_answer(&c, (LX_REDIR_DEV as u64, 3)), LX_TO_KERNEL);
    for nr in [2, 85] {
        c.nr = nr;
        assert!(dev_decode(dev_answer(&c, (LX_REDIR_DEV as u64, 0x103))).is_some());
    }
    for v in [0i64, 5, -1, -4095, -4102, i64::MAX, i64::MIN, -(1i64 << 62), fh_answer(&LxCall { nr: 257, flags: LX_CALL_FHANSWER, ..LxCall::EMPTY }, (LX_REDIR_FH as u64, 7))] {
        assert_eq!(dev_decode(v), None, "{v}");
    }
    assert_eq!(open_flags(2, &[0, 0o1101, 0, 0, 0, 0]), 0o1101);
    assert_eq!(open_flags(257, &[0, 0, 0o2, 0, 0, 0]), 0o2);
    assert_eq!(open_flags(85, &[0, 0o644, 0, 0, 0, 0]), 0o1101);
}

#[test]
fn a_device_answer_opens_the_device_on_the_ordinary_path() {
    let sim = world();
    claim_nr(257);
    let rdev = (1u64 << 8) | 3;
    start(&sim, LXS_VFS, 400, 1, true, handler(move |s| {
        s.set_redir_obj(rdev);
        (LX_REDIR_DEV as i64, LX_REPLY_REDIRECT)
    }));
    let before = DEV_OPENS.load(Ordering::Relaxed);
    crate::world::bkl_enter();
    let r = forward(&frame(257, [AT_FDCWD as i64 as u64, p(), 0o2, 0, 0, 0]));
    // (the host's stub device open answers ENXIO; what matters: no walk, the device code ran)
    assert_eq!(r, Some(-6));
    assert_eq!(DEV_OPENS.load(Ordering::Relaxed), before + 1);
}

#[test]
fn the_initial_namespaces_fuse_mounts_are_written_through() {
    // w31-m: it touches the fakes and globals the world tests use (the test lock)
    let _serial = crate::world::serial();
    crate::fake::user_space_on();
    let mut m = LxNs0Fuse { req: 7, mountpoint: 40, root: (1 << 62) | (0x8001 << 40) | 1, flags: 6, uid: 1000, gid: 1000, other: 0, path_kind: LX_FHP_ABS, path_len: 0, fstype_len: 0, source_len: 0, blk: 0, path: [0; LX_FH_PATH_MAX], fstype: [0; LX_NS0FUSE_NAME_MAX], source: [0; LX_NS0FUSE_NAME_MAX] };
    let p = b"/run/user/1000/../1000/doc";
    m.path[..p.len()].copy_from_slice(p);
    m.path_len = p.len() as u32;
    let ptr = Box::leak(Box::new(m)) as *const LxNs0Fuse as u64;
    // (a request not the service's: refused)
    assert_eq!(ns0fuse(LX_NS0FUSE_ADD, ptr, &|_| false), ESRCH);
    assert_eq!(ns0fuse(LX_NS0FUSE_ADD, ptr, &|_| true), 0);
    let root = (1u64 << 62) | (0x8001 << 40) | 1;
    assert!(crate::compat::linux::fuse::NS0_RECORDS.lock().iter().any(|r| r.0 == 40 && r.1 == root && r.2 == "/run/user/1000/doc"));
    assert_eq!(ns0fuse(LX_NS0FUSE_REMOVE, root, &|_| true), 0);
    assert_eq!(ns0fuse(LX_NS0FUSE_REMOVE, root, &|_| true), ENOENT);
    assert_eq!(ns0fuse(9, 0, &|_| true), EINVAL);
}
// wave10 GV2 end


#[test]
fn calls_the_service_would_send_back_stay_in_the_kernel() {
    let sim = world();
    claim_nr(4);
    claim_nr(87);
    let n = StdArc::new(StdAtomicU64::new(0));
    let n2 = n.clone();
    start(&sim, LXS_VFS, 400, 1, true, handler(move |_| {
        n2.fetch_add(1, Ordering::AcqRel);
        (0, 0)
    }));
    // (wave9 G9-C: the kernel has no inotify instances of its own any more, so a caller's
    // unlink is never kept for them: both go to the service)
    crate::fake::FS_FLAGS.store(4, Ordering::Release);
    crate::world::bkl_enter();
    assert_eq!(forward(&frame(4, [p(), o(), 0, 0, 0, 0])), Some(0));
    assert_eq!(forward(&frame(87, [p(), 0, 0, 0, 0, 0])), Some(0));
    crate::world::bkl_exit();
    assert_eq!(n.load(Ordering::Acquire), 2);
    assert_eq!(KEPT_BY[5].load(Ordering::Relaxed), 0);
    // FUSE mounts of the initial namespace: the service has the table now (wave7 G7-7)
    crate::fake::FS_FLAGS.store(16, Ordering::Release);
    crate::world::bkl_enter();
    assert_eq!(forward(&frame(4, [p(), o(), 0, 0, 0, 0])), Some(0));
    assert_eq!(n.load(Ordering::Acquire), 3);
    assert!(kernel_by_nr(8).starts_with("vfs to kernel by call"));
    assert_eq!(kernel_mask(332) & LX_FS_INOTIFY, 0);
    // wave9 G6b-3: vfs-server checks Landlock and ABAC for what it serves; the rest stays
    assert_eq!(kernel_mask(257) & (LX_FS_LANDLOCK | LX_FS_ABAC), 0);
    assert_ne!(kernel_mask(257) & LX_FS_FANOTIFY, 0);
    assert_eq!(kernel_mask(87) & (LX_FS_LANDLOCK | LX_FS_ABAC), 0);
    assert_eq!(kernel_mask(165) & LX_FS_LANDLOCK, 0);
    assert_eq!(kernel_mask(21) & LX_FS_ABAC, 0);
    // wave10 GV1: mknod, linkat, the xattr calls and utime(s) are served (and checked) there too
    assert_eq!(kernel_mask(133) & (LX_FS_LANDLOCK | LX_FS_ABAC), 0, "mknod is served");
    assert_eq!(kernel_mask(265) & LX_FS_LANDLOCK, 0, "linkat is served");
    assert_eq!(kernel_mask(188) & LX_FS_ABAC, 0, "setxattr is served");
    assert_eq!(kernel_mask(235) & LX_FS_LANDLOCK, 0, "utimes is served");
    assert_ne!(kernel_mask(87) & LX_FS_FOREIGN, 0, "a foreign root stays the kernel's");
}

#[test]
fn creating_opens_of_policy_callers_go_to_the_service() {
    // wave9 G6b-3 kept them here (vfs-server sent them back); wave10 GV1: vfs-server makes
    // files, checking Landlock and ABAC itself
    let mut c = LxCall::EMPTY;
    c.nr = 257;
    c.fs_flags = LX_FS_LANDLOCK;
    assert!(!kernel_only(&c), "a plain open is checked by vfs-server");
    c.args[2] = 0o100 | 1;
    assert!(!kernel_only(&c));
    c.nr = 2;
    c.args = [0, 0o100, 0, 0, 0, 0];
    c.fs_flags = LX_FS_ABAC;
    assert!(!kernel_only(&c));
    c.fs_flags = 0;
    assert!(!kernel_only(&c), "a caller without rules: vfs-server walks first");
}

// wave10 GV1 begin
#[test]
fn path_calls_are_counted_unclaimed_but_not_data_calls() {
    // w31-m: it touches the fakes and globals the world tests use (the test lock)
    let _serial = crate::world::serial();
    assert!(is_path_call(257) && is_path_call(133) && is_path_call(188) && is_path_call(80));
    assert!(!is_path_call(74) && !is_path_call(285) && !is_path_call(217) && !is_path_call(78), "data and directory reads");
    assert!(!is_path_call(0) && !is_path_call(202) && !is_path_call(600));
    count_unclaimed(259);
    count_unclaimed(202);
    let s = kernel_by_nr(64);
    assert!(s.starts_with("vfs to kernel by call (nr:sent/kept/unclaimed):"), "{}", s);
    assert!(s.contains(" 259:0/0/1") || s.contains(" 259:0/0/"), "{}", s);
    assert!(!s.contains(" 202:"), "{}", s);
}

#[test]
fn label_changes_reach_the_kernels_abac_caches() {
    // w31-m: it touches the fakes and globals the world tests use (the test lock)
    let _serial = crate::world::serial();
    crate::fake::reset();
    assert_eq!(changed(42, crate::ipc::protocol::LX_FHC_LABELS | LX_FHC_ATTR, 0), 0);
    crate::fake::rec(|r| {
        assert!(r.fs_forgot.contains(&(0, 64)), "labels forgotten");
        assert!(r.fs_forgot.contains(&(42, 3)), "the object's attributes forgotten");
    });
}

#[test]
fn the_tmem_sub_ops_vfs_server_uses() {
    // w31-m: it touches the fakes and globals the world tests use (the test lock)
    let _serial = crate::world::serial();
    use crate::ipc::protocol::{LX_TMEM_MAY_MOVE, LX_TMEM_MNT, LX_TMEM_TIMES, LX_TMEM_TRUNC, LX_TMEM_UNLINKED};
    crate::fake::reset();
    // (no in-memory files here: the stub's tmem is off)
    assert_eq!(tmem(LX_TMEM_MNT, 0, 0), -2, "the initial namespace has no tmpfs mounts");
    assert_eq!(tmem(LX_TMEM_MNT, 5 << 32 | 8, 0), -2, "not a tmpfs");
    assert_eq!(tmem(LX_TMEM_TRUNC, 99, 0), -2, "not an in-memory file");
    assert_eq!(tmem(LX_TMEM_TIMES, 99, 0), 0);
    assert_eq!(tmem(LX_TMEM_MAY_MOVE, 99, 1), 0);
    assert_eq!(tmem(LX_TMEM_UNLINKED, 99, 0), 0);
    crate::fake::rec(|r| assert!(r.fs_forgot.contains(&(99, 7))));
}

#[test]
fn device_programs_mark_mknod_calls() {
    // w31-m: it touches the fakes and globals the world tests use (the test lock)
    let _serial = crate::world::serial();
    let mut c = LxCall::EMPTY;
    c.nr = 133;
    crate::fake::FS_FLAGS.store(64, Ordering::Release);
    let f = fs_flags_global(&mut c);
    assert_ne!(f & crate::ipc::protocol::LX_FS_DEVCG, 0);
    c.nr = 87;
    assert_eq!(fs_flags_global(&mut c) & crate::ipc::protocol::LX_FS_DEVCG, 0, "only mknod");
    crate::fake::FS_FLAGS.store(0, Ordering::Release);
    c.nr = 259;
    assert_eq!(fs_flags_global(&mut c) & crate::ipc::protocol::LX_FS_DEVCG, 0);
}
// wave10 GV1 end

#[test]
fn landlocks_truncate_refusal_goes_with_the_handle() {
    // wave9 G6b-3: LX_FH_NOTRUNC at install, shown again in the handle's flags
    let mut t = crate::fs::FdTable::new();
    let mut d = LxFhDesc::EMPTY;
    d.ino = 77;
    d.flags = crate::ipc::protocol::LX_FH_NOTRUNC | 2;
    d.path_len = 2;
    d.path[..2].copy_from_slice(b"/f");
    let fd = install_in(&mut t, &d).unwrap();
    let f = match t.get(fd) {
        Some(FileDescriptor::Vnode(f)) => f.clone(),
        _ => unreachable!(),
    };
    assert!(f.lock().no_truncate);
    let i = info_of_open(&f.lock()).unwrap();
    assert_eq!(i.flags & crate::ipc::protocol::LX_FH_NOTRUNC, crate::ipc::protocol::LX_FH_NOTRUNC);
    assert_eq!(i.flags & 3, 2);
    d.flags = 0;
    let fd = install_in(&mut t, &d).unwrap();
    if let Some(FileDescriptor::Vnode(f)) = t.get(fd) {
        assert!(!f.lock().no_truncate);
        assert_eq!(info_of_open(&f.lock()).unwrap().flags & crate::ipc::protocol::LX_FH_NOTRUNC, 0);
    }
}


#[test]
fn a_call_on_an_o_path_descriptor_is_the_kernels() {
    let mut t = crate::fs::FdTable::new();
    let v = vnode(50, true, "/d");
    if let FileDescriptor::Vnode(f) = &v {
        f.lock().flags = 0o10000000 | 0o200000;
    }
    t.set_fd(3, Some(v));
    let mut c = LxCall::EMPTY;
    c.args[0] = 3;
    assert!(fill(&mut c, &t, Shape::Handle, true).unwrap().is_none());
    // (as a directory for *at calls it still serves)
    fill(&mut c, &t, Shape::At0, true).unwrap().unwrap();
    assert_eq!(c.at_kind, LX_AT_DIR);
}

#[test]
fn claims_and_the_routing_switch_do_not_race() {
    let _sim = world();
    claim_nr(4);
    crate::lx::tests::clear_forwarding();
    claim_nr(6);
    // (wave9 G9-C: `lx=kernel` leaves the file service forwarded)
    assert_ne!(entry(4), 0);
    assert_ne!(entry(6), 0);
    set_forwarding();
    assert_ne!(entry(4), 0);
    assert_ne!(entry(6), 0);
}

// wave9 G6b-1 begin: inotify/fanotify calls go to vfs-server
#[test]
fn notify_calls_shapes_and_no_kernel_bits() {
    for nr in [253u64, 294, 300, 254, 255] {
        assert_eq!(shape(nr), Some(Shape::Notify));
        assert!(is_notify_call(nr));
        assert_eq!(kernel_mask(nr), 0);
    }
    assert_eq!(shape(301), Some(Shape::NotifyAt3));
    assert!(is_notify_call(301) && kernel_mask(301) == 0);
    assert!(takes_notify_obj(254) && takes_notify_obj(255) && takes_notify_obj(301));
    assert!(!takes_notify_obj(253) && !takes_notify_obj(294) && !takes_notify_obj(300));
    assert!(!is_notify_call(257) && kernel_mask(257) != 0);
    // claimed like any file-service call: the routing entry names vfs-server
    assert_eq!(entry_for(254) & T_VFS, if claimed(254) { T_VFS } else { 0 });
}

#[test]
fn notify_call_on_a_non_object_stays_in_the_kernel() {
    // `inotify_add_watch(0, ...)`: descriptor 0 is no vfs-server object, so `fill` leaves the
    // call to the kernel (its own instance, or EBADF/EINVAL there)
    let t = crate::fs::FdTable::new();
    let mut c = LxCall::EMPTY;
    c.nr = 254;
    c.args[0] = 0;
    assert!(matches!(fill(&mut c, &t, Shape::Notify, true), Ok(None)));
    // `inotify_init1` has no object: filled
    let mut c = LxCall::EMPTY;
    c.nr = 294;
    assert!(matches!(fill(&mut c, &t, Shape::Notify, true), Ok(Some(_))));
}
// wave9 G6b-1 end

// wave9 GP2 begin: open's handle made from the answer
#[test]
fn an_open_answered_with_a_handle_gets_it_in_the_callers_table() {
    let sim = world();
    claim_nr(2);
    let calls = seen();
    let c2 = calls.clone();
    start(&sim, LXS_VFS, 400, 1, true, handler(move |s| {
        c2.lock().unwrap().push(s.call);
        s.set_redir_obj(4242);
        (LX_REDIR_FH as i64 | (5i64 | 1 << 16) << 32, LX_REPLY_REDIRECT)
    }));
    crate::world::bkl_enter();
    let fd = forward(&frame(2, [p(), 0o2000000 | 0o200000, 0, 0, 0, 0])).expect("answered");
    assert!(calls.lock().unwrap()[0].flags & LX_CALL_FHANSWER != 0);
    crate::task::with_current_fds_mut(|t| {
        match t.get(fd as usize) {
            Some(FileDescriptor::Vnode(f)) => {
                let f = f.lock();
                assert_eq!((f.ino, f.mnt, f.is_dir, f.path.as_str()), (4242, 5, true, "/etc/hosts"));
            }
            _ => panic!("no handle"),
        }
        assert!(t.cloexec.contains(&(fd as usize)));
    });
    assert_eq!(SERVED.load(Ordering::Relaxed), 1);
}

#[test]
fn a_handle_answer_is_coded_below_every_result() {
    let mut c = LxCall::EMPTY;
    c.nr = 257;
    // (not allowed by the call, or an inode too large: the kernel answers)
    assert_eq!(fh_answer(&c, (LX_REDIR_FH as u64 | 3 << 32, 9)), LX_TO_KERNEL);
    c.flags = LX_CALL_FHANSWER;
    assert_eq!(fh_answer(&c, (LX_REDIR_FH as u64, 1 << 45)), LX_TO_KERNEL);
    assert_eq!(fh_answer(&c, (LX_REDIR_FH as u64, 0)), LX_TO_KERNEL);
    let r = fh_answer(&c, (LX_REDIR_FH as u64 | (0xFFFF | 1 << 16) << 32, (1 << 45) - 1));
    assert!(r < -4200);
    assert_eq!(fh_decode(r), Some(((1 << 45) - 1, 0xFFFF, true)));
    assert_eq!(fh_decode(fh_answer(&c, (LX_REDIR_FH as u64 | 2 << 32, 7))), Some((7, 2, false)));
    for v in [0i64, 5, -1, -4095, -4102, i64::MAX] {
        assert_eq!(fh_decode(v), None);
    }
    c.nr = 4;
    assert_eq!(fh_answer(&c, (LX_REDIR_FH as u64, 9)), LX_TO_KERNEL);
}
// wave9 GP2 end

// wave9 GP2: on the lock-free path the handle goes to the ordinary path, which makes it
// without asking the file service again
#[test]
fn a_handle_answer_on_the_lock_free_path_is_made_on_the_ordinary_path() {
    let sim = world();
    claim_nr(257);
    let n = StdArc::new(StdAtomicU64::new(0));
    let n2 = n.clone();
    start(&sim, LXS_VFS, 400, 1, true, handler(move |s| {
        n2.fetch_add(1, Ordering::AcqRel);
        s.set_redir_obj(77);
        (LX_REDIR_FH as i64 | 3i64 << 32, LX_REPLY_REDIRECT)
    }));
    let f = frame(257, [(-100i64) as u64, p(), 0, 0, 0, 0]);
    assert!(fast_entry(&f).is_none());
    assert_eq!(n.load(Ordering::Acquire), 1);
    crate::world::bkl_enter();
    let fd = forward(&f).expect("made");
    assert_eq!(n.load(Ordering::Acquire), 1);
    crate::task::with_current_fds_mut(|t| match t.get(fd as usize) {
        Some(FileDescriptor::Vnode(v)) => {
            let v = v.lock();
            assert_eq!((v.ino, v.mnt, v.is_dir), (77, 3, false));
        }
        _ => panic!("no handle"),
    });
    // (taken once: the next ordinary call asks the service)
    assert!(forward(&f).is_some());
    assert_eq!(n.load(Ordering::Acquire), 2);
}

// wave11 GK (review 1): only file-service numbers not yet claimed wait for vfs-server's
// first start; the kernel's own calls (mmap 9, futex 202, brk 12, clock_gettime 228) never do
#[test]
fn only_unclaimed_file_numbers_are_claimable() {
    let _sim = world();
    for nr in [9u64, 202, 12, 228, 0, 1] {
        assert!(!claimable(nr), "nr {}", nr);
    }
    assert!(claimable(257) || claimed(257));
    assert_eq!(claimable(257), !claimed(257));
}

// wave12 GFS: the FreeBSD private numbers with a shape (getfsstat, pathconf, fpathconf,
// __realpathat, getdirentries) are claimed and routed through `PRIV`
#[test]
fn freebsd_private_numbers_are_file_calls() {
    let _sim = world();
    use crate::ipc::protocol::{LX_FBSD_FPATHCONF, LX_FBSD_GETDIRENTRIES, LX_FBSD_GETFSSTAT, LX_FBSD_PATHCONF, LX_FBSD_PROCCTL, LX_FBSD_REALPATHAT, LX_FBSD_SYSCTL};
    assert_eq!(shape(LX_FBSD_GETFSSTAT), Some(Shape::Path));
    assert_eq!(shape(LX_FBSD_PATHCONF), Some(Shape::Path));
    assert_eq!(shape(LX_FBSD_FPATHCONF), Some(Shape::At0));
    assert_eq!(shape(LX_FBSD_REALPATHAT), Some(Shape::At0));
    assert_eq!(shape(LX_FBSD_GETDIRENTRIES), Some(Shape::Handle));
    assert_eq!(shape(LX_FBSD_SYSCTL), None, "lx-proc's, not a file call");
    assert_eq!(fbsd_bit(LX_FBSD_GETFSSTAT), Some(1 << 2));
    assert_eq!(fbsd_bit(LX_FBSD_PROCCTL), None);
    assert_eq!(fbsd_bit(4), None, "a Linux number");
    assert_eq!(claim(LX_FBSD_GETDIRENTRIES, true), 0);
    assert!(claimed(LX_FBSD_GETDIRENTRIES));
    assert_ne!(super::super::entry(LX_FBSD_GETDIRENTRIES) & T_VFS, 0, "routed to the file service");
    assert_eq!(claim(LX_FBSD_GETDIRENTRIES, false), 0);
    assert!(!claimed(LX_FBSD_GETDIRENTRIES));
    assert_eq!(super::super::entry(LX_FBSD_GETDIRENTRIES), 0, "back to the kernel (ENOSYS)");
    assert_eq!(claim(LX_FBSD_SYSCTL, true), EINVAL);
}

// wave12 GFS: `LX_FH_KSTAT`: the kernel's stat of any descriptor of the caller, for the
// file service answering FreeBSD's fstat
#[test]
fn the_service_gets_the_kernels_stat_of_a_callers_descriptor() {
    let sim = world();
    claim_nr(262);
    let out = StdArc::new(StdAtomicU64::new(0));
    let o2 = out.clone();
    start(&sim, LXS_VFS, 400, 1, true, handler(move |s| {
        let mut b = [0u8; 144];
        let r = obj::obj_ctl(crate::ipc::protocol::LX_FH_KSTAT, s.call.id, s.call.args[0], b.as_mut_ptr() as u64);
        o2.store(if r == 0 { u64::from_le_bytes(b[8..16].try_into().unwrap()) } else { r as u64 }, Ordering::Release);
        // (a descriptor the caller does not have)
        assert_eq!(obj::obj_ctl(crate::ipc::protocol::LX_FH_KSTAT, s.call.id, 77, b.as_mut_ptr() as u64), EBADF);
        (0, 0)
    }));
    crate::world::bkl_enter();
    crate::task::with_current_fds_mut(|t| t.set_fd(5, Some(vnode(4321, false, "/f"))));
    assert_eq!(forward(&frame(262, [5, 0, o(), 0x1000, 0, 0])), Some(0));
    assert_eq!(out.load(Ordering::Acquire), 4321);
    // Only the service's own requests
    assert_eq!(ctl(svc::host_of(LXS_VFS), crate::ipc::protocol::LX_FH_KSTAT, 1 << LX_REQ_SVC_SHIFT, 3, 0), ESRCH);
}

// wave24 24-O begin: the generation of an open's handle (docs/path-cache-design.md 9)
#[test]
fn a_handle_answer_carries_32_bits_of_generation() {
    for (ino, mnt, dir, gen) in [(1u64, 0u16, false, 0u64), ((1 << 45) - 1, 0xFFFF, true, 0xFFFF_FFFF), (4242, 5, true, 0x7FFFF), (7, 2, false, 0x80000), (9, 1, false, 0x1_2345_6789)] {
        let (obj, tail) = fh_gen_pack(ino, mnt, dir, gen);
        assert_eq!(fh_gen_unpack(obj, tail), (ino, mnt, dir, gen & 0xFFFF_FFFF));
        assert!(tail < 1 << 30, "the tail keeps its top bits free");
    }
    // (an answer without generation bits, from an older vfs-server: generation 0)
    assert_eq!(fh_gen_unpack(4242, 5 | 1 << 16), (4242, 5, true, 0));
}

#[test]
fn install_refuses_a_handle_of_a_replaced_object() {
    let _sim = world();
    let mut t = crate::fs::FdTable::new();
    crate::fs::STALE_GEN.store(77, Ordering::Relaxed);
    let mut d = desc(40, false, LX_FHP_ABS, 0, b"/tmp/r", 0);
    d.gen = 77;
    assert_eq!(install_in(&mut t, &d), Err(-116));
    assert!(t.fds.iter().all(|s| !matches!(s, Some(FileDescriptor::Vnode(f)) if f.lock().ino == 40)));
    d.gen = 78;
    let fd = install_in(&mut t, &d).unwrap();
    assert!(matches!(t.get(fd), Some(FileDescriptor::Vnode(f)) if f.lock().ino == 40));
    assert!(crate::fake::rec(|r| r.open_gens.contains(&(40, 78))));
    crate::fs::STALE_GEN.store(0, Ordering::Relaxed);
}

// review 1: a working directory the walk saw is checked against its generation (a newer
// object under the number: ESTALE, the working directory stays); no reference is kept
#[test]
fn chdir_refuses_a_replaced_directory() {
    let _sim = world();
    let mut t = crate::fs::FdTable::new();
    t.cwd_path = "/home".into();
    t.cwd_ino = 7;
    crate::fs::STALE_GEN.store(55, Ordering::Relaxed);
    let mut d = desc(30, true, LX_FHP_CWD, 0, b"u", 0);
    d.gen = 55;
    assert_eq!(chdir_in(&mut t, &d), Err(-116));
    assert_eq!((t.cwd_ino, t.cwd_path.as_str()), (7, "/home"));
    d.gen = 56;
    assert_eq!(chdir_in(&mut t, &d), Ok(()));
    assert_eq!((t.cwd_ino, t.cwd_path.as_str()), (30, "/home/u"));
    assert!(crate::fake::rec(|r| r.open_gens.contains(&(30, 56)) && r.released.contains(&30)));
    // (no generation: no check, as before)
    d.gen = 0;
    d.ino = 31;
    assert_eq!(chdir_in(&mut t, &d), Ok(()));
    assert!(crate::fake::rec(|r| !r.open_gens.iter().any(|g| g.0 == 31)));
    crate::fs::STALE_GEN.store(0, Ordering::Relaxed);
}

#[test]
fn an_open_answered_with_a_replaced_object_is_asked_again_without_caches() {
    let sim = world();
    claim_nr(2);
    crate::fs::STALE_GEN.store(91, Ordering::Relaxed);
    let calls = seen();
    let c2 = calls.clone();
    start(&sim, LXS_VFS, 400, 1, true, handler(move |s| {
        let n = {
            let mut v = c2.lock().unwrap();
            v.push(s.call);
            v.len()
        };
        // the first answer names the old object (generation 91, refused), the second the new
        let (obj, tail) = fh_gen_pack(4243, 5, false, if n == 1 { 91 } else { 92 });
        s.set_redir_obj(obj);
        (LX_REDIR_FH as i64 | (tail as i64) << 32, LX_REPLY_REDIRECT)
    }));
    crate::world::bkl_enter();
    let before = crate::lx::fileh::STALE_RETRIES[0].load(Ordering::Relaxed);
    let fd = forward(&frame(2, [p(), 0o2000000, 0, 0, 0, 0])).expect("answered");
    assert!(fd >= 0, "{}", fd);
    let v = calls.lock().unwrap().clone();
    assert_eq!(v.len(), 2);
    assert!(v[0].flags & LX_CALL_NOCACHE == 0 && v[1].flags & LX_CALL_NOCACHE != 0);
    assert_eq!(crate::lx::fileh::STALE_RETRIES[0].load(Ordering::Relaxed), before + 1);
    assert!(crate::fake::rec(|r| r.open_gens.contains(&(4243, 92))));
    crate::fs::STALE_GEN.store(0, Ordering::Relaxed);
}
// wave24 24-O end

// wave24 24-O: a handle the lock-free path stashed on one CPU whose call's ordinary path ran
// on another (the thread moved) is never taken by a later call of the thread with the same
// path buffer and flags back on the first CPU (it named whatever the buffer held then)
#[test]
fn a_stash_left_on_another_cpu_is_never_taken_later() {
    use crate::arch::percpu::CPU;
    let sim = world();
    claim_nr(257);
    let n = StdArc::new(StdAtomicU64::new(0));
    let n2 = n.clone();
    start(&sim, LXS_VFS, 400, 1, true, handler(move |s| {
        let k = n2.fetch_add(1, Ordering::AcqRel) + 1;
        let (obj, tail) = fh_gen_pack(500 + k, 3, false, 0);
        s.set_redir_obj(obj);
        (LX_REDIR_FH as i64 | (tail as i64) << 32, LX_REPLY_REDIRECT)
    }));
    let f = frame(257, [(-100i64) as u64, p(), 0, 0, 0, 0]);
    CPU.store(1, Ordering::Relaxed);
    assert!(fast_entry(&f).is_none());
    assert_eq!(n.load(Ordering::Acquire), 1);
    // the ordinary path on CPU 0: no stash here, the call is sent again (object 502)
    CPU.store(0, Ordering::Relaxed);
    crate::world::bkl_enter();
    let fd = forward(&f).expect("made");
    assert_eq!(n.load(Ordering::Acquire), 2);
    let ino_of = |fd: i64| crate::task::with_current_fds_mut(|t| match t.get(fd as usize) {
        Some(FileDescriptor::Vnode(v)) => v.lock().ino,
        _ => 0,
    });
    assert_eq!(ino_of(fd), 502);
    // back on CPU 1: the stash of the first call (object 501) is gone
    CPU.store(1, Ordering::Relaxed);
    let fd = forward(&f).expect("made");
    assert_eq!(n.load(Ordering::Acquire), 3);
    assert_eq!(ino_of(fd), 503);
    CPU.store(0, Ordering::Relaxed);
}
