//! wave13 GFX: Capsicum's kernel glue (`src/personality/fbsd_cap.rs`) and the rights in the
//! descriptor table (`src/fs/fd.rs`): limits, gets, dup/dup2/F_DUPFD/fork copies, slot
//! reuse, the gate's decisions (rights, capability mode, strict-relative lookups) and the
//! rights a new descriptor inherits.

use std::sync::Mutex;

use hydra_hosttests_t33::arch::syscall::SyscallFrame;
use hydra_hosttests_t33::fake;
use hydra_hosttests_t33::fs::FileDescriptor;
use hydra_hosttests_t33::personality::fbsd_cap::{self as cap, *};
use hydra_hosttests_t33::personality::fbsd_cap_rules::*;

fn serial() -> std::sync::MutexGuard<'static, ()> {
    static L: Mutex<()> = Mutex::new(());
    let g = L.lock().unwrap_or_else(|e| e.into_inner());
    fake::reset();
    fake::PROCS.lock().clear();
    fake::PROCS.lock().insert(1, fake::Process { pid: 1, ..Default::default() });
    g
}

fn call(id: u16, a: [u64; 6]) -> i64 {
    let mut f = SyscallFrame::default();
    cap::local_call(id, &mut f, a).r
}

fn limit(fd: u64, r: Rights) -> i64 {
    let w = r.0;
    call(L_CAP_RIGHTS_LIMIT, [fd, w.as_ptr() as u64, 0, 0, 0, 0])
}

fn rights_of(fd: u64) -> Rights {
    let mut w = [0u64; 2];
    assert_eq!(call(L_CAP_RIGHTS_GET, [0, fd, w.as_mut_ptr() as u64, 0, 0, 0]), 0);
    Rights(w)
}

fn gate(nr: u64, a: [u64; 6]) -> Result<Passed, i64> {
    cap::gate(nr, &a, &SyscallFrame::default())
}

fn set_capmode(on: bool) {
    if on {
        fake::with_current_fds_mut(|t| t.set_cap_mode());
    } else {
        // (capability mode is never left: a fresh table stands for another process)
        fake::with_current_fds_mut(|t| *t = hydra_hosttests_t33::fs::FdTable::new_default());
    }
}

#[test]
fn limit_and_get() {
    let _g = serial();
    assert_eq!(rights_of(1), Rights::ALL);
    assert_eq!(limit(1, Rights::of(CAP_READ | CAP_FSTAT, 0)), 0);
    assert_eq!(rights_of(1), Rights::of(CAP_READ | CAP_FSTAT, 0));
    assert_eq!(limit(1, Rights::of(CAP_READ | CAP_WRITE, 0)), ENOTCAPABLE);
    assert_eq!(limit(77, Rights::of(CAP_READ, 0)), -9, "EBADF");
    // version 1 in the first word: EINVAL before anything else
    let bad = [CAP_READ | 1 << 62, capright(1, 0)];
    assert_eq!(call(L_CAP_RIGHTS_LIMIT, [1, bad.as_ptr() as u64, 0, 0, 0, 0]), -22);
    assert_eq!(call(L_CAP_RIGHTS_GET, [1, 1, 0x1000, 0, 0, 0]), -22, "version must be 0");
    assert!(ACTIVE.load(std::sync::atomic::Ordering::Relaxed));
}

#[test]
fn fcntl_and_ioctl_lists() {
    let _g = serial();
    let mut fr = 7u32;
    assert_eq!(call(L_CAP_FCNTLS_GET, [2, &mut fr as *mut u32 as u64, 0, 0, 0, 0]), 0);
    assert_eq!(fr, CAP_FCNTL_ALL);
    assert_eq!(call(L_CAP_FCNTLS_LIMIT, [2, 1 << 3, 0, 0, 0, 0]), 0);
    assert_eq!(call(L_CAP_FCNTLS_LIMIT, [2, 1 << 4, 0, 0, 0, 0]), ENOTCAPABLE);
    assert_eq!(call(L_CAP_FCNTLS_LIMIT, [2, 1 << 40, 0, 0, 0, 0]), -22);
    assert_eq!(call(L_CAP_IOCTLS_GET, [2, 0, 0, 0, 0, 0]), CAP_IOCTLS_ALL);
    let cmds = [0x4004667fu64, 0x8004667e];
    assert_eq!(call(L_CAP_IOCTLS_LIMIT, [2, cmds.as_ptr() as u64, 2, 0, 0, 0]), 0);
    let mut out = [0u64; 4];
    assert_eq!(call(L_CAP_IOCTLS_GET, [2, out.as_mut_ptr() as u64, 1, 0, 0, 0]), 2, "count even when the buffer is short");
    assert_eq!(out[0], 0x4004667f);
    assert_eq!(out[1], 0);
    assert_eq!(call(L_CAP_IOCTLS_LIMIT, [2, 0, 0, 0, 0, 0]), 0, "no ioctl at all");
    assert_eq!(call(L_CAP_IOCTLS_GET, [2, 0, 0, 0, 0, 0]), 0);
}

#[test]
fn table_copies_and_clears() {
    let _g = serial();
    assert_eq!(limit(0, Rights::of(CAP_READ, 0)), 0);
    let r = Rights::of(CAP_READ, 0);
    fake::with_current_fds_mut(|t| {
        let d = t.dup_from(0, 10).unwrap();
        assert_eq!(t.cap_get(d).unwrap().rights, r, "dup / F_DUPFD");
        t.dup2(0, 20).unwrap();
        assert_eq!(t.cap_get(20).unwrap().rights, r, "dup2");
        t.dup2(1, 20).unwrap();
        assert!(t.cap_get(20).is_none(), "dup2 of an unlimited one over a limited one");
        let child = t.fork_copy();
        assert_eq!(child.cap_get(0).unwrap().rights, r, "fork");
        t.close(0).unwrap();
        assert!(t.cap_get(0).is_none(), "close");
        let n = t.alloc_fd(FileDescriptor::ConsoleIn).unwrap();
        assert_eq!(n, 0);
        assert!(t.cap_get(0).is_none(), "a new descriptor in the slot has every right");
        assert!(t.caps_used(), "fd 10 still limited");
        t.set_fd(10, Some(FileDescriptor::ConsoleOut));
        assert!(!t.caps_used());
    });
}

#[test]
fn gate_rights() {
    let _g = serial();
    ACTIVE.store(true, std::sync::atomic::Ordering::Relaxed);
    assert!(gate(4, [1, 0, 1, 0, 0, 0]).is_ok(), "nothing limited");
    assert_eq!(limit(1, Rights::of(CAP_READ | CAP_FCNTL, CAP_IOCTL)), 0);
    assert_eq!(gate(4, [1, 0, 1, 0, 0, 0]).err(), Some(ENOTCAPABLE), "write");
    assert!(gate(3, [1, 0, 1, 0, 0, 0]).is_ok(), "read");
    assert!(gate(6, [1, 0, 0, 0, 0, 0]).is_ok(), "close");
    assert!(gate(4, [2, 0, 1, 0, 0, 0]).is_ok(), "another descriptor");
    // fcntl list
    assert!(gate(92, [1, 4, 0, 0, 0, 0]).is_ok());
    assert_eq!(call(L_CAP_FCNTLS_LIMIT, [1, 1 << 3, 0, 0, 0, 0]), 0);
    assert_eq!(gate(92, [1, 4, 0, 0, 0, 0]).err(), Some(ENOTCAPABLE), "F_SETFL");
    assert!(gate(92, [1, 3, 0, 0, 0, 0]).is_ok(), "F_GETFL");
    // ioctl list
    let cmds = [0x4004667fu64];
    assert_eq!(call(L_CAP_IOCTLS_LIMIT, [1, cmds.as_ptr() as u64, 1, 0, 0, 0]), 0);
    assert!(gate(54, [1, 0x4004667f, 0, 0, 0, 0]).is_ok());
    assert_eq!(gate(54, [1, 0x8004667e, 0, 0, 0, 0]).err(), Some(ENOTCAPABLE));
    assert!(gate(54, [1, 0x20006601, 0, 0, 0, 0]).is_ok(), "FIOCLEX needs nothing");
}

#[test]
fn gate_capmode() {
    let _g = serial();
    ACTIVE.store(true, std::sync::atomic::Ordering::Relaxed);
    assert_eq!(call(L_CAP_ENTER, [0; 6]), 0);
    assert!(fake::with_current_fds_mut(|t| t.cap_mode()));
    let mut m = 9u32;
    assert_eq!(call(L_CAP_GETMODE, [&mut m as *mut u32 as u64, 0, 0, 0, 0, 0]), 0);
    assert_eq!(m, 1);
    assert_eq!(gate(5, [0x1000, 0, 0, 0, 0, 0]).err(), Some(ECAPMODE), "open");
    assert_eq!(gate(59, [0; 6]).err(), Some(ECAPMODE), "execve");
    assert!(gate(3, [0, 0, 1, 0, 0, 0]).is_ok());
    let p = b"f\0";
    let at = |path: &[u8]| [(-100i64) as u64, path.as_ptr() as u64, 0, 0, 0, 0];
    assert_eq!(gate(499, at(p)).err(), Some(ECAPMODE), "AT_FDCWD");
    let below = |path: &[u8]| [3u64, path.as_ptr() as u64, 0, 0, 0, 0];
    assert!(gate(499, below(b"a/b\0")).is_ok());
    assert_eq!(gate(499, below(b"../x\0")).err(), Some(ENOTCAPABLE));
    assert_eq!(gate(499, below(b"/etc/passwd\0")).err(), Some(ENOTCAPABLE));
    assert_eq!(gate(499, below(b"lnk/escape\0")).err(), Some(ENOTCAPABLE), "a link out (the walk's EXDEV)");
    // fstatat(fd, "", st, AT_EMPTY_PATH) is the descriptor itself
    assert!(gate(552, [3, b"\0".as_ptr() as u64, 0, 0x4000, 0, 0]).is_ok());
    set_capmode(false);
    assert!(gate(499, at(p)).is_ok(), "out of capability mode");
}

#[test]
fn limited_directory_is_strict_and_inherited() {
    let _g = serial();
    ACTIVE.store(true, std::sync::atomic::Ordering::Relaxed);
    let dir = Rights::of(CAP_LOOKUP | CAP_READ | CAP_FSTAT, 0);
    assert_eq!(limit(0, dir), 0);
    let ok = gate(499, [0, b"a\0".as_ptr() as u64, 0, 0, 0, 0]).expect("lookup+read");
    assert_eq!(gate(499, [0, b"a\0".as_ptr() as u64, 1, 0, 0, 0]).err(), Some(ENOTCAPABLE), "O_WRONLY needs CAP_WRITE");
    assert_eq!(gate(499, [0, b"../a\0".as_ptr() as u64, 0, 0, 0, 0]).err(), Some(ENOTCAPABLE));
    // the new descriptor (say 1) takes the directory's rights
    cap::after(499, ok, 1);
    assert_eq!(rights_of(1), dir);
    // a failed call gives nothing
    cap::after(499, ok, -2);
    // accept copies the listening socket's rights
    assert_eq!(limit(2, Rights::of(CAP_ACCEPT | CAP_READ, 0)), 0);
    let acc = gate(30, [2, 0, 0, 0, 0, 0]).unwrap();
    fake::with_current_fds_mut(|t| t.alloc_fd_from(FileDescriptor::ConsoleIn, 5).unwrap());
    cap::after(30, acc, 5);
    assert_eq!(rights_of(5), Rights::of(CAP_ACCEPT | CAP_READ, 0));
}

#[test]
fn scm_rights_carry_limits() {
    let _g = serial();
    ACTIVE.store(true, std::sync::atomic::Ordering::Relaxed);
    let e = CapEntry { rights: Rights::of(CAP_READ, 0), fcntls: 0, ioctls: Some(vec![]) };
    cap::on_take(4242, Some(e.clone()));
    fake::with_current_fds_mut(|t| {
        let n = t.alloc_fd_from(FileDescriptor::ConsoleIn, 7).unwrap();
        cap::on_give(4242, t, n);
        assert_eq!(t.cap_get(n), Some(&e));
        // given once only
        let m = t.alloc_fd_from(FileDescriptor::ConsoleIn, 8).unwrap();
        cap::on_give(4242, t, m);
        assert!(t.cap_get(m).is_none());
    });
    cap::on_take(4343, Some(e));
    cap::on_drop(4343);
    fake::with_current_fds_mut(|t| {
        let n = t.alloc_fd_from(FileDescriptor::ConsoleIn, 9).unwrap();
        cap::on_give(4343, t, n);
        assert!(t.cap_get(n).is_none(), "dropped");
    });
}
