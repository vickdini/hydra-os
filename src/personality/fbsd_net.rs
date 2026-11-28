//! # FreeBSD personality: sockets, `ioctl`, kqueue: the table rows and kernel handlers
//! (wave 12, Group FN)
//!
//! Decision 39: socket layouts belong to the service that owns the socket. The kernel only
//! translates what it routes on, then forwards the Linux call with `LxCall::pers` = 2:
//!
//! - `socket`/`socketpair`: the address family (FreeBSD's `AF_INET6` 28 is Linux's 10; the
//!   family picks the service) and `SOCK_CLOEXEC`/`SOCK_NONBLOCK` (descriptor flags);
//!   `accept4`'s flags likewise;
//! - the calls on a socket (`connect`, `bind`, `accept`, `getsockname`, `getpeername`,
//!   `setsockopt`, `getsockopt`, `sendto`, `recvfrom`, `sendmsg`, `recvmsg`; `listen` and
//!   `shutdown` were FK's already) are the Linux
//!   calls with the same arguments: lx-net and lx-ipc read FreeBSD's `sockaddr` (with
//!   `sa_len`), `msghdr`, `cmsghdr`, option and `MSG_*` numbers by `pers`;
//! - `ioctl` ([`super::fbsd_fnx::ioctl_route`]): the file `ioctl`s (`FIONREAD`, `FIONBIO`,
//!   `FIOCLEX`, ...) become Linux's; every other command reaches the object's owner as
//!   FreeBSD's command (terminals: tty-server; sockets: lx-net);
//! - `kqueue`, `kqueuex`, `kevent`: [`super::fbsd_kq`].
//!
//! Handler ids 120..=149 are this group's ([`local_call`], reached from
//! `fbsd_calls::local_call`).

use super::fbsd_fnx::{self as x, Ioctl};
use super::{linux_as, linux_call, local, Ret, F_RET2};
use crate::arch::syscall::SyscallFrame;

const EINVAL: i64 = -22;
const EFAULT: i64 = -14;
const EAFNOSUPPORT: i64 = -97;

/// First handler id of this group.
pub const FIRST: u16 = 120;
/// Last handler id of this group.
pub const LAST: u16 = 149;

/// Handler id: `kqueue`.
pub const L_KQUEUE: u16 = 120;
/// Handler id: `kqueuex`.
pub const L_KQUEUEX: u16 = 121;
/// Handler id: `kevent`.
pub const L_KEVENT: u16 = 122;
/// Handler id: `socket`.
pub const L_SOCKET: u16 = 123;
/// Handler id: `socketpair`.
pub const L_SOCKETPAIR: u16 = 124;
/// Handler id: `accept4`.
pub const L_ACCEPT4: u16 = 125;
/// Handler id: `ioctl`.
pub const L_IOCTL: u16 = 126;
/// Handler id: `poll`.
pub const L_POLL: u16 = 127;
/// Handler id: `ppoll`.
pub const L_PPOLL: u16 = 128;
/// Handler id: `fcntl` (record locks; everything else is FK's handler).
pub const L_FCNTL: u16 = 129;
/// Handler id: `statfs` (temporary, FS's file service takes it).
pub const L_STATFS: u16 = 130;
/// Handler id: `rfork`.
pub const L_RFORK: u16 = 131;
/// Handler id: `pdfork`.
pub const L_PDFORK: u16 = 132;
/// Handler id: `pdkill`.
pub const L_PDKILL: u16 = 133;
/// Handler id: `pdgetpid`.
pub const L_PDGETPID: u16 = 134;

/// This group's rows of the FreeBSD table: FreeBSD number, entry.
pub const ROWS: [(u16, u32); 26] = [
    // process descriptors (libcasper's zygote, daemon): the Linux layer's pidfds
    (518, local(L_PDFORK, 0)),
    (519, local(L_PDKILL, 0)),
    (520, local(L_PDGETPID, 0)),
    // wave12 FN temporary: replaced by FS's vfs-server rows (statfs by path with FK's
    // temporary struct statfs; pkg checks the cache's free space)
    (555, local(L_STATFS, 0)),
    // rfork: posix_spawn's rfork_thread(RFSPAWN) (pkg's scripts), RFPROC forks
    (251, local(L_RFORK, F_RET2)),
    // wave12 FN temporary: replaced by FS's vfs-server rows (record locks with FreeBSD's
    // struct flock for pkg's SQLite; other commands go to FK's handler)
    (92, local(L_FCNTL, 0)),
    (209, local(L_POLL, 0)),  // poll (was FK's LINUX_AS(7)): FreeBSD's event bits
    (545, local(L_PPOLL, 0)), // ppoll: FK's handler with FreeBSD's event bits around it
    (362, local(L_KQUEUE, 0)),
    (583, local(L_KQUEUEX, 0)),
    (560, local(L_KEVENT, 0)),
    (97, local(L_SOCKET, 0)),
    (135, local(L_SOCKETPAIR, 0)),
    (541, local(L_ACCEPT4, 0)),
    (54, local(L_IOCTL, 0)),
    (30, linux_as(43)),  // accept
    (98, linux_as(42)),  // connect
    (104, linux_as(49)), // bind
    (105, linux_as(54)), // setsockopt
    (118, linux_as(55)), // getsockopt
    (31, linux_as(52)),  // getpeername
    (32, linux_as(51)),  // getsockname
    (133, linux_as(44)), // sendto
    (29, linux_as(45)),  // recvfrom
    (28, linux_as(46)),  // sendmsg
    (27, linux_as(47)),  // recvmsg
];

/// Room on the caller's stack below its red zone (as `fbsd_calls::scratch`).
fn scratch(f: &SyscallFrame, len: usize) -> u64 {
    (f.rsp.wrapping_sub(512 + len as u64)) & !0xF
}

/// Runs `call` with the `pollfd` array at `fds` (`n` entries) holding Linux's event bits,
/// then puts FreeBSD's back (events as given, `revents` translated).
fn with_poll_bits(fds: u64, n: u64, call: impl FnOnce() -> Ret) -> Ret {
    if n == 0 || n > 65536 || fds == 0 {
        return call();
    }
    let Ok(mut b) = crate::compat::linux::vfs::copy_in(fds, n as usize * 8) else { return Ret::of(EFAULT) };
    let asked: alloc::vec::Vec<u16> = b.chunks_exact(8).map(|c| u16::from_le_bytes([c[4], c[5]])).collect();
    for (c, &e) in b.chunks_exact_mut(8).zip(&asked) {
        c[4..6].copy_from_slice(&x::poll_in(e).to_le_bytes());
    }
    if crate::compat::linux::vfs::copy_out(fds, &b).is_err() {
        return Ret::of(EFAULT);
    }
    let r = call();
    if let Ok(mut b) = crate::compat::linux::vfs::copy_in(fds, n as usize * 8) {
        for (c, &e) in b.chunks_exact_mut(8).zip(&asked) {
            let rev = u16::from_le_bytes([c[6], c[7]]);
            c[4..6].copy_from_slice(&e.to_le_bytes());
            c[6..8].copy_from_slice(&x::poll_out(rev, e).to_le_bytes());
        }
        let _ = crate::compat::linux::vfs::copy_out(fds, &b);
    }
    r
}

/// FreeBSD `rfork(flags)`. `RFSPAWN` (what `posix_spawn`'s `rfork_thread` asks for) and
/// `RFPROC | RFMEM | RFPPWAIT` are a `vfork`; `RFPROC` with neither `RFMEM` nor `RFTHREAD`
/// a `fork` (`RFFDG`, `RFNOWAIT` and the name/environment groups need nothing more here).
/// The child returns 0 with `rdx` nonzero (FreeBSD's "child" flag, which `rfork_thread`
/// tests), the parent the child's pid with `rdx` 0.
fn rfork(f: &mut SyscallFrame, flags: u64) -> Ret {
    const RFFDG: u64 = 1 << 2;
    const RFPROC: u64 = 1 << 4;
    const RFMEM: u64 = 1 << 5;
    const RFNOWAIT: u64 = 1 << 6;
    const RFCFDG: u64 = 1 << 12;
    const RFTHREAD: u64 = 1 << 13;
    const RFTSIGZMB: u64 = 1 << 19;
    const RFPPWAIT: u64 = 1 << 31;
    const CLONE_VM: u64 = 0x100;
    const CLONE_VFORK: u64 = 0x4000;
    const SIGCHLD: u64 = 17;
    let flags = flags as u32 as u64;
    let clone_flags = if flags == RFPPWAIT || flags & (RFPROC | RFMEM | RFPPWAIT) == RFPROC | RFMEM | RFPPWAIT {
        CLONE_VM | CLONE_VFORK | SIGCHLD
    } else if flags & RFPROC != 0 && flags & (RFMEM | RFTHREAD | RFCFDG | RFTSIGZMB) == 0 && flags & !(RFPROC | RFFDG | RFNOWAIT | RFPPWAIT | 0xf | (3 << 10)) == 0 {
        SIGCHLD | if flags & RFPPWAIT != 0 { CLONE_VFORK } else { 0 }
    } else {
        super::note_missing(251, Some(flags));
        return Ret::of(-38);
    };
    // clone(flags, stack, parent_tid (unused: no CLONE_PARENT_SETTID) = 1 so the child sees
    // rdx = 1, ...) with the caller's registers, carry clear. The stack: libc's rfork_thread
    // passes its new stack in rsi and moves the child onto it from rsi after the call
    // (FreeBSD keeps rsi): the child starts on it at once, and rsi stays as it was
    let vfork = clone_flags & CLONE_VM != 0;
    // (only libc's rfork_thread: it keeps the function in rbx = rdx and its argument in
    // r12 = rcx = r10 across the call; a plain rfork returns on the caller's own stack)
    let thread_path = f.rbx == f.rdx && f.r12 == f.r10 && f.rdx != 0;
    let stack = if vfork && thread_path && f.rsi != 0 && f.rsi < crate::memory::vm::USER_SPACE_END && f.rsi & 0xf == 0 { f.rsi } else { 0 };
    let mut g = SyscallFrame { r9: 0, r8: 0, r10: 0, rdx: 1, rsi: stack, rdi: clone_flags, rax: 56, r15: f.r15, r14: f.r14, r13: f.r13, r12: f.r12, rbp: f.rbp, rbx: f.rbx, rip: f.rip, rflags: f.rflags & !1, rsp: f.rsp };
    let r = crate::compat::linux::dispatch_linux_syscall(&mut g);
    Ret { r, r2: Some(0) }
}

/// FreeBSD `pdfork(fdp, flags)`: a `fork` whose child the parent holds as a process
/// descriptor (`*fdp`): the Linux layer's pidfd (`clone(SIGCHLD | CLONE_PIDFD)`), close-on-exec
/// only with `PD_CLOEXEC`. `PD_DAEMON` needs nothing (closing it does not kill the child here
/// in any case).
fn pdfork(f: &mut SyscallFrame, fdp: u64, flags: u64) -> Ret {
    const PD_CLOEXEC: u64 = 2;
    const CLONE_PIDFD: u64 = 0x1000;
    const SIGCHLD: u64 = 17;
    if flags & !3 != 0 {
        return Ret::of(EINVAL);
    }
    let s = scratch(f, 16);
    if crate::compat::linux::vfs::copy_out(s, &[0xffu8; 4]).is_err() {
        return Ret::of(EFAULT);
    }
    let mut g = SyscallFrame { r9: 0, r8: 0, r10: 0, rdx: s, rsi: 0, rdi: SIGCHLD | CLONE_PIDFD, rax: 56, r15: f.r15, r14: f.r14, r13: f.r13, r12: f.r12, rbp: f.rbp, rbx: f.rbx, rip: f.rip, rflags: f.rflags & !1, rsp: f.rsp };
    let pid = crate::compat::linux::dispatch_linux_syscall(&mut g);
    if pid <= 0 {
        return Ret::of(pid);
    }
    let fd = match crate::compat::linux::vfs::copy_in(s, 4) {
        Ok(b) => i32::from_le_bytes(b[..4].try_into().unwrap()),
        Err(_) => -1,
    };
    if fd >= 0 {
        if flags & PD_CLOEXEC == 0 {
            linux_call(72, [fd as u64, 2, 0, 0, 0, 0]); // F_SETFD 0
        }
        if let Some(id) = crate::task::with_current_fds_mut(|fds| fds.get(fd as usize).map(|d| d.object_id())) {
            super::fbsd_kq::procdesc_note(id, pid as u64);
        }
        if crate::compat::linux::vfs::copy_out(fdp, &fd.to_le_bytes()).is_err() {
            return Ret::of(EFAULT);
        }
    }
    Ret::of(pid)
}

/// One of this group's kernel-local calls.
pub fn local_call(id: u16, f: &mut SyscallFrame, a: [u64; 6]) -> Ret {
    if id == L_POLL {
        return with_poll_bits(a[0], a[1], || Ret::of(linux_call(7, [a[0], a[1], a[2], 0, 0, 0])));
    }
    // wave12 FN temporary: replaced by FS's vfs-server rows (drop with row 92)
    if id == L_FCNTL {
        let Some(lc) = x::lock_cmd(a[1]) else { return super::fbsd_calls::local_call(super::fbsd_calls::L_FCNTL, f, a) };
        let Ok(b) = crate::compat::linux::vfs::copy_in(a[2], 32) else { return Ret::of(EFAULT) };
        let Some(l) = x::flock_in(&b) else { return Ret::of(EINVAL) };
        let s = scratch(f, 32);
        if crate::compat::linux::vfs::copy_out(s, &l).is_err() {
            return Ret::of(EFAULT);
        }
        let r = linux_call(72, [a[0], lc, s, 0, 0, 0]);
        if r == 0 && lc == 5 {
            match crate::compat::linux::vfs::copy_in(s, 32) {
                Ok(lb) => {
                    if crate::compat::linux::vfs::copy_out(a[2], &x::flock_out(&lb)).is_err() {
                        return Ret::of(EFAULT);
                    }
                }
                Err(_) => return Ret::of(EFAULT),
            }
        }
        return Ret::of(r);
    }
    // wave12 FN temporary: replaced by FS's vfs-server rows (drop with row 555)
    if id == L_STATFS {
        // statfs(path, buf): Linux's statfs into the caller's buffer, then FreeBSD's layout
        let r = linux_call(137, [a[0], a[1], 0, 0, 0, 0]);
        if r != 0 {
            return Ret::of(r);
        }
        let Ok(l) = crate::compat::linux::vfs::copy_in(a[1], super::fbsd_tmp::LINUX_STATFS) else { return Ret::of(EFAULT) };
        let mut out = alloc::vec![0u8; super::fbsd_tmp::FBSD_STATFS];
        super::fbsd_tmp::statfs_from_linux(&l, &mut out);
        return Ret::of(if crate::compat::linux::vfs::copy_out(a[1], &out).is_ok() { 0 } else { EFAULT });
    }
    if id == L_RFORK {
        return rfork(f, a[0]);
    }
    if id == L_PDFORK {
        return pdfork(f, a[0], a[1]);
    }
    if id == L_PDKILL {
        let Some(sig) = super::abi::freebsd_sig_to_internal(a[1]) else { return Ret::of(EINVAL) };
        return Ret::of(linux_call(424, [a[0], sig as u64, 0, 0, 0, 0]));
    }
    if id == L_PDGETPID {
        let id = crate::task::with_current_fds_mut(|fds| fds.get(a[0] as i32 as usize).map(|d| d.object_id()));
        let Some(id) = id else { return Ret::of(-9) };
        let Some(pid) = super::fbsd_kq::procdesc_pid(id) else { return Ret::of(EINVAL) };
        return Ret::of(if crate::compat::linux::vfs::copy_out(a[1], &(pid as i32).to_le_bytes()).is_ok() { 0 } else { EFAULT });
    }
    if id == L_PPOLL {
        return with_poll_bits(a[0], a[1], || super::fbsd_calls::local_call(super::fbsd_calls::L_PPOLL, f, a));
    }
    Ret::of(match id {
        L_KQUEUE => super::fbsd_kq::kqueue(0),
        L_KQUEUEX => super::fbsd_kq::kqueue(a[0]),
        L_KEVENT => super::fbsd_kq::kevent(a[0], a[1], a[2], a[3], a[4], a[5], scratch(f, 16)),
        L_SOCKET => match (x::socket_domain(a[0]), x::sock_flags(a[1])) {
            (Some(d), Some(t)) => linux_call(41, [d, t, a[2], 0, 0, 0]),
            (None, _) => EAFNOSUPPORT,
            _ => EINVAL,
        },
        L_SOCKETPAIR => match (x::socket_domain(a[0]), x::sock_flags(a[1])) {
            (Some(d), Some(t)) => linux_call(53, [d, t, a[2], a[3], 0, 0]),
            (None, _) => EAFNOSUPPORT,
            _ => EINVAL,
        },
        L_ACCEPT4 => match x::sock_flags(a[3]) {
            Some(fl) if fl & 0xff == 0 => linux_call(288, [a[0], a[1], a[2], fl, 0, 0]),
            _ => EINVAL,
        },
        L_IOCTL => match x::ioctl_route(a[1]) {
            Ioctl::Linux(cmd) => linux_call(16, [a[0], cmd, a[2], 0, 0, 0]),
            // fcntl(F_SETFD, FD_CLOEXEC or 0)
            Ioctl::Cloexec(on) => linux_call(72, [a[0], 2, on as u64, 0, 0, 0]),
            Ioctl::Zero => match linux_call(72, [a[0], 1, 0, 0, 0, 0]) {
                r if r < 0 => r,
                _ => match crate::compat::linux::vfs::copy_out(a[2], &0i32.to_le_bytes()) {
                    Ok(_) => 0,
                    Err(_) => EFAULT,
                },
            },
            Ioctl::Pass => linux_call(16, [a[0], a[1] & 0xffff_ffff, a[2], 0, 0, 0]),
        },
        _ => -38,
    })
}
