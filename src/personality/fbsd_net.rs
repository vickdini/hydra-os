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
use super::{linux_as, linux_call, local, Ret};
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

/// This group's rows of the FreeBSD table: FreeBSD number, entry.
pub const ROWS: [(u16, u32); 18] = [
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

/// One of this group's kernel-local calls.
pub fn local_call(id: u16, f: &mut SyscallFrame, a: [u64; 6]) -> Ret {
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
