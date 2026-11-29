//! # FreeBSD calls added in 12-C (wave 12, Group CT)
//!
//! Small translations the kyua numbers asked for (`docs/personality-design.md` 4.10). Rows
//! are [`ROWS`] (looped in `freebsd::entries` in one `// wave12 CT` block), handler ids
//! 100-119 (FK has 1-82 and 200-204, FN 120-149, FS 150-199).
//!
//! | FreeBSD | Goes as |
//! |---|---|
//! | `ktimer_create(clock, evp, timerid)` | Linux `timer_create` (222): FreeBSD clock id and `struct sigevent` translated (through the caller's stack) |
//! | `ktimer_delete`, `ktimer_settime`, `ktimer_gettime`, `ktimer_getoverrun` | Linux 226, 223, 224, 225 (same arguments: `struct itimerspec` and `TIMER_ABSTIME` are the same) |
//! | `sendfile(fd, s, offset, nbytes, hdtr, sbytes, flags)` | `writev` of the headers, Linux `sendfile` (40) in pieces from a private offset (the file position does not move), `writev` of the trailers; `*sbytes` = everything sent. `s` must be a connected stream socket (`ENOTSOCK`, `EINVAL`, `ENOTCONN`); `nbytes` 0 is "to the end of the file"; the `SF_*` flags (the 7th argument, on the stack) are hints and ignored |
//!
//! | `nmount(iov, niov, flags)` | Linux `mount` (165) for `tmpfs` (`fstype`, `fspath`, `from`; `size`, `mode`, `uid`, `gid`, `inodes`); other file systems `EOPNOTSUPP` (was: `EPERM` for every `nmount`) |
//! | `unmount(path, flags)` | Linux `umount2` (166), `MNT_FORCE` translated |
//!
//! The timer's signal reaches the program through the ordinary signal frame, whose
//! `siginfo_t` (`SI_TIMER`, the value) `fbsd_xlat::siginfo_to_fbsd` already translates.

use super::fbsd_ct_xlat as cx;
use super::fbsd_xlat as x;
use super::{linux_as, linux_call, local, Ret};
use crate::arch::syscall::SyscallFrame;
use crate::compat::linux::vfs::{copy_in, copy_out};

const EINTR: i64 = -4;
const EFAULT: i64 = -14;
const EINVAL: i64 = -22;
const ENOTCONN: i64 = -107;

/// Handler id: `ktimer_create`.
pub const L_CT_KTIMER_CREATE: u16 = 100;
/// Handler id: `sendfile`.
pub const L_CT_SENDFILE: u16 = 101;
/// Handler id: `nmount`.
pub const L_CT_NMOUNT: u16 = 102;
/// Handler id: `unmount`.
pub const L_CT_UNMOUNT: u16 = 103;

/// The rows (FreeBSD number, entry).
pub const ROWS: [(u16, u32); 8] = [
    (378, local(L_CT_NMOUNT, 0)),
    (22, local(L_CT_UNMOUNT, 0)),
    (393, local(L_CT_SENDFILE, 0)),
    (235, local(L_CT_KTIMER_CREATE, 0)),
    (236, linux_as(226)), // ktimer_delete
    (237, linux_as(223)), // ktimer_settime
    (238, linux_as(224)), // ktimer_gettime
    (239, linux_as(225)), // ktimer_getoverrun
];

/// Room for `len` bytes on the caller's stack, below its red zone (as `fbsd_calls`).
fn scratch(f: &SyscallFrame, len: usize) -> u64 {
    (f.rsp.wrapping_sub(512 + len as u64)) & !0xF
}

/// A handler of this file (ids 100-119).
pub fn local_call(id: u16, f: &mut SyscallFrame, a: [u64; 6]) -> Ret {
    match id {
        L_CT_KTIMER_CREATE => Ret::of(match ktimer_create(f, a) {
            Ok(v) | Err(v) => v,
        }),
        L_CT_SENDFILE => Ret::of(match sendfile(f, a) {
            Ok(v) | Err(v) => v,
        }),
        L_CT_NMOUNT => Ret::of(match nmount(f, a) {
            Ok(v) | Err(v) => v,
        }),
        // MNT_FORCE 0x80000 -> Linux MNT_FORCE 1
        L_CT_UNMOUNT => Ret::of(linux_call(166, [a[0], if a[1] & 0x80000 != 0 { 1 } else { 0 }, 0, 0, 0, 0])),
        _ => Ret::of(-38),
    }
}

/// `ktimer_create(clock_id, evp, timerid)`.
fn ktimer_create(f: &SyscallFrame, a: [u64; 6]) -> Result<i64, i64> {
    let (clock, _) = x::clock_id(a[0]).ok_or(EINVAL)?;
    let evp = if a[1] != 0 {
        let fb = copy_in(a[1], cx::FBSD_SIGEVENT).map_err(|_| EFAULT)?;
        let l = cx::sigevent_to_linux(&fb).map_err(|_| EINVAL)?;
        let s = scratch(f, cx::LINUX_SIGEVENT);
        copy_out(s, &l).map_err(|_| EFAULT)?;
        s
    } else {
        0
    };
    Ok(linux_call(222, [clock, evp, a[2], 0, 0, 0]))
}

/// `sendfile(fd, s, offset, nbytes, hdtr, sbytes, flags)`: see the module page.
fn sendfile(f: &SyscallFrame, a: [u64; 6]) -> Result<i64, i64> {
    let (fd, sock, offset, nbytes, hdtr, sbytes) = (a[0], a[1], a[2] as i64, a[3], a[4], a[5]);
    if offset < 0 {
        return Err(EINVAL);
    }
    // s: a connected stream socket (getsockopt SO_TYPE, then getpeername). The socket
    // services read a FreeBSD caller's (`pers` 2) option numbers: SOL_SOCKET 0xffff,
    // SO_TYPE 0x1008.
    let sc = scratch(f, 160);
    copy_out(sc, &4u32.to_le_bytes()).map_err(|_| EFAULT)?;
    let r = linux_call(55, [sock, 0xffff, 0x1008, sc + 8, sc, 0]);
    if r < 0 {
        return Err(r);
    }
    let ty = copy_in(sc + 8, 4).map_err(|_| EFAULT)?;
    if u32::from_le_bytes(ty[..4].try_into().unwrap()) != 1 {
        return Err(EINVAL);
    }
    copy_out(sc, &128u32.to_le_bytes()).map_err(|_| EFAULT)?;
    if linux_call(52, [sock, sc + 16, sc, 0, 0, 0]) == ENOTCONN {
        return Err(ENOTCONN);
    }
    let (hdr, trl) = if hdtr != 0 {
        let h = copy_in(hdtr, 32).map_err(|_| EFAULT)?;
        let w = |o: usize| u64::from_le_bytes(h[o..o + 8].try_into().unwrap());
        ((w(0), w(8) as u32 as i32), (w(16), w(24) as u32 as i32))
    } else {
        ((0, 0), (0, 0))
    };
    // fd: a valid descriptor before anything is sent (F_GETFD: EBADF otherwise)
    let r = linux_call(72, [fd, 1, 0, 0, 0, 0]);
    if r < 0 {
        return Err(r);
    }
    let mut total: u64 = 0;
    let mut err = 0i64;
    let mut short = false;
    if hdr.1 > 0 {
        let want = iov_total(hdr.0, hdr.1)?;
        let r = linux_call(20, [sock, hdr.0, hdr.1 as u64, 0, 0, 0]);
        if r < 0 {
            err = r;
        } else {
            total += r as u64;
            // a short write (a non-blocking socket, a signal): stop there, as FreeBSD
            short = (r as u64) < want;
        }
    }
    if err == 0 && !short {
        // the file part from a private offset (sc + 8)
        copy_out(sc + 8, &(offset as u64).to_le_bytes()).map_err(|_| EFAULT)?;
        let mut left = nbytes;
        loop {
            let want = if nbytes == 0 { 1 << 20 } else { left.min(1 << 20) };
            if want == 0 {
                break;
            }
            let r = linux_call(40, [sock, fd, sc + 8, want, 0, 0]);
            if r < 0 {
                err = r;
                break;
            }
            if r == 0 {
                break;
            }
            total += r as u64;
            if nbytes != 0 {
                left -= (r as u64).min(left);
            }
        }
    }
    if err == 0 && !short && trl.1 > 0 {
        let r = linux_call(20, [sock, trl.0, trl.1 as u64, 0, 0, 0]);
        if r < 0 {
            err = r;
        } else {
            total += r as u64;
        }
    }
    if sbytes != 0 {
        copy_out(sbytes, &total.to_le_bytes()).map_err(|_| EFAULT)?;
    }
    if err != 0 {
        // part of it went: no restart (FreeBSD answers EINTR and the count in *sbytes)
        if total > 0 && (-516..=-512).contains(&err) {
            return Err(EINTR);
        }
        return Err(err);
    }
    Ok(0)
}

/// `nmount(iov, niov, flags)`: name/value `iovec` pairs, see the module page.
fn nmount(f: &SyscallFrame, a: [u64; 6]) -> Result<i64, i64> {
    let (iov, niov, flags) = (a[0], a[1] as usize, a[2]);
    if niov % 2 != 0 || niov > 64 {
        return Err(EINVAL);
    }
    let v = copy_in(iov, niov * 16).map_err(|_| EFAULT)?;
    let mut strs: alloc::vec::Vec<alloc::vec::Vec<u8>> = alloc::vec::Vec::new();
    for i in 0..niov {
        let base = u64::from_le_bytes(v[i * 16..i * 16 + 8].try_into().unwrap());
        let len = (u64::from_le_bytes(v[i * 16 + 8..i * 16 + 16].try_into().unwrap()) as usize).min(1024);
        let mut b = if base == 0 || len == 0 { alloc::vec::Vec::new() } else { copy_in(base, len).map_err(|_| EFAULT)? };
        while b.last() == Some(&0) {
            b.pop();
        }
        strs.push(b);
    }
    let pairs: alloc::vec::Vec<(&[u8], &[u8])> = strs.chunks(2).map(|p| (&p[0][..], &p[1][..])).collect();
    let plan = cx::nmount_plan(&pairs, flags)?;
    // The four strings, NUL-terminated, on the caller's stack
    let mut blob = alloc::vec::Vec::new();
    let mut offs = [0usize; 4];
    for (i, s) in [&plan.source, &plan.target, &plan.fstype, &plan.data].iter().enumerate() {
        offs[i] = blob.len();
        blob.extend_from_slice(s);
        blob.push(0);
    }
    let sc = scratch(f, blob.len());
    copy_out(sc, &blob).map_err(|_| EFAULT)?;
    let p = |i: usize| sc + offs[i] as u64;
    Ok(linux_call(165, [p(0), p(1), p(2), plan.flags, if plan.data.is_empty() { 0 } else { p(3) }, 0]))
}

/// The bytes `cnt` `iovec`s at `iov` describe (`EFAULT` for a bad array, `EINVAL` for more
/// than `IOV_MAX` 1024).
fn iov_total(iov: u64, cnt: i32) -> Result<u64, i64> {
    if !(0..=1024).contains(&cnt) {
        return Err(EINVAL);
    }
    let v = copy_in(iov, cnt as usize * 16).map_err(|_| EFAULT)?;
    Ok(v.chunks_exact(16).map(|c| u64::from_le_bytes(c[8..16].try_into().unwrap())).fold(0u64, |a, l| a.saturating_add(l)))
}
