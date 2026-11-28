//! # FreeBSD calls the services answer (wave 12 stage 2, Group FS)
//!
//! Decision 39: each FreeBSD layout lives in the service that owns the object, chosen by
//! `LxCall::pers` (2 = FreeBSD, filled by `lx::place`). This file only *routes*: a FreeBSD
//! call goes on as its Linux twin with the FreeBSD layout in the caller's memory, or as a
//! Hydra-private number (`LX_FBSD_*`, `ipc/protocol.rs`; the agreement is in the shared
//! notes, "Wave 12") when Linux has no such call:
//!
//! | FreeBSD | Goes as | Answered by |
//! |---|---|---|
//! | `fstat(fd, sb)` | `newfstatat(fd, NULL, sb, AT_EMPTY_PATH)` (262) | vfs-server (any descriptor: `LX_FH_KSTAT` for those that are not its handles) |
//! | `fstatat(fd, path, sb, flag)` | `newfstatat` (262), `AT_*` flags translated | vfs-server |
//! | `statfs`, `fstatfs` | 137, 138 | vfs-server |
//! | `getfsstat`, `pathconf`/`lpathconf`, `fpathconf`, `__realpathat`, `getdirentries` | `LX_FBSD_GETFSSTAT`, `_PATHCONF`, `_FPATHCONF`, `_REALPATHAT`, `_GETDIRENTRIES` | vfs-server |
//! | `__sysctl`, `__sysctlbyname` | `LX_FBSD_SYSCTL`, `_SYSCTLBYNAME`; names under `net.` to lx-net's numbers (Group FN) | lx-proc, lx-net |
//! | `procctl` | `LX_FBSD_PROCCTL` | lx-proc |
//! | `ioctl` on a terminal | Linux `ioctl` (16) with the FreeBSD command (Group FN's `ioctl` row) | tty-server |
//! | `pipe2` | Linux `pipe2` (Group FK's row): `pers` 2 makes both ends read-write | lx-ipc |
//!
//! Kernel-local here (the kernel owns the object): the `fcntl` lock commands (the lock table
//! is the kernel's, `compat::linux::locks`: FreeBSD's `struct flock` is translated on the way),
//! `wait6` (onto `waitid`), `getlogin`/`setlogin` (the session's login name), `rtprio` and
//! `rtprio_thread` (normal class only), `exterrctl` (not here, quietly).

use super::fbsd_calls::L_ENOSYS_QUIET;
use super::fbsd_xlat as x;
use super::{linux_as, linux_call, local, Ret};
use crate::arch::syscall::SyscallFrame;
use crate::compat::linux::vfs::{copy_in, copy_out};
use crate::ipc::protocol as p;

const EPERM: i64 = -1;
const EFAULT: i64 = -14;
const EINVAL: i64 = -22;
const ERANGE: i64 = -34;

// Handler ids (FN has 120-149, FS 150-199)
/// Handler id: `fstat`.
pub const L_FS_FSTAT: u16 = 150;
/// Handler id: `fstatat`.
pub const L_FS_FSTATAT: u16 = 151;
/// Handler id: `__sysctl`.
pub const L_FS_SYSCTL: u16 = 152;
/// Handler id: `__sysctlbyname`.
pub const L_FS_SYSCTLBYNAME: u16 = 153;
/// Handler id: `pathconf`.
pub const L_FS_PATHCONF: u16 = 154;
/// Handler id: `lpathconf`.
pub const L_FS_LPATHCONF: u16 = 155;
/// Handler id: `wait6`.
pub const L_FS_WAIT6: u16 = 156;
/// Handler id: `getlogin`.
pub const L_FS_GETLOGIN: u16 = 157;
/// Handler id: `setlogin`.
pub const L_FS_SETLOGIN: u16 = 158;
/// Handler id: `rtprio_thread`, `rtprio`.
pub const L_FS_RTPRIO: u16 = 159;
/// Handler id: `ioctl` (until Group FN's `L_IOCTL` is merged: the same split, see [`ioctl`]).
pub const L_FS_IOCTL: u16 = 160;

/// lx-net's private numbers for the `net.*` names (Group FN's range 0x6760..; agreed in the
/// shared notes): `__sysctl` and `__sysctlbyname` with the same arguments.
pub const LX_FBSD_SYSCTL_NET: u64 = 0x6760;
/// See [`LX_FBSD_SYSCTL_NET`].
pub const LX_FBSD_SYSCTLBYNAME_NET: u64 = 0x6761;

/// The table rows (FreeBSD number, entry), applied after Group FK's `LOCAL`/`STUBS`.
pub const ROWS: [(u16, u32); 20] = [
    (551, local(L_FS_FSTAT, 0)),
    (552, local(L_FS_FSTATAT, 0)),
    (555, linux_as(137)), // statfs
    (556, linux_as(138)), // fstatfs
    (557, linux_as(p::LX_FBSD_GETFSSTAT as u16)),
    (554, linux_as(p::LX_FBSD_GETDIRENTRIES as u16)),
    (574, linux_as(p::LX_FBSD_REALPATHAT as u16)),
    (191, local(L_FS_PATHCONF, 0)),
    (513, local(L_FS_LPATHCONF, 0)),
    (192, linux_as(p::LX_FBSD_FPATHCONF as u16)),
    (202, local(L_FS_SYSCTL, 0)),
    (570, local(L_FS_SYSCTLBYNAME, 0)),
    (544, linux_as(p::LX_FBSD_PROCCTL as u16)),
    (532, local(L_FS_WAIT6, 0)),
    (49, local(L_FS_GETLOGIN, 0)),
    (50, local(L_FS_SETLOGIN, 0)),
    (466, local(L_FS_RTPRIO, 0)),
    (166, local(L_FS_RTPRIO, 0)), // rtprio
    (592, local(L_ENOSYS_QUIET, 0)), // exterrctl: libc's start carries on without it
    (54, local(L_FS_IOCTL, 0)), // ioctl: Group FN's row replaces this one at the merge
];

fn ok(r: Result<i64, i64>) -> Ret {
    Ret::of(match r {
        Ok(v) | Err(v) => v,
    })
}

/// Room for `len` bytes on the caller's stack, below its red zone (as `fbsd_calls`).
fn scratch(f: &SyscallFrame, len: usize) -> u64 {
    (f.rsp.wrapping_sub(512 + len as u64)) & !0xF
}

fn get(addr: u64, n: usize) -> Result<alloc::vec::Vec<u8>, i64> {
    copy_in(addr, n).map_err(|_| EFAULT)
}

fn put(addr: u64, b: &[u8]) -> Result<(), i64> {
    copy_out(addr, b).map_err(|_| EFAULT)
}

/// A handler of this file (ids 150-199).
pub fn local_call(id: u16, f: &mut SyscallFrame, a: [u64; 6]) -> Ret {
    match id {
        // newfstatat(fd, NULL, sb, AT_EMPTY_PATH): vfs-server answers every descriptor kind
        L_FS_FSTAT => Ret::of(linux_call(262, [x::at_fd(a[0]), 0, a[1], AT_EMPTY_PATH, 0, 0])),
        L_FS_FSTATAT => Ret::of(linux_call(262, [x::at_fd(a[0]), a[1], a[2], x::at_flags(a[3]), 0, 0])),
        L_FS_SYSCTL => ok(sysctl(a)),
        L_FS_SYSCTLBYNAME => ok(sysctlbyname(a)),
        L_FS_PATHCONF => Ret::of(linux_call(p::LX_FBSD_PATHCONF, [a[0], a[1], 0, 0, 0, 0])),
        L_FS_LPATHCONF => Ret::of(linux_call(p::LX_FBSD_PATHCONF, [a[0], a[1], 1, 0, 0, 0])),
        L_FS_WAIT6 => ok(wait6(f, a)),
        L_FS_GETLOGIN => ok(getlogin(a[0], a[1])),
        L_FS_SETLOGIN => ok(setlogin(a[0])),
        L_FS_RTPRIO => ok(rtprio(a[0], a[2])),
        L_FS_IOCTL => Ret::of(ioctl(a)),
        _ => Ret::of(-38),
    }
}

/// Linux `AT_EMPTY_PATH`.
const AT_EMPTY_PATH: u64 = 0x1000;

// ----------------------------------------------------------------------
// sysctl: lx-proc, or lx-net for `net.*`
// ----------------------------------------------------------------------

/// `CTL_NET`.
const CTL_NET: u32 = 4;

/// Whether the `__sysctl` OID `oid` (its first words) or the name `name` of a meta node is
/// under `net.` ([`is_net_name`]).
pub fn is_net_oid(oid: &[u32], name: Option<&[u8]>) -> bool {
    match oid {
        // {0, 3}: name to OID (the name is the new value)
        [0, 3, ..] => name.is_some_and(is_net_name),
        // {0, op, oid...}: the other meta nodes name an OID after their two words
        [0, _, n, ..] => *n == CTL_NET,
        [n, ..] => *n == CTL_NET,
        [] => false,
    }
}

/// Whether sysctl name `name` is under `net.` (or is `net` itself).
pub fn is_net_name(name: &[u8]) -> bool {
    let name = name.split(|&c| c == 0).next().unwrap_or(&[]);
    name == b"net" || name.starts_with(b"net.")
}

/// `__sysctl(name, namelen, old, oldlenp, new, newlen)`: lx-proc (`net.*`: lx-net).
fn sysctl(a: [u64; 6]) -> Result<i64, i64> {
    let [name, namelen, _, _, new, newlen] = a;
    if !(2..=24).contains(&namelen) {
        return Err(EINVAL);
    }
    let words = get(name, (namelen.min(3) as usize) * 4)?;
    let oid: alloc::vec::Vec<u32> = words.chunks_exact(4).map(|c| u32::from_le_bytes(c.try_into().unwrap())).collect();
    let nm = if oid[..2] == [0, 3] && new != 0 { Some(get(new, (newlen as usize).min(5))?) } else { None };
    let nr = if is_net_oid(&oid, nm.as_deref()) { LX_FBSD_SYSCTL_NET } else { p::LX_FBSD_SYSCTL };
    Ok(linux_call(nr, a))
}

/// `__sysctlbyname(name, namelen, old, oldlenp, new, newlen)`: lx-proc (`net.*`: lx-net).
fn sysctlbyname(a: [u64; 6]) -> Result<i64, i64> {
    let (name, namelen) = (a[0], a[1]);
    if namelen == 0 || namelen > 1024 {
        return Err(EINVAL);
    }
    let head = get(name, (namelen as usize).min(4))?;
    let net = head.len() >= 3 && &head[..3] == b"net" && (head.len() == 3 || head[3] == b'.' || head[3] == 0);
    Ok(linux_call(if net { LX_FBSD_SYSCTLBYNAME_NET } else { p::LX_FBSD_SYSCTLBYNAME }, a))
}

// ----------------------------------------------------------------------
// ioctl: the generic commands here, the rest to the object's owner
// ----------------------------------------------------------------------

/// FreeBSD `ioctl(fd, cmd, arg)`, as agreed with Group FN (shared notes, "Wave 12"): the
/// generic `'f'` commands are the kernel's (`FIOCLEX`/`FIONCLEX` descriptor flags,
/// `FIONBIO`, `FIOASYNC`, `FIONREAD` as Linux's numbers); every other command goes on as
/// Linux's `ioctl` with the FreeBSD command unchanged and `pers` 2, and the object's owner
/// decodes it (tty-server the terminal commands, lx-net the socket ones). Group FN's own
/// `L_IOCTL` takes this row's place when both branches are merged.
fn ioctl(a: [u64; 6]) -> i64 {
    let [fd, cmd, arg, ..] = a;
    match cmd & 0xffff_ffff {
        0x2000_6601 => linux_call(72, [fd, 2, 1, 0, 0, 0]), // FIOCLEX: F_SETFD FD_CLOEXEC
        0x2000_6602 => linux_call(72, [fd, 2, 0, 0, 0, 0]), // FIONCLEX
        0x8004_667e => linux_call(16, [fd, 0x5421, arg, 0, 0, 0]), // FIONBIO
        0x8004_667d => linux_call(16, [fd, 0x5452, arg, 0, 0, 0]), // FIOASYNC
        0x4004_667f => linux_call(16, [fd, 0x541B, arg, 0, 0, 0]), // FIONREAD
        _ => linux_call(16, [fd, cmd & 0xffff_ffff, arg, 0, 0, 0]),
    }
}

// ----------------------------------------------------------------------
// fcntl: the lock commands (the kernel's lock table)
// ----------------------------------------------------------------------

/// FreeBSD `fcntl(fd, cmd, arg)`: the lock commands with FreeBSD's `struct flock`
/// ([`flock_to_linux`]), every other command as Group FK translates it.
pub fn fcntl(f: &SyscallFrame, a: [u64; 6]) -> Result<i64, i64> {
    let [fd, cmd, arg, ..] = a;
    let Some(lcmd) = lock_cmd(cmd) else { return super::fbsd_calls::fcntl(fd, cmd, arg) };
    let fb: [u8; 32] = get(arg, 32)?.try_into().unwrap();
    let lf = flock_to_linux(&fb).ok_or(EINVAL)?;
    let s = scratch(f, 32);
    put(s, &lf)?;
    let r = linux_call(72, [fd, lcmd, s, 0, 0, 0]);
    if r == 0 && lcmd == 5 {
        let back: [u8; 32] = get(s, 32)?.try_into().unwrap();
        put(arg, &flock_from_linux(&back, &fb))?;
    }
    Ok(r)
}

/// The Linux command of FreeBSD lock command `cmd`: `F_GETLK` 11 -> 5, `F_SETLK` 12 -> 6,
/// `F_SETLKW` 13 -> 7, `F_SETLK_REMOTE` 14 -> 6.
pub fn lock_cmd(cmd: u64) -> Option<u64> {
    Some(match cmd {
        11 => 5,
        12 | 14 => 6,
        13 => 7,
        _ => return None,
    })
}

/// FreeBSD's lock type (`F_RDLCK` 1, `F_UNLCK` 2, `F_WRLCK` 3) as Linux's (0, 2, 1).
pub fn lock_type_to_linux(t: i16) -> Option<i16> {
    Some(match t {
        1 => 0,
        2 => 2,
        3 => 1,
        _ => return None,
    })
}

/// Linux's lock type as FreeBSD's.
pub fn lock_type_to_fbsd(t: i16) -> i16 {
    match t {
        0 => 1,
        1 => 3,
        _ => 2,
    }
}

/// A FreeBSD `struct flock` (`l_start` 0, `l_len` 8, `l_pid` 16, `l_type` 20, `l_whence` 22,
/// `l_sysid` 24) as Linux's (`l_type` 0, `l_whence` 2, `l_start` 8, `l_len` 16, `l_pid` 24).
pub fn flock_to_linux(f: &[u8; 32]) -> Option<[u8; 32]> {
    let t = lock_type_to_linux(i16::from_le_bytes([f[20], f[21]]))?;
    let mut l = [0u8; 32];
    l[0..2].copy_from_slice(&t.to_le_bytes());
    l[2..4].copy_from_slice(&f[22..24]);
    l[8..16].copy_from_slice(&f[0..8]);
    l[16..24].copy_from_slice(&f[8..16]);
    l[24..28].copy_from_slice(&f[16..20]);
    Some(l)
}

/// A Linux `struct flock` (`F_GETLK`'s answer) as FreeBSD's; `l_sysid` from `orig`.
pub fn flock_from_linux(l: &[u8; 32], orig: &[u8; 32]) -> [u8; 32] {
    let mut f = *orig;
    f[0..8].copy_from_slice(&l[8..16]);
    f[8..16].copy_from_slice(&l[16..24]);
    f[16..20].copy_from_slice(&l[24..28]);
    f[20..22].copy_from_slice(&lock_type_to_fbsd(i16::from_le_bytes([l[0], l[1]])).to_le_bytes());
    f[22..24].copy_from_slice(&l[2..4]);
    f
}

// ----------------------------------------------------------------------
// wait6
// ----------------------------------------------------------------------

/// FreeBSD's `idtype_t` (`P_PID` 0, `P_PGID` 2, `P_ALL` 7) as Linux `waitid`'s `which`
/// (`P_ALL` 0, `P_PID` 1, `P_PGID` 2); others are not supported.
pub fn idtype_to_linux(t: u64) -> Option<u64> {
    Some(match t {
        0 => 1,
        2 => 2,
        7 => 0,
        _ => return None,
    })
}

/// The FreeBSD wait status of a `waitid` answer (`si_code`, `si_status`, the latter in the
/// internal numbering for signals): exited `code << 8`, killed the signal (+ 0x80 dumped),
/// stopped or trapped `sig << 8 | 0x7f`, continued `0x13`.
pub fn status_of(code: i32, st: i32) -> u32 {
    let sig = |s: i32| super::abi::internal_sig_to_freebsd(s as u32);
    match code {
        1 => ((st as u32) & 0xff) << 8,
        2 => sig(st),
        3 => sig(st) | 0x80,
        4 | 5 => (sig(st) << 8) | 0x7f,
        6 => 0x13,
        _ => 0,
    }
}

/// `wait6(idtype, id, status, options, wrusage, infop)`: Linux `waitid` (the child's usage
/// into `wru_self`, `wru_children` zeroed), the pid, the status and `siginfo_t` back in
/// FreeBSD's form. FreeBSD's `WNOWAIT` works (Linux `wait4` had refused it: FK review 3).
fn wait6(f: &SyscallFrame, a: [u64; 6]) -> Result<i64, i64> {
    let [idtype, id, status, options, wru, infop] = a;
    let which = idtype_to_linux(idtype).ok_or(EINVAL)?;
    if options & (16 | 2 | 4 | 32) == 0 {
        return Err(EINVAL); // none of WEXITED, WUNTRACED, WCONTINUED, WTRAPPED
    }
    let mut lo = x::wait_options(options);
    if options & 32 != 0 {
        lo |= 2; // WTRAPPED: traced stops are WSTOPPED ones here
    }
    let si = scratch(f, 128);
    put(si, &[0u8; 128])?;
    let r = linux_call(247, [which, if which == 0 { 0 } else { id }, si, lo, wru, 0]);
    if r < 0 {
        return Ok(r);
    }
    let l = get(si, 128)?;
    let i32_at = |o: usize| i32::from_le_bytes(l[o..o + 4].try_into().unwrap());
    let pid = i32_at(16);
    if wru != 0 {
        put(wru + 144, &[0u8; 144])?;
    }
    if pid == 0 {
        return Ok(0); // WNOHANG, nothing yet
    }
    if status != 0 {
        put(status, &status_of(i32_at(8), i32_at(24)).to_le_bytes())?;
    }
    if infop != 0 {
        put(infop, &x::siginfo_to_fbsd(&l))?;
    }
    Ok(pid as i64)
}

// ----------------------------------------------------------------------
// getlogin, setlogin
// ----------------------------------------------------------------------

/// `MAXLOGNAME` (with the NUL).
const MAXLOGNAME: usize = 33;

/// The login names by session id (`setlogin`; a session without one has none).
static LOGINS: spin::Mutex<alloc::collections::BTreeMap<u64, [u8; MAXLOGNAME]>> = spin::Mutex::new(alloc::collections::BTreeMap::new());

fn my_session() -> u64 {
    linux_call(124, [0; 6]).max(0) as u64 // getsid(0)
}

/// `getlogin(buf, len)` (`_getlogin`: the session's name with its NUL; `ERANGE` if it does
/// not fit).
fn getlogin(buf: u64, len: u64) -> Result<i64, i64> {
    let name = LOGINS.lock().get(&my_session()).copied().unwrap_or([0; MAXLOGNAME]);
    let n = name.iter().position(|&c| c == 0).unwrap_or(MAXLOGNAME - 1) + 1;
    if (len as usize) < n {
        return Err(ERANGE);
    }
    put(buf, &name[..n])?;
    Ok(0)
}

/// `setlogin(name)`: root only, for the caller's session.
fn setlogin(name: u64) -> Result<i64, i64> {
    if linux_call(107, [0; 6]) != 0 {
        return Err(EPERM);
    }
    let mut b = [0u8; MAXLOGNAME];
    let raw = get(name, MAXLOGNAME).or_else(|_| get(name, 1))?;
    let n = raw.iter().position(|&c| c == 0).ok_or(EINVAL)?;
    b[..n].copy_from_slice(&raw[..n]);
    LOGINS.lock().insert(my_session(), b);
    Ok(0)
}

// ----------------------------------------------------------------------
// rtprio, rtprio_thread: the normal class only
// ----------------------------------------------------------------------

/// `rtprio_thread(function, lwpid, rtp)` and `rtprio(function, pid, rtp)`: `RTP_LOOKUP` (0)
/// answers the normal class (`RTP_PRIO_NORMAL` 3, level 0); `RTP_SET` (1) accepts the
/// normal class and refuses the real-time and idle ones.
fn rtprio(function: u64, rtp: u64) -> Result<i64, i64> {
    match function {
        0 => {
            put(rtp, &[3, 0, 0, 0])?;
            Ok(0)
        }
        1 => {
            let b = get(rtp, 4)?;
            if u16::from_le_bytes([b[0], b[1]]) == 3 {
                Ok(0)
            } else {
                Err(EPERM)
            }
        }
        _ => Err(EINVAL),
    }
}
