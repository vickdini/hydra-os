//! # The i386 translators (wave 16, group 16-I)
//!
//! One function per [`Xc`]: reads the 32-bit structures the program passed, runs the
//! 64-bit call on 64-bit copies in the scratch area ([`Call::scratch`]), and writes the
//! 64-bit results back in their 32-bit form ([`super::xlat`]). Split 64-bit arguments
//! (`lo, hi` register pairs) are joined here. See `docs/ia32-design.md`, section 3.

use alloc::vec::Vec;

use super::table::Xc;
use super::xlat::{self, rd32, wr32};
use super::{read, write, Call};

const EINVAL: i64 = -22;
const ENOMEM: i64 = -12;
const ENOSYS: i64 = -38;
const ENOTTY: i64 = -25;
const EFAULT: i64 = -14;
const EOVERFLOW: i64 = -75;
/// `AT_FDCWD`.
const AT_FDCWD: u64 = -100i64 as u64;
/// Most `iovec`s in one call (`UIO_MAXIOV`).
const IOV_MAX: u32 = 1024;
/// Linux's `net.core.optmem_max` default: the most control data `sendmsg` takes.
pub const OPTMEM_MAX: usize = 20480;
/// Linux's `msgmax` default: the largest System V message.
pub const MSGMAX: usize = 8192;

/// `Ok(v)` or return the error from the translator.
macro_rules! t {
    ($e:expr) => {
        match $e {
            Ok(v) => v,
            Err(e) => return e,
        }
    };
}

/// A 64-bit value from a `lo, hi` register pair.
fn pair(lo: u32, hi: u32) -> u64 {
    (hi as u64) << 32 | lo as u64
}

/// Reads `len` bytes at `p` into the scratch area (0 stays 0: a null pointer).
fn copy_ptr(c: &mut Call, p: u64, len: usize, conv: impl Fn(&[u8]) -> Vec<u8>) -> Result<u64, i64> {
    if p == 0 {
        return Ok(0);
    }
    let b = read(p, len)?;
    c.put(&conv(&b))
}

/// A scratch buffer of `len` bytes for a 64-bit result, if the program asked for one.
fn out_buf(c: &mut Call, p: u64, len: usize) -> Result<u64, i64> {
    if p == 0 {
        Ok(0)
    } else {
        c.scratch(len)
    }
}

/// After a call: reads `len` bytes of scratch at `s` and writes `conv` of them at `p`.
fn copy_back(s: u64, p: u64, len: usize, conv: impl Fn(&[u8]) -> Result<Vec<u8>, i64>) -> Result<(), i64> {
    if s == 0 || p == 0 {
        return Ok(());
    }
    let b = read(s, len)?;
    write(p, &conv(&b)?)
}

/// Converts a 32-bit `timespec`/`timeval` at `p` into scratch.
fn ts_in(c: &mut Call, p: u64) -> Result<u64, i64> {
    copy_ptr(c, p, 8, |b| xlat::pair32_to64(b).to_vec())
}

/// Runs translator `x` for call `c`.
pub(super) fn run(c: &mut Call, x: Xc) -> i64 {
    match x {
        Xc::Exit => {
            super::drop_scratch();
            c.sys(60, [c.s(0), 0, 0, 0, 0, 0])
        }
        Xc::Fork | Xc::Vfork | Xc::Clone => clone(c, x),
        Xc::Execve | Xc::Execveat => execve(c, x),
        Xc::Waitpid => c.sys(61, [c.s(0), c.u(1), c.s(2), 0, 0, 0]),
        Xc::Wait4 => {
            let ru = t!(out_buf(c, c.u(3), xlat::RUSAGE64_SIZE));
            let r = c.sys(61, [c.s(0), c.u(1), c.s(2), ru, 0, 0]);
            if r >= 0 {
                t!(copy_back(ru, c.u(3), xlat::RUSAGE64_SIZE, |b| Ok(xlat::rusage64_to32(b).to_vec())));
            }
            r
        }
        Xc::Waitid => {
            let info = t!(out_buf(c, c.u(2), 128));
            let r = c.sys(247, [c.u(0), c.s(1), info, c.s(3), 0, 0]);
            if r >= 0 {
                t!(copy_back(info, c.u(2), 128, |b| Ok(xlat::siginfo64_to32(b).to_vec())));
                if c.u(4) != 0 {
                    t!(write(c.u(4), &[0u8; xlat::RUSAGE32_SIZE]));
                }
            }
            r
        }
        Xc::Time => {
            let r = c.sys(201, [0; 6]);
            if r >= 0 && c.u(0) != 0 {
                t!(write(c.u(0), &(r as u32).to_le_bytes()));
            }
            r as i32 as i64
        }
        Xc::Lseek => {
            let r = c.sys(8, [c.s(0), c.s(1), c.u(2), 0, 0, 0]);
            if r > i32::MAX as i64 {
                EOVERFLOW
            } else {
                r
            }
        }
        Xc::Llseek => {
            let off = pair(c.a[2], c.a[1]);
            let r = c.sys(8, [c.s(0), off, c.u(4), 0, 0, 0]);
            if r < 0 {
                return r;
            }
            t!(write(c.u(3), &(r as u64).to_le_bytes()));
            0
        }
        Xc::Umount => c.sys(166, [c.u(0), 0, 0, 0, 0, 0]),
        Xc::Utime => {
            let ts = t!(copy_ptr(c, c.u(1), 8, |b| xlat::utimbuf32_to_ts64(b).to_vec()));
            c.sys(280, [AT_FDCWD, c.u(0), ts, 0, 0, 0])
        }
        Xc::Utimes | Xc::Futimesat => {
            let (dirfd, path, tv) = if x == Xc::Utimes { (AT_FDCWD, c.u(0), c.u(1)) } else { (c.s(0), c.u(1), c.u(2)) };
            let tv64 = t!(copy_ptr(c, tv, 16, |b| xlat::pairs32_to64(b, 2)));
            c.sys(261, [dirfd, path, tv64, 0, 0, 0])
        }
        Xc::Utimensat => {
            let ts = t!(copy_ptr(c, c.u(2), 16, |b| xlat::pairs32_to64(b, 2)));
            c.sys(280, [c.s(0), c.u(1), ts, c.s(3), 0, 0])
        }
        Xc::Times => {
            let s = t!(out_buf(c, c.u(0), 32));
            let r = c.sys(100, [s, 0, 0, 0, 0, 0]);
            if r >= 0 {
                t!(copy_back(s, c.u(0), 32, |b| Ok(xlat::tms64_to32(b).to_vec())));
            }
            r as i32 as i64
        }
        Xc::Ioctl => ioctl(c),
        Xc::Fcntl | Xc::Fcntl64 => fcntl(c, x == Xc::Fcntl64),
        Xc::Sigaction => {
            let act = t!(copy_ptr(c, c.u(1), 16, |b| xlat::old_sigaction32_to64(b).to_vec()));
            let old = t!(out_buf(c, c.u(2), 32));
            let r = c.sys(13, [c.s(0), act, old, 8, 0, 0]);
            if r == 0 {
                t!(copy_back(old, c.u(2), 32, |b| Ok(xlat::sigaction64_to_old32(b).to_vec())));
            }
            r
        }
        Xc::RtSigaction => {
            if c.a[3] != 8 {
                return EINVAL;
            }
            let act = t!(copy_ptr(c, c.u(1), xlat::SIGACTION32_SIZE, |b| xlat::sigaction32_to64(b).to_vec()));
            let old = t!(out_buf(c, c.u(2), 32));
            let r = c.sys(13, [c.s(0), act, old, 8, 0, 0]);
            if r == 0 {
                t!(copy_back(old, c.u(2), 32, |b| Ok(xlat::sigaction64_to32(b).to_vec())));
            }
            r
        }
        Xc::Sigprocmask => {
            // The old 32-bit set: the first 32 signals only (SIG_SETMASK keeps the others)
            let how = c.a[0];
            let cur_s = t!(c.scratch(8));
            let r = c.sys(14, [0, 0, cur_s, 8, 0, 0]);
            if r < 0 {
                return r;
            }
            let cur = u64::from_le_bytes(t!(read(cur_s, 8)).try_into().unwrap());
            if c.u(1) != 0 {
                let set = rd32(&t!(read(c.u(1), 4)), 0) as u64;
                let new = match how {
                    0 => cur | set,
                    1 => cur & !set,
                    2 => (cur & !0xFFFF_FFFF) | set,
                    _ => return EINVAL,
                };
                let s = t!(c.put(&new.to_le_bytes()));
                let r = c.sys(14, [2, s, 0, 8, 0, 0]);
                if r < 0 {
                    return r;
                }
            }
            if c.u(2) != 0 {
                t!(write(c.u(2), &(cur as u32).to_le_bytes()));
            }
            0
        }
        Xc::Sigpending => {
            let s = t!(c.scratch(8));
            let r = c.sys(127, [s, 8, 0, 0, 0, 0]);
            if r == 0 {
                t!(copy_back(s, c.u(0), 8, |b| Ok(b[..4].to_vec())));
            }
            r
        }
        Xc::Sigsuspend => {
            let s = t!(c.put(&(c.a[2] as u64).to_le_bytes()));
            c.sys(130, [s, 8, 0, 0, 0, 0])
        }
        Xc::Sigreturn | Xc::RtSigreturn => super::signal::sigreturn(c, x == Xc::RtSigreturn),
        Xc::Sigaltstack => {
            let ss = t!(copy_ptr(c, c.u(0), 12, |b| xlat::stack32_to64(b).to_vec()));
            let old = t!(out_buf(c, c.u(1), 24));
            let r = c.sys(131, [ss, old, 0, 0, 0, 0]);
            if r == 0 {
                t!(copy_back(old, c.u(1), 24, |b| Ok(xlat::stack64_to32(b).to_vec())));
            }
            r
        }
        Xc::RtSigtimedwait => {
            // 177 passes a 32-bit timespec, 421 (the time64 call) a 64-bit one
            let ts = if c.nr == 421 { c.u(2) } else { t!(ts_in(c, c.u(2))) };
            let info = t!(out_buf(c, c.u(1), 128));
            let r = c.sys(128, [c.u(0), info, ts, c.u(3), 0, 0]);
            if r > 0 {
                t!(copy_back(info, c.u(1), 128, |b| Ok(xlat::siginfo64_to32(b).to_vec())));
            }
            r
        }
        Xc::RtSigqueueinfo => {
            let info = t!(copy_ptr(c, c.u(2), 128, |b| xlat::siginfo32_to64(b).to_vec()));
            c.sys(129, [c.s(0), c.s(1), info, 0, 0, 0])
        }
        Xc::RtTgsigqueueinfo => {
            let info = t!(copy_ptr(c, c.u(3), 128, |b| xlat::siginfo32_to64(b).to_vec()));
            c.sys(297, [c.s(0), c.s(1), c.s(2), info, 0, 0])
        }
        Xc::PidfdSendSignal => {
            let info = t!(copy_ptr(c, c.u(2), 128, |b| xlat::siginfo32_to64(b).to_vec()));
            c.sys(424, [c.s(0), c.s(1), info, c.u(3), 0, 0])
        }
        Xc::Setrlimit => {
            let rl = t!(copy_ptr(c, c.u(1), 8, |b| xlat::rlimit32_to64(b).to_vec()));
            if rl == 0 {
                return EFAULT;
            }
            c.sys(160, [c.s(0), rl, 0, 0, 0, 0])
        }
        Xc::OldGetrlimit | Xc::Ugetrlimit => {
            let inf = if x == Xc::OldGetrlimit { 0x7FFF_FFFF } else { u32::MAX };
            let s = t!(c.scratch(16));
            let r = c.sys(97, [c.s(0), s, 0, 0, 0, 0]);
            if r == 0 {
                t!(copy_back(s, c.u(1), 16, |b| Ok(xlat::rlimit64_to32(b, inf).to_vec())));
            }
            r
        }
        Xc::Getrusage => {
            let s = t!(c.scratch(xlat::RUSAGE64_SIZE));
            let r = c.sys(98, [c.s(0), s, 0, 0, 0, 0]);
            if r == 0 {
                t!(copy_back(s, c.u(1), xlat::RUSAGE64_SIZE, |b| Ok(xlat::rusage64_to32(b).to_vec())));
            }
            r
        }
        Xc::Gettimeofday => {
            let tv = t!(out_buf(c, c.u(0), 16));
            let r = c.sys(96, [tv, c.u(1), 0, 0, 0, 0]);
            if r == 0 {
                t!(copy_back(tv, c.u(0), 16, |b| Ok(xlat::pair64_to32(b).to_vec())));
            }
            r
        }
        Xc::Settimeofday => {
            let tv = t!(ts_in(c, c.u(0)));
            c.sys(164, [tv, c.u(1), 0, 0, 0, 0])
        }
        Xc::OldSelect => {
            let b = t!(read(c.u(0), 20));
            let a = [rd32(&b, 0), rd32(&b, 4), rd32(&b, 8), rd32(&b, 12), rd32(&b, 16)];
            select(c, a, None)
        }
        Xc::Newselect => select(c, [c.a[0], c.a[1], c.a[2], c.a[3], c.a[4]], None),
        Xc::Pselect6 | Xc::Pselect6T64 => {
            // The sixth argument points at { const sigset_t *ss; size_t ss_len; }
            let sig = if c.u(5) != 0 {
                let b = t!(read(c.u(5), 8));
                let mut o = [0u8; 16];
                o[0..8].copy_from_slice(&(rd32(&b, 0) as u64).to_le_bytes());
                o[8..16].copy_from_slice(&(rd32(&b, 4) as u64).to_le_bytes());
                t!(c.put(&o))
            } else {
                0
            };
            select(c, [c.a[0], c.a[1], c.a[2], c.a[3], c.a[4]], Some((sig, x == Xc::Pselect6T64)))
        }
        Xc::Ppoll => {
            let ts = t!(ts_in(c, c.u(2)));
            let r = c.sys(271, [c.u(0), c.u(1), ts, c.u(3), c.u(4), 0]);
            if ts != 0 {
                t!(copy_back(ts, c.u(2), 16, |b| Ok(xlat::pair64_to32(b).to_vec())));
            }
            r
        }
        Xc::OldMmap => {
            let b = t!(read(c.u(0), 24));
            let w = |i: usize| rd32(&b, i * 4);
            if w(5) & 0xFFF != 0 {
                return EINVAL;
            }
            c.sys(9, [w(0) as u64, w(1) as u64, w(2) as u64, w(3) as u64, w(4) as i32 as i64 as u64, w(5) as u64])
        }
        Xc::Mmap2 => c.sys(9, [c.u(0), c.u(1), c.u(2), c.u(3), c.s(4), c.u(5) << 12]),
        Xc::Statfs | Xc::Fstatfs => {
            let s = t!(c.scratch(xlat::STATFS64_SIZE));
            let (nr, a0) = if x == Xc::Statfs { (137, c.u(0)) } else { (138, c.s(0)) };
            let r = c.sys(nr, [a0, s, 0, 0, 0, 0]);
            if r == 0 {
                t!(copy_back(s, c.u(1), xlat::STATFS64_SIZE, |b| xlat::statfs_to_32(b).map(|v| v.to_vec())));
            }
            r
        }
        Xc::Statfs64 | Xc::Fstatfs64 => {
            let size = c.a[1] as usize;
            if size != 84 && size != 88 {
                return EINVAL;
            }
            let s = t!(c.scratch(xlat::STATFS64_SIZE));
            let (nr, a0) = if x == Xc::Statfs64 { (137, c.u(0)) } else { (138, c.s(0)) };
            let r = c.sys(nr, [a0, s, 0, 0, 0, 0]);
            if r == 0 {
                t!(copy_back(s, c.u(2), xlat::STATFS64_SIZE, |b| {
                    let mut v = xlat::statfs_to_64_32(b).to_vec();
                    v.resize(size, 0);
                    Ok(v)
                }));
            }
            r
        }
        Xc::Socketcall => socketcall(c),
        Xc::Setitimer => {
            let new = t!(copy_ptr(c, c.u(1), 16, |b| xlat::pairs32_to64(b, 2)));
            let old = t!(out_buf(c, c.u(2), 32));
            let r = c.sys(38, [c.s(0), new, old, 0, 0, 0]);
            if r == 0 {
                t!(copy_back(old, c.u(2), 32, |b| Ok(xlat::pairs64_to32(b, 2))));
            }
            r
        }
        Xc::Getitimer => {
            let s = t!(c.scratch(32));
            let r = c.sys(36, [c.s(0), s, 0, 0, 0, 0]);
            if r == 0 {
                t!(copy_back(s, c.u(1), 32, |b| Ok(xlat::pairs64_to32(b, 2))));
            }
            r
        }
        Xc::Stat | Xc::Lstat | Xc::Fstat | Xc::Stat64 | Xc::Lstat64 | Xc::Fstat64 | Xc::Fstatat64 => stat(c, x),
        Xc::Sysinfo => {
            let s = t!(c.scratch(xlat::SYSINFO64_SIZE));
            let r = c.sys(99, [s, 0, 0, 0, 0, 0]);
            if r == 0 {
                t!(copy_back(s, c.u(0), xlat::SYSINFO64_SIZE, |b| Ok(xlat::sysinfo64_to32(b).to_vec())));
            }
            r
        }
        Xc::Ipc => ipc(c),
        Xc::Uname => {
            let r = c.sys(63, [c.u(0), 0, 0, 0, 0, 0]);
            // PER_LINUX32 (setarch i686, linux32): the machine is i686
            if r == 0 && c.sys(135, [0xFFFF_FFFF, 0, 0, 0, 0, 0]) & 0xFF == 8 {
                t!(write(c.u(0) + 4 * 65, b"i686\0"));
            }
            r
        }
        Xc::Getdents => {
            let len = (c.a[2] as usize).min(super::SCRATCH_SIZE as usize / 2);
            let s = t!(c.scratch(len.max(1)));
            let r = c.sys(217, [c.s(0), s, len as u64, 0, 0, 0]);
            if r <= 0 {
                return r;
            }
            let out = t!(xlat::dirents64_to32(&t!(read(s, r as usize))));
            if out.len() > c.a[2] as usize {
                return EINVAL;
            }
            t!(write(c.u(1), &out));
            out.len() as i64
        }
        Xc::Readv | Xc::Writev => {
            let iov = t!(iov_in(c, c.u(1), c.a[2]));
            c.sys(if x == Xc::Readv { 19 } else { 20 }, [c.s(0), iov, c.u(2), 0, 0, 0])
        }
        Xc::Preadv | Xc::Pwritev => {
            let iov = t!(iov_in(c, c.u(1), c.a[2]));
            c.sys(if x == Xc::Preadv { 295 } else { 296 }, [c.s(0), iov, c.u(2), pair(c.a[3], c.a[4]), 0, 0])
        }
        Xc::Preadv2 | Xc::Pwritev2 => {
            let iov = t!(iov_in(c, c.u(1), c.a[2]));
            // offset -1 (both halves all ones): the current position
            let pos = if c.a[3] == u32::MAX && c.a[4] == u32::MAX { u64::MAX } else { pair(c.a[3], c.a[4]) };
            c.sys(if x == Xc::Preadv2 { 327 } else { 328 }, [c.s(0), iov, c.u(2), pos, 0, c.u(5)])
        }
        Xc::SchedRrGetInterval => {
            let s = t!(c.scratch(16));
            let r = c.sys(148, [c.s(0), s, 0, 0, 0, 0]);
            if r == 0 {
                t!(copy_back(s, c.u(1), 16, |b| Ok(xlat::pair64_to32(b).to_vec())));
            }
            r
        }
        Xc::Nanosleep => {
            let req = t!(ts_in(c, c.u(0)));
            let rem = t!(out_buf(c, c.u(1), 16));
            let r = c.sys(35, [req, rem, 0, 0, 0, 0]);
            if r < 0 {
                let _ = copy_back(rem, c.u(1), 16, |b| Ok(xlat::pair64_to32(b).to_vec()));
            }
            r
        }
        Xc::ClockNanosleep => {
            let req = t!(ts_in(c, c.u(2)));
            let rem = t!(out_buf(c, c.u(3), 16));
            let r = c.sys(230, [c.s(0), c.s(1), req, rem, 0, 0]);
            if r < 0 {
                let _ = copy_back(rem, c.u(3), 16, |b| Ok(xlat::pair64_to32(b).to_vec()));
            }
            r
        }
        Xc::Pread64 => c.sys(17, [c.s(0), c.u(1), c.u(2), pair(c.a[3], c.a[4]), 0, 0]),
        Xc::Pwrite64 => c.sys(18, [c.s(0), c.u(1), c.u(2), pair(c.a[3], c.a[4]), 0, 0]),
        Xc::Sendfile => {
            let off = if c.u(2) != 0 {
                let b = t!(read(c.u(2), 4));
                t!(c.put(&(rd32(&b, 0) as i32 as i64).to_le_bytes()))
            } else {
                0
            };
            let r = c.sys(40, [c.s(0), c.s(1), off, c.u(3), 0, 0]);
            if off != 0 {
                let v = i64::from_le_bytes(t!(read(off, 8)).try_into().unwrap());
                if v > i32::MAX as i64 {
                    return EOVERFLOW;
                }
                t!(write(c.u(2), &(v as u32).to_le_bytes()));
            }
            r
        }
        Xc::Truncate64 => c.sys(76, [c.u(0), pair(c.a[1], c.a[2]), 0, 0, 0, 0]),
        Xc::Ftruncate64 => c.sys(77, [c.s(0), pair(c.a[1], c.a[2]), 0, 0, 0, 0]),
        Xc::Readahead => c.sys(187, [c.s(0), pair(c.a[1], c.a[2]), c.u(3), 0, 0, 0]),
        Xc::Futex => {
            // A timeout for the waits; val2 (a count) for the requeues and WAKE_OP
            const TIMED: [u32; 5] = [0, 6, 9, 11, 13];
            let cmd = c.a[1] & 0x7F;
            let a3 = if TIMED.contains(&cmd) { t!(ts_in(c, c.u(3))) } else { c.u(3) };
            c.sys(202, [c.u(0), c.u(1), c.u(2), a3, c.u(4), c.u(5)])
        }
        Xc::SetThreadArea => super::super::ldt::sys_set_thread_area(c.u(0)),
        Xc::GetThreadArea => super::super::ldt::sys_get_thread_area(c.u(0)),
        Xc::Fadvise64 => c.sys(221, [c.s(0), pair(c.a[1], c.a[2]), c.u(3), c.s(4), 0, 0]),
        Xc::Fadvise64_64 => c.sys(221, [c.s(0), pair(c.a[1], c.a[2]), pair(c.a[3], c.a[4]), c.s(5), 0, 0]),
        Xc::SyncFileRange => c.sys(277, [c.s(0), pair(c.a[1], c.a[2]), pair(c.a[3], c.a[4]), c.u(5), 0, 0]),
        Xc::Fallocate => c.sys(285, [c.s(0), c.s(1), pair(c.a[2], c.a[3]), pair(c.a[4], c.a[5]), 0, 0]),
        Xc::TimerCreate => {
            let ev = t!(copy_ptr(c, c.u(1), 64, |b| xlat::sigevent32_to64(b).to_vec()));
            c.sys(222, [c.s(0), ev, c.u(2), 0, 0, 0])
        }
        Xc::TimerSettime | Xc::TimerfdSettime => {
            let new = t!(copy_ptr(c, c.u(2), 16, |b| xlat::pairs32_to64(b, 2)));
            let old = t!(out_buf(c, c.u(3), 32));
            let r = c.sys(if x == Xc::TimerSettime { 223 } else { 286 }, [c.s(0), c.s(1), new, old, 0, 0]);
            if r == 0 {
                t!(copy_back(old, c.u(3), 32, |b| Ok(xlat::pairs64_to32(b, 2))));
            }
            r
        }
        Xc::TimerGettime | Xc::TimerfdGettime => {
            let s = t!(c.scratch(32));
            let r = c.sys(if x == Xc::TimerGettime { 224 } else { 287 }, [c.s(0), s, 0, 0, 0, 0]);
            if r == 0 {
                t!(copy_back(s, c.u(1), 32, |b| Ok(xlat::pairs64_to32(b, 2))));
            }
            r
        }
        Xc::ClockSettime => {
            let ts = t!(ts_in(c, c.u(1)));
            c.sys(227, [c.s(0), ts, 0, 0, 0, 0])
        }
        Xc::ClockGettime | Xc::ClockGetres => {
            let s = t!(out_buf(c, c.u(1), 16));
            let r = c.sys(if x == Xc::ClockGettime { 228 } else { 229 }, [c.s(0), s, 0, 0, 0, 0]);
            if r == 0 {
                t!(copy_back(s, c.u(1), 16, |b| Ok(xlat::pair64_to32(b).to_vec())));
            }
            r
        }
        Xc::Seccomp => {
            // SECCOMP_SET_MODE_FILTER: a 32-bit struct sock_fprog
            let r = if c.a[0] == 1 {
                let p = t!(copy_ptr(c, c.u(2), 8, |b| xlat::sock_fprog32_to64(b).to_vec()));
                c.sys(317, [1, c.u(1), p, 0, 0, 0])
            } else {
                c.sys(317, [c.u(0), c.u(1), c.u(2), 0, 0, 0])
            };
            // (a filter turns the identity fast path off: as the 64-bit call's dispatch)
            if super::super::changes_identity_of(317, c.u(0)) {
                super::super::ident_changed();
            }
            r
        }
        Xc::Prctl => {
            const PR_SET_SECCOMP: u32 = 22;
            const PR_GET_TID_ADDRESS: u32 = 40;
            let r = if c.a[0] == PR_SET_SECCOMP && c.a[1] == 2 {
                // SECCOMP_MODE_FILTER: a 32-bit struct sock_fprog
                let p = t!(copy_ptr(c, c.u(2), 8, |b| xlat::sock_fprog32_to64(b).to_vec()));
                c.sys(157, [22, 2, p, 0, 0, 0])
            } else if c.a[0] == PR_GET_TID_ADDRESS {
                // The 64-bit call writes a pointer (8 bytes): the program's slot holds 4
                let s = t!(c.scratch(8));
                let r = c.sys(157, [40, s, 0, 0, 0, 0]);
                if r == 0 {
                    let v = xlat::rd64(&t!(read(s, 8)), 0);
                    t!(write(c.u(1), &(v as u32).to_le_bytes()));
                }
                r
            } else {
                c.sys(157, [c.s(0), c.u(1), c.u(2), c.u(3), c.u(4), 0])
            };
            if super::super::changes_identity_of(157, c.s(0)) {
                super::super::ident_changed();
            }
            r
        }
        Xc::Getsockopt => sockopt(c, false, [c.a[0], c.a[1], c.a[2], c.a[3], c.a[4]]),
        Xc::Setsockopt => sockopt(c, true, [c.a[0], c.a[1], c.a[2], c.a[3], c.a[4]]),
        Xc::Sendmsg => sendmsg(c, c.a[0], c.u(1), c.a[2]),
        Xc::Recvmsg => recvmsg(c, c.a[0], c.u(1), c.a[2]),
        Xc::Semctl => semctl(c, c.a[0], c.a[1], c.a[2], c.a[3]),
        Xc::Shmctl => shmctl(c, c.a[0], c.a[1], c.u(2)),
        Xc::Msgsnd => msgsnd(c, c.a[0], c.u(1), c.a[2], c.a[3]),
        Xc::Msgrcv => msgrcv(c, c.a[0], c.u(1), c.a[2], c.a[3], c.a[4]),
        Xc::Msgctl => msgctl(c, c.a[0], c.a[1], c.u(2)),
        Xc::Quiet => ENOSYS,
    }
}

/// Copies `n` 32-bit `iovec`s at `p` into scratch as 64-bit ones.
fn iov_in(c: &mut Call, p: u64, n: u32) -> Result<u64, i64> {
    if n > IOV_MAX {
        return Err(EINVAL);
    }
    if n == 0 {
        return c.scratch(16);
    }
    let b = read(p, n as usize * 8)?;
    c.put(&xlat::iovec32_to64(&b, n as usize))
}

/// `fork`, `vfork`, `clone` (i386 order: flags, stack, parent_tid, tls, child_tid). The
/// child resumes in 32-bit code with the program's registers (`Task::ia32.regs`, read by
/// `Scheduler::spawn_clone`) and, with `CLONE_SETTLS`, the `user_desc`'s descriptor.
fn clone(c: &mut Call, x: Xc) -> i64 {
    const CLONE_SETTLS: u32 = 0x0008_0000;
    let regs = [c.ctx.rbx & 0xFFFF_FFFF, c.ctx.rcx & 0xFFFF_FFFF, c.ctx.rdx & 0xFFFF_FFFF, c.ctx.rsi & 0xFFFF_FFFF, c.ctx.rdi & 0xFFFF_FFFF, c.ctx.rbp & 0xFFFF_FFFF];
    let mut tls = None;
    let (nr, args) = match x {
        Xc::Fork => (57, [0; 6]),
        Xc::Vfork => (58, [0; 6]),
        _ => {
            let flags = c.a[0];
            if flags & CLONE_SETTLS != 0 {
                let raw = t!(read(c.u(3), 16));
                let info = crate::arch::segments::UserDesc::parse(&raw);
                let idx = info.entry_number as usize;
                let (min, n) = (crate::arch::gdt::TLS_ENTRY_MIN, crate::arch::gdt::TLS_ENTRIES);
                if !(min..min + n).contains(&idx) {
                    return EINVAL;
                }
                let clear = info.is_empty() || info.is_zero();
                if !clear && (!info.seg_32bit || info.contents > 1 || info.seg_not_present) {
                    return EINVAL;
                }
                tls = Some((idx as u8, if clear { 0 } else { info.descriptor() }));
            }
            (56, [(flags & !CLONE_SETTLS) as u64, c.u(1), c.u(2), c.u(4), 0, 0])
        }
    };
    crate::task::with_current_task_mut(|t| {
        t.ia32.regs = regs;
        t.ia32.clone_tls = tls;
    });
    let r = c.sys(nr, args);
    crate::task::with_current_task_mut(|t| t.ia32.clone_tls = None);
    r
}

/// `execve`/`execveat`: the loader reads the 32-bit `argv`/`envp` arrays itself
/// (`Task::ia32.in_call`). On success the program (32- or 64-bit) starts from the trap:
/// its entry registers go into the trap frame, with the code segment of its kind.
fn execve(c: &mut Call, x: Xc) -> i64 {
    let (nr, args) = if x == Xc::Execve { (59, [c.u(0), c.u(1), c.u(2), 0, 0, 0]) } else { (322, [c.s(0), c.u(1), c.u(2), c.u(3), c.s(4), 0]) };
    // The scratch area goes first (execve needs none): a vfork child shares its parent's
    // address space, where the area would otherwise stay mapped after the exec
    super::drop_scratch();
    let (r, f) = c.sys_frame(nr, args);
    if r != 0 {
        return r;
    }
    super::super::ident_changed();
    let ia32 = super::is_current();
    let ctx = &mut *c.ctx;
    ctx.rip = f.rip;
    ctx.rsp = f.rsp;
    ctx.rflags = 0x202;
    ctx.rax = 0;
    ctx.rbx = 0;
    ctx.rcx = 0;
    ctx.rdx = 0;
    ctx.rsi = 0;
    ctx.rdi = f.rdi;
    ctx.rbp = 0;
    ctx.r8 = 0;
    ctx.r9 = 0;
    ctx.r10 = 0;
    ctx.r11 = 0;
    ctx.r12 = 0;
    ctx.r13 = 0;
    ctx.r14 = 0;
    ctx.r15 = 0;
    let (cs, ss) = if ia32 {
        (crate::arch::gdt::USER32_CS, crate::arch::gdt::USER_DS)
    } else {
        crate::arch::gdt::user_cs_ss(crate::arch::segments::layout_fbsd())
    };
    ctx.cs = cs as u64;
    ctx.ss = ss as u64;
    c.regs_set = true;
    0
}

/// `ioctl`: commands whose argument is the same on both ABIs pass; the rest are refused
/// (`-ENOTTY`, logged once): a 64-bit layout must not be applied to a 32-bit buffer.
fn ioctl(c: &mut Call) -> i64 {
    let cmd = c.a[1];
    if let Some(cmd64) = super::table::ioctl64(cmd) {
        return c.sys(16, [c.s(0), cmd64 as u64, c.u(2), 0, 0, 0]);
    }
    let exe = crate::task::with_current_task_mut(|t| alloc::string::String::from(t.exe_path())).unwrap_or_default();
    static LOGGED: spin::Mutex<Vec<u32>> = spin::Mutex::new(Vec::new());
    let mut l = LOGGED.lock();
    if !l.contains(&cmd) && l.len() < 256 {
        l.push(cmd);
        crate::kprintln!("[ia32] {}: ioctl {:#x} is not translated for 32-bit programs yet: ENOTTY", exe, cmd);
    }
    ENOTTY
}

/// `fcntl` (`f64`: `fcntl64`): locks convert between the 32-bit `flock`/`flock64` and the
/// 64-bit `flock`; everything else passes.
fn fcntl(c: &mut Call, f64: bool) -> i64 {
    const F_GETLK: u32 = 5;
    const F_SETLKW: u32 = 7;
    const F_GETLK64: u32 = 12;
    const F_SETLKW64: u32 = 14;
    const F_OFD_GETLK: u32 = 36;
    const F_OFD_SETLKW: u32 = 38;
    let cmd = c.a[1];
    let (cmd64, wide) = match cmd {
        F_GETLK..=F_SETLKW => (cmd, false),
        F_GETLK64..=F_SETLKW64 if f64 => (cmd - 7, true),
        F_GETLK64..=F_SETLKW64 => return EINVAL,
        F_OFD_GETLK..=F_OFD_SETLKW => (cmd, true),
        _ => return c.sys(72, [c.s(0), c.u(1), c.u(2), 0, 0, 0]),
    };
    let size = if wide { xlat::FLOCK64_32_SIZE } else { xlat::FLOCK32_SIZE };
    let b = t!(read(c.u(2), size));
    let fl = if wide { xlat::flock64_32_to64(&b) } else { xlat::flock32_to64(&b) };
    let s = t!(c.put(&fl));
    let r = c.sys(72, [c.s(0), cmd64 as u64, s, 0, 0, 0]);
    if r == 0 && (cmd64 == F_GETLK || cmd64 == F_OFD_GETLK) {
        let o = t!(read(s, xlat::FLOCK64_SIZE));
        let v = if wide { xlat::flock64_to_64_32(&o).to_vec() } else { t!(xlat::flock64_to32(&o)).to_vec() };
        t!(write(c.u(2), &v));
    }
    r
}

/// The `stat` family: the 64-bit call into scratch, then the 32-bit layout asked for.
fn stat(c: &mut Call, x: Xc) -> i64 {
    let s = t!(c.scratch(xlat::STAT64_SIZE));
    let (nr, args, out) = match x {
        Xc::Stat | Xc::Stat64 => (4, [c.u(0), s, 0, 0], c.u(1)),
        Xc::Lstat | Xc::Lstat64 => (6, [c.u(0), s, 0, 0], c.u(1)),
        Xc::Fstat | Xc::Fstat64 => (5, [c.s(0), s, 0, 0], c.u(1)),
        _ => (262, [c.s(0), c.u(1), s, c.s(3)], c.u(2)),
    };
    let r = c.sys(nr, [args[0], args[1], args[2], args[3], 0, 0]);
    if r != 0 {
        return r;
    }
    let b = t!(read(s, xlat::STAT64_SIZE));
    let v = match x {
        Xc::Stat | Xc::Lstat | Xc::Fstat => t!(xlat::stat64_to_old32(&b)).to_vec(),
        _ => xlat::stat64_to_32(&b).to_vec(),
    };
    t!(write(out, &v));
    0
}

/// `select`/`_newselect`/`pselect6`: the `fd_set`s are copied with 64-bit-word rounding
/// (the 64-bit call reads and writes whole longs), the timeout converted.
fn select(c: &mut Call, a: [u32; 5], pselect: Option<(u64, bool)>) -> i64 {
    let n = a[0] as i32;
    if n < 0 {
        return EINVAL;
    }
    let n = (n as usize).min(1024 * 64);
    let (len32, len64) = (n.div_ceil(32) * 4, n.div_ceil(64) * 8);
    let mut sets = [0u64; 3];
    for i in 0..3 {
        let p = a[1 + i] as u64;
        if p != 0 {
            let mut b = t!(read(p, len32));
            b.resize(len64.max(8), 0);
            sets[i] = t!(c.put(&b));
        }
    }
    let ts64 = matches!(pselect, Some((_, true)));
    let tp = a[4] as u64;
    let (nr, tconv, tsz) = match pselect {
        Some(_) => (270u64, !ts64, 16),
        None => (23u64, true, 16),
    };
    let t = if tp != 0 && tconv { t!(ts_in(c, tp)) } else { tp };
    let r = c.sys(nr, [n as u64, sets[0], sets[1], sets[2], t, pselect.map_or(0, |p| p.0)]);
    if r >= 0 {
        for i in 0..3 {
            if sets[i] != 0 {
                let b = t!(read(sets[i], len32.max(1)));
                t!(write(a[1 + i] as u64, &b[..len32]));
            }
        }
    }
    if tp != 0 && tconv {
        let _ = copy_back(t, tp, tsz, |b| Ok(xlat::pair64_to32(b).to_vec()));
    }
    r
}

/// `socketcall(call, args)`: the arguments array, then the direct i386 call.
fn socketcall(c: &mut Call) -> i64 {
    // Argument count and the i386 number of each call (1..=20)
    const CALLS: [(u32, u32); 20] = [
        (3, 359), (3, 361), (3, 362), (2, 363), (3, 364), (3, 367), (3, 368), (4, 360), (4, 369), (4, 371),
        (6, 369), (6, 371), (2, 373), (5, 366), (5, 365), (3, 370), (3, 372), (4, 364), (5, 337), (4, 345),
    ];
    let call = c.a[0];
    if call == 0 || call > 20 {
        return EINVAL;
    }
    let (n, nr) = CALLS[call as usize - 1];
    let b = t!(read(c.u(1), n as usize * 4));
    let mut a = [0u32; 6];
    for (i, v) in a.iter_mut().enumerate().take(n as usize) {
        *v = rd32(&b, i * 4);
    }
    // send/recv: sendto/recvfrom without an address; accept: accept4 with no flags
    match call {
        9 | 10 => {
            a[4] = 0;
            a[5] = 0;
        }
        5 => a[3] = 0,
        _ => {}
    }
    c.nr = nr;
    c.a = a;
    super::dispatch(c)
}

/// `getsockopt`/`setsockopt`: the `timeval` options and socket filters convert.
fn sockopt(c: &mut Call, set: bool, a: [u32; 5]) -> i64 {
    const SOL_SOCKET: u32 = 1;
    const SO_RCVTIMEO_OLD: u32 = 20;
    const SO_SNDTIMEO_OLD: u32 = 21;
    const SO_ATTACH_FILTER: u32 = 26;
    const SO_ATTACH_REUSEPORT_CBPF: u32 = 51;
    const IPPROTO_IP: u32 = 0;
    const IPPROTO_IPV6: u32 = 41;
    const MCAST_JOIN_GROUP: u32 = 42;
    const MCAST_LEAVE_SOURCE_GROUP: u32 = 47;
    const MCAST_MSFILTER: u32 = 48;
    const ENOPROTOOPT: i64 = -92;
    let (fd, level, opt, val, len) = (a[0] as i32 as i64 as u64, a[1], a[2], a[3] as u64, a[4]);
    let tv = level == SOL_SOCKET && (opt == SO_RCVTIMEO_OLD || opt == SO_SNDTIMEO_OLD);
    let filt = level == SOL_SOCKET && (opt == SO_ATTACH_FILTER || opt == SO_ATTACH_REUSEPORT_CBPF);
    let mcast = level == IPPROTO_IP || level == IPPROTO_IPV6;
    if mcast && opt == MCAST_MSFILTER {
        // group_filter: not translated yet
        super::note(super::NOTE_MSFILTER, "socket option MCAST_MSFILTER is not translated yet: ENOPROTOOPT");
        return ENOPROTOOPT;
    }
    if set && mcast && (MCAST_JOIN_GROUP..=MCAST_LEAVE_SOURCE_GROUP).contains(&opt) {
        // group_req / group_source_req: the sockaddr_storages are 8-byte aligned on x86_64
        let n = if matches!(opt, 42 | 45) { xlat::GROUP_REQ32_SIZE } else { xlat::GROUP_SOURCE_REQ32_SIZE };
        if (len as usize) < n {
            return EINVAL;
        }
        let v = xlat::group_req32_to64(&t!(read(val, n)));
        let s = t!(c.put(&v));
        return c.sys(54, [fd, level as u64, opt as u64, s, v.len() as u64, 0]);
    }
    if set {
        if tv && val != 0 {
            let s = t!(ts_in(c, val));
            return c.sys(54, [fd, level as u64, opt as u64, s, 16, 0]);
        }
        if filt && val != 0 {
            let s = t!(copy_ptr(c, val, 8, |b| xlat::sock_fprog32_to64(b).to_vec()));
            return c.sys(54, [fd, level as u64, opt as u64, s, 16, 0]);
        }
        return c.sys(54, [fd, level as u64, opt as u64, val, len as u64, 0]);
    }
    if tv && val != 0 {
        let s = t!(c.scratch(16));
        let l = t!(c.put(&16u32.to_le_bytes()));
        let r = c.sys(55, [fd, level as u64, opt as u64, s, l, 0]);
        if r == 0 {
            t!(copy_back(s, val, 16, |b| Ok(xlat::pair64_to32(b).to_vec())));
            t!(write(len as u64, &8u32.to_le_bytes()));
        }
        return r;
    }
    c.sys(55, [fd, level as u64, opt as u64, val, len as u64, 0])
}

/// `sendmsg`: the `msghdr`, its `iovec`s and control messages in 64-bit form.
fn sendmsg(c: &mut Call, fd: u32, msg: u64, flags: u32) -> i64 {
    let f = xlat::msghdr32_fields(&t!(read(msg, xlat::MSGHDR32_SIZE)));
    let iov = t!(iov_in(c, f[2] as u64, f[3]));
    let ctl = if f[4] != 0 && f[5] != 0 {
        // Linux (compat): control data that needs more than `optmem_max` is `-ENOMEM`
        // (its `sock_kmalloc` fails), before anything is copied
        if f[5] as usize > OPTMEM_MAX {
            return ENOMEM;
        }
        let b = t!(read(f[4] as u64, f[5] as usize));
        let v = t!(xlat::cmsg32_to64(&b));
        (t!(c.put(&v)), v.len() as u64)
    } else {
        (0, 0)
    };
    let h = xlat::msghdr64(f[0] as u64, f[1], iov, f[3] as u64, ctl.0, ctl.1, f[6]);
    let hp = t!(c.put(&h));
    c.sys(46, [fd as i32 as i64 as u64, hp, flags as u64, 0, 0, 0])
}

/// `recvmsg`: as `sendmsg`, then the name length, the control messages (32-bit form, cut
/// to the program's buffer with `MSG_CTRUNC`) and the flags back.
fn recvmsg(c: &mut Call, fd: u32, msg: u64, flags: u32) -> i64 {
    const MSG_CTRUNC: u32 = 8;
    let f = xlat::msghdr32_fields(&t!(read(msg, xlat::MSGHDR32_SIZE)));
    let iov = t!(iov_in(c, f[2] as u64, f[3]));
    // 64-bit control messages take up to 4 bytes more per message (header and alignment)
    let ctl_len = if f[4] != 0 { (f[5] as usize).saturating_mul(2).min(16 * 1024) + 64 } else { 0 };
    let ctl = if ctl_len != 0 { t!(c.scratch(ctl_len)) } else { 0 };
    let h = xlat::msghdr64(f[0] as u64, f[1], iov, f[3] as u64, ctl, ctl_len as u64, 0);
    let hp = t!(c.put(&h));
    let r = c.sys(47, [fd as i32 as i64 as u64, hp, flags as u64, 0, 0, 0]);
    if r < 0 {
        return r;
    }
    // The call succeeded: descriptors it received are in the table now. Those of messages
    // the program's buffer cannot hold are closed at once; if the program's buffers cannot
    // be written after all, the ones it was to get are closed too (nothing refers to them)
    let close = |c: &Call, fds: &[i32]| {
        for &fd in fds {
            c.sys(3, [fd as i64 as u64, 0, 0, 0, 0, 0]);
        }
    };
    let h = t!(read(hp, xlat::MSGHDR64_SIZE));
    let mut mflags = rd32(&h, 48);
    let got = xlat::rd64(&h, 40) as usize;
    let (v, kept) = if ctl != 0 {
        let b = t!(read(ctl, got.min(ctl_len)));
        let (v, cut, drop) = xlat::cmsg64_to32(&b, f[5] as usize);
        close(c, &drop);
        if cut {
            mflags |= MSG_CTRUNC;
        }
        let kept = xlat::rights_of32(&v);
        (v, kept)
    } else {
        (Vec::new(), Vec::new())
    };
    let res = (|| -> Result<(), i64> {
        let mut out = read(msg, xlat::MSGHDR32_SIZE)?;
        wr32(&mut out, 4, rd32(&h, 8));
        wr32(&mut out, 20, v.len() as u32);
        wr32(&mut out, 24, mflags);
        if ctl != 0 {
            write(f[4] as u64, &v)?;
        }
        write(msg, &out)
    })();
    if let Err(e) = res {
        close(c, &kept);
        return e;
    }
    r
}

/// `ipc(call, first, second, third, ptr, fifth)`: the System V multiplexer.
fn ipc(c: &mut Call) -> i64 {
    let call = c.a[0] & 0xFFFF;
    let version = c.a[0] >> 16;
    let [_, first, second, third, ptr, fifth] = c.a;
    let s = |v: u32| v as i32 as i64 as u64;
    match call {
        1 => c.sys(65, [s(first), ptr as u64, second as u64, 0, 0, 0]),
        2 => c.sys(64, [s(first), s(second), s(third), 0, 0, 0]),
        3 => {
            // The fourth argument is a pointer to the semun
            if ptr == 0 {
                return EINVAL;
            }
            let arg = rd32(&t!(read(ptr as u64, 4)), 0);
            semctl(c, first, second, third, arg)
        }
        4 => {
            let ts = t!(ts_in(c, fifth as u64));
            c.sys(220, [s(first), ptr as u64, second as u64, ts, 0, 0])
        }
        11 => msgsnd(c, first, ptr as u64, second, third),
        12 => {
            if version == 0 {
                // struct ipc_kludge { msgp; msgtyp; }
                let k = t!(read(ptr as u64, 8));
                msgrcv(c, first, rd32(&k, 0) as u64, second, rd32(&k, 4), third)
            } else {
                msgrcv(c, first, ptr as u64, second, fifth, third)
            }
        }
        13 => c.sys(68, [s(first), s(second), 0, 0, 0, 0]),
        14 => msgctl(c, first, second, ptr as u64),
        21 => {
            if version == 1 {
                return EINVAL;
            }
            let r = c.sys(30, [s(first), ptr as u64, s(second), 0, 0, 0]);
            if r < 0 {
                return r;
            }
            t!(write(third as u64, &(r as u32).to_le_bytes()));
            0
        }
        22 => c.sys(67, [ptr as u64, 0, 0, 0, 0, 0]),
        23 => c.sys(29, [s(first), second as u64, s(third), 0, 0, 0]),
        24 => shmctl(c, first, second, ptr as u64),
        _ => ENOSYS,
    }
}

/// `semctl`: values and arrays pass; `IPC_STAT`/`SEM_STAT`/`IPC_SET` convert `semid64_ds`.
fn semctl(c: &mut Call, id: u32, num: u32, cmd: u32, arg: u32) -> i64 {
    let base = cmd & !0x100; // IPC_64
    let sid = id as i32 as i64 as u64;
    match base {
        2 | 18 | 20 => {
            // x86_64 semid64_ds (104): otime 48, ctime 64, nsems 80; i386 (64): otime 36,
            // otime_high 40, ctime 44, ctime_high 48, nsems 52
            let s = t!(c.scratch(104));
            let r = c.sys(66, [sid, num as u64, (base | 0x100) as u64, s, 0, 0]);
            if r >= 0 {
                let b = t!(read(s, 104));
                let mut o = [0u8; 64];
                o[0..28].copy_from_slice(&b[0..28]);
                for (i, off) in [48usize, 64].iter().enumerate() {
                    let t = xlat::rd64(&b, *off);
                    wr32(&mut o, 36 + i * 8, t as u32);
                    wr32(&mut o, 40 + i * 8, (t >> 32) as u32);
                }
                wr32(&mut o, 52, xlat::rd64(&b, 80) as u32);
                t!(write(arg as u64, &o));
            }
            r
        }
        1 => {
            let b = t!(read(arg as u64, 64));
            let mut o = [0u8; 104];
            o[0..28].copy_from_slice(&b[0..28]);
            let s = t!(c.put(&o));
            c.sys(66, [sid, num as u64, (1 | 0x100) as u64, s, 0, 0])
        }
        _ => c.sys(66, [sid, num as u64, cmd as u64, arg as u64, 0, 0]),
    }
}

/// `shmctl`: `IPC_STAT`/`SHM_STAT`/`SHM_STAT_ANY` and `IPC_SET` convert `shmid64_ds`;
/// `IPC_INFO`/`SHM_INFO` shrink their longs.
fn shmctl(c: &mut Call, id: u32, cmd: u32, buf: u64) -> i64 {
    let base = cmd & !0x100;
    let sid = id as i32 as i64 as u64;
    match base {
        2 | 13 | 15 => {
            let s = t!(c.scratch(xlat::SHMID64_64_SIZE));
            let r = c.sys(31, [sid, (base | 0x100) as u64, s, 0, 0, 0]);
            if r >= 0 {
                t!(copy_back(s, buf, xlat::SHMID64_64_SIZE, |b| Ok(xlat::shmid64_to32(b).to_vec())));
            }
            r
        }
        1 => {
            let s = t!(copy_ptr(c, buf, xlat::SHMID64_32_SIZE, |b| xlat::shmid32_to64(b).to_vec()));
            c.sys(31, [sid, (1 | 0x100) as u64, s, 0, 0, 0])
        }
        3 | 14 => {
            // shminfo64: nine longs; shm_info: an int, then five longs
            let s = t!(c.scratch(72));
            let r = c.sys(31, [sid, base as u64, s, 0, 0, 0]);
            if r >= 0 {
                let b = t!(read(s, 72));
                let v: Vec<u8> = if base == 3 {
                    (0..9).flat_map(|i| (xlat::rd64(&b, i * 8) as u32).to_le_bytes()).collect()
                } else {
                    let mut v = b[0..4].to_vec();
                    v.extend((0..5).flat_map(|i| (xlat::rd64(&b, 8 + i * 8) as u32).to_le_bytes()));
                    v
                };
                t!(write(buf, &v));
            }
            r
        }
        _ => c.sys(31, [sid, cmd as u64, buf, 0, 0, 0]),
    }
}

/// `msgsnd`: `struct msgbuf`'s `long mtype` grows to 64 bits.
fn msgsnd(c: &mut Call, id: u32, msgp: u64, sz: u32, flg: u32) -> i64 {
    // Linux: a message larger than `msgmax` is `-EINVAL` (before anything is copied)
    if sz as usize > MSGMAX {
        return EINVAL;
    }
    let b = t!(read(msgp, 4 + sz as usize));
    let mut v = Vec::with_capacity(8 + sz as usize);
    v.extend_from_slice(&(rd32(&b, 0) as i32 as i64).to_le_bytes());
    v.extend_from_slice(&b[4..]);
    let s = t!(c.put(&v));
    c.sys(69, [id as i32 as i64 as u64, s, sz as u64, flg as i32 as i64 as u64, 0, 0])
}

/// `msgrcv`: into a 64-bit `msgbuf` in scratch, then `mtype` and the text back.
fn msgrcv(c: &mut Call, id: u32, msgp: u64, sz: u32, typ: u32, flg: u32) -> i64 {
    if (sz as i32) < 0 {
        return EINVAL;
    }
    // No message is larger than `msgmax`: a bigger buffer needs no more scratch
    let sz = sz.min(MSGMAX as u32);
    let s = t!(c.scratch(8 + sz as usize));
    let r = c.sys(70, [id as i32 as i64 as u64, s, sz as u64, typ as i32 as i64 as u64, flg as i32 as i64 as u64, 0]);
    if r < 0 {
        return r;
    }
    let b = t!(read(s, 8 + r as usize));
    let mut v = Vec::with_capacity(4 + r as usize);
    v.extend_from_slice(&(xlat::rd64(&b, 0) as u32).to_le_bytes());
    v.extend_from_slice(&b[8..]);
    t!(write(msgp, &v));
    r
}

/// `msgctl`: `IPC_STAT`/`MSG_STAT` and `IPC_SET` convert `msqid64_ds`.
fn msgctl(c: &mut Call, id: u32, cmd: u32, buf: u64) -> i64 {
    let base = cmd & !0x100;
    let sid = id as i32 as i64 as u64;
    match base {
        2 | 11 | 13 => {
            let s = t!(c.scratch(120));
            let r = c.sys(71, [sid, (base | 0x100) as u64, s, 0, 0, 0]);
            if r >= 0 {
                let b = t!(read(s, 120));
                let mut o = [0u8; 88];
                o[0..28].copy_from_slice(&b[0..28]);
                for i in 0..3 {
                    let t = xlat::rd64(&b, 48 + i * 8);
                    wr32(&mut o, 36 + i * 8, t as u32);
                    wr32(&mut o, 40 + i * 8, (t >> 32) as u32);
                }
                for i in 0..3 {
                    wr32(&mut o, 60 + i * 4, xlat::rd64(&b, 72 + i * 8) as u32); // cbytes, qnum, qbytes
                }
                wr32(&mut o, 72, rd32(&b, 96)); // lspid
                wr32(&mut o, 76, rd32(&b, 100)); // lrpid
                t!(write(buf, &o));
            }
            r
        }
        1 => {
            let b = t!(read(buf, 88));
            let mut o = [0u8; 120];
            o[0..28].copy_from_slice(&b[0..28]);
            o[88..96].copy_from_slice(&(rd32(&b, 68) as u64).to_le_bytes()); // qbytes
            let s = t!(c.put(&o));
            c.sys(71, [sid, (1 | 0x100) as u64, s, 0, 0, 0])
        }
        _ => c.sys(71, [sid, cmd as u64, buf, 0, 0, 0]),
    }
}
