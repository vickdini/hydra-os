//! # The macOS personality: the kernel-local BSD calls (wave 15 stage 1, Group M; wave15 GM)
//!
//! The handlers behind the macOS table's `R_KERNEL` rows ([`ROWS`]): macOS layouts and
//! constants translated onto the Linux calls (the pure parts are in [`super::mac_abi`]), and
//! the mechanism a macOS C library needs at start-up (signals with `sa_tramp`, `%gs` TLS,
//! `ulock`). Translated structures go through the caller's stack below its red zone
//! ([`scratch`]), as the FreeBSD front end does (`fbsd_calls.rs`, its module page).
//!
//! **Stage 1 layouts in the kernel.** `stat64`, `statfs64`, `dirent64`, `sysctl` and
//! `getattrlist` are converted here; stage 2 moves them into the services keyed by
//! `LxCall::pers` = 3, as wave 12 did for FreeBSD (decision 39).

use alloc::vec::Vec;

use super::mac_abi as m;
use super::{linux_call, Ret};
use crate::arch::syscall::SyscallFrame;
use crate::compat::linux::vfs::{copy_in, copy_out};

const ENOENT: i64 = -2;
const EFAULT: i64 = -14;
const EINVAL: i64 = -22;
const ENOMEM: i64 = -12;
const ENOTTY: i64 = -25;
const ENOSYS: i64 = -38;
const ENOTSUP: i64 = -95;
const EAGAIN: i64 = -11;

/// The first handler id of this file (the FreeBSD front end's are below).
pub const L_FIRST: u16 = 1000;
macro_rules! ids {
    ($($n:ident = $v:expr),* $(,)?) => { $(#[allow(missing_docs)] pub const $n: u16 = $v;)* };
}
ids! {
    L_OPEN = 1000, L_OPENAT = 1001, L_FACCESSAT = 1002, L_FCHMODAT = 1003, L_FCHOWNAT = 1004,
    L_LINKAT = 1005, L_UNLINKAT = 1006, L_READLINKAT = 1007, L_SYMLINKAT = 1008, L_MKDIRAT = 1009,
    L_RENAMEAT = 1010, L_MKFIFOAT = 1011, L_MKNODAT = 1012, L_FCNTL = 1013, L_STAT = 1014,
    L_LSTAT = 1015, L_FSTAT = 1016, L_FSTATAT = 1017, L_STATFS = 1018, L_FSTATFS = 1019,
    L_GETDIRENTRIES64 = 1020, L_MMAP = 1021, L_MADVISE = 1022, L_MSYNC = 1023, L_PIPE = 1024,
    L_FORK = 1025, L_VFORK = 1026, L_SIGACTION = 1027, L_SIGPROCMASK = 1028, L_SIGPENDING = 1029,
    L_SIGSUSPEND = 1030, L_SIGRETURN = 1031, L_SIGWAIT = 1032, L_IOCTL = 1033, L_SYSCTL = 1034,
    L_SYSCTLBYNAME = 1035, L_GETATTRLIST = 1036, L_FGETATTRLIST = 1037, L_GETATTRLISTAT = 1038,
    L_ULOCK_WAIT = 1039, L_ULOCK_WAKE = 1040, L_ULOCK_WAIT2 = 1041, L_GETENTROPY = 1042,
    L_THREAD_SELFID = 1043, L_BSDTHREAD_REGISTER = 1044, L_CSOPS = 1045, L_SHARED_REGION = 1046,
    L_GETRLIMIT = 1047, L_SETRLIMIT = 1048, L_SELECT = 1049, L_SETITIMER = 1050, L_UTIMES = 1051,
    L_FUTIMES = 1052, L_GETHOSTUUID = 1053, L_ABORT_PAYLOAD = 1054, L_ZERO = 1055,
    L_ENOSYS_QUIET = 1056, L_EINVAL_QUIET = 1057, L_SET_CTHREAD_SELF = 1058, L_PTRACE = 1059,
    L_GETTID = 1060, L_KILL = 1061, L_PTHREAD_KILL = 1062, L_ACCESS = 1063, L_TRUNCATE = 1064,
    L_ISSETUGID = 1065, // wave15 GM review: sticky secure exec
    // wave15 GN: stage 2 step 1 (mac_thread, mac_kq, mac_proc)
    L_BSDTHREAD_CREATE = 1066, L_BSDTHREAD_TERMINATE = 1067, L_WORKQ_OPEN = 1068,
    L_WORKQ_KERNRETURN = 1069, L_BSDTHREAD_CTL = 1070, L_SEMWAIT = 1071, L_PSYNCH = 1072,
    L_KQUEUE = 1073, L_KEVENT = 1074, L_PROC_INFO = 1075, L_ENOTSUP = 1076, L_EPERM_QUIET = 1077,
    // wave15 GO: milestone d (ls -l): the *_extended stats, listxattr
    L_STAT_EXT = 1100, L_LSTAT_EXT = 1101, L_FSTAT_EXT = 1102, L_LISTXATTR = 1103, L_FLISTXATTR = 1104,
}

/// The macOS rows: (macOS BSD number, handler, entry flags).
pub const ROWS: [(u16, u16, u32); 82] = [
    (2, L_FORK, super::F_RET2),
    (5, L_OPEN, 0),
    (26, L_PTRACE, 0),
    (37, L_KILL, 0),
    (42, L_PIPE, super::F_RET2),
    (46, L_SIGACTION, 0),
    (48, L_SIGPROCMASK, 0),
    (52, L_SIGPENDING, 0),
    (54, L_IOCTL, 0),
    (65, L_MSYNC, 0),
    (66, L_VFORK, super::F_RET2),
    (75, L_MADVISE, 0),
    (83, L_SETITIMER, 0),
    (92, L_FCNTL, 0),
    (93, L_SELECT, 0),
    (111, L_SIGSUSPEND, 0),
    (138, L_UTIMES, 0),
    (139, L_FUTIMES, 0),
    (142, L_GETHOSTUUID, 0),
    (157, L_STATFS, 0),
    (158, L_FSTATFS, 0),
    (169, L_CSOPS, 0),
    (170, L_CSOPS, 0),
    (177, L_ENOSYS_QUIET, 0), // kdebug_typefilter: no tracing
    (178, L_ZERO, 0),         // kdebug_trace_string
    (179, L_ZERO, 0),         // kdebug_trace64
    (180, L_ZERO, 0),         // kdebug_trace
    (184, L_SIGRETURN, 0),
    (188, L_STAT, 0),
    (189, L_FSTAT, 0),
    (190, L_LSTAT, 0),
    (194, L_GETRLIMIT, 0),
    (195, L_SETRLIMIT, 0),
    (197, L_MMAP, 0),
    (202, L_SYSCTL, 0),
    (220, L_GETATTRLIST, 0),
    (228, L_FGETATTRLIST, 0),
    (274, L_SYSCTLBYNAME, 0),
    (286, L_GETTID, 0),
    (294, L_SHARED_REGION, 0),
    (322, L_ZERO, 0), // iopolicysys: accepted, ignored
    (328, L_PTHREAD_KILL, 0),
    (329, L_SIGPROCMASK, 0), // __pthread_sigmask
    (330, L_SIGWAIT, 0),
    (331, L_ZERO, 0),         // __disable_threadsignal
    (333, L_EINVAL_QUIET, 0), // __pthread_canceled: not cancelled
    (338, L_STAT, 0),
    (339, L_FSTAT, 0),
    (340, L_LSTAT, 0),
    (344, L_GETDIRENTRIES64, 0),
    (345, L_STATFS, 0),
    (346, L_FSTATFS, 0),
    (366, L_BSDTHREAD_REGISTER, 0),
    (372, L_THREAD_SELFID, 0),
    (381, L_ENOSYS_QUIET, 0), // __mac_syscall: no MAC policies
    (398, L_OPEN, 0),          // open_nocancel
    (405, L_MSYNC, 0),         // msync_nocancel
    (406, L_FCNTL, 0),         // fcntl_nocancel
    (407, L_SELECT, 0),        // select_nocancel
    (410, L_SIGSUSPEND, 0),    // sigsuspend_nocancel
    (422, L_SIGWAIT, 0),       // __sigwait_nocancel
    (440, L_ZERO, 0),          // memorystatus_control: no memory pressure
    (446, L_ZERO, 0),          // proc_rlimit_control
    (463, L_OPENAT, 0),
    (464, L_OPENAT, 0),
    (465, L_RENAMEAT, 0),
    (466, L_FACCESSAT, 0),
    (467, L_FCHMODAT, 0),
    (468, L_FCHOWNAT, 0),
    (469, L_FSTATAT, 0),
    (470, L_FSTATAT, 0),
    (471, L_LINKAT, 0),
    (472, L_UNLINKAT, 0),
    (473, L_READLINKAT, 0),
    (474, L_SYMLINKAT, 0),
    (475, L_MKDIRAT, 0),
    (476, L_GETATTRLISTAT, 0),
    (500, L_GETENTROPY, 0),
    (515, L_ULOCK_WAIT, 0),
    (516, L_ULOCK_WAKE, 0),
    (520, L_ABORT_PAYLOAD, 0), // terminate_with_payload
    (521, L_ABORT_PAYLOAD, 0), // abort_with_payload
];

/// The other rows (kept apart so [`ROWS`] stays one sorted list per area).
pub const ROWS2: [(u16, u16, u32); 25] = [
    (327, L_ISSETUGID, 0),
    (33, L_ACCESS, 0),
    (200, L_TRUNCATE, 0),
    (544, L_ULOCK_WAIT2, 0),
    (553, L_MKFIFOAT, 0),
    (554, L_MKNODAT, 0),
    (529, L_ZERO, 0), // os_fault_with_payload: a report, nothing to do
    // wave15 GN begin: threads, workqueues, psynch, kqueue, proc_info
    (301, L_PSYNCH, 0), // psynch_mutexwait
    (302, L_PSYNCH, 0), // psynch_mutexdrop
    (303, L_PSYNCH, 0), // psynch_cvbroad
    (304, L_PSYNCH, 0), // psynch_cvsignal
    (305, L_PSYNCH, 0), // psynch_cvwait
    (312, L_PSYNCH, 0), // psynch_cvclrprepost
    (334, L_SEMWAIT, 0),
    (423, L_SEMWAIT, 0), // __semwait_signal_nocancel
    (336, L_PROC_INFO, 0),
    (360, L_BSDTHREAD_CREATE, 0),
    (361, L_BSDTHREAD_TERMINATE, 0),
    (362, L_KQUEUE, 0),
    (363, L_KEVENT, 0),
    (369, L_KEVENT, 0), // kevent64
    (374, L_KEVENT, 0), // kevent_qos
    (375, L_ENOTSUP, 0), // kevent_id: workloops (mach-server)
    (367, L_WORKQ_OPEN, 0),
    (368, L_WORKQ_KERNRETURN, 0),
    // (478 bsdthread_ctl: see ROWS3)
    // wave15 GN end
];

/// wave15 GN: more rows (kept apart from [`ROWS2`]'s count).
pub const ROWS3: [(u16, u16, u32); 3] = [
    (478, L_BSDTHREAD_CTL, 0),
    (483, L_EPERM_QUIET, 0), // csrctl: System Integrity Protection "on" (dyld: no internal-only overrides)
    (427, L_ENOTSUP, 0),     // fsgetpath: no path from a file id yet
];

// wave15 GO begin: milestone d's calls (ls -l)
/// The calls `ls -l` makes beyond stage 1's: `stat64_extended` and friends (no ACLs: an
/// empty security record), `listxattr` (no extended attributes are kept: none listed),
/// `getattrlistbulk` (`ENOTSUP`: `ls` reads the directory itself).
pub const ROWS4: [(u16, u16, u32); 6] = [
    (341, L_STAT_EXT, 0),
    (342, L_LSTAT_EXT, 0),
    (343, L_FSTAT_EXT, 0),
    (240, L_LISTXATTR, 0),
    (241, L_FLISTXATTR, 0),
    (461, L_ENOTSUP, 0),
];

/// `stat64_extended(path, ub, xsecurity, xsecurity_size)` and the `l`/`f` forms: the stat,
/// and no ACL (`*xsecurity_size = 0`).
fn stat_ext(f: &SyscallFrame, dfd: u64, path: u64, flags: u64, out: u64, size_p: u64) -> Result<i64, i64> {
    stat(f, dfd, path, flags, out)?;
    if size_p != 0 {
        put(size_p, &0u64.to_le_bytes())?;
    }
    Ok(0)
}

/// `listxattr(path, namebuf, size, options)` / `flistxattr(fd, ...)`: the file must exist;
/// it has no extended attributes Hydra keeps for macOS programs (`getxattr` is not served).
fn listxattr(f: &SyscallFrame, dfd: u64, path: u64, options: u64) -> Result<i64, i64> {
    if options & !0x3F != 0 {
        return Err(EINVAL);
    }
    // XATTR_NOFOLLOW (1): the link itself
    let flags = if path == 0 { 0x1000 } else if options & 1 != 0 { 0x100 } else { 0 };
    let s = scratch(f, m::LINUX_STAT_LEN);
    let e = scratch(f, m::LINUX_STAT_LEN + 16);
    let p = if path == 0 {
        put(e, &[0u8; 8])?;
        e
    } else {
        path
    };
    let r = lx(262, [dfd, p, s, flags, 0, 0]);
    if r != 0 {
        return Err(r);
    }
    Ok(0)
}
// wave15 GO end

/// The thread whose current call's result goes back as it is, without the carry flag
/// (`ulock_*` with `ULF_NO_ERRNO`; 0: none): set by the handler, taken by [`take_raw`].
static RAW_RESULT: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);

/// Whether the call just handled for the current thread returns its result raw (and clears it).
pub fn take_raw() -> bool {
    let tid = crate::compat::linux::proc::current_ids().0;
    RAW_RESULT.compare_exchange(tid, 0, core::sync::atomic::Ordering::Relaxed, core::sync::atomic::Ordering::Relaxed).is_ok()
}

pub(crate) fn lx(nr: u64, a: [u64; 6]) -> i64 {
    linux_call(nr, a)
}

/// Room for `len` bytes on the caller's stack, below its red zone.
fn scratch(f: &SyscallFrame, len: usize) -> u64 {
    (f.rsp.wrapping_sub(512 + len as u64)) & !0xF
}

fn put(addr: u64, b: &[u8]) -> Result<(), i64> {
    copy_out(addr, b).map_err(|_| EFAULT)
}

fn get(addr: u64, n: usize) -> Result<Vec<u8>, i64> {
    copy_in(addr, n).map_err(|_| EFAULT)
}

fn ok(r: Result<i64, i64>) -> Ret {
    Ret::of(match r {
        Ok(v) => v,
        Err(e) => e,
    })
}

/// The Linux call `nr` with the caller's own registers (`fork` copies them into the child).
fn lx_frame(f: &mut SyscallFrame, nr: u64) -> i64 {
    f.rax = nr;
    crate::compat::linux::dispatch_linux_syscall(f)
}

/// wave15 GN: the BSD number of the call being handled (also through `syscall(0, nr, ...)`;
/// read before the handler sleeps, under the kernel lock).
fn bsd_nr() -> u64 {
    crate::task::CURRENT_SYSCALL.load(core::sync::atomic::Ordering::Relaxed) & 0xFFFF
}

/// A kernel-local macOS call.
pub fn call(id: u16, f: &mut SyscallFrame, a: [u64; 6]) -> Ret {
    let fd = m::at_fd;
    let fl = m::at_flags;
    const CWD: u64 = m::LINUX_AT_FDCWD as u64;
    match id {
        // --- paths ---
        L_OPEN => Ret::of(lx(257, [CWD, a[0], m::open_flags(a[1]), a[2], 0, 0])),
        L_OPENAT => Ret::of(lx(257, [fd(a[0]), a[1], m::open_flags(a[2]), a[3], 0, 0])),
        L_ACCESS => Ret::of(lx(269, [CWD, a[0], a[1] & 7, 0, 0, 0])),
        L_FACCESSAT => Ret::of(if a[3] == 0 { lx(269, [fd(a[0]), a[1], a[2] & 7, 0, 0, 0]) } else { lx(439, [fd(a[0]), a[1], a[2] & 7, fl(a[3]), 0, 0]) }),
        L_FCHMODAT => Ret::of(lx(268, [fd(a[0]), a[1], a[2], 0, 0, 0])),
        L_FCHOWNAT => Ret::of(lx(260, [fd(a[0]), a[1], a[2], a[3], fl(a[4]), 0])),
        L_LINKAT => Ret::of(lx(265, [fd(a[0]), a[1], fd(a[2]), a[3], fl(a[4]), 0])),
        L_UNLINKAT => Ret::of(lx(263, [fd(a[0]), a[1], fl(a[2]) & 0x200, 0, 0, 0])),
        L_READLINKAT => Ret::of(lx(267, [fd(a[0]), a[1], a[2], a[3], 0, 0])),
        L_SYMLINKAT => Ret::of(lx(266, [a[0], fd(a[1]), a[2], 0, 0, 0])),
        L_MKDIRAT => Ret::of(lx(258, [fd(a[0]), a[1], a[2], 0, 0, 0])),
        L_RENAMEAT => Ret::of(lx(264, [fd(a[0]), a[1], fd(a[2]), a[3], 0, 0])),
        L_MKFIFOAT => Ret::of(lx(259, [fd(a[0]), a[1], (a[2] & 0o7777) | 0o010000, 0, 0, 0])),
        L_MKNODAT => Ret::of(lx(259, [fd(a[0]), a[1], a[2], dev_from_mac(a[3]), 0, 0])),
        L_TRUNCATE => Ret::of(lx(76, [a[0], a[1], 0, 0, 0, 0])),
        L_ISSETUGID => Ret::of(super::macos::issetugid()),
        L_FCNTL => ok(fcntl(f, a)),
        // --- stat and friends ---
        L_STAT => ok(stat(f, CWD, a[0], 0, a[1])),
        L_LSTAT => ok(stat(f, CWD, a[0], 0x100, a[1])),
        L_FSTAT => ok(stat(f, a[0], 0, 0x1000, a[1])),
        L_FSTATAT => ok(stat(f, fd(a[0]), a[1], fl(a[3]) & 0x100, a[2])),
        L_STATFS => ok(statfs(f, Some(a[0]), 0, a[1])),
        L_FSTATFS => ok(statfs(f, None, a[0], a[1])),
        L_GETDIRENTRIES64 => ok(getdirentries64(f, a)),
        L_GETATTRLIST => ok(super::mac_attr::getattrlist(f, CWD, a[0], a[1], a[2], a[3], a[4] & super::mac_attr::FSOPT_KNOWN)),
        L_FGETATTRLIST => ok(super::mac_attr::getattrlist(f, a[0], 0, a[1], a[2], a[3], (a[4] & super::mac_attr::FSOPT_KNOWN) | super::mac_attr::FD_ONLY)),
        L_GETATTRLISTAT => ok(super::mac_attr::getattrlist(f, fd(a[0]), a[1], a[2], a[3], a[4], a[5] & super::mac_attr::FSOPT_KNOWN)),
        // --- memory ---
        L_MMAP => ok(mmap(a)),
        L_MADVISE => Ret::of(match a[2] {
            0..=4 => lx(28, [a[0], a[1], a[2], 0, 0, 0]),
            5 => lx(28, [a[0], a[1], 8, 0, 0, 0]),      // MADV_FREE
            7 => lx(28, [a[0], a[1], 4, 0, 0, 0]),      // MADV_FREE_REUSABLE: may be zeroed
            6 | 8 | 9 | 10 => 0,                        // ZERO_WIRED_PAGES, FREE_REUSE, CAN_REUSE, PAGEOUT
            _ => EINVAL,
        }),
        L_MSYNC => Ret::of({
            let l = (a[2] & 1) | (a[2] & 2) | if a[2] & 0x10 != 0 { 4 } else { 0 };
            lx(26, [a[0], a[1], l, 0, 0, 0])
        }),
        // --- processes ---
        L_FORK | L_VFORK => {
            // The child returns 0 with rdx = 1 (XNU's libsyscall tells child from parent by
            // rdx); the parent gets the child's pid with rdx = 0
            f.rdx = 1;
            f.rflags &= !1;
            let r = lx_frame(f, if id == L_FORK { 57 } else { 58 });
            // (wave15 GN: the child's copy of libpthread's registration is made by the
            // scheduler while it builds the child: mac_thread::on_fork)
            Ret { r, r2: Some(0) }
        }
        L_PIPE => ok({
            let s = scratch(f, 8);
            match lx(293, [s, 0, 0, 0, 0, 0]) {
                0 => match get(s, 8) {
                    Ok(b) => return Ret { r: i32::from_le_bytes(b[0..4].try_into().unwrap()) as i64, r2: Some(i32::from_le_bytes(b[4..8].try_into().unwrap()) as u64) },
                    Err(e) => Err(e),
                },
                e => Err(e),
            }
        }),
        L_KILL => ok(sig_or_zero(a[1]).map(|s| lx(62, [a[0], s, 0, 0, 0, 0]))),
        L_PTHREAD_KILL => ok((|| -> Result<i64, i64> {
            let tid = super::mach_traps::thread_port_tid(a[0]).ok_or(-3i64)?; // ESRCH
            let (_, pid) = crate::compat::linux::proc::current_ids();
            sig_or_zero(a[1]).map(|s| lx(234, [pid, tid, s, 0, 0, 0]))
        })()),
        L_PTRACE => Ret::of(if a[0] == 31 { 0 } else { ENOTSUP }), // PT_DENY_ATTACH: accepted
        L_GETRLIMIT | L_SETRLIMIT => {
            // (_RLIMIT_POSIX_FLAG 0x1000: libc's UNIX03 setrlimit; the numbers are FreeBSD's)
            let b = [a[0] & 0xfff, a[1], a[2], a[3], a[4], a[5]];
            let fid = if id == L_GETRLIMIT { super::fbsd_calls::L_GETRLIMIT } else { super::fbsd_calls::L_SETRLIMIT };
            super::fbsd_calls::local_call(fid, f, b)
        }
        L_THREAD_SELFID => Ret::of(crate::compat::linux::proc::current_ids().0 as i64),
        L_GETTID => ok((|| -> Result<i64, i64> {
            put(a[0], &(lx(107, [0; 6]) as u32).to_le_bytes())?;
            put(a[1], &(lx(108, [0; 6]) as u32).to_le_bytes())?;
            Ok(0)
        })()),
        L_BSDTHREAD_REGISTER => ok(super::mac_thread::bsdthread_register(a)), // wave15 GN
        // wave15 GN begin: stage 2 step 1
        L_BSDTHREAD_CREATE => ok(super::mac_thread::bsdthread_create(f, a)),
        L_BSDTHREAD_TERMINATE => Ret::of(super::mac_thread::bsdthread_terminate(a)),
        L_WORKQ_OPEN => Ret::of(super::mac_thread::workq_open()),
        L_WORKQ_KERNRETURN => Ret::of(super::mac_workq::workq_kernreturn(f, a)), // wave15 GO
        L_BSDTHREAD_CTL => Ret::of(super::mac_thread::bsdthread_ctl(a[0])),
        L_SEMWAIT => Ret::of(super::mac_thread::semwait_signal(a)),
        L_PSYNCH => super::mac_thread::psynch(f, bsd_nr(), a),
        L_KQUEUE => Ret::of(super::mac_kq::kqueue()),
        L_KEVENT => Ret::of(super::mac_kq::kevent(f, bsd_nr(), a)),
        L_PROC_INFO => Ret::of(super::mac_proc::proc_info(a)),
        L_ENOTSUP => Ret::of(ENOTSUP),
        // wave15 GO begin
        L_STAT_EXT => ok(stat_ext(f, CWD, a[0], 0, a[1], a[3])),
        L_LSTAT_EXT => ok(stat_ext(f, CWD, a[0], 0x100, a[1], a[3])),
        L_FSTAT_EXT => ok(stat_ext(f, a[0], 0, 0x1000, a[1], a[3])),
        L_LISTXATTR => ok(listxattr(f, CWD, a[0], a[3])),
        L_FLISTXATTR => ok(listxattr(f, a[0], 0, a[3])),
        // wave15 GO end
        L_EPERM_QUIET => Ret::of(-1), // EPERM
        // wave15 GN end
        L_SET_CTHREAD_SELF => {
            // machdep 3: the thread's %gs base (TLS); XNU answers with the selector it uses
            let r = lx(158, [0x1001, a[0], 0, 0, 0, 0]); // arch_prctl(ARCH_SET_GS)
            Ret::of(if r < 0 { r } else { 0x0F })
        }
        L_ABORT_PAYLOAD => {
            crate::kprintln!("[persona] macOS {}: abort_with_payload (namespace {}, code {:#x})", crate::task::with_current_task_mut(|t| alloc::string::String::from(t.exe_path())).unwrap_or_default(), a[0], a[1]);
            let (tid, pid) = crate::compat::linux::proc::current_ids();
            crate::compat::linux::proc::post_thread(pid, tid, 6);
            Ret::of(0)
        }
        // --- signals ---
        L_SIGACTION => Ret::of(super::macos::sigaction(a[0], a[1], a[2])),
        L_SIGPROCMASK => ok(sigprocmask(a[0], a[1], a[2])),
        L_SIGPENDING => ok((|| -> Result<i64, i64> {
            let s = scratch(f, 8);
            match lx(127, [s, 8, 0, 0, 0, 0]) {
                0 => {
                    let b = get(s, 8)?;
                    put(a[0], &m::mask_to_mac(u64::from_le_bytes(b[0..8].try_into().unwrap())).to_le_bytes())?;
                    Ok(0)
                }
                e => Err(e),
            }
        })()),
        L_SIGSUSPEND => ok((|| -> Result<i64, i64> {
            // (the mask by value)
            let s = scratch(f, 8);
            put(s, &m::mask_from_mac(a[0] as u32).to_le_bytes())?;
            Ok(lx(130, [s, 8, 0, 0, 0, 0]))
        })()),
        L_SIGWAIT => ok(sigwait(f, a[0], a[1])),
        L_SIGRETURN => Ret::of(super::macos::sigreturn(a[0], a[1], a[2])),
        L_SETITIMER => ok((|| -> Result<i64, i64> {
            let s = scratch(f, 64);
            if a[1] != 0 {
                let b = get(a[1], 32)?;
                put(s, &m::timeval_to_linux(&b[0..16]))?;
                put(s + 16, &m::timeval_to_linux(&b[16..32]))?;
            }
            let r = lx(38, [a[0], if a[1] != 0 { s } else { 0 }, if a[2] != 0 { s + 32 } else { 0 }, 0, 0, 0]);
            if r == 0 && a[2] != 0 {
                put(a[2], &get(s + 32, 32)?)?;
            }
            Ok(r)
        })()),
        // --- time arguments (32-bit tv_usec) ---
        L_SELECT => ok((|| -> Result<i64, i64> {
            let s = scratch(f, 16);
            if a[4] != 0 {
                put(s, &m::timeval_to_linux(&get(a[4], 16)?))?;
            }
            Ok(lx(23, [a[0], a[1], a[2], a[3], if a[4] != 0 { s } else { 0 }, 0]))
        })()),
        L_UTIMES | L_FUTIMES => ok((|| -> Result<i64, i64> {
            let s = scratch(f, 32);
            if a[1] != 0 {
                let b = get(a[1], 32)?;
                put(s, &m::timeval_to_linux(&b[0..16]))?;
                put(s + 16, &m::timeval_to_linux(&b[16..32]))?;
            }
            let t = if a[1] != 0 { s } else { 0 };
            Ok(if id == L_UTIMES { lx(235, [a[0], t, 0, 0, 0, 0]) } else { lx(261, [a[0], 0, t, 0, 0, 0]) })
        })()),
        // --- terminals ---
        L_IOCTL => ok(ioctl(f, a[0], a[1], a[2])),
        // --- system information ---
        L_SYSCTL => ok(super::mac_sysctl::sysctl(a)),
        L_SYSCTLBYNAME => ok(super::mac_sysctl::sysctlbyname(a)),
        L_GETHOSTUUID => ok((|| -> Result<i64, i64> {
            // A stable host identity (the machine id would be better: stage 2)
            put(a[0], b"HydraOS-host-id\0")?;
            Ok(0)
        })()),
        L_GETENTROPY => ok((|| -> Result<i64, i64> {
            if a[1] > 256 {
                return Err(-5); // EIO, as macOS (more than 256 bytes)
            }
            let r = lx(318, [a[0], a[1], 0, 0, 0, 0]);
            if r < 0 { Err(r) } else { Ok(0) }
        })()),
        L_CSOPS => ok(csops(a)),
        // dyld's shared cache: none here (dyld loads every library from its file)
        L_SHARED_REGION => Ret::of(ENOMEM),
        // --- locks ---
        L_ULOCK_WAIT => ulock_wait(f, a[0], a[1], a[2], a[3].saturating_mul(1000)),
        L_ULOCK_WAIT2 => ulock_wait(f, a[0], a[1], a[2], a[3]),
        L_ULOCK_WAKE => ulock_wake(a[0], a[1]),
        // --- fixed answers ---
        L_ZERO => Ret::of(0),
        L_ENOSYS_QUIET => Ret::of(ENOSYS),
        L_EINVAL_QUIET => Ret::of(EINVAL),
        _ => Ret::of(ENOSYS),
    }
}

/// A macOS device number (major << 24 | minor) as Linux's.
fn dev_from_mac(d: u64) -> u64 {
    let (major, minor) = ((d >> 24) & 0xff, d & 0xff_ffff);
    (minor & 0xff) | (major << 8) | ((minor & !0xff) << 12)
}

fn sig_or_zero(s: u64) -> Result<u64, i64> {
    if s == 0 {
        return Ok(0);
    }
    m::sig_in(s).map(|v| v as u64).ok_or(EINVAL)
}

fn sigprocmask(how: u64, set: u64, oset: u64) -> Result<i64, i64> {
    let new = if set != 0 {
        let h = m::sigprocmask_how(how).ok_or(EINVAL)?;
        let b = get(set, 4)?;
        Some((h, m::mask_from_mac(u32::from_le_bytes(b[0..4].try_into().unwrap()))))
    } else {
        None
    };
    let old = crate::compat::linux::proc::change_mask(new)?;
    if oset != 0 {
        put(oset, &m::mask_to_mac(old).to_le_bytes())?;
    }
    Ok(0)
}

/// `__sigwait(set, sig)`: the macOS number of the signal taken.
fn sigwait(f: &SyscallFrame, set: u64, sig: u64) -> Result<i64, i64> {
    let b = get(set, 4)?;
    let s = scratch(f, 8);
    put(s, &m::mask_from_mac(u32::from_le_bytes(b[0..4].try_into().unwrap())).to_le_bytes())?;
    let r = lx(128, [s, 0, 0, 8, 0, 0]);
    if r < 0 {
        return Err(r);
    }
    put(sig, &(m::sig_out(r as u32) as i32).to_le_bytes())?;
    Ok(0)
}

/// `stat64` and friends: Linux `newfstatat` into the caller's stack, then macOS's layout.
fn stat(f: &SyscallFrame, dfd: u64, path: u64, flags: u64, out: u64) -> Result<i64, i64> {
    let s = scratch(f, m::LINUX_STAT_LEN);
    let empty = scratch(f, m::LINUX_STAT_LEN + 16);
    let p = if path == 0 {
        put(empty, &[0u8; 8])?;
        empty
    } else {
        path
    };
    let r = lx(262, [dfd, p, s, flags, 0, 0]);
    if r != 0 {
        return Err(r);
    }
    let l = get(s, m::LINUX_STAT_LEN)?;
    put(out, &m::stat64_from_linux(&l))?;
    Ok(0)
}

/// `statfs64(path)` / `fstatfs64(fd)`.
fn statfs(f: &SyscallFrame, path: Option<u64>, fd: u64, out: u64) -> Result<i64, i64> {
    let s = scratch(f, m::LINUX_STATFS_LEN);
    let r = match path {
        Some(p) => lx(137, [p, s, 0, 0, 0, 0]),
        None => lx(138, [fd, s, 0, 0, 0, 0]),
    };
    if r != 0 {
        return Err(r);
    }
    let l = get(s, m::LINUX_STATFS_LEN)?;
    put(out, &m::statfs64_from_linux(&l, b"/", b"hydra"))?;
    Ok(0)
}

/// `getdirentries64(fd, buf, nbytes, *position)`: Linux `getdents64` into the caller's
/// stack, then macOS `dirent64` records into `buf`; records that did not fit are read again
/// next time (the offset goes back to the last record taken).
fn getdirentries64(f: &SyscallFrame, a: [u64; 6]) -> Result<i64, i64> {
    let [dfd, buf, nbytes, pos, _, _] = a;
    let room = (nbytes as usize).min(64 * 1024);
    if room < m::dirent64_reclen(1) {
        return Err(EINVAL);
    }
    let base = lx(8, [dfd, 0, 1, 0, 0, 0]); // lseek(fd, 0, SEEK_CUR)
    let s = scratch(f, room);
    let r = lx(217, [dfd, s, room as u64, 0, 0, 0]);
    if r < 0 {
        return Err(r);
    }
    let l = get(s, r as usize)?;
    let (out, used, last) = m::dirents_from_linux(&l, room);
    if used < r as usize {
        // Not everything fit: back to just after the last record taken (or where we began)
        let back = match last {
            Some(o) => o,
            None if base >= 0 => base as u64,
            None => 0,
        };
        lx(8, [dfd, back, 0, 0, 0, 0]);
        if out.is_empty() {
            return Err(EINVAL);
        }
    }
    put(buf, &out)?;
    if pos != 0 {
        put(pos, &(base.max(0) as u64).to_le_bytes())?;
    }
    Ok(out.len() as i64)
}

/// macOS `fcntl(fd, cmd, arg)`.
fn fcntl(f: &mut SyscallFrame, a: [u64; 6]) -> Result<i64, i64> {
    let [fdn, cmd, arg, ..] = a;
    match m::fcntl_cmd(cmd) {
        m::Fcntl::Same(l) => Ok(lx(72, [fdn, l, arg, 0, 0, 0])),
        m::Fcntl::GetFl => {
            let r = lx(72, [fdn, 3, 0, 0, 0, 0]);
            Ok(if r < 0 { r } else { m::fl_to_mac(r as u64) as i64 })
        }
        m::Fcntl::SetFl => Ok(lx(72, [fdn, 4, m::fl_from_mac(arg), 0, 0, 0])),
        m::Fcntl::GetPath => {
            // readlink("/proc/self/fd/N") into the caller's buffer (MAXPATHLEN 1024)
            let mut p = Vec::from(&b"/proc/self/fd/"[..]);
            let mut n = Vec::new();
            let mut v = fdn as u32;
            loop {
                n.push(b'0' + (v % 10) as u8);
                v /= 10;
                if v == 0 {
                    break;
                }
            }
            n.reverse();
            p.extend_from_slice(&n);
            p.push(0);
            let s = scratch(f, p.len() + 16);
            put(s, &p)?;
            let r = lx(89, [s, arg, 1023, 0, 0, 0]);
            if r < 0 {
                return Err(r);
            }
            put(arg + r as u64, &[0])?;
            Ok(0)
        }
        m::Fcntl::Fsync => Ok(lx(74, [fdn, 0, 0, 0, 0, 0])),
        m::Fcntl::Zero => Ok(0),
        m::Fcntl::Unknown => {
            super::macos::note_missing(92, Some(cmd));
            Err(EINVAL)
        }
    }
}

/// macOS `mmap`: the flags translated; anonymous mappings drop the memory tag macOS passes
/// in the descriptor.
fn mmap(a: [u64; 6]) -> Result<i64, i64> {
    let [addr, len, prot, flags, fdn, off] = a;
    let (l, anon) = m::mmap_flags(flags);
    let fdl = if anon { u64::MAX } else { fdn as i32 as i64 as u64 };
    Ok(lx(9, [addr, len, prot & 7, l, fdl, if anon { 0 } else { off }]))
}

/// `csops(pid, ops, useraddr, usersize)`: code signing status; Hydra checks no signatures,
/// so every program is "valid", nothing is enforced.
fn csops(a: [u64; 6]) -> Result<i64, i64> {
    let (ops, addr, size) = (a[1], a[2], a[3] as usize);
    match ops {
        0 => {
            // CS_OPS_STATUS: CS_VALID | CS_SIGNED
            if size >= 4 {
                put(addr, &(0x1u32 | 0x2000_0000).to_le_bytes())?;
            }
            Ok(0)
        }
        // CS_OPS_CDHASH, _ENTITLEMENTS_BLOB, _IDENTITY, _TEAMID...: none
        _ => {
            if size > 0 && size <= 4096 && addr != 0 {
                put(addr, &alloc::vec![0u8; size])?;
            }
            Err(-22)
        }
    }
}

/// `ulock_wait(op, addr, value, timeout)` (`timeout` in nanoseconds here; 0: none): wait while
/// the 32-bit word at `addr` holds `value` (the futex). `ULF_NO_ERRNO` (0x1000000): the
/// result is `-errno` without the carry flag.
fn ulock_wait(f: &SyscallFrame, op: u64, addr: u64, value: u64, timeout_ns: u64) -> Ret {
    let ts = if timeout_ns != 0 {
        let s = scratch(f, 16);
        let mut b = [0u8; 16];
        b[0..8].copy_from_slice(&(timeout_ns / 1_000_000_000).to_le_bytes());
        b[8..16].copy_from_slice(&(timeout_ns % 1_000_000_000).to_le_bytes());
        if put(s, &b).is_err() {
            return Ret::of(EFAULT);
        }
        s
    } else {
        0
    };
    // FUTEX_WAIT (shared: UL_COMPARE_AND_WAIT_SHARED 3, UL_UNFAIR_LOCK64_SHARED 4...)
    let shared = matches!(op & 0xff, 3 | 6);
    let r = match lx(202, [addr, if shared { 0 } else { 128 }, value & 0xffff_ffff, ts, 0, 0]) {
        EAGAIN => 0, // the value had already changed: no wait
        r => r,
    };
    raw_if(op, r)
}

/// `ulock_wake(op, addr, wake_value)`: wake one waiter (`ULF_WAKE_ALL` 0x100: all);
/// `ENOENT` when nobody waited.
fn ulock_wake(op: u64, addr: u64) -> Ret {
    let shared = matches!(op & 0xff, 3 | 6);
    let n = if op & 0x100 != 0 { i32::MAX as u64 } else { 1 };
    let r = match lx(202, [addr, if shared { 1 } else { 129 }, n, 0, 0, 0]) {
        0 => ENOENT,
        r if r > 0 => 0,
        e => e,
    };
    raw_if(op, r)
}

fn raw_if(op: u64, r: i64) -> Ret {
    if op & 0x100_0000 != 0 {
        RAW_RESULT.store(crate::compat::linux::proc::current_ids().0, core::sync::atomic::Ordering::Relaxed);
        // -errno in macOS's numbers
        let r = if r < 0 { -(super::abi::bsd_errno(&super::abi::MACOS_ERRNO, (-r) as u64) as i64) } else { r };
        return Ret::of(r);
    }
    Ret::of(r)
}

/// `ioctl(fd, cmd, arg)` on a terminal (and the `FIO*` calls): macOS's commands and its
/// `struct termios` (64-bit flags) onto Linux's.
fn ioctl(f: &SyscallFrame, fdn: u64, cmd: u64, arg: u64) -> Result<i64, i64> {
    let cmd = cmd & 0xffff_ffff;
    match cmd {
        0x4048_7413 => {
            // TIOCGETA
            let s = scratch(f, 64);
            let r = lx(16, [fdn, 0x5401, s, 0, 0, 0]);
            if r != 0 {
                return Err(r);
            }
            put(arg, &m::termios_to_mac(&get(s, 60)?))?;
            Ok(0)
        }
        0x8048_7414 | 0x8048_7415 | 0x8048_7416 => {
            // TIOCSETA, TIOCSETAW, TIOCSETAF
            let s = scratch(f, 64);
            let b = get(arg, m::MAC_TERMIOS_LEN)?;
            // (the Linux line discipline byte and c_cc beyond macOS's come from the terminal)
            let r = lx(16, [fdn, 0x5401, s, 0, 0, 0]);
            if r != 0 {
                return Err(r);
            }
            let mut l = get(s, 60)?;
            m::termios_from_mac(&b, &mut l);
            put(s, &l)?;
            Ok(lx(16, [fdn, 0x5402 + (cmd - 0x8048_7414), s, 0, 0, 0]))
        }
        0x4008_7468 => Ok(lx(16, [fdn, 0x5413, arg, 0, 0, 0])), // TIOCGWINSZ
        0x8008_7467 => Ok(lx(16, [fdn, 0x5414, arg, 0, 0, 0])), // TIOCSWINSZ
        0x4004_7477 => Ok(lx(16, [fdn, 0x540F, arg, 0, 0, 0])), // TIOCGPGRP
        0x8004_7476 => Ok(lx(16, [fdn, 0x5410, arg, 0, 0, 0])), // TIOCSPGRP
        0x2000_7461 => Ok(lx(16, [fdn, 0x540E, 0, 0, 0, 0])),   // TIOCSCTTY
        0x4004_667F => Ok(lx(16, [fdn, 0x541B, arg, 0, 0, 0])), // FIONREAD
        0x8004_667E => Ok(lx(16, [fdn, 0x5421, arg, 0, 0, 0])), // FIONBIO
        0x2000_6601 => Ok(lx(72, [fdn, 2, 1, 0, 0, 0])),        // FIOCLEX
        0x2000_6602 => Ok(lx(72, [fdn, 2, 0, 0, 0, 0])),        // FIONCLEX
        0x4004_7473 => Err(ENOTTY),                             // TIOCGETD
        // wave15 GN: FIODTYPE (libc's stdio): D_TTY 3 for a terminal (TCGETS works), else
        // ENOTTY as for a file
        0x4004_667A => {
            let s = scratch(f, 64);
            let r = lx(16, [fdn, 0x5401, s, 0, 0, 0]);
            if r != 0 {
                return Err(ENOTTY);
            }
            put(arg, &3u32.to_le_bytes())?;
            Ok(0)
        }
        _ => {
            super::macos::note_missing(54, Some(cmd));
            Err(ENOTTY)
        }
    }
}

