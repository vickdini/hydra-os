//! # The macOS personality: pure layouts and numbers (wave 15, Group M; wave15 GM)
//!
//! Everything about macOS's binary interface that needs no kernel state, so the host unit
//! tests compile this file as it is (`docs/personality-design.md` sections 2.3–2.6, 5 and 6):
//!
//! - the **call classes** in `rax` ([`decode`]): class 1 Mach traps, 2 BSD calls
//!   (`0x2000000 | n`), 3 machine-dependent calls; one [`super::Table`] holds all three, at
//!   [`BSD_BASE`], [`MACH_BASE`] and [`MDEP_BASE`];
//! - flags and constants: `open` ([`open_flags`]), the `AT_*` calls ([`at_fd`], [`at_flags`]),
//!   `fcntl`, `mmap`, signal masks (32 bits, [`mask_from_mac`]), `sigaction` flags;
//! - layouts: `struct stat64` ([`stat64_from_linux`]), `struct statfs64`, `struct dirent64`
//!   ([`dirents_from_linux`]), `siginfo_t`, the signal frame's `ucontext64`/`mcontext64`,
//!   `struct timeval` (a 32-bit `tv_usec`);
//! - the **commpage** ([`commpage`]) and the **initial stack** ([`initial_stack`]: the main
//!   program's header address, `argc`, `argv`, `envp`, the `apple[]` strings).

use alloc::vec::Vec;

// ----------------------------------------------------------------------
// Call classes
// ----------------------------------------------------------------------

/// `SYSCALL_CLASS_MACH`.
pub const CLASS_MACH: u64 = 1;
/// `SYSCALL_CLASS_UNIX`.
pub const CLASS_UNIX: u64 = 2;
/// `SYSCALL_CLASS_MDEP`.
pub const CLASS_MDEP: u64 = 3;
/// Table index of BSD call 0.
pub const BSD_BASE: u64 = 0;
/// BSD calls end below this (XNU's numbers end at 557).
pub const BSD_LEN: u64 = 640;
/// Table index of Mach trap 0.
pub const MACH_BASE: u64 = 640;
/// Mach traps end below this (XNU's end at 128).
pub const MACH_LEN: u64 = 128;
/// Table index of machine-dependent call 0.
pub const MDEP_BASE: u64 = 768;
/// Machine-dependent calls end below this.
pub const MDEP_LEN: u64 = 16;
/// The machine-dependent call that sets the thread's TLS base (`thread_fast_set_cthread_self64`).
pub const MDEP_SET_CTHREAD_SELF: u64 = 3;

/// The table index of the macOS call in `rax` (`(class << 24) | number`; the high 32 bits are
/// ignored, as XNU does), or `None` for a class or number macOS does not have (`ENOSYS` and
/// `SIGSYS`, XNU's `nosys`).
pub fn decode(rax: u64) -> Option<u64> {
    let class = (rax >> 24) & 0xFF;
    let nr = rax & 0x00FF_FFFF;
    match class {
        CLASS_UNIX if nr < BSD_LEN => Some(BSD_BASE + nr),
        CLASS_MACH if nr < MACH_LEN => Some(MACH_BASE + nr),
        CLASS_MDEP if nr < MDEP_LEN => Some(MDEP_BASE + nr),
        _ => None,
    }
}

/// What a table index is: (class, number) (the inverse of [`decode`]).
pub fn class_of(idx: u64) -> (u64, u64) {
    if idx >= MDEP_BASE {
        (CLASS_MDEP, idx - MDEP_BASE)
    } else if idx >= MACH_BASE {
        (CLASS_MACH, idx - MACH_BASE)
    } else {
        (CLASS_UNIX, idx)
    }
}

/// Writes a Mach trap's result: `kern_return_t` (or a port name) as it is in `rax`, the
/// carry flag untouched (XNU's Mach traps do not use it).
pub fn encode_mach(rax: &mut u64, r: i64) {
    *rax = r as u64;
}

// ----------------------------------------------------------------------
// Flags and constants
// ----------------------------------------------------------------------

/// macOS `AT_FDCWD`.
pub const AT_FDCWD: i32 = -2;
/// Linux `AT_FDCWD`.
pub const LINUX_AT_FDCWD: i64 = -100;

/// A macOS directory descriptor of an `*at` call, as Linux's.
pub fn at_fd(fd: u64) -> u64 {
    if fd as i32 == AT_FDCWD {
        LINUX_AT_FDCWD as u64
    } else {
        fd as i32 as i64 as u64
    }
}

/// macOS `AT_*` flags (`AT_EACCESS 0x10`, `AT_SYMLINK_NOFOLLOW 0x20`, `AT_SYMLINK_FOLLOW 0x40`,
/// `AT_REMOVEDIR 0x80`) as Linux's.
pub fn at_flags(f: u64) -> u64 {
    let mut l = 0;
    if f & 0x10 != 0 {
        l |= 0x200; // AT_EACCESS
    }
    if f & 0x20 != 0 {
        l |= 0x100; // AT_SYMLINK_NOFOLLOW
    }
    if f & 0x40 != 0 {
        l |= 0x400; // AT_SYMLINK_FOLLOW
    }
    if f & 0x80 != 0 {
        l |= 0x200; // AT_REMOVEDIR (unlinkat)
    }
    l
}

/// macOS `open` flags as Linux's.
pub fn open_flags(f: u64) -> u64 {
    const MAP: [(u64, u64); 12] = [
        (0x4, 0x800),          // O_NONBLOCK
        (0x8, 0x400),          // O_APPEND
        (0x40, 0x2000),        // O_ASYNC
        (0x80, 0x10_1000),     // O_SYNC
        (0x100, 0x2_0000),     // O_NOFOLLOW
        (0x200, 0x40),         // O_CREAT
        (0x400, 0x200),        // O_TRUNC
        (0x800, 0x80),         // O_EXCL
        (0x2_0000, 0x100),     // O_NOCTTY
        (0x10_0000, 0x1_0000), // O_DIRECTORY
        (0x40_0000, 0x1000),   // O_DSYNC
        (0x100_0000, 0x8_0000), // O_CLOEXEC
    ];
    let mut l = f & 3;
    for (m, x) in MAP {
        if f & m != 0 {
            l |= x;
        }
    }
    if f & 0x20_0000 != 0 {
        l |= 0x2_0000 | 0x20_0000; // O_SYMLINK: the link itself (O_NOFOLLOW | O_PATH)
    }
    l
}

/// Linux file status flags (`F_GETFL`) as macOS's.
pub fn fl_to_mac(l: u64) -> u64 {
    let mut f = l & 3;
    for (m, x) in [(0x800u64, 0x4u64), (0x400, 0x8), (0x2000, 0x40), (0x10_1000, 0x80), (0x1000, 0x40_0000)] {
        if l & m == m {
            f |= x;
        }
    }
    f
}

/// macOS `F_SETFL` flags (`O_NONBLOCK`, `O_APPEND`, `O_ASYNC`) as Linux's.
pub fn fl_from_mac(f: u64) -> u64 {
    let mut l = 0;
    for (m, x) in [(0x4u64, 0x800u64), (0x8, 0x400), (0x40, 0x2000)] {
        if f & m != 0 {
            l |= x;
        }
    }
    l
}

/// What a macOS `fcntl` command becomes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Fcntl {
    /// The Linux command with the same argument.
    Same(u64),
    /// `F_GETFL`: the result translated.
    GetFl,
    /// `F_SETFL`: the argument translated.
    SetFl,
    /// `F_GETPATH`: the descriptor's path into a 1,024-byte buffer.
    GetPath,
    /// Accepted, nothing to do (`F_FULLFSYNC` is an `fsync`; caching hints, code signatures).
    Zero,
    /// `F_FULLFSYNC`, `F_BARRIERFSYNC`: an `fsync`.
    Fsync,
    /// Not supported (`EINVAL`).
    Unknown,
}

/// A macOS `fcntl` command (`sys/fcntl.h`).
pub fn fcntl_cmd(cmd: u64) -> Fcntl {
    match cmd {
        0 => Fcntl::Same(0),   // F_DUPFD
        1 => Fcntl::Same(1),   // F_GETFD
        2 => Fcntl::Same(2),   // F_SETFD
        3 => Fcntl::GetFl,     // F_GETFL
        4 => Fcntl::SetFl,     // F_SETFL
        5 => Fcntl::Same(9),   // F_GETOWN
        6 => Fcntl::Same(8),   // F_SETOWN
        67 => Fcntl::Same(1030), // F_DUPFD_CLOEXEC
        50 => Fcntl::GetPath,
        51 | 85 => Fcntl::Fsync, // F_FULLFSYNC, F_BARRIERFSYNC
        // F_RDAHEAD 45, F_NOCACHE 48, F_RDADVISE 44, F_SETNOSIGPIPE 73, F_ADDSIGS 59,
        // F_ADDFILESIGS 61, F_ADDFILESIGS_RETURN 97, F_CHECK_LV 98, F_SETPROTECTIONCLASS 64,
        // F_SINGLE_WRITER 76, F_GETPROTECTIONCLASS 63 (0 = none); wave15 GN: F_SPECULATIVE_READ
        // 101 (advisory, dyld)
        44 | 45 | 48 | 59 | 61 | 63 | 64 | 73 | 76 | 97 | 98 | 101 => Fcntl::Zero,
        _ => Fcntl::Unknown,
    }
}

/// macOS `mmap` flags as Linux's, and whether the mapping is anonymous (`MAP_ANON` 0x1000;
/// macOS passes a memory tag in the descriptor of anonymous mappings, which Linux must not see).
pub fn mmap_flags(f: u64) -> (u64, bool) {
    let mut l = f & 0x3; // MAP_SHARED, MAP_PRIVATE
    if f & 0x10 != 0 {
        l |= 0x10; // MAP_FIXED
    }
    if f & 0x40 != 0 {
        l |= 0x4000; // MAP_NORESERVE
    }
    if f & 0x8000 != 0 {
        l |= 0x40; // MAP_32BIT
    }
    let anon = f & 0x1000 != 0;
    if anon {
        l |= 0x20;
    }
    // (MAP_JIT 0x800, MAP_NOCACHE 0x400, MAP_RESILIENT_* 0x2000/0x4000, MAP_UNIX03 0x40000:
    // nothing to do on Hydra)
    (l, anon)
}

/// `sigaction` flags (macOS's are FreeBSD's) and the internal (Linux) bits.
pub const SA_FLAGS: [(u64, u64); 7] = [
    (0x01, 0x0800_0000), // SA_ONSTACK
    (0x02, 0x1000_0000), // SA_RESTART
    (0x04, 0x8000_0000), // SA_RESETHAND
    (0x08, 0x1),         // SA_NOCLDSTOP
    (0x10, 0x4000_0000), // SA_NODEFER
    (0x20, 0x2),         // SA_NOCLDWAIT
    (0x40, 0x4),         // SA_SIGINFO
];

/// macOS `sa_flags` as internal ones.
pub fn sa_flags_in(f: u64) -> u64 {
    SA_FLAGS.iter().filter(|(m, _)| f & m != 0).fold(0, |a, (_, l)| a | l)
}

/// Internal `sa_flags` as macOS's.
pub fn sa_flags_out(l: u64) -> u64 {
    SA_FLAGS.iter().filter(|(_, x)| l & x != 0).fold(0, |a, (m, _)| a | m)
}

/// A macOS signal number (1..=31, numbered as FreeBSD's) as the internal one.
pub fn sig_in(s: u64) -> Option<u32> {
    if (1..=31).contains(&s) {
        super::abi::freebsd_sig_to_internal(s)
    } else {
        None
    }
}

/// An internal signal number as macOS's (0 for signals macOS does not have).
pub fn sig_out(s: u32) -> u32 {
    let m = super::abi::internal_sig_to_freebsd(s);
    if (1..=31).contains(&m) {
        m
    } else {
        0
    }
}

/// A macOS 32-bit signal mask as the internal 64-bit one.
pub fn mask_from_mac(m: u32) -> u64 {
    let mut l = 0u64;
    for s in 1..=31u64 {
        if m & (1 << (s - 1)) != 0 {
            if let Some(i) = sig_in(s) {
                l |= 1 << (i - 1);
            }
        }
    }
    l
}

/// The internal 64-bit mask as macOS's 32-bit one (signals macOS lacks are dropped).
pub fn mask_to_mac(l: u64) -> u32 {
    let mut m = 0u32;
    for i in 1..=64u32 {
        if l & (1 << (i - 1)) != 0 {
            let s = sig_out(i);
            if s != 0 {
                m |= 1 << (s - 1);
            }
        }
    }
    m
}

/// `sigprocmask`'s `how` (macOS: `SIG_BLOCK` 1, `SIG_UNBLOCK` 2, `SIG_SETMASK` 3) as Linux's (0, 1, 2).
pub fn sigprocmask_how(h: u64) -> Option<u64> {
    match h {
        1 => Some(0),
        2 => Some(1),
        3 => Some(2),
        _ => None,
    }
}

// ----------------------------------------------------------------------
// Layouts
// ----------------------------------------------------------------------

fn rd64(b: &[u8], o: usize) -> u64 {
    u64::from_le_bytes(b[o..o + 8].try_into().unwrap())
}
fn rd32(b: &[u8], o: usize) -> u32 {
    u32::from_le_bytes(b[o..o + 4].try_into().unwrap())
}
fn wr64(b: &mut [u8], o: usize, v: u64) {
    b[o..o + 8].copy_from_slice(&v.to_le_bytes());
}
fn wr32(b: &mut [u8], o: usize, v: u32) {
    b[o..o + 4].copy_from_slice(&v.to_le_bytes());
}
fn wr16(b: &mut [u8], o: usize, v: u16) {
    b[o..o + 2].copy_from_slice(&v.to_le_bytes());
}

/// A Linux device number (`new_encode_dev`) as a macOS `dev_t` (major << 24 | minor).
pub fn dev_to_mac(d: u64) -> u32 {
    let major = ((d >> 8) & 0xfff) | ((d >> 32) & !0xfff);
    let minor = (d & 0xff) | ((d >> 12) & !0xff);
    ((major as u32 & 0xff) << 24) | (minor as u32 & 0xff_ffff)
}

/// `sizeof(struct stat64)` on macOS.
pub const STAT64_LEN: usize = 144;
/// `sizeof(struct stat)` on Linux x86_64.
pub const LINUX_STAT_LEN: usize = 144;

/// Linux's `struct stat` as macOS's `struct stat64` (`$INODE64`; the birth time is the
/// change time).
pub fn stat64_from_linux(l: &[u8]) -> [u8; STAT64_LEN] {
    let mut m = [0u8; STAT64_LEN];
    wr32(&mut m, 0, dev_to_mac(rd64(l, 0)));
    wr16(&mut m, 4, rd32(l, 24) as u16); // st_mode
    wr16(&mut m, 6, rd64(l, 16).min(0xffff) as u16); // st_nlink
    wr64(&mut m, 8, rd64(l, 8)); // st_ino
    wr32(&mut m, 16, rd32(l, 28)); // st_uid
    wr32(&mut m, 20, rd32(l, 32)); // st_gid
    wr32(&mut m, 24, dev_to_mac(rd64(l, 40))); // st_rdev
    // atime, mtime, ctime, birthtime (= ctime)
    for (i, lo) in [72usize, 88, 104, 104].iter().enumerate() {
        wr64(&mut m, 32 + i * 16, rd64(l, *lo));
        wr64(&mut m, 40 + i * 16, rd64(l, lo + 8));
    }
    wr64(&mut m, 96, rd64(l, 48)); // st_size
    wr64(&mut m, 104, rd64(l, 64)); // st_blocks
    wr32(&mut m, 112, rd64(l, 56) as u32); // st_blksize
    m
}

/// `sizeof(struct statfs64)` on macOS (`$INODE64` `struct statfs`).
pub const STATFS64_LEN: usize = 2168;
/// `sizeof(struct statfs)` on Linux x86_64.
pub const LINUX_STATFS_LEN: usize = 120;

/// The file system type name macOS shows for a Linux file system magic number.
pub fn fstypename(magic: u64) -> &'static str {
    match magic {
        0x2fc1_2fc1 => "zfs",
        0x0102_1994 => "tmpfs",
        0x9fa0 => "procfs",
        0x6265_6572 => "sysfs",
        0x1cd1 => "devpts",
        0x6573_5546 => "fuse",
        _ => "hydrafs",
    }
}

/// Linux's `struct statfs` as macOS's `struct statfs64`, mounted on `on` (from `from`).
pub fn statfs64_from_linux(l: &[u8], on: &[u8], from: &[u8]) -> Vec<u8> {
    let mut m = alloc::vec![0u8; STATFS64_LEN];
    let bsize = rd64(l, 8);
    wr32(&mut m, 0, bsize as u32); // f_bsize
    wr32(&mut m, 4, bsize.min(1 << 20) as u32); // f_iosize
    wr64(&mut m, 8, rd64(l, 16)); // f_blocks
    wr64(&mut m, 16, rd64(l, 24)); // f_bfree
    wr64(&mut m, 24, rd64(l, 32)); // f_bavail
    wr64(&mut m, 32, rd64(l, 40)); // f_files
    wr64(&mut m, 40, rd64(l, 48)); // f_ffree
    wr64(&mut m, 48, rd64(l, 56)); // f_fsid
    let lflags = rd64(l, 80);
    let mut flags = 0x1000u32; // MNT_LOCAL
    if lflags & 1 != 0 {
        flags |= 0x1; // MNT_RDONLY
    }
    if lflags & 2 != 0 {
        flags |= 0x8; // MNT_NOSUID
    }
    if lflags & 8 != 0 {
        flags |= 0x4; // MNT_NOEXEC
    }
    wr32(&mut m, 64, flags);
    let name = fstypename(rd64(l, 0)).as_bytes();
    m[72..72 + name.len()].copy_from_slice(name);
    let on = &on[..on.len().min(1023)];
    m[88..88 + on.len()].copy_from_slice(on);
    let from = &from[..from.len().min(1023)];
    m[1112..1112 + from.len()].copy_from_slice(from);
    m
}

/// The length of a macOS `struct dirent64` record for a name of `namlen` bytes.
pub fn dirent64_reclen(namlen: usize) -> usize {
    (21 + namlen + 1 + 7) & !7
}

/// Linux `getdents64` records (`buf`) as macOS `struct dirent64` records, as many as fit in
/// `room` bytes: `(records, Linux bytes consumed, the Linux d_off of the last record taken)`.
/// A malformed Linux record ends the conversion.
pub fn dirents_from_linux(buf: &[u8], room: usize) -> (Vec<u8>, usize, Option<u64>) {
    let mut out = Vec::new();
    let mut p = 0;
    let mut last = None;
    while p + 19 <= buf.len() {
        let reclen = u16::from_le_bytes([buf[p + 16], buf[p + 17]]) as usize;
        if reclen < 20 || p + reclen > buf.len() {
            break;
        }
        let ino = rd64(buf, p);
        let off = rd64(buf, p + 8);
        let ty = buf[p + 18];
        let name = &buf[p + 19..p + reclen];
        let n = name.iter().position(|&b| b == 0).unwrap_or(name.len()).min(1023);
        let rl = dirent64_reclen(n);
        if out.len() + rl > room {
            break;
        }
        let o = out.len();
        out.resize(o + rl, 0);
        wr64(&mut out, o, ino);
        wr64(&mut out, o + 8, off); // d_seekoff
        wr16(&mut out, o + 16, rl as u16);
        wr16(&mut out, o + 18, n as u16);
        out[o + 20] = ty; // DT_* are the same numbers
        out[o + 21..o + 21 + n].copy_from_slice(&name[..n]);
        p += reclen;
        last = Some(off);
    }
    (out, p, last)
}

/// A macOS `struct timeval` (`tv_sec` 64-bit, `tv_usec` 32-bit, padded to 16 bytes) as
/// Linux's (16 bytes, both 64-bit): the padding is not part of `tv_usec`.
pub fn timeval_to_linux(m: &[u8]) -> [u8; 16] {
    let mut l = [0u8; 16];
    l[0..8].copy_from_slice(&m[0..8]);
    wr64(&mut l, 8, rd32(m, 8) as i32 as i64 as u64);
    l
}

/// `sizeof(siginfo_t)` on macOS (64-bit).
pub const SIGINFO_LEN: usize = 104;

/// Linux's `siginfo_t` (128 bytes) as macOS's `__siginfo` (104 bytes): signal, errno, code,
/// pid, uid, status, address, value.
pub fn siginfo_from_linux(l: &[u8]) -> [u8; SIGINFO_LEN] {
    let mut m = [0u8; SIGINFO_LEN];
    let signo = rd32(l, 0);
    wr32(&mut m, 0, sig_out(signo));
    wr32(&mut m, 4, rd32(l, 4)); // si_errno
    let code = rd32(l, 8) as i32;
    // SI_USER (0 on Linux) is 0x10001 on macOS; SI_QUEUE -1 -> 0x10002; SI_TIMER -2 -> 0x10003
    let mcode = match code {
        0 => 0x10001,
        -1 => 0x10002,
        -2 => 0x10003,
        -3 => 0x10004, // SI_MESGQ
        c => c,
    };
    wr32(&mut m, 8, mcode as u32);
    let fault = matches!(signo, 4 | 7 | 8 | 11 | 5);
    if fault {
        wr64(&mut m, 24, rd64(l, 16)); // si_addr
    } else {
        wr32(&mut m, 12, rd32(l, 16)); // si_pid
        wr32(&mut m, 16, rd32(l, 20)); // si_uid
        if signo == 17 {
            wr32(&mut m, 20, rd32(l, 24)); // si_status
        }
        wr64(&mut m, 32, rd64(l, 24)); // si_value
    }
    m
}

/// `sizeof(struct user_ucontext64)` (the signal frame's `ucontext`).
pub const UCONTEXT64_LEN: usize = 56;
/// `sizeof(struct mcontext64)`: exception state 16, thread state 168, float state 524.
pub const MCONTEXT64_LEN: usize = 708;
/// Offset of the thread state in `mcontext64`.
pub const MC_SS: usize = 16;
/// Offset of the float state in `mcontext64`.
pub const MC_FS: usize = 184;
/// The red zone below a signal-interrupted stack.
pub const REDZONE: u64 = 128;
/// `UC_FLAVOR` (`infostyle` with the full context; `_sigtramp` passes it back).
pub const UC_FLAVOR: u64 = 30;
/// `UC_TRAD`.
pub const UC_TRAD: u64 = 1;
/// `sigreturn`'s `infostyle` flags that change the alternate stack's state.
pub const UC_RESET_ALT_STACK: u64 = 0x8000_0000;
/// See [`UC_RESET_ALT_STACK`].
pub const UC_SET_ALT_STACK: u64 = 0x4000_0000;

/// The registers of macOS's `x86_thread_state64` in its order: `rax rbx rcx rdx rdi rsi rbp
/// rsp r8 r9 r10 r11 r12 r13 r14 r15 rip rflags cs fs gs`.
pub type ThreadState = [u64; 21];

/// Packs `mcontext64`: the exception state (trap number, error code, fault address), the
/// thread state and the FXSAVE area.
pub fn pack_mcontext(trapno: u32, err: u32, faultvaddr: u64, ss: &ThreadState, fx: &[u8; 512]) -> [u8; MCONTEXT64_LEN] {
    let mut m = [0u8; MCONTEXT64_LEN];
    m[0..2].copy_from_slice(&(trapno as u16).to_le_bytes());
    wr32(&mut m, 4, err);
    wr64(&mut m, 8, faultvaddr);
    for (i, r) in ss.iter().enumerate() {
        wr64(&mut m, MC_SS + i * 8, *r);
    }
    // x86_float_state64: 8 reserved bytes, then FXSAVE's 512 bytes, then 4 reserved
    m[MC_FS + 8..MC_FS + 8 + 512].copy_from_slice(fx);
    m
}

/// Unpacks the thread state and FXSAVE area of an `mcontext64` of `len` bytes (at least the
/// thread state; the float state only if the context holds it).
pub fn unpack_mcontext(m: &[u8]) -> Option<(ThreadState, Option<[u8; 512]>)> {
    if m.len() < MC_SS + 168 {
        return None;
    }
    let mut ss = [0u64; 21];
    for (i, r) in ss.iter_mut().enumerate() {
        *r = rd64(m, MC_SS + i * 8);
    }
    let fx = if m.len() >= MC_FS + 8 + 512 {
        let mut f = [0u8; 512];
        f.copy_from_slice(&m[MC_FS + 8..MC_FS + 8 + 512]);
        sanitize_fx(&mut f);
        Some(f)
    } else {
        None
    };
    Some((ss, fx))
}

/// Packs `user_ucontext64`: on the alternate stack?, the mask to restore, the alternate stack,
/// the size and address of the `mcontext64`.
pub fn pack_ucontext(onstack: bool, mask: u32, ss_sp: u64, ss_size: u64, ss_flags: u32, mcsize: u64, mctx: u64) -> [u8; UCONTEXT64_LEN] {
    let mut u = [0u8; UCONTEXT64_LEN];
    wr32(&mut u, 0, onstack as u32);
    wr32(&mut u, 4, mask);
    wr64(&mut u, 8, ss_sp);
    wr64(&mut u, 16, ss_size);
    wr32(&mut u, 24, ss_flags);
    wr64(&mut u, 32, 0); // uc_link
    wr64(&mut u, 40, mcsize);
    wr64(&mut u, 48, mctx);
    u
}

/// The parts of a `user_ucontext64` `sigreturn` needs: (mask, mcontext size, mcontext address).
pub fn unpack_ucontext(u: &[u8]) -> Option<(u32, u64, u64)> {
    if u.len() < UCONTEXT64_LEN {
        return None;
    }
    Some((rd32(u, 4), rd64(u, 40), rd64(u, 48)))
}

/// Where the pieces of a signal frame go below stack pointer `sp` (XNU's `sendsig`): `(ucontext,
/// siginfo, mcontext, the handler's stack pointer)`; the stack pointer is 16-byte aligned
/// minus 8, as after a call. `None` if `sp` (the program's) is too low for a frame.
pub fn frame_layout(sp: u64) -> Option<(u64, u64, u64, u64)> {
    let uctx = sp.checked_sub(REDZONE + UCONTEXT64_LEN as u64)?;
    let sinfo = uctx.checked_sub(SIGINFO_LEN as u64)?;
    let mctx = sinfo.checked_sub(MCONTEXT64_LEN as u64)? & !0xF;
    let fp = (mctx & !0xF).checked_sub(8)?;
    Some((uctx, sinfo, mctx, fp))
}

/// wave15 GM review: clears MXCSR's reserved bits (bits 16-31) in a FXSAVE image a program
/// gave `sigreturn`: FXRSTOR/XRSTOR of a set reserved bit raises #GP in ring 0 (as Linux's
/// `rt_sigreturn` does).
pub fn sanitize_fx(fx: &mut [u8; 512]) {
    let mxcsr = u32::from_le_bytes(fx[24..28].try_into().unwrap()) & 0xFFFF;
    fx[24..28].copy_from_slice(&mxcsr.to_le_bytes());
}

/// wave15 GM review: may `sigaction` store this handler and trampoline? Both are entered by
/// `iretq`, so a kernel or non-canonical address (at or above `user_end`) would fault in ring
/// 0; `SIG_DFL` (0) and `SIG_IGN` (1) are handlers too, and a zero trampoline only means the
/// frame cannot be built (the program is killed when the signal comes).
pub fn sigaction_targets_ok(handler: u64, tramp: u64, user_end: u64) -> bool {
    handler < user_end && tramp < user_end
}

// ----------------------------------------------------------------------
// The commpage and the initial stack
// ----------------------------------------------------------------------

/// `_COMM_PAGE64_BASE_ADDRESS`.
pub const COMMPAGE_ADDR: u64 = 0x7FFF_FFE0_0000;
/// The top of a macOS program's main stack: below the commpage (design 2.6).
pub const STACK_TOP: u64 = 0x7FF7_FFFF_F000;
/// Where a position-independent macOS program is placed (in the main user area, away from
/// the low slots the kernel may keep; design 6.4).
pub const PIE_BASE: u64 = 0x0000_1000_0000_0000;
/// `_COMM_PAGE_THIS_VERSION`.
pub const COMMPAGE_VERSION: u16 = 13;
/// `_COMM_PAGE_NT_*` offsets (the nanotime data `mach_absolute_time` reads).
pub const CP_NT_TSC_BASE: usize = 0x50;
/// See [`CP_NT_TSC_BASE`].
pub const CP_NT_SCALE: usize = 0x58;
/// See [`CP_NT_TSC_BASE`].
pub const CP_NT_SHIFT: usize = 0x5c;
/// See [`CP_NT_TSC_BASE`].
pub const CP_NT_NS_BASE: usize = 0x60;
/// See [`CP_NT_TSC_BASE`].
pub const CP_NT_GENERATION: usize = 0x68;

/// What the commpage says about the machine.
#[derive(Clone, Copy, Debug)]
pub struct CommInfo {
    /// `_cpu_capabilities` (`k*` bits of `cpu_capabilities.h`).
    pub caps: u64,
    /// Online processors.
    pub ncpus: u8,
    /// Memory size in bytes.
    pub memsize: u64,
    /// The time stamp counter and the nanoseconds at that count.
    pub tsc_base: u64,
    /// Nanoseconds since boot at `tsc_base`.
    pub ns_base: u64,
    /// Nanoseconds per counter tick, 32.32 fixed point.
    pub mult: u64,
}

/// The commpage's first page (`osfmk/i386/cpu_capabilities.h` offsets): signature,
/// capabilities, version, processor counts, cache line, memory size, page shifts, and the
/// nanotime data (`mach_absolute_time` = nanoseconds, timebase 1/1). With no measured clock
/// (`mult` 0) the generation stays 0 and the C library's `mach_absolute_time` must use the
/// trap instead.
pub fn commpage(i: &CommInfo) -> [u8; 4096] {
    let mut p = [0u8; 4096];
    p[0..15].copy_from_slice(b"commpage 64-bit");
    wr64(&mut p, 0x10, i.caps);
    wr16(&mut p, 0x1E, COMMPAGE_VERSION);
    wr32(&mut p, 0x20, i.caps as u32);
    p[0x22] = i.ncpus;
    wr16(&mut p, 0x26, 64); // cache line
    wr32(&mut p, 0x30, 1000); // spin count
    p[0x34] = i.ncpus; // active
    p[0x35] = i.ncpus; // physical
    p[0x36] = i.ncpus; // logical
    wr64(&mut p, 0x38, i.memsize);
    p[0x4D] = 12; // kernel page shift
    p[0x4E] = 12; // user page shift (64-bit)
    p[0x4F] = 12; // user page shift (32-bit), as XNU fills it
    // nanotime: ns = ((tsc - tsc_base) << shift) * scale >> 32 + ns_base
    let (scale, shift) = if i.mult == 0 {
        (0u64, 0u32)
    } else {
        let mut s = i.mult;
        let mut sh = 0;
        while s > u32::MAX as u64 && sh < 31 {
            s >>= 1;
            sh += 1;
        }
        // (a counter slower than 1 GHz has more than one nanosecond per tick: the shift
        // carries the excess; XNU's formula shifts the tick delta left)
        (s, sh)
    };
    wr64(&mut p, CP_NT_TSC_BASE, i.tsc_base);
    wr32(&mut p, CP_NT_SCALE, scale as u32);
    wr32(&mut p, CP_NT_SHIFT, shift);
    wr64(&mut p, CP_NT_NS_BASE, i.ns_base);
    wr32(&mut p, CP_NT_GENERATION, if i.mult == 0 { 0 } else { 1 });
    p
}

/// The initial stack of a macOS program, its words and strings, ending just below `top`
/// (XNU's `exec_copyout_strings`): with a dynamic linker, the main program's header address
/// first (`mh`), then `argc`, `argv[]`, NULL, `envp[]`, NULL, `apple[]`, NULL, then the
/// strings (the executable path first). Returns `(stack pointer, bytes from it up to top,
/// (start of the argument strings, their end, the end of the environment strings))`; the
/// stack pointer is 16-byte aligned.
pub fn initial_stack(top: u64, mh: Option<u64>, exec_path: &[u8], argv: &[&[u8]], envp: &[&[u8]], apple: &[&[u8]]) -> (u64, Vec<u8>, (u64, u64, u64)) {
    let mut strings: Vec<u8> = Vec::new();
    let mut put = |s: &[u8]| -> usize {
        let o = strings.len();
        strings.extend_from_slice(s);
        strings.push(0);
        o
    };
    put(exec_path);
    let a: Vec<usize> = argv.iter().map(|s| put(s)).collect();
    let e: Vec<usize> = envp.iter().map(|s| put(s)).collect();
    let p: Vec<usize> = apple.iter().map(|s| put(s)).collect();
    let strings_base = (top - 16 - strings.len() as u64) & !0xF;
    let at = |o: usize| strings_base + o as u64;
    let mut words: Vec<u64> = Vec::new();
    if let Some(h) = mh {
        words.push(h);
    }
    words.push(argv.len() as u64);
    words.extend(a.iter().map(|&o| at(o)));
    words.push(0);
    words.extend(e.iter().map(|&o| at(o)));
    words.push(0);
    words.extend(p.iter().map(|&o| at(o)));
    words.push(0);
    let sp = (strings_base - words.len() as u64 * 8) & !0xF;
    let mut block = Vec::with_capacity((top - sp) as usize);
    for w in &words {
        block.extend_from_slice(&w.to_le_bytes());
    }
    block.resize((strings_base - sp) as usize, 0);
    block.extend_from_slice(&strings);
    let arg_start = a.first().map(|&o| at(o)).unwrap_or(at(exec_path.len() + 1));
    let arg_end = e.first().copied().or(p.first().copied()).map(|o| at(o)).unwrap_or(strings_base + strings.len() as u64);
    let env_end = p.first().map(|&o| at(o)).unwrap_or(strings_base + strings.len() as u64);
    (sp, block, (arg_start, arg_end, env_end))
}

/// Formats `v` as `0x...` lowercase hex into `out` (for the `apple[]` strings).
pub fn hex(out: &mut Vec<u8>, v: u64) {
    out.extend_from_slice(b"0x");
    let mut started = false;
    for i in (0..16).rev() {
        let d = ((v >> (i * 4)) & 0xF) as u8;
        if d != 0 || started || i == 0 {
            started = true;
            out.push(if d < 10 { b'0' + d } else { b'a' + d - 10 });
        }
    }
}

// ----------------------------------------------------------------------
// Terminals
// ----------------------------------------------------------------------

/// `sizeof(struct termios)` on macOS (64-bit flags and speeds).
pub const MAC_TERMIOS_LEN: usize = 72;
/// `sizeof(struct termios)` as Linux's `TCGETS` writes it.
pub const LINUX_TERMIOS_LEN: usize = 36;

/// (macOS bit, Linux bit) pairs of the four flag words.
const T_IFLAG: [(u64, u32); 12] = [
    (0x1, 0x1), (0x2, 0x2), (0x4, 0x4), (0x8, 0x8), (0x10, 0x10), (0x20, 0x20), (0x40, 0x40), (0x80, 0x80),
    (0x100, 0x100), (0x200, 0x400), (0x400, 0x1000), (0x800, 0x800),
];
const T_IFLAG2: [(u64, u32); 2] = [(0x2000, 0x2000), (0x4000, 0x4000)];
const T_OFLAG: [(u64, u32); 6] = [(0x1, 0x1), (0x2, 0x4), (0x4, 0x1800), (0x10, 0x8), (0x20, 0x10), (0x40, 0x20)];
const T_LFLAG: [(u64, u32); 15] = [
    (0x1, 0x800), (0x2, 0x10), (0x4, 0x20), (0x8, 0x8), (0x10, 0x40), (0x20, 0x400), (0x40, 0x200),
    (0x80, 0x1), (0x100, 0x2), (0x400, 0x8000), (0x800, 0x1_0000), (0x40_0000, 0x100), (0x80_0000, 0x1000),
    (0x2000_0000, 0x4000), (0x8000_0000, 0x80),
];
/// macOS `c_cc` index and Linux's.
const T_CC: [(usize, usize); 16] = [
    (0, 4), (1, 11), (2, 16), (3, 2), (4, 14), (5, 3), (6, 12), (8, 0), (9, 1), (10, 10), (12, 8), (13, 9),
    (14, 15), (15, 13), (16, 6), (17, 5),
];
/// Linux `CBAUD` codes and their speeds.
const SPEEDS: [(u32, u64); 22] = [
    (0, 0), (1, 50), (2, 75), (3, 110), (4, 134), (5, 150), (6, 200), (7, 300), (8, 600), (9, 1200),
    (10, 1800), (11, 2400), (12, 4800), (13, 9600), (14, 19200), (15, 38400), (0x1001, 57600),
    (0x1002, 115_200), (0x1003, 230_400), (0x1004, 460_800), (0x1005, 500_000), (0x1006, 576_000),
];

fn bits_to_mac(l: u32, map: &[(u64, u32)]) -> u64 {
    map.iter().filter(|(_, x)| l & x == *x).fold(0, |a, (m, _)| a | m)
}
fn bits_from_mac(m: u64, map: &[(u64, u32)]) -> u32 {
    map.iter().filter(|(b, _)| m & b != 0).fold(0, |a, (_, x)| a | x)
}

/// Linux's `struct termios` (`TCGETS`) as macOS's.
pub fn termios_to_mac(l: &[u8]) -> [u8; MAC_TERMIOS_LEN] {
    let mut m = [0u8; MAC_TERMIOS_LEN];
    let (i, o, c, lf) = (rd32(l, 0), rd32(l, 4), rd32(l, 8), rd32(l, 12));
    wr64(&mut m, 0, bits_to_mac(i, &T_IFLAG) | bits_to_mac(i, &T_IFLAG2));
    wr64(&mut m, 8, bits_to_mac(o, &T_OFLAG));
    let mut cf = ((c & 0xFF0) as u64) << 4;
    if c & 0x8000_0000 != 0 {
        cf |= 0x3_0000; // CRTSCTS
    }
    wr64(&mut m, 16, cf);
    wr64(&mut m, 24, bits_to_mac(lf, &T_LFLAG));
    for (mi, li) in T_CC {
        m[32 + mi] = l[17 + li];
    }
    let speed = SPEEDS.iter().find(|(code, _)| c & 0x100F == *code).map(|s| s.1).unwrap_or(38400);
    wr64(&mut m, 56, speed);
    wr64(&mut m, 64, speed);
    m
}

/// macOS's `struct termios` into Linux's `l` (`TCGETS` bytes: the line discipline and the
/// control characters macOS lacks are kept).
pub fn termios_from_mac(m: &[u8], l: &mut [u8]) {
    let (i, o, c, lf) = (rd64(m, 0), rd64(m, 8), rd64(m, 16), rd64(m, 24));
    let old_c = rd32(l, 8);
    wr32(l, 0, bits_from_mac(i, &T_IFLAG) | bits_from_mac(i, &T_IFLAG2));
    wr32(l, 4, bits_from_mac(o, &T_OFLAG));
    let mut cf = ((c >> 4) & 0xFF0) as u32;
    if c & 0x3_0000 != 0 {
        cf |= 0x8000_0000;
    }
    let speed = rd64(m, 64);
    cf |= SPEEDS.iter().find(|s| s.1 == speed).map(|s| s.0).unwrap_or(old_c & 0x100F);
    wr32(l, 8, cf);
    wr32(l, 12, bits_from_mac(lf, &T_LFLAG));
    for (mi, li) in T_CC {
        l[17 + li] = m[32 + mi];
    }
}

/// wave15 GM review: the pages a Mach VM call covers, `(page start, length)`, for a range of
/// `size` bytes at `addr`; `None` if rounding up overflows.
pub fn page_span(addr: u64, size: u64) -> Option<(u64, u64)> {
    let len = size.checked_add(addr & 0xFFF)?.checked_add(0xFFF)? & !0xFFF;
    Some((addr & !0xFFF, len))
}

/// wave15 GM review: is `mask` an alignment mask (`2^n - 1`) for `mach_vm_map`?
pub fn vm_mask_ok(mask: u64) -> bool {
    mask & mask.wrapping_add(1) == 0
}

/// wave15 GM review: `mach_msg_trap`'s arguments: `option` (`mach_msg_option_t`), `send_size`, `rcv_size` (`mach_msg_size_t`),
/// `rcv_name` (`mach_port_name_t`) and `timeout` (`mach_msg_timeout_t`) are 32-bit: the
/// upper halves of their registers are not part of them.
pub fn mach_msg_args(a: [u64; 6]) -> [u64; 6] {
    [a[0], a[1] as u32 as u64, a[2] as u32 as u64, a[3] as u32 as u64, a[4] as u32 as u64, a[5] as u32 as u64]
}

/// wave15 GM review: the index of a dynamic sysctl number `n` (`base + index`) in a tree of
/// `len` names; `None` for anything else (no overflow on a user number).
pub fn sysctl_dyn_index(n: i32, base: i32, len: usize) -> Option<usize> {
    let d = n.checked_sub(base)?;
    if d < 0 || d as usize >= len {
        return None;
    }
    Some(d as usize)
}
