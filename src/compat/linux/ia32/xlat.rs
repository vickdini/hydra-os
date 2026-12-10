//! # i386 structure layouts and their conversions (wave 16, group 16-I)
//!
//! Each function converts one Linux structure between its i386 layout (what a 32-bit
//! program reads and writes) and its x86_64 layout (what the 64-bit calls use), byte for
//! byte as Linux's `compat_*` code does (`fs/stat.c` `cp_new_stat64`/`cp_compat_stat`,
//! `kernel/signal.c` `copy_siginfo_to_user32`, `kernel/compat.c` and friends). Values that
//! do not fit a 32-bit field are `-EOVERFLOW` where Linux says so, truncated where Linux
//! truncates (times past 2038 in the old structures). Pure: the host tests compile it.

use alloc::vec::Vec;

/// Negative `EOVERFLOW`.
pub const EOVERFLOW: i64 = -75;
/// Negative `EINVAL`.
pub const EINVAL: i64 = -22;
/// Negative `EFAULT`.
pub const EFAULT: i64 = -14;

/// Reads the little-endian 16-bit value at offset `o` of `b`.
#[inline]
pub fn rd16(b: &[u8], o: usize) -> u16 {
    u16::from_le_bytes([b[o], b[o + 1]])
}
/// Reads the little-endian 32-bit value at offset `o` of `b`.
#[inline]
pub fn rd32(b: &[u8], o: usize) -> u32 {
    u32::from_le_bytes(b[o..o + 4].try_into().unwrap())
}
/// Reads the little-endian 64-bit value at offset `o` of `b`.
#[inline]
pub fn rd64(b: &[u8], o: usize) -> u64 {
    u64::from_le_bytes(b[o..o + 8].try_into().unwrap())
}
/// Writes the little-endian 16-bit value at offset `o` of `b`.
#[inline]
pub fn wr16(b: &mut [u8], o: usize, v: u16) {
    b[o..o + 2].copy_from_slice(&v.to_le_bytes());
}
/// Writes the little-endian 32-bit value at offset `o` of `b`.
#[inline]
pub fn wr32(b: &mut [u8], o: usize, v: u32) {
    b[o..o + 4].copy_from_slice(&v.to_le_bytes());
}
/// Writes the little-endian 64-bit value at offset `o` of `b`.
#[inline]
pub fn wr64(b: &mut [u8], o: usize, v: u64) {
    b[o..o + 8].copy_from_slice(&v.to_le_bytes());
}

// ---------------------------------------------------------------------------------------
// stat
// ---------------------------------------------------------------------------------------

/// Size of x86_64's `struct stat`.
pub const STAT64_SIZE: usize = 144;
/// Size of i386's `struct stat64`.
pub const STAT64_32_SIZE: usize = 96;
/// Size of i386's `struct stat` (the old one).
pub const STAT32_SIZE: usize = 64;

/// x86_64 `struct stat` -> i386 `struct stat64` (`cp_stat64`): 64-bit sizes and inode
/// (the inode also truncated into `__st_ino`), 32-bit times.
pub fn stat64_to_32(s: &[u8]) -> [u8; STAT64_32_SIZE] {
    let mut o = [0u8; STAT64_32_SIZE];
    wr64(&mut o, 0, rd64(s, 0)); // st_dev
    wr32(&mut o, 12, rd64(s, 8) as u32); // __st_ino
    wr32(&mut o, 16, rd32(s, 24)); // st_mode
    wr32(&mut o, 20, rd64(s, 16) as u32); // st_nlink
    wr32(&mut o, 24, rd32(s, 28)); // st_uid
    wr32(&mut o, 28, rd32(s, 32)); // st_gid
    wr64(&mut o, 32, rd64(s, 40)); // st_rdev
    wr64(&mut o, 44, rd64(s, 48)); // st_size
    wr32(&mut o, 52, rd64(s, 56) as u32); // st_blksize
    wr64(&mut o, 56, rd64(s, 64)); // st_blocks
    for i in 0..6 {
        // atime, atime_nsec, mtime, mtime_nsec, ctime, ctime_nsec
        wr32(&mut o, 64 + i * 4, rd64(s, 72 + i * 8) as u32);
    }
    wr64(&mut o, 88, rd64(s, 8)); // st_ino
    o
}

/// Linux's `old_valid_dev`: major and minor fit 8 bits each.
fn old_dev(d: u64) -> Option<u32> {
    // Hydra's 64-bit st_dev is glibc's encoding (major bits 8-19 and 32-43, minor 0-7 and 20-31)
    let major = ((d >> 8) & 0xfff) | ((d >> 32) & 0xffff_f000);
    let minor = (d & 0xff) | ((d >> 12) & 0xffff_ff00);
    (major < 256 && minor < 256).then_some(((major << 8) | minor) as u32)
}

/// x86_64 `struct stat` -> i386's old `struct stat` (`cp_compat_stat`): `-EOVERFLOW` when
/// the inode, size, link count or devices do not fit.
pub fn stat64_to_old32(s: &[u8]) -> Result<[u8; STAT32_SIZE], i64> {
    let mut o = [0u8; STAT32_SIZE];
    let (dev, rdev) = (old_dev(rd64(s, 0)).ok_or(EOVERFLOW)?, old_dev(rd64(s, 40)).ok_or(EOVERFLOW)?);
    let ino = rd64(s, 8);
    let nlink = rd64(s, 16);
    let size = rd64(s, 48) as i64;
    if ino > u32::MAX as u64 || nlink > 0xffff || !(0..=i32::MAX as i64).contains(&size) {
        return Err(EOVERFLOW);
    }
    // 16-bit ids: larger ones show as the overflow id (65534), as Linux's high2lowuid
    let id16 = |v: u32| if v > 0xffff { 65534 } else { v as u16 };
    wr32(&mut o, 0, dev);
    wr32(&mut o, 4, ino as u32);
    wr16(&mut o, 8, rd32(s, 24) as u16);
    wr16(&mut o, 10, nlink as u16);
    wr16(&mut o, 12, id16(rd32(s, 28)));
    wr16(&mut o, 14, id16(rd32(s, 32)));
    wr32(&mut o, 16, rdev);
    wr32(&mut o, 20, size as u32);
    wr32(&mut o, 24, rd64(s, 56) as u32);
    wr32(&mut o, 28, rd64(s, 64) as u32);
    for i in 0..6 {
        wr32(&mut o, 32 + i * 4, rd64(s, 72 + i * 8) as u32);
    }
    Ok(o)
}

// ---------------------------------------------------------------------------------------
// statfs
// ---------------------------------------------------------------------------------------

/// Size of x86_64's `struct statfs`.
pub const STATFS64_SIZE: usize = 120;
/// Size of i386's `struct statfs64` (packed, 4-byte aligned).
pub const STATFS64_32_SIZE: usize = 84;
/// Size of i386's `struct statfs`.
pub const STATFS32_SIZE: usize = 64;

/// x86_64 `struct statfs` -> i386 `struct statfs64`.
pub fn statfs_to_64_32(s: &[u8]) -> [u8; STATFS64_32_SIZE] {
    let mut o = [0u8; STATFS64_32_SIZE];
    wr32(&mut o, 0, rd64(s, 0) as u32); // f_type
    wr32(&mut o, 4, rd64(s, 8) as u32); // f_bsize
    for i in 0..5 {
        // blocks, bfree, bavail, files, ffree
        wr64(&mut o, 8 + i * 8, rd64(s, 16 + i * 8));
    }
    wr64(&mut o, 48, rd64(s, 56)); // f_fsid
    wr32(&mut o, 56, rd64(s, 64) as u32); // f_namelen
    wr32(&mut o, 60, rd64(s, 72) as u32); // f_frsize
    wr32(&mut o, 64, rd64(s, 80) as u32); // f_flags
    o
}

/// x86_64 `struct statfs` -> i386 `struct statfs` (`put_compat_statfs`): `-EOVERFLOW` when
/// a count does not fit 32 bits (`-1`, "unknown", passes).
pub fn statfs_to_32(s: &[u8]) -> Result<[u8; STATFS32_SIZE], i64> {
    let mut o = [0u8; STATFS32_SIZE];
    wr32(&mut o, 0, rd64(s, 0) as u32);
    wr32(&mut o, 4, rd64(s, 8) as u32);
    for i in 0..5 {
        let v = rd64(s, 16 + i * 8);
        if v > u32::MAX as u64 && v != u64::MAX {
            return Err(EOVERFLOW);
        }
        wr32(&mut o, 8 + i * 4, v as u32);
    }
    wr64(&mut o, 28, rd64(s, 56));
    wr32(&mut o, 36, rd64(s, 64) as u32);
    wr32(&mut o, 40, rd64(s, 72) as u32);
    wr32(&mut o, 44, rd64(s, 80) as u32);
    Ok(o)
}

// ---------------------------------------------------------------------------------------
// Times
// ---------------------------------------------------------------------------------------

/// A 32-bit `timespec` or `timeval` (two signed 32-bit words) -> the 64-bit one.
pub fn pair32_to64(b: &[u8]) -> [u8; 16] {
    let mut o = [0u8; 16];
    wr64(&mut o, 0, rd32(b, 0) as i32 as i64 as u64);
    wr64(&mut o, 8, rd32(b, 4) as i32 as i64 as u64);
    o
}

/// A 64-bit `timespec` or `timeval` -> the 32-bit one (seconds truncated past 2038, as
/// Linux's `put_old_timespec32`).
pub fn pair64_to32(b: &[u8]) -> [u8; 8] {
    let mut o = [0u8; 8];
    wr32(&mut o, 0, rd64(b, 0) as u32);
    wr32(&mut o, 4, rd64(b, 8) as u32);
    o
}

/// `n` consecutive 32-bit pairs (`itimerval`, `itimerspec`, `timeval[2]`) -> 64-bit.
pub fn pairs32_to64(b: &[u8], n: usize) -> Vec<u8> {
    (0..n).flat_map(|i| pair32_to64(&b[i * 8..])).collect()
}

/// `n` consecutive 64-bit pairs -> 32-bit.
pub fn pairs64_to32(b: &[u8], n: usize) -> Vec<u8> {
    (0..n).flat_map(|i| pair64_to32(&b[i * 16..])).collect()
}

/// `utimbuf` (`actime`, `modtime`, 32-bit) -> two 64-bit `timespec`s for `utimensat`.
pub fn utimbuf32_to_ts64(b: &[u8]) -> [u8; 32] {
    let mut o = [0u8; 32];
    wr64(&mut o, 0, rd32(b, 0) as i32 as i64 as u64);
    wr64(&mut o, 16, rd32(b, 4) as i32 as i64 as u64);
    o
}

/// `struct tms` (four `clock_t`) 64 -> 32.
pub fn tms64_to32(b: &[u8]) -> [u8; 16] {
    let mut o = [0u8; 16];
    for i in 0..4 {
        wr32(&mut o, i * 4, rd64(b, i * 8) as u32);
    }
    o
}

/// Size of x86_64's `struct rusage`.
pub const RUSAGE64_SIZE: usize = 144;
/// Size of i386's `struct rusage`.
pub const RUSAGE32_SIZE: usize = 72;

/// `struct rusage` 64 -> 32 (two `timeval`s, then 14 `long`s).
pub fn rusage64_to32(b: &[u8]) -> [u8; RUSAGE32_SIZE] {
    let mut o = [0u8; RUSAGE32_SIZE];
    o[0..8].copy_from_slice(&pair64_to32(&b[0..16]));
    o[8..16].copy_from_slice(&pair64_to32(&b[16..32]));
    for i in 0..14 {
        wr32(&mut o, 16 + i * 4, rd64(b, 32 + i * 8) as u32);
    }
    o
}

// ---------------------------------------------------------------------------------------
// Resources and system information
// ---------------------------------------------------------------------------------------

/// `struct rlimit` 32 -> 64: `RLIM_INFINITY` (all ones) stays infinite.
pub fn rlimit32_to64(b: &[u8]) -> [u8; 16] {
    let mut o = [0u8; 16];
    for i in 0..2 {
        let v = rd32(b, i * 4);
        wr64(&mut o, i * 8, if v == u32::MAX { u64::MAX } else { v as u64 });
    }
    o
}

/// `struct rlimit` 64 -> 32: values past `inf` (and infinity) become `inf` (`u32::MAX`
/// for `ugetrlimit`, `0x7fffffff` for the old `getrlimit`, as Linux's `COMPAT_RLIM_*`).
pub fn rlimit64_to32(b: &[u8], inf: u32) -> [u8; 8] {
    let mut o = [0u8; 8];
    for i in 0..2 {
        let v = rd64(b, i * 8);
        wr32(&mut o, i * 4, if v >= inf as u64 { inf } else { v as u32 });
    }
    o
}

/// Size of x86_64's `struct sysinfo`.
pub const SYSINFO64_SIZE: usize = 112;
/// Size of i386's `struct sysinfo`.
pub const SYSINFO32_SIZE: usize = 64;

/// `struct sysinfo` 64 -> 32. Memory sizes that do not fit 32 bits are scaled by raising
/// `mem_unit`, as Linux's `compat_sysinfo` does.
pub fn sysinfo64_to32(b: &[u8]) -> [u8; SYSINFO32_SIZE] {
    let mut o = [0u8; SYSINFO32_SIZE];
    wr32(&mut o, 0, rd64(b, 0) as u32); // uptime
    for i in 0..3 {
        wr32(&mut o, 4 + i * 4, rd64(b, 8 + i * 8) as u32); // loads
    }
    // totalram, freeram, sharedram, bufferram, totalswap, freeswap at 32..80; totalhigh 88,
    // freehigh 96; mem_unit 104
    let mut mem = [rd64(b, 32), rd64(b, 40), rd64(b, 48), rd64(b, 56), rd64(b, 64), rd64(b, 72), rd64(b, 88), rd64(b, 96)];
    let mut unit = rd32(b, 104).max(1);
    while mem.iter().any(|&v| v > u32::MAX as u64) && unit < (1 << 30) {
        for v in mem.iter_mut() {
            *v >>= 1;
        }
        unit <<= 1;
    }
    for (i, v) in mem[..6].iter().enumerate() {
        wr32(&mut o, 16 + i * 4, *v as u32);
    }
    wr16(&mut o, 40, rd16(b, 80)); // procs
    wr32(&mut o, 44, mem[6] as u32);
    wr32(&mut o, 48, mem[7] as u32);
    wr32(&mut o, 52, unit);
    o
}

// ---------------------------------------------------------------------------------------
// Vectors and messages
// ---------------------------------------------------------------------------------------

/// `n` 32-bit `iovec`s -> 64-bit ones.
pub fn iovec32_to64(b: &[u8], n: usize) -> Vec<u8> {
    let mut o = Vec::with_capacity(n * 16);
    for i in 0..n {
        o.extend_from_slice(&(rd32(b, i * 8) as u64).to_le_bytes());
        o.extend_from_slice(&(rd32(b, i * 8 + 4) as u64).to_le_bytes());
    }
    o
}

/// Size of i386's `struct msghdr`.
pub const MSGHDR32_SIZE: usize = 28;
/// Size of x86_64's `struct msghdr`.
pub const MSGHDR64_SIZE: usize = 56;

/// The fields of a 32-bit `msghdr`: `(name, namelen, iov, iovlen, control, controllen, flags)`.
pub fn msghdr32_fields(b: &[u8]) -> [u32; 7] {
    let mut f = [0u32; 7];
    for (i, v) in f.iter_mut().enumerate() {
        *v = rd32(b, i * 4);
    }
    f
}

/// A 64-bit `msghdr` with these fields.
pub fn msghdr64(name: u64, namelen: u32, iov: u64, iovlen: u64, control: u64, controllen: u64, flags: u32) -> [u8; MSGHDR64_SIZE] {
    let mut o = [0u8; MSGHDR64_SIZE];
    wr64(&mut o, 0, name);
    wr32(&mut o, 8, namelen);
    wr64(&mut o, 16, iov);
    wr64(&mut o, 24, iovlen);
    wr64(&mut o, 32, control);
    wr64(&mut o, 40, controllen);
    wr32(&mut o, 48, flags);
    o
}

/// `CMSG_ALIGN` for i386 (4) and x86_64 (8).
fn align(v: usize, a: usize) -> usize {
    (v + a - 1) & !(a - 1)
}

/// i386 control messages (`cmsghdr`: `u32 len, s32 level, s32 type`, 4-byte aligned) ->
/// x86_64 ones (`u64 len`, 8-byte aligned). Payloads are copied as they are (descriptors,
/// credentials). `-EINVAL` for a malformed buffer.
pub fn cmsg32_to64(b: &[u8]) -> Result<Vec<u8>, i64> {
    let mut o = Vec::new();
    let mut p = 0;
    while p + 12 <= b.len() {
        let len = rd32(b, p) as usize;
        if len < 12 || p + len > b.len() {
            return Err(EINVAL);
        }
        let data = &b[p + 12..p + len];
        let start = o.len();
        o.extend_from_slice(&((16 + data.len()) as u64).to_le_bytes());
        o.extend_from_slice(&b[p + 4..p + 12]);
        o.extend_from_slice(data);
        o.resize(start + align(16 + data.len(), 8), 0);
        p += align(len, 4);
    }
    Ok(o)
}

/// x86_64 control messages -> i386 ones, at most `cap` bytes (what does not fit is cut,
/// `MSG_CTRUNC` is then the caller's to set: the second value says whether it was). The
/// third value: the descriptors of cut `SCM_RIGHTS` messages, already installed by the
/// 64-bit call, which the caller closes (as Linux's compat path, an `SCM_RIGHTS` message
/// that does not fit keeps as many whole descriptors as fit).
pub fn cmsg64_to32(b: &[u8], cap: usize) -> (Vec<u8>, bool, Vec<i32>) {
    let mut o = Vec::new();
    let mut p = 0;
    let mut cut = false;
    let mut drop = Vec::new();
    let rights = |p: usize| rd32(b, p + 8) == 1 && rd32(b, p + 12) == 1;
    let fds = |d: &[u8]| d.chunks_exact(4).map(|c| i32::from_le_bytes([c[0], c[1], c[2], c[3]])).collect::<Vec<i32>>();
    while p + 16 <= b.len() {
        let len = rd64(b, p) as usize;
        if len < 16 || p + len > b.len() {
            break;
        }
        let data = &b[p + 16..p + len];
        let need = 12 + data.len();
        if cut || o.len() + need > cap {
            if rights(p) {
                let room = if cut { 0 } else { cap.saturating_sub(o.len() + 12) / 4 };
                let all = fds(data);
                if room > 0 {
                    o.extend_from_slice(&((12 + room * 4) as u32).to_le_bytes());
                    o.extend_from_slice(&b[p + 8..p + 16]);
                    o.extend_from_slice(&data[..room * 4]);
                }
                drop.extend_from_slice(&all[room.min(all.len())..]);
            }
            cut = true;
            p += align(len, 8);
            continue;
        }
        let start = o.len();
        o.extend_from_slice(&(need as u32).to_le_bytes());
        o.extend_from_slice(&b[p + 8..p + 16]);
        o.extend_from_slice(data);
        if start + align(need, 4) <= cap {
            o.resize(start + align(need, 4), 0);
        }
        p += align(len, 8);
    }
    (o, cut, drop)
}

// ---------------------------------------------------------------------------------------
// Directories
// ---------------------------------------------------------------------------------------

/// `linux_dirent64` records (what `getdents64` returns) -> i386 `linux_dirent` records
/// (`u32 ino, s32 off, u16 reclen, name, NUL, ..., type`), as `compat_filldir`: an inode or
/// offset that does not fit is `-EOVERFLOW`.
pub fn dirents64_to32(b: &[u8]) -> Result<Vec<u8>, i64> {
    let mut o = Vec::new();
    let mut p = 0;
    while p + 19 <= b.len() {
        let ino = rd64(b, p);
        let off = rd64(b, p + 8) as i64;
        let reclen = rd16(b, p + 16) as usize;
        if reclen < 19 || p + reclen > b.len() {
            return Err(EINVAL);
        }
        let ty = b[p + 18];
        let name_area = &b[p + 19..p + reclen];
        let name = &name_area[..name_area.iter().position(|&c| c == 0).unwrap_or(name_area.len())];
        if ino > u32::MAX as u64 || off > i32::MAX as i64 || off < i32::MIN as i64 {
            return Err(EOVERFLOW);
        }
        let len = align(10 + name.len() + 2, 4);
        let start = o.len();
        o.resize(start + len, 0);
        wr32(&mut o, start, ino as u32);
        wr32(&mut o, start + 4, off as i32 as u32);
        wr16(&mut o, start + 8, len as u16);
        o[start + 10..start + 10 + name.len()].copy_from_slice(name);
        o[start + len - 1] = ty;
        p += reclen;
    }
    Ok(o)
}

// ---------------------------------------------------------------------------------------
// Signals
// ---------------------------------------------------------------------------------------

/// i386 `struct sigaction` as `rt_sigaction` takes it: handler, flags, restorer (32 bits
/// each), the 64-bit mask.
pub const SIGACTION32_SIZE: usize = 20;
/// x86_64's kernel `struct sigaction`.
pub const SIGACTION64_SIZE: usize = 32;

/// `rt_sigaction`'s structure 32 -> 64.
pub fn sigaction32_to64(b: &[u8]) -> [u8; SIGACTION64_SIZE] {
    let mut o = [0u8; SIGACTION64_SIZE];
    wr64(&mut o, 0, rd32(b, 0) as u64);
    wr64(&mut o, 8, rd32(b, 4) as u64);
    wr64(&mut o, 16, rd32(b, 8) as u64);
    o[24..32].copy_from_slice(&b[12..20]);
    o
}

/// `rt_sigaction`'s structure 64 -> 32.
pub fn sigaction64_to32(b: &[u8]) -> [u8; SIGACTION32_SIZE] {
    let mut o = [0u8; SIGACTION32_SIZE];
    wr32(&mut o, 0, rd64(b, 0) as u32);
    wr32(&mut o, 4, rd64(b, 8) as u32);
    wr32(&mut o, 8, rd64(b, 16) as u32);
    o[12..20].copy_from_slice(&b[24..32]);
    o
}

/// The old `sigaction` (67): handler, 32-bit mask, flags, restorer -> the 64-bit structure.
pub fn old_sigaction32_to64(b: &[u8]) -> [u8; SIGACTION64_SIZE] {
    let mut o = [0u8; SIGACTION64_SIZE];
    wr64(&mut o, 0, rd32(b, 0) as u64);
    wr64(&mut o, 8, rd32(b, 8) as u64);
    wr64(&mut o, 16, rd32(b, 12) as u64);
    wr64(&mut o, 24, rd32(b, 4) as u64);
    o
}

/// The 64-bit structure -> the old `sigaction`'s (mask cut to 32 bits).
pub fn sigaction64_to_old32(b: &[u8]) -> [u8; 16] {
    let mut o = [0u8; 16];
    wr32(&mut o, 0, rd64(b, 0) as u32);
    wr32(&mut o, 4, rd64(b, 24) as u32);
    wr32(&mut o, 8, rd64(b, 8) as u32);
    wr32(&mut o, 12, rd64(b, 16) as u32);
    o
}

/// i386 `stack_t` (`ss_sp`, `ss_flags`, `ss_size`) -> x86_64's.
pub fn stack32_to64(b: &[u8]) -> [u8; 24] {
    let mut o = [0u8; 24];
    wr64(&mut o, 0, rd32(b, 0) as u64);
    wr32(&mut o, 8, rd32(b, 4));
    wr64(&mut o, 16, rd32(b, 8) as u64);
    o
}

/// x86_64 `stack_t` -> i386's.
pub fn stack64_to32(b: &[u8]) -> [u8; 12] {
    let mut o = [0u8; 12];
    wr32(&mut o, 0, rd64(b, 0) as u32);
    wr32(&mut o, 4, rd32(b, 8));
    wr32(&mut o, 8, rd64(b, 16) as u32);
    o
}

/// `si_code` values that carry a sender (`SI_USER`, `SI_QUEUE`, `SI_TKILL`, ...): <= 0.
fn code_from_user(code: i32) -> bool {
    code <= 0
}

/// x86_64 `siginfo_t` (128 bytes) -> i386 `compat_siginfo_t` (128 bytes), per the union
/// member the signal and code select (`copy_siginfo_to_user32`).
pub fn siginfo64_to32(b: &[u8]) -> [u8; 128] {
    let mut o = [0u8; 128];
    o[0..12].copy_from_slice(&b[0..12]);
    let sig = rd32(b, 0);
    let code = rd32(b, 8) as i32;
    const SI_TIMER: i32 = -2;
    match (sig, code) {
        (_, SI_TIMER) => {
            wr32(&mut o, 12, rd32(b, 16)); // tid
            wr32(&mut o, 16, rd32(b, 20)); // overrun
            wr32(&mut o, 20, rd64(b, 24) as u32); // sigval
        }
        (_, c) if code_from_user(c) => {
            wr32(&mut o, 12, rd32(b, 16)); // pid
            wr32(&mut o, 16, rd32(b, 20)); // uid
            wr32(&mut o, 20, rd64(b, 24) as u32); // sigval
        }
        (17, _) => {
            // SIGCHLD: pid, uid, status, utime, stime
            wr32(&mut o, 12, rd32(b, 16));
            wr32(&mut o, 16, rd32(b, 20));
            wr32(&mut o, 20, rd32(b, 24));
            wr32(&mut o, 24, rd64(b, 32) as u32);
            wr32(&mut o, 28, rd64(b, 40) as u32);
        }
        (4 | 5 | 7 | 8 | 11, _) => {
            // SIGILL, SIGTRAP, SIGBUS, SIGFPE, SIGSEGV: the address, then the rest
            wr32(&mut o, 12, rd64(b, 16) as u32);
            o[16..32].copy_from_slice(&b[24..40]);
        }
        (29, _) => {
            // SIGPOLL: band, fd
            wr32(&mut o, 12, rd64(b, 16) as u32);
            wr32(&mut o, 16, rd32(b, 24));
        }
        (31, _) => {
            // SIGSYS: call_addr, syscall, arch
            wr32(&mut o, 12, rd64(b, 16) as u32);
            wr32(&mut o, 16, rd32(b, 24));
            wr32(&mut o, 20, rd32(b, 28));
        }
        _ => {
            wr32(&mut o, 12, rd32(b, 16));
            wr32(&mut o, 16, rd32(b, 20));
            wr32(&mut o, 20, rd64(b, 24) as u32);
        }
    }
    o
}

/// i386 `compat_siginfo_t` from a program (`rt_sigqueueinfo`) -> x86_64 `siginfo_t`:
/// `si_signo`, `si_errno`, `si_code`, then pid, uid and `si_value` (the only member a
/// program may send).
pub fn siginfo32_to64(b: &[u8]) -> [u8; 128] {
    let mut o = [0u8; 128];
    o[0..12].copy_from_slice(&b[0..12]);
    wr32(&mut o, 16, rd32(b, 12));
    wr32(&mut o, 20, rd32(b, 16));
    wr64(&mut o, 24, rd32(b, 20) as u64);
    o
}

/// i386 `struct sigevent` (64 bytes: `sigval`, signo, notify, then the thread id or the
/// thread function and attributes) -> x86_64's (64 bytes).
pub fn sigevent32_to64(b: &[u8]) -> [u8; 64] {
    let mut o = [0u8; 64];
    wr64(&mut o, 0, rd32(b, 0) as u64);
    wr32(&mut o, 8, rd32(b, 4));
    wr32(&mut o, 12, rd32(b, 8));
    // SIGEV_THREAD_ID's tid, or _sigev_thread's function and attributes
    wr32(&mut o, 16, rd32(b, 12));
    wr64(&mut o, 24, rd32(b, 16) as u64);
    o
}

// ---------------------------------------------------------------------------------------
// File locks
// ---------------------------------------------------------------------------------------

/// x86_64 `struct flock` size.
pub const FLOCK64_SIZE: usize = 32;
/// i386 `struct flock64` size (packed to 4 bytes).
pub const FLOCK64_32_SIZE: usize = 24;
/// i386 `struct flock` size (32-bit offsets).
pub const FLOCK32_SIZE: usize = 16;

/// A 64-bit `struct flock`.
fn flock64(ty: u16, whence: u16, start: i64, len: i64, pid: u32) -> [u8; FLOCK64_SIZE] {
    let mut o = [0u8; FLOCK64_SIZE];
    wr16(&mut o, 0, ty);
    wr16(&mut o, 2, whence);
    wr64(&mut o, 8, start as u64);
    wr64(&mut o, 16, len as u64);
    wr32(&mut o, 24, pid);
    o
}

/// i386 `flock64` -> x86_64 `flock`.
pub fn flock64_32_to64(b: &[u8]) -> [u8; FLOCK64_SIZE] {
    flock64(rd16(b, 0), rd16(b, 2), rd64(b, 4) as i64, rd64(b, 12) as i64, rd32(b, 20))
}

/// x86_64 `flock` -> i386 `flock64`.
pub fn flock64_to_64_32(b: &[u8]) -> [u8; FLOCK64_32_SIZE] {
    let mut o = [0u8; FLOCK64_32_SIZE];
    o[0..4].copy_from_slice(&b[0..4]);
    wr64(&mut o, 4, rd64(b, 8));
    wr64(&mut o, 12, rd64(b, 16));
    wr32(&mut o, 20, rd32(b, 24));
    o
}

/// i386 `flock` (32-bit offsets) -> x86_64 `flock`.
pub fn flock32_to64(b: &[u8]) -> [u8; FLOCK64_SIZE] {
    flock64(rd16(b, 0), rd16(b, 2), rd32(b, 4) as i32 as i64, rd32(b, 8) as i32 as i64, rd32(b, 12))
}

/// x86_64 `flock` -> i386 `flock`: `-EOVERFLOW` for offsets past 32 bits.
pub fn flock64_to32(b: &[u8]) -> Result<[u8; FLOCK32_SIZE], i64> {
    let (start, len) = (rd64(b, 8) as i64, rd64(b, 16) as i64);
    if start != start as i32 as i64 || len != len as i32 as i64 {
        return Err(EOVERFLOW);
    }
    let mut o = [0u8; FLOCK32_SIZE];
    o[0..4].copy_from_slice(&b[0..4]);
    wr32(&mut o, 4, start as u32);
    wr32(&mut o, 8, len as u32);
    wr32(&mut o, 12, rd32(b, 24));
    Ok(o)
}

// ---------------------------------------------------------------------------------------
// System V IPC
// ---------------------------------------------------------------------------------------

/// i386 `struct ipc64_perm` size.
pub const IPC64_PERM32_SIZE: usize = 36;
/// x86_64 `struct ipc64_perm` size.
pub const IPC64_PERM64_SIZE: usize = 48;
/// i386 `struct shmid64_ds` size.
pub const SHMID64_32_SIZE: usize = 84;
/// x86_64 `struct shmid64_ds` size.
pub const SHMID64_64_SIZE: usize = 112;

/// `ipc64_perm` 64 -> 32 (key, ids, mode and seq sit at the same offsets; the unused
/// longs shrink).
fn perm64_to32(b: &[u8], o: &mut [u8]) {
    o[0..28].copy_from_slice(&b[0..28]);
}

/// `ipc64_perm` 32 -> 64.
fn perm32_to64(b: &[u8], o: &mut [u8]) {
    o[0..28].copy_from_slice(&b[0..28]);
}

/// x86_64 `shmid64_ds` -> i386's (`segsz`, the times with their high words, pids,
/// `nattch`).
pub fn shmid64_to32(b: &[u8]) -> [u8; SHMID64_32_SIZE] {
    let mut o = [0u8; SHMID64_32_SIZE];
    perm64_to32(b, &mut o);
    wr32(&mut o, 36, rd64(b, 48) as u32); // shm_segsz
    for i in 0..3 {
        // atime, dtime, ctime: low word, then high word
        let t = rd64(b, 56 + i * 8);
        wr32(&mut o, 40 + i * 8, t as u32);
        wr32(&mut o, 44 + i * 8, (t >> 32) as u32);
    }
    wr32(&mut o, 64, rd32(b, 80)); // cpid
    wr32(&mut o, 68, rd32(b, 84)); // lpid
    wr32(&mut o, 72, rd64(b, 88) as u32); // nattch
    o
}

/// i386 `shmid64_ds` -> x86_64's (for `IPC_SET`: the permissions are what counts).
pub fn shmid32_to64(b: &[u8]) -> [u8; SHMID64_64_SIZE] {
    let mut o = [0u8; SHMID64_64_SIZE];
    perm32_to64(b, &mut o);
    wr64(&mut o, 48, rd32(b, 36) as u64);
    o
}

/// i386 `struct sock_fprog` (`u16 len`, pad, `u32 filter`) -> x86_64's.
pub fn sock_fprog32_to64(b: &[u8]) -> [u8; 16] {
    let mut o = [0u8; 16];
    wr16(&mut o, 0, rd16(b, 0));
    wr64(&mut o, 8, rd32(b, 4) as u64);
    o
}

// ---------------------------------------------------------------------------------------
// Multicast group requests (wave 16 review)
// ---------------------------------------------------------------------------------------

/// i386 `struct group_req` (`u32 gr_interface`, `sockaddr_storage gr_group` at 4).
pub const GROUP_REQ32_SIZE: usize = 132;
/// i386 `struct group_source_req` (interface, group at 4, source at 132).
pub const GROUP_SOURCE_REQ32_SIZE: usize = 260;

/// i386 `group_req`/`group_source_req` -> x86_64 (the `sockaddr_storage`s 8-byte aligned:
/// four bytes of padding after the interface; 136 or 264 bytes).
pub fn group_req32_to64(b: &[u8]) -> Vec<u8> {
    let mut o = Vec::with_capacity(b.len() + 4);
    o.extend_from_slice(&b[0..4]);
    o.extend_from_slice(&[0; 4]);
    o.extend_from_slice(&b[4..]);
    o
}

/// The descriptors in the `SCM_RIGHTS` messages of i386 control data `b` (what
/// [`cmsg64_to32`] kept for the program).
pub fn rights_of32(b: &[u8]) -> Vec<i32> {
    let mut o = Vec::new();
    let mut p = 0;
    while p + 12 <= b.len() {
        let len = rd32(b, p) as usize;
        if len < 12 || p + len > b.len() {
            break;
        }
        if rd32(b, p + 4) == 1 && rd32(b, p + 8) == 1 {
            o.extend(b[p + 12..p + len].chunks_exact(4).map(|c| i32::from_le_bytes([c[0], c[1], c[2], c[3]])));
        }
        p += align(len, 4);
    }
    o
}
