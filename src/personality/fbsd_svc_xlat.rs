//! # FreeBSD calls the services answer: the pure translations (wave 12 stage 2, Group FS)
//!
//! The parts of [`super::fbsd_svc`] that depend only on their inputs, host-tested in
//! `tests/host-w12-fs`: which `sysctl` names are lx-net's, FreeBSD's `struct flock` and lock
//! commands, `wait6`'s id types and the wait status of a `waitid` answer.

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

/// A Linux `struct flock` (`F_GETLK`'s answer) as FreeBSD's; `l_sysid` from `orig`, or 0
/// (a local lock) when the answer reports a lock (wave12 CT: kyua's flock tests 4 and 10
/// read `l_sysid` of a found lock; the caller's value was garbage).
pub fn flock_from_linux(l: &[u8; 32], orig: &[u8; 32]) -> [u8; 32] {
    let mut f = *orig;
    f[0..8].copy_from_slice(&l[8..16]);
    f[8..16].copy_from_slice(&l[16..24]);
    f[16..20].copy_from_slice(&l[24..28]);
    let ty = i16::from_le_bytes([l[0], l[1]]);
    f[20..22].copy_from_slice(&lock_type_to_fbsd(ty).to_le_bytes());
    f[22..24].copy_from_slice(&l[2..4]);
    if ty != 2 {
        f[24..28].copy_from_slice(&0i32.to_le_bytes()); // wave12 CT
    }
    f
}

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
