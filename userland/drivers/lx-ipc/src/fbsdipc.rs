//! wave12 CT: FreeBSD's System V IPC control layouts (`msgctl`, `shmctl`, `__semctl` of a
//! FreeBSD caller, `LxCall::pers` 2). Pure code: lx-ipc builds and reads the Linux layouts
//! (`struct ipc64_perm`, `msqid64_ds`, `shmid64_ds`, `semid64_ds`) and converts at the edge.
//!
//! FreeBSD (`sys/ipc.h`, `sys/msg.h`, `sys/shm.h`, `sys/sem.h`, amd64):
//! - `struct ipc_perm` (32 bytes): `cuid` 0, `cgid` 4, `uid` 8, `gid` 12, `mode` (u16) 16,
//!   `seq` (u16) 18, `key` (long) 24;
//! - `struct msqid_ds` (104): perm, `__msg_first` 32, `__msg_last` 40, `msg_cbytes` 48,
//!   `msg_qnum` 56, `msg_qbytes` 64, `msg_lspid` 72, `msg_lrpid` 76, `msg_stime` 80,
//!   `msg_rtime` 88, `msg_ctime` 96;
//! - `struct shmid_ds` (80): perm, `shm_segsz` 32, `shm_lpid` 40, `shm_cpid` 44,
//!   `shm_nattch` (u32) 48, `shm_atime` 56, `shm_dtime` 64, `shm_ctime` 72;
//! - `struct semid_ds` (64): perm, `__sem_base` 32, `sem_nsems` (u16) 40, `sem_otime` 48,
//!   `sem_ctime` 56.
//!
//! Linux: `ipc64_perm` (48): `key` 0, `uid` 4, `gid` 8, `cuid` 12, `cgid` 16, `mode` 20,
//! `seq` 24; `msqid64_ds` (120): `stime` 48, `rtime` 56, `ctime` 64, `cbytes` 72, `qnum` 80,
//! `qbytes` 88, `lspid` 96, `lrpid` 100; `shmid64_ds` (112): `segsz` 48, `atime` 56, `dtime`
//! 64, `ctime` 72, `cpid` 80, `lpid` 84, `nattch` 88; `semid64_ds` (104): `otime` 48,
//! `ctime` 64, `nsems` 80.

use alloc::vec::Vec;

/// Which control structure.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Ds {
    Msg,
    Shm,
    Sem,
}

/// Size of FreeBSD's structure.
pub const fn fbsd_size(k: Ds) -> usize {
    match k {
        Ds::Msg => 104,
        Ds::Shm => 80,
        Ds::Sem => 64,
    }
}

/// Size of Linux's structure.
pub const fn linux_size(k: Ds) -> usize {
    match k {
        Ds::Msg => 120,
        Ds::Shm => 112,
        Ds::Sem => 104,
    }
}

fn rd<const N: usize>(b: &[u8], off: usize) -> [u8; N] {
    let mut r = [0u8; N];
    if off + N <= b.len() {
        r.copy_from_slice(&b[off..off + N]);
    }
    r
}

/// (dst offset, src offset, length) copies.
fn mv(dst: &mut [u8], src: &[u8], moves: &[(usize, usize, usize)]) {
    for &(d, s, n) in moves {
        if s + n <= src.len() && d + n <= dst.len() {
            dst[d..d + n].copy_from_slice(&src[s..s + n]);
        }
    }
}

/// `ipc_perm` moves, FreeBSD offset <- Linux offset (the 4-byte ids and the 2-byte mode and
/// sequence; the key is widened apart).
const PERM: [(usize, usize, usize); 6] = [(0, 12, 4), (4, 16, 4), (8, 4, 4), (12, 8, 4), (16, 20, 2), (18, 24, 2)];

/// Linux's structure `l` (as lx-ipc builds it for `IPC_STAT`) in FreeBSD's layout.
pub fn to_fbsd(k: Ds, l: &[u8]) -> Vec<u8> {
    let mut f = alloc::vec![0u8; fbsd_size(k)];
    mv(&mut f, l, &PERM);
    // key_t: Linux int, FreeBSD long (sign-extended)
    let key = i32::from_le_bytes(rd::<4>(l, 0)) as i64;
    f[24..32].copy_from_slice(&key.to_le_bytes());
    match k {
        Ds::Msg => mv(&mut f, l, &[(48, 72, 8), (56, 80, 8), (64, 88, 8), (72, 96, 4), (76, 100, 4), (80, 48, 8), (88, 56, 8), (96, 64, 8)]),
        Ds::Shm => {
            mv(&mut f, l, &[(32, 48, 8), (40, 84, 4), (44, 80, 4), (56, 56, 8), (64, 64, 8), (72, 72, 8)]);
            let nattch = u64::from_le_bytes(rd::<8>(l, 88)).min(u32::MAX as u64) as u32;
            f[48..52].copy_from_slice(&nattch.to_le_bytes());
        }
        Ds::Sem => {
            let nsems = u64::from_le_bytes(rd::<8>(l, 80)).min(u16::MAX as u64) as u16;
            f[40..42].copy_from_slice(&nsems.to_le_bytes());
            mv(&mut f, l, &[(48, 48, 8), (56, 64, 8)]);
        }
    }
    f
}

/// FreeBSD's structure `f` (an `IPC_SET` argument) in Linux's layout, with the fields
/// `IPC_SET` reads: the owner, group and mode, and a queue's `msg_qbytes`.
pub fn from_fbsd(k: Ds, f: &[u8]) -> Vec<u8> {
    let mut l = alloc::vec![0u8; linux_size(k)];
    for &(fo, lo, n) in PERM.iter() {
        if fo + n <= f.len() {
            l[lo..lo + n].copy_from_slice(&f[fo..fo + n]);
        }
    }
    let key = i64::from_le_bytes(rd::<8>(f, 24)) as i32;
    l[0..4].copy_from_slice(&key.to_le_bytes());
    if k == Ds::Msg {
        mv(&mut l, f, &[(88, 64, 8)]);
    }
    l
}

/// FreeBSD's `__semctl` command to Linux's (`None`: not a FreeBSD command). `IPC_RMID`,
/// `IPC_SET` and `IPC_STAT` are the same; FreeBSD's 3 is `GETNCNT` (its `semctl` has no
/// `IPC_INFO`).
pub fn sem_cmd(c: u64) -> Option<u64> {
    Some(match c {
        0..=2 => c,
        3 => 14,  // GETNCNT
        4 => 11,  // GETPID
        5 => 12,  // GETVAL
        6 => 13,  // GETALL
        7 => 15,  // GETZCNT
        8 => 16,  // SETVAL
        9 => 17,  // SETALL
        10 => 18, // SEM_STAT
        11 => 19, // SEM_INFO
        _ => return None,
    })
}

/// Whether FreeBSD's `__semctl(id, num, cmd, union semun *arg)` passes a union for `cmd`
/// (FreeBSD's libc passes `&semun` for these and NULL otherwise): Linux takes the union
/// itself.
pub fn sem_has_arg(fbsd_cmd: u64) -> bool {
    matches!(fbsd_cmd, 1 | 2 | 6 | 8 | 9 | 10 | 11)
}
