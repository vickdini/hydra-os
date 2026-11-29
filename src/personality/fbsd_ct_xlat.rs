//! wave12 CT: pure translations for the FreeBSD calls Group CT added after the kyua numbers
//! (12-C): `ktimer_create`'s `struct sigevent`. Host-tested (tests/host-w12-ct).

use super::abi;

/// `sizeof(struct sigevent)` on FreeBSD/amd64: `sigev_notify` 0, `sigev_signo` 4,
/// `sigev_value` 8, the union (`_threadid` 16, ...; `long __spare__[8]`) 16.
pub const FBSD_SIGEVENT: usize = 80;
/// `sizeof(struct sigevent)` on Linux: `sigev_value` 0, `sigev_signo` 8, `sigev_notify` 12,
/// the union (`_tid` 16, ...) 16.
pub const LINUX_SIGEVENT: usize = 64;

/// FreeBSD's `struct sigevent` to Linux's. FreeBSD's `SIGEV_NONE` 0 / `SIGEV_SIGNAL` 1 are
/// Linux's 1 / 0; `SIGEV_THREAD_ID` is 4 in both (libc's `SIGEV_THREAD` timers use it with
/// `SIGLIBRT`); `SIGEV_THREAD` (2: a libc-level notion) and `SIGEV_KEVENT` (3) are `Err`
/// (`EINVAL`), as is a signal FreeBSD programs cannot send.
pub fn sigevent_to_linux(f: &[u8]) -> Result<[u8; LINUX_SIGEVENT], ()> {
    if f.len() < 24 {
        return Err(());
    }
    let notify = i32::from_le_bytes(f[0..4].try_into().unwrap());
    let signo = u32::from_le_bytes(f[4..8].try_into().unwrap()) as u64;
    let lnotify: i32 = match notify {
        0 => 1, // SIGEV_NONE
        1 => 0, // SIGEV_SIGNAL
        4 => 4, // SIGEV_THREAD_ID
        _ => return Err(()),
    };
    let lsig = if notify == 0 {
        0
    } else {
        abi::freebsd_sig_to_internal(signo).ok_or(())?
    };
    let mut l = [0u8; LINUX_SIGEVENT];
    l[0..8].copy_from_slice(&f[8..16]); // sigev_value
    l[8..12].copy_from_slice(&lsig.to_le_bytes());
    l[12..16].copy_from_slice(&lnotify.to_le_bytes());
    l[16..20].copy_from_slice(&f[16..20]); // _threadid (a thread id is the Linux tid)
    Ok(l)
}

/// What FreeBSD's `nmount` asks for, as Linux's `mount(source, target, fstype, flags, data)`.
#[derive(Debug, PartialEq, Eq)]
pub struct MountPlan {
    /// `from` (Linux's source).
    pub source: alloc::vec::Vec<u8>,
    /// `fspath` (Linux's target).
    pub target: alloc::vec::Vec<u8>,
    /// `fstype`.
    pub fstype: alloc::vec::Vec<u8>,
    /// Linux `MS_*` flags.
    pub flags: u64,
    /// Linux's option string (`size=1m,mode=755`).
    pub data: alloc::vec::Vec<u8>,
}

/// FreeBSD `MNT_*` flags to Linux `MS_*` (`MNT_RDONLY` 0x1, `MNT_NOEXEC` 0x4, `MNT_NOSUID`
/// 0x8, `MNT_SYNCHRONOUS` 0x2, `MNT_NOATIME` 0x10000000; `MNT_UPDATE` 0x10000 becomes
/// `MS_REMOUNT`).
pub fn mount_flags(f: u64) -> u64 {
    let mut l = 0;
    for (b, lb) in [(0x1, 1), (0x2, 16), (0x4, 8), (0x8, 2), (0x1000_0000, 1024), (0x10000, 32)] {
        if f & b != 0 {
            l |= lb;
        }
    }
    l
}

/// `nmount`'s name/value pairs (`(name, value)` without their NULs) and `flags`: only the
/// file systems Hydra can mount for a FreeBSD program (`tmpfs`; `size`, `mode`, `uid`,
/// `gid`, `inodes` options; `errmsg` and the other names FreeBSD's `mount` passes are
/// ignored). `Err(())`: another file system or no mount point (`EOPNOTSUPP`/`EINVAL`).
pub fn nmount_plan(pairs: &[(&[u8], &[u8])], flags: u64) -> Result<MountPlan, i64> {
    let get = |n: &[u8]| pairs.iter().find(|(k, _)| *k == n).map(|(_, v)| *v);
    let fstype = get(b"fstype").ok_or(-22i64)?;
    let target = get(b"fspath").ok_or(-22i64)?;
    if fstype != b"tmpfs" {
        return Err(-95); // EOPNOTSUPP (internal number; FreeBSD gets its own)
    }
    let mut data = alloc::vec::Vec::new();
    for (k, v) in pairs {
        let lk: &[u8] = match *k {
            b"size" => b"size",
            b"mode" => b"mode",
            b"uid" => b"uid",
            b"gid" => b"gid",
            b"inodes" => b"nr_inodes",
            _ => continue,
        };
        if v.is_empty() || v.iter().any(|c| *c == b',' || *c == 0) {
            continue;
        }
        if !data.is_empty() {
            data.push(b',');
        }
        data.extend_from_slice(lk);
        data.push(b'=');
        data.extend_from_slice(v);
    }
    Ok(MountPlan {
        source: get(b"from").unwrap_or(b"tmpfs").to_vec(),
        target: target.to_vec(),
        fstype: fstype.to_vec(),
        flags: mount_flags(flags),
        data,
    })
}
