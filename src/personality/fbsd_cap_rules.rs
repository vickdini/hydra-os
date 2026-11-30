//! # Capsicum rules (wave 13, Group FX): pure tables and checks, no kernel state
//!
//! What FreeBSD's kernel decides per call, as data the gate in [`super::fbsd_cap`] reads:
//!
//! - the rights (`cap_rights_t`, `sys/capsicum.h`, version 0: two words) a call needs on each
//!   descriptor it takes ([`need`]);
//! - which calls a process in capability mode may make at all ([`CAP_ENABLED`]: FreeBSD 15.1's
//!   `init_sysent.c` entries with `SYF_CAPENABLED`), and the extra rules some of them carry
//!   (`kill` only of itself, `shm_open2` only `SHM_ANON`, `sendto` without an address, the
//!   `*at` calls never from `AT_FDCWD`);
//! - the checks of `cap_rights_limit`, `cap_ioctls_limit`, `cap_fcntls_limit` ([`CapEntry`]).
//!
//! Everything here is plain data and arithmetic, tested on the host (`tests/host-w13-fx`).

use alloc::vec::Vec;

/// `CAPRIGHT(idx, bit)`: the index bit (57 + idx) and the right.
pub const fn capright(idx: u32, bit: u64) -> u64 {
    (1u64 << (57 + idx)) | bit
}

// Index 0
/// `CAP_READ` (`sys/capsicum.h`).
pub const CAP_READ: u64 = capright(0, 0x1);
/// `CAP_WRITE` (`sys/capsicum.h`).
pub const CAP_WRITE: u64 = capright(0, 0x2);
/// `CAP_SEEK_TELL` (`sys/capsicum.h`).
pub const CAP_SEEK_TELL: u64 = capright(0, 0x4);
/// `CAP_SEEK` (`sys/capsicum.h`).
pub const CAP_SEEK: u64 = CAP_SEEK_TELL | 0x8;
/// `CAP_PREAD` (`sys/capsicum.h`).
pub const CAP_PREAD: u64 = CAP_SEEK | CAP_READ;
/// `CAP_PWRITE` (`sys/capsicum.h`).
pub const CAP_PWRITE: u64 = CAP_SEEK | CAP_WRITE;
/// `CAP_MMAP` (`sys/capsicum.h`).
pub const CAP_MMAP: u64 = capright(0, 0x10);
/// `CAP_MMAP_R` (`sys/capsicum.h`).
pub const CAP_MMAP_R: u64 = CAP_MMAP | CAP_SEEK | CAP_READ;
/// `CAP_MMAP_W` (`sys/capsicum.h`).
pub const CAP_MMAP_W: u64 = CAP_MMAP | CAP_SEEK | CAP_WRITE;
/// `CAP_MMAP_X` (`sys/capsicum.h`).
pub const CAP_MMAP_X: u64 = CAP_MMAP | CAP_SEEK | 0x20;
/// `CAP_CREATE` (`sys/capsicum.h`).
pub const CAP_CREATE: u64 = capright(0, 0x40);
/// `CAP_FEXECVE` (`sys/capsicum.h`).
pub const CAP_FEXECVE: u64 = capright(0, 0x80);
/// `CAP_FSYNC` (`sys/capsicum.h`).
pub const CAP_FSYNC: u64 = capright(0, 0x100);
/// `CAP_FTRUNCATE` (`sys/capsicum.h`).
pub const CAP_FTRUNCATE: u64 = capright(0, 0x200);
/// `CAP_LOOKUP` (`sys/capsicum.h`).
pub const CAP_LOOKUP: u64 = capright(0, 0x400);
/// `CAP_FCHDIR` (`sys/capsicum.h`).
pub const CAP_FCHDIR: u64 = capright(0, 0x800);
/// `CAP_FCHFLAGS` (`sys/capsicum.h`).
pub const CAP_FCHFLAGS: u64 = capright(0, 0x1000);
/// `CAP_CHFLAGSAT` (`sys/capsicum.h`).
pub const CAP_CHFLAGSAT: u64 = CAP_FCHFLAGS | CAP_LOOKUP;
/// `CAP_FCHMOD` (`sys/capsicum.h`).
pub const CAP_FCHMOD: u64 = capright(0, 0x2000);
/// `CAP_FCHMODAT` (`sys/capsicum.h`).
pub const CAP_FCHMODAT: u64 = CAP_FCHMOD | CAP_LOOKUP;
/// `CAP_FCHOWN` (`sys/capsicum.h`).
pub const CAP_FCHOWN: u64 = capright(0, 0x4000);
/// `CAP_FCHOWNAT` (`sys/capsicum.h`).
pub const CAP_FCHOWNAT: u64 = CAP_FCHOWN | CAP_LOOKUP;
/// `CAP_FCNTL` (`sys/capsicum.h`).
pub const CAP_FCNTL: u64 = capright(0, 0x8000);
/// `CAP_FLOCK` (`sys/capsicum.h`).
pub const CAP_FLOCK: u64 = capright(0, 0x10000);
/// `CAP_FPATHCONF` (`sys/capsicum.h`).
pub const CAP_FPATHCONF: u64 = capright(0, 0x20000);
/// `CAP_FSTAT` (`sys/capsicum.h`).
pub const CAP_FSTAT: u64 = capright(0, 0x80000);
/// `CAP_FSTATAT` (`sys/capsicum.h`).
pub const CAP_FSTATAT: u64 = CAP_FSTAT | CAP_LOOKUP;
/// `CAP_FSTATFS` (`sys/capsicum.h`).
pub const CAP_FSTATFS: u64 = capright(0, 0x100000);
/// `CAP_FUTIMES` (`sys/capsicum.h`).
pub const CAP_FUTIMES: u64 = capright(0, 0x200000);
/// `CAP_FUTIMESAT` (`sys/capsicum.h`).
pub const CAP_FUTIMESAT: u64 = CAP_FUTIMES | CAP_LOOKUP;
/// `CAP_LINKAT_TARGET` (`sys/capsicum.h`).
pub const CAP_LINKAT_TARGET: u64 = CAP_LOOKUP | 0x400000;
/// `CAP_MKDIRAT` (`sys/capsicum.h`).
pub const CAP_MKDIRAT: u64 = CAP_LOOKUP | 0x800000;
/// `CAP_MKFIFOAT` (`sys/capsicum.h`).
pub const CAP_MKFIFOAT: u64 = CAP_LOOKUP | 0x1000000;
/// `CAP_MKNODAT` (`sys/capsicum.h`).
pub const CAP_MKNODAT: u64 = CAP_LOOKUP | 0x2000000;
/// `CAP_RENAMEAT_SOURCE` (`sys/capsicum.h`).
pub const CAP_RENAMEAT_SOURCE: u64 = CAP_LOOKUP | 0x4000000;
/// `CAP_SYMLINKAT` (`sys/capsicum.h`).
pub const CAP_SYMLINKAT: u64 = CAP_LOOKUP | 0x8000000;
/// `CAP_UNLINKAT` (`sys/capsicum.h`).
pub const CAP_UNLINKAT: u64 = CAP_LOOKUP | 0x10000000;
/// `CAP_ACCEPT` (`sys/capsicum.h`).
pub const CAP_ACCEPT: u64 = capright(0, 0x20000000);
/// `CAP_BIND` (`sys/capsicum.h`).
pub const CAP_BIND: u64 = capright(0, 0x40000000);
/// `CAP_CONNECT` (`sys/capsicum.h`).
pub const CAP_CONNECT: u64 = capright(0, 0x80000000);
/// `CAP_GETPEERNAME` (`sys/capsicum.h`).
pub const CAP_GETPEERNAME: u64 = capright(0, 0x100000000);
/// `CAP_GETSOCKNAME` (`sys/capsicum.h`).
pub const CAP_GETSOCKNAME: u64 = capright(0, 0x200000000);
/// `CAP_GETSOCKOPT` (`sys/capsicum.h`).
pub const CAP_GETSOCKOPT: u64 = capright(0, 0x400000000);
/// `CAP_LISTEN` (`sys/capsicum.h`).
pub const CAP_LISTEN: u64 = capright(0, 0x800000000);
/// `CAP_SETSOCKOPT` (`sys/capsicum.h`).
pub const CAP_SETSOCKOPT: u64 = capright(0, 0x2000000000);
/// `CAP_SHUTDOWN` (`sys/capsicum.h`).
pub const CAP_SHUTDOWN: u64 = capright(0, 0x4000000000);
/// `CAP_BINDAT` (`sys/capsicum.h`).
pub const CAP_BINDAT: u64 = CAP_LOOKUP | 0x8000000000;
/// `CAP_CONNECTAT` (`sys/capsicum.h`).
pub const CAP_CONNECTAT: u64 = CAP_LOOKUP | 0x10000000000;
/// `CAP_LINKAT_SOURCE` (`sys/capsicum.h`).
pub const CAP_LINKAT_SOURCE: u64 = CAP_LOOKUP | 0x20000000000;
/// `CAP_RENAMEAT_TARGET` (`sys/capsicum.h`).
pub const CAP_RENAMEAT_TARGET: u64 = CAP_LOOKUP | 0x40000000000;
/// `CAP_FCHROOT` (`sys/capsicum.h`).
pub const CAP_FCHROOT: u64 = capright(0, 0x80000000000);
/// Every right of index 0.
pub const CAP_ALL0: u64 = capright(0, 0x00000FFFFFFFFFFF);
// Index 1
/// `CAP_EVENT` (`sys/capsicum.h`).
pub const CAP_EVENT: u64 = capright(1, 0x20);
/// `CAP_KQUEUE_EVENT` (`sys/capsicum.h`).
pub const CAP_KQUEUE_EVENT: u64 = capright(1, 0x40);
/// `CAP_IOCTL` (`sys/capsicum.h`).
pub const CAP_IOCTL: u64 = capright(1, 0x80);
/// `CAP_PDGETPID` (`sys/capsicum.h`).
pub const CAP_PDGETPID: u64 = capright(1, 0x200);
/// `CAP_PDWAIT` (`sys/capsicum.h`).
pub const CAP_PDWAIT: u64 = capright(1, 0x400);
/// `CAP_PDKILL` (`sys/capsicum.h`).
pub const CAP_PDKILL: u64 = capright(1, 0x800);
/// `CAP_EXTATTR_DELETE` (`sys/capsicum.h`).
pub const CAP_EXTATTR_DELETE: u64 = capright(1, 0x1000);
/// `CAP_EXTATTR_GET` (`sys/capsicum.h`).
pub const CAP_EXTATTR_GET: u64 = capright(1, 0x2000);
/// `CAP_EXTATTR_LIST` (`sys/capsicum.h`).
pub const CAP_EXTATTR_LIST: u64 = capright(1, 0x4000);
/// `CAP_EXTATTR_SET` (`sys/capsicum.h`).
pub const CAP_EXTATTR_SET: u64 = capright(1, 0x8000);
/// `CAP_ACL_CHECK` (`sys/capsicum.h`).
pub const CAP_ACL_CHECK: u64 = capright(1, 0x10000);
/// `CAP_ACL_DELETE` (`sys/capsicum.h`).
pub const CAP_ACL_DELETE: u64 = capright(1, 0x20000);
/// `CAP_ACL_GET` (`sys/capsicum.h`).
pub const CAP_ACL_GET: u64 = capright(1, 0x40000);
/// `CAP_ACL_SET` (`sys/capsicum.h`).
pub const CAP_ACL_SET: u64 = capright(1, 0x80000);
/// `CAP_KQUEUE_CHANGE` (`sys/capsicum.h`).
pub const CAP_KQUEUE_CHANGE: u64 = capright(1, 0x100000);
/// `CAP_INOTIFY_ADD` (`sys/capsicum.h`).
pub const CAP_INOTIFY_ADD: u64 = capright(1, 0x200000);
/// `CAP_INOTIFY_RM` (`sys/capsicum.h`).
pub const CAP_INOTIFY_RM: u64 = capright(1, 0x400000);
/// Every right of index 1.
pub const CAP_ALL1: u64 = capright(1, 0x7FFFFF);

/// `CAP_FCNTL_GETFL | SETFL | GETOWN | SETOWN` (`1 << F_*`: 3, 4, 5, 6).
pub const CAP_FCNTL_ALL: u32 = (1 << 3) | (1 << 4) | (1 << 5) | (1 << 6);
/// `cap_ioctls_get`'s answer for "every ioctl" (`SSIZE_MAX`).
pub const CAP_IOCTLS_ALL: i64 = i64::MAX;
/// FreeBSD's `IOCTLS_MAX_COUNT`.
pub const IOCTLS_MAX_COUNT: usize = 256;

/// Internal errno of FreeBSD's `ENOTCAPABLE` (93; BSD-only errors are `512 + n` inside).
pub const ENOTCAPABLE: i64 = -(512 + 93);
/// Internal errno of FreeBSD's `ECAPMODE` (94).
pub const ECAPMODE: i64 = -(512 + 94);
const EINVAL: i64 = -22;

/// A rights set (`cap_rights_t` version 0: two words with their index bits).
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub struct Rights(pub [u64; 2]);

/// The right bits of a word (without the version and index bits).
const fn bits(w: u64) -> u64 {
    w & 0x01FF_FFFF_FFFF_FFFF
}

impl Rights {
    /// Every right.
    pub const ALL: Rights = Rights([CAP_ALL0, CAP_ALL1]);
    /// No right.
    pub const NONE: Rights = Rights([capright(0, 0), capright(1, 0)]);

    /// The set holding one right constant (`CAP_*`, of either index).
    pub const fn one(r: u64) -> Rights {
        if r & (1 << 58) != 0 {
            Rights([capright(0, 0), r])
        } else {
            Rights([r, capright(1, 0)])
        }
    }

    /// The set holding the rights `a` (index 0 constants) and `b` (index 1).
    pub const fn of(a: u64, b: u64) -> Rights {
        Rights([capright(0, 0) | a, capright(1, 0) | b])
    }

    /// Adds right constant `r`.
    pub fn add(&mut self, r: u64) {
        if r & (1 << 58) != 0 {
            self.0[1] |= r;
        } else {
            self.0[0] |= r;
        }
    }

    /// Whether every right in `need` is here (`cap_rights_contains`).
    pub fn contains(&self, need: &Rights) -> bool {
        bits(self.0[0]) & bits(need.0[0]) == bits(need.0[0]) && bits(self.0[1]) & bits(need.0[1]) == bits(need.0[1])
    }

    /// Whether this is every right.
    pub fn is_all(&self) -> bool {
        self.contains(&Rights::ALL)
    }

    /// Whether right constant `r` is set.
    pub fn has(&self, r: u64) -> bool {
        self.contains(&Rights::one(r))
    }

    /// `cap_rights_is_valid` for a set a program passed: version 0, two words, each with
    /// its own index bit, no unknown right.
    pub fn valid(&self) -> bool {
        let w0 = self.0[0];
        let w1 = self.0[1];
        // version (bits 62-63) 0; index bits: word 0 has bit 57 only, word 1 bit 58 only
        if w0 >> 62 != 0 || w1 >> 62 != 0 {
            return false;
        }
        if (w0 >> 57) & 0x1F != 1 || (w1 >> 57) & 0x1F != 2 {
            return false;
        }
        Rights::ALL.contains(self)
    }
}

/// A descriptor's Capsicum state (FreeBSD's `filecaps`): rights, allowed `fcntl` commands,
/// allowed `ioctl` commands (`None`: all).
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct CapEntry {
    /// The rights.
    pub rights: Rights,
    /// `CAP_FCNTL_*` bits.
    pub fcntls: u32,
    /// The allowed ioctl commands (`None`: every one).
    pub ioctls: Option<Vec<u64>>,
}

impl Default for CapEntry {
    fn default() -> Self {
        Self::ALL
    }
}

impl CapEntry {
    /// A descriptor with every right (what each new descriptor has).
    pub const ALL: CapEntry = CapEntry { rights: Rights::ALL, fcntls: CAP_FCNTL_ALL, ioctls: None };

    /// Whether this is the unlimited state (the table then keeps no entry).
    pub fn is_all(&self) -> bool {
        self.rights.is_all() && self.fcntls == CAP_FCNTL_ALL && self.ioctls.is_none()
    }

    /// `cap_rights_limit`: only a subset, else `ENOTCAPABLE`; dropping `CAP_IOCTL` empties the
    /// ioctl list, dropping `CAP_FCNTL` the fcntl bits.
    pub fn limit_rights(&mut self, r: Rights) -> Result<(), i64> {
        if !r.valid() {
            return Err(EINVAL);
        }
        if !self.rights.contains(&r) {
            return Err(ENOTCAPABLE);
        }
        self.rights = r;
        if !r.has(CAP_IOCTL) {
            self.ioctls = Some(Vec::new());
        }
        if !r.has(CAP_FCNTL) {
            self.fcntls = 0;
        }
        Ok(())
    }

    /// `cap_ioctls_limit`: every command must be allowed now.
    pub fn limit_ioctls(&mut self, cmds: &[u64]) -> Result<(), i64> {
        if cmds.len() > IOCTLS_MAX_COUNT {
            return Err(EINVAL);
        }
        if let Some(old) = &self.ioctls {
            if old.len() < cmds.len() || cmds.iter().any(|c| !old.contains(c)) {
                return Err(ENOTCAPABLE);
            }
        }
        self.ioctls = Some(cmds.to_vec());
        Ok(())
    }

    /// `cap_fcntls_limit`.
    pub fn limit_fcntls(&mut self, f: u32) -> Result<(), i64> {
        if f & !CAP_FCNTL_ALL != 0 {
            return Err(EINVAL);
        }
        if f & !self.fcntls != 0 {
            return Err(ENOTCAPABLE);
        }
        self.fcntls = f;
        Ok(())
    }

    /// Whether ioctl command `cmd` may be made (`CAP_IOCTL` is checked apart).
    pub fn ioctl_ok(&self, cmd: u64) -> bool {
        self.ioctls.as_ref().map_or(true, |l| l.iter().any(|c| *c as u32 == cmd as u32))
    }
}

/// FreeBSD 15.1's calls allowed in capability mode (`SYF_CAPENABLED` in `init_sysent.c`;
/// the `freebsdN`/`old` compatibility entries left out), sorted.
pub const CAP_ENABLED: &[u16] = &[
    1, 2, 3, 4, 6, 7, 17, 20, 23, 24, 25, 27, 28, 29, 30, 31, 32, 35, 36, 37, 39, 41, 43, 44, 47, 49, 53, 54, 60, 65,
    66, 73, 74, 75, 78, 81, 83, 86, 89, 90, 92, 93, 95, 96, 97, 100, 105, 106, 116, 117, 118, 120, 121, 123, 124, 126,
    127, 131, 133, 134, 135, 147, 165, 166, 181, 182, 183, 192, 194, 195, 202, 203, 204, 206, 207, 209, 232, 234,
    235, 236, 237, 238, 239, 240, 248, 250, 251, 253, 255, 256, 257, 289, 290, 310, 311, 312, 314, 315, 316, 317, 321,
    324, 325, 327, 328, 329, 330, 331, 332, 333, 334, 335, 340, 341, 343, 345, 346, 349, 350, 352, 354, 359, 360, 361,
    362, 371, 372, 373, 384, 385, 386, 388, 392, 393, 416, 417, 421, 422, 429, 430, 431, 432, 433, 437, 442, 443,
    447, 448, 449, 450, 451, 452, 454, 455, 456, 458, 459, 460, 461, 463, 464, 465, 466, 471, 472, 473, 474, 475, 476,
    477, 478, 480, 487, 488, 489, 490, 491, 492, 494, 495, 496, 497, 499, 500, 501, 502, 503, 515, 516, 517, 518, 519,
    520, 522, 523, 530, 531, 533, 534, 535, 536, 537, 538, 539, 540, 541, 542, 545, 546, 547, 550, 551, 552, 554, 556,
    559, 560, 561, 562, 563, 568, 569, 570, 571, 573, 575, 577, 578, 579, 580, 581, 583, 584, 585, 586, 587, 589, 591,
    592, 593, 594, 595, 600, 601, 602,
];

/// Whether FreeBSD call `nr` may be made in capability mode at all.
pub fn cap_enabled(nr: u64) -> bool {
    nr < 0x1_0000 && CAP_ENABLED.binary_search(&(nr as u16)).is_ok()
}

/// FreeBSD's `AT_FDCWD`.
pub const AT_FDCWD: i32 = -100;
/// FreeBSD's `AT_EMPTY_PATH`.
pub const AT_EMPTY_PATH: u64 = 0x4000;
/// FreeBSD's `AT_SYMLINK_NOFOLLOW`.
pub const AT_SYMLINK_NOFOLLOW: u64 = 0x200;

/// Whether a lookup follows a final symbolic link.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub enum Follow {
    /// Always (`open` without `O_NOFOLLOW` style calls with no flag).
    #[default]
    Always,
    /// Never (`unlinkat`, `mkdirat`, `readlinkat`, ...).
    Never,
    /// Unless bit `.1` of argument `.0` is set (`AT_SYMLINK_NOFOLLOW`, `O_NOFOLLOW`).
    Unless(usize, u64),
    /// Only if bit `.1` of argument `.0` is set (`linkat`'s `AT_SYMLINK_FOLLOW`).
    If(usize, u64),
}

/// A path lookup a call makes: the directory descriptor's argument, the path's argument,
/// and whether a final symbolic link is followed.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub struct Lookup {
    /// Argument holding the directory descriptor.
    pub dirfd: usize,
    /// Argument holding the path pointer.
    pub path: usize,
    /// Whether a final link is followed.
    pub follow: Follow,
    /// The flags argument with `AT_EMPTY_PATH`, if the call has one.
    pub empty_ok: Option<usize>,
}

/// A few items without a heap allocation (review: the gate runs on every FreeBSD call once
/// Capsicum is in use).
#[derive(Clone, Copy, Debug)]
pub struct Few<T: Copy + Default, const N: usize> {
    items: [T; N],
    len: usize,
}

impl<T: Copy + Default, const N: usize> Default for Few<T, N> {
    fn default() -> Self {
        Few { items: [T::default(); N], len: 0 }
    }
}

impl<T: Copy + Default, const N: usize> Few<T, N> {
    /// Adds `t` (dropped when full: no call takes more).
    pub fn push(&mut self, t: T) {
        if self.len < N {
            self.items[self.len] = t;
            self.len += 1;
        }
    }
}

impl<T: Copy + Default, const N: usize> core::ops::Deref for Few<T, N> {
    type Target = [T];
    fn deref(&self) -> &[T] {
        &self.items[..self.len]
    }
}

impl<T: Copy + Default + PartialEq, const N: usize> PartialEq for Few<T, N> {
    fn eq(&self, o: &Self) -> bool {
        **self == **o
    }
}
impl<T: Copy + Default + Eq, const N: usize> Eq for Few<T, N> {}

impl<T: Copy + Default + PartialEq, const N: usize> PartialEq<Vec<T>> for Few<T, N> {
    fn eq(&self, o: &Vec<T>) -> bool {
        **self == o[..]
    }
}

/// What one call needs: up to four descriptors with their rights, up to two lookups.
#[derive(Clone, Default, PartialEq, Eq, Debug)]
pub struct Need {
    /// (argument, rights) for each descriptor the call uses (a lookup's directory
    /// descriptor is listed here too, with the lookup's rights).
    pub fds: Few<(usize, Rights), 4>,
    /// The lookups below a directory descriptor.
    pub lookups: Few<Lookup, 2>,
    /// `fcntl`'s command needs this `CAP_FCNTL_*` bit too.
    pub fcntl_bit: u32,
    /// `ioctl`: the command (checked against the ioctl list).
    pub ioctl: Option<u64>,
}

const fn lk(dirfd: usize, path: usize, follow: Follow, empty_ok: Option<usize>) -> Lookup {
    Lookup { dirfd, path, follow, empty_ok }
}

// FreeBSD open flags used for the rights of an `openat`
const O_ACCMODE: u64 = 3;
const O_WRONLY: u64 = 1;
const O_RDWR: u64 = 2;
const O_SHLOCK: u64 = 0x10;
const O_EXLOCK: u64 = 0x20;
const O_FSYNC: u64 = 0x80;
const O_NOFOLLOW: u64 = 0x100;
const O_CREAT: u64 = 0x200;
const O_TRUNC: u64 = 0x400;
const O_APPEND: u64 = 0x8;
const O_EXEC: u64 = 0x40000;
const O_PATH: u64 = 0x0040_0000;
const O_DSYNC: u64 = 0x0100_0000;

/// FreeBSD's `flags_to_rights` (`vfs_syscalls.c`) plus `CAP_LOOKUP`.
pub fn open_rights(flags: u64) -> Rights {
    let mut r = Rights::one(CAP_LOOKUP);
    if flags & O_EXEC != 0 {
        r.add(CAP_FEXECVE);
        if flags & O_PATH != 0 {
            return r;
        }
    } else {
        match flags & O_ACCMODE {
            0 => r.add(CAP_READ),
            m => {
                if m == O_RDWR {
                    r.add(CAP_READ);
                }
                if m == O_RDWR || m == O_WRONLY {
                    r.add(CAP_WRITE);
                    if flags & (O_APPEND | O_TRUNC) == 0 {
                        r.add(CAP_SEEK);
                    }
                }
            }
        }
    }
    if flags & O_CREAT != 0 {
        r.add(CAP_CREATE);
    }
    if flags & O_TRUNC != 0 {
        r.add(CAP_FTRUNCATE);
    }
    if flags & (O_FSYNC | O_DSYNC) != 0 {
        r.add(CAP_FSYNC);
    }
    if flags & (O_EXLOCK | O_SHLOCK) != 0 {
        r.add(CAP_FLOCK);
    }
    r
}

// FreeBSD fcntl commands
const F_GETFL: u64 = 3;
const F_SETFL: u64 = 4;
const F_GETOWN: u64 = 5;
const F_SETOWN: u64 = 6;
const F_GETLK: u64 = 11;
const F_SETLK: u64 = 12;
const F_SETLKW: u64 = 13;
const F_SETLK_REMOTE: u64 = 14;
// FreeBSD mmap
const PROT_READ: u64 = 1;
const PROT_WRITE: u64 = 2;
const PROT_EXEC: u64 = 4;
const MAP_SHARED: u64 = 1;
const MAP_ANON: u64 = 0x1000;

/// What FreeBSD call `nr` with arguments `a` needs (empty: no descriptor of its own).
pub fn need(nr: u64, a: &[u64; 6]) -> Need {
    let mut n = Need::default();
    let one = |r: u64| Rights::one(r);
    match nr {
        3 => n.fds.push((0, one(CAP_READ))),                            // read
        4 => n.fds.push((0, one(CAP_WRITE))),                           // write
        27 | 29 => n.fds.push((0, one(CAP_READ))),                      // recvmsg, recvfrom
        28 => n.fds.push((0, one(CAP_WRITE))),                          // sendmsg
        133 => {
            // sendto: an address also needs CAP_CONNECT
            let mut r = one(CAP_WRITE);
            if a[4] != 0 {
                r.add(CAP_CONNECT);
            }
            n.fds.push((0, r))
        }
        30 | 541 => n.fds.push((0, one(CAP_ACCEPT))),                  // accept, accept4
        31 => n.fds.push((0, one(CAP_GETPEERNAME))),
        32 => n.fds.push((0, one(CAP_GETSOCKNAME))),
        35 => n.fds.push((0, one(CAP_FCHFLAGS))),                       // fchflags
        54 => {
            // ioctl: FIOCLEX/FIONCLEX need nothing
            let cmd = a[1] as u32 as u64;
            if cmd != 0x2000_6601 && cmd != 0x2000_6602 {
                n.fds.push((0, one(CAP_IOCTL)));
                n.ioctl = Some(cmd);
            }
        }
        92 => match a[1] {
            F_GETFL | F_SETFL | F_GETOWN | F_SETOWN => {
                n.fds.push((0, one(CAP_FCNTL)));
                n.fcntl_bit = 1 << a[1];
            }
            F_GETLK | F_SETLK | F_SETLKW | F_SETLK_REMOTE => n.fds.push((0, one(CAP_FLOCK))),
            _ => {}
        },
        95 | 550 => n.fds.push((0, one(CAP_FSYNC))),                    // fsync, fdatasync
        98 => n.fds.push((0, one(CAP_CONNECT))),                        // connect
        104 => n.fds.push((0, one(CAP_BIND))),                          // bind
        105 => n.fds.push((0, one(CAP_SETSOCKOPT))),
        106 => n.fds.push((0, one(CAP_LISTEN))),
        118 => n.fds.push((0, one(CAP_GETSOCKOPT))),
        120 => n.fds.push((0, one(CAP_READ))),                          // readv
        121 => n.fds.push((0, one(CAP_WRITE))),                         // writev
        123 => n.fds.push((0, one(CAP_FCHOWN))),
        124 => n.fds.push((0, one(CAP_FCHMOD))),
        131 => n.fds.push((0, one(CAP_FLOCK))),                         // flock
        134 => n.fds.push((0, one(CAP_SHUTDOWN))),
        192 => n.fds.push((0, one(CAP_FPATHCONF))),
        206 | 546 => n.fds.push((0, one(CAP_FUTIMES))),                 // futimes, futimens
        289 | 475 => n.fds.push((0, one(CAP_PREAD))),                   // preadv, pread
        290 | 476 | 530 | 580 => n.fds.push((0, one(CAP_PWRITE))),      // pwritev, pwrite, posix_fallocate, fspacectl
        349 => n.fds.push((0, one(CAP_ACL_GET))),
        350 => n.fds.push((0, one(CAP_ACL_SET))),
        352 => n.fds.push((0, one(CAP_ACL_DELETE))),
        354 => n.fds.push((0, one(CAP_ACL_CHECK))),
        371 => n.fds.push((0, one(CAP_EXTATTR_SET))),
        372 => n.fds.push((0, one(CAP_EXTATTR_GET))),
        373 => n.fds.push((0, one(CAP_EXTATTR_DELETE))),
        437 => n.fds.push((0, one(CAP_EXTATTR_LIST))),
        393 => {
            // sendfile(fd, s, ...)
            n.fds.push((0, one(CAP_PREAD)));
            n.fds.push((1, one(CAP_WRITE)));
        }
        477 => {
            // mmap(addr, len, prot, flags, fd, pos)
            if a[3] & MAP_ANON == 0 && a[4] as i32 >= 0 {
                let mut r = one(CAP_MMAP);
                if a[2] & PROT_READ != 0 {
                    r.add(CAP_MMAP_R);
                }
                if a[2] & PROT_WRITE != 0 && a[3] & MAP_SHARED != 0 {
                    r.add(CAP_MMAP_W);
                }
                if a[2] & PROT_EXEC != 0 {
                    r.add(CAP_MMAP_X);
                }
                n.fds.push((4, r))
            }
        }
        478 => n.fds.push((0, one(CAP_SEEK))),                          // lseek
        480 => n.fds.push((0, one(CAP_FTRUNCATE))),
        492 => n.fds.push((0, one(CAP_FEXECVE))),                       // fexecve
        519 => n.fds.push((0, one(CAP_PDKILL))),
        520 => n.fds.push((0, one(CAP_PDGETPID))),
        601 => n.fds.push((0, one(CAP_PDWAIT))),
        551 => n.fds.push((0, one(CAP_FSTAT))),                         // fstat
        554 => n.fds.push((0, one(CAP_READ))),                          // getdirentries
        556 => n.fds.push((0, one(CAP_FSTATFS))),
        560 => {
            // kevent(kq, changes, nchanges, events, nevents, timeout)
            let mut r = Rights::NONE;
            if a[2] != 0 {
                r.add(CAP_KQUEUE_CHANGE);
            }
            if a[4] != 0 {
                r.add(CAP_KQUEUE_EVENT);
            }
            n.fds.push((0, r))
        }
        569 => {
            // copy_file_range(infd, inoffp, outfd, outoffp, ...)
            n.fds.push((0, one(if a[1] != 0 { CAP_PREAD } else { CAP_READ })));
            n.fds.push((2, one(if a[3] != 0 { CAP_PWRITE } else { CAP_WRITE })));
        }
        594 => n.fds.push((0, one(CAP_INOTIFY_RM))),
        538 => n.fds.push((1, one(CAP_BIND))),                          // bindat(fd, s, addr, len)
        539 => n.fds.push((1, one(CAP_CONNECT))),                       // connectat
        _ => {}
    }
    // The lookups below a directory descriptor (the directory's rights with them)
    let at = |n: &mut Need, l: Lookup, r: Rights| {
        n.fds.push((l.dirfd, r));
        n.lookups.push(l);
    };
    match nr {
        489 => at(&mut n, lk(0, 1, Follow::Unless(3, AT_SYMLINK_NOFOLLOW), Some(3)), one(CAP_FSTATAT)), // faccessat
        490 => at(&mut n, lk(0, 1, Follow::Unless(3, AT_SYMLINK_NOFOLLOW), Some(3)), one(CAP_FCHMODAT)),
        491 => at(&mut n, lk(0, 1, Follow::Unless(4, AT_SYMLINK_NOFOLLOW), Some(4)), one(CAP_FCHOWNAT)),
        494 => at(&mut n, lk(0, 1, Follow::Always, None), one(CAP_FUTIMESAT)), // futimesat
        495 => {
            // linkat(fd1, path1, fd2, path2, flag): path1 followed only with AT_SYMLINK_FOLLOW
            at(&mut n, lk(0, 1, Follow::If(4, 0x400), Some(4)), one(CAP_LINKAT_SOURCE));
            at(&mut n, lk(2, 3, Follow::Never, None), one(CAP_LINKAT_TARGET));
        }
        496 => at(&mut n, lk(0, 1, Follow::Never, None), one(CAP_MKDIRAT)),
        497 => at(&mut n, lk(0, 1, Follow::Never, None), one(CAP_MKFIFOAT)),
        559 => at(&mut n, lk(0, 1, Follow::Never, None), one(CAP_MKNODAT)),
        499 => {
            // openat(fd, path, flags, mode)
            at(&mut n, lk(0, 1, Follow::Unless(2, O_NOFOLLOW), None), open_rights(a[2]));
        }
        500 => at(&mut n, lk(0, 1, Follow::Never, Some(6)), one(CAP_LOOKUP) /* readlinkat: CAP_LOOKUP, as FreeBSD's namei */),
        501 | 602 => {
            at(&mut n, lk(0, 1, Follow::Never, None), one(CAP_RENAMEAT_SOURCE));
            at(&mut n, lk(2, 3, Follow::Never, None), one(CAP_RENAMEAT_TARGET));
        }
        502 => at(&mut n, lk(1, 2, Follow::Never, None), one(CAP_SYMLINKAT)), // symlinkat(target, fd, path)
        503 | 568 => at(&mut n, lk(0, 1, Follow::Never, None), one(CAP_UNLINKAT)),
        540 => at(&mut n, lk(0, 1, Follow::Unless(3, AT_SYMLINK_NOFOLLOW), None), one(CAP_CHFLAGSAT)),
        547 => at(&mut n, lk(0, 1, Follow::Unless(3, AT_SYMLINK_NOFOLLOW), Some(3)), one(CAP_FUTIMESAT)), // utimensat
        552 => at(&mut n, lk(0, 1, Follow::Unless(3, AT_SYMLINK_NOFOLLOW), Some(3)), one(CAP_FSTATAT)),   // fstatat
        593 => at(&mut n, lk(1, 2, Follow::Always, None), one(CAP_LOOKUP)), // inotify_add_watch_at(fd, dfd, path, mask)
        _ => {}
    }
    if nr == 593 {
        n.fds.push((0, Rights::one(CAP_INOTIFY_ADD)));
    }
    n
}

/// Whether a lookup follows a final symbolic link, given the call's arguments.
pub fn follows(l: &Lookup, a: &[u64; 6]) -> bool {
    match l.follow {
        Follow::Always => true,
        Follow::Never => false,
        Follow::Unless(arg, bit) => a[arg] & bit == 0,
        Follow::If(arg, bit) => a[arg] & bit != 0,
    }
}

/// Whether a lookup is skipped: `AT_EMPTY_PATH` with an empty path is the descriptor itself
/// (`path_empty`: the path's first byte is NUL).
pub fn empty_path(l: &Lookup, a: &[u64; 6], path_empty: bool) -> bool {
    path_empty && l.empty_ok.is_some_and(|f| a[f] & AT_EMPTY_PATH != 0)
}

/// The extra capability-mode rules of the calls in [`CAP_ENABLED`] (beyond the `*at`
/// lookups): `Err(ECAPMODE)` when the call is refused. `own_pid` is the caller's PID as it
/// sees itself.
pub fn capmode_rule(nr: u64, a: &[u64; 6], own_pid: u64) -> Result<(), i64> {
    match nr {
        // kill: only the process itself
        37 if a[0] as i64 != own_pid as i64 => Err(ECAPMODE),
        // sendto with an address
        133 if a[4] != 0 => Err(ECAPMODE),
        // shm_open2: only anonymous objects (SHM_ANON is the pointer 1)
        571 if a[0] != 1 => Err(ECAPMODE),
        // __sysctl / __sysctlbyname: reads only
        202 if a[4] != 0 => Err(ECAPMODE),
        570 if a[4] != 0 => Err(ECAPMODE),
        // bindat / connectat: only below a directory descriptor
        538 | 539 if a[0] as i32 == AT_FDCWD => Err(ECAPMODE),
        // cpuset_setaffinity / setdomain: only the calling thread or process (-1 = self)
        488 | 562 if !(a[1] == 1 || a[1] == 2) || a[2] as i64 != -1 => Err(ECAPMODE),
        _ => Ok(()),
    }
}

/// The lexical part of a lookup below a directory (FreeBSD's strict-relative lookups): no
/// absolute path, no `..` above the start. `Err(ENOTCAPABLE)` when it escapes.
pub fn beneath_lexical(path: &[u8]) -> Result<(), i64> {
    if path.first() == Some(&b'/') {
        return Err(ENOTCAPABLE);
    }
    let mut depth: i64 = 0;
    for c in path.split(|&b| b == b'/') {
        match c {
            b"" | b"." => {}
            b".." => {
                depth -= 1;
                if depth < 0 {
                    return Err(ENOTCAPABLE);
                }
            }
            _ => depth += 1,
        }
    }
    Ok(())
}

/// The descriptor a path names when it reopens one of the caller's descriptors
/// (`/dev/fd/N`, `/proc/self/fd/N`, `/proc/thread-self/fd/N`, `/proc/<own pid>/fd/N`): the
/// reopened descriptor keeps that one's limits (review; FreeBSD's `dupfdopen` copies them).
pub fn reopened_fd(path: &[u8], own_pid: u64) -> Option<usize> {
    let p = core::str::from_utf8(path).ok()?;
    let rest = p.strip_prefix("/dev/fd/").or_else(|| {
        let r = p.strip_prefix("/proc/")?;
        let (who, r) = r.split_once('/')?;
        let mine = who == "self" || who == "thread-self" || who.parse::<u64>().ok() == Some(own_pid) || (who == "curproc");
        if mine { r.strip_prefix("fd/") } else { None }
    })?;
    let n = rest.trim_end_matches('/');
    if n.is_empty() || !n.bytes().all(|b| b.is_ascii_digit()) || n.len() > 9 {
        return None;
    }
    n.parse().ok()
}

/// Calls whose new descriptor takes the rights of a descriptor argument (FreeBSD:
/// `accept` copies the listening socket's caps, a strict-relative `openat` the directory's).
pub fn inherits_from(nr: u64) -> Option<usize> {
    match nr {
        30 | 541 => Some(0),
        499 => Some(0),
        _ => None,
    }
}
