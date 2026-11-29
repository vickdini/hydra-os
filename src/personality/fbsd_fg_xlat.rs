//! # FreeBSD POSIX shared memory: the pure rules (wave 13, Group FG)
//!
//! What `shm_open2`, `shm_unlink` and `shm_rename` check before anything is made, and the
//! table of named objects, written without kernel types so the host tests can run them
//! (`tests/host-w13-fg`). The kernel side is [`super::fbsd_fg`].
//!
//! FreeBSD's rules (`sys/kern/uipc_shm.c`, 15.1):
//! - `flags` may hold only `O_ACCMODE`, `O_CREAT`, `O_EXCL`, `O_TRUNC`, `O_CLOEXEC`, and
//!   the access mode is `O_RDONLY` or `O_RDWR` (`EINVAL` otherwise); `shmflags` only
//!   `SHM_ALLOW_SEALING`, `SHM_GROW_ON_WRITE`, `SHM_LARGEPAGE`.
//! - `SHM_ANON` (the path pointer 1) makes an object nobody can open by name; it must be
//!   `O_RDWR` (`EINVAL` for `O_RDONLY`). FreeBSD's `memfd_create` is the C library over
//!   `shm_open2(SHM_ANON, O_RDWR | ..., 0, shmflags, "memfd:NAME")`.
//! - A named object's path starts with `/` (`EINVAL`), is shorter than `MAXPATHLEN`
//!   (`ENAMETOOLONG`), and lives in a flat table, not in a file system.
//! - Opening an existing object checks its mode against the caller's effective ids (read,
//!   and write for `O_RDWR`; `EACCES`); `O_CREAT | O_EXCL` on an existing name is `EEXIST`;
//!   without `O_CREAT` a missing name is `ENOENT`. A new object takes `mode & ~umask`
//!   (permission bits only) and the caller's effective uid and gid.
//! - `O_TRUNC` with `O_RDWR` empties the object (`EPERM` if sealed against shrinking).
//! - An object made without `SHM_ALLOW_SEALING` starts sealed with `F_SEAL_SEAL` (no seal
//!   can be added).
//! - `shm_unlink` and `shm_rename` need read and write access to the object(s) they
//!   remove or replace. `shm_rename` flags: `SHM_RENAME_NOREPLACE` (`EEXIST` if the target
//!   exists), `SHM_RENAME_EXCHANGE` (swaps two names); both at once, or another bit,
//!   `EINVAL`. Renaming a name onto itself does nothing.
//!
//! `SHM_LARGEPAGE` objects need the `FIOSSHMLPGCNF` ioctl and superpages: refused with
//! `EINVAL` (no FreeBSD program in the graphics stack asks for them).

use alloc::collections::BTreeMap;
use alloc::vec::Vec;

/// `SHM_ANON`: the path pointer of an anonymous object.
pub const SHM_ANON: u64 = 1;
/// `shmflags`: seals may be added.
pub const SHM_ALLOW_SEALING: u64 = 0x1;
/// `shmflags`: writes past the end grow the object.
pub const SHM_GROW_ON_WRITE: u64 = 0x2;
/// `shmflags`: a superpage-backed object.
pub const SHM_LARGEPAGE: u64 = 0x4;
/// `shm_rename`: fail if the target exists.
pub const SHM_RENAME_NOREPLACE: u64 = 1;
/// `shm_rename`: swap the two names.
pub const SHM_RENAME_EXCHANGE: u64 = 2;

/// FreeBSD `open` flags (`sys/fcntl.h`).
/// `O_ACCMODE`.
pub const O_ACCMODE: u64 = 3;
/// `O_RDONLY`.
pub const O_RDONLY: u64 = 0;
/// `O_RDWR`.
pub const O_RDWR: u64 = 2;
/// `O_CREAT`.
pub const O_CREAT: u64 = 0x200;
/// `O_TRUNC`.
pub const O_TRUNC: u64 = 0x400;
/// `O_EXCL`.
pub const O_EXCL: u64 = 0x800;
/// `O_CLOEXEC`.
pub const O_CLOEXEC: u64 = 0x10_0000;

/// `F_SEAL_SEAL` (the same number on FreeBSD and Linux).
pub const F_SEAL_SEAL: u32 = 1;
/// `F_SEAL_SHRINK`.
pub const F_SEAL_SHRINK: u32 = 2;

/// At most this many named objects (`ENFILE` past it).
pub const MAX_NAMES: usize = 4096;
/// A new named object is refused (`ENOSPC`) while the named objects hold this many bytes.
pub const MAX_NAMED_BYTES: usize = 1 << 30;

/// `MAXPATHLEN`.
pub const MAXPATHLEN: usize = 1024;

const EPERM: i64 = -1;
const ENOENT: i64 = -2;
const EACCES: i64 = -13;
const EEXIST: i64 = -17;
const EINVAL: i64 = -22;
const ENFILE: i64 = -23;
const ENAMETOOLONG: i64 = -36;

/// A checked `shm_open2` request.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct OpenReq {
    /// `SHM_ANON`.
    pub anon: bool,
    /// Opened for writing (`O_RDWR`).
    pub write: bool,
    /// `O_CREAT`.
    pub create: bool,
    /// `O_EXCL` (with `O_CREAT`).
    pub excl: bool,
    /// `O_TRUNC` (with `O_RDWR`).
    pub trunc: bool,
    /// `O_CLOEXEC`.
    pub cloexec: bool,
    /// The seals a new object starts with (`F_SEAL_SEAL` without `SHM_ALLOW_SEALING`).
    pub seals: u32,
}

/// Checks `shm_open2`'s flags (`path_ptr` only for `SHM_ANON`).
pub fn check_open(path_ptr: u64, flags: u64, shmflags: u64) -> Result<OpenReq, i64> {
    // (both are C ints: the register's upper half is not the caller's)
    let (flags, shmflags) = (flags as u32 as u64, shmflags as u32 as u64);
    if flags & !(O_ACCMODE | O_CREAT | O_EXCL | O_TRUNC | O_CLOEXEC) != 0 {
        return Err(EINVAL);
    }
    let acc = flags & O_ACCMODE;
    if acc != O_RDONLY && acc != O_RDWR {
        return Err(EINVAL);
    }
    if shmflags & !(SHM_ALLOW_SEALING | SHM_GROW_ON_WRITE | SHM_LARGEPAGE) != 0 || shmflags & SHM_LARGEPAGE != 0 {
        return Err(EINVAL);
    }
    let anon = path_ptr == SHM_ANON;
    if anon && acc == O_RDONLY {
        return Err(EINVAL);
    }
    Ok(OpenReq {
        anon,
        write: acc == O_RDWR,
        create: anon || flags & O_CREAT != 0,
        excl: flags & O_EXCL != 0,
        trunc: flags & O_TRUNC != 0 && acc == O_RDWR,
        cloexec: flags & O_CLOEXEC != 0,
        seals: if shmflags & SHM_ALLOW_SEALING != 0 { 0 } else { F_SEAL_SEAL },
    })
}

/// Checks a named object's path as copied in (without its NUL).
pub fn check_path(p: &[u8]) -> Result<(), i64> {
    if p.len() >= MAXPATHLEN {
        return Err(ENAMETOOLONG);
    }
    if p.first() != Some(&b'/') {
        return Err(EINVAL);
    }
    Ok(())
}

/// The caller's effective ids (`euid` 0: every access).
#[derive(Clone, Copy, Debug)]
pub struct Who {
    /// Effective user id.
    pub euid: u32,
    /// Effective group id.
    pub egid: u32,
}

/// One named object.
#[derive(Clone, Debug)]
pub struct Entry<T> {
    /// The object.
    pub obj: T,
    /// Owner.
    pub uid: u32,
    /// Group.
    pub gid: u32,
    /// Permission bits (`0o777`).
    pub mode: u32,
}

/// Whether `who` may read (and write, `write`) an object owned by `uid`/`gid` with `mode`.
pub fn access(uid: u32, gid: u32, mode: u32, who: Who, write: bool) -> bool {
    if who.euid == 0 {
        return true;
    }
    let bits = if who.euid == uid {
        mode >> 6
    } else if who.egid == gid {
        mode >> 3
    } else {
        mode
    } & 7;
    bits & 4 != 0 && (!write || bits & 2 != 0)
}

/// The table of named objects.
pub struct Names<T> {
    map: BTreeMap<Vec<u8>, Entry<T>>,
}

impl<T: Clone> Names<T> {
    /// An empty table.
    pub const fn new() -> Self {
        Self { map: BTreeMap::new() }
    }

    /// Number of names.
    pub fn len(&self) -> usize {
        self.map.len()
    }

    /// Whether `path` names an object.
    pub fn contains(&self, path: &[u8]) -> bool {
        self.map.contains_key(path)
    }

    /// The named objects.
    pub fn objects(&self) -> impl Iterator<Item = &T> {
        self.map.values().map(|e| &e.obj)
    }

    /// Opens (or makes, with `make`) the object called `path` for request `r`: the object
    /// and whether it was made now. `mode` and `umask` give a new object's bits.
    pub fn open(&mut self, path: &[u8], r: &OpenReq, mode: u32, umask: u32, who: Who, make: impl FnOnce() -> T) -> Result<(T, bool), i64> {
        check_path(path)?;
        if let Some(e) = self.map.get(path) {
            if r.create && r.excl {
                return Err(EEXIST);
            }
            if !access(e.uid, e.gid, e.mode, who, r.write) {
                return Err(EACCES);
            }
            return Ok((e.obj.clone(), false));
        }
        if !r.create {
            return Err(ENOENT);
        }
        if self.map.len() >= MAX_NAMES {
            return Err(ENFILE);
        }
        let obj = make();
        let e = Entry { obj: obj.clone(), uid: who.euid, gid: who.egid, mode: mode & 0o777 & !umask };
        self.map.insert(path.to_vec(), e);
        Ok((obj, true))
    }

    /// Removes name `path` (`shm_unlink`); the object lives on while it is open or mapped.
    pub fn unlink(&mut self, path: &[u8], who: Who) -> Result<T, i64> {
        check_path(path)?;
        let e = self.map.get(path).ok_or(ENOENT)?;
        if !access(e.uid, e.gid, e.mode, who, true) {
            return Err(EACCES);
        }
        Ok(self.map.remove(path).map(|e| e.obj).unwrap())
    }

    /// `shm_rename(from, to, flags)`.
    pub fn rename(&mut self, from: &[u8], to: &[u8], flags: u64, who: Who) -> Result<(), i64> {
        let flags = flags as u32 as u64;
        if flags & !(SHM_RENAME_NOREPLACE | SHM_RENAME_EXCHANGE) != 0 || flags == SHM_RENAME_NOREPLACE | SHM_RENAME_EXCHANGE {
            return Err(EINVAL);
        }
        check_path(from)?;
        check_path(to)?;
        let src = self.map.get(from).ok_or(ENOENT)?;
        if !access(src.uid, src.gid, src.mode, who, true) {
            return Err(EACCES);
        }
        if from == to {
            return Ok(());
        }
        if let Some(dst) = self.map.get(to) {
            if flags & SHM_RENAME_NOREPLACE != 0 {
                return Err(EEXIST);
            }
            if !access(dst.uid, dst.gid, dst.mode, who, true) {
                return Err(EACCES);
            }
            if flags & SHM_RENAME_EXCHANGE != 0 {
                let a = self.map.remove(from).unwrap();
                let b = self.map.remove(to).unwrap();
                self.map.insert(to.to_vec(), a);
                self.map.insert(from.to_vec(), b);
                return Ok(());
            }
        }
        // (FreeBSD: exchanging with a name that does not exist is ENOENT)
        if flags & SHM_RENAME_EXCHANGE != 0 {
            return Err(ENOENT);
        }
        let a = self.map.remove(from).unwrap();
        self.map.insert(to.to_vec(), a);
        Ok(())
    }
}

/// `O_TRUNC` on an object with seals `seals`: allowed, or `EPERM` when sealed against
/// shrinking (a size-0 object is left alone either way).
pub fn trunc_allowed(seals: u32, size: usize) -> Result<bool, i64> {
    if size == 0 {
        return Ok(false);
    }
    if seals & F_SEAL_SHRINK != 0 {
        return Err(EPERM);
    }
    Ok(true)
}

/// The name a memory object shows (`/proc/PID/fd`, `/proc/PID/maps`): FreeBSD's `memfd:`
/// prefix kept, as Linux shows `memfd:NAME`; a named object its path; else `shm anon`.
pub fn shown_name(path: Option<&[u8]>, name: Option<&[u8]>) -> Vec<u8> {
    let mut v = Vec::new();
    match (path, name) {
        (Some(p), _) => v.extend_from_slice(p),
        (None, Some(n)) if !n.is_empty() => v.extend_from_slice(n.strip_prefix(b"memfd:").unwrap_or(n)),
        _ => v.extend_from_slice(b"shm anon"),
    }
    v.truncate(249);
    v
}

/// `__specialfd` types (`sys/specialfd.h`).
pub const SPECIALFD_EVENTFD: u64 = 1;
/// `__specialfd`: an inotify descriptor (FreeBSD 15).
pub const SPECIALFD_INOTIFY: u64 = 2;
/// FreeBSD `EFD_SEMAPHORE`.
pub const EFD_SEMAPHORE: u32 = 0x1;
/// FreeBSD `EFD_NONBLOCK` (= `O_NONBLOCK`).
pub const EFD_NONBLOCK: u32 = 0x4;
/// FreeBSD `EFD_CLOEXEC` (= `O_CLOEXEC`).
pub const EFD_CLOEXEC: u32 = 0x10_0000;

/// What a `__specialfd(type, req, len)` call becomes: the Linux call and its arguments
/// (`eventfd2(initval, flags)` or `inotify_init1(flags)`), from the request's bytes.
/// FreeBSD's `struct specialfd_eventfd { u_int initval; int flags; }` and
/// `struct specialfd_inotify { int flags; }`; `EINVAL` for a short request, an unknown type
/// or unknown flags (FreeBSD's checks).
pub fn specialfd(ty: u64, req: &[u8]) -> Result<(u64, [u64; 2]), i64> {
    let word = |o: usize| -> Option<u32> { req.get(o..o + 4).map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]])) };
    // Linux numbers: eventfd2 290, inotify_init1 294; EFD_/IN_ CLOEXEC 0x80000, NONBLOCK 0x800
    let lflags = |f: u32| -> u64 { (if f & EFD_CLOEXEC != 0 { 0x80000 } else { 0 }) | (if f & EFD_NONBLOCK != 0 { 0x800 } else { 0 }) };
    match ty as u32 as u64 {
        SPECIALFD_EVENTFD => {
            if req.len() != 8 {
                return Err(EINVAL);
            }
            let (init, f) = (word(0).ok_or(EINVAL)?, word(4).ok_or(EINVAL)?);
            if f & !(EFD_SEMAPHORE | EFD_NONBLOCK | EFD_CLOEXEC) != 0 {
                return Err(EINVAL);
            }
            Ok((290, [init as u64, lflags(f) | (f & EFD_SEMAPHORE) as u64]))
        }
        SPECIALFD_INOTIFY => {
            if req.len() != 4 {
                return Err(EINVAL);
            }
            let f = word(0).ok_or(EINVAL)?;
            if f & !(EFD_NONBLOCK | EFD_CLOEXEC) != 0 {
                return Err(EINVAL);
            }
            Ok((294, [lflags(f), 0]))
        }
        _ => Err(EINVAL),
    }
}
