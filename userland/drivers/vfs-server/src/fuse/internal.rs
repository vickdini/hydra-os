//! # Internal FUSE daemons (w27-c): the overlay file system
//!
//! A connection with an internal daemon has no `/dev/fuse` reader: its requests are answered
//! here, at once, as a daemon would answer them ([`Internal::answer`]), so everything the
//! FUSE client and the kernel do for FUSE mounts (the walk across the mount, open, read,
//! write, mmap, readdir, xattrs, `stat`'s device and inode numbers) works for it unchanged.
//! The one daemon is `mount -t overlay` ([`crate::overlay`]), over zfs-server's objects
//! ([`ZStore`]).

use alloc::collections::BTreeMap;
use alloc::vec::Vec;

use super::wire::*;
use crate::ctx::Node;
use crate::fs::fsproto::{SetAttr, FS_LINK, FS_MKDIR, FS_MKNOD, FS_READ, FS_REMOVEXATTR, FS_RENAME, FS_RMDIR, FS_SETATTR, FS_SETXATTR, FS_SYMLINK, FS_UNLINK, FS_WRITE};
use crate::overlay::{self, OAttr, Overlay, SetA, Store};
use crate::zfs;

const ENOSYS: i64 = -38;
const EINVAL: i64 = -22;
const EBADF: i64 = -9;
const EPERM: i64 = -1;
const EACCES: i64 = -13;
const S_ISVTX: u32 = 0o1000;
const S_ISGID: u32 = 0o2000;
const S_IFIFO: u32 = 0o010000;
const S_IFSOCK: u32 = 0o140000;

/// w27-c: the caller of a request (the FUSE header's uid and gid). The overlay acts with this
/// service's rights on the layers, so it checks the caller as the kernel would on a local file
/// system (owner, group, other bits; uid 0 passes all but exec of files without an x bit).
/// Weaker than Linux: only the header's gid counts (no supplementary groups), no ACLs.
#[derive(Clone, Copy)]
struct Caller {
    uid: u32,
    gid: u32,
}

impl Caller {
    fn may(&self, a: &OAttr, want: u32) -> bool {
        if self.uid == 0 {
            return want & 1 == 0 || a.is_dir() || a.mode & 0o111 != 0;
        }
        let bits = if self.uid == a.uid {
            a.mode >> 6
        } else if self.gid == a.gid {
            a.mode >> 3
        } else {
            a.mode
        };
        bits & want & 7 == want
    }

    fn need(&self, a: &OAttr, want: u32) -> Result<(), i64> {
        if self.may(a, want) { Ok(()) } else { Err(EACCES) }
    }

    fn owns(&self, a: &OAttr) -> bool {
        self.uid == 0 || self.uid == a.uid
    }

    /// May remove entry `victim` from directory `dir` (write and search, the sticky bit).
    fn may_remove(&self, dir: &OAttr, victim: &OAttr) -> Result<(), i64> {
        self.need(dir, 3)?;
        if dir.mode & S_ISVTX != 0 && self.uid != 0 && self.uid != dir.uid && self.uid != victim.uid {
            return Err(EPERM);
        }
        Ok(())
    }

    /// Owner of a new entry in `dir`: the caller, the group of a set-group-ID directory.
    fn new_owner(&self, dir: &OAttr) -> (u32, u32) {
        (self.uid, if dir.mode & S_ISGID != 0 { dir.gid } else { self.gid })
    }
}

fn attr(ov: &Overlay, n: u64) -> Result<OAttr, i64> {
    ov.getattr(&mut ZStore, n)
}

/// Whether the caller may read (`set` false) or change extended attribute `name` of `a`.
fn xattr_ok(c: &Caller, a: &OAttr, name: &[u8], set: bool) -> Result<(), i64> {
    if name.starts_with(b"trusted.") || (set && name.starts_with(b"security.")) {
        return if c.uid == 0 { Ok(()) } else { Err(EPERM) };
    }
    if !set {
        return c.need(a, 4);
    }
    // (review 1, O4: ACLs and the other system.* attributes: the owner only, as Linux)
    if name.starts_with(b"system.") {
        return if c.owns(a) { Ok(()) } else { Err(EPERM) };
    }
    if name.starts_with(b"user.") && a.mode & S_IFMT != S_IFREG && !a.is_dir() {
        return Err(EPERM);
    }
    if !c.owns(a) && !c.may(a, 2) {
        return Err(EACCES);
    }
    Ok(())
}

/// The pool's objects, for the overlay (with the caches told of every change).
pub struct ZStore;

fn changed(dir: u64, gone: Option<u64>) {
    use crate::proto::{LX_FHC_ATTR, LX_FHC_GONE, LX_FHC_NAMES, LX_FH_CHANGED};
    let d = Node::new(0, dir);
    crate::cache::forget_dir(d);
    crate::cache::forget_attr(d);
    if let Some(ino) = gone {
        crate::cache::CACHE.forget_object(ino);
    }
    let size = 0u64;
    // (the directory's names: the kernel's path cache may hold the name as missing; and the
    // object that went)
    // (one object's attributes, not all of them: every overlay write comes here)
    let _ = hydra_rt::sys::lx_obj(LX_FH_CHANGED, dir, LX_FHC_NAMES | LX_FHC_ATTR, &size as *const u64 as u64);
    if let Some(ino) = gone {
        let _ = hydra_rt::sys::lx_obj(LX_FH_CHANGED, ino, LX_FHC_GONE, &size as *const u64 as u64);
    }
}

fn attr_changed(ino: u64) {
    crate::cache::forget_attr(Node::new(0, ino));
    let size = 0u64;
    let _ = hydra_rt::sys::lx_obj(crate::proto::LX_FH_CHANGED, ino, crate::proto::LX_FHC_ATTR, &size as *const u64 as u64);
}

impl Store for ZStore {
    fn lookup(&mut self, dir: u64, name: &[u8]) -> Result<u64, i64> {
        zfs::lookup(dir, name)
    }
    fn getattr(&mut self, ino: u64) -> Result<OAttr, i64> {
        let a = zfs::getattr(ino)?;
        Ok(OAttr { ino: a.ino, mode: a.mode, nlink: a.nlink, uid: a.uid, gid: a.gid, rdev: a.rdev, size: a.size, blocks: a.blocks, atime: a.atime, mtime: a.mtime, ctime: a.ctime })
    }
    fn readdir(&mut self, dir: u64) -> Result<Vec<(Vec<u8>, u64, u32)>, i64> {
        let mut out = Vec::new();
        let mut cookie = 0;
        loop {
            let part = zfs::readdir(dir, cookie, 256)?;
            if part.is_empty() {
                break;
            }
            for e in &part {
                if e.name != b"." && e.name != b".." {
                    out.push((e.name.clone(), e.ino, e.dtype as u32));
                }
            }
            let next = part.last().map_or(0, |e| e.next_cookie);
            if next == 0 || next == cookie || out.len() > 1_000_000 {
                break;
            }
            cookie = next;
        }
        Ok(out)
    }
    fn readlink(&mut self, ino: u64) -> Result<Vec<u8>, i64> {
        zfs::readlink(ino)
    }
    fn read(&mut self, ino: u64, off: u64, len: usize) -> Result<Vec<u8>, i64> {
        let r = zfs::request(FS_READ, |w| {
            w.u64(ino);
            w.u64(off);
            w.u64(len as u64);
        })?;
        let k = (r.value as usize).min(r.data.len()).min(len);
        Ok(r.data[..k].to_vec())
    }
    fn write(&mut self, ino: u64, off: u64, data: &[u8]) -> Result<usize, i64> {
        // w30-n review 1: EAGAIN = the pool is held by a sleep with its dirty data at the
        // cap: asked again until the release (zfs-server ends a hold within 190 s)
        let mut waited = 0;
        let r = loop {
            match zfs::request(FS_WRITE, |w| {
                w.u64(ino);
                w.u64(off);
                w.bytes(data);
                w.u64(0);
            }) {
                Err(-11) if waited < 190_000 => {
                    hydra_rt::sys::sleep_ms(20);
                    waited += 20;
                }
                r => break r?,
            }
        };
        attr_changed(ino);
        Ok(r.value as usize)
    }
    fn mknod(&mut self, dir: u64, name: &[u8], mode: u32, rdev: u64, uid: u32, gid: u32) -> Result<u64, i64> {
        let r = zfs::request(FS_MKNOD, |w| {
            w.u64(dir);
            w.bytes(name);
            w.u64(mode as u64);
            w.u64(rdev);
            w.u64(uid as u64);
            w.u64(gid as u64);
        });
        changed(dir, None);
        r.map(|r| r.value)
    }
    fn mkdir(&mut self, dir: u64, name: &[u8], mode: u32, uid: u32, gid: u32) -> Result<u64, i64> {
        let r = zfs::request(FS_MKDIR, |w| {
            w.u64(dir);
            w.bytes(name);
            w.u64(mode as u64);
            w.u64(uid as u64);
            w.u64(gid as u64);
        });
        changed(dir, None);
        r.map(|r| r.value)
    }
    fn symlink(&mut self, dir: u64, name: &[u8], target: &[u8], uid: u32, gid: u32) -> Result<u64, i64> {
        let r = zfs::request(FS_SYMLINK, |w| {
            w.u64(dir);
            w.bytes(name);
            w.bytes(target);
            w.u64(uid as u64);
            w.u64(gid as u64);
        });
        changed(dir, None);
        r.map(|r| r.value)
    }
    fn link(&mut self, ino: u64, dir: u64, name: &[u8]) -> Result<(), i64> {
        let r = zfs::request(FS_LINK, |w| {
            w.u64(ino);
            w.u64(dir);
            w.bytes(name);
        });
        changed(dir, None);
        attr_changed(ino);
        r.map(|_| ())
    }
    fn unlink(&mut self, dir: u64, name: &[u8]) -> Result<(), i64> {
        let gone = zfs::lookup(dir, name).ok();
        let r = zfs::request(FS_UNLINK, |w| {
            w.u64(dir);
            w.bytes(name);
        });
        changed(dir, gone);
        r.map(|_| ())
    }
    fn rmdir(&mut self, dir: u64, name: &[u8]) -> Result<(), i64> {
        let gone = zfs::lookup(dir, name).ok();
        let r = zfs::request(FS_RMDIR, |w| {
            w.u64(dir);
            w.bytes(name);
        });
        changed(dir, gone);
        r.map(|_| ())
    }
    fn rename(&mut self, sdir: u64, sname: &[u8], ddir: u64, dname: &[u8]) -> Result<(), i64> {
        let replaced = zfs::lookup(ddir, dname).ok();
        let r = zfs::request(FS_RENAME, |w| {
            w.u64(sdir);
            w.bytes(sname);
            w.u64(ddir);
            w.bytes(dname);
        });
        changed(sdir, None);
        changed(ddir, replaced);
        r.map(|_| ())
    }
    fn setattr(&mut self, ino: u64, s: &SetA) -> Result<(), i64> {
        let set = SetAttr { mode: s.mode, uid: s.uid, gid: s.gid, size: s.size, atime: s.atime, mtime: s.mtime, kill_suid: false };
        let r = zfs::request(FS_SETATTR, |w| {
            w.u64(ino);
            w.setattr(&set);
        });
        attr_changed(ino);
        r.map(|_| ())
    }
    fn getxattr(&mut self, ino: u64, name: &[u8]) -> Result<Vec<u8>, i64> {
        zfs::getxattr(ino, name)
    }
    fn listxattr(&mut self, ino: u64) -> Result<Vec<Vec<u8>>, i64> {
        Ok(zfs::listxattr(ino)?.split(|&b| b == 0).filter(|n| !n.is_empty()).map(|n| n.to_vec()).collect())
    }
    fn setxattr(&mut self, ino: u64, name: &[u8], value: &[u8], flags: u32) -> Result<(), i64> {
        let r = zfs::request(FS_SETXATTR, |w| {
            w.u64(ino);
            w.bytes(name);
            w.bytes(value);
            w.u64(flags as u64);
        });
        attr_changed(ino);
        r.map(|_| ())
    }
    fn removexattr(&mut self, ino: u64, name: &[u8]) -> Result<(), i64> {
        let r = zfs::request(FS_REMOVEXATTR, |w| {
            w.u64(ino);
            w.bytes(name);
        });
        attr_changed(ino);
        r.map(|_| ())
    }
}

/// An open handle: the real object, and a directory's merged entries.
struct Open {
    real: u64,
    node: u64,
    entries: Option<Vec<overlay::OEntry>>,
    /// w27-c review 1 (O3): its writes already dropped the file's set-ID bits
    killed: bool,
}

/// An internal daemon: an overlay and its handles.
pub struct Internal {
    ov: Overlay,
    open: BTreeMap<u64, Open>,
    next_fh: u64,
}

/// `fuse_attr` of `a`.
fn fattr(a: &OAttr) -> Vec<u8> {
    let mut v = Vec::with_capacity(ATTR);
    for x in [a.ino, a.size, a.blocks, a.atime.0 as u64, a.mtime.0 as u64, a.ctime.0 as u64] {
        v.extend_from_slice(&x.to_le_bytes());
    }
    for x in [a.atime.1, a.mtime.1, a.ctime.1, a.mode, a.nlink, a.uid, a.gid, new_encode_dev(a.rdev) as u32, 4096, 0] {
        v.extend_from_slice(&x.to_le_bytes());
    }
    v
}

/// `fuse_entry_out` (nothing kept valid: the layers may change under the mount).
fn entry_out(node: u64, a: &OAttr) -> Vec<u8> {
    let mut v = le(&[node, 0, 0, 0, 0, 0], &[8, 8, 8, 8, 4, 4]);
    v.extend_from_slice(&fattr(a));
    v
}

/// `fuse_attr_out`.
fn attr_out(a: &OAttr) -> Vec<u8> {
    let mut v = le(&[0, 0, 0], &[8, 4, 4]);
    v.extend_from_slice(&fattr(a));
    v
}

/// The NUL-terminated name at the start of `b`, and what follows it.
fn name_in(b: &[u8]) -> Result<(&[u8], &[u8]), i64> {
    let i = b.iter().position(|&x| x == 0).ok_or(EINVAL)?;
    Ok((&b[..i], &b[i + 1..]))
}

/// w27-c review 1 (O10): an entry name a request may carry: not empty, `.` or `..`, no `/`,
/// at most 255 bytes (the client resolves `.` and `..` itself).
fn name_ok(n: &[u8]) -> Result<(), i64> {
    if n.is_empty() || n == b"." || n == b".." || n.contains(&b'/') || n.len() > 255 {
        return Err(EINVAL);
    }
    Ok(())
}

/// A reply: header and body (`err` < 0: no body).
fn reply(unique: u64, r: Result<Vec<u8>, i64>) -> Vec<u8> {
    let (err, body) = match r {
        Ok(b) => (0i32, b),
        Err(e) => (e as i32, Vec::new()),
    };
    let mut m = Vec::with_capacity(OUT_HEADER + body.len());
    m.extend_from_slice(&((OUT_HEADER + body.len()) as u32).to_le_bytes());
    m.extend_from_slice(&err.to_le_bytes());
    m.extend_from_slice(&unique.to_le_bytes());
    m.extend_from_slice(&body);
    m
}

impl Internal {
    /// An overlay of `lowers` (top first) under `upper` with work directory `work`.
    pub fn overlay(upper: Option<u64>, work: Option<u64>, lowers: &[u64]) -> Result<Self, i64> {
        let work = match work {
            Some(w) => Some(overlay::work_dir(&mut ZStore, w)?),
            None => None,
        };
        Ok(Internal { ov: Overlay::new(upper, work, lowers)?, open: BTreeMap::new(), next_fh: 1 })
    }

    /// The reply to request `m` (`None`: a request without one).
    pub fn answer(&mut self, m: &[u8]) -> Option<Vec<u8>> {
        if m.len() < IN_HEADER {
            return None;
        }
        let opcode = u32_at(m, 4);
        let unique = u64_at(m, 8);
        let node = u64_at(m, 16);
        let args = &m[IN_HEADER..];
        // (FORGET: the client never sends it, its node table keeps every node it looked up;
        // a removed node goes here with its last open handle, `Overlay::closed`)
        if opcode == INTERRUPT || opcode == 2 {
            return None; // (INTERRUPT, FORGET)
        }
        let who = Caller { uid: u32_at(m, 24), gid: u32_at(m, 28) };
        Some(reply(unique, self.run(opcode, node, args, who)))
    }

    fn fh(&mut self, real: u64, node: u64, entries: Option<Vec<overlay::OEntry>>) -> u64 {
        let fh = self.next_fh;
        self.next_fh += 1;
        self.open.insert(fh, Open { real, node, entries, killed: false });
        self.ov.opened(node);
        fh
    }

    fn run(&mut self, opcode: u32, node: u64, a: &[u8], who: Caller) -> Result<Vec<u8>, i64> {
        // (review 1, O10: the names a request carries)
        match opcode {
            LOOKUP | MKNOD | MKDIR | CREATE | UNLINK | RMDIR => {
                let off = match opcode {
                    MKNOD | CREATE => 16,
                    MKDIR => 8,
                    _ => 0,
                };
                name_ok(name_in(a.get(off..).ok_or(EINVAL)?)?.0)?;
            }
            SYMLINK => name_ok(name_in(a)?.0)?,
            LINK => name_ok(name_in(a.get(8..).ok_or(EINVAL)?)?.0)?,
            RENAME | RENAME2 => {
                let off = if opcode == RENAME { 8 } else { 16 };
                let (old, rest) = name_in(a.get(off..).ok_or(EINVAL)?)?;
                name_ok(old)?;
                name_ok(name_in(rest)?.0)?;
            }
            _ => {}
        }
        // (the caller's rights first: lookups need search on the directory, changes of
        // entries write and search on it, opens the bits of their mode)
        match opcode {
            LOOKUP => who.need(&attr(&self.ov, node)?, 1)?,
            SYMLINK | MKNOD | MKDIR | CREATE => who.need(&attr(&self.ov, node)?, 3)?,
            LINK if a.len() >= 8 => {
                who.need(&attr(&self.ov, node)?, 3)?;
                // (review 1, O11: fs.protected_hardlinks = 1: the owner, or a regular file
                // without set-ID bits that the caller may read and write)
                let src = attr(&self.ov, u64_at(a, 0))?;
                let setid = src.mode & 0o4000 != 0 || src.mode & 0o2010 == 0o2010;
                if !who.owns(&src) && (src.mode & S_IFMT != S_IFREG || setid || !who.may(&src, 6)) {
                    return Err(EPERM);
                }
            }
            UNLINK | RMDIR => {
                let (name, _) = name_in(a)?;
                let dir = attr(&self.ov, node)?;
                let victim = self.ov.lookup(&mut ZStore, node, name)?.1;
                who.may_remove(&dir, &victim)?;
            }
            RENAME | RENAME2 if a.len() >= 16 || (opcode == RENAME && a.len() >= 8) => {
                let newdir = u64_at(a, 0);
                let (old, rest) = name_in(&a[if opcode == RENAME { 8 } else { 16 }..])?;
                let (new, _) = name_in(rest)?;
                let victim = self.ov.lookup(&mut ZStore, node, old)?.1;
                who.may_remove(&attr(&self.ov, node)?, &victim)?;
                let to = attr(&self.ov, newdir)?;
                match self.ov.lookup(&mut ZStore, newdir, new) {
                    Ok((_, there)) => who.may_remove(&to, &there)?,
                    Err(_) => who.need(&to, 3)?,
                }
            }
            OPEN | OPENDIR => {
                let flags = if a.len() >= 4 { u32_at(a, 0) } else { 0 };
                let want = match flags & 3 {
                    0 => 4,
                    1 => 2,
                    _ => 6,
                } | if flags & 0o1000 != 0 { 2 } else { 0 };
                who.need(&attr(&self.ov, node)?, if opcode == OPENDIR { 4 } else { want })?;
            }
            SETATTR if a.len() >= 88 => {
                let valid = u32_at(a, 0);
                let cur = attr(&self.ov, node)?;
                if valid & 1 != 0 && !who.owns(&cur) {
                    return Err(EPERM);
                }
                if valid & 2 != 0 && who.uid != 0 && u32_at(a, 76) != cur.uid {
                    return Err(EPERM);
                }
                if valid & 4 != 0 && who.uid != 0 && (who.uid != cur.uid || u32_at(a, 80) != who.gid) {
                    return Err(EPERM);
                }
                // (review 1, O12: the client checked the path's or descriptor's write access;
                // the owner of a 0444 file it opened for writing may truncate it here)
                if valid & 8 != 0 && !who.owns(&cur) {
                    who.need(&cur, 2)?;
                }
                if valid & (16 | 32) != 0 && !who.owns(&cur) && !who.may(&cur, 2) {
                    return Err(EPERM);
                }
            }
            GETXATTR if a.len() >= 8 => xattr_ok(&who, &attr(&self.ov, node)?, name_in(&a[8..])?.0, false)?,
            SETXATTR if a.len() >= 8 => xattr_ok(&who, &attr(&self.ov, node)?, name_in(&a[8..])?.0, true)?,
            REMOVEXATTR => xattr_ok(&who, &attr(&self.ov, node)?, name_in(a)?.0, true)?,
            _ => {}
        }
        let s = &mut ZStore;
        let ov = &mut self.ov;
        match opcode {
            INIT => Ok(le(&[7, MINOR as u64, 128 * 1024, 0, 0, 0, 128 * 1024], &[4, 4, 4, 4, 2, 2, 4])),
            LOOKUP => {
                let (name, _) = name_in(a)?;
                let (n, attr) = ov.lookup(s, node, name)?;
                Ok(entry_out(n, &attr))
            }
            GETATTR => Ok(attr_out(&ov.getattr(s, node)?)),
            SETATTR => {
                if a.len() < 88 {
                    return Err(EINVAL);
                }
                let valid = u32_at(a, 0);
                let set = SetA {
                    mode: (valid & 1 != 0).then(|| u32_at(a, 68) & 0o7777),
                    uid: (valid & 2 != 0).then(|| u32_at(a, 76)),
                    gid: (valid & 4 != 0).then(|| u32_at(a, 80)),
                    size: (valid & 8 != 0).then(|| u64_at(a, 16)),
                    atime: (valid & 16 != 0).then(|| (u64_at(a, 32) as i64, u32_at(a, 56))),
                    mtime: (valid & 32 != 0).then(|| (u64_at(a, 40) as i64, u32_at(a, 60))),
                };
                Ok(attr_out(&ov.setattr(s, node, &set)?))
            }
            READLINK => ov.readlink(s, node),
            SYMLINK => {
                let (name, rest) = name_in(a)?;
                let (target, _) = name_in(rest)?;
                let (u, g) = who.new_owner(&ov.getattr(s, node)?);
                let (n, attr) = ov.make(s, node, name, false, &mut |s, pu| s.symlink(pu, name, target, u, g))?;
                Ok(entry_out(n, &attr))
            }
            MKNOD => {
                if a.len() < 16 {
                    return Err(EINVAL);
                }
                let (mode, rdev, umask) = (u32_at(a, 0), u32_at(a, 4) as u64, u32_at(a, 8));
                let mode = mode & !(umask & 0o777);
                // (devices need uid 0; fifos, sockets and files anyone with write on the dir)
                if !matches!(mode & S_IFMT, S_IFREG | S_IFIFO | S_IFSOCK | 0) && who.uid != 0 {
                    return Err(EPERM);
                }
                let (name, _) = name_in(&a[16..])?;
                let (u, g) = who.new_owner(&ov.getattr(s, node)?);
                let (n, attr) = ov.make(s, node, name, false, &mut |s, pu| s.mknod(pu, name, mode, rdev, u, g))?;
                Ok(entry_out(n, &attr))
            }
            MKDIR => {
                if a.len() < 8 {
                    return Err(EINVAL);
                }
                let parent = ov.getattr(s, node)?;
                // (a set-group-ID directory's subdirectories are set-group-ID too)
                let mode = u32_at(a, 0) & 0o7777 & !(u32_at(a, 4) & 0o777) | parent.mode & S_ISGID;
                let (name, _) = name_in(&a[8..])?;
                let (u, g) = who.new_owner(&parent);
                let (n, attr) = ov.make(s, node, name, true, &mut |s, pu| s.mkdir(pu, name, mode, u, g))?;
                Ok(entry_out(n, &attr))
            }
            CREATE => {
                if a.len() < 16 {
                    return Err(EINVAL);
                }
                let mode = u32_at(a, 4) & !(u32_at(a, 8) & 0o777);
                let (name, _) = name_in(&a[16..])?;
                let (u, g) = who.new_owner(&ov.getattr(s, node)?);
                let (n, attr) = ov.make(s, node, name, false, &mut |s, pu| s.mknod(pu, name, S_IFREG | (mode & 0o7777), 0, u, g))?;
                let real = ov.node(n)?.top();
                let fh = self.fh(real, n, None);
                let mut v = entry_out(n, &attr);
                v.extend_from_slice(&le(&[fh, 0, 0], &[8, 4, 4]));
                Ok(v)
            }
            UNLINK => ov.unlink(s, node, name_in(a)?.0).map(|_| Vec::new()),
            RMDIR => ov.rmdir(s, node, name_in(a)?.0).map(|_| Vec::new()),
            RENAME => {
                if a.len() < 8 {
                    return Err(EINVAL);
                }
                let newdir = u64_at(a, 0);
                let (old, rest) = name_in(&a[8..])?;
                let (new, _) = name_in(rest)?;
                ov.rename(s, node, old, newdir, new).map(|_| Vec::new())
            }
            // (review 1, O14: RENAME_NOREPLACE; EXCHANGE and WHITEOUT EINVAL)
            RENAME2 => {
                if a.len() < 16 {
                    return Err(EINVAL);
                }
                let (newdir, flags) = (u64_at(a, 0), u32_at(a, 8));
                let (old, rest) = name_in(&a[16..])?;
                let (new, _) = name_in(rest)?;
                ov.rename2(s, node, old, newdir, new, flags).map(|_| Vec::new())
            }
            LINK => {
                if a.len() < 8 {
                    return Err(EINVAL);
                }
                let old = u64_at(a, 0);
                let (name, _) = name_in(&a[8..])?;
                let (n, attr) = ov.link(s, old, node, name)?;
                Ok(entry_out(n, &attr))
            }
            OPEN => {
                let flags = if a.len() >= 4 { u32_at(a, 0) } else { 0 };
                let write = flags & 3 != 0;
                let trunc = flags & 0o1000 != 0;
                let real = ov.open(s, node, write, trunc)?;
                let fh = self.fh(real, node, None);
                Ok(le(&[fh, 0, 0], &[8, 4, 4]))
            }
            OPENDIR => {
                let entries = ov.readdir(s, node)?;
                let real = ov.node(node)?.top();
                let fh = self.fh(real, node, Some(entries));
                Ok(le(&[fh, 0, 0], &[8, 4, 4]))
            }
            READ => {
                if a.len() < 20 {
                    return Err(EINVAL);
                }
                let (fh, off, size) = (u64_at(a, 0), u64_at(a, 8), u32_at(a, 16) as usize);
                let real = self.open.get(&fh).ok_or(EBADF)?.real;
                // (review 1, O5: the whole size asked (the client reads up to 128 KiB; a short
                // reply reads as the end of the file), in pieces a zfs-server request carries)
                let size = size.min(1 << 20);
                let mut out = Vec::new();
                while out.len() < size {
                    let part = s.read(real, off + out.len() as u64, (size - out.len()).min(64 * 1024))?;
                    if part.is_empty() {
                        break;
                    }
                    out.extend_from_slice(&part);
                }
                Ok(out)
            }
            WRITE => {
                if a.len() < 40 {
                    return Err(EINVAL);
                }
                let (fh, off, size) = (u64_at(a, 0), u64_at(a, 8), u32_at(a, 16) as usize);
                let data = a.get(40..40 + size).ok_or(EINVAL)?;
                let o = self.open.get_mut(&fh).ok_or(EBADF)?;
                // (a handle opened for reading of a lower file: a write copies it up now)
                let n = o.node;
                let real = ov.open(s, n, true, false)?;
                o.real = real;
                // (review 1, O3: a write by a caller without CAP_FSETID drops set-user-ID, and
                // set-group-ID with group execute, as Linux's file_remove_privs; once a handle)
                if !o.killed && who.uid != 0 {
                    o.killed = true;
                    let m = s.getattr(real)?.mode;
                    if m & 0o4000 != 0 || m & 0o2010 == 0o2010 {
                        let keep = m & 0o7777 & !0o4000 & if m & 0o010 != 0 { !0o2000 } else { 0o7777 };
                        s.setattr(real, &SetA { mode: Some(keep), ..SetA::default() })?;
                    }
                }
                let mut done = 0;
                while done < data.len() {
                    let part = &data[done..(done + 64 * 1024).min(data.len())];
                    let w = s.write(real, off + done as u64, part)?;
                    if w == 0 {
                        break;
                    }
                    done += w;
                }
                Ok(le(&[done as u64, 0], &[4, 4]))
            }
            READDIR => {
                if a.len() < 20 {
                    return Err(EINVAL);
                }
                let (fh, off, size) = (u64_at(a, 0), u64_at(a, 8) as usize, u32_at(a, 16) as usize);
                let o = self.open.get(&fh).ok_or(EBADF)?;
                let entries = o.entries.as_ref().ok_or(EBADF)?;
                let me = ov.getattr(s, o.node).map_or(0, |a| a.ino);
                let mut out = Vec::new();
                // (`.` and `..` first: offsets 1 and 2; then the merged entries)
                let total = entries.len() + 2;
                for i in off..total {
                    let (name, t, ino): (&[u8], u32, u64) = match i {
                        0 => (b".", overlay::DT_DIR, me),
                        1 => (b"..", overlay::DT_DIR, 1),
                        _ => {
                            let e = &entries[i - 2];
                            (&e.0, e.1, e.2)
                        }
                    };
                    let rec = (24 + name.len() + 7) & !7;
                    if out.len() + rec > size {
                        // (review 1, O13: not even one entry fits: EINVAL, not the end)
                        if out.is_empty() {
                            return Err(EINVAL);
                        }
                        break;
                    }
                    out.extend_from_slice(&le(&[ino, (i + 1) as u64, name.len() as u64, t as u64], &[8, 8, 4, 4]));
                    out.extend_from_slice(name);
                    out.resize(out.len() + (rec - 24 - name.len()), 0);
                }
                Ok(out)
            }
            RELEASE | RELEASEDIR => {
                if a.len() >= 8 {
                    if let Some(o) = self.open.remove(&u64_at(a, 0)) {
                        self.ov.closed(&mut ZStore, o.node);
                    }
                }
                Ok(Vec::new())
            }
            FLUSH => Ok(Vec::new()),
            STATFS => {
                let (blocks, free, used) = zfs::statfs()?;
                let mut v = le(&[blocks, free, free, used + 1_000_000, 1_000_000], &[8, 8, 8, 8, 8]);
                v.extend_from_slice(&le(&[4096, 255, 4096, 0], &[4, 4, 4, 4]));
                v.resize(80, 0);
                Ok(v)
            }
            GETXATTR | LISTXATTR => {
                if a.len() < 8 {
                    return Err(EINVAL);
                }
                let size = u32_at(a, 0) as usize;
                let value = if opcode == GETXATTR {
                    ov.getxattr(s, node, name_in(&a[8..])?.0)?
                } else {
                    let mut v = Vec::new();
                    for n in ov.listxattr(s, node)? {
                        if who.uid != 0 && n.starts_with(b"trusted.") {
                            continue;
                        }
                        v.extend_from_slice(&n);
                        v.push(0);
                    }
                    v
                };
                if size == 0 {
                    return Ok(le(&[value.len() as u64, 0], &[4, 4]));
                }
                if value.len() > size {
                    return Err(-34); // ERANGE
                }
                Ok(value)
            }
            SETXATTR => {
                if a.len() < 8 {
                    return Err(EINVAL);
                }
                let (size, flags) = (u32_at(a, 0) as usize, u32_at(a, 4));
                let (name, rest) = name_in(&a[8..])?;
                let value = rest.get(..size).ok_or(EINVAL)?;
                ov.set_xattr(s, node, name, Some((value, flags))).map(|_| Vec::new())
            }
            REMOVEXATTR => ov.set_xattr(s, node, name_in(a)?.0, None).map(|_| Vec::new()),
            _ => Err(ENOSYS),
        }
    }
}
