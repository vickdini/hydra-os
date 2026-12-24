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

/// The pool's objects, for the overlay (with the caches told of every change).
pub struct ZStore;

fn changed(dir: u64, gone: Option<u64>) {
    use crate::proto::{LX_FHC_ALL_ATTRS, LX_FHC_GONE, LX_FHC_NAMES, LX_FH_CHANGED};
    let d = Node::new(0, dir);
    crate::cache::forget_dir(d);
    crate::cache::forget_attr(d);
    if let Some(ino) = gone {
        crate::cache::CACHE.forget_object(ino);
    }
    let size = 0u64;
    let what = LX_FHC_NAMES | LX_FHC_ALL_ATTRS | if gone.is_some() { LX_FHC_GONE } else { 0 };
    let _ = hydra_rt::sys::lx_obj(LX_FH_CHANGED, gone.unwrap_or(0), what, &size as *const u64 as u64);
}

fn attr_changed(ino: u64) {
    crate::cache::forget_attr(Node::new(0, ino));
    let size = 0u64;
    let _ = hydra_rt::sys::lx_obj(crate::proto::LX_FH_CHANGED, ino, crate::proto::LX_FHC_ALL_ATTRS, &size as *const u64 as u64);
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
        let r = zfs::request(FS_WRITE, |w| {
            w.u64(ino);
            w.u64(off);
            w.bytes(data);
            w.u64(0);
        })?;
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
        if opcode == INTERRUPT || opcode == 2 {
            return None; // (INTERRUPT, FORGET)
        }
        Some(reply(unique, self.run(opcode, node, args)))
    }

    fn fh(&mut self, real: u64, node: u64, entries: Option<Vec<overlay::OEntry>>) -> u64 {
        let fh = self.next_fh;
        self.next_fh += 1;
        self.open.insert(fh, Open { real, node, entries });
        fh
    }

    fn run(&mut self, opcode: u32, node: u64, a: &[u8]) -> Result<Vec<u8>, i64> {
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
                let (n, attr) = ov.make(s, node, name, false, &mut |s, pu| s.symlink(pu, name, target, 0, 0))?;
                Ok(entry_out(n, &attr))
            }
            MKNOD => {
                if a.len() < 16 {
                    return Err(EINVAL);
                }
                let (mode, rdev) = (u32_at(a, 0), u32_at(a, 4) as u64);
                let (name, _) = name_in(&a[16..])?;
                let (n, attr) = ov.make(s, node, name, false, &mut |s, pu| s.mknod(pu, name, mode, rdev, 0, 0))?;
                Ok(entry_out(n, &attr))
            }
            MKDIR => {
                if a.len() < 8 {
                    return Err(EINVAL);
                }
                let mode = u32_at(a, 0) & 0o7777;
                let (name, _) = name_in(&a[8..])?;
                let (n, attr) = ov.make(s, node, name, true, &mut |s, pu| s.mkdir(pu, name, mode, 0, 0))?;
                Ok(entry_out(n, &attr))
            }
            CREATE => {
                if a.len() < 16 {
                    return Err(EINVAL);
                }
                let mode = u32_at(a, 4);
                let (name, _) = name_in(&a[16..])?;
                let (n, attr) = ov.make(s, node, name, false, &mut |s, pu| s.mknod(pu, name, S_IFREG | (mode & 0o7777), 0, 0, 0))?;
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
                s.read(real, off, size.min(64 * 1024))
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
                    self.open.remove(&u64_at(a, 0));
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
