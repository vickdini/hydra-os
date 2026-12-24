//! # overlayfs (w27-c): the logic, over a store of real objects
//!
//! `mount -t overlay -o lowerdir=L1:L2:...,upperdir=U,workdir=W` shows one tree merged from
//! pool directories: the upper layer `U` (written) over the lower layers (read-only, `L1` on
//! top). This module is the overlay's whole behaviour as plain functions of a [`Store`] (the
//! real objects: zfs-server's in the service, a table in the host tests,
//! `tests/host-w27-c`); vfs-server serves it as an internal FUSE connection
//! (`fuse::internal`), so the kernel's FUSE paths (walk, open, read, write, mmap, readdir,
//! xattrs) work on it unchanged.
//!
//! The rules are Linux's (Documentation/filesystems/overlayfs.rst), with its on-disk format,
//! so containerd's overlayfs snapshotter can write layers straight into upper directories:
//!
//! - **Lookup**: the upper entry if there is one, else the first lower one; a **whiteout**
//!   (a character device 0/0) hides the name in the layers below it. A directory merges with
//!   the directories of the same name in the layers below, down to the first layer where the
//!   name is not a directory or the first **opaque** directory (xattr
//!   `trusted.overlay.opaque` = `y`).
//! - **Readdir**: the union of the merged directories' names, upper first, without
//!   whiteouts and what they hide.
//! - **Copy-up**: a change to an object that is only in a lower layer (write, truncate,
//!   chmod, chown, utimes, xattrs, link, rename) first copies it into the upper layer, with
//!   its parents: data, mode, owner, times and xattrs. It is made in the work directory and
//!   renamed into place, so a half-made copy is never seen.
//! - **Remove**: a name a lower layer has gets a whiteout in the upper layer; a directory
//!   made where a whiteout was is opaque.
//! - **Rename**: of files, anywhere (copied up first); of a directory, only one that is in
//!   the upper layer alone (Linux without `redirect_dir`): a merged or lower directory gives
//!   `EXDEV`, and programs (`mv`) copy instead.
//! - **Private xattrs**: `trusted.overlay.*` are the overlay's: not listed, read or set
//!   through it.
//!
//! No upper layer: read-only (`EROFS`). The overlay acts on the real objects with the
//! service's rights, after the caller's permissions were checked on the overlay's files
//! (their attributes are the real ones), as Linux's overlay acts with the mounter's.

use alloc::collections::{BTreeMap, BTreeSet};
use alloc::vec::Vec;

pub const EPERM: i64 = -1;
pub const ENOENT: i64 = -2;
pub const EIO: i64 = -5;
pub const EEXIST: i64 = -17;
pub const EXDEV: i64 = -18;
pub const ENOTDIR: i64 = -20;
pub const EISDIR: i64 = -21;
pub const EINVAL: i64 = -22;
pub const EROFS: i64 = -30;
pub const ENOTEMPTY: i64 = -39;
pub const ENODATA: i64 = -61;
pub const ESTALE: i64 = -116;

pub const S_IFMT: u32 = 0o170000;
pub const S_IFDIR: u32 = 0o040000;
pub const S_IFREG: u32 = 0o100000;
pub const S_IFLNK: u32 = 0o120000;
pub const S_IFCHR: u32 = 0o020000;
/// `DT_CHR`, `DT_DIR` (directory entry types).
pub const DT_CHR: u32 = 2;
pub const DT_DIR: u32 = 4;

/// The overlay's own xattrs (hidden, not settable through it).
pub const PRIVATE: &[u8] = b"trusted.overlay.";
/// An opaque directory's xattr.
pub const OPAQUE: &[u8] = b"trusted.overlay.opaque";
/// The largest piece of data copied at once (a zfs-server request carries up to ~108 KiB).
const CHUNK: usize = 64 * 1024;

/// The attributes of a real object.
#[derive(Clone, Copy, Default, Debug, PartialEq, Eq)]
pub struct OAttr {
    pub ino: u64,
    pub mode: u32,
    pub nlink: u32,
    pub uid: u32,
    pub gid: u32,
    pub rdev: u64,
    pub size: u64,
    pub blocks: u64,
    pub atime: (i64, u32),
    pub mtime: (i64, u32),
    pub ctime: (i64, u32),
}

impl OAttr {
    pub fn is_dir(&self) -> bool {
        self.mode & S_IFMT == S_IFDIR
    }
    /// A whiteout: a character device 0/0.
    pub fn is_whiteout(&self) -> bool {
        self.mode & S_IFMT == S_IFCHR && self.rdev == 0
    }
}

/// What a `setattr` changes.
#[derive(Clone, Copy, Default, Debug, PartialEq, Eq)]
pub struct SetA {
    pub mode: Option<u32>,
    pub uid: Option<u32>,
    pub gid: Option<u32>,
    pub size: Option<u64>,
    pub atime: Option<(i64, u32)>,
    pub mtime: Option<(i64, u32)>,
}

/// The real objects the layers are made of (object numbers of one store).
pub trait Store {
    fn lookup(&mut self, dir: u64, name: &[u8]) -> Result<u64, i64>;
    fn getattr(&mut self, ino: u64) -> Result<OAttr, i64>;
    /// The entries of directory `dir` but `.` and `..`: name, object, `DT_*` type.
    fn readdir(&mut self, dir: u64) -> Result<Vec<(Vec<u8>, u64, u32)>, i64>;
    fn readlink(&mut self, ino: u64) -> Result<Vec<u8>, i64>;
    fn read(&mut self, ino: u64, off: u64, len: usize) -> Result<Vec<u8>, i64>;
    fn write(&mut self, ino: u64, off: u64, data: &[u8]) -> Result<usize, i64>;
    /// A file of type and permissions `mode` (regular, device, FIFO, socket) named `name`.
    fn mknod(&mut self, dir: u64, name: &[u8], mode: u32, rdev: u64, uid: u32, gid: u32) -> Result<u64, i64>;
    fn mkdir(&mut self, dir: u64, name: &[u8], mode: u32, uid: u32, gid: u32) -> Result<u64, i64>;
    fn symlink(&mut self, dir: u64, name: &[u8], target: &[u8], uid: u32, gid: u32) -> Result<u64, i64>;
    fn link(&mut self, ino: u64, dir: u64, name: &[u8]) -> Result<(), i64>;
    fn unlink(&mut self, dir: u64, name: &[u8]) -> Result<(), i64>;
    fn rmdir(&mut self, dir: u64, name: &[u8]) -> Result<(), i64>;
    /// Renames, replacing what is at the new name (as `rename(2)`).
    fn rename(&mut self, sdir: u64, sname: &[u8], ddir: u64, dname: &[u8]) -> Result<(), i64>;
    fn setattr(&mut self, ino: u64, s: &SetA) -> Result<(), i64>;
    fn getxattr(&mut self, ino: u64, name: &[u8]) -> Result<Vec<u8>, i64>;
    fn listxattr(&mut self, ino: u64) -> Result<Vec<Vec<u8>>, i64>;
    fn setxattr(&mut self, ino: u64, name: &[u8], value: &[u8], flags: u32) -> Result<(), i64>;
    fn removexattr(&mut self, ino: u64, name: &[u8]) -> Result<(), i64>;
}

/// One file of the overlay.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ONode {
    /// Its directory (node number) and name (the root: 0 and empty).
    pub parent: u64,
    pub name: Vec<u8>,
    /// The upper object, if it has one.
    pub upper: Option<u64>,
    /// The lower objects: for a directory those it merges with (top first), else the one
    /// it shows (if it has no upper object).
    pub lower: Vec<u64>,
    pub dir: bool,
}

impl ONode {
    /// The object whose contents and attributes it shows.
    pub fn top(&self) -> u64 {
        self.upper.or_else(|| self.lower.first().copied()).unwrap_or(0)
    }
}

/// An overlay mount: its layers and its files (node 1 is the root).
pub struct Overlay {
    pub nodes: BTreeMap<u64, ONode>,
    by_name: BTreeMap<(u64, Vec<u8>), u64>,
    next: u64,
    /// The work directory (copy-ups are made there).
    pub work: Option<u64>,
    seq: u64,
}

/// A merged directory entry: name, `DT_*` type, the object.
pub type OEntry = (Vec<u8>, u32, u64);

impl Overlay {
    /// An overlay of `lowers` (top first) under `upper` (none: read-only), with work
    /// directory `work`.
    pub fn new(upper: Option<u64>, work: Option<u64>, lowers: &[u64]) -> Result<Self, i64> {
        if lowers.is_empty() && upper.is_none() || upper.is_some() != work.is_some() {
            return Err(EINVAL);
        }
        let mut nodes = BTreeMap::new();
        nodes.insert(1, ONode { parent: 0, name: Vec::new(), upper, lower: lowers.to_vec(), dir: true });
        Ok(Overlay { nodes, by_name: BTreeMap::new(), next: 2, work, seq: 0 })
    }

    pub fn node(&self, n: u64) -> Result<&ONode, i64> {
        self.nodes.get(&n).ok_or(ESTALE)
    }

    fn opaque(s: &mut dyn Store, ino: u64) -> bool {
        matches!(s.getxattr(ino, OPAQUE).as_deref(), Ok(b"y"))
    }

    /// What `name` in directory node `parent` is, from the layers (no node made).
    fn resolve(&self, s: &mut dyn Store, parent: u64, name: &[u8]) -> Result<ONode, i64> {
        let p = self.node(parent)?.clone();
        if !p.dir {
            return Err(ENOTDIR);
        }
        let mut n = ONode { parent, name: name.to_vec(), upper: None, lower: Vec::new(), dir: false };
        let mut found = false;
        if let Some(pu) = p.upper {
            match s.lookup(pu, name) {
                Ok(i) => {
                    let a = s.getattr(i)?;
                    if a.is_whiteout() {
                        return Err(ENOENT);
                    }
                    n.upper = Some(i);
                    n.dir = a.is_dir();
                    found = true;
                    if !n.dir || Self::opaque(s, i) {
                        return Ok(n);
                    }
                }
                Err(ENOENT) => {}
                Err(e) => return Err(e),
            }
        }
        for &ld in &p.lower {
            match s.lookup(ld, name) {
                Ok(i) => {
                    let a = s.getattr(i)?;
                    if a.is_whiteout() {
                        break;
                    }
                    if found {
                        // (a merged directory goes on only through directories)
                        if !n.dir || !a.is_dir() {
                            break;
                        }
                    } else {
                        found = true;
                        n.dir = a.is_dir();
                    }
                    n.lower.push(i);
                    if !n.dir || Self::opaque(s, i) {
                        break;
                    }
                }
                Err(ENOENT) => {}
                Err(e) => return Err(e),
            }
        }
        if found { Ok(n) } else { Err(ENOENT) }
    }

    /// The node for `n` (the same number as before for the same name).
    fn intern(&mut self, n: ONode) -> u64 {
        let key = (n.parent, n.name.clone());
        if let Some(&id) = self.by_name.get(&key) {
            self.nodes.insert(id, n);
            return id;
        }
        let id = self.next;
        self.next += 1;
        self.nodes.insert(id, n);
        self.by_name.insert(key, id);
        id
    }

    /// Forgets the name `name` in `parent` (removed, renamed away).
    fn forget(&mut self, parent: u64, name: &[u8]) {
        if let Some(id) = self.by_name.remove(&(parent, name.to_vec())) {
            self.nodes.remove(&id);
        }
    }

    /// `LOOKUP`: the node of `name` in `parent` and its attributes.
    pub fn lookup(&mut self, s: &mut dyn Store, parent: u64, name: &[u8]) -> Result<(u64, OAttr), i64> {
        let n = self.resolve(s, parent, name)?;
        let a = s.getattr(n.top())?;
        Ok((self.intern(n), a))
    }

    /// `GETATTR`.
    pub fn getattr(&self, s: &mut dyn Store, n: u64) -> Result<OAttr, i64> {
        s.getattr(self.node(n)?.top())
    }

    /// Whether a lower layer of directory node `parent` shows `name` (then removing it
    /// from the upper layer needs a whiteout).
    fn lower_has(&self, s: &mut dyn Store, parent: u64, name: &[u8]) -> Result<bool, i64> {
        let p = self.node(parent)?.clone();
        for &ld in &p.lower {
            match s.lookup(ld, name) {
                Ok(i) => return Ok(!s.getattr(i)?.is_whiteout()),
                Err(ENOENT) => {}
                Err(e) => return Err(e),
            }
        }
        Ok(false)
    }

    /// A fresh name in the work directory.
    fn temp_name(&mut self) -> Vec<u8> {
        self.seq += 1;
        alloc::format!("#ovl{}", self.seq).into_bytes()
    }

    /// Copies node `n` up (with its parents): its upper object.
    pub fn copy_up(&mut self, s: &mut dyn Store, n: u64) -> Result<u64, i64> {
        let node = self.node(n)?.clone();
        if let Some(u) = node.upper {
            return Ok(u);
        }
        let work = self.work.ok_or(EROFS)?;
        let pu = self.copy_up(s, node.parent)?;
        let low = *node.lower.first().ok_or(EIO)?;
        let a = s.getattr(low)?;
        let tmp = self.temp_name();
        let made = match a.mode & S_IFMT {
            S_IFDIR => s.mkdir(work, &tmp, a.mode & 0o7777, a.uid, a.gid)?,
            S_IFLNK => {
                let t = s.readlink(low)?;
                s.symlink(work, &tmp, &t, a.uid, a.gid)?
            }
            S_IFREG => {
                let f = s.mknod(work, &tmp, S_IFREG | (a.mode & 0o7777), 0, a.uid, a.gid)?;
                let mut off = 0u64;
                while off < a.size {
                    let want = (a.size - off).min(CHUNK as u64) as usize;
                    let data = s.read(low, off, want)?;
                    if data.is_empty() {
                        break;
                    }
                    let w = s.write(f, off, &data)?;
                    if w == 0 {
                        let _ = s.unlink(work, &tmp);
                        return Err(EIO);
                    }
                    off += w as u64;
                }
                f
            }
            _ => s.mknod(work, &tmp, a.mode, a.rdev, a.uid, a.gid)?,
        };
        // (xattrs but the overlay's own; then the mode again, which a chown may have
        // cleared set-ID bits of, and the times)
        if let Ok(names) = s.listxattr(low) {
            for x in names.iter().filter(|x| !x.starts_with(PRIVATE)) {
                if let Ok(v) = s.getxattr(low, x) {
                    let _ = s.setxattr(made, x, &v, 0);
                }
            }
        }
        let set = SetA { mode: (a.mode & S_IFMT != S_IFLNK).then_some(a.mode & 0o7777), atime: Some(a.atime), mtime: Some(a.mtime), ..SetA::default() };
        let _ = s.setattr(made, &set);
        if let Err(e) = s.rename(work, &tmp, pu, &node.name) {
            let _ = if a.is_dir() { s.rmdir(work, &tmp) } else { s.unlink(work, &tmp) };
            return Err(e);
        }
        if let Some(m) = self.nodes.get_mut(&n) {
            m.upper = Some(made);
            if !m.dir {
                m.lower.clear();
            }
        }
        Ok(made)
    }

    /// Clears a whiteout at `name` in upper directory `pu`: whether there was one.
    fn clear_whiteout(s: &mut dyn Store, pu: u64, name: &[u8]) -> Result<bool, i64> {
        match s.lookup(pu, name) {
            Ok(i) if s.getattr(i)?.is_whiteout() => {
                s.unlink(pu, name)?;
                Ok(true)
            }
            Ok(_) => Err(EEXIST),
            Err(ENOENT) => Ok(false),
            Err(e) => Err(e),
        }
    }

    /// `CREATE`/`MKNOD`/`MKDIR`/`SYMLINK`: a new object `name` in `parent`, made by `mk`
    /// in the upper directory.
    pub fn make(&mut self, s: &mut dyn Store, parent: u64, name: &[u8], dir: bool, mk: &mut dyn FnMut(&mut dyn Store, u64) -> Result<u64, i64>) -> Result<(u64, OAttr), i64> {
        match self.resolve(s, parent, name) {
            Ok(_) => return Err(EEXIST),
            Err(ENOENT) => {}
            Err(e) => return Err(e),
        }
        let pu = self.copy_up(s, parent)?;
        let was_whiteout = Self::clear_whiteout(s, pu, name)?;
        let made = mk(s, pu)?;
        if dir && (was_whiteout || self.lower_has(s, parent, name)?) {
            s.setxattr(made, OPAQUE, b"y", 0)?;
        }
        let a = s.getattr(made)?;
        let id = self.intern(ONode { parent, name: name.to_vec(), upper: Some(made), lower: Vec::new(), dir });
        Ok((id, a))
    }

    /// The merged entries of directory node `n` (`.` and `..` not among them).
    pub fn readdir(&self, s: &mut dyn Store, n: u64) -> Result<Vec<OEntry>, i64> {
        let node = self.node(n)?.clone();
        if !node.dir {
            return Err(ENOTDIR);
        }
        let mut seen: BTreeSet<Vec<u8>> = BTreeSet::new();
        let mut out = Vec::new();
        for d in node.upper.iter().chain(node.lower.iter()) {
            for (name, ino, t) in s.readdir(*d)? {
                if seen.contains(&name) {
                    continue;
                }
                seen.insert(name.clone());
                if t == DT_CHR && s.getattr(ino).map_or(false, |a| a.is_whiteout()) {
                    continue;
                }
                out.push((name, t, ino));
            }
        }
        Ok(out)
    }

    /// `UNLINK` of `name` in `parent` (not a directory).
    pub fn unlink(&mut self, s: &mut dyn Store, parent: u64, name: &[u8]) -> Result<(), i64> {
        let n = self.resolve(s, parent, name)?;
        if n.dir {
            return Err(EISDIR);
        }
        self.remove(s, parent, name, &n)
    }

    /// `RMDIR` of `name` in `parent` (empty as merged).
    pub fn rmdir(&mut self, s: &mut dyn Store, parent: u64, name: &[u8]) -> Result<(), i64> {
        let n = self.resolve(s, parent, name)?;
        if !n.dir {
            return Err(ENOTDIR);
        }
        let id = self.intern(n.clone());
        if !self.readdir(s, id)?.is_empty() {
            return Err(ENOTEMPTY);
        }
        // (the upper directory's whiteouts go first)
        if let Some(u) = n.upper {
            for (wname, _, t) in s.readdir(u)? {
                if t == DT_CHR {
                    s.unlink(u, &wname)?;
                }
            }
        }
        self.remove(s, parent, name, &n)
    }

    fn remove(&mut self, s: &mut dyn Store, parent: u64, name: &[u8], n: &ONode) -> Result<(), i64> {
        if self.work.is_none() {
            return Err(EROFS);
        }
        let below = self.lower_has(s, parent, name)?;
        let pu = self.copy_up(s, parent)?;
        if n.upper.is_some() {
            if n.dir { s.rmdir(pu, name)? } else { s.unlink(pu, name)? }
        }
        if below {
            s.mknod(pu, name, S_IFCHR, 0, 0, 0)?;
        }
        self.forget(parent, name);
        Ok(())
    }

    /// `RENAME` of `sname` in `sp` to `dname` in `dp`.
    pub fn rename(&mut self, s: &mut dyn Store, sp: u64, sname: &[u8], dp: u64, dname: &[u8]) -> Result<(), i64> {
        if self.work.is_none() {
            return Err(EROFS);
        }
        let src = self.resolve(s, sp, sname)?;
        let dst = match self.resolve(s, dp, dname) {
            Ok(d) => Some(d),
            Err(ENOENT) => None,
            Err(e) => return Err(e),
        };
        if src.dir && (!src.lower.is_empty() || self.lower_has(s, sp, sname)?) {
            return Err(EXDEV);
        }
        if let Some(d) = &dst {
            if src.dir != d.dir {
                return Err(if d.dir { EISDIR } else { ENOTDIR });
            }
            if d.dir {
                if !d.lower.is_empty() {
                    return Err(EXDEV);
                }
                let did = self.intern(d.clone());
                if !self.readdir(s, did)?.is_empty() {
                    return Err(ENOTEMPTY);
                }
            }
            if sp == dp && sname == dname {
                return Ok(());
            }
        }
        let sid = self.intern(src.clone());
        self.copy_up(s, sid)?;
        let src_below = self.lower_has(s, sp, sname)?;
        let ps = self.copy_up(s, sp)?;
        let pd = self.copy_up(s, dp)?;
        if dst.is_none() {
            Self::clear_whiteout(s, pd, dname)?;
        }
        s.rename(ps, sname, pd, dname)?;
        if src_below {
            s.mknod(ps, sname, S_IFCHR, 0, 0, 0)?;
        }
        let moved = self.nodes.get(&sid).and_then(|n| n.upper);
        if src.dir {
            if let Some(m) = moved {
                if self.lower_has(s, dp, dname)? {
                    s.setxattr(m, OPAQUE, b"y", 0)?;
                }
            }
        }
        self.forget(sp, sname);
        self.forget(dp, dname);
        Ok(())
    }

    /// `LINK` of node `n` as `name` in `parent`.
    pub fn link(&mut self, s: &mut dyn Store, n: u64, parent: u64, name: &[u8]) -> Result<(u64, OAttr), i64> {
        if self.node(n)?.dir {
            return Err(EPERM);
        }
        let u = self.copy_up(s, n)?;
        self.make(s, parent, name, false, &mut |s, pu| s.link(u, pu, name).map(|_| u))
    }

    /// `SETATTR` (a lower file is copied up first).
    pub fn setattr(&mut self, s: &mut dyn Store, n: u64, set: &SetA) -> Result<OAttr, i64> {
        let u = self.copy_up(s, n)?;
        s.setattr(u, set)?;
        s.getattr(u)
    }

    /// `OPEN`: the object a handle reads and writes (`write`: copied up first; `trunc`:
    /// emptied).
    pub fn open(&mut self, s: &mut dyn Store, n: u64, write: bool, trunc: bool) -> Result<u64, i64> {
        if !write && !trunc {
            return Ok(self.node(n)?.top());
        }
        let u = self.copy_up(s, n)?;
        if trunc {
            s.setattr(u, &SetA { size: Some(0), ..SetA::default() })?;
        }
        Ok(u)
    }

    /// `GETXATTR` (the overlay's own are not there).
    pub fn getxattr(&self, s: &mut dyn Store, n: u64, name: &[u8]) -> Result<Vec<u8>, i64> {
        if name.starts_with(PRIVATE) {
            return Err(ENODATA);
        }
        s.getxattr(self.node(n)?.top(), name)
    }

    /// `LISTXATTR` (without the overlay's own).
    pub fn listxattr(&self, s: &mut dyn Store, n: u64) -> Result<Vec<Vec<u8>>, i64> {
        Ok(s.listxattr(self.node(n)?.top())?.into_iter().filter(|x| !x.starts_with(PRIVATE)).collect())
    }

    /// `SETXATTR`/`REMOVEXATTR` (`value` `None`: remove), copied up first.
    pub fn set_xattr(&mut self, s: &mut dyn Store, n: u64, name: &[u8], value: Option<(&[u8], u32)>) -> Result<(), i64> {
        if name.starts_with(PRIVATE) {
            return Err(EPERM);
        }
        let u = self.copy_up(s, n)?;
        match value {
            Some((v, f)) => s.setxattr(u, name, v, f),
            None => s.removexattr(u, name),
        }
    }

    /// `READLINK`.
    pub fn readlink(&self, s: &mut dyn Store, n: u64) -> Result<Vec<u8>, i64> {
        s.readlink(self.node(n)?.top())
    }
}

/// The directory the overlay works in: `work` (the mount's workdir) holds a directory `work`
/// (mode 0, as Linux makes it; Docker chowns it after the mount), made when missing.
pub fn work_dir(s: &mut dyn Store, work: u64) -> Result<u64, i64> {
    match s.lookup(work, b"work") {
        Ok(i) if s.getattr(i)?.is_dir() => Ok(i),
        Ok(_) => {
            s.unlink(work, b"work")?;
            s.mkdir(work, b"work", 0, 0, 0)
        }
        Err(ENOENT) => s.mkdir(work, b"work", 0, 0, 0),
        Err(e) => Err(e),
    }
}

/// The options of `mount -t overlay`: `(lowerdir paths top first, upperdir, workdir)`.
/// `lowerdir` separates layers with `:` (`\:` is a colon in a name); `lowerdir+=` adds one
/// (the new mount API's form); options Hydra does not need (`index`, `redirect_dir`,
/// `metacopy`, `xino`, `userxattr`, `volatile`, ...) are accepted and ignored.
pub fn parse_options(data: &str) -> Result<(Vec<Vec<u8>>, Option<Vec<u8>>, Option<Vec<u8>>), i64> {
    let (mut lower, mut upper, mut work) = (Vec::new(), None, None);
    for opt in split_unescaped(data.as_bytes(), b',') {
        let (k, v) = match opt.iter().position(|&b| b == b'=') {
            Some(i) => (&opt[..i], &opt[i + 1..]),
            None => (&opt[..], &b""[..]),
        };
        match k {
            b"lowerdir" => {
                lower = split_unescaped(v, b':').into_iter().filter(|l| !l.is_empty()).map(|l| unescape(&l)).collect();
            }
            b"lowerdir+" => lower.push(unescape(v)),
            b"upperdir" => upper = Some(unescape(v)),
            b"workdir" => work = Some(unescape(v)),
            _ => {}
        }
    }
    if lower.is_empty() || upper.is_some() != work.is_some() || lower.len() > 500 {
        return Err(EINVAL);
    }
    Ok((lower, upper, work))
}

fn split_unescaped(s: &[u8], sep: u8) -> Vec<Vec<u8>> {
    let mut out = Vec::new();
    let mut cur = Vec::new();
    let mut i = 0;
    while i < s.len() {
        if s[i] == b'\\' && i + 1 < s.len() {
            cur.push(s[i]);
            cur.push(s[i + 1]);
            i += 2;
            continue;
        }
        if s[i] == sep {
            out.push(core::mem::take(&mut cur));
        } else {
            cur.push(s[i]);
        }
        i += 1;
    }
    out.push(cur);
    out
}

fn unescape(s: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(s.len());
    let mut i = 0;
    while i < s.len() {
        if s[i] == b'\\' && i + 1 < s.len() {
            out.push(s[i + 1]);
            i += 2;
        } else {
            out.push(s[i]);
            i += 1;
        }
    }
    out
}
