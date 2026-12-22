//! # The kernel's path cache: what vfs-server sends it (wave 22, group 22-C)
//!
//! The kernel answers the `stat` family, `access` and `readlink` from its own copy of names,
//! attributes and link targets (`src/lx/pcache.rs`, `docs/path-cache-design.md`). A call
//! whose walk it could not make from that copy comes here with [`LX_CALL_PCFILL`]; the walk
//! then records its plain steps ([`Rec`]) and the end of the call sends them in one fill
//! ([`flush`]). Every forget of vfs-server's own caches is told to the kernel too
//! ([`forget_name`] ... in `cache.rs`).
//!
//! A step is plain when the kernel's walk may repeat it alone: a caller in the initial mount
//! namespace with the pool root as its root, a pool object of the root's own tree (mount 0,
//! not FUSE, not tmpfs) on both sides, no mount covering the child, and a name that is not
//! `.`, `..`, nor one another service may serve (`calls/served.rs::may_serve`).

use alloc::collections::BTreeMap;
use alloc::vec::Vec;

use hydra_rt::sys;

use crate::ctx::Node;
use crate::fs::fsproto::Attr;
use crate::lock::YLock;
use crate::proto::{LxCall, LX_CALL_PCFILL, LX_FH_PCACHE, LX_PC_FILL, LX_PC_FORGET_ALL, LX_PC_FORGET_ATTR, LX_PC_FORGET_DIR, LX_PC_FORGET_NAME, LX_PC_FORGET_NAMES, LX_PC_FORGET_OBJECT};

/// The record format, shared with the kernel.
#[allow(dead_code, unused_imports)]
#[path = "../../../../src/lx/pcache_core.rs"]
mod core_;

/// The records of the calls being served, by request.
static RECS: YLock<BTreeMap<u64, Vec<u8>>> = YLock::new(BTreeMap::new());

/// Whether call `c` records its steps for the kernel.
pub fn wanted(c: &LxCall) -> bool {
    c.flags & LX_CALL_PCFILL != 0 && c.mnt_ns == 0 && c.root_mnt == 0
}

fn plain(n: Node) -> bool {
    n.mnt == 0 && n.ino != 0 && crate::fuse::wire::split(n.ino).is_none()
}

fn with(req: u64, f: impl FnOnce(&mut Vec<u8>)) {
    let mut g = RECS.lock();
    let v = g.entry(req).or_insert_with(|| {
        let mut v = Vec::with_capacity(512);
        core_::put_header(&mut v, 0, 0);
        v
    });
    f(v);
}

/// Step `name` in `dir` found `child` (`None`: no such name) for request `req`.
/// (wave24 24-O: `child` with its generation as the lookup saw it, 0: not known)
pub fn step(req: u64, dir: Node, name: &[u8], child: Option<(Node, u64)>) {
    if !plain(dir) || child.is_some_and(|c| !plain(c.0)) || name == b"." || name == b".." || name.is_empty() || name.len() > core_::NAME_MAX_KEPT {
        return;
    }
    // (names another service may serve: the caller, `calls/ctxt.rs`, checked them)
    with(req, |v| core_::put_name_rec_gen(v, dir.ino, name, child.map(|c| (c.0.ino, c.1))));
}

/// The walk of request `req` read the attributes `a` of `n`.
pub fn attr(req: u64, n: Node, a: &Attr) {
    if !plain(n) || a.ino != n.ino {
        return;
    }
    let p = core_::PAttr { ino: a.ino, mode: a.mode, nlink: a.nlink, uid: a.uid, gid: a.gid, rdev: a.rdev, size: a.size, blocks: a.blocks, atime: a.atime, mtime: a.mtime, ctime: a.ctime, has_xattr: a.has_xattr, gen: a.generation };
    with(req, |v| core_::put_attr_rec(v, &p));
}

/// The walk of request `req` read the target of link `n`.
pub fn link(req: u64, n: Node, target: &[u8]) {
    if !plain(n) {
        return;
    }
    with(req, |v| core_::put_link_rec(v, n.ino, target));
}

/// The end of call `c`: its records go to the kernel (one call), with the call's generation
/// and the initial namespace's mount table generation it was walked with.
pub fn flush(c: &LxCall) {
    if c.flags & LX_CALL_PCFILL == 0 {
        return;
    }
    let Some(mut v) = RECS.lock().remove(&c.id) else { return };
    if v.len() <= core_::HDR_LEN {
        return;
    }
    let root = crate::zfs::root().unwrap_or(0);
    v[0..8].copy_from_slice(&c.mnt_gen.to_le_bytes());
    v[8..16].copy_from_slice(&root.to_le_bytes());
    let _ = sys::lx_obj(LX_FH_PCACHE, LX_PC_FILL | (v.len() as u64) << 8, v.as_ptr() as u64, c.flags >> 32);
}

fn tell(sub: u64, b: u64, c: u64) {
    let _ = sys::lx_obj(LX_FH_PCACHE, sub, b, c);
}

/// [`crate::cache::forget_name`]'s twin for the kernel.
pub fn forget_name(dir: u64, name: &[u8]) {
    if name.len() <= 255 {
        tell(LX_PC_FORGET_NAME | (name.len() as u64) << 8, dir, name.as_ptr() as u64);
    }
}

/// Every name in `dir`.
pub fn forget_dir(dir: u64) {
    tell(LX_PC_FORGET_DIR, dir, 0);
}

/// The attributes and link target of `ino`.
pub fn forget_attr(ino: u64) {
    tell(LX_PC_FORGET_ATTR, ino, 0);
}

/// Everything of `ino`.
pub fn forget_object(ino: u64) {
    tell(LX_PC_FORGET_OBJECT, ino, 0);
}

/// Every name.
pub fn forget_names() {
    tell(LX_PC_FORGET_NAMES, 0, 0);
}

/// Everything.
pub fn forget_all() {
    tell(LX_PC_FORGET_ALL, 0, 0);
}
