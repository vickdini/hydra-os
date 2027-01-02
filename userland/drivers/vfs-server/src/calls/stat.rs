//! The `stat` family, `access`, `readlink` and `statfs`: read-only path calls (the kernel's
//! `vfs::stat_at`, `access_at`, `readlink_at`, `statfs_out`).

use hydra_rt::svcrt::Cx;

use super::ctxt::{self, AT_EMPTY_PATH, AT_SYMLINK_NOFOLLOW, KERNEL};
use super::enc;
use crate::walk::Backend;
use crate::fstree; // wave10 GV2

const EINVAL: i64 = -22;
const EACCES: i64 = -13;
/// `faccessat2`'s `AT_EACCESS`: check with the effective ids.
const AT_EACCESS: u64 = 0x200;

/// `stat(path, buf)`, `lstat`, `newfstatat(dirfd, path, buf, flags)`, `statx(dirfd, path,
/// flags, mask, buf)`.
pub fn stat(cx: &Cx) -> Result<i64, i64> {
    let c = &cx.c;
    ctxt::check(c, 0)?;
    let a = cx.args;
    let (path_ptr, flags, out, x) = super::rules::stat_args(cx.nr, &a);
    // wave12 GFS: FreeBSD's fstat comes as newfstatat(fd, NULL, sb, AT_EMPTY_PATH)
    let fbsd = super::fbsd::is_fbsd(cx);
    let path = if fbsd && path_ptr == 0 && flags & AT_EMPTY_PATH != 0 { alloc::vec::Vec::new() } else { cx.user_cstr(path_ptr)? };
    let mut attr = if path.is_empty() && ctxt::magic(c) {
        ctxt::call(c)?.find(c, &path, true)?.1 // wave13 GKW: the link's object
    } else if path.is_empty() {
        if flags & AT_EMPTY_PATH == 0 {
            return Err(ctxt::ENOENT);
        }
        // The descriptor itself (a handle; anything else is the kernel's)
        // (wave12 GFS: for a FreeBSD caller, the kernel's stat of it in FreeBSD's layout)
        let n = match ctxt::handle(c) {
            Err(KERNEL) if fbsd && cx.nr == 262 => return super::fbsd::kstat(cx, a[0], out),
            r => r?,
        };
        ctxt::BE.getattr(n)?
    } else {
        super::rules::check_path(&path, false)?;
        ctxt::call(c)?.find(c, &path, flags & AT_SYMLINK_NOFOLLOW == 0)?.1 // wave9 GP2
    };
    crate::tmem::overlay(&mut attr); // wave9 GM: an in-memory tmpfs file's size and times
    if x {
        let mut b = enc::statx(&attr);
        crate::fuse::fix_stat(&attr, &mut b, true); // wave9 G6b-2
        blk_dev(c, &attr, &mut b, true); // wave17 GB
        enc::fix_console_stat(&attr, &mut b, true); // wave10 GV2
        cx.copy_out(out, &b)?;
    } else {
        let mut b = enc::stat(&attr);
        crate::fuse::fix_stat(&attr, &mut b, false); // wave9 G6b-2
        blk_dev(c, &attr, &mut b, false); // wave17 GB
        enc::fix_console_stat(&attr, &mut b, false); // wave10 GV2
        super::fbsd::out_stat(cx, out, &b)?; // wave12 GFS: FreeBSD's layout for a FreeBSD caller
    }
    Ok(0)
}

/// wave17 GB: a file of a stick's FUSE mount (`fuseblk`) shows the block device as its
/// device, as on Linux (KDE asks udev about it to tell a stick from a network mount and
/// then watches it with inotify).
fn blk_dev(c: &crate::proto::LxCall, attr: &crate::fs::fsproto::Attr, b: &mut [u8], statx: bool) {
    if crate::fuse::wire::split(attr.ino).is_none() {
        return;
    }
    let Some(dev) = ctxt::walker(c).ok().and_then(|w| w.view.fuse_blk_dev(attr.ino)) else { return };
    if statx {
        let (major, minor) = ((dev >> 8) & 0xFFF, (dev & 0xFF) | ((dev >> 12) & 0xF_FF00));
        b[136..140].copy_from_slice(&major.to_le_bytes());
        b[140..144].copy_from_slice(&minor.to_le_bytes());
    } else {
        b[0..8].copy_from_slice(&(dev as u64).to_le_bytes());
    }
}

/// `access(path, mode)`, `faccessat(dirfd, path, mode)`, `faccessat2(dirfd, path, mode,
/// flags)`.
pub fn access(cx: &Cx) -> Result<i64, i64> {
    let c = &cx.c;
    // (wave9 G6b-3: ABAC rules may take away what the modes allow: asked below)
    ctxt::check(c, 0)?;
    let a = cx.args;
    let (path_ptr, mode, flags) = super::rules::access_args(cx.nr, &a);
    // wave12 GFS: a mode beyond R/W/X is EINVAL (as Linux's faccessat; FreeBSD's too)
    if mode & !7 != 0 {
        return Err(EINVAL);
    }
    let path = ctxt::path(cx, path_ptr, false)?;
    let k = ctxt::call(c)?; // wave9 GP2
    let who = &k.who;
    let (n, attr) = k.find(c, &path, flags & AT_SYMLINK_NOFOLLOW == 0)?;
    if mode & 7 == 0 {
        return Ok(0);
    }
    // wave7 G7-7: write on a read-only mount, run on a noexec one (wave10 GV1: answered
    // here, as Linux: EROFS for a file, directory or link; EACCES for a regular file)
    let mf = k.mount_flags(n)?;
    let kind = attr.mode & 0o170000;
    if mode & 2 != 0 && mf & crate::kmounts::MS_RDONLY != 0 && matches!(kind, 0o100000 | 0o040000 | 0o120000) {
        return Err(ctxt::EROFS);
    }
    if mode & 1 != 0 && mf & crate::kmounts::MS_NOEXEC != 0 && kind == 0o100000 {
        return Err(EACCES);
    }
    let (uid, gid) = if flags & AT_EACCESS != 0 { (c.euid, c.egid) } else { (c.uid, c.gid) };
    let acl = ctxt::acl_of(n, &attr)?;
    if ctxt::allowed(who, &attr, acl.as_deref(), uid, gid, mode & 7, &path)? {
        Ok(0)
    } else {
        Err(EACCES)
    }
}

/// `readlink(path, buf, size)`, `readlinkat(dirfd, path, buf, size)`.
pub fn readlink(cx: &Cx) -> Result<i64, i64> {
    let c = &cx.c;
    ctxt::check(c, 0)?;
    let a = cx.args;
    let (path_ptr, buf, size) = if cx.nr == 89 { (a[0], a[1], a[2] as usize) } else { (a[1], a[2], a[3] as usize) };
    if size == 0 {
        return Err(EINVAL);
    }
    // w31-q: readlinkat(fd, "") reads the link `fd` is (an `O_PATH | O_NOFOLLOW` descriptor;
    // Linux since 2.6.39: pressure-vessel resolves the runtime's /lib64 so); not a link: ENOENT
    let path = ctxt::path(cx, path_ptr, cx.nr == 267)?;
    let k = ctxt::call(c)?; // wave9 GP2
    let (n, attr) = if path.is_empty() && !ctxt::magic(c) {
        let n = ctxt::handle(c)?;
        let attr = ctxt::BE.getattr(n)?;
        if attr.mode & 0o170000 != 0o120000 {
            return Err(ctxt::ENOENT);
        }
        (n, attr)
    } else {
        k.find(c, &path, false)?
    };
    if attr.mode & 0o170000 != 0o120000 {
        return Err(EINVAL);
    }
    let target = k.w.readlink(n)?; // wave9 G6b-2: (a FUSE link too)
    let k = target.len().min(size);
    cx.copy_out(buf, &target[..k])?;
    Ok(k as i64)
}

/// `statfs(path, buf)`.
pub fn statfs(cx: &Cx) -> Result<i64, i64> {
    let c = &cx.c;
    ctxt::check(c, 0)?;
    let path = ctxt::path(cx, cx.args[0], false)?;
    // wave10 GV2: the tree the walk ended in (sysfs, cgroup2, efivarfs, devpts by type)
    let k = ctxt::call(c)?;
    // wave13 GKW: a file a magic link names (its file system: the pool's or FUSE's)
    if path.is_empty() && ctxt::magic(c) {
        let (n, _) = k.find(c, &path, true)?;
        return statfs_of(cx, n, cx.args[1]);
    }
    let start = k.start(c, &path)?;
    let (n, track) = match crate::walk::walk_track(&k.w, &k.who, start, &path, 0)? {
        (crate::walk::Walked::Found { node, .. }, t) => (node, t),
        // (wave13 GKW: /sys and /dev/pts files by their file system's type; /proc lx-proc's)
        (crate::walk::Walked::Redirect(r), _) if r.svc == crate::proto::LXS_LINUX => {
            return super::fbsd::out_statfs(cx, cx.args[1], &enc::statfs_named(0x6265_6572), b"/").map(|_| 0);
        }
        (crate::walk::Walked::Redirect(r), _) if r.svc == crate::proto::LXS_TTY => {
            return super::fbsd::out_statfs(cx, cx.args[1], &enc::statfs_named(0x1cd1), b"/").map(|_| 0);
        }
        (crate::walk::Walked::Redirect(r), _) => return Err(super::pseudo_redirect(c, &r)),
    };
    let names: alloc::vec::Vec<&[u8]> = track.names.iter().map(|n| &n[..]).collect();
    let tree = if track.abs {
        fstree::class_of_names(&names)
    } else {
        // (relative: from the working directory's or the descriptor's tree, which the kernel
        // sends; going up out of it is not followed: rare)
        let from = if c.at_kind == crate::proto::LX_AT_CWD { fstree::cwd_of(c.fs_flags) } else { fstree::at_of(c.fh_flags) };
        if track.ups == 0 { fstree::class_below(from, &names) } else { from }
    };
    if let Some(r) = statfs_tree(cx, tree, cx.args[1]) {
        return r;
    }
    statfs_of(cx, n, cx.args[1])
}

/// `statfs` of tree `tree` when it is one shown by its type (`None`: the pool's).
fn statfs_tree(cx: &Cx, tree: u32, out: u64) -> Option<Result<i64, i64>> {
    let magic = fstree::magic_of(tree);
    if magic == 0 {
        return None;
    }
    Some(super::fbsd::out_statfs(cx, out, &enc::statfs_named(magic), b"/").map(|_| 0)) // wave12 GFS
}

// wave10 GV1 begin
/// `fstatfs(fd, buf)` of a handle.
pub fn fstatfs(cx: &Cx) -> Result<i64, i64> {
    let c = &cx.c;
    ctxt::check(c, 0)?;
    let n = ctxt::handle(c)?;
    // wave10 GV2: a handle in `/sys` (its tree comes from the kernel, which knows its path)
    if let Some(r) = statfs_tree(cx, fstree::at_of(c.fh_flags), cx.args[1]) {
        return r;
    }
    statfs_of(cx, n, cx.args[1])
}

/// `struct statfs` of the file system `n` is in, to `out`: a tmpfs mount's own numbers (its
/// `size=` and use, the kernel's), else the pool's. (The kernel's `f_flags` are 0 for every
/// mount: a mount with flags answers as the others.)
fn statfs_of(cx: &Cx, n: crate::ctx::Node, out: u64) -> Result<i64, i64> {
    let b = statfs_bytes(&cx.c, n)?;
    super::fbsd::out_statfs(cx, out, &b, b"/")?; // wave12 GFS: FreeBSD's layout for a FreeBSD caller
    Ok(0)
}

/// The Linux `struct statfs` of the file system `n` is in (wave12 GFS: apart from
/// [`statfs_of`], for FreeBSD's `getfsstat`).
pub fn statfs_bytes(c: &crate::proto::LxCall, n: crate::ctx::Node) -> Result<alloc::vec::Vec<u8>, i64> {
    // (a FUSE file system: the daemon's figures; wave10 GV2: asked here, the call waits for
    // the daemon and runs again, `fuse::be_statfs`)
    if crate::fuse::wire::split(n.ino).is_some() {
        let r = crate::fuse::be_statfs(n, crate::fuse::caller_ids(c))?;
        return Ok(crate::fuse::statfs_bytes(n.ino, &r).to_vec());
    }
    if n.mnt != 0 && ctxt::walker(c)?.view.is_tmpfs(n.mnt) {
        let usage = crate::tmem::mount_id(c.mnt_ns, n.mnt).and_then(crate::tmem::usage);
        return Ok(enc::statfs_tmpfs(usage).to_vec());
    }
    let (total, free, objs) = crate::zfs::statfs()?;
    Ok(enc::statfs(total, free, objs, POOL_FSID).to_vec())
}
// wave10 GV1 end

/// The pool's `f_fsid` (the kernel's `fanotify::POOL_FSID`).
const POOL_FSID: [u32; 2] = [0x4859_4452, 0x5a46_5301];
