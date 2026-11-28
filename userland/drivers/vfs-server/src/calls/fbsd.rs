//! # FreeBSD's file calls (wave 12 stage 2, Group FS; decision 39)
//!
//! A forwarded call from a FreeBSD program carries `LxCall::pers` =
//! [`LX_PERS_FREEBSD`](crate::proto::LX_PERS_FREEBSD): its memory holds FreeBSD's layouts.
//! The Linux twins (`newfstatat`, `statfs`, `fstatfs`) are served by the ordinary code, which
//! converts its answer at the end ([`out_stat`], [`out_statfs`]); the calls Linux has no twin
//! for come as Hydra-private numbers (`LX_FBSD_*`) and are served here:
//!
//! - `getdirentries(fd, buf, nbytes, basep)`: FreeBSD's `struct dirent` records, `*basep` =
//!   the position before the read; the handle's position moves only after everything was
//!   written (Group FK's review item 5);
//! - `getfsstat(buf, bufsize, mode)`: the caller's root file system (FreeBSD's
//!   `struct statfs`, `f_mntonname` "/");
//! - `pathconf`/`lpathconf(path, name)`, `fpathconf(fd, name)`: FreeBSD's `_PC_*` values;
//! - `__realpathat(fd, path, buf, size, flags)`: the walk's own path from the caller's root
//!   (FreeBSD's C library falls back to its own `realpath` on any error, so a relative path
//!   whose start is not known here answers `EINVAL`).
//!
//! The layouts are `hydra_rt::fbsd`'s (host-tested in `tests/host-w12-fs`).

use alloc::vec::Vec;

use hydra_rt::fbsd;
use hydra_rt::svcrt::Cx;
use hydra_rt::sys;

use super::ctxt;
use super::rules::KERNEL;
use crate::proto::{LX_AT_FILE, LX_FH_KSTAT, LX_FH_SEEK, LX_FS_FANOTIFY, LX_PERS_FREEBSD};
use crate::walk::{self, Backend, Walked};

const ENOTDIR: i64 = -20;
const EINVAL: i64 = -22;
const ERANGE: i64 = -34;
const EFAULT: i64 = -14;
const ENAMETOOLONG: i64 = -36;

/// Whether call `cx` comes from a FreeBSD program.
pub fn is_fbsd(cx: &Cx) -> bool {
    cx.c.pers == LX_PERS_FREEBSD
}

/// Writes Linux `struct stat` bytes `l` to the caller's `out`: as they are, or as FreeBSD's
/// 224-byte `struct stat` for a FreeBSD caller.
pub fn out_stat(cx: &Cx, out: u64, l: &[u8]) -> Result<(), i64> {
    if is_fbsd(cx) {
        cx.copy_out(out, &fbsd::stat_from_linux(l))
    } else {
        cx.copy_out(out, l)
    }
}

/// Writes Linux `struct statfs` bytes `l` to the caller's `out`: as they are, or as FreeBSD's
/// 2,344-byte `struct statfs` (mounted on `on`) for a FreeBSD caller.
pub fn out_statfs(cx: &Cx, out: u64, l: &[u8], on: &[u8]) -> Result<(), i64> {
    if is_fbsd(cx) {
        cx.copy_out(out, &fbsd::statfs_from_linux(l, from_name(l), on, 0))
    } else {
        cx.copy_out(out, l)
    }
}

/// `f_mntfromname` of a file system by its type (Linux `f_type`).
fn from_name(l: &[u8]) -> &'static [u8] {
    match u64::from_le_bytes(l[0..8].try_into().unwrap()) {
        0x2fc1_2fc1 => b"hydrapool",
        0x0102_1994 => b"tmpfs",
        0x1cd1 => b"devfs",
        0x9fa0 => b"procfs",
        _ => b"none",
    }
}

/// FreeBSD `fstat(fd)` of a descriptor that is not one of this service's handles (a pipe,
/// a terminal, a socket, a device): the kernel's Linux stat of it (`LX_FH_KSTAT`), as
/// FreeBSD's, to `out`.
pub fn kstat(cx: &Cx, fd: u64, out: u64) -> Result<i64, i64> {
    let mut l = [0u8; fbsd::LINUX_STAT_SIZE];
    sys::lx_obj(LX_FH_KSTAT, cx.id, fd, l.as_mut_ptr() as u64)?;
    // (an object without an inode of its own is the caller's: the kernel's answer names the
    // service that asked)
    if u64::from_le_bytes(l[0..8].try_into().unwrap()) == 0xd {
        l[28..32].copy_from_slice(&cx.c.euid.to_le_bytes());
        l[32..36].copy_from_slice(&cx.c.egid.to_le_bytes());
    }
    cx.copy_out(out, &fbsd::stat_from_linux(&l))?;
    Ok(0)
}

/// Serves FreeBSD private number `nr` (`None`: not one of them).
pub fn serve(cx: &Cx) -> Option<Result<i64, i64>> {
    use crate::proto::{LX_FBSD_FPATHCONF, LX_FBSD_GETDIRENTRIES, LX_FBSD_GETFSSTAT, LX_FBSD_PATHCONF, LX_FBSD_REALPATHAT};
    Some(match cx.nr {
        LX_FBSD_GETDIRENTRIES => getdirentries(cx),
        LX_FBSD_GETFSSTAT => getfsstat(cx),
        LX_FBSD_PATHCONF => pathconf(cx),
        LX_FBSD_FPATHCONF => fpathconf(cx),
        LX_FBSD_REALPATHAT => realpathat(cx),
        _ => return None,
    })
}

// ----------------------------------------------------------------------
// getdirentries
// ----------------------------------------------------------------------

/// `getdirentries(fd, buf, nbytes, basep)`.
fn getdirentries(cx: &Cx) -> Result<i64, i64> {
    let c = &cx.c;
    ctxt::check(c, LX_FS_FANOTIFY)?;
    if crate::notify::fan_any() {
        return Err(KERNEL);
    }
    let [fd, buf, nbytes, basep, ..] = cx.args;
    let nbytes = (nbytes as usize).min(1 << 20);
    let n = ctxt::handle(c)?;
    if c.at_kind == LX_AT_FILE || !ctxt::BE.getattr(n)?.is_dir() {
        return Err(ENOTDIR);
    }
    let cookie = c.fh_off;
    // (FreeBSD records are at least 32 bytes)
    let entries = crate::zfs::readdir(n.ino, cookie, (nbytes / 32).clamp(1, 1024))?;
    let (out, next) = dirents(&entries, nbytes, cookie);
    if out.is_empty() && !entries.is_empty() {
        return Err(EINVAL); // a buffer too small for the next entry
    }
    // Everything the caller gets is written before the position moves: a failed copy loses
    // no entries
    if !out.is_empty() {
        cx.copy_out(buf, &out)?;
    }
    if basep != 0 {
        cx.copy_out(basep, &cookie.to_le_bytes())?;
    }
    if next != cookie {
        sys::lx_obj(LX_FH_SEEK, cx.id, fd, next)?;
    }
    Ok(out.len() as i64)
}

/// FreeBSD `struct dirent` records of `entries` that fit in `cap` bytes, and the position
/// after the last one taken (`cookie` if none was).
pub fn dirents(entries: &[crate::fs::fsproto::ReaddirEntry], cap: usize, cookie: u64) -> (Vec<u8>, u64) {
    let mut out = Vec::with_capacity(cap.min(1 << 16));
    let mut next = cookie;
    for e in entries {
        if !fbsd::push_dirent(&mut out, cap, e.ino, e.next_cookie, e.dtype, &e.name) {
            break;
        }
        next = e.next_cookie;
    }
    (out, next)
}

// ----------------------------------------------------------------------
// getfsstat
// ----------------------------------------------------------------------

/// `getfsstat(buf, bufsize, mode)`: the caller's root file system (the pool, or the tmpfs
/// its root is on); `buf` NULL: how many there are.
fn getfsstat(cx: &Cx) -> Result<i64, i64> {
    let c = &cx.c;
    ctxt::check(c, 0)?;
    let [buf, size, ..] = cx.args;
    if buf == 0 {
        return Ok(1);
    }
    if (size as usize) < fbsd::STATFS_SIZE {
        return Ok(0);
    }
    let k = ctxt::call(c)?;
    let l = super::stat::statfs_bytes(c, k.who.root)?;
    let b = fbsd::statfs_from_linux(&l, from_name(&l), b"/", fbsd::MNT_ROOTFS);
    cx.copy_out(buf, &b)?;
    Ok(1)
}

// ----------------------------------------------------------------------
// pathconf
// ----------------------------------------------------------------------

/// FreeBSD's `_PC_*` value `name` for an object of mode `mode` (`Err(EINVAL)`: no such
/// variable).
pub fn pc_value(name: u64, mode: u32) -> Result<i64, i64> {
    let fifo = mode & 0o170000 == 0o010000;
    Ok(match name {
        1 => 32767,                     // _PC_LINK_MAX
        2 | 3 => 255,                   // _PC_MAX_CANON, _PC_MAX_INPUT
        4 => 255,                       // _PC_NAME_MAX
        5 => 1024,                      // _PC_PATH_MAX
        6 => if fifo { 512 } else { 512 }, // _PC_PIPE_BUF (FreeBSD's PIPE_BUF)
        7 | 8 => 1,                     // _PC_CHOWN_RESTRICTED, _PC_NO_TRUNC
        9 => 0xff,                      // _PC_VDISABLE
        10 => 4096,                     // _PC_ALLOC_SIZE_MIN
        12 => 64,                       // _PC_FILESIZEBITS
        14 | 16 | 17 => 4096,           // _PC_REC_INCR/MIN_XFER_SIZE, _PC_REC_XFER_ALIGN
        15 => 1 << 20,                  // _PC_REC_MAX_XFER_SIZE
        18 => 1024,                     // _PC_SYMLINK_MAX
        53..=55 => -1,                  // _PC_ASYNC_IO, _PC_PRIO_IO, _PC_SYNC_IO: no limit
        59 | 64 => 0,                   // _PC_ACL_EXTENDED, _PC_ACL_NFS4: no ACLs to show
        60 => 0,                        // _PC_ACL_PATH_MAX
        61..=63 => 0,                   // _PC_CAP_PRESENT, _PC_INF_PRESENT, _PC_MAC_PRESENT
        _ => return Err(EINVAL),
    })
}

/// `pathconf(path, name)`, `lpathconf` (`args[2]` = 1).
fn pathconf(cx: &Cx) -> Result<i64, i64> {
    let c = &cx.c;
    ctxt::check(c, 0)?;
    let path = ctxt::path(cx, cx.args[0], false)?;
    let k = ctxt::call(c)?;
    let mode = match k.find(c, &path, cx.args[2] == 0) {
        Ok((_, attr)) => attr.mode,
        // (a name another service serves, `/proc` or `/dev/pts`: a directory's values)
        Err(e) if e == KERNEL || super::is_redirect(e) => 0o040000,
        Err(e) => return Err(e),
    };
    pc_value(cx.args[1], mode)
}

/// `fpathconf(fd, name)`: any descriptor (a handle's own mode; others as files, a FIFO's
/// `_PC_PIPE_BUF` the same).
fn fpathconf(cx: &Cx) -> Result<i64, i64> {
    let c = &cx.c;
    let mode = match ctxt::handle(c) {
        Ok(n) => ctxt::BE.getattr(n).map(|a| a.mode).unwrap_or(0o100000),
        Err(_) => 0o100000,
    };
    pc_value(cx.args[1], mode)
}

// ----------------------------------------------------------------------
// __realpathat
// ----------------------------------------------------------------------

/// `__realpathat(fd, path, buf, size, flags)`: the path the walk took, from the caller's
/// root (links resolved, `.` and `..` gone); the walk must end at an existing object.
fn realpathat(cx: &Cx) -> Result<i64, i64> {
    let c = &cx.c;
    ctxt::check(c, 0)?;
    let [_, path_ptr, buf, size, flags, _] = cx.args;
    if flags != 0 {
        return Err(EINVAL);
    }
    if buf == 0 {
        return Err(EFAULT);
    }
    let path = ctxt::path(cx, path_ptr, false)?;
    let k = ctxt::call(c)?;
    let start = k.start(c, &path)?;
    let track = match walk::walk_track(&k.w, &k.who, start, &path, 0)? {
        (Walked::Found { .. }, t) => t,
        (Walked::Redirect(_), _) => return Err(EINVAL),
    };
    if !track.abs {
        // (relative to a directory whose own path this service does not know: the C
        // library's fallback resolves it)
        return Err(EINVAL);
    }
    let mut text = track.text();
    text.push(0);
    if text.len() > 1024 {
        return Err(ENAMETOOLONG);
    }
    if text.len() > size as usize {
        return Err(ERANGE);
    }
    cx.copy_out(buf, &text)?;
    Ok(0)
}

/// Whether `walk` and `Backend` are used (the walker type of `ctxt::call`).
#[allow(dead_code)]
fn _uses(w: &dyn Backend) -> &dyn Backend {
    w
}
