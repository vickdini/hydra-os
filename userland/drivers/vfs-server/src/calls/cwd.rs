//! `chdir` and `fchdir` (wave 10, Group V2; the kernel's `NR_CHDIR`/`NR_FCHDIR`): the walk
//! or the handle, the checks (a directory, search permission, the access policies), then
//! `LX_FH_CHDIR`: the kernel sets the caller's working directory handle and its path (shown
//! by `getcwd`) from the path the walk took ([`crate::walk::Track`]: symbolic links
//! resolved, as the kernel's `dir_path` had it).

use hydra_rt::svcrt::Cx;
use hydra_rt::sys;

use super::ctxt;
use super::rules;
use crate::perm::MAY_EXEC;
use crate::proto::{LxFhDesc, LX_FH_CHDIR};
use crate::walk::{self, Walked};

const EACCES: i64 = -13;
const AT_FDCWD: i32 = -100;

/// `chdir(path)`.
pub fn chdir(cx: &Cx) -> Result<i64, i64> {
    let c = &cx.c;
    ctxt::check(c, 0)?;
    let path = ctxt::path(cx, cx.args[0], false)?;
    let mut k = ctxt::call(c)?;
    // wave24 24-O review 2: the kernel refused the directory the walk found (a newer object
    // under its number, `STALE`; what was cached of it is gone): walked once more, past the
    // caches, as an open is made again; `ENOENT` only if that walk's directory is refused too
    for again in [false, true] {
        k.w.nocache |= again;
        let start = k.start(c, &path)?;
        let (n, attr, track) = match walk::walk_track(&k.w, &k.who, start, &path, 0)? {
            (Walked::Found { node, attr }, t) => (node, attr, t),
            // (wave13 GKW: a directory another service serves, `/proc`: its)
            (Walked::Redirect(r), _) => return Err(super::pseudo_redirect(c, &r)),
        };
        match enter(cx, &k.who, n, &attr, gen_of(n, &attr), &path, &track.text(), AT_FDCWD) {
            Err(STALE) => continue,
            r => return r,
        }
    }
    Err(rules::ENOENT)
}

/// wave24 24-O: [`enter`]'s answer when the kernel refused the directory for a newer object
/// under its number (never a call's answer: [`chdir`] walks again).
const STALE: i64 = i64::MIN + 0x2403;

/// The generation the kernel checks of directory `n` (0, no check, for a FUSE directory).
fn gen_of(n: crate::ctx::Node, attr: &crate::fs::fsproto::Attr) -> u64 {
    if crate::fuse::wire::split(n.ino).is_some() {
        0
    } else {
        attr.generation
    }
}

/// `fchdir(fd)`.
pub fn fchdir(cx: &Cx) -> Result<i64, i64> {
    let c = &cx.c;
    ctxt::check(c, 0)?;
    let k = ctxt::call(c)?;
    let n = ctxt::handle(c)?;
    let attr = ctxt::attr_of(c, n)?; // wave11 GF: (a FUSE directory's too)
    // (the shown path is the handle's own: `LX_FHP_AT` with nothing after it; wave24 24-O
    // review 2: no generation check, the descriptor holds its object, and a cached attribute
    // of an older generation must not fail it)
    match enter(cx, &k.who, n, &attr, 0, b"", b"", cx.args[0] as i32) {
        Err(STALE) => Err(rules::ENOENT),
        r => r,
    }
}

/// Makes directory `n` (attributes `attr`, named `named` by the caller) the caller's working
/// directory, shown as `shown` (relative to the working directory, or to descriptor `fd`
/// when that is not `AT_FDCWD`).
/// (wave24 24-O: `gen`, the generation the kernel checks, 0: none; refused: [`STALE`])
fn enter(cx: &Cx, who: &crate::ctx::Ctx, n: crate::ctx::Node, attr: &crate::fs::fsproto::Attr, gen: u64, named: &[u8], shown: &[u8], fd: i32) -> Result<i64, i64> {
    let c = &cx.c;
    if !attr.is_dir() {
        return Err(rules::ENOTDIR);
    }
    // (wave11 GF: a FUSE directory too: the kernel takes vfs-server's FUSE inodes as working
    // directories)
    let acl = ctxt::acl_of(n, attr)?;
    if !ctxt::allowed(who, attr, acl.as_deref(), c.euid, c.egid, MAY_EXEC, named)? {
        return Err(EACCES);
    }
    let mut d: LxFhDesc = rules::handle_desc(c, n.ino, n.mnt, true, 0, shown, fd)?;
    // wave24 24-O: the kernel checks the directory's generation (a newer object under the
    // number: what is cached of the number goes, `STALE`)
    d.gen = gen;
    match sys::lx_obj(LX_FH_CHDIR, cx.id, &d as *const LxFhDesc as u64, 0) {
        Err(crate::fs::fsproto::ESTALE) if gen != 0 => {
            crate::cache::CACHE.forget_object(n.ino);
            super::STALE_INSTALLS.fetch_add(1, core::sync::atomic::Ordering::Relaxed);
            Err(STALE)
        }
        r => r.map(|_| 0),
    }
}
