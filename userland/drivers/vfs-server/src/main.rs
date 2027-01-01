//! # vfs-server: the file service (wave 7)
//!
//! The ring-3 service that owns names, mounts, permissions and the changes to files, next to
//! zfs-server, which stays the ZFS back end (`docs/vfs-design.md`, the user's decisions 9 and
//! 19-24). The kernel routes file calls here by number (service `LXS_VFS`, endpoint
//! [`ENDPOINT_VFS_SERVER`]); the descriptor table stays in the kernel as a table of handles.
//!
//! This is the core (Group 7-1): the service on `svcrt` (workers on the kernel's direct
//! switch), the path walk ([`walk`]), the name/attribute/link caches ([`cache`]), the
//! zfs-server client ([`zfs`], in vfs-server's own window), mount crossing and the redirect
//! answer for mounts other services serve ([`walk::Mounts`]; 7-3's `mount.rs` tables). Its own call, `LX_VFS_WALK_NR`, walks
//! a path and says what it found (the walk test compares it with the kernel's `stat`); the
//! file calls themselves come with Group 7-2 (`calls/`), the mount tables with 7-3.
//!
//! ## Restarts
//! The caches are refilled from zfs-server. The mount tables of every namespace and the
//! `tmpfs` trees (their data in kept memory objects) are kept across restarts (Group 7-6:
//! [`kept`], [`recover`]). Open files, mappings, the cwd and root are kernel handles and
//! survive by design; while the server is down the kernel answers its calls, calls it was
//! serving are sent again if they change nothing, a change in flight fails with `EIO`.

#![no_std]
#![no_main]
// The walk, cache, mount and zfs-client interface is wider than the core uses: 7-2's calls
// and 7-3's mounts build on it (NOTES.md, wave 7)
#![allow(dead_code)]

extern crate alloc;

mod be;
// wave7 G7-2: the file calls (stat family, access, readlink, getdents, open, changes)
mod calls;
mod cache;
mod ctx;
mod lock;
// wave7 G7-3 begin: mount tables and tmpfs
mod kmounts; // wave7 G7-7: the kernel's mount tables as the calls walk them
mod mount;
mod mountcalls;
mod mtab;
// wave8 GF begin: the mount changes vfs-server decides, on the kernel's table format
mod ktab;
#[path = "../../../../src/compat/linux/mntrec.rs"]
mod mntrec;
// wave10 GV2: which tree (`/sys`, `/dev`) a path is in, shared with the kernel
#[path = "../../../../src/lx/fstree.rs"]
mod fstree;
// wave8 GF end
mod tmpfs;
mod tmpfs_mem;
// wave7 G7-3 end
// wave7 G7-6 begin: kept state across restarts
mod kept;
mod locks;
mod recover;
// wave7 G7-6 end
mod perm;
// wave9 G6b-3: Landlock and ABAC for forwarded callers
mod policy;
mod walk;
// wave9 G6b-1: inotify and fanotify
mod notify;
// wave7 G7-5 begin: files for the other services (execve, socket nodes)
mod xfile;
mod xpath;
// wave7 G7-5 end
mod zfs;
// wave9 G6b-2: FUSE served here
mod fuse;
mod overlay; // w27-c: the overlay file system's logic (served by `fuse::internal`)
// wave9 GM: in-memory tmpfs files (sizes and times from the kernel)
mod tmem;
// wave22 22-C: the kernel's path cache (fills and forgets)
mod pcfill;

/// The kernel's protocol (message codes, `LxCall`, service ids).
pub use hydra_rt::protocol as proto;

/// The ZFS request protocol, shared with the kernel and zfs-server.
pub mod fs {
    /// On-disk types (the protocol's attribute types use them).
    #[allow(dead_code)]
    #[path = "../../../../../src/fs/zfs/types.rs"]
    pub mod types;
    /// The requests and their encoding.
    #[allow(dead_code)]
    #[path = "../../../../../src/fs/zfs/fsproto.rs"]
    pub mod fsproto;
    /// wave23 23-D: the kernel's path to it (`lx/pcache_core.rs`, compiled here too, names it)
    pub mod zfs {
        pub use super::fsproto;
    }
}

use alloc::vec::Vec;
use core::sync::atomic::{AtomicU64, Ordering};

use hydra_rt::svccall::DcallArgs;
use hydra_rt::svcrt::{self, Answer, Cx, Event};
use hydra_rt::{println, sys};
use proto::*;


use crate::be::ZfsBackend;
use crate::cache::CACHE;
use crate::ctx::{Ctx, Node};
use crate::walk::{Redirect, Start, Walked};

hydra_rt::entry!(main);

const EINVAL: i64 = -22;
const ENOENT: i64 = -2;
const ENOSYS: i64 = -38;
const EXDEV: i64 = -18;
const ENAMETOOLONG: i64 = -36;
/// `AT_FDCWD`.
const AT_FDCWD: i64 = -100;
/// What the kernel puts in `LxCall::root`/`cwd` when it cannot describe them (a root or
/// working directory in a mount: 7-3's tables) — `wave7 G7-1`'s temporary fill.
const CTX_UNKNOWN: u64 = u64::MAX;

/// The notification ring's "dropped" word (entries lost to a full ring) last seen; held
/// while the caches are forgotten, so no worker goes on before that is done.
static DROPPED_SEEN: lock::YLock<u64> = lock::YLock::new(0);
/// Where the ring's header is.
static RING: AtomicU64 = AtomicU64::new(0);

fn main(args: &[&str]) {
    if let Some(n) = args.iter().find_map(|a| a.strip_prefix("cache=")).and_then(|n| n.parse::<usize>().ok()) {
        CACHE.set_cap(n);
    }
    let cfg = svcrt::Config { name: "vfs-server", endpoint: ENDPOINT_VFS_SERVER, workers: svcrt::workers_arg(args, 4), subscribe: None };
    // wave7 G7-3: the initial namespace's mount table, before any worker or note can ask
    // (the pool root is set when zfs-server answers)
    mount::install_boot(0);
    let mut svc = match svcrt::start(&cfg, serve) {
        Ok(s) => s,
        Err(e) => {
            println!("[vfs-server] cannot start: {}", e);
            sys::exit_group(1);
        }
    };
    let win = svc.window().as_mut_ptr();
    zfs::init(win);
    RING.store(win as u64 + LX_NOTES_OFF as u64, Ordering::Release);
    svcrt::notes::init(win, on_note);
    svcrt::objs::init(svc.area, ENDPOINT_VFS_SERVER);
    // wave9 G6b-2: the FUSE connections of the previous instance (its /dev/fuse objects)
    match fuse::restart_init() {
        (0, 0) => {}
        (n, d) => println!("[vfs-server] FUSE: {} connections taken back, {} objects dropped", n, d),
    }
    // The first request of this instance has no parameters (`FS_ROOT`), and it is made before
    // any call can come: a request of a previous instance that zfs-server may still be
    // serving finishes first (it writes its reply into our part of the window), so no later
    // request's bytes are overwritten by that stale reply
    // (until it is answered: going online earlier would let a worker's request be
    // overwritten; zfs-server may still be starting at boot)
    // wave7 G7-6 begin: what the previous instance kept (before any call can come)
    match recover::open() {
        recover::Found::Fresh => println!("[vfs-server] no kept state: boot mount table"),
        recover::Found::Restored { gen, spaces, tmpfs, files, missing, freed } => println!(
            "[vfs-server] restart {}: kept state of generation {} taken back: {} mount tables, {} tmpfs instances, {} tmpfs files with data ({} missing, {} left by the crash freed)",
            recover::restarts(),
            gen,
            spaces,
            tmpfs,
            files,
            missing,
            freed
        ),
        recover::Found::Damaged => println!("[vfs-server] kept state damaged (both slots fail their checks): boot mount table"),
        recover::Found::NoKept(e) => println!("[vfs-server] no kept-state objects ({}): nothing will survive a restart", e),
    }
    // wave7 G7-6 end
    // wave9 G6b-1: inotify instances and fanotify groups of the previous instance (their
    // objects and watches), before any call can come
    notify::start(win);
    let mut root = zfs::root();
    for _ in 0..120 {
        if root.is_ok() {
            break;
        }
        sys::sleep_ms(500);
        root = zfs::root();
    }
    // wave11 GK: the claims before going online (were after it): a call made meanwhile
    // waits for this instance (the kernel's first-start wait) instead of reaching the kernel
    // wave7 G7-2: the calls go to vfs-server from now on (`calls=0`: none, `calls=4,6,..`: these)
    // wave13 SA: only the real cgroup tree reaches the kernel's table of groups
    calls::served::CG_FETCH.call_once(|| calls::change::cgroup_root_ino);
    calls::served::CG_STRICT.store(true, core::sync::atomic::Ordering::Relaxed);
    println!("[vfs-server] {} file calls claimed", calls::claim_all(args));
    // wave7 G7-3: the mount calls moved so far (`mcalls=0`: none)
    println!("[vfs-server] {} mount calls claimed", mountcalls::claim_all(args));
    // wave9 G6b-1 (`notify=0`: none)
    println!("[vfs-server] {} inotify/fanotify calls claimed", notify::claim(args));
    if let Err(e) = svc.online() {
        println!("[vfs-server] cannot go online: {}", e);
        sys::exit_group(1);
    }
    // wave7 G7-3: the pool root of the boot table, once zfs-server answers (else again below)
    let mut root_known = root.map(mount::set_pool_root).unwrap_or(false);
    // wave7 G7-6: namespaces made or gone while no instance was online (the notes posted
    // since going online first: they are older than the list)
    take_notes(u64::MAX);
    let (dropped, added) = recover::resync();
    if dropped + added > 0 {
        println!("[vfs-server] mount namespaces resynced: {} tables dropped, {} added", dropped, added);
    }
    recover::save();
    match root {
        Ok(r) => println!("[vfs-server] online: {} workers, caches of {} entries, pool root {}", cfg.workers, CACHE.cap(), r),
        Err(e) => println!("[vfs-server] online ({} workers); zfs-server not answering yet ({})", cfg.workers, e),
    }
    loop {
        match svc.recv(100) {
            Event::Request(id, _req) => svc.reply(id, &hydra_rt::Message::new(MSG_LX_REPLY as u64, [ENOSYS as u64, 0, 0, 0])),
            Event::Notify(_) | Event::Idle => {}
        }
        take_notes(u64::MAX);
        svcrt::objs::flush(); // wave9 G6b-1: readiness of the notify objects
        // wave7 G7-3
        if !root_known {
            root_known = zfs::root().map(mount::set_pool_root).unwrap_or(false);
        }
    }
}

// wave9 G6b-2 begin
/// Runs call `call` again after a FUSE daemon answered what its walk waited for, and
/// completes it (or leaves it waiting for the next answer).
pub fn rerun(call: &LxCall) {
    let cx = Cx::from_call(call, core::ptr::null_mut());
    // (wave11 GF: the mount calls wait for a FUSE daemon too)
    // (wave17 GB, review 1: and inotify_add_watch on a FUSE file, `notify::add_watch`)
    let watch = || if call.nr == 254 { notify::serve(&cx).inspect(|_| svcrt::objs::flush()) } else { None };
    let (r, flags) = watch().or_else(|| calls::serve(&cx)).or_else(|| mountcalls::serve(&cx)).unwrap_or((ENOSYS, 0));
    if flags & LX_REPLY_PENDING != 0 {
        return;
    }
    // (nothing happened yet: the kernel answers the call, as for a redirect to service 0)
    let r = if flags & LX_REPLY_REDIRECT != 0 { LX_REDIRECTED } else { r };
    let _ = sys::lx_complete(call.id, r);
}
// wave9 G6b-2 end

/// Takes the notifications posted before `seq` (`u64::MAX`: all), and forgets everything if
/// some were lost to a full ring.
fn take_notes(seq: u64) {
    let ring = RING.load(Ordering::Acquire);
    let mut overflow = false;
    if ring != 0 {
        let mut seen = DROPPED_SEEN.lock();
        // SAFETY: the ring header in the mapped window (word 2: entries dropped, written by
        // the kernel under its ring lock; an aligned u64). Read under the lock: a worker
        // with an older count never sets it back
        let dropped = unsafe { (*((ring as *const u64).add(2) as *const AtomicU64)).load(Ordering::Acquire) };
        if dropped != *seen {
            // w31-m: what filled the ring (the entries still in it), once per loss
            let (n, ino, k) = svcrt::notes::census(LX_NOTE_FSCHANGE);
            let (ev, evino, evk) = svcrt::notes::census(LX_NOTE_FSEVENT);
            println!(
                "[vfs-server] notes ring: {} entries lost; in it: fschange {} (most: inode {:#x} x{}), fsevent {} + fsdata {} (most: inode {:#x} x{}), fork {} exec {} exit {} close {} mntns {} other {}",
                dropped - *seen,
                n[LX_NOTE_FSCHANGE as usize],
                ino,
                k,
                ev[LX_NOTE_FSEVENT as usize],
                ev[LX_NOTE_FSDATA as usize],
                evino,
                evk,
                n[LX_NOTE_FORK as usize],
                n[LX_NOTE_EXEC as usize],
                n[LX_NOTE_EXIT as usize],
                n[LX_NOTE_CLOSE as usize],
                n[LX_NOTE_MNTNS as usize],
                n.iter().sum::<u32>()
                    - [LX_NOTE_FSCHANGE, LX_NOTE_FSEVENT, LX_NOTE_FSDATA, LX_NOTE_FORK, LX_NOTE_EXEC, LX_NOTE_EXIT, LX_NOTE_CLOSE, LX_NOTE_MNTNS].iter().map(|&x| n[x as usize]).sum::<u32>()
            );
            CACHE.forget_all();
            policy::names_changed(0); // wave9 G6b-3
            // wave7 G7-3: lost namespace notes (wave7 G7-6: compared with the kernel's list of
            // live namespaces, instead of forgetting every table but the initial one; after
            // the notes still in the ring are taken, so none older than the list comes after)
            *seen = dropped;
            overflow = true;
        }
    }
    if seq == u64::MAX || overflow {
        svcrt::notes::drain_all();
    } else {
        svcrt::notes::drain_to(seq);
    }
    // wave7 G7-6 (saves when it changed something)
    if overflow {
        let _ = recover::resync();
        notify::lost_events(); // wave9 G6b-1: the kernel's event records may be among them
    }
}

/// One notification: the kernel changed the file system (`LX_NOTE_FSCHANGE`).
fn on_note(kind: u64, a: u64, b: u64, c: u64) {
    // wave9 G6b-1 begin: the kernel's file events, and the notify objects' close and
    // interrupt notes
    if notify::on_note(kind, a, b, c) {
        return;
    }
    if kind == LX_NOTE_CLOSE && notify::closed(a as u32, b as u32) {
        return;
    }
    if kind == LX_NOTE_INTERRUPT && notify::interrupted(a) {
        return;
    }
    // wave9 G6b-1 end
    // wave9 G6b-2 begin: the daemons' /dev/fuse descriptors
    if kind == LX_NOTE_CLOSE && b == LX_OBJ_KIND_FUSE as u64 {
        fuse::on_close(a as u32);
        return;
    }
    if kind == LX_NOTE_INTERRUPT {
        fuse::on_interrupt(a);
        return;
    }
    // wave9 G6b-2 end
    // wave7 G7-3: mount namespaces made and gone (the tables and tmpfs instances follow)
    if kind == LX_NOTE_MNTNS {
        // wave7 G7-7: a namespace that is gone takes its table copy with it
        if b == u64::MAX {
            kmounts::forget(a as u32);
        }
        // wave7 G7-6: one at a time with a resync (see `recover::resync`)
        let _sync = recover::NS_SYNC.lock();
        mount::on_mntns(a, b, &mut *tmpfs_mem::STORE.lock());
        recover::save();
        return;
    }
    if kind == LX_NOTE_FSCHANGE {
        policy::names_changed(a); // wave9 G6b-3
        if a == 0 {
            // wave7 G7-2: 0 = names and attributes anywhere (link counts change with names)
            CACHE.forget_all();
        } else {
            CACHE.forget_object(a);
        }
    }
}

/// Serves one forwarded call.
fn serve(c: &LxCall, page: *mut u8) -> Answer {
    let a = serve_call(c, page);
    pcfill::flush(c); // wave22 22-C: the steps the kernel's path cache asked for
    a
}

fn serve_call(c: &LxCall, page: *mut u8) -> Answer {
    take_notes(c.note_seq);
    let cx = Cx::from_call(c, page);
    // wave9 G6b-1: inotify, fanotify (and their objects)
    if let Some(a) = notify::serve(&cx) {
        svcrt::objs::flush();
        return a;
    }
    // wave9 G6b-2 begin: FUSE (the kernel's operations on FUSE inodes, the daemons' devices)
    if c.nr == LX_KCALL_FUSE {
        return fuse::kcall(&cx);
    }
    if c.nr == LX_KCALL_DEVOPEN {
        return fuse::dev_open(&cx, c.args[1]);
    }
    if c.obj != LX_OBJ_NONE && matches!(c.nr, 0 | 1 | 16 | 19 | 20) {
        return fuse::dev_call(&cx);
    }
    // wave9 G6b-2 end
    // wave7 G7-2
    if let Some(a) = calls::serve(&cx) {
        return a;
    }
    // wave7 G7-3
    if let Some(a) = mountcalls::serve(&cx) {
        return a;
    }
    let r = match c.nr {
        // wave7 G7-6: the kept-state test hook
        LX_VFS_WALK_NR if cx.args[2] & LX_VFS_KTEST != 0 => recover::ktest(&cx, cx.args[0], cx.args[3]),
        LX_VFS_WALK_NR => return walk_call(&cx, page),
        LX_DCALL_NR => dcall(&cx),
        _ => ENOSYS,
    };
    (r, 0)
}

/// The pool-root-relative node of a kernel context word (`LxCall::root`/`cwd`: an object
/// number in the root's own tree, 0 for the pool root).
fn ctx_node(v: u64) -> Result<Node, i64> {
    match v {
        CTX_UNKNOWN => Err(EXDEV),
        0 => Ok(Node::new(0, zfs::root()?)),
        i => Ok(Node::new(0, i)),
    }
}

/// `LX_VFS_WALK_NR(dirfd, path, flags, out)`.
fn walk_call(cx: &Cx, page: *mut u8) -> Answer {
    let [dirfd, path, flags, out, _, _] = cx.args;
    let r = (|| -> Result<Answer, i64> {
        let path = cx.user_cstr(path)?;
        let root = ctx_node(cx.c.root)?;
        // (an absolute path needs no start)
        let cwd = if path.first() == Some(&b'/') {
            root
        } else if dirfd as i32 as i64 != AT_FDCWD {
            // (directory descriptors come with 7-2's `at_ino`)
            return Err(EINVAL);
        } else {
            ctx_node(cx.c.cwd)?
        };
        let who = Ctx::from_call(&cx.c, root);
        let mut o = LxVfsWalkOut::default();
        let before = zfs::REQUESTS.load(Ordering::Relaxed);
        let be = ZfsBackend { nocache: flags & LX_VFS_NOCACHE != 0, ns: who.ns };
        let w = walk::walk(&be, &who, Start::At(cwd), &path, if flags & LX_VFS_NOFOLLOW != 0 { walk::NOFOLLOW } else { 0 })?;
        o.zfs_requests = zfs::REQUESTS.load(Ordering::Relaxed) - before;
        match w {
            Walked::Found { node, attr } => {
                o.ino = attr.ino;
                o.mnt = node.mnt as u64;
                o.mode = attr.mode as u64;
                o.nlink = attr.nlink as u64;
                o.uid = attr.uid as u64;
                o.gid = attr.gid as u64;
                o.rdev = attr.rdev;
                o.size = attr.size;
            }
            Walked::Redirect(r) => {
                let (obj, tail) = redirect_words(&r);
                if flags & LX_VFS_NOREDIR == 0 {
                    return Ok(svcrt::redirect(page, r.svc, obj, tail));
                }
                o.redir_svc = r.svc as u64;
                o.redir_obj = obj;
                o.redir_tail = tail as u64;
            }
        }
        // SAFETY: a plain repr(C) struct of u64s
        let bytes = unsafe { core::slice::from_raw_parts(&o as *const LxVfsWalkOut as *const u8, core::mem::size_of::<LxVfsWalkOut>()) };
        cx.copy_out(out, bytes)?;
        Ok((0, 0))
    })();
    r.unwrap_or_else(|e| (e, 0))
}

// ----------------------------------------------------------------------
// Redirect texts
// ----------------------------------------------------------------------

/// The rest of redirected paths that are not suffixes of their argument: `(ticket, text)`,
/// the last [`TICKETS`] of them.
static TEXTS: lock::YLock<Vec<(u64, Vec<u8>)>> = lock::YLock::new(Vec::new());
static NEXT_TICKET: AtomicU64 = AtomicU64::new(1);
const TICKETS: usize = 256;

/// The redirect's `(obj, tail)` words (a text gets a ticket).
fn redirect_words(r: &Redirect) -> (u64, u32) {
    match r.tail {
        Some(t) => (r.obj & 0xFFFF_FFFF, t),
        None => {
            let ticket = NEXT_TICKET.fetch_add(1, Ordering::Relaxed) & 0xFFFF_FFFF;
            let mut t = TEXTS.lock();
            if t.len() >= TICKETS {
                t.remove(0);
            }
            t.push((ticket, r.text.clone()));
            ((r.obj & 0xFFFF_FFFF) | ticket << 32, LX_VFS_TAIL_TEXT)
        }
    }
}

/// A direct call from another service.
fn dcall(cx: &Cx) -> i64 {
    let a = DcallArgs::of(&cx.c);
    // wave7 G7-5: execve's files, socket nodes
    if let Some(r) = xfile::dcall(cx, &a) {
        return r;
    }
    match a.op {
        LX_DCALL_OP_NULL => 0,
        LX_VFS_OP_REDIR_TEXT => {
            let Ok(b) = cx.copy_in(a.input, 8.min(a.input_len)) else { return EINVAL };
            if b.len() < 8 {
                return EINVAL;
            }
            let ticket = Cx::u64_at(&b, 0) >> 32;
            // (a ticket is good for one fetch: the target asks once per redirected call)
            let text = {
                let mut t = TEXTS.lock();
                t.iter().position(|e| e.0 == ticket).map(|i| t.remove(i).1)
            };
            match text {
                Some(t) => {
                    let n = t.len().min(a.output_cap);
                    cx.copy_out_any(a.output, &t[..n]).map_or_else(|e| e, |()| t.len() as i64)
                }
                None => ENOENT,
            }
        }
        LX_VFS_OP_WALK => dcall_walk(cx, &a),
        _ => ENOSYS,
    }
}

/// `LX_VFS_OP_WALK`: a walk for another service (linux-server's `execve`, socket files).
fn dcall_walk(cx: &Cx, a: &DcallArgs) -> i64 {
    let head = core::mem::size_of::<LxVfsWalkIn>();
    let r = (|| -> Result<i64, i64> {
        if a.input_len <= head {
            return Err(EINVAL);
        }
        if a.input_len > head + walk::PATH_MAX {
            return Err(ENAMETOOLONG);
        }
        let b = cx.copy_in(a.input, a.input_len)?;
        // SAFETY: at least `head` bytes, a plain repr(C) struct
        let w: LxVfsWalkIn = unsafe { core::ptr::read_unaligned(b.as_ptr() as *const LxVfsWalkIn) };
        let path = &b[head..];
        let path = &path[..path.iter().position(|&c| c == 0).unwrap_or(path.len())];
        if w.root_mnt != 0 {
            return Err(EXDEV);
        }
        let root = ctx_node(w.root)?;
        let base = if path.first() == Some(&b'/') {
            root
        } else if w.base_mnt != 0 {
            return Err(EXDEV);
        } else {
            ctx_node(w.base)?
        };
        let mut who = Ctx::new(w.uid, w.gid, w.caps, root);
        who.ns = w.mnt_ns as u32;
        // (more groups than fit: refused, never cut: a dropped group could turn an ACL's
        // denial into an allow)
        if w.ngroups as usize > LX_GROUPS {
            return Err(EINVAL);
        }
        for &g in &w.groups[..w.ngroups as usize] {
            who = who.with_group(g);
        }
        let be = ZfsBackend { nocache: w.flags & LX_VFS_NOCACHE != 0, ns: who.ns };
        let mut o = LxVfsWalkOut::default();
        match walk::walk(&be, &who, Start::At(base), path, if w.flags & LX_VFS_NOFOLLOW != 0 { walk::NOFOLLOW } else { 0 })? {
            Walked::Found { node, attr } => {
                o.ino = attr.ino;
                o.mnt = node.mnt as u64;
                o.mode = attr.mode as u64;
                o.nlink = attr.nlink as u64;
                o.uid = attr.uid as u64;
                o.gid = attr.gid as u64;
                o.rdev = attr.rdev;
                o.size = attr.size;
            }
            Walked::Redirect(r) => {
                let (obj, tail) = redirect_words(&r);
                o.redir_svc = r.svc as u64;
                o.redir_obj = obj;
                o.redir_tail = tail as u64;
            }
        }
        // SAFETY: a plain repr(C) struct of u64s
        let bytes = unsafe { core::slice::from_raw_parts(&o as *const LxVfsWalkOut as *const u8, core::mem::size_of::<LxVfsWalkOut>()) };
        if a.output_cap < bytes.len() {
            return Err(EINVAL);
        }
        cx.copy_out_any(a.output, bytes)?;
        Ok(0)
    })();
    r.unwrap_or_else(|e| e)
}
