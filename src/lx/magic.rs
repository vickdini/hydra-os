//! # Magic links lx-proc follows (wave 13, Group KW)
//!
//! `/proc/<pid>/fd/<n>`, `exe`, `cwd` and `root` name objects, not paths. lx-proc decides a
//! call that follows one (an `open` of `/proc/self/fd/3`, a `stat` of `/proc/<pid>/exe`, a walk
//! through `/proc/<pid>/root/...`): it checks Linux's rule with the info primitive
//! [`LX_PX_MAYFOLLOW`] (the `ptrace` read rule; the kernel keeps an approval mark for the
//! caller's thread, [`approve`]) and answers with a redirect to [`LX_REDIR_MAGIC`]. The kernel
//! then ([`follow`]):
//!
//! - takes the mark (no mark: `EACCES`; the process changed meanwhile: `ESRCH`);
//! - for an object with a node in the file system (a pool or FUSE handle, a working directory,
//!   a root), sends the call on to the file service, starting at that node, in the target's
//!   mount namespace and root, with the part of the path below the link as its path (`.` for a
//!   directory itself, empty for a file itself: vfs-server's [`LX_VFS_MAGIC`] start);
//! - for an object named by a path the kernel keeps (`exe`, a device or terminal opened by
//!   name, a working directory under `/proc`), sends the call on with that path;
//! - for an object without a node (a pipe, a memfd, a socket, an epoll instance) answers the
//!   call from the object: re-opening it (a new end of a pipe, the same memfd), its `fstat`,
//!   `access`, `statfs`.
//!
//! A handle opened this way shows the link target's path (and, from another mount namespace,
//! keeps that namespace for the walks relative to it: `OpenFile::foreign`); the kernel keeps
//! the target's path for the call ([`note`]) and joins it when vfs-server installs the handle
//! with [`LX_FHP_MAGIC`].
//!
//! The rules of the path below a link are plain functions ([`below`], [`magic_text`]),
//! host-tested in `tests/host-w13-kw`.

use alloc::boxed::Box;
use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::vec::Vec;
use spin::Mutex;

use crate::fs::FileDescriptor;
use crate::ipc::protocol::{
    LxCall, LXS_VFS, LX_AT_CWD, LX_AT_DIR, LX_AT_FILE, LX_CALL_FHANSWER, LX_DATA_OFF, LX_DATA_SIZE, LX_FS_FOREIGN, LX_FS_MOUNTS, LX_MAGIC_CWD, LX_MAGIC_EXE, LX_MAGIC_FD,
    LX_MAGIC_ROOT, LX_OBJ_NONE, LX_VFS_MAGIC,
};
#[cfg(doc)]
use crate::ipc::protocol::{LX_FHP_MAGIC, LX_PX_MAYFOLLOW, LX_REDIR_MAGIC};
use crate::lx::copy::CopyBuf;

const ENOENT: i64 = -2;
const ESRCH: i64 = -3;
const ENXIO: i64 = -6;
const EACCES: i64 = -13;
const ENOTDIR: i64 = -20;
const EINVAL: i64 = -22;
const ENAMETOOLONG: i64 = -36;

// ----------------------------------------------------------------------
// The lock-free path's redirects, kept for the ordinary path
// ----------------------------------------------------------------------

use core::sync::atomic::{AtomicU64, Ordering};

/// Per CPU: `(thread, number, path argument words, redirect, tick)` of a magic redirect the
/// lock-free path got: the ordinary path follows it without asking the service again.
static MSTASH: [[AtomicU64; 7]; crate::arch::smp::MAX_CPUS] = [const { [const { AtomicU64::new(0) }; 7] }; crate::arch::smp::MAX_CPUS];

/// Keeps redirect `redir` of call (`tid`, `nr`, `args`) for [`take_stash`] on this CPU.
pub fn stash(tid: u64, nr: u64, args: &[u64; 6], redir: (u64, u64)) {
    let cpu = crate::arch::percpu::cpu().min(crate::arch::smp::MAX_CPUS - 1);
    let s = &MSTASH[cpu];
    s[1].store(nr, Ordering::Relaxed);
    s[2].store(args[0], Ordering::Relaxed);
    s[3].store(args[1], Ordering::Relaxed);
    s[4].store(redir.0, Ordering::Relaxed);
    s[5].store(redir.1, Ordering::Relaxed);
    s[6].store(crate::arch::pit::ticks(), Ordering::Relaxed);
    s[0].store(tid, Ordering::Release);
}

/// The redirect [`stash`] kept on this CPU for exactly this call (same thread, number, first
/// two arguments, within a tick); taken in any case.
pub fn take_stash(tid: u64, nr: u64, args: &[u64; 6]) -> Option<(u64, u64)> {
    let cpu = crate::arch::percpu::cpu().min(crate::arch::smp::MAX_CPUS - 1);
    let s = &MSTASH[cpu];
    if tid == 0 || s[0].load(Ordering::Acquire) != tid {
        return None;
    }
    s[0].store(0, Ordering::Relaxed);
    let fresh = crate::arch::pit::ticks().saturating_sub(s[6].load(Ordering::Relaxed)) <= 1;
    if !fresh || s[1].load(Ordering::Relaxed) != nr || s[2].load(Ordering::Relaxed) != args[0] || s[3].load(Ordering::Relaxed) != args[1] {
        return None;
    }
    Some((s[4].load(Ordering::Relaxed), s[5].load(Ordering::Relaxed)))
}

/// The answer of a call whose magic redirect came on the lock-free path (interrupts off): the
/// ordinary path sends the call again (`fileh::fast`).
pub const SLOW: i64 = -4120;

/// What a [`LX_REDIR_MAGIC`] redirect turns into.
pub enum Follow {
    /// The call's answer.
    Answer(i64),
    /// The call for service `.0` (the file service; after [`retext`], the service the walk
    /// led to), and its copies (the path it walks).
    To(crate::ipc::protocol::SvcId, LxCall, Box<CopyBuf>),
}

pub use super::magic_rules::{anon_rule, below, magic_text, path_arg};

/// The shown path of a handle opened at `rel` below a link target shown as `base` (an
/// absolute `rel` is shown as it is), lexically cleaned (`fileh::join_path`).
pub fn shown(base: &str, rel: &[u8]) -> String {
    crate::lx::fileh::join_path(if base.is_empty() { "/" } else { base }, rel)
}

// ----------------------------------------------------------------------
// Approval marks and the notes of calls under way
// ----------------------------------------------------------------------

/// An approval lx-proc got for a thread's call: process, link object, time (ticks).
#[derive(Clone, Copy)]
struct Approval {
    pid: u64,
    obj: u64,
    at: u64,
    /// (review) the target's start time when lx-proc decided: a process that replaced it
    /// under the same ID is not followed.
    start: u64,
}

/// The start time of process `pid` (0: none).
fn start_of(pid: u64) -> u64 {
    crate::compat::linux::proc::PROCS.lock().get(&pid).filter(|p| !p.zombie).map_or(0, |p| p.start_time)
}

/// Approvals by thread (one call each, at most one second old).
static APPROVALS: Mutex<BTreeMap<u64, Approval>> = Mutex::new(BTreeMap::new());

/// The note of a call sent on to the file service: the link target's shown path, and the
/// target's `(namespace, root, root mount)` when it is not the caller's.
#[derive(Clone)]
pub struct Note {
    /// The shown path of the link's object ("" for an object named by an absolute path).
    pub base: String,
    /// Another root or mount namespace than the caller's.
    pub foreign: Option<(u64, u64, usize)>,
    /// (review) the caller's own descriptor re-opened: the new one takes its Capsicum rights.
    pub cap_from: Option<usize>,
}

static NOTES: Mutex<BTreeMap<u64, Note>> = Mutex::new(BTreeMap::new());

/// `LX_PX_MAYFOLLOW` decided yes for thread `tid`'s call: link `obj` of process `pid`
/// (system-wide). The descriptor must be open.
pub fn approve(tid: u64, pid: u64, obj: u64) -> i64 {
    let kind = obj & 0xFF;
    if !matches!(kind, LX_MAGIC_FD | LX_MAGIC_EXE | LX_MAGIC_CWD | LX_MAGIC_ROOT | crate::ipc::protocol::LX_MAGIC_MEM | crate::ipc::protocol::LX_MAGIC_NS) {
        return EINVAL;
    }
    let Some(fds) = crate::task::SCHEDULER.lock().with_process(pid, |t| t.fds.clone()) else { return ESRCH };
    if kind == LX_MAGIC_FD && fds.lock().get((obj >> 8) as usize).is_none() {
        return ENOENT;
    }
    let start = start_of(pid);
    APPROVALS.lock().insert(tid, Approval { pid, obj, at: crate::arch::pit::ticks(), start });
    0
}

/// Takes thread `tid`'s approval for link `obj`.
fn take(tid: u64, obj: u64) -> Option<u64> {
    let a = APPROVALS.lock().remove(&tid)?;
    (a.obj == obj && crate::arch::pit::ticks().saturating_sub(a.at) <= 100 && a.start != 0 && start_of(a.pid) == a.start).then_some(a.pid)
}

/// The note of thread `tid`'s call (see [`Note`]).
pub fn note(tid: u64) -> Option<Note> {
    NOTES.lock().get(&tid).cloned()
}

/// Thread `tid`'s call is answered: its note goes (and an approval it did not use).
pub fn done(tid: u64) {
    NOTES.lock().remove(&tid);
    APPROVALS.lock().remove(&tid);
}

/// (review) The object each process runs: `(start time, inode)` by process ID (a stale
/// entry of a gone process never matches a new one's start time).
static EXES: Mutex<BTreeMap<u64, (u64, u64)>> = Mutex::new(BTreeMap::new());

/// Process `pid` now runs object `ino` (its exec's commit).
pub fn note_exe(pid: u64, ino: u64) {
    let start = start_of(pid);
    let mut m = EXES.lock();
    if m.len() >= 4096 {
        let procs = crate::compat::linux::proc::PROCS.lock();
        m.retain(|p, _| procs.contains_key(p));
    }
    m.insert(pid, (start, ino));
}

/// Process `child` (forked from `parent`) runs what its parent runs.
pub fn on_fork(parent: u64, child: u64) {
    let ino = EXES.lock().get(&parent).map(|e| e.1);
    if let Some(ino) = ino {
        note_exe(child, ino);
    }
}

/// The object process `pid` runs, if known.
fn exe_ino(pid: u64) -> Option<u64> {
    let (start, ino) = *EXES.lock().get(&pid)?;
    (start != 0 && start == start_of(pid) && ino != 0).then_some(ino)
}

/// (review) Thread `tid` ended: whatever it left here goes.
pub fn forget_thread(tid: u64) {
    done(tid);
    TEXTS.lock().remove(&tid);
}

// ----------------------------------------------------------------------
// Following
// ----------------------------------------------------------------------

/// The object a link names.
enum Obj {
    /// A node: inode, mount, directory?, shown path, `(namespace, root, root mount)` it lives in.
    Node(u64, usize, bool, String, (u64, u64, usize)),
    /// Named by an absolute path in `(namespace, root, root mount)`; wave16 GS: and the
    /// descriptor, for a link to an open file (its `stat` is answered from the file).
    Named(String, (u64, u64, usize), Option<FileDescriptor>),
    /// No node (a pipe, memfd, socket, ...): the descriptor.
    Anon(FileDescriptor),
}

/// `(namespace, root, root mount)` of process `pid`, as the file service walks it: the root
/// inode as its table keeps it (0: the pool root in the initial namespace).
fn ctx_of(pid: u64) -> Option<(u64, u64, usize)> {
    let ns = crate::compat::linux::proc::PROCS.lock().get(&pid).filter(|p| !p.zombie).map(|p| p.ns.mnt)?;
    let fds = crate::task::SCHEDULER.lock().with_process(pid, |t| t.fds.clone())?;
    let t = fds.lock();
    Some((ns, t.root_ino, t.root_mnt))
}

/// Whether `ino` is one vfs-server walks from (a pool or FUSE object).
fn walkable(ino: u64) -> bool {
    crate::lx::fileh::served_ino(ino)
}

// wave16 GS begin
/// An object named by `path`: a `/proc/<pid>` path of a process the caller cannot see (a
/// handle another PID namespace opened, inherited: Chromium's zygote finds its browser's
/// `/proc/<pid>/fd` open) is answered from the descriptor itself, as Linux follows the open
/// file and does not walk its name again.
fn named(path: String, ctx: (u64, u64, usize), desc: &FileDescriptor) -> Obj {
    match super::magic_rules::proc_pid_in(&path) {
        // (wave17 G17-A: outward: 0 outside the caller's view)
        Some((pid, _)) if crate::lx::procview::ProcView::current().outward_with(|| crate::compat::linux::proc::PROCS.lock(), pid) == 0 => Obj::Anon(desc.clone()),
        _ => Obj::Named(path, ctx, Some(desc.clone())),
    }
}
// wave16 GS end

/// w26-k: a /proc snapshot's name with its process number (the caller's view) as the
/// system-wide one; unchanged when it names no process or the caller sees no such one.
fn snapshot_name_inward(p: String) -> String {
    let Some((pid, r)) = super::magic_rules::proc_pid_in(&p) else { return p };
    match crate::lx::procview::ProcView::current().inward_with(|| crate::compat::linux::proc::PROCS.lock(), pid) {
        Some(sys) if sys != pid => alloc::format!("{}{}{}", &p[..r.start], sys, &p[r.end..]),
        _ => p,
    }
}

/// What link `obj` of process `pid` names.
fn object(pid: u64, obj: u64) -> Result<Obj, i64> {
    let ctx = ctx_of(pid).ok_or(ESRCH)?;
    let fds = crate::task::SCHEDULER.lock().with_process(pid, |t| t.fds.clone()).ok_or(ESRCH)?;
    match obj & 0x7F {
        LX_MAGIC_FD => {
            let desc = fds.lock().get((obj >> 8) as usize).cloned().ok_or(ENOENT)?;
            match desc {
                FileDescriptor::Vnode(ref f) => {
                    let f = f.lock();
                    let ctx = f.foreign.unwrap_or(ctx);
                    if walkable(f.ino) && !crate::lx::fileh::pseudo_path(&f.path) {
                        Ok(Obj::Node(f.ino, f.mnt, f.is_dir, f.path.clone(), ctx))
                    } else {
                        let path = f.path.clone();
                        drop(f);
                        Ok(named(path, ctx, &desc))
                    }
                }
                FileDescriptor::File { ref path, ref shown, .. } => {
                    let path = shown.clone().unwrap_or_else(|| path.clone());
                    Ok(named(path, ctx, &desc))
                }
                FileDescriptor::Device(ref d) => {
                    let p = d.path();
                    let sock = d.as_server().is_some_and(|o| matches!(o.kind(), crate::ipc::protocol::LX_OBJ_KIND_UNIX | crate::ipc::protocol::LX_OBJ_KIND_INET | crate::ipc::protocol::LX_OBJ_KIND_NETLINK | crate::ipc::protocol::LX_OBJ_KIND_PACKET /* wave15 GE */ | crate::ipc::protocol::LX_OBJ_KIND_BT /* w24-t */));
                    // (a /proc snapshot too: lx-proc opens its file again)
                    if p.starts_with('/') && !sock {
                        // (w26-k: lx-proc names its snapshot by the opener's number of the
                        // process, the caller's view: as the system-wide one here, as
                        // `named` and the walk take it; runc's init, process 1 of its PID
                        // namespace, re-opens /proc/1/setgroups so)
                        let p = if d.proc_ident().is_some() { snapshot_name_inward(p) } else { p };
                        Ok(named(p, ctx, &desc))
                    } else {
                        Ok(Obj::Anon(desc))
                    }
                }
                other => Ok(Obj::Anon(other)),
            }
        }
        LX_MAGIC_CWD => {
            let t = fds.lock();
            if walkable(t.cwd_ino) && !crate::lx::fileh::pseudo_path(&t.cwd_path) {
                Ok(Obj::Node(t.cwd_ino, t.cwd_mnt, true, t.cwd_path.clone(), ctx))
            } else {
                Ok(Obj::Named(t.cwd_path.clone(), ctx, None))
            }
        }
        LX_MAGIC_ROOT => {
            let t = fds.lock();
            // (inode 0: the pool root of the initial namespace, as a table keeps it)
            let ino = t.root_ino;
            if !walkable(ino) {
                return Err(ENOENT);
            }
            Ok(Obj::Node(ino, t.root_mnt, true, String::from("/"), ctx))
        }
        LX_MAGIC_EXE => {
            let exe = crate::task::SCHEDULER.lock().exe_of(pid).ok_or(ESRCH)?;
            // (review: the running object, also when the file was replaced or removed)
            if let Some(ino) = exe_ino(pid) {
                return Ok(Obj::Node(ino, 0, false, exe, ctx));
            }
            if !exe.starts_with('/') {
                return Err(ENOENT);
            }
            Ok(Obj::Named(exe, ctx, None))
        }
        _ => Err(EINVAL),
    }
}

/// The caller's own `(namespace, root, root mount)`.
fn own_ctx(c: &LxCall) -> (u64, u64, usize) {
    let (root, root_mnt) = crate::task::with_current_fds_mut(|t| (t.root_ino, t.root_mnt));
    (c.mnt_ns as u64, root, root_mnt)
}

/// The path argument `pi` of call `c` as the service saw it: the kernel's copy when the call
/// carries one (`kpath`), else the caller's string.
fn call_path(c: &LxCall, pi: usize, kpath: Option<&[u8]>) -> Result<Vec<u8>, i64> {
    match kpath {
        Some(p) => Ok(Vec::from(p)),
        None => crate::compat::linux::vfs::user_cstr(c.args[pi]),
    }
}

/// The path text a kernel copy area `kb` holds for argument `pi` (`None`: none).
pub fn kernel_path(kb: &CopyBuf, pi: usize) -> Option<&[u8]> {
    if kb.hdr.in_off[pi] == 0 {
        return None;
    }
    let off = (kb.hdr.in_off[pi] as usize).checked_sub(LX_DATA_OFF)?;
    kb.data.get(off..off + kb.hdr.in_len[pi] as usize)
}

/// A kernel copy area holding `text` as call argument `pi`.
pub fn copy_of(text: &[u8], pi: usize) -> Result<Box<CopyBuf>, i64> {
    if text.len() + 1 > LX_DATA_SIZE.min(4096) {
        return Err(ENAMETOOLONG);
    }
    let mut kb = Box::new(CopyBuf::EMPTY);
    kb.data[..text.len()].copy_from_slice(text);
    kb.data[text.len()] = 0;
    kb.used = text.len() + 1;
    kb.hdr.in_off[pi] = LX_DATA_OFF as u16;
    kb.hdr.in_len[pi] = text.len() as u16;
    Ok(kb)
}

// ----------------------------------------------------------------------
// Paths through symbolic links into another service's tree (`LX_FH_RETEXT`)
// ----------------------------------------------------------------------

/// The rest texts vfs-server left for its callers' calls: `(service, text)` by thread.
static TEXTS: Mutex<BTreeMap<u64, (u8, Vec<u8>)>> = Mutex::new(BTreeMap::new());

/// `LX_FH_RETEXT` for request `req`'s caller `tid`: keeps `text` for service `svc`.
pub fn keep_text(tid: u64, svc: u8, text: Vec<u8>) -> i64 {
    if text.len() + 1 > LX_DATA_SIZE.min(4096) {
        return ENAMETOOLONG;
    }
    TEXTS.lock().insert(tid, (svc, text));
    0
}

/// vfs-server's [`crate::ipc::protocol::LX_REDIR_TEXT`] answer `redir` to call `c`: the call
/// goes on to the service its walk led to, with the kept text as its path (tail 0).
pub fn retext(c: &LxCall, redir: (u64, u64)) -> Follow {
    let Some((svc, text)) = TEXTS.lock().remove(&c.tid) else { return Follow::Answer(-5) };
    let Some(pi) = path_arg(c.nr) else { return Follow::Answer(EINVAL) };
    let kb = match copy_of(&text, pi) {
        Ok(k) => k,
        Err(e) => return Follow::Answer(e),
    };
    let mut c2 = *c;
    c2.svc = svc as u32;
    c2.obj = LX_OBJ_NONE;
    c2.obj_flags = 0;
    c2.redirs += 1;
    c2.redir_obj = redir.1;
    c2.redir_tail = 0;
    c2.flags &= !LX_CALL_FHANSWER;
    Follow::To(svc, c2, kb)
}

/// lx-proc's [`LX_REDIR_MAGIC`] answer `redir` (`(svc | tail << 32, object)`) to call `c` of
/// the current thread (`kpath`: the path the call carries in a kernel copy, if it does).
pub fn follow(c: &LxCall, redir: (u64, u64), kpath: Option<&[u8]>) -> Follow {
    match follow_inner(c, redir, kpath) {
        Ok(f) => f,
        Err(e) => {
            done(c.tid);
            Follow::Answer(e)
        }
    }
}

fn follow_inner(c: &LxCall, redir: (u64, u64), kpath: Option<&[u8]>) -> Result<Follow, i64> {
    let obj = redir.1;
    // (the caller's own links: no rule, no mark; else lx-proc's approval)
    let pid = if obj & crate::ipc::protocol::LX_MAGIC_SELF != 0 {
        APPROVALS.lock().remove(&c.tid);
        c.tgid
    } else {
        match take(c.tid, obj) {
            Some(p) => p,
            None => return Err(EACCES),
        }
    };
    let obj = obj & !crate::ipc::protocol::LX_MAGIC_SELF;
    // (review) Capsicum: no global namespace in capability mode
    if crate::task::with_current_fds_mut(|t| t.cap_mode()) {
        return Err(crate::personality::fbsd_cap_rules::ECAPMODE);
    }
    // (the caller's own descriptor: a re-open keeps its rights)
    let cap_from = (obj & 0xFF == LX_MAGIC_FD && pid == c.tgid).then_some((obj >> 8) as usize);
    // `/proc/<pid>/mem`: the kernel's device of the process's memory (its own check)
    if obj & 0xFF == crate::ipc::protocol::LX_MAGIC_MEM {
        let flags = match c.nr {
            2 => c.args[1],
            257 => c.args[2],
            _ => return Err(EINVAL),
        } as u32;
        let acc = flags & 3;
        let dev = crate::compat::linux::ptrace::open_proc_mem(pid, acc != 1, acc != 0)?;
        return Ok(Follow::Answer(crate::compat::linux::vfs::install(FileDescriptor::Device(dev), flags).map_or_else(|e| e, |fd| fd as i64)));
    }
    // `/proc/<pid>/ns/<kind>` opened: the kernel's namespace descriptor (what `setns` takes)
    if obj & 0xFF == crate::ipc::protocol::LX_MAGIC_NS {
        let flags = match c.nr {
            2 => c.args[1],
            257 => c.args[2],
            _ => return Err(EINVAL),
        } as u32;
        let name = crate::ipc::protocol::LX_PX_NS_NAMES.get(((obj >> 8) & 0xFF) as usize).ok_or(EINVAL)?;
        // w26-k: a thread's (`task/<tid>/ns/<kind>`: the thread's number as the caller wrote it)
        let tid = (obj >> 16) & 0xFF_FFFF;
        // (review: a process the caller cannot see has no number to name it by)
        let shown = crate::lx::procview::ProcView::current().outward_with(|| crate::compat::linux::proc::PROCS.lock(), pid); // wave17 G17-A: outward
        if shown == 0 {
            return Err(ENOENT);
        }
        let path = if tid != 0 { alloc::format!("/proc/{}/task/{}/ns/{}", shown, tid, name) } else { alloc::format!("/proc/{}/ns/{}", shown, name) };
        // w26-k: a network namespace file keeps the namespace it names now (`ns::NETREF_BASE`),
        // shown by the name it was opened by
        let who = if tid != 0 { crate::lx::procview::ProcView::current().inward_with(|| crate::compat::linux::proc::PROCS.lock(), tid).unwrap_or(0) } else { pid };
        let held = (*name == "net" && pid < crate::compat::linux::ns::PIN_BASE).then(|| crate::compat::linux::ns::net_ref(who)).flatten();
        let (path, shown) = match held {
            Some(r) => (alloc::format!("/proc/{}/ns/net", r), Some(path)),
            None => (path, None),
        };
        let d = FileDescriptor::File { path, cursor: crate::fs::FileCursor::new(0), readable: true, writable: false, append: false, shown, node: 0 };
        return Ok(Follow::Answer(crate::compat::linux::vfs::install(d, flags).map_or_else(|e| e, |fd| fd as i64)));
    }
    let Some(pi) = path_arg(c.nr) else { return Err(EINVAL) };
    let path = call_path(c, pi, kpath)?;
    let rest = below(&path, (redir.0 >> 32) as usize).ok_or(EINVAL)?;
    let own = own_ctx(c);
    let o = object(pid, obj)?;
    // w19-b: a device's `uevent` file in /sys opened write-only again through the link
    // (systemd 259's `udevadm trigger` walks to it with O_PATH, then opens
    // /proc/self/fd/N): the kernel's event request, as an open by its path is
    // (`devices::uevent_file`); the file service would open the file itself, and the
    // "change" was written into its text, announcing nothing (udisks2-inhibit, GParted)
    if let Obj::Node(_, _, false, shown, _) = &o {
        if let Some(flags) = super::magic_rules::uevent_reopen_flags(c.nr, &c.args, c.ll_dom, rest, shown) {
            let dev = crate::compat::linux::devices::uevent_file(shown)?;
            return Ok(Follow::Answer(crate::compat::linux::vfs::install(FileDescriptor::Device(dev), flags).map_or_else(|e| e, |fd| fd as i64)));
        }
    }
    let (text, ctx, base, node) = match o {
        // (review: a landlocked caller's re-open of a file is walked by its path, so Landlock's
        // rules see the file's place, as for any open; a directory is checked from itself)
        Obj::Node(_, _, false, shown, ctx) if c.ll_dom != 0 && shown.starts_with('/') => (magic_text(Some(&shown), false, rest), ctx, String::new(), None),
        Obj::Node(ino, mnt, is_dir, shown, ctx) => (magic_text(None, is_dir, rest), ctx, shown, Some((ino, mnt, is_dir))),
        // wave16 GS: `stat` of the open file itself (no path below the link) is
        // answered from the descriptor, as Linux does: its name may not lead to it from the
        // process's root any more (Chromium's zygote chroots to /proc/self/fdinfo/, then
        // checks every descriptor it holds)
        Obj::Named(_, _, Some(desc)) if rest.is_empty() && matches!(c.nr, 4 | 262 | 332) => {
            return Ok(Follow::Answer(anon(c, desc, pid)));
        }
        // wave16 GS: a /proc directory a handle keeps by the system-wide number is walked by the
        // caller's number of that process (lx-proc reads /proc numbers in the reader's PID view)
        Obj::Named(name, ctx, desc) => {
            // (a process the caller cannot see is not walked by its system-wide number, which
            // may be another process's in the caller's view: the open file itself, or ENOENT)
            // (wave17 G17-A: outward)
            let view = crate::lx::procview::ProcView::current();
            let shown = super::magic_rules::proc_path_in_view(&name, |p| view.outward_with(|| crate::compat::linux::proc::PROCS.lock(), p));
            let Some(name) = shown else {
                return match desc {
                    Some(d) if rest.is_empty() => Ok(Follow::Answer(anon(c, d, pid))),
                    _ => Err(ENOENT),
                };
            };
            (magic_text(Some(&name), false, rest), ctx, String::new(), None)
        }
        Obj::Anon(desc) => {
            if !rest.is_empty() {
                return Err(ENOTDIR);
            }
            let r = anon(c, desc, pid);
            if let (Some(from), true) = (cap_from, r >= 0 && matches!(c.nr, 2 | 85 | 257)) {
                crate::task::with_current_fds_mut(|t| t.cap_copy(from, r as usize));
            }
            return Ok(Follow::Answer(r));
        }
    };
    let kb = copy_of(&text, pi)?;
    let mut c2 = *c;
    c2.svc = LXS_VFS as u32;
    c2.obj = LX_OBJ_NONE;
    c2.obj_flags = 0;
    c2.redirs += 1;
    c2.redir_obj = LX_VFS_MAGIC;
    c2.redir_tail = 0;
    c2.flags &= !LX_CALL_FHANSWER;
    c2.mnt_ns = ctx.0 as u32;
    c2.root = ctx.1;
    c2.root_mnt = ctx.2 as u32;
    c2.fs_flags &= !(LX_FS_FOREIGN | LX_FS_MOUNTS);
    match crate::compat::linux::mount::vfs_gen(ctx.0) {
        Some(g) => c2.mnt_gen = g,
        // (a table the file service cannot be given: nothing is there for it)
        None => return Err(ENOENT),
    }
    match node {
        Some((ino, mnt, is_dir)) => {
            c2.at_kind = if is_dir { LX_AT_DIR } else { LX_AT_FILE };
            c2.at_ino = ino;
            c2.at_mnt = mnt as u32;
            c2.cwd = ino;
            c2.cwd_mnt = if is_dir { mnt as u32 } else { ctx.2 as u32 };
        }
        None => {
            c2.at_kind = LX_AT_CWD;
            c2.cwd = ctx.1;
            c2.cwd_mnt = ctx.2 as u32;
        }
    }
    // (the path is in the kernel's copy area: the walk never reads the caller's own string)
    let foreign = (ctx != own).then_some(ctx);
    NOTES.lock().insert(c.tid, Note { base, foreign, cap_from: if rest.is_empty() { cap_from } else { None } });
    Ok(Follow::To(LXS_VFS, c2, kb))
}

/// The answer of call `c` (of the current thread) on an object without a node.
fn anon(c: &LxCall, desc: FileDescriptor, pid: u64) -> i64 {
    use crate::compat::linux::vfs;
    let socket = matches!(&desc, FileDescriptor::Device(d) if d.as_server().is_some_and(|o| matches!(o.kind(), crate::ipc::protocol::LX_OBJ_KIND_UNIX | crate::ipc::protocol::LX_OBJ_KIND_INET | crate::ipc::protocol::LX_OBJ_KIND_NETLINK | crate::ipc::protocol::LX_OBJ_KIND_PACKET /* wave15 GE */ | crate::ipc::protocol::LX_OBJ_KIND_BT /* w24-t */)));
    if let Some(e) = anon_rule(c.nr, socket) {
        return e;
    }
    let a = c.args;
    match c.nr {
        2 | 85 | 257 => {
            let flags = match c.nr {
                2 => a[1],
                85 => 0o1101,
                _ => a[2],
            } as u32;
            // (review: another process's pipe, Linux's inode check: a pipe is its creator's,
            // 0600 (here: the target's effective user), unless CAP_DAC_OVERRIDE; a memfd is 0777)
            const CAP_DAC_OVERRIDE: u64 = 1 << 1;
            let pipe = matches!(&desc, FileDescriptor::PipeRead(_) | FileDescriptor::PipeWrite(_))
                || matches!(&desc, FileDescriptor::Device(d) if matches!(d.as_server().map(|o| o.kind()), Some(crate::ipc::protocol::LX_OBJ_KIND_PIPE_R | crate::ipc::protocol::LX_OBJ_KIND_PIPE_W)));
            if pipe && pid != c.tgid && c.caps & CAP_DAC_OVERRIDE == 0 {
                let owner = crate::task::SCHEDULER.lock().with_process(pid, |t| t.euid);
                if owner != Some(c.euid) {
                    return EACCES;
                }
            }
            reopen(desc, flags).map_or_else(|e| e, |fd| fd as i64)
        }
        4 | 262 | 332 => {
            let st = match vfs::fstat_desc(Some(desc)) {
                Some(Ok(st)) => st,
                Some(Err(e)) => return e,
                None => return ENXIO,
            };
            match c.nr {
                4 => vfs::write_stat(a[1], &st),
                262 => vfs::write_stat(a[2], &st),
                _ => vfs::write_statx(a[4], &st),
            }
        }
        // (the object is the caller's to use: its mode allows its owner)
        21 | 269 | 439 => 0,
        137 => {
            const PIPEFS_MAGIC: i64 = 0x5049_5045;
            const TMPFS_MAGIC: i64 = 0x0102_1994;
            const ANON_INODE_FS_MAGIC: i64 = 0x0904_1934;
            let magic = match desc {
                FileDescriptor::PipeRead(_) | FileDescriptor::PipeWrite(_) => PIPEFS_MAGIC,
                FileDescriptor::MemFd { .. } => TMPFS_MAGIC,
                _ => ANON_INODE_FS_MAGIC,
            };
            vfs::statfs_out(a[1], magic)
        }
        _ => EINVAL,
    }
}

/// Opens the object of `desc` again for the current process (Linux's re-open through
/// `/proc/<pid>/fd/<n>`): a memfd as itself, a pipe as a new end of the access asked for, a
/// service's pipe through its service.
fn reopen(desc: FileDescriptor, flags: u32) -> Result<usize, i64> {
    const O_ACCMODE: u32 = 3;
    const O_RDONLY: u32 = 0;
    const O_WRONLY: u32 = 1;
    const O_PATH: u32 = 0o10000000;
    let acc = flags & O_ACCMODE;
    let install = crate::compat::linux::vfs::install;
    match desc {
        FileDescriptor::MemFd { memfd, .. } => install(FileDescriptor::MemFd { memfd, flags }, flags),
        FileDescriptor::PipeRead(p) | FileDescriptor::PipeWrite(p) if flags & O_PATH == 0 && acc == O_RDONLY => {
            p.lock().add_reader();
            install(FileDescriptor::PipeRead(p), flags)
        }
        FileDescriptor::PipeRead(p) | FileDescriptor::PipeWrite(p) if flags & O_PATH == 0 && acc == O_WRONLY => {
            p.lock().add_writer();
            install(FileDescriptor::PipeWrite(p), flags)
        }
        FileDescriptor::Device(d)
            if (acc == O_RDONLY || acc == O_WRONLY)
                && flags & O_PATH == 0
                && matches!(d.as_server().map(|o| o.kind()), Some(crate::ipc::protocol::LX_OBJ_KIND_PIPE_R | crate::ipc::protocol::LX_OBJ_KIND_PIPE_W)) =>
        {
            let r = crate::lx::call_obj(crate::ipc::protocol::LX_KCALL_REOPEN, [0, flags as u64, 0, 0, 0, 0], &d);
            if r < 0 {
                Err(r)
            } else {
                Ok(r as usize)
            }
        }
        // (a pipe read and written at once, an epoll instance, ...: as Linux, no way back to it)
        FileDescriptor::PipeRead(_) | FileDescriptor::PipeWrite(_) => Err(EINVAL),
        _ => Err(ENXIO),
    }
}
