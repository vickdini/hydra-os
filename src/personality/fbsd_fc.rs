//! # FreeBSD personality: Group FC's calls (wave 13)
//!
//! Kernel-side pieces of the wave 13 FreeBSD carry-overs:
//!
//! - `fcntl(F_KINFO)`: the descriptor's `struct kinfo_file` ([`super::fbsd_kinfo`], the same
//!   layout lx-proc gives for `kern.proc.filedesc`).

use alloc::vec::Vec;

use super::fbsd_kinfo as kinfo;
use crate::compat::linux::vfs::{copy_in, copy_out};
use crate::fs::FileDescriptor;

const EBADF: i64 = -9;
const EFAULT: i64 = -14;
const EINVAL: i64 = -22;

/// FreeBSD `F_KINFO`.
pub const F_KINFO: u64 = 22;

/// `fcntl(fd, F_KINFO, struct kinfo_file *kif)`: `kif->kf_structsize` must be the
/// structure's size (as FreeBSD's `kern_fcntl` checks); the whole record is written back.
pub fn f_kinfo(fd: u64, arg: u64) -> i64 {
    let Ok(b) = copy_in(arg, 4) else { return EFAULT };
    if i32::from_le_bytes(b[..4].try_into().unwrap()) as usize != kinfo::KINFO_FILE_SIZE {
        return EINVAL;
    }
    let (_, pid) = crate::compat::linux::proc::current_ids();
    let desc = crate::task::with_current_fds_mut(|fds| fds.get(fd as i32 as usize).cloned());
    let Some(desc) = desc else { return EBADF };
    let r = record(pid, fd as usize, &desc);
    match copy_out(arg, &r.bytes(false)) {
        Ok(_) => 0,
        Err(_) => EFAULT,
    }
}

/// The record of descriptor `fd` (`desc`) of process `pid`.
fn record(pid: u64, fd: usize, desc: &FileDescriptor) -> kinfo::KinfoFile {
    let link = crate::compat::linux::vfs::desc_link(pid, fd, desc.clone());
    let oflags = super::linux_call(72, [fd as u64, 3, 0, 0, 0, 0]).max(0) as u64;
    let (offset, ino) = match desc {
        FileDescriptor::Vnode(f) => {
            let f = f.lock();
            (f.offset, f.ino)
        }
        FileDescriptor::File { cursor, .. } => (cursor.get() as u64, 0),
        _ => (0, 0),
    };
    let mut k = kinfo::from_link(fd as i32, link.as_bytes(), oflags, offset);
    if ino != 0 {
        if let Ok(a) = crate::fs::ZfsClient::getattr(ino) {
            k.set_attr(a.mode, a.size, a.nlink as u64, ino, a.rdev, 0);
        }
    }
    if matches!(desc, FileDescriptor::ConsoleIn | FileDescriptor::ConsoleOut | FileDescriptor::ConsoleErr) {
        k.kftype = kinfo::ty::VNODE;
        k.vtype = kinfo::vt::VCHR;
    }
    if super::fbsd_kq::is_kqueue(desc) {
        k.kftype = kinfo::ty::KQUEUE;
        k.path = Vec::new();
    }
    k
}

/// Whether descriptor `fd` of the caller is one FreeBSD has no `FIOASYNC` for: a by-path
/// pseudo-file (`/dev/null`, `/dev/zero`, ...): FreeBSD answers `EINVAL` for devices
/// (regular files, sockets, pipes, fifos and terminals take it).
pub fn no_fioasync(fd: u64) -> bool {
    crate::task::with_current_fds_mut(|fds| matches!(fds.get(fd as i32 as usize), Some(FileDescriptor::File { .. })))
}

// ----------------------------------------------------------------------
// procctl's reaper commands (PROC_REAP_STATUS, PROC_REAP_GETPIDS, PROC_REAP_KILL)
// ----------------------------------------------------------------------

/// Handler id of the `procctl` row (FC's ids are 210..=239).
pub const L_FC_PROCCTL: u16 = 210;

/// FC's rows (looped into the FreeBSD table after the other groups' rows).
pub const ROWS: [(u16, u32); 1] = [(544, super::local(L_FC_PROCCTL, 0))];

/// A handler of this file.
pub fn local_call(id: u16, _f: &mut crate::arch::syscall::SyscallFrame, a: [u64; 6]) -> super::Ret {
    match id {
        L_FC_PROCCTL => super::Ret::of(procctl(a)),
        _ => super::Ret::of(-38),
    }
}

const ESRCH: i64 = -3;
const EPERM: i64 = -1;

/// One process of the tree, as the reaper commands see it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Node {
    /// Its pid.
    pub pid: u64,
    /// Its parent.
    pub ppid: u64,
    /// A reaper (`PROC_REAP_ACQUIRE`, Linux `PR_SET_CHILD_SUBREAPER`).
    pub reaper: bool,
    /// Exited, not reaped.
    pub zombie: bool,
    /// Stopped by job control.
    pub stopped: bool,
}

/// The reaper of `pid`: itself if it is one (`self_counts`), else the nearest ancestor that
/// is one (`None`: init, which is no reaper here).
pub fn reaper_of(nodes: &[Node], pid: u64, self_counts: bool) -> Option<u64> {
    let find = |p: u64| nodes.iter().find(|n| n.pid == p).copied();
    let mut at = find(pid)?;
    if self_counts && at.reaper {
        return Some(pid);
    }
    for _ in 0..256 {
        let parent = find(at.ppid)?;
        if parent.reaper {
            return Some(parent.pid);
        }
        if parent.pid == at.pid {
            return None;
        }
        at = parent;
    }
    None
}

/// The list of `reaper` (FreeBSD `p_reaplist`): every process whose nearest reaper above it
/// is `reaper`, with the child of `reaper` it descends from (`p_reapsubtree`).
pub fn reap_list(nodes: &[Node], reaper: u64) -> Vec<(Node, u64)> {
    let mut out = Vec::new();
    for n in nodes {
        if n.pid == reaper {
            continue;
        }
        // (walk up: the first reaper met decides; the child of `reaper` on the way is the
        // subtree)
        let mut at = *n;
        for _ in 0..256 {
            if at.ppid == reaper {
                out.push((*n, at.pid));
                break;
            }
            match nodes.iter().find(|x| x.pid == at.ppid) {
                Some(p) if !p.reaper && p.pid != at.pid => at = *p,
                _ => break,
            }
        }
    }
    out
}

/// Every descendant of `reaper` (any depth, the lists of nested reapers included), with its
/// subtree under `reaper`: what `PROC_REAP_KILL` reaches.
pub fn descendants(nodes: &[Node], reaper: u64) -> Vec<(Node, u64)> {
    let mut out = Vec::new();
    for n in nodes {
        if n.pid == reaper {
            continue;
        }
        let mut at = *n;
        for _ in 0..256 {
            if at.ppid == reaper {
                out.push((*n, at.pid));
                break;
            }
            match nodes.iter().find(|x| x.pid == at.ppid) {
                Some(p) if p.pid != at.pid => at = *p,
                _ => break,
            }
        }
    }
    out
}

/// The process tree now.
fn nodes() -> Vec<Node> {
    let mut v: Vec<Node> = crate::compat::linux::proc::PROCS.lock().values().map(|p| Node { pid: p.pid, ppid: p.ppid, reaper: false, zombie: p.zombie, stopped: p.stopped }).collect();
    for n in v.iter_mut() {
        n.reaper = crate::lx::proc::proc_attrs(n.pid).subreaper;
    }
    v
}

/// `procctl(idtype, id, cmd, data)`: the reaper status, list and kill here (they need the
/// process tree), every other command in lx-proc (`LX_FBSD_PROCCTL`).
fn procctl(a: [u64; 6]) -> i64 {
    let [idtype, id, cmd, data, ..] = a;
    const P_PID: u64 = 0;
    if !(4..=6).contains(&cmd) {
        return super::linux_call(crate::ipc::protocol::LX_FBSD_PROCCTL, a);
    }
    let (_, me) = crate::compat::linux::proc::current_ids();
    if idtype != P_PID || (id != 0 && id != me) {
        // (the reaper data of another process: no program seen needs it)
        return EPERM;
    }
    let all = nodes();
    let reaper = reaper_of(&all, me, true);
    match cmd {
        4 => {
            // PROC_REAP_STATUS: rs_flags, rs_children, rs_descendants, rs_reaper, rs_pid
            let owned = reaper == Some(me);
            let list = reaper.map(|r| reap_list(&all, r)).unwrap_or_default();
            let children = list.iter().filter(|(n, _)| Some(n.ppid) == reaper).count();
            let first = list.iter().find(|(n, _)| Some(n.ppid) == reaper).or(list.first()).map_or(-1, |(n, _)| n.pid as i32);
            let mut b = [0u8; 80];
            b[0..4].copy_from_slice(&((owned as u32) | if reaper.is_none() { 2 } else { 0 }).to_le_bytes());
            b[4..8].copy_from_slice(&(children as u32).to_le_bytes());
            b[8..12].copy_from_slice(&(list.len() as u32).to_le_bytes());
            b[12..16].copy_from_slice(&(reaper.unwrap_or(1) as u32).to_le_bytes());
            b[16..20].copy_from_slice(&first.to_le_bytes());
            if copy_out(data, &b).is_err() {
                return EFAULT;
            }
            0
        }
        5 => {
            // PROC_REAP_GETPIDS: { u_int rp_count; u_int pad[15]; pidinfo *rp_pids }
            let Ok(h) = copy_in(data, 72) else { return EFAULT };
            let count = u32::from_le_bytes(h[0..4].try_into().unwrap()) as usize;
            let ptr = u64::from_le_bytes(h[64..72].try_into().unwrap());
            let list = reaper.map(|r| reap_list(&all, r)).unwrap_or_default();
            let mut out = Vec::new();
            for (n, sub) in list.iter().take(count) {
                let mut pi = [0u8; 72];
                let mut fl = 1u32; // VALID
                if Some(n.ppid) == reaper {
                    fl |= 2; // CHILD
                }
                if n.reaper {
                    fl |= 4;
                }
                if n.zombie {
                    fl |= 8;
                }
                if n.stopped {
                    fl |= 0x10;
                }
                pi[0..4].copy_from_slice(&(n.pid as u32).to_le_bytes());
                pi[4..8].copy_from_slice(&(*sub as u32).to_le_bytes());
                pi[8..12].copy_from_slice(&fl.to_le_bytes());
                out.extend_from_slice(&pi);
            }
            if !out.is_empty() && copy_out(ptr, &out).is_err() {
                return EFAULT;
            }
            0
        }
        _ => {
            // PROC_REAP_KILL: { int rk_sig; u_int rk_flags; pid_t rk_subtree; u_int rk_killed;
            // pid_t rk_fpid; ... }
            let Ok(b) = copy_in(data, 20) else { return EFAULT };
            let sig = i32::from_le_bytes(b[0..4].try_into().unwrap());
            let flags = u32::from_le_bytes(b[4..8].try_into().unwrap());
            let subtree = i32::from_le_bytes(b[8..12].try_into().unwrap()) as u64;
            const CHILDREN: u32 = 1;
            const SUBTREE: u32 = 2;
            if sig <= 0 || sig > 128 || flags & !(CHILDREN | SUBTREE) != 0 || flags == CHILDREN | SUBTREE {
                return EINVAL;
            }
            let Some(lsig) = super::abi::freebsd_sig_to_internal(sig as u64) else { return EINVAL };
            let Some(r) = reaper else { return ESRCH };
            let targets: Vec<u64> = descendants(&all, r)
                .into_iter()
                .filter(|(n, sub)| !n.zombie && (flags & CHILDREN == 0 || n.ppid == r) && (flags & SUBTREE == 0 || *sub == subtree))
                .map(|(n, _)| n.pid)
                .collect();
            let (mut killed, mut fpid, mut err) = (0u32, -1i32, ESRCH);
            for pid in targets {
                let e = super::linux_call(62, [pid, lsig as u64, 0, 0, 0, 0]);
                if e == 0 {
                    killed += 1;
                    err = 0;
                } else if e != ESRCH && fpid == -1 {
                    fpid = pid as i32;
                    if err == ESRCH {
                        err = e;
                    }
                }
            }
            let mut o = [0u8; 8];
            o[0..4].copy_from_slice(&killed.to_le_bytes());
            o[4..8].copy_from_slice(&fpid.to_le_bytes());
            if copy_out(data + 12, &o).is_err() {
                return EFAULT;
            }
            if killed > 0 {
                0
            } else {
                err
            }
        }
    }
}

// ----------------------------------------------------------------------
// O_EXEC / O_SEARCH descriptors
// ----------------------------------------------------------------------

/// The open-file flag bit that marks a FreeBSD `O_EXEC`/`O_SEARCH` open (Linux has `O_PATH`
/// for both, and `F_GETFL` must give FreeBSD's `O_EXEC` back). Bit 31: no Linux open flag.
pub const EXEC_MARK: u32 = 0x8000_0000;
/// FreeBSD `O_EXEC` (= `O_SEARCH`).
pub const FBSD_O_EXEC: u64 = 0x0004_0000;

/// After a FreeBSD `open`/`openat` with flags `fflags` gave descriptor `r`: an `O_EXEC`
/// open (no read or write access) marks its open file. Returns `r`.
pub fn after_open(r: i64, fflags: u64) -> i64 {
    if r >= 0 && fflags & FBSD_O_EXEC != 0 && fflags & 3 == 0 {
        crate::task::with_current_fds_mut(|fds| {
            if let Some(FileDescriptor::Vnode(f)) = fds.get(r as usize) {
                f.lock().flags |= EXEC_MARK;
            }
        });
    }
    r
}

/// FreeBSD `F_GETFL` of descriptor `fd` given the translated flags `f`: an `O_EXEC` open shows
/// `O_EXEC`, not `O_PATH`.
pub fn getfl_exec(fd: u64, f: i64) -> i64 {
    const FBSD_O_PATH: i64 = 0x0040_0000;
    let marked = crate::task::with_current_fds_mut(|fds| matches!(fds.get(fd as i32 as usize), Some(FileDescriptor::Vnode(v)) if v.lock().flags & EXEC_MARK != 0));
    if marked {
        (f & !FBSD_O_PATH) | FBSD_O_EXEC as i64
    } else {
        f
    }
}
