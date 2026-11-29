//! # FreeBSD `procctl` reaper tree, the pure part (wave 13, Group FC)
//!
//! Who belongs to which reaper (`PROC_REAP_STATUS`, `PROC_REAP_GETPIDS`, `PROC_REAP_KILL`),
//! from a snapshot of the process tree. No kernel state: host-tested in `tests/host-w13-fc`.

use alloc::vec::Vec;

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

