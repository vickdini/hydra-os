//! # cgroup v2 interface files (wave 13, Group SA)
//!
//! The kernel keeps each process's control group (`Process::cgroup`: inherited at fork, read
//! by `/proc/N/cgroup` and the bpf device programs). The group directories are pool
//! directories under `/sys/fs/cgroup` (vfs-server); the interface files in each of them
//! (`cgroup.procs`, `cgroup.threads`, `cgroup.events`, `cgroup.controllers`,
//! `cgroup.subtree_control`, `cgroup.type`) are names vfs-server redirects here (its
//! `calls/served.rs`), and served by the entry points below, which take the group path (below
//! `/sys/fs/cgroup`) and the file. The rules are in [`super::cgroup_rules`] (delegation: who
//! owns a group's files and who may move which process where).

use alloc::string::String;

pub use super::cgroup_rules::Kind;
use super::cgroup_rules::{self as rules, Owners};

/// The recorded owners of groups (root's `chown` of a group's interface files).
static OWNERS: spin::Mutex<Owners> = spin::Mutex::new(Owners::new());

/// The group and file `abs` names, when it is a group's interface file.
pub fn file_of(abs: &str) -> Option<(String, Kind)> {
    rules::file_of(abs).map(|(g, k)| (String::from(g), k))
}

/// The owner `(uid, gid)` of group `group`'s files.
pub fn owner(group: &str) -> (u32, u32) {
    rules::owner_of(&OWNERS.lock(), group)
}

/// Whether the caller may open file `kind` of group `group` (`write`: for writing): `EACCES`
/// when the file is read-only or the caller is neither root nor its owner.
pub fn open_check(group: &str, kind: Kind, write: bool) -> Result<(), i64> {
    if write && !rules::may_open_write(super::vfs::creds().euid, kind, owner(group).0) {
        return Err(rules::EACCES);
    }
    Ok(())
}

/// The process IDs in group `group` (live processes only), one per line.
fn procs_text(group: &str) -> String {
    let mut text = String::new();
    for p in super::proc::PROCS.lock().values().filter(|p| !p.zombie && p.cgroup.as_deref().unwrap_or("") == group) {
        text.push_str(&alloc::format!("{}\n", p.pid));
    }
    text
}

/// Whether group `group` or one below it has a live process.
pub fn is_populated(group: &str) -> bool {
    let procs = super::proc::PROCS.lock();
    rules::populated(group, procs.values().filter(|p| !p.zombie).map(|p| p.cgroup.as_deref().unwrap_or("")))
}

/// The text of file `kind` of group `group`.
pub fn text(group: &str, kind: Kind) -> String {
    match kind {
        Kind::Procs | Kind::Threads => procs_text(group),
        Kind::Events => rules::events_text(is_populated(group)),
        Kind::Controllers | Kind::SubtreeControl => String::from("\n"),
        Kind::Type => String::from("domain\n"),
    }
}

/// A write of `buf` to file `kind` of group `group` (the open was checked): the bytes taken.
pub fn write(group: &str, kind: Kind, buf: &[u8]) -> Result<usize, i64> {
    match kind {
        Kind::Procs => {
            let mut pid = rules::parse_pid(buf)?;
            if pid == 0 {
                pid = super::proc::current_ids().1;
            } else {
                // (a PID as the writer's PID namespace numbers it)
                pid = super::ns::pid_from_caller(pid);
            }
            move_process(pid, group)?;
            Ok(buf.len())
        }
        Kind::SubtreeControl => rules::subtree_control_write(buf).map(|_| buf.len()),
        Kind::Threads => Err(rules::EOPNOTSUPP),
        _ => Err(rules::EINVAL),
    }
}

/// Moves process `pid` (system-wide ID) into group `to`, under the delegation rules.
pub fn move_process(pid: u64, to: &str) -> Result<(), i64> {
    let euid = super::vfs::creds().euid;
    let target = crate::task::SCHEDULER.lock().with_process(pid, |t| (t.uid, t.euid)).ok_or(rules::ESRCH)?;
    let mut procs = super::proc::PROCS.lock();
    let p = procs.get_mut(&pid).filter(|p| !p.zombie).ok_or(rules::ESRCH)?;
    let from = p.cgroup.clone();
    rules::may_move(&OWNERS.lock(), euid, target, from.as_deref().unwrap_or(""), to)?;
    p.cgroup = if to.is_empty() { None } else { Some(alloc::sync::Arc::from(to)) };
    Ok(())
}

/// `chown` of file `kind` of group `group` to (`uid`, `gid`) (`u32::MAX`: unchanged): root
/// gives the group (its files and the groups made below it) to that user, as systemd
/// delegates `user@UID.service`. Others get `EPERM` unless nothing changes.
pub fn chown(group: &str, uid: u32, gid: u32) -> Result<(), i64> {
    let cur = owner(group);
    let new = (if uid == u32::MAX { cur.0 } else { uid }, if gid == u32::MAX { cur.1 } else { gid });
    if new == cur {
        return Ok(());
    }
    if super::vfs::creds().euid != 0 {
        return Err(-1);
    }
    OWNERS.lock().insert(String::from(group), new);
    Ok(())
}

/// Fills in `st` for file `kind` of group `group` (mode and owner).
pub fn stat(group: &str, kind: Kind, st: &mut super::types::LinuxStat) {
    let (uid, gid) = owner(group);
    st.st_mode = 0o100000 | rules::mode_of(kind);
    st.st_uid = uid;
    st.st_gid = gid;
    st.st_size = 0;
}
