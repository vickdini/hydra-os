//! # cgroup v2 rules (wave 13, Group SA): pure functions of their inputs
//!
//! The control-group *directories* are pool directories under `/sys/fs/cgroup` (vfs-server
//! makes, lists and removes them like any directory, and tells the kernel: `LX_FH_CGROUP`);
//! a process's group is the kernel's `Process::cgroup` path; the interface files in every
//! group directory (`cgroup.procs`, `cgroup.events`, ...) are the kernel's
//! ([`super::cgroup`]). This file holds the decisions, host-tested in `tests/host-w13-sa`:
//!
//! - **Which file** a path names ([`file_of`]); group names are plain (no empty, `.`,
//!   `..` or control-character parts: [`group_ok`]).
//! - **The groups** that exist ([`Groups`]: made by vfs-server's `mkdir`, with the maker's
//!   ids as owner, as Linux gives a new group's files to its creator; removed by `rmdir`,
//!   which fails with `EBUSY` while the group is populated: [`may_remove`]). Root's `chown`
//!   of a group's files gives it to a user (systemd's delegation of `user@UID.service`).
//! - **Moving a process** (a write of a PID to `cgroup.procs`), cgroup v2's rule: the writer
//!   may write the target group's `cgroup.procs` (it owns it) and the `cgroup.procs` of the
//!   common ancestor of the process's group and the target; Hydra also asks, as Linux's
//!   `cgroup_procs_write_permission` once did, that the process's real or saved uid is the
//!   writer's effective uid ([`may_move`]). "Privileged" (any group, any process) is root of
//!   the initial user namespace outside any jail ([`super::cgroup`] decides it).
//! - **Who sees which process** in `cgroup.procs`: its PID namespace ([`pid_visible`]).
//! - **`populated`** in `cgroup.events`: the group or a group below it has a live process
//!   ([`populated`]).

use alloc::collections::BTreeMap;
use alloc::string::String;

/// `EPERM`.
pub const EPERM: i64 = -1;
/// `ENOENT`.
pub const ENOENT: i64 = -2;
/// `ESRCH`.
pub const ESRCH: i64 = -3;
/// `EACCES`.
pub const EACCES: i64 = -13;
/// `EBUSY`.
pub const EBUSY: i64 = -16;
/// `EINVAL`.
pub const EINVAL: i64 = -22;
/// `EOPNOTSUPP`.
pub const EOPNOTSUPP: i64 = -95;

/// Where the cgroup v2 hierarchy is mounted.
pub const ROOT: &str = "/sys/fs/cgroup";
/// The longest group path accepted (bytes).
pub const PATH_MAX: usize = 1024;

/// An interface file of a group directory.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Kind {
    /// `cgroup.procs`: the processes in the group; a PID written moves that process here.
    Procs,
    /// `cgroup.threads`: the group's threads (Hydra lists the processes; no threaded groups).
    Threads,
    /// `cgroup.events`: `populated` and `frozen`.
    Events,
    /// `cgroup.controllers`: the controllers available (none on Hydra).
    Controllers,
    /// `cgroup.subtree_control`: the controllers enabled for the groups below (none).
    SubtreeControl,
    /// `cgroup.type`: `domain`.
    Type,
}

/// The interface file names and their kinds.
pub const FILES: [(&str, Kind); 6] = [
    ("cgroup.procs", Kind::Procs),
    ("cgroup.threads", Kind::Threads),
    ("cgroup.events", Kind::Events),
    ("cgroup.controllers", Kind::Controllers),
    ("cgroup.subtree_control", Kind::SubtreeControl),
    ("cgroup.type", Kind::Type),
];

/// The kind of interface file `name`, if it is one.
pub fn kind_of(name: &str) -> Option<Kind> {
    FILES.iter().find(|f| f.0 == name).map(|f| f.1)
}

/// The group (path below [`ROOT`]: `""` for the root group, else `/a/b`) and the file an
/// absolute path names, when it names a group's interface file (whether the group exists is
/// [`Groups`]' question).
pub fn file_of(abs: &str) -> Option<(&str, Kind)> {
    let rest = abs.strip_prefix(ROOT)?;
    let (group, name) = rest.rsplit_once('/')?;
    let kind = kind_of(name)?;
    (group.is_empty() || group_ok(group)).then_some((group, kind))
}

/// Whether one name of a group path is acceptable: not empty, `.` or `..`, no control
/// characters (a newline would forge lines of `/proc/N/cgroup`), no `/`.
pub fn name_ok(n: &str) -> bool {
    !n.is_empty() && n != "." && n != ".." && n.len() <= 255 && !n.bytes().any(|b| b < 0x20 || b == 0x7f || b == b'/')
}

/// Whether group path `g` (`/a/b`) has only acceptable names.
pub fn group_ok(g: &str) -> bool {
    g.len() <= PATH_MAX && g.starts_with('/') && g[1..].split('/').all(name_ok)
}

/// Whether group `g` is `anc` or below it (`""` is the root group).
pub fn within(g: &str, anc: &str) -> bool {
    anc.is_empty() || g == anc || (g.starts_with(anc) && g.as_bytes().get(anc.len()) == Some(&b'/'))
}

/// The parent of group `g` (`""` for a top-level group and for the root itself).
pub fn parent_of(g: &str) -> &str {
    g.rfind('/').map_or("", |i| &g[..i])
}

/// The nearest common ancestor of groups `a` and `b` (`""`: the root group).
pub fn common_ancestor<'a>(a: &'a str, b: &str) -> &'a str {
    let mut c = a;
    loop {
        if within(b, c) {
            return c;
        }
        c = parent_of(c);
    }
}

/// The groups that exist (the root `""` always does), with their owners `(uid, gid)`.
pub type Groups = BTreeMap<String, (u32, u32)>;

/// Whether group `g` exists.
pub fn exists(groups: &Groups, g: &str) -> bool {
    g.is_empty() || groups.contains_key(g)
}

/// The owner of group `g`'s files (root's for the root group and for a group the table does
/// not know).
pub fn owner_of(groups: &Groups, g: &str) -> (u32, u32) {
    groups.get(g).copied().unwrap_or((0, 0))
}

/// vfs-server made directory `g` for a caller with ids `ids`: the group exists, its files
/// the maker's; an ancestor the table does not know (a directory an earlier boot left in the
/// pool) is recorded as root's.
pub fn made(groups: &mut Groups, g: &str, ids: (u32, u32)) -> Result<(), i64> {
    if !group_ok(g) {
        return Err(EINVAL);
    }
    let mut p = parent_of(g);
    while !p.is_empty() && !groups.contains_key(p) {
        groups.insert(String::from(p), (0, 0));
        p = parent_of(p);
    }
    groups.entry(String::from(g)).or_insert(ids);
    Ok(())
}

/// Whether group `g` may be removed: never the root, and not while populated (`EBUSY`).
pub fn may_remove(g: &str, populated: bool) -> Result<(), i64> {
    if g.is_empty() || populated {
        return Err(EBUSY);
    }
    Ok(())
}

/// Forgets group `g` and every group below it (its directory is gone).
pub fn removed(groups: &mut Groups, g: &str) {
    groups.retain(|k, _| !within(k, g));
}

/// The mode of an interface file.
pub fn mode_of(kind: Kind) -> u32 {
    match kind {
        Kind::Events | Kind::Controllers => 0o444,
        _ => 0o644,
    }
}

/// Whether a caller with effective uid `euid` (`privileged`: root of the initial user
/// namespace, not jailed) may open a file of kind `kind` whose owner is `owner` for writing.
pub fn may_open_write(privileged: bool, euid: u32, kind: Kind, owner: u32) -> bool {
    // (root's groups are the privileged root's only: a jailed or user-namespaced root owns
    // none of them)
    mode_of(kind) & 0o200 != 0 && (privileged || (euid == owner && owner != 0))
}

/// Whether a writer with effective uid `euid` may move a process whose real and saved uids
/// are `target` from group `from` into group `to` (cgroup v2: write access to the target's
/// and to the common ancestor's `cgroup.procs`; and the process must be the writer's: its
/// real or saved uid, not merely its effective one).
pub fn may_move(groups: &Groups, privileged: bool, euid: u32, target: (u32, u32), from: &str, to: &str) -> Result<(), i64> {
    if !exists(groups, to) {
        return Err(ENOENT);
    }
    if privileged {
        return Ok(());
    }
    // (an unprivileged uid 0 owns no group: root's groups, the root group among them, are the
    // privileged root's)
    if euid == 0 || (target.0 != euid && target.1 != euid) {
        return Err(EACCES);
    }
    if owner_of(groups, to).0 != euid || owner_of(groups, common_ancestor(from, to)).0 != euid {
        return Err(EACCES);
    }
    Ok(())
}

/// Whether a caller whose PID namespace's init is `caller_init` (`None`: the initial one)
/// sees process `pid`, which is in the PID namespaces whose inits are `target_inits`.
pub fn pid_visible(caller_init: Option<u64>, pid: u64, target_inits: &[u64]) -> bool {
    match caller_init {
        None => true,
        Some(i) => pid == i || target_inits.contains(&i),
    }
}

/// The process ID a write to `cgroup.procs` names (`"0"`: the writer; surrounding white
/// space allowed, as Linux's kstrtoint on the trimmed buffer).
pub fn parse_pid(buf: &[u8]) -> Result<u64, i64> {
    let text = core::str::from_utf8(buf).map_err(|_| EINVAL)?;
    text.trim().parse::<u64>().map_err(|_| EINVAL)
}

/// Whether group `g` is populated: one of `groups` (the groups of the live processes; `""` is
/// the root group) is `g` or below it.
pub fn populated<'a>(g: &str, mut groups: impl Iterator<Item = &'a str>) -> bool {
    groups.any(|p| within(p, g))
}

/// The text of `cgroup.events`.
pub fn events_text(populated: bool) -> String {
    alloc::format!("populated {}\nfrozen 0\n", populated as u8)
}

/// What a write to `cgroup.subtree_control` does: Hydra has no controllers, so an empty
/// write is accepted and one that names a controller fails as Linux fails for one that is not
/// available (`ENOENT`); anything not `+name`/`-name` is `EINVAL`.
pub fn subtree_control_write(buf: &[u8]) -> Result<(), i64> {
    let text = core::str::from_utf8(buf).map_err(|_| EINVAL)?;
    for w in text.split_whitespace() {
        let name = w.strip_prefix('+').or_else(|| w.strip_prefix('-')).ok_or(EINVAL)?;
        if name.is_empty() {
            return Err(EINVAL);
        }
        // A "-" of a controller that is not on is fine on Linux
        if w.starts_with('+') {
            return Err(ENOENT);
        }
    }
    Ok(())
}
