//! # cgroup v2 rules (wave 13, Group SA): pure functions of their inputs
//!
//! The control-group *directories* are pool directories under `/sys/fs/cgroup` (vfs-server
//! makes, lists and removes them like any directory); a process's group is the kernel's
//! `Process::cgroup` path; the interface files in every group directory (`cgroup.procs`,
//! `cgroup.events`, ...) are the kernel's ([`super::cgroup`]). This file holds the decisions,
//! host-tested in `tests/host-w13-sa`:
//!
//! - **Which file** a path names ([`file_of`]).
//! - **Owners (delegation).** A group's interface files belong to the user root gave the
//!   group to (`chown` of its `cgroup.procs`, as systemd chowns `user@UID.service` for the
//!   user's manager); a group made below it belongs to the same user (Linux gives a new
//!   group's files to its creator, who in a delegated subtree is that user); else root
//!   ([`owner_of`]).
//! - **Moving a process** (a write of a PID to `cgroup.procs`), cgroup v2's rule: the writer
//!   may write the target group's `cgroup.procs` (it owns it) and the `cgroup.procs` of the
//!   common ancestor of the process's group and the target; Hydra also asks that a user
//!   moves only its own processes ([`may_move`]).
//! - **`populated`** in `cgroup.events`: the group or a group below it has a live process
//!   ([`populated`]).

use alloc::collections::BTreeMap;
use alloc::string::String;

/// `EACCES`.
pub const EACCES: i64 = -13;
/// `EINVAL`.
pub const EINVAL: i64 = -22;
/// `ESRCH`.
pub const ESRCH: i64 = -3;
/// `ENOENT`.
pub const ENOENT: i64 = -2;
/// `EOPNOTSUPP`.
pub const EOPNOTSUPP: i64 = -95;

/// Where the cgroup v2 hierarchy is mounted.
pub const ROOT: &str = "/sys/fs/cgroup";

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
/// absolute path names, when it names a group's interface file.
pub fn file_of(abs: &str) -> Option<(&str, Kind)> {
    let rest = abs.strip_prefix(ROOT)?;
    let (group, name) = rest.rsplit_once('/')?;
    let kind = kind_of(name)?;
    (group.is_empty() || (group.starts_with('/') && group_ok(group))).then_some((group, kind))
}

/// Whether group path `g` (`/a/b`) has only plain names (no empty, `.` or `..` parts).
pub fn group_ok(g: &str) -> bool {
    g.split('/').skip(1).all(|c| !c.is_empty() && c != "." && c != "..")
}

/// Whether group `g` is `anc` or below it (`""` is the root group).
pub fn within(g: &str, anc: &str) -> bool {
    anc.is_empty() || g == anc || (g.starts_with(anc) && g.as_bytes().get(anc.len()) == Some(&b'/'))
}

/// The nearest common ancestor of groups `a` and `b` (`""`: the root group).
pub fn common_ancestor<'a>(a: &'a str, b: &str) -> &'a str {
    let mut c = a;
    loop {
        if within(b, c) {
            return c;
        }
        c = match c.rfind('/') {
            Some(i) => &c[..i],
            None => "",
        };
    }
}

/// The owner `(uid, gid)` of group `g`'s interface files: the nearest recorded owner of `g`
/// or a group above it ([`Owners`]), else root.
pub fn owner_of(owners: &Owners, g: &str) -> (u32, u32) {
    let mut c = g;
    loop {
        if let Some(o) = owners.get(c) {
            return *o;
        }
        if c.is_empty() {
            return (0, 0);
        }
        c = match c.rfind('/') {
            Some(i) => &c[..i],
            None => "",
        };
    }
}

/// The recorded owners: group path to `(uid, gid)` (set by root's `chown` of its files).
pub type Owners = BTreeMap<String, (u32, u32)>;

/// The mode of an interface file.
pub fn mode_of(kind: Kind) -> u32 {
    match kind {
        Kind::Events | Kind::Controllers => 0o444,
        _ => 0o644,
    }
}

/// Whether a caller with effective uid `euid` may open a file of kind `kind` whose owner is
/// `owner` for writing.
pub fn may_open_write(euid: u32, kind: Kind, owner: u32) -> bool {
    mode_of(kind) & 0o200 != 0 && (euid == 0 || euid == owner)
}

/// Whether a writer with effective uid `euid` may move a process whose real and effective
/// uids are `target` from group `from` into group `to` (cgroup v2: write access to the target
/// and to the common ancestor's `cgroup.procs`; Hydra: and only its own processes).
pub fn may_move(owners: &Owners, euid: u32, target: (u32, u32), from: &str, to: &str) -> Result<(), i64> {
    if euid == 0 {
        return Ok(());
    }
    if target.0 != euid && target.1 != euid {
        return Err(EACCES);
    }
    if owner_of(owners, to).0 != euid || owner_of(owners, common_ancestor(from, to)).0 != euid {
        return Err(EACCES);
    }
    Ok(())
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
