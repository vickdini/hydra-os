//! # cgroup v2 interface files (wave 13, Group SA)
//!
//! The kernel keeps each process's control group (`Process::cgroup`: inherited at fork, read
//! by `/proc/N/cgroup` and the bpf device programs) and the table of groups that exist
//! ([`GROUPS`], with their owners). The group directories are pool directories under
//! `/sys/fs/cgroup`: vfs-server tells this table when one is made or removed
//! ([`svc_ctl`], `SYS_LX_OBJ` op `LX_FH_CGROUP`; a populated group is not removed: `EBUSY`),
//! and refuses symbolic links, other files and renames in that tree. The interface files in
//! each group directory (`cgroup.procs`, `cgroup.threads`, `cgroup.events`,
//! `cgroup.controllers`, `cgroup.subtree_control`, `cgroup.type`) are names vfs-server
//! redirects here (its `calls/served.rs`), served by the entry points below, which take the
//! group path (below `/sys/fs/cgroup`) and the file; a group the table does not have has no
//! files. The rules are in [`super::cgroup_rules`].

use alloc::string::String;

use crate::lx::procview::ProcView;

pub use super::cgroup_rules::Kind;
use super::cgroup_rules::{self as rules, Groups};

/// The groups that exist, with their owners.
static GROUPS: spin::Mutex<Groups> = spin::Mutex::new(Groups::new());

/// `CAP_DAC_OVERRIDE` (root's bypass of file permissions).
const CAP_DAC_OVERRIDE: u64 = 1 << 1;

/// `LX_FH_CGROUP` sub-operations (low byte of the first argument; the path length above it).
pub const LX_CG_MADE: u64 = 1;
/// See [`LX_CG_MADE`]: remove a group (`EBUSY` while populated).
pub const LX_CG_REMOVE: u64 = 2;
/// See [`LX_CG_MADE`]: the real tree's top object number.
pub const LX_CG_ROOT: u64 = 3;

/// The pool object number of the Linux root's `/sys/fs/cgroup` (made by `devices` at boot;
/// 0 before): the one tree whose directories are groups.
static ROOT_INO: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);

/// Records the real tree's top (`devices::populate`).
pub fn set_root_ino(ino: u64) {
    ROOT_INO.store(ino, core::sync::atomic::Ordering::Relaxed);
}

/// The group and file `abs` names, when it is an interface file of a group that exists.
pub fn file_of(abs: &str) -> Option<(String, Kind)> {
    let (g, k) = rules::file_of(abs)?;
    rules::exists(&GROUPS.lock(), g).then(|| (String::from(g), k))
}

/// The owner `(uid, gid)` of group `group`'s files.
pub fn owner(group: &str) -> (u32, u32) {
    rules::owner_of(&GROUPS.lock(), group)
}

/// Whether the caller is privileged here: root with `CAP_DAC_OVERRIDE` in the initial user
/// namespace and in no jail (a jailed or user-namespaced root is an ordinary user to the
/// host's groups).
fn privileged() -> bool {
    let root = crate::task::with_current_task_mut(|t| t.euid == 0 && t.caps.has(CAP_DAC_OVERRIDE)).unwrap_or(false);
    if !root {
        return false;
    }
    let (_, me) = super::proc::current_ids();
    super::proc::PROCS.lock().get(&me).map_or(true, host_ns)
}

/// Whether process `p` is in the initial user namespace and no jail.
#[cfg(target_os = "uefi")]
fn host_ns(p: &alloc::boxed::Box<super::proc::Process>) -> bool {
    p.ns.user.is_none() && p.ns.jail == 0
}
#[cfg(not(target_os = "uefi"))]
fn host_ns<T>(_p: &T) -> bool {
    true
}

/// Whether the caller may open file `kind` of group `group` (`write`: for writing): `ENOENT`
/// for a group that is gone, `EACCES` when the file is read-only or the caller is neither
/// privileged nor its owner.
pub fn open_check(group: &str, kind: Kind, write: bool) -> Result<(), i64> {
    if !rules::exists(&GROUPS.lock(), group) {
        return Err(rules::ENOENT);
    }
    if write && !rules::may_open_write(privileged(), super::vfs::creds().euid, kind, owner(group).0) {
        return Err(rules::EACCES);
    }
    Ok(())
}

/// The process IDs in group `group` that the caller sees (its process view: PID namespace
/// and jail), as it numbers them (outward), one per line.
fn procs_text(group: &str) -> String {
    let view = ProcView::current();
    let mut text = String::new();
    let procs = super::proc::PROCS.lock();
    for p in procs.values().filter(|p| !p.zombie && p.cgroup.as_deref().unwrap_or("") == group) {
        // (seen, then numbered: a jail hides processes, not the numbers it shows)
        if !view.sees(&*procs, p.pid) {
            continue;
        }
        match view.outward(&*procs, p.pid) {
            0 => {}
            id => text.push_str(&alloc::format!("{}\n", id)),
        }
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
            // (wave17 G17-A: the writer's view ID: `move_process` asks the view)
            let pid = rules::parse_pid(buf)?;
            move_process(pid, group)?;
            Ok(buf.len())
        }
        Kind::SubtreeControl => rules::subtree_control_write(buf).map(|_| buf.len()),
        Kind::Threads => Err(rules::EOPNOTSUPP),
        _ => Err(rules::EINVAL),
    }
}

/// Moves process `id` (as the caller names it: its view ID; 0 the caller) into group `to`,
/// under the delegation rules; a process outside the caller's view is `ESRCH`.
pub fn move_process(id: u64, to: &str) -> Result<(), i64> {
    let euid = super::vfs::creds().euid;
    let privileged = privileged();
    let view = ProcView::current();
    let (_, me) = super::proc::current_ids();
    let pid = if id == 0 { me } else { view.inward_with(|| super::proc::PROCS.lock(), id).ok_or(rules::ESRCH)? };
    let target = crate::task::SCHEDULER.lock().with_process(pid, |t| (t.uid, t.suid)).ok_or(rules::ESRCH)?;
    let mut procs = super::proc::PROCS.lock();
    // (the table may have changed since: the process asked again, under this hold)
    if !procs.get(&pid).is_some_and(|p| !p.zombie) || !view.sees(&*procs, pid) {
        return Err(rules::ESRCH);
    }
    let p = procs.get_mut(&pid).ok_or(rules::ESRCH)?;
    let from = p.cgroup.clone();
    rules::may_move(&GROUPS.lock(), privileged, euid, target, from.as_deref().unwrap_or(""), to)?;
    p.cgroup = if to.is_empty() { None } else { Some(alloc::sync::Arc::from(to)) };
    Ok(())
}

/// `chown` of a file of group `group` to (`uid`, `gid`) (`u32::MAX`: unchanged): the
/// privileged caller gives the group's files to that user, as systemd delegates
/// `user@UID.service`. Others get `EPERM` unless nothing changes.
pub fn chown(group: &str, uid: u32, gid: u32) -> Result<(), i64> {
    let mut groups = GROUPS.lock();
    if !rules::exists(&groups, group) {
        return Err(rules::ENOENT);
    }
    let cur = rules::owner_of(&groups, group);
    let new = (if uid == u32::MAX { cur.0 } else { uid }, if gid == u32::MAX { cur.1 } else { gid });
    if new == cur {
        return Ok(());
    }
    drop(groups);
    if !privileged() || group.is_empty() {
        return Err(rules::EPERM);
    }
    groups = GROUPS.lock();
    if let Some(o) = groups.get_mut(group) {
        *o = new;
    }
    Ok(())
}

/// Fills in `st` for file `kind` of group `group` (mode and owner).
pub fn stat(group: &str, kind: Kind, st: &mut super::types::LinuxStat) {
    let (uid, gid) = owner(group);
    st.st_mode = 0o100000 | rules::mode_of(kind);
    st.st_uid = uid;
    st.st_gid = gid;
    st.st_size = 0;
    // (w26-k: the device of the directory they are in, the pool's, as Linux shows one
    // device for a cgroup2 tree: runc opens them with openat2 RESOLVE_NO_XDEV from it)
    st.st_dev = 0x0801;
}

/// `SYS_LX_OBJ` op `LX_FH_CGROUP` of service host `h` (the file service only):
/// `(sub | len << 8, path, uid | gid << 32)`: the group whose path (`len` bytes at `path`
/// in the service's memory, below `/sys/fs/cgroup`) was made by a caller with those ids
/// ([`LX_CG_MADE`]), or is to be removed ([`LX_CG_REMOVE`]: `EBUSY` while populated; the
/// table forgets it and its owner, so a group made again at that path starts afresh).
#[cfg(target_os = "uefi")]
pub fn svc_ctl(h: crate::ipc::protocol::SvcId, a: u64, b: u64, c: u64) -> i64 {
    if crate::lx::svc::host_of(crate::ipc::protocol::LXS_VFS) != h {
        return rules::EPERM;
    }
    let root = ROOT_INO.load(core::sync::atomic::Ordering::Relaxed);
    if a & 0xFF == LX_CG_ROOT {
        return if root == 0 { -11 } else { root as i64 }; // (EAGAIN before boot made it)
    }
    let len = (a >> 8) as usize;
    if len <= 8 || len > rules::PATH_MAX + 8 {
        return rules::EINVAL;
    }
    let Ok(raw) = super::vfs::copy_in(b, len) else { return -14 };
    // (the tree vfs-server walked must be the real one: a directory a caller's own mount
    // namespace or root shows at /sys/fs/cgroup is not; EXDEV)
    let ino = u64::from_le_bytes(raw[..8].try_into().unwrap_or([0; 8]));
    if root == 0 || ino != root {
        return -18;
    }
    let Ok(g) = core::str::from_utf8(&raw[8..]) else { return rules::EINVAL };
    if !rules::group_ok(g) {
        return rules::EINVAL;
    }
    match a & 0xFF {
        LX_CG_MADE => rules::made(&mut GROUPS.lock(), g, (c as u32, (c >> 32) as u32)).map_or_else(|e| e, |_| 0),
        LX_CG_REMOVE => {
            // (the process table held across, before the group table as in `move_process`:
            // no process moves in between the check and the removal)
            let procs = super::proc::PROCS.lock();
            let populated = rules::populated(g, procs.values().filter(|p| !p.zombie).map(|p| p.cgroup.as_deref().unwrap_or("")));
            if let Err(e) = rules::may_remove(g, populated) {
                return e;
            }
            rules::removed(&mut GROUPS.lock(), g);
            drop(procs);
            0
        }
        _ => rules::EINVAL,
    }
}

// wave18 G18-A begin
/// The cgroup trees (their top's object number) swept of stale group directories in this
/// boot, or being swept ([`sweep_begin`]): `(top, done)`.
static SWEPT: spin::Mutex<alloc::vec::Vec<(u64, bool)>> = spin::Mutex::new(alloc::vec::Vec::new());

/// Whether the cgroup tree whose top is object `top` is to be swept now of the group
/// directories an earlier boot left (`devices::populate`): true once per tree and boot, at its
/// first population, before anything of that root runs; the caller sweeps and then calls
/// [`sweep_end`]. A caller that comes while another sweeps the tree waits until that sweep is
/// over (review 1: otherwise it could return and start a process whose new group the running
/// sweep then removed). The pool keeps directories across boots while this table starts
/// empty, and a directory the table does not know has no interface files: `mkdir` of it again
/// answers `EEXIST` and never makes the group, so on the NUC (an older hydra-logind that never
/// pruned such directories) every login's scope stayed a plain directory and every process
/// stayed in the root group (no session for polkit). Linux's cgroup2 starts empty at every
/// boot; so does Hydra's, now, whatever user space does.
pub fn sweep_begin(top: u64) -> bool {
    loop {
        {
            let mut swept = SWEPT.lock();
            match swept.iter().find(|e| e.0 == top) {
                Some(&(_, true)) => return false,
                Some(&(_, false)) => {}
                None => {
                    swept.push((top, false));
                    return true;
                }
            }
        }
        crate::task::yield_now();
    }
}

/// The sweep [`sweep_begin`] started for tree `top` is over: `done` (the tree is swept for
/// this boot), or not (the next population tries again).
pub fn sweep_end(top: u64, done: bool) {
    let mut swept = SWEPT.lock();
    if done {
        if let Some(e) = swept.iter_mut().find(|e| e.0 == top) {
            e.1 = true;
        }
    } else {
        swept.retain(|e| e.0 != top);
    }
}

/// Whether group `g` (`/a/b` below `/sys/fs/cgroup`) is in the table.
pub fn known(g: &str) -> bool {
    rules::exists(&GROUPS.lock(), g)
}
// wave18 G18-A end

/// Records group `g` as made by `ids` (host tests and the kernel's own callers).
pub fn made(g: &str, ids: (u32, u32)) -> Result<(), i64> {
    rules::made(&mut GROUPS.lock(), g, ids)
}
