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
//! - **Who sees which process** in `cgroup.procs`: the caller's process view
//!   (`lx::procview`, wave 17).
//! - **`populated`** in `cgroup.events`: the group or a group below it has a live process
//!   ([`populated`]).
//! - **Controllers** (w27-c): `cpu`, `memory` and `pids`. The root group has them all
//!   (`cgroup.controllers`); a group has those its parent enabled in `cgroup.subtree_control`
//!   ([`subtree_control_write`]: `+name` of one the group lacks is `ENOENT`, `-name` while a
//!   child still enables it `EBUSY`), and a controller's files exist in a group only then
//!   ([`present`]). The limits a write sets are parsed here ([`parse_max`], [`parse_cpu_max`],
//!   [`parse_weight`]) and kept per group ([`Ctl`]); which limit a process breaks, and whom
//!   the group's out-of-memory kill takes, are [`over_limit`] and [`oom_victims`]. Writing a
//!   controller's files of a group needs the parent group too ([`may_set`]: a delegated
//!   user sets the limits of the groups it made, not of the group it was given).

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
    // w27-c begin: the controllers' files, and two more of the core's
    /// `cgroup.kill`: `1` kills every process of the group and of the groups below it.
    Kill,
    /// `cgroup.stat`: `nr_descendants`, `nr_dying_descendants`.
    Stat,
    /// `memory.current`: the group's memory use (bytes; its processes' own pages).
    MemoryCurrent,
    /// `memory.max`: the hard limit (`max` or bytes): over it, the group's OOM kill.
    MemoryMax,
    /// `memory.high`: the throttle limit (accounted: `high` events, no throttling).
    MemoryHigh,
    /// `memory.low`: best-effort protection (kept, no effect: nothing is reclaimed).
    MemoryLow,
    /// `memory.min`: hard protection (kept, no effect).
    MemoryMin,
    /// `memory.peak`: the highest use seen.
    MemoryPeak,
    /// `memory.events`: `low high max oom oom_kill oom_group_kill`.
    MemoryEvents,
    /// `memory.stat`: the use by kind.
    MemoryStat,
    /// `memory.swap.current`: 0 (Hydra does not swap).
    MemorySwapCurrent,
    /// `memory.swap.max`: kept (no swap to limit).
    MemorySwapMax,
    /// `memory.oom.group`: `1`: the OOM kill takes the whole group.
    MemoryOomGroup,
    /// `pids.current`: the tasks (threads) of the group and below.
    PidsCurrent,
    /// `pids.max`: the most tasks: a fork or thread past it fails with `EAGAIN`.
    PidsMax,
    /// `pids.peak`: the most tasks seen.
    PidsPeak,
    /// `pids.events`: `max`: forks refused.
    PidsEvents,
    /// `cpu.max`: `quota period` (kept: accounting only).
    CpuMax,
    /// `cpu.weight`: 1..10000 (kept: accounting only).
    CpuWeight,
    /// `cpu.stat`: the CPU time of the group's live processes.
    CpuStat,
    // w27-c end
}

/// The interface file names and their kinds.
pub const FILES: [(&str, Kind); 26] = [
    ("cgroup.procs", Kind::Procs),
    ("cgroup.threads", Kind::Threads),
    ("cgroup.events", Kind::Events),
    ("cgroup.controllers", Kind::Controllers),
    ("cgroup.subtree_control", Kind::SubtreeControl),
    ("cgroup.type", Kind::Type),
    ("cgroup.kill", Kind::Kill),
    ("cgroup.stat", Kind::Stat),
    ("memory.current", Kind::MemoryCurrent),
    ("memory.max", Kind::MemoryMax),
    ("memory.high", Kind::MemoryHigh),
    ("memory.low", Kind::MemoryLow),
    ("memory.min", Kind::MemoryMin),
    ("memory.peak", Kind::MemoryPeak),
    ("memory.events", Kind::MemoryEvents),
    ("memory.stat", Kind::MemoryStat),
    ("memory.swap.current", Kind::MemorySwapCurrent),
    ("memory.swap.max", Kind::MemorySwapMax),
    ("memory.oom.group", Kind::MemoryOomGroup),
    ("pids.current", Kind::PidsCurrent),
    ("pids.max", Kind::PidsMax),
    ("pids.peak", Kind::PidsPeak),
    ("pids.events", Kind::PidsEvents),
    ("cpu.max", Kind::CpuMax),
    ("cpu.weight", Kind::CpuWeight),
    ("cpu.stat", Kind::CpuStat),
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
    use Kind::*;
    match kind {
        Events | Controllers | Stat | MemoryCurrent | MemoryPeak | MemoryEvents | MemoryStat | MemorySwapCurrent | PidsCurrent | PidsPeak | PidsEvents | CpuStat => 0o444,
        Kill => 0o200,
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

/// What a write to `cgroup.subtree_control` of a group does whose own controllers are
/// `available` (its `cgroup.controllers`) and whose children enable `busy` below them: the
/// controllers it turns on and off `(add, remove)`, as Linux: anything not `+name`/`-name`,
/// or a name that is no controller, is `EINVAL`; `+name` of a controller the group does not
/// have is `ENOENT`; `-name` while a child enables it for its own children is `EBUSY`; a
/// `-name` of one that is off is fine. The last word for a controller counts.
pub fn subtree_control_write(buf: &[u8], available: u8, busy: u8) -> Result<(u8, u8), i64> {
    let text = core::str::from_utf8(buf).map_err(|_| EINVAL)?;
    let (mut add, mut del) = (0u8, 0u8);
    for w in text.split_whitespace() {
        let name = w.strip_prefix('+').or_else(|| w.strip_prefix('-')).ok_or(EINVAL)?;
        let bit = CONTROLLERS.iter().find(|c| c.0 == name).map(|c| c.1).ok_or(EINVAL)?;
        if w.starts_with('+') {
            add |= bit;
            del &= !bit;
        } else {
            del |= bit;
            add &= !bit;
        }
    }
    if add & !available != 0 {
        return Err(ENOENT);
    }
    if del & busy != 0 {
        return Err(EBUSY);
    }
    Ok((add, del))
}

// w27-c begin: the controllers
/// The `cpu` controller's bit.
pub const CTL_CPU: u8 = 1;
/// The `memory` controller's bit.
pub const CTL_MEMORY: u8 = 2;
/// The `pids` controller's bit.
pub const CTL_PIDS: u8 = 4;
/// Every controller Hydra has (the root group's `cgroup.controllers`).
pub const CTL_ALL: u8 = CTL_CPU | CTL_MEMORY | CTL_PIDS;
/// The controllers, in Linux's order.
pub const CONTROLLERS: [(&str, u8); 3] = [("cpu", CTL_CPU), ("memory", CTL_MEMORY), ("pids", CTL_PIDS)];
/// No limit (`max`).
pub const MAX: u64 = u64::MAX;
/// The default `cpu.max` period (µs).
pub const CPU_PERIOD: u64 = 100_000;

/// The text of `cgroup.controllers` or `cgroup.subtree_control` for controllers `mask`.
pub fn controllers_text(mask: u8) -> String {
    let mut s = String::new();
    for c in CONTROLLERS.iter().filter(|c| mask & c.1 != 0) {
        if !s.is_empty() {
            s.push(' ');
        }
        s.push_str(c.0);
    }
    s.push('\n');
    s
}

/// The controller whose file `kind` is (0: the core's).
pub fn controller_of(kind: Kind) -> u8 {
    use Kind::*;
    match kind {
        MemoryCurrent | MemoryMax | MemoryHigh | MemoryLow | MemoryMin | MemoryPeak | MemoryEvents | MemoryStat | MemorySwapCurrent | MemorySwapMax | MemoryOomGroup => CTL_MEMORY,
        PidsCurrent | PidsMax | PidsPeak | PidsEvents => CTL_PIDS,
        CpuMax | CpuWeight | CpuStat => CTL_CPU,
        _ => 0,
    }
}

/// Whether file `kind` exists in a group: the root group (`root`) has the core's files but
/// `cgroup.kill`, and of the controllers' only `cpu.stat` and `memory.stat` (Linux's
/// `CFTYPE_NOT_ON_ROOT`); any other group has the core's and those of the controllers its
/// parent enabled (`parent_subtree`).
pub fn present(kind: Kind, root: bool, parent_subtree: u8) -> bool {
    if root {
        return !matches!(kind, Kind::Kill) && (controller_of(kind) == 0 || matches!(kind, Kind::CpuStat | Kind::MemoryStat));
    }
    let c = controller_of(kind);
    c == 0 || parent_subtree & c != 0
}

/// Whether a caller may write file `kind` of a group owned by `owner` whose parent's owner
/// is `parent_owner` ([`may_open_write`] first): a controller's file also needs the parent's
/// ownership unless privileged, so the user a group was delegated to (systemd's
/// `user@UID.service`, given by `chown`) limits the groups it makes below but cannot lift
/// the limits it was given (systemd leaves those files root's).
pub fn may_set(privileged: bool, euid: u32, kind: Kind, owner: u32, parent_owner: u32) -> bool {
    may_open_write(privileged, euid, kind, owner) && (privileged || controller_of(kind) == 0 || parent_owner == euid)
}

/// The value of a write of `max` or a number (`memory.*`: with Linux's `memparse` suffixes
/// `k`, `m`, `g`, `t`, either case), white space around it allowed.
pub fn parse_max(buf: &[u8], suffixes: bool) -> Result<u64, i64> {
    let text = core::str::from_utf8(buf).map_err(|_| EINVAL)?.trim();
    if text == "max" {
        return Ok(MAX);
    }
    let (digits, shift) = match text.as_bytes().last() {
        Some(b'k' | b'K') if suffixes => (&text[..text.len() - 1], 10),
        Some(b'm' | b'M') if suffixes => (&text[..text.len() - 1], 20),
        Some(b'g' | b'G') if suffixes => (&text[..text.len() - 1], 30),
        Some(b't' | b'T') if suffixes => (&text[..text.len() - 1], 40),
        _ => (text, 0),
    };
    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return Err(EINVAL);
    }
    let v: u64 = digits.parse().map_err(|_| EINVAL)?;
    v.checked_mul(1u64 << shift).ok_or(EINVAL)
}

/// A write of `cpu.max`: `quota [period]` (`quota`: `max` or µs; `period` 1000..1000000 µs,
/// unchanged when left out; a quota of at least 1000 µs).
pub fn parse_cpu_max(buf: &[u8], period: u64) -> Result<(u64, u64), i64> {
    let text = core::str::from_utf8(buf).map_err(|_| EINVAL)?;
    let mut w = text.split_whitespace();
    let quota = w.next().ok_or(EINVAL)?;
    let period = match w.next() {
        Some(p) => p.parse::<u64>().map_err(|_| EINVAL)?,
        None => period,
    };
    if w.next().is_some() || !(1000..=1_000_000).contains(&period) {
        return Err(EINVAL);
    }
    let quota = if quota == "max" { MAX } else { quota.parse::<u64>().map_err(|_| EINVAL)? };
    if quota != MAX && quota < 1000 {
        return Err(EINVAL);
    }
    Ok((quota, period))
}

/// A write of `cpu.weight` (1..10000).
pub fn parse_weight(buf: &[u8]) -> Result<u32, i64> {
    let v = parse_max(buf, false)?;
    if (1..=10000).contains(&v) { Ok(v as u32) } else { Err(ERANGE) }
}

/// `ERANGE`.
pub const ERANGE: i64 = -34;

/// The text of a limit: `max` or the number.
pub fn max_text(v: u64) -> String {
    if v == MAX { String::from("max\n") } else { alloc::format!("{}\n", v) }
}

/// One group's controller state: its `cgroup.subtree_control`, the limits written and what
/// was counted.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Ctl {
    /// The controllers enabled for the groups below.
    pub subtree: u8,
    /// `memory.max` (bytes).
    pub mem_max: u64,
    /// `memory.high` (bytes).
    pub mem_high: u64,
    /// `memory.low` (bytes).
    pub mem_low: u64,
    /// `memory.min` (bytes).
    pub mem_min: u64,
    /// `memory.swap.max` (bytes).
    pub swap_max: u64,
    /// `memory.oom.group`.
    pub oom_group: bool,
    /// `memory.peak` (bytes).
    pub mem_peak: u64,
    /// `memory.events` `high`.
    pub ev_high: u64,
    /// `memory.events` `max`.
    pub ev_max: u64,
    /// `memory.events` `oom`.
    pub ev_oom: u64,
    /// `memory.events` `oom_kill`.
    pub ev_oom_kill: u64,
    /// `memory.events` `oom_group_kill`.
    pub ev_oom_group_kill: u64,
    /// `pids.max`.
    pub pids_max: u64,
    /// `pids.peak`.
    pub pids_peak: u64,
    /// `pids.events` `max`.
    pub pids_ev_max: u64,
    /// `cpu.max` quota (µs).
    pub cpu_quota: u64,
    /// `cpu.max` period (µs).
    pub cpu_period: u64,
    /// `cpu.weight`.
    pub cpu_weight: u32,
}

impl Default for Ctl {
    fn default() -> Self {
        Ctl {
            subtree: 0,
            mem_max: MAX,
            mem_high: MAX,
            mem_low: 0,
            mem_min: 0,
            swap_max: MAX,
            oom_group: false,
            mem_peak: 0,
            ev_high: 0,
            ev_max: 0,
            ev_oom: 0,
            ev_oom_kill: 0,
            ev_oom_group_kill: 0,
            pids_max: MAX,
            pids_peak: 0,
            pids_ev_max: 0,
            cpu_quota: MAX,
            cpu_period: CPU_PERIOD,
            cpu_weight: 100,
        }
    }
}

impl Ctl {
    /// Forgets the state of the controllers in `mask` (the parent turned them off: Linux
    /// takes the controller's state away with its files; turned on again, it starts afresh).
    pub fn reset(&mut self, mask: u8) {
        let d = Ctl::default();
        if mask & CTL_MEMORY != 0 {
            self.mem_max = d.mem_max;
            self.mem_high = d.mem_high;
            self.mem_low = d.mem_low;
            self.mem_min = d.mem_min;
            self.swap_max = d.swap_max;
            self.oom_group = false;
            self.mem_peak = 0;
            self.ev_high = 0;
            self.ev_max = 0;
            self.ev_oom = 0;
            self.ev_oom_kill = 0;
            self.ev_oom_group_kill = 0;
        }
        if mask & CTL_PIDS != 0 {
            self.pids_max = d.pids_max;
            self.pids_peak = 0;
            self.pids_ev_max = 0;
        }
        if mask & CTL_CPU != 0 {
            self.cpu_quota = d.cpu_quota;
            self.cpu_period = d.cpu_period;
            self.cpu_weight = d.cpu_weight;
        }
    }
}

/// The controller state of each group (`""`: the root group).
pub type Ctls = BTreeMap<String, Ctl>;

/// The controllers group `g` has (its `cgroup.controllers`): every one for the root, else
/// its parent's `cgroup.subtree_control`.
pub fn available(ctls: &Ctls, g: &str) -> u8 {
    if g.is_empty() { CTL_ALL } else { ctls.get(parent_of(g)).map_or(0, |c| c.subtree) }
}

/// The controllers the children of group `g` enable for their own children.
pub fn children_busy(ctls: &Ctls, g: &str) -> u8 {
    ctls.iter().filter(|(k, _)| !k.is_empty() && parent_of(k) == g && k.as_str() != g).fold(0, |m, (_, c)| m | c.subtree)
}

/// Applies a write to `cgroup.subtree_control` of group `g` ([`subtree_control_write`]):
/// the children's state of a controller turned off is reset.
pub fn set_subtree(ctls: &mut Ctls, g: &str, buf: &[u8]) -> Result<(), i64> {
    let (add, del) = subtree_control_write(buf, available(ctls, g), children_busy(ctls, g))?;
    let c = ctls.entry(String::from(g)).or_default();
    let off = c.subtree & del;
    c.subtree = (c.subtree | add) & !del;
    if off != 0 {
        for (k, c) in ctls.iter_mut() {
            if !k.is_empty() && parent_of(k) == g && k.as_str() != g {
                c.reset(off);
            }
        }
    }
    Ok(())
}

/// The groups from `g` up to (not with) the root whose controller `ctl` is on (enabled by
/// their parent), nearest first: the groups whose limits of that controller apply to a
/// process in `g`.
pub fn limiting<'a>(ctls: &'a Ctls, g: &str, ctl: u8) -> alloc::vec::Vec<(&'a str, &'a Ctl)> {
    let mut v = alloc::vec::Vec::new();
    let mut cur = g;
    while !cur.is_empty() {
        if available(ctls, cur) & ctl != 0 {
            if let Some((k, c)) = ctls.get_key_value(cur) {
                v.push((k.as_str(), c));
            }
        }
        cur = parent_of(cur);
    }
    v
}

/// The first of `uses` (`(group, use, limit)`, nearest group first) whose use is past its
/// limit, if any (`over`: whether the use breaks the limit: `use > limit` for memory, a new
/// task `use + 1 > limit` for pids).
pub fn over_limit<'a>(uses: &[(&'a str, u64, u64)], adding: u64) -> Option<&'a str> {
    // (the outermost broken limit wins: Linux charges up the tree and fails at the first
    // ancestor that has no room; either is a group whose limit is broken)
    uses.iter().rev().find(|u| u.2 != MAX && u.1.saturating_add(adding) > u.2).map(|u| u.0)
}

/// Whom a group's out-of-memory kill takes, of its processes `procs` (`(pid, use)`): all of
/// them with `memory.oom.group`, else the one using most (the lowest pid of equals).
pub fn oom_victims(procs: &[(u64, u64)], group: bool) -> alloc::vec::Vec<u64> {
    if group {
        return procs.iter().map(|p| p.0).collect();
    }
    let mut best: Option<(u64, u64)> = None;
    for &(pid, used) in procs {
        if best.map_or(true, |b| used > b.1 || (used == b.1 && pid < b.0)) {
            best = Some((pid, used));
        }
    }
    best.map(|b| alloc::vec![b.0]).unwrap_or_default()
}

/// The text of `memory.events`.
pub fn memory_events_text(c: &Ctl) -> String {
    alloc::format!("low 0\nhigh {}\nmax {}\noom {}\noom_kill {}\noom_group_kill {}\n", c.ev_high, c.ev_max, c.ev_oom, c.ev_oom_kill, c.ev_oom_group_kill)
}

/// The text of `memory.stat` for `anon` and `file` bytes and `faults` page faults.
pub fn memory_stat_text(anon: u64, file: u64) -> String {
    alloc::format!(
        "anon {anon}\nfile {file}\nkernel 0\nkernel_stack 0\npagetables 0\nsec_pagetables 0\npercpu 0\nsock 0\nvmalloc 0\nshmem 0\nfile_mapped {file}\nfile_dirty 0\nfile_writeback 0\nswapcached 0\nanon_thp 0\nfile_thp 0\nshmem_thp 0\ninactive_anon 0\nactive_anon {anon}\ninactive_file 0\nactive_file {file}\nunevictable 0\nslab_reclaimable 0\nslab_unreclaimable 0\nslab 0\npgscan 0\npgsteal 0\npgfault 0\npgmajfault 0\n"
    )
}

/// The text of `pids.events`.
pub fn pids_events_text(c: &Ctl) -> String {
    alloc::format!("max {}\n", c.pids_ev_max)
}

/// The text of `cpu.max`.
pub fn cpu_max_text(c: &Ctl) -> String {
    if c.cpu_quota == MAX { alloc::format!("max {}\n", c.cpu_period) } else { alloc::format!("{} {}\n", c.cpu_quota, c.cpu_period) }
}

/// The text of `cpu.stat` for `user` and `system` µs.
pub fn cpu_stat_text(user: u64, system: u64) -> String {
    alloc::format!("usage_usec {}\nuser_usec {}\nsystem_usec {}\nnr_periods 0\nnr_throttled 0\nthrottled_usec 0\nnr_bursts 0\nburst_usec 0\n", user + system, user, system)
}

/// The text of `cgroup.stat` for group `g`.
pub fn stat_text(groups: &Groups, g: &str) -> String {
    let n = groups.keys().filter(|k| k.as_str() != g && within(k, g)).count();
    alloc::format!("nr_descendants {}\nnr_dying_descendants 0\n", n)
}

/// Group `g` (the real path) as a process whose cgroup namespace's root is group `root`
/// sees it (`/proc/N/cgroup`): below the root, from it (`/` for the root itself); elsewhere
/// with `..` up from the root, as Linux shows a group outside the namespace.
pub fn ns_relative(root: &str, g: &str) -> String {
    if within(g, root) {
        let rest = &g[root.len()..];
        return String::from(if rest.is_empty() { "/" } else { rest });
    }
    let common = common_ancestor(root, g);
    let ups = root[common.len()..].split('/').filter(|s| !s.is_empty()).count();
    let mut s = String::new();
    for _ in 0..ups {
        s.push_str("/..");
    }
    s.push_str(&g[common.len()..]);
    s
}

/// A write of `cgroup.kill` (`1`) or `memory.oom.group` (`0`/`1`).
pub fn parse_flag(buf: &[u8], zero_ok: bool) -> Result<bool, i64> {
    match core::str::from_utf8(buf).map_err(|_| EINVAL)?.trim() {
        "1" => Ok(true),
        "0" if zero_ok => Ok(false),
        _ => Err(EINVAL),
    }
}
// w27-c end
