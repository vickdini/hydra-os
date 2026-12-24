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
//!
//! w27-c: the `cpu`, `memory` and `pids` controllers ([`CTLS`]). `memory.max` is enforced
//! by the page fault path ([`fault_check`]: sampled, every 256th fault while some group has
//! a limit, nothing otherwise), which kills the group's largest process (all of them with
//! `memory.oom.group`); a group's use is its processes' own pages (anonymous memory and
//! private copies), counted from their page tables when asked. `pids.max` is enforced at
//! `clone` ([`may_clone`]). `cpu.max` and `cpu.weight` are kept and shown, not applied;
//! `memory.high`, `.low`, `.min` and `.swap.max` likewise (docs/containers-step2.md).

use alloc::string::String;

use crate::lx::procview::ProcView;

pub use super::cgroup_rules::Kind;
use super::cgroup_rules::{self as rules, Groups};

/// The groups that exist, with their owners.
static GROUPS: spin::Mutex<Groups> = spin::Mutex::new(Groups::new());

// w27-c begin
/// The controllers' state of each group (taken last: nothing else is locked under it).
static CTLS: spin::Mutex<rules::Ctls> = spin::Mutex::new(rules::Ctls::new());
/// Whether some group has a `memory.max`: the page fault path's gate.
pub static MEM_LIMITED: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);
/// Whether some group has a `pids.max`: `clone`'s gate.
static PIDS_LIMITED: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);
/// Page faults counted while [`MEM_LIMITED`], per process (by its number's slot; every
/// 256th of a slot is checked). w27-c review 1 (K2): per slot, not one counter for all, so a
/// process's own faults decide when it is checked.
static FAULTS: [core::sync::atomic::AtomicU32; 64] = [const { core::sync::atomic::AtomicU32::new(0) }; 64];
/// w27-c review 1 (K2): a slot whose process had pages filled in by the kernel (a system
/// call's buffer: `prefault_current`) past a 256-page step: checked at its next fault or
/// at the end of its system call.
static DUE: [core::sync::atomic::AtomicBool; 64] = [const { core::sync::atomic::AtomicBool::new(false) }; 64];

/// w27-c review 1 (K2): `pages` pages of the calling process were filled in by the kernel
/// (`prefault_current` for writing): they count as faults.
#[cfg(target_os = "uefi")]
pub fn note_populated(pages: u64) {
    use core::sync::atomic::Ordering::Relaxed;
    if !MEM_LIMITED.load(Relaxed) || pages == 0 {
        return;
    }
    let slot = mm_slot();
    let n = pages.min(u32::MAX as u64 / 2) as u32;
    let old = FAULTS[slot].fetch_add(n, Relaxed);
    if old >> 8 != old.wrapping_add(n) >> 8 {
        DUE[slot].store(true, Relaxed);
    }
}

/// w27-c review 1 (K2): the end of a system call while [`MEM_LIMITED`] (no lock held): a
/// check that [`note_populated`] made due; an OOM kill of the caller is posted (the signal
/// is taken on the way out).
#[cfg(target_os = "uefi")]
pub fn syscall_end() {
    use core::sync::atomic::Ordering::Relaxed;
    if !DUE[mm_slot()].swap(false, Relaxed) {
        return;
    }
    let (_, me) = super::proc::current_ids();
    if check_now(me) {
        super::proc::post_process(me, 9);
    }
}

/// Sets the gates from the table.
fn refresh(ctls: &rules::Ctls) {
    use core::sync::atomic::Ordering::Relaxed;
    MEM_LIMITED.store(ctls.values().any(|c| c.mem_max != rules::MAX), Relaxed);
    PIDS_LIMITED.store(ctls.values().any(|c| c.pids_max != rules::MAX), Relaxed);
}

/// The live processes of group `g` and the groups below it, with their thread counts.
#[cfg(target_os = "uefi")]
fn members(g: &str) -> alloc::vec::Vec<(u64, u64)> {
    let procs = super::proc::PROCS.lock();
    procs.values().filter(|p| !p.zombie && rules::within(p.cgroup.as_deref().unwrap_or(""), g)).map(|p| (p.pid, p.thread_count())).collect()
}
#[cfg(not(target_os = "uefi"))]
fn members(_g: &str) -> alloc::vec::Vec<(u64, u64)> {
    alloc::vec::Vec::new()
}

/// The memory of processes `pids`: per process its own bytes, and the group's own and file
/// bytes (an address space two processes share counted once).
#[cfg(target_os = "uefi")]
fn memory_of(pids: &[u64]) -> (alloc::vec::Vec<(u64, u64)>, u64, u64) {
    let mut seen: alloc::vec::Vec<usize> = alloc::vec::Vec::new();
    let (mut per, mut anon, mut file) = (alloc::vec::Vec::new(), 0, 0);
    for &pid in pids {
        let Some(mm) = crate::task::SCHEDULER.lock().with_process(pid, |t| t.mm.clone()).flatten() else { continue };
        let key = alloc::sync::Arc::as_ptr(&mm) as *const u8 as usize;
        if seen.contains(&key) {
            continue;
        }
        seen.push(key);
        let (_, a, f) = mm.lock().memory_usage();
        per.push((pid, a * 4096));
        anon += a * 4096;
        file += f * 4096;
    }
    (per, anon, file)
}
#[cfg(not(target_os = "uefi"))]
fn memory_of(_pids: &[u64]) -> (alloc::vec::Vec<(u64, u64)>, u64, u64) {
    (alloc::vec::Vec::new(), 0, 0)
}

/// The CPU time of processes `pids` (µs: user, system).
#[cfg(target_os = "uefi")]
fn cpu_of(pids: &[u64]) -> (u64, u64) {
    let hz = crate::arch::pit::frequency_hz().max(1);
    pids.iter().fold((0, 0), |(u, s), &pid| {
        let t = super::proc::cpu_times(pid);
        (u + t.0 * 1_000_000 / hz, s + t.1 * 1_000_000 / hz)
    })
}
#[cfg(not(target_os = "uefi"))]
fn cpu_of(_pids: &[u64]) -> (u64, u64) {
    (0, 0)
}

/// Group `g`'s memory use (bytes), its peak kept.
fn memory_current(g: &str) -> u64 {
    let pids: alloc::vec::Vec<u64> = members(g).iter().map(|m| m.0).collect();
    let used = memory_of(&pids).1;
    if let Some(c) = CTLS.lock().get_mut(g) {
        c.mem_peak = c.mem_peak.max(used);
    }
    used
}

/// Group `g`'s tasks, its peak kept.
fn pids_current(g: &str) -> u64 {
    let n = task_count(g);
    if let Some(c) = CTLS.lock().get_mut(g) {
        c.pids_peak = c.pids_peak.max(n);
    }
    n
}

/// The page fault path, after a user fault was resolved while [`MEM_LIMITED`]: every 256th
/// fault, the faulting process's groups are checked against their `memory.max`; a group past
/// it gets its OOM kill ([`rules::oom_victims`]). True: the faulting process is a victim
/// (the caller kills it); others are sent `SIGKILL`.
#[cfg(target_os = "uefi")]
pub fn fault_check() -> bool {
    use core::sync::atomic::Ordering::Relaxed;
    let slot = mm_slot();
    if FAULTS[slot].fetch_add(1, Relaxed) & 255 != 0 && !DUE[slot].swap(false, Relaxed) {
        return false;
    }
    check_now(super::proc::current_ids().1)
}

/// The counter slot of the calling task's address space (no lock taken: `prefault_current`
/// may run with the scheduler's lock held).
#[cfg(target_os = "uefi")]
fn mm_slot() -> usize {
    crate::memory::vm::current_mm_key() % 64
}


/// The memory check of process `me`'s groups: whether `me` is to be killed (the other
/// victims are signalled here).
#[cfg(target_os = "uefi")]
fn check_now(me: u64) -> bool {
    let Some(group) = super::proc::PROCS.lock().get(&me).and_then(|p| p.cgroup.clone()) else { return false };
    let limits: alloc::vec::Vec<(String, u64, u64, bool)> = {
        let ctls = CTLS.lock();
        rules::limiting(&ctls, &group, rules::CTL_MEMORY).iter().filter(|(_, c)| c.mem_max != rules::MAX || c.mem_high != rules::MAX).map(|(g, c)| (String::from(*g), c.mem_max, c.mem_high, c.oom_group)).collect()
    };
    let mut me_too = false;
    for (g, max, high, whole) in limits.iter().rev() {
        let members: alloc::vec::Vec<u64> = members(g).iter().map(|m| m.0).collect();
        let (per, used, _) = memory_of(&members);
        let victims = {
            let mut ctls = CTLS.lock();
            let Some(c) = ctls.get_mut(g.as_str()) else { continue };
            c.mem_peak = c.mem_peak.max(used);
            if used > *high {
                c.ev_high += 1;
            }
            if used <= *max {
                continue;
            }
            c.ev_max += 1;
            c.ev_oom += 1;
            let v = rules::oom_victims(&per, *whole);
            c.ev_oom_kill += v.len() as u64;
            if *whole {
                c.ev_oom_group_kill += 1;
            }
            v
        };
        crate::kprintln!("[cgroup] {}: memory {} past memory.max {}: OOM kill of {:?}", g, used, max, victims);
        for v in victims {
            if v == me {
                me_too = true;
            } else {
                super::proc::post_process(v, 9);
            }
        }
        break;
    }
    me_too
}

/// w27-c review 1 (K6): the tasks group `g` and those below hold for `pids.current`: live
/// threads, and zombies until reaped (as Linux), one each.
#[cfg(target_os = "uefi")]
fn task_count(g: &str) -> u64 {
    let procs = super::proc::PROCS.lock();
    procs.values().filter(|p| rules::within(p.cgroup.as_deref().unwrap_or(""), g)).map(|p| if p.zombie { 1 } else { p.thread_count().max(1) }).sum()
}
#[cfg(not(target_os = "uefi"))]
fn task_count(_g: &str) -> u64 {
    0
}

/// w27-c review 1 (K6): clones let through by [`may_clone`] and not yet made (or failed):
/// per group, and per creating thread the groups it was charged to ([`clone_done`]).
static PENDING: spin::Mutex<alloc::collections::BTreeMap<String, u64>> = spin::Mutex::new(alloc::collections::BTreeMap::new());
static PENDING_BY: spin::Mutex<alloc::collections::BTreeMap<u64, alloc::vec::Vec<String>>> = spin::Mutex::new(alloc::collections::BTreeMap::new());

/// w27-c review 1 (K6): the clone [`may_clone`] let through is made (its child counts now) or
/// failed: its charge goes.
pub fn clone_done() {
    use core::sync::atomic::Ordering::Relaxed;
    if !PIDS_LIMITED.load(Relaxed) && PENDING_BY.lock().is_empty() {
        return;
    }
    let (tid, _) = super::proc::current_ids();
    let Some(groups) = PENDING_BY.lock().remove(&tid) else { return };
    let mut p = PENDING.lock();
    for g in groups {
        if let Some(n) = p.get_mut(&g) {
            *n = n.saturating_sub(1);
            if *n == 0 {
                p.remove(&g);
            }
        }
    }
}

/// `clone` of the caller (a process or a thread) while some group has a `pids.max`: false
/// (`EAGAIN`) when one of the caller's groups has no room for one more task (its
/// `pids.events` `max` counted).
pub fn may_clone() -> bool {
    use core::sync::atomic::Ordering::Relaxed;
    if !PIDS_LIMITED.load(Relaxed) {
        return true;
    }
    let (_, me) = super::proc::current_ids();
    let Some(group) = super::proc::PROCS.lock().get(&me).and_then(|p| p.cgroup.clone()) else { return true };
    let limits: alloc::vec::Vec<(String, u64)> = {
        let ctls = CTLS.lock();
        rules::limiting(&ctls, &group, rules::CTL_PIDS).iter().filter(|(_, c)| c.pids_max != rules::MAX).map(|(g, c)| (String::from(*g), c.pids_max)).collect()
    };
    if limits.is_empty() {
        return true;
    }
    // (review 1, K6: zombies count; and the clones let through but not made yet, charged
    // under the same lock as the check: concurrent clones do not overshoot)
    let mut pending = PENDING.lock();
    let uses: alloc::vec::Vec<(&str, u64, u64)> = limits.iter().map(|(g, max)| (g.as_str(), task_count(g) + pending.get(g.as_str()).copied().unwrap_or(0), *max)).collect();
    match rules::over_limit(&uses, 1) {
        None => {
            let (tid, _) = super::proc::current_ids();
            let mut charged = alloc::vec::Vec::new();
            for u in &uses {
                *pending.entry(String::from(u.0)).or_insert(0) += 1;
                charged.push(String::from(u.0));
            }
            drop(pending);
            PENDING_BY.lock().insert(tid, charged);
            let mut ctls = CTLS.lock();
            for u in &uses {
                if let Some(c) = ctls.get_mut(u.0) {
                    c.pids_peak = c.pids_peak.max(u.1 + 1);
                }
            }
            true
        }
        Some(g) => {
            if let Some(c) = CTLS.lock().get_mut(g) {
                c.pids_ev_max += 1;
            }
            false
        }
    }
}

/// `cgroup.kill`: `SIGKILL` to every process of group `g` and below.
fn kill_group(g: &str) {
    for (_pid, _) in members(g) {
        #[cfg(target_os = "uefi")]
        super::proc::post_process(_pid, 9);
    }
}

/// Group `g`'s controller state (a copy; the default for a group the table lacks).
fn ctl_of(g: &str) -> rules::Ctl {
    CTLS.lock().get(g).cloned().unwrap_or_default()
}

/// A write to a controller's file `kind` of group `g`.
fn set_ctl(g: &str, kind: Kind, buf: &[u8]) -> Result<(), i64> {
    let mut ctls = CTLS.lock();
    if kind == Kind::SubtreeControl {
        return rules::set_subtree(&mut ctls, g, buf);
    }
    let period = ctls.get(g).map_or(rules::CPU_PERIOD, |c| c.cpu_period);
    let c = ctls.entry(String::from(g)).or_default();
    match kind {
        Kind::MemoryMax => c.mem_max = rules::parse_max(buf, true)?,
        Kind::MemoryHigh => c.mem_high = rules::parse_max(buf, true)?,
        Kind::MemoryLow => c.mem_low = rules::parse_max(buf, true)?,
        Kind::MemoryMin => c.mem_min = rules::parse_max(buf, true)?,
        Kind::MemorySwapMax => c.swap_max = rules::parse_max(buf, true)?,
        Kind::MemoryOomGroup => c.oom_group = rules::parse_flag(buf, true)?,
        Kind::MemoryPeak => c.mem_peak = 0, // (Linux 6.12: a write resets the peak)
        Kind::PidsMax => c.pids_max = rules::parse_max(buf, false)?,
        Kind::CpuMax => (c.cpu_quota, c.cpu_period) = rules::parse_cpu_max(buf, period)?,
        Kind::CpuWeight => c.cpu_weight = rules::parse_weight(buf)?,
        _ => return Err(rules::EINVAL),
    }
    refresh(&ctls);
    Ok(())
}
// w27-c end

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

/// w27-c: the root group of each cgroup namespace (by its number; the initial namespace,
/// which has none here, is rooted at the root group): the group of the process that made it.
static NS_ROOTS: spin::Mutex<alloc::collections::BTreeMap<u64, alloc::sync::Arc<str>>> = spin::Mutex::new(alloc::collections::BTreeMap::new());

/// w27-c: the caller made cgroup namespace `id` (`unshare`, `clone` with
/// `CLONE_NEWCGROUP`): its root is the caller's group (a child starts in its parent's).
pub fn ns_made(id: u64) {
    let (_, me) = super::proc::current_ids();
    let (g, live) = {
        let procs = super::proc::PROCS.lock();
        #[cfg(target_os = "uefi")]
        let live: alloc::collections::BTreeSet<u64> = procs.values().filter(|p| !p.zombie).map(|p| p.ns.cgroup).collect();
        #[cfg(not(target_os = "uefi"))]
        let live: alloc::collections::BTreeSet<u64> = alloc::collections::BTreeSet::new();
        (procs.get(&me).and_then(|p| p.cgroup.clone()), live)
    };
    let mut roots = NS_ROOTS.lock();
    // (review 1, K6: namespaces no live process is in any more go: the table does not grow
    // without bound; a namespace kept only by a /proc/<pid>/ns file shows the root group then)
    if roots.len() >= 64 {
        roots.retain(|k, _| live.contains(k));
    }
    if let Some(g) = g {
        roots.insert(id, g);
    }
}

/// The root group of the caller's cgroup namespace (`""`: the root group).
#[cfg(target_os = "uefi")]
fn ns_root_of(pid: u64) -> alloc::sync::Arc<str> {
    let id = super::ns::ns_of(pid).map_or(0, |n| n.cgroup);
    NS_ROOTS.lock().get(&id).cloned().unwrap_or_else(|| alloc::sync::Arc::from(""))
}
#[cfg(not(target_os = "uefi"))]
fn ns_root_of(_pid: u64) -> alloc::sync::Arc<str> {
    alloc::sync::Arc::from("")
}

/// The path of group `g` (`""`: the root) in `/proc/<pid>/cgroup` as the caller sees it
/// (from its cgroup namespace's root).
pub fn shown_path(g: &str) -> String {
    shown_path_for(super::proc::current_ids().1, g)
}

/// [`shown_path`] for reader process `reader`.
pub fn shown_path_for(reader: u64, g: &str) -> String {
    rules::ns_relative(&ns_root_of(reader), g)
}

/// The group and file `abs` names, when it is an interface file of a group that exists
/// (w27-c: `abs` as the caller sees it, from its cgroup namespace's root).
pub fn file_of(abs: &str) -> Option<(String, Kind)> {
    let (g, k) = rules::file_of(abs)?;
    let root = ns_root_of(super::proc::current_ids().1);
    let real = alloc::format!("{}{}", root, g);
    let g = real.as_str();
    if !rules::exists(&GROUPS.lock(), g) {
        return None;
    }
    // (w27-c: a controller's files only where the parent enabled it)
    rules::present(k, g.is_empty(), rules::available(&CTLS.lock(), g)).then(|| (String::from(g), k))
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
    if !rules::exists(&GROUPS.lock(), group) || !rules::present(kind, group.is_empty(), rules::available(&CTLS.lock(), group)) {
        return Err(rules::ENOENT);
    }
    if write && !rules::may_set(privileged(), super::vfs::creds().euid, kind, owner(group).0, owner(rules::parent_of(group)).0) {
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
        Kind::Type => String::from("domain\n"),
        // w27-c begin
        Kind::Controllers => rules::controllers_text(rules::available(&CTLS.lock(), group)),
        Kind::SubtreeControl => rules::controllers_text(ctl_of(group).subtree),
        Kind::Kill => String::new(),
        Kind::Stat => rules::stat_text(&GROUPS.lock(), group),
        Kind::MemoryCurrent => alloc::format!("{}\n", memory_current(group)),
        Kind::MemoryMax => rules::max_text(ctl_of(group).mem_max),
        Kind::MemoryHigh => rules::max_text(ctl_of(group).mem_high),
        Kind::MemoryLow => rules::max_text(ctl_of(group).mem_low),
        Kind::MemoryMin => rules::max_text(ctl_of(group).mem_min),
        Kind::MemorySwapMax => rules::max_text(ctl_of(group).swap_max),
        Kind::MemorySwapCurrent => String::from("0\n"),
        Kind::MemoryOomGroup => alloc::format!("{}\n", ctl_of(group).oom_group as u8),
        Kind::MemoryPeak => {
            memory_current(group);
            alloc::format!("{}\n", ctl_of(group).mem_peak)
        }
        Kind::MemoryEvents => rules::memory_events_text(&ctl_of(group)),
        Kind::MemoryStat => {
            let pids: alloc::vec::Vec<u64> = members(group).iter().map(|m| m.0).collect();
            let (_, anon, file) = memory_of(&pids);
            rules::memory_stat_text(anon, file)
        }
        Kind::PidsCurrent => alloc::format!("{}\n", pids_current(group)),
        Kind::PidsMax => rules::max_text(ctl_of(group).pids_max),
        Kind::PidsPeak => {
            pids_current(group);
            alloc::format!("{}\n", ctl_of(group).pids_peak)
        }
        Kind::PidsEvents => rules::pids_events_text(&ctl_of(group)),
        Kind::CpuMax => rules::cpu_max_text(&ctl_of(group)),
        Kind::CpuWeight => alloc::format!("{}\n", ctl_of(group).cpu_weight),
        Kind::CpuStat => {
            let pids: alloc::vec::Vec<u64> = members(group).iter().map(|m| m.0).collect();
            let (u, s) = cpu_of(&pids);
            rules::cpu_stat_text(u, s)
        }
        // w27-c end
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
        Kind::Threads => Err(rules::EOPNOTSUPP),
        // w27-c begin
        Kind::Kill => {
            rules::parse_flag(buf, false)?;
            if group.is_empty() {
                return Err(rules::EINVAL);
            }
            kill_group(group);
            Ok(buf.len())
        }
        k if k == Kind::SubtreeControl || rules::mode_of(k) & 0o200 != 0 && rules::controller_of(k) != 0 => set_ctl(group, k, buf).map(|_| buf.len()),
        // w27-c end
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
        LX_CG_MADE => {
            let r = rules::made(&mut GROUPS.lock(), g, (c as u32, (c >> 32) as u32)).map_or_else(|e| e, |_| 0);
            // (w27-c: a new group's controllers start afresh)
            // (review 1, K5: reset, not kept: a group made again after a removal does not
            // inherit the old limits)
            if r == 0 {
                let mut ctls = CTLS.lock();
                ctls.insert(String::from(g), rules::Ctl::default());
                refresh(&ctls);
            }
            r
        }
        LX_CG_REMOVE => {
            // (the process table held across, before the group table as in `move_process`:
            // no process moves in between the check and the removal)
            let procs = super::proc::PROCS.lock();
            let populated = rules::populated(g, procs.values().filter(|p| !p.zombie).map(|p| p.cgroup.as_deref().unwrap_or("")));
            if let Err(e) = rules::may_remove(g, populated) {
                return e;
            }
            rules::removed(&mut GROUPS.lock(), g);
            {
                let mut ctls = CTLS.lock();
                ctls.retain(|k, _| !rules::within(k, g));
                refresh(&ctls);
            }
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
