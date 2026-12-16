//! # The process view (wave 17, group A)
//!
//! Which processes a caller sees, and by which numbers: one module for the rule that the
//! kernel used to apply by hand at every call site (`pid_to_caller`, `pid_from_caller`,
//! `resolve_pid`, `fbsd_jail::sees`, the copied `pid == init || inits.contains(&init)`).
//! The vocabulary is in `GLOSSARY.md`:
//!
//! - a **system-wide ID** is the kernel's number for a process or thread (`Process::pid`, a
//!   task id); never reused;
//! - a **view ID** is its number as one caller sees it: the same as the system-wide ID for a
//!   caller in the first **PID namespace**, its number in the caller's namespace otherwise
//!   (the namespace's init is 1, the next tasks 2, 3, ..., as Linux's `struct upid`);
//! - a caller's **process view** ([`ProcView`]) is two words: the system-wide ID of the init
//!   of its innermost PID namespace (none: the first) and its FreeBSD **jail** (0: none). A
//!   jailed process sees its jail's processes and those of the jails below it; jails do not
//!   renumber, and (as FreeBSD's) hide processes only from listings and from the IDs a
//!   caller gives, never the numbers it is shown (its parent, its process group).
//!
//! The view answers visibility and numbering only. Permission rules (the ptrace read rule,
//! signal credentials) stay with their owners: callers ask the view first (not there:
//! `ESRCH`), then the permission rule (`EACCES`/`EPERM`).
//!
//! **Return rules** (Linux's), one function each so that no call site has to choose:
//! - [`ProcView::outward`]: an ID shown to the caller (ppid, a message's sender, a lock's
//!   owner, `si_pid`): **0** when the process is outside the caller's PID namespace (a
//!   jail shows the real number);
//! - [`ProcView::inward`]: an ID the caller gave (kill, wait4, `/proc/<n>`, setpgid, ptrace,
//!   `sched_*`, prlimit, pidfd_open): **`None`** when it names nothing in the caller's view,
//!   so the call answers `ESRCH`; [`ProcView::inward_ns`] for the IDs a jail does not hide
//!   (process groups and sessions, the caller's own children in `wait`).
//!
//! This file is the pure core (host-tested in `tests/host-w17-a`): the PID-space tables
//! ([`PidSpaces`], from wave 16 group S's `pidview.rs`), the namespace visibility check and
//! the jail visibility rule ([`jail_within`]). What the view reads of the system comes
//! through [`World`]: the kernel adapter (`lx/procview_kernel.rs`) implements it on the
//! process table its caller holds, so every answer is computed under that lock; it also
//! builds the caller value from the per-CPU identity cache.

extern crate alloc;

use alloc::collections::BTreeMap;
use alloc::vec::Vec;

/// What an inward ID that names no task in a PID namespace becomes where a raw number must
/// be passed on: positive as an `i32` (so `kill` never reads it as a process group) and far
/// above any system-wide ID.
pub const NO_PID: u64 = 0x3FFF_FFFF;

/// Linux's default `pid_max` (`/proc/sys/kernel/pid_max` on a 64-bit system with few
/// CPUs): view IDs stay below it.
pub const PID_MAX: u64 = 4_194_304;

/// How many additions between two prunes.
pub const PRUNE_EVERY: u64 = 256;

// ----------------------------------------------------------------------
// The caller value
// ----------------------------------------------------------------------

/// A caller's process view: the system-wide ID of the init of its innermost PID namespace
/// (0: the first namespace) and its jail (0: none). Two words, copied freely; the kernel
/// keeps one per CPU in its identity cache.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ProcView {
    init: u64,
    jail: u32,
}

impl ProcView {
    /// The first PID namespace, no jail: every process, by its system-wide ID.
    pub const HOST: ProcView = ProcView { init: 0, jail: 0 };

    /// The view of a process whose innermost PID namespace's init is `init` (`None`: the
    /// first namespace) and whose jail is `jail` (0: none).
    pub const fn new(init: Option<u64>, jail: u32) -> ProcView {
        ProcView {
            init: match init {
                Some(i) => i,
                None => 0,
            },
            jail,
        }
    }

    /// The view of process `tgid` as `w` has it (the host view for a process it does not
    /// have).
    pub fn of<W: World>(w: &W, tgid: u64) -> ProcView {
        match w.place(tgid) {
            Some(p) => ProcView::new(p.inits.last().copied(), p.jail),
            None => ProcView::HOST,
        }
    }

    /// The system-wide ID of the init of the caller's PID namespace (`None`: the first).
    pub fn init(&self) -> Option<u64> {
        (self.init != 0).then_some(self.init)
    }

    /// The caller's jail (0: none).
    pub fn jail(&self) -> u32 {
        self.jail
    }

    /// Whether this is [`ProcView::HOST`]: every answer is then the question itself, with
    /// no lookup.
    pub fn is_host(&self) -> bool {
        self.init == 0 && self.jail == 0
    }

    /// Whether the caller sees task `sys` (a system-wide ID of a process or a thread).
    /// A task `w` does not have (gone, or a process group or session ID whose leader is
    /// gone) is seen when it still has a number in the caller's PID namespace; a jail
    /// hides only tasks that exist.
    pub fn sees<W: World>(&self, w: &W, sys: u64) -> bool {
        if self.is_host() {
            return true;
        }
        match w.place(sys) {
            Some(p) => self.ns_sees(&p) && self.jail_sees(w, p.jail),
            None => match self.init() {
                None => true,
                Some(i) => w.with_spaces(|s| s.number_in(sys, i).is_some()),
            },
        }
    }

    /// Outward: system-wide ID `sys` shown to the caller (a parent, a sender, an owner):
    /// its view ID, **0** when the task is outside the caller's PID namespace (and for 0).
    /// A jail does not hide it (FreeBSD shows a jailed process its parent and process group
    /// outside the jail by their numbers): with no PID namespace, `sys` itself, without a
    /// lookup.
    pub fn outward<W: World>(&self, w: &W, sys: u64) -> u64 {
        match self.init() {
            _ if sys == 0 => 0,
            None => sys,
            Some(i) => w.with_spaces(|s| s.number_in(sys, i).unwrap_or(0)),
        }
    }

    /// Whether the caller needs the process table for [`ProcView::outward`]: only in a PID
    /// namespace below the first (else the answer is the question).
    pub fn outward_needs_table(&self) -> bool {
        self.init != 0
    }

    /// [`ProcView::outward`] with the table fetched only when the answer needs it (`table`
    /// gives it, a lock guard for instance): the host's and a jail's view take no lock.
    pub fn outward_with<W: World, G: core::ops::Deref<Target = W>>(&self, table: impl FnOnce() -> G, sys: u64) -> u64 {
        if !self.outward_needs_table() || sys == 0 {
            return sys;
        }
        let t = table();
        self.outward(&*t, sys)
    }

    /// Inward: view ID `id` the caller gave (a process or thread it names) as a
    /// system-wide ID; **`None`** when it names nothing in the caller's view (the call
    /// answers `ESRCH`). `id` is positive: 0 and IDs negative as an `i32` (the calls'
    /// "self", "any" and process-group forms) are the call's to handle, and give `None`
    /// here. In the first PID namespace an ID that names no task at all comes back as it
    /// is (the call's own lookup then fails with `ESRCH`).
    pub fn inward<W: World>(&self, w: &W, id: u64) -> Option<u64> {
        if id == 0 || id > i32::MAX as u64 {
            return None;
        }
        if self.is_host() {
            return Some(id);
        }
        let sys = match self.init() {
            None => id,
            Some(i) => w.with_spaces(|s| s.task_named(id, i))?,
        };
        if self.jail != 0 {
            if let Some(p) = w.place(sys) {
                if !self.jail_sees(w, p.jail) {
                    return None;
                }
            }
        }
        Some(sys)
    }

    /// [`ProcView::inward`] with the table fetched only when the answer needs it: the
    /// host's view takes no lock (the call's own lookup then finds the task or not).
    pub fn inward_with<W: World, G: core::ops::Deref<Target = W>>(&self, table: impl FnOnce() -> G, id: u64) -> Option<u64> {
        if id == 0 || id > i32::MAX as u64 {
            return None;
        }
        if self.is_host() {
            return Some(id);
        }
        let t = table();
        self.inward(&*t, id)
    }

    /// Inward through the PID namespace only: view ID `id` as a system-wide ID, `None` when
    /// it names nothing in the caller's PID namespace; a jail does not hide it. For the
    /// IDs a jail does not hide: a process group or session (FreeBSD's `killpg` reaches the
    /// members the caller sees, whatever its leader's jail), and the caller's own children
    /// (`wait`: a child is always the caller's to wait for, even if its jail went away).
    pub fn inward_ns<W: World>(&self, w: &W, id: u64) -> Option<u64> {
        if id == 0 || id > i32::MAX as u64 {
            return None;
        }
        match self.init() {
            None => Some(id),
            Some(i) => w.with_spaces(|s| s.task_named(id, i)),
        }
    }

    /// Task `sys`'s view IDs from the caller's PID namespace down to the task's own
    /// (`/proc/<pid>/status`'s `NStgid`/`NSpid`): from the first namespace when the
    /// caller's is not among the task's; empty for a task outside the caller's PID
    /// namespace (as [`ProcView::outward`], a jail does not hide numbers).
    pub fn chain<W: World>(&self, w: &W, sys: u64) -> Vec<u64> {
        if sys == 0 || self.outward(w, sys) == 0 {
            return Vec::new();
        }
        let inits: Vec<u64> = w.place(sys).map(|p| p.inits.to_vec()).unwrap_or_default();
        let from = match self.init() {
            None => 0,
            Some(c) => inits.iter().position(|&i| i == c).map_or(0, |k| k + 1),
        };
        let mut out = Vec::new();
        if from == 0 {
            out.push(sys);
        }
        let below = &inits[from.saturating_sub(1)..];
        if !below.is_empty() {
            w.with_spaces(|s| {
                for &i in below {
                    out.push(s.number_in(sys, i).unwrap_or(0));
                }
            });
        }
        out
    }

    /// The processes the caller sees (zombies too, as Linux's `/proc`), by their view IDs,
    /// in ascending order.
    pub fn list<W: World>(&self, w: &W) -> Vec<u64> {
        let mut out = Vec::new();
        w.each(&mut |p: Place<'_>| {
            if self.is_host() || (self.ns_sees(&p) && self.jail_sees(w, p.jail)) {
                out.push(p.tgid);
            }
        });
        if let Some(i) = self.init() {
            w.with_spaces(|s| {
                for v in out.iter_mut() {
                    *v = s.number_in(*v, i).unwrap_or(0);
                }
            });
            out.retain(|&v| v != 0);
        }
        out.sort_unstable();
        out
    }

    /// The namespace check: the process is the init of the caller's PID namespace or lies
    /// in it (or below it).
    fn ns_sees(&self, p: &Place<'_>) -> bool {
        match self.init() {
            None => true,
            Some(i) => p.tgid == i || p.inits.contains(&i),
        }
    }

    /// The jail check: the caller is not jailed, or the target's jail is its own or lies
    /// below it.
    fn jail_sees<W: World>(&self, w: &W, target_jail: u32) -> bool {
        self.jail == 0 || jail_within(target_jail, self.jail, |j| w.jail_parent(j))
    }
}

// ----------------------------------------------------------------------
// What the view reads
// ----------------------------------------------------------------------

/// A process as the view needs it.
#[derive(Clone, Copy, Debug)]
pub struct Place<'a> {
    /// Its system-wide ID (the thread group's).
    pub tgid: u64,
    /// The system-wide IDs of the inits of the PID namespaces it is in below the first,
    /// outermost first.
    pub inits: &'a [u64],
    /// Its jail (0: none).
    pub jail: u32,
}

/// The system as the view reads it: the kernel's process table (held by the caller), the
/// numbering table and the jails' parents.
pub trait World {
    /// The process task `id` (a process's or a thread's system-wide ID) belongs to;
    /// `None` when there is none.
    fn place(&self, id: u64) -> Option<Place<'_>>;
    /// Calls `f` with each process.
    fn each(&self, f: &mut dyn FnMut(Place<'_>));
    /// Calls `f` with the numbering table (the kernel's is behind a leaf lock).
    fn with_spaces<R>(&self, f: impl FnOnce(&PidSpaces) -> R) -> R;
    /// The jail jail `j` was made in (0: the host).
    fn jail_parent(&self, j: u32) -> u32;
}

// ----------------------------------------------------------------------
// The jail rule
// ----------------------------------------------------------------------

/// Whether jail `inner` is jail `outer` or lies below it, so that processes of `outer` see
/// processes of `inner` (`outer` 0: the host, which sees every jail). `parent` gives a
/// jail's parent (0: the host).
pub fn jail_within(inner: u32, outer: u32, parent: impl Fn(u32) -> u32) -> bool {
    if outer == 0 || inner == outer {
        return true;
    }
    let mut p = inner;
    // (at most as many steps as there can be jails: a broken table never loops forever)
    for _ in 0..4096 {
        if p == 0 {
            return false;
        }
        p = parent(p);
        if p == outer {
            return true;
        }
    }
    false
}

// ----------------------------------------------------------------------
// The numbering table (wave 16, group S)
// ----------------------------------------------------------------------
//
// Every task (process or thread) created in a PID namespace below the first gets a number
// of its own in that namespace, and in every namespace between it and the first. The first
// namespace keeps the system-wide IDs, so nothing changes for a process that never entered
// a PID namespace.
//
// - Allocation ([`PidSpaces::add`]): numbers go up from 2 and wrap at [`PID_MAX`] (skipping
//   the numbers still held), as Linux's `alloc_pid` with the default `pid_max`.
// - Forgetting: system-wide IDs are never reused, so a stale entry names a task that is
//   gone. Entries are pruned in batches ([`PidSpaces::prune`]) with the set of IDs still
//   alive (threads, processes, and process group and session IDs still in use), and a
//   namespace whose last task is gone is dropped with them.

/// One PID namespace's numbers.
#[derive(Clone, Debug, Default)]
pub struct Space {
    /// The next number to try.
    next: u64,
    /// System-wide ID -> number here.
    to_local: BTreeMap<u64, u64>,
    /// Number here -> system-wide ID.
    to_sys: BTreeMap<u64, u64>,
}

impl Space {
    /// Gives `sys` a number here (`want`: that one, for the init) and answers it; an ID that
    /// already has one keeps it.
    fn give(&mut self, sys: u64, want: Option<u64>) -> u64 {
        if let Some(&l) = self.to_local.get(&sys) {
            return l;
        }
        let local = match want {
            Some(w) => w,
            None => {
                if self.next < 2 {
                    self.next = 2;
                }
                // (at most one full turn: a namespace holding pid_max tasks is not possible
                // here, the task table is far smaller)
                let mut n = self.next;
                for _ in 0..PID_MAX {
                    if !self.to_sys.contains_key(&n) {
                        break;
                    }
                    n += 1;
                    if n >= PID_MAX {
                        n = 2;
                    }
                }
                self.next = if n + 1 >= PID_MAX { 2 } else { n + 1 };
                n
            }
        };
        if let Some(old) = self.to_sys.insert(local, sys) {
            self.to_local.remove(&old);
        }
        self.to_local.insert(sys, local);
        local
    }

    /// Whether no task has a number here.
    fn is_empty(&self) -> bool {
        self.to_local.is_empty()
    }
}

/// Every PID namespace below the first, by the system-wide ID of its init.
#[derive(Clone, Debug, Default)]
pub struct PidSpaces {
    spaces: BTreeMap<u64, Space>,
    /// Each task's number in its own (innermost) namespace.
    own: BTreeMap<u64, u64>,
    /// Additions since the last prune.
    added: u64,
}

impl PidSpaces {
    /// An empty table.
    pub const fn new() -> PidSpaces {
        PidSpaces { spaces: BTreeMap::new(), own: BTreeMap::new(), added: 0 }
    }

    /// How many PID namespaces have tasks.
    pub fn namespaces(&self) -> usize {
        self.spaces.len()
    }

    /// Gives task `sys` its numbers: in each namespace of `inits` (outermost first, the
    /// namespaces it is in below the first) a new one, or 1 where it is the init. Answers
    /// whether a prune is due ([`PRUNE_EVERY`] additions since the last one).
    pub fn add(&mut self, sys: u64, inits: &[u64]) -> bool {
        if inits.is_empty() {
            return false;
        }
        let mut last = sys;
        for &init in inits {
            let want = (init == sys).then_some(1);
            last = self.spaces.entry(init).or_default().give(sys, want);
        }
        self.own.insert(sys, last);
        self.added += 1;
        self.added >= PRUNE_EVERY
    }

    /// Task `sys`'s view ID in its own PID namespace when that is below the first (`None`:
    /// it is in the first).
    pub fn own_in_ns(&self, sys: u64) -> Option<u64> {
        self.own.get(&sys).copied()
    }

    /// Task `sys`'s view ID in its own PID namespace (`sys` itself in the first one):
    /// what its `getpid`/`gettid` say.
    pub fn own(&self, sys: u64) -> u64 {
        self.own.get(&sys).copied().unwrap_or(sys)
    }

    /// Task `sys`'s number in namespace `init` (`None`: it has none there).
    fn number_in(&self, sys: u64, init: u64) -> Option<u64> {
        self.spaces.get(&init).and_then(|s| s.to_local.get(&sys).copied())
    }

    /// The task number `local` names in namespace `init` (`None`: no task has it).
    fn task_named(&self, local: u64, init: u64) -> Option<u64> {
        self.spaces.get(&init).and_then(|s| s.to_sys.get(&local).copied())
    }

    /// Drops every number of a task `alive` does not keep, and the namespaces left empty.
    pub fn prune(&mut self, alive: impl Fn(u64) -> bool) {
        self.added = 0;
        self.own.retain(|&s, _| alive(s));
        self.spaces.retain(|_, sp| {
            let gone: Vec<u64> = sp.to_local.keys().copied().filter(|&s| !alive(s)).collect();
            for s in gone {
                if let Some(l) = sp.to_local.remove(&s) {
                    sp.to_sys.remove(&l);
                }
            }
            !sp.is_empty()
        });
    }
}
