//! # PID namespace numbering (wave 16, group S)
//!
//! Every task (process or thread) created in a PID namespace below the first gets a number
//! of its own in that namespace, and in every namespace between it and the first, as Linux
//! gives it a `struct upid` per level: the namespace's init is 1 there, the next tasks 2, 3,
//! ... (bubblewrap's sandboxed command is 2, pressure-vessel's and Chromium's zygote see the
//! numbers they expect). The first namespace keeps the system-wide task ids, so nothing
//! changes for a process that never entered a PID namespace.
//!
//! This file is the pure table (host-tested in `tests/host-w16-s`): namespaces are named
//! by the system-wide id of their init, as [`crate::lx::proc`] names them
//! (`Ns::pid_inits`). The kernel holds one [`PidSpaces`] behind a lock in `lx::proc` and
//! translates there (`pid_to_view`, `pid_from_view`).
//!
//! - **Allocation** ([`PidSpaces::add`]): numbers go up from 2 and wrap at [`PID_MAX`]
//!   (skipping the numbers still held), as Linux's `alloc_pid` with the default
//!   `pid_max`.
//! - **Forgetting**: task ids are never reused system-wide, so a stale entry names a task
//!   that is gone and translating it still answers "no such process". Entries are pruned in
//!   batches ([`PidSpaces::prune`]) with the set of ids still alive (threads, processes,
//!   and process group and session ids still in use), and a namespace whose last task is gone
//!   is dropped with them.

extern crate alloc;

use alloc::collections::BTreeMap;
use alloc::vec::Vec;

/// What [`PidSpaces::from_view`] answers for a number no task has in the namespace: positive
/// as an `i32` (so `kill` never reads it as a process group) and far above any task id.
pub const NO_PID: u64 = 0x3FFF_FFFF;

/// Linux's default `pid_max` (`/proc/sys/kernel/pid_max` on a 64-bit system with few
/// CPUs): local numbers stay below it.
pub const PID_MAX: u64 = 4_194_304;

/// How many additions between two prunes.
pub const PRUNE_EVERY: u64 = 256;

/// One PID namespace's numbers.
#[derive(Clone, Debug, Default)]
pub struct Space {
    /// The next number to try.
    next: u64,
    /// System-wide id -> number here.
    to_local: BTreeMap<u64, u64>,
    /// Number here -> system-wide id.
    to_sys: BTreeMap<u64, u64>,
}

impl Space {
    /// Gives `sys` a number here (`want`: that one, for the init) and answers it; an id that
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

    /// How many tasks have a number here.
    pub fn len(&self) -> usize {
        self.to_local.len()
    }

    /// Whether no task has a number here.
    pub fn is_empty(&self) -> bool {
        self.to_local.is_empty()
    }
}

/// Every PID namespace below the first, by the system-wide id of its init.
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

    /// Namespace `init`'s table, if it has one.
    pub fn space(&self, init: u64) -> Option<&Space> {
        self.spaces.get(&init)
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

    /// wave16 GS: task `sys`'s number in its own namespace when that is below the first
    /// (`None`: it is in the first).
    pub fn own_in_ns(&self, sys: u64) -> Option<u64> {
        self.own.get(&sys).copied()
    }

    /// Task `sys`'s number in its own namespace (`sys` itself in the first one).
    pub fn own(&self, sys: u64) -> u64 {
        self.own.get(&sys).copied().unwrap_or(sys)
    }

    /// Task `sys` as namespace `init` shows it (`None`: the first namespace, where ids are
    /// system-wide): 0 when it has no number there (outside the namespace, as Linux's
    /// `pid_vnr` of a task in no namespace the caller sees).
    pub fn to_view(&self, sys: u64, init: Option<u64>) -> u64 {
        match init {
            None => sys,
            Some(i) => self.spaces.get(&i).and_then(|s| s.to_local.get(&sys).copied()).unwrap_or(0),
        }
    }

    /// Number `local` of namespace `init` as a system-wide id: [`NO_PID`] when no task has
    /// it. 0 and numbers that are negative as an `i32` (the callers' "self", "any" and
    /// "group" forms) are left as they are.
    pub fn from_view(&self, local: u64, init: Option<u64>) -> u64 {
        match init {
            None => local,
            Some(_) if local == 0 || local > i32::MAX as u64 => local,
            Some(i) => self.spaces.get(&i).and_then(|s| s.to_sys.get(&local).copied()).unwrap_or(NO_PID),
        }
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
