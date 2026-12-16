//! A small system for the view to read: processes with their threads, PID namespaces and
//! jails, numbered as the kernel numbers them (every new task gets its numbers when it is
//! made, [`PidSpaces::add`]; the numbering table is pruned with the tasks still alive).

use crate::lx::procview::{PidSpaces, Place, ProcView, World};
use std::collections::BTreeMap;

/// One process.
#[derive(Clone, Debug, Default)]
pub struct Proc {
    pub inits: Vec<u64>,
    pub jail: u32,
    pub threads: Vec<u64>,
}

/// Processes by system-wide ID, the numbering table, jails by ID (their parents).
#[derive(Default)]
pub struct Sys {
    pub procs: BTreeMap<u64, Proc>,
    pub spaces: PidSpaces,
    pub jails: BTreeMap<u32, u32>,
}

impl World for Sys {
    fn place(&self, id: u64) -> Option<Place<'_>> {
        let (tgid, p) = match self.procs.get(&id) {
            Some(p) => (id, p),
            None => self.procs.iter().find(|(_, p)| p.threads.contains(&id)).map(|(&k, p)| (k, p))?,
        };
        Some(Place { tgid, inits: &p.inits, jail: p.jail })
    }
    fn each(&self, f: &mut dyn FnMut(Place<'_>)) {
        for (&tgid, p) in &self.procs {
            f(Place { tgid, inits: &p.inits, jail: p.jail });
        }
    }
    fn with_spaces<R>(&self, f: impl FnOnce(&PidSpaces) -> R) -> R {
        f(&self.spaces)
    }
    fn jail_parent(&self, j: u32) -> u32 {
        self.jails.get(&j).copied().unwrap_or(0)
    }
}

impl Sys {
    /// Process `pid` made by `parent` (0: none), in the parent's namespaces and jail;
    /// `new_ns`: as the init of a new PID namespace below them (`clone(CLONE_NEWPID)`).
    pub fn spawn(&mut self, pid: u64, parent: u64, new_ns: bool) -> &mut Self {
        let (mut inits, jail) = self.procs.get(&parent).map_or((Vec::new(), 0), |p| (p.inits.clone(), p.jail));
        if new_ns {
            inits.push(pid);
        }
        self.spaces.add(pid, &inits);
        self.procs.insert(pid, Proc { inits, jail, threads: vec![pid] });
        self
    }

    /// Thread `tid` of process `pid`.
    pub fn thread(&mut self, pid: u64, tid: u64) -> &mut Self {
        let inits = self.procs[&pid].inits.clone();
        self.spaces.add(tid, &inits);
        self.procs.get_mut(&pid).unwrap().threads.push(tid);
        self
    }

    /// Jail `jid` made inside jail `parent` (0: on the host).
    pub fn jail(&mut self, jid: u32, parent: u32) -> &mut Self {
        self.jails.insert(jid, parent);
        self
    }

    /// Process `pid` attaches to jail `jid`.
    pub fn attach(&mut self, pid: u64, jid: u32) -> &mut Self {
        self.procs.get_mut(&pid).unwrap().jail = jid;
        self
    }

    /// Process `pid` is reaped (its numbers stay until the next prune).
    pub fn reap(&mut self, pid: u64) -> &mut Self {
        self.procs.remove(&pid);
        self
    }

    /// The numbering table is pruned with the tasks still alive.
    pub fn prune(&mut self) -> &mut Self {
        let alive: Vec<u64> = self.procs.values().flat_map(|p| p.threads.iter().copied()).chain(self.procs.keys().copied()).collect();
        self.spaces.prune(|s| alive.contains(&s));
        self
    }

    /// Process `pid`'s view.
    pub fn view(&self, pid: u64) -> ProcView {
        ProcView::of(self, pid)
    }
}
