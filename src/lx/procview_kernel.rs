//! # The process view: the kernel adapter (wave 17, group A)
//!
//! What [`super::procview`] (the pure core) needs from the kernel, and the caller value:
//!
//! - **The world** the view reads: the process table, as the caller holds it
//!   (`&BTreeMap<u64, Box<Process>>` from [`PROCS`]), implements [`World`]; the numbering
//!   table [`PID_VIEWS`] and the jails' parents (`fbsd_jail`'s table) are leaf locks taken
//!   under it. Lock order: scheduler -> `PROCS` -> `PID_VIEWS` / the jail table; never
//!   `PROCS` under either.
//! - **The caller value** ([`ProcView::current`]): with no PID namespace and no jail in the
//!   system, one flag check ([`ACTIVE`]), no lock; otherwise from this CPU's identity cache
//!   (`crate::lx`'s `Ident`, filled with the process's view and invalidated by the identity
//!   epoch: `unshare`/`setns` of a PID namespace and joining a jail bump it), and only when
//!   that cannot serve, computed from the process table.
//! - **Numbering**: every task made in a PID namespace below the first gets its numbers
//!   ([`number_task`]); a task's own number ([`own_number`]) is what its `getpid`/`gettid`
//!   say, and a forwarded call carries it ([`call_word`]).

use alloc::boxed::Box;
use alloc::collections::BTreeMap;
use core::sync::atomic::{AtomicU8, Ordering};

use super::procview::{PidSpaces, Place, ProcView, World};
use crate::compat::linux::proc::{Process, PROCS};

/// The numbers of the tasks in PID namespaces below the first (a leaf lock: nothing is
/// taken while it is held).
pub static PID_VIEWS: spin::Mutex<PidSpaces> = spin::Mutex::new(PidSpaces::new());

/// What the system has that a view can differ by: [`ACTIVE_NS`] (a PID namespace below the
/// first has tasks), [`ACTIVE_JAIL`] (a process has joined a jail). 0: every caller has the
/// host view, and every answer is its question.
pub static ACTIVE: AtomicU8 = AtomicU8::new(0);
/// [`ACTIVE`] bit: PID namespaces below the first have tasks.
pub const ACTIVE_NS: u8 = 1;
/// [`ACTIVE`] bit: a process has joined a jail (never cleared).
pub const ACTIVE_JAIL: u8 = 2;

/// The process table as the view reads it.
pub type Table = BTreeMap<u64, Box<Process>>;

fn place_of(p: &Process) -> Place<'_> {
    Place { tgid: p.pid, inits: &p.ns.pid_inits, jail: p.ns.jail }
}

impl World for Table {
    fn place(&self, id: u64) -> Option<Place<'_>> {
        if let Some(p) = self.get(&id) {
            return Some(place_of(p));
        }
        // (a thread: its live process. A zombie process has no threads left, as on Linux,
        // where a zombie's thread IDs name nothing (ESRCH): only its own ID, above, names it)
        crate::compat::linux::proc::tgid_in(self, id).and_then(|g| self.get(&g)).map(|p| place_of(p))
    }

    fn each(&self, f: &mut dyn FnMut(Place<'_>)) {
        for p in self.values() {
            f(place_of(p));
        }
    }

    fn with_spaces<R>(&self, f: impl FnOnce(&PidSpaces) -> R) -> R {
        f(&PID_VIEWS.lock())
    }

    fn jail_parent(&self, j: u32) -> u32 {
        crate::personality::fbsd_jail::parent_of(j)
    }
}

impl ProcView {
    /// The calling process's view: [`ProcView::HOST`] at the cost of one flag check while
    /// the system has no PID namespace and no jail; else from this CPU's identity cache.
    /// **Never call it with the process table or the scheduler held** (a cache miss reads
    /// the identity cache and the table): a caller that holds the table asks
    /// [`ProcView::of`] with its process ID. (No debug check: on several CPUs "the lock is
    /// taken" does not say by whom, and the spin lock records no owner.)
    pub fn current() -> ProcView {
        if ACTIVE.load(Ordering::Acquire) == 0 {
            return ProcView::HOST;
        }
        if let Some(v) = crate::lx::cached_view() {
            return v;
        }
        let (_, me) = crate::compat::linux::proc::current_ids();
        ProcView::of(&*PROCS.lock(), me)
    }
}

/// Process `tgid`'s view (the request's caller of a service, a delegated reader); takes
/// the process table.
pub fn view_of_process(tgid: u64) -> ProcView {
    if ACTIVE.load(Ordering::Acquire) == 0 {
        return ProcView::HOST;
    }
    ProcView::of(&*PROCS.lock(), tgid)
}

/// A process joins a jail (before its `ns.jail` changes): views can differ by jail now.
pub fn note_jail() {
    ACTIVE.fetch_or(ACTIVE_JAIL, Ordering::AcqRel);
}

/// Gives task `id` its numbers in the PID namespaces `inits` (outermost first), pruning
/// the numbering table now and then with the tasks `procs` still has (processes, their
/// threads, and the process groups and sessions still in use). The caller holds the
/// process table.
pub fn number_task(id: u64, inits: &[u64], procs: &Table) {
    if inits.is_empty() {
        return;
    }
    let mut v = PID_VIEWS.lock();
    // (before the task can run and ask: its view is not the host's)
    ACTIVE.fetch_or(ACTIVE_NS, Ordering::AcqRel);
    if v.add(id, inits) {
        prune(&mut v, procs, Some(id));
    }
}

/// Drops the numbers of the tasks `procs` no longer has (and `keep`'s stay): processes,
/// their threads, and the process groups and sessions still in use count as alive. With
/// no namespace left, [`ACTIVE_NS`] goes: callers have the host view's fast path again.
fn prune(v: &mut PidSpaces, procs: &Table, keep: Option<u64>) {
    let mut alive = alloc::collections::BTreeSet::new();
    for p in procs.values() {
        alive.insert(p.pid);
        alive.insert(p.pgid);
        alive.insert(p.sid);
        alive.extend(p.thread_ids());
    }
    alive.extend(keep);
    v.prune(|s| alive.contains(&s));
    if v.namespaces() == 0 {
        ACTIVE.fetch_and(!ACTIVE_NS, Ordering::AcqRel);
    }
}

/// A process of the PID namespace whose init is `init` left the process table (reaped):
/// once the init itself is gone too, the numbering table is pruned now rather than at the
/// next numbering, so that [`ACTIVE_NS`] can go with the last namespace (a numbering
/// always keeps its own task's namespace). The caller holds the process table.
pub fn note_gone(procs: &Table, init: Option<u64>) {
    let Some(init) = init else { return };
    if ACTIVE.load(Ordering::Acquire) & ACTIVE_NS == 0 || procs.contains_key(&init) {
        return;
    }
    prune(&mut PID_VIEWS.lock(), procs, None);
}

/// Task `id`'s view ID in its own PID namespace (`id` in the first): what its own
/// `getpid`/`gettid` say, a robust futex's owner word, a PI mutex's.
pub fn own_number(id: u64) -> u64 {
    if ACTIVE.load(Ordering::Acquire) & ACTIVE_NS == 0 {
        return id;
    }
    PID_VIEWS.lock().own(id)
}

/// A forwarded call's [`crate::ipc::protocol::LxCall::vtgid`] for process `tgid` whose
/// view is `view`: its own number, flagged with [`crate::ipc::protocol::LX_VTGID_VIEW`]
/// when its view is not the host's (the services then ask `LX_INFO_PIDVIEW` for the IDs
/// they show it). `None`: the numbering table is busy and `wait` is false.
pub fn call_word(view: ProcView, tgid: u64, wait: bool) -> Option<u64> {
    if view.is_host() {
        return Some(tgid);
    }
    let own = if ACTIVE.load(Ordering::Acquire) & ACTIVE_NS == 0 {
        tgid
    } else if wait {
        PID_VIEWS.lock().own(tgid)
    } else {
        PID_VIEWS.try_lock()?.own(tgid)
    };
    Some(own | crate::ipc::protocol::LX_VTGID_VIEW)
}
