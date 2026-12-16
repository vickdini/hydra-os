//! *stub* The process view's kernel adapter (`src/lx/procview_kernel.rs`) for host crates
//! that compile kernel code calling it with fake process tables: every caller has the host
//! view, every task is numbered by its system-wide ID, and any table of processes keyed by
//! ID is a [`World`] with no PID namespace and no jail. Included by `#[path]` (as
//! `crate::lx::procview_kernel` or `crate::host::procview_kernel`) next to the real core
//! at `crate::lx::procview`.

use alloc::collections::BTreeMap;

use crate::lx::procview::{PidSpaces, Place, ProcView, World};

impl<P> World for BTreeMap<u64, P> {
    fn place(&self, id: u64) -> Option<Place<'_>> {
        self.contains_key(&id).then_some(Place { tgid: id, inits: &[], jail: 0 })
    }

    fn each(&self, f: &mut dyn FnMut(Place<'_>)) {
        for &id in self.keys() {
            f(Place { tgid: id, inits: &[], jail: 0 });
        }
    }

    fn with_spaces<R>(&self, f: impl FnOnce(&PidSpaces) -> R) -> R {
        f(&PidSpaces::new())
    }

    fn jail_parent(&self, _j: u32) -> u32 {
        0
    }
}

impl ProcView {
    /// *stub* The host view.
    pub fn current() -> ProcView {
        ProcView::HOST
    }
}

/// *stub* The host view.
pub fn view_of_process(_tgid: u64) -> ProcView {
    ProcView::HOST
}

/// *stub*
pub fn note_jail() {}

/// *stub* No numbering table.
pub fn number_task<T>(_id: u64, _inits: &[u64], _procs: &T) {}

/// *stub* No numbering table.
pub fn note_gone<T>(_procs: &T, _init: Option<u64>) {}

/// *stub* Its system-wide ID.
pub fn own_number(id: u64) -> u64 {
    id
}

/// *stub* As the kernel's: the process ID, flagged when the view is not the host's.
pub fn call_word(view: ProcView, tgid: u64, _wait: bool) -> Option<u64> {
    Some(if view.is_host() { tgid } else { tgid | 1 << 63 })
}
