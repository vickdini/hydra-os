//! The personality hook: its pure tables (`abi.rs`) and a recorded current personality.

#[path = "../../../src/personality/abi.rs"]
pub mod abi;

use crate::task::TaskPersonality;

/// *stub* wave13 GFX: jails (wave17 G17-A: a child of the host's unless a test says
/// otherwise with [`fbsd_jail::set_parent`]).
pub mod fbsd_jail {
    static PARENTS: spin::Mutex<alloc::vec::Vec<(u32, u32)>> = spin::Mutex::new(alloc::vec::Vec::new());
    /// wave17 G17-A review: jail `j` is made inside jail `parent` (0: the host).
    pub fn set_parent(j: u32, parent: u32) {
        let mut t = PARENTS.lock();
        t.retain(|&(x, _)| x != j);
        t.push((j, parent));
    }
    pub fn parent_of(j: u32) -> u32 {
        PARENTS.lock().iter().find(|&&(x, _)| x == j).map_or(0, |&(_, p)| p)
    }
    pub fn holds_net(_ns: u64) -> bool {
        false
    }
}

/// wave13 GFX: Capsicum's pure rules (execve refuses non-FreeBSD programs in capability mode).
#[path = "../../../src/personality/fbsd_cap_rules.rs"]
pub mod fbsd_cap_rules;

/// *stub* A frame builder of another personality.
pub type FrameFn = fn(
    &mut crate::compat::linux::proc::UserRegs,
    &crate::arch::idt::FpuState,
    u32,
    &crate::compat::linux::proc::SigAction,
    u64,
    u16,
) -> bool;
/// *stub* Host tasks are Linux tasks: Linux's frame.
pub fn frame_builder() -> Option<FrameFn> {
    None
}
/// *stub* (wave15 GM) Host tasks are Linux tasks: their frames leave by the normal path.
pub fn leave_signal_frame(_: &crate::compat::linux::proc::UserRegs, _: &crate::arch::idt::FpuState, _: u16) {}
/// *mirror* of the kernel's choice (FreeBSD binaries run as FreeBSD; macOS not served).
pub fn choose(head: &[u8], _path: &str) -> Result<TaskPersonality, i64> {
    match abi::classify(head) {
        abi::Kind::Linux => Ok(TaskPersonality::Linux),
        abi::Kind::FreeBsd => Ok(TaskPersonality::FreeBsd),
        _ => Err(-8), // ENOEXEC
    }
}
/// *stub* Recorded.
pub fn set_current(p: TaskPersonality) {
    crate::fake::rec(alloc::format!("personality::set_current({})", p.as_str()));
}
/// *mirror* of the kernel's check (without its log line).
pub fn interp_agrees(pers: TaskPersonality, interp_head: &[u8], _interp: &str) -> bool {
    let k = abi::classify(interp_head);
    match pers {
        TaskPersonality::FreeBsd => k == abi::Kind::FreeBsd,
        _ => k == abi::Kind::Linux,
    }
}

/// *stub* (wave15 GN) The macOS thread tables: nothing kept here.
pub mod mac_thread {
    pub fn on_exit(_pid: u64) {}
}

/// *stub* (wave15 GO) The macOS workqueues: none here.
pub mod mac_workq {
    pub fn on_exit(_pid: u64) {}
    pub fn thread_gone(_pid: u64, _tid: u64) {}
}

/// *stub* (wave12 GFN) The kqueue hooks of `fd.rs` and `proc.rs`: no kqueues here.
pub mod fbsd_kq {
    pub fn fork_kqueue<T>(_d: &T) -> Option<Option<T>> {
        None
    }
    pub fn is_kqueue<T>(_d: &T) -> bool {
        false
    }
    pub fn count_signal(_pid: u64, _sig: u32) {}
    pub fn on_exit(_pid: u64, _status: i32) {}
    // wave13 FC: EVFILT_PROC NOTE_FORK/NOTE_EXEC hooks
    pub fn on_fork(_parent: u64, _child: u64) {}
    pub fn on_exec(_pid: u64) {}
    pub fn on_close(_fd: usize, _id: usize) {}
}
