//! *stub* `crate::task`: the scheduler and task records are fakes (see `fake`); the ELF
//! parser and the Linux image loader are the kernel's own.

pub static CURRENT_TID: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);

#[path = "../../../src/task/elf.rs"]
pub mod elf;
#[path = "../../../src/task/exec.rs"]
pub mod exec;
/// wave15 GM: *stub* the Mach-O loader (never reached here: this crate's `choose` refuses
/// Mach-O files).
pub mod macho_exec {
    use super::elf::ElfError;
    use super::exec::{ElfSource, ExecCreds, LinuxExecImage};
    pub fn load_macho_exec(_exe: ElfSource, _path: &str, _argv: &[&str], _envp: &[&str], _creds: ExecCreds, _read: &dyn Fn(&str) -> Option<ElfSource>) -> Result<LinuxExecImage, ElfError> {
        Err(ElfError::UnsupportedType)
    }
}

pub mod scheduler {
    pub const DEFAULT_STACK_SIZE: usize = 65536;
    pub static MAX_KSTACK_USE: core::sync::atomic::AtomicUsize = core::sync::atomic::AtomicUsize::new(0);
    /// *stub* (w18-d): the fake clone copies the tables itself.
    pub struct ClonePrep;
    pub fn clone_prepare(_flags: u64) -> Result<Option<ClonePrep>, &'static str> {
        Ok(None)
    }
    pub fn finish_clone() {}
}
pub use crate::fake::wait;
/// *stub* w30-n: this CPU's page faults not yet added to the running thread (none here).
pub fn pending_faults() -> [u64; 2] {
    [0; 2]
}
/// *stub* w30-n review 1: `f` with the pending counts (no interrupts on the host).
pub fn with_pending_faults<R>(f: impl FnOnce([u64; 2]) -> R) -> R {
    f(pending_faults())
}
pub mod tcb {
    pub use crate::fake::{Caps, Task, TaskId, TaskPriority, TaskState};
    /// wave16 GI: *mirror* of `src/task/tcb.rs`'s 32-bit program state.
    #[derive(Clone, Copy, Default, Debug, PartialEq)]
    pub struct Ia32State {
        pub on: bool,
        pub in_call: bool,
        pub regs: [u64; 6],
        pub clone_tls: Option<(u8, u64)>,
        pub scratch: u64,
    }
}
/// wave16 GI: the ELF32 parser (the kernel's own) and a *stub* of its loader (kernel only).
pub mod elf32 {
    #[path = "../../../../../src/task/elf32.rs"]
    mod real;
    pub use real::*;
    use super::elf;
    use elf::ElfError;
    use super::exec::{ElfSource, ExecCreds, LinuxExecImage};
    pub fn load_ia32_exec(_exe: ElfSource, _path: &str, _argv: &[&str], _envp: &[&str], _creds: ExecCreds, _read: &dyn Fn(&str) -> Option<ElfSource>) -> Result<LinuxExecImage, ElfError> {
        Err(ElfError::UnsupportedType)
    }
}
/// *mirror* of `src/task/tcb.rs`'s personalities.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TaskPersonality {
    Hydra,
    Linux,
    FreeBsd,
    MacOs,
}
impl TaskPersonality {
    pub fn is_posix(self) -> bool {
        self != TaskPersonality::Hydra
    }
    pub fn as_str(&self) -> &'static str {
        match self {
            TaskPersonality::Hydra => "Hydra",
            TaskPersonality::Linux => "Linux",
            TaskPersonality::FreeBsd => "FreeBSD",
            TaskPersonality::MacOs => "macOS",
        }
    }
}
/// *stub* The fake clock moves instead (nothing sleeps on the host).
/// *stub* The fake clock moves, and the test's wait hook (`fake::ON_WAIT`) runs: kernel loops
/// that poll with a sleep (a stopped process, `rt_sigsuspend`) see what it changes. Without
/// a hook, a sleep loop that would never end fails the test.
pub fn sleep_ticks(ticks: u64) {
    crate::fake::TICKS.set(crate::fake::TICKS.get() + ticks);
    crate::fake::SLEEPS.set(crate::fake::SLEEPS.get() + 1);
    let hook = crate::fake::ON_WAIT.with_borrow_mut(|h| h.take());
    match hook {
        Some(mut h) => {
            h();
            crate::fake::ON_WAIT.with_borrow_mut(|slot| {
                if slot.is_none() {
                    *slot = Some(h)
                }
            });
        }
        None if crate::fake::SLEEPS.get() > 100_000 => panic!("fake sleep: a sleep loop that never ends"),
        None => {}
    }
}
pub fn sleep_ms(ms: u64) {
    crate::fake::TICKS.set(crate::fake::TICKS.get() + ms);
}
/// *stub* (wave15 GO) The running task's personality: Linux here.
pub fn current_personality() -> TaskPersonality {
    TaskPersonality::Linux
}
pub fn yield_now() {
    crate::fake::rec("yield_now()");
}
/// *stub* The thread's exit ends the test with a panic it can catch.
pub fn exit() -> ! {
    panic!("task::exit")
}
/// *stub* A thread group's exit ends the test with a panic it can catch.
pub fn exit_group() -> ! {
    panic!("task::exit_group")
}
pub use crate::fake::{
    is_task_alive, with_current_fds_mut, with_current_task_mut, Task, TaskId, TaskPriority, TaskState, SCHEDULER,
};
/// *stub* (w27-c: proc.rs keeps no signal state for a retired thread) Whether the running
/// thread was retired by another (`fake::RETIRED`).
pub fn current_retired() -> bool {
    crate::fake::RETIRED.with(|r| r.get())
}
