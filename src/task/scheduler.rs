//! # Task Subsystem: Preemptive Round-Robin Scheduler
//!
//! Implements the kernel's priority-aware preemptive round-robin task scheduler, context
//! switcher, thread/process cloner (`clone`/`fork`), and task lifecycle manager.
//!
//! ## Architectural Role & Design Rationale
//!
//! Driven by the 100 Hz Programmable Interval Timer (IRQ 0) and cooperative yield interrupts
//! (`int 0x81`), `Scheduler` multiplexes CPU execution across kernel threads and Ring 3 user
//! processes. High-priority service tasks (`TaskPriority::High` and above) are scheduled ahead
//! of normal round-robin tasks, while `TaskPriority::Idle` runs only when no other task is ready.
//! On each context switch, the scheduler saves and restores general-purpose registers, `FS_BASE`,
//! x87/SSE FPU state, TSS `RSP0`, and the `CR3` page table root.
//!
//! ## Key Types & Interfaces
//!
//! - `Scheduler`: Core scheduler state machine managing the task table and active context switches.
//! - [`SCHEDULER`]: Global spinlock-protected `Scheduler` singleton.
//! - `TaskSnapshot`: Diagnostic summary of a task's state, priority, registers, and CPU ticks.
//!
//! ## Hardware & Dependency Context
//!
//! - **Interrupt Frame**: Saves/restores `ExceptionContext` pushed by hardware interrupt stubs.
//! - **CPU Registers & MSRs**: Updates `CR3`, `IA32_FS_BASE` (`0xC000_0100`), TSS `RSP0`, and `SYSCALL` kernel RSP.

use alloc::vec::Vec;
use spin::Mutex;
use x86_64::registers::control::Cr3;

use crate::arch::idt::ExceptionContext;
use crate::capability::table::CapabilityTable;
use super::tcb::{PrivilegeMode, Task, TaskId, TaskPriority, TaskRegisters, TaskState};

/// Default timeslice granted to a scheduled task in PIT timer ticks (50 ms at 100 Hz).
pub const DEFAULT_TIMESLICE_TICKS: u32 = 5; // 50ms at 100 Hz PIT timer

// wave11 GD begin: recent CPU use
/// What a tick of CPU time adds to a task's [`Task::recent`].
pub const RECENT_TICK: u32 = 64;
/// Every this many ticks every task's `recent` loses a quarter (a thread busy all the time
/// settles at 4 x `RECENT_TICK` x this; one that stops is light again within a second).
pub const RECENT_DECAY_TICKS: u64 = 25;
/// How much less a woken task must have used than the running one to preempt it mid-slice
/// (no ping-pong between two equally busy threads).
pub const RECENT_MARGIN: u32 = 2 * RECENT_TICK;
/// Passes another CPU leaves a task preempted elsewhere for its own CPU to resume.
pub const PREEMPTED_WAIT: u32 = 3;
/// The tick `recent` was last decayed at.
static RECENT_DECAYED: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);

/// Whether ready task `a` (priority, recent use) goes before `b`: the higher priority, then
/// the less used.
pub fn runs_before(a: (TaskPriority, u32), b: (TaskPriority, u32)) -> bool {
    a.0 > b.0 || (a.0 == b.0 && a.1 < b.1)
}

/// Whether a woken task (priority, recent use) preempts the running one mid-slice: a
/// higher priority, or the same and clearly less CPU used lately.
pub fn woken_preempts(woken: (TaskPriority, u32), running: (TaskPriority, u32)) -> bool {
    woken.0 > running.0 || (woken.0 == running.0 && woken.1.saturating_add(RECENT_MARGIN) < running.1)
}

/// `recent` after a decay step.
pub fn decayed(recent: u32) -> u32 {
    recent - (recent >> 2)
}
// wave11 GD end
/// Scheduling decisions a ready task may lose before it goes first (about 100 ms when
/// woken tasks take every tick).
const STARVATION_LIMIT: u32 = 10;
/// Default kernel stack size allocated per thread in bytes (64 KiB).
pub const DEFAULT_STACK_SIZE: usize = 65536;

/// Dead tasks moved out of the table by the scheduler, waiting to be freed outside the
/// timer interrupt (see [`reap_dead_tasks`]).
static PARKED_TASKS: spin::Mutex<[Option<Task>; 64]> = spin::Mutex::new([const { None }; 64]);

/// Frees the kernel stacks and other memory of dead tasks parked by the scheduler. Call
/// only where no heap, scheduler or file-system locks are held (system call entry).
pub fn reap_dead_tasks() {
    loop {
        // One at a time: a task is too large to move many of them onto this stack
        let task = match PARKED_TASKS.try_lock() {
            Some(mut p) => match p.iter_mut().find(|s| s.is_some()) {
                Some(slot) => slot.take(),
                None => None,
            },
            None => None,
        };
        match task {
            Some(t) => {
                note_stack_use(&t);
                crate::compat::linux::mm::forget_owed(t.id.0); // w18-d (review 2, M-A)
                drop(t)
            }
            None => break,
        }
    }
}  // 64 KiB per kernel thread stack

/// Deepest kernel stack use seen in a task that ended (bytes).
pub static MAX_KSTACK_USE: core::sync::atomic::AtomicUsize = core::sync::atomic::AtomicUsize::new(0);

/// Measures how deep task `t`'s kernel stack (zeroed when made) was ever used, and reports
/// a new deepest use past half the stack: kernel stacks have no guard page, and an
/// overflow would silently overwrite the heap below (another task's saved registers).
fn note_stack_use(t: &Task) {
    let Some(st) = t.stack.as_ref() else { return };
    let words = unsafe { core::slice::from_raw_parts(st.as_ptr() as *const u64, st.len() / 8) };
    let low = words.iter().position(|&w| w != 0).unwrap_or(words.len());
    let used = st.len() - low * 8;
    let prev = MAX_KSTACK_USE.fetch_max(used, core::sync::atomic::Ordering::Relaxed);
    if used > prev && used > st.len() / 2 {
        crate::kprintln!("[sched] deepest kernel stack use so far: {} of {} bytes (task {} {})", used, st.len(), t.id.0, t.name);
        // The deepest call chain's frames are still there: the kernel code addresses in the
        // lowest part (tools: rip - anchor + the map address of hydra_syscall_dispatcher)
        let mut b = alloc::string::String::new();
        let mut n = 0;
        for &w in &words[low..(low + 3072).min(words.len())] {
            if (0xFFFF_FFFF_8000_0000..0xFFFF_FFFF_8100_0000).contains(&w) {
                b.push_str(&alloc::format!(" {:x}", w));
                n += 1;
                if n == 48 {
                    break;
                }
            }
        }
        crate::kprintln!("[sched] its frames (anchor {:#x}):{}", crate::arch::syscall::hydra_syscall_dispatcher as *const () as usize, b);
    }
}

/// Diagnostic snapshot of a task for shell inspection (e.g. `ps` / `tasks` command).
#[derive(Debug, Clone)]
pub struct TaskSnapshot {
    /// Unique task identifier (PID/TID).
    pub id: TaskId,
    /// Human-readable task name.
    pub name: &'static str,
    /// Current scheduling state of the task.
    pub state: TaskState,
    /// Scheduling priority class.
    pub priority: TaskPriority,
    /// CPU privilege mode (`Kernel` Ring 0 or `User` Ring 3).
    pub mode: PrivilegeMode,
    /// Real user ID (`uid`) owning the task.
    pub uid: u32,
    /// Total PIT timer ticks accumulated by this task.
    pub ticks_run: u64,
    /// Last saved stack pointer (`RSP`).
    pub rsp: u64,
    /// Last saved instruction pointer (`RIP`).
    pub rip: u64,
}

/// Loads a Linux program into a new address space, for [`Scheduler::spawn_linux_process`].
///
/// Reads files (its dynamic linker), so it must run without the scheduler lock: disk reads
/// are calls to the disk driver process, which need the scheduler.
///
/// # Arguments
///
/// * `exe` - ELF image source descriptor.
/// * `exec_path` - Path string for `/proc/<pid>/exe`.
/// * `args` - Command-line arguments.
/// * `uid` - Process user ID.
/// * `gid` - Process group ID.
/// * `root` - Optional chroot root directory inode.
///
/// # Returns
///
/// `Ok(LinuxExecImage)` containing the loaded memory space, entry point, and stack layout.
///
/// # Errors
///
/// Returns static error string if binary parsing or dynamic linker loading fails.
pub fn load_linux_image(
    exe: super::exec::ElfSource,
    exec_path: &str,
    args: &[&str],
    uid: u32,
    gid: u32,
    root: Option<u64>,
) -> Result<super::exec::LinuxExecImage, &'static str> {
    let read_in_root = |path: &str| -> Option<super::exec::ElfSource> {
        let root = root?;
        let ino = crate::fs::ZfsClient::resolve_in(root, root, path.as_bytes(), true).ok()?;
        crate::compat::linux::mm::inode_source(ino).ok()
    };
    let read_legacy = |path: &str| -> Option<super::exec::ElfSource> {
        read_interpreter(path).map(|b| super::exec::ElfSource::from_bytes(b.into_boxed_slice()))
    };
    let interp_reader: &dyn Fn(&str) -> Option<super::exec::ElfSource> = if root.is_some() { &read_in_root } else { &read_legacy };
    // A program of another system is refused (or, with the test switch, gets its personality)
    let pers = crate::personality::choose(&exe.head, exec_path).map_err(|_| "not a program this system can run (see the kernel log)")?;
    let env = linux_env(uid);
    let env: Vec<&str> = env.iter().map(|s| s.as_str()).collect();
    super::exec::load_linux_exec(exe, pers, exec_path, args, &env, super::exec::ExecCreds { uid, gid, euid: uid, egid: gid, secure: false }, interp_reader)
        .map_err(|e| e.as_str())
}

/// Global preemptive round-robin scheduler instance.
pub static SCHEDULER: SchedLock<Scheduler> = SchedLock::new(Scheduler::new());

/// The scheduler's spin lock. Waiting for it serves this CPU's TLB flush requests
/// ([`crate::arch::smp::serve_tlb`]): its holder may be waiting for this CPU's flush
/// (`fork` write-protects the parent's pages under it, which shoots down the TLBs of the
/// CPUs running the parent's other threads), and a CPU spinning here with interrupts off
/// would never take the flush interrupt. Before, a thread making an identity call
/// (getpid, without the kernel lock, interrupts off) while another thread of its process
/// forked froze the system.
///
/// # Lock order (w30-k)
///
/// The kernel lock (BKL, [`crate::arch::smp::bkl_enter`]) comes first, then this lock: code
/// holding the BKL may take SCHEDULER (every system call's `reap_retired` does), and code
/// holding SCHEDULER must never wait for the BKL. Paths that run without the BKL (the
/// lock-free forwarding path's direct switch, identity calls, tick accounting) may hold
/// SCHEDULER, so neither they nor anything that interrupts them (a trap taken while it is
/// held) may then take the BKL: that is the ABBA deadlock group 29-A saw once (CPU 1 in
/// `reap_retired` holding the BKL and spinning here, CPU 0 in a trap from
/// `Scheduler::direct_call` holding this lock and spinning for the BKL).
///
/// The lock records the CPU holding it ([`Self::held_here`]): the trap handler uses that to
/// not wait for the BKL under it, and `bkl_enter` reports a wait under it
/// (`[lockorder]` on the serial port).
pub struct SchedLock<T> {
    inner: Mutex<T>,
    /// The CPU holding the lock (`usize::MAX`: none).
    owner: core::sync::atomic::AtomicUsize,
}

/// A held [`SchedLock`]: the lock and its owner mark go together.
pub struct SchedGuard<'a, T> {
    guard: spin::MutexGuard<'a, T>,
    owner: &'a core::sync::atomic::AtomicUsize,
}

impl<T> core::ops::Deref for SchedGuard<'_, T> {
    type Target = T;
    #[inline]
    fn deref(&self) -> &T {
        &self.guard
    }
}

impl<T> core::ops::DerefMut for SchedGuard<'_, T> {
    #[inline]
    fn deref_mut(&mut self) -> &mut T {
        &mut self.guard
    }
}

impl<T> Drop for SchedGuard<'_, T> {
    #[inline]
    fn drop(&mut self) {
        // (before the lock itself is released, as the field drops after this)
        self.owner.store(usize::MAX, core::sync::atomic::Ordering::Relaxed);
    }
}

impl<T> SchedLock<T> {
    /// A lock holding `v`.
    pub const fn new(v: T) -> Self {
        Self { inner: Mutex::new(v), owner: core::sync::atomic::AtomicUsize::new(usize::MAX) }
    }

    #[inline]
    fn mark<'a>(&'a self, guard: spin::MutexGuard<'a, T>) -> SchedGuard<'a, T> {
        self.owner.store(crate::arch::percpu::cpu(), core::sync::atomic::Ordering::Relaxed);
        SchedGuard { guard, owner: &self.owner }
    }

    /// Takes the lock, serving TLB flush requests while waiting.
    #[inline]
    pub fn lock(&self) -> SchedGuard<'_, T> {
        loop {
            if let Some(g) = self.inner.try_lock() {
                return self.mark(g);
            }
            while self.inner.is_locked() {
                crate::arch::smp::serve_tlb();
                core::hint::spin_loop();
            }
        }
    }

    /// Takes the lock if it is free.
    #[inline]
    pub fn try_lock(&self) -> Option<SchedGuard<'_, T>> {
        self.inner.try_lock().map(|g| self.mark(g))
    }

    /// Whether some CPU holds the lock.
    pub fn is_locked(&self) -> bool {
        self.inner.is_locked()
    }

    /// Whether the calling CPU holds the lock (w30-k: see the lock order above). Only the
    /// holder writes the mark, so the answer is exact for the calling CPU.
    #[inline]
    pub fn held_here(&self) -> bool {
        self.inner.is_locked() && self.owner.load(core::sync::atomic::Ordering::Relaxed) == crate::arch::percpu::cpu()
    }
}

/// Kinds of CPU time per CPU in [`CPU_TIMES`].
pub const CPU_USER: usize = 0;
/// Kernel mode (system calls, faults, kernel tasks).
pub const CPU_SYSTEM: usize = 1;
/// The idle task.
pub const CPU_IDLE: usize = 2;
/// Timer ticks each CPU spent in user mode, kernel mode and idle (for `/proc/stat`).
pub static CPU_TIMES: [[core::sync::atomic::AtomicU64; 3]; crate::arch::smp::MAX_CPUS] =
    [const { [const { core::sync::atomic::AtomicU64::new(0) }; 3] }; crate::arch::smp::MAX_CPUS];
/// Load averages over 1, 5 and 15 minutes, 11-bit fixed point (for `/proc/loadavg`).
pub static LOAD_AVG: [core::sync::atomic::AtomicU64; 3] = [const { core::sync::atomic::AtomicU64::new(0) }; 3];
/// The tick each CPU last accounted (see [`Scheduler::account_tick`]).
static LAST_ACCOUNTED: crate::arch::percpu::PerCpuU64 = crate::arch::percpu::PerCpuU64::new(0);
/// Ticks since the load averages were last updated.
static LOAD_COUNTDOWN: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);

/// Preemptive Round-Robin Multitasking Scheduler.
pub struct Scheduler {
    /// Table of all registered tasks (active, sleeping, blocked, and dead).
    tasks: Vec<Task>,
    /// Index into `tasks` of the task each CPU runs.
    cur: [usize; crate::arch::smp::MAX_CPUS],
    /// The page table root each CPU has loaded (0: unknown): an address space runs on one
    /// CPU at a time, and is never freed while a CPU has it loaded.
    loaded_cr3: [u64; crate::arch::smp::MAX_CPUS],
    /// Each CPU's idle task, which runs only there.
    idle_of: [Option<TaskId>; crate::arch::smp::MAX_CPUS],
    /// Monotonically increasing counter for assigning new `TaskId`s.
    next_id: u64,
    /// Default timeslice in timer ticks assigned when a task is scheduled.
    default_timeslice: u32,
    /// True once [`Scheduler::init`] has registered the boot/main task and idle thread.
    initialized: bool,
    /// The kernel's own page table root, which kernel tasks always run on (never a Linux
    /// process's tables: those are freed when the process exits).
    kernel_cr3: u64,
    /// Driver calls in progress, innermost last (a server may call another service).
    handoffs: [Option<Handoff>; MAX_HANDOFFS],
    /// The caller of a driver call that just ended: it runs next, before any other task,
    /// since it may hold kernel locks (as when an in-kernel driver returned to it).
    resume_first: Option<u64>,
    /// Descriptor tables of exited tasks, to close without the scheduler lock (closing a
    /// socket or a file talks to a driver process, which needs the scheduler).
    pending_close: Vec<crate::fs::FdTable>,
    // wave16 GI: i386 scratch areas of exited threads, unmapped without the scheduler lock
    pending_scratch: Vec<(alloc::sync::Arc<crate::sync::YieldLock<crate::memory::vm::Mm>>, u64)>,
    /// w18-d (H2): prepared clones' `CLONE_PARENT_SETTID` / `CLONE_CHILD_SETTID` (shared
    /// address space) writes `(creator, child, ptid, ctid)`, done by the creator's
    /// [`finish_clone`] after the scheduler's lock (they lock the address space and may fault
    /// a page in); the child waits blocked until then. One per creating thread (review 2,
    /// H-A: clones on other CPUs in between must neither take nor replace it).
    settid_jobs: Vec<(u64, TaskId, Option<(u64, i32)>, Option<(u64, i32)>)>,
}

/// Nesting limit of driver calls (kernel -> file server -> disk driver needs 2).
const MAX_HANDOFFS: usize = 8;

/// A ready task was passed over because a driver call (or the reading of its reply) was in
/// progress: when it ends, an idle CPU is woken to run it ([`call_ended`]), not left
/// halted until its next timer tick.
static CALL_DEFERRED: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);

/// The task each CPU switches to at its next voluntary yield, plus one (0: none): set by
/// the direct switch of a forwarded Linux call ([`Scheduler::direct_call`], `crate::lx`).
pub static DIRECT_TO: crate::arch::percpu::PerCpuU64 = crate::arch::percpu::PerCpuU64::new(0);
/// Where that task is in the task table (a hint).
pub static DIRECT_HINT: crate::arch::percpu::PerCpuU64 = crate::arch::percpu::PerCpuU64::new(0);
/// The direct switch does not happen if this flag (an `AtomicBool`, null: none) is set when
/// it would: the worker of `crate::lx` handing the CPU back must not block if a call was
/// delivered to it meanwhile (see `Scheduler::direct_call`).
pub static DIRECT_GUARD: crate::arch::percpu::PerCpuU64 = crate::arch::percpu::PerCpuU64::new(0);
/// The task this CPU is about to switch away from blocked at a lock-free point of
/// `crate::lx` (its `Task::nobkl_wait`): set right before the switch, taken by it.
pub static BLOCK_NOBKL: crate::arch::percpu::PerCpuU64 = crate::arch::percpu::PerCpuU64::new(0);
/// wave6 G20: bit of [`DIRECT_HINT`] (and of `direct_call`'s `hint`): the target may be
/// parked in an event wait (a classic server waiting in `SYS_SVC_RECV`), see
/// [`Scheduler::direct_call`].
pub const DIRECT_EVENT: usize = 1 << 62;
/// w19-a: [`Scheduler::direct_call`]'s `hint` bit: the current task is a caller handing its
/// forwarded call to a worker; it blocks waiting for the answer ([`super::tcb::Task::lx_wait`]).
pub const DIRECT_LXWAIT: usize = 1 << 61;
/// Each CPU's current task's index in the task table (a hint for code without the lock).
pub static CURRENT_IDX: crate::arch::percpu::PerCpuU64 = crate::arch::percpu::PerCpuU64::new(0);

/// A driver call ended, or its caller read the reply: tasks it held back may run now.
pub fn call_ended() {
    // w17-e: urgent work held back gets its turn before new callers come in
    let urgent = URGENT_DEFERRED.load(core::sync::atomic::Ordering::Acquire);
    if urgent != 0 && !handoff_active() && !crate::ipc::service::window_held_by_other(u64::MAX) && URGENT_DEFERRED.swap(0, core::sync::atomic::Ordering::AcqRel) != 0 {
        // (review 1, M1: a new grace only after a pause since the last one ended, so that
        // urgent tasks' own chains of calls cannot keep the others waiting; the kick always)
        let now = crate::arch::pit::now_ns();
        let last = URGENT_GRACE_LAST_END.load(core::sync::atomic::Ordering::Acquire);
        if grace_may_arm(now, last) && URGENT_GRACE_LAST_END.compare_exchange(last, now + URGENT_GRACE_NS, core::sync::atomic::Ordering::AcqRel, core::sync::atomic::Ordering::Relaxed).is_ok() {
            URGENT_GRACE_UNTIL.store(now + URGENT_GRACE_NS, core::sync::atomic::Ordering::Release);
        }
        crate::arch::smp::kick_urgent(urgent);
    }
    if CALL_DEFERRED.swap(false, core::sync::atomic::Ordering::AcqRel) {
        crate::arch::smp::kick_idle();
    }
}

// w17-e begin: urgent work first when a driver call's exclusion ends (pointer lag, step 1)
//
// While a driver call is in progress (or its caller still holds the service window), no
// other task resumes in kernel mode and no other task enters the kernel (`can_run`,
// `wait_out_handoff`). The input and display services and the compositor's threads (High
// and Realtime) were held back that way for whole chains of file-system calls: as soon as
// one call ended, the next caller, waiting at its kernel entry on another CPU, went in and
// started the next call before the kicked CPU could pick the urgent task (0.3-1 s freezes
// of the pointer while Firefox started, 17-D). Now, when the exclusion ends and it held
// back such a task, tasks of lower priority wait at their kernel entry (where they hold no
// kernel locks) for up to `URGENT_GRACE_NS`, or until no held-back urgent task is ready.

/// The highest priority (`TaskPriority as u8`) of a High or Realtime task the exclusion
/// held back since it last ended (0: none).
static URGENT_DEFERRED: core::sync::atomic::AtomicU8 = core::sync::atomic::AtomicU8::new(0);
/// Until when (ns) kernel entries of lower priority let urgent tasks go first (0: no grace).
static URGENT_GRACE_UNTIL: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);
/// The longest such grace: enough for a kicked CPU to switch to the urgent task.
pub const URGENT_GRACE_NS: u64 = 2_000_000;
/// When (ns) the last grace was to end (0: none yet); the next one starts no earlier than
/// `URGENT_GRACE_COOLDOWN_NS` after it (review 1, M1).
static URGENT_GRACE_LAST_END: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);
/// The pause between two graces: the others lose at most 2 ms in 10 (20 %).
pub const URGENT_GRACE_COOLDOWN_NS: u64 = 8_000_000;

/// Whether a grace may start at `now`, the last one having been set to end at `last_end`
/// (0: none yet). Pure: the host tests check it.
pub fn grace_may_arm(now: u64, last_end: u64) -> bool {
    last_end == 0 || now >= last_end.saturating_add(URGENT_GRACE_COOLDOWN_NS)
}

/// Whether a grace runs at `now`; one that ran out is ended (review 1, M2: so that kernel
/// entries go back to the cheap check, and waiters stop yielding).
pub fn grace_active(now: u64) -> bool {
    let until = URGENT_GRACE_UNTIL.load(core::sync::atomic::Ordering::Acquire);
    if until == 0 {
        return false;
    }
    if now >= until {
        let _ = URGENT_GRACE_UNTIL.compare_exchange(until, 0, core::sync::atomic::Ordering::AcqRel, core::sync::atomic::Ordering::Relaxed);
        return false;
    }
    true
}

/// When the current grace ends (0: none). For the host tests.
pub fn grace_until() -> u64 {
    URGENT_GRACE_UNTIL.load(core::sync::atomic::Ordering::Acquire)
}

/// Notes that the exclusion held back an urgent task of priority `prio` (`can_run`).
pub fn note_urgent_deferred(prio: u8) {
    URGENT_DEFERRED.fetch_max(prio, core::sync::atomic::Ordering::AcqRel);
}

/// An urgent task of priority `prio` was switched in: what [`note_urgent_deferred`] noted
/// for it is done (review 1, L2), unless a more urgent one waits.
pub fn urgent_switched_in(prio: u8) {
    let d = URGENT_DEFERRED.load(core::sync::atomic::Ordering::Acquire);
    if d != 0 && prio >= d {
        let _ = URGENT_DEFERRED.compare_exchange(d, 0, core::sync::atomic::Ordering::AcqRel, core::sync::atomic::Ordering::Relaxed);
    }
}

/// Clears the grace state (host tests).
#[doc(hidden)]
pub fn grace_reset() {
    URGENT_DEFERRED.store(0, core::sync::atomic::Ordering::Release);
    URGENT_GRACE_UNTIL.store(0, core::sync::atomic::Ordering::Release);
    URGENT_GRACE_LAST_END.store(0, core::sync::atomic::Ordering::Release);
}
/// Kernel entries that waited for urgent tasks (diagnostics).
pub static URGENT_GRACE_WAITS: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);

/// Whether a task is urgent here: the input and display services (Realtime) and Linux
/// threads of a real-time policy (High: the compositor's, the sound server's). Hydra's other
/// services are High too, but busy ones (the network's) would make every grace run out.
/// Pure: the host tests check it.
pub fn is_urgent(prio: TaskPriority, posix: bool) -> bool {
    prio == TaskPriority::Realtime || (prio == TaskPriority::High && posix)
}

/// w18-d: whether the running task is urgent ([`is_urgent`]).
pub fn current_is_urgent() -> bool {
    x86_64::instructions::interrupts::without_interrupts(|| crate::task::with_current_task_mut(|t| is_urgent(t.priority, t.personality.is_posix())).unwrap_or(false))
}

/// Whether a task (priority `prio`, a Linux one: `posix`) entering the kernel at time `now`
/// waits for urgent tasks: a Linux task that is not urgent, while a grace runs (until
/// `until`, 0: none) and an urgent task held back is still to run (`urgent_waiting`).
/// Hydra's services do not wait (the file and disk servers among them: their entries are
/// short and the next calls need them). Pure: the host tests check it.
pub fn grace_holds_back(prio: TaskPriority, posix: bool, now: u64, until: u64, urgent_waiting: bool) -> bool {
    posix && !is_urgent(prio, posix) && until != 0 && now < until && urgent_waiting
}

/// Whether `t` is an urgent task the exclusion holds back: ready, urgent, in kernel mode
/// or a Hydra service (see `can_run`).
fn urgent_held(t: &crate::task::Task) -> bool {
    t.state == TaskState::Ready && is_urgent(t.priority, t.personality.is_posix()) && (t.regs.cs & 3 == 0 || !t.personality.is_posix())
}

/// Whether the calling task (priority `prio`, `posix`) waits at its kernel entry for urgent
/// tasks held back by the last driver call (see above). Ends the grace once none is left.
fn grace_waits(prio: TaskPriority, posix: bool) -> bool {
    let until = URGENT_GRACE_UNTIL.load(core::sync::atomic::Ordering::Acquire);
    if until == 0 || !posix || is_urgent(prio, posix) {
        return false;
    }
    let now = crate::arch::pit::now_ns();
    // (the scheduler lock busy: assumed still waiting, until the grace ends)
    let waiting = now < until
        && x86_64::instructions::interrupts::without_interrupts(|| {
            SCHEDULER.try_lock().map_or(true, |s| s.tasks.iter().enumerate().any(|(i, t)| urgent_held(t) && !s.running_anywhere(i)))
        });
    if !grace_holds_back(prio, posix, now, until, waiting) {
        let _ = URGENT_GRACE_UNTIL.compare_exchange(until, 0, core::sync::atomic::Ordering::AcqRel, core::sync::atomic::Ordering::Relaxed);
        return false;
    }
    true
}
// w17-e end

/// w19-a: retired threads woken out of a forwarded call's wait to leave the kernel the
/// ordinary way (see [`Scheduler::retire_task`]).
pub static LX_WAIT_UNWOUND: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);
/// w18-d: whether file-system and disk calls let Linux tasks and urgent services run
/// ([`Scheduler::io_exempt`]); off: the exclusion as before (a switch for tests).
pub static IO_EXEMPT_ON: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(true);
/// w18-d: [`IO_EXEMPT_ON`] lets every Linux task run (on) or only the urgent ones
/// ([`is_urgent`]: input, display, real-time Linux threads; off).
pub static IO_EXEMPT_ALL: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);
/// w18-d: [`IO_EXEMPT_ON`] lets Hydra's services run too (the Linux services the
/// compositor's calls go through: sockets, epoll, the display device).
pub static IO_EXEMPT_SERVICES: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(true);

/// w18-d (review 1, H2): what a clone takes from its parent's locked state, made before the
/// scheduler's lock is taken: the descriptor table and address space locks are
/// `YieldLock`s, which must not be waited for under the scheduler's lock (their holder may
/// be waiting for a reply whose wakeup needs it).
pub struct ClonePrep {
    fds: crate::fs::SharedFdTable,
    mm: Option<alloc::sync::Arc<crate::sync::YieldLock<crate::memory::vm::Mm>>>,
    cr3: Option<u64>,
}

/// Makes the child's descriptor table and address space for a clone with `flags` of the
/// running task (shared or copied), with no scheduler lock held: a fork's copy of the
/// address space (`Mm::fork`) and of the descriptor table are made here, outside the
/// scheduler's lock, waiting for those locks as any `YieldLock` waiter (review 2, L-B).
/// `None` outside a task.
pub fn clone_prepare(flags: u64) -> Result<Option<ClonePrep>, &'static str> {
    use crate::compat::linux::types::CLONE_FILES;
    const CLONE_VM: u64 = 0x100;
    let Some((fds, mm)) = x86_64::instructions::interrupts::without_interrupts(|| crate::task::with_current_task_mut(|t| (t.fds.clone(), t.mm.clone()))) else {
        return Ok(None);
    };
    let fds = if flags & CLONE_FILES != 0 {
        fds
    } else {
        let mut copy = fds.lock().fork_copy();
        // w27-c (review 1, K1): a new process of a thread with a root of its own starts there
        // (Linux copies the creator's fs_struct), not at the process's root
        const CLONE_THREAD: u64 = 0x10000;
        #[cfg(target_os = "uefi")]
        if flags & CLONE_THREAD == 0 {
            let (tid, _) = crate::compat::linux::proc::current_ids();
            if let Some((_, root, root_mnt, cwd, cwd_mnt)) = crate::compat::linux::ns::own_fs_of(tid) {
                copy.root_ino = root;
                copy.root_mnt = root_mnt;
                (copy.cwd_ino, copy.cwd_mnt) = if cwd != 0 { (cwd, cwd_mnt) } else { (root, root_mnt) };
                copy.cwd_path = alloc::string::String::from("/");
            }
        }
        copy.into_shared()
    };
    let mm = match mm {
        Some(m) if flags & CLONE_VM == 0 => {
            let child = m.lock().fork()?;
            Some(alloc::sync::Arc::new(crate::sync::YieldLock::new(child)))
        }
        other => other,
    };
    let cr3 = mm.as_ref().map(|m| m.lock().cr3());
    Ok(Some(ClonePrep { fds, mm, cr3 }))
}

/// Finishes a clone made by [`Scheduler::spawn_clone_prepared`], after the scheduler's lock:
/// writes the child's thread id where `CLONE_PARENT_SETTID` / `CLONE_CHILD_SETTID` asked
/// (the creator's address space), then lets the child run.
pub fn finish_clone() {
    let me = crate::task::CURRENT_TID.load(core::sync::atomic::Ordering::Relaxed);
    let job = x86_64::instructions::interrupts::without_interrupts(|| {
        let mut s = SCHEDULER.lock();
        let i = s.settid_jobs.iter().position(|j| j.0 == me)?;
        Some(s.settid_jobs.swap_remove(i))
    });
    let Some((_, child, p, c)) = job else { return };
    for (addr, v) in [p, c].into_iter().flatten() {
        if crate::memory::vm::prefault_current(addr, 4, true) {
            unsafe { *(addr as *mut i32) = v };
        }
    }
    crate::task::unblock_task(child);
}

/// Whether a driver call is in progress (mirrors [`Scheduler::handoffs`] for lock-free
/// checks): its caller may hold kernel locks.
static HANDOFF_ACTIVE: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);

/// Whether a driver is serving a call, whose caller may hold kernel locks (the file
/// system's): work that takes such locks must wait until it is over.
///
/// # Returns
///
/// `true` if any service handoff is actively executing.
pub fn handoff_active() -> bool {
    HANDOFF_ACTIVE.load(core::sync::atomic::Ordering::Acquire)
}

/// Lets the kernel entry of the calling CPU's task (a system call, a fault in user mode)
/// proceed only outside other tasks' driver calls. A driver call's caller may hold kernel
/// locks while its server runs: with one CPU nothing else runs meanwhile; with several,
/// a task on another CPU entering the kernel then waits (without the kernel lock, so the
/// server can reply) until the call is over. The call's server and caller go on.
///
/// For a true kernel entry (the task holds no kernel locks) use
/// [`wait_out_handoff_entry`], which also lets urgent tasks go first (w17-e); this one,
/// called again in the middle of a system call (where locks may be held), does not.
pub fn wait_out_handoff() {
    wait_out(false)
}

/// [`wait_out_handoff`] at a true kernel entry (system call, fault or `int 0x80` from user
/// mode): no kernel lock is held, so the task may also wait during a grace for urgent tasks
/// (w17-e, review 1 L1).
pub fn wait_out_handoff_entry() {
    wait_out(true)
}

fn wait_out(entry: bool) {
    // Also while another task holds a service window: its call's reply is still to be
    // read out of it (with one CPU the caller always runs first after a call)
    // (w17-e: also, at a true entry, while urgent tasks the last call held back are let go
    // first; a grace that ran out is ended here)
    let grace_set = entry && URGENT_GRACE_UNTIL.load(core::sync::atomic::Ordering::Acquire) != 0 && grace_active(crate::arch::pit::now_ns());
    if !handoff_active() && !crate::ipc::service::window_held_by_other(u64::MAX) && !grace_set && !(entry && crate::ipc::service::nonio_waiters()) {
        return;
    }
    let (me, prio, posix) = {
        let s = SCHEDULER.lock();
        (s.current_task_id().0, s.current_task_priority(), s.current_personality().is_posix())
    };
    let mut graced = false;
    // Whether this task must wait (`None`: not known now, the scheduler lock is busy)
    // w18-d: at a true entry, also while another task waits for a window that is not a
    // disk's: it may hold locks, and gets its turn first (see `service::nonio_waiter_other`)
    let waiter_held = |me: u64| entry && crate::ipc::service::nonio_waiter_other(me);
    let mut blocked = || -> Option<bool> {
        if !handoff_active() && !crate::ipc::service::window_held_by_other(me) && !waiter_held(me) {
            // w17-e: urgent tasks first (this task holds no kernel locks yet)
            // (not one holding a window: the urgent tasks would wait for it in turn)
            let g = entry && grace_waits(prio, posix) && !crate::ipc::service::holds_window(me);
            if g && !graced {
                graced = true;
                URGENT_GRACE_WAITS.fetch_add(1, core::sync::atomic::Ordering::Relaxed);
            }
            return Some(g);
        }
        // (with interrupts off while the scheduler lock is held: see service::holders)
        let in_call = x86_64::instructions::interrupts::without_interrupts(|| {
            // (Group 2: also a server that a participant waits on through a queued request,
            // as the network driver for net-server: it must answer, so it may enter)
            // (w18-d: also a task file-system and disk calls do not hold back)
            SCHEDULER.try_lock().map(|s| {
                s.handoffs.iter().flatten().any(|h| h.server == me || h.caller == me)
                    || s.tasks.iter().position(|t| t.id.0 == me).is_some_and(|i| s.handoff_participant(i) || (!waiter_held(me) && s.io_exempt(i)))
            })
        })?;
        Some(!in_call && !crate::ipc::service::holds_window(me) && (handoff_active() || crate::ipc::service::window_held_by_other(me) || waiter_held(me)))
    };
    while blocked().unwrap_or(true) {
        // Waiting with interrupts on (the boot processor serves the devices the call may
        // wait for) as a preemption point (the CPU may run other work meanwhile)
        crate::arch::smp::bkl_exit();
        super::preemptible(|| {
            x86_64::instructions::interrupts::enable();
            while blocked().unwrap_or(true) {
                // Resumed here after a switch, the CPU holds the lock: not while waiting
                crate::arch::smp::bkl_exit();
                // w17-e: during a grace this CPU may be the one an urgent task needs
                if entry && URGENT_GRACE_UNTIL.load(core::sync::atomic::Ordering::Relaxed) != 0 && grace_active(crate::arch::pit::now_ns()) {
                    super::yield_now();
                    crate::arch::smp::bkl_exit();
                    continue;
                }
                for _ in 0..64 {
                    core::hint::spin_loop();
                }
            }
            x86_64::instructions::interrupts::disable();
        });
        crate::arch::smp::bkl_enter();
    }
}

/// A driver call in progress ([`crate::ipc::service::call`]): `caller` waits while only
/// `server` runs, as an in-kernel driver would have run in the caller's place. Callers may
/// hold kernel locks; no other task runs until the reply, so none can contend for them.
#[derive(Clone, Copy)]
struct Handoff {
    /// Task serving the call.
    server: u64,
    /// Task waiting for the reply.
    caller: u64,
    /// Tick after which the caller resumes without a reply.
    deadline: u64,
    /// wave15 GR: a wait that is meant to run out (the supervisor watching a copy's
    /// progress): its end is not reported as a timeout
    quiet: bool,
    /// w18-d: a call to the file server or a disk driver (see [`Scheduler::io_exempt`]).
    io: bool,
}

impl Scheduler {
    /// Creates an uninitialized `Scheduler` with an empty task list.
    pub const fn new() -> Self {
        Self {
            tasks: Vec::new(),
            cur: [0; crate::arch::smp::MAX_CPUS],
            loaded_cr3: [0; crate::arch::smp::MAX_CPUS],
            idle_of: [None; crate::arch::smp::MAX_CPUS],
            next_id: 1,
            default_timeslice: DEFAULT_TIMESLICE_TICKS,
            initialized: false,
            kernel_cr3: 0,
            handoffs: [None; MAX_HANDOFFS],
            resume_first: None,
            pending_close: Vec::new(),
            pending_scratch: Vec::new(), // wave16 GI
            settid_jobs: Vec::new(),
        }
    }

    /// Takes the descriptor tables of exited tasks, for [`crate::task::close_retired`].
    ///
    /// # Returns
    ///
    /// Vector of orphaned [`crate::fs::FdTable`] instances to close.
    pub fn take_pending_close(&mut self) -> Vec<crate::fs::FdTable> {
        core::mem::take(&mut self.pending_close)
    }

    // wave16 GI begin
    /// Takes the i386 scratch areas of exited threads, for [`crate::task::close_retired`].
    pub fn take_pending_scratch(&mut self) -> Vec<(alloc::sync::Arc<crate::sync::YieldLock<crate::memory::vm::Mm>>, u64)> {
        core::mem::take(&mut self.pending_scratch)
    }
    // wave16 GI end

    /// Takes the current task's descriptor table if no other thread shares it (it is
    /// about to exit and closes it itself, before it is retired).
    ///
    /// # Returns
    ///
    /// `Some(FdTable)` if this was the last thread referencing the table, `None` otherwise.
    pub fn take_current_fds_if_last(&mut self) -> Option<crate::fs::FdTable> {
        if !self.initialized || self.cur[crate::arch::percpu::cpu()] >= self.tasks.len() {
            return None;
        }
        let task = &mut self.tasks[self.cur[crate::arch::percpu::cpu()]];
        if alloc::sync::Arc::strong_count(&task.fds) != 1 {
            return None;
        }
        let fds = core::mem::replace(&mut task.fds, crate::fs::FdTable::empty().into_shared());
        alloc::sync::Arc::try_unwrap(fds).ok().map(|m| m.into_inner())
    }

    /// Innermost driver call in progress.
    ///
    /// # Returns
    ///
    /// `Some(Handoff)` of the active handoff level, or `None` if normal scheduling applies.
    /// Whether the server of the driver call in progress is ready to run (not running).
    pub fn handoff_server_ready(&self) -> bool {
        self.handoff_top().is_some_and(|h| self.tasks.iter().any(|t| t.id.0 == h.server && t.state == TaskState::Ready))
    }

    fn handoff_top(&self) -> Option<Handoff> {
        self.handoffs.iter().rev().find_map(|h| *h)
    }

    /// Publishes whether a driver call is in progress (after the stack changed).
    fn note_handoffs(&self) {
        HANDOFF_ACTIVE.store(self.handoffs.iter().any(|h| h.is_some()), core::sync::atomic::Ordering::Release);
    }

    /// Blocks the current task in a call to the driver task `server` and lets only that
    /// task run (the caller then yields) until [`Self::end_handoff`] or tick `deadline`.
    /// Returns `false` if calls are nested too deeply.
    ///
    /// # Arguments
    ///
    /// * `server` - Task ID of the service provider driver.
    /// * `deadline` - Maximum PIT timer tick before caller timeout.
    ///
    /// # Returns
    ///
    /// `true` if handoff was established, `false` if handoff stack exceeded `MAX_HANDOFFS`.
    pub fn begin_handoff(&mut self, server: u64, deadline: u64) -> bool {
        let Some(slot) = self.handoffs.iter().position(|h| h.is_none()) else { return false };
        let caller = self.current_task_id().0;
        let io = self.tasks.iter().find(|t| t.id.0 == server).and_then(|t| t.service).is_some_and(crate::ipc::service::is_io_endpoint);
        self.handoffs[slot] = Some(Handoff { server, caller, deadline, quiet: false, io });
        self.note_handoffs();
        self.block_current();
        true
    }

    // wave15 GR begin
    /// [`Self::begin_handoff`] for a wait that is meant to end at `deadline` (a poll):
    /// its end is not reported as an expired call.
    pub fn begin_handoff_quiet(&mut self, server: u64, deadline: u64) -> bool {
        let Some(slot) = self.handoffs.iter().position(|h| h.is_none()) else { return false };
        if !self.begin_handoff(server, deadline) {
            return false;
        }
        if let Some(h) = self.handoffs[slot].as_mut() {
            h.quiet = true;
        }
        true
    }
    // wave15 GR end

    /// Ends the innermost driver call, served by `server`, and makes its caller runnable
    /// (a server that just registered ends a wait for it to start).
    ///
    /// # Arguments
    ///
    /// * `server` - Server Task ID matching the active handoff.
    pub fn end_handoff(&mut self, server: u64) {
        if let Some(i) = self.handoffs.iter().rposition(|h| matches!(h, Some(h) if h.server == server)) {
            self.remove_handoff(i);
        }
    }

    /// Ends the driver call task `caller` waits in, wherever it is on the stack: with
    /// several CPUs, calls to different servers are in progress at once and their replies
    /// come in any order (bba48c0). A caller waits in one call at a time, so the caller
    /// names the call exactly, whichever thread of the server answers it.
    pub fn end_handoff_of(&mut self, caller: u64) {
        if let Some(i) = self.handoffs.iter().rposition(|h| matches!(h, Some(h) if h.caller == caller)) {
            self.remove_handoff(i);
        }
    }

    /// Ends every driver call `server` serves (it went away).
    pub fn end_handoffs_to(&mut self, server: u64) {
        while let Some(i) = self.handoffs.iter().rposition(|h| matches!(h, Some(h) if h.server == server)) {
            self.remove_handoff(i);
        }
    }

    /// Removes hand-off entry `i` (the stack is compacted to keep call order: new calls go
    /// on top) and resumes its caller.
    fn remove_handoff(&mut self, i: usize) {
        if let Some(h) = self.handoffs[i] {
            for j in i..self.handoffs.len() - 1 {
                self.handoffs[j] = self.handoffs[j + 1];
            }
            let last = self.handoffs.len() - 1;
            self.handoffs[last] = None;
            self.note_handoffs();
            self.resume_caller(h.caller);
            call_ended();
        }
    }

    /// w18-d: the caller of the driver call task `server` serves now (the latest), if any.
    pub fn handoff_caller_served_by(&self, server: u64) -> Option<u64> {
        self.handoffs.iter().flatten().filter(|h| h.server == server).last().map(|h| h.caller)
    }

    /// w18-d: whether task `caller` waits in a driver call still in progress.
    pub fn waits_in_handoff(&self, caller: u64) -> bool {
        self.handoffs.iter().flatten().any(|h| h.caller == caller)
    }

    /// Whether task `id` serves or waits in a driver call's hand-off (its calls are then
    /// made on behalf of a caller that may hold kernel locks, and are hand-offs too).
    pub fn in_handoff(&self, id: u64) -> bool {
        self.handoffs.iter().flatten().any(|h| h.server == id || h.caller == id)
    }

    /// Whether task `idx` may run during other tasks' hand-offs: it serves or waits in one,
    /// or it is a server that a hand-off participant waits on through a queued request
    /// (directly or through other such servers), which would otherwise never answer.
    fn handoff_participant(&self, idx: usize) -> bool {
        let id = self.tasks[idx].id.0;
        if self.in_handoff(id) {
            return true;
        }
        let Some(ep) = self.tasks[idx].service else { return false };
        // The Linux server's worker threads may hold its state lock that its main thread,
        // serving a kernel request (`/proc/keys`), waits for (wave 3, `crate::lx`)
        // (wave6 G19: every Linux service's process, not only linux-server's)
        if ep == crate::ipc::protocol::ENDPOINT_LINUX_SERVER || crate::lx::svc::host_by_endpoint(ep).is_some() {
            let tgid = self.tasks[idx].tgid;
            if self.handoffs.iter().flatten().any(|h| self.tasks.iter().any(|t| t.id.0 == h.server && t.tgid == tgid)) {
                return true;
            }
        }
        // A short chain: participant <- server <- server
        crate::ipc::service::serves_queued_for(crate::ipc::service::primary_of(ep), |c| {
            self.in_handoff(c)
                || self.tasks.iter().any(|t| {
                    t.id.0 == c
                        && t.service.is_some_and(|e2| crate::ipc::service::serves_queued_for(crate::ipc::service::primary_of(e2), |c2| self.in_handoff(c2)))
                })
        })
    }

    // w18-d begin: tasks that run during file-system and disk calls
    /// Whether task `idx` may run in kernel mode (or, a Hydra service, at all) during the
    /// driver calls in progress, outside them: every call in progress is to the file server
    /// or a disk driver, every window another task holds is theirs, no low-memory release
    /// is under way, and the task is a Linux task or an urgent service (input, display).
    ///
    /// The callers of such calls may hold only locks whose waiters give up the kernel lock
    /// (`sync::YieldLock`: address spaces, descriptor tables, open files, page lists; see
    /// docs/handoff-exclusion.md): a task contending for one of them waits outside the
    /// kernel lock until the caller is done, instead of spinning under it. Faults read file
    /// pages without the address space's lock, and closes release files after the table's
    /// lock. Before, the exclusion held the input and display services and every woken Linux
    /// task back for the length of each disk request (0.3-1 s pointer freezes while Firefox
    /// started).
    ///
    /// An exempt task that contends for a `YieldLock` whose holder was preempted (not
    /// blocked in the call) waits outside the kernel lock until the holder runs again; the
    /// holder is not exempt-blocked by it (review 1, L4): it is a caller or a window holder,
    /// which the exclusion lets run first.
    fn io_exempt(&self, idx: usize) -> bool {
        let t = &self.tasks[idx];
        IO_EXEMPT_ON.load(core::sync::atomic::Ordering::Relaxed)
            && (if IO_EXEMPT_ALL.load(core::sync::atomic::Ordering::Relaxed) {
                t.personality.is_posix() || t.priority == TaskPriority::Realtime
            } else {
                is_urgent(t.priority, t.personality.is_posix())
                    || (IO_EXEMPT_SERVICES.load(core::sync::atomic::Ordering::Relaxed) && t.service.is_some() && !t.personality.is_posix())
            })
            && self.handoffs.iter().flatten().all(|h| h.io)
            && !crate::compat::linux::mm::shrinking()
            && !crate::ipc::service::nonio_window_held_by_other(t.id.0)
    }
    // w18-d end

    /// Makes a task blocked in a driver call runnable again, and the next to run.
    ///
    /// # Arguments
    ///
    /// * `caller` - Task ID of the waiting caller to resume.
    fn resume_caller(&mut self, caller: u64) {
        if let Some(t) = self.tasks.iter_mut().find(|t| t.id.0 == caller) {
            if t.state == TaskState::Blocked {
                t.state = TaskState::Ready;
                t.woken = true;
                self.resume_first = Some(caller);
            }
        }
    }

    /// Initializes multitasking by wrapping the current execution thread as Task 0 ("shell").
    ///
    /// # Arguments
    ///
    /// * `current_cr3` - Physical CR3 page directory address active at boot.
    pub fn init(&mut self, current_cr3: u64) {
        if self.initialized {
            return;
        }

        self.kernel_cr3 = current_cr3;
        // Register the active main thread as Task 0
        let main_task = Task::new_main(TaskId(0), "shell", current_cr3);
        self.tasks.push(main_task);
        self.cur[crate::arch::percpu::cpu()] = 0;
        super::CURRENT_TID.store(0, core::sync::atomic::Ordering::Release);
        self.initialized = true;
        super::STARTED.store(true, core::sync::atomic::Ordering::Release);

        // Spawn background Idle task (Task 1) with lowest priority: the boot processor's
        let idle = self.spawn_internal("idle", idle_task_entry, TaskPriority::Idle, current_cr3);
        self.idle_of[0] = Some(idle);
        self.loaded_cr3[0] = current_cr3;
        crate::arch::smp::LOADED_CR3[0].store(current_cr3, core::sync::atomic::Ordering::Release);
    }

    /// Updates the CR3 root paging address for the primary main task and background kernel tasks.
    ///
    /// # Arguments
    ///
    /// * `cr3` - Physical CR3 base register address.
    pub fn update_main_cr3(&mut self, cr3: u64) {
        self.kernel_cr3 = cr3;
        self.loaded_cr3[crate::arch::percpu::cpu()] = cr3;
        crate::arch::smp::LOADED_CR3[crate::arch::percpu::cpu()].store(cr3, core::sync::atomic::Ordering::Release);
        for task in &mut self.tasks {
            task.regs.cr3 = cr3;
        }
    }

    /// Returns true if the scheduler has been initialized via [`Self::init`].
    ///
    /// # Returns
    ///
    /// `true` if initialized, `false` otherwise.
    pub fn is_initialized(&self) -> bool {
        self.initialized
    }

    /// Spawns a new kernel thread with the given entry point and priority.
    ///
    /// # Arguments
    ///
    /// * `name` - Static string identifier for the kernel thread.
    /// * `entry_fn` - Function pointer to the thread entry.
    /// * `priority` - Initial scheduling priority level.
    ///
    /// # Returns
    ///
    /// The unique [`TaskId`] assigned to the new thread.
    pub fn spawn(
        &mut self,
        name: &'static str,
        entry_fn: fn(),
        priority: TaskPriority,
    ) -> TaskId {
        // Kernel tasks may be started from a Linux system call (itimerd from alarm()):
        // they still get the kernel's tables, not the caller's
        let cr3 = if self.kernel_cr3 != 0 { self.kernel_cr3 } else { Cr3::read().0.start_address().as_u64() };
        self.spawn_internal(name, entry_fn, priority, cr3)
    }

    /// Spawns a kernel thread working for the calling process (io_uring's workers): it runs
    /// in the process's address space with its descriptor table, credentials and sandbox
    /// state, and never enters user mode. It dies with the process.
    ///
    /// # Arguments
    ///
    /// * `name` - Static string name of the thread.
    /// * `entry_fn` - Entry function pointer.
    ///
    /// # Returns
    ///
    /// The new thread's [`TaskId`], or `None` without a current task.
    pub fn spawn_process_worker(&mut self, name: &'static str, entry_fn: fn()) -> Option<TaskId> {
        if !self.initialized || self.cur[crate::arch::percpu::cpu()] >= self.tasks.len() {
            return None;
        }
        let cur = &self.tasks[self.cur[crate::arch::percpu::cpu()]];
        let cr3 = cur.regs.cr3;
        let (tgid, fds, mm, personality) = (cur.tgid, cur.fds.clone(), cur.mm.clone(), cur.personality);
        let ids = (cur.uid, cur.gid, cur.euid, cur.egid, cur.suid, cur.sgid);
        let (caps, seccomp) = (cur.caps, cur.seccomp.clone());
        let id = self.spawn_internal(name, entry_fn, TaskPriority::Normal, cr3);
        let t = self.tasks.last_mut()?;
        t.tgid = tgid;
        t.fds = fds;
        t.mm = mm;
        t.personality = personality;
        (t.uid, t.gid, t.euid, t.egid, t.suid, t.sgid) = ids;
        t.caps = caps;
        t.seccomp = seccomp;
        Some(id)
    }

    /// Allocates a kernel stack and appends a new Ring 0 task using page table root `cr3`.
    ///
    /// # Arguments
    ///
    /// * `name` - Static string name of the thread.
    /// * `entry_fn` - Entry function pointer.
    /// * `priority` - Task priority.
    /// * `cr3` - CR3 physical address to assign to task registers.
    ///
    /// # Returns
    ///
    /// The allocated [`TaskId`].
    fn spawn_internal(
        &mut self,
        name: &'static str,
        entry_fn: fn(),
        priority: TaskPriority,
        cr3: u64,
    ) -> TaskId {
        let id = TaskId(self.next_id);
        self.next_id += 1;

        // Allocate a dedicated 16 KiB kernel stack on the heap
        let stack = alloc::vec![0u8; DEFAULT_STACK_SIZE].into_boxed_slice();
        let stack_bottom = stack.as_ptr() as u64;
        let stack_top = (stack_bottom + stack.len() as u64) & !0xF;
        let initial_rsp = stack_top.saturating_sub(48);

        let mut regs = TaskRegisters::empty();
        regs.rip = task_trampoline as *const () as usize as u64;
        let fn_ptr = entry_fn as *const () as usize as u64;
        regs.rcx = fn_ptr; // 1st arg in Win64 / UEFI ABI
        regs.rdi = fn_ptr; // 1st arg in SysV AMD64 ABI
        regs.rsp = initial_rsp;
        regs.cr3 = cr3;
        regs.cs = 0x08;      // Kernel code
        regs.ss = 0x10;      // Kernel data
        regs.rflags = 0x202; // IF=1: Interrupts enabled

        let task = Task {
            id,
            name,
            state: TaskState::Ready,
            priority,
            mode: PrivilegeMode::Kernel,
            personality: super::tcb::TaskPersonality::Hydra,
            fs_base: 0,
            segs: Default::default(),
            ldt: None,
            debugregs: [0; 8],
            brk: 0,
            clear_child_tid: 0,
            robust_list: 0,
            tgid: id.0 as u64,
            uid: 0,
            gid: 0,
            euid: 0,
            egid: 0,
            suid: 0,
            sgid: 0,
            caps: crate::task::tcb::Caps::for_euid(0),
            seccomp: Default::default(),
            regs,
            stack: Some(stack),
            user_stack: None,
            user_image: None,
            interp_image: None,
            ticks_run: 0,
            ticks_sys: 0,
            faults: [0; 2],
            timeslice_remaining: self.default_timeslice,
            cspace: alloc::boxed::Box::new(CapabilityTable::new()),
            fds: crate::fs::FdTable::new_default().into_shared(),
            mm: None,
            exe: None,
            cmdline: None,
            service: None,
            preempt_depth: 0,
            nobkl_wait: false,
            syscall_nr: u64::MAX,
            syscall_args: [0; 2],
            pers_call: None,
            ia32: Default::default(), // wave16 GI
            syscall_fpu: 0,
            event_wait: false,
            woken: false,
            wake_ns: 0,
            preempted: false,
            passed_over: 0,
            recent: 0,
            preempted_on: 0,
            wake_pending: false,
            retired: false,
            lx_wait: false,
            fpu: alloc::boxed::Box::new(crate::arch::idt::FpuState::new()),
        };

        self.tasks.push(task);
        id
    }

    /// Spawns an unprivileged Ring 3 User Mode task.
    ///
    /// Allocates both a kernel stack (for TSS RSP0 and hardware SYSCALL)
    /// and a user stack (for userland RSP). Configures user code (0x33) and
    /// user data (0x2b) segment selectors with RPL=3.
    ///
    /// # Arguments
    ///
    /// * `name` - Static string identifier for the user task.
    /// * `entry_fn` - Function pointer representing user code entry.
    /// * `priority` - Initial scheduling priority.
    ///
    /// # Returns
    ///
    /// The unique [`TaskId`] assigned to the new user process.
    pub fn spawn_user(
        &mut self,
        name: &'static str,
        entry_fn: fn(),
        priority: TaskPriority,
    ) -> TaskId {
        let current_cr3 = Cr3::read().0.start_address().as_u64();
        let id = TaskId(self.next_id);
        self.next_id += 1;

        // 1. Allocate dedicated 16 KiB Kernel Stack
        let kernel_stack = alloc::vec![0u8; DEFAULT_STACK_SIZE].into_boxed_slice();

        // 2. Allocate dedicated 16 KiB User Stack
        let user_stack = alloc::vec![0u8; DEFAULT_STACK_SIZE].into_boxed_slice();
        let user_stack_bottom = user_stack.as_ptr() as u64;
        let user_stack_top = (user_stack_bottom + user_stack.len() as u64) & !0xF;
        let initial_user_rsp = user_stack_top.saturating_sub(48);

        // 3. Mark user stack memory as USER_ACCESSIBLE
        let _ = crate::memory::paging::make_user_accessible(
            x86_64::VirtAddr::new(user_stack_bottom),
            user_stack.len(),
        );

        // 4. Mark user entry code page as USER_ACCESSIBLE
        let fn_ptr = entry_fn as *const () as usize as u64;
        let _ = crate::memory::paging::make_user_accessible(
            x86_64::VirtAddr::new(fn_ptr),
            4096,
        );

        let mut regs = TaskRegisters::empty();
        regs.rip = fn_ptr;
        regs.rsp = initial_user_rsp;
        regs.cs = crate::arch::gdt::USER_CS as u64;  // 64-bit user code (0x33, RPL 3)
        regs.ss = crate::arch::gdt::USER_DS as u64;  // User data (0x2b, RPL 3)
        regs.rflags = 0x202; // IF=1: Interrupts enabled
        regs.cr3 = current_cr3;

        let task = Task {
            id,
            name,
            state: TaskState::Ready,
            priority,
            mode: PrivilegeMode::User,
            personality: super::tcb::TaskPersonality::Hydra,
            fs_base: 0,
            segs: Default::default(),
            ldt: None,
            debugregs: [0; 8],
            brk: 0,
            clear_child_tid: 0,
            robust_list: 0,
            tgid: id.0 as u64,
            uid: 0,
            gid: 0,
            euid: 0,
            egid: 0,
            suid: 0,
            sgid: 0,
            caps: crate::task::tcb::Caps::for_euid(0),
            seccomp: Default::default(),
            regs,
            stack: Some(kernel_stack),
            user_stack: Some(user_stack),
            user_image: None,
            interp_image: None,
            ticks_run: 0,
            ticks_sys: 0,
            faults: [0; 2],
            timeslice_remaining: self.default_timeslice,
            cspace: alloc::boxed::Box::new(CapabilityTable::new()),
            fds: crate::fs::FdTable::new_default().into_shared(),
            mm: None,
            exe: None,
            cmdline: None,
            service: None,
            preempt_depth: 0,
            nobkl_wait: false,
            syscall_nr: u64::MAX,
            syscall_args: [0; 2],
            pers_call: None,
            ia32: Default::default(), // wave16 GI
            syscall_fpu: 0,
            event_wait: false,
            woken: false,
            wake_ns: 0,
            preempted: false,
            passed_over: 0,
            recent: 0,
            preempted_on: 0,
            wake_pending: false,
            retired: false,
            lx_wait: false,
            fpu: alloc::boxed::Box::new(crate::arch::idt::FpuState::new()),
        };

        self.tasks.push(task);
        id
    }

    /// Spawns an unprivileged Ring 3 task from an in-memory ELF64 binary image.
    ///
    /// Parses the ELF64 headers and segments, allocates and maps loadable segments
    /// with `USER_ACCESSIBLE` page table flags, initializes user stack, sets up
    /// Ring 3 execution selectors (`CS = 0x33`, `SS = 0x2b`, `RFLAGS = 0x202`),
    /// and enqueues the task in the scheduler's ready queue.
    ///
    /// # Arguments
    ///
    /// * `name` - Descriptive name identifying the process in task diagnostics.
    /// * `elf_data` - Raw bytes of the ELF64 executable file.
    /// * `priority` - Task scheduling priority.
    ///
    /// # Returns
    ///
    /// Returns the assigned `TaskId` on success, or a static error description
    /// if the binary is malformed or memory allocation failed.
    ///
    /// # Errors
    ///
    /// - Returns an error message if ELF parsing fails or segments cannot be mapped.
    pub fn spawn_elf(
        &mut self,
        name: &'static str,
        elf_data: &[u8],
        priority: TaskPriority,
    ) -> Result<TaskId, &'static str> {
        let current_cr3 = Cr3::read().0.start_address().as_u64();
        let image = super::elf::load_elf(elf_data).map_err(|e| e.as_str())?;

        let id = TaskId(self.next_id);
        self.next_id += 1;

        let mut regs = TaskRegisters::empty();
        regs.rip = image.entry_point;
        regs.rsp = image.initial_user_rsp;
        regs.cs = crate::arch::gdt::USER_CS as u64;  // 64-bit user code (0x33, RPL 3)
        regs.ss = crate::arch::gdt::USER_DS as u64;  // User data (0x2b, RPL 3)
        regs.rflags = 0x202; // IF=1: Interrupts enabled
        regs.cr3 = current_cr3;

        let task = Task {
            id,
            name,
            state: TaskState::Ready,
            priority,
            mode: PrivilegeMode::User,
            personality: super::tcb::TaskPersonality::Hydra,
            fs_base: 0,
            segs: Default::default(),
            ldt: None,
            debugregs: [0; 8],
            brk: 0,
            clear_child_tid: 0,
            robust_list: 0,
            tgid: id.0 as u64,
            uid: 0,
            gid: 0,
            euid: 0,
            egid: 0,
            suid: 0,
            sgid: 0,
            caps: crate::task::tcb::Caps::for_euid(0),
            seccomp: Default::default(),
            regs,
            stack: Some(image.kernel_stack),
            user_stack: Some(image.user_stack),
            user_image: image.allocated_image,
            interp_image: image.interp_image,
            ticks_run: 0,
            ticks_sys: 0,
            faults: [0; 2],
            timeslice_remaining: self.default_timeslice,
            cspace: alloc::boxed::Box::new(CapabilityTable::new()),
            fds: crate::fs::FdTable::new_default().into_shared(),
            mm: None,
            exe: None,
            cmdline: None,
            service: None,
            preempt_depth: 0,
            nobkl_wait: false,
            syscall_nr: u64::MAX,
            syscall_args: [0; 2],
            pers_call: None,
            ia32: Default::default(), // wave16 GI
            syscall_fpu: 0,
            event_wait: false,
            woken: false,
            wake_ns: 0,
            preempted: false,
            passed_over: 0,
            recent: 0,
            preempted_on: 0,
            wake_pending: false,
            retired: false,
            lx_wait: false,
            fpu: alloc::boxed::Box::new(crate::arch::idt::FpuState::new()),
        };

        self.tasks.push(task);
        Ok(id)
    }

    /// Spawns an unprivileged Ring 3 task running a Linux ELF64 binary with the Linux ABI.
    ///
    /// # Arguments
    ///
    /// * `name` - Static string identifier for the Linux task.
    /// * `elf_data` - Raw bytes of the Linux ELF binary.
    /// * `args` - Command line argument strings.
    /// * `priority` - Task scheduling priority.
    /// * `uid` - User ID.
    /// * `gid` - Group ID.
    ///
    /// # Returns
    ///
    /// `Ok(TaskId)` of the spawned task.
    ///
    /// # Errors
    ///
    /// Returns static string error if ELF loading fails.
    pub fn spawn_linux_elf(
        &mut self,
        name: &'static str,
        elf_data: &[u8],
        args: &[&str],
        priority: TaskPriority,
        uid: u32,
        gid: u32,
    ) -> Result<TaskId, &'static str> {
        // Programs for a private address space go through `task::spawn_linux_elf`, which
        // loads them before taking the scheduler lock

        let current_cr3 = Cr3::read().0.start_address().as_u64();
        let image = super::elf::load_linux_elf(elf_data, args).map_err(|e| e.as_str())?;

        let id = TaskId(self.next_id);
        self.next_id += 1;

        let mut regs = TaskRegisters::empty();
        regs.rip = image.entry_point;
        regs.rsp = image.initial_user_rsp;
        regs.cs = crate::arch::gdt::USER_CS as u64;  // 64-bit user code (0x33, RPL 3)
        regs.ss = crate::arch::gdt::USER_DS as u64;  // User data (0x2b, RPL 3)
        regs.rflags = 0x202; // IF=1: Interrupts enabled
        regs.cr3 = current_cr3;

        let task = Task {
            id,
            name,
            state: TaskState::Ready,
            priority,
            mode: PrivilegeMode::User,
            personality: super::tcb::TaskPersonality::Linux,
            fs_base: 0,
            segs: Default::default(),
            ldt: None,
            debugregs: [0; 8],
            brk: image.initial_brk,
            clear_child_tid: 0,
            robust_list: 0,
            tgid: id.0 as u64,
            uid,
            gid,
            euid: uid,
            egid: gid,
            suid: uid,
            sgid: gid,
            caps: crate::task::tcb::Caps::for_euid(uid),
            seccomp: Default::default(),
            regs,
            stack: Some(image.kernel_stack),
            user_stack: Some(image.user_stack),
            user_image: image.allocated_image,
            interp_image: image.interp_image,
            ticks_run: 0,
            ticks_sys: 0,
            faults: [0; 2],
            timeslice_remaining: self.default_timeslice,
            cspace: alloc::boxed::Box::new(CapabilityTable::new()),
            fds: crate::fs::FdTable::new_default().into_shared(),
            mm: None,
            exe: None,
            cmdline: None,
            service: None,
            preempt_depth: 0,
            nobkl_wait: false,
            syscall_nr: u64::MAX,
            syscall_args: [0; 2],
            pers_call: None,
            ia32: Default::default(), // wave16 GI
            syscall_fpu: 0,
            event_wait: false,
            woken: false,
            wake_ns: 0,
            preempted: false,
            passed_over: 0,
            recent: 0,
            preempted_on: 0,
            wake_pending: false,
            retired: false,
            lx_wait: false,
            fpu: alloc::boxed::Box::new(crate::arch::idt::FpuState::new()),
        };

        self.tasks.push(task);
        crate::compat::linux::proc::register_process(id.0, 0, id.0, None);
        Ok(id)
    }

    /// Spawns a Linux process in its own private address space (PIE and high-linked binaries).
    ///
    /// With `root` set, the process runs `chroot`ed into that directory inode: the dynamic
    /// linker is looked up inside it and it becomes the process's root and working directory.
    ///
    /// `image` comes from [`load_linux_image`], which must run before the scheduler lock is
    /// taken.
    ///
    /// # Arguments
    ///
    /// * `name` - Static string identifier for the Linux process.
    /// * `image` - Loaded Linux execution image containing address space.
    /// * `exec_path` - Path string for `/proc/<pid>/exe`.
    /// * `args` - Command-line argument strings.
    /// * `priority` - Task priority.
    /// * `uid` - User ID.
    /// * `gid` - Group ID.
    /// * `root` - Optional chroot directory inode number.
    ///
    /// # Returns
    ///
    /// `Ok(TaskId)` of the spawned process.
    ///
    /// # Errors
    ///
    /// Returns static string error if process setup fails.
    pub fn spawn_linux_process(
        &mut self,
        name: &'static str,
        image: super::exec::LinuxExecImage,
        exec_path: &str,
        args: &[&str],
        priority: TaskPriority,
        uid: u32,
        gid: u32,
        root: Option<u64>,
    ) -> Result<TaskId, &'static str> {
        let id = TaskId(self.next_id);
        self.next_id += 1;

        let mm = alloc::sync::Arc::new(crate::sync::YieldLock::new(image.mm));
        let mut regs = TaskRegisters::empty();
        regs.rip = image.entry;
        regs.rsp = image.rsp;
        regs.rdi = image.rdi;
        // 64-bit user code and user data (0x33/0x2b; wave13 GFW: FreeBSD's 0x43/0x3b)
        let (ucs, uss) = crate::arch::gdt::user_cs_ss(image.pers == super::tcb::TaskPersonality::FreeBsd);
        regs.cs = ucs as u64;
        regs.ss = uss as u64;
        regs.rflags = 0x202;
        regs.cr3 = mm.lock().cr3();

        self.tasks.push(Task {
            id,
            name,
            state: TaskState::Ready,
            priority,
            mode: PrivilegeMode::User,
            personality: image.pers,
            fs_base: 0,
            // wave13 GFW: FreeBSD's data selectors in ds and es (its exec_setregs)
            segs: if image.pers == super::tcb::TaskPersonality::FreeBsd {
                crate::arch::segments::UserSegs { ds: crate::arch::gdt::FBSD_UDATA, es: crate::arch::gdt::FBSD_UDATA, ..Default::default() }
            } else {
                Default::default()
            },
            ldt: None,
            debugregs: [0; 8],
            brk: 0,
            clear_child_tid: 0,
            robust_list: 0,
            tgid: id.0 as u64,
            uid,
            gid,
            euid: uid,
            egid: gid,
            suid: uid,
            sgid: gid,
            caps: crate::task::tcb::Caps::for_euid(uid),
            seccomp: Default::default(),
            regs,
            stack: Some(alloc::vec![0u8; DEFAULT_STACK_SIZE].into_boxed_slice()),
            user_stack: None,
            user_image: None,
            interp_image: None,
            ticks_run: 0,
            ticks_sys: 0,
            faults: [0; 2],
            timeslice_remaining: self.default_timeslice,
            cspace: alloc::boxed::Box::new(CapabilityTable::new()),
            fds: {
                let mut fds = crate::fs::FdTable::new_default();
                if let Some(r) = root {
                    fds.root_ino = r;
                    fds.cwd_ino = r;
                }
                fds.into_shared()
            },
            mm: Some(mm),
            exe: Some(alloc::sync::Arc::from(exec_path)),
            cmdline: Some(Task::join_cmdline(args.iter().map(|a| a.as_bytes()))),
            service: None,
            preempt_depth: 0,
            nobkl_wait: false,
            syscall_nr: u64::MAX,
            syscall_args: [0; 2],
            pers_call: None,
            ia32: Default::default(), // wave16 GI
            syscall_fpu: 0,
            event_wait: false,
            woken: false,
            wake_ns: 0,
            preempted: false,
            passed_over: 0,
            recent: 0,
            preempted_on: 0,
            wake_pending: false,
            retired: false,
            lx_wait: false,
            fpu: alloc::boxed::Box::new(crate::arch::idt::FpuState::new()),
        });
        crate::compat::linux::proc::register_process(id.0, 0, id.0, None);
        Ok(id)
    }

    /// Clones the calling task into a new thread or child process for the Linux ABI
    /// (`clone`, `fork`, `vfork`). Without `CLONE_VM` the child gets a copy-on-write copy of
    /// the address space; without `CLONE_THREAD` it becomes a new process.
    ///
    /// `args` are the `clone` arguments (flags, stack, parent_tid, child_tid, tls); the rest
    /// of the child's registers come from `frame`.
    pub fn spawn_clone(
        &mut self,
        frame: &crate::arch::syscall::SyscallFrame,
        args: [u64; 5],
    ) -> Result<TaskId, &'static str> {
        self.spawn_clone_prepared(frame, args, &mut None)
    }

    /// [`Scheduler::spawn_clone`] with the child's descriptor table and address space made
    /// beforehand ([`clone_prepare`], outside the scheduler's lock: w18-d review 1, H2).
    pub fn spawn_clone_prepared(
        &mut self,
        frame: &crate::arch::syscall::SyscallFrame,
        args: [u64; 5],
        prep: &mut Option<ClonePrep>,
    ) -> Result<TaskId, &'static str> {
        use crate::compat::linux::types::{CLONE_CHILD_CLEARTID, CLONE_CHILD_SETTID, CLONE_FILES, CLONE_PARENT_SETTID, CLONE_SETTLS, CLONE_THREAD};
        const CLONE_VM: u64 = 0x100;
        let [flags, child_stack, ptid, ctid, newtls] = args;

        if !self.initialized || self.cur[crate::arch::percpu::cpu()] >= self.tasks.len() {
            return Err("Scheduler not initialized");
        }

        let curr_idx = self.cur[crate::arch::percpu::cpu()];
        let parent = &self.tasks[curr_idx];
        // Retired during the call (another thread's exit_group): no new thread may join a
        // process being torn down, it would run with none of its state (Linux fails such a
        // clone too; the caller never returns to user mode)
        if parent.retired {
            return Err("caller exiting");
        }
        let parent_cr3 = parent.regs.cr3;
        let parent_fs_base = parent.fs_base;
        let parent_tgid = parent.tgid;
        let parent_brk = parent.brk;
        let parent_name = parent.name;
        let parent_priority = parent.priority;
        // fork and threads keep the personality (wave 5: FreeBSD tasks fork as FreeBSD)
        let parent_pers = parent.personality;
        // Threads share the descriptor table; a new process gets a copy
        // (taken only past the checks that can fail: on a failure the caller drops what it
        // prepared after the scheduler's lock, review 2, L-C)
        let prep = prep.take();
        let prepared = prep.is_some();
        let (prep_fds, prep_mm) = match prep {
            Some(p) => (Some(p.fds), Some((p.mm, p.cr3))),
            None => (None, None),
        };
        let parent_fds = match prep_fds {
            Some(f) => f,
            None if flags & CLONE_FILES != 0 => parent.fds.clone(),
            None => parent.fds.lock().fork_copy().into_shared(),
        };
        let parent_tid = parent.id.0;
        let parent_uid = parent.uid;
        let parent_gid = parent.gid;
        let parent_euid = parent.euid;
        let parent_egid = parent.egid;
        let parent_suid = parent.suid;
        let parent_sgid = parent.sgid;
        let parent_caps = parent.caps;
        let parent_seccomp = parent.seccomp.clone();
        let parent_exe = parent.exe.clone();
        let parent_cmdline = parent.cmdline.clone();
        let (parent_mm, parent_cr3) = match prep_mm {
            Some((mm, cr3)) => (mm, cr3.unwrap_or(parent_cr3)),
            None => {
                let mm = if flags & CLONE_VM != 0 {
                    parent.mm.clone()
                } else {
                    match parent.mm.as_ref() {
                        Some(mm) => Some(alloc::sync::Arc::new(crate::sync::YieldLock::new(mm.lock().fork()?))),
                        None => parent.mm.clone(),
                    }
                };
                let cr3 = mm.as_ref().map_or(parent_cr3, |m| m.lock().cr3());
                (mm, cr3)
            }
        };

        let child_id = TaskId(self.next_id);
        self.next_id += 1;

        let mut regs = TaskRegisters::empty();
        regs.rip = frame.rip;
        regs.rsp = if child_stack != 0 { child_stack } else { frame.rsp };
        regs.rflags = frame.rflags;
        regs.rax = 0; // Return value in child thread is 0
        regs.rdi = frame.rdi;
        regs.rsi = frame.rsi;
        regs.rdx = frame.rdx;
        regs.rcx = frame.rip;
        regs.r8 = frame.r8;
        regs.r9 = frame.r9;
        regs.r10 = frame.r10;
        regs.r11 = frame.rflags;
        regs.rbx = frame.rbx;
        regs.rbp = frame.rbp;
        regs.r12 = frame.r12;
        regs.r13 = frame.r13;
        regs.r14 = frame.r14;
        regs.r15 = frame.r15;
        // 64-bit user code and user data (0x33/0x2b; wave13 GFW: FreeBSD's 0x43/0x3b)
        let (ucs, uss) = crate::arch::gdt::user_cs_ss(parent_pers == super::tcb::TaskPersonality::FreeBsd);
        regs.cs = ucs as u64;
        regs.ss = uss as u64;
        regs.cr3 = parent_cr3;

        // The parent's live FS base is in the MSR, not yet saved in its task
        let _ = parent_fs_base;
        let child_fs_base = if flags & CLONE_SETTLS != 0 {
            newtls
        } else {
            unsafe { crate::arch::syscall::rdmsr(0xC000_0100) }
        };
        // Segment state: the parent's live selectors and GS base, its TLS descriptors
        // (CLONE_SETTLS sets the FS base, so fs becomes null); the LDT is shared with an
        // address space, and a forked process gets the same (immutable) table
        let mut child_segs = self.tasks[curr_idx].segs;
        crate::arch::segments::save(&mut child_segs);
        if flags & CLONE_SETTLS != 0 {
            child_segs.fs = 0;
            child_segs.tls_base = newtls; // wave13 GFW (FreeBSD's thr_new tls_base)
        }
        // wave15 GN begin: a macOS thread from bsdthread_create starts at libpthread's
        // thread_start with XNU's registers (rsi = its own port) and its TSD in %gs, none of
        // its creator's registers
        if parent_pers == super::tcb::TaskPersonality::MacOs {
            if let Some((s, port)) = crate::personality::mac_thread::take_start(parent_tid, child_id.0 as u64) {
                regs.rip = s.rip;
                regs.rsp = s.rsp;
                regs.rdi = s.rdi;
                regs.rsi = port;
                regs.rdx = s.rdx;
                regs.rcx = s.rcx;
                regs.r8 = s.r8;
                regs.r9 = s.r9;
                regs.r10 = 0;
                regs.r11 = 0;
                regs.rax = 0;
                regs.rbp = 0;
                if s.gs != 0 {
                    // (the child's saved state only: the CPU's MSR is still the creator's)
                    child_segs.gs = 0;
                    child_segs.gs_base = s.gs;
                }
                // Its port in its TSD before it runs (XNU's copyout; the creator's address
                // space is the current one, as for CLONE_PARENT_SETTID below)
                if s.port_slot != 0 && crate::memory::vm::prefault_current(s.port_slot, 8, true) {
                    unsafe { core::ptr::write_unaligned(s.port_slot as *mut u64, port) };
                }
            }
            if flags & CLONE_THREAD == 0 {
                // fork/vfork: the child keeps libpthread's registration, copied before it can
                // run (and exec, or create a thread)
                crate::personality::mac_thread::on_fork(parent_tgid, child_id.0 as u64);
            }
        }
        // wave15 GN end
        // wave16 GI begin: a 32-bit program's child resumes in 32-bit code after its
        // `int $0x80` with the registers the program had there (the frame holds the 64-bit
        // call's widened arguments), and a CLONE_SETTLS descriptor in its TLS entries
        let parent_ia32 = self.tasks[curr_idx].ia32;
        let child_ia32 = crate::task::tcb::Ia32State {
            on: parent_ia32.on,
            // (fork copies the scratch area with the address space; a thread maps its own)
            scratch: if flags & CLONE_VM != 0 { 0 } else { parent_ia32.scratch },
            ..Default::default()
        };
        if parent_ia32.on {
            regs.cs = crate::arch::gdt::USER32_CS as u64;
            regs.ss = crate::arch::gdt::USER_DS as u64;
            [regs.rbx, regs.rcx, regs.rdx, regs.rsi, regs.rdi, regs.rbp] = parent_ia32.regs;
            regs.rip &= 0xFFFF_FFFF;
            regs.rsp &= 0xFFFF_FFFF;
            [regs.r8, regs.r9, regs.r10, regs.r11, regs.r12, regs.r13, regs.r14, regs.r15] = [0; 8];
            if let Some((idx, desc)) = parent_ia32.clone_tls {
                let i = idx as usize;
                if (crate::arch::gdt::TLS_ENTRY_MIN..crate::arch::gdt::TLS_ENTRY_MIN + crate::arch::gdt::TLS_ENTRIES).contains(&i) {
                    child_segs.tls[i - crate::arch::gdt::TLS_ENTRY_MIN] = desc;
                }
            }
        }
        // wave16 GI end
        let child_ldt = self.tasks[curr_idx].ldt.as_ref().and_then(|h| {
            if flags & CLONE_VM != 0 {
                Some(h.clone())
            } else {
                let cur = x86_64::instructions::interrupts::without_interrupts(|| h.lock().clone());
                cur.map(|l| alloc::sync::Arc::new(spin::Mutex::new(Some(l))))
            }
        });

        let child_tgid = if flags & CLONE_THREAD != 0 { parent_tgid } else { child_id.0 as u64 };

        let clear_child_tid = if flags & CLONE_CHILD_CLEARTID != 0 { ctid } else { 0 };

        // wave16 GS: CLONE_PARENT_SETTID and CLONE_CHILD_SETTID are written once the child
        // has its numbers in its PID namespaces (below, before it can run)
        let child_mm_ref = parent_mm.clone();

        let kernel_stack = alloc::vec![0u8; DEFAULT_STACK_SIZE].into_boxed_slice();

        // The child resumes with the parent's user FPU state as saved at syscall entry
        let syscall_fpu = crate::arch::syscall::SYSCALL_FPU.load(core::sync::atomic::Ordering::Acquire);
        let child_fpu = if syscall_fpu.is_null() {
            crate::arch::idt::FpuState::new()
        } else {
            unsafe { (*syscall_fpu).clone() }
        };

        // w18-d (H2): a prepared clone's writes to the parent's address space come after
        // the scheduler's lock; the child waits for them
        let deferred_settid = prepared && ((flags & CLONE_PARENT_SETTID != 0 && ptid != 0) || (flags & CLONE_CHILD_SETTID != 0 && ctid != 0 && flags & CLONE_VM != 0));
        let task = Task {
            id: child_id,
            name: parent_name,
            state: if deferred_settid { TaskState::Blocked } else { TaskState::Ready },
            priority: parent_priority,
            mode: PrivilegeMode::User,
            personality: parent_pers,
            fs_base: child_fs_base,
            segs: child_segs,
            ldt: child_ldt,
            debugregs: [0; 8],
            brk: parent_brk,
            clear_child_tid,
            robust_list: 0,
            tgid: child_tgid,
            uid: parent_uid,
            gid: parent_gid,
            euid: parent_euid,
            egid: parent_egid,
            suid: parent_suid,
            sgid: parent_sgid,
            caps: parent_caps,
            seccomp: parent_seccomp,
            regs,
            stack: Some(kernel_stack),
            user_stack: None,
            user_image: None,
            interp_image: None,
            ticks_run: 0,
            ticks_sys: 0,
            faults: [0; 2],
            timeslice_remaining: self.default_timeslice,
            cspace: alloc::boxed::Box::new(CapabilityTable::new()),
            fds: parent_fds,
            mm: parent_mm,
            exe: parent_exe,
            cmdline: parent_cmdline,
            service: None,
            preempt_depth: 0,
            nobkl_wait: false,
            syscall_nr: u64::MAX,
            syscall_args: [0; 2],
            pers_call: None,
            ia32: child_ia32, // wave16 GI
            syscall_fpu: 0,
            event_wait: false,
            woken: false,
            wake_ns: 0,
            preempted: false,
            passed_over: 0,
            recent: 0,
            preempted_on: 0,
            wake_pending: false,
            retired: false,
            lx_wait: false,
            fpu: alloc::boxed::Box::new(child_fpu),
        };

        self.tasks.push(task);
        if child_tgid == parent_tgid {
            crate::compat::linux::proc::register_thread(child_tgid, child_id.0, parent_tid);
        } else {
            // CLONE_PARENT: the child is our sibling (set before it can run and exit)
            const CLONE_PARENT: u64 = 0x8000;
            let ppid = if flags & CLONE_PARENT != 0 { crate::compat::linux::proc::parent_of(parent_tgid) } else { parent_tgid };
            crate::compat::linux::proc::register_process(child_tgid, ppid, child_id.0, Some(parent_tgid));
        }
        // wave16 GS begin: its numbers in the PID namespaces it is in, then the tid words
        // (the creator's view where the creator reads it, the child's own in the child's)
        let (seen_by_creator, own) = crate::compat::linux::ns::on_spawn(child_id.0, child_tgid, parent_tgid, flags);
        crate::compat::linux::ns::inherit_thread_net(parent_tid, child_id.0, child_tgid, flags); // w26-k
        crate::compat::linux::ns::inherit_thread_fs(parent_tid, child_id.0, child_tgid, flags); // w27-c
        if deferred_settid {
            let p = (flags & CLONE_PARENT_SETTID != 0 && ptid != 0).then_some((ptid, seen_by_creator as i32));
            let c = (flags & CLONE_CHILD_SETTID != 0 && ctid != 0 && flags & CLONE_VM != 0).then_some((ctid, own as i32));
            self.settid_jobs.push((parent_tid, child_id, p, c));
        } else if flags & CLONE_PARENT_SETTID != 0 && ptid != 0 && crate::memory::vm::prefault_current(ptid, 4, true) {
            unsafe { *(ptid as *mut i32) = seen_by_creator as i32 };
        }
        if flags & CLONE_CHILD_SETTID != 0 && ctid != 0 {
            if flags & CLONE_VM != 0 {
                if deferred_settid {
                    // (by `finish_clone`)
                } else if crate::memory::vm::prefault_current(ctid, 4, true) {
                    unsafe { *(ctid as *mut i32) = own as i32 };
                }
            } else if let Some(mm) = child_mm_ref.as_ref() {
                let _ = mm.lock().write_bytes(ctid, &(own as i32).to_le_bytes());
            }
        }
        // wave16 GS end
        Ok(child_id)
    }

    /// Gives up the rest of the current timeslice and switches to the next ready task
    /// (voluntary yield, `sched_yield`, blocking and sleeping).
    ///
    /// # Arguments
    ///
    /// * `ctx` - CPU interrupt frame registers.
    pub fn schedule_now(&mut self, ctx: &mut ExceptionContext) {
        if self.initialized && self.cur[crate::arch::percpu::cpu()] < self.tasks.len() {
            self.tasks[self.cur[crate::arch::percpu::cpu()]].timeslice_remaining = 0;
        }
        self.schedule(ctx);
    }

    /// Invoked on every IRQ 0 timer interrupt (100 Hz) to perform timeslice accounting and context switching.
    ///
    /// # Arguments
    ///
    /// * `ctx` - CPU interrupt frame registers.
    pub fn schedule(&mut self, ctx: &mut ExceptionContext) {
        if !self.initialized || self.tasks.is_empty() {
            return;
        }

        let current_ticks = crate::arch::pit::ticks();

        // 1. Apply wait-queue wakeups, and wake sleeping tasks whose timer target has expired
        self.apply_wakes();
        for task in self.tasks.iter_mut() {
            if let TaskState::Sleeping { wake_tick } = task.state {
                if current_ticks >= wake_tick {
                    task.state = TaskState::Ready;
                    task.event_wait = false;
                }
            }
        }

        // 1b. A driver call whose server died or missed its deadline ends: the caller
        // resumes and finds no reply
        // Any entry, not only the top one (calls to different servers are on the stack at
        // once with several CPUs); one whose server waits in a nested call above it ends
        // only after that call (its server is busy on its behalf)
        // w18-d: a call that has lasted 30 s (a disk request takes at most about a second)
        // dumps the tasks once, while the waits that keep it going are still there
        if let Some(h) = self.handoffs.iter().flatten().find(|h| !h.quiet && h.deadline > 3000 && current_ticks + 9000 >= h.deadline && current_ticks + 8990 < h.deadline) {
            static SLOW_DUMPED: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);
            if SLOW_DUMPED.swap(h.deadline, core::sync::atomic::Ordering::Relaxed) != h.deadline {
                crate::console::serial_write(&alloc::format!("[handoff] slow call: server {} caller {}, the tasks:\n", h.server, h.caller));
                self.dump_tasks();
            }
        }
        loop {
            let expired = (0..self.handoffs.len()).rev().find(|&i| {
                let Some(h) = self.handoffs[i] else { return false };
                let server_alive = self.tasks.iter().any(|t| t.id.0 == h.server && t.state != TaskState::Dead);
                if !server_alive {
                    return true;
                }
                current_ticks >= h.deadline && !self.handoffs[i + 1..].iter().flatten().any(|n| n.caller == h.server)
            });
            let Some(i) = expired else { break };
            let h = self.handoffs[i].unwrap();
            // A driver call that ran out of time (QEMU's `nmi` monitor command dumps the
            // tasks when more is needed). wave11 GG: a server that exited is no timeout
            // (a driver that found no device ends while the supervisor waits for it; the
            // supervisor reports it): its caller resumes without a word
            let server_alive = self.tasks.iter().any(|t| t.id.0 == h.server && t.state != TaskState::Dead);
            if server_alive && !h.quiet {
                // wave15 GR: not a poll's end
                crate::console::serial_write(&alloc::format!(
                    "[handoff] expired: server {} caller {} (cpu {})
",
                    h.server,
                    h.caller,
                    crate::arch::percpu::cpu()
                ));
            }
            for j in i..self.handoffs.len() - 1 {
                self.handoffs[j] = self.handoffs[j + 1];
            }
            let last = self.handoffs.len() - 1;
            self.handoffs[last] = None;
            self.note_handoffs();
            self.resume_caller(h.caller);
        }
        let handoff_server = self.handoff_top().map(|h| h.server);

        let mut curr_idx = self.cur[crate::arch::percpu::cpu()];
        let server_ready = self.handoff_server_ready();
        let curr_task = &mut self.tasks[curr_idx];

        // 2. Check if current task still has timeslice and is eligible to continue. A task
        // woken by an event (input, a socket, a futex; not a timed sleep, which polling
        // loops use) preempts it: interactive work waits at most one tick instead of a
        // full timeslice per busy task ahead of it.
        // During a driver call: its server keeps running, and so does a Linux program in user
        // mode unless the server is ready (it runs first, here)
        let may_continue = handoff_server.map_or(true, |s| {
            s == curr_task.id.0 || (ctx.cs & 3 == 3 && curr_task.personality.is_posix() && !server_ready)
        })
            && self.resume_first.is_none();
        if curr_task.state == TaskState::Running && curr_task.timeslice_remaining > 1 && may_continue {
            curr_task.timeslice_remaining -= 1;
            if handoff_server.is_some() {
                return; // the server of a driver call runs undisturbed until it replies
            }
            // Also preempted: the idle task by any ready work, and any task by ready work of
            // higher priority (a timed sleep that ended, such as the timer daemons'); equal
            // priority tasks woken from timed sleeps still wait for the slice to end
            // (wave11 GD: a woken task of the same priority only when it used clearly less
            // CPU lately: interactive threads preempt busy ones, not the other way round)
            let current = (self.tasks[curr_idx].priority, self.tasks[curr_idx].recent);
            let woken_waiting = self.tasks.iter().any(|t| {
                t.state == TaskState::Ready
                    && t.priority > TaskPriority::Idle
                    && (t.priority > current.0 || (t.woken && (current.0 == TaskPriority::Idle || woken_preempts((t.priority, t.recent), current))))
            });
            if !woken_waiting {
                return;
            }
            // Preempted mid-slice: it resumes right after the woken work
            self.tasks[curr_idx].preempted = true;
            self.tasks[curr_idx].preempted_on = (crate::arch::percpu::cpu() as u8).saturating_add(1); // wave11 GD
        }
        let curr_task = &mut self.tasks[curr_idx];

        // 3. Current task's timeslice expired or it is not Running (e.g. Blocked, Sleeping, Dead)
        let current_cr3 = Cr3::read().0.start_address().as_u64();
        // A task without an address space of its own keeps the kernel's tables
        let saved_cr3 = if curr_task.mm.is_none() && self.kernel_cr3 != 0 { self.kernel_cr3 } else { current_cr3 };
        curr_task.regs.save_from_context(ctx, saved_cr3);
        // Kernel stacks have no guard page: the lowest 64 bytes (zeroed at creation) written
        // means the stack came within reach of overflowing into the heap
        if let Some(st) = curr_task.stack.as_ref() {
            static STACK_WARNED: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);
            let low = unsafe { core::ptr::read_volatile(st.as_ptr() as *const [u64; 8]) };
            if low.iter().any(|&w| w != 0) && !STACK_WARNED.swap(true, core::sync::atomic::Ordering::Relaxed) {
                let mut b = crate::console::FixedBuf::new();
                let _ = core::fmt::Write::write_fmt(&mut b, format_args!("[sched] kernel stack of task {} nearly overflowed
", curr_task.id.0));
                crate::console::serial_write(b.as_str());
            }
        }
        curr_task.fs_base = unsafe { crate::arch::syscall::rdmsr(0xC000_0100) };
        if curr_task.mode == PrivilegeMode::User {
            crate::arch::segments::save(&mut curr_task.segs);
        }
        if curr_task.state == TaskState::Running {
            curr_task.state = TaskState::Ready;
        }

        // 3b. Release address spaces of tasks that died earlier (never the current task,
        // whose page tables are still loaded), then move the dead tasks themselves out of
        // the table (their kernel stacks are freed by `reap_dead_tasks`). Parking never
        // allocates or frees: this runs in the timer interrupt.
        let me = crate::arch::percpu::cpu();
        let mut idx = self.tasks.len();
        while idx > 0 {
            idx -= 1;
            // Not a task some CPU still runs, nor an address space another CPU has loaded
            if idx == curr_idx || self.running_anywhere(idx) || self.tasks[idx].state != TaskState::Dead {
                continue;
            }
            // Nor one whose kernel stack another CPU is still leaving (arch::percpu)
            if crate::arch::percpu::leaving_elsewhere(self.tasks[idx].id.0) {
                continue;
            }
            if self.tasks[idx].mm.is_some() && self.loaded_elsewhere(self.tasks[idx].regs.cr3, me) {
                continue;
            }
            if let Some(mm) = self.tasks[idx].mm.take() {
                if let Err(mm) = crate::memory::vm::retire_mm(mm) {
                    self.tasks[idx].mm = Some(mm);
                    continue;
                }
            }
            let mut parked = match PARKED_TASKS.try_lock() {
                Some(p) => p,
                None => break,
            };
            let slot = match parked.iter_mut().find(|s| s.is_none()) {
                Some(s) => s,
                None => break,
            };
            let last = self.tasks.len() - 1;
            *slot = Some(self.tasks.swap_remove(idx));
            if curr_idx == last {
                curr_idx = idx; // the current task moved into the freed position
            }
            // So did another CPU's
            for c in self.cur.iter_mut() {
                if *c == last {
                    *c = idx;
                }
            }
        }
        self.cur[crate::arch::percpu::cpu()] = curr_idx;

        // 4. Select the next Ready task in round-robin fashion
        let num_tasks = self.tasks.len();
        let mut next_idx = None;

        // The caller of a driver call that just ended runs first
        if let Some(caller) = self.resume_first.take() {
            next_idx = (0..num_tasks).find(|&i| self.tasks[i].id.0 == caller && self.can_run(i, me));
        }
        // During a driver call its server runs first; otherwise tasks in user mode (they hold
        // no kernel locks; kernel-mode ones wait, see `can_run`), or the idle task
        if let (Some(server), None) = (handoff_server, next_idx) {
            next_idx = (0..num_tasks).find(|&i| self.tasks[i].id.0 == server && self.can_run(i, me));
        }

        // First pass: high-priority service tasks (the network task) run as soon as they
        // are ready; then non-idle Ready tasks in round-robin order
        // (wave11 GD: the highest priority first: input and display before other services)
        // (the current task last, as in round-robin order: a yield lets others of its
        // priority go first, never a lower priority)
        if next_idx.is_none() {
            let mut best: Option<usize> = None;
            for offset in 1..=num_tasks {
                let idx = (curr_idx + offset) % num_tasks;
                if self.can_run(idx, me)
                    && self.tasks[idx].priority >= TaskPriority::High
                    && best.is_none_or(|b| self.tasks[idx].priority > self.tasks[b].priority)
                {
                    best = Some(idx);
                }
            }
            next_idx = best;
        }
        // A ready task passed over too often runs now (the longest-waiting one), so the
        // tiers below cannot starve it
        if next_idx.is_none() && handoff_server.is_none() {
            next_idx = (0..num_tasks)
                .filter(|&i| {
                    let t = &self.tasks[i];
                    self.can_run(i, me) && t.priority > TaskPriority::Idle && t.passed_over >= STARVATION_LIMIT
                })
                .max_by_key(|&i| self.tasks[i].passed_over);
        }
        // (event-woken tasks first, then tasks they preempted, then the rest; wave11 GD:
        // within a tier the higher priority, then the least CPU used lately, then
        // round-robin order)
        for tier in 0..3 {
            if next_idx.is_some() {
                break;
            }
            let mut best: Option<usize> = None;
            for offset in 1..=num_tasks {
                let idx = (curr_idx + offset) % num_tasks;
                let t = &self.tasks[idx];
                let eligible = match tier {
                    0 => t.woken,
                    1 => t.preempted,
                    _ => true,
                } && (t.preempted_on == 0 || t.preempted_on as usize == me + 1 || t.passed_over >= PREEMPTED_WAIT);
                // (the current task comes last in the order; it is taken only if nothing
                // else is eligible in the tier: a yield lets the others go first)
                if self.can_run(idx, me)
                    && t.priority > TaskPriority::Idle
                    && eligible
                    && (best.is_none() || (idx != curr_idx && runs_before((t.priority, t.recent), (self.tasks[best.unwrap()].priority, self.tasks[best.unwrap()].recent))))
                {
                    best = Some(idx);
                }
            }
            next_idx = best;
        }

        // Second pass: If no standard task is ready, allow Idle task (priority 0); also
        // during a driver call (`can_run` keeps out what must not run then), so the current
        // task does not simply go on below
        // (wave11 GD: a task preempted on another CPU only when nothing else can run here)
        if next_idx.is_none() {
            next_idx = (1..=num_tasks).map(|o| (curr_idx + o) % num_tasks).find(|&idx| {
                let t = &self.tasks[idx];
                self.can_run(idx, me) && (t.preempted_on == 0 || t.preempted_on as usize == me + 1 || t.passed_over >= PREEMPTED_WAIT)
            });
        }
        if next_idx.is_none() {
            for offset in 1..=num_tasks {
                let idx = (curr_idx + offset) % num_tasks;
                if self.can_run(idx, me) {
                    next_idx = Some(idx);
                    break;
                }
            }
        }

        // Nothing else may run (during another task's driver call kernel-mode tasks wait,
        // this CPU's idle task too): the current task goes on, unless it died; a dead one
        // would return to user mode in a process being torn down (an exit_group retires the
        // other threads while they run), so the idle task runs instead, which only halts
        let next_idx = match next_idx {
            Some(i) => i,
            None if self.tasks[curr_idx].state == TaskState::Dead => {
                let idle = self.idle_of[me].and_then(|id| (0..num_tasks).find(|&i| self.tasks[i].id == id));
                match idle {
                    Some(i) if self.tasks[i].state == TaskState::Ready => i,
                    _ => curr_idx,
                }
            }
            None => curr_idx,
        };
        for (i, t) in self.tasks.iter_mut().enumerate() {
            if i != next_idx && t.state == TaskState::Ready && t.priority > TaskPriority::Idle {
                t.passed_over = t.passed_over.saturating_add(1);
            }
        }
        crate::compat::linux::prof::switched_in(self.tasks[next_idx].id.0);
        // A wakeup kick this CPU's system call deferred: needed only if other woken work
        // remains besides the task picked here
        if crate::arch::smp::kick_pending() {
            let others = self.others_ready(next_idx);
            crate::arch::smp::switch_kick(others.is_some(), others.unwrap_or(0));
        }
        self.tasks[next_idx].woken = false;
        self.tasks[next_idx].preempted = false;
        self.tasks[next_idx].preempted_on = 0;
        self.tasks[next_idx].passed_over = 0;
        if next_idx == curr_idx {
            // (nothing else can run, not even the idle task: a dead current task stays dead,
            // its resources are gone; it only runs on to its next yield)
            if self.tasks[curr_idx].state != TaskState::Dead {
                self.tasks[curr_idx].state = TaskState::Running;
            }
            self.tasks[curr_idx].lx_wait = false; // w19-a (review 1, M1): it runs on
            self.tasks[curr_idx].timeslice_remaining = self.default_timeslice;
            return;
        }
        let slice = self.default_timeslice;
        self.switch_to(curr_idx, next_idx, ctx, current_cr3, slice);
    }

    /// Switches the CPU from task `curr_idx` (its registers already saved) to `next_idx`,
    /// which gets `timeslice` ticks: the per-task markers, the FPU state, the kernel stack,
    /// the segment state and the trap frame, then the address space. Used by [`Self::schedule`]
    /// and by the direct switch ([`Self::direct_switch`]); `current_cr3` is the page table
    /// root loaded now. Its only CR3 write is step 6 (Group 8's PCID helper goes there).
    fn switch_to(&mut self, curr_idx: usize, next_idx: usize, ctx: &mut ExceptionContext, current_cr3: u64, timeslice: u32) {
        crate::compat::linux::perf::switched(self.tasks[curr_idx].tgid);
        // CPU time is charged at timer ticks only (to the task and mode each one
        // interrupts), as Linux samples it. Charging the time since the last tick here too
        // put every tick that a switch crossed first in system time (the switch runs in the
        // kernel): with frequent switches nearly all user time showed as system time
        self.cur[crate::arch::percpu::cpu()] = next_idx;
        CURRENT_IDX.store(next_idx as u64, core::sync::atomic::Ordering::Relaxed);
        // w17-e (review 1, L2): an urgent task held back runs now, by whatever route
        let n = &self.tasks[next_idx];
        if is_urgent(n.priority, n.personality.is_posix()) {
            urgent_switched_in(n.priority as u8);
        }
        // Whether the task left can be resumed by a CPU without the kernel lock, and that
        // this CPU is on its stack until the trap epilogue (arch::percpu::leaving_elsewhere)
        self.tasks[curr_idx].nobkl_wait = BLOCK_NOBKL.swap(0, core::sync::atomic::Ordering::Relaxed) != 0;
        // (only the first switch of a trap: its frame stays on that task's stack)
        if crate::arch::percpu::leaving_of(crate::arch::percpu::cpu()) == 0 {
            crate::arch::percpu::set_leaving(self.tasks[curr_idx].id.0);
        }
        super::CURRENT_RETIRED[crate::arch::percpu::cpu()].store(self.tasks[next_idx].retired, core::sync::atomic::Ordering::Release);
        self.tasks[next_idx].lx_wait = false; // w19-a: (it runs: no longer in its wait)
        super::CURRENT_TID.store(self.tasks[next_idx].id.0, core::sync::atomic::Ordering::Release);
        // The system call table of the task's personality (null for Linux and native tasks)
        crate::personality::CURRENT_TABLE.store(crate::personality::table_for(self.tasks[next_idx].personality), core::sync::atomic::Ordering::Relaxed);

        // 4a. The preemption-point marker belongs to the task, not the CPU
        self.tasks[curr_idx].preempt_depth =
            super::PREEMPT_POINTS.swap(self.tasks[next_idx].preempt_depth, core::sync::atomic::Ordering::SeqCst);
        // w30-n: the page faults this CPU took for the task leaving it
        let f = super::take_faults();
        self.tasks[curr_idx].faults[0] += f[0];
        self.tasks[curr_idx].faults[1] += f[1];
        self.tasks[curr_idx].syscall_nr =
            super::CURRENT_SYSCALL.swap(self.tasks[next_idx].syscall_nr, core::sync::atomic::Ordering::Relaxed);
        for k in 0..2 {
            self.tasks[curr_idx].syscall_args[k] =
                super::CURRENT_SYSCALL_ARGS[k].swap(self.tasks[next_idx].syscall_args[k], core::sync::atomic::Ordering::Relaxed);
        }
        // The FPU area of the system call each task is in belongs to the task too: a call
        // that blocked and resumed (on any CPU) must not find another task's (clone gives
        // the child the caller's FPU state from it, ptrace reads it)
        self.tasks[curr_idx].syscall_fpu = crate::arch::syscall::SYSCALL_FPU
            .swap(self.tasks[next_idx].syscall_fpu as *mut crate::arch::idt::FpuState, core::sync::atomic::Ordering::AcqRel)
            as u64;

        // 4b'. Swap x87/SSE state through the trap frame's save area
        let trap_fpu = crate::arch::idt::CURRENT_TRAP_FPU.load(core::sync::atomic::Ordering::Acquire);
        if !trap_fpu.is_null() {
            unsafe {
                self.tasks[curr_idx].fpu.0 = (*trap_fpu).0;
                (*trap_fpu).0 = self.tasks[next_idx].fpu.0;
            }
        }

        let next_task = &mut self.tasks[next_idx];
        next_task.state = TaskState::Running;
        next_task.timeslice_remaining = timeslice;
        crate::arch::smp::set_cur_prio(next_task.priority as u8, next_task.recent); // wave11 GD
        crate::memory::vm::set_current_mm(next_task.mm.as_ref());

        // 4b. Update hardware TSS RSP0 and SYSCALL kernel RSP for the incoming task
        let kernel_top = next_task.kernel_stack_top();
        crate::arch::gdt::set_privilege_stack(x86_64::VirtAddr::new(kernel_top));
        let kernel_bottom = next_task.stack.as_ref().map_or(0, |s| s.as_ptr() as u64);
        super::CURRENT_KSTACK[0].store(kernel_bottom, core::sync::atomic::Ordering::Release);
        super::CURRENT_KSTACK[1].store(kernel_top, core::sync::atomic::Ordering::Release);
        crate::arch::syscall::set_kernel_rsp(kernel_top);

        // 4c. Its segment state: FS base, and for a user task its selectors, GS base,
        // TLS descriptors and LDT
        if next_task.mode == PrivilegeMode::User {
            // wave13 GFW: FreeBSD's selector layout for a FreeBSD task (GDT entry 6, STAR, FSGSBASE)
            crate::arch::segments::set_layout(next_task.personality == super::tcb::TaskPersonality::FreeBsd);
            crate::arch::segments::load(&next_task.segs, next_task.fs_base, next_task.ldt.as_ref());
        } else {
            unsafe {
                crate::arch::syscall::wrmsr(0xC000_0100, next_task.fs_base);
            }
        }
        // 4d. Its hardware breakpoints and watchpoints (debuggers)
        crate::arch::debugregs::switch_to(&next_task.debugregs);

        // 5. Restore registers into the ExceptionContext frame for iretq execution
        next_task.regs.restore_to_context(ctx);
        if ctx.cs & 3 == 3 {
            // Its stack segment may name a descriptor deleted meanwhile: iretq must not fault
            crate::arch::segments::sanitize_frame(&mut ctx.cs, &mut ctx.ss, &mut ctx.rip);
        }

        // 6. Switch address space if the target task has a custom CR3 root
        let me = crate::arch::percpu::cpu();
        // wave11 GG: also when the root in CR3 was torn down and its frame reused
        if next_task.regs.cr3 != 0 && (next_task.regs.cr3 != current_cr3 || crate::arch::pcid::must_reload(next_task.regs.cr3)) {
            self.loaded_cr3[me] = next_task.regs.cr3;
            // Records LOADED_CR3 too; keeps the TLB with PCID (arch::pcid)
            crate::arch::pcid::load_cr3(next_task.regs.cr3);
        }
    }

    // ------------------------------------------------------------------
    // Direct switch (wave 3, step 1 of the Linux server: `crate::lx`)
    // ------------------------------------------------------------------
    //
    // A forwarded Linux system call hands the CPU straight to an idle linux-server worker,
    // and the worker's answer hands it straight back: the caller blocks, the other task
    // becomes ready and the next `yield_now` on this CPU switches to it at once
    // ([`Self::direct_switch`]), without the run-queue pass of [`Self::schedule`], without
    // waking another CPU and without the hand-off's machine-wide stop. Both tasks run under
    // the kernel lock while they set this up, so no other CPU can run either in between.

    /// The direct switch of a forwarded call (from the direct-switch vector, wave 4): in one
    /// step under the scheduler lock, the current task blocks and task `target` (blocked in
    /// the kernel at one of `crate::lx`'s yield points: a worker waiting for a call, or a
    /// caller waiting for its answer) runs on this CPU at once, inheriting the timeslice.
    /// No run-queue pass, no other CPU woken.
    ///
    /// Nothing changes, and `false` comes back, when it cannot be done here: `target` not
    /// blocked, saved in user mode, running or being left on another CPU, needing the
    /// kernel lock this CPU does not hold (it blocked outside the lock-free path), a driver
    /// call in progress, a caller to resume first, or `guard` set (a call was delivered to
    /// the current task meanwhile, so it must not block). The caller then wakes `target`
    /// the ordinary way.
    ///
    /// `hint` is where `target` was last seen in the task table.
    ///
    /// wave6 G20: with [`DIRECT_EVENT`] set in `hint`, `target` may also be parked in an
    /// event wait (blocked or sleeping with `event_wait`: a classic server in
    /// `SYS_SVC_RECV`, `crate::ipc::service`); its event wait ends here.
    pub fn direct_call(&mut self, ctx: &mut ExceptionContext, target: u64, hint: usize, guard: *const core::sync::atomic::AtomicBool) -> bool {
        let me = crate::arch::percpu::cpu();
        if !self.initialized || self.cur[me] >= self.tasks.len() || self.resume_first.is_some() || self.handoff_top().is_some() {
            return false;
        }
        let curr_idx = self.cur[me];
        // wave6 G20 begin: an event-waiting target, when asked for
        let event = hint & DIRECT_EVENT != 0;
        let lx_wait = hint & DIRECT_LXWAIT != 0; // w19-a
        let hint = hint & !(DIRECT_EVENT | DIRECT_LXWAIT);
        // wave6 G20 end
        let Some(next_idx) = self.index_of(target, hint) else { return false };
        let t = &self.tasks[next_idx];
        let parked = t.state == TaskState::Blocked || (event && t.event_wait && matches!(t.state, TaskState::Sleeping { .. })); // wave6 G20
        if next_idx == curr_idx
            || !parked
            || t.regs.cs & 3 != 0
            || (!t.nobkl_wait && !crate::arch::smp::bkl_held())
            || self.running_anywhere(next_idx)
        {
            return false;
        }
        // SAFETY: the guard is a static flag of crate::lx
        if !guard.is_null() && unsafe { (*guard).load(core::sync::atomic::Ordering::SeqCst) } {
            return false;
        }
        // wave6 G20 begin: a current task parked in an event wait (a classic server in
        // `SYS_SVC_RECV` handing the CPU back to its caller) stays in it; one woken meanwhile
        // (ready again) does not switch, so the wake-up is not lost
        let keep = self.tasks[curr_idx].event_wait && matches!(self.tasks[curr_idx].state, TaskState::Blocked | TaskState::Sleeping { .. });
        if self.tasks[curr_idx].state == TaskState::Ready {
            return false;
        }
        // w19-a (review 1, M2): retired meanwhile (by another CPU, while it placed its call):
        // it must not park for the answer, nobody would wake it; it waits the ordinary way,
        // which gives the call up (`crate::lx`'s `wait_for`)
        if lx_wait && self.tasks[curr_idx].retired {
            return false;
        }
        // wave6 G20 end
        // wave11 GR begin: a signal posted while this task ran on its way here (a caller
        // between placing its call and this switch) found it running and only marked it
        // (`wake_pending`): blocking it now would lose that wake-up. A call answered
        // "pending" never wakes its caller, so it slept with the signal pending (the ptrace
        // attach/detach hang: SIGSTOP never stopped a child waiting in a pipe read). The
        // caller then waits the ordinary way, which looks for signals after blocking.
        // (Only a marked task is looked up: the signal's wake-up marks it under this lock
        // before, or finds it blocked after, so the common switch stays one field read.)
        if !keep && self.tasks[curr_idx].wake_pending {
            let t = &self.tasks[curr_idx];
            if crate::compat::linux::proc::signal_pending_for(t.id.0, t.tgid) {
                return false;
            }
        }
        // wave11 GR end
        let was = self.tasks[next_idx].state; // wave6 G20
        self.tasks[next_idx].state = TaskState::Ready;
        if !self.can_run(next_idx, me) {
            self.tasks[next_idx].state = was; // wave6 G20
            return false;
        }
        // wave6 G20 begin: its event wait is over (a later wake-up must not find it marked)
        if event {
            self.tasks[next_idx].event_wait = false;
            self.tasks[next_idx].wake_ns = 0;
        }
        // wave6 G20 end
        // Save the current task, as `schedule` does (step 3); it blocks
        let current_cr3 = Cr3::read().0.start_address().as_u64();
        let kernel_cr3 = self.kernel_cr3;
        let curr_task = &mut self.tasks[curr_idx];
        let saved_cr3 = if curr_task.mm.is_none() && kernel_cr3 != 0 { kernel_cr3 } else { current_cr3 };
        curr_task.regs.save_from_context(ctx, saved_cr3);
        curr_task.fs_base = unsafe { crate::arch::syscall::rdmsr(0xC000_0100) };
        if curr_task.mode == PrivilegeMode::User {
            crate::arch::segments::save(&mut curr_task.segs);
        }
        if !keep {
            curr_task.state = TaskState::Blocked;
            curr_task.lx_wait = lx_wait; // w19-a
        }
        let slice = curr_task.timeslice_remaining.max(1);
        curr_task.timeslice_remaining = 0;
        if crate::arch::smp::kick_pending() {
            let others = self.others_ready(next_idx);
            crate::arch::smp::switch_kick(others.is_some(), others.unwrap_or(0));
        }
        crate::compat::linux::prof::switched_in(self.tasks[next_idx].id.0);
        self.tasks[next_idx].woken = false;
        self.tasks[next_idx].preempted = false;
        self.tasks[next_idx].preempted_on = 0;
        self.tasks[next_idx].passed_over = 0;
        self.switch_to(curr_idx, next_idx, ctx, current_cr3, slice);
        true
    }

    /// The index of task `id` in the table, trying `hint` first.
    fn index_of(&self, id: u64, hint: usize) -> Option<usize> {
        if self.tasks.get(hint).is_some_and(|t| t.id.0 == id) {
            return Some(hint);
        }
        self.tasks.iter().position(|t| t.id.0 == id)
    }

    /// The current task's index in the table (a hint for [`Self::direct_call`]).
    pub fn current_index(&self) -> usize {
        self.cur[crate::arch::percpu::cpu()]
    }

    /// A direct switch from the yield vector (`DIRECT_TO` set at a yield): saves the current
    /// task and switches to task `target`, which inherits the current timeslice. Falls back
    /// to [`Self::schedule_now`] whenever the fast path does not apply (a driver call in
    /// progress, a caller to resume first, the target not ready or running elsewhere).
    ///
    /// # Arguments
    ///
    /// * `ctx` - The yield's trap frame.
    /// * `target` - Task to run next.
    pub fn direct_switch(&mut self, ctx: &mut ExceptionContext, target: u64) {
        if !self.direct_switch_core(ctx, target, false) {
            self.schedule_now(ctx);
        }
    }


    /// The direct switch itself (see [`Self::direct_switch`]); `kernel_only`: only to a
    /// task saved in kernel mode.
    fn direct_switch_core(&mut self, ctx: &mut ExceptionContext, target: u64, kernel_only: bool) -> bool {
        let me = crate::arch::percpu::cpu();
        if !self.initialized || self.cur[me] >= self.tasks.len() || self.resume_first.is_some() || self.handoff_top().is_some() {
            return false;
        }
        let curr_idx = self.cur[me];
        let hint = DIRECT_HINT.load(core::sync::atomic::Ordering::Relaxed) as usize;
        let Some(next_idx) = self.index_of(target, hint) else { return false };
        if next_idx == curr_idx || self.tasks[next_idx].state != TaskState::Ready || self.running_anywhere(next_idx) || !self.can_run(next_idx, me) {
            return false;
        }
        if kernel_only && self.tasks[next_idx].regs.cs & 3 != 0 {
            return false;
        }
        // Save the current task, as `schedule` does (step 3)
        let current_cr3 = Cr3::read().0.start_address().as_u64();
        let kernel_cr3 = self.kernel_cr3;
        let curr_task = &mut self.tasks[curr_idx];
        let saved_cr3 = if curr_task.mm.is_none() && kernel_cr3 != 0 { kernel_cr3 } else { current_cr3 };
        curr_task.regs.save_from_context(ctx, saved_cr3);
        curr_task.fs_base = unsafe { crate::arch::syscall::rdmsr(0xC000_0100) };
        if curr_task.mode == PrivilegeMode::User {
            crate::arch::segments::save(&mut curr_task.segs);
        }
        if curr_task.state == TaskState::Running {
            curr_task.state = TaskState::Ready;
        }
        // The timeslice goes with the call (a caller and a worker handing the CPU back and
        // forth share one slice, and the timer still preempts the pair)
        let slice = curr_task.timeslice_remaining.max(1);
        // A wakeup kick the call deferred: needed only if other woken work remains
        if crate::arch::smp::kick_pending() {
            let others = self.others_ready(next_idx);
            crate::arch::smp::switch_kick(others.is_some(), others.unwrap_or(0));
        }
        crate::compat::linux::prof::switched_in(self.tasks[next_idx].id.0);
        self.tasks[next_idx].woken = false;
        self.tasks[next_idx].preempted = false;
        self.tasks[next_idx].preempted_on = 0;
        self.tasks[next_idx].passed_over = 0;
        self.switch_to(curr_idx, next_idx, ctx, current_cr3, slice);
        true
    }

    /// Ends every thread of process `tgid` (the Linux server's threads when it crashed).
    ///
    /// # Returns
    ///
    /// How many threads were ended.
    pub fn kill_group(&mut self, tgid: u64) -> usize {
        let mut n = 0;
        for idx in 0..self.tasks.len() {
            if self.tasks[idx].tgid == tgid && self.tasks[idx].id.0 > 1 && self.tasks[idx].state != TaskState::Dead && !self.tasks[idx].retired {
                self.retire_task(idx);
                n += 1;
            }
        }
        n
    }

    /// Ends every Linux program (every user-mode task with the Linux personality): the Linux
    /// server crashed, and their descriptors and processes lived in it. Hydra's own programs
    /// (drivers, servers, hydra-shell) and kernel tasks go on.
    ///
    /// # Returns
    ///
    /// How many threads were ended.
    pub fn kill_linux_tasks(&mut self) -> usize {
        let mut n = 0;
        for idx in 0..self.tasks.len() {
            let t = &self.tasks[idx];
            if t.personality.is_posix()
                && t.mode == PrivilegeMode::User
                && t.service.is_none()
                && t.id.0 > 1
                && t.state != TaskState::Dead
                && !t.retired
            {
                self.retire_task(idx);
                n += 1;
            }
        }
        n
    }

    /// Spawns a thread in the calling native (Hydra) process: it shares the address space and
    /// the descriptor table, serves the same endpoint, and starts at `entry` with stack
    /// pointer `stack` and `arg` in `rdi` (`SYS_THREAD_CREATE`: the Linux server's workers).
    ///
    /// # Errors
    ///
    /// A message if the caller is not a native process or the thread cannot be made.
    pub fn spawn_native_thread(&mut self, frame: &crate::arch::syscall::SyscallFrame, entry: u64, stack: u64, arg: u64) -> Result<TaskId, &'static str> {
        use crate::compat::linux::types::{CLONE_FILES, CLONE_THREAD};
        const CLONE_VM: u64 = 0x100;
        const CLONE_FS: u64 = 0x200;
        const CLONE_SIGHAND: u64 = 0x800;
        let me = crate::arch::percpu::cpu();
        if !self.initialized || self.cur[me] >= self.tasks.len() {
            return Err("Scheduler not initialized");
        }
        let cur = &self.tasks[self.cur[me]];
        let service = cur.service;
        if cur.personality != super::tcb::TaskPersonality::Hydra || cur.mm.is_none() {
            return Err("not a native process");
        }
        // SAFETY: SyscallFrame is plain register data (repr(C), no references)
        let mut f: crate::arch::syscall::SyscallFrame = unsafe { core::ptr::read(frame) };
        f.rip = entry;
        f.rdi = arg;
        let id = self.spawn_clone(&f, [CLONE_VM | CLONE_FS | CLONE_FILES | CLONE_SIGHAND | CLONE_THREAD, stack, 0, 0, 0])?;
        self.with_task_mut(id, |t| {
            t.personality = super::tcb::TaskPersonality::Hydra;
            t.service = service;
        });
        Ok(id)
    }

    /// Whether task `idx` may run on CPU `me` now: ready, not another CPU's idle task, and
    /// its address space not loaded on another CPU (one CPU per address space).
    fn can_run(&self, idx: usize, me: usize) -> bool {
        self.can_run_as(idx, me, true)
    }

    /// [`can_run`](Self::can_run); `note` false: without its side effects (the held-back
    /// marks `call_ended` reads), for the task dump.
    fn can_run_as(&self, idx: usize, me: usize, note: bool) -> bool {
        let t = &self.tasks[idx];
        if t.state != TaskState::Ready {
            return false;
        }
        // Another CPU still runs it, or is still on its kernel stack (a switch away from it a
        // moment ago). A task can be ready while its CPU still runs it: it blocked itself and
        // was woken before it yielded. Without the kernel lock (crate::lx's lock-free path)
        // another CPU may see it so
        let online = crate::arch::smp::online().min(crate::arch::smp::MAX_CPUS);
        // (only a task switched away from without the kernel lock can be resumed while its
        // CPU is still leaving it: everyone else resumes under the lock that CPU holds until
        // its trap epilogue is done; the mark is another CPU's cache line, read only then)
        if (0..online).any(|c| c != me && self.cur[c] == idx && self.idle_of[c].is_some())
            || (t.nobkl_wait && crate::arch::percpu::leaving_elsewhere(t.id.0))
        {
            return false;
        }
        // w26-p begin: a sleep (arch::sleep): the sleep task runs on the boot processor only
        // (the firmware wakes the machine there), and while the other CPUs are asked to
        // park they run nothing but their idle tasks (which park)
        #[cfg(target_os = "uefi")]
        if me != 0
            && (crate::arch::smp::park_requested() || crate::arch::sleep::is_sleep_task(t.id.0))
            && !self.idle_of.iter().any(|i| *i == Some(t.id))
        {
            return false;
        }
        // w26-p end
        if let Some(c) = self.idle_of.iter().position(|i| *i == Some(t.id)) {
            if c != me {
                return false;
            }
        } else if t.id.0 == 0 && me != 0 {
            // The console shell runs on the boot processor: it waits for keys and ticks with
            // `hlt`, for that CPU's interrupts
            return false;
        // w30-k: a task that holds a window itself is not held back by another's: it is in
        // its own call (writing the request or reading the reply), as `wait_out_handoff`
        // lets it in. Held back, two holders of two windows each waited for the other: every
        // CPU idle with both Ready, nothing ran again (the reusestorm hang: vfs-server's
        // worker holding zfs-server's window 0x20 and the kernel's net-sysfs task holding
        // 0x28's, NMI dump of 2026-12-31)
        } else if ((self.handoff_top().is_some() && (t.regs.cs & 3 == 0 || !t.personality.is_posix()))
            || (t.regs.cs & 3 == 0 && crate::ipc::service::window_held_by_other(t.id.0) && !crate::ipc::service::holds_window(t.id.0)))
            // (the participant check last: it searches the queued requests, and most of the
            // time no call is in progress)
            && !self.handoff_participant(idx)
            // w18-d: file-system and disk calls hold back no Linux task and no urgent service
            && !self.io_exempt(idx)
        {
            // Kernel code resumes only outside other tasks' driver calls, until their
            // callers have read the replies (it may use the same window or the locks those
            // callers hold), except the calls' own servers and callers; with one CPU the
            // caller always runs first after a call. Linux programs in user mode hold no
            // kernel locks and make no driver calls without entering the kernel: they run
            // meanwhile (entering it, they wait: `wait_out_handoff`); Hydra's driver and
            // service tasks do not (their calls rely on the server running alone)
            if note {
                CALL_DEFERRED.store(true, core::sync::atomic::Ordering::Relaxed);
                // w17-e: an urgent one gets its turn when the exclusion ends (`call_ended`)
                if is_urgent(t.priority, t.personality.is_posix()) {
                    note_urgent_deferred(t.priority as u8);
                }
            }
            return false;
        }
        // Threads of one process run on several CPUs at once (TLB shootdowns keep them
        // coherent: arch::smp::shootdown)
        let _ = me;
        true
    }

    /// Whether a CPU other than `me` has the user page table root `cr3` loaded.
    fn loaded_elsewhere(&self, cr3: u64, me: usize) -> bool {
        if cr3 == 0 || cr3 == self.kernel_cr3 {
            return false;
        }
        (0..crate::arch::smp::MAX_CPUS).any(|c| c != me && self.idle_of[c].is_some() && self.loaded_cr3[c] == cr3)
    }

    /// Whether task `idx` is the one some CPU runs.
    fn running_anywhere(&self, idx: usize) -> bool {
        (0..crate::arch::smp::MAX_CPUS).any(|c| self.idle_of[c].is_some() && self.cur[c] == idx)
    }

    /// Records that the calling CPU loaded page table root `cr3` (outside a task switch, as
    /// `execve` does).
    pub fn note_loaded_cr3(&mut self, cr3: u64) {
        self.loaded_cr3[crate::arch::percpu::cpu()] = cr3;
        crate::arch::smp::LOADED_CR3[crate::arch::percpu::cpu()].store(cr3, core::sync::atomic::Ordering::Release);
    }

    /// Registers CPU `cpu` (an application processor starting): the code running on it
    /// becomes its idle task, its current task.
    pub fn add_cpu(&mut self, cpu: usize) {
        let id = TaskId(self.next_id);
        self.next_id += 1;
        let mut t = Task::new_main(id, "idle", self.kernel_cr3);
        t.priority = TaskPriority::Idle;
        self.tasks.push(t);
        self.cur[cpu] = self.tasks.len() - 1;
        super::CURRENT_TID.on(cpu).store(id.0, core::sync::atomic::Ordering::Release);
        self.loaded_cr3[cpu] = self.kernel_cr3;
        crate::arch::smp::LOADED_CR3[cpu].store(self.kernel_cr3, core::sync::atomic::Ordering::Release);
        self.idle_of[cpu] = Some(id);
    }

    /// Marks the currently running task as sleeping until `wake_tick`.
    ///
    /// # Arguments
    ///
    /// * `wake_tick` - Target PIT timer tick when the task becomes runnable.
    pub fn sleep_current(&mut self, wake_tick: u64) {
        if self.initialized && self.cur[crate::arch::percpu::cpu()] < self.tasks.len() {
            self.tasks[self.cur[crate::arch::percpu::cpu()]].state = TaskState::Sleeping { wake_tick };
            self.tasks[self.cur[crate::arch::percpu::cpu()]].wake_ns = 0;
            self.tasks[self.cur[crate::arch::percpu::cpu()]].timeslice_remaining = 0;
        }
    }

    /// Puts the current task to sleep until `deadline_ns` (woken between ticks).
    pub fn sleep_current_ns(&mut self, deadline_ns: u64) {
        if self.initialized && self.cur[crate::arch::percpu::cpu()] < self.tasks.len() {
            let wake_tick = deadline_ns.div_ceil(crate::arch::pit::tick_ns());
            let task = &mut self.tasks[self.cur[crate::arch::percpu::cpu()]];
            task.state = TaskState::Sleeping { wake_tick };
            task.wake_ns = deadline_ns;
            task.timeslice_remaining = 0;
            super::HR_EARLIEST.fetch_min(deadline_ns, core::sync::atomic::Ordering::Relaxed);
        }
    }

    /// Wakes the tasks whose precise sleep is due (between ticks; the idle task calls it
    /// when it reaches the earliest such deadline). Returns whether it woke any.
    pub fn hr_wake(&mut self) -> bool {
        if !self.initialized || self.tasks.is_empty() {
            return false;
        }
        let now = crate::arch::pit::now_ns();
        let mut earliest = u64::MAX;
        let mut woke = false;
        for task in self.tasks.iter_mut() {
            if task.wake_ns == 0 {
                continue;
            }
            if !matches!(task.state, TaskState::Sleeping { .. }) {
                task.wake_ns = 0; // woken some other way
                continue;
            }
            if now >= task.wake_ns {
                crate::compat::linux::prof::wake_applied(task.id.0);
                task.state = TaskState::Ready;
                task.event_wait = false;
                task.woken = true;
                task.wake_ns = 0;
                woke = true;
            } else {
                earliest = earliest.min(task.wake_ns);
            }
        }
        super::HR_EARLIEST.store(earliest, core::sync::atomic::Ordering::Relaxed);
        woke
    }

    /// Executable path of process `tgid` (`/proc/<pid>/exe`), if it has a live thread.
    ///
    /// # Arguments
    ///
    /// * `tgid` - Thread Group ID (process ID).
    ///
    /// # Returns
    ///
    /// `Some(String)` path of the binary image, or `None` if process has no live threads.
    pub fn exe_of(&self, tgid: u64) -> Option<alloc::string::String> {
        self.tasks.iter().find(|t| t.tgid == tgid && t.state != TaskState::Dead).map(|t| alloc::string::String::from(t.exe_path()))
    }

    /// Runs `f` on task `id`, or returns `None` if there is no such task.
    ///
    /// # Arguments
    ///
    /// * `id` - Task ID to look up.
    /// * `f` - Closure taking mutable reference to target [`Task`].
    ///
    /// # Returns
    ///
    /// `Some(R)` produced by `f`, or `None` if task ID not found.
    pub fn with_task_mut<R>(&mut self, id: TaskId, f: impl FnOnce(&mut Task) -> R) -> Option<R> {
        self.tasks.iter_mut().find(|t| t.id == id).map(f)
    }

    /// Runs `f` on every live task.
    ///
    /// # Arguments
    ///
    /// * `f` - Closure applied to each task.
    pub fn for_each_task_mut(&mut self, mut f: impl FnMut(&mut Task)) {
        for t in self.tasks.iter_mut().filter(|t| t.state != TaskState::Dead) {
            f(t);
        }
    }

    /// Runs `f` on a live thread of process `tgid`, or returns `None` if there is none.
    ///
    /// # Arguments
    ///
    /// * `tgid` - Process Thread Group ID.
    /// * `f` - Closure operating on the first live [`Task`].
    ///
    /// # Returns
    ///
    /// `Some(R)` produced by `f`, or `None` if process has no live threads.
    pub fn with_process<R>(&self, tgid: u64, f: impl FnOnce(&Task) -> R) -> Option<R> {
        self.tasks.iter().find(|t| t.tgid == tgid && t.state != TaskState::Dead).map(f)
    }

    /// CPU time of process `tgid` (all its live threads) in timer ticks.
    ///
    /// # Arguments
    ///
    /// * `tgid` - Process Thread Group ID.
    ///
    /// # Returns
    ///
    /// Cumulative ticks run across all threads belonging to `tgid`.
    pub fn process_ticks(&self, tgid: u64) -> u64 {
        self.tasks.iter().filter(|t| t.tgid == tgid && t.state != TaskState::Dead).map(|t| t.ticks_run).sum()
    }

    /// Counts a timer tick (and those skipped since) as CPU time of the task running on
    /// this CPU: user or system time by the mode the tick interrupted, and the CPU's user,
    /// system or idle time. Called at every tick, whether or not it reschedules.
    ///
    /// # Arguments
    /// * `ctx` - The interrupted context.
    pub fn account_tick(&mut self, ctx: &ExceptionContext) {
        if !self.initialized || self.cur[crate::arch::percpu::cpu()] >= self.tasks.len() {
            return;
        }
        let idx = self.cur[crate::arch::percpu::cpu()];
        crate::compat::linux::prof::sample(self.tasks[idx].id.0, ctx.rip, ctx.cs);
        self.charge(idx, ctx);
        // wave11 GD: what other CPUs' wakeup preemption sees of this one, fresh (a busy
        // thread's use grows while it runs); a pending request is answered by this tick
        crate::arch::smp::set_cur_prio(self.tasks[idx].priority as u8, self.tasks[idx].recent);
        if crate::arch::percpu::cpu() == 0 {
            self.update_load();
            self.decay_recent();
            // w17-d: the watched task's state (linux prof sample <tid>)
            let w = crate::compat::linux::prof::watched();
            if w != 0 {
                let st = self.tasks.iter().find(|t| t.id.0 == w).map_or(0, |t| match t.state {
                    TaskState::Running => 1,
                    TaskState::Ready => 2,
                    TaskState::Blocked => 3,
                    TaskState::Sleeping { .. } => 4,
                    TaskState::Dead => 0,
                });
                crate::compat::linux::prof::watch_state(st, self.handoff_top().map_or(0, |h| h.server));
            }
        }
    }

    // wave11 GD begin
    /// Every [`RECENT_DECAY_TICKS`] the recent CPU use of every task loses a quarter.
    fn decay_recent(&mut self) {
        let now = crate::arch::pit::ticks();
        let last = RECENT_DECAYED.load(core::sync::atomic::Ordering::Relaxed);
        if now < last {
            RECENT_DECAYED.store(now, core::sync::atomic::Ordering::Relaxed); // (a new clock)
            return;
        }
        if now < last + RECENT_DECAY_TICKS {
            return;
        }
        RECENT_DECAYED.store(now, core::sync::atomic::Ordering::Relaxed);
        // (after a long gap, interrupts off: a few steps at most)
        let steps = ((now - last) / RECENT_DECAY_TICKS).min(8);
        for t in self.tasks.iter_mut() {
            for _ in 0..steps {
                t.recent = decayed(t.recent);
            }
        }
    }

    /// Whether ready work other than task `next` remains, and its highest priority (for
    /// the wakeup kick a system call deferred: a high priority task left over may preempt
    /// another CPU, [`crate::arch::smp::switch_kick`]).
    fn others_ready(&self, next: usize) -> Option<u8> {
        self.tasks
            .iter()
            .enumerate()
            .filter(|(i, t)| *i != next && t.state == TaskState::Ready && t.priority > TaskPriority::Idle)
            .map(|(_, t)| t.priority as u8)
            .max()
    }

    /// Another CPU's wakeup preemption ([`crate::arch::smp::take_resched`]): a pass as at a
    /// tick, without using up the running task's timeslice; it switches only if a task of
    /// higher priority (or a woken, less used one) is ready.
    pub fn preempt_check(&mut self, ctx: &mut ExceptionContext) {
        if !self.initialized || self.cur[crate::arch::percpu::cpu()] >= self.tasks.len() {
            return;
        }
        let idx = self.cur[crate::arch::percpu::cpu()];
        let t = &mut self.tasks[idx];
        if t.state == TaskState::Running && t.timeslice_remaining > 0 {
            t.timeslice_remaining += 1;
        }
        self.schedule(ctx);
    }
    // wave11 GD end

    /// Charges the time since this CPU's last accounting to task `idx`, which the timer
    /// tick interrupted (a tick that found the scheduler lock busy loses nothing: the next
    /// one charges both).
    ///
    /// # Arguments
    /// * `idx` - The task.
    /// * `ctx` - Its interrupted context: kernel or user mode.
    fn charge(&mut self, idx: usize, ctx: &ExceptionContext) {
        // Whole ticks elapsed by the clock (not the interrupts counted: some are skipped or
        // merged while interrupts are off)
        let now = crate::arch::pit::ticks();
        let last = LAST_ACCOUNTED.swap(now, core::sync::atomic::Ordering::Relaxed);
        let n = if last == 0 { 1 } else { now.saturating_sub(last) };
        if n == 0 {
            return;
        }
        let kernel = ctx.cs & 3 == 0;
        let cpu = crate::arch::percpu::cpu();
        // Kernel code at a wait point (`task::preemptible`: sleeping, polling a device,
        // waiting for a driver) is waiting, not running: the CPU's idle time, not the task's
        let waiting = kernel && super::PREEMPT_POINTS.load(core::sync::atomic::Ordering::Relaxed) > 0;
        if !waiting {
            let t = &mut self.tasks[idx];
            t.ticks_run += n;
            // wave11 GD: recent use (the idle task's does not matter)
            if self.idle_of[cpu] != Some(t.id) {
                t.recent = t.recent.saturating_add((n.min(1000) as u32) * RECENT_TICK);
            }
            if kernel {
                t.ticks_sys += n;
            }
            let tgid = t.tgid;
            for _ in 0..n {
                crate::compat::linux::perf::tick(tgid);
            }
        }
        let idle = waiting || self.idle_of[cpu] == Some(self.tasks[idx].id);
        let kind = if idle { CPU_IDLE } else if kernel { CPU_SYSTEM } else { CPU_USER };
        CPU_TIMES[cpu.min(crate::arch::smp::MAX_CPUS - 1)][kind].fetch_add(n, core::sync::atomic::Ordering::Relaxed);
    }

    /// Whether a thread of process `tgid` is running on a CPU or ready to (`R` in `/proc`).
    pub fn process_runnable(&self, tgid: u64) -> bool {
        self.tasks.iter().any(|t| t.tgid == tgid && matches!(t.state, TaskState::Running | TaskState::Ready))
    }

    /// wave11 GD: thread `tid`'s CPU time `(ticks run, of which in the kernel)` and whether
    /// it runs or is ready to.
    pub fn thread_cpu(&self, tid: u64) -> Option<(u64, u64, bool)> {
        self.tasks
            .iter()
            .find(|t| t.id.0 == tid && t.state != TaskState::Dead)
            .map(|t| (t.ticks_run, t.ticks_sys, matches!(t.state, TaskState::Running | TaskState::Ready)))
    }

    /// w30-n: thread `tid`'s page faults `[all, major]` (`None`: no such live thread).
    pub fn thread_faults(&self, tid: u64) -> Option<[u64; 2]> {
        self.tasks.iter().find(|t| t.id.0 == tid && t.state != TaskState::Dead).map(|t| t.faults)
    }

    /// w30-n: the page faults `[all, major]` of the live threads of process `tgid`.
    pub fn process_faults(&self, tgid: u64) -> [u64; 2] {
        self.tasks
            .iter()
            // (review 1: nor a retired one still running elsewhere: its counts went to the
            // process's exited-thread counts at its retirement)
            .filter(|t| t.tgid == tgid && t.state != TaskState::Dead && !t.retired)
            .fold([0, 0], |a, t| [a[0] + t.faults[0], a[1] + t.faults[1]])
    }

    /// CPU time of the live threads of process `tgid`: `(ticks run, of which in the kernel)`.
    pub fn process_cpu(&self, tgid: u64) -> (u64, u64) {
        self.tasks
            .iter()
            .filter(|t| t.tgid == tgid && t.state != TaskState::Dead)
            .fold((0, 0), |a, t| (a.0 + t.ticks_run, a.1 + t.ticks_sys))
    }

    /// Updates the load averages every 5 seconds (on the boot processor's ticks), as Linux
    /// does: exponentially decaying averages of the tasks running or ready to run.
    fn update_load(&mut self) {
        let hz = crate::arch::pit::frequency_hz().max(1);
        let n = LOAD_COUNTDOWN.fetch_add(1, core::sync::atomic::Ordering::Relaxed) + 1;
        if n < 5 * hz {
            return;
        }
        LOAD_COUNTDOWN.store(0, core::sync::atomic::Ordering::Relaxed);
        let active = self
            .tasks
            .iter()
            .enumerate()
            .filter(|(i, t)| matches!(t.state, TaskState::Running | TaskState::Ready) && !self.idle_of.contains(&Some(self.tasks[*i].id)))
            .count() as u64;
        // Linux's fixed point (11 bits) and decay factors for 1, 5 and 15 minutes
        const FSHIFT: u32 = 11;
        const EXP: [u64; 3] = [1884, 2014, 2037];
        for (l, e) in LOAD_AVG.iter().zip(EXP) {
            let old = l.load(core::sync::atomic::Ordering::Relaxed);
            let new = (old * e + (active << FSHIFT) * ((1 << FSHIFT) - e)) >> FSHIFT;
            l.store(new, core::sync::atomic::Ordering::Relaxed);
        }
    }

    /// Tasks running or ready to run now, and all tasks alive (for `/proc/loadavg`).
    pub fn task_counts(&self) -> (usize, usize) {
        let running = self
            .tasks
            .iter()
            .enumerate()
            .filter(|(i, t)| matches!(t.state, TaskState::Running | TaskState::Ready) && !self.idle_of.contains(&Some(self.tasks[*i].id)))
            .count();
        (running, self.tasks.iter().filter(|t| t.state != TaskState::Dead).count())
    }

    /// Wakes task `id` from an event wait; a task that is not waiting yet, or is blocked for
    /// another reason (a futex, a driver call), keeps the wakeup for its next wait.
    ///
    /// # Arguments
    ///
    /// * `id` - 64-bit Task ID to wake.
    pub fn wake_task(&mut self, id: u64) {
        if let Some(task) = self.tasks.iter_mut().find(|t| t.id.0 == id) {
            match task.state {
                TaskState::Dead => {}
                TaskState::Blocked | TaskState::Sleeping { .. } if task.event_wait => {
                    crate::compat::linux::prof::wake_applied(id);
                    task.state = TaskState::Ready;
                    // (wave11 GD: a high priority task may preempt another CPU's work)
                    crate::arch::smp::kick_for(task.priority as u8, task.recent);
                    task.event_wait = false;
                    task.woken = true;
                }
                // Blocked for another reason (a futex, a driver call it is making): not
                // disturbed, but the wakeup is kept for its next wait, as for a running task
                // (an interrupt can wake a task while it waits for its driver's reply)
                _ => {
                    crate::compat::linux::prof::wake_dropped(id);
                    task.wake_pending = true
                }
            }
        }
    }

    /// Applies wakeups recorded by [`super::wait::WaitQueue::wake_all`].
    pub fn apply_wakes(&mut self) {
        let mut woken = [(0u64, false); 64];
        let mut n = 0;
        let overflow = super::wait::drain(|id, process| {
            woken[n] = (id, process);
            n += 1;
        });
        for &(id, process) in &woken[..n] {
            if process {
                self.unblock_group(id);
            } else {
                self.wake_task(id);
            }
        }
        if overflow {
            for task in self.tasks.iter_mut() {
                if task.event_wait && matches!(task.state, TaskState::Blocked | TaskState::Sleeping { .. }) {
                    task.state = TaskState::Ready;
                    task.event_wait = false;
                }
            }
        }
    }

    /// Puts the current task in an event wait (until `deadline`, if any). Returns false
    /// without sleeping when a wakeup already arrived; the caller then re-checks.
    ///
    /// # Arguments
    ///
    /// * `deadline` - Optional maximum timer tick.
    ///
    /// # Returns
    ///
    /// `true` if task entered sleep state, `false` if wake arrived previously.
    pub fn event_wait_current(&mut self, deadline: Option<u64>) -> bool {
        self.apply_wakes();
        if !self.initialized || self.cur[crate::arch::percpu::cpu()] >= self.tasks.len() {
            return false;
        }
        let task = &mut self.tasks[self.cur[crate::arch::percpu::cpu()]];
        if task.wake_pending {
            task.wake_pending = false;
            return false;
        }
        task.event_wait = true;
        task.wake_ns = 0;
        task.state = match deadline {
            Some(wake_tick) => TaskState::Sleeping { wake_tick },
            None => TaskState::Blocked,
        };
        task.timeslice_remaining = 0;
        true
    }

    /// As [`Self::event_wait_current`], with a precise deadline in nanoseconds.
    pub fn event_wait_current_ns(&mut self, deadline_ns: Option<u64>) -> bool {
        let tick = deadline_ns.map(|d| d.div_ceil(crate::arch::pit::tick_ns()));
        if !self.event_wait_current(tick) {
            return false;
        }
        if let Some(d) = deadline_ns {
            self.tasks[self.cur[crate::arch::percpu::cpu()]].wake_ns = d;
            super::HR_EARLIEST.fetch_min(d, core::sync::atomic::Ordering::Relaxed);
        }
        true
    }

    /// Marks the currently running task as Blocked and zeroes its remaining timeslice.
    ///
    /// # Returns
    ///
    /// The [`TaskId`] of the blocked task.
    pub fn block_current(&mut self) -> TaskId {
        if self.initialized && self.cur[crate::arch::percpu::cpu()] < self.tasks.len() {
            let task = &mut self.tasks[self.cur[crate::arch::percpu::cpu()]];
            task.state = TaskState::Blocked;
            task.timeslice_remaining = 0;
            task.id
        } else {
            TaskId(0)
        }
    }

    /// Wakes a blocked task by its ID, transitioning its state back to Ready.
    ///
    /// # Arguments
    ///
    /// * `id` - Task ID to unblock.
    ///
    /// # Returns
    ///
    /// `true` if task found and unblocked, `false` otherwise.
    pub fn unblock_task(&mut self, id: TaskId) -> bool {
        for task in self.tasks.iter_mut() {
            if task.id == id && task.state == TaskState::Blocked {
                task.state = TaskState::Ready;
                crate::arch::smp::kick_for(task.priority as u8, task.recent); // wave11 GD
                task.woken = true;
                return true;
            }
        }
        false
    }

    /// Marks task `idx` as Dead and releases what it holds: wakes `CLONE_CHILD_CLEARTID`
    /// waiters, closes its descriptors (so pipe readers see end-of-file), and tells the
    /// Linux process table, which turns the process into a zombie after its last thread.
    ///
    /// # Arguments
    ///
    /// * `idx` - Internal index in `tasks` array.
    fn retire_task(&mut self, idx: usize) {
        if self.tasks[idx].state == TaskState::Dead {
            return;
        }
        if self.tasks[idx].retired {
            // Retired before (another thread's exit_group): when it is the current task
            // retiring itself (exiting too), it dies now; its resources are released already
            if self.cur[crate::arch::percpu::cpu()] == idx {
                self.tasks[idx].state = TaskState::Dead;
                self.tasks[idx].timeslice_remaining = 0;
                self.queue_scratch(idx); // wave16 GI
            }
            return;
        }
        self.tasks[idx].retired = true;
        // Service windows it held (it may end in the middle of a driver call)
        crate::ipc::service::release_windows(self.tasks[idx].id.0);
        // Its ID may be reused, its children get a new parent: cached identities go
        crate::compat::linux::ident_changed();
        // Running on a CPU: it must stop running user code now, as Linux's exit_group
        // stops every other thread at once, not at the end of its timeslice (meanwhile it
        // would act in a process being torn down: no descriptors, no signal state)
        let me = crate::arch::percpu::cpu();
        let mut elsewhere = false;
        for c in 0..crate::arch::smp::MAX_CPUS {
            if self.idle_of[c].is_some() && self.cur[c] == idx {
                super::CURRENT_RETIRED[c].store(true, core::sync::atomic::Ordering::Release);
                if c != me {
                    crate::arch::smp::kick_cpu(c);
                    elsewhere = true;
                }
            }
        }
        // Running on another CPU, maybe in the middle of a system call, it stays runnable
        // until it leaves the kernel, where it dies ([`super::leave_retired`]): stopped in
        // the middle, it would keep what the call holds (locks, a driver call's window)
        // w19-a: blocked for a forwarded call's answer, it is woken instead: it gives the
        // call up (`crate::lx`'s `wait_for` sees it retired) and dies on its way out of the
        // kernel, as one running elsewhere does. Killed where it sat, it kept what the call
        // holds on its stack for ever: the server object of a socket it was reading (a
        // killed X client's connection, whose peer then never saw the hang-up)
        // (also when it is still on its CPU on the way to giving it up: it runs again at once)
        // (woken already, by a signal, and not run yet: the same)
        // (w31-q: also asleep with a deadline: an ntsync wait, `wait::wait_ns_unwinding`)
        if matches!(self.tasks[idx].state, TaskState::Blocked | TaskState::Ready | TaskState::Sleeping { .. }) && self.tasks[idx].lx_wait {
            self.tasks[idx].lx_wait = false;
            self.tasks[idx].state = TaskState::Ready;
            self.tasks[idx].woken = true;
            // no longer in an event wait or asleep: nothing may wake it again on a deadline
            self.tasks[idx].event_wait = false;
            self.tasks[idx].wake_ns = 0;
            crate::arch::smp::kick_for(self.tasks[idx].priority as u8, self.tasks[idx].recent);
            LX_WAIT_UNWOUND.fetch_add(1, core::sync::atomic::Ordering::Relaxed);
            elsewhere = true;
        }
        // w27-c: in a futex wait (blocked, asleep, or woken by the signal that kills it and not
        // run since), it never takes itself out of the queue: its entry would take a later
        // wake of the same key (docs/containers-step2.md 1). One pass over the 64 buckets.
        if self.tasks[idx].personality.is_posix() {
            crate::compat::linux::futex::forget_task(self.tasks[idx].id);
        }
        if !elsewhere {
            self.tasks[idx].state = TaskState::Dead;
            self.tasks[idx].timeslice_remaining = 0;
        }

        // The clear-tid word and the robust list live in the task's own address space:
        // only touch them when that address space is the one currently loaded
        let clear_child_tid = self.tasks[idx].clear_child_tid;
        let active_cr3 = Cr3::read().0.start_address().as_u64();
        let own_space = self.tasks[idx].regs.cr3 == active_cr3;
        // Robust mutexes it still holds are marked OWNER_DIED first (as Linux, before the
        // clear-tid wake), so their next locker gets EOWNERDEAD
        let robust = self.tasks[idx].robust_list;
        if robust != 0 && own_space {
            let space = crate::compat::linux::futex::key_for_task(&self.tasks[idx], 0).space;
            let tid = crate::lx::procview_kernel::own_number(self.tasks[idx].id.0) as u32 & 0x3FFF_FFFF; // wave16 GS: its own number
            for id in crate::compat::linux::futex::exit_robust_list(robust, tid, space) {
                self.wake_task(id.0);
            }
        }
        if clear_child_tid != 0 && own_space {
            if crate::memory::vm::prefault_current(clear_child_tid, 4, true) {
                unsafe { *(clear_child_tid as *mut i32) = 0 };
            }
            let key = crate::compat::linux::futex::key_for_task(&self.tasks[idx], clear_child_tid);
            let ids = crate::compat::linux::futex::wake_key(key, 1, crate::compat::linux::futex::FUTEX_BITSET_MATCH_ANY);
            for id in ids {
                self.wake_task(id.0);
            }
        }

        // wave16 GI: a 32-bit thread's scratch area goes with it (a vfork child that exits
        // after a failed exec, a killed thread), unmapped after the scheduler lock is released.
        // Still running on another CPU (in the middle of a call that may use it), it keeps
        // the area until it leaves the kernel ([`Self::bury_current`]); `retired` stops it
        // from mapping another meanwhile (`compat::linux::ia32::scratch_base`).
        if !elsewhere {
            self.queue_scratch(idx);
        }
        // The last thread using the descriptor table has its descriptors closed, after the
        // scheduler lock is released (see `task::close_retired`)
        let fds = core::mem::replace(&mut self.tasks[idx].fds, crate::fs::FdTable::empty().into_shared());
        if let Ok(fds) = alloc::sync::Arc::try_unwrap(fds) {
            self.pending_close.push(fds.into_inner());
        }
        if self.tasks[idx].personality.is_posix() {
            if crate::compat::linux::admin::acct_on() {
                let t = &self.tasks[idx];
                crate::compat::linux::admin::note_task(t.tgid, t.uid, t.gid, t.exe_path());
            }
            // w30-n: its page faults stay the process's (with this CPU's not yet added when
            // it dies running here)
            if self.cur[crate::arch::percpu::cpu()] == idx {
                let f = super::take_faults();
                self.tasks[idx].faults[0] += f[0];
                self.tasks[idx].faults[1] += f[1];
            }
            let t = &self.tasks[idx];
            crate::compat::linux::proc::thread_faults_exited(t.tgid, t.faults);
            crate::compat::linux::proc::thread_exited(t.tgid, t.id.0, t.ticks_run, t.ticks_sys, (t.uid, t.suid));
        }
    }

    /// A retired current task, back from finishing its system call, dies again (its
    /// resources were released when it was retired).
    pub fn bury_current(&mut self) {
        let cpu = crate::arch::percpu::cpu();
        if let Some(t) = self.tasks.get_mut(self.cur[cpu]) {
            if t.retired {
                t.state = TaskState::Dead;
                t.timeslice_remaining = 0;
                // w27-c: a futex wait it left without taking its entry out (see retire_task)
                if t.personality.is_posix() {
                    crate::compat::linux::futex::forget_task(t.id);
                }
                self.queue_scratch(self.cur[cpu]); // wave16 GI
            }
        }
    }

    // wave16 GI begin
    /// Queues task `idx`'s i386 scratch area for unmapping ([`crate::task::close_retired`]).
    fn queue_scratch(&mut self, idx: usize) {
        let scratch = core::mem::take(&mut self.tasks[idx].ia32.scratch);
        if scratch != 0 {
            if let Some(mm) = self.tasks[idx].mm.clone() {
                self.pending_scratch.push((mm, scratch));
            }
        }
    }
    // wave16 GI end

    /// Marks the currently running task as Dead and zeroes its timeslice.
    pub fn terminate_current(&mut self) {
        if self.initialized && self.cur[crate::arch::percpu::cpu()] < self.tasks.len() {
            self.retire_task(self.cur[crate::arch::percpu::cpu()]);
        }
    }

    /// Marks every other thread sharing the current task's thread group as Dead.
    pub fn terminate_current_group(&mut self) {
        if !self.initialized || self.cur[crate::arch::percpu::cpu()] >= self.tasks.len() {
            return;
        }
        let tgid = self.tasks[self.cur[crate::arch::percpu::cpu()]].tgid;
        let me = self.tasks[self.cur[crate::arch::percpu::cpu()]].id;
        for idx in 0..self.tasks.len() {
            if self.tasks[idx].tgid == tgid && self.tasks[idx].id != me {
                self.retire_task(idx);
            }
        }
    }

    /// Wakes every blocked thread of process `tgid` (a signal arrived), including threads
    /// in event waits; a thread about to wait finds the wakeup pending.
    ///
    /// # Arguments
    ///
    /// * `tgid` - Thread Group ID whose threads will be unblocked.
    pub fn unblock_group(&mut self, tgid: u64) {
        for task in self.tasks.iter_mut() {
            if task.tgid != tgid {
                continue;
            }
            match task.state {
                TaskState::Blocked => {
                    task.state = TaskState::Ready;
                    task.event_wait = false;
                }
                TaskState::Sleeping { .. } if task.event_wait => {
                    task.state = TaskState::Ready;
                    task.event_wait = false;
                }
                TaskState::Running | TaskState::Ready => task.wake_pending = true,
                _ => {}
            }
        }
    }

    /// Terminates a task by its ID. Returns true if successfully located and terminated.
    /// System tasks (PID 0 'shell' and PID 1 'idle') are immune to termination.
    ///
    /// # Arguments
    ///
    /// * `id` - Task ID to terminate.
    ///
    /// # Returns
    ///
    /// `true` if target task was found and transitioned to Dead, `false` otherwise.
    pub fn kill_task(&mut self, id: TaskId) -> bool {
        if id.0 <= 1 {
            return false;
        }
        for i in 0..self.tasks.len() {
            if self.tasks[i].id == id && self.tasks[i].state != TaskState::Dead {
                self.retire_task(i);
                return true;
            }
        }
        false
    }

    /// Returns the TaskId of the currently running task.
    ///
    /// # Returns
    ///
    /// Active [`TaskId`].
    pub fn current_task_id(&self) -> TaskId {
        if self.initialized && self.cur[crate::arch::percpu::cpu()] < self.tasks.len() {
            self.tasks[self.cur[crate::arch::percpu::cpu()]].id
        } else {
            TaskId(0)
        }
    }

    /// w17-e: the running task's priority (`Normal` before multitasking).
    pub fn current_task_priority(&self) -> TaskPriority {
        if self.initialized && self.cur[crate::arch::percpu::cpu()] < self.tasks.len() {
            self.tasks[self.cur[crate::arch::percpu::cpu()]].priority
        } else {
            TaskPriority::Normal
        }
    }

    /// Returns the target OS personality of the currently active task.
    ///
    /// # Returns
    ///
    /// Current [`super::tcb::TaskPersonality`].
    pub fn current_personality(&self) -> super::tcb::TaskPersonality {
        if self.initialized && self.cur[crate::arch::percpu::cpu()] < self.tasks.len() {
            self.tasks[self.cur[crate::arch::percpu::cpu()]].personality
        } else {
            super::tcb::TaskPersonality::Hydra
        }
    }

    /// Executes a closure with a mutable reference to the currently executing task.
    ///
    /// # Arguments
    ///
    /// * `f` - Callable closure accepting `&mut Task`.
    ///
    /// # Returns
    ///
    /// `Some(R)` produced by `f`, or `None` if scheduler uninitialized.
    pub fn current_task_mut<F, R>(&mut self, f: F) -> Option<R>
    where
        F: FnOnce(&mut Task) -> R,
    {
        if self.initialized && self.cur[crate::arch::percpu::cpu()] < self.tasks.len() {
            Some(f(&mut self.tasks[self.cur[crate::arch::percpu::cpu()]]))
        } else {
            None
        }
    }

    /// The current task's descriptor table (shared, with a lock of its own).
    ///
    /// # Returns
    ///
    /// `Some(SharedFdTable)` cloned from current task, or `None` if uninitialized.
    pub fn current_fds(&self) -> Option<crate::fs::SharedFdTable> {
        (self.initialized && self.cur[crate::arch::percpu::cpu()] < self.tasks.len()).then(|| self.tasks[self.cur[crate::arch::percpu::cpu()]].fds.clone())
    }

    /// Returns true if a task with the given ID exists and is active (not Dead).
    ///
    /// # Arguments
    ///
    /// * `id` - Task ID to check.
    ///
    /// # Returns
    ///
    /// `true` if active, `false` if dead or non-existent.
    pub fn is_task_alive(&self, id: TaskId) -> bool {
        for task in &self.tasks {
            if task.id == id && task.state != TaskState::Dead {
                return true;
            }
        }
        false
    }

    /// The id of the first task named `name`.
    pub fn task_named(&self, name: &str) -> Option<TaskId> {
        self.tasks.iter().find(|t| t.name == name).map(|t| t.id)
    }

    /// Returns the total count of registered tasks (active and dead).
    ///
    /// # Returns
    ///
    /// Total number of task control blocks as `usize`.
    pub fn task_count(&self) -> usize {
        self.tasks.len()
    }

    /// Writes every live task's state and pending system call to the serial port without
    /// allocating (used from interrupt context to diagnose hangs).
    pub fn dump_tasks(&self) {
        if let Some(h) = crate::memory::heap::try_stats() {
            crate::console::serial_write(&alloc::format!(
                "[heap] {} KiB used, {} KiB free of {} KiB\n",
                h.used_bytes / 1024,
                h.free_bytes / 1024,
                h.total_bytes / 1024
            ));
        }
        for h in self.handoffs.iter().flatten() {
            let mut b = crate::console::FixedBuf::new();
            let _ = core::fmt::Write::write_fmt(
                &mut b,
                format_args!("[handoff] server {} caller {} deadline {} (now {})\n", h.server, h.caller, h.deadline, crate::arch::pit::ticks()),
            );
            crate::console::serial_write(b.as_str());
        }
        if let Some(r) = self.resume_first {
            let mut b = crate::console::FixedBuf::new();
            let _ = core::fmt::Write::write_fmt(&mut b, format_args!("[handoff] resume first {}\n", r));
            crate::console::serial_write(b.as_str());
        }
        for c in 0..crate::arch::smp::MAX_CPUS {
            if self.idle_of[c].is_some() {
                let t = &self.tasks[self.cur[c]];
                let rip = crate::arch::idt::NMI_AT[c][0].load(core::sync::atomic::Ordering::Relaxed);
                let cs = crate::arch::idt::NMI_AT[c][1].load(core::sync::atomic::Ordering::Relaxed);
                crate::console::serial_write(&alloc::format!(
                    "[cpu] {} runs task {} ({}) cr3 {:#x}; at the NMI: rip {:#x} cs {:#x}\n",
                    c, t.id.0, t.name, self.loaded_cr3[c], rip, cs
                ));
            }
        }
        // wave13 GFW: paranoid entries that found a user GS base (a swapgs window)
        crate::console::serial_write(&alloc::format!("[cpu] paranoid entries that set the GS base: {}
", crate::arch::percpu::paranoid_fixups()));
        crate::lx::dump();
        for (e, t) in crate::ipc::service::window_holders() {
            crate::console::serial_write(&alloc::format!("[window] endpoint {:#x} held by task {}\n", e, t));
        }
        // w30-k: the ready tasks no CPU may run now ("w": it holds a service window), and
        // how many lock-order reports there were
        let mut b = crate::console::FixedBuf::new();
        let _ = core::fmt::Write::write_str(&mut b, "[sched] ready, held back:");
        for (i, task) in self.tasks.iter().enumerate() {
            if task.state == TaskState::Ready && !(0..crate::arch::smp::MAX_CPUS).any(|c| self.idle_of[c].is_some() && self.can_run_as(i, c, false)) {
                let _ = core::fmt::Write::write_fmt(&mut b, format_args!(" {}{}", task.id.0, if crate::ipc::service::holds_window(task.id.0) { "w" } else { "" }));
            }
        }
        let _ = core::fmt::Write::write_fmt(&mut b, format_args!(" (lock-order reports {})\n", crate::arch::idt::LOCKORDER_SEEN.load(core::sync::atomic::Ordering::Relaxed)));
        crate::console::serial_write(b.as_str());
        crate::console::serial_write("[tasks] id state tgid syscall rip ticks exe\n");
        for (i, task) in self.tasks.iter().enumerate() {
            if task.state == TaskState::Dead {
                continue;
            }
            let (nr, args) = if i == self.cur[crate::arch::percpu::cpu()] {
                (
                    super::CURRENT_SYSCALL.load(core::sync::atomic::Ordering::Relaxed),
                    [0, 1].map(|k| super::CURRENT_SYSCALL_ARGS[k].load(core::sync::atomic::Ordering::Relaxed)),
                )
            } else {
                (task.syscall_nr, task.syscall_args)
            };
            let mut b = crate::console::FixedBuf::new();
            let _ = core::fmt::Write::write_fmt(
                &mut b,
                format_args!(
                    "[tasks] {} {} {} {}({:#x},{:#x}) {:#x} {} mm {:#x} ew {} wp {} {}\n",
                    task.id.0, task.state.as_str(), task.tgid, nr as i64, args[0], args[1], task.regs.rip, task.ticks_run,
                    task.mm.as_ref().map_or(0, |m| alloc::sync::Arc::as_ptr(m) as u64), task.event_wait as u8, task.wake_pending as u8,
                    if task.exe.is_some() { task.exe_path() } else { task.name }
                ),
            );
            crate::console::serial_write(b.as_str());
        }
        #[cfg(target_os = "uefi")]
        crate::compat::linux::futex::dump_waiters(); // w27-c
        #[cfg(target_os = "uefi")]
        crate::compat::linux::proc::dump_signals(); // w27-c
    }

    /// Captures a diagnostic snapshot of all registered tasks.
    ///
    /// # Returns
    ///
    /// Vector of [`TaskSnapshot`] objects for each task.
    pub fn snapshots(&self) -> Vec<TaskSnapshot> {
        let mut list = Vec::with_capacity(self.tasks.len());
        for task in &self.tasks {
            list.push(TaskSnapshot {
                id: task.id,
                name: task.name,
                state: task.state,
                priority: task.priority,
                mode: task.mode,
                uid: task.uid,
                ticks_run: task.ticks_run,
                rsp: task.regs.rsp,
                rip: task.regs.rip,
            });
        }
        list
    }

    /// Sets POSIX credentials (UID, GID, EUID, EGID, SUID, SGID) for a target task.
    ///
    /// # Arguments
    ///
    /// * `id` - Target task ID.
    /// * `uid` - New real/effective user ID.
    /// * `gid` - New real/effective group ID.
    pub fn set_task_credentials(&mut self, id: TaskId, uid: u32, gid: u32) {
        crate::compat::linux::ident_changed();
        for task in &mut self.tasks {
            if task.id == id {
                task.uid = uid;
                task.gid = gid;
                task.euid = uid;
                task.egid = gid;
                task.suid = uid;
                task.sgid = gid;
                task.caps = crate::task::tcb::Caps::for_euid(uid);
                break;
            }
        }
    }
}

/// Environment given to Linux processes started from the Hydra shell as `uid`: the
/// user's identity and home, and the runtime directory a login would provide (see
/// `linux chroot`, which creates `/run/user/<uid>`).
///
/// # Arguments
///
/// * `uid` - User ID for which environment is created.
///
/// # Returns
///
/// Vector of `"KEY=VALUE"` environment variable strings.
fn linux_env(uid: u32) -> Vec<alloc::string::String> {
    use alloc::format;
    let (user, home) = if uid == 0 { ("root", alloc::string::String::from("/root")) } else { ("hydra", format!("/home/hydra")) };
    alloc::vec![
        format!("PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"),
        format!("HOME={}", home),
        format!("USER={}", user),
        format!("LOGNAME={}", user),
        format!("SHELL=/bin/bash"),
        format!("TERM=linux"),
        format!("LANG=C.UTF-8"),
        format!("XDG_RUNTIME_DIR=/run/user/{}", uid),
        format!("WAYLAND_DISPLAY=wayland-0"),
    ]
}

/// Reads a dynamic linker named by `PT_INTERP` from the filesystem (or boot media).
///
/// # Arguments
///
/// * `path` - Virtual filesystem path to dynamic interpreter.
///
/// # Returns
///
/// `Some(Vec<u8>)` containing file bytes, or `None` if read failed.
fn read_interpreter(path: &str) -> Option<Vec<u8>> {
    if let Ok(stat) = crate::fs::client::ZfsClient::file_stat(path) {
        let mut buf = alloc::vec![0u8; stat.size as usize];
        if let Ok(n) = crate::fs::client::ZfsClient::read_file_by_path(path, &mut buf) {
            buf.truncate(n);
            return Some(buf);
        }
    }
    if !crate::arch::boot_services::is_hardware_takeover_complete() {
        let fat_path = path.replace('/', "\\");
        if let Ok(data) = crate::fs::bootfs::read_boot_file(&fat_path) {
            return Some(data);
        }
    }
    None
}

/// Trampoline wrapper function called when a spawned kernel thread starts execution.
///
/// # Arguments
///
/// * `entry_fn_addr` - Memory address of the entry function pointer.
///
/// # Returns
///
/// This function never returns (!).
extern "C" fn task_trampoline(entry_fn_addr: usize) -> ! {
    let func: fn() = unsafe { core::mem::transmute(entry_fn_addr) };
    func();

    // Mark task Dead upon normal function exit and yield CPU
    crate::task::exit();
}

/// Background idle loop executing CPU halts to conserve energy when all tasks are idle.
pub(crate) fn idle_task_entry() {
    loop {
        // w26-p: asked to park for a sleep (arch::sleep): an application processor halts
        // here with interrupts off until the boot processor starts it again (INIT)
        #[cfg(target_os = "uefi")]
        if crate::arch::smp::park_requested() && crate::arch::percpu::cpu() != 0 {
            crate::arch::smp::bkl_exit();
            crate::arch::smp::park_this_cpu();
        }
        // A precise sleep ends before the next tick: the timer only interrupts at ticks, so
        // wait for it here (spinning on the time stamp counter, interrupts enabled) and wake
        // it on time rather than at the tick
        // (Group 13: linux-server's timers, `timer_arm`, are precise the same way)
        let due = super::HR_EARLIEST.load(core::sync::atomic::Ordering::Relaxed).min(crate::lx::timer::next_due());
        if due != u64::MAX && x86_64::instructions::interrupts::are_enabled() {
            // Due within one tick period: the next timer interrupt may come after it (the
            // interrupts' phase is not the clock's tick boundaries)
            let now = crate::arch::pit::now_ns();
            let period = crate::arch::pit::tick_ns();
            if due < now + period {
                // Without the kernel lock: other CPUs run kernel code meanwhile (an interrupt
                // here takes it again)
                crate::arch::smp::bkl_exit();
                while crate::arch::pit::now_ns() < due && crate::arch::pit::now_ns() < now + period && !crate::task::wait::wakes_pending() {
                    // An interrupt meanwhile took the lock: not while spinning
                    crate::arch::smp::bkl_exit();
                    core::hint::spin_loop();
                }
                crate::arch::smp::bkl_enter_idle();
                if crate::arch::pit::now_ns() >= due {
                    // (Group 13: a linux-server timer that fired woke the server's main
                    // thread through its wait queue: schedule now, or that wake-up would
                    // wait in the queue until the next tick, 10 ms late)
                    let posted = x86_64::instructions::interrupts::without_interrupts(crate::lx::timer::fire);
                    let woke = crate::task::SCHEDULER.try_lock().is_some_and(|mut s| s.hr_wake());
                    if woke || posted {
                        crate::task::yield_now();
                    }
                }
                continue;
            }
        }
        if x86_64::instructions::interrupts::are_enabled() {
            // Halt until the next interrupt, unless one already woke a task: checking with
            // interrupts disabled and re-enabling them atomically with `hlt` closes the gap
            // in which a wakeup could be missed until the next timer tick
            // A short poll first (without the kernel lock): a task made runnable meanwhile
            // runs at once, without halting and being woken again
            let gen = crate::arch::smp::runnable_gen();
            crate::arch::smp::bkl_exit();
            let work = crate::arch::smp::idle_poll();
            crate::arch::smp::bkl_enter_idle();
            if work {
                crate::task::yield_now();
                continue;
            }
            x86_64::instructions::interrupts::disable();
            if !crate::arch::smp::idle_halting(gen) {
                x86_64::instructions::interrupts::enable();
                crate::task::yield_now();
            } else {
                // Halted without the kernel lock; the interrupt that ends it takes it
                crate::arch::smp::bkl_exit();
                crate::task::preemptible(x86_64::instructions::interrupts::enable_and_hlt);
                let kicked = crate::arch::smp::idle_halt_ended();
                crate::arch::smp::bkl_enter_idle();
                if kicked {
                    // Another CPU made a task runnable: run it now
                    crate::task::yield_now();
                }
            }
        } else {
            core::hint::spin_loop();
        }
    }
}
