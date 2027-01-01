//! # Linux Compatibility: Processes, Thread Groups, and POSIX Signals
//!
//! Manages the Linux process table (parent/child relationships, process groups, sessions,
//! exit status, and zombies), POSIX signal state (dispositions, masks, pending bitmasks,
//! signal frame delivery, and `rt_sigreturn`), and the `wait4`/`waitid`/`kill` system call family.
//!
//! ## Architectural Role & Design Rationale
//! A Linux process is a thread group (`tgid`). Signal dispositions (`struct sigaction`) and
//! process-directed pending signals belong to the [`Process`], whereas each thread maintains
//! its own blocked signal mask, thread-directed pending set, and alternate signal stack.
//! Signals are delivered when a thread returns to user mode, either from a system call
//! ([`deliver_on_syscall_return`]) or from an interrupt or exception ([`deliver_on_trap_return`]).
//! The signal frame constructed on the user stack matches Linux's x86_64 `rt_sigframe` layout
//! byte-for-byte, allowing standard C library (`glibc`/`musl`) `sa_restorer` trampolines and
//! `ucontext_t` accessors to operate without modification.
//!
//! Blocking system calls poll for completion and return [`ERESTARTSYS`] when a signal arrives;
//! delivery converts that into either a transparent syscall restart (`SA_RESTART` or an ignored
//! signal) or `-EINTR`.
//!
//! Lock ordering invariant: the scheduler lock may be held while acquiring [`PROCS`], never the reverse.
//!
//! ## Key Types & Interfaces
//! - [`Process`] & [`PROCS`]: Thread-group state and the global process table.
//! - [`SigAction`]: Kernel representation of x86_64 `struct sigaction`.
//! - [`UserRegs`]: Complete user-mode general-purpose register snapshot saved/restored across signals.
//! - [`deliver_on_syscall_return`] & [`deliver_on_trap_return`]: User-return signal delivery hooks.
//! - [`sys_rt_sigreturn`] & [`return_to_user`]: Signal frame restoration and `iretq` user-mode transition.
//! - [`sys_wait4`], [`sys_waitid`], [`sys_kill`], [`sys_tgkill`], [`sys_tkill`]: Process lifecycle and signaling syscalls.
//!
//! ## Hardware & Dependency Context
//! - **Architecture**: x86_64 (`FXSAVE64`/`FXRSTOR64` 512-byte FPU frame, 128-byte ABI red zone, `iretq` ring-3 return).
//! - **Dependencies**: Coordinates with [`crate::task`] for thread scheduling and wakeups,
//!   [`crate::memory::vm::prefault_current`] for safe user stack access, and [`super::pidfd`] for exit notifications.

use alloc::collections::BTreeMap;
use alloc::vec::Vec;
use spin::Mutex;

use crate::arch::idt::{ExceptionContext, FpuState};
use crate::arch::syscall::SyscallFrame;
use crate::lx::procview::ProcView;
use crate::memory::vm::prefault_current;

/// Total number of supported POSIX and real-time signals (`1..=64`).
pub const NSIG: usize = 64;

/// Interactive attention / interrupt signal from keyboard (`SIGINT`).
pub const SIGINT: u32 = 2;
/// Quit from keyboard with core dump (`SIGQUIT`).
pub const SIGQUIT: u32 = 3;
/// Illegal instruction fault (`SIGILL`).
pub const SIGILL: u32 = 4;
/// Trace/breakpoint trap (`SIGTRAP`).
pub const SIGTRAP: u32 = 5;
/// Abnormal termination / abort signal (`SIGABRT`).
pub const SIGABRT: u32 = 6;
/// Bus error / misaligned memory access (`SIGBUS`).
pub const SIGBUS: u32 = 7;
/// Floating-point / arithmetic exception (`SIGFPE`).
pub const SIGFPE: u32 = 8;
/// Unblockable, uncatchable immediate process termination signal (`SIGKILL`).
pub const SIGKILL: u32 = 9;
/// Invalid memory reference / segmentation fault (`SIGSEGV`).
pub const SIGSEGV: u32 = 11;
/// Write on a pipe or socket with no readers (`SIGPIPE`).
pub const SIGPIPE: u32 = 13;
/// Timer clock alarm (`SIGALRM`).
pub const SIGALRM: u32 = 14;
/// Software termination request signal (`SIGTERM`).
pub const SIGTERM: u32 = 15;
/// Child process stopped, continued, or terminated (`SIGCHLD`).
pub const SIGCHLD: u32 = 17;
/// Continue executing if stopped (`SIGCONT`).
pub const SIGCONT: u32 = 18;
/// Unblockable, uncatchable stop execution signal (`SIGSTOP`).
pub const SIGSTOP: u32 = 19;
/// Stop typed at terminal (`SIGTSTP`).
pub const SIGTSTP: u32 = 20;
/// Background process attempting terminal read (`SIGTTIN`).
pub const SIGTTIN: u32 = 21;
/// Background process attempting terminal write (`SIGTTOU`).
pub const SIGTTOU: u32 = 22;
/// Urgent condition on socket (`SIGURG`).
pub const SIGURG: u32 = 23;
/// Virtual timer alarm expired (`SIGVTALRM`).
pub const SIGVTALRM: u32 = 26;
/// Profiling timer clock expired (`SIGPROF`).
pub const SIGPROF: u32 = 27;
/// Terminal window size change (`SIGWINCH`).
pub const SIGWINCH: u32 = 28;
/// Bad system call (raised by a seccomp `TRAP` filter).
pub const SIGSYS: u32 = 31;

/// Default signal disposition constant (`SIG_DFL`).
const SIG_DFL: u64 = 0;
/// Ignore signal disposition constant (`SIG_IGN`).
const SIG_IGN: u64 = 1;

/// `sigaction` flag: deliver signal on the alternate signal stack configured by `sigaltstack`.
const SA_ONSTACK: u64 = 0x0800_0000;
/// `sigaction` flag: automatically restart interrupted system calls instead of failing with `EINTR`.
const SA_RESTART: u64 = 0x1000_0000;
/// `sigaction` flag: do not automatically block the signal while its handler is executing.
const SA_NODEFER: u64 = 0x4000_0000;
/// `sigaction` flag: reset disposition to `SIG_DFL` upon entry to the signal handler.
const SA_RESETHAND: u64 = 0x8000_0000;

/// `sigaltstack` flag indicating the thread is currently executing on the alternate stack.
const ENOMEM: i64 = -12;
const EAGAIN: i64 = -11;
const SS_ONSTACK: u32 = 1;
/// `sigaltstack` flag to disable the alternate signal stack.
const SS_DISABLE: u32 = 2;

/// Internal return value of interrupted blocking system calls (never seen by user code).
pub const ERESTARTSYS: i64 = -512;
/// Like [`ERESTARTSYS`], but the call resumes from saved state (its restart block) and a
/// signal handler always turns it into `EINTR`, even with `SA_RESTART` (sleeps).
pub const ERESTART_RESTARTBLOCK: i64 = -516;

/// Threads whose interrupted system call is being restarted transparently.
static RESTARTING: Mutex<BTreeMap<u64, ()>> = Mutex::new(BTreeMap::new());

/// Returns `true` (once) if the calling thread's current system call is a transparent restart.
///
/// # Returns
/// `true` if this syscall was marked for transparent restart, `false` otherwise.
pub fn take_restart_flag() -> bool {
    let (tid, _) = current_ids();
    RESTARTING.lock().remove(&tid).is_some()
}

/// Records that system call `nr` is being restarted (only sleeps keep restart state).
///
/// # Arguments
/// * `nr` - System call number being restarted.
fn mark_restart(nr: u64) {
    if nr == 35 || nr == 230 {
        let (tid, _) = current_ids();
        RESTARTING.lock().insert(tid, ());
    }
}
/// Negative `EPERM` error constant (`-1`).
const EPERM: i64 = -1;
/// Negative `ESRCH` error constant (`-3`).
const ESRCH: i64 = -3;
/// Negative `EINTR` error constant (`-4`).
const EINTR: i64 = -4;
/// Negative `ECHILD` error constant (`-10`).
const ECHILD: i64 = -10;
/// Negative `EFAULT` error constant (`-14`).
const EFAULT: i64 = -14;
/// Permission denied.
const EACCES: i64 = -13;
/// Negative `EINVAL` error constant (`-22`).
const EINVAL: i64 = -22;

/// Kernel `struct sigaction` for x86_64.
#[derive(Clone, Copy, Default)]
pub struct SigAction {
    /// User-space virtual address of the signal handler function (or `SIG_DFL`/`SIG_IGN`).
    pub handler: u64,
    /// Action flags (`SA_RESTART`, `SA_ONSTACK`, `SA_NODEFER`, `SA_RESETHAND`, `SA_NOCLDSTOP`).
    pub flags: u64,
    /// User-space address of the `sa_restorer` trampoline that invokes `rt_sigreturn`.
    pub restorer: u64,
    /// Bitmask of additional signals to block while the handler is executing.
    pub mask: u64,
}

/// Per-thread signal mask, pending signal bitmask, and alternate signal stack state.
///
/// Kept small (the senders table is allocated only for a thread that is sent a signal
/// with a sender record): the process's thread map moves these by value, and the B-tree
/// code that does so had stack frames of 13-26 KiB with the 4 KiB table inline, which took
/// a thread's exit 58 KiB deep into its 64 KiB kernel stack.
#[derive(Clone)]
struct ThreadSig {
    /// Bitmask of signals currently blocked by this thread.
    mask: u64,
    /// Bitmask of pending signals directed specifically at this thread (`tkill`/`tgkill`).
    pending: u64,
    /// Base user virtual address of the alternate signal stack (`ss_sp`).
    alt_sp: u64,
    /// Size in bytes of the alternate signal stack (`ss_size`).
    alt_size: u64,
    /// Alternate stack flags (`SS_DISABLE`, `SS_ONSTACK`).
    alt_flags: u32,
    /// Senders of the signals pending for this thread (`tkill`/`tgkill`), by number.
    senders: Senders,
    /// Signals a tracer let through after a signal-delivery stop: acted on without another.
    injected: u64,
}

impl Default for ThreadSig {
    fn default() -> Self {
        ThreadSig { mask: 0, pending: 0, alt_sp: 0, alt_size: 0, alt_flags: 0, senders: Senders(None), injected: 0 }
    }
}

/// A thread's signal senders by number, allocated on the first record (indexing to write
/// allocates it; reading an absent one gives the empty record).
#[derive(Clone, Default)]
struct Senders(Option<alloc::boxed::Box<[SigSender; NSIG + 1]>>);

/// The record of a signal nobody recorded a sender for.
static NO_SENDER: SigSender = SigSender { code: 0, pid: 0, uid: 0, call_addr: 0, syscall: 0, errno: 0, arch: 0, value: 0, trapno: 0, err: 0, cr2: 0 };

impl core::ops::Index<usize> for Senders {
    type Output = SigSender;
    fn index(&self, sig: usize) -> &SigSender {
        self.0.as_ref().map_or(&NO_SENDER, |t| &t[sig])
    }
}

impl core::ops::IndexMut<usize> for Senders {
    fn index_mut(&mut self, sig: usize) -> &mut SigSender {
        &mut self.0.get_or_insert_with(|| alloc::boxed::Box::new([SigSender::default(); NSIG + 1]))[sig]
    }
}

/// The sender of a signal, as its handler's `siginfo` reports it.
#[derive(Clone, Copy, Default)]
struct SigSender {
    /// `si_code`: `SI_USER` (`kill`), `SI_TKILL` (`tkill`/`tgkill`); 0 also for the kernel's.
    code: i32,
    /// `si_pid`: the sending process.
    pid: u32,
    /// `si_uid`: its real user ID.
    uid: u32,
    /// `SIGSYS` from seccomp: `si_call_addr`, the address after the `syscall` instruction.
    call_addr: u64,
    /// `SIGSYS` from seccomp: `si_syscall`, the call number.
    syscall: i32,
    /// `SIGSYS` from seccomp: `si_errno`, the filter's return data.
    errno: i32,
    /// `SIGSYS` from seccomp: `si_arch` (w31-q: `AUDIT_ARCH_I386` for a trapped `int $0x80`
    /// of a 64-bit program; 0 means `AUDIT_ARCH_X86_64`).
    arch: u32,
    /// `si_value` of a signal queued with `rt_sigqueueinfo` (`sigqueue`).
    value: u64,
    /// A fault's CPU exception: the vector, its error code and (page faults) CR2, for the
    /// signal frame's `trapno`, `err` and `cr2` (Wine tells exceptions apart by them).
    trapno: u64,
    err: u64,
    cr2: u64,
}

impl SigSender {
    /// `si_arch` of a seccomp `SIGSYS`.
    fn si_arch(&self) -> u32 {
        if self.arch != 0 { self.arch } else { super::seccomp::AUDIT_ARCH_X86_64 }
    }
}

/// `si_code` of a signal sent by `kill`.
const SI_USER: i32 = 0;
/// `si_code` of a signal sent by `tkill` or `tgkill`.
const SI_TKILL: i32 = -6;
/// `si_code` of a `SIGSYS` raised by a seccomp filter.
const SYS_SECCOMP: i32 = 1;

/// One process (thread group).
pub struct Process {
    /// Process ID / thread group ID (`tgid`).
    pub pid: u64,
    /// Parent process ID (`ppid`).
    pub ppid: u64,
    /// Process group ID (`pgid`).
    pub pgid: u64,
    /// Session ID (`sid`).
    pub sid: u64,
    /// Signal dispositions indexed by 1-based signal number (`1..=NSIG`).
    pub actions: [SigAction; NSIG + 1],
    /// Bitmask of pending signals directed at the process as a whole.
    pub pending: u64,
    /// Further instances of real-time signals already pending (Linux queues each one with
    /// its own siginfo): `(thread it was sent to, or None for the process, signal,
    /// sender)`, oldest first. The first instance is the pending bit and sender slot.
    rt_queue: alloc::collections::VecDeque<(Option<u64>, u32, SigSender)>,
    /// Per-thread signal state keyed by thread ID (`tid`).
    threads: BTreeMap<u64, ThreadSig>,
    /// Exit status in `wait` encoding, set by `exit_group` or a fatal signal.
    pub exit_status: Option<i32>,
    /// Set once every thread has exited (zombie until reaped).
    pub zombie: bool,
    /// `vfork` parent waits until this child execs or exits.
    pub vfork_released: bool,
    /// Job control: stopped by `stop_sig`; the parent learns about the stop and the later
    /// continue through `wait` (WUNTRACED / WCONTINUED), each reported once.
    pub stopped: bool,
    /// Signal number that caused this process to stop.
    pub stop_sig: u32,
    /// Supplementary group IDs (`getgroups`/`setgroups`).
    pub groups: Vec<u32>,
    /// Whether the current job-control stop state has already been reported to `wait`.
    stop_reported: bool,
    /// Whether a `SIGCONT` continuation is awaiting reporting via `wait` (`WCONTINUED`).
    continued: bool,
    /// Control group (cgroup v2 path, e.g. `/user.slice/user-1000.slice/session-2.scope`);
    /// `None` is the root group. Login managers place sessions in groups with `cgroup.procs`.
    pub cgroup: Option<alloc::sync::Arc<str>>,
    /// Who sent each signal pending for the process as a whole (`kill`), by number.
    senders: [SigSender; NSIG + 1],
    /// When the process started, in clock ticks (`USER_HZ`, 100 per second) since boot
    /// (`/proc/<pid>/stat`; polkit tells processes apart by pid and start time).
    pub start_time: u64,
    /// Real and saved uid of its last thread to exit: a zombie's credentials, which
    /// signal permission checks still look at (Linux keeps a zombie's cred).
    pub exit_cred: (u32, u32),
    /// CPU time of its exited threads: `(ticks run, of which in the kernel)`.
    pub dead_ticks: (u64, u64),
    /// CPU time of its children it waited for (and theirs, recursively), likewise.
    pub child_ticks: (u64, u64),
    /// w30-n: page faults `[all, major]` of its exited threads.
    pub dead_faults: [u64; 2],
    /// w30-n: those of its children it waited for (and theirs, recursively), likewise.
    pub child_faults: [u64; 2],
    /// Namespaces the process is in.
    pub ns: super::ns::Ns,
    /// `/proc/<pid>/oom_score_adj` (-1000..=1000). Hydra has no OOM killer: it is kept
    /// for the programs that set and read it.
    pub oom_score_adj: i32,
    /// Access-control subject (attribute set index in abac.rs; 0 none): set for a login
    /// session by root, inherited by every child, kept across `execve`.
    pub abac: u32,
    /// Execution domain (`personality(2)`); inherited by children and kept across `execve`.
    pub personality: u32,
    /// Process sharing this one's root and working directory (`clone` with `CLONE_FS`
    /// only: they live in the descriptor table, which is not shared), or 0.
    pub fs_peer: u64,
    /// w27-c review 1 (K9): threads a seccomp `KILL_THREAD` is ending.
    pub sigsys_threads: Vec<u64>,
}

/// All Linux processes, including zombies not yet reaped.
pub static PROCS: Mutex<BTreeMap<u64, alloc::boxed::Box<Process>>> = Mutex::new(BTreeMap::new());

/// Converts a 1-based signal number (`1..=64`) into its corresponding 64-bit mask bit.
///
/// # Arguments
/// * `sig` - 1-based signal number.
///
/// # Returns
/// Single-bit mask corresponding to the signal number.
fn bit(sig: u32) -> u64 {
    1u64 << (sig - 1)
}

/// Bitmask of signals that cannot be blocked or ignored (`SIGKILL` and `SIGSTOP`).
const UNBLOCKABLE: u64 = (1 << (SIGKILL - 1)) | (1 << (SIGSTOP - 1));

/// Returns the calling thread's `(tid, pid)` pair.
///
/// # Returns
/// A tuple containing `(thread_id, process_id)`.
pub fn current_ids() -> (u64, u64) {
    crate::task::with_current_task_mut(|t| (t.id.0, t.tgid)).unwrap_or((0, 0))
}

// ----------------------------------------------------------------------
// Process table
// ----------------------------------------------------------------------

/// Registers a new process with a single thread. A child inherits its parent's process
/// group, session and signal dispositions (`fork`); otherwise it starts its own session.
///
/// # Arguments
/// * `pid` - New process ID.
/// * `ppid` - Parent process ID.
/// * `tid` - Initial thread ID.
/// * `inherit_from` - Optional parent process ID to inherit signal dispositions and IDs from.
pub fn register_process(pid: u64, ppid: u64, tid: u64, inherit_from: Option<u64>) {
    // wave8 GX2: a desktop process's child belongs to the desktop (`lx::desktop`)
    match inherit_from {
        Some(parent) => crate::lx::desktop::inherit(parent, pid),
        None => crate::lx::desktop::root_started(pid),
    }
    let mut procs = PROCS.lock();
    let (pgid, sid, actions, mask, groups, cgroup, ns, oom_score_adj) = match inherit_from.and_then(|p| procs.get(&p)) {
        Some(parent) => {
            let mask = parent.threads.values().next().map(|t| t.mask).unwrap_or(0);
            (parent.pgid, parent.sid, parent.actions, mask, parent.groups.clone(), parent.cgroup.clone(), parent.ns.for_child(pid), (parent.oom_score_adj, parent.personality, parent.abac))
        }
        // Started by the kernel (the console shell): the console login's subject
        None => (pid, pid, [SigAction::default(); NSIG + 1], 0, Vec::new(), None, super::ns::Ns::default(), (0, 0, super::abac::console_subject())),
    };
    let (oom_score_adj, personality, abac) = oom_score_adj;
    let mut threads = BTreeMap::new();
    threads.insert(tid, ThreadSig { mask, ..ThreadSig::default() });
    procs.insert(
        pid,
        alloc::boxed::Box::new(Process {
            pid,
            ppid,
            pgid,
            sid,
            actions,
            pending: 0,
            rt_queue: alloc::collections::VecDeque::new(),
            threads,
            exit_status: None,
            zombie: false,
            vfork_released: false,
            stopped: false,
            stop_sig: 0,
            groups,
            stop_reported: false,
            continued: false,
            cgroup,
            senders: [SigSender::default(); NSIG + 1],
            start_time: crate::arch::pit::ticks() * 100 / crate::arch::pit::frequency_hz().max(1),
            exit_cred: (0, 0),
            dead_ticks: (0, 0),
            child_ticks: (0, 0),
            dead_faults: [0; 2],
            child_faults: [0; 2],
            ns,
            oom_score_adj,
            abac,
            personality,
            fs_peer: 0,
            sigsys_threads: Vec::new(),
        }),
    );
    // wave13 GFC begin: EVFILT_PROC NOTE_FORK (one relaxed load while no kqueue watches)
    if let Some(parent) = inherit_from {
        crate::personality::fbsd_kq::on_fork(parent, pid);
    }
    // wave13 GFC end
    // wave13 GKW: the program's object (outside the process table's lock: it reads the table)
    drop(procs);
    if let Some(parent) = inherit_from {
        crate::lx::magic::on_fork(parent, pid);
    }
}

/// Records that process `pid` shares process `peer`'s root and working directory.
///
/// # Arguments
/// * `pid` - Process created with `CLONE_FS`.
/// * `peer` - Its creator.
pub fn set_fs_peer(pid: u64, peer: u64) {
    if let Some(p) = PROCS.lock().get_mut(&pid) {
        p.fs_peer = peer;
    }
}

/// Adds a thread to an existing process (inherits the creating thread's mask).
///
/// # Arguments
/// * `pid` - Process ID to add the thread to.
/// * `tid` - New thread ID.
/// * `creator` - Thread ID of the creating thread to inherit mask from.
pub fn register_thread(pid: u64, tid: u64, creator: u64) {
    let mut procs = PROCS.lock();
    if let Some(p) = procs.get_mut(&pid) {
        let mask = p.threads.get(&creator).map(|t| t.mask).unwrap_or(0);
        p.threads.insert(tid, ThreadSig { mask, ..ThreadSig::default() });
    }
}

/// Records the exit status for a whole process (`exit_group`, fatal signal).
///
/// # Arguments
/// * `pid` - Process ID exiting.
/// * `status` - Encoded exit status.
pub fn set_exit_status(pid: u64, status: i32) {
    if let Some(p) = PROCS.lock().get_mut(&pid) {
        if p.exit_status.is_none() {
            p.exit_status = Some(status);
        }
    }
}

/// CPU time of process `pid`, in timer ticks: `(user, system, children's user, children's
/// system)`. Its live threads, those that exited, and the children it waited for.
pub fn cpu_times(pid: u64) -> (u64, u64, u64, u64) {
    let (run, sys) = crate::task::SCHEDULER.lock().process_cpu(pid);
    let (dead, child) = PROCS.lock().get(&pid).map_or(((0, 0), (0, 0)), |p| (p.dead_ticks, p.child_ticks));
    let (run, sys) = (run + dead.0, sys + dead.1);
    (run - sys.min(run), sys, child.0 - child.1.min(child.0), child.1)
}

/// w30-n: the page faults of process `pid` (`/proc/<pid>/stat` fields 10-13, `getrusage`):
/// `[minor, major, children's minor, children's major]`, its live threads' and its exited
/// threads'; the children's are those it waited for.
pub fn fault_counts(pid: u64) -> [u64; 4] {
    // (review 1: the exited threads' counts read under the scheduler's lock too: a thread's
    // exit moves its counts from live to dead under that lock, so none is counted twice or
    // missed, and the value never goes down)
    let sched = crate::task::SCHEDULER.lock();
    let live = sched.process_faults(pid);
    let (dead, child) = PROCS.lock().get(&pid).map_or(([0; 2], [0; 2]), |p| (p.dead_faults, p.child_faults));
    drop(sched);
    let (all, maj) = (live[0] + dead[0], live[1] + dead[1]);
    [all - maj.min(all), maj, child[0] - child[1].min(child[0]), child[1]]
}

/// w30-n: the page faults `[all, major]` of thread `tid` of process `pid`, which is
/// exiting: they stay the process's (called by the scheduler before [`thread_exited`]).
pub fn thread_faults_exited(pid: u64, faults: [u64; 2]) {
    if let Some(p) = PROCS.lock().get_mut(&pid) {
        p.dead_faults[0] += faults[0];
        p.dead_faults[1] += faults[1];
    }
}

/// Timer ticks in clock ticks (`USER_HZ`, 100 per second), the unit of `times` and `/proc`.
pub fn to_clock_ticks(ticks: u64) -> u64 {
    ticks * 100 / crate::arch::pit::frequency_hz().max(1)
}

/// w31-s review 1: whether thread `tid` of process `tgid` is alive: lx-sec asks it (through
/// `SYS_LX_PROC_INFO` with a tid) for its kept thread keyrings after a restart and in its
/// periodic prune of the keyrings of ended threads (about once a second).
pub fn thread_alive(tgid: u64, tid: u64) -> bool {
    PROCS.lock().get(&tgid).is_some_and(|p| p.threads.contains_key(&tid))
}

/// Called by the scheduler when thread `tid` of process `pid` dies. When the last thread
/// is gone the process becomes a zombie, its children are re-parented, and its parent
/// receives `SIGCHLD` (or the zombie is discarded if no Linux parent will wait for it).
///
/// # Arguments
/// * `pid` - Process ID of the exiting thread.
/// * `tid` - Thread ID that exited.
/// * `run`, `sys` - The thread's CPU time (ticks, and those in the kernel), kept by the process.
/// * `cred` - The thread's real and saved uid (a zombie's, for signal permission checks).
pub fn thread_exited(pid: u64, tid: u64, run: u64, sys: u64, cred: (u32, u32)) {
    super::mount::forget_thread(tid);
    #[cfg(target_os = "uefi")]
    super::ioacct::TABLE.thread_exited(pid, tid); // wave13 G13C: its I/O counts stay the process's
    // wave10 G7b-1: an approval lx-proc left for this thread goes with it
    crate::lx::proc::clear_approval(tid);
    crate::lx::magic::forget_thread(tid); // wave13 GKW: its magic-link marks and kept texts
    crate::personality::mac_workq::thread_gone(pid, tid); // wave15 GO: a workqueue worker ends
    super::ns::thread_gone(tid); // w26-k: its own network namespace
    let mut procs = PROCS.lock();
    let (ppid, now_zombie) = match procs.get_mut(&pid) {
        Some(p) => {
            p.threads.remove(&tid);
            // (w27-c review 1, K9: the last thread a seccomp KILL_THREAD ended: SIGSYS)
            if let Some(i) = p.sigsys_threads.iter().position(|t| *t == tid) {
                p.sigsys_threads.swap_remove(i);
                if p.threads.is_empty() && p.exit_status.is_none() {
                    p.exit_status = Some(31);
                }
            }
            p.exit_cred = cred;
            p.dead_ticks.0 += run;
            p.dead_ticks.1 += sys;
            if p.threads.is_empty() && !p.zombie {
                p.zombie = true;
                p.vfork_released = true;
                super::pidfd::EXIT_WQ.wake_all();
                if p.exit_status.is_none() {
                    p.exit_status = Some(0);
                }
                (p.ppid, true)
            } else {
                (p.ppid, false)
            }
        }
        None => return,
    };
    let status = procs.get(&pid).and_then(|p| p.exit_status).unwrap_or(0);
    if let Some(tracer) = super::ptrace::on_thread_exit(pid, tid, status, ppid) {
        if let Some(t) = procs.get_mut(&tracer) {
            t.pending |= bit(SIGCHLD);
        }
        crate::task::wait::wake_process_deferred(tracer);
        super::pidfd::EXIT_WQ.wake_all();
    }
    if !now_zombie {
        return;
    }
    // wave13 G13C: the process's I/O counts go to its parent (Linux: at the reap)
    #[cfg(target_os = "uefi")]
    super::ioacct::TABLE.process_ended(pid, &[], if procs.contains_key(&ppid) { ppid } else { 0 });
    // The Linux server forgets the process (its keyrings)
    crate::lx::note(crate::ipc::protocol::LX_NOTE_EXIT, pid, 0, 0);
    // wave10 G7b-1: its prctl records go
    crate::lx::proc::attrs_on_exit(pid);
    // wave7 G7-3 begin: the last live process of a mount namespace: vfs-server drops its table
    let mnt = procs.get(&pid).map_or(0, |p| p.ns.mnt);
    if mnt != 0 && !procs.values().any(|p| !p.zombie && p.ns.mnt == mnt) {
        super::ns::note_mntns(mnt, crate::ipc::protocol::LX_MNTNS_GONE);
    }
    // wave7 G7-3 end
    // wave13 GFX: the last live process of a network namespace no jail holds: its stack goes
    let net = procs.get(&pid).map_or(0, |p| p.ns.net);
    if net != 0 && !procs.values().any(|p| !p.zombie && p.ns.net == net) && !crate::personality::fbsd_jail::holds_net(net) && !super::ns::net_held_extra(net) {
        super::ns::note_netns_gone(net);
    }
    super::locks::process_exited(pid);
    super::limits::on_exit(pid);
    crate::personality::fbsd_kq::on_exit(pid, status); // wave12 GFN: EVFILT_PROC NOTE_EXIT
    if super::admin::acct_on() {
        let (start, status) = procs.get(&pid).map_or((0, 0), |p| (p.start_time, p.exit_status.unwrap_or(0)));
        let (ticks, faults) = super::perf::own_ticks(pid);
        super::admin::on_exit(pid, ppid, start, status, ticks, faults);
    }
    if super::perf::active() {
        // Its counts go to ancestors counting their descendants
        let mut ancestors = Vec::new();
        let mut at = ppid;
        while at != 0 && ancestors.len() < 64 {
            ancestors.push(at);
            at = procs.get(&at).map_or(0, |p| if p.ppid == at { 0 } else { p.ppid });
        }
        super::perf::exited(pid, &ancestors);
    }
    for (tgid, t) in super::ptrace::on_tracer_exit(pid) {
        if let Some(th) = procs.get_mut(&tgid).and_then(|q| q.threads.get_mut(&t)) {
            th.pending |= bit(SIGKILL);
        }
        crate::task::wait::wake_process_deferred(tgid);
    }
    super::misc::forget_process(pid);
    super::ptimer::forget_process(pid);
    super::aio::forget_process(pid);
    super::sysv::forget_process(pid, true);
    let ns_inner = procs.get(&pid).and_then(|p| p.ns.pid_inits.last().copied()); // wave17 G17-A review
    // The init of a PID namespace takes the namespace with it
    if procs.get(&pid).is_some_and(|p| p.ns.pid_inits.last() == Some(&pid)) {
        // (wave17 G17-A: the processes the namespace's view holds)
        let ns = ProcView::new(Some(pid), 0);
        let members: Vec<u64> = procs.values().filter(|q| q.pid != pid && !q.zombie && ns.sees(&*procs, q.pid)).map(|q| q.pid).collect();
        for m in members {
            if let Some(q) = procs.get_mut(&m) {
                q.pending |= bit(SIGKILL);
            }
            crate::task::wait::wake_process_deferred(m);
        }
    }
    // Orphans are adopted by "init" (pid 1); zombies of init are reaped at once.
    // wave13 GFC begin: ... unless a living ancestor is a reaper (Linux
    // PR_SET_CHILD_SUBREAPER, FreeBSD PROC_REAP_ACQUIRE): the nearest one adopts them, gets
    // SIGCHLD for a zombie among them and reaps them itself. The walk stops at the init of
    // the dying process's PID namespace, which adopts them otherwise (as on Linux).
    let ns_init = procs.get(&pid).and_then(|p| p.ns.pid_inits.last().copied()).filter(|&i| i != pid && procs.get(&i).is_some_and(|p| !p.zombie));
    let reaper = {
        let (mut at, mut found) = (ppid, ns_init.unwrap_or(1));
        for _ in 0..256 {
            if Some(at) == ns_init {
                break;
            }
            match procs.get(&at) {
                Some(p) if at > 1 => {
                    if !p.zombie && crate::lx::proc::proc_attrs(at).subreaper {
                        found = at;
                        break;
                    }
                    if p.ppid == at {
                        break;
                    }
                    at = p.ppid;
                }
                _ => break,
            }
        }
        found
    };
    // (a reaper that ignores SIGCHLD or set SA_NOCLDWAIT gets no zombies: reaped at once,
    // as the normal exit path does)
    let reaper_autoreaps = reaper == 1
        || procs.get(&reaper).is_none_or(|r| r.actions[SIGCHLD as usize].handler == SIG_IGN || r.actions[SIGCHLD as usize].flags & SA_NOCLDWAIT != 0);
    // wave13 GFC end
    let orphans: Vec<u64> = procs.values().filter(|c| c.ppid == pid).map(|c| c.pid).collect();
    // w30-k: the groups this exit may orphan (Linux exit_notify and reparent_leader): its own,
    // when its parent links it to the session, and each child's other group in the session
    let orphan_groups = groups_this_exit_may_orphan(&procs, pid, ppid, &orphans);
    for c in orphans {
        let reap = procs.get(&c).map_or(false, |c| c.zombie);
        if reap && reaper_autoreaps {
            procs.remove(&c);
        } else if let Some(child) = procs.get_mut(&c) {
            child.ppid = reaper;
            super::ident_changed();
            // wave13 GFC: a zombie handed to a reaper is its to wait for
            if reap {
                if let Some(r) = procs.get_mut(&reaper) {
                    r.pending |= bit(SIGCHLD);
                }
                crate::personality::fbsd_kq::count_signal(reaper, SIGCHLD);
                crate::task::wait::wake_process_deferred(reaper);
            }
        }
    }
    hup_orphaned_stopped_groups(&mut procs, pid, &orphan_groups);
    // SA_NOCLDWAIT: the parent gets SIGCHLD but no zombie (Linux's autoreap)
    let mut autoreap = false;
    match procs.get_mut(&ppid) {
        Some(parent) if !parent.zombie => {
            let ign = parent.actions[SIGCHLD as usize].handler == SIG_IGN;
            if ign {
                procs.remove(&pid);
            } else {
                autoreap = parent.actions[SIGCHLD as usize].flags & SA_NOCLDWAIT != 0;
                // The details go with the signal, as on Linux (the child may be reaped before
                // the handler runs): CLD_EXITED, CLD_KILLED or CLD_DUMPED, pid, status
                parent.senders[SIGCHLD as usize] = chld_sender(match status & 0x7f {
                    0 => (1, pid, (status >> 8) & 0xff),
                    sig if status & 0x80 != 0 => (3, pid, sig),
                    sig => (2, pid, sig),
                });
                parent.pending |= bit(SIGCHLD);
                crate::personality::fbsd_kq::count_signal(ppid, SIGCHLD); // wave12 GFN: EVFILT_SIGNAL
                // This runs under the scheduler lock (task exit): wake the parent later
                crate::task::wait::wake_process_deferred(ppid);
            }
        }
        // Parent 0 is the Hydra shell, which reads the status itself (see `take_status`)
        _ if ppid == 0 => {}
        _ => {
            procs.remove(&pid);
        }
    }
    if autoreap {
        procs.remove(&pid);
    }
    // (wave17 G17-A review: reaped at once, the last of a PID namespace frees its numbers)
    if !procs.contains_key(&pid) {
        crate::lx::procview_kernel::note_gone(&procs, ns_inner);
    }
    // wave15 GN: macOS registration, semaphores, psynch objects (after the process table is
    // let go: mac_thread's tables never nest with it)
    drop(procs);
    crate::personality::mac_thread::on_exit(pid);
    crate::personality::mac_workq::on_exit(pid); // wave15 GO: macOS workqueue (a leaf lock, no table held)
}

/// w27-c: signal state of every Linux process with pending signals or more than one
/// thread, for the NMI task dump: pid, parent, process-wide pending signals, then each
/// thread's mask and pending signals. Skipped when another CPU holds the table.
#[cfg(target_os = "uefi")]
pub fn dump_signals() {
    let Some(procs) = PROCS.try_lock() else {
        crate::console::serial_write("[sig] process table locked\n");
        return;
    };
    for p in procs.values() {
        let mut s = alloc::format!("[sig] pid {} ppid {} z {} pend {:#x} chld {:#x}/{:#x}", p.pid, p.ppid, p.zombie as u8, p.pending, p.actions[SIGCHLD as usize].handler, p.actions[SIGCHLD as usize].flags);
        for (tid, t) in &p.threads {
            s.push_str(&alloc::format!(" {}:m{:#x}/p{:#x}", tid, t.mask, t.pending));
        }
        s.push('\n');
        crate::console::serial_write(&s);
    }
}

/// Whether process `pid` is the init of its PID namespace (`clone(CLONE_PARENT)` is
/// refused there, as on Linux: init's siblings would have no reaper in the namespace).
pub fn is_pid_ns_init(pid: u64) -> bool {
    PROCS.lock().get(&pid).map_or(false, |p| p.ns.pid_inits.last() == Some(&pid))
}

/// Reaps a zombie started from the Hydra shell, returning its `wait` status.
///
/// # Arguments
/// * `pid` - Target process ID to reap.
///
/// # Returns
/// `Some(status)` if the process was a zombie and was reaped, or `None`.
pub fn take_status(pid: u64) -> Option<i32> {
    let mut procs = PROCS.lock();
    match procs.get(&pid) {
        Some(p) if p.zombie => {
            let p = procs.remove(&pid)?;
            crate::lx::procview_kernel::note_gone(&procs, p.ns.pid_inits.last().copied()); // wave17 G17-A review
            p.exit_status
        }
        _ => None,
    }
}

impl Process {
    /// Returns the number of threads of this process still running.
    ///
    /// # Returns
    /// Count of currently active threads in this process.
    pub fn threads_alive(&self) -> usize {
        self.threads.len()
    }

    /// Returns the IDs of this process's running threads, in ascending order.
    ///
    /// # Returns
    /// Thread IDs (`tid`) of every live thread.
    pub fn thread_ids(&self) -> Vec<u64> {
        self.threads.keys().copied().collect()
    }

    /// w27-c: its tasks (the threads it records; one at least), for `pids.current`.
    pub fn thread_count(&self) -> u64 {
        self.threads.len().max(1) as u64
    }

    /// w26-k: whether `tid` is one of its live threads.
    pub fn has_thread(&self, tid: u64) -> bool {
        self.threads.contains_key(&tid)
    }
}

/// Retrieves the list of supplementary group IDs for the calling process.
///
/// # Arguments
/// * `size` - Maximum number of group IDs that can be stored in `list`. If 0, returns the count.
/// * `list` - User pointer to array of `gid_t` (`u32`).
///
/// # Returns
/// Number of group IDs on success, or a negative Linux error code on failure.
pub fn sys_getgroups(size: u64, list: u64) -> i64 {
    let (_, pid) = current_ids();
    let groups = PROCS.lock().get(&pid).map(|p| p.groups.clone()).unwrap_or_default();
    if size == 0 {
        return groups.len() as i64;
    }
    if (size as usize) < groups.len() {
        return EINVAL;
    }
    let bytes: Vec<u8> = groups.iter().flat_map(|g| g.to_le_bytes()).collect();
    if !bytes.is_empty() && !write_bytes(list, &bytes) {
        return EFAULT;
    }
    groups.len() as i64
}

/// The processes the caller sees (`/proc`, the macOS process list), by their view IDs:
/// those of its process view, its PID namespace and its jail (zombies included, as on
/// Linux).
pub fn visible_pids() -> Vec<u64> {
    let view = ProcView::current();
    view.list(&*PROCS.lock())
}

/// The calling process's supplementary groups.
pub fn supplementary_groups() -> Vec<u32> {
    let (_, pid) = current_ids();
    PROCS.lock().get(&pid).map(|p| p.groups.to_vec()).unwrap_or_default()
}

/// The access-control subject of process `pid` (0: none).
pub fn abac_subject(pid: u64) -> u32 {
    PROCS.lock().get(&pid).map_or(0, |p| p.abac)
}

/// Sets process `pid`'s access-control subject; `false` if there is no such process.
pub fn set_abac_subject(pid: u64, subject: u32) -> bool {
    PROCS.lock().get_mut(&pid).filter(|p| !p.zombie).map(|p| p.abac = subject).is_some()
}

/// Checks whether `gid` is present in the calling process's supplementary groups.
///
/// # Arguments
/// * `gid` - Group ID to check.
///
/// # Returns
/// `true` if `gid` is in supplementary groups, `false` otherwise.
pub fn in_supplementary_groups(gid: u32) -> bool {
    let (_, pid) = current_ids();
    PROCS.lock().get(&pid).map_or(false, |p| p.groups.contains(&gid))
}

/// Number of Linux processes (live and zombie), for `sysinfo`.
///
/// # Returns
/// Total count of registered Linux processes.
pub fn process_count() -> usize {
    PROCS.lock().len()
}

/// Returns the parent process ID of the calling process.
///
/// # Returns
/// Parent process ID as `i64`.
pub fn getppid() -> i64 {
    let view = ProcView::current();
    let (_, pid) = current_ids();
    let procs = PROCS.lock();
    let Some(me) = procs.get(&pid) else { return 1 };
    // wave17 G17-A: outward: a parent outside the caller's view (the init's, one left
    // behind by setns or unshare, one outside its jail) is 0
    view.outward(&*procs, me.ppid) as i64
}

/// Returns the process group ID of `target` (or the caller when `target == 0`).
///
/// # Arguments
/// * `target` - Process ID to query, or `0` for the calling process.
///
/// # Returns
/// Process group ID on success, or negative error code (`-ESRCH`).
pub fn getpgid(target: u64) -> i64 {
    let view = ProcView::current();
    let (_, pid) = current_ids();
    let procs = PROCS.lock();
    // wave17 G17-A: inward for the process named, outward for its group
    let target = if target == 0 { Some(pid) } else { view.inward(&*procs, target) };
    match target.and_then(|t| procs.get(&t)) {
        Some(p) => view.outward(&*procs, p.pgid) as i64,
        None => ESRCH,
    }
}

/// Thread IDs of process `pid` (just `pid` itself if the process has no thread records).
///
/// # Arguments
/// * `pid` - Process ID.
///
/// # Returns
/// Thread IDs in ascending order.
pub fn thread_ids_of(pid: u64) -> Vec<u64> {
    let ids = PROCS.lock().get(&pid).map(|p| p.thread_ids()).unwrap_or_default();
    if ids.is_empty() { alloc::vec![pid] } else { ids }
}

/// Returns `true` if process `pid` is in the process table (alive or a zombie).
///
/// # Arguments
/// * `pid` - Process ID to query.
///
/// # Returns
/// `true` if the process exists in the table, `false` otherwise.
pub fn process_exists(pid: u64) -> bool {
    PROCS.lock().contains_key(&pid)
}

/// Returns `true` if process `pid` has exited (a zombie, or already reaped). Never waits long:
/// reports `false` if the table stays busy (its holder may be the caller).
///
/// # Arguments
/// * `pid` - Process ID to query.
///
/// # Returns
/// `true` if the process has exited or does not exist, `false` if running or table busy.
pub fn has_exited(pid: u64) -> bool {
    // The table is busy only briefly: wait a little for it rather than answer "running" at
    // once (a pidfd poll that re-checks after the exit's wakeup and sees "running" sleeps
    // for ever: the wakeup does not come again)
    for _ in 0..1 << 16 {
        if let Some(p) = PROCS.try_lock() {
            return p.get(&pid).map_or(true, |p| p.zombie);
        }
        core::hint::spin_loop();
    }
    false
}

/// [`has_exited`] for a caller that holds no process-table lock: waits for the table, so
/// the answer is never a busy table's "running".
pub fn has_exited_locked(pid: u64) -> bool {
    PROCS.lock().get(&pid).map_or(true, |p| p.zombie)
}

/// Returns the `(sid, pgid)` session and process group of `pid`.
///
/// # Arguments
/// * `pid` - Process ID to query.
///
/// # Returns
/// `Some((sid, pgid))` if found, or `None`.
pub fn session_of(pid: u64) -> Option<(u64, u64)> {
    crate::lx::proc::task_pgrp(pid).map(|p| (p.sid, p.pgid))
}

/// Resets handled signals of `pid` to their default action (ignored ones stay ignored).
///
/// # Arguments
/// * `pid` - Process ID whose handlers are being reset.
pub fn reset_handlers(pid: u64) {
    if let Some(p) = PROCS.lock().get_mut(&pid) {
        for a in p.actions.iter_mut() {
            if a.handler != SIG_IGN {
                *a = SigAction::default();
            }
        }
    }
}

/// Resets signal dispositions across `execve` (handled signals return to default).
///
/// # Arguments
/// * `pid` - Process ID undergoing execution reset.
pub fn exec_reset(pid: u64) {
    crate::personality::fbsd_kq::on_exec(pid); // wave13 GFC: EVFILT_PROC NOTE_EXEC
    super::misc::forget_process(pid);
    super::ptimer::forget_process(pid);
    super::sysv::forget_process(pid, false);
    if let Some(p) = PROCS.lock().get_mut(&pid) {
        for a in p.actions.iter_mut() {
            if a.handler != SIG_IGN {
                *a = SigAction::default();
            }
        }
        p.vfork_released = true;
        for t in p.threads.values_mut() {
            t.alt_flags = SS_DISABLE;
            t.alt_sp = 0;
            t.alt_size = 0;
        }
    }
}

/// Returns `true` when a `vfork` parent may continue (the child has `exec`'ed or exited).
///
/// # Arguments
/// * `child` - Child process ID.
///
/// # Returns
/// `true` if vfork parent is released, `false` otherwise.
pub fn vfork_released(child: u64) -> bool {
    PROCS.lock().get(&child).map_or(true, |p| p.vfork_released)
}

// ----------------------------------------------------------------------
// Sending signals
// ----------------------------------------------------------------------

/// Returns `true` if `sig`'s default disposition (`SIG_DFL`) is to be ignored.
///
/// # Arguments
/// * `sig` - Signal number.
///
/// # Returns
/// `true` if default action is ignore, `false` otherwise.
fn default_ignored(sig: u32) -> bool {
    matches!(sig, SIGCHLD | SIGURG | SIGWINCH | SIGCONT)
}

/// w30-k: the process groups the exit of `pid` (parent `ppid`, children `children`) may
/// orphan: its own, if its parent is in another group of its session (it linked the group to
/// the session), and each child's, if that is another group of the same session (Linux
/// exit_notify and reparent_leader).
fn groups_this_exit_may_orphan(procs: &BTreeMap<u64, alloc::boxed::Box<Process>>, pid: u64, ppid: u64, children: &[u64]) -> Vec<u64> {
    let mut out = Vec::new();
    let Some(me) = procs.get(&pid) else { return out };
    if procs.get(&ppid).is_some_and(|q| !q.zombie && q.pgid != me.pgid && q.sid == me.sid) {
        out.push(me.pgid);
    }
    for c in children.iter().filter_map(|c| procs.get(c)) {
        if !c.zombie && c.pgid != me.pgid && c.sid == me.sid && !out.contains(&c.pgid) {
            out.push(c.pgid);
        }
    }
    out
}

/// w30-k: whether group `pgid` is orphaned (POSIX; Linux will_become_orphaned_pgrp): no live
/// member other than `gone` has a live parent, other than `gone` and init (pid 1), in another
/// group of its session. `gone` 0: none left out. (The terminal's background-read EIO,
/// `lx::proc::pgrp_orphaned`, and the hang-up at an exit use this one rule.)
pub fn group_orphaned_in(procs: &BTreeMap<u64, alloc::boxed::Box<Process>>, pgid: u64, gone: u64) -> bool {
    !procs.values().filter(|p| p.pgid == pgid && !p.zombie && (gone == 0 || p.pid != gone)).any(|p| {
        p.ppid != 1 && (gone == 0 || p.ppid != gone) && procs.get(&p.ppid).is_some_and(|q| !q.zombie && q.pgid != pgid && q.sid == p.sid)
    })
}

/// w30-k: Linux's kill_orphaned_pgrp: each of `groups` that the exit of `gone` left orphaned
/// (no live member has a live parent, other than init, in another group of its session) and
/// that has a stopped member gets `SIGHUP` and then `SIGCONT`. Without it such a member
/// stayed stopped for ever (sudo at its password prompt in the group of `timeout`, stopped
/// by SIGTTIN with it, after timeout was killed). Runs under the process table lock (and
/// the scheduler lock at a task exit): the members are woken later.
fn hup_orphaned_stopped_groups(procs: &mut BTreeMap<u64, alloc::boxed::Box<Process>>, gone: u64, groups: &[u64]) {
    const SIGHUP: u32 = 1;
    for &pgid in groups {
        let members: Vec<u64> = procs.values().filter(|p| p.pgid == pgid && !p.zombie && p.pid != gone).map(|p| p.pid).collect();
        if !group_orphaned_in(procs, pgid, gone) || !members.iter().any(|m| procs[m].stopped) {
            continue;
        }
        if super::TRACE_SYSCALLS.load(core::sync::atomic::Ordering::Relaxed) {
            crate::kprintln!("[signal] group {} orphaned by the exit of {} with stopped members: SIGHUP, SIGCONT", pgid, gone);
        }
        let mut resumed = Vec::new();
        for m in &members {
            let Some(p) = procs.get_mut(m) else { continue };
            p.pending &= !STOP_MASK;
            for t in p.threads.values_mut() {
                t.pending &= !STOP_MASK;
            }
            // (from the kernel, as Linux's SEND_SIG_PRIV: si_code SI_KERNEL, no sender; one
            // already pending keeps its own sender, as Linux keeps the first)
            for sig in [SIGHUP, SIGCONT] {
                if p.pending & bit(sig) == 0 {
                    p.senders[sig as usize] = SigSender { code: 0x80, ..SigSender::default() };
                }
            }
            p.pending |= bit(SIGHUP) | bit(SIGCONT);
            if p.stopped {
                p.stopped = false;
                p.continued = true;
                resumed.push((p.ppid, p.pid));
            }
            crate::personality::fbsd_kq::count_signal(*m, SIGHUP);
            crate::personality::fbsd_kq::count_signal(*m, SIGCONT);
            crate::task::wait::wake_process_deferred(*m);
        }
        if !resumed.is_empty() {
            super::pidfd::EXIT_WQ.wake_all(); // WCONTINUED waiters
        }
        for (ppid, m) in resumed {
            notify_parent_stop(procs, ppid, Some((6, m, SIGCONT as i32))); // CLD_CONTINUED
        }
        // (as post_process: a traced member's listening stop ends too; its wait queue
        // only defers the wakeups)
        for m in &members {
            super::ptrace::on_sigcont(*m);
        }
    }
}

/// Returns `true` if `sig` is a job-control stop signal (`SIGSTOP`, `SIGTSTP`, `SIGTTIN`, `SIGTTOU`).
///
/// # Arguments
/// * `sig` - Signal number.
///
/// # Returns
/// `true` if signal causes job control stop, `false` otherwise.
fn is_stop_signal(sig: u32) -> bool {
    matches!(sig, SIGSTOP | SIGTSTP | SIGTTIN | SIGTTOU)
}

/// Bitmask of all job-control stop signals.
const STOP_MASK: u64 = (1 << (SIGSTOP - 1)) | (1 << (SIGTSTP - 1)) | (1 << (SIGTTIN - 1)) | (1 << (SIGTTOU - 1));
/// `sigaction` flag for `SIGCHLD`: do not generate `SIGCHLD` when children stop or continue.
const SA_NOCLDSTOP: u64 = 1;
/// `SA_NOCLDWAIT`: children that exit do not become zombies.
const SA_NOCLDWAIT: u64 = 2;

/// Tells the parent of `child` about a job-control state change (unless it asked not to be).
///
/// # Arguments
/// * `procs` - Mutable reference to the process map.
/// * `ppid` - Parent process ID to notify.
fn notify_parent_stop(procs: &mut BTreeMap<u64, alloc::boxed::Box<Process>>, ppid: u64, info: Option<(i32, u64, i32)>) {
    if let Some(parent) = procs.get_mut(&ppid) {
        if parent.actions[SIGCHLD as usize].flags & SA_NOCLDSTOP == 0 {
            if let Some(i) = info {
                parent.senders[SIGCHLD as usize] = chld_sender(i);
            }
            parent.pending |= bit(SIGCHLD);
            crate::task::wait::wake_process_deferred(ppid);
        }
    }
}

/// Unblocks all sleeping threads belonging to process `pid`.
///
/// # Arguments
/// * `pid` - Process ID whose threads should be woken.
fn wake_process(pid: u64) {
    let mut sched = crate::task::SCHEDULER.lock();
    sched.unblock_group(pid);
}

/// Posts `sig` to process `pid` (process-directed).
///
/// # Arguments
/// * `pid` - Destination process ID.
/// * `sig` - Signal number to post.
///
/// # Returns
/// `true` if signal was posted, `false` if process does not exist or has terminated.
pub fn post_process(pid: u64, sig: u32) -> bool {
    {
        let mut procs = PROCS.lock();
        let mut resumed_ppid = None;
        match procs.get_mut(&pid) {
            Some(p) if !p.zombie => {
                if sig == SIGCONT {
                    p.pending &= !STOP_MASK;
                    for t in p.threads.values_mut() {
                        t.pending &= !STOP_MASK;
                    }
                    if p.stopped {
                        p.stopped = false;
                        p.continued = true;
                        resumed_ppid = Some(p.ppid);
                        super::pidfd::EXIT_WQ.wake_all(); // WCONTINUED waiters
                    }
                } else if is_stop_signal(sig) {
                    p.pending &= !bit(SIGCONT);
                }
                if sig != 0 {
                    p.pending |= bit(sig);
                }
            }
            _ => return false,
        }
        crate::personality::fbsd_kq::count_signal(pid, sig); // wave12 GFN: EVFILT_SIGNAL
        if let Some(ppid) = resumed_ppid {
            notify_parent_stop(&mut procs, ppid, Some((6, pid, SIGCONT as i32))); // CLD_CONTINUED
        }
    }
    if sig == SIGCONT {
        super::ptrace::on_sigcont(pid);
    }
    wake_process(pid);
    true
}

/// Returns `true` if the calling thread ignores or blocks `sig`.
///
/// # Arguments
/// * `sig` - Signal number.
///
/// # Returns
/// `true` if signal is blocked or ignored, `false` otherwise.
pub fn ignores_or_blocks(sig: u32) -> bool {
    let (tid, pid) = current_ids();
    PROCS.lock().get(&pid).map_or(true, |p| {
        let blocked = p.threads.get(&tid).map_or(0, |t| t.mask) & bit(sig) != 0;
        blocked || p.actions[sig as usize].handler == SIG_IGN
    })
}

/// w27-f: [`ignores_or_blocks`] for thread `tid` (tty-server's job-control check of a
/// caller): its process, whether it blocks or ignores `sig`, and whether it is in a PID
/// namespace of its own (its group numbers are not the terminal's); `None`: no such thread.
pub fn thread_ignores_or_blocks(tid: u64, sig: u32) -> Option<(u64, bool, bool)> {
    let procs = PROCS.lock();
    let pid = tgid_in(&procs, tid)?;
    let p = procs.get(&pid)?;
    let blocked = p.threads.get(&tid).map_or(0, |t| t.mask) & bit(sig) != 0;
    Some((pid, blocked || p.actions[sig as usize].handler == SIG_IGN, !p.ns.pid_inits.is_empty()))
}

/// Returns `true` if process `pid` is stopped by job control.
///
/// # Arguments
/// * `pid` - Process ID to query.
///
/// # Returns
/// `true` if stopped by job control, `false` otherwise.
pub fn is_stopped(pid: u64) -> bool {
    PROCS.lock().get(&pid).map_or(false, |p| p.stopped)
}

/// Stops the calling process (default action of a stop signal) and waits until it is
/// continued or killed.
///
/// # Arguments
/// * `sig` - Signal number causing the stop.
fn stop_current(sig: u32) {
    if super::TRACE_SYSCALLS.load(core::sync::atomic::Ordering::Relaxed) {
        crate::kprintln!("[signal] pid {} stopped by signal {}", current_ids().1, sig);
    }
    let (_, pid) = current_ids();
    {
        let mut procs = PROCS.lock();
        let ppid = match procs.get_mut(&pid) {
            Some(p) => {
                p.stopped = true;
                p.stop_sig = sig;
                p.stop_reported = false;
                p.continued = false;
                super::pidfd::EXIT_WQ.wake_all(); // WUNTRACED waiters
                p.ppid
            }
            None => return,
        };
        notify_parent_stop(&mut procs, ppid, Some((5, pid, sig as i32))); // CLD_STOPPED
    }
    wait_while_stopped();
}

/// Blocks the calling thread while its process is stopped (until `SIGCONT` or `SIGKILL`).
fn wait_while_stopped() {
    let (tid, pid) = current_ids();
    loop {
        let (stopped, killed) = match PROCS.lock().get(&pid) {
            Some(p) => {
                let t = p.threads.get(&tid).map_or(0, |t| t.pending);
                (p.stopped, (p.pending | t) & bit(SIGKILL) != 0)
            }
            None => (false, false),
        };
        if !stopped || killed {
            return;
        }
        crate::task::sleep_ticks(1);
    }
}

/// Posts `sig` to one specific thread `tid` within process `pid`.
///
/// # Arguments
/// * `pid` - Process ID containing the target thread.
/// * `tid` - Target thread ID.
/// * `sig` - Signal number to post.
///
/// # Returns
/// `true` if signal was posted, `false` if thread was not found.
pub fn post_thread(pid: u64, tid: u64, sig: u32) -> bool {
    {
        let mut procs = PROCS.lock();
        match procs.get_mut(&pid).and_then(|p| p.threads.get_mut(&tid)) {
            Some(t) => {
                if sig != 0 {
                    t.pending |= bit(sig);
                }
            }
            None => return false,
        }
        crate::personality::fbsd_kq::count_signal(pid, sig); // wave12 GFN: EVFILT_SIGNAL
    }
    wake_process(pid);
    true
}

/// First real-time signal number (the kernel's `SIGRTMIN`): these are queued, one entry
/// per send, instead of merging into one pending signal.
const SIGRTMIN: u32 = 32;
/// Most queued real-time signal instances per process (in place of `RLIMIT_SIGPENDING`).
const RT_QUEUE_MAX: usize = 4096;

/// Records `sender` as the origin of `sig` sent to process `p` (or its thread `tid`). A
/// real-time signal that is already pending queues it as a further instance.
///
/// # Returns
/// `false` if a real-time instance was dropped because the queue is full.
fn set_sender(p: &mut Process, tid: Option<u64>, sig: u32, sender: SigSender) -> bool {
    let pending = match tid {
        Some(t) => p.threads.get(&t).is_some_and(|t| t.pending & bit(sig) != 0),
        None => p.pending & bit(sig) != 0,
    };
    if sig >= SIGRTMIN && pending {
        if p.rt_queue.len() >= RT_QUEUE_MAX {
            return false;
        }
        p.rt_queue.push_back((tid, sig, sender));
        return true;
    }
    match tid {
        Some(t) => {
            if let Some(t) = p.threads.get_mut(&t) {
                t.senders[sig as usize] = sender;
            }
        }
        None => p.senders[sig as usize] = sender,
    }
    true
}

/// Takes the sender of `sig` being delivered to thread `tid` of process `pid` (the thread's
/// own record first, then the process's), and moves the next queued instance of a
/// real-time signal into its place, pending again. wave17 G17-A: the sender's ID is
/// outward for the receiver (its view ID there, 0 outside its view), asked of the table
/// the caller holds.
fn take_sender(procs: &mut BTreeMap<u64, alloc::boxed::Box<Process>>, pid: u64, tid: u64, sig: u32) -> SigSender {
    let Some(p) = procs.get_mut(&pid) else { return SigSender::default() };
    let mut sender = take_sender_raw(p, tid, sig);
    // wave16 GS: for the codes the kernel fills in itself: SI_USER, SI_TKILL and a child's
    // CLD_* (sigqueue's si_pid is the sender's own word)
    if sender.pid != 0 && (sender.code == 0 || sender.code == -6 || (sig == SIGCHLD && (1..=6).contains(&sender.code))) {
        let view = ProcView::of(&*procs, pid);
        sender.pid = view.outward(&*procs, sender.pid as u64) as u32;
    }
    sender
}

/// [`take_sender`] on the process record, the sender's system-wide ID.
fn take_sender_raw(p: &mut Process, tid: u64, sig: u32) -> SigSender {
    let own = p.threads.get_mut(&tid).and_then(|t| t.senders.0.as_mut()).map(|s| core::mem::take(&mut s[sig as usize]));
    let (sender, slot) = match own {
        Some(s) if s.pid != 0 || s.code != 0 => (s, Some(tid)),
        _ => (core::mem::take(&mut p.senders[sig as usize]), None),
    };
    if let Some(i) = p.rt_queue.iter().position(|&(t, s, _)| s == sig && t == slot) {
        let (_, _, next) = p.rt_queue.remove(i).unwrap_or_default();
        match slot {
            Some(t) => {
                if let Some(t) = p.threads.get_mut(&t) {
                    t.senders[sig as usize] = next;
                    t.pending |= bit(sig);
                }
            }
            None => {
                p.senders[sig as usize] = next;
                p.pending |= bit(sig);
            }
        }
    }
    sender
}

/// Records the calling process as the sender of `sig` to process `pid`, or to its thread
/// `tid` (`Some`), with `code`, for the `siginfo` its handler receives. glibc's handler for
/// the signal it uses to apply `setuid` to every thread ignores a signal not sent by its
/// own process with `tgkill`.
///
/// # Arguments
/// * `pid` - Receiving process ID.
/// * `tid` - Receiving thread, for a signal directed at one thread.
/// * `sig` - Signal number.
/// * `code` - `si_code` to report.
fn record_sender(pid: u64, tid: Option<u64>, sig: u32, code: i32) {
    if sig == 0 || sig as usize > NSIG {
        return;
    }
    let (_, me) = current_ids();
    let uid = crate::task::with_current_task_mut(|t| t.uid).unwrap_or(0);
    let sender = SigSender { code, pid: me as u32, uid, ..Default::default() };
    if let Some(p) = PROCS.lock().get_mut(&pid) {
        set_sender(p, tid, sig, sender);
    }
}

/// Whether `pid` is one of the system's driver processes (started by the supervisor to
/// serve a driver endpoint), which Linux signals never reach.
fn is_system_service(pid: u64) -> bool {
    crate::task::SCHEDULER.lock().with_process(pid, |t| t.service.is_some()).unwrap_or(false)
}

/// The live processes of process group `pgid`.
pub fn group_members(pgid: u64) -> Vec<u64> {
    crate::lx::proc::pgrp_members(pgid, None)
}

/// Posts `sig` to every process in process group `pgid`.
///
/// # Arguments
/// * `pgid` - Target process group ID.
/// * `sig` - Signal number to post.
///
/// # Returns
/// Number of processes to which the signal was delivered.
pub fn post_group(pgid: u64, sig: u32) -> usize {
    crate::lx::proc::pgrp_signal(pgid, None, sig)
}

/// Sends signal `sig` to a process or process group selected by `pid`.
///
/// # Arguments
/// * `pid` - Destination selector (>0: pid, 0: own group, -1: all processes, <-1: pgid).
/// * `sig` - Signal number to send.
///
/// # Returns
/// `0` on success, or a negative Linux error code on failure.
pub fn sys_kill(pid: i64, sig: u64) -> i64 {
    if sig as usize > NSIG {
        return EINVAL;
    }
    let sig = sig as u32;
    // wave17 G17-A: the IDs are the caller's view IDs (inward; one outside its view, a PID
    // namespace's or a jail's, names nothing: ESRCH); groups and kill(-1) reach only the
    // processes it sees
    let view = ProcView::current();
    let (_, me) = current_ids();
    let caller = Caller::current();
    // One process: it may be a zombie (signalling one succeeds and does nothing)
    if pid > 0 {
        let found = {
            let procs = PROCS.lock();
            view.inward(&*procs, pid as u64).map(|t| (t, procs.contains_key(&t)))
        };
        let Some((t, exists)) = found else { return ESRCH };
        // The system's driver processes are not Linux processes to signal (as kernel
        // threads are not on Linux)
        if is_system_service(t) {
            return EPERM;
        }
        if !exists {
            return ESRCH;
        }
        if !caller.may_signal(t, sig) {
            return EPERM;
        }
        record_sender(t, None, sig, SI_USER);
        post_process(t, sig);
        return 0;
    }
    let targets: Vec<u64> = {
        let procs = PROCS.lock();
        let seen = |t: u64| view.sees(&*procs, t);
        match pid {
            0 => {
                let pgid = procs.get(&me).map_or(me, |p| p.pgid);
                procs.values().filter(|p| p.pgid == pgid && !p.zombie && seen(p.pid)).map(|p| p.pid).collect()
            }
            // Every process but init and the caller (kill(2)); in a PID namespace, its
            // members but its init
            -1 => match view.init() {
                None => procs.keys().copied().filter(|&p| p != me && p > 1 && seen(p)).collect(),
                Some(init) => procs.keys().copied().filter(|&p| p != me && p != init && seen(p)).collect(),
            },
            // (a process group: numbered by the PID namespace, not hidden by a jail; its
            // members the caller sees get the signal, as FreeBSD's killpg)
            p if p < -1 => match view.inward_ns(&*procs, (-p) as u64) {
                Some(g) => procs.values().filter(|q| q.pgid == g && !q.zombie && seen(q.pid)).map(|q| q.pid).collect(),
                None => Vec::new(),
            },
            _ => Vec::new(),
        }
    };
    // kill(-1) passes over the driver processes
    let targets: Vec<u64> = targets.into_iter().filter(|&t| !is_system_service(t)).collect();
    if targets.is_empty() {
        return ESRCH;
    }
    // Linux: a group succeeds if one member got the signal (else the last error);
    // kill(-1) succeeds once there was any process to try, even if each refused
    let mut delivered = false;
    let mut last = ESRCH;
    for &t in &targets {
        if !caller.may_signal(t, sig) {
            last = EPERM;
            continue;
        }
        record_sender(t, None, sig, SI_USER);
        if post_process(t, sig) {
            delivered = true;
        } else {
            last = ESRCH;
        }
    }
    if delivered || pid == -1 {
        0
    } else {
        last
    }
}

/// Whether the calling process may send `sig` to process `target` (see
/// [`Caller::may_signal`]).
pub fn may_signal(target: u64, sig: u32) -> bool {
    Caller::current().may_signal(target, sig)
}

/// The calling process, as Linux's signal permission check sees it.
struct Caller {
    tgid: u64,
    uid: u32,
    euid: u32,
    cap_kill: bool,
}

impl Caller {
    fn current() -> Self {
        const CAP_KILL: u64 = 1 << 5;
        crate::task::with_current_task_mut(|t| Caller { tgid: t.tgid, uid: t.uid, euid: t.euid, cap_kill: t.caps.has(CAP_KILL) })
            .unwrap_or(Caller { tgid: 0, uid: 0, euid: 0, cap_kill: true })
    }

    /// Linux's `check_kill_permission`: a process may signal its own thread group; a
    /// process whose real or saved uid is the caller's real or effective uid; any process
    /// with `CAP_KILL`; and, with `SIGCONT`, any process of its session. Signal 0 is
    /// checked too.
    /// (wave17 G17-A: whether the caller sees `target` at all is the process view's
    /// question, asked first: `ESRCH`)
    fn may_signal(&self, target: u64, sig: u32) -> bool {
        if target == self.tgid || self.cap_kill {
            return true;
        }
        // A zombie keeps the credentials of its last thread
        let cred = crate::task::SCHEDULER.lock().with_process(target, |t| (t.uid, t.suid));
        let Some((uid, suid)) = cred.or_else(|| PROCS.lock().get(&target).map(|p| p.exit_cred)) else {
            return true; // gone: the caller reports ESRCH
        };
        if [self.uid, self.euid].iter().any(|&u| u == uid || u == suid) {
            return true;
        }
        sig == SIGCONT && {
            let procs = PROCS.lock();
            let sid = |p: u64| procs.get(&p).map(|p| p.sid);
            sid(self.tgid).is_some() && sid(self.tgid) == sid(target)
        }
    }
}

/// Sends signal `sig` to thread `tid` in thread group `pid`.
///
/// # Arguments
/// * `pid` - Target process (thread group), as the caller names it (its view ID).
/// * `tid` - Target thread, as the caller names it.
/// * `sig` - Signal number to send.
///
/// # Returns
/// `0` on success, or a negative Linux error code on failure.
pub fn sys_tgkill(pid: u64, tid: u64, sig: u64) -> i64 {
    // Linux: thread and thread group ids must be positive
    if sig as usize > NSIG || pid as i32 <= 0 || tid as i32 <= 0 {
        return EINVAL;
    }
    // wave17 G17-A: inward, both
    let view = ProcView::current();
    let ids = {
        let procs = PROCS.lock();
        view.inward(&*procs, pid).zip(view.inward(&*procs, tid))
    };
    let Some((pid, tid)) = ids else { return ESRCH };
    tgkill_sys(pid, tid, sig)
}

/// [`sys_tgkill`] with system-wide IDs.
fn tgkill_sys(pid: u64, tid: u64, sig: u64) -> i64 {
    if is_system_service(pid) {
        return EPERM;
    }
    let exists = PROCS.lock().get(&pid).is_some_and(|p| p.threads.contains_key(&tid));
    if !exists {
        return ESRCH;
    }
    if !Caller::current().may_signal(pid, sig as u32) {
        return EPERM;
    }
    record_sender(pid, Some(tid), sig as u32, SI_TKILL);
    if post_thread(pid, tid, sig as u32) {
        0
    } else {
        ESRCH
    }
}

/// Sends signal `sig` to thread `tid`.
///
/// # Arguments
/// * `tid` - Target thread ID, as the caller names it (its view ID).
/// * `sig` - Signal number to send.
///
/// # Returns
/// `0` on success, or a negative Linux error code on failure.
pub fn sys_tkill(tid: u64, sig: u64) -> i64 {
    if tid as i32 <= 0 {
        return EINVAL;
    }
    let view = ProcView::current();
    let found = {
        let procs = PROCS.lock();
        view.inward(&*procs, tid).and_then(|t| procs.values().find(|p| p.threads.contains_key(&t)).map(|p| (p.pid, t)))
    };
    match found {
        Some((pid, tid)) => tgkill_sys(pid, tid, sig),
        None => ESRCH,
    }
}

// ----------------------------------------------------------------------
// Dispositions and masks
// ----------------------------------------------------------------------

/// Safely prefaults and reads `N` consecutive 64-bit values from user address `ptr`.
///
/// # Arguments
/// * `ptr` - User virtual address to read from.
///
/// # Returns
/// `Some([u64; N])` on success, or `None` on fault.
fn read_u64s<const N: usize>(ptr: u64) -> Option<[u64; N]> {
    if !prefault_current(ptr, (N * 8) as u64, false) {
        return None;
    }
    let mut out = [0u64; N];
    for (i, v) in out.iter_mut().enumerate() {
        *v = unsafe { *((ptr + i as u64 * 8) as *const u64) };
    }
    Some(out)
}

/// Safely prefaults and writes `data` into user memory at `ptr`.
///
/// # Arguments
/// * `ptr` - User virtual address to write to.
/// * `data` - Byte slice to copy into user space.
///
/// # Returns
/// `true` on successful write, `false` on fault.
fn write_bytes(ptr: u64, data: &[u8]) -> bool {
    if !prefault_current(ptr, data.len() as u64, true) {
        return false;
    }
    unsafe { core::ptr::copy_nonoverlapping(data.as_ptr(), ptr as *mut u8, data.len()) };
    true
}

/// Inspects and/or updates the disposition for signal `sig`.
///
/// # Arguments
/// * `sig` - Signal number.
/// * `act` - User pointer to new `sigaction` struct, or `0`.
/// * `oact` - User pointer to store previous `sigaction` struct, or `0`.
/// * `size` - Size of the signal set (must be 8).
///
/// # Returns
/// `0` on success, or a negative Linux error code on failure.
pub fn sys_rt_sigaction(sig: u64, act: u64, oact: u64, size: u64) -> i64 {
    if size != 8 || sig == 0 || sig as usize > NSIG {
        return EINVAL;
    }
    let sig = sig as u32;
    let new = if act != 0 {
        if sig == SIGKILL || sig == SIGSTOP {
            return EINVAL;
        }
        match read_u64s::<4>(act) {
            Some([handler, flags, restorer, mask]) => Some(SigAction { handler, flags, restorer, mask }),
            None => return EFAULT,
        }
    } else {
        None
    };
    let old = match set_action(sig, new) {
        Ok(o) => o,
        Err(e) => return e,
    };
    if oact != 0 {
        let mut b = [0u8; 32];
        for (i, v) in [old.handler, old.flags, old.restorer, old.mask].iter().enumerate() {
            b[i * 8..i * 8 + 8].copy_from_slice(&v.to_le_bytes());
        }
        if !write_bytes(oact, &b) {
            return EFAULT;
        }
    }
    0
}

/// Sets the calling process's action for signal `sig` (1..=64, not `SIGKILL`/`SIGSTOP` when
/// `new` is given; checked by the caller) to `new` (`None`: only read it); returns the old
/// one. Shared by `rt_sigaction` and the other personalities' `sigaction`.
pub fn set_action(sig: u32, new: Option<SigAction>) -> Result<SigAction, i64> {
    let (_, pid) = current_ids();
    let old = {
        let mut procs = PROCS.lock();
        let p = match procs.get_mut(&pid) {
            Some(p) => p,
            None => return Err(ESRCH),
        };
        let old = p.actions[sig as usize];
        if let Some(a) = new {
            p.actions[sig as usize] = a;
            if a.handler == SIG_IGN || (a.handler == SIG_DFL && default_ignored(sig)) {
                // Setting a signal to ignored discards it if pending, every queued instance
                p.pending &= !bit(sig);
                p.rt_queue.retain(|&(_, s, _)| s != sig);
                for t in p.threads.values_mut() {
                    t.pending &= !bit(sig);
                }
            }
        }
        old
    };
    Ok(old)
}

/// Inspects and/or updates the calling thread's blocked signal mask.
///
/// # Arguments
/// * `how` - Operation mode (`SIG_BLOCK`, `SIG_UNBLOCK`, `SIG_SETMASK`).
/// * `set` - User pointer to new signal mask, or `0`.
/// * `oset` - User pointer to store previous signal mask, or `0`.
/// * `size` - Size of the signal set (must be 8).
///
/// # Returns
/// `0` on success, or a negative Linux error code on failure.
pub fn sys_rt_sigprocmask(how: u64, set: u64, oset: u64, size: u64) -> i64 {
    if size != 8 {
        return EINVAL;
    }
    let new = if set != 0 {
        match read_u64s::<1>(set) {
            Some([v]) => Some(v),
            None => return EFAULT,
        }
    } else {
        None
    };
    let (tid, pid) = current_ids();
    let old = {
        let mut procs = PROCS.lock();
        let t = match procs.get_mut(&pid).and_then(|p| p.threads.get_mut(&tid)) {
            Some(t) => t,
            None => return 0,
        };
        let old = t.mask;
        if let Some(v) = new {
            t.mask = match how {
                0 => t.mask | v,  // SIG_BLOCK
                1 => t.mask & !v, // SIG_UNBLOCK
                2 => v,           // SIG_SETMASK
                _ => return EINVAL,
            } & !UNBLOCKABLE;
        }
        old
    };
    if oset != 0 && !write_bytes(oset, &old.to_le_bytes()) {
        return EFAULT;
    }
    0
}

// wave12 FK begin: the other personalities' sigprocmask/getcontext, without user memory
/// Reads the calling thread's blocked mask and, with `new` = `(how, set)` (Linux's `how`:
/// 0 block, 1 unblock, 2 set), changes it; answers the old mask.
pub fn change_mask(new: Option<(u64, u64)>) -> Result<u64, i64> {
    let (tid, pid) = current_ids();
    let mut procs = PROCS.lock();
    let Some(t) = procs.get_mut(&pid).and_then(|p| p.threads.get_mut(&tid)) else { return Ok(0) };
    let old = t.mask;
    if let Some((how, v)) = new {
        t.mask = match how {
            0 => t.mask | v,
            1 => t.mask & !v,
            2 => v,
            _ => return Err(EINVAL),
        } & !UNBLOCKABLE;
    }
    Ok(old)
}
// wave12 FK end

/// Configures and/or queries the calling thread's alternate signal stack.
///
/// # Arguments
/// * `ss` - User pointer to new `stack_t`, or `0`.
/// * `old` - User pointer to store previous `stack_t`, or `0`.
/// * `user_rsp` - The caller's stack pointer (whether it runs on the alternate stack).
///
/// # Returns
/// `0` on success, or a negative Linux error code on failure.
pub fn sys_sigaltstack(ss: u64, old: u64, user_rsp: u64) -> i64 {
    let (tid, pid) = current_ids();
    let mut procs = PROCS.lock();
    let t = match procs.get_mut(&pid).and_then(|p| p.threads.get_mut(&tid)) {
        Some(t) => ThreadSig { senders: Senders(None), ..*t },
        None => return EINVAL,
    };
    drop(procs);
    // Running on the alternate stack now (a handler calls sigaltstack)
    let on_alt = t.alt_size != 0 && user_rsp > t.alt_sp && user_rsp <= t.alt_sp + t.alt_size;
    if old != 0 {
        let mut b = [0u8; 24];
        b[0..8].copy_from_slice(&t.alt_sp.to_le_bytes());
        let flags = if on_alt { SS_ONSTACK } else if t.alt_size == 0 { SS_DISABLE } else { t.alt_flags };
        b[8..12].copy_from_slice(&flags.to_le_bytes());
        b[16..24].copy_from_slice(&t.alt_size.to_le_bytes());
        if !write_bytes(old, &b) {
            return EFAULT;
        }
    }
    if ss != 0 {
        let [sp, flags, size] = match read_u64s::<3>(ss) {
            Some(v) => v,
            None => return EFAULT,
        };
        let flags = flags as u32;
        // Linux: only SS_DISABLE (and SS_AUTODISARM) may be set; a stack below
        // MINSIGSTKSZ is ENOMEM; the stack in use cannot be changed (EPERM)
        const SS_AUTODISARM: u32 = 1 << 31;
        const MINSIGSTKSZ: u64 = 2048;
        if flags & !(SS_DISABLE | SS_AUTODISARM) != 0 {
            return EINVAL;
        }
        if flags & SS_DISABLE == 0 && size < MINSIGSTKSZ {
            return ENOMEM;
        }
        if on_alt {
            return EPERM;
        }
        let mut procs = PROCS.lock();
        if let Some(t) = procs.get_mut(&pid).and_then(|p| p.threads.get_mut(&tid)) {
            if flags & SS_DISABLE != 0 {
                t.alt_sp = 0;
                t.alt_size = 0;
                t.alt_flags = SS_DISABLE;
            } else {
                t.alt_sp = sp;
                t.alt_size = size;
                t.alt_flags = 0;
            }
        }
    }
    0
}

/// Writes the bitmask of signals pending for the calling thread/process to `set`.
///
/// # Arguments
/// * `set` - User pointer to store pending signal mask.
/// * `size` - Size of the signal set (must be 8).
///
/// # Returns
/// `0` on success, or a negative Linux error code on failure.
pub fn sys_rt_sigpending(set: u64, size: u64) -> i64 {
    if size != 8 {
        return EINVAL;
    }
    let (tid, pid) = current_ids();
    let pending = PROCS
        .lock()
        .get(&pid)
        .map(|p| p.pending | p.threads.get(&tid).map_or(0, |t| t.pending))
        .unwrap_or(0);
    if write_bytes(set, &pending.to_le_bytes()) {
        0
    } else {
        EFAULT
    }
}

/// Waits with a temporary mask until an unblocked signal is delivered.
///
/// # Arguments
/// * `mask_ptr` - User pointer to temporary signal mask.
/// * `size` - Size of the signal set (must be 8).
///
/// # Returns
/// Always returns `-EINTR` (or negative error code).
pub fn sys_rt_sigsuspend(mask_ptr: u64, size: u64) -> i64 {
    if size != 8 {
        return EINVAL;
    }
    let mask = match read_u64s::<1>(mask_ptr) {
        Some([m]) => m,
        None => return EFAULT,
    };
    let (tid, pid) = current_ids();
    let saved = {
        let mut procs = PROCS.lock();
        match procs.get_mut(&pid).and_then(|p| p.threads.get_mut(&tid)) {
            Some(t) => {
                let saved = t.mask;
                t.mask = mask & !UNBLOCKABLE;
                saved
            }
            None => return EINTR,
        }
    };
    while !signal_pending() {
        crate::task::sleep_ticks(1);
    }
    // The original mask is restored after the handler runs (stored for delivery)
    SUSPEND_RESTORE.lock().insert(tid, saved);
    EINTR
}

/// `rt_sigtimedwait(2)`: waits for a signal from `set`, takes it without running its
/// handler, and returns its number.
///
/// # Arguments
/// * `set_ptr` - User pointer to the signal set.
/// * `info_ptr` - User pointer to a `siginfo_t` to fill, or 0.
/// * `ts_ptr` - User pointer to the timeout (`struct timespec`), or 0 to wait forever.
/// * `size` - Size of the signal set (8).
///
/// # Returns
/// The signal number, `-EAGAIN` on timeout, `-EINTR` if another signal arrived.
pub fn sys_rt_sigtimedwait(set_ptr: u64, info_ptr: u64, ts_ptr: u64, size: u64) -> i64 {
    if size != 8 {
        return EINVAL;
    }
    let Some([set]) = read_u64s::<1>(set_ptr) else { return EFAULT };
    let mask = set & !(bit(SIGKILL) | bit(SIGSTOP));
    let hz = crate::arch::pit::frequency_hz().max(1);
    let deadline = if ts_ptr != 0 {
        let Some([sec, nsec]) = read_u64s::<2>(ts_ptr) else { return EFAULT };
        if (sec as i64) < 0 || nsec >= 1_000_000_000 {
            return EINVAL;
        }
        let _ = hz;
        Some(crate::arch::pit::now_ns().saturating_add(sec.saturating_mul(1_000_000_000)).saturating_add(nsec))
    } else {
        None
    };
    loop {
        if let Some(sender) = take_signal_info(mask) {
            let sig = sender.signo;
            if info_ptr != 0 {
                let mut info = [0u8; 128];
                info[0..4].copy_from_slice(&(sig as i32).to_le_bytes());
                info[8..12].copy_from_slice(&sender.code.to_le_bytes());
                info[16..20].copy_from_slice(&sender.pid.to_le_bytes());
                info[20..24].copy_from_slice(&sender.uid.to_le_bytes());
                info[24..32].copy_from_slice(&sender.value.to_le_bytes());
                if !write_bytes(info_ptr, &info) {
                    return EFAULT;
                }
            }
            return sig as i64;
        }
        if signal_pending() {
            return EINTR;
        }
        if deadline.is_some_and(|d| crate::arch::pit::now_ns() >= d) {
            return -11; // EAGAIN
        }
        // Until the deadline or a signal (posting one wakes the process)
        crate::task::wait::wait_ns(deadline);
    }
}

/// Text of `/proc/<pid>/oom_score_adj` or `oom_score` (`file`), or `None` if there is no
/// such process.
///
/// # Arguments
/// * `pid` - Process ID.
/// * `file` - `oom_score_adj` or `oom_score`.
pub fn oom_file_text(pid: u64, file: &str) -> Option<alloc::string::String> {
    let adj = PROCS.lock().get(&pid).filter(|p| !p.zombie).map(|p| p.oom_score_adj)?;
    // oom_score: Linux's badness, 0..=2000; without memory accounting, the adjustment
    Some(alloc::format!("{}
", if file == "oom_score" { adj.max(0) } else { adj }))
}

/// Writes `/proc/<pid>/oom_score_adj`: the owner (or root) may set it; going below 0 takes
/// `CAP_SYS_RESOURCE`.
///
/// # Arguments
/// * `pid` - Process ID.
/// * `buf` - Bytes written (a decimal number).
///
/// # Returns
/// Bytes accepted, or a negative errno.
pub fn write_oom_score_adj(pid: u64, buf: &[u8]) -> i64 {
    // (w26-k: the text ends at a NUL, as Linux's zero-filled copy does: runc's nsexec writes
    // its netlink attribute with the terminator, "0\0")
    let text = buf.split(|&b| b == 0).next().unwrap_or(&[]);
    let Ok(value) = core::str::from_utf8(text).unwrap_or("").trim().parse::<i32>() else { return EINVAL };
    if !(-1000..=1000).contains(&value) {
        return EINVAL;
    }
    let owner = crate::task::SCHEDULER.lock().with_process(pid, |t| t.uid);
    let (euid, resource) = crate::task::with_current_task_mut(|t| (t.euid, t.caps.has(1 << 24))).unwrap_or((u32::MAX, false));
    let Some(owner) = owner else { return ESRCH };
    if euid != 0 && euid != owner {
        return EPERM;
    }
    match PROCS.lock().get_mut(&pid) {
        Some(p) => {
            // Linux's floor for unprivileged writers (oom_score_adj_min) starts at 0
            if value < 0 && value < p.oom_score_adj && !resource {
                return EACCES;
            }
            p.oom_score_adj = value;
            buf.len() as i64
        }
        None => ESRCH,
    }
}

/// `rt_sigqueueinfo(2)` (`tid == None`) and `rt_tgsigqueueinfo(2)`: sends `sig` with the
/// caller's `siginfo` (`sigqueue` passes a value this way). Only a process signalling itself
/// may claim a kernel or `kill` origin (`si_code >= 0`, or `SI_TKILL`).
///
/// # Arguments
/// * `pid` - Target process (in the caller's PID namespace).
/// * `tid` - Target thread, for `rt_tgsigqueueinfo`.
/// * `sig` - Signal number (0 only checks the target exists).
/// * `info_ptr` - User pointer to the `siginfo_t`.
///
/// # Returns
/// `0` on success, or a negative errno.
pub fn sys_rt_sigqueueinfo(pid: u64, tid: Option<u64>, sig: u64, info_ptr: u64) -> i64 {
    if sig as usize > NSIG {
        return EINVAL;
    }
    // wave17 G17-A: inward (one outside the caller's view: ESRCH)
    let view = ProcView::current();
    let ids = {
        let procs = PROCS.lock();
        let pid = view.inward(&*procs, pid as u32 as u64);
        let tid = tid.map(|t| view.inward(&*procs, t as u32 as u64));
        match (pid, tid) {
            (Some(p), None) => Some((p, None)),
            (Some(p), Some(Some(t))) => Some((p, Some(t))),
            _ => None,
        }
    };
    let Some((pid, tid)) = ids else { return ESRCH };
    let Some(raw) = read_u64s::<4>(info_ptr) else { return EFAULT };
    let code = (raw[1] & 0xffff_ffff) as u32 as i32;
    let (_, me) = current_ids();
    if (code >= 0 || code == SI_TKILL) && pid != me {
        return EPERM;
    }
    if !process_exists(pid) || is_system_service(pid) {
        return ESRCH;
    }
    if !Caller::current().may_signal(pid, sig as u32) {
        return EPERM;
    }
    if sig == 0 {
        return 0;
    }
    let sender = SigSender { code, pid: raw[2] as u32, uid: (raw[2] >> 32) as u32, value: raw[3], ..Default::default() };
    if let Some(p) = PROCS.lock().get_mut(&pid) {
        // Linux: a real-time signal beyond the queue limit is EAGAIN
        if !set_sender(p, tid, sig as u32, sender) {
            return EAGAIN;
        }
    }
    let posted = match tid {
        Some(t) => post_thread(pid, t, sig as u32),
        None => post_process(pid, sig as u32),
    };
    if posted { 0 } else { ESRCH }
}

/// Whether `sig` is still pending for process `pid` (or its thread `tid`): a POSIX timer
/// counts an expiry as an overrun instead of sending the signal again.
///
/// # Arguments
/// * `pid` - Process ID.
/// * `tid` - Thread the signal was sent to, if any.
/// * `sig` - Signal number.
pub fn signal_queued(pid: u64, tid: Option<u64>, sig: u32) -> bool {
    let procs = PROCS.lock();
    let Some(p) = procs.get(&pid) else { return false };
    match tid {
        Some(t) => p.threads.get(&t).is_some_and(|t| t.pending & bit(sig) != 0),
        None => p.pending & bit(sig) != 0,
    }
}

/// Sends a POSIX timer's signal: `si_code` `SI_TIMER`, with the timer ID, overrun count
/// and value its handler reads.
///
/// # Arguments
/// * `pid` - Process owning the timer.
/// * `tid` - Thread to signal (`SIGEV_THREAD_ID`), or the process.
/// * `sig` - Signal number.
/// * `timer` - Timer ID (`si_timerid`).
/// * `overrun` - Expiries not signalled (`si_overrun`).
/// * `value` - The creator's value (`si_value`).
///
/// # Returns
/// `false` if the process or thread no longer exists.
pub fn post_timer_signal(pid: u64, tid: Option<u64>, sig: u32, timer: i32, overrun: u32, value: u64) -> bool {
    // si_timerid and si_overrun sit where si_pid and si_uid do for other signals
    let sender = SigSender { code: super::ptimer::SI_TIMER, pid: timer as u32, uid: overrun, value, ..Default::default() };
    if let Some(p) = PROCS.lock().get_mut(&pid) {
        set_sender(p, tid, sig, sender);
    }
    match tid {
        Some(t) => post_thread(pid, t, sig),
        None => post_process(pid, sig),
    }
}

/// Sends `sig` to process `pid` with the given `siginfo` origin (`si_code`, `si_pid`,
/// `si_uid`, `si_value`), for kernel-generated notifications such as a POSIX message
/// queue's.
///
/// # Returns
/// `false` if the process no longer exists.
pub fn post_with_info(pid: u64, sig: u32, code: i32, spid: u32, suid: u32, value: u64) -> bool {
    if let Some(p) = PROCS.lock().get_mut(&pid) {
        set_sender(p, None, sig, SigSender { code, pid: spid, uid: suid, value, ..Default::default() });
    }
    post_process(pid, sig)
}

/// Updates the overrun count (`si_overrun`) of a POSIX timer signal still queued.
///
/// # Arguments
/// * `pid` - Process ID.
/// * `tid` - Thread the signal was sent to, if any.
/// * `sig` - Signal number.
/// * `overrun` - Expiries counted while it was pending.
pub fn set_timer_overrun(pid: u64, tid: Option<u64>, sig: u32, overrun: u32) {
    let mut procs = PROCS.lock();
    let Some(p) = procs.get_mut(&pid) else { return };
    let sender = match tid {
        Some(t) => p.threads.get_mut(&t).and_then(|t| t.senders.0.as_mut()).map(|s| &mut s[sig as usize]),
        None => Some(&mut p.senders[sig as usize]),
    };
    if let Some(s) = sender.filter(|s| s.code == super::ptimer::SI_TIMER) {
        s.uid = overrun;
    }
}

/// Masks to restore after a signal interrupted `rt_sigsuspend`, by thread.
static SUSPEND_RESTORE: Mutex<BTreeMap<u64, u64>> = Mutex::new(BTreeMap::new());

/// Returns `true` if process `pid` (or one of its threads) has a signal from `mask` pending
/// (`signalfd` readiness). Never blocks.
///
/// # Arguments
/// * `pid` - Target process ID.
/// * `mask` - Signal mask to test against.
///
/// # Returns
/// `true` if any matching signal is pending, `false` otherwise.
pub fn pending_for(pid: u64, mask: u64) -> bool {
    let procs = match PROCS.try_lock() {
        Some(p) => p,
        None => {
            crate::task::wait::recheck_current(); // wave16 GK: as in signal_pending
            return false;
        }
    };
    procs.get(&pid).map_or(false, |p| {
        let threads = p.threads.values().fold(0, |acc, t| acc | t.pending);
        (p.pending | threads) & mask != 0
    })
}

/// The `SIGCHLD` record (`si_code`, `si_pid`, `si_status`) for a child's state change.
fn chld_sender((code, child, status): (i32, u64, i32)) -> SigSender {
    SigSender { code, pid: child as u32, value: status as u32 as u64, ..Default::default() }
}

/// Returns `(si_code, child_pid, si_status)` for a `SIGCHLD` received by `parent`, derived
/// from its children's state (the process table does not queue per-signal details):
/// an unreaped zombie gives `CLD_EXITED`/`CLD_KILLED`/`CLD_DUMPED`, else a stopped or continued child.
///
/// # Arguments
/// * `parent` - Parent process ID.
///
/// # Returns
/// Tuple containing `(si_code, child_pid, si_status)`.
pub fn sigchld_details(parent: u64) -> (i32, u64, i32) {
    const CLD_EXITED: i32 = 1;
    const CLD_KILLED: i32 = 2;
    const CLD_DUMPED: i32 = 3;
    const CLD_STOPPED: i32 = 5;
    const CLD_CONTINUED: i32 = 6;
    let procs = PROCS.lock();
    let children = || procs.values().filter(move |c| c.ppid == parent);
    if let Some(c) = children().find(|c| c.zombie) {
        let st = c.exit_status.unwrap_or(0);
        return match st & 0x7f {
            0 => (CLD_EXITED, c.pid, (st >> 8) & 0xff),
            sig if st & 0x80 != 0 => (CLD_DUMPED, c.pid, sig),
            sig => (CLD_KILLED, c.pid, sig),
        };
    }
    if let Some(c) = children().find(|c| c.stopped) {
        return (CLD_STOPPED, c.pid, c.stop_sig as i32);
    }
    if let Some(c) = children().find(|c| c.continued) {
        return (CLD_CONTINUED, c.pid, SIGCONT as i32);
    }
    (0, 0, 0)
}

/// What `siginfo` reports about a signal taken with [`take_signal_info`].
#[derive(Clone, Copy, Default)]
pub struct TakenSignal {
    /// The signal number.
    pub signo: u32,
    /// `si_code`.
    pub code: i32,
    /// `si_pid` (`si_timerid` for a POSIX timer).
    pub pid: u32,
    /// `si_uid` (`si_overrun` for a POSIX timer).
    pub uid: u32,
    /// `si_value`.
    pub value: u64,
}

/// [`take_signal`], with the signal's sender (for `signalfd`): taking a real-time
/// signal makes its next queued instance pending.
pub fn take_signal_info(mask: u64) -> Option<TakenSignal> {
    let (tid, pid) = current_ids();
    take_signal_info_of(tid, pid, mask)
}

/// [`take_signal_info`] for thread `tid` of process `pid` (Group 13: linux-server's
/// `sig_take`, for a signalfd read it serves).
pub fn take_signal_info_of(tid: u64, pid: u64, mask: u64) -> Option<TakenSignal> {
    let mut procs = PROCS.lock();
    let p = procs.get_mut(&pid)?;
    // (w27-c: a thread that is gone has no signals, and gets no entry again: see own_thread_sig)
    let t = p.threads.get_mut(&tid)?;
    let sig = if t.pending & mask != 0 {
        let sig = (t.pending & mask).trailing_zeros() + 1;
        t.pending &= !bit(sig);
        sig
    } else if p.pending & mask != 0 {
        let sig = (p.pending & mask).trailing_zeros() + 1;
        p.pending &= !bit(sig);
        sig
    } else {
        return None;
    };
    let s = take_sender(&mut procs, pid, tid, sig);
    Some(TakenSignal { signo: sig, code: s.code, pid: s.pid, uid: s.uid, value: s.value })
}

/// Whether `sig` is one the CPU raises (its `siginfo` carries `si_addr`).
fn is_fault_signal(sig: u32) -> bool {
    matches!(sig, SIGSEGV | SIGBUS | SIGILL | SIGFPE | SIGTRAP)
}

/// `si_code` and `si_addr` of a fault signal raised by exception `ctx`.
fn fault_sender(ctx: &ExceptionContext, sig: u32) -> SigSender {
    let (code, addr) = match (sig, ctx.vector) {
        // int3: SI_KERNEL; a single step: TRAP_TRACE (debuggers tell them apart)
        // #DB: a hardware breakpoint or watchpoint (TRAP_HWBKPT, at its address; DR6 is in
        // error_code) or a single step (TRAP_TRACE)
        (SIGTRAP, 1) if ctx.error_code & 0xf != 0 => {
            let n = (ctx.error_code & 0xf).trailing_zeros() as usize;
            (4, crate::task::with_current_task_mut(|t| t.debugregs[n]).unwrap_or(0))
        }
        (SIGTRAP, 1) => (2, 0),
        (SIGTRAP, _) => (0x80, 0),
        // Page faults: SEGV_MAPERR (nothing mapped) or SEGV_ACCERR (not allowed); BUS_ADRERR
        (SIGSEGV, 14) => (if ctx.error_code & 1 != 0 { 2 } else { 1 }, x86_64::registers::control::Cr2::read_raw()),
        (SIGBUS, 14) => (2, x86_64::registers::control::Cr2::read_raw()),
        // Invalid opcode: ILL_ILLOPN at the instruction; divide error: FPE_INTDIV
        (SIGILL, _) => (2, ctx.rip),
        (SIGFPE, 0) => (1, ctx.rip),
        // wave12 CT: x87/SIMD floating-point exceptions: the FPE_* code idt put in error_code
        (SIGFPE, 16 | 19) => (ctx.error_code as i32, ctx.rip),
        _ => (0x80, 0),
    };
    let cr2 = if ctx.vector == 14 { x86_64::registers::control::Cr2::read_raw() } else { 0 };
    // wave12 CT: #MF/#XM have no error code (idt put the FPE_* code there)
    let err = if sig == SIGFPE && matches!(ctx.vector, 16 | 19) { 0 } else { ctx.error_code };
    SigSender { code, call_addr: addr, trapno: ctx.vector, err, cr2, ..SigSender::default() }
}

/// `siginfo` for `sig` from `s`, as a handler (or a tracer's `PTRACE_GETSIGINFO`) sees it.
fn siginfo_of(sig: u32, s: &SigSender) -> [u8; 128] {
    let mut f = [0u8; 128];
    f[0..4].copy_from_slice(&(sig as i32).to_le_bytes());
    f[8..12].copy_from_slice(&s.code.to_le_bytes());
    f[16..20].copy_from_slice(&s.pid.to_le_bytes());
    f[20..24].copy_from_slice(&s.uid.to_le_bytes());
    f[24..32].copy_from_slice(&s.value.to_le_bytes());
    if is_fault_signal(sig) && s.pid == 0 {
        f[16..24].copy_from_slice(&s.call_addr.to_le_bytes());
    }
    if sig == SIGSYS && s.code == SYS_SECCOMP {
        f[4..8].copy_from_slice(&s.errno.to_le_bytes());
        f[16..24].copy_from_slice(&s.call_addr.to_le_bytes());
        f[24..28].copy_from_slice(&s.syscall.to_le_bytes());
        f[28..32].copy_from_slice(&s.si_arch().to_le_bytes());
    }
    f
}

/// Queues `sig` for the calling thread as let through by its tracer.
fn inject(sig: u32) {
    let (tid, pid) = current_ids();
    if sig == 0 || sig as usize > NSIG {
        return;
    }
    if let Some(t) = PROCS.lock().get_mut(&pid).and_then(|p| own_thread_sig(&mut p.threads, p.zombie, tid)) {
        t.pending |= bit(sig);
        t.injected |= bit(sig);
    }
}

/// Tells tracer `pid` that a tracee stopped (`SIGCHLD`, unless it asked not to).
pub fn notify_tracer(pid: u64) {
    let mut procs = PROCS.lock();
    notify_parent_stop(&mut procs, pid, None);
}

/// Whether `SIGKILL` is pending for the calling thread.
pub fn sigkill_pending() -> bool {
    let (tid, pid) = current_ids();
    PROCS.lock().get(&pid).map_or(false, |p| (p.pending | p.threads.get(&tid).map_or(0, |t| t.pending)) & bit(SIGKILL) != 0)
}

/// Parent of process `pid` (0 if unknown).
pub fn parent_of(pid: u64) -> u64 {
    PROCS.lock().get(&pid).map_or(0, |p| p.ppid)
}

/// The process thread `tid` belongs to.
pub fn tgid_of(tid: u64) -> Option<u64> {
    tgid_in(&PROCS.lock(), tid)
}

/// wave10 G8-1: [`tgid_of`] on a process table the caller holds (`lx::trace`'s lock-free
/// path takes it only if free).
pub fn tgid_in(procs: &BTreeMap<u64, alloc::boxed::Box<Process>>, tid: u64) -> Option<u64> {
    procs.values().find(|p| !p.zombie && p.threads.contains_key(&tid)).map(|p| p.pid)
}

/// Whether thread `tid` of process `pid` has an unblocked signal pending (`true` also when
/// the process table is busy). Takes no lock that waits: `crate::lx` asks it with the
/// scheduler lock held, right after blocking the thread, so a signal posted meanwhile is
/// never missed.
pub fn signal_pending_for(tid: u64, pid: u64) -> bool {
    let Some(procs) = PROCS.try_lock() else { return true };
    match procs.get(&pid) {
        Some(p) => {
            let (t_pending, t_mask) = p.threads.get(&tid).map_or((0, 0), |t| (t.pending, t.mask));
            (p.pending | t_pending) & !(t_mask & !UNBLOCKABLE) != 0
        }
        None => false,
    }
}

/// Whether thread `tid` of process `pid` may have a signal to take or a stop to make on its
/// way back to user mode (`true` also when the process table is busy): the lock-free
/// forwarding path (`crate::lx`) then delivers the ordinary way. Takes no lock that waits.
pub fn delivery_maybe(tid: u64, pid: u64) -> bool {
    let Some(procs) = PROCS.try_lock() else { return true };
    match procs.get(&pid) {
        Some(p) => {
            let (t_pending, t_mask) = p.threads.get(&tid).map_or((0, 0), |t| (t.pending, t.mask));
            p.stopped || (p.pending | t_pending) & !(t_mask & !UNBLOCKABLE) != 0
        }
        None => false,
    }
}

// w20-k (review 1) begin
/// Whether the calling thread's process has `SIGKILL` pending (a wait Linux makes
/// uninterruptible but killable ends: a request queued on a suspended mapped device).
/// `false` when the process table is busy (the caller asks again).
pub fn fatal_signal_pending() -> bool {
    let (tid, pid) = current_ids();
    let Some(procs) = PROCS.try_lock() else { return false };
    procs.get(&pid).is_some_and(|p| (p.pending | p.threads.get(&tid).map_or(0, |t| t.pending)) & (1 << (SIGKILL - 1)) != 0)
}
// w20-k end

/// Returns `true` if the calling thread has an unblocked pending signal (blocking syscalls poll this).
///
/// # Returns
/// `true` if an unblocked signal is pending for the calling thread, `false` otherwise.
pub fn signal_pending() -> bool {
    let (tid, pid) = current_ids();
    let procs = match PROCS.try_lock() {
        Some(p) => p,
        None => {
            // wave16 GK: not known now (another CPU holds the table): "no", and the next
            // event wait does not sleep, so the caller asks again (a signal posted just
            // before, whose wakeup the previous wait took, is not lost)
            crate::task::wait::recheck_current();
            return false;
        }
    };
    match procs.get(&pid) {
        Some(p) => {
            let (t_pending, t_mask) = p.threads.get(&tid).map_or((0, 0), |t| (t.pending, t.mask));
            (p.pending | t_pending) & !(t_mask & !UNBLOCKABLE) != 0
        }
        None => false,
    }
}

// wave13 GFC begin
/// Whether the calling thread has a pending, unblocked signal that delivery would act on (a
/// handler, a stop, termination, a tracer). Pending signals delivery would only discard
/// (`SIG_IGN`, or a default action of ignoring, as a child's `SIGCHLD` without a handler) are
/// dropped here, as delivery would drop them. FreeBSD's `kevent` asks this before it ends a
/// wait with `EINTR` (FreeBSD never makes an ignored signal pending).
pub fn deliverable_pending() -> bool {
    let (tid, pid) = current_ids();
    if super::ptrace::is_traced(tid) {
        return signal_pending();
    }
    let Some(mut procs) = PROCS.try_lock() else { return true };
    let Some(p) = procs.get_mut(&pid) else { return false };
    let (t_pending, t_mask) = p.threads.get(&tid).map_or((0, 0), |t| (t.pending, t.mask));
    let live = (p.pending | t_pending) & !(t_mask & !UNBLOCKABLE);
    let mut discard = 0u64;
    for sig in 1..32u32 {
        if live & bit(sig) != 0 {
            let h = p.actions[sig as usize].handler;
            if h == SIG_IGN || (h == SIG_DFL && default_ignored(sig)) {
                discard |= bit(sig);
            }
        }
    }
    if discard != 0 {
        p.pending &= !discard;
        if let Some(t) = p.threads.get_mut(&tid) {
            t.pending &= !discard;
        }
    }
    live & !discard != 0
}
// wave13 GFC end

// ----------------------------------------------------------------------
// Delivery
// ----------------------------------------------------------------------

/// Complete user register state of an interrupted context.
#[derive(Clone, Copy, Default)]
pub struct UserRegs {
    /// General-purpose register `r8`.
    pub r8: u64,
    /// General-purpose register `r9`.
    pub r9: u64,
    /// General-purpose register `r10`.
    pub r10: u64,
    /// General-purpose register `r11`.
    pub r11: u64,
    /// General-purpose register `r12`.
    pub r12: u64,
    /// General-purpose register `r13`.
    pub r13: u64,
    /// General-purpose register `r14`.
    pub r14: u64,
    /// General-purpose register `r15`.
    pub r15: u64,
    /// General-purpose register `rdi` (first argument).
    pub rdi: u64,
    /// General-purpose register `rsi` (second argument).
    pub rsi: u64,
    /// Base pointer register `rbp`.
    pub rbp: u64,
    /// General-purpose register `rbx`.
    pub rbx: u64,
    /// General-purpose register `rdx` (third argument).
    pub rdx: u64,
    /// Accumulator / return value register `rax`.
    pub rax: u64,
    /// General-purpose register `rcx`.
    pub rcx: u64,
    /// User stack pointer register `rsp`.
    pub rsp: u64,
    /// Instruction pointer register `rip`.
    pub rip: u64,
    /// CPU status flags register `rflags`.
    pub rflags: u64,
}

/// Internal decision produced when dequeuing a pending signal for delivery.
enum Action {
    /// No deliverable unblocked signal remains.
    None,
    /// Invoke user handler `(sig, sigaction, saved_mask)`.
    Handler(u32, SigAction, u64),
    /// Terminate the process due to `sig`.
    Terminate(u32),
    /// Stop the process due to job-control signal `sig`.
    Stop(u32),
    /// A traced thread's signal-delivery stop for `sig` (sent by the sender given).
    Trace(u32, SigSender),
}

/// w27-c: the signal state of the calling thread `tid` in process `p`, made if missing,
/// except for a thread that is gone: a thread retired by another (an `exec` or `exit_group`
/// of another thread, a fatal signal) still runs to the end of its system call on its CPU,
/// and its entry went with `thread_exited`. Made again here (signal delivery on its way
/// out), the entry outlived the thread, and the process never became a zombie when its
/// other threads ended: no `SIGCHLD`, a parent waiting for ever (runc's stall after the
/// container's program exited, docs/containers-step2.md 1).
fn own_thread_sig(threads: &mut BTreeMap<u64, ThreadSig>, zombie: bool, tid: u64) -> Option<&mut ThreadSig> {
    if !threads.contains_key(&tid) && (zombie || crate::task::current_retired()) {
        return None;
    }
    Some(threads.entry(tid).or_default())
}

/// Takes the next deliverable signal for the calling thread and decides what to do.
///
/// # Returns
/// The [`Action`] to take for the dequeued signal.
fn dequeue() -> Action {
    let (tid, pid) = current_ids();
    let mut procs = match PROCS.try_lock() {
        Some(p) => p,
        None => {
            crate::task::wait::recheck_current(); // wave16 GK: as in signal_pending
            return Action::None;
        }
    };
    let p = match procs.get_mut(&pid) {
        Some(p) => p,
        None => return Action::None,
    };
    loop {
        let Some(t) = own_thread_sig(&mut p.threads, p.zombie, tid) else { return Action::None };
        let ready = (p.pending | t.pending) & !(t.mask & !UNBLOCKABLE);
        if ready == 0 {
            return Action::None;
        }
        let sig = ready.trailing_zeros() + 1;
        if t.pending & bit(sig) != 0 {
            t.pending &= !bit(sig);
        } else {
            p.pending &= !bit(sig);
        }
        // A traced thread stops for every signal but SIGKILL before acting on it; one its
        // tracer let through is acted on
        if t.injected & bit(sig) != 0 {
            t.injected &= !bit(sig);
        } else if sig != SIGKILL && super::ptrace::is_traced(tid) {
            let ts = t.senders[sig as usize];
            let sender = if ts.pid != 0 || ts.code != 0 { ts } else { p.senders[sig as usize] };
            return Action::Trace(sig, sender);
        }
        let mask = t.mask;
        let act = p.actions[sig as usize];
        match act.handler {
            SIG_IGN if sig != SIGKILL => continue,
            SIG_DFL => {
                if default_ignored(sig) {
                    continue;
                }
                if is_stop_signal(sig) {
                    return Action::Stop(sig);
                }
                return Action::Terminate(sig);
            }
            _ if sig == SIGSTOP => return Action::Stop(sig),
            _ if sig == SIGKILL => return Action::Terminate(sig),
            _ => {
                if act.flags & SA_RESETHAND != 0 {
                    p.actions[sig as usize] = SigAction::default();
                }
                let t = p.threads.get_mut(&tid).unwrap();
                let restore = SUSPEND_RESTORE.lock().remove(&tid).unwrap_or(mask);
                t.mask |= act.mask & !UNBLOCKABLE;
                if act.flags & SA_NODEFER == 0 {
                    t.mask |= bit(sig);
                }
                return Action::Handler(sig, act, restore);
            }
        }
    }
}

/// wave14 GR: kwin_wayland deaths by a signal (`admin::gltest` turns GPU compositing off
/// for new sessions after one).
pub static KWIN_DEATHS: core::sync::atomic::AtomicU32 = core::sync::atomic::AtomicU32::new(0);

/// Terminates the calling process because of `sig` (default action).
///
/// # Arguments
/// * `sig` - Signal number causing termination.
///
/// # Returns
/// Does not return (`!`).
fn die(sig: u32) -> ! {
    let (_, pid) = current_ids();
    let core = matches!(sig, SIGQUIT | SIGILL | SIGTRAP | SIGABRT | SIGBUS | SIGFPE | SIGSEGV | SIGSYS);
    if sig != SIGPIPE && sig != SIGTERM && sig != SIGINT && sig != SIGKILL {
        // wave11 GD: with the thread's name (which program aborted at power-off, NUC run 16)
        let (tid, _) = current_ids();
        let exe = crate::task::with_current_task_mut(|t| alloc::string::String::from(t.exe_path())).unwrap_or_default();
        let comm = crate::lx::proc::comm_or_exe(tid, &exe);
        let name = core::str::from_utf8(&comm[..comm.iter().position(|&b| b == 0).unwrap_or(16)]).unwrap_or("?");
        crate::kprintln!("[linux] pid {} ({}, {}) killed by signal {}{}", pid, name, exe, sig, if core { " (core dumped)" } else { "" });
        // wave14 GR: KWin on the GPU died: new sessions go back to software
        if name == "kwin_wayland" {
            KWIN_DEATHS.fetch_add(1, core::sync::atomic::Ordering::AcqRel);
        }
    }
    set_exit_status(pid, (sig as i32) | if core { 0x80 } else { 0 });
    crate::task::exit_group();
}

/// Terminates the calling process as if killed by `sig` (seccomp `KILL` actions).
///
/// # Arguments
/// * `sig` - Signal number reported as the cause.
///
/// # Returns
/// Does not return (`!`).
pub fn die_by_signal(sig: u32) -> ! {
    die(sig)
}

/// A seccomp `KILL_THREAD`: ends the calling thread if its process has others, else the
/// process dies by `SIGSYS` (Linux `do_exit(SIGSYS)` / the last thread's group exit).
pub fn seccomp_kill_thread() -> ! {
    let (tid, pid) = current_ids();
    // (review 1, K9: decided under the process table's lock, threads already on their way out
    // by a KILL_THREAD not counted: of two at once, the last one takes the process with
    // SIGSYS, never a normal status)
    let others = match PROCS.lock().get_mut(&pid) {
        Some(p) => {
            let left = p.threads.keys().filter(|t| **t != tid && !p.sigsys_threads.contains(t)).count();
            if left > 0 {
                p.sigsys_threads.push(tid);
            }
            left > 0
        }
        None => false,
    };
    if others {
        crate::task::exit();
    }
    die(31)
}

/// Raises `SIGSYS` for a call a seccomp filter trapped, the way the kernel forces it: the
/// signal is unblocked and an ignored disposition is reset, and its `siginfo` names the
/// call. It is delivered as the skipped call returns.
///
/// # Arguments
/// * `nr` - Trapped system call number.
/// * `ip` - Address after the `syscall` instruction.
/// * `errno` - Filter return data, reported as `si_errno`.
pub fn force_seccomp_sigsys(nr: i32, ip: u64, errno: i32) {
    force_seccomp_sigsys_arch(nr, ip, errno, 0)
}

/// w31-q: [`force_seccomp_sigsys`] for an i386 call (`int $0x80`) of a 64-bit program:
/// `si_arch` is `AUDIT_ARCH_I386`, as Linux reports a compat call's.
pub fn force_seccomp_sigsys_i386(nr: i32, ip: u64, errno: i32) {
    force_seccomp_sigsys_arch(nr, ip, errno, super::seccomp::AUDIT_ARCH_I386)
}

fn force_seccomp_sigsys_arch(nr: i32, ip: u64, errno: i32, arch: u32) {
    let (tid, pid) = current_ids();
    let mut procs = PROCS.lock();
    if let Some(p) = procs.get_mut(&pid) {
        if p.actions[SIGSYS as usize].handler == SIG_IGN {
            p.actions[SIGSYS as usize] = SigAction::default();
        }
        let Some(t) = own_thread_sig(&mut p.threads, p.zombie, tid) else { return };
        t.mask &= !bit(SIGSYS);
        t.pending |= bit(SIGSYS);
        t.senders[SIGSYS as usize] = SigSender { code: SYS_SECCOMP, call_addr: ip, syscall: nr, errno, arch, ..Default::default() };
    }
}

/// Writes an `rt_sigframe` for `sig` onto the user stack and redirects `regs` to the
/// handler. Returns `false` if the stack is unusable.
///
/// # Arguments
/// * `regs` - User register context to modify for handler execution.
/// * `fpu` - Floating-point state to save in frame.
/// * `sig` - Signal number being delivered.
/// * `act` - Signal action configuring the handler.
/// * `old_mask` - Blocked signal mask prior to handler entry.
///
/// # Returns
/// `true` on successful frame creation, `false` if stack memory could not be written.
fn build_frame(regs: &mut UserRegs, fpu: &FpuState, sig: u32, act: &SigAction, old_mask: u64, cs: u16) -> bool {
    // wave15 GM begin: the handler (or trampoline) and its stack come from the program: a
    // non-canonical or kernel address would fault in ring 0 at sysretq/iretq (a kernel
    // panic), so such a frame is refused and the caller kills the program with SIGSEGV
    // (every personality: Linux, FreeBSD, macOS)
    // The personality hook (wave 5): a FreeBSD or macOS program gets its own system's frame
    // wave16 GI: a 32-bit program gets i386 frames
    let built = if super::ia32::is_current() {
        super::ia32::signal::build(regs, fpu, sig, act, old_mask)
    } else if let Some(other) = crate::personality::frame_builder() {
        other(regs, fpu, sig, act, old_mask, cs)
    } else {
        build_frame_linux(regs, fpu, sig, act, old_mask, cs)
    };
    built && frame_target_ok(regs.rip, regs.rsp)
    // wave15 GM end
}

/// wave15 GM: may a signal frame send the program to `rip` with stack `rsp` (both below the
/// end of user space, so canonical user addresses)?
pub fn frame_target_ok(rip: u64, rsp: u64) -> bool {
    rip < crate::memory::vm::USER_SPACE_END && rsp < crate::memory::vm::USER_SPACE_END
}

/// Linux's own signal frame (the body of [`build_frame`] for a Linux program).
fn build_frame_linux(regs: &mut UserRegs, fpu: &FpuState, sig: u32, act: &SigAction, old_mask: u64, cs: u16) -> bool {
    let (tid, pid) = current_ids();
    let (alt_sp, alt_size) = PROCS.lock().get(&pid).and_then(|p| p.threads.get(&tid).map(|t| (t.alt_sp, t.alt_size))).unwrap_or((0, 0));
    let on_alt = alt_size != 0 && regs.rsp > alt_sp && regs.rsp <= alt_sp + alt_size;
    let mut sp = if act.flags & SA_ONSTACK != 0 && alt_size != 0 && !on_alt {
        alt_sp + alt_size
    } else {
        regs.rsp - 128 // skip the red zone
    };

    // The FPU area (Linux's fpstate), then the frame: pretcode (8) + ucontext (304) +
    // siginfo (128). With XSAVE the area is the XSAVE image, its software-reserved bytes
    // (464..512) saying so and FP_XSTATE_MAGIC2 after it, as Linux writes it: the handler
    // may use AVX, and sigreturn restores the interrupted code's AVX registers from it.
    // Without XSAVE it is the 512-byte FXSAVE image.
    let xstate = crate::arch::idt::use_xsave();
    let xsize = if xstate { crate::arch::idt::xsave_size() } else { 512 };
    let mut fp = alloc::vec::Vec::from(&fpu.0[..xsize]);
    if xstate {
        fp[464..468].copy_from_slice(&FP_XSTATE_MAGIC1.to_le_bytes());
        fp[468..472].copy_from_slice(&((xsize + 4) as u32).to_le_bytes()); // extended_size
        fp[472..480].copy_from_slice(&crate::arch::idt::xcr0().to_le_bytes()); // xfeatures
        fp[480..484].copy_from_slice(&(xsize as u32).to_le_bytes()); // xstate_size
        fp.extend_from_slice(&FP_XSTATE_MAGIC2.to_le_bytes());
    }
    sp = (sp - fp.len() as u64) & !63;
    let fp_addr = sp;
    let frame = ((sp - 440) & !15) - 8;
    let uc = frame + 8;
    let info = uc + 304;

    let mut f = [0u8; 440];
    let put = |f: &mut [u8; 440], off: usize, v: u64| f[off..off + 8].copy_from_slice(&v.to_le_bytes());
    put(&mut f, 0, act.restorer);
    // uc_flags: the FPU area holds XSAVE state
    put(&mut f, 8, if xstate { UC_FP_XSTATE } else { 0 });
    // ucontext: uc_flags, uc_link, uc_stack
    put(&mut f, 8 + 16, alt_sp);
    f[8 + 24..8 + 28].copy_from_slice(&(if on_alt { SS_ONSTACK } else if alt_size == 0 { SS_DISABLE } else { 0 }).to_le_bytes());
    put(&mut f, 8 + 32, alt_size);
    // sigcontext (uc + 40)
    let mc = 8 + 40;
    let gprs = [
        regs.r8, regs.r9, regs.r10, regs.r11, regs.r12, regs.r13, regs.r14, regs.r15, regs.rdi, regs.rsi, regs.rbp, regs.rbx,
        regs.rdx, regs.rax, regs.rcx, regs.rsp, regs.rip, regs.rflags,
    ];
    for (i, v) in gprs.iter().enumerate() {
        put(&mut f, mc + i * 8, *v);
    }
    f[mc + 144..mc + 146].copy_from_slice(&cs.to_le_bytes()); // cs: 0x23 when 32-bit code was interrupted
    f[mc + 150..mc + 152].copy_from_slice(&crate::arch::gdt::USER_DS.to_le_bytes()); // ss
    // Linux's sigcontext after the segment registers: err, trapno, oldmask, cr2, fpstate
    // (glibc's mcontext_t: gregs[REG_ERR..REG_CR2], then fpregs)
    put(&mut f, mc + 168, old_mask);
    put(&mut f, mc + 184, fp_addr);
    // uc_sigmask
    put(&mut f, 8 + 296, old_mask);
    // siginfo: si_signo, si_errno, si_code, then si_pid and si_uid (for kill/tkill/tgkill)
    // The thread's own record (tgkill) first, then the process's (kill)
    let sender = take_sender(&mut PROCS.lock(), pid, tid, sig);
    put(&mut f, mc + 152, sender.err);
    put(&mut f, mc + 160, sender.trapno);
    put(&mut f, mc + 176, sender.cr2);
    f[312..316].copy_from_slice(&(sig as i32).to_le_bytes());
    f[320..324].copy_from_slice(&sender.code.to_le_bytes());
    f[328..332].copy_from_slice(&sender.pid.to_le_bytes());
    f[332..336].copy_from_slice(&sender.uid.to_le_bytes());
    put(&mut f, 336, sender.value); // si_value
    if is_fault_signal(sig) && sender.pid == 0 {
        put(&mut f, 328, sender.call_addr); // si_addr
    }
    if sig == SIGSYS && sender.code == SYS_SECCOMP {
        // _sigsys: si_call_addr, si_syscall, si_arch (in place of si_pid/si_uid)
        f[316..320].copy_from_slice(&sender.errno.to_le_bytes());
        put(&mut f, 328, sender.call_addr);
        f[336..340].copy_from_slice(&sender.syscall.to_le_bytes());
        f[340..344].copy_from_slice(&sender.si_arch().to_le_bytes());
    }

    if !write_bytes(fp_addr, &fp) || !write_bytes(frame, &f) {
        return false;
    }

    regs.rsp = frame;
    regs.rip = act.handler;
    regs.rdi = sig as u64;
    regs.rsi = info;
    regs.rdx = uc;
    regs.rax = 0;
    regs.rflags &= !0x400; // clear DF
    true
}

// wave12 CT begin: the other personalities' frame builders get the signal's origin too
/// Takes the origin recorded for signal `sig` of the calling thread (as [`build_frame`]
/// does) as Linux's `siginfo_t` (128 bytes: `si_signo`, `si_errno`, `si_code`, then
/// `si_pid`/`si_uid`/`si_value`, or `si_addr` for a fault), and the fault's
/// `(err, trapno, cr2)`: for `crate::personality`'s frame builders, which translate it.
pub fn take_siginfo(sig: u32) -> ([u8; 128], (u64, u64, u64)) {
    let (tid, pid) = current_ids();
    let sender = take_sender(&mut PROCS.lock(), pid, tid, sig);
    let mut b = [0u8; 128];
    b[0..4].copy_from_slice(&(sig as i32).to_le_bytes());
    b[4..8].copy_from_slice(&sender.errno.to_le_bytes());
    b[8..12].copy_from_slice(&sender.code.to_le_bytes());
    b[16..20].copy_from_slice(&sender.pid.to_le_bytes());
    b[20..24].copy_from_slice(&sender.uid.to_le_bytes());
    b[24..32].copy_from_slice(&sender.value.to_le_bytes());
    if is_fault_signal(sig) && sender.pid == 0 {
        b[16..24].copy_from_slice(&sender.call_addr.to_le_bytes()); // si_addr
    }
    (b, (sender.err, sender.trapno, sender.cr2))
}
// wave12 CT end

// wave16 GI begin
/// [`take_siginfo`] for an i386 frame: the whole `siginfo_t` (a seccomp `SIGSYS` names the
/// i386 call and `AUDIT_ARCH_I386`), still in the x86_64 layout.
pub fn take_siginfo_ia32(sig: u32) -> ([u8; 128], (u64, u64, u64)) {
    let (tid, pid) = current_ids();
    let s = take_sender(&mut PROCS.lock(), pid, tid, sig);
    let mut f = siginfo_of(sig, &s);
    f[4..8].copy_from_slice(&s.errno.to_le_bytes());
    if sig == SIGSYS && s.code == SYS_SECCOMP {
        f[28..32].copy_from_slice(&super::seccomp::AUDIT_ARCH_I386.to_le_bytes());
    }
    (f, (s.err, s.trapno, s.cr2))
}
// wave16 GI end

/// The calling thread's alternate signal stack: base, size, and whether it is enabled (for
/// the other personalities' frame builders, `crate::personality`).
pub fn alt_stack() -> (u64, u64, bool) {
    let (tid, pid) = current_ids();
    PROCS.lock().get(&pid).and_then(|p| p.threads.get(&tid).map(|t| (t.alt_sp, t.alt_size, t.alt_size != 0))).unwrap_or((0, 0, false))
}

/// Sets the calling thread's blocked mask (internal numbers; `SIGKILL`/`SIGSTOP` stay
/// unblocked): the other personalities' `sigreturn` (`crate::personality`).
pub fn set_current_mask(mask: u64) {
    let (tid, pid) = current_ids();
    if let Some(t) = PROCS.lock().get_mut(&pid).and_then(|p| p.threads.get_mut(&tid)) {
        t.mask = mask & !UNBLOCKABLE;
    }
}

// wave6 G24 begin: the signal mask of `pselect6` (GNU make 4.4's jobserver waits in
// `pselect` with SIGCHLD unblocked only there; without the mask make -j2 waited for ever)

/// Makes `mask` the calling thread's blocked mask for a wait (`pselect6`); returns the mask
/// to put back with [`end_temp_mask`].
pub fn temp_mask(mask: u64) -> Option<u64> {
    let (tid, pid) = current_ids();
    let mut procs = PROCS.lock();
    let t = procs.get_mut(&pid)?.threads.get_mut(&tid)?;
    let old = t.mask;
    t.mask = mask & !UNBLOCKABLE;
    Some(old)
}

/// Ends a wait's temporary mask. When a signal the temporary mask lets through will run a
/// handler, the old mask comes back after that handler (as for `rt_sigsuspend`: the handler
/// runs under the temporary mask, as on Linux); otherwise it comes back now.
pub fn end_temp_mask(old: u64) {
    let (tid, pid) = current_ids();
    let mut procs = PROCS.lock();
    let Some(p) = procs.get_mut(&pid) else { return };
    let Some((t_pending, t_mask)) = p.threads.get(&tid).map(|t| (t.pending, t.mask)) else { return };
    let ready = (p.pending | t_pending) & !(t_mask & !UNBLOCKABLE);
    let handled = (1..p.actions.len() as u32).any(|s| s <= 64 && ready & bit(s) != 0 && p.actions[s as usize].handler > SIG_IGN);
    if handled {
        SUSPEND_RESTORE.lock().insert(tid, old);
    } else if let Some(t) = p.threads.get_mut(&tid) {
        t.mask = old;
    }
}
// wave6 G24 end

/// `fpstate` software-reserved bytes: the area is XSAVE state (Linux's FP_XSTATE_MAGIC1).
const FP_XSTATE_MAGIC1: u32 = 0x4650_5853;
/// After the XSAVE state in a signal frame (Linux's FP_XSTATE_MAGIC2).
const FP_XSTATE_MAGIC2: u32 = 0x4650_5845;
/// `uc_flags`: the frame's FPU area holds XSAVE state.
const UC_FP_XSTATE: u64 = 1;

/// Takes the extended (AVX) state from a signal frame's FPU area at `fp_addr` into `fpu`
/// (its first 512 bytes already copied), when the area says it holds XSAVE state (magic 1 in
/// the software-reserved bytes, magic 2 after the state) and XSAVE is in use. The header is
/// made valid for XRSTOR (only enabled components; compaction and reserved bytes 0): a
/// handler may have written anything there, and XRSTOR would fault in the kernel.
fn restore_xstate(fpu: &mut FpuState, fp_addr: u64) {
    if !crate::arch::idt::use_xsave() {
        return;
    }
    let word = |b: &[u8], off: usize| u32::from_le_bytes(b[off..off + 4].try_into().unwrap());
    let size = crate::arch::idt::xsave_size();
    let (magic1, extended, xstate_size) = (word(&fpu.0, 464), word(&fpu.0, 468) as usize, word(&fpu.0, 480) as usize);
    if magic1 != FP_XSTATE_MAGIC1 || xstate_size != size || extended != size + 4 || !prefault_current(fp_addr, extended as u64, false) {
        return;
    }
    let mut ext = alloc::vec![0u8; extended - 512];
    unsafe { core::ptr::copy_nonoverlapping((fp_addr + 512) as *const u8, ext.as_mut_ptr(), ext.len()) };
    if word(&ext, size - 512) != FP_XSTATE_MAGIC2 {
        return;
    }
    fpu.0[512..size].copy_from_slice(&ext[..size - 512]);
    let bv = u64::from_le_bytes(fpu.0[512..520].try_into().unwrap()) & crate::arch::idt::xcr0();
    fpu.0[512..520].copy_from_slice(&bv.to_le_bytes());
    fpu.0[520..576].fill(0);
}

/// Delivers pending signals before returning from a system call. `orig_nr` is the system
/// call number (for restarts); the result is already in `frame.rax`.
///
/// # Arguments
/// * `frame` - Syscall register frame.
/// * `fpu` - Pointer to thread's saved FPU state.
/// * `orig_nr` - Original syscall number invoked.
pub fn deliver_on_syscall_return(frame: &mut SyscallFrame, fpu: *mut FpuState, orig_nr: u64) {
    let result = frame.rax as i64;
    let (_, pid) = current_ids();
    let action = loop {
        if is_stopped(pid) {
            wait_while_stopped();
        }
        if super::ptrace::interrupt_pending() {
            super::ptrace::interrupt_stop(frame, fpu, orig_nr);
        }
        match dequeue() {
            Action::Stop(sig) if super::ptrace::is_traced(current_ids().0) => super::ptrace::group_stop(frame, fpu, orig_nr, sig),
            Action::Stop(sig) => stop_current(sig),
            Action::Trace(sig, s) => {
                let new = super::ptrace::signal_stop(frame, fpu, orig_nr, sig, &siginfo_of(sig, &s));
                if new != 0 {
                    inject(new);
                }
            }
            a => break a,
        }
    };
    match action {
        Action::Stop(_) | Action::Trace(..) => unreachable!(),
        Action::None => {
            if result == ERESTARTSYS || result == ERESTART_RESTARTBLOCK {
                // Interrupted by a signal that turned out to be ignored (or a stop): restart
                frame.rip -= 2;
                frame.rax = orig_nr;
                mark_restart(orig_nr);
            }
        }
        Action::Terminate(sig) => die(sig),
        Action::Handler(sig, act, old_mask) => {
            if result == ERESTARTSYS && act.flags & SA_RESTART != 0 {
                frame.rip -= 2;
                frame.rax = orig_nr;
                mark_restart(orig_nr);
            } else if result == ERESTARTSYS || result == ERESTART_RESTARTBLOCK {
                frame.rax = EINTR as u64;
            }
            let mut regs = UserRegs {
                r8: frame.r8,
                r9: frame.r9,
                r10: frame.r10,
                r11: frame.rflags,
                r12: frame.r12,
                r13: frame.r13,
                r14: frame.r14,
                r15: frame.r15,
                rdi: frame.rdi,
                rsi: frame.rsi,
                rbp: frame.rbp,
                rbx: frame.rbx,
                rdx: frame.rdx,
                rax: frame.rax,
                rcx: frame.rip,
                rsp: frame.rsp,
                rip: frame.rip,
                rflags: frame.rflags,
            };
            let fpu_ref = unsafe { &*fpu };
            // (wave13 GFW: a system call comes from 64-bit code: the layout's 64-bit user code)
            if !build_frame(&mut regs, fpu_ref, sig, &act, old_mask, crate::arch::gdt::user_cs_ss(crate::arch::segments::layout_fbsd()).0) {
                die(SIGSEGV);
            }
            // wave15 GM: macOS's _sigtramp takes six arguments (rcx = &siginfo, r8 = &ucontext,
            // r9 = the token): sysretq cannot load rcx, so such a frame leaves by iretq
            crate::personality::leave_signal_frame(&regs, fpu_ref, crate::arch::gdt::user_cs_ss(crate::arch::segments::layout_fbsd()).0);
            // wave16 GI: a 32-bit program's handler (after a 64-bit call made from 64-bit
            // code it jumped to) runs as 32-bit code: sysretq cannot go there
            if super::ia32::is_current() {
                unsafe { return_to_user(&regs, fpu_ref, crate::arch::gdt::USER32_CS) }
            }
            frame.rip = regs.rip;
            frame.rsp = regs.rsp;
            frame.rdi = regs.rdi;
            frame.rsi = regs.rsi;
            frame.rdx = regs.rdx;
            frame.rax = regs.rax;
            frame.rflags = regs.rflags;
        }
    }
}

/// Delivers pending signals to a thread about to return to user mode from an interrupt
/// or exception.
///
/// # Arguments
/// * `ctx` - Exception register context.
/// * `fpu` - Pointer to thread's saved FPU state.
pub fn deliver_on_trap_return(ctx: &mut ExceptionContext, fpu: *mut FpuState) {
    trap_deliver(ctx, fpu, None)
}

// wave16 GI begin
/// [`deliver_on_trap_return`] after a 32-bit program's `int $0x80` call `nr` (`u64::MAX`:
/// none to restart): an interrupted call (`-ERESTARTSYS` in `rax`) restarts at `eip - 2`
/// when no handler runs or the handler has `SA_RESTART`, and fails with `EINTR` otherwise.
pub fn deliver_on_int80_return(ctx: &mut ExceptionContext, fpu: *mut FpuState, nr: u64) {
    trap_deliver(ctx, fpu, if nr == u64::MAX { None } else { Some(nr) })
}

/// Whether the call in `ctx` was interrupted for a signal (`restart`: an `int $0x80` call).
fn interrupted(ctx: &ExceptionContext, restart: Option<u64>) -> Option<u64> {
    let nr = restart?;
    (ctx.rax as i64 == ERESTARTSYS || ctx.rax as i64 == ERESTART_RESTARTBLOCK).then_some(nr)
}
// wave16 GI end

/// The body of [`deliver_on_trap_return`] (wave16 GI: with the `int $0x80` call to restart).
fn trap_deliver(ctx: &mut ExceptionContext, fpu: *mut FpuState, restart: Option<u64>) {
    if (ctx.cs & 3) != 3 || fpu.is_null() {
        return;
    }
    let (_, pid) = current_ids();
    let stopped = PROCS.try_lock().map_or(false, |p| p.get(&pid).map_or(false, |p| p.stopped));
    if !stopped && !signal_pending() && !super::ptrace::interrupt_pending() {
        // wave16 GI: nothing to deliver after all (taken by another thread): restart
        if let Some(nr) = interrupted(ctx, restart) {
            ctx.rip -= 2;
            ctx.rax = nr;
        }
        return;
    }
    let action = loop {
        if is_stopped(pid) {
            wait_while_stopped();
        }
        if super::ptrace::interrupt_pending() {
            super::ptrace::interrupt_stop(ctx, fpu, u64::MAX);
        }
        match dequeue() {
            Action::Stop(sig) if super::ptrace::is_traced(current_ids().0) => super::ptrace::group_stop(ctx, fpu, u64::MAX, sig),
            Action::Stop(sig) => stop_current(sig),
            Action::Trace(sig, s) => {
                let new = super::ptrace::signal_stop(ctx, fpu, u64::MAX, sig, &siginfo_of(sig, &s));
                if new != 0 {
                    inject(new);
                }
            }
            a => break a,
        }
    };
    match action {
        Action::Stop(_) | Action::Trace(..) => unreachable!(),
        Action::None => {
            // wave16 GI: an interrupted int $0x80 call whose signal needed no handler
            if let Some(nr) = interrupted(ctx, restart) {
                ctx.rip -= 2;
                ctx.rax = nr;
            }
        }
        Action::Terminate(sig) => die(sig),
        Action::Handler(sig, act, old_mask) => {
            // wave16 GI begin: an interrupted int $0x80 call
            if let Some(nr) = interrupted(ctx, restart) {
                if ctx.rax as i64 == ERESTARTSYS && act.flags & SA_RESTART != 0 {
                    ctx.rip -= 2;
                    ctx.rax = nr;
                } else {
                    ctx.rax = EINTR as u64;
                }
            }
            // wave16 GI end
            let mut regs = UserRegs {
                r8: ctx.r8,
                r9: ctx.r9,
                r10: ctx.r10,
                r11: ctx.r11,
                r12: ctx.r12,
                r13: ctx.r13,
                r14: ctx.r14,
                r15: ctx.r15,
                rdi: ctx.rdi,
                rsi: ctx.rsi,
                rbp: ctx.rbp,
                rbx: ctx.rbx,
                rdx: ctx.rdx,
                rax: ctx.rax,
                rcx: ctx.rcx,
                rsp: ctx.rsp,
                rip: ctx.rip,
                rflags: ctx.rflags,
            };
            let fpu_ref = unsafe { &*fpu };
            if !build_frame(&mut regs, fpu_ref, sig, &act, old_mask, ctx.cs as u16) {
                die(SIGSEGV);
            }
            // The handler runs as 64-bit code, whatever was interrupted (wave13 GFW: in the
            // layout of this CPU's task: FreeBSD's 0x43/0x3b for a FreeBSD program)
            let (ucs, uss) = crate::arch::gdt::user_cs_ss(crate::arch::segments::layout_fbsd());
            // wave16 GI: a 32-bit program's handler is 32-bit code
            let (ucs, uss) = if super::ia32::is_current() { (crate::arch::gdt::USER32_CS, crate::arch::gdt::USER_DS) } else { (ucs, uss) };
            ctx.cs = ucs as u64;
            ctx.ss = uss as u64;
            ctx.rip = regs.rip;
            ctx.rsp = regs.rsp;
            ctx.rdi = regs.rdi;
            ctx.rsi = regs.rsi;
            ctx.rdx = regs.rdx;
            ctx.rax = regs.rax;
            ctx.rflags = regs.rflags;
            // wave15 GM: macOS's _sigtramp also takes rcx, r8, r9 (other frames keep them)
            ctx.rcx = regs.rcx;
            ctx.r8 = regs.r8;
            ctx.r9 = regs.r9;
        }
    }
}

/// Raises a synchronous fault signal (`SIGSEGV`, `SIGILL`, `SIGFPE`, `SIGBUS`) in the
/// current thread. If the signal is blocked or has no handler, the process dies.
///
/// # Arguments
/// * `ctx` - Exception register context.
/// * `fpu` - Pointer to thread's saved FPU state.
/// * `sig` - Synchronous signal to force.
pub fn force_fault_signal(ctx: &mut ExceptionContext, fpu: *mut FpuState, sig: u32) {
    let (tid, pid) = current_ids();
    // A tracer sees the fault first, whatever the disposition
    let traced = super::ptrace::is_traced(tid);
    let handled = {
        let mut procs = PROCS.lock();
        match procs.get_mut(&pid) {
            Some(p) => {
                let act = p.actions[sig as usize];
                let Some(t) = own_thread_sig(&mut p.threads, p.zombie, tid) else { return };
                let usable = traced || (act.handler > SIG_IGN && t.mask & bit(sig) == 0);
                if usable {
                    t.pending |= bit(sig);
                    t.mask &= !bit(sig);
                    t.senders[sig as usize] = fault_sender(ctx, sig);
                }
                usable
            }
            None => false,
        }
    };
    if !handled {
        // As Linux's "segfault at ... ip ... sp ... error ..." line in the kernel log
        let addr = if ctx.vector == 14 { x86_64::registers::control::Cr2::read_raw() } else { 0 };
        let area = super::mm::current_mm().and_then(|mm| {
            let mm = mm.try_lock()?;
            let v = mm.find_vma(ctx.rip)?;
            Some(alloc::format!("{:#x}-{:#x} prot {} {}", v.start, v.end, v.prot, v.name.as_deref().unwrap_or("")))
        });
        let code = unsafe {
            let mut b = [0u8; 8];
            if crate::memory::vm::prefault_current(ctx.rip, 8, false) {
                core::ptr::copy_nonoverlapping(ctx.rip as *const u8, b.as_mut_ptr(), 8);
            }
            b
        };
        let exe = crate::task::SCHEDULER.try_lock().and_then(|s| s.exe_of(pid)).unwrap_or_default();
        crate::kprintln!(
            "[linux] pid {} ({}) cpu {} signal {} at {:#x} ip {:#x} sp {:#x} error {:#x} vector {} in [{}] code {:02x?}",
            pid,
            exe,
            crate::arch::percpu::cpu(),
            sig,
            addr,
            ctx.rip,
            ctx.rsp,
            ctx.error_code,
            ctx.vector,
            area.unwrap_or_default(),
            code
        );
        // The registers and the stack around the fault (diagnosis of user-memory corruption)
        crate::kprintln!(
            "[linux]   rax {:#x} rbx {:#x} rcx {:#x} rdx {:#x} rsi {:#x} rdi {:#x} rbp {:#x}",
            ctx.rax, ctx.rbx, ctx.rcx, ctx.rdx, ctx.rsi, ctx.rdi, ctx.rbp
        );
        crate::kprintln!(
            "[linux]   r8 {:#x} r9 {:#x} r10 {:#x} r11 {:#x} r12 {:#x} r13 {:#x} r14 {:#x} r15 {:#x}",
            ctx.r8, ctx.r9, ctx.r10, ctx.r11, ctx.r12, ctx.r13, ctx.r14, ctx.r15
        );
        // wave13 GFW: the segment state (32-bit code, Wine's FS/GS bases)
        {
            let (ds, es, fs, gs) = crate::arch::segments::current_selectors();
            let (fsb, gsb) = crate::arch::segments::current_bases();
            crate::kprintln!(
                "[linux]   cs {:#x} ss {:#x} ds {:#x} es {:#x} fs {:#x} gs {:#x} fsbase {:#x} gsbase {:#x}",
                ctx.cs, ctx.ss, ds, es, fs, gs, fsb, gsb
            );
        }
        let base = ctx.rsp.wrapping_sub(0x20) & !7;
        // (w24-b review 1: only a user range: a kernel-mode rsp is never read here)
        if crate::memory::vm::is_user_range(base, 0xe0) && crate::memory::vm::prefault_current(base, 0xe0, false) {
            for row in 0..7u64 {
                let a = base + row * 0x20;
                // SAFETY: the range was faulted in readable just above
                let w: [u64; 4] = unsafe { core::ptr::read_unaligned(a as *const [u64; 4]) };
                crate::kprintln!("[linux]   stack {:#x}: {:016x} {:016x} {:016x} {:016x}", a, w[0], w[1], w[2], w[3]);
            }
        }
        fault_code_refs(ctx); // w24-b
        die(sig);
    }
    deliver_on_trap_return(ctx, fpu);
}

/// w24-b: after a fatal fault's register and stack lines, the code addresses among them as
/// `file+offset` (offset in the file: `addr2line -e FILE` / `objdump --start-address` in the
/// chroot): the registers, then each stack word of the first 2 KiB above `rsp` that points into
/// an executable file mapping (the return addresses: which library called what). At most 32
/// stack lines. Without the address space's lock (taken elsewhere) nothing is printed.
fn fault_code_refs(ctx: &ExceptionContext) {
    // The stack words first (a fault-in takes the address space's lock)
    let sp = ctx.rsp & !7;
    let mut words = [0u64; 0x100];
    // (near the stack's top a shorter window)
    let n = [0x100usize, 0x80, 0x20].into_iter().find(|&n| crate::memory::vm::is_user_range(sp, n as u64 * 8) && crate::memory::vm::prefault_current(sp, n as u64 * 8, false)).unwrap_or(0);
    let have_stack = n > 0;
    if have_stack {
        for (i, w) in words[..n].iter_mut().enumerate() {
            // SAFETY: the range was faulted in readable just above
            *w = unsafe { core::ptr::read_unaligned((sp + i as u64 * 8) as *const u64) };
        }
    }
    let Some(mm) = super::mm::current_mm() else { return };
    let Some(mm) = mm.try_lock() else {
        crate::kprintln!("[linux]   (code references skipped: the address space is locked)");
        return;
    };
    let name_of = |a: u64| -> Option<alloc::string::String> {
        let v = mm.find_vma(a)?;
        if v.prot & crate::memory::vm::PROT_EXEC == 0 {
            return None;
        }
        let pgoff = match &v.backing {
            crate::memory::vm::Backing::Object { pgoff, .. } => *pgoff,
            _ => 0,
        };
        Some(alloc::format!("{}+{:#x}", v.name.as_deref().unwrap_or("[anon exec]"), pgoff * 4096 + (a - v.start)))
    };
    let regs = [
        ("rip", ctx.rip), ("rax", ctx.rax), ("rbx", ctx.rbx), ("rcx", ctx.rcx), ("rdx", ctx.rdx), ("rsi", ctx.rsi), ("rdi", ctx.rdi),
        ("rbp", ctx.rbp), ("r8", ctx.r8), ("r9", ctx.r9), ("r10", ctx.r10), ("r11", ctx.r11), ("r12", ctx.r12), ("r13", ctx.r13),
        ("r14", ctx.r14), ("r15", ctx.r15),
    ];
    for (r, v) in regs {
        if let Some(n) = name_of(v) {
            crate::kprintln!("[linux]   code ref {} {:#x} = {}", r, v, n);
        }
    }
    if !have_stack {
        return;
    }
    let mut shown = 0;
    for (i, &w) in words[..n].iter().enumerate() {
        if let Some(n) = name_of(w) {
            crate::kprintln!("[linux]   code ref sp+{:#x} {:#x} = {}", i * 8, w, n);
            shown += 1;
            if shown == 32 {
                break;
            }
        }
    }
}

/// Restores the context saved in the signal frame and returns to it.
///
/// # Arguments
/// * `frame` - Syscall frame from which `rsp` is retrieved.
///
/// # Returns
/// Does not return (`!`).
pub fn sys_rt_sigreturn(frame: &SyscallFrame) -> ! {
    let (regs, fpu, cs) = restore_sigframe(frame);
    unsafe { return_to_user(&regs, &fpu, cs) }
}

/// The context `rt_sigreturn` returns to: the registers, FPU state and code segment saved
/// in the signal frame at `frame.rsp` (checked and sanitised), the restored signal mask
/// already in place, and a signal deliverable now already delivered on it.
pub(crate) fn restore_sigframe(frame: &SyscallFrame) -> (UserRegs, FpuState, u16) {
    let uc = frame.rsp; // the handler's `ret` popped pretcode, so rsp points at the ucontext
    let mut raw = [0u8; 304];
    if !prefault_current(uc, 304, false) {
        die(SIGSEGV);
    }
    unsafe { core::ptr::copy_nonoverlapping(uc as *const u8, raw.as_mut_ptr(), 304) };
    let get = |off: usize| u64::from_le_bytes(raw[off..off + 8].try_into().unwrap());
    let mc = 40;
    let g = |i: usize| get(mc + i * 8);
    let mut regs = UserRegs {
        r8: g(0),
        r9: g(1),
        r10: g(2),
        r11: g(3),
        r12: g(4),
        r13: g(5),
        r14: g(6),
        r15: g(7),
        rdi: g(8),
        rsi: g(9),
        rbp: g(10),
        rbx: g(11),
        rdx: g(12),
        rax: g(13),
        rcx: g(14),
        rsp: g(15),
        rip: g(16),
        // User code may only change the arithmetic flags, DF, TF... keep IF set
        rflags: (g(17) & 0x0000_0000_0025_4DD5) | 0x202,
    };
    let fp_addr = get(mc + 184);
    let mask = get(296);
    // Back to 32-bit code if that is what the signal interrupted; any other code segment
    // means 64-bit (Hydra's are the only ones a thread can run in)
    let cs = if u16::from_le_bytes([raw[mc + 144], raw[mc + 145]]) == crate::arch::gdt::USER32_CS {
        crate::arch::gdt::USER32_CS
    } else {
        crate::arch::gdt::USER_CS
    };

    let (tid, pid) = current_ids();
    if let Some(t) = PROCS.lock().get_mut(&pid).and_then(|p| p.threads.get_mut(&tid)) {
        t.mask = mask & !UNBLOCKABLE;
    }

    let mut fpu = FpuState::new();
    if fp_addr != 0 && prefault_current(fp_addr, 512, false) {
        unsafe { core::ptr::copy_nonoverlapping(fp_addr as *const u8, fpu.0.as_mut_ptr(), 512) };
        // Keep MXCSR's reserved bits clear or FXRSTOR faults
        let mxcsr = u32::from_le_bytes(fpu.0[24..28].try_into().unwrap()) & 0xFFFF;
        fpu.0[24..28].copy_from_slice(&mxcsr.to_le_bytes());
        fpu.legacy_written();
        restore_xstate(&mut fpu, fp_addr);
    }
    // A tracer's exit stop for rt_sigreturn (it does not return through the dispatcher)
    if super::ptrace::is_traced(current_ids().0) {
        super::ptrace::sigreturn_exit(&mut regs, &mut fpu);
    }
    if regs.rip >= crate::memory::vm::USER_SPACE_END || regs.rsp >= crate::memory::vm::USER_SPACE_END {
        die(SIGSEGV);
    }
    if cs == crate::arch::gdt::USER32_CS {
        // 32-bit code only has 32-bit pointers (iretq would fault on a larger RIP); after
        // the tracer's stop, which may have changed them
        regs.rip &= 0xFFFF_FFFF;
        regs.rsp &= 0xFFFF_FFFF;
    }
    // Linux leaves sigreturn through the usual exit path: a signal deliverable now (under
    // the restored mask, a further queued real-time instance, or one sent during the
    // handler) is delivered before user code resumes. (A traced thread gets it at its next
    // system call or trap: its stops need that entry's frame.)
    let mut cs = cs;
    if signal_pending() && !super::ptrace::is_traced(tid) {
        match dequeue() {
            Action::Handler(sig, act, old_mask) => {
                if !build_frame(&mut regs, &fpu, sig, &act, old_mask, cs) {
                    die(SIGSEGV);
                }
                // the handler runs as 64-bit code (wave16 GI: a 32-bit program's as 32-bit code)
                cs = if super::ia32::is_current() { crate::arch::gdt::USER32_CS } else { crate::arch::gdt::USER_CS };
            }
            Action::Terminate(sig) => die(sig),
            Action::Stop(sig) => stop_current(sig),
            Action::Trace(..) | Action::None => {}
        }
    }
    (regs, fpu, cs)
}

/// Returns to user mode with every register (including `rcx`/`r11`) taken from `regs`
/// and the FPU state from `fpu`, via `iretq`. Used where `sysret` cannot restore the
/// full context.
///
/// # Arguments
/// * `regs` - Complete user-mode register state to restore.
/// * `fpu` - Floating-point state image to restore.
/// * `cs` - Code segment: [`crate::arch::gdt::USER_CS`] or [`crate::arch::gdt::USER32_CS`].
///
/// # Returns
/// Does not return (`!`).
///
/// # Safety
/// - `regs.rip` and `regs.rsp` must point to valid user-space addresses mapped in the active page table.
/// - `regs.rflags` must have `IF` (`0x200`) set and privileged flags masked properly for Ring 3 execution.
/// - `fpu` must contain a valid 64-byte-aligned 512-byte `FXRSTOR64` image with reserved `MXCSR` bits cleared.
pub unsafe fn return_to_user(regs: &UserRegs, fpu: &FpuState, cs: u16) -> ! {
    let regs = *regs;
    // Back to user mode: interrupts stay off until iretq, the kernel lock is released and
    // the user GS base swapped in (as on every return to user mode)
    x86_64::instructions::interrupts::disable();
    crate::arch::smp::flush_kick();
    crate::arch::smp::bkl_exit();
    let xsave = crate::arch::idt::use_xsave() as u64;
    // wave13 GFW: the stack segment of the layout this CPU has loaded (FreeBSD's 0x3b for a
    // FreeBSD task: its Wine compares %ss with the data selector it saw at start)
    let ss = crate::arch::gdt::user_cs_ss(crate::arch::segments::layout_fbsd()).1 as u64;
    core::arch::asm!(
        // The FPU state first: XRSTOR takes its component mask in EDX:EAX, so the register
        // set's pointer arrives in RCX and moves to RAX after
        "test r8, 1",
        "jz 2f",
        "mov eax, -1",
        "mov edx, -1",
        "xrstor64 [rsi]",
        "jmp 3f",
        "2:",
        "fxrstor64 [rsi]",
        "3:",
        "mov rax, rcx",
        "push r9",            // SS (gdt::USER_DS, or FBSD_UDATA: wave13 GFW)
        "push qword ptr [rax + 15*8]", // RSP
        "push qword ptr [rax + 17*8]", // RFLAGS
        "push rdi",           // CS (gdt::USER_CS or USER32_CS)
        "push qword ptr [rax + 16*8]", // RIP
        "mov r8,  [rax + 0*8]",
        "mov r9,  [rax + 1*8]",
        "mov r10, [rax + 2*8]",
        "mov r11, [rax + 3*8]",
        "mov r12, [rax + 4*8]",
        "mov r13, [rax + 5*8]",
        "mov r14, [rax + 6*8]",
        "mov r15, [rax + 7*8]",
        "mov rdi, [rax + 8*8]",
        "mov rsi, [rax + 9*8]",
        "mov rbp, [rax + 10*8]",
        "mov rbx, [rax + 11*8]",
        "mov rdx, [rax + 12*8]",
        "mov rcx, [rax + 14*8]",
        "mov rax, [rax + 13*8]",
        "swapgs",
        "iretq",
        // The pointer must sit in the register loaded last (RAX): any other could be
        // overwritten by the loads before it is done with
        in("r8") xsave,
        in("r9") ss,
        in("rdi") cs as u64,
        in("rsi") fpu as *const FpuState,
        in("rcx") &regs as *const UserRegs,
        options(noreturn)
    );
}

// ----------------------------------------------------------------------
// wait4 / waitid
// ----------------------------------------------------------------------

/// `wait4` / `waitid` option flag: return immediately if no child has changed state (`WNOHANG`).
const WNOHANG: u64 = 1;
/// `wait4` / `waitid` option flag: also report stopped children (`WUNTRACED` / `WSTOPPED`).
const WUNTRACED: u64 = 2;
/// `waitid` option flag: report children that exited (`WEXITED`; implied for `wait4`).
const WEXITED: u64 = 4;
/// `wait4` / `waitid` option flag: also report continued children (`WCONTINUED`).
const WCONTINUED: u64 = 8;
/// `waitid` option flag: leave the child in a waitable state without reaping it (`WNOWAIT`).
const WNOWAIT: u64 = 0x0100_0000;

/// Status values `wait` reports for job-control state changes.
const WAIT_CONTINUED: i32 = 0xffff;
/// Encodes a stop signal `sig` into the 16-bit status word reported by `wait4`.
///
/// # Arguments
/// * `sig` - Signal number causing the stop.
///
/// # Returns
/// Encoded wait status word.
fn wait_status_stopped(sig: u32) -> i32 {
    0x7f | ((sig as i32) << 8)
}

/// Returns `true` if `child` is a direct child of `me` matching the `wait` selector `sel`.
///
/// # Arguments
/// * `child` - Child process candidate.
/// * `me` - Parent process ID.
/// * `my_pgid` - Parent's process group ID.
/// * `sel` - Wait selector (< -1 for pgid, -1 for any, 0 for pgid, >0 for pid).
///
/// # Returns
/// `true` if the child matches the selection criteria, `false` otherwise.
fn matches(child: &Process, me: u64, my_pgid: u64, sel: i64) -> bool {
    child.ppid == me
        && match sel {
            -1 => true,
            0 => child.pgid == my_pgid,
            s if s > 0 => child.pid == s as u64,
            s => child.pgid == (-s) as u64,
        }
}

/// Finds (and unless `keep`, reaps) a zombie child matching `sel`.
///
/// # Arguments
/// * `sel` - Wait selector.
/// * `options` - Wait option flags (`WNOHANG`, `WUNTRACED`, `WCONTINUED`, `WNOWAIT`).
///
/// # Returns
/// `Ok(Some((pid, status)))` if child found (wave16 GS: `pid` as the caller's PID namespace shows it), `Ok(None)` if matching children exist but none exited,
/// or `Err(-ECHILD)` if no matching children exist.
fn reap(sel: i64, options: u64) -> Result<Option<(u64, i32)>, i64> {
    let keep = options & WNOWAIT != 0;
    let (_, me) = current_ids();
    let mut procs = PROCS.lock();
    let my_pgid = procs.get(&me).map_or(me, |p| p.pgid);
    // wave16 GS: the answer's id as the caller's view shows it (outward), found before the
    // process table is let go (a reaped child's number could be pruned after)
    let my_view = ProcView::of(&*procs, me);
    let view = |procs: &BTreeMap<u64, alloc::boxed::Box<Process>>, pid: u64| my_view.outward(procs, pid);
    let mut any = false;
    // Stops and exits of threads the caller traces
    if let Some(r) = super::ptrace::wait_report(me, sel, keep) {
        return Ok(Some((view(&procs, r.0), r.1)));
    }
    // (pid, status, kind): 0 = exited (reap), 1 = stopped, 2 = continued
    let mut found = None;
    for c in procs.values() {
        if matches(c, me, my_pgid, sel) {
            any = true;
            if c.zombie {
                // waitid without WEXITED (only stops or continues) leaves exited children
                if options & WEXITED != 0 {
                    found = Some((c.pid, c.exit_status.unwrap_or(0), 0));
                    break;
                }
                continue;
            }
            if options & WUNTRACED != 0 && c.stopped && !c.stop_reported {
                found = Some((c.pid, wait_status_stopped(c.stop_sig), 1));
                break;
            }
            if options & WCONTINUED != 0 && c.continued {
                found = Some((c.pid, WAIT_CONTINUED, 2));
                break;
            }
        }
    }
    if !any && !super::ptrace::has_tracee(me, sel) {
        return Err(ECHILD);
    }
    // (the child's view ID before it leaves the table)
    let shown = found.map(|(pid, _, _)| view(&procs, pid));
    if let Some((pid, _, kind)) = found {
        if !keep {
            match kind {
                0 => {
                    // Its CPU time (and its waited-for children's) counts for the waiter
                    if let Some(c) = procs.remove(&pid) {
                        if let Some(p) = procs.get_mut(&me) {
                            p.child_ticks.0 += c.dead_ticks.0 + c.child_ticks.0;
                            p.child_ticks.1 += c.dead_ticks.1 + c.child_ticks.1;
                            // w30-n: its page faults likewise
                            for k in 0..2 {
                                p.child_faults[k] += c.dead_faults[k] + c.child_faults[k];
                            }
                        }
                        // (wave17 G17-A review: the last of a PID namespace frees its numbers)
                        crate::lx::procview_kernel::note_gone(&procs, c.ns.pid_inits.last().copied());
                    }
                }
                1 => procs.get_mut(&pid).unwrap().stop_reported = true,
                _ => procs.get_mut(&pid).unwrap().continued = false,
            }
        }
    }
    Ok(found.map(|(_, status, _)| (shown.unwrap_or(0), status)))
}

/// Encodes an exit status the way `wait` reports it.
///
/// # Arguments
/// * `code` - Process exit code.
///
/// # Returns
/// Encoded 16-bit status integer.
pub fn wait_status_exit(code: i32) -> i32 {
    (code & 0xff) << 8
}

/// Waits until a matching child changes state (exit, stop, continue: all wake
/// [`super::pidfd::EXIT_WQ`]), `WNOHANG` applies, or a signal interrupts the wait.
///
/// # Arguments
/// * `sel` - Wait selector.
/// * `options` - Wait option flags.
///
/// # Returns
/// `Ok(Some((pid, status)))` on state change, `Ok(None)` for non-blocking wait without change,
/// or `Err(code)` on signal or failure.
fn wait_loop(sel: i64, options: u64) -> Result<Option<(u64, i32)>, i64> {
    let mut waits = crate::task::wait::WaitSet::new();
    waits.add(crate::task::wait::QueueRef::Static(&super::pidfd::EXIT_WQ));
    loop {
        waits.register();
        match reap(sel, options)? {
            Some(r) => return Ok(Some(r)),
            None if options & WNOHANG != 0 => return Ok(None),
            None => {}
        }
        if signal_pending() {
            return Err(ERESTARTSYS);
        }
        waits.wait(None);
    }
}

/// Waits for a child process to change state.
///
/// # Arguments
/// * `pid` - Child selector (< -1 for pgid, -1 for any, 0 for caller pgid, >0 for pid).
/// * `status_ptr` - User pointer to store exit status integer, or `0`.
/// * `options` - Wait options (`WNOHANG`, `WUNTRACED`, `WCONTINUED`).
/// * `_rusage` - Pointer to `rusage` structure (ignored).
///
/// # Returns
/// Process ID of the child on success, `0` if `WNOHANG` and no change, or a negative Linux error code.
pub fn sys_wait4(pid: i64, status_ptr: u64, options: u64, _rusage: u64) -> i64 {
    // wave17 G17-A: a child or process group as the caller names it (inward; one outside
    // its view is no child of it: ECHILD, as Linux's wait4 answers for an unknown pid)
    let pid = if pid > 0 || pid < -1 { wait_target(pid) } else { pid };
    // wait4 always reports exits (Linux adds WEXITED)
    match wait_loop(pid, options | WEXITED) {
        Ok(Some((pid, status))) => {
            if status_ptr != 0 && !write_bytes(status_ptr, &status.to_le_bytes()) {
                return EFAULT;
            }
            pid as i64 // wave16 GS: (as the caller's PID namespace shows it: `reap`)
        }
        Ok(None) => 0,
        Err(e) => e,
    }
}

/// wave17 G17-A: a `wait` selector the caller gave (a child `pid` > 0, a group `-pgid`) with
/// system-wide IDs, through the caller's PID namespace (one outside it selects nothing,
/// [`crate::lx::procview::NO_PID`]: the wait answers `ECHILD`). Not hidden by a jail
/// (review M4): the caller's own children are always its to wait for (wait selects only
/// them), and a group is the jail's to hide member by member.
fn wait_target(sel: i64) -> i64 {
    let view = ProcView::current();
    let id = {
        let procs = PROCS.lock();
        view.inward_ns(&*procs, sel.unsigned_abs())
    };
    let id = id.unwrap_or(crate::lx::procview::NO_PID) as i64;
    if sel < 0 { -id } else { id }
}

/// Waits for a child process state change and populates a `siginfo_t`.
///
/// # Arguments
/// * `idtype` - Target type (`P_ALL`, `P_PID`, `P_PGID`, `P_PIDFD`).
/// * `id` - Target identifier corresponding to `idtype`.
/// * `infop` - User pointer to `siginfo_t` structure.
/// * `options` - Wait options.
///
/// # Returns
/// `0` on success, or a negative Linux error code on failure.
pub fn sys_waitid(idtype: u64, id: u64, infop: u64, options: u64) -> i64 {
    let sel = match idtype {
        0 => -1,               // P_ALL
        // wave17 G17-A: as the caller names them (inward)
        // (review L1: as Linux, P_PID needs a positive ID and P_PGID a non-negative one)
        1 if id as u32 as i32 <= 0 => return EINVAL,
        1 => wait_target(id as u32 as i32 as i64), // P_PID
        2 if (id as u32 as i32) < 0 => return EINVAL,
        2 if id as u32 == 0 => 0,                  // P_PGID 0: the caller's group
        2 => wait_target(-(id as u32 as i32 as i64)), // P_PGID
        3 => match super::pidfd::pid_of(id) {
            // P_PIDFD
            Ok(pid) => pid as i64,
            Err(e) => return e,
        },
        _ => return EINVAL,
    };
    if options & (4 | WUNTRACED | WCONTINUED) == 0 {
        return EINVAL; // need at least one of WEXITED, WSTOPPED, WCONTINUED
    }
    match wait_loop(sel, options) {
        Ok(Some((pid, status))) => {
            if infop != 0 {
                let mut info = [0u8; 128];
                info[0..4].copy_from_slice(&(SIGCHLD as i32).to_le_bytes());
                // CLD_EXITED 1, CLD_KILLED 2, CLD_STOPPED 5, CLD_CONTINUED 6
                let (code, value) = if status == WAIT_CONTINUED {
                    (6, SIGCONT as i32)
                } else if status & 0xff == 0x7f {
                    (5, (status >> 8) & 0xff)
                } else if status & 0x7f == 0 {
                    (1, (status >> 8) & 0xff)
                } else {
                    (2, status & 0x7f)
                };
                info[8..12].copy_from_slice(&(code as i32).to_le_bytes());
                info[16..20].copy_from_slice(&(pid as i32).to_le_bytes()); // wave16 GS: (translated by `reap`)
                info[24..28].copy_from_slice(&value.to_le_bytes());
                if !write_bytes(infop, &info) {
                    return EFAULT;
                }
            }
            0
        }
        Ok(None) => {
            if infop != 0 {
                write_bytes(infop, &[0u8; 128]);
            }
            0
        }
        Err(e) => e,
    }
}
