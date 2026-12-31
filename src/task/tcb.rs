//! # Task Subsystem: Task Control Block (TCB) and Execution Context
//!
//! Defines the [`Task`] control block, saved x86_64 CPU register context ([`TaskRegisters`]),
//! scheduling state (`TaskState`), priority levels (`TaskPriority`), privilege rings
//! ([`PrivilegeMode`]), and OS ABI personalities ([`TaskPersonality`]).
//!
//! ## Architectural Role & Design Rationale
//!
//! Every thread of execution in Hydra OS—whether a Ring 0 kernel thread, a native Hydra
//! Ring 3 process, or a Linux ABI thread—is represented by a [`Task`] instance stored in
//! `super::scheduler::Scheduler`. Separating the TCB data structures from scheduling policy
//! keeps context-switch state, POSIX credentials, file descriptor tables, capability spaces,
//! and virtual memory handles self-contained in one canonical record.
//!
//! ## Key Types & Interfaces
//!
//! - `TaskId`: Unique 64-bit identifier (`PID` / `TID`) for a kernel or user task.
//! - [`Task`]: Complete Task Control Block holding registers, stacks, credentials, `FdTable`, and `Mm`.
//! - [`TaskRegisters`]: Saved general-purpose, instruction/stack pointer, segment, and `CR3` registers.
//! - `TaskState`, `TaskPriority`, [`PrivilegeMode`], [`TaskPersonality`]: Task classification enums.
//!
//! ## Hardware & Dependency Context
//!
//! - **x86_64 Context Switch**: [`TaskRegisters`] mirrors the register frame captured and restored
//!   across [`crate::arch::idt::ExceptionContext`] during `iretq` transitions.
//! - **FPU/SIMD**: Each [`Task`] owns a heap-allocated [`crate::arch::idt::FpuState`] save area.

use alloc::boxed::Box;
use crate::arch::idt::ExceptionContext;
use crate::capability::table::CapabilityTable;

/// Unique 64-bit identifier for a kernel task.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct TaskId(pub u64);

/// Lifecycle state of a thread/task.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TaskState {
    /// Runnable and waiting in the scheduler queue for a CPU timeslice.
    Ready,
    /// Currently executing on the CPU.
    Running,
    /// Suspended waiting on a synchronization primitive, futex, or I/O event.
    Blocked,
    /// Suspended until the system PIT timer reaches `wake_tick`.
    Sleeping {
        /// Target PIT tick count at which the task transitions back to [`TaskState::Ready`].
        wake_tick: u64,
    },
    /// Terminated and awaiting resource reaping.
    Dead,
}

impl TaskState {
    /// Returns a static string name for this task state.
    ///
    /// # Returns
    ///
    /// Static string slice representing the state name (e.g. `"Ready"`, `"Running"`).
    pub fn as_str(&self) -> &'static str {
        match self {
            TaskState::Ready => "Ready",
            TaskState::Running => "Running",
            TaskState::Blocked => "Blocked",
            TaskState::Sleeping { .. } => "Sleeping",
            TaskState::Dead => "Dead",
        }
    }
}

/// Scheduling priority level.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum TaskPriority {
    /// Lowest priority; scheduled only when no other task is ready (used by the CPU halt loop).
    Idle = 0,
    /// Background priority for low-urgency work.
    Low = 1,
    /// Default priority for interactive shells and standard user processes.
    Normal = 2,
    /// Elevated priority for latency-sensitive kernel services (e.g. network stack).
    High = 3,
    /// Highest scheduling priority.
    Realtime = 4,
}

impl TaskPriority {
    /// Returns a static string name for this priority level.
    ///
    /// # Returns
    ///
    /// Static string slice representing the priority level (e.g. `"Normal"`, `"Realtime"`).
    pub fn as_str(&self) -> &'static str {
        match self {
            TaskPriority::Idle => "Idle",
            TaskPriority::Low => "Low",
            TaskPriority::Normal => "Normal",
            TaskPriority::High => "High",
            TaskPriority::Realtime => "Realtime",
        }
    }
}

/// Architectural CPU registers and execution context for x86_64 long mode.
#[derive(Debug, Clone, Copy)]
pub struct TaskRegisters {
    /// General-purpose register `R15` (callee-saved).
    pub r15: u64,
    /// General-purpose register `R14` (callee-saved).
    pub r14: u64,
    /// General-purpose register `R13` (callee-saved).
    pub r13: u64,
    /// General-purpose register `R12` (callee-saved).
    pub r12: u64,
    /// Frame base pointer register `RBP` (callee-saved).
    pub rbp: u64,
    /// General-purpose register `RBX` (callee-saved).
    pub rbx: u64,
    /// General-purpose register `R11` (caller-saved; holds `RFLAGS` across `SYSCALL`).
    pub r11: u64,
    /// General-purpose register `R10` (caller-saved; 4th syscall argument in Linux ABI).
    pub r10: u64,
    /// General-purpose register `R9` (caller-saved; 6th function/syscall argument).
    pub r9: u64,
    /// General-purpose register `R8` (caller-saved; 5th function/syscall argument).
    pub r8: u64,
    /// Destination index register `RDI` (1st argument in System V AMD64 ABI).
    pub rdi: u64,
    /// Source index register `RSI` (2nd argument in System V AMD64 ABI).
    pub rsi: u64,
    /// Data register `RDX` (3rd argument in System V AMD64 ABI).
    pub rdx: u64,
    /// Counter register `RCX` (1st argument in UEFI/Win64 ABI; holds return `RIP` across `SYSCALL`).
    pub rcx: u64,
    /// Accumulator register `RAX` (syscall number and return value).
    pub rax: u64,
    /// Instruction pointer `RIP`.
    pub rip: u64,
    /// Code segment selector `CS` (`0x08` for Ring 0, `0x23` for Ring 3).
    pub cs: u64,
    /// Processor status and control flags `RFLAGS`.
    pub rflags: u64,
    /// Stack pointer `RSP`.
    pub rsp: u64,
    /// Stack segment selector `SS` (`0x10` for Ring 0, `0x2b` for Ring 3).
    pub ss: u64,
    /// Control Register 3 (`CR3`) physical address of the task's root `PML4` page table.
    pub cr3: u64,
}

impl TaskRegisters {
    /// Creates an empty register state with standard 64-bit kernel segment selectors.
    pub const fn empty() -> Self {
        Self {
            r15: 0,
            r14: 0,
            r13: 0,
            r12: 0,
            rbp: 0,
            rbx: 0,
            r11: 0,
            r10: 0,
            r9: 0,
            r8: 0,
            rdi: 0,
            rsi: 0,
            rdx: 0,
            rcx: 0,
            rax: 0,
            rip: 0,
            cs: 0x08,      // Hydra Kernel Code Segment
            rflags: 0x202, // IF (Interrupt Flag) enabled
            rsp: 0,
            ss: 0x10,      // Hydra Kernel Data Segment
            cr3: 0,
        }
    }

    /// Captures register state from the hardware interrupt context frame.
    ///
    /// # Arguments
    ///
    /// * `ctx` - Read-only reference to the architectural CPU interrupt stack frame.
    /// * `cr3` - Physical CR3 base register address for this task's address space.
    pub fn save_from_context(&mut self, ctx: &ExceptionContext, cr3: u64) {
        self.r15 = ctx.r15;
        self.r14 = ctx.r14;
        self.r13 = ctx.r13;
        self.r12 = ctx.r12;
        self.rbp = ctx.rbp;
        self.rbx = ctx.rbx;
        self.r11 = ctx.r11;
        self.r10 = ctx.r10;
        self.r9 = ctx.r9;
        self.r8 = ctx.r8;
        self.rdi = ctx.rdi;
        self.rsi = ctx.rsi;
        self.rdx = ctx.rdx;
        self.rcx = ctx.rcx;
        self.rax = ctx.rax;
        self.rip = ctx.rip;
        self.cs = ctx.cs;
        self.rflags = ctx.rflags;
        self.rsp = ctx.rsp;
        self.ss = ctx.ss;
        self.cr3 = cr3;
    }

    /// Restores saved register state into the hardware interrupt context frame before iretq.
    ///
    /// # Arguments
    ///
    /// * `ctx` - Mutable reference to the interrupt stack frame to populate.
    pub fn restore_to_context(&self, ctx: &mut ExceptionContext) {
        ctx.r15 = self.r15;
        ctx.r14 = self.r14;
        ctx.r13 = self.r13;
        ctx.r12 = self.r12;
        ctx.rbp = self.rbp;
        ctx.rbx = self.rbx;
        ctx.r11 = self.r11;
        ctx.r10 = self.r10;
        ctx.r9 = self.r9;
        ctx.r8 = self.r8;
        ctx.rdi = self.rdi;
        ctx.rsi = self.rsi;
        ctx.rdx = self.rdx;
        ctx.rcx = self.rcx;
        ctx.rax = self.rax;
        ctx.rip = self.rip;
        ctx.cs = self.cs;
        ctx.rflags = self.rflags;
        ctx.rsp = self.rsp;
        ctx.ss = self.ss;
    }
}

/// Execution privilege level of a task.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PrivilegeMode {
    /// Privileged supervisor execution in CPU Ring 0.
    Kernel, // Ring 0
    /// Unprivileged application execution in CPU Ring 3.
    User,   // Ring 3
}

impl PrivilegeMode {
    /// Returns a static string name for this privilege mode.
    ///
    /// # Returns
    ///
    /// Static string slice representing privilege level (`"Kernel"` or `"User"`).
    pub fn as_str(&self) -> &'static str {
        match self {
            PrivilegeMode::Kernel => "Kernel",
            PrivilegeMode::User => "User",
        }
    }
}

/// Target OS ABI personality for system call routing and runtime semantics.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TaskPersonality {
    /// Native Hydra microkernel ABI.
    Hydra,
    /// Linux x86_64 ABI compatibility layer.
    Linux,
    /// A FreeBSD program (wave 5 hook: only with the stub table, `persona=fbsd-stub`;
    /// `crate::personality`).
    FreeBsd,
    /// A macOS program (reserved: Mach-O files are refused until wave 12).
    MacOs,
}

impl TaskPersonality {
    /// A program of the POSIX layer (Linux, FreeBSD, macOS): a process of the Linux
    /// layer's process table, with signals, the crash policy of linux-server and so on.
    /// Only native Hydra tasks are not.
    #[inline]
    pub fn is_posix(self) -> bool {
        self != TaskPersonality::Hydra
    }

    /// Returns a static string name for this OS personality.
    ///
    /// # Returns
    ///
    /// Static string slice representing personality (`"Hydra"` or `"Linux"`).
    pub fn as_str(&self) -> &'static str {
        match self {
            TaskPersonality::Hydra => "Hydra",
            TaskPersonality::Linux => "Linux",
            TaskPersonality::FreeBsd => "FreeBSD",
            TaskPersonality::MacOs => "macOS",
        }
    }
}
// wave16 GI begin
/// The state of a task running a 32-bit (i386) Linux program (`docs/ia32-design.md`).
#[derive(Clone, Copy, Default, Debug, PartialEq)]
pub struct Ia32State {
    /// The task runs a 32-bit program (set by `execve`, inherited by clones).
    pub on: bool,
    /// A 32-bit call (`int $0x80`) is being served: the exec loader reads 32-bit `argv`
    /// arrays, and an `execve` returns through the trap rather than `sysretq`.
    pub in_call: bool,
    /// `ebx, ecx, edx, esi, edi, ebp` at the `int $0x80` of a `clone`/`fork`/`vfork`: the
    /// child starts with them (the 64-bit call's frame holds the widened arguments).
    pub regs: [u64; 6],
    /// `clone(CLONE_SETTLS)`: the TLS descriptor the child gets, `(GDT entry, descriptor)`.
    pub clone_tls: Option<(u8, u64)>,
    /// The thread's translation scratch area above 4 GiB (0: none yet).
    pub scratch: u64,
}

/// Size of a thread's i386 translation scratch area (`Ia32State::scratch`).
pub const IA32_SCRATCH_SIZE: u64 = 256 * 1024;
// wave16 GI end

/// Task Control Block (TCB) representing a thread of execution in Hydra Microkernel.
pub struct Task {
    /// Unique identifier (`TID`) of this task.
    pub id: TaskId,
    /// Static human-readable label for the task.
    pub name: &'static str,
    /// Current scheduling lifecycle state.
    pub state: TaskState,
    /// Scheduling priority level.
    pub priority: TaskPriority,
    /// Hardware CPU privilege ring (`Kernel` or `User`).
    pub mode: PrivilegeMode,
    /// System call ABI personality (`Hydra` or `Linux`).
    pub personality: TaskPersonality,
    /// Thread-local storage base address loaded into `IA32_FS_BASE` (`0xC000_0100`).
    pub fs_base: u64,
    /// User segment state: `ds`/`es`/`fs`/`gs` selectors, GS base and `set_thread_area`
    /// descriptors (saved and loaded at a context switch by [`crate::arch::segments`]).
    pub segs: crate::arch::segments::UserSegs,
    /// The process's Local Descriptor Table (`modify_ldt`), shared by the tasks sharing
    /// its address space; `None` until it makes one.
    pub ldt: Option<crate::arch::segments::SharedLdt>,
    /// Debug registers a debugger set (`[dr0, dr1, dr2, dr3, -, -, dr6, dr7]`), loaded
    /// when the task runs; not inherited, cleared by `execve`.
    pub debugregs: [u64; 8],
    /// Legacy program break address (for tasks without a private [`crate::memory::vm::Mm`]).
    pub brk: u64,
    /// User-space address cleared and futex-woken upon thread exit (`CLONE_CHILD_CLEARTID`).
    pub clear_child_tid: u64,
    /// Head of the thread's robust futex list (`set_robust_list`), walked when it exits or
    /// calls `execve`; 0 for none. Not inherited: glibc registers it in each new thread.
    pub robust_list: u64,
    /// Thread group ID (`PID` in POSIX terms; shared by threads created with `CLONE_THREAD`).
    pub tgid: u64,
    /// Real user ID.
    pub uid: u32,
    /// Real group ID.
    pub gid: u32,
    /// Effective user ID.
    pub euid: u32,
    /// Effective group ID.
    pub egid: u32,
    /// Saved set-user-ID.
    pub suid: u32,
    /// Saved set-group-ID.
    pub sgid: u32,
    /// Linux capability sets (what privileged operations are allowed).
    pub caps: Caps,
    /// Seccomp state: `no_new_privs`, mode and filter chain (inherited by children).
    pub seccomp: crate::compat::linux::seccomp::State,
    /// Saved CPU general-purpose and control register state.
    pub regs: TaskRegisters,
    /// Dedicated kernel stack buffer (used for Ring 0 execution and TSS `RSP0`).
    pub stack: Option<Box<[u8]>>,       // Kernel stack (used for Ring 0 execution and TSS RSP0)
    /// Dedicated user stack buffer (for legacy Ring 3 tasks without a demand-paged [`crate::memory::vm::Mm`]).
    pub user_stack: Option<Box<[u8]>>,  // User stack (used for Ring 3 unprivileged execution)
    /// Backing segment buffer for legacy PIE ELF process images.
    pub user_image: Option<Box<[u8]>>,  // Backing segment buffer for ELF process image
    /// Backing segment buffer for legacy dynamic linker (`PT_INTERP`) images.
    pub interp_image: Option<Box<[u8]>>, // Backing segment buffer for dynamic linker (PT_INTERP)
    /// Cumulative number of PIT timer ticks this task has executed.
    pub ticks_run: u64,
    /// Of those, ticks that interrupted it in kernel mode (system time).
    pub ticks_sys: u64,
    /// w30-n: page faults resolved for it: all, and of those the major ones (counted per
    /// CPU, added at each switch away from it: `task::CURRENT_FAULTS`).
    pub faults: [u64; 2],
    /// Remaining PIT timer ticks in the current scheduling quantum.
    pub timeslice_remaining: u32,
    /// Per-task capability table governing object access rights.
    pub cspace: Box<CapabilityTable>,
    /// Descriptor table, shared with the other threads of the process (`CLONE_FILES`).
    pub fds: crate::fs::SharedFdTable,
    /// Private address space (Linux processes loaded through the VM subsystem). Threads of
    /// one process share it. `None` for kernel tasks and legacy tasks in the kernel space.
    pub mm: Option<alloc::sync::Arc<crate::sync::YieldLock<crate::memory::vm::Mm>>>,
    /// Path of the executable image (`/proc/self/exe`), for Linux processes.
    pub exe: Option<alloc::sync::Arc<str>>,
    /// Arguments of the running program, each `NUL`-terminated (`/proc/<pid>/cmdline`).
    pub cmdline: Option<alloc::sync::Arc<[u8]>>,
    /// Endpoint of the driver service this process was started to serve (by the
    /// supervisor). Only such processes may use the driver system calls.
    pub service: Option<u32>,
    /// Nesting depth of `task::preemptible` wait points this task is inside; saved and
    /// restored with the task so the timer only preempts the task that is actually waiting.
    pub preempt_depth: u32,
    /// Switched away at a point of `crate::lx`'s lock-free forwarding path, whose code does
    /// not need the kernel lock: a CPU without the lock may resume it (the direct switch).
    /// Every other task blocked in the kernel resumes only on a CPU holding the lock.
    pub nobkl_wait: bool,
    /// w19-a: blocked waiting for the answer to a forwarded call (`crate::lx`'s `wait_for`;
    /// cleared when it runs again). Retired so, it is woken to give the call up and leave
    /// the kernel the ordinary way, dropping what the call holds (a server object: the last
    /// close a killed process's socket needs) instead of dying with it on its stack.
    pub lx_wait: bool,
    /// Linux system call in progress (`u64::MAX` when none); saved with the task.
    pub syscall_nr: u64,
    /// First two arguments of that system call (shown by the task dump).
    pub syscall_args: [u64; 2],
    /// A system call of a non-Linux personality between its answer and the return to user
    /// mode: its registers as the program passed them (rax, rdi, rsi, rdx, r10, r8, r9) and
    /// the address after the `syscall` (`crate::personality`: a signal frame built meanwhile
    /// saves the context in the personality's convention).
    pub pers_call: Option<[u64; 8]>,
    // wave16 GI begin
    /// A 32-bit (i386) program's state (`compat::linux::ia32`); off for every other task.
    pub ia32: Ia32State,
    // wave16 GI end
    /// FPU save area of the system call the task is in while switched out (see
    /// [`crate::arch::syscall::SYSCALL_FPU`]), on its own kernel stack.
    pub syscall_fpu: u64,
    /// Sleeping in [`crate::task::wait::wait`]: a wait-queue wakeup or signal makes it ready.
    pub event_wait: bool,
    /// A wakeup arrived while the task was not (yet) waiting: its next wait returns at once.
    pub wake_pending: bool,
    /// Retired (exited or killed; its resources released): it never returns to user mode.
    /// Retired while in a system call, it may still wait and be woken to finish the call
    /// (as a killed Linux thread does), so its state may leave `Dead` until it leaves the
    /// CPU for good ([`crate::task::leave_retired`]).
    pub retired: bool,
    /// Became ready by a wakeup (not by using up its timeslice): runs ahead of busy tasks
    /// until it is next scheduled.
    pub woken: bool,
    /// Precise wakeup time (nanoseconds since boot) of a timed sleep or wait, between
    /// ticks; 0 when none (the tick deadline alone decides).
    pub wake_ns: u64,
    /// Lost the CPU to a woken task mid-timeslice: scheduled before other ready tasks.
    pub preempted: bool,
    /// Times the scheduler chose another task while this one was ready. Woken and
    /// preempted tasks go first, so under a steady stream of events plain ready tasks (a
    /// new thread, a computation) would wait indefinitely; past a limit they go first.
    pub passed_over: u32,
    /// wave11 GD: recent CPU use (ticks run, decaying; see `scheduler::RECENT_TICK`): of
    /// ready tasks of one priority the least used runs first, and only a less used one
    /// preempts a running task when woken (a mostly sleeping thread, the shell's or the
    /// compositor's, goes ahead of a browser's busy ones).
    pub recent: u32,
    /// wave11 GD: the CPU (number + 1; 0: none) a woken task preempted this one on: that CPU
    /// resumes it after the woken work, other CPUs leave it there for a few passes (a busy
    /// thread does not hop to another CPU because a light one ran for a moment).
    pub preempted_on: u8,
    /// Saved x87/SSE register state while the task is not running.
    pub fpu: Box<crate::arch::idt::FpuState>,
}

impl Task {
    /// Creates a placeholder task descriptor for the already-executing main thread.
    ///
    /// # Arguments
    ///
    /// * `id` - Unique Task Identifier allocated for the main thread.
    /// * `name` - Static human-readable label for the main thread.
    /// * `cr3` - Physical CR3 page directory address active at boot.
    ///
    /// # Returns
    ///
    /// An initialized [`Task`] structure configured for Ring 0 execution.
    pub fn new_main(id: TaskId, name: &'static str, cr3: u64) -> Self {
        let mut regs = TaskRegisters::empty();
        regs.cr3 = cr3;

        Self {
            id,
            name,
            state: TaskState::Running,
            priority: TaskPriority::Normal,
            mode: PrivilegeMode::Kernel,
            personality: TaskPersonality::Hydra,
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
            caps: Caps::for_euid(0),
            seccomp: Default::default(),
            regs,
            stack: None,      // Uses existing firmware/boot stack
            user_stack: None,
            user_image: None,
            interp_image: None,
            ticks_run: 0,
            ticks_sys: 0,
            faults: [0; 2],
            timeslice_remaining: 5,
            cspace: Box::new(CapabilityTable::new()),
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
        }
    }

    /// Joins program arguments into the `NUL`-terminated form of `/proc/<pid>/cmdline`.
    ///
    /// # Arguments
    ///
    /// * `args` - Iterator yielding byte slices of arguments.
    ///
    /// # Returns
    ///
    /// Shared byte slice `Arc<[u8]>` with null-separated arguments.
    pub fn join_cmdline<'a>(args: impl IntoIterator<Item = &'a [u8]>) -> alloc::sync::Arc<[u8]> {
        let mut out = alloc::vec::Vec::new();
        for a in args {
            out.extend_from_slice(a);
            out.push(0);
        }
        alloc::sync::Arc::from(out)
    }

    /// Path of the running executable, or the task name for kernel tasks.
    ///
    /// # Returns
    ///
    /// String slice containing the executable path or task name.
    pub fn exe_path(&self) -> &str {
        self.exe.as_deref().unwrap_or(self.name)
    }

    /// Returns the top address of the task's kernel stack (used for TSS RSP0 and hardware SYSCALL).
    ///
    /// # Returns
    ///
    /// 16-byte aligned 64-bit virtual memory address of the stack top.
    pub fn kernel_stack_top(&self) -> u64 {
        if let Some(ref stack) = self.stack {
            let bottom = stack.as_ptr() as u64;
            (bottom + stack.len() as u64) & !0xF
        } else {
            // Main thread uses existing firmware stack pointer
            self.regs.rsp
        }
    }
}

/// Linux capability sets of a task. Root's power comes from these rather than from its
/// user id: a process that keeps them (`PR_SET_KEEPCAPS`) may change ids after leaving
/// uid 0, and `capset` can drop them while staying root.
#[derive(Clone, Copy, Debug)]
pub struct Caps {
    /// Effective set: the capabilities checked by privileged operations.
    pub effective: u64,
    /// Permitted set: what the effective set may hold.
    pub permitted: u64,
    /// Keep the permitted set when no user id stays 0 (`PR_SET_KEEPCAPS`).
    pub keep: bool,
    /// The sets hold capabilities in a user namespace of the process's own: they pass
    /// namespace-scoped checks only, never [`Caps::has`].
    pub in_userns: bool,
    /// wave13 GFX: the bounding set: no change of ids, `execve` or new user namespace gives
    /// a capability outside it (a FreeBSD jail's limits on its root; [`Caps::FULL`] else).
    pub bound: u64,
}

impl Caps {
    /// Every capability up to `CAP_LAST_CAP` (40).
    pub const FULL: u64 = (1 << 41) - 1;
    /// `CAP_SETGID`.
    pub const SETGID: u64 = 1 << 6;
    /// `CAP_SETUID`.
    pub const SETUID: u64 = 1 << 7;
    /// `CAP_SYS_BOOT`: may power off or restart the machine (`reboot`).
    pub const SYS_BOOT: u64 = 1 << 22;

    /// The sets a process starts with: all for root, none otherwise.
    pub const fn for_euid(euid: u32) -> Self {
        let all = if euid == 0 { Self::FULL } else { 0 };
        Self { effective: all, permitted: all, keep: false, in_userns: false, bound: Self::FULL }
    }

    /// True if capability `cap` (a `Caps::*` bit) is effective.
    ///
    /// # Arguments
    ///
    /// * `cap` - Bitmask representing the requested capability bit.
    ///
    /// # Returns
    ///
    /// `true` if the capability bit is set in the effective set, `false` otherwise.
    pub fn has(&self, cap: u64) -> bool {
        !self.in_userns && self.effective & cap != 0
    }

    /// Enters a new user namespace: every capability, valid inside it only.
    pub fn enter_userns(&mut self) {
        self.effective = Self::FULL & self.bound;
        self.permitted = Self::FULL & self.bound;
        self.in_userns = true;
    }

    /// Applies the capability rules for a change of user ids from `old` to `new`
    /// (each `(real, effective, saved)`).
    ///
    /// # Arguments
    ///
    /// * `old` - Previous `(real, effective, saved)` UID tuple.
    /// * `new` - Updated `(real, effective, saved)` UID tuple.
    pub fn on_uid_change(&mut self, old: (u32, u32, u32), new: (u32, u32, u32)) {
        let had_root = old.0 == 0 || old.1 == 0 || old.2 == 0;
        let has_root = new.0 == 0 || new.1 == 0 || new.2 == 0;
        if had_root && !has_root && !self.keep {
            self.permitted = 0;
            self.effective = 0;
        }
        if old.1 == 0 && new.1 != 0 {
            self.effective = 0;
        } else if old.1 != 0 && new.1 == 0 {
            self.effective = self.permitted;
        }
        self.effective &= self.bound; // wave13 GFX
        self.permitted &= self.bound;
    }

    /// wave13 GFX: narrows the bounding set to `mask` and drops what falls outside it now.
    pub fn limit_bound(&mut self, mask: u64) {
        self.bound &= mask;
        self.effective &= self.bound;
        self.permitted &= self.bound;
    }

    /// The sets after `execve` (no file capabilities): full for root, none otherwise.
    ///
    /// # Arguments
    ///
    /// * `uid` - Real user ID after execve.
    /// * `euid` - Effective user ID after execve.
    pub fn on_exec(&mut self, uid: u32, euid: u32) {
        self.on_exec_as(uid, euid, Some(0));
    }

    /// w29-a: [`Caps::on_exec`] with `root` the system uid that is root where the process
    /// runs: uid 0 of its user namespace (`Some(0)` in the initial one; `None`: uid 0 is not
    /// mapped there). capabilities(7): a real or effective uid of root gives the bounding
    /// set as the permitted set, an effective one also the effective set.
    pub fn on_exec_as(&mut self, uid: u32, euid: u32, root: Option<u32>) {
        let is_root = |u: u32| root == Some(u);
        self.permitted = if is_root(uid) || is_root(euid) { Self::FULL & self.bound } else { 0 };
        self.effective = if is_root(euid) { self.permitted } else { 0 };
        self.keep = false;
    }
}
