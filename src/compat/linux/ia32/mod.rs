//! # 32-bit (i386) Linux programs: the `int $0x80` system call path (wave 16, group 16-I)
//!
//! A task running an i386 program (`Task::ia32.on`, set by `execve` for an ELF32 file:
//! `task::elf32`) makes its system calls with `int $0x80`, the number in `eax` and the
//! arguments in `ebx, ecx, edx, esi, edi, ebp`. The trap (`arch::idt`, vector 0x80, under
//! the kernel lock) sends them here ([`int80`]):
//!
//! 1. seccomp judges the i386 number with `AUDIT_ARCH_I386` and the 32-bit arguments
//!    (`seccomp::check_ia32`);
//! 2. [`table::lookup`] says what runs: the x86_64 call with the arguments widened, or a
//!    translator ([`calls`]) for calls whose structures differ; translated structures go
//!    through the thread's scratch area above 4 GiB ([`Call::scratch`]);
//! 3. the 64-bit call runs as the program's own would after seccomp
//!    (`compat::linux::dispatch_unfiltered`: forwarded to its service or answered by the
//!    kernel);
//! 4. the result goes back in `eax` (32 bits); pending signals are delivered with i386
//!    frames ([`signal`]), and an interrupted call restarts at `eip - 2`.
//!
//! See `docs/ia32-design.md` for the design and what is left for part 2.

pub mod frame;
pub mod table;
pub mod xlat;

mod calls;
pub mod signal;

use core::sync::atomic::{AtomicU64, Ordering};

use crate::arch::idt::{ExceptionContext, FpuState};
use crate::arch::syscall::SyscallFrame;

/// Negative `ENOSYS`.
const ENOSYS: i64 = -38;
/// Negative `EFAULT`.
const EFAULT: i64 = -14;
/// Negative `ENOMEM`.
const ENOMEM: i64 = -12;

/// Size of a thread's scratch area.
pub const SCRATCH_SIZE: u64 = crate::task::tcb::IA32_SCRATCH_SIZE;

/// i386 numbers already reported as not implemented (one line each).
static REPORTED: [AtomicU64; 8] = [const { AtomicU64::new(0) }; 8];

/// Whether the task running here runs a 32-bit program.
pub fn is_current() -> bool {
    crate::task::with_current_task_mut(|t| t.ia32.on).unwrap_or(false)
}

/// Other things logged once (bits of [`NOTED`]): not call numbers, so they never hide one.
pub(super) const NOTE_PTRACE: u32 = 0;
pub(super) const NOTE_MSFILTER: u32 = 1;
static NOTED: AtomicU64 = AtomicU64::new(0);

/// Logs `what` once per `bit` (a `NOTE_*`).
pub(super) fn note(bit: u32, what: &str) {
    if NOTED.fetch_or(1 << bit, Ordering::Relaxed) & (1 << bit) == 0 {
        let exe = crate::task::with_current_task_mut(|t| alloc::string::String::from(t.exe_path())).unwrap_or_default();
        crate::kprintln!("[ia32] {}: {}", exe, what);
    }
}

/// Logs once per number that a 32-bit program called something not implemented.
fn report(nr: u32, what: &str) {
    let (w, b) = ((nr as usize / 64) % 8, nr % 64);
    if REPORTED[w].fetch_or(1 << b, Ordering::Relaxed) & (1 << b) == 0 {
        let exe = crate::task::with_current_task_mut(|t| alloc::string::String::from(t.exe_path())).unwrap_or_default();
        crate::kprintln!("[ia32] {}: i386 call {} {}", exe, nr, what);
    }
}

/// One `int $0x80` call being served.
pub struct Call<'a> {
    /// The program's registers (the trap frame).
    pub ctx: &'a mut ExceptionContext,
    /// The program's FPU state (restored at the trap's return).
    pub fpu: *mut FpuState,
    /// The i386 number.
    pub nr: u32,
    /// The six argument registers.
    pub a: [u32; 6],
    /// Bytes of the scratch area used by this call.
    used: u64,
    /// The scratch area's base (0: not looked up yet).
    base: u64,
    /// The call changed the program's registers itself (`sigreturn`, `execve`): `eax` is
    /// already in place and no restart applies.
    pub regs_set: bool,
}

impl<'a> Call<'a> {
    /// Argument `i`, zero-extended.
    #[inline]
    pub fn u(&self, i: usize) -> u64 {
        self.a[i] as u64
    }

    /// Argument `i`, sign-extended.
    #[inline]
    pub fn s(&self, i: usize) -> u64 {
        self.a[i] as i32 as i64 as u64
    }

    /// A frame for the 64-bit call `nr` with `args`, carrying the program's other
    /// registers (fork's child, `sigaltstack`'s stack pointer, tracing).
    pub fn frame(&self, nr: u64, args: [u64; 6]) -> SyscallFrame {
        SyscallFrame {
            r9: args[5],
            r8: args[4],
            r10: args[3],
            rdx: args[2],
            rsi: args[1],
            rdi: args[0],
            rax: nr,
            r15: self.ctx.r15,
            r14: self.ctx.r14,
            r13: self.ctx.r13,
            r12: self.ctx.r12,
            rbp: self.ctx.rbp & 0xFFFF_FFFF,
            rbx: self.ctx.rbx & 0xFFFF_FFFF,
            rip: self.ctx.rip,
            rflags: self.ctx.rflags,
            rsp: self.ctx.rsp & 0xFFFF_FFFF,
        }
    }

    /// Runs the 64-bit call `nr` with `args` (already allowed by seccomp: the kernel acts
    /// for the program).
    pub fn sys(&self, nr: u64, args: [u64; 6]) -> i64 {
        let mut f = self.frame(nr, args);
        super::dispatch_unfiltered(&mut f)
    }

    /// [`Self::sys`] returning the frame too (calls that change registers).
    pub fn sys_frame(&self, nr: u64, args: [u64; 6]) -> (i64, SyscallFrame) {
        let mut f = self.frame(nr, args);
        let r = super::dispatch_unfiltered(&mut f);
        (r, f)
    }

    /// `len` bytes of the thread's scratch area above 4 GiB (8-byte aligned), mapped on the
    /// first use. `-ENOMEM` when one call needs more than the area.
    pub fn scratch(&mut self, len: usize) -> Result<u64, i64> {
        if self.base == 0 {
            self.base = scratch_base()?;
        }
        let len = (len as u64 + 7) & !7;
        if self.used + len > SCRATCH_SIZE {
            return Err(ENOMEM);
        }
        let a = self.base + self.used;
        self.used += len;
        Ok(a)
    }

    /// Copies `data` into a fresh piece of the scratch area; its address.
    pub fn put(&mut self, data: &[u8]) -> Result<u64, i64> {
        let a = self.scratch(data.len().max(1))?;
        write(a, data)?;
        Ok(a)
    }
}

/// Reads `len` bytes of the program's memory.
pub fn read(addr: u64, len: usize) -> Result<alloc::vec::Vec<u8>, i64> {
    if len == 0 {
        return Ok(alloc::vec::Vec::new());
    }
    // Every translator copies into or out of the scratch area: nothing larger is ever
    // needed, and a length from the program must not size a kernel buffer unbounded
    if len as u64 > SCRATCH_SIZE {
        return Err(ENOMEM);
    }
    super::vfs::copy_in(addr, len)
}

/// Writes `data` into the program's memory.
pub fn write(addr: u64, data: &[u8]) -> Result<(), i64> {
    debug_assert!(data.len() as u64 <= SCRATCH_SIZE);
    if data.is_empty() {
        return Ok(());
    }
    super::vfs::copy_out(addr, data)
}

/// The calling thread's scratch area, mapped on first use: anonymous, read-write, above
/// 4 GiB (where 32-bit code cannot reach and its `mmap` never places anything).
fn scratch_base() -> Result<u64, i64> {
    let (have, retired) = crate::task::with_current_task_mut(|t| (t.ia32.scratch, t.retired)).unwrap_or((0, true));
    if have != 0 {
        return Ok(have);
    }
    // A thread being torn down (another's exit_group) maps nothing new: the area would
    // outlive it (its own is unmapped when it leaves the kernel)
    if retired {
        return Err(ENOMEM);
    }
    let mm = super::mm::current_mm().ok_or(EFAULT)?;
    let addr = {
        let mut m = mm.lock();
        let a = m.find_free_high(SCRATCH_SIZE).ok_or(ENOMEM)?;
        let rw = crate::memory::vm::PROT_READ | crate::memory::vm::PROT_WRITE;
        m.mmap(a, SCRATCH_SIZE, rw, false, true, false, crate::memory::vm::Backing::Anon)?;
        m.set_name(a, a + SCRATCH_SIZE, Some("[ia32 scratch]"));
        a
    };
    crate::task::with_current_task_mut(|t| t.ia32.scratch = addr);
    Ok(addr)
}

/// Frees the calling thread's scratch area (a thread ends; the process's address space
/// stays for the others).
pub fn drop_scratch() {
    let a = crate::task::with_current_task_mut(|t| core::mem::take(&mut t.ia32.scratch)).unwrap_or(0);
    if a != 0 {
        if let Some(mm) = super::mm::current_mm() {
            mm.lock().unmap(a, a + SCRATCH_SIZE);
        }
    }
}

/// `int $0x80` from a 32-bit program: the whole path (module docs). Called by the trap
/// with the kernel lock held and interrupts off; returns with interrupts off, `eax` set,
/// and any signal delivered.
pub fn int80(ctx: &mut ExceptionContext, fpu: *mut FpuState) {
    let nr = ctx.rax as u32;
    let a = [ctx.rbx as u32, ctx.rcx as u32, ctx.rdx as u32, ctx.rsi as u32, ctx.rdi as u32, ctx.rbp as u32];
    crate::arch::syscall::SYSCALL_FPU.store(fpu, Ordering::Release);
    crate::arch::syscall::SYSCALL_ENTRIES.fetch_add(1, Ordering::Relaxed);
    crate::task::CURRENT_SYSCALL.store(0x3_0000 | nr as u64, Ordering::Relaxed);
    crate::task::with_current_task_mut(|t| t.ia32.in_call = true);
    x86_64::instructions::interrupts::enable();
    let tracing = super::TRACE_SYSCALLS.load(Ordering::Relaxed) && super::trace_matches_current();
    let ip = ctx.rip as u32;
    let mut call = Call { ctx, fpu, nr, a, used: 0, base: 0, regs_set: false };
    let r = match super::seccomp::check_ia32(nr, a, ip as u64) {
        super::seccomp::Verdict::Return(r) => r,
        // A tracer that asked for system-call stops would not see this call (32-bit
        // programs have none yet): refused, so a PTRACE_SYSCALL sandbox cannot be left by
        // running an i386 program. Only exit/exit_group and sigreturn/rt_sigreturn (a handler
        // must be able to return; they run no call of their own) go through.
        super::seccomp::Verdict::Allow if !matches!(nr, 1 | 252 | 119 | 173) && super::ptrace::syscall_traced() => {
            note(NOTE_PTRACE, "traced with PTRACE_SYSCALL: 32-bit calls are refused (ENOSYS) until ptrace supports them");
            ENOSYS
        }
        super::seccomp::Verdict::Allow => dispatch(&mut call),
    };
    // ERESTART_RESTARTBLOCK (-516) stays: with a handler the call fails with EINTR (as
    // Linux), without one it restarts as the same i386 call (proc::trap_deliver)
    let regs_set = call.regs_set;
    let ctx = call.ctx;
    if tracing {
        let (tid, _) = super::proc::current_ids();
        crate::kprintln!("[trace32] {} {}({:#x}, {:#x}, {:#x}, {:#x}, {:#x}) = {}", tid, nr, a[0], a[1], a[2], a[3], a[4], r);
    }
    crate::task::with_current_task_mut(|t| t.ia32.in_call = false);
    crate::task::CURRENT_SYSCALL.store(u64::MAX, Ordering::Relaxed);
    if !regs_set {
        ctx.rax = r as u64;
    }
    // Signals, with the restart of an interrupted call (`int $0x80` is two bytes, as `syscall`)
    if (ctx.cs & 3) == 3 {
        super::proc::deliver_on_int80_return(ctx, fpu, if regs_set { u64::MAX } else { nr as u64 });
    }
    ctx.rax &= 0xFFFF_FFFF;
    x86_64::instructions::interrupts::disable();
}

/// Runs call `c` by its table entry.
pub(super) fn dispatch(c: &mut Call) -> i64 {
    match table::lookup(c.nr) {
        table::Entry::Same(nr64, spec) => {
            let args = table::widen_all(spec, c.a);
            let r = c.sys(nr64 as u64, args);
            if super::changes_identity_of(nr64 as u64, args[0]) {
                super::ident_changed();
            }
            r
        }
        table::Entry::X(x) => calls::run(c, x),
        table::Entry::Nosys => {
            report(c.nr, "is not implemented for 32-bit programs: ENOSYS");
            ENOSYS
        }
    }
}
