//! # The macOS personality: the call table (wave 15 stage 1, Group M; wave15 GM)
//!
//! Mach-O programs (`task::macho_exec`) run with this table. Design:
//! `docs/personality-design.md` sections 2, 5 and 6 (and "6.6 As built in wave 15 stage 1");
//! the list of XNU's BSD calls with their classes: `docs/personality-macos-syscalls.md`.
//!
//! **One table, three classes.** A macOS program puts the call class in `rax`'s top byte
//! (2 = BSD `0x2000000 | n`, 1 = Mach trap, 3 = machine-dependent); [`super::syscall`] turns
//! `rax` into one index of this table ([`super::mac_abi::decode`]: BSD calls at 0, Mach traps
//! at 640, machine-dependent calls at 768). An index macOS does not have is `ENOSYS` plus
//! `SIGSYS` (XNU's `nosys`).
//!
//! **What each macOS call becomes:**
//!
//! | Kind | Route |
//! |---|---|
//! | "F" calls (the same operation as FreeBSD's) whose FreeBSD entry needs no FreeBSD layout ([`FROM_FREEBSD`]) | the FreeBSD front end's entry for the FreeBSD call of the same name (a Linux call, or a FreeBSD kernel-local handler) |
//! | the "T" layouts the first programs need: `open` and the `*at` calls (macOS `AT_FDCWD` is -2), `fcntl`, `stat64`/`fstat64`/`lstat64`/`fstatat64`, `statfs64`, `getdirentries64`, `mmap`, `pipe` and `fork` (two results), signals (32-bit masks, `sigaction` with `sa_tramp`, the signal frame and `sigreturn`), `ioctl` on terminals, `sysctl`, `getattrlist` basics, `ulock_wait`/`ulock_wake` | kernel-local, [`super::mac_calls`] |
//! | Mach traps: the self ports, port rights, `mach_msg` for the kernel objects libSystem asks at start-up, virtual memory, the timebase, yields | kernel-local, [`super::mach_traps`] (stage 1; mach-server takes them over in stage 2) |
//! | machine-dependent call 3 (`thread_fast_set_cthread_self`) | the thread's `%gs` base |
//! | every other macOS call | `ENOSYS` with one log line per call naming it |
//!
//! **Results:** BSD and machine-dependent calls return a positive errno with the carry flag
//! set ([`super::abi::MACOS_ERRNO`]); `fork`, `vfork` and `pipe` also return a second value
//! in `rdx`. Mach traps return their `kern_return_t` (or port name) as it is, the carry flag
//! untouched (entry flag [`F_RAW`]).

use super::mac_abi as m;
use super::mac_calls as c;
use super::{abi, local, Table, F_INDIRECT, R_ENOSYS, R_KERNEL, R_LINUX_AS, R_NOSYS, TABLE_LEN};
use crate::arch::idt::FpuState;
use crate::arch::syscall::SyscallFrame;
use crate::compat::linux::proc::{SigAction, UserRegs};
use crate::task::TaskPersonality;

/// Entry flag: the result goes back as it is (a Mach trap's `kern_return_t`), no carry flag.
pub const F_RAW: u32 = 1 << 5;

const EINVAL: i64 = -22;
const EFAULT: i64 = -14;

/// The macOS table.
pub static TABLE: Table = Table {
    entries: entries(),
    pers: TaskPersonality::MacOs,
    local: local_call,
    errno: &abi::MACOS_ERRNO,
    nosys_signal: 31, // SIGSYS
    frame: build_frame,
};

/// The "F" calls that take the FreeBSD front end's entry: they pass no structure or constant
/// that differs between FreeBSD and macOS (or only results, written the same way). Sockets
/// (`sa_len`, `AF_INET6` 30), System V IPC, the `*at` calls (`AT_FDCWD` -2) and calls with a
/// `struct timeval` argument (32-bit `tv_usec`) are not among them.
pub const FROM_FREEBSD: [u16; 91] = [
    1, 3, 4, 6, 7, 9, 10, 12, 13, 15, 16, 20, 23, 24, 25, 33, 36, 37, 39, 41, 43, 47, 53, 57, 58, 59, 60, 61,
    65, 73, 74, 75, 78, 79, 80, 81, 82, 86, 89, 90, 95, 96, 100, 116, 117, 120, 121, 123, 124, 128, 131, 132,
    136, 137, 147, 151, 153, 154, 181, 182, 183, 187, 191, 192, 199, 200, 201, 203, 204, 230, 310, 324, 325,
    327, 364, 396, 397, 399, 400, 405, 408, 411, 412, 414, 415, 417, 540, 541, 542, 543, 49,
];

/// The FreeBSD number of macOS "F" call `mac` (by name).
const fn fbsd_twin(mac: u16) -> Option<u16> {
    let p = &super::mac_names::F_TO_FBSD;
    let mut i = 0;
    while i < p.len() {
        if p[i].0 == mac {
            return Some(p[i].1);
        }
        i += 1;
    }
    None
}

/// The full table.
const fn entries() -> [u32; TABLE_LEN] {
    let mut e = [R_NOSYS; TABLE_LEN];
    // Every live BSD call first: "not implemented yet" (ENOSYS, logged)
    let mut i = 0;
    while i < super::mac_names::NAMES.len() {
        e[super::mac_names::NAMES[i].0 as usize] = R_ENOSYS;
        i += 1;
    }
    // The FreeBSD front end's entries for the F calls
    let fb = super::freebsd::entries();
    let mut i = 0;
    while i < FROM_FREEBSD.len() {
        let mac = FROM_FREEBSD[i];
        if let Some(f) = fbsd_twin(mac) {
            let x = fb[f as usize];
            if x & 7 == R_LINUX_AS || x & 7 == R_KERNEL {
                e[mac as usize] = x;
            }
        }
        i += 1;
    }
    e[0] = R_NOSYS | F_INDIRECT; // syscall(n, ...): the number in rdi
    // The macOS kernel-local calls
    let mut i = 0;
    while i < c::ROWS.len() {
        e[c::ROWS[i].0 as usize] = local(c::ROWS[i].1, c::ROWS[i].2);
        i += 1;
    }
    let mut i = 0;
    while i < c::ROWS2.len() {
        e[c::ROWS2[i].0 as usize] = local(c::ROWS2[i].1, c::ROWS2[i].2);
        i += 1;
    }
    // wave15 GN begin
    let mut i = 0;
    while i < c::ROWS3.len() {
        e[c::ROWS3[i].0 as usize] = local(c::ROWS3[i].1, c::ROWS3[i].2);
        i += 1;
    }
    // wave15 GN end
    // wave15 GO begin
    let mut i = 0;
    while i < c::ROWS4.len() {
        e[c::ROWS4[i].0 as usize] = local(c::ROWS4[i].1, c::ROWS4[i].2);
        i += 1;
    }
    // wave15 GO end
    // Mach traps and machine-dependent calls (results as they are)
    let mut i = 0;
    while i < super::mach_traps::ROWS.len() {
        e[(m::MACH_BASE + super::mach_traps::ROWS[i].0 as u64) as usize] = local(super::mach_traps::ROWS[i].1, F_RAW);
        i += 1;
    }
    e[(m::MDEP_BASE + m::MDEP_SET_CTHREAD_SELF) as usize] = local(c::L_SET_CTHREAD_SELF, 0);
    e
}

/// The kernel-local calls: macOS handlers (ids from 1000: [`super::mac_calls`], from 1200:
/// [`super::mach_traps`]), the FreeBSD front end's below.
pub fn local_call(id: u16, f: &mut SyscallFrame, a: [u64; 6]) -> super::Ret {
    if id >= super::mach_traps::L_FIRST {
        super::mach_traps::call(id, f, a)
    } else if id >= c::L_FIRST {
        c::call(id, f, a)
    } else {
        super::fbsd_calls::local_call(id, f, a)
    }
}

/// macOS calls already reported missing (one log line each).
static MISSING: spin::Mutex<[u64; TABLE_LEN / 64]> = spin::Mutex::new([0; TABLE_LEN / 64]);
static MISSING_BAD_CLASS: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);


/// Logs, once per table index, that macOS call `idx` is not implemented yet.
pub fn note_missing(idx: u64, detail: Option<u64>) {
    // No class or number macOS has (e.g. a Linux system call number from a Linux-built stub)
    if idx >= TABLE_LEN as u64 {
        if !MISSING_BAD_CLASS.swap(true, core::sync::atomic::Ordering::Relaxed) {
            let prog = crate::task::with_current_task_mut(|t| alloc::string::String::from(t.exe_path())).unwrap_or_default();
            crate::kprintln!("[persona] macOS {}: rax {:#x} is no macOS call class or number: ENOSYS, SIGSYS (logged once)", prog, detail.unwrap_or(0));
        }
        return;
    }
    let i = idx as usize;
    {
        let mut ms = MISSING.lock();
        if ms[i / 64] & (1 << (i % 64)) != 0 {
            return;
        }
        ms[i / 64] |= 1 << (i % 64);
    }
    let prog = crate::task::with_current_task_mut(|t| alloc::string::String::from(t.exe_path())).unwrap_or_default();
    let (class, nr) = m::class_of(idx);
    let name = match class {
        m::CLASS_UNIX => super::mac_names::name(nr).unwrap_or("(not a macOS call)"),
        m::CLASS_MACH => super::mach_traps::name(nr),
        _ => "machdep",
    };
    let kind = match class {
        m::CLASS_UNIX => "BSD",
        m::CLASS_MACH => "Mach trap",
        _ => "machdep",
    };
    match detail {
        Some(d) => crate::kprintln!("[persona] macOS {}: {} {} ({}) command {:#x} not implemented yet", prog, kind, name, nr, d),
        None => crate::kprintln!("[persona] macOS {}: {} {} ({}) not implemented yet", prog, kind, name, nr),
    }
}

/// The name of table index `idx` for traces.
pub fn trace_name(idx: u64) -> &'static str {
    let (class, nr) = m::class_of(idx);
    match class {
        m::CLASS_UNIX => super::mac_names::name(nr).unwrap_or("?"),
        m::CLASS_MACH => super::mach_traps::name(nr),
        _ => "machdep",
    }
}

// ----------------------------------------------------------------------
// Signals
// ----------------------------------------------------------------------

/// macOS `sigaction(sig, nsa, osa)`: in, `struct __sigaction { handler; sa_tramp; sigset_t
/// sa_mask (32 bits); int sa_flags }` (24 bytes); out, `struct sigaction { handler; sa_mask;
/// sa_flags }` (16 bytes). The trampoline (libc's `_sigtramp`) is kept as the action's
/// restorer: the frame enters it, not the handler.
pub fn sigaction(sig: u64, nsa: u64, osa: u64) -> i64 {
    let Some(s) = m::sig_in(sig) else { return EINVAL };
    let new = if nsa != 0 {
        if s == 9 || s == 19 {
            return EINVAL; // SIGKILL, SIGSTOP
        }
        let b = match crate::compat::linux::vfs::copy_in(nsa, 24) {
            Ok(b) => b,
            Err(_) => return EFAULT,
        };
        let handler = u64::from_le_bytes(b[0..8].try_into().unwrap());
        let tramp = u64::from_le_bytes(b[8..16].try_into().unwrap());
        let mask = u32::from_le_bytes(b[16..20].try_into().unwrap());
        let fl = u32::from_le_bytes(b[20..24].try_into().unwrap()) as u64;
        // (review: the frame enters the trampoline by iretq: a kernel or non-canonical
        // address would fault in ring 0; SIG_DFL 0 and SIG_IGN 1 are handlers too)
        if !m::sigaction_targets_ok(handler, tramp, crate::memory::vm::USER_SPACE_END) {
            return EINVAL;
        }
        Some(SigAction { handler, flags: m::sa_flags_in(fl), restorer: tramp, mask: m::mask_from_mac(mask) })
    } else {
        None
    };
    let old = match crate::compat::linux::proc::set_action(s, new) {
        Ok(o) => o,
        Err(e) => return e,
    };
    if osa != 0 {
        let mut b = [0u8; 16];
        b[0..8].copy_from_slice(&old.handler.to_le_bytes());
        b[8..12].copy_from_slice(&m::mask_to_mac(old.mask).to_le_bytes());
        b[12..16].copy_from_slice(&(m::sa_flags_out(old.flags) as u32).to_le_bytes());
        if crate::compat::linux::vfs::copy_out(osa, &b).is_err() {
            return EFAULT;
        }
    }
    0
}

const LINUX_SA_ONSTACK: u64 = 0x0800_0000;
const LINUX_SA_SIGINFO: u64 = 0x4;

/// The thread state (`x86_thread_state64`) of user registers `r`.
fn thread_state(r: &UserRegs, cs: u16) -> m::ThreadState {
    [
        r.rax, r.rbx, r.rcx, r.rdx, r.rdi, r.rsi, r.rbp, r.rsp, r.r8, r.r9, r.r10, r.r11, r.r12, r.r13, r.r14, r.r15, r.rip, r.rflags,
        cs as u64, 0, 0,
    ]
}

/// Builds macOS's signal frame for internal signal `sig` (XNU's `sendsig`): below the
/// interrupted stack (past the red zone) or on the alternate stack, the `ucontext64`, the
/// `siginfo`, the `mcontext64`; then `rip` = the trampoline the program gave `sigaction`
/// (libc's `_sigtramp`), `rdi` = the handler, `rsi` = the info style, `rdx` = the signal,
/// `rcx` = `&siginfo`, `r8` = `&ucontext`, `r9` = the token `sigreturn` checks.
pub fn build_frame(regs: &mut UserRegs, fpu: &FpuState, sig: u32, act: &SigAction, old_mask: u64, cs: u16) -> bool {
    super::fix_saved_context(&TABLE, regs);
    if act.restorer == 0 {
        return false; // no trampoline: the program cannot return from a handler
    }
    let (alt_sp, alt_size, alt_on) = crate::compat::linux::proc::alt_stack();
    let alt_top = alt_sp.saturating_add(alt_size);
    let on_alt = alt_on && regs.rsp > alt_sp && regs.rsp <= alt_top;
    let top = if act.flags & LINUX_SA_ONSTACK != 0 && alt_on && !on_alt { alt_top } else { regs.rsp };
    // (a stack pointer too low for the frame: no frame, the caller sends SIGSEGV)
    let Some((uctx, sinfo, mctx, fp)) = m::frame_layout(top) else { return false };
    let (linfo, (err, trapno, cr2)) = crate::compat::linux::proc::take_siginfo(sig);
    let si = m::siginfo_from_linux(&linfo);
    let mut fx = [0u8; 512];
    fx.copy_from_slice(&fpu.0[..512]);
    let fault = if trapno == 14 { cr2 } else { u64::from_le_bytes(si[24..32].try_into().unwrap()) };
    let mc = m::pack_mcontext(trapno as u32, err as u32, fault, &thread_state(regs, cs), &fx);
    let ss_flags = if on_alt { 1 } else if alt_size == 0 { 4 } else { 0 };
    let uc = m::pack_ucontext(on_alt, m::mask_to_mac(old_mask), alt_sp, alt_size, ss_flags, m::MCONTEXT64_LEN as u64, mctx);
    use crate::compat::linux::vfs::copy_out;
    if copy_out(mctx, &mc).is_err() || copy_out(sinfo, &si).is_err() || copy_out(uctx, &uc).is_err() {
        return false;
    }
    regs.rsp = fp;
    regs.rip = act.restorer;
    regs.rdi = act.handler;
    regs.rsi = if act.flags & LINUX_SA_SIGINFO != 0 { m::UC_FLAVOR } else { m::UC_TRAD };
    regs.rdx = m::sig_out(sig) as u64;
    regs.rcx = sinfo;
    regs.r8 = uctx;
    regs.r9 = uctx ^ token_key();
    regs.rflags &= !(0x100 | 0x400); // TF, DF
    true
}

/// The key of `sigreturn`'s token: random per boot, from the kernel's CSPRNG (XNU keeps one
/// per process). The token only catches a `sigreturn` with a stray context pointer: it is no
/// defence against a forged frame, since a program may `sigreturn` to any user context it
/// writes (as on Linux, whose `rt_sigreturn` has no token at all).
fn token_key() -> u64 {
    use core::sync::atomic::{AtomicU64, Ordering::Relaxed};
    static KEY: AtomicU64 = AtomicU64::new(0);
    let k = KEY.load(Relaxed);
    if k != 0 {
        return k;
    }
    let mut b = [0u8; 8];
    crate::arch::random::fill(&mut b);
    let new = u64::from_le_bytes(b) | 1;
    match KEY.compare_exchange(0, new, Relaxed, Relaxed) {
        Ok(_) => new,
        Err(old) => old,
    }
}

/// Processes whose current program came from a secure exec (set-ID or file capabilities):
/// `issetugid` answers 1 for them (XNU's sticky `P_SUGID`; a forked child of a set-ID program
/// still differs in its real and effective IDs, which `issetugid` also checks).
static SECURE_EXEC: spin::Mutex<alloc::collections::BTreeSet<u64>> = spin::Mutex::new(alloc::collections::BTreeSet::new());

/// Records whether process `tgid`'s new macOS program came from a secure exec.
pub fn set_secure_exec(tgid: u64, secure: bool) {
    let mut s = SECURE_EXEC.lock();
    if secure {
        s.insert(tgid);
    } else {
        s.remove(&tgid);
    }
}

/// macOS `issetugid()`: 1 after a secure exec or while the real and effective IDs differ.
pub fn issetugid() -> i64 {
    let (_, tgid) = crate::compat::linux::proc::current_ids();
    if SECURE_EXEC.lock().contains(&tgid) {
        return 1;
    }
    let ids = |nr| c::lx(nr, [0; 6]);
    (ids(102) != ids(107) || ids(104) != ids(108)) as i64
}

/// macOS `sigreturn(uctx, infostyle, token)`: back to the context a signal frame saved (its
/// mask, registers and FPU state). `UC_RESET_ALT_STACK` only clears the "on the alternate
/// stack" state, which Hydra derives from the stack pointer.
pub fn sigreturn(uctx: u64, infostyle: u64, token: u64) -> i64 {
    if infostyle & (m::UC_RESET_ALT_STACK | m::UC_SET_ALT_STACK) != 0 && uctx == 0 {
        return 0;
    }
    if token != uctx ^ token_key() {
        return EINVAL;
    }
    let Ok(u) = crate::compat::linux::vfs::copy_in(uctx, m::UCONTEXT64_LEN) else { return EFAULT };
    let Some((mask, mcsize, mctx)) = m::unpack_ucontext(&u) else { return EINVAL };
    let len = (mcsize as usize).min(m::MCONTEXT64_LEN);
    if len < m::MC_SS + 168 {
        return EINVAL;
    }
    let Ok(mc) = crate::compat::linux::vfs::copy_in(mctx, len) else { return EFAULT };
    let Some((ss, fx)) = m::unpack_mcontext(&mc) else { return EINVAL };
    let mut regs = UserRegs {
        rax: ss[0],
        rbx: ss[1],
        rcx: ss[2],
        rdx: ss[3],
        rdi: ss[4],
        rsi: ss[5],
        rbp: ss[6],
        rsp: ss[7],
        r8: ss[8],
        r9: ss[9],
        r10: ss[10],
        r11: ss[11],
        r12: ss[12],
        r13: ss[13],
        r14: ss[14],
        r15: ss[15],
        rip: ss[16],
        // Only the flags a program may change (no IOPL, interrupts on)
        rflags: (ss[17] & 0xCD5) | 0x202,
    };
    if regs.rip >= crate::memory::vm::USER_SPACE_END || regs.rsp >= crate::memory::vm::USER_SPACE_END {
        return EINVAL;
    }
    let mut fpu = FpuState::new();
    if let Some(fx) = fx {
        // (unpack_mcontext cleared MXCSR's reserved bits: FXRSTOR/XRSTOR would fault in ring 0)
        fpu.0[..512].copy_from_slice(&fx);
        fpu.legacy_written();
    }
    crate::compat::linux::proc::set_current_mask(m::mask_from_mac(mask));
    drop(mc);
    drop(u);
    // A tracer's exit stop for sigreturn (it does not return through the dispatcher); the
    // tracer may change the registers, so they are checked again
    if crate::compat::linux::ptrace::is_traced(crate::compat::linux::proc::current_ids().0) {
        crate::compat::linux::ptrace::sigreturn_exit(&mut regs, &mut fpu);
        if regs.rip >= crate::memory::vm::USER_SPACE_END || regs.rsp >= crate::memory::vm::USER_SPACE_END {
            crate::compat::linux::proc::die_by_signal(11); // SIGSEGV
        }
    }
    crate::task::CURRENT_SYSCALL.store(u64::MAX, core::sync::atomic::Ordering::Relaxed);
    // SAFETY: a user context checked above; the kernel lock is released on the way out
    unsafe { crate::compat::linux::proc::return_to_user(&regs, &fpu, crate::arch::gdt::USER_CS) }
}
