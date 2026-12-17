//! # Personalities: programs of other systems (wave 5, the personality hook)
//!
//! A personality is a property of a process, chosen when it `exec`s a program
//! (`docs/personality-design.md`, section 2). Linux stays the default; everything that
//! differs between systems is selected by it. This module is the hook later front ends
//! (FreeBSD in wave 11, macOS in wave 12) plug into; it changes nothing for Linux programs.
//!
//! - **Choosing at exec** ([`choose`]): from the program file's marking ([`abi::classify`]).
//!   Until a front end exists, FreeBSD programs, Mach-O files and ELF files of other systems
//!   are refused with `ENOEXEC` and one kernel log line. (Before wave 5 a FreeBSD program was
//!   started as a Linux program and crashed at once.) A program and its interpreter must
//!   have the same personality ([`interp_agrees`]).
//! - **A system call table per personality** ([`Table`]), reached through a per-CPU pointer
//!   ([`CURRENT_TABLE`]) that `Scheduler::switch_to` writes next to `CURRENT_TID` (and
//!   `execve` when the personality changes). It is **null for Linux and native tasks**: the
//!   system call entry tests it first (one per-CPU load), and a Linux call then goes on
//!   exactly as before (`lx::route` stays the one place that routes a Linux number). A
//!   non-null pointer sends the call to [`syscall`], which looks the number up in the
//!   personality's table (one load) and runs it:
//!   - [`R_LINUX_AS`]: the in-kernel Linux call `arg` with the same arguments (a bridge until
//!     the core split of wave 10; the Linux call is routed by `lx::route` as usual);
//!   - [`R_KERNEL`]: a kernel-local handler of the personality (`arg` names it);
//!   - [`R_ENOSYS`]: a deliberate stub; [`R_NOSYS`] (every number without an entry): `ENOSYS`
//!     plus the personality's signal for unknown calls (FreeBSD: `SIGSYS`);
//!   - [`R_SERVER`], [`R_MACH`]: reserved for the front ends in the servers (wave 10+), `ENOSYS`.
//!
//!   Entry flags: [`F_RET2`] (the call has a second result, in `rdx`), [`F_INDIRECT`]
//!   (FreeBSD's `syscall`/`__syscall`: the real number is in `rdi`).
//! - **The result convention** ([`Table::errno`]): BSD personalities return a positive errno
//!   with the carry flag set in the saved `rflags`, and clear it on success. Restarts put the
//!   personality's own number and arguments back.
//! - **Signals**: the kernel numbers signals as Linux does; each personality has its maps
//!   ([`abi`]) and its own frame builder ([`Table::frame`], called from the one dispatch
//!   point at the top of `compat::linux::proc::build_frame`).
//! - **The FreeBSD table** ([`freebsd`], wave 12): FreeBSD programs run with it by default.
//!   QEMU's fw_cfg `opt/hydra/persona` or the boot option word `persona=...` switch it:
//!   `persona=fbsd-stub` gives the wave 5 stub table instead (design 2.9), `persona=off`
//!   refuses FreeBSD programs with `ENOEXEC` as before wave 12.
//! - **Services see the personality** in `LxCall::pers` of every forwarded call ([`lx_pers`],
//!   filled in `lx::place`): stage 2 of wave 12 keys FreeBSD layouts on it.

pub mod abi;
pub mod fbsd_calls;
// wave13 GFX begin: Capsicum and jails (handlers 270..=299)
pub mod fbsd_cap;
pub mod fbsd_cap_rules;
pub mod fbsd_jail;
pub mod fbsd_jail_rules;
// wave13 GFX end
// wave12 CT begin: calls added after the kyua numbers (12-C)
pub mod fbsd_ct;
pub mod fbsd_ct_xlat;
// wave12 CT end
// wave12 GFN begin: kqueue, sockets, ioctl
pub mod fbsd_fnx;
pub mod fbsd_kq;
pub mod fbsd_net;
// wave12 GFN end
// wave13 GFG begin: shared memory for graphical programs (handlers 240..=269)
pub mod fbsd_fg;
pub mod fbsd_fg_xlat;
// wave13 GFG end
pub mod fbsd_thr;
// wave13 GFW begin: what FreeBSD's Wine needs (LDT, selector layout, contexts)
pub mod fbsd_fw;
pub mod fbsd_fw_xlat;
// wave13 GFW end
// wave13 GFC begin: Group FC's calls, kinfo_file
pub mod fbsd_fc;
pub mod fbsd_kinfo;
pub mod fbsd_reap;
// wave13 GFC end
// wave12 GFS: the calls that go to the services (FK's fbsd_sysctl.rs/fbsd_tmp.rs moved there)
pub mod fbsd_svc;
pub mod fbsd_svc_xlat;
pub mod fbsd_xlat;
pub mod freebsd;
pub mod umtx;
// wave15 GM begin: the macOS personality (stage 1): Mach-O files, the table, Mach traps
pub mod mac_abi;
pub mod mac_attr;
pub mod mac_calls;
pub mod mac_kq; // wave15 GN
pub mod mac_layouts; // wave15 GN
pub mod mac_proc; // wave15 GN
pub mod mac_names;
pub mod mac_sysctl;
pub mod mac_thread; // wave15 GN
pub mod mac_workq; // wave15 GO: workqueue threads
pub mod mac_workq_rules; // wave15 GO: its pure part
pub mod mach_traps;
pub mod mach_msg; // wave15 GO: Mach message layouts (shared with mach-server)
pub mod macho;
pub mod macos;
// wave15 GM end

use core::sync::atomic::{AtomicBool, AtomicU8, Ordering};

use crate::arch::idt::FpuState;
use crate::arch::syscall::SyscallFrame;
use crate::task::TaskPersonality;

/// Negative `ENOEXEC`.
const ENOEXEC: i64 = -8;
/// Negative `ENOSYS`.
const ENOSYS: i64 = -38;
/// Negative `EINTR`.
const EINTR: i64 = -4;

// ----------------------------------------------------------------------
// Choosing the personality at exec
// ----------------------------------------------------------------------

/// The boot entry asked for the FreeBSD stub table (`persona=fbsd-stub`).
pub static STUB_BY_BOOT_OPTION: AtomicBool = AtomicBool::new(false);
/// The boot entry asked to refuse FreeBSD programs (`persona=off`).
pub static OFF_BY_BOOT_OPTION: AtomicBool = AtomicBool::new(false);
/// FreeBSD programs: [`MODE_FULL`], [`MODE_STUB`] or [`MODE_OFF`].
static MODE: AtomicU8 = AtomicU8::new(MODE_FULL);
/// FreeBSD programs run with the full table (the default).
pub const MODE_FULL: u8 = 0;
/// FreeBSD programs run with the wave 5 stub table (`persona=fbsd-stub`).
pub const MODE_STUB: u8 = 1;
/// FreeBSD programs are refused (`persona=off`).
pub const MODE_OFF: u8 = 2;
// wave15 GM begin: macOS programs can be refused again (`persona=mac-off`, fw_cfg or boot word)
/// The boot entry asked to refuse macOS programs (`persona=mac-off`).
pub static MAC_OFF_BY_BOOT_OPTION: AtomicBool = AtomicBool::new(false);
/// macOS programs are refused.
static MAC_OFF: AtomicBool = AtomicBool::new(false);
// wave15 GM end

/// Reads the FreeBSD switch (fw_cfg `opt/hydra/persona` or the boot option word, see
/// [`STUB_BY_BOOT_OPTION`], [`OFF_BY_BOOT_OPTION`]); called once at boot.
pub fn init() {
    let mut cfg = [0u8; 16];
    let fw = crate::arch::fwcfg::read_file_into("opt/hydra/persona", &mut cfg).map(|n| &cfg[..n]);
    let mode = if fw.is_some_and(|v| v.starts_with(b"off")) || OFF_BY_BOOT_OPTION.load(Ordering::Acquire) {
        MODE_OFF
    } else if fw.is_some_and(|v| v.starts_with(b"fbsd-stub")) || STUB_BY_BOOT_OPTION.load(Ordering::Acquire) {
        MODE_STUB
    } else {
        MODE_FULL
    };
    MODE.store(mode, Ordering::Release);
    // wave15 GM begin
    let mac_off = fw.is_some_and(|v| v.windows(7).any(|w| w == b"mac-off")) || MAC_OFF_BY_BOOT_OPTION.load(Ordering::Acquire);
    MAC_OFF.store(mac_off, Ordering::Release);
    if mac_off {
        crate::kprintln!("[persona] macOS programs are refused (persona=mac-off)");
    }
    // wave15 GM end
    match mode {
        MODE_STUB => crate::kprintln!("[persona] FreeBSD programs start with the stub table (test switch persona=fbsd-stub)"),
        MODE_OFF => crate::kprintln!("[persona] FreeBSD programs are refused (persona=off)"),
        _ => {}
    }
}

/// Whether the FreeBSD stub table is switched on.
pub fn freebsd_stub() -> bool {
    MODE.load(Ordering::Relaxed) == MODE_STUB
}

/// The personality word of a forwarded call (`LxCall::pers`, read by the services): 0 for
/// Linux and native callers, else `TaskPersonality as u32` (2 FreeBSD, 3 macOS), from this
/// CPU's table pointer (one per-CPU load; null for Linux and native tasks).
#[inline(always)]
pub fn lx_pers() -> u32 {
    let t = CURRENT_TABLE.load(Ordering::Relaxed);
    if t.is_null() {
        0
    } else {
        // SAFETY: tables are statics
        unsafe { (*t).pers as u32 }
    }
}

/// FreeBSD calls already reported missing (one log line each, design: "easy to find").
static MISSING: spin::Mutex<[u64; TABLE_LEN / 64]> = spin::Mutex::new([0; TABLE_LEN / 64]);

/// Logs, once per call number, that FreeBSD call `nr` (with a detail such as an `fcntl`
/// command) is not implemented yet.
pub fn note_missing(nr: u64, detail: Option<u64>) {
    let i = (nr as usize).min(TABLE_LEN - 1);
    {
        let mut m = MISSING.lock();
        if m[i / 64] & (1 << (i % 64)) != 0 {
            return;
        }
        m[i / 64] |= 1 << (i % 64);
    }
    let prog = crate::task::with_current_task_mut(|t| alloc::string::String::from(t.exe_path())).unwrap_or_default();
    let name = fbsd_xlat::name(nr).unwrap_or("(not a FreeBSD call)");
    match detail {
        Some(d) => crate::kprintln!("[persona] FreeBSD {}: {} ({}) command {} not implemented yet: ENOSYS", prog, name, nr, d),
        None => crate::kprintln!("[persona] FreeBSD {}: {} ({}) not implemented yet: ENOSYS", prog, name, nr),
    }
}

/// The personality the program file starting with `head` runs with, or `-ENOEXEC` (with a
/// kernel log line naming `path`) for what cannot run yet (design 2.2).
pub fn choose(head: &[u8], path: &str) -> Result<TaskPersonality, i64> {
    match abi::classify(head) {
        abi::Kind::Linux => Ok(TaskPersonality::Linux),
        abi::Kind::FreeBsd if MODE.load(Ordering::Relaxed) != MODE_OFF => Ok(TaskPersonality::FreeBsd),
        abi::Kind::FreeBsd => {
            crate::kprintln!("[exec] {}: a FreeBSD program (ELF OS/ABI {}): refused, ENOEXEC (persona=off)", path, head[7]);
            Err(ENOEXEC)
        }
        // wave15 GM: macOS programs run (the Mach-O loader refuses what it cannot load)
        abi::Kind::MachO if !MAC_OFF.load(Ordering::Relaxed) => Ok(TaskPersonality::MacOs),
        abi::Kind::MachO => {
            crate::kprintln!("[exec] {}: a Mach-O (macOS) program: refused, ENOEXEC (persona=mac-off)", path);
            Err(ENOEXEC)
        }
        abi::Kind::OtherOs(b) => {
            crate::kprintln!("[exec] {}: an ELF program for another system (OS/ABI {}): refused, ENOEXEC", path, b);
            Err(ENOEXEC)
        }
    }
}

/// The personality of a program's interpreter (`PT_INTERP`) must be the program's own: a
/// FreeBSD program is never started by Linux's `ld.so`, nor the other way round. `false`
/// (with a log line) when they differ.
pub fn interp_agrees(pers: TaskPersonality, interp_head: &[u8], interp: &str) -> bool {
    let k = abi::classify(interp_head);
    let ok = match pers {
        TaskPersonality::FreeBsd => k == abi::Kind::FreeBsd,
        _ => k == abi::Kind::Linux,
    };
    if !ok {
        crate::kprintln!("[exec] interpreter {} is not a {} program: refused, ENOEXEC", interp, pers.as_str());
    }
    ok
}

// ----------------------------------------------------------------------
// The tables
// ----------------------------------------------------------------------

/// Route (entry bits 0-2): an unknown number (`ENOSYS` and the personality's signal).
pub const R_NOSYS: u32 = 0;
/// Route: a kernel-local handler of the personality ([`Table::local`]; `arg` names it).
pub const R_KERNEL: u32 = 1;
/// Route: the personality's front end in the POSIX server (wave 10+; `ENOSYS` until then).
pub const R_SERVER: u32 = 2;
/// Route: the in-kernel Linux call number `arg`, same arguments (bridge until wave 10).
pub const R_LINUX_AS: u32 = 3;
/// Route: a deliberate stub, `ENOSYS` without a signal.
pub const R_ENOSYS: u32 = 4;
/// Route: mach-server (wave 12; `ENOSYS` until then).
pub const R_MACH: u32 = 5;
/// Entry flag: the call has a second result, returned in `rdx` (else `rdx` is kept).
pub const F_RET2: u32 = 1 << 3;
/// Entry flag: an indirect call (FreeBSD `syscall` 0, `__syscall` 198): the number is in
/// `rdi`, the arguments follow.
pub const F_INDIRECT: u32 = 1 << 4;
/// Entries per table (FreeBSD's numbers end below 600, macOS's BSD class below 560).
pub const TABLE_LEN: usize = 1024;

/// An entry routing to Linux call `nr`.
pub const fn linux_as(nr: u16) -> u32 {
    R_LINUX_AS | (nr as u32) << 16
}
/// An entry routing to kernel-local handler `id`, with entry flags `flags`.
pub const fn local(id: u16, flags: u32) -> u32 {
    R_KERNEL | flags | (id as u32) << 16
}

/// What a call answered: the result in the internal (Linux) convention, and its second
/// result for [`F_RET2`] calls.
#[derive(Clone, Copy)]
pub struct Ret {
    /// The result (internal convention: `-errno` on failure).
    pub r: i64,
    /// The second result ([`F_RET2`]).
    pub r2: Option<u64>,
}

impl Ret {
    /// A plain result.
    pub const fn of(r: i64) -> Self {
        Self { r, r2: None }
    }
}

/// A signal frame builder: as `compat::linux::proc::build_frame` (the registers to point at
/// the handler, the FPU state, the internal signal number, the action, the mask to restore,
/// the interrupted code segment); `false` if the frame could not be written.
pub type FrameFn = fn(&mut crate::compat::linux::proc::UserRegs, &FpuState, u32, &crate::compat::linux::proc::SigAction, u64, u16) -> bool;

/// One personality's system call table.
#[repr(C, align(64))]
pub struct Table {
    /// Indexed by the personality's own call number: route | flags | arg << 16.
    pub entries: [u32; TABLE_LEN],
    /// Whose table it is.
    pub pers: TaskPersonality,
    /// The personality's kernel-local calls ([`R_KERNEL`]): handler id, the frame (for
    /// calls that change it: `sigreturn`), the arguments.
    pub local: fn(u16, &mut SyscallFrame, [u64; 6]) -> Ret,
    /// Internal errno (1..=133) to the personality's (positive, with the carry flag).
    pub errno: &'static [u8; 134],
    /// The signal an unknown number sends (internal number; 0: none).
    pub nosys_signal: u32,
    /// The signal frame builder.
    pub frame: FrameFn,
}

impl Table {
    /// The entry for call `nr` ([`R_NOSYS`] past the end).
    #[inline(always)]
    pub fn entry(&self, nr: u64) -> u32 {
        if (nr as usize) < TABLE_LEN {
            self.entries[nr as usize]
        } else {
            R_NOSYS
        }
    }
}

/// Per CPU: the system call table of the task running there; null for Linux and native
/// tasks (their calls take the path they always took). Written by `Scheduler::switch_to`
/// and by `execve`.
pub static CURRENT_TABLE: crate::arch::percpu::PerCpuPtr<Table> = crate::arch::percpu::PerCpuPtr::new();

/// The table of personality `p` (null for Linux and Hydra).
#[inline(always)]
pub fn table_for(p: TaskPersonality) -> *mut Table {
    match p {
        TaskPersonality::FreeBsd if freebsd_stub() => &freebsd::STUB_TABLE as *const Table as *mut Table,
        TaskPersonality::FreeBsd => &freebsd::TABLE as *const Table as *mut Table,
        TaskPersonality::MacOs => &macos::TABLE as *const Table as *mut Table, // wave15 GM
        _ => core::ptr::null_mut(),
    }
}

/// Sets this CPU's table for a task of personality `p` that runs here now (`execve`).
pub fn set_current(p: TaskPersonality) {
    CURRENT_TABLE.store(table_for(p), Ordering::Relaxed);
}

/// wave15 GM: a signal frame just built at a system call's return, for a personality that
/// passes handler arguments in registers `sysretq` cannot load (macOS's `_sigtramp` takes
/// `rcx` = `&siginfo`, `r8`, `r9`), leaves by `iretq` with all of `regs` (no return);
/// for any other personality this returns and the system call path goes on.
pub fn leave_signal_frame(regs: &crate::compat::linux::proc::UserRegs, fpu: &FpuState, cs: u16) {
    let t = CURRENT_TABLE.load(Ordering::Relaxed);
    // SAFETY: tables are statics
    if t.is_null() || unsafe { (*t).pers } != TaskPersonality::MacOs {
        return;
    }
    crate::task::with_current_task_mut(|t| t.pers_call = None);
    crate::task::CURRENT_SYSCALL.store(u64::MAX, Ordering::Relaxed);
    // SAFETY: the frame builder checked the stack; rip is the program's trampoline
    unsafe { crate::compat::linux::proc::return_to_user(regs, fpu, cs) }
}

/// The frame builder of the personality running on this CPU, if it is not Linux's (the
/// dispatch point in `compat::linux::proc::build_frame`).
#[inline]
pub fn frame_builder() -> Option<FrameFn> {
    let t = CURRENT_TABLE.load(Ordering::Relaxed);
    if t.is_null() {
        None
    } else {
        // SAFETY: tables are statics
        Some(unsafe { (*t).frame })
    }
}

// ----------------------------------------------------------------------
// The system call path of a non-Linux personality
// ----------------------------------------------------------------------

/// Is `r` one of the internal restart codes (`ERESTARTSYS`, `ERESTARTNOINTR`,
/// `ERESTARTNOHAND`, `ERESTART_RESTARTBLOCK`)?
fn restart_code(r: i64) -> bool {
    matches!(r, -512 | -513 | -514 | -516)
}

/// Writes result `r` (internal convention) into `rax`/`rflags`/`rdx` in table `t`'s
/// convention (BSD: positive errno and the carry flag).
fn encode(t: &Table, rax: &mut u64, rflags: &mut u64, rdx: &mut u64, r: i64, r2: Option<u64>) {
    let r = if restart_code(r) { EINTR } else { r };
    if (-4095..0).contains(&r) {
        *rax = abi::bsd_errno(t.errno, (-r) as u64);
        *rflags |= 1;
    } else {
        *rax = r as u64;
        *rflags &= !1;
        if let Some(v) = r2 {
            *rdx = v;
        }
    }
}

/// For a frame builder: the context it saves (registers as the signal interrupted them) in
/// the personality's convention. During a system call's return, an error result becomes
/// a positive errno with the carry flag, and a call restarted after the handler gets back
/// the personality's own number and arguments (the trap had put a Linux number there).
pub fn fix_saved_context(t: &Table, regs: &mut crate::compat::linux::proc::UserRegs) {
    // (kept in the task: delivery may wait in a stop and go on on another CPU)
    let Some(c) = crate::task::with_current_task_mut(|t| t.pers_call).flatten() else { return };
    let rip = c[7];
    if regs.rip == rip.wrapping_sub(2) {
        [regs.rax, regs.rdi, regs.rsi, regs.rdx, regs.r10, regs.r8, regs.r9] = [c[0], c[1], c[2], c[3], c[4], c[5], c[6]];
    } else if regs.rip == rip {
        let r = regs.rax as i64;
        if (-4095..0).contains(&r) {
            let mut fl = regs.rflags;
            let mut rdx = regs.rdx;
            encode(t, &mut regs.rax, &mut fl, &mut rdx, r, None);
            regs.rflags = fl;
            regs.r11 = fl;
        }
    }
}

/// Runs Linux call `nr` in the kernel with `args` (a scratch frame: only for calls that do
/// not change the caller's registers), for kernel-local handlers.
pub fn linux_call(nr: u64, args: [u64; 6]) -> i64 {
    let mut f = SyscallFrame {
        r9: args[5],
        r8: args[4],
        r10: args[3],
        rdx: args[2],
        rsi: args[1],
        rdi: args[0],
        rax: nr,
        r15: 0,
        r14: 0,
        r13: 0,
        r12: 0,
        rbp: 0,
        rbx: 0,
        rip: 0,
        rflags: 0,
        rsp: 0,
    };
    crate::compat::linux::dispatch_linux_syscall(&mut f)
}

/// A system call of a task whose personality has a table (`t`, from [`CURRENT_TABLE`]),
/// called by `arch::syscall`'s entry before anything else. Runs under the kernel lock like
/// the ordinary path, delivers signals on the way out, and returns in the personality's
/// convention.
pub fn syscall(frame: &mut SyscallFrame, fpu: *mut FpuState, t: &'static Table) {
    crate::arch::smp::bkl_enter();
    crate::arch::syscall::SYSCALL_ENTRIES.fetch_add(1, Ordering::Relaxed);
    crate::task::scheduler::wait_out_handoff_entry();
    crate::arch::syscall::SYSCALL_FPU.store(fpu, Ordering::Release);
    crate::arch::syscall::reap_retired();
    x86_64::instructions::interrupts::enable();

    let raw = [frame.rax, frame.rdi, frame.rsi, frame.rdx, frame.r10, frame.r8, frame.r9];
    let rip = frame.rip;
    let mut nr = frame.rax;
    // wave15 GM begin: macOS: the class in rax's top byte picks the BSD, Mach or machdep part
    // of the one table (an unknown class or number: R_NOSYS)
    let mac = t.pers == TaskPersonality::MacOs;
    if mac {
        nr = mac_abi::decode(frame.rax).unwrap_or(u64::MAX);
    }
    // wave15 GM end
    let mut e = t.entry(nr);
    if e & F_INDIRECT != 0 {
        // syscall(nr, a0..a4) / __syscall(nr, ...): the arguments move down by one (a sixth
        // would be on the stack; no call that matters on amd64 has one)
        nr = frame.rdi;
        [frame.rdi, frame.rsi, frame.rdx, frame.r10, frame.r8, frame.r9] = [frame.rsi, frame.rdx, frame.r10, frame.r8, frame.r9, 0];
        e = t.entry(nr);
        if e & F_INDIRECT != 0 {
            e = R_NOSYS;
        }
    }
    let arg = (e >> 16) as u16;
    let args = [frame.rdi, frame.rsi, frame.rdx, frame.r10, frame.r8, frame.r9];
    // What the task dump shows: 0x2_0000 + the personality's number
    crate::task::CURRENT_SYSCALL.store(0x2_0000 | nr, Ordering::Relaxed);
    let mut linux_nr = u64::MAX;
    // wave13 GFX begin: Capsicum's gate (one relaxed load until some process uses it)
    let capsicum = fbsd_cap::ACTIVE.load(Ordering::Relaxed) && t.pers == TaskPersonality::FreeBsd;
    let passed = if capsicum { fbsd_cap::gate(nr, &args, frame) } else { Ok(fbsd_cap::Passed::default()) };
    let ret = if let Err(err) = passed {
        Ret::of(err)
    } else {
    // wave13 GFX end
    match e & 7 {
        R_LINUX_AS => {
            linux_nr = arg as u64;
            frame.rax = linux_nr;
            Ret::of(crate::compat::linux::dispatch_linux_syscall(frame))
        }
        R_KERNEL => (t.local)(arg, frame, args),
        R_ENOSYS => {
            if mac { macos::note_missing(nr, None) } else { note_missing(nr, None) } // wave15 GM
            Ret::of(ENOSYS)
        }
        R_SERVER | R_MACH => Ret::of(ENOSYS),
        _ => {
            if mac { macos::note_missing(nr, (nr >= TABLE_LEN as u64).then_some(frame.rax)) } else { note_missing(nr, None) } // wave15 GM
            // Unknown: ENOSYS, and the personality's signal (FreeBSD's nosys sends SIGSYS)
            if t.nosys_signal != 0 {
                let (tid, pid) = crate::compat::linux::proc::current_ids();
                crate::compat::linux::proc::post_thread(pid, tid, t.nosys_signal);
            }
            Ret::of(ENOSYS)
        }
    }
    }; // wave13 GFX
    // wave13 GFX begin: a new descriptor takes the rights of the one it came from
    if let (true, Ok(p)) = (capsicum, passed) {
        fbsd_cap::after(nr, p, ret.r);
    }
    if nr == 518 && t.pers == TaskPersonality::FreeBsd {
        fbsd_cap::pdfork_after(&args, ret.r); // (the last close kills: fs/fd.rs `close_as`)
    }
    // wave13 GFX end
    crate::task::CURRENT_SYSCALL.store(u64::MAX, Ordering::Relaxed);
    // wave12 GFN begin: `linux trace on [filter]` shows FreeBSD calls too (personality number,
    // arguments, internal result)
    if crate::compat::linux::TRACE_SYSCALLS.load(Ordering::Relaxed) && crate::compat::linux::trace_matches_current() {
        let (tid, _) = crate::compat::linux::proc::current_ids();
        let name = if mac { macos::trace_name(nr) } else { fbsd_xlat::name(nr).unwrap_or("?") }; // wave15 GM
        crate::kprintln!("[ftrace] {} {}({:#x}, {:#x}, {:#x}, {:#x}, {:#x}) = {}", tid, name, args[0], args[1], args[2], args[3], args[4], ret.r);
    }
    // wave12 GFN end
    if linux_nr != u64::MAX && crate::compat::linux::changes_identity(linux_nr) {
        crate::compat::linux::ident_changed();
    }

    if (linux_nr == 59 || linux_nr == 322) && ret.r == 0 {
        // A new program (perhaps of another personality: execve set this CPU's table): its
        // registers are in the frame already
        crate::compat::linux::proc::deliver_on_syscall_return(frame, fpu, linux_nr);
    } else {
        // The registers the program passed come back (FreeBSD and macOS keep them), then
        // the result; a restart code stays internal until the delivery decided
        [frame.rdi, frame.rsi, frame.rdx, frame.r10, frame.r8, frame.r9] = [raw[1], raw[2], raw[3], raw[4], raw[5], raw[6]];
        let restart = restart_code(ret.r);
        // wave15 GM: a Mach trap's kern_return_t (or a ULF_NO_ERRNO result) goes back as it is
        let raw_result = mac && (e & macos::F_RAW != 0 || mac_calls::take_raw());
        if restart {
            frame.rax = ret.r as u64;
        } else if raw_result {
            frame.rax = ret.r as u64;
        } else {
            encode(t, &mut frame.rax, &mut frame.rflags, &mut frame.rdx, ret.r, ret.r2);
        }
        // wave15 GO: a workqueue worker given work (or told to end) starts over at
        // libpthread's start_wqthread instead of returning
        if mac && ret.r == 0 && mac_workq::restart_pending() {
            mac_workq::apply_restart(frame);
        }
        crate::task::with_current_task_mut(|t| t.pers_call = Some([raw[0], raw[1], raw[2], raw[3], raw[4], raw[5], raw[6], rip]));
        let orig = if linux_nr != u64::MAX { linux_nr } else { raw[0] };
        crate::compat::linux::proc::deliver_on_syscall_return(frame, fpu, orig);
        crate::task::with_current_task_mut(|t| t.pers_call = None);
        if frame.rip == rip.wrapping_sub(2) {
            // Restarted: the program's own number and arguments
            [frame.rax, frame.rdi, frame.rsi, frame.rdx, frame.r10, frame.r8, frame.r9] = raw;
        } else if restart && frame.rip == rip {
            // Not restarted, no handler (or one whose frame is built: rip moved): the result
            let r = frame.rax as i64;
            encode(t, &mut frame.rax, &mut frame.rflags, &mut frame.rdx, r, None);
        }
    }
    if crate::task::current_retired() {
        crate::task::leave_retired();
    }
    x86_64::instructions::interrupts::disable();
    crate::arch::smp::flush_kick();
    crate::arch::smp::bkl_exit();
}
