//! # Symmetric multiprocessing: finding and starting the other CPUs
//!
//! The firmware describes the processors in the ACPI MADT ("APIC" table), found through
//! the RSDP in the UEFI configuration table. [`discover`] reads it while boot services
//! still run (and reserves two pages below 1 MiB for the start-up code); [`start_aps`]
//! later starts every other processor (application processor, AP) with the INIT and
//! STARTUP inter-processor interrupts of the local APIC.
//!
//! An AP starts in real mode at the start-up page. The trampoline ([`ap_tramp_start`])
//! enters protected mode with a small GDT of its own, turns on long mode with a copy of
//! the kernel's top-level page table in low memory (CR3 must be below 4 GiB there), then
//! switches to the kernel's own page tables and stack and calls [`ap_main`] with the
//! CPU's index. The trampoline is position independent: the real-mode code finds its
//! physical address in CS, and the long-mode code addresses its data relative to RIP.
//!
//! [`ap_main`] loads a GDT and TSS of the CPU's own, the shared IDT, the system call MSRs,
//! and enables its local APIC; the CPU is then online and waits.

use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicU8, AtomicUsize, Ordering};

use spin::Mutex;

/// Most CPUs Hydra runs on.
pub const MAX_CPUS: usize = 16;

/// Physical address of the local APIC's registers (the MADT's, usually 0xFEE0_0000).
static LAPIC_BASE: AtomicU64 = AtomicU64::new(0xFEE0_0000);
/// Local APIC IDs of the usable processors, the boot processor's included.
static APIC_IDS: Mutex<Vec<u32>> = Mutex::new(Vec::new());
/// Physical address of the two start-up pages below 1 MiB (code, page table copy).
static TRAMPOLINE: AtomicU64 = AtomicU64::new(0);
/// CPUs running (the boot processor included).
static ONLINE: AtomicUsize = AtomicUsize::new(1);
/// Set by an AP when it has taken its start-up stack and data (the next may start).
static AP_STARTED: AtomicBool = AtomicBool::new(false);
/// The boot processor's control registers, which every AP copies.
static BSP_CR0: AtomicU64 = AtomicU64::new(0);
static BSP_CR4: AtomicU64 = AtomicU64::new(0);
/// Local APIC ID of each online CPU, by index (index 0: the boot processor).
static CPU_APIC: [AtomicU32; MAX_CPUS] = [const { AtomicU32::new(u32::MAX) }; MAX_CPUS];

// Local APIC registers
const LAPIC_ID: u64 = 0x20;
const LAPIC_SVR: u64 = 0xF0;
const LAPIC_ESR: u64 = 0x280;
const LAPIC_ICR_LOW: u64 = 0x300;
const LAPIC_ICR_HIGH: u64 = 0x310;
const LAPIC_EOI: u64 = 0xB0;
const LAPIC_LINT0: u64 = 0x350;
const LAPIC_LINT1: u64 = 0x360;
const LAPIC_LVT_TIMER: u64 = 0x320;
const LAPIC_TIMER_INIT: u64 = 0x380;
const LAPIC_TIMER_CUR: u64 = 0x390;
const LAPIC_TIMER_DIV: u64 = 0x3E0;

/// Local APIC ID of the boot processor (set by [`discover`], which runs on it).
static BSP_APIC: AtomicU32 = AtomicU32::new(u32::MAX);

/// Local APIC ID of the boot processor: where device interrupts sent as messages (MSI)
/// go, as the legacy PIC's do.
pub fn boot_apic_id() -> u32 {
    match BSP_APIC.load(Ordering::Relaxed) {
        u32::MAX => 0,
        id => id,
    }
}

/// Acknowledges the interrupt the calling CPU's local APIC delivered.
pub fn lapic_eoi() {
    lapic_write(LAPIC_EOI, 0);
}

/// Starts the calling CPU's local APIC timer at the PIT's rate (its scheduling tick),
/// measured against the clock.
fn start_lapic_timer() {
    lapic_write(LAPIC_TIMER_DIV, 0x3); // divide by 16
    lapic_write(LAPIC_LVT_TIMER, 1 << 16); // masked while measuring
    lapic_write(LAPIC_TIMER_INIT, u32::MAX);
    let start = crate::arch::pit::now_ns();
    let span = 20_000_000;
    while crate::arch::pit::now_ns() < start + span {
        serve_tlb();
        core::hint::spin_loop();
    }
    let counted = u32::MAX - lapic_read(LAPIC_TIMER_CUR);
    let per_tick = (counted as u64 * crate::arch::pit::tick_ns() / span).max(1000) as u32;
    // Periodic, vector LAPIC_TIMER_VECTOR
    lapic_write(LAPIC_LVT_TIMER, (1 << 17) | crate::arch::idt::LAPIC_TIMER_VECTOR as u32);
    lapic_write(LAPIC_TIMER_INIT, per_tick);
}

// ----------------------------------------------------------------------
// The kernel lock
// ----------------------------------------------------------------------
//
// Kernel code runs on one CPU at a time: a CPU holds the lock while it executes kernel
// code (system calls, interrupts, kernel tasks) and releases it when it returns to user
// mode or waits idle. User code runs on all CPUs at once. A fair ticket lock, owned by a
// CPU rather than a task: a task blocked in the kernel resumes under whichever CPU picks it
// up, which holds the lock then.

static BKL_NEXT: AtomicU32 = AtomicU32::new(0);
// Named for the trap epilogue (arch::idt), which releases the lock in assembly after leaving
// the task's stack
#[export_name = "hydra_bkl_serving"]
static BKL_SERVING: AtomicU32 = AtomicU32::new(0);
#[export_name = "hydra_bkl_owner"]
static BKL_OWNER: AtomicUsize = AtomicUsize::new(usize::MAX);

/// Takes the kernel lock for the calling CPU (nothing if it holds it).
///
/// Lock order (w30-k): the kernel lock before the scheduler lock
/// (`task::scheduler::SchedLock`); a wait here under the scheduler lock is reported
/// (`[lockorder]`), as it can deadlock with a holder that wants the scheduler lock.
pub fn bkl_enter() {
    // With interrupts off: an interrupt in between would take a ticket of its own
    x86_64::instructions::interrupts::without_interrupts(|| {
        let me = super::percpu::cpu();
        if BKL_OWNER.load(Ordering::Acquire) == me {
            return;
        }
        // w30-k: the debug lock-order check (one load of the scheduler lock's owner)
        if crate::task::SCHEDULER.held_here() {
            let rsp: u64;
            // SAFETY: reads the stack pointer
            unsafe { core::arch::asm!("mov {}, rsp", out(reg) rsp, options(nomem, nostack)) };
            crate::arch::idt::lockorder_report("bkl_enter under the scheduler lock", 0, bkl_enter as *const () as u64, rsp);
        }
        let ticket = BKL_NEXT.fetch_add(1, Ordering::Relaxed);
        while BKL_SERVING.load(Ordering::Acquire) != ticket {
            // The holder may be waiting for this CPU to flush its TLB
            serve_tlb();
            core::hint::spin_loop();
        }
        BKL_OWNER.store(me, Ordering::Release);
    })
}

/// Takes the kernel lock for the calling CPU if it is free (or already this CPU's).
///
/// # Returns
/// Whether the calling CPU holds it now.
pub fn bkl_try_enter() -> bool {
    x86_64::instructions::interrupts::without_interrupts(|| {
        let me = super::percpu::cpu();
        if BKL_OWNER.load(Ordering::Acquire) == me {
            return true;
        }
        let t = BKL_SERVING.load(Ordering::Acquire);
        if BKL_NEXT.compare_exchange(t, t.wrapping_add(1), Ordering::AcqRel, Ordering::Relaxed).is_ok() {
            BKL_OWNER.store(me, Ordering::Release);
            true
        } else {
            false
        }
    })
}

/// Takes the kernel lock with interrupts enabled while waiting for it (the idle task: its
/// CPU keeps taking interrupts, the boot processor's clock ticks).
pub fn bkl_enter_idle() {
    while !bkl_try_enter() {
        x86_64::instructions::interrupts::enable();
        core::hint::spin_loop();
    }
}


/// Releases the kernel lock if the calling CPU holds it.
pub fn bkl_exit() {
    // With interrupts off: one between giving up ownership and passing the turn on would
    // wait for a turn that never comes
    x86_64::instructions::interrupts::without_interrupts(|| {
        if BKL_OWNER.load(Ordering::Acquire) == super::percpu::cpu() {
            BKL_OWNER.store(usize::MAX, Ordering::Release);
            BKL_SERVING.fetch_add(1, Ordering::Release);
        }
    })
}

/// The CPU holding the kernel lock (`usize::MAX`: none), for the task dump.
pub fn bkl_owner() -> usize {
    BKL_OWNER.load(Ordering::Relaxed)
}

/// Whether the calling CPU holds the kernel lock.
pub fn bkl_held() -> bool {
    BKL_OWNER.load(Ordering::Acquire) == super::percpu::cpu()
}

// ----------------------------------------------------------------------
// TLB shootdowns
// ----------------------------------------------------------------------
//
// Threads of one process run on several CPUs at once, each caching translations of the
// same page tables. When a mapping goes away or loses permissions, every CPU that has
// those tables loaded flushes before the change counts as done (a freed page could be
// reused while another CPU still reaches it). The other CPUs get an inter-processor
// interrupt; one waiting with interrupts off (for the kernel lock) serves the request
// from its wait loop.

/// Vector of the TLB flush request interrupt.
pub const TLB_VECTOR: u64 = 0x42;

/// The page table root each CPU has loaded (0: none recorded). Written by
/// `arch::pcid::load_cr3` before it loads CR3.
pub static LOADED_CR3: [AtomicU64; MAX_CPUS] = [const { AtomicU64::new(0) }; MAX_CPUS];
/// Flush requests made to each CPU, and those it has served.
static TLB_WANT: [AtomicU64; MAX_CPUS] = [const { AtomicU64::new(0) }; MAX_CPUS];
static TLB_DONE: [AtomicU64; MAX_CPUS] = [const { AtomicU64::new(0) }; MAX_CPUS];
/// With PCID: a pending request needs every ID flushed (a change of the kernel's tables).
static TLB_ALL: [AtomicBool; MAX_CPUS] = [const { AtomicBool::new(false) }; MAX_CPUS];
/// CPUs able to serve flush requests (their IDT is loaded).
static LIVE: [AtomicBool; MAX_CPUS] = [const { AtomicBool::new(false) }; MAX_CPUS];

/// Flushes the calling CPU's whole TLB (global entries too).
fn flush_everything() {
    use x86_64::registers::control::{Cr3, Cr4, Cr4Flags};
    let cr4 = Cr4::read();
    if cr4.contains(Cr4Flags::PAGE_GLOBAL) {
        unsafe {
            Cr4::write(cr4 - Cr4Flags::PAGE_GLOBAL);
            Cr4::write(cr4);
        }
    } else {
        let (frame, flags) = Cr3::read();
        unsafe { Cr3::write(frame, flags) };
    }
}

/// Serves the calling CPU's pending flush requests.
pub fn serve_tlb() {
    let me = super::percpu::cpu();
    let want = TLB_WANT[me].load(Ordering::Acquire);
    if TLB_DONE[me].load(Ordering::Relaxed) != want {
        if super::pcid::enabled() {
            // A change of the kernel's shared tables: every ID. Otherwise the requests
            // were for the address space loaded here when they were made: if it is still
            // loaded, its ID; if this CPU switched away meanwhile, the requester marked
            // its slot stale, and flushing the current ID is merely harmless.
            if TLB_ALL[me].swap(false, Ordering::AcqRel) {
                super::pcid::flush_all_ids();
            } else {
                super::pcid::flush_current(None);
            }
        } else {
            flush_everything();
        }
        TLB_DONE[me].store(want, Ordering::Release);
    }
}

/// Flushes the translation of `addr` (everything: `None`) on the calling CPU, and makes
/// every other CPU that has page table root `cr3` loaded (`None`: every CPU) flush too,
/// waiting until they have.
///
/// With PCID (see `arch::pcid`), translations of `cr3` may also be cached under its ID on
/// CPUs that ran it earlier: their slot for it is marked stale (flushed when they load it
/// again), and `None` (the kernel's shared tables) flushes every ID everywhere.
pub fn shootdown(cr3: Option<u64>, addr: Option<u64>) {
    let pcid = super::pcid::enabled();
    // The page table change is visible before slots and LOADED_CR3 are read
    core::sync::atomic::fence(Ordering::SeqCst);
    let me = if pcid {
        x86_64::instructions::interrupts::without_interrupts(|| {
            match cr3 {
                Some(r) => super::pcid::shoot_local(r, addr),
                None => super::pcid::flush_all_ids(),
            }
            super::percpu::cpu()
        })
    } else {
        match addr {
            Some(a) => x86_64::instructions::tlb::flush(x86_64::VirtAddr::new(a)),
            None => flush_everything(),
        }
        super::percpu::cpu()
    };
    if ONLINE.load(Ordering::Acquire) <= 1 {
        return;
    }
    let mut wait = [0u64; MAX_CPUS];
    for c in 0..MAX_CPUS {
        if c == me || !LIVE[c].load(Ordering::Acquire) {
            continue;
        }
        if pcid {
            match cr3 {
                // Marked before LOADED_CR3 is read (see arch::pcid)
                Some(r) => super::pcid::mark_remote(c, r),
                None => TLB_ALL[c].store(true, Ordering::SeqCst),
            }
        }
        if cr3.map_or(true, |r| LOADED_CR3[c].load(Ordering::SeqCst) == r) {
            wait[c] = TLB_WANT[c].fetch_add(1, Ordering::AcqRel) + 1;
            let t0 = crate::compat::linux::prof::start();
            send_ipi_now(CPU_APIC[c].load(Ordering::Relaxed), TLB_VECTOR as u32);
            crate::compat::linux::prof::ipi_sent(false, t0);
        }
    }
    for c in 0..MAX_CPUS {
        if wait[c] != 0 {
            // (w26-p: nor one that parked for a sleep meanwhile: its TLB is empty when it
            // starts again)
            while TLB_DONE[c].load(Ordering::Acquire) < wait[c] && LIVE[c].load(Ordering::Acquire) {
                serve_tlb();
                core::hint::spin_loop();
            }
        }
    }
}

/// Sends fixed interrupt `vector` to local APIC `apic` (no waiting on the clock: callers
/// may hold the kernel lock with interrupts off).
fn send_ipi_now(apic: u32, vector: u32) {
    write_icr(apic, 0x4000 | vector);
    if x2apic() {
        return; // no delivery status to wait for
    }
    for _ in 0..100_000 {
        if lapic_read(LAPIC_ICR_LOW) & (1 << 12) == 0 {
            break;
        }
        core::hint::spin_loop();
    }
}

/// CPUs halted in their idle loop (a bit per CPU), until an interrupt.
static HALTED: AtomicU64 = AtomicU64::new(0);
/// Counts tasks made runnable: an idle CPU polls it briefly before halting.
static RUNNABLE_GEN: AtomicU64 = AtomicU64::new(0);

/// How long an idle CPU polls for work before halting (`linux prof tune poll <us>`):
/// waking a halted virtual CPU costs its waker 50-75 us and the woken CPU 50-200 us more
/// under nested KVM, longer than most waits between a wakeup and the next. 200 us (as
/// Linux's guest halt polling): a Wine start sent 5x fewer wakeup IPIs than with 50 us.
pub static IDLE_POLL_NS: AtomicU64 = AtomicU64::new(200_000);

/// Polls for a task made runnable (by another CPU, or an interrupt) for a short while,
/// with interrupts enabled and without the kernel lock.
///
/// # Returns
/// Whether one was.
pub fn idle_poll() -> bool {
    let gen = RUNNABLE_GEN.load(Ordering::Acquire);
    let end = super::pit::now_ns() + IDLE_POLL_NS.load(Ordering::Relaxed);
    while super::pit::now_ns() < end {
        if RUNNABLE_GEN.load(Ordering::Acquire) != gen || crate::task::wait::wakes_pending() {
            return true;
        }
        core::hint::spin_loop();
    }
    false
}

/// The count of tasks made runnable so far ([`idle_halting`] compares it).
pub fn runnable_gen() -> u64 {
    RUNNABLE_GEN.load(Ordering::Acquire)
}

/// Notes that this CPU is about to halt in its idle loop (until an interrupt), with
/// interrupts disabled, unless work arrived: a wakeup waiting for the scheduler, or a task
/// made runnable since [`runnable_gen`] returned `gen`.
///
/// The CPU is marked halted first and the work checked after: a waker that queued work
/// before the mark is seen here, and one after it sees the mark and sends the interrupt
/// (held until `sti; hlt`, which it then ends). Checking first left a window in which
/// [`kick_idle`] skipped this CPU and the work waited for the next timer tick.
///
/// # Returns
/// Whether to halt now (`false`: work arrived, the mark is undone).
pub fn idle_halting(gen: u64) -> bool {
    let bit = 1 << super::percpu::cpu();
    HALTED.fetch_or(bit, Ordering::SeqCst);
    if RUNNABLE_GEN.load(Ordering::SeqCst) != gen || crate::task::wait::wakes_pending() {
        HALTED.fetch_and(!bit, Ordering::SeqCst);
        return false;
    }
    true
}

/// Notes that this CPU's idle halt ended.
///
/// # Returns
/// Whether another CPU woke it for a task made runnable ([`kick_idle`]).
pub fn idle_halt_ended() -> bool {
    let cpu = super::percpu::cpu();
    let bit = 1 << cpu;
    let kicked = HALTED.fetch_and(!bit, Ordering::AcqRel) & bit == 0;
    if kicked {
        let at = KICK_AT[cpu].load(Ordering::Relaxed);
        crate::compat::linux::prof::kick_latency(super::pit::now_ns().saturating_sub(at));
    }
    kicked
}

/// When each CPU was last sent a wakeup kick ([`kick_idle`]), for the profile.
static KICK_AT: [AtomicU64; MAX_CPUS] = [const { AtomicU64::new(0) }; MAX_CPUS];

/// Whether system calls defer their wakeup kicks ([`kick_idle`]; `linux prof tune`).
pub static DEFER_KICKS: AtomicBool = AtomicBool::new(true);

/// A wakeup kick a system call deferred, per CPU ([`kick_idle`]).
static KICK_DEFERRED: [AtomicBool; MAX_CPUS] = [const { AtomicBool::new(false) }; MAX_CPUS];

/// A task became runnable: wakes one halted idle CPU (another than this one) to run it at
/// once rather than at its next timer tick (a device interrupt, which only the boot
/// processor takes, wakes a driver another CPU must run).
///
/// From a system call the kick waits for the call's end ([`flush_kick`]), and is dropped
/// when the call blocks first and this CPU switches to the woken task ([`switch_kick`]):
/// the usual request/reply exchange (a pipe or socket write, then a read that waits for
/// the answer) then sends no inter-processor interrupt at all. Under a hypervisor sending
/// one and waking a halted CPU each cost tens of microseconds, and the woken task could
/// not have run before the call ended anyway: it resumes in the kernel, which needs the
/// kernel lock the caller holds.
pub fn kick_idle() {
    kick_for(0, u32::MAX);
}

// wave11 GD begin: wakeup preemption across CPUs
/// The priority (`TaskPriority as u8`) of the task each CPU runs (set at every switch).
static CUR_PRIO: [AtomicU8; MAX_CPUS] = [const { AtomicU8::new(0) }; MAX_CPUS];
/// Per CPU: the highest priority among the tasks its system call woke while the kick
/// waited ([`KICK_DEFERRED`]).
static KICK_PRIO: [AtomicU8; MAX_CPUS] = [const { AtomicU8::new(0) }; MAX_CPUS];
/// The recent CPU use (`Task::recent`) of the task each CPU runs, when it was switched to.
static CUR_RECENT: [AtomicU32; MAX_CPUS] = [const { AtomicU32::new(0) }; MAX_CPUS];
/// Per CPU: the least recent CPU use among the tasks its system call woke while the kick
/// waited.
static KICK_RECENT: [AtomicU32; MAX_CPUS] = [const { AtomicU32::new(u32::MAX) }; MAX_CPUS];
/// A normal task preempts another CPU's normal one only if that one used at least this
/// much CPU lately (`Task::recent`: 16 ticks' worth, a busy thread) ...
pub const PREEMPT_BUSY: u32 = 16 * 64;
/// ... and the woken one less than a quarter of it.
pub const PREEMPT_RATIO: u32 = 4;
/// Per CPU: another CPU woke a task of higher priority than this one runs: its next
/// interrupt from user mode (the kick) looks for it ([`take_resched`]).
static RESCHED: [AtomicBool; MAX_CPUS] = [const { AtomicBool::new(false) }; MAX_CPUS];
/// Wakeup preemptions sent (for the diagnostics).
pub static RESCHED_SENT: AtomicU64 = AtomicU64::new(0);

/// [`kick_idle`] for a task of priority `prio` that used `recent` CPU lately: when no CPU
/// is idle, the CPU running the least urgent work is interrupted to run it at once, not at
/// its next tick (up to 10 ms later, more when other woken work queues there too): for a
/// high priority task (the input and display services, the compositor's real-time
/// thread) any CPU running lower priority work; for a normal one (the shell drawing the
/// start menu) a CPU running a busy normal thread ([`PREEMPT_BUSY`], [`PREEMPT_RATIO`]).
pub fn kick_for(prio: u8, recent: u32) {
    RUNNABLE_GEN.fetch_add(1, Ordering::SeqCst);
    if DEFER_KICKS.load(Ordering::Relaxed) && crate::task::CURRENT_SYSCALL.load(Ordering::Relaxed) != u64::MAX && bkl_held() {
        let c = super::percpu::cpu();
        KICK_DEFERRED[c].store(true, Ordering::Relaxed);
        KICK_PRIO[c].fetch_max(prio, Ordering::Relaxed);
        KICK_RECENT[c].fetch_min(recent, Ordering::Relaxed);
        return;
    }
    kick_now_for(prio, recent);
}

/// w17-e: as [`kick_for`] for a task of priority `prio` that a driver call held back, now,
/// never deferred to the end of the calling CPU's system call (by then the next call may
/// hold the urgent task back again: `scheduler::call_ended`).
pub fn kick_urgent(prio: u8) {
    RUNNABLE_GEN.fetch_add(1, Ordering::SeqCst);
    kick_now_for(prio, 0);
}

/// Wakes a halted CPU, else asks the CPU that runs the least urgent work to preempt it
/// (see [`kick_for`]).
fn kick_now_for(prio: u8, recent: u32) {
    if kick_now() || prio == 0 {
        return;
    }
    let me = super::percpu::cpu();
    let online = online().min(MAX_CPUS);
    if let Some(c) = preempt_victim(me, online, prio, recent, |c| {
        (LIVE[c].load(Ordering::Acquire) && !RESCHED[c].load(Ordering::Relaxed), CUR_PRIO[c].load(Ordering::Relaxed), CUR_RECENT[c].load(Ordering::Relaxed))
    }) {
        RESCHED[c].store(true, Ordering::SeqCst);
        RESCHED_SENT.fetch_add(1, Ordering::Relaxed);
        let apic = CPU_APIC[c].load(Ordering::Acquire);
        if apic != u32::MAX {
            x86_64::instructions::interrupts::without_interrupts(|| send_ipi_now(apic, TLB_VECTOR as u32));
        }
    }
}

/// Which CPU (not `me`, of `0..online`) to interrupt for a woken task of priority `prio`
/// and recent use `recent`: a live one (not asked already) running lower priority work, or
/// (high and normal priorities) a busy task of the same priority that used far more CPU
/// lately; the lowest priority first, then the busiest. `None` when no CPU qualifies.
/// `cpu(c)` = (live and not asked, priority of its task, that task's recent use).
pub fn preempt_victim(me: usize, online: usize, prio: u8, recent: u32, cpu: impl Fn(usize) -> (bool, u8, u32)) -> Option<usize> {
    (0..online)
        .filter(|&c| c != me)
        .filter_map(|c| {
            let (live, p, r) = cpu(c);
            let lighter = p == prio && prio >= 2 && r >= PREEMPT_BUSY && recent.saturating_mul(PREEMPT_RATIO) < r;
            (live && (p < prio || lighter)).then_some((p, u32::MAX - r, c))
        })
        .min()
        .map(|(_, _, c)| c)
}

/// The calling CPU switched to (or, at a tick, still runs) a task of priority `prio` that
/// used `recent` CPU lately. A preemption request for this CPU is done with: a switch or a
/// tick's scheduling pass looked at the ready tasks (review: a request whose kick arrived
/// in kernel mode, or found the kernel lock busy, would otherwise stay set and keep this
/// CPU out of [`preempt_victim`] for good).
pub fn set_cur_prio(prio: u8, recent: u32) {
    let c = super::percpu::cpu();
    CUR_PRIO[c].store(prio, Ordering::Relaxed);
    CUR_RECENT[c].store(recent, Ordering::Relaxed);
    RESCHED[c].store(false, Ordering::Relaxed);
}

/// Whether another CPU asked this one to look for a task of higher priority (cleared).
pub fn take_resched() -> bool {
    RESCHED[super::percpu::cpu()].load(Ordering::Relaxed) && RESCHED[super::percpu::cpu()].swap(false, Ordering::SeqCst)
}
// wave11 GD end

/// Sends the wakeup kick the calling CPU's system call deferred, if any (the call is
/// returning to user mode: the woken task needs another CPU).
pub fn flush_kick() {
    let c = super::percpu::cpu();
    if KICK_DEFERRED[c].swap(false, Ordering::Relaxed) {
        kick_now_for(KICK_PRIO[c].swap(0, Ordering::Relaxed), KICK_RECENT[c].swap(u32::MAX, Ordering::Relaxed));
    }
}

/// The calling CPU switches tasks: a kick its system call deferred is sent only if
/// `others_ready` (tasks made runnable remain after this CPU picked its next task), for
/// work of priority `others_prio` at most (the highest among them; wave11 GD).
pub fn switch_kick(others_ready: bool, others_prio: u8) {
    let c = super::percpu::cpu();
    if KICK_DEFERRED[c].swap(false, Ordering::Relaxed) {
        let prio = KICK_PRIO[c].swap(0, Ordering::Relaxed);
        let recent = KICK_RECENT[c].swap(u32::MAX, Ordering::Relaxed);
        if others_ready {
            kick_now_for(prio.min(others_prio), recent);
        }
    }
}

/// Whether the calling CPU holds a deferred kick.
pub fn kick_pending() -> bool {
    KICK_DEFERRED[super::percpu::cpu()].load(Ordering::Relaxed)
}

/// Wakes one halted idle CPU other than this one (see [`kick_idle`]); whether there was one.
fn kick_now() -> bool {
    let me = 1u64 << super::percpu::cpu();
    loop {
        let halted = HALTED.load(Ordering::SeqCst) & !me;
        if halted == 0 {
            return false;
        }
        let c = halted.trailing_zeros() as usize;
        // Its bit is cleared by whoever wakes it: one IPI per halt (the TLB vector's
        // handler does nothing more when no flush is pending)
        if HALTED.fetch_and(!(1 << c), Ordering::AcqRel) & (1 << c) != 0 {
            KICK_AT[c].store(super::pit::now_ns(), Ordering::Relaxed);
            let apic = CPU_APIC[c].load(Ordering::Acquire);
            if apic != u32::MAX {
                let t0 = crate::compat::linux::prof::start();
                x86_64::instructions::interrupts::without_interrupts(|| send_ipi_now(apic, TLB_VECTOR as u32));
                crate::compat::linux::prof::ipi_sent(true, t0);
            }
            return true;
        }
    }
}

/// Interrupts CPU `cpu` (the TLB vector, whose handler does nothing when no flush is
/// pending): it enters the kernel at once, e.g. to leave a task retired meanwhile.
pub fn kick_cpu(cpu: usize) {
    if cpu >= MAX_CPUS {
        return;
    }
    let apic = CPU_APIC[cpu].load(Ordering::Acquire);
    if apic != u32::MAX {
        x86_64::instructions::interrupts::without_interrupts(|| send_ipi_now(apic, TLB_VECTOR as u32));
    }
}

/// Host build (unit tests): CPUs `0..n` online and serving flush requests, local APIC ids
/// equal to their numbers (what `start_aps` and `ap_main` set up on the machine).
#[cfg(not(target_os = "uefi"))]
pub fn host_bring_online(n: usize) {
    for c in 0..MAX_CPUS {
        LIVE[c].store(c < n, Ordering::SeqCst);
        CPU_APIC[c].store(if c < n { c as u32 } else { u32::MAX }, Ordering::SeqCst);
    }
    ONLINE.store(n, Ordering::SeqCst);
}

/// Number of CPUs online.
pub fn online() -> usize {
    ONLINE.load(Ordering::Acquire)
}

/// Number of usable CPUs the firmware describes (at least 1).
pub fn present() -> usize {
    APIC_IDS.lock().len().max(1)
}

// ----------------------------------------------------------------------
// Local APIC access: xAPIC (memory-mapped) or x2APIC (MSRs)
// ----------------------------------------------------------------------
//
// Each CPU switches its own local APIC to x2APIC mode once the processors are started
// (the start-up IPIs go out in xAPIC mode, as the firmware left it), as Linux does in
// virtual machines. Under a hypervisor every local APIC access traps; a memory-mapped one
// must be decoded and emulated, an MSR access is a cheaper exit, and an x2APIC IPI is a
// single MSR write with no delivery status to poll (three exits before). Under nested
// virtualization (KVM in WSL2) an IPI still costs its sender 50-75 us (most of it the
// hypervisor waking the target), which is why wakeups avoid them (see kick_idle).

/// CPUs whose local APIC is in x2APIC mode (a bit per CPU index). While 0 (early boot,
/// before the per-CPU block exists) every access is memory-mapped.
static X2APIC_CPUS: AtomicU64 = AtomicU64::new(0);

/// Whether the calling CPU's local APIC is in x2APIC mode.
#[inline]
fn x2apic() -> bool {
    let m = X2APIC_CPUS.load(Ordering::Relaxed);
    m != 0 && m & (1 << super::percpu::cpu()) != 0
}

/// The x2APIC MSR of memory-mapped register offset `reg`.
#[inline]
fn x2_msr(reg: u64) -> u32 {
    0x800 + (reg >> 4) as u32
}

fn lapic_read(reg: u64) -> u32 {
    if x2apic() {
        return unsafe { super::syscall::rdmsr(x2_msr(reg)) } as u32;
    }
    mmio_read32(LAPIC_BASE.load(Ordering::Relaxed) + reg)
}

fn lapic_write(reg: u64, v: u32) {
    if x2apic() {
        unsafe { super::syscall::wrmsr(x2_msr(reg), v as u64) };
        return;
    }
    mmio_write32(LAPIC_BASE.load(Ordering::Relaxed) + reg, v)
}

#[cfg(target_os = "uefi")]
fn mmio_read32(a: u64) -> u32 {
    unsafe { core::ptr::read_volatile(a as *const u32) }
}

#[cfg(target_os = "uefi")]
fn mmio_write32(a: u64, v: u32) {
    unsafe { core::ptr::write_volatile(a as *mut u32, v) }
}

// Host build (unit tests): a modelled local APIC
#[cfg(not(target_os = "uefi"))]
fn mmio_read32(a: u64) -> u32 {
    crate::host::mmio_read32(a)
}

#[cfg(not(target_os = "uefi"))]
fn mmio_write32(a: u64, v: u32) {
    crate::host::mmio_write32(a, v)
}

/// Sends interrupt command `low` (vector, delivery mode...) to local APIC `apic` from the
/// calling CPU. In xAPIC mode the destination goes in ICR_HIGH first; in x2APIC mode one
/// MSR write carries both.
#[inline]
fn write_icr(apic: u32, low: u32) {
    if x2apic() {
        unsafe { super::syscall::wrmsr(x2_msr(LAPIC_ICR_LOW), ((apic as u64) << 32) | low as u64) };
    } else {
        lapic_write(LAPIC_ICR_HIGH, apic << 24);
        lapic_write(LAPIC_ICR_LOW, low);
    }
}

/// Whether the CPU has x2APIC mode (CPUID 1, ECX bit 21).
#[cfg(target_os = "uefi")]
fn cpu_has_x2apic() -> bool {
    core::arch::x86_64::__cpuid(1).ecx & (1 << 21) != 0
}

/// Host build (unit tests): what the test thread's CPU reports.
#[cfg(not(target_os = "uefi"))]
fn cpu_has_x2apic() -> bool {
    crate::host::X2APIC.get()
}

/// Switches the calling CPU's local APIC to x2APIC mode when the CPU has it (CPUID 1
/// ECX bit 21). The per-CPU block must be set up (its index is read from it).
fn enable_x2apic() {
    const IA32_APIC_BASE: u32 = 0x1B;
    if !cpu_has_x2apic() {
        return;
    }
    unsafe {
        let base = super::syscall::rdmsr(IA32_APIC_BASE);
        // Enabled (bit 11) and extended (bit 10); xAPIC -> x2APIC is the allowed transition
        if base & (1 << 11) != 0 && base & (1 << 10) == 0 {
            super::syscall::wrmsr(IA32_APIC_BASE, base | (1 << 10));
        }
        if super::syscall::rdmsr(IA32_APIC_BASE) & (1 << 10) != 0 {
            X2APIC_CPUS.fetch_or(1 << super::percpu::cpu(), Ordering::SeqCst);
        }
    }
}

/// Whether the local APICs are in x2APIC mode (the boot processor's).
pub fn x2apic_on() -> bool {
    X2APIC_CPUS.load(Ordering::Relaxed) & 1 != 0
}

/// This CPU's local APIC ID.
pub fn apic_id() -> u32 {
    if x2apic() {
        return lapic_read(LAPIC_ID);
    }
    lapic_read(LAPIC_ID) >> 24
}

// ----------------------------------------------------------------------
// Discovery (boot services still running)
// ----------------------------------------------------------------------

fn sum_ok(p: *const u8, len: usize) -> bool {
    (0..len).fold(0u8, |s, i| s.wrapping_add(unsafe { *p.add(i) })) == 0
}

unsafe fn rd32(p: u64) -> u32 {
    core::ptr::read_unaligned(p as *const u32)
}

unsafe fn rd64(p: u64) -> u64 {
    core::ptr::read_unaligned(p as *const u64)
}

/// Two executable pages below 1 MiB from the firmware.
#[cfg(target_os = "uefi")]
fn low_pages() -> Option<u64> {
    uefi::boot::allocate_pages(uefi::boot::AllocateType::MaxAddress(0x9_F000), uefi::boot::MemoryType::LOADER_CODE, 2)
        .ok()
        .map(|p| p.as_ptr() as u64)
}

/// Host build (unit tests): what the test thread's firmware gives.
#[cfg(not(target_os = "uefi"))]
fn low_pages() -> Option<u64> {
    crate::host::LOW_PAGES.get()
}

/// Reads the processors from the ACPI MADT and reserves the start-up pages. Called before
/// `ExitBootServices`.
pub fn discover() {
    // The default register address until the MADT says otherwise (it practically never does)
    BSP_APIC.store(apic_id(), Ordering::Relaxed);
    let Some(rsdp) = super::iommu::acpi_rsdp() else {
        crate::kprintln!("[smp] no ACPI tables: one CPU");
        return;
    };
    let mut ids = Vec::new();
    unsafe {
        if core::slice::from_raw_parts(rsdp as *const u8, 8) != b"RSD PTR " {
            return;
        }
        let revision = *((rsdp + 15) as *const u8);
        // The XSDT (64-bit entries), or the RSDT of ACPI 1
        let (sdt, entry) = if revision >= 2 && rd64(rsdp + 24) != 0 { (rd64(rsdp + 24), 8) } else { (rd32(rsdp + 16) as u64, 4) };
        let len = rd32(sdt + 4) as u64;
        let mut madt = 0;
        let mut at = sdt + 36;
        while at + entry <= sdt + len {
            let t = if entry == 8 { rd64(at) } else { rd32(at) as u64 };
            if core::slice::from_raw_parts(t as *const u8, 4) == b"APIC" {
                madt = t;
            }
            at += entry;
        }
        if madt == 0 || !sum_ok(madt as *const u8, rd32(madt + 4) as usize) {
            crate::kprintln!("[smp] no MADT: one CPU");
            return;
        }
        LAPIC_BASE.store(rd32(madt + 36) as u64, Ordering::Relaxed);
        let end = madt + rd32(madt + 4) as u64;
        let mut p = madt + 44;
        while p + 2 <= end {
            let (ty, len) = (*(p as *const u8), *((p + 1) as *const u8) as u64);
            if len < 2 {
                break;
            }
            match ty {
                // Processor local APIC: enabled, or online capable
                0 if rd32(p + 4) & 3 != 0 => ids.push(*((p + 3) as *const u8) as u32),
                // Processor local x2APIC
                9 if rd32(p + 8) & 3 != 0 => ids.push(rd32(p + 4)),
                // Local APIC address override
                5 => LAPIC_BASE.store(rd64(p + 4), Ordering::Relaxed),
                _ => {}
            }
            p += len;
        }
    }
    ids.truncate(MAX_CPUS);
    // Executable pages below 1 MiB for the start-up code (real mode runs there)
    // (w26-p: also with one CPU: the wake-up code from S3 runs there, `arch::sleep`)
    if !ids.is_empty() {
        match low_pages() {
            Some(p) => TRAMPOLINE.store(p, Ordering::Relaxed),
            None => crate::kprintln!("[smp] no memory below 1 MiB for the start-up code: one CPU"),
        }
    }
    BSP_APIC.store(apic_id(), Ordering::Relaxed);
    crate::kprintln!("[smp] {} CPU(s) in the MADT, local APIC at {:#x}", ids.len(), LAPIC_BASE.load(Ordering::Relaxed));
    *APIC_IDS.lock() = ids;
}

// ----------------------------------------------------------------------
// The start-up code
// ----------------------------------------------------------------------

core::arch::global_asm!(
    ".globl ap_tramp_start",
    ".globl ap_tramp_end",
    ".globl ap_cr3_low",
    ".globl ap_cr3_real",
    ".globl ap_stack",
    ".globl ap_cpu",
    ".globl ap_entry",
    ".balign 4096",
    ".code16",
    "ap_tramp_start:",
    "cli",
    "cld",
    "mov ax, cs",
    "mov ds, ax",
    "xor ebx, ebx",
    "mov bx, ax",
    "shl ebx, 4", // ebx: the trampoline's physical address
    "lea eax, [ebx + O_GDT]",
    "mov dword ptr [O_GDTR + 2], eax",
    "lea eax, [ebx + O_PM32]",
    "mov dword ptr [O_FAR32], eax",
    "lgdt [O_GDTR]",
    "mov eax, cr0",
    "or eax, 1",
    "mov cr0, eax",
    // jmp far dword [ap_far32] (o32 FF /5)
    ".byte 0x66, 0xFF, 0x2E",
    ".word ap_far32 - ap_tramp_start",
    ".code32",
    "ap_pm32:",
    "mov ax, 0x10",
    "mov ds, ax",
    "mov es, ax",
    "mov ss, ax",
    "mov fs, ax",
    "mov gs, ax",
    // PAE, OSFXSR, OSXMMEXCPT
    "mov eax, cr4",
    "or eax, 0x620",
    "mov cr4, eax",
    "mov eax, dword ptr [ebx + O_CR3_LOW]",
    "mov cr3, eax",
    // EFER: long mode, no-execute
    "mov ecx, 0xC0000080",
    "rdmsr",
    "or eax, 0x900",
    "wrmsr",
    // PG, WP, NE, MP, PE; not EM
    "mov eax, cr0",
    "or eax, 0x80010023",
    "and eax, 0xFFFFFFFB",
    "mov cr0, eax",
    "lea eax, [ebx + O_LM64]",
    "mov dword ptr [ebx + O_FAR64], eax",
    // jmp far dword [ebx + ap_far64] (FF /5, disp32)
    ".byte 0xFF, 0xAB",
    ".long ap_far64 - ap_tramp_start",
    ".code64",
    "ap_lm64:",
    "mov ax, 0x10",
    "mov ds, ax",
    "mov es, ax",
    "mov ss, ax",
    "mov rax, qword ptr [rip + ap_cr3_real]",
    "mov cr3, rax",
    "mov rsp, qword ptr [rip + ap_stack]",
    // ap_main(cpu): the Microsoft x64 convention of the UEFI target (first argument in
    // rcx, 32 bytes of shadow space)
    "mov rcx, qword ptr [rip + ap_cpu]",
    "mov rax, qword ptr [rip + ap_entry]",
    "sub rsp, 32",
    "call rax",
    "2:",
    "hlt",
    "jmp 2b",
    ".balign 16",
    "ap_gdt:",
    ".quad 0",
    ".quad 0x00CF9A000000FFFF", // 0x08: 32-bit code
    ".quad 0x00CF92000000FFFF", // 0x10: data
    ".quad 0x00AF9A000000FFFF", // 0x18: 64-bit code
    "ap_gdtr:",
    ".word 31",
    ".long 0",
    "ap_far32:",
    ".long 0",
    ".word 0x08",
    "ap_far64:",
    ".long 0",
    ".word 0x18",
    ".balign 8",
    "ap_cr3_low: .quad 0",
    "ap_cr3_real: .quad 0",
    "ap_stack: .quad 0",
    "ap_cpu: .quad 0",
    "ap_entry: .quad 0",
    "ap_tramp_end:",
    ".set O_GDT, ap_gdt - ap_tramp_start",
    ".set O_GDTR, ap_gdtr - ap_tramp_start",
    ".set O_PM32, ap_pm32 - ap_tramp_start",
    ".set O_FAR32, ap_far32 - ap_tramp_start",
    ".set O_CR3_LOW, ap_cr3_low - ap_tramp_start",
    ".set O_LM64, ap_lm64 - ap_tramp_start",
    ".set O_FAR64, ap_far64 - ap_tramp_start",
    ".text",
);

extern "C" {
    static ap_tramp_start: u8;
    static ap_tramp_end: u8;
    static ap_cr3_low: u8;
    static ap_cr3_real: u8;
    static ap_stack: u8;
    static ap_cpu: u8;
    static ap_entry: u8;
}

/// Offset of start-up symbol `sym` in the trampoline.
fn off(sym: &u8) -> u64 {
    sym as *const u8 as u64 - unsafe { &ap_tramp_start as *const u8 as u64 }
}

/// Busy-waits `ns` nanoseconds (the clock runs: interrupts are on).
fn delay_ns(ns: u64) {
    let end = crate::arch::pit::now_ns() + ns;
    while crate::arch::pit::now_ns() < end {
        core::hint::spin_loop();
    }
}

/// Sends an inter-processor interrupt (`icr`: the command word) to local APIC `apic`.
fn send_ipi(apic: u32, icr: u32) {
    lapic_write(LAPIC_ESR, 0);
    lapic_write(LAPIC_ICR_HIGH, apic << 24);
    lapic_write(LAPIC_ICR_LOW, icr);
    // Delivery status (bit 12) clears when the IPI was sent
    let end = crate::arch::pit::now_ns() + 10_000_000;
    while lapic_read(LAPIC_ICR_LOW) & (1 << 12) != 0 && crate::arch::pit::now_ns() < end {
        core::hint::spin_loop();
    }
}

/// Starts every other processor the MADT lists; each comes online and waits. Called by
/// the boot processor with interrupts on.
pub fn start_aps() {
    let tramp = TRAMPOLINE.load(Ordering::Relaxed);
    let ids = APIC_IDS.lock().clone();
    // wave11 GH: the boot word `cpus=N` (safe mode: 1) starts at most N processors
    let limit = crate::arch::bootopts::max_cpus().unwrap_or(MAX_CPUS).min(MAX_CPUS);
    if limit < ids.len() {
        crate::kprintln!("[smp] boot word cpus={}: starting {} of {} processors", limit, limit, ids.len());
    }
    if tramp == 0 || ids.len() < 2 || limit < 2 {
        x86_64::instructions::interrupts::without_interrupts(enable_x2apic);
        return;
    }
    let me = apic_id();
    CPU_APIC[0].store(me, Ordering::Relaxed);
    LIVE[0].store(true, Ordering::Release);
    let cr0 = x86_64::registers::control::Cr0::read_raw();
    let cr4 = x86_64::registers::control::Cr4::read_raw();
    BSP_CR0.store(cr0, Ordering::Relaxed);
    // (wave13 GFW: never CR4.FSGSBASE: it follows the task each CPU runs, arch::segments::set_layout)
    BSP_CR4.store(cr4 & !(1 << 16), Ordering::Relaxed);
    let cr3 = x86_64::registers::control::Cr3::read().0.start_address().as_u64();
    unsafe {
        // The code, and a copy of the top-level page table below 4 GiB for the switch
        let len = off(&ap_tramp_end) as usize;
        core::ptr::copy_nonoverlapping(&ap_tramp_start as *const u8, tramp as *mut u8, len);
        core::ptr::copy_nonoverlapping(cr3 as *const u8, (tramp + 4096) as *mut u8, 4096);
        let put = |sym: &u8, v: u64| core::ptr::write_volatile((tramp + off(sym)) as *mut u64, v);
        put(&ap_cr3_low, tramp + 4096);
        put(&ap_cr3_real, cr3);
        put(&ap_entry, ap_main as *const () as u64);
    }
    let mut next = 1;
    for &id in ids.iter().filter(|&&i| i != me) {
        if next >= limit {
            break;
        }
        // Its stack (never freed: the CPU keeps it)
        let stack: &'static mut [u8] = alloc::vec![0u8; 64 * 1024].leak();
        let top = (stack.as_ptr() as u64 + stack.len() as u64) & !15;
        AP_STACK_TOP[next].store(top, Ordering::Relaxed); // w26-p: its idle stack again after a sleep
        unsafe {
            core::ptr::write_volatile((tramp + off(&ap_stack)) as *mut u64, top);
            core::ptr::write_volatile((tramp + off(&ap_cpu)) as *mut u64, next as u64);
        }
        AP_STARTED.store(false, Ordering::SeqCst);
        CPU_APIC[next].store(id, Ordering::Relaxed);
        let vector = (tramp >> 12) as u32;
        send_ipi(id, 0x4500); // INIT
        delay_ns(10_000_000);
        send_ipi(id, 0x4600 | vector); // STARTUP
        delay_ns(200_000);
        if !AP_STARTED.load(Ordering::SeqCst) {
            send_ipi(id, 0x4600 | vector);
        }
        let end = crate::arch::pit::now_ns() + 500_000_000;
        while !AP_STARTED.load(Ordering::SeqCst) && crate::arch::pit::now_ns() < end {
            core::hint::spin_loop();
        }
        if AP_STARTED.load(Ordering::SeqCst) {
            next += 1;
        } else {
            CPU_APIC[next].store(u32::MAX, Ordering::Relaxed);
            crate::kprintln!("[smp] CPU with APIC id {} did not start", id);
        }
    }
    // Wait for the started ones to finish their set-up
    let end = crate::arch::pit::now_ns() + 500_000_000;
    while ONLINE.load(Ordering::Acquire) < next && crate::arch::pit::now_ns() < end {
        core::hint::spin_loop();
    }
    // The start-up IPIs went out in xAPIC mode; from now on x2APIC (the APs switched as
    // they started)
    x86_64::instructions::interrupts::without_interrupts(enable_x2apic);
    if x2apic_on() {
        crate::kprintln!("[smp] local APICs in x2APIC mode");
    }
    crate::kprintln!("[smp] {} CPU(s) online", ONLINE.load(Ordering::Acquire));
}

/// An application processor, in long mode on the kernel's page tables and its own stack.
extern "C" fn ap_main(cpu: u64) -> ! {
    // Its start-up data is no longer needed: the next CPU may start
    AP_STARTED.store(true, Ordering::SeqCst);
    let cpu = cpu as usize;
    unsafe {
        x86_64::registers::control::Cr4::write_raw(BSP_CR4.load(Ordering::Relaxed));
        // XCR0 is per CPU: the AVX registers as on the boot processor
        crate::arch::idt::enable_xsave(false);
        x86_64::registers::control::Cr0::write_raw(BSP_CR0.load(Ordering::Relaxed));
    }
    crate::arch::pat::init_ap(); // wave11 GG: the boot processor's memory types
    crate::arch::gdt::load_for_ap(cpu);
    crate::arch::idt::load_on_this_cpu();
    // wave13 GFW: its NMI IST stack and the paranoid entry, checked once (as on the boot processor)
    crate::kprintln!("[idt] CPU {}: NMI on its IST stack, paranoid entry check: {}", cpu, if crate::arch::idt::paranoid_selftest() { "ok" } else { "FAILED" });
    // From here on it serves TLB flush requests (from its wait loops, then interrupts)
    LIVE[cpu].store(true, Ordering::Release);
    crate::arch::syscall::init();
    crate::arch::cpu::paging_report(cpu); // wave11 GG: MAXPHYADDR and EFER of every CPU
    // x2APIC mode (the boot processor follows once every AP started)
    enable_x2apic();
    // Local APIC on, spurious interrupts to vector 0xFF
    lapic_write(LAPIC_SVR, 0x1FF);
    // The legacy PIC's interrupts are the boot processor's alone: they reach every CPU
    // whose LINT0 takes external interrupts (and only one gets the vector, the others a
    // spurious IRQ 7 or 15), so LINT0 and LINT1 are masked here
    lapic_write(LAPIC_LINT0, 1 << 16);
    lapic_write(LAPIC_LINT1, 1 << 16);
    // Its tick
    start_lapic_timer();
    // It runs tasks: the code running here becomes its idle task
    bkl_enter();
    crate::task::SCHEDULER.lock().add_cpu(cpu);
    ONLINE.fetch_add(1, Ordering::AcqRel);
    crate::kprintln!("[smp] CPU {} online (APIC id {})", cpu, apic_id());
    bkl_exit();
    x86_64::instructions::interrupts::enable();
    crate::task::scheduler::idle_task_entry();
    loop {
        x86_64::instructions::hlt();
    }
}

// wave16 GR begin: the trial boot's test hang (`testhang=S`, `arch::trial`)
/// Set before every other CPU gets the NMI that stops it ([`hang_all`]).
pub static HANG_ALL: AtomicBool = AtomicBool::new(false);

/// Stops every CPU with interrupts off for good: the others through an NMI (their handler
/// sees [`HANG_ALL`] and halts with interrupts off), then this one. Only NMIs and resets
/// end it: the hardware watchdog's test.
pub fn hang_all() -> ! {
    x86_64::instructions::interrupts::disable();
    HANG_ALL.store(true, Ordering::SeqCst);
    if online() > 1 {
        // All CPUs but this one (shorthand 11), delivery mode NMI (100)
        write_icr(0, (3 << 18) | (4 << 8));
    }
    loop {
        x86_64::instructions::hlt();
    }
}
// wave16 GR end

// wave16 GP begin (review 1)
/// How many CPUs the [`HANG_ALL`] NMI has stopped (the NMI handler counts itself in).
pub static HANG_HALTED: AtomicUsize = AtomicUsize::new(0);

/// Before a restart: every other CPU stops for good with interrupts off (the [`HANG_ALL`]
/// NMI), so this one alone touches the PCI configuration ports (0xCF8/0xCFC, which have no
/// lock) and the controllers. Waits at most about 100 ms for them; returns how many stopped
/// and how many were asked. A stopped CPU may hold a lock for ever: after this only
/// lock-free output (`console::SerialOnly`).
pub fn stop_others() -> (usize, usize) {
    let others = online().saturating_sub(1);
    if others == 0 {
        return (0, 0);
    }
    // (review 2: first, so that an NMI of this CPU's own does not stop it too)
    RESTART_CPU.store(super::percpu::cpu(), Ordering::SeqCst);
    HANG_ALL.store(true, Ordering::SeqCst);
    // All CPUs but this one (shorthand 11), delivery mode NMI (100)
    write_icr(0, (3 << 18) | (4 << 8));
    // At most 100 ms by the clock (review 2: in a VM every port read may exit to the host);
    // port reads bound it only while the clock stands still
    let now = || super::pit::now_ns_bounded().unwrap_or(0);
    let mut wait = super::acpi_s5::SpinWait::new(now(), 100);
    let mut last = 0;
    while HANG_HALTED.load(Ordering::SeqCst) < others {
        let t = now();
        if !wait.more(t) {
            break;
        }
        if t == last {
            // SAFETY: port 0x80 (POST codes) is the usual I/O delay (about a microsecond)
            unsafe {
                let _ = x86_64::instructions::port::Port::<u8>::new(0x80).read();
            }
        } else {
            core::hint::spin_loop();
        }
        last = t;
    }
    (HANG_HALTED.load(Ordering::SeqCst), others)
}

/// The CPU restarting the machine ([`stop_others`]), which an NMI does not stop.
pub static RESTART_CPU: AtomicUsize = AtomicUsize::new(usize::MAX);
// wave16 GP end

// w26-p begin: suspend to RAM (`arch::sleep`, docs/sleep-power.md). The other CPUs park in
// their idle loops (interrupts off, `hlt`) before the sleep; the boot processor wakes up in
// the start-up code above (the firmware jumps to it in real mode: the FACS waking vector),
// then starts them again with INIT and STARTUP, each on its own idle stack, into its idle
// loop as at boot (their idle tasks held nothing when they parked).

/// Each application processor's idle stack top (its start-up stack), by CPU index.
static AP_STACK_TOP: [AtomicU64; MAX_CPUS] = [const { AtomicU64::new(0) }; MAX_CPUS];
/// The other CPUs are asked to park (their idle loops see it; the scheduler gives them no
/// other task meanwhile).
pub static PARK: AtomicBool = AtomicBool::new(false);
/// CPUs parked (a bit per CPU index).
static PARKED: AtomicU64 = AtomicU64::new(0);
/// CPUs started again after a sleep, this round.
static RESUMED: AtomicU64 = AtomicU64::new(0);
/// The boot processor's MTRRs (the APs get the same after a wake): (MSR, value), count.
static MTRRS: Mutex<Vec<(u32, u64)>> = Mutex::new(Vec::new());

/// Whether the other CPUs are asked to park.
#[inline]
pub fn park_requested() -> bool {
    PARK.load(Ordering::Relaxed)
}

/// The CPUs parked now (a bit per CPU index).
pub fn parked_mask() -> u64 {
    PARKED.load(Ordering::SeqCst)
}

/// The mask of the application processors that are online (the CPUs `1..online()`).
pub fn others_mask() -> u64 {
    let n = online().min(MAX_CPUS);
    if n <= 1 {
        0
    } else {
        ((1u64 << n) - 1) & !1
    }
}

/// An application processor's idle loop, asked to park ([`PARK`]): stops serving TLB
/// requests, flushes its caches and halts with interrupts off. Never returns: INIT starts it
/// again ([`resume_aps`]). Holds no lock (the idle loop left the kernel lock).
pub fn park_this_cpu() -> ! {
    x86_64::instructions::interrupts::disable();
    let me = super::percpu::cpu();
    serve_tlb();
    LIVE[me].store(false, Ordering::SeqCst);
    serve_tlb();
    // Its tick stops (masked); nothing else reaches a CPU with interrupts off but NMIs
    lapic_write(LAPIC_LVT_TIMER, 1 << 16);
    PARKED.fetch_or(1 << me, Ordering::SeqCst);
    wbinvd();
    loop {
        x86_64::instructions::hlt();
    }
}

/// Writes back and invalidates the caches (before the power goes, or before a CPU parks).
#[cfg(target_os = "uefi")]
pub fn wbinvd() {
    unsafe { core::arch::asm!("wbinvd", options(nostack, preserves_flags)) };
}

/// Host build: nothing.
#[cfg(not(target_os = "uefi"))]
pub fn wbinvd() {}

/// Asks the other CPUs to park and waits up to `ms` milliseconds (the caller may sleep:
/// `wait` is its sleep, e.g. `task::sleep_ms`). Returns the mask of the CPUs that did not
/// park in time (0: all did).
pub fn park_others(ms: u64, wait: impl Fn(u64)) -> u64 {
    let want = others_mask();
    if want == 0 {
        return 0;
    }
    PARK.store(true, Ordering::SeqCst);
    let end = crate::arch::pit::now_ns() + ms * 1_000_000;
    loop {
        let parked = PARKED.load(Ordering::SeqCst) & want;
        if parked == want {
            return 0;
        }
        if crate::arch::pit::now_ns() >= end {
            return want & !parked;
        }
        // Each one leaves the task it runs at its next tick and finds the request in its idle
        // loop; a halted one is woken by the kick
        for c in 1..MAX_CPUS {
            if want & (1 << c) != 0 && parked & (1 << c) == 0 {
                kick_cpu(c);
            }
        }
        wait(2);
    }
}

/// The trampoline's physical address (0: none was reserved).
pub fn trampoline() -> u64 {
    TRAMPOLINE.load(Ordering::Relaxed)
}

/// Prepares the start-up code for the boot processor's wake from S3: the code, a copy of
/// the kernel's top-level page table below 4 GiB, and the long mode entry `entry` on stack
/// `stack_top`. Returns the code's physical address (the waking vector), or None.
pub fn prepare_wake(entry: u64, stack_top: u64) -> Option<u64> {
    let tramp = TRAMPOLINE.load(Ordering::Relaxed);
    let cr3 = crate::memory::paging::KERNEL_PML4.load(Ordering::SeqCst);
    if tramp == 0 || cr3 == 0 {
        return None;
    }
    unsafe {
        let len = off(&ap_tramp_end) as usize;
        core::ptr::copy_nonoverlapping(&ap_tramp_start as *const u8, tramp as *mut u8, len);
        core::ptr::copy_nonoverlapping(cr3 as *const u8, (tramp + 4096) as *mut u8, 4096);
        let put = |sym: &u8, v: u64| core::ptr::write_volatile((tramp + off(sym)) as *mut u64, v);
        put(&ap_cr3_low, tramp + 4096);
        put(&ap_cr3_real, cr3);
        put(&ap_entry, entry);
        put(&ap_stack, stack_top);
        put(&ap_cpu, 0);
    }
    Some(tramp)
}

/// The boot processor's local APIC registers kept over a sleep: SVR, LINT0, LINT1, the error
/// vector, the task priority.
pub fn lapic_save() -> [u32; 5] {
    [lapic_read(LAPIC_SVR), lapic_read(LAPIC_LINT0), lapic_read(LAPIC_LINT1), lapic_read(0x370), lapic_read(0x80)]
}

/// After the wake, on the boot processor with interrupts off: every local APIC is in xAPIC
/// mode again (as after a reset), and the boot processor's registers come back from `r`
/// ([`lapic_save`]).
pub fn after_wake_bsp(r: [u32; 5]) {
    X2APIC_CPUS.store(0, Ordering::SeqCst);
    // (the reset value of TPR is 0; SVR first: an LVT write is ignored while the APIC is
    // software-disabled)
    lapic_write(LAPIC_SVR, r[0]);
    lapic_write(0x80, r[4]);
    lapic_write(LAPIC_LINT0, r[1]);
    lapic_write(LAPIC_LINT1, r[2]);
    lapic_write(0x370, r[3]);
    lapic_write(LAPIC_ESR, 0);
}

/// The boot processor's MTRRs, saved before the sleep (the firmware restores its own at
/// the wake; the application processors get these from [`ap_resume_main`]).
pub fn save_mtrrs() {
    let mut v = Vec::new();
    if mtrr_supported() {
        unsafe {
            let cap = super::syscall::rdmsr(0xFE);
            for i in 0..(cap & 0xFF).min(16) as u32 {
                v.push((0x200 + 2 * i, super::syscall::rdmsr(0x200 + 2 * i)));
                v.push((0x201 + 2 * i, super::syscall::rdmsr(0x201 + 2 * i)));
            }
            if cap & (1 << 8) != 0 {
                for m in [0x250u32, 0x258, 0x259, 0x268, 0x269, 0x26A, 0x26B, 0x26C, 0x26D, 0x26E, 0x26F] {
                    v.push((m, super::syscall::rdmsr(m)));
                }
            }
            v.push((0x2FF, super::syscall::rdmsr(0x2FF)));
        }
    }
    *MTRRS.lock() = v;
}

#[cfg(target_os = "uefi")]
fn mtrr_supported() -> bool {
    core::arch::x86_64::__cpuid(1).edx & (1 << 12) != 0
}

#[cfg(not(target_os = "uefi"))]
fn mtrr_supported() -> bool {
    false
}

/// Gives the calling CPU the saved MTRRs if its own differ (Intel SDM 11.11.8: caches off
/// and flushed, MTRRs off, written, on again). Returns whether it changed them.
pub fn apply_mtrrs() -> bool {
    let v = MTRRS.lock().clone();
    if v.is_empty() || v.iter().all(|&(m, val)| unsafe { super::syscall::rdmsr(m) } == val) {
        return false;
    }
    unsafe {
        let cr0 = x86_64::registers::control::Cr0::read_raw();
        x86_64::registers::control::Cr0::write_raw((cr0 | (1 << 30)) & !(1 << 29));
        wbinvd();
        x86_64::instructions::tlb::flush_all();
        let def = super::syscall::rdmsr(0x2FF);
        super::syscall::wrmsr(0x2FF, def & !(1 << 11));
        for &(m, val) in v.iter().filter(|(m, _)| *m != 0x2FF) {
            super::syscall::wrmsr(m, val);
        }
        if let Some(&(_, d)) = v.iter().find(|(m, _)| *m == 0x2FF) {
            super::syscall::wrmsr(0x2FF, d);
        }
        wbinvd();
        x86_64::instructions::tlb::flush_all();
        x86_64::registers::control::Cr0::write_raw(cr0);
    }
    true
}

/// After the wake (interrupts on, the clock running): starts every parked application
/// processor again on its idle stack ([`ap_resume_main`]), then the boot processor's local
/// APIC goes back to x2APIC mode as at boot. Returns how many came back.
pub fn resume_aps() -> usize {
    let n = restart_parked();
    x86_64::instructions::interrupts::without_interrupts(enable_x2apic);
    n
}

/// Ends a park that did not lead to a sleep (a CPU did not park in time, or the sleep was
/// given up before S3): the CPUs that parked start again (INIT keeps their APIC mode; the
/// IPIs go out in the boot processor's current mode).
pub fn unpark() -> usize {
    restart_parked()
}

/// Starts every parked CPU again with INIT and STARTUP into [`ap_resume_main`], in the
/// boot processor's current APIC mode; waits for them. Clears [`PARK`].
fn restart_parked() -> usize {
    // (first: a CPU started again must not find the request in its idle loop and park again)
    PARK.store(false, Ordering::SeqCst);
    let tramp = TRAMPOLINE.load(Ordering::Relaxed);
    let parked = PARKED.load(Ordering::SeqCst);
    RESUMED.store(0, Ordering::SeqCst);
    let mut started = 0;
    if tramp != 0 && parked != 0 {
        let cr3 = crate::memory::paging::KERNEL_PML4.load(Ordering::SeqCst);
        unsafe {
            let len = off(&ap_tramp_end) as usize;
            core::ptr::copy_nonoverlapping(&ap_tramp_start as *const u8, tramp as *mut u8, len);
            core::ptr::copy_nonoverlapping(cr3 as *const u8, (tramp + 4096) as *mut u8, 4096);
            let put = |sym: &u8, v: u64| core::ptr::write_volatile((tramp + off(sym)) as *mut u64, v);
            put(&ap_cr3_low, tramp + 4096);
            put(&ap_cr3_real, cr3);
            put(&ap_entry, ap_resume_main as *const () as u64);
        }
        // (x2APIC: one ICR write, no delivery status; xAPIC: `send_ipi` as at boot)
        let x2 = x2apic();
        let ipi = |id: u32, icr: u32| {
            if x2 {
                write_icr(id, icr);
            } else {
                send_ipi(id, icr);
            }
        };
        for cpu in 1..MAX_CPUS {
            if parked & (1 << cpu) == 0 {
                continue;
            }
            let (id, top) = (CPU_APIC[cpu].load(Ordering::Relaxed), AP_STACK_TOP[cpu].load(Ordering::Relaxed));
            if id == u32::MAX || top == 0 {
                continue;
            }
            unsafe {
                core::ptr::write_volatile((tramp + off(&ap_stack)) as *mut u64, top);
                core::ptr::write_volatile((tramp + off(&ap_cpu)) as *mut u64, cpu as u64);
            }
            AP_STARTED.store(false, Ordering::SeqCst);
            TSC_SYNC.store(0, Ordering::SeqCst);
            let vector = (tramp >> 12) as u32;
            ipi(id, 0x4500); // INIT
            delay_ns(10_000_000);
            ipi(id, 0x4600 | vector); // STARTUP
            delay_ns(200_000);
            if !AP_STARTED.load(Ordering::SeqCst) {
                ipi(id, 0x4600 | vector);
            }
            let end = crate::arch::pit::now_ns() + 500_000_000;
            while !AP_STARTED.load(Ordering::SeqCst) && crate::arch::pit::now_ns() < end {
                core::hint::spin_loop();
            }
            if AP_STARTED.load(Ordering::SeqCst) {
                // (the AP waits for this: its time stamp counter is set to the boot CPU's)
                TSC_SYNC.store(unsafe { core::arch::x86_64::_rdtsc() } | 1, Ordering::SeqCst);
                started += 1;
            } else {
                crate::kprintln!("[sleep] CPU {} (APIC id {}) did not start again", cpu, id);
            }
        }
        let end = crate::arch::pit::now_ns() + 500_000_000;
        while (RESUMED.load(Ordering::Acquire) as usize) < started && crate::arch::pit::now_ns() < end {
            core::hint::spin_loop();
        }
    }
    RESUMED.load(Ordering::Acquire) as usize
}

/// The boot CPU's time stamp counter for the AP being started again (0: not yet; odd).
static TSC_SYNC: AtomicU64 = AtomicU64::new(0);
/// Each AP's time stamp counter skew (cycles, AP minus boot CPU) found at its last start
/// after a sleep, before it was set right.
pub static TSC_SKEW: [core::sync::atomic::AtomicI64; MAX_CPUS] = [const { core::sync::atomic::AtomicI64::new(0) }; MAX_CPUS];

/// After a wake the boot CPU's time stamp counter starts from 0 but an AP's need not (QEMU
/// under KVM: the AP kept counting from its old value; the clock, anchored on the boot
/// CPU's counter, then read 85 days ahead on it): set it to the boot CPU's (TSC_ADJUST when
/// there, else the counter itself) when they are more than ~1 ms apart.
fn sync_tsc_to_bsp(cpu: usize) {
    let mut spins = 0u64;
    let target = loop {
        let t = TSC_SYNC.load(Ordering::SeqCst);
        if t != 0 || spins > 200_000_000 {
            break t;
        }
        spins += 1;
        core::hint::spin_loop();
    };
    if target == 0 {
        return;
    }
    let mine = unsafe { core::arch::x86_64::_rdtsc() };
    let skew = mine.wrapping_sub(target) as i64;
    TSC_SKEW[cpu].store(skew, Ordering::Relaxed);
    if skew.unsigned_abs() < 3_000_000 {
        return;
    }
    let adjust = core::arch::x86_64::__cpuid_count(7, 0).ebx & (1 << 1) != 0;
    unsafe {
        if adjust {
            let mut m = x86_64::registers::model_specific::Msr::new(0x3B);
            let v = m.read();
            m.write(v.wrapping_sub(skew as u64));
        } else {
            x86_64::registers::model_specific::Msr::new(0x10).write(target);
        }
    }
}

/// An application processor started again after a sleep: as [`ap_main`] without joining
/// the scheduler (it is there: its idle task is its current task), back into its idle loop
/// on its idle stack.
extern "C" fn ap_resume_main(cpu: u64) -> ! {
    AP_STARTED.store(true, Ordering::SeqCst);
    let cpu = cpu as usize;
    sync_tsc_to_bsp(cpu);
    unsafe {
        x86_64::registers::control::Cr4::write_raw(BSP_CR4.load(Ordering::Relaxed));
        crate::arch::idt::enable_xsave(false);
        x86_64::registers::control::Cr0::write_raw(BSP_CR0.load(Ordering::Relaxed));
    }
    apply_mtrrs();
    crate::arch::pat::init_ap();
    crate::arch::gdt::reload_after_sleep(cpu);
    crate::arch::idt::load_on_this_cpu();
    x86_64::instructions::tlb::flush_all();
    LIVE[cpu].store(true, Ordering::Release);
    crate::arch::syscall::init();
    enable_x2apic();
    lapic_write(LAPIC_SVR, 0x1FF);
    lapic_write(LAPIC_LINT0, 1 << 16);
    lapic_write(LAPIC_LINT1, 1 << 16);
    start_lapic_timer();
    PARKED.fetch_and(!(1 << cpu), Ordering::SeqCst);
    RESUMED.fetch_add(1, Ordering::AcqRel);
    x86_64::instructions::interrupts::enable();
    crate::task::scheduler::idle_task_entry();
    loop {
        x86_64::instructions::hlt();
    }
}
// w26-p end
