//! # Sleep: suspend to RAM (ACPI S3) and resume (w26-p)
//!
//! `reboot(2)` with Hydra's command [`CMD_HYDRA_SUSPEND`](crate::compat::linux) (hydra-logind's
//! `Suspend`, KDE's Sleep, `systemctl suspend`) and the shell's `suspend` come here
//! ([`suspend`]). The work runs in a kernel task on the boot processor (the firmware wakes
//! the machine there):
//!
//! 1. the pool is committed;
//! 2. every hardware driver is told to suspend ([`MSG_POWER_SUSPEND`]) in the order of
//!    `acpi_s5::suspend_order` (USB function drivers, network, sound, display, USB, disks);
//!    a refusal or no answer gives the sleep up: the drivers already suspended resume;
//! 3. the other CPUs park in their idle loops (`smp::park_others`);
//! 4. with interrupts off: the PCI configuration of every function is saved and bus
//!    mastering turned off (no DMA can run in S3), the local APIC, PIC, MTRRs, the display's
//!    mode and the CPU state are saved, the FACS waking vector is set to the start-up code
//!    (`smp::prepare_wake`), and the sleep type of `\_S3` goes into PM1 control;
//! 5. the firmware wakes the machine in real mode in the start-up code, which reaches long
//!    mode and [`hydra_s3_wake`]: the CPU state comes back and [`hydra_s3_save`] returns a
//!    second time; then the interrupt controllers, the timer and the clocks (the monotonic
//!    clock does not count the sleep, the wall clock moves on by it), the PCI
//!    configuration, the IOMMU, the display mode and the PS/2 devices come back;
//! 6. the other CPUs start again (`smp::resume_aps`), and the drivers resume in the opposite
//!    order ([`MSG_POWER_RESUME`]); one that cannot is restarted by the supervisor.
//!
//! Design and limits: `docs/sleep-power.md`.

use alloc::string::String;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, AtomicI64, AtomicU64, Ordering};
use spin::Mutex;

use super::acpi_s5::{self, DriverAnswer, SleepOptions};
use crate::ipc::protocol::{MSG_POWER_REPLY, MSG_POWER_RESUME, MSG_POWER_SUSPEND, POWER_PHASE_RESUMING, POWER_PHASE_RUNNING, POWER_PHASE_SUSPENDING};

const EBUSY: i64 = -16;
const EIO: i64 = -5;
const EOPNOTSUPP: i64 = -95;

/// The sleep's phase (`POWER_PHASE_*`), for drivers ([`sys_power`]).
static PHASE: AtomicU64 = AtomicU64::new(POWER_PHASE_RUNNING);
/// w28-f: drivers found waiting for the wake inside a hand-off (logged at most 8 times).
static HANDOFF_WAITS: AtomicU64 = AtomicU64::new(0);
/// Sleeps completed since boot.
static SLEEPS: AtomicU64 = AtomicU64::new(0);
/// A sleep is in progress (one at a time).
static BUSY: AtomicBool = AtomicBool::new(false);
/// The sleep task's id (it runs on the boot processor only: `can_run`).
static SLEEP_TASK: AtomicU64 = AtomicU64::new(u64::MAX);
/// The sleep task has finished; its result.
static DONE: AtomicBool = AtomicBool::new(false);
static RESULT: AtomicI64 = AtomicI64::new(0);
/// This sleep's options.
static OPTIONS: Mutex<Option<SleepOptions>> = Mutex::new(None);

// w30-a begin
/// Whether a suspend is in progress (the AML power button watch keeps away meanwhile).
pub fn busy() -> bool {
    BUSY.load(Ordering::SeqCst)
}
// w30-a end

/// Whether task `id` is the sleep task (the scheduler runs it on the boot processor only).
#[inline]
pub fn is_sleep_task(id: u64) -> bool {
    SLEEP_TASK.load(Ordering::Relaxed) == id
}

/// Whether suspend to RAM is possible here (`/sys/power/state`, logind's `CanSuspend`):
/// None, or why not.
pub fn unsupported() -> Option<&'static str> {
    let Some((f, s3, regs, facs_ok)) = super::power::sleep_acpi() else {
        return Some("no FADT");
    };
    acpi_s5::s3_missing(s3, &f, &regs, facs_ok, super::smp::trampoline() != 0)
}

/// `SYS_POWER(op)` (drivers): the phase now (`phase | sleeps << 8`), or, for
/// `POWER_OP_WAIT`, after waiting while the phase is `POWER_PHASE_SUSPENDING`.
pub fn sys_power(op: u64) -> i64 {
    if op == crate::ipc::protocol::POWER_OP_WAIT {
        // w28-f: a driver that waits here while it serves a hand-off call holds every other
        // task (the sleep task too) until the call's deadline (the NUC, 2026-12-26: e1000
        // asked for its status by net-server inside linux-server's hand-off: to sleep in 11 s)
        if PHASE.load(Ordering::SeqCst) == POWER_PHASE_SUSPENDING {
            let (me, serving) = x86_64::instructions::interrupts::without_interrupts(|| {
                let s = crate::task::SCHEDULER.lock();
                let me = s.current_task_id().0;
                (me, s.in_handoff(me))
            });
            if serving && HANDOFF_WAITS.fetch_add(1, Ordering::Relaxed) < 8 {
                crate::kprintln!(
                    "[sleep] task {} (endpoint {:#x}) waits for the wake inside a hand-off call: every other task waits until the call's deadline",
                    me,
                    crate::task::current_service().unwrap_or(0)
                );
            }
        }
        let end = super::pit::now_ns() + 120_000_000_000;
        while PHASE.load(Ordering::SeqCst) == POWER_PHASE_SUSPENDING && super::pit::now_ns() < end {
            crate::task::sleep_ms(5);
        }
    } else if op != crate::ipc::protocol::POWER_OP_STATE {
        return -22;
    }
    (PHASE.load(Ordering::SeqCst) | SLEEPS.load(Ordering::SeqCst) << 8) as i64
}

/// Suspends the machine to RAM and returns after the wake: 0, or a negative errno (`EBUSY`:
/// a driver refused or a CPU did not park, the sleep was given up and everything runs
/// again; `EOPNOTSUPP`: no S3 here; `EIO`: the pool could not be committed). `options`:
/// the test words of [`SleepOptions`]. The caller sleeps meanwhile (any CPU).
pub fn suspend(options: &[u8]) -> i64 {
    if !crate::task::is_active() {
        return EOPNOTSUPP;
    }
    let opts = SleepOptions::parse(options);
    if opts.probe {
        return if unsupported().is_none() || opts.no_s3 { 0 } else { EOPNOTSUPP };
    }
    // (review 1: never while the machine shuts down or restarts; one sleep at a time)
    if super::power::going_down() {
        crate::kprintln!("[sleep] refused: a shutdown or restart is in progress");
        return EBUSY;
    }
    // w27-a: not while the display check of the last wake runs
    if CHECKING.load(Ordering::SeqCst) {
        crate::kprintln!("[sleep] refused: the display check of the last wake still runs");
        return EBUSY;
    }
    if BUSY.swap(true, Ordering::SeqCst) {
        return EBUSY;
    }
    *OPTIONS.lock() = Some(opts);
    DONE.store(false, Ordering::SeqCst);
    let id = crate::task::spawn("sleep", sleep_task, crate::task::TaskPriority::Realtime);
    SLEEP_TASK.store(id.0, Ordering::SeqCst);
    while !DONE.load(Ordering::SeqCst) {
        crate::task::sleep_ms(20);
    }
    SLEEP_TASK.store(u64::MAX, Ordering::SeqCst);
    BUSY.store(false, Ordering::SeqCst);
    RESULT.load(Ordering::SeqCst)
}

/// The sleep task.
fn sleep_task() {
    // It is pinned to the boot processor (`can_run`); it may have started elsewhere
    while super::percpu::cpu() != 0 {
        crate::task::sleep_ms(1);
    }
    let opts = OPTIONS.lock().take().unwrap_or_default();
    let r = run(&opts);
    RESULT.store(r, Ordering::SeqCst);
    DONE.store(true, Ordering::SeqCst);
    crate::task::exit();
}

/// Milliseconds since `t0` (`pit::now_ns`).
fn ms_since(t0: u64) -> u64 {
    super::pit::now_ns().saturating_sub(t0) / 1_000_000
}

/// The pool's commit before the sleep: in a task of its own, at most `limit_ms`.
/// w30-n: the commit holds the pool (`FS_SLEEP_HOLD`): zfs-server writes nothing to it
/// until [`release_pool`] (after the drivers' resume, or when the sleep is given up). Before,
/// the txgd's commit, an fsync or the dirty-data threshold could write between this commit
/// and the disk driver's suspend, or have a commit wait in the suspended driver over S3.
fn commit_pool(limit_ms: u64, slow_ms: u64) -> bool {
    static COMMITTED: AtomicBool = AtomicBool::new(false);
    static OK: AtomicBool = AtomicBool::new(false);
    static SLOW_MS: AtomicU64 = AtomicU64::new(0);
    fn commit_task() {
        let gen = COMMIT_GEN.load(Ordering::SeqCst);
        let slow = SLOW_MS.load(Ordering::SeqCst);
        if slow > 0 {
            crate::kprintln!("[sleep] test (slowcommit): the pool commit waits {} ms first", slow);
            crate::task::sleep_ms(slow);
        }
        // w30-n review 1: a sleep that gave up waiting for this commit must not be left
        // with a hold nobody releases: no hold once abandoned, and a hold taken just as it
        // was abandoned is released here
        let r = if ABANDONED_GEN.load(Ordering::SeqCst) == gen {
            crate::kprintln!("[sleep] the given-up sleep's pool commit: a plain commit, no hold");
            crate::fs::ZfsClient::sync().is_ok()
        } else {
            match crate::fs::ZfsClient::sleep_hold() {
                Ok(txg) => {
                    if ABANDONED_GEN.load(Ordering::SeqCst) == gen {
                        match crate::fs::ZfsClient::sleep_release() {
                            Ok(t) => crate::kprintln!("[sleep] the given-up sleep's pool hold (TXG #{}) released by its commit (TXG #{})", txg, t),
                            Err(e) => crate::kprintln!("[sleep] the given-up sleep's pool hold (TXG #{}): release failed: {}", txg, e),
                        }
                    } else {
                        crate::kprintln!("[sleep] pool committed (TXG #{}) and held: no pool write until the wake", txg);
                    }
                    true
                }
                // (a zfs-server without the hold, ENOSYS: the plain commit, as before w30-n)
                Err(-38) => crate::fs::ZfsClient::sync().is_ok(),
                Err(_) => false,
            }
        };
        OK.store(r, Ordering::SeqCst);
        COMMITTED.store(true, Ordering::SeqCst);
        COMMIT_RUNNING.store(false, Ordering::SeqCst);
        crate::task::exit();
    }
    // w30-n review 1: an earlier sleep's commit still running (given up, its flush slow):
    // no new sleep until it ends (its hold and this one's would be the same)
    if COMMIT_RUNNING.load(Ordering::SeqCst) {
        crate::kprintln!("[sleep] an earlier sleep's pool commit is still running");
        return false;
    }
    COMMITTED.store(false, Ordering::SeqCst);
    SLOW_MS.store(slow_ms, Ordering::SeqCst);
    COMMIT_GEN.fetch_add(1, Ordering::SeqCst);
    COMMIT_RUNNING.store(true, Ordering::SeqCst);
    POOL_HELD.store(true, Ordering::SeqCst);
    crate::task::spawn("sleep-commit", commit_task, crate::task::TaskPriority::High);
    let t0 = super::pit::now_ns();
    while !COMMITTED.load(Ordering::SeqCst) {
        if ms_since(t0) >= limit_ms {
            // (the task reads this before and after it takes the hold)
            ABANDONED_GEN.store(COMMIT_GEN.load(Ordering::SeqCst), Ordering::SeqCst);
            return false;
        }
        crate::task::sleep_ms(10);
    }
    OK.load(Ordering::SeqCst)
}

/// w30-n review 1: the sleep commits counted ([`commit_pool`]); the one a sleep gave up
/// waiting for; whether a commit task still runs.
static COMMIT_GEN: AtomicU64 = AtomicU64::new(0);
static ABANDONED_GEN: AtomicU64 = AtomicU64::new(0);
static COMMIT_RUNNING: AtomicBool = AtomicBool::new(false);
/// w30-n review 1: the `keephold` test: the next release is skipped (a stuck hold).
static KEEP_HOLD: AtomicBool = AtomicBool::new(false);

/// w30-n: a hold of the pool was asked for this sleep ([`commit_pool`]), not yet released.
static POOL_HELD: AtomicBool = AtomicBool::new(false);

/// w30-n: the end of [`commit_pool`]'s hold (`FS_SLEEP_RELEASE`): zfs-server commits what
/// changed meanwhile. In a task of its own, waited for at most 30 s (the next sleep's hold
/// must not come before it; zfs-server ends a hold by itself after `SLEEP_HOLD_MAX_S`).
fn release_pool() {
    static RELEASED: AtomicBool = AtomicBool::new(false);
    fn release_task() {
        match crate::fs::ZfsClient::sleep_release() {
            Ok(0) => crate::kprintln!("[sleep] pool release: no hold (it had ended)"),
            Ok(txg) => crate::kprintln!("[sleep] pool released (TXG #{})", txg),
            Err(-38) => {}
            Err(e) => crate::kprintln!("[sleep] the pool's release failed: {}", e),
        }
        RELEASED.store(true, Ordering::SeqCst);
        crate::task::exit();
    }
    if !POOL_HELD.swap(false, Ordering::SeqCst) {
        return;
    }
    if KEEP_HOLD.swap(false, Ordering::SeqCst) {
        crate::kprintln!("[sleep] test (keephold): the pool stays held");
        return;
    }
    RELEASED.store(false, Ordering::SeqCst);
    crate::task::spawn("sleep-release", release_task, crate::task::TaskPriority::High);
    let t0 = super::pit::now_ns();
    while !RELEASED.load(Ordering::SeqCst) && ms_since(t0) < 30_000 {
        crate::task::sleep_ms(10);
    }
}

/// The drivers whose resume is a fresh start (their devices keep state on the host side
/// that a reset loses; display-server replays its resources to a new driver).
fn restarts_on_resume(name: &str, slept: bool) -> bool {
    match name {
        // its suspend holds the controller in reset (the codec set-up is the start's)
        "sound_driver" => true,
        // USB: a new enumeration, also without S3 (a controller halted with transfers queued
        // lost keystrokes when it ran on: VM test, `suspend nos3`); the function drivers'
        // devices are new devices then
        "usb_driver" | "usbnet_driver" | "wifi_driver" | "bt_driver" => true,
        // S3 reset the device: the start's set-up is the resume
        "gpu_driver" => slept,
        _ => false,
    }
}

/// Whether driver `name` drives a device that does DMA of its own (the USB function
/// drivers go through the USB driver).
fn drives_dma(name: &str) -> bool {
    !matches!(name, "bt_driver" | "wifi_driver" | "usbnet_driver")
}

/// Milliseconds as timer ticks (the service calls' time limits are in ticks).
fn ticks_of(ms: u64) -> u64 {
    acpi_s5::ms_to_ticks(ms, 1_000_000_000 / super::pit::tick_ns().max(1))
}

/// Tells one driver to suspend (`test`: the test code, `delay`: the `slowsuspend=` test's
/// wait), waiting at most `limit_ms` for its answer (review 2: per driver,
/// `acpi_s5::driver_sleep_limits`). A late answer is dropped by the service layer (an
/// answer belongs to its request: one given up stays abandoned until answered, then goes).
fn suspend_driver(endpoint: u32, test: u64, delay: u64, limit_ms: u64) -> DriverAnswer {
    let msg = crate::ipc::Message::with_args(MSG_POWER_SUSPEND, [test, delay, 0, 0]);
    match crate::ipc::service::call_once_mode(endpoint, msg, ticks_of(limit_ms), crate::ipc::service::CallMode::Queued) {
        Ok(r) if r.label == MSG_POWER_REPLY => {
            if r.args[0] == 0 {
                DriverAnswer::Suspended
            } else {
                DriverAnswer::Refused
            }
        }
        Ok(_) => DriverAnswer::Unknown,
        Err(_) => DriverAnswer::NoAnswer,
    }
}

/// Tells one driver to resume; false if it did not (it is restarted then).
fn resume_driver(endpoint: u32, limit_ms: u64) -> bool {
    let msg = crate::ipc::Message::with_args(MSG_POWER_RESUME, [0; 4]);
    match crate::ipc::service::call_once_mode(endpoint, msg, ticks_of(limit_ms), crate::ipc::service::CallMode::Queued) {
        Ok(r) => r.label == MSG_POWER_REPLY && r.args[0] == 0,
        Err(_) => false,
    }
}

/// Review 2: the resume of driver `name`, which did not answer its suspend in time (the
/// sleep was given up: no S3). Drivers started afresh on every resume are restarted; the
/// others get `MSG_POWER_RESUME` with time for the suspend they may still be doing first,
/// and are restarted if it does not come.
fn resume_late(name: &'static str, ep: u32) {
    let t0 = super::pit::now_ns();
    let ok = if restarts_on_resume(name, false) {
        crate::task::supervisor::restart_after_sleep(name)
    } else if resume_driver(ep, acpi_s5::late_resume_limit(name)) {
        true
    } else {
        crate::kprintln!("[sleep] {} did not resume after its late suspend: restarting it", name);
        crate::task::supervisor::restart_after_sleep(name)
    };
    crate::kprintln!("[sleep] resumed {} (late, {} ms){}", name, ms_since(t0), if ok { "" } else { ": FAILED" });
}

/// Brings the suspended drivers back (`done`, in suspend order; resumed in the opposite
/// one). `slept`: the machine went through S3 (the devices were reset: a driver that did not
/// know the message is restarted too).
fn resume_drivers(done: &[(&'static str, u32, DriverAnswer)], slept: bool) {
    for &(name, ep, ans) in done.iter().rev() {
        let t0 = super::pit::now_ns();
        let ok = match ans {
            DriverAnswer::Suspended if restarts_on_resume(name, slept) => {
                crate::kprintln!("[sleep] {}: starting it afresh", name);
                crate::task::supervisor::restart_after_sleep(name)
            }
            DriverAnswer::Suspended => {
                if resume_driver(ep, acpi_s5::driver_sleep_limits(name).1) {
                    true
                } else {
                    crate::kprintln!("[sleep] {} did not resume: restarting it", name);
                    crate::task::supervisor::restart_after_sleep(name)
                }
            }
            DriverAnswer::Unknown if slept => {
                crate::kprintln!("[sleep] {} knows no resume: restarting it", name);
                crate::task::supervisor::restart_after_sleep(name)
            }
            _ => true,
        };
        crate::kprintln!("[sleep] resumed {} ({} ms){}", name, ms_since(t0), if ok { "" } else { ": FAILED" });
    }
}

/// The whole sleep (the sleep task).
fn run(opts: &SleepOptions) -> i64 {
    let t0 = super::pit::now_ns();
    let acpi = super::power::sleep_acpi();
    let why = unsupported();
    if let (Some(why), false) = (why, opts.no_s3) {
        crate::kprintln!("[sleep] suspend to RAM is not available: {}", why);
        return EOPNOTSUPP;
    }
    crate::kprintln!(
        "[sleep] suspending to RAM{}{}{}{}{}{}",
        if opts.no_s3 { " (test: everything but S3)" } else { "" },
        opts.fail.as_deref().map_or(String::new(), |f| alloc::format!(" (test: {} refuses)", f)),
        opts.flush_fail.as_deref().map_or(String::new(), |f| alloc::format!(" (test: {}'s flush fails)", f)),
        opts.rtc_wake.map_or(String::new(), |s| alloc::format!(" (test: the RTC alarm wakes it after {} s)", s)),
        opts.display_check.map_or(String::new(), |s| alloc::format!(" (display check after the wake: {} s, then a re-init, then a restart)", s)),
        match opts.display_fail {
            acpi_s5::DisplayFail::No => "",
            acpi_s5::DisplayFail::Once => " (test: the first display check fails)",
            acpi_s5::DisplayFail::Always => " (test: every display check fails: the machine restarts)",
        }
    );
    crate::task::supervisor::SLEEP_HOLD.store(true, Ordering::SeqCst);
    // 1. The pool
    KEEP_HOLD.store(opts.keep_hold, Ordering::SeqCst);
    if !commit_pool(30_000, opts.slow_commit.unwrap_or(0)) {
        crate::kprintln!("[sleep] the pool commit failed or did not finish: not sleeping");
        release_pool(); // w30-n
        crate::task::supervisor::SLEEP_HOLD.store(false, Ordering::SeqCst);
        return EIO;
    }
    let t_commit = ms_since(t0);
    // w27-a: the log so far onto the EFI partition (through the disk driver, before it is
    // suspended): a machine that does not come back still leaves the lines up to here
    if !opts.no_s3 {
        crate::arch::bootlog::write_now();
    }
    // 2. The drivers
    PHASE.store(POWER_PHASE_SUSPENDING, Ordering::SeqCst);
    let drivers = crate::task::supervisor::sleep_drivers();
    let names: Vec<&str> = drivers.iter().map(|d| d.0).collect();
    // w27-a review 1: the display driver was there (its absence after the wake is a failure)
    let had_display = names.iter().any(|n| *n == DISPLAY_DRIVER);
    let mut done: Vec<(&'static str, u32, DriverAnswer)> = Vec::new();
    for i in acpi_s5::suspend_order(&names) {
        let (name, ep, _) = drivers[i];
        let test = acpi_s5::suspend_test_code(opts, name);
        let delay = acpi_s5::suspend_test_delay(opts, name);
        let t1 = super::pit::now_ns();
        let ans = suspend_driver(ep, test, delay, acpi_s5::driver_sleep_limits(name).0);
        crate::kprintln!("[sleep] suspend {}: {:?} ({} ms)", name, ans, ms_since(t1));
        if !acpi_s5::sleep_goes_on(ans, drives_dma(name)) {
            crate::kprintln!("[sleep] ABORTED: {} did not suspend ({:?}); resuming the others", name, ans);
            PHASE.store(POWER_PHASE_RESUMING, Ordering::SeqCst);
            // Review 2: a driver that did not answer in time may have suspended all the
            // same (or still be at it): it gets its resume too (queued behind its suspend;
            // its late suspend answer is dropped), and is restarted if that does not come
            if ans == DriverAnswer::NoAnswer {
                resume_late(name, ep);
            }
            resume_drivers(&done, false);
            return finish(EBUSY);
        }
        done.push((name, ep, ans));
    }
    let t_drivers = ms_since(t0);
    // 3. The other CPUs
    let late = super::smp::park_others(2000, crate::task::sleep_ms);
    if late != 0 {
        crate::kprintln!("[sleep] ABORTED: CPUs {:#x} did not park", late);
        super::smp::unpark();
        PHASE.store(POWER_PHASE_RESUMING, Ordering::SeqCst);
        resume_drivers(&done, false);
        return finish(EBUSY);
    }
    let t_park = ms_since(t0);
    // 4. The platform, interrupts off
    let mut stat = PlatformStat::default();
    let slept = x86_64::instructions::interrupts::without_interrupts(|| platform_sleep(acpi, opts.no_s3, opts.rtc_wake, &mut stat));
    let t_wake = super::pit::now_ns();
    // 5. The other CPUs again
    let cpus = if slept { super::smp::resume_aps() } else { super::smp::unpark() };
    for c in 1..super::smp::MAX_CPUS {
        let skew = super::smp::TSC_SKEW[c].swap(0, Ordering::Relaxed);
        if skew.unsigned_abs() >= 3_000_000 {
            crate::kprintln!("[sleep] CPU {}: its time stamp counter was {} cycles off the boot CPU's after the wake: set right", c, skew);
        }
    }
    // (counted before the phase changes: a driver woken by it sees whether S3 reset it)
    if slept {
        SLEEPS.fetch_add(1, Ordering::SeqCst);
        // The wall clock and CLOCK_BOOTTIME moved on: timers on them work their deadlines
        // out again (absolute wall-clock timers, timerfds, sleeps); review 2: at once, not
        // after the drivers' resume (seconds)
        crate::compat::linux::ptimer::clock_was_set();
    }
    PHASE.store(POWER_PHASE_RESUMING, Ordering::SeqCst);
    // 6. The drivers again
    resume_drivers(&done, slept);
    // 7. The desktop's picture again (the display's memory may be blank after S3, and was
    // blanked before it; review 2: also when S3 failed after the blanking)
    let blanked = slept || stat.blanked;
    let repaint = !opts.unlocked || !slept;
    if blanked && crate::ipc::screen::redraw_after_sleep(repaint) {
        crate::kprintln!("[sleep] the desktop draws its picture again");
    } else if blanked && !repaint {
        crate::kprintln!("[sleep] the screen locker had not locked: the screen stays black until the session draws (at most 5 s)");
        crate::ipc::screen::redraw_later();
    }
    crate::kprintln!(
        "[sleep] {} {}: to sleep {} ms (pool commit {} ms, drivers {} ms, CPUs parked {} ms, platform {} ms); firmware's wake {} ms, back in {} ms (platform {} ms, {} CPU(s) started); asleep {} s{}",
        if slept { "RESUMED" } else { "BACK (no S3)" },
        SLEEPS.load(Ordering::SeqCst),
        t_park + stat.save_ms,
        t_commit,
        t_drivers - t_commit,
        t_park - t_drivers,
        stat.save_ms,
        stat.firmware_ms,
        ms_since(t_wake) + stat.restore_ms,
        stat.restore_ms,
        cpus,
        stat.asleep_s,
        if stat.problems.is_empty() { String::new() } else { alloc::format!("; problems: {}", stat.problems) }
    );
    let r = finish(if slept || opts.no_s3 { 0 } else { EIO });
    // w27-a: the log onto the EFI partition again, and the display check (`displaycheck=S`)
    if slept {
        display_check_start(opts.display_check.unwrap_or(0), opts.display_fail, had_display);
    }
    r
}

// w27-a begin: the display check after the wake and its safety net
/// The check's time limit (s; 0: only the log write), its test word, and whether the
/// display driver was there before the sleep, for the task.
static CHECK: Mutex<Option<(u32, acpi_s5::DisplayFail, bool)>> = Mutex::new(None);
/// The display driver the check asks (its supervisor name).
const DISPLAY_DRIVER: &str = "intel_gpu";
/// A log write the check started is running ([`write_log_bounded`]).
static LOG_WRITING: AtomicBool = AtomicBool::new(false);
/// The display check runs (no new sleep meanwhile).
static CHECKING: AtomicBool = AtomicBool::new(false);

/// Starts the task that writes the log onto the EFI partition and, with a limit, checks
/// that the display came back ([`display_check_task`]).
fn display_check_start(limit_s: u32, fail: acpi_s5::DisplayFail, had_display: bool) {
    *CHECK.lock() = Some((limit_s, fail, had_display));
    CHECKING.store(true, Ordering::SeqCst);
    crate::task::spawn("sleep-display", display_check_task, crate::task::TaskPriority::High);
}

/// Asks the display driver at `ep` (`MSG_POWER_DISPLAY`): `op` 0 its state, 1 a full
/// re-init. `None` if it did not answer in time.
fn display_ask(ep: u32, op: u64) -> Option<i64> {
    let msg = crate::ipc::Message::with_args(crate::ipc::protocol::MSG_POWER_DISPLAY, [op, 0, 0, 0]);
    let limit = if op == 1 { 40_000 } else { 5_000 };
    match crate::ipc::service::call_once_mode(ep, msg, ticks_of(limit), crate::ipc::service::CallMode::Queued) {
        Ok(r) if r.label == MSG_POWER_REPLY => Some(r.args[0] as i64),
        _ => None,
    }
}

/// After a wake: the log onto the EFI partition; then, with `displaycheck=S`, the display
/// driver (intel-gpu) is asked every second whether the picture is out and steady; not
/// within S s: one full re-init of the display; not within S s after it either: the
/// machine restarts (the sleep test's safety net: a failed try never needs the power
/// button). Without a display driver that can answer (VMs) there is nothing to check.
fn display_check_task() {
    use acpi_s5::{DisplayAnswer, DisplayNext};
    let (limit_s, fail, had) = CHECK.lock().take().unwrap_or((0, acpi_s5::DisplayFail::No, false));
    if limit_s == 0 {
        crate::arch::bootlog::write_now();
        CHECKING.store(false, Ordering::SeqCst);
        crate::task::exit();
    }
    // (review 1: the check first, the log write after it: a disk slow after the wake must
    // not hold the check and its restart up)
    let display_ep = || crate::task::supervisor::sleep_drivers().iter().find(|d| d.0 == DISPLAY_DRIVER).map(|d| d.1);
    let mut ep = display_ep();
    let mut told_gone = false;
    let limit_ms = limit_s as u64 * 1000;
    let mut second = false;
    let mut t0 = super::pit::now_ns();
    let start = t0;
    let mut asked = 0u32;
    loop {
        // (looked up again each time: the supervisor may have started the driver afresh)
        if ep.is_none() && had {
            ep = display_ep();
        }
        let status = ep.and_then(|e| display_ask(e, 0));
        let ans = acpi_s5::display_answer_of(ep.is_some(), had, status);
        if ep.is_none() && had && !told_gone {
            crate::kprintln!("[sleep] display check: {} was there before the sleep and is gone now (it ended, or was started afresh and found no pipeline): the display counts as not back", DISPLAY_DRIVER);
            told_gone = true;
        }
        asked += 1;
        let forced = match fail {
            acpi_s5::DisplayFail::No => "",
            acpi_s5::DisplayFail::Once if second => "",
            _ => " (test: displayfail)",
        };
        match acpi_s5::display_next(ans, ms_since(t0), limit_ms, second, fail) {
            DisplayNext::Wait => crate::task::sleep_ms(1000),
            DisplayNext::Done => {
                crate::kprintln!(
                    "[sleep] display check: {} after {} ms ({} questions){}",
                    match ans {
                        DisplayAnswer::Ok => "OK, the picture is out and steady",
                        DisplayAnswer::NoMonitor => "no monitor on the port (switched off or unplugged): nothing to fix",
                        DisplayAnswer::NoSink => "the DisplayPort monitor does not answer (in standby or still waking) for the whole time: counted as no monitor, nothing to fix",
                        _ => "no display driver to ask (the firmware framebuffer): nothing to check",
                    },
                    ms_since(start),
                    asked,
                    if second { ", after the re-init" } else { "" }
                );
                break;
            }
            DisplayNext::ReInit => {
                crate::kprintln!("[sleep] display check: the display did not come back within {} s ({:?}{}): one full re-init", limit_s, ans, forced);
                let r = match ep {
                    Some(ep) => display_ask(ep, 1).map_or(String::from("no answer"), |s| alloc::format!("answer {}", s)),
                    None if had => String::from("the display driver is gone: nothing to re-init"),
                    None => {
                        let _ = crate::ipc::screen::redraw_after_sleep(true);
                        String::from("no display driver: the desktop asked to draw again")
                    }
                };
                crate::kprintln!("[sleep] display check: re-init done ({}); checking again for {} s", r, limit_s);
                second = true;
                t0 = super::pit::now_ns();
            }
            DisplayNext::Restart => {
                crate::kprintln!("[sleep] display check: still no display {} s after the re-init ({:?}{}): RESTARTING the machine", limit_s, ans, forced);
                // (CHECKING stays set: no new sleep may start before the restart; review 2)
                // (at most 10 s for the log: the restart is the point; `at_power` writes
                // again with its own short limit)
                write_log_bounded(10_000);
                super::power::reboot_unattended();
            }
        }
    }
    CHECKING.store(false, Ordering::SeqCst);
    crate::arch::bootlog::write_now();
    crate::task::exit();
}

/// Writes the log onto the EFI partition from a task of its own, waiting at most `ms` for
/// it (a disk call can take up to a minute).
fn write_log_bounded(ms: u64) {
    if LOG_WRITING.swap(true, Ordering::SeqCst) {
        return;
    }
    fn task() {
        crate::arch::bootlog::write_now();
        LOG_WRITING.store(false, Ordering::SeqCst);
        crate::task::exit();
    }
    crate::task::spawn("sleep-log", task, crate::task::TaskPriority::High);
    let mut waited = 0;
    while LOG_WRITING.load(Ordering::SeqCst) && waited < ms {
        crate::task::sleep_ms(50);
        waited += 50;
    }
}
// w27-a end

/// The end of a sleep or of a given-up one: the phase, the watchdog, the heartbeats.
fn finish(r: i64) -> i64 {
    // w30-n: the pool written again (the disks' drivers are back, or were never suspended)
    release_pool();
    PHASE.store(POWER_PHASE_RUNNING, Ordering::SeqCst);
    crate::task::supervisor::after_sleep();
    crate::task::supervisor::SLEEP_HOLD.store(false, Ordering::SeqCst);
    r
}

/// What the platform part measured.
#[derive(Default)]
struct PlatformStat {
    save_ms: u64,
    restore_ms: u64,
    firmware_ms: u64,
    asleep_s: u64,
    problems: String,
    /// The frame buffer was blanked for the sleep (review 2: drawn again also when S3 failed).
    blanked: bool,
    /// w27-a: the RTC alarm woke the machine (RTC_STS).
    woken_by_rtc: bool,
}

// ----------------------------------------------------------------------
// PCI configuration over the sleep
// ----------------------------------------------------------------------

/// One function's configuration space, as it was before the sleep.
struct PciSaved {
    bus: u8,
    dev: u8,
    func: u8,
    header: u8,
    cfg: [u32; 64],
    /// Its MSI-X table's first entries (address, 16 bytes each) when it is below 4 GiB.
    msix: Option<(u64, Vec<[u32; 4]>)>,
    /// MSI-X entries not saved (past the first 32, or the whole table out of reach).
    msix_skipped: usize,
}

impl PciSaved {
    fn u16_at(&self, off: u8) -> u16 {
        (self.cfg[off as usize / 4] >> ((off & 2) * 8)) as u16
    }
}

/// The capability `id`'s offset in a saved configuration space.
fn cap_in(cfg: &[u32; 64], id: u8) -> Option<u8> {
    let byte = |o: u8| (cfg[o as usize / 4] >> ((o & 3) * 8)) as u8;
    if (cfg[1] >> 16) & (1 << 4) == 0 {
        return None; // no capability list
    }
    let mut p = byte(0x34) & !3;
    for _ in 0..48 {
        if p < 0x40 {
            return None;
        }
        if byte(p) == id {
            return Some(p);
        }
        p = byte(p + 1) & !3;
    }
    None
}

/// Every PCI function's configuration space (all buses, as the restart's sweep).
fn pci_save() -> Vec<PciSaved> {
    use super::pci::{pci_read_u16, pci_read_u32, pci_read_u8};
    let mut out = Vec::new();
    for bus in 0..=255u8 {
        for dev in 0..32u8 {
            if matches!(pci_read_u16(bus, dev, 0, 0), 0xFFFF | 0x0000) {
                continue;
            }
            let functions = if pci_read_u8(bus, dev, 0, 0x0E) & 0x80 != 0 { 8 } else { 1 };
            for func in 0..functions {
                if matches!(pci_read_u16(bus, dev, func, 0), 0xFFFF | 0x0000) {
                    continue;
                }
                let mut cfg = [0u32; 64];
                for (i, c) in cfg.iter_mut().enumerate() {
                    *c = pci_read_u32(bus, dev, func, (i * 4) as u8);
                }
                let header = (cfg[3] >> 16) as u8;
                let cap = cap_in(&cfg, 0x11);
                let msix = cap.and_then(|c| msix_table_save(&cfg, c));
                let msix_skipped = cap.map_or(0, |c| {
                    let count = ((cfg[c as usize / 4] >> 16) & 0x7FF) as usize + 1;
                    count - msix.as_ref().map_or(0, |m| m.1.len())
                });
                out.push(PciSaved { bus, dev, func, header, cfg, msix, msix_skipped });
            }
        }
    }
    out
}

/// The MSI-X table of a function (capability at `c`): its address when it is in a memory
/// BAR below 4 GiB, and its first entries (at most 32).
fn msix_table_save(cfg: &[u32; 64], c: u8) -> Option<(u64, Vec<[u32; 4]>)> {
    let ctrl = (cfg[c as usize / 4] >> 16) as u16;
    let count = (ctrl & 0x7FF) as usize + 1;
    let table = cfg[c as usize / 4 + 1];
    let bir = (table & 7) as usize;
    // (review 2: the limits are `acpi_s5::msix_kept`'s, host-tested: an I/O BAR, none, or
    // one above 4 GiB keeps nothing; at most 32 entries)
    let base = (bir <= 5 && cfg[4 + bir] & 1 == 0).then(|| {
        let bar = cfg[4 + bir];
        let mut base = (bar & !0xF) as u64;
        if (bar >> 1) & 3 == 2 && bir < 5 {
            base |= (cfg[5 + bir] as u64) << 32;
        }
        base
    });
    let (entries, _, out_of_reach) = acpi_s5::msix_kept(count, base);
    if out_of_reach {
        return None;
    }
    let base = base.unwrap_or(0);
    let addr = base + (table & !7) as u64;
    let mut v = Vec::with_capacity(entries);
    for i in 0..entries {
        let p = (addr + 16 * i as u64) as *const u32;
        // SAFETY: the BAR is mapped by the firmware's identity map (the kernel's tables are
        // loaded: a kernel task); MMIO dword reads
        unsafe { v.push([p.read_volatile(), p.add(1).read_volatile(), p.add(2).read_volatile(), p.add(3).read_volatile()]) };
    }
    Some((addr, v))
}

/// Bus mastering off on every function but bridges (nothing writes memory in S3, nor
/// while the platform part runs). Returns how many were stopped.
fn pci_quiesce(saved: &[PciSaved]) -> usize {
    let mut n = 0;
    for f in saved {
        if let Some(v) = acpi_s5::sleep_command(f.header, f.cfg[1] as u16) {
            super::pci::pci_write_u16(f.bus, f.dev, f.func, 0x04, v);
            n += 1;
        }
    }
    n
}

/// Writes the saved configuration back (bridges first, by bus, then the other functions):
/// power state D0, the header (BARs, windows, bus numbers), PCI Express control, MSI and
/// MSI-X, the command register last. Returns how many functions had lost their
/// configuration (a BAR or the command register differed).
fn pci_restore(saved: &[PciSaved], iommu_ok: bool) -> usize {
    use super::pci::{pci_read_u16, pci_read_u32, pci_write_u16, pci_write_u32};
    let mut order: Vec<&PciSaved> = saved.iter().collect();
    order.sort_by_key(|f| (f.header & 0x7F != 1, f.bus, f.dev, f.func));
    let mut lost = 0;
    for f in order {
        let (b, d, fu) = (f.bus, f.dev, f.func);
        if matches!(pci_read_u16(b, d, fu, 0), 0xFFFF | 0x0000) {
            continue; // gone (a hot-plugged card pulled meanwhile)
        }
        if pci_read_u32(b, d, fu, 0x04) as u16 != f.cfg[1] as u16 || pci_read_u32(b, d, fu, 0x10) != f.cfg[4] {
            lost += 1;
        }
        // D0 first: a function in D3 ignores its BAR writes
        if let Some(pm) = cap_in(&f.cfg, 0x01) {
            let pmcsr = pci_read_u16(b, d, fu, pm + 4);
            if pmcsr & 3 != 0 {
                pci_write_u16(b, d, fu, pm + 4, pmcsr & !3);
                delay_ms(10);
            }
        }
        for &off in acpi_s5::PCI_RESTORE_DWORDS.iter() {
            let v = f.cfg[off as usize / 4];
            if pci_read_u32(b, d, fu, off) != v {
                pci_write_u32(b, d, fu, off, v);
            }
        }
        // Cache line size and latency timer (not the BIST byte: writing it may start a test)
        pci_write_u16(b, d, fu, 0x0C, f.u16_at(0x0C));
        if let Some(pe) = cap_in(&f.cfg, 0x10) {
            for off in [0x08u8, 0x10, 0x18, 0x1C, 0x28, 0x30] {
                if pe as usize + off as usize + 2 <= 256 {
                    pci_write_u16(b, d, fu, pe + off, f.u16_at(pe + off));
                }
            }
        }
        if let Some(m) = cap_in(&f.cfg, 0x05) {
            let ctrl = f.u16_at(m + 2);
            let is64 = ctrl & (1 << 7) != 0;
            pci_write_u32(b, d, fu, m + 4, f.cfg[(m as usize + 4) / 4]);
            if is64 {
                pci_write_u32(b, d, fu, m + 8, f.cfg[(m as usize + 8) / 4]);
                pci_write_u16(b, d, fu, m + 12, f.u16_at(m + 12));
            } else {
                pci_write_u16(b, d, fu, m + 8, f.u16_at(m + 8));
            }
            if ctrl & (1 << 8) != 0 {
                let mask_at = if is64 { m + 16 } else { m + 12 };
                pci_write_u32(b, d, fu, mask_at, f.cfg[mask_at as usize / 4]);
            }
            pci_write_u16(b, d, fu, m + 2, ctrl);
        }
        // The command register (memory decoding on) before the MSI-X table is written;
        // bus mastering only with the IOMMU back (review 1)
        pci_write_u16(b, d, fu, 0x04, acpi_s5::restore_command(f.header, f.cfg[1] as u16, iommu_ok));
        if let Some(x) = cap_in(&f.cfg, 0x11) {
            let ctrl = f.u16_at(x + 2);
            // Function mask on while the entries are written, then the saved control
            pci_write_u16(b, d, fu, x + 2, ctrl | (1 << 14));
            if let Some((addr, entries)) = &f.msix {
                for (i, e) in entries.iter().enumerate() {
                    let p = (*addr + 16 * i as u64) as *mut u32;
                    // SAFETY: as in `msix_table_save`
                    unsafe {
                        p.write_volatile(e[0]);
                        p.add(1).write_volatile(e[1]);
                        p.add(2).write_volatile(e[2]);
                        p.add(3).write_volatile(e[3]);
                    }
                }
            }
            pci_write_u16(b, d, fu, x + 2, ctrl);
        }
    }
    lost
}

/// Busy-waits `ms` milliseconds (interrupts off: the time stamp counter).
fn delay_ms(ms: u64) {
    let end = super::pit::now_ns() + ms * 1_000_000;
    while super::pit::now_ns() < end {
        core::hint::spin_loop();
    }
}

// ----------------------------------------------------------------------
// QEMU's standard VGA (Bochs display interface): its mode is lost in S3
// ----------------------------------------------------------------------

/// The Bochs display registers XRES, YRES, BPP, ENABLE, BANK, VIRT_WIDTH, VIRT_HEIGHT,
/// X_OFFSET, Y_OFFSET, when the display is QEMU's standard VGA (1234:1111).
fn bochs_save() -> Option<[u16; 9]> {
    let d = super::pci::find_class(0x03, 0x00)?;
    if d.vendor_id != 0x1234 || d.device_id != 0x1111 {
        return None;
    }
    let mut r = [0u16; 9];
    for (i, v) in r.iter_mut().enumerate() {
        *v = dispi_read(1 + i as u16);
    }
    Some(r)
}

/// Sets the saved mode again (the picture in video memory stays: NOCLEARMEM).
fn bochs_restore(r: &[u16; 9]) {
    dispi_write(4, 0);
    dispi_write(1, r[0]);
    dispi_write(2, r[1]);
    dispi_write(3, r[2]);
    dispi_write(4, r[3] | 0x80);
    dispi_write(5, r[4]);
    dispi_write(6, r[5]);
    dispi_write(7, r[6]);
    dispi_write(8, r[7]);
    dispi_write(9, r[8]);
}

fn dispi_read(idx: u16) -> u16 {
    unsafe {
        x86_64::instructions::port::Port::<u16>::new(0x1CE).write(idx);
        x86_64::instructions::port::Port::<u16>::new(0x1CF).read()
    }
}

fn dispi_write(idx: u16, v: u16) {
    unsafe {
        x86_64::instructions::port::Port::<u16>::new(0x1CE).write(idx);
        x86_64::instructions::port::Port::<u16>::new(0x1CF).write(v);
    }
}

// ----------------------------------------------------------------------
// The CPU state and the S3 entry
// ----------------------------------------------------------------------

/// The boot processor's state over the sleep. The first nine fields are read by the
/// assembly below at fixed offsets.
#[repr(C)]
struct Ctx {
    rsp: u64,
    rbx: u64,
    rbp: u64,
    r12: u64,
    r13: u64,
    r14: u64,
    r15: u64,
    rflags: u64,
    /// Offset 64: the GS base, set first at the wake (Rust code reads the CPU index there).
    gs_base: u64,
    fs_base: u64,
    kgs_base: u64,
    cr0: u64,
    cr3: u64,
    cr4: u64,
    efer: u64,
    pat: u64,
    xcr0: u64,
    star: u64,
    lstar: u64,
    cstar: u64,
    sfmask: u64,
    /// IA32_TSC_AUX, when RDTSCP is there (`has_tsc_aux` != 0).
    tsc_aux: u64,
    has_tsc_aux: u64,
    /// The time stamp counter when the wake reached long mode (the firmware's time).
    tsc_at_wake: u64,
}

#[no_mangle]
static mut HYDRA_S3_CTX: Ctx = Ctx {
    rsp: 0,
    rbx: 0,
    rbp: 0,
    r12: 0,
    r13: 0,
    r14: 0,
    r15: 0,
    rflags: 0,
    gs_base: 0,
    fs_base: 0,
    kgs_base: 0,
    cr0: 0,
    cr3: 0,
    cr4: 0,
    efer: 0,
    pat: 0,
    xcr0: 0,
    star: 0,
    lstar: 0,
    cstar: 0,
    sfmask: 0,
    tsc_aux: 0,
    has_tsc_aux: 0,
    tsc_at_wake: 0,
};

/// The stack the wake starts on (until the saved stack is back).
#[repr(C, align(16))]
struct WakeStack([u8; 16384]);
static mut WAKE_STACK: WakeStack = WakeStack([0; 16384]);

core::arch::global_asm!(
    ".globl hydra_s3_save",
    ".globl hydra_s3_wake",
    // hydra_s3_save(ctx: rdi, enter: rsi, arg: rdx) -> rax (System V): the callee-saved
    // registers and the stack into ctx, then enter(arg). Returns 0 if enter returned (no
    // sleep), 1 when the machine woke (from hydra_s3_wake)
    "hydra_s3_save:",
    "mov [rdi], rsp",
    "mov [rdi + 8], rbx",
    "mov [rdi + 16], rbp",
    "mov [rdi + 24], r12",
    "mov [rdi + 32], r13",
    "mov [rdi + 40], r14",
    "mov [rdi + 48], r15",
    "pushfq",
    "pop rax",
    "mov [rdi + 56], rax",
    "mov rdi, rdx",
    "call rsi",
    "xor eax, eax",
    "ret",
    // The wake, from the start-up code in long mode on WAKE_STACK, the kernel's tables
    // loaded: the GS base first, then the rest in Rust, then back into hydra_s3_save's frame
    "hydra_s3_wake:",
    "cli",
    // (the direction flag clear before any Rust code, whatever the waking path left)
    "cld",
    "lea rdi, [rip + {ctx}]",
    "mov eax, [rdi + 64]",
    "mov edx, [rdi + 68]",
    "mov ecx, 0xC0000101",
    "wrmsr",
    "and rsp, -16",
    "call {restore}",
    "lea rdi, [rip + {ctx}]",
    "mov rsp, [rdi]",
    "mov rbx, [rdi + 8]",
    "mov rbp, [rdi + 16]",
    "mov r12, [rdi + 24]",
    "mov r13, [rdi + 32]",
    "mov r14, [rdi + 40]",
    "mov r15, [rdi + 48]",
    "push qword ptr [rdi + 56]",
    "popfq",
    "mov eax, 1",
    "ret",
    ctx = sym HYDRA_S3_CTX,
    restore = sym s3_restore,
);

extern "sysv64" {
    fn hydra_s3_save(ctx: *mut Ctx, enter: extern "sysv64" fn(u64), arg: u64) -> u64;
    fn hydra_s3_wake();
}

const IA32_EFER: u32 = 0xC000_0080;
const IA32_STAR: u32 = 0xC000_0081;
const IA32_LSTAR: u32 = 0xC000_0082;
const IA32_CSTAR: u32 = 0xC000_0083;
const IA32_FMASK: u32 = 0xC000_0084;
const IA32_FS_BASE: u32 = 0xC000_0100;
const IA32_GS_BASE: u32 = 0xC000_0101;
const IA32_KERNEL_GS_BASE: u32 = 0xC000_0102;
const IA32_TSC_AUX: u32 = 0xC000_0103;
const IA32_PAT: u32 = 0x277;

fn rdtscp_supported() -> bool {
    core::arch::x86_64::__cpuid(0x8000_0001).edx & (1 << 27) != 0
}

/// Saves the control registers and MSRs the wake restores ([`s3_restore`]).
unsafe fn save_cpu(c: &mut Ctx) {
    use super::syscall::rdmsr;
    c.cr0 = x86_64::registers::control::Cr0::read_raw();
    let cr3: u64;
    core::arch::asm!("mov {}, cr3", out(reg) cr3, options(nomem, nostack, preserves_flags));
    c.cr3 = cr3;
    c.cr4 = x86_64::registers::control::Cr4::read_raw();
    c.efer = rdmsr(IA32_EFER);
    c.pat = rdmsr(IA32_PAT);
    c.fs_base = rdmsr(IA32_FS_BASE);
    c.gs_base = rdmsr(IA32_GS_BASE);
    c.kgs_base = rdmsr(IA32_KERNEL_GS_BASE);
    c.star = rdmsr(IA32_STAR);
    c.lstar = rdmsr(IA32_LSTAR);
    c.cstar = rdmsr(IA32_CSTAR);
    c.sfmask = rdmsr(IA32_FMASK);
    c.has_tsc_aux = rdtscp_supported() as u64;
    c.tsc_aux = if c.has_tsc_aux != 0 { rdmsr(IA32_TSC_AUX) } else { 0 };
    c.xcr0 = if c.cr4 & (1 << 18) != 0 {
        let (lo, hi): (u32, u32);
        core::arch::asm!("xgetbv", in("ecx") 0, out("eax") lo, out("edx") hi, options(nomem, nostack, preserves_flags));
        (hi as u64) << 32 | lo as u64
    } else {
        0
    };
}

/// The wake's Rust part (System V; from [`hydra_s3_wake`], on the wake stack, the GS base
/// set): EFER, PAT, CR4, XCR0, CR0, the GDT, TR and segments, the IDT, the MSRs, CR3.
extern "sysv64" fn s3_restore() {
    unsafe {
        let c = &mut *core::ptr::addr_of_mut!(HYDRA_S3_CTX);
        c.tsc_at_wake = core::arch::x86_64::_rdtsc();
        use super::syscall::{rdmsr, wrmsr};
        // (LMA is the processor's: kept as it is)
        let now = rdmsr(IA32_EFER);
        wrmsr(IA32_EFER, (c.efer & !(1 << 10)) | (now & (1 << 10)));
        wrmsr(IA32_PAT, c.pat);
        // CR4: PCIDE needs CR3's low 12 bits clear (the start-up code loaded the kernel's
        // tables without an ID)
        x86_64::registers::control::Cr4::write_raw(c.cr4);
        if c.cr4 & (1 << 18) != 0 {
            core::arch::asm!("xsetbv", in("ecx") 0, in("eax") c.xcr0 as u32, in("edx") (c.xcr0 >> 32) as u32, options(nomem, nostack, preserves_flags));
        }
        x86_64::registers::control::Cr0::write_raw(c.cr0);
        super::gdt::reload_after_sleep(0);
        super::idt::load_on_this_cpu();
        wrmsr(IA32_FS_BASE, c.fs_base);
        wrmsr(IA32_GS_BASE, c.gs_base);
        wrmsr(IA32_KERNEL_GS_BASE, c.kgs_base);
        wrmsr(IA32_STAR, c.star);
        wrmsr(IA32_LSTAR, c.lstar);
        wrmsr(IA32_CSTAR, c.cstar);
        wrmsr(IA32_FMASK, c.sfmask);
        wrmsr(0x174, 0); // SYSENTER_CS: none (as `syscall::init`)
        if c.has_tsc_aux != 0 {
            let aux = c.tsc_aux;
            wrmsr(IA32_TSC_AUX, aux);
        }
        core::arch::asm!("mov cr3, {}", in(reg) c.cr3, options(nostack, preserves_flags));
    }
}

/// The values [`s3_enter`] writes, packed into its argument: PM1a and PM1b control ports
/// and the sleep types.
fn pack(pm1a: u16, pm1b: u16, a: u8, b: u8) -> u64 {
    pm1a as u64 | (pm1b as u64) << 16 | (a as u64) << 32 | (b as u64) << 40
}

/// Enters S3: the caches written back, then SLP_TYP and SLP_EN into PM1b and PM1a control
/// (the sleep type first, then with SLP_EN, as ACPICA). Returns only if the machine did not
/// go to sleep within about 3 seconds.
extern "sysv64" fn s3_enter(arg: u64) {
    use x86_64::instructions::port::Port;
    let (pm1a, pm1b, a, b) = (arg as u16, (arg >> 16) as u16, (arg >> 32) as u8, (arg >> 40) as u8);
    super::smp::wbinvd();
    unsafe {
        let mut ca: Port<u16> = Port::new(pm1a);
        let va = acpi_s5::pm1_sleep_value(ca.read(), a);
        if pm1b != 0 {
            let mut cb: Port<u16> = Port::new(pm1b);
            let vb = acpi_s5::pm1_sleep_value(cb.read(), b);
            cb.write(vb & !(1 << 13));
            ca.write(va & !(1 << 13));
            super::smp::wbinvd();
            cb.write(vb);
            ca.write(va);
        } else {
            ca.write(va & !(1 << 13));
            super::smp::wbinvd();
            ca.write(va);
        }
    }
    // Still here: the firmware did not sleep. Given up after 3 s (review 2: firmware may
    // take that long to power down; interrupts are off: the hardware watchdog is fed
    // meanwhile, its feeder task cannot run)
    let end = super::pit::now_ns() + 3_000_000_000;
    while super::pit::now_ns() < end {
        super::tco::feed();
        delay_ms(50);
    }
}

/// The platform part of the sleep (interrupts off): saves, sleeps (unless `no_s3`),
/// restores. Returns whether the machine went through S3.
fn platform_sleep(acpi: Option<(acpi_s5::Fadt, Option<(u8, u8)>, acpi_s5::SleepRegs, bool)>, no_s3: bool, rtc_wake: Option<u32>, stat: &mut PlatformStat) -> bool {
    use x86_64::instructions::port::Port;
    let t0 = super::pit::now_ns();
    let sci = acpi.as_ref().map_or(u16::MAX, |a| a.2.sci_int);
    // The screen black before S3 (review 1): it wakes showing nothing of the session; the
    // picture comes back when the session draws again (`screen::redraw_after_sleep`)
    if !no_s3 {
        stat.blanked = crate::video::console::blank_for_sleep();
        if !stat.blanked {
            let _ = core::fmt::Write::write_str(&mut crate::arch::raw_serial::RawSerial, "[sleep] the screen was not blanked (the console has it, or its lock was busy)\n");
        }
    }
    let rtc_before = super::rtc::cmos_seconds();
    let pic = unsafe { [Port::<u8>::new(0x21).read(), Port::<u8>::new(0xA1).read(), Port::<u8>::new(0x4D0).read(), Port::<u8>::new(0x4D1).read()] };
    let lapic = super::smp::lapic_save();
    super::smp::save_mtrrs();
    let pci = pci_save();
    let stopped = pci_quiesce(&pci);
    let dispi = bochs_save();
    let mut slept = false;
    let mut by_button = false;
    let mut by_rtc = false; // w27-a
    let mut alarm = None; // w27-a
    let mut problems = String::new();
    if !no_s3 {
        if let Some((f, Some((a, b)), regs, true)) = acpi {
            let ctx = unsafe { &mut *core::ptr::addr_of_mut!(HYDRA_S3_CTX) };
            unsafe { save_cpu(ctx) };
            let stack_top = (core::ptr::addr_of!(WAKE_STACK) as u64 + 16384) & !15;
            match super::smp::prepare_wake(hydra_s3_wake as *const () as u64, stack_top) {
                Some(vector) if super::power::acpi_mode(&f) => {
                    unsafe {
                        // The firmware's waking vector (real mode, CS = vector >> 4); no 64-bit one
                        core::ptr::write_volatile((regs.facs + acpi_s5::FACS_WAKING_VECTOR as u64) as *mut u32, vector as u32);
                        core::ptr::write_volatile((regs.facs + acpi_s5::FACS_X_WAKING_VECTOR as u64) as *mut u64, 0);
                        // Old wake and button events cleared; the power button may wake it
                        if let Some((sts, en)) = acpi_s5::pm1_status_enable(regs.pm1a_evt, regs.pm1_evt_len) {
                            Port::<u16>::new(sts).write(acpi_s5::PM1_STS_CLEAR);
                            let e = Port::<u16>::new(en).read();
                            Port::<u16>::new(en).write(e | acpi_s5::PM1_PWRBTN);
                            // w27-a: the sleep test's alarm (`rtcwake=S`): the battery
                            // clock's alarm and its wake enable (RTC_EN)
                            if let Some(secs) = rtc_wake {
                                alarm = Some(super::rtc::alarm_in(secs));
                                Port::<u16>::new(en).write(e | acpi_s5::PM1_PWRBTN | acpi_s5::PM1_RTC);
                            }
                        }
                        if let Some((sts, _)) = acpi_s5::pm1_status_enable(regs.pm1b_evt, regs.pm1_evt_len) {
                            Port::<u16>::new(sts).write(acpi_s5::PM1_STS_CLEAR);
                        }
                        // General-purpose event status cleared (their enables stay as the
                        // firmware set them: no AML says which ones wake)
                        for (port, n) in acpi_s5::gpe_status_ports(&regs) {
                            for i in 0..n {
                                Port::<u8>::new(port + i).write(0xFF);
                            }
                        }
                    }
                    stat.save_ms = ms_since(t0);
                    let (facs_ver, facs_flags) = unsafe { (core::ptr::read_volatile((regs.facs + 32) as *const u8), core::ptr::read_volatile((regs.facs + 20) as *const u32)) };
                    let skipped: usize = pci.iter().map(|f| f.msix_skipped).sum();
                    let skipped_fns = pci.iter().filter(|f| f.msix_skipped > 0).count();
                    crate::kprintln!(
                        "[sleep] entering S3 (SLP_TYP {}/{}, {} PCI functions saved, {} stopped, waking vector {:#x}; FACS version {} flags {:#x}; MSI-X entries not saved: {} in {} function(s))",
                        a, b, pci.len(), stopped, vector, facs_ver, facs_flags, skipped, skipped_fns
                    );
                    super::acpi_aml::before_sleep(3); // w30-a: \_PTS(3) etc. (aml.pts only)
                    let ns_before = super::pit::now_ns();
                    let woke = unsafe { hydra_s3_save(ctx, s3_enter, pack(f.pm1a_cnt, f.pm1b_cnt, a, b)) };
                    if woke == 1 {
                        slept = true;
                        // The local APICs are in xAPIC mode again; the boot processor's
                        // registers come back before anything sends an IPI
                        super::smp::after_wake_bsp(lapic);
                        // The boot CPU's MTRRs as before, should the firmware have set others
                        if super::smp::apply_mtrrs() {
                            problems.push_str("the boot CPU's MTRRs differed after the wake: set again; ");
                        }
                        super::pit::resume_clock(ns_before);
                        let (_, _, _, mult) = super::pit::clock_state();
                        stat.firmware_ms = ((ctx.tsc_at_wake as u128 * mult as u128) >> 32) as u64 / 1_000_000;
                        let _ = core::fmt::Write::write_str(&mut crate::arch::raw_serial::RawSerial, "[sleep] woke: long mode, CPU state back\n");
                        if let Some((sts, _)) = acpi_s5::pm1_status_enable(regs.pm1a_evt, regs.pm1_evt_len) {
                            let s = unsafe { Port::<u16>::new(sts).read() };
                            if s & acpi_s5::PM1_WAK_STS == 0 {
                                problems.push_str("WAK_STS clear after the wake; ");
                            }
                            // (said after the restore: the screen's memory is not decoded before
                            // its PCI set-up is back, and drawing a line into it cost 20 s of
                            // trapped writes in the VM)
                            by_button = s & acpi_s5::PM1_PWRBTN != 0;
                            by_rtc = s & acpi_s5::PM1_RTC != 0; // w27-a
                            unsafe { Port::<u16>::new(sts).write(acpi_s5::PM1_STS_CLEAR) };
                        }
                        // PM1b and the general-purpose events' status cleared too (wake
                        // events that would otherwise stay pending)
                        if let Some((sts, _)) = acpi_s5::pm1_status_enable(regs.pm1b_evt, regs.pm1_evt_len) {
                            unsafe { Port::<u16>::new(sts).write(acpi_s5::PM1_STS_CLEAR) };
                        }
                        for (port, n) in acpi_s5::gpe_status_ports(&regs) {
                            for i in 0..n {
                                unsafe { Port::<u8>::new(port + i).write(0xFF) };
                            }
                        }
                    } else {
                        problems.push_str("the machine did not go to sleep (PM1 control written); ");
                    }
                }
                Some(_) => problems.push_str("the firmware stays in legacy mode (SCI_EN clear); "),
                None => problems.push_str("no wake-up code; "),
            }
        } else {
            problems.push_str("no S3 sleep type or FACS; ");
        }
    }
    let t1 = super::pit::now_ns();
    // Back: the PIC, the timer, the wall clock, PCI, the IOMMU, the display, PS/2
    if slept {
        super::pic::init();
        unsafe {
            Port::<u8>::new(0x4D0).write(pic[2]);
            Port::<u8>::new(0x4D1).write(pic[3]);
        }
        super::pit::reprogram();
        let rtc_after = super::rtc::cmos_seconds();
        let step = acpi_s5::wall_step_ns(rtc_before, rtc_after, t1.saturating_sub(t0));
        stat.asleep_s = rtc_after.saturating_sub(rtc_before);
        super::rtc::after_sleep(step);
    }
    // (the SCI's line stays masked: no AML answers it)
    let (m0, m1) = if slept { acpi_s5::pic_masks_after_wake(pic[0], pic[1], sci) } else { (pic[0], pic[1]) };
    unsafe {
        Port::<u8>::new(0x21).write(m0);
        Port::<u8>::new(0xA1).write(m1);
    }
    // The IOMMU before PCI turns bus mastering on again (review 1): if it does not come
    // back, no device masters the bus (never DMA without translation)
    let mut iommu_ok = true;
    if slept {
        if let Err(e) = super::iommu::resume() {
            iommu_ok = false;
            problems.push_str(&alloc::format!("IOMMU: {} (bus mastering left OFF on every device); ", e));
            let _ = core::fmt::Write::write_fmt(&mut crate::arch::raw_serial::RawSerial, format_args!("[sleep] IOMMU did not resume: {}: bus mastering stays off\n", e));
        }
    }
    let lost = pci_restore(&pci, iommu_ok);
    if slept {
        if let Some(r) = &dispi {
            bochs_restore(r);
            let now = [dispi_read(1), dispi_read(2), dispi_read(3), dispi_read(4)];
            if now != [r[0], r[1], r[2], r[3] | 0x80] && now != [r[0], r[1], r[2], r[3]] {
                problems.push_str(&alloc::format!("display mode {}x{}x{} enable {:#x} read back as {:?}; ", r[0], r[1], r[2], r[3], now));
            }
        }
        super::ehci::quiesce_all();
        super::keyboard::init();
        super::mouse::after_sleep();
        // w30-a: \_WAK(3) etc. (aml.pts only), after the display's mode is back (it logs)
        super::acpi_aml::after_wake(3);
    }
    // w27-a: the alarm off again (RTC_EN cleared, the clock's alarm interrupt off)
    let mut alarm_fired = false;
    if let (Some(_), Some((_, _, regs, _))) = (alarm, acpi.as_ref()) {
        alarm_fired = super::rtc::alarm_off();
        if let Some((_, en)) = acpi_s5::pm1_status_enable(regs.pm1a_evt, regs.pm1_evt_len) {
            unsafe {
                let e = Port::<u16>::new(en).read();
                Port::<u16>::new(en).write(e & !acpi_s5::PM1_RTC);
            }
        }
    }
    stat.restore_ms = ms_since(t1);
    if slept {
        crate::kprintln!(
            "[sleep] platform back: {} PCI functions had lost their configuration, restored{}{}",
            lost,
            if by_button { "; woken by the power button (QEMU's system_wakeup sets it too)" } else { "" },
            match alarm {
                Some((h, m, s)) => alloc::format!(
                    "; RTC alarm was set for {:02}:{:02}:{:02}: {}",
                    h,
                    m,
                    s,
                    if by_rtc { "woken by the RTC alarm" } else if alarm_fired { "it fired (RTC_STS clear)" } else { "not woken by it" }
                ),
                None => String::new(),
            }
        );
    }
    stat.woken_by_rtc = by_rtc;
    stat.problems = problems;
    slept
}
