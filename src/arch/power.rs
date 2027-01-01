//! # Power: Power Off and Reset
//!
//! Turns the machine off or restarts it, for the shell's `shutdown`/`reboot` and the Linux
//! `reboot(2)` system call (how a login manager shuts the system down). The pool's pending
//! changes are committed first: the `txgd` task only does so every few seconds.

use core::sync::atomic::{AtomicBool, Ordering};
use uefi::runtime::ResetType;
use uefi::Status;

/// Commits the pool's pending changes before the power goes.
///
/// With the scheduler running, the commit runs in a task of its own and the power goes after
/// at most [`COMMIT_LIMIT_MS`] even if it has not finished (wave 7, Group B: with the live
/// stick pulled, the pool's disk is gone and a commit may never end; the restart must still
/// happen). Before the scheduler runs (the emergency shell), it is made here.
fn sync_pool() {
    flush_disks(); // w23-u review 1
    crate::kprintln!("[power] Committing the pool...");
    // wave7 GB begin
    if !crate::task::is_active() {
        commit_now();
        return;
    }
    // (one commit task for every caller: a second shutdown request waits for the same one)
    if !COMMIT_STARTED.swap(true, Ordering::SeqCst) {
        COMMIT_DONE.store(false, Ordering::SeqCst);
        crate::task::spawn("pool-commit", commit_task, crate::task::TaskPriority::High);
    }
    let mut waited = 0;
    while !COMMIT_DONE.load(Ordering::SeqCst) {
        crate::video::splash::poll(); // wave15 GQ: Esc on the shutdown screen
        if waited >= COMMIT_LIMIT_MS {
            crate::kprintln!("[power] the pool commit did not finish within {} s (its disk gone?): going on without it", COMMIT_LIMIT_MS / 1000);
            return;
        }
        crate::task::sleep_ms(COMMIT_STEP_MS);
        waited += COMMIT_STEP_MS;
    }
    // wave7 GB end
}

// w23-u begin (review 1)
/// The longest wait for the other disks' flush before the pool's commit.
const FLUSH_LIMIT_MS: u64 = 15_000;
/// Steps of that wait.
const FLUSH_STEP_MS: u64 = 50;
/// The flush task: none (or finished), running, running but no longer waited for.
static FLUSH_STATE: core::sync::atomic::AtomicU8 = core::sync::atomic::AtomicU8::new(FLUSH_IDLE);
const FLUSH_IDLE: u8 = 0;
const FLUSH_RUNNING: u8 = 1;
const FLUSH_GIVEN_UP: u8 = 2;

/// Writes what the kernel gathered for the USB sticks (`fs::blockdev`'s gathered writes) and
/// flushes every disk but the pool's, before the power goes: in a task of its own, waited for
/// at most [`FLUSH_LIMIT_MS`] (a stick that stopped answering must not hold the shutdown).
/// Before the scheduler runs there is nothing gathered. (Review 2: a flush that did not finish
/// in time is not waited for again by a second shutdown or restart; one that finished is
/// started anew.)
fn flush_disks() {
    if !crate::task::is_active() {
        return;
    }
    match FLUSH_STATE.compare_exchange(FLUSH_IDLE, FLUSH_RUNNING, Ordering::SeqCst, Ordering::SeqCst) {
        Ok(_) => {
            crate::task::spawn("disk-flush", flush_task, crate::task::TaskPriority::High);
        }
        Err(FLUSH_GIVEN_UP) => {
            crate::kprintln!("[power] the disks' flush still did not finish: not waited for again");
            return;
        }
        Err(_) => {} // (another caller started it: waited for too)
    }
    let mut waited = 0;
    while FLUSH_STATE.load(Ordering::SeqCst) == FLUSH_RUNNING {
        if waited >= FLUSH_LIMIT_MS {
            if FLUSH_STATE.compare_exchange(FLUSH_RUNNING, FLUSH_GIVEN_UP, Ordering::SeqCst, Ordering::SeqCst).is_ok() {
                crate::kprintln!("[power] the disks' flush did not finish within {} s: going on without it", FLUSH_LIMIT_MS / 1000);
            }
            return;
        }
        crate::task::sleep_ms(FLUSH_STEP_MS);
        waited += FLUSH_STEP_MS;
    }
}

fn flush_task() {
    crate::fs::blockdev::queued_io(crate::fs::blockdev::flush_all);
    FLUSH_STATE.store(FLUSH_IDLE, Ordering::SeqCst);
    crate::task::exit();
}
// w23-u end

// wave7 GB begin
/// The longest wait for the pool commit before the power goes (an ordinary commit takes a
/// second or two).
const COMMIT_LIMIT_MS: u64 = 30_000;
/// How often [`sync_pool`] looks whether the commit has finished.
const COMMIT_STEP_MS: u64 = 100;
/// The commit task has finished (well or not).
static COMMIT_DONE: AtomicBool = AtomicBool::new(false);
/// The commit task was started (the power goes after it; never started twice).
static COMMIT_STARTED: AtomicBool = AtomicBool::new(false);

/// The pool commit, reporting a failure.
fn commit_now() {
    if let Err(e) = crate::fs::ZfsClient::sync_final() {
        crate::kprintln!("[power] pool commit failed: {}", e);
    }
}

/// The task [`sync_pool`] starts: commits, says so, ends.
fn commit_task() {
    commit_now();
    COMMIT_DONE.store(true, Ordering::SeqCst);
    crate::task::exit();
}
// wave7 GB end

// wave8 GB begin
/// The live session's last shutdown step (the user's decision, wave 8): the pool is
/// committed and nothing needs the stick any more, so only now the console asks for it to be
/// removed, and the power goes when Enter is pressed (as Ubuntu's live system does). Pulling
/// the stick earlier crashes programs whose files are on it. Outside a live session, before
/// the scheduler runs, or when Hydra did not start from a disk partition (the image build's
/// live ISO, a CD: nothing to pull), nothing waits.
///
/// wave11 GH: the stick being gone also ends the wait: pulled before (the restart then goes
/// on at once: nothing to ask for any more) or while the prompt shows (the user did what it
/// says; Enter is not needed then). A task watches the stick ([`watch_stick`]) so that a
/// disk call that hangs never holds the prompt up.
fn remove_stick_prompt(restart: bool) {
    // w27-a review 1: the sleep test's safety net restarts with nobody at the (dark) screen
    if UNATTENDED.load(Ordering::SeqCst) {
        return;
    }
    if !crate::compat::linux::live::is_live() || !crate::task::is_active() || crate::arch::bootdisk::info().boot_part.is_none() {
        return;
    }
    // wave11 GH begin
    let watched = match crate::arch::bootlog::boot_disk() {
        Some(idx) => {
            STICK_DISK.store(idx, Ordering::SeqCst);
            STICK_STATE.store(STICK_UNKNOWN, Ordering::SeqCst);
            crate::task::spawn("stick-watch", watch_stick, crate::task::TaskPriority::High);
            // The first look (a stick already gone answers at once)
            for _ in 0..30 {
                if STICK_STATE.load(Ordering::SeqCst) != STICK_UNKNOWN {
                    break;
                }
                crate::task::sleep_ms(50);
            }
            true
        }
        None => false,
    };
    if STICK_STATE.load(Ordering::SeqCst) == STICK_GONE {
        crate::kprintln!("[power] the installation stick is already removed: no prompt");
        return;
    }
    // wave11 GH end
    // wave15 GQ: the question under the Hydra logo (the dots stop), else on the text console
    let ask = if restart { "Remove the USB stick, then press Enter to restart." } else { "Remove the USB stick, then press Enter to turn the computer off." };
    if !farewell(ask, false) {
        // The console on the screen (the desktop has ended by now)
        crate::compat::linux::drm::request_vt_switch(false);
        crate::task::sleep_ms(500);
    }
    let seen = crate::arch::keyboard::ENTER_PRESSES.load(Ordering::Relaxed);
    crate::kprintln!("");
    crate::kprintln!("    Hydra has stopped. Remove the installation stick (USB), then press Enter.");
    crate::kprintln!("");
    while crate::arch::keyboard::ENTER_PRESSES.load(Ordering::Relaxed) == seen {
        crate::video::splash::poll(); // wave15 GQ: Esc on the shutdown screen
        // wave11 GH: removing the stick is the answer too
        if watched && STICK_STATE.load(Ordering::SeqCst) == STICK_GONE {
            crate::kprintln!("[power] the installation stick was removed");
            break;
        }
        crate::task::sleep_ms(50);
    }
    STICK_STATE.store(STICK_DONE, Ordering::SeqCst);
}
// wave8 GB end

// wave15 GQ begin
/// The shutdown or restart is starting (hydra-logind, through `reboot(2)`'s Hydra command,
/// before it ends every process): the shutdown screen shows now, not after the desktop's
/// last (black) pictures.
pub fn announce(restart: bool) {
    GOING_DOWN.store(true, Ordering::SeqCst); // w26-p: no sleep from now on
    farewell(if restart { "Restarting" } else { "Shutting down" }, true);
}

// w26-p begin
/// A shutdown or restart was announced ([`announce`]).
static GOING_DOWN: AtomicBool = AtomicBool::new(false);

/// Whether the machine is shutting down or restarting (announced, or the final pool commit
/// started): a suspend to RAM is refused then (`arch::sleep`).
pub fn going_down() -> bool {
    GOING_DOWN.load(Ordering::SeqCst) || COMMIT_STARTED.load(Ordering::SeqCst)
}
// w26-p end

/// The shutdown screen (`video::splash::shutdown_screen`): the Hydra logo with `text` under
/// it instead of the text console, when the boot showed the logo. A desktop session gives
/// the screen back first (as Ctrl+Alt+F1 does; at most 2 s). Returns whether the logo shows.
fn farewell(text: &str, spin: bool) -> bool {
    if !crate::task::is_active() {
        return false;
    }
    // Esc asked for the text this session (at boot or earlier in the shutdown): no logo, but
    // the console's text, not the ending desktop's last picture (review item 3)
    let text_asked = crate::video::splash::text_asked();
    if !crate::video::splash::shutdown_wanted() && !text_asked {
        return false;
    }
    // (a logo held for a session that has not drawn yet: the session has the screen)
    if crate::video::splash::is_held() || (!crate::video::splash::is_active() && crate::video::console::display_released()) {
        crate::compat::linux::drm::request_vt_switch(false);
        let mut waited = 0;
        while crate::video::console::display_released() && waited < 2000 {
            crate::task::sleep_ms(20);
            waited += 20;
        }
    }
    if text_asked {
        return false;
    }
    crate::video::splash::shutdown_screen(text, spin)
}
// wave15 GQ end

// wave11 GH begin
/// [`watch_stick`]'s findings: not looked yet, there, gone; done: the watch ends.
const STICK_UNKNOWN: u8 = 0;
const STICK_THERE: u8 = 1;
const STICK_GONE: u8 = 2;
const STICK_DONE: u8 = 3;
static STICK_STATE: core::sync::atomic::AtomicU8 = core::sync::atomic::AtomicU8::new(STICK_UNKNOWN);
/// The stick's disk index (`fs::blockdev`).
static STICK_DISK: core::sync::atomic::AtomicUsize = core::sync::atomic::AtomicUsize::new(0);

/// Reads the stick's first sector twice a second until it fails (the stick is gone) or the
/// prompt has ended.
fn watch_stick() {
    let idx = STICK_DISK.load(Ordering::SeqCst);
    let mut sector = [0u8; 512];
    loop {
        if STICK_STATE.load(Ordering::SeqCst) == STICK_DONE {
            break;
        }
        if !crate::arch::bootlog::disk_present(idx, &mut sector) {
            // (never over STICK_DONE: the prompt has ended)
            let mut s = STICK_STATE.load(Ordering::SeqCst);
            while s != STICK_DONE {
                match STICK_STATE.compare_exchange(s, STICK_GONE, Ordering::SeqCst, Ordering::SeqCst) {
                    Ok(_) => break,
                    Err(now) => s = now,
                }
            }
            break;
        }
        let _ = STICK_STATE.compare_exchange(STICK_UNKNOWN, STICK_THERE, Ordering::SeqCst, Ordering::SeqCst);
        crate::task::sleep_ms(500);
    }
    crate::task::exit();
}
// wave11 GH end

// wave11 GH begin
/// The FADT's power-off and reset values and the DSDT's `\_S5` sleep types, read before
/// `ExitBootServices` ([`discover`]).
static ACPI: spin::Mutex<Option<(super::acpi_s5::Fadt, Option<(u8, u8)>)>> = spin::Mutex::new(None);

/// Reads the FADT and the DSDT's `\_S5` (while the firmware's identity map still reaches
/// the ACPI tables) and says what power-off and reset will use.
pub fn discover() {
    let Some(fadt) = find_table(b"FACP") else {
        crate::kprintln!("[power] no FADT: power-off and restart use the firmware and the usual ports");
        return;
    };
    let Some(f) = super::acpi_s5::parse_fadt(&fadt) else { return };
    super::rtc::set_century_reg(super::acpi_s5::fadt_century(&fadt)); // w29-n review 1
    let s5 = if f.dsdt == 0 {
        None
    } else {
        unsafe {
            let len = core::ptr::read_unaligned((f.dsdt + 4) as *const u32) as usize;
            let t = core::slice::from_raw_parts(f.dsdt as *const u8, len.clamp(36, 4 << 20));
            if &t[..4] == b"DSDT" { super::acpi_s5::s5_sleep_types(t) } else { None }
        }
    };
    crate::kprintln!(
        "[power] ACPI: PM1a control {:#x}, PM1b {:#x}, soft-off sleep type {}, SMI command {:#x}/{:#x}, reset register {}",
        f.pm1a_cnt,
        f.pm1b_cnt,
        s5.map_or(alloc::string::String::from("not found"), |(a, b)| alloc::format!("{}/{}", a, b)),
        f.smi_cmd,
        f.acpi_enable,
        f.reset.map_or(alloc::string::String::from("none"), |(sp, a, v)| alloc::format!("space {} {:#x} value {:#x}", sp, a, v))
    );
    *ACPI.lock() = Some((f, s5));
    // w26-p begin: the sleep state S3's types and registers (`arch::sleep`)
    let s3 = if f.dsdt == 0 {
        None
    } else {
        unsafe {
            let len = core::ptr::read_unaligned((f.dsdt + 4) as *const u32) as usize;
            let t = core::slice::from_raw_parts(f.dsdt as *const u8, len.clamp(36, 4 << 20));
            if &t[..4] == b"DSDT" { super::acpi_s5::sleep_types(t, b"_S3_") } else { None }
        }
    };
    let regs = super::acpi_s5::parse_fadt_sleep(&fadt).unwrap_or_default();
    let facs_valid = regs.facs != 0 && unsafe { super::acpi_s5::facs_ok(core::slice::from_raw_parts(regs.facs as *const u8, 32)) };
    crate::kprintln!(
        "[power] ACPI sleep: S3 types {}, FACS {:#x}{}, PM1a events {:#x} ({} bytes), SCI {}, GPE0 {:#x} ({} bytes)",
        s3.map_or(alloc::string::String::from("not found"), |(a, b)| alloc::format!("{}/{}", a, b)),
        regs.facs,
        if facs_valid { "" } else { " (not valid)" },
        regs.pm1a_evt,
        regs.pm1_evt_len,
        regs.sci_int,
        regs.gpe0,
        regs.gpe0_len
    );
    *SLEEP_ACPI.lock() = Some((f, s3, regs, facs_valid));
    // w26-p end
}

// w26-p begin
/// The FADT, the DSDT's `\_S3` types, the sleep registers and whether the FACS is valid,
/// read by [`discover`] (`arch::sleep`).
static SLEEP_ACPI: spin::Mutex<Option<(super::acpi_s5::Fadt, Option<(u8, u8)>, super::acpi_s5::SleepRegs, bool)>> = spin::Mutex::new(None);

// w30-a begin
/// The AML interpreter's `\_S5` sleep types (`arch::acpi_aml`): they replace the byte
/// search's for power-off.
pub fn set_s5_types(t: (u8, u8)) {
    if let Some(a) = ACPI.lock().as_mut() {
        a.1 = Some(t);
    }
}

/// The AML interpreter's `\_S3` sleep types: they replace the byte search's for S3.
pub fn set_s3_types(t: (u8, u8)) {
    if let Some(a) = SLEEP_ACPI.lock().as_mut() {
        a.1 = Some(t);
    }
}
// w30-a end

/// What the sleep path needs from the firmware's tables ([`discover`]); None without a FADT.
pub fn sleep_acpi() -> Option<(super::acpi_s5::Fadt, Option<(u8, u8)>, super::acpi_s5::SleepRegs, bool)> {
    *SLEEP_ACPI.lock()
}

/// Switches the firmware to ACPI mode if it is not (SCI_EN clear), as before a power-off:
/// the sleep registers only work in ACPI mode. Returns whether SCI_EN is set.
pub fn acpi_mode(f: &super::acpi_s5::Fadt) -> bool {
    use x86_64::instructions::port::Port;
    if f.pm1a_cnt == 0 {
        return false;
    }
    unsafe {
        let mut cnt: Port<u16> = Port::new(f.pm1a_cnt);
        if cnt.read() & 1 == 0 && f.smi_cmd != 0 && f.acpi_enable != 0 {
            Port::<u8>::new(f.smi_cmd).write(f.acpi_enable);
            for _ in 0..100 {
                if cnt.read() & 1 != 0 {
                    break;
                }
                spin_ms(10);
            }
        }
        cnt.read() & 1 != 0
    }
}
// w26-p end

/// A copy of the ACPI table with signature `sig` (from the RSDT/XSDT), if there is one.
fn find_table(sig: &[u8; 4]) -> Option<alloc::vec::Vec<u8>> {
    let rsdp = crate::arch::iommu::acpi_rsdp()?;
    unsafe {
        let rd32 = |p: u64| core::ptr::read_unaligned(p as *const u32);
        let rd64 = |p: u64| core::ptr::read_unaligned(p as *const u64);
        if core::slice::from_raw_parts(rsdp as *const u8, 8) != b"RSD PTR " {
            return None;
        }
        let revision = *((rsdp + 15) as *const u8);
        let (sdt, entry) = if revision >= 2 && rd64(rsdp + 24) != 0 { (rd64(rsdp + 24), 8) } else { (rd32(rsdp + 16) as u64, 4) };
        if sdt == 0 {
            return None;
        }
        // (a broken length must not walk off into unmapped memory: at most 4096 entries)
        let len = (rd32(sdt + 4) as u64).clamp(36, 36 + 4096 * entry);
        let mut at = sdt + 36;
        while at + entry <= sdt + len {
            let t = if entry == 8 { rd64(at) } else { rd32(at) as u64 };
            at += entry;
            if t != 0 && core::slice::from_raw_parts(t as *const u8, 4) == sig {
                let n = (rd32(t + 4) as usize).min(64 * 1024);
                return Some(core::slice::from_raw_parts(t as *const u8, n).to_vec());
            }
        }
    }
    None
}

/// Whether Hydra runs in a virtual machine (CPUID's hypervisor bit).
#[cfg(target_os = "uefi")]
fn in_vm() -> bool {
    core::arch::x86_64::__cpuid(1).ecx & (1 << 31) != 0
}

/// Host builds (unit tests): as in a virtual machine (the ports are recorded).
#[cfg(not(target_os = "uefi"))]
fn in_vm() -> bool {
    true
}

/// Busy-waits about `ms` milliseconds.
///
/// wave16 GP: bounded also without a clock: with interrupts off the time comes only from
/// the time stamp counter, and before its rate is measured the clock stands still; then
/// reads of the I/O delay port (about a microsecond each, `acpi_s5::spin_bound`) end the
/// wait, so a reset step never waits for ever.
fn spin_ms(ms: u64) {
    // wave15 GU: host builds (unit tests): the clock does not run there
    if cfg!(not(target_os = "uefi")) {
        return;
    }
    // (review 2: the bounded clock read; after stop_others a CPU stopped while moving the
    // clock on would make now_ns wait for ever; no answer counts as a clock standing still)
    let now = || crate::arch::pit::now_ns_bounded().unwrap_or(0);
    let mut wait = super::acpi_s5::SpinWait::new(now(), ms);
    while wait.more(now()) {
        // SAFETY: port 0x80 (POST codes) is the usual I/O delay; reading it has no effect
        unsafe {
            let _ = x86_64::instructions::port::Port::<u8>::new(0x80).read();
        }
    }
}

// wave16 GP begin
/// Before a restart: every PCI function but bridges and the display stops bus mastering
/// (`acpi_s5::quiesce_command`), so no controller a ring-3 driver left running (xHCI, AHCI,
/// the network adapter) writes into memory while the firmware starts again. Returns how
/// many were stopped.
#[cfg(target_os = "uefi")]
fn quiesce_dma() -> usize {
    use crate::arch::pci::{pci_read_u16, pci_read_u8, pci_write_u16};
    let mut stopped = 0;
    // (review 1: every bus number, not only the 0..=31 the drivers' scans look at: a bridge
    // may put a controller behind a higher one; an absent bus reads 0xFFFF, 8,192 reads in all)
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
                let (header, class, cmd) = (pci_read_u8(bus, dev, func, 0x0E), pci_read_u8(bus, dev, func, 0x0B), pci_read_u16(bus, dev, func, 0x04));
                if let Some(v) = super::acpi_s5::quiesce_command(header, class, cmd) {
                    pci_write_u16(bus, dev, func, 0x04, v);
                    stopped += 1;
                }
            }
        }
    }
    stopped
}

/// Host builds (unit tests): no PCI bus.
#[cfg(not(target_os = "uefi"))]
fn quiesce_dma() -> usize {
    0
}

/// The last way to restart, after the chipset's and the firmware's: a triple fault (an
/// empty interrupt table, then an exception), which every x86 machine answers with a reset.
/// Unlike the firmware's ResetSystem, which runs the firmware's own code and could hang, it
/// cannot leave the machine stopped (a hang there needed the power button; the NUC's
/// watchdog is locked off by its firmware).
#[cfg(target_os = "uefi")]
fn triple_fault() -> ! {
    use x86_64::instructions::tables::lidt;
    use x86_64::structures::DescriptorTablePointer;
    use x86_64::VirtAddr;
    let empty = DescriptorTablePointer { limit: 0, base: VirtAddr::new(0) };
    // SAFETY: interrupts are off; the next exception finds no handler, which faults again
    // twice: the processor shuts down and the chipset resets the machine
    unsafe {
        lidt(&empty);
        core::arch::asm!("int3", options(nomem, nostack));
    }
    loop {
        x86_64::instructions::hlt();
    }
}

/// Host builds (unit tests): stops the test here.
#[cfg(not(target_os = "uefi"))]
fn triple_fault() -> ! {
    panic!("triple fault");
}
// wave16 GP end

/// ACPI soft-off (S5) through the FADT's PM1 control registers, switching the firmware to
/// ACPI mode first if it is not. Returns if the machine is still on.
fn acpi_power_off() {
    use x86_64::instructions::port::Port;
    let Some((f, Some((a, b)))) = *ACPI.lock() else { return };
    if f.pm1a_cnt == 0 {
        return;
    }
    unsafe {
        let mut cnt: Port<u16> = Port::new(f.pm1a_cnt);
        if cnt.read() & 1 == 0 && f.smi_cmd != 0 && f.acpi_enable != 0 {
            // SCI_EN clear: the firmware is in legacy mode; ask it for ACPI mode (up to 1 s)
            Port::<u8>::new(f.smi_cmd).write(f.acpi_enable);
            for _ in 0..100 {
                if cnt.read() & 1 != 0 {
                    break;
                }
                spin_ms(10);
            }
        }
        // As ACPICA: the sleep type first, then the same value with SLP_EN (some chipsets
        // need the two writes)
        let v = super::acpi_s5::pm1_sleep_value(cnt.read(), a);
        let mut cntb: Port<u16> = Port::new(f.pm1b_cnt);
        let vb = if f.pm1b_cnt != 0 { super::acpi_s5::pm1_sleep_value(cntb.read(), b) } else { 0 };
        cnt.write(v & !(1 << 13));
        if f.pm1b_cnt != 0 {
            cntb.write(vb & !(1 << 13));
            cntb.write(vb);
        }
        cnt.write(v);
    }
    spin_ms(1000);
}

/// The FADT's reset register, if it has an I/O or memory one (read by the caller: review 1,
/// the restart takes it before the other CPUs stop, one of which could hold `ACPI`'s lock).
fn acpi_reset(reset: Option<(u8, u64, u8)>) {
    let Some((space, addr, value)) = reset else { return };
    unsafe {
        match space {
            1 => x86_64::instructions::port::Port::<u8>::new(addr as u16).write(value),
            0 => {
                // A memory register (chipset MMIO: not in the direct map of RAM): through the
                // kernel's tables, whose low half is the firmware's identity map
                crate::memory::paging::load_kernel_tables_for_good();
                core::ptr::write_volatile(addr as *mut u8, value)
            }
            _ => return,
        }
    }
    spin_ms(500);
}

/// Restarts the machine at once (no pool commit, no prompt): the panic and boot-log paths.
/// A warm restart (the memory, and the boot log in it, stays).
pub fn hard_reset() -> ! {
    x86_64::instructions::interrupts::disable();
    crate::arch::trial::before_hard_reset(); // wave16 GR: an armed watchdog stays armed, reloaded long
    crate::arch::igfx::render_stop(); // w18-c: lock-free; nothing without Hydra's render engine
    // w19-c: the display off as at an orderly restart (boot word display=keep: left on).
    // Review 1 (M2): only when no other CPU runs (the configuration ports have no lock, and
    // another CPU's display code could undo the sequence): the panic and boot-log callers
    // do not stop them.
    let others_stopped = {
        use crate::arch::smp;
        super::acpi_s5::others_stopped(smp::online(), smp::HANG_ALL.load(Ordering::SeqCst), smp::HANG_HALTED.load(Ordering::SeqCst))
    };
    if others_stopped && !super::acpi_s5::RestartTest::from_boot_words(crate::arch::bootopts::words().text()).keeps_display() {
        let _ = super::igfx_off::display_off_now();
    }
    // (a panic may come with the lock held: then without the reset register)
    acpi_reset(ACPI.try_lock().and_then(|g| (*g).and_then(|(f, _)| f.reset)));
    unsafe {
        use x86_64::instructions::port::Port;
        Port::<u8>::new(0xCF9).write(0x02);
        spin_ms(1);
        Port::<u8>::new(0xCF9).write(0x06);
        spin_ms(500);
        Port::<u8>::new(0x64).write(0xFE);
        spin_ms(500);
    }
    triple_fault(); // wave16 GP (was the firmware's ResetSystem, which has no time limit)
}
// wave11 GH end

/// Commits the pool, writes the boot log and powers the machine off: ACPI S5 from the
/// firmware's tables, then the firmware's shutdown, then (in a virtual machine only) the
/// usual virtual machines' ports.
pub fn power_off() -> ! {
    farewell("Shutting down", true); // wave15 GQ
    sync_pool();
    crate::arch::bootlog::at_power("powered off"); // wave11 GH
    remove_stick_prompt(false); // wave8 GB
    crate::kprintln!("[power] Powering off.");
    crate::arch::trial::before_reset(true); // wave16 GR: the hardware watchdog stops
    acpi_power_off(); // wave11 GH
    // The firmware's shutdown (with the kernel's tables: the firmware's memory is not
    // mapped in a program's address space). On real hardware before the ports below: they
    // are QEMU's and VirtualBox's (on a real chipset 0xB2 is the SMI command port)
    if !in_vm() {
        crate::memory::paging::load_kernel_tables_for_good();
        uefi::runtime::reset(ResetType::SHUTDOWN, Status::SUCCESS, None);
    }
    unsafe {
        use x86_64::instructions::port::Port;

        // 1. VirtualBox PIIX3/4 ACPI PM1a_CNT (Port 0x4004)
        let mut p4004: Port<u16> = Port::new(0x4004);
        p4004.write(0x3400); // SLP_EN | (5 << 10)
        p4004.write(0x2000); // SLP_EN | (0 << 10)

        // 2. QEMU PIIX4 ACPI PM1a_CNT (Port 0x604)
        let mut p604: Port<u16> = Port::new(0x604);
        p604.write(0x2000);
        p604.write(0x3400);

        // 3. Bochs / Cloud / Q35 ACPI PM1a_CNT (Port 0xb004)
        let mut pb004: Port<u16> = Port::new(0xb004);
        pb004.write(0x2000);
        pb004.write(0x3400);

        // 4. QEMU debug exit (Port 0x501)
        let mut p501: Port<u8> = Port::new(0x501);
        p501.write(0x00);
    }

    // 5. UEFI Runtime Services Shutdown
    crate::memory::paging::load_kernel_tables_for_good();
    uefi::runtime::reset(ResetType::SHUTDOWN, Status::SUCCESS, None);
}

// w19-c begin
/// The file of the restart test words, in the pool (Linux's `/run/hydra/restart-test`).
#[cfg(target_os = "uefi")]
const RESTART_TEST: &str = "/ubuntu/run/hydra/restart-test";

/// This restart's test words ([`super::acpi_s5::RestartTest`]): the boot words', then the
/// file's when root owns it and its directories `/run` and `/run/hydra` are root's and
/// written by nobody else (as the trial's markers). The file is removed: it is for one
/// restart only.
///
/// Review 1 (M1): `reboot` is also the way out when the file server is stuck (the trial
/// feeder's restart, the shell): the file is read in a task of its own and waited for at
/// most [`RESTART_TEST_LIMIT_MS`], after which the boot words alone count; the feeder's own
/// restart does not look at the file at all.
#[cfg(target_os = "uefi")]
fn restart_test() -> super::acpi_s5::RestartTest {
    use super::acpi_s5::RestartTest;
    let boot = RestartTest::from_boot_words(crate::arch::bootopts::words().text());
    if !crate::task::is_active() || crate::arch::trial::feeder_restart() {
        return boot;
    }
    // (one reader for every caller, as the pool commit)
    if !RT_STARTED.swap(true, Ordering::SeqCst) {
        crate::task::spawn("restart-test", restart_test_task, crate::task::TaskPriority::High);
    }
    let mut waited = 0;
    while !RT_DONE.load(Ordering::Acquire) {
        if waited >= RESTART_TEST_LIMIT_MS {
            // (review 2: a late reader leaves the file: its words were not used)
            RT_ABANDONED.store(true, Ordering::SeqCst);
            crate::kprintln!("[power] {} not read within {} s (the file server stuck?): the boot words only", RESTART_TEST, RESTART_TEST_LIMIT_MS / 1000);
            return boot;
        }
        crate::task::sleep_ms(COMMIT_STEP_MS);
        waited += COMMIT_STEP_MS;
    }
    let file = *RT_FILE.lock();
    let t = RestartTest::merged(boot, file);
    if let Some(f) = file {
        crate::kprintln!("[power] restart test words: first reset {:?}, display {}{}", f.first, if t.keeps_display() { "kept" } else { "off" }, if f.unknown > 0 { " (some words not understood)" } else { "" });
    }
    t
}

/// The longest wait for the restart test file (an ordinary read takes milliseconds).
#[cfg(target_os = "uefi")]
const RESTART_TEST_LIMIT_MS: u64 = 3_000;
/// The reader was started / has finished; what it found (None: no file, or not root's).
#[cfg(target_os = "uefi")]
static RT_STARTED: AtomicBool = AtomicBool::new(false);
#[cfg(target_os = "uefi")]
static RT_DONE: AtomicBool = AtomicBool::new(false);
/// The restart stopped waiting for the reader (review 2): the file stays.
#[cfg(target_os = "uefi")]
static RT_ABANDONED: AtomicBool = AtomicBool::new(false);
#[cfg(target_os = "uefi")]
static RT_FILE: spin::Mutex<Option<super::acpi_s5::RestartTest>> = spin::Mutex::new(None);

/// [`restart_test`]'s task: reads and removes the file, says so, ends.
#[cfg(target_os = "uefi")]
fn restart_test_task() {
    use super::acpi_s5::RestartTest;
    let root_only = |path: &str, dir: bool| match crate::fs::ZfsClient::resolve(0, path.as_bytes(), false).and_then(crate::fs::ZfsClient::getattr) {
        Ok(a) => a.uid == 0 && a.mode & 0o022 == 0 && (a.mode & 0o170000 == if dir { 0o040000 } else { 0o100000 }),
        Err(_) => false,
    };
    if crate::fs::ZfsClient::resolve(0, RESTART_TEST.as_bytes(), false).is_ok() {
        let mut buf = [0u8; 256];
        let file = if root_only("/ubuntu/run", true) && root_only("/ubuntu/run/hydra", true) && root_only(RESTART_TEST, false) {
            crate::fs::ZfsClient::read_file_by_path(RESTART_TEST, &mut buf).ok().map(|n| RestartTest::parse(&buf[..n]))
        } else {
            crate::kprintln!("[power] {} is not root's only (or not a plain file): ignored", RESTART_TEST);
            None
        };
        // (review 2: not when the restart gave up waiting: the words were not applied)
        if !RT_ABANDONED.load(Ordering::SeqCst) {
            let _ = crate::fs::ZfsClient::remove_file(RESTART_TEST);
        }
        *RT_FILE.lock() = file;
    }
    RT_DONE.store(true, Ordering::Release);
    crate::task::exit();
}

/// Host builds (unit tests): the boot words only (none).
#[cfg(not(target_os = "uefi"))]
fn restart_test() -> super::acpi_s5::RestartTest {
    super::acpi_s5::RestartTest::default()
}

/// The firmware's `ResetSystem(EfiResetCold)`. It does not come back: a firmware that hangs
/// in it needs the power button (why it is only a test word's choice).
#[cfg(target_os = "uefi")]
fn efi_cold_reset() {
    crate::memory::paging::load_kernel_tables_for_good();
    uefi::runtime::reset(ResetType::COLD, Status::SUCCESS, None);
}

/// Host builds (unit tests): nothing.
#[cfg(not(target_os = "uefi"))]
fn efi_cold_reset() {}
// w19-c end

// w27-a begin
/// The restart is the sleep test's safety net ([`reboot_unattended`]): no prompt waits.
static UNATTENDED: AtomicBool = AtomicBool::new(false);

/// A restart nobody waits at the screen for (the display did not come back after a sleep):
/// as [`reboot`], without the live session's "remove the stick, press Enter" prompt (the
/// stick stays in: the machine starts from it again).
pub fn reboot_unattended() -> ! {
    UNATTENDED.store(true, Ordering::SeqCst);
    reboot()
}
// w27-a end

/// Commits the pool, writes the boot log and restarts the machine. The order is
/// `acpi_s5::restart_steps`: on an Intel chipset whose FADT reset register is port 0xCF9
/// (or that has none) the full reset with a power cycle (0xCF9 = 0x0E) first, then the
/// FADT's register, the keyboard controller, the warm 0xCF9 reset (0x06); elsewhere the
/// FADT's register, the keyboard controller, the warm and then the full 0xCF9 reset. The
/// restart test words can change the plan (`restart_plan`; the firmware's cold reset only
/// with them). If none of them restarts the machine: a triple fault.
pub fn reboot() -> ! {
    // w19-c: this restart's test words (`/run/hydra/restart-test`, read once, and the boot
    // words), before the pool commit (the file's removal is committed with it)
    let test = restart_test();
    farewell("Restarting", true); // wave15 GQ
    // w19-c: the plan in the boot log (written by at_power below; the lines after it reach
    // only the serial port)
    let reset = ACPI.lock().and_then(|(f, _)| f.reset);
    let intel = crate::arch::pci::pci_read_u32(0, 0, 0, 0) & 0xFFFF == 0x8086;
    let (steps, nsteps) = super::acpi_s5::restart_plan(super::acpi_s5::restart_steps(reset, intel), &test);
    let steps = &steps[..nsteps];
    crate::kprintln!(
        "[power] restart plan: {:?}; display {}{}",
        steps,
        if test.keeps_display() { "kept on (display=keep)" } else { "turned off first" },
        if test.first.is_some() || test.keep_display.is_some() { " (restart test words)" } else { "" }
    );
    sync_pool();
    crate::arch::bootlog::at_power("restarted"); // wave11 GH
    remove_stick_prompt(true); // wave8 GB
    // wave15 GU begin: a full reset with a power cycle first on Intel chipsets whose reset
    // register is port 0xCF9 (`acpi_s5::restart_steps`): the firmware then starts as from
    // power-off (the NUC's warm restart left the stick on EHCI)
    // w18-c (checked again after the NUC's start without a screen): on an Intel PCH the
    // reset control register 0xCF9 starts the reset its SYS_RST (bit 1: hard, PLTRST#) and
    // FULL_RST (bit 3) bits select when RST_CPU (bit 2) goes from 0 to 1; with FULL_RST the PCH
    // also drives SLP_S3#/S4#/S5# low for 3 to 5 s, a power cycle that resets the CPU's
    // graphics with everything else (8-series / Lynx Point datasheet, RST_CNT). The NUC's FADT
    // RESET_REG is that port with 0x06 (hard, no power cycle), so 0x0E comes first there, as
    // Linux's default (cold) CF9 reboot writes it. The display needs no shutdown of its own
    // for that (Linux's i915 turns pipes off at reboot mainly for eDP panel power sequencing,
    // which an external HDMI/DP monitor does not have); only its render engine, which
    // writes memory, is stopped below. `hard_reset` stays warm on purpose (the boot log in
    // memory survives it).
    // w19-c: that was not enough on the NUC (no screen after the full reset either): the
    // display is now turned off as Linux's i915 does at a restart (`igfx_off`), and the
    // plan (above) can be changed for one restart by the restart test words.
    crate::kprintln!("[power] Restarting ({:?} first).", steps[0]);
    crate::arch::trial::before_reset(false); // wave16 GR: an orderly restart stops the watchdog (the feeder's own one keeps it armed)
    x86_64::instructions::interrupts::disable();
    // wave16 GP: no controller goes on writing into memory through the restart. The other
    // CPUs stop first (review 1): the configuration ports have no lock, and a driver's restart
    // on another CPU could use them in between. From here on output is lock-free only (a
    // stopped CPU may hold the console's lock).
    use core::fmt::Write as _;
    let (halted, others) = crate::arch::smp::stop_others();
    // w18-c: the Intel render engine first, when Hydra's driver started it (the display only
    // reads; the render engine writes, and quiesce_dma leaves the display device on; review
    // 1: before the sweep, while its registers still answer)
    crate::arch::igfx::render_stop();
    let stopped = quiesce_dma();
    let _ = writeln!(crate::console::SerialOnly, "[power] other CPUs stopped: {}/{}; bus mastering stopped on {} PCI functions", halted, others, stopped);
    // w19-c: the display off (pipes, ports, PLLs), unless the test words keep it; review 2:
    // only when every other CPU did stop (stop_others may time out)
    let alone = super::acpi_s5::others_stopped(crate::arch::smp::online(), crate::arch::smp::HANG_ALL.load(Ordering::SeqCst), crate::arch::smp::HANG_HALTED.load(Ordering::SeqCst));
    if !alone {
        let _ = writeln!(crate::console::SerialOnly, "[power] display left on: not every other CPU stopped");
    }
    if alone && !test.keeps_display() {
        if let Some(r) = super::igfx_off::display_off_now() {
            let _ = write!(crate::console::SerialOnly, "[power] display off: ");
            let _ = super::igfx_off::describe(&r, &mut crate::console::SerialOnly);
            let _ = writeln!(crate::console::SerialOnly);
        }
    }
    for &step in steps {
        use super::acpi_s5::ResetStep;
        use x86_64::instructions::port::Port;
        match step {
            ResetStep::AcpiRegister => acpi_reset(reset), // wave11 GH
            ResetStep::FullCf9 => unsafe {
                let mut p: Port<u8> = Port::new(0xCF9);
                let (arm, go) = super::acpi_s5::cf9_full_reset(p.read());
                p.write(arm);
                spin_ms(1);
                p.write(go);
                spin_ms(500);
            },
            // Standard x86 8042 keyboard controller: pulse the reset line
            ResetStep::Keyboard => unsafe {
                Port::<u8>::new(0x64).write(0xFE);
                spin_ms(500);
            },
            // The PCI reset control register's hard reset
            ResetStep::WarmCf9 => unsafe {
                Port::<u8>::new(0xCF9).write(0x06);
                spin_ms(500);
            },
            // w19-c: the firmware's cold reset (only when the test words ask for it)
            ResetStep::EfiCold => efi_cold_reset(),
        }
    }
    // wave15 GU end

    // wave16 GP: then a triple fault, which cannot hang (the firmware's ResetSystem, used
    // here before, runs the firmware's code with no time limit)
    let _ = writeln!(crate::console::SerialOnly, "[power] the reset ports did not restart the machine: triple fault");
    triple_fault();
}
