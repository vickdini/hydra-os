//! # The chipset's hardware watchdog: Intel's TCO timer (wave16 GR)
//!
//! Intel's I/O controller hubs and platform controller hubs (ICH7 to ICH10, the 5- to
//! 9-series PCH, among them the NUC's Lynx Point-LP) have a watchdog in their "TCO" logic.
//! Everything here comes from Intel's datasheets (ICH9 datasheet, section 13.9 "TCO I/O
//! registers" and 13.1 "LPC interface PCI configuration"; 8 Series / C220 Series PCH
//! datasheet, the same registers); no other driver's code was used.
//!
//! - **Where it is.** The LPC bridge (PCI 0:31.0, an Intel ISA bridge) has the ACPI I/O base
//!   `PMBASE` in configuration register 0x40 (bits 15:7) and its decode enable in `ACPI_CNTL`
//!   (0x44, bit 7). The TCO registers are the 32 bytes at `PMBASE + 0x60` (`TCOBASE`).
//! - **The timer.** `TCO_TMR` (+0x12, bits 9:0) is the start value in ticks of about 0.6 s;
//!   writing `TCO_RLD` (+0x00) reloads it. When it runs out the first time, `TCO1_STS.TIMEOUT`
//!   (+0x04, bit 3) is set and it starts again; running out a second time with `TIMEOUT` still
//!   set is the "second timeout": the chipset resets the machine (`TCO2_STS.SECOND_TO_STS`,
//!   +0x06 bit 1, says so after the restart; it lives in the resume well) unless
//!   `NO_REBOOT` is set. `TCO1_CNT.TCO_TMR_HLT` (+0x08, bit 11) stops the timer;
//!   `TCO1_CNT.TCO_LOCK` (bit 12) freezes that bit until the next reset.
//! - **`NO_REBOOT`.** Bit 5 of the General Control and Status register `GCS` in the chipset
//!   configuration registers (`RCBA` in LPC configuration 0xF0, bits 31:14, enable bit 0;
//!   `GCS` at `RCBA + 0x3410`). Firmware usually sets it; it must be cleared for the reset.
//! - **SMI.** With `SMI_EN.TCO_EN` (`PMBASE + 0x30`, bit 13) the first timeout raises an SMI,
//!   and a firmware handler that clears `TIMEOUT` would stop the second timeout from ever
//!   coming. Hydra clears `TCO_EN` while the watchdog is armed and puts it back after.
//!
//! The 100-series PCH and later moved the TCO block and `NO_REBOOT` elsewhere (SMBus
//! controller, PMC): those are not driven ("no watchdog: unknown chipset").
//!
//! The kernel drives it (a few port writes and one memory register): the feeding decision
//! is the supervisor's, in the kernel, and a watchdog that needs a ring-3 driver to be
//! scheduled to stay quiet would add a failure mode of its own. See `docs/remote-access.md`.
//!
//! The first part of this file is plain logic (host-tested in `tests/host-w16-r`).

/// One timer tick, in milliseconds (the datasheets: "approximately 0.6 seconds").
pub const TICK_MS: u64 = 600;
/// The smallest start value the datasheets allow (0 and 1 "will be ignored").
pub const MIN_TICKS: u16 = 2;
/// The largest start value (10 bits).
pub const MAX_TICKS: u16 = 0x3FF;

/// `TCOBASE` offset from `PMBASE`.
pub const TCO_FROM_PMBASE: u16 = 0x60;
/// `SMI_EN` offset from `PMBASE`.
pub const SMI_EN: u16 = 0x30;
/// `SMI_EN.TCO_EN`.
pub const SMI_TCO_EN: u32 = 1 << 13;
/// `TCO_RLD`: writing reloads the timer (offsets from `TCOBASE`).
pub const TCO_RLD: u16 = 0x00;
/// `TCO1_STS`.
pub const TCO1_STS: u16 = 0x04;
/// `TCO2_STS`.
pub const TCO2_STS: u16 = 0x06;
/// `TCO1_CNT`.
pub const TCO1_CNT: u16 = 0x08;
/// `TCO_TMR`: the start value.
pub const TCO_TMR: u16 = 0x12;
/// `TCO1_STS.TIMEOUT` (write 1 to clear).
pub const STS1_TIMEOUT: u16 = 1 << 3;
/// `TCO2_STS.SECOND_TO_STS` (write 1 to clear).
pub const STS2_SECOND_TO: u16 = 1 << 1;
/// `TCO2_STS.BOOT_STS` (write 1 to clear).
pub const STS2_BOOT: u16 = 1 << 2;
/// `TCO1_CNT.NMI_NOW` (never written as 1 here).
pub const CNT_NMI_NOW: u16 = 1 << 8;
/// `TCO1_CNT.TCO_TMR_HLT`.
pub const CNT_HALT: u16 = 1 << 11;
/// `TCO1_CNT.TCO_LOCK`.
pub const CNT_LOCK: u16 = 1 << 12;
/// `GCS` offset in the chipset configuration registers.
pub const GCS: u64 = 0x3410;
/// `GCS.NO_REBOOT`.
pub const GCS_NO_REBOOT: u32 = 1 << 5;

/// Whether Intel LPC bridge `device` (vendor 8086, PCI 0:31.0) has the TCO layout above:
/// ICH7 to ICH10 and the 5- to 9-series PCH (desktop and mobile/LP parts).
pub fn known_lpc(device: u16) -> bool {
    matches!(device,
        0x27B8..=0x27BD          // ICH7
        | 0x2810..=0x2815        // ICH8
        | 0x2910..=0x291F        // ICH9 (QEMU's q35: 0x2918)
        | 0x3A10..=0x3A1F        // ICH10
        | 0x3B00..=0x3B1F        // 5 series / 3400
        | 0x1C40..=0x1C5F        // 6 series (Cougar Point)
        | 0x1D40..=0x1D41        // C600/X79
        | 0x1E40..=0x1E5F        // 7 series (Panther Point)
        | 0x8C40..=0x8C5F        // 8 series (Lynx Point)
        | 0x9C40..=0x9C4F        // 8 series LP (Lynx Point-LP: the NUC D54250WYK)
        | 0x8CC0..=0x8CCF        // 9 series (Wildcat Point)
        | 0x9CC0..=0x9CCF)       // 9 series LP (Wildcat Point-LP)
}

/// `PMBASE` from LPC configuration dwords 0x40 (`ABASE`) and 0x44 (`ACPI_CNTL`): `None` when
/// the decode is off, the register is not an I/O base, or it is 0.
pub fn pmbase(cfg40: u32, cfg44: u32) -> Option<u16> {
    if cfg40 & 1 == 0 || cfg44 & (1 << 7) == 0 {
        return None;
    }
    let base = (cfg40 & 0xFF80) as u16;
    (base != 0).then_some(base)
}

/// `RCBA` (physical) from LPC configuration dword 0xF0: `None` when it is not enabled.
pub fn rcba(cfgf0: u32) -> Option<u64> {
    if cfgf0 & 1 == 0 {
        return None;
    }
    let base = (cfgf0 & 0xFFFF_C000) as u64;
    (base != 0).then_some(base)
}

/// The `TCO_TMR` start value for a machine reset `hang_s` seconds after the last reload:
/// the reset comes after two runs of the timer, so each is half of it (rounded up; at least
/// [`MIN_TICKS`], at most [`MAX_TICKS`]).
pub fn ticks_for(hang_s: u64) -> u16 {
    let half_ms = hang_s.saturating_mul(1000) / 2;
    let t = half_ms.div_ceil(TICK_MS);
    t.clamp(MIN_TICKS as u64, MAX_TICKS as u64) as u16
}

/// The time to a reset after a reload with start value `ticks`, in seconds (rounded down).
pub fn reset_after_s(ticks: u16) -> u64 {
    2 * ticks as u64 * TICK_MS / 1000
}

/// `TCO_TMR` with start value `ticks`, keeping the reserved bits 15:10 of `cur`.
pub fn tmr_value(cur: u16, ticks: u16) -> u16 {
    (cur & !MAX_TICKS) | (ticks & MAX_TICKS)
}

/// `TCO1_CNT` to write to start (`run`) or stop the timer from its value `cur`: only the
/// halt bit changes; `NMI_NOW` is written as 0 (a 1 there raises an NMI).
pub fn cnt_value(cur: u16, run: bool) -> u16 {
    let v = cur & !CNT_NMI_NOW;
    if run {
        v & !CNT_HALT
    } else {
        v | CNT_HALT
    }
}

/// What the status registers say about the last reset.
pub fn last_reset_text(sts2: u16) -> &'static str {
    if sts2 & STS2_SECOND_TO != 0 {
        "the last restart was a watchdog reset (TCO second timeout)"
    } else {
        "the last restart was not a watchdog reset"
    }
}

/// Why the watchdog cannot be armed, from what the hardware showed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refusal {
    /// `TCO_LOCK` is set with the timer halted: the firmware locked it off.
    LockedHalted,
    /// `NO_REBOOT` stayed set after clearing it (strapped or locked by the firmware).
    NoRebootStuck,
}

/// Whether the timer can be started: `cnt` is `TCO1_CNT` as found.
pub fn startable(cnt: u16) -> Result<(), Refusal> {
    if cnt & CNT_LOCK != 0 && cnt & CNT_HALT != 0 {
        return Err(Refusal::LockedHalted);
    }
    Ok(())
}

#[cfg(target_os = "uefi")]
pub use hw::*;

#[cfg(target_os = "uefi")]
mod hw {
    use super::*;
    use core::sync::atomic::{AtomicBool, AtomicU16, AtomicU32, AtomicU64, Ordering};
    use x86_64::instructions::port::Port;

    /// The TCO block found at boot (0: none).
    static TCOBASE: AtomicU16 = AtomicU16::new(0);
    /// `PMBASE` (for `SMI_EN`).
    static PMBASE: AtomicU16 = AtomicU16::new(0);
    /// `RCBA` (physical, 0: none).
    static RCBA: AtomicU64 = AtomicU64::new(0);
    /// `GCS` and `SMI_EN` as found, put back when the watchdog is disarmed.
    static GCS_FOUND: AtomicU32 = AtomicU32::new(0);
    static SMI_FOUND: AtomicU32 = AtomicU32::new(0);
    /// The watchdog runs (Hydra started it).
    static ARMED: AtomicBool = AtomicBool::new(false);
    /// The start value in use.
    static TICKS: AtomicU16 = AtomicU16::new(0);
    /// Reloads since it was armed.
    pub static FEEDS: AtomicU64 = AtomicU64::new(0);
    /// `TCO2_STS` as found at boot (the last reset's cause).
    static STS2_AT_BOOT: AtomicU16 = AtomicU16::new(0);
    /// A text line about what was found, for `/run/hydra/watchdog` and the report.
    static FOUND_TEXT: spin::Mutex<alloc::string::String> = spin::Mutex::new(alloc::string::String::new());

    fn inw(port: u16) -> u16 {
        unsafe { Port::<u16>::new(port).read() }
    }
    fn outw(port: u16, v: u16) {
        unsafe { Port::<u16>::new(port).write(v) }
    }
    fn inl(port: u16) -> u32 {
        unsafe { Port::<u32>::new(port).read() }
    }
    fn outl(port: u16, v: u32) {
        unsafe { Port::<u32>::new(port).write(v) }
    }
    fn gcs_ptr() -> Option<*mut u32> {
        let r = RCBA.load(Ordering::Relaxed);
        (r != 0).then(|| crate::memory::frame_allocator::phys_to_virt(r + GCS) as *mut u32)
    }
    fn gcs_read() -> Option<u32> {
        gcs_ptr().map(|p| unsafe { core::ptr::read_volatile(p) })
    }
    fn gcs_write(v: u32) {
        if let Some(p) = gcs_ptr() {
            unsafe { core::ptr::write_volatile(p, v) }
        }
    }

    /// Looks for the TCO block (PCI configuration only, nothing changed). Returns whether
    /// there is one; logs a line either way.
    pub fn probe() -> bool {
        use crate::arch::pci::pci_read_u32;
        let id = pci_read_u32(0, 31, 0, 0);
        let class = pci_read_u32(0, 31, 0, 8) >> 16;
        let (vendor, device) = (id as u16, (id >> 16) as u16);
        let text = if vendor != 0x8086 || class != 0x0601 {
            alloc::format!("no watchdog: no Intel LPC bridge at 0:31.0 ({:04x}:{:04x})", vendor, device)
        } else if !known_lpc(device) {
            alloc::format!("no watchdog: unknown chipset (LPC bridge 8086:{:04x})", device)
        } else {
            match pmbase(pci_read_u32(0, 31, 0, 0x40), pci_read_u32(0, 31, 0, 0x44)) {
                None => alloc::format!("no watchdog: the ACPI I/O range of 8086:{:04x} is off", device),
                Some(pm) => {
                    let tco = pm + TCO_FROM_PMBASE;
                    PMBASE.store(pm, Ordering::Relaxed);
                    if let Some(r) = rcba(pci_read_u32(0, 31, 0, 0xF0)) {
                        RCBA.store(r, Ordering::Relaxed);
                    }
                    let sts2 = inw(tco + TCO2_STS);
                    STS2_AT_BOOT.store(sts2, Ordering::Relaxed);
                    // SECOND_TO is sticky (resume well) and cleared by writing 1: cleared now,
                    // so the next boot reports only a reset that happens after this one
                    if sts2 & STS2_SECOND_TO != 0 {
                        outw(tco + TCO2_STS, STS2_SECOND_TO);
                    }
                    TCOBASE.store(tco, Ordering::Release);
                    let cnt = inw(tco + TCO1_CNT);
                    alloc::format!(
                        "TCO watchdog found (LPC 8086:{:04x}, TCOBASE {:#x}, RCBA {:#x}, timer {}{}); {}",
                        device,
                        tco,
                        RCBA.load(Ordering::Relaxed),
                        if cnt & CNT_HALT != 0 { "halted" } else { "running" },
                        if cnt & CNT_LOCK != 0 { ", locked" } else { "" },
                        last_reset_text(sts2)
                    )
                }
            }
        };
        crate::kprintln!("[watchdog] {}", text);
        *FOUND_TEXT.lock() = text;
        TCOBASE.load(Ordering::Acquire) != 0
    }

    /// Whether a TCO block was found.
    pub fn present() -> bool {
        TCOBASE.load(Ordering::Acquire) != 0
    }

    /// Whether the watchdog runs.
    pub fn armed() -> bool {
        ARMED.load(Ordering::Acquire)
    }

    /// Whether the last restart was a watchdog reset (as found at boot).
    pub fn last_reset_was_watchdog() -> bool {
        STS2_AT_BOOT.load(Ordering::Relaxed) & STS2_SECOND_TO != 0
    }

    /// The line [`probe`] logged.
    pub fn found_text() -> alloc::string::String {
        FOUND_TEXT.lock().clone()
    }

    /// The seconds from a reload to the reset (0 when not armed).
    pub fn timeout_s() -> u64 {
        if armed() {
            reset_after_s(TICKS.load(Ordering::Relaxed))
        } else {
            0
        }
    }

    /// Starts the watchdog: a reset `hang_s` seconds after the last [`feed`]. Logs the
    /// outcome; `false` when it could not be armed.
    pub fn arm(hang_s: u64) -> bool {
        let tco = TCOBASE.load(Ordering::Acquire);
        if tco == 0 {
            return false;
        }
        let cnt = inw(tco + TCO1_CNT);
        if let Err(why) = startable(cnt) {
            crate::kprintln!("[watchdog] not armed: {:?} (TCO1_CNT {:#06x})", why, cnt);
            return false;
        }
        // NO_REBOOT off (the second timeout resets the machine)
        let Some(gcs) = gcs_read() else {
            crate::kprintln!("[watchdog] not armed: no chipset configuration registers (RCBA off)");
            return false;
        };
        GCS_FOUND.store(gcs, Ordering::Relaxed);
        gcs_write(gcs & !GCS_NO_REBOOT);
        if gcs_read().is_none_or(|v| v & GCS_NO_REBOOT != 0) {
            gcs_write(gcs);
            crate::kprintln!("[watchdog] not armed: {:?} (GCS {:#010x})", Refusal::NoRebootStuck, gcs);
            return false;
        }
        // No SMI at the first timeout (a firmware handler could clear TIMEOUT)
        let pm = PMBASE.load(Ordering::Relaxed);
        let smi = inl(pm + SMI_EN);
        SMI_FOUND.store(smi, Ordering::Relaxed);
        if smi & SMI_TCO_EN != 0 {
            outl(pm + SMI_EN, smi & !SMI_TCO_EN);
        }
        let ticks = ticks_for(hang_s);
        TICKS.store(ticks, Ordering::Relaxed);
        outw(tco + TCO_TMR, tmr_value(inw(tco + TCO_TMR), ticks));
        outw(tco + TCO_RLD, 1);
        outw(tco + TCO1_STS, STS1_TIMEOUT);
        outw(tco + TCO2_STS, STS2_SECOND_TO | STS2_BOOT);
        outw(tco + TCO1_CNT, cnt_value(cnt, true));
        let now = inw(tco + TCO1_CNT);
        if now & CNT_HALT != 0 {
            crate::kprintln!("[watchdog] not armed: the timer stayed halted (TCO1_CNT {:#06x})", now);
            gcs_write(gcs);
            // and the firmware's TCO SMI back as it was
            if smi & SMI_TCO_EN != 0 {
                outl(pm + SMI_EN, inl(pm + SMI_EN) | SMI_TCO_EN);
            }
            return false;
        }
        ARMED.store(true, Ordering::Release);
        crate::kprintln!("[watchdog] armed: the machine resets {} s after the last sign of health (TCO_TMR {} ticks)", reset_after_s(ticks), ticks);
        true
    }

    /// Reloads the timer (and clears a first timeout).
    pub fn feed() {
        let tco = TCOBASE.load(Ordering::Acquire);
        if tco == 0 || !armed() {
            return;
        }
        outw(tco + TCO_RLD, 1);
        outw(tco + TCO1_STS, STS1_TIMEOUT);
        FEEDS.fetch_add(1, Ordering::Relaxed);
    }

    /// The last reload before a panic's or a failed trial's restart: the longest start value
    /// ([`MAX_TICKS`], about 20 minutes to the reset), so the wait and the reset steps stay
    /// covered while a kernel that halts or re-arms the timer early has all the time it
    /// needs. Only when armed. Safe with interrupts off (port writes only).
    pub fn reload_long() {
        let tco = TCOBASE.load(Ordering::Acquire);
        if tco == 0 || !armed() {
            return;
        }
        outw(tco + TCO_TMR, tmr_value(inw(tco + TCO_TMR), MAX_TICKS));
        TICKS.store(MAX_TICKS, Ordering::Relaxed);
        outw(tco + TCO_RLD, 1);
        outw(tco + TCO1_STS, STS1_TIMEOUT);
    }

    /// Stops the timer and puts `NO_REBOOT` and the SMI enable back as they were (an orderly
    /// power-off or restart, or `hydra-watchdog off`). Safe with interrupts off.
    pub fn disarm() {
        let tco = TCOBASE.load(Ordering::Acquire);
        if tco == 0 || !ARMED.swap(false, Ordering::AcqRel) {
            return;
        }
        outw(tco + TCO1_CNT, cnt_value(inw(tco + TCO1_CNT), false));
        outw(tco + TCO1_STS, STS1_TIMEOUT);
        gcs_write(GCS_FOUND.load(Ordering::Relaxed));
        let pm = PMBASE.load(Ordering::Relaxed);
        let smi = SMI_FOUND.load(Ordering::Relaxed);
        if smi & SMI_TCO_EN != 0 {
            outl(pm + SMI_EN, inl(pm + SMI_EN) | SMI_TCO_EN);
        }
    }

    /// A timer the firmware left running while Hydra does not want the watchdog: halted
    /// (when not locked), so a normal boot never resets by surprise.
    pub fn halt_if_running() {
        let tco = TCOBASE.load(Ordering::Acquire);
        if tco == 0 || armed() {
            return;
        }
        let cnt = inw(tco + TCO1_CNT);
        if cnt & CNT_HALT == 0 {
            outw(tco + TCO_RLD, 1);
            outw(tco + TCO1_CNT, cnt_value(cnt, false));
            crate::kprintln!("[watchdog] the firmware left the timer running: halted{}", if inw(tco + TCO1_CNT) & CNT_HALT == 0 { " (failed: locked)" } else { "" });
        }
    }
}
