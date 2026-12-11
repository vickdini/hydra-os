//! The TCO watchdog's register arithmetic (`src/arch/tco.rs`), against the ICH9 / 8-series
//! datasheet values.

use crate::arch::tco::*;

#[test]
fn known_bridges() {
    assert!(known_lpc(0x2918)); // QEMU q35 (ICH9)
    assert!(known_lpc(0x9C43)); // Lynx Point-LP (the NUC)
    assert!(known_lpc(0x8C4E));
    assert!(known_lpc(0x27B8));
    assert!(!known_lpc(0x7000)); // PIIX3 (QEMU pc)
    assert!(!known_lpc(0xA143)); // 100 series: TCO moved to the SMBus device
    assert!(!known_lpc(0xFFFF));
}

#[test]
fn pmbase_needs_decode_on() {
    // ABASE 0x600 | I/O bit, ACPI_CNTL ACPI_EN (bit 7)
    assert_eq!(pmbase(0x601, 0x80), Some(0x600));
    assert_eq!(pmbase(0x1801, 0xA0), Some(0x1800));
    assert_eq!(pmbase(0x601, 0x00), None, "ACPI decode off");
    assert_eq!(pmbase(0x600, 0x80), None, "not an I/O base");
    assert_eq!(pmbase(0x001, 0x80), None, "base 0");
    // bits 6:1 are not part of the base
    assert_eq!(pmbase(0x67F, 0x80), Some(0x600));
    assert_eq!(pmbase(0x600 | 1, 0x80).unwrap() + TCO_FROM_PMBASE, 0x660);
}

#[test]
fn rcba_needs_enable() {
    assert_eq!(rcba(0xFED1_C001), Some(0xFED1_C000));
    assert_eq!(rcba(0xFED1_C000), None);
    assert_eq!(rcba(0x0000_0001), None);
    assert_eq!(rcba(0xFED1_FFFF), Some(0xFED1_C000));
}

#[test]
fn ticks_are_half_the_time() {
    // 60 s: two runs of 30 s = 50 ticks of 0.6 s
    assert_eq!(ticks_for(60), 50);
    assert_eq!(reset_after_s(50), 60);
    assert_eq!(ticks_for(61), 51); // rounded up
    assert_eq!(ticks_for(0), MIN_TICKS);
    assert_eq!(ticks_for(1), MIN_TICKS);
    assert_eq!(ticks_for(100_000), MAX_TICKS);
    assert_eq!(ticks_for(u64::MAX), MAX_TICKS);
    for s in [10, 30, 60, 120, 600, 1200] {
        let t = ticks_for(s);
        assert!(reset_after_s(t) >= s.min(reset_after_s(MAX_TICKS)) && reset_after_s(t) <= s + 2, "{} s -> {} ticks", s, t);
    }
}

#[test]
fn tmr_keeps_reserved_bits() {
    assert_eq!(tmr_value(0x0004, 50), 50);
    assert_eq!(tmr_value(0xFC00 | 0x3FF, 50), 0xFC00 | 50);
    assert_eq!(tmr_value(0, 0xFFFF), 0x3FF);
}

#[test]
fn cnt_changes_only_halt_and_never_raises_nmi() {
    let cur = CNT_HALT | CNT_NMI_NOW | 0x0200;
    let run = cnt_value(cur, true);
    assert_eq!(run & CNT_HALT, 0);
    assert_eq!(run & CNT_NMI_NOW, 0);
    assert_eq!(run & 0x0200, 0x0200);
    let stop = cnt_value(CNT_NMI_NOW, false);
    assert_eq!(stop, CNT_HALT);
    assert_eq!(cnt_value(CNT_LOCK, true), CNT_LOCK);
}

#[test]
fn last_reset_cause() {
    assert!(last_reset_text(STS2_SECOND_TO).contains("was a watchdog reset"));
    assert!(last_reset_text(STS2_SECOND_TO | STS2_BOOT).contains("was a watchdog reset"));
    assert!(last_reset_text(0).contains("not"));
    assert!(last_reset_text(STS2_BOOT).contains("not"));
}

#[test]
fn locked_halted_timer_is_refused() {
    assert_eq!(startable(CNT_LOCK | CNT_HALT), Err(Refusal::LockedHalted));
    assert_eq!(startable(CNT_LOCK), Ok(()), "locked running: it can be fed");
    assert_eq!(startable(CNT_HALT), Ok(()));
    assert_eq!(startable(0), Ok(()));
}
