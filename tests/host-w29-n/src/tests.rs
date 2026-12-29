use crate::acpi_s5::{civil_from_unix, rtc_needs_write};
use crate::rxwatch::{Action, Replug, RxWatch, HZ, MIN_TX, SILENT_TICKS};

#[test]
fn replug_after_wake_with_nothing_received_reinits_once() {
    let mut r = Replug::default();
    r.wake();
    assert!(!r.link(false)); // the wake's own link down
    assert!(!r.link(true)); // first link up after the set-up
    assert!(!r.link(false)); // the cable pulled
    assert!(r.link(true)); // put back: re-init
    r.reinit();
    // the re-init's own link change, and a second replug, do nothing more this wake
    assert!(!r.link(true));
    assert!(!r.link(false));
    assert!(!r.link(true));
    // the next wake arms it again
    r.wake();
    assert!(!r.link(true));
    assert!(!r.link(false));
    assert!(r.link(true));
}

#[test]
fn replug_with_frames_received_or_at_boot_does_nothing() {
    let mut r = Replug::default();
    r.wake();
    r.link(true);
    r.received();
    r.link(false);
    assert!(!r.link(true), "the path worked: a replug is a replug");
    let mut boot = Replug::default(); // no wake: the boot's set-up
    boot.link(true);
    boot.link(false);
    assert!(!boot.link(true));
}

#[test]
fn replug_needs_an_up_before_the_down() {
    let mut r = Replug::default();
    r.wake();
    // link down, then the first up: no replug
    assert!(!r.link(false));
    assert!(!r.link(true));
}

#[test]
fn watchdog_counts_stalled_transmits_as_frames_out() {
    // w29-n: transmit() calls sent(1) for a frame that timed out too: a dead path that also
    // stalls the transmit side is still seen
    let mut w = RxWatch::new(0);
    assert_eq!(w.check(0, true, true, 0), Action::Fine); // the link seen up
    for _ in 0..MIN_TX {
        w.sent(1);
    }
    let a = w.check(SILENT_TICKS + HZ, true, true, 0);
    assert!(matches!(a, Action::Reinit { attempt: 1, .. }), "{:?}", a);
}

#[test]
fn civil_dates() {
    assert_eq!(civil_from_unix(0), (1970, 1, 1, 0, 0, 0, 5));
    // 2026-12-29 08:10:41 UTC, a Tuesday (3)
    assert_eq!(civil_from_unix(1_798_531_841), (2026, 12, 29, 8, 10, 41, 3));
    // 2000-02-29 (a leap day), 2100-03-01
    assert_eq!(civil_from_unix(951_782_400), (2000, 2, 29, 0, 0, 0, 3));
    assert_eq!(civil_from_unix(4_107_542_400), (2100, 3, 1, 0, 0, 0, 2));
    // the last second of a year
    assert_eq!(civil_from_unix(1_798_761_599), (2026, 12, 31, 23, 59, 59, 5));
}

#[test]
fn rtc_written_only_when_off() {
    assert!(!rtc_needs_write(1000, 1000));
    assert!(!rtc_needs_write(1002, 1000));
    assert!(!rtc_needs_write(998, 1000));
    assert!(rtc_needs_write(1000 + 3600, 1000)); // local time CET read as UTC
    assert!(rtc_needs_write(1000, 1004));
}
