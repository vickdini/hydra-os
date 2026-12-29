use crate::acpi_s5::{adjtime_says_local, civil_from_unix, fadt_century, rtc_hour_decode, rtc_hour_encode, rtc_needs_write};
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

#[test]
fn adjtime_local_or_utc() {
    assert!(adjtime_says_local(b"0.0 0 0.0\n0\nLOCAL\n"));
    assert!(adjtime_says_local(b"0.0 0 0.0\n0\nLOCAL"));
    assert!(!adjtime_says_local(b"0.0 0 0.0\n0\nUTC\n"));
    assert!(!adjtime_says_local(b"0.0 0 0.0\n0\n"));
    assert!(!adjtime_says_local(b""));
}

#[test]
fn fadt_century_field() {
    let mut t = [0u8; 120];
    t[..4].copy_from_slice(b"FACP");
    assert_eq!(fadt_century(&t), 0);
    t[108] = 0x32;
    assert_eq!(fadt_century(&t), 0x32);
    assert_eq!(fadt_century(&t[..100]), 0);
    t[..4].copy_from_slice(b"APIC");
    assert_eq!(fadt_century(&t), 0);
}

#[test]
fn twelve_hour_mode_round_trip() {
    // 12 AM is hour 0, 12 PM hour 12 (review 1: the read paths used to give 12 for 12 AM)
    for h in 0..24u8 {
        for bcd in [false, true] {
            assert_eq!(rtc_hour_decode(rtc_hour_encode(h, bcd, false), bcd, false), h, "h {} bcd {}", h, bcd);
        }
    }
    assert_eq!(rtc_hour_decode(0x12, true, false), 0); // 12 AM, BCD
    assert_eq!(rtc_hour_decode(0x92, true, false), 12); // 12 PM, BCD
}

// w29-n review 3: the PCH PHY's reachable sequence never leaves the MAC forced to SMBus
mod pch_reachable {
    use crate::pchseq::{make_reachable, PhyBus};

    /// A fake PCH: the PHY answers in the modes listed; `fw`: management firmware (the
    /// accessible check then leaves SMBus alone).
    struct Fake {
        smbus: bool,
        toggled: bool,
        blocked: bool,
        fw: bool,
        /// answers with the MAC on PCIe (before / after the toggle), on SMBus
        pcie: bool,
        pcie_after_toggle: bool,
        smb: bool,
        log: Vec<&'static str>,
    }
    impl Fake {
        fn new() -> Self {
            Fake { smbus: false, toggled: false, blocked: false, fw: true, pcie: false, pcie_after_toggle: false, smb: false, log: vec![] }
        }
    }
    impl PhyBus for Fake {
        fn accessible(&mut self) -> Option<u32> {
            let ok = if self.smbus { self.smb } else if self.toggled { self.pcie_after_toggle } else { self.pcie };
            self.log.push(if self.smbus { "probe smbus" } else { "probe pcie" });
            if ok && !self.fw {
                self.smbus = false;
            }
            ok.then_some(0x0141_0C90)
        }
        fn force_smbus(&mut self, on: bool) {
            self.smbus = on;
        }
        fn sleep_ms(&mut self, _ms: u64) {}
        fn reset_blocked(&mut self) -> bool {
            self.blocked
        }
        fn toggle_lanphypc(&mut self) {
            self.toggled = true;
            self.log.push("toggle");
        }
    }

    #[test]
    fn answers_at_once_unchanged() {
        let mut f = Fake::new();
        f.pcie = true;
        let (id, how) = make_reachable(&mut f);
        assert!(id.is_some());
        assert_eq!(how, "answers");
        assert_eq!(f.log, vec!["probe pcie"]);
        assert!(!f.smbus);
    }

    /// The fake, but a PHY that answered through SMBus answers on PCIe from then on.
    struct Settles(Fake);
    impl PhyBus for Settles {
        fn accessible(&mut self) -> Option<u32> {
            let r = self.0.accessible();
            if r.is_some() && self.0.smbus {
                self.0.pcie = true;
            }
            r
        }
        fn force_smbus(&mut self, on: bool) {
            self.0.force_smbus(on)
        }
        fn sleep_ms(&mut self, ms: u64) {
            self.0.sleep_ms(ms)
        }
        fn reset_blocked(&mut self) -> bool {
            self.0.reset_blocked()
        }
        fn toggle_lanphypc(&mut self) {
            self.0.toggle_lanphypc()
        }
    }

    #[test]
    fn answers_through_smbus_with_firmware_then_on_pcie() {
        // the review's case: ME running, the PHY answers only once the MAC is forced; the MAC
        // must not stay forced (it was: no data path on the NUC's first start)
        let mut f = Fake::new();
        f.smb = true;
        let mut w = Settles(f);
        let (id, how) = make_reachable(&mut w);
        assert!(id.is_some());
        assert_eq!(how, "answers after the SMBus switch (MAC back out of SMBus)");
        assert!(!w.0.smbus, "the MAC left forced to SMBus");
        assert_eq!(w.0.log, vec!["probe pcie", "probe smbus", "probe pcie"]);
    }

    #[test]
    fn answers_only_on_smbus_falls_through_to_the_toggle() {
        let mut f = Fake::new();
        f.smb = true;
        f.pcie_after_toggle = true;
        let (id, how) = make_reachable(&mut f);
        assert!(id.is_some());
        assert_eq!(how, "answers after a LANPHYPC toggle");
        assert_eq!(f.log, vec!["probe pcie", "probe smbus", "probe pcie", "toggle", "probe pcie"]);
        assert!(!f.smbus);
    }

    #[test]
    fn blocked_leaves_the_mac_unforced() {
        let mut f = Fake::new();
        f.blocked = true;
        let (id, _) = make_reachable(&mut f);
        assert!(id.is_none());
        assert!(!f.smbus);
        assert!(!f.log.contains(&"toggle"));
    }

    #[test]
    fn toggle_then_probed_with_the_mac_unforced() {
        let mut f = Fake::new();
        f.pcie_after_toggle = true;
        let (id, _) = make_reachable(&mut f);
        assert!(id.is_some());
        assert_eq!(f.log, vec!["probe pcie", "probe smbus", "toggle", "probe pcie"]);
        assert!(!f.smbus);
        let mut g = Fake::new();
        let (id, how) = make_reachable(&mut g);
        assert!(id.is_none());
        assert_eq!(how, "does not answer after a LANPHYPC toggle");
        assert!(!g.smbus);
    }

    #[test]
    fn without_firmware_the_smbus_answer_unforces_itself() {
        let mut f = Fake::new();
        f.fw = false;
        f.smb = true;
        f.pcie = false;
        f.pcie_after_toggle = true;
        let (id, _) = make_reachable(&mut f);
        assert!(id.is_some());
        assert!(!f.smbus);
    }
}
