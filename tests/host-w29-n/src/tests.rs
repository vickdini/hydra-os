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

// ---------------------------------------------------------------------------------------
// w30-n: the PCH NVM through the flash registers (pchnvm.rs)
// ---------------------------------------------------------------------------------------

mod nvm {
    use crate::pchnvm::*;

    /// A flash part behind the ICH flash registers: HSFSTS's done/error/log bits are write-1-
    /// to-clear; FLCGO in HSFCTL runs a read cycle of HSFCTL's byte count at FADDR.
    struct FakeFlash {
        bytes: Vec<u8>,
        gfpreg: u32,
        hsfsts: u16,
        hsfctl: u16,
        faddr: u32,
        fdata0: u32,
        /// cycles that end in FCERR before one works
        errors: u32,
        cycles: u32,
        clock: u64,
    }

    impl FakeFlash {
        fn new(gfpreg: u32, bytes: Vec<u8>) -> Self {
            FakeFlash { bytes, gfpreg, hsfsts: HSFSTS_FLDESVALID, hsfctl: 0, faddr: 0, fdata0: 0, errors: 0, cycles: 0, clock: 0 }
        }
    }

    impl Flash for FakeFlash {
        fn r16(&mut self, off: usize) -> u16 {
            match off {
                ICH_FLASH_HSFSTS => self.hsfsts,
                ICH_FLASH_HSFCTL => self.hsfctl,
                _ => 0xFFFF,
            }
        }
        fn w16(&mut self, off: usize, v: u16) {
            match off {
                ICH_FLASH_HSFSTS => self.hsfsts &= !(v & (HSFSTS_FLCDONE | HSFSTS_FLCERR | HSFSTS_DAEL)),
                ICH_FLASH_HSFCTL => {
                    self.hsfctl = v & !HSFCTL_FLCGO;
                    if v & HSFCTL_FLCGO != 0 {
                        self.cycles += 1;
                        assert_eq!((v & HSFCTL_FLCYCLE_MASK) >> HSFCTL_FLCYCLE_SHIFT, ICH_CYCLE_READ);
                        if self.errors > 0 {
                            self.errors -= 1;
                            self.hsfsts |= HSFSTS_FLCDONE | HSFSTS_FLCERR;
                            return;
                        }
                        let n = ((v & HSFCTL_FLDBCOUNT_MASK) >> HSFCTL_FLDBCOUNT_SHIFT) as usize + 1;
                        let mut d = 0u32;
                        for k in 0..n {
                            d |= (*self.bytes.get(self.faddr as usize + k).unwrap_or(&0xFF) as u32) << (8 * k);
                        }
                        self.fdata0 = d;
                        self.hsfsts |= HSFSTS_FLCDONE;
                    }
                }
                _ => {}
            }
        }
        fn r32(&mut self, off: usize) -> u32 {
            match off {
                ICH_FLASH_GFPREG => self.gfpreg,
                ICH_FLASH_FDATA0 => self.fdata0,
                _ => u32::MAX,
            }
        }
        fn w32(&mut self, off: usize, v: u32) {
            if off == ICH_FLASH_FADDR {
                self.faddr = v;
            }
        }
        fn now_us(&mut self) -> u64 {
            self.clock += 1;
            self.clock
        }
        fn delay_us(&mut self, us: u64) {
            self.clock += us;
        }
    }

    /// A flash with the GbE region at sector 1..2 (2 sectors: 4 KiB a bank), `bank` valid
    /// (its word 0x13's high byte 0x80), the words given at their word offsets of that bank.
    fn flash_with(bank: usize, words: &[(u32, u16)]) -> FakeFlash {
        let mut bytes = vec![0xFFu8; 3 * 4096];
        let region = 4096;
        let bank_base = region + bank * 4096;
        // bank 0 invalid unless it is the one (high byte of word 0x13: 0xFF has bits 7:6 = 11)
        bytes[bank_base + 0x13 * 2 + 1] = 0x80;
        for &(w, v) in words {
            let at = bank_base + w as usize * 2;
            bytes[at] = v as u8;
            bytes[at + 1] = (v >> 8) as u8;
        }
        // GFPREG: base sector 1, end sector 2
        FakeFlash::new(2 << 16 | 1, bytes)
    }

    #[test]
    fn gfpreg_gives_the_region_and_bank_size() {
        let mut f = flash_with(0, &[]);
        let n = Nvm::init(&mut f).unwrap();
        assert_eq!(n, Nvm { base: 4096, bank_words: 2048 });
        assert_eq!(Nvm::init(&mut FakeFlash::new(u32::MAX, vec![])), None, "no flash registers");
    }

    #[test]
    fn words_come_from_the_valid_bank() {
        for bank in [0, 1] {
            let mut f = flash_with(bank, &[(0x40, 0xBEEF), (0x41, 0x1234)]);
            let n = Nvm::init(&mut f).unwrap();
            assert_eq!(n.bank(&mut f), Some(bank as u32));
            assert_eq!(n.read_word(&mut f, 0x40), Some(0xBEEF));
            assert_eq!(n.read_word(&mut f, 0x41), Some(0x1234));
        }
        // no valid bank: bank 0, as the shared code assumes
        let mut f = flash_with(0, &[(0x40, 0xBEEF)]);
        f.bytes[4096 + 0x13 * 2 + 1] = 0x00;
        let n = Nvm::init(&mut f).unwrap();
        assert_eq!(n.bank(&mut f), None);
        assert_eq!(n.read_word(&mut f, 0x40), Some(0xBEEF));
        assert_eq!(n.read_word(&mut f, E1000_SHADOW_RAM_WORDS), None, "past the NVM's words");
    }

    #[test]
    fn a_flash_error_is_retried_then_given_up() {
        let mut f = flash_with(0, &[(0x40, 0xBEEF)]);
        let n = Nvm::init(&mut f).unwrap();
        f.errors = 3;
        assert_eq!(n.read_data(&mut f, 0x80, 2), Some(0xBEEF), "FCERR: the sequence again");
        f.errors = 100;
        let before = f.cycles;
        assert_eq!(n.read_data(&mut f, 0x80, 2), None);
        assert_eq!(f.cycles - before, ICH_FLASH_CYCLE_REPEAT_COUNT + 1, "the shared code's repeat count");
        // no valid flash descriptor: no cycle at all
        f.errors = 0;
        f.hsfsts &= !HSFSTS_FLDESVALID;
        let before = f.cycles;
        assert_eq!(n.read_data(&mut f, 0x80, 2), None);
        assert_eq!(f.cycles, before);
    }

    #[test]
    fn the_extended_configuration_keeps_the_page_for_the_writes_after_it() {
        // entries (data, register): page 769 selected (769 << 5), then two writes on it, a
        // page 0 write
        let region = [(769u16 << 5, 0x1F), (0x1234, 17), (0x00AB, 23), (0, 0x1F), (0x5555, 4)];
        let mut words = std::collections::BTreeMap::new();
        for (i, (d, r)) in region.iter().enumerate() {
            words.insert(0x100 + i as u32 * 2, *d);
            words.insert(0x100 + i as u32 * 2 + 1, *r);
        }
        let w = lcd_entries(|a| words.get(&a).copied(), 0x100, region.len() as u32).unwrap();
        assert_eq!(w, vec![(769, 17, 0x1234), (769, 23, 0x00AB), (0, 4, 0x5555)]);
        // a word that cannot be read: nothing
        assert_eq!(lcd_entries(|a| if a == 0x103 { None } else { words.get(&a).copied() }, 0x100, 5), None);
        // read through the flash: EXTCNF_CTRL's pointer is in dwords (word 2 * pointer)
        let flat: Vec<(u32, u16)> = words.iter().map(|(a, v)| (*a, *v)).collect();
        let mut f = flash_with(1, &flat);
        let n = Nvm::init(&mut f).unwrap();
        let w2 = lcd_entries(|a| n.read_word(&mut f, a), 0x80 << 1, 5).unwrap();
        assert_eq!(w2, w);
    }
}
