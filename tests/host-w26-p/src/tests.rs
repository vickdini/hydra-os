//! Group 26-P: the sleep path's plain logic (docs/sleep-power.md).
use crate::acpi_s5::*;

/// A FADT of `len` bytes with its header.
fn fadt(len: usize) -> Vec<u8> {
    let mut t = vec![0u8; len];
    t[..4].copy_from_slice(b"FACP");
    t[4..8].copy_from_slice(&(len as u32).to_le_bytes());
    t
}

fn put32(t: &mut [u8], at: usize, v: u32) {
    t[at..at + 4].copy_from_slice(&v.to_le_bytes());
}

fn put64(t: &mut [u8], at: usize, v: u64) {
    t[at..at + 8].copy_from_slice(&v.to_le_bytes());
}

#[test]
fn fadt_sleep_registers_acpi1() {
    // QEMU q35's values: FACS 32-bit, PM1a event block 0x600 (4 bytes), GPE0 0x620 (16)
    let mut t = fadt(116);
    put32(&mut t, 36, 0x7FFE_0000);
    t[46] = 9;
    put32(&mut t, 56, 0x600);
    put32(&mut t, 80, 0x620);
    t[88] = 4;
    t[92] = 16;
    put32(&mut t, 112, 0x0000_04A5);
    let r = parse_fadt_sleep(&t).unwrap();
    assert_eq!(r.facs, 0x7FFE_0000);
    assert_eq!(r.sci_int, 9);
    assert_eq!(r.pm1a_evt, 0x600);
    assert_eq!(r.pm1b_evt, 0);
    assert_eq!(r.gpe0, 0x620);
    assert_eq!(r.pm1_evt_len, 4);
    assert_eq!(r.gpe0_len, 16);
    assert_eq!(r.flags, 0x4A5);
}

#[test]
fn fadt_sleep_registers_extended_fields() {
    // ACPI 2.0+: X_FIRMWARE_CTRL wins; the extended event blocks fill in empty 32-bit ones
    let mut t = fadt(244);
    put32(&mut t, 36, 0x1000);
    put64(&mut t, 132, 0x1_2345_6000);
    t[148] = 1; // X_PM1a_EVT_BLK: I/O space
    put64(&mut t, 152, 0x1800);
    t[160] = 1;
    put64(&mut t, 164, 0x1900);
    t[220] = 1;
    put64(&mut t, 224, 0x1880);
    t[88] = 4;
    let r = parse_fadt_sleep(&t).unwrap();
    assert_eq!(r.facs, 0x1_2345_6000);
    assert_eq!(r.pm1a_evt, 0x1800);
    assert_eq!(r.pm1b_evt, 0x1900);
    assert_eq!(r.gpe0, 0x1880);
    // A 32-bit block that is set is kept
    put32(&mut t, 56, 0x400);
    assert_eq!(parse_fadt_sleep(&t).unwrap().pm1a_evt, 0x400);
    // Memory-space extended blocks (address space 0) are not taken as ports
    let mut u = fadt(244);
    u[148] = 0;
    put64(&mut u, 152, 0xFED0_0000);
    assert_eq!(parse_fadt_sleep(&u).unwrap().pm1a_evt, 0);
}

#[test]
fn fadt_sleep_rejects_other_tables() {
    let mut t = fadt(116);
    t[..4].copy_from_slice(b"APIC");
    assert!(parse_fadt_sleep(&t).is_none());
    assert!(parse_fadt_sleep(&fadt(100)).is_none());
}

/// A DSDT with `body` after its 36-byte header.
fn dsdt(body: &[u8]) -> Vec<u8> {
    let mut t = vec![0u8; 36];
    t[..4].copy_from_slice(b"DSDT");
    t.extend_from_slice(body);
    t
}

#[test]
fn s3_from_the_dsdt() {
    // Name (_S3, Package (0x04) { One, One, Zero, Zero }) (QEMU: SLP_TYP 1)
    let t = dsdt(&[0x08, b'_', b'S', b'3', b'_', 0x12, 0x06, 0x04, 0x01, 0x01, 0x00, 0x00]);
    assert_eq!(sleep_types(&t, b"_S3_"), Some((1, 1)));
    // BytePrefix values (Intel PCHs: 5 for S3), and \_S3 written with the root prefix
    let t = dsdt(&[0x08, b'\\', b'_', b'S', b'3', b'_', 0x12, 0x08, 0x04, 0x0A, 0x05, 0x0A, 0x05, 0x00, 0x00]);
    assert_eq!(sleep_types(&t, b"_S3_"), Some((5, 5)));
    // Only the masked 3 bits count
    let t = dsdt(&[0x08, b'_', b'S', b'3', b'_', 0x12, 0x06, 0x04, 0x0A, 0x0D, 0x00, 0x00]);
    assert_eq!(sleep_types(&t, b"_S3_"), Some((5, 0)));
    // _S3 absent (QEMU with disable_s3=1): only _S5
    let t = dsdt(&[0x08, b'_', b'S', b'5', b'_', 0x12, 0x06, 0x04, 0x00, 0x00, 0x00, 0x00]);
    assert_eq!(sleep_types(&t, b"_S3_"), None);
    assert_eq!(sleep_types(&t, b"_S5_"), Some((0, 0)));
    // A reference to _S3 (not a Name) is skipped
    let t = dsdt(&[0x70, b'_', b'S', b'3', b'_', 0x60, 0x08, b'_', b'S', b'3', b'_', 0x12, 0x06, 0x04, 0x01, 0x01, 0x00, 0x00]);
    assert_eq!(sleep_types(&t, b"_S3_"), Some((1, 1)));
    // A truncated table does not panic
    let t = dsdt(&[0x08, b'_', b'S', b'3', b'_', 0x12, 0x06]);
    assert_eq!(sleep_types(&t, b"_S3_"), None);
}

#[test]
fn facs_check() {
    let mut f = vec![0u8; 64];
    f[..4].copy_from_slice(b"FACS");
    put32(&mut f, FACS_LENGTH, 64);
    assert!(facs_ok(&f));
    put32(&mut f, FACS_LENGTH, 16);
    assert!(!facs_ok(&f));
    f[0] = b'X';
    put32(&mut f, FACS_LENGTH, 64);
    assert!(!facs_ok(&f));
    assert!(!facs_ok(&f[..20]));
    assert_eq!((FACS_WAKING_VECTOR, FACS_X_WAKING_VECTOR), (12, 24));
}

#[test]
fn pm1_ports_and_bits() {
    assert_eq!(pm1_status_enable(0x600, 4), Some((0x600, 0x602)));
    assert_eq!(pm1_status_enable(0x1800, 8), Some((0x1800, 0x1804)));
    assert_eq!(pm1_status_enable(0, 4), None);
    assert_eq!(pm1_status_enable(0x600, 2), None);
    assert_eq!(PM1_WAK_STS, 0x8000);
    assert_eq!(PM1_PWRBTN, 0x100);
    assert_ne!(PM1_STS_CLEAR & PM1_WAK_STS, 0);
    assert_ne!(PM1_STS_CLEAR & PM1_PWRBTN, 0);
    // The sleep value: SLP_TYP in bits 10-12, SLP_EN (bit 13) kept apart; other bits kept
    assert_eq!(pm1_sleep_value(0x0001, 5) & 0x1C00, 5 << 10);
    assert_eq!(pm1_sleep_value(0x0001, 5) & 1, 1);
}

#[test]
fn s3_offered_only_with_everything() {
    let f = Fadt { pm1a_cnt: 0x604, ..Default::default() };
    let r = SleepRegs { facs: 0x7FFE_0000, pm1a_evt: 0x600, pm1_evt_len: 4, ..Default::default() };
    assert_eq!(s3_missing(Some((1, 1)), &f, &r, true, true), None);
    assert!(s3_missing(None, &f, &r, true, true).unwrap().contains("_S3"));
    assert!(s3_missing(Some((1, 1)), &Fadt::default(), &r, true, true).unwrap().contains("PM1a"));
    assert!(s3_missing(Some((1, 1)), &f, &SleepRegs::default(), true, true).unwrap().contains("FACS"));
    assert!(s3_missing(Some((1, 1)), &f, &r, false, true).unwrap().contains("FACS"));
    assert!(s3_missing(Some((1, 1)), &f, &r, true, false).unwrap().contains("1 MiB"));
}

#[test]
fn driver_answers() {
    assert!(sleep_goes_on(DriverAnswer::Suspended, true));
    assert!(sleep_goes_on(DriverAnswer::Suspended, false));
    // Never asleep with DMA running: an old driver of a DMA device stops the sleep
    assert!(!sleep_goes_on(DriverAnswer::Unknown, true));
    assert!(sleep_goes_on(DriverAnswer::Unknown, false));
    for dma in [true, false] {
        assert!(!sleep_goes_on(DriverAnswer::Refused, dma));
        assert!(!sleep_goes_on(DriverAnswer::NoAnswer, dma));
    }
}

#[test]
fn suspend_order_function_drivers_first_disks_last() {
    let names = ["zfs_server", "ahci_driver", "usb_driver", "net_driver", "wifi_driver", "sound_driver", "bt_driver", "usbnet_driver"];
    let order: Vec<&str> = suspend_order(&names).into_iter().map(|i| names[i]).collect();
    assert_eq!(order, ["bt_driver", "wifi_driver", "usbnet_driver", "net_driver", "sound_driver", "usb_driver", "ahci_driver", "zfs_server"]);
    // Unknown names keep their order after the known ones
    let names = ["b", "a", "nvme_driver"];
    assert_eq!(suspend_order(&names), vec![2, 0, 1]);
    assert!(suspend_order(&[]).is_empty());
    // The USB host driver after every USB function driver; the disks after it
    let all = ["ata_driver", "ahci_driver", "nvme_driver", "usb_driver", "intel_gpu", "gpu_driver", "sound_driver", "net_driver", "usbnet_driver", "wifi_driver", "bt_driver"];
    let o: Vec<&str> = suspend_order(&all).into_iter().map(|i| all[i]).collect();
    let pos = |n: &str| o.iter().position(|x| *x == n).unwrap();
    for f in ["usbnet_driver", "wifi_driver", "bt_driver"] {
        assert!(pos(f) < pos("usb_driver"));
    }
    for d in ["ata_driver", "ahci_driver", "nvme_driver"] {
        assert!(pos("usb_driver") < pos(d));
    }
}

#[test]
fn sleep_drivers_named() {
    for n in ["ahci_driver", "usb_driver", "net_driver", "intel_gpu", "bt_driver"] {
        assert!(is_sleep_driver(n), "{}", n);
    }
    for n in ["zfs_server", "linux_server", "display_server", "input_server", ""] {
        assert!(!is_sleep_driver(n), "{}", n);
    }
}

#[test]
fn test_words() {
    let o = SleepOptions::parse(b"fail=ahci_driver nos3");
    assert_eq!(o.fail.as_deref(), Some("ahci_driver"));
    assert!(o.no_s3 && !o.probe);
    assert_eq!(o.unknown, 0);
    let o = SleepOptions::parse(b"probe\0garbage after nul");
    assert!(o.probe);
    assert_eq!(o.unknown, 3);
    let o = SleepOptions::parse(b"FAIL=net_driver,NOS3,wake=5");
    assert_eq!(o.fail.as_deref(), Some("net_driver"));
    assert!(o.no_s3);
    assert_eq!(o.unknown, 0);
    // "fail=" without a name is not understood (no driver refuses)
    let o = SleepOptions::parse(b"fail= x");
    assert_eq!(o.fail, None);
    assert_eq!(o.unknown, 2);
    assert_eq!(SleepOptions::parse(b""), SleepOptions::default());
}

#[test]
fn wall_clock_step() {
    // 60 s on the battery clock, 2.5 s of it counted by the monotonic clock
    assert_eq!(wall_step_ns(1000, 1060, 2_500_000_000), 57_500_000_000);
    // A clock set back meanwhile: no step backwards
    assert_eq!(wall_step_ns(1060, 1000, 0), 0);
    // More counted than the battery clock saw (its whole seconds): 0, never negative
    assert_eq!(wall_step_ns(1000, 1001, 1_900_000_000), 0);
    assert_eq!(wall_step_ns(0, u64::MAX, 0), u64::MAX);
}

#[test]
fn pci_restore_order_and_command() {
    // Downwards from the interrupt line to BAR0, every dword once, none of the header's
    // first four (ID, command/status, class, header type) among them
    assert_eq!(PCI_RESTORE_DWORDS.first(), Some(&0x3C));
    assert_eq!(PCI_RESTORE_DWORDS.last(), Some(&0x10));
    for w in PCI_RESTORE_DWORDS.windows(2) {
        assert_eq!(w[0], w[1] + 4);
    }
    // Bus mastering off for endpoints; bridges and absent functions untouched
    assert_eq!(sleep_command(0x00, 0x0007), Some(0x0003));
    assert_eq!(sleep_command(0x80, 0x0406), Some(0x0402));
    assert_eq!(sleep_command(0x00, 0x0003), None);
    assert_eq!(sleep_command(0x01, 0x0007), None);
    assert_eq!(sleep_command(0x00, 0xFFFF), None);
}

#[test]
fn tss_busy_bit() {
    // A busy 64-bit TSS descriptor (type 0xB) becomes available (0x9); the rest is kept
    let busy: u64 = 0x0000_8B00_0000_0067 | 0x1234 << 16;
    let free = tss_not_busy(busy);
    assert_eq!((free >> 40) & 0xF, 0x9);
    assert_eq!(free & !(0xF << 40), busy & !(0xF << 40));
    assert_eq!(tss_not_busy(free), free);
}

// Review 1
#[test]
fn gpe_blocks_status_halves() {
    let mut t = fadt(244);
    put32(&mut t, 80, 0x620);
    t[92] = 16;
    put32(&mut t, 84, 0x640);
    t[93] = 8;
    let r = parse_fadt_sleep(&t).unwrap();
    assert_eq!((r.gpe1, r.gpe1_len), (0x640, 8));
    assert_eq!(gpe_status_ports(&r), vec![(0x620, 8), (0x640, 4)]);
    // The extended GPE1 block fills an empty 32-bit one; no block, no port
    let mut u = fadt(244);
    u[232] = 1;
    put64(&mut u, 236, 0x1900);
    u[93] = 4;
    let r = parse_fadt_sleep(&u).unwrap();
    assert_eq!(r.gpe1, 0x1900);
    assert_eq!(gpe_status_ports(&r), vec![(0x1900, 2)]);
    assert!(gpe_status_ports(&SleepRegs::default()).is_empty());
}

#[test]
fn sci_stays_masked() {
    assert_eq!(pic_masks_after_wake(0xB8, 0x8E, 9), (0xB8, 0x8E | 0x02));
    assert_eq!(pic_masks_after_wake(0x00, 0x00, 5), (0x20, 0x00));
    assert_eq!(pic_masks_after_wake(0x12, 0x34, u16::MAX), (0x12, 0x34));
    assert_eq!(pic_masks_after_wake(0x12, 0x34, 20), (0x12, 0x34));
}

#[test]
fn bus_mastering_only_with_the_iommu() {
    assert_eq!(restore_command(0x00, 0x0007, true), 0x0007);
    assert_eq!(restore_command(0x00, 0x0007, false), 0x0003);
    assert_eq!(restore_command(0x80, 0x0406, false), 0x0402);
    // Bridges keep theirs (they forward, the endpoints below them master)
    assert_eq!(restore_command(0x01, 0x0007, false), 0x0007);
}

#[test]
fn msix_save_limits() {
    assert_eq!(msix_kept(8, Some(0xFEB0_0000)), (8, 0, false));
    assert_eq!(msix_kept(64, Some(0xFEB0_0000)), (32, 32, false));
    assert_eq!(msix_kept(16, Some(0x1_0000_0000)), (0, 16, true));
    assert_eq!(msix_kept(4, None), (0, 4, true));
}

#[test]
fn flush_fail_and_lock_words() {
    let o = SleepOptions::parse(b"flushfail=ahci_driver unlocked fail=usb_driver");
    assert_eq!(o.flush_fail.as_deref(), Some("ahci_driver"));
    assert!(o.unlocked);
    assert_eq!(o.unknown, 0);
    assert_eq!(suspend_test_code(&o, "usb_driver"), 1);
    assert_eq!(suspend_test_code(&o, "ahci_driver"), 2);
    assert_eq!(suspend_test_code(&o, "net_driver"), 0);
    let p = SleepOptions::parse(b"nos3");
    assert!(!p.unlocked && p.flush_fail.is_none());
}

// ---- review 2 ----

/// A `const NAME: u64 = N;` of a driver's source.
fn const_in(src: &str, name: &str) -> u64 {
    let pat = format!("const {}: u64 = ", name);
    let at = src.find(&pat).unwrap_or_else(|| panic!("{} not in the driver", name));
    let rest = &src[at + pat.len()..];
    let end = rest.find(';').unwrap();
    rest[..end].replace('_', "").trim().parse().unwrap()
}

#[test]
fn driver_time_limits_cover_the_drivers_budgets() {
    // The kernel waits longer than each disk driver's own budget for the whole message,
    // and the budgets' steps fit in them
    let ahci = include_str!("../../../userland/drivers/ahci-driver/src/main.rs");
    let nvme = include_str!("../../../userland/drivers/nvme-driver/src/main.rs");
    for (name, src, ks, kw) in [
        ("ahci_driver", ahci, AHCI_SUSPEND_BUDGET_MS, AHCI_WAKE_BUDGET_MS),
        ("nvme_driver", nvme, NVME_SUSPEND_BUDGET_MS, NVME_WAKE_BUDGET_MS),
    ] {
        let (s, w) = (const_in(src, "SUSPEND_BUDGET_MS"), const_in(src, "WAKE_BUDGET_MS"));
        assert_eq!((s, w), (ks, kw), "{}: the kernel's copy of the budgets", name);
        let (ls, lw) = driver_sleep_limits(name);
        assert!(ls >= s + 2_000 && lw >= w + 2_000, "{}: limits {} {} over budgets {} {}", name, ls, lw, s, w);
        assert!(late_resume_limit(name) >= ls + lw);
    }
    assert!(const_in(ahci, "FLUSH_BUDGET_MS") < const_in(ahci, "STANDBY_BUDGET_MS"));
    assert!(const_in(ahci, "STANDBY_BUDGET_MS") < const_in(ahci, "SUSPEND_BUDGET_MS"));
    assert!(const_in(nvme, "FLUSH_BUDGET_MS") + const_in(nvme, "SHUTDOWN_MS") < const_in(nvme, "SUSPEND_BUDGET_MS"));
    // The other drivers: what the kernel waited before (15 s, 30 s)
    assert_eq!(driver_sleep_limits("net_driver"), (15_000, 30_000));
    // ms to ticks: the PIT runs at 100 Hz
    assert_eq!(ms_to_ticks(25_000, 100), 2_500);
    assert_eq!(ms_to_ticks(1, 100), 1);
    assert_eq!(ms_to_ticks(15, 1000), 15);
}

#[test]
fn slowsuspend_word() {
    let o = SleepOptions::parse(b"slowsuspend=ahci_driver:4000 nos3");
    assert_eq!(o.slow, Some(("ahci_driver".into(), 4000)));
    assert_eq!(suspend_test_delay(&o, "ahci_driver"), 4000);
    assert_eq!(suspend_test_delay(&o, "nvme_driver"), 0);
    assert_eq!(o.unknown, 0);
    assert_eq!(SleepOptions::parse(b"slowsuspend=ahci_driver").unknown, 1);
    assert_eq!(SleepOptions::parse(b"slowsuspend=:5").unknown, 1);
    assert_eq!(SleepOptions::parse(b"slowsuspend=x:999999").slow, Some(("x".into(), 120_000)));
}

#[test]
fn msix_kept_limits() {
    assert_eq!(msix_kept(8, Some(0xFEB0_0000)), (8, 0, false));
    assert_eq!(msix_kept(64, Some(0xFEB0_0000)), (32, 32, false));
    assert_eq!(msix_kept(4, Some(0x1_0000_0000)), (0, 4, true));
    assert_eq!(msix_kept(4, Some(0)), (0, 4, true));
    assert_eq!(msix_kept(4, None), (0, 4, true));
}

#[test]
fn deadlines_on_jumping_clocks() {
    use crate::clockjump::*;
    // A wall-clock target 5 s ahead: due 5 s of monotonic time from now
    assert_eq!(deadline_after(1_000, 50_000_000_000, 55_000_000_000), 5_000_001_000);
    // The wall clock jumped 30 s on at a wake: the same target is due now
    assert_eq!(deadline_after(2_000, 80_000_000_000, 55_000_000_000), 2_000);
    // Set back 10 s: 15 s from now
    assert_eq!(deadline_after(3_000, 40_000_000_000, 55_000_000_000), 15_000_003_000);
    // Far away: no overflow
    assert_eq!(deadline_after(u64::MAX - 1, 0, i128::MAX / 2), u64::MAX);
    // timerfd: monotonic time of a target on a clock `offset` ahead
    assert_eq!(mono_of(100, 30), 70);
    assert_eq!(mono_of(10, 30), 0);
    // CANCEL_ON_SET: only when the wall clock's offset moved, and only for such timers
    assert!(cancel_due(true, 5, 6));
    assert!(!cancel_due(true, 5, 5));
    assert!(!cancel_due(false, 5, 6));
    // The sleeper works its deadline out again only after a jump
    let mut seen = 3;
    assert!(!jumped(&mut seen, 3));
    assert!(jumped(&mut seen, 4));
    assert_eq!(seen, 4);
    assert!(!jumped(&mut seen, 4));
    // A periodic timer's target moves on by whole periods
    assert_eq!(advance(1_000, 3, 250), 1_750);
}

// w30-n review 1: the pool-hold test words
#[test]
fn sleep_words_slowcommit_and_keephold() {
    let o = SleepOptions::parse(b"nos3 slowcommit=35000 keephold");
    assert_eq!(o.slow_commit, Some(35000));
    assert!(o.keep_hold && o.no_s3);
    assert_eq!(o.unknown, 0);
    assert_eq!(SleepOptions::parse(b"slowcommit=999999").slow_commit, Some(120_000));
    let bad = SleepOptions::parse(b"slowcommit=x");
    assert_eq!((bad.slow_commit, bad.unknown), (None, 1));
    assert!(!SleepOptions::parse(b"nos3").keep_hold);
}
