//! w18-c: the screen search's plain logic, and the restart's reset order on the NUC.

use crate::acpi_s5::{cf9_full_reset, restart_steps, ResetStep};
use crate::gop_connect::*;

#[test]
fn display_class_is_base_class_3() {
    // Haswell HD 5000 (00:02.0): class 0x030000, revision 0x09
    assert!(is_display_class(0x0300_0009));
    // QEMU's std VGA: 0x030000, revision 2
    assert!(is_display_class(0x0300_0002));
    // 3D controller, other display controller
    assert!(is_display_class(0x0302_0000));
    assert!(is_display_class(0x0380_0000));
    // Not displays: host bridge, xHCI, SATA AHCI, Ethernet, an absent function
    for v in [0x0600_0009u32, 0x0c03_3004, 0x0106_0104, 0x0200_0000, 0xFFFF_FFFF, 0] {
        assert!(!is_display_class(v), "{v:#x}");
    }
}

#[test]
fn test_words_and_fw_cfg() {
    let none = |_: &[u8]| false;
    assert_eq!(GopTest::from(None, none), GopTest::default());
    assert_eq!(GopTest::from(Some(b"disconnect"), none), GopTest { disconnect: true, no_retry: false, late: false });
    // QEMU's fw_cfg strings may end in a NUL or a newline; any case
    assert_eq!(GopTest::from(Some(b"Disconnect\n"), none), GopTest { disconnect: true, no_retry: false, late: false });
    assert_eq!(GopTest::from(Some(b"noretry\0"), none), GopTest { disconnect: false, no_retry: true, late: false });
    assert_eq!(GopTest::from(Some(b"none"), none), GopTest { disconnect: true, no_retry: true, late: false });
    // Unknown values change nothing
    assert_eq!(GopTest::from(Some(b"bogus"), none), GopTest::default());
    // Boot words
    let words = |list: &'static [&'static [u8]]| move |w: &[u8]| list.contains(&w);
    assert_eq!(GopTest::from(None, words(&[b"gop=disconnect"])), GopTest { disconnect: true, no_retry: false, late: false });
    assert_eq!(GopTest::from(None, words(&[b"gop=noretry"])), GopTest { disconnect: false, no_retry: true, late: false });
    assert_eq!(GopTest::from(None, words(&[b"gop=none"])), GopTest { disconnect: true, no_retry: true, late: false });
    assert_eq!(GopTest::from(None, words(&[b"gop", b"disconnect"])), GopTest::default());
}

#[test]
fn report_lines() {
    let first = ConnectReport { first_look: true, ..Default::default() };
    assert!(!first.retried());
    assert_eq!(first.line(Some(5)), "[gop] the firmware had connected the screen (no retry)");

    // The NUC's case as expected: one display controller, connected, the screen found
    let nuc = ConnectReport { displays: 1, displays_ok: 1, found: true, cycles: 1, ..Default::default() };
    assert!(nuc.retried());
    assert_eq!(nuc.line(Some(42)), "[gop] no screen at first look; ConnectController on 1 display controller(s) (1 ok); screen found; took 42 ms");

    // The QEMU test: disconnected first, found again
    let t = ConnectReport { disconnected: 1, displays: 1, displays_ok: 1, found: true, ..Default::default() };
    assert!(t.line(None).starts_with("[gop] no screen at first look (1 display controller(s) disconnected by the test word); ConnectController on 1"));
    assert!(!t.line(None).contains("took"));

    // No display at all (QEMU -vga none): the root bridges (bus driver only), still none
    let h = ConnectReport { bridges: Some((1, 1)), ..Default::default() };
    assert_eq!(
        h.line(Some(3)),
        "[gop] no screen at first look; no display-class PCI function: 1 PCI root bridge(s) connected (1 ok); ConnectController on 0 display controller(s) (0 ok); still no screen: headless start (no framebuffer console); took 3 ms"
    );

    // Review 1 (L3): no retry is said as such, with no count and no time
    let n = ConnectReport { no_retry: true, disconnected: 1, ..Default::default() };
    assert!(!n.retried());
    assert_eq!(
        n.line(Some(0)),
        "[gop] no screen at first look (1 display controller(s) disconnected by the test word); no retry (test word gop=noretry or gop=none): headless start (no framebuffer console)"
    );
}

#[test]
fn whole_boot_words_only() {
    let text = b"trial trialwait=600 nogop=none gop=disconnectx gop=noretry";
    assert!(has_word(text, b"gop=noretry"));
    assert!(has_word(b"GOP=None", b"gop=none"));
    // Not inside another word (review 1, L7: bootwords::has is a substring match)
    assert!(!has_word(text, b"gop=none"));
    assert!(!has_word(text, b"gop=disconnect"));
    assert!(!has_word(text, b""));
    assert!(has_word(b"x\tgop=none\ny", b"gop=none") == has_word(b"x gop=none y", b"gop=none"));
    let words = |w: &[u8]| has_word(text, w);
    assert_eq!(GopTest::from(None, words), GopTest { disconnect: false, no_retry: true, late: false });
}

#[test]
fn nuc_restart_is_a_full_reset_first() {
    // The NUC's FADT: reset register I/O port 0xCF9, value 0x06 (a hard reset without the
    // power cycle). On its Intel chipset the restart starts with the full reset (0x0E)
    let steps = restart_steps(Some((1, 0xCF9, 0x06)), true);
    assert_eq!(steps[0], ResetStep::FullCf9);
    assert_eq!(steps[1], ResetStep::AcpiRegister);
    // From CF9 = 0 (as the chipset leaves it): arm 0x0A (SYS_RST + FULL_RST), go 0x0E
    assert_eq!(cf9_full_reset(0x00), (0x0A, 0x0E));
    // Other bits stay; a stale RST_CPU bit is cleared in the arming write (the 0 to 1 edge)
    assert_eq!(cf9_full_reset(0x04), (0x0A, 0x0E));
    assert_eq!(cf9_full_reset(0xF1), (0xFB, 0xFF));
}
