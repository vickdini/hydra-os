//! wave15 GU: root port decisions and the restart's reset order.

use crate::acpi_s5::{cf9_full_reset, restart_steps, ResetStep};
use crate::ports::*;

/// A PORTSC value: powered, link state `pls`, plus `bits`.
fn sc(pls: u32, bits: u32) -> u32 {
    PP | pls << 5 | bits
}

#[test]
fn stuck_usb3_links_need_a_warm_reset() {
    // Inactive and Compliance: always (also if a connect shows)
    assert!(needs_warm_reset(sc(PLS_INACTIVE, 0), true));
    assert!(needs_warm_reset(sc(PLS_COMPLIANCE, 0), true));
    assert!(needs_warm_reset(sc(PLS_COMPLIANCE, CCS), true));
    // Every other link state, with or without a device: left alone (U0..U3, Recovery,
    // Resume pass during a normal unplug; RxDetect, Polling, Disabled are never stuck)
    for pls in [0, 1, 2, 3, 8, 9, 11, 15, PLS_RX_DETECT, PLS_POLLING, PLS_DISABLED] {
        assert!(!needs_warm_reset(sc(pls, 0), true), "pls {pls}");
        assert!(!needs_warm_reset(sc(pls, CCS), true), "pls {pls} with a device");
    }
}

#[test]
fn usb2_and_unpowered_ports_never_get_a_warm_reset() {
    assert!(!needs_warm_reset(sc(PLS_INACTIVE, 0), false));
    assert!(!needs_warm_reset(sc(PLS_COMPLIANCE, 0), false));
    assert!(!needs_warm_reset(PLS_INACTIVE << 5, true));
}

#[test]
fn decisions_for_a_known_device() {
    // still there; gone; replaced (connect change, port disabled)
    assert_eq!(decide(sc(0, CCS | PED), true, true, true), Action::Nothing);
    assert_eq!(decide(sc(PLS_RX_DETECT, CSC), true, true, true), Action::Detach);
    assert_eq!(decide(sc(PLS_INACTIVE, CSC), true, true, true), Action::Detach);
    assert_eq!(decide(sc(0, CCS | CSC), false, true, true), Action::Replace);
    assert_eq!(decide(sc(0, CCS | CSC | PED), false, true, true), Action::Nothing);
}

#[test]
fn decisions_for_a_port_without_a_device() {
    assert_eq!(decide(sc(0, CCS | CSC), true, false, true), Action::Attach);
    assert_eq!(decide(sc(7, CCS), false, false, true), Action::Attach);
    // the NUC case: the USB 3 port stuck after the switch from EHCI, only a link change
    assert_eq!(decide(sc(PLS_INACTIVE, PRC), true, false, true), Action::WarmReset);
    assert_eq!(decide(sc(PLS_COMPLIANCE, 0), true, false, true), Action::WarmReset);
    // no warm resets left: left alone until a device connects
    assert_eq!(decide(sc(PLS_INACTIVE, 0), true, false, false), Action::Nothing);
    // an empty USB 3 port, a USB 2 port
    assert_eq!(decide(sc(PLS_RX_DETECT, CSC), true, false, true), Action::Nothing);
    assert_eq!(decide(sc(PLS_INACTIVE, 0), false, false, true), Action::Nothing);
}

#[test]
fn link_state_names() {
    assert_eq!(link_state(sc(PLS_COMPLIANCE, CCS)), 10);
    assert_eq!(link_name(6), "Inactive");
    assert_eq!(link_name(10), "Compliance");
    assert_eq!(link_name(5), "RxDetect");
    assert_eq!(link_name(12), "reserved");
}

/// Extended capabilities at the given byte offsets: (dword 0, dword 2).
fn caps(list: &[(usize, u32, u32)]) -> impl Fn(usize) -> u32 + '_ {
    move |off| {
        for &(at, d0, d2) in list {
            if off == at {
                return d0;
            }
            if off == at + 8 {
                return d2;
            }
        }
        0
    }
}

#[test]
fn supported_protocols_of_a_lynx_point_controller() {
    // Legacy support at 0x8000 (next 0x20 dwords on), USB 2 ports 1..9, USB 3 ports 10..13,
    // then a vendor capability that ends the list
    let list = [
        (0x8000, 0x0000_2001, 0),
        (0x8080, 0x0200_0402, 0x0000_0901),
        (0x8090, 0x0300_0402, 0x0000_040A),
        (0x80A0, 0x0000_00C0, 0),
    ];
    let p = protocols(0x8000 / 4, caps(&list));
    assert_eq!(p, vec![Protocol { major: 2, first: 1, count: 9 }, Protocol { major: 3, first: 10, count: 4 }]);
    assert!(!is_usb3(&p, 2));
    assert!(!is_usb3(&p, 9));
    assert!(is_usb3(&p, 10));
    assert!(is_usb3(&p, 11));
    assert!(is_usb3(&p, 13));
    assert!(!is_usb3(&p, 14));
}

#[test]
fn protocol_walk_ends_on_bad_lists() {
    assert!(protocols(0, |_| panic!("not read")).is_empty());
    // a register window that reads all ones (gone), and a loop (next 0 ends; a self loop is cut at 64)
    assert!(protocols(4, |_| u32::MAX).is_empty());
    let n = protocols(4, |off| if off == 16 { 0x0300_0002 | 0 << 8 } else if off == 24 { 0x0000_0101 } else { 0 });
    assert_eq!(n.len(), 1);
    // a zero port count is no range
    assert!(protocols(4, |off| if off == 16 { 0x0300_0002 } else { 0 }).is_empty());
}

#[test]
fn settle_waits_only_for_lost_devices_or_stuck_ports() {
    // a normal start: nothing lost, nothing stuck
    assert!(!keep_settling(0, 0, false));
    // a lost port still waiting; a stuck port being recovered
    assert!(keep_settling(1, 0, false));
    assert!(keep_settling(0, 1, false));
    // bounded
    assert!(!keep_settling(1, 1, true));
    assert_eq!(SETTLE_MS, 2000);
}

/// The lost ports as the driver passes them to `recovered_entry`: (port, USB 3).
fn take(lost: &mut Vec<(u32, bool)>, port: u32, usb3: bool) -> Option<u32> {
    recovered_entry(lost, port, usb3).map(|i| lost.remove(i).0)
}

#[test]
fn an_unrelated_device_does_not_end_the_wait_for_the_lost_stick() {
    // The NUC after the warm restart (review finding 1), in this order: the stick drops off
    // USB 2 port 2 during its reset; the hub on USB 2 port 4 and a keyboard behind it come
    // up fine; only then does the stick connect on SuperSpeed port 11
    let mut lost = vec![(2, false)];
    assert!(keep_settling(lost.len(), 0, false));
    assert_eq!(take(&mut lost, 4, false), None, "the hub on port 4 recovers nothing");
    assert!(keep_settling(lost.len(), 0, false), "the wait goes on after the hub");
    assert_eq!(take(&mut lost, 3, false), None, "nor a keyboard on another USB 2 port");
    assert!(keep_settling(lost.len(), 0, false));
    assert_eq!(take(&mut lost, 11, true), Some(2), "the stick on port 11 recovers port 2");
    assert!(lost.is_empty());
    assert!(!keep_settling(lost.len(), 0, false), "the wait ends with the stick");
}

#[test]
fn recovered_entries() {
    // the same port, USB 2 or 3
    assert_eq!(recovered_entry(&[(2, false), (11, true)], 11, true), Some(1));
    assert_eq!(recovered_entry(&[(2, false)], 2, false), Some(0));
    // a USB 3 port takes the oldest lost USB 2 port
    assert_eq!(recovered_entry(&[(11, true), (2, false), (3, false)], 12, true), Some(1));
    // a USB 2 port never takes another port's entry; nothing lost
    assert_eq!(recovered_entry(&[(11, true)], 2, false), None);
    assert_eq!(recovered_entry(&[], 11, true), None);
    // two sticks lost: one recovery each
    let mut lost = vec![(1, false), (2, false)];
    assert_eq!(take(&mut lost, 10, true), Some(1));
    assert_eq!(take(&mut lost, 11, true), Some(2));
    assert_eq!(take(&mut lost, 12, true), None);
}

#[test]
fn restart_order_on_the_nuc() {
    // the NUC's FADT: I/O port 0xCF9, value 6; Intel chipset: the full reset first
    let s = restart_steps(Some((1, 0xCF9, 6)), true);
    assert_eq!(s[0], ResetStep::FullCf9);
    assert_eq!(s[1], ResetStep::AcpiRegister);
    // no FADT register on Intel: the same
    assert_eq!(restart_steps(None, true)[0], ResetStep::FullCf9);
}

#[test]
fn restart_keeps_other_acpi_registers_first() {
    // a memory register, another port, a non-Intel chipset
    assert_eq!(restart_steps(Some((0, 0xFED8_0000, 1)), true)[0], ResetStep::AcpiRegister);
    assert_eq!(restart_steps(Some((1, 0xB2, 0xFE)), true)[0], ResetStep::AcpiRegister);
    assert_eq!(restart_steps(Some((1, 0xCF9, 6)), false)[0], ResetStep::AcpiRegister);
    // every step is tried once
    for s in [restart_steps(None, false), restart_steps(None, true)] {
        for st in [ResetStep::FullCf9, ResetStep::AcpiRegister, ResetStep::Keyboard, ResetStep::WarmCf9] {
            assert_eq!(s.iter().filter(|&&x| x == st).count(), 1);
        }
    }
}

#[test]
fn cf9_full_reset_values() {
    assert_eq!(cf9_full_reset(0x00), (0x0A, 0x0E));
    // reserved bits kept, an old reset kind cleared
    assert_eq!(cf9_full_reset(0x06), (0x0A, 0x0E));
    assert_eq!(cf9_full_reset(0xF1), (0xFB, 0xFF));
}

// wave16 GP begin
#[test]
fn restart_stops_bus_masters_but_not_bridges_or_the_display() {
    use crate::acpi_s5::{quiesce_command, PCI_COMMAND_MASTER};
    // an xHCI controller (0x0C), AHCI (0x01), a network adapter (0x02): mastering off, the rest kept
    assert_eq!(quiesce_command(0x00, 0x0C, 0x0406), Some(0x0402));
    assert_eq!(quiesce_command(0x80, 0x01, 0x0007), Some(0x0003));
    assert_eq!(quiesce_command(0x00, 0x02, 0x0006), Some(0x0002));
    // already off: nothing to write
    assert_eq!(quiesce_command(0x00, 0x02, 0x0002), None);
    // bridges (class 6, or a bridge header) and the display stay
    assert_eq!(quiesce_command(0x00, 0x06, 0x0007), None);
    assert_eq!(quiesce_command(0x01, 0x0C, 0x0007), None);
    assert_eq!(quiesce_command(0x81, 0x06, 0x0007), None);
    assert_eq!(quiesce_command(0x00, 0x03, 0x0007), None);
    // no device (all ones)
    assert_eq!(quiesce_command(0x7F, 0xFF, 0xFFFF), None);
    assert_eq!(PCI_COMMAND_MASTER, 4);
}

#[test]
fn reset_waits_are_bounded_without_a_clock() {
    use crate::acpi_s5::spin_bound;
    assert_eq!(spin_bound(500), 1_000_000);
    assert_eq!(spin_bound(0), 1);
    assert_eq!(spin_bound(u64::MAX), u64::MAX);
}

#[test]
fn an_nmi_stops_every_cpu_but_the_restarting_one() {
    use crate::acpi_s5::nmi_stops_cpu;
    // The restart (CPU 2 restarting): the others stop, CPU 2 goes on to reset the machine
    assert!(nmi_stops_cpu(true, 2, 0));
    assert!(nmi_stops_cpu(true, 2, 3));
    assert!(!nmi_stops_cpu(true, 2, 2));
    // The trial's test hang (no restarting CPU): every CPU stops
    assert!(nmi_stops_cpu(true, usize::MAX, 0));
    // No HANG_ALL: an NMI stops nobody (the task dump)
    assert!(!nmi_stops_cpu(false, 2, 0));
    assert!(!nmi_stops_cpu(false, usize::MAX, 1));
}

#[test]
fn reset_waits_count_only_while_the_clock_stands_still() {
    use crate::acpi_s5::SpinWait;
    // A clock that stands still: exactly spin_bound(ms) more reads, then the end
    let mut w = SpinWait::new(5, 2);
    let mut reads = 0u64;
    while w.more(5) {
        reads += 1;
    }
    assert_eq!(reads, 4000);
    // A running clock: however many reads it takes (fast port reads, a clock that moves
    // only now and then), the wait lasts until the clock says 1 ms has passed
    let mut w = SpinWait::new(0, 1);
    let mut t = 0u64;
    let mut reads = 0u64;
    while w.more(t) {
        reads += 1;
        if reads % 1500 == 0 {
            t += 100_000; // the clock moves every 1,500 reads (more than spin_bound(1))
        }
    }
    assert_eq!(t, 1_000_000);
    assert!(reads >= 15_000);
    // No wait at all for 0 ms; no overflow near the end of time
    assert!(!SpinWait::new(7, 0).more(7));
    assert!(SpinWait::new(u64::MAX - 1, 10).more(u64::MAX - 2));
}
// wave16 GP end
