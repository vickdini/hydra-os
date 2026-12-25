//! w27-f tests.
use crate::protocol::*;

/// The RTL8821CU's configuration (as in host-w24-t): Bluetooth HCI on interface 0, SCO on 1,
/// the Wi-Fi function on 2.
fn rtl8821cu_conf() -> Vec<u8> {
    let mut d: Vec<u8> = Vec::new();
    let ep = |d: &mut Vec<u8>, addr: u8, attr: u8, mps: u16| d.extend_from_slice(&[7, 5, addr, attr, mps as u8, (mps >> 8) as u8, 1]);
    d.extend_from_slice(&[9, 2, 0, 0, 3, 1, 0, 0xE0, 250]);
    d.extend_from_slice(&[9, 4, 0, 0, 3, 0xE0, 1, 1, 0]);
    ep(&mut d, 0x81, 3, 16);
    ep(&mut d, 0x02, 2, 64);
    ep(&mut d, 0x82, 2, 64);
    d.extend_from_slice(&[9, 4, 1, 0, 2, 0xE0, 1, 1, 0]);
    ep(&mut d, 0x03, 1, 0);
    ep(&mut d, 0x83, 1, 0);
    d.extend_from_slice(&[9, 4, 2, 0, 3, 0xFF, 0xFF, 0xFF, 0]);
    ep(&mut d, 0x84, 2, 512);
    ep(&mut d, 0x05, 2, 512);
    ep(&mut d, 0x06, 2, 512);
    let n = d.len() as u16;
    d[2] = n as u8;
    d[3] = (n >> 8) as u8;
    d
}

#[test]
fn usbdev_clients_have_parts_of_their_own() {
    let clients = [ENDPOINT_USB_NET, ENDPOINT_WIFI, ENDPOINT_BT, ENDPOINT_USB_LP];
    let mut parts: Vec<(usize, usize)> = clients.iter().map(|&c| (usbdev_region(c), usbdev_region(c) + USBDEV_REGION)).collect();
    for p in &parts {
        assert!(p.1 <= 64 * 4096, "inside the 256 KiB window");
    }
    parts.sort();
    for w in parts.windows(2) {
        assert!(w[0].1 <= w[1].0, "parts overlap: {:?}", parts);
    }
    // the Wi-Fi driver and the Bluetooth service (the RTL8821CU's two halves) differ
    assert_ne!(usbdev_region(ENDPOINT_WIFI), usbdev_region(ENDPOINT_BT));
    // the biggest things a client puts in its part fit: one IN record, one OUT entry
    assert!(USBDEV_IN_MAX + 12 <= USBDEV_REGION);
    assert!(USBDEV_OUT_MAX + 4 <= USBDEV_REGION);
    assert!(4096 <= USBDEV_REGION, "a descriptor or control transfer");
}

#[test]
fn interrupt_in_transfers_are_one_packet() {
    use crate::udesc::{in_buffer, pow2_buffer};
    // the RTL8821CU's event endpoint: 16-byte packets, one per transfer
    assert_eq!(in_buffer(16, 16, true), 16);
    assert_eq!(in_buffer(8, 16, true), 16, "never below one packet");
    assert_eq!(in_buffer(1024, 16, true), 1024, "a client may still ask for more");
    assert_eq!(in_buffer(20, 64, true), 64);
    assert_eq!(in_buffer(1, 1, true), 1);
    assert_eq!(in_buffer(10, 10, true), 10, "exactly one packet of 10 bytes (review 1)");
    assert_eq!(in_buffer(16, 10, true), 20, "whole packets");
    assert_eq!(crate::udesc::in_stride(10), 16);
    assert_eq!(crate::udesc::in_stride(20), 32);
    // bulk queues as before
    assert_eq!(in_buffer(16, 64, false), pow2_buffer(64));
    assert_eq!(in_buffer(4096, 512, false), 4096);
    assert_eq!(in_buffer(1 << 20, 512, false), 65536);
}

#[test]
fn bt_why_not_names_the_reason() {
    let c = rtl8821cu_conf();
    assert!(crate::usb::find(&c).is_some());
    // a descriptor cut short (another client's data in the window used to do this)
    let w = crate::usb::why_not(&c[..20]);
    assert!(w.contains("20 of"), "{}", w);
    assert!(w.contains("0/0 e0/01/01"), "{}", w);
    // the Wi-Fi function only
    let mut wifi = c.clone();
    wifi[9 + 5] = 0xFF;
    assert!(crate::usb::find(&wifi).is_none());
    let w = crate::usb::why_not(&wifi);
    assert!(w.contains("0/0 ff/01/01 3 ep") && w.contains("2/0 ff/ff/ff 3 ep"), "{}", w);
    // garbage
    assert!(crate::usb::why_not(&[0x12, 1, 0, 2]).contains("not a configuration descriptor"));
    assert!(crate::usb::why_not(&[]).contains("0 bytes"));
    let mut bad = c.clone();
    bad[9] = 1;
    assert!(crate::usb::why_not(&bad).contains("bad descriptor at byte 9"));
    for cut in 0..c.len() {
        let _ = crate::usb::why_not(&c[..cut]);
    }
}
