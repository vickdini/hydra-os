use crate::ecm::*;

/// QEMU usb-net's CDC Ethernet configuration (hw/usb/dev-network.c, value 1).
fn qemu_cdc_config() -> Vec<u8> {
    let mut c = vec![9, 2, 0, 0, 2, 1, 7, 0xC0, 0x32];
    // Communication interface 0: class 2, subclass 6 (Ethernet), one endpoint
    c.extend_from_slice(&[9, 4, 0, 0, 1, 2, 6, 0, 0]);
    c.extend_from_slice(&[5, 0x24, 0x00, 0x10, 0x01]); // header
    c.extend_from_slice(&[5, 0x24, 0x06, 0, 1]); // union
    c.extend_from_slice(&[13, 0x24, 0x0F, 3, 0, 0, 0, 0, 0xEA, 0x05, 0, 0, 0]); // Ethernet, MAC string 3
    c.extend_from_slice(&[7, 5, 0x81, 3, 16, 0, 5]); // interrupt IN
    // Data interface 1: alternate 0 without endpoints, alternate 1 with the bulk pair
    c.extend_from_slice(&[9, 4, 1, 0, 0, 0x0A, 0, 0, 0]);
    c.extend_from_slice(&[9, 4, 1, 1, 2, 0x0A, 0, 0, 0]);
    c.extend_from_slice(&[7, 5, 0x82, 2, 64, 0, 0]);
    c.extend_from_slice(&[7, 5, 0x02, 2, 64, 0, 0]);
    let n = c.len() as u16;
    c[2..4].copy_from_slice(&n.to_le_bytes());
    c
}

#[test]
fn finds_qemu_cdc_ethernet() {
    let f = find_ecm(&qemu_cdc_config()).unwrap();
    assert_eq!(f, EcmFunc { config_value: 1, comm_iface: 0, data_iface: 1, data_alt: 1, ep_in: 0x82, ep_out: 0x02, mps_in: 64, mps_out: 64, mac_string: 3 });
}

#[test]
fn rndis_configuration_is_not_ecm() {
    // QEMU's RNDIS configuration (value 2): class 2 subclass 2 protocol 0xFF, data without alternates
    let c = vec![9, 2, 39, 0, 2, 2, 7, 0xC0, 0x32, 9, 4, 0, 0, 1, 2, 2, 0xFF, 0, 7, 5, 0x81, 3, 16, 0, 5, 9, 4, 1, 0, 2, 0x0A, 0, 0, 0, 7, 5, 0x82, 2, 64, 0, 0];
    assert_eq!(find_ecm(&c), None);
}

#[test]
fn needs_both_bulk_endpoints_and_survives_truncation() {
    let mut c = qemu_cdc_config();
    c.truncate(c.len() - 7); // no OUT endpoint
    assert_eq!(find_ecm(&c), None);
    let full = qemu_cdc_config();
    for cut in 0..full.len() {
        let _ = find_ecm(&full[..cut]); // never panics
    }
    assert_eq!(find_ecm(&[0, 0, 0]), None); // a zero length ends the walk
}

#[test]
fn second_data_setting_with_endpoints_after_a_mismatched_one() {
    let mut c = qemu_cdc_config();
    // An interrupt endpoint in the data setting is not bulk: still the bulk pair is found
    let at = c.len() - 14;
    c.splice(at..at, [7u8, 5, 0x83, 3, 8, 0, 1]);
    assert_eq!(find_ecm(&c).unwrap().ep_in, 0x82);
}

#[test]
fn mac_strings() {
    assert_eq!(mac_of_string(b"400102030405"), Some([0x40, 1, 2, 3, 4, 5]));
    assert_eq!(mac_of_string(b"52540012ab3F"), Some([0x52, 0x54, 0, 0x12, 0xAB, 0x3F]));
    assert_eq!(mac_of_string(b"5254001234"), None);
    assert_eq!(mac_of_string(b"52540012345g"), None);
}

#[test]
fn checksum_of_a_known_header() {
    // The example header of RFC 1071 style tests (Wikipedia's IPv4 header checksum example)
    let h = [0x45, 0x00, 0x00, 0x73, 0x00, 0x00, 0x40, 0x00, 0x40, 0x11, 0, 0, 0xc0, 0xa8, 0x00, 0x01, 0xc0, 0xa8, 0x00, 0xc7];
    assert_eq!(ip_checksum(&h), 0xb861);
}

#[test]
fn discover_frame_is_well_formed() {
    let mac = [2, 0, 0, 0x47, 0x57, 1];
    let mut f = [0u8; 2048];
    let n = dhcp_discover(mac, 0x1234_5678, &mut f);
    assert_eq!(n, DISCOVER_LEN);
    assert_eq!(&f[0..6], &[0xFF; 6]);
    assert_eq!(&f[6..12], &mac);
    assert_eq!(&f[12..14], &[8, 0]);
    assert_eq!(ip_checksum(&f[14..34]), 0, "header checksum verifies");
    assert_eq!(u16::from_be_bytes([f[16], f[17]]) as usize, n - 14);
    assert_eq!(u16::from_be_bytes([f[38], f[39]]) as usize, n - 34);
    assert_eq!(&f[42 + 236..42 + 240], &[99, 130, 83, 99]);
    assert_eq!(&f[42 + 240..42 + 243], &[53, 1, 1]);
    assert_eq!(&f[42 + 28..42 + 34], &mac);
    // A DISCOVER is not an OFFER
    assert_eq!(dhcp_offer(&f[..n], 0x1234_5678), None);
}

/// An OFFER as QEMU's slirp sends it: the DISCOVER turned into a reply.
fn offer(xid: u32, kind: u8) -> Vec<u8> {
    let mut f = vec![0u8; 2048];
    let n = dhcp_discover([2, 0, 0, 0x47, 0x57, 1], xid, &mut f);
    f.truncate(n);
    f[34..36].copy_from_slice(&67u16.to_be_bytes());
    f[36..38].copy_from_slice(&68u16.to_be_bytes());
    f[42] = 2;
    f[42 + 16..42 + 20].copy_from_slice(&[10, 0, 2, 15]);
    f.truncate(42 + 240);
    f.extend_from_slice(&[0, 53, 1, kind, 54, 4, 10, 0, 2, 2, 1, 4, 255, 255, 255, 0, 0xFF]);
    f
}

#[test]
fn offer_is_recognised() {
    assert_eq!(dhcp_offer(&offer(7, 2), 7), Some(([10, 0, 2, 15], [10, 0, 2, 2])));
}

#[test]
fn offer_rejects_others() {
    assert_eq!(dhcp_offer(&offer(7, 2), 8), None, "other transaction");
    assert_eq!(dhcp_offer(&offer(7, 5), 7), None, "an ACK is not an OFFER");
    let mut f = offer(7, 2);
    f[12] = 0x86;
    assert_eq!(dhcp_offer(&f, 7), None, "not IPv4");
    let mut f = offer(7, 2);
    f[23] = 6;
    assert_eq!(dhcp_offer(&f, 7), None, "not UDP");
    let f = offer(7, 2);
    for cut in 0..f.len() {
        let _ = dhcp_offer(&f[..cut], 7); // never panics
    }
    // An option running past the end
    let mut f = offer(7, 2);
    let l = f.len();
    f[l - 1] = 61;
    f.push(40);
    assert_eq!(dhcp_offer(&f, 7), None);
}

#[test]
fn rates_math() {
    assert_eq!(rates(500, 18, 1_000_000_000), (500, 8));
    assert_eq!(rates(1000, 1024, 500_000_000), (2000, 2000));
    assert_eq!(rates(1, 1, 0), (1_000_000_000, 976_562));
}
