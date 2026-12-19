//! Group N's host tests (wave 16).
use crate::{class, ncm, rndis, route, udesc};

// ---------------------------------------------------------------------------------------
// Descriptor builders: QEMU's usb-net (0525:a4a2) as its two configurations describe it
// ---------------------------------------------------------------------------------------

fn config(value: u8, body: &[&[u8]]) -> Vec<u8> {
    let mut v = vec![9, 2, 0, 0, 2, value, 0, 0xC0, 50];
    for d in body {
        v.extend_from_slice(d);
    }
    let total = v.len() as u16;
    v[2..4].copy_from_slice(&total.to_le_bytes());
    v
}

fn iface(num: u8, alt: u8, eps: u8, class: u8, sub: u8, proto: u8) -> Vec<u8> {
    vec![9, 4, num, alt, eps, class, sub, proto, 0]
}

fn ep(addr: u8, kind: u8, mps: u16, interval: u8) -> Vec<u8> {
    let m = mps.to_le_bytes();
    vec![7, 5, addr, kind, m[0], m[1], interval]
}

/// QEMU's RNDIS configuration (value 2): comm 2/2/0xFF with a union, data 0x0A.
fn rndis_config() -> Vec<u8> {
    config(
        2,
        &[
            &iface(0, 0, 1, 2, 2, 0xFF),
            &[5, 0x24, 0, 0x10, 0x01],
            &[5, 0x24, 1, 0, 1],
            &[4, 0x24, 2, 0],
            &[5, 0x24, 6, 0, 1],
            &ep(0x81, 3, 8, 0x20),
            &iface(1, 0, 2, 0x0A, 0, 0),
            &ep(0x82, 2, 64, 0),
            &ep(0x02, 2, 64, 0),
        ],
    )
}

/// QEMU's CDC-ECM configuration (value 1): comm 2/6 with union and Ethernet descriptor,
/// data interface alternate 0 empty, alternate 1 with the bulk pair.
fn ecm_config() -> Vec<u8> {
    config(
        1,
        &[
            &iface(0, 0, 1, 2, 6, 0),
            &[5, 0x24, 0, 0x10, 0x01],
            &[5, 0x24, 6, 0, 1],
            &[13, 0x24, 0x0F, 3, 0, 0, 0, 0, 0xEA, 0x05, 0, 0, 0],
            &ep(0x81, 3, 16, 0x20),
            &iface(1, 0, 0, 0x0A, 0, 0),
            &iface(1, 1, 2, 0x0A, 0, 0),
            &ep(0x82, 2, 512, 0),
            &ep(0x02, 2, 512, 0),
        ],
    )
}

fn ncm_config() -> Vec<u8> {
    config(
        1,
        &[
            &iface(0, 0, 1, 2, 0x0D, 0),
            &[5, 0x24, 6, 0, 1],
            &[13, 0x24, 0x0F, 4, 0, 0, 0, 0, 0xEA, 0x05, 0, 0, 0],
            &ep(0x83, 3, 16, 9),
            &iface(1, 0, 0, 0x0A, 0, 1),
            &iface(1, 1, 2, 0x0A, 0, 1),
            &ep(0x81, 2, 512, 0),
            &ep(0x01, 2, 512, 0),
        ],
    )
}

/// A small deterministic generator for hostile input.
struct Lcg(u64);
impl Lcg {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
        self.0 >> 33
    }
    fn bytes(&mut self, n: usize) -> Vec<u8> {
        (0..n).map(|_| self.next() as u8).collect()
    }
}

// ---------------------------------------------------------------------------------------
// udesc.rs: usb-driver's device protocol checks
// ---------------------------------------------------------------------------------------

#[test]
fn config_value_and_alternates() {
    let c = ecm_config();
    assert_eq!(udesc::config_value(&c), 1);
    assert_eq!(udesc::config_value(&[9, 4, 0, 0, 0, 0, 0, 0, 0]), 0);
    let a0 = udesc::find_alt(&c, 1, 0).unwrap();
    assert!(a0.eps.is_empty() && a0.has_alternates);
    let a1 = udesc::find_alt(&c, 1, 1).unwrap();
    assert_eq!((a1.class, a1.eps.len()), (0x0A, 2));
    assert_eq!(a1.eps[0], udesc::EpDesc { addr: 0x82, kind: 2, mps: 512, interval: 0 });
    let comm = udesc::find_alt(&c, 0, 0).unwrap();
    assert!(!comm.has_alternates);
    assert_eq!(comm.eps, vec![udesc::EpDesc { addr: 0x81, kind: 3, mps: 16, interval: 0x20 }]);
    assert!(udesc::find_alt(&c, 2, 0).is_none());
    assert!(udesc::find_alt(&c, 1, 2).is_none());
}

#[test]
fn find_alt_survives_broken_descriptors() {
    // A zero length stops the walk (no endless loop), a length past the end too
    let mut c = ecm_config();
    c[9] = 0;
    assert!(udesc::find_alt(&c, 1, 1).is_none());
    let mut c = ecm_config();
    let n = c.len();
    c[n - 7] = 200;
    let a = udesc::find_alt(&c, 1, 1).unwrap();
    assert_eq!(a.eps.len(), 1, "the endpoint running past the end is not taken");
    // Endpoint 0 is never an interface's endpoint; at most 30 are kept
    let mut body: Vec<Vec<u8>> = vec![iface(0, 0, 255, 0xFF, 0, 0), ep(0x00, 2, 64, 0)];
    for i in 0..60u8 {
        body.push(ep(0x01 + (i % 15) | if i & 1 == 1 { 0x80 } else { 0 }, 2, 64, 0));
    }
    let refs: Vec<&[u8]> = body.iter().map(|b| b.as_slice()).collect();
    let a = udesc::find_alt(&config(1, &refs), 0, 0).unwrap();
    assert_eq!(a.eps.len(), 30);
    assert!(a.eps.iter().all(|e| e.addr & 0x0F != 0));
}

#[test]
fn device_context_indexes() {
    assert_eq!(udesc::dci_of(0x81), 3);
    assert_eq!(udesc::dci_of(0x02), 4);
    assert_eq!(udesc::dci_of(0x8F), 31);
}

fn setup(req_type: u8, req: u8, value: u16, index: u16, len: u16) -> udesc::Setup {
    let mut b = [0u8; 8];
    b[0] = req_type;
    b[1] = req;
    b[2..4].copy_from_slice(&value.to_le_bytes());
    b[4..6].copy_from_slice(&index.to_le_bytes());
    b[6..8].copy_from_slice(&len.to_le_bytes());
    let s = udesc::Setup::of(u64::from_le_bytes(b));
    assert_eq!(s, udesc::Setup { req_type, req, value, index, len });
    s
}

#[test]
fn control_requests_a_client_may_send() {
    let (ifs, eps) = (&[0u8, 1][..], &[0x81u8, 0x82, 0x02][..]);
    let ok = |s: udesc::Setup| udesc::control_allowed(&s, ifs, eps);
    // Standard device requests: reading only
    assert!(ok(setup(0x80, 6, 0x0300, 0x0409, 255))); // GET_DESCRIPTOR (string)
    assert!(ok(setup(0x80, 0, 0, 0, 2))); // GET_STATUS
    assert!(ok(setup(0x80, 8, 0, 0, 1))); // GET_CONFIGURATION
    assert!(!ok(setup(0x00, 5, 9, 0, 0))); // SET_ADDRESS
    assert!(!ok(setup(0x00, 9, 1, 0, 0))); // SET_CONFIGURATION
    assert!(!ok(setup(0x00, 3, 1, 0, 0))); // SET_FEATURE
    assert!(!ok(setup(0x00, 7, 0x0100, 0, 18))); // SET_DESCRIPTOR
    // Interfaces: its own, never SET_INTERFACE
    assert!(ok(setup(0x81, 0, 0, 1, 2)));
    assert!(!ok(setup(0x81, 0, 0, 2, 2)));
    assert!(!ok(setup(0x01, 11, 1, 1, 0)));
    // Endpoints: its own (CLEAR_FEATURE(ENDPOINT_HALT))
    assert!(ok(setup(0x02, 1, 0, 0x82, 0)));
    assert!(!ok(setup(0x02, 1, 0, 0x83, 0)));
    // Class and vendor: the device, its interfaces, its endpoints
    assert!(ok(setup(0x21, 0x00, 0, 0, 24))); // SEND_ENCAPSULATED_COMMAND
    assert!(ok(setup(0xA1, 0x01, 0, 0, 1025))); // GET_ENCAPSULATED_RESPONSE
    assert!(!ok(setup(0x21, 0x43, 0x0D, 3, 0))); // someone else's interface
    assert!(ok(setup(0xC0, 0x05, 0x0100, 0, 4))); // Realtek register read
    assert!(ok(setup(0x40, 0x05, 0x0100, 0, 4)));
    // "Other" recipients, reserved types, too long
    assert!(!ok(setup(0x23, 3, 4, 1, 0)));
    assert!(!ok(setup(0x60, 0, 0, 0, 0)));
    assert!(!ok(setup(0xC0, 0x05, 0, 0, 4097)));
    // A client with nothing claimed reaches only the device
    assert!(!udesc::control_allowed(&setup(0x81, 0, 0, 0, 2), &[], &[]));
}

#[test]
fn bulk_out_batches_are_bounded() {
    let mut w = vec![0u8; 64];
    let mut at = 0;
    for len in [5usize, 8, 3] {
        w[at..at + 4].copy_from_slice(&(len as u32).to_le_bytes());
        at = (at + 4 + len + 3) & !3;
    }
    assert_eq!(udesc::out_entries(&w, 3, 100), vec![(4, 5), (16, 8), (28, 3)]);
    // More asked than there: stops where the bytes stop making sense
    assert_eq!(udesc::out_entries(&w, 10, 100).len(), 10.min(udesc::out_entries(&w, 10, 100).len()));
    assert!(udesc::out_entries(&w, 10, 100).iter().all(|&(o, n)| o + n <= w.len()));
    // Too long for the slot
    assert_eq!(udesc::out_entries(&w, 3, 7), vec![(4, 5)]);
    // A length past the window
    let mut w = vec![0u8; 16];
    w[0..4].copy_from_slice(&13u32.to_le_bytes());
    assert!(udesc::out_entries(&w, 1, 100).is_empty());
    w[0..4].copy_from_slice(&u32::MAX.to_le_bytes());
    assert!(udesc::out_entries(&w, 1, usize::MAX).is_empty());
    assert!(udesc::out_entries(&[], 5, 100).is_empty());
}

#[test]
fn in_records_are_aligned() {
    let r = udesc::in_record(7, 0x82, 1, 1514);
    assert_eq!(&r[0..4], &7u32.to_le_bytes());
    assert_eq!((r[4], r[5]), (0x82, 1));
    assert_eq!(&r[8..12], &1514u32.to_le_bytes());
    assert_eq!(udesc::next_record(0, 0), 12);
    assert_eq!(udesc::next_record(0, 1), 16);
    assert_eq!(udesc::next_record(16, 1514) % 4, 0);
}

#[test]
fn transfer_buffers_never_cross_64k() {
    for (n, want) in [(0, 512), (1, 512), (513, 1024), (1514, 2048), (16384, 16384), (32768, 32768), (100_000, 65536)] {
        assert_eq!(udesc::pow2_buffer(n), want);
    }
    for n in [1usize, 600, 2000, 9000, 40000, 70000] {
        let size = udesc::pow2_buffer(n);
        // A buffer aligned to its own (power of two) size stays inside one 64 KiB block
        for k in 0..64u64 {
            let start = k * size as u64;
            assert_eq!(start >> 16, (start + size as u64 - 1) >> 16);
        }
    }
}

#[test]
fn realtek_cdrom_eject_matches_usb_modeswitch() {
    assert!(udesc::modeswitch(0x0BDA, 0x1A2B));
    assert!(udesc::modeswitch(0x0BDA, 0xA192));
    assert!(!udesc::modeswitch(0x0BDA, 0xC820)); // already the Wi-Fi function
    assert!(!udesc::modeswitch(0x0781, 0x5567)); // a real stick
    let cbws: Vec<Vec<u8>> = udesc::EJECT_CBWS.iter().map(|s| udesc::hex_bytes(s)).collect();
    for (i, c) in cbws.iter().enumerate() {
        assert_eq!(c.len(), 31, "a CBW is 31 bytes");
        assert_eq!(&c[0..4], b"USBC");
        assert_eq!(&c[8..12], &[0, 0, 0, 0], "no data stage");
        assert_eq!(c[13], (i / 2) as u8, "LUN 0 twice, then LUN 1");
        assert_eq!(c[14], 6, "6-byte CDBs");
    }
    assert_eq!(cbws[0][15], 0x1E); // PREVENT ALLOW MEDIUM REMOVAL (allow)
    assert_eq!(cbws[0][19], 0x00);
    assert_eq!(cbws[1][15], 0x1B); // START STOP UNIT
    assert_eq!(cbws[1][19], 0x02, "LoEj=1, Start=0: eject");
    assert_eq!(cbws[2][15], 0x1E);
    assert_eq!(cbws[3][15], 0x1B);
    assert_eq!(udesc::hex_bytes("0aFF"), vec![0x0A, 0xFF]);
}

// ---------------------------------------------------------------------------------------
// class.rs: finding the network function
// ---------------------------------------------------------------------------------------

#[test]
fn finds_qemu_rndis_and_ecm() {
    let r = class::find_functions(&rndis_config());
    assert_eq!(r.len(), 1);
    let f = r[0];
    assert_eq!((f.kind, f.config_value, f.comm_iface, f.data_iface, f.data_alt), (class::Kind::Rndis, 2, 0, 1, 0));
    assert_eq!((f.notify_ep, f.ep_in, f.ep_out, f.mps_in), (0x81, 0x82, 0x02, 64));
    let e = class::find_functions(&ecm_config());
    assert_eq!(e.len(), 1);
    let f = e[0];
    assert_eq!((f.kind, f.config_value, f.data_alt, f.mac_string, f.max_segment), (class::Kind::Ecm, 1, 1, 3, 1514));
    assert_eq!((f.ep_in, f.ep_out, f.mps_out), (0x82, 0x02, 512));
    let n = class::find_functions(&ncm_config());
    assert_eq!((n[0].kind, n[0].notify_ep, n[0].ep_in, n[0].ep_out, n[0].mac_string), (class::Kind::Ncm, 0x83, 0x81, 0x01, 4));
}

#[test]
fn a_function_without_a_bulk_pair_is_not_offered() {
    let c = config(1, &[&iface(0, 0, 1, 2, 6, 0), &[5, 0x24, 6, 0, 1], &ep(0x81, 3, 16, 9), &iface(1, 0, 1, 0x0A, 0, 0), &ep(0x82, 2, 512, 0)]);
    assert!(class::find_functions(&c).is_empty());
    // A mass-storage stick is not a network function
    let c = config(1, &[&iface(0, 0, 2, 8, 6, 0x50), &ep(0x81, 2, 512, 0), &ep(0x02, 2, 512, 0)]);
    assert!(class::find_functions(&c).is_empty());
}

#[test]
fn choice_of_function() {
    let mut all = class::find_functions(&rndis_config());
    all.extend(class::find_functions(&ecm_config()));
    assert_eq!(class::choose(&all, None).unwrap().kind, class::Kind::Ecm);
    assert_eq!(class::choose(&all, Some(class::Kind::Rndis)).unwrap().kind, class::Kind::Rndis);
    assert_eq!(class::choose(&all, Some(class::Kind::Ncm)).unwrap().kind, class::Kind::Ecm);
    all.extend(class::find_functions(&ncm_config()));
    assert_eq!(class::choose(&all, None).unwrap().kind, class::Kind::Ncm);
    assert!(class::choose(&[], None).is_none());
}

#[test]
fn mac_strings_and_addresses() {
    assert_eq!(class::mac_of_string(b"40544E554C4C"), Some([0x40, 0x54, 0x4E, 0x55, 0x4C, 0x4C]));
    assert_eq!(class::mac_of_string(b"525400abcdef"), Some([0x52, 0x54, 0, 0xAB, 0xCD, 0xEF]));
    assert_eq!(class::mac_of_string(b"5254"), None);
    assert_eq!(class::mac_of_string(b"5254zz123456"), None);
    // A string descriptor: UTF-16LE, its length byte bounds it (a lying one too)
    let d = [8u8, 3, b'A', 0, b'b', 0, 0xE9, 0];
    assert_eq!(class::string_ascii(&d), b"Ab\xE9".iter().map(|&c| if c < 0x7F { c } else { b'?' }).collect::<Vec<_>>());
    assert_eq!(class::string_ascii(&[200, 3, b'x', 0]), b"x".to_vec());
    assert_eq!(class::string_ascii(&[1]), Vec::<u8>::new());
    assert_eq!(class::string_ascii(&[]), Vec::<u8>::new());
    assert!(class::mac_ok(&[0x52, 0x54, 0, 1, 2, 3]));
    assert!(!class::mac_ok(&[0; 6]));
    assert!(!class::mac_ok(&[0x01, 0, 0x5E, 0, 0, 1]));
    let m = class::made_up_mac(0x1234_5678);
    assert!(class::mac_ok(&m) && m[0] & 2 != 0, "unicast, locally administered");
}

#[test]
fn cdc_notifications() {
    assert_eq!(class::notification(&[0xA1, 0x00, 1, 0, 0, 0, 0, 0]), Some((class::NOTIFY_NETWORK_CONNECTION, 1)));
    assert_eq!(class::notification(&[0xA1, 0x00, 1, 0]), None);
    assert_eq!(class::notification(&[0x21, 0x00, 1, 0, 0, 0, 0, 0]), None);
}

// ---------------------------------------------------------------------------------------
// rndis.rs
// ---------------------------------------------------------------------------------------

fn u32s(v: &[u32]) -> Vec<u8> {
    v.iter().flat_map(|x| x.to_le_bytes()).collect()
}

#[test]
fn rndis_requests_carry_their_length() {
    for m in [rndis::init(1, 16384), rndis::query(2, rndis::OID_802_3_PERMANENT_ADDRESS, 48), rndis::set_u32(3, rndis::OID_GEN_CURRENT_PACKET_FILTER, rndis::FILTER_DEFAULT), rndis::keepalive_cmplt(4)] {
        let len = u32::from_le_bytes(m[4..8].try_into().unwrap()) as usize;
        assert_eq!(len, m.len());
    }
    // A query's input buffer lies inside the message (QEMU stalls one whose offset is at its end)
    let q = rndis::query(5, rndis::OID_GEN_MEDIA_CONNECT_STATUS, 4);
    let (n, off) = (u32::from_le_bytes(q[16..20].try_into().unwrap()) as usize, u32::from_le_bytes(q[20..24].try_into().unwrap()) as usize);
    assert!(n > 0 && 8 + off < q.len() && 8 + off + n <= q.len());
    let s = rndis::set_u32(3, rndis::OID_GEN_CURRENT_PACKET_FILTER, 0x0D);
    // The buffer offset (20) counts from byte 8: the value sits at 28
    assert_eq!(&s[28..32], &0x0Du32.to_le_bytes());
}

#[test]
fn rndis_replies() {
    let init = u32s(&[rndis::MSG_INIT | rndis::CMPLT, 52, 1, 0, 1, 0, 1, 0, 1, 1600, 3, 0, 0]);
    assert_eq!(rndis::parse_reply(&init), Some(rndis::Reply::Init { id: 1, status: 0, max_packets: 1, max_transfer: 1600, align: 3 }));
    let mut q = u32s(&[rndis::MSG_QUERY | rndis::CMPLT, 30, 2, 0, 6, 16]);
    q.extend_from_slice(&[0x52, 0x54, 0, 0x12, 0x34, 0x56]);
    assert_eq!(rndis::parse_reply(&q), Some(rndis::Reply::Query { id: 2, status: 0, info: vec![0x52, 0x54, 0, 0x12, 0x34, 0x56] }));
    // Hostile: the buffer outside the message, a length past the bytes, offsets overflowing
    let bad = u32s(&[rndis::MSG_QUERY | rndis::CMPLT, 24, 2, 0, 6, 1000]);
    assert_eq!(rndis::parse_reply(&bad), None);
    let bad = u32s(&[rndis::MSG_QUERY | rndis::CMPLT, 24, 2, 0, u32::MAX, u32::MAX]);
    assert_eq!(rndis::parse_reply(&bad), None);
    assert_eq!(rndis::parse_reply(&u32s(&[rndis::MSG_INIT | rndis::CMPLT, 400, 1])), None);
    assert_eq!(rndis::parse_reply(&u32s(&[rndis::MSG_INIT | rndis::CMPLT, 16, 1, 0])), None, "too short for its fields");
    assert_eq!(rndis::parse_reply(&u32s(&[rndis::MSG_KEEPALIVE, 12, 9])), Some(rndis::Reply::Keepalive { id: 9 }));
    assert_eq!(rndis::parse_reply(&u32s(&[rndis::MSG_INDICATE, 20, rndis::STATUS_MEDIA_CONNECT, 0, 0])), Some(rndis::Reply::Indicate { status: rndis::STATUS_MEDIA_CONNECT }));
    assert_eq!(rndis::parse_reply(&u32s(&[rndis::MSG_SET | rndis::CMPLT, 16, 3, 0])), Some(rndis::Reply::Done { id: 3, status: 0 }));
    assert_eq!(rndis::parse_reply(&u32s(&[0x99, 8])), Some(rndis::Reply::Other(0x99)));
    assert_eq!(rndis::parse_reply(&[1, 2, 3]), None);
}

#[test]
fn rndis_data_packets_round_trip() {
    let frames: Vec<Vec<u8>> = vec![vec![0xAA; 60], (0..1514).map(|i| i as u8).collect(), vec![1; 14]];
    let mut t = Vec::new();
    for f in &frames {
        rndis::wrap(f, &mut t);
    }
    let got: Vec<Vec<u8>> = rndis::unwrap(&t).into_iter().map(|(o, n)| t[o..o + n].to_vec()).collect();
    assert_eq!(got, frames);
}

#[test]
fn rndis_hostile_data_packets() {
    let mut t = Vec::new();
    rndis::wrap(&[7; 60], &mut t);
    // Data offset pointing into the header: skipped, the next packet still read
    let mut bad = t.clone();
    bad[8..12].copy_from_slice(&4u32.to_le_bytes());
    bad.extend_from_slice(&t);
    assert_eq!(rndis::unwrap(&bad), vec![(t.len() + 44, 60)]);
    // Data length past the message: skipped
    let mut bad = t.clone();
    bad[12..16].copy_from_slice(&61u32.to_le_bytes());
    assert!(rndis::unwrap(&bad).is_empty());
    let mut bad = t.clone();
    bad[12..16].copy_from_slice(&u32::MAX.to_le_bytes());
    bad[8..12].copy_from_slice(&u32::MAX.to_le_bytes());
    assert!(rndis::unwrap(&bad).is_empty());
    // Message length shorter than a header, or past the transfer: stop
    let mut bad = t.clone();
    bad[4..8].copy_from_slice(&8u32.to_le_bytes());
    assert!(rndis::unwrap(&bad).is_empty());
    let mut bad = t.clone();
    bad[4..8].copy_from_slice(&1000u32.to_le_bytes());
    assert!(rndis::unwrap(&bad).is_empty());
    // A truncated transfer
    assert!(rndis::unwrap(&t[..50]).is_empty());
}

// ---------------------------------------------------------------------------------------
// ncm.rs
// ---------------------------------------------------------------------------------------

fn params(div: u16, rem: u16) -> ncm::Params {
    ncm::Params { in_max: 16384, out_max: 16384, out_divisor: div, out_remainder: rem, out_align: 4, out_max_datagrams: 1 }
}

#[test]
fn ncm_blocks_round_trip() {
    for (div, rem) in [(1, 0), (4, 0), (4, 2), (512, 14), (0, 0), (9999, 9999)] {
        let f: Vec<u8> = (0..1514).map(|i| (i * 7) as u8).collect();
        let mut b = vec![0xEE; 3]; // appended after other bytes
        ncm::wrap(&f, 5, &params(div, rem), &mut b);
        let blk = &b[3..];
        let got = ncm::unwrap(blk);
        assert_eq!(got.len(), 1);
        let (o, n) = got[0];
        assert_eq!(&blk[o..o + n], &f[..]);
        let d = (div as usize).clamp(1, 512);
        assert_eq!(o % d, (rem as usize) % d, "placed as the device asked");
    }
}

#[test]
fn ncm_params() {
    let mut d = vec![0u8; 28];
    d[4..8].copy_from_slice(&16384u32.to_le_bytes());
    d[16..20].copy_from_slice(&8192u32.to_le_bytes());
    d[20..22].copy_from_slice(&4u16.to_le_bytes());
    d[22..24].copy_from_slice(&2u16.to_le_bytes());
    let p = ncm::parse_params(&d).unwrap();
    assert_eq!((p.in_max, p.out_max, p.out_divisor, p.out_remainder), (16384, 8192, 4, 2));
    assert!(ncm::parse_params(&d[..27]).is_none());
}

/// An NTB16 by hand: header, then one table at `ndp` with `entries`.
fn ntb(len: usize, ndp: usize, next: u16, entries: &[(u16, u16)]) -> Vec<u8> {
    let mut b = vec![0u8; len];
    b[0..4].copy_from_slice(b"NCMH");
    b[4..6].copy_from_slice(&12u16.to_le_bytes());
    b[8..10].copy_from_slice(&(len as u16).to_le_bytes());
    b[10..12].copy_from_slice(&(ndp as u16).to_le_bytes());
    b[ndp..ndp + 4].copy_from_slice(b"NCM0");
    let tlen = 8 + 4 * (entries.len() + 1);
    b[ndp + 4..ndp + 6].copy_from_slice(&(tlen as u16).to_le_bytes());
    b[ndp + 6..ndp + 8].copy_from_slice(&next.to_le_bytes());
    for (i, (o, n)) in entries.iter().enumerate() {
        b[ndp + 8 + 4 * i..ndp + 10 + 4 * i].copy_from_slice(&o.to_le_bytes());
        b[ndp + 10 + 4 * i..ndp + 12 + 4 * i].copy_from_slice(&n.to_le_bytes());
    }
    b
}

#[test]
fn ncm_hostile_blocks() {
    // Datagrams outside the block, too short, inside the header: dropped; good ones kept
    let b = ntb(400, 12, 0, &[(100, 60), (390, 60), (4, 60), (200, 10), (300, 100)]);
    assert_eq!(ncm::unwrap(&b), vec![(100, 60), (300, 100)]);
    // A table that points to itself: bounded
    let b = ntb(400, 12, 12, &[(100, 60)]);
    assert_eq!(ncm::unwrap(&b).len(), 32);
    // A table past the block, inside the header, with a bad signature
    assert!(ncm::unwrap(&ntb(400, 12, 0, &[(100, 60)])[..30]).is_empty());
    let mut b = ntb(400, 12, 0, &[(100, 60)]);
    b[10..12].copy_from_slice(&4u16.to_le_bytes());
    assert!(ncm::unwrap(&b).is_empty());
    let mut b = ntb(400, 12, 0, &[(100, 60)]);
    b[12] = b'X';
    assert!(ncm::unwrap(&b).is_empty());
    let mut b = ntb(400, 12, 0, &[(100, 60)]);
    b[0] = 0;
    assert!(ncm::unwrap(&b).is_empty());
    // The block length larger than the bytes: the bytes bound it
    let mut b = ntb(400, 12, 0, &[(100, 60), (350, 60)]);
    b[8..10].copy_from_slice(&60000u16.to_le_bytes());
    assert_eq!(ncm::unwrap(&b), vec![(100, 60)], "the datagram running past the bytes is dropped");
}

// ---------------------------------------------------------------------------------------
// Everything a device can send, at random: no panic, every range inside the bytes
// ---------------------------------------------------------------------------------------

#[test]
fn random_device_input_never_panics() {
    let mut r = Lcg(0x5EED_16);
    for round in 0..20_000 {
        let n = (r.next() % 600) as usize;
        let mut d = r.bytes(n);
        // Make some of them look like the real thing so the parsers go deeper
        match round % 4 {
            1 if d.len() >= 12 => d[0..4].copy_from_slice(b"NCMH"),
            2 if d.len() >= 8 => d[0..4].copy_from_slice(&rndis::MSG_PACKET.to_le_bytes()),
            3 if d.len() >= 9 => {
                d[0] = 9;
                d[1] = 2;
            }
            _ => {}
        }
        for (o, len) in ncm::unwrap(&d) {
            assert!(o + len <= d.len());
        }
        for (o, len) in rndis::unwrap(&d) {
            assert!(o + len <= d.len());
        }
        let _ = rndis::parse_reply(&d);
        let _ = class::find_functions(&d);
        let _ = class::notification(&d);
        let _ = class::string_ascii(&d);
        let _ = class::mac_of_string(&d);
        let _ = ncm::parse_params(&d);
        for i in 0..3 {
            let _ = udesc::find_alt(&d, i, 0);
        }
        let _ = udesc::config_value(&d);
        for (o, len) in udesc::out_entries(&d, 64, 16384) {
            assert!(o + len <= d.len());
        }
    }
    // Real descriptors with random bytes flipped
    for base in [rndis_config(), ecm_config(), ncm_config()] {
        for _ in 0..5000 {
            let mut c = base.clone();
            for _ in 0..1 + r.next() % 4 {
                let i = (r.next() as usize) % c.len();
                c[i] = r.next() as u8;
            }
            for f in class::find_functions(&c) {
                assert!(f.mps_in >= 8 && f.mps_out >= 8);
            }
            let _ = udesc::find_alt(&c, 1, 1);
        }
    }
}

// ---------------------------------------------------------------------------------------
// route.rs: net-server's choice of card
// ---------------------------------------------------------------------------------------

fn card(link: bool, ip: [u8; 4], gw: [u8; 4]) -> route::CardView {
    route::CardView { present: true, link, ip, mask: [255, 255, 255, 0], gateway: gw }
}

#[test]
fn default_route_priority() {
    let eth = card(true, [10, 0, 2, 15], [10, 0, 2, 2]);
    let usb = card(true, [10, 0, 3, 15], [10, 0, 3, 2]);
    let none = route::CardView::default();
    // Wired first, then USB
    assert_eq!(route::default_card(&[eth, usb]), Some(0));
    assert_eq!(route::default_card(&[none, usb]), Some(1));
    // Wired without carrier or without an address: USB
    assert_eq!(route::default_card(&[card(false, [10, 0, 2, 15], [10, 0, 2, 2]), usb]), Some(1));
    assert_eq!(route::default_card(&[card(true, [0; 4], [0; 4]), usb]), Some(1));
    // A gateway counts before carrier alone, carrier before nothing
    assert_eq!(route::default_card(&[card(true, [10, 0, 2, 15], [0; 4]), usb]), Some(1));
    assert_eq!(route::default_card(&[card(false, [10, 0, 2, 15], [10, 0, 2, 2]), card(false, [10, 0, 3, 15], [10, 0, 3, 2])]), Some(0));
    // No address anywhere: none (net-server keeps eth0 then)
    assert_eq!(route::default_card(&[none, none]), None);
    // A gone adapter keeps no route even with an address noted
    let mut gone = usb;
    gone.present = false;
    assert_eq!(route::default_card(&[none, gone]), None);
    // A single card: as before
    assert_eq!(route::default_card(&[eth]), Some(0));
}

#[test]
fn routes_by_subnet_then_default() {
    let eth = card(true, [10, 0, 2, 15], [10, 0, 2, 2]);
    let usb = card(true, [192, 168, 42, 7], [192, 168, 42, 129]);
    assert_eq!(route::route(&[eth, usb], [192, 168, 42, 129]), Some(1), "the phone's own subnet goes by usb0");
    assert_eq!(route::route(&[eth, usb], [10, 0, 2, 3]), Some(0));
    assert_eq!(route::route(&[eth, usb], [93, 184, 216, 34]), Some(0), "the rest by the default route");
    let eth_down = card(false, [10, 0, 2, 15], [10, 0, 2, 2]);
    assert_eq!(route::route(&[eth_down, usb], [93, 184, 216, 34]), Some(1));
    // Both on the same subnet: the one with carrier
    let usb_same = card(true, [10, 0, 2, 16], [10, 0, 2, 2]);
    assert_eq!(route::route(&[eth_down, usb_same], [10, 0, 2, 3]), Some(1));
    assert_eq!(route::route(&[eth, usb_same], [10, 0, 2, 3]), Some(0));
    assert_eq!(route::route(&[route::CardView::default(); 2], [1, 1, 1, 1]), None);
}

// ---------------------------------------------------------------------------------------
// Review round 1 (wave 16): source routing, DNS and DHCP choice, NCM alignment and size,
// window spans
// ---------------------------------------------------------------------------------------

#[test]
fn a_cards_own_source_keeps_the_packet_on_that_card() {
    let eth = card(true, [10, 0, 2, 15], [10, 0, 2, 2]);
    let usb = card(true, [10, 0, 3, 15], [10, 0, 3, 2]);
    let off_link = [93, 184, 216, 34];
    // By destination: the default card (eth0)
    assert_eq!(route::route(&[eth, usb], off_link), Some(0));
    // A reply from usb0's address goes out usb0, eth0's out eth0
    assert_eq!(route::route_from(&[eth, usb], [10, 0, 3, 15], off_link), Some(1));
    assert_eq!(route::route_from(&[eth, usb], [10, 0, 2, 15], off_link), Some(0));
    // No source, or one that is no card's: by destination
    assert_eq!(route::route_from(&[eth, usb], [0; 4], off_link), Some(0));
    assert_eq!(route::route_from(&[eth, usb], [127, 0, 0, 1], [10, 0, 3, 9]), Some(1));
    // A card that went (no address) does not keep it
    let gone = route::CardView { present: false, ..usb };
    assert_eq!(route::route_from(&[eth, gone], [10, 0, 3, 15], off_link), Some(0));
}

#[test]
fn dns_and_dhcp_choices() {
    assert_eq!(route::dns_choice([10, 0, 3, 3], [10, 0, 2, 3]), [10, 0, 3, 3]);
    assert_eq!(route::dns_choice([0; 4], [10, 0, 2, 3]), [10, 0, 2, 3]);
    let eth = card(true, [10, 0, 2, 15], [10, 0, 2, 2]);
    let usb_new = card(true, [0; 4], [0; 4]);
    let none = route::CardView::default();
    // The card without an address first, else the default route's card
    assert_eq!(route::dhcp_card(&[eth, usb_new], 0), 1);
    assert_eq!(route::dhcp_card(&[eth, none], 0), 0);
    assert_eq!(route::dhcp_card(&[card(true, [0; 4], [0; 4]), usb_new], 1), 0);
}

#[test]
fn ncm_blocks_honour_alignment_and_size() {
    let f = vec![0x5A; 1514];
    for align in [4u16, 8, 16, 64, 0, 3, 1024] {
        let p = ncm::Params { out_align: align, ..params(4, 0) };
        let mut b = Vec::new();
        assert!(ncm::wrap(&f, 1, &p, &mut b));
        let ndp = u16::from_le_bytes([b[10], b[11]]) as usize;
        assert_eq!(ndp % ncm::ndp_align(&p), 0, "align {}", align);
        assert!(ndp >= ncm::NTH16_LEN);
        let got = ncm::unwrap(&b);
        assert_eq!(got.len(), 1);
        assert_eq!(&b[got[0].0..got[0].0 + got[0].1], &f[..]);
    }
    assert_eq!(ncm::ndp_align(&ncm::Params { out_align: 3, ..params(4, 0) }), 4);
    // A block larger than the device's dwNtbOutMaxSize is not made
    let small = ncm::Params { out_max: 2048, ..params(4, 0) };
    let mut b = vec![1, 2];
    assert!(ncm::wrap(&f, 1, &small, &mut b));
    let before = b.len();
    assert!(!ncm::wrap(&vec![0; 2040], 1, &small, &mut b));
    assert_eq!(b.len(), before, "nothing appended");
    // One byte is left for the pad the caller may add: a block of exactly dwNtbOutMaxSize is
    // not made
    let mut probe = Vec::new();
    assert!(ncm::wrap(&[0; 100], 1, &small, &mut probe));
    let overhead = probe.len() - 100;
    assert!(!ncm::wrap(&vec![0; 2048 - overhead], 1, &small, &mut Vec::new()));
    assert!(ncm::wrap(&vec![0; 2047 - overhead], 1, &small, &mut Vec::new()));
    // A tiny (bogus) maximum is ignored
    assert!(ncm::wrap(&f, 1, &ncm::Params { out_max: 100, ..params(4, 0) }, &mut Vec::new()));
}

#[test]
fn window_spans_never_wrap() {
    assert_eq!(udesc::span(0, 16, 64), Some((0, 16)));
    assert_eq!(udesc::span(48, 16, 64), Some((48, 64)));
    assert_eq!(udesc::span(49, 16, 64), None);
    assert_eq!(udesc::span(u64::MAX, 16, 64), None);
    assert_eq!(udesc::span(u64::MAX - 8, 16, 64), None);
    assert_eq!(udesc::span(8, usize::MAX, 64), None);
    assert_eq!(udesc::span(64, 0, 64), Some((64, 64)));
}

// w21-w begin: wlan0 as the third card (priority: wired, USB, Wi-Fi)
#[test]
fn wlan0_is_the_last_choice_for_the_default_route() {
    let eth = card(true, [10, 0, 2, 15], [10, 0, 2, 2]);
    let usb = card(true, [192, 168, 42, 7], [192, 168, 42, 129]);
    let wlan = card(true, [192, 168, 1, 50], [192, 168, 1, 1]);
    let none = route::CardView::default();
    let eth_down = card(false, [10, 0, 2, 15], [10, 0, 2, 2]);
    assert_eq!(route::default_card(&[eth, usb, wlan]), Some(0));
    assert_eq!(route::default_card(&[none, usb, wlan]), Some(1));
    assert_eq!(route::default_card(&[none, none, wlan]), Some(2), "Wi-Fi alone: the default route");
    assert_eq!(route::default_card(&[eth_down, none, wlan]), Some(2), "Ethernet unplugged: Wi-Fi");
    // Wi-Fi associated again after a drop (no carrier while away): back to it
    let wlan_lost = card(false, [192, 168, 1, 50], [192, 168, 1, 1]);
    assert_eq!(route::default_card(&[eth_down, none, wlan_lost]), Some(0), "carrier-less, both: the first");
    // Its own subnet and its own source address go by wlan0
    assert_eq!(route::route(&[eth, none, wlan], [192, 168, 1, 1]), Some(2));
    assert_eq!(route::route_from(&[eth, none, wlan], [192, 168, 1, 50], [93, 184, 216, 34]), Some(2));
    // DHCP without a card asked for: the first card present without an address
    let wlan_new = card(true, [0; 4], [0; 4]);
    assert_eq!(route::dhcp_card(&[eth, none, wlan_new], 0), 2);
}
// w21-w end
