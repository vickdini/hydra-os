//! AF_PACKET: the classic BPF interpreter and checks, the `TPACKET_V2` ring layout.

use crate::lxnet::bpf::{self, Frame, Insn};
use crate::lxnet::pktfmt::*;

fn i(code: u16, jt: u8, jf: u8, k: u32) -> Insn {
    Insn { code, jt, jf, k }
}

/// `ip and udp dst port 67` as libpcap compiles it for a raw socket (Ethernet header kept).
fn dhcp_server_filter() -> Vec<Insn> {
    vec![
        i(0x28, 0, 0, 12),      // ldh [12]
        i(0x15, 0, 8, 0x800),   // jeq #0x800
        i(0x30, 0, 0, 23),      // ldb [23]
        i(0x15, 0, 6, 17),      // jeq #17
        i(0x28, 0, 0, 20),      // ldh [20]
        i(0x45, 4, 0, 0x1fff),  // jset #0x1fff (a fragment)
        i(0xb1, 0, 0, 14),      // ldxb 4*([14]&0xf)
        i(0x48, 0, 0, 16),      // ldh [x+16]
        i(0x15, 0, 1, 67),      // jeq #67
        i(0x06, 0, 0, 0x40000), // ret #262144
        i(0x06, 0, 0, 0),       // ret #0
    ]
}

/// An Ethernet + IPv4 + UDP frame to `dport` (`frag`: the fragment offset field).
fn udp_frame(dport: u16, frag: u16) -> Vec<u8> {
    let mut f = vec![0xFFu8; 6];
    f.extend_from_slice(&[0x52, 0x54, 0, 0x12, 0x34, 0x56]);
    f.extend_from_slice(&[0x08, 0x00]);
    let mut ip = vec![0x45, 0, 0, 28 + 8, 0, 0];
    ip.extend_from_slice(&frag.to_be_bytes());
    ip.extend_from_slice(&[64, 17, 0, 0, 0, 0, 0, 0, 255, 255, 255, 255]);
    f.extend_from_slice(&ip);
    f.extend_from_slice(&68u16.to_be_bytes());
    f.extend_from_slice(&dport.to_be_bytes());
    f.extend_from_slice(&[0, 16, 0, 0]);
    f.extend_from_slice(&[1, 2, 3, 4, 5, 6, 7, 8]);
    f
}

fn raw(bytes: &[u8]) -> Frame<'_> {
    Frame { bytes, start: 0, proto: u16::from_be_bytes([bytes[12], bytes[13]]), pkttype: 1, ifindex: 2 }
}

#[test]
fn the_dhcp_filter_takes_only_its_port() {
    let p = dhcp_server_filter();
    assert!(bpf::check(&p));
    assert_eq!(bpf::run(&p, &raw(&udp_frame(67, 0))), 0x40000);
    assert_eq!(bpf::run(&p, &raw(&udp_frame(68, 0))), 0);
    // A later fragment has no UDP header
    assert_eq!(bpf::run(&p, &raw(&udp_frame(67, 0x0010))), 0);
    // ARP
    let mut arp = udp_frame(67, 0);
    arp[12..14].copy_from_slice(&[0x08, 0x06]);
    assert_eq!(bpf::run(&p, &raw(&arp)), 0);
    // A frame cut short: the load past its end ends the program with 0
    let f = udp_frame(67, 0);
    assert_eq!(bpf::run(&p, &raw(&f[..37])), 0);
    assert_eq!(bpf::run(&p, &raw(&f[..38])), 0x40000);
}

#[test]
fn a_cooked_socket_filters_from_the_network_header() {
    // busybox udhcpc's shape: ldb [9]; jeq 17; ldh [6]; jset 0x1fff; ldxb 4*([0]&0xf);
    // ldh [x+2]; jeq 68; ret -1; ret 0
    let p = vec![
        i(0x30, 0, 0, 9),
        i(0x15, 0, 6, 17),
        i(0x28, 0, 0, 6),
        i(0x45, 4, 0, 0x1fff),
        i(0xb1, 0, 0, 0),
        i(0x48, 0, 0, 2),
        i(0x15, 0, 1, 68),
        i(0x06, 0, 0, 0xFFFF_FFFF),
        i(0x06, 0, 0, 0),
    ];
    assert!(bpf::check(&p));
    let f = udp_frame(68, 0);
    let cooked = Frame { bytes: &f, start: 14, proto: 0x800, pkttype: 1, ifindex: 2 };
    assert_eq!(bpf::run(&p, &cooked), 0xFFFF_FFFF);
    let f = udp_frame(67, 0);
    assert_eq!(bpf::run(&p, &Frame { bytes: &f, start: 14, proto: 0x800, pkttype: 1, ifindex: 2 }), 0);
    // LEN is the socket's data length
    let len = vec![i(0x80, 0, 0, 0), i(0x16, 0, 0, 0)];
    let f = udp_frame(68, 0);
    assert_eq!(bpf::run(&len, &Frame { bytes: &f, start: 14, proto: 0x800, pkttype: 1, ifindex: 2 }), (f.len() - 14) as u32);
    assert_eq!(bpf::run(&len, &raw(&f)), f.len() as u32);
}

#[test]
fn ancillary_and_relative_loads() {
    let f = udp_frame(67, 0);
    // ld proto (SKF_AD_OFF + 0); ret a
    let p = vec![i(0x20, 0, 0, 0xFFFF_F000), i(0x16, 0, 0, 0)];
    assert!(bpf::check(&p));
    assert_eq!(bpf::run(&p, &raw(&f)), 0x800);
    // ld pkttype; ret a
    let p = vec![i(0x20, 0, 0, 0xFFFF_F004), i(0x16, 0, 0, 0)];
    assert_eq!(bpf::run(&p, &raw(&f)), 1);
    // ld ifindex
    let p = vec![i(0x20, 0, 0, 0xFFFF_F008), i(0x16, 0, 0, 0)];
    assert_eq!(bpf::run(&p, &raw(&f)), 2);
    // ldb [SKF_NET_OFF + 9]: the IP protocol, wherever the socket's data starts
    let p = vec![i(0x30, 0, 0, (-0x100000i32 + 9) as u32), i(0x16, 0, 0, 0)];
    assert_eq!(bpf::run(&p, &raw(&f)), 17);
    // ldh [SKF_LL_OFF + 12]: the ethertype from the link-layer header, even when cooked
    let p = vec![i(0x28, 0, 0, (-0x200000i32 + 12) as u32), i(0x16, 0, 0, 0)];
    assert_eq!(bpf::run(&p, &Frame { bytes: &f, start: 14, proto: 0x800, pkttype: 1, ifindex: 2 }), 0x800);
}

#[test]
fn alu_memory_and_tax_txa() {
    let f = udp_frame(67, 0);
    let p = vec![
        i(0x00, 0, 0, 10),  // ld #10
        i(0x04, 0, 0, 5),   // add #5 -> 15
        i(0x24, 0, 0, 3),   // mul #3 -> 45
        i(0x02, 0, 0, 3),   // st M[3]
        i(0x01, 0, 0, 4),   // ldx #4
        i(0x3c, 0, 0, 0),   // div x -> 11
        i(0x94, 0, 0, 4),   // mod #4 -> 3
        i(0x07, 0, 0, 0),   // tax -> x = 3
        i(0x60, 0, 0, 3),   // ld M[3] -> 45
        i(0x1c, 0, 0, 0),   // sub x -> 42
        i(0x64, 0, 0, 1),   // lsh #1 -> 84
        i(0xa4, 0, 0, 0xFF),// xor #255 -> 171
        i(0x16, 0, 0, 0),   // ret a
    ];
    assert!(bpf::check(&p));
    assert_eq!(bpf::run(&p, &raw(&f)), 171);
    // Division by a zero X ends the program with 0
    let p = vec![i(0x00, 0, 0, 10), i(0x01, 0, 0, 0), i(0x3c, 0, 0, 0), i(0x16, 0, 0, 0)];
    assert!(bpf::check(&p));
    assert_eq!(bpf::run(&p, &raw(&f)), 0);
    // ja skips; txa
    let p = vec![i(0x01, 0, 0, 7), i(0x05, 0, 0, 1), i(0x06, 0, 0, 1), i(0x87, 0, 0, 0), i(0x16, 0, 0, 0)];
    assert!(bpf::check(&p));
    assert_eq!(bpf::run(&p, &raw(&f)), 7);
}

#[test]
fn bad_programs_are_refused() {
    assert!(!bpf::check(&[]));
    // No return at the end
    assert!(!bpf::check(&[i(0x00, 0, 0, 1)]));
    // A jump past the end
    assert!(!bpf::check(&[i(0x15, 3, 0, 1), i(0x06, 0, 0, 0)]));
    assert!(!bpf::check(&[i(0x05, 0, 0, 1), i(0x06, 0, 0, 0)]));
    // Division by a constant 0
    assert!(!bpf::check(&[i(0x34, 0, 0, 0), i(0x06, 0, 0, 0)]));
    // Scratch memory past its 16 words
    assert!(!bpf::check(&[i(0x02, 0, 0, 16), i(0x06, 0, 0, 0)]));
    assert!(!bpf::check(&[i(0x60, 0, 0, 16), i(0x06, 0, 0, 0)]));
    // Unknown codes
    assert!(!bpf::check(&[i(0xFFFF, 0, 0, 0), i(0x06, 0, 0, 0)]));
    assert!(!bpf::check(&[i(0x18 | 0x20, 0, 0, 0), i(0x06, 0, 0, 0)]));
    // Too long
    let long = vec![i(0x06, 0, 0, 0); bpf::MAX_INSNS + 1];
    assert!(!bpf::check(&long));
    // parse: 8 bytes per instruction, little-endian
    let b = [0x28, 0, 1, 2, 12, 0, 0, 0];
    assert_eq!(bpf::parse(&b), vec![i(0x28, 1, 2, 12)]);
}

fn req(bs: u32, bn: u32, fs: u32, fnr: u32) -> Vec<u8> {
    [bs, bn, fs, fnr].iter().flat_map(|v| v.to_le_bytes()).collect()
}

#[test]
fn ring_requests() {
    // libpcap's shape: 4 KiB blocks, two 2032-byte frames each (TPACKET_ALIGN'd)
    let g = Geometry::parse(&req(4096, 512, 2048, 1024), 4).unwrap().unwrap();
    assert_eq!(g.bytes(), 4096 * 512);
    assert_eq!(g.frame_at(0), 0);
    assert_eq!(g.frame_at(1), 2048);
    assert_eq!(g.frame_at(2), 4096);
    assert_eq!(g.frame_at(1023), 511 * 4096 + 2048);
    // Frames never cross a block: 3 frames of 1360 in 4096, the rest unused
    let g = Geometry::parse(&req(4096, 2, 1360, 6), 0).unwrap().unwrap();
    assert_eq!(g.frame_at(3), 4096);
    // Teardown
    assert_eq!(Geometry::parse(&req(0, 0, 0, 0), 0), Ok(None));
    // frame_nr must match the blocks
    assert_eq!(Geometry::parse(&req(4096, 2, 2048, 5), 0), Err(-22));
    // Not a page multiple, not 16-aligned frames, frames below the header
    assert_eq!(Geometry::parse(&req(5000, 1, 2048, 2), 0), Err(-22));
    assert_eq!(Geometry::parse(&req(4096, 1, 2040, 2), 0), Err(-22));
    assert_eq!(Geometry::parse(&req(4096, 1, 48, 85), 0), Err(-22));
    assert_eq!(Geometry::parse(&req(4096, 1, 64, 64), 16), Err(-22));
    // wave15 GE review: a frame must hold one byte at the raw tp_mac (66 + reserve)
    assert_eq!(Geometry::parse(&req(4096, 1, 64, 64), 0), Err(-22));
    assert!(Geometry::parse(&req(4096, 1, 80, 51), 0).unwrap().is_some());
    assert_eq!(Geometry::parse(&req(4096, 1, 80, 51), 14), Err(-22));
    // Too much memory: ENOMEM (libpcap asks again with fewer blocks)
    assert_eq!(Geometry::parse(&req(1 << 20, 65, 2048, 65 * 512), 0), Err(-12));
    assert_eq!(Geometry::parse(&req(4096, 1, 2048, 2)[..12], 0), Err(-22));
}

#[test]
fn frame_offsets_as_linux() {
    // SOCK_RAW: the network header 16-aligned after the header, address and a 16-byte
    // minimum link header, then the reserve; the Ethernet header right before it
    assert_eq!(offsets(0, false), (66, 80));
    assert_eq!(offsets(4, false), (70, 84));
    // SOCK_DGRAM: both at the network header
    assert_eq!(offsets(0, true), (80, 80));
    assert_eq!(align16(TPACKET2_HDR), 32);
}

#[test]
fn headers_and_addresses() {
    let h = tp2_header(TP_STATUS_USER, 98, 98, 66, 80, 1_700_000_000_123_456_789);
    assert_eq!(u32::from_le_bytes(h[0..4].try_into().unwrap()), 1);
    assert_eq!(u32::from_le_bytes(h[4..8].try_into().unwrap()), 98);
    assert_eq!(u16::from_le_bytes(h[12..14].try_into().unwrap()), 66);
    assert_eq!(u16::from_le_bytes(h[14..16].try_into().unwrap()), 80);
    assert_eq!(u32::from_le_bytes(h[16..20].try_into().unwrap()), 1_700_000_000);
    assert_eq!(u32::from_le_bytes(h[20..24].try_into().unwrap()), 123_456_789);
    let mac = [0x52, 0x54, 0, 0x12, 0x34, 0x56];
    let s = sockaddr_ll(0x0806, 2, 1, &mac);
    assert_eq!(&s[0..2], &17u16.to_le_bytes());
    assert_eq!(&s[2..4], &[0x08, 0x06]);
    assert_eq!(i32::from_le_bytes(s[4..8].try_into().unwrap()), 2);
    assert_eq!(u16::from_le_bytes(s[8..10].try_into().unwrap()), 1);
    assert_eq!((s[10], s[11]), (1, 6));
    assert_eq!(&s[12..18], &mac);
    assert_eq!(parse_sockaddr_ll(&s), Ok((0x0806, 2, [0x52, 0x54, 0, 0x12, 0x34, 0x56, 0, 0], 6)));
    assert_eq!(parse_sockaddr_ll(&s[..10]), Err(-22));
    let mut bad = s;
    bad[0] = 2;
    assert_eq!(parse_sockaddr_ll(&bad), Err(-22));
    let a = auxdata(98, 60, 0, 14);
    assert_eq!(u32::from_le_bytes(a[0..4].try_into().unwrap()), TP_STATUS_USER);
    assert_eq!(u32::from_le_bytes(a[8..12].try_into().unwrap()), 60);
    assert_eq!(u16::from_le_bytes(a[14..16].try_into().unwrap()), 14);
}
