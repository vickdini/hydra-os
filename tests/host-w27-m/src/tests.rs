//! Group 27-M's tests: memberships and their reports (RFC 3376 / RFC 3810 bytes), query
//! handling, Linux's UDP delivery and bind sharing rules, IPv6 on the link, and lx-net's
//! multicast option and control message parsing.

use crate::ip6;
use crate::mcast::{self, Group, Out, SockMc, Table};
use crate::mcopt;

const MDNS4: [u8; 4] = [224, 0, 0, 251];
const MDNS6: [u8; 16] = [0xff, 2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xfb];
const ETH: u32 = 2;

fn igmp(o: &Out) -> (u32, [u8; 4], Vec<u8>) {
    match o {
        Out::Igmp { ifindex, dst, msg } => (*ifindex, *dst, msg.clone()),
        _ => panic!("not IGMP: {:?}", o),
    }
}

fn mld(o: &Out) -> (u32, [u8; 16], Vec<u8>) {
    match o {
        Out::Mld { ifindex, dst, msg } => (*ifindex, *dst, msg.clone()),
        _ => panic!("not MLD: {:?}", o),
    }
}

// ----------------------------------------------------------------------
// Memberships and reports
// ----------------------------------------------------------------------

#[test]
fn join_sends_igmpv3_state_change_twice() {
    let mut t = Table::new();
    assert!(t.join(0, ETH, Group::V4(MDNS4), 0, 7));
    let out = t.due(0, 1);
    assert_eq!(out.len(), 1);
    let (i, dst, msg) = igmp(&out[0]);
    assert_eq!((i, dst), (ETH, [224, 0, 0, 22]));
    // type 0x22, reserved, checksum, reserved, 1 record: CHANGE_TO_EXCLUDE, aux 0, 0 sources
    assert_eq!(msg[0], 0x22);
    assert_eq!(&msg[4..8], &[0, 0, 0, 1]);
    assert_eq!(&msg[8..16], &[4, 0, 0, 0, 224, 0, 0, 251]);
    assert_eq!(mcast::checksum(&msg), 0, "the checksum covers the message");
    // the robustness repeat within 1 s, then nothing more
    let mut more = 0;
    for now in 1..=300 {
        more += t.due(now, now as u32).len();
    }
    assert_eq!(more, 1);
    assert!(!t.busy());
}

#[test]
fn second_user_sends_nothing_last_leave_sends_to_include() {
    let mut t = Table::new();
    assert!(t.join(0, ETH, Group::V4(MDNS4), 0, 1));
    assert!(!t.join(0, ETH, Group::V4(MDNS4), 0, 2));
    let _ = (0..300).map(|n| t.due(n, 3).len()).sum::<usize>();
    assert!(!t.leave(0, ETH, Group::V4(MDNS4), 400));
    assert!(t.is_member(0, ETH, Group::V4(MDNS4)));
    assert!(t.leave(0, ETH, Group::V4(MDNS4), 400));
    assert!(!t.is_member(0, ETH, Group::V4(MDNS4)));
    let out = t.due(400, 5);
    assert_eq!(out.len(), 1);
    let (_, dst, msg) = igmp(&out[0]);
    assert_eq!(dst, [224, 0, 0, 22]);
    assert_eq!(&msg[8..16], &[3, 0, 0, 0, 224, 0, 0, 251], "CHANGE_TO_INCLUDE {{}}");
    let again: usize = (401..700).map(|n| t.due(n, n as u32).len()).sum();
    assert_eq!(again, 1, "a leave goes robustness (2) times");
}

#[test]
fn all_hosts_and_all_nodes_never_reported() {
    let mut t = Table::new();
    t.join(0, ETH, Group::V4(mcast::ALL_HOSTS), 0, 1);
    t.join(0, ETH, Group::V6(mcast::ALL_NODES6), 0, 1);
    // node-local scope ff01::
    let mut ff01 = MDNS6;
    ff01[1] = 1;
    t.join(0, ETH, Group::V6(ff01), 0, 1);
    assert!(t.due(0, 1).is_empty());
    assert!(t.is_member(0, 5, Group::V4(mcast::ALL_HOSTS)), "all-hosts: always a member");
}

#[test]
fn other_namespaces_report_nothing() {
    let mut t = Table::new();
    t.join(3, ETH, Group::V4(MDNS4), 0, 1);
    assert!(t.due(0, 1).is_empty());
    assert!(t.is_member(3, ETH, Group::V4(MDNS4)));
    assert!(!t.is_member(0, ETH, Group::V4(MDNS4)));
    t.drop_ns(3);
    assert!(!t.is_member(3, ETH, Group::V4(MDNS4)));
}

#[test]
fn igmpv2_querier_switches_to_v2_reports_and_leaves() {
    let mut t = Table::new();
    t.join(0, ETH, Group::V4(MDNS4), 0, 1);
    let _: usize = (0..300).map(|n| t.due(n, 1).len()).sum();
    // an IGMPv2 general query (8 bytes, max response 10 = 1 s)
    let q = mcast::igmp_v2(0x11, [0; 4]);
    let mut q = q;
    q[1] = 10;
    t.igmp_input(ETH, &q, 1000, 12345);
    let out: Vec<Out> = (1000..1200).flat_map(|n| t.due(n, 9)).collect();
    assert_eq!(out.len(), 1);
    let (_, dst, msg) = igmp(&out[0]);
    assert_eq!(dst, MDNS4, "a v2 report goes to the group");
    assert_eq!(msg, mcast::igmp_v2(0x16, MDNS4));
    assert_eq!(msg.len(), 8);
    // the leave: v2 leave to all-routers, once
    t.leave(0, ETH, Group::V4(MDNS4), 1300);
    let out: Vec<Out> = (1300..1700).flat_map(|n| t.due(n, n as u32)).collect();
    assert_eq!(out.len(), 1);
    let (_, dst, msg) = igmp(&out[0]);
    assert_eq!(dst, [224, 0, 0, 2]);
    assert_eq!(msg[0], 0x17);
    // 400 s later the v3 mode is back
    t.join(0, ETH, Group::V4([239, 1, 2, 3]), 1000 + 400 * mcast::HZ + 1, 1);
    let out = t.due(1000 + 400 * mcast::HZ + 1, 1);
    assert_eq!(igmp(&out[0]).1, [224, 0, 0, 22]);
}

#[test]
fn igmpv3_general_query_one_report_of_every_group() {
    let mut t = Table::new();
    t.join(0, ETH, Group::V4(MDNS4), 0, 1);
    t.join(0, ETH, Group::V4([239, 255, 255, 250]), 0, 1);
    t.join(0, 3, Group::V4([239, 9, 9, 9]), 0, 1);
    let _: usize = (0..300).map(|n| t.due(n, 1).len()).sum();
    // 12-byte v3 general query, max response code 100 (10 s)
    let q = [0x11, 100, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
    t.igmp_input(ETH, &q, 1000, 777);
    assert!(t.busy());
    let out: Vec<Out> = (1000..2100).flat_map(|n| t.due(n, 4)).collect();
    assert_eq!(out.len(), 1, "{:?}", out);
    let (i, dst, msg) = igmp(&out[0]);
    assert_eq!((i, dst), (ETH, [224, 0, 0, 22]));
    assert_eq!(u16::from_be_bytes([msg[6], msg[7]]), 2);
    assert_eq!(msg[8], 2, "MODE_IS_EXCLUDE");
    assert_eq!(msg[16], 2);
    assert_eq!(mcast::checksum(&msg), 0);
}

#[test]
fn igmpv3_group_query_answers_that_group_only() {
    let mut t = Table::new();
    t.join(0, ETH, Group::V4(MDNS4), 0, 1);
    t.join(0, ETH, Group::V4([239, 1, 1, 1]), 0, 1);
    let _: usize = (0..300).map(|n| t.due(n, 1).len()).sum();
    let q = [0x11, 10, 0, 0, 224, 0, 0, 251, 0, 0, 0, 0];
    t.igmp_input(ETH, &q, 500, 3);
    let out: Vec<Out> = (500..700).flat_map(|n| t.due(n, 4)).collect();
    assert_eq!(out.len(), 1);
    let msg = igmp(&out[0]).2;
    assert_eq!(&msg[8..16], &[2, 0, 0, 0, 224, 0, 0, 251]);
}

#[test]
fn mldv2_join_and_mldv1_compat() {
    let mut t = Table::new();
    t.join(0, ETH, Group::V6(MDNS6), 0, 1);
    let out = t.due(0, 1);
    assert_eq!(out.len(), 1);
    let (_, dst, msg) = mld(&out[0]);
    assert_eq!(dst, mcast::MLDV2_ROUTERS);
    assert_eq!(msg[0], 143);
    assert_eq!(&msg[4..8], &[0, 0, 0, 1]);
    assert_eq!(msg[8], 4, "CHANGE_TO_EXCLUDE");
    assert_eq!(&msg[12..28], &MDNS6);
    let _: usize = (1..300).map(|n| t.due(n, 1).len()).sum();
    // an MLDv1 query (24 bytes): max response 1000 ms, general
    let mut q = vec![130, 0, 0, 0, 0x03, 0xe8, 0, 0];
    q.extend_from_slice(&[0; 16]);
    t.mld_input(ETH, &q, 1000, 5);
    let out: Vec<Out> = (1000..1200).flat_map(|n| t.due(n, 2)).collect();
    assert_eq!(out.len(), 1);
    let (_, dst, msg) = mld(&out[0]);
    assert_eq!(dst, MDNS6);
    assert_eq!(msg[0], 131);
    assert_eq!(&msg[8..24], &MDNS6);
    // the done goes to all-routers
    t.leave(0, ETH, Group::V6(MDNS6), 1300);
    let out: Vec<Out> = (1300..1700).flat_map(|n| t.due(n, n as u32)).collect();
    assert_eq!(out.len(), 1);
    assert_eq!(mld(&out[0]).1, mcast::ALL_ROUTERS6);
    assert_eq!(mld(&out[0]).2[0], 132);
}

#[test]
fn mldv2_general_query() {
    let mut t = Table::new();
    let sn = mcast::solicited_node(ip6::link_local([0x52, 0x54, 0, 0x12, 0x34, 0x56]));
    t.join(0, ETH, Group::V6(sn), 0, 1);
    t.join(0, ETH, Group::V6(MDNS6), 0, 1);
    let _: usize = (0..300).map(|n| t.due(n, 1).len()).sum();
    // 28-byte MLDv2 query, max response 10000 ms
    let mut q = vec![130, 0, 0, 0, 0x27, 0x10, 0, 0];
    q.extend_from_slice(&[0; 16]);
    q.extend_from_slice(&[0, 0, 0, 0]);
    t.mld_input(ETH, &q, 1000, 99);
    let out: Vec<Out> = (1000..2100).flat_map(|n| t.due(n, 2)).collect();
    assert_eq!(out.len(), 1);
    let msg = mld(&out[0]).2;
    assert_eq!(u16::from_be_bytes([msg[6], msg[7]]), 2);
}

#[test]
fn query_delay_within_max_response() {
    for seed in [0u32, 1, 77, 9999, u32::MAX] {
        let mut t = Table::new();
        t.join(0, ETH, Group::V4(MDNS4), 0, 1);
        let _: usize = (0..300).map(|n| t.due(n, 1).len()).sum();
        let q = [0x11, 20, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]; // 2 s
        t.igmp_input(ETH, &q, 1000, seed);
        let due = t.next_due().unwrap();
        assert!((1000..1200).contains(&due), "seed {} due {}", seed, due);
    }
}

#[test]
fn solicited_node_and_link_local() {
    let ll = ip6::link_local([0x52, 0x54, 0x00, 0x12, 0x34, 0x56]);
    assert_eq!(ll, [0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0x50, 0x54, 0x00, 0xff, 0xfe, 0x12, 0x34, 0x56]);
    assert!(ip6::is_link_local(&ll));
    assert_eq!(mcast::solicited_node(ll), [0xff, 2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0xff, 0x12, 0x34, 0x56]);
    assert_eq!(Group::V4(MDNS4).mac(), [0x01, 0x00, 0x5e, 0, 0, 0xfb]);
    assert_eq!(Group::V4([239, 200, 1, 2]).mac(), [0x01, 0x00, 0x5e, 0x48, 1, 2]);
    assert_eq!(ip6::mcast_mac(&MDNS6), [0x33, 0x33, 0, 0, 0, 0xfb]);
}

#[test]
fn igmp_ip_header_router_alert() {
    let h = mcast::ipv4_header([10, 0, 2, 15], [224, 0, 0, 22], 2, 1, 0xc0, true, 16, 7);
    assert_eq!(h.len(), 24);
    assert_eq!(h[0], 0x46);
    assert_eq!(h[1], 0xc0);
    assert_eq!(u16::from_be_bytes([h[2], h[3]]), 40);
    assert_eq!(h[8], 1, "TTL 1");
    assert_eq!(h[9], 2, "IGMP");
    assert_eq!(&h[20..24], &[0x94, 4, 0, 0]);
    assert_eq!(mcast::checksum(&h), 0);
    let p = mcast::ipv4_header([10, 0, 2, 15], [224, 0, 0, 251], 17, 255, 0, false, 8, 1);
    assert_eq!(p.len(), 20);
    assert_eq!(mcast::checksum(&p), 0);
}

// ----------------------------------------------------------------------
// A socket's memberships
// ----------------------------------------------------------------------

#[test]
fn socket_memberships_errnos() {
    let mut s = SockMc::default();
    assert_eq!((s.ttl, s.hops6, s.loop4, s.loop6, s.all4, s.all6), (1, 1, true, true, true, true));
    assert_eq!(s.join(2, Group::V4([10, 0, 0, 1])), Err(mcast::EINVAL));
    assert_eq!(s.join(2, Group::V4(MDNS4)), Ok(()));
    assert_eq!(s.join(2, Group::V4(MDNS4)), Err(mcast::EADDRINUSE));
    assert_eq!(s.join(3, Group::V4(MDNS4)), Ok(()), "another interface is another membership");
    for i in 0..18u8 {
        assert_eq!(s.join(2, Group::V4([239, 0, 0, i])), Ok(()));
    }
    assert_eq!(s.join(2, Group::V4([239, 0, 1, 0])), Err(mcast::ENOBUFS), "20 memberships at most (igmp_max_memberships)");
    assert_eq!(s.leave(0, Group::V4(MDNS4)), Ok(2), "no interface: the first one");
    assert_eq!(s.leave(0, Group::V4(MDNS4)), Ok(3));
    assert_eq!(s.leave(0, Group::V4(MDNS4)), Err(mcast::EADDRNOTAVAIL));
}

#[test]
fn multicast_all_filter() {
    let mut s = SockMc::default();
    assert!(s.allows(2, Group::V4(MDNS4)), "IP_MULTICAST_ALL on: every group the host joined");
    s.all4 = false;
    assert!(!s.allows(2, Group::V4(MDNS4)));
    s.join(2, Group::V4(MDNS4)).unwrap();
    assert!(s.allows(2, Group::V4(MDNS4)));
    assert!(!s.allows(3, Group::V4(MDNS4)), "joined on another interface");
    assert!(s.allows(2, Group::V6(MDNS6)), "the IPv6 filter is its own");
}

// ----------------------------------------------------------------------
// Delivery and bind rules
// ----------------------------------------------------------------------

fn sock(id: u32, ip: [u8; 4], port: u16, order: u64) -> mcast::Sock {
    mcast::Sock { id, port, ip, v4: true, v6: true, order, ..Default::default() }
}

fn dgram(dst: [u8; 4], dport: u16) -> mcast::Dgram {
    mcast::Dgram { src: [192, 168, 1, 9], sport: 5353, dst, dport, iif: ETH, v6: false }
}

#[test]
fn multicast_goes_to_every_socket_on_the_port() {
    let mut v4 = sock(1, [0; 4], 5353, 1);
    v4.v6 = false;
    let mut v6only = sock(2, [0; 4], 5353, 2);
    v6only.v4 = false;
    let group_bound = sock(3, MDNS4, 5353, 3);
    let unicast_bound = sock(4, [192, 168, 1, 5], 5353, 4);
    let other_port = sock(5, [0; 4], 5354, 5);
    let mut other_dev = sock(6, [0; 4], 5353, 6);
    other_dev.dev = 3;
    let dual = sock(7, [0; 4], 5353, 0);
    let socks = [v4, v6only, group_bound, unicast_bound, other_port, other_dev, dual];
    assert_eq!(mcast::mcast_receivers(&socks, &dgram(MDNS4, 5353), |_| true), vec![7, 1, 3], "bind order");
    assert_eq!(mcast::mcast_receivers(&socks, &dgram(MDNS4, 5353), |id| id != 1), vec![7, 3], "the socket's filter");
    let mut d6 = dgram([0, 0, 0, 4], 5353);
    d6.v6 = true;
    assert_eq!(mcast::mcast_receivers(&socks, &d6, |_| true), vec![7, 2]);
    // a broadcast too
    assert_eq!(mcast::mcast_receivers(&socks, &dgram([255; 4], 5353), |_| true), vec![7, 1]);
}

#[test]
fn connected_sockets_get_their_peer_only() {
    let mut a = sock(1, [0; 4], 5353, 1);
    a.peer = Some(([192, 168, 1, 50], 5353));
    let b = sock(2, [0; 4], 5353, 2);
    assert_eq!(mcast::mcast_receivers(&[a, b], &dgram(MDNS4, 5353), |_| true), vec![2]);
    assert_eq!(mcast::unicast_receiver(&[a, b], &dgram([192, 168, 1, 5], 5353), 0), Some(2));
    let mut d = dgram([192, 168, 1, 5], 5353);
    d.src = [192, 168, 1, 50];
    assert_eq!(mcast::unicast_receiver(&[a, b], &d, 0), Some(1), "a connected socket scores higher");
}

#[test]
fn unicast_scoring_and_latest_bind() {
    let any1 = sock(1, [0; 4], 53, 1);
    let any2 = sock(2, [0; 4], 53, 2);
    let exact = sock(3, [192, 168, 1, 5], 53, 0);
    assert_eq!(mcast::unicast_receiver(&[any1, any2], &dgram([192, 168, 1, 5], 53), 0), Some(2), "ties: the latest bind");
    assert_eq!(mcast::unicast_receiver(&[any1, any2, exact], &dgram([192, 168, 1, 5], 53), 0), Some(3), "the exact address wins");
    assert_eq!(mcast::unicast_receiver(&[exact], &dgram([192, 168, 1, 6], 53), 0), None);
}

#[test]
fn reuseport_group_spreads_by_source() {
    let mut socks = Vec::new();
    for i in 0..4 {
        let mut s = sock(i + 1, [0; 4], 9000, i as u64);
        s.reuse_port = true;
        socks.push(s);
    }
    let mut seen = std::collections::BTreeSet::new();
    for p in 0..64u16 {
        let mut d = dgram([192, 168, 1, 5], 9000);
        d.sport = 40000 + p;
        let h = mcast::source_hash(d.src, d.sport);
        let r = mcast::unicast_receiver(&socks, &d, h).unwrap();
        // the same source always picks the same socket
        assert_eq!(mcast::unicast_receiver(&socks, &d, h), Some(r));
        seen.insert(r);
    }
    assert!(seen.len() >= 3, "{:?}", seen);
}

#[test]
fn bind_conflicts_as_linux() {
    let a = sock(1, [0; 4], 5353, 1);
    let b = sock(2, [0; 4], 5353, 2);
    assert!(mcast::bind_conflict(&a, &b), "two plain binds of one port");
    let (mut ra, mut rb) = (a, b);
    ra.reuse_addr = true;
    rb.reuse_addr = true;
    assert!(!mcast::bind_conflict(&ra, &rb), "both SO_REUSEADDR (avahi's 5353)");
    assert!(mcast::bind_conflict(&ra, &b), "only one SO_REUSEADDR");
    let (mut pa, mut pb) = (a, b);
    pa.reuse_port = true;
    pb.reuse_port = true;
    assert!(!mcast::bind_conflict(&pa, &pb), "SO_REUSEPORT of one user");
    pb.uid = 1000;
    assert!(mcast::bind_conflict(&pa, &pb), "SO_REUSEPORT of two users");
    // families: an IPv4 socket and a v6-only one share the port
    let mut v4 = a;
    v4.v6 = false;
    let mut v6only = b;
    v6only.v4 = false;
    assert!(!mcast::bind_conflict(&v4, &v6only));
    assert!(mcast::bind_conflict(&v4, &b), "a dual-stack :: takes IPv4 too");
    // addresses
    let x = sock(1, [192, 168, 1, 5], 5353, 1);
    let y = sock(2, [10, 0, 0, 5], 5353, 2);
    assert!(!mcast::bind_conflict(&x, &y));
    assert!(mcast::bind_conflict(&x, &b), "any covers every address");
    // devices
    let (mut d1, mut d2) = (a, b);
    d1.dev = 2;
    d2.dev = 3;
    assert!(!mcast::bind_conflict(&d1, &d2));
    assert!(mcast::bind_conflict(&d1, &b), "a socket without a device overlaps");
    // another port, or itself
    let other = sock(2, [0; 4], 5354, 2);
    assert!(!mcast::bind_conflict(&a, &other));
    assert!(!mcast::bind_conflict(&a, &a));
}

// ----------------------------------------------------------------------
// IPv6 on the link
// ----------------------------------------------------------------------

#[test]
fn ipv6_build_parse_with_router_alert() {
    let src = ip6::link_local([2, 0, 0, 0, 0, 1]);
    let msg = ip6::icmp6(&src, &mcast::MLDV2_ROUTERS, mcast::mld_v2(&[(4, MDNS6)]));
    assert_eq!(ip6::l4_checksum(&src, &mcast::MLDV2_ROUTERS, ip6::NH_ICMPV6, &msg), 0);
    let p = ip6::build(&src, &mcast::MLDV2_ROUTERS, ip6::NH_ICMPV6, 1, true, &msg);
    assert_eq!(p.len(), 40 + 8 + msg.len());
    assert_eq!(p[6], ip6::NH_HOPOPT);
    let q = ip6::parse(&p).unwrap();
    assert_eq!(q.next, ip6::NH_ICMPV6);
    assert!(q.router_alert);
    assert_eq!(q.hop_limit, 1);
    assert_eq!(q.payload, &msg[..]);
    assert_eq!(q.src, src);
    assert!(ip6::parse(&p[..39]).is_none());
}

#[test]
fn udp6_checksum_checked() {
    let src = ip6::link_local([2, 0, 0, 0, 0, 1]);
    let m = ip6::udp6(&src, &MDNS6, 5353, 5353, b"query");
    assert_eq!(ip6::parse_udp6(&src, &MDNS6, &m), Some((5353, 5353, &b"query"[..])));
    let mut bad = m.clone();
    bad[9] ^= 1;
    assert_eq!(ip6::parse_udp6(&src, &MDNS6, &bad), None);
    let mut zero = m.clone();
    zero[6] = 0;
    zero[7] = 0;
    assert_eq!(ip6::parse_udp6(&src, &MDNS6, &zero), None, "IPv6 UDP needs its checksum");
}

#[test]
fn neighbour_discovery_messages() {
    let mac = [0x52, 0x54, 0, 0x12, 0x34, 0x56];
    let me = ip6::link_local(mac);
    let ns = ip6::ns(&me, [2, 0, 0, 0, 0, 9]);
    assert_eq!(ip6::parse_ns(&ns), Some((me, Some([2, 0, 0, 0, 0, 9]))));
    let na = ip6::na(&me, mac, true);
    assert_eq!(na[4], 0x60, "solicited + override");
    assert_eq!(ip6::parse_na(&na), Some((me, Some(mac))));
    assert_eq!(ip6::parse_na(&ns), None);
}

#[test]
fn neighbour_cache() {
    let mut n = ip6::Neighbours::new();
    let a = ip6::link_local([2, 0, 0, 0, 0, 1]);
    n.learn(0, a, [2, 0, 0, 0, 0, 1], 1);
    assert_eq!(n.lookup(0, &a), Some([2, 0, 0, 0, 0, 1]));
    assert_eq!(n.lookup(1, &a), None, "per card");
    n.learn(0, a, [1, 0, 0, 0, 0, 1], 2);
    assert_eq!(n.lookup(0, &a), Some([2, 0, 0, 0, 0, 1]), "a multicast MAC is not learnt");
    for i in 0..ip6::NEIGHBOURS as u8 {
        let mut x = a;
        x[15] = i + 10;
        n.learn(0, x, [2, 0, 0, 0, 1, i], 10 + i as u64);
    }
    assert_eq!(n.n.len(), ip6::NEIGHBOURS);
    assert_eq!(n.lookup(0, &a), None, "the oldest went");
}

// ----------------------------------------------------------------------
// lx-net's option parsing and control messages
// ----------------------------------------------------------------------

#[test]
fn mreq_forms() {
    let mreq = [224, 0, 0, 251, 192, 168, 1, 5];
    assert_eq!(mcopt::mreq4(&mreq), Ok((MDNS4, [192, 168, 1, 5], 0)));
    let mut mreqn = mreq.to_vec();
    mreqn.extend_from_slice(&2u32.to_le_bytes());
    assert_eq!(mcopt::mreq4(&mreqn), Ok((MDNS4, [192, 168, 1, 5], 2)));
    assert_eq!(mcopt::mreq4(&mreq[..7]), Err(mcopt::EINVAL));
    assert_eq!(mcopt::mc_if4(&[10, 0, 0, 1]), Ok(([10, 0, 0, 1], 0)));
    assert_eq!(mcopt::mc_if4(&mreq), Ok(([192, 168, 1, 5], 0)), "an ip_mreq: its interface address");
    assert_eq!(mcopt::mc_if4(&mreqn), Ok(([192, 168, 1, 5], 2)));
    assert_eq!(mcopt::mc_if4(&[1, 2, 3]), Err(mcopt::EINVAL));
    let mut m6 = MDNS6.to_vec();
    m6.extend_from_slice(&2u32.to_le_bytes());
    assert_eq!(mcopt::mreq6(&m6), Ok((MDNS6, 2)));
    assert_eq!(mcopt::mreq6(&m6[..19]), Err(mcopt::EINVAL));
}

fn g6_at_ip() -> Vec<u8> {
    let mut g6 = vec![0u8; mcopt::GROUP_REQ_LEN];
    g6[8..10].copy_from_slice(&10u16.to_le_bytes());
    g6[16..32].copy_from_slice(&MDNS6);
    g6
}

#[test]
fn group_req_family_must_match_level() {
    let mut g = vec![0u8; mcopt::GROUP_REQ_LEN];
    g[0..4].copy_from_slice(&2u32.to_le_bytes());
    g[8..10].copy_from_slice(&2u16.to_le_bytes());
    g[12..16].copy_from_slice(&MDNS4);
    assert_eq!(mcopt::group_req(&g, false), Ok((mcopt::Group::V4(MDNS4), 2)));
    assert_eq!(mcopt::group_req(&g, true), Err(mcopt::EADDRNOTAVAIL));
    assert_eq!(mcopt::group_req(&g6_at_ip(), false), Err(mcopt::EINVAL), "an IPv6 group at IPPROTO_IP");
    let mut g6 = vec![0u8; mcopt::GROUP_REQ_LEN];
    g6[8..10].copy_from_slice(&10u16.to_le_bytes());
    g6[16..32].copy_from_slice(&MDNS6);
    assert_eq!(mcopt::group_req(&g6, true), Ok((mcopt::Group::V6(MDNS6), 0)));
    assert_eq!(mcopt::group_req(&g6[..135], true), Err(mcopt::EINVAL));
}

#[test]
fn control_message_layout() {
    // struct cmsghdr (16) + in_pktinfo (12) = cmsg_len 28, CMSG_SPACE 32
    let p = mcopt::pktinfo4(2, [192, 168, 1, 5], MDNS4);
    assert_eq!(p.len(), 32);
    assert_eq!(u64::from_le_bytes(p[0..8].try_into().unwrap()), 28);
    assert_eq!(u32::from_le_bytes(p[8..12].try_into().unwrap()), 0);
    assert_eq!(u32::from_le_bytes(p[12..16].try_into().unwrap()), mcopt::IP_PKTINFO);
    assert_eq!(&p[16..28], &[2, 0, 0, 0, 192, 168, 1, 5, 224, 0, 0, 251]);
    // in6_pktinfo (20): cmsg_len 36, CMSG_SPACE 40
    let p6 = mcopt::pktinfo6(MDNS6, 2);
    assert_eq!(p6.len(), 40);
    assert_eq!(u64::from_le_bytes(p6[0..8].try_into().unwrap()), 36);
    assert_eq!(u32::from_le_bytes(p6[8..12].try_into().unwrap()), 41);
    assert_eq!(u32::from_le_bytes(p6[12..16].try_into().unwrap()), mcopt::IPV6_PKTINFO);
    let t = mcopt::cmsg_int(0, mcopt::IP_TTL, 255);
    assert_eq!(t.len(), 24);
    assert_eq!(u64::from_le_bytes(t[0..8].try_into().unwrap()), 20);
}

#[test]
fn send_control_messages() {
    let mut c = mcopt::cmsg(0, mcopt::IP_PKTINFO, &[3, 0, 0, 0, 10, 0, 0, 7, 0, 0, 0, 0]);
    c.extend_from_slice(&mcopt::cmsg_int(0, mcopt::IP_TTL, 255));
    let k = mcopt::send_ctl(&c, false).unwrap();
    assert_eq!((k.oif, k.src, k.ttl), (3, [10, 0, 0, 7], Some(255)));
    assert_eq!(mcopt::send_ctl(&mcopt::cmsg_int(0, mcopt::IP_TTL, 0), false), Err(mcopt::EINVAL));
    assert_eq!(mcopt::send_ctl(&mcopt::cmsg_int(0, mcopt::IP_TTL, 256), false), Err(mcopt::EINVAL));
    assert_eq!(mcopt::send_ctl(&mcopt::cmsg(0, mcopt::IP_PKTINFO, &[0; 8]), false), Err(mcopt::EINVAL));
    // IPv6 ones count on an AF_INET6 socket only
    let mut d = MDNS6.to_vec();
    d.extend_from_slice(&2u32.to_le_bytes());
    let h = mcopt::cmsg(41, mcopt::IPV6_PKTINFO, &d);
    assert_eq!(mcopt::send_ctl(&h, false).unwrap(), mcopt::SendCtl::default());
    let k = mcopt::send_ctl(&h, true).unwrap();
    assert_eq!((k.oif, k.src6), (2, Some(MDNS6)));
    let k = mcopt::send_ctl(&mcopt::cmsg_int(41, mcopt::IPV6_HOPLIMIT, -1), true).unwrap();
    assert_eq!(k.ttl, None, "-1: the default");
    let k = mcopt::send_ctl(&mcopt::cmsg_int(41, mcopt::IPV6_HOPLIMIT, 0), true).unwrap();
    assert_eq!(k.ttl, Some(0), "0: a hop limit of 0 (review 2)");
    // a header longer than the buffer
    let mut cut = mcopt::cmsg_int(0, mcopt::IP_TTL, 5);
    cut[0] = 200;
    assert_eq!(mcopt::send_ctl(&cut, false), Err(mcopt::EINVAL));
    // unknown ones are skipped
    let other = mcopt::cmsg_int(1, 29, 1);
    assert_eq!(mcopt::send_ctl(&other, false).unwrap(), mcopt::SendCtl::default());
}

#[test]
fn link_socket_addresses() {
    let ll = ip6::link_local([2, 0, 0, 0, 0, 9]);
    let sa = mcopt::sa6_bytes(ll, 5353, 2);
    assert_eq!(sa.len(), 28);
    assert_eq!(&sa[0..2], &10u16.to_le_bytes());
    assert_eq!(&sa[2..4], &5353u16.to_be_bytes());
    assert_eq!(&sa[24..28], &2u32.to_le_bytes(), "a link-local source has its scope");
    assert_eq!(mcopt::sa6_link(&sa), Some((ll, 5353, 2)));
    let m = mcopt::sa6_bytes(MDNS6, 5353, 2);
    assert_eq!(mcopt::sa6_link(&m), Some((MDNS6, 5353, 2)));
    let g = mcopt::sa6_bytes(mcopt::mapped([10, 0, 0, 1]), 80, 2);
    assert_eq!(&g[24..28], &[0; 4], "a global address has none");
    assert_eq!(mcopt::sa6_link(&g), None);
}

#[test]
fn kept_memberships_round_trip() {
    let m = vec![
        mcopt::Member { group: mcopt::Group::V4(MDNS4), ifindex: 2 },
        mcopt::Member { group: mcopt::Group::V6(MDNS6), ifindex: 2 },
        mcopt::Member { group: mcopt::Group::V4([239, 255, 255, 250]), ifindex: 0 },
    ];
    let b = mcopt::encode(&m);
    assert_eq!(b.len(), 9 + 21 + 9);
    assert_eq!(mcopt::decode(&b), m);
    let many: Vec<mcopt::Member> = (0..20).map(|i| mcopt::Member { group: mcopt::Group::V6([0xff, 2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, i]), ifindex: 2 }).collect();
    let b = mcopt::encode(&many);
    assert!(b.len() <= 255);
    assert_eq!(mcopt::decode(&b).len(), 12);
    assert_eq!(mcopt::decode(&b[..b.len() - 1]).len(), 11, "a cut record is dropped");
}

// ----------------------------------------------------------------------
// Review 1
// ----------------------------------------------------------------------

#[test]
fn igmpv3_max_response_code_tenths_and_exponent() {
    // code 100 = 10 s: some seed is due late in the window, none after it
    let mut late = false;
    for seed in [1u32, 77, 9999, 123_456, u32::MAX] {
        let mut t = Table::new();
        t.join(0, ETH, Group::V4(MDNS4), 0, 1);
        let _: usize = (0..300).map(|n| t.due(n, 1).len()).sum();
        t.igmp_input(ETH, &[0x11, 100, 0, 0, 224, 0, 0, 251, 0, 0, 0, 0], 1000, seed);
        let due = t.next_due().unwrap();
        assert!((1000..=1000 + 10 * mcast::HZ).contains(&due), "seed {} due {}", seed, due);
        late |= due > 1000 + mcast::HZ;
    }
    assert!(late, "reports are spread over the 10 s, not due within 1 s");
    // code 0x8f: exponent form, (0xf | 0x10) << 3 = 248 tenths = 24.8 s
    let mut most = 0;
    for seed in 0..64u32 {
        let mut t = Table::new();
        t.join(0, ETH, Group::V4(MDNS4), 0, 1);
        let _: usize = (0..300).map(|n| t.due(n, 1).len()).sum();
        t.igmp_input(ETH, &[0x11, 0x8f, 0, 0, 224, 0, 0, 251, 0, 0, 0, 0], 1000, seed.wrapping_mul(2_654_435_761));
        most = most.max(t.next_due().unwrap() - 1000);
    }
    assert!(most > 10 * mcast::HZ && most <= 248 * mcast::HZ / 10, "{}", most);
}

#[test]
fn leaves_belong_to_their_namespace() {
    let mut t = Table::new();
    // another namespace's leave sends nothing (only namespace 0 reports)
    t.join(5, ETH, Group::V4(MDNS4), 0, 1);
    t.leave(5, ETH, Group::V4(MDNS4), 10);
    assert!((10..400).all(|n| t.due(n, 1).is_empty()));
    // namespace 0's leave is not cancelled by another namespace joining the group
    t.join(0, ETH, Group::V4(MDNS4), 500, 1);
    let _: usize = (500..800).map(|n| t.due(n, 1).len()).sum();
    t.leave(0, ETH, Group::V4(MDNS4), 900);
    t.join(5, ETH, Group::V4(MDNS4), 900, 1);
    let out: Vec<Out> = (900..1200).flat_map(|n| t.due(n, 1)).collect();
    assert!(!out.is_empty(), "the leave still goes");
    assert_eq!(igmp(&out[0]).2[8], 3, "CHANGE_TO_INCLUDE");
}

#[test]
fn send_control_message_length_cannot_wrap() {
    let mut c = mcopt::cmsg_int(0, mcopt::IP_TTL, 5);
    let mut bad = vec![0u8; 24];
    bad[..8].copy_from_slice(&0xFFFF_FFFF_FFFF_FFF0u64.to_le_bytes());
    c.extend_from_slice(&bad);
    assert_eq!(mcopt::send_ctl(&c, false), Err(mcopt::EINVAL));
    let mut one = vec![0u8; 16];
    one[..8].copy_from_slice(&u64::MAX.to_le_bytes());
    assert_eq!(mcopt::send_ctl(&one, true), Err(mcopt::EINVAL));
}

#[test]
fn neighbour_advertisements_as_rfc_4861() {
    let mut n = ip6::Neighbours::new();
    let a = ip6::link_local([2, 0, 0, 0, 0, 1]);
    let (m1, m2) = ([2, 0, 0, 0, 0, 1], [2, 0, 0, 0, 0, 2]);
    assert!(!n.advert(0, a, m1, true, 1), "unsolicited, unknown: ignored");
    assert_eq!(n.lookup(0, &a), None);
    n.ask(0, a, 10);
    assert!(n.advert(0, a, m1, false, 20), "solicited: learnt");
    assert_eq!(n.lookup(0, &a), Some(m1));
    assert!(!n.advert(0, a, m2, false, 30), "no override: kept");
    assert_eq!(n.lookup(0, &a), Some(m1));
    assert!(n.advert(0, a, m2, true, 40), "override: changed");
    assert_eq!(n.lookup(0, &a), Some(m2));
    let b = ip6::link_local([2, 0, 0, 0, 0, 3]);
    n.ask(0, b, 100);
    assert!(!n.advert(0, b, m1, false, 100 + ip6::ASK_TICKS + 1), "a solicitation too old");
}
