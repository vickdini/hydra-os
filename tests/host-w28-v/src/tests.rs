//! w28-v: tun/tap framing and the registry, policy rules, the egress policy, ip rule and
//! numbered route tables.

use crate::egress::{Allow, Egress, F_ALLOW_LAN, F_KILLSWITCH, INBOUND_MARK, MODE_TOR, RESOLVE_MARK, MODE_VPN, TOR_MARK};
use crate::policy::{self, Found, Rules};
use crate::rtrule;
use crate::tun::*;
use crate::vnet::{Net, KIND_TAP, KIND_TUN};

const ADMIN: Who = Who { admin: true, uid: 0, gid: 0 };
const USER: Who = Who { admin: false, uid: 1000, gid: 1000 };

/// An IPv4/TCP packet from `src` to `dst` with `data` (checksums right).
fn tcp_packet(src: [u8; 4], dst: [u8; 4], seq: u32, flags: u8, data: &[u8]) -> Vec<u8> {
    let mut t = vec![0u8; 20];
    t[0..2].copy_from_slice(&40000u16.to_be_bytes());
    t[2..4].copy_from_slice(&80u16.to_be_bytes());
    t[4..8].copy_from_slice(&seq.to_be_bytes());
    t[12] = 5 << 4;
    t[13] = flags;
    t[14..16].copy_from_slice(&65535u16.to_be_bytes());
    t.extend_from_slice(data);
    let c = !fold(sum(pseudo(src, dst, 6, t.len()), &t));
    t[16..18].copy_from_slice(&c.to_be_bytes());
    ipv4_packet(src, dst, 6, 64, 7, &t)
}

fn tcp_ok(p: &[u8]) -> bool {
    let ip = parse_ipv4(p).unwrap();
    fold(sum(pseudo(ip.src, ip.dst, 6, ip.payload.len()), ip.payload)) == 0xFFFF
}

const A: [u8; 4] = [10, 7, 0, 2];
const B: [u8; 4] = [192, 168, 50, 1];

#[test]
fn ipv4_packets_round_trip() {
    let p = tcp_packet(A, B, 1, 0x18, b"hello");
    let ip = parse_ipv4(&p).unwrap();
    assert_eq!((ip.src, ip.dst, ip.proto, ip.ttl), (A, B, 6, 64));
    assert_eq!(&ip.payload[20..], b"hello");
    assert!(tcp_ok(&p));
    // DF set, no fragment offset
    assert_eq!(p[6] & 0x40, 0x40);
    // a bad header checksum, a fragment, IPv6, too short
    let mut bad = p.clone();
    bad[10] ^= 1;
    assert_eq!(parse_ipv4(&bad).err(), Some(Drop::Bad));
    let mut frag = ipv4_packet(A, B, 17, 64, 1, &[0; 8]);
    frag[6] = 0x20; // MF
    frag[10..12].copy_from_slice(&[0, 0]);
    let c = !fold(sum(0, &frag[..20]));
    frag[10..12].copy_from_slice(&c.to_be_bytes());
    assert_eq!(parse_ipv4(&frag).err(), Some(Drop::Fragment));
    assert_eq!(parse_ipv4(&[0x60, 0, 0, 0]).err(), Some(Drop::NotIp4));
    assert_eq!(parse_ipv4(&[0x45, 0, 0]).err(), Some(Drop::Bad));
    // padding past the total length goes
    let mut padded = p.clone();
    padded.extend_from_slice(&[0; 6]);
    assert_eq!(parse_ipv4(&padded).unwrap().payload.len(), 25);
}

#[test]
fn packet_information_and_vnet_headers() {
    let p = tcp_packet(A, B, 1, 0x10, b"x");
    // with PI (no IFF_NO_PI): flags 0, protocol 0x0800
    let f = frame(&p, IFF_TUN, VNET_HDR);
    assert_eq!(&f[..4], &[0, 0, 0x08, 0x00]);
    assert_eq!(&f[4..], &p[..]);
    assert_eq!(unframe(&f, IFF_TUN, VNET_HDR, 0).unwrap(), vec![p.clone()]);
    // NO_PI | VNET_HDR: ten zero bytes in front (wireguard-go's reads)
    let f = frame(&p, IFF_TUN | IFF_NO_PI | IFF_VNET_HDR, VNET_HDR);
    assert_eq!(f.len(), p.len() + 10);
    assert!(f[..10].iter().all(|&b| b == 0));
    // a larger header size (TUNSETVNETHDRSZ 12)
    let f = frame(&p, IFF_TUN | IFF_NO_PI | IFF_VNET_HDR, 12);
    assert_eq!(f.len(), p.len() + 12);
    assert_eq!(unframe(&f, IFF_TUN | IFF_NO_PI | IFF_VNET_HDR, 12, 0).unwrap(), vec![p.clone()]);
    // too short for the header: EINVAL; empty: EINVAL
    assert_eq!(unframe(&[0; 5], IFF_TUN | IFF_NO_PI | IFF_VNET_HDR, 10, 0), Err(EINVAL));
    assert_eq!(unframe(&[0; 3], IFF_TUN, 10, 0), Err(EINVAL));
    // a tap frame shorter than an Ethernet header
    assert_eq!(unframe(&[0; 10], IFF_TAP | IFF_NO_PI, 10, 0), Err(EINVAL));
}

#[test]
fn needs_csum_is_completed() {
    // the program leaves the TCP checksum as the pseudo-header's sum (virtio NEEDS_CSUM)
    let mut p = tcp_packet(A, B, 5, 0x18, b"partial checksum");
    let len = p.len() - 20;
    let partial = fold(pseudo(A, B, 6, len));
    p[36..38].copy_from_slice(&partial.to_be_bytes());
    assert!(!tcp_ok(&p));
    let mut f = vec![VNET_F_NEEDS_CSUM, GSO_NONE, 0, 0, 0, 0];
    f.extend_from_slice(&20u16.to_le_bytes());
    f.extend_from_slice(&16u16.to_le_bytes());
    f.extend_from_slice(&p);
    let out = unframe(&f, IFF_TUN | IFF_NO_PI | IFF_VNET_HDR, 10, OFFLOADS).unwrap();
    assert_eq!(out.len(), 1);
    assert!(tcp_ok(&out[0]));
}

#[test]
fn gso_tcp_is_cut_into_segments() {
    let data: Vec<u8> = (0..3000u32).map(|i| i as u8).collect();
    let big = tcp_packet(A, B, 1000, 0x18 | 0x01, &data); // PSH|ACK|FIN
    let mut f = vec![VNET_F_NEEDS_CSUM, GSO_TCPV4];
    f.extend_from_slice(&40u16.to_le_bytes());
    f.extend_from_slice(&1300u16.to_le_bytes());
    f.extend_from_slice(&20u16.to_le_bytes());
    f.extend_from_slice(&16u16.to_le_bytes());
    f.extend_from_slice(&big);
    // not offered (TUNSETOFFLOAD without TSO4): refused
    assert_eq!(unframe(&f, IFF_TUN | IFF_NO_PI | IFF_VNET_HDR, 10, TUN_F_CSUM), Err(EINVAL));
    let segs = unframe(&f, IFF_TUN | IFF_NO_PI | IFF_VNET_HDR, 10, OFFLOADS).unwrap();
    assert_eq!(segs.len(), 3);
    let mut got = Vec::new();
    for (i, s) in segs.iter().enumerate() {
        let ip = parse_ipv4(s).unwrap();
        assert!(tcp_ok(s), "segment {i} checksum");
        let t = ip.payload;
        let seq = u32::from_be_bytes([t[4], t[5], t[6], t[7]]);
        assert_eq!(seq, 1000 + (i as u32) * 1300);
        let last = i == 2;
        assert_eq!(t[13] & 0x01 != 0, last, "FIN only on the last");
        assert_eq!(t[13] & 0x08 != 0, last, "PSH only on the last");
        assert_eq!(u16::from_be_bytes([s[4], s[5]]), 7 + i as u16);
        got.extend_from_slice(&t[20..]);
    }
    assert_eq!(got, data);
    assert_eq!(parse_ipv4(&segs[2]).unwrap().payload.len(), 20 + 400);
}

#[test]
fn tun_open_needs_admin_and_names() {
    let mut net = Net::new();
    let mut t = Tuns::new();
    // a user cannot make one
    assert_eq!(t.open(&mut net, 0, 1, IFF_TUN | IFF_NO_PI, "", USER), Err(EPERM));
    // multi-queue and neither TUN nor TAP: EINVAL
    assert_eq!(t.open(&mut net, 0, 1, IFF_TUN | IFF_MULTI_QUEUE, "", ADMIN), Err(EINVAL));
    assert_eq!(t.open(&mut net, 0, 1, IFF_NO_PI, "", ADMIN), Err(EINVAL));
    let (i0, n0) = t.open(&mut net, 0, 1, IFF_TUN | IFF_NO_PI, "", ADMIN).unwrap();
    assert_eq!(n0, "tun0");
    assert_eq!(net.links[&i0].kind, KIND_TUN);
    let (_, n1) = t.open(&mut net, 0, 2, IFF_TUN | IFF_NO_PI, "tun%d", ADMIN).unwrap();
    assert_eq!(n1, "tun1");
    let (i2, n2) = t.open(&mut net, 0, 3, IFF_TAP | IFF_NO_PI, "", ADMIN).unwrap();
    assert_eq!(n2, "tap0");
    assert_eq!(net.links[&i2].kind, KIND_TAP);
    let (_, n3) = t.open(&mut net, 0, 4, IFF_TUN | IFF_NO_PI | IFF_VNET_HDR, "wg0", ADMIN).unwrap();
    assert_eq!(n3, "wg0");
    // a second handle on an attached one: EBUSY; the same handle twice: EINVAL
    assert_eq!(t.open(&mut net, 0, 5, IFF_TUN | IFF_NO_PI, "wg0", ADMIN), Err(EBUSY));
    assert_eq!(t.open(&mut net, 0, 4, IFF_TUN | IFF_NO_PI, "x", ADMIN), Err(EINVAL));
    // a tap's name for a tun: EINVAL
    assert_eq!(t.open(&mut net, 0, 6, IFF_TUN | IFF_NO_PI, "tap0", ADMIN), Err(EINVAL));
    assert!(t.running(i0));
}

#[test]
fn persistent_interfaces_and_owners() {
    let mut net = Net::new();
    let mut t = Tuns::new();
    let (i, _) = t.open(&mut net, 0, 1, IFF_TUN | IFF_NO_PI, "vpn0", ADMIN).unwrap();
    t.set(&mut net, 1, 1, 1).unwrap(); // persist
    t.set(&mut net, 1, 2, 1000).unwrap(); // owner
    t.close(&mut net, 1);
    assert!(net.links.contains_key(&i), "a persistent one stays");
    assert!(!t.running(i));
    // its owner may attach (not another user)
    assert_eq!(t.open(&mut net, 0, 2, IFF_TUN | IFF_NO_PI, "vpn0", Who { admin: false, uid: 1001, gid: 1001 }), Err(EPERM));
    assert_eq!(t.open(&mut net, 0, 2, IFF_TUN | IFF_NO_PI, "vpn0", USER).unwrap().0, i);
    // TUNSETPERSIST 0 then close: gone
    t.set(&mut net, 2, 1, 0).unwrap();
    t.close(&mut net, 2);
    assert!(!net.links.contains_key(&i));
    // a deleted link: EBADFD for its handle
    let (j, _) = t.open(&mut net, 0, 3, IFF_TUN | IFF_NO_PI, "", ADMIN).unwrap();
    net.delete(0, j).unwrap();
    t.sweep(&net);
    assert_eq!(t.dev_of(&net, 3), Err(EBADFD));
    let mut buf = [0u8; 64];
    assert_eq!(t.recv(&net, 3, &mut buf), Err(EBADFD));
    // offloads: only checksum and TSO; header sizes from 10
    let _ = t.open(&mut net, 0, 4, IFF_TUN | IFF_NO_PI | IFF_VNET_HDR, "", ADMIN).unwrap();
    assert!(t.set(&mut net, 4, 4, (TUN_F_CSUM | TUN_F_TSO4 | TUN_F_TSO6) as u64).is_ok());
    assert_eq!(t.set(&mut net, 4, 4, (TUN_F_CSUM | TUN_F_USO4) as u64), Err(EINVAL));
    assert_eq!(t.set(&mut net, 4, 5, 8), Err(EINVAL));
    assert!(t.set(&mut net, 4, 5, 12).is_ok());
}

#[test]
fn packets_queue_for_the_reader() {
    let mut net = Net::new();
    let mut t = Tuns::new();
    let (i, _) = t.open(&mut net, 0, 1, IFF_TUN | IFF_NO_PI, "", ADMIN).unwrap();
    net.address(0, i, A, 24, true).unwrap();
    let p = tcp_packet(A, B, 1, 0x10, b"abc");
    // down: writes are EIO (wireguard-go's up/down probe)
    assert_eq!(t.write(&mut net, 1, &p), Err(EIO));
    net.set_up(0, i, true).unwrap();
    // an empty write: EINVAL (the probe's "up")
    assert_eq!(t.write(&mut net, 1, &[]), Err(EINVAL));
    let (ns, via, ips) = t.write(&mut net, 1, &p).unwrap();
    assert_eq!((ns, via), (0, i));
    assert_eq!(ips, vec![p.clone()]);
    // the stack sends two packets out
    assert!(!t.readable(1));
    assert!(t.push(&mut net, i, B, p.clone()));
    assert!(t.push(&mut net, i, B, p.clone()));
    assert!(t.readable(1));
    let mut buf = vec![0u8; 4096];
    let (n, bytes) = t.recv(&net, 1, &mut buf).unwrap();
    assert_eq!((n, bytes), (2, 2 * (2 + p.len())));
    assert_eq!(u16::from_le_bytes([buf[0], buf[1]]) as usize, p.len());
    assert_eq!(&buf[2..2 + p.len()], &p[..]);
    assert_eq!(t.recv(&net, 1, &mut buf), Err(EAGAIN));
    // larger than the MTU: dropped
    net.set_mtu(0, i, 68).unwrap();
    assert!(!t.push(&mut net, i, B, tcp_packet(A, B, 1, 0x10, &[0; 100])));
    net.set_mtu(0, i, 1500).unwrap();
    // no carrier: dropped, not running
    t.set(&mut net, 1, 6, 0).unwrap();
    assert!(!t.running(i));
    assert!(!t.push(&mut net, i, B, p.clone()));
    t.set(&mut net, 1, 6, 1).unwrap();
    // the queue's bound
    for _ in 0..QUEUE_MAX {
        assert!(t.push(&mut net, i, B, p.clone()));
    }
    assert!(!t.push(&mut net, i, B, p.clone()));
    // packets larger than the whole buffer are dropped (lx-net's buffer always holds one)
    let mut small = [0u8; 8];
    assert_eq!(t.recv(&net, 1, &mut small), Err(EAGAIN));
    assert!(!t.readable(1));
}

#[test]
fn tap_answers_arp_and_learns_neighbours() {
    let mut net = Net::new();
    let mut t = Tuns::new();
    let (i, _) = t.open(&mut net, 0, 1, IFF_TAP | IFF_NO_PI, "", ADMIN).unwrap();
    net.address(0, i, A, 24, true).unwrap();
    net.set_up(0, i, true).unwrap();
    let mac = net.links[&i].mac;
    let peer_mac = [0x52, 0x54, 0, 1, 2, 3];
    let peer = [10, 7, 0, 9];
    // who has A? tell peer
    let req = eth_frame([0xFF; 6], peer_mac, ETH_ARP, &arp(1, peer_mac, peer, [0; 6], A));
    let (_, _, ips) = t.write(&mut net, 1, &req).unwrap();
    assert!(ips.is_empty());
    let mut buf = vec![0u8; 256];
    let (n, _) = t.recv(&net, 1, &mut buf).unwrap();
    assert_eq!(n, 1);
    let f = &buf[2..];
    assert_eq!(&f[0..6], &peer_mac);
    assert_eq!(&f[6..12], &mac);
    assert_eq!(parse_arp(&f[14..]).unwrap(), (2, mac, A, peer));
    // a packet to the learnt neighbour gets its MAC
    let p = tcp_packet(A, peer, 1, 0x10, b"");
    assert!(t.push(&mut net, i, peer, p.clone()));
    let (_, _) = t.recv(&net, 1, &mut buf).unwrap();
    assert_eq!(&buf[2..8], &peer_mac);
    assert_eq!(&buf[2 + 14..2 + 14 + p.len()], &p[..]);
    // an IPv4 frame in: the packet without its Ethernet header
    let fr = eth_frame(mac, peer_mac, ETH_IP, &p);
    let (_, _, ips) = t.write(&mut net, 1, &fr).unwrap();
    assert_eq!(ips, vec![p]);
}

#[test]
fn vnet_routes_by_table_and_tun_links() {
    let mut net = Net::new();
    let (i, name) = net.add_tun_at(0, "wg0", false, 0).unwrap();
    assert_eq!(name, "wg0");
    net.address(0, i, [10, 66, 0, 2], 32, true).unwrap();
    net.set_up(0, i, true).unwrap();
    // wg-quick's full tunnel: the default route in table 51820
    net.route_t(0, [0; 4], 0, [0; 4], i, true, 51820).unwrap();
    assert_eq!(net.out_link(0, [1, 1, 1, 1]), None, "not in the main table");
    assert_eq!(net.out_link_table(0, [1, 1, 1, 1], 51820), Some((i, 0, 0)));
    // the same route twice in one table: EEXIST; in another: fine
    assert!(net.route_t(0, [0; 4], 0, [0; 4], i, true, 51820).is_err());
    net.route_t(0, [0; 4], 0, [0; 4], i, true, 100).unwrap();
    // OpenVPN's def1 in the main table: 0/1 and 128/1
    net.route(0, [0; 4], 1, [0; 4], i, true).unwrap();
    net.route(0, [128, 0, 0, 0], 1, [0; 4], i, true).unwrap();
    assert_eq!(net.out_link_p(0, [8, 8, 8, 8]), Some((i, 0, 1)));
    assert_eq!(net.out_link_p(0, [200, 1, 1, 1]), Some((i, 0, 1)));
    // deleting from one table leaves the other
    net.route_t(0, [0; 4], 0, [0; 4], i, false, 100).unwrap();
    assert!(net.out_link_table(0, [1, 1, 1, 1], 51820).is_some());
    // a down link takes nothing
    net.set_up(0, i, false).unwrap();
    assert_eq!(net.out_link_table(0, [1, 1, 1, 1], 51820), None);
    assert_eq!(net.table_match(0, [1, 1, 1, 1], 51820), Some(0));
    // the namespace's tun goes with it
    let (j, _) = net.add_tun_at(5, "", true, 0).unwrap();
    net.ns_gone(5);
    assert!(!net.links.contains_key(&j));
}

#[test]
fn rules_default_and_wg_quick() {
    let mut r = Rules::new();
    assert!(r.is_default());
    // ip rule add not fwmark 51820 table 51820
    let mut not_mark = policy::Rule::lookup(0, 51820);
    not_mark.flags = policy::F_MARK | policy::F_INVERT;
    not_mark.mark = 51820;
    r.add(not_mark).unwrap();
    // ip rule add table main suppress_prefixlength 0
    let mut sup = policy::Rule::lookup(0, 254);
    sup.flags = policy::F_SUPPRESS;
    sup.suppress = 0;
    r.add(sup).unwrap();
    let prios: Vec<u32> = r.list.iter().map(|x| x.prio).collect();
    assert_eq!(prios, vec![0, 32764, 32765, 32766, 32767]);
    // (as Linux: without a priority a copy gets the next one; with the same one: EEXIST)
    let mut dup = sup;
    dup.prio = 32764;
    dup.flags |= policy::F_PRIO;
    assert_eq!(r.add(dup), Err(policy::EEXIST));
    // main: a LAN route (/24) and the card's default (/0); 51820: default via wg0 ("W")
    let table = |t: u32, dst: [u8; 4]| -> policy::Answer<&'static str> {
        match t {
            254 if dst[0] == 192 => Some((24, "lan")),
            254 => Some((0, "card")),
            51820 => Some((0, "W")),
            _ => None,
        }
    };
    // an ordinary packet to the internet: the tunnel; to the LAN: the LAN
    assert_eq!(r.lookup(0, [0; 4], [1, 1, 1, 1], |t| table(t, [1, 1, 1, 1])), Found::Route("W"));
    assert_eq!(r.lookup(0, [0; 4], [192, 168, 1, 5], |t| table(t, [192, 168, 1, 5])), Found::Route("lan"));
    // wireguard-go's own packets (mark 51820): the card
    assert_eq!(r.lookup(51820, [0; 4], [1, 1, 1, 1], |t| table(t, [1, 1, 1, 1])), Found::Route("card"));
    // teardown: ip rule delete table 51820; ip rule delete table main suppress_prefixlength 0
    let mut d = policy::Rule::lookup(0, 51820);
    d.flags = 0;
    d.action = 0;
    r.del(&d).unwrap();
    let mut d = policy::Rule::lookup(0, 254);
    d.flags = policy::F_SUPPRESS;
    d.suppress = 0;
    d.action = 0;
    r.del(&d).unwrap();
    assert!(r.is_default());
    assert_eq!(r.del(&d), Err(policy::ENOENT));
    // a blackhole rule refuses
    let mut bh = policy::Rule::lookup(100, 0);
    bh.action = policy::ACT_BLACKHOLE;
    r.add(bh).unwrap();
    assert_eq!(r.lookup(0, [0; 4], [1, 1, 1, 1], |t| table(t, [1, 1, 1, 1])), Found::Refused(policy::ACT_BLACKHOLE));
    // a table rule without a table: EINVAL; goto: EOPNOTSUPP
    assert_eq!(r.add(policy::Rule::lookup(5, 0)), Err(policy::EINVAL));
    let mut g = policy::Rule::lookup(5, 7);
    g.action = policy::ACT_GOTO;
    assert_eq!(r.add(g), Err(policy::EOPNOTSUPP));
}

#[test]
fn rule_records_match_both_sides() {
    // lx-net's record layout is net-server's
    let mut r = policy::Rule::lookup(32765, 51820);
    r.flags |= policy::F_MARK | policy::F_INVERT;
    r.mark = 0xca6c;
    r.mask = 0xffff;
    r.src = [10, 1, 2, 0];
    r.src_len = 24;
    let b = r.bytes();
    let l = rtrule::Rule::parse(&b).unwrap();
    assert_eq!((l.prio, l.table, l.mark, l.mask, l.src, l.src_len, l.flags), (32765, 51820, 0xca6c, 0xffff, [10, 1, 2, 0], 24, r.flags));
    assert_eq!(policy::Rule::parse(&l.bytes()).unwrap(), r);
}

/// An `RTM_NEWRULE` body as iproute2 sends it.
fn rule_msg(fam: u8, table: u8, action: u8, flags: u32, attrs: &[(u16, Vec<u8>)]) -> Vec<u8> {
    let mut b = vec![fam, 0, 0, 0, table, 0, 0, action];
    b.extend_from_slice(&flags.to_le_bytes());
    for (t, d) in attrs {
        crate::rtroute::attr(&mut b, *t, d);
    }
    b
}

#[test]
fn ip_rule_encodings() {
    // ip -4 rule add not fwmark 51820 table 51820
    let m = rule_msg(2, 252, 1, rtrule::FIB_RULE_INVERT, &[(rtrule::FRA_FWMARK, 51820u32.to_le_bytes().to_vec()), (rtrule::FRA_TABLE, 51820u32.to_le_bytes().to_vec())]);
    let r = rtrule::parse_rule(&m).unwrap().unwrap();
    assert_eq!((r.table, r.mark, r.action), (51820, 51820, 1));
    assert_eq!(r.flags, rtrule::F_MARK | rtrule::F_INVERT);
    assert_eq!(r.suppress, -1);
    // ip -4 rule add table main suppress_prefixlength 0
    let m = rule_msg(2, 254, 1, 0, &[(rtrule::FRA_SUPPRESS_PREFIXLEN, 0u32.to_le_bytes().to_vec())]);
    let r = rtrule::parse_rule(&m).unwrap().unwrap();
    assert_eq!((r.table, r.suppress, r.flags), (254, 0, rtrule::F_SUPPRESS));
    // with a priority
    let m = rule_msg(2, 100, 1, 0, &[(rtrule::FRA_PRIORITY, 1000u32.to_le_bytes().to_vec())]);
    let r = rtrule::parse_rule(&m).unwrap().unwrap();
    assert_eq!((r.prio, r.flags), (1000, rtrule::F_PRIO));
    // IPv6: taken and dropped; another family: EAFNOSUPPORT
    assert_eq!(rtrule::parse_rule(&rule_msg(10, 254, 1, 0, &[])), Ok(None));
    assert_eq!(rtrule::parse_rule(&rule_msg(7, 254, 1, 0, &[])), Err(crate::rtroute::EAFNOSUPPORT));
    // interface and port selectors: EOPNOTSUPP; an empty interface name is "all"
    assert_eq!(rtrule::parse_rule(&rule_msg(2, 254, 1, 0, &[(rtrule::FRA_IIFNAME, b"eth0\0".to_vec())])), Err(crate::rtroute::EOPNOTSUPP));
    assert!(rtrule::parse_rule(&rule_msg(2, 254, 1, 0, &[(rtrule::FRA_IIFNAME, b"\0".to_vec())])).unwrap().is_some());
    // the dump body shows it back
    let mut r = rtrule::Rule { prio: 32765, table: 51820, mark: 51820, action: 1, flags: rtrule::F_PRIO | rtrule::F_MARK | rtrule::F_INVERT, suppress: -1, ..Default::default() };
    r.proto = 3;
    let b = rtrule::rule_body(&r);
    assert_eq!(b[4], 252, "RT_TABLE_COMPAT past 255");
    assert_eq!(u32::from_le_bytes(b[8..12].try_into().unwrap()), rtrule::FIB_RULE_INVERT);
    let a = crate::rtroute::attrs(&b[12..]);
    let get = |t: u16| a.iter().find(|x| x.0 == t).map(|x| x.1.to_vec());
    assert_eq!(get(rtrule::FRA_TABLE), Some(51820u32.to_le_bytes().to_vec()));
    assert_eq!(get(rtrule::FRA_PRIORITY), Some(32765u32.to_le_bytes().to_vec()));
    assert_eq!(get(rtrule::FRA_FWMARK), Some(51820u32.to_le_bytes().to_vec()));
    assert_eq!(get(rtrule::FRA_SUPPRESS_PREFIXLEN), None);
}

#[test]
fn numbered_route_tables_parse_and_dump() {
    // ip -4 route add 0.0.0.0/0 dev wg0 table 51820
    let mut b = vec![2u8, 0, 0, 0, 252, 3, 0, 1, 0, 0, 0, 0];
    crate::rtroute::attr(&mut b, crate::rtroute::RTA_TABLE, &51820u32.to_le_bytes());
    crate::rtroute::attr(&mut b, crate::rtroute::RTA_OIF, &12u32.to_le_bytes());
    let r = crate::rtroute::parse_route(&b, 0x600).unwrap();
    assert_eq!((r.table, r.oif, r.prefix), (51820, 12, 0));
    let body = crate::rtroute::route_body(&r);
    assert_eq!(body[4], 252);
    let a = crate::rtroute::attrs(&body[12..]);
    assert_eq!(a.iter().find(|x| x.0 == crate::rtroute::RTA_TABLE).map(|x| x.1.to_vec()), Some(51820u32.to_le_bytes().to_vec()));
}

#[test]
fn egress_policy_kill_switch() {
    let mut e = Egress { mode: MODE_VPN, flags: F_KILLSWITCH, marks: vec![51820], ..Default::default() };
    e.allow.push(Allow { ip: [203, 0, 113, 7], prefix: 32, proto: 17, port: 51820 });
    assert!(e.on());
    // wireguard-go's marked packets leave; the server's endpoint too; nothing else
    assert!(e.card_ok(51820, [203, 0, 113, 7], 17, 51820));
    assert!(e.card_ok(0, [203, 0, 113, 7], 17, 51820));
    assert!(!e.card_ok(0, [203, 0, 113, 7], 6, 443));
    assert!(!e.card_ok(0, [1, 1, 1, 1], 6, 443));
    assert!(!e.card_ok(0, [192, 168, 1, 1], 17, 53), "LAN closed without ALLOW_LAN");
    // an accepted connection's replies (SSH in from anywhere) pass
    assert!(e.card_ok(INBOUND_MARK, [198, 51, 100, 9], 6, 50000));
    e.flags |= F_ALLOW_LAN;
    assert!(e.card_ok(0, [192, 168, 1, 1], 17, 123));
    assert!(!e.card_ok(0, [192, 168, 1, 1], 17, 53), "review 1, K4: no DNS to the LAN while on");
    assert!(e.card_ok(0, [10, 1, 1, 1], 6, 22));
    assert!(!e.card_ok(0, [100, 64, 0, 1], 6, 22), "CGNAT is not the LAN");
    // off: everything
    let off = Egress::default();
    assert!(off.card_ok(0, [1, 1, 1, 1], 6, 443));
    // the record round-trips
    let mut ifn = [0u8; 16];
    ifn[..3].copy_from_slice(b"wg0");
    e.ifname = ifn;
    let back = Egress::parse(&e.bytes()).unwrap();
    assert_eq!(back, e);
    // Tor mode needs its ports; bad records
    let t = Egress { mode: MODE_TOR, flags: F_KILLSWITCH, tor_uid: 120, trans_port: 9040, dns_port: 53, marks: vec![TOR_MARK], country: *b"de", ..Default::default() };
    let back = Egress::parse(&t.bytes()).unwrap();
    assert_eq!((back.tor_uid, back.trans_port, back.dns_port, back.country), (120, 9040, 53, *b"de"));
    assert!(back.card_ok(TOR_MARK, [1, 2, 3, 4], 6, 9001));
    assert!(!back.card_ok(0, [1, 2, 3, 4], 6, 443));
    let mut bad = t.clone();
    bad.trans_port = 0;
    assert_eq!(Egress::parse(&bad.bytes()), Err(EINVAL));
    let mut b = e.bytes();
    b[0] = 0;
    assert_eq!(Egress::parse(&b), Err(EINVAL));
    let mut b = e.bytes();
    b[4] = 9;
    assert_eq!(Egress::parse(&b), Err(EINVAL));
}

// ---- review 1 regressions ----

/// A GSO TCP/IPv4 write of `len` data bytes after a 10-byte virtio header.
fn gso_write(data_len: usize) -> Vec<u8> {
    let data = vec![7u8; data_len];
    let p = tcp_packet(A, B, 1, 0x10, &data);
    let mut f = vec![VNET_F_NEEDS_CSUM, GSO_TCPV4];
    f.extend_from_slice(&40u16.to_le_bytes());
    f.extend_from_slice(&1400u16.to_le_bytes());
    f.extend_from_slice(&20u16.to_le_bytes());
    f.extend_from_slice(&16u16.to_le_bytes());
    f.extend_from_slice(&p);
    f
}

#[test]
fn k1_split_gso_refuses_short_headers_without_panicking() {
    let max = 61440;
    let good = gso_write(64000);
    let (a, b) = crate::gso::split_gso(&good, 10, 0, max).expect("a real GSO write is cut");
    assert!(a.len() <= max && b.len() <= max);
    // TCP data offset 0 and 1..4 words, IPv4 header length 0..4 words: None, no panic
    for doff in 0u8..5 {
        let mut f = good.clone();
        f[10 + 20 + 12] = doff << 4;
        assert!(crate::gso::split_gso(&f, 10, 0, max).is_none(), "doff {doff}");
    }
    for ihl in 0u8..5 {
        let mut f = good.clone();
        f[10] = 0x40 | ihl;
        assert!(crate::gso::split_gso(&f, 10, 0, max).is_none(), "ihl {ihl}");
    }
    // the attack of review 1: segment size 1, one byte past the window, data offset 0 (the
    // second half one byte past the headers: its TCP fields were out of bounds)
    let mut f = vec![0u8; 61441];
    f[0] = VNET_F_NEEDS_CSUM;
    f[1] = GSO_TCPV4;
    f[4] = 1;
    f[10] = 0x45;
    f[10 + 9] = 6;
    assert!(crate::gso::split_gso(&f, 10, 0, max).is_none());
    f[10 + 20 + 12] = 5 << 4; // a real header: cut, in bounds
    let (a, b) = crate::gso::split_gso(&f, 10, 0, max).expect("cut");
    assert_eq!(a.len() + b.len() - 50, f.len());
    // a short buffer with a large header length claimed
    let mut f = good[..10 + 60].to_vec();
    f[10] = 0x4F;
    assert!(crate::gso::split_gso(&f, 10, 0, 50).is_none());
}

#[test]
fn k3_martians_from_a_tunnel() {
    let peer = [10, 66, 0, 1];
    let me = [10, 66, 0, 2];
    assert!(!martian(peer, me));
    assert!(!martian([203, 0, 113, 80], [10, 66, 0, 2]));
    assert!(martian(peer, [127, 0, 0, 1]), "to the loopback");
    assert!(martian(peer, [127, 9, 9, 9]));
    assert!(martian([127, 0, 0, 1], me), "from the loopback");
    assert!(martian([0, 0, 0, 0], me));
    assert!(martian([224, 0, 0, 1], me), "from a group");
    assert!(martian([255, 255, 255, 255], me));
    assert!(martian(peer, [0, 1, 2, 3]));
}

#[test]
fn k4_no_dns_to_the_lan_while_on() {
    let e = Egress { mode: MODE_VPN, flags: F_KILLSWITCH | F_ALLOW_LAN, marks: vec![51820], ..Default::default() };
    let router = [192, 168, 1, 1];
    assert!(e.card_ok(0, router, 6, 22), "SSH to the LAN");
    assert!(e.card_ok(0, router, 6, 631), "printing");
    assert!(!e.card_ok(0, router, 17, 53), "DNS to the router");
    assert!(!e.card_ok(0, router, 6, 53));
    assert!(!e.card_ok(0, router, 6, 853), "DNS over TLS");
    assert!(e.card_ok(0, router, 0, 0), "port not known yet: checked per packet");
    // the marked sockets (hydra-vpn's own resolver, wireguard-go) still may
    assert!(e.card_ok(51820, router, 17, 53));
    // a Tor-mode LAN exception likewise
    let t = Egress { mode: MODE_TOR, flags: F_KILLSWITCH | F_ALLOW_LAN, tor_uid: 120, trans_port: 9040, dns_port: 53, marks: vec![TOR_MARK], ..Default::default() };
    assert!(!t.card_ok(0, [10, 0, 0, 1], 17, 53));
    assert!(t.card_ok(TOR_MARK, [10, 0, 0, 1], 17, 53));
    // off: anything
    let off = Egress { mode: MODE_VPN, flags: F_ALLOW_LAN, ..Default::default() };
    assert!(off.card_ok(0, router, 17, 53));
}

#[test]
fn k7_lan_only_ipv6_follows_the_lan_rule() {
    let allow = Egress { mode: MODE_VPN, flags: F_KILLSWITCH | F_ALLOW_LAN, ..Default::default() };
    let block = Egress { mode: MODE_VPN, flags: F_KILLSWITCH, marks: vec![51820], ..Default::default() };
    assert!(allow.lan_ok(0, 5353));
    assert!(!block.lan_ok(0, 5353));
    assert!(block.lan_ok(51820, 5353));
    assert!(block.lan_ok(INBOUND_MARK, 5353));
    let off = Egress::default();
    assert!(off.lan_ok(0, 5353));
    // with --block-lan, a multicast group by the card is refused too
    assert!(!block.card_ok(0, [224, 0, 0, 251], 17, 5353));
    assert!(allow.card_ok(0, [224, 0, 0, 251], 17, 5353));
}

#[test]
fn k6_mss_of_a_forwarded_syn_is_clamped() {
    // a SYN with MSS 1460 (option kind 2, length 4) then NOP NOP SACK-permitted
    let mut t = vec![0u8; 28];
    t[0..2].copy_from_slice(&40000u16.to_be_bytes());
    t[2..4].copy_from_slice(&80u16.to_be_bytes());
    t[12] = 7 << 4;
    t[13] = 0x02;
    t[20..24].copy_from_slice(&[2, 4, 0x05, 0xB4]);
    t[24..28].copy_from_slice(&[1, 1, 4, 2]);
    let c = !fold(sum(pseudo(A, B, 6, t.len()), &t));
    t[16..18].copy_from_slice(&c.to_be_bytes());
    let mut s = t.clone();
    assert!(clamp_mss(&mut s, 1380));
    assert_eq!(u16::from_be_bytes([s[22], s[23]]), 1380);
    assert_eq!(fold(sum(pseudo(A, B, 6, s.len()), &s)), 0xFFFF, "checksum still right");
    // not lowered when already small enough; not a SYN: left alone
    assert!(!clamp_mss(&mut s, 1400));
    let mut ack = t.clone();
    ack[13] = 0x10;
    assert!(!clamp_mss(&mut ack, 1000));
    // a bad option length does not run off the header
    let mut bad = t.clone();
    bad[21] = 40;
    assert!(!clamp_mss(&mut bad, 1000));
}

#[test]
fn v3_mss_at_an_odd_offset_keeps_the_checksum_right() {
    // one NOP before the MSS option: its value at offsets 23..25 (odd)
    for (val, max) in [(1460u16, 1380u16), (0x05B4, 0x0101), (0xFFFF, 0x00FF), (1460, 536)] {
        let mut t = vec![0u8; 28];
        t[0..2].copy_from_slice(&40000u16.to_be_bytes());
        t[2..4].copy_from_slice(&443u16.to_be_bytes());
        t[12] = 7 << 4;
        t[13] = 0x02;
        t[20] = 1;
        t[21..25].copy_from_slice(&[2, 4, (val >> 8) as u8, val as u8]);
        t[25..28].copy_from_slice(&[1, 1, 0]);
        let c = !fold(sum(pseudo(A, B, 6, t.len()), &t));
        t[16..18].copy_from_slice(&c.to_be_bytes());
        assert!(clamp_mss(&mut t, max));
        assert_eq!(u16::from_be_bytes([t[23], t[24]]), max);
        assert_eq!(fold(sum(pseudo(A, B, 6, t.len()), &t)), 0xFFFF, "checksum still right for {val:#x} -> {max:#x}");
    }
}

#[test]
fn v4_v7_ipv6_lan_dns_refused_and_the_resolver_mark_is_dns_only() {
    let allow = Egress { mode: MODE_VPN, flags: F_KILLSWITCH | F_ALLOW_LAN, marks: vec![RESOLVE_MARK], ..Default::default() };
    // V4: [fe80::router]:53 and :853 with the LAN allowed: refused; other LAN ports pass
    assert!(!allow.lan_ok(0, 53));
    assert!(!allow.lan_ok(0, 853));
    assert!(allow.lan_ok(0, 5353));
    // V7: the resolver's mark: DNS anywhere, nothing else
    assert!(allow.card_ok(RESOLVE_MARK, [1, 1, 1, 1], 17, 53));
    assert!(allow.card_ok(RESOLVE_MARK, [9, 9, 9, 9], 6, 853));
    assert!(!allow.card_ok(RESOLVE_MARK, [1, 1, 1, 1], 6, 443));
    assert!(!allow.card_ok(RESOLVE_MARK, [1, 1, 1, 1], 17, 51820));
    assert!(allow.lan_ok(RESOLVE_MARK, 53));
    assert!(!allow.lan_ok(RESOLVE_MARK, 5353));
    // not among the marks: an ordinary socket
    let other = Egress { mode: MODE_VPN, flags: F_KILLSWITCH, ..Default::default() };
    assert!(!other.card_ok(RESOLVE_MARK, [1, 1, 1, 1], 17, 53));
}
