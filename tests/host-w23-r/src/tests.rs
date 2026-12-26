//! w23-r: net-server's routing table, the route records, lx-net's rtnetlink encodings and
//! the journal of extended routes.

use crate::netc::netjournal::{Entry, Journal};
use crate::netc::rtrec::{self, Rec};
use crate::netc::MSG_NETS_ROUTE;
use crate::route::CardView;
use crate::rtable::*;
use crate::rtroute;

const ETH0: usize = 0;
const USB0: usize = 1;
const WLAN0: usize = 2;

fn card(ip: [u8; 4], prefix: u8, gw: [u8; 4], link: bool) -> CardView {
    CardView { present: true, link, ip, mask: mask(prefix).to_be_bytes(), gateway: gw }
}

/// The NUC of 2026-12-21: eth0 on the home network, wlan0 on a phone hotspot, both leased.
fn nuc(eth_link: bool, wlan_link: bool) -> [CardView; 3] {
    [card([192, 168, 1, 50], 24, [192, 168, 1, 1], eth_link), CardView::default(), card([172, 20, 10, 5], 28, [172, 20, 10, 1], wlan_link)]
}

const CREATE_EXCL: u16 = NLM_F_CREATE | NLM_F_EXCL;

fn user(dst: [u8; 4], prefix: u8, gw: [u8; 4], card: usize) -> Route {
    Route { dst, prefix, gw, card, ..Route::default() }
}

// ---------------------------------------------------------------- derived routes

#[test]
fn derived_routes_of_two_leased_cards() {
    let t = Table::new();
    let rs = t.routes(&nuc(true, true));
    let show: Vec<_> = rs.iter().map(|(r, d)| (r.dst, r.prefix, r.gw, r.card, r.metric, r.proto, r.scope, *d)).collect();
    assert_eq!(
        show,
        vec![
            ([0; 4], 0, [192, 168, 1, 1], ETH0, 100, RTPROT_DHCP, RT_SCOPE_UNIVERSE, false),
            ([0; 4], 0, [172, 20, 10, 1], WLAN0, 600, RTPROT_DHCP, RT_SCOPE_UNIVERSE, false),
            ([172, 20, 10, 0], 28, [0; 4], WLAN0, 600, RTPROT_KERNEL, RT_SCOPE_LINK, false),
            ([192, 168, 1, 0], 24, [0; 4], ETH0, 100, RTPROT_KERNEL, RT_SCOPE_LINK, false),
        ]
    );
    // a card without an address has no routes; one without a gateway only its subnet
    let mut c = nuc(true, true);
    c[WLAN0].ip = [0; 4];
    c[ETH0].gateway = [0; 4];
    assert_eq!(t.routes(&c).len(), 1);
}

#[test]
fn default_route_switches_with_the_cable() {
    let t = Table::new();
    let to = |c: &[CardView]| t.lookup(c, [8, 8, 8, 8], None).unwrap();
    let h = to(&nuc(true, true));
    assert_eq!((h.card, h.next_hop, h.src, h.linkdown), (ETH0, [192, 168, 1, 1], [192, 168, 1, 50], false));
    // cable out: wlan0
    let h = to(&nuc(false, true));
    assert_eq!((h.card, h.next_hop, h.src), (WLAN0, [172, 20, 10, 1], [172, 20, 10, 5]));
    // eth0's own subnet too goes by wlan0's default while eth0 has no carrier
    assert_eq!(t.lookup(&nuc(false, true), [192, 168, 1, 7], None).unwrap().card, WLAN0);
    // cable in again: eth0
    assert_eq!(to(&nuc(true, true)).card, ETH0);
    assert_eq!(t.default_route(&nuc(false, true)).unwrap().card, WLAN0);
    assert_eq!(t.default_route(&nuc(true, true)).unwrap().card, ETH0);
    // no carrier anywhere: the linkdown routes still serve (Linux's default)
    let h = to(&nuc(false, false));
    assert_eq!((h.card, h.linkdown), (ETH0, true));
}

#[test]
fn usb_ranks_between_wired_and_wifi() {
    let t = Table::new();
    let mut c = nuc(false, true);
    c[USB0] = card([10, 42, 0, 9], 24, [10, 42, 0, 1], true);
    assert_eq!(t.lookup(&c, [1, 1, 1, 1], None).unwrap().card, USB0);
    c[ETH0].link = true;
    assert_eq!(t.lookup(&c, [1, 1, 1, 1], None).unwrap().card, ETH0);
}

// ---------------------------------------------------------------- user routes

#[test]
fn host_route_via_wlan0_takes_longest_prefix() {
    let c = nuc(true, true);
    let mut t = Table::new();
    // ip route add 1.0.0.1/32 via 172.20.10.1 dev wlan0
    t.add(&c, user([1, 0, 0, 1], 32, [172, 20, 10, 1], WLAN0), CREATE_EXCL, true).unwrap();
    let h = t.lookup(&c, [1, 0, 0, 1], None).unwrap();
    assert_eq!((h.card, h.next_hop, h.src, h.route.prefix), (WLAN0, [172, 20, 10, 1], [172, 20, 10, 5], 32));
    assert_eq!(t.lookup(&c, [1, 0, 0, 2], None).unwrap().card, ETH0);
    // the same again: EEXIST
    assert_eq!(t.add(&c, user([1, 0, 0, 1], 32, [172, 20, 10, 1], WLAN0), CREATE_EXCL, true), Err(EEXIST));
    // `ip route del 1.0.0.1/32`
    let p = Pattern { dst: [1, 0, 0, 1], prefix: 32, scope: RT_SCOPE_NOWHERE, ..Pattern::default() };
    assert_eq!(t.del(&c, &p).unwrap().card, WLAN0);
    assert_eq!(t.del(&c, &p), Err(ESRCH));
    assert_eq!(t.lookup(&c, [1, 0, 0, 1], None).unwrap().card, ETH0);
}

#[test]
fn the_gateway_picks_the_card() {
    let c = nuc(true, true);
    let mut t = Table::new();
    // ip route add 10.9.0.0/16 via 172.20.10.1 (no dev)
    t.add(&c, user([10, 9, 0, 0], 16, [172, 20, 10, 1], NO_CARD), CREATE_EXCL, true).unwrap();
    assert_eq!(t.user[0].card, WLAN0);
    assert_eq!(t.lookup(&c, [10, 9, 3, 4], None).unwrap().card, WLAN0);
}

#[test]
fn metrics_order_equal_prefixes() {
    let c = nuc(true, true);
    let mut t = Table::new();
    let mut a = user([10, 0, 0, 0], 8, [192, 168, 1, 1], ETH0);
    a.metric = 50;
    let mut b = user([10, 0, 0, 0], 8, [172, 20, 10, 1], WLAN0);
    b.metric = 20;
    t.add(&c, a, CREATE_EXCL, true).unwrap();
    t.add(&c, b, CREATE_EXCL, true).unwrap();
    assert_eq!(t.lookup(&c, [10, 1, 2, 3], None).unwrap().card, WLAN0);
    // the better one's card loses its carrier: the other one
    assert_eq!(t.lookup(&nuc(true, false), [10, 1, 2, 3], None).unwrap().card, ETH0);
    // delete by metric
    t.del(&c, &Pattern { dst: [10, 0, 0, 0], prefix: 8, metric: 20, scope: RT_SCOPE_NOWHERE, ..Pattern::default() }).unwrap();
    assert_eq!(t.lookup(&c, [10, 1, 2, 3], None).unwrap().card, ETH0);
    // a user default route with a lower metric than DHCP's wins over both cards
    let mut d = user([0; 4], 0, [172, 20, 10, 1], WLAN0);
    d.metric = 5;
    t.add(&c, d, CREATE_EXCL, true).unwrap();
    assert_eq!(t.lookup(&c, [8, 8, 8, 8], None).unwrap().card, WLAN0);
    assert_eq!(t.default_route(&c).unwrap().metric, 5);
}

#[test]
fn add_errors_as_linux() {
    let c = nuc(true, true);
    let mut t = Table::new();
    // the device is not there
    assert_eq!(t.add(&c, user([10, 0, 0, 0], 8, [0; 4], USB0), CREATE_EXCL, true), Err(ENODEV));
    // a gateway outside the device's subnet: "Nexthop has invalid gateway"
    assert_eq!(t.add(&c, user([10, 0, 0, 0], 8, [192, 168, 1, 1], WLAN0), CREATE_EXCL, true), Err(EINVAL));
    // ... unless onlink
    let mut o = user([10, 0, 0, 0], 8, [192, 168, 1, 1], WLAN0);
    o.onlink = true;
    t.add(&c, o, CREATE_EXCL, true).unwrap();
    // a gateway no card reaches
    assert_eq!(t.add(&c, user([10, 1, 0, 0], 16, [9, 9, 9, 9], NO_CARD), CREATE_EXCL, true), Err(ENETUNREACH));
    // host bits under the prefix
    assert_eq!(t.add(&c, user([10, 1, 2, 3], 16, [0; 4], ETH0), CREATE_EXCL, true), Err(EINVAL));
    // a preferred source that is not ours
    let mut s = user([10, 2, 0, 0], 16, [0; 4], ETH0);
    s.src = [1, 2, 3, 4];
    assert_eq!(t.add(&c, s, CREATE_EXCL, true), Err(EINVAL));
    // neither create nor replace (`ip route change` of a route that is not there)
    assert_eq!(t.add(&c, user([10, 3, 0, 0], 16, [0; 4], ETH0), NLM_F_REPLACE, true), Err(ENOENT));
    // the key of a DHCP route (same destination, prefix, metric): EEXIST
    let mut dup = user([0; 4], 0, [192, 168, 1, 1], ETH0);
    dup.metric = 100;
    assert_eq!(t.add(&c, dup, CREATE_EXCL, true), Err(EEXIST));
    // a device route on a card in the table: fine
    t.add(&c, user([10, 4, 0, 0], 16, [0; 4], ETH0), CREATE_EXCL, true).unwrap();
    assert_eq!(t.lookup(&c, [10, 4, 9, 9], None).unwrap().next_hop, [10, 4, 9, 9]);
}

#[test]
fn replace_and_append() {
    let c = nuc(true, true);
    let mut t = Table::new();
    t.add(&c, user([10, 0, 0, 0], 8, [192, 168, 1, 1], ETH0), CREATE_EXCL, true).unwrap();
    // ip route replace 10.0.0.0/8 via 172.20.10.1
    t.add(&c, user([10, 0, 0, 0], 8, [172, 20, 10, 1], NO_CARD), NLM_F_CREATE | NLM_F_REPLACE, true).unwrap();
    assert_eq!(t.user.len(), 1);
    assert_eq!(t.lookup(&c, [10, 0, 0, 1], None).unwrap().card, WLAN0);
    // replace of a new key creates it
    t.add(&c, user([10, 7, 0, 0], 16, [0; 4], ETH0), NLM_F_CREATE | NLM_F_REPLACE, true).unwrap();
    assert_eq!(t.user.len(), 2);
    // append keeps both; the first one serves
    t.add(&c, user([10, 0, 0, 0], 8, [192, 168, 1, 1], ETH0), NLM_F_CREATE | NLM_F_APPEND, true).unwrap();
    assert_eq!(t.user.len(), 3);
    assert_eq!(t.lookup(&c, [10, 0, 0, 1], None).unwrap().card, WLAN0);
    // replace of the DHCP default route: shadowed, the user's takes its place
    let mut d = user([0; 4], 0, [172, 20, 10, 1], WLAN0);
    d.metric = 100;
    t.add(&c, d, NLM_F_CREATE | NLM_F_REPLACE, true).unwrap();
    assert_eq!(t.lookup(&c, [8, 8, 8, 8], None).unwrap().card, WLAN0);
    assert!(t.shadow.contains(&([0; 4], 0, 100)));
    assert!(!t.routes(&c).iter().any(|(r, _)| r.prefix == 0 && r.card == ETH0));
}

#[test]
fn deleting_a_dhcp_route_lasts_until_the_next_lease() {
    let c = nuc(true, true);
    let mut t = Table::new();
    // ip route del default via 192.168.1.1
    let p = Pattern { gw: [192, 168, 1, 1], scope: RT_SCOPE_NOWHERE, ..Pattern::default() };
    let r = t.del(&c, &p).unwrap();
    assert_eq!((r.card, r.proto), (ETH0, RTPROT_DHCP));
    assert_eq!(t.lookup(&c, [8, 8, 8, 8], None).unwrap().card, WLAN0);
    assert!(!t.routes(&c).iter().any(|(r, _)| r.prefix == 0 && r.card == ETH0));
    // a new lease on eth0: back
    t.lease_changed(ETH0);
    assert_eq!(t.lookup(&c, [8, 8, 8, 8], None).unwrap().card, ETH0);
    // `ip route del default` without more: the first (lowest metric) default goes
    let p = Pattern { scope: RT_SCOPE_NOWHERE, ..Pattern::default() };
    assert_eq!(t.del(&c, &p).unwrap().card, ETH0);
    assert_eq!(t.del(&c, &p).unwrap().card, WLAN0);
    assert_eq!(t.lookup(&c, [8, 8, 8, 8], None), Err(ENETUNREACH));
    // the subnets stay
    assert_eq!(t.lookup(&c, [192, 168, 1, 9], None).unwrap().card, ETH0);
}

#[test]
fn a_gone_card_takes_its_user_routes() {
    let c = nuc(true, true);
    let mut t = Table::new();
    t.add(&c, user([1, 0, 0, 1], 32, [172, 20, 10, 1], WLAN0), CREATE_EXCL, true).unwrap();
    t.add(&c, user([1, 0, 0, 2], 32, [192, 168, 1, 1], ETH0), CREATE_EXCL, true).unwrap();
    t.del(&c, &Pattern { gw: [172, 20, 10, 1], scope: RT_SCOPE_NOWHERE, ..Pattern::default() }).ok();
    t.card_gone(WLAN0);
    assert_eq!(t.user.len(), 1);
    assert!(t.hidden.iter().all(|r| r.card != WLAN0));
}

#[test]
fn link_down_routes_are_kept_and_skipped() {
    let mut t = Table::new();
    t.add(&nuc(true, true), user([1, 0, 0, 1], 32, [172, 20, 10, 1], WLAN0), CREATE_EXCL, true).unwrap();
    let c = nuc(true, false);
    let r = t.routes(&c);
    let host = r.iter().find(|(r, _)| r.prefix == 32).unwrap();
    assert!(host.1, "shown linkdown");
    // a packet to it goes by eth0's default while wlan0 has no carrier
    assert_eq!(t.lookup(&c, [1, 0, 0, 1], None).unwrap().card, ETH0);
    // carrier back: wlan0 again
    assert_eq!(t.lookup(&nuc(true, true), [1, 0, 0, 1], None).unwrap().card, WLAN0);
}

#[test]
fn bound_device_lookups() {
    let c = nuc(true, true);
    let t = Table::new();
    // ping -I wlan0 8.8.8.8: wlan0's default route, its source
    let h = t.lookup(&c, [8, 8, 8, 8], Some(WLAN0)).unwrap();
    assert_eq!((h.card, h.next_hop, h.src), (WLAN0, [172, 20, 10, 1], [172, 20, 10, 5]));
    // eth0's subnet from wlan0: wlan0's default (not eth0's link)
    assert_eq!(t.lookup(&c, [192, 168, 1, 7], Some(WLAN0)).unwrap().card, WLAN0);
    // a card with no route: unreachable (no fallback to another card)
    let mut c2 = c;
    c2[WLAN0].gateway = [0; 4];
    assert_eq!(t.lookup(&c2, [8, 8, 8, 8], Some(WLAN0)), Err(ENETUNREACH));
    assert_eq!(t.lookup(&c, [8, 8, 8, 8], Some(USB0)), Err(ENETUNREACH));
    // the source address keeps a packet on its card (accepted connections, bound sockets)
    let h = t.lookup_from(&c, [172, 20, 10, 5], [8, 8, 8, 8]).unwrap();
    assert_eq!((h.card, h.src), (WLAN0, [172, 20, 10, 5]));
    assert_eq!(t.lookup_from(&c, [0; 4], [8, 8, 8, 8]).unwrap().card, ETH0);
}

#[test]
fn reject_routes_answer_their_errors() {
    let c = nuc(true, true);
    let mut t = Table::new();
    for (net, kind) in [([10, 1, 0, 0], RTN_BLACKHOLE), ([10, 2, 0, 0], RTN_UNREACHABLE), ([10, 3, 0, 0], RTN_PROHIBIT)] {
        t.add(&c, Route { dst: net, prefix: 16, kind, ..Route::default() }, CREATE_EXCL, true).unwrap();
    }
    assert_eq!(t.lookup(&c, [10, 1, 1, 1], None), Err(EINVAL));
    assert_eq!(t.lookup(&c, [10, 2, 1, 1], None), Err(EHOSTUNREACH));
    assert_eq!(t.lookup(&c, [10, 3, 1, 1], None), Err(EACCES));
    assert!(t.routes(&c).iter().filter(|(r, _)| !r.unicast()).all(|(r, down)| r.card == NO_CARD && !down));
    // a bound socket does not see them (its device's routes only)
    assert_eq!(t.lookup(&c, [10, 2, 1, 1], Some(ETH0)).unwrap().card, ETH0);
}

#[test]
fn a_replay_skips_the_card_checks() {
    // after a net-server restart the leases are not back yet
    let none = [CardView { present: true, ..CardView::default() }, CardView::default(), CardView { present: true, ..CardView::default() }];
    let mut t = Table::new();
    assert_eq!(t.add(&none, user([1, 0, 0, 1], 32, [172, 20, 10, 1], WLAN0), CREATE_EXCL, true), Err(EINVAL));
    t.add(&none, user([1, 0, 0, 1], 32, [172, 20, 10, 1], WLAN0), CREATE_EXCL, false).unwrap();
    // without a card it cannot be placed even then
    assert_eq!(t.add(&none, user([1, 0, 0, 2], 32, [172, 20, 10, 1], NO_CARD), CREATE_EXCL, false), Err(EINVAL));
    // once leased it serves
    assert_eq!(t.lookup(&nuc(true, true), [1, 0, 0, 1], None).unwrap().card, WLAN0);
}

// ---------------------------------------------------------------- records

#[test]
fn route_record_round_trip() {
    let r = Rec { dst: [10, 0, 0, 0], gw: [172, 20, 10, 1], src: [172, 20, 10, 5], oif: 4, metric: 600, prefix: 8, proto: 3, scope: 0, kind: 1, nlflags: 0x600, nhflags: rtrec::RTNH_F_ONLINK, rflags: rtrec::R_REPLAY, table: 254 };
    let b = r.bytes();
    assert_eq!(b.len(), rtrec::ROUTE_RECORD);
    assert_eq!(&b[0..4], &[10, 0, 0, 0]); // (network order, as `u32::from_le_bytes(ip)` words)
    assert_eq!(Rec::parse(&b), Some(r));
    assert_eq!(Rec::parse(&b[..31]), None);
}

// ---------------------------------------------------------------- rtnetlink encodings

/// iproute2's `ip route add 1.0.0.1/32 via 172.20.10.1 dev wlan0` body (`struct rtmsg` and
/// its attributes as `iproute_modify` builds them).
fn iproute2_add_body() -> Vec<u8> {
    let mut b = vec![2, 32, 0, 0, 254, 3, 0, 1, 0, 0, 0, 0];
    rtroute::attr(&mut b, rtroute::RTA_DST, &[1, 0, 0, 1]);
    rtroute::attr(&mut b, rtroute::RTA_GATEWAY, &[172, 20, 10, 1]);
    rtroute::attr(&mut b, rtroute::RTA_OIF, &4u32.to_le_bytes());
    b
}

#[test]
fn parses_iproute2_route_requests() {
    let r = rtroute::parse_route(&iproute2_add_body(), 0x600).unwrap();
    assert_eq!((r.dst, r.prefix, r.gw, r.oif, r.proto, r.scope, r.kind, r.nlflags), ([1, 0, 0, 1], 32, [172, 20, 10, 1], 4, 3, 0, 1, 0x600));
    // metric, src, onlink
    let mut b = vec![2, 24, 0, 0, 254, 4, 253, 1, 4, 0, 0, 0];
    rtroute::attr(&mut b, rtroute::RTA_DST, &[10, 9, 8, 0]);
    rtroute::attr(&mut b, rtroute::RTA_PRIORITY, &77u32.to_le_bytes());
    rtroute::attr(&mut b, rtroute::RTA_PREFSRC, &[172, 20, 10, 5]);
    let r = rtroute::parse_route(&b, 0).unwrap();
    assert_eq!((r.metric, r.src, r.nhflags, r.scope, r.proto), (77, [172, 20, 10, 5], rtrec::RTNH_F_ONLINK, 253, 4));
    // `ip route del 1.0.0.1/32`: type unspec, scope nowhere
    let mut d = vec![2, 32, 0, 0, 254, 0, 255, 0, 0, 0, 0, 0];
    rtroute::attr(&mut d, rtroute::RTA_DST, &[1, 0, 0, 1]);
    let r = rtroute::parse_route(&d, 0).unwrap();
    assert_eq!((r.kind, r.scope, r.gw, r.oif), (0, 255, [0; 4], 0));
}

#[test]
fn refuses_what_the_table_does_not_do() {
    let mut v6 = iproute2_add_body();
    v6[0] = 10;
    assert_eq!(rtroute::parse_route(&v6, 0), Err(rtroute::EOPNOTSUPP));
    let mut other = iproute2_add_body();
    other[0] = 7;
    assert_eq!(rtroute::parse_route(&other, 0), Err(rtroute::EAFNOSUPPORT));
    // (w28-v: numbered tables are taken, for policy routing; the default and local ones
    // are not)
    let mut t = iproute2_add_body();
    t[4] = 100;
    assert_eq!(rtroute::parse_route(&t, 0).unwrap().table, 100);
    // a table >= 256 goes in RTA_TABLE
    let mut t = iproute2_add_body();
    t[4] = 252;
    rtroute::attr(&mut t, rtroute::RTA_TABLE, &51820u32.to_le_bytes());
    assert_eq!(rtroute::parse_route(&t, 0).unwrap().table, 51820);
    for bad in [253u8, 255] {
        let mut t = iproute2_add_body();
        t[4] = bad;
        assert_eq!(rtroute::parse_route(&t, 0), Err(rtroute::EOPNOTSUPP));
    }
    let mut mp = iproute2_add_body();
    rtroute::attr(&mut mp, rtroute::RTA_MULTIPATH, &[0; 8]);
    assert_eq!(rtroute::parse_route(&mp, 0), Err(rtroute::EOPNOTSUPP));
    assert_eq!(rtroute::parse_route(&[2, 32], 0), Err(rtroute::EINVAL));
    let mut big = iproute2_add_body();
    big[1] = 33;
    assert_eq!(rtroute::parse_route(&big, 0), Err(rtroute::EINVAL));
}

fn attrs_of(body: &[u8]) -> Vec<(u16, Vec<u8>)> {
    rtroute::attrs(&body[12..]).into_iter().map(|(t, d)| (t, d.to_vec())).collect()
}

fn get(a: &[(u16, Vec<u8>)], t: u16) -> Option<Vec<u8>> {
    a.iter().find(|x| x.0 == t).map(|x| x.1.clone())
}

#[test]
fn route_bodies_carry_what_ip_route_prints() {
    // default via 172.20.10.1 dev wlan0 proto dhcp src 172.20.10.5 metric 600 linkdown
    let r = Rec { gw: [172, 20, 10, 1], src: [172, 20, 10, 5], oif: 4, metric: 600, prefix: 0, proto: 16, kind: 1, nhflags: rtrec::RTNH_F_LINKDOWN, table: 254, ..Rec::default() };
    let b = rtroute::route_body(&r);
    assert_eq!(&b[..8], &[2, 0, 0, 0, 254, 16, 0, 1]);
    assert_eq!(u32::from_le_bytes(b[8..12].try_into().unwrap()), 16, "RTNH_F_LINKDOWN in rtm_flags");
    let a = attrs_of(&b);
    assert_eq!(get(&a, rtroute::RTA_DST), None, "no RTA_DST for a default route");
    assert_eq!(get(&a, rtroute::RTA_GATEWAY), Some(vec![172, 20, 10, 1]));
    assert_eq!(get(&a, rtroute::RTA_OIF), Some(4u32.to_le_bytes().to_vec()));
    assert_eq!(get(&a, rtroute::RTA_PRIORITY), Some(600u32.to_le_bytes().to_vec()));
    assert_eq!(get(&a, rtroute::RTA_PREFSRC), Some(vec![172, 20, 10, 5]));
    assert_eq!(get(&a, rtroute::RTA_TABLE), Some(254u32.to_le_bytes().to_vec()));
    // a subnet: RTA_DST, no gateway; every attribute 4-aligned
    let s = Rec { dst: [172, 20, 10, 0], prefix: 28, oif: 4, proto: 2, scope: 253, kind: 1, table: 254, ..Rec::default() };
    let b = rtroute::route_body(&s);
    assert_eq!(b.len() % 4, 0);
    let a = attrs_of(&b);
    assert_eq!(get(&a, rtroute::RTA_DST), Some(vec![172, 20, 10, 0]));
    assert_eq!(get(&a, rtroute::RTA_GATEWAY), None);
    assert_eq!(get(&a, rtroute::RTA_PRIORITY), None, "metric 0 is not sent");
}

#[test]
fn ip_route_get_question_and_answer() {
    // ip route get 1.0.0.1 oif wlan0 fibmatch
    let mut q = vec![2, 0, 0, 0, 0, 0, 0, 0];
    q.extend_from_slice(&rtroute::RTM_F_FIB_MATCH.to_le_bytes());
    rtroute::attr(&mut q, rtroute::RTA_DST, &[1, 0, 0, 1]);
    rtroute::attr(&mut q, rtroute::RTA_OIF, &4u32.to_le_bytes());
    let g = rtroute::parse_get(&q).unwrap();
    assert_eq!(g, rtroute::Get { dst: [1, 0, 0, 1], src: [0; 4], oif: 4, fib_match: true, ..Default::default() });
    q[0] = 10;
    assert_eq!(rtroute::parse_get(&q), Err(rtroute::EOPNOTSUPP));
    // 1.0.0.1 via 172.20.10.1 dev wlan0 src 172.20.10.5 uid 1000 / cache
    let b = rtroute::get_body([1, 0, 0, 1], 1, 4, [172, 20, 10, 5], [172, 20, 10, 1], 1000);
    assert_eq!(&b[..8], &[2, 32, 0, 0, 254, 0, 0, 1]);
    assert_eq!(u32::from_le_bytes(b[8..12].try_into().unwrap()), rtroute::RTM_F_CLONED);
    let a = attrs_of(&b);
    assert_eq!(get(&a, rtroute::RTA_DST), Some(vec![1, 0, 0, 1]));
    assert_eq!(get(&a, rtroute::RTA_OIF), Some(4u32.to_le_bytes().to_vec()));
    assert_eq!(get(&a, rtroute::RTA_GATEWAY), Some(vec![172, 20, 10, 1]));
    assert_eq!(get(&a, rtroute::RTA_PREFSRC), Some(vec![172, 20, 10, 5]));
    assert_eq!(get(&a, rtroute::RTA_UID), Some(1000u32.to_le_bytes().to_vec()));
    assert_eq!(get(&a, rtroute::RTA_CACHEINFO).map(|v| v.len()), Some(32));
    // local 192.168.1.50 dev lo table local
    let b = rtroute::get_body([192, 168, 1, 50], rtroute::RTN_LOCAL, 1, [192, 168, 1, 50], [0; 4], 0);
    assert_eq!(&b[..8], &[2, 32, 0, 0, 255, 0, 254, 2]);
    assert_eq!(get(&attrs_of(&b), rtroute::RTA_TABLE), Some(255u32.to_le_bytes().to_vec()));
}

#[test]
fn neighbour_bodies_and_filter() {
    let b = rtroute::neigh_body([172, 20, 10, 1], [0xaa, 0xbb, 0xcc, 0, 1, 2], 4);
    // struct ndmsg: family, pads, ifindex, state, flags, type
    assert_eq!(b[0], 2);
    assert_eq!(u32::from_le_bytes(b[4..8].try_into().unwrap()), 4);
    assert_eq!(u16::from_le_bytes(b[8..10].try_into().unwrap()), rtroute::NUD_REACHABLE);
    assert_eq!(b[11], 1);
    let a: Vec<_> = rtroute::attrs(&b[12..]).into_iter().map(|(t, d)| (t, d.to_vec())).collect();
    assert_eq!(get(&a, rtroute::NDA_DST), Some(vec![172, 20, 10, 1]));
    assert_eq!(get(&a, rtroute::NDA_LLADDR), Some(vec![0xaa, 0xbb, 0xcc, 0, 1, 2]));
    // `ip neigh show dev wlan0` (strict dump: the index in the ndmsg)
    let mut q = vec![2u8, 0, 0, 0];
    q.extend_from_slice(&4i32.to_le_bytes());
    q.extend_from_slice(&[0; 4]);
    assert_eq!(rtroute::neigh_filter(&q), (2, 4));
    assert_eq!(rtroute::neigh_filter(&[0]), (0, 0));
}

#[test]
fn proc_net_dev_lists_every_interface() {
    let rows = vec![
        rtroute::DevRow { name: "lo".into(), rx_bytes: 100, rx_packets: 2, tx_bytes: 100, tx_packets: 2 },
        rtroute::DevRow { name: "eth0".into(), rx_bytes: 123456, rx_packets: 789, tx_bytes: 4321, tx_packets: 12 },
        rtroute::DevRow { name: "wlan0".into(), rx_bytes: 9_999_999_999, rx_packets: 5, tx_bytes: 7, tx_packets: 1 },
    ];
    let t = rtroute::proc_net_dev(&rows);
    let lines: Vec<&str> = t.lines().collect();
    assert_eq!(lines.len(), 5);
    assert!(lines[0].starts_with("Inter-|"));
    assert_eq!(lines[3], "  eth0:  123456     789    0    0    0     0          0         0     4321      12    0    0    0     0       0          0");
    // what /proc/net/dev readers split on: name, then 16 numbers
    let f: Vec<&str> = lines[4].split(|c| c == ':' || c == ' ').filter(|s| !s.is_empty()).collect();
    assert_eq!(f.len(), 17);
    assert_eq!((f[0], f[1], f[2], f[9], f[10]), ("wlan0", "9999999999", "5", "7", "1"));
}

#[test]
fn proc_net_route_and_arp() {
    let rows = vec![
        ("wlan0".to_string(), Rec { gw: [172, 20, 10, 1], oif: 4, metric: 600, prefix: 0, kind: 1, table: 254, ..Rec::default() }),
        ("eth0".to_string(), Rec { dst: [1, 0, 0, 1], gw: [192, 168, 1, 1], oif: 2, prefix: 32, kind: 1, table: 254, ..Rec::default() }),
        ("eth0".to_string(), Rec { dst: [192, 168, 1, 0], oif: 2, metric: 100, prefix: 24, kind: 1, table: 254, ..Rec::default() }),
        (String::new(), Rec { dst: [10, 2, 0, 0], prefix: 16, kind: 7, table: 254, ..Rec::default() }),
    ];
    let t = rtroute::proc_net_route(&rows);
    let l: Vec<&str> = t.lines().map(|l| l.trim_end()).collect();
    assert_eq!(l[1], "wlan0\t00000000\t010A14AC\t0003\t0\t0\t600\t00000000\t0\t0\t0");
    assert_eq!(l[2], "eth0\t01000001\t0101A8C0\t0007\t0\t0\t0\tFFFFFFFF\t0\t0\t0");
    assert_eq!(l[3], "eth0\t0001A8C0\t00000000\t0001\t0\t0\t100\t00FFFFFF\t0\t0\t0");
    assert_eq!(l[4], "*\t0000020A\t00000000\t0201\t0\t0\t0\t0000FFFF\t0\t0\t0");
    assert!(t.lines().all(|x| x.len() == 127));
    let a = rtroute::proc_net_arp(&[([172, 20, 10, 1], [0xaa, 0xbb, 0xcc, 0, 1, 2], "wlan0".to_string())]);
    let line = a.lines().nth(1).unwrap();
    assert!(line.starts_with("172.20.10.1      0x1         0x2         aa:bb:cc:00:01:02"));
    assert!(line.ends_with(" wlan0"));
}

// ---------------------------------------------------------------- the journal

fn ext(add: bool, r: Rec) -> Entry {
    Entry { label: MSG_NETS_ROUTE, args: [0, u32::from_le_bytes(r.dst) as u64 | (r.prefix as u64) << 32, 0, add as u64 | 2 | (r.oif as u64) << 32], data: Some((r.bytes().to_vec(), 2)) }
}

#[test]
fn journal_compacts_extended_routes() {
    let added = Rec { dst: [1, 0, 0, 1], gw: [172, 20, 10, 1], oif: 4, metric: 0, prefix: 32, proto: 3, kind: 1, rflags: rtrec::R_REPLAY, table: 254, ..Rec::default() };
    let mut j = Journal::default();
    assert!(j.push(ext(true, added)));
    // `ip route del 1.0.0.1/32` (fewer fields): cancels the addition
    let del = Rec { dst: [1, 0, 0, 1], prefix: 32, scope: 255, table: 254, ..Rec::default() };
    assert!(j.push(ext(false, del)));
    assert!(j.entries.is_empty());
    // a deletion naming another gateway does not cancel it: both kept, in order
    assert!(j.push(ext(true, added)));
    let other = Rec { gw: [9, 9, 9, 9], ..del };
    assert!(j.push(ext(false, other)));
    assert_eq!(j.entries.len(), 2);
    // an old-style (virtual link) route deletion does not touch an extended addition
    let old = Entry { label: MSG_NETS_ROUTE, args: [0, ext(true, added).args[1], 0, 0], data: None };
    assert!(j.push(old));
    assert_eq!(j.entries.len(), 3);
}

// ---------------------------------------------------------------- review 1

#[test]
fn review1_a_via_only_route_replays_and_waits_for_its_card() {
    // M1: journaled before the card was known: the gateway places it on replay
    let c = nuc(true, true);
    let mut t = Table::new();
    let kept = t.add(&c, user([1, 0, 0, 1], 32, [172, 20, 10, 1], NO_CARD), CREATE_EXCL, false).unwrap();
    assert_eq!(kept.card, WLAN0);
    assert_eq!(t.lookup(&c, [1, 0, 0, 1], None).unwrap().card, WLAN0);
    // the record a check'd add keeps names its card too
    let mut t = Table::new();
    assert_eq!(t.add(&c, user([1, 0, 0, 2], 32, [172, 20, 10, 1], NO_CARD), CREATE_EXCL, true).unwrap().card, WLAN0);
    // L7: a replayed route of a card that is not there waits for it, unseen
    let mut away = nuc(true, true);
    away[WLAN0] = CardView::default();
    let mut t = Table::new();
    t.add(&away, user([1, 0, 0, 1], 32, [172, 20, 10, 1], WLAN0), CREATE_EXCL, false).unwrap();
    assert!(t.user.is_empty());
    assert_eq!(t.pending.len(), 1);
    assert!(!t.routes(&away).iter().any(|(r, _)| r.dst == [1, 0, 0, 1]));
    t.card_came(&c, WLAN0);
    assert_eq!(t.lookup(&c, [1, 0, 0, 1], None).unwrap().card, WLAN0);
    // ... and goes when the card does not come back in time, or goes
    let mut t = Table::new();
    t.add(&away, user([1, 0, 0, 1], 32, [172, 20, 10, 1], WLAN0), CREATE_EXCL, false).unwrap();
    t.drop_pending();
    t.card_came(&c, WLAN0);
    assert!(t.user.is_empty());
    t.add(&away, user([1, 0, 0, 1], 32, [172, 20, 10, 1], WLAN0), CREATE_EXCL, false).unwrap();
    t.card_gone(WLAN0);
    assert!(t.pending.is_empty());
}

#[test]
fn review1_a_replaced_dhcp_route_stays_replaced() {
    // M2: `ip route replace default via 172.20.10.1 dev wlan0 metric 100`
    let c = nuc(true, true);
    let mut t = Table::new();
    let mut d = user([0; 4], 0, [172, 20, 10, 1], WLAN0);
    d.metric = 100;
    t.add(&c, d, NLM_F_CREATE | NLM_F_REPLACE, true).unwrap();
    let defaults = |t: &Table, c: &[CardView]| t.routes(c).iter().filter(|(r, _)| r.prefix == 0 && r.metric == 100).map(|(r, _)| r.card).collect::<Vec<_>>();
    assert_eq!(defaults(&t, &c), vec![WLAN0]);
    // a new lease brings the hidden DHCP route back: the user's still wins, shown alone
    t.lease_changed(ETH0);
    assert_eq!(defaults(&t, &c), vec![WLAN0]);
    assert_eq!(t.lookup(&c, [8, 8, 8, 8], None).unwrap().card, WLAN0);
    // the user's deleted: the DHCP one is back at once (no lease needed)
    let mut t2 = Table::new();
    t2.add(&c, d, NLM_F_CREATE | NLM_F_REPLACE, true).unwrap();
    t2.del(&c, &Pattern { metric: 100, card: Some(WLAN0), scope: RT_SCOPE_NOWHERE, ..Pattern::default() }).unwrap();
    assert_eq!(defaults(&t2, &c), vec![ETH0]);
    assert!(t2.shadow.is_empty());
    // after a restart: the replace replayed before DHCP answered
    let none = [CardView { present: true, ..CardView::default() }, CardView::default(), CardView { present: true, ..CardView::default() }];
    let mut t = Table::new();
    t.add(&none, d, NLM_F_CREATE | NLM_F_REPLACE, false).unwrap();
    assert_eq!(defaults(&t, &c), vec![WLAN0]);
    assert_eq!(t.lookup(&c, [8, 8, 8, 8], None).unwrap().card, WLAN0);
    // the user's route deleted: the DHCP one is back
    let p = Pattern { metric: 100, card: Some(WLAN0), scope: RT_SCOPE_NOWHERE, ..Pattern::default() };
    t.del(&c, &p).unwrap();
    assert_eq!(defaults(&t, &c), vec![ETH0]);
    // a prepended route of a derived key goes first among equals
    let mut t = Table::new();
    t.add(&c, d, NLM_F_CREATE, true).unwrap();
    assert_eq!(defaults(&t, &c), vec![WLAN0, ETH0]);
    assert_eq!(t.lookup(&c, [8, 8, 8, 8], None).unwrap().card, WLAN0);
}

#[test]
fn review1_bound_source_leaves_a_dead_card() {
    // L8: bound to eth0's address, eth0's cable out: wlan0 with eth0's source
    let t = Table::new();
    let h = t.lookup_from(&nuc(false, true), [192, 168, 1, 50], [8, 8, 8, 8]).unwrap();
    assert_eq!((h.card, h.src, h.linkdown), (WLAN0, [192, 168, 1, 50], false));
    // with the cable in, its own card
    assert_eq!(t.lookup_from(&nuc(true, true), [192, 168, 1, 50], [8, 8, 8, 8]).unwrap().card, ETH0);
}

#[test]
fn review1_source_must_be_the_cards() {
    // L9: wlan0's route with eth0's address as source
    let c = nuc(true, true);
    let mut t = Table::new();
    let mut r = user([1, 0, 0, 1], 32, [172, 20, 10, 1], WLAN0);
    r.src = [192, 168, 1, 50];
    assert_eq!(t.add(&c, r, CREATE_EXCL, true), Err(EINVAL));
    r.src = [172, 20, 10, 5];
    assert!(t.add(&c, r, CREATE_EXCL, true).is_ok());
}

#[test]
fn review1_attribute_lengths_and_types() {
    // L5: a 2-byte RTA_DST is EINVAL (it deleted the default route)
    let mut d = vec![2, 32, 0, 0, 254, 0, 255, 0, 0, 0, 0, 0];
    rtroute::attr(&mut d, rtroute::RTA_DST, &[1, 0]);
    assert_eq!(rtroute::parse_route(&d, 0).unwrap_err(), -22);
    let mut g = vec![2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
    rtroute::attr(&mut g, rtroute::RTA_OIF, &[4, 0]);
    assert_eq!(rtroute::parse_get(&g).unwrap_err(), -22);
    // L6: only the table's types
    for (kind, err) in [(2u8, -95), (3, -95), (9, -95), (12, -22)] {
        let mut b = iproute2_add_body();
        b[7] = kind;
        assert_eq!(rtroute::parse_route(&b, 0x600).unwrap_err(), err, "type {kind}");
    }
    for kind in [0u8, 1, 6, 7, 8] {
        let mut b = iproute2_add_body();
        b[7] = kind;
        assert!(rtroute::parse_route(&b, 0x600).is_ok(), "type {kind}");
    }
}

#[test]
fn review1_journal_keeps_what_the_server_kept() {
    // M3: two routes of 10/8 (metric 10 via A, 20 via B); `ip route del 10.0.0.0/8` deletes
    // the first in table order: the server writes that one back, the journal drops it
    let a = Rec { dst: [10, 0, 0, 0], gw: [192, 168, 1, 1], oif: 2, metric: 10, prefix: 8, proto: 3, kind: 1, rflags: rtrec::R_RESOLVED | rtrec::R_REPLAY, table: 254, ..Rec::default() };
    let b = Rec { gw: [172, 20, 10, 1], oif: 4, metric: 20, ..a };
    let mut j = Journal::default();
    j.push(ext(true, a));
    j.push(ext(true, b));
    j.push(ext(false, Rec { nlflags: 0, ..a }));
    assert_eq!(j.entries.len(), 1);
    assert_eq!(Rec::parse(&j.entries[0].data.as_ref().unwrap().0).unwrap().metric, 20);
    // a replace takes the place of the addition of the route it replaced (review 2: the one
    // net-server names), kept as a plain addition
    let mut j = Journal::default();
    j.push(ext(true, a));
    let r = Rec { gw: [192, 168, 1, 254], nlflags: NLM_F_CREATE | NLM_F_REPLACE, ..a };
    j.push_replacing(ext(true, r), &Rec { nlflags: 0, rflags: rtrec::R_RESOLVED, ..a }.bytes());
    assert_eq!(j.entries.len(), 1);
    let kept = Rec::parse(&j.entries[0].data.as_ref().unwrap().0).unwrap();
    assert_eq!((kept.gw, kept.nlflags), ([192, 168, 1, 254], NLM_F_CREATE));
    // ... and its deletion leaves nothing to replay
    j.push(ext(false, Rec { nlflags: 0, ..r }));
    assert!(j.entries.is_empty());
}

// ---------------------------------------------------------------- review 2

/// A kept route's record as net-server writes it back (`main.rs` `rec_of`).
fn rec_of(r: &Route, flags: u16) -> Rec {
    let oif = [2u32, 3, 4].get(r.card).copied().unwrap_or(0);
    Rec { dst: r.dst, gw: r.gw, src: r.src, oif, metric: r.metric, prefix: r.prefix, proto: r.proto, scope: r.scope, kind: r.kind, nlflags: flags, nhflags: if r.onlink { rtrec::RTNH_F_ONLINK } else { 0 }, rflags: rtrec::R_RESOLVED | rtrec::R_REPLAY, table: 254 }
}

/// A record back into a route (as `card_route` builds it on replay).
fn route_of(r: &Rec) -> Route {
    let card = [2u32, 3, 4].iter().position(|&i| i == r.oif).unwrap_or(NO_CARD);
    Route { dst: r.dst, prefix: r.prefix, gw: r.gw, card, metric: r.metric, proto: r.proto, scope: r.scope, kind: r.kind, src: r.src, onlink: r.nhflags & rtrec::RTNH_F_ONLINK != 0 }
}

/// What lx-net's `change()` does with an extended route net-server took.
fn journal_add(j: &mut Journal, t: &mut Table, c: &[CardView], r: Route, flags: u16) -> Route {
    let kept = t.add(c, r, flags, true).unwrap();
    let e = ext(true, rec_of(&kept, flags));
    match t.replaced.take() {
        Some(old) => j.push_replacing(e, &rec_of(&old, 0).bytes()),
        None => j.push(e),
    };
    kept
}

/// A restart: the journal replayed into a fresh table.
fn replay(j: &Journal, c: &[CardView]) -> Table {
    let mut t = Table::new();
    for e in &j.entries {
        let r = Rec::parse(&e.data.as_ref().unwrap().0).unwrap();
        if e.args[3] & 1 != 0 {
            let _ = t.add(c, route_of(&r), r.nlflags, false);
        }
    }
    t
}

#[test]
fn review2_replace_among_equal_keys_survives_a_restart() {
    // M-1: add A m5, prepend B m5, replace C m5: the table is [C, A]; so after a replay
    let c = nuc(true, true);
    let (mut t, mut j) = (Table::new(), Journal::default());
    let mk = |gw: [u8; 4], card: usize| Route { metric: 5, ..user([10, 0, 0, 0], 8, gw, card) };
    journal_add(&mut j, &mut t, &c, mk([192, 168, 1, 1], ETH0), CREATE_EXCL);
    journal_add(&mut j, &mut t, &c, mk([172, 20, 10, 1], WLAN0), NLM_F_CREATE);
    journal_add(&mut j, &mut t, &c, mk([192, 168, 1, 254], ETH0), NLM_F_CREATE | NLM_F_REPLACE);
    let gws = |t: &Table| t.user.iter().map(|r| r.gw).collect::<Vec<_>>();
    assert_eq!(gws(&t), vec![[192, 168, 1, 254], [192, 168, 1, 1]]);
    assert_eq!(j.entries.len(), 2);
    let t2 = replay(&j, &c);
    assert_eq!(gws(&t2), gws(&t));
    assert_eq!(t2.routes(&c), t.routes(&c));
    // the very same route twice is EEXIST, prepend or append
    let mut t = Table::new();
    t.add(&c, mk([192, 168, 1, 1], ETH0), NLM_F_CREATE, true).unwrap();
    assert_eq!(t.add(&c, mk([192, 168, 1, 1], ETH0), NLM_F_CREATE, true), Err(EEXIST));
    assert_eq!(t.add(&c, mk([192, 168, 1, 1], ETH0), NLM_F_CREATE | NLM_F_APPEND, true), Err(EEXIST));
    assert_eq!(t.user.len(), 1);
}

#[test]
fn review2_a_pending_replace_keeps_its_shadow() {
    // M-2: `ip route replace default via 172.20.10.1 dev wlan0 metric 600`, restart while
    // wlan0 is away: when it comes back, only the user's default of metric 600
    let mut away = nuc(true, true);
    away[WLAN0] = CardView::default();
    let mut d = user([0; 4], 0, [172, 20, 10, 1], WLAN0);
    d.metric = 600;
    let mut t = Table::new();
    t.add(&away, d, NLM_F_CREATE | NLM_F_REPLACE, false).unwrap();
    assert_eq!(t.pending.len(), 1);
    let c = nuc(true, true);
    t.card_came(&c, WLAN0);
    let m600: Vec<_> = t.routes(&c).into_iter().filter(|(r, _)| r.prefix == 0 && r.metric == 600).map(|(r, _)| r.proto).collect();
    assert_eq!(m600, vec![RTPROT_BOOT]);
    // L-a: what the grace's end drops is counted (net-server logs it)
    let mut t = Table::new();
    t.add(&away, d, NLM_F_CREATE, false).unwrap();
    assert_eq!(t.drop_pending(), 1);
    assert_eq!(t.drop_pending(), 0);
}

#[test]
fn review2_replace_without_create_leaves_no_shadow() {
    // L-b
    let c = nuc(true, true);
    let mut t = Table::new();
    assert_eq!(t.add(&c, user([10, 9, 0, 0], 16, [192, 168, 1, 1], ETH0), NLM_F_REPLACE, true), Err(ENOENT));
    assert!(t.shadow.is_empty());
    // replacing a user route does not shadow the derived one of its key
    let mut d = user([0; 4], 0, [192, 168, 1, 254], ETH0);
    d.metric = 100;
    t.add(&c, d, NLM_F_CREATE, true).unwrap();
    t.add(&c, Route { gw: [192, 168, 1, 253], ..d }, NLM_F_CREATE | NLM_F_REPLACE, true).unwrap();
    assert!(t.shadow.is_empty());
    assert_eq!(t.replaced.map(|r| r.gw), Some([192, 168, 1, 254]));
}

#[test]
fn review2_malformed_attributes_are_einval() {
    // L-e: a truncated attribute (length past the end), a tail shorter than a header, a
    // 5-byte address
    let mut d = vec![2, 32, 0, 0, 254, 0, 255, 0, 0, 0, 0, 0];
    d.extend_from_slice(&[8, 0, 1, 0, 1, 0]); // RTA_DST of 8 bytes, 6 there
    assert_eq!(rtroute::parse_route(&d, 0).unwrap_err(), -22);
    let mut d = vec![2, 32, 0, 0, 254, 0, 255, 0, 0, 0, 0, 0];
    rtroute::attr(&mut d, rtroute::RTA_DST, &[1, 0, 0, 1]);
    d.extend_from_slice(&[4, 0]);
    assert_eq!(rtroute::parse_route(&d, 0).unwrap_err(), -22);
    let mut d = vec![2, 32, 0, 0, 254, 0, 255, 0, 0, 0, 0, 0];
    rtroute::attr(&mut d, rtroute::RTA_DST, &[1, 0, 0, 1, 9]);
    assert_eq!(rtroute::parse_route(&d, 0).unwrap_err(), -22);
    let mut g = vec![2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
    g.extend_from_slice(&[3, 0, 1, 0]);
    assert_eq!(rtroute::parse_get(&g).unwrap_err(), -22);
    // a well-formed last attribute without padding is fine
    let mut d = vec![2, 32, 0, 0, 254, 0, 255, 0, 0, 0, 0, 0];
    d.extend_from_slice(&[5, 0, 3, 0, 9]); // (RTA_IIF? type 3, 1 byte, unpadded)
    assert!(rtroute::parse_route(&d, 0).is_ok());
}

#[test]
fn review2_bound_device_lookup_failures() {
    // L-f: a failed interface list is not "no such device", and is asked again
    let (dev, r) = rtroute::bound_dev(0, || Err(-100));
    assert_eq!((dev, r), (0, Err(-100)));
    let (dev, r) = rtroute::bound_dev(dev, || Ok(4));
    assert_eq!((dev, r), (4, Ok(4)));
    // cached: no lookup
    let (dev, r) = rtroute::bound_dev(dev, || panic!("asked again"));
    assert_eq!((dev, r), (4, Ok(4)));
    // a name not there: ENODEV, remembered
    let (dev, r) = rtroute::bound_dev(0, || Ok(0));
    assert_eq!((dev, r), (rtroute::DEV_NONE, Err(-19)));
    assert_eq!(rtroute::bound_dev(dev, || panic!("asked again")).1, Err(-19));
}
