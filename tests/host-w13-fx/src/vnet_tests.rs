//! net-server's virtual links and routes (`userland/drivers/net-server/src/vnet.rs`): pairs,
//! names, moving between namespaces, addresses, the link a destination leaves by, routes,
//! source addresses, a namespace going away.
use crate::vnet::*;

#[test]
fn pairs_and_names() {
    let mut n = Net::new();
    let (a, b) = n.add_pair(KIND_EPAIR, 0, "", 0, "").unwrap();
    assert_eq!((n.links[&a].name.as_str(), n.links[&b].name.as_str()), ("epair0a", "epair0b"));
    assert_eq!(n.links[&a].peer, b);
    assert_eq!(n.links[&b].peer, a);
    assert!(a >= FIRST_INDEX);
    let (c, _) = n.add_pair(KIND_EPAIR, 0, "", 0, "").unwrap();
    assert_eq!(n.links[&c].name, "epair1a");
    let (v0, v1) = n.add_pair(KIND_VETH, 0, "fxv0", 7, "fxv1").unwrap();
    assert_eq!((n.links[&v0].ns, n.links[&v1].ns), (0, 7));
    assert_eq!(n.add_pair(KIND_VETH, 0, "fxv0", 7, "other"), Err(-17), "name taken in ns 0");
    assert_eq!(n.add_pair(KIND_VETH, 0, "lo", 7, "x"), Err(-17), "lo is every namespace's");
    assert_eq!(n.add_pair(KIND_VETH, 0, "eth0", 7, "x"), Err(-17), "the card's name in ns 0");
    assert!(n.add_pair(KIND_VETH, 7, "eth0", 7, "x2").is_ok(), "another namespace may use it");
    assert_eq!(n.add_pair(9, 0, "a", 0, "b"), Err(-22));
    assert_eq!(n.add_pair(KIND_VETH, 0, "averyveryverylongname", 0, "b"), Err(-22));
    let (x, y) = n.add_pair(KIND_VETH, 3, "", 3, "").unwrap();
    assert_ne!(n.links[&x].name, n.links[&y].name);
}

#[test]
fn delivery_needs_both_ends_up_and_an_address() {
    let mut n = Net::new();
    let (a, b) = n.add_pair(KIND_EPAIR, 1, "", 2, "").unwrap();
    n.address(1, a, [10, 0, 0, 1], 24, true).unwrap();
    n.address(2, b, [10, 0, 0, 2], 24, true).unwrap();
    assert_eq!(n.out_link(1, [10, 0, 0, 2]), None, "down");
    n.set_up(1, a, true).unwrap();
    assert_eq!(n.out_link(1, [10, 0, 0, 2]), None, "peer down");
    n.set_up(2, b, true).unwrap();
    assert_eq!(n.out_link(1, [10, 0, 0, 2]), Some((a, 2)));
    assert_eq!(n.out_link(2, [10, 0, 0, 1]), Some((b, 1)));
    assert_eq!(n.out_link(1, [10, 0, 1, 2]), None, "other subnet");
    assert!(n.is_addr(1, [10, 0, 0, 1]) && !n.is_addr(1, [10, 0, 0, 2]));
    assert_eq!(n.source_for(1, [10, 0, 0, 99]), Some([10, 0, 0, 1]));
    // namespace 2 cannot touch namespace 1's end
    assert_eq!(n.set_up(2, a, false), Err(-19));
    assert_eq!(n.address(2, a, [10, 0, 0, 9], 24, true), Err(-19));
    n.count(a, 100);
    assert_eq!(n.links[&a].tx, (100, 1));
    assert_eq!(n.links[&b].rx, (100, 1));
}

#[test]
fn addresses() {
    let mut n = Net::new();
    let (a, b) = n.add_pair(KIND_VETH, 0, "v0", 0, "v1").unwrap();
    n.address(0, a, [192, 168, 5, 1], 24, true).unwrap();
    assert_eq!(n.address(0, b, [192, 168, 5, 1], 24, true), Err(-17), "already ours on another link");
    n.address(0, a, [192, 168, 5, 1], 16, true).unwrap();
    assert_eq!(n.links[&a].addrs, vec![([192, 168, 5, 1], 16)], "re-adding changes the prefix");
    assert_eq!(n.address(0, a, [1, 2, 3, 4], 24, false), Err(-99));
    n.address(0, a, [192, 168, 5, 1], 0, false).unwrap();
    assert!(n.links[&a].addrs.is_empty());
    assert_eq!(n.address(0, a, [0; 4], 8, true), Err(-22));
    assert_eq!(n.address(0, a, [1, 1, 1, 1], 33, true), Err(-22));
}

#[test]
fn routes_via_gateways() {
    let mut n = Net::new();
    let (a, b) = n.add_pair(KIND_EPAIR, 5, "", 0, "").unwrap();
    n.address(5, a, [10, 1, 0, 2], 24, true).unwrap();
    n.address(0, b, [10, 1, 0, 1], 24, true).unwrap();
    n.set_up(5, a, true).unwrap();
    n.set_up(0, b, true).unwrap();
    assert_eq!(n.out_link(5, [8, 8, 8, 8]), None);
    assert_eq!(n.route(5, [0; 4], 0, [10, 9, 9, 9], 0, true), Err(-101), "gateway unreachable");
    n.route(5, [0; 4], 0, [10, 1, 0, 1], 0, true).unwrap();
    assert_eq!(n.out_link(5, [8, 8, 8, 8]), Some((a, 0)));
    assert_eq!(n.source_for(5, [8, 8, 8, 8]), Some([10, 1, 0, 2]));
    assert_eq!(n.route(5, [0; 4], 0, [10, 1, 0, 1], 0, true), Err(-17));
    // a more specific route wins
    let (c, d) = n.add_pair(KIND_EPAIR, 5, "", 6, "").unwrap();
    n.address(5, c, [172, 16, 0, 1], 30, true).unwrap();
    n.address(6, d, [172, 16, 0, 2], 30, true).unwrap();
    n.set_up(5, c, true).unwrap();
    n.set_up(6, d, true).unwrap();
    n.route(5, [8, 8, 0, 0], 16, [172, 16, 0, 2], 0, true).unwrap();
    assert_eq!(n.out_link(5, [8, 8, 8, 8]), Some((c, 6)));
    assert_eq!(n.out_link(5, [9, 9, 9, 9]), Some((a, 0)));
    n.route(5, [8, 8, 0, 0], 16, [0; 4], 0, false).unwrap();
    assert_eq!(n.route(5, [8, 8, 0, 0], 16, [0; 4], 0, false), Err(-3));
    assert_eq!(n.route(5, [1, 0, 0, 0], 8, [0; 4], 999, true), Err(-19), "unknown link");
}

#[test]
fn moving_renaming_deleting() {
    let mut n = Net::new();
    let (a, b) = n.add_pair(KIND_EPAIR, 0, "", 0, "").unwrap();
    n.address(0, a, [10, 2, 0, 1], 24, true).unwrap();
    n.set_up(0, a, true).unwrap();
    n.move_to(0, a, 11).unwrap();
    let l = &n.links[&a];
    assert_eq!(l.ns, 11);
    assert!(!l.up && l.addrs.is_empty(), "a moved link starts over");
    assert_eq!(n.move_to(12, b, 13), Err(-19), "only from its own namespace");
    n.move_to(0, a, 0).unwrap();
    assert_eq!(n.links[&a].ns, 0, "the first namespace takes any link back");
    n.rename(0, a, "uplink").unwrap();
    assert_eq!(n.links[&a].name, "uplink");
    assert_eq!(n.rename(0, b, "uplink"), Err(-17));
    n.set_mtu(0, a, 9000).unwrap();
    assert_eq!(n.set_mtu(0, a, 10), Err(-22));
    n.delete(0, b).unwrap();
    assert!(n.links.is_empty(), "the pair goes as a whole");
    assert_eq!(n.delete(0, a), Err(-19));
}

#[test]
fn namespace_gone() {
    let mut n = Net::new();
    // (w26-k: an epair end comes back, as on FreeBSD; a veth pair goes, as on Linux)
    let (a, b) = n.add_pair(KIND_EPAIR, 0, "host", 4, "inside").unwrap();
    let (v0, v1) = n.add_pair(KIND_VETH, 0, "vhost", 4, "vinside").unwrap();
    let (c, d) = n.add_pair(KIND_EPAIR, 4, "", 4, "").unwrap();
    n.address(4, b, [10, 3, 0, 2], 24, true).unwrap();
    n.route(4, [0; 4], 0, [10, 3, 0, 1], b, true).unwrap();
    n.ns_gone(4);
    assert!(!n.links.contains_key(&c) && !n.links.contains_key(&d), "both ends inside: deleted");
    assert_eq!(n.links[&b].ns, 0, "its end of a pair to outside comes back");
    assert!(n.links[&b].addrs.is_empty());
    assert!(n.routes.get(&4).is_none());
    assert!(n.links.contains_key(&a));
    assert!(!n.links.contains_key(&v0) && !n.links.contains_key(&v1), "a veth pair with an end inside: deleted");
    n.ns_gone(0);
    assert_eq!(n.links.len(), 2, "namespace 0 never goes");
}

#[test]
fn masks() {
    assert_eq!(mask(0), 0);
    assert_eq!(mask(24), 0xFFFF_FF00);
    assert_eq!(mask(32), u32::MAX);
    assert!(in_net([10, 0, 0, 7], [10, 0, 0, 1], 24));
    assert!(!in_net([10, 0, 1, 7], [10, 0, 0, 1], 24));
    assert!(in_net([1, 2, 3, 4], [0; 4], 0));
}
