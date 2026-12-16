use crate::protocol::*;
use crate::ifseq::changes_interfaces;

/// The loop of 17-D's idle desktop: lx-net's notice round reads the lists; a read moving
/// the count rings lx-net again.
#[test]
fn list_reads_do_not_count() {
    assert!(!changes_interfaces(MSG_NETS_IFLIST));
    assert!(!changes_interfaces(MSG_NETS_ROUTES));
}

/// Every request that may change links, addresses, routes or namespaces still counts, so
/// `ip monitor` and NetworkManager still hear of it.
#[test]
fn changes_count() {
    for l in [MSG_NETS_LINK_ADD, MSG_NETS_LINK_SET, MSG_NETS_LINK_DEL, MSG_NETS_ADDR, MSG_NETS_ROUTE, MSG_NETS_NS_GONE] {
        assert!(changes_interfaces(l), "{:#x}", l);
    }
}

/// The range is what net-server's dispatch sends to `vnet_request`; nothing outside it.
#[test]
fn only_vnet_labels() {
    assert_eq!(MSG_NETS_NS_GONE - MSG_NETS_IFLIST, 7, "a new vnet label: decide whether it is a change");
    assert!(!changes_interfaces(MSG_NETS_IFLIST - 1));
    assert!(!changes_interfaces(MSG_NETS_NS_GONE + 1));
    assert!(!changes_interfaces(0));
}

/// A model of the doorbell loop: lx-net answers each iface ring with a notice round of
/// one IFLIST per look (links, addresses, routes) and a ROUTES read; net-server rings
/// again when the count moved. With reads not counting, one change gives one round.
#[test]
fn one_change_one_round() {
    let mut seq = 0u64;
    let mut rung = 0u64;
    let serve = |label: u32, seq: &mut u64| {
        if changes_interfaces(label) {
            *seq += 1;
        }
    };
    serve(MSG_NETS_ADDR, &mut seq); // a change (DHCP, `ip addr add`)
    let mut rounds = 0;
    while seq != rung && rounds < 100 {
        rung = seq;
        rounds += 1;
        for l in [MSG_NETS_IFLIST, MSG_NETS_IFLIST, MSG_NETS_IFLIST, MSG_NETS_ROUTES] {
            serve(l, &mut seq);
        }
    }
    assert_eq!(rounds, 1);
}
