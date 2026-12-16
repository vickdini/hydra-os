use crate::protocol::*;
use core::sync::atomic::{AtomicU64, Ordering::Relaxed};

use crate::ifseq::{carrier_moved, carriers_moved, changes_interfaces, moved, served};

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

/// `served` moves the count for changes only.
#[test]
fn served_counts_changes_only() {
    let seq = AtomicU64::new(0);
    served(MSG_NETS_IFLIST, &seq);
    served(MSG_NETS_ROUTES, &seq);
    assert_eq!(seq.load(Relaxed), 0);
    served(MSG_NETS_LINK_SET, &seq);
    served(MSG_NETS_ADDR, &seq);
    assert_eq!(seq.load(Relaxed), 2);
}

/// `moved`: a carrier going down and up again is two changes; the same value is none.
#[test]
fn moved_reports_each_change() {
    let mut link = true;
    assert!(!moved(&mut link, true));
    assert!(moved(&mut link, false));
    assert!(!moved(&mut link, false));
    assert!(moved(&mut link, true));
    assert!(link);
}

/// The doorbell loop with net-server's real pieces (`served` for each request, `moved` for
/// publish's ring decision); only lx-net's notice round is modelled: the lists it reads
/// (`netlink::look`: three IFLIST, one ROUTES). One change gives one round, then quiet.
#[test]
fn one_change_one_round() {
    let seq = AtomicU64::new(0);
    let mut rung = 0u64;
    served(MSG_NETS_ADDR, &seq); // a change (DHCP, `ip addr add`)
    let mut rounds = 0;
    while moved(&mut rung, seq.load(Relaxed)) && rounds < 100 {
        rounds += 1;
        for l in [MSG_NETS_IFLIST, MSG_NETS_IFLIST, MSG_NETS_IFLIST, MSG_NETS_ROUTES] {
            served(l, &seq);
        }
    }
    assert_eq!(rounds, 1);
}

/// A carrier answer changes the carrier seen; no answer (the driver did not reply) keeps it:
/// one lost poll is no down/up flap.
#[test]
fn carrier_no_answer_keeps_old() {
    let mut link = true;
    assert!(!carrier_moved(&mut link, None));
    assert!(link);
    assert!(!carrier_moved(&mut link, Some(true)));
    assert!(carrier_moved(&mut link, Some(false)));
    assert!(!carrier_moved(&mut link, None));
    assert!(!link);
    assert!(carrier_moved(&mut link, Some(true)));
}

/// Per card: slots without an answer (eth0's, tracked apart; a lost poll) keep their value;
/// any answered change is reported once.
#[test]
fn carriers_per_card() {
    let mut seen = [false, true, false];
    assert!(!carriers_moved(&mut seen, [None, None, None]));
    assert!(!carriers_moved(&mut seen, [None, Some(true), Some(false)]));
    assert!(carriers_moved(&mut seen, [None, None, Some(true)]));
    assert_eq!(seen, [false, true, true]);
    assert!(!carriers_moved(&mut seen, [Some(false), Some(true), Some(true)]));
    assert!(carriers_moved(&mut seen, [None, Some(false), None]));
    assert_eq!(seen, [false, false, true]);
}
