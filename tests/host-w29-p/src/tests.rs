// SPDX-License-Identifier: GPL-3.0-only
use crate::appns::{arg_bytes, parse_arg, Origs, Redirs, MAX_ORIG, MAX_REDIR};
use crate::egress::{Egress, F_ALLOW_LAN, F_KILLSWITCH, MODE_TOR, MODE_VPN, RESOLVE_MARK, TOR_MARK};

const APP_MARK: u32 = 0x4859_4150; // tools/vpn/hydra-vpn-tunnels
const TOR_IP: [u8; 4] = [10, 201, 3, 1];

#[test]
fn redirection_is_per_namespace_and_never_the_first() {
    let mut r = Redirs::new();
    assert_eq!(r.set(0, TOR_IP, 9040), Err(-22), "the first namespace has Tor mode's own");
    assert_eq!(r.set(5, [127, 0, 0, 1], 9040), Err(-22));
    assert_eq!(r.set(5, [0, 0, 0, 0], 9040), Err(-22));
    assert_eq!(r.set(5, [224, 0, 0, 1], 9040), Err(-22));
    r.set(5, TOR_IP, 9040).unwrap();
    // every TCP connection of namespace 5 to an outside address goes to its Tor
    assert_eq!(r.target(5, [93, 184, 216, 34], false, false), Some((TOR_IP, 9040)));
    assert_eq!(r.target(5, [192, 168, 1, 1], false, false), Some((TOR_IP, 9040)), "the LAN too: the tunnel has no LAN");
    assert_eq!(r.target(5, [100, 64, 0, 7], false, false), Some((TOR_IP, 9040)), ".onion automap addresses");
    // not: loopback, 0/8, IPv6, its own addresses, Tor's address itself (SocksPort)
    assert_eq!(r.target(5, [127, 0, 0, 1], false, false), None);
    assert_eq!(r.target(5, [0, 0, 0, 0], false, false), None);
    assert_eq!(r.target(5, [32, 1, 13, 184], true, false), None);
    assert_eq!(r.target(5, [10, 201, 3, 2], false, true), None);
    assert_eq!(r.target(5, TOR_IP, false, false), None);
    // other namespaces are not affected
    assert_eq!(r.target(6, [93, 184, 216, 34], false, false), None);
    assert_eq!(r.target(0, [93, 184, 216, 34], false, false), None);
    // two tunnels at once
    r.set(6, [10, 201, 4, 1], 9040).unwrap();
    assert_eq!(r.target(6, [1, 1, 1, 1], false, false), Some(([10, 201, 4, 1], 9040)));
    assert_eq!(r.target(5, [1, 1, 1, 1], false, false), Some((TOR_IP, 9040)));
    // port 0 clears; a namespace that goes forgets it
    r.set(6, [0; 4], 0).unwrap();
    assert_eq!(r.target(6, [1, 1, 1, 1], false, false), None);
    r.gone(5);
    assert_eq!(r.get(5), None);
}

#[test]
fn redirection_table_is_bounded() {
    let mut r = Redirs::new();
    for ns in 1..=MAX_REDIR as u32 {
        r.set(ns, TOR_IP, 9040).unwrap();
    }
    assert_eq!(r.set(9999, TOR_IP, 9040), Err(-28));
    r.set(1, [10, 201, 9, 1], 9041).unwrap(); // (replacing one is fine)
    assert_eq!(r.len(), MAX_REDIR);
}

#[test]
fn original_destinations_by_client_address_and_port() {
    let mut o = Origs::new();
    // the first namespace's Tor mode and a tunnel's client use the same local port
    o.note(([127, 0, 0, 1], 40000), ([93, 184, 216, 34], 443), ([127, 0, 0, 1], 9040));
    o.note(([10, 201, 3, 2], 40000), ([1, 1, 1, 1], 80), (TOR_IP, 9040));
    assert_eq!(o.orig(([127, 0, 0, 1], 40000)), Some(([93, 184, 216, 34], 443)));
    assert_eq!(o.orig(([10, 201, 3, 2], 40000)), Some(([1, 1, 1, 1], 80)));
    assert_eq!(o.orig(([10, 201, 3, 2], 40001)), None);
    // the client's getpeername: the original only when connected to where it was sent
    assert_eq!(o.peer(([10, 201, 3, 2], 40000), (TOR_IP, 9040)), Some(([1, 1, 1, 1], 80)));
    assert_eq!(o.peer(([10, 201, 3, 2], 40000), (TOR_IP, 9050)), None);
    for p in 0..(MAX_ORIG as u16 + 10) {
        o.note(([10, 201, 3, 2], 1000 + p), ([1, 2, 3, 4], 80), (TOR_IP, 9040));
    }
    assert_eq!(o.len(), MAX_ORIG, "old entries go");
}

#[test]
fn ioctl_argument() {
    let b = arg_bytes(TOR_IP, 9040);
    assert_eq!(parse_arg(&b), Ok((TOR_IP, 9040)));
    assert_eq!(parse_arg(&b[..6]), Err(-22));
    let mut bad = b;
    bad[7] = 1;
    assert_eq!(parse_arg(&bad), Err(-22));
}

fn pol(mode: u32, marks: &[u32]) -> Egress {
    Egress { mode, flags: F_KILLSWITCH | F_ALLOW_LAN, marks: marks.to_vec(), trans_port: 9040, dns_port: 53, ..Default::default() }
}

#[test]
fn kill_switch_lets_the_per_app_tunnels_packets_out() {
    // blocked (no tunnel for all programs): the per-app tunnels' own packets go, nothing else
    let e = Egress::parse(&pol(MODE_VPN, &[RESOLVE_MARK, APP_MARK, TOR_MARK]).bytes()).unwrap();
    assert!(e.card_ok(APP_MARK, [198, 51, 100, 7], 17, 51820), "a per-app WireGuard's UDP");
    assert!(e.card_ok(TOR_MARK, [198, 51, 100, 8], 6, 9001), "a per-app Tor's relay connection");
    assert!(!e.card_ok(0, [198, 51, 100, 7], 17, 51820), "an unbound program is blocked");
    assert!(!e.card_ok(0, [10, 0, 2, 3], 17, 53), "and not the LAN's DNS");
    // Tor for all programs, a per-app WireGuard next to it (UDP: Tor cannot carry it)
    let t = Egress::parse(&pol(MODE_TOR, &[RESOLVE_MARK, APP_MARK, TOR_MARK]).bytes()).unwrap();
    assert!(t.card_ok(APP_MARK, [198, 51, 100, 7], 17, 51820));
    assert!(!t.card_ok(0, [8, 8, 8, 8], 17, 53));
    // four marks at most: resolver, wg-quick's, the per-app tunnels', Tor's
    let w = Egress::parse(&pol(MODE_VPN, &[RESOLVE_MARK, 0xca6c, APP_MARK, TOR_MARK]).bytes()).unwrap();
    assert_eq!(w.marks.len(), 4);
    assert!(w.card_ok(APP_MARK, [1, 2, 3, 4], 17, 1194));
}
