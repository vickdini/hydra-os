//! Group 25-W: PMKSA caching, roaming, regulatory rules, LPS, Bluetooth coexistence and the
//! `MSG_WIFI_INFO` additions, at the chip seam (the register model of host-w20-w, the
//! scripted WPA3 access points of `link_tests.rs`).
#![allow(clippy::all, dead_code, unused_imports)]

use crate::link_tests::*;
use crate::model::{Model, Op};
use crate::*;

const AP2: [u8; 6] = [0x02, 0x11, 0x22, 0x33, 0x44, 0x66];

// ---------------------------------------------------------------------------------------
// helpers
// ---------------------------------------------------------------------------------------

fn wpa3_ap() -> Ap3 {
    Ap3::new(PASS, &[ieee80211::AKM_SAE], 0xc0, false)
}

/// The access point forgets the station's link (a new association follows): its frames go
/// in the clear again until the next handshake.
fn ap_forget(ap: &mut Ap3) {
    ap.protect = false;
    ap.tk_in_use = None;
    ap.ptk = None;
    ap.pn = 0;
    ap.assoc_rsn = None;
}

/// A link (knobs set by `cfg`) joined to `ap` with SAE, the handshake done, at about `t`.
fn up_with(ap: &mut Ap3, t: u64, cfg: impl FnOnce(&mut link::Link)) -> (chip::Chip<Model>, link::Link) {
    eapol::set_policy(eapol::Policy::FULL);
    let mut c = bring_up();
    let mut l = link::Link::new(ME, 512);
    l.rng = test_rng;
    assert!(l.set_secret(SSID, PASS));
    cfg(&mut l);
    let at = c.hw.bus.trace.len();
    l.connect(&mut c, &ap.entry(), t).expect("connect");
    assert!(sae_exchange(&mut c, &mut l, ap, at, t + 10), "{:?}", l.log);
    l.on_frame(&mut c, &assoc_resp_from(&ap.bssid, 0x10, 0), Some(ap.signal), t + 20);
    assert!(l.connected(), "{:?}", l.log);
    assert!(handshake3(&mut c, &mut l, ap, true, t + 100), "{:?}", l.log);
    assert!(l.authorized(), "{:?}", l.log);
    (c, l)
}

fn up(ap: &mut Ap3) -> (chip::Chip<Model>, link::Link) {
    up_with(ap, 1000, |_| {})
}

/// The first management frame sent since `at`.
fn first_mgmt(c: &chip::Chip<Model>, at: usize) -> Vec<u8> {
    mgmt_sent(c, at).into_iter().next().expect("a management frame")
}

fn is_open_auth(f: &[u8]) -> bool {
    f[0] == 0xb0 && f[24..30] == [0, 0, 1, 0, 0, 0]
}

fn is_sae_commit(f: &[u8]) -> bool {
    f[0] == 0xb0 && f[24..28] == [3, 0, 1, 0]
}

/// Mailbox commands (`msg`, `msg_ext`) written since `at`.
fn mailboxes(c: &chip::Chip<Model>, at: usize) -> Vec<(u32, u32)> {
    let mut out = Vec::new();
    let mut ext = 0u32;
    for o in &c.hw.bus.trace[at..] {
        if let Op::W(a, 4, v) = o {
            let a = *a as u32;
            if (regs::REG_HMEBOX0_EX..regs::REG_HMEBOX0_EX + 16).contains(&a) {
                ext = *v;
            } else if (regs::REG_HMEBOX0..regs::REG_HMEBOX0 + 16).contains(&a) {
                out.push((*v, ext));
            }
        }
    }
    out
}

fn writes_to(c: &chip::Chip<Model>, at: usize, reg: u32) -> Vec<u32> {
    c.hw.bus.trace[at..].iter().filter_map(|o| if let Op::W(a, _, v) = o { (*a as u32 == reg).then_some(*v) } else { None }).collect()
}

/// A cached join of `ap` up to the association request (open-system authentication
/// answered): the request's frame.
fn cached_join_to_assoc(c: &mut chip::Chip<Model>, l: &mut link::Link, ap: &mut Ap3, t: u64) -> Vec<u8> {
    ap_forget(ap);
    let at = c.hw.bus.trace.len();
    l.connect(c, &ap.entry(), t).expect("connect");
    let f = first_mgmt(c, at);
    assert!(is_open_auth(&f), "open-system authentication first, SAE skipped: {:02x?} {:?}", &f[..30], l.log);
    let at = c.hw.bus.trace.len();
    l.on_frame(c, &mgmt_from(&ap.bssid, 0xb0, &[0, 0, 2, 0, 0, 0]), Some(-40), t + 5);
    let req = mgmt_sent(c, at).into_iter().find(|f| f[0] == 0x00 || f[0] == 0x20).expect("association request");
    ap.on_assoc_req(&req);
    req
}

fn pmkid_kde(id: &[u8; 16]) -> Vec<u8> {
    let mut v = vec![0xdd, 20, 0x00, 0x0f, 0xac, 4];
    v.extend_from_slice(id);
    v
}

// ---------------------------------------------------------------------------------------
// PMKSA caching
// ---------------------------------------------------------------------------------------

#[test]
fn pmksa_cache_unit_rules() {
    let mut k = pmksa::Cache::default();
    let t1 = pmksa::tag(&[1; 32]);
    let t2 = pmksa::tag(&[2; 32]);
    assert_ne!(t1, t2);
    assert_ne!(&t1[..], &sha256::digest(&[1u8; 32])[..16], "the tag is not the key's plain digest");
    for i in 0..(pmksa::MAX as u8 + 1) {
        k.add([2, 0, 0, 0, 0, i], b"net", t1, &[i; 32], &[i; 16], 1000 + i as u64);
    }
    assert_eq!(k.len(), pmksa::MAX, "bounded");
    assert!(!k.has(&[2, 0, 0, 0, 0, 0], b"net", &t1, 2000), "the oldest went");
    assert!(k.has(&[2, 0, 0, 0, 0, 1], b"net", &t1, 2000));
    // another password misses and drops that access point's entry
    assert!(k.get(&[2, 0, 0, 0, 0, 1], b"net", &t2, 2000).is_none());
    assert!(!k.has(&[2, 0, 0, 0, 0, 1], b"net", &t1, 2000));
    // another SSID misses
    assert!(k.get(&[2, 0, 0, 0, 0, 2], b"other", &t1, 2000).is_none());
    // the lifetime: 12 h from the exchange
    assert!(k.get(&[2, 0, 0, 0, 0, 2], b"net", &t1, 1002 + pmksa::LIFETIME_MS - 1).is_some());
    assert!(k.get(&[2, 0, 0, 0, 0, 2], b"net", &t1, 1002 + pmksa::LIFETIME_MS).is_none());
    k.forget_other(b"net", &t2);
    assert_eq!(k.len(), 0, "the new password's entries only");
}

#[test]
fn pmksa_cached_join_skips_sae() {
    let mut ap = wpa3_ap();
    let (mut c, mut l) = up(&mut ap);
    assert_eq!(l.pmksa.len(), 1, "a finished SAE join is cached");
    let pmkid = ap.pmkid.unwrap();
    let gen0 = l.generation;
    l.disconnect(&mut c, "test");
    let at = c.hw.bus.trace.len();
    let req = cached_join_to_assoc(&mut c, &mut l, &mut ap, 5000);
    assert!(l.log.iter().any(|x| x.contains("PMKSA cached for this access point")), "{:?}", l.log);
    assert!(!mgmt_sent(&c, at).iter().any(|f| is_sae_commit(f)), "no SAE commit");
    // the association request's RSN element: AKM 8, one PMKID, the cached one
    assert_eq!(req[0], 0x00);
    let rsn = ap.assoc_rsn.clone().unwrap();
    assert_eq!(&rsn[2 + 14..2 + 18], &[0x00, 0x0f, 0xac, 8]);
    assert_eq!(&rsn[22..24], &[1, 0]);
    assert_eq!(&rsn[24..40], &pmkid);
    l.on_frame(&mut c, &assoc_resp(), Some(-40), 5020);
    // message 1 names our PMKID (as hostapd's does): the handshake with the cached PMK
    ap.msg1_data = pmkid_kde(&pmkid);
    assert!(handshake3(&mut c, &mut l, &mut ap, true, 5100), "{:?}", l.log);
    assert!(l.authorized() && l.pmf_active());
    assert_eq!(l.pmksa_hits, 1);
    assert!(l.pmksa_used);
    assert_eq!(l.generation, gen0.wrapping_add(1), "a new association (not a roam): a new generation");
    assert!(l.log.iter().any(|x| x.contains("took our cached PMKID")), "{:?}", l.log);
    let mut s = String::new();
    l.status(&mut s, 6000);
    assert!(s.contains("pmksa: this link uses a cached PMKSA (SAE skipped); 1 cached, 1 joins without SAE, 0 not taken"), "{}", s);
    // no key material in the log or the status
    let hx: String = ap.pmk.iter().map(|x| format!("{:02x}", x)).collect();
    let id: String = pmkid.iter().map(|x| format!("{:02x}", x)).collect();
    for line in l.log.iter().chain(std::iter::once(&s)) {
        assert!(!line.contains(&hx[..16]) && !line.contains(&id[..16]), "{}", line);
    }
}

#[test]
fn pmksa_status_53_falls_back_to_full_sae() {
    let mut ap = wpa3_ap();
    let (mut c, mut l) = up(&mut ap);
    l.disconnect(&mut c, "test");
    // (review 1: the entry already failed once: this failure drops it)
    assert!(!l.pmksa.strike(&AP, SSID));
    cached_join_to_assoc(&mut c, &mut l, &mut ap, 5000);
    // the access point lost our PMKSA: status 53 (invalid PMKID)
    l.on_frame(&mut c, &assoc_resp_from(&AP, 0x10, 53), Some(-40), 5020);
    assert!(!l.connected() && !l.joining());
    assert_eq!(l.pmksa.len(), 0, "the entry went");
    assert_eq!(l.pmksa_misses, 1);
    assert_eq!(l.rejoin_ms, Some(link::PMKSA_REJOIN_MS), "SAE soon");
    assert_eq!((l.wrong_tries, l.blind_failures, l.pw_doubt, l.need_key), (0, 0, false, false), "nothing against the password");
    assert!(l.psk.is_some(), "the password is kept");
    assert!(l.log.iter().any(|x| x.contains("status 53, invalid PMKID") && x.contains("full SAE next")), "{:?}", l.log);
    // the next join runs SAE and works
    ap_forget(&mut ap);
    let at = c.hw.bus.trace.len();
    l.connect(&mut c, &ap.entry(), 6000).expect("connect");
    assert!(is_sae_commit(&first_mgmt(&c, at)));
    assert!(sae_exchange(&mut c, &mut l, &mut ap, at, 6010), "{:?}", l.log);
    l.on_frame(&mut c, &assoc_resp(), Some(-40), 6020);
    assert!(handshake3(&mut c, &mut l, &mut ap, true, 6100), "{:?}", l.log);
    assert!(l.authorized());
    assert_eq!(l.pmksa.len(), 1, "cached again");
}

#[test]
fn pmksa_refused_open_auth_falls_back() {
    let mut ap = wpa3_ap();
    let (mut c, mut l) = up(&mut ap);
    l.disconnect(&mut c, "test");
    // (review 1: the entry already failed once: this failure drops it)
    assert!(!l.pmksa.strike(&AP, SSID));
    ap_forget(&mut ap);
    let at = c.hw.bus.trace.len();
    l.connect(&mut c, &ap.entry(), 5000).expect("connect");
    assert!(is_open_auth(&first_mgmt(&c, at)));
    // an access point that wants SAE: open system refused (status 13)
    l.on_frame(&mut c, &mgmt(0xb0, &[0, 0, 2, 0, 13, 0]), Some(-40), 5005);
    assert_eq!(l.pmksa.len(), 0);
    assert_eq!(l.rejoin_ms, Some(link::PMKSA_REJOIN_MS));
    assert_eq!(l.wrong_tries, 0);
}

#[test]
fn pmksa_msg1_with_another_pmkid_falls_back() {
    let mut ap = wpa3_ap();
    let (mut c, mut l) = up(&mut ap);
    l.disconnect(&mut c, "test");
    // (review 1: the entry already failed once: this failure drops it)
    assert!(!l.pmksa.strike(&AP, SSID));
    cached_join_to_assoc(&mut c, &mut l, &mut ap, 5000);
    l.on_frame(&mut c, &assoc_resp(), Some(-40), 5020);
    assert!(l.connected());
    ap.msg1_data = pmkid_kde(&[0x77; 16]);
    let at = c.hw.bus.trace.len();
    let m1 = ap.msg1();
    l.on_frame_rx(&mut c, &m1, None, false, 5100);
    assert!(!l.connected());
    let out = mgmt_sent(&c, at);
    assert!(out.iter().any(|f| f[0] == 0xc0), "deauthenticated");
    assert!(sta_eapol3(&c, &ap, at).is_empty(), "no message 2 for an unknown PMK");
    assert_eq!(l.pmksa.len(), 0);
    assert_eq!(l.rejoin_ms, Some(link::PMKSA_REJOIN_MS));
    assert!(l.log.iter().any(|x| x.contains("names another PMKID")), "{:?}", l.log);
    assert_eq!((l.wrong_tries, l.pw_doubt), (0, false));
}

#[test]
fn pmksa_handshake_timeout_after_cached_join_falls_back() {
    let mut ap = wpa3_ap();
    let (mut c, mut l) = up(&mut ap);
    l.disconnect(&mut c, "test");
    // (review 1: the entry already failed once: this failure drops it)
    assert!(!l.pmksa.strike(&AP, SSID));
    cached_join_to_assoc(&mut c, &mut l, &mut ap, 5000);
    l.on_frame(&mut c, &assoc_resp(), Some(-40), 5020);
    // the access point never starts the handshake
    let mut t = 5100;
    while l.connected() && t < 120_000 {
        t += 500;
        // (its beacons keep the link)
        l.on_frame(&mut c, &ap.beacon(), Some(-40), t);
        l.tick(&mut c, t);
    }
    assert!(!l.connected(), "{:?}", l.log);
    assert_eq!(l.pmksa.len(), 0, "{:?}", l.log);
    assert_eq!(l.rejoin_ms, Some(link::PMKSA_REJOIN_MS));
}

#[test]
fn pmksa_forgotten_on_password_change_and_disconnect() {
    let mut ap = wpa3_ap();
    let (_c, mut l) = up(&mut ap);
    assert_eq!(l.pmksa.len(), 1);
    // the same password again keeps it
    assert!(l.set_secret(SSID, PASS));
    assert_eq!(l.pmksa.len(), 1);
    assert!(l.set_secret(SSID, b"another-passphrase"));
    assert_eq!(l.pmksa.len(), 0, "a new password: the old PMKSAs go");
    let mut ap = wpa3_ap();
    let (_c, mut l) = up(&mut ap);
    l.clear_psk();
    assert_eq!(l.pmksa.len(), 0, "wifi disconnect forgets them");
}

#[test]
fn pmksa_expires_after_12_hours() {
    let mut ap = wpa3_ap();
    let (mut c, mut l) = up(&mut ap);
    l.disconnect(&mut c, "test");
    ap_forget(&mut ap);
    let late = 1000 + pmksa::LIFETIME_MS + 1000;
    let at = c.hw.bus.trace.len();
    l.connect(&mut c, &ap.entry(), late).expect("connect");
    assert!(is_sae_commit(&first_mgmt(&c, at)), "expired: SAE again");
}

#[test]
fn pmksa_knob_off() {
    let mut ap = wpa3_ap();
    let (mut c, mut l) = up_with(&mut ap, 1000, |l| l.no_pmksa = true);
    assert_eq!(l.pmksa.len(), 0);
    l.disconnect(&mut c, "test");
    ap_forget(&mut ap);
    let at = c.hw.bus.trace.len();
    l.connect(&mut c, &ap.entry(), 5000).expect("connect");
    assert!(is_sae_commit(&first_mgmt(&c, at)));
}

#[test]
fn pmksa_not_for_wpa2() {
    // (WPA2-PSK has nothing to cache: its PMK is the passphrase's)
    let mut ap = Ap3::new(PASS, &[ieee80211::AKM_PSK], 0, false);
    ap.sae_akm = false;
    ap.pmk = link::secret_pmk(PASS, SSID).unwrap();
    eapol::set_policy(eapol::Policy::FULL);
    let mut c = bring_up();
    let mut l = link::Link::new(ME, 512);
    l.rng = test_rng;
    assert!(l.set_secret(SSID, PASS));
    let at = c.hw.bus.trace.len();
    l.connect(&mut c, &ap.entry(), 1000).unwrap();
    assert!(is_open_auth(&first_mgmt(&c, at)));
    l.on_frame(&mut c, &auth_resp(), Some(-40), 1005);
    let req = mgmt_sent(&c, at).into_iter().find(|f| f[0] == 0).unwrap();
    ap.on_assoc_req(&req);
    l.on_frame(&mut c, &assoc_resp(), Some(-40), 1010);
    assert!(handshake3(&mut c, &mut l, &mut ap, false, 1100), "{:?}", l.log);
    assert_eq!(l.pmksa.len(), 0);
}

// ---------------------------------------------------------------------------------------
// roaming
// ---------------------------------------------------------------------------------------

#[test]
fn roam_rules() {
    assert!(roam::better(-80, -72));
    assert!(!roam::better(-80, -73), "within the hysteresis");
    let mut r = roam::Roam::default();
    r.joined(1000);
    assert!(!r.due(Some(-80), 1000 + roam::MIN_AGE_MS - 1), "the link is too young");
    assert!(r.due(Some(-80), 1000 + roam::MIN_AGE_MS));
    assert!(!r.due(Some(-60), 1_000_000), "a good signal: no scan");
    assert!(!r.due(None, 1_000_000));
    r.started(20_000);
    assert_eq!(r.next_scan, 80_000);
    r.nothing(Some(-75), 30_000);
    assert_eq!(r.interval, 120_000, "backing off");
    for _ in 0..5 {
        r.nothing(None, 30_000);
    }
    assert_eq!(r.interval, roam::SCAN_MAX_MS);
    assert!(!r.due(Some(-50), 1_000_000));
    assert_eq!(r.interval, roam::SCAN_EVERY_MS, "a good signal starts the back-off over");
    // the world domain's channels without the home one
    let ch = roam::channels(6);
    assert!(!ch.contains(&6) && ch.contains(&1) && ch.contains(&11) && ch.contains(&36) && ch.contains(&149));
    assert!(!ch.contains(&12) && !ch.contains(&52) && !ch.contains(&14));
}

/// The background scan run to its end: `other` (BSSID, channel, signal) is heard while the
/// radio listens on its channel; our access point's beacons (signal `ours`) while at home.
/// Returns the time it ended and whether the radio was off the channel with TX closed.
fn run_bg(c: &mut chip::Chip<Model>, l: &mut link::Link, home: &Ap3, ours: i8, other: Option<&Ap3>, mut t: u64) -> u64 {
    let mut tx_closed_off = true;
    let mut saw_other_channel = false;
    for _ in 0..2000 {
        t += 40;
        l.tick(c, t);
        if l.bg.is_none() {
            break;
        }
        let ch = c.channel;
        if ch == home.ch {
            l.on_frame(c, &home.beacon(), Some(ours), t);
        } else {
            tx_closed_off &= !c.tx_on;
            if let Some(o) = other {
                if ch == o.ch {
                    saw_other_channel = true;
                    l.on_frame_rx(c, &o.beacon(), Some(o.signal), false, t);
                }
            }
        }
    }
    assert!(l.bg.is_none(), "the background scan ends");
    assert!(tx_closed_off, "the TX queues stay closed off the channel");
    if other.is_some() {
        assert!(saw_other_channel);
    }
    t
}

#[test]
fn roam_to_a_clearly_better_access_point_and_back_with_pmksa() {
    let mut ap1 = wpa3_ap();
    let mut ap2 = wpa3_ap();
    ap2.bssid = AP2;
    ap2.ch = 11;
    ap2.signal = -55;
    let (mut c, mut l) = up(&mut ap1);
    learn_lease(&mut c, &mut l, &mut ap1, 1500); // (review 2: a roam keeps a known lease only)
    let gen0 = l.generation;
    // ap1 gets weak
    l.on_frame(&mut c, &ap1.beacon(), Some(-80), 2000);
    assert_eq!(l.sta.signal, Some(-80));
    // too young: nothing at 5 s
    l.on_frame(&mut c, &ap1.beacon(), Some(-80), 5000);
    l.tick(&mut c, 5000);
    assert!(l.bg.is_none());
    let at = c.hw.bus.trace.len();
    l.on_frame(&mut c, &ap1.beacon(), Some(-80), 12_000);
    l.tick(&mut c, 12_000);
    assert!(l.bg.is_some(), "{:?}", l.log);
    assert!(l.log.iter().any(|x| x.contains("roaming: signal -80 dBm is weak") && x.contains("background scan of 19 channels")), "{:?}", l.log);
    // a frame for the access point while away is held, then sent
    let before = l.n.tx;
    let mut t = 12_000;
    let mut held_ok = false;
    for _ in 0..3 {
        t += 40;
        l.tick(&mut c, t);
        if l.bg.as_ref().is_some_and(|b| b.off.is_some()) {
            assert!(l.send_eth(&mut c, &eth(AP, ME, 0x0800, &[0x45; 40]), t));
            assert_eq!(l.n.tx, before, "held, not sent off the channel");
            held_ok = true;
            break;
        }
    }
    assert!(held_ok);
    while l.bg.as_ref().is_some_and(|b| b.off.is_some()) {
        t += 40;
        l.tick(&mut c, t);
    }
    assert_eq!(l.n.tx, before + 1, "the held frame went out when back");
    let end = run_bg(&mut c, &mut l, &ap1, -80, Some(&ap2), t);
    // Null frames: Power Management on before leaving, off when back
    let nulls: Vec<u8> = mgmt_sent(&c, at).iter().filter(|f| f[0] == 0x48).map(|f| f[1]).collect();
    assert!(nulls.len() >= 38 && nulls[0] == 0x11 && nulls[1] == 0x01, "{:02x?}", nulls);
    // the background scan's receive configuration off the channel, ours at home
    let rcr = writes_to(&c, at, regs::REG_RCR);
    assert!(rcr.contains(&mac::RCR_SCAN) && rcr.contains(&(mac::RCR_DEFAULT | regs::BIT_CBSSID_BCN)));
    // the roam: deauthentication from ap1 (protected: PMF), SAE with ap2 (no PMKSA yet)
    assert!(l.log.iter().any(|x| x.contains("roaming: 02:11:22:33:44:55 (-80 dBm) to 02:11:22:33:44:66 (-55 dBm) on channel 11")), "{:?}", l.log);
    let out = mgmt_sent(&c, at);
    let deauth = out.iter().find(|f| f[0] == 0xc0).expect("deauthentication");
    assert_eq!(&deauth[4..10], &AP);
    assert_ne!(deauth[1] & 0x40, 0, "protected (PMF)");
    let commit = out.iter().rev().find(|f| is_sae_commit(f)).expect("SAE commit to ap2");
    assert_eq!(&commit[4..10], &AP2);
    assert_eq!(c.channel, 11);
    let at2 = c.hw.bus.trace.len() - 1;
    // the reassociation request names ap1
    let at_c = c.hw.bus.trace.iter().rposition(|o| matches!(o, Op::Bulk(_, d) if frame_of(d).first() == Some(&0xb0))).unwrap();
    assert!(sae_exchange(&mut c, &mut l, &mut ap2, at_c, end + 10), "{:?}", l.log);
    let req = mgmt_sent(&c, at2).into_iter().find(|f| f[0] == 0x20).expect("reassociation request");
    assert_eq!(&req[28..34], &AP, "the current access point");
    l.on_frame(&mut c, &assoc_resp_from(&AP2, 0x30, 0), Some(-55), end + 20);
    assert!(l.connected(), "{:?}", l.log);
    assert_eq!(l.generation, gen0, "a roam keeps the generation (no new DHCP lease)");
    assert!(handshake3(&mut c, &mut l, &mut ap2, true, end + 100), "{:?}", l.log);
    assert!(l.authorized());
    assert_eq!(l.roam.roams, 1);
    assert_eq!(l.sta.bssid(), Some(AP2));
    assert_eq!(l.pmksa.len(), 2);
    let mut s = String::new();
    l.status(&mut s, end + 200);
    assert!(s.contains("roam: below -70 dBm, 8 dB better needed; 1 background scans, 1 roams (last 0 s ago, 02:11:22:33:44:55 to 02:11:22:33:44:66)"), "{}", s);
    // back to ap1 later: its PMKSA is cached, no SAE
    let t0 = end + 200;
    l.on_frame(&mut c, &ap2.beacon(), Some(-85), t0);
    ap1.signal = -50;
    ap_forget(&mut ap1);
    let t1 = t0 + roam::MIN_AGE_MS + 1000;
    l.on_frame(&mut c, &ap2.beacon(), Some(-85), t1);
    l.tick(&mut c, t1);
    assert!(l.bg.is_some());
    let at3 = c.hw.bus.trace.len();
    run_bg(&mut c, &mut l, &ap2, -85, Some(&ap1), t1);
    let f = mgmt_sent(&c, at3).into_iter().filter(|f| f[0] == 0xb0).last().expect("authentication to ap1");
    assert_eq!(&f[4..10], &AP);
    assert!(is_open_auth(&f), "PMKSA reused for the roam");
}

#[test]
fn no_roam_within_the_hysteresis() {
    let mut ap1 = wpa3_ap();
    let mut ap2 = wpa3_ap();
    ap2.bssid = AP2;
    ap2.ch = 1;
    ap2.signal = -74;
    let (mut c, mut l) = up(&mut ap1);
    let gen0 = l.generation;
    l.on_frame(&mut c, &ap1.beacon(), Some(-80), 2000);
    l.on_frame(&mut c, &ap1.beacon(), Some(-80), 12_000);
    l.tick(&mut c, 12_000);
    assert!(l.bg.is_some());
    let at = c.hw.bus.trace.len();
    run_bg(&mut c, &mut l, &ap1, -80, Some(&ap2), 12_000);
    assert!(l.authorized() && l.sta.bssid() == Some(AP));
    assert_eq!(l.generation, gen0);
    assert_eq!(l.roam.roams, 0);
    assert!(c.tx_on && c.channel == 6, "back at home with the queues open");
    assert!(!mgmt_sent(&c, at).iter().any(|f| f[0] == 0xc0 || f[0] == 0xb0));
    assert!(l.log.iter().any(|x| x.contains("no clearly better access point (ours -80 dBm, the best other -74 dBm; at least 8 dB more needed); next background scan in 120 s")), "{:?}", l.log);
    assert_eq!(l.roam.interval, 120_000);
}

#[test]
fn no_roam_to_another_network_or_security() {
    let mut ap1 = wpa3_ap();
    // a stronger access point with WPA2 only (same SSID): not the same security
    let mut ap2 = Ap3::new(PASS, &[ieee80211::AKM_PSK], 0, false);
    ap2.bssid = AP2;
    ap2.ch = 1;
    ap2.signal = -40;
    let (mut c, mut l) = up(&mut ap1);
    l.on_frame(&mut c, &ap1.beacon(), Some(-80), 2000);
    l.on_frame(&mut c, &ap1.beacon(), Some(-80), 12_000);
    l.tick(&mut c, 12_000);
    run_bg(&mut c, &mut l, &ap1, -80, Some(&ap2), 12_000);
    assert_eq!(l.roam.roams, 0);
    assert_eq!(l.sta.bssid(), Some(AP));
}

#[test]
fn no_background_scan_with_a_good_signal_or_the_knob() {
    let mut ap1 = wpa3_ap();
    let (mut c, mut l) = up(&mut ap1);
    l.on_frame(&mut c, &ap1.beacon(), Some(-60), 12_000);
    l.tick(&mut c, 12_000);
    assert!(l.bg.is_none());
    let mut ap1 = wpa3_ap();
    let (mut c, mut l) = up_with(&mut ap1, 1000, |l| l.no_roam = true);
    l.on_frame(&mut c, &ap1.beacon(), Some(-85), 12_000);
    l.tick(&mut c, 12_000);
    l.on_frame(&mut c, &ap1.beacon(), Some(-85), 200_000);
    l.tick(&mut c, 200_000);
    assert!(l.bg.is_none());
    let mut s = String::new();
    l.status(&mut s, 200_000);
    assert!(s.contains("roam: off (no-roam)"), "{}", s);
}

#[test]
fn null_and_reassociation_frames() {
    let f = sta::null_frame(&ME, &AP, true);
    assert_eq!(f.len(), 24);
    assert_eq!(&f[..2], &[0x48, 0x11]);
    assert_eq!(&f[4..10], &AP);
    assert_eq!(&f[10..16], &ME);
    assert_eq!(sta::null_frame(&ME, &AP, false)[1], 0x01);
}

// ---------------------------------------------------------------------------------------
// regulatory
// ---------------------------------------------------------------------------------------

#[test]
fn regulatory_channel_sets() {
    regd::set(None).unwrap();
    // the world domain (step W2's rules, unchanged)
    assert!(scan::tx_allowed(11, false) && !scan::tx_allowed(12, true) && !scan::tx_allowed(36, false) && scan::tx_allowed(36, true) && !scan::tx_allowed(52, true));
    // Germany (ETSI): 1-13, 36-48, DFS 52-64 and 100-140 after a beacon, no 149-165
    regd::set(Some(*b"DE")).unwrap();
    assert_eq!(regd::country(), Some(*b"DE"));
    assert!(scan::tx_allowed(12, false) && scan::tx_allowed(13, false) && !scan::tx_allowed(14, true));
    assert!(scan::tx_allowed(36, false));
    assert!(!scan::tx_allowed(52, false) && scan::tx_allowed(52, true), "DFS: only after a beacon");
    assert!(scan::tx_allowed(140, true) && !scan::tx_allowed(144, true));
    assert!(!scan::tx_allowed(149, true));
    let t = regd::text();
    assert!(t.contains("country DE") && t.contains("ETSI") && t.contains("1-13, 36-64, 100-140"), "{}", t);
    // the USA (FCC): no 12-13, 149-165 yes, 100-144 DFS
    regd::set(Some(*b"us")).unwrap();
    assert!(!scan::tx_allowed(12, true) && !scan::tx_allowed(13, true));
    assert!(scan::tx_allowed(149, false) && scan::tx_allowed(165, false));
    assert!(scan::tx_allowed(144, true) && !scan::tx_allowed(144, false));
    // the background scan's channels follow
    let ch = roam::channels(1);
    assert!(ch.contains(&149) && ch.contains(&100) && !ch.contains(&12));
    // Japan: 1-13, no 14 (802.11b only)
    regd::set(Some(*b"JP")).unwrap();
    assert!(scan::tx_allowed(13, false) && !scan::tx_allowed(14, true));
    // unknown codes are refused, the country stays
    assert!(regd::set(Some(*b"XX")).is_err());
    assert_eq!(regd::country(), Some(*b"JP"));
    regd::set(Some(*b"00")).unwrap();
    assert_eq!(regd::country(), None);
    assert!(regd::text().starts_with("world domain"));
}

#[test]
fn regulatory_conf_parsing() {
    assert_eq!(regd::parse_conf(b"ssid=x\ncountry=de\n"), Some(Ok(*b"DE")));
    assert_eq!(regd::parse_conf(b"country=\"GB\"\n"), Some(Ok(*b"GB")));
    assert_eq!(regd::parse_conf(b"country=00\n"), Some(Ok(*b"00")));
    assert!(matches!(regd::parse_conf(b"country=ZZ\n"), Some(Err(_))));
    assert!(matches!(regd::parse_conf(b"country=DEU\n"), Some(Err(_))));
    assert_eq!(regd::parse_conf(b"# country=DE\nssid=x\n"), None);
    assert_eq!(regd::lookup(*b"DE"), Some((regd::ETSI, regd::ETSI)));
    assert_eq!(regd::lookup(*b"US"), Some((regd::FCC, regd::FCC)));
    assert!(regd::COUNTRIES.len() > 200);
}

#[test]
fn regulatory_tx_power_limits() {
    // a country's limit is never above... the world domain's is the lowest of all
    for band5 in [false, true] {
        let chans: &[u8] = if band5 { &[36, 40, 44, 48, 52, 100, 149, 165] } else { &[1, 6, 11, 13] };
        for &ch in chans {
            for rs in [txpower::RS_OFDM, txpower::RS_HT_1S] {
                let ww = txpower::ww_limit_raw(band5, rs, ch);
                for r in 0..regd::WW {
                    let l = txpower::regd_limit_raw(r, band5, rs, ch);
                    if let (Some(w), Some(x)) = (ww, l) {
                        assert!(x >= w, "domain {} ch {} rs {}: {} below the world's {}", r, ch, rs, x, w);
                    }
                }
                assert_eq!(txpower::regd_limit_raw(regd::WW, band5, rs, ch), ww);
            }
        }
    }
    // somewhere a country's limit is above the world's (the point of knowing the country)
    let mut higher = false;
    for &ch in &[1u8, 6, 11, 36, 149] {
        let b5 = ch > 14;
        let w = txpower::ww_limit_raw(b5, txpower::RS_OFDM, ch);
        for r in 0..regd::WW {
            if let (Some(w), Some(x)) = (w, txpower::regd_limit_raw(r, b5, txpower::RS_OFDM, ch)) {
                higher |= x > w;
            }
        }
    }
    assert!(higher);
}

#[test]
fn regulatory_join_on_channel_13_needs_a_country() {
    regd::set(None).unwrap();
    let mut c = bring_up();
    assert!(c.join_prepare(13, &AP, true).is_err(), "world domain: no TX on 13");
    assert!(!c.tx_on);
    regd::set(Some(*b"DE")).unwrap();
    assert!(c.join_prepare(13, &AP, true).is_ok());
    assert!(c.tx_on);
    // the TX power follows the domain (ETSI's limits on 13, the AGC written)
    assert!(!c.agc.is_empty());
    regd::set(None).unwrap();
}

// ---------------------------------------------------------------------------------------
// LPS
// ---------------------------------------------------------------------------------------

#[test]
fn lps_h2c_layout() {
    assert_eq!(lps::enter_cmd(0), (0x20 | 1 << 8 | 1 << 16 | 2 << 20 | 1 << 24, 0));
    assert_eq!(lps::leave_cmd(0), (0x20 | 1 << 24, 0xc << 8));
    assert_eq!(lps::rsvd_page_cmd(1, 3, 2), (0x0301_0000, 2));
    assert_eq!(lps::ps_poll(5, &AP, &ME), [vec![0xa4, 0x00, 0x05, 0xc0], AP.to_vec(), ME.to_vec()].concat());
    let q = lps::null(&AP, &ME, true);
    assert_eq!((q.len(), q[0], q[1], q[24]), (26, 0xc8, 0x01, 7));
    assert_eq!(lps::null(&AP, &ME, false).len(), 24);
}

#[test]
fn lps_reserved_pages() {
    let p = lps::build(3, &AP, &ME, false);
    assert_eq!((p.ps_poll, p.qos_null, p.null), (1, 2, 3));
    assert_eq!(p.buf.len(), 3 * 128 + 80);
    let desc = |o: usize| -> [u32; 10] { std::array::from_fn(|i| u32::from_le_bytes(p.buf[o + 4 * i..o + 4 * i + 4].try_into().unwrap())) };
    // PS-Poll at page 1 (80 bytes in: page 0's margin after the download's descriptor)
    let d = desc(80);
    assert_eq!(d[0] & 0xffff, 16);
    assert_eq!((d[0] >> 16) & 0xff, 48, "offset: the descriptor");
    assert_ne!(d[0] & 1 << 26, 0, "LS");
    assert_eq!((d[1] >> 8) & 0x1f, txdesc::QSEL_MGMT);
    assert_ne!(d[3] & 1 << 15, 0, "NAV from the header");
    assert_eq!(d[0] & 1 << 31, 0, "PS-Poll: no DISQSELSEQ");
    assert_eq!(&p.buf[80 + 48..80 + 48 + 4], &[0xa4, 0x00, 0x03, 0xc0]);
    // QoS Null at page 2: BT_NULL, hardware sequence numbers
    let d = desc(80 + 128);
    assert_ne!(d[2] & 1 << 23, 0);
    assert_ne!(d[8] & 1 << 15, 0);
    assert_ne!(d[0] & 1 << 31, 0);
    assert_eq!(p.buf[80 + 128 + 48], 0xc8);
    // Null at page 3
    let d = desc(80 + 256);
    assert_eq!(d[2] & 1 << 23, 0);
    assert_eq!(p.buf[80 + 256 + 48], 0x48);
    // the lowest rate: CCK 1M at 2.4 GHz, OFDM 6M at 5 GHz
    assert_eq!(desc(80)[4] & 0x7f, 0);
    let p5 = lps::build(3, &AP, &ME, true);
    assert_eq!(u32::from_le_bytes(p5.buf[80 + 16..80 + 20].try_into().unwrap()) & 0x7f, 4);
}

#[test]
fn lps_off_by_default_nothing_written() {
    let mut ap = wpa3_ap();
    let (mut c, mut l) = up(&mut ap);
    let at = 0;
    for t in [3000u64, 6000, 9000] {
        l.on_frame(&mut c, &ap.beacon(), Some(-40), t);
        l.tick(&mut c, t);
    }
    assert!(!mailboxes(&c, at).iter().any(|m| m.0 & 0xff == lps::H2C_SET_PWR_MODE || m.0 == lps::rsvd_page_cmd(1, 3, 2).0));
    assert!(!l.lps.active);
    let mut s = String::new();
    l.status(&mut s, 9000);
    assert!(s.contains("lps: off"), "{}", s);
}

#[test]
fn lps_enters_when_quiet_and_leaves_when_busy() {
    let mut ap = wpa3_ap();
    let at = 0;
    let (mut c, mut l) = up_with(&mut ap, 1000, |l| l.lps.enabled = true);
    assert!(l.lps.pages, "{:?}", l.log);
    // the pages went through the beacon queue (twice: all, then the dummy), their locations
    let bcn: Vec<usize> = c.hw.bus.trace.iter().filter_map(|o| if let Op::Bulk(_, d) = o { (((dw(d, 1) >> 8) & 0x1f) == txdesc::QSEL_BEACON).then_some(d.len()) } else { None }).collect();
    assert!(bcn.ends_with(&[48 + 464, 48 + 1]), "{:?}", bcn);
    assert!(mailboxes(&c, at).contains(&lps::rsvd_page_cmd(1, 3, 2)));
    // quiet for two watchdog periods: LPS
    let mut t = 1200;
    for _ in 0..3 {
        t += 2100;
        l.on_frame(&mut c, &ap.beacon(), Some(-40), t);
        l.tick(&mut c, t);
    }
    assert!(l.lps.active, "{:?}", l.lps);
    assert!(mailboxes(&c, at).contains(&lps::enter_cmd(0)));
    assert!(l.log.iter().any(|x| x.contains("LPS: the firmware's power save is on")));
    // busy: out of LPS, REG_TCR checked
    let at2 = c.hw.bus.trace.len();
    l.n.rx += 200;
    t += 2100;
    l.on_frame(&mut c, &ap.beacon(), Some(-40), t);
    l.tick(&mut c, t);
    assert!(!l.lps.active);
    assert!(mailboxes(&c, at2).contains(&lps::leave_cmd(0)));
    assert!(c.hw.bus.trace[at2..].iter().any(|o| matches!(o, Op::R(0x0604, 4, _))));
    let mut s = String::new();
    l.status(&mut s, t);
    assert!(s.contains("lps: awake: traffic above 50 packets per 2 s; entered 1 times, left 1 times"), "{}", s);
    // a slow firmware: the driver clears the bit
    for _ in 0..2 {
        t += 2100;
        l.on_frame(&mut c, &ap.beacon(), Some(-40), t);
        l.tick(&mut c, t);
    }
    assert!(l.lps.active);
    c.hw.bus.set32(0x0604, 0x80);
    l.disconnect(&mut c, "test");
    assert!(!l.lps.active);
    assert_eq!(l.lps.leave_warnings, 1);
    assert_eq!(c.hw.bus.get32(0x0604) & 0x80, 0);
}

#[test]
fn lps_leaves_before_a_background_scan() {
    let mut ap = wpa3_ap();
    let (mut c, mut l) = up_with(&mut ap, 1000, |l| l.lps.enabled = true);
    let mut t = 1200;
    for _ in 0..3 {
        t += 2100;
        l.on_frame(&mut c, &ap.beacon(), Some(-80), t);
        l.tick(&mut c, t);
    }
    assert!(l.lps.active);
    let at = c.hw.bus.trace.len();
    l.on_frame(&mut c, &ap.beacon(), Some(-80), 12_000);
    l.tick(&mut c, 12_000);
    assert!(l.bg.is_some());
    assert!(!l.lps.active);
    assert!(mailboxes(&c, at).contains(&lps::leave_cmd(0)));
}

// ---------------------------------------------------------------------------------------
// Bluetooth coexistence
// ---------------------------------------------------------------------------------------

#[test]
fn coex_modes() {
    use coex::{choose, Mode};
    assert_eq!(choose(false, false, true, true, 6, false), Mode::WifiOnly);
    assert_eq!(choose(true, true, true, true, 6, false), Mode::WifiOnly, "knob");
    assert_eq!(choose(true, false, false, true, 6, false), Mode::WifiOnly, "non-shared antenna");
    assert_eq!(choose(true, false, true, false, 6, false), Mode::NotConnected);
    assert_eq!(choose(true, false, true, true, 6, false), Mode::Idle2g);
    assert_eq!(choose(true, false, true, true, 6, true), Mode::Busy2g);
    assert_eq!(choose(true, false, true, true, 36, true), Mode::Band5g);
    assert_eq!(coex::tdma_cmd(coex::tdma_sant(3)), (0x0335_6160, 0x1111));
    assert_eq!(coex::tdma_cmd(coex::tdma_sant(0)), (0x60, 0));
    assert_eq!(coex::timer_base_cmd(), (0x0001_0b69, 0));
}

/// Bluetooth's scoreboard: on (`COEX_SCBD_ONOFF`) or off.
fn bt_scoreboard(c: &mut chip::Chip<Model>, on: bool) {
    c.hw.bus.set8(regs::REG_WIFI_BT_INFO, if on { 0x03 } else { 0x00 });
}

#[test]
fn coex_shares_the_antenna_when_bluetooth_is_on() {
    let mut ap = wpa3_ap();
    let (mut c, mut l) = up_with(&mut ap, 1000, |l| l.lps.enabled = true);
    c.p.efuse.share_ant = true;
    // Bluetooth off: nothing changes
    bt_scoreboard(&mut c, false);
    let at = c.hw.bus.trace.len();
    l.on_frame(&mut c, &ap.beacon(), Some(-40), 3000);
    l.tick(&mut c, 3000);
    assert_eq!(l.coex.mode, coex::Mode::WifiOnly);
    assert!(writes_to(&c, at, regs::REG_BT_COEX_TABLE1).is_empty());
    // Bluetooth on, Wi-Fi quiet on channel 6: PTA, table 10, TDMA 3, no LPS
    bt_scoreboard(&mut c, true);
    let at = c.hw.bus.trace.len();
    l.on_frame(&mut c, &ap.beacon(), Some(-40), 5200);
    l.tick(&mut c, 5200);
    assert_eq!(l.coex.mode, coex::Mode::Idle2g, "{:?}", l.log);
    assert_eq!(writes_to(&c, at, regs::REG_BT_COEX_TABLE1), vec![0x6a5a_5a5a]);
    let mb = mailboxes(&c, at);
    assert!(mb.contains(&coex::timer_base_cmd()) && mb.contains(&coex::tdma_cmd(coex::tdma_sant(3))), "{:x?}", mb);
    assert!(l.coex_tdma);
    assert!(l.log.iter().any(|x| x.contains("coex: Bluetooth is on")));
    assert!(l.log.iter().any(|x| x.contains("coex: antenna shared with Bluetooth on 2.4 GHz (table 10, TDMA 3)")));
    for t in [7400u64, 9600, 11800] {
        l.on_frame(&mut c, &ap.beacon(), Some(-40), t);
        l.tick(&mut c, t);
    }
    assert!(!l.lps.active, "no LPS while TDMA is on");
    // busy: table 12, TDMA 7
    l.n.tx += 500;
    let at = c.hw.bus.trace.len();
    l.on_frame(&mut c, &ap.beacon(), Some(-40), 14_000);
    l.tick(&mut c, 14_000);
    assert_eq!(l.coex.mode, coex::Mode::Busy2g);
    assert_eq!(writes_to(&c, at, regs::REG_BT_COEX_TABLE1), vec![0x6a5a_5aaa]);
    // Bluetooth off again: back to the start-up's Wi-Fi-only set-up
    bt_scoreboard(&mut c, false);
    l.on_frame(&mut c, &ap.beacon(), Some(-40), 16_200);
    l.tick(&mut c, 16_200);
    assert_eq!(l.coex.mode, coex::Mode::WifiOnly);
    assert!(!l.coex_tdma);
    let mut s = String::new();
    l.status(&mut s, 16_300);
    assert!(s.contains("coex: Wi-Fi only (Bluetooth off); 3 changes"), "{}", s);
}

#[test]
fn coex_knob_keeps_wifi_only() {
    let mut ap = wpa3_ap();
    let (mut c, mut l) = up_with(&mut ap, 1000, |l| l.coex.wifi_only = true);
    c.p.efuse.share_ant = true;
    bt_scoreboard(&mut c, true);
    l.on_frame(&mut c, &ap.beacon(), Some(-40), 3000);
    l.tick(&mut c, 3000);
    assert_eq!(l.coex.mode, coex::Mode::WifiOnly);
    assert_eq!(l.coex.changes, 0);
}

// ---------------------------------------------------------------------------------------
// MSG_WIFI_INFO
// ---------------------------------------------------------------------------------------

#[test]
fn info_text_additions() {
    let i = ctl::Info { instance: 0x1234_5678_9abc_def1, country: Some(*b"DE"), country_from: "conf", roams: 2, coex_shared: true, ..ctl::Info::default() };
    let t = ctl::info(&i);
    assert!(t.contains("instance=123456789abcdef1\n"), "{}", t);
    assert!(t.contains("country=DE\ncountry_from=conf\nroams=2\ncoex=shared\n"), "{}", t);
    let t = ctl::info(&ctl::Info::default());
    assert!(t.contains("country=00\n") && t.contains("coex=wifi-only\n") && !t.contains("instance=") && !t.contains("roams="), "{}", t);
    let b = ieee80211::parse(&beacon(None, false)).unwrap();
    let t = ctl::info(&ctl::Info { bss: Some(&b), pmksa: true, lps: true, ..ctl::Info::default() });
    assert!(t.contains("pmksa=1\n") && t.contains("lps=1\n"), "{}", t);
}

// ---------------------------------------------------------------------------------------
// review 1
// ---------------------------------------------------------------------------------------

/// A full SAE join of `ap` on an existing link (after a disconnect).
fn join_full(c: &mut chip::Chip<Model>, l: &mut link::Link, ap: &mut Ap3, t: u64) {
    ap_forget(ap);
    let at = c.hw.bus.trace.len();
    l.connect(c, &ap.entry(), t).expect("connect");
    assert!(is_sae_commit(&first_mgmt(c, at)), "{:?}", l.log);
    assert!(sae_exchange(c, l, ap, at, t + 10), "{:?}", l.log);
    l.on_frame(c, &assoc_resp_from(&ap.bssid, 0x10, 0), Some(ap.signal), t + 20);
    assert!(handshake3(c, l, ap, true, t + 100), "{:?}", l.log);
    assert!(l.authorized(), "{:?}", l.log);
}

#[test]
fn review1_pmksa_strikes_and_slots() {
    let mut k = pmksa::Cache::default();
    let t = pmksa::tag(&[1; 32]);
    k.add(AP, b"net", t, &[7; 32], &[7; 16], 1000);
    assert!(!k.strike(&AP, b"net"), "the first failure keeps it");
    assert_eq!(k.strikes(&AP, b"net"), Some(1));
    k.good(&AP, b"net");
    assert_eq!(k.strikes(&AP, b"net"), Some(0), "a good join clears the strike");
    assert!(!k.strike(&AP, b"net"));
    assert!(k.strike(&AP, b"net"), "the second drops it");
    assert_eq!(k.len(), 0);
    assert!(k.strike(&AP, b"net"), "no entry: nothing to keep");
    // fixed slots: fill, overflow (the oldest goes), remove, add again
    for i in 0..(pmksa::MAX as u8 + 5) {
        k.add([2, 0, 0, 0, 1, i], b"net", t, &[i; 32], &[i; 16], 2000 + i as u64);
    }
    assert_eq!(k.len(), pmksa::MAX);
    assert!(!k.has(&[2, 0, 0, 0, 1, 4], b"net", &t, 3000) && k.has(&[2, 0, 0, 0, 1, 5], b"net", &t, 3000));
    assert!(k.remove(&[2, 0, 0, 0, 1, 10], b"net"));
    assert_eq!(k.len(), pmksa::MAX - 1);
    k.add([2, 0, 0, 0, 1, 10], b"net", t, &[9; 32], &[9; 16], 3000);
    assert_eq!(k.get(&[2, 0, 0, 0, 1, 10], b"net", &t, 3001).map(|e| e.pmk), Some([9; 32]));
    // replacing keeps one entry per access point
    k.add([2, 0, 0, 0, 1, 10], b"net", t, &[8; 32], &[8; 16], 3002);
    assert_eq!(k.len(), pmksa::MAX);
    assert_eq!(k.get(&[2, 0, 0, 0, 1, 10], b"net", &t, 3003).map(|e| e.pmk), Some([8; 32]));
    k.clear();
    assert!(k.is_empty());
}

#[test]
fn review1_one_failure_keeps_the_pmksa_for_one_retry() {
    let mut ap = wpa3_ap();
    let (mut c, mut l) = up(&mut ap);
    let pmkid = ap.pmkid.unwrap();
    l.disconnect(&mut c, "test");
    cached_join_to_assoc(&mut c, &mut l, &mut ap, 5000);
    // one (maybe forged) status 53
    l.on_frame(&mut c, &assoc_resp_from(&AP, 0x10, 53), Some(-40), 5020);
    assert!(!l.connected());
    assert_eq!(l.pmksa.len(), 1, "kept for one more try");
    assert_eq!(l.pmksa.strikes(&AP, SSID), Some(1));
    assert_eq!(l.rejoin_ms, Some(link::PMKSA_REJOIN_MS));
    assert!(l.log.iter().any(|x| x.contains("kept for one more try")), "{:?}", l.log);
    assert_eq!((l.wrong_tries, l.pw_doubt), (0, false));
    // the retry uses the cached PMKSA again and works: the strike goes
    cached_join_to_assoc(&mut c, &mut l, &mut ap, 6000);
    l.on_frame(&mut c, &assoc_resp(), Some(-40), 6020);
    ap.msg1_data = pmkid_kde(&pmkid);
    assert!(handshake3(&mut c, &mut l, &mut ap, true, 6100), "{:?}", l.log);
    assert!(l.authorized() && l.pmksa_used);
    assert_eq!(l.pmksa.strikes(&AP, SSID), Some(0));
    assert_eq!(l.pmksa_hits, 1);
}

#[test]
fn review1_pmksa_miss_during_a_roam_ends_the_roam() {
    let mut ap1 = wpa3_ap();
    let mut ap2 = wpa3_ap();
    ap2.bssid = AP2;
    ap2.ch = 11;
    let (mut c, mut l) = up(&mut ap1);
    l.disconnect(&mut c, "test");
    join_full(&mut c, &mut l, &mut ap2, 3000);
    assert_eq!(l.pmksa.len(), 2);
    let g = l.generation;
    // roam to ap1 (cached; it failed once before, so this failure drops it)
    assert!(!l.pmksa.strike(&AP, SSID));
    ap_forget(&mut ap1);
    let at = c.hw.bus.trace.len();
    l.roam_to(&mut c, &ap1.entry(), 4000);
    assert!(is_open_auth(&mgmt_sent(&c, at).into_iter().filter(|f| f[0] == 0xb0).last().unwrap()));
    let at = c.hw.bus.trace.len();
    l.on_frame(&mut c, &mgmt_from(&AP, 0xb0, &[0, 0, 2, 0, 0, 0]), Some(-40), 4005);
    let req = mgmt_sent(&c, at).into_iter().find(|f| f[0] == 0x20).expect("reassociation request");
    ap1.on_assoc_req(&req);
    l.on_frame(&mut c, &assoc_resp_from(&AP, 0x30, 53), Some(-40), 4020);
    assert!(!l.connected());
    assert_eq!(l.pmksa.strikes(&AP, SSID), None, "dropped");
    // the full SAE join that follows is a new association: a new generation, and a plain
    // association request
    let at = c.hw.bus.trace.len();
    join_full(&mut c, &mut l, &mut ap1, 5000);
    assert!(mgmt_sent(&c, at).iter().any(|f| f[0] == 0x00) && !mgmt_sent(&c, at).iter().any(|f| f[0] == 0x20), "an association, not a reassociation");
    assert_eq!(l.generation, g.wrapping_add(1), "not the roam's generation: a fresh DHCP lease");
    assert!(l.arp_check.is_none());
    // roaming is not held back afterwards
    l.on_frame(&mut c, &ap1.beacon(), Some(-80), 6000);
    l.on_frame(&mut c, &ap1.beacon(), Some(-80), 5000 + roam::MIN_AGE_MS + 2000);
    l.tick(&mut c, 5000 + roam::MIN_AGE_MS + 2000);
    assert!(l.bg.is_some(), "{:?}", l.log);
}

#[test]
fn review1_no_background_scan_while_the_null_frame_is_queued() {
    let mut ap = wpa3_ap();
    let (mut c, mut l) = up(&mut ap);
    c.hw.bus.tx_stuck = true;
    l.on_frame(&mut c, &ap.beacon(), Some(-80), 2000);
    l.on_frame(&mut c, &ap.beacon(), Some(-80), 12_000);
    let at = c.hw.bus.trace.len();
    l.tick(&mut c, 12_000);
    l.tick(&mut c, 12_040);
    assert!(l.log.iter().any(|x| x.contains("background scan stopped before channel") && x.contains("not seen leaving the chip")), "{:?}", l.log);
    assert!(l.bg.is_none());
    assert_eq!(c.channel, 6, "the radio never left");
    assert!(c.tx_on);
    assert!(!writes_to(&c, at, regs::REG_RCR).contains(&mac::RCR_SCAN));
    // PM=1 then PM=0: the access point knows we are awake
    let nulls: Vec<u8> = mgmt_sent(&c, at).iter().filter(|f| f[0] == 0x48).map(|f| f[1]).collect();
    assert_eq!(nulls, vec![0x11, 0x01]);
    // the wait is bounded: 5 polls
    let polls = c.hw.bus.trace[at..].iter().filter(|o| matches!(o, Op::R(a, 2, _) if *a as u32 == regs::REG_FIFOPAGE_INFO_1)).count();
    assert_eq!(polls, roam::DRAIN_POLLS as usize);
    assert!(l.roam.next_scan > 12_040, "the next scan after the back-off");
    // drained: the scan runs
    c.hw.bus.tx_stuck = false;
    let t = l.roam.next_scan;
    l.on_frame(&mut c, &ap.beacon(), Some(-80), t);
    l.tick(&mut c, t);
    l.tick(&mut c, t + 40);
    assert!(l.bg.as_ref().is_some_and(|b| b.off.is_some()), "{:?}", l.log);
}

const GW: [u8; 4] = [192, 168, 1, 1];
const MYIP: [u8; 4] = [192, 168, 1, 50];
const GW_MAC: [u8; 6] = [0x10, 0x20, 0x30, 0x40, 0x50, 0x60];
const XID: u32 = 0x1234_5678;

/// A BOOTP/DHCP packet (IPv4/UDP `sport` -> `dport`, from `src`): `op`, hardware address
/// `me`, `xid`, address `yi`, options `opts` (the end option added).
fn dhcp_packet(op: u8, sport: u16, dport: u16, src: [u8; 4], me: &[u8; 6], xid: u32, yi: [u8; 4], opts: &[u8]) -> Vec<u8> {
    let mut b = vec![0u8; 240];
    b[0] = op;
    b[1] = 1;
    b[2] = 6;
    b[4..8].copy_from_slice(&xid.to_be_bytes());
    b[16..20].copy_from_slice(&yi);
    b[28..34].copy_from_slice(me);
    b[236..240].copy_from_slice(&[99, 130, 83, 99]);
    b.extend_from_slice(opts);
    b.push(255);
    let mut u = vec![];
    u.extend_from_slice(&sport.to_be_bytes());
    u.extend_from_slice(&dport.to_be_bytes());
    u.extend_from_slice(&((8 + b.len()) as u16).to_be_bytes());
    u.extend_from_slice(&[0, 0]);
    u.extend_from_slice(&b);
    let mut p = vec![0x45, 0];
    p.extend_from_slice(&((20 + u.len()) as u16).to_be_bytes());
    p.extend_from_slice(&[0, 0, 0, 0, 64, 17, 0, 0]);
    p.extend_from_slice(&src);
    p.extend_from_slice(&[255; 4]);
    p.extend_from_slice(&u);
    p
}

/// A DHCP ACK for `me` from the router `gw` itself: address `yi`, message type `msg`.
fn dhcp_ack_packet(me: &[u8; 6], yi: [u8; 4], gw: [u8; 4], msg: u8) -> Vec<u8> {
    let mut o = vec![53, 1, msg, 3, 4];
    o.extend_from_slice(&gw);
    dhcp_packet(2, 67, 68, gw, me, XID, yi, &o)
}

/// An ARP packet (`op`) from `sha`/`spa` to `tha`/`tpa`.
fn arp(op: u8, sha: &[u8; 6], spa: [u8; 4], tha: &[u8; 6], tpa: [u8; 4]) -> Vec<u8> {
    let mut a = vec![0, 1, 8, 0, 6, 4, 0, op];
    a.extend_from_slice(sha);
    a.extend_from_slice(&spa);
    a.extend_from_slice(tha);
    a.extend_from_slice(&tpa);
    a
}

/// A protected data frame from `ap` with Ethernet source `sa` (the chip's receive form).
fn rx_from(c: &mut chip::Chip<Model>, l: &mut link::Link, ap: &mut Ap3, sa: &[u8; 6], payload: &[u8], ethertype: u16, t: u64) {
    let mut f = vec![0x08, 0x02, 0, 0];
    f.extend_from_slice(&ME);
    f.extend_from_slice(&ap.bssid);
    f.extend_from_slice(sa);
    f.extend_from_slice(&(ap.seq << 4).to_le_bytes());
    ap.seq = (ap.seq + 1) & 0xfff;
    f.extend_from_slice(&data::SNAP);
    f.extend_from_slice(&ethertype.to_be_bytes());
    f.extend_from_slice(payload);
    ap.pn += 1;
    let enc = crypto::ccmp_encrypt(&ap.tk(), &f, ap.pn, 0).unwrap();
    let tk = ap.tk();
    l.on_frame_rx(c, &chip_rx_form(&enc, &tk), None, true, t);
}

fn rx_protected(c: &mut chip::Chip<Model>, l: &mut link::Link, ap: &mut Ap3, payload: &[u8], ethertype: u16, t: u64) {
    let b = ap.bssid;
    rx_from(c, l, ap, &b, payload, ethertype, t);
}

/// net-server's DHCP request (xid [`XID`]) through the link, then the router's ACK.
fn learn_lease(c: &mut chip::Chip<Model>, l: &mut link::Link, ap: &mut Ap3, t: u64) {
    let req = dhcp_packet(1, 68, 67, [0; 4], &ME, XID, [0; 4], &[53, 1, 3]);
    assert!(l.send_eth(c, &eth([0xff; 6], ME, 0x0800, &req), t));
    rx_from(c, l, ap, &GW_MAC, &dhcp_ack_packet(&ME, MYIP, GW, 5), 0x0800, t + 5);
    assert_eq!(l.lease, Some(link::Lease { ip: MYIP, gw: GW, gw_mac: Some(GW_MAC) }), "{:?}", l.log);
}

#[test]
fn review1_dhcp_ack_parsing() {
    let ok = link::dhcp_ack(&dhcp_ack_packet(&ME, MYIP, GW, 5), &ME).unwrap();
    assert_eq!((ok.ip, ok.gw, ok.server, ok.xid), (MYIP, GW, GW, XID));
    assert_eq!(link::dhcp_ack(&dhcp_ack_packet(&ME, MYIP, GW, 2), &ME), None, "an OFFER");
    assert_eq!(link::dhcp_ack(&dhcp_ack_packet(&[1; 6], MYIP, GW, 5), &ME), None, "another station's");
    let mut p = dhcp_ack_packet(&ME, MYIP, GW, 5);
    p.truncate(200);
    assert_eq!(link::dhcp_ack(&p, &ME), None, "short");
    let mut p = dhcp_ack_packet(&ME, MYIP, GW, 5);
    let n = p.len();
    p[n - 7] = 40; // (the router option's length runs past the end)
    assert_eq!(link::dhcp_ack(&p, &ME), None);
}

#[test]
fn review2_dhcp_ack_validation() {
    let good = dhcp_ack_packet(&ME, MYIP, GW, 5);
    assert!(link::dhcp_ack(&good, &ME).is_some());
    // the IPv4 header: length under 20, a fragment, a total length past the packet
    let mut p = good.clone();
    p[0] = 0x44;
    assert_eq!(link::dhcp_ack(&p, &ME), None, "ihl 16");
    let mut p = good.clone();
    p[6] = 0x20; // (more fragments)
    assert_eq!(link::dhcp_ack(&p, &ME), None, "a first fragment");
    let mut p = good.clone();
    p[7] = 0x01; // (an offset)
    assert_eq!(link::dhcp_ack(&p, &ME), None, "a later fragment");
    let mut p = good.clone();
    let t = (good.len() + 1) as u16;
    p[2..4].copy_from_slice(&t.to_be_bytes());
    assert_eq!(link::dhcp_ack(&p, &ME), None, "total length past the packet");
    // the options are bounded by the UDP length: a router option after it is not seen
    let mut p = good.clone();
    let ulen = u16::from_be_bytes([p[24], p[25]]) - 7; // (cut the router option and the end)
    p[24..26].copy_from_slice(&ulen.to_be_bytes());
    assert_eq!(link::dhcp_ack(&p, &ME), None, "the router option outside the UDP length");
    // trailing bytes after the IPv4 total length are ignored (Ethernet padding)
    let mut p = good.clone();
    p.extend_from_slice(&[0; 10]);
    assert!(link::dhcp_ack(&p, &ME).is_some());
    // bad routers and addresses
    for gw in [[0, 0, 0, 0], [255, 255, 255, 255], MYIP] {
        assert_eq!(link::dhcp_ack(&dhcp_ack_packet(&ME, MYIP, gw, 5), &ME), None, "router {:?}", gw);
    }
    for yi in [[224, 0, 0, 1], [239, 1, 2, 3], [255, 255, 255, 255], [0, 0, 0, 0]] {
        assert_eq!(link::dhcp_ack(&dhcp_ack_packet(&ME, yi, GW, 5), &ME), None, "address {:?}", yi);
    }
    // the first router option counts
    let mut o = vec![53, 1, 5, 3, 8];
    o.extend_from_slice(&GW);
    o.extend_from_slice(&[192, 168, 1, 2]);
    o.extend_from_slice(&[3, 4, 10, 0, 0, 1]);
    let a = link::dhcp_ack(&dhcp_packet(2, 67, 68, GW, &ME, XID, MYIP, &o), &ME).unwrap();
    assert_eq!(a.gw, GW);
    // a request's xid
    let req = dhcp_packet(1, 68, 67, [0; 4], &ME, 0xabcd, [0; 4], &[53, 1, 3]);
    assert_eq!(link::dhcp_request_xid(&req, &ME), Some(0xabcd));
    assert_eq!(link::dhcp_request_xid(&req, &[1; 6]), None);
    assert_eq!(link::dhcp_request_xid(&good, &ME), None, "a reply is no request");
}

#[test]
fn review2_ack_needs_our_xid_and_gives_the_router_mac() {
    let mut ap = wpa3_ap();
    let (mut c, mut l) = up(&mut ap);
    // an ACK nobody asked for: ignored
    rx_from(&mut c, &mut l, &mut ap, &GW_MAC, &dhcp_ack_packet(&ME, MYIP, GW, 5), 0x0800, 2000);
    assert_eq!(l.lease, None);
    learn_lease(&mut c, &mut l, &mut ap, 2100);
    // a relayed ACK (the server is not the router): no router MAC from it; the router's own
    // ARP packet gives it
    let mut l2 = l;
    l2.lease = None;
    let req = dhcp_packet(1, 68, 67, [0; 4], &ME, 7, [0; 4], &[53, 1, 3]);
    assert!(l2.send_eth(&mut c, &eth([0xff; 6], ME, 0x0800, &req), 2200));
    let mut o = vec![53, 1, 5, 3, 4];
    o.extend_from_slice(&GW);
    rx_from(&mut c, &mut l2, &mut ap, &[0x22; 6], &dhcp_packet(2, 67, 68, [192, 168, 1, 7], &ME, 7, MYIP, &o), 0x0800, 2205);
    assert_eq!(l2.lease.map(|x| x.gw_mac), Some(None));
    // (an ARP packet whose Ethernet source is not its sender: not taken)
    rx_from(&mut c, &mut l2, &mut ap, &[0x33; 6], &arp(1, &GW_MAC, GW, &[0; 6], MYIP), 0x0806, 2210);
    assert_eq!(l2.lease.map(|x| x.gw_mac), Some(None));
    rx_from(&mut c, &mut l2, &mut ap, &GW_MAC, &arp(1, &GW_MAC, GW, &[0; 6], MYIP), 0x0806, 2220);
    assert_eq!(l2.lease.map(|x| x.gw_mac), Some(Some(GW_MAC)));
}

/// Joined to ap2 with a lease learnt, then roamed (cached PMKSA) to ap1: the port open.
fn roamed_with_lease() -> (chip::Chip<Model>, link::Link, Ap3, u32) {
    let mut ap1 = wpa3_ap();
    let mut ap2 = wpa3_ap();
    ap2.bssid = AP2;
    ap2.ch = 11;
    let (mut c, mut l) = up(&mut ap1);
    let pmkid1 = ap1.pmkid.unwrap();
    l.disconnect(&mut c, "test");
    join_full(&mut c, &mut l, &mut ap2, 3000);
    learn_lease(&mut c, &mut l, &mut ap2, 3500);
    let g = l.generation;
    l.roam_to(&mut c, &ap1.entry(), 4000);
    ap_forget(&mut ap1);
    let at = c.hw.bus.trace.len();
    l.on_frame(&mut c, &mgmt_from(&AP, 0xb0, &[0, 0, 2, 0, 0, 0]), Some(-40), 4005);
    let req = mgmt_sent(&c, at).into_iter().find(|f| f[0] == 0x20).expect("reassociation request");
    ap1.on_assoc_req(&req);
    l.on_frame(&mut c, &assoc_resp_from(&AP, 0x30, 0), Some(-40), 4020);
    ap1.msg1_data = pmkid_kde(&pmkid1);
    assert!(handshake3(&mut c, &mut l, &mut ap1, true, 4100), "{:?}", l.log);
    assert!(l.authorized());
    assert_eq!(l.generation, g, "a roam");
    assert!(l.arp_check.is_some());
    (c, l, ap1, g)
}

/// The Ethernet frame inside the last data frame the link sent.
fn last_sent_eth(c: &chip::Chip<Model>) -> Vec<u8> {
    let req = sent(c, 0).into_iter().last().unwrap();
    let plain = air(c, &req);
    let hl = crypto::data_hdr_len(&plain).unwrap();
    let (dec, _, _) = crypto::ccmp_decrypt(&cam_pairwise(c).unwrap().1, &plain).expect("ours");
    let body = &dec[hl..];
    let mut e = dec[16..22].to_vec(); // (addr3: the destination)
    e.extend_from_slice(&ME);
    e.extend_from_slice(&body[6..]);
    e
}

#[test]
fn review1_gateway_answers_after_a_roam_lease_stays() {
    let (mut c, mut l, mut ap1, g) = roamed_with_lease();
    let tx = l.n.tx;
    l.tick(&mut c, 4200);
    assert_eq!(l.n.tx, tx + 1, "an ARP probe for the gateway");
    // review 2: an RFC 5227 probe, to the router's MAC address: sender address 0.0.0.0
    let e = last_sent_eth(&c);
    assert_eq!(&e[..6], &GW_MAC);
    assert_eq!(&e[12..14], &[0x08, 0x06]);
    assert_eq!(&e[14..], &arp(1, &ME, [0; 4], &[0; 6], GW)[..]);
    // answers that do not count: another MAC, a request, a reply to someone else
    rx_from(&mut c, &mut l, &mut ap1, &[0x44; 6], &arp(2, &[0x44; 6], GW, &ME, [0; 4]), 0x0806, 4250);
    rx_from(&mut c, &mut l, &mut ap1, &GW_MAC, &arp(1, &GW_MAC, GW, &[0; 6], MYIP), 0x0806, 4260);
    rx_from(&mut c, &mut l, &mut ap1, &GW_MAC, &arp(2, &GW_MAC, GW, &[0x55; 6], [0; 4]), 0x0806, 4270);
    assert!(l.arp_check.is_some());
    // the gateway's reply to the probe (target address 0.0.0.0, as Linux answers)
    rx_from(&mut c, &mut l, &mut ap1, &GW_MAC, &arp(2, &GW_MAC, GW, &ME, [0; 4]), 0x0806, 4300);
    assert!(l.arp_check.is_none());
    assert!(l.log.iter().any(|x| x.contains("the gateway 192.168.1.1 answered")), "{:?}", l.log);
    l.tick(&mut c, 6000);
    assert_eq!(l.generation, g, "the lease stays");
    assert_eq!(l.n.tx, tx + 1, "no more requests");
}

#[test]
fn review1_gateway_silent_after_a_roam_fresh_dhcp() {
    let (mut c, mut l, mut ap1, g) = roamed_with_lease();
    let tx = l.n.tx;
    let mut t = 4200;
    while t < 4200 + link::ARP_WAIT_MS + 100 {
        l.on_frame(&mut c, &ap1.beacon(), Some(-40), t);
        l.tick(&mut c, t);
        t += 100;
    }
    assert_eq!(l.n.tx, tx + link::ARP_TRIES as u64, "three requests");
    // an answer from someone else does not count
    rx_from(&mut c, &mut l, &mut ap1, &GW_MAC, &arp(2, &GW_MAC, [192, 168, 1, 9], &ME, [0; 4]), 0x0806, t);
    assert_eq!(l.generation, g.wrapping_add(1), "a new generation: net-server takes a fresh lease");
    assert!(l.arp_check.is_none() && l.lease.is_none());
    assert!(l.log.iter().any(|x| x.contains("did not answer ARP after the roam")), "{:?}", l.log);
    assert!(l.authorized(), "the link stays");
}

#[test]
fn review2_roam_without_a_lease_takes_a_fresh_one() {
    let mut ap1 = wpa3_ap();
    let mut ap2 = wpa3_ap();
    ap2.bssid = AP2;
    ap2.ch = 11;
    let (mut c, mut l) = up(&mut ap1);
    let pmkid1 = ap1.pmkid.unwrap();
    l.disconnect(&mut c, "test");
    join_full(&mut c, &mut l, &mut ap2, 3000);
    assert_eq!(l.lease, None);
    let g = l.generation;
    l.roam_to(&mut c, &ap1.entry(), 4000);
    ap_forget(&mut ap1);
    let at = c.hw.bus.trace.len();
    l.on_frame(&mut c, &mgmt_from(&AP, 0xb0, &[0, 0, 2, 0, 0, 0]), Some(-40), 4005);
    let req = mgmt_sent(&c, at).into_iter().find(|f| f[0] == 0x20).expect("reassociation request");
    ap1.on_assoc_req(&req);
    l.on_frame(&mut c, &assoc_resp_from(&AP, 0x30, 0), Some(-40), 4020);
    assert_eq!(l.generation, g.wrapping_add(1), "not silently kept");
    assert!(l.arp_check.is_none());
    assert!(l.log.iter().any(|x| x.contains("no DHCP lease seen on this network")), "{:?}", l.log);
    ap1.msg1_data = pmkid_kde(&pmkid1);
    assert!(handshake3(&mut c, &mut l, &mut ap1, true, 4100), "{:?}", l.log);
}

#[test]
fn review2_drain_waits_for_the_bulk_transfers() {
    let mut ap = wpa3_ap();
    let (mut c, mut l) = up(&mut ap);
    c.hw.bus.out_pending = true;
    l.on_frame(&mut c, &ap.beacon(), Some(-80), 2000);
    l.on_frame(&mut c, &ap.beacon(), Some(-80), 12_000);
    let at = c.hw.bus.trace.len();
    l.tick(&mut c, 12_000);
    l.tick(&mut c, 12_040);
    assert!(c.hw.bus.out_waits >= 1);
    assert!(l.bg.is_none() && c.channel == 6, "no scan while the Null frame may still be on the bus");
    let reads = c.hw.bus.trace[at..].iter().filter(|o| matches!(o, Op::R(a, 2, _) if *a as u32 == regs::REG_FIFOPAGE_INFO_1)).count();
    assert_eq!(reads, 0, "the queues are not read before the transfers finished");
    assert!(l.log.iter().any(|x| x.contains("background scan stopped before channel")), "{:?}", l.log);
    // finished, and the queues empty twice in a row after a 20 ms step: the scan runs
    c.hw.bus.out_pending = false;
    let t = l.roam.next_scan;
    let at = c.hw.bus.trace.len();
    l.on_frame(&mut c, &ap.beacon(), Some(-80), t);
    l.tick(&mut c, t);
    l.tick(&mut c, t + 40);
    let reads = c.hw.bus.trace[at..].iter().filter(|o| matches!(o, Op::R(a, 2, _) if *a as u32 == regs::REG_FIFOPAGE_INFO_1)).count();
    assert_eq!(reads, 2, "two empty polls");
    assert!(l.bg.as_ref().is_some_and(|b| b.off.is_some()), "{:?}", l.log);
}

#[test]
fn review2_pmksa_miss_without_a_passphrase_drops_the_entry() {
    let mut ap = wpa3_ap();
    let (mut c, mut l) = up(&mut ap);
    l.disconnect(&mut c, "test");
    cached_join_to_assoc(&mut c, &mut l, &mut ap, 5000);
    assert_eq!(l.pmksa.len(), 1);
    // (the passphrase forgotten while the cached join ran; the entries stay for the test)
    let p = l.psk.take();
    l.on_frame(&mut c, &assoc_resp_from(&AP, 0x10, 53), Some(-40), 5020);
    assert_eq!(l.pmksa.len(), 0, "really dropped");
    assert!(l.log.iter().any(|x| x.contains("dropped from the cache")), "{:?}", l.log);
    drop(p);
    let mut k = pmksa::Cache::default();
    let t = pmksa::tag(&[1; 32]);
    k.add(AP, b"a", t, &[1; 32], &[1; 16], 0);
    k.add(AP, b"b", t, &[2; 32], &[2; 16], 0);
    k.add(AP2, b"a", t, &[3; 32], &[3; 16], 0);
    assert_eq!(k.remove_bssid(&AP), 2);
    assert_eq!(k.len(), 1);
}
