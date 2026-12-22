//! Group 23-N's host tests: the Wi-Fi driver's answers for the NetworkManager stand-in
//! (`ctl.rs`: `MSG_WIFI_INFO`, `MSG_WIFI_LIST`) and the `wifi.conf` fix in `plan.rs` (NUC
//! 2026-12-21: after an edit of the file the driver kept hunting the old SSID, even across
//! an unplug of the adapter).
use crate::plan::{Act, Conf, Plan, CONF_CONFIRM_TICKS, CONF_TICKS};
use crate::*;

const AP: [u8; 6] = [0x02, 0x11, 0x22, 0x33, 0x44, 0x55];

fn ie(id: u8, body: &[u8]) -> Vec<u8> {
    let mut v = vec![id, body.len() as u8];
    v.extend_from_slice(body);
    v
}

fn rsn_body(group: u8, pairwise: &[u8], akms: &[u8], caps: u16) -> Vec<u8> {
    let mut b = vec![1, 0, 0x00, 0x0f, 0xac, group];
    b.extend_from_slice(&(pairwise.len() as u16).to_le_bytes());
    for p in pairwise {
        b.extend_from_slice(&[0x00, 0x0f, 0xac, *p]);
    }
    b.extend_from_slice(&(akms.len() as u16).to_le_bytes());
    for a in akms {
        b.extend_from_slice(&[0x00, 0x0f, 0xac, *a]);
    }
    b.extend_from_slice(&caps.to_le_bytes());
    b
}

/// A beacon on channel `ch` with SSID `ssid`, an RSN element `rsn`, a WPA1 element if `wpa1`.
fn beacon(bssid: [u8; 6], ssid: &[u8], ch: u8, rsn: Option<&[u8]>, wpa1: bool, privacy: bool) -> Vec<u8> {
    let mut f = vec![0x80, 0, 0, 0];
    f.extend_from_slice(&[0xff; 6]);
    f.extend_from_slice(&bssid);
    f.extend_from_slice(&bssid);
    f.extend_from_slice(&[0x10, 0]);
    f.extend_from_slice(&[0; 8]);
    f.extend_from_slice(&100u16.to_le_bytes());
    let cap: u16 = 1 | if rsn.is_some() || wpa1 || privacy { 1 << 4 } else { 0 };
    f.extend_from_slice(&cap.to_le_bytes());
    f.extend(ie(0, ssid));
    f.extend(ie(1, &[0x82, 0x84, 0x8b, 0x96, 0x0c, 0x12, 0x18, 0x24]));
    f.extend(ie(3, &[ch]));
    if let Some(r) = rsn {
        f.extend(ie(48, r));
    }
    if wpa1 {
        f.extend(ie(221, &[0x00, 0x50, 0xf2, 1, 1, 0, 0x00, 0x50, 0xf2, 2, 1, 0, 0x00, 0x50, 0xf2, 2, 1, 0, 0x00, 0x50, 0xf2, 2]));
    }
    f
}

fn bss(ssid: &[u8], ch: u8, rsn: Option<&[u8]>, wpa1: bool, privacy: bool) -> ieee80211::Bss {
    ieee80211::parse(&beacon(AP, ssid, ch, rsn, wpa1, privacy)).expect("beacon parses")
}

fn hexs(b: &[u8]) -> String {
    b.iter().map(|x| format!("{:02x}", x)).collect()
}

// ---------------------------------------------------------------------------------------
// ctl.rs: NetworkManager's access point flags
// ---------------------------------------------------------------------------------------

#[test]
fn ap_flags_like_networkmanager() {
    use ctl::*;
    // open
    assert_eq!(ap_flags(&bss(b"open", 1, None, false, false)), (0, 0, 0));
    // WEP: privacy only
    assert_eq!(ap_flags(&bss(b"wep", 1, None, false, true)), (AP_PRIVACY, 0, 0));
    // WPA2-PSK CCMP (what NetworkManager shows for a home router: 0x188)
    let r = rsn_body(4, &[4], &[2], 0);
    let (f, w, rs) = ap_flags(&bss(b"home", 6, Some(&r), false, false));
    assert_eq!((f, w), (AP_PRIVACY, 0));
    assert_eq!(rs, SEC_PAIR_CCMP | SEC_GROUP_CCMP | SEC_KEY_MGMT_PSK);
    assert_eq!(rs, 0x188);
    // WPA2/WPA3 transition: PSK and SAE
    let r = rsn_body(4, &[4], &[2, 8], 0x80);
    assert_eq!(ap_flags(&bss(b"mixed", 36, Some(&r), false, false)).2, 0x588);
    // WPA3 only (SAE)
    let r = rsn_body(4, &[4], &[8], 0xc0);
    assert_eq!(ap_flags(&bss(b"sae", 36, Some(&r), false, false)).2, 0x488);
    // WPA2 with a TKIP group (mixed mode)
    let r = rsn_body(2, &[2, 4], &[2], 0);
    assert_eq!(ap_flags(&bss(b"tkip", 6, Some(&r), false, false)).2, SEC_PAIR_TKIP | SEC_PAIR_CCMP | SEC_GROUP_TKIP | SEC_KEY_MGMT_PSK);
    // WPA1 element (TKIP, PSK): its flags go to WpaFlags
    let (f, w, rs) = ap_flags(&bss(b"old", 6, None, true, false));
    assert_eq!((f, rs), (AP_PRIVACY, 0));
    assert_eq!(w, SEC_PAIR_TKIP | SEC_GROUP_TKIP | SEC_KEY_MGMT_PSK);
    // Enterprise
    let r = rsn_body(4, &[4], &[1], 0);
    assert_eq!(ap_flags(&bss(b"corp", 6, Some(&r), false, false)).2, SEC_PAIR_CCMP | SEC_GROUP_CCMP | SEC_KEY_MGMT_802_1X);
    // OWE
    let r = rsn_body(4, &[4], &[18], 0x80);
    assert_eq!(ap_flags(&bss(b"owe", 6, Some(&r), false, false)).2, SEC_PAIR_CCMP | SEC_GROUP_CCMP | SEC_KEY_MGMT_OWE);
}

#[test]
fn list_lines() {
    let mut t = scan::Table::default();
    let wpa2 = rsn_body(4, &[4], &[2], 0);
    t.add(bss(b"home", 6, Some(&wpa2), false, false), Some(-48), 6);
    let mut b2 = bss(b"Caf\xc3\xa9 \n", 36, None, false, false);
    b2.bssid = [0x02, 0, 0, 0, 0, 7];
    t.add(b2, Some(-71), 36);
    // a hidden network (empty SSID)
    let mut b3 = bss(b"", 11, Some(&wpa2), false, false);
    b3.bssid = [0x02, 0, 0, 0, 0, 9];
    t.add(b3, None, 11);
    // WPA3 only: listed, but not joinable
    let sae = rsn_body(4, &[4], &[8], 0xc0);
    let mut b4 = bss(b"new", 1, Some(&sae), false, false);
    b4.bssid = [0x02, 0, 0, 0, 0, 0x0a];
    t.add(b4, Some(-60), 1);
    let s = ctl::list(&t);
    let lines: Vec<&str> = s.lines().collect();
    assert_eq!(lines[0], "v=1");
    assert_eq!(lines[1], format!("bss 02:11:22:33:44:55 6 -48 1 0 188 1 0 {}", hexs(b"home")));
    // the newline in the SSID cannot break the line: the SSID is hex
    assert_eq!(lines[2], format!("bss 02:00:00:00:00:07 36 -71 0 0 0 1 0 {}", hexs(b"Caf\xc3\xa9 \n")));
    assert_eq!(lines[3], "bss 02:00:00:00:00:09 11 -100 1 0 188 1 0 -");
    assert_eq!(lines[4], format!("bss 02:00:00:00:00:0a 1 -60 1 0 488 0 0 {}", hexs(b"new")));
    assert_eq!(lines[5], "end 4");
    assert_eq!(lines.len(), 6);
    // every line has the same number of fields (the C reader splits on spaces)
    for l in &lines[1..5] {
        assert_eq!(l.split(' ').count(), 10, "{}", l);
    }
    // an empty table
    assert_eq!(ctl::list(&scan::Table::default()), "v=1\nend 0\n");
}

#[test]
fn info_lines() {
    let wpa2 = rsn_body(4, &[4], &[2], 0);
    let b = bss(b"home", 6, Some(&wpa2), false, false);
    let i = ctl::Info {
        state: 5,
        mac: Some([0x98, 0x48, 0x27, 1, 2, 3]),
        scanning: false,
        last_scan: Some(12),
        link: "authorized",
        bss: Some(&b),
        channel: 6,
        signal: Some(-51),
        generation: 3,
        target: Some(b"home"),
        from_conf: true,
        need_key: false,
        psk_for: Some(b"home"),
        tx_kbps: ctl::rate_kbps(0x13, true),
        connected_s: 40,
        error: "",
        ..ctl::Info::default() // w24-w: caps, akm, pmf, sae_fallback
    };
    let s = ctl::info(&i);
    let want = format!(
        "v=1\nstate=5\nadapter=1\nmac=98:48:27:01:02:03\nscanning=0\nlast_scan=12\nlink=authorized\nssid={h}\nbssid=02:11:22:33:44:55\nchannel=6\nsignal=-51\nsecurity=wpa2-psk\nflags=1 0 188\nconnected_s=40\ncountry=00\ncoex=wifi-only\ngen=3\ntarget={h}\nfrom_conf=1\nneed_key=0\npsk_for={h}\ntx_kbps=72222\n",
        h = hexs(b"home")
    );
    assert_eq!(s, want);
    // no adapter, an error with a newline and a long text: one line of at most 200 bytes
    let long = "x".repeat(300);
    let err = format!("bad\nline {}", long);
    let i = ctl::Info { state: 0, link: "idle", error: &err, ..ctl::Info::default() };
    let s = ctl::info(&i);
    assert!(s.contains("adapter=0\n"));
    assert!(!s.contains("mac="));
    assert!(!s.contains("ssid="));
    let e = s.lines().find(|l| l.starts_with("error=")).unwrap();
    assert!(e.starts_with("error=bad line xxx"));
    assert_eq!(e.len(), "error=".len() + 200);
    assert_eq!(s.lines().filter(|l| l.starts_with("error=")).count(), 1);
    // multi-byte characters are not cut in half
    let err = "é".repeat(150);
    let e = ctl::one_line(&err);
    assert_eq!(e.len(), 200);
    assert!(e.chars().all(|c| c == 'é'));
}

#[test]
fn info_never_carries_secrets() {
    // the Info record has no field for a PMK or passphrase; psk_for names the SSID only
    let i = ctl::Info { state: 6, link: "idle", need_key: true, target: Some(b"home"), error: "the network is secured (WPA2-PSK): a passphrase is needed", ..ctl::Info::default() };
    let s = ctl::info(&i);
    assert!(s.contains("state=6\n"));
    assert!(s.contains("need_key=1\n"));
    assert!(!s.contains("psk_for"));
}

#[test]
fn rates_in_kbps() {
    assert_eq!(ctl::rate_kbps(0, false), 1000);
    assert_eq!(ctl::rate_kbps(11, false), 54000);
    assert_eq!(ctl::rate_kbps(12, false), 6500);
    assert_eq!(ctl::rate_kbps(19, false), 65000);
    assert_eq!(ctl::rate_kbps(19, true), 72222);
    assert_eq!(ctl::rate_kbps(0x2c, false), 0);
}

// ---------------------------------------------------------------------------------------
// plan.rs: wifi.conf follow-up (the NUC bug of 2026-12-21)
// ---------------------------------------------------------------------------------------

fn d(n: u8) -> Option<[u8; 32]> {
    Some([n; 32])
}

/// Review 2 L-6: a text the file is followed by counts after two equal reads, the first read
/// too: the first answer is "nothing yet", the second the real one.
fn read2(p: &mut Plan, dg: Option<[u8; 32]>, ssid: Option<Vec<u8>>) -> Conf {
    assert_eq!(p.conf_read(dg, ssid.clone()), Conf::Same { fresh: false });
    assert!(p.conf_unsettled());
    p.conf_read(dg, ssid)
}

/// The file names A; the driver joins A; the file is edited to name B: A is left and B
/// joined (before: A was hunted for ever, the file never read again while A was wanted).
#[test]
fn conf_edit_replaces_the_network_taken_from_it() {
    let mut p = Plan::default();
    assert!(p.conf_due(0, true, false, false));
    assert_eq!(read2(&mut p, d(1), Some(b"A".to_vec())), Conf::New);
    assert_eq!(p.next(0, true, false), Act::Scan(b"A".to_vec()));
    assert_eq!(p.next(500, true, false), Act::Join(b"A".to_vec()));
    p.tried(500);
    // joined to A: the file is still read every CONF_TICKS (it was not before)
    assert!(p.conf_due(CONF_TICKS, false, false, false), "a network from the file: read again while joined");
    assert!(!p.conf_due(CONF_TICKS + 1, false, false, false));
    // unchanged: nothing
    assert_eq!(p.conf_read(d(1), Some(b"A".to_vec())), Conf::Same { fresh: false });
    assert_eq!(p.target.as_deref(), Some(&b"A"[..]));
    // edited to B: replace (once the new text reads the same twice, review 1 M5)
    assert!(p.conf_due(2 * CONF_TICKS, false, false, false));
    assert_eq!(p.conf_read(d(2), Some(b"B".to_vec())), Conf::Same { fresh: false });
    assert!(p.conf_unsettled());
    assert!(!p.conf_due(2 * CONF_TICKS + CONF_CONFIRM_TICKS - 1, false, false, false));
    assert!(p.conf_due(2 * CONF_TICKS + CONF_CONFIRM_TICKS, false, false, false), "confirmed soon, not CONF_TICKS later");
    assert_eq!(p.conf_read(d(2), Some(b"B".to_vec())), Conf::Replace);
    assert!(!p.conf_unsettled());
    assert_eq!(p.target.as_deref(), Some(&b"B"[..]));
    assert!(p.from_conf);
    // (the caller left A: idle now) B is joined at once, not after REJOIN_TICKS
    assert_eq!(p.next(2 * CONF_TICKS, true, false), Act::Scan(b"B".to_vec()));
    // edited again, same SSID (another psk=): no replacement, but fresh (psk= taken again)
    assert_eq!(p.conf_read(d(3), Some(b"B".to_vec())), Conf::Same { fresh: false });
    assert_eq!(p.conf_read(d(3), Some(b"B".to_vec())), Conf::Same { fresh: true });
    assert_eq!(p.target.as_deref(), Some(&b"B"[..]));
}

/// While hunting A (not in range) the file is edited to B: B is hunted (the NUC case).
#[test]
fn conf_edit_while_hunting() {
    let mut p = Plan::default();
    p.conf_due(0, true, false, false);
    read2(&mut p, d(1), Some(b"A".to_vec()));
    assert_eq!(p.next(0, true, false), Act::Scan(b"A".to_vec()));
    // the scan did not find A: tried, idle, the join waits REJOIN_TICKS
    assert_eq!(p.next(500, true, false), Act::Join(b"A".to_vec()));
    p.tried(500);
    assert!(p.conf_due(CONF_TICKS, true, false, false));
    p.conf_read(d(2), Some(b"B".to_vec()));
    assert_eq!(p.conf_read(d(2), Some(b"B".to_vec())), Conf::Replace);
    assert_eq!(p.next(CONF_TICKS, true, false), Act::Scan(b"B".to_vec()));
}

/// The file loses its ssid= line (or is removed): the network taken from it is dropped.
#[test]
fn conf_removed_drops_the_network() {
    let mut p = Plan::default();
    p.conf_due(0, true, false, false);
    read2(&mut p, d(1), Some(b"A".to_vec()));
    p.next(0, true, false);
    p.next(1, true, false);
    p.tried(1);
    assert!(p.conf_due(CONF_TICKS, false, false, false));
    assert_eq!(p.conf_read(None, None), Conf::Same { fresh: false }, "missing once: not yet");
    assert_eq!(p.conf_read(None, None), Conf::Dropped);
    assert_eq!(p.target, None);
    assert!(!p.from_conf);
    assert_eq!(p.next(100_000, true, false), Act::Nothing);
    // the file comes back: followed again
    assert!(p.conf_due(100_000, true, false, false));
    assert_eq!(read2(&mut p, d(4), Some(b"C".to_vec())), Conf::New);
    assert_eq!(p.target.as_deref(), Some(&b"C"[..]));
    // a file without ssid= (only comments) drops it too
    p.conf_read(d(5), None);
    assert_eq!(p.conf_read(d(5), None), Conf::Dropped);
}

/// An unplug forgets the network taken from the file; the next adapter reads it afresh.
#[test]
fn conf_unplug_resets_conf_state() {
    let mut p = Plan::default();
    p.conf_due(0, true, false, false);
    read2(&mut p, d(1), Some(b"A".to_vec()));
    p.adapter_gone();
    assert_eq!(p.target, None, "the conf network goes with the adapter");
    assert!(!p.from_conf);
    assert_eq!(p.conf_digest, None);
    p.adapter_ready();
    assert!(p.conf_due(5, true, false, false), "read at once for the new adapter");
    // the file was edited while unplugged: B (no Replace needed: nothing is wanted)
    assert_eq!(read2(&mut p, d(2), Some(b"B".to_vec())), Conf::New);
    assert_eq!(p.next(5, true, false), Act::Scan(b"B".to_vec()));
    // even the same, unchanged file is followed again after an unplug
    let mut p = Plan::default();
    p.conf_due(0, true, false, false);
    read2(&mut p, d(1), Some(b"A".to_vec()));
    p.adapter_gone();
    p.adapter_ready();
    assert!(p.conf_due(1, true, false, false));
    assert_eq!(read2(&mut p, d(1), Some(b"A".to_vec())), Conf::New);
}

/// `wifi connect` (and the stand-in's connect) wins over the file; the file never replaces it
/// and an unplug keeps it.
#[test]
fn conf_never_overrides_a_manual_connect() {
    let mut p = Plan::default();
    p.conf_due(0, true, false, false);
    read2(&mut p, d(1), Some(b"A".to_vec()));
    p.connect(b"M".to_vec(), true);
    assert!(!p.from_conf);
    assert!(!p.conf_due(CONF_TICKS * 5, true, false, false), "a manual network: the file is not read");
    // even if a read happens, a changed file does not replace a manual network
    assert_eq!(p.conf_read(d(2), Some(b"B".to_vec())), Conf::Same { fresh: true });
    assert_eq!(p.conf_read(None, None), Conf::Same { fresh: true });
    assert_eq!(p.target.as_deref(), Some(&b"M"[..]));
    p.adapter_gone();
    assert_eq!(p.target.as_deref(), Some(&b"M"[..]), "a manual network outlives an unplug (as before)");
    // wifi disconnect: the file is not followed until the next connect
    p.disconnect();
    assert!(!p.conf_due(CONF_TICKS * 9, true, false, false));
    assert_eq!(p.conf_read(d(7), Some(b"B".to_vec())), Conf::Same { fresh: true });
    assert_eq!(p.target, None);
}

/// No read is done while scanning or while a join waits; nothing new while another join runs.
#[test]
fn conf_due_rules() {
    let mut p = Plan::default();
    assert!(!p.conf_due(0, true, true, false), "not while scanning");
    assert!(!p.conf_due(0, false, false, false), "nothing wanted and a join runs: not now");
    assert!(p.conf_due(0, true, false, false));
    read2(&mut p, d(1), Some(b"A".to_vec()));
    p.next(CONF_TICKS, true, false); // a join waits (want)
    assert!(!p.conf_due(CONF_TICKS, true, false, false), "not while a join waits to start");
}

/// Review 1 M5: an editor that truncates wifi.conf and then writes it: the read between
/// (empty, or half written) must not drop or replace the network taken from it.
#[test]
fn conf_truncated_file_does_not_drop_the_link() {
    let mut p = Plan::default();
    p.conf_due(0, true, false, false);
    assert_eq!(read2(&mut p, d(1), Some(b"Home".to_vec())), Conf::New);
    p.next(0, true, false);
    p.next(1, true, false);
    p.tried(1);
    // read while empty (its digest d(9), no ssid=): nothing yet
    assert_eq!(p.conf_read(d(9), None), Conf::Same { fresh: false });
    assert_eq!(p.target.as_deref(), Some(&b"Home"[..]));
    assert!(p.from_conf);
    // the editor wrote the same text back: settled, nothing happened
    assert_eq!(p.conf_read(d(1), Some(b"Home".to_vec())), Conf::Same { fresh: false });
    assert!(!p.conf_unsettled());
    assert_eq!(p.target.as_deref(), Some(&b"Home"[..]));
    // half written (an SSID cut short "Ho"), then the new full text (another psk=): the cut
    // one never counts, the full one after its second read (fresh: psk= taken again)
    assert_eq!(p.conf_read(d(10), Some(b"Ho".to_vec())), Conf::Same { fresh: false });
    assert_eq!(p.conf_read(d(11), Some(b"Home".to_vec())), Conf::Same { fresh: false });
    assert!(p.conf_unsettled());
    assert_eq!(p.conf_read(d(11), Some(b"Home".to_vec())), Conf::Same { fresh: true });
    assert_eq!(p.target.as_deref(), Some(&b"Home"[..]));
    // missing for a moment (rm, then a new file): not dropped
    assert_eq!(p.conf_read(None, None), Conf::Same { fresh: false });
    assert_eq!(p.conf_read(d(11), Some(b"Home".to_vec())), Conf::Same { fresh: false });
    assert_eq!(p.target.as_deref(), Some(&b"Home"[..]));
    // an unplug forgets a pending text
    p.conf_read(d(12), None);
    p.adapter_gone();
    assert!(!p.conf_unsettled());
}

/// Review 2 L-6: the first read needs a second one too (a half-written first file is never
/// joined), 2 s later, not CONF_TICKS; a half-written text then the full one: only the full
/// one is joined.
#[test]
fn conf_first_read_is_confirmed() {
    let mut p = Plan::default();
    assert!(p.conf_due(0, true, false, false));
    assert_eq!(p.conf_read(d(1), Some(b"Ho".to_vec())), Conf::Same { fresh: false });
    assert_eq!(p.target, None);
    assert!(!p.conf_due(CONF_CONFIRM_TICKS - 1, true, false, false));
    assert!(p.conf_due(CONF_CONFIRM_TICKS, true, false, false));
    assert_eq!(p.conf_read(d(2), Some(b"Home".to_vec())), Conf::Same { fresh: false });
    assert!(p.conf_due(2 * CONF_CONFIRM_TICKS, true, false, false));
    assert_eq!(p.conf_read(d(2), Some(b"Home".to_vec())), Conf::New);
    assert_eq!(p.target.as_deref(), Some(&b"Home"[..]));
    assert!(!p.conf_unsettled());
}

/// Review 2 L-5: `wifi connect` forgets a text waiting to be confirmed; a manual network's
/// file reads count at once (the file is not followed then).
#[test]
fn conf_connect_clears_pending() {
    let mut p = Plan::default();
    p.conf_due(0, true, false, false);
    p.conf_read(d(1), Some(b"A".to_vec()));
    assert!(p.conf_unsettled());
    p.connect(b"M".to_vec(), true);
    assert!(!p.conf_unsettled());
    assert_eq!(p.conf_read(d(2), Some(b"B".to_vec())), Conf::Same { fresh: true });
    assert_eq!(p.target.as_deref(), Some(&b"M"[..]));
}
