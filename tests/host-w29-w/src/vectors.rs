//! Group 29-W: the driver's SAE and AKM 8 code against vectors made by hostapd 2.11 for both
//! ends of each exchange (`vectors/hostapd-2.11.txt`, from `tools/wifi/hostap-interop.sh
//! vectors`): 40 SAE exchanges (20 hunting and pecking, 20 hash-to-element) with random
//! made-up SSIDs, passwords and addresses, each with an AKM 8 PTK and EAPOL-Key MIC.
//!
//! For each exchange the station's commit is rebuilt from hostapd's rand and mask: its
//! scalar and element must be hostapd's bytes; hostapd's AP commit must give our confirm
//! byte for byte; hostapd's AP confirm must check; KCK, PMK and PMKID must agree.

use crate::*;
use std::collections::HashMap;

const FILE: &str = include_str!("../vectors/hostapd-2.11.txt");

fn hex(s: &str) -> Vec<u8> {
    assert!(s.len() % 2 == 0, "odd hex {}", s);
    (0..s.len() / 2).map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap()).collect()
}

fn arr<const N: usize>(v: &[u8]) -> [u8; N] {
    v.try_into().unwrap_or_else(|_| panic!("want {} bytes, got {}", N, v.len()))
}

fn cases(kind: &str) -> Vec<HashMap<String, String>> {
    FILE.lines()
        .filter(|l| l.split(' ').next() == Some(kind))
        .map(|l| l.split(' ').skip(1).filter_map(|kv| kv.split_once('=')).map(|(k, v)| (k.to_string(), v.to_string())).collect())
        .collect()
}

fn auth(seq: u16, status: u16, rest: &[u8]) -> Vec<u8> {
    let mut b = vec![3, 0];
    b.extend_from_slice(&seq.to_le_bytes());
    b.extend_from_slice(&status.to_le_bytes());
    b.extend_from_slice(rest);
    b
}

#[test]
fn hostapd_vectors_present() {
    let s = cases("sae");
    assert_eq!(s.len(), 40);
    assert_eq!(s.iter().filter(|c| c["method"] == "h2e").count(), 20);
    assert_eq!(cases("ptk").len(), 40);
}

#[test]
fn sae_matches_hostapd_both_methods() {
    for (i, c) in cases("sae").iter().enumerate() {
        let h2e = c["method"] == "h2e";
        let (ssid, pw) = (hex(&c["ssid"]), hex(&c["pass"]));
        let sta: [u8; 6] = arr(&hex(&c["sta"]));
        let ap: [u8; 6] = arr(&hex(&c["ap"]));
        let pwe = if h2e {
            let pt = sae::derive_pt(&ssid, &pw, None).expect("PT");
            sae::pwe_from_pt(&pt, &sta, &ap).expect("PWE from PT")
        } else {
            sae::pwe_hnp(&sta, &ap, &pw).expect("hunting and pecking")
        };
        let rand = sae::scalar_from(&hex(&c["sta_rand"])).unwrap();
        let mask = sae::scalar_from(&hex(&c["mask"])).unwrap();
        let commit = sae::Commit::new(&pwe, rand, mask).expect("commit");
        let mut s = sae::Sae::with_commit(sta, ap, pwe, commit, h2e);
        assert_eq!(s.commit_fields(), hex(&c["sta_commit"]), "case {} ({}): our commit is hostapd's", i, c["method"]);
        let st = if h2e { sae::STATUS_H2E } else { 0 };
        let step = s.on_frame(&auth(1, st, &hex(&c["ap_commit"])));
        let sae::Step::Send(conf) = step else { panic!("case {}: hostapd's commit taken: {:?}", i, step) };
        assert_eq!(&conf[..6], &[3, 0, 2, 0, 0, 0]);
        assert_eq!(conf[6..], hex(&c["sta_confirm"])[..], "case {} ({}): our confirm is hostapd's", i, c["method"]);
        assert_eq!(s.on_frame(&auth(2, 0, &hex(&c["ap_confirm"]))), sae::Step::Done, "case {}: hostapd's confirm checks", i);
        let k = s.keys.as_ref().unwrap();
        assert_eq!(k.kck[..], hex(&c["kck"])[..], "case {} KCK", i);
        assert_eq!(k.pmk[..], hex(&c["pmk"])[..], "case {} PMK", i);
        assert_eq!(k.pmkid[..], hex(&c["pmkid"])[..], "case {} PMKID", i);
    }
}

#[test]
fn sae_hostapd_confirm_with_another_password_does_not_check() {
    // hostapd's confirm against a station with another password: never Done
    for c in cases("sae").iter().take(6) {
        let h2e = c["method"] == "h2e";
        let (ssid, mut pw) = (hex(&c["ssid"]), hex(&c["pass"]));
        pw[0] ^= 1;
        let sta: [u8; 6] = arr(&hex(&c["sta"]));
        let ap: [u8; 6] = arr(&hex(&c["ap"]));
        let pwe = if h2e { sae::pwe_from_pt(&sae::derive_pt(&ssid, &pw, None).unwrap(), &sta, &ap).unwrap() } else { sae::pwe_hnp(&sta, &ap, &pw).unwrap() };
        let commit = sae::Commit::new(&pwe, sae::scalar_from(&hex(&c["sta_rand"])).unwrap(), sae::scalar_from(&hex(&c["mask"])).unwrap()).unwrap();
        let mut s = sae::Sae::with_commit(sta, ap, pwe, commit, h2e);
        let st = if h2e { sae::STATUS_H2E } else { 0 };
        assert!(matches!(s.on_frame(&auth(1, st, &hex(&c["ap_commit"]))), sae::Step::Send(_)));
        assert_eq!(s.on_frame(&auth(2, 0, &hex(&c["ap_confirm"]))), sae::Step::Nothing);
        assert!(s.keys.is_none());
        assert_eq!(s.bad_confirms, 1);
    }
}

#[test]
fn akm8_ptk_and_mic_match_hostapd() {
    for (i, c) in cases("ptk").iter().enumerate() {
        let ptk = eapol::derive_ptk_sha256(&arr(&hex(&c["pmk"])), &arr(&hex(&c["aa"])), &arr(&hex(&c["spa"])), &arr(&hex(&c["anonce"])), &arr(&hex(&c["snonce"])));
        assert_eq!(ptk.kck[..], hex(&c["kck"])[..], "case {} KCK", i);
        assert_eq!(ptk.kek[..], hex(&c["kek"])[..], "case {} KEK", i);
        assert_eq!(ptk.tk[..], hex(&c["tk"])[..], "case {} TK", i);
        assert_eq!(eapol::mic_cmac(&ptk.kck, &hex(&c["frame"]))[..], hex(&c["mic"])[..], "case {} MIC", i);
    }
}
