//! Group 24-W's tests: WPA3-SAE and PMF in the Wi-Fi driver (step W4).
#![allow(clippy::all)]

use crate::kdf;
use crate::pmf;
use crate::sae;

pub fn unhex(s: &str) -> Vec<u8> {
    let s: Vec<u8> = s.bytes().filter(|c| c.is_ascii_hexdigit()).collect();
    s.chunks(2).map(|c| u8::from_str_radix(core::str::from_utf8(c).unwrap(), 16).unwrap()).collect()
}

pub fn hexs(b: &[u8]) -> String {
    b.iter().map(|x| format!("{:02x}", x)).collect()
}

// ---------------------------------------------------------------------------------------
// HMAC-SHA256, HKDF, KDF, CMAC
// ---------------------------------------------------------------------------------------

#[test]
fn hmac_sha256_rfc4231() {
    // test case 1
    let k = [0x0bu8; 20];
    assert_eq!(hexs(&kdf::hmac_sha256(&k, &[b"Hi There"])), "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7");
    // test case 2, the message in two parts
    assert_eq!(hexs(&kdf::hmac_sha256(b"Jefe", &[b"what do ya want ", b"for nothing?"])), "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843");
    // test case 6: a key longer than a block
    let k = [0xaau8; 131];
    assert_eq!(hexs(&kdf::hmac_sha256(&k, &[b"Test Using Larger Than Block-Size Key - Hash Key First"])), "60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54");
}

#[test]
fn sha256_streaming_matches_digest() {
    let data: Vec<u8> = (0..1000u32).map(|i| (i * 7 + 3) as u8).collect();
    for cut in [0usize, 1, 55, 56, 63, 64, 65, 127, 128, 999, 1000] {
        let mut h = crate::sha256::Sha256::new();
        h.update(&data[..cut]);
        h.update(&data[cut..]);
        assert_eq!(h.finish(), crate::sha256::digest(&data), "cut {}", cut);
    }
    for n in 0..200 {
        let mut h = crate::sha256::Sha256::new();
        for b in &data[..n] {
            h.update(&[*b]);
        }
        assert_eq!(h.finish(), crate::sha256::digest(&data[..n]), "n {}", n);
    }
}

#[test]
fn hkdf_rfc5869_case1() {
    let ikm = [0x0bu8; 22];
    let salt = unhex("000102030405060708090a0b0c");
    let info = unhex("f0f1f2f3f4f5f6f7f8f9");
    let prk = kdf::hkdf_extract(&salt, &[&ikm]);
    assert_eq!(hexs(&prk), "077709362c2e32df0ddc3f0dc47bba6390b6c73bb50f9c3122ec844ad7c2b3e5");
    let mut okm = [0u8; 42];
    kdf::hkdf_expand(&prk, &info, &mut okm);
    assert_eq!(hexs(&okm), "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865");
}

#[test]
fn cmac_rfc4493() {
    let k: [u8; 16] = unhex("2b7e151628aed2a6abf7158809cf4f3c").try_into().unwrap();
    let m = unhex("6bc1bee22e409f96e93d7e117393172aae2d8a571e03ac9c9eb76fac45af8e5130c81c46a35ce411e5fbc1191a0a52eff69f2445df4f9b17ad2b417be66c3710");
    assert_eq!(hexs(&kdf::cmac(&k, &[])), "bb1d6929e95937287fa37d129b756746");
    assert_eq!(hexs(&kdf::cmac(&k, &[&m[..16]])), "070a16b46b4d4144f79bdd9dd04a287c");
    assert_eq!(hexs(&kdf::cmac(&k, &[&m[..40]])), "dfa66747de9ae63030ca32611497c827");
    assert_eq!(hexs(&kdf::cmac(&k, &[&m[..64]])), "51f0bebf7e3b9d92fc49741779363cfe");
    // pieces of any size give the same MAC
    for cut in [0usize, 1, 15, 16, 17, 33, 40] {
        assert_eq!(kdf::cmac(&k, &[&m[..cut], &m[cut..40]]), kdf::cmac(&k, &[&m[..40]]));
    }
}

#[test]
fn kdf_sha256_is_hmac_per_block() {
    // KDF-SHA256 with 384 bits = two HMAC blocks (i = 1, 2), the length 384 little-endian
    let key = [7u8; 32];
    let mut out = [0u8; 48];
    kdf::kdf_sha256(&key, b"Pairwise key expansion", b"ctx", 384, &mut out);
    let len = 384u16.to_le_bytes();
    let b1 = kdf::hmac_sha256(&key, &[&1u16.to_le_bytes(), b"Pairwise key expansion", b"ctx", &len]);
    let b2 = kdf::hmac_sha256(&key, &[&2u16.to_le_bytes(), b"Pairwise key expansion", b"ctx", &len]);
    assert_eq!(&out[..32], &b1);
    assert_eq!(&out[32..], &b2[..16]);
}

// ---------------------------------------------------------------------------------------
// SAE: IEEE Std 802.11-2020 Annex J.10 (the values hostapd's sae_tests checks)
// ---------------------------------------------------------------------------------------

pub const J10_ADDR1: [u8; 6] = [0x4d, 0x3f, 0x2f, 0xff, 0xe3, 0x87];
pub const J10_ADDR2: [u8; 6] = [0xa5, 0xd8, 0xaa, 0x95, 0x8e, 0x3c];
pub const J10_PW: &[u8] = b"mekmitasdigoat";

fn j10_commit() -> (p256::AffinePoint, sae::Commit) {
    let pwe = sae::pwe_hnp(&J10_ADDR1, &J10_ADDR2, J10_PW).unwrap();
    let rand = sae::scalar_from(&unhex("992465fd3daa3c60aa6565b7f62a2a7f2e12dd12f198faf4fbed89d7ff1ace94")).unwrap();
    let mask = sae::scalar_from(&unhex("9507a90f777a044d6a0830b91ea3d5dd70bece44e1acffb86983b5e1bf9fb322")).unwrap();
    (pwe, sae::Commit::new(&pwe, rand, mask).unwrap())
}

const J10_LOCAL_COMMIT: &str = "13002e2c0f0db52440ad146d967114ce005ce1eab0aa2c2e5c2871b774f6c2575c65d5ad9e00829707aa36ba8b859738fc961d08243505f47c035376d7ac4bc8d7b95083bf43827d0fc31ed778dd3671fd21a46d1091d64b6f9a1e1272621325dbe1";
const J10_PEER_COMMIT: &str = "1300591b96f3397fb945100848e7b550543b6720d88337ee93fc49fd6df7e08b5223e71b9bb048d3873f20556953a96c91536fd8ee6ca9b4a68a148b056a909be03e83ae208f60f8ef5537858074db0668703239986299 9b511e0a1552a5fea317c2";

#[test]
fn sae_hunting_and_pecking_commit_annex_j10() {
    let (pwe, c) = j10_commit();
    let s = sae::Sae::with_commit(J10_ADDR1, J10_ADDR2, pwe, c, false);
    assert_eq!(hexs(&s.commit_fields()), J10_LOCAL_COMMIT);
    // the address order does not matter for the password element
    assert_eq!(sae::pwe_hnp(&J10_ADDR2, &J10_ADDR1, J10_PW).unwrap(), pwe);
}

#[test]
fn sae_keys_annex_j10() {
    let (pwe, c) = j10_commit();
    let peer = unhex(J10_PEER_COMMIT);
    let k = sae::process(&c, &pwe, &peer[2..34], &peer[34..98]).unwrap();
    assert_eq!(hexs(&k.kck), "1e733f6d9bd5325628730433883 1b09a39406d121017073a5c30db36f36cb81a".replace(' ', ""));
    assert_eq!(hexs(&k.pmk), "4e4dfab1a2dd8ac1a91790f953faaa452ae5c6873ab75b63605ba663f8a7fe59");
    assert_eq!(hexs(&k.pmkid), "8747a600eea3f9f22475df58ca1e5498");
}

#[test]
fn sae_h2e_pt_and_pwe_vector() {
    // hostapd's sae_tests: SSID "byteme", the password, identifier "psk4internet"
    let pt = sae::derive_pt(b"byteme", J10_PW, Some(b"psk4internet")).unwrap();
    let a: [u8; 6] = [0x00, 0x09, 0x5b, 0x66, 0xec, 0x1e];
    let b: [u8; 6] = [0x00, 0x0b, 0x6b, 0xd9, 0x02, 0x46];
    let pwe = sae::pwe_from_pt(&pt, &a, &b).unwrap();
    let e = sae::point_bytes(&pwe).unwrap();
    assert_eq!(hexs(&e[..32]), "c93049b9e64000f848201649e999f2b5c22dea69b5632c9df4d633b8aa1f6c1e");
    assert_eq!(hexs(&e[32..]), "73634e94b53d82e7383a8d258199d9dc1a5ee8269d060382ccbf33e614ff59a0");
    assert_eq!(sae::pwe_from_pt(&pt, &b, &a).unwrap(), pwe);
}

#[test]
fn sae_rejects_bad_peer_commits() {
    let (pwe, c) = j10_commit();
    let peer = unhex(J10_PEER_COMMIT);
    // scalar 0, 1, r, all ones
    for s in [vec![0u8; 32], { let mut v = vec![0u8; 32]; v[31] = 1; v }, sae::ORDER.to_vec(), vec![0xff; 32]] {
        assert!(sae::process(&c, &pwe, &s, &peer[34..98]).is_err());
    }
    // an element off the curve
    let mut e = peer[34..98].to_vec();
    e[63] ^= 1;
    assert!(sae::process(&c, &pwe, &peer[2..34], &e).is_err());
    // our own commit reflected
    assert!(sae::process(&c, &pwe, &c.scalar_bytes(), &c.element_bytes()).is_err());
}

/// Both ends of an exchange with this code (the station's [`sae::Sae`] and a peer built
/// from the same functions): the same PMK, and each confirm checks.
#[test]
fn sae_two_ends_agree_hnp_and_h2e() {
    let me = [2, 0, 0, 0, 0, 1];
    let ap = [2, 0, 0, 0, 0, 2];
    for h2e in [false, true] {
        let mut seed = 1u64;
        let mut rng = move |b: &mut [u8]| {
            for x in b.iter_mut() {
                seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
                *x = (seed >> 33) as u8;
            }
        };
        let pt = sae::derive_pt(b"home", b"correct horse", None).unwrap();
        let mut sta = sae::Sae::new(me, ap, b"correct horse", if h2e { Some(&pt) } else { None }, &mut rng).unwrap();
        let mut peer = sae::Sae::new(ap, me, b"correct horse", if h2e { Some(&pt) } else { None }, &mut rng).unwrap();
        let c1 = sta.commit_frame();
        let c2 = peer.commit_frame();
        assert_eq!(u16::from_le_bytes([c1[4], c1[5]]), if h2e { sae::STATUS_H2E } else { 0 });
        let sae::Step::Send(conf_sta) = sta.on_frame(&c2) else { panic!() };
        let sae::Step::Send(conf_peer) = peer.on_frame(&c1) else { panic!() };
        assert_eq!(peer.on_frame(&conf_sta), sae::Step::Done);
        assert_eq!(sta.on_frame(&conf_peer), sae::Step::Done);
        assert_eq!(sta.keys.as_ref().unwrap().pmk, peer.keys.as_ref().unwrap().pmk);
        assert_eq!(sta.keys.as_ref().unwrap().pmkid, peer.keys.as_ref().unwrap().pmkid);
    }
}

#[test]
fn sae_wrong_password_confirm_does_not_check() {
    let me = [2, 0, 0, 0, 0, 1];
    let ap = [2, 0, 0, 0, 0, 2];
    let mut seed = 9u64;
    let mut rng = move |b: &mut [u8]| {
        for x in b.iter_mut() {
            seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
            *x = (seed >> 33) as u8;
        }
    };
    let mut sta = sae::Sae::new(me, ap, b"password one", None, &mut rng).unwrap();
    let mut peer = sae::Sae::new(ap, me, b"password two", None, &mut rng).unwrap();
    let c1 = sta.commit_frame();
    let c2 = peer.commit_frame();
    let sae::Step::Send(conf_sta) = sta.on_frame(&c2) else { panic!() };
    let sae::Step::Send(conf_peer) = peer.on_frame(&c1) else { panic!() };
    assert_eq!(peer.on_frame(&conf_sta), sae::Step::Nothing);
    assert_eq!(sta.on_frame(&conf_peer), sae::Step::Nothing);
    assert_eq!(sta.phase, sae::Phase::Confirmed);
}

#[test]
fn sae_anti_clogging_token_hnp_and_h2e() {
    let me = [2, 0, 0, 0, 0, 1];
    let ap = [2, 0, 0, 0, 0, 2];
    let mut rng = |b: &mut [u8]| b.iter_mut().enumerate().for_each(|(i, x)| *x = (i * 37 + 11) as u8);
    // hunting and pecking: the token right after the group, before the scalar
    let mut s = sae::Sae::new(me, ap, b"password one", None, &mut rng).unwrap();
    let mut req = vec![3, 0, 1, 0, 76, 0, 19, 0];
    req.extend_from_slice(b"TOKEN-0123");
    let sae::Step::Send(c) = s.on_frame(&req) else { panic!() };
    assert_eq!(&c[6..8], &[19, 0]);
    assert_eq!(&c[8..18], b"TOKEN-0123");
    assert_eq!(c.len(), 6 + 2 + 10 + 96);
    // H2E: the token in its container element after the element
    let pt = sae::derive_pt(b"home", b"password one", None).unwrap();
    let mut s = sae::Sae::new(me, ap, b"password one", Some(&pt), &mut rng).unwrap();
    let mut req = vec![3, 0, 1, 0, 76, 0, 19, 0, 255, 11, 93];
    req.extend_from_slice(b"TOKEN-0123");
    let sae::Step::Send(c) = s.on_frame(&req) else { panic!() };
    assert_eq!(u16::from_le_bytes([c[4], c[5]]), sae::STATUS_H2E);
    assert_eq!(&c[8 + 96..], &[&[255u8, 11, 93][..], b"TOKEN-0123"].concat()[..]);
    // other groups' requests and empty tokens are ignored
    let mut s = sae::Sae::new(me, ap, b"password one", None, &mut rng).unwrap();
    assert_eq!(s.on_frame(&[3, 0, 1, 0, 76, 0, 20, 0, 1, 2]), sae::Step::Nothing);
    assert_eq!(s.on_frame(&[3, 0, 1, 0, 76, 0, 19, 0]), sae::Step::Nothing);
    // a refused group
    assert!(matches!(s.on_frame(&[3, 0, 1, 0, 77, 0, 19, 0]), sae::Step::Fail(_, 77)));
}

#[test]
fn sae_fuzz_frames_never_panic() {
    let me = [2, 0, 0, 0, 0, 1];
    let ap = [2, 0, 0, 0, 0, 2];
    let mut seed = 77u64;
    let mut next = move || {
        seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
        (seed >> 33) as u32
    };
    let mut rng = |b: &mut [u8]| b.iter_mut().enumerate().for_each(|(i, x)| *x = (i * 13 + 5) as u8);
    let mut s = sae::Sae::new(me, ap, b"pw", None, &mut rng).unwrap();
    let base = unhex(J10_PEER_COMMIT);
    for _ in 0..3000 {
        let n = (next() % 140) as usize;
        let mut f: Vec<u8> = vec![3, 0, (next() % 3) as u8, 0, [0u8, 76, 77, 126, 1][next() as usize % 5], 0];
        for i in 0..n {
            f.push(if i < base.len() && next() % 4 != 0 { base[i] } else { next() as u8 });
        }
        let _ = s.on_frame(&f);
    }
}

// ---------------------------------------------------------------------------------------
// PMF: BIP-CMAC-128, the IGTK KDE, robust frames, SA Query
// ---------------------------------------------------------------------------------------

/// A broadcast deauthentication (reason 7) from `bssid`.
pub fn bcast_deauth(bssid: [u8; 6]) -> Vec<u8> {
    let mut f = crate::sta::mgmt_header(crate::sta::FC_DEAUTH, &[0xff; 6], &bssid, &bssid);
    f.extend_from_slice(&7u16.to_le_bytes());
    f
}

#[test]
fn bip_cmac_matches_its_definition() {
    // BIP-CMAC-128 = AES-128-CMAC(IGTK, AAD || body with the MIC zeroed) truncated to 64 bits;
    // AAD = FC with Retry/PwrMgt/MoreData masked || A1 || A2 || A3 (IEEE 802.11-2020 12.5.4)
    let igtk: [u8; 16] = unhex("4ea9543e09cb7a2b8e2ad7d3a5e6f0c2").try_into().unwrap();
    let bssid = [0x02, 0x11, 0x22, 0x33, 0x44, 0x55];
    let mut f = bcast_deauth(bssid);
    f[1] |= 0x08 | 0x10 | 0x20; // retry, power management, more data: not covered
    let p = pmf::bip_protect(&igtk, 4, 0x1234, &f);
    let mut aad = vec![f[0], f[1] & !0x38];
    aad.extend_from_slice(&f[4..22]);
    let mut body = p[24..].to_vec();
    let n = body.len();
    body[n - 8..].fill(0);
    let want = kdf::cmac(&igtk, &[&aad, &body]);
    assert_eq!(&p[p.len() - 8..], &want[..8]);
    // the MMIE: id 76, len 16, key ID 4, IPN 0x1234 (6 bytes LE)
    assert_eq!(&p[26..36], &[76, 16, 4, 0, 0x34, 0x12, 0, 0, 0, 0]);
    let k = pmf::Igtk { id: 4, ipn: 0, key: igtk };
    assert_eq!(pmf::bip_check(&k, &p, 0), Some(0x1234));
    // replay, other key ID, bit flips
    assert_eq!(pmf::bip_check(&k, &p, 0x1234), None);
    let k5 = pmf::Igtk { id: 5, ipn: 0, key: igtk };
    assert_eq!(pmf::bip_check(&k5, &p, 0), None);
    for i in 0..p.len() {
        if i == 1 {
            continue;
        }
        let mut q = p.clone();
        q[i] ^= 0x01;
        if (2..4).contains(&i) || (22..24).contains(&i) {
            // duration and sequence control are outside the AAD
            assert_eq!(pmf::bip_check(&k, &q, 0), Some(0x1234), "byte {}", i);
        } else {
            assert_eq!(pmf::bip_check(&k, &q, 0), None, "byte {}", i);
        }
    }
}

#[test]
fn igtk_kde_parsing() {
    let mut b = vec![4, 0, 1, 2, 3, 4, 5, 6];
    b.extend_from_slice(&[9u8; 16]);
    let k = pmf::parse_igtk(&b).unwrap();
    assert_eq!((k.id, k.ipn, k.key), (4, 0x060504030201, [9u8; 16]));
    b[0] = 6;
    assert!(pmf::parse_igtk(&b).is_none());
    b[0] = 5;
    assert!(pmf::parse_igtk(&b[..23]).is_none());
    assert!(pmf::parse_igtk(&b).is_some());
}

#[test]
fn robust_frames() {
    let bssid = [2, 1, 1, 1, 1, 1];
    let me = [2, 2, 2, 2, 2, 2];
    assert!(pmf::robust(&bcast_deauth(bssid)));
    let mut a = crate::sta::mgmt_header(crate::sta::FC_ACTION, &me, &bssid, &bssid);
    a.push(3); // block ack
    assert!(pmf::robust(&a));
    a[24] = 4; // public
    assert!(!pmf::robust(&a));
    a[24] = 8; // SA Query
    assert!(pmf::robust(&a));
    let beacon = crate::sta::mgmt_header(crate::sta::FC_BEACON, &[0xff; 6], &bssid, &bssid);
    assert!(!pmf::robust(&beacon));
    let q = pmf::sa_query(&me, &bssid, pmf::SA_QUERY_REQUEST, [7, 9]);
    assert_eq!(&q[24..], &[8, 0, 7, 9]);
    assert_eq!(&q[4..10], &bssid);
}

#[test]
fn ccmp_management_frames_round_trip() {
    let tk = [0x5au8; 16];
    let bssid = [2, 1, 1, 1, 1, 1];
    let me = [2, 2, 2, 2, 2, 2];
    let mut a = crate::sta::mgmt_header(crate::sta::FC_ACTION, &bssid, &me, &bssid);
    a.extend_from_slice(&[8, 1, 7, 9]);
    let e = crate::crypto::ccmp_encrypt(&tk, &a, 5, 0).unwrap();
    assert_eq!(e[1] & 0x40, 0x40);
    assert_eq!(e.len(), a.len() + 16);
    let (p, pn, kid) = crate::crypto::ccmp_decrypt(&tk, &e).unwrap();
    assert_eq!((p, pn, kid), (a.clone(), 5, 0));
    // the management nonce flag: a data-frame nonce would not decrypt it
    let mut d = e.clone();
    d[24 + 8] ^= 1;
    assert!(crate::crypto::ccmp_decrypt(&tk, &d).is_none());
}
