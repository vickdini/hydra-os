//! AES-NI against FIPS-197 (appendix C) and IEEE 1619 (XTS-AES vectors 2, 3, 4 and 10, the
//! last two checked with OpenSSL by scratch/w31s_xts.py), every dm-crypt cipher on AES-NI
//! against the same cipher on the software AES, and crypt table lines with keyring keys.

use crate::dm::aesni::{self, NiKey};
use crate::dm::crypt::{self, Crypter};
use crate::dm::table::{self, Kind};

/// The tests that switch AES-NI off run one at a time (the switch is global).
static ONE: std::sync::Mutex<()> = std::sync::Mutex::new(());

fn one() -> std::sync::MutexGuard<'static, ()> {
    ONE.lock().unwrap_or_else(|e| e.into_inner())
}

fn unhex(s: &str) -> Vec<u8> {
    crypt::unhex(s).expect("hex")
}

fn vector(name: &str) -> Vec<u8> {
    let line = include_str!("vectors.txt").lines().find(|l| l.starts_with(&format!("{}=", name))).expect("vector");
    unhex(&line[name.len() + 1..])
}

fn have_ni() -> bool {
    aesni::set_available(true);
    let yes = aesni::available();
    if !yes {
        eprintln!("this CPU has no AES-NI: the AES-NI tests check nothing");
    }
    yes
}

/// A little PRNG for test data.
fn bytes(n: usize, seed: u64) -> Vec<u8> {
    let mut x = seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1;
    (0..n)
        .map(|_| {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            x as u8
        })
        .collect()
}

#[test]
fn fips197_appendix_c() {
    let _g = one();
    if !have_ni() {
        return;
    }
    let pt = unhex("00112233445566778899aabbccddeeff");
    for (key, ct) in [
        ("000102030405060708090a0b0c0d0e0f", "69c4e0d86a7b0430d8cdb78070b4c55a"),
        ("000102030405060708090a0b0c0d0e0f1011121314151617", "dda97ca4864cdfe06eaf70a0ec0d7191"),
        ("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f", "8ea2b7ca516745bfeafc49904b496089"),
    ] {
        let k = NiKey::new(&unhex(key)).unwrap();
        // 7 blocks: the four-block path and the one-block tail
        let mut buf: Vec<u8> = pt.iter().cycle().take(7 * 16).copied().collect();
        k.encrypt(&mut buf);
        for b in buf.chunks(16) {
            assert_eq!(b, &unhex(ct)[..], "key {}", key);
        }
        k.decrypt(&mut buf);
        for b in buf.chunks(16) {
            assert_eq!(b, &pt[..]);
        }
    }
    // FIPS-197 appendix B (key expansion of appendix A.1)
    let k = NiKey::new(&unhex("2b7e151628aed2a6abf7158809cf4f3c")).unwrap();
    let mut b = unhex("3243f6a8885a308d313198a2e0370734");
    k.encrypt(&mut b);
    assert_eq!(b, unhex("3925841d02dc09fbdc118597196a0b32"));
    assert!(NiKey::new(&[0u8; 20]).is_none());
}

/// XTS of one data unit: the tweak is E_K2(sequence number, little endian), the data key K1.
fn xts_unit(k1: &str, k2: &str, seq: u64, pt: &[u8]) -> Vec<u8> {
    let (a, b) = (NiKey::new(&unhex(k1)).unwrap(), NiKey::new(&unhex(k2)).unwrap());
    let mut t = [0u8; 16];
    t[..8].copy_from_slice(&seq.to_le_bytes());
    b.encrypt(&mut t);
    let mut buf = pt.to_vec();
    a.xts(&t, &mut buf, true);
    let mut back = buf.clone();
    a.xts(&t, &mut back, false);
    assert_eq!(back, pt, "XTS decrypts back");
    buf
}

#[test]
fn ieee1619_xts_vectors() {
    let _g = one();
    if !have_ni() {
        return;
    }
    let z = "00000000000000000000000000000000";
    assert_eq!(xts_unit(z, z, 0, &[0u8; 32]), unhex("917cf69ebd68b2ec9b9fe9a3eadda692cd43d2f59598ed858c02c2652fbf922e"), "vector 1");
    let p44 = [0x44u8; 32];
    assert_eq!(
        xts_unit("11111111111111111111111111111111", "22222222222222222222222222222222", 0x3333333333, &p44),
        unhex("c454185e6a16936e39334038acef838bfb186fff7480adc4289382ecd6d394f0"),
        "vector 2"
    );
    assert_eq!(
        xts_unit("fffefdfcfbfaf9f8f7f6f5f4f3f2f1f0", "22222222222222222222222222222222", 0x3333333333, &p44),
        unhex("af85336b597afc1a900b2eb21ec949d292df4c047e0b21532186a5971a227a89"),
        "vector 3"
    );
    let p512: Vec<u8> = (0..512).map(|i| (i % 256) as u8).collect();
    assert_eq!(xts_unit("27182818284590452353602874713526", "31415926535897932384626433832795", 0, &p512), vector("ieee1619_v4"), "vector 4");
    assert_eq!(
        xts_unit(
            "2718281828459045235360287471352662497757247093699959574966967627",
            "3141592653589793238462643383279502884197169399375105820974944592",
            0xff,
            &p512
        ),
        vector("ieee1619_v10"),
        "vector 10"
    );
    // The same through dm-crypt's cipher (512-byte sectors, plain64 IV = the unit number)
    let c = Crypter::new(&crypt::parse_cipher("aes-xts-plain64").unwrap(), &unhex("2718281828459045235360287471352631415926535897932384626433832795"), 512, false).unwrap();
    assert!(c.uses_aesni());
    let mut s = p512.clone();
    c.encrypt_sector(0, &mut s);
    assert_eq!(s, vector("ieee1619_v4"));
    c.decrypt_sector(0, &mut s);
    assert_eq!(s, p512);
}

/// Every cipher dm-crypt has, on AES-NI and on the software AES: the same ciphertext, and
/// each decrypts the other's.
#[test]
fn aesni_matches_software_for_every_cipher() {
    let _g = one();
    if !have_ni() {
        return;
    }
    let cases: [(&str, usize); 12] = [
        ("aes-xts-plain64", 32),
        ("aes-xts-plain64", 64),
        ("aes-xts-plain", 32),
        ("aes-xts-plain64be", 64),
        ("aes-cbc-plain64", 16),
        ("aes-cbc-plain64", 24),
        ("aes-cbc-plain64", 32),
        ("aes-cbc-essiv:sha256", 32),
        ("aes-cbc-eboiv", 16),
        ("aes-cbc-elephant", 32),
        ("aes-cbc-elephant", 64),
        ("aes-ecb", 32),
    ];
    for (i, (cipher, klen)) in cases.iter().enumerate() {
        for sector in [512u32, 4096] {
            let spec = crypt::parse_cipher(cipher).unwrap();
            let key = bytes(*klen, i as u64 + 1);
            aesni::set_available(true);
            let ni = Crypter::new(&spec, &key, sector, sector > 512).unwrap();
            assert!(ni.uses_aesni(), "{}", cipher);
            aesni::set_available(false);
            let soft = Crypter::new(&spec, &key, sector, sector > 512).unwrap();
            assert!(!soft.uses_aesni());
            aesni::set_available(true);
            for s in [0u64, 1, 7, 0x1_0000_0001, u64::MAX / 4096] {
                let pt = bytes(sector as usize, s ^ 0x55);
                let (mut a, mut b) = (pt.clone(), pt.clone());
                ni.encrypt_sector(s, &mut a);
                soft.encrypt_sector(s, &mut b);
                assert_eq!(a, b, "{} key {} sector {} iv {}", cipher, klen, sector, s);
                assert_ne!(a, pt);
                ni.decrypt_sector(s, &mut b);
                soft.decrypt_sector(s, &mut a);
                assert_eq!(a, pt, "{} soft decrypt", cipher);
                assert_eq!(b, pt, "{} AES-NI decrypt", cipher);
            }
        }
    }
}

/// Without AES-NI (switched off) dm-crypt still works: the software AES.
#[test]
fn software_fallback_without_aesni() {
    let _g = one();
    aesni::set_available(false);
    assert!(NiKey::new(&[7u8; 16]).is_none());
    let c = Crypter::new(&crypt::parse_cipher("aes-xts-plain64").unwrap(), &bytes(64, 9), 512, false).unwrap();
    assert!(!c.uses_aesni());
    let pt = bytes(512, 3);
    let mut b = pt.clone();
    c.encrypt_sector(11, &mut b);
    c.decrypt_sector(11, &mut b);
    assert_eq!(b, pt);
    aesni::set_available(true);
}

/// Speed on this machine (run with `--ignored --nocapture`): MB/s of XTS and CBC, AES-NI and
/// software.
#[test]
#[ignore = "benchmark"]
fn speed() {
    let _g = one();
    for (cipher, klen) in [("aes-xts-plain64", 64), ("aes-cbc-essiv:sha256", 32), ("aes-cbc-elephant", 64)] {
        for ni in [true, false] {
            aesni::set_available(ni);
            let c = Crypter::new(&crypt::parse_cipher(cipher).unwrap(), &bytes(klen, 1), 4096, true).unwrap();
            let mut buf = bytes(4096, 2);
            let n = 8192u64;
            let t = std::time::Instant::now();
            for s in 0..n {
                c.decrypt_sector(s, &mut buf);
            }
            let mb = (n * 4096) as f64 / 1e6 / t.elapsed().as_secs_f64();
            println!("{:24} {:8} {:8.0} MB/s", cipher, if c.uses_aesni() { "AES-NI" } else { "software" }, mb);
        }
    }
    aesni::set_available(true);
}

#[test]
fn keyring_keys_in_crypt_lines() {
    let line = "aes-xts-plain64 :64:logon:cryptsetup:0d1e5b0c-6a4f-4b5e-9d1c-2f0a3e4b5c6d-d0 0 8:17 32768 1 allow_discards";
    let t = table::parse_target(0, 1024, "crypt", line).unwrap();
    let Kind::Crypt(c) = &t.kind else { panic!() };
    let k = c.keyring.as_ref().unwrap();
    assert_eq!((k.size, k.ktype.as_str(), k.desc.as_str()), (64, "logon", "cryptsetup:0d1e5b0c-6a4f-4b5e-9d1c-2f0a3e4b5c6d-d0"));
    assert!(c.key.bytes().is_empty(), "the key comes at the table load");
    // The status shows the key's name, never a key
    assert_eq!(table::crypt_status(c, "8:17"), line);
    // A user key; LUKS1's hex keys still work
    let t = table::parse_target(0, 8, "crypt", "aes-cbc-essiv:sha256 :32:user:mykey 0 8:17 0").unwrap();
    let Kind::Crypt(c) = &t.kind else { panic!() };
    assert_eq!(c.keyring.as_ref().unwrap().ktype, "user");
    let t = table::parse_target(0, 8, "crypt", &format!("aes-xts-plain64 {} 0 8:17 4096", "ab".repeat(64))).unwrap();
    let Kind::Crypt(c) = &t.kind else { panic!() };
    assert!(c.keyring.is_none());
    assert_eq!(c.key.bytes().len(), 64);
    for bad in [
        ":64:logon:nocolon",
        ":64:logon::x",
        ":0:logon:a:b",
        ":x:logon:a:b",
        ":-1:logon:a:b",
        ":64:trusted:a:b",
        ":64:encrypted:a:b",
        ":64:keyring:a:b",
        ":64:logon:",
        ":64:logon",
        ":64",
        "::logon:a:b",
    ] {
        assert!(table::parse_target(0, 8, "crypt", &format!("aes-xts-plain64 {} 0 8:17 0", bad)).is_err(), "{}", bad);
    }
    assert!(table::parse_keyring_key(":9999:logon:a:b").is_err());
}

/// LUKS1 and LUKS2 headers are crypto_LUKS to the probe (udisks then offers to unlock them),
/// with the UUID and LUKS2's label; a damaged magic, another version or a UUID that is not one
/// is nothing.
#[test]
fn luks_headers_are_probed() {
    use crate::fsprobe;
    let uuid = "0f3c5a6e-1b2d-4e8f-9a0b-1c2d3e4f5a6b";
    let hdr = |version: u16, label: &str| {
        let mut s = vec![0u8; 4096];
        s[0..6].copy_from_slice(b"LUKS\xba\xbe");
        s[6..8].copy_from_slice(&version.to_be_bytes());
        if version == 1 {
            s[8..11].copy_from_slice(b"aes"); // LUKS1: cipher name where LUKS2 has its label
        } else {
            s[24..24 + label.len()].copy_from_slice(label.as_bytes());
        }
        s[168..168 + uuid.len()].copy_from_slice(uuid.as_bytes());
        s
    };
    let probe = |s: &[u8]| {
        let mut read = |off: u64, buf: &mut [u8]| {
            let off = off as usize;
            off + buf.len() <= s.len() && {
                buf.copy_from_slice(&s[off..off + buf.len()]);
                true
            }
        };
        fsprobe::probe(&mut read)
    };
    let l1 = probe(&hdr(1, "")).unwrap();
    assert_eq!((l1.ty, l1.version, l1.uuid.as_str(), l1.label.as_str()), ("crypto_LUKS", "1", uuid, ""));
    let l2 = probe(&hdr(2, "LUKSSTICK")).unwrap();
    assert_eq!((l2.ty, l2.version, l2.uuid.as_str(), l2.label.as_str()), ("crypto_LUKS", "2", uuid, "LUKSSTICK"));
    assert_eq!(fsprobe::usage(l2.ty), "crypto");
    let mut bad = hdr(2, "");
    bad[5] = 0xbf;
    assert!(probe(&bad).is_none());
    assert!(probe(&hdr(3, "")).is_none());
    let mut bad = hdr(1, "");
    bad[170] = b'/';
    assert!(probe(&bad).is_none());
}
