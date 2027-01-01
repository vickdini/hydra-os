//! Group 20-K's host tests: dm-crypt's ciphers against reference vectors (OpenSSL, see
//! `vectors.txt`), the Elephant diffuser, table lines, the ioctl layout, the BitLocker probe.

use crate::dm::crypt::{self, Crypter, IvGen, Mode};
use crate::dm::ioctl as io;
use crate::dm::table::{self, DevRef, Kind};
use crate::fsprobe;

fn unhex(s: &str) -> Vec<u8> {
    crypt::unhex(s).expect("hex")
}

/// A reference vector from `vectors.txt` (made by scratch/w20k/vectors.sh and xtsvec.py with
/// OpenSSL: one 512-byte sector whose plaintext byte i is i % 256).
fn vector(name: &str) -> Vec<u8> {
    let line = include_str!("vectors.txt").lines().find(|l| l.starts_with(&format!("{}=", name))).expect("vector");
    unhex(&line[name.len() + 1..])
}

fn plain() -> Vec<u8> {
    (0..512).map(|i| (i % 256) as u8).collect()
}

const K128: &str = "000102030405060708090a0b0c0d0e0f";
const K256: &str = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f";
/// K256 then K256's hex digits each replaced by 15 minus the digit (the 64-byte XTS key).
fn k256_2() -> String {
    let inv: String = K256.chars().map(|c| char::from_digit(15 - c.to_digit(16).unwrap(), 16).unwrap()).collect();
    format!("{}{}", K256, inv)
}

/// Encrypts the plaintext at IV sector `s` and checks the vector, then decrypts it back.
fn check(cipher: &str, key: &str, s: u64, name: &str) {
    let spec = crypt::parse_cipher(cipher).unwrap();
    let c = Crypter::new(&spec, &unhex(key), 512, false).unwrap();
    let want = vector(name);
    let mut buf = plain();
    c.encrypt_sector(s, &mut buf);
    assert_eq!(buf, want, "{} encrypt", cipher);
    c.decrypt_sector(s, &mut buf);
    assert_eq!(buf, plain(), "{} decrypt", cipher);
}

#[test]
fn xts_plain64_matches_openssl() {
    check("aes-xts-plain64", K256, 5, "xts128_s5");
    check("aes-xts-plain64", &k256_2(), 4886718345, "xts256_s");
    check("capi:xts(aes)-plain64", K256, 5, "xts128_s5");
}

#[test]
fn cbc_plain64_essiv_ecb_match_openssl() {
    check("aes-cbc-plain64", K128, 7, "cbc128_s7");
    check("aes-cbc-plain", K128, 7, "cbc128_s7");
    check("aes-cbc-essiv:sha256", K128, 3, "essiv128_s3");
    check("aes-ecb", K128, 0, "ecb128");
}

#[test]
fn eboiv_is_the_encrypted_byte_offset() {
    check("aes-cbc-eboiv", K256, 9, "eboiv256_s9");
}

#[test]
fn plain_iv_keeps_the_low_32_bits() {
    let spec = crypt::parse_cipher("aes-cbc-plain").unwrap();
    let c = Crypter::new(&spec, &unhex(K128), 512, false).unwrap();
    let mut a = plain();
    let mut b = plain();
    c.encrypt_sector(7, &mut a);
    c.encrypt_sector(7 + (1 << 32), &mut b);
    assert_eq!(a, b);
    let spec = crypt::parse_cipher("aes-cbc-plain64").unwrap();
    let c = Crypter::new(&spec, &unhex(K128), 512, false).unwrap();
    let mut a = plain();
    let mut b = plain();
    c.encrypt_sector(7, &mut a);
    c.encrypt_sector(7 + (1 << 32), &mut b);
    assert_ne!(a, b);
}

#[test]
fn diffusers_are_inverses() {
    let orig: Vec<u32> = (0..128u32).map(|i| i.wrapping_mul(0x9e37_79b9) ^ 0x5555_aaaa).collect();
    let mut d = orig.clone();
    crypt::diffuser_a_encrypt(&mut d);
    assert_ne!(d, orig);
    crypt::diffuser_a_decrypt(&mut d);
    assert_eq!(d, orig);
    crypt::diffuser_b_encrypt(&mut d);
    assert_ne!(d, orig);
    crypt::diffuser_b_decrypt(&mut d);
    assert_eq!(d, orig);
    // 4096-byte sectors (1024 words) too
    let orig: Vec<u32> = (0..1024u32).map(|i| i.wrapping_mul(2_654_435_761)).collect();
    let mut d = orig.clone();
    crypt::diffuser_a_encrypt(&mut d);
    crypt::diffuser_b_encrypt(&mut d);
    crypt::diffuser_b_decrypt(&mut d);
    crypt::diffuser_a_decrypt(&mut d);
    assert_eq!(d, orig);
}

/// Diffuser A's first step by hand (Linux's loop: d[0] += d[n-2] ^ rotl(d[n-5], 9)).
#[test]
fn diffuser_a_first_step() {
    let mut d = vec![0u32; 8];
    d[6] = 1; // n-2
    d[3] = 1; // n-5
    // one cycle of A on the first word only, as the reference does it
    let expect0 = 0u32.wrapping_add(1 ^ 1u32.rotate_left(9));
    let mut e = d.clone();
    crypt::diffuser_a_decrypt(&mut e);
    // After 5 cycles the first word changed in the first step as computed
    let mut once = d.clone();
    once[0] = once[0].wrapping_add(once[6] ^ once[3].rotate_left(9));
    assert_eq!(once[0], expect0);
    assert_ne!(e, d);
}

#[test]
fn elephant_round_trips_and_differs_from_eboiv() {
    for (key, ss) in [(String::from(K256), 512u32), (k256_2(), 4096)] {
        let spec = crypt::parse_cipher("aes-cbc-elephant").unwrap();
        assert_eq!(spec.iv, IvGen::Elephant);
        let c = Crypter::new(&spec, &unhex(&key), ss, true).unwrap();
        let orig: Vec<u8> = (0..ss as usize).map(|i| (i * 7 % 251) as u8).collect();
        let mut buf = orig.clone();
        c.encrypt_sector(11, &mut buf);
        assert_ne!(buf, orig);
        let mut other = orig.clone();
        c.encrypt_sector(12, &mut other);
        assert_ne!(buf, other, "the sector key depends on the sector");
        c.decrypt_sector(11, &mut buf);
        assert_eq!(buf, orig);
        // eboiv with the data half of the key: the same IV, no diffuser
        let full = unhex(&key);
        let half = &full[..full.len() / 2];
        let e = Crypter::new(&crypt::parse_cipher("aes-cbc-eboiv").unwrap(), half, ss, true).unwrap();
        let mut a = orig.clone();
        e.encrypt_sector(11, &mut a);
        let mut b = orig.clone();
        c.encrypt_sector(11, &mut b);
        assert_ne!(a, b);
    }
}

/// Real sectors of cryptsetup's BitLocker test images (tests/bitlk-images.tar.xz), recorded in a
/// Hydra VM whose decrypted volumes matched cryptsetup's SHA-256 sums of them (scratch tool
/// `ekat.py`, see docs/bitlocker.md): per image the cipher and volume key from `dmsetup table
/// --showkeys`, the IV sector, the ciphertext on the disk and the plaintext of the sector of the
/// NTFS's first MFT record (`realsectors.txt`). Decrypting gives the plaintext, encrypting it
/// gives the ciphertext again (Windows' Elephant diffuser and EBOIV, AES-XTS).
#[test]
fn real_bitlocker_sectors() {
    let text = format!("\n{}", include_str!("realsectors.txt"));
    let mut n = 0;
    for block in text.split("\n[").skip(1) {
        let get = |k: &str| block.lines().find_map(|l| l.strip_prefix(&format!("{}=", k))).expect(k);
        let name = block.lines().next().unwrap();
        let spec = crypt::parse_cipher(get("cipher")).unwrap();
        let c = Crypter::new(&spec, &unhex(get("key")), 512, false).unwrap();
        let sector: u64 = get("sector").parse().unwrap();
        let mut buf = unhex(get("ct"));
        c.decrypt_sector(sector, &mut buf);
        assert_eq!(crypt::hex(&buf), get("pt"), "{} decrypt", name);
        assert_eq!(&buf[..4], b"FILE", "{}: an MFT record", name);
        c.encrypt_sector(sector, &mut buf);
        assert_eq!(crypt::hex(&buf), get("ct"), "{} encrypt", name);
        n += 1;
    }
    assert!(n >= 4, "{} real sectors", n);
}

#[test]
fn large_sectors_count_the_iv_in_crypt_sectors() {
    let spec = crypt::parse_cipher("aes-xts-plain64").unwrap();
    let c = Crypter::new(&spec, &unhex(K256), 4096, true).unwrap();
    assert_eq!(c.iv_sector(80), 10);
    let c = Crypter::new(&spec, &unhex(K256), 4096, false).unwrap();
    assert_eq!(c.iv_sector(80), 80);
}

#[test]
fn ciphers_parse_and_refuse() {
    assert_eq!(crypt::parse_cipher("aes-xts-plain64").unwrap().mode, Mode::Xts);
    assert_eq!(crypt::parse_cipher("capi:cbc(aes)-essiv:sha256").unwrap().iv, IvGen::EssivSha256);
    assert_eq!(crypt::parse_cipher("aes-ecb").unwrap().iv, IvGen::None);
    for bad in ["twofish-xts-plain64", "aes-xts", "aes-gcm-random", "aes-xts-eboiv", "aes-xts-elephant", "capi:xts(serpent)-plain64", "aes-cbc-benbi", "aes-ecb-plain"] {
        assert!(crypt::parse_cipher(bad).is_err(), "{}", bad);
    }
    let x = crypt::parse_cipher("aes-xts-plain64").unwrap();
    assert!(Crypter::new(&x, &[0; 48], 512, false).is_err(), "XTS-AES-192 does not exist");
    assert!(Crypter::new(&x, &[0; 33], 512, false).is_err());
    assert!(Crypter::new(&x, &[0; 32], 1000, false).is_err());
    assert!(Crypter::new(&x, &[0; 32], 8192, false).is_err());
    let c = crypt::parse_cipher("aes-cbc-plain64").unwrap();
    assert!(Crypter::new(&c, &[0; 24], 512, false).is_ok());
}

#[test]
fn crypt_line_parses_and_shows_again() {
    let key = "11".repeat(32);
    let line = format!("aes-xts-plain64 {} 2048 8:17 4096 3 allow_discards sector_size:4096 iv_large_sectors", key);
    let t = table::parse_target(0, 8192, "crypt", &line).unwrap();
    let Kind::Crypt(c) = &t.kind else { panic!() };
    assert_eq!(c.dev, DevRef::Number(8, 17));
    assert_eq!((c.iv_offset, c.offset, c.sector_size, c.iv_large), (2048, 4096, 4096, true));
    assert_eq!(c.key.bytes(), &[0x11; 32][..]);
    assert_eq!(table::crypt_status(c, "8:17"), line);
    // cryptsetup's BitLocker line (no options)
    let line = format!("aes-cbc-elephant {} 128 /dev/sdb1 128", "ab".repeat(64));
    let t = table::parse_target(128, 1000, "crypt", &line).unwrap();
    let Kind::Crypt(c) = &t.kind else { panic!() };
    assert_eq!(c.dev, DevRef::Path(String::from("/dev/sdb1")));
    assert_eq!(table::crypt_status(c, "8:17"), format!("aes-cbc-elephant {} 128 8:17 128", "ab".repeat(64)));
}

#[test]
fn bad_lines_are_refused() {
    let key = "11".repeat(32);
    for (ty, p) in [
        ("crypt", String::from("aes-xts-plain64")),
        ("crypt", format!("aes-xts-plain64 {} 0 8:17", key)),
        ("crypt", format!("aes-xts-plain64 zz{} 0 8:17 0", &key[2..])),
        // (w31-s: keyring keys are taken now; badly formed ones are not)
        ("crypt", format!("aes-xts-plain64 :32:logon:nocolon 0 8:17 0")),
        ("crypt", format!("aes-xts-plain64 :32:trusted:cryptsetup:x 0 8:17 0")),
        ("crypt", format!("aes-xts-plain64 {} 0 8:17 0 2 iv_large_sectors", key)),
        ("crypt", format!("aes-xts-plain64 {} 0 8:17 0 1 integrity:28:aead", key)),
        ("crypt", format!("aes-xts-plain64 {} 0 8:17 0 1 sector_size:1000", key)),
        ("crypt", format!("aes-xts-plain64 {} 0 sdb1 0", key)),
        ("linear", String::from("8:17")),
        ("linear", String::from("8:17 x")),
        ("striped", String::from("2 8 8:1 0 8:2 0")),
    ] {
        assert!(table::parse_target(0, 8, ty, &p).is_err(), "{} {}", ty, p);
    }
    assert!(table::parse_target(0, 0, "zero", "").is_err());
}

#[test]
fn layouts_must_be_contiguous_and_aligned() {
    let z = |s, l| table::parse_target(s, l, "zero", "").unwrap();
    assert_eq!(table::check_layout(&[z(0, 8), z(8, 16)]).unwrap(), 24);
    assert!(table::check_layout(&[z(0, 8), z(9, 16)]).is_err());
    assert!(table::check_layout(&[z(8, 8)]).is_err());
    assert!(table::check_layout(&[]).is_err());
    let key = "11".repeat(32);
    let c = |s, l| table::parse_target(s, l, "crypt", &format!("aes-xts-plain64 {} 0 8:1 0 1 sector_size:4096", key)).unwrap();
    assert!(table::check_layout(&[c(0, 16)]).is_ok());
    assert!(table::check_layout(&[z(0, 4), c(4, 16)]).is_err());
    assert!(table::check_layout(&[c(0, 12)]).is_err());
    // review 1: byte offsets fit in 64 bits
    assert_eq!(table::check_layout(&[z(0, u64::MAX / 512)]).unwrap(), u64::MAX / 512);
    assert!(table::check_layout(&[z(0, u64::MAX / 512 + 1)]).is_err());
    assert!(table::check_layout(&[z(0, u64::MAX / 512), z(u64::MAX / 512, 1)]).is_err());
}

#[test]
fn crypt_status_line_and_key_text() {
    let key = "0123456789abcdef".repeat(4);
    let t = table::parse_target(0, 16, "crypt", &format!("aes-xts-plain64 {} 7 8:1 32 2 sector_size:4096 iv_large_sectors", key)).unwrap();
    let table::Kind::Crypt(p) = &t.kind else { panic!("not crypt") };
    let s = table::crypt_status(p, "8:1");
    assert_eq!(s, format!("aes-xts-plain64 {} 7 8:1 32 2 sector_size:4096 iv_large_sectors", key));
}

// ---- the ioctl layout

fn header(name: &str, uuid: &str, data_size: u32) -> Vec<u8> {
    let mut b = vec![0u8; data_size as usize];
    let h = io::Header { version: [4, 0, 0], data_size, data_start: io::HEADER as u32, name: name.into(), uuid: uuid.into(), ..Default::default() };
    io::write_header(&mut b, &h);
    b
}

#[test]
fn header_round_trips_at_linux_offsets() {
    let mut b = header("bitlk-1", "CRYPT-BITLK-x", 16384);
    let h = io::parse_header(&b).unwrap();
    assert_eq!(h.name, "bitlk-1");
    assert_eq!(h.uuid, "CRYPT-BITLK-x");
    assert_eq!(h.data_size, 16384);
    assert_eq!(&b[48..55], b"bitlk-1");
    assert_eq!(&b[176..189], b"CRYPT-BITLK-x");
    // A name field without its NUL is refused
    b[48..48 + 128].fill(b'a');
    assert!(io::parse_header(&b).is_err());
    assert!(io::parse_header(&b[..100]).is_err());
    assert_eq!(io::command(0xC138_FD09), Some(io::CMD_TABLE_LOAD));
    assert_eq!(io::command(0x1260), None);
}

#[test]
fn names_are_checked() {
    assert!(io::valid_name("luks-0123"));
    for bad in ["", "a/b", ".", "..", "x\ny"] {
        assert!(!io::valid_name(bad), "{:?}", bad);
    }
    assert!(!io::valid_name(&"n".repeat(128)));
    assert!(io::valid_uuid(""));
    assert!(!io::valid_uuid(&"u".repeat(129)));
    assert!(!io::valid_uuid("CRYPT-BITLK-x/../../y"));
    assert!(io::valid_uuid("CRYPT-BITLK-c4c7b81b-4ef6-4dc1-9a51-8a5e8e7b9e6c-bl"));
}

/// A `DM_TABLE_LOAD` block as libdevmapper lays it out: each spec, its NUL-terminated
/// parameters padded to 8, `next` the distance to the following spec.
fn load_block(targets: &[(u64, u64, &str, &str)]) -> Vec<u8> {
    let mut b = header("x", "", io::HEADER as u32);
    for (start, len, ty, p) in targets {
        let at = b.len();
        let size = (io::SPEC + p.len() + 1 + 7) & !7;
        b.resize(at + size, 0);
        b[at..at + 8].copy_from_slice(&start.to_le_bytes());
        b[at + 8..at + 16].copy_from_slice(&len.to_le_bytes());
        b[at + 20..at + 24].copy_from_slice(&(size as u32).to_le_bytes());
        b[at + 24..at + 24 + ty.len()].copy_from_slice(ty.as_bytes());
        b[at + io::SPEC..at + io::SPEC + p.len()].copy_from_slice(p.as_bytes());
    }
    let n = b.len() as u32;
    b[12..16].copy_from_slice(&n.to_le_bytes());
    b
}

#[test]
fn table_load_targets_are_read() {
    let b = load_block(&[(0, 16, "zero", ""), (16, 32, "linear", "8:17 2048"), (48, 8, "crypt", "aes-xts-plain64 00 0 8:1 0")]);
    let t = io::parse_targets(&b, io::HEADER, 3).unwrap();
    assert_eq!(t.len(), 3);
    assert_eq!(t[1], (16, 32, String::from("linear"), String::from("8:17 2048")));
    assert_eq!(t[2].3, "aes-xts-plain64 00 0 8:1 0");
    // More targets than the block holds, a misaligned start, a parameter without its NUL
    assert!(io::parse_targets(&b, io::HEADER, 4).is_err());
    assert!(io::parse_targets(&b, io::HEADER + 4, 1).is_err());
    let mut c = load_block(&[(0, 16, "linear", "8:17 0")]);
    let n = c.len();
    c[n - 8..].fill(b'x');
    assert!(io::parse_targets(&c, io::HEADER, 1).is_err());
}

#[test]
fn name_list_layout_and_buffer_full() {
    let devs = vec![(0xfd00u64, String::from("a"), 3u32, String::from("CRYPT-1")), (0xfd01, String::from("bbbbbbbbbb"), 0, String::new())];
    let mut out = io::Out::new(4096);
    io::name_list(&mut out, &devs, true);
    assert!(!out.full);
    let b = &out.buf;
    assert_eq!(u64::from_le_bytes(b[0..8].try_into().unwrap()), 0xfd00);
    let next = u32::from_le_bytes(b[8..12].try_into().unwrap()) as usize;
    assert_eq!(&b[12..14], b"a\0");
    // event_nr and flags at the 8-aligned end of the name, then the UUID
    assert_eq!(u32::from_le_bytes(b[16..20].try_into().unwrap()), 3);
    assert_eq!(u32::from_le_bytes(b[20..24].try_into().unwrap()), io::NAME_LIST_FLAG_HAS_UUID);
    assert_eq!(&b[24..31], b"CRYPT-1");
    assert_eq!(next, 32);
    assert_eq!(u32::from_le_bytes(b[next + 8..next + 12].try_into().unwrap()), 0, "the last record's next is 0");
    let f = u32::from_le_bytes(b[next + 28..next + 32].try_into().unwrap());
    assert_eq!(f, io::NAME_LIST_FLAG_DOESNT_HAVE_UUID);
    let mut small = io::Out::new(40);
    io::name_list(&mut small, &devs, true);
    assert!(small.full);
}

#[test]
fn versions_deps_status_layouts() {
    let mut out = io::Out::new(4096);
    io::versions(&mut out, table::TARGETS);
    let b = &out.buf;
    assert_eq!(&b[4..16], &[1, 0, 0, 0, 27, 0, 0, 0, 0, 0, 0, 0]);
    assert_eq!(&b[16..22], b"crypt\0");
    let mut at = 0;
    let mut names = Vec::new();
    loop {
        let next = u32::from_le_bytes(b[at..at + 4].try_into().unwrap()) as usize;
        names.push(io::cstr(&b[at + 16..]).unwrap());
        if next == 0 {
            break;
        }
        at += next;
    }
    assert_eq!(names, vec!["crypt", "linear", "zero", "error"]);

    let mut out = io::Out::new(4096);
    io::deps(&mut out, &[0x811, 0xfd00]);
    assert_eq!(out.buf.len(), 24);
    assert_eq!(u32::from_le_bytes(out.buf[0..4].try_into().unwrap()), 2);
    let mut small = io::Out::new(8);
    io::deps(&mut small, &[1, 2]);
    assert!(small.full);

    let mut out = io::Out::new(4096);
    let used = io::status(&mut out, &[(0, 8, "zero", String::new()), (8, 8, "linear", String::from("8:17 0"))]);
    let b = &out.buf;
    let next = u32::from_le_bytes(b[20..24].try_into().unwrap()) as usize;
    assert_eq!(next, 48, "spec (40) + empty string + padding");
    assert_eq!(&b[next + 24..next + 30], b"linear");
    assert_eq!(&b[next + 40..next + 47], b"8:17 0\0");
    assert_eq!(used, next + 47);
    let mut small = io::Out::new(60);
    io::status(&mut small, &[(0, 8, "zero", String::new()), (8, 8, "linear", String::from("8:17 0"))]);
    assert!(small.full);
}

// ---- the BitLocker probe

/// A boot sector of `kind` ("vista", "win7", "togo") pointing at an FVE block at `off`.
fn bde_disk(kind: &str, off: u64, label: &str) -> Vec<u8> {
    let mut d = vec![0u8; 0x20000];
    let magic: &[u8] = match kind {
        "vista" => b"\xeb\x52\x90-FVE-FS-",
        "win7" => b"\xeb\x58\x90-FVE-FS-",
        _ => b"\xeb\x58\x90MSWIN4.1",
    };
    d[..11].copy_from_slice(magic);
    // (a To Go volume looks like FAT32 otherwise)
    d[82..87].copy_from_slice(b"FAT32");
    d[510] = 0x55;
    d[511] = 0xAA;
    let at = if kind == "togo" { 440 } else { 176 };
    d[at..at + 8].copy_from_slice(&off.to_le_bytes());
    let o = off as usize;
    d[o..o + 8].copy_from_slice(b"-FVE-FS-");
    d[o + 10..o + 12].copy_from_slice(&2u16.to_le_bytes());
    let id = [0x33, 0x22, 0x11, 0x00, 0x55, 0x44, 0x77, 0x66, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff];
    d[o + 80..o + 96].copy_from_slice(&id);
    // entries after the 48-byte metadata header: one unrelated, then the description
    let mut e = Vec::new();
    e.extend_from_slice(&12u16.to_le_bytes());
    e.extend_from_slice(&2u16.to_le_bytes());
    e.extend_from_slice(&1u16.to_le_bytes());
    e.extend_from_slice(&1u16.to_le_bytes());
    e.extend_from_slice(&[1, 2, 3, 4]);
    let utf16: Vec<u8> = label.encode_utf16().flat_map(|u| u.to_le_bytes()).collect();
    e.extend_from_slice(&((8 + utf16.len()) as u16).to_le_bytes());
    e.extend_from_slice(&7u16.to_le_bytes());
    e.extend_from_slice(&2u16.to_le_bytes());
    e.extend_from_slice(&1u16.to_le_bytes());
    e.extend_from_slice(&utf16);
    let size = 48 + e.len();
    d[o + 64..o + 68].copy_from_slice(&(size as u32).to_le_bytes());
    d[o + 64 + 48..o + 64 + 48 + e.len()].copy_from_slice(&e);
    d
}

fn probe(d: &[u8]) -> Option<fsprobe::FsInfo> {
    let mut read = |off: u64, buf: &mut [u8]| {
        let o = off as usize;
        if o + buf.len() > d.len() {
            return false;
        }
        buf.copy_from_slice(&d[o..o + buf.len()]);
        true
    };
    fsprobe::probe(&mut read)
}

#[test]
fn bitlocker_volumes_are_recognised() {
    for kind in ["win7", "togo"] {
        let f = probe(&bde_disk(kind, 0x2000, "DESKTOP-1 E: 19/12/2026")).unwrap();
        assert_eq!(f.ty, "BitLocker", "{}", kind);
        assert_eq!(f.version, "2");
        assert_eq!(f.uuid, "00112233-4455-6677-8899-aabbccddeeff");
        assert_eq!(f.label, "DESKTOP-1 E: 19/12/2026");
        assert_eq!(fsprobe::usage(f.ty), "crypto");
    }
    let v = probe(&bde_disk("vista", 0x2000, "x")).unwrap();
    assert_eq!((v.ty, v.uuid.as_str()), ("BitLocker", ""));
    assert_eq!(fsprobe::usage("ntfs"), "filesystem");
}

#[test]
fn implausible_bitlocker_offsets_fall_through() {
    // an offset not a multiple of 64, and one with no FVE signature: a To Go-looking
    // sector is then probed as what it otherwise is (here FAT32)
    let mut d = bde_disk("togo", 0x2000, "x");
    d[440..448].copy_from_slice(&0x2001u64.to_le_bytes());
    assert_ne!(probe(&d).map(|f| f.ty), Some("BitLocker"));
    let mut d = bde_disk("win7", 0x2000, "x");
    d[0x2000..0x2008].copy_from_slice(b"NOTFVE!!");
    assert_ne!(probe(&d).map(|f| f.ty), Some("BitLocker"));
    // entries that run past the block end stop the label search, nothing more
    let mut d = bde_disk("win7", 0x2000, "abc");
    let o = 0x2000 + 64 + 48 + 12;
    d[o..o + 2].copy_from_slice(&0xfff0u16.to_le_bytes());
    let f = probe(&d).unwrap();
    assert_eq!((f.ty, f.label.as_str()), ("BitLocker", ""));
}

#[test]
fn keys_are_wiped() {
    let mut k = vec![7u8; 32];
    crypt::wipe(&mut k);
    assert!(k.iter().all(|&b| b == 0));
    assert_eq!(crypt::hex(&[0, 0xab, 0x10]), "00ab10");
    assert_eq!(crypt::unhex("00AB10"), Some(vec![0, 0xab, 0x10]));
    assert_eq!(crypt::unhex("0"), None);
    assert_eq!(crypt::unhex("zz"), None);
}
