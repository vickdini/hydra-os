// w24-w begin (the whole file)
//! The SHA-256 and AES-CMAC key functions of WPA3 and protected management frames (step
//! W4): HMAC-SHA256 (RFC 2104), HKDF (RFC 5869), the IEEE 802.11 key derivation function
//! KDF-SHA256 (IEEE 802.11-2020 12.7.1.6.2) and AES-128-CMAC (NIST SP 800-38B, RFC 4493).
//! Written for Hydra from the standards (no ported code). Every temporary key copy is
//! wiped.

use crate::crypto::{wipe, Aes128};
use crate::sha256::Sha256;

/// HMAC-SHA256 with `key` over the concatenation of `parts`.
pub fn hmac_sha256(key: &[u8], parts: &[&[u8]]) -> [u8; 32] {
    let mut k = [0u8; 64];
    if key.len() > 64 {
        let d = crate::sha256::digest(key);
        k[..32].copy_from_slice(&d);
    } else {
        k[..key.len()].copy_from_slice(key);
    }
    let mut ipad = [0x36u8; 64];
    let mut opad = [0x5cu8; 64];
    for i in 0..64 {
        ipad[i] ^= k[i];
        opad[i] ^= k[i];
    }
    wipe(&mut k);
    let mut h = Sha256::new();
    h.update(&ipad);
    for p in parts {
        h.update(p);
    }
    let mut inner = h.finish();
    let mut o = Sha256::new();
    o.update(&opad);
    o.update(&inner);
    wipe(&mut inner);
    wipe(&mut ipad);
    wipe(&mut opad);
    o.finish()
}

/// HKDF-Extract(salt, ikm) with SHA-256 (the IKM given in parts).
pub fn hkdf_extract(salt: &[u8], ikm: &[&[u8]]) -> [u8; 32] {
    hmac_sha256(salt, ikm)
}

/// HKDF-Expand(prk, info, out.len()) with SHA-256 (at most 255 * 32 bytes).
pub fn hkdf_expand(prk: &[u8; 32], info: &[u8], out: &mut [u8]) {
    let mut t = [0u8; 32];
    let mut tl = 0;
    let mut at = 0;
    let mut i = 1u8;
    while at < out.len() {
        t = hmac_sha256(prk, &[&t[..tl], info, &[i]]);
        tl = 32;
        let n = (out.len() - at).min(32);
        out[at..at + n].copy_from_slice(&t[..n]);
        at += n;
        i = i.wrapping_add(1);
    }
    wipe(&mut t);
}

/// KDF-SHA256 (IEEE 802.11-2020 12.7.1.6.2): `bits` bits of HMAC-SHA256(key, i || label ||
/// context || length) for i = 1, 2, ... (i and length little-endian 16-bit, the label
/// without a terminating zero), into `out` (`bits` / 8 bytes, rounded up; a partial last
/// byte keeps its high bits).
pub fn kdf_sha256(key: &[u8], label: &[u8], context: &[u8], bits: u16, out: &mut [u8]) {
    let bytes = (bits as usize).div_ceil(8);
    let out = &mut out[..bytes];
    let len = bits.to_le_bytes();
    let mut at = 0;
    let mut i = 1u16;
    while at < bytes {
        let mut h = hmac_sha256(key, &[&i.to_le_bytes(), label, context, &len]);
        let n = (bytes - at).min(32);
        out[at..at + n].copy_from_slice(&h[..n]);
        wipe(&mut h);
        at += n;
        i += 1;
    }
    if bits % 8 != 0 {
        out[bytes - 1] &= 0xffu8 << (8 - bits % 8);
    }
}

fn dbl(b: &[u8; 16]) -> [u8; 16] {
    let mut o = [0u8; 16];
    let mut carry = 0u8;
    for i in (0..16).rev() {
        o[i] = b[i] << 1 | carry;
        carry = b[i] >> 7;
    }
    if b[0] & 0x80 != 0 {
        o[15] ^= 0x87;
    }
    o
}

/// AES-128-CMAC of the concatenation of `parts` (RFC 4493).
pub fn cmac(key: &[u8; 16], parts: &[&[u8]]) -> [u8; 16] {
    let aes = Aes128::new(key);
    let mut l = [0u8; 16];
    aes.encrypt(&mut l);
    let k1 = dbl(&l);
    let k2 = dbl(&k1);
    wipe(&mut l);
    let total: usize = parts.iter().map(|p| p.len()).sum();
    let mut x = [0u8; 16];
    let mut blk = [0u8; 16];
    let mut n = 0usize; // bytes in blk
    let mut seen = 0usize;
    for p in parts {
        for &b in p.iter() {
            if n == 16 {
                // a full block that is not the last one
                for i in 0..16 {
                    x[i] ^= blk[i];
                }
                aes.encrypt(&mut x);
                n = 0;
            }
            blk[n] = b;
            n += 1;
            seen += 1;
        }
    }
    debug_assert_eq!(seen, total);
    if n == 16 {
        for i in 0..16 {
            x[i] ^= blk[i] ^ k1[i];
        }
    } else {
        blk[n] = 0x80;
        for b in blk[n + 1..].iter_mut() {
            *b = 0;
        }
        for i in 0..16 {
            x[i] ^= blk[i] ^ k2[i];
        }
    }
    aes.encrypt(&mut x);
    x
}
// w24-w end
