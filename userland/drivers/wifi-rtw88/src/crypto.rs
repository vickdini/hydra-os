// w22-f begin (the whole file)
//! The cryptography of WPA2-Personal (step W3), written for Hydra from the standards (no
//! ported code): SHA-1 (FIPS 180-4), HMAC (RFC 2104), PBKDF2 (RFC 8018) for the PMK
//! (IEEE 802.11-2020 J.4), the 802.11 PRF (12.7.1.2), AES-128 (FIPS 197), AES key wrap
//! (RFC 3394) for the group key in the 4-way handshake, CCMP (AES-CCM, 12.5.3) for the
//! software fallback, and Michael (12.5.2.3) for the TKIP group key's integrity check.
//!
//! Small and dependency-free (no_std); constant tables only. Keys and intermediate values
//! are wiped with [`wipe`] by the callers that hold secrets. Not constant-time against
//! cache timing attacks (AES uses its S-box table): the attacker would need code on the same
//! CPU, and the chip does the per-frame AES in hardware.

use alloc::vec::Vec;

/// Overwrites `b` with zeros in a way the compiler does not remove.
pub fn wipe(b: &mut [u8]) {
    for x in b.iter_mut() {
        unsafe { core::ptr::write_volatile(x, 0) };
    }
    core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
}

/// Compares two byte strings in time that does not depend on where they differ (MICs).
pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut d = 0u8;
    for (x, y) in a.iter().zip(b) {
        d |= x ^ y;
    }
    d == 0
}

// ---------------------------------------------------------------------------------------
// SHA-1 and HMAC-SHA1
// ---------------------------------------------------------------------------------------

const SHA1_H0: [u32; 5] = [0x6745_2301, 0xEFCD_AB89, 0x98BA_DCFE, 0x1032_5476, 0xC3D2_E1F0];

/// A running SHA-1.
#[derive(Clone)]
pub struct Sha1 {
    h: [u32; 5],
    buf: [u8; 64],
    n: usize,
    len: u64,
}

fn sha1_block(h: &mut [u32; 5], b: &[u8]) {
    let mut w = [0u32; 80];
    for i in 0..16 {
        w[i] = u32::from_be_bytes([b[4 * i], b[4 * i + 1], b[4 * i + 2], b[4 * i + 3]]);
    }
    for i in 16..80 {
        w[i] = (w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]).rotate_left(1);
    }
    let [mut a, mut bb, mut c, mut d, mut e] = *h;
    for (i, wi) in w.iter().enumerate() {
        let (f, k) = match i {
            0..=19 => ((bb & c) | (!bb & d), 0x5A82_7999),
            20..=39 => (bb ^ c ^ d, 0x6ED9_EBA1),
            40..=59 => ((bb & c) | (bb & d) | (c & d), 0x8F1B_BCDC),
            _ => (bb ^ c ^ d, 0xCA62_C1D6),
        };
        let t = a.rotate_left(5).wrapping_add(f).wrapping_add(e).wrapping_add(k).wrapping_add(*wi);
        e = d;
        d = c;
        c = bb.rotate_left(30);
        bb = a;
        a = t;
    }
    h[0] = h[0].wrapping_add(a);
    h[1] = h[1].wrapping_add(bb);
    h[2] = h[2].wrapping_add(c);
    h[3] = h[3].wrapping_add(d);
    h[4] = h[4].wrapping_add(e);
    // (the message schedule held key material in HMAC's inner/outer blocks)
    for x in w.iter_mut() {
        unsafe { core::ptr::write_volatile(x, 0) };
    }
}

impl Default for Sha1 {
    fn default() -> Sha1 {
        Sha1::new()
    }
}

impl Sha1 {
    pub fn new() -> Sha1 {
        Sha1 { h: SHA1_H0, buf: [0; 64], n: 0, len: 0 }
    }

    pub fn update(&mut self, mut d: &[u8]) {
        self.len = self.len.wrapping_add(d.len() as u64);
        if self.n > 0 {
            let take = (64 - self.n).min(d.len());
            self.buf[self.n..self.n + take].copy_from_slice(&d[..take]);
            self.n += take;
            d = &d[take..];
            if self.n < 64 {
                return;
            }
            let b = self.buf;
            sha1_block(&mut self.h, &b);
            self.n = 0;
        }
        while d.len() >= 64 {
            sha1_block(&mut self.h, &d[..64]);
            d = &d[64..];
        }
        self.buf[..d.len()].copy_from_slice(d);
        self.n = d.len();
    }

    pub fn finish(mut self) -> [u8; 20] {
        let bits = self.len.wrapping_mul(8);
        self.update(&[0x80]);
        while self.n != 56 {
            self.update(&[0]);
        }
        self.update(&bits.to_be_bytes());
        let mut out = [0u8; 20];
        for (i, v) in self.h.iter().enumerate() {
            out[4 * i..4 * i + 4].copy_from_slice(&v.to_be_bytes());
        }
        wipe(&mut self.buf);
        out
    }
}

pub fn sha1(d: &[u8]) -> [u8; 20] {
    let mut s = Sha1::new();
    s.update(d);
    s.finish()
}

/// HMAC-SHA1 with the inner and outer pads already hashed (PBKDF2 runs thousands of HMACs
/// with one key).
#[derive(Clone)]
pub struct HmacSha1 {
    inner: Sha1,
    outer: Sha1,
}

impl HmacSha1 {
    pub fn new(key: &[u8]) -> HmacSha1 {
        let mut k = [0u8; 64];
        if key.len() > 64 {
            k[..20].copy_from_slice(&sha1(key));
        } else {
            k[..key.len()].copy_from_slice(key);
        }
        let mut ipad = [0x36u8; 64];
        let mut opad = [0x5cu8; 64];
        for i in 0..64 {
            ipad[i] ^= k[i];
            opad[i] ^= k[i];
        }
        let mut inner = Sha1::new();
        inner.update(&ipad);
        let mut outer = Sha1::new();
        outer.update(&opad);
        wipe(&mut k);
        wipe(&mut ipad);
        wipe(&mut opad);
        HmacSha1 { inner, outer }
    }

    /// HMAC of the concatenation of `parts`.
    pub fn mac(&self, parts: &[&[u8]]) -> [u8; 20] {
        let mut i = self.inner.clone();
        for p in parts {
            i.update(p);
        }
        let mut ih = i.finish();
        let mut o = self.outer.clone();
        o.update(&ih);
        wipe(&mut ih);
        o.finish()
    }
}

impl Drop for HmacSha1 {
    fn drop(&mut self) {
        for s in [&mut self.inner, &mut self.outer] {
            for x in s.h.iter_mut() {
                unsafe { core::ptr::write_volatile(x, 0) };
            }
            wipe(&mut s.buf);
        }
    }
}

pub fn hmac_sha1(key: &[u8], parts: &[&[u8]]) -> [u8; 20] {
    HmacSha1::new(key).mac(parts)
}

/// The PMK of a WPA2-Personal network: PBKDF2-HMAC-SHA1(passphrase, SSID, 4096, 256 bits)
/// (IEEE 802.11-2020 J.4.1).
pub fn psk_pmk(passphrase: &[u8], ssid: &[u8]) -> [u8; 32] {
    let prf = HmacSha1::new(passphrase);
    let mut out = [0u8; 32];
    for block in 1..=2u32 {
        let mut u = prf.mac(&[ssid, &block.to_be_bytes()]);
        let mut t = u;
        for _ in 1..4096 {
            u = prf.mac(&[&u]);
            for (a, b) in t.iter_mut().zip(u.iter()) {
                *a ^= b;
            }
        }
        let o = (block as usize - 1) * 20;
        let n = (32 - o).min(20);
        out[o..o + n].copy_from_slice(&t[..n]);
        wipe(&mut u);
        wipe(&mut t);
    }
    out
}

/// The 802.11 PRF (IEEE 802.11-2020 12.7.1.2): `out.len()` bytes of HMAC-SHA1(K, A || 0 ||
/// B || i) for i = 0, 1, ...
pub fn prf(key: &[u8], label: &[u8], data: &[u8], out: &mut [u8]) {
    let h = HmacSha1::new(key);
    let mut i = 0u8;
    let mut at = 0;
    while at < out.len() {
        let mut d = h.mac(&[label, &[0], data, &[i]]);
        let n = (out.len() - at).min(20);
        out[at..at + n].copy_from_slice(&d[..n]);
        wipe(&mut d);
        at += n;
        i = i.wrapping_add(1);
    }
}

// ---------------------------------------------------------------------------------------
// AES-128
// ---------------------------------------------------------------------------------------

const SBOX: [u8; 256] = [
    0x63, 0x7c, 0x77, 0x7b, 0xf2, 0x6b, 0x6f, 0xc5, 0x30, 0x01, 0x67, 0x2b, 0xfe, 0xd7, 0xab, 0x76, 0xca, 0x82, 0xc9, 0x7d, 0xfa, 0x59, 0x47, 0xf0, 0xad, 0xd4, 0xa2, 0xaf, 0x9c, 0xa4, 0x72, 0xc0,
    0xb7, 0xfd, 0x93, 0x26, 0x36, 0x3f, 0xf7, 0xcc, 0x34, 0xa5, 0xe5, 0xf1, 0x71, 0xd8, 0x31, 0x15, 0x04, 0xc7, 0x23, 0xc3, 0x18, 0x96, 0x05, 0x9a, 0x07, 0x12, 0x80, 0xe2, 0xeb, 0x27, 0xb2, 0x75,
    0x09, 0x83, 0x2c, 0x1a, 0x1b, 0x6e, 0x5a, 0xa0, 0x52, 0x3b, 0xd6, 0xb3, 0x29, 0xe3, 0x2f, 0x84, 0x53, 0xd1, 0x00, 0xed, 0x20, 0xfc, 0xb1, 0x5b, 0x6a, 0xcb, 0xbe, 0x39, 0x4a, 0x4c, 0x58, 0xcf,
    0xd0, 0xef, 0xaa, 0xfb, 0x43, 0x4d, 0x33, 0x85, 0x45, 0xf9, 0x02, 0x7f, 0x50, 0x3c, 0x9f, 0xa8, 0x51, 0xa3, 0x40, 0x8f, 0x92, 0x9d, 0x38, 0xf5, 0xbc, 0xb6, 0xda, 0x21, 0x10, 0xff, 0xf3, 0xd2,
    0xcd, 0x0c, 0x13, 0xec, 0x5f, 0x97, 0x44, 0x17, 0xc4, 0xa7, 0x7e, 0x3d, 0x64, 0x5d, 0x19, 0x73, 0x60, 0x81, 0x4f, 0xdc, 0x22, 0x2a, 0x90, 0x88, 0x46, 0xee, 0xb8, 0x14, 0xde, 0x5e, 0x0b, 0xdb,
    0xe0, 0x32, 0x3a, 0x0a, 0x49, 0x06, 0x24, 0x5c, 0xc2, 0xd3, 0xac, 0x62, 0x91, 0x95, 0xe4, 0x79, 0xe7, 0xc8, 0x37, 0x6d, 0x8d, 0xd5, 0x4e, 0xa9, 0x6c, 0x56, 0xf4, 0xea, 0x65, 0x7a, 0xae, 0x08,
    0xba, 0x78, 0x25, 0x2e, 0x1c, 0xa6, 0xb4, 0xc6, 0xe8, 0xdd, 0x74, 0x1f, 0x4b, 0xbd, 0x8b, 0x8a, 0x70, 0x3e, 0xb5, 0x66, 0x48, 0x03, 0xf6, 0x0e, 0x61, 0x35, 0x57, 0xb9, 0x86, 0xc1, 0x1d, 0x9e,
    0xe1, 0xf8, 0x98, 0x11, 0x69, 0xd9, 0x8e, 0x94, 0x9b, 0x1e, 0x87, 0xe9, 0xce, 0x55, 0x28, 0xdf, 0x8c, 0xa1, 0x89, 0x0d, 0xbf, 0xe6, 0x42, 0x68, 0x41, 0x99, 0x2d, 0x0f, 0xb0, 0x54, 0xbb, 0x16,
];

/// The inverse S-box, computed from [`SBOX`].
const fn inv_sbox() -> [u8; 256] {
    let mut t = [0u8; 256];
    let mut i = 0;
    while i < 256 {
        t[SBOX[i] as usize] = i as u8;
        i += 1;
    }
    t
}
const INV_SBOX: [u8; 256] = inv_sbox();

fn xtime(x: u8) -> u8 {
    (x << 1) ^ (((x >> 7) & 1) * 0x1b)
}

fn gmul(mut a: u8, mut b: u8) -> u8 {
    let mut p = 0u8;
    while b != 0 {
        if b & 1 != 0 {
            p ^= a;
        }
        a = xtime(a);
        b >>= 1;
    }
    p
}

/// An expanded AES-128 key (11 round keys).
pub struct Aes128 {
    rk: [[u8; 16]; 11],
}

impl Drop for Aes128 {
    fn drop(&mut self) {
        for r in self.rk.iter_mut() {
            wipe(r);
        }
    }
}

impl Aes128 {
    pub fn new(key: &[u8; 16]) -> Aes128 {
        let mut rk = [[0u8; 16]; 11];
        rk[0] = *key;
        let mut rcon = 1u8;
        for r in 1..11 {
            let p = rk[r - 1];
            let mut t = [SBOX[p[13] as usize] ^ rcon, SBOX[p[14] as usize], SBOX[p[15] as usize], SBOX[p[12] as usize]];
            rcon = xtime(rcon);
            let mut k = [0u8; 16];
            for w in 0..4 {
                for j in 0..4 {
                    k[4 * w + j] = p[4 * w + j] ^ t[j];
                }
                t = [k[4 * w], k[4 * w + 1], k[4 * w + 2], k[4 * w + 3]];
            }
            rk[r] = k;
        }
        Aes128 { rk }
    }

    pub fn encrypt(&self, b: &mut [u8; 16]) {
        xor16(b, &self.rk[0]);
        for r in 1..11 {
            for x in b.iter_mut() {
                *x = SBOX[*x as usize];
            }
            shift_rows(b);
            if r != 10 {
                mix_columns(b);
            }
            xor16(b, &self.rk[r]);
        }
    }

    pub fn decrypt(&self, b: &mut [u8; 16]) {
        xor16(b, &self.rk[10]);
        for r in (0..10).rev() {
            inv_shift_rows(b);
            for x in b.iter_mut() {
                *x = INV_SBOX[*x as usize];
            }
            xor16(b, &self.rk[r]);
            if r != 0 {
                inv_mix_columns(b);
            }
        }
    }
}

fn xor16(b: &mut [u8; 16], k: &[u8; 16]) {
    for i in 0..16 {
        b[i] ^= k[i];
    }
}

// (the state is column-major: byte 4c + r is row r of column c)
fn shift_rows(b: &mut [u8; 16]) {
    let s = *b;
    for c in 0..4 {
        for r in 0..4 {
            b[4 * c + r] = s[4 * ((c + r) % 4) + r];
        }
    }
}

fn inv_shift_rows(b: &mut [u8; 16]) {
    let s = *b;
    for c in 0..4 {
        for r in 0..4 {
            b[4 * ((c + r) % 4) + r] = s[4 * c + r];
        }
    }
}

fn mix_columns(b: &mut [u8; 16]) {
    for c in 0..4 {
        let a = [b[4 * c], b[4 * c + 1], b[4 * c + 2], b[4 * c + 3]];
        b[4 * c] = xtime(a[0]) ^ (xtime(a[1]) ^ a[1]) ^ a[2] ^ a[3];
        b[4 * c + 1] = a[0] ^ xtime(a[1]) ^ (xtime(a[2]) ^ a[2]) ^ a[3];
        b[4 * c + 2] = a[0] ^ a[1] ^ xtime(a[2]) ^ (xtime(a[3]) ^ a[3]);
        b[4 * c + 3] = (xtime(a[0]) ^ a[0]) ^ a[1] ^ a[2] ^ xtime(a[3]);
    }
}

fn inv_mix_columns(b: &mut [u8; 16]) {
    for c in 0..4 {
        let a = [b[4 * c], b[4 * c + 1], b[4 * c + 2], b[4 * c + 3]];
        b[4 * c] = gmul(a[0], 14) ^ gmul(a[1], 11) ^ gmul(a[2], 13) ^ gmul(a[3], 9);
        b[4 * c + 1] = gmul(a[0], 9) ^ gmul(a[1], 14) ^ gmul(a[2], 11) ^ gmul(a[3], 13);
        b[4 * c + 2] = gmul(a[0], 13) ^ gmul(a[1], 9) ^ gmul(a[2], 14) ^ gmul(a[3], 11);
        b[4 * c + 3] = gmul(a[0], 11) ^ gmul(a[1], 13) ^ gmul(a[2], 9) ^ gmul(a[3], 14);
    }
}

// ---------------------------------------------------------------------------------------
// AES key wrap (RFC 3394), 64-bit blocks, the default IV A6A6A6A6A6A6A6A6
// ---------------------------------------------------------------------------------------

const KW_IV: [u8; 8] = [0xa6; 8];

/// Wraps `plain` (a multiple of 8 bytes, at least 16) with `kek` (the test authenticator).
pub fn key_wrap(kek: &[u8; 16], plain: &[u8]) -> Option<Vec<u8>> {
    if plain.len() % 8 != 0 || plain.len() < 16 {
        return None;
    }
    let aes = Aes128::new(kek);
    let n = plain.len() / 8;
    let mut a = KW_IV;
    let mut r: Vec<u8> = plain.to_vec();
    for j in 0..6u64 {
        for i in 0..n {
            let mut b = [0u8; 16];
            b[..8].copy_from_slice(&a);
            b[8..].copy_from_slice(&r[8 * i..8 * i + 8]);
            aes.encrypt(&mut b);
            let t = (n as u64) * j + i as u64 + 1;
            a.copy_from_slice(&b[..8]);
            for (x, y) in a.iter_mut().zip(t.to_be_bytes()) {
                *x ^= y;
            }
            r[8 * i..8 * i + 8].copy_from_slice(&b[8..]);
            wipe(&mut b);
        }
    }
    let mut out = a.to_vec();
    out.extend_from_slice(&r);
    wipe(&mut r);
    Some(out)
}

/// Unwraps `wrapped` (n+1 blocks of 8 bytes, n >= 2) with `kek`; `None` if the integrity
/// check fails or the length is wrong.
pub fn key_unwrap(kek: &[u8; 16], wrapped: &[u8]) -> Option<Vec<u8>> {
    if wrapped.len() % 8 != 0 || wrapped.len() < 24 {
        return None;
    }
    let aes = Aes128::new(kek);
    let n = wrapped.len() / 8 - 1;
    let mut a = [0u8; 8];
    a.copy_from_slice(&wrapped[..8]);
    let mut r: Vec<u8> = wrapped[8..].to_vec();
    for j in (0..6u64).rev() {
        for i in (0..n).rev() {
            let t = (n as u64) * j + i as u64 + 1;
            let mut b = [0u8; 16];
            for (k, y) in t.to_be_bytes().iter().enumerate() {
                b[k] = a[k] ^ y;
            }
            b[8..].copy_from_slice(&r[8 * i..8 * i + 8]);
            aes.decrypt(&mut b);
            a.copy_from_slice(&b[..8]);
            r[8 * i..8 * i + 8].copy_from_slice(&b[8..]);
            wipe(&mut b);
        }
    }
    if !ct_eq(&a, &KW_IV) {
        wipe(&mut r);
        return None;
    }
    Some(r)
}

// ---------------------------------------------------------------------------------------
// CCMP (IEEE 802.11-2020 12.5.3): AES-CCM, M = 8 (MIC), L = 2
// ---------------------------------------------------------------------------------------

/// The CCMP header length and MIC length.
pub const CCMP_HDR: usize = 8;
pub const CCMP_MIC: usize = 8;

/// The MAC header length of data frame `f` (24, 26 with QoS, 30 with QoS and HT
/// control, 6 more with four addresses); `None` if it is not a data frame or too short.
pub fn data_hdr_len(f: &[u8]) -> Option<usize> {
    if f.len() < 24 || (f[0] >> 2) & 3 != 2 {
        return None;
    }
    let mut n = 24;
    if f[1] & 3 == 3 {
        n += 6;
    }
    if f[0] & 0x80 != 0 {
        n += 2;
        if f[1] & 0x80 != 0 {
            n += 4;
        }
    }
    if f.len() < n {
        None
    } else {
        Some(n)
    }
}

// w24-w begin
/// The MAC header length of a frame CCMP protects: a data frame ([`data_hdr_len`]) or a
/// management frame (24 bytes; PMF's robust management frames, 12.5.3).
pub fn ccmp_hdr_len(f: &[u8]) -> Option<usize> {
    if f.len() >= 24 && (f[0] >> 2) & 3 == 0 {
        return Some(24);
    }
    data_hdr_len(f)
}
// w24-w end

/// The CCMP header for packet number `pn` and key ID `key_id` (ExtIV set).
pub fn ccmp_header(pn: u64, key_id: u8) -> [u8; 8] {
    let p = pn.to_le_bytes();
    [p[0], p[1], 0, 0x20 | (key_id & 3) << 6, p[2], p[3], p[4], p[5]]
}

/// The packet number and key ID of a CCMP header; `None` without ExtIV.
pub fn ccmp_pn(h: &[u8]) -> Option<(u64, u8)> {
    if h.len() < 8 || h[3] & 0x20 == 0 {
        return None;
    }
    Some((u64::from_le_bytes([h[0], h[1], h[4], h[5], h[6], h[7], 0, 0]), h[3] >> 6))
}

/// The CCM nonce and the additional authenticated data of a data frame's header `h`
/// (12.5.3.3.3, 12.5.3.3.4).
fn ccmp_nonce_aad(h: &[u8], pn: u64) -> ([u8; 13], Vec<u8>) {
    // w24-w: management frames (PMF, 12.5.3.3.3/4): no subtype masking, no QoS, the nonce's
    // management flag
    let mgmt = (h[0] >> 2) & 3 == 0;
    let qos = !mgmt && h[0] & 0x80 != 0;
    let a4 = !mgmt && h[1] & 3 == 3;
    let mut aad = Vec::with_capacity(32);
    // FC: subtype bits 4-6 masked (the QoS bit 7 kept), retry, power management, more data
    // masked, protected set, order masked in QoS frames
    aad.push(if mgmt { h[0] } else { h[0] & 0x8f });
    aad.push((h[1] & !(0x08 | 0x10 | 0x20) | 0x40) & if qos { 0x7f } else { 0xff });
    aad.extend_from_slice(&h[4..22]);
    // sequence control: the sequence number masked, the fragment number kept
    aad.push(h[22] & 0x0f);
    aad.push(0);
    let mut prio = 0u8;
    if a4 {
        aad.extend_from_slice(&h[24..30]);
    }
    if qos {
        let q = if a4 { 30 } else { 24 };
        prio = h[q] & 0x0f;
        aad.push(h[q] & 0x0f);
        aad.push(0);
    }
    let mut nonce = [0u8; 13];
    nonce[0] = prio | if mgmt { 0x10 } else { 0 };
    nonce[1..7].copy_from_slice(&h[10..16]);
    let p = pn.to_be_bytes();
    nonce[7..13].copy_from_slice(&p[2..8]);
    (nonce, aad)
}

/// CCM's CBC-MAC (the 8-byte MIC before encryption) of `aad` and `data`.
fn ccm_mac(aes: &Aes128, nonce: &[u8; 13], aad: &[u8], data: &[u8]) -> [u8; 16] {
    let mut x = [0u8; 16];
    x[0] = 0x59; // Adata, M = 8, L = 2
    x[1..14].copy_from_slice(nonce);
    x[14..16].copy_from_slice(&(data.len() as u16).to_be_bytes());
    aes.encrypt(&mut x);
    // the AAD with its 2-byte length, padded to 16
    let mut a = Vec::with_capacity(aad.len() + 18);
    a.extend_from_slice(&(aad.len() as u16).to_be_bytes());
    a.extend_from_slice(aad);
    while a.len() % 16 != 0 {
        a.push(0);
    }
    for blk in a.chunks(16).chain(data.chunks(16)) {
        for (i, v) in blk.iter().enumerate() {
            x[i] ^= v;
        }
        aes.encrypt(&mut x);
    }
    x
}

/// CCM's counter blocks: XORs keystream block `i` (from 1) into `data`, and returns S0.
fn ccm_ctr(aes: &Aes128, nonce: &[u8; 13], data: &mut [u8]) -> [u8; 16] {
    let mut a = [0u8; 16];
    a[0] = 0x01;
    a[1..14].copy_from_slice(nonce);
    let mut s0 = a;
    aes.encrypt(&mut s0);
    for (i, blk) in data.chunks_mut(16).enumerate() {
        let mut s = a;
        s[14..16].copy_from_slice(&((i + 1) as u16).to_be_bytes());
        aes.encrypt(&mut s);
        for (j, v) in blk.iter_mut().enumerate() {
            *v ^= s[j];
        }
    }
    s0
}

/// Encrypts plaintext data frame `f` (no security header; its Protected bit may be clear)
/// with temporal key `tk`, packet number `pn` and key ID: the frame with the Protected bit,
/// the CCMP header, the encrypted body and the MIC. `None` if `f` is not a data frame.
pub fn ccmp_encrypt(tk: &[u8; 16], f: &[u8], pn: u64, key_id: u8) -> Option<Vec<u8>> {
    let hl = ccmp_hdr_len(f)?;
    let mut h = f[..hl].to_vec();
    h[1] |= 0x40;
    let (nonce, aad) = ccmp_nonce_aad(&h, pn);
    let aes = Aes128::new(tk);
    let mut body = f[hl..].to_vec();
    let t = ccm_mac(&aes, &nonce, &aad, &body);
    let s0 = ccm_ctr(&aes, &nonce, &mut body);
    let mut out = h;
    out.extend_from_slice(&ccmp_header(pn, key_id));
    out.extend_from_slice(&body);
    for i in 0..CCMP_MIC {
        out.push(t[i] ^ s0[i]);
    }
    Some(out)
}

/// Decrypts and checks protected data frame `f` (header, CCMP header, body, MIC; no FCS):
/// the plaintext frame (Protected bit clear, no CCMP header or MIC) and the packet number
/// and key ID. `None`: malformed or the MIC does not match.
/// w24-w review 1: checks a frame the chip decrypted (header, CCMP header, the plaintext
/// body, the MIC as it came: the chip's own MIC check is not documented for management
/// frames, so it is not relied on): the MIC must check with `tk`, either as received
/// (T ^ S0) or should the chip have left it decrypted (T). The plaintext frame (Protected
/// clear, no CCMP header or MIC), packet number and key ID; `None` if it does not check.
pub fn ccmp_check_decrypted(tk: &[u8; 16], f: &[u8]) -> Option<(Vec<u8>, u64, u8)> {
    let hl = ccmp_hdr_len(f)?;
    if f.len() < hl + CCMP_HDR + CCMP_MIC {
        return None;
    }
    let (pn, kid) = ccmp_pn(&f[hl..hl + CCMP_HDR])?;
    let (nonce, aad) = ccmp_nonce_aad(&f[..hl], pn);
    let aes = Aes128::new(tk);
    let body = &f[hl + CCMP_HDR..f.len() - CCMP_MIC];
    let s0 = ccm_ctr(&aes, &nonce, &mut []);
    let t = ccm_mac(&aes, &nonce, &aad, body);
    let mut enc = [0u8; CCMP_MIC];
    for i in 0..CCMP_MIC {
        enc[i] = t[i] ^ s0[i];
    }
    let got = &f[f.len() - CCMP_MIC..];
    if !(ct_eq(&enc, got) || ct_eq(&t[..CCMP_MIC], got)) {
        return None;
    }
    let mut out = f[..hl].to_vec();
    out[1] &= !0x40;
    out.extend_from_slice(body);
    Some((out, pn, kid))
}

pub fn ccmp_decrypt(tk: &[u8; 16], f: &[u8]) -> Option<(Vec<u8>, u64, u8)> {
    let hl = ccmp_hdr_len(f)?;
    if f.len() < hl + CCMP_HDR + CCMP_MIC {
        return None;
    }
    let (pn, kid) = ccmp_pn(&f[hl..hl + CCMP_HDR])?;
    let (nonce, aad) = ccmp_nonce_aad(&f[..hl], pn);
    let aes = Aes128::new(tk);
    let mut body = f[hl + CCMP_HDR..f.len() - CCMP_MIC].to_vec();
    let s0 = ccm_ctr(&aes, &nonce, &mut body);
    let t = ccm_mac(&aes, &nonce, &aad, &body);
    let mut mic = [0u8; CCMP_MIC];
    for i in 0..CCMP_MIC {
        mic[i] = t[i] ^ s0[i];
    }
    if !ct_eq(&mic, &f[f.len() - CCMP_MIC..]) {
        wipe(&mut body);
        return None;
    }
    let mut out = f[..hl].to_vec();
    out[1] &= !0x40;
    out.extend_from_slice(&body);
    Some((out, pn, kid))
}

// ---------------------------------------------------------------------------------------
// Michael (TKIP's message integrity code, IEEE 802.11-2020 12.5.2.3)
// ---------------------------------------------------------------------------------------

fn michael_block(l: &mut u32, r: &mut u32) {
    *r ^= l.rotate_left(17);
    *l = l.wrapping_add(*r);
    *r ^= ((*l & 0xff00ff00) >> 8) | ((*l & 0x00ff00ff) << 8);
    *l = l.wrapping_add(*r);
    *r ^= l.rotate_left(3);
    *l = l.wrapping_add(*r);
    *r ^= l.rotate_right(2);
    *l = l.wrapping_add(*r);
}

/// Michael over `data` with the 8-byte key `key`.
pub fn michael(key: &[u8; 8], data: &[u8]) -> [u8; 8] {
    let mut l = u32::from_le_bytes([key[0], key[1], key[2], key[3]]);
    let mut r = u32::from_le_bytes([key[4], key[5], key[6], key[7]]);
    let mut m = data.to_vec();
    m.push(0x5a);
    m.extend_from_slice(&[0, 0, 0, 0]);
    while m.len() % 4 != 0 {
        m.push(0);
    }
    for w in m.chunks(4) {
        l ^= u32::from_le_bytes([w[0], w[1], w[2], w[3]]);
        michael_block(&mut l, &mut r);
    }
    let mut out = [0u8; 8];
    out[..4].copy_from_slice(&l.to_le_bytes());
    out[4..].copy_from_slice(&r.to_le_bytes());
    out
}

/// The Michael MIC of an MSDU (12.5.2.3.3): DA, SA, priority, three zero bytes, data.
pub fn michael_msdu(key: &[u8; 8], da: &[u8; 6], sa: &[u8; 6], prio: u8, data: &[u8]) -> [u8; 8] {
    let mut m = Vec::with_capacity(16 + data.len());
    m.extend_from_slice(da);
    m.extend_from_slice(sa);
    m.extend_from_slice(&[prio & 0x0f, 0, 0, 0]);
    m.extend_from_slice(data);
    michael(key, &m)
}

/// The TSC (packet number) and key ID of a TKIP IV/extended IV (8 bytes); `None` without
/// ExtIV.
pub fn tkip_tsc(iv: &[u8]) -> Option<(u64, u8)> {
    if iv.len() < 8 || iv[3] & 0x20 == 0 {
        return None;
    }
    Some((u64::from_le_bytes([iv[2], iv[0], iv[4], iv[5], iv[6], iv[7], 0, 0]), iv[3] >> 6))
}
// w22-f end
