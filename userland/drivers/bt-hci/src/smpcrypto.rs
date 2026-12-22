// w25-t begin (the whole file)
//! The cryptography of LE pairing (Security Manager, Core 5.4 Vol 3 Part H 2.2): the AES-128
//! block cipher (FIPS 197), AES-CMAC (RFC 4493), the legacy functions c1/s1, the LE Secure
//! Connections functions f4/f5/f6/g2, ah (resolvable private addresses), and P-256 ECDH
//! (the `p256` crate). AES and CMAC are the ones group 22-F/24-W wrote for the Wi-Fi driver
//! (copied: one crate does not use another's sources). Values go in and out in the order
//! SMP puts them on the air (least significant octet first); the functions turn them
//! around where the specification computes most significant octet first. Written for Hydra.

use alloc::vec::Vec;
use p256::elliptic_curve::sec1::{FromEncodedPoint, ToEncodedPoint};
use p256::{EncodedPoint, PublicKey, SecretKey};

/// Overwrites `b` with zeros in a way the compiler does not remove.
pub fn wipe(b: &mut [u8]) {
    for x in b.iter_mut() {
        unsafe { core::ptr::write_volatile(x, 0) };
    }
    core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
}

/// Compares in time that does not depend on where the inputs differ.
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


fn xtime(x: u8) -> u8 {
    (x << 1) ^ (((x >> 7) & 1) * 0x1b)
}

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

fn mix_columns(b: &mut [u8; 16]) {
    for c in 0..4 {
        let a = [b[4 * c], b[4 * c + 1], b[4 * c + 2], b[4 * c + 3]];
        b[4 * c] = xtime(a[0]) ^ (xtime(a[1]) ^ a[1]) ^ a[2] ^ a[3];
        b[4 * c + 1] = a[0] ^ xtime(a[1]) ^ (xtime(a[2]) ^ a[2]) ^ a[3];
        b[4 * c + 2] = a[0] ^ a[1] ^ xtime(a[2]) ^ (xtime(a[3]) ^ a[3]);
        b[4 * c + 3] = (xtime(a[0]) ^ a[0]) ^ a[1] ^ a[2] ^ xtime(a[3]);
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

fn rev<const N: usize>(a: &[u8; N]) -> [u8; N] {
    let mut r = *a;
    r.reverse();
    r
}

/// The security function e (AES-128) on values in SMP's octet order.
pub fn e(key: &[u8; 16], data: &[u8; 16]) -> [u8; 16] {
    let aes = Aes128::new(&rev(key));
    let mut b = rev(data);
    aes.encrypt(&mut b);
    rev(&b)
}

fn xor(a: &[u8; 16], b: &[u8; 16]) -> [u8; 16] {
    core::array::from_fn(|i| a[i] ^ b[i])
}

/// Legacy pairing's confirm value c1 (`preq`, `pres`: the whole Pairing Request and Response
/// PDUs; addresses with their types `iat`, `rat`: 0 public, 1 random).
pub fn c1(k: &[u8; 16], r: &[u8; 16], preq: &[u8; 7], pres: &[u8; 7], iat: u8, ia: &[u8; 6], rat: u8, ra: &[u8; 6]) -> [u8; 16] {
    let mut p1 = [0u8; 16];
    p1[0] = iat;
    p1[1] = rat;
    p1[2..9].copy_from_slice(preq);
    p1[9..16].copy_from_slice(pres);
    let mut p2 = [0u8; 16];
    p2[..6].copy_from_slice(ra);
    p2[6..12].copy_from_slice(ia);
    let t = e(k, &xor(r, &p1));
    e(k, &xor(&t, &p2))
}

/// Legacy pairing's short-term key s1.
pub fn s1(k: &[u8; 16], r1: &[u8; 16], r2: &[u8; 16]) -> [u8; 16] {
    let mut r = [0u8; 16];
    r[..8].copy_from_slice(&r2[..8]);
    r[8..].copy_from_slice(&r1[..8]);
    e(k, &r)
}

/// The random address hash ah (resolvable private addresses): `r` the address's upper 24
/// bits (prand), the hash its lower 24.
pub fn ah(irk: &[u8; 16], r: &[u8; 3]) -> [u8; 3] {
    let mut b = [0u8; 16];
    b[..3].copy_from_slice(r);
    let h = e(irk, &b);
    [h[0], h[1], h[2]]
}

/// Whether resolvable private address `rpa` (SMP order) belongs to the device with `irk`.
pub fn rpa_matches(irk: &[u8; 16], rpa: &[u8; 6]) -> bool {
    rpa[5] & 0xC0 == 0x40 && ct_eq(&ah(irk, &[rpa[3], rpa[4], rpa[5]]), &rpa[..3])
}

// LE Secure Connections: the specification's order (most significant octet first) inside;
// the callers turn the PDUs' values around (`be`).

/// An SMP value (least significant octet first) in the specification's order.
pub fn be<const N: usize>(a: &[u8; N]) -> [u8; N] {
    rev(a)
}

/// f4: the confirm value of LE Secure Connections.
pub fn f4(u: &[u8; 32], v: &[u8; 32], x: &[u8; 16], z: u8) -> [u8; 16] {
    cmac(x, &[u, v, &[z]])
}

/// f5: MacKey and LTK from the DHKey `w` (`a1`, `a2`: address type octet then address).
pub fn f5(w: &[u8; 32], n1: &[u8; 16], n2: &[u8; 16], a1: &[u8; 7], a2: &[u8; 7]) -> ([u8; 16], [u8; 16]) {
    const SALT: [u8; 16] = [0x6C, 0x88, 0x83, 0x91, 0xAA, 0xF5, 0xA5, 0x38, 0x60, 0x37, 0x0B, 0xDB, 0x5A, 0x60, 0x83, 0xBE];
    let mut t = cmac(&SALT, &[w]);
    let mac = cmac(&t, &[&[0], b"btle", n1, n2, a1, a2, &[0x01, 0x00]]);
    let ltk = cmac(&t, &[&[1], b"btle", n1, n2, a1, a2, &[0x01, 0x00]]);
    wipe(&mut t);
    (mac, ltk)
}

/// f6: the DHKey check value (`io`: AuthReq, OOB data flag, IO capability).
pub fn f6(w: &[u8; 16], n1: &[u8; 16], n2: &[u8; 16], r: &[u8; 16], io: &[u8; 3], a1: &[u8; 7], a2: &[u8; 7]) -> [u8; 16] {
    cmac(w, &[n1, n2, r, io, a1, a2])
}

/// g2: the six-digit number of numeric comparison.
pub fn g2(u: &[u8; 32], v: &[u8; 32], x: &[u8; 16], y: &[u8; 16]) -> u32 {
    let m = cmac(x, &[u, v, y]);
    u32::from_be_bytes([m[12], m[13], m[14], m[15]]) % 1_000_000
}

/// The debug key pair's public X coordinate (Core Vol 3 Part H 2.3.5.6.1, most significant
/// octet first): a peer that uses it is refused (anyone can read its traffic).
pub const DEBUG_PUBLIC_X: [u8; 32] = [
    0x20, 0xb0, 0x03, 0xd2, 0xf2, 0x97, 0xbe, 0x2c, 0x5e, 0x2c, 0x83, 0xa7, 0xe9, 0xf9, 0xa5, 0xb9,
    0xef, 0xf4, 0x91, 0x11, 0xac, 0xf4, 0xfd, 0xdb, 0xcc, 0x03, 0x01, 0x48, 0x0e, 0x35, 0x9d, 0xe6,
];

/// A P-256 key pair for one pairing.
pub struct KeyPair {
    secret: SecretKey,
    /// The public key's X and Y (most significant octet first).
    pub x: [u8; 32],
    pub y: [u8; 32],
}

impl KeyPair {
    /// From 32 random bytes (`None` if they are not a valid scalar: try again).
    pub fn from_random(r: &[u8; 32]) -> Option<KeyPair> {
        let secret = SecretKey::from_slice(r).ok()?;
        let p = secret.public_key().to_encoded_point(false);
        let mut x = [0u8; 32];
        let mut y = [0u8; 32];
        x.copy_from_slice(p.x()?);
        y.copy_from_slice(p.y()?);
        Some(KeyPair { secret, x, y })
    }

    /// The DHKey with the peer's public key (X, Y most significant octet first): `None` if
    /// the point is not on the curve (an invalid-curve attack) or is the debug key.
    pub fn dhkey(&self, x: &[u8; 32], y: &[u8; 32]) -> Option<[u8; 32]> {
        if ct_eq(x, &DEBUG_PUBLIC_X) {
            return None;
        }
        let ep = EncodedPoint::from_affine_coordinates(x.into(), y.into(), false);
        let pk: PublicKey = Option::from(PublicKey::from_encoded_point(&ep))?;
        let scalar: p256::Scalar = *self.secret.to_nonzero_scalar();
        let shared = (pk.to_projective() * scalar).to_affine().to_encoded_point(false);
        let mut out = [0u8; 32];
        out.copy_from_slice(shared.x()?);
        Some(out)
    }
}

#[cfg(test)]
std::thread_local! {
    /// Host tests: this thread's random numbers fail (a CPU without RDRAND).
    pub static RNG_OFF: core::cell::Cell<bool> = const { core::cell::Cell::new(false) };
}

/// Random bytes: the CPU's RDRAND mixed through SHA-256 with a running state and counter.
/// 25-T review 1 (m4): there is no fallback. Without RDRAND (or when it keeps failing) the
/// answer is false and `out` is zeroed: pairing is then refused, never keyed by a guessable
/// time stamp counter.
pub fn random(out: &mut [u8]) -> bool {
    #[cfg(test)]
    if RNG_OFF.with(|x| x.get()) {
        wipe(out);
        return false;
    }
    use core::sync::atomic::{AtomicU64, Ordering};
    static STATE: AtomicU64 = AtomicU64::new(0xbb67_ae85_84ca_a73b);
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    #[cfg(target_arch = "x86_64")]
    fn hw() -> Option<u64> {
        if core::arch::x86_64::__cpuid(1).ecx & (1 << 30) == 0 {
            return None;
        }
        #[target_feature(enable = "rdrand")]
        unsafe fn rd() -> Option<u64> {
            for _ in 0..10 {
                let mut v = 0u64;
                if core::arch::x86_64::_rdrand64_step(&mut v) == 1 {
                    return Some(v);
                }
            }
            None
        }
        unsafe { rd() }
    }
    let mut at = 0;
    while at < out.len() {
        let mut seed: Vec<u8> = Vec::with_capacity(56);
        let c = COUNTER.fetch_add(1, Ordering::Relaxed);
        seed.extend_from_slice(&STATE.load(Ordering::Relaxed).to_le_bytes());
        seed.extend_from_slice(&c.to_le_bytes());
        for _ in 0..5 {
            let Some(v) = hw() else {
                wipe(&mut seed);
                wipe(out);
                return false;
            };
            seed.extend_from_slice(&v.to_le_bytes());
        }
        let h = crate::sha256::digest(&seed);
        wipe(&mut seed);
        STATE.store(u64::from_le_bytes([h[24], h[25], h[26], h[27], h[28], h[29], h[30], h[31]]) ^ c, Ordering::Relaxed);
        let n = (out.len() - at).min(16);
        out[at..at + n].copy_from_slice(&h[..n]);
        at += n;
    }
    true
}
// w25-t end
