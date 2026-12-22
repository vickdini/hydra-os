// w24-w begin (the whole file)
//! WPA3-Personal: Simultaneous Authentication of Equals (SAE, IEEE 802.11-2020 12.4) in the
//! driver (step W4), for the station side, ECC group 19 (NIST P-256) only. Written for Hydra
//! from the standard (no ported code); the curve arithmetic is RustCrypto's `p256` crate
//! (MIT or Apache-2.0, constant time).
//!
//! - The password element: hunting and pecking (12.4.4.2.2, 40 rounds at least, the loop
//!   never stops early) or hash-to-element (H2E, 12.4.4.2.3: the SSWU map of RFC 9380 on two
//!   HKDF outputs, then `val * PT`).
//! - The commit (scalar, element), the peer's commit checked (1 < scalar < r, the element on
//!   the curve, not our own values reflected), the shared secret `k`, keyseed, KCK and PMK,
//!   the PMKID, and the confirm (12.4.5).
//! - The frames' bodies (authentication algorithm 3): commit with the anti-clogging token
//!   (12.4.6, in its container element for H2E), confirm with the send-confirm counter.
//!
//! The password is kept by the caller as long as the network may be joined again (hunting
//! and pecking needs it with each access point's address; H2E's PT is derived from it once
//! per SSID). Nothing here logs secrets; scalars and keys are wiped when dropped.

use alloc::vec::Vec;

use p256::elliptic_curve::bigint::{Encoding, U256};
use p256::elliptic_curve::generic_array::GenericArray;
use p256::elliptic_curve::group::Group;
use p256::elliptic_curve::hash2curve::{FromOkm, MapToCurve};
use p256::elliptic_curve::point::DecompressPoint;
use p256::elliptic_curve::sec1::{EncodedPoint, FromEncodedPoint, ToEncodedPoint};
use p256::elliptic_curve::subtle::{Choice, ConditionallySelectable};
use p256::elliptic_curve::{Field, PrimeField};
use p256::{AffinePoint, FieldElement, NistP256, ProjectivePoint, Scalar};

use crate::crypto::wipe;
use crate::kdf;

/// The authentication algorithm number of SAE.
pub const ALG_SAE: u16 = 3;
/// The one group Hydra offers: 256-bit random ECP group (P-256).
pub const GROUP: u16 = 19;
/// Status codes (IEEE 802.11-2020 Table 9-50).
pub const STATUS_ANTI_CLOGGING: u16 = 76;
pub const STATUS_UNSUPPORTED_GROUP: u16 = 77;
pub const STATUS_UNKNOWN_PASSWORD_ID: u16 = 123;
pub const STATUS_H2E: u16 = 126;
pub const STATUS_SAE_PK: u16 = 127;
/// Element extension IDs.
pub const EXT_ANTI_CLOGGING: u8 = 93;
pub const EXT_PASSWORD_ID: u8 = 33;
pub const EXT_REJECTED_GROUPS: u8 = 92;
/// Hunting and pecking: rounds at least (dot11 "k", hostapd's `dragonfly_min_pwe_loop_iter`
/// for ECC groups), at most.
pub const HNP_MIN_ROUNDS: u8 = 40;
pub const HNP_MAX_ROUNDS: u8 = 200;

/// The prime p of P-256 (big-endian), the KDF's context in hunting and pecking.
pub const PRIME: [u8; 32] = hex32("ffffffff00000001000000000000000000000000ffffffffffffffffffffffff");
/// The curve's b.
const B: [u8; 32] = hex32("5ac635d8aa3a93e7b3ebbd55769886bc651d06b0cc53b0f63bce3c3e27d2604b");
/// The group order r.
pub const ORDER: [u8; 32] = hex32("ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551");

const fn hexval(c: u8) -> u8 {
    match c {
        b'0'..=b'9' => c - b'0',
        b'a'..=b'f' => c - b'a' + 10,
        _ => 0,
    }
}

pub const fn hex32(s: &str) -> [u8; 32] {
    let b = s.as_bytes();
    let mut o = [0u8; 32];
    let mut i = 0;
    while i < 32 {
        o[i] = hexval(b[2 * i]) << 4 | hexval(b[2 * i + 1]);
        i += 1;
    }
    o
}

fn fe(b: &[u8; 32]) -> Option<FieldElement> {
    Option::from(FieldElement::from_bytes(GenericArray::from_slice(b)))
}

/// `max(a, b) || min(a, b)` of two MAC addresses.
fn max_min(a: &[u8; 6], b: &[u8; 6]) -> [u8; 12] {
    let (hi, lo) = if a > b { (a, b) } else { (b, a) };
    let mut o = [0u8; 12];
    o[..6].copy_from_slice(hi);
    o[6..].copy_from_slice(lo);
    o
}

/// x and y of a point (64 bytes); `None` for the point at infinity.
pub fn point_bytes(p: &AffinePoint) -> Option<[u8; 64]> {
    let e = p.to_encoded_point(false);
    let (x, y) = (e.x()?, e.y()?);
    let mut o = [0u8; 64];
    o[..32].copy_from_slice(x);
    o[32..].copy_from_slice(y);
    Some(o)
}

/// The point of 64 bytes x || y if it is on the curve.
pub fn point_from(b: &[u8]) -> Option<AffinePoint> {
    if b.len() != 64 {
        return None;
    }
    let e = EncodedPoint::<NistP256>::from_affine_coordinates(GenericArray::from_slice(&b[..32]), GenericArray::from_slice(&b[32..]), false);
    Option::from(AffinePoint::from_encoded_point(&e))
}

/// A scalar of 32 big-endian bytes, if below r.
pub fn scalar_from(b: &[u8]) -> Option<Scalar> {
    if b.len() != 32 {
        return None;
    }
    Option::from(Scalar::from_repr(*GenericArray::from_slice(b)))
}

/// Hunting and pecking (12.4.4.2.2): the password element for the two addresses (in any
/// order) and `password`. Every round does the same work, at least [`HNP_MIN_ROUNDS`].
pub fn pwe_hnp(a: &[u8; 6], b: &[u8; 6], password: &[u8]) -> Option<AffinePoint> {
    let key = max_min(a, b);
    let bf = fe(&B)?;
    let three = FieldElement::ONE + FieldElement::ONE + FieldElement::ONE;
    let mut found = Choice::from(0);
    let mut x_found = FieldElement::ZERO;
    let mut odd_found = Choice::from(0);
    let mut counter = 1u8;
    loop {
        let mut seed = kdf::hmac_sha256(&key, &[password, &[counter]]);
        let mut value = [0u8; 32];
        kdf::kdf_sha256(&seed, b"SAE Hunting and Pecking", &PRIME, 256, &mut value);
        // (a value of p or more is no x: the chance is 2^-32)
        let x = FieldElement::from_bytes(GenericArray::from_slice(&value));
        let xv = x.unwrap_or(FieldElement::ZERO);
        let rhs = xv.square() * xv - three * xv + bf;
        let is_qr = rhs.sqrt().is_some() & x.is_some();
        let take = is_qr & !found;
        x_found = FieldElement::conditional_select(&x_found, &xv, take);
        odd_found = Choice::conditional_select(&odd_found, &Choice::from(seed[31] & 1), take);
        found |= is_qr;
        wipe(&mut seed);
        wipe(&mut value);
        if counter >= HNP_MIN_ROUNDS && bool::from(found) {
            break;
        }
        if counter >= HNP_MAX_ROUNDS {
            return None;
        }
        counter += 1;
    }
    // y with the parity of the seed's last bit
    Option::from(AffinePoint::decompress(&x_found.to_bytes(), odd_found))
}

/// H2E's password element base PT (12.4.4.2.3) for `ssid`, `password` and the optional
/// password identifier: SSWU(u1) + SSWU(u2).
pub fn derive_pt(ssid: &[u8], password: &[u8], id: Option<&[u8]>) -> Option<AffinePoint> {
    let mut seed = match id {
        Some(i) => kdf::hkdf_extract(ssid, &[password, i]),
        None => kdf::hkdf_extract(ssid, &[password]),
    };
    let mut v = [0u8; 48];
    kdf::hkdf_expand(&seed, b"SAE Hash to Element u1 P1", &mut v);
    let u1 = FieldElement::from_okm(GenericArray::from_slice(&v));
    kdf::hkdf_expand(&seed, b"SAE Hash to Element u2 P2", &mut v);
    let u2 = FieldElement::from_okm(GenericArray::from_slice(&v));
    wipe(&mut v);
    wipe(&mut seed);
    let p1: ProjectivePoint = u1.map_to_curve();
    let p2: ProjectivePoint = u2.map_to_curve();
    let pt = p1 + p2;
    if bool::from(pt.is_identity()) {
        return None;
    }
    Some(pt.to_affine())
}

/// H2E: PWE = val * PT, val = (HKDF-Extract(0^32, max || min of the addresses) mod (r - 1))
/// + 1.
pub fn pwe_from_pt(pt: &AffinePoint, a: &[u8; 6], b: &[u8; 6]) -> Option<AffinePoint> {
    let h = kdf::hkdf_extract(&[0u8; 32], &[&max_min(a, b)]);
    let v = U256::from_be_slice(&h);
    let rm1 = U256::from_be_slice(&ORDER).wrapping_sub(&U256::ONE);
    // (v < 2^256 < 2 (r - 1): one subtraction at most)
    let red = if v >= rm1 { v.wrapping_sub(&rm1) } else { v };
    let val = red.wrapping_add(&U256::ONE);
    let s: Scalar = Option::from(Scalar::from_repr(*GenericArray::from_slice(&val.to_be_bytes())))?;
    let p = ProjectivePoint::from(*pt) * s;
    if bool::from(p.is_identity()) {
        return None;
    }
    Some(p.to_affine())
}

/// Our commit: the private rand and mask (wiped on drop), scalar = (rand + mask) mod r and
/// element = -(mask * PWE).
pub struct Commit {
    rand: Scalar,
    pub scalar: Scalar,
    pub element: AffinePoint,
}

impl Drop for Commit {
    fn drop(&mut self) {
        self.rand = Scalar::ZERO;
    }
}

impl Commit {
    /// From `rand` and `mask` (the test vectors fix them). `None` if the scalar is 0 or 1.
    pub fn new(pwe: &AffinePoint, rand: Scalar, mut mask: Scalar) -> Option<Commit> {
        let scalar = rand + mask;
        let e = -(ProjectivePoint::from(*pwe) * mask);
        mask = Scalar::ZERO;
        let _ = mask;
        if bool::from(scalar.is_zero()) || scalar == Scalar::ONE || bool::from(e.is_identity()) {
            return None;
        }
        Some(Commit { rand, scalar, element: e.to_affine() })
    }

    /// With random rand and mask from `rng` (in [2, r - 1]).
    pub fn random(pwe: &AffinePoint, rng: &mut dyn FnMut(&mut [u8])) -> Option<Commit> {
        for _ in 0..16 {
            let r = random_scalar(rng)?;
            let m = random_scalar(rng)?;
            if let Some(c) = Commit::new(pwe, r, m) {
                return Some(c);
            }
        }
        None
    }

    pub fn scalar_bytes(&self) -> [u8; 32] {
        self.scalar.to_bytes().into()
    }

    pub fn element_bytes(&self) -> [u8; 64] {
        point_bytes(&self.element).unwrap_or([0; 64])
    }
}

fn random_scalar(rng: &mut dyn FnMut(&mut [u8])) -> Option<Scalar> {
    for _ in 0..64 {
        let mut b = [0u8; 32];
        rng(&mut b);
        let s: Option<Scalar> = Option::from(Scalar::from_repr(*GenericArray::from_slice(&b)));
        wipe(&mut b);
        if let Some(s) = s {
            if !bool::from(s.is_zero()) && s != Scalar::ONE {
                return Some(s);
            }
        }
    }
    None
}

/// What an exchange gives: KCK, PMK, PMKID.
pub struct Keys {
    pub kck: [u8; 32],
    pub pmk: [u8; 32],
    pub pmkid: [u8; 16],
}

impl Drop for Keys {
    fn drop(&mut self) {
        wipe(&mut self.kck);
        wipe(&mut self.pmk);
    }
}

/// Checks the peer's commit and derives the keys (12.4.5.4): k = F(rand * (peer-scalar *
/// PWE + PEER-ELEMENT)), keyseed = HMAC-SHA256(0^32, k), KCK || PMK = KDF-512(keyseed, "SAE
/// KCK and PMK", (scalar + peer-scalar) mod r), PMKID = the first 16 bytes of that sum.
pub fn process(own: &Commit, pwe: &AffinePoint, peer_scalar: &[u8], peer_element: &[u8]) -> Result<Keys, &'static str> {
    let ps = scalar_from(peer_scalar).ok_or("the access point's commit scalar is not below the group order")?;
    if bool::from(ps.is_zero()) || ps == Scalar::ONE {
        return Err("the access point's commit scalar is 0 or 1");
    }
    let pe = point_from(peer_element).ok_or("the access point's commit element is not on the curve")?;
    // (a reflection of our own commit, 12.4.5.4)
    if ps == own.scalar && pe == own.element {
        return Err("the access point's commit is our own (a reflection attack?)");
    }
    let kp = (ProjectivePoint::from(*pwe) * ps + ProjectivePoint::from(pe)) * own.rand;
    if bool::from(kp.is_identity()) {
        return Err("the shared secret is the point at infinity");
    }
    let mut kx = point_bytes(&kp.to_affine()).ok_or("the shared secret is the point at infinity")?;
    let mut keyseed = kdf::hmac_sha256(&[0u8; 32], &[&kx[..32]]);
    wipe(&mut kx);
    let sum: [u8; 32] = (own.scalar + ps).to_bytes().into();
    let mut out = [0u8; 64];
    kdf::kdf_sha256(&keyseed, b"SAE KCK and PMK", &sum, 512, &mut out);
    wipe(&mut keyseed);
    let mut k = Keys { kck: [0; 32], pmk: [0; 32], pmkid: [0; 16] };
    k.kck.copy_from_slice(&out[..32]);
    k.pmk.copy_from_slice(&out[32..]);
    k.pmkid.copy_from_slice(&sum[..16]);
    wipe(&mut out);
    Ok(k)
}

/// CN(KCK, send-confirm, scalar1, element1, scalar2, element2) (12.4.5.5).
pub fn confirm(kck: &[u8; 32], sc: u16, s1: &[u8; 32], e1: &[u8; 64], s2: &[u8], e2: &[u8]) -> [u8; 32] {
    kdf::hmac_sha256(kck, &[&sc.to_le_bytes(), s1, e1, s2, e2])
}

/// Whether an access point asks for H2E: its RSNXE's "SAE hash-to-element" bit (5).
pub fn rsnxe_h2e(rsnxe: &[u8]) -> bool {
    rsnxe.first().is_some_and(|b| b & (1 << 5) != 0)
}

/// What the station's exchange tells its caller after a frame.
#[derive(Debug, PartialEq, Eq)]
pub enum Step {
    /// Send this authentication frame body (algorithm, sequence and status first).
    Send(Vec<u8>),
    /// The exchange finished: the PMK and PMKID are in [`Sae::keys`].
    Done,
    /// Nothing to do (a frame ignored).
    Nothing,
    /// The exchange failed.
    Fail(&'static str, u16),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Phase {
    Committed,
    Confirmed,
    Accepted,
}

/// At most this many of the access point's commits are kept in one exchange (the oldest
/// goes for a newer one).
pub const MAX_PEERS: usize = 4;

/// Review 2: our confirm is sent again for a repeated commit at most once per this (ms).
pub const RESEND_MS: u64 = 100;

/// An access point's commit we answered: its scalar and element, the keys with it.
struct Peer {
    s: [u8; 32],
    e: [u8; 64],
    keys: Keys,
}

/// Why an exchange failed, for the link's decisions (review 1).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FailKind {
    /// No answer at all to our commit (the access point may not do SAE).
    NoAnswer,
    /// The access point said it does not do SAE (status 13) or our group (77).
    Unsupported,
    /// Our confirm went out, no confirm came back (no evidence either way).
    NoConfirm,
    /// A confirm came back and did not check: a wrong password (or a forged confirm).
    BadConfirm,
    /// Refused otherwise (another status, too many anti-clogging requests).
    Refused,
}

/// The kind of failure an access point's status in an SAE frame means.
pub fn status_kind(status: u16) -> FailKind {
    match status {
        13 | STATUS_UNSUPPORTED_GROUP => FailKind::Unsupported,
        _ => FailKind::Refused,
    }
}

/// The station's SAE exchange with one access point.
pub struct Sae {
    pub h2e: bool,
    me: [u8; 6],
    ap: [u8; 6],
    pwe: AffinePoint,
    commit: Commit,
    token: Option<Vec<u8>>,
    sc: u16,
    /// The access point's commits we answered (review 1: a later valid commit does not
    /// replace an earlier one, so one forged commit cannot spoil the exchange; the AP's
    /// confirm is checked against each), at most [`MAX_PEERS`]; the last is the current.
    peers: Vec<Peer>,
    /// The keys of the commit whose confirm checked (after [`Step::Done`]).
    pub keys: Option<Keys>,
    /// Confirms from the access point that did not check against any commit, while exactly
    /// one valid commit was seen and none was evicted (review 2: only this hints at a wrong
    /// password, never silence or a confirm among several commits).
    pub bad_confirms: u8,
    /// Confirms that did not check while several commits were seen (no evidence).
    pub unclear_confirms: u8,
    /// Valid commits taken (distinct), commits evicted for newer ones (review 2).
    pub valid_commits: u8,
    pub evicted: u8,
    /// The caller's clock (ms) for the frame being handled ([`Sae::on_frame_at`]).
    now: u64,
    /// When our confirm was last sent again for a repeated commit (review 2: at most one
    /// per [`RESEND_MS`]).
    resent_at: Option<u64>,
    pub phase: Phase,
    /// Anti-clogging tokens taken (the access point may ask once or twice).
    pub tokens: u8,
}

/// An authentication frame body: algorithm 3, `seq`, `status`, then `rest`.
fn auth_body(seq: u16, status: u16, rest: &[u8]) -> Vec<u8> {
    let mut b = Vec::with_capacity(6 + rest.len());
    b.extend_from_slice(&ALG_SAE.to_le_bytes());
    b.extend_from_slice(&seq.to_le_bytes());
    b.extend_from_slice(&status.to_le_bytes());
    b.extend_from_slice(rest);
    b
}

impl Sae {
    /// Starts an exchange from `me` with access point `ap`: the password element (H2E from
    /// `pt` when given, else hunting and pecking with `password`) and our commit.
    pub fn new(me: [u8; 6], ap: [u8; 6], password: &[u8], pt: Option<&AffinePoint>, rng: &mut dyn FnMut(&mut [u8])) -> Option<Sae> {
        let (pwe, h2e) = match pt {
            Some(pt) => (pwe_from_pt(pt, &me, &ap)?, true),
            None => (pwe_hnp(&me, &ap, password)?, false),
        };
        let commit = Commit::random(&pwe, rng)?;
        Some(Sae { h2e, me, ap, pwe, commit, token: None, sc: 0, peers: Vec::new(), keys: None, bad_confirms: 0, unclear_confirms: 0, valid_commits: 0, evicted: 0, now: 0, resent_at: None, phase: Phase::Committed, tokens: 0 })
    }

    /// With a fixed commit (the test vectors).
    pub fn with_commit(me: [u8; 6], ap: [u8; 6], pwe: AffinePoint, commit: Commit, h2e: bool) -> Sae {
        Sae { h2e, me, ap, pwe, commit, token: None, sc: 0, peers: Vec::new(), keys: None, bad_confirms: 0, unclear_confirms: 0, valid_commits: 0, evicted: 0, now: 0, resent_at: None, phase: Phase::Committed, tokens: 0 }
    }

    pub fn me(&self) -> [u8; 6] {
        self.me
    }

    pub fn ap(&self) -> [u8; 6] {
        self.ap
    }

    /// The commit's fields after algorithm, sequence and status: group, the token
    /// (hunting and pecking: before the scalar), scalar, element, (H2E) the token's
    /// container element.
    pub fn commit_fields(&self) -> Vec<u8> {
        let mut b = Vec::with_capacity(2 + 96 + 40);
        b.extend_from_slice(&GROUP.to_le_bytes());
        if let (Some(t), false) = (&self.token, self.h2e) {
            b.extend_from_slice(t);
        }
        b.extend_from_slice(&self.commit.scalar_bytes());
        b.extend_from_slice(&self.commit.element_bytes());
        if let (Some(t), true) = (&self.token, self.h2e) {
            b.push(255);
            b.push((1 + t.len()) as u8);
            b.push(EXT_ANTI_CLOGGING);
            b.extend_from_slice(t);
        }
        b
    }

    /// The commit frame body (sequence 1; status 126 with H2E).
    pub fn commit_frame(&self) -> Vec<u8> {
        auth_body(1, if self.h2e { STATUS_H2E } else { 0 }, &self.commit_fields())
    }

    /// The confirm frame body (sequence 2): the next send-confirm and the confirm.
    pub fn confirm_frame(&mut self) -> Option<Vec<u8>> {
        let p = self.peers.last()?;
        let (ps, pe, kck) = (&p.s, &p.e, &p.keys.kck);
        if self.sc < u16::MAX {
            self.sc += 1;
        }
        let c = confirm(kck, self.sc, &self.commit.scalar_bytes(), &self.commit.element_bytes(), ps, pe);
        let mut rest = Vec::with_capacity(34);
        rest.extend_from_slice(&self.sc.to_le_bytes());
        rest.extend_from_slice(&c);
        Some(auth_body(2, 0, &rest))
    }

    /// [`Sae::on_frame`] at time `now` (ms; the rate limit of confirms sent again).
    pub fn on_frame_at(&mut self, body: &[u8], now: u64) -> Step {
        self.now = now;
        self.on_frame(body)
    }

    /// An SAE authentication frame from the access point (`body` after the 24-byte header:
    /// algorithm, sequence, status, fields).
    pub fn on_frame(&mut self, body: &[u8]) -> Step {
        if body.len() < 6 || u16::from_le_bytes([body[0], body[1]]) != ALG_SAE {
            return Step::Nothing;
        }
        let seq = u16::from_le_bytes([body[2], body[3]]);
        let status = u16::from_le_bytes([body[4], body[5]]);
        let f = &body[6..];
        match seq {
            1 => self.on_commit(status, f),
            2 => self.on_confirm(status, f),
            _ => Step::Nothing,
        }
    }

    fn on_commit(&mut self, status: u16, f: &[u8]) -> Step {
        match status {
            STATUS_ANTI_CLOGGING => {
                if f.len() < 2 || u16::from_le_bytes([f[0], f[1]]) != GROUP || self.phase != Phase::Committed {
                    return Step::Nothing;
                }
                let t = if self.h2e { container_token(&f[2..]) } else { Some(&f[2..]) };
                let Some(t) = t.filter(|t| !t.is_empty() && t.len() <= 200) else { return Step::Nothing };
                if self.tokens >= 3 {
                    return Step::Fail("the access point keeps asking for anti-clogging tokens", status);
                }
                self.tokens += 1;
                self.token = Some(t.to_vec());
                Step::Send(self.commit_frame())
            }
            0 | STATUS_H2E => {
                if (status == STATUS_H2E) != self.h2e {
                    return Step::Fail(if self.h2e { "the access point answered our hash-to-element commit with hunting and pecking" } else { "the access point answered with hash-to-element (H2E) to our hunting and pecking commit" }, status);
                }
                if f.len() < 2 + 32 + 64 {
                    return Step::Nothing;
                }
                if u16::from_le_bytes([f[0], f[1]]) != GROUP {
                    return Step::Fail("the access point's commit uses another group", status);
                }
                let (ps, pe) = (&f[2..34], &f[34..98]);
                if self.phase == Phase::Accepted {
                    return Step::Nothing;
                }
                // a commit we answered already (the access point sends it again: our
                // confirm got lost): that commit's confirm again (12.4.8.6.4)
                if let Some(i) = self.peers.iter().position(|p| p.s[..] == ps[..] && p.e[..] == pe[..]) {
                    // (review 2: one confirm again per RESEND_MS, however often it comes)
                    if self.resent_at.is_some_and(|t| self.now < t + RESEND_MS) {
                        return Step::Nothing;
                    }
                    self.resent_at = Some(self.now);
                    let p = self.peers.remove(i);
                    self.peers.push(p);
                    return match self.confirm_frame() {
                        Some(c) => Step::Send(c),
                        None => Step::Nothing,
                    };
                }
                match process(&self.commit, &self.pwe, ps, pe) {
                    Ok(k) => {
                        let mut p = Peer { s: [0; 32], e: [0; 64], keys: k };
                        p.s.copy_from_slice(ps);
                        p.e.copy_from_slice(pe);
                        // review 2: when full, the oldest goes (forged commits sent first
                        // cannot lock the real access point out)
                        if self.peers.len() >= MAX_PEERS {
                            self.peers.remove(0);
                            self.evicted = self.evicted.saturating_add(1);
                        }
                        self.valid_commits = self.valid_commits.saturating_add(1);
                        self.peers.push(p);
                        self.phase = Phase::Confirmed;
                        match self.confirm_frame() {
                            Some(c) => Step::Send(c),
                            None => Step::Nothing,
                        }
                    }
                    // review 1: an invalid commit (forged or damaged) is dropped; the
                    // exchange goes on (the timer runs)
                    Err(_) => Step::Nothing,
                }
            }
            STATUS_UNSUPPORTED_GROUP => Step::Fail("the access point does not take group 19 (P-256)", status),
            STATUS_UNKNOWN_PASSWORD_ID => Step::Fail("the access point does not know the password identifier", status),
            _ => Step::Fail("the access point refused our SAE commit", status),
        }
    }

    fn on_confirm(&mut self, status: u16, f: &[u8]) -> Step {
        if self.phase != Phase::Confirmed {
            return Step::Nothing;
        }
        if status != 0 {
            return Step::Fail("the access point refused our SAE confirm (wrong password?)", status);
        }
        if f.len() < 34 {
            return Step::Nothing;
        }
        let psc = u16::from_le_bytes([f[0], f[1]]);
        let (s1, e1) = (self.commit.scalar_bytes(), self.commit.element_bytes());
        let hit = self.peers.iter().position(|p| crate::crypto::ct_eq(&confirm(&p.keys.kck, psc, &p.s, &p.e, &s1, &e1), &f[2..34]));
        let Some(i) = hit else {
            // (a forged or damaged confirm, or a wrong password: dropped, the timer runs;
            // counted as the only evidence of a wrong password)
            if self.valid_commits == 1 && self.evicted == 0 {
                self.bad_confirms = self.bad_confirms.saturating_add(1);
            } else {
                self.unclear_confirms = self.unclear_confirms.saturating_add(1);
            }
            return Step::Nothing;
        };
        let p = self.peers.swap_remove(i);
        self.peers.clear();
        self.keys = Some(p.keys);
        self.phase = Phase::Accepted;
        Step::Done
    }
}

/// The token of an Anti-Clogging Token Container element among `ies`.
fn container_token(mut ies: &[u8]) -> Option<&[u8]> {
    while ies.len() >= 2 {
        let (id, len) = (ies[0], ies[1] as usize);
        let body = ies.get(2..2 + len)?;
        if id == 255 && !body.is_empty() && body[0] == EXT_ANTI_CLOGGING {
            return Some(&body[1..]);
        }
        ies = &ies[2 + len..];
    }
    None
}
// w24-w end
