// w25-t begin (the whole file)
//! The Security Manager Protocol's PDUs and pairing rules (Core Vol 3 Part H): codes, the
//! pairing method table, the address and IO capability forms the confirm and check functions
//! take, and the Secure Connections values both sides compute. Used by the host stack's LE
//! security (`lehost.rs`, the initiator) and the fake LE keyboard (`lepeer.rs`, a responder).
//! Written for Hydra from the specification; the cryptographic functions are in
//! `smpcrypto.rs`.

use crate::smpcrypto as sc;

/// PDU codes.
pub const PAIR_REQ: u8 = 0x01;
pub const PAIR_RSP: u8 = 0x02;
pub const CONFIRM: u8 = 0x03;
pub const RANDOM: u8 = 0x04;
pub const FAILED: u8 = 0x05;
pub const ENC_INFO: u8 = 0x06;
pub const CENTRAL_IDENT: u8 = 0x07;
pub const ID_INFO: u8 = 0x08;
pub const ID_ADDR_INFO: u8 = 0x09;
pub const SIGN_INFO: u8 = 0x0A;
pub const SEC_REQ: u8 = 0x0B;
pub const PUBLIC_KEY: u8 = 0x0C;
pub const DHKEY_CHECK: u8 = 0x0D;
pub const KEYPRESS: u8 = 0x0E;

/// Pairing Failed reasons.
pub const F_PASSKEY: u8 = 0x01;
pub const F_AUTH_REQ: u8 = 0x03;
pub const F_CONFIRM: u8 = 0x04;
pub const F_NOT_SUPPORTED: u8 = 0x05;
pub const F_ENC_KEY_SIZE: u8 = 0x06;
pub const F_CMD_NOT_SUPPORTED: u8 = 0x07;
pub const F_UNSPECIFIED: u8 = 0x08;
pub const F_INVALID_PARAMS: u8 = 0x0A;
pub const F_DHKEY_CHECK: u8 = 0x0B;

/// AuthReq bits.
pub const AUTH_BOND: u8 = 0x01;
pub const AUTH_MITM: u8 = 0x04;
pub const AUTH_SC: u8 = 0x08;

/// Key distribution bits.
pub const DIST_ENC: u8 = 0x01;
pub const DIST_ID: u8 = 0x02;
pub const DIST_SIGN: u8 = 0x04;

/// IO capabilities.
pub const IO_DISPLAY_ONLY: u8 = 0x00;
pub const IO_DISPLAY_YES_NO: u8 = 0x01;
pub const IO_KEYBOARD_ONLY: u8 = 0x02;
pub const IO_NO_IO: u8 = 0x03;
pub const IO_KEYBOARD_DISPLAY: u8 = 0x04;

/// The smallest encryption key accepted (as the BR/EDR rule, `ENC_KEY_MIN` of the host).
pub const KEY_SIZE_MIN: u8 = 7;
pub const KEY_SIZE_MAX: u8 = 16;

/// A pairing's association model, as one side sees it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Method {
    JustWorks,
    /// Secure Connections numeric comparison: both show a six-digit value.
    Numeric,
    /// Passkey entry: this side shows the passkey, the other types it.
    PasskeyShow,
    /// Passkey entry: this side types the passkey (shown by the other, or both type it).
    PasskeyType,
}

/// The method of a pairing (Core Vol 3 Part H 2.3.5.1, table 2.8): `init_io`, `resp_io` the
/// two IO capabilities, `sc` Secure Connections on both sides, `mitm` either side asked for
/// MITM protection (without it, just works), `initiator` whether "this side" is the
/// initiator.
pub fn method(init_io: u8, resp_io: u8, sc: bool, mitm: bool, initiator: bool) -> Method {
    use Method::*;
    if !mitm || init_io > 4 || resp_io > 4 {
        return JustWorks;
    }
    // (rows: responder, columns: initiator; I = the initiator shows the passkey, R = the
    // responder shows it, B = both type it, N = numeric comparison with SC, else just works)
    #[derive(Clone, Copy, PartialEq)]
    enum E {
        J,
        I,
        R,
        B,
        /// Numeric comparison with SC; legacy: just works.
        Nj,
        /// Numeric comparison with SC; legacy: the initiator shows the passkey.
        Ni,
        /// Numeric comparison with SC; legacy: the responder shows it.
        Nr,
    }
    use E::*;
    const T: [[E; 5]; 5] = [
        // init: DisplayOnly, DisplayYesNo, KeyboardOnly, NoIO, KeyboardDisplay
        [J, J, R, J, R],   // resp DisplayOnly
        [J, Nj, R, J, Nr], // resp DisplayYesNo
        [I, I, B, J, I],   // resp KeyboardOnly
        [J, J, J, J, J],   // resp NoInputNoOutput
        [I, Ni, R, J, Ni], // resp KeyboardDisplay
    ];
    let e = match T[resp_io as usize][init_io as usize] {
        Nj | Ni | Nr if sc => return Numeric,
        Nj => J,
        Ni => I,
        Nr => R,
        x => x,
    };
    match (e, initiator) {
        (J, _) => JustWorks,
        (B, _) => PasskeyType,
        (I, true) | (R, false) => PasskeyShow,
        (I, false) | (R, true) => PasskeyType,
        _ => JustWorks,
    }
}

/// Whether a method gives MITM protection (an authenticated key).
pub fn authenticated(m: Method) -> bool {
    m != Method::JustWorks
}

/// An address as f5 and f6 take it (the specification's order: type octet, then the address
/// most significant octet first). `random`: a random address.
pub fn addr7(random: bool, a: &[u8; 6]) -> [u8; 7] {
    [random as u8, a[5], a[4], a[3], a[2], a[1], a[0]]
}

/// IOcap for f6 (AuthReq, OOB flag, IO capability; the specification's order) from a
/// Pairing Request or Response PDU.
pub fn iocap(pdu: &[u8; 7]) -> [u8; 3] {
    [pdu[3], pdu[2], pdu[1]]
}

/// The bit of passkey round `i` (0..20) as Secure Connections' passkey entry uses it (z of f4).
pub fn passkey_bit(passkey: u32, i: u8) -> u8 {
    0x80 | ((passkey >> i) & 1) as u8
}

/// A value in a PDU (least significant octet first) from one in the specification's order.
pub fn le16(v: &[u8; 16]) -> [u8; 16] {
    sc::be(v)
}

/// f4 on PDU-order values (`u`, `v` public key X coordinates, `x` a nonce): the PDU-order
/// confirm value.
pub fn confirm_sc(u: &[u8; 32], v: &[u8; 32], x: &[u8; 16], z: u8) -> [u8; 16] {
    le16(&sc::f4(&sc::be(u), &sc::be(v), &sc::be(x), z))
}

/// A passkey as the 128-bit r of f6 (PDU order: the value, least significant octet first).
pub fn passkey_r(passkey: u32) -> [u8; 16] {
    let mut r = [0u8; 16];
    r[..4].copy_from_slice(&passkey.to_le_bytes());
    r
}

/// f5 on PDU-order values: (MacKey, LTK), both in PDU order (the LTK as HCI takes it).
pub fn keys_sc(dhkey_be: &[u8; 32], na: &[u8; 16], nb: &[u8; 16], a: &[u8; 7], b: &[u8; 7]) -> ([u8; 16], [u8; 16]) {
    let (mut mac, mut ltk) = sc::f5(dhkey_be, &sc::be(na), &sc::be(nb), a, b);
    let r = (le16(&mac), le16(&ltk));
    sc::wipe(&mut mac);
    sc::wipe(&mut ltk);
    r
}

/// f6 on PDU-order values (`mac` from [`keys_sc`], `r` from [`passkey_r`] or zero): the
/// PDU-order check value.
pub fn check_sc(mac: &[u8; 16], n1: &[u8; 16], n2: &[u8; 16], r: &[u8; 16], io: &[u8; 3], a1: &[u8; 7], a2: &[u8; 7]) -> [u8; 16] {
    le16(&sc::f6(&sc::be(mac), &sc::be(n1), &sc::be(n2), &sc::be(r), io, a1, a2))
}

/// g2 on PDU-order values: the six-digit number.
pub fn numeric_sc(u: &[u8; 32], v: &[u8; 32], x: &[u8; 16], y: &[u8; 16]) -> u32 {
    sc::g2(&sc::be(u), &sc::be(v), &sc::be(x), &sc::be(y))
}

/// A Public Key PDU's X and Y (PDU order) from a key pair (the specification's order).
pub fn public_pdu(kp: &sc::KeyPair) -> [u8; 65] {
    let mut p = [0u8; 65];
    p[0] = PUBLIC_KEY;
    p[1..33].copy_from_slice(&sc::be(&kp.x));
    p[33..65].copy_from_slice(&sc::be(&kp.y));
    p
}

/// The DHKey (the specification's order) with a peer's Public Key PDU values (PDU order):
/// `None` for a point not on the curve, the debug key, or our own key reflected.
pub fn dhkey(kp: &sc::KeyPair, x: &[u8; 32], y: &[u8; 32]) -> Option<[u8; 32]> {
    let (bx, by) = (sc::be(x), sc::be(y));
    if sc::ct_eq(&bx, &kp.x) && sc::ct_eq(&by, &kp.y) {
        return None;
    }
    kp.dhkey(&bx, &by)
}

/// A fresh key pair (random scalars until one is valid); None without random numbers
/// (25-T review 1, m4: the caller refuses the pairing).
pub fn key_pair() -> Option<sc::KeyPair> {
    loop {
        let mut r = [0u8; 32];
        if !sc::random(&mut r) {
            return None;
        }
        let kp = sc::KeyPair::from_random(&r);
        sc::wipe(&mut r);
        if let Some(kp) = kp {
            return Some(kp);
        }
    }
}

/// 16 random bytes (None without random numbers).
pub fn rand16() -> Option<[u8; 16]> {
    let mut r = [0u8; 16];
    sc::random(&mut r).then_some(r)
}

/// A random six-digit passkey (None without random numbers).
pub fn passkey() -> Option<u32> {
    let mut r = [0u8; 4];
    sc::random(&mut r).then(|| u32::from_le_bytes(r) % 1_000_000)
}

/// Random numbers can be had (pairing starts only then).
pub fn rng_ok() -> bool {
    let mut r = [0u8; 8];
    sc::random(&mut r)
}

/// Legacy pairing's TK of a passkey.
pub fn tk_of(passkey: u32) -> [u8; 16] {
    passkey_r(passkey)
}

/// A key cut to `size` octets (the octets above zeroed, PDU order).
pub fn cut(key: &[u8; 16], size: u8) -> [u8; 16] {
    let mut k = *key;
    for b in k.iter_mut().skip(size.clamp(KEY_SIZE_MIN, KEY_SIZE_MAX) as usize) {
        *b = 0;
    }
    k
}
// w25-t end
