// w25-t begin (the whole file)
//! The fake LE keyboard of the test controller (`fake.rs`): **Hydra Fake Keyboard**, an LE
//! peripheral with a static random address, a GATT server (GAP name and appearance, Device
//! Information PnP ID, Battery, HID over GATT with a keyboard report map, one input report
//! with its Report Reference and client configuration, HID Information, the control point)
//! and an SMP responder: legacy pairing and LE Secure Connections with every method (its
//! "user" types the passkey the host shows, or confirms the numeric value), key
//! distribution (LTK, EDIV/Rand, IRK, identity address) and encryption with the bonded key.
//! The HID service needs an encrypted link (ATT "insufficient authentication" before), as
//! real keyboards. Typed text goes as key press and release reports. Written for Hydra.

use alloc::string::String;
use alloc::vec::Vec;

use crate::hci::Bdaddr;
use crate::l2cap;
use crate::smp::{self as s, Method};
use crate::smpcrypto as sc;

pub const NAME: &[u8] = b"Hydra Fake Keyboard";
/// LE appearance: keyboard.
pub const APPEARANCE: u16 = 0x03C1;
/// A keyboard: report ID 1, modifiers, a reserved octet, six key codes.
pub const REPORT_MAP: &[u8] = &[
    0x05, 0x01, 0x09, 0x06, 0xA1, 0x01, 0x85, 0x01, // keyboard, report 1
    0x05, 0x07, 0x19, 0xE0, 0x29, 0xE7, 0x15, 0x00, 0x25, 0x01, 0x75, 0x01, 0x95, 0x08, 0x81, 0x02, // modifiers
    0x95, 0x01, 0x75, 0x08, 0x81, 0x01, // reserved
    0x95, 0x06, 0x75, 0x08, 0x15, 0x00, 0x25, 0x65, 0x05, 0x07, 0x19, 0x00, 0x29, 0x65, 0x81, 0x00, // keys
    0xC0,
];

/// ATT handles of the database.
pub const H_REPORT: u16 = 0x0013;
pub const H_REPORT_CCCD: u16 = 0x0014;
const H_BATTERY_CCCD: u16 = 0x000C;
const H_CONTROL_POINT: u16 = 0x0017;
const H_HID_START: u16 = 0x000D;

/// ATT opcodes.
const ERROR_RSP: u8 = 0x01;
const MTU_REQ: u8 = 0x02;
const FIND_INFO_REQ: u8 = 0x04;
const FIND_BY_TYPE_REQ: u8 = 0x06;
const READ_BY_TYPE_REQ: u8 = 0x08;
const READ_REQ: u8 = 0x0A;
const READ_BLOB_REQ: u8 = 0x0C;
const READ_MULTI_REQ: u8 = 0x0E;
const READ_BY_GROUP_REQ: u8 = 0x10;
const WRITE_REQ: u8 = 0x12;
const PREP_WRITE_REQ: u8 = 0x16;
const EXEC_WRITE_REQ: u8 = 0x18;
const READ_MULTI_VAR_REQ: u8 = 0x20;
const NOTIFY: u8 = 0x1B;
const INDICATE: u8 = 0x1D;
const CONFIRM: u8 = 0x1E;
const WRITE_CMD: u8 = 0x52;

/// ATT errors.
const E_INVALID_HANDLE: u8 = 0x01;
const E_READ_NOT_PERMITTED: u8 = 0x02;
const E_WRITE_NOT_PERMITTED: u8 = 0x03;
const E_INSUFF_AUTHENTICATION: u8 = 0x05;
const E_NOT_SUPPORTED: u8 = 0x06;
const E_INVALID_OFFSET: u8 = 0x07;
const E_NOT_FOUND: u8 = 0x0A;
const E_UNSUPPORTED_GROUP: u8 = 0x10;

const P_READ: u8 = 1;
const P_WRITE: u8 = 2;
/// The link must be encrypted.
const P_ENC: u8 = 4;

struct Attr {
    h: u16,
    ty: u16,
    val: Vec<u8>,
    perm: u8,
}

fn attr(h: u16, ty: u16, val: &[u8], perm: u8) -> Attr {
    Attr { h, ty, val: val.to_vec(), perm }
}

fn decl(h: u16, props: u8, uuid: u16) -> Attr {
    let v = h + 1;
    attr(h, 0x2803, &[props, v as u8, (v >> 8) as u8, uuid as u8, (uuid >> 8) as u8], P_READ)
}

fn db() -> Vec<Attr> {
    let mut v = Vec::new();
    v.push(attr(0x0001, 0x2800, &[0x00, 0x18], P_READ)); // GAP
    v.push(decl(0x0002, 0x02, 0x2A00));
    v.push(attr(0x0003, 0x2A00, NAME, P_READ));
    v.push(decl(0x0004, 0x02, 0x2A01));
    v.push(attr(0x0005, 0x2A01, &APPEARANCE.to_le_bytes(), P_READ));
    v.push(attr(0x0006, 0x2800, &[0x0A, 0x18], P_READ)); // Device Information
    v.push(decl(0x0007, 0x02, 0x2A50));
    v.push(attr(0x0008, 0x2A50, &[0x02, 0x09, 0x12, 0x01, 0x00, 0x00, 0x01], P_READ)); // PnP ID (USB, 1209:0001)
    v.push(attr(0x0009, 0x2800, &[0x0F, 0x18], P_READ)); // Battery
    v.push(decl(0x000A, 0x12, 0x2A19));
    v.push(attr(0x000B, 0x2A19, &[87], P_READ));
    v.push(attr(H_BATTERY_CCCD, 0x2902, &[0, 0], P_READ | P_WRITE));
    v.push(attr(H_HID_START, 0x2800, &[0x12, 0x18], P_READ)); // HID
    v.push(decl(0x000E, 0x02, 0x2A4A));
    v.push(attr(0x000F, 0x2A4A, &[0x11, 0x01, 0x00, 0x02], P_READ | P_ENC)); // HID Information
    v.push(decl(0x0010, 0x02, 0x2A4B));
    v.push(attr(0x0011, 0x2A4B, REPORT_MAP, P_READ | P_ENC));
    v.push(decl(0x0012, 0x12, 0x2A4D));
    v.push(attr(H_REPORT, 0x2A4D, &[0; 8], P_READ | P_ENC));
    v.push(attr(H_REPORT_CCCD, 0x2902, &[0, 0], P_READ | P_WRITE | P_ENC));
    v.push(attr(0x0015, 0x2908, &[0x01, 0x01], P_READ | P_ENC)); // report 1, input
    v.push(decl(0x0016, 0x04, 0x2A4C));
    v.push(attr(H_CONTROL_POINT, 0x2A4C, &[0], P_WRITE | P_ENC));
    v
}

/// The end of the service whose declaration is at `i`.
fn group_end(d: &[Attr], i: usize) -> u16 {
    d[i + 1..].iter().find(|a| a.ty == 0x2800).map_or(0xFFFF, |a| a.h - 1)
}

/// A bonded key.
#[derive(Clone, Copy)]
pub struct Key {
    pub val: [u8; 16],
    pub ediv: u16,
    pub rand: [u8; 8],
    pub size: u8,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Ps {
    Idle,
    /// Legacy: the initiator's confirm awaited (or kept, waiting for the typed passkey).
    Confirm,
    Random,
    /// SC: the initiator's public key.
    PublicKey,
    /// SC: Na (just works, numeric comparison) or round i's Cai / Nai (passkey).
    ScRandom,
    ScRoundConfirm,
    ScRoundRandom,
    Check,
    Encrypt,
}

/// The fake keyboard.
pub struct LePeer {
    pub addr: Bdaddr,
    /// The central's address (public).
    pub host: Bdaddr,
    pub io: u8,
    pub sc: bool,
    pub mitm: bool,
    pub key: Option<Key>,
    pending: Option<Key>,
    pub encrypted: bool,
    /// The service's fake forgets bonds at every boot; with this set a keyboard without a
    /// key takes the one the host has (as if it had kept it).
    pub adopt_keys: bool,
    st: Ps,
    preq: [u8; 7],
    pres: [u8; 7],
    method: Method,
    sc_on: bool,
    size: u8,
    tk: [u8; 16],
    tk_ready: bool,
    na: [u8; 16],
    nb: [u8; 16],
    ca: [u8; 16],
    kp: Option<sc::KeyPair>,
    pka: [u8; 64],
    dhkey: [u8; 32],
    passkey: Option<u32>,
    round: u8,
    dist: u8,
    /// A passkey its "user" types (the one the host shows).
    pub typed: Option<u32>,
    /// A passkey it shows (its display, if it has one).
    pub shown: Option<u32>,
    /// The numeric comparison value it showed (and accepted).
    pub numeric: Option<u32>,
    /// Frames for the host: (channel, payload).
    pub out: Vec<(u16, Vec<u8>)>,
    pub log: Vec<String>,
    mtu: u16,
    db: Vec<Attr>,
    pub reports: u64,
    pub pairings: u64,
    pub smp_failed: Option<u8>,
    /// The largest key it takes (16; smaller for the key size tests).
    pub key_size: u8,
    /// 25-T review 1 (tests): the identity address it gives in key distribution (type, address;
    /// None: its own, static random).
    pub id_claim: Option<(u8, Bdaddr)>,
    /// The IRK it gives in key distribution (`None`: a random one).
    pub irk: Option<[u8; 16]>,
}

impl LePeer {
    pub fn new(addr: Bdaddr, io: u8) -> LePeer {
        LePeer { addr, host: [0; 6], io, sc: true, mitm: true, key: None, pending: None, encrypted: false, adopt_keys: false, st: Ps::Idle, preq: [0; 7], pres: [0; 7], method: Method::JustWorks, sc_on: false, size: 16, tk: [0; 16], tk_ready: false, na: [0; 16], nb: [0; 16], ca: [0; 16], kp: None, pka: [0; 64], dhkey: [0; 32], passkey: None, round: 0, dist: 0, typed: None, shown: None, numeric: None, out: Vec::new(), log: Vec::new(), mtu: 23, db: db(), reports: 0, pairings: 0, smp_failed: None, key_size: 16, id_claim: None, irk: None }
    }

    fn say(&mut self, s: String) {
        if self.log.len() < 64 {
            self.log.push(s);
        }
    }

    /// A new connection from `host`.
    pub fn connected(&mut self, host: Bdaddr) {
        self.host = host;
        self.encrypted = false;
        self.st = Ps::Idle;
        self.mtu = 23;
        self.pending = None;
    }

    pub fn disconnected(&mut self) {
        self.encrypted = false;
        self.st = Ps::Idle;
        self.kp = None;
    }

    /// A frame from the host on fixed channel `cid`.
    pub fn input(&mut self, cid: u16, d: &[u8]) {
        match cid {
            l2cap::CID_ATT => self.att(d),
            l2cap::CID_SMP => self.smp(d),
            _ => {}
        }
    }

    // -----------------------------------------------------------------------------------
    // GATT server
    // -----------------------------------------------------------------------------------

    fn att_out(&mut self, p: Vec<u8>) {
        self.out.push((l2cap::CID_ATT, p));
    }

    fn att_err(&mut self, op: u8, h: u16, code: u8) {
        self.att_out(alloc::vec![ERROR_RSP, op, h as u8, (h >> 8) as u8, code]);
    }

    fn readable(&self, a: &Attr) -> Result<(), u8> {
        if a.perm & P_READ == 0 {
            Err(E_READ_NOT_PERMITTED)
        } else if a.perm & P_ENC != 0 && !self.encrypted {
            Err(E_INSUFF_AUTHENTICATION)
        } else {
            Ok(())
        }
    }

    fn att(&mut self, d: &[u8]) {
        let Some(&op) = d.first() else { return };
        let u16_at = |at: usize| u16::from_le_bytes([d.get(at).copied().unwrap_or(0), d.get(at + 1).copied().unwrap_or(0)]);
        let mtu = self.mtu as usize;
        match op {
            MTU_REQ => {
                let client = u16_at(1).max(23);
                self.mtu = client.min(247);
                self.att_out(alloc::vec![0x03, 247u16 as u8, (247u16 >> 8) as u8]);
            }
            FIND_INFO_REQ => {
                let (start, end) = (u16_at(1), u16_at(3));
                let mut r = alloc::vec![0x05, 0x01];
                for a in self.db.iter().filter(|a| a.h >= start && a.h <= end) {
                    if r.len() + 4 > mtu {
                        break;
                    }
                    r.extend_from_slice(&a.h.to_le_bytes());
                    r.extend_from_slice(&a.ty.to_le_bytes());
                }
                if r.len() == 2 {
                    self.att_err(op, start, E_NOT_FOUND);
                } else {
                    self.att_out(r);
                }
            }
            FIND_BY_TYPE_REQ => {
                let (start, end, ty) = (u16_at(1), u16_at(3), u16_at(5));
                let val = d.get(7..).unwrap_or(&[]).to_vec();
                let mut r = alloc::vec![0x07];
                for (i, a) in self.db.iter().enumerate() {
                    if a.h >= start && a.h <= end && a.ty == ty && a.val == val && r.len() + 4 <= mtu {
                        r.extend_from_slice(&a.h.to_le_bytes());
                        let e = if ty == 0x2800 { group_end(&self.db, i) } else { a.h };
                        r.extend_from_slice(&e.to_le_bytes());
                    }
                }
                if r.len() == 1 {
                    self.att_err(op, start, E_NOT_FOUND);
                } else {
                    self.att_out(r);
                }
            }
            READ_BY_TYPE_REQ => {
                let (start, end) = (u16_at(1), u16_at(3));
                if d.len() != 7 {
                    self.att_err(op, start, E_NOT_FOUND); // (no 128-bit types here)
                    return;
                }
                let ty = u16_at(5);
                let mut r = alloc::vec![0x09, 0];
                let mut len = 0usize;
                let mut err = None;
                for a in self.db.iter().filter(|a| a.h >= start && a.h <= end && a.ty == ty) {
                    if let Err(e) = self.readable(a) {
                        if len == 0 {
                            err = Some((a.h, e));
                        }
                        break;
                    }
                    let n = a.val.len().min(mtu - 4).min(253);
                    if len == 0 {
                        len = n + 2;
                    } else if n + 2 != len || r.len() + len > mtu {
                        break;
                    }
                    r.extend_from_slice(&a.h.to_le_bytes());
                    r.extend_from_slice(&a.val[..n]);
                }
                match (len, err) {
                    (_, Some((h, e))) => self.att_err(op, h, e),
                    (0, None) => self.att_err(op, start, E_NOT_FOUND),
                    _ => {
                        r[1] = len as u8;
                        self.att_out(r);
                    }
                }
            }
            READ_REQ | READ_BLOB_REQ => {
                let h = u16_at(1);
                let off = if op == READ_BLOB_REQ { u16_at(3) as usize } else { 0 };
                let Some(a) = self.db.iter().find(|a| a.h == h) else {
                    self.att_err(op, h, E_INVALID_HANDLE);
                    return;
                };
                if let Err(e) = self.readable(a) {
                    self.att_err(op, h, e);
                    return;
                }
                if off > a.val.len() {
                    self.att_err(op, h, E_INVALID_OFFSET);
                    return;
                }
                let mut r = alloc::vec![op + 1];
                let n = (a.val.len() - off).min(mtu - 1);
                r.extend_from_slice(&a.val[off..off + n]);
                self.att_out(r);
            }
            READ_BY_GROUP_REQ => {
                let (start, end) = (u16_at(1), u16_at(3));
                if d.len() != 7 || u16_at(5) != 0x2800 {
                    self.att_err(op, start, if d.len() == 7 && u16_at(5) == 0x2801 { E_NOT_FOUND } else { E_UNSUPPORTED_GROUP });
                    return;
                }
                let mut r = alloc::vec![0x11, 6];
                for (i, a) in self.db.iter().enumerate() {
                    if a.ty == 0x2800 && a.h >= start && a.h <= end && r.len() + 6 <= mtu {
                        r.extend_from_slice(&a.h.to_le_bytes());
                        r.extend_from_slice(&group_end(&self.db, i).to_le_bytes());
                        r.extend_from_slice(&a.val);
                    }
                }
                if r.len() == 2 {
                    self.att_err(op, start, E_NOT_FOUND);
                } else {
                    self.att_out(r);
                }
            }
            WRITE_REQ | WRITE_CMD => {
                let h = u16_at(1);
                let val = d.get(3..).unwrap_or(&[]).to_vec();
                let enc = self.encrypted;
                let res = match self.db.iter_mut().find(|a| a.h == h) {
                    None => Err(E_INVALID_HANDLE),
                    Some(a) if a.perm & P_WRITE == 0 => Err(E_WRITE_NOT_PERMITTED),
                    Some(a) if a.perm & P_ENC != 0 && !enc => Err(E_INSUFF_AUTHENTICATION),
                    Some(a) if a.ty == 0x2902 && val.len() != 2 => Err(0x0D),
                    Some(a) if h == H_CONTROL_POINT && op == WRITE_REQ => {
                        let _ = a;
                        Err(E_WRITE_NOT_PERMITTED)
                    }
                    Some(a) => {
                        a.val = val.clone();
                        Ok(())
                    }
                };
                if h == H_REPORT_CCCD && res.is_ok() {
                    let on = val.first().is_some_and(|b| b & 1 != 0);
                    self.say(alloc::format!("fake keyboard: input report notifications {}", if on { "on" } else { "off" }));
                }
                if op == WRITE_REQ {
                    match res {
                        Ok(()) => self.att_out(alloc::vec![0x13]),
                        Err(e) => self.att_err(op, h, e),
                    }
                }
            }
            INDICATE => self.att_out(alloc::vec![CONFIRM]),
            READ_MULTI_REQ | PREP_WRITE_REQ | EXEC_WRITE_REQ | READ_MULTI_VAR_REQ => self.att_err(op, 0, E_NOT_SUPPORTED),
            // (responses, notifications, confirmations and commands need no answer; other
            // requests do)
            x if x & 0x40 == 0 && x % 2 == 0 && x != CONFIRM && x < 0x30 => self.att_err(op, 0, E_NOT_SUPPORTED),
            _ => {}
        }
    }

    /// Whether the host asked for input reports (and the link is encrypted).
    pub fn reporting(&self) -> bool {
        self.encrypted && self.db.iter().any(|a| a.h == H_REPORT_CCCD && a.val.first().is_some_and(|b| b & 1 != 0))
    }

    /// Types `text`: a press and a release report for each character it knows. The reports
    /// sent.
    pub fn type_text(&mut self, text: &[u8]) -> usize {
        if !self.reporting() {
            return 0;
        }
        let mut n = 0;
        for &ch in text {
            let Some((code, shift)) = usage_of(ch) else { continue };
            let press = [if shift { 0x02 } else { 0 }, 0, code, 0, 0, 0, 0, 0];
            for r in [press, [0u8; 8]] {
                let mut p = alloc::vec![NOTIFY, H_REPORT as u8, (H_REPORT >> 8) as u8];
                p.extend_from_slice(&r);
                self.att_out(p);
                n += 1;
            }
        }
        self.reports += n as u64;
        n
    }

    // -----------------------------------------------------------------------------------
    // SMP responder
    // -----------------------------------------------------------------------------------

    fn smp_out(&mut self, p: &[u8]) {
        self.out.push((l2cap::CID_SMP, p.to_vec()));
    }

    fn fail(&mut self, reason: u8) {
        self.smp_out(&[s::FAILED, reason]);
        self.st = Ps::Idle;
        self.smp_failed = Some(reason);
        self.say(alloc::format!("fake keyboard: pairing failed (reason {:#04x})", reason));
    }

    /// (initiator, responder) as f5/f6 take them; c1's need the types and addresses.
    fn a_b(&self) -> ([u8; 7], [u8; 7]) {
        (s::addr7(false, &self.host), s::addr7(true, &self.addr))
    }

    fn smp(&mut self, d: &[u8]) {
        let Some(&code) = d.first() else { return };
        match (code, self.st) {
            (s::PAIR_REQ, _) if d.len() >= 7 => self.pair_req(d),
            (s::FAILED, _) => {
                self.st = Ps::Idle;
                self.smp_failed = d.get(1).copied();
            }
            (s::CONFIRM, Ps::Confirm) if d.len() >= 17 => {
                self.ca.copy_from_slice(&d[1..17]);
                self.legacy_confirm();
            }
            (s::RANDOM, Ps::Random) if d.len() >= 17 => {
                let mut mrand = [0u8; 16];
                mrand.copy_from_slice(&d[1..17]);
                let want = sc::c1(&self.tk, &mrand, &self.preq, &self.pres, 0, &self.host, 1, &self.addr);
                if !sc::ct_eq(&want, &self.ca) {
                    self.fail(s::F_CONFIRM);
                    return;
                }
                let nb = self.nb;
                let mut p = alloc::vec![s::RANDOM];
                p.extend_from_slice(&nb);
                self.smp_out(&p);
                let stk = s::cut(&sc::s1(&self.tk, &nb, &mrand), self.size);
                self.pending = Some(Key { val: stk, ediv: 0, rand: [0; 8], size: self.size });
                self.st = Ps::Encrypt;
            }
            (s::PUBLIC_KEY, Ps::PublicKey) if d.len() >= 65 => self.public_key(d),
            (s::RANDOM, Ps::ScRandom) if d.len() >= 17 => {
                self.na.copy_from_slice(&d[1..17]);
                let nb = self.nb;
                let mut p = alloc::vec![s::RANDOM];
                p.extend_from_slice(&nb);
                self.smp_out(&p);
                if self.method == Method::Numeric {
                    let (pkax, pkbx) = self.xs();
                    let v = s::numeric_sc(&pkax, &pkbx, &self.na, &nb);
                    self.numeric = Some(v);
                    self.say(alloc::format!("fake keyboard: numeric comparison {:06} (accepted)", v));
                }
                self.st = Ps::Check;
            }
            (s::CONFIRM, Ps::ScRoundConfirm) if d.len() >= 17 => {
                self.ca.copy_from_slice(&d[1..17]);
                self.round_confirm();
            }
            (s::RANDOM, Ps::ScRoundRandom) if d.len() >= 17 => {
                self.na.copy_from_slice(&d[1..17]);
                let (pkax, pkbx) = self.xs();
                let pk = self.passkey.unwrap_or(0);
                let want = s::confirm_sc(&pkax, &pkbx, &self.na, s::passkey_bit(pk, self.round));
                if !sc::ct_eq(&want, &self.ca) {
                    self.fail(s::F_CONFIRM);
                    return;
                }
                let nb = self.nb;
                let mut p = alloc::vec![s::RANDOM];
                p.extend_from_slice(&nb);
                self.smp_out(&p);
                self.round += 1;
                self.st = if self.round >= 20 { Ps::Check } else { Ps::ScRoundConfirm };
            }
            (s::DHKEY_CHECK, Ps::Check) if d.len() >= 17 => self.check(d),
            (s::KEYPRESS, _) => {}
            (_, Ps::Idle) => self.smp_out(&[s::FAILED, s::F_CMD_NOT_SUPPORTED]),
            _ => self.fail(s::F_UNSPECIFIED),
        }
    }

    /// (PKax, PKbx) in PDU order.
    fn xs(&self) -> ([u8; 32], [u8; 32]) {
        let mut a = [0u8; 32];
        a.copy_from_slice(&self.pka[..32]);
        let b = self.kp.as_ref().map(|k| sc::be(&k.x)).unwrap_or([0; 32]);
        (a, b)
    }

    fn pair_req(&mut self, d: &[u8]) {
        self.preq.copy_from_slice(&d[..7]);
        self.ca = [0; 16];
        let size = self.preq[4].min(self.key_size);
        if size < s::KEY_SIZE_MIN && self.key_size >= s::KEY_SIZE_MIN {
            self.fail(s::F_ENC_KEY_SIZE);
            return;
        }
        self.size = size;
        let mut auth = s::AUTH_BOND;
        if self.mitm {
            auth |= s::AUTH_MITM;
        }
        if self.sc {
            auth |= s::AUTH_SC;
        }
        self.dist = self.preq[6] & (s::DIST_ENC | s::DIST_ID);
        self.pres = [s::PAIR_RSP, self.io, 0, auth, size, 0, self.dist];
        self.sc_on = self.sc && self.preq[3] & s::AUTH_SC != 0;
        if self.sc_on {
            self.dist &= !s::DIST_ENC;
        }
        let mitm = (self.preq[3] | auth) & s::AUTH_MITM != 0;
        self.method = s::method(self.preq[1], self.io, self.sc_on, mitm, false);
        self.passkey = None;
        self.round = 0;
        self.shown = None;
        self.numeric = None;
        self.smp_failed = None;
        self.say(alloc::format!("fake keyboard: pairing request ({}, {:?})", if self.sc_on { "Secure Connections" } else { "legacy" }, self.method));
        let pres = self.pres;
        self.smp_out(&pres);
        self.tk = [0; 16];
        self.tk_ready = true;
        match (self.sc_on, self.method) {
            (true, _) => self.st = Ps::PublicKey,
            (false, Method::PasskeyShow) => {
                let pk = s::passkey().expect("random numbers");
                self.shown = Some(pk);
                self.tk = s::tk_of(pk);
                self.st = Ps::Confirm;
            }
            (false, Method::PasskeyType) => {
                self.tk_ready = false;
                self.st = Ps::Confirm;
                self.take_typed();
            }
            _ => self.st = Ps::Confirm,
        }
    }

    /// The "user" typed the passkey the host shows.
    pub fn type_passkey(&mut self, pk: u32) {
        self.typed = Some(pk);
        self.take_typed();
    }

    fn take_typed(&mut self) {
        let Some(pk) = self.typed else { return };
        if self.method != Method::PasskeyType || self.passkey.is_some() {
            return;
        }
        match self.st {
            Ps::Confirm if !self.sc_on && !self.tk_ready => {
                self.typed = None;
                self.passkey = Some(pk);
                self.tk = s::tk_of(pk);
                self.tk_ready = true;
                if self.ca != [0; 16] {
                    self.legacy_confirm();
                }
            }
            Ps::ScRoundConfirm if self.sc_on => {
                self.typed = None;
                self.passkey = Some(pk);
                if self.ca != [0; 16] {
                    self.round_confirm();
                }
            }
            _ => {}
        }
    }

    fn legacy_confirm(&mut self) {
        if !self.tk_ready {
            return; // (sent once the passkey is typed)
        }
        self.nb = s::rand16().expect("random numbers");
        let c = sc::c1(&self.tk, &self.nb, &self.preq, &self.pres, 0, &self.host, 1, &self.addr);
        let mut p = alloc::vec![s::CONFIRM];
        p.extend_from_slice(&c);
        self.smp_out(&p);
        self.st = Ps::Random;
    }

    fn public_key(&mut self, d: &[u8]) {
        self.pka.copy_from_slice(&d[1..65]);
        let kp = s::key_pair().expect("random numbers");
        let pdu = s::public_pdu(&kp);
        let (x, y): ([u8; 32], [u8; 32]) = (core::array::from_fn(|i| d[1 + i]), core::array::from_fn(|i| d[33 + i]));
        let Some(dh) = s::dhkey(&kp, &x, &y) else {
            self.fail(s::F_INVALID_PARAMS);
            return;
        };
        self.dhkey = dh;
        self.kp = Some(kp);
        self.smp_out(&pdu);
        self.ca = [0; 16];
        match self.method {
            Method::JustWorks | Method::Numeric => {
                self.nb = s::rand16().expect("random numbers");
                let (pkax, pkbx) = self.xs();
                let cb = s::confirm_sc(&pkbx, &pkax, &self.nb, 0);
                let mut p = alloc::vec![s::CONFIRM];
                p.extend_from_slice(&cb);
                self.smp_out(&p);
                self.st = Ps::ScRandom;
            }
            Method::PasskeyShow => {
                let pk = s::passkey().expect("random numbers");
                self.shown = Some(pk);
                self.passkey = Some(pk);
                self.st = Ps::ScRoundConfirm;
            }
            Method::PasskeyType => {
                self.st = Ps::ScRoundConfirm;
                self.take_typed();
            }
        }
    }

    /// SC passkey entry: the initiator's Cai came: our Cbi.
    fn round_confirm(&mut self) {
        let Some(pk) = self.passkey else { return }; // (once the passkey is typed)
        self.nb = s::rand16().expect("random numbers");
        let (pkax, pkbx) = self.xs();
        let cb = s::confirm_sc(&pkbx, &pkax, &self.nb, s::passkey_bit(pk, self.round));
        let mut p = alloc::vec![s::CONFIRM];
        p.extend_from_slice(&cb);
        self.smp_out(&p);
        self.st = Ps::ScRoundRandom;
    }

    fn check(&mut self, d: &[u8]) {
        let (a, b) = self.a_b();
        let (mac, ltk) = s::keys_sc(&self.dhkey, &self.na, &self.nb, &a, &b);
        let r = match self.method {
            Method::PasskeyShow | Method::PasskeyType => s::passkey_r(self.passkey.unwrap_or(0)),
            _ => [0; 16],
        };
        let want = s::check_sc(&mac, &self.na, &self.nb, &r, &s::iocap(&self.preq), &a, &b);
        if !sc::ct_eq(&want, &d[1..17]) {
            self.fail(s::F_DHKEY_CHECK);
            return;
        }
        let eb = s::check_sc(&mac, &self.nb, &self.na, &r, &s::iocap(&self.pres), &b, &a);
        let mut p = alloc::vec![s::DHKEY_CHECK];
        p.extend_from_slice(&eb);
        self.smp_out(&p);
        self.pending = Some(Key { val: s::cut(&ltk, self.size), ediv: 0, rand: [0; 8], size: self.size });
        self.st = Ps::Encrypt;
    }

    /// The host's LE Start Encryption: whether this keyboard has the key (then the link is
    /// encrypted and a pairing's keys follow).
    pub fn start_enc(&mut self, rand: [u8; 8], ediv: u16, ltk: &[u8; 16]) -> bool {
        if let (Ps::Encrypt, Some(k)) = (self.st, self.pending) {
            if rand == [0; 8] && ediv == 0 && sc::ct_eq(&k.val, ltk) {
                self.encrypted = true;
                self.pending = None;
                self.distribute(k);
                return true;
            }
            self.st = Ps::Idle;
            return false;
        }
        match self.key {
            Some(k) => {
                if k.rand == rand && k.ediv == ediv && sc::ct_eq(&s::cut(&k.val, k.size), ltk) {
                    self.encrypted = true;
                    return true;
                }
                false
            }
            None if self.adopt_keys => {
                self.key = Some(Key { val: *ltk, ediv, rand, size: 16 });
                self.encrypted = true;
                self.say(String::from("fake keyboard: took the host's key (adopt)"));
                true
            }
            None => false,
        }
    }

    /// After a pairing's encryption: this side's keys.
    fn distribute(&mut self, k: Key) {
        self.st = Ps::Idle;
        self.pairings += 1;
        if self.sc_on {
            self.key = Some(k);
        }
        if self.dist & s::DIST_ENC != 0 {
            let ltk = s::cut(&s::rand16().expect("random numbers"), self.size);
            let r = s::rand16().expect("random numbers");
            let ediv = u16::from_le_bytes([r[0], r[1]]);
            let mut rand = [0u8; 8];
            rand.copy_from_slice(&r[2..10]);
            let mut p = alloc::vec![s::ENC_INFO];
            p.extend_from_slice(&ltk);
            self.smp_out(&p);
            let mut p = alloc::vec![s::CENTRAL_IDENT];
            p.extend_from_slice(&ediv.to_le_bytes());
            p.extend_from_slice(&rand);
            self.smp_out(&p);
            self.key = Some(Key { val: ltk, ediv, rand, size: self.size });
        }
        if self.dist & s::DIST_ID != 0 {
            let mut p = alloc::vec![s::ID_INFO];
            p.extend_from_slice(&self.irk.unwrap_or_else(|| s::rand16().expect("random numbers")));
            self.smp_out(&p);
            let (t, a) = self.id_claim.unwrap_or((1, self.addr));
            let mut p = alloc::vec![s::ID_ADDR_INFO, t];
            p.extend_from_slice(&a);
            self.smp_out(&p);
        }
        self.say(alloc::format!("fake keyboard: paired ({}, {:?})", if self.sc_on { "Secure Connections" } else { "legacy" }, self.method));
    }
}

/// The HID usage (and shift) of an ASCII character.
pub fn usage_of(c: u8) -> Option<(u8, bool)> {
    Some(match c {
        b'a'..=b'z' => (0x04 + (c - b'a'), false),
        b'A'..=b'Z' => (0x04 + (c - b'A'), true),
        b'1'..=b'9' => (0x1E + (c - b'1'), false),
        b'0' => (0x27, false),
        b'\n' => (0x28, false),
        b' ' => (0x2C, false),
        b'-' => (0x2D, false),
        b'=' => (0x2E, false),
        b'.' => (0x37, false),
        b',' => (0x36, false),
        b'/' => (0x38, false),
        b'!' => (0x1E, true),
        b'?' => (0x38, true),
        b':' => (0x33, true),
        b';' => (0x33, false),
        _ => return None,
    })
}
// w25-t end
