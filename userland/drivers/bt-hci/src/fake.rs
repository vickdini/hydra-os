// w24-t begin (the whole file)
//! # A fake Bluetooth controller for tests (`btfake`)
//!
//! QEMU has no Bluetooth controller to pass through here, so the service has a test mode
//! (boot word `btfake`, fw_cfg `opt/hydra/btfake`, or the host tests) in which this module
//! answers its HCI commands as a controller would, with three devices in range:
//!
//! - **Hydra Fake Phone** (BR/EDR, a smartphone, IO capability DisplayYesNo with MITM
//!   protection): pairing is numeric comparison (value 314159);
//! - **Hydra Fake Headset** (BR/EDR, audio, NoInputNoOutput): pairing is "just works";
//! - **Hydra Fake Sensor** (LE only, a random address, advertising and a scan response).
//! - w25-t: **Hydra Fake Keyboard** (LE only, a static random address, connectable
//!   advertising; GATT HID keyboard and SMP responder in `lepeer.rs`, IO capability
//!   KeyboardOnly: pairing is passkey entry, the host shows the passkey).
//!
//! It knows enough of the specification for the host stack's paths: the init sequence,
//! inquiry (extended inquiry results with names), LE scanning, remote names, connections,
//! remote features, Secure Simple Pairing (link key request, IO capabilities, user
//! confirmation, link key notification, authentication complete), encryption,
//! disconnection, ACL flow control, and an L2CAP peer with an SDP server that has no
//! records. Written for Hydra.

use alloc::collections::VecDeque;
use alloc::vec::Vec;

use alloc::string::String;

use crate::hci::{self, Bdaddr};
use crate::l2cap;
// w25-t: the fake devices' profiles (SDP records, the headset's A2DP sink and AVRCP target)
use crate::peer::{self, Sink};
use crate::sdp::{self, El, Record};
use crate::rfpeer::{self, RfPeer};
use crate::lepeer::LePeer;

/// The fake controller's own address.
pub const LOCAL: Bdaddr = [0x01, 0x0F, 0xF0, 0xDC, 0x1B, 0x00];
/// The numeric comparison value the fake phone shows.
pub const PHONE_VALUE: u32 = 314159;

/// A fake remote device.
#[derive(Clone, Copy)]
pub struct Dev {
    pub addr: Bdaddr,
    pub le: bool,
    pub class: [u8; 3],
    pub name: &'static [u8],
    pub io: u8,
    pub auth: u8,
    pub rssi: i8,
}

pub const DEVICES: [Dev; 4] = [
    Dev { addr: [0x01, 0x00, 0xF0, 0xDC, 0x1B, 0x00], le: false, class: [0x0C, 0x02, 0x5A], name: b"Hydra Fake Phone", io: 0x01, auth: 0x03, rssi: -52 },
    Dev { addr: [0x02, 0x00, 0xF0, 0xDC, 0x1B, 0x00], le: false, class: [0x04, 0x04, 0x24], name: b"Hydra Fake Headset", io: 0x03, auth: 0x02, rssi: -67 },
    Dev { addr: [0x55, 0x44, 0x33, 0x22, 0x11, 0xC0], le: true, class: [0, 0, 0], name: b"Hydra Fake Sensor", io: 0x03, auth: 0x00, rssi: -71 },
    // w25-t
    Dev { addr: [0x66, 0x55, 0x44, 0x33, 0x22, 0xC1], le: true, class: [0, 0, 0], name: crate::lepeer::NAME, io: 0x02, auth: 0x0D, rssi: -58 },
];
/// w25-t: the keyboard's index.
pub const KEYBOARD: usize = 3;

/// w25-t: test hook opcodes (OGF 0x3F, vendor).
pub const OP_PHONE_PUSH: u16 = 0xFCF0;
pub const OP_HEADSET_VOLUME: u16 = 0xFCF1;
/// w25-t: the fake keyboard types the parameters (ASCII).
pub const OP_KEYBOARD_TYPE: u16 = 0xFCF2;

/// Queue tags (an inquiry's results go when it is cancelled).
const TAG_INQUIRY: u8 = 1;

struct Conn {
    handle: u16,
    dev: usize,
    /// Pairing: the host's IO capability reply came.
    io_done: bool,
    rx: l2cap::Rx,
    /// L2CAP channels.
    chans: Vec<Chan>,
    /// w25-t: the phone's RFCOMM session.
    rf: Option<RfPeer>,
}

/// w25-t: what a fake device's L2CAP channel carries.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Role {
    Sdp,
    /// AVDTP signalling.
    AvdtpSig,
    /// AVDTP media (the channel opened after OPEN).
    AvdtpMedia,
    Avctp,
    /// w25-t: the phone's RFCOMM session.
    Rfcomm,
    Other,
}

/// One L2CAP channel of a fake device.
#[derive(Clone, Copy, Debug)]
struct Chan {
    /// The fake's cid and the host's.
    our: u16,
    host: u16,
    psm: u16,
    /// Configured: bit 0 ours accepted, bit 1 the host's.
    conf: u8,
    /// The host's MTU (its Configuration Request).
    host_mtu: u16,
    role: Role,
}

/// The fake controller.
pub struct Fake {
    q: VecDeque<(u64, u8, u8, Vec<u8>)>,
    now: u64,
    le_scan: bool,
    next_adv: u64,
    conns: Vec<Conn>,
    next_handle: u16,
    /// Link keys the fake devices remember (device, key).
    keys: Vec<(usize, [u8; 16])>,
    name: Vec<u8>,
    pub commands: u64,
    pub acl_in: u64,
    /// Every opcode received, for tests.
    pub seen: Vec<u16>,
    /// 24-T review 2: the encryption key size answered (16; smaller for the KNOB tests).
    pub key_size: u8,
    /// 24-T review 2: Set Connection Encryption is refused with this status (0: accepted).
    pub encrypt_refusal: u8,
    /// w25-t: the fake headset's A2DP sink and AVRCP target.
    pub sink: Sink,
    /// w25-t: lines for the service log (the fake devices' profile events).
    pub log: Vec<String>,
    /// w25-t: media packets at the last log line.
    logged_media: u64,
    /// w25-t: the phone's push waiting for its link (host channel, size).
    phone_push: Option<(u8, usize)>,
    /// w25-t: a device without a link key takes the one the host offers (the service sets
    /// this: its fake forgets pairings at every boot, bluetoothd does not).
    pub adopt_keys: bool,
    /// w25-t: the fake phone's A2DP source and AVRCP target (bluetoothd connects them after
    /// a pairing, so bluedevil's wizard ends well, as with a real phone).
    pub phone_av: Sink,
    /// w25-t: the fake LE keyboard (its bond outlives its connections).
    pub keyboard: LePeer,
    /// w25-t: an LE Create Connection waits (for a device that does not advertise
    /// connectable: until cancelled).
    le_creating: Option<Bdaddr>,
}

impl Default for Fake {
    fn default() -> Self {
        Self::new()
    }
}

impl Fake {
    pub fn new() -> Fake {
        Fake { q: VecDeque::new(), now: 0, le_scan: false, next_adv: 0, conns: Vec::new(), next_handle: 0x40, keys: Vec::new(), name: Vec::new(), commands: 0, acl_in: 0, seen: Vec::new(), key_size: 16, encrypt_refusal: 0, sink: Sink::default(), log: Vec::new(), logged_media: 0, phone_push: None, adopt_keys: false, phone_av: Sink { source: true, ..Sink::default() }, keyboard: LePeer::new(DEVICES[KEYBOARD].addr, DEVICES[KEYBOARD].io), le_creating: None }
    }

    fn at(&mut self, delay: u64, tag: u8, ty: u8, p: Vec<u8>) {
        let due = self.now + delay;
        // (in order of time, equal times in order of queueing)
        let i = self.q.iter().position(|x| x.0 > due).unwrap_or(self.q.len());
        self.q.insert(i, (due, tag, ty, p));
    }

    fn ev(&mut self, delay: u64, code: u8, params: &[u8]) {
        self.at(delay, 0, hci::PKT_EVENT, hci::event(code, params));
    }

    fn complete(&mut self, op: u16, ret: &[u8]) {
        let mut p = alloc::vec![1u8];
        p.extend_from_slice(&op.to_le_bytes());
        p.extend_from_slice(ret);
        self.ev(1, hci::EV_CMD_COMPLETE, &p);
    }

    fn status(&mut self, op: u16, st: u8) {
        let mut p = alloc::vec![st, 1u8];
        p.extend_from_slice(&op.to_le_bytes());
        self.ev(1, hci::EV_CMD_STATUS, &p);
    }

    fn dev_of(addr: &[u8]) -> Option<usize> {
        DEVICES.iter().position(|d| addr.len() >= 6 && d.addr[..] == addr[..6])
    }

    fn conn_of(&self, h: u16) -> Option<usize> {
        self.conns.iter().position(|c| c.handle == h)
    }

    fn conn_dev(&self, d: usize) -> Option<usize> {
        self.conns.iter().position(|c| c.dev == d)
    }

    /// A packet from the host (H4 type byte first).
    pub fn send(&mut self, now: u64, h4: &[u8]) {
        self.now = now;
        match h4.first() {
            Some(&hci::PKT_COMMAND) => {
                if let Some((op, p)) = hci::parse_command(&h4[1..]) {
                    let p = p.to_vec();
                    self.commands += 1;
                    if self.seen.len() < 4096 {
                        self.seen.push(op);
                    }
                    self.command(op, &p);
                }
            }
            Some(&hci::PKT_ACL) => {
                if let Some((h, pb, d)) = hci::parse_acl(&h4[1..]) {
                    let d = d.to_vec();
                    self.acl_in += 1;
                    let mut n = alloc::vec![1u8];
                    n.extend_from_slice(&h.to_le_bytes());
                    n.extend_from_slice(&1u16.to_le_bytes());
                    self.ev(2, hci::EV_NUM_COMP_PKTS, &n);
                    self.acl(h, pb, &d);
                }
            }
            _ => {}
        }
    }

    /// Packets due by `now` (H4 type byte first).
    pub fn poll(&mut self, now: u64) -> Vec<Vec<u8>> {
        self.now = now;
        if self.le_scan && now >= self.next_adv {
            self.next_adv = now + 400;
            let d = DEVICES[2];
            let mut adv = Vec::new();
            hci::eir_push(&mut adv, 0x01, &[0x06]);
            hci::eir_push(&mut adv, 0x09, d.name);
            let mut rsp = Vec::new();
            hci::eir_push(&mut rsp, 0x03, &[0x0F, 0x18]); // battery service
            for (ev, data) in [(0x00u8, adv), (0x04, rsp)] {
                let mut p = alloc::vec![hci::LE_ADV_REPORT, 1, ev, 1];
                p.extend_from_slice(&d.addr);
                p.push(data.len() as u8);
                p.extend_from_slice(&data);
                p.push(d.rssi as u8);
                self.ev(0, hci::EV_LE_META, &p);
            }
            // w25-t: the keyboard advertises while it has no connection
            if self.conn_dev(KEYBOARD).is_none() {
                let k = DEVICES[KEYBOARD];
                let mut adv = Vec::new();
                hci::eir_push(&mut adv, 0x01, &[0x05]);
                hci::eir_push(&mut adv, 0x19, &crate::lepeer::APPEARANCE.to_le_bytes());
                hci::eir_push(&mut adv, 0x03, &[0x12, 0x18]);
                hci::eir_push(&mut adv, 0x09, k.name);
                let mut p = alloc::vec![hci::LE_ADV_REPORT, 1, 0x00, 1];
                p.extend_from_slice(&k.addr);
                p.push(adv.len() as u8);
                p.extend_from_slice(&adv);
                p.push(k.rssi as u8);
                self.ev(0, hci::EV_LE_META, &p);
            }
        }
        let mut out = Vec::new();
        while self.q.front().is_some_and(|x| x.0 <= now) {
            let (_, _, ty, p) = self.q.pop_front().unwrap();
            let mut h4 = alloc::vec![ty];
            h4.extend_from_slice(&p);
            out.push(h4);
        }
        out
    }

    fn command(&mut self, op: u16, p: &[u8]) {
        match op {
            hci::RESET => {
                self.q.clear();
                self.le_scan = false;
                self.conns.clear();
                self.le_creating = None;
                self.keyboard.disconnected();
                self.complete(op, &[0]);
            }
            hci::READ_LOCAL_VERSION => self.complete(op, &[0, 9, 0x0b, 0x00, 9, 0xF1, 0x05, 0x24, 0x20]),
            hci::READ_LOCAL_FEATURES => self.complete(op, &[0, 0xFF, 0xFF, 0x8F, 0xFE, 0xDB, 0xFF, 0x5B, 0x87]),
            hci::READ_LOCAL_EXT_FEATURES => self.complete(op, &[0, p.first().copied().unwrap_or(0), 1, 1, 0, 0, 0, 0, 0, 0, 0]),
            hci::READ_BUFFER_SIZE => self.complete(op, &[0, 0xFD, 0x03, 0xFF, 0x08, 0x00, 0x10, 0x00]),
            hci::READ_BD_ADDR => {
                let mut r = alloc::vec![0u8];
                r.extend_from_slice(&LOCAL);
                self.complete(op, &r);
            }
            hci::READ_LOCAL_COMMANDS => {
                let mut r = alloc::vec![0u8];
                r.extend_from_slice(&[0xFF; 64]);
                self.complete(op, &r);
            }
            hci::READ_LOCAL_NAME => {
                let mut r = alloc::vec![0u8; 249];
                let n = self.name.len().min(248);
                r[1..1 + n].copy_from_slice(&self.name[..n]);
                self.complete(op, &r);
            }
            hci::WRITE_LOCAL_NAME => {
                let n = p.iter().position(|&b| b == 0).unwrap_or(p.len());
                self.name = p[..n].to_vec();
                self.complete(op, &[0]);
            }
            hci::READ_CLASS_OF_DEV => self.complete(op, &[0, 0, 0, 0]),
            hci::LE_READ_BUFFER_SIZE => self.complete(op, &[0, 0xFB, 0x00, 0x08]),
            hci::LE_READ_LOCAL_FEATURES => self.complete(op, &[0, 0x01, 0, 0, 0, 0, 0, 0, 0]),
            hci::LE_SET_SCAN_ENABLE => {
                self.le_scan = p.first() == Some(&1);
                self.next_adv = self.now + 100;
                self.complete(op, &[0]);
            }
            hci::INQUIRY => {
                self.status(op, 0);
                let mut delay = 300;
                for d in DEVICES.iter().filter(|d| !d.le) {
                    let mut r = alloc::vec![1u8];
                    r.extend_from_slice(&d.addr);
                    r.push(1); // page scan repetition mode R1
                    r.push(0);
                    r.extend_from_slice(&d.class);
                    r.extend_from_slice(&0x1234u16.to_le_bytes());
                    r.push(d.rssi as u8);
                    let mut eir = Vec::new();
                    hci::eir_push(&mut eir, 0x09, d.name);
                    eir.resize(240, 0);
                    r.extend_from_slice(&eir);
                    self.at(delay, TAG_INQUIRY, hci::PKT_EVENT, hci::event(hci::EV_EXT_INQUIRY_RESULT, &r));
                    delay += 300;
                }
                self.at(1500, TAG_INQUIRY, hci::PKT_EVENT, hci::event(hci::EV_INQUIRY_COMPLETE, &[0]));
            }
            hci::INQUIRY_CANCEL => {
                self.q.retain(|x| x.1 != TAG_INQUIRY);
                self.complete(op, &[0]);
            }
            hci::REMOTE_NAME_REQ => {
                self.status(op, 0);
                let mut r = Vec::with_capacity(255);
                match Self::dev_of(p) {
                    Some(i) if !DEVICES[i].le => {
                        r.push(0);
                        r.extend_from_slice(&DEVICES[i].addr);
                        let mut n = DEVICES[i].name.to_vec();
                        n.resize(248, 0);
                        r.extend_from_slice(&n);
                    }
                    _ => {
                        r.push(hci::ERR_PAGE_TIMEOUT);
                        r.extend_from_slice(&p[..6.min(p.len())]);
                        r.resize(255, 0);
                    }
                }
                self.ev(100, hci::EV_REMOTE_NAME, &r);
            }
            hci::CREATE_CONN => {
                self.status(op, 0);
                let mut r = alloc::vec![0u8];
                match Self::dev_of(p) {
                    Some(i) if !DEVICES[i].le => {
                        let h = self.next_handle;
                        self.next_handle += 1;
                        self.conns.push(Conn { handle: h, dev: i, io_done: false, rx: l2cap::Rx::default(), chans: Vec::new(), rf: None });
                        r.extend_from_slice(&h.to_le_bytes());
                        r.extend_from_slice(&DEVICES[i].addr);
                        r.push(1);
                        r.push(0);
                        self.ev(200, hci::EV_CONN_COMPLETE, &r);
                    }
                    _ => {
                        r[0] = hci::ERR_PAGE_TIMEOUT;
                        r.extend_from_slice(&0u16.to_le_bytes());
                        r.extend_from_slice(&p[..6.min(p.len())]);
                        r.push(1);
                        r.push(0);
                        self.ev(500, hci::EV_CONN_COMPLETE, &r);
                    }
                }
            }
            hci::READ_REMOTE_FEATURES => {
                self.status(op, 0);
                let mut r = alloc::vec![0u8];
                r.extend_from_slice(&p[..2.min(p.len())]);
                r.extend_from_slice(&[0xFF, 0xFE, 0x8F, 0xFE, 0xD8, 0x3F, 0x5B, 0x87]);
                self.ev(20, hci::EV_REMOTE_FEATURES, &r);
            }
            hci::READ_REMOTE_EXT_FEATURES => {
                self.status(op, 0);
                let mut r = alloc::vec![0u8];
                r.extend_from_slice(&p[..2.min(p.len())]);
                r.extend_from_slice(&[1, 1, 0x01, 0, 0, 0, 0, 0, 0, 0]);
                self.ev(20, hci::EV_REMOTE_EXT_FEATURES, &r);
            }
            hci::AUTH_REQUESTED => {
                let h = u16::from_le_bytes([p.first().copied().unwrap_or(0), p.get(1).copied().unwrap_or(0)]);
                match self.conn_of(h) {
                    Some(ci) => {
                        self.status(op, 0);
                        let d = DEVICES[self.conns[ci].dev];
                        self.ev(10, hci::EV_LINK_KEY_REQ, &d.addr);
                    }
                    None => self.status(op, hci::ERR_UNKNOWN_CONN),
                }
            }
            hci::LINK_KEY_REPLY => {
                let mut r = alloc::vec![0u8];
                r.extend_from_slice(&p[..6.min(p.len())]);
                self.complete(op, &r);
                if let Some(i) = Self::dev_of(p) {
                    let key: [u8; 16] = core::array::from_fn(|k| p.get(6 + k).copied().unwrap_or(0));
                    let mut ok = self.keys.iter().any(|x| x.0 == i && x.1 == key);
                    // w25-t: the service's fake starts afresh at every boot while bluetoothd
                    // keeps its pairings: a device without a key takes the host's (as if it
                    // had remembered it)
                    if !ok && self.adopt_keys && !self.keys.iter().any(|x| x.0 == i) {
                        self.keys.push((i, key));
                        ok = true;
                    }
                    if let Some(ci) = self.conn_dev(i) {
                        let h = self.conns[ci].handle;
                        let mut a = alloc::vec![if ok { 0 } else { hci::ERR_PIN_OR_KEY_MISSING }];
                        a.extend_from_slice(&h.to_le_bytes());
                        self.ev(30, hci::EV_AUTH_COMPLETE, &a);
                    }
                }
            }
            hci::LINK_KEY_NEG_REPLY => {
                let mut r = alloc::vec![0u8];
                r.extend_from_slice(&p[..6.min(p.len())]);
                self.complete(op, &r);
                if let Some(i) = Self::dev_of(p) {
                    self.ev(10, hci::EV_IO_CAP_REQUEST, &DEVICES[i].addr);
                }
            }
            hci::IO_CAP_REPLY => {
                let mut r = alloc::vec![0u8];
                r.extend_from_slice(&p[..6.min(p.len())]);
                self.complete(op, &r);
                if let Some(i) = Self::dev_of(p) {
                    if let Some(ci) = self.conn_dev(i) {
                        self.conns[ci].io_done = true;
                    }
                    let d = DEVICES[i];
                    let mut rsp = Vec::from(&d.addr[..]);
                    rsp.extend_from_slice(&[d.io, 0, d.auth]);
                    self.ev(10, hci::EV_IO_CAP_RESPONSE, &rsp);
                    let mut uc = Vec::from(&d.addr[..]);
                    uc.extend_from_slice(&PHONE_VALUE.to_le_bytes());
                    self.ev(40, hci::EV_USER_CONFIRM_REQ, &uc);
                }
            }
            hci::IO_CAP_NEG_REPLY => {
                let mut r = alloc::vec![0u8];
                r.extend_from_slice(&p[..6.min(p.len())]);
                self.complete(op, &r);
                self.auth_result(p, hci::ERR_PAIRING_NOT_ALLOWED);
            }
            hci::USER_CONFIRM_REPLY | hci::USER_CONFIRM_NEG_REPLY | hci::USER_PASSKEY_REPLY | hci::USER_PASSKEY_NEG_REPLY => {
                let mut r = alloc::vec![0u8];
                r.extend_from_slice(&p[..6.min(p.len())]);
                self.complete(op, &r);
                let ok = op == hci::USER_CONFIRM_REPLY || op == hci::USER_PASSKEY_REPLY;
                self.auth_result(p, if ok { 0 } else { hci::ERR_AUTH_FAILURE });
            }
            hci::SET_CONN_ENCRYPT if self.encrypt_refusal != 0 => {
                let st = self.encrypt_refusal;
                self.status(op, st);
            }
            hci::READ_ENC_KEY_SIZE => {
                let mut r = alloc::vec![0u8];
                r.extend_from_slice(&p[..2.min(p.len())]);
                r.push(self.key_size);
                self.complete(op, &r);
            }
            hci::SET_CONN_ENCRYPT => {
                self.status(op, 0);
                let mut r = alloc::vec![0u8];
                r.extend_from_slice(&p[..2.min(p.len())]);
                r.push(1);
                self.ev(20, hci::EV_ENCRYPT_CHANGE, &r);
            }
            hci::DISCONNECT => {
                let h = u16::from_le_bytes([p.first().copied().unwrap_or(0), p.get(1).copied().unwrap_or(0)]);
                match self.conn_of(h) {
                    Some(ci) => {
                        self.status(op, 0);
                        let c = self.conns.remove(ci);
                        if c.dev == KEYBOARD {
                            self.keyboard.disconnected();
                        }
                        let roles: Vec<Role> = c.chans.iter().map(|x| x.role).collect();
                        self.chans_gone(c.dev, &roles);
                        let mut r = alloc::vec![0u8];
                        r.extend_from_slice(&h.to_le_bytes());
                        r.push(hci::ERR_LOCAL_HOST_TERM);
                        self.ev(20, hci::EV_DISCONN_COMPLETE, &r);
                    }
                    None => self.status(op, hci::ERR_UNKNOWN_CONN),
                }
            }
            hci::SET_EVENT_MASK | hci::WRITE_SSP_MODE | hci::WRITE_INQUIRY_MODE | hci::WRITE_LE_HOST_SUPPORTED | hci::LE_SET_EVENT_MASK | hci::WRITE_SCAN_ENABLE | hci::WRITE_CLASS_OF_DEV | hci::WRITE_EIR | hci::LE_SET_SCAN_PARAMS | hci::WRITE_PAGE_TIMEOUT | hci::SET_EVENT_FILTER => self.complete(op, &[0]),
            // w25-t: a phone calling in (its connection request answered)
            hci::ACCEPT_CONN if Self::dev_of(p) == Some(0) && self.conn_dev(0).is_none() => {
                self.status(op, 0);
                let h = self.next_handle;
                self.next_handle += 1;
                self.conns.push(Conn { handle: h, dev: 0, io_done: false, rx: l2cap::Rx::default(), chans: Vec::new(), rf: None });
                let mut r = alloc::vec![0u8];
                r.extend_from_slice(&h.to_le_bytes());
                r.extend_from_slice(&DEVICES[0].addr);
                r.push(1);
                r.push(0);
                self.ev(50, hci::EV_CONN_COMPLETE, &r);
                if let Some((ch, n)) = self.phone_push.take() {
                    self.phone_push_on(h, ch, n, 300);
                }
            }
            // w25-t: test hooks (vendor commands from a privileged raw socket): the fake
            // phone sends a file to host channel p[0] (p[1..3]: its size), the headset's
            // volume buttons (p[0] 1 up, 0 down)
            OP_PHONE_PUSH => {
                let ch = p.first().copied().unwrap_or(9);
                let n = (u16::from_le_bytes([p.get(1).copied().unwrap_or(0), p.get(2).copied().unwrap_or(0)]) as usize).max(1);
                self.complete(op, &[0]);
                match self.conn_dev(0) {
                    Some(ci) => {
                        let h = self.conns[ci].handle;
                        self.phone_push_on(h, ch, n, 5);
                    }
                    None => {
                        self.phone_push = Some((ch, n));
                        let mut r = Vec::from(&DEVICES[0].addr[..]);
                        r.extend_from_slice(&DEVICES[0].class);
                        r.push(1);
                        self.ev(20, hci::EV_CONN_REQUEST, &r);
                    }
                }
            }
            OP_HEADSET_VOLUME => {
                self.complete(op, &[0]);
                self.headset_volume_button(p.first().copied().unwrap_or(1) != 0);
            }
            // w25-t: LE connections (the keyboard only: the sensor is not connectable)
            crate::host::LE_CREATE_CONN => {
                if self.le_creating.is_some() {
                    self.status(op, 0x0C); // (command disallowed: one at a time)
                    return;
                }
                self.status(op, 0);
                let addr: Bdaddr = core::array::from_fn(|i| p.get(6 + i).copied().unwrap_or(0));
                match Self::dev_of(&addr) {
                    Some(KEYBOARD) if self.conn_dev(KEYBOARD).is_none() => {
                        let h = self.next_handle;
                        self.next_handle += 1;
                        self.conns.push(Conn { handle: h, dev: KEYBOARD, io_done: false, rx: l2cap::Rx::default(), chans: Vec::new(), rf: None });
                        self.keyboard.connected(LOCAL);
                        self.keyboard.adopt_keys = self.adopt_keys;
                        let mut r = alloc::vec![crate::host::lehost_ev::CONN_COMPLETE, 0];
                        r.extend_from_slice(&h.to_le_bytes());
                        r.push(0); // (the host's role: central)
                        r.push(1); // random address
                        r.extend_from_slice(&addr);
                        r.extend_from_slice(&0x0028u16.to_le_bytes());
                        r.extend_from_slice(&0u16.to_le_bytes());
                        r.extend_from_slice(&0x002Au16.to_le_bytes());
                        r.push(0);
                        self.ev(30, hci::EV_LE_META, &r);
                    }
                    _ => self.le_creating = Some(addr),
                }
            }
            crate::host::lehost_ev::CREATE_CONN_CANCEL => {
                match self.le_creating.take() {
                    Some(addr) => {
                        self.complete(op, &[0]);
                        let mut r = alloc::vec![crate::host::lehost_ev::CONN_COMPLETE, hci::ERR_UNKNOWN_CONN, 0, 0, 0, 0];
                        r.extend_from_slice(&addr);
                        r.extend_from_slice(&[0; 7]);
                        self.ev(5, hci::EV_LE_META, &r);
                    }
                    None => self.complete(op, &[0x0C]),
                }
            }
            crate::host::lehost_ev::CONN_UPDATE => {
                self.status(op, 0);
                let mut r = alloc::vec![crate::host::lehost_ev::CONN_UPDATE_COMPLETE, 0];
                r.extend_from_slice(&p[..2.min(p.len())]);
                r.extend_from_slice(&p.get(4..6).unwrap_or(&[0x28, 0]).to_vec());
                r.extend_from_slice(&p.get(6..10).unwrap_or(&[0, 0, 0x2A, 0]).to_vec());
                self.ev(20, hci::EV_LE_META, &r);
            }
            crate::host::LE_START_ENC => {
                let h = u16::from_le_bytes([p.first().copied().unwrap_or(0), p.get(1).copied().unwrap_or(0)]);
                match self.conn_of(h) {
                    Some(ci) if self.conns[ci].dev == KEYBOARD => {
                        self.status(op, 0);
                        let rand: [u8; 8] = core::array::from_fn(|i| p.get(2 + i).copied().unwrap_or(0));
                        let ediv = u16::from_le_bytes([p.get(10).copied().unwrap_or(0), p.get(11).copied().unwrap_or(0)]);
                        let ltk: [u8; 16] = core::array::from_fn(|i| p.get(12 + i).copied().unwrap_or(0));
                        let was = self.keyboard.encrypted;
                        let ok = self.keyboard.start_enc(rand, ediv, &ltk);
                        let mut r = alloc::vec![if ok { 0 } else { hci::ERR_PIN_OR_KEY_MISSING }];
                        r.extend_from_slice(&h.to_le_bytes());
                        if was && ok {
                            self.ev(20, crate::host::lehost_ev::KEY_REFRESH, &r);
                        } else {
                            r.push(ok as u8);
                            self.ev(20, hci::EV_ENCRYPT_CHANGE, &r);
                        }
                        self.keyboard_flush(25);
                    }
                    _ => self.status(op, hci::ERR_UNKNOWN_CONN),
                }
            }
            crate::host::lehost_ev::LTK_NEG_REPLY => self.complete(op, &[0, p.first().copied().unwrap_or(0), p.get(1).copied().unwrap_or(0)]),
            OP_KEYBOARD_TYPE => {
                self.complete(op, &[0]);
                let n = self.keyboard.type_text(p);
                self.say(alloc::format!("fake keyboard: typed {} byte(s), {} report(s)", p.len(), n));
                self.keyboard_flush(5);
            }
            _ => self.complete(op, &[0x01]),
        }
    }

    /// w25-t: the phone's push on link `h`: on its RFCOMM session, or a new one (an L2CAP
    /// channel to PSM 3 first).
    fn phone_push_on(&mut self, h: u16, ch: u8, n: usize, delay: u64) {
        let Some(ci) = self.conn_of(h) else { return };
        let data = crate::obex::test_file(n);
        let name = "hydra-fake-phone.txt";
        let up = self.conns[ci].chans.iter().find(|c| c.role == Role::Rfcomm && c.conf == 3).copied();
        if let (Some(c), Some(rp)) = (up, self.conns[ci].rf.as_mut()) {
            let frames = rp.start_push(ch, name, data);
            for f in frames {
                self.acl_out(h, c.host, &f);
            }
            return;
        }
        let mut rp = RfPeer::new(true);
        rp.start_push_later(ch, name, data);
        self.conns[ci].rf = Some(rp);
        let our = (0x0040u16..0x0100).find(|x| !self.conns[ci].chans.iter().any(|c| c.our == *x)).unwrap_or(0x00FF);
        self.conns[ci].chans.push(Chan { our, host: 0, psm: crate::rfcomm::PSM, conf: 0, host_mtu: l2cap::DEFAULT_MTU, role: Role::Rfcomm });
        let f = l2cap::frame(l2cap::CID_SIGNALING, &l2cap::sig(l2cap::CONN_REQ, 0x60, &l2cap::conn_req(crate::rfcomm::PSM, our)));
        for (pb, part) in l2cap::fragment(&f, 1021) {
            self.at(delay, 0, hci::PKT_ACL, hci::acl(h, pb, part));
        }
    }

    /// w25-t: a channel configured both ways: the phone's RFCOMM session starts (SABM).
    fn chan_configured(&mut self, ci: usize, our: u16) {
        let Some(c) = self.conns[ci].chans.iter().find(|c| c.our == our).copied() else { return };
        if c.conf != 3 || c.role != Role::Rfcomm {
            return;
        }
        let h = self.conns[ci].handle;
        let frames = match self.conns[ci].rf.as_mut() {
            Some(rp) if rp.initiator && !rp.up => rp.begin(),
            _ => Vec::new(),
        };
        for f in frames {
            self.acl_out(h, c.host, &f);
        }
    }

    /// The end of a pairing with the device at `p`'s address: `status` 0 or an error.
    fn auth_result(&mut self, p: &[u8], status: u8) {
        let Some(i) = Self::dev_of(p) else { return };
        let d = DEVICES[i];
        let Some(ci) = self.conn_dev(i) else { return };
        let h = self.conns[ci].handle;
        let mut sp = alloc::vec![status];
        sp.extend_from_slice(&d.addr);
        self.ev(20, hci::EV_SSP_COMPLETE, &sp);
        if status == 0 {
            let key: [u8; 16] = core::array::from_fn(|k| (k as u8).wrapping_mul(17) ^ d.addr[0] ^ (self.now as u8));
            self.keys.retain(|x| x.0 != i);
            self.keys.push((i, key));
            let mut ln = Vec::from(&d.addr[..]);
            ln.extend_from_slice(&key);
            ln.push(if d.auth & 1 != 0 { 5 } else { 4 });
            self.ev(25, hci::EV_LINK_KEY_NOTIFY, &ln);
        }
        let mut a = alloc::vec![status];
        a.extend_from_slice(&h.to_le_bytes());
        self.ev(30, hci::EV_AUTH_COMPLETE, &a);
    }

    fn acl_out(&mut self, h: u16, cid: u16, payload: &[u8]) {
        let f = l2cap::frame(cid, payload);
        for (pb, part) in l2cap::fragment(&f, 1021) {
            self.at(5, 0, hci::PKT_ACL, hci::acl(h, pb, part));
        }
    }

    fn sig_out(&mut self, h: u16, code: u8, ident: u8, data: &[u8]) {
        self.acl_out(h, l2cap::CID_SIGNALING, &l2cap::sig(code, ident, data));
    }

    fn acl(&mut self, h: u16, pb: u8, d: &[u8]) {
        let Some(ci) = self.conn_of(h) else { return };
        let Some(f) = self.conns[ci].rx.push(pb, d) else { return };
        let Some((cid, payload)) = l2cap::parse_frame(&f) else { return };
        let payload = payload.to_vec();
        // w25-t: the LE keyboard's fixed channels
        if self.conns[ci].dev == KEYBOARD {
            self.keyboard.input(cid, &payload);
            self.keyboard_flush(3);
            return;
        }
        if cid == l2cap::CID_SIGNALING {
            let cmds: Vec<(u8, u8, Vec<u8>)> = l2cap::parse_sigs(&payload).into_iter().map(|(c, i, d)| (c, i, d.to_vec())).collect();
            for (code, ident, d) in cmds {
                self.signal(ci, h, code, ident, &d);
            }
            return;
        }
        // data for one of our channels: the device's profiles
        let Some(c) = self.conns[ci].chans.iter().find(|c| c.our == cid).copied() else { return };
        let dev = self.conns[ci].dev;
        let rsp = match c.role {
            Role::Sdp => sdp::answer(&records(dev), &payload, c.host_mtu as usize),
            Role::AvdtpSig => {
                let who = if dev == 0 { "phone" } else { "headset" };
                let sk = if dev == 0 { &mut self.phone_av } else { &mut self.sink };
                let before = sk.sep;
                let r = sk.signal(&payload);
                if sk.sep != before {
                    let (sep, cfg) = (sk.sep, sk.config.clone());
                    self.say(alloc::format!("fake {}: stream {:?} (SBC configuration {:02x?})", who, sep, cfg));
                }
                r
            }
            Role::AvdtpMedia => {
                self.sink.media(&payload);
                let n = self.sink.media_packets;
                if n == 1 || n >= self.logged_media + 500 {
                    self.logged_media = n;
                    let (b, f, bad) = (self.sink.media_bytes, self.sink.sbc_frames, self.sink.bad_packets);
                    self.say(alloc::format!("fake headset: {} media packets ({} bytes, {} SBC frames, {} malformed)", n, b, f, bad));
                }
                None
            }
            Role::Avctp if dev == 0 => self.phone_av.avctp(&payload),
            Role::Avctp => {
                let (vs, vol) = (self.sink.volume_sets, self.sink.volume);
                let r = self.sink.avctp(&payload);
                if self.sink.volume_sets != vs || self.sink.volume != vol {
                    let v = self.sink.volume;
                    self.say(alloc::format!("fake headset: absolute volume {} of 127", v));
                }
                r
            }
            Role::Rfcomm => {
                if self.conns[ci].rf.is_none() {
                    self.conns[ci].rf = Some(RfPeer::new(false));
                }
                let (frames, log) = match self.conns[ci].rf.as_mut() {
                    Some(rp) => (rp.input(&payload), core::mem::take(&mut rp.log)),
                    None => (Vec::new(), Vec::new()),
                };
                for l in log {
                    self.say(l);
                }
                for f in frames {
                    self.acl_out(h, c.host, &f);
                }
                None
            }
            Role::Other => None,
        };
        if let Some(rsp) = rsp {
            self.acl_out(h, c.host, &rsp);
        }
    }

    fn say(&mut self, s: String) {
        if self.log.len() < 64 {
            self.log.push(s);
        }
    }

    /// w25-t: the fake headset's volume buttons (tests): a CHANGED notification to the host.
    pub fn headset_volume_button(&mut self, up: bool) {
        let Some(rsp) = self.sink.volume_button(up) else { return };
        let Some(ci) = self.conn_dev(1) else { return };
        let h = self.conns[ci].handle;
        if let Some(c) = self.conns[ci].chans.iter().find(|c| c.role == Role::Avctp).copied() {
            self.acl_out(h, c.host, &rsp);
        }
    }

    fn signal(&mut self, ci: usize, h: u16, code: u8, ident: u8, d: &[u8]) {
        match code {
            l2cap::CONN_REQ => {
                let (psm, scid) = (l2cap::u16_at(d, 0), l2cap::u16_at(d, 2));
                let dev = self.conns[ci].dev;
                // w25-t: the PSMs of the device's profiles
                let role = match (dev, psm) {
                    (_, 1) => Role::Sdp,
                    (1, peer::PSM_AVDTP) => {
                        let sig = self.conns[ci].chans.iter().any(|c| c.role == Role::AvdtpSig);
                        if sig && self.sink.sep == peer::Sep::Open && !self.conns[ci].chans.iter().any(|c| c.role == Role::AvdtpMedia) {
                            Role::AvdtpMedia
                        } else if sig {
                            self.sig_out(h, l2cap::CONN_RSP, ident, &l2cap::conn_rsp(0, scid, l2cap::CR_NO_MEM, 0));
                            return;
                        } else {
                            Role::AvdtpSig
                        }
                    }
                    (1, peer::PSM_AVCTP) => Role::Avctp,
                    // w25-t: the phone's A2DP source and AVRCP target (no media channel:
                    // the phone does not play)
                    (0, peer::PSM_AVDTP) if !self.conns[ci].chans.iter().any(|c| c.role == Role::AvdtpSig) => Role::AvdtpSig,
                    (0, peer::PSM_AVDTP) => Role::Other,
                    (0, peer::PSM_AVCTP) => Role::Avctp,
                    // w25-t: the phone's RFCOMM (one session per link)
                    (0, crate::rfcomm::PSM) if !self.conns[ci].chans.iter().any(|c| c.role == Role::Rfcomm) => {
                        self.conns[ci].rf = Some(RfPeer::new(false));
                        Role::Rfcomm
                    }
                    _ => {
                        self.sig_out(h, l2cap::CONN_RSP, ident, &l2cap::conn_rsp(0, scid, l2cap::CR_BAD_PSM, 0));
                        return;
                    }
                };
                let our = (0x0040u16..0x0100).find(|x| !self.conns[ci].chans.iter().any(|c| c.our == *x)).unwrap_or(0x00FF);
                self.conns[ci].chans.push(Chan { our, host: scid, psm, conf: 0, host_mtu: l2cap::DEFAULT_MTU, role });
                self.sig_out(h, l2cap::CONN_RSP, ident, &l2cap::conn_rsp(our, scid, l2cap::CR_SUCCESS, 0));
                // (a headset's media channel takes larger packets, as real ones do)
                let mtu = if role == Role::AvdtpMedia { 895 } else { 672 };
                self.sig_out(h, l2cap::CONF_REQ, 0x80 | ident, &l2cap::conf_req(scid, mtu));
            }
            l2cap::CONF_REQ => {
                let dcid = l2cap::u16_at(d, 0);
                let mtu = l2cap::conf_mtu(d.get(4..).unwrap_or(&[]));
                if let Some(c) = self.conns[ci].chans.iter_mut().find(|c| c.our == dcid) {
                    c.conf |= 2;
                    if let Some(m) = mtu {
                        c.host_mtu = m.max(48);
                    }
                    let host = c.host;
                    self.sig_out(h, l2cap::CONF_RSP, ident, &l2cap::conf_rsp(host, 0));
                    self.chan_configured(ci, dcid);
                }
            }
            l2cap::CONF_RSP => {
                let scid = l2cap::u16_at(d, 0);
                if let Some(c) = self.conns[ci].chans.iter_mut().find(|c| c.our == scid) {
                    c.conf |= 1;
                    self.chan_configured(ci, scid);
                }
            }
            // w25-t: the answer to the phone's own channel (its RFCOMM session)
            l2cap::CONN_RSP => {
                let (dcid, scid, result) = (l2cap::u16_at(d, 0), l2cap::u16_at(d, 2), l2cap::u16_at(d, 4));
                if result == l2cap::CR_SUCCESS {
                    if let Some(c) = self.conns[ci].chans.iter_mut().find(|c| c.our == scid && c.host == 0) {
                        c.host = dcid;
                        self.sig_out(h, l2cap::CONF_REQ, 0x61, &l2cap::conf_req(dcid, 672));
                    }
                } else if result != 1 {
                    let gone: Vec<Role> = self.conns[ci].chans.iter().filter(|c| c.our == scid && c.host == 0).map(|c| c.role).collect();
                    self.conns[ci].chans.retain(|c| !(c.our == scid && c.host == 0));
                    self.say(alloc::format!("fake phone: L2CAP channel refused (result {})", result));
                    if gone.contains(&Role::Rfcomm) {
                        self.conns[ci].rf = None;
                    }
                }
            }
            l2cap::DISCONN_REQ => {
                let (dcid, scid) = (l2cap::u16_at(d, 0), l2cap::u16_at(d, 2));
                let gone: Vec<Role> = self.conns[ci].chans.iter().filter(|c| c.our == dcid).map(|c| c.role).collect();
                self.conns[ci].chans.retain(|c| c.our != dcid);
                self.sig_out(h, l2cap::DISCONN_RSP, ident, &l2cap::conn_req(dcid, scid));
                if gone.contains(&Role::Rfcomm) {
                    self.conns[ci].rf = None;
                }
                let dev = self.conns[ci].dev;
                self.chans_gone(dev, &gone);
            }
            l2cap::INFO_REQ => {
                let ty = l2cap::u16_at(d, 0);
                let mut r = Vec::from(&ty.to_le_bytes()[..]);
                r.extend_from_slice(&1u16.to_le_bytes());
                self.sig_out(h, l2cap::INFO_RSP, ident, &r);
            }
            l2cap::ECHO_REQ => self.sig_out(h, l2cap::ECHO_RSP, ident, d),
            _ => {}
        }
    }

    /// Whether the fake's channel to the host's `host_cid` is configured both ways (tests).
    pub fn chan_up(&self, host_cid: u16) -> bool {
        self.conns.iter().any(|c| c.chans.iter().any(|x| x.host == host_cid && x.conf == 3))
    }

    /// w25-t: the role of the fake's channel to the host's `host_cid` (tests).
    pub fn chan_role(&self, host_cid: u16) -> Option<Role> {
        self.conns.iter().find_map(|c| c.chans.iter().find(|x| x.host == host_cid).map(|x| x.role))
    }

    /// w25-t: channels that went (a disconnection, the link): the sink's stream ends with
    /// its media or signalling channel.
    fn chans_gone(&mut self, dev: usize, roles: &[Role]) {
        if dev == 0 {
            if roles.contains(&Role::AvdtpSig) {
                self.phone_av.sep = peer::Sep::Idle;
                self.phone_av.config.clear();
            }
            return;
        }
        if roles.contains(&Role::AvdtpMedia) {
            self.sink.media_gone();
            self.say(String::from("fake headset: media channel closed"));
        }
        if roles.contains(&Role::AvdtpSig) {
            self.sink.sep = peer::Sep::Idle;
            self.sink.config.clear();
        }
        if roles.contains(&Role::Avctp) {
            self.sink.vol_notify = None;
        }
    }

    pub fn links(&self) -> usize {
        self.conns.len()
    }

    /// w25-t: the keyboard's frames to the host (and its log lines).
    fn keyboard_flush(&mut self, delay: u64) {
        let out = core::mem::take(&mut self.keyboard.out);
        let log = core::mem::take(&mut self.keyboard.log);
        for l in log {
            self.say(l);
        }
        let Some(ci) = self.conn_dev(KEYBOARD) else { return };
        let h = self.conns[ci].handle;
        for (cid, p) in out {
            let f = l2cap::frame(cid, &p);
            for (pb, part) in l2cap::fragment(&f, 251) {
                self.at(delay, 0, hci::PKT_ACL, hci::acl(h, pb, part));
            }
        }
    }

    /// w25-t: the keyboard's "user" types the passkey the host shows.
    pub fn keyboard_passkey(&mut self, pk: u32) {
        self.keyboard.type_passkey(pk);
        self.keyboard_flush(5);
    }

    /// w25-t: the keyboard types `text` (tests).
    pub fn keyboard_type(&mut self, text: &[u8]) -> usize {
        let n = self.keyboard.type_text(text);
        self.keyboard_flush(5);
        n
    }
}

/// w25-t: the SDP records of fake device `dev` (0 the phone, 1 the headset).
pub fn records(dev: usize) -> Vec<Record> {
    let browse = || El::Seq(alloc::vec![El::Uuid16(0x1002)]);
    let classes = |u: &[u16]| El::Seq(u.iter().map(|&x| El::Uuid16(x)).collect());
    let profile = |u: u16, v: u16| El::Seq(alloc::vec![El::Seq(alloc::vec![El::Uuid16(u), El::U16(v)])]);
    match dev {
        1 => alloc::vec![
            // A2DP sink (headphones), AVDTP 1.3
            Record::new(0x0001_0000, alloc::vec![
                (0x0001, classes(&[0x110B])),
                (0x0004, sdp::protocols(peer::PSM_AVDTP, &[(0x0019, Some(El::U16(0x0103)))])),
                (0x0005, browse()),
                (0x0009, profile(0x110D, 0x0104)),
                (0x0100, El::text(b"Hydra Fake Headset audio")),
                (0x0311, El::U16(0x0001)),
            ]),
            // AVRCP target (category 2: monitor/amplifier, absolute volume), AVCTP 1.4
            Record::new(0x0001_0001, alloc::vec![
                (0x0001, classes(&[0x110C])),
                (0x0004, sdp::protocols(peer::PSM_AVCTP, &[(0x0017, Some(El::U16(0x0104)))])),
                (0x0005, browse()),
                (0x0009, profile(0x110E, 0x0106)),
                (0x0311, El::U16(0x0002)),
            ]),
            // AVRCP controller (the headset's buttons)
            Record::new(0x0001_0002, alloc::vec![
                (0x0001, classes(&[0x110E, 0x110F])),
                (0x0004, sdp::protocols(peer::PSM_AVCTP, &[(0x0017, Some(El::U16(0x0104)))])),
                (0x0005, browse()),
                (0x0009, profile(0x110E, 0x0106)),
                (0x0311, El::U16(0x0001)),
            ]),
        ],
        // w25-t: the phone's Object Push server (RFCOMM channel 12, OBEX)
        0 => alloc::vec![Record::new(0x0001_0000, alloc::vec![
            (0x0001, classes(&[0x1105])),
            (0x0004, El::Seq(alloc::vec![
                El::Seq(alloc::vec![El::Uuid16(0x0100)]),
                El::Seq(alloc::vec![El::Uuid16(0x0003), El::U8(rfpeer::OPP_CHANNEL)]),
                El::Seq(alloc::vec![El::Uuid16(0x0008)]),
            ])),
            (0x0005, browse()),
            (0x0009, profile(0x1105, 0x0102)),
            (0x0100, El::text(b"OBEX Object Push")),
            (0x0303, El::Seq(alloc::vec![El::U8(0xFF)])),
        ]),
            // w25-t: A2DP source (the phone's music), AVDTP 1.3
            Record::new(0x0001_0001, alloc::vec![
                (0x0001, classes(&[0x110A])),
                (0x0004, sdp::protocols(peer::PSM_AVDTP, &[(0x0019, Some(El::U16(0x0103)))])),
                (0x0005, browse()),
                (0x0009, profile(0x110D, 0x0103)),
                (0x0100, El::text(b"Hydra Fake Phone audio")),
                (0x0311, El::U16(0x0001)),
            ]),
            // AVRCP target (category 1: player), AVCTP 1.4
            Record::new(0x0001_0002, alloc::vec![
                (0x0001, classes(&[0x110C])),
                (0x0004, sdp::protocols(peer::PSM_AVCTP, &[(0x0017, Some(El::U16(0x0104)))])),
                (0x0005, browse()),
                (0x0009, profile(0x110E, 0x0106)),
                (0x0311, El::U16(0x0001)),
            ]),
        ],
        _ => Vec::new(),
    }
}

/// w25-t: the fake phone's RFCOMM session (tests).
impl Fake {
    pub fn phone_rf(&self) -> Option<&RfPeer> {
        self.conns.iter().find(|c| c.dev == 0).and_then(|c| c.rf.as_ref())
    }

    /// Starts the phone's push (tests): as the vendor command does.
    pub fn phone_push(&mut self, ch: u8, n: usize) {
        let mut p = alloc::vec![ch];
        p.extend_from_slice(&(n as u16).to_le_bytes());
        self.command(OP_PHONE_PUSH, &p);
    }
}

/// The fake SDP server's answer to request `req` (big-endian, as SDP is): no records.
pub fn sdp_answer(req: &[u8]) -> Option<Vec<u8>> {
    if req.len() < 5 {
        return None;
    }
    let (pdu, tid) = (req[0], [req[1], req[2]]);
    let (code, params): (u8, Vec<u8>) = match pdu {
        // ServiceSearchRequest -> no handles
        0x02 => (0x03, alloc::vec![0, 0, 0, 0, 0]),
        // ServiceAttributeRequest -> an empty attribute list
        0x04 => (0x05, alloc::vec![0, 2, 0x35, 0, 0]),
        // ServiceSearchAttributeRequest -> an empty list of lists
        0x06 => (0x07, alloc::vec![0, 2, 0x35, 0, 0]),
        // anything else: Invalid request syntax
        _ => (0x01, alloc::vec![0, 3]),
    };
    let mut v = alloc::vec![code, tid[0], tid[1]];
    v.extend_from_slice(&(params.len() as u16).to_be_bytes());
    v.extend_from_slice(&params);
    Some(v)
}
// w24-t end
