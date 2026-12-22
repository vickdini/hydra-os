// w25-t begin (the whole file)
//! LE links in the host stack (Bluetooth step 2): what Linux's `hci_conn` (LE part),
//! `l2cap_core` (fixed channels) and `smp.c` do for bluetoothd's GATT client, its HID over
//! GATT profile and `PAIR_DEVICE` on LE devices. Written for Hydra from the Core
//! specification (no Linux code). A child module of `host.rs`.
//!
//! - **Connections** as central (LE Create Connection, one at a time; cancelled when it does
//!   not come up): made by an ATT socket's connect, a `PAIR_DEVICE`, or an advertisement of a
//!   device bluetoothd added with `ADD_DEVICE` action 2 (auto-connect: a passive background
//!   scan runs while such a device is not connected). Peripherals' connection parameter
//!   update requests are accepted within the specification's limits.
//! - **ATT** (fixed channel 4): a socket connected to an LE address gets the link's ATT
//!   channel; without one, a socket listening on ATT gets a new child for every new link (as
//!   Linux, so bluetoothd attaches its GATT client to links that `PAIR_DEVICE` made).
//! - **SMP** as initiator: legacy pairing (just works, passkey entry) and LE Secure
//!   Connections (just works, numeric comparison, passkey entry; P-256 with the peer's point
//!   checked, the debug key and a reflected key refused), key size 7..16 (below 7 refused),
//!   key distribution (the responder's LTK, EDIV/Rand, IRK and identity address), 30 s
//!   timeout (the link is dropped). A peripheral's Security Request starts encryption with
//!   its stored key, or pairing. Encryption with a stored LTK; a key the peer does not have
//!   ends the link (as Linux).
//! - **Security levels** as BR/EDR's: unauthenticated keys medium, authenticated legacy
//!   high, authenticated Secure Connections FIPS (16-byte keys only). `BT_SECURITY` on a
//!   connected ATT socket raises the link's security; the socket is not writable meanwhile.
//! - **Keys**: `LOAD_LONG_TERM_KEYS`, `LOAD_IRKS` (debug keys refused); `NEW_LONG_TERM_KEY`,
//!   `NEW_IRK` (only to trusted control sockets, as every key event).

use super::*;
use crate::smp::{self as s, Method};
use crate::smpcrypto as sc;

/// SMP's transaction timeout.
pub const SMP_TIMEOUT_MS: u64 = 30_000;
/// LE Create Connection gives up after this.
const LE_CONNECT_MS: u64 = 10_000;
/// 25-T review 1 (m3): LE connects waiting at once that a program without CAP_NET_ADMIN may add.
const LE_UNTRUSTED_PENDING_MAX: usize = 4;
/// Stored LE keys (as the link key table).
pub const LTKS_MAX: usize = 256;

/// LE HCI commands and events.
pub const LE_CREATE_CONN: u16 = 0x200D;
pub const LE_CREATE_CONN_CANCEL: u16 = 0x200E;
pub const LE_CONN_UPDATE: u16 = 0x2013;
pub const LE_START_ENC: u16 = 0x2019;
pub const LE_LTK_NEG_REPLY: u16 = 0x201B;
pub const LE_EV_CONN_COMPLETE: u8 = 0x01;
pub const LE_EV_ADV_REPORT: u8 = 0x02;
pub const LE_EV_CONN_UPDATE: u8 = 0x03;
pub const LE_EV_LTK_REQUEST: u8 = 0x05;
pub const LE_EV_ENH_CONN_COMPLETE: u8 = 0x0A;
pub const EV_KEY_REFRESH: u8 = 0x30;

/// LE signalling codes.
const LS_CMD_REJECT: u8 = 0x01;
const LS_PARAM_UPDATE_REQ: u8 = 0x12;
const LS_PARAM_UPDATE_RSP: u8 = 0x13;

/// mgmt LTK types.
pub const LTK_UNAUTH: u8 = 0x00;
pub const LTK_AUTH: u8 = 0x01;
pub const LTK_P256_UNAUTH: u8 = 0x02;
pub const LTK_P256_AUTH: u8 = 0x03;
pub const LTK_P256_DEBUG: u8 = 0x04;

/// mgmt events of LE keys.
pub const EV_NEW_LONG_TERM_KEY: u16 = m::EV_NEW_LONG_TERM_KEY;
pub const EV_NEW_IRK: u16 = m::EV_NEW_IRK;

/// A stored LE long-term key (`struct mgmt_ltk_info`).
#[derive(Clone, Copy)]
pub struct Ltk {
    pub addr: Bdaddr,
    /// mgmt address type (1 public, 2 random).
    pub addr_ty: u8,
    pub ty: u8,
    /// Legacy: the key is used when this side is central (the responder distributed it).
    pub central: bool,
    pub size: u8,
    pub ediv: u16,
    pub rand: [u8; 8],
    pub val: [u8; 16],
}

impl Ltk {
    pub fn sc(&self) -> bool {
        matches!(self.ty, LTK_P256_UNAUTH | LTK_P256_AUTH)
    }
    pub fn authenticated(&self) -> bool {
        matches!(self.ty, LTK_AUTH | LTK_P256_AUTH)
    }
    /// The BR/EDR link key type with the same security level ([`link_level`]).
    pub fn level_ty(&self) -> u8 {
        match (self.sc(), self.authenticated()) {
            (true, true) => 0x08,
            (false, true) => 0x05,
            _ => 0x04,
        }
    }
    /// The `mgmt_ltk_info` form (36 bytes).
    pub fn info(&self) -> Vec<u8> {
        let mut v = Vec::with_capacity(36);
        v.extend_from_slice(&m::addr_info(&self.addr, self.addr_ty));
        v.push(self.ty);
        v.push(self.central as u8);
        v.push(self.size);
        v.extend_from_slice(&self.ediv.to_le_bytes());
        v.extend_from_slice(&self.rand);
        v.extend_from_slice(&self.val);
        v
    }
}

/// A stored identity resolving key.
#[derive(Clone, Copy)]
pub struct Irk {
    pub addr: Bdaddr,
    pub addr_ty: u8,
    pub val: [u8; 16],
}

/// Where a pairing is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SmpState {
    /// Pairing Request sent.
    Request,
    /// SC: our public key sent, the peer's awaited.
    PublicKey,
    /// The user's answer (numeric comparison) or passkey is awaited.
    User,
    /// Our confirm sent, the peer's awaited.
    Confirm,
    /// Our random sent, the peer's awaited.
    Random,
    /// SC: our DHKey check sent, the peer's awaited.
    Check,
    /// Encryption with the new key started.
    Encrypting,
    /// The responder's keys are awaited.
    Keys,
}

/// A pairing in progress (this side the initiator).
pub struct Smp {
    pub state: SmpState,
    pub preq: [u8; 7],
    pub pres: [u8; 7],
    pub sc: bool,
    pub method: Method,
    pub bond: bool,
    pub size: u8,
    /// The level the pairing must reach (3: authenticated).
    pub need: u8,
    pub deadline: u64,
    tk: [u8; 16],
    na: [u8; 16],
    nb: [u8; 16],
    peer_confirm: [u8; 16],
    have_peer_confirm: bool,
    kp: Option<sc::KeyPair>,
    pkb: [u8; 64],
    dhkey: [u8; 32],
    mac: [u8; 16],
    ltk: [u8; 16],
    pub passkey: Option<u32>,
    pub round: u8,
    /// Numeric comparison: the user accepted.
    user_ok: bool,
    /// Keys the responder still has to send.
    pub remote_dist: u8,
    rx_ltk: Option<[u8; 16]>,
    rx_ident: Option<(u16, [u8; 8])>,
    rx_irk: Option<[u8; 16]>,
    rx_id: Option<(u8, Bdaddr)>,
}

impl core::fmt::Debug for Smp {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "Smp {{ {:?}, sc {}, {:?}, size {} }}", self.state, self.sc, self.method, self.size)
    }
}

impl Drop for Smp {
    fn drop(&mut self) {
        for k in [&mut self.tk, &mut self.na, &mut self.nb, &mut self.mac, &mut self.ltk] {
            sc::wipe(k);
        }
        sc::wipe(&mut self.dhkey);
        if let Some(k) = self.rx_ltk.as_mut() {
            sc::wipe(k);
        }
        if let Some(k) = self.rx_irk.as_mut() {
            sc::wipe(k);
        }
    }
}

impl Smp {
    fn new(now: u64, need: u8) -> Smp {
        Smp { state: SmpState::Request, preq: [0; 7], pres: [0; 7], sc: false, method: Method::JustWorks, bond: false, size: 16, need, deadline: now + SMP_TIMEOUT_MS, tk: [0; 16], na: [0; 16], nb: [0; 16], peer_confirm: [0; 16], have_peer_confirm: false, kp: None, pkb: [0; 64], dhkey: [0; 32], mac: [0; 16], ltk: [0; 16], passkey: None, round: 0, user_ok: false, remote_dist: 0, rx_ltk: None, rx_ident: None, rx_irk: None, rx_id: None }
    }
}

fn arr<const N: usize>(d: &[u8], at: usize) -> [u8; N] {
    bytes::<N>(d, at)
}

/// The HCI address type of an mgmt one (0 public, 1 random).
fn hci_ty(mgmt_ty: u8) -> u8 {
    (mgmt_ty == m::ADDR_LE_RANDOM) as u8
}

impl Host {
    /// Whether link `h` is an LE link.
    pub(super) fn is_le(&self, h: u16) -> bool {
        self.conns.iter().any(|c| c.up && c.handle == h && c.le)
    }

    /// The mgmt address of a connection.
    pub(super) fn conn_ai(c: &Conn) -> [u8; 7] {
        m::addr_info(&c.addr, if c.le { c.addr_ty } else { m::ADDR_BREDR })
    }

    /// An LE link to `addr` (made if there is none): false when there is no room.
    pub(super) fn le_connect(&mut self, addr: Bdaddr, ty: u8, trusted: bool) -> bool {
        if let Some(c) = self.conn_by_addr_mut(&addr) {
            // (review 2: a trusted connect to a link that waits makes it a trusted one)
            c.le_trusted |= trusted;
            return true;
        }
        if self.conns.len() >= CONNS_MAX || self.settings & m::S_LE == 0 || !self.info.le() {
            return false;
        }
        // (25-T review 1, m3: a program without CAP_NET_ADMIN leaves CONNS_OUT_RESERVE link
        // slots to bluetoothd and has at most LE_UNTRUSTED_PENDING_MAX connects waiting)
        if !trusted {
            let pending = self.conns.iter().filter(|c| c.le && !c.up).count();
            if self.conns.len() >= CONNS_MAX - CONNS_OUT_RESERVE || pending >= LE_UNTRUSTED_PENDING_MAX {
                return false;
            }
        }
        let mut c = Conn::new(0xFFFF, addr, true, self.now);
        c.le = true;
        c.addr_ty = ty;
        c.le_trusted = trusted;
        self.conns.push(c);
        self.le_next_connect();
        true
    }

    /// Sends LE Create Connection for the first LE link waiting for one (the controller
    /// makes one at a time): trusted ones (bluetoothd, a pairing) before the others (review 2).
    pub(super) fn le_next_connect(&mut self) {
        if self.le_creating.is_some() {
            return;
        }
        let i = self.conns.iter().position(|c| c.le && !c.up && !c.le_asked && c.le_trusted).or_else(|| self.conns.iter().position(|c| c.le && !c.up && !c.le_asked));
        let Some(i) = i else { return };
        let c = &mut self.conns[i];
        c.le_asked = true;
        c.created = self.now;
        let (addr, ty) = (c.addr, c.addr_ty);
        self.le_creating = Some((addr, self.now + LE_CONNECT_MS));
        // (a background scan and a connection do not mix on many controllers)
        if self.le_bg_scanning {
            self.le_bg_scanning = false;
            self.cmd(hci::LE_SET_SCAN_ENABLE, &[0, 0], Why::None);
        }
        let mut p = Vec::with_capacity(25);
        p.extend_from_slice(&0x0060u16.to_le_bytes()); // scan interval 60 ms
        p.extend_from_slice(&0x0030u16.to_le_bytes()); // window 30 ms
        p.push(0); // no filter accept list
        p.push(hci_ty(ty));
        p.extend_from_slice(&addr);
        p.push(0); // own address public
        p.extend_from_slice(&0x0018u16.to_le_bytes()); // interval 30..50 ms
        p.extend_from_slice(&0x0028u16.to_le_bytes());
        p.extend_from_slice(&0u16.to_le_bytes()); // latency
        p.extend_from_slice(&0x002Au16.to_le_bytes()); // supervision 420 ms
        p.extend_from_slice(&0u16.to_le_bytes());
        p.extend_from_slice(&0u16.to_le_bytes());
        self.cmd(LE_CREATE_CONN, &p, Why::None);
    }

    /// An LE meta event.
    pub(super) fn le_meta(&mut self, p: &[u8]) {
        match p.first().copied() {
            Some(LE_EV_ADV_REPORT) => {
                self.le_auto_reports(&p[1..]);
                self.le_reports(&p[1..]);
            }
            Some(LE_EV_CONN_COMPLETE) => self.le_conn_complete(&p[1..], false),
            Some(LE_EV_ENH_CONN_COMPLETE) => self.le_conn_complete(&p[1..], true),
            Some(LE_EV_LTK_REQUEST) => {
                // (this side is never the peripheral: no key to give)
                let h = u16_at(p, 1);
                self.cmd(LE_LTK_NEG_REPLY, &h.to_le_bytes(), Why::None);
            }
            _ => {}
        }
    }

    fn le_conn_complete(&mut self, p: &[u8], _enhanced: bool) {
        let status = p.first().copied().unwrap_or(0xFF);
        let h = u16_at(p, 1);
        let peer_ty = p.get(4).copied().unwrap_or(0);
        let addr: Bdaddr = bytes(p, 5);
        let creating = self.le_creating.take();
        self.le_cancel_sent = false;
        if status != 0 {
            // (a cancelled or failed connect: the one asked for)
            if let Some((a, _)) = creating {
                self.conn_failed(a, status);
            }
            self.le_next_connect();
            self.le_bg_scan();
            return;
        }
        let ty = if peer_ty & 1 == 1 { m::ADDR_LE_RANDOM } else { m::ADDR_LE_PUBLIC };
        let now = self.now;
        let idx = match self.conns.iter().position(|c| c.addr == addr && !c.up) {
            Some(i) => i,
            None => {
                if self.conns.len() >= CONNS_MAX {
                    let mut q = Vec::from(&h.to_le_bytes()[..]);
                    q.push(hci::ERR_REJ_LIMITED_RESOURCES);
                    self.cmd(hci::DISCONNECT, &q, Why::None);
                    return;
                }
                let mut c = Conn::new(h, addr, false, now);
                c.le = true;
                self.conns.push(c);
                self.conns.len() - 1
            }
        };
        let c = &mut self.conns[idx];
        c.handle = h;
        c.up = true;
        c.le = true;
        c.addr_ty = ty;
        c.idle_since = Some(now);
        c.announced = true;
        let name = self.devices.iter().find(|d| d.addr == addr).and_then(|d| d.name.clone());
        let mut e = Vec::new();
        if let Some(n) = name {
            hci::eir_push(&mut e, 0x09, &n);
        }
        let mut q = Vec::from(&m::addr_info(&addr, ty)[..]);
        q.extend_from_slice(&0u32.to_le_bytes());
        q.extend_from_slice(&(e.len() as u16).to_le_bytes());
        q.extend_from_slice(&e);
        self.mgmt_event(m::EV_DEVICE_CONNECTED, 0, &q, None);
        self.say(alloc::format!("{}: LE connected (handle {:#x})", hci::addr_text(&addr), h));
        // ATT: the sockets that asked for this link, else a child of the ATT listener
        let waiting: Vec<u32> = self.socks.iter().filter_map(|(id, s)| match &s.kind {
            Kind::L2(l) if l.state == L2State::Link && l.dst == addr && l.fixed_cid == l2cap::CID_ATT => Some(*id),
            _ => None,
        }).collect();
        let client = !waiting.is_empty();
        // (25-T review 1, m2: one ATT socket per link, as l2_connect_fixed on a link that is up:
        // the first waiter gets the channel, the others EISCONN; review 2: a waiter with
        // CAP_NET_ADMIN (bluetoothd) first, then in order of the socket ids)
        let mut waiting = waiting;
        waiting.sort_by_key(|id| (!self.socks.get(id).is_some_and(|s| matches!(&s.kind, Kind::L2(l) if l.admin)), *id));
        for (n, id) in waiting.into_iter().enumerate() {
            if n > 0 {
                self.l2_fail(id, EISCONN);
                continue;
            }
            if let Some(l) = self.l2_mut(id) {
                l.state = L2State::Connected;
                l.handle = h;
                l.scid = l2cap::CID_ATT;
                l.dcid = l2cap::CID_ATT;
                l.dst_type = ty;
            }
            self.dirty.insert(id);
        }
        if !client {
            self.att_child(h, addr, ty);
        }
        // a pairing or a socket's security asked for before the link came up
        let pairing = self.conns.iter().find(|c| c.up && c.handle == h).is_some_and(|c| c.pairing.is_some_and(|x| x.sock.is_some()));
        if pairing {
            self.le_secure(h, 2);
        }
        self.le_next_connect();
        self.le_bg_scan();
    }

    /// A new link's ATT channel for the socket listening on ATT (if any).
    fn att_child(&mut self, h: u16, addr: Bdaddr, ty: u8) {
        let listener = self.socks.iter().find(|(_, s)| matches!(&s.kind, Kind::L2(l) if l.state == L2State::Listen && l.fixed_cid == l2cap::CID_ATT && l.src_type != m::ADDR_BREDR)).map(|(id, _)| *id);
        let Some(lid) = listener else { return };
        // (25-T review 1, m1: the child takes the listener's security level and MTU)
        let (src_type, full, sec, imtu, admin) = match self.l2_mut(lid) {
            Some(l) => (l.src_type, l.accept.len() >= l.backlog.max(1), l.sec, l.imtu, l.admin),
            None => return,
        };
        if full || self.socks.len() >= SOCKS_MAX {
            return;
        }
        let mut l = L2::new(5);
        l.state = L2State::Connected;
        l.fixed_cid = l2cap::CID_ATT;
        l.scid = l2cap::CID_ATT;
        l.dcid = l2cap::CID_ATT;
        l.handle = h;
        l.dst = addr;
        l.dst_type = ty;
        l.src_type = src_type;
        l.sec = sec;
        l.imtu = imtu;
        l.admin = admin;
        l.incoming = true;
        let child = self.new_sock(Kind::L2(l));
        if let Some(l) = self.l2_mut(lid) {
            l.accept.push_back(child);
        }
        self.dirty.insert(lid);
    }

    /// An ATT socket's connect to an LE address: it goes on in the background.
    pub fn l2_connect_fixed(&mut self, id: u32, dst: Bdaddr, dst_type: u8, cid: u16) -> Result<(), i32> {
        if self.state != AdState::Ready || !self.powered() {
            return Err(EHOSTUNREACH);
        }
        if cid != l2cap::CID_ATT || !matches!(dst_type, m::ADDR_LE_PUBLIC | m::ADDR_LE_RANDOM) {
            return Err(EOPNOTSUPP);
        }
        let now = self.now;
        let up = self.conns.iter().find(|c| c.addr == dst && c.up && c.le).map(|c| c.handle);
        // (the link's ATT channel moves to this socket, as Linux's client override, unless
        // another socket has it; checked before the socket changes: EISCONN leaves it as it was.
        // Review 2: a socket with CAP_NET_ADMIN (bluetoothd) takes the channel from one
        // without: that holder ends with ECONNRESET, so a program cannot keep bluetoothd off
        // a device by holding its ATT channel)
        let admin = self.l2_mut(id).is_some_and(|l| l.admin);
        let mut evict: Vec<u32> = Vec::new();
        if let Some(h) = up {
            let holders: Vec<(u32, bool)> = self.socks.iter().filter_map(|(sid, s)| match &s.kind {
                Kind::L2(o) if *sid != id && o.handle == h && o.fixed_cid == l2cap::CID_ATT && matches!(o.state, L2State::Connected | L2State::Secure) => Some((*sid, o.admin)),
                _ => None,
            }).collect();
            if !holders.is_empty() {
                if !admin || holders.iter().any(|&(_, a)| a) {
                    return Err(EISCONN);
                }
                evict = holders.into_iter().map(|(sid, _)| sid).collect();
            }
        }
        if matches!(self.l2_mut(id).map(|l| l.state), Some(L2State::Open | L2State::Bound)) {
            for sid in evict.drain(..) {
                self.say(alloc::format!("{}: ATT channel handed to a privileged socket", hci::addr_text(&dst)));
                self.l2_fail(sid, ECONNRESET);
            }
        }
        let l = self.l2_mut(id).ok_or(EINVAL)?;
        match l.state {
            L2State::Open | L2State::Bound => {}
            L2State::Link => return Err(EALREADY),
            _ => return Err(EINVAL),
        }
        l.dst = dst;
        l.dst_type = dst_type;
        l.fixed_cid = cid;
        l.psm = 0;
        l.state = L2State::Link;
        l.deadline = now + L2_CONNECT_MS;
        match up {
            Some(h) => {
                if let Some(l) = self.l2_mut(id) {
                    l.state = L2State::Connected;
                    l.handle = h;
                    l.scid = cid;
                    l.dcid = cid;
                }
                self.dirty.insert(id);
                Ok(())
            }
            None => {
                let trusted = self.l2_mut(id).is_some_and(|l| l.admin);
                if !self.le_connect(dst, dst_type, trusted) {
                    if let Some(l) = self.l2_mut(id) {
                        l.state = L2State::Open;
                    }
                    return Err(EAGAIN);
                }
                Err(EINPROGRESS)
            }
        }
    }

    /// `BT_SECURITY` on a connected ATT socket: the link's security is raised (the socket
    /// waits, not writable, until it is done).
    pub(super) fn att_raise(&mut self, id: u32) {
        let Some(l) = self.l2_mut(id) else { return };
        if l.fixed_cid != l2cap::CID_ATT || l.state != L2State::Connected {
            return;
        }
        let (h, sec) = (l.handle, l.sec);
        let level = self.conns.iter().find(|c| c.up && c.handle == h && c.le).map(|c| c.level());
        let Some(level) = level else { return };
        if level >= sec {
            return;
        }
        let now = self.now;
        if let Some(l) = self.l2_mut(id) {
            l.state = L2State::Secure;
            // (w25-t: past this the socket goes on at the level the link has; without it the
            // tick took an accepted ATT child for a late incoming channel and dropped it)
            l.deadline = now + SMP_TIMEOUT_MS + 5000;
        }
        self.dirty.insert(id);
        self.le_secure(h, sec);
    }

    /// A connected socket's link security: (level, encryption key size).
    pub fn l2_link_security(&self, id: u32) -> Option<(u8, u8)> {
        let l = match self.socks.get(&id).map(|s| &s.kind) {
            Some(Kind::L2(l)) if matches!(l.state, L2State::Connected | L2State::Secure) => l,
            _ => return None,
        };
        let c = self.conns.iter().find(|c| c.up && c.handle == l.handle)?;
        Some((c.level(), if c.encrypted { c.key_size.unwrap_or(0) } else { 0 }))
    }

    /// ATT sockets waiting for link `h`'s security go on (whatever the outcome: the peer
    /// answers ATT requests by the level the link has).
    pub(super) fn att_secure_done(&mut self, h: u16) {
        let ids: Vec<u32> = self.socks.iter().filter_map(|(id, s)| match &s.kind {
            Kind::L2(l) if l.state == L2State::Secure && l.handle == h && l.fixed_cid != 0 => Some(*id),
            _ => None,
        }).collect();
        for id in ids {
            if let Some(l) = self.l2_mut(id) {
                l.state = L2State::Connected;
            }
            self.dirty.insert(id);
        }
    }

    /// A frame on a fixed channel of LE link `h`.
    pub(super) fn le_fixed_in(&mut self, h: u16, cid: u16, payload: &[u8]) {
        match cid {
            l2cap::CID_ATT => {
                let id = self.socks.iter().find(|(_, s)| matches!(&s.kind, Kind::L2(l) if l.handle == h && l.fixed_cid == l2cap::CID_ATT && matches!(l.state, L2State::Connected | L2State::Secure))).map(|(id, _)| *id);
                if let Some(id) = id {
                    let n = payload.len().min(l2cap::DEFAULT_MTU as usize);
                    self.push_rx(id, payload[..n].to_vec());
                }
            }
            l2cap::CID_LE_SIGNALING => {
                if payload.len() >= 4 {
                    let (code, ident) = (payload[0], payload[1]);
                    let len = u16_at(payload, 2) as usize;
                    let d = payload[4..].get(..len).unwrap_or(&[]).to_vec();
                    self.le_signal(h, code, ident, &d);
                }
            }
            l2cap::CID_SMP => {
                let d = payload.to_vec();
                self.smp_in(h, &d);
            }
            _ => {}
        }
    }

    fn le_sig_send(&mut self, h: u16, code: u8, ident: u8, d: &[u8]) {
        let f = l2cap::frame(l2cap::CID_LE_SIGNALING, &l2cap::sig(code, ident, d));
        self.acl_send(h, &f);
    }

    fn le_signal(&mut self, h: u16, code: u8, ident: u8, d: &[u8]) {
        match code {
            LS_PARAM_UPDATE_REQ if d.len() >= 8 => {
                let (min, max, lat, to) = (u16_at(d, 0), u16_at(d, 2), u16_at(d, 4), u16_at(d, 6));
                // (Core Vol 3 Part A 4.20 and Vol 6 Part B 4.5.1/4.5.2 limits)
                let ok = (6..=3200).contains(&min) && min <= max && max <= 3200 && (10..=3200).contains(&to) && lat <= 499 && (to as u32) * 4 > (1 + lat as u32) * max as u32;
                self.le_sig_send(h, LS_PARAM_UPDATE_RSP, ident, &(if ok { 0u16 } else { 1u16 }).to_le_bytes());
                if ok {
                    let mut p = Vec::from(&h.to_le_bytes()[..]);
                    for v in [min, max, lat, to, 0, 0] {
                        p.extend_from_slice(&v.to_le_bytes());
                    }
                    self.cmd(LE_CONN_UPDATE, &p, Why::None);
                }
            }
            LS_CMD_REJECT | LS_PARAM_UPDATE_RSP => {}
            _ => self.le_sig_send(h, LS_CMD_REJECT, ident, &0u16.to_le_bytes()),
        }
    }

    // -----------------------------------------------------------------------------------
    // Security
    // -----------------------------------------------------------------------------------

    /// The stored key for an LE device.
    /// The stored key for `addr` that encrypts a link where we are central; in Secure
    /// Connections Only mode a Secure Connections key with 16 bytes only (25-T review 1, M2: a
    /// device with a legacy key pairs again, with Secure Connections, or not at all).
    fn ltk_of(&self, addr: &Bdaddr) -> Option<Ltk> {
        let sc_only = self.sc_only;
        self.ltks.iter().find(|k| &k.addr == addr && (k.sc() || k.central) && (!sc_only || (k.sc() && k.size == s::KEY_SIZE_MAX))).copied()
    }

    /// Makes LE link `h` reach level `need`: encryption with the stored key if it is good
    /// enough, else pairing.
    pub(super) fn le_secure(&mut self, h: u16, need: u8) {
        let Some(c) = self.conns.iter().find(|c| c.up && c.handle == h) else { return };
        if c.smp.is_some() || c.enc_pending {
            return; // (under way: the waiting channels go on when it ends)
        }
        let addr = c.addr;
        let ours = c.pairing.is_some_and(|x| x.sock.is_some());
        let key = self.ltk_of(&addr);
        let key_level = key.map(|k| link_level_sized(true, true, Some(k.level_ty()), Some(k.size)));
        if !ours && key_level.is_some_and(|l| l >= need.max(2)) {
            if c.encrypted && c.level() >= need {
                self.secure_done(h, false);
                return;
            }
            let k = key.unwrap();
            self.le_start_enc(h, k.rand, k.ediv, &k.val, k.size, k.level_ty());
            return;
        }
        self.smp_start(h, need);
    }

    fn le_start_enc(&mut self, h: u16, rand: [u8; 8], ediv: u16, ltk: &[u8; 16], size: u8, level_ty: u8) {
        let Some(c) = self.conn_mut(h) else { return };
        c.enc_pending = true;
        c.le_enc_key = Some((level_ty, size));
        c.idle_since = None;
        let mut p = Vec::with_capacity(28);
        p.extend_from_slice(&h.to_le_bytes());
        p.extend_from_slice(&rand);
        p.extend_from_slice(&ediv.to_le_bytes());
        p.extend_from_slice(&s::cut(ltk, size));
        self.cmd(LE_START_ENC, &p, Why::None);
        sc::wipe(&mut p);
    }

    /// Encryption Change (or Key Refresh Complete) on LE link `h`.
    pub(super) fn le_encrypt_change(&mut self, h: u16, status: u8, on: bool) {
        let Some(c) = self.conn_mut(h) else { return };
        c.enc_pending = false;
        let key = c.le_enc_key.take();
        if status != 0 || !on {
            c.encrypted = false;
            c.authenticated = false;
            c.key_size = None;
            let addr = c.addr;
            let ai = Self::conn_ai(c);
            let pr = c.pairing.take();
            c.smp = None;
            self.say(alloc::format!("{}: LE encryption failed (status {:#04x}): disconnecting", hci::addr_text(&addr), status));
            match pr.and_then(|p| p.sock) {
                Some(sock) => self.mgmt_complete(sock, m::OP_PAIR_DEVICE, 0, m::AUTH_FAILED, &ai),
                None => {
                    let mut q = Vec::from(&ai[..]);
                    q.push(m::AUTH_FAILED);
                    self.mgmt_event(m::EV_AUTH_FAILED, 0, &q, None);
                }
            }
            // (as Linux: a key the peer does not have, or a refused encryption, ends the link)
            let mut q = Vec::from(&h.to_le_bytes()[..]);
            q.push(hci::ERR_AUTH_FAILURE);
            self.cmd(hci::DISCONNECT, &q, Why::None);
            self.secure_done(h, true);
            return;
        }
        c.encrypted = true;
        c.authenticated = true;
        if let Some((ty, size)) = key {
            c.key_ty = Some(ty);
            c.key_size = Some(size);
        }
        let keys = c.smp.as_ref().is_some_and(|x| x.state == SmpState::Encrypting);
        if keys {
            let smp = c.smp.as_mut().unwrap();
            smp.state = SmpState::Keys;
            if smp.remote_dist == 0 {
                self.smp_done(h);
            }
            return;
        }
        self.secure_done(h, false);
    }

    /// Pairing starts on LE link `h` (this side the initiator).
    fn smp_start(&mut self, h: u16, need: u8) {
        // (25-T review 1, m4: no pairing without random numbers)
        if !s::rng_ok() {
            self.smp_fail(h, s::F_UNSPECIFIED, false);
            return;
        }
        let bondable = self.settings & m::S_BONDABLE != 0;
        let sc_on = self.settings & m::S_SECURE_CONN != 0;
        let now = self.now;
        let local_io = self.io_cap;
        let Some(c) = self.conn_mut(h) else { return };
        let ours = c.pairing.is_some_and(|x| x.sock.is_some());
        let io = c.pairing.filter(|x| x.sock.is_some()).map_or(local_io, |x| x.io).min(4);
        let mut smp = Smp::new(now, need);
        let bond = bondable || ours;
        let mut auth = if bond { s::AUTH_BOND } else { 0 };
        // (as Linux: MITM whenever this side has the IO for it, or the level needs it)
        if io != s::IO_NO_IO || need >= 3 {
            auth |= s::AUTH_MITM;
        }
        if sc_on {
            auth |= s::AUTH_SC;
        }
        let dist = if bond { s::DIST_ENC | s::DIST_ID } else { 0 };
        smp.preq = [s::PAIR_REQ, io, 0, auth, s::KEY_SIZE_MAX, 0, dist];
        smp.bond = bond;
        c.smp = Some(alloc::boxed::Box::new(smp));
        c.idle_since = None;
        if c.pairing.is_none() {
            c.pairing = Some(Pairing { sock: None, io, local_auth: auth, remote: None });
        }
        let pdu = c.smp.as_ref().unwrap().preq;
        let addr = c.addr;
        self.say(alloc::format!("{}: LE pairing (IO capability {}, auth {:#04x})", hci::addr_text(&addr), io, auth));
        self.smp_send(h, &pdu);
    }

    fn smp_send(&mut self, h: u16, pdu: &[u8]) {
        let f = l2cap::frame(l2cap::CID_SMP, pdu);
        self.acl_send(h, &f);
    }

    /// The pairing of link `h` failed (`reason`; `tell`: send Pairing Failed).
    fn smp_fail(&mut self, h: u16, reason: u8, tell: bool) {
        if tell {
            self.smp_send(h, &[s::FAILED, reason]);
        }
        let now = self.now;
        let Some(c) = self.conn_mut(h) else { return };
        c.smp = None;
        let ai = Self::conn_ai(c);
        let addr = c.addr;
        let pr = c.pairing.take();
        c.idle_since = Some(now);
        self.say(alloc::format!("{}: LE pairing failed (reason {:#04x})", hci::addr_text(&addr), reason));
        let st = if reason == s::F_NOT_SUPPORTED { m::NOT_SUPPORTED } else { m::AUTH_FAILED };
        match pr.and_then(|p| p.sock) {
            Some(sock) => self.mgmt_complete(sock, m::OP_PAIR_DEVICE, 0, st, &ai),
            None => {
                let mut q = Vec::from(&ai[..]);
                q.push(st);
                self.mgmt_event(m::EV_AUTH_FAILED, 0, &q, None);
            }
        }
        self.secure_done(h, true);
    }

    /// SMP's timers: a pairing that does not end in 30 s drops its link (as the
    /// specification asks); an LE connect that does not come up is cancelled.
    pub(super) fn le_tick(&mut self) {
        let now = self.now;
        let late: Vec<u16> = self.conns.iter().filter(|c| c.up && c.smp.as_ref().is_some_and(|x| now >= x.deadline)).map(|c| c.handle).collect();
        for h in late {
            self.smp_fail(h, s::F_UNSPECIFIED, false);
            let mut q = Vec::from(&h.to_le_bytes()[..]);
            q.push(hci::ERR_REMOTE_USER_TERM);
            self.cmd(hci::DISCONNECT, &q, Why::None);
        }
        if let Some((_, until)) = self.le_creating {
            if now >= until && !self.le_cancel_sent {
                self.le_cancel_sent = true;
                self.cmd(LE_CREATE_CONN_CANCEL, &[], Why::None);
            }
        }
    }

    /// A Command Status refused LE Create Connection.
    pub(super) fn le_create_refused(&mut self, status: u8) {
        if let Some((a, _)) = self.le_creating.take() {
            self.le_cancel_sent = false;
            self.conn_failed(a, status);
        }
        self.le_next_connect();
    }

    fn smp_in(&mut self, h: u16, d: &[u8]) {
        let Some(&code) = d.first() else { return };
        let Some(c) = self.conns.iter().find(|c| c.up && c.handle == h) else { return };
        let state = c.smp.as_ref().map(|x| x.state);
        match (code, state) {
            (s::SEC_REQ, None) => {
                let auth = d.get(1).copied().unwrap_or(0);
                let bondable = self.settings & m::S_BONDABLE != 0;
                if auth & s::AUTH_BOND != 0 && !bondable && self.ltk_of(&c.addr).is_none() {
                    self.smp_send(h, &[s::FAILED, s::F_NOT_SUPPORTED]);
                    return;
                }
                let need = if auth & s::AUTH_MITM != 0 { 3 } else { 2 };
                self.le_secure(h, need);
            }
            (s::SEC_REQ, Some(_)) => {}
            (s::FAILED, Some(_)) => {
                let r = d.get(1).copied().unwrap_or(s::F_UNSPECIFIED);
                self.smp_fail(h, r, false);
            }
            (s::PAIR_RSP, Some(SmpState::Request)) if d.len() >= 7 => self.smp_pair_rsp(h, d),
            (s::PUBLIC_KEY, Some(SmpState::PublicKey)) if d.len() >= 65 => self.smp_public_key(h, d),
            (s::CONFIRM, Some(SmpState::Confirm | SmpState::User | SmpState::PublicKey)) if d.len() >= 17 => self.smp_confirm(h, d),
            (s::RANDOM, Some(SmpState::Random)) if d.len() >= 17 => self.smp_random(h, d),
            (s::DHKEY_CHECK, Some(SmpState::Check)) if d.len() >= 17 => self.smp_check(h, d),
            (s::ENC_INFO | s::CENTRAL_IDENT | s::ID_INFO | s::ID_ADDR_INFO | s::SIGN_INFO, Some(SmpState::Keys)) => self.smp_key(h, d),
            (s::KEYPRESS, _) => {}
            (_, Some(_)) => self.smp_fail(h, s::F_UNSPECIFIED, true),
            (_, None) => self.smp_send(h, &[s::FAILED, s::F_CMD_NOT_SUPPORTED]),
        }
    }

    fn smp_mut(&mut self, h: u16) -> Option<&mut Smp> {
        self.conns.iter_mut().find(|c| c.up && c.handle == h).and_then(|c| c.smp.as_deref_mut())
    }

    fn smp_pair_rsp(&mut self, h: u16, d: &[u8]) {
        let sc_only = self.sc_only;
        let Some(c) = self.conns.iter().find(|c| c.up && c.handle == h) else { return };
        let (addr, ai) = (c.addr, Self::conn_ai(c));
        let Some(smp) = c.smp.as_ref() else { return };
        let pres: [u8; 7] = arr(d, 0);
        let preq = smp.preq;
        let size = pres[4];
        if !(s::KEY_SIZE_MIN..=s::KEY_SIZE_MAX).contains(&size) {
            self.smp_fail(h, s::F_ENC_KEY_SIZE, true);
            return;
        }
        let sc_both = preq[3] & s::AUTH_SC != 0 && pres[3] & s::AUTH_SC != 0;
        if sc_only && !sc_both {
            self.smp_fail(h, s::F_AUTH_REQ, true);
            return;
        }
        // (25-T review 1, m5: Secure Connections on both sides: a 128-bit key only)
        if sc_both && size != s::KEY_SIZE_MAX {
            self.smp_fail(h, s::F_ENC_KEY_SIZE, true);
            return;
        }
        let mitm = (preq[3] | pres[3]) & s::AUTH_MITM != 0;
        let method = s::method(preq[1], pres[1], sc_both, mitm, true);
        let need = smp.need;
        if need >= 3 && !s::authenticated(method) {
            self.smp_fail(h, s::F_AUTH_REQ, true);
            return;
        }
        let bond = preq[3] & pres[3] & s::AUTH_BOND != 0;
        let mut dist = pres[6] & preq[6];
        if sc_both {
            dist &= !s::DIST_ENC; // (the LTK comes from f5)
        }
        let smp = self.smp_mut(h).unwrap();
        smp.pres = pres;
        smp.size = size.min(s::KEY_SIZE_MAX);
        smp.sc = sc_both;
        smp.method = method;
        smp.bond = bond;
        smp.remote_dist = dist & (s::DIST_ENC | s::DIST_ID | s::DIST_SIGN);
        self.say(alloc::format!("{}: LE pairing: {}, {:?}, key size {}", hci::addr_text(&addr), if sc_both { "Secure Connections" } else { "legacy" }, method, size));
        if sc_both {
            let Some(kp) = s::key_pair() else {
                self.smp_fail(h, s::F_UNSPECIFIED, true);
                return;
            };
            let pdu = s::public_pdu(&kp);
            let smp = self.smp_mut(h).unwrap();
            smp.kp = Some(kp);
            smp.state = SmpState::PublicKey;
            self.smp_send(h, &pdu);
            return;
        }
        // legacy: the TK
        match method {
            Method::JustWorks => {
                self.smp_send_legacy_confirm(h);
            }
            Method::PasskeyShow => {
                let Some(pk) = s::passkey() else {
                    self.smp_fail(h, s::F_UNSPECIFIED, true);
                    return;
                };
                self.smp_show_passkey(h, &ai, pk);
                let smp = self.smp_mut(h).unwrap();
                smp.tk = s::tk_of(pk);
                self.smp_send_legacy_confirm(h);
            }
            Method::PasskeyType => {
                self.smp_mut(h).unwrap().state = SmpState::User;
                self.mgmt_event(m::EV_USER_PASSKEY_REQUEST, 0, &ai, None);
            }
            Method::Numeric => self.smp_fail(h, s::F_UNSPECIFIED, true),
        }
    }

    fn smp_show_passkey(&mut self, h: u16, ai: &[u8; 7], pk: u32) {
        if let Some(smp) = self.smp_mut(h) {
            smp.passkey = Some(pk);
        }
        self.le_passkey = Some((bytes(ai, 0), pk));
        let mut q = Vec::from(&ai[..]);
        q.extend_from_slice(&pk.to_le_bytes());
        q.push(0);
        self.mgmt_event(m::EV_PASSKEY_NOTIFY, 0, &q, None);
    }

    /// The addresses of link `h` as c1 and f5/f6 take them: (initiator, responder) with
    /// their HCI types.
    fn smp_addrs(&self, h: u16) -> Option<((u8, Bdaddr), (u8, Bdaddr))> {
        let c = self.conns.iter().find(|c| c.up && c.handle == h)?;
        Some(((0, self.info.addr), (hci_ty(c.addr_ty), c.addr)))
    }

    fn smp_send_legacy_confirm(&mut self, h: u16) {
        let Some(((iat, ia), (rat, ra))) = self.smp_addrs(h) else { return };
        let Some(na) = s::rand16() else {
            self.smp_fail(h, s::F_UNSPECIFIED, true);
            return;
        };
        let Some(smp) = self.smp_mut(h) else { return };
        smp.na = na;
        let conf = sc::c1(&smp.tk, &smp.na, &smp.preq, &smp.pres, iat, &ia, rat, &ra);
        smp.state = SmpState::Confirm;
        let mut pdu = Vec::from(&[s::CONFIRM][..]);
        pdu.extend_from_slice(&conf);
        self.smp_send(h, &pdu);
    }

    fn smp_public_key(&mut self, h: u16, d: &[u8]) {
        let (Some(na), Some(pk)) = (s::rand16(), s::passkey()) else {
            self.smp_fail(h, s::F_UNSPECIFIED, true);
            return;
        };
        let Some(smp) = self.smp_mut(h) else { return };
        let (x, y): ([u8; 32], [u8; 32]) = (arr(d, 1), arr(d, 33));
        let Some(kp) = smp.kp.as_ref() else { return };
        let Some(dh) = s::dhkey(kp, &x, &y) else {
            self.smp_fail(h, s::F_INVALID_PARAMS, true);
            return;
        };
        smp.dhkey = dh;
        smp.pkb[..32].copy_from_slice(&x);
        smp.pkb[32..].copy_from_slice(&y);
        smp.na = na;
        let method = smp.method;
        match method {
            Method::JustWorks | Method::Numeric => {
                // (the responder's confirm comes first)
                smp.state = SmpState::Confirm;
                if smp.have_peer_confirm {
                    self.smp_sc_send_random(h);
                }
            }
            Method::PasskeyShow => {
                let ai = self.conns.iter().find(|c| c.up && c.handle == h).map(Self::conn_ai).unwrap_or([0; 7]);
                self.smp_show_passkey(h, &ai, pk);
                self.smp_sc_passkey_confirm(h);
            }
            Method::PasskeyType => {
                smp.state = SmpState::User;
                let ai = self.conns.iter().find(|c| c.up && c.handle == h).map(Self::conn_ai).unwrap_or([0; 7]);
                self.mgmt_event(m::EV_USER_PASSKEY_REQUEST, 0, &ai, None);
            }
        }
    }

    /// SC passkey entry: round `smp.round`'s confirm Cai.
    fn smp_sc_passkey_confirm(&mut self, h: u16) {
        let Some(na) = s::rand16() else {
            self.smp_fail(h, s::F_UNSPECIFIED, true);
            return;
        };
        let Some(smp) = self.smp_mut(h) else { return };
        let Some(pk) = smp.passkey else { return };
        let Some(kp) = smp.kp.as_ref() else { return };
        smp.na = na;
        let pkax = sc::be(&kp.x);
        let pkbx: [u8; 32] = arr(&smp.pkb, 0);
        let cai = s::confirm_sc(&pkax, &pkbx, &smp.na, s::passkey_bit(pk, smp.round));
        smp.state = SmpState::Confirm;
        smp.have_peer_confirm = false;
        let mut pdu = Vec::from(&[s::CONFIRM][..]);
        pdu.extend_from_slice(&cai);
        self.smp_send(h, &pdu);
    }

    fn smp_sc_send_random(&mut self, h: u16) {
        let Some(smp) = self.smp_mut(h) else { return };
        smp.state = SmpState::Random;
        let mut pdu = Vec::from(&[s::RANDOM][..]);
        pdu.extend_from_slice(&smp.na);
        self.smp_send(h, &pdu);
    }

    fn smp_confirm(&mut self, h: u16, d: &[u8]) {
        let Some(smp) = self.smp_mut(h) else { return };
        smp.peer_confirm = arr(d, 1);
        smp.have_peer_confirm = true;
        let (sc_on, method, state) = (smp.sc, smp.method, smp.state);
        if state != SmpState::Confirm {
            return; // (kept: used when our side is ready)
        }
        if !sc_on {
            // legacy: our random next
            smp.state = SmpState::Random;
            let mut pdu = Vec::from(&[s::RANDOM][..]);
            pdu.extend_from_slice(&smp.na);
            self.smp_send(h, &pdu);
            return;
        }
        let _ = method;
        self.smp_sc_send_random(h);
    }

    fn smp_random(&mut self, h: u16, d: &[u8]) {
        let Some(((iat, ia), (rat, ra))) = self.smp_addrs(h) else { return };
        let ai = self.conns.iter().find(|c| c.up && c.handle == h).map(Self::conn_ai).unwrap_or([0; 7]);
        let Some(smp) = self.smp_mut(h) else { return };
        let nb: [u8; 16] = arr(d, 1);
        smp.nb = nb;
        if !smp.sc {
            let want = sc::c1(&smp.tk, &nb, &smp.preq, &smp.pres, iat, &ia, rat, &ra);
            if !sc::ct_eq(&want, &smp.peer_confirm) {
                self.smp_fail(h, s::F_CONFIRM, true);
                return;
            }
            let mut stk = sc::s1(&smp.tk, &nb, &smp.na);
            let size = smp.size;
            let ty = if s::authenticated(smp.method) { 0x05 } else { 0x04 };
            smp.state = SmpState::Encrypting;
            self.le_start_enc(h, [0; 8], 0, &stk, size, ty);
            sc::wipe(&mut stk);
            return;
        }
        let Some(kp) = smp.kp.as_ref() else { return };
        let pkax = sc::be(&kp.x);
        let pkbx: [u8; 32] = arr(&smp.pkb, 0);
        match smp.method {
            Method::JustWorks | Method::Numeric => {
                let want = s::confirm_sc(&pkbx, &pkax, &nb, 0);
                if !sc::ct_eq(&want, &smp.peer_confirm) {
                    self.smp_fail(h, s::F_CONFIRM, true);
                    return;
                }
                if smp.method == Method::Numeric {
                    let v = s::numeric_sc(&pkax, &pkbx, &smp.na, &nb);
                    smp.state = SmpState::User;
                    let mut q = Vec::from(&ai[..]);
                    q.push(0);
                    q.extend_from_slice(&v.to_le_bytes());
                    self.mgmt_event(m::EV_USER_CONFIRM_REQUEST, 0, &q, None);
                    return;
                }
                self.smp_sc_check(h);
            }
            Method::PasskeyShow | Method::PasskeyType => {
                let pk = smp.passkey.unwrap_or(0);
                let want = s::confirm_sc(&pkbx, &pkax, &nb, s::passkey_bit(pk, smp.round));
                if !sc::ct_eq(&want, &smp.peer_confirm) {
                    self.smp_fail(h, s::F_CONFIRM, true);
                    return;
                }
                smp.round += 1;
                if smp.round < 20 {
                    self.smp_sc_passkey_confirm(h);
                    return;
                }
                self.smp_sc_check(h);
            }
        }
    }

    /// SC: MacKey and LTK, then our DHKey check Ea.
    fn smp_sc_check(&mut self, h: u16) {
        let Some(((iat, ia), (rat, ra))) = self.smp_addrs(h) else { return };
        let (a, b) = (s::addr7(iat == 1, &ia), s::addr7(rat == 1, &ra));
        let Some(smp) = self.smp_mut(h) else { return };
        let (mac, ltk) = s::keys_sc(&smp.dhkey, &smp.na, &smp.nb, &a, &b);
        smp.mac = mac;
        smp.ltk = ltk;
        let r = match smp.method {
            Method::PasskeyShow | Method::PasskeyType => s::passkey_r(smp.passkey.unwrap_or(0)),
            _ => [0; 16],
        };
        let ea = s::check_sc(&smp.mac, &smp.na, &smp.nb, &r, &s::iocap(&smp.preq), &a, &b);
        smp.state = SmpState::Check;
        let mut pdu = Vec::from(&[s::DHKEY_CHECK][..]);
        pdu.extend_from_slice(&ea);
        self.smp_send(h, &pdu);
    }

    fn smp_check(&mut self, h: u16, d: &[u8]) {
        let Some(((iat, ia), (rat, ra))) = self.smp_addrs(h) else { return };
        let (a, b) = (s::addr7(iat == 1, &ia), s::addr7(rat == 1, &ra));
        let Some(smp) = self.smp_mut(h) else { return };
        let r = match smp.method {
            Method::PasskeyShow | Method::PasskeyType => s::passkey_r(smp.passkey.unwrap_or(0)),
            _ => [0; 16],
        };
        let want = s::check_sc(&smp.mac, &smp.nb, &smp.na, &r, &s::iocap(&smp.pres), &b, &a);
        let eb: [u8; 16] = arr(d, 1);
        if !sc::ct_eq(&want, &eb) {
            self.smp_fail(h, s::F_DHKEY_CHECK, true);
            return;
        }
        let ltk = smp.ltk;
        let size = smp.size;
        let ty = if s::authenticated(smp.method) { 0x08 } else { 0x07 };
        smp.state = SmpState::Encrypting;
        self.le_start_enc(h, [0; 8], 0, &ltk, size, ty);
    }

    fn smp_key(&mut self, h: u16, d: &[u8]) {
        let Some(smp) = self.smp_mut(h) else { return };
        match d[0] {
            s::ENC_INFO if d.len() >= 17 && smp.remote_dist & s::DIST_ENC != 0 => smp.rx_ltk = Some(arr(d, 1)),
            s::CENTRAL_IDENT if d.len() >= 11 && smp.remote_dist & s::DIST_ENC != 0 && smp.rx_ltk.is_some() => {
                smp.rx_ident = Some((u16_at(d, 1), arr(d, 3)));
                smp.remote_dist &= !s::DIST_ENC;
            }
            s::ID_INFO if d.len() >= 17 && smp.remote_dist & s::DIST_ENC == 0 && smp.remote_dist & s::DIST_ID != 0 => smp.rx_irk = Some(arr(d, 1)),
            s::ID_ADDR_INFO if d.len() >= 8 && smp.remote_dist & s::DIST_ID != 0 && smp.rx_irk.is_some() => {
                let (t, a): (u8, Bdaddr) = (d[1], arr(d, 2));
                // (25-T review 1, M1: a device may not claim another device's identity)
                let irk = smp.rx_irk;
                if !self.identity_ok(h, t, &a, irk.as_ref()) {
                    let addr = self.conn_mut(h).map(|c| c.addr).unwrap_or([0; 6]);
                    self.say(alloc::format!("{}: LE pairing: identity address refused", hci::addr_text(&addr)));
                    self.smp_fail(h, s::F_INVALID_PARAMS, true);
                    return;
                }
                let Some(smp) = self.smp_mut(h) else { return };
                smp.rx_id = Some((t, a));
                smp.remote_dist &= !s::DIST_ID;
            }
            s::SIGN_INFO if d.len() >= 17 && smp.remote_dist & (s::DIST_ENC | s::DIST_ID) == 0 && smp.remote_dist & s::DIST_SIGN != 0 => {
                smp.remote_dist &= !s::DIST_SIGN;
            }
            _ => {
                self.smp_fail(h, s::F_UNSPECIFIED, true);
                return;
            }
        }
        if self.smp_mut(h).is_some_and(|x| x.remote_dist == 0) {
            self.smp_done(h);
        }
    }

    /// An identity address (type `t`, address `a`) link `h`'s peer gave in key distribution
    /// (25-T review 1, M1): public, or static random (top bits 11, not all zeros or all ones
    /// below them); not the identity of another bonded device (unless this link is that device:
    /// its own address or an address its stored IRK resolves); not an address another link is
    /// connected to. Review 2: the IRK `irk` it gave may not be another bonded device's IRK; a
    /// bonded identity that comes back under an address its stored IRK does not resolve (it
    /// re-paired elsewhere and has a new IRK and RPA) is let in only when the user started
    /// this pairing (`PAIR_DEVICE`) or the pairing is authenticated (passkey or numeric
    /// comparison); otherwise it is refused, and the user removes the bond first.
    pub(super) fn identity_ok(&self, h: u16, t: u8, a: &Bdaddr, irk: Option<&[u8; 16]>) -> bool {
        let ty = match t {
            0 => m::ADDR_LE_PUBLIC,
            1 => m::ADDR_LE_RANDOM,
            _ => return false,
        };
        if *a == [0; 6] || *a == [0xFF; 6] {
            return false;
        }
        if ty == m::ADDR_LE_RANDOM {
            let mut low = *a;
            low[5] &= 0x3F;
            if a[5] & 0xC0 != 0xC0 || low == [0; 6] || low == [0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0x3F] {
                return false;
            }
        }
        let Some(c) = self.conns.iter().find(|c| c.up && c.handle == h) else { return false };
        let this = c.addr == *a || (c.addr_ty == m::ADDR_LE_RANDOM && self.resolve(&c.addr).is_some_and(|(x, _)| x == *a));
        if let Some(v) = irk {
            if self.irks.iter().any(|k| k.addr != *a && sc::ct_eq(&k.val, v)) {
                return false;
            }
        }
        let bonded = self.ltks.iter().any(|k| k.addr == *a) || self.irks.iter().any(|k| k.addr == *a);
        if bonded && !this {
            let user = c.pairing.as_ref().is_some_and(|p| p.sock.is_some());
            let auth = c.smp.as_ref().is_some_and(|x| s::authenticated(x.method));
            if !(user || auth) {
                return false;
            }
        }
        !self.conns.iter().any(|o| o.handle != h && o.addr == *a)
    }

    /// The pairing of link `h` ended well: keys stored and told to bluetoothd.
    fn smp_done(&mut self, h: u16) {
        let Some(i) = self.conns.iter().position(|c| c.up && c.handle == h) else { return };
        let Some(smp) = self.conns[i].smp.take() else { return };
        let pr = self.conns[i].pairing.take();
        let (addr, ty) = (self.conns[i].addr, self.conns[i].addr_ty);
        let auth = s::authenticated(smp.method);
        // the identity the responder gave (the link is known by it from now on, as Linux)
        let (id_addr, id_ty) = match smp.rx_id {
            Some((t, a)) if a != [0; 6] => (a, if t == 1 { m::ADDR_LE_RANDOM } else { m::ADDR_LE_PUBLIC }),
            _ => (addr, ty),
        };
        let key = if smp.sc {
            Some(Ltk { addr: id_addr, addr_ty: id_ty, ty: if auth { LTK_P256_AUTH } else { LTK_P256_UNAUTH }, central: false, size: smp.size, ediv: 0, rand: [0; 8], val: s::cut(&smp.ltk, smp.size) })
        } else {
            match (smp.rx_ltk, smp.rx_ident) {
                (Some(v), Some((ediv, rand))) => Some(Ltk { addr: id_addr, addr_ty: id_ty, ty: if auth { LTK_AUTH } else { LTK_UNAUTH }, central: true, size: smp.size, ediv, rand, val: s::cut(&v, smp.size) }),
                _ => None,
            }
        };
        let store = smp.bond;
        if let Some(k) = key {
            if store {
                self.ltks.retain(|x| !(x.addr == k.addr && x.central == k.central));
                if self.ltks.len() >= LTKS_MAX {
                    self.ltks.remove(0);
                }
                self.ltks.push(k);
            }
            let mut q = alloc::vec![store as u8];
            q.extend_from_slice(&k.info());
            self.mgmt_event(EV_NEW_LONG_TERM_KEY, 0, &q, None);
            sc::wipe(&mut q);
        }
        if let Some(irk) = smp.rx_irk {
            let rpa = if ty == m::ADDR_LE_RANDOM && addr[5] & 0xC0 == 0x40 { addr } else { [0; 6] };
            if store {
                self.irks.retain(|x| x.addr != id_addr);
                if self.irks.len() >= LTKS_MAX {
                    self.irks.remove(0);
                }
                self.irks.push(Irk { addr: id_addr, addr_ty: id_ty, val: irk });
            }
            let mut q = alloc::vec![store as u8];
            q.extend_from_slice(&rpa);
            q.extend_from_slice(&m::addr_info(&id_addr, id_ty));
            q.extend_from_slice(&irk);
            self.mgmt_event(EV_NEW_IRK, 0, &q, None);
            sc::wipe(&mut q);
            // (M1: never two links by one address)
            if (id_addr, id_ty) != (addr, ty) && !self.conns.iter().any(|o| o.handle != h && o.addr == id_addr) {
                let c = &mut self.conns[i];
                c.addr = id_addr;
                c.addr_ty = id_ty;
            }
        }
        self.conns[i].idle_since = Some(self.now);
        self.say(alloc::format!("{}: LE pairing done ({}, key size {}{})", hci::addr_text(&addr), if auth { "authenticated" } else { "unauthenticated" }, smp.size, if store { ", bonded" } else { "" }));
        if let Some(sock) = pr.and_then(|p| p.sock) {
            self.mgmt_complete(sock, m::OP_PAIR_DEVICE, 0, m::SUCCESS, &m::addr_info(&addr, ty));
        }
        drop(smp);
        self.secure_done(h, false);
    }

    /// `PAIR_DEVICE` with an LE address.
    pub(super) fn le_pair(&mut self, sock: u32, addr: Bdaddr, ty: u8, io: u8) {
        let ai = m::addr_info(&addr, ty);
        if self.settings & m::S_LE == 0 || !self.info.le() {
            self.mgmt_complete(sock, m::OP_PAIR_DEVICE, 0, m::NOT_SUPPORTED, &ai);
            return;
        }
        if self.ltks.iter().any(|k| k.addr == addr) {
            self.mgmt_complete(sock, m::OP_PAIR_DEVICE, 0, m::ALREADY_PAIRED, &ai);
            return;
        }
        if self.conns.iter().any(|c| c.addr == addr && (c.smp.is_some() || c.pairing.is_some_and(|x| x.sock.is_some()))) {
            self.mgmt_complete(sock, m::OP_PAIR_DEVICE, 0, m::BUSY, &ai);
            return;
        }
        let pr = Pairing { sock: Some(sock), io: io.min(4), local_auth: 0, remote: None };
        match self.conns.iter().position(|c| c.addr == addr) {
            Some(i) => {
                self.conns[i].pairing = Some(pr);
                if self.conns[i].up {
                    let h = self.conns[i].handle;
                    self.smp_start(h, 2);
                }
            }
            None => {
                if !self.le_connect(addr, ty, true) {
                    self.mgmt_complete(sock, m::OP_PAIR_DEVICE, 0, m::NO_RESOURCES, &ai);
                    return;
                }
                if let Some(c) = self.conn_by_addr_mut(&addr) {
                    c.pairing = Some(pr);
                }
            }
        }
    }

    /// The user's answer for an LE pairing (numeric comparison, passkey).
    pub(super) fn le_user_answer(&mut self, sock: u32, op: u16, addr: Bdaddr, p: &[u8]) {
        let ai = self.conns.iter().find(|c| c.addr == addr).map(Self::conn_ai).unwrap_or(m::addr_info(&addr, m::ADDR_LE_PUBLIC));
        let h = self.conns.iter().find(|c| c.up && c.addr == addr && c.smp.as_ref().is_some_and(|x| x.state == SmpState::User)).map(|c| c.handle);
        let Some(h) = h else {
            self.mgmt_complete(sock, op, 0, m::NOT_CONNECTED, &ai);
            return;
        };
        self.mgmt_complete(sock, op, 0, m::SUCCESS, &ai);
        match op {
            m::OP_USER_CONFIRM_REPLY => {
                let Some(smp) = self.smp_mut(h) else { return };
                if smp.method != Method::Numeric {
                    return;
                }
                smp.user_ok = true;
                self.smp_sc_check(h);
            }
            m::OP_USER_PASSKEY_REPLY => {
                let pk = u32_at(p, 7);
                if pk > 999_999 {
                    self.smp_fail(h, s::F_PASSKEY, true);
                    return;
                }
                let Some(smp) = self.smp_mut(h) else { return };
                smp.passkey = Some(pk);
                if smp.sc {
                    self.smp_sc_passkey_confirm(h);
                } else {
                    smp.tk = s::tk_of(pk);
                    self.smp_send_legacy_confirm(h);
                }
            }
            m::OP_USER_CONFIRM_NEG_REPLY => self.smp_fail(h, s::F_CONFIRM, true),
            _ => self.smp_fail(h, s::F_PASSKEY, true),
        }
    }

    /// `LOAD_LONG_TERM_KEYS`.
    pub(super) fn load_ltks(&mut self, sock: u32, p: &[u8]) {
        let count = u16_at(p, 0) as usize;
        if p.len() < 2 + 36 * count {
            self.mgmt_reply_status(sock, m::OP_LOAD_LONG_TERM_KEYS, 0, m::INVALID_PARAMS);
            return;
        }
        self.ltks.clear();
        for i in 0..count.min(LTKS_MAX) {
            let k = &p[2 + 36 * i..2 + 36 * (i + 1)];
            let (ty, size) = (k[7], k[9]);
            // (debug keys are not used; sizes outside 7..16 are not keys)
            if !matches!(k[6], m::ADDR_LE_PUBLIC | m::ADDR_LE_RANDOM) || ty > LTK_P256_AUTH || !(s::KEY_SIZE_MIN..=s::KEY_SIZE_MAX).contains(&size) {
                continue;
            }
            self.ltks.push(Ltk { addr: bytes(k, 0), addr_ty: k[6], ty, central: k[8] != 0, size, ediv: u16_at(k, 10), rand: bytes(k, 12), val: bytes(k, 20) });
        }
        let n = self.ltks.len();
        self.say(alloc::format!("{} LE key(s) loaded", n));
        self.mgmt_complete(sock, m::OP_LOAD_LONG_TERM_KEYS, 0, m::SUCCESS, &[]);
    }

    /// `LOAD_IRKS`.
    pub(super) fn load_irks(&mut self, sock: u32, p: &[u8]) {
        let count = u16_at(p, 0) as usize;
        if p.len() < 2 + 23 * count {
            self.mgmt_reply_status(sock, m::OP_LOAD_IRKS, 0, m::INVALID_PARAMS);
            return;
        }
        self.irks.clear();
        for i in 0..count.min(LTKS_MAX) {
            let k = &p[2 + 23 * i..2 + 23 * (i + 1)];
            if matches!(k[6], m::ADDR_LE_PUBLIC | m::ADDR_LE_RANDOM) {
                self.irks.push(Irk { addr: bytes(k, 0), addr_ty: k[6], val: bytes(k, 7) });
            }
        }
        self.mgmt_complete(sock, m::OP_LOAD_IRKS, 0, m::SUCCESS, &[]);
    }

    /// The identity of a resolvable private address, by the stored IRKs.
    pub fn resolve(&self, rpa: &Bdaddr) -> Option<(Bdaddr, u8)> {
        self.irks.iter().find(|k| sc::rpa_matches(&k.val, rpa)).map(|k| (k.addr, k.addr_ty))
    }

    // -----------------------------------------------------------------------------------
    // Auto-connect (ADD_DEVICE action 2)
    // -----------------------------------------------------------------------------------

    /// The background scan runs while some auto-connect device is not connected (and no
    /// discovery or connect is under way).
    pub(super) fn le_bg_scan(&mut self) {
        let want = self.powered() && self.disc.is_none() && self.le_creating.is_none() && self.le_auto.iter().any(|(a, _)| !self.conns.iter().any(|c| &c.addr == a));
        if want && !self.le_bg_scanning {
            self.le_bg_scanning = true;
            // passive, 60 ms interval, 30 ms window, public address, accept all
            let mut p = alloc::vec![0u8];
            p.extend_from_slice(&0x0060u16.to_le_bytes());
            p.extend_from_slice(&0x0030u16.to_le_bytes());
            p.push(0);
            p.push(0);
            self.cmd(hci::LE_SET_SCAN_PARAMS, &p, Why::None);
            self.cmd(hci::LE_SET_SCAN_ENABLE, &[1, 1], Why::None);
        } else if !want && self.le_bg_scanning {
            self.le_bg_scanning = false;
            if self.disc.is_none() {
                self.cmd(hci::LE_SET_SCAN_ENABLE, &[0, 0], Why::None);
            }
        }
    }

    /// Advertising reports: a connectable advertisement of an auto-connect device connects.
    fn le_auto_reports(&mut self, p: &[u8]) {
        if self.le_auto.is_empty() {
            return;
        }
        let n = p.first().copied().unwrap_or(0) as usize;
        let mut at = 1;
        let mut hits = Vec::new();
        for _ in 0..n.min(25) {
            if at + 9 > p.len() {
                break;
            }
            let ev = p[at];
            let aty = p[at + 1];
            let addr: Bdaddr = bytes(p, at + 2);
            let len = p[at + 8] as usize;
            at += 10 + len;
            if ev > 0x01 {
                continue; // (only ADV_IND and ADV_DIRECT_IND are connectable)
            }
            let ty = if aty & 1 == 1 { m::ADDR_LE_RANDOM } else { m::ADDR_LE_PUBLIC };
            // (a resolvable private address: the device it belongs to, connected at the
            // address it advertises with)
            let id = if ty == m::ADDR_LE_RANDOM && addr[5] & 0xC0 == 0x40 { self.resolve(&addr).unwrap_or((addr, ty)) } else { (addr, ty) };
            if self.le_auto.contains(&id) && !self.conns.iter().any(|c| c.addr == addr || c.addr == id.0) && !hits.contains(&(addr, ty)) {
                hits.push((addr, ty));
            }
        }
        for (a, t) in hits {
            if self.conns.len() < CONNS_OPEN_MAX {
                self.say(alloc::format!("{}: auto-connect", hci::addr_text(&a)));
                self.le_connect(a, t, true);
            }
        }
    }
}
// w25-t end
