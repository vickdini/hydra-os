// w24-t begin (the whole file)
//! # The Bluetooth host stack (Bluetooth step 1, docs/bluetooth-plan.md)
//!
//! What Linux's `net/bluetooth` does for BlueZ, written for Hydra from the Bluetooth Core
//! specification and BlueZ's documented management protocol (`doc/mgmt-api.txt`); no Linux
//! code is used:
//!
//! - **The HCI core**: one command in flight at a time (the controller's command credits),
//!   the init sequence (reset, local version/features/address/buffers/commands, event masks,
//!   Secure Simple Pairing, extended inquiry, LE host), ACL flow control (Number Of Completed
//!   Packets), connection handles.
//! - **The management protocol** (`HCI_CHANNEL_CONTROL`, [`crate::mgmt`]): what bluetoothd
//!   5.85 uses to find the adapter, power it, set its name, class and scan modes, discover
//!   (interleaved LE scan then BR/EDR inquiry, then remote names), pair BR/EDR devices with
//!   Secure Simple Pairing (just works, numeric comparison, passkey) or legacy PIN codes,
//!   store link keys (it loads them back with `LOAD_LINK_KEYS`), unpair and disconnect.
//! - **L2CAP** ([`crate::l2cap`]): BR/EDR connection-oriented channels in basic mode for the
//!   L2CAP sockets: outgoing (bluetoothd's SDP browse after pairing) and incoming (a phone's
//!   SDP query to bluetoothd's listening socket), configuration (MTU), data, disconnection;
//!   echo and information requests. LE connections, SMP and LE pairing are not in step 1.
//! - **The sockets' far ends** ([`Sock`]): HCI raw (filtered copies of events, privileged
//!   commands), monitor (btmon's view of every packet), control (management), L2CAP.
//!
//! The controller is behind [`Host::rx`] (packets from it) and [`Host::take_tx`] (packets to
//! it): the USB transport in `main.rs` or the fake controller of `fake.rs`. Time is given in
//! milliseconds ([`Host::tick`]). Everything here is plain logic (host-tested in
//! `tests/host-w24-t`).

use alloc::collections::{BTreeMap, BTreeSet, VecDeque};
use alloc::string::String;
use alloc::vec::Vec;
use core::fmt::Write as _;

use crate::hci::{self, Bdaddr};
use crate::l2cap;
use crate::mgmt as m;

// w25-t: RFCOMM sockets (a child module: it uses the host's private parts)
#[path = "rfhost.rs"]
mod rfhost;
pub use rfhost::{Rc, RcState, RfSession};
// w25-t: LE links, ATT sockets, SMP
#[path = "lehost.rs"]
mod lehost;
#[allow(unused_imports)]
pub use lehost::{Irk, Ltk, Smp, SmpState};
#[allow(unused_imports)]
pub use lehost::{LE_CREATE_CONN, LE_START_ENC};
/// w25-t: LE HCI numbers (the fake controller answers them).
pub mod lehost_ev {
    #[allow(unused_imports)]
    pub use super::lehost::{EV_KEY_REFRESH as KEY_REFRESH, LE_CONN_UPDATE as CONN_UPDATE, LE_CREATE_CONN_CANCEL as CREATE_CONN_CANCEL, LE_EV_CONN_COMPLETE as CONN_COMPLETE, LE_EV_CONN_UPDATE as CONN_UPDATE_COMPLETE, LE_LTK_NEG_REPLY as LTK_NEG_REPLY, LTK_AUTH, LTK_P256_AUTH, LTK_P256_DEBUG, LTK_P256_UNAUTH, LTK_UNAUTH};
}

const EPERM: i32 = 1;
const EIO: i32 = 5;
const EAGAIN: i32 = 11;
const EBUSY: i32 = 16;
const ENODEV: i32 = 19;
const EINVAL: i32 = 22;
const EMSGSIZE: i32 = 90;
const EOPNOTSUPP: i32 = 95;
const EADDRINUSE: i32 = 98;
const EISCONN: i32 = 106;
const ENOTCONN: i32 = 107;
const ETIMEDOUT: i32 = 110;
const ECONNREFUSED: i32 = 111;
const EHOSTDOWN: i32 = 112;
const EHOSTUNREACH: i32 = 113;
const EALREADY: i32 = 114;
const EINPROGRESS: i32 = 115;
const ECONNRESET: i32 = 104;

/// Linux's `HCI_CHANNEL_*`.
pub const CH_RAW: u16 = 0;
pub const CH_USER: u16 = 1;
pub const CH_MONITOR: u16 = 2;
pub const CH_CONTROL: u16 = 3;
/// No adapter (`HCI_DEV_NONE`).
pub const DEV_NONE: u16 = 0xFFFF;

/// Readiness bits (as the protocol's `BT_POLL_*`).
pub const POLL_IN: u32 = 1;
pub const POLL_OUT: u32 = 4;
pub const POLL_ERR: u32 = 8;
pub const POLL_HUP: u32 = 16;

/// Packets kept per socket (the oldest go first on a monitor socket; others refuse more).
const RX_MAX: usize = 512;
/// A command unanswered this long is given up (ms).
const CMD_TIMEOUT: u64 = 3000;
/// The LE part and the BR/EDR part of a discovery (ms; inquiry length 4 = 5.12 s).
const LE_SCAN_MS: u64 = 5120;
const INQUIRY_LEN: u8 = 4;
/// An ACL link without L2CAP channels or pairing is closed after this (ms).
const IDLE_MS: u64 = 5000;
/// An outgoing L2CAP channel that is not up by then fails (ms).
const L2_CONNECT_MS: u64 = 20000;
/// The most devices remembered from a discovery.
const DEVICES_MAX: usize = 128;
/// 24-T review 1 (m2, m3): the most link keys, sockets and ACL links kept.
pub const KEYS_MAX: usize = 256;
pub const SOCKS_MAX: usize = 512;
pub const CONNS_MAX: usize = 16;
/// A link that is not up this long after it was asked for is forgotten (ms; a page takes
/// at most about 5 s, the controller's connection accept timeout about 20 s).
const CONN_STALE_MS: u64 = 30000;
/// 24-T review 2: link slots kept for our own connects, and the count of links above which
/// only devices with a stored key may connect to us.
pub const CONNS_OUT_RESERVE: usize = 2;
pub const CONNS_OPEN_MAX: usize = 12;
/// 24-T review 2 (KNOB): the smallest encryption key accepted (bytes; Linux's
/// `min_enc_key_size`), and the size high and FIPS security need.
pub const ENC_KEY_MIN: u8 = 7;
pub const ENC_KEY_FULL: u8 = 16;
/// The most ACL packets queued for the controller.
const ACLQ_MAX: usize = 256;
const EACCES: i32 = 13;
const ENOBUFS: i32 = 105;
/// Link key types (Core spec Vol 4 Part E 7.7.24): debug keys are never kept.
pub const KEY_DEBUG: u8 = 0x03;

/// 24-T review 1 (M3): the security level a link gives (`BT_SECURITY_*`: 1 low, 2 medium,
/// 3 high, 4 FIPS): authenticated and encrypted, by the type of its key (authenticated
/// P-192 high, authenticated P-256 FIPS, anything else medium).
pub fn link_level(authenticated: bool, encrypted: bool, key_ty: Option<u8>) -> u8 {
    if !(authenticated && encrypted) {
        return 1;
    }
    match key_ty {
        Some(0x05) => 3,
        Some(0x08) => 4,
        _ => 2,
    }
}

/// 24-T review 2 (KNOB): [`link_level`] with the encryption key's size: unknown or below
/// [`ENC_KEY_MIN`] bytes is level 1, below [`ENC_KEY_FULL`] at most level 2.
pub fn link_level_sized(authenticated: bool, encrypted: bool, key_ty: Option<u8>, key_size: Option<u8>) -> u8 {
    let base = link_level(authenticated, encrypted, key_ty);
    match key_size {
        _ if base <= 1 => 1,
        Some(s) if s >= ENC_KEY_FULL => base,
        Some(s) if s >= ENC_KEY_MIN => base.min(2),
        _ => 1,
    }
}

/// Whether a key of type `ty` was made with MITM protection.
pub fn key_authenticated(ty: u8) -> bool {
    matches!(ty, 0x05 | 0x08)
}

/// Monitor channel opcodes (btmon).
const MON_NEW_INDEX: u16 = 0;
const MON_DEL_INDEX: u16 = 1;
const MON_COMMAND: u16 = 2;
const MON_EVENT: u16 = 3;
const MON_ACL_TX: u16 = 4;
const MON_ACL_RX: u16 = 5;
const MON_OPEN_INDEX: u16 = 8;
const MON_INDEX_INFO: u16 = 10;
const MON_NOTE: u16 = 12;

/// Commands an unprivileged raw socket may send (they only read).
const RAW_SAFE: &[u16] = &[hci::READ_LOCAL_VERSION, hci::READ_LOCAL_FEATURES, hci::READ_LOCAL_EXT_FEATURES, hci::READ_LOCAL_COMMANDS, hci::READ_BD_ADDR, hci::READ_BUFFER_SIZE, hci::READ_LOCAL_NAME, hci::READ_CLASS_OF_DEV, hci::READ_RSSI];

/// 24-T review 1 (M1): what a raw socket without CAP_NET_RAW may see, as Linux's
/// `hci_sec_filter`: event packets only, and of those only the events in this mask (bit `e`
/// of word `e / 32`, the event code taken modulo 64 as Linux does): inquiry, connection,
/// name, features, command complete/status and the like.
pub const SEC_EVENT_MASK: [u32; 2] = [0x1000_d9fe, 0x0000_b00c];
/// Events never given to such a socket whatever the mask says: PIN code, link key request
/// and notification, IO capability / user confirm / passkey requests and notification, and
/// vendor events.
pub const SEC_DENIED_EVENTS: &[u8] = &[0x16, 0x17, 0x18, 0x31, 0x32, 0x33, 0x34, 0x3B, 0xFF];

/// Whether H4 packet `p` may reach an unprivileged raw socket at all.
pub fn sec_pass(p: &[u8]) -> bool {
    if p.first() != Some(&hci::PKT_EVENT) || p.len() < 2 {
        return false;
    }
    let e = p[1];
    !SEC_DENIED_EVENTS.contains(&e) && SEC_EVENT_MASK[(e >> 5) as usize & 1] & (1 << (e & 31)) != 0
}

/// An HCI raw socket's filter (`struct hci_ufilter`).
#[derive(Clone, Copy, Default, Debug, PartialEq, Eq)]
pub struct Filter {
    pub type_mask: u32,
    pub event_mask: [u32; 2],
    pub opcode: u16,
}

impl Filter {
    pub fn from_bytes(b: &[u8]) -> Option<Filter> {
        if b.len() < 14 {
            return None;
        }
        let u = |i: usize| u32::from_le_bytes([b[i], b[i + 1], b[i + 2], b[i + 3]]);
        Some(Filter { type_mask: u(0), event_mask: [u(4), u(8)], opcode: u16::from_le_bytes([b[12], b[13]]) })
    }

    /// The filter clamped to what an unprivileged socket may see (Linux's `hci_sock_setsockopt`
    /// for a socket without CAP_NET_RAW).
    pub fn clamped(&self) -> Filter {
        Filter {
            type_mask: self.type_mask & (1 << hci::PKT_EVENT),
            event_mask: [self.event_mask[0] & SEC_EVENT_MASK[0], self.event_mask[1] & SEC_EVENT_MASK[1]],
            opcode: self.opcode,
        }
    }

    pub fn to_bytes(&self) -> [u8; 16] {
        let mut b = [0u8; 16];
        b[0..4].copy_from_slice(&self.type_mask.to_le_bytes());
        b[4..8].copy_from_slice(&self.event_mask[0].to_le_bytes());
        b[8..12].copy_from_slice(&self.event_mask[1].to_le_bytes());
        b[12..14].copy_from_slice(&self.opcode.to_le_bytes());
        b
    }

    /// Whether H4 packet `p` (type byte first) passes.
    pub fn pass(&self, p: &[u8]) -> bool {
        let Some(&t) = p.first() else { return false };
        if self.type_mask & (1 << (t & 31)) == 0 {
            return false;
        }
        if t != hci::PKT_EVENT || p.len() < 3 {
            return true;
        }
        let e = p[1];
        if self.event_mask[(e >> 5) as usize & 1] & (1 << (e & 31)) == 0 {
            return false;
        }
        if self.opcode != 0 {
            let op = match e {
                hci::EV_CMD_COMPLETE if p.len() >= 6 => u16::from_le_bytes([p[4], p[5]]),
                hci::EV_CMD_STATUS if p.len() >= 7 => u16::from_le_bytes([p[5], p[6]]),
                hci::EV_CMD_COMPLETE | hci::EV_CMD_STATUS => 0,
                _ => return true,
            };
            return op == self.opcode;
        }
        true
    }
}

/// L2CAP socket states.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum L2State {
    Open,
    Bound,
    Listen,
    /// Waiting for the ACL link.
    Link,
    /// Connection Request sent.
    Connecting,
    /// 24-T review 1 (M3): waiting for the link's authentication and encryption (an
    /// incoming channel was answered "pending"; an outgoing one has sent nothing yet).
    Secure,
    /// Configuration both ways.
    Config,
    Connected,
    Closed,
}

/// An L2CAP socket's far end.
#[derive(Clone, Debug)]
pub struct L2 {
    pub ty: u8,
    pub state: L2State,
    pub psm: u16,
    /// A fixed channel bound to (ATT).
    pub fixed_cid: u16,
    pub src_type: u8,
    pub dst: Bdaddr,
    pub dst_type: u8,
    pub scid: u16,
    pub dcid: u16,
    pub handle: u16,
    pub imtu: u16,
    pub omtu: u16,
    pub sec: u8,
    pub mode: u8,
    /// Configuration: bit 0 our request was accepted, bit 1 we accepted the peer's.
    pub conf: u8,
    pub ident: u8,
    pub accept: VecDeque<u32>,
    pub backlog: usize,
    pub deadline: u64,
    /// The peer asked for this channel (its Connection Request waits for the security).
    pub incoming: bool,
    /// w25-t: an RFCOMM session's channel (internal: no socket of a program).
    pub rf: bool,
    /// 25-T review 1 (m3): opened with CAP_NET_ADMIN (bluetoothd): its LE connects may use
    /// the link slots kept for trusted callers.
    pub admin: bool,
}

impl L2 {
    fn new(ty: u8) -> L2 {
        L2 { ty, state: L2State::Open, psm: 0, fixed_cid: 0, src_type: 0, dst: [0; 6], dst_type: 0, scid: 0, dcid: 0, handle: 0, imtu: l2cap::DEFAULT_MTU, omtu: l2cap::DEFAULT_MTU, sec: 1, mode: 0, conf: 0, ident: 0, accept: VecDeque::new(), backlog: 0, deadline: 0, incoming: false, rf: false, admin: false }
    }
}

/// What a socket is.
#[derive(Clone, Debug)]
pub enum Kind {
    Raw { dev: u16, filter: Filter, privileged: bool },
    Monitor,
    Control { trusted: bool },
    L2(L2),
    /// w25-t: an RFCOMM socket.
    Rc(Rc),
}

/// A socket's far end.
#[derive(Debug)]
pub struct Sock {
    pub kind: Kind,
    rx: VecDeque<Vec<u8>>,
    /// The pending error (`SO_ERROR`), cleared when read.
    pub err: i32,
    pub hup: bool,
}

/// A queued HCI command and what its answer is for.
#[derive(Clone, Debug)]
struct Cmd {
    opcode: u16,
    params: Vec<u8>,
    why: Why,
}

/// What a management reply carries, made when it is sent.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Data {
    Settings,
    Class,
    Name,
    Addr([u8; 7]),
    Empty,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Why {
    None,
    /// The init sequence's last command of stage 1 (stage 2 depends on the features).
    InitStage2,
    InitDone,
    /// A raw socket's command (its answer goes to the raw sockets).
    Raw,
    /// A management reply once this command is answered.
    Reply { sock: u32, op: u16, data: Data },
    /// The pairing of a connection: a reply to the user's answer.
    UserReply { sock: u32, op: u16, addr: [u8; 7] },
}

/// A remote device seen in a discovery.
#[derive(Clone, Debug, Default)]
pub struct Remote {
    pub addr: Bdaddr,
    pub ty: u8,
    pub class: [u8; 3],
    pub name: Option<Vec<u8>>,
    pub rssi: i8,
    pub pscan: u8,
    pub clock: u16,
    /// bluetoothd answered `CONFIRM_NAME` with "known".
    pub name_known: bool,
    pub name_tried: bool,
}

/// A pairing in progress.
#[derive(Clone, Copy, Debug)]
pub struct Pairing {
    /// The `PAIR_DEVICE` to answer (`None`: the peer started it).
    pub sock: Option<u32>,
    pub io: u8,
    pub local_auth: u8,
    pub remote: Option<(u8, u8)>,
}

/// An ACL connection.
#[derive(Debug)]
pub struct Conn {
    pub handle: u16,
    pub addr: Bdaddr,
    pub up: bool,
    pub outgoing: bool,
    pub pairing: Option<Pairing>,
    pub encrypted: bool,
    pub authenticated: bool,
    pub announced: bool,
    rx: l2cap::Rx,
    pub ident: u8,
    pub idle_since: Option<u64>,
    /// `DISCONNECT` commands waiting for its end: (socket, index).
    pub disc_reply: Vec<u32>,
    pub created: u64,
    /// The type of the link key this link authenticated with (24-T review 1, M3).
    pub key_ty: Option<u8>,
    /// A channel needs MITM protection: authentication asks for it, and a stored key
    /// without it is not used.
    pub want_mitm: bool,
    /// An Authentication Requested is out.
    pub auth_pending: bool,
    /// A Set Connection Encryption is out.
    pub enc_pending: bool,
    /// An authentication with MITM protection was asked for on this link.
    pub mitm_tried: bool,
    /// 24-T review 2 (KNOB): the encryption key's size, once read after encryption.
    pub key_size: Option<u8>,
    /// A Read Encryption Key Size is out.
    pub ks_pending: bool,
    /// A link key for this link only (the key table was full of bonded keys).
    pub link_key: Option<LinkKey>,
    /// w25-t: an LE link, its peer's mgmt address type (1 public, 2 random).
    pub le: bool,
    pub addr_ty: u8,
    /// w25-t: LE Create Connection was sent for it.
    pub le_asked: bool,
    /// LE: a trusted caller asked for this link (served first by `le_next_connect`).
    pub le_trusted: bool,
    /// w25-t: an LE pairing in progress.
    pub smp: Option<alloc::boxed::Box<Smp>>,
    /// w25-t: the key LE Start Encryption uses: (level type, size).
    pub le_enc_key: Option<(u8, u8)>,
}

impl Conn {
    fn new(handle: u16, addr: Bdaddr, outgoing: bool, now: u64) -> Conn {
        Conn { handle, addr, up: false, outgoing, pairing: None, encrypted: false, authenticated: false, announced: false, rx: l2cap::Rx::default(), ident: 1, idle_since: None, disc_reply: Vec::new(), created: now, key_ty: None, want_mitm: false, auth_pending: false, enc_pending: false, mitm_tried: false, key_size: None, ks_pending: false, link_key: None, le: false, addr_ty: m::ADDR_BREDR, le_asked: false, le_trusted: false, smp: None, le_enc_key: None }
    }

    /// The security level this link gives now.
    pub fn level(&self) -> u8 {
        link_level_sized(self.authenticated, self.encrypted, self.key_ty, self.key_size)
    }

    /// Authentication and encryption are done and the key size known.
    pub fn settled(&self) -> bool {
        self.authenticated && self.encrypted && !self.auth_pending && !self.ks_pending && self.key_size.is_some()
    }
}

/// A stored BR/EDR link key.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LinkKey {
    pub addr: Bdaddr,
    pub ty: u8,
    pub val: [u8; 16],
    pub pin_len: u8,
    /// 24-T review 2: a bond (loaded from bluetoothd or stored with bonding): never evicted.
    pub bonded: bool,
}

/// A discovery.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Phase {
    Le,
    Inquiry,
    Names,
}

#[derive(Clone, Copy, Debug)]
pub struct Discovery {
    pub ty: u8,
    pub phase: Phase,
    pub until: u64,
}

/// The controller as the init sequence found it.
#[derive(Clone, Debug, Default)]
pub struct Info {
    pub addr: Bdaddr,
    pub hci_ver: u8,
    pub hci_rev: u16,
    pub lmp_ver: u8,
    pub manufacturer: u16,
    pub lmp_subver: u16,
    pub features: [u8; 8],
    pub commands: Vec<u8>,
    pub le_features: [u8; 8],
    pub acl_mtu: u16,
    pub acl_pkts: u16,
    pub sco_mtu: u8,
    pub sco_pkts: u16,
    pub le_mtu: u16,
    pub le_pkts: u8,
}

impl Info {
    pub fn ssp(&self) -> bool {
        self.features[6] & 0x08 != 0
    }
    pub fn le(&self) -> bool {
        self.features[4] & 0x40 != 0
    }
}

/// The adapter's state.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AdState {
    /// No controller.
    None,
    /// The init sequence runs.
    Init,
    /// Ready (index 0 announced); host power as the settings say.
    Ready,
    /// The init sequence failed.
    Failed,
}

/// Counters for `bt status`.
#[derive(Clone, Copy, Debug, Default)]
pub struct Counters {
    pub cmds: u64,
    pub events: u64,
    pub acl_tx: u64,
    pub acl_rx: u64,
    pub cmd_timeouts: u64,
    pub mgmt: u64,
}

/// The host stack.
pub struct Host {
    pub now: u64,
    pub state: AdState,
    pub info: Info,
    /// The transport's name (`usb 0bda:c820`, `fake`).
    pub bus: String,
    pub settings: u32,
    pub name: Vec<u8>,
    pub short_name: Vec<u8>,
    pub class: [u8; 3],
    pub uuids: Vec<([u8; 16], u8)>,
    pub io_cap: u8,
    pub keys: Vec<LinkKey>,
    pub devices: Vec<Remote>,
    pub conns: Vec<Conn>,
    pub disc: Option<Discovery>,
    /// Discoverable until (0: no timeout).
    pub disc_timeout: u64,
    /// Soft rfkill block.
    pub blocked: bool,
    socks: BTreeMap<u32, Sock>,
    next_sock: u32,
    dirty: BTreeSet<u32>,
    cmdq: VecDeque<Cmd>,
    pending: Option<(Cmd, u64)>,
    credits: u8,
    aclq: VecDeque<Vec<u8>>,
    acl_credits: u16,
    next_cid: u16,
    /// Lines for the service log (drained by `main.rs`).
    pub log: Vec<String>,
    pub n: Counters,
    /// `SET_POWERED` replies waiting for the end of the init sequence.
    power_wait: Vec<u32>,
    pub rfkill_changed: bool,
    /// w25-t: RFCOMM sessions.
    pub rf_sessions: Vec<RfSession>,
    /// w25-t: BR/EDR devices that may connect while the adapter is not connectable
    /// (`ADD_DEVICE` action 1: bluetoothd adds its bonded devices).
    pub accept_list: Vec<Bdaddr>,
    /// w25-t: LE: stored long-term keys and identity resolving keys.
    pub ltks: Vec<Ltk>,
    pub irks: Vec<Irk>,
    /// w25-t: LE ACL packets (when the controller has LE buffers of its own).
    le_aclq: VecDeque<Vec<u8>>,
    le_credits: u16,
    /// w25-t: the LE connect under way (address, give-up time), its cancel sent.
    le_creating: Option<(Bdaddr, u64)>,
    le_cancel_sent: bool,
    /// w25-t: auto-connect devices (`ADD_DEVICE` action 2) and the background scan.
    pub le_auto: Vec<(Bdaddr, u8)>,
    le_bg_scanning: bool,
    /// w25-t: the last passkey this side showed (the fake keyboard "types" it).
    pub le_passkey: Option<(Bdaddr, u32)>,
    /// w25-t: Secure Connections only (`SET_SECURE_CONN` 2).
    pub sc_only: bool,
}

impl Default for Host {
    fn default() -> Self {
        Self::new()
    }
}

/// Reads `n` bytes of `d` from `at` (zeros past the end).
fn bytes<const N: usize>(d: &[u8], at: usize) -> [u8; N] {
    let mut b = [0u8; N];
    for (i, x) in b.iter_mut().enumerate() {
        *x = d.get(at + i).copied().unwrap_or(0);
    }
    b
}

fn u16_at(d: &[u8], at: usize) -> u16 {
    u16::from_le_bytes(bytes::<2>(d, at))
}

fn u32_at(d: &[u8], at: usize) -> u32 {
    u32::from_le_bytes(bytes::<4>(d, at))
}

/// The HCI reason of a disconnection as the management protocol tells it.
fn disconn_reason(r: u8) -> u8 {
    match r {
        hci::ERR_CONN_TIMEOUT => 1,
        hci::ERR_LOCAL_HOST_TERM => 2,
        0x13..=0x15 => 3,
        hci::ERR_AUTH_FAILURE => 4,
        _ => 0,
    }
}

/// An HCI status as a management status.
fn mgmt_status(s: u8) -> u8 {
    match s {
        0 => m::SUCCESS,
        0x04 | 0x08 => m::TIMEOUT,
        0x05 | 0x06 | 0x18 => m::AUTH_FAILED,
        0x02 => m::NOT_CONNECTED,
        0x0B => m::ALREADY_CONNECTED,
        0x0C | 0x1A => m::BUSY,
        0x0D | 0x0E | 0x0F => m::REJECTED,
        _ => m::FAILED,
    }
}

impl Host {
    pub fn new() -> Host {
        Host {
            now: 0,
            state: AdState::None,
            info: Info::default(),
            bus: String::new(),
            settings: m::S_BREDR | m::S_SSP | m::S_LE | m::S_SECURE_CONN,
            name: Vec::from(&b"Hydra"[..]),
            short_name: Vec::new(),
            class: [0; 3],
            uuids: Vec::new(),
            io_cap: 0x01,
            keys: Vec::new(),
            devices: Vec::new(),
            conns: Vec::new(),
            disc: None,
            disc_timeout: 0,
            blocked: false,
            socks: BTreeMap::new(),
            next_sock: 1,
            dirty: BTreeSet::new(),
            cmdq: VecDeque::new(),
            pending: None,
            credits: 1,
            aclq: VecDeque::new(),
            acl_credits: 0,
            next_cid: l2cap::CID_DYN_START,
            log: Vec::new(),
            n: Counters::default(),
            power_wait: Vec::new(),
            rfkill_changed: false,
            rf_sessions: Vec::new(),
            accept_list: Vec::new(),
            ltks: Vec::new(),
            irks: Vec::new(),
            le_aclq: VecDeque::new(),
            le_credits: 0,
            le_creating: None,
            le_cancel_sent: false,
            le_auto: Vec::new(),
            le_bg_scanning: false,
            le_passkey: None,
            sc_only: false,
        }
    }

    fn say(&mut self, s: String) {
        if self.log.len() < 256 {
            self.log.push(s);
        }
    }

    pub fn powered(&self) -> bool {
        self.settings & m::S_POWERED != 0
    }

    pub fn ready(&self) -> bool {
        self.state == AdState::Ready
    }

    // -----------------------------------------------------------------------------------
    // The controller
    // -----------------------------------------------------------------------------------

    /// A controller is there (its firmware, if any, is loaded): the init sequence starts.
    pub fn attach(&mut self, bus: &str) {
        self.state = AdState::Init;
        self.bus = String::from(bus);
        self.info = Info::default();
        self.cmdq.clear();
        self.pending = None;
        self.credits = 1;
        self.aclq.clear();
        self.le_aclq.clear();
        self.le_creating = None;
        self.le_cancel_sent = false;
        self.le_bg_scanning = false;
        self.conns.clear();
        self.devices.clear();
        self.disc = None;
        self.settings &= !m::S_POWERED;
        for (op, p) in [(hci::RESET, &[][..]), (hci::READ_LOCAL_FEATURES, &[]), (hci::READ_LOCAL_VERSION, &[]), (hci::READ_BD_ADDR, &[]), (hci::READ_BUFFER_SIZE, &[])] {
            self.cmd(op, p, Why::None);
        }
        self.cmd(hci::READ_LOCAL_COMMANDS, &[], Why::InitStage2);
        self.rfkill_changed = true;
    }

    /// The controller went (unplugged): its sockets see a hang-up, the index goes.
    pub fn detach(&mut self) {
        let was = self.state == AdState::Ready;
        self.state = AdState::None;
        self.cmdq.clear();
        self.pending = None;
        self.aclq.clear();
        self.le_aclq.clear();
        self.le_creating = None;
        self.le_bg_scanning = false;
        for c in core::mem::take(&mut self.conns) {
            if c.announced {
                let mut p = Vec::from(&Self::conn_ai(&c)[..]);
                p.push(0);
                self.mgmt_event(m::EV_DEVICE_DISCONNECTED, 0, &p, None);
            }
        }
        if self.disc.take().is_some() {
            self.mgmt_event(m::EV_DISCOVERING, 0, &[7, 0], None);
        }
        self.settings &= !m::S_POWERED;
        if was {
            self.mgmt_event(m::EV_INDEX_REMOVED, 0, &[], None);
            self.mgmt_event(m::EV_EXT_INDEX_REMOVED, 0, &[0, 1], None);
            self.monitor(MON_DEL_INDEX, &[]);
        }
        let ids: Vec<u32> = self.socks.keys().copied().collect();
        for id in ids {
            let hup = match &mut self.socks.get_mut(&id).unwrap().kind {
                Kind::Raw { dev, .. } => *dev == 0,
                Kind::L2(l) if l.state != L2State::Open && l.state != L2State::Bound && l.state != L2State::Listen => {
                    l.state = L2State::Closed;
                    true
                }
                Kind::Rc(r) if !matches!(r.state, RcState::Open | RcState::Bound | RcState::Listen) => {
                    r.state = RcState::Closed;
                    true
                }
                _ => false,
            };
            if hup {
                let s = self.socks.get_mut(&id).unwrap();
                s.hup = true;
                if s.err == 0 {
                    s.err = ENODEV;
                }
                self.dirty.insert(id);
            }
        }
        for id in core::mem::take(&mut self.power_wait) {
            self.mgmt_reply_status(id, m::OP_SET_POWERED, 0, m::INVALID_INDEX);
        }
        // w25-t: the RFCOMM sessions' channels went with the controller
        for s in core::mem::take(&mut self.rf_sessions) {
            self.socks.remove(&s.l2);
            self.dirty.remove(&s.l2);
        }
        self.rfkill_changed = true;
    }

    /// Queues an HCI command.
    fn cmd(&mut self, op: u16, params: &[u8], why: Why) {
        self.cmdq.push_back(Cmd { opcode: op, params: params.to_vec(), why });
    }

    /// The next packet for the controller (H4 type byte first), if one may go now.
    pub fn take_tx(&mut self) -> Option<Vec<u8>> {
        if self.pending.is_none() && self.credits > 0 {
            if let Some(c) = self.cmdq.pop_front() {
                let pkt = hci::command(c.opcode, &c.params);
                self.n.cmds += 1;
                self.credits -= 1;
                self.monitor(MON_COMMAND, &pkt);
                let mut h4 = Vec::with_capacity(1 + pkt.len());
                h4.push(hci::PKT_COMMAND);
                h4.extend_from_slice(&pkt);
                self.raw_copy(&h4, true);
                self.pending = Some((c, self.now));
                return Some(h4);
            }
        }
        if self.acl_credits > 0 {
            if let Some(a) = self.aclq.pop_front() {
                self.acl_credits -= 1;
                self.n.acl_tx += 1;
                self.monitor(MON_ACL_TX, &a);
                let mut h4 = Vec::with_capacity(1 + a.len());
                h4.push(hci::PKT_ACL);
                h4.extend_from_slice(&a);
                return Some(h4);
            }
        }
        // w25-t: LE buffers
        if self.le_credits > 0 {
            if let Some(a) = self.le_aclq.pop_front() {
                self.le_credits -= 1;
                self.n.acl_tx += 1;
                self.monitor(MON_ACL_TX, &a);
                let mut h4 = Vec::with_capacity(1 + a.len());
                h4.push(hci::PKT_ACL);
                h4.extend_from_slice(&a);
                return Some(h4);
            }
        }
        None
    }

    /// Whether anything waits for the controller.
    pub fn tx_waiting(&self) -> bool {
        (self.pending.is_none() && self.credits > 0 && !self.cmdq.is_empty()) || (self.acl_credits > 0 && !self.aclq.is_empty()) || (self.le_credits > 0 && !self.le_aclq.is_empty())
    }

    /// A packet from the controller (`ty` [`hci::PKT_EVENT`] or [`hci::PKT_ACL`]; no type
    /// byte in `p`).
    pub fn rx(&mut self, ty: u8, p: &[u8]) {
        let mut h4 = Vec::with_capacity(1 + p.len());
        h4.push(ty);
        h4.extend_from_slice(p);
        match ty {
            hci::PKT_EVENT => {
                self.n.events += 1;
                self.monitor(MON_EVENT, p);
                self.raw_copy(&h4, false);
                if let Some((code, params)) = hci::parse_event(p) {
                    self.event(code, params);
                }
            }
            hci::PKT_ACL => {
                self.n.acl_rx += 1;
                self.monitor(MON_ACL_RX, p);
                self.raw_copy(&h4, false);
                if let Some((handle, pb, data)) = hci::parse_acl(p) {
                    self.acl_in(handle, pb, data);
                }
            }
            _ => {}
        }
    }

    /// Timers: commands that were never answered, the discovery's phases, the
    /// discoverable timeout, idle links, L2CAP channels that do not come up.
    pub fn tick(&mut self, now: u64) {
        self.now = now;
        if let Some((c, at)) = &self.pending {
            if now >= at + CMD_TIMEOUT {
                let (c, _) = self.pending.take().unwrap();
                self.n.cmd_timeouts += 1;
                self.credits = 1;
                self.say(alloc::format!("command {:04x} not answered: given up", c.opcode));
                self.done(&c, 0xFF, &[]);
            } else {
                let _ = c;
            }
        }
        if let Some(d) = self.disc {
            if d.phase == Phase::Le && now >= d.until {
                self.cmd(hci::LE_SET_SCAN_ENABLE, &[0, 0], Why::None);
                self.disc_next(Phase::Le);
            }
        }
        if self.disc_timeout != 0 && now >= self.disc_timeout {
            self.disc_timeout = 0;
            if self.settings & m::S_DISCOVERABLE != 0 {
                self.settings &= !m::S_DISCOVERABLE;
                self.write_scan(Why::None);
                self.new_settings(None);
            }
        }
        // (w25-t: a link with a socket on it is never idle, whatever set idle_since: the ATT
        // child of an auto-connected LE link was dropped after 5 s, bluetoothd's accept then
        // failed (ENOTCONN) and the bonded keyboard reconnected in a loop)
        let busy = self.busy_links();
        let idle: Vec<u16> = self.conns.iter().filter(|c| c.up && c.pairing.is_none() && c.idle_since.is_some_and(|t| now >= t + IDLE_MS) && !busy.contains(&c.handle)).map(|c| c.handle).collect();
        for h in idle {
            if let Some(c) = self.conn_mut(h) {
                c.idle_since = None;
            }
            let mut p = Vec::from(&h.to_le_bytes()[..]);
            p.push(hci::ERR_REMOTE_USER_TERM);
            self.cmd(hci::DISCONNECT, &p, Why::None);
        }
        // (24-T review 1, m3: links asked for that never came up)
        let stale: Vec<Bdaddr> = self.conns.iter().filter(|c| !c.up && now >= c.created + CONN_STALE_MS).map(|c| c.addr).collect();
        for a in stale {
            self.conn_failed(a, hci::ERR_CONN_TIMEOUT);
        }
        // (w25-t: an ATT socket waiting for its link's security is not a channel request: at
        // its deadline it goes on at the level the link has, as when SMP ends)
        let att_late: Vec<u16> = self.socks.values().filter_map(|s| match &s.kind {
            Kind::L2(l) if l.state == L2State::Secure && l.fixed_cid != 0 && now >= l.deadline => Some(l.handle),
            _ => None,
        }).collect();
        for h in att_late {
            self.att_secure_done(h);
        }
        let late: Vec<(u32, bool)> = self.socks.iter().filter_map(|(id, s)| match &s.kind {
            Kind::L2(l) if matches!(l.state, L2State::Link | L2State::Secure | L2State::Connecting | L2State::Config) && !(l.fixed_cid != 0 && l.state == L2State::Secure) && now >= l.deadline => Some((*id, l.state == L2State::Secure && l.incoming)),
            _ => None,
        }).collect();
        self.rc_tick();
        self.le_tick();
        for (id, incoming_secure) in late {
            if incoming_secure {
                // (24-T review 2: the peer's pending request gets its answer, the listener
                // never sees the channel)
                if let Some(l) = self.l2_mut(id) {
                    let (h, scid, dcid, ident) = (l.handle, l.scid, l.dcid, l.ident);
                    self.l2_sig(h, l2cap::CONN_RSP, ident, &l2cap::conn_rsp(scid, dcid, l2cap::CR_SEC_BLOCK, 0));
                }
                self.l2_drop_child(id);
            } else {
                self.l2_fail(id, ETIMEDOUT);
            }
        }
    }

    // -----------------------------------------------------------------------------------
    // HCI events
    // -----------------------------------------------------------------------------------

    fn event(&mut self, code: u8, p: &[u8]) {
        match code {
            hci::EV_CMD_COMPLETE => {
                let Some((credits, op, ret)) = hci::cmd_complete(p) else { return };
                self.credits = credits.min(1);
                if op != 0 && self.pending.as_ref().is_some_and(|(c, _)| c.opcode == op) {
                    let (c, _) = self.pending.take().unwrap();
                    let status = ret.first().copied().unwrap_or(0);
                    self.complete_data(op, status, ret);
                    self.done(&c, status, ret);
                }
            }
            hci::EV_CMD_STATUS => {
                let Some((status, credits, op)) = hci::cmd_status(p) else { return };
                self.credits = credits.min(1);
                if op != 0 && self.pending.as_ref().is_some_and(|(c, _)| c.opcode == op) {
                    let (c, _) = self.pending.take().unwrap();
                    if status != 0 {
                        self.status_failed(&c, status);
                    }
                    self.done(&c, status, &[status]);
                }
            }
            hci::EV_NUM_COMP_PKTS => {
                let n = p.first().copied().unwrap_or(0) as usize;
                for i in 0..n {
                    let h = u16_at(p, 1 + 4 * i);
                    let k = u16_at(p, 1 + 4 * i + 2);
                    // (w25-t: LE links have their own buffers when the controller says so)
                    if self.info.le_pkts > 0 && self.conns.iter().any(|c| c.handle == h && c.le) {
                        self.le_credits = self.le_credits.saturating_add(k).min(self.info.le_pkts as u16);
                    } else {
                        self.acl_credits = self.acl_credits.saturating_add(k).min(self.info.acl_pkts.max(1));
                    }
                }
            }
            hci::EV_INQUIRY_RESULT => {
                let n = p.first().copied().unwrap_or(0) as usize;
                for i in 0..n.min(16) {
                    let at = 1 + 14 * i;
                    if p.len() < at + 14 {
                        break;
                    }
                    let addr: Bdaddr = bytes(p, at);
                    self.found_bredr(addr, p[at + 6], bytes(p, at + 9), u16_at(p, at + 12), 127, &[]);
                }
            }
            hci::EV_INQUIRY_RESULT_RSSI => {
                let n = p.first().copied().unwrap_or(0) as usize;
                for i in 0..n.min(16) {
                    let at = 1 + 14 * i;
                    if p.len() < at + 14 {
                        break;
                    }
                    let addr: Bdaddr = bytes(p, at);
                    self.found_bredr(addr, p[at + 6], bytes(p, at + 8), u16_at(p, at + 11), p[at + 13] as i8, &[]);
                }
            }
            hci::EV_EXT_INQUIRY_RESULT => {
                if p.len() >= 15 {
                    let addr: Bdaddr = bytes(p, 1);
                    let eir = &p[15..];
                    self.found_bredr(addr, p[7], bytes(p, 9), u16_at(p, 12), p[14] as i8, eir);
                }
            }
            hci::EV_INQUIRY_COMPLETE => {
                if self.disc.is_some_and(|d| d.phase == Phase::Inquiry) {
                    self.disc_next(Phase::Inquiry);
                }
            }
            hci::EV_REMOTE_NAME => self.remote_name(p),
            hci::EV_CONN_COMPLETE => self.conn_complete(p),
            hci::EV_CONN_REQUEST => self.conn_request(p),
            hci::EV_DISCONN_COMPLETE => self.disconn_complete(p),
            hci::EV_REMOTE_FEATURES => {
                let h = u16_at(p, 1);
                if p.first() == Some(&0) && p.get(3 + 7).is_some_and(|b| b & 0x80 != 0) {
                    let mut q = Vec::from(&h.to_le_bytes()[..]);
                    q.push(1);
                    self.cmd(hci::READ_REMOTE_EXT_FEATURES, &q, Why::None);
                } else {
                    self.after_features(h);
                }
            }
            hci::EV_REMOTE_EXT_FEATURES => {
                let h = u16_at(p, 1);
                self.after_features(h);
            }
            hci::EV_LINK_KEY_REQ => {
                let addr: Bdaddr = bytes(p, 0);
                // (24-T review 1, m1: never a debug key; no key without MITM protection for a
                // link that needs it: the peer then pairs again, with it)
                let want_mitm = self.conn_by_addr(&addr).is_some_and(|c| c.want_mitm);
                let link_only = self.conn_by_addr(&addr).and_then(|c| c.link_key);
                match self.keys.iter().find(|k| k.addr == addr).copied().or(link_only) {
                    Some(k) if k.ty != KEY_DEBUG && (!want_mitm || key_authenticated(k.ty)) && !self.conn_by_addr(&addr).is_some_and(|c| c.pairing.is_some_and(|x| x.sock.is_some())) => {
                        let mut q = Vec::from(&addr[..]);
                        q.extend_from_slice(&k.val);
                        if let Some(c) = self.conn_by_addr_mut(&addr) {
                            c.key_ty = Some(k.ty);
                        }
                        self.cmd(hci::LINK_KEY_REPLY, &q, Why::None);
                    }
                    _ => self.cmd(hci::LINK_KEY_NEG_REPLY, &addr, Why::None),
                }
            }
            hci::EV_LINK_KEY_NOTIFY => {
                let addr: Bdaddr = bytes(p, 0);
                let val: [u8; 16] = bytes(p, 6);
                let ty = p.get(22).copied().unwrap_or(0);
                self.keys.retain(|k| k.addr != addr);
                // (24-T review 1, m1: a debug key is used for this link only: not kept, and
                // bluetoothd told not to store it; m2: at most KEYS_MAX keys)
                let debug = ty == KEY_DEBUG;
                let bonding = !debug && (self.settings & m::S_BONDABLE != 0 || self.conn_by_addr(&addr).is_some_and(|c| c.pairing.is_some_and(|x| x.sock.is_some())));
                let key = LinkKey { addr, ty, val, pin_len: 0, bonded: bonding };
                let mut kept = !debug;
                if kept && self.keys.len() >= KEYS_MAX {
                    // (24-T review 2: a bond is never evicted; full of bonds, the key serves
                    // this link only)
                    match self.keys.iter().position(|k| !k.bonded) {
                        Some(i) => {
                            self.keys.remove(i);
                        }
                        None => kept = false,
                    }
                    if !kept {
                        self.say(alloc::format!("{}: key table full of bonds: key used for this link only", hci::addr_text(&addr)));
                    }
                }
                if kept {
                    self.keys.push(key);
                }
                if let Some(c) = self.conn_by_addr_mut(&addr) {
                    c.key_ty = Some(ty);
                    c.link_key = if kept || debug { None } else { Some(key) };
                }
                let mut q = Vec::with_capacity(26);
                q.push(bonding as u8);
                q.extend_from_slice(&m::addr_info(&addr, m::ADDR_BREDR));
                q.push(ty);
                q.extend_from_slice(&val);
                q.push(0);
                self.mgmt_event(m::EV_NEW_LINK_KEY, 0, &q, None);
                self.say(alloc::format!("{}: link key stored (type {})", hci::addr_text(&addr), ty));
            }
            hci::EV_IO_CAP_REQUEST => self.io_cap_request(bytes(p, 0)),
            hci::EV_IO_CAP_RESPONSE => {
                let addr: Bdaddr = bytes(p, 0);
                let (io, auth) = (p.get(6).copied().unwrap_or(3), p.get(8).copied().unwrap_or(0));
                if let Some(c) = self.conn_by_addr_mut(&addr) {
                    let pr = c.pairing.get_or_insert(Pairing { sock: None, io: 0x01, local_auth: 0, remote: None });
                    pr.remote = Some((io, auth));
                }
            }
            hci::EV_USER_CONFIRM_REQ => self.user_confirm(bytes(p, 0), u32_at(p, 6)),
            hci::EV_USER_PASSKEY_REQ => {
                let addr: Bdaddr = bytes(p, 0);
                self.mgmt_event(m::EV_USER_PASSKEY_REQUEST, 0, &m::addr_info(&addr, m::ADDR_BREDR), None);
            }
            hci::EV_USER_PASSKEY_NOTIFY => {
                let addr: Bdaddr = bytes(p, 0);
                let mut q = Vec::from(&m::addr_info(&addr, m::ADDR_BREDR)[..]);
                q.extend_from_slice(&u32_at(p, 6).to_le_bytes());
                q.push(0);
                self.mgmt_event(m::EV_PASSKEY_NOTIFY, 0, &q, None);
            }
            hci::EV_PIN_CODE_REQ => {
                let addr: Bdaddr = bytes(p, 0);
                let mut q = Vec::from(&m::addr_info(&addr, m::ADDR_BREDR)[..]);
                q.push(0);
                self.mgmt_event(m::EV_PIN_CODE_REQUEST, 0, &q, None);
            }
            hci::EV_SSP_COMPLETE => {
                let status = p.first().copied().unwrap_or(0);
                let addr: Bdaddr = bytes(p, 1);
                if status != 0 {
                    let ours = self.conn_by_addr(&addr).is_some_and(|c| c.pairing.is_some_and(|x| x.sock.is_some()));
                    if !ours {
                        let mut q = Vec::from(&m::addr_info(&addr, m::ADDR_BREDR)[..]);
                        q.push(mgmt_status(status));
                        self.mgmt_event(m::EV_AUTH_FAILED, 0, &q, None);
                        if let Some(c) = self.conn_by_addr_mut(&addr) {
                            c.pairing = None;
                        }
                    }
                }
            }
            hci::EV_AUTH_COMPLETE => {
                let status = p.first().copied().unwrap_or(0);
                let h = u16_at(p, 1);
                self.auth_complete(h, status);
            }
            hci::EV_ENCRYPT_CHANGE if self.is_le(u16_at(p, 1)) => {
                let on = p.get(3).is_some_and(|&e| e != 0);
                self.le_encrypt_change(u16_at(p, 1), p.first().copied().unwrap_or(0xFF), on);
            }
            lehost::EV_KEY_REFRESH if self.is_le(u16_at(p, 1)) => {
                self.le_encrypt_change(u16_at(p, 1), p.first().copied().unwrap_or(0xFF), true);
            }
            hci::EV_ENCRYPT_CHANGE => {
                let h = u16_at(p, 1);
                let ok = p.first() == Some(&0);
                let on = ok && p.get(3).is_some_and(|&e| e != 0);
                if let Some(c) = self.conn_mut(h) {
                    c.encrypted = on;
                    c.enc_pending = false;
                    c.key_size = None;
                }
                // (24-T review 2, KNOB: the key's size before the link counts as encrypted)
                if on {
                    self.read_key_size(h);
                } else {
                    self.secure_done(h, true);
                }
            }
            hci::EV_LE_META => self.le_meta(p),
            hci::EV_HARDWARE_ERROR => {
                let c = p.first().copied().unwrap_or(0);
                self.say(alloc::format!("the controller reports hardware error {:#04x}", c));
            }
            _ => {}
        }
    }

    /// Return parameters of a finished command that the host keeps.
    fn complete_data(&mut self, op: u16, status: u8, r: &[u8]) {
        if status != 0 {
            return;
        }
        match op {
            hci::READ_LOCAL_FEATURES => self.info.features = bytes(r, 1),
            hci::READ_LOCAL_VERSION => {
                self.info.hci_ver = r.get(1).copied().unwrap_or(0);
                self.info.hci_rev = u16_at(r, 2);
                self.info.lmp_ver = r.get(4).copied().unwrap_or(0);
                self.info.manufacturer = u16_at(r, 5);
                self.info.lmp_subver = u16_at(r, 7);
            }
            hci::READ_BD_ADDR => self.info.addr = bytes(r, 1),
            hci::READ_BUFFER_SIZE => {
                self.info.acl_mtu = u16_at(r, 1);
                self.info.sco_mtu = r.get(3).copied().unwrap_or(0);
                self.info.acl_pkts = u16_at(r, 4);
                self.info.sco_pkts = u16_at(r, 6);
                self.acl_credits = self.info.acl_pkts;
            }
            hci::READ_LOCAL_COMMANDS => self.info.commands = r.get(1..).unwrap_or(&[]).to_vec(),
            hci::LE_READ_BUFFER_SIZE => {
                self.info.le_mtu = u16_at(r, 1);
                self.info.le_pkts = r.get(3).copied().unwrap_or(0);
                self.le_credits = self.info.le_pkts as u16;
            }
            hci::LE_READ_LOCAL_FEATURES => self.info.le_features = bytes(r, 1),
            _ => {}
        }
    }

    /// A Command Status that refused a command whose event will never come.
    fn status_failed(&mut self, c: &Cmd, status: u8) {
        match c.opcode {
            hci::CREATE_CONN => {
                let addr: Bdaddr = bytes(&c.params, 0);
                self.conn_failed(addr, status);
            }
            hci::AUTH_REQUESTED => {
                let h = u16_at(&c.params, 0);
                self.auth_complete(h, status);
            }
            // (24-T review 2: a refused encryption fails the channels waiting for it)
            hci::SET_CONN_ENCRYPT => {
                let h = u16_at(&c.params, 0);
                if let Some(c) = self.conn_mut(h) {
                    c.enc_pending = false;
                }
                self.secure_done(h, true);
            }
            hci::REMOTE_NAME_REQ => {
                let addr: Bdaddr = bytes(&c.params, 0);
                self.name_failed(addr);
            }
            // w25-t
            lehost::LE_CREATE_CONN => self.le_create_refused(status),
            lehost::LE_START_ENC => {
                let h = u16_at(&c.params, 0);
                self.le_encrypt_change(h, status, false);
            }
            hci::INQUIRY => {
                if self.disc.is_some_and(|d| d.phase == Phase::Inquiry) {
                    self.disc_next(Phase::Inquiry);
                }
            }
            _ => {}
        }
    }

    /// Command `c` was answered with `status` (0xFF: never).
    fn done(&mut self, c: &Cmd, status: u8, ret: &[u8]) {
        if status != 0 && c.why != Why::Raw && !matches!(c.opcode, hci::LINK_KEY_NEG_REPLY | hci::INQUIRY_CANCEL | hci::REMOTE_NAME_REQ_CANCEL | hci::LE_SET_SCAN_ENABLE) {
            self.say(alloc::format!("command {:04x} failed: status {:#04x}", c.opcode, status));
        }
        if c.opcode == hci::RESET && status != 0 && self.state == AdState::Init {
            self.state = AdState::Failed;
            self.cmdq.clear();
            self.say(String::from("the controller refused HCI_Reset: not used"));
            return;
        }
        if status == 0xFF && c.opcode == lehost::LE_CREATE_CONN {
            self.le_create_refused(hci::ERR_CONN_TIMEOUT);
        }
        if status == 0xFF && c.opcode == hci::CREATE_CONN {
            let addr: Bdaddr = bytes(&c.params, 0);
            self.conn_failed(addr, hci::ERR_PAGE_TIMEOUT);
        }
        if c.opcode == hci::READ_ENC_KEY_SIZE {
            self.key_size_done(u16_at(&c.params, 0), status, ret);
        }
        match c.why {
            Why::None | Why::Raw => {}
            Why::InitStage2 => self.init_stage2(),
            Why::InitDone => self.init_done(),
            Why::Reply { sock, op, data } => self.mgmt_reply_data(sock, op, data),
            Why::UserReply { sock, op, addr } => {
                let st = if status == 0 { m::SUCCESS } else { mgmt_status(status) };
                self.mgmt_complete(sock, op, 0, st, &addr);
            }
        }
    }

    fn init_stage2(&mut self) {
        if self.state != AdState::Init {
            return;
        }
        self.cmd(hci::SET_EVENT_MASK, &0x3DBF_F807_FFFB_FFFFu64.to_le_bytes(), Why::None);
        if self.info.ssp() {
            self.cmd(hci::WRITE_SSP_MODE, &[1], Why::None);
        }
        self.cmd(hci::WRITE_INQUIRY_MODE, &[2], Why::None);
        if self.info.le() {
            self.cmd(hci::WRITE_LE_HOST_SUPPORTED, &[1, 0], Why::None);
            self.cmd(hci::LE_SET_EVENT_MASK, &0x1Fu64.to_le_bytes(), Why::None);
            self.cmd(hci::LE_READ_BUFFER_SIZE, &[], Why::None);
            self.cmd(hci::LE_READ_LOCAL_FEATURES, &[], Why::None);
        } else {
            self.settings &= !(m::S_LE | m::S_SECURE_CONN);
        }
        if !self.info.ssp() {
            self.settings &= !m::S_SSP;
        }
        self.cmd(hci::WRITE_SCAN_ENABLE, &[0], Why::InitDone);
    }

    fn init_done(&mut self) {
        if self.state != AdState::Init {
            return;
        }
        self.state = AdState::Ready;
        let i = self.info.clone();
        self.say(alloc::format!(
            "hci0: {} address {}, HCI {} rev {:#06x}, LMP {} subversion {:#06x}, manufacturer {}, ACL {} x {}, {}{}",
            self.bus,
            hci::addr_text(&i.addr),
            i.hci_ver,
            i.hci_rev,
            i.lmp_ver,
            i.lmp_subver,
            i.manufacturer,
            i.acl_mtu,
            i.acl_pkts,
            if i.ssp() { "SSP" } else { "no SSP" },
            if i.le() { ", LE" } else { "" }
        ));
        // btmon's view, then bluetoothd's
        let mut ni = Vec::with_capacity(16);
        ni.push(0); // primary
        ni.push(1); // USB
        ni.extend_from_slice(&i.addr);
        ni.extend_from_slice(b"hci0\0\0\0\0");
        self.monitor(MON_NEW_INDEX, &ni);
        self.monitor(MON_OPEN_INDEX, &[]);
        let mut info = Vec::from(&i.addr[..]);
        info.extend_from_slice(&i.manufacturer.to_le_bytes());
        self.monitor(MON_INDEX_INFO, &info);
        self.mgmt_event(m::EV_INDEX_ADDED, 0, &[], None);
        self.mgmt_event(m::EV_EXT_INDEX_ADDED, 0, &[0, 1], None);
        self.rfkill_changed = true;
        for id in core::mem::take(&mut self.power_wait) {
            self.set_powered(id, true);
        }
    }

    // -----------------------------------------------------------------------------------
    // Power, scan modes
    // -----------------------------------------------------------------------------------

    fn scan_bits(&self) -> u8 {
        if !self.powered() || self.settings & m::S_BREDR == 0 {
            return 0;
        }
        let mut b = 0;
        // (w25-t: devices bluetoothd lets in with ADD_DEVICE keep page scan on, as Linux)
        if self.settings & m::S_CONNECTABLE != 0 || !self.accept_list.is_empty() {
            b |= 2;
        }
        if self.settings & m::S_DISCOVERABLE != 0 {
            b |= 1;
        }
        b
    }

    fn write_scan(&mut self, why: Why) {
        let b = self.scan_bits();
        self.cmd(hci::WRITE_SCAN_ENABLE, &[b], why);
    }

    fn name_params(&self) -> Vec<u8> {
        let mut v = alloc::vec![0u8; 248];
        let n = self.name.len().min(248);
        v[..n].copy_from_slice(&self.name[..n]);
        v
    }

    fn eir(&self) -> Vec<u8> {
        let mut e = Vec::with_capacity(241);
        e.push(0); // FEC not required
        if !self.name.is_empty() {
            hci::eir_push(&mut e, 0x09, &self.name[..self.name.len().min(48)]);
        }
        let u16s: Vec<u8> = self.uuids.iter().filter(|u| u.0[..12] == BASE_UUID[..12] && u.0[14..] == [0, 0]).flat_map(|u| [u.0[12], u.0[13]]).take(32).collect();
        if !u16s.is_empty() {
            hci::eir_push(&mut e, 0x03, &u16s);
        }
        e.resize(241, 0);
        e
    }

    /// The commands that bring the controller to the host's settings once powered.
    fn power_on_cmds(&mut self, last: Why) {
        if self.info.ssp() {
            let on = (self.settings & m::S_SSP != 0) as u8;
            self.cmd(hci::WRITE_SSP_MODE, &[on], Why::None);
        }
        if self.info.le() {
            let on = (self.settings & m::S_LE != 0) as u8;
            self.cmd(hci::WRITE_LE_HOST_SUPPORTED, &[on, 0], Why::None);
        }
        let class = self.class_now();
        self.cmd(hci::WRITE_CLASS_OF_DEV, &class, Why::None);
        let n = self.name_params();
        self.cmd(hci::WRITE_LOCAL_NAME, &n, Why::None);
        if self.info.ssp() {
            let e = self.eir();
            self.cmd(hci::WRITE_EIR, &e, Why::None);
        }
        self.write_scan(last);
    }

    fn set_powered(&mut self, sock: u32, on: bool) {
        if on == self.powered() {
            self.mgmt_reply_data(sock, m::OP_SET_POWERED, Data::Settings);
            return;
        }
        if on {
            if self.blocked {
                self.mgmt_reply_status(sock, m::OP_SET_POWERED, 0, m::RFKILLED);
                return;
            }
            self.settings |= m::S_POWERED;
            self.power_on_cmds(Why::Reply { sock, op: m::OP_SET_POWERED, data: Data::Settings });
            self.say(String::from("hci0: powered on"));
            self.le_bg_scan(); // w25-t
        } else {
            self.power_off();
            self.cmd(hci::WRITE_SCAN_ENABLE, &[0], Why::Reply { sock, op: m::OP_SET_POWERED, data: Data::Settings });
        }
        self.new_settings(Some(sock));
    }

    /// Host power off: discovery stops, links close, the scans go.
    fn power_off(&mut self) {
        if let Some(d) = self.disc.take() {
            match d.phase {
                Phase::Le => self.cmd(hci::LE_SET_SCAN_ENABLE, &[0, 0], Why::None),
                Phase::Inquiry => self.cmd(hci::INQUIRY_CANCEL, &[], Why::None),
                Phase::Names => {}
            }
            self.mgmt_event(m::EV_DISCOVERING, 0, &[d.ty, 0], None);
        }
        // w25-t: the background scan and an LE connect under way
        if core::mem::take(&mut self.le_bg_scanning) {
            self.cmd(hci::LE_SET_SCAN_ENABLE, &[0, 0], Why::None);
        }
        if self.le_creating.is_some() && !self.le_cancel_sent {
            self.le_cancel_sent = true;
            self.cmd(lehost::LE_CREATE_CONN_CANCEL, &[], Why::None);
        }
        let handles: Vec<u16> = self.conns.iter().filter(|c| c.up).map(|c| c.handle).collect();
        for h in handles {
            let mut p = Vec::from(&h.to_le_bytes()[..]);
            p.push(0x15); // power off
            self.cmd(hci::DISCONNECT, &p, Why::None);
        }
        self.settings &= !(m::S_POWERED);
        self.disc_timeout = 0;
        self.say(String::from("hci0: powered off"));
    }

    /// rfkill: a soft block powers the adapter off (and keeps it off).
    pub fn set_blocked(&mut self, on: bool) {
        if self.blocked == on {
            return;
        }
        self.blocked = on;
        self.rfkill_changed = true;
        if on && self.powered() {
            self.power_off();
            self.cmd(hci::WRITE_SCAN_ENABLE, &[0], Why::None);
            self.new_settings(None);
        }
    }

    fn class_now(&self) -> [u8; 3] {
        let svc = self.uuids.iter().fold(0u8, |a, u| a | u.1);
        [self.class[0], self.class[1], self.class[2] | svc]
    }

    fn new_settings(&mut self, skip: Option<u32>) {
        let s = self.settings.to_le_bytes();
        self.mgmt_event(m::EV_NEW_SETTINGS, 0, &s, skip);
    }

    // -----------------------------------------------------------------------------------
    // Discovery
    // -----------------------------------------------------------------------------------

    fn start_discovery(&mut self, sock: u32, op: u16, ty: u8) {
        if !self.powered() {
            self.mgmt_complete(sock, op, 0, m::NOT_POWERED, &[ty]);
            return;
        }
        if self.disc.is_some() {
            self.mgmt_complete(sock, op, 0, m::BUSY, &[ty]);
            return;
        }
        let le = ty & m::DISC_LE != 0 && self.settings & m::S_LE != 0 && self.info.le();
        let bredr = ty & m::DISC_BREDR != 0 && self.settings & m::S_BREDR != 0;
        if !le && !bredr {
            self.mgmt_complete(sock, op, 0, m::NOT_SUPPORTED, &[ty]);
            return;
        }
        self.devices.retain(|d| d.name.is_some());
        for d in self.devices.iter_mut() {
            d.name_tried = false;
        }
        if le {
            // (w25-t: the background scan gives way to the discovery's active one)
            if core::mem::take(&mut self.le_bg_scanning) {
                self.cmd(hci::LE_SET_SCAN_ENABLE, &[0, 0], Why::None);
            }
            self.le_scan_on();
            self.disc = Some(Discovery { ty, phase: Phase::Le, until: self.now + if bredr { LE_SCAN_MS } else { 2 * LE_SCAN_MS } });
        } else {
            self.inquiry();
            self.disc = Some(Discovery { ty, phase: Phase::Inquiry, until: 0 });
        }
        self.mgmt_complete(sock, op, 0, m::SUCCESS, &[ty]);
        self.mgmt_event(m::EV_DISCOVERING, 0, &[ty, 1], None);
    }

    fn le_scan_on(&mut self) {
        // active scan, 60 ms interval, 30 ms window, public address, accept all
        let mut p = Vec::with_capacity(7);
        p.push(1);
        p.extend_from_slice(&0x0060u16.to_le_bytes());
        p.extend_from_slice(&0x0030u16.to_le_bytes());
        p.push(0);
        p.push(0);
        self.cmd(hci::LE_SET_SCAN_PARAMS, &p, Why::None);
        self.cmd(hci::LE_SET_SCAN_ENABLE, &[1, 0], Why::None);
    }

    fn inquiry(&mut self) {
        self.cmd(hci::INQUIRY, &[0x33, 0x8B, 0x9E, INQUIRY_LEN, 0], Why::None);
    }

    /// The discovery's phase `from` ended.
    fn disc_next(&mut self, from: Phase) {
        let Some(mut d) = self.disc else { return };
        if d.phase != from {
            return;
        }
        if from == Phase::Le && d.ty & m::DISC_BREDR != 0 && self.settings & m::S_BREDR != 0 {
            d.phase = Phase::Inquiry;
            self.disc = Some(d);
            self.inquiry();
            return;
        }
        if from != Phase::Names {
            d.phase = Phase::Names;
            self.disc = Some(d);
        }
        self.next_name();
    }

    /// The next BR/EDR name to ask for, or the end of the discovery.
    fn next_name(&mut self) {
        let want = self.devices.iter().position(|r| r.ty == m::ADDR_BREDR && r.name.is_none() && !r.name_known && !r.name_tried);
        match want {
            Some(i) => {
                self.devices[i].name_tried = true;
                let r = self.devices[i].clone();
                let mut p = Vec::from(&r.addr[..]);
                p.push(r.pscan);
                p.push(0);
                p.extend_from_slice(&(r.clock | 0x8000).to_le_bytes());
                self.cmd(hci::REMOTE_NAME_REQ, &p, Why::None);
            }
            None => {
                if let Some(d) = self.disc.take() {
                    self.mgmt_event(m::EV_DISCOVERING, 0, &[d.ty, 0], None);
                }
                self.le_bg_scan(); // w25-t
            }
        }
    }

    fn stop_discovery(&mut self, sock: u32, ty: u8) {
        let Some(d) = self.disc.take() else {
            self.mgmt_complete(sock, m::OP_STOP_DISCOVERY, 0, m::REJECTED, &[ty]);
            return;
        };
        match d.phase {
            Phase::Le => self.cmd(hci::LE_SET_SCAN_ENABLE, &[0, 0], Why::None),
            Phase::Inquiry => self.cmd(hci::INQUIRY_CANCEL, &[], Why::None),
            Phase::Names => {}
        }
        self.mgmt_complete(sock, m::OP_STOP_DISCOVERY, 0, m::SUCCESS, &[d.ty]);
        self.mgmt_event(m::EV_DISCOVERING, 0, &[d.ty, 0], None);
        self.le_bg_scan(); // w25-t
    }

    fn remember(&mut self, r: Remote) -> usize {
        if let Some(i) = self.devices.iter().position(|d| d.addr == r.addr && d.ty == r.ty) {
            let d = &mut self.devices[i];
            d.rssi = r.rssi;
            if r.class != [0; 3] {
                d.class = r.class;
            }
            d.pscan = r.pscan;
            d.clock = r.clock;
            if r.name.is_some() {
                d.name = r.name;
            }
            return i;
        }
        if self.devices.len() >= DEVICES_MAX {
            self.devices.remove(0);
        }
        self.devices.push(r);
        self.devices.len() - 1
    }

    fn found_bredr(&mut self, addr: Bdaddr, pscan: u8, class: [u8; 3], clock: u16, rssi: i8, eir: &[u8]) {
        if self.disc.is_none() {
            return;
        }
        let name = hci::eir_name(eir).map(|n| n.to_vec());
        let i = self.remember(Remote { addr, ty: m::ADDR_BREDR, class, name: name.clone(), rssi, pscan, clock, ..Remote::default() });
        let known = self.devices[i].name.is_some();
        let mut e = Vec::new();
        let mut at = 0;
        while at < eir.len() && eir[at] != 0 && at + 1 + eir[at] as usize <= eir.len() {
            at += 1 + eir[at] as usize;
        }
        e.extend_from_slice(&eir[..at]);
        if !eir_has(&e, 0x0D) {
            hci::eir_push(&mut e, 0x0D, &class);
        }
        if name.is_none() {
            if let Some(n) = self.devices[i].name.clone() {
                hci::eir_push(&mut e, 0x09, &n);
            }
        }
        let flags = if known { 0 } else { m::FOUND_CONFIRM_NAME };
        self.device_found(&addr, m::ADDR_BREDR, rssi, flags, &e);
    }

    fn device_found(&mut self, addr: &Bdaddr, ty: u8, rssi: i8, flags: u32, eir: &[u8]) {
        let mut q = Vec::with_capacity(14 + eir.len());
        q.extend_from_slice(&m::addr_info(addr, ty));
        q.push(rssi as u8);
        q.extend_from_slice(&flags.to_le_bytes());
        q.extend_from_slice(&(eir.len() as u16).to_le_bytes());
        q.extend_from_slice(eir);
        self.mgmt_event(m::EV_DEVICE_FOUND, 0, &q, None);
    }

    fn le_reports(&mut self, p: &[u8]) {
        if self.disc.is_none() {
            return;
        }
        let n = p.first().copied().unwrap_or(0) as usize;
        let mut at = 1;
        for _ in 0..n.min(25) {
            if at + 9 > p.len() {
                return;
            }
            let ev = p[at];
            let aty = p[at + 1];
            let addr: Bdaddr = bytes(p, at + 2);
            let len = p[at + 8] as usize;
            if at + 9 + len + 1 > p.len() {
                return;
            }
            let data = &p[at + 9..at + 9 + len];
            let rssi = p[at + 9 + len] as i8;
            at += 10 + len;
            let ty = if aty == 1 { m::ADDR_LE_RANDOM } else { m::ADDR_LE_PUBLIC };
            let name = hci::eir_name(data).map(|x| x.to_vec());
            self.remember(Remote { addr, ty, name, rssi, name_known: true, ..Remote::default() });
            let mut flags = 0;
            if ev == 0x04 {
                flags |= m::FOUND_SCAN_RSP;
            }
            if ev == 0x02 || ev == 0x03 {
                flags |= m::FOUND_NOT_CONNECTABLE;
            }
            let data = data.to_vec();
            self.device_found(&addr, ty, rssi, flags, &data);
        }
    }

    fn remote_name(&mut self, p: &[u8]) {
        let status = p.first().copied().unwrap_or(1);
        let addr: Bdaddr = bytes(p, 1);
        if status != 0 {
            self.name_failed(addr);
            return;
        }
        let raw = p.get(7..).unwrap_or(&[]);
        let n = raw.iter().position(|&b| b == 0).unwrap_or(raw.len());
        let name = raw[..n].to_vec();
        let i = self.remember(Remote { addr, ty: m::ADDR_BREDR, name: Some(name.clone()), rssi: 127, ..Remote::default() });
        let class = self.devices[i].class;
        let rssi = self.devices[i].rssi;
        if self.disc.is_some() {
            let mut e = Vec::new();
            hci::eir_push(&mut e, 0x09, &name);
            hci::eir_push(&mut e, 0x0D, &class);
            self.device_found(&addr, m::ADDR_BREDR, rssi, 0, &e);
        }
        if self.disc.is_some_and(|d| d.phase == Phase::Names) {
            self.next_name();
        }
    }

    fn name_failed(&mut self, addr: Bdaddr) {
        if self.disc.is_some() {
            if let Some(r) = self.devices.iter().find(|d| d.addr == addr).cloned() {
                let mut e = Vec::new();
                hci::eir_push(&mut e, 0x0D, &r.class);
                self.device_found(&addr, m::ADDR_BREDR, r.rssi, m::FOUND_NAME_REQUEST_FAILED, &e);
            }
        }
        if self.disc.is_some_and(|d| d.phase == Phase::Names) {
            self.next_name();
        }
    }

    // -----------------------------------------------------------------------------------
    // Connections and pairing
    // -----------------------------------------------------------------------------------

    fn conn_mut(&mut self, h: u16) -> Option<&mut Conn> {
        self.conns.iter_mut().find(|c| c.up && c.handle == h)
    }

    fn conn_by_addr(&self, a: &Bdaddr) -> Option<&Conn> {
        self.conns.iter().find(|c| &c.addr == a)
    }

    fn conn_by_addr_mut(&mut self, a: &Bdaddr) -> Option<&mut Conn> {
        self.conns.iter_mut().find(|c| &c.addr == a)
    }

    /// An ACL link to `addr` (made if there is none): false when there is no room for one.
    fn connect(&mut self, addr: Bdaddr) -> bool {
        if self.conn_by_addr(&addr).is_some() {
            return true;
        }
        if self.conns.len() >= CONNS_MAX {
            return false;
        }
        let r = self.devices.iter().find(|d| d.addr == addr && d.ty == m::ADDR_BREDR).cloned().unwrap_or_default();
        let mut p = Vec::from(&addr[..]);
        p.extend_from_slice(&0xCC18u16.to_le_bytes()); // DM1..DH5
        p.push(if r.addr == addr { r.pscan } else { 1 });
        p.push(0);
        p.extend_from_slice(&(if r.addr == addr && r.clock != 0 { r.clock | 0x8000 } else { 0 }).to_le_bytes());
        p.push(1); // allow a role switch
        self.conns.push(Conn::new(0xFFFF, addr, true, self.now));
        if let Some(d) = self.disc {
            // (inquiry and paging do not mix well)
            if d.phase == Phase::Inquiry {
                self.cmd(hci::INQUIRY_CANCEL, &[], Why::None);
                self.disc_next(Phase::Inquiry);
            }
        }
        self.cmd(hci::CREATE_CONN, &p, Why::None);
        true
    }

    fn conn_complete(&mut self, p: &[u8]) {
        let status = p.first().copied().unwrap_or(0xFF);
        let h = u16_at(p, 1);
        let addr: Bdaddr = bytes(p, 3);
        if status != 0 {
            self.conn_failed(addr, status);
            return;
        }
        let now = self.now;
        let idx = match self.conns.iter().position(|c| c.addr == addr && !c.up) {
            Some(i) => i,
            None => {
                self.conns.push(Conn::new(h, addr, false, now));
                self.conns.len() - 1
            }
        };
        let c = &mut self.conns[idx];
        c.handle = h;
        c.up = true;
        c.encrypted = p.get(10).is_some_and(|&e| e != 0);
        c.idle_since = Some(now);
        c.announced = true;
        let name = self.devices.iter().find(|d| d.addr == addr).and_then(|d| d.name.clone());
        let class = self.devices.iter().find(|d| d.addr == addr).map_or([0; 3], |d| d.class);
        let mut e = Vec::new();
        if let Some(n) = name {
            hci::eir_push(&mut e, 0x09, &n);
        }
        hci::eir_push(&mut e, 0x0D, &class);
        let mut q = Vec::from(&m::addr_info(&addr, m::ADDR_BREDR)[..]);
        q.extend_from_slice(&0u32.to_le_bytes());
        q.extend_from_slice(&(e.len() as u16).to_le_bytes());
        q.extend_from_slice(&e);
        self.mgmt_event(m::EV_DEVICE_CONNECTED, 0, &q, None);
        self.say(alloc::format!("{}: connected (handle {:#x})", hci::addr_text(&addr), h));
        self.cmd(hci::READ_REMOTE_FEATURES, &h.to_le_bytes(), Why::None);
        if self.conns[idx].encrypted {
            self.read_key_size(h);
        }
        // L2CAP sockets waiting for this link
        let waiting: Vec<u32> = self.socks.iter().filter_map(|(id, s)| match &s.kind {
            Kind::L2(l) if l.state == L2State::Link && l.dst == addr => Some(*id),
            _ => None,
        }).collect();
        for id in waiting {
            self.l2_start(id, h);
        }
    }

    fn after_features(&mut self, h: u16) {
        let Some(c) = self.conn_mut(h) else { return };
        if c.pairing.is_some_and(|x| x.sock.is_some()) && !c.authenticated {
            self.cmd(hci::AUTH_REQUESTED, &h.to_le_bytes(), Why::None);
        }
    }

    fn conn_failed(&mut self, addr: Bdaddr, status: u8) {
        let Some(i) = self.conns.iter().position(|c| c.addr == addr && !c.up) else { return };
        let c = self.conns.remove(i);
        let ai = Self::conn_ai(&c);
        if let Some(pr) = c.pairing {
            if let Some(sock) = pr.sock {
                self.mgmt_complete(sock, m::OP_PAIR_DEVICE, 0, m::CONNECT_FAILED, &ai);
            }
        } else {
            let mut q = Vec::from(&ai[..]);
            q.push(mgmt_status(status));
            self.mgmt_event(m::EV_CONNECT_FAILED, 0, &q, None);
        }
        self.say(alloc::format!("{}: connection failed (status {:#04x})", hci::addr_text(&addr), status));
        let waiting: Vec<u32> = self.socks.iter().filter_map(|(id, s)| match &s.kind {
            Kind::L2(l) if l.state == L2State::Link && l.dst == addr => Some(*id),
            _ => None,
        }).collect();
        for id in waiting {
            self.l2_fail(id, if status == hci::ERR_PAGE_TIMEOUT { EHOSTDOWN } else { ECONNREFUSED });
        }
    }

    fn conn_request(&mut self, p: &[u8]) {
        let addr: Bdaddr = bytes(p, 0);
        let class: [u8; 3] = bytes(p, 6);
        let link = p.get(9).copied().unwrap_or(1);
        if link != 1 || !self.powered() || (self.settings & m::S_CONNECTABLE == 0 && !self.accept_list.contains(&addr)) {
            let mut q = Vec::from(&addr[..]);
            q.push(hci::ERR_REJ_BAD_ADDR);
            self.cmd(hci::REJECT_CONN, &q, Why::None);
            return;
        }
        // (24-T review 1, m3: one entry per address, and a bounded number of them)
        // (24-T review 2: CONNS_OUT_RESERVE slots stay for our own connects, and above
        // CONNS_OPEN_MAX links only bonded devices get one)
        let known = self.conns.iter().position(|c| c.addr == addr);
        let n = self.conns.len();
        let bonded = self.keys.iter().any(|k| k.addr == addr);
        let no_room = n >= CONNS_MAX - CONNS_OUT_RESERVE || (n >= CONNS_OPEN_MAX && !bonded);
        if known.is_some_and(|i| self.conns[i].up) || (known.is_none() && no_room) {
            let mut q = Vec::from(&addr[..]);
            q.push(hci::ERR_REJ_LIMITED_RESOURCES);
            self.cmd(hci::REJECT_CONN, &q, Why::None);
            return;
        }
        self.remember(Remote { addr, ty: m::ADDR_BREDR, class, rssi: 127, ..Remote::default() });
        match known {
            Some(i) => self.conns[i].created = self.now,
            None => self.conns.push(Conn::new(0xFFFF, addr, false, self.now)),
        }
        let mut q = Vec::from(&addr[..]);
        q.push(0x01); // remain the peripheral
        self.cmd(hci::ACCEPT_CONN, &q, Why::None);
    }

    fn disconn_complete(&mut self, p: &[u8]) {
        if p.first() != Some(&0) {
            return;
        }
        let h = u16_at(p, 1);
        let reason = p.get(3).copied().unwrap_or(0);
        let Some(i) = self.conns.iter().position(|c| c.up && c.handle == h) else { return };
        let c = self.conns.remove(i);
        let ai = Self::conn_ai(&c);
        if let Some(pr) = c.pairing {
            if let Some(sock) = pr.sock {
                self.mgmt_complete(sock, m::OP_PAIR_DEVICE, 0, m::DISCONNECTED, &ai);
            }
        }
        for sock in &c.disc_reply {
            self.mgmt_complete(*sock, m::OP_DISCONNECT, 0, m::SUCCESS, &ai);
        }
        if c.announced {
            let mut q = Vec::from(&ai[..]);
            q.push(disconn_reason(reason));
            self.mgmt_event(m::EV_DEVICE_DISCONNECTED, 0, &q, None);
        }
        self.say(alloc::format!("{}: disconnected (reason {:#04x})", hci::addr_text(&c.addr), reason));
        let gone: Vec<u32> = self.socks.iter().filter_map(|(id, s)| match &s.kind {
            Kind::L2(l) if l.handle == h && matches!(l.state, L2State::Secure | L2State::Connecting | L2State::Config | L2State::Connected) => Some(*id),
            _ => None,
        }).collect();
        for id in gone {
            self.l2_fail(id, ECONNRESET);
        }
        if c.le {
            self.le_bg_scan(); // (w25-t: an auto-connect device may come back)
        }
    }

    fn pair(&mut self, sock: u32, p: &[u8]) {
        let Some((addr, ty)) = m::parse_addr(p) else {
            self.mgmt_reply_status(sock, m::OP_PAIR_DEVICE, 0, m::INVALID_PARAMS);
            return;
        };
        let ai = m::addr_info(&addr, ty);
        if !self.powered() {
            self.mgmt_complete(sock, m::OP_PAIR_DEVICE, 0, m::NOT_POWERED, &ai);
            return;
        }
        if ty != m::ADDR_BREDR {
            // w25-t: LE (SMP)
            let io = p.get(7).copied().unwrap_or(0x03);
            self.le_pair(sock, addr, ty, io);
            return;
        }
        let io = p.get(7).copied().unwrap_or(0x03);
        // (KeyboardDisplay is DisplayYesNo on BR/EDR)
        let io = if io == 0x04 { 0x01 } else { io.min(3) };
        // Dedicated bonding without MITM protection: MITM is used when the remote asks for
        // it and both sides can do it (numeric comparison), as Linux does.
        let auth = 0x02;
        if self.keys.iter().any(|k| k.addr == addr) {
            // (as Linux: bluetoothd removes the bond first when it pairs again)
            self.mgmt_complete(sock, m::OP_PAIR_DEVICE, 0, m::ALREADY_PAIRED, &ai);
            return;
        }
        if self.conns.iter().any(|c| c.addr == addr && c.pairing.is_some_and(|x| x.sock.is_some())) {
            self.mgmt_complete(sock, m::OP_PAIR_DEVICE, 0, m::BUSY, &ai);
            return;
        }
        self.say(alloc::format!("{}: pairing (our IO capability {})", hci::addr_text(&addr), io));
        let pr = Pairing { sock: Some(sock), io, local_auth: auth, remote: None };
        match self.conns.iter().position(|c| c.addr == addr) {
            Some(i) => {
                self.conns[i].pairing = Some(pr);
                self.conns[i].authenticated = false;
                if self.conns[i].up {
                    let h = self.conns[i].handle;
                    self.cmd(hci::AUTH_REQUESTED, &h.to_le_bytes(), Why::None);
                }
            }
            None => {
                if !self.connect(addr) {
                    self.mgmt_complete(sock, m::OP_PAIR_DEVICE, 0, m::NO_RESOURCES, &ai);
                    return;
                }
                if let Some(c) = self.conn_by_addr_mut(&addr) {
                    c.pairing = Some(pr);
                }
            }
        }
    }

    fn io_cap_request(&mut self, addr: Bdaddr) {
        let bondable = self.settings & m::S_BONDABLE != 0;
        let io_cap = if self.io_cap == 0x04 { 0x01 } else { self.io_cap.min(3) };
        let Some(c) = self.conn_by_addr_mut(&addr) else {
            let mut q = Vec::from(&addr[..]);
            q.push(hci::ERR_PAIRING_NOT_ALLOWED);
            self.cmd(hci::IO_CAP_NEG_REPLY, &q, Why::None);
            return;
        };
        let ours = c.pairing.is_some_and(|x| x.sock.is_some());
        let want_mitm = c.want_mitm;
        if !ours && !bondable {
            let mut q = Vec::from(&addr[..]);
            q.push(hci::ERR_PAIRING_NOT_ALLOWED);
            self.cmd(hci::IO_CAP_NEG_REPLY, &q, Why::None);
            return;
        }
        let pr = c.pairing.get_or_insert(Pairing { sock: None, io: io_cap, local_auth: 0, remote: None });
        if pr.sock.is_none() {
            // the peer started: its bonding wish, MITM if it asked and we can
            let (_, rauth) = pr.remote.unwrap_or((3, 0x02));
            let mitm = (rauth & 1 != 0 || want_mitm) && io_cap != 0x03;
            pr.io = io_cap;
            pr.local_auth = (rauth & 0x06).max(0x02) | mitm as u8;
        }
        let mut q = Vec::from(&addr[..]);
        q.push(pr.io);
        q.push(0); // no OOB data
        q.push(pr.local_auth);
        self.cmd(hci::IO_CAP_REPLY, &q, Why::None);
    }

    fn user_confirm(&mut self, addr: Bdaddr, value: u32) {
        let Some(c) = self.conn_by_addr(&addr) else {
            self.cmd(hci::USER_CONFIRM_NEG_REPLY, &addr, Why::None);
            return;
        };
        let pr = c.pairing.unwrap_or(Pairing { sock: None, io: self.io_cap, local_auth: 0x02, remote: None });
        let (rio, rauth) = pr.remote.unwrap_or((0x03, 0));
        let loc_mitm = pr.local_auth & 1 != 0;
        let rem_mitm = rauth & 1 != 0;
        if (loc_mitm || rem_mitm) && (pr.io == 0x03 || rio == 0x03) {
            // MITM protection asked for and impossible
            self.say(alloc::format!("{}: pairing refused (MITM protection impossible)", hci::addr_text(&addr)));
            self.cmd(hci::USER_CONFIRM_NEG_REPLY, &addr, Why::None);
            return;
        }
        let just_works = !loc_mitm && !rem_mitm;
        // (as Linux: just works is accepted at once when this side asked for the
        // authentication, a pairing or a channel's security; otherwise user space decides)
        if just_works && (pr.sock.is_some() || c.auth_pending) {
            self.say(alloc::format!("{}: just works: accepted", hci::addr_text(&addr)));
            self.cmd(hci::USER_CONFIRM_REPLY, &addr, Why::None);
            return;
        }
        let mut q = Vec::from(&m::addr_info(&addr, m::ADDR_BREDR)[..]);
        q.push(just_works as u8);
        q.extend_from_slice(&value.to_le_bytes());
        self.mgmt_event(m::EV_USER_CONFIRM_REQUEST, 0, &q, None);
    }

    fn auth_complete(&mut self, h: u16, status: u8) {
        let Some(i) = self.conns.iter().position(|c| c.up && c.handle == h) else { return };
        let addr = self.conns[i].addr;
        self.conns[i].authenticated = status == 0;
        self.conns[i].auth_pending = false;
        self.conns[i].idle_since = Some(self.now);
        let pr = self.conns[i].pairing.take();
        let ai = m::addr_info(&addr, m::ADDR_BREDR);
        match pr.and_then(|p| p.sock) {
            Some(sock) => {
                let st = mgmt_status(status);
                self.mgmt_complete(sock, m::OP_PAIR_DEVICE, 0, st, &ai);
                self.say(alloc::format!("{}: pairing {}", hci::addr_text(&addr), if status == 0 { String::from("done") } else { alloc::format!("failed (status {:#04x})", status) }));
            }
            None if status != 0 => {
                let mut q = Vec::from(&ai[..]);
                q.push(mgmt_status(status));
                self.mgmt_event(m::EV_AUTH_FAILED, 0, &q, None);
            }
            None => {}
        }
        if status == 0 && !self.conns[i].encrypted && !self.conns[i].enc_pending {
            self.conns[i].enc_pending = true;
            let mut q = Vec::from(&h.to_le_bytes()[..]);
            q.push(1);
            self.cmd(hci::SET_CONN_ENCRYPT, &q, Why::None);
        }
        self.secure_done(h, status != 0);
    }

    /// 24-T review 2 (KNOB): asks link `h`'s encryption key size; until it is known the
    /// link is level 1.
    fn read_key_size(&mut self, h: u16) {
        let Some(c) = self.conn_mut(h) else { return };
        c.key_size = None;
        c.ks_pending = true;
        self.cmd(hci::READ_ENC_KEY_SIZE, &h.to_le_bytes(), Why::None);
    }

    /// The key size of link `h` is known (or could not be read): a key below
    /// [`ENC_KEY_MIN`] bytes ends the link (as Linux's `l2cap_check_enc_key_size`), and the
    /// channels waiting for its security go on or fail.
    fn key_size_done(&mut self, h: u16, status: u8, ret: &[u8]) {
        let Some(c) = self.conn_mut(h) else { return };
        c.ks_pending = false;
        let size = if status == 0 && ret.len() >= 4 && u16_at(ret, 1) == h { ret[3] } else { 0 };
        c.key_size = Some(size);
        if size < ENC_KEY_MIN {
            let addr = c.addr;
            self.say(alloc::format!("{}: encryption key of {} byte(s) refused: disconnecting", hci::addr_text(&addr), size));
            let mut p = Vec::from(&h.to_le_bytes()[..]);
            p.push(hci::ERR_AUTH_FAILURE);
            self.cmd(hci::DISCONNECT, &p, Why::None);
            self.secure_done(h, true);
            return;
        }
        self.secure_done(h, false);
    }

    /// 24-T review 1 (M3): the security a channel needs (SDP, PSM 1, none at all, as Linux).
    fn need_level(l: &L2) -> u8 {
        if l.psm == 1 { 0 } else { l.sec }
    }

    /// Makes link `h` reach level `need`: authentication (with MITM for high), then
    /// encryption. The waiting channels go on in [`Host::secure_done`].
    fn secure_link(&mut self, h: u16, need: u8) {
        if self.is_le(h) {
            self.le_secure(h, need); // w25-t
            return;
        }
        let Some(c) = self.conn_mut(h) else { return };
        if need >= 3 {
            c.want_mitm = true;
        }
        // (authenticated with a key too weak for `need`: again, the stored key then refused)
        let weak = c.authenticated && c.level() < need && !c.mitm_tried && !c.key_ty.is_some_and(key_authenticated);
        if !c.authenticated || (weak && c.encrypted) {
            if !c.auth_pending {
                c.auth_pending = true;
                c.mitm_tried |= c.want_mitm;
                c.idle_since = None;
                self.cmd(hci::AUTH_REQUESTED, &h.to_le_bytes(), Why::None);
            }
        } else if !c.encrypted && !c.enc_pending {
            c.enc_pending = true;
            let mut q = Vec::from(&h.to_le_bytes()[..]);
            q.push(1);
            self.cmd(hci::SET_CONN_ENCRYPT, &q, Why::None);
        }
    }

    /// Starts channel `id` on link `h`: at once, or after the link's security is enough.
    fn l2_start(&mut self, id: u32, h: u16) {
        let level = self.conn_mut(h).map_or(1, |c| c.level());
        let Some(l) = self.l2_mut(id) else { return };
        let need = Self::need_level(l);
        if need <= 1 || level >= need {
            self.l2_send_conn_req(id, h);
            return;
        }
        l.handle = h;
        l.incoming = false;
        l.state = L2State::Secure;
        self.secure_link(h, need);
        // (24-T review 2: nothing more to ask, e.g. a short encryption key: refused now)
        if self.conn_mut(h).is_some_and(|c| c.settled() && !c.auth_pending && !c.enc_pending) {
            self.l2_fail(id, EACCES);
        }
    }

    /// Link `h`'s authentication or encryption changed (`failed`: it failed): the channels
    /// waiting for its security go on, or are refused (incoming: "security block"; outgoing:
    /// EACCES).
    fn secure_done(&mut self, h: u16, failed: bool) {
        let Some(c) = self.conn_mut(h) else { return };
        let (level, settled) = (c.level(), c.settled());
        // (a key without MITM protection where a channel needs it: one more authentication,
        // with MITM, before the channels are refused)
        let retry = settled && !failed && !c.mitm_tried && !c.key_ty.is_some_and(key_authenticated);
        let waiting: Vec<(u32, u8, bool)> = self.socks.iter().filter_map(|(id, s)| match &s.kind {
            Kind::L2(l) if l.state == L2State::Secure && l.handle == h && l.fixed_cid == 0 => Some((*id, Self::need_level(l), l.incoming)),
            _ => None,
        }).collect();
        // w25-t: ATT sockets that raised the LE link's security
        if failed || settled {
            self.att_secure_done(h);
        }
        for (id, need, incoming) in waiting {
            if level >= need {
                if incoming {
                    let Some(l) = self.l2_mut(id) else { continue };
                    let (scid, dcid, ident, imtu) = (l.scid, l.dcid, l.ident, l.imtu);
                    l.state = L2State::Config;
                    l.conf = 0;
                    self.l2_sig(h, l2cap::CONN_RSP, ident, &l2cap::conn_rsp(scid, dcid, l2cap::CR_SUCCESS, 0));
                    let ci = self.next_ident(h);
                    self.l2_sig(h, l2cap::CONF_REQ, ci, &l2cap::conf_req(dcid, imtu));
                } else {
                    self.l2_send_conn_req(id, h);
                }
            } else if settled && retry && !incoming {
                self.secure_link(h, need);
            } else if failed || settled {
                if incoming {
                    let Some(l) = self.l2_mut(id) else { continue };
                    let (scid, dcid, ident) = (l.scid, l.dcid, l.ident);
                    self.l2_sig(h, l2cap::CONN_RSP, ident, &l2cap::conn_rsp(scid, dcid, l2cap::CR_SEC_BLOCK, 0));
                    self.l2_drop_child(id);
                } else {
                    self.l2_fail(id, EACCES);
                }
            }
        }
        // w25-t: RFCOMM channels waiting for this link's security
        self.rc_secure_done(h, failed);
    }

    /// An incoming channel that never became the listener's: gone from its accept queue.
    fn l2_drop_child(&mut self, id: u32) {
        let parents: Vec<u32> = self.socks.iter().filter_map(|(pid, s)| match &s.kind {
            Kind::L2(l) if l.accept.contains(&id) => Some(*pid),
            _ => None,
        }).collect();
        for p in parents {
            if let Some(l) = self.l2_mut(p) {
                l.accept.retain(|&c| c != id);
            }
        }
        self.socks.remove(&id);
        self.dirty.remove(&id);
        self.links_idle();
    }

    fn user_answer(&mut self, sock: u32, op: u16, p: &[u8]) {
        let Some((addr, ty)) = m::parse_addr(p) else {
            self.mgmt_reply_status(sock, op, 0, m::INVALID_PARAMS);
            return;
        };
        let ai = m::addr_info(&addr, ty);
        if ty != m::ADDR_BREDR {
            self.le_user_answer(sock, op, addr, p); // w25-t
            return;
        }
        if self.conn_by_addr(&addr).is_none() {
            self.mgmt_complete(sock, op, 0, m::NOT_CONNECTED, &ai);
            return;
        }
        let (hop, params) = match op {
            m::OP_USER_CONFIRM_REPLY => (hci::USER_CONFIRM_REPLY, addr.to_vec()),
            m::OP_USER_CONFIRM_NEG_REPLY => (hci::USER_CONFIRM_NEG_REPLY, addr.to_vec()),
            m::OP_USER_PASSKEY_REPLY => {
                let mut v = addr.to_vec();
                v.extend_from_slice(&u32_at(p, 7).to_le_bytes());
                (hci::USER_PASSKEY_REPLY, v)
            }
            m::OP_USER_PASSKEY_NEG_REPLY => (hci::USER_PASSKEY_NEG_REPLY, addr.to_vec()),
            m::OP_PIN_CODE_REPLY => {
                let mut v = addr.to_vec();
                let len = p.get(7).copied().unwrap_or(0).min(16);
                v.push(len);
                v.extend_from_slice(&bytes::<16>(p, 8));
                (hci::PIN_CODE_REPLY, v)
            }
            _ => (hci::PIN_CODE_NEG_REPLY, addr.to_vec()),
        };
        self.cmd(hop, &params, Why::UserReply { sock, op, addr: ai });
    }

    // -----------------------------------------------------------------------------------
    // L2CAP
    // -----------------------------------------------------------------------------------

    fn l2_mut(&mut self, id: u32) -> Option<&mut L2> {
        match self.socks.get_mut(&id).map(|s| &mut s.kind) {
            Some(Kind::L2(l)) => Some(l),
            _ => None,
        }
    }

    fn alloc_cid(&mut self) -> u16 {
        for _ in 0..0xFFBF {
            let c = self.next_cid;
            self.next_cid = if self.next_cid >= 0xFFFE { l2cap::CID_DYN_START } else { self.next_cid + 1 };
            let used = self.socks.values().any(|s| matches!(&s.kind, Kind::L2(l) if l.scid == c));
            if !used {
                return c;
            }
        }
        l2cap::CID_DYN_START
    }

    /// Sends signalling command `code` on link `h`.
    fn l2_sig(&mut self, h: u16, code: u8, ident: u8, data: &[u8]) {
        let f = l2cap::frame(l2cap::CID_SIGNALING, &l2cap::sig(code, ident, data));
        self.acl_send(h, &f);
    }

    fn acl_send(&mut self, h: u16, frame: &[u8]) {
        // (w25-t: LE links: the LE buffers if the controller has them, and "start, not
        // automatically flushable" first fragments)
        let le = self.conns.iter().any(|c| c.up && c.handle == h && c.le);
        let own = le && self.info.le_pkts > 0;
        let mtu = if own { (self.info.le_mtu as usize).clamp(27, 1021) } else { (self.info.acl_mtu as usize).clamp(27, 1021) };
        for (pb, part) in l2cap::fragment(frame, mtu) {
            let pb = if le && pb == 2 { 0 } else { pb };
            if own {
                self.le_aclq.push_back(hci::acl(h, pb, part));
            } else {
                self.aclq.push_back(hci::acl(h, pb, part));
            }
        }
        if let Some(c) = self.conn_mut(h) {
            c.idle_since = None;
        }
    }

    fn next_ident(&mut self, h: u16) -> u8 {
        let Some(c) = self.conn_mut(h) else { return 1 };
        c.ident = if c.ident >= 0xFF { 1 } else { c.ident + 1 };
        c.ident
    }

    fn l2_send_conn_req(&mut self, id: u32, h: u16) {
        let ident = self.next_ident(h);
        let scid = self.alloc_cid();
        let Some(l) = self.l2_mut(id) else { return };
        l.handle = h;
        l.scid = scid;
        l.ident = ident;
        l.state = L2State::Connecting;
        let psm = l.psm;
        self.l2_sig(h, l2cap::CONN_REQ, ident, &l2cap::conn_req(psm, scid));
    }

    /// Socket `id`'s connection failed (or went): `err`, hang-up.
    fn l2_fail(&mut self, id: u32, err: i32) {
        let Some(s) = self.socks.get_mut(&id) else { return };
        let mut rf = false;
        if let Kind::L2(l) = &mut s.kind {
            l.state = L2State::Closed;
            rf = l.rf;
        }
        s.err = err;
        s.hup = true;
        self.dirty.insert(id);
        if rf {
            // w25-t: an RFCOMM session's channel: its data channels end
            self.rf_chan_gone(id, err);
        }
        self.links_idle();
    }

    /// The links that carry an L2CAP socket (connected, or on its way there).
    fn busy_links(&self) -> Vec<u16> {
        self.socks.values().filter_map(|s| match &s.kind {
            Kind::L2(l) if matches!(l.state, L2State::Secure | L2State::Connecting | L2State::Config | L2State::Connected) => Some(l.handle),
            _ => None,
        }).collect()
    }

    /// Links without channels or pairing start their idle time.
    fn links_idle(&mut self) {
        let now = self.now;
        let busy = self.busy_links();
        for c in self.conns.iter_mut().filter(|c| c.up) {
            if !busy.contains(&c.handle) && c.pairing.is_none() && c.idle_since.is_none() {
                c.idle_since = Some(now);
            }
        }
    }

    fn l2_by_scid(&self, h: u16, scid: u16) -> Option<u32> {
        if scid == 0 {
            return None;
        }
        self.socks.iter().find(|(_, s)| matches!(&s.kind, Kind::L2(l) if l.handle == h && l.scid == scid && !matches!(l.state, L2State::Closed | L2State::Open | L2State::Bound | L2State::Listen))).map(|(id, _)| *id)
    }

    /// 24-T review 2: channel `scid` of link `h` in state `st` only.
    fn l2_by_scid_in(&self, h: u16, scid: u16, st: L2State) -> Option<u32> {
        self.l2_by_scid(h, scid).filter(|id| matches!(self.socks.get(id).map(|s| &s.kind), Some(Kind::L2(l)) if l.state == st))
    }

    fn acl_in(&mut self, h: u16, pb: u8, data: &[u8]) {
        let Some(c) = self.conns.iter_mut().find(|c| c.up && c.handle == h) else { return };
        let Some(f) = c.rx.push(pb, data) else { return };
        let Some((cid, payload)) = l2cap::parse_frame(&f) else { return };
        let le = c.le;
        if le {
            let p = payload.to_vec();
            self.le_fixed_in(h, cid, &p); // w25-t
            return;
        }
        if cid == l2cap::CID_SIGNALING {
            let cmds: Vec<(u8, u8, Vec<u8>)> = l2cap::parse_sigs(payload).into_iter().map(|(c, i, d)| (c, i, d.to_vec())).collect();
            for (code, ident, d) in cmds {
                self.l2_signal(h, code, ident, &d);
            }
            return;
        }
        if cid < l2cap::CID_DYN_START {
            return; // (LE fixed channels: not in step 1)
        }
        let Some(id) = self.l2_by_scid(h, cid) else { return };
        // w25-t: an RFCOMM session's frames
        if matches!(self.socks.get(&id).map(|s| &s.kind), Some(Kind::L2(l)) if l.rf && l.state == L2State::Connected) {
            let p = payload.to_vec();
            self.rf_in(id, &p);
            return;
        }
        let level = self.conns.iter().find(|c| c.up && c.handle == h).map_or(1, |c| c.level());
        let imtu = match self.l2_mut(id) {
            // (24-T review 1, M3: nothing on a channel whose link fell below its level)
            Some(l) if l.state == L2State::Connected && level >= Self::need_level(l) => l.imtu as usize,
            _ => return,
        };
        let p = payload[..payload.len().min(imtu.max(48))].to_vec();
        self.push_rx(id, p);
    }

    fn l2_signal(&mut self, h: u16, code: u8, ident: u8, d: &[u8]) {
        match code {
            l2cap::CONN_REQ => {
                let (psm, rscid) = (l2cap::u16_at(d, 0), l2cap::u16_at(d, 2));
                // (24-T review 2: one channel per peer source CID of a link)
                let dup = self.socks.values().any(|s| matches!(&s.kind, Kind::L2(l) if l.handle == h && l.dcid == rscid && !matches!(l.state, L2State::Closed | L2State::Open | L2State::Bound | L2State::Listen)));
                if dup {
                    self.l2_sig(h, l2cap::CONN_RSP, ident, &l2cap::conn_rsp(0, rscid, l2cap::CR_SCID_IN_USE, 0));
                    return;
                }
                let listener = self.socks.iter().find(|(_, s)| matches!(&s.kind, Kind::L2(l) if l.state == L2State::Listen && l.psm == psm)).map(|(id, _)| *id);
                // w25-t: PSM 3 is RFCOMM's (an internal channel, while some RFCOMM socket
                // listens; one session per link)
                let rf_in = psm == crate::rfcomm::PSM && listener.is_none() && self.rf_listening() && !self.rf_sessions.iter().any(|x| self.rf_handle_of(x.l2) == Some(h));
                if listener.is_none() && !rf_in {
                    self.l2_sig(h, l2cap::CONN_RSP, ident, &l2cap::conn_rsp(0, rscid, l2cap::CR_BAD_PSM, 0));
                    return;
                }
                let lid = listener.unwrap_or(0);
                let full = self.l2_mut(lid).is_some_and(|l| l.accept.len() >= l.backlog.max(1));
                if full || self.socks.len() >= SOCKS_MAX {
                    self.l2_sig(h, l2cap::CONN_RSP, ident, &l2cap::conn_rsp(0, rscid, l2cap::CR_NO_MEM, 0));
                    return;
                }
                let addr = self.conns.iter().find(|c| c.up && c.handle == h).map_or([0; 6], |c| c.addr);
                let mut l = if rf_in {
                    let mut t = L2::new(5);
                    t.psm = psm;
                    t.rf = true;
                    t.state = L2State::Listen;
                    t
                } else {
                    match self.l2_mut(lid) {
                        Some(l) => l.clone(),
                        None => return,
                    }
                };
                l.accept.clear();
                l.state = L2State::Config;
                l.dst = addr;
                l.dst_type = m::ADDR_BREDR;
                l.handle = h;
                l.dcid = rscid;
                l.conf = 0;
                l.deadline = self.now + L2_CONNECT_MS;
                let scid = self.alloc_cid();
                l.scid = scid;
                let imtu = l.imtu;
                // 24-T review 1 (M3): the listener's security level first
                let need = Self::need_level(&l);
                let (level, settled) = self.conns.iter().find(|c| c.up && c.handle == h).map_or((1, false), |c| (c.level(), c.settled()));
                if need > 1 && level < need {
                    if settled {
                        // (authenticated and encrypted, and still not enough: a key without MITM)
                        self.l2_sig(h, l2cap::CONN_RSP, ident, &l2cap::conn_rsp(0, rscid, l2cap::CR_SEC_BLOCK, 0));
                        return;
                    }
                    l.state = L2State::Secure;
                    l.incoming = true;
                    l.ident = ident;
                    let nid = self.new_sock(Kind::L2(l));
                    if let Some(pl) = self.l2_mut(lid) {
                        pl.accept.push_back(nid);
                    }
                    // (result pending, status "authentication pending")
                    self.l2_sig(h, l2cap::CONN_RSP, ident, &l2cap::conn_rsp(scid, rscid, l2cap::CR_PENDING, 1));
                    self.secure_link(h, need);
                    return;
                }
                let nid = self.new_sock(Kind::L2(l));
                if !rf_in {
                    if let Some(pl) = self.l2_mut(lid) {
                        pl.accept.push_back(nid);
                    }
                }
                self.l2_sig(h, l2cap::CONN_RSP, ident, &l2cap::conn_rsp(scid, rscid, l2cap::CR_SUCCESS, 0));
                let ci = self.next_ident(h);
                self.l2_sig(h, l2cap::CONF_REQ, ci, &l2cap::conf_req(rscid, imtu));
                if let Some(c) = self.conn_mut(h) {
                    c.idle_since = None;
                }
            }
            l2cap::CONN_RSP => {
                let (dcid, scid, result) = (l2cap::u16_at(d, 0), l2cap::u16_at(d, 2), l2cap::u16_at(d, 4));
                let Some(id) = self.l2_by_scid_in(h, scid, L2State::Connecting) else { return };
                match result {
                    l2cap::CR_SUCCESS => {
                        let ci = self.next_ident(h);
                        let Some(l) = self.l2_mut(id) else { return };
                        l.dcid = dcid;
                        l.state = L2State::Config;
                        l.conf = 0;
                        let imtu = l.imtu;
                        self.l2_sig(h, l2cap::CONF_REQ, ci, &l2cap::conf_req(dcid, imtu));
                    }
                    l2cap::CR_PENDING => {}
                    l2cap::CR_SEC_BLOCK => self.l2_fail(id, 13), // EACCES
                    _ => self.l2_fail(id, ECONNREFUSED),
                }
            }
            l2cap::CONF_REQ => {
                let (dcid, flags) = (l2cap::u16_at(d, 0), l2cap::u16_at(d, 2));
                // (24-T review 2: only a channel in configuration, never one waiting for security)
                let Some(id) = self.l2_by_scid_in(h, dcid, L2State::Config) else {
                    let mut rej = Vec::from(&2u16.to_le_bytes()[..]); // invalid CID
                    rej.extend_from_slice(&dcid.to_le_bytes());
                    rej.extend_from_slice(&0u16.to_le_bytes());
                    self.l2_sig(h, l2cap::CMD_REJECT, ident, &rej);
                    return;
                };
                let mtu = l2cap::conf_mtu(d.get(4..).unwrap_or(&[]));
                let Some(l) = self.l2_mut(id) else { return };
                if let Some(mtu) = mtu {
                    l.omtu = mtu.max(48);
                }
                let rscid = l.dcid;
                if flags & 1 == 0 {
                    l.conf |= 2;
                }
                self.l2_sig(h, l2cap::CONF_RSP, ident, &l2cap::conf_rsp(rscid, 0));
                self.l2_config_check(id);
            }
            l2cap::CONF_RSP => {
                let (scid, result) = (l2cap::u16_at(d, 0), l2cap::u16_at(d, 4));
                let Some(id) = self.l2_by_scid_in(h, scid, L2State::Config) else { return };
                if result != 0 {
                    // (our MTU refused: once more without it, at the default)
                    let ci = self.next_ident(h);
                    let Some(l) = self.l2_mut(id) else { return };
                    if l.imtu != l2cap::DEFAULT_MTU {
                        l.imtu = l2cap::DEFAULT_MTU;
                        let dcid = l.dcid;
                        self.l2_sig(h, l2cap::CONF_REQ, ci, &l2cap::conf_req(dcid, 0));
                    } else {
                        self.l2_disconnect(id);
                        self.l2_fail(id, ECONNREFUSED);
                    }
                    return;
                }
                if let Some(l) = self.l2_mut(id) {
                    l.conf |= 1;
                }
                self.l2_config_check(id);
            }
            l2cap::DISCONN_REQ => {
                let (dcid, scid) = (l2cap::u16_at(d, 0), l2cap::u16_at(d, 2));
                self.l2_sig(h, l2cap::DISCONN_RSP, ident, &l2cap::conn_req(dcid, scid));
                if let Some(id) = self.l2_by_scid(h, dcid) {
                    self.l2_fail(id, 0);
                }
            }
            l2cap::DISCONN_RSP => {}
            l2cap::ECHO_REQ => self.l2_sig(h, l2cap::ECHO_RSP, ident, d),
            l2cap::INFO_REQ => {
                let ty = l2cap::u16_at(d, 0);
                let mut r = Vec::from(&ty.to_le_bytes()[..]);
                match ty {
                    2 => {
                        r.extend_from_slice(&0u16.to_le_bytes());
                        r.extend_from_slice(&0x0000_0080u32.to_le_bytes()); // fixed channels
                    }
                    3 => {
                        r.extend_from_slice(&0u16.to_le_bytes());
                        r.extend_from_slice(&0x0000_0000_0000_0002u64.to_le_bytes()); // signalling
                    }
                    _ => r.extend_from_slice(&1u16.to_le_bytes()), // not supported
                }
                self.l2_sig(h, l2cap::INFO_RSP, ident, &r);
            }
            l2cap::CMD_REJECT | l2cap::INFO_RSP | l2cap::ECHO_RSP => {}
            _ => {
                self.l2_sig(h, l2cap::CMD_REJECT, ident, &0u16.to_le_bytes());
            }
        }
    }

    fn l2_config_check(&mut self, id: u32) {
        let Some(l) = self.l2_mut(id) else { return };
        if l.state == L2State::Config && l.conf == 3 {
            l.state = L2State::Connected;
            let rf = l.rf;
            self.dirty.insert(id);
            if rf {
                self.rf_chan_up(id); // w25-t
            }
        }
    }

    /// w25-t: the link handle of an internal L2CAP channel.
    fn rf_handle_of(&self, id: u32) -> Option<u16> {
        match self.socks.get(&id).map(|s| &s.kind) {
            Some(Kind::L2(l)) => Some(l.handle),
            _ => None,
        }
    }

    fn l2_disconnect(&mut self, id: u32) {
        let Some(l) = self.l2_mut(id) else { return };
        if !matches!(l.state, L2State::Connecting | L2State::Config | L2State::Connected) {
            return;
        }
        let (h, d, s) = (l.handle, l.dcid, l.scid);
        l.state = L2State::Closed;
        if d != 0 {
            let ident = self.next_ident(h);
            self.l2_sig(h, l2cap::DISCONN_REQ, ident, &l2cap::conn_req(d, s));
        }
        self.links_idle();
    }

    // -----------------------------------------------------------------------------------
    // Sockets
    // -----------------------------------------------------------------------------------

    fn new_sock(&mut self, kind: Kind) -> u32 {
        let id = self.next_sock;
        self.next_sock = self.next_sock.wrapping_add(1).max(1);
        self.socks.insert(id, Sock { kind, rx: VecDeque::new(), err: 0, hup: false });
        self.dirty.insert(id);
        id
    }

    fn push_rx(&mut self, id: u32, p: Vec<u8>) {
        let Some(s) = self.socks.get_mut(&id) else { return };
        if s.rx.len() >= RX_MAX {
            if matches!(s.kind, Kind::Monitor) {
                s.rx.pop_front();
            } else {
                return;
            }
        }
        s.rx.push_back(p);
        self.dirty.insert(id);
    }

    /// Opens a socket's far end: `kind` [`crate::protocol`]'s `BT_K_*` (1 HCI, 2 L2CAP).
    pub fn open(&mut self, kind: u64, dev: u16, channel: u16, admin: bool, raw: bool) -> Result<u32, i32> {
        if self.socks.len() >= SOCKS_MAX {
            return Err(ENOBUFS); // (24-T review 1, m3)
        }
        match kind {
            1 => match channel {
                CH_RAW => {
                    if dev != DEV_NONE && (dev != 0 || self.state != AdState::Ready) {
                        return Err(ENODEV);
                    }
                    Ok(self.new_sock(Kind::Raw { dev, filter: Filter::default(), privileged: raw }))
                }
                CH_MONITOR => {
                    if !raw {
                        return Err(EPERM);
                    }
                    let id = self.new_sock(Kind::Monitor);
                    if self.state == AdState::Ready {
                        let i = self.info.clone();
                        let mut ni = Vec::from(&[0u8, 1][..]);
                        ni.extend_from_slice(&i.addr);
                        ni.extend_from_slice(b"hci0\0\0\0\0");
                        let mut p = mon_packet(MON_NEW_INDEX, 0, &ni);
                        self.push_rx(id, core::mem::take(&mut p));
                        self.push_rx(id, mon_packet(MON_OPEN_INDEX, 0, &[]));
                        let mut info = Vec::from(&i.addr[..]);
                        info.extend_from_slice(&i.manufacturer.to_le_bytes());
                        self.push_rx(id, mon_packet(MON_INDEX_INFO, 0, &info));
                    }
                    let mut note = Vec::from(&b"Hydra Bluetooth service (bt-hci)"[..]);
                    note.push(0);
                    self.push_rx(id, mon_packet(MON_NOTE, 0xFFFF, &note));
                    Ok(id)
                }
                CH_CONTROL => {
                    if dev != DEV_NONE {
                        return Err(EINVAL);
                    }
                    Ok(self.new_sock(Kind::Control { trusted: admin }))
                }
                CH_USER => Err(EOPNOTSUPP),
                _ => Err(EINVAL),
            },
            2 => {
                let ty = (dev & 0xFF) as u8;
                if !matches!(ty, 1 | 2 | 5) {
                    return Err(EINVAL);
                }
                let mut l = L2::new(ty);
                l.admin = admin;
                Ok(self.new_sock(Kind::L2(l)))
            }
            // w25-t: RFCOMM (stream sockets)
            3 => Ok(self.new_sock(Kind::Rc(Rc::new()))),
            _ => Err(EINVAL),
        }
    }

    /// Closes a socket's far end.
    pub fn close(&mut self, id: u32) {
        if self.is_rc(id) {
            self.rc_close(id); // w25-t
        }
        self.l2_disconnect(id);
        if let Some(s) = self.socks.remove(&id) {
            if let Kind::L2(l) = s.kind {
                for child in l.accept {
                    self.l2_disconnect(child);
                    self.socks.remove(&child);
                }
            }
        }
        self.dirty.remove(&id);
        // pairings this socket asked for are answered to nobody
        for c in self.conns.iter_mut() {
            if let Some(p) = c.pairing.as_mut() {
                if p.sock == Some(id) {
                    p.sock = None;
                }
            }
            c.disc_reply.retain(|&s| s != id);
        }
        self.power_wait.retain(|&s| s != id);
        self.links_idle();
    }

    /// The socket's readiness bits.
    pub fn poll(&self, id: u32) -> u32 {
        let Some(s) = self.socks.get(&id) else { return POLL_ERR | POLL_HUP };
        let mut b = 0;
        let ready_in = !s.rx.is_empty() || matches!(&s.kind, Kind::L2(l) if !l.accept.is_empty()) || matches!(&s.kind, Kind::Rc(r) if r.accept.iter().any(|k| matches!(self.socks.get(k).map(|c| &c.kind), Some(Kind::Rc(c)) if c.state == RcState::Connected)));
        if ready_in {
            b |= POLL_IN;
        }
        let out = match &s.kind {
            Kind::L2(l) => l.state == L2State::Connected,
            Kind::Rc(r) => r.state == RcState::Connected && r.txq_bytes < rfhost::RC_TXQ_MAX,
            Kind::Monitor => false,
            _ => true,
        };
        if out {
            b |= POLL_OUT;
        }
        if s.err != 0 {
            b |= POLL_ERR;
        }
        if s.hup {
            b |= POLL_HUP;
        }
        b
    }

    /// The sockets whose readiness may have changed, with their bits now.
    pub fn take_dirty(&mut self, max: usize) -> Vec<(u32, u32)> {
        // (w25-t: RFCOMM sessions' internal channels belong to no program)
        let internal: Vec<u32> = self.dirty.iter().copied().filter(|id| matches!(self.socks.get(id).map(|s| &s.kind), Some(Kind::L2(l)) if l.rf)).collect();
        for id in &internal {
            self.dirty.remove(id);
        }
        let ids: Vec<u32> = self.dirty.iter().take(max).copied().collect();
        for id in &ids {
            self.dirty.remove(id);
        }
        ids.into_iter().map(|id| (id, self.poll(id))).collect()
    }

    pub fn has_dirty(&self) -> bool {
        !self.dirty.is_empty()
    }

    /// Sends one packet on socket `id`: the bytes taken.
    pub fn send(&mut self, id: u32, data: &[u8]) -> Result<usize, i32> {
        let kind = self.socks.get(&id).ok_or(ENOTCONN)?.kind.clone();
        match kind {
            Kind::Control { trusted } => {
                self.mgmt_command(id, trusted, data);
                Ok(data.len())
            }
            Kind::Raw { dev, privileged, .. } => {
                if dev == DEV_NONE {
                    return Err(EINVAL); // (unbound)
                }
                if self.state != AdState::Ready {
                    return Err(ENODEV);
                }
                match data.first() {
                    Some(&hci::PKT_COMMAND) => {
                        let (op, params) = hci::parse_command(&data[1..]).ok_or(EINVAL)?;
                        if !privileged && !RAW_SAFE.contains(&op) {
                            return Err(EPERM);
                        }
                        if self.cmdq.len() > 64 {
                            return Err(EAGAIN);
                        }
                        self.cmd(op, params, Why::Raw);
                        Ok(data.len())
                    }
                    Some(&hci::PKT_ACL) if privileged => {
                        hci::parse_acl(&data[1..]).ok_or(EINVAL)?;
                        if self.aclq.len() > ACLQ_MAX {
                            return Err(EAGAIN); // (24-T review 1, m4: as the L2CAP path)
                        }
                        self.aclq.push_back(data[1..].to_vec());
                        Ok(data.len())
                    }
                    _ => Err(EINVAL),
                }
            }
            Kind::Monitor => Err(EINVAL),
            Kind::Rc(_) => self.rc_send(id, data),
            Kind::L2(l) => {
                if l.state != L2State::Connected {
                    return Err(ENOTCONN);
                }
                // (24-T review 2: nothing sent on a channel whose link fell below its level)
                let level = self.conns.iter().find(|c| c.up && c.handle == l.handle).map_or(1, |c| c.level());
                if level < Self::need_level(&l) {
                    return Err(EACCES);
                }
                if data.len() > l.omtu as usize {
                    return Err(EMSGSIZE);
                }
                if self.aclq.len() > ACLQ_MAX {
                    return Err(EAGAIN);
                }
                let f = l2cap::frame(l.dcid, data);
                self.acl_send(l.handle, &f);
                Ok(data.len())
            }
        }
    }

    /// The next packet of socket `id` (a copy with `peek`).
    pub fn recv(&mut self, id: u32, peek: bool) -> Result<Vec<u8>, i32> {
        let s = self.socks.get_mut(&id).ok_or(ENOTCONN)?;
        let p = if peek { s.rx.front().cloned() } else { s.rx.pop_front() };
        match p {
            Some(p) => {
                if !peek {
                    self.dirty.insert(id);
                    if self.is_rc(id) {
                        self.rc_credit_check(id); // w25-t
                    }
                }
                Ok(p)
            }
            None if s.hup => Ok(Vec::new()),
            None => Err(EAGAIN),
        }
    }

    /// Takes the pending error of socket `id`.
    pub fn take_error(&mut self, id: u32) -> i32 {
        let Some(s) = self.socks.get_mut(&id) else { return 0 };
        let e = core::mem::take(&mut s.err);
        self.dirty.insert(id);
        e
    }

    /// Sets an HCI raw socket's filter (`None`: reads it).
    pub fn filter(&mut self, id: u32, f: Option<Filter>) -> Result<Filter, i32> {
        match self.socks.get_mut(&id).map(|s| &mut s.kind) {
            Some(Kind::Raw { filter, privileged, .. }) => {
                if let Some(f) = f {
                    *filter = if *privileged { f } else { f.clamped() };
                }
                Ok(*filter)
            }
            _ => Err(EINVAL),
        }
    }

    /// Binds a raw socket to an adapter (it was opened unbound for ioctls).
    pub fn bind_raw(&mut self, id: u32, dev: u16) -> Result<(), i32> {
        if dev != DEV_NONE && (dev != 0 || self.state != AdState::Ready) {
            return Err(ENODEV);
        }
        match self.socks.get_mut(&id).map(|s| &mut s.kind) {
            Some(Kind::Raw { dev: d, .. }) => {
                *d = dev;
                Ok(())
            }
            _ => Err(EINVAL),
        }
    }

    /// L2CAP bind: `psm`, fixed `cid`, source address type.
    pub fn l2_bind(&mut self, id: u32, psm: u16, cid: u16, src_type: u8) -> Result<(), i32> {
        // w25-t: PSM 3 is RFCOMM's (as on Linux with its RFCOMM module)
        if psm == crate::rfcomm::PSM {
            return Err(EADDRINUSE);
        }
        if psm != 0 && self.socks.iter().any(|(i, s)| *i != id && matches!(&s.kind, Kind::L2(l) if l.psm == psm && l.state == L2State::Listen && l.src_type == src_type)) {
            return Err(EADDRINUSE);
        }
        let l = self.l2_mut(id).ok_or(EINVAL)?;
        if l.state != L2State::Open {
            return Err(EINVAL);
        }
        l.psm = psm;
        l.fixed_cid = cid;
        l.src_type = src_type;
        l.state = L2State::Bound;
        Ok(())
    }

    pub fn l2_listen(&mut self, id: u32, backlog: usize) -> Result<(), i32> {
        let l = self.l2_mut(id).ok_or(EINVAL)?;
        match l.state {
            L2State::Bound | L2State::Listen => {
                l.state = L2State::Listen;
                l.backlog = backlog.clamp(1, 32);
                Ok(())
            }
            _ => Err(EINVAL),
        }
    }

    /// Takes an accepted connection of listening socket `id`: the new socket.
    pub fn l2_accept(&mut self, id: u32) -> Result<u32, i32> {
        let l = self.l2_mut(id).ok_or(EINVAL)?;
        if l.state != L2State::Listen {
            return Err(EINVAL);
        }
        // only children whose configuration finished
        let ready: Vec<u32> = l.accept.iter().copied().collect();
        for child in ready {
            let up = self.l2_mut(child).map(|c| c.state);
            match up {
                Some(L2State::Connected) | Some(L2State::Closed) | None => {
                    if let Some(l) = self.l2_mut(id) {
                        l.accept.retain(|&c| c != child);
                    }
                    self.dirty.insert(id);
                    if up.is_some() {
                        return Ok(child);
                    }
                }
                _ => {}
            }
        }
        Err(EAGAIN)
    }

    /// L2CAP connect (BR/EDR, a PSM): it goes on in the background.
    pub fn l2_connect(&mut self, id: u32, dst: Bdaddr, dst_type: u8, psm: u16) -> Result<(), i32> {
        if self.state != AdState::Ready || !self.powered() {
            return Err(EHOSTUNREACH);
        }
        let now = self.now;
        let l = self.l2_mut(id).ok_or(EINVAL)?;
        match l.state {
            L2State::Open | L2State::Bound => {}
            L2State::Link | L2State::Connecting | L2State::Config => return Err(EALREADY),
            _ => return Err(EINVAL),
        }
        if dst_type != m::ADDR_BREDR || psm == 0 {
            return Err(EOPNOTSUPP);
        }
        l.dst = dst;
        l.dst_type = dst_type;
        l.psm = psm;
        l.state = L2State::Link;
        l.deadline = now + L2_CONNECT_MS;
        let up = self.conns.iter().find(|c| c.addr == dst && c.up).map(|c| c.handle);
        match up {
            Some(h) => self.l2_start(id, h),
            None => {
                if !self.connect(dst) {
                    if let Some(l) = self.l2_mut(id) {
                        l.state = L2State::Open;
                    }
                    return Err(EAGAIN);
                }
            }
        }
        Err(EINPROGRESS)
    }

    pub fn l2_info(&self, id: u32) -> Option<L2> {
        match self.socks.get(&id).map(|s| &s.kind) {
            Some(Kind::L2(l)) => Some(l.clone()),
            _ => None,
        }
    }

    pub fn l2_set_opts(&mut self, id: u32, imtu: u16, sec: u8, mode: u8) -> Result<(), i32> {
        if let Some(r) = self.rc_mut(id) {
            // w25-t: an RFCOMM socket's security level
            if (1..=4).contains(&sec) {
                r.sec = sec;
            }
            return Ok(());
        }
        let l = self.l2_mut(id).ok_or(EINVAL)?;
        if imtu >= 48 {
            l.imtu = imtu;
        }
        if (1..=4).contains(&sec) {
            l.sec = sec;
        }
        l.mode = mode;
        self.att_raise(id); // w25-t: BT_SECURITY on a connected ATT socket
        Ok(())
    }

    pub fn shutdown(&mut self, id: u32) {
        if self.is_rc(id) {
            self.rc_close(id); // w25-t
        }
        self.l2_disconnect(id);
        if let Some(s) = self.socks.get_mut(&id) {
            s.hup = true;
            self.dirty.insert(id);
        }
    }

    /// `struct hci_dev_info` of adapter 0 (92 bytes).
    pub fn dev_info(&self) -> Option<[u8; 92]> {
        if self.state != AdState::Ready {
            return None;
        }
        let mut b = [0u8; 92];
        b[2..6].copy_from_slice(b"hci0");
        b[10..16].copy_from_slice(&self.info.addr);
        let mut flags = 1u32 << 2; // running
        if self.powered() {
            flags |= 1; // up
            let s = self.scan_bits();
            if s & 2 != 0 {
                flags |= 1 << 3;
            }
            if s & 1 != 0 {
                flags |= 1 << 4;
            }
            if self.disc.is_some_and(|d| d.phase == Phase::Inquiry) {
                flags |= 1 << 7;
            }
        }
        b[16..20].copy_from_slice(&flags.to_le_bytes());
        b[20] = 1; // USB, primary
        b[21..29].copy_from_slice(&self.info.features);
        b[32..36].copy_from_slice(&0xCC18u32.to_le_bytes());
        b[44..46].copy_from_slice(&self.info.acl_mtu.to_le_bytes());
        b[46..48].copy_from_slice(&self.info.acl_pkts.to_le_bytes());
        b[48..50].copy_from_slice(&(self.info.sco_mtu as u16).to_le_bytes());
        b[50..52].copy_from_slice(&self.info.sco_pkts.to_le_bytes());
        let st = [self.n.events as u32, self.n.cmds as u32, self.n.acl_rx as u32, self.n.acl_tx as u32];
        // (struct hci_dev_stats: err_rx, err_tx, cmd_tx, evt_rx, acl_tx, acl_rx, sco_tx, sco_rx, byte_rx, byte_tx)
        b[60..64].copy_from_slice(&st[1].to_le_bytes());
        b[64..68].copy_from_slice(&st[0].to_le_bytes());
        b[68..72].copy_from_slice(&st[3].to_le_bytes());
        b[72..76].copy_from_slice(&st[2].to_le_bytes());
        Some(b)
    }

    /// `HCIDEVUP` / `HCIDEVDOWN` (an admin's ioctl): host power.
    pub fn dev_power(&mut self, on: bool) -> Result<(), i32> {
        if self.state != AdState::Ready {
            return Err(ENODEV);
        }
        if on && self.blocked {
            return Err(1 + 131); // ERFKILL
        }
        if on == self.powered() {
            return if on { Err(EALREADY) } else { Ok(()) };
        }
        if on {
            self.settings |= m::S_POWERED;
            self.power_on_cmds(Why::None);
        } else {
            self.power_off();
            self.cmd(hci::WRITE_SCAN_ENABLE, &[0], Why::None);
        }
        self.new_settings(None);
        Ok(())
    }

    // -----------------------------------------------------------------------------------
    // Fan-out to the raw and monitor sockets
    // -----------------------------------------------------------------------------------

    fn raw_copy(&mut self, h4: &[u8], outgoing: bool) {
        let ids: Vec<u32> = self.socks.iter().filter_map(|(id, s)| match &s.kind {
            Kind::Raw { dev: 0, filter, privileged } if !outgoing && filter.pass(h4) && (*privileged || sec_pass(h4)) => Some(*id),
            _ => None,
        }).collect();
        for id in ids {
            self.push_rx(id, h4.to_vec());
        }
    }

    fn monitor(&mut self, opcode: u16, data: &[u8]) {
        let ids: Vec<u32> = self.socks.iter().filter(|(_, s)| matches!(s.kind, Kind::Monitor)).map(|(id, _)| *id).collect();
        if ids.is_empty() {
            return;
        }
        let p = mon_packet(opcode, 0, data);
        for id in ids {
            self.push_rx(id, p.clone());
        }
    }

    // -----------------------------------------------------------------------------------
    // The management protocol
    // -----------------------------------------------------------------------------------

    fn mgmt_event(&mut self, code: u16, index: u16, params: &[u8], skip: Option<u32>) {
        let p = m::packet(code, index, params);
        // (24-T review 1, M2: a control socket without CAP_NET_ADMIN only gets harmless events)
        let open = m::untrusted_event(code);
        let ids: Vec<u32> = self.socks.iter().filter(|(id, s)| matches!(s.kind, Kind::Control { trusted } if trusted || open) && Some(**id) != skip).map(|(id, _)| *id).collect();
        for id in ids {
            self.push_rx(id, p.clone());
        }
    }

    fn mgmt_complete(&mut self, sock: u32, op: u16, index: u16, status: u8, data: &[u8]) {
        let p = m::complete(index, op, status, data);
        self.push_rx(sock, p);
    }

    fn mgmt_reply_status(&mut self, sock: u32, op: u16, index: u16, status: u8) {
        let p = m::status(index, op, status);
        self.push_rx(sock, p);
    }

    fn mgmt_reply_data(&mut self, sock: u32, op: u16, data: Data) {
        let d: Vec<u8> = match data {
            Data::Settings => self.settings.to_le_bytes().to_vec(),
            Data::Class => self.class_now().to_vec(),
            Data::Name => self.name_reply(),
            Data::Addr(a) => a.to_vec(),
            Data::Empty => Vec::new(),
        };
        self.mgmt_complete(sock, op, 0, m::SUCCESS, &d);
    }

    fn name_reply(&self) -> Vec<u8> {
        let mut v = alloc::vec![0u8; 260];
        let n = self.name.len().min(248);
        v[..n].copy_from_slice(&self.name[..n]);
        let s = self.short_name.len().min(10);
        v[249..249 + s].copy_from_slice(&self.short_name[..s]);
        v
    }

    fn read_info(&self) -> Vec<u8> {
        let mut v = Vec::with_capacity(280);
        v.extend_from_slice(&self.info.addr);
        v.push(self.info.hci_ver);
        v.extend_from_slice(&self.info.manufacturer.to_le_bytes());
        v.extend_from_slice(&self.supported().to_le_bytes());
        v.extend_from_slice(&self.settings.to_le_bytes());
        v.extend_from_slice(&self.class_now());
        v.extend_from_slice(&self.name_reply());
        v
    }

    fn supported(&self) -> u32 {
        let mut s = m::SUPPORTED;
        if !self.info.le() {
            s &= !(m::S_LE | m::S_SECURE_CONN);
        }
        if !self.info.ssp() {
            s &= !m::S_SSP;
        }
        s
    }

    /// One management command from socket `sock`.
    fn mgmt_command(&mut self, sock: u32, trusted: bool, pkt: &[u8]) {
        self.n.mgmt += 1;
        let Some((op, index, p)) = m::parse(pkt) else {
            let op = u16_at(pkt, 0);
            let index = u16_at(pkt, 2);
            self.mgmt_reply_status(sock, op, index, m::INVALID_PARAMS);
            return;
        };
        if !trusted && !m::read_only(op) {
            self.mgmt_reply_status(sock, op, index, m::PERMISSION_DENIED);
            return;
        }
        let global = matches!(op, m::OP_READ_VERSION | m::OP_READ_COMMANDS | m::OP_READ_INDEX_LIST | m::OP_READ_UNCONF_INDEX_LIST | m::OP_READ_EXT_INDEX_LIST);
        if global {
            if index != m::INDEX_NONE {
                self.mgmt_reply_status(sock, op, index, m::INVALID_INDEX);
                return;
            }
            let d: Vec<u8> = match op {
                m::OP_READ_VERSION => {
                    let mut v = alloc::vec![m::VERSION];
                    v.extend_from_slice(&m::REVISION.to_le_bytes());
                    v
                }
                m::OP_READ_COMMANDS => {
                    let mut v = Vec::new();
                    v.extend_from_slice(&(m::COMMANDS.len() as u16).to_le_bytes());
                    v.extend_from_slice(&(m::EVENTS.len() as u16).to_le_bytes());
                    for c in m::COMMANDS.iter().chain(m::EVENTS.iter()) {
                        v.extend_from_slice(&c.to_le_bytes());
                    }
                    v
                }
                m::OP_READ_INDEX_LIST => {
                    if self.ready() {
                        alloc::vec![1, 0, 0, 0]
                    } else {
                        alloc::vec![0, 0]
                    }
                }
                m::OP_READ_UNCONF_INDEX_LIST => alloc::vec![0, 0],
                _ => {
                    if self.ready() {
                        alloc::vec![1, 0, 0, 0, 0, 1]
                    } else {
                        alloc::vec![0, 0]
                    }
                }
            };
            self.mgmt_complete(sock, op, index, m::SUCCESS, &d);
            return;
        }
        if index != 0 || !self.ready() {
            self.mgmt_reply_status(sock, op, index, m::INVALID_INDEX);
            return;
        }
        let set = |h: &mut Host, bit: u32, on: bool| -> bool {
            let before = h.settings;
            if on {
                h.settings |= bit;
            } else {
                h.settings &= !bit;
            }
            before != h.settings
        };
        let val = p.first().copied().unwrap_or(0xFF);
        let needs_bool = matches!(op, m::OP_SET_POWERED | m::OP_SET_CONNECTABLE | m::OP_SET_FAST_CONNECTABLE | m::OP_SET_BONDABLE | m::OP_SET_LINK_SECURITY | m::OP_SET_SSP | m::OP_SET_LE | m::OP_SET_BREDR);
        if needs_bool && (p.is_empty() || val > 1) {
            self.mgmt_reply_status(sock, op, 0, m::INVALID_PARAMS);
            return;
        }
        match op {
            m::OP_READ_INFO => {
                let d = self.read_info();
                self.mgmt_complete(sock, op, 0, m::SUCCESS, &d);
            }
            m::OP_READ_EXT_INFO => {
                let mut v = Vec::new();
                v.extend_from_slice(&self.info.addr);
                v.push(self.info.hci_ver);
                v.extend_from_slice(&self.info.manufacturer.to_le_bytes());
                v.extend_from_slice(&self.supported().to_le_bytes());
                v.extend_from_slice(&self.settings.to_le_bytes());
                let mut e = Vec::new();
                hci::eir_push(&mut e, 0x0D, &self.class_now());
                let name = self.name.clone();
                hci::eir_push(&mut e, 0x09, &name);
                v.extend_from_slice(&(e.len() as u16).to_le_bytes());
                v.extend_from_slice(&e);
                self.mgmt_complete(sock, op, 0, m::SUCCESS, &v);
            }
            m::OP_SET_POWERED => {
                if self.state == AdState::Init {
                    self.power_wait.push(sock);
                } else {
                    self.set_powered(sock, val == 1);
                }
            }
            m::OP_SET_CONNECTABLE => {
                let mut ch = set(self, m::S_CONNECTABLE, val == 1);
                if val == 0 {
                    ch |= set(self, m::S_DISCOVERABLE, false);
                }
                if ch {
                    if self.powered() {
                        self.write_scan(Why::Reply { sock, op, data: Data::Settings });
                    } else {
                        self.mgmt_reply_data(sock, op, Data::Settings);
                    }
                    self.new_settings(Some(sock));
                } else {
                    self.mgmt_reply_data(sock, op, Data::Settings);
                }
            }
            m::OP_SET_DISCOVERABLE => {
                if p.len() < 3 || val > 2 {
                    self.mgmt_reply_status(sock, op, 0, m::INVALID_PARAMS);
                    return;
                }
                let timeout = u16_at(p, 1);
                if val != 0 && self.settings & m::S_CONNECTABLE == 0 {
                    self.mgmt_reply_status(sock, op, 0, m::REJECTED);
                    return;
                }
                if val == 0 && timeout != 0 {
                    self.mgmt_reply_status(sock, op, 0, m::INVALID_PARAMS);
                    return;
                }
                let ch = set(self, m::S_DISCOVERABLE, val != 0);
                self.disc_timeout = if val != 0 && timeout != 0 { self.now + timeout as u64 * 1000 } else { 0 };
                if ch {
                    if self.powered() {
                        self.write_scan(Why::Reply { sock, op, data: Data::Settings });
                    } else {
                        self.mgmt_reply_data(sock, op, Data::Settings);
                    }
                    self.new_settings(Some(sock));
                } else {
                    self.mgmt_reply_data(sock, op, Data::Settings);
                }
            }
            m::OP_SET_FAST_CONNECTABLE | m::OP_SET_BONDABLE | m::OP_SET_LINK_SECURITY | m::OP_SET_BREDR => {
                let bit = match op {
                    m::OP_SET_FAST_CONNECTABLE => m::S_FAST_CONNECTABLE,
                    m::OP_SET_BONDABLE => m::S_BONDABLE,
                    m::OP_SET_LINK_SECURITY => m::S_LINK_SECURITY,
                    _ => m::S_BREDR,
                };
                if op == m::OP_SET_BREDR && val == 0 {
                    self.mgmt_reply_status(sock, op, 0, m::NOT_SUPPORTED);
                    return;
                }
                let ch = set(self, bit, val == 1);
                self.mgmt_reply_data(sock, op, Data::Settings);
                if ch {
                    self.new_settings(Some(sock));
                }
            }
            m::OP_SET_SSP | m::OP_SET_LE => {
                let (bit, ok) = if op == m::OP_SET_SSP { (m::S_SSP, self.info.ssp()) } else { (m::S_LE, self.info.le()) };
                if !ok {
                    self.mgmt_reply_status(sock, op, 0, m::NOT_SUPPORTED);
                    return;
                }
                let ch = set(self, bit, val == 1);
                if ch && self.powered() {
                    if op == m::OP_SET_SSP {
                        self.cmd(hci::WRITE_SSP_MODE, &[val], Why::Reply { sock, op, data: Data::Settings });
                    } else {
                        self.cmd(hci::WRITE_LE_HOST_SUPPORTED, &[val, 0], Why::Reply { sock, op, data: Data::Settings });
                    }
                } else {
                    self.mgmt_reply_data(sock, op, Data::Settings);
                }
                if ch {
                    self.new_settings(Some(sock));
                }
            }
            m::OP_SET_DEV_CLASS => {
                if p.len() < 2 || p[1] & 3 != 0 || p[0] & 0xE0 != 0 {
                    self.mgmt_reply_status(sock, op, 0, m::INVALID_PARAMS);
                    return;
                }
                self.class[0] = p[1];
                self.class[1] = p[0];
                self.class_changed(sock, op);
            }
            m::OP_ADD_UUID => {
                if p.len() < 17 {
                    self.mgmt_reply_status(sock, op, 0, m::INVALID_PARAMS);
                    return;
                }
                let u: [u8; 16] = bytes(p, 0);
                self.uuids.retain(|x| x.0 != u);
                if self.uuids.len() < 64 {
                    self.uuids.push((u, p[16]));
                }
                self.class_changed(sock, op);
            }
            m::OP_REMOVE_UUID => {
                if p.len() < 16 {
                    self.mgmt_reply_status(sock, op, 0, m::INVALID_PARAMS);
                    return;
                }
                let u: [u8; 16] = bytes(p, 0);
                if u == [0; 16] {
                    self.uuids.clear();
                } else {
                    let before = self.uuids.len();
                    self.uuids.retain(|x| x.0 != u);
                    if before == self.uuids.len() {
                        self.mgmt_reply_status(sock, op, 0, m::INVALID_PARAMS);
                        return;
                    }
                }
                self.class_changed(sock, op);
            }
            m::OP_SET_LOCAL_NAME => {
                if p.len() < 260 {
                    self.mgmt_reply_status(sock, op, 0, m::INVALID_PARAMS);
                    return;
                }
                let n = p[..249].iter().position(|&b| b == 0).unwrap_or(248);
                let s = p[249..260].iter().position(|&b| b == 0).unwrap_or(10);
                self.name = p[..n].to_vec();
                self.short_name = p[249..249 + s].to_vec();
                let reply = self.name_reply();
                if self.powered() {
                    let np = self.name_params();
                    self.cmd(hci::WRITE_LOCAL_NAME, &np, Why::None);
                    if self.info.ssp() {
                        let e = self.eir();
                        self.cmd(hci::WRITE_EIR, &e, Why::Reply { sock, op, data: Data::Name });
                    } else {
                        self.mgmt_reply_data(sock, op, Data::Name);
                    }
                } else {
                    self.mgmt_reply_data(sock, op, Data::Name);
                }
                self.mgmt_event(m::EV_LOCAL_NAME_CHANGED, 0, &reply, Some(sock));
            }
            m::OP_LOAD_LINK_KEYS => {
                let count = u16_at(p, 1) as usize;
                if p.len() < 3 + 25 * count {
                    self.mgmt_reply_status(sock, op, 0, m::INVALID_PARAMS);
                    return;
                }
                self.keys.clear();
                for i in 0..count.min(KEYS_MAX) {
                    let k = &p[3 + 25 * i..3 + 25 * (i + 1)];
                    if k[6] != m::ADDR_BREDR || k[7] == KEY_DEBUG {
                        continue; // (24-T review 1, m1: debug keys are not used)
                    }
                    self.keys.push(LinkKey { addr: bytes(k, 0), ty: k[7], val: bytes(k, 8), pin_len: k[24], bonded: true });
                }
                let n = self.keys.len();
                self.say(alloc::format!("{} link key(s) loaded", n));
                self.mgmt_complete(sock, op, 0, m::SUCCESS, &[]);
            }
            // w25-t: LE keys
            m::OP_LOAD_LONG_TERM_KEYS => self.load_ltks(sock, p),
            m::OP_LOAD_IRKS => self.load_irks(sock, p),
            m::OP_SET_SECURE_CONN => {
                if p.is_empty() || val > 2 {
                    self.mgmt_reply_status(sock, op, 0, m::INVALID_PARAMS);
                    return;
                }
                self.sc_only = val == 2;
                let ch = set(self, m::S_SECURE_CONN, val != 0);
                self.mgmt_reply_data(sock, op, Data::Settings);
                if ch {
                    self.new_settings(Some(sock));
                }
            }
            m::OP_LOAD_CONN_PARAM | m::OP_SET_DEVICE_ID | m::OP_SET_APPEARANCE => {
                self.mgmt_complete(sock, op, 0, m::SUCCESS, &[]);
            }
            m::OP_SET_IO_CAPABILITY => {
                if val > 4 {
                    self.mgmt_reply_status(sock, op, 0, m::INVALID_PARAMS);
                    return;
                }
                self.io_cap = val;
                self.mgmt_complete(sock, op, 0, m::SUCCESS, &[]);
            }
            m::OP_BLOCK_DEVICE | m::OP_UNBLOCK_DEVICE | m::OP_ADD_DEVICE | m::OP_REMOVE_DEVICE | m::OP_CONFIRM_NAME => {
                let Some((a, t)) = m::parse_addr(p) else {
                    self.mgmt_reply_status(sock, op, 0, m::INVALID_PARAMS);
                    return;
                };
                if op == m::OP_CONFIRM_NAME {
                    let known = p.get(7).copied().unwrap_or(1) != 0;
                    if let Some(d) = self.devices.iter_mut().find(|d| d.addr == a && d.ty == t) {
                        d.name_known = known;
                    }
                }
                // w25-t: the accept list (BR/EDR, action 1 "allow incoming connection")
                let before = self.accept_list.len();
                if op == m::OP_ADD_DEVICE && t == m::ADDR_BREDR && p.get(7) == Some(&1) && !self.accept_list.contains(&a) && self.accept_list.len() < KEYS_MAX {
                    self.accept_list.push(a);
                }
                if op == m::OP_REMOVE_DEVICE {
                    if a == [0; 6] {
                        self.accept_list.clear();
                    } else {
                        self.accept_list.retain(|x| *x != a);
                    }
                }
                if (before == 0) != self.accept_list.is_empty() && self.powered() {
                    self.write_scan(Why::None);
                }
                // w25-t: LE auto-connect (action 2; 0 and 1 are not auto-connect for LE)
                if t != m::ADDR_BREDR && (op == m::OP_ADD_DEVICE || op == m::OP_REMOVE_DEVICE) {
                    if op == m::OP_REMOVE_DEVICE && a == [0; 6] {
                        self.le_auto.clear();
                    } else {
                        self.le_auto.retain(|x| *x != (a, t));
                    }
                    if op == m::OP_ADD_DEVICE && p.get(7) == Some(&2) && self.le_auto.len() < KEYS_MAX {
                        self.le_auto.push((a, t));
                    }
                    self.le_bg_scan();
                }
                self.mgmt_complete(sock, op, 0, m::SUCCESS, &m::addr_info(&a, t));
            }
            m::OP_GET_CONNECTIONS => {
                let up: Vec<[u8; 7]> = self.conns.iter().filter(|c| c.up).map(Self::conn_ai).collect();
                let mut v = Vec::from(&(up.len() as u16).to_le_bytes()[..]);
                for a in up {
                    v.extend_from_slice(&a);
                }
                self.mgmt_complete(sock, op, 0, m::SUCCESS, &v);
            }
            m::OP_GET_CONN_INFO => {
                let Some((a, t)) = m::parse_addr(p) else {
                    self.mgmt_reply_status(sock, op, 0, m::INVALID_PARAMS);
                    return;
                };
                let mut v = Vec::from(&m::addr_info(&a, t)[..]);
                let up = self.conns.iter().any(|c| c.up && c.addr == a && (c.le == (t != m::ADDR_BREDR)));
                v.extend_from_slice(&[0, 0, 0]);
                self.mgmt_complete(sock, op, 0, if up { m::SUCCESS } else { m::NOT_CONNECTED }, &v);
            }
            m::OP_DISCONNECT => {
                let Some((a, t)) = m::parse_addr(p) else {
                    self.mgmt_reply_status(sock, op, 0, m::INVALID_PARAMS);
                    return;
                };
                let ai = m::addr_info(&a, t);
                match self.conns.iter().position(|c| c.up && c.addr == a && (c.le == (t != m::ADDR_BREDR))) {
                    Some(i) => {
                        self.conns[i].disc_reply.push(sock);
                        let h = self.conns[i].handle;
                        let mut q = Vec::from(&h.to_le_bytes()[..]);
                        q.push(hci::ERR_REMOTE_USER_TERM);
                        self.cmd(hci::DISCONNECT, &q, Why::None);
                    }
                    None => self.mgmt_complete(sock, op, 0, m::NOT_CONNECTED, &ai),
                }
            }
            m::OP_START_DISCOVERY | m::OP_START_SERVICE_DISCOVERY => self.start_discovery(sock, op, val),
            m::OP_STOP_DISCOVERY => self.stop_discovery(sock, val),
            m::OP_PAIR_DEVICE => self.pair(sock, p),
            m::OP_CANCEL_PAIR_DEVICE => {
                let Some((a, t)) = m::parse_addr(p) else {
                    self.mgmt_reply_status(sock, op, 0, m::INVALID_PARAMS);
                    return;
                };
                let ai = m::addr_info(&a, t);
                let found = self.conns.iter().position(|c| c.addr == a && c.pairing.is_some_and(|x| x.sock.is_some()));
                match found {
                    Some(i) => {
                        let orig = self.conns[i].pairing.take().and_then(|x| x.sock);
                        if let Some(o) = orig {
                            self.mgmt_complete(o, m::OP_PAIR_DEVICE, 0, m::CANCELLED, &ai);
                        }
                        if self.conns[i].up {
                            let h = self.conns[i].handle;
                            let mut q = Vec::from(&h.to_le_bytes()[..]);
                            q.push(hci::ERR_REMOTE_USER_TERM);
                            self.cmd(hci::DISCONNECT, &q, Why::None);
                        }
                        self.mgmt_complete(sock, op, 0, m::SUCCESS, &ai);
                    }
                    None => self.mgmt_complete(sock, op, 0, m::INVALID_PARAMS, &ai),
                }
            }
            m::OP_UNPAIR_DEVICE => {
                let Some((a, t)) = m::parse_addr(p) else {
                    self.mgmt_reply_status(sock, op, 0, m::INVALID_PARAMS);
                    return;
                };
                let ai = m::addr_info(&a, t);
                let had = if t == m::ADDR_BREDR {
                    let had = self.keys.iter().any(|k| k.addr == a);
                    self.keys.retain(|k| k.addr != a);
                    had
                } else {
                    // w25-t: an LE device's keys
                    let had = self.ltks.iter().any(|k| k.addr == a) || self.irks.iter().any(|k| k.addr == a);
                    self.ltks.retain(|k| k.addr != a);
                    self.irks.retain(|k| k.addr != a);
                    self.le_auto.retain(|x| x.0 != a);
                    had
                };
                if !had {
                    self.mgmt_complete(sock, op, 0, m::NOT_PAIRED, &ai);
                    return;
                }
                if p.get(7) == Some(&1) {
                    if let Some(h) = self.conns.iter().find(|c| c.up && c.addr == a).map(|c| c.handle) {
                        let mut q = Vec::from(&h.to_le_bytes()[..]);
                        q.push(hci::ERR_REMOTE_USER_TERM);
                        self.cmd(hci::DISCONNECT, &q, Why::None);
                    }
                }
                self.mgmt_complete(sock, op, 0, m::SUCCESS, &ai);
                self.mgmt_event(m::EV_DEVICE_UNPAIRED, 0, &ai, Some(sock));
            }
            m::OP_USER_CONFIRM_REPLY | m::OP_USER_CONFIRM_NEG_REPLY | m::OP_USER_PASSKEY_REPLY | m::OP_USER_PASSKEY_NEG_REPLY | m::OP_PIN_CODE_REPLY | m::OP_PIN_CODE_NEG_REPLY => self.user_answer(sock, op, p),
            _ => self.mgmt_reply_status(sock, op, 0, m::UNKNOWN_COMMAND),
        }
    }

    fn class_changed(&mut self, sock: u32, op: u16) {
        let c = self.class_now();
        if self.powered() {
            self.cmd(hci::WRITE_CLASS_OF_DEV, &c, Why::None);
            if self.info.ssp() {
                let e = self.eir();
                self.cmd(hci::WRITE_EIR, &e, Why::Reply { sock, op, data: Data::Class });
            } else {
                self.mgmt_reply_data(sock, op, Data::Class);
            }
        } else {
            self.mgmt_reply_data(sock, op, Data::Class);
        }
        self.mgmt_event(m::EV_CLASS_OF_DEV_CHANGED, 0, &c, Some(sock));
    }

    /// `bt status`'s text.
    pub fn status_text(&self) -> String {
        let mut s = String::new();
        let st = match self.state {
            AdState::None => "no adapter",
            AdState::Init => "initialising",
            AdState::Ready => "ready",
            AdState::Failed => "failed",
        };
        let _ = writeln!(s, "state: {}{}", st, if self.bus.is_empty() { String::new() } else { alloc::format!(" ({})", self.bus) });
        if self.state == AdState::Ready || self.state == AdState::Init {
            let i = &self.info;
            let _ = writeln!(s, "hci0: address {}, HCI {} rev {:#06x}, LMP {} subversion {:#06x}, manufacturer {}", hci::addr_text(&i.addr), i.hci_ver, i.hci_rev, i.lmp_ver, i.lmp_subver, i.manufacturer);
            let _ = writeln!(s, "  settings {:#x}: {}{}{}{}{}{}", self.settings, if self.powered() { "powered " } else { "off " }, if self.settings & m::S_CONNECTABLE != 0 { "connectable " } else { "" }, if self.settings & m::S_DISCOVERABLE != 0 { "discoverable " } else { "" }, if self.settings & m::S_BONDABLE != 0 { "bondable " } else { "" }, if self.settings & m::S_SSP != 0 { "ssp " } else { "" }, if self.settings & m::S_LE != 0 { "le" } else { "" });
            let name = String::from_utf8_lossy(&self.name);
            let _ = writeln!(s, "  name \"{}\", class {:02x}{:02x}{:02x}, {} link key(s), rfkill {}", name, self.class_now()[2], self.class_now()[1], self.class_now()[0], self.keys.len(), if self.blocked { "soft-blocked" } else { "unblocked" });
            if let Some(d) = self.disc {
                let _ = writeln!(s, "  discovering (type {}, {:?})", d.ty, d.phase);
            }
            for c in &self.conns {
                let _ = writeln!(s, "  link {} handle {:#x} {}{}{}", hci::addr_text(&c.addr), c.handle, if c.up { "up" } else { "connecting" }, if c.authenticated { " authenticated" } else { "" }, if c.encrypted { " encrypted" } else { "" });
            }
            for d in self.devices.iter().take(32) {
                let n = d.name.as_ref().map(|n| String::from_utf8_lossy(n).into_owned()).unwrap_or_default();
                let _ = writeln!(s, "  seen {} type {} rssi {} \"{}\"", hci::addr_text(&d.addr), d.ty, d.rssi, n);
            }
        }
        let n = &self.n;
        let _ = writeln!(s, "counters: {} commands ({} unanswered), {} events, ACL {} out {} in, {} management commands, {} sockets", n.cmds, n.cmd_timeouts, n.events, n.acl_tx, n.acl_rx, n.mgmt, self.socks.len());
        s
    }
}

/// The Bluetooth base UUID (little-endian, as the management protocol carries UUIDs).
const BASE_UUID: [u8; 16] = [0xfb, 0x34, 0x9b, 0x5f, 0x80, 0x00, 0x00, 0x80, 0x00, 0x10, 0x00, 0x00, 0, 0, 0, 0];

fn eir_has(e: &[u8], ty: u8) -> bool {
    let mut at = 0;
    while at + 1 < e.len() {
        let len = e[at] as usize;
        if len == 0 {
            return false;
        }
        if e[at + 1] == ty {
            return true;
        }
        at += 1 + len;
    }
    false
}

/// A monitor channel packet.
pub fn mon_packet(opcode: u16, index: u16, data: &[u8]) -> Vec<u8> {
    let mut v = Vec::with_capacity(6 + data.len());
    v.extend_from_slice(&opcode.to_le_bytes());
    v.extend_from_slice(&index.to_le_bytes());
    v.extend_from_slice(&(data.len() as u16).to_le_bytes());
    v.extend_from_slice(data);
    v
}

/// Errors as `main.rs` answers them.
pub const E_AGAIN: i32 = EAGAIN;
pub const E_BUSY: i32 = EBUSY;
pub const E_IO: i32 = EIO;
// w24-t end
