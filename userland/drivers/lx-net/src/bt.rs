// w24-t begin (the whole file)
//! `AF_BLUETOOTH` sockets (Bluetooth step 1, group 24-T): the Linux side of the Bluetooth
//! service (`bt-hci`, [`ENDPOINT_BT`]), which holds the host stack and each socket's far
//! end. This file only translates the socket calls (`MSG_BT_*` with data in the service's
//! window) and keeps what Linux keeps per socket (type, binding, options).
//!
//! - `BTPROTO_HCI` (`SOCK_RAW`): opened at `bind` with Linux's `struct sockaddr_hci`
//!   (family, device, channel): `HCI_CHANNEL_RAW` (one adapter, or none for the ioctls),
//!   `HCI_CHANNEL_CONTROL` (the management protocol bluetoothd and btmgmt speak; changes need
//!   `CAP_NET_ADMIN`, as on Linux), `HCI_CHANNEL_MONITOR` (`CAP_NET_RAW`, btmon). The
//!   ioctls `HCIGETDEVLIST`, `HCIGETDEVINFO`, `HCIDEVUP`, `HCIDEVDOWN` (`CAP_NET_ADMIN`),
//!   `HCIGETCONNLIST` (none listed); options `HCI_FILTER`, `HCI_DATA_DIR`, `HCI_TIME_STAMP`
//!   (kept, no control messages yet).
//! - `BTPROTO_L2CAP` (`SOCK_SEQPACKET`, `SOCK_STREAM`, `SOCK_DGRAM`): bind / listen / accept /
//!   connect (in the background: `EINPROGRESS`, then writable or `SO_ERROR`), send/receive
//!   one SDU per call (a stream socket keeps the rest of a long one), the options
//!   bluetoothd's btio sets (`BT_SECURITY`, `L2CAP_OPTIONS`, `L2CAP_LM`, `BT_DEFER_SETUP`,
//!   `BT_FLUSHABLE`, `BT_POWER`, `BT_MODE`, `BT_RCVMTU`/`BT_SNDMTU`, `BT_PHY`,
//!   `L2CAP_CONNINFO`).
//! - w25-t: `BTPROTO_RFCOMM` (`SOCK_STREAM`): the same calls with `struct sockaddr_rc`
//!   (family, address, channel); options `RFCOMM_LM`, `RFCOMM_CONNINFO`, `BT_SECURITY`,
//!   `BT_DEFER_SETUP` (as on Linux, the first read of an accepted socket of a deferring
//!   listener returns 0: btio's `bt_io_accept` reads one byte to accept).
//! - Other protocols (SCO, BNEP, HIDP...) are refused with `EPROTONOSUPPORT`
//!   (bluetoothd's plugins for them then stay off).
//!
//! Readiness: the service's doorbell reaches the main thread as [`NOTIFY_LX_BT`]
//! ([`notified`]): `MSG_BT_PENDING` lists the sockets whose bits changed; their readiness
//! words are written and their blocked calls tried again. A restarted service (another
//! instance nonce) leaves the old sockets hung up. No kept state: after a restart of lx-net
//! these sockets fail (bluetoothd restarts).

use alloc::collections::BTreeMap;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU32, AtomicU64, Ordering};

use hydra_rt::protocol::*;
use hydra_rt::{sys, Message, WINDOW_SIZE};

use crate::client::Cx;
use crate::lock::YLock;
use crate::socket::{Out, Prog};

const EPERM: i64 = -1;
const EBADF: i64 = -9;
const EAGAIN: i64 = -11;
const EFAULT: i64 = -14;
const ENODEV: i64 = -19;
const EINVAL: i64 = -22;
const ENOTTY: i64 = -25;
const EPIPE: i64 = -32;
const ENOTSOCK: i64 = -88;
const EPROTONOSUPPORT: i64 = -93;
const ESOCKTNOSUPPORT: i64 = -94;
const EOPNOTSUPP: i64 = -95;
const ENOPROTOOPT: i64 = -92;
const EISCONN: i64 = -106;
const ENOTCONN: i64 = -107;
const EINPROGRESS: i64 = -115;
const EALREADY: i64 = -114;

const AF_BLUETOOTH: u16 = 31;
const BTPROTO_L2CAP: u64 = 0;
const BTPROTO_HCI: u64 = 1;
/// w25-t
const BTPROTO_RFCOMM: u64 = 3;
const SOCK_STREAM: u32 = 1;
const SOCK_DGRAM: u32 = 2;
const SOCK_RAW: u32 = 3;
const SOCK_SEQPACKET: u32 = 5;
const SOCK_NONBLOCK: u32 = 0o4000;
const SOCK_CLOEXEC: u32 = 0o2000000;
const MSG_PEEK: u64 = 2;
const MSG_TRUNC: u64 = 0x20;
const MSG_DONTWAIT: u64 = 0x40;
const CAP_NET_ADMIN: u32 = 12;
const CAP_NET_RAW: u32 = 13;

/// 24-T review 1 (M1): an unprivileged HCI raw socket's filter (`struct hci_ufilter`: type
/// mask, two event mask words, opcode) as Linux's `hci_sec_filter` clamps it: event packets
/// only, the safe events only (the mask is bt-hci's `host::SEC_EVENT_MASK`).
pub fn clamp_filter(f: &mut [u8; 16]) {
    let w = |f: &[u8; 16], i: usize| u32::from_le_bytes([f[i], f[i + 1], f[i + 2], f[i + 3]]);
    let (t, e0, e1) = (w(f, 0) & (1 << 4), w(f, 4) & 0x1000_d9fe, w(f, 8) & 0x0000_b00c);
    f[0..4].copy_from_slice(&t.to_le_bytes());
    f[4..8].copy_from_slice(&e0.to_le_bytes());
    f[8..12].copy_from_slice(&e1.to_le_bytes());
}

const SOL_SOCKET: u64 = 1;
const SOL_HCI: u64 = 0;
const SOL_L2CAP: u64 = 6;
/// w25-t
const SOL_RFCOMM: u64 = 18;
const SOL_BLUETOOTH: u64 = 274;

/// `HCI_CHANNEL_*`, `HCI_DEV_NONE`.
const CH_RAW: u16 = 0;
const CH_USER: u16 = 1;
const CH_MONITOR: u16 = 2;
#[allow(dead_code)]
const CH_CONTROL: u16 = 3;
const DEV_NONE: u16 = 0xFFFF;

/// The HCI ioctls (`_IOW('H', ...)`, `_IOR('H', ...)`).
const HCIDEVUP: u64 = 0x4004_48C9;
const HCIDEVDOWN: u64 = 0x4004_48CA;
const HCIDEVRESET: u64 = 0x4004_48CB;
const HCIGETDEVLIST: u64 = 0x8004_48D2;
const HCIGETDEVINFO: u64 = 0x8004_48D3;
const HCIGETCONNLIST: u64 = 0x8004_48D4;
const HCIGETCONNINFO: u64 = 0x8004_48D5;
const HCIGETAUTHINFO: u64 = 0x8004_48D7;
const HCISETSCAN: u64 = 0x4004_48DD;
const HCIINQUIRY: u64 = 0x8004_48F0;
const FIONREAD: u64 = 0x541B;
/// w25-t: `TIOCOUTQ`: on a Bluetooth socket Linux answers the free room of the send buffer
/// (`sk_sndbuf - sk_wmem_alloc`); PipeWire's A2DP sink takes `SO_SNDBUF` minus it as unsent.
const TIOCOUTQ: u64 = 0x5411;
/// w25-t: the send buffer `SO_SNDBUF` reports.
const SNDBUF: u32 = 212_992;
/// w25-t: `MSG_ERRQUEUE` (no error queue: no transmit timestamps).
const MSG_ERRQUEUE: u64 = 0x2000;
/// w25-t: `SO_TIMESTAMPING` (refused: PipeWire then measures with TIOCOUTQ).
const SO_TIMESTAMPING: u64 = 37;

/// One socket.
struct Bt {
    slot: u32,
    proto: u64,
    ty: u32,
    /// The far end's id in the service (0: none yet, an HCI socket before `bind`).
    far: AtomicU32,
    /// The service instance the far end belongs to.
    nonce: AtomicU64,
    /// Readiness bits the service last gave (`BT_POLL_*`).
    ready: AtomicU32,
    st: YLock<St>,
}

#[derive(Default)]
struct St {
    /// HCI: the bound device and channel.
    hci: Option<(u16, u16)>,
    filter: Option<[u8; 16]>,
    data_dir: u32,
    time_stamp: u32,
    /// L2CAP: a connect runs (blocking calls wait for its end).
    connecting: bool,
    connected: bool,
    listening: bool,
    /// Options as Linux keeps them.
    sec: u8,
    defer: u32,
    flushable: u32,
    power: u8,
    mode: u8,
    imtu: u16,
    /// A stream socket's unread rest of an SDU.
    rest: Vec<u8>,
    /// w25-t: accepted from a listener with `BT_DEFER_SETUP`: the first read returns 0.
    deferred: bool,
    /// The service went (or restarted): every call fails.
    dead: bool,
    shut: bool,
}

static SOCKS: YLock<BTreeMap<u32, Arc<Bt>>> = YLock::new(BTreeMap::new());
/// The service's window (attached on first use) and the lock its users take.
static WIN: AtomicU64 = AtomicU64::new(0);
static CALL: YLock<()> = YLock::new(());
/// The service instance last seen (its sockets are the live ones).
static NONCE: AtomicU64 = AtomicU64::new(0);

fn sock_of(slot: u32) -> Option<Arc<Bt>> {
    SOCKS.lock().get(&slot).cloned()
}

fn window() -> Option<&'static mut [u8]> {
    let mut b = WIN.load(Ordering::Acquire);
    if b == 0 {
        b = sys::svc_attach(ENDPOINT_BT).ok()?;
        WIN.store(b, Ordering::Release);
    }
    // SAFETY: the service's window, mapped for this process's life
    Some(unsafe { core::slice::from_raw_parts_mut(b as *mut u8, WINDOW_SIZE) })
}

/// One request to the service with `input` at the start of its window; `out` bytes of the
/// window copied back. The reply's words, or a negative errno (`ENODEV`: no service).
fn req(label: u32, args: [u64; 4], input: &[u8], out: usize) -> Result<([u64; 4], Vec<u8>), i64> {
    let _g = CALL.lock();
    let w = window().ok_or(ENODEV)?;
    if input.len() > WINDOW_SIZE / 2 {
        return Err(EINVAL);
    }
    w[..input.len()].copy_from_slice(input);
    let r = sys::svc_call(ENDPOINT_BT, Message::new(label as u64, args), 300).map_err(|_| ENODEV)?;
    if r.label != MSG_BT_REPLY as u64 {
        return Err(ENODEV);
    }
    let data = w[..out.min(WINDOW_SIZE / 2)].to_vec();
    Ok((r.args, data))
}

/// A request that names socket `s`: the readiness in its answer is kept.
fn sreq(s: &Bt, label: u32, args: [u64; 4], input: &[u8], out: usize) -> Result<([u64; 4], Vec<u8>), i64> {
    let r = req(label, args, input, out)?;
    s.ready.store(r.0[3] as u32, Ordering::Release);
    Ok(r)
}

fn errno(v: u64) -> Option<i64> {
    let e = v as i64;
    (e < 0).then_some(e)
}

/// `socket(AF_BLUETOOTH, type, protocol)`.
pub fn socket(cx: &Cx) -> i64 {
    let ty = cx.args[1] as u32 & 0xF;
    let proto = cx.args[2];
    match proto {
        BTPROTO_HCI if ty != SOCK_RAW => return ESOCKTNOSUPPORT,
        BTPROTO_HCI => {}
        BTPROTO_L2CAP if matches!(ty, SOCK_SEQPACKET | SOCK_STREAM | SOCK_DGRAM) => {}
        BTPROTO_L2CAP if ty == SOCK_RAW && !crate::inet::cap_over(cx, CAP_NET_RAW, 0) => return EPERM,
        BTPROTO_L2CAP => return ESOCKTNOSUPPORT,
        BTPROTO_RFCOMM if ty == SOCK_STREAM => {}
        BTPROTO_RFCOMM => return ESOCKTNOSUPPORT,
        _ => return EPROTONOSUPPORT,
    }
    let mut far = 0u32;
    let mut nonce = 0u64;
    let mut ready = BT_POLL_OUT as u32;
    if proto != BTPROTO_HCI {
        let flags = (crate::inet::cap_over(cx, CAP_NET_ADMIN, 0) as u64) * BT_F_ADMIN | (crate::inet::cap_over(cx, CAP_NET_RAW, 0) as u64) * BT_F_RAW;
        let kind = if proto == BTPROTO_RFCOMM { BT_K_RFCOMM } else { BT_K_L2CAP };
        match req(MSG_BT_OPEN, [kind, ty as u64, flags, cx.c.tgid], &[], 0) {
            Ok((a, _)) => match errno(a[0]) {
                Some(e) => return e,
                None => {
                    far = a[1] as u32;
                    nonce = a[2];
                    ready = a[3] as u32;
                    NONCE.store(nonce, Ordering::Release);
                }
            },
            // (no Bluetooth service: as Linux without the bluetooth module)
            Err(_) => return -97,
        }
    } else if window().is_none() {
        return -97;
    }
    let slot = match crate::obj::alloc(LX_OBJ_KIND_BT) {
        Ok(s) => s,
        Err(e) => {
            if far != 0 {
                let _ = req(MSG_BT_CLOSE, [far as u64, 0, 0, 0], &[], 0);
            }
            return e;
        }
    };
    let s = Arc::new(Bt { slot, proto, ty, far: AtomicU32::new(far), nonce: AtomicU64::new(nonce), ready: AtomicU32::new(ready), st: YLock::new(St { power: 1, flushable: 1, sec: 1, ..St::default() }) });
    SOCKS.lock().insert(slot, s.clone());
    crate::obj::set_ready(slot, ready & 0x1D, 0);
    let name = alloc::format!("socket:[{}]", 0x5_0000 + slot);
    match crate::obj::install(cx, slot, LX_OBJ_KIND_BT, cx.args[1] as u32 & (SOCK_NONBLOCK | SOCK_CLOEXEC), 0o140777, cx.c.euid, cx.c.egid, name.as_bytes()) {
        Ok(fd) => fd,
        Err(e) => {
            closed(slot);
            crate::obj::set_ready(slot, 0, 0);
            crate::obj::free(slot);
            e
        }
    }
}

/// The last descriptor of slot `slot` went.
pub fn closed(slot: u32) {
    let Some(s) = SOCKS.lock().remove(&slot) else { return };
    let far = s.far.swap(0, Ordering::AcqRel);
    if far != 0 && s.nonce.load(Ordering::Acquire) == NONCE.load(Ordering::Acquire) {
        let _ = req(MSG_BT_CLOSE, [far as u64, 0, 0, 0], &[], 0);
    }
}

/// Writes slot `slot`'s readiness word.
pub fn refresh(slot: u32, event: bool) {
    let Some(s) = sock_of(slot) else { return };
    let st = s.st.lock();
    let mut bits = if st.dead { 0x18 } else { s.ready.load(Ordering::Acquire) & 0x1D };
    if s.far.load(Ordering::Acquire) == 0 && !st.dead {
        bits = 0x4; // (an HCI socket not bound yet: writable, nothing to read)
    }
    if !st.rest.is_empty() {
        bits |= 0x1;
    }
    drop(st);
    crate::obj::set_ready_ev(slot, bits, 0, event);
}

/// The service's doorbell (the main thread): the sockets whose readiness changed get their
/// words and their waiters tried again; a service that went or restarted hangs them up.
pub fn notified() {
    let mut slots = Vec::new();
    for _ in 0..16 {
        let r = req(MSG_BT_PENDING, [512, 0, 0, 0], &[], 512 * 8);
        let (a, data) = match r {
            Ok(x) => x,
            Err(_) => {
                slots.extend(hang_up_all(None));
                break;
            }
        };
        let nonce = a[1];
        let old = NONCE.swap(nonce, Ordering::AcqRel);
        if old != 0 && old != nonce {
            slots.extend(hang_up_all(Some(nonce)));
        }
        let n = (a[0] as usize).min(512);
        let map: BTreeMap<u32, Arc<Bt>> = SOCKS.lock().values().filter(|s| s.nonce.load(Ordering::Relaxed) == nonce && s.far.load(Ordering::Relaxed) != 0).map(|s| (s.far.load(Ordering::Relaxed), s.clone())).collect();
        for i in 0..n {
            let id = u32::from_le_bytes([data[i * 8], data[i * 8 + 1], data[i * 8 + 2], data[i * 8 + 3]]);
            let bits = u32::from_le_bytes([data[i * 8 + 4], data[i * 8 + 5], data[i * 8 + 6], data[i * 8 + 7]]);
            if let Some(s) = map.get(&id) {
                s.ready.store(bits, Ordering::Release);
                slots.push(s.slot);
            }
        }
        if n < 512 {
            break;
        }
    }
    slots.sort_unstable();
    slots.dedup();
    crate::socket::wake(&slots);
}

/// Marks every socket of another instance than `keep` (all with `None`) dead.
fn hang_up_all(keep: Option<u64>) -> Vec<u32> {
    let all: Vec<Arc<Bt>> = SOCKS.lock().values().cloned().collect();
    let mut v = Vec::new();
    for s in all {
        let n = s.nonce.load(Ordering::Acquire);
        if keep.is_some_and(|k| n == k || s.far.load(Ordering::Acquire) == 0) {
            continue;
        }
        let mut st = s.st.lock();
        if !st.dead {
            st.dead = true;
            v.push(s.slot);
        }
    }
    v
}

fn put_addr(cx: &Cx, addr: u64, lenp: u64, data: &[u8]) -> i64 {
    if addr == 0 || lenp == 0 {
        return 0;
    }
    let cap = match cx.copy_in(lenp, 4) {
        Ok(v) => u32::from_le_bytes(v[..4].try_into().unwrap()) as usize,
        Err(e) => return e,
    };
    if cx.copy_out_any(addr, &data[..cap.min(data.len())]).is_err() || cx.copy_out(lenp, &(data.len() as u32).to_le_bytes()).is_err() {
        return EFAULT;
    }
    0
}

fn iovecs(cx: &Cx, msg: &[u8]) -> Result<Vec<(u64, usize)>, i64> {
    let iov = Cx::u64_at(msg, 16);
    let n = (Cx::u64_at(msg, 24) as usize).min(64);
    let raw = cx.copy_in_any(iov, n * 16)?;
    Ok(raw.chunks(16).map(|c| (Cx::u64_at(c, 0), Cx::u64_at(c, 8) as usize)).collect())
}

fn sockaddr_hci(dev: u16, ch: u16) -> [u8; 6] {
    let mut b = [0u8; 6];
    b[0..2].copy_from_slice(&AF_BLUETOOTH.to_le_bytes());
    b[2..4].copy_from_slice(&dev.to_le_bytes());
    b[4..6].copy_from_slice(&ch.to_le_bytes());
    b
}

fn put_int(cx: &Cx, val: u64, lenp: u64, v: &[u8]) -> i64 {
    let cap = match cx.copy_in(lenp, 4) {
        Ok(b) => u32::from_le_bytes(b[..4].try_into().unwrap()) as usize,
        Err(e) => return e,
    };
    let n = cap.min(v.len());
    if cx.copy_out(val, &v[..n]).is_err() || cx.copy_out(lenp, &(n as u32).to_le_bytes()).is_err() {
        return EFAULT;
    }
    0
}

fn get_u32(cx: &Cx, val: u64, len: u64) -> Result<u32, i64> {
    let d = cx.copy_in(val, (len as usize).clamp(1, 4))?;
    let mut b = [0u8; 4];
    b[..d.len()].copy_from_slice(&d);
    Ok(u32::from_le_bytes(b))
}

/// Linux's `L2CAP_LM_*` bits of a security level.
fn lm_of(sec: u8) -> u32 {
    match sec {
        0 | 1 => 0x02,
        2 => 0x02 | 0x04,
        _ => 0x02 | 0x04 | 0x20,
    }
}

impl Bt {
    fn far(&self) -> u32 {
        self.far.load(Ordering::Acquire)
    }

    /// w25-t: the size of this protocol's socket address (`sockaddr_l2` or `sockaddr_rc`).
    fn addr_len(&self) -> usize {
        if self.proto == BTPROTO_RFCOMM { 10 } else { 14 }
    }

    fn ctl(&self, op: u64, arg: u64, input: &[u8], out: usize) -> Result<([u64; 4], Vec<u8>), i64> {
        let r = sreq(self, MSG_BT_CTL, [self.far() as u64, op, arg, 0], input, out)?;
        match errno(r.0[0]) {
            Some(e) => Err(e),
            None => Ok(r),
        }
    }

    /// Sends the L2CAP options to the far end.
    fn push_opts(&self, st: &St) {
        if self.far() == 0 {
            return;
        }
        let mut b = [0u8; 6];
        b[0..2].copy_from_slice(&st.imtu.to_le_bytes());
        b[4] = st.sec;
        b[5] = st.mode;
        let _ = self.ctl(BT_OP_L2_OPTS, 1, &b, 0);
    }

    fn bind(&self, cx: &Cx) -> i64 {
        let len = (cx.args[2] as usize).min(32);
        let a = match cx.copy_in(cx.args[1], len) {
            Ok(v) => v,
            Err(e) => return e,
        };
        if a.len() < 2 || u16::from_le_bytes([a[0], a[1]]) != AF_BLUETOOTH {
            return EINVAL;
        }
        if self.proto == BTPROTO_HCI {
            if a.len() < 6 {
                return EINVAL;
            }
            let (dev, ch) = (u16::from_le_bytes([a[2], a[3]]), u16::from_le_bytes([a[4], a[5]]));
            let mut st = self.st.lock();
            if st.hci.is_some() {
                return EALREADY;
            }
            if ch == CH_USER {
                return EOPNOTSUPP;
            }
            let flags = (crate::inet::cap_over(cx, CAP_NET_ADMIN, 0) as u64) * BT_F_ADMIN | (crate::inet::cap_over(cx, CAP_NET_RAW, 0) as u64) * BT_F_RAW;
            if ch == CH_MONITOR && !crate::inet::cap_over(cx, CAP_NET_RAW, 0) {
                return EPERM;
            }
            let (r, _) = match req(MSG_BT_OPEN, [BT_K_HCI, dev as u64 | (ch as u64) << 16, flags, cx.c.tgid], &[], 0) {
                Ok(x) => x,
                Err(e) => return e,
            };
            if let Some(e) = errno(r[0]) {
                return e;
            }
            self.far.store(r[1] as u32, Ordering::Release);
            self.nonce.store(r[2], Ordering::Release);
            NONCE.store(r[2], Ordering::Release);
            self.ready.store(r[3] as u32, Ordering::Release);
            st.hci = Some((dev, ch));
            if let Some(f) = st.filter {
                let _ = self.ctl(BT_OP_HCI_FILTER, 1, &f, 0);
            }
            return 0;
        }
        if a.len() < 9 {
            return EINVAL;
        }
        let mut sa = [0u8; 14];
        let n = a.len().min(14);
        sa[..n].copy_from_slice(&a[..n]);
        match self.ctl(BT_OP_L2_BIND, 0, &sa, 0) {
            Ok(_) => 0,
            Err(e) => e,
        }
    }

    fn connect(&self, cx: &Cx, prog: &mut Prog) -> Out {
        if self.proto == BTPROTO_HCI {
            return Out::Done(EOPNOTSUPP);
        }
        {
            let st = self.st.lock();
            if st.connected {
                return Out::Done(EISCONN);
            }
            if st.connecting {
                drop(st);
                return self.connect_wait(cx, prog);
            }
        }
        let a = match cx.copy_in(cx.args[1], (cx.args[2] as usize).min(14)) {
            Ok(v) => v,
            Err(e) => return Out::Done(e),
        };
        if a.len() < 10 || u16::from_le_bytes([a[0], a[1]]) != AF_BLUETOOTH {
            return Out::Done(EINVAL);
        }
        let mut sa = [0u8; 14];
        sa[..a.len()].copy_from_slice(&a);
        match self.ctl(BT_OP_L2_CONNECT, 0, &sa, 0) {
            Ok(_) => {
                self.st.lock().connected = true;
                Out::Done(0)
            }
            Err(EINPROGRESS) => {
                self.st.lock().connecting = true;
                if cx.nonblock() {
                    Out::Done(EINPROGRESS)
                } else {
                    self.connect_wait(cx, prog)
                }
            }
            Err(e) => Out::Done(e),
        }
    }

    /// A blocking connect waits for its end.
    fn connect_wait(&self, cx: &Cx, prog: &mut Prog) -> Out {
        let bits = self.ready.load(Ordering::Acquire);
        if bits & BT_POLL_ERR as u32 != 0 || bits & BT_POLL_HUP as u32 != 0 {
            self.st.lock().connecting = false;
            let e = self.take_error();
            return Out::Done(if e != 0 { e } else { -111 });
        }
        if bits & BT_POLL_OUT as u32 != 0 {
            let mut st = self.st.lock();
            st.connecting = false;
            st.connected = true;
            return Out::Done(0);
        }
        if cx.nonblock() {
            return Out::Done(EALREADY);
        }
        prog.on_timeout = EINPROGRESS;
        prog.wait(None)
    }

    /// w25-t: whether the socket is connected; a background connect (EINPROGRESS) that the
    /// service finished (writable, no error) counts from now on. bluetoothd's AVCTP asks
    /// `getpeername` right after poll said writable, without a second `connect`.
    fn settle_connect(&self) -> bool {
        let mut st = self.st.lock();
        if st.connected {
            return true;
        }
        let bits = self.ready.load(Ordering::Acquire);
        if st.connecting && bits & BT_POLL_OUT as u32 != 0 && bits & (BT_POLL_ERR | BT_POLL_HUP) as u32 == 0 {
            st.connecting = false;
            st.connected = true;
            return true;
        }
        false
    }

    fn take_error(&self) -> i64 {
        match self.ctl(BT_OP_ERROR, 0, &[], 0) {
            Ok((a, _)) => -(a[2] as i64),
            Err(e) => e,
        }
    }

    fn accept(&self, cx: &Cx, prog: &mut Prog) -> Out {
        if self.proto == BTPROTO_HCI {
            return Out::Done(EOPNOTSUPP);
        }
        let (r, mut peer) = match self.ctl(BT_OP_L2_ACCEPT, 0, &[], 14) {
            Ok(x) => x,
            Err(EAGAIN) if cx.nonblock() => return Out::Done(EAGAIN),
            Err(EAGAIN) => return prog.wait(None),
            Err(e) => return Out::Done(e),
        };
        let far = r[0] as u32;
        let slot = match crate::obj::alloc(LX_OBJ_KIND_BT) {
            Ok(s) => s,
            Err(e) => {
                let _ = req(MSG_BT_CLOSE, [far as u64, 0, 0, 0], &[], 0);
                return Out::Done(e);
            }
        };
        peer.truncate(self.addr_len());
        let (imtu, sec, deferred) = {
            let st = self.st.lock();
            (st.imtu, st.sec, st.defer != 0)
        };
        let s = Arc::new(Bt {
            slot,
            proto: self.proto,
            ty: self.ty,
            far: AtomicU32::new(far),
            nonce: AtomicU64::new(self.nonce.load(Ordering::Acquire)),
            ready: AtomicU32::new(BT_POLL_OUT as u32),
            st: YLock::new(St { power: 1, flushable: 1, sec, imtu, connected: true, deferred, ..St::default() }),
        });
        SOCKS.lock().insert(slot, s);
        refresh(slot, false);
        let flags = if cx.nr == 288 { cx.args[3] as u32 & (SOCK_NONBLOCK | SOCK_CLOEXEC) } else { 0 };
        let name = alloc::format!("socket:[{}]", 0x5_0000 + slot);
        let fd = match crate::obj::install(cx, slot, LX_OBJ_KIND_BT, flags, 0o140777, cx.c.euid, cx.c.egid, name.as_bytes()) {
            Ok(fd) => fd,
            Err(e) => {
                closed(slot);
                crate::obj::set_ready(slot, 0, 0);
                crate::obj::free(slot);
                return Out::Done(e);
            }
        };
        let _ = put_addr(cx, cx.args[1], cx.args[2], &peer);
        Out::Done(fd)
    }

    /// Sends one packet.
    fn send(&self, cx: &Cx, data: &[u8], flags: u64, prog: &mut Prog) -> Out {
        if self.st.lock().dead {
            return Out::Done(EPIPE);
        }
        if self.far() == 0 {
            return Out::Done(if self.proto == BTPROTO_HCI { EBADF } else { ENOTCONN });
        }
        if data.len() > WINDOW_SIZE / 2 {
            return Out::Done(-90);
        }
        match sreq(self, MSG_BT_SEND, [self.far() as u64, data.len() as u64, 0, 0], data, 0) {
            Ok((a, _)) => match errno(a[0]) {
                Some(EAGAIN) if cx.nonblock() || flags & MSG_DONTWAIT != 0 => Out::Done(EAGAIN),
                Some(EAGAIN) => prog.wait(None),
                Some(e) => Out::Done(e),
                None => Out::Done(a[0] as i64),
            },
            Err(e) => Out::Done(e),
        }
    }

    /// The next packet (or a stream socket's bytes): `Ok(Some((bytes, whole length)))`.
    fn recv(&self, cx: &Cx, cap: usize, flags: u64) -> Result<Option<(Vec<u8>, usize)>, i64> {
        if flags & MSG_ERRQUEUE != 0 {
            return Err(EAGAIN); // (w25-t: the error queue is always empty)
        }
        let peek = flags & MSG_PEEK != 0;
        {
            let mut st = self.st.lock();
            if !st.rest.is_empty() {
                let n = cap.min(st.rest.len());
                let d = st.rest[..n].to_vec();
                if !peek {
                    st.rest.drain(..n);
                }
                return Ok(Some((d, n)));
            }
            if st.dead {
                return Ok(Some((Vec::new(), 0)));
            }
            if st.deferred {
                // w25-t: Linux accepts a deferred channel at its first read, which returns 0
                if !peek {
                    st.deferred = false;
                }
                return Ok(Some((Vec::new(), 0)));
            }
        }
        if self.far() == 0 {
            return Err(if self.proto == BTPROTO_HCI { EBADF } else { ENOTCONN });
        }
        let stream = self.ty == SOCK_STREAM;
        let want = if stream { WINDOW_SIZE / 2 } else { cap.min(WINDOW_SIZE / 2) };
        let (a, d) = sreq(self, MSG_BT_RECV, [self.far() as u64, want as u64, peek as u64, 0], &[], want)?;
        if let Some(e) = errno(a[0]) {
            if e == EAGAIN && !(cx.nonblock() || flags & MSG_DONTWAIT != 0) {
                return Ok(None);
            }
            return Err(e);
        }
        let n = a[0] as usize;
        let whole = a[1] as usize;
        let mut d = d;
        d.truncate(n);
        if stream && d.len() > cap {
            let rest = d.split_off(cap);
            if !peek {
                self.st.lock().rest = rest;
            }
            let l = d.len();
            return Ok(Some((d, l)));
        }
        let l = if stream { d.len() } else { whole };
        if d.len() > cap {
            d.truncate(cap);
        }
        Ok(Some((d, l)))
    }

    fn name(&self, cx: &Cx, peer: bool) -> i64 {
        if self.proto == BTPROTO_HCI {
            if peer {
                return EOPNOTSUPP;
            }
            let (dev, ch) = self.st.lock().hci.unwrap_or((DEV_NONE, CH_RAW));
            return put_addr(cx, cx.args[1], cx.args[2], &sockaddr_hci(dev, ch));
        }
        if peer && !self.settle_connect() {
            return ENOTCONN;
        }
        match self.ctl(BT_OP_L2_NAME, peer as u64, &[], 14) {
            Ok((_, d)) => put_addr(cx, cx.args[1], cx.args[2], &d[..self.addr_len()]),
            Err(e) => e,
        }
    }

    fn getsockopt(&self, cx: &Cx) -> i64 {
        let (level, opt, val, lenp) = (cx.args[1], cx.args[2], cx.args[3], cx.args[4]);
        let st = self.st.lock();
        let v: Vec<u8> = match (level, opt) {
            (SOL_SOCKET, 4) => {
                drop(st);
                let e = if self.far() != 0 { self.take_error() } else { 0 };
                return put_int(cx, val, lenp, &((-e) as i32).to_le_bytes());
            }
            (SOL_SOCKET, 3) => self.ty.to_le_bytes().to_vec(),
            (SOL_SOCKET, 39) => (AF_BLUETOOTH as u32).to_le_bytes().to_vec(),
            (SOL_SOCKET, 38) => (self.proto as u32).to_le_bytes().to_vec(),
            (SOL_SOCKET, 7) | (SOL_SOCKET, 8) => SNDBUF.to_le_bytes().to_vec(),
            (SOL_SOCKET, 12) => 0u32.to_le_bytes().to_vec(),
            (SOL_SOCKET, 30) => (st.listening as u32).to_le_bytes().to_vec(),
            (SOL_HCI, 1) if self.proto == BTPROTO_HCI => st.data_dir.to_le_bytes().to_vec(),
            (SOL_HCI, 3) if self.proto == BTPROTO_HCI => st.time_stamp.to_le_bytes().to_vec(),
            (SOL_HCI, 2) if self.proto == BTPROTO_HCI => {
                let f = st.filter;
                drop(st);
                let f = match (f, self.far()) {
                    (_, far) if far != 0 => self.ctl(BT_OP_HCI_FILTER, 0, &[], 16).map(|(_, d)| d).unwrap_or_else(|_| f.unwrap_or([0; 16]).to_vec()),
                    (Some(f), _) => f.to_vec(),
                    (None, _) => alloc::vec![0u8; 16],
                };
                return put_int(cx, val, lenp, &f);
            }
            (SOL_L2CAP, 1) if self.proto == BTPROTO_L2CAP => {
                drop(st);
                let (imtu, omtu, mode) = match self.ctl(BT_OP_L2_OPTS, 0, &[], 6) {
                    Ok((_, d)) => (u16::from_le_bytes([d[0], d[1]]), u16::from_le_bytes([d[2], d[3]]), d[5]),
                    Err(_) => (672, 672, 0),
                };
                let mut b = [0u8; 12];
                b[0..2].copy_from_slice(&omtu.to_le_bytes());
                b[2..4].copy_from_slice(&imtu.to_le_bytes());
                b[4..6].copy_from_slice(&0xFFFFu16.to_le_bytes());
                b[6] = mode;
                b[7] = 1;
                b[8] = 3;
                b[10..12].copy_from_slice(&63u16.to_le_bytes());
                return put_int(cx, val, lenp, &b);
            }
            (SOL_L2CAP, 2) if self.proto == BTPROTO_L2CAP => alloc::vec![0u8; 6],
            (SOL_L2CAP, 3) if self.proto == BTPROTO_L2CAP => lm_of(st.sec).to_le_bytes().to_vec(),
            // w25-t: RFCOMM_CONNINFO, RFCOMM_LM
            (SOL_RFCOMM, 2) if self.proto == BTPROTO_RFCOMM => alloc::vec![0u8; 6],
            (SOL_RFCOMM, 3) if self.proto == BTPROTO_RFCOMM => lm_of(st.sec).to_le_bytes().to_vec(),
            // (w25-t: a connected L2CAP socket's link level and key size, as Linux: GATT
            // reads it to see what an ATT error needs)
            (SOL_BLUETOOTH, 4) if self.proto == BTPROTO_L2CAP && self.far() != 0 => {
                let sec = st.sec;
                drop(st);
                let v = match self.ctl(BT_OP_L2_OPTS, 0, &[], 8) {
                    Ok((_, d)) if d.len() >= 8 && d[6] != 0 => alloc::vec![d[6], d[7]],
                    _ => alloc::vec![sec, 0],
                };
                return put_int(cx, val, lenp, &v);
            }
            (SOL_BLUETOOTH, 4) => alloc::vec![st.sec, 16],
            (SOL_BLUETOOTH, 7) => st.defer.to_le_bytes().to_vec(),
            (SOL_BLUETOOTH, 8) => st.flushable.to_le_bytes().to_vec(),
            (SOL_BLUETOOTH, 9) => alloc::vec![st.power],
            (SOL_BLUETOOTH, 11) => 0x0060u16.to_le_bytes().to_vec(),
            (SOL_BLUETOOTH, 12) | (SOL_BLUETOOTH, 13) if self.proto == BTPROTO_L2CAP => {
                let which = opt;
                drop(st);
                let (imtu, omtu) = match self.ctl(BT_OP_L2_OPTS, 0, &[], 6) {
                    Ok((_, d)) => (u16::from_le_bytes([d[0], d[1]]), u16::from_le_bytes([d[2], d[3]])),
                    Err(_) => (672, 672),
                };
                return put_int(cx, val, lenp, &(if which == 12 { omtu } else { imtu }).to_le_bytes());
            }
            (SOL_BLUETOOTH, 14) => 0x0001u32.to_le_bytes().to_vec(),
            (SOL_BLUETOOTH, 15) => alloc::vec![st.mode],
            _ => return ENOPROTOOPT,
        };
        drop(st);
        put_int(cx, val, lenp, &v)
    }

    fn setsockopt(&self, cx: &Cx) -> i64 {
        let (level, opt, val, len) = (cx.args[1], cx.args[2], cx.args[3], cx.args[4]);
        match (level, opt) {
            (SOL_SOCKET, SO_TIMESTAMPING) => ENOPROTOOPT,
            (SOL_SOCKET, _) => 0,
            (SOL_HCI, 2) if self.proto == BTPROTO_HCI => {
                let d = match cx.copy_in(val, (len as usize).min(16)) {
                    Ok(d) => d,
                    Err(e) => return e,
                };
                let mut f = [0u8; 16];
                f[..d.len()].copy_from_slice(&d);
                if !crate::inet::cap_over(cx, CAP_NET_RAW, 0) {
                    // 24-T review 1 (M1): Linux's hci_sec_filter (the service clamps too)
                    clamp_filter(&mut f);
                }
                self.st.lock().filter = Some(f);
                if self.far() != 0 {
                    if let Err(e) = self.ctl(BT_OP_HCI_FILTER, 1, &f, 0) {
                        return e;
                    }
                }
                0
            }
            (SOL_HCI, 1) | (SOL_HCI, 3) if self.proto == BTPROTO_HCI => match get_u32(cx, val, len) {
                Ok(v) => {
                    let mut st = self.st.lock();
                    if opt == 1 {
                        st.data_dir = v;
                    } else {
                        st.time_stamp = v;
                    }
                    0
                }
                Err(e) => e,
            },
            (SOL_L2CAP, 1) if self.proto == BTPROTO_L2CAP => {
                let d = match cx.copy_in(val, (len as usize).min(12)) {
                    Ok(d) => d,
                    Err(e) => return e,
                };
                if d.len() < 7 {
                    return EINVAL;
                }
                let mut st = self.st.lock();
                st.imtu = u16::from_le_bytes([d[2], d[3]]);
                st.mode = d[6];
                self.push_opts(&st);
                0
            }
            (SOL_L2CAP, 3) | (SOL_RFCOMM, 3) if (level == SOL_L2CAP) == (self.proto == BTPROTO_L2CAP) && self.proto != BTPROTO_HCI => match get_u32(cx, val, len) {
                Ok(lm) => {
                    let mut st = self.st.lock();
                    st.sec = if lm & 0x20 != 0 { 3 } else if lm & 0x04 != 0 { 2 } else { 1 };
                    self.push_opts(&st);
                    0
                }
                Err(e) => e,
            },
            (SOL_BLUETOOTH, 4) => {
                let d = match cx.copy_in(val, (len as usize).clamp(1, 2)) {
                    Ok(d) => d,
                    Err(e) => return e,
                };
                if d[0] > 4 {
                    return EINVAL;
                }
                let mut st = self.st.lock();
                st.sec = d[0].max(1);
                self.push_opts(&st);
                0
            }
            (SOL_BLUETOOTH, 7) | (SOL_BLUETOOTH, 8) => match get_u32(cx, val, len) {
                Ok(v) => {
                    let mut st = self.st.lock();
                    if opt == 7 {
                        st.defer = v;
                    } else {
                        st.flushable = v;
                    }
                    0
                }
                Err(e) => e,
            },
            (SOL_BLUETOOTH, 9) | (SOL_BLUETOOTH, 15) => match cx.copy_in(val, 1) {
                Ok(d) => {
                    let mut st = self.st.lock();
                    if opt == 9 {
                        st.power = d[0];
                    } else {
                        st.mode = d[0];
                        self.push_opts(&st);
                    }
                    0
                }
                Err(e) => e,
            },
            (SOL_BLUETOOTH, 13) if self.proto == BTPROTO_L2CAP => match cx.copy_in(val, 2) {
                Ok(d) => {
                    let mut st = self.st.lock();
                    st.imtu = u16::from_le_bytes([d[0], d[1]]);
                    self.push_opts(&st);
                    0
                }
                Err(e) => e,
            },
            (SOL_BLUETOOTH, 11) | (SOL_BLUETOOTH, 14) => 0,
            _ => ENOPROTOOPT,
        }
    }

    fn ioctl(&self, cx: &Cx) -> i64 {
        let (cmd, arg) = (cx.args[1], cx.args[2]);
        if self.proto != BTPROTO_HCI {
            return match cmd {
                FIONREAD => {
                    let n = self.st.lock().rest.len() as u32;
                    if cx.copy_out(arg, &n.to_le_bytes()).is_err() { EFAULT } else { 0 }
                }
                TIOCOUTQ => {
                    // (packets go to the service at once: the whole buffer is free)
                    if cx.copy_out(arg, &SNDBUF.to_le_bytes()).is_err() { EFAULT } else { 0 }
                }
                _ => ENOTTY,
            };
        }
        let gctl = |op: u64, a: u64, out: usize| -> Result<([u64; 4], Vec<u8>), i64> {
            let r = req(MSG_BT_CTL, [0, op, a, 0], &[], out)?;
            match errno(r.0[0]) {
                Some(e) => Err(e),
                None => Ok(r),
            }
        };
        match cmd {
            HCIGETDEVLIST => {
                let n = match cx.copy_in(arg, 2) {
                    Ok(d) => u16::from_le_bytes([d[0], d[1]]) as u64,
                    Err(e) => return e,
                };
                if n == 0 || n > 16 {
                    return EINVAL;
                }
                match gctl(BT_OP_DEVLIST, n, 4 + 8 * n as usize) {
                    Ok((a, d)) => {
                        let len = (a[1] as usize).min(d.len());
                        let mut out = d[..len].to_vec();
                        out[2..4].fill(0);
                        if cx.copy_out_any(arg, &out).is_err() {
                            return EFAULT;
                        }
                        0
                    }
                    Err(e) => e,
                }
            }
            HCIGETDEVINFO => {
                let id = match cx.copy_in(arg, 2) {
                    Ok(d) => u16::from_le_bytes([d[0], d[1]]) as u64,
                    Err(e) => return e,
                };
                match gctl(BT_OP_DEVINFO, id, 92) {
                    Ok((_, d)) => {
                        if cx.copy_out_any(arg, &d).is_err() {
                            return EFAULT;
                        }
                        0
                    }
                    Err(e) => e,
                }
            }
            HCIDEVUP | HCIDEVDOWN | HCIDEVRESET => {
                if !crate::inet::cap_over(cx, CAP_NET_ADMIN, 0) {
                    return EPERM;
                }
                if cmd == HCIDEVRESET {
                    return 0;
                }
                match gctl(if cmd == HCIDEVUP { BT_OP_DEVUP } else { BT_OP_DEVDOWN }, arg, 0) {
                    Ok(_) => 0,
                    Err(e) => e,
                }
            }
            HCIGETCONNLIST => {
                // struct hci_conn_list_req { u16 dev_id; u16 conn_num; ... }: none listed
                let d = match cx.copy_in(arg, 4) {
                    Ok(d) => d,
                    Err(e) => return e,
                };
                if gctl(BT_OP_DEVINFO, u16::from_le_bytes([d[0], d[1]]) as u64, 0).is_err() {
                    return ENODEV;
                }
                if cx.copy_out(arg + 2, &0u16.to_le_bytes()).is_err() {
                    return EFAULT;
                }
                0
            }
            HCIGETCONNINFO | HCIGETAUTHINFO => ENOTCONN,
            HCISETSCAN | HCIINQUIRY => EOPNOTSUPP,
            FIONREAD => 0,
            _ => ENOTTY,
        }
    }
}

/// One attempt at socket call `cx` on its Bluetooth socket.
pub fn call(cx: &Cx, prog: &mut Prog) -> Out {
    let Some(s) = sock_of(cx.c.obj as u32) else { return Out::Done(EBADF) };
    let a = cx.args;
    let nb = |flags: u64| cx.nonblock() || flags & MSG_DONTWAIT != 0;
    let r = match cx.nr {
        49 => s.bind(cx),
        42 => return s.connect(cx, prog),
        50 => {
            if s.proto == BTPROTO_HCI {
                EOPNOTSUPP
            } else {
                match s.ctl(BT_OP_L2_LISTEN, a[1].min(128), &[], 0) {
                    Ok(_) => {
                        s.st.lock().listening = true;
                        0
                    }
                    Err(e) => e,
                }
            }
        }
        43 | 288 => return s.accept(cx, prog),
        51 => s.name(cx, false),
        52 => s.name(cx, true),
        55 => s.getsockopt(cx),
        54 => s.setsockopt(cx),
        48 => {
            s.st.lock().shut = true;
            if s.proto != BTPROTO_HCI && s.far() != 0 {
                let _ = s.ctl(BT_OP_SHUTDOWN, a[1], &[], 0);
            }
            0
        }
        16 => s.ioctl(cx),
        44 | 1 => {
            let flags = if cx.nr == 44 { a[3] } else { 0 };
            let d = match cx.copy_in_any(a[1], (a[2] as usize).min(WINDOW_SIZE / 2)) {
                Ok(d) => d,
                Err(e) => return Out::Done(e),
            };
            return s.send(cx, &d, flags, prog);
        }
        46 | 20 => {
            let (iovs, flags) = if cx.nr == 46 {
                let msg = match cx.copy_in(a[1], 56) {
                    Ok(m) => m,
                    Err(e) => return Out::Done(e),
                };
                (iovecs(cx, &msg), a[2])
            } else {
                let n = (a[2] as usize).min(64);
                (cx.copy_in_any(a[1], n * 16).map(|raw| raw.chunks(16).map(|c| (Cx::u64_at(c, 0), Cx::u64_at(c, 8) as usize)).collect()), 0)
            };
            let iovs = match iovs {
                Ok(v) => v,
                Err(e) => return Out::Done(e),
            };
            let mut data = Vec::new();
            for (base, len) in iovs {
                if data.len() + len > WINDOW_SIZE / 2 {
                    return Out::Done(-90);
                }
                match cx.copy_in_any(base, len) {
                    Ok(d) => data.extend_from_slice(&d),
                    Err(e) => return Out::Done(e),
                }
            }
            return s.send(cx, &data, flags, prog);
        }
        45 | 0 => {
            let flags = if cx.nr == 45 { a[3] } else { 0 };
            match s.recv(cx, a[2] as usize, flags) {
                Ok(Some((d, whole))) => {
                    if cx.copy_out_any(a[1], &d).is_err() {
                        return Out::Done(EFAULT);
                    }
                    if cx.nr == 45 && a[4] != 0 && s.proto == BTPROTO_HCI {
                        let (dev, ch) = s.st.lock().hci.unwrap_or((DEV_NONE, CH_RAW));
                        let _ = put_addr(cx, a[4], a[5], &sockaddr_hci(dev, ch));
                    }
                    if flags & MSG_TRUNC != 0 {
                        whole as i64
                    } else {
                        d.len() as i64
                    }
                }
                Ok(None) => return prog.wait(None),
                Err(e) => e,
            }
        }
        47 | 299 | 19 => {
            let (iovs, flags, msgp, msg) = if cx.nr == 19 {
                let n = (a[2] as usize).min(64);
                match cx.copy_in_any(a[1], n * 16) {
                    Ok(raw) => (raw.chunks(16).map(|c| (Cx::u64_at(c, 0), Cx::u64_at(c, 8) as usize)).collect::<Vec<_>>(), 0, 0, Vec::new()),
                    Err(e) => return Out::Done(e),
                }
            } else {
                let flags = if cx.nr == 299 { a[3] } else { a[2] };
                let msg = match cx.copy_in(a[1], 56) {
                    Ok(m) => m,
                    Err(e) => return Out::Done(e),
                };
                match iovecs(cx, &msg) {
                    Ok(v) => (v, flags, a[1], msg),
                    Err(e) => return Out::Done(e),
                }
            };
            let cap: usize = iovs.iter().map(|x| x.1).sum();
            let (d, whole) = match s.recv(cx, cap, flags) {
                Ok(Some(x)) => x,
                Ok(None) => {
                    let _ = nb;
                    return prog.wait(None);
                }
                Err(e) => return Out::Done(e),
            };
            let mut done = 0;
            for (base, len) in iovs {
                let n = len.min(d.len() - done);
                if n > 0 && cx.copy_out(base, &d[done..done + n]).is_err() {
                    return Out::Done(EFAULT);
                }
                done += n;
            }
            if cx.nr != 19 {
                let mut msg = msg;
                let name = Cx::u64_at(&msg, 0);
                if name != 0 && s.proto == BTPROTO_HCI && u32::from_le_bytes(msg[8..12].try_into().unwrap()) >= 6 {
                    let (dev, ch) = s.st.lock().hci.unwrap_or((DEV_NONE, CH_RAW));
                    let _ = cx.copy_out(name, &sockaddr_hci(dev, ch));
                    msg[8..12].copy_from_slice(&6u32.to_le_bytes());
                } else {
                    msg[8..12].copy_from_slice(&0u32.to_le_bytes());
                }
                msg[40..48].copy_from_slice(&0u64.to_le_bytes());
                msg[48..52].copy_from_slice(&(if whole > done { MSG_TRUNC as u32 } else { 0 }).to_le_bytes());
                let _ = cx.copy_out(msgp, &msg);
            }
            let r = if flags & MSG_TRUNC != 0 { whole as i64 } else { done as i64 };
            if cx.nr == 299 {
                let _ = cx.copy_out(msgp + 56, &(r as u32).to_le_bytes());
                1
            } else {
                r
            }
        }
        307 => EOPNOTSUPP,
        _ => ENOTSOCK,
    };
    Out::Done(r)
}
// w24-t end
