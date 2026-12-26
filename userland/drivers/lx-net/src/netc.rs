//! net-server's client (wave 5, step 3): linux-server talks to net-server directly
//! (endpoint [`ENDPOINT_NET_SERVER`]), as the kernel's `src/net/client.rs` does for the
//! in-kernel sockets (`lx=kernel`). The protocol is the same (`MSG_NETS_*`):
//!
//! - **Requests** answer at once (never waiting for the network): blocking is ours
//!   ([`crate::socket`] keeps blocked calls pending and retries them on readiness changes).
//! - **Payloads** go through net-server's window, in our part of its data area
//!   ([`NETS_LX_DATA_OFF`]): two regions, each taken by one thread for one request.
//! - **Readiness** is read from the window's readiness table without a call; net-server's
//!   doorbell reaches us as a notification ([`NOTIFY_LX_NET`]) and we take its event ring
//!   with a tail of our own ([`take_events`]).
//! - **A restarted net-server** ([`NOTIFY_LX_NET_GONE`]): its handles mean nothing any more;
//!   [`gen`] counts the instances, and a socket made under an older one is dead.
//!
//! Handles made here carry our client tag ([`NETS_CLIENT_LX`] in linux-server,
//! [`NETS_CLIENT_LXNET`] in lx-net: [`set_tag`]), so that a restarted program can close what
//! its predecessor left ([`reset`]), or keep what it adopts (wave 8: [`reset_keep`]).

use alloc::vec::Vec;
use core::sync::atomic::{AtomicU32, AtomicU64, Ordering};

use hydra_rt::protocol::*;
use hydra_rt::{sys, Message};

pub const ENETDOWN: i64 = -100;
pub const ECONNRESET: i64 = -104;
pub const ECONNREFUSED: i64 = -111;
const EMSGSIZE: i64 = -90;

/// IPv6's `::1`, carried as this IPv4-shaped value (as net-server and the kernel do).
pub const V6_LOOPBACK: [u8; 4] = [0, 0, 0, 1];
/// The card's IPv6 link-local address, carried the same way.
pub const V6_LINKLOCAL: [u8; 4] = [0, 0, 0, 2];

/// Whether `ip` is one of the IPv6 addresses above.
/// w27-m: another IPv6 address on the link (its 16 bytes travel beside the datagram).
#[allow(dead_code)]
pub const V6_WIRE: [u8; 4] = [0, 0, 0, 3];
/// w27-m: an IPv6 multicast group (the destination of a received datagram).
#[allow(dead_code)]
pub const V6_MCAST: [u8; 4] = [0, 0, 0, 4];

pub fn is_v6(ip: [u8; 4]) -> bool {
    ip == V6_LOOPBACK || ip == V6_LINKLOCAL || ip == V6_WIRE || ip == V6_MCAST
}

/// Linux's TCP states as net-server numbers them (`NETS_TCP_*`).
pub const SYN_SENT: u64 = NETS_TCP_SYN_SENT;
pub const CLOSED: u64 = NETS_TCP_CLOSED;

/// net-server's window in our address space (0: not attached yet).
static BASE: AtomicU64 = AtomicU64::new(0);
/// net-server instances seen go away (a socket made under an older count is dead).
static GEN: AtomicU64 = AtomicU64::new(0);
/// Events of net-server's ring taken so far.
static TAIL: AtomicU64 = AtomicU64::new(0);

/// wave8 GX2: net-server's instance epoch (`NETS_ST_EPOCH`; 0 without net-server).
pub fn epoch() -> u64 {
    status(NETS_ST_EPOCH)
}

// wave16 GN begin
/// net-server's interface change count (`NETS_ST_IFACE_SEQ`).
pub fn iface_seq() -> u64 {
    status(NETS_ST_IFACE_SEQ)
}
// wave16 GN end

/// The current net-server instance count (see [`GEN`]).
pub fn gen() -> u64 {
    GEN.load(Ordering::Acquire)
}

/// The window, attached on first use (net-server may start after us).
fn base() -> Option<u64> {
    let b = BASE.load(Ordering::Acquire);
    if b != 0 {
        return Some(b);
    }
    let b = sys::svc_attach(ENDPOINT_NET_SERVER).ok()?;
    BASE.store(b, Ordering::Release);
    Some(b)
}

/// Status word `i` (0 without a window).
fn status(i: usize) -> u64 {
    let Some(b) = base() else { return 0 };
    // SAFETY: the status page lies in the mapped window; only net-server writes it
    unsafe { core::ptr::read_volatile((b as usize + NETS_STATUS_OFF + 8 * i) as *const u64) }
}

/// Readiness word of handle `h` (`None` if it is not published).
fn word(h: u32) -> Option<u64> {
    let b = base()?;
    let slot = (h as usize) & (NETS_SLOTS - 1);
    // SAFETY: the readiness table lies in the mapped window
    let v = unsafe { core::ptr::read_volatile((b as usize + NETS_SOCKS_OFF + 8 * slot) as *const u64) };
    (v as u32 == h).then_some(v)
}

/// The whole readiness word of handle `h` (0: not published), as the kernel's net waits
/// compare it (`LX_OBJ_NETWAIT`).
pub fn word_raw(h: u32) -> u64 {
    word(h).unwrap_or(0)
}

/// Readiness bits (`NETS_R_*`) of a word.
fn bits(w: u64) -> u64 {
    (w >> 32) & 0xFF
}

/// net-server went away (the kernel told us): its handles are dead from now on.
pub fn gone() {
    GEN.fetch_add(1, Ordering::AcqRel);
    TAIL.store(0, Ordering::Release);
    // wave13 GFX: the next net-server gets the virtual links back (from the start)
    JOURNAL.lock().pos = 0;
    REPLAY.store(true, Ordering::Release);
}

// wave13 GFX begin: the virtual network configuration (links, addresses, routes) lives in
// net-server, which keeps no state across a restart; every change made through here is kept in
// a journal and sent again, in order, to the next instance (the same order makes the same
// interface indexes and names). Sockets do not come back: programs make new ones.
#[path = "netjournal.rs"]
pub mod netjournal;
use netjournal::{Entry, Journal};

static JOURNAL: spin::Mutex<Journal> = spin::Mutex::new(Journal { entries: Vec::new(), pos: 0 });
static REPLAY: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);
/// Held through a replay: the other threads wait for it instead of going ahead.
static REPLAYING: spin::Mutex<()> = spin::Mutex::new(());

/// Sends one journal entry (its names put in the data area).
fn send_entry(e: &Entry) -> Result<[u64; 4], i64> {
    send_entry_back(e, None)
}

/// [`send_entry`], copying `n` bytes of the data area back into `back` afterwards (w23-r
/// review 1: the route record net-server wrote back; review 2: and the route a replace
/// replaced after it). The bytes after the data are cleared first.
fn send_entry_back(e: &Entry, back: Option<(&mut Vec<u8>, usize)>) -> Result<[u64; 4], i64> {
    let mut args = e.args;
    match &e.data {
        Some((d, at)) => {
            let reg = Region::take();
            let n = back.as_ref().map_or(d.len(), |b| b.1.max(d.len()));
            reg.bytes()[..d.len()].copy_from_slice(d);
            reg.bytes()[d.len()..n].fill(0);
            args[*at] = reg.off();
            let r = request(e.label, args);
            if let Some((b, _)) = back {
                b.clear();
                b.extend_from_slice(&reg.bytes()[..n]);
            }
            r
        }
        None => request(e.label, args),
    }
}

/// Sends change `label` and keeps it when net-server took it (refused with `ENOBUFS` when the
/// journal is full: a change it could not give back after a restart is not made).
fn change(label: u32, args: [u64; 4], data: Option<(&[u8], usize)>) -> Result<[u64; 4], i64> {
    replay_if_due();
    if !JOURNAL.lock().has_room() {
        hydra_rt::println!("[lx-net] the virtual network journal is full: change refused");
        return Err(-105);
    }
    let e = Entry { label, args, data: data.map(|(d, at)| (d.to_vec(), at)) };
    let ext_route = label == MSG_NETS_ROUTE && args[3] & 2 != 0;
    let mut back = Vec::new();
    let r = send_entry_back(&e, ext_route.then_some((&mut back, 2 * rtrec::ROUTE_RECORD)));
    if let Ok(w) = r {
        let mut e = e;
        if label == MSG_NETS_LINK_ADD {
            // the pair's index (a replay makes the same one) and names
            e.args[3] = w[1];
            let (na, nb) = (name_of(e.args[0] as u32, w[1] as u32), name_of((e.args[1] >> 32) as u32, w[2] as u32));
            let mut names = alloc::vec![0u8; 32];
            names[..na.len().min(15)].copy_from_slice(&na.as_bytes()[..na.len().min(15)]);
            names[16..16 + nb.len().min(15)].copy_from_slice(&nb.as_bytes()[..nb.len().min(15)]);
            e.data = Some((names, 2));
        }
        // w23-r: a replayed extended route is not checked against the cards again (their
        // leases may not be back yet)
        let mut replaced = None;
        if ext_route {
            if let Some((d, _)) = e.data.as_mut() {
                // review 1: the route as net-server kept (or deleted) it, card resolved
                let n = rtrec::ROUTE_RECORD;
                if d.len() == n && back.len() == 2 * n && back[27] & rtrec::R_RESOLVED != 0 {
                    *d = back[..n].to_vec();
                    // review 2: the user route a replace replaced
                    if back[n + 27] & rtrec::R_RESOLVED != 0 {
                        replaced = Some(back[n..].to_vec());
                    }
                }
                if let Some(f) = d.get_mut(27) {
                    *f |= rtrec::R_REPLAY;
                }
            }
        }
        match replaced {
            Some(old) => JOURNAL.lock().push_replacing(e, &old),
            None => JOURNAL.lock().push(e),
        };
    }
    r
}

/// The name of link `index` in namespace `ns` (empty if not found).
fn name_of(ns: u32, index: u32) -> alloc::string::String {
    iflist(ns).into_iter().find(|i| i.index == index).map(|i| i.name).unwrap_or_default()
}

/// Network namespace `ns` is gone (the kernel's `LX_NOTE_NETNS`): net-server drops its stack.
pub fn ns_gone(ns: u32) {
    let e = Entry { label: MSG_NETS_NS_GONE, args: [ns as u64, 0, 0, 0], data: None };
    let _ = send_entry(&e);
    JOURNAL.lock().push(e);
}

/// After a net-server restart, once the new one answers: the journal again, from where a
/// broken-off replay stopped; other threads wait for it.
fn replay_if_due() {
    if !REPLAY.load(Ordering::Acquire) || status(NETS_ST_MAGIC) != NETS_MAGIC {
        return;
    }
    let _g = REPLAYING.lock();
    if !REPLAY.load(Ordering::Acquire) {
        return; // (another thread did it meanwhile)
    }
    let mut j = JOURNAL.lock();
    // w28-v (review 1, K5): the egress policy (kill switch, Tor mode) comes back before
    // anything else is served: a restarted net-server starts without one. Review 2 (V6):
    // before the journal too (its links and routes would carry forwarded traffic first;
    // the record names its interface for the status only)
    let pol = {
        let rec = EGRESS_REC.lock().clone();
        match rec {
            Some(r) => match egress_send(Some(&r)) {
                Err(ENETDOWN) => false,
                Err(e) => {
                    hydra_rt::println!("[lx-net] net-server restarted: the egress policy was refused ({})", e);
                    true
                }
                Ok(_) => {
                    hydra_rt::println!("[lx-net] net-server restarted: the egress policy (kill switch) set again");
                    true
                }
            },
            None => true,
        }
    };
    let done = pol && j.replay(|e| match send_entry(e) {
        Err(ENETDOWN) => Err(true),
        _ => Ok(()),
    });
    if done {
        REPLAY.store(false, Ordering::Release);
        if !j.entries.is_empty() {
            hydra_rt::println!("[lx-net] net-server restarted: {} virtual network changes sent again", j.entries.len());
        }
    }
}
// wave13 GFX end

/// The handles whose readiness changed since the last call, from net-server's event ring;
/// `None` when the ring overflowed (everything may have changed).
pub fn take_events() -> Option<Vec<u32>> {
    let b = base()?;
    let head = status(NETS_ST_EVENT_HEAD);
    let tail = TAIL.swap(head, Ordering::AcqRel);
    if head < tail || head - tail > NETS_EVENTS as u64 {
        return None;
    }
    core::sync::atomic::fence(Ordering::Acquire);
    Some(
        (tail..head)
            // SAFETY: the ring lies in the mapped window
            .map(|n| unsafe { core::ptr::read_volatile((b as usize + NETS_EVENTS_OFF + 4 * (n as usize % NETS_EVENTS)) as *const u32) })
            .collect(),
    )
}

// ----------------------------------------------------------------------
// Our part of the data area
// ----------------------------------------------------------------------

/// Regions of our part of the data area (each one request's payload at a time).
const REGIONS: usize = 2;
/// Bytes per region.
pub const REGION: usize = NETS_LX_DATA_LEN / REGIONS;
/// Regions in use (bit per region).
static BUSY: AtomicU32 = AtomicU32::new(0);

/// A region taken for one request (given back when dropped).
struct Region(usize);

impl Region {
    /// Takes a free region, yielding while both are in use.
    fn take() -> Self {
        loop {
            let b = BUSY.load(Ordering::Acquire);
            if let Some(i) = (0..REGIONS).find(|&i| b & (1 << i) == 0) {
                if BUSY.compare_exchange(b, b | 1 << i, Ordering::AcqRel, Ordering::Acquire).is_ok() {
                    return Region(i);
                }
                continue;
            }
            sys::yield_now();
        }
    }

    /// Its offset in the window (what requests name).
    fn off(&self) -> u64 {
        (NETS_LX_DATA_OFF + self.0 * REGION) as u64
    }

    /// Its bytes (the window must be attached).
    fn bytes(&self) -> &'static mut [u8] {
        let b = BASE.load(Ordering::Acquire) as usize;
        // SAFETY: inside the mapped window, ours alone while taken
        unsafe { core::slice::from_raw_parts_mut((b + self.off() as usize) as *mut u8, REGION) }
    }
}

impl Drop for Region {
    fn drop(&mut self) {
        BUSY.fetch_and(!(1 << self.0), Ordering::AcqRel);
    }
}

// ----------------------------------------------------------------------
// Requests
// ----------------------------------------------------------------------

/// One request: the reply's words, or its negative errno (`ENETDOWN` without net-server).
///
/// wave6 G20: a queued call, no longer a hand-off (wave 5's `SVC_CALL_HANDOFF`): with
/// net-server waiting for requests, the kernel switches straight to it and its answer
/// straight back (the direct path of `SYS_SVC_CALL`), without stopping the other CPUs.
fn request(label: u32, args: [u64; 4]) -> Result<[u64; 4], i64> {
    base().ok_or(ENETDOWN)?;
    match sys::svc_call(ENDPOINT_NET_SERVER, Message::new(label as u64, args), 0) {
        Ok(r) if (r.args[0] as i64) < 0 => Err(r.args[0] as i64),
        Ok(r) => Ok(r.args),
        Err(_) => Err(ENETDOWN),
    }
}

/// wave6 G20: `n` null calls to net-server (its heartbeat), as hand-off calls when
/// `handoff` (wave 5's way), else queued (the direct path); the nanoseconds they took in
/// all, or a negative errno.
pub fn ping_rtt(n: u64, handoff: bool) -> i64 {
    if base().is_none() {
        return ENETDOWN;
    }
    let flags = if handoff { SVC_CALL_HANDOFF } else { 0 };
    let t0 = sys::lx_timer(LX_TIMER_NOW, 0, 0);
    for i in 0..n {
        if let Err(e) = sys::svc_call(ENDPOINT_NET_SERVER, Message::new(MSG_SUPERVISOR_PING as u64, [i, 0, 0, 0]), flags) {
            return e;
        }
    }
    sys::lx_timer(LX_TIMER_NOW, 0, 0) - t0
}

/// A request on handle `h` (in `args[0]`).
fn on(h: u32, label: u32, mut args: [u64; 4]) -> Result<[u64; 4], i64> {
    args[0] = h as u64;
    request(label, args)
}

/// Closes every handle a previous instance of this program left in net-server (at start).
pub fn reset() {
    let _ = request(MSG_NETS_CLIENT_RESET, [tag(), 0, 0, 0]);
}

/// wave8 GX2: the client tag of the handles made here (`NETS_CLIENT_LX` until set).
static TAG: AtomicU64 = AtomicU64::new(NETS_CLIENT_LX);

/// wave8 GX2: this program's client tag (lx-net: [`NETS_CLIENT_LXNET`]), before any request.
pub fn set_tag(tag: u64) {
    TAG.store(tag, Ordering::Release);
}

fn tag() -> u64 {
    TAG.load(Ordering::Acquire)
}

/// wave8 GX2: a restarted lx-net adopted the sockets holding `keep`: every other handle of
/// its tag (what calls in flight at the crash made, what closed meanwhile) is closed; how
/// many, or a negative errno.
pub fn reset_keep(keep: &[u32]) -> i64 {
    if keep.is_empty() {
        return request(MSG_NETS_CLIENT_RESET, [tag(), 0, 0, 0]).map_or_else(|e| e, |r| r[0] as i64);
    }
    if base().is_none() {
        return ENETDOWN;
    }
    let max = REGION / 4;
    if keep.len() > max {
        return EMSGSIZE; // (more than 4096 handles: nothing closed)
    }
    let r = Region::take();
    let b = r.bytes();
    for (i, h) in keep.iter().enumerate() {
        b[4 * i..4 * i + 4].copy_from_slice(&h.to_le_bytes());
    }
    request(MSG_NETS_CLIENT_RESET, [tag(), r.off(), keep.len() as u64, 0]).map_or_else(|e| e, |r| r[0] as i64)
}

// wave13 GFX begin: VNET (net-server stacks per network namespace)
/// One interface of a namespace (`MSG_NETS_IFLIST`).
#[derive(Clone, Debug, Default)]
pub struct IfRec {
    pub index: u32,
    pub flags: u32,
    pub mtu: u32,
    pub peer: u32,
    pub name: alloc::string::String,
    pub mac: [u8; 6],
    pub kind: u32,
    pub addrs: Vec<([u8; 4], u8)>,
    pub rx: (u64, u64),
    pub tx: (u64, u64),
    pub peer_ns: u32,
    /// w26-k: the bridge it is a port of (0: none).
    pub master: u32,
    /// w27-m: its transmit queue length (`IFLA_TXQLEN`, `SIOCGIFTXQLEN`).
    pub txqlen: u32,
}

/// Network namespace `ns`'s interfaces (the loopback first).
pub fn iflist(ns: u32) -> Vec<IfRec> {
    iflist_checked(ns).unwrap_or_default()
}

/// [`iflist`], telling a failure (net-server not there, restarting: `ENETDOWN` or its
/// error) from an empty list (w23-r review 2: a bound device is not "gone" then).
pub fn iflist_checked(ns: u32) -> Result<Vec<IfRec>, i64> {
    if base().is_none() {
        return Err(ENETDOWN);
    }
    replay_if_due();
    let reg = Region::take();
    let cap = (REGION / NETS_IF_RECORD) as u64;
    let r = request(MSG_NETS_IFLIST, [ns as u64, reg.off(), cap, 0])?;
    let w = reg.bytes();
    let u32at = |b: &[u8], o: usize| u32::from_le_bytes(b[o..o + 4].try_into().unwrap());
    let u64at = |b: &[u8], o: usize| u64::from_le_bytes(b[o..o + 8].try_into().unwrap());
    Ok((0..(r[0] as usize).min(cap as usize))
        .map(|i| {
            let b = &w[i * NETS_IF_RECORD..(i + 1) * NETS_IF_RECORD];
            let end = b[16..32].iter().position(|&c| c == 0).unwrap_or(16);
            let n = (u32at(b, 40) as usize).min(4);
            IfRec {
                index: u32at(b, 0),
                flags: u32at(b, 4),
                mtu: u32at(b, 8),
                peer: u32at(b, 12),
                name: alloc::string::String::from_utf8_lossy(&b[16..16 + end]).into_owned(),
                mac: b[32..38].try_into().unwrap(),
                kind: u32at(b, 44),
                addrs: (0..n).map(|k| (ip_of(u32at(b, 48 + k * 8) as u64), u32at(b, 52 + k * 8) as u8)).collect(),
                rx: (u64at(b, 80), u64at(b, 88)),
                tx: (u64at(b, 96), u64at(b, 104)),
                peer_ns: u32at(b, 112),
                master: u32at(b, 116), // w26-k
                // (w27-m: 0 from a net-server before it: Linux's default)
                txqlen: match u32at(b, 120) {
                    0 => 1000,
                    q => q,
                },
            }
        })
        .collect::<Vec<_>>())
}

/// Network namespace `ns`'s routes: (dst, prefix, gateway, link index, flags).
pub fn routes(ns: u32) -> Vec<([u8; 4], u8, [u8; 4], u32, u8)> {
    if base().is_none() {
        return Vec::new();
    }
    let reg = Region::take();
    let cap = (REGION / NETS_ROUTE_RECORD) as u64;
    let Ok(r) = request(MSG_NETS_ROUTES, [ns as u64, reg.off(), cap, 0]) else { return Vec::new() };
    let w = reg.bytes();
    (0..(r[0] as usize).min(cap as usize))
        .map(|i| {
            let b = &w[i * NETS_ROUTE_RECORD..(i + 1) * NETS_ROUTE_RECORD];
            let u = |o: usize| u32::from_le_bytes(b[o..o + 4].try_into().unwrap());
            (ip_of(u(0) as u64), b[12], ip_of(u(4) as u64), u(8), b[13])
        })
        .collect()
}

/// A pair of links: `(ns, name)` and `(peer_ns, peer_name)` (empty names: chosen) ->
/// both indexes.
pub fn link_add(kind: u32, ns: u32, name: &str, peer_ns: u32, peer_name: &str) -> Result<(u32, u32), i64> {
    if base().is_none() {
        return Err(ENETDOWN);
    }
    let reg = Region::take();
    let b = reg.bytes();
    b[..32].fill(0);
    b[..name.len().min(15)].copy_from_slice(&name.as_bytes()[..name.len().min(15)]);
    b[16..16 + peer_name.len().min(15)].copy_from_slice(&peer_name.as_bytes()[..peer_name.len().min(15)]);
    let names = reg.bytes()[..32].to_vec();
    drop(reg);
    change(MSG_NETS_LINK_ADD, [ns as u64, kind as u64 | (peer_ns as u64) << 32, 0, 0], Some((&names, 2))).map(|r| (r[1] as u32, r[2] as u32))
}

/// Link `index` of namespace `ns`: op 1 up/down, 2 move to namespace `v`, 4 MTU.
pub fn link_set(ns: u32, index: u32, op: u64, v: u64) -> Result<(), i64> {
    change(MSG_NETS_LINK_SET, [ns as u64, index as u64, op, v], None).map(|_| ())
}

/// Renames link `index` of namespace `ns`.
pub fn link_rename(ns: u32, index: u32, name: &str) -> Result<(), i64> {
    if base().is_none() {
        return Err(ENETDOWN);
    }
    let reg = Region::take();
    let b = reg.bytes();
    b[..16].fill(0);
    b[..name.len().min(15)].copy_from_slice(&name.as_bytes()[..name.len().min(15)]);
    let n = reg.bytes()[..16].to_vec();
    drop(reg);
    change(MSG_NETS_LINK_SET, [ns as u64, index as u64, 3, 0], Some((&n, 3))).map(|_| ())
}

/// Deletes link `index` (and its peer).
pub fn link_del(ns: u32, index: u32) -> Result<(), i64> {
    change(MSG_NETS_LINK_DEL, [ns as u64, index as u64, 0, 0], None).map(|_| ())
}

/// Adds or deletes an address on link `index`.
pub fn address(ns: u32, index: u32, ip: [u8; 4], prefix: u8, add: bool) -> Result<(), i64> {
    change(MSG_NETS_ADDR, [ns as u64, index as u64, addr(ip) | (prefix as u64) << 32, add as u64], None).map(|_| ())
}

/// Adds or deletes a route (`link` 0: the one reaching the gateway).
pub fn route(ns: u32, dst: [u8; 4], prefix: u8, gw: [u8; 4], link: u32, add: bool) -> Result<(), i64> {
    change(MSG_NETS_ROUTE, [ns as u64, addr(dst) | (prefix as u64) << 32, addr(gw), add as u64 | (link as u64) << 32], None).map(|_| ())
}

// w23-r begin: the routing table (`MSG_NETS_ROUTES2`, extended `MSG_NETS_ROUTE`,
// `MSG_NETS_ROUTE_GET`, `MSG_NETS_SOCK_ROUTE`)
#[path = "../../net-server/src/rtrec.rs"]
pub mod rtrec;
use rtrec::{Rec, ROUTE_RECORD};

/// Network namespace `ns`'s routes, as net-server lists them.
pub fn routes2(ns: u32) -> Vec<Rec> {
    if base().is_none() {
        return Vec::new();
    }
    replay_if_due();
    let reg = Region::take();
    let cap = (REGION / ROUTE_RECORD) as u64;
    let Ok(r) = request(MSG_NETS_ROUTES2, [ns as u64, reg.off(), cap, 0]) else { return Vec::new() };
    let w = reg.bytes();
    (0..(r[0] as usize).min(cap as usize)).filter_map(|i| Rec::parse(&w[i * ROUTE_RECORD..(i + 1) * ROUTE_RECORD])).collect()
}

/// Adds (`add`) or deletes route `r` in namespace `ns` (kept in the journal: a restarted
/// net-server gets it again, then without the checks of the cards).
pub fn route_rec(ns: u32, r: &Rec, add: bool) -> Result<(), i64> {
    let b = r.bytes();
    change(MSG_NETS_ROUTE, [ns as u64, addr(r.dst) | (r.prefix as u64) << 32, 0, add as u64 | 2 | (r.oif as u64) << 32], Some((&b, 2))).map(|_| ())
}

/// What `MSG_NETS_ROUTE_GET` answers.
#[derive(Clone, Copy, Debug, Default)]
pub struct RouteTo {
    /// The interface it leaves by (1: `lo`, a local destination).
    pub oif: u32,
    /// `RTN_*` (2: local).
    pub kind: u8,
    /// Its card has no carrier.
    pub linkdown: bool,
    pub src: [u8; 4],
    /// The gateway (0.0.0.0: on the link).
    pub gw: [u8; 4],
    /// The route that matched (when known).
    pub rec: Option<Rec>,
}

/// The route to `dst` in namespace `ns` from a socket bound to device `oif` (0: none) and
/// address `src` (0.0.0.0: none).
pub fn route_get(ns: u32, dst: [u8; 4], oif: u32, src: [u8; 4]) -> Result<RouteTo, i64> {
    route_get_m(ns, dst, oif, src, 0)
}

/// w28-v: [`route_get`] for packets with firewall mark `mark` (the routing rules).
pub fn route_get_m(ns: u32, dst: [u8; 4], oif: u32, src: [u8; 4], mark: u32) -> Result<RouteTo, i64> {
    base().ok_or(ENETDOWN)?;
    replay_if_due();
    let reg = Region::take();
    reg.bytes()[..ROUTE_RECORD].fill(0);
    let r = request(MSG_NETS_ROUTE_GET, [ns as u64 | (mark as u64) << 32, addr(dst) | (oif as u64) << 32, addr(src), reg.off() + 1])?;
    let rec = Rec::parse(&reg.bytes()[..ROUTE_RECORD]).filter(|x| x.table != 0);
    Ok(RouteTo { oif: r[1] as u32, kind: (r[1] >> 32) as u8, linkdown: (r[1] >> 40) & 1 != 0, src: ip_of(r[2]), gw: ip_of(r[3]), rec })
}

/// The routing hint of UDP or ICMP socket `h`: bound address `src`, bound device `oif`.
pub fn sock_route(h: u32, src: [u8; 4], oif: u32, mark: u32) -> Result<(), i64> {
    let src = if is_v6(src) { [0; 4] } else { src };
    on(h, MSG_NETS_SOCK_ROUTE, [0, addr(src), oif as u64, mark as u64]).map(|_| ()) // (w28-v: the mark)
}

/// The ARP cache: `(address, MAC, interface index)`.
pub fn neighbours() -> Vec<([u8; 4], [u8; 6], u32)> {
    list_in(0, 3)
        .into_iter()
        .map(|r| {
            let m = r[1].to_le_bytes();
            (ip_of(r[0]), [m[0], m[1], m[2], m[3], m[4], m[5]], match r[2] as u32 {
                0 => 2,
                i => i,
            })
        })
        .collect()
}
// w23-r end

/// Whether `ip` is one of namespace `ns`'s own addresses.
pub fn is_local_in(ns: u32, ip: [u8; 4]) -> bool {
    if ns == 0 {
        return is_local(ip) || (ip[0] != 127 && iflist(0).iter().any(|i| i.addrs.iter().any(|a| a.0 == ip)));
    }
    ip[0] == 127 || ip == V6_LOOPBACK || iflist(ns).iter().any(|i| i.addrs.iter().any(|a| a.0 == ip))
}

/// TCP connections of namespace `ns`.
pub fn tcp_list_in(ns: u32) -> Vec<(u32, ([u8; 4], u16), ([u8; 4], u16), u64, usize, usize)> {
    list_in(ns, 0).into_iter().map(|r| (r[0] as u32, (ip_of(r[1] >> 16), r[1] as u16), (ip_of(r[2] >> 16), r[2] as u16), r[3], r[4] as usize, r[5] as usize)).collect()
}

/// Listeners of namespace `ns`.
pub fn listener_list_in(ns: u32) -> Vec<(u32, [u8; 4], u16, usize, usize)> {
    list_in(ns, 1).into_iter().map(|r| (r[0] as u32, ip_of(r[1] >> 16), r[1] as u16, r[2] as usize, r[3] as usize)).collect()
}

/// UDP sockets of namespace `ns`.
pub fn udp_list_in(ns: u32) -> Vec<(u32, u16, usize)> {
    list_in(ns, 2).into_iter().map(|r| (r[0] as u32, r[1] as u16, r[2] as usize)).collect()
}
// wave13 GFX end

/// An address as the protocol carries it.
fn addr(ip: [u8; 4]) -> u64 {
    u32::from_le_bytes(ip) as u64
}

/// The address in a protocol word.
fn ip_of(w: u64) -> [u8; 4] {
    (w as u32).to_le_bytes()
}

// ----------------------------------------------------------------------
// The interface
// ----------------------------------------------------------------------

/// The interface as net-server publishes it.
#[derive(Clone, Copy, Default)]
pub struct Iface {
    pub present: bool,
    pub mac: [u8; 6],
    pub ip: [u8; 4],
    pub mask: [u8; 4],
    pub gateway: [u8; 4],
}

/// The interface (all zero without net-server).
pub fn iface() -> Iface {
    if status(NETS_ST_MAGIC) != NETS_MAGIC {
        return Iface::default();
    }
    let m = status(NETS_ST_MAC).to_le_bytes();
    Iface {
        present: status(NETS_ST_FLAGS) & NETS_F_NIC != 0,
        mac: [m[0], m[1], m[2], m[3], m[4], m[5]],
        ip: ip_of(status(NETS_ST_IP)),
        mask: ip_of(status(NETS_ST_MASK)),
        gateway: ip_of(status(NETS_ST_GATEWAY)),
    }
}

/// wave11 GD: traffic of the loopback interface and the card (net-server's counters), as
/// (rx packets, rx bytes, tx packets, tx bytes).
pub fn traffic() -> [(u64, u64, u64, u64); 2] {
    if status(NETS_ST_MAGIC) != NETS_MAGIC {
        return [(0, 0, 0, 0); 2];
    }
    let (lo_bytes, lo_packets) = (status(NETS_ST_LO_COUNTERS), status(NETS_ST_LO_COUNTERS + 1));
    let e = |i: usize| status(NETS_ST_ETH_COUNTERS + i);
    [(lo_packets, lo_bytes, lo_packets, lo_bytes), (e(0), e(1), e(2), e(3))]
}

/// The card's link-local IPv6 address (`fe80::` + modified EUI-64 of the MAC).
pub fn link_local6() -> Option<[u8; 16]> {
    let i = iface();
    if !i.present {
        return None;
    }
    let m = i.mac;
    Some([0xfe, 0x80, 0, 0, 0, 0, 0, 0, m[0] ^ 2, m[1], m[2], 0xff, 0xfe, m[3], m[4], m[5]])
}

/// w27-m review 2: whether `a` is the link-local address (`fe80::` + modified EUI-64) of
/// any interface of namespace `ns` with a MAC (a second card, Wi-Fi, a veth), not only the
/// first card's.
pub fn is_link_local6_in(ns: u32, a: [u8; 16]) -> bool {
    if a[..8] != [0xfe, 0x80, 0, 0, 0, 0, 0, 0] {
        return false;
    }
    if ns == 0 && link_local6() == Some(a) {
        return true;
    }
    iflist(ns).iter().any(|r| r.mac != [0; 6] && eui64_link_local(r.mac) == a)
}

/// `fe80::` + the modified EUI-64 of `m`.
pub fn eui64_link_local(m: [u8; 6]) -> [u8; 16] {
    [0xfe, 0x80, 0, 0, 0, 0, 0, 0, m[0] ^ 2, m[1], m[2], 0xff, 0xfe, m[3], m[4], m[5]]
}

/// Whether `ip` is one of ours.
pub fn is_local(ip: [u8; 4]) -> bool {
    if ip[0] == 127 || ip == V6_LOOPBACK {
        return true;
    }
    let i = iface();
    (ip == V6_LINKLOCAL && i.present) || (ip != [0, 0, 0, 0] && ip == i.ip)
}

/// Table `kind` of `MSG_NETS_LIST`, as records of words.
fn list(kind: u64) -> Vec<[u64; 8]> {
    list_in(0, kind)
}

/// wave13 GFX: table `kind` of network namespace `ns`'s stack.
fn list_in(ns: u32, kind: u64) -> Vec<[u64; 8]> {
    if base().is_none() {
        return Vec::new();
    }
    let reg = Region::take();
    let cap = (REGION / NETS_LIST_RECORD) as u64;
    let Ok(r) = request(MSG_NETS_LIST, [kind, reg.off(), cap, ns as u64]) else { return Vec::new() };
    let w = reg.bytes();
    (0..(r[0] as usize).min(cap as usize))
        .map(|i| core::array::from_fn(|j| u64::from_le_bytes(w[i * NETS_LIST_RECORD + j * 8..i * NETS_LIST_RECORD + j * 8 + 8].try_into().unwrap())))
        .collect()
}

/// TCP connections: `(handle, local, remote, state, bytes to send, bytes unread)`.
pub fn tcp_list() -> Vec<(u32, ([u8; 4], u16), ([u8; 4], u16), u64, usize, usize)> {
    list(0).into_iter().map(|r| (r[0] as u32, (ip_of(r[1] >> 16), r[1] as u16), (ip_of(r[2] >> 16), r[2] as u16), r[3], r[4] as usize, r[5] as usize)).collect()
}

/// Listeners: `(handle, address, port, waiting, backlog)`.
pub fn listener_list() -> Vec<(u32, [u8; 4], u16, usize, usize)> {
    list(1).into_iter().map(|r| (r[0] as u32, ip_of(r[1] >> 16), r[1] as u16, r[2] as usize, r[3] as usize)).collect()
}

/// UDP sockets: `(handle, port, bytes queued)`.
pub fn udp_list() -> Vec<(u32, u16, usize)> {
    list(2).into_iter().map(|r| (r[0] as u32, r[1] as u16, r[2] as usize)).collect()
}

// ----------------------------------------------------------------------
// TCP
// ----------------------------------------------------------------------

pub fn tcp_connect(ip: [u8; 4], port: u16, local_port: Option<u16>) -> Result<u32, i64> {
    tcp_connect_in(0, ip, port, local_port)
}

/// wave13 GFX: [`tcp_connect`] in network namespace `ns` (net-server's stack of it).
pub fn tcp_connect_in(ns: u32, ip: [u8; 4], port: u16, local_port: Option<u16>) -> Result<u32, i64> {
    tcp_connect_from(ns, ip, port, local_port, [0; 4], 0, 0)
}

/// w23-r: [`tcp_connect_in`] from bound address `src` (0.0.0.0: none) and/or bound device
/// `oif` (an interface index, 0: none).
/// w28-v: `mark`, the socket's `SO_MARK` (low half in `args[1]` bits 48.., high half in
/// `args[2]` bits 16..32).
pub fn tcp_connect_from(ns: u32, ip: [u8; 4], port: u16, local_port: Option<u16>, src: [u8; 4], oif: u32, mark: u32) -> Result<u32, i64> {
    replay_if_due(); // wave13 GFX
    let src = if is_v6(src) { [0; 4] } else { src };
    let (lo, hi) = (mark as u64 & 0xFFFF, (mark >> 16) as u64);
    request(MSG_NETS_TCP_CONNECT, [addr(ip), port as u64 | addr(src) << 16 | lo << 48, local_port.unwrap_or(0) as u64 | hi << 16 | (oif as u64) << 32, tag() | (ns as u64) << 32]).map(|r| r[0] as u32)
}

/// The state of connection `h` (`NETS_TCP_*`; [`CLOSED`] if unknown).
pub fn tcp_state(h: u32) -> u64 {
    word(h).map_or(CLOSED, |w| (w >> 40) & 0xFF)
}

/// Takes the pending error of connection `h` (`SO_ERROR`).
pub fn tcp_take_error(h: u32) -> Option<i64> {
    if word(h).is_some_and(|w| w >> 48 == 0) {
        return None;
    }
    match on(h, MSG_NETS_TCP_TAKE_ERROR, [0; 4]) {
        Ok(r) if r[0] != 0 => Some(-(r[0] as i64)),
        _ => None,
    }
}

/// Queues `data` (at most [`REGION`] bytes are taken) on connection `h`: bytes taken.
pub fn tcp_send(h: u32, data: &[u8]) -> Result<usize, i64> {
    base().ok_or(ENETDOWN)?;
    let reg = Region::take();
    let n = data.len().min(REGION);
    reg.bytes()[..n].copy_from_slice(&data[..n]);
    on(h, MSG_NETS_TCP_SEND, [0, reg.off(), n as u64, 0]).map(|r| r[0] as usize)
}

/// Reads up to `cap` bytes of connection `h` (`peek`: leaves them): `(bytes, end of stream)`.
pub fn tcp_recv(h: u32, cap: usize, peek: bool) -> Result<(Vec<u8>, bool), i64> {
    if word(h).is_some_and(|w| bits(w) & NETS_R_IN == 0) {
        return Ok((Vec::new(), false));
    }
    base().ok_or(ENETDOWN)?;
    let reg = Region::take();
    let cap = cap.min(REGION);
    let r = on(h, MSG_NETS_TCP_RECV, [0, reg.off(), cap as u64, peek as u64])?;
    let n = (r[0] as usize).min(cap);
    Ok((reg.bytes()[..n].to_vec(), r[1] != 0))
}

/// Bytes queued to read on connection `h` (`FIONREAD`): a peek of everything.
pub fn tcp_pending(h: u32) -> usize {
    tcp_recv(h, REGION, true).map_or(0, |(d, _)| d.len())
}

/// `(readable, writable, hang up, error)` of connection `h`.
pub fn tcp_poll(h: u32) -> (bool, bool, bool, bool) {
    match word(h) {
        Some(w) => {
            let b = bits(w);
            (b & NETS_R_IN != 0, b & NETS_R_OUT != 0, b & NETS_R_HUP != 0, b & NETS_R_ERR != 0)
        }
        None => (true, false, true, true),
    }
}

pub fn tcp_shutdown_write(h: u32) {
    let _ = on(h, MSG_NETS_TCP_SHUTDOWN, [0; 4]);
}

pub fn tcp_close(h: u32) {
    let _ = on(h, MSG_NETS_TCP_CLOSE, [0; 4]);
}

/// `(local port, remote address, remote port, local address)` of connection `h`.
pub fn tcp_info(h: u32) -> Option<(u16, [u8; 4], u16, [u8; 4])> {
    let r = on(h, MSG_NETS_TCP_INFO, [0; 4]).ok()?;
    Some((r[1] as u16, ip_of(r[2] >> 16), r[2] as u16, ip_of(r[1] >> 16)))
}

pub fn tcp_bind(ip: [u8; 4], port: u16, reuse_addr: bool, reuse_port: bool, v4: bool, v6: bool) -> Result<(u32, u16), i64> {
    tcp_bind_in(0, ip, port, reuse_addr, reuse_port, v4, v6)
}

/// wave13 GFX: [`tcp_bind`] in network namespace `ns`.
pub fn tcp_bind_in(ns: u32, ip: [u8; 4], port: u16, reuse_addr: bool, reuse_port: bool, v4: bool, v6: bool) -> Result<(u32, u16), i64> {
    replay_if_due(); // wave13 GFX
    let flags = reuse_addr as u64 | (reuse_port as u64) << 1 | (v4 as u64) << 2 | (v6 as u64) << 3;
    request(MSG_NETS_TCP_BIND, [addr(ip), port as u64, flags, tag() | (ns as u64) << 32]).map(|r| (r[0] as u32, r[1] as u16))
}

pub fn tcp_unbind(h: u32) {
    let _ = on(h, MSG_NETS_TCP_UNBIND, [0; 4]);
}

pub fn tcp_listen(bind: u32, backlog: usize) -> Result<u32, i64> {
    on(bind, MSG_NETS_TCP_LISTEN, [0, backlog as u64, 0, 0]).map(|r| r[0] as u32)
}

pub fn tcp_set_backlog(h: u32, backlog: usize) {
    let _ = on(h, MSG_NETS_TCP_BACKLOG, [0, backlog as u64, 0, 0]);
}

/// The next established connection of listener `h`.
pub fn tcp_accept(h: u32) -> Option<u32> {
    if word(h).is_some_and(|w| bits(w) & NETS_R_ACCEPT == 0) {
        return None;
    }
    on(h, MSG_NETS_TCP_ACCEPT, [0; 4]).ok().map(|r| r[0] as u32)
}

/// Whether listener `h` has a connection waiting.
pub fn tcp_acceptable(h: u32) -> bool {
    word(h).is_some_and(|w| bits(w) & NETS_R_ACCEPT != 0)
}

pub fn tcp_unlisten(h: u32) {
    let _ = on(h, MSG_NETS_TCP_UNLISTEN, [0; 4]);
}

// ----------------------------------------------------------------------
// UDP
// ----------------------------------------------------------------------

pub fn udp_open(port: u16) -> Result<u32, i64> {
    udp_open_in(0, port)
}

/// wave13 GFX: [`udp_open`] in network namespace `ns`.
pub fn udp_open_in(ns: u32, port: u16) -> Result<u32, i64> {
    replay_if_due(); // wave13 GFX
    request(MSG_NETS_UDP_OPEN, [port as u64, 0, 0, tag() | (ns as u64) << 32]).map(|r| r[0] as u32)
}

pub fn udp_rebind(h: u32, port: u16) -> Result<(), i64> {
    on(h, MSG_NETS_UDP_REBIND, [0, port as u64, 0, 0]).map(|_| ())
}

pub fn udp_port(h: u32) -> u16 {
    on(h, MSG_NETS_UDP_PORT, [0; 4]).map_or(0, |r| r[0] as u16)
}

pub fn udp_send(h: u32, ip: [u8; 4], port: u16, data: &[u8]) -> Result<usize, i64> {
    base().ok_or(ENETDOWN)?;
    if data.len() > REGION {
        return Err(EMSGSIZE);
    }
    let reg = Region::take();
    reg.bytes()[..data.len()].copy_from_slice(data);
    on(h, MSG_NETS_UDP_SEND, [0, addr(ip) << 16 | port as u64, reg.off(), data.len() as u64]).map(|r| r[0] as usize)
}

/// The next datagram of UDP socket `h` (at most [`REGION`] bytes of it): `(source, port,
/// payload, its whole length, arrival time)`.
pub fn udp_recv(h: u32, peek: bool) -> Option<([u8; 4], u16, Vec<u8>, usize, u64)> {
    if word(h).is_some_and(|w| bits(w) & NETS_R_IN == 0) {
        return None;
    }
    base()?;
    let reg = Region::take();
    let r = on(h, MSG_NETS_UDP_RECV, [0, reg.off(), peek as u64, REGION as u64]).ok()?;
    let n = (r[3] as usize).min(REGION);
    Some((ip_of(r[1] >> 16), r[1] as u16, reg.bytes()[..n].to_vec(), r[0] as usize, r[2]))
}

// w27-m begin: UDP binds with reuse rules, multicast, receive and send details
/// Whether net-server answers (its status page is up).
#[allow(dead_code)]
pub fn up() -> bool {
    status(NETS_ST_MAGIC) == NETS_MAGIC
}

/// Binds UDP socket `h` (`MSG_NETS_UDP_BIND`): the port it got.
#[allow(dead_code, clippy::too_many_arguments)]
pub fn udp_bind(h: u32, ip: [u8; 4], port: u16, reuse_addr: bool, reuse_port: bool, v4: bool, v6: bool, uid: u32, dev: u32) -> Result<u16, i64> {
    let f = reuse_addr as u64 * NETS_UBIND_REUSEADDR | reuse_port as u64 * NETS_UBIND_REUSEPORT | v4 as u64 * NETS_UBIND_V4 | v6 as u64 * NETS_UBIND_V6;
    on(h, MSG_NETS_UDP_BIND, [0, addr(ip) << 16 | port as u64, f, uid as u64 | (dev as u64) << 32]).map(|r| r[0] as u16)
}

/// Joins or leaves IPv4 group `g` (`ifindex`, `by_addr`: the interface; 0: the route's):
/// the interface index used.
#[allow(dead_code)]
pub fn udp_mcast4(h: u32, join: bool, g: [u8; 4], ifindex: u32, by_addr: [u8; 4]) -> Result<u32, i64> {
    let op = if join { NETS_MC_JOIN4 } else { NETS_MC_LEAVE4 };
    on(h, MSG_NETS_UDP_MCAST, [0, op, addr(g), ifindex as u64 | addr(by_addr) << 32]).map(|r| r[0] as u32)
}

/// Joins or leaves IPv6 group `g` on `ifindex` (0: the route's): the interface used.
#[allow(dead_code)]
pub fn udp_mcast6(h: u32, join: bool, g: [u8; 16], ifindex: u32) -> Result<u32, i64> {
    base().ok_or(ENETDOWN)?;
    let reg = Region::take();
    reg.bytes()[..16].copy_from_slice(&g);
    let op = if join { NETS_MC_JOIN6 } else { NETS_MC_LEAVE6 };
    on(h, MSG_NETS_UDP_MCAST, [0, op, reg.off(), ifindex as u64]).map(|r| r[0] as u32)
}

/// Sets UDP option `kind` (`NETS_UOPT_*`) of `h`.
#[allow(dead_code)]
pub fn udp_setopt(h: u32, kind: u64, v: u64, v2: u64) -> Result<(), i64> {
    on(h, MSG_NETS_UDP_SETOPT, [0, kind, v, v2]).map(|_| ())
}

/// A received datagram with where it came in (`MSG_NETS_UDP_RECV2`).
#[allow(dead_code)]
pub struct Rx {
    pub src: [u8; 4],
    pub sport: u16,
    pub data: Vec<u8>,
    /// Its whole length (the data may be cut to the region).
    pub whole: usize,
    pub stamp: u64,
    pub dst: [u8; 4],
    pub iif: u32,
    pub ttl: u8,
    /// IPv6 from the link: its real source and destination.
    pub wire6: Option<([u8; 16], [u8; 16])>,
}

/// The next datagram of `h` with where it came in.
#[allow(dead_code)]
pub fn udp_recv2(h: u32, peek: bool) -> Option<Rx> {
    if word(h).is_some_and(|w| bits(w) & NETS_R_IN == 0) {
        return None;
    }
    base()?;
    let reg = Region::take();
    let r = on(h, MSG_NETS_UDP_RECV2, [0, reg.off(), peek as u64, REGION as u64]).ok()?;
    let n = ((r[3] & 0xF_FFFF) as usize).min(REGION);
    let b = reg.bytes();
    let wire6 = (r[3] & NETS_RX_V6WIRE != 0 && n + 32 <= REGION).then(|| (b[n..n + 16].try_into().unwrap(), b[n + 16..n + 32].try_into().unwrap()));
    Some(Rx {
        src: ip_of(r[1] >> 16),
        sport: r[1] as u16,
        data: b[..n].to_vec(),
        whole: (r[0] >> 32) as usize,
        stamp: r[2],
        dst: ip_of(r[0]),
        iif: (r[3] >> 32) as u32,
        ttl: (r[3] >> 24) as u8,
        wire6,
    })
}

/// What a UDP send asks for beyond its destination (`MSG_NETS_UDP_SEND2`).
#[derive(Clone, Copy, Default, PartialEq, Eq, Debug)]
pub struct SendExt {
    /// An IPv6 destination on the link (link-local or multicast).
    pub dst6: Option<[u8; 16]>,
    pub src: [u8; 4],
    pub oif: u32,
    /// The message's TTL or hop limit (`None`: the socket's).
    pub ttl: Option<u8>,
}

/// Sends `data` from UDP socket `h` to `ip:port` with `x`.
#[allow(dead_code)]
pub fn udp_send2(h: u32, ip: [u8; 4], port: u16, data: &[u8], x: SendExt) -> Result<usize, i64> {
    base().ok_or(ENETDOWN)?;
    if data.len() + NETS_SEND2_HDR > REGION {
        return Err(EMSGSIZE);
    }
    let reg = Region::take();
    let b = reg.bytes();
    b[..NETS_SEND2_HDR].fill(0);
    match x.dst6 {
        Some(d) => {
            b[..16].copy_from_slice(&d);
            b[25] = NETS_SEND2_V6WIRE;
        }
        None => b[12..16].copy_from_slice(&ip),
    }
    b[16..20].copy_from_slice(&x.src);
    b[20..24].copy_from_slice(&x.oif.to_le_bytes());
    if let Some(t) = x.ttl {
        b[24] = t;
        b[25] |= NETS_SEND2_TTL;
    }
    b[NETS_SEND2_HDR..NETS_SEND2_HDR + data.len()].copy_from_slice(data);
    on(h, MSG_NETS_UDP_SEND2, [0, port as u64, reg.off(), (NETS_SEND2_HDR + data.len()) as u64]).map(|r| r[0] as usize)
}
// w27-m end

pub fn udp_readable(h: u32) -> bool {
    word(h).is_some_and(|w| bits(w) & NETS_R_IN != 0)
}

pub fn udp_close(h: u32) {
    let _ = on(h, MSG_NETS_UDP_CLOSE, [0; 4]);
}

// ----------------------------------------------------------------------
// ICMP
// ----------------------------------------------------------------------

/// A raw or ping ICMP socket (0: none, without net-server: dead from the start).
pub fn icmp_open(raw: bool, v6: bool) -> u32 {
    icmp_open_in(0, raw, v6)
}

/// wave13 GFX: [`icmp_open`] in network namespace `ns`.
pub fn icmp_open_in(ns: u32, raw: bool, v6: bool) -> u32 {
    replay_if_due(); // wave13 GFX
    request(MSG_NETS_ICMP_OPEN, [raw as u64, v6 as u64, 0, tag() | (ns as u64) << 32]).map_or(0, |r| r[0] as u32)
}

pub fn icmp_ident(h: u32) -> u16 {
    on(h, MSG_NETS_ICMP_IDENT, [0; 4]).map_or(0, |r| r[0] as u16)
}

pub fn icmp_set_ident(h: u32, ident: u16) -> Result<(), i64> {
    on(h, MSG_NETS_ICMP_SET_IDENT, [0, ident as u64, 0, 0]).map(|_| ())
}

pub fn icmp_send(h: u32, dst: [u8; 4], msg: &[u8]) -> Result<usize, i64> {
    base().ok_or(ENETDOWN)?;
    if msg.len() > REGION {
        return Err(EMSGSIZE);
    }
    let reg = Region::take();
    reg.bytes()[..msg.len()].copy_from_slice(msg);
    on(h, MSG_NETS_ICMP_SEND, [0, addr(dst), reg.off(), msg.len() as u64]).map(|r| r[0] as usize)
}

/// The next message of ICMP socket `h`: `(source, payload, arrival time)`.
pub fn icmp_recv(h: u32, peek: bool) -> Option<([u8; 4], Vec<u8>, u64)> {
    if word(h).is_some_and(|w| bits(w) & NETS_R_IN == 0) {
        return None;
    }
    base()?;
    let reg = Region::take();
    let r = on(h, MSG_NETS_ICMP_RECV, [0, reg.off(), peek as u64, REGION as u64]).ok()?;
    let n = (r[3] as usize).min(REGION);
    Some((ip_of(r[1]), reg.bytes()[..n].to_vec(), r[2]))
}

pub fn icmp_readable(h: u32) -> bool {
    word(h).is_some_and(|w| bits(w) & NETS_R_IN != 0)
}

pub fn icmp_close(h: u32) {
    let _ = on(h, MSG_NETS_ICMP_CLOSE, [0; 4]);
}

// wave15 GE begin: AF_PACKET taps (`MSG_NETS_PKT_*`)
/// A packet tap for ethertype `proto` (host order; 3 all, 0 none yet).
pub fn pkt_open(proto: u16) -> Result<u32, i64> {
    request(MSG_NETS_PKT_OPEN, [proto as u64, 0, 0, tag()]).map(|r| r[0] as u32)
}

/// Sets tap `h`'s ethertype.
pub fn pkt_proto(h: u32, proto: u16) -> Result<(), i64> {
    on(h, MSG_NETS_PKT_PROTO, [0, proto as u64, 0, 0]).map(|_| ())
}

/// Sends one whole Ethernet frame through tap `h`.
pub fn pkt_send(h: u32, ifindex: i32, frame: &[u8]) -> Result<usize, i64> {
    base().ok_or(ENETDOWN)?;
    if frame.len() > REGION {
        return Err(EMSGSIZE);
    }
    let reg = Region::take();
    reg.bytes()[..frame.len()].copy_from_slice(frame);
    // wave16 GN: a[3]: the interface (0: the default route's card)
    on(h, MSG_NETS_PKT_SEND, [0, reg.off(), frame.len() as u64, ifindex.max(0) as u64]).map(|r| r[0] as usize)
}

/// Whether frames wait at tap `h` (its readiness word).
pub fn pkt_readable(h: u32) -> bool {
    word(h).is_some_and(|w| bits(w) & NETS_R_IN != 0)
}

/// The next frame of tap `h`: `(frame, packet type, arrival ns, interface index)`;
/// `Ok(None)` when none waits.
pub fn pkt_recv(h: u32) -> Result<Option<(Vec<u8>, u8, u64, i32)>, i64> {
    base().ok_or(ENETDOWN)?;
    let reg = Region::take();
    match on(h, MSG_NETS_PKT_RECV, [0, reg.off(), 2048, 0]) {
        Ok(r) => {
            let n = (r[3] as usize).min(2048);
            // wave16 GN: args[1] = packet type | interface index << 8 (0 from an older
            // net-server: eth0)
            let ifindex = match (r[1] >> 8) as u32 {
                0 => 2,
                i => i as i32,
            };
            Ok(Some((reg.bytes()[..n].to_vec(), r[1] as u8, r[2], ifindex)))
        }
        Err(e) if e == -11 => Ok(None),
        Err(e) => Err(e),
    }
}

/// Tap `h`'s counters since the last call: `(queued, dropped)` in net-server.
pub fn pkt_stats(h: u32) -> (u32, u32) {
    on(h, MSG_NETS_PKT_STATS, [0; 4]).map_or((0, 0), |r| (r[1] as u32, r[2] as u32))
}

pub fn pkt_close(h: u32) {
    let _ = on(h, MSG_NETS_PKT_CLOSE, [0; 4]);
}
// wave15 GE end

// w26-k begin: netfilter (`MSG_NETS_NFT`, `MSG_NETS_NFT_MORE`, `MSG_NETS_FWD`)
/// One `NETLINK_NETFILTER` datagram for namespace `ns` (`admin`: the sender holds
/// `CAP_NET_ADMIN` over it; `pid`, `port`: its process and socket): the reply's bytes. A
/// datagram that changed the rule set is kept in the journal (a restarted net-server gets
/// it again, in order: the same handles and generations).
pub fn nft(ns: u32, admin: bool, pid: u32, port: u32, data: &[u8]) -> Result<Vec<u8>, i64> {
    if base().is_none() {
        return Err(ENETDOWN);
    }
    if data.len() > REGION {
        return Err(-105); // ENOBUFS
    }
    replay_if_due();
    let args = [ns as u64 | (admin as u64) << 32, 0, data.len() as u64 | (REGION as u64) << 32, pid as u64 | (port as u64) << 32];
    let reg = Region::take();
    reg.bytes()[..data.len()].copy_from_slice(data);
    let mut a = args;
    a[1] = reg.off();
    let r = request(MSG_NETS_NFT, a)?;
    let (total, changed, got, ticket) = (r[0] as usize, r[1] != 0, (r[2] as usize).min(REGION), r[3]);
    let mut out = reg.bytes()[..got].to_vec();
    while out.len() < total {
        let m = request(MSG_NETS_NFT_MORE, [ticket, reg.off(), out.len() as u64, REGION as u64])?;
        let n = (m[0] as usize).min(REGION);
        if n == 0 {
            break;
        }
        out.extend_from_slice(&reg.bytes()[..n]);
    }
    drop(reg);
    if changed {
        if JOURNAL.lock().has_room() {
            JOURNAL.lock().push(Entry { label: MSG_NETS_NFT, args, data: Some((data.to_vec(), 1)) });
        } else {
            hydra_rt::println!("[lx-net] the virtual network journal is full: a netfilter change is not kept");
        }
    }
    Ok(out)
}

/// Namespace `ns`'s `net.ipv4.ip_forward`: set to `on` (`Some`), or read; the value before.
pub fn ip_forward(ns: u32, on: Option<bool>) -> Result<bool, i64> {
    match on {
        Some(v) => change(MSG_NETS_FWD, [ns as u64, 1, v as u64, 0], None).map(|r| r[1] != 0),
        None => request(MSG_NETS_FWD, [ns as u64, 0, 0, 0]).map(|r| r[1] != 0),
    }
}
// w26-k end

// w28-v begin: tun handles, routing rules, the egress policy (`MSG_NETS_TUN_*`,
// `MSG_NETS_RULE`, `MSG_NETS_EGRESS`; not journaled: a restarted net-server has neither
// the tun interfaces nor their programs' handles)
/// A tun/tap interface for an open `/dev/net/tun` in namespace `ns`: `(handle, interface
/// index, name, flags kept)`.
pub fn tun_open(ns: u32, flags: u32, name: &str, admin: bool, uid: u32, gid: u32) -> Result<(u32, u32, alloc::string::String, u32), i64> {
    base().ok_or(ENETDOWN)?;
    let reg = Region::take();
    let b = reg.bytes();
    b[..16].fill(0);
    let n = name.len().min(15);
    b[..n].copy_from_slice(&name.as_bytes()[..n]);
    let r = request(MSG_NETS_TUN_OPEN, [ns as u64 | (admin as u64) << 32, flags as u64 | (uid as u64) << 32, reg.off() | (gid as u64) << 32, tag()])?;
    let out = &reg.bytes()[..16];
    let end = out.iter().position(|&c| c == 0).unwrap_or(16);
    Ok((r[0] as u32, r[1] as u32, alloc::string::String::from_utf8_lossy(&out[..end]).into_owned(), r[2] as u32))
}

/// Writes one packet (as the program wrote it) to tun handle `h`.
pub fn tun_send(h: u32, data: &[u8]) -> Result<usize, i64> {
    base().ok_or(ENETDOWN)?;
    if data.len() > REGION {
        return Err(EMSGSIZE);
    }
    let reg = Region::take();
    reg.bytes()[..data.len()].copy_from_slice(data);
    on(h, MSG_NETS_TUN_SEND, [0, reg.off(), data.len() as u64, 0]).map(|r| r[0] as usize)
}

/// Whether packets wait at tun handle `h` (its readiness word), and whether its interface
/// is gone (`NETS_R_ERR`).
pub fn tun_ready(h: u32) -> (bool, bool) {
    match word(h) {
        Some(w) => (bits(w) & NETS_R_IN != 0, bits(w) & NETS_R_ERR != 0),
        None => (false, false),
    }
}

/// The packets waiting at tun handle `h` (each as its reader gets it); empty when none.
pub fn tun_recv(h: u32) -> Result<Vec<Vec<u8>>, i64> {
    base().ok_or(ENETDOWN)?;
    let reg = Region::take();
    match on(h, MSG_NETS_TUN_RECV, [0, reg.off(), REGION as u64, 0]) {
        Ok(r) => {
            let (n, len) = (r[0] as usize, (r[1] as usize).min(REGION));
            let b = &reg.bytes()[..len];
            let mut out = Vec::with_capacity(n);
            let mut at = 0;
            while at + 2 <= b.len() && out.len() < n {
                let l = u16::from_le_bytes([b[at], b[at + 1]]) as usize;
                if at + 2 + l > b.len() {
                    break;
                }
                out.push(b[at + 2..at + 2 + l].to_vec());
                at += 2 + l;
            }
            Ok(out)
        }
        Err(e) if e == -11 => Ok(Vec::new()),
        Err(e) => Err(e),
    }
}

/// `MSG_NETS_TUN_SET` op `op` with `value` on handle `h`.
pub fn tun_set(h: u32, op: u64, value: u64) -> Result<(), i64> {
    on(h, MSG_NETS_TUN_SET, [0, op, value, 0]).map(|_| ())
}

/// Detaches tun handle `h`.
pub fn tun_close(h: u32) {
    let _ = on(h, MSG_NETS_TUN_CLOSE, [0; 4]);
}

/// Tun handle `h`'s interface: `(index, name, flags, owner, group, vnet header size,
/// offloads)`.
pub fn tun_info(h: u32) -> Result<(u32, alloc::string::String, u32, u32, u32, u32, u32), i64> {
    base().ok_or(ENETDOWN)?;
    let reg = Region::take();
    let r = on(h, MSG_NETS_TUN_INFO, [0, reg.off(), 0, 0])?;
    let out = &reg.bytes()[..16];
    let end = out.iter().position(|&c| c == 0).unwrap_or(16);
    Ok((r[0] as u32, alloc::string::String::from_utf8_lossy(&out[..end]).into_owned(), r[1] as u32, r[2] as u32, (r[2] >> 32) as u32, r[3] as u32, (r[3] >> 32) as u32))
}

/// Namespace `ns`'s routing rules, as 40-byte records.
pub fn rules(ns: u32) -> Result<Vec<Vec<u8>>, i64> {
    base().ok_or(ENETDOWN)?;
    let reg = Region::take();
    let n = request(MSG_NETS_RULE, [ns as u64, 0, reg.off(), REGION as u64])?[0] as usize;
    let b = reg.bytes();
    Ok((0..n.min(REGION / NETS_RULE_RECORD)).map(|i| b[i * NETS_RULE_RECORD..(i + 1) * NETS_RULE_RECORD].to_vec()).collect())
}

/// Adds (`add`) or deletes routing rule `rec` (40 bytes) of namespace `ns`.
pub fn rule_change(ns: u32, rec: &[u8], add: bool) -> Result<(), i64> {
    base().ok_or(ENETDOWN)?;
    let reg = Region::take();
    reg.bytes()[..NETS_RULE_RECORD].copy_from_slice(&rec[..NETS_RULE_RECORD]);
    request(MSG_NETS_RULE, [ns as u64, if add { 1 } else { 2 }, reg.off(), NETS_RULE_RECORD as u64]).map(|_| ())
}

/// The egress policy record (`set`: replaced by `rec` first).
pub fn egress(set: Option<&[u8]>) -> Result<Vec<u8>, i64> {
    replay_if_due();
    let r = egress_send(set)?;
    if set.is_some() {
        // (review 1, K5: kept for a restarted net-server, as the journal's changes)
        *EGRESS_REC.lock() = Some(r.clone());
    }
    Ok(r)
}

/// The last egress policy net-server took (its record as net-server answered it).
static EGRESS_REC: spin::Mutex<Option<Vec<u8>>> = spin::Mutex::new(None);

/// Review 2 (V1): at lx-net's start, the policy net-server holds (set through the previous
/// lx-net instance) is kept as if set here, so a later net-server restart gets it again.
/// A policy that is off is not kept (nothing to bring back).
pub fn egress_adopt() {
    if let Ok(r) = egress_send(None) {
        if r.len() >= 8 && u32::from_le_bytes([r[4], r[5], r[6], r[7]]) != 0 {
            *EGRESS_REC.lock() = Some(r);
            hydra_rt::println!("[lx-net] started: net-server's egress policy (kill switch) kept for its restarts");
        }
    }
}

fn egress_send(set: Option<&[u8]>) -> Result<Vec<u8>, i64> {
    base().ok_or(ENETDOWN)?;
    let reg = Region::take();
    if let Some(r) = set {
        reg.bytes()[..NETS_EGRESS_RECORD].copy_from_slice(&r[..NETS_EGRESS_RECORD]);
    }
    request(MSG_NETS_EGRESS, [0, set.is_some() as u64, reg.off(), NETS_EGRESS_RECORD as u64])?;
    Ok(reg.bytes()[..NETS_EGRESS_RECORD].to_vec())
}
// w28-v end
