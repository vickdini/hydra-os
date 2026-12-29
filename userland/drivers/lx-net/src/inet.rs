//! `AF_INET` and `AF_INET6` sockets (wave 5, step 3): the kernel's
//! `src/compat/linux/inet.rs` (which stays for `lx=kernel`), moved here. TCP, UDP and ICMP
//! (ping and raw) sockets over net-server ([`crate::netc`]); each socket is a server object
//! of kind [`LX_OBJ_KIND_INET`].
//!
//! What changed from the kernel's copy:
//! - a call never waits here: where the kernel slept on the socket's wait queue, the call
//!   answers [`Out::Block`] and [`crate::socket`] keeps it pending and tries it again when
//!   the socket's readiness changes (a stream send remembers how much it sent: [`Prog`]);
//! - the caller's memory through [`Cx`] (the copy-in table's page, or the client memory
//!   primitives), its identity from the call (capabilities, effective user), its network
//!   namespace from the call's flags ([`LX_OBJ_FLAGS_NETNS`]); Landlock's port rules and
//!   `SIGPIPE` through the kernel (`LX_OBJ_NETCHECK`, `LX_OBJ_SIGTHREAD`);
//! - readiness goes to the object's readiness word ([`refresh`]); `/proc/net/{tcp,udp}[6]`
//!   are made here ([`proc_net`]) since only we know which socket owns a connection.

use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU64, Ordering};

use hydra_rt::protocol::*;
use hydra_rt::sys;

use crate::client::Cx;
use crate::lock::YLock;
use crate::netc as stack;
use crate::socket::{Out, Prog};
use crate::sockopt::{Options, SockInfo};

const AF_INET: u32 = 2;
const AF_INET6: u32 = 10;
const SOCK_STREAM: u32 = 1;
const SOCK_DGRAM: u32 = 2;
const SOCK_RAW: u32 = 3;
const SOCK_NONBLOCK: u32 = 0o4000;
const SOCK_CLOEXEC: u32 = 0o2000000;

const MSG_PEEK: u64 = 0x2;
const MSG_TRUNC: u64 = 0x20;
const MSG_DONTWAIT: u64 = 0x40;
const MSG_NOSIGNAL: u64 = 0x4000;

const EPERM: i64 = -1;
const EINTR: i64 = -4;
const EBADF: i64 = -9;
const EAGAIN: i64 = -11;
const EACCES: i64 = -13;
const EFAULT: i64 = -14;
const EINVAL: i64 = -22;
/// w27-m review 1: `::1`.
const V6_LOOPBACK16: [u8; 16] = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
const ENOTTY: i64 = -25;
const EPIPE: i64 = -32;
const ENOTSOCK: i64 = -88;
const EDESTADDRREQ: i64 = -89;
const EPROTONOSUPPORT: i64 = -93;
const ESOCKTNOSUPPORT: i64 = -94;
const EOPNOTSUPP: i64 = -95;
const EAFNOSUPPORT: i64 = -97;
const EADDRNOTAVAIL: i64 = -99;
const ENETUNREACH: i64 = -101;
const EISCONN: i64 = -106;
const ENOTCONN: i64 = -107;
const EALREADY: i64 = -114;
const EINPROGRESS: i64 = -115;

/// `CAP_NET_BIND_SERVICE`, `CAP_NET_RAW`.
const CAP_NET_BIND_SERVICE: u32 = 10;
const CAP_NET_RAW: u32 = 13;
/// Landlock accesses (`LX_OBJ_NETCHECK`).
const BIND_TCP: u64 = 1;
const CONNECT_TCP: u64 = 2;

/// One socket.
pub struct Sock {
    /// net-server's instance it was made under ([`stack::gen`]): an older one is dead.
    gen: u64,
    stream: bool,
    tcp: Option<u32>,
    udp: Option<u32>,
    bound_port: u16,
    peer: Option<([u8; 4], u16)>,
    shut_rd: bool,
    opts: Options,
    bound_ip: [u8; 4],
    bind_id: Option<u32>,
    listener: Option<u32>,
    /// Owner (the creator's effective user ID), for `/proc/net`.
    uid: u32,
    udp_used: bool,
    v6: bool,
    icmp: Option<u32>,
    raw: bool,
    rx_stamp: Option<u64>,
    /// The number `/proc/<pid>/fd` and `/proc/net` show (`socket:[inode]`).
    inode: u64,
    /// wave8 GX2: its kept record (`crate::sockkept`; 0: not kept) and the image last
    /// written there.
    rec: u32,
    img: Vec<u8>,
    /// The fingerprint of the image last written (`fingerprint`): the image is rebuilt and
    /// compared only when it moved.
    fp: Option<Fp>,
    /// wave13 GFX: its network namespace (net-server's stack for it), the creator's at
    /// `socket()` (an accepted connection: its listener's).
    ns: u32,
    /// w23-r: what routing knows of it (not kept: made again after an lx-net restart).
    route: RouteState,
    /// w27-m: where the last datagram came in (`IP_PKTINFO`, `IP_TTL`, an IPv6 source on
    /// the link), the multicast groups joined (also kept in the options), the listen
    /// backlog, and whether it is made again after a net-server restart.
    rx_meta: Option<RxMeta>,
    mc: Vec<crate::mcopt::Member>,
    backlog: usize,
    no_revive: bool,
    /// Review 1: its last descriptor went ([`closed`]): never made again.
    closed: bool,
    /// Review 1: memberships a revival could not make yet (their interface not back):
    /// tried again by [`revive_due`] until [`REJOIN_TICKS`] after the restart.
    rejoin: Vec<crate::mcopt::Member>,
}

/// w27-m: where a datagram came in.
#[derive(Clone, Copy, Debug)]
struct RxMeta {
    dst: [u8; 4],
    iif: u32,
    ttl: u8,
    wire6: Option<([u8; 16], [u8; 16])>,
}

/// w23-r: a socket's routing state.
#[derive(Clone, Copy, Debug, Default)]
struct RouteState {
    /// The interface index of its `SO_BINDTODEVICE` device (0: none, or not looked up yet).
    dev: u32,
    /// The hint net-server holds for its UDP or ICMP handle: (bound address, device,
    /// w28-v: mark).
    sent: Option<([u8; 4], u32, u32)>,
    /// The source address the route of a connected UDP or ICMP socket chose (`getsockname`).
    conn_src: [u8; 4],
}

/// w23-r: the interface index of device `name` in namespace `ns` (0: none such; review 2:
/// `Err` when the list could not be had, e.g. net-server restarting).
fn dev_index(ns: u32, name: &[u8]) -> Result<u32, i64> {
    Ok(stack::iflist_checked(ns)?.into_iter().find(|i| i.name.as_bytes() == name).map_or(0, |i| i.index))
}


/// w23-r: the device the socket's packets must leave by: `SO_BINDTODEVICE`'s, else
/// `IP_UNICAST_IF`'s (network byte order) or `IPV6_UNICAST_IF`'s; 0: none. Review 1: a
/// device name that names no device (any more: a restored socket, a card gone) is
/// `ENODEV`, as Linux's sends answer, not "no device" (the default route).
fn out_dev(s: &mut Sock) -> Result<u32, i64> {
    let name: Vec<u8> = s.opts.value(1, 25).map(|v| v.to_vec()).unwrap_or_default();
    let name = &name[..name.iter().position(|&b| b == 0).unwrap_or(name.len())];
    if !name.is_empty() {
        // (review 2: a failed list is net-server's trouble, not the device's: asked again
        // next time; a name not there is remembered)
        let ns = s.ns;
        let (dev, r) = crate::rtroute::bound_dev(s.route.dev, || dev_index(ns, name));
        s.route.dev = dev;
        return r;
    }
    let word = |v: &[u8]| v.get(..4).map(|b| [b[0], b[1], b[2], b[3]]);
    if let Some(b) = s.opts.value(0, 50).and_then(word) {
        return Ok(u32::from_be_bytes(b));
    }
    if s.v6 {
        if let Some(b) = s.opts.value(41, 76).and_then(word) {
            return Ok(u32::from_le_bytes(b));
        }
    }
    Ok(0)
}

/// w23-r: tells net-server the routing hint of UDP or ICMP handle `h` (bound address,
/// device) when it changed since the last time.
fn sync_hint(s: &mut Sock, h: u32) -> Result<(), i64> {
    let src = if s.bound_ip != [0; 4] && !stack::is_v6(s.bound_ip) { s.bound_ip } else { [0; 4] };
    let want = (src, out_dev(s)?, mark_of(s));
    if want != s.route.sent.unwrap_or(([0; 4], 0, 0)) && stack::sock_route(h, want.0, want.1, want.2).is_ok() {
        s.route.sent = Some(want);
    }
    Ok(())
}

// w28-v begin
/// The mark net-server routes the socket's packets with (`SO_MARK`, or Tor mode's mark for
/// Tor's own sockets; see `crate::tun`).
fn mark_of(s: &Sock) -> u32 {
    let so = s.opts.value(1, 36).and_then(|b| b.get(..4)).map_or(0, |b| u32::from_le_bytes(b.try_into().unwrap()));
    crate::tun::mark_for(s.uid, so, s.ns)
}
// w28-v end

/// The fields of a socket that its kept record holds, cheap to compare (the options by
/// their change count).
type Fp = (u16, [Option<u32>; 5], u16, [u8; 4], Option<([u8; 4], u16)>, u32);

// wave8 GX2 begin: the kept record of a socket (lx-net's Transparent restart)
use crate::sockkept::{InetRec, K_RAW, K_SHUT_RD, K_STREAM, K_UDP_USED, K_V6};

impl Sock {
    /// The record's bytes (see `crate::sockkept`): what a new lx-net needs to serve the
    /// socket on (the net-server handles stay in net-server).
    fn image(&self) -> Vec<u8> {
        let flags = (self.stream as u16) * K_STREAM
            | (self.shut_rd as u16) * K_SHUT_RD
            | (self.udp_used as u16) * K_UDP_USED
            | (self.v6 as u16) * K_V6
            | (self.raw as u16) * K_RAW;
        let r = InetRec {
            flags,
            handles: self.handles().map(|h| h.unwrap_or(0)),
            bound_port: self.bound_port,
            bound_ip: self.bound_ip,
            peer: self.peer,
            uid: self.uid,
            inode: self.inode,
            ns: self.ns, // wave13 GFX
        };
        let mut b = Vec::with_capacity(crate::sockkept::REC);
        r.encode(&mut b);
        let room = crate::sockkept::REC - b.len();
        self.opts.save(&mut b, room);
        b
    }

    /// A socket from record `rec`'s bytes `d` (a restarted lx-net), under net-server's
    /// current instance.
    fn from_image(rec: u32, d: &[u8]) -> Option<Self> {
        let (r, rest) = InetRec::decode(d)?;
        let (opts, _) = Options::load(rest)?;
        let opts_mc = opts.value(crate::mcopt::KEPT_LEVEL, crate::mcopt::KEPT_NAME).map(|v| v.to_vec()); // w27-m
        let h = |v: u32| (v != 0).then_some(v);
        let [icmp, listener, bind_id, tcp, udp] = r.handles.map(h);
        Some(Sock {
            ns: r.ns, // wave13 GFX
            gen: stack::gen(),
            stream: r.flags & K_STREAM != 0,
            tcp,
            udp,
            bound_port: r.bound_port,
            peer: r.peer,
            shut_rd: r.flags & K_SHUT_RD != 0,
            opts,
            bound_ip: r.bound_ip,
            bind_id,
            listener,
            uid: r.uid,
            udp_used: r.flags & K_UDP_USED != 0,
            v6: r.flags & K_V6 != 0,
            icmp,
            raw: r.flags & K_RAW != 0,
            rx_stamp: None,
            inode: r.inode,
            rec,
            img: d.to_vec(),
            fp: None,
            route: RouteState::default(), // w23-r
            rx_meta: None, // w27-m
            mc: crate::mcopt::decode(opts_mc.as_deref().unwrap_or(&[])),
            backlog: 128,
            no_revive: false,
            closed: false,
            rejoin: Vec::new(),
        })
    }

    /// The record's fields in a form cheap to compare.
    fn fingerprint(&self) -> Fp {
        let f = (self.stream as u16) | (self.shut_rd as u16) << 1 | (self.udp_used as u16) << 2 | (self.v6 as u16) << 3 | (self.raw as u16) << 4;
        (f, self.handles(), self.bound_port, self.bound_ip, self.peer, self.opts.generation())
    }

    /// Writes the kept record if the socket changed since the last write.
    fn persist(&mut self) {
        if self.rec == 0 {
            return;
        }
        let fp = self.fingerprint();
        if self.fp == Some(fp) || self.dead() {
            return;
        }
        let img = self.image();
        if img == self.img || crate::sockkept::put(self.rec, &img) {
            self.img = img;
            self.fp = Some(fp);
        }
    }
}

/// Whether record bytes `d` make an Internet socket (a restarted lx-net checks each one
/// before adopting it).
pub fn kept_ok(d: &[u8]) -> bool {
    Sock::from_image(0, d).is_some()
}

/// A restarted lx-net takes back the socket in slot `slot` from its record `rec` (after
/// the kernel let it adopt its objects); `false` if the record no longer makes one. With
/// `alive` false (net-server restarted meanwhile: its handles belong to a dead instance)
/// the socket comes back dead (it fails, and its handles are neither used nor kept).
pub fn restore(slot: u32, rec: u32, alive: bool) -> bool {
    let Some(d) = crate::sockkept::get(rec) else { return false };
    let Some(mut s) = Sock::from_image(rec, &d) else { return false };
    if !alive {
        s.gen = u64::MAX;
        GONES.fetch_add(1, Ordering::AcqRel);
        REVIVE.store(true, Ordering::Release); // w27-m: made again once net-server answers
    }
    if !crate::obj::reserve(slot, LX_OBJ_KIND_INET) {
        return false;
    }
    if s.inode >= INODE.load(Ordering::Relaxed) {
        INODE.store(s.inode + 1, Ordering::Relaxed);
    }
    let handles = if alive { s.handles() } else { [None; 5] };
    SOCKS.lock().insert(slot, Arc::new(YLock::new(s)));
    for h in handles.into_iter().flatten() {
        track(h, slot);
    }
    refresh(slot, true);
    true
}

/// The net-server handles of every socket (what a restarted lx-net keeps).
pub fn kept_handles() -> Vec<u32> {
    let socks: Vec<Arc<YLock<Sock>>> = SOCKS.lock().values().cloned().collect();
    socks
        .iter()
        .flat_map(|s| {
            let g = s.lock();
            if g.dead() {
                Vec::new()
            } else {
                g.handles().into_iter().flatten().collect::<Vec<u32>>()
            }
        })
        .collect()
}
// wave8 GX2 end

impl Sock {
    fn dead(&self) -> bool {
        self.gen != stack::gen()
    }

    /// Poll bits (`POLLIN 1`, `POLLOUT 4`, `POLLERR 8`, `POLLHUP 0x10`).
    fn poll_events(&self) -> u32 {
        if self.dead() {
            // w27-m: one to be made again after a net-server restart shows nothing yet
            if self.reviving() {
                return if self.stream { 0 } else { 0x4 };
            }
            return 0x19;
        }
        if let Some(id) = self.icmp {
            return 0x4 | stack::icmp_readable(id) as u32;
        }
        if let Some(id) = self.listener {
            return stack::tcp_acceptable(id) as u32;
        }
        if let Some(id) = self.tcp {
            let (r, w, hup, err) = stack::tcp_poll(id);
            return (r as u32) | (w as u32) << 2 | (err as u32) << 3 | (hup as u32) << 4;
        }
        if self.stream {
            return 0x4;
        }
        0x4 | self.udp.is_some_and(stack::udp_readable) as u32
    }

    /// The UDP handle, opened on first use.
    fn udp_id(&mut self, slot: u32) -> Result<u32, i64> {
        if let Some(id) = self.udp {
            return Ok(id);
        }
        let id = stack::udp_open_in(self.ns, self.bound_port)?;
        self.udp = Some(id);
        track(id, slot);
        // w27-m: the multicast options set before the socket had a handle
        if self.opts.generation() != 0 {
            sync_mc(self, id);
        }
        Ok(id)
    }

    /// Every net-server handle it holds.
    fn handles(&self) -> [Option<u32>; 5] {
        [self.icmp, self.listener, self.bind_id, self.tcp, self.udp]
    }

    /// Closes its handles in net-server (its last descriptor went).
    fn close(&mut self) {
        if self.dead() {
            return;
        }
        if let Some(id) = self.icmp.take() {
            stack::icmp_close(id);
        }
        if let Some(id) = self.listener.take() {
            stack::tcp_unlisten(id);
        }
        if let Some(id) = self.bind_id.take() {
            stack::tcp_unbind(id);
        }
        if let Some(id) = self.tcp.take() {
            stack::tcp_close(id);
        }
        if let Some(id) = self.udp.take() {
            stack::udp_close(id);
        }
    }
}

/// The sockets, by slot.
static SOCKS: YLock<BTreeMap<u32, Arc<YLock<Sock>>>> = YLock::new(BTreeMap::new());
/// net-server handles to the slots holding them (to relay readiness).
static HMAP: YLock<BTreeMap<u32, u32>> = YLock::new(BTreeMap::new());
/// Next inode number.
static INODE: AtomicU64 = AtomicU64::new(0x8000);

/// Handles net-server reported events for before we knew them (a connection's handshake
/// can finish between net-server's answer to `TCP_CONNECT` and our recording the handle):
/// the most recent ones, checked when a handle is recorded. Kept under [`HMAP`]'s lock.
static ORPHANS: YLock<[u32; 64]> = YLock::new([0; 64]);
static ORPHAN_NEXT: AtomicU64 = AtomicU64::new(0);

/// Records that handle `h` is slot `slot`'s; an event that came for it before counts now.
fn track(h: u32, slot: u32) {
    let early = {
        let mut m = HMAP.lock();
        m.insert(h, slot);
        let mut o = ORPHANS.lock();
        match o.iter().position(|&x| x == h) {
            Some(i) => {
                o[i] = 0;
                true
            }
            None => false,
        }
    };
    if early {
        crate::socket::poke(slot);
    }
}

fn sock_of(slot: u32) -> Option<Arc<YLock<Sock>>> {
    SOCKS.lock().get(&slot).cloned()
}

/// The slots holding any of `handles`.
pub fn slots_of(handles: &[u32]) -> Vec<u32> {
    let m = HMAP.lock();
    let mut v: Vec<u32> = Vec::new();
    for &h in handles {
        match m.get(&h) {
            Some(&s) => v.push(s),
            None if h != 0 => {
                // Not ours, or not recorded yet (see ORPHANS)
                let mut o = ORPHANS.lock();
                let i = ORPHAN_NEXT.fetch_add(1, Ordering::Relaxed) as usize % 64;
                o[i] = h;
            }
            None => {}
        }
    }
    v.sort_unstable();
    v.dedup();
    v
}

/// Every socket's slot.
pub fn all_slots() -> Vec<u32> {
    SOCKS.lock().keys().copied().collect()
}

/// Writes slot `slot`'s readiness word (`event`: something new happened on it).
pub fn refresh(slot: u32, event: bool) {
    if let Some(s) = sock_of(slot) {
        let bits = {
            let mut g = s.lock();
            g.persist(); // wave8 GX2: after every call and event (written only on a change)
            g.poll_events()
        };
        crate::obj::set_ready_ev(slot, bits, 0, event);
    }
}

/// The last descriptor of slot `slot` went away.
pub fn closed(slot: u32) {
    let Some(s) = SOCKS.lock().remove(&slot) else { return };
    let mut s = s.lock();
    s.closed = true; // (review 1: a revival that took it before this must not make it again)
    {
        let mut m = HMAP.lock();
        for h in s.handles().into_iter().flatten() {
            if m.get(&h) == Some(&slot) {
                m.remove(&h);
            }
        }
    }
    // wave8 GX2: the record goes before the handles (a crash in between leaks the handles
    // only until the restart's keep list closes them)
    crate::sockkept::clear(s.rec);
    s.close();
}

// ----------------------------------------------------------------------
// Helpers on the caller's memory
// ----------------------------------------------------------------------

/// wave13 GFX: the caller's network namespace (the kernel fills it for socket calls; 0
/// the first). Each namespace has a stack of its own in net-server (decision 46), so a
/// namespace is no longer only "no network" (the `LX_OBJ_FLAGS_NETNS` flag of waves 10-12).
pub fn ns_of(cx: &Cx) -> u32 {
    cx.c.net_ns
}

// wave16 GS begin
/// The caller's capabilities over network namespace `ns`: the network ones it holds only
/// through its user namespace ([`LX_OBJ_FLAGS_NSCAPS`]) count over its own namespace only
/// (Linux's `ns_capable(net->user_ns, ...)`): not on a socket made in, or passed from,
/// another namespace.
pub fn caps_over(cx: &Cx, ns: u32) -> u64 {
    nscaps_over(cx.c.caps, cx.c.obj_flags, cx.c.net_ns, ns)
}

/// Whether the caller holds capability `cap` over network namespace `ns` ([`caps_over`]).
pub fn cap_over(cx: &Cx, cap: u32, ns: u32) -> bool {
    caps_over(cx, ns) & (1 << cap) != 0
}
// wave16 GS end

/// Parses a `struct sockaddr_in`/`sockaddr_in6` at `(ptr, len)`; `Ok(None)` for `AF_UNSPEC`.
fn read_sockaddr(cx: &Cx, ptr: u64, len: u64, v6: bool) -> Result<Option<([u8; 4], u16)>, i64> {
    if len < 2 {
        return Err(EINVAL);
    }
    let raw = cx.copy_in(ptr, (len as usize).min(28))?;
    let raw = if crate::fbsdsvc::is_fbsd(cx) { crate::fbsd::sa_in(&raw) } else { raw }; // wave12 GFN
    let family = u16::from_le_bytes([raw[0], raw[1]]) as u32;
    if family == 0 {
        return Ok(None);
    }
    if v6 {
        if raw.len() < 24 {
            return Err(EINVAL);
        }
        if family != AF_INET6 {
            return Err(EAFNOSUPPORT);
        }
        let port = u16::from_be_bytes([raw[2], raw[3]]);
        let a = &raw[8..24];
        let ip = if a.iter().all(|&b| b == 0) {
            [0; 4]
        } else if a[..15].iter().all(|&b| b == 0) && a[15] == 1 {
            stack::V6_LOOPBACK
        } else if stack::link_local6().is_some_and(|ll| ll[..] == a[..]) {
            stack::V6_LINKLOCAL
        } else if a[..10].iter().all(|&b| b == 0) && a[10] == 0xff && a[11] == 0xff {
            [a[12], a[13], a[14], a[15]]
        } else {
            return Err(ENETUNREACH);
        };
        return Ok(Some((ip, port)));
    }
    if family == AF_INET6 {
        return Err(EAFNOSUPPORT);
    }
    if family != AF_INET || raw.len() < 8 {
        return Err(EINVAL);
    }
    let port = u16::from_be_bytes([raw[2], raw[3]]);
    let ip = [raw[4], raw[5], raw[6], raw[7]];
    if ip[0] == 0 && ip != [0; 4] {
        return Err(ENETUNREACH);
    }
    Ok(Some((ip, port)))
}

/// The bytes of a `sockaddr_in`/`sockaddr_in6` for `ip:port`.
fn sockaddr_bytes(ip: [u8; 4], port: u16, v6: bool) -> Vec<u8> {
    if v6 {
        let mut sa = alloc::vec![0u8; 28];
        sa[0..2].copy_from_slice(&(AF_INET6 as u16).to_le_bytes());
        sa[2..4].copy_from_slice(&port.to_be_bytes());
        if ip == stack::V6_LOOPBACK {
            sa[23] = 1;
        } else if ip == stack::V6_LINKLOCAL {
            sa[8..24].copy_from_slice(&stack::link_local6().unwrap_or([0; 16]));
            sa[24..28].copy_from_slice(&2u32.to_le_bytes());
        } else if ip != [0; 4] {
            sa[18] = 0xff;
            sa[19] = 0xff;
            sa[20..24].copy_from_slice(&ip);
        }
        return sa;
    }
    let mut sa = alloc::vec![0u8; 16];
    sa[0..2].copy_from_slice(&(AF_INET as u16).to_le_bytes());
    sa[2..4].copy_from_slice(&port.to_be_bytes());
    sa[4..8].copy_from_slice(&ip);
    sa
}

/// Writes a socket address and its length (`len_ptr` in/out) to the caller.
fn write_sockaddr(cx: &Cx, ptr: u64, len_ptr: u64, ip: [u8; 4], port: u16, v6: bool) -> Result<(), i64> {
    if ptr == 0 || len_ptr == 0 {
        return Ok(());
    }
    let cap = u32::from_le_bytes(cx.copy_in(len_ptr, 4)?.try_into().unwrap()) as usize;
    let sa = sockaddr_bytes(ip, port, v6);
    let fbsd = crate::fbsdsvc::is_fbsd(cx);
    let sa = if fbsd { crate::fbsd::sa_out(&sa) } else { sa }; // wave12 GFN
    cx.copy_out_any(ptr, &sa[..cap.min(sa.len())])?;
    // (FreeBSD answers the length it copied, Linux the full one)
    let n = if fbsd { cap.min(sa.len()) } else { sa.len() };
    cx.copy_out(len_ptr, &(n as u32).to_le_bytes())
}

/// `(base, length)` pairs of a `struct iovec` array.
fn read_iovecs(cx: &Cx, iov: u64, count: u64) -> Result<Vec<(u64, u64)>, i64> {
    if count > 1024 {
        return Err(EINVAL);
    }
    let raw = cx.copy_in_any(iov, count as usize * 16)?;
    Ok(raw.chunks_exact(16).map(|c| (Cx::u64_at(c, 0), Cx::u64_at(c, 8))).collect())
}

/// The bytes at `segs` from offset `off`, at most `max` of them.
fn gather(cx: &Cx, segs: &[(u64, u64)], mut off: usize, max: usize) -> Result<Vec<u8>, i64> {
    let mut out = Vec::new();
    for &(base, len) in segs {
        let len = len as usize;
        if off >= len {
            off -= len;
            continue;
        }
        let n = (len - off).min(max - out.len());
        if n > 0 {
            out.extend_from_slice(&cx.copy_in(base + off as u64, n)?);
        }
        off = 0;
        if out.len() >= max {
            break;
        }
    }
    Ok(out)
}

/// Scatters `data` over `segs`.
fn scatter(cx: &Cx, segs: &[(u64, u64)], data: &[u8]) -> Result<(), i64> {
    let mut off = 0;
    for &(base, len) in segs {
        if off >= data.len() {
            break;
        }
        let k = (len as usize).min(data.len() - off);
        if k > 0 {
            cx.copy_out(base, &data[off..off + k])?;
        }
        off += k;
    }
    Ok(())
}

fn connect_target(s: &Sock, ip: [u8; 4]) -> [u8; 4] {
    match (ip, s.v6) {
        ([0, 0, 0, 0], true) => stack::V6_LOOPBACK,
        ([0, 0, 0, 0], false) => [127, 0, 0, 1],
        _ => ip,
    }
}

fn families(s: &Sock, ip: [u8; 4]) -> (bool, bool) {
    if !s.v6 {
        (true, false)
    } else if stack::is_v6(ip) {
        (false, true)
    } else if ip == [0; 4] {
        (!s.opts.flag(41, 26), true)
    } else {
        (true, false)
    }
}

/// Landlock's TCP port rules for the caller.
fn landlock(cx: &Cx, port: u16, want: u64) -> Result<(), i64> {
    sys::lx_obj(LX_OBJ_NETCHECK, cx.id, port as u64, want).map(|_| ()).map_err(|_| EACCES)
}

fn icmp_filter(s: &Sock) -> Option<alloc::boxed::Box<dyn Fn(&[u8]) -> bool>> {
    if !s.raw {
        return None;
    }
    if s.v6 {
        let f = s.opts.value(58, 1)?.to_vec();
        Some(alloc::boxed::Box::new(move |d: &[u8]| {
            let ty = d.first().copied().unwrap_or(0) as usize;
            f.get(ty / 8).is_some_and(|b| b & (1 << (ty % 8)) != 0)
        }))
    } else {
        let f = s.opts.value(255, 1)?;
        let mask = u32::from_le_bytes(f.get(..4)?.try_into().ok()?);
        Some(alloc::boxed::Box::new(move |d: &[u8]| {
            let ty = d.get(20).copied().unwrap_or(0) as u32;
            ty < 32 && mask & (1 << ty) != 0
        }))
    }
}

// w27-m begin: UDP binds, multicast options, receive details, revival after a net-server
// restart (docs/net-discovery.md)
const EPROTO: i64 = -71;
const ENODEV: i64 = -19;
const ENOPROTOOPT: i64 = -92;

/// The address `addr` as the protocol words carry it.
fn word_of(ip: [u8; 4]) -> u64 {
    u32::from_le_bytes(ip) as u64
}

/// Binds UDP handle `id` of socket `s` to `ip:port` (0: keeps its port) with the socket's
/// sharing options, families and device: the port.
fn udp_bind_now(s: &mut Sock, id: u32, ip: [u8; 4], port: u16) -> Result<u16, i64> {
    let ra = s.opts.flag(1, 2);
    let rp = s.opts.flag(1, 15);
    let (v4, v6) = families(s, ip);
    let dev = out_dev(s).unwrap_or(0);
    stack::udp_bind(id, ip, port, ra, rp, v4, v6, s.uid, dev)
}

/// Pushes the socket's multicast options (and its connected peer) to net-server's UDP
/// handle `id`.
fn sync_mc(s: &Sock, id: u32) {
    use crate::mcopt::*;
    let int = |l: u32, n: u32, d: i32| s.opts.value(l, n).and_then(|v| v.get(..4)).map_or(d, |b| i32::from_le_bytes(b.try_into().unwrap()));
    let ttl = int(0, IP_MULTICAST_TTL, 1).clamp(0, 255) as u64;
    let _ = stack::udp_setopt(id, NETS_UOPT_MC_TTL, ttl, 0);
    let _ = stack::udp_setopt(id, NETS_UOPT_MC_LOOP, (int(0, IP_MULTICAST_LOOP, 1) != 0) as u64, 0);
    let _ = stack::udp_setopt(id, NETS_UOPT_MC_ALL, (int(0, IP_MULTICAST_ALL, 1) != 0) as u64, 0);
    let (if_addr, if_index) = s.opts.value(KEPT_LEVEL, 2).filter(|v| v.len() == 8).map_or(([0; 4], 0), |v| (v[..4].try_into().unwrap(), u32::from_le_bytes(v[4..8].try_into().unwrap())));
    let _ = stack::udp_setopt(id, NETS_UOPT_MC_IF, if_index as u64, word_of(if_addr));
    if s.v6 {
        let _ = stack::udp_setopt(id, NETS_UOPT_MC_HOPS6, int(41, IPV6_MULTICAST_HOPS, 1).clamp(0, 255) as u64, 0);
        let _ = stack::udp_setopt(id, NETS_UOPT_MC_LOOP6, (int(41, IPV6_MULTICAST_LOOP, 1) != 0) as u64, 0);
        let _ = stack::udp_setopt(id, NETS_UOPT_MC_ALL6, (int(41, IPV6_MULTICAST_ALL, 1) != 0) as u64, 0);
        let _ = stack::udp_setopt(id, NETS_UOPT_MC_IF6, int(41, IPV6_MULTICAST_IF, 0) as u32 as u64, 0);
    }
    let peer = s.peer.map_or(0, |(ip, port)| word_of(ip) << 16 | port as u64);
    let _ = stack::udp_setopt(id, NETS_UOPT_PEER, peer, 0);
}

/// Whether interface `index` exists in namespace `ns`.
fn if_exists(ns: u32, index: u32) -> Result<bool, i64> {
    Ok(index == 1 || stack::iflist_checked(ns)?.iter().any(|i| i.index == index))
}

/// The multicast options (`IP_ADD_MEMBERSHIP` ... `IPV6_MULTICAST_*`, `MCAST_*_GROUP`) of
/// `setsockopt`: `None` for every other option (and those the generic code validates
/// first: their value goes to net-server afterwards, [`mc_after_set`]).
fn mc_setsockopt(s: &mut Sock, slot: u32, level: u32, name: u32, val: &[u8]) -> Option<i64> {
    use crate::mcopt::*;
    let membership = matches!((level, name), (0, IP_ADD_MEMBERSHIP | IP_DROP_MEMBERSHIP | MCAST_JOIN_GROUP | MCAST_LEAVE_GROUP) | (41, IPV6_ADD_MEMBERSHIP | IPV6_DROP_MEMBERSHIP | MCAST_JOIN_GROUP | MCAST_LEAVE_GROUP));
    if membership {
        if level == 41 && !s.v6 {
            return None; // (ENOPROTOOPT: an IPv4 socket)
        }
        if s.stream {
            return Some(EPROTO);
        }
        let parsed = match (level, name) {
            (0, IP_ADD_MEMBERSHIP | IP_DROP_MEMBERSHIP) => mreq4(val).and_then(|(g, a, i)| if is_mcast4(g) { Ok((Group::V4(g), i, a)) } else { Err(EINVAL) }),
            (_, MCAST_JOIN_GROUP | MCAST_LEAVE_GROUP) => group_req(val, level == 41).map(|(g, i)| (g, i, [0; 4])),
            _ => mreq6(val).map(|(g, i)| (Group::V6(g), i, [0; 4])),
        };
        let (g, ifindex, addr) = match parsed {
            Ok(x) => x,
            Err(e) => return Some(e),
        };
        let join = matches!(name, IP_ADD_MEMBERSHIP | IPV6_ADD_MEMBERSHIP | MCAST_JOIN_GROUP);
        match g {
            Group::V4(a) if !is_mcast4(a) => return Some(EINVAL),
            Group::V6(a) if a[0] != 0xff => return Some(EINVAL),
            _ => {}
        }
        if s.icmp.is_some() {
            return Some(0); // (ping and raw sockets: accepted, nothing received by group)
        }
        if s.dead() {
            return Some(stack::ENETDOWN);
        }
        let id = match s.udp_id(slot) {
            Ok(id) => id,
            Err(e) => return Some(e),
        };
        let r = match g {
            Group::V4(a) => stack::udp_mcast4(id, join, a, ifindex, addr),
            Group::V6(a) => stack::udp_mcast6(id, join, a, ifindex),
        };
        return Some(match r {
            Ok(used) => {
                if join {
                    s.mc.push(Member { group: g, ifindex: used });
                } else if let Some(i) = s.mc.iter().position(|m| m.group == g && m.ifindex == used) {
                    s.mc.remove(i);
                }
                let b = encode(&s.mc);
                s.opts.put(KEPT_LEVEL, KEPT_NAME, &b);
                0
            }
            Err(e) => e,
        });
    }
    match (level, name) {
        (0, IP_MULTICAST_IF) => {
            if s.stream {
                return Some(EINVAL);
            }
            let (a, i) = match mc_if4(val) {
                Ok(x) => x,
                Err(e) => return Some(e),
            };
            if a != [0; 4] || i != 0 {
                let ok = if i != 0 { if_exists(s.ns, i) } else { Ok(stack::is_local_in(s.ns, a)) };
                match ok {
                    Ok(true) => {}
                    Ok(false) => return Some(EADDRNOTAVAIL),
                    Err(e) => return Some(e),
                }
            }
            s.opts.put(0, IP_MULTICAST_IF, &a);
            let mut k = a.to_vec();
            k.extend_from_slice(&i.to_le_bytes());
            s.opts.put(KEPT_LEVEL, 2, &k);
            if let (Some(id), false) = (s.udp, s.dead()) {
                let _ = stack::udp_setopt(id, NETS_UOPT_MC_IF, i as u64, word_of(a));
            }
            Some(0)
        }
        (41, IPV6_MULTICAST_IF) if s.v6 => {
            if s.stream {
                return Some(ENOPROTOOPT);
            }
            if val.len() < 4 {
                return Some(EINVAL);
            }
            let i = u32::from_le_bytes(val[..4].try_into().unwrap());
            if i != 0 {
                match if_exists(s.ns, i) {
                    Ok(true) => {}
                    Ok(false) => return Some(ENODEV),
                    Err(e) => return Some(e),
                }
            }
            s.opts.put(41, IPV6_MULTICAST_IF, &i.to_le_bytes());
            if let (Some(id), false) = (s.udp, s.dead()) {
                let _ = stack::udp_setopt(id, NETS_UOPT_MC_IF6, i as u64, 0);
            }
            Some(0)
        }
        (41, IPV6_MULTICAST_LOOP) if s.v6 => {
            // (a TCP socket takes it too, as Linux)
            match val.get(..4).map(|b| i32::from_le_bytes(b.try_into().unwrap())) {
                Some(v @ (0 | 1)) => {
                    s.opts.put(41, IPV6_MULTICAST_LOOP, &v.to_le_bytes());
                    if let (Some(id), false) = (s.udp, s.dead()) {
                        let _ = stack::udp_setopt(id, NETS_UOPT_MC_LOOP6, v as u64, 0);
                    }
                    Some(0)
                }
                _ => Some(EINVAL),
            }
        }
        (41, IPV6_MULTICAST_HOPS) if s.v6 && s.stream => Some(ENOPROTOOPT),
        (0, IP_MULTICAST_TTL) if s.stream => Some(EINVAL),
        _ => None,
    }
}

/// After the generic code set option `level`/`name`: multicast values go to net-server; a
/// device or sharing option of a bound UDP socket binds it again (same port).
fn mc_after_set(s: &mut Sock, level: u32, name: u32) {
    use crate::mcopt::*;
    let Some(id) = s.udp else { return };
    if s.dead() {
        return;
    }
    if matches!((level, name), (0, IP_MULTICAST_TTL | IP_MULTICAST_LOOP | IP_MULTICAST_ALL) | (41, IPV6_MULTICAST_HOPS | IPV6_MULTICAST_ALL)) {
        sync_mc(s, id);
    }
    // (SO_REUSEADDR / SO_REUSEPORT after the bind count too, as on Linux: avahi-daemon
    // sets them only once its bind went through; SO_BINDTODEVICE)
    if matches!((level, name), (1, 2 | 15 | 25)) && s.udp_used {
        let (ip, port) = (s.bound_ip, s.bound_port);
        let _ = udp_bind_now(s, id, ip, port);
    }
}

/// The control messages of a received datagram (`IP_PKTINFO`, `IP_TTL`; on an IPv6 socket
/// `IPV6_PKTINFO`, `IPV6_HOPLIMIT` for IPv6 datagrams and the IPv4 ones for IPv4 datagrams,
/// as Linux's `udpv6_recvmsg`).
fn rx_cmsgs(s: &Sock) -> Vec<u8> {
    use crate::mcopt::*;
    let Some(m) = s.rx_meta else { return Vec::new() };
    let mut out = Vec::new();
    let is6 = m.wire6.is_some() || stack::is_v6(m.dst);
    if !is6 {
        if s.opts.flag(0, IP_PKTINFO) {
            // (spec_dst: the address a reply comes from: the interface's for a group or a
            // broadcast, else the destination)
            let multi = is_mcast4(m.dst) || m.dst == [255; 4] || m.dst[3] == 255;
            let spec = if !multi {
                m.dst
            } else if m.iif == 1 {
                [127, 0, 0, 1]
            } else {
                stack::iflist(s.ns).into_iter().find(|i| i.index == m.iif).and_then(|i| i.addrs.first().map(|a| a.0)).unwrap_or([0; 4])
            };
            out.extend_from_slice(&pktinfo4(m.iif, spec, m.dst));
        }
        if s.opts.flag(0, 12) {
            out.extend_from_slice(&cmsg_int(0, IP_TTL, m.ttl as i32));
        }
        return out;
    }
    if s.opts.flag(41, IPV6_RECVPKTINFO) {
        let dst = match m.wire6 {
            Some((_, d)) => d,
            None if m.dst == stack::V6_LOOPBACK => {
                let mut a = [0u8; 16];
                a[15] = 1;
                a
            }
            None => stack::link_local6().unwrap_or([0; 16]),
        };
        out.extend_from_slice(&pktinfo6(dst, m.iif));
    }
    if s.opts.flag(41, 51) {
        out.extend_from_slice(&cmsg_int(41, IPV6_HOPLIMIT, m.ttl as i32));
    }
    out
}

/// The `sockaddr` of a datagram's source `ip:port` (an IPv6 one on the link: its 16 bytes
/// and scope).
fn src_sockaddr(s: &Sock, ip: [u8; 4], port: u16) -> Vec<u8> {
    if let (true, Some(RxMeta { wire6: Some((src, _)), iif, .. })) = (ip == stack::V6_WIRE, s.rx_meta) {
        return crate::mcopt::sa6_bytes(src, port, iif);
    }
    sockaddr_bytes(ip, port, s.v6)
}

/// A send's IPv6 destination on the link (link-local or multicast) when `read_sockaddr`
/// refused it: `(V6_WIRE, port)` and the send extras.
fn wire_dest(cx: &Cx, ptr: u64, len: u64) -> Option<(([u8; 4], u16), stack::SendExt)> {
    let raw = cx.copy_in(ptr, (len as usize).min(28)).ok()?;
    let (a, port, scope) = crate::mcopt::sa6_link(&raw)?;
    Some(((stack::V6_WIRE, port), stack::SendExt { dst6: Some(a), oif: scope, ..Default::default() }))
}

/// Pending revival: net-server went away and its sockets are to be made again.
static REVIVE: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);

/// net-server went away (lx-net's notification): its sockets are made again once the new
/// one answers ([`revive_due`]).
pub fn net_gone() {
    GONES.fetch_add(1, Ordering::AcqRel);
    REVIVE.store(true, Ordering::Release);
}

/// Review 1: how many times net-server went away (a revival round clears [`REVIVE`] only
/// if none came during it).
static GONES: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);

/// Review 1: when sockets with memberships still to make again were found (ticks; 0 none).
static REJOIN: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);

/// How long a revival keeps trying memberships whose interface is not back (ticks: 30 s).
const REJOIN_TICKS: u64 = 3000;

/// Review 2: when [`rejoin_due`] last tried (ticks): it tries about once a second, not on
/// every pass of the main loop (one request per pending membership).
static REJOIN_LAST: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);

/// Review 2: how often [`rejoin_due`] tries (ticks: 1 s).
const REJOIN_EVERY: u64 = 100;

impl Sock {
    /// Whether a net-server restart makes it again: listening and bound TCP sockets, UDP
    /// and ICMP sockets (a TCP connection is gone: its peer saw it reset).
    fn revivable(&self) -> bool {
        !self.closed && !self.no_revive && (self.handles().iter().all(Option::is_none) && self.stream || self.listener.is_some() || (self.bind_id.is_some() && self.tcp.is_none()) || (!self.stream && self.icmp.is_none() && !(self.raw && self.icmp.is_none())) || self.icmp.is_some())
    }

    /// Dead but waiting to be made again (calls wait, polls see nothing yet).
    fn reviving(&self) -> bool {
        self.dead() && self.revivable() && REVIVE.load(Ordering::Acquire)
    }

    /// Makes the socket again under the current net-server (same addresses, ports,
    /// options, memberships): `false` when it cannot be (it stays dead).
    fn revive(&mut self, slot: u32) -> bool {
        let old: Vec<u32> = self.handles().into_iter().flatten().collect();
        {
            let mut m = HMAP.lock();
            for h in old {
                if m.get(&h) == Some(&slot) {
                    m.remove(&h);
                }
            }
        }
        let (icmp, listener, bind_id, udp) = (self.icmp, self.listener, self.bind_id, self.udp);
        self.icmp = None;
        self.listener = None;
        self.bind_id = None;
        self.tcp = None;
        self.udp = None;
        self.gen = stack::gen();
        self.route = RouteState::default();
        let ns = self.ns;
        if self.stream && listener.is_none() && bind_id.is_none() {
            return true; // (never bound nor connected: nothing to make)
        }
        if icmp.is_some() {
            let h = stack::icmp_open_in(ns, self.raw, self.v6);
            if h == 0 {
                return false;
            }
            self.icmp = Some(h);
            track(h, slot);
            return true;
        }
        if listener.is_some() || bind_id.is_some() {
            let (v4, v6) = families(self, self.bound_ip);
            let (ra, rp) = (self.opts.flag(1, 2), self.opts.flag(1, 15));
            let Ok((b, port)) = stack::tcp_bind_in(ns, self.bound_ip, self.bound_port, ra, rp, v4, v6) else { return false };
            self.bind_id = Some(b);
            self.bound_port = port;
            track(b, slot);
            if listener.is_some() {
                let Ok(l) = stack::tcp_listen(b, self.backlog) else { return false };
                self.listener = Some(l);
                track(l, slot);
            }
            return true;
        }
        if udp.is_some() || !self.stream {
            let port = if self.udp_used { self.bound_port } else { 0 };
            let Ok(h) = stack::udp_open_in(ns, 0) else { return false };
            self.udp = Some(h);
            track(h, slot);
            if self.udp_used {
                let ip = self.bound_ip;
                match udp_bind_now(self, h, ip, port) {
                    Ok(p) => self.bound_port = p,
                    Err(_) => return false,
                }
            }
            sync_mc(self, h);
            // (review 1: a join that fails, its interface not back yet, is tried again)
            self.rejoin = self.mc.iter().copied().filter(|m| !rejoin_one(h, m)).collect();
            let _ = sync_hint(self, h);
            return true;
        }
        false
    }
}

/// After a net-server restart, once the new one answers: every socket that can be is made
/// again (`cupsd`'s listeners, `avahi-daemon`'s multicast sockets), the others stay dead;
/// their waiters are tried again. Called by the main thread.
pub fn revive_due() {
    if REJOIN.load(Ordering::Acquire) != 0 {
        let now = hydra_rt::sys::uptime_ticks();
        if now.saturating_sub(REJOIN_LAST.load(Ordering::Acquire)) >= REJOIN_EVERY {
            REJOIN_LAST.store(now, Ordering::Release);
            rejoin_due();
        }
    }
    if !REVIVE.load(Ordering::Acquire) || !stack::up() {
        return;
    }
    // (review 1: REVIVE stays set while the round runs: the sockets not reached yet wait
    // instead of failing; it is cleared after, unless net-server went away again meanwhile)
    let gones = GONES.load(Ordering::Acquire);
    let socks: Vec<(u32, Arc<YLock<Sock>>)> = SOCKS.lock().iter().map(|(&k, v)| (k, v.clone())).collect();
    let (mut ok, mut failed, mut waiting) = (0, 0, 0);
    let mut slots = Vec::new();
    for (slot, s) in socks {
        let mut g = s.lock();
        if !g.dead() || !g.revivable() {
            continue;
        }
        if g.revive(slot) {
            ok += 1;
            if !g.rejoin.is_empty() {
                waiting += 1;
            }
        } else {
            g.no_revive = true;
            g.gen = u64::MAX;
            failed += 1;
        }
        drop(g);
        slots.push(slot);
    }
    if GONES.load(Ordering::Acquire) == gones {
        REVIVE.store(false, Ordering::Release);
    }
    if waiting > 0 {
        // (review 2: every restart starts its own 30 s, a second one soon after included)
        REJOIN.store(hydra_rt::sys::uptime_ticks().max(1), Ordering::Release);
    }
    if ok + failed > 0 {
        hydra_rt::println!("[lx-net] net-server restarted: {} sockets made again, {} could not be, {} waiting for an interface to join their groups", ok, failed, waiting);
    }
    for slot in slots {
        crate::socket::poke(slot);
        refresh(slot, true);
    }
}

/// Joins `m` again on UDP handle `h`: whether it holds (made, or there already).
fn rejoin_one(h: u32, m: &crate::mcopt::Member) -> bool {
    let r = match m.group {
        crate::mcopt::Group::V4(a) => stack::udp_mcast4(h, true, a, m.ifindex, [0; 4]),
        crate::mcopt::Group::V6(a) => stack::udp_mcast6(h, true, a, m.ifindex),
    };
    matches!(r, Ok(_) | Err(-98)) // (-98: EADDRINUSE, joined already)
}

/// Review 1: tries the memberships a revival could not make again; after [`REJOIN_TICKS`]
/// the sockets still missing some count as not made again (logged).
fn rejoin_due() {
    let since = REJOIN.load(Ordering::Acquire);
    let late = hydra_rt::sys::uptime_ticks().saturating_sub(since) > REJOIN_TICKS;
    let socks: Vec<Arc<YLock<Sock>>> = SOCKS.lock().values().cloned().collect();
    let (mut left, mut lost) = (0, 0);
    for s in socks {
        let mut g = s.lock();
        if g.rejoin.is_empty() || g.closed {
            continue;
        }
        let h = match g.udp {
            Some(h) if !g.dead() => h,
            _ => {
                g.rejoin.clear();
                continue;
            }
        };
        let pending = core::mem::take(&mut g.rejoin);
        g.rejoin = pending.into_iter().filter(|m| !rejoin_one(h, m)).collect();
        if !g.rejoin.is_empty() {
            if late {
                g.rejoin.clear();
                lost += 1;
            } else {
                left += 1;
            }
        }
    }
    if lost > 0 {
        hydra_rt::println!("[lx-net] net-server restarted: {} sockets could not join their groups again", lost);
    }
    if left == 0 {
        REJOIN.store(0, Ordering::Release);
    }
}
// w27-m end

// ----------------------------------------------------------------------
// socket()
// ----------------------------------------------------------------------

/// `socket(AF_INET or AF_INET6, type, protocol)`: the new descriptor.
pub fn socket(cx: &Cx) -> i64 {
    let domain = cx.args[0] as u32;
    let ty = cx.args[1] as u32 & 0xf;
    let proto = cx.args[2] as u32;
    let icmp_proto = if domain == AF_INET6 { 58 } else { 1 };
    // wave15 GE: `socket(AF_INET, SOCK_RAW, IPPROTO_RAW)` for root: busybox's udhcpc (and
    // other tools) make one only for the interface ioctls; it sends and receives nothing here
    // (EOPNOTSUPP). Such a socket is `raw` without an ICMP handle.
    let ipraw = ty == SOCK_RAW && proto == 255 && domain == AF_INET;
    // (root of the first user namespace, as for packet sockets)
    if ipraw && (!cx.has_cap(CAP_NET_RAW) || cx.c.user_ns != 0) {
        return EPERM;
    }
    let (stream, icmp) = match ty {
        SOCK_RAW if ipraw => (false, None),
        SOCK_STREAM if matches!(proto, 0 | 6) => (true, None),
        SOCK_DGRAM if matches!(proto, 0 | 17) => (false, None),
        SOCK_DGRAM if proto == icmp_proto => (false, Some(false)),
        SOCK_RAW if proto == icmp_proto => {
            if !cx.has_cap(CAP_NET_RAW) {
                return EPERM;
            }
            (false, Some(true))
        }
        SOCK_STREAM | SOCK_DGRAM | SOCK_RAW => return EPROTONOSUPPORT,
        _ => return ESOCKTNOSUPPORT,
    };
    let slot = match crate::obj::alloc(LX_OBJ_KIND_INET) {
        Ok(s) => s,
        Err(e) => return e,
    };
    let inode = INODE.fetch_add(1, Ordering::Relaxed);
    let mut sock = Sock {
        gen: stack::gen(),
        stream,
        tcp: None,
        udp: None,
        bound_port: 0,
        peer: None,
        shut_rd: false,
        opts: Default::default(),
        bound_ip: [0; 4],
        bind_id: None,
        listener: None,
        uid: cx.c.euid,
        udp_used: false,
        v6: domain == AF_INET6,
        icmp: icmp.map(|raw| stack::icmp_open_in(ns_of(cx), raw, domain == AF_INET6)),
        raw: icmp == Some(true) || ipraw,
        rx_stamp: None,
        inode,
        rec: crate::sockkept::alloc(), // wave8 GX2
        img: Vec::new(),
        fp: None,
        ns: ns_of(cx), // wave13 GFX
        route: RouteState::default(), // w23-r
        rx_meta: None, // w27-m
        mc: Vec::new(),
        backlog: 128,
        no_revive: false,
        closed: false,
        rejoin: Vec::new(),
    };
    if let Some(h) = sock.icmp {
        track(h, slot);
    }
    if !stream && icmp.is_none() && !ipraw {
        let _ = sock.udp_id(slot);
    }
    let flags = cx.args[1] as u32 & (SOCK_NONBLOCK | SOCK_CLOEXEC);
    let bits = sock.poll_events();
    sock.persist();
    let key = sock.rec as u64;
    let arc = Arc::new(YLock::new(sock));
    SOCKS.lock().insert(slot, arc);
    crate::obj::set_ready(slot, bits, 0);
    let name = alloc::format!("socket:[{}]", inode);
    match crate::obj::install_keyed(cx, slot, LX_OBJ_KIND_INET, flags, 0o140777, cx.c.euid, cx.c.egid, name.as_bytes(), 0, key) {
        Ok(fd) => fd,
        Err(e) => {
            closed(slot);
            crate::obj::set_ready(slot, 0, 0);
            crate::obj::free(slot);
            e
        }
    }
}

// ----------------------------------------------------------------------
// The calls on a socket
// ----------------------------------------------------------------------

/// One attempt at call `cx` on its socket.
pub fn call(cx: &Cx, prog: &mut Prog) -> Out {
    let slot = cx.c.obj as u32;
    let Some(sock) = sock_of(slot) else { return Out::Done(EBADF) };
    let a = cx.args;
    // wave15 GE: an IPPROTO_RAW socket serves its ioctls, names and options only
    if !matches!(cx.nr, 16 | 48 | 51 | 54 | 55) && {
        let s = sock.lock();
        s.raw && s.icmp.is_none()
    } {
        return Out::Done(EOPNOTSUPP);
    }
    let r = match cx.nr {
        42 => return connect(cx, &sock, slot, a[1], a[2], prog),
        49 => bind(cx, &sock, slot),
        50 => listen(&sock, slot, a[1]),
        43 | 288 => return accept(cx, &sock, prog),
        44 => {
            let mut ext = stack::SendExt::default();
            let dest = if a[4] != 0 {
                let (v6, stream) = { let s = sock.lock(); (s.v6, s.stream) };
                match read_sockaddr(cx, a[4], a[5], v6) {
                    Ok(d) => d.map(|(ip, port)| (connect_target(&sock.lock(), ip), port)),
                    // w27-m: IPv6 link-local and multicast destinations
                    Err(e) => match (v6 && !stream).then(|| wire_dest(cx, a[4], a[5])).flatten() {
                        Some((d, x)) => {
                            ext = x;
                            Some(d)
                        }
                        None => return Out::Done(e),
                    },
                }
            } else {
                None
            };
            return send(cx, &sock, slot, &[(a[1], a[2])], a[3], dest, ext, prog);
        }
        45 => {
            let peek_len = a[2] as usize;
            return match recv(cx, &sock, slot, peek_len, a[3], prog) {
                Ok(Some((data, src, _))) => {
                    if let Err(e) = cx.copy_out_any(a[1], &data) {
                        return Out::Done(e);
                    }
                    if let Some((ip, port)) = src {
                        let v6 = sock.lock().v6;
                        if ip == stack::V6_WIRE && a[4] != 0 {
                            // w27-m: an IPv6 source on the link
                            let sa = src_sockaddr(&sock.lock(), ip, port);
                            if let Ok(b) = cx.copy_in(a[5], 4) {
                                let l = (u32::from_le_bytes(b[..4].try_into().unwrap()) as usize).min(sa.len());
                                let _ = cx.copy_out_any(a[4], &sa[..l]);
                                let _ = cx.copy_out(a[5], &(sa.len() as u32).to_le_bytes());
                            }
                        } else {
                            let _ = write_sockaddr(cx, a[4], a[5], ip, port, v6);
                        }
                    }
                    Out::Done(data.len() as i64)
                }
                Ok(None) => prog.wait(sock.lock().opts.rcv_timeout()),
                Err(e) => Out::Done(e),
            };
        }
        46 => return sendmsg(cx, &sock, slot, a[1], a[2], prog),
        47 => return recvmsg(cx, &sock, slot, a[1], a[2], prog),
        307 => {
            // sendmmsg: the first message may wait, the others go only if they can
            let mut sent = 0i64;
            for i in 0..a[2].min(1024) {
                let m = a[1] + i * 64;
                let r = if i == 0 {
                    match sendmsg(cx, &sock, slot, m, a[3], prog) {
                        Out::Done(r) => r,
                        Out::Block => return Out::Block,
                    }
                } else {
                    let mut p = Prog::new();
                    match sendmsg(cx, &sock, slot, m, a[3] | MSG_DONTWAIT, &mut p) {
                        Out::Done(r) => r,
                        Out::Block => EAGAIN,
                    }
                };
                if r < 0 {
                    return Out::Done(if sent > 0 { sent } else { r });
                }
                let _ = cx.copy_out(m + 56, &(r as u32).to_le_bytes());
                sent += 1;
            }
            sent
        }
        299 => {
            // recvmmsg: the first message may wait, then what is there
            let mut got = 0i64;
            for i in 0..a[2].min(1024) {
                let m = a[1] + i * 64;
                let flags = if got > 0 { a[3] | MSG_DONTWAIT } else { a[3] };
                let r = match recvmsg(cx, &sock, slot, m, flags, prog) {
                    Out::Done(r) => r,
                    Out::Block if got == 0 => return Out::Block,
                    Out::Block => EAGAIN,
                };
                if r < 0 {
                    return Out::Done(if got > 0 { got } else { r });
                }
                let _ = cx.copy_out(m + 56, &(r as u32).to_le_bytes());
                got += 1;
            }
            got
        }
        48 => {
            let mut s = sock.lock();
            if a[1] != 1 {
                s.shut_rd = true;
            }
            let r = match (a[1], s.tcp) {
                (1 | 2, Some(id)) => {
                    if !s.dead() {
                        stack::tcp_shutdown_write(id);
                    }
                    0
                }
                (_, None) if s.stream => ENOTCONN,
                _ => 0,
            };
            drop(s);
            // A receive blocked in another thread sees the end now
            crate::socket::poke(slot);
            r
        }
        51 | 52 => names(cx, &sock, cx.nr),
        54 => setsockopt(cx, &sock, slot),
        55 => getsockopt(cx, &sock),
        // read, write, readv, writev, ioctl on the socket
        0 => {
            return match recv(cx, &sock, slot, a[2] as usize, 0, prog) {
                Ok(Some((data, _, _))) => match cx.copy_out_any(a[1], &data) {
                    Ok(()) => Out::Done(data.len() as i64),
                    Err(e) => Out::Done(e),
                },
                Ok(None) => prog.wait(sock.lock().opts.rcv_timeout()),
                Err(e) => Out::Done(e),
            };
        }
        1 => return send(cx, &sock, slot, &[(a[1], a[2])], 0, None, Default::default(), prog),
        19 => {
            let segs = match read_iovecs(cx, a[1], a[2]) {
                Ok(v) => v,
                Err(e) => return Out::Done(e),
            };
            let total: u64 = segs.iter().map(|s| s.1).sum();
            return match recv(cx, &sock, slot, total as usize, 0, prog) {
                Ok(Some((data, _, _))) => match scatter(cx, &segs, &data) {
                    Ok(()) => Out::Done(data.len() as i64),
                    Err(e) => Out::Done(e),
                },
                Ok(None) => prog.wait(sock.lock().opts.rcv_timeout()),
                Err(e) => Out::Done(e),
            };
        }
        20 => {
            let segs = match read_iovecs(cx, a[1], a[2]) {
                Ok(v) => v,
                Err(e) => return Out::Done(e),
            };
            return send(cx, &sock, slot, &segs, 0, None, Default::default(), prog);
        }
        16 => ioctl(cx, &sock),
        _ => ENOTSOCK,
    };
    Out::Done(r)
}

/// `connect(addr, len)`.
fn connect(cx: &Cx, sock: &Arc<YLock<Sock>>, slot: u32, addr: u64, len: u64, prog: &mut Prog) -> Out {
    // A connect in progress, tried again (or made again after its net wait): wait for the
    // handshake
    // (wave8 GX2: a connect sent again after an lx-net restart is marked retried too; one
    // the old instance never started has no handle yet and starts now)
    let retried_fresh = prog.deadline.is_none() && cx.c.flags & LX_CALL_RETRIED != 0 && sock.lock().tcp.is_none();
    if (prog.deadline.is_some() || cx.c.flags & LX_CALL_RETRIED != 0) && !retried_fresh {
        let (id, dead) = {
            let s = sock.lock();
            (s.tcp, s.dead())
        };
        let Some(id) = id else { return Out::Done(ENOTCONN) };
        if dead {
            return Out::Done(stack::ECONNRESET);
        }
        let snap = stack::word_raw(id);
        return match stack::tcp_state(id) {
            stack::SYN_SENT => {
                prog.wait_on = Some((id, snap));
                if prog.deadline.is_none() {
                    // (made again after a net wait: no deadline of its own)
                    prog.on_signal = EINTR;
                    return prog.wait(None);
                }
                Out::Block
            }
            stack::CLOSED => Out::Done(stack::tcp_take_error(id).unwrap_or(stack::ECONNREFUSED)),
            _ => Out::Done(0),
        };
    }
    let v6 = sock.lock().v6;
    let dest = match read_sockaddr(cx, addr, len, v6) {
        Ok(d) => d.map(|(ip, port)| (connect_target(&sock.lock(), ip), port)),
        Err(e) => return Out::Done(e),
    };
    if let Some((ip, _)) = dest {
        let s = sock.lock();
        if s.v6 && s.opts.flag(41, 26) && !stack::is_v6(ip) {
            return Out::Done(ENETUNREACH);
        }
    }
    let timeout = {
        let mut s = sock.lock();
        if s.dead() {
            return Out::Done(if s.stream { stack::ECONNRESET } else { stack::ENETDOWN });
        }
        if s.icmp.is_some() || !s.stream {
            // w23-r: a connected datagram socket gets its route's source (`getsockname`), and
            // Linux's error when there is no route (`connect: Network is unreachable`)
            s.route.conn_src = [0; 4];
            if let Some((ip, _)) = dest {
                if s.bound_ip == [0; 4] && !stack::is_v6(ip) {
                    let dev = match out_dev(&mut s) {
                        Ok(d) => d,
                        Err(e) => return Out::Done(e),
                    };
                    match stack::route_get_m(s.ns, ip, dev, [0; 4], mark_of(&s)) { // (w28-v: the mark)
                        Ok(r) => s.route.conn_src = r.src,
                        // (w28-v review 1, K11: the kill switch refuses the sends, not the
                        // connect, as Linux's nftables reject does)
                        Err(-1) => {}
                        Err(e) if e != stack::ENETDOWN => return Out::Done(e),
                        Err(_) => {}
                    }
                }
            }
        }
        if s.icmp.is_some() {
            s.peer = dest;
            return Out::Done(0);
        }
        if !s.stream {
            let id = match s.udp_id(slot) {
                Ok(id) => id,
                Err(e) => return Out::Done(e),
            };
            s.udp_used = true;
            s.peer = dest;
            // w27-m: net-server delivers to a connected socket only from its peer
            let peer = dest.map_or(0, |(ip, port)| word_of(ip) << 16 | port as u64);
            let _ = stack::udp_setopt(id, NETS_UOPT_PEER, peer, 0);
            return Out::Done(0);
        }
        if s.listener.is_some() {
            return Out::Done(EISCONN);
        }
        s.opts.snd_timeout()
    };
    let nonblock = cx.nonblock();
    let Some((ip, port)) = dest else { return Out::Done(EAFNOSUPPORT) };
    if landlock(cx, port, CONNECT_TCP).is_err() {
        return Out::Done(EACCES);
    }
    let existing = sock.lock().tcp;
    let id = match existing {
        Some(id) => match stack::tcp_state(id) {
            stack::SYN_SENT => {
                if nonblock {
                    return Out::Done(EALREADY);
                }
                id
            }
            stack::CLOSED => return Out::Done(stack::tcp_take_error(id).unwrap_or(EISCONN)),
            _ => return Out::Done(EISCONN),
        },
        None => {
            // (w23-r: from the bound address and device)
            let (bound, ns, bip, dev, mark, uid) = {
                let mut s = sock.lock();
                let dev = match out_dev(&mut s) {
                    Ok(d) => d,
                    Err(e) => return Out::Done(e),
                };
                (s.bound_port, s.ns, s.bound_ip, dev, mark_of(&s), s.uid)
            };
            // w28-v: Tor mode sends the connection to Tor's TransPort (its original
            // destination kept for Tor's SO_ORIGINAL_DST)
            let tor = crate::tun::tor_target(ns, uid, ip, port);
            let (cip, cport, cbip) = match tor {
                Some((tip, tport)) => (tip, tport, if bip == [0; 4] || stack::is_v6(bip) { [0; 4] } else { bip }),
                None => (ip, port, bip),
            };
            match stack::tcp_connect_from(ns, cip, cport, if bound != 0 { Some(bound) } else { None }, cbip, if tor.is_some() { 0 } else { dev }, mark) {
                Ok(id) => {
                    if tor.is_some() {
                        if let Some((lport, _, _, lip)) = stack::tcp_info(id) {
                            crate::tun::note_orig(lip, lport, (ip, port), (cip, cport));
                        }
                    }
                    sock.lock().tcp = Some(id);
                    track(id, slot);
                    if nonblock {
                        return Out::Done(EINPROGRESS);
                    }
                    id
                }
                Err(e) => return Out::Done(e),
            }
        }
    };
    let snap = stack::word_raw(id);
    match stack::tcp_state(id) {
        stack::SYN_SENT => {
            prog.wait_on = Some((id, snap));
            // An interrupted or timed-out connect keeps going in the background (Linux)
            prog.on_timeout = EINPROGRESS;
            let o = prog.wait(timeout);
            prog.on_signal = EINTR;
            o
        }
        stack::CLOSED => Out::Done(stack::tcp_take_error(id).unwrap_or(stack::ECONNREFUSED)),
        _ => Out::Done(0),
    }
}

/// `bind(addr, len)`.
fn bind(cx: &Cx, sock: &Arc<YLock<Sock>>, slot: u32) -> i64 {
    let a = cx.args;
    let (v6, sns) = { let s = sock.lock(); (s.v6, s.ns) }; // wave16 GS: (and its namespace)
    if v6 && a[2] >= 4 {
        if let Ok(h) = cx.copy_in(a[1], 4) {
            let port = u16::from_be_bytes([h[2], h[3]]);
            if port != 0 && port < 1024 && !cap_over(cx, CAP_NET_BIND_SERVICE, sns) { // wave16 GS
                return EACCES;
            }
        }
    }
    match read_sockaddr(cx, a[1], a[2], v6).map_err(|e| if e == ENETUNREACH { EADDRNOTAVAIL } else { e }) {
        Ok(Some((ip, port))) => {
            let mut s = sock.lock();
            if s.dead() {
                return stack::ENETDOWN;
            }
            if let Some(id) = s.icmp {
                if ip != [0; 4] && !stack::is_local_in(s.ns, ip) {
                    return EADDRNOTAVAIL;
                }
                if !s.raw && port != 0 {
                    if let Err(e) = stack::icmp_set_ident(id, port) {
                        return e;
                    }
                }
                s.bound_ip = ip;
                return 0;
            }
            if s.v6 && s.opts.flag(41, 26) && ip != [0; 4] && !stack::is_v6(ip) {
                return EINVAL;
            }
            if s.stream && landlock(cx, port, BIND_TCP).is_err() {
                return EACCES;
            }
            // (w27-m: a datagram socket may bind a multicast group's address, as mDNS programs do)
            if ip != [0; 4] && !stack::is_local_in(s.ns, ip) && !(!s.stream && crate::mcopt::is_mcast4(ip)) {
                return EADDRNOTAVAIL;
            }
            if port != 0 && port < 1024 && !cap_over(cx, CAP_NET_BIND_SERVICE, s.ns) { // wave16 GS
                return EACCES;
            }
            if s.stream {
                if s.bind_id.is_some() || s.tcp.is_some() || s.listener.is_some() {
                    return EINVAL;
                }
                let ra = s.opts.flag(1, 2);
                let rp = s.opts.flag(1, 15);
                let (v4, v6) = families(&s, ip);
                match stack::tcp_bind_in(s.ns, ip, port, ra, rp, v4, v6) {
                    Ok((id, p)) => {
                        s.bind_id = Some(id);
                        track(id, slot);
                        s.bound_port = p;
                        s.bound_ip = ip;
                        0
                    }
                    Err(e) => e,
                }
            } else if s.udp.is_some() && s.udp_used {
                EINVAL
            } else {
                // w27-m: with Linux's sharing rules (SO_REUSEADDR, SO_REUSEPORT, families,
                // addresses, devices): several sockets on 5353, IPv4 and IPv6 apart
                let id = match s.udp_id(slot) {
                    Ok(id) => id,
                    Err(e) => return e,
                };
                match udp_bind_now(&mut s, id, ip, port) {
                    Ok(p) => {
                        s.udp_used = true;
                        s.bound_ip = ip;
                        s.bound_port = p;
                        0
                    }
                    Err(e) => e,
                }
            }
        }
        Ok(None) => 0,
        Err(e) => e,
    }
}

/// `listen(backlog)`.
fn listen(sock: &Arc<YLock<Sock>>, slot: u32, backlog: u64) -> i64 {
    let mut s = sock.lock();
    if !s.stream {
        return EOPNOTSUPP;
    }
    if s.tcp.is_some() {
        return EINVAL;
    }
    if s.dead() {
        return stack::ENETDOWN;
    }
    let b = backlog as i32;
    let backlog = if !(0..=4096).contains(&b) { 4096 } else { b as usize };
    s.backlog = backlog; // w27-m: for a listener made again after a restart
    if let Some(id) = s.listener {
        stack::tcp_set_backlog(id, backlog);
        return 0;
    }
    let bind = match s.bind_id {
        Some(b) => b,
        None => {
            let (v4, v6) = families(&s, [0; 4]);
            match stack::tcp_bind_in(s.ns, [0; 4], 0, false, false, v4, v6) {
                Ok((id, port)) => {
                    s.bind_id = Some(id);
                    track(id, slot);
                    s.bound_port = port;
                    id
                }
                Err(e) => return e,
            }
        }
    };
    match stack::tcp_listen(bind, backlog) {
        Ok(id) => {
            s.listener = Some(id);
            track(id, slot);
            0
        }
        Err(e) => e,
    }
}

/// `accept(addr, addrlen)` / `accept4(.., flags)`.
fn accept(cx: &Cx, sock: &Arc<YLock<Sock>>, prog: &mut Prog) -> Out {
    let a = cx.args;
    let flags = if cx.nr == 288 { a[3] } else { 0 };
    if flags & !((SOCK_NONBLOCK | SOCK_CLOEXEC) as u64) != 0 {
        return Out::Done(EINVAL);
    }
    let (lid, timeout, opts, v6, dead, listener_ns) = {
        let s = sock.lock();
        match s.listener {
            Some(l) => (l, s.opts.rcv_timeout(), s.opts.clone(), s.v6, s.dead(), s.ns),
            None => return Out::Done(EINVAL),
        }
    };
    if dead {
        // w27-m: a listener made again after a net-server restart: wait for it
        if sock.lock().reviving() {
            return if cx.nonblock() { Out::Done(EAGAIN) } else { prog.wait(timeout) };
        }
        return Out::Done(stack::ENETDOWN);
    }
    let snap = stack::word_raw(lid);
    crate::socket::resend_safe(cx, false); // wave8 GX2: the connection is taken now
    let Some(cid) = stack::tcp_accept(lid) else {
        prog.wait_on = Some((lid, snap));
        return if cx.nonblock() { Out::Done(EAGAIN) } else { prog.wait(timeout) };
    };
    let (lport, rip, rport, lip) = stack::tcp_info(cid).unwrap_or((0, [0; 4], 0, [0; 4]));
    let slot = match crate::obj::alloc(LX_OBJ_KIND_INET) {
        Ok(s) => s,
        Err(e) => {
            stack::tcp_close(cid);
            return Out::Done(e);
        }
    };
    let inode = INODE.fetch_add(1, Ordering::Relaxed);
    let mut conn = Sock {
        gen: stack::gen(),
        stream: true,
        tcp: Some(cid),
        udp: None,
        bound_port: lport,
        peer: None,
        shut_rd: false,
        opts,
        bound_ip: lip,
        bind_id: None,
        listener: None,
        uid: cx.c.euid,
        udp_used: false,
        v6,
        icmp: None,
        raw: false,
        rx_stamp: None,
        inode,
        rec: crate::sockkept::alloc(), // wave8 GX2
        img: Vec::new(),
        fp: None,
        ns: listener_ns, // wave13 GFX
        route: RouteState::default(), // w23-r
        rx_meta: None, // w27-m
        mc: Vec::new(),
        backlog: 128,
        no_revive: false,
        closed: false,
        rejoin: Vec::new(),
    };
    track(cid, slot);
    let bits = conn.poll_events();
    conn.persist();
    let key = conn.rec as u64;
    SOCKS.lock().insert(slot, Arc::new(YLock::new(conn)));
    crate::obj::set_ready(slot, bits, 0);
    let name = alloc::format!("socket:[{}]", inode);
    let fd = match crate::obj::install_keyed(cx, slot, LX_OBJ_KIND_INET, flags as u32 & (SOCK_NONBLOCK | SOCK_CLOEXEC), 0o140777, cx.c.euid, cx.c.egid, name.as_bytes(), 0, key) {
        Ok(fd) => fd,
        Err(e) => {
            closed(slot);
            crate::obj::set_ready(slot, 0, 0);
            crate::obj::free(slot);
            return Out::Done(e);
        }
    };
    if a[1] != 0 {
        if let Err(e) = write_sockaddr(cx, a[1], a[2], rip, rport, v6) {
            return Out::Done(e);
        }
    }
    Out::Done(fd)
}

/// Sends the bytes at `segs` (TCP: as much as fits, waiting for room unless non-blocking;
/// UDP and ICMP: one datagram).
fn send(cx: &Cx, sock: &Arc<YLock<Sock>>, slot: u32, segs: &[(u64, u64)], flags: u64, dest: Option<([u8; 4], u16)>, ext: stack::SendExt, prog: &mut Prog) -> Out {
    let total: usize = segs.iter().map(|s| s.1 as usize).sum();
    let icmp = {
        let mut s = sock.lock();
        let r = s.icmp.map(|id| (id, dest.or(s.peer), s.dead()));
        if let Some((id, _, false)) = r {
            if let Err(e) = sync_hint(&mut s, id) {
                return Out::Done(e); // w23-r
            }
        }
        r
    };
    if let Some((id, to, dead)) = icmp {
        let Some((ip, _)) = to else { return Out::Done(EDESTADDRREQ) };
        if dead {
            return Out::Done(stack::ENETDOWN);
        }
        let data = match gather(cx, segs, 0, total.min(65536)) {
            Ok(d) => d,
            Err(e) => return Out::Done(e),
        };
        crate::socket::resend_safe(cx, false); // wave8 GX2: the datagram goes now
        return Out::Done(match stack::icmp_send(id, ip, &data) {
            Ok(n) => n as i64,
            Err(e) => e,
        });
    }
    let (stream, tcp, timeout, dead, nosigpipe) = {
        let s = sock.lock();
        // (wave12 GFN: FreeBSD's SO_NOSIGPIPE)
        (s.stream, s.tcp, s.opts.snd_timeout(), s.dead(), s.opts.flag(crate::fbsd::FBSD_SOL_SOCKET as u32, crate::fbsd::FBSD_SO_NOSIGPIPE as u32))
    };
    let nonblock = cx.nonblock() || flags & MSG_DONTWAIT != 0;
    if stream {
        let Some(id) = tcp else { return Out::Done(ENOTCONN) };
        let fail = |e: i64| {
            if e == EPIPE || e == stack::ECONNRESET {
                if flags & MSG_NOSIGNAL == 0 && !nosigpipe {
                    let _ = sys::lx_obj(LX_OBJ_SIGTHREAD, cx.id, 13, 0); // SIGPIPE
                }
                EPIPE
            } else {
                e
            }
        };
        if dead {
            return Out::Done(if prog.sent > 0 { prog.sent as i64 } else { fail(stack::ECONNRESET) });
        }
        while prog.sent < total {
            let chunk = match gather(cx, segs, prog.sent, (total - prog.sent).min(stack::REGION)) {
                Ok(d) => d,
                Err(e) => return Out::Done(if prog.sent > 0 { prog.sent as i64 } else { e }),
            };
            let snap = stack::word_raw(id);
            crate::socket::resend_safe(cx, false); // wave8 GX2: the bytes go now
            crate::socket::partial_in_flight(cx); // wave8 GX2
            match stack::tcp_send(id, &chunk) {
                Ok(0) => {
                    prog.wait_on = Some((id, snap));
                    if nonblock {
                        return Out::Done(if prog.sent > 0 { prog.sent as i64 } else { EAGAIN });
                    }
                    // (wave8 GX2: a wait with bytes sent tells the kernel their count,
                    // `socket::by_kind`, so a restart answers it instead of sending it again)
                    if prog.sent > 0 {
                        crate::socket::partial(cx, prog.sent);
                    }
                    return prog.wait(timeout);
                }
                Ok(n) => {
                    prog.sent += n;
                    crate::socket::partial(cx, prog.sent); // wave8 GX2
                    if nonblock {
                        break;
                    }
                }
                Err(e) if prog.sent > 0 => {
                    let _ = e;
                    break;
                }
                Err(e) => return Out::Done(fail(e)),
            }
        }
        return Out::Done(prog.sent as i64);
    }
    let (ip, port) = match dest.or(sock.lock().peer) {
        Some(d) => d,
        None => return Out::Done(EDESTADDRREQ),
    };
    // w27-m: a broadcast needs SO_BROADCAST (Linux: EACCES)
    if ip[3] == 255 && !sock.lock().opts.flag(1, 6) {
        let ns = sock.lock().ns;
        let directed = ip == [255; 4]
            || stack::iflist(ns).iter().any(|i| {
                i.addrs.iter().any(|&(a, p)| p > 0 && p < 31 && (u32::from_be_bytes(a) | (u32::MAX >> p)) == u32::from_be_bytes(ip))
            });
        if directed {
            return Out::Done(EACCES);
        }
    }
    if dead {
        // (w27-m: one made again after a net-server restart waits for it)
        if sock.lock().reviving() {
            return Out::Done(if nonblock { EAGAIN } else { stack::ENETDOWN });
        }
        return Out::Done(stack::ENETDOWN);
    }
    let id = {
        let mut s = sock.lock();
        s.udp_used = true;
        match s.udp_id(slot) {
            Ok(id) => {
                if let Err(e) = sync_hint(&mut s, id) {
                    return Out::Done(e); // w23-r
                }
                id
            }
            Err(e) => return Out::Done(e),
        }
    };
    let data = match gather(cx, segs, 0, total.min(65536)) {
        Ok(d) => d,
        Err(e) => return Out::Done(e),
    };
    // (review 1: sent with the socket locked and its handle checked: a revival after a
    // net-server restart may have swapped it meanwhile)
    let g = sock.lock();
    if g.dead() || g.udp != Some(id) {
        return Out::Done(if nonblock { EAGAIN } else { stack::ENETDOWN });
    }
    crate::socket::resend_safe(cx, false); // wave8 GX2: the datagram goes now
    // w27-m: IPv6 on the link, IP_PKTINFO / IPV6_PKTINFO, a TTL for this datagram
    let r = if ext == stack::SendExt::default() { stack::udp_send(id, ip, port, &data) } else { stack::udp_send2(id, ip, port, &data, ext) };
    drop(g);
    Out::Done(match r {
        Ok(n) => n as i64,
        Err(e) => e,
    })
}

/// One receive of at most `cap` bytes: `Some((data, source, truncated))`, or `None` when
/// a blocking call must wait (a non-blocking one gets `EAGAIN`).
#[allow(clippy::type_complexity)]
fn recv(cx: &Cx, sock: &Arc<YLock<Sock>>, slot: u32, cap: usize, flags: u64, prog: &mut Prog) -> Result<Option<(Vec<u8>, Option<([u8; 4], u16)>, bool)>, i64> {
    let (stream, tcp, shut_rd, dead) = {
        let s = sock.lock();
        (s.stream, s.tcp, s.shut_rd, s.dead())
    };
    let nonblock = cx.nonblock() || flags & MSG_DONTWAIT != 0;
    let peek = flags & MSG_PEEK != 0;
    let wait = || if nonblock { Err(EAGAIN) } else { Ok(None) };
    let icmp = {
        let s = sock.lock();
        s.icmp.map(|id| (id, icmp_filter(&s)))
    };
    if let Some((id, filter)) = icmp {
        if dead {
            return Err(stack::ENETDOWN);
        }
        loop {
            let snap = stack::word_raw(id);
            if !peek {
                crate::socket::resend_safe(cx, false); // wave8 GX2: the datagram is taken now
            }
            match stack::icmp_recv(id, peek) {
                None => {
                    prog.wait_on = Some((id, snap));
                    return wait();
                }
                Some((_, d, _)) if !peek && filter.as_ref().is_some_and(|f| f(&d)) => continue,
                Some((src, mut data, arrived)) => {
                    sock.lock().rx_stamp = Some(arrived);
                    let trunc = data.len() > cap;
                    data.truncate(cap);
                    return Ok(Some((data, Some((src, 0)), trunc)));
                }
            }
        }
    }
    if stream {
        let Some(id) = tcp else { return Err(ENOTCONN) };
        if shut_rd {
            return Ok(Some((Vec::new(), None, false)));
        }
        if dead {
            return Err(stack::ECONNRESET);
        }
        if cap == 0 {
            return Ok(Some((Vec::new(), None, false)));
        }
        let snap = stack::word_raw(id);
        if !peek {
            crate::socket::resend_safe(cx, false); // wave8 GX2: the bytes are taken now
        }
        return match stack::tcp_recv(id, cap, peek) {
            Ok((d, false)) if d.is_empty() => {
                if stack::tcp_state(id) == stack::CLOSED {
                    Ok(Some((d, None, false)))
                } else {
                    prog.wait_on = Some((id, snap));
                    wait()
                }
            }
            Ok((d, _)) => Ok(Some((d, None, false))),
            Err(e) => Err(e),
        };
    }
    if dead {
        // w27-m: made again after a net-server restart: wait for it
        if sock.lock().reviving() {
            return wait();
        }
        return Err(stack::ENETDOWN);
    }
    // (review 1: the socket stays locked over the request: a net-server restart's revival
    // cannot swap its handle in between, so a handle of the old instance never reaches the
    // new one, where its number may be another socket's)
    let mut s = sock.lock();
    if s.dead() {
        return if s.reviving() { wait() } else { Err(stack::ENETDOWN) };
    }
    let id = s.udp_id(slot)?;
    let snap = stack::word_raw(id);
    prog.wait_on = Some((id, snap));
    if !peek {
        crate::socket::resend_safe(cx, false); // wave8 GX2: the datagram is taken now
    }
    match stack::udp_recv2(id, peek) {
        Some(rx) => {
            s.rx_stamp = Some(rx.stamp);
            // w27-m: where it came in (control messages, IPv6 sources on the link)
            s.rx_meta = Some(RxMeta { dst: rx.dst, iif: rx.iif, ttl: rx.ttl, wire6: rx.wire6 });
            let trunc = rx.whole > cap;
            let mut data = rx.data;
            data.truncate(cap);
            Ok(Some((data, Some((rx.src, rx.sport)), trunc)))
        }
        None => wait(),
    }
}

/// `sendmsg(msg, flags)`.
fn sendmsg(cx: &Cx, sock: &Arc<YLock<Sock>>, slot: u32, msg: u64, flags: u64, prog: &mut Prog) -> Out {
    // wave12 GFN: FreeBSD's msghdr is 48 bytes
    let hdr = match if crate::fbsdsvc::is_fbsd(cx) { cx.copy_in(msg, 48).map(|h| crate::fbsd::msghdr_in(&h)) } else { cx.copy_in(msg, 56) } {
        Ok(h) => h,
        Err(e) => return Out::Done(e),
    };
    let (name, namelen, iov, iovlen) = (Cx::u64_at(&hdr, 0), u32::from_le_bytes(hdr[8..12].try_into().unwrap()) as u64, Cx::u64_at(&hdr, 16), Cx::u64_at(&hdr, 24));
    let (v6, stream) = {
        let s = sock.lock();
        (s.v6, s.stream)
    };
    let mut ext = stack::SendExt::default();
    let dest = if name != 0 {
        match read_sockaddr(cx, name, namelen, v6) {
            Ok(d) => d.map(|(ip, port)| (connect_target(&sock.lock(), ip), port)),
            // w27-m: IPv6 link-local and multicast destinations
            Err(e) => match (v6 && !stream).then(|| wire_dest(cx, name, namelen)).flatten() {
                Some((d, x)) => {
                    ext = x;
                    Some(d)
                }
                None => return Out::Done(e),
            },
        }
    } else {
        None
    };
    // w27-m: IP_PKTINFO / IPV6_PKTINFO / IP_TTL / IPV6_HOPLIMIT control messages
    let (control, controllen) = (Cx::u64_at(&hdr, 32), Cx::u64_at(&hdr, 40));
    if control != 0 && controllen >= 16 && !stream && !crate::fbsdsvc::is_fbsd(cx) {
        let c = match cx.copy_in(control, (controllen as usize).min(4096)) {
            Ok(c) => c,
            Err(e) => return Out::Done(e),
        };
        match crate::mcopt::send_ctl(&c, v6) {
            Ok(k) => {
                if k.oif != 0 {
                    ext.oif = k.oif;
                }
                ext.src = k.src;
                ext.ttl = k.ttl;
                if let (Some(s6), None) = (k.src6, ext.dst6) {
                    // (a v6 source on a v4-mapped send: its v4 address)
                    if s6[..12] == [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff] {
                        ext.src = s6[12..].try_into().unwrap();
                    }
                }
                // (review 1: the source must be one of the namespace's own addresses, no
                // spoofing: IPv4 as Linux's route lookup with a foreign source, ENETUNREACH
                // (measured), IPv6 as ip6_datagram_send_ctl, EINVAL)
                let ns = sock.lock().ns;
                if ext.src != [0; 4] && !stack::is_local_in(ns, ext.src) {
                    return Out::Done(ENETUNREACH);
                }
                if let Some(s6) = k.src6 {
                    let mapped = s6[..12] == [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff];
                    let ok = s6 == [0; 16] || mapped || s6 == V6_LOOPBACK16 || stack::is_link_local6_in(ns, s6);
                    if !ok {
                        return Out::Done(EINVAL);
                    }
                }
            }
            Err(e) => return Out::Done(e),
        }
    }
    let segs = match read_iovecs(cx, iov, iovlen) {
        Ok(v) => v,
        Err(e) => return Out::Done(e),
    };
    send(cx, sock, slot, &segs, flags, dest, ext, prog)
}

/// `recvmsg(msg, flags)`.
fn recvmsg(cx: &Cx, sock: &Arc<YLock<Sock>>, slot: u32, msg: u64, flags: u64, prog: &mut Prog) -> Out {
    let fbsd = crate::fbsdsvc::is_fbsd(cx); // wave12 GFN: FreeBSD's msghdr, sockaddr, cmsghdr
    let mut hdr = match if fbsd { cx.copy_in(msg, 48).map(|h| crate::fbsd::msghdr_in(&h)) } else { cx.copy_in(msg, 56) } {
        Ok(h) => h,
        Err(e) => return Out::Done(e),
    };
    let (name, namelen, iov, iovlen, control, controllen) = (
        Cx::u64_at(&hdr, 0),
        u32::from_le_bytes(hdr[8..12].try_into().unwrap()) as usize,
        Cx::u64_at(&hdr, 16),
        Cx::u64_at(&hdr, 24),
        Cx::u64_at(&hdr, 32),
        Cx::u64_at(&hdr, 40),
    );
    let iovs = match read_iovecs(cx, iov, iovlen) {
        Ok(v) => v,
        Err(e) => return Out::Done(e),
    };
    let total: u64 = iovs.iter().map(|&(_, l)| l).sum();
    let (data, src, trunc) = match recv(cx, sock, slot, total as usize, flags, prog) {
        Ok(Some(r)) => r,
        Ok(None) => return prog.wait(sock.lock().opts.rcv_timeout()),
        Err(e) => return Out::Done(e),
    };
    if let Err(e) = scatter(cx, &iovs, &data) {
        return Out::Done(e);
    }
    let (v6, stream) = {
        let s = sock.lock();
        (s.v6, s.stream)
    };
    // msg_namelen
    let mut nlen = 0u32;
    if let (Some((ip, port)), true) = (src, name != 0) {
        let sa = if ip == stack::V6_WIRE { src_sockaddr(&sock.lock(), ip, port) } else { sockaddr_bytes(ip, port, v6) }; // w27-m
        let sa = if fbsd { crate::fbsd::sa_out(&sa) } else { sa };
        let _ = cx.copy_out_any(name, &sa[..namelen.min(sa.len())]);
        nlen = sa.len() as u32;
    }
    hdr[8..12].copy_from_slice(&nlen.to_le_bytes());
    // Control messages: SO_TIMESTAMP(NS) first, then IP_TTL / IPV6_HOPLIMIT when asked
    let want = {
        let s = sock.lock();
        if stream {
            None
        } else if s.v6 && s.opts.flag(41, 51) {
            Some((41u32, 52u32))
        } else if !s.v6 && s.opts.flag(0, 12) {
            Some((0, 2))
        } else {
            None
        }
    };
    let stamp = {
        let s = sock.lock();
        let ns = s.opts.flag(1, 35);
        if (s.opts.flag(1, 29) || ns) && !stream {
            s.rx_stamp.map(|t| (t, ns))
        } else {
            None
        }
    };
    let mut cmsgs: Vec<u8> = Vec::new();
    if let (Some((t, ns)), true) = (stamp, control != 0 && controllen >= 32) {
        let mut c = [0u8; 32];
        c[0..8].copy_from_slice(&32u64.to_le_bytes());
        c[8..12].copy_from_slice(&1u32.to_le_bytes());
        c[12..16].copy_from_slice(&(if ns { 35u32 } else { 29u32 }).to_le_bytes());
        c[16..24].copy_from_slice(&(t / 1_000_000_000).to_le_bytes());
        let sub = if ns { t % 1_000_000_000 } else { (t % 1_000_000_000) / 1000 };
        c[24..32].copy_from_slice(&sub.to_le_bytes());
        cmsgs.extend_from_slice(&c);
    }
    // w27-m: IP_PKTINFO / IP_TTL / IPV6_PKTINFO / IPV6_HOPLIMIT from where it came in
    // (a datagram without it, ICMP: the fixed TTL as before)
    let mut ctrunc = false;
    let has_meta = !stream && sock.lock().rx_meta.is_some() && sock.lock().udp.is_some();
    if has_meta {
        let more = rx_cmsgs(&sock.lock());
        // (only whole messages fit; what does not is cut, MSG_CTRUNC)
        let mut off = 0;
        while off + 16 <= more.len() {
            let l = u64::from_le_bytes(more[off..off + 8].try_into().unwrap()) as usize;
            let step = (l + 7) & !7;
            if control == 0 || (cmsgs.len() + step) as u64 > controllen {
                ctrunc = true;
                break;
            }
            cmsgs.extend_from_slice(&more[off..(off + step).min(more.len())]);
            off += step;
        }
    } else if let (Some((level, ty)), true) = (want, control != 0 && controllen >= cmsgs.len() as u64 + 24) {
        let mut c = [0u8; 24];
        c[0..8].copy_from_slice(&20u64.to_le_bytes());
        c[8..12].copy_from_slice(&level.to_le_bytes());
        c[12..16].copy_from_slice(&ty.to_le_bytes());
        c[16..20].copy_from_slice(&64i32.to_le_bytes());
        cmsgs.extend_from_slice(&c);
    }
    if fbsd {
        cmsgs = crate::fbsd::cmsgs_out(&cmsgs);
    }
    let used = if !cmsgs.is_empty() && cx.copy_out(control, &cmsgs).is_ok() { cmsgs.len() as u64 } else { 0 };
    hdr[40..48].copy_from_slice(&used.to_le_bytes());
    let mflags: i32 = if trunc { MSG_TRUNC as i32 } else { 0 } | if ctrunc { 8 } else { 0 }; // (MSG_CTRUNC)
    hdr[48..52].copy_from_slice(&mflags.to_le_bytes());
    if fbsd {
        hdr = crate::fbsd::msghdr_out(&hdr);
    }
    // The header back in one write (msg_namelen, msg_controllen, msg_flags)
    if let Err(e) = cx.copy_out(msg, &hdr) {
        return Out::Done(e);
    }
    Out::Done(data.len() as i64)
}

/// `getsockname` (51) / `getpeername` (52).
fn names(cx: &Cx, sock: &Arc<YLock<Sock>>, nr: u64) -> i64 {
    let s = sock.lock();
    if s.dead() {
        return if nr == 52 { ENOTCONN } else { write_sockaddr(cx, cx.args[1], cx.args[2], s.bound_ip, s.bound_port, s.v6).map_or_else(|e| e, |()| 0) };
    }
    let me = stack::iface().ip;
    let (ip, port) = if nr == 51 && s.icmp.is_some() {
        let id = s.icmp.unwrap();
        (if s.bound_ip == [0; 4] { s.route.conn_src } else { s.bound_ip }, if s.raw { if s.v6 { 58 } else { 1 } } else { stack::icmp_ident(id) })
    } else if nr == 51 {
        match (s.tcp.and_then(stack::tcp_info), s.udp) {
            (Some((lp, _, _, lip)), _) => (lip, lp),
            // (w23-r: a connected socket's route's source)
            (None, Some(id)) => (if s.bound_ip != [0; 4] { s.bound_ip } else if s.route.conn_src != [0; 4] { s.route.conn_src } else { me }, stack::udp_port(id)),
            _ => (s.bound_ip, s.bound_port),
        }
    } else {
        match (s.tcp.and_then(stack::tcp_info), s.peer) {
            (Some((lp, rip, rp, lip)), _) => crate::tun::peer_of(lip, lp, rip, rp), // (w28-v: Tor mode)
            (None, Some(p)) => p,
            _ => return ENOTCONN,
        }
    };
    let v6 = s.v6;
    drop(s);
    match write_sockaddr(cx, cx.args[1], cx.args[2], ip, port, v6) {
        Ok(()) => 0,
        Err(e) => e,
    }
}

/// `setsockopt(level, optname, optval, optlen)`.
fn setsockopt(cx: &Cx, sock: &Arc<YLock<Sock>>, slot: u32) -> i64 {
    let a = cx.args;
    if (a[4] as i32) < 0 {
        return EINVAL;
    }
    let val = match cx.copy_in_any(a[3], (a[4] as usize).min(4096)) {
        Ok(v) => v,
        Err(e) => return e,
    };
    let mut s = sock.lock();
    // wave12 GFN: FreeBSD's SO_NOSIGPIPE (no Linux twin): kept as an option of its own
    if crate::fbsdsvc::is_fbsd(cx) && a[1] == crate::fbsd::FBSD_SOL_SOCKET && crate::fbsd::kept_option(a[2]) {
        if val.len() < 4 {
            return EINVAL;
        }
        s.opts.put(a[1] as u32, a[2] as u32, &val[..4]);
        return 0;
    }
    let (stream, v6) = (s.stream, s.v6);
    if v6 && a[1] == 41 && a[2] == 26 && (s.bind_id.is_some() || s.tcp.is_some() || s.listener.is_some() || s.udp_used) {
        return EINVAL;
    }
    if s.icmp.is_some() && a[2] == 1 && ((!v6 && a[1] == 255) || (v6 && a[1] == 58)) {
        if !s.raw || val.len() < if v6 { 32 } else { 4 } {
            return if s.raw { EINVAL } else { -92 };
        }
        s.opts.put(a[1] as u32, 1, &val[..if v6 { 32 } else { 4 }]);
        return 0;
    }
    if val.is_empty() && a[3] == 0 && a[4] != 0 {
        return EFAULT;
    }
    let caps = caps_over(cx, s.ns); // wave16 GS
    // w27-m: multicast memberships and interfaces
    if let Some(r) = mc_setsockopt(&mut s, slot, a[1] as u32, a[2] as u32, &val) {
        return r;
    }
    // w23-r: SO_BINDTODEVICE names an interface of the socket's namespace
    if a[1] == 1 && a[2] == 25 {
        let name: Vec<u8> = val.iter().copied().take(16).take_while(|&b| b != 0).collect();
        let idx = if name.is_empty() {
            0
        } else {
            match dev_index(s.ns, &name) {
                Ok(0) => return -19, // ENODEV
                Ok(i) => i,
                Err(e) => return e,
            }
        };
        let r = s.opts.set(1, 25, &val, stream, v6, caps);
        if r == 0 {
            s.route.dev = idx;
            mc_after_set(&mut s, 1, 25); // w27-m
        }
        return r;
    }
    // w29-a review 2: SO_SNDBUFFORCE/SO_RCVBUFFORCE are the machine's memory: CAP_NET_ADMIN of
    // the initial user namespace (Linux's `sockopt_capable`), not one held through the
    // caller's own user namespace (LX_OBJ_FLAGS_NSCAPS)
    if a[1] == 1 && matches!(a[2], 32 | 33) && cx.c.obj_flags & LX_OBJ_FLAGS_NSCAPS != 0 {
        return EPERM;
    }
    let r = s.opts.set(a[1] as u32, a[2] as u32, &val, stream, v6, caps);
    if r == 0 {
        mc_after_set(&mut s, a[1] as u32, a[2] as u32); // w27-m
    }
    r
}

/// `getsockopt(level, optname, optval, optlen*)`.
fn getsockopt(cx: &Cx, sock: &Arc<YLock<Sock>>) -> i64 {
    let a = cx.args;
    let len = match cx.copy_in(a[4], 4) {
        Ok(b) => i32::from_le_bytes(b[..4].try_into().unwrap()),
        Err(e) => return e,
    };
    if len < 0 {
        return EINVAL;
    }
    let v = {
        let s = sock.lock();
        // w28-v: SO_ORIGINAL_DST (SOL_IP 80) of a connection Tor mode redirected
        if a[1] == 0 && a[2] == 80 && s.stream {
            let Some((_, rip, rport, _)) = s.tcp.and_then(stack::tcp_info) else { return ENOTCONN };
            match crate::tun::orig_dst(rip, rport) {
                Ok(b) => b.to_vec(),
                Err(e) => return e,
            }
        } else if s.raw && a[2] == 1 && ((!s.v6 && a[1] == 255) || (s.v6 && a[1] == 58)) {
            let n = if s.v6 { 32 } else { 4 };
            s.opts.value(a[1] as u32, 1).map_or(alloc::vec![0; n], |v| v.to_vec())
        } else if crate::fbsdsvc::is_fbsd(cx) && a[1] == crate::fbsd::FBSD_SOL_SOCKET && crate::fbsd::kept_option(a[2]) {
            // wave12 GFN
            s.opts.value(a[1] as u32, a[2] as u32).map_or(alloc::vec![0; 4], |v| v.to_vec())
        } else {
            let state = if s.dead() { s.tcp.map(|_| stack::CLOSED) } else { s.tcp.map(stack::tcp_state) };
            let error = if a[1] == 1 && a[2] == 4 {
                if s.dead() {
                    s.tcp.map_or(0, |_| stack::ECONNRESET)
                } else {
                    s.tcp.and_then(stack::tcp_take_error).unwrap_or(0)
                }
            } else {
                0
            };
            let info = SockInfo {
                kind: if s.raw { 2 } else if s.icmp.is_some() { 1 } else { 0 },
                v6: s.v6,
                listening: s.listener.is_some(),
                stream: s.stream,
                connected: matches!(state, Some(st) if st != stack::SYN_SENT && st != stack::CLOSED) || s.peer.is_some(),
                error,
                tcp_state: match state {
                    Some(st) => tcp_state_num(st),
                    None => 7,
                },
            };
            match s.opts.get(a[1] as u32, a[2] as u32, &info) {
                // wave12 GFN: SO_ERROR's errno and SO_DOMAIN's family in FreeBSD's numbers
                Ok(mut v) if crate::fbsdsvc::is_fbsd(cx) && a[1] == 1 && (a[2] == 4 || a[2] == 39) && v.len() >= 4 => {
                    let x = u32::from_le_bytes(v[..4].try_into().unwrap());
                    let y = if a[2] == 4 { crate::fbsd::errno_out(x) } else { crate::fbsd::family_out(x as u16) as u32 };
                    v[..4].copy_from_slice(&y.to_le_bytes());
                    v
                }
                Ok(v) => v,
                Err(e) => return e,
            }
        }
    };
    let n = v.len().min(len as usize);
    match cx.copy_out_any(a[3], &v[..n]).and_then(|_| cx.copy_out(a[4], &(n as u32).to_le_bytes())) {
        Ok(()) => 0,
        Err(e) => e,
    }
}

/// `ioctl` on a socket: `SIOCGSTAMP`/`SIOCGSTAMPNS`, `FIONREAD` (`FIONBIO` and close-on-exec
/// are the kernel's; the interface queries `SIOCGIF*` too, for any descriptor).
fn ioctl(cx: &Cx, sock: &Arc<YLock<Sock>>) -> i64 {
    let (cmd, arg) = (cx.args[1], cx.args[2]);
    match cmd {
        0x8906 | 0x8907 => {
            let Some(t) = sock.lock().rx_stamp else { return -2 };
            let sub = if cmd == 0x8906 { (t % 1_000_000_000) / 1000 } else { t % 1_000_000_000 };
            let mut b = [0u8; 16];
            b[0..8].copy_from_slice(&(t / 1_000_000_000).to_le_bytes());
            b[8..16].copy_from_slice(&sub.to_le_bytes());
            cx.copy_out(arg, &b).map_or_else(|e| e, |()| 0)
        }
        0x541B => {
            let n = {
                let s = sock.lock();
                if s.dead() {
                    0
                } else if let Some(id) = s.tcp {
                    stack::tcp_pending(id)
                } else {
                    s.udp.and_then(|id| stack::udp_recv(id, true)).map_or(0, |(_, _, _, whole, _)| whole)
                }
            };
            cx.copy_out(arg, &(n as i32).to_le_bytes()).map_or_else(|e| e, |()| 0)
        }
        r if r & 0xFF00 == 0x5400 => ENOTTY,
        // w27-m: SIOCGIFTXQLEN / SIOCSIFTXQLEN (the kernel answers the get first; this is
        // its fallback and the set)
        0x8942 | 0x8943 if !crate::fbsdsvc::is_fbsd(cx) => {
            let ns = sock.lock().ns;
            let req = match cx.copy_in(arg, 40) {
                Ok(r) => r,
                Err(e) => return e,
            };
            let end = req[..16].iter().position(|&b| b == 0).unwrap_or(16);
            let Ok(ifs) = stack::iflist_checked(ns) else { return -19 };
            let Some(i) = ifs.iter().find(|i| i.name.as_bytes() == &req[..end]) else { return -19 };
            if cmd == 0x8942 {
                return cx.copy_out(arg + 16, &(i.txqlen as i32).to_le_bytes()).map_or_else(|e| e, |()| 0);
            }
            if !cap_over(cx, 12, ns) {
                return -1; // EPERM (CAP_NET_ADMIN)
            }
            let q = i32::from_le_bytes(req[16..20].try_into().unwrap());
            if q < 0 {
                return EINVAL;
            }
            match stack::link_set(ns, i.index, 6, q as u64) {
                Ok(()) => 0,
                Err(e) => e,
            }
        }
        // w28-v: SIOCSIFMTU / SIOCSIFFLAGS (IFF_UP only), as `ip link set` does them by
        // rtnetlink (wireguard-go sets its tun's MTU this way; the loopback and the cards stay
        // as they are, as rtnetlink's)
        0x8922 | 0x8914 if !crate::fbsdsvc::is_fbsd(cx) => {
            let ns = sock.lock().ns;
            let req = match cx.copy_in(arg, 40) {
                Ok(r) => r,
                Err(e) => return e,
            };
            let end = req[..16].iter().position(|&b| b == 0).unwrap_or(16);
            let Ok(ifs) = stack::iflist_checked(ns) else { return -19 };
            let Some(i) = ifs.iter().find(|i| i.name.as_bytes() == &req[..end]) else { return -19 };
            if !cap_over(cx, 12, ns) {
                return -1; // EPERM (CAP_NET_ADMIN)
            }
            if i.kind == NETS_LINK_LO || i.kind == NETS_LINK_ETH {
                return 0;
            }
            let r = if cmd == 0x8922 {
                let mtu = i32::from_le_bytes(req[16..20].try_into().unwrap());
                if mtu <= 0 {
                    return EINVAL;
                }
                if mtu as u32 == i.mtu { Ok(()) } else { stack::link_set(ns, i.index, 4, mtu as u64) }
            } else {
                let up = u16::from_le_bytes([req[16], req[17]]) & 1 != 0;
                if up == (i.flags & 1 != 0) { Ok(()) } else { stack::link_set(ns, i.index, 1, up as u64) }
            };
            match r {
                Ok(()) => 0,
                Err(e) => e,
            }
        }
        // wave13 GFX: FreeBSD's interface ioctls (ifconfig), in the socket's namespace
        c if crate::fbsdsvc::is_fbsd(cx) && crate::fbsdif::is_if_ioctl(c as u32) => {
            let ns = sock.lock().ns;
            crate::fbsdif::ioctl(cx, ns, c as u32, arg)
        }
        _ => EINVAL,
    }
}

// ----------------------------------------------------------------------
// /proc/net
// ----------------------------------------------------------------------

/// Linux's TCP state numbers from net-server's.
fn tcp_state_num(s: u64) -> u8 {
    match s {
        NETS_TCP_ESTABLISHED => 1,
        NETS_TCP_SYN_SENT => 2,
        NETS_TCP_SYN_RECEIVED => 3,
        NETS_TCP_FIN_WAIT1 => 4,
        NETS_TCP_FIN_WAIT2 => 5,
        NETS_TCP_TIME_WAIT => 6,
        NETS_TCP_CLOSE_WAIT => 8,
        NETS_TCP_LAST_ACK => 9,
        NETS_TCP_CLOSING => 11,
        _ => 7,
    }
}

struct Owner {
    v6: bool,
    inode: u64,
    uid: u32,
    bound_ip: [u8; 4],
    peer: Option<([u8; 4], u16)>,
}

fn owners() -> BTreeMap<u32, Owner> {
    let socks: Vec<Arc<YLock<Sock>>> = SOCKS.lock().values().cloned().collect();
    let mut map = BTreeMap::new();
    for a in socks {
        let s = a.lock();
        if s.dead() {
            continue;
        }
        for id in [s.tcp, s.udp, s.listener].into_iter().flatten() {
            map.insert(id, Owner { v6: s.v6, inode: s.inode, uid: s.uid, bound_ip: s.bound_ip, peer: s.peer });
        }
    }
    map
}

fn hex_addr((ip, port): ([u8; 4], u16)) -> String {
    alloc::format!("{:08X}:{:04X}", u32::from_le_bytes(ip), port)
}

fn hex_addr6((ip, port): ([u8; 4], u16)) -> String {
    let words: [u32; 4] = if ip == stack::V6_LOOPBACK {
        [0, 0, 0, u32::from_le_bytes([0, 0, 0, 1])]
    } else if ip == stack::V6_LINKLOCAL {
        let a = stack::link_local6().unwrap_or([0; 16]);
        let w = |i: usize| u32::from_le_bytes(a[i..i + 4].try_into().unwrap());
        [w(0), w(4), w(8), w(12)]
    } else if ip == [0; 4] {
        [0; 4]
    } else {
        [0, 0, u32::from_le_bytes([0, 0, 0xff, 0xff]), u32::from_le_bytes(ip)]
    };
    alloc::format!("{:08X}{:08X}{:08X}{:08X}:{:04X}", words[0], words[1], words[2], words[3], port)
}

fn pad(mut l: String, width: usize) -> String {
    while l.len() < width {
        l.push(' ');
    }
    l.push('\n');
    l
}

/// `/proc/net/tcp` (`file` 0), `tcp6` (1), `udp` (2), `udp6` (3), as the kernel's copy
/// makes them, for a reader in network namespace `ns` (wave13 GFX: its stack's sockets).
pub fn proc_net(file: u64, ns: u32) -> String {
    if file <= 1 {
        let mut out = pad(String::from("  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode"), 149);
        let want6 = file == 1;
        let own = owners();
        #[allow(clippy::type_complexity)]
        let mut rows: Vec<(([u8; 4], u16), ([u8; 4], u16), u8, usize, usize, u32, u64)> = Vec::new();
        for (id, ip, port, waiting, backlog) in stack::listener_list_in(ns) {
            let o = own.get(&id);
            if o.is_some_and(|o| o.v6) != want6 {
                continue;
            }
            rows.push(((ip, port), ([0; 4], 0), 0x0A, backlog, waiting, o.map_or(0, |o| o.uid), o.map_or(0, |o| o.inode)));
        }
        for (id, local, remote, state, tx, rx) in stack::tcp_list_in(ns) {
            let o = own.get(&id);
            if o.map_or(stack::is_v6(local.0), |o| o.v6) != want6 {
                continue;
            }
            rows.push((local, remote, tcp_state_num(state), tx, rx, o.map_or(0, |o| o.uid), o.map_or(0, |o| o.inode)));
        }
        for (i, (l, rem, st, tx, rx, uid, inode)) in rows.into_iter().enumerate() {
            let line = alloc::format!(
                "{:4}: {} {} {:02X} {:08X}:{:08X} 00:00000000 00000000 {:5} {:8} {} 1 0000000000000000 100 0 0 10 0",
                i,
                if want6 { hex_addr6(l) } else { hex_addr(l) },
                if want6 { hex_addr6(rem) } else { hex_addr(rem) },
                st,
                tx,
                rx,
                uid,
                0,
                inode
            );
            out.push_str(&pad(line, 149));
        }
        return out;
    }
    let mut out = pad(String::from("   sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode ref pointer drops"), 127);
    let want6 = file == 3;
    let own = owners();
    let socks = stack::udp_list_in(ns).into_iter().filter(|(id, _, _)| own.get(id).is_some_and(|o| o.v6) == want6);
    for (i, (id, port, rx)) in socks.enumerate() {
        let o = own.get(&id);
        let (bound, peer) = o.map_or(([0; 4], None), |o| (o.bound_ip, o.peer));
        let line = alloc::format!(
            "{:5}: {} {} {:02X} {:08X}:{:08X} 00:00000000 00000000 {:5} {:8} {} 2 0000000000000000 0",
            i,
            if want6 { hex_addr6((bound, port)) } else { hex_addr((bound, port)) },
            if want6 { hex_addr6(peer.unwrap_or(([0; 4], 0))) } else { hex_addr(peer.unwrap_or(([0; 4], 0))) },
            if peer.is_some() { 1 } else { 7 },
            0,
            rx,
            o.map_or(0, |o| o.uid),
            0,
            o.map_or(0, |o| o.inode)
        );
        out.push_str(&pad(line, 127));
    }
    out
}
