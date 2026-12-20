//! # `AF_PACKET` sockets (wave 15, Group E)
//!
//! Raw (`SOCK_RAW`: whole Ethernet frames) and cooked (`SOCK_DGRAM`: from the network header)
//! packet sockets of the card, for root (`CAP_NET_RAW` in the first user namespace) in the
//! first network namespace: enough for tcpdump (libpcap's `TPACKET_V2` ring) and the DHCP
//! client tools (isc-dhcp's and busybox's, with their socket filters).
//!
//! - Each socket holds a tap in net-server (`MSG_NETS_PKT_*`), which copies the card's frames
//!   (received and sent) into the tap's queue and says through its readiness word that
//!   frames wait. The main thread (net-server's events, and every tick while a socket has a
//!   ring) and the socket's own calls take them ([`pump`]): the socket's filter
//!   ([`crate::bpf`]) runs on each, then the frame goes into the mapped ring
//!   ([`crate::pktfmt`]) or the socket's queue (`recvfrom`/`recvmsg`, with `PACKET_AUXDATA`).
//! - The ring is a memory object of this service, mapped by the program (`mmap` of the
//!   socket, answered with the object) and by lx-net; the frame status words hand frames
//!   back and forth as on Linux. Readable means the frame before the next one to fill is the
//!   program's (Linux's `packet_poll`).
//! - `TPACKET_V3` is refused (`PACKET_HDRLEN` answers `EINVAL`): libpcap then takes V2.
//! - Not kept across a restart of lx-net (a packet socket then fails), nor in another network
//!   namespace, nor on the loopback interface (index 1 binds but sees nothing).

use alloc::collections::{BTreeMap, VecDeque};
use alloc::sync::Arc;
use alloc::vec::Vec;

use hydra_rt::mem::{MemObj, PROT_RW};
use hydra_rt::protocol::*;

use crate::bpf;
use crate::client::Cx;
use crate::lock::YLock;
use crate::pktfmt::{self, Geometry};
use crate::socket::{Out, Prog};

const ENOENT: i64 = -2;
const EPERM: i64 = -1;
const EBADF: i64 = -9;
const EAGAIN: i64 = -11;
const EFAULT: i64 = -14;
const EBUSY: i64 = -16;
const ENODEV: i64 = -19;
const EINVAL: i64 = -22;
const ENOTTY: i64 = -25;
const EDESTADDRREQ: i64 = -89;
const EMSGSIZE: i64 = -90;
const ENOPROTOOPT: i64 = -92;
const ESOCKTNOSUPPORT: i64 = -94;
const EOPNOTSUPP: i64 = -95;
const EAFNOSUPPORT: i64 = -97;
const ENETDOWN: i64 = -100;

const SOCK_DGRAM: u32 = 2;
const SOCK_RAW: u32 = 3;
const SOCK_NONBLOCK: u32 = 0o4000;
const SOCK_CLOEXEC: u32 = 0o2000000;
const MSG_PEEK: u64 = 0x2;
const MSG_CTRUNC: u32 = 0x8;
const MSG_TRUNC: u64 = 0x20;
const MSG_DONTWAIT: u64 = 0x40;
const CAP_NET_RAW: u32 = 13;
const SOL_SOCKET: u64 = 1;
const SOL_PACKET: u64 = 263;
const PACKET_AUXDATA: u32 = 8;
/// The card's interface index (`rtnetlink`'s `eth0`); 1 is the loopback.
const ETH0: i32 = 2;
/// wave16 GN: the USB network adapter's (`usb0`).
const USB0: i32 = NETS_USB0_INDEX as i32;
/// w21-w: the Wi-Fi card's (`wlan0`).
const WLAN0: i32 = hydra_rt::protocol::NETS_WLAN0_INDEX as i32;

// wave16 GN begin
/// Whether interface `ifindex` may be bound to: any (0), the loopback, `eth0` (as before),
/// or a card namespace 0 has now.
fn known(ifindex: i32) -> bool {
    matches!(ifindex, 0 | 1 | ETH0) || (ifindex > 0 && crate::netc::iflist(0).iter().any(|i| i.index == ifindex as u32))
}

/// The MAC address of interface `ifindex` (0: net-server's primary card's).
fn mac_of(ifindex: i32) -> [u8; 6] {
    if ifindex > 1 {
        if let Some(i) = crate::netc::iflist(0).iter().find(|i| i.index == ifindex as u32) {
            return i.mac;
        }
    }
    crate::netc::iface().mac
}
// wave16 GN end
/// Frames a socket without a ring keeps.
const QUEUE_MAX: usize = 512;
/// Frames one pump takes from net-server at most.
const PUMP_MAX: usize = 256;

/// The mapped receive ring.
struct Ring {
    mem: MemObj,
    base: *mut u8,
    geo: Geometry,
    /// The next frame to fill.
    head: usize,
}

// SAFETY: the mapping stays for the ring's life; its words are touched with volatile
// accesses only, under the socket's lock (the program's side by the status protocol)
unsafe impl Send for Ring {}
unsafe impl Sync for Ring {}

impl Ring {
    fn status(&self, i: usize) -> u32 {
        // SAFETY: frame `i` lies in the mapping
        unsafe { core::ptr::read_volatile(self.base.add(self.geo.frame_at(i)) as *const u32) }
    }
}

impl Drop for Ring {
    fn drop(&mut self) {
        let _ = hydra_rt::mem::unmap(self.base, self.geo.bytes() as u64);
    }
}

/// A frame waiting in a socket without a ring: `(the socket's bytes, whole length, packet
/// type, arrival ns, sender's address, ethertype)`.
struct Queued {
    data: Vec<u8>,
    whole: usize,
    kind: u8,
    stamp: u64,
    src: [u8; 6],
    proto: u16,
    /// wave16 GN: the interface it came by.
    ifindex: i32,
}

/// One packet socket.
struct Pk {
    /// net-server's tap (`None`: net-server went away; the socket is dead).
    tap: Option<u32>,
    dgram: bool,
    /// Ethertype (host order; 3 every frame; 0 none).
    proto: u16,
    /// Bound interface (0: any).
    ifindex: i32,
    filter: Option<Vec<bpf::Insn>>,
    locked: bool,
    auxdata: bool,
    version: u32,
    reserve: usize,
    rcvbuf: u32,
    ring: Option<Ring>,
    queue: VecDeque<Queued>,
    /// Frames taken and dropped since the last `PACKET_STATISTICS`.
    packets: u32,
    drops: u32,
    /// A frame was dropped for want of room since the last one stored (`TP_STATUS_LOSING`).
    losing: bool,
    /// The last frame's arrival (`SIOCGSTAMP`).
    stamp: Option<u64>,
}

/// The sockets, by slot.
static SOCKS: YLock<BTreeMap<u32, Arc<YLock<Pk>>>> = YLock::new(BTreeMap::new());

fn sock_of(slot: u32) -> Option<Arc<YLock<Pk>>> {
    SOCKS.lock().get(&slot).cloned()
}

/// Whether any packet socket is open (net-server's events must then reach the main thread).
pub fn any() -> bool {
    !SOCKS.lock().is_empty()
}

/// `socket(AF_PACKET, type, protocol)`.
pub fn socket(cx: &Cx) -> i64 {
    let ty = cx.args[1] as u32;
    let dgram = match ty & 0xF {
        SOCK_RAW => false,
        SOCK_DGRAM => true,
        10 => return ESOCKTNOSUPPORT, // SOCK_PACKET (obsolete)
        _ => return ESOCKTNOSUPPORT,
    };
    // Root of the first user namespace only (Linux: CAP_NET_RAW over the network namespace's
    // owner); the card is the first network namespace's
    if !cx.has_cap(CAP_NET_RAW) || cx.c.user_ns != 0 {
        return EPERM;
    }
    if cx.c.net_ns != 0 {
        return EAFNOSUPPORT;
    }
    let proto = (cx.args[2] as u16).swap_bytes();
    let tap = match crate::netc::pkt_open(proto) {
        Ok(h) => h,
        Err(e) => return e,
    };
    let slot = match crate::obj::alloc(LX_OBJ_KIND_PACKET) {
        Ok(s) => s,
        Err(e) => {
            crate::netc::pkt_close(tap);
            return e;
        }
    };
    let pk = Pk {
        tap: Some(tap),
        dgram,
        proto,
        ifindex: 0,
        filter: None,
        locked: false,
        auxdata: false,
        version: pktfmt::TPACKET_V1,
        reserve: 0,
        rcvbuf: 212_992,
        ring: None,
        queue: VecDeque::new(),
        packets: 0,
        drops: 0,
        losing: false,
        stamp: None,
    };
    SOCKS.lock().insert(slot, Arc::new(YLock::new(pk)));
    crate::socket::relay_keep();
    crate::obj::set_ready(slot, 0x4, 0);
    let name = alloc::format!("socket:[{}]", 0x8_0000 + slot);
    match crate::obj::install(cx, slot, LX_OBJ_KIND_PACKET, ty & (SOCK_NONBLOCK | SOCK_CLOEXEC), 0o140777, cx.c.euid, cx.c.egid, name.as_bytes()) {
        Ok(fd) => fd,
        Err(e) => {
            closed(slot);
            crate::obj::set_ready(slot, 0, 0);
            crate::obj::free(slot);
            e
        }
    }
}

/// The last descriptor of slot `slot` went: the tap closes (a mapped ring stays the
/// program's until it unmaps it).
pub fn closed(slot: u32) {
    let s = SOCKS.lock().remove(&slot);
    if let Some(s) = s {
        let tap = s.lock().tap.take();
        if let Some(h) = tap {
            crate::netc::pkt_close(h);
        }
    }
}

/// net-server went away: every socket is dead (its tap is gone).
pub fn gone() {
    for s in SOCKS.lock().values() {
        s.lock().tap = None;
    }
}

/// The poll bits of `s`: writable; readable while a frame waits (with a ring: while the
/// frame before the next one to fill is the program's); an error once dead.
fn poll_bits(s: &Pk) -> u32 {
    let mut b = 0x4;
    let readable = match &s.ring {
        Some(r) => {
            let prev = (r.head + r.geo.frame_nr - 1) % r.geo.frame_nr;
            r.status(prev) != pktfmt::TP_STATUS_KERNEL
        }
        None => !s.queue.is_empty(),
    };
    if readable {
        b |= 0x1;
    }
    if s.tap.is_none() {
        b |= 0x8; // POLLERR
    }
    b
}

/// Writes slot `slot`'s readiness word.
pub fn refresh(slot: u32, event: bool) {
    if let Some(s) = sock_of(slot) {
        let bits = poll_bits(&s.lock());
        crate::obj::set_ready_ev(slot, bits, 0, event && bits & 1 != 0);
    }
}

/// Takes what waits at the socket's tap (at most [`PUMP_MAX`] frames): `true` if any frame
/// was stored.
fn pump(s: &mut Pk) -> bool {
    let Some(h) = s.tap else { return false };
    if !crate::netc::pkt_readable(h) {
        return false;
    }
    let mut got = false;
    for _ in 0..PUMP_MAX {
        match crate::netc::pkt_recv(h) {
            Ok(Some((frame, kind, stamp, ifindex))) => got |= store(s, &frame, kind, stamp, ifindex),
            _ => break,
        }
    }
    got
}

/// Runs the filter on `frame` and stores it (ring or queue): `true` if stored.
fn store(s: &mut Pk, frame: &[u8], kind: u8, stamp: u64, ifindex: i32) -> bool {
    // wave16 GN: a socket bound to an interface takes only its frames
    if frame.len() < 14 || s.ifindex == 1 || (s.ifindex != 0 && s.ifindex != ifindex) {
        return false;
    }
    let start = if s.dgram { 14 } else { 0 };
    let proto = u16::from_be_bytes([frame[12], frame[13]]);
    let keep = match &s.filter {
        Some(f) => bpf::run(f, &bpf::Frame { bytes: frame, start, proto, pkttype: kind, ifindex: ifindex as u32 }) as usize,
        None => usize::MAX,
    };
    if keep == 0 {
        return false;
    }
    let data = &frame[start..];
    let snap = data.len().min(keep);
    let mut src = [0u8; 6];
    src.copy_from_slice(&frame[6..12]);
    s.stamp = Some(stamp);
    let (mac, net) = pktfmt::offsets(s.reserve, s.dgram);
    if let Some(r) = &mut s.ring {
        let i = r.head;
        if r.status(i) != pktfmt::TP_STATUS_KERNEL {
            s.drops = s.drops.saturating_add(1);
            s.losing = true;
            return false;
        }
        let at = r.geo.frame_at(i);
        let room = r.geo.frame_size.saturating_sub(mac);
        let n = snap.min(room);
        let sll = pktfmt::sockaddr_ll(proto, ifindex, kind, &src);
        let status = pktfmt::TP_STATUS_USER | if s.losing { pktfmt::TP_STATUS_LOSING } else { 0 } | if n < data.len() { pktfmt::TP_STATUS_COPY } else { 0 };
        let hdr = pktfmt::tp2_header(0, data.len() as u32, n as u32, mac as u16, net as u16, stamp);
        // SAFETY: frame `i` (header, address, `n` bytes at `mac`) lies in the mapping: `mac
        // + n <= frame_size`
        unsafe {
            let f = r.base.add(at);
            core::ptr::copy_nonoverlapping(hdr.as_ptr().add(4), f.add(4), pktfmt::TPACKET2_HDR - 4);
            core::ptr::copy_nonoverlapping(sll.as_ptr(), f.add(pktfmt::align16(pktfmt::TPACKET2_HDR)), pktfmt::SLL_LEN);
            core::ptr::copy_nonoverlapping(data.as_ptr(), f.add(mac), n);
            core::sync::atomic::fence(core::sync::atomic::Ordering::Release);
            core::ptr::write_volatile(f as *mut u32, status);
        }
        r.head = (i + 1) % r.geo.frame_nr;
        s.losing = false;
    } else {
        if s.queue.len() >= QUEUE_MAX {
            s.drops = s.drops.saturating_add(1);
            return false;
        }
        s.queue.push_back(Queued { data: data[..snap].to_vec(), whole: data.len(), kind, stamp, src, proto, ifindex });
    }
    s.packets = s.packets.saturating_add(1);
    true
}

/// The main thread: the sockets whose taps changed (`handles`; `None`: all) take their
/// frames; the slots that got some (their waiters are tried again).
pub fn pump_all(handles: Option<&[u32]>) -> Vec<u32> {
    let socks: Vec<(u32, Arc<YLock<Pk>>)> = SOCKS.lock().iter().map(|(k, v)| (*k, v.clone())).collect();
    let mut out = Vec::new();
    for (slot, s) in socks {
        let mut p = s.lock();
        let mine = match (handles, p.tap) {
            (_, None) => false,
            (None, Some(_)) => true,
            (Some(hs), Some(h)) => hs.contains(&h),
        };
        if mine && pump(&mut p) {
            out.push(slot);
        }
        let ring = p.ring.is_some();
        drop(p);
        if ring {
            refresh(slot, false);
        }
    }
    out
}

/// Every tick: sockets with a ring are looked at again (the program hands frames back
/// without telling us); whether any has one (then the main thread comes back next tick).
pub fn tick() -> bool {
    let socks: Vec<(u32, Arc<YLock<Pk>>)> = SOCKS.lock().iter().map(|(k, v)| (*k, v.clone())).collect();
    let mut rings = false;
    for (slot, s) in socks {
        let mut p = s.lock();
        if p.ring.is_some() {
            rings = true;
            pump(&mut p);
            drop(p);
            refresh(slot, false);
        }
    }
    rings
}

/// One attempt at call `cx` on its packet socket.
pub fn call(cx: &Cx, prog: &mut Prog) -> Out {
    let slot = cx.c.obj as u32;
    let Some(sock) = sock_of(slot) else { return Out::Done(EBADF) };
    let a = cx.args;
    let r = match cx.nr {
        49 => bind(cx, &sock, a[1], a[2]),
        51 => {
            let s = sock.lock();
            let mac = mac_of(s.ifindex); // wave16 GN
            let sll = pktfmt::sockaddr_ll(s.proto, s.ifindex, 0, &mac);
            drop(s);
            put_addr(cx, a[1], a[2], &sll)
        }
        52 | 42 | 43 | 288 | 50 => EOPNOTSUPP,
        48 => 0,
        54 => setsockopt(cx, &sock),
        55 => getsockopt(cx, &sock),
        16 => ioctl(cx, &sock, a[1], a[2]),
        // sendto / write / sendmsg / writev
        44 => {
            let dest = if a[4] != 0 {
                match cx.copy_in(a[4], (a[5] as usize).min(20)) {
                    Ok(b) => Some(b),
                    Err(e) => return Out::Done(e),
                }
            } else {
                None
            };
            match cx.copy_in_any(a[1], (a[2] as usize).min(65536)) {
                Ok(d) => send(&sock, &d, dest.as_deref()),
                Err(e) => e,
            }
        }
        1 => match cx.copy_in_any(a[1], (a[2] as usize).min(65536)) {
            Ok(d) => send(&sock, &d, None),
            Err(e) => e,
        },
        46 | 20 => {
            let (iov, n, dest) = if cx.nr == 46 {
                let msg = match cx.copy_in(a[1], 56) {
                    Ok(m) => m,
                    Err(e) => return Out::Done(e),
                };
                let (name, nlen) = (Cx::u64_at(&msg, 0), u32::from_le_bytes(msg[8..12].try_into().unwrap()) as usize);
                let dest = if name != 0 && nlen > 0 {
                    match cx.copy_in(name, nlen.min(20)) {
                        Ok(b) => Some(b),
                        Err(e) => return Out::Done(e),
                    }
                } else {
                    None
                };
                (Cx::u64_at(&msg, 16), Cx::u64_at(&msg, 24), dest)
            } else {
                (a[1], a[2], None)
            };
            match gather(cx, iov, n) {
                Ok(d) => send(&sock, &d, dest.as_deref()),
                Err(e) => e,
            }
        }
        // recvfrom / read / recvmsg / readv
        45 | 0 => {
            let flags = if cx.nr == 45 { a[3] } else { 0 };
            return match take(cx, &sock, flags, prog) {
                Ok(Some(q)) => {
                    let n = q.data.len().min(a[2] as usize);
                    if cx.copy_out_any(a[1], &q.data[..n]).is_err() {
                        return Out::Done(EFAULT);
                    }
                    if cx.nr == 45 {
                        let sll = pktfmt::sockaddr_ll(q.proto, q.ifindex, q.kind, &q.src);
                        let r = put_addr(cx, a[4], a[5], &sll[..18]);
                        if r != 0 {
                            return Out::Done(r);
                        }
                    }
                    Out::Done(if flags & MSG_TRUNC != 0 { q.whole as i64 } else { n as i64 })
                }
                Ok(None) => prog.wait(None),
                Err(e) => Out::Done(e),
            };
        }
        47 | 299 => return recvmsg(cx, &sock, prog),
        19 => {
            return match take(cx, &sock, 0, prog) {
                Ok(Some(q)) => match scatter(cx, a[1], a[2], &q.data) {
                    Ok(n) => Out::Done(n as i64),
                    Err(e) => Out::Done(e),
                },
                Ok(None) => prog.wait(None),
                Err(e) => Out::Done(e),
            };
        }
        307 => EOPNOTSUPP,
        _ => ENOTTY,
    };
    Out::Done(r)
}

/// The next frame of a socket without a ring (taking what waits at its tap first):
/// `Ok(None)` when the call must wait.
fn take(cx: &Cx, sock: &Arc<YLock<Pk>>, flags: u64, _prog: &mut Prog) -> Result<Option<Queued>, i64> {
    let mut s = sock.lock();
    if s.tap.is_none() {
        return Err(ENETDOWN);
    }
    pump(&mut s);
    let q = if flags & MSG_PEEK != 0 {
        s.queue.front().map(|q| Queued { data: q.data.clone(), whole: q.whole, kind: q.kind, stamp: q.stamp, src: q.src, proto: q.proto, ifindex: q.ifindex })
    } else {
        s.queue.pop_front()
    };
    match q {
        Some(q) => Ok(Some(q)),
        None if cx.nonblock() || flags & MSG_DONTWAIT != 0 => Err(EAGAIN),
        None => Ok(None),
    }
}

/// `recvmsg` (and `recvmmsg`'s first message): the sender's `sockaddr_ll`, the
/// `PACKET_AUXDATA` message when asked for.
fn recvmsg(cx: &Cx, sock: &Arc<YLock<Pk>>, prog: &mut Prog) -> Out {
    let a = cx.args;
    let (msgp, flags) = if cx.nr == 299 { (a[1], a[3]) } else { (a[1], a[2]) };
    let mut msg = match cx.copy_in(msgp, 56) {
        Ok(m) => m,
        Err(e) => return Out::Done(e),
    };
    let q = match take(cx, sock, flags, prog) {
        Ok(Some(q)) => q,
        Ok(None) => return prog.wait(None),
        Err(e) => return Out::Done(e),
    };
    let done = match scatter(cx, Cx::u64_at(&msg, 16), Cx::u64_at(&msg, 24), &q.data) {
        Ok(n) => n,
        Err(e) => return Out::Done(e),
    };
    let name = Cx::u64_at(&msg, 0);
    let nlen = u32::from_le_bytes(msg[8..12].try_into().unwrap()) as usize;
    if name != 0 {
        let sll = pktfmt::sockaddr_ll(q.proto, q.ifindex, q.kind, &q.src);
        let _ = cx.copy_out_any(name, &sll[..nlen.min(18)]);
        msg[8..12].copy_from_slice(&18u32.to_le_bytes());
    }
    let (control, clen) = (Cx::u64_at(&msg, 32), Cx::u64_at(&msg, 40) as usize);
    let mut cl = 0u64;
    let mut mflags = if done < q.whole { MSG_TRUNC as u32 } else { 0 };
    if sock.lock().auxdata {
        if control != 0 && clen >= 40 {
            let (mac, net) = if sock.lock().dgram { (0u16, 0u16) } else { (0u16, 14u16) };
            let mut c = [0u8; 40];
            c[0..8].copy_from_slice(&36u64.to_le_bytes());
            c[8..12].copy_from_slice(&(SOL_PACKET as i32).to_le_bytes());
            c[12..16].copy_from_slice(&(PACKET_AUXDATA as i32).to_le_bytes());
            c[16..36].copy_from_slice(&pktfmt::auxdata(q.whole as u32, q.data.len() as u32, mac, net));
            if cx.copy_out(control, &c).is_ok() {
                cl = 40;
            }
        } else {
            mflags |= MSG_CTRUNC;
        }
    }
    msg[40..48].copy_from_slice(&cl.to_le_bytes());
    msg[48..52].copy_from_slice(&mflags.to_le_bytes());
    let _ = cx.copy_out(msgp, &msg);
    let r = if flags & MSG_TRUNC != 0 { q.whole as i64 } else { done as i64 };
    if cx.nr == 299 {
        let _ = cx.copy_out(msgp + 56, &(r as u32).to_le_bytes());
        Out::Done(1)
    } else {
        Out::Done(r)
    }
}

/// The bytes of `n` iovecs at `iov`.
fn gather(cx: &Cx, iov: u64, n: u64) -> Result<Vec<u8>, i64> {
    let raw = cx.copy_in_any(iov, (n.min(64) as usize) * 16)?;
    let mut out = Vec::new();
    for c in raw.chunks_exact(16) {
        let (base, len) = (Cx::u64_at(c, 0), Cx::u64_at(c, 8) as usize);
        if len > 65536 - out.len() {
            return Err(EMSGSIZE);
        }
        if len > 0 {
            out.extend_from_slice(&cx.copy_in_any(base, len)?);
        }
    }
    Ok(out)
}

/// Writes `data` over `n` iovecs at `iov`: how many bytes went.
fn scatter(cx: &Cx, iov: u64, n: u64, data: &[u8]) -> Result<usize, i64> {
    let raw = cx.copy_in_any(iov, (n.min(64) as usize) * 16)?;
    let mut done = 0;
    for c in raw.chunks_exact(16) {
        let (base, len) = (Cx::u64_at(c, 0), Cx::u64_at(c, 8) as usize);
        let k = len.min(data.len() - done);
        if k > 0 {
            cx.copy_out_any(base, &data[done..done + k]).map_err(|_| EFAULT)?;
        }
        done += k;
    }
    Ok(done)
}

/// Writes a socket address and its length (`addr`, `lenp`; nothing if either is 0).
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

/// `bind(sockaddr_ll)`: the interface and (if not 0) the ethertype.
fn bind(cx: &Cx, sock: &Arc<YLock<Pk>>, addr: u64, len: u64) -> i64 {
    if len < 12 {
        return EINVAL;
    }
    let b = match cx.copy_in(addr, (len as usize).min(20)) {
        Ok(b) => b,
        Err(e) => return e,
    };
    let (proto, ifindex, _, _) = match pktfmt::parse_sockaddr_ll(&b) {
        Ok(v) => v,
        Err(e) => return e,
    };
    if !known(ifindex) {
        return ENODEV;
    }
    let mut s = sock.lock();
    let Some(h) = s.tap else { return ENETDOWN };
    if proto != 0 && proto != s.proto {
        if let Err(e) = crate::netc::pkt_proto(h, proto) {
            return e;
        }
        s.proto = proto;
    }
    s.ifindex = ifindex;
    0
}

/// Sends `data` (a whole frame; for `SOCK_DGRAM` the payload, to the `sockaddr_ll` in
/// `dest`).
fn send(sock: &Arc<YLock<Pk>>, data: &[u8], dest: Option<&[u8]>) -> i64 {
    let s = sock.lock();
    let Some(h) = s.tap else { return ENETDOWN };
    let to = match dest {
        Some(d) => match pktfmt::parse_sockaddr_ll(d) {
            Ok(v) => Some(v),
            Err(e) => return e,
        },
        None => None,
    };
    let ifindex = to.map_or(s.ifindex, |t| t.1);
    if ifindex == 1 {
        return ENETDOWN;
    }
    if ifindex != 0 && !known(ifindex) {
        return ENODEV;
    }
    let frame = if s.dgram {
        let Some((proto, _, addr, _)) = to else { return EDESTADDRREQ };
        let proto = if proto != 0 { proto } else { s.proto };
        let mut f = Vec::with_capacity(14 + data.len());
        f.extend_from_slice(&addr[..6]);
        f.extend_from_slice(&mac_of(ifindex));
        f.extend_from_slice(&proto.to_be_bytes());
        f.extend_from_slice(data);
        f
    } else {
        data.to_vec()
    };
    drop(s);
    match crate::netc::pkt_send(h, ifindex, &frame) {
        Ok(_) => data.len() as i64,
        Err(e) => e,
    }
}

/// An `int` option value (at least 4 bytes).
fn int_opt(cx: &Cx, ptr: u64, len: u64) -> Result<u32, i64> {
    if len < 4 {
        return Err(EINVAL);
    }
    let v = cx.copy_in(ptr, 4)?;
    Ok(u32::from_le_bytes(v[..4].try_into().unwrap()))
}

fn setsockopt(cx: &Cx, sock: &Arc<YLock<Pk>>) -> i64 {
    let (level, name, ptr, len) = (cx.args[1], cx.args[2] as u32, cx.args[3], cx.args[4]);
    let mut s = sock.lock();
    match (level, name) {
        (SOL_PACKET, 1 | 2) => 0, // PACKET_ADD/DROP_MEMBERSHIP (promiscuous: the card's frames to us all come anyway)
        (SOL_PACKET, 5) => {
            // PACKET_RX_RING
            if s.version != pktfmt::TPACKET_V2 {
                return EINVAL;
            }
            let req = match cx.copy_in(ptr, (len as usize).min(28)) {
                Ok(b) => b,
                Err(e) => return e,
            };
            match Geometry::parse(&req, s.reserve) {
                Ok(None) => {
                    s.ring = None;
                    0
                }
                Ok(Some(_)) if s.ring.is_some() => EBUSY,
                Ok(Some(g)) => {
                    let mem = match MemObj::anon(g.bytes() as u64) {
                        Ok(m) => m,
                        Err(e) => return e,
                    };
                    let base = match mem.map(0, g.bytes() as u64, PROT_RW) {
                        Ok(p) => p,
                        Err(e) => return e,
                    };
                    s.ring = Some(Ring { mem, base, geo: g, head: 0 });
                    0
                }
                Err(e) => e,
            }
        }
        (SOL_PACKET, 8) => match int_opt(cx, ptr, len) {
            Ok(v) => {
                s.auxdata = v != 0;
                0
            }
            Err(e) => e,
        },
        (SOL_PACKET, 10) => match int_opt(cx, ptr, len) {
            // PACKET_VERSION: V1 and V2 (V3: libpcap takes V2 after `PACKET_HDRLEN`'s EINVAL)
            Ok(_) if s.ring.is_some() => EBUSY,
            Ok(v @ (pktfmt::TPACKET_V1 | pktfmt::TPACKET_V2)) => {
                s.version = v;
                0
            }
            Ok(_) => EINVAL,
            Err(e) => e,
        },
        (SOL_PACKET, 12) => match int_opt(cx, ptr, len) {
            Ok(_) if s.ring.is_some() => EBUSY,
            Ok(v) if v <= 65536 => {
                s.reserve = v as usize;
                0
            }
            Ok(_) => EINVAL,
            Err(e) => e,
        },
        (SOL_PACKET, 15 | 17) => 0, // PACKET_LOSS, PACKET_TIMESTAMP
        (SOL_PACKET, _) => ENOPROTOOPT,
        (SOL_SOCKET, 26) => {
            // SO_ATTACH_FILTER: struct sock_fprog { u16 len; struct sock_filter *filter; }
            if s.locked {
                return EPERM;
            }
            let fp = match cx.copy_in(ptr, 16) {
                Ok(b) => b,
                Err(e) => return e,
            };
            let n = u16::from_le_bytes([fp[0], fp[1]]) as usize;
            if n == 0 || n > bpf::MAX_INSNS {
                return EINVAL;
            }
            let insns = match cx.copy_in_any(Cx::u64_at(&fp, 8), n * 8) {
                Ok(b) => bpf::parse(&b),
                Err(e) => return e,
            };
            if !bpf::check(&insns) {
                return EINVAL;
            }
            s.filter = Some(insns);
            0
        }
        (SOL_SOCKET, 27) => {
            if s.locked {
                EPERM
            } else if s.filter.take().is_some() {
                0
            } else {
                ENOENT
            }
        }
        (SOL_SOCKET, 44) => match int_opt(cx, ptr, len) {
            Ok(v) => {
                if v != 0 {
                    s.locked = true;
                } else if s.locked {
                    return EPERM;
                }
                0
            }
            Err(e) => e,
        },
        (SOL_SOCKET, 8 | 33) => match int_opt(cx, ptr, len) {
            Ok(v) => {
                s.rcvbuf = v.saturating_mul(2).clamp(2304, 64 << 20);
                0
            }
            Err(e) => e,
        },
        (SOL_SOCKET, 25) => {
            // SO_BINDTODEVICE
            let b = match cx.copy_in_any(ptr, (len as usize).min(16)) {
                Ok(b) => b,
                Err(e) => return e,
            };
            let end = b.iter().position(|&c| c == 0).unwrap_or(b.len());
            s.ifindex = match &b[..end] {
                b"" => 0,
                b"eth0" => ETH0,
                b"usb0" if known(USB0) => USB0, // wave16 GN
                b"wlan0" if known(WLAN0) => WLAN0, // w21-w
                b"lo" => 1,
                _ => return ENODEV,
            };
            0
        }
        (SOL_SOCKET, 2 | 6 | 7 | 9 | 15 | 29 | 32 | 35 | 37 | 40 | 41 | 47) => 0,
        (SOL_SOCKET, _) => ENOPROTOOPT,
        _ => ENOPROTOOPT,
    }
}

fn getsockopt(cx: &Cx, sock: &Arc<YLock<Pk>>) -> i64 {
    let (level, name, ptr, lenp) = (cx.args[1], cx.args[2] as u32, cx.args[3], cx.args[4]);
    let cap = match cx.copy_in(lenp, 4) {
        Ok(v) => u32::from_le_bytes(v[..4].try_into().unwrap()) as usize,
        Err(e) => return e,
    };
    let mut s = sock.lock();
    let out: Vec<u8> = match (level, name) {
        (SOL_PACKET, 6) => {
            // PACKET_STATISTICS (reset by reading): received (the drops included) and drops
            let (_, lost) = s.tap.map_or((0, 0), crate::netc::pkt_stats);
            let drops = s.drops.saturating_add(lost);
            let packets = s.packets.saturating_add(drops);
            s.packets = 0;
            s.drops = 0;
            let mut b = Vec::with_capacity(12);
            b.extend_from_slice(&packets.to_le_bytes());
            b.extend_from_slice(&drops.to_le_bytes());
            if s.version == pktfmt::TPACKET_V3 {
                b.extend_from_slice(&0u32.to_le_bytes());
            }
            b
        }
        (SOL_PACKET, 11) => {
            // PACKET_HDRLEN: the header size of the version asked for
            if cap < 4 {
                return EINVAL;
            }
            let v = match cx.copy_in(ptr, 4) {
                Ok(b) => u32::from_le_bytes(b[..4].try_into().unwrap()),
                Err(e) => return e,
            };
            match v {
                pktfmt::TPACKET_V1 | pktfmt::TPACKET_V2 => (pktfmt::TPACKET2_HDR as u32).to_le_bytes().to_vec(),
                _ => return EINVAL,
            }
        }
        (SOL_PACKET, 8) => (s.auxdata as u32).to_le_bytes().to_vec(),
        (SOL_PACKET, 10) => s.version.to_le_bytes().to_vec(),
        (SOL_PACKET, 12) => (s.reserve as u32).to_le_bytes().to_vec(),
        (SOL_SOCKET, 3) => (if s.dgram { SOCK_DGRAM } else { SOCK_RAW }).to_le_bytes().to_vec(),
        (SOL_SOCKET, 4) => 0u32.to_le_bytes().to_vec(),
        (SOL_SOCKET, 7) => 212_992u32.to_le_bytes().to_vec(),
        (SOL_SOCKET, 8) => s.rcvbuf.to_le_bytes().to_vec(),
        (SOL_SOCKET, 38) => (s.proto.swap_bytes() as u32).to_le_bytes().to_vec(),
        (SOL_SOCKET, 39) => 17u32.to_le_bytes().to_vec(),
        (SOL_SOCKET, 44) => (s.locked as u32).to_le_bytes().to_vec(),
        _ => return ENOPROTOOPT,
    };
    drop(s);
    let n = cap.min(out.len());
    if cx.copy_out_any(ptr, &out[..n]).is_err() || cx.copy_out(lenp, &(n as u32).to_le_bytes()).is_err() {
        return EFAULT;
    }
    0
}

/// `ioctl` on a packet socket (the interface queries `SIOCGIF*` are the kernel's).
fn ioctl(cx: &Cx, sock: &Arc<YLock<Pk>>, cmd: u64, arg: u64) -> i64 {
    match cmd {
        // FIONREAD: the next frame's length
        0x541B => {
            let n = {
                let mut s = sock.lock();
                pump(&mut s);
                s.queue.front().map_or(0, |q| q.data.len())
            };
            cx.copy_out(arg, &(n as i32).to_le_bytes()).map_or_else(|e| e, |()| 0)
        }
        // SIOCGSTAMP, SIOCGSTAMPNS
        0x8906 | 0x8907 => {
            let Some(t) = sock.lock().stamp else { return ENOENT };
            let sub = if cmd == 0x8906 { (t % 1_000_000_000) / 1000 } else { t % 1_000_000_000 };
            let mut b = [0u8; 16];
            b[0..8].copy_from_slice(&(t / 1_000_000_000).to_le_bytes());
            b[8..16].copy_from_slice(&sub.to_le_bytes());
            cx.copy_out(arg, &b).map_or_else(|e| e, |()| 0)
        }
        // SIOCSIFFLAGS (promiscuous mode and the like): nothing to change
        0x8914 => 0,
        // SIOCETHTOOL: no offloads to report
        0x8946 => EOPNOTSUPP,
        _ => ENOTTY,
    }
}

/// `mmap` of the socket: its receive ring (offset 0, at most the ring's size).
pub fn mmap(cx: &Cx) -> i64 {
    let Some(sock) = sock_of(cx.c.obj as u32) else { return EBADF };
    let (len, offset) = (cx.args[1], cx.args[5]);
    let s = sock.lock();
    let Some(r) = &s.ring else { return EINVAL };
    if offset != 0 || len == 0 || len > r.geo.bytes() as u64 {
        return EINVAL;
    }
    hydra_rt::mem::lx_mmap_answer(r.mem.handle(), 0, false)
}
