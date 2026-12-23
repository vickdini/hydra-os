//! `AF_NETLINK` sockets (wave 5, step 3): the kernel's `src/compat/linux/rtnetlink.rs`
//! (routing sockets, `NETLINK_ROUTE`) and `netlink.rs` (kernel uevents,
//! `NETLINK_KOBJECT_UEVENT`), which stay for `lx=kernel`, moved here. Each socket is a
//! server object of kind [`LX_OBJ_KIND_NETLINK`].
//!
//! A routing socket answers dump requests for links, addresses and routes (the loopback
//! interface and, once it has an address, `eth0`; only loopback in a network namespace of
//! its own) by queueing reply datagrams; a receive takes them. A uevent socket never has a
//! message (Hydra's devices are fixed at boot): a blocking receive waits for a signal.
//! glibc's `mq_notify(SIGEV_THREAD)` passes a routing socket for its helper thread: message
//! queue notifications reach it through [`pin`] and [`deliver`].

use alloc::collections::{BTreeMap, VecDeque};
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU32, AtomicU64, Ordering};

use hydra_rt::protocol::*;

use crate::client::Cx;
use crate::lock::YLock;
use crate::socket::{Out, Prog};

const EAGAIN: i64 = -11;
const EFAULT: i64 = -14;
const EINVAL: i64 = -22;
const ENOTTY: i64 = -25;
const EPROTONOSUPPORT: i64 = -93;
const EOPNOTSUPP: i64 = -95;
const EAFNOSUPPORT: i64 = -97;
const ENOTSOCK: i64 = -88;

const AF_NETLINK: u16 = 16;
const AF_INET: u8 = 2;
const NETLINK_ROUTE: u64 = 0;
const NETLINK_KOBJECT_UEVENT: u64 = 15;
/// w26-k: nf_tables (`nft`, iptables-nft): relayed to net-server (`crate::nfnl`).
const NETLINK_NETFILTER: u64 = 12;
const SOCK_NONBLOCK: u32 = 0o4000;
const SOCK_CLOEXEC: u32 = 0o2000000;

const NLMSG_ERROR: u16 = 2;
const NLMSG_DONE: u16 = 3;
const NLM_F_MULTI: u16 = 2;
const NLM_F_DUMP: u16 = 0x300;
const RTM_NEWLINK: u16 = 16;
const RTM_GETLINK: u16 = 18;
const RTM_NEWADDR: u16 = 20;
const RTM_GETADDR: u16 = 22;
const RTM_NEWROUTE: u16 = 24;
const RTM_GETROUTE: u16 = 26;

const MSG_PEEK: u64 = 2;
const MSG_TRUNC: u64 = 0x20;
const MSG_DONTWAIT: u64 = 0x40;

/// One netlink socket.
struct Nl {
    /// A routing socket (else a uevent one, or with `nf` a netfilter one).
    route: bool,
    /// w26-k: a `NETLINK_NETFILTER` socket (not kept across an lx-net restart: no record).
    nf: bool,
    /// Port ID (`nl_pid`): the process ID unless bound to another.
    port: AtomicU32,
    groups: AtomicU32,
    /// Datagrams not yet received, with the multicast group they came to (wave8 GH: 0 for
    /// answers and notifications, 1/2 for device announcements).
    replies: YLock<VecDeque<(u32, Vec<u8>)>>,
    /// Its slot (for waking receivers of a notification).
    slot: u32,
    /// wave8 GX2: its kept record (`crate::sockkept`; 0: not kept) and the `(port, groups)`
    /// last written there.
    rec: u32,
    saved: AtomicU64,
    /// `saved` holds a written value (not a separate bit of it: groups use all 32 bits).
    written: core::sync::atomic::AtomicBool,
    /// wave16 GN: the network namespace it was made in (change notices are namespace 0's;
    /// kept across lx-net restarts). wave16 GS: autobind ports are per protocol and namespace.
    ns: u32,
    /// w26-d: `SO_PASSCRED` was set: routing answers carry `SCM_CREDENTIALS` too (avahi
    /// ignores netlink data without them: no interfaces, no mDNS). Not kept across restarts.
    passcred: core::sync::atomic::AtomicBool,
}

// wave8 GX2 begin: the kept record of a netlink socket (lx-net's Transparent restart):
// kind, routing or uevent, port, groups. Replies not yet received are not kept (a restart
// in the middle of a dump loses the rest of its answer).
impl Nl {
    fn image(&self) -> Vec<u8> {
        crate::sockkept::NlRec { route: self.route, port: self.port.load(Ordering::Relaxed), groups: self.groups.load(Ordering::Relaxed), ns: self.ns }.encode()
    }

    /// Writes the kept record if port or groups changed since the last write.
    fn persist(&self) {
        if self.rec == 0 {
            return;
        }
        let now = self.port.load(Ordering::Relaxed) as u64 | (self.groups.load(Ordering::Relaxed) as u64) << 32;
        if self.written.load(Ordering::Relaxed) && self.saved.load(Ordering::Relaxed) == now {
            return;
        }
        if crate::sockkept::put(self.rec, &self.image()) {
            self.saved.store(now, Ordering::Relaxed);
            self.written.store(true, Ordering::Relaxed);
        }
    }
}

/// `(route, port, groups, namespace)` of netlink record bytes `d`.
fn parse_kept(d: &[u8]) -> Option<(bool, u32, u32, u32)> {
    crate::sockkept::NlRec::decode(d).map(|r| (r.route, r.port, r.groups, r.ns))
}

/// Whether record bytes `d` make a netlink socket.
pub fn kept_ok(d: &[u8]) -> bool {
    parse_kept(d).is_some()
}

/// A restarted lx-net takes back the netlink socket in slot `slot` from record `rec`.
pub fn restore(slot: u32, rec: u32) -> bool {
    let Some((route, port, groups, ns)) = crate::sockkept::get(rec).as_deref().and_then(parse_kept) else { return false };
    if !crate::obj::reserve(slot, LX_OBJ_KIND_NETLINK) {
        return false;
    }
    let nl = Nl { route, nf: false, port: AtomicU32::new(port), groups: AtomicU32::new(groups), replies: YLock::new(VecDeque::new()), slot, rec, saved: AtomicU64::new(0), written: core::sync::atomic::AtomicBool::new(false), ns, passcred: core::sync::atomic::AtomicBool::new(false) };
    nl.persist();
    SOCKS.lock().insert(slot, Arc::new(nl));
    refresh(slot);
    true
}

/// wave8 GX2, for Group H: a kernel uevent for every uevent socket that joined a group
/// (queued as a received datagram, receivers woken).
/// wave8 GH: messages `(group, bytes)` go to the uevent sockets bound to their group
/// (`nl_groups` bit `group - 1`; 1 the kernel's format, 2 udev's), at most [`UEVENT_MAX`]
/// waiting per socket (the oldest dropped first); returns how many sockets got one.
pub fn uevent(msgs: &[(u32, &[u8])]) -> usize {
    let socks: Vec<Arc<Nl>> = SOCKS.lock().values().filter(|s| !s.route && !s.nf && s.groups.load(Ordering::Relaxed) != 0).cloned().collect();
    let mut reached = 0;
    for s in socks {
        let groups = s.groups.load(Ordering::Relaxed);
        let mut any = false;
        {
            let mut q = s.replies.lock();
            for &(g, m) in msgs {
                if g == 0 || g > 32 || groups & (1 << (g - 1)) == 0 {
                    continue;
                }
                if q.len() >= UEVENT_MAX {
                    q.pop_front();
                }
                q.push_back((g, m.to_vec()));
                any = true;
            }
        }
        if any {
            reached += 1;
            refresh(s.slot);
            crate::socket::poke(s.slot);
        }
    }
    reached
}

/// wave8 GH: most datagrams waiting on one uevent socket.
const UEVENT_MAX: usize = 256;

/// wave8 GH: a batch of announcements from the kernel (`MSG_LX_UEVENT`: `[u32 group][u32
/// length][bytes]` each) for [`uevent`].
pub fn uevent_batch(b: &[u8]) -> usize {
    let mut msgs = Vec::new();
    let mut rest = b;
    while rest.len() >= 8 {
        let g = u32::from_le_bytes([rest[0], rest[1], rest[2], rest[3]]);
        let n = u32::from_le_bytes([rest[4], rest[5], rest[6], rest[7]]) as usize;
        if rest.len() < 8 + n {
            break;
        }
        msgs.push((g, &rest[8..8 + n]));
        rest = &rest[8 + n..];
    }
    uevent(&msgs)
}

/// wave8 GH: the sender's address of a datagram of group `g` (`struct sockaddr_nl`: the
/// kernel, port 0, `nl_groups` the group's bit; libudev tells kernel from udev messages by it).
fn sender(g: u32) -> [u8; 12] {
    let mut b = kernel_addr();
    if (1..=32).contains(&g) {
        b[8..12].copy_from_slice(&(1u32 << (g - 1)).to_le_bytes());
    }
    b
}
// wave8 GX2 end

/// The sockets, by slot.
static SOCKS: YLock<BTreeMap<u32, Arc<Nl>>> = YLock::new(BTreeMap::new());
/// Sockets kept for message queue notifications, by token.
static PINS: YLock<BTreeMap<u64, Arc<Nl>>> = YLock::new(BTreeMap::new());
static NEXT_PIN: AtomicU64 = AtomicU64::new(1);
/// Tokens of [`pin`] carry this bit (the kernel's own `LX_OBJ_PIN` tokens never do).
pub const PIN_BIT: u64 = 1 << 62;

fn sock_of(slot: u32) -> Option<Arc<Nl>> {
    SOCKS.lock().get(&slot).cloned()
}

/// `socket(AF_NETLINK, type, protocol)`.
pub fn socket(cx: &Cx) -> i64 {
    let ty = cx.args[1];
    if ty & 0xF != 3 && ty & 0xF != 2 {
        return EPROTONOSUPPORT;
    }
    let (route, nf) = match cx.args[2] {
        NETLINK_ROUTE => (true, false),
        NETLINK_KOBJECT_UEVENT => (false, false),
        NETLINK_NETFILTER => (false, true), // w26-k
        _ => return EAFNOSUPPORT,
    };
    let slot = match crate::obj::alloc(LX_OBJ_KIND_NETLINK) {
        Ok(s) => s,
        Err(e) => return e,
    };
    let rec = if nf { 0 } else { crate::sockkept::alloc() }; // wave8 GX2
    let nl = Arc::new(Nl { route, nf, port: AtomicU32::new(auto_port(cx, slot, route, nf, cx.c.net_ns)), groups: AtomicU32::new(0), replies: YLock::new(VecDeque::new()), slot, rec, ns: cx.c.net_ns, saved: AtomicU64::new(0), written: core::sync::atomic::AtomicBool::new(false), passcred: core::sync::atomic::AtomicBool::new(false) });
    nl.persist();
    SOCKS.lock().insert(slot, nl);
    crate::obj::set_ready(slot, 0x4, 0);
    let name = alloc::format!("socket:[{}]", 0x4_0000 + slot);
    match crate::obj::install_keyed(cx, slot, LX_OBJ_KIND_NETLINK, ty as u32 & (SOCK_NONBLOCK | SOCK_CLOEXEC), 0o140777, cx.c.euid, cx.c.egid, name.as_bytes(), 0, rec as u64) {
        Ok(fd) => fd,
        Err(e) => {
            crate::sockkept::clear(rec);
            SOCKS.lock().remove(&slot);
            crate::obj::set_ready(slot, 0, 0);
            crate::obj::free(slot);
            e
        }
    }
}

/// The last descriptor of slot `slot` went away.
pub fn closed(slot: u32) {
    if let Some(s) = SOCKS.lock().remove(&slot) {
        crate::sockkept::clear(s.rec); // wave8 GX2
    }
}

/// Writes slot `slot`'s readiness word: writable, and readable while a datagram waits.
pub fn refresh(slot: u32) {
    if let Some(s) = sock_of(slot) {
        s.persist(); // wave8 GX2: after every call (written only on a change)
        let bits = 0x4 | if s.replies.lock().is_empty() { 0 } else { 0x1 };
        crate::obj::set_ready_ev(slot, bits, 0, bits & 1 != 0);
    }
}

/// Keeps the netlink socket at descriptor `fd` of the caller for message queue
/// notifications (glibc's `SIGEV_THREAD`): its token, if `fd` is one of ours.
pub fn pin(cx: &Cx, fd: u64) -> Option<u64> {
    let (slot, kind, _) = crate::obj::of_fd(cx, fd).ok()?;
    if kind != LX_OBJ_KIND_NETLINK {
        return None;
    }
    let s = sock_of(slot)?;
    let token = PIN_BIT | NEXT_PIN.fetch_add(1, Ordering::Relaxed);
    PINS.lock().insert(token, s);
    Some(token)
}

/// Queues `data` on the socket kept as `token` and wakes its receivers.
pub fn deliver(token: u64, data: &[u8]) {
    let Some(s) = PINS.lock().get(&token).cloned() else { return };
    s.replies.lock().push_back((0, data.to_vec()));
    if sock_of(s.slot).is_some_and(|x| Arc::ptr_eq(&x, &s)) {
        refresh(s.slot);
        crate::socket::poke(s.slot);
    }
}

/// wave6 G19: queues `data` on the netlink socket in slot `slot` (an in-kernel message
/// queue's `SIGEV_THREAD` cookie) and wakes its receivers: 0, or `-EBADF`.
pub fn deliver_slot(slot: u32, data: &[u8]) -> i64 {
    let Some(s) = sock_of(slot) else { return -9 };
    s.replies.lock().push_back((0, data.to_vec()));
    refresh(slot);
    crate::socket::poke(slot);
    0
}

/// Lets a kept socket go.
pub fn unpin(token: u64) {
    PINS.lock().remove(&token);
}

// ----------------------------------------------------------------------
// The interfaces, as the kernel's rtnetlink.rs describes them
// ----------------------------------------------------------------------

// wave13 GFX: the message builders and the dumps moved to `rtnl.rs` (per network
// namespace, with changes)
impl Nl {
    /// Answers the requests in one sent datagram (a routing socket), queueing a reply
    /// datagram for each.
    fn handle(&self, cx: &Cx, data: &[u8], ns: u32) {
        if self.nf {
            // w26-k: one datagram in, its reply datagrams out (the socket's namespace)
            for d in crate::nfnl::handle(cx, self.ns, self.port.load(Ordering::Relaxed), data) {
                self.replies.lock().push_back((0, d));
            }
            return;
        }
        if !self.route {
            return;
        }
        let port = self.port.load(Ordering::Relaxed);
        let mut off = 0;
        while off + 16 <= data.len() {
            let len = u32::from_le_bytes(data[off..off + 4].try_into().unwrap()) as usize;
            if len < 16 || off + len > data.len() {
                break;
            }
            // wave13 GFX: answered from (and changing) the caller's namespace's stack
            let mut reply = Vec::new();
            crate::rtnl::answer(cx, ns, port, &data[off..off + len], &mut reply);
            if !reply.is_empty() {
                self.replies.lock().push_back((0, reply));
            }
            off += (len + 3) & !3;
        }
    }

    /// The next datagram and its group (a copy with `peek`); `Err(EAGAIN)` when none waits
    /// and the call must not wait, `Ok(None)` when it must.
    fn next(&self, peek: bool, nonblock: bool) -> Result<Option<(u32, Vec<u8>)>, i64> {
        let mut q = self.replies.lock();
        let d = if peek { q.front().cloned() } else { q.pop_front() };
        match d {
            Some(d) => Ok(Some(d)),
            None if nonblock => Err(EAGAIN),
            None => Ok(None),
        }
    }

    fn sockaddr(&self) -> [u8; 12] {
        let mut b = [0u8; 12];
        b[0..2].copy_from_slice(&AF_NETLINK.to_le_bytes());
        b[4..8].copy_from_slice(&self.port.load(Ordering::Relaxed).to_le_bytes());
        b[8..12].copy_from_slice(&self.groups.load(Ordering::Relaxed).to_le_bytes());
        b
    }
}

/// The kernel side's address (`struct sockaddr_nl`, port 0).
fn kernel_addr() -> [u8; 12] {
    let mut b = [0u8; 12];
    b[0..2].copy_from_slice(&AF_NETLINK.to_le_bytes());
    b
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

/// One attempt at call `cx` on its netlink socket.
pub fn call(cx: &Cx, _prog: &mut Prog) -> Out {
    let Some(s) = sock_of(cx.c.obj as u32) else { return Out::Done(-9) };
    let a = cx.args;
    // wave13 GFX: the caller's network namespace; w26-k: the socket's (Linux: the one it was
    // made in; Docker makes a socket in a container's namespace and uses it from outside)
    let ns = s.ns;
    let nb = |flags: u64| cx.nonblock() || flags & MSG_DONTWAIT != 0;
    let r = match cx.nr {
        49 => {
            let addr = match cx.copy_in(a[1], 12) {
                Ok(v) => v,
                Err(e) => return Out::Done(e),
            };
            let port = u32::from_le_bytes(addr[4..8].try_into().unwrap());
            if port != 0 {
                s.port.store(port, Ordering::Relaxed);
            } else if !s.route {
                s.port.store(auto_port(cx, s.slot, s.route, s.nf, s.ns), Ordering::Relaxed);
            }
            s.groups.store(u32::from_le_bytes(addr[8..12].try_into().unwrap()), Ordering::Relaxed);
            if s.route && s.groups.load(Ordering::Relaxed) & NOTICE_GROUPS != 0 {
                baseline(); // wave16 GN: changes from now on are announced
            }
            0
        }
        51 => put_addr(cx, a[1], a[2], &s.sockaddr()),
        52 => put_addr(cx, a[1], a[2], &kernel_addr()),
        42 if s.route => 0,
        54 => {
            // w26-d: SOL_SOCKET / SO_PASSCRED noted; the other options are accepted as before
            if (a[1], a[2]) == (1, 16) {
                if let Ok(v) = cx.copy_in(a[3], 4) {
                    s.passcred.store(v[..4] != [0, 0, 0, 0], Ordering::Relaxed);
                }
            }
            0
        }
        55 => {
            let v: u32 = match (a[1], a[2]) {
                (1, 3) => 3,
                (1, 7) | (1, 8) => 212_992,
                (1, 38) => if s.route { 0 } else if s.nf { NETLINK_NETFILTER as u32 } else { NETLINK_KOBJECT_UEVENT as u32 },
                (1, 39) => AF_NETLINK as u32,
                (1, 16) => s.passcred.load(Ordering::Relaxed) as u32, // w26-d
                _ => 0,
            };
            if cx.copy_out(a[3], &v.to_le_bytes()).is_err() || cx.copy_out(a[4], &4u32.to_le_bytes()).is_err() {
                EFAULT
            } else {
                0
            }
        }
        44 | 1 => match cx.copy_in_any(a[1], (a[2] as usize).min(65536)) {
            Ok(d) => {
                s.handle(cx, &d, ns);
                a[2] as i64
            }
            Err(e) => e,
        },
        46 => {
            let msg = match cx.copy_in(a[1], 56) {
                Ok(m) => m,
                Err(e) => return Out::Done(e),
            };
            let mut data = Vec::new();
            for (base, len) in match iovecs(cx, &msg) {
                Ok(v) => v,
                Err(e) => return Out::Done(e),
            } {
                match cx.copy_in_any(base, len.min(65536)) {
                    Ok(d) => data.extend_from_slice(&d),
                    Err(e) => return Out::Done(e),
                }
            }
            s.handle(cx, &data, ns);
            data.len() as i64
        }
        45 | 0 => {
            let flags = if cx.nr == 45 { a[3] } else { 0 };
            match s.next(flags & MSG_PEEK != 0, nb(flags)) {
                Ok(Some((g, d))) => {
                    let n = d.len().min(a[2] as usize);
                    if cx.copy_out_any(a[1], &d[..n]).is_err() {
                        return Out::Done(EFAULT);
                    }
                    if cx.nr == 45 {
                        let r = put_addr(cx, a[4], a[5], &sender(g)); // wave8 GH
                        if r != 0 {
                            return Out::Done(r);
                        }
                    }
                    if flags & MSG_TRUNC != 0 {
                        d.len() as i64
                    } else {
                        n as i64
                    }
                }
                Ok(None) => return Out::Block,
                Err(e) => e,
            }
        }
        47 | 299 => {
            // recvmsg (recvmmsg: its first message only)
            let msgp = if cx.nr == 299 { a[1] } else { a[1] };
            let flags = if cx.nr == 299 { a[3] } else { a[2] };
            let mut msg = match cx.copy_in(msgp, 56) {
                Ok(m) => m,
                Err(e) => return Out::Done(e),
            };
            let iovs = match iovecs(cx, &msg) {
                Ok(v) => v,
                Err(e) => return Out::Done(e),
            };
            let (g, d) = match s.next(flags & MSG_PEEK != 0, nb(flags)) {
                Ok(Some(d)) => d,
                Ok(None) => return Out::Block,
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
            let name = Cx::u64_at(&msg, 0);
            if name != 0 && u32::from_le_bytes(msg[8..12].try_into().unwrap()) >= 12 {
                let _ = cx.copy_out(name, &sender(g)); // wave8 GH
                msg[8..12].copy_from_slice(&12u32.to_le_bytes());
            }
            // wave8 GH: a uevent socket's datagram carries the sender's credentials
            // (`SCM_CREDENTIALS`, the kernel: pid, uid, gid 0); libudev ignores one without
            let (control, clen) = (Cx::u64_at(&msg, 32), Cx::u64_at(&msg, 40));
            let mut cl = 0u64;
            if ((!s.route && !s.nf) || s.passcred.load(Ordering::Relaxed)) && control != 0 && clen >= 32 { // w26-d: route sockets with SO_PASSCRED
                let mut c = [0u8; 32];
                c[0..8].copy_from_slice(&28u64.to_le_bytes()); // cmsg_len: header + struct ucred
                c[8..12].copy_from_slice(&1i32.to_le_bytes()); // SOL_SOCKET
                c[12..16].copy_from_slice(&2i32.to_le_bytes()); // SCM_CREDENTIALS
                if cx.copy_out(control, &c).is_ok() {
                    cl = 32;
                }
            }
            msg[40..48].copy_from_slice(&cl.to_le_bytes());
            msg[48..52].copy_from_slice(&(if done < d.len() { MSG_TRUNC as u32 } else { 0 }).to_le_bytes());
            let _ = cx.copy_out(msgp, &msg);
            let r = if flags & MSG_TRUNC != 0 { d.len() as i64 } else { done as i64 };
            if cx.nr == 299 {
                let _ = cx.copy_out(msgp + 56, &(r as u32).to_le_bytes());
                1
            } else {
                r
            }
        }
        48 => 0,
        42 | 43 | 50 | 288 => EINVAL,
        16 => ENOTTY,
        19 | 20 | 307 => EINVAL,
        _ => ENOTSOCK,
    };
    Out::Done(r)
}

// wave16 GN begin: rtnetlink change notices (namespace 0's cards)
/// `RTM_DELLINK`, `RTM_DELADDR`, `RTM_DELROUTE`.
const RTM_DELLINK: u16 = 17;
const RTM_DELADDR: u16 = 21;
const RTM_DELROUTE: u16 = 25;
/// Multicast groups (`RTNLGRP_*`): links, IPv4 addresses, IPv4 routes.
const GRP_LINK: u32 = 1;
const GRP_IPV4_IFADDR: u32 = 5;
const GRP_IPV4_ROUTE: u32 = 7;
/// Their `nl_groups` bits (`RTMGRP_LINK | RTMGRP_IPV4_IFADDR | RTMGRP_IPV4_ROUTE`).
const NOTICE_GROUPS: u32 = 1 << (GRP_LINK - 1) | 1 << (GRP_IPV4_IFADDR - 1) | 1 << (GRP_IPV4_ROUTE - 1);
/// Most notices waiting on one routing socket (the oldest dropped first).
const NOTICE_MAX: usize = 256;

/// What the last notice round saw: net-server's change count, then the links (index,
/// flags, name, MAC, body), the address bodies and the route bodies.
struct Seen {
    seq: u64,
    links: Vec<(u32, u32, alloc::string::String, [u8; 6], Vec<u8>)>,
    addrs: Vec<Vec<u8>>,
    routes: Vec<Vec<u8>>,
}

static SEEN: YLock<Option<Seen>> = YLock::new(None);

fn look() -> Seen {
    let seq = crate::netc::iface_seq();
    let links = crate::netc::iflist(0).iter().map(|i| (i.index, i.flags, i.name.clone(), i.mac, crate::rtnl::link_body(i))).collect();
    Seen { seq, links, addrs: crate::rtnl::addr_bodies(0, AF_INET), routes: crate::rtnl::route_bodies(0) }
}

/// Notes the interfaces as they are now, if not yet noted.
fn baseline() {
    let mut seen = SEEN.lock();
    if seen.is_none() {
        *seen = Some(look());
    }
}

/// The changes between `old` and `new` as `(group, message)`s.
fn notices(old: &Seen, new: &Seen) -> Vec<(u32, Vec<u8>)> {
    let mut out = Vec::new();
    let mut msg = |g: u32, ty: u16, body: &[u8]| {
        let mut m = Vec::new();
        crate::rtnl::message(&mut m, ty, 0, 0, 0, body);
        out.push((g, m));
    };
    // Addresses and routes gone first, then links gone, new or changed, then new addresses
    // and routes (the order `ip monitor` shows on Linux)
    for a in old.addrs.iter().filter(|a| !new.addrs.contains(a)) {
        msg(GRP_IPV4_IFADDR, RTM_DELADDR, a);
    }
    for r in old.routes.iter().filter(|r| !new.routes.contains(r)) {
        msg(GRP_IPV4_ROUTE, RTM_DELROUTE, r);
    }
    for l in old.links.iter().filter(|l| !new.links.iter().any(|n| n.0 == l.0)) {
        msg(GRP_LINK, RTM_DELLINK, &l.4);
    }
    for l in &new.links {
        let changed = match old.links.iter().find(|o| o.0 == l.0) {
            Some(o) => o.1 != l.1 || o.2 != l.2 || o.3 != l.3,
            None => true,
        };
        if changed {
            msg(GRP_LINK, RTM_NEWLINK, &l.4);
        }
    }
    for a in new.addrs.iter().filter(|a| !old.addrs.contains(a)) {
        msg(GRP_IPV4_IFADDR, RTM_NEWADDR, a);
    }
    for r in new.routes.iter().filter(|r| !old.routes.contains(r)) {
        msg(GRP_IPV4_ROUTE, RTM_NEWROUTE, r);
    }
    out
}

/// net-server rang (the main thread): when its interfaces changed, the routing sockets of
/// namespace 0 that joined the link, address or route groups get `RTM_NEW*`/`RTM_DEL*`
/// notices; returns how many sockets got one. Nothing is looked at before a socket joined
/// one of those groups ([`baseline`]).
pub fn iface_changes() -> usize {
    let seq = crate::netc::iface_seq();
    let old = {
        let mut seen = SEEN.lock();
        if !seen.as_ref().is_some_and(|s| s.seq != seq) {
            return 0;
        }
        seen.take()
    };
    let Some(old) = old else { return 0 };
    let new = look();
    let msgs = notices(&old, &new);
    *SEEN.lock() = Some(new);
    let socks: Vec<Arc<Nl>> = SOCKS.lock().values().filter(|s| s.route && s.ns == 0 && s.groups.load(Ordering::Relaxed) & NOTICE_GROUPS != 0).cloned().collect();
    let mut reached = 0;
    for s in socks {
        let groups = s.groups.load(Ordering::Relaxed);
        let mut any = false;
        {
            let mut q = s.replies.lock();
            for (g, m) in &msgs {
                if groups & (1 << (g - 1)) == 0 {
                    continue;
                }
                if q.len() >= NOTICE_MAX {
                    q.pop_front();
                }
                q.push_back((*g, m.clone()));
                any = true;
            }
        }
        if any {
            reached += 1;
            refresh(s.slot);
            crate::socket::poke(s.slot);
        }
    }
    reached
}
// wave16 GN end
// wave16 GS begin
/// The port a socket binds to by itself: the caller's process number as it sees it (its
/// `getpid`, the number in its PID namespace; bubblewrap checks replies against it).
fn own_pid(cx: &Cx) -> u32 {
    cx.c.own_pid() as u32
}

/// The port an autobound socket gets: [`own_pid`] when no other socket has it, otherwise
/// the next of Linux's "rover" ports (-4097, -4098, ...: a process's second socket, or a
/// process of another PID namespace with the same number); socket `slot` itself does not
/// count, nor sockets of another protocol (`route`) or network namespace (`ns`), as Linux.
fn auto_port(cx: &Cx, slot: u32, route: bool, nf: bool, ns: u32) -> u32 {
    static ROVER: AtomicU32 = AtomicU32::new(-4097i32 as u32);
    let socks = SOCKS.lock();
    let taken = |p: u32| socks.iter().any(|(&k, n)| k != slot && n.route == route && n.nf == nf && n.ns == ns && n.port.load(Ordering::Relaxed) == p);
    let mine = own_pid(cx);
    if !taken(mine) {
        return mine;
    }
    loop {
        let p = ROVER.fetch_sub(1, Ordering::Relaxed);
        if p < 0x8000_0000 {
            ROVER.store(-4097i32 as u32, Ordering::Relaxed);
            continue;
        }
        if !taken(p) {
            return p;
        }
    }
}
// wave16 GS end
