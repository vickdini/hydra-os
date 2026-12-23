//! # Connection tracking and NAT (w26-k)
//!
//! What `ct state`, `-m conntrack` and the NAT statements need: each TCP, UDP or ICMP echo
//! flow a hook sees is a connection with two tuples (addresses, ports or the echo id), the
//! original direction's and the reply's. A packet that matches no tuple opens a connection
//! (state NEW); a packet of the reply direction makes it ESTABLISHED (and every later one in
//! either direction). A connection's translation is chosen once, by the nat chains that see
//! its first packet: source NAT (`snat`, `masquerade`) changes the reply tuple's
//! destination, destination NAT its source; packets are then rewritten from the tuples (the
//! destination at prerouting/output, the source at postrouting/input, as Linux does).
//! Translated ports are kept when the reply tuple is free, else the next free one of the
//! range (32768-60999 by default) is taken.
//!
//! Timeouts (Linux's defaults, shortened for TCP): TCP 7200 s once established and 120 s
//! while opening or after a FIN or RST (10 s), UDP 30 s (180 s once replied), ICMP 30 s.
//! Not here: ICMP errors as RELATED to their connection, helpers (FTP, SIP), zones, the
//! `NETLINK_NETFILTER` conntrack interface (`conntrack -L`).

use alloc::collections::BTreeMap;

use super::eval::{CtView, IPS_ASSURED, IPS_CONFIRMED, IPS_DST_NAT, IPS_SEEN_REPLY, IPS_SRC_NAT};
use super::expr::{NatReq, CT_ESTABLISHED, CT_NEW};

/// A flow's tuple: protocol, source, destination, source port, destination port (ICMP echo:
/// the id as the source port, 0).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Default)]
pub struct Tuple {
    pub proto: u8,
    pub src: [u8; 4],
    pub dst: [u8; 4],
    pub sp: u16,
    pub dp: u16,
}

impl Tuple {
    /// The tuple of the packet the other way.
    pub fn invert(&self) -> Tuple {
        if self.proto == 1 {
            return Tuple { proto: 1, src: self.dst, dst: self.src, sp: self.sp, dp: 0 };
        }
        Tuple { proto: self.proto, src: self.dst, dst: self.src, sp: self.dp, dp: self.sp }
    }

    /// The tuple of a packet (TCP, UDP, ICMP echo request or reply); `None`: not tracked.
    pub fn of(src: [u8; 4], dst: [u8; 4], proto: u8, l4: &[u8]) -> Option<Tuple> {
        match proto {
            6 | 17 if l4.len() >= 4 => Some(Tuple { proto, src, dst, sp: u16::from_be_bytes([l4[0], l4[1]]), dp: u16::from_be_bytes([l4[2], l4[3]]) }),
            1 if l4.len() >= 8 && (l4[0] == 8 || l4[0] == 0) => Some(Tuple { proto, src, dst, sp: u16::from_be_bytes([l4[4], l4[5]]), dp: 0 }),
            _ => None,
        }
    }
}

/// TCP progress of a connection.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub enum TcpSt {
    #[default]
    Opening,
    Established,
    Closing,
    Closed,
}

/// A connection.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Conn {
    pub orig: Tuple,
    pub reply: Tuple,
    /// `IPS_*` bits.
    pub status: u32,
    /// When it expires (ticks of [`Table::now`]'s clock).
    pub expires: u64,
    pub mark: u32,
    pub tcp: TcpSt,
}

/// Ticks per second of the clock the caller passes (milliseconds).
pub const HZ: u64 = 1000;
/// Most connections of a namespace.
pub const MAX_CONNS: usize = 16384;
/// Review 2: places beyond [`MAX_CONNS`] only the namespace's own connections take.
pub const LOCAL_RESERVE: usize = 1024;
/// Review 2: how many connections a full table drops at once.
pub const EVICT_BATCH: usize = 64;

/// One namespace's connections.
#[derive(Default, Debug)]
pub struct Table {
    by_tuple: BTreeMap<Tuple, (u32, u8)>,
    pub conns: BTreeMap<u32, Conn>,
    next: u32,
}

/// A packet's connection: its id and direction (0 original, 1 reply), and whether it was
/// made by this packet.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Found {
    pub id: u32,
    pub dir: u8,
    pub new: bool,
}

impl Table {
    pub const fn new() -> Table {
        Table { by_tuple: BTreeMap::new(), conns: BTreeMap::new(), next: 1 }
    }

    pub fn is_empty(&self) -> bool {
        self.conns.is_empty()
    }

    /// The connection of tuple `t`, or a new one (unconfirmed until [`Table::seen`]):
    /// `None` when the table is full of assured connections. `syn`: a TCP SYN without ACK
    /// (review 1: it opens a connection again on the tuple of one that closed, as Linux's
    /// TIME_WAIT/CLOSE reopen). `local`: the packet is the host's own (review 2: such
    /// connections have [`LOCAL_RESERVE`] more places, so a table full of forwarded ones
    /// does not stop the namespace's own replies from being tracked).
    pub fn find_or_new(&mut self, t: Tuple, now: u64, syn: bool, local: bool) -> Option<Found> {
        if let Some(&(id, dir)) = self.by_tuple.get(&t) {
            let reopen = |c: &Conn| syn && dir == 0 && matches!(c.tcp, TcpSt::Closing | TcpSt::Closed);
            if self.conns.get(&id).is_some_and(|c| c.expires > now && !reopen(c)) {
                return Some(Found { id, dir, new: false });
            }
            self.remove(id);
        }
        let limit = if local { MAX_CONNS + LOCAL_RESERVE } else { MAX_CONNS };
        if self.conns.len() >= limit {
            self.gc(now);
            // review 1: full: the connections closest to expiry that are not assured (not
            // answered, or answered once only) make room (Linux's early drop); none: no new
            // one (the packet path drops what would need translating). Review 2: up to
            // EVICT_BATCH at once, so a full table costs one scan per batch, not per packet.
            if self.conns.len() >= limit {
                let mut cand: alloc::vec::Vec<(u64, u32)> = self.conns.iter().filter(|(_, c)| c.status & IPS_ASSURED == 0).map(|(&i, c)| (c.expires, i)).collect();
                if cand.is_empty() {
                    return None;
                }
                let k = EVICT_BATCH.min(cand.len());
                if k < cand.len() {
                    cand.select_nth_unstable(k - 1);
                }
                for &(_, i) in &cand[..k] {
                    self.remove(i);
                }
            }
        }
        let id = self.next;
        self.next = self.next.wrapping_add(1).max(1);
        let c = Conn { orig: t, reply: t.invert(), status: 0, expires: now + 30 * HZ, mark: 0, tcp: TcpSt::Opening };
        self.conns.insert(id, c);
        self.by_tuple.insert(c.orig, (id, 0));
        self.by_tuple.insert(c.reply, (id, 1));
        Some(Found { id, dir: 0, new: true })
    }

    /// The connection of tuple `t`, if one exists.
    pub fn find(&self, t: &Tuple, now: u64) -> Option<Found> {
        let &(id, dir) = self.by_tuple.get(t)?;
        self.conns.get(&id).filter(|c| c.expires > now)?;
        Some(Found { id, dir, new: false })
    }

    /// Drops connection `id`.
    pub fn remove(&mut self, id: u32) {
        if let Some(c) = self.conns.remove(&id) {
            if self.by_tuple.get(&c.orig).is_some_and(|x| x.0 == id) {
                self.by_tuple.remove(&c.orig);
            }
            if self.by_tuple.get(&c.reply).is_some_and(|x| x.0 == id) {
                self.by_tuple.remove(&c.reply);
            }
        }
    }

    /// What the rules see of connection `f`.
    pub fn view(&self, f: Found) -> CtView {
        let Some(c) = self.conns.get(&f.id) else { return CtView::default() };
        // (review 1: the reply direction counts once the connection was confirmed)
        let state = if (f.dir == 1 && c.status & IPS_CONFIRMED != 0) || c.status & IPS_SEEN_REPLY != 0 { CT_ESTABLISHED } else { CT_NEW };
        CtView {
            state,
            dir: f.dir,
            status: c.status,
            mark: c.mark,
            orig: (c.orig.src, c.orig.dst, c.orig.sp, c.orig.dp),
            reply: (c.reply.src, c.reply.dst, c.reply.sp, c.reply.dp),
            proto: c.orig.proto,
        }
    }

    /// Gives new connection `id` translation `req`: `masq_src` is the address of the
    /// interface the packet leaves by (masquerade), `local_port_used` says whether a local
    /// socket holds a port of an address (not taken for a translation). `false`: no free
    /// tuple (the packet is dropped).
    pub fn set_nat(&mut self, id: u32, req: &NatReq, masq_src: [u8; 4], local_port_used: &dyn Fn([u8; 4], u8, u16) -> bool) -> bool {
        let Some(c) = self.conns.get(&id).copied() else { return false };
        let snat = req.kind != 1;
        let addr = match (req.kind, req.addr) {
            (2, _) => masq_src,
            (_, Some((a, _))) => a,
            (_, None) => {
                if snat {
                    c.orig.src
                } else {
                    c.orig.dst
                }
            }
        };
        if addr == [0; 4] {
            return false;
        }
        let orig_port = if snat { c.orig.sp } else { c.orig.dp };
        let (lo, hi) = match req.ports {
            Some((a, b)) if a != 0 => (a, b.max(a)),
            _ => (orig_port, orig_port),
        };
        let mut reply = c.reply;
        let free = |t: &Table, r: &Tuple| !t.by_tuple.get(r).is_some_and(|x| x.0 != id) && !(snat && local_port_used(r.dst, r.proto, r.dp));
        let try_port = |t: &Table, p: u16| -> Option<Tuple> {
            let mut r = c.reply;
            if snat {
                r.dst = addr;
                if r.proto == 1 {
                    r.sp = p;
                } else {
                    r.dp = p;
                }
            } else {
                r.src = addr;
                if r.proto != 1 {
                    r.sp = p;
                }
            }
            free(t, &r).then_some(r)
        };
        let mut chosen = None;
        if (lo..=hi).contains(&orig_port) || req.ports.is_none() {
            chosen = try_port(self, orig_port);
        }
        // (review 1: destination NAT keeps the port asked for, or one of the range asked for;
        // only source NAT takes a free port of its own)
        if chosen.is_none() && (snat || req.ports.is_some()) {
            let (a, b) = if req.ports.is_some() && lo != hi { (lo, hi) } else if req.ports.is_some() { (lo, lo) } else { (32768, 60999) };
            let span = (b - a) as u32 + 1;
            let start = (orig_port as u32).wrapping_mul(2654435761) % span;
            for k in 0..span.min(4096) {
                let p = a + ((start + k) % span) as u16;
                if let Some(r) = try_port(self, p) {
                    chosen = Some(r);
                    break;
                }
            }
        }
        let Some(r) = chosen else { return false };
        if self.by_tuple.get(&reply).is_some_and(|x| x.0 == id) {
            self.by_tuple.remove(&reply);
        }
        reply = r;
        self.by_tuple.insert(reply, (id, 1));
        let cm = self.conns.get_mut(&id).unwrap();
        cm.reply = reply;
        cm.status |= if snat { IPS_SRC_NAT } else { IPS_DST_NAT };
        true
    }

    /// The packet of connection `f` was accepted by every hook: the connection is kept, and
    /// its state and timeout move on (`tcp_flags`: the TCP header's flags byte).
    pub fn seen(&mut self, f: Found, tcp_flags: Option<u8>, now: u64) {
        let Some(c) = self.conns.get_mut(&f.id) else { return };
        // (review 1: a reply-direction packet of one not confirmed yet is no answer)
        let was_confirmed = c.status & IPS_CONFIRMED != 0;
        c.status |= IPS_CONFIRMED;
        let reply = f.dir == 1 && was_confirmed;
        if reply && c.status & IPS_SEEN_REPLY == 0 {
            c.status |= IPS_SEEN_REPLY;
        } else if reply || c.status & IPS_SEEN_REPLY != 0 {
            c.status |= IPS_ASSURED;
        }
        let replied = c.status & IPS_SEEN_REPLY != 0;
        let t = match c.orig.proto {
            6 => {
                let fl = tcp_flags.unwrap_or(0);
                const FIN: u8 = 1;
                const RST: u8 = 4;
                if fl & RST != 0 {
                    c.tcp = TcpSt::Closed;
                } else if fl & FIN != 0 {
                    c.tcp = if c.tcp == TcpSt::Closing { TcpSt::Closed } else { TcpSt::Closing };
                } else if replied && c.tcp == TcpSt::Opening {
                    c.tcp = TcpSt::Established;
                }
                match c.tcp {
                    TcpSt::Opening => 120,
                    TcpSt::Established => 7200,
                    TcpSt::Closing => 120,
                    TcpSt::Closed => 10,
                }
            }
            17 => {
                if c.status & IPS_ASSURED != 0 {
                    180
                } else {
                    30
                }
            }
            _ => 30,
        };
        c.expires = now + t * HZ;
    }

    /// Sets connection `id`'s mark.
    pub fn set_mark(&mut self, id: u32, mark: u32) {
        if let Some(c) = self.conns.get_mut(&id) {
            c.mark = mark;
        }
    }

    /// Drops the expired connections and the unconfirmed ones older than their first
    /// timeout; how many are left.
    pub fn gc(&mut self, now: u64) -> usize {
        let dead: alloc::vec::Vec<u32> = self.conns.iter().filter(|(_, c)| c.expires <= now).map(|(&i, _)| i).collect();
        for i in dead {
            self.remove(i);
        }
        self.conns.len()
    }

    /// The tuple a packet of connection `f` must have after its translation (the inverse of
    /// the other direction's tuple): its destination is written at prerouting/output, its
    /// source at postrouting/input (an ICMP echo's id, in `sp`, with either).
    pub fn wanted(&self, f: Found) -> Option<Tuple> {
        let c = self.conns.get(&f.id)?;
        Some(if f.dir == 0 { c.reply.invert() } else { c.orig.invert() })
    }
}
