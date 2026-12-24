//! # A packet's way through the hooks (w26-k)
//!
//! One namespace's netfilter state ([`Fw`]: its rule set, its connections, whether it forwards)
//! and the five steps net-server's packet path calls, in Linux's order:
//!
//! ```text
//!  in ──> prerouting ──> (ours?) ──> input ──> local socket
//!                           │
//!                           └──> forward ──> postrouting ──> out
//!  local socket ──> output ──> (route) ──> postrouting ──> out
//! ```
//!
//! - **prerouting / output** find or open the packet's connection (TCP, UDP, ICMP echo), run
//!   the hook's chains (nat chains for a connection's first packet only: `dnat`) and write
//!   the destination the connection's translation wants;
//! - **input / postrouting** run the hook's chains (nat: `snat`, `masquerade`, which takes the
//!   address of the interface the packet leaves by), write the source the translation wants
//!   and confirm the connection (its state and timeout move on);
//! - **forward** runs the forward chains.
//!
//! A step returns `false` when the packet is dropped. Rewrites fix the transport checksum
//! (TCP, UDP, ICMP). Pure (tested on the host, `tests/host-w26-k`): the stack asks the
//! environment ([`PathEnv`]) for address types, routes, interface addresses and local ports.

use alloc::vec::Vec;

use super::ct::{self, Found, Tuple};
use super::eval::{self, CtView, Env, If, Pkt, Verdict};
use super::expr::NatReq;
use super::rules::Ruleset;
use super::wire::{HOOK_FORWARD, HOOK_INPUT, HOOK_OUTPUT, HOOK_POSTROUTING, HOOK_PREROUTING};

/// What the steps ask of the stack besides [`Env`].
pub trait PathEnv: Env {
    /// The (first) address of interface `index` (masquerade's source; 0.0.0.0: none).
    fn if_addr(&self, index: u32) -> [u8; 4];
    /// Whether a local socket holds port `port` of protocol `proto` on address `ip`.
    fn local_port_used(&self, ip: [u8; 4], proto: u8, port: u16) -> bool;
}

/// One namespace's netfilter state.
#[derive(Default, Debug)]
pub struct Fw {
    pub rules: Ruleset,
    pub ct: ct::Table,
    /// `net.ipv4.ip_forward`.
    pub forward: bool,
}

/// A packet on its way: IPv4 addresses, protocol, TTL, the transport header and data, the
/// interfaces it came in by and leaves by, its mark and connection.
#[derive(Clone, Debug, Default)]
pub struct Packet {
    pub src: [u8; 4],
    pub dst: [u8; 4],
    pub proto: u8,
    pub ttl: u8,
    pub l4: Vec<u8>,
    pub iif: Option<If>,
    pub oif: Option<If>,
    pub mark: u32,
    pub ct: Option<Found>,
}

impl Fw {
    pub const fn new() -> Fw {
        Fw { rules: Ruleset::new(), ct: ct::Table::new(), forward: false }
    }

    /// Whether packets need the steps at all (a base chain exists, or connections are
    /// tracked): without, the stack goes its old way.
    pub fn active(&self) -> bool {
        self.rules.active() || !self.ct.is_empty()
    }

    /// prerouting: `false` drops the packet.
    pub fn prerouting(&mut self, p: &mut Packet, env: &dyn PathEnv, now: u64) -> bool {
        self.track(p, now);
        self.run(HOOK_PREROUTING, p, env) && self.rewrite(p, true)
    }

    /// input (the packet is ours).
    pub fn input(&mut self, p: &mut Packet, env: &dyn PathEnv, now: u64) -> bool {
        if !self.run(HOOK_INPUT, p, env) || !self.rewrite(p, false) {
            return false;
        }
        self.confirm(p, now);
        true
    }

    /// forward (`p.oif` set: the interface it leaves by).
    pub fn forward(&mut self, p: &mut Packet, env: &dyn PathEnv) -> bool {
        self.run(HOOK_FORWARD, p, env)
    }

    /// output (a local socket's packet, before its route).
    pub fn output(&mut self, p: &mut Packet, env: &dyn PathEnv, now: u64) -> bool {
        self.track(p, now);
        self.run(HOOK_OUTPUT, p, env) && self.rewrite(p, true)
    }

    /// postrouting (`p.oif` set).
    pub fn postrouting(&mut self, p: &mut Packet, env: &dyn PathEnv, now: u64) -> bool {
        if !self.run(HOOK_POSTROUTING, p, env) || !self.rewrite(p, false) {
            return false;
        }
        self.confirm(p, now);
        true
    }

    /// Drops expired connections.
    pub fn gc(&mut self, now: u64) {
        self.ct.gc(now);
    }

    /// The packet's connection (found, or opened when a rule set exists).
    fn track(&mut self, p: &mut Packet, now: u64) {
        if p.ct.is_some() {
            return;
        }
        let Some(t) = Tuple::of(p.src, p.dst, p.proto, &p.l4) else { return };
        let syn = p.proto == 6 && p.l4.len() >= 14 && p.l4[13] & 0x12 == 0x02;
        // (review 2: no interface it came in by: the host's own packet, at output)
        let local = p.iif.is_none();
        p.ct = if self.rules.active() { self.ct.find_or_new(t, now, syn, local) } else { self.ct.find(&t, now) };
    }

    /// Review 1: packet `p` goes no further (no route, not forwarded, TTL out): the
    /// connection it opened goes with it (it would hold the table's room for its timeout).
    pub fn forget(&mut self, p: &Packet) {
        if let Some(f) = p.ct.filter(|f| f.new) {
            self.ct.remove(f.id);
        }
    }

    fn view(&self, p: &Packet) -> CtView {
        p.ct.map_or(CtView::default(), |f| self.ct.view(f))
    }

    /// Runs hook `hook`'s chains: `false` on drop.
    fn run(&mut self, hook: u32, p: &mut Packet, env: &dyn PathEnv) -> bool {
        if !self.rules.active() {
            return true;
        }
        let ctv = self.view(p);
        // (review 1: a packet that has a tuple but got no connection, the table being full, is
        // seen by the nat chains too: one they would translate is dropped below, not sent as
        // it is; review 2: one without a tuple (GRE, ESP, ICMP errors) is not tracked and
        // goes untranslated, as before)
        let tracked = Tuple::of(p.src, p.dst, p.proto, &p.l4).is_some();
        let new = p.ct.map_or(tracked, |f| f.new);
        let out = {
            let pkt = Pkt { hook, src: p.src, dst: p.dst, proto: p.proto, ttl: p.ttl, l4: &p.l4, iif: p.iif, oif: p.oif, mark: p.mark, ct: ctv, v6: None };
            eval::hook(&mut self.rules, &pkt, new, env)
        };
        if out.verdict == Verdict::Drop {
            if let Some(f) = p.ct.filter(|f| f.new) {
                self.ct.remove(f.id); // (an unconfirmed connection goes with its packet)
            }
            return false;
        }
        p.mark = out.mark;
        if let (Some(f), Some(m)) = (p.ct, out.ct_mark) {
            self.ct.set_mark(f.id, m);
        }
        if let (Some(f), Some(req)) = (p.ct, out.nat) {
            if f.new && !self.nat(f, &req, p, env) {
                self.ct.remove(f.id);
                return false;
            }
        }
        // review 1: a translation asked for a packet without a connection (the table is full
        // of answered ones): dropped, not sent untranslated
        if out.nat.is_some() && p.ct.is_none() {
            return false;
        }
        true
    }

    fn nat(&mut self, f: Found, req: &NatReq, p: &Packet, env: &dyn PathEnv) -> bool {
        let masq = p.oif.map_or([0; 4], |o| env.if_addr(o.index));
        self.ct.set_nat(f.id, req, masq, &|ip, proto, port| env.local_port_used(ip, proto, port))
    }

    /// Writes the destination (`dst`) or the source the connection's translation wants.
    /// `false`: the packet's connection went between two hooks (expired or made room): it
    /// may have needed a translation, so the packet is dropped (review 2: before, it went out
    /// untranslated).
    fn rewrite(&mut self, p: &mut Packet, dst: bool) -> bool {
        let Some(f) = p.ct else { return true };
        let Some(w) = self.ct.wanted(f) else { return false };
        let (cur_addr, cur_port) = if dst { (p.dst, port_of(p, false)) } else { (p.src, port_of(p, true)) };
        let (want_addr, want_port) = if p.proto == 1 { (if dst { w.dst } else { w.src }, w.sp) } else if dst { (w.dst, w.dp) } else { (w.src, w.sp) };
        if cur_addr == want_addr && cur_port == want_port {
            return true;
        }
        if dst {
            p.dst = want_addr;
        } else {
            p.src = want_addr;
        }
        set_port(p, !dst, want_port);
        fix_checksum(p.proto, p.src, p.dst, &mut p.l4);
        true
    }

    fn confirm(&mut self, p: &Packet, now: u64) {
        if let Some(f) = p.ct {
            let flags = (p.proto == 6 && p.l4.len() >= 14).then(|| p.l4[13]);
            self.ct.seen(f, flags, now);
        }
    }
}

/// The source (`src`) or destination port (ICMP echo: its id, either way).
fn port_of(p: &Packet, src: bool) -> u16 {
    match p.proto {
        6 | 17 if p.l4.len() >= 4 => {
            let o = if src { 0 } else { 2 };
            u16::from_be_bytes([p.l4[o], p.l4[o + 1]])
        }
        1 if p.l4.len() >= 8 => u16::from_be_bytes([p.l4[4], p.l4[5]]),
        _ => 0,
    }
}

fn set_port(p: &mut Packet, src: bool, v: u16) {
    match p.proto {
        6 | 17 if p.l4.len() >= 4 => {
            let o = if src { 0 } else { 2 };
            p.l4[o..o + 2].copy_from_slice(&v.to_be_bytes());
        }
        1 if p.l4.len() >= 8 => p.l4[4..6].copy_from_slice(&v.to_be_bytes()),
        _ => {}
    }
}

/// The Internet checksum of `data` started from `sum`.
fn csum(mut sum: u32, data: &[u8]) -> u16 {
    let mut ch = data.chunks_exact(2);
    for c in &mut ch {
        sum += u16::from_be_bytes([c[0], c[1]]) as u32;
    }
    if let [b] = ch.remainder() {
        sum += (*b as u32) << 8;
    }
    while sum >> 16 != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

/// Recomputes the transport checksum of `l4` (TCP, UDP: with the pseudo header; ICMP). A UDP
/// datagram sent without one keeps none.
pub fn fix_checksum(proto: u8, src: [u8; 4], dst: [u8; 4], l4: &mut [u8]) {
    let at = match proto {
        6 if l4.len() >= 20 => 16,
        17 if l4.len() >= 8 => {
            if l4[6] == 0 && l4[7] == 0 {
                return;
            }
            6
        }
        1 if l4.len() >= 4 => 2,
        _ => return,
    };
    l4[at] = 0;
    l4[at + 1] = 0;
    let mut sum = 0u32;
    if proto != 1 {
        for a in [src, dst] {
            sum += u16::from_be_bytes([a[0], a[1]]) as u32 + u16::from_be_bytes([a[2], a[3]]) as u32;
        }
        sum += proto as u32 + l4.len() as u32;
    }
    let mut c = csum(sum, l4);
    if proto == 17 && c == 0 {
        c = 0xffff;
    }
    l4[at..at + 2].copy_from_slice(&c.to_be_bytes());
}

/// Whether a packet's transport checksum is right (tests).
pub fn checksum_ok(proto: u8, src: [u8; 4], dst: [u8; 4], l4: &[u8]) -> bool {
    let mut sum = 0u32;
    if proto != 1 {
        for a in [src, dst] {
            sum += u16::from_be_bytes([a[0], a[1]]) as u32 + u16::from_be_bytes([a[2], a[3]]) as u32;
        }
        sum += proto as u32 + l4.len() as u32;
    }
    csum(sum, l4) == 0
}
