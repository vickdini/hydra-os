//! # Running a hook's chains on a packet (w26-k)
//!
//! At each hook (prerouting, input, forward, output, postrouting) the base chains of the
//! namespace's IPv4 and inet tables run in priority order (lowest first; a table's order
//! for equal priorities). A chain's rules run in order; a rule's expressions run until one
//! does not match (`NFT_BREAK`) or a verdict is set: `accept` ends this chain's say (the
//! next base chain still runs), `drop` ends the packet, `jump`/`goto`/`return` move between
//! chains (16 deep at most), and at the end of a base chain its policy decides. nat chains
//! run only for a connection's first packet; their `snat`, `dnat` and `masquerade` give the
//! connection its translation ([`NatReq`]), which conntrack applies from then on.

use alloc::vec::Vec;

use super::expr::*;
use super::rules::{Ruleset, Set};
use super::wire::*;

/// The connection a packet belongs to, as the rules see it.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CtView {
    /// `CT_*` state bit (0: untracked).
    pub state: u32,
    /// 0 original direction, 1 reply.
    pub dir: u8,
    /// `IPS_*` status bits.
    pub status: u32,
    pub mark: u32,
    /// The original direction's addresses and ports, and the reply direction's.
    pub orig: ([u8; 4], [u8; 4], u16, u16),
    pub reply: ([u8; 4], [u8; 4], u16, u16),
    pub proto: u8,
}

/// conntrack's status bits used here.
pub const IPS_SRC_NAT: u32 = 1 << 4;
pub const IPS_DST_NAT: u32 = 1 << 5;
pub const IPS_SEEN_REPLY: u32 = 1 << 1;
pub const IPS_ASSURED: u32 = 1 << 2;
pub const IPS_CONFIRMED: u32 = 1 << 3;

/// One interface as the rules see it.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct If {
    pub index: u32,
    pub name: [u8; 16],
    /// `ARPHRD_*` (1 Ethernet, 772 loopback).
    pub kind: u16,
}

impl If {
    pub fn named(index: u32, name: &str, kind: u16) -> If {
        let mut n = [0u8; 16];
        let b = name.as_bytes();
        n[..b.len().min(15)].copy_from_slice(&b[..b.len().min(15)]);
        If { index, name: n, kind }
    }
}

/// An IPv4 packet at a hook.
pub struct Pkt<'a> {
    pub hook: u32,
    pub src: [u8; 4],
    pub dst: [u8; 4],
    pub proto: u8,
    pub ttl: u8,
    /// The transport header and data.
    pub l4: &'a [u8],
    pub iif: Option<If>,
    pub oif: Option<If>,
    pub mark: u32,
    pub ct: CtView,
    /// w27-m review 2: an IPv6 packet's real (source, destination); `src`/`dst` are then
    /// stand-ins for the IPv4-only parts (fib, addrtype). Network payload loads see an
    /// IPv6 header, `meta nfproto`/`protocol` and `ct l3proto` say IPv6.
    pub v6: Option<([u8; 16], [u8; 16])>,
}

impl Pkt<'_> {
    /// Its 20-byte IPv4 header (no options), as payload loads see it.
    fn net_header(&self) -> Vec<u8> {
        if let Some((s, d)) = self.v6 {
            let mut h = alloc::vec![0u8; 40];
            h[0] = 0x60;
            h[4..6].copy_from_slice(&(self.l4.len().min(65535) as u16).to_be_bytes());
            h[6] = self.proto;
            h[7] = self.ttl;
            h[8..24].copy_from_slice(&s);
            h[24..40].copy_from_slice(&d);
            return h;
        }
        let mut h = alloc::vec![0u8; 20];
        h[0] = 0x45;
        let len = (20 + self.l4.len()).min(65535) as u16;
        h[2..4].copy_from_slice(&len.to_be_bytes());
        h[6] = 0x40; // don't fragment
        h[8] = self.ttl;
        h[9] = self.proto;
        h[12..16].copy_from_slice(&self.src);
        h[16..20].copy_from_slice(&self.dst);
        h
    }

    fn len(&self) -> u32 {
        (if self.v6.is_some() { 40 } else { 20 }) + self.l4.len() as u32
    }
}

/// What the hook decided.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Verdict {
    Accept,
    Drop,
}

/// The address types `fib ... type` and `-m addrtype` ask about (`RTN_*`).
pub const RTN_UNICAST: u32 = 1;
pub const RTN_LOCAL: u32 = 2;
pub const RTN_BROADCAST: u32 = 3;
pub const RTN_MULTICAST: u32 = 5;
pub const RTN_UNREACHABLE: u32 = 7;

/// What evaluation asks of the network stack.
pub trait Env {
    /// `RTN_*` of `ip` in this namespace (local address, broadcast, multicast, unicast).
    fn addr_type(&self, ip: [u8; 4]) -> u32;
    /// The interface a packet to `ip` leaves by (`fib daddr oif`), if any.
    fn route_oif(&self, ip: [u8; 4]) -> Option<If>;
}

/// The outcome of a hook: the verdict, and for a connection's first packet the translation a
/// nat chain chose; the mark (`meta mark set`, `-j MARK`); the conntrack mark.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Outcome {
    pub verdict: Verdict,
    pub nat: Option<NatReq>,
    pub mark: u32,
    pub ct_mark: Option<u32>,
}

/// Runs hook `pkt.hook` of `rs` (IPv4: tables of family ip and inet). `new` says whether the
/// packet opens a connection (nat chains run only then).
pub fn hook(rs: &mut Ruleset, pkt: &Pkt, new: bool, env: &dyn Env) -> Outcome {
    let mut out = Outcome { verdict: Verdict::Accept, nat: None, mark: pkt.mark, ct_mark: None };
    // (review 1: no base chain on this hook: nothing to look at, nothing made)
    if !rs.on_hook(pkt.hook) {
        return out;
    }
    // the base chains of this hook, by priority
    let mut chains: Vec<(i32, usize, usize)> = Vec::new();
    for (ti, t) in rs.tables.iter().enumerate() {
        if !(t.family == NFPROTO_IPV4 || t.family == NFPROTO_INET) || t.flags & NFT_TABLE_F_DORMANT != 0 {
            continue;
        }
        for (ci, c) in t.chains.iter().enumerate() {
            if let Some(h) = &c.hook {
                if h.num == pkt.hook && (h.kind != "nat" || new) {
                    chains.push((h.prio, ti, ci));
                }
            }
        }
    }
    chains.sort_by_key(|c| c.0);
    let mut mark = pkt.mark;
    for (_, ti, ci) in chains {
        let is_nat = rs.tables[ti].chains[ci].hook.as_ref().is_some_and(|h| h.kind == "nat");
        if is_nat && out.nat.is_some() {
            continue; // (one translation per connection and hook)
        }
        let mut st = State { mark, nat: None, ct_mark: None };
        let v = run_base(rs, ti, ci, pkt, env, &mut st);
        mark = st.mark;
        out.mark = mark;
        if st.ct_mark.is_some() {
            out.ct_mark = st.ct_mark;
        }
        let c = &mut rs.tables[ti].chains[ci];
        c.packets += 1;
        c.bytes += pkt.len() as u64;
        if v == NF_DROP {
            out.verdict = Verdict::Drop;
            return out;
        }
        if is_nat {
            out.nat = st.nat;
        }
    }
    out
}

struct State {
    mark: u32,
    nat: Option<NatReq>,
    ct_mark: Option<u32>,
}

/// Runs base chain `ci` of table `ti`: `NF_ACCEPT` or `NF_DROP`.
fn run_base(rs: &mut Ruleset, ti: usize, ci: usize, pkt: &Pkt, env: &dyn Env, st: &mut State) -> i32 {
    let mut stack: Vec<(usize, usize)> = Vec::new(); // (chain, next rule) to return to
    let (mut c, mut r) = (ci, 0usize);
    // review 1: a bound on the chain changes of one packet (a goto pushes no frame: a loop
    // the checks at load missed would hold the firewall's lock for ever); then dropped
    let mut hops = 0u32;
    loop {
        let nrules = rs.tables[ti].chains[c].rules.len();
        if r >= nrules {
            // end of chain: back to the caller, or the policy
            match stack.pop() {
                Some((pc, pr)) => {
                    c = pc;
                    r = pr;
                    continue;
                }
                None => return rs.tables[ti].chains[ci].policy,
            }
        }
        let v = run_rule(rs, ti, c, r, pkt, env, st);
        match v {
            Rv::Next => r += 1,
            Rv::Verdict(code, target) => match code {
                NF_ACCEPT | NF_DROP => return code,
                NFT_RETURN => match stack.pop() {
                    Some((pc, pr)) => {
                        c = pc;
                        r = pr;
                    }
                    None => return rs.tables[ti].chains[ci].policy,
                },
                NFT_JUMP | NFT_GOTO => {
                    let Some(t) = target else { return NF_DROP };
                    let Some(nc) = t else { return NF_DROP };
                    hops += 1;
                    if hops > MAX_HOPS {
                        return NF_DROP;
                    }
                    if code == NFT_JUMP {
                        if stack.len() >= 16 {
                            return NF_DROP;
                        }
                        stack.push((c, r + 1));
                    }
                    c = nc;
                    r = 0;
                }
                _ => r += 1, // continue
            },
        }
    }
}

/// Review 1: the most jumps and gotos one packet takes in one base chain's run.
pub const MAX_HOPS: u32 = 4096;

enum Rv {
    /// The rule did not match, or matched without a verdict.
    Next,
    /// A verdict; for a jump or goto its chain (`Some(None)`: a chain that does not exist).
    Verdict(i32, Option<Option<usize>>),
}

fn cmp_ok(op: CmpOp, a: &[u8], b: &[u8]) -> bool {
    let o = a.cmp(b);
    match op {
        CmpOp::Eq => o.is_eq(),
        CmpOp::Neq => !o.is_eq(),
        CmpOp::Lt => o.is_lt(),
        CmpOp::Lte => o.is_le(),
        CmpOp::Gt => o.is_gt(),
        CmpOp::Gte => o.is_ge(),
    }
}

/// Whether `key` is in set `s` (an interval set: in one of its ranges); the element's data.
pub fn set_lookup<'s>(s: &'s Set, key: &[u8]) -> Option<&'s super::rules::Elem> {
    if s.flags & NFT_SET_INTERVAL == 0 {
        return s.elems.iter().find(|e| e.key == key);
    }
    // ranges as `KEY_END` (inclusive), or start/end elements (the end exclusive)
    if let Some(e) = s.elems.iter().find(|e| e.key_end.as_ref().is_some_and(|end| e.key.as_slice() <= key && key <= end.as_slice())) {
        return Some(e);
    }
    let best = s.elems.iter().filter(|e| e.key_end.is_none() && e.key.as_slice() <= key).max_by(|a, b| a.key.cmp(&b.key).then((b.flags & NFT_SET_ELEM_INTERVAL_END).cmp(&(a.flags & NFT_SET_ELEM_INTERVAL_END))))?;
    (best.flags & NFT_SET_ELEM_INTERVAL_END == 0).then_some(best)
}

/// `XT_ADDRTYPE_*` bit of an `RTN_*` type.
fn addrtype_bit(t: u32) -> u16 {
    1 << t.min(15)
}

fn ports(l4: &[u8]) -> Option<(u16, u16)> {
    Some((u16::from_be_bytes([*l4.first()?, *l4.get(1)?]), u16::from_be_bytes([*l4.get(2)?, *l4.get(3)?])))
}

fn run_rule(rs: &mut Ruleset, ti: usize, c: usize, r: usize, pkt: &Pkt, env: &dyn Env, st: &mut State) -> Rv {
    let mut regs = [0u8; REGS];
    let n = rs.tables[ti].chains[c].rules[r].exprs.len();
    for i in 0..n {
        let table = &rs.tables[ti];
        let e = &table.chains[c].rules[r].exprs[i];
        let ok: bool = match &e.op {
            Op::Immediate { dreg, data } => match data {
                Data::Value(v) => {
                    let o = reg_off(*dreg, v.len()).unwrap_or(16);
                    regs[o..o + v.len()].copy_from_slice(v);
                    true
                }
                Data::Verdict(code, chain) => {
                    let target = chain.as_ref().map(|n| table.chains.iter().position(|x| x.name == *n));
                    return Rv::Verdict(*code, target);
                }
            },
            Op::Cmp { sreg, op, data } => {
                let o = reg_off(*sreg, data.len()).unwrap_or(16);
                cmp_ok(*op, &regs[o..o + data.len()], data)
            }
            Op::Payload { dreg, base, offset, len } => {
                let (off, len) = (*offset as usize, *len as usize);
                let src: Option<Vec<u8>> = match *base {
                    BASE_NETWORK => {
                        let h = pkt.net_header();
                        h.get(off..off + len).map(|s| s.to_vec())
                    }
                    BASE_TRANSPORT => pkt.l4.get(off..off + len).map(|s| s.to_vec()),
                    _ => None,
                };
                match src {
                    Some(b) => {
                        let o = reg_off(*dreg, len).unwrap_or(16);
                        regs[o..o + len].copy_from_slice(&b);
                        true
                    }
                    None => false,
                }
            }
            Op::Bitwise { sreg, dreg, len, mask, xor, shift } => {
                let l = *len as usize;
                let so = reg_off(*sreg, l).unwrap_or(16);
                let doff = reg_off(*dreg, l).unwrap_or(16);
                let mut v: Vec<u8> = regs[so..so + l].to_vec();
                match shift {
                    None => {
                        for k in 0..l {
                            v[k] = (v[k] & mask[k]) ^ xor[k];
                        }
                    }
                    Some((left, n)) => {
                        for w in v.chunks_mut(4) {
                            let x = u32::from_ne_bytes([w[0], w[1], w[2], w[3]]);
                            let y = if *left { x << n } else { x >> n };
                            w.copy_from_slice(&y.to_ne_bytes());
                        }
                    }
                }
                regs[doff..doff + l].copy_from_slice(&v);
                true
            }
            Op::Meta { dreg, key } => {
                let put = |regs: &mut [u8; REGS], b: &[u8]| {
                    let o = reg_off(*dreg, b.len()).unwrap_or(16);
                    regs[o..o + b.len()].copy_from_slice(b);
                };
                match *key {
                    meta::LEN => {
                        put(&mut regs, &pkt.len().to_ne_bytes());
                        true
                    }
                    meta::PROTOCOL => {
                        put(&mut regs, &(if pkt.v6.is_some() { 0x86ddu16 } else { 0x0800 }).to_be_bytes());
                        true
                    }
                    meta::NFPROTO => {
                        put(&mut regs, &[if pkt.v6.is_some() { NFPROTO_IPV6 } else { NFPROTO_IPV4 }]);
                        true
                    }
                    meta::L4PROTO => {
                        put(&mut regs, &[pkt.proto]);
                        true
                    }
                    meta::MARK => {
                        put(&mut regs, &st.mark.to_ne_bytes());
                        true
                    }
                    meta::PKTTYPE => {
                        let t = match pkt.v6 {
                            Some((_, d)) => if d[0] == 0xff { 2 } else { 0 },
                            None => if pkt.dst == [255; 4] { 1 } else if pkt.dst[0] >= 224 && pkt.dst[0] < 240 { 2 } else { 0 },
                        };
                        put(&mut regs, &[t]);
                        true
                    }
                    meta::IIF | meta::IIFNAME | meta::IIFTYPE => match pkt.iif {
                        Some(i) => {
                            match *key {
                                meta::IIF => put(&mut regs, &i.index.to_ne_bytes()),
                                meta::IIFNAME => put(&mut regs, &i.name),
                                _ => put(&mut regs, &i.kind.to_ne_bytes()),
                            }
                            true
                        }
                        None => false,
                    },
                    meta::OIF | meta::OIFNAME | meta::OIFTYPE => match pkt.oif {
                        Some(i) => {
                            match *key {
                                meta::OIF => put(&mut regs, &i.index.to_ne_bytes()),
                                meta::OIFNAME => put(&mut regs, &i.name),
                                _ => put(&mut regs, &i.kind.to_ne_bytes()),
                            }
                            true
                        }
                        None => false,
                    },
                    meta::NFTRACE => {
                        put(&mut regs, &[0]);
                        true
                    }
                    meta::CPU | meta::IIFGROUP | meta::OIFGROUP => {
                        put(&mut regs, &0u32.to_ne_bytes());
                        true
                    }
                    _ => false, // (socket owner: not known here)
                }
            }
            Op::MetaSet { sreg, key } => {
                if *key == meta::MARK {
                    let o = reg_off(*sreg, 4).unwrap_or(16);
                    st.mark = u32::from_ne_bytes(regs[o..o + 4].try_into().unwrap());
                }
                true
            }
            Op::Ct { dreg, key, dir } => {
                let ct = &pkt.ct;
                let tuple = match dir.unwrap_or(ct.dir) {
                    0 => ct.orig,
                    _ => ct.reply,
                };
                let val: Option<Vec<u8>> = match *key {
                    ctk::STATE => Some((if ct.state == 0 { CT_UNTRACKED } else { ct.state }).to_ne_bytes().to_vec()),
                    _ if ct.state == 0 => None,
                    ctk::DIRECTION => Some([ct.dir].to_vec()),
                    ctk::STATUS => Some(ct.status.to_ne_bytes().to_vec()),
                    ctk::MARK => Some(ct.mark.to_ne_bytes().to_vec()),
                    ctk::L3PROTOCOL => Some([if pkt.v6.is_some() { NFPROTO_IPV6 } else { NFPROTO_IPV4 }].to_vec()),
                    // (IPv6 is not tracked: no IPv4 tuple to show)
                    ctk::SRC | ctk::SRC_IP | ctk::DST | ctk::DST_IP if pkt.v6.is_some() => None,
                    ctk::PROTOCOL => Some([ct.proto].to_vec()),
                    ctk::SRC | ctk::SRC_IP => Some(tuple.0.to_vec()),
                    ctk::DST | ctk::DST_IP => Some(tuple.1.to_vec()),
                    ctk::PROTO_SRC => Some(tuple.2.to_be_bytes().to_vec()),
                    ctk::PROTO_DST => Some(tuple.3.to_be_bytes().to_vec()),
                    _ => None,
                };
                match val {
                    Some(v) => {
                        let o = reg_off(*dreg, v.len()).unwrap_or(16);
                        regs[o..o + v.len()].copy_from_slice(&v);
                        true
                    }
                    None => false,
                }
            }
            Op::CtSet { sreg, .. } => {
                let o = reg_off(*sreg, 4).unwrap_or(16);
                st.ct_mark = Some(u32::from_ne_bytes(regs[o..o + 4].try_into().unwrap()));
                true
            }
            Op::Counter => true, // (counted below, once the rule matched)
            Op::Fib { dreg, result, flags } => {
                const F_SADDR: u32 = 1;
                let ip = if flags & F_SADDR != 0 { pkt.src } else { pkt.dst };
                match *result {
                    3 => {
                        let o = reg_off(*dreg, 4).unwrap_or(16);
                        regs[o..o + 4].copy_from_slice(&env.addr_type(ip).to_ne_bytes());
                        true
                    }
                    1 | 2 => match env.route_oif(ip) {
                        Some(i) => {
                            if *result == 1 {
                                let o = reg_off(*dreg, 4).unwrap_or(16);
                                regs[o..o + 4].copy_from_slice(&i.index.to_ne_bytes());
                            } else {
                                let o = reg_off(*dreg, 16).unwrap_or(16);
                                regs[o..o + 16].copy_from_slice(&i.name);
                            }
                            true
                        }
                        None => false, // (NFT_BREAK when no route, without `present`)
                    },
                    _ => false,
                }
            }
            Op::Masq { flags, proto } => {
                let ports = proto.map(|(a, b)| (reg16(&regs, a), reg16(&regs, b)));
                st.nat = Some(NatReq { kind: 2, addr: None, ports, flags: *flags });
                return Rv::Verdict(NF_ACCEPT, None);
            }
            Op::Nat { kind, addr, proto, flags, .. } => {
                let addr = addr.map(|(a, b)| (reg4(&regs, a), reg4(&regs, b)));
                let ports = proto.map(|(a, b)| (reg16(&regs, a), reg16(&regs, b)));
                st.nat = Some(NatReq { kind: *kind as u8, addr, ports, flags: *flags });
                return Rv::Verdict(NF_ACCEPT, None);
            }
            Op::Lookup { set, sreg, dreg, invert, .. } => {
                let Some(s) = table.sets.iter().find(|x| x.name == *set) else { return Rv::Next };
                let o = reg_off(*sreg, s.key_len as usize).unwrap_or(16);
                let key = regs[o..o + s.key_len as usize].to_vec();
                let found = set_lookup(s, &key).map(|e| e.data.clone());
                match (found, dreg) {
                    (Some(Some(Data::Verdict(code, chain))), Some(0)) => {
                        let target = chain.as_ref().map(|n| table.chains.iter().position(|x| x.name == *n));
                        count(rs, ti, c, r, i, pkt);
                        return Rv::Verdict(code, target);
                    }
                    (Some(Some(Data::Value(v))), Some(d)) if *d != 0 => {
                        let o = reg_off(*d, v.len()).unwrap_or(16);
                        regs[o..o + v.len()].copy_from_slice(&v);
                        true
                    }
                    (Some(_), _) => !*invert,
                    (None, _) => *invert,
                }
            }
            Op::Range { sreg, eq, from, to } => {
                let o = reg_off(*sreg, from.len()).unwrap_or(16);
                let v = &regs[o..o + from.len()];
                let inside = from.as_slice() <= v && v <= to.as_slice();
                inside == *eq
            }
            Op::Limit | Op::Log | Op::Notrack => true,
            Op::Reject => return Rv::Verdict(NF_DROP, None),
            Op::Xt(x) => match xt_eval(x, pkt, env, st) {
                XtR::Match(m) => m,
                XtR::Verdict(v) => {
                    count(rs, ti, c, r, i, pkt);
                    return Rv::Verdict(v, None);
                }
            },
        };
        if !ok {
            return Rv::Next;
        }
        if matches!(rs.tables[ti].chains[c].rules[r].exprs[i].op, Op::Counter) {
            count(rs, ti, c, r, i, pkt);
        }
    }
    Rv::Next
}

fn count(rs: &mut Ruleset, ti: usize, c: usize, r: usize, i: usize, pkt: &Pkt) {
    let e = &mut rs.tables[ti].chains[c].rules[r].exprs[i];
    if matches!(e.op, Op::Counter) {
        e.packets += 1;
        e.bytes += pkt.len() as u64;
    }
}

fn reg4(regs: &[u8; REGS], r: u32) -> [u8; 4] {
    let o = reg_off(r, 4).unwrap_or(16);
    regs[o..o + 4].try_into().unwrap()
}

fn reg16(regs: &[u8; REGS], r: u32) -> u16 {
    let o = reg_off(r, 2).unwrap_or(16);
    u16::from_be_bytes([regs[o], regs[o + 1]])
}

enum XtR {
    Match(bool),
    Verdict(i32),
}

fn in_net(ip: [u8; 4], net: [u8; 4], mask: [u8; 4]) -> bool {
    (0..4).all(|k| ip[k] & mask[k] == net[k] & mask[k])
}

fn xt_eval(x: &Xt, pkt: &Pkt, env: &dyn Env, st: &mut State) -> XtR {
    let ct = &pkt.ct;
    match x {
        Xt::Conntrack { state, proto, orig_src, orig_dst, dir, status } => {
            if let Some((mask, inv)) = state {
                let mut s = if ct.state == 0 { 1 << 10 } else { ct.state };
                if ct.status & IPS_SRC_NAT != 0 {
                    s |= XT_CT_SNAT;
                }
                if ct.status & IPS_DST_NAT != 0 {
                    s |= XT_CT_DNAT;
                }
                if (s & *mask != 0) == *inv {
                    return XtR::Match(false);
                }
            }
            if ct.state == 0 && (proto.is_some() || orig_src.is_some() || orig_dst.is_some() || *dir != 0 || status.is_some()) {
                return XtR::Match(false);
            }
            if let Some((p, inv)) = proto {
                if (ct.proto == *p) == *inv {
                    return XtR::Match(false);
                }
            }
            if let Some((a, m, inv)) = orig_src {
                if in_net(ct.orig.0, *a, *m) == *inv {
                    return XtR::Match(false);
                }
            }
            if let Some((a, m, inv)) = orig_dst {
                if in_net(ct.orig.1, *a, *m) == *inv {
                    return XtR::Match(false);
                }
            }
            if *dir != 0 && (ct.dir + 1) != *dir {
                return XtR::Match(false);
            }
            if let Some((m, inv)) = status {
                if (ct.status & *m != 0) == *inv {
                    return XtR::Match(false);
                }
            }
            XtR::Match(true)
        }
        Xt::State(mask) => {
            let s = if ct.state == 0 { 1 << 6 } else { ct.state };
            XtR::Match(s & *mask != 0)
        }
        Xt::Addrtype { src, dst, flags } => {
            const INV_SRC: u32 = 1;
            const INV_DST: u32 = 2;
            if *src != 0 && ((addrtype_bit(env.addr_type(pkt.src)) & *src != 0) == (flags & INV_SRC != 0)) {
                return XtR::Match(false);
            }
            if *dst != 0 && ((addrtype_bit(env.addr_type(pkt.dst)) & *dst != 0) == (flags & INV_DST != 0)) {
                return XtR::Match(false);
            }
            XtR::Match(true)
        }
        Xt::Always => XtR::Match(true),
        Xt::Ports { proto, sp, dp, inv, flags } => {
            if pkt.proto != *proto {
                return XtR::Match(false);
            }
            let Some((s, d)) = ports(pkt.l4) else { return XtR::Match(false) };
            if (sp.0 <= s && s <= sp.1) == (inv & 1 != 0) || (dp.0 <= d && d <= dp.1) == (inv & 2 != 0) {
                return XtR::Match(false);
            }
            if let Some((mask, cmp)) = flags {
                let f = pkt.l4.get(13).copied().unwrap_or(0);
                if (f & mask == *cmp) == (inv & 4 != 0) {
                    return XtR::Match(false);
                }
            }
            XtR::Match(true)
        }
        Xt::Multiport { which, ports: list, invert } => {
            let Some((s, d)) = ports(pkt.l4) else { return XtR::Match(false) };
            let hit = |p: u16| list.iter().any(|&(a, b)| a <= p && p <= b);
            let m = match which {
                0 => hit(s),
                1 => hit(d),
                _ => hit(s) || hit(d),
            };
            XtR::Match(m != *invert)
        }
        Xt::Mark { mark, mask, invert } => XtR::Match((st.mark & mask == *mark) != *invert),
        Xt::Icmp { ty, code, invert } => {
            if pkt.proto != 1 {
                return XtR::Match(false);
            }
            let (t, c) = (pkt.l4.first().copied().unwrap_or(255), pkt.l4.get(1).copied().unwrap_or(255));
            let m = *ty == 0xFF || (t == *ty && code.0 <= c && c <= code.1);
            XtR::Match(m != *invert)
        }
        Xt::Nat(req) => {
            st.nat = Some(*req);
            XtR::Verdict(NF_ACCEPT)
        }
        Xt::SetMark { mark, mask } => {
            st.mark = (st.mark & !mask) ^ mark;
            XtR::Verdict(NFT_CONTINUE)
        }
        Xt::Log => XtR::Match(true),
        Xt::Reject => XtR::Verdict(NF_DROP),
    }
}

// w27-m begin (review 1)
/// Runs hook `pkt.hook` of the IPv6 and inet tables for an IPv6 packet: whether it passes.
/// The packet's addresses are the stack's stand-ins (IPv6 headers are not evaluated: rules
/// on IPv6 addresses do not match, protocol, port, interface and mark rules and the chains'
/// policies do). No nat chains, no connection (the view `pkt.ct` given).
pub fn hook6(rs: &mut Ruleset, pkt: &Pkt, env: &dyn Env) -> bool {
    let mut chains: Vec<(i32, usize, usize)> = Vec::new();
    for (ti, t) in rs.tables.iter().enumerate() {
        if !(t.family == NFPROTO_IPV6 || t.family == NFPROTO_INET) || t.flags & NFT_TABLE_F_DORMANT != 0 {
            continue;
        }
        for (ci, c) in t.chains.iter().enumerate() {
            if let Some(h) = &c.hook {
                if h.num == pkt.hook && h.kind != "nat" {
                    chains.push((h.prio, ti, ci));
                }
            }
        }
    }
    chains.sort_by_key(|c| c.0);
    let mut mark = pkt.mark;
    for (_, ti, ci) in chains {
        let mut st = State { mark, nat: None, ct_mark: None };
        let v = run_base(rs, ti, ci, pkt, env, &mut st);
        mark = st.mark;
        let c = &mut rs.tables[ti].chains[ci];
        c.packets += 1;
        c.bytes += pkt.len() as u64;
        if v == NF_DROP {
            return false;
        }
    }
    true
}
// w27-m end
