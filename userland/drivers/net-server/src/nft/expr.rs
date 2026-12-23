//! # nf_tables expressions (w26-k)
//!
//! A rule is a list of expressions that work on a register file: loads (`payload`,
//! `meta`, `ct`, `fib`, `immediate`), tests (`cmp`, `range`, `lookup`), changes
//! (`bitwise`) and statements (`counter`, `nat`, `masq`, `log`, a verdict in the verdict
//! register). iptables-nft adds `match`/`target`, Linux's x_tables extensions carried
//! through nf_tables (`conntrack`, `addrtype`, `MASQUERADE`, `DNAT`, ...): the ones listed in
//! [`Xt`] are decoded from their binary info and run here; others are refused when the rule
//! is added (`EOPNOTSUPP`, as Linux refuses an expression whose module it lacks).
//!
//! Each expression keeps the bytes it came as ([`Expr::raw`]): a dump gives them back
//! unchanged (iptables compares a listed rule with the one it builds, byte for byte), with
//! the counters' values put in.

use alloc::string::String;
use alloc::vec::Vec;

use super::wire::*;

/// Bytes of the register file: the verdict register (16) and four 16-byte registers, which
/// are also the sixteen 4-byte registers `NFT_REG32_00..15`.
pub const REGS: usize = 80;

/// Register `r`'s byte offset (`NFT_REG_1..4` = 1..4, `NFT_REG32_00..15` = 8..23), with room
/// for `len` bytes.
pub fn reg_off(r: u32, len: usize) -> Result<usize, i32> {
    let off = match r {
        1..=4 => r as usize * 16,
        8..=23 => 16 + (r as usize - 8) * 4,
        _ => return Err(EINVAL),
    };
    if len == 0 || off + len > REGS {
        return Err(ERANGE);
    }
    Ok(off)
}

/// The data of an `NFTA_DATA_*` attribute.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Data {
    /// Bytes (`NFTA_DATA_VALUE`).
    Value(Vec<u8>),
    /// A verdict: its code and, for a jump or goto, the chain (by name).
    Verdict(i32, Option<String>),
}

/// Parses an `NFTA_DATA_*` nest; `chain_ids` maps a batch's chain ids to names.
pub fn parse_data(b: &[u8], chain_ids: &dyn Fn(u32) -> Option<String>) -> Result<Data, i32> {
    let a = attrs(b);
    if let Some(v) = find(&a, NFTA_DATA_VALUE) {
        if v.is_empty() || v.len() > 64 {
            return Err(EINVAL);
        }
        return Ok(Data::Value(v.to_vec()));
    }
    if let Some(v) = find(&a, NFTA_DATA_VERDICT) {
        let va = attrs(v);
        let code = find(&va, NFTA_VERDICT_CODE).and_then(be32).ok_or(EINVAL)? as i32;
        let chain = match find(&va, NFTA_VERDICT_CHAIN) {
            Some(c) => Some(string(c)),
            None => match find(&va, NFTA_VERDICT_CHAIN_ID).and_then(be32) {
                Some(id) => Some(chain_ids(id).ok_or(ENOENT)?),
                None => None,
            },
        };
        match code {
            NFT_JUMP | NFT_GOTO if chain.is_none() => return Err(EINVAL),
            NFT_JUMP | NFT_GOTO | NF_ACCEPT | NF_DROP | NFT_CONTINUE | NFT_RETURN | NFT_BREAK => {}
            _ => return Err(EOPNOTSUPP),
        }
        return Ok(Data::Verdict(code, chain));
    }
    Err(EINVAL)
}

/// Encodes a verdict as `NFTA_DATA_VERDICT`.
pub fn put_verdict(out: &mut Vec<u8>, ty: u16, code: i32, chain: &Option<String>) {
    put_nested(out, ty, |o| {
        put_nested(o, NFTA_DATA_VERDICT, |o| {
            put_be32(o, NFTA_VERDICT_CODE, code as u32);
            if let Some(c) = chain {
                put_str(o, NFTA_VERDICT_CHAIN, c);
            }
        })
    });
}

/// Comparison operators (`NFT_CMP_*`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CmpOp {
    Eq,
    Neq,
    Lt,
    Lte,
    Gt,
    Gte,
}

/// Payload bases.
pub const BASE_LL: u32 = 0;
pub const BASE_NETWORK: u32 = 1;
pub const BASE_TRANSPORT: u32 = 2;

/// meta keys (`NFT_META_*`) Hydra knows.
pub mod meta {
    pub const LEN: u32 = 0;
    pub const PROTOCOL: u32 = 1;
    pub const MARK: u32 = 3;
    pub const IIF: u32 = 4;
    pub const OIF: u32 = 5;
    pub const IIFNAME: u32 = 6;
    pub const OIFNAME: u32 = 7;
    pub const IIFTYPE: u32 = 8;
    pub const OIFTYPE: u32 = 9;
    pub const SKUID: u32 = 10;
    pub const SKGID: u32 = 11;
    pub const NFTRACE: u32 = 12;
    pub const NFPROTO: u32 = 15;
    pub const L4PROTO: u32 = 16;
    pub const PKTTYPE: u32 = 19;
    pub const CPU: u32 = 20;
    pub const IIFGROUP: u32 = 21;
    pub const OIFGROUP: u32 = 22;
}

/// ct keys (`NFT_CT_*`) Hydra knows.
pub mod ctk {
    pub const STATE: u32 = 0;
    pub const DIRECTION: u32 = 1;
    pub const STATUS: u32 = 2;
    pub const MARK: u32 = 3;
    pub const L3PROTOCOL: u32 = 7;
    pub const SRC: u32 = 8;
    pub const DST: u32 = 9;
    pub const PROTOCOL: u32 = 10;
    pub const PROTO_SRC: u32 = 11;
    pub const PROTO_DST: u32 = 12;
    pub const SRC_IP: u32 = 19;
    pub const DST_IP: u32 = 20;
}

/// Connection states as `ct state` and `-m conntrack --ctstate` see them.
pub const CT_INVALID: u32 = 1;
pub const CT_ESTABLISHED: u32 = 2;
pub const CT_RELATED: u32 = 4;
pub const CT_NEW: u32 = 8;
pub const CT_UNTRACKED: u32 = 64;
/// conntrack's own extra bits (`--ctstate SNAT,DNAT`).
pub const XT_CT_SNAT: u32 = 1 << 8;
pub const XT_CT_DNAT: u32 = 1 << 9;

/// What a `nat`, `masq` or xt NAT target asks for.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub struct NatReq {
    /// 0 source NAT, 1 destination NAT, 2 masquerade (source NAT to the leaving interface's
    /// address).
    pub kind: u8,
    /// Address range (none: keep, or for masquerade the interface's).
    pub addr: Option<([u8; 4], [u8; 4])>,
    /// Port range (host order; none: keep if free).
    pub ports: Option<(u16, u16)>,
    /// `NF_NAT_RANGE_*` flags.
    pub flags: u32,
}

/// Linux x_tables extensions iptables-nft carries in `match`/`target`, decoded.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Xt {
    /// `-m conntrack`: state mask, invert state, protocol (0: any), invert protocol,
    /// original source/destination (address, mask, invert), direction (0 any, 1 original, 2
    /// reply), status mask.
    Conntrack { state: Option<(u32, bool)>, proto: Option<(u8, bool)>, orig_src: Option<([u8; 4], [u8; 4], bool)>, orig_dst: Option<([u8; 4], [u8; 4], bool)>, dir: u8, status: Option<(u32, bool)> },
    /// `-m state --state`.
    State(u32),
    /// `-m addrtype`: source types, destination types (`XT_ADDRTYPE_*` bits), flags.
    Addrtype { src: u16, dst: u16, flags: u32 },
    /// `-m comment`, `-m limit` (always match: no rate limit is kept).
    Always,
    /// `-m tcp`/`-m udp`: protocol, source ports, destination ports, invert flags (1 source,
    /// 2 destination).
    Ports { proto: u8, sp: (u16, u16), dp: (u16, u16), inv: u8, flags: Option<(u8, u8)> },
    /// `-m multiport`: which (0 source, 1 destination, 2 either), ranges, invert.
    Multiport { which: u8, ports: Vec<(u16, u16)>, invert: bool },
    /// `-m mark --mark V/M` (invert).
    Mark { mark: u32, mask: u32, invert: bool },
    /// `-m icmp --icmp-type T/C1-C2` (invert).
    Icmp { ty: u8, code: (u8, u8), invert: bool },
    /// `-j MASQUERADE`, `-j SNAT`, `-j DNAT`.
    Nat(NatReq),
    /// `-j MARK --set-xmark V/M`.
    SetMark { mark: u32, mask: u32 },
    /// `-j LOG`, `-j NFLOG` (nothing is logged).
    Log,
    /// `-j REJECT` (dropped; no ICMP or reset is sent).
    Reject,
}

/// One expression.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Op {
    Immediate { dreg: u32, data: Data },
    Cmp { sreg: u32, op: CmpOp, data: Vec<u8> },
    Payload { dreg: u32, base: u32, offset: u32, len: u32 },
    Bitwise { sreg: u32, dreg: u32, len: u32, mask: Vec<u8>, xor: Vec<u8>, shift: Option<(bool, u32)> },
    Meta { dreg: u32, key: u32 },
    MetaSet { sreg: u32, key: u32 },
    Ct { dreg: u32, key: u32, dir: Option<u8> },
    CtSet { sreg: u32, key: u32 },
    Counter,
    /// `fib`: result (1 oif, 2 oifname, 3 address type), flags (`NFTA_FIB_F_*`).
    Fib { dreg: u32, result: u32, flags: u32 },
    Masq { flags: u32, proto: Option<(u32, u32)> },
    Nat { kind: u32, family: u32, addr: Option<(u32, u32)>, proto: Option<(u32, u32)>, flags: u32 },
    /// Set lookup (by name; resolved at each evaluation; a set of the same batch by its
    /// id), map destination, invert.
    Lookup { set: String, set_id: Option<u32>, sreg: u32, dreg: Option<u32>, invert: bool },
    Range { sreg: u32, eq: bool, from: Vec<u8>, to: Vec<u8> },
    Limit,
    Log,
    Reject,
    Notrack,
    Xt(Xt),
}

/// An expression: what it does, and the bytes it came as (`NFTA_LIST_ELEM`'s contents).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Expr {
    pub op: Op,
    pub raw: Vec<u8>,
    /// For a counter: packets and bytes so far.
    pub packets: u64,
    pub bytes: u64,
}

fn u32a(a: &[(u16, &[u8])], ty: u16) -> Result<u32, i32> {
    find(a, ty).and_then(be32).ok_or(EINVAL)
}

fn opt32(a: &[(u16, &[u8])], ty: u16) -> Option<u32> {
    find(a, ty).and_then(be32)
}

fn value(a: &[(u16, &[u8])], ty: u16) -> Result<Vec<u8>, i32> {
    match parse_data(find(a, ty).ok_or(EINVAL)?, &|_| None)? {
        Data::Value(v) => Ok(v),
        Data::Verdict(..) => Err(EINVAL),
    }
}

/// Checks that `len` bytes fit at register `r`.
fn chk(r: u32, len: usize) -> Result<u32, i32> {
    reg_off(r, len).map(|_| r)
}

/// Parses one expression (`NFTA_LIST_ELEM`'s contents) for family `family`.
pub fn parse(raw: &[u8], family: u8, chain_ids: &dyn Fn(u32) -> Option<String>) -> Result<Expr, i32> {
    let top = attrs(raw);
    let name = string(find(&top, NFTA_EXPR_NAME).ok_or(EINVAL)?);
    let d = find(&top, NFTA_EXPR_DATA).map(attrs).unwrap_or_default();
    let op = match name.as_str() {
        "immediate" => {
            let dreg = u32a(&d, 1)?;
            let data = parse_data(find(&d, 2).ok_or(EINVAL)?, chain_ids)?;
            match (&data, dreg) {
                (Data::Verdict(..), 0) => {}
                (Data::Value(v), r) if r != 0 => {
                    chk(r, v.len())?;
                }
                _ => return Err(EINVAL),
            }
            Op::Immediate { dreg, data }
        }
        "cmp" => {
            let data = value(&d, 3)?;
            let op = match u32a(&d, 2)? {
                0 => CmpOp::Eq,
                1 => CmpOp::Neq,
                2 => CmpOp::Lt,
                3 => CmpOp::Lte,
                4 => CmpOp::Gt,
                5 => CmpOp::Gte,
                _ => return Err(EOPNOTSUPP),
            };
            Op::Cmp { sreg: chk(u32a(&d, 1)?, data.len())?, op, data }
        }
        "payload" => {
            if find(&d, 5).is_some() {
                return Err(EOPNOTSUPP); // (payload writes: `ip ttl set`, mangling)
            }
            let len = u32a(&d, 4)?;
            let base = u32a(&d, 2)?;
            if base > BASE_TRANSPORT {
                return Err(EOPNOTSUPP);
            }
            Op::Payload { dreg: chk(u32a(&d, 1)?, len as usize)?, base, offset: u32a(&d, 3)?, len }
        }
        "bitwise" => {
            let len = u32a(&d, 3)?;
            let sreg = chk(u32a(&d, 1)?, len as usize)?;
            let dreg = chk(u32a(&d, 2)?, len as usize)?;
            match opt32(&d, 6).unwrap_or(0) {
                0 => {
                    let mask = value(&d, 4)?;
                    let xor = value(&d, 5)?;
                    if mask.len() != len as usize || xor.len() != len as usize {
                        return Err(EINVAL);
                    }
                    Op::Bitwise { sreg, dreg, len, mask, xor, shift: None }
                }
                op @ (1 | 2) => {
                    let n = value(&d, 7)?;
                    let n = u32::from_ne_bytes(n.get(..4).ok_or(EINVAL)?.try_into().unwrap());
                    if n >= 32 || len % 4 != 0 {
                        return Err(EINVAL);
                    }
                    Op::Bitwise { sreg, dreg, len, mask: Vec::new(), xor: Vec::new(), shift: Some((op == 1, n)) }
                }
                _ => return Err(EOPNOTSUPP),
            }
        }
        "meta" => {
            let key = u32a(&d, 2)?;
            match (opt32(&d, 1), opt32(&d, 3)) {
                (Some(dreg), None) => {
                    let len = match key {
                        meta::IIFNAME | meta::OIFNAME => 16,
                        meta::PROTOCOL | meta::IIFTYPE | meta::OIFTYPE => 2,
                        meta::NFPROTO | meta::L4PROTO | meta::PKTTYPE | meta::NFTRACE => 1,
                        meta::LEN | meta::MARK | meta::IIF | meta::OIF | meta::SKUID | meta::SKGID | meta::CPU | meta::IIFGROUP | meta::OIFGROUP => 4,
                        _ => return Err(EOPNOTSUPP),
                    };
                    Op::Meta { dreg: chk(dreg, len)?, key }
                }
                (None, Some(sreg)) if key == meta::MARK || key == meta::NFTRACE => Op::MetaSet { sreg: chk(sreg, 4)?, key },
                _ => return Err(EOPNOTSUPP),
            }
        }
        "ct" => {
            let key = u32a(&d, 2)?;
            match (opt32(&d, 1), opt32(&d, 4)) {
                (Some(dreg), None) => {
                    let len = match key {
                        ctk::STATE | ctk::STATUS | ctk::MARK => 4,
                        ctk::DIRECTION | ctk::L3PROTOCOL | ctk::PROTOCOL => 1,
                        ctk::PROTO_SRC | ctk::PROTO_DST => 2,
                        ctk::SRC | ctk::DST | ctk::SRC_IP | ctk::DST_IP => 4,
                        _ => return Err(EOPNOTSUPP),
                    };
                    let dir = find(&d, 3).and_then(|b| b.first().copied());
                    Op::Ct { dreg: chk(dreg, len)?, key, dir }
                }
                (None, Some(sreg)) if key == ctk::MARK => Op::CtSet { sreg: chk(sreg, 4)?, key },
                _ => return Err(EOPNOTSUPP),
            }
        }
        "counter" => Op::Counter,
        "fib" => {
            let result = u32a(&d, 2)?;
            let flags = u32a(&d, 3)?;
            if !(1..=3).contains(&result) {
                return Err(EOPNOTSUPP);
            }
            Op::Fib { dreg: chk(u32a(&d, 1)?, if result == 2 { 16 } else { 4 })?, result, flags }
        }
        "masq" => {
            let proto = match (opt32(&d, 2), opt32(&d, 3)) {
                (Some(a), b) => Some((a, b.unwrap_or(a))),
                _ => None,
            };
            Op::Masq { flags: opt32(&d, 1).unwrap_or(0), proto }
        }
        "nat" => {
            let kind = u32a(&d, 1)?;
            let fam = u32a(&d, 2)?;
            if kind > 1 || fam != NFPROTO_IPV4 as u32 {
                return Err(EOPNOTSUPP);
            }
            let addr = opt32(&d, 3).map(|a| (a, opt32(&d, 4).unwrap_or(a)));
            let proto = opt32(&d, 5).map(|a| (a, opt32(&d, 6).unwrap_or(a)));
            Op::Nat { kind, family: fam, addr, proto, flags: opt32(&d, 7).unwrap_or(0) }
        }
        "lookup" => {
            let set = string(find(&d, 1).ok_or(EINVAL)?);
            Op::Lookup { set, set_id: opt32(&d, 4), sreg: u32a(&d, 2)?, dreg: opt32(&d, 3), invert: opt32(&d, 5).unwrap_or(0) & 1 != 0 }
        }
        "range" => {
            let from = value(&d, 3)?;
            let to = value(&d, 4)?;
            if from.len() != to.len() {
                return Err(EINVAL);
            }
            let eq = match u32a(&d, 2)? {
                0 => true,
                1 => false,
                _ => return Err(EOPNOTSUPP),
            };
            Op::Range { sreg: chk(u32a(&d, 1)?, from.len())?, eq, from, to }
        }
        "limit" => Op::Limit,
        "log" => Op::Log,
        "reject" => Op::Reject,
        "notrack" => Op::Notrack,
        "match" | "target" => {
            let n = string(find(&d, 1).ok_or(EINVAL)?);
            let rev = u32a(&d, 2)?;
            let info = find(&d, 3).unwrap_or(&[]);
            Op::Xt(xt(&n, rev, info, name == "target", family)?)
        }
        _ => return Err(EOPNOTSUPP),
    };
    Ok(Expr { op, raw: { let mut r = raw.to_vec(); strip_nested(&mut r); r }, packets: 0, bytes: 0 })
}

fn u16ne(b: &[u8], at: usize) -> Result<u16, i32> {
    Ok(u16::from_ne_bytes(b.get(at..at + 2).ok_or(EINVAL)?.try_into().unwrap()))
}

fn u16be(b: &[u8], at: usize) -> Result<u16, i32> {
    Ok(u16::from_be_bytes(b.get(at..at + 2).ok_or(EINVAL)?.try_into().unwrap()))
}

fn u32ne(b: &[u8], at: usize) -> Result<u32, i32> {
    Ok(u32::from_ne_bytes(b.get(at..at + 4).ok_or(EINVAL)?.try_into().unwrap()))
}

fn ip4(b: &[u8], at: usize) -> Result<[u8; 4], i32> {
    Ok(b.get(at..at + 4).ok_or(EINVAL)?.try_into().unwrap())
}

/// The revisions of the x_tables extensions Hydra runs (what `NFT_COMPAT` answers): `None`
/// for one it does not have.
pub fn xt_revision(name: &str, target: bool) -> Option<u32> {
    match (name, target) {
        ("conntrack", false) => Some(3),
        ("state", false) => Some(0),
        ("addrtype", false) => Some(1),
        ("comment", false) | ("limit", false) => Some(0),
        ("tcp", false) | ("udp", false) | ("icmp", false) => Some(0),
        ("multiport", false) => Some(1),
        ("mark", false) => Some(1),
        ("MASQUERADE", true) => Some(0),
        ("SNAT", true) | ("DNAT", true) => Some(2),
        ("MARK", true) => Some(2),
        ("LOG", true) | ("NFLOG", true) | ("REJECT", true) => Some(0),
        _ => None,
    }
}

/// Decodes x_tables extension `name` revision `rev` from its binary info (the layouts of
/// Linux's `xt_*` structures on x86-64).
fn xt(name: &str, rev: u32, b: &[u8], target: bool, family: u8) -> Result<Xt, i32> {
    if family != NFPROTO_IPV4 && family != NFPROTO_INET {
        // (ip6tables: kept and listed, but nothing of IPv6 is filtered: see the doc)
        if !matches!(name, "conntrack" | "state" | "comment" | "limit" | "addrtype" | "tcp" | "udp" | "multiport" | "mark" | "MASQUERADE" | "SNAT" | "DNAT" | "MARK" | "LOG" | "NFLOG" | "REJECT") {
            return Err(EOPNOTSUPP);
        }
        return Ok(Xt::Always);
    }
    match xt_revision(name, target) {
        Some(max) if rev <= max => {}
        _ => return Err(EOPNOTSUPP),
    }
    Ok(match (name, target) {
        ("conntrack", false) => {
            if rev != 3 {
                return Err(EOPNOTSUPP);
            }
            let flags = u16ne(b, 146)?;
            let inv = u16ne(b, 148)?;
            const STATE: u16 = 1;
            const PROTO: u16 = 2;
            const ORIGSRC: u16 = 4;
            const ORIGDST: u16 = 8;
            const STATUS: u16 = 0x40;
            const DIRECTION: u16 = 0x1000;
            const STATE_ALIAS: u16 = 0x2000;
            if flags & !(STATE | PROTO | ORIGSRC | ORIGDST | STATUS | DIRECTION | STATE_ALIAS) != 0 {
                return Err(EOPNOTSUPP);
            }
            let addr = |i: usize, bit: u16| -> Result<Option<([u8; 4], [u8; 4], bool)>, i32> {
                Ok(if flags & bit != 0 { Some((ip4(b, i * 32)?, ip4(b, i * 32 + 16)?, inv & bit != 0)) } else { None })
            };
            Xt::Conntrack {
                state: if flags & STATE != 0 { Some((u16ne(b, 150)? as u32, inv & STATE != 0)) } else { None },
                proto: if flags & PROTO != 0 { Some((u16ne(b, 136)? as u8, inv & PROTO != 0)) } else { None },
                orig_src: addr(0, ORIGSRC)?,
                orig_dst: addr(1, ORIGDST)?,
                dir: if flags & DIRECTION != 0 { if inv & DIRECTION != 0 { 2 } else { 1 } } else { 0 },
                status: if flags & STATUS != 0 { Some((u16ne(b, 152)? as u32, inv & STATUS != 0)) } else { None },
            }
        }
        ("state", false) => Xt::State(u32ne(b, 0)?),
        ("addrtype", false) => {
            if rev != 1 {
                return Err(EOPNOTSUPP);
            }
            Xt::Addrtype { src: u16ne(b, 0)?, dst: u16ne(b, 2)?, flags: u32ne(b, 4)? }
        }
        ("comment", false) | ("limit", false) => Xt::Always,
        ("tcp", false) | ("udp", false) => Xt::Ports {
            proto: if name == "tcp" { 6 } else { 17 },
            sp: (u16ne(b, 0)?, u16ne(b, 2)?),
            dp: (u16ne(b, 4)?, u16ne(b, 6)?),
            inv: if name == "tcp" { *b.get(11).ok_or(EINVAL)? } else { *b.get(8).ok_or(EINVAL)? },
            flags: if name == "tcp" && b.get(9).is_some_and(|&m| m != 0) { Some((b[9], *b.get(10).ok_or(EINVAL)?)) } else { None },
        },
        ("icmp", false) => Xt::Icmp { ty: *b.first().ok_or(EINVAL)?, code: (*b.get(1).ok_or(EINVAL)?, *b.get(2).ok_or(EINVAL)?), invert: b.get(3).is_some_and(|&x| x & 1 != 0) },
        ("multiport", false) => {
            if rev != 1 {
                return Err(EOPNOTSUPP);
            }
            let which = *b.first().ok_or(EINVAL)?;
            let count = (*b.get(1).ok_or(EINVAL)? as usize).min(15);
            let mut ports = Vec::new();
            let mut i = 0;
            while i < count {
                let p = u16ne(b, 2 + 2 * i)?;
                let range = b.get(32 + i).is_some_and(|&f| f != 0) && i + 1 < count;
                if range {
                    ports.push((p, u16ne(b, 2 + 2 * (i + 1))?));
                    i += 2;
                } else {
                    ports.push((p, p));
                    i += 1;
                }
            }
            Xt::Multiport { which, ports, invert: b.get(47).is_some_and(|&x| x != 0) }
        }
        ("mark", false) => Xt::Mark { mark: u32ne(b, 0)?, mask: u32ne(b, 4)?, invert: b.get(8).is_some_and(|&x| x != 0) },
        ("MASQUERADE", true) | ("SNAT", true) | ("DNAT", true) => {
            let kind = match name {
                "SNAT" => 0,
                "DNAT" => 1,
                _ => 2,
            };
            let (flags, addr, ports) = if rev == 0 {
                // nf_nat_ipv4_multi_range_compat: rangesize, then {flags, min_ip, max_ip, min, max}
                let flags = u32ne(b, 4)?;
                (flags, (ip4(b, 8)?, ip4(b, 12)?), (u16be(b, 16)?, u16be(b, 18)?))
            } else {
                // nf_nat_range / nf_nat_range2: flags, min_addr, max_addr, min_proto, max_proto
                let flags = u32ne(b, 0)?;
                (flags, (ip4(b, 4)?, ip4(b, 20)?), (u16be(b, 36)?, u16be(b, 38)?))
            };
            const MAP_IPS: u32 = 1;
            const PROTO_SPECIFIED: u32 = 2;
            Xt::Nat(NatReq { kind, addr: (flags & MAP_IPS != 0).then_some(addr), ports: (flags & PROTO_SPECIFIED != 0).then_some(ports), flags })
        }
        ("MARK", true) => Xt::SetMark { mark: u32ne(b, 0)?, mask: u32ne(b, 4)? },
        ("LOG", true) | ("NFLOG", true) => Xt::Log,
        ("REJECT", true) => Xt::Reject,
        _ => return Err(EOPNOTSUPP),
    })
}

/// Encodes an expression back (its own bytes; a counter's with its values now).
pub fn encode(out: &mut Vec<u8>, e: &Expr) {
    if matches!(e.op, Op::Counter) {
        put_nested(out, NFTA_LIST_ELEM, |o| {
            put_str(o, NFTA_EXPR_NAME, "counter");
            put_nested(o, NFTA_EXPR_DATA, |o| {
                put_be64(o, NFTA_COUNTER_BYTES, e.bytes);
                put_be64(o, NFTA_COUNTER_PACKETS, e.packets);
            });
        });
        return;
    }
    let len = 4 + e.raw.len();
    out.extend_from_slice(&(len as u16).to_le_bytes());
    out.extend_from_slice(&NFTA_LIST_ELEM.to_le_bytes());
    out.extend_from_slice(&e.raw);
    while out.len() % 4 != 0 {
        out.push(0);
    }
}

/// Chain names a rule's expressions jump or go to.
pub fn targets(exprs: &[Expr]) -> impl Iterator<Item = &str> {
    exprs.iter().filter_map(|e| match &e.op {
        Op::Immediate { data: Data::Verdict(NFT_JUMP | NFT_GOTO, Some(c)), .. } => Some(c.as_str()),
        _ => None,
    })
}

/// Set names a rule's expressions look up.
pub fn sets_used(exprs: &[Expr]) -> impl Iterator<Item = &str> {
    exprs.iter().filter_map(|e| match &e.op {
        Op::Lookup { set, .. } => Some(set.as_str()),
        _ => None,
    })
}
