// w28-v begin (the whole file)
//! # `ip rule`: policy routing rules in rtnetlink's encoding (wave 28, group 28-V)
//!
//! Pure (host-tested in `tests/host-w28-v`): `RTM_NEWRULE`/`RTM_DELRULE` bodies (a
//! `fib_rule_hdr` and `FRA_*` attributes) into net-server's 40-byte rule records
//! (`net-server/src/policy.rs`), and records back into `RTM_NEWRULE` bodies for
//! `ip rule show`. IPv4 only: IPv6 rules are accepted and dropped by [`crate::rtnl`]
//! (Hydra routes no IPv6, so wg-quick's `ip -6 rule` steps cannot leak anything).

use alloc::vec::Vec;

use crate::rtroute::{attr, attrs_strict, AF_INET, EAFNOSUPPORT, EINVAL, EOPNOTSUPP};

/// `FRA_*`.
pub const FRA_DST: u16 = 1;
pub const FRA_SRC: u16 = 2;
pub const FRA_IIFNAME: u16 = 3;
pub const FRA_GOTO: u16 = 4;
pub const FRA_PRIORITY: u16 = 6;
pub const FRA_FWMARK: u16 = 10;
pub const FRA_SUPPRESS_IFGROUP: u16 = 13;
pub const FRA_SUPPRESS_PREFIXLEN: u16 = 14;
pub const FRA_TABLE: u16 = 15;
pub const FRA_FWMASK: u16 = 16;
pub const FRA_OIFNAME: u16 = 17;
pub const FRA_UID_RANGE: u16 = 20;
pub const FRA_PROTOCOL: u16 = 21;
pub const FRA_IP_PROTO: u16 = 22;
pub const FRA_SPORT_RANGE: u16 = 23;
pub const FRA_DPORT_RANGE: u16 = 24;

/// `FIB_RULE_INVERT`.
pub const FIB_RULE_INVERT: u32 = 0x2;

/// The record's flags (net-server's `policy::F_*`).
pub const F_INVERT: u8 = 1;
pub const F_MARK: u8 = 2;
pub const F_PRIO: u8 = 4;
pub const F_SUPPRESS: u8 = 8;

/// The record's size (`NETS_RULE_RECORD`).
pub const RECORD: usize = 40;

/// One rule as both sides see it.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Rule {
    pub prio: u32,
    pub table: u32,
    pub mark: u32,
    pub mask: u32,
    pub suppress: i32,
    pub src: [u8; 4],
    pub src_len: u8,
    pub dst: [u8; 4],
    pub dst_len: u8,
    pub action: u8,
    pub flags: u8,
    pub proto: u8,
}

impl Rule {
    pub fn bytes(&self) -> [u8; RECORD] {
        let mut b = [0u8; RECORD];
        b[0..4].copy_from_slice(&self.prio.to_le_bytes());
        b[4..8].copy_from_slice(&self.table.to_le_bytes());
        b[8..12].copy_from_slice(&self.mark.to_le_bytes());
        b[12..16].copy_from_slice(&self.mask.to_le_bytes());
        b[16..20].copy_from_slice(&self.suppress.to_le_bytes());
        b[20..24].copy_from_slice(&self.src);
        b[24..28].copy_from_slice(&self.dst);
        b[28] = self.src_len;
        b[29] = self.dst_len;
        b[30] = self.action;
        b[31] = self.flags;
        b[32] = self.proto;
        b
    }

    pub fn parse(b: &[u8]) -> Option<Rule> {
        if b.len() < RECORD {
            return None;
        }
        let u = |i: usize| u32::from_le_bytes(b[i..i + 4].try_into().unwrap());
        let ip = |i: usize| [b[i], b[i + 1], b[i + 2], b[i + 3]];
        Some(Rule { prio: u(0), table: u(4), mark: u(8), mask: u(12), suppress: u(16) as i32, src: ip(20), dst: ip(24), src_len: b[28], dst_len: b[29], action: b[30], flags: b[31], proto: b[32] })
    }
}

fn find<'a>(a: &[(u16, &'a [u8])], ty: u16) -> Option<&'a [u8]> {
    a.iter().find(|x| x.0 == ty).map(|x| x.1)
}

fn u32_of(a: &[(u16, &[u8])], ty: u16) -> Result<Option<u32>, i32> {
    match find(a, ty) {
        None => Ok(None),
        Some(b) if b.len() >= 4 => Ok(Some(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))),
        Some(_) => Err(EINVAL),
    }
}

fn ip_of(a: &[(u16, &[u8])], ty: u16) -> Result<Option<[u8; 4]>, i32> {
    match find(a, ty) {
        None => Ok(None),
        Some(b) if b.len() == 4 => Ok(Some([b[0], b[1], b[2], b[3]])),
        Some(_) => Err(EINVAL),
    }
}

/// The rule of an `RTM_NEWRULE`/`RTM_DELRULE` body: `Ok(None)` for an IPv6 rule (accepted
/// and dropped), Linux's errno for what it is not (`EOPNOTSUPP` for selectors Hydra does
/// not match on: interfaces, uid ranges, ports, `goto`).
pub fn parse_rule(body: &[u8]) -> Result<Option<Rule>, i32> {
    if body.len() < 12 {
        return Err(EINVAL);
    }
    match body[0] {
        AF_INET => {}
        10 => return Ok(None),
        _ => return Err(EAFNOSUPPORT),
    }
    let (dst_len, src_len, tos, table8, action) = (body[1], body[2], body[3], body[4], body[7]);
    if dst_len > 32 || src_len > 32 {
        return Err(EINVAL);
    }
    let hflags = u32::from_le_bytes([body[8], body[9], body[10], body[11]]);
    let a = attrs_strict(&body[12..])?;
    if tos != 0 {
        return Err(EOPNOTSUPP);
    }
    for t in [FRA_IIFNAME, FRA_OIFNAME, FRA_GOTO, FRA_UID_RANGE, FRA_SPORT_RANGE, FRA_DPORT_RANGE, FRA_IP_PROTO, FRA_SUPPRESS_IFGROUP] {
        if let Some(v) = find(&a, t) {
            // (iproute2 sends an empty interface name for "all"; the full uid range too)
            let harmless = match t {
                FRA_IIFNAME | FRA_OIFNAME => v.first().is_none_or(|&c| c == 0),
                FRA_UID_RANGE => v.len() >= 8 && v[..4] == [0; 4] && v[4..8] == [0xff; 4],
                FRA_SUPPRESS_IFGROUP => v.len() >= 4 && v[..4] == [0xff; 4],
                _ => false,
            };
            if !harmless {
                return Err(EOPNOTSUPP);
            }
        }
    }
    let mut r = Rule { suppress: -1, src_len, dst_len, action, ..Rule::default() };
    r.table = u32_of(&a, FRA_TABLE)?.unwrap_or(table8 as u32);
    if let Some(p) = u32_of(&a, FRA_PRIORITY)? {
        r.prio = p;
        r.flags |= F_PRIO;
    }
    if let Some(m) = u32_of(&a, FRA_FWMARK)? {
        r.mark = m;
        r.flags |= F_MARK;
        r.mask = u32_of(&a, FRA_FWMASK)?.unwrap_or(0);
    } else if let Some(m) = u32_of(&a, FRA_FWMASK)? {
        r.mask = m;
    }
    if let Some(s) = u32_of(&a, FRA_SUPPRESS_PREFIXLEN)? {
        if s != u32::MAX {
            if s > 32 {
                return Err(EINVAL);
            }
            r.suppress = s as i32;
            r.flags |= F_SUPPRESS;
        }
    }
    if hflags & FIB_RULE_INVERT != 0 {
        r.flags |= F_INVERT;
    }
    if src_len > 0 {
        r.src = ip_of(&a, FRA_SRC)?.ok_or(EINVAL)?;
    }
    if dst_len > 0 {
        r.dst = ip_of(&a, FRA_DST)?.ok_or(EINVAL)?;
    }
    r.proto = find(&a, FRA_PROTOCOL).and_then(|b| b.first().copied()).unwrap_or(0);
    Ok(Some(r))
}

/// The `RTM_NEWRULE` body of rule `r` (`ip rule show`).
pub fn rule_body(r: &Rule) -> Vec<u8> {
    let t8 = if r.table > 255 { 252 } else { r.table as u8 };
    let mut b = alloc::vec![AF_INET, r.dst_len, r.src_len, 0, t8, 0, 0, r.action];
    let hflags = if r.flags & F_INVERT != 0 { FIB_RULE_INVERT } else { 0 };
    b.extend_from_slice(&hflags.to_le_bytes());
    attr(&mut b, FRA_TABLE, &r.table.to_le_bytes());
    if r.prio != 0 {
        attr(&mut b, FRA_PRIORITY, &r.prio.to_le_bytes());
    }
    if r.flags & F_MARK != 0 {
        attr(&mut b, FRA_FWMARK, &r.mark.to_le_bytes());
        if r.mask != 0 {
            attr(&mut b, FRA_FWMASK, &r.mask.to_le_bytes());
        }
    }
    if r.flags & F_SUPPRESS != 0 {
        attr(&mut b, FRA_SUPPRESS_PREFIXLEN, &(r.suppress as u32).to_le_bytes());
    }
    if r.src_len > 0 {
        attr(&mut b, FRA_SRC, &r.src);
    }
    if r.dst_len > 0 {
        attr(&mut b, FRA_DST, &r.dst);
    }
    attr(&mut b, FRA_PROTOCOL, &[r.proto]);
    b
}
// w28-v end
