//! # nf_tables netlink encoding (w26-k)
//!
//! The pieces of `NETLINK_NETFILTER` messages that `nft` and `iptables-nft` send: the
//! netlink header, the `nfgenmsg` after it, attributes (TLVs; nested ones hold more), and
//! nf_tables' numbers. Values inside nf_tables attributes are big-endian (network order),
//! as Linux's `nla_put_be32`/`be64` write them; register data is in the byte order of the
//! field it holds. Pure data, tested on the host (`tests/host-w26-k`).

use alloc::string::String;
use alloc::vec::Vec;

// errno values (negative in replies)
pub const EPERM: i32 = -1;
pub const ENOENT: i32 = -2;
pub const E2BIG: i32 = -7;
pub const EBADF: i32 = -9;
pub const ENOMEM: i32 = -12;
pub const EBUSY: i32 = -16;
pub const EEXIST: i32 = -17;
pub const ENODEV: i32 = -19;
pub const EINVAL: i32 = -22;
pub const ENOSPC: i32 = -28;
pub const ERANGE: i32 = -34;
pub const ELOOP: i32 = -40;
pub const ENAMETOOLONG: i32 = -36;
pub const ENOTEMPTY: i32 = -39;
pub const EOPNOTSUPP: i32 = -95;
pub const ERESTART: i32 = -85;

// netlink
pub const NLMSG_ERROR: u16 = 2;
pub const NLMSG_DONE: u16 = 3;
pub const NLM_F_REQUEST: u16 = 1;
pub const NLM_F_MULTI: u16 = 2;
pub const NLM_F_ACK: u16 = 4;
pub const NLM_F_ECHO: u16 = 8;
pub const NLM_F_DUMP: u16 = 0x300;
pub const NLM_F_REPLACE: u16 = 0x100;
pub const NLM_F_EXCL: u16 = 0x200;
pub const NLM_F_CREATE: u16 = 0x400;
pub const NLM_F_APPEND: u16 = 0x800;
/// In an acknowledgement: the request's payload is left out.
pub const NLM_F_CAPPED: u16 = 0x100;
pub const NLA_F_NESTED: u16 = 0x8000;

// nfnetlink
pub const NFNL_SUBSYS_NONE: u8 = 0;
pub const NFNL_SUBSYS_CTNETLINK: u8 = 1;
pub const NFNL_SUBSYS_IPSET: u8 = 6;
pub const NFNL_SUBSYS_NFTABLES: u8 = 10;
pub const NFNL_SUBSYS_NFT_COMPAT: u8 = 11;
pub const NFNL_MSG_BATCH_BEGIN: u16 = 0x10;
pub const NFNL_MSG_BATCH_END: u16 = 0x11;
pub const NFNL_BATCH_GENID: u16 = 1;
/// The multicast group of nf_tables change notices.
pub const NFNLGRP_NFTABLES: u32 = 7;

// nf_tables message types
pub const NFT_MSG_NEWTABLE: u8 = 0;
pub const NFT_MSG_GETTABLE: u8 = 1;
pub const NFT_MSG_DELTABLE: u8 = 2;
pub const NFT_MSG_NEWCHAIN: u8 = 3;
pub const NFT_MSG_GETCHAIN: u8 = 4;
pub const NFT_MSG_DELCHAIN: u8 = 5;
pub const NFT_MSG_NEWRULE: u8 = 6;
pub const NFT_MSG_GETRULE: u8 = 7;
pub const NFT_MSG_DELRULE: u8 = 8;
pub const NFT_MSG_NEWSET: u8 = 9;
pub const NFT_MSG_GETSET: u8 = 10;
pub const NFT_MSG_DELSET: u8 = 11;
pub const NFT_MSG_NEWSETELEM: u8 = 12;
pub const NFT_MSG_GETSETELEM: u8 = 13;
pub const NFT_MSG_DELSETELEM: u8 = 14;
pub const NFT_MSG_NEWGEN: u8 = 15;
pub const NFT_MSG_GETGEN: u8 = 16;
pub const NFT_MSG_GETOBJ: u8 = 19;
pub const NFT_MSG_GETFLOWTABLE: u8 = 23;
pub const NFT_MSG_GETRULE_RESET: u8 = 25;
pub const NFT_MSG_DESTROYTABLE: u8 = 26;
pub const NFT_MSG_DESTROYCHAIN: u8 = 27;
pub const NFT_MSG_DESTROYRULE: u8 = 28;
pub const NFT_MSG_DESTROYSET: u8 = 29;
pub const NFT_MSG_DESTROYSETELEM: u8 = 30;

// table
pub const NFTA_TABLE_NAME: u16 = 1;
pub const NFTA_TABLE_FLAGS: u16 = 2;
pub const NFTA_TABLE_USE: u16 = 3;
pub const NFTA_TABLE_HANDLE: u16 = 4;
pub const NFTA_TABLE_USERDATA: u16 = 6;
pub const NFTA_TABLE_OWNER: u16 = 7;
pub const NFT_TABLE_F_DORMANT: u32 = 1;
pub const NFT_TABLE_F_OWNER: u32 = 2;
// chain
pub const NFTA_CHAIN_TABLE: u16 = 1;
pub const NFTA_CHAIN_HANDLE: u16 = 2;
pub const NFTA_CHAIN_NAME: u16 = 3;
pub const NFTA_CHAIN_HOOK: u16 = 4;
pub const NFTA_CHAIN_POLICY: u16 = 5;
pub const NFTA_CHAIN_USE: u16 = 6;
pub const NFTA_CHAIN_TYPE: u16 = 7;
pub const NFTA_CHAIN_COUNTERS: u16 = 8;
pub const NFTA_CHAIN_FLAGS: u16 = 10;
pub const NFTA_CHAIN_ID: u16 = 11;
pub const NFTA_CHAIN_USERDATA: u16 = 12;
pub const NFTA_HOOK_HOOKNUM: u16 = 1;
pub const NFTA_HOOK_PRIORITY: u16 = 2;
pub const NFTA_HOOK_DEV: u16 = 3;
pub const NFTA_COUNTER_BYTES: u16 = 1;
pub const NFTA_COUNTER_PACKETS: u16 = 2;
pub const NFT_CHAIN_BASE: u32 = 1;
// rule
pub const NFTA_RULE_TABLE: u16 = 1;
pub const NFTA_RULE_CHAIN: u16 = 2;
pub const NFTA_RULE_HANDLE: u16 = 3;
pub const NFTA_RULE_EXPRESSIONS: u16 = 4;
pub const NFTA_RULE_POSITION: u16 = 6;
pub const NFTA_RULE_USERDATA: u16 = 7;
pub const NFTA_RULE_ID: u16 = 9;
pub const NFTA_RULE_POSITION_ID: u16 = 10;
pub const NFTA_RULE_CHAIN_ID: u16 = 11;
pub const NFTA_LIST_ELEM: u16 = 1;
pub const NFTA_EXPR_NAME: u16 = 1;
pub const NFTA_EXPR_DATA: u16 = 2;
// set
pub const NFTA_SET_TABLE: u16 = 1;
pub const NFTA_SET_NAME: u16 = 2;
pub const NFTA_SET_FLAGS: u16 = 3;
pub const NFTA_SET_KEY_TYPE: u16 = 4;
pub const NFTA_SET_KEY_LEN: u16 = 5;
pub const NFTA_SET_DATA_TYPE: u16 = 6;
pub const NFTA_SET_DATA_LEN: u16 = 7;
pub const NFTA_SET_POLICY: u16 = 8;
pub const NFTA_SET_DESC: u16 = 9;
pub const NFTA_SET_ID: u16 = 10;
pub const NFTA_SET_TIMEOUT: u16 = 11;
pub const NFTA_SET_GC_INTERVAL: u16 = 12;
pub const NFTA_SET_USERDATA: u16 = 13;
pub const NFTA_SET_OBJ_TYPE: u16 = 15;
pub const NFTA_SET_HANDLE: u16 = 16;
pub const NFT_SET_ANONYMOUS: u32 = 1;
pub const NFT_SET_CONSTANT: u32 = 2;
pub const NFT_SET_INTERVAL: u32 = 4;
pub const NFT_SET_MAP: u32 = 8;
pub const NFT_SET_TIMEOUT: u32 = 0x10;
pub const NFT_SET_EVAL: u32 = 0x20;
pub const NFT_SET_OBJECT: u32 = 0x40;
pub const NFT_SET_CONCAT: u32 = 0x80;
pub const NFTA_SET_ELEM_LIST_TABLE: u16 = 1;
pub const NFTA_SET_ELEM_LIST_SET: u16 = 2;
pub const NFTA_SET_ELEM_LIST_ELEMENTS: u16 = 3;
pub const NFTA_SET_ELEM_LIST_SET_ID: u16 = 4;
pub const NFTA_SET_ELEM_KEY: u16 = 1;
pub const NFTA_SET_ELEM_DATA: u16 = 2;
pub const NFTA_SET_ELEM_FLAGS: u16 = 3;
pub const NFTA_SET_ELEM_USERDATA: u16 = 6;
pub const NFTA_SET_ELEM_KEY_END: u16 = 10;
pub const NFT_SET_ELEM_INTERVAL_END: u32 = 1;
// generation
pub const NFTA_GEN_ID: u16 = 1;
pub const NFTA_GEN_PROC_PID: u16 = 2;
pub const NFTA_GEN_PROC_NAME: u16 = 3;
// data
pub const NFTA_DATA_VALUE: u16 = 1;
pub const NFTA_DATA_VERDICT: u16 = 2;
pub const NFTA_VERDICT_CODE: u16 = 1;
pub const NFTA_VERDICT_CHAIN: u16 = 2;
pub const NFTA_VERDICT_CHAIN_ID: u16 = 3;
// compat (iptables-nft asks which revisions of an xt match or target exist)
pub const NFTA_COMPAT_NAME: u16 = 1;
pub const NFTA_COMPAT_REV: u16 = 2;
pub const NFTA_COMPAT_TYPE: u16 = 3;

// families
pub const NFPROTO_UNSPEC: u8 = 0;
pub const NFPROTO_INET: u8 = 1;
pub const NFPROTO_IPV4: u8 = 2;
pub const NFPROTO_ARP: u8 = 3;
pub const NFPROTO_NETDEV: u8 = 5;
pub const NFPROTO_BRIDGE: u8 = 7;
pub const NFPROTO_IPV6: u8 = 10;

// hooks (NF_INET_*)
pub const HOOK_PREROUTING: u32 = 0;
pub const HOOK_INPUT: u32 = 1;
pub const HOOK_FORWARD: u32 = 2;
pub const HOOK_OUTPUT: u32 = 3;
pub const HOOK_POSTROUTING: u32 = 4;

// verdicts
pub const NF_DROP: i32 = 0;
pub const NF_ACCEPT: i32 = 1;
pub const NF_STOLEN: i32 = 2;
pub const NF_QUEUE: i32 = 3;
pub const NFT_CONTINUE: i32 = -1;
pub const NFT_BREAK: i32 = -2;
pub const NFT_JUMP: i32 = -3;
pub const NFT_GOTO: i32 = -4;
pub const NFT_RETURN: i32 = -5;

/// Most bytes of one name (table, chain, set; `NFT_NAME_MAXLEN` with the NUL).
pub const NAME_MAX: usize = 255;

/// The attributes in `d`: `(type, payload)`, the type without its flag bits.
pub fn attrs(mut d: &[u8]) -> Vec<(u16, &[u8])> {
    let mut v = Vec::new();
    while d.len() >= 4 {
        let len = u16::from_le_bytes([d[0], d[1]]) as usize;
        let ty = u16::from_le_bytes([d[2], d[3]]) & 0x3FFF;
        if len < 4 || len > d.len() {
            break;
        }
        v.push((ty, &d[4..len]));
        let next = (len + 3) & !3;
        d = if next >= d.len() { &[] } else { &d[next..] };
    }
    v
}

/// The first attribute of type `ty`.
pub fn find<'a>(a: &[(u16, &'a [u8])], ty: u16) -> Option<&'a [u8]> {
    a.iter().find(|x| x.0 == ty).map(|x| x.1)
}

/// A string attribute (to its NUL).
pub fn string(b: &[u8]) -> String {
    let n = b.iter().position(|&c| c == 0).unwrap_or(b.len());
    String::from_utf8_lossy(&b[..n]).into_owned()
}

/// A big-endian 32-bit attribute.
pub fn be32(b: &[u8]) -> Option<u32> {
    Some(u32::from_be_bytes(b.get(..4)?.try_into().ok()?))
}

/// A big-endian 64-bit attribute.
pub fn be64(b: &[u8]) -> Option<u64> {
    Some(u64::from_be_bytes(b.get(..8)?.try_into().ok()?))
}

/// Appends attribute `ty` holding `data` (padded to 4 bytes).
pub fn put(out: &mut Vec<u8>, ty: u16, data: &[u8]) {
    let len = 4 + data.len();
    out.extend_from_slice(&(len as u16).to_le_bytes());
    out.extend_from_slice(&ty.to_le_bytes());
    out.extend_from_slice(data);
    while out.len() % 4 != 0 {
        out.push(0);
    }
}

/// A string attribute with its NUL.
pub fn put_str(out: &mut Vec<u8>, ty: u16, s: &str) {
    let mut b = Vec::with_capacity(s.len() + 1);
    b.extend_from_slice(s.as_bytes());
    b.push(0);
    put(out, ty, &b);
}

pub fn put_be32(out: &mut Vec<u8>, ty: u16, v: u32) {
    put(out, ty, &v.to_be_bytes());
}

pub fn put_be64(out: &mut Vec<u8>, ty: u16, v: u64) {
    put(out, ty, &v.to_be_bytes());
}

/// A nested attribute whose contents `f` appends.
pub fn put_nested(out: &mut Vec<u8>, ty: u16, f: impl FnOnce(&mut Vec<u8>)) {
    let at = out.len();
    out.extend_from_slice(&[0; 4]);
    f(out);
    let len = out.len() - at;
    out[at..at + 2].copy_from_slice(&(len as u16).to_le_bytes());
    out[at + 2..at + 4].copy_from_slice(&ty.to_le_bytes());
}

/// A netlink header.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Hdr {
    pub len: u32,
    pub ty: u16,
    pub flags: u16,
    pub seq: u32,
    pub port: u32,
}

impl Hdr {
    /// The header at the start of `m` (16 bytes at least).
    pub fn parse(m: &[u8]) -> Option<Hdr> {
        if m.len() < 16 {
            return None;
        }
        Some(Hdr {
            len: u32::from_le_bytes(m[0..4].try_into().ok()?),
            ty: u16::from_le_bytes([m[4], m[5]]),
            flags: u16::from_le_bytes([m[6], m[7]]),
            seq: u32::from_le_bytes(m[8..12].try_into().ok()?),
            port: u32::from_le_bytes(m[12..16].try_into().ok()?),
        })
    }
}

/// The messages of one datagram, each whole (header included).
pub fn messages(mut d: &[u8]) -> Vec<&[u8]> {
    let mut v = Vec::new();
    while d.len() >= 16 {
        let len = u32::from_le_bytes(d[0..4].try_into().unwrap()) as usize;
        if len < 16 || len > d.len() {
            break;
        }
        v.push(&d[..len]);
        let next = (len + 3) & !3;
        d = if next >= d.len() { &[] } else { &d[next..] };
    }
    v
}

/// Appends a message: header, `nfgenmsg` (family, version 0, `res_id` big-endian) and the
/// attributes `f` appends.
pub fn put_msg(out: &mut Vec<u8>, ty: u16, flags: u16, seq: u32, port: u32, family: u8, res: u16, f: impl FnOnce(&mut Vec<u8>)) {
    let at = out.len();
    out.extend_from_slice(&[0; 16]);
    out.push(family);
    out.push(0);
    out.extend_from_slice(&res.to_be_bytes());
    f(out);
    let len = out.len() - at;
    out[at..at + 4].copy_from_slice(&(len as u32).to_le_bytes());
    out[at + 4..at + 6].copy_from_slice(&ty.to_le_bytes());
    out[at + 6..at + 8].copy_from_slice(&flags.to_le_bytes());
    out[at + 8..at + 12].copy_from_slice(&seq.to_le_bytes());
    out[at + 12..at + 16].copy_from_slice(&port.to_le_bytes());
    while out.len() % 4 != 0 {
        out.push(0);
    }
}

/// Appends an error (or, with `e` 0, an acknowledgement) for request `req`: an
/// acknowledgement carries the request's header only (`NLM_F_CAPPED`), an error the whole
/// request, as Linux sends them.
pub fn put_error(out: &mut Vec<u8>, req: &[u8], port: u32, e: i32) {
    let Some(h) = Hdr::parse(req) else { return };
    let body: &[u8] = if e == 0 { &req[..16] } else { &req[..(h.len as usize).min(req.len())] };
    let len = 16 + 4 + body.len();
    out.extend_from_slice(&(len as u32).to_le_bytes());
    out.extend_from_slice(&NLMSG_ERROR.to_le_bytes());
    out.extend_from_slice(&(if e == 0 { NLM_F_CAPPED } else { 0 }).to_le_bytes());
    out.extend_from_slice(&h.seq.to_le_bytes());
    out.extend_from_slice(&port.to_le_bytes());
    out.extend_from_slice(&e.to_le_bytes());
    out.extend_from_slice(body);
    while out.len() % 4 != 0 {
        out.push(0);
    }
}

/// Appends `NLMSG_DONE` (a dump's end: an int 0 after the header).
pub fn put_done(out: &mut Vec<u8>, seq: u32, port: u32) {
    out.extend_from_slice(&20u32.to_le_bytes());
    out.extend_from_slice(&NLMSG_DONE.to_le_bytes());
    out.extend_from_slice(&NLM_F_MULTI.to_le_bytes());
    out.extend_from_slice(&seq.to_le_bytes());
    out.extend_from_slice(&port.to_le_bytes());
    out.extend_from_slice(&0i32.to_le_bytes());
}

/// Splits a reply of several messages into datagrams of at most `max` bytes each (at message
/// boundaries; a message longer than `max` goes alone), as Linux's dumps come in parts a
/// small receive buffer can take.
pub fn split(reply: &[u8], max: usize) -> Vec<Vec<u8>> {
    let mut out: Vec<Vec<u8>> = Vec::new();
    let mut cur = Vec::new();
    for m in messages(reply) {
        let padded = (m.len() + 3) & !3;
        if !cur.is_empty() && cur.len() + padded > max {
            out.push(core::mem::take(&mut cur));
        }
        cur.extend_from_slice(m);
        while cur.len() % 4 != 0 {
            cur.push(0);
        }
    }
    if !cur.is_empty() {
        out.push(cur);
    }
    out
}

/// Clears NLA_F_NESTED (and NLA_F_NET_BYTEORDER on those) in place, inside nested attributes
/// too: Linux dumps nested attributes without the flags, whatever the request carried.
pub fn strip_nested(buf: &mut [u8]) {
    let mut at = 0;
    while at + 4 <= buf.len() {
        let len = u16::from_le_bytes([buf[at], buf[at + 1]]) as usize;
        if len < 4 || at + len > buf.len() {
            return;
        }
        let ty = u16::from_le_bytes([buf[at + 2], buf[at + 3]]);
        if ty & NLA_F_NESTED != 0 {
            buf[at + 2..at + 4].copy_from_slice(&(ty & 0x3fff).to_le_bytes());
            strip_nested(&mut buf[at + 4..at + len]);
        }
        at += (len + 3) & !3;
    }
}
