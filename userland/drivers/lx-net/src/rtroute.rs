//! # Routes, neighbours and their `/proc/net` texts in Linux's encodings (w23-r)
//!
//! Pure (host-tested in `tests/host-w23-r` against what iproute2 sends and expects): the
//! `rtmsg` bodies of `RTM_NEWROUTE` (dumps and notices, `ip route get`), the parsing of
//! `RTM_NEWROUTE`/`RTM_DELROUTE`/`RTM_GETROUTE` requests into net-server's route records
//! (`net-server/src/rtrec.rs`), the `ndmsg` bodies of `RTM_NEWNEIGH` (`ip neigh`), and
//! `/proc/net/dev`, `/proc/net/route`, `/proc/net/arp`. [`crate::rtnl`] does the talking.

use alloc::string::String;
use alloc::vec::Vec;

use crate::netc::rtrec::{Rec, RTNH_F_LINKDOWN, RTNH_F_ONLINK, R_DERIVED, RT_TABLE_MAIN};

pub const EINVAL: i32 = -22;
pub const EOPNOTSUPP: i32 = -95;
pub const EAFNOSUPPORT: i32 = -97;

pub const AF_INET: u8 = 2;
pub const AF_INET6: u8 = 10;

/// `rtattr` types of a route.
pub const RTA_DST: u16 = 1;
pub const RTA_SRC: u16 = 2;
pub const RTA_OIF: u16 = 4;
pub const RTA_GATEWAY: u16 = 5;
pub const RTA_PRIORITY: u16 = 6;
pub const RTA_PREFSRC: u16 = 7;
pub const RTA_MULTIPATH: u16 = 9;
pub const RTA_CACHEINFO: u16 = 12;
pub const RTA_TABLE: u16 = 15;
pub const RTA_VIA: u16 = 18;
pub const RTA_UID: u16 = 25;
/// w28-v: `RTA_MARK`.
pub const RTA_MARK: u16 = 16;
pub const RTA_NH_ID: u16 = 30;

/// `rtm_flags`: `RTM_F_CLONED` (an `ip route get` answer), `RTM_F_FIB_MATCH` (asks for the
/// matching table entry instead).
pub const RTM_F_CLONED: u32 = 0x200;
pub const RTM_F_FIB_MATCH: u32 = 0x2000;
/// `RT_TABLE_UNSPEC`, `RT_TABLE_LOCAL`.
pub const RT_TABLE_UNSPEC: u32 = 0;
pub const RT_TABLE_LOCAL: u32 = 255;
/// w28-v: `RT_TABLE_DEFAULT`.
pub const RT_TABLE_DEFAULT: u32 = 253;
/// `RTN_LOCAL`.
pub const RTN_LOCAL: u8 = 2;

/// `ndmsg` attributes and states.
pub const NDA_DST: u16 = 1;
pub const NDA_LLADDR: u16 = 2;
pub const NUD_REACHABLE: u16 = 0x02;

/// Appends attribute `ty` with `data`.
pub fn attr(out: &mut Vec<u8>, ty: u16, data: &[u8]) {
    out.extend_from_slice(&((4 + data.len()) as u16).to_le_bytes());
    out.extend_from_slice(&ty.to_le_bytes());
    out.extend_from_slice(data);
    while out.len() % 4 != 0 {
        out.push(0);
    }
}

/// The attributes in `d`: `(type without the nested/byte-order bits, payload)` (lenient:
/// the host tests read answers with it; requests go through [`attrs_strict`]).
#[allow(dead_code)]
pub fn attrs(mut d: &[u8]) -> Vec<(u16, &[u8])> {
    let mut v = Vec::new();
    while d.len() >= 4 {
        let len = u16::from_le_bytes([d[0], d[1]]) as usize;
        let ty = u16::from_le_bytes([d[2], d[3]]) & 0x3FFF;
        if len < 4 || len > d.len() {
            break;
        }
        v.push((ty, &d[4..len]));
        let step = (len + 3) & !3;
        if step >= d.len() {
            break;
        }
        d = &d[step..];
    }
    v
}

/// Review 2: [`attrs`] as Linux's `nla_parse` checks them: a tail too short for a header,
/// or an attribute whose length is under 4 or past the end, is `EINVAL` (before, it was
/// dropped: a truncated `RTA_DST` made a delete name the default route).
pub fn attrs_strict(mut d: &[u8]) -> Result<Vec<(u16, &[u8])>, i32> {
    let mut v = Vec::new();
    while !d.is_empty() {
        if d.len() < 4 {
            return Err(EINVAL);
        }
        let len = u16::from_le_bytes([d[0], d[1]]) as usize;
        let ty = u16::from_le_bytes([d[2], d[3]]) & 0x3FFF;
        if len < 4 || len > d.len() {
            return Err(EINVAL);
        }
        v.push((ty, &d[4..len]));
        let step = ((len + 3) & !3).min(d.len());
        d = &d[step..];
    }
    Ok(v)
}

fn find<'a>(a: &[(u16, &'a [u8])], ty: u16) -> Option<&'a [u8]> {
    a.iter().find(|x| x.0 == ty).map(|x| x.1)
}

fn u32_of(b: &[u8]) -> Option<u32> {
    b.get(..4).map(|x| u32::from_le_bytes([x[0], x[1], x[2], x[3]]))
}

fn ip4(b: &[u8]) -> Option<[u8; 4]> {
    b.get(..4).map(|x| [x[0], x[1], x[2], x[3]])
}

/// Review 1: attribute `ty` as an address / a 32-bit word: `Ok(None)` when absent,
/// `EINVAL` when shorter than 4 bytes (Linux's `NLA_U32` policy; before, a short one was
/// taken as 0: a 2-byte `RTA_DST` deleted the default route).
fn ip_attr(a: &[(u16, &[u8])], ty: u16) -> Result<Option<[u8; 4]>, i32> {
    // (review 2: exactly 4 bytes, an IPv4 address)
    find(a, ty).map_or(Ok(None), |b| if b.len() == 4 { Ok(ip4(b)) } else { Err(EINVAL) })
}

fn u32_attr(a: &[(u16, &[u8])], ty: u16) -> Result<Option<u32>, i32> {
    find(a, ty).map_or(Ok(None), |b| u32_of(b).map(Some).ok_or(EINVAL))
}

/// `RTN_MAX`.
const RTN_MAX: u8 = 11;

/// The `RTM_NEWROUTE` body of route `r` (a dump or a notice).
pub fn route_body(r: &Rec) -> Vec<u8> {
    let table = if r.table == 0 { RT_TABLE_MAIN } else { r.table };
    // (w28-v: a table past 255 is RT_TABLE_COMPAT in rtm_table, the number in RTA_TABLE)
    let mut b = alloc::vec![AF_INET, r.prefix, 0, 0, if table > 255 { 252 } else { table as u8 }, r.proto, r.scope, r.kind];
    // (a single next hop's flags show in rtm_flags: iproute2 prints `onlink`, `linkdown`)
    let flags = (r.nhflags & (RTNH_F_ONLINK | RTNH_F_LINKDOWN)) as u32;
    b.extend_from_slice(&flags.to_le_bytes());
    attr(&mut b, RTA_TABLE, &table.to_le_bytes());
    if r.prefix != 0 {
        attr(&mut b, RTA_DST, &r.dst);
    }
    if r.metric != 0 {
        attr(&mut b, RTA_PRIORITY, &r.metric.to_le_bytes());
    }
    if r.src != [0; 4] {
        attr(&mut b, RTA_PREFSRC, &r.src);
    }
    if r.gw != [0; 4] {
        attr(&mut b, RTA_GATEWAY, &r.gw);
    }
    if r.oif != 0 {
        attr(&mut b, RTA_OIF, &r.oif.to_le_bytes());
    }
    b
}

/// The route record of an `RTM_NEWROUTE` or `RTM_DELROUTE` body (`nlflags`: the request's
/// netlink flags, kept for an addition), or the errno Linux answers: `EAFNOSUPPORT` for
/// another family, `EOPNOTSUPP` for what Hydra's table does not do (another table, source
/// routing, multipath, next-hop objects, `via` of another family).
pub fn parse_route(body: &[u8], nlflags: u16) -> Result<Rec, i32> {
    if body.len() < 12 {
        return Err(EINVAL);
    }
    match body[0] {
        AF_INET => {}
        AF_INET6 => return Err(EOPNOTSUPP),
        _ => return Err(EAFNOSUPPORT),
    }
    if body[1] > 32 {
        return Err(EINVAL);
    }
    let a = attrs_strict(&body[12..])?;
    // review 1: the types the table has (unspec: unicast); others are not supported
    match body[7] {
        0 | 1 | 6 | 7 | 8 => {}
        k if k > RTN_MAX => return Err(EINVAL),
        _ => return Err(EOPNOTSUPP),
    }
    let table = u32_attr(&a, RTA_TABLE)?.unwrap_or(body[4] as u32);
    // (w28-v: numbered tables too, for policy routing: wg-quick's 51820; not the default
    // and local tables)
    if table == RT_TABLE_DEFAULT || table == RT_TABLE_LOCAL {
        return Err(EOPNOTSUPP);
    }
    let table = if table == RT_TABLE_UNSPEC { RT_TABLE_MAIN } else { table };
    if body[2] != 0 || find(&a, RTA_SRC).is_some() || find(&a, RTA_MULTIPATH).is_some() || find(&a, RTA_VIA).is_some() || find(&a, RTA_NH_ID).is_some() {
        return Err(EOPNOTSUPP);
    }
    let rtm_flags = u32::from_le_bytes([body[8], body[9], body[10], body[11]]);
    Ok(Rec {
        dst: ip_attr(&a, RTA_DST)?.unwrap_or([0; 4]),
        gw: ip_attr(&a, RTA_GATEWAY)?.unwrap_or([0; 4]),
        src: ip_attr(&a, RTA_PREFSRC)?.unwrap_or([0; 4]),
        oif: u32_attr(&a, RTA_OIF)?.unwrap_or(0),
        metric: u32_attr(&a, RTA_PRIORITY)?.unwrap_or(0),
        prefix: body[1],
        proto: body[5],
        scope: body[6],
        kind: body[7],
        nlflags,
        nhflags: if rtm_flags & RTNH_F_ONLINK as u32 != 0 { RTNH_F_ONLINK } else { 0 },
        rflags: 0,
        table,
    })
}

/// What an `RTM_GETROUTE` request without `NLM_F_DUMP` (`ip route get`) asks.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Get {
    pub dst: [u8; 4],
    pub src: [u8; 4],
    pub oif: u32,
    /// `fibmatch`: the table's route, not the route the packet takes.
    pub fib_match: bool,
    /// w28-v: `mark` (`RTA_MARK`), for the routing rules.
    pub mark: u32,
}

/// The `RTM_GETROUTE` question in `body`.
pub fn parse_get(body: &[u8]) -> Result<Get, i32> {
    if body.len() < 12 {
        return Err(EINVAL);
    }
    match body[0] {
        AF_INET => {}
        AF_INET6 => return Err(EOPNOTSUPP),
        _ => return Err(EAFNOSUPPORT),
    }
    let a = attrs_strict(&body[12..])?;
    let rtm_flags = u32::from_le_bytes([body[8], body[9], body[10], body[11]]);
    Ok(Get {
        dst: ip_attr(&a, RTA_DST)?.unwrap_or([0; 4]),
        src: ip_attr(&a, RTA_SRC)?.unwrap_or([0; 4]),
        oif: u32_attr(&a, RTA_OIF)?.unwrap_or(0),
        fib_match: rtm_flags & RTM_F_FIB_MATCH != 0,
        mark: u32_attr(&a, RTA_MARK)?.unwrap_or(0),
    })
}

/// The answer to `ip route get` for `dst` (without `fibmatch`): the route the packet takes,
/// as Linux's cloned route (`RTM_F_CLONED`: iproute2 prints `cache`). `kind` [`RTN_LOCAL`]:
/// one of our addresses (`local ... dev lo`, the local table).
pub fn get_body(dst: [u8; 4], kind: u8, oif: u32, src: [u8; 4], gw: [u8; 4], uid: u32) -> Vec<u8> {
    let local = kind == RTN_LOCAL;
    let table = if local { RT_TABLE_LOCAL } else { RT_TABLE_MAIN };
    let mut b = alloc::vec![AF_INET, 32, 0, 0, table as u8, 0, if local { 254 } else { 0 }, if local { RTN_LOCAL } else { 1 }];
    b.extend_from_slice(&RTM_F_CLONED.to_le_bytes());
    attr(&mut b, RTA_TABLE, &table.to_le_bytes());
    attr(&mut b, RTA_DST, &dst);
    attr(&mut b, RTA_OIF, &oif.to_le_bytes());
    if gw != [0; 4] {
        attr(&mut b, RTA_GATEWAY, &gw);
    }
    if src != [0; 4] {
        attr(&mut b, RTA_PREFSRC, &src);
    }
    attr(&mut b, RTA_UID, &uid.to_le_bytes());
    attr(&mut b, RTA_CACHEINFO, &[0u8; 32]);
    b
}

/// The `RTM_NEWNEIGH` body of ARP entry `ip` -> `mac` on interface `index`.
pub fn neigh_body(ip: [u8; 4], mac: [u8; 6], index: u32) -> Vec<u8> {
    let mut b = alloc::vec![AF_INET, 0, 0, 0];
    b.extend_from_slice(&index.to_le_bytes());
    b.extend_from_slice(&NUD_REACHABLE.to_le_bytes());
    b.extend_from_slice(&[0, 1]); // ndm_flags, ndm_type RTN_UNICAST
    attr(&mut b, NDA_DST, &ip);
    attr(&mut b, NDA_LLADDR, &mac);
    b
}

/// An `RTM_GETNEIGH` dump's filter: `(family, interface index)` (0: all).
pub fn neigh_filter(body: &[u8]) -> (u8, u32) {
    let family = body.first().copied().unwrap_or(0);
    let index = body.get(4..8).map_or(0, |b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]));
    (family, index)
}

/// One interface's line in `/proc/net/dev`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DevRow {
    pub name: String,
    pub rx_bytes: u64,
    pub rx_packets: u64,
    pub tx_bytes: u64,
    pub tx_packets: u64,
}

/// `/proc/net/dev` (Linux's `dev_seq_printf_stats` layout; the error, drop and other
/// counters are 0: the drivers count packets and bytes).
pub fn proc_net_dev(rows: &[DevRow]) -> String {
    let mut out = String::from(
        "Inter-|   Receive                                                |  Transmit\n face |bytes    packets errs drop fifo frame compressed multicast|bytes    packets errs drop fifo colls carrier compressed\n",
    );
    for r in rows {
        out.push_str(&alloc::format!(
            "{:>6}:{:8} {:7} {:4} {:4} {:4} {:5} {:10} {:9} {:8} {:7} {:4} {:4} {:4} {:5} {:7} {:10}\n",
            r.name, r.rx_bytes, r.rx_packets, 0, 0, 0, 0, 0, 0, r.tx_bytes, r.tx_packets, 0, 0, 0, 0, 0, 0
        ));
    }
    out
}

/// Pads `line` with spaces to `width` and ends it (`/proc/net/route` rows are fixed width).
fn padded(mut line: String, width: usize) -> String {
    while line.len() < width {
        line.push(' ');
    }
    line.push('\n');
    line
}

/// `/proc/net/route`: the main table's IPv4 routes as `(device name, route)` (Linux's
/// `fib_route_seq_show`: addresses as host-order words, `RTF_UP` 1, `RTF_GATEWAY` 2,
/// `RTF_HOST` 4, `RTF_REJECT` 0x200 for the routes that refuse; a route without a device
/// shows `*`).
pub fn proc_net_route(rows: &[(String, Rec)]) -> String {
    let mut out = padded(String::from("Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU\tWindow\tIRTT"), 127);
    let w = |a: [u8; 4]| u32::from_le_bytes(a);
    for (dev, r) in rows {
        if r.table != RT_TABLE_MAIN && r.table != 0 {
            continue;
        }
        let m = if r.prefix == 0 { 0u32 } else { u32::MAX << (32 - r.prefix.min(32) as u32) };
        let mut flags = 1u32;
        if r.gw != [0; 4] {
            flags |= 2;
        }
        if r.prefix == 32 {
            flags |= 4;
        }
        if matches!(r.kind, 6..=8) {
            flags |= 0x200;
        }
        let dev = if dev.is_empty() { "*" } else { dev.as_str() };
        out.push_str(&padded(alloc::format!("{}\t{:08X}\t{:08X}\t{:04X}\t0\t0\t{}\t{:08X}\t0\t0\t0", dev, w(r.dst), w(r.gw), flags, r.metric, w(m.to_be_bytes())), 127));
    }
    out
}

/// `/proc/net/arp` from `(address, MAC, device name)` entries.
pub fn proc_net_arp(rows: &[([u8; 4], [u8; 6], String)]) -> String {
    let mut out = String::from("IP address       HW type     Flags       HW address            Mask     Device\n");
    for (ip, m, dev) in rows {
        let ip = alloc::format!("{}.{}.{}.{}", ip[0], ip[1], ip[2], ip[3]);
        let mac = alloc::format!("{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}", m[0], m[1], m[2], m[3], m[4], m[5]);
        // ATF_COM: complete
        out.push_str(&alloc::format!("{:<16} 0x{:<10x}0x{:<10x}{:<17}     *        {}\n", ip, 1, 2, mac, dev));
    }
    out
}

/// Whether route record `r` was made by net-server (a card's subnet or DHCP route, a
/// virtual link's subnet), not by the user.
#[allow(dead_code)] // (the host tests)
pub fn derived(r: &Rec) -> bool {
    r.rflags & R_DERIVED != 0
}

/// w23-r review 2: a `SO_BINDTODEVICE` socket's device index from `cached` (0: not looked
/// up yet, [`DEV_NONE`]: the name named no device) and `lookup` (the namespace's index of
/// the name, 0: none such; `Err`: the list could not be had). Returns what to cache and
/// the answer: the index, `ENODEV` (no such device: remembered, Linux's sends answer it)
/// or the lookup's error (not remembered: asked again next time).
pub fn bound_dev(cached: u32, lookup: impl FnOnce() -> Result<u32, i64>) -> (u32, Result<u32, i64>) {
    let dev = if cached == 0 {
        match lookup() {
            Ok(0) => DEV_NONE,
            Ok(i) => i,
            Err(e) => return (0, Err(e)),
        }
    } else {
        cached
    };
    (dev, if dev == DEV_NONE { Err(-19) } else { Ok(dev) })
}

/// [`bound_dev`]'s "no such device".
pub const DEV_NONE: u32 = u32::MAX;
