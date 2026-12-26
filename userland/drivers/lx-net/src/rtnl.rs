//! # Routing netlink per network namespace (wave 13, Group FX; decision 46)
//!
//! The `NETLINK_ROUTE` requests of a routing socket, answered from the stack of the caller's
//! network namespace in net-server (`MSG_NETS_IFLIST`, `MSG_NETS_ROUTES`) and changing it
//! (`MSG_NETS_LINK_*`, `MSG_NETS_ADDR`, `MSG_NETS_ROUTE`): what iproute2's `ip link`,
//! `ip addr`, `ip route` send, and FreeBSD 15's `ifconfig` and `route` (FreeBSD's netlink
//! keeps Linux's message numbers and the attributes used here).
//!
//! - **Dumps**: `RTM_GETLINK` (also one link by index or `IFLA_IFNAME`), `RTM_GETADDR`,
//!   `RTM_GETROUTE` of the namespace: its loopback, the card in the first namespace, its
//!   `veth`/`epair` ends.
//! - **Changes** (need `CAP_NET_ADMIN`): `RTM_NEWLINK` with `IFLA_LINKINFO` kind `veth`
//!   (`ip link add A type veth peer name B [netns PID]`) or kind `epair` makes a pair;
//!   `RTM_NEWLINK` on an existing link sets it up or down (`IFF_UP` in `ifi_change`),
//!   renames it (`IFLA_IFNAME`), sets its MTU or moves it to another namespace
//!   (`IFLA_NET_NS_PID`: the namespace of that process); `RTM_DELLINK`;
//!   `RTM_NEWADDR`/`RTM_DELADDR` (IPv4); `RTM_NEWROUTE`/`RTM_DELROUTE` (IPv4, via a gateway
//!   or a link). The loopback is always up with 127.0.0.1 (changes to it succeed and change
//!   nothing).
//! - Not yet: `IFLA_NET_NS_FD` (`ip netns`'s named namespaces), IPv6 addresses and routes,
//!   change notifications to multicast groups.

use alloc::string::String;
use alloc::vec::Vec;

use hydra_rt::protocol::*;
use hydra_rt::sys;

use crate::client::Cx;
use crate::netc::{self, IfRec};

const EPERM: i32 = -1;
const ENODEV: i32 = -19;
const EINVAL: i32 = -22;
const EOPNOTSUPP: i32 = -95;
const EAFNOSUPPORT: i32 = -97;

const NLMSG_ERROR: u16 = 2;
const NLMSG_DONE: u16 = 3;
const NLM_F_MULTI: u16 = 2;
const NLM_F_ACK: u16 = 4;
const NLM_F_DUMP: u16 = 0x300;
const NLM_F_CREATE: u16 = 0x400;

const RTM_NEWLINK: u16 = 16;
const RTM_DELLINK: u16 = 17;
const RTM_GETLINK: u16 = 18;
const RTM_SETLINK: u16 = 19;
const RTM_NEWADDR: u16 = 20;
const RTM_DELADDR: u16 = 21;
const RTM_GETADDR: u16 = 22;
const RTM_NEWROUTE: u16 = 24;
const RTM_DELROUTE: u16 = 25;
const RTM_GETROUTE: u16 = 26;
const RTM_NEWNEIGH: u16 = 28; // w23-r
const RTM_GETNEIGH: u16 = 30;
// w28-v: policy routing rules
const RTM_NEWRULE: u16 = 32;
const RTM_DELRULE: u16 = 33;
const RTM_GETRULE: u16 = 34;

const IFLA_ADDRESS: u16 = 1;
const IFLA_BROADCAST: u16 = 2;
const IFLA_IFNAME: u16 = 3;
const IFLA_MTU: u16 = 4;
const IFLA_TXQLEN: u16 = 13; // w27-m
const IFLA_LINK: u16 = 5;
const IFLA_OPERSTATE: u16 = 16;
const IFLA_LINKINFO: u16 = 18;
const IFLA_NET_NS_PID: u16 = 19;
// w26-k: bridges and named namespaces
const IFLA_MASTER: u16 = 10;
const IFLA_NET_NS_FD: u16 = 28;
const IFLA_INFO_KIND: u16 = 1;
const IFLA_INFO_DATA: u16 = 2;
const VETH_INFO_PEER: u16 = 1;

const IFA_ADDRESS: u16 = 1;
const IFA_LOCAL: u16 = 2;
const IFA_LABEL: u16 = 3;
const IFA_BROADCAST: u16 = 4;
const IFA_FLAGS: u16 = 8;


const IFF_UP: u32 = 0x1;
const IFF_RUNNING: u32 = 0x40;
const IFF_LOWER_UP: u32 = 0x10000;

const CAP_NET_ADMIN: u32 = 12;
const AF_INET: u8 = 2;
const AF_INET6: u8 = 10;

/// Appends attribute `ty` with `data`.
pub fn attr(out: &mut Vec<u8>, ty: u16, data: &[u8]) {
    out.extend_from_slice(&((4 + data.len()) as u16).to_le_bytes());
    out.extend_from_slice(&ty.to_le_bytes());
    out.extend_from_slice(data);
    while out.len() % 4 != 0 {
        out.push(0);
    }
}

/// Appends a netlink message.
pub fn message(out: &mut Vec<u8>, ty: u16, flags: u16, seq: u32, port: u32, body: &[u8]) {
    out.extend_from_slice(&((16 + body.len()) as u32).to_le_bytes());
    out.extend_from_slice(&ty.to_le_bytes());
    out.extend_from_slice(&flags.to_le_bytes());
    out.extend_from_slice(&seq.to_le_bytes());
    out.extend_from_slice(&port.to_le_bytes());
    out.extend_from_slice(body);
    while out.len() % 4 != 0 {
        out.push(0);
    }
}

/// The attributes in `d`: `(type without the nested/byte-order bits, payload)`.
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

fn find<'a>(a: &[(u16, &'a [u8])], ty: u16) -> Option<&'a [u8]> {
    a.iter().find(|x| x.0 == ty).map(|x| x.1)
}

fn cstr(b: &[u8]) -> String {
    let end = b.iter().position(|&c| c == 0).unwrap_or(b.len());
    String::from_utf8_lossy(&b[..end]).into_owned()
}

fn u32_of(b: &[u8]) -> Option<u32> {
    b.get(..4).map(|x| u32::from_le_bytes(x.try_into().unwrap()))
}

fn ip4(b: &[u8]) -> Option<[u8; 4]> {
    b.get(..4).map(|x| x.try_into().unwrap())
}

/// The `RTM_NEWLINK` body of interface `i`.
pub fn link_body(i: &IfRec) -> Vec<u8> {
    let lo = i.kind == NETS_LINK_LO;
    // w28-v: a tun interface has no link layer (ARPHRD_NONE, no address)
    let tun = i.kind == NETS_LINK_TUN;
    let mut b = Vec::new();
    b.extend_from_slice(&[0, 0]);
    b.extend_from_slice(&(if lo { 772u16 } else if tun { 65534 } else { 1 }).to_le_bytes());
    b.extend_from_slice(&(i.index as i32).to_le_bytes());
    let flags = i.flags | if i.flags & IFF_RUNNING != 0 { IFF_LOWER_UP } else { 0 };
    b.extend_from_slice(&flags.to_le_bytes());
    b.extend_from_slice(&0u32.to_le_bytes());
    let mut name = i.name.as_bytes().to_vec();
    name.push(0);
    attr(&mut b, IFLA_IFNAME, &name);
    attr(&mut b, IFLA_MTU, &i.mtu.to_le_bytes());
    // w27-m: every link kind has one (`ip link` printed "ioctl(SIOCGIFTXQLEN) failed" without)
    attr(&mut b, IFLA_TXQLEN, &i.txqlen.to_le_bytes());
    if !tun {
        attr(&mut b, IFLA_ADDRESS, &i.mac);
        attr(&mut b, IFLA_BROADCAST, if lo { &[0; 6] } else { &[0xff; 6] });
    }
    attr(&mut b, IFLA_OPERSTATE, &[if i.flags & IFF_RUNNING != 0 { 6 } else { 2 }]); // up / down
    if i.peer != 0 {
        attr(&mut b, IFLA_LINK, &i.peer.to_le_bytes());
    }
    if i.kind == NETS_LINK_VETH || i.kind == NETS_LINK_EPAIR || i.kind == NETS_LINK_BRIDGE || tun || i.kind == NETS_LINK_TAP {
        let mut info = Vec::new();
        attr(&mut info, IFLA_INFO_KIND, match i.kind {
            NETS_LINK_VETH => b"veth\0".as_slice(),
            NETS_LINK_BRIDGE => b"bridge\0".as_slice(), // w26-k
            NETS_LINK_TUN | NETS_LINK_TAP => b"tun\0".as_slice(), // w28-v
            _ => b"epair\0".as_slice(),
        });
        attr(&mut b, IFLA_LINKINFO, &info);
    }
    if i.master != 0 {
        attr(&mut b, IFLA_MASTER, &i.master.to_le_bytes()); // w26-k
    }
    let t = crate::linkstats::Traffic { rx_packets: i.rx.1, rx_bytes: i.rx.0, tx_packets: i.tx.1, tx_bytes: i.tx.0 };
    attr(&mut b, crate::linkstats::IFLA_STATS, &crate::linkstats::stats32(t));
    attr(&mut b, crate::linkstats::IFLA_STATS64, &crate::linkstats::stats64(t));
    b
}

/// The `RTM_NEWADDR` bodies of namespace `ns` (`family` 0, `AF_INET` or `AF_INET6`).
pub fn addr_bodies(ns: u32, family: u8) -> Vec<Vec<u8>> {
    let ifs = netc::iflist(ns);
    let mut out = Vec::new();
    if family != AF_INET6 {
        for i in &ifs {
            let lo = i.kind == NETS_LINK_LO;
            for (ip, prefix) in &i.addrs {
                let mut b = alloc::vec![AF_INET, *prefix, 0x80, if lo { 254 } else { 0 }];
                b.extend_from_slice(&i.index.to_le_bytes());
                attr(&mut b, IFA_ADDRESS, ip);
                attr(&mut b, IFA_LOCAL, ip);
                if !lo {
                    let m = if *prefix == 0 { 0 } else { u32::MAX << (32 - *prefix as u32) };
                    attr(&mut b, IFA_BROADCAST, &(u32::from_be_bytes(*ip) | !m).to_be_bytes());
                }
                let mut name = i.name.as_bytes().to_vec();
                name.push(0);
                attr(&mut b, IFA_LABEL, &name);
                attr(&mut b, IFA_FLAGS, &0x80u32.to_le_bytes());
                out.push(b);
            }
        }
    }
    if family == 0 || family == AF_INET6 {
        let addr6 = |index: u32, ip: [u8; 16], prefix: u8, scope: u8| {
            let mut b = alloc::vec![AF_INET6, prefix, 0x80, scope];
            b.extend_from_slice(&index.to_le_bytes());
            attr(&mut b, IFA_ADDRESS, &ip);
            attr(&mut b, IFA_FLAGS, &0x80u32.to_le_bytes());
            b
        };
        let mut lo = [0u8; 16];
        lo[15] = 1;
        out.push(addr6(1, lo, 128, 254));
        if ns == 0 {
            if let Some(ll) = netc::link_local6() {
                if ifs.iter().any(|i| i.kind == NETS_LINK_ETH && !i.addrs.is_empty()) {
                    out.push(addr6(2, ll, 64, 253));
                }
            }
        }
    }
    out
}

/// The `RTM_NEWROUTE` bodies of namespace `ns` (w23-r: net-server's routing table, with
/// metrics, protocols, sources and `linkdown`; `crate::rtroute`).
pub fn route_bodies(ns: u32) -> Vec<Vec<u8>> {
    netc::routes2(ns).iter().map(crate::rtroute::route_body).collect()
}

// w23-r begin: neighbours, `ip route get`
/// The `RTM_NEWNEIGH` bodies of namespace `ns` (the ARP cache of the cards; other namespaces
/// have none), filtered by family and interface as Linux's strict dumps are.
pub fn neigh_bodies(ns: u32, body: &[u8]) -> Vec<Vec<u8>> {
    let (family, index) = crate::rtroute::neigh_filter(body);
    if ns != 0 || (family != 0 && family != AF_INET) {
        return Vec::new();
    }
    netc::neighbours().into_iter().filter(|n| index == 0 || n.2 == index).map(|(ip, mac, i)| crate::rtroute::neigh_body(ip, mac, i)).collect()
}

/// `ip route get`: the answer's body, or an errno.
fn get_route(cx: &Cx, ns: u32, body: &[u8]) -> Result<Vec<u8>, i32> {
    let g = crate::rtroute::parse_get(body)?;
    let to = netc::route_get_m(ns, g.dst, g.oif, g.src, g.mark).map_err(|e| e as i32)?;
    if g.fib_match {
        return match to.rec {
            Some(r) if to.kind != crate::rtroute::RTN_LOCAL => Ok(crate::rtroute::route_body(&r)),
            _ => Err(-101), // ENETUNREACH (the local table is not listed)
        };
    }
    Ok(crate::rtroute::get_body(g.dst, to.kind, to.oif, to.src, to.gw, cx.c.euid))
}

/// `/proc/net/dev` (4), `route` (5), `arp` (6) of namespace `ns`: every interface, the cards
/// `usb0` and `wlan0` included, with the drivers' counters.
pub fn proc_net(file: u64, ns: u32) -> String {
    let ifs = netc::iflist(ns);
    let name = |index: u32| ifs.iter().find(|i| i.index == index).map(|i| i.name.clone()).unwrap_or_default();
    match file {
        4 => {
            let rows: Vec<crate::rtroute::DevRow> = ifs.iter().map(|i| crate::rtroute::DevRow { name: i.name.clone(), rx_bytes: i.rx.0, rx_packets: i.rx.1, tx_bytes: i.tx.0, tx_packets: i.tx.1 }).collect();
            crate::rtroute::proc_net_dev(&rows)
        }
        5 => {
            let rows: Vec<(String, netc::rtrec::Rec)> = netc::routes2(ns).into_iter().map(|r| (name(r.oif), r)).collect();
            crate::rtroute::proc_net_route(&rows)
        }
        6 => {
            let rows: Vec<([u8; 4], [u8; 6], String)> = if ns == 0 { netc::neighbours().into_iter().map(|(ip, mac, i)| (ip, mac, name(i))).collect() } else { Vec::new() };
            crate::rtroute::proc_net_arp(&rows)
        }
        _ => String::new(),
    }
}
// w23-r end

/// w26-k: the network namespace descriptor `fd` of the caller names (`IFLA_NET_NS_FD`).
fn ns_of_fd(cx: &Cx, fd: u32) -> Result<u32, i32> {
    let mut i = LxTaskInfo::default();
    sys::lx_obj(LX_INFO_TASK, cx.id, fd as u64 | LX_INFO_TASK_NSFD, &mut i as *mut LxTaskInfo as u64).map_err(|e| e as i32)?;
    Ok(i.net_ns)
}

/// The namespace an `IFLA_NET_NS_PID` or `IFLA_NET_NS_FD` in `a` names, checked: the caller
/// must hold `CAP_NET_ADMIN` over it (`Ok(None)`: neither is there).
fn target_ns(cx: &Cx, a: &[(u16, &[u8])]) -> Result<Option<u32>, i32> {
    let n = if let Some(pid) = find(a, IFLA_NET_NS_PID).and_then(u32_of) {
        ns_of_pid(cx, pid).ok_or(-3)? // ESRCH
    } else if let Some(fd) = find(a, IFLA_NET_NS_FD).and_then(u32_of) {
        ns_of_fd(cx, fd)?
    } else {
        return Ok(None);
    };
    // wave16 GS: CAP_NET_ADMIN over the target namespace too (Linux: over its owner)
    if !crate::inet::cap_over(cx, CAP_NET_ADMIN, n) {
        return Err(EPERM);
    }
    Ok(Some(n))
}

/// The network namespace process `pid` is in (`None`: no such process the caller sees).
fn ns_of_pid(cx: &Cx, pid: u32) -> Option<u32> {
    let mut i = LxTaskInfo::default();
    sys::lx_obj(LX_INFO_TASK, cx.id, pid as u64, &mut i as *mut LxTaskInfo as u64).ok()?;
    Some(i.net_ns)
}

/// The link of namespace `ns` named by index `index` or by `IFLA_IFNAME` in `a`.
fn which(ns: u32, index: i32, a: &[(u16, &[u8])]) -> Option<IfRec> {
    let ifs = netc::iflist(ns);
    if index > 0 {
        return ifs.into_iter().find(|i| i.index == index as u32);
    }
    let name = cstr(find(a, IFLA_IFNAME)?);
    ifs.into_iter().find(|i| i.name == name)
}

/// The answer to one request of a routing socket in namespace `ns`, appended to `reply`.
/// `msg` is the whole message (header included).
pub fn answer(cx: &Cx, ns: u32, port: u32, msg: &[u8], reply: &mut Vec<u8>) {
    let ty = u16::from_le_bytes([msg[4], msg[5]]);
    let flags = u16::from_le_bytes([msg[6], msg[7]]);
    let seq = u32::from_le_bytes(msg[8..12].try_into().unwrap());
    let dump = flags & NLM_F_DUMP == NLM_F_DUMP;
    let body = &msg[16..];
    let done = |reply: &mut Vec<u8>, bodies: Vec<Vec<u8>>, kind: u16| {
        for b in bodies {
            message(reply, kind, NLM_F_MULTI, seq, port, &b);
        }
        message(reply, NLMSG_DONE, NLM_F_MULTI, seq, port, &0i32.to_le_bytes());
    };
    match ty {
        RTM_GETLINK if dump => return done(reply, netc::iflist(ns).iter().map(link_body).collect(), RTM_NEWLINK),
        RTM_GETADDR if dump => return done(reply, addr_bodies(ns, body.first().copied().unwrap_or(0)), RTM_NEWADDR),
        RTM_GETROUTE if dump => {
            // (w23-r: IPv6 has no routes of its own here: an empty dump, not the IPv4 ones)
            let fam = body.first().copied().unwrap_or(0);
            return done(reply, if fam == AF_INET6 { Vec::new() } else { route_bodies(ns) }, RTM_NEWROUTE);
        }
        RTM_GETNEIGH if dump => return done(reply, neigh_bodies(ns, body), RTM_NEWNEIGH), // w23-r
        // w28-v: `ip rule show` (IPv6: none)
        RTM_GETRULE if dump => {
            let fam = body.first().copied().unwrap_or(0);
            let list = if fam == 10 { Vec::new() } else { netc::rules(ns).unwrap_or_default() };
            let bodies = list.iter().filter_map(|r| crate::rtrule::Rule::parse(r)).map(|r| crate::rtrule::rule_body(&r)).collect();
            return done(reply, bodies, RTM_NEWRULE);
        }
        RTM_GETROUTE => {
            // w23-r: `ip route get`
            match get_route(cx, ns, body) {
                Ok(b) => message(reply, RTM_NEWROUTE, 0, seq, port, &b),
                Err(e) => error(reply, seq, port, msg, e),
            }
            return;
        }
        RTM_GETLINK => {
            let index = body.get(4..8).map_or(0, |b| i32::from_le_bytes(b.try_into().unwrap()));
            let a = attrs(body.get(16..).unwrap_or(&[]));
            match which(ns, index, &a) {
                Some(i) => {
                    message(reply, RTM_NEWLINK, 0, seq, port, &link_body(&i));
                    return;
                }
                None => return error(reply, seq, port, msg, ENODEV),
            }
        }
        _ => {}
    }
    let e = match ty {
        RTM_NEWLINK | RTM_SETLINK | RTM_DELLINK | RTM_NEWADDR | RTM_DELADDR | RTM_NEWROUTE | RTM_DELROUTE | RTM_NEWRULE | RTM_DELRULE => {
            if !crate::inet::cap_over(cx, CAP_NET_ADMIN, ns) { // wave16 GS
                EPERM
            } else {
                change(cx, ns, ty, flags, body)
            }
        }
        _ => EOPNOTSUPP,
    };
    // (an error always answers; success only when asked for: NLM_F_ACK)
    if e != 0 || flags & NLM_F_ACK != 0 {
        error(reply, seq, port, msg, e);
    }
}

/// An `NLMSG_ERROR` answer (`e` 0: the acknowledgement).
fn error(reply: &mut Vec<u8>, seq: u32, port: u32, msg: &[u8], e: i32) {
    let mut b = e.to_le_bytes().to_vec();
    b.extend_from_slice(&msg[..16]);
    message(reply, NLMSG_ERROR, 0, seq, port, &b);
}

fn errno(r: Result<(), i64>) -> i32 {
    r.map_or_else(|e| e as i32, |()| 0)
}

/// A change request; 0 or a negative errno.
fn change(cx: &Cx, ns: u32, ty: u16, flags: u16, body: &[u8]) -> i32 {
    match ty {
        RTM_NEWLINK | RTM_SETLINK => {
            if body.len() < 16 {
                return EINVAL;
            }
            let index = i32::from_le_bytes(body[4..8].try_into().unwrap());
            let ifi_flags = u32::from_le_bytes(body[8..12].try_into().unwrap());
            let change = u32::from_le_bytes(body[12..16].try_into().unwrap());
            let a = attrs(&body[16..]);
            let kind = find(&a, IFLA_LINKINFO).and_then(|li| find(&attrs(li), IFLA_INFO_KIND).map(cstr));
            // (w26-k: by process or by namespace descriptor; wave16 GS: CAP_NET_ADMIN over it)
            let to_ns = match target_ns(cx, &a) {
                Ok(t) => t,
                Err(e) => return e,
            };
            let existing = which(ns, index, &a);
            if existing.is_none() && flags & NLM_F_CREATE != 0 {
                // A new pair: veth (the peer's name and namespace in VETH_INFO_PEER) or epair
                let k = match kind.as_deref() {
                    Some("veth") => NETS_LINK_VETH,
                    Some("epair") => NETS_LINK_EPAIR,
                    Some("bridge") => NETS_LINK_BRIDGE, // w26-k
                    Some(_) => return EOPNOTSUPP,
                    None => return ENODEV,
                };
                let name = find(&a, IFLA_IFNAME).map(cstr).unwrap_or_default();
                let mut peer_name = String::new();
                let mut peer_ns = ns;
                if let Some(data) = find(&a, IFLA_LINKINFO).and_then(|li| find(&attrs(li), IFLA_INFO_DATA)) {
                    if let Some(p) = find(&attrs(data), VETH_INFO_PEER) {
                        // (an ifinfomsg, then the peer's attributes)
                        let pa = attrs(p.get(16..).unwrap_or(&[]));
                        peer_name = find(&pa, IFLA_IFNAME).map(cstr).unwrap_or_default();
                        // (w26-k: by process or descriptor; wave16 GS: as for the first end's)
                        match target_ns(cx, &pa) {
                            Ok(Some(n)) => peer_ns = n,
                            Ok(None) => {}
                            Err(e) => return e,
                        }
                    }
                }
                let first_ns = to_ns.unwrap_or(ns);
                return match netc::link_add(k, first_ns, &name, peer_ns, &peer_name) {
                    Ok((ia, _)) => {
                        if change & IFF_UP != 0 && ifi_flags & IFF_UP != 0 {
                            let _ = netc::link_set(first_ns, ia, 1, 1);
                        }
                        // w26-k: made as a bridge's port (review 1: a bridge that is not there
                        // takes the new link, and its peer, away again: a retry finds no
                        // name taken)
                        if let Some(m) = find(&a, IFLA_MASTER).and_then(u32_of) {
                            if let Err(e) = netc::link_set(first_ns, ia, 5, m as u64) {
                                let _ = netc::link_del(first_ns, ia);
                                return e as i32;
                            }
                        }
                        0
                    }
                    Err(e) => e as i32,
                };
            }
            let Some(i) = existing else { return ENODEV };
            // w27-m: `ip link set dev X txqueuelen N` (any link)
            if let Some(q) = find(&a, IFLA_TXQLEN).and_then(u32_of) {
                if q != i.txqlen {
                    if let Err(e) = netc::link_set(ns, i.index, 6, q as u64) {
                        return e as i32;
                    }
                }
            }
            if i.kind == NETS_LINK_LO || i.kind == NETS_LINK_ETH {
                // (the loopback and the card stay as they are; bubblewrap sets lo up)
                return 0;
            }
            if let Some(name) = find(&a, IFLA_IFNAME).map(cstr) {
                if index > 0 && name != i.name {
                    if let Err(e) = netc::link_rename(ns, i.index, &name) {
                        return e as i32;
                    }
                }
            }
            if let Some(mtu) = find(&a, IFLA_MTU).and_then(u32_of) {
                if let Err(e) = netc::link_set(ns, i.index, 4, mtu as u64) {
                    return e as i32;
                }
            }
            // w26-k: a bridge's port (0: no bridge's)
            if let Some(m) = find(&a, IFLA_MASTER).and_then(u32_of) {
                if m != i.master {
                    if let Err(e) = netc::link_set(ns, i.index, 5, m as u64) {
                        return e as i32;
                    }
                }
            }
            if change & IFF_UP != 0 || (change == 0 && ty == RTM_NEWLINK && ifi_flags & IFF_UP != 0) {
                if let Err(e) = netc::link_set(ns, i.index, 1, (ifi_flags & IFF_UP != 0) as u64) {
                    return e as i32;
                }
            }
            if let Some(to) = to_ns {
                return errno(netc::link_set(ns, i.index, 2, to as u64));
            }
            0
        }
        RTM_DELLINK => {
            let index = body.get(4..8).map_or(0, |b| i32::from_le_bytes(b.try_into().unwrap()));
            let a = attrs(body.get(16..).unwrap_or(&[]));
            match which(ns, index, &a) {
                Some(i) if i.kind == NETS_LINK_VETH || i.kind == NETS_LINK_EPAIR || i.kind == NETS_LINK_BRIDGE || i.kind == NETS_LINK_TUN || i.kind == NETS_LINK_TAP => errno(netc::link_del(ns, i.index)),
                Some(_) => EOPNOTSUPP,
                None => ENODEV,
            }
        }
        RTM_NEWADDR | RTM_DELADDR => {
            if body.len() < 8 {
                return EINVAL;
            }
            if body[0] == AF_INET6 {
                // w28-v: taken and dropped on a tun interface (no IPv6 is routed: a VPN
                // config's IPv6 address must not stop it)
                let index = u32::from_le_bytes(body[4..8].try_into().unwrap());
                return if is_tun(ns, index) { 0 } else { EOPNOTSUPP };
            }
            if body[0] != AF_INET {
                return EAFNOSUPPORT;
            }
            let prefix = body[1];
            let index = u32::from_le_bytes(body[4..8].try_into().unwrap());
            let a = attrs(&body[8..]);
            let Some(ip) = find(&a, IFA_LOCAL).or_else(|| find(&a, IFA_ADDRESS)).and_then(ip4) else { return EINVAL };
            if index == 1 {
                return 0; // the loopback's 127.0.0.1
            }
            errno(netc::address(ns, index, ip, prefix, ty == RTM_NEWADDR))
        }
        RTM_NEWROUTE | RTM_DELROUTE => {
            // w23-r: every field (metric, source, protocol, scope, type, onlink, the flags of
            // replace/append/exclusive), to net-server's routing table (or VNET's)
            // w28-v: an IPv6 route through a tun interface is taken and dropped (as its
            // addresses)
            if body.len() >= 12 && body[0] == AF_INET6 {
                let oif = crate::rtroute::attrs(&body[12..]).iter().find(|x| x.0 == crate::rtroute::RTA_OIF).and_then(|x| u32_of(x.1));
                if oif.is_some_and(|o| is_tun(ns, o)) {
                    return 0;
                }
            }
            match crate::rtroute::parse_route(body, flags) {
                Ok(r) => errno(netc::route_rec(ns, &r, ty == RTM_NEWROUTE)),
                Err(e) => e,
            }
        }
        // w28-v: `ip rule add|del` (IPv6 ones taken and dropped)
        RTM_NEWRULE | RTM_DELRULE => match crate::rtrule::parse_rule(body) {
            Ok(Some(r)) => errno(netc::rule_change(ns, &r.bytes(), ty == RTM_NEWRULE)),
            Ok(None) => 0,
            Err(e) => e,
        },
        _ => EOPNOTSUPP,
    }
}

// w28-v begin
/// Whether interface `index` of namespace `ns` is a tun or tap interface.
fn is_tun(ns: u32, index: u32) -> bool {
    netc::iflist(ns).iter().any(|i| i.index == index && (i.kind == NETS_LINK_TUN || i.kind == NETS_LINK_TAP))
}
// w28-v end
