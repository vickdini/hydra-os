// w27-m begin (the whole file)
//! Multicast and IPv6 on the link: the glue (wave 27, group 27-M; docs/net-discovery.md).
//! The host's memberships ([`MC`], `mcast.rs`) and their IGMP/MLD reports, multicast and
//! broadcast input (UDP to every socket the rules let in, IGMP queries), multicast and
//! broadcast output with loopback to local members, and IPv6 on the link (`ip6.rs`):
//! neighbour solicitations for the card's link-local address answered, MLD queries,
//! echo requests, UDP to and from link-local and multicast addresses.

use alloc::collections::BTreeMap;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use spin::Mutex;

use crate::ip6;
use crate::mcast::{self, Group};
use crate::net::ethernet::{EtherType, EthernetFrame};
use crate::net::ipv4::{IpProtocol, Ipv4Packet};
use crate::nic;
use crate::stack::{self, Rx};

const ENODEV: i64 = -19;
const ENETUNREACH: i64 = -101;
const EMSGSIZE: i64 = -90;

/// The host's memberships (every namespace).
pub static MC: Mutex<mcast::Table> = Mutex::new(mcast::Table::new());
/// IPv6 neighbours learnt on the cards.
pub static NEIGH: Mutex<ip6::Neighbours> = Mutex::new(ip6::Neighbours::new());
/// The cards whose solicited-node group the stack joined.
static SYSTEM: [AtomicBool; nic::CARDS] = [const { AtomicBool::new(false) }; nic::CARDS];
static RNG: AtomicU32 = AtomicU32::new(0);
static IP_ID: AtomicU32 = AtomicU32::new(0x2700);

/// A random number (for report delays).
fn rand() -> u32 {
    let t = hydra_rt::sys::uptime_ticks() as u32;
    let x = RNG.fetch_add(0x9E37_79B9, Ordering::Relaxed) ^ t.wrapping_mul(2_654_435_761);
    x ^ (x >> 15)
}

/// The card's link-local IPv6 address.
pub fn link_local(c: usize) -> [u8; 16] {
    ip6::link_local(nic::mac_address(c))
}

/// Whether `ip` is the directed broadcast address of a card's subnet (namespace 0).
pub fn is_directed_broadcast(ip: [u8; 4]) -> bool {
    crate::netns::cur() == 0
        && (0..nic::CARDS).any(|c| {
            let i = crate::iface::iface(c).lock();
            let (a, m) = (u32::from_be_bytes(i.ip()), u32::from_be_bytes(i.subnet_mask()));
            a != 0 && m != 0 && m < 0xFFFF_FFFE && u32::from_be_bytes(ip) == a | !m
        })
}

/// Whether interface `ifindex` exists in namespace `ns`.
fn exists(ns: u32, ifindex: u32) -> bool {
    if ifindex == 1 {
        return true;
    }
    if ns == 0 && nic::card_of_index(ifindex).is_some_and(nic::is_present) {
        return true;
    }
    crate::netns::NET.lock().in_ns(ns).any(|l| l.index == ifindex)
}

/// The interface a membership or a send uses: `ifindex` (it must exist), else the card
/// with address `by_addr`, else the route's (the default card; `lo` without one).
/// `ENODEV` when none is found (as Linux's `ip_mc_find_dev`).
pub fn pick_interface(ns: u32, ifindex: u32, by_addr: [u8; 4], g: Group) -> Result<u32, i64> {
    if ifindex != 0 {
        return if exists(ns, ifindex) { Ok(ifindex) } else { Err(ENODEV) };
    }
    if by_addr != [0; 4] {
        if by_addr[0] == 127 {
            return Ok(1);
        }
        if ns == 0 {
            if let Some(c) = (0..nic::CARDS).find(|&c| nic::is_present(c) && crate::iface::iface(c).lock().ip() == by_addr) {
                return Ok(nic::INDEX[c]);
            }
        }
        let net = crate::netns::NET.lock();
        return net.in_ns(ns).find(|l| l.addrs.iter().any(|a| a.0 == by_addr)).map(|l| l.index).ok_or(ENODEV);
    }
    if ns == 0 {
        let card = match g {
            Group::V4(a) => crate::iface::lookup(a, None).ok().map(|h| h.card).or_else(crate::iface::default_card),
            Group::V6(_) => crate::iface::default_card(),
        };
        let card = card.or_else(|| (0..nic::CARDS).find(|&c| nic::is_present(c)));
        return Ok(card.map_or(1, |c| nic::INDEX[c]));
    }
    // (another namespace: its first link, else lo)
    Ok(crate::netns::NET.lock().in_ns(ns).next().map_or(1, |l| l.index))
}

/// A socket joined (`join`) or left group `g` on `ifindex`: the host's count of users.
pub fn host_member(ns: u32, ifindex: u32, g: Group, join: bool) {
    let now = hydra_rt::sys::uptime_ticks();
    let mut t = MC.lock();
    if join {
        t.join(ns, ifindex, g, now, rand());
    } else {
        t.leave(ns, ifindex, g, now);
    }
}

/// Namespace `ns` went: its memberships too.
pub fn ns_gone(ns: u32) {
    MC.lock().drop_ns(ns);
    TXQ.lock().retain(|&(n, _), _| n != ns);
}

/// Whether a report is waiting (the main loop's timer rate).
pub fn busy() -> bool {
    MC.lock().busy()
}

/// The reports due now go out; the cards' solicited-node groups are joined once.
pub fn tick(now: u64) {
    for c in 0..nic::CARDS {
        if nic::is_present(c) && nic::mac_address(c) != [0; 6] && !SYSTEM[c].swap(true, Ordering::AcqRel) {
            MC.lock().join(0, nic::INDEX[c], Group::V6(mcast::solicited_node(link_local(c))), now, rand());
        }
    }
    if MC.lock().next_due().is_none_or(|d| d > now) {
        return;
    }
    let outs = MC.lock().due(now, rand());
    for o in outs {
        match o {
            mcast::Out::Igmp { ifindex, dst, msg } => {
                let Some(c) = nic::card_of_index(ifindex).filter(|&c| nic::is_present(c)) else { continue };
                let src = crate::iface::iface(c).lock().ip();
                let mut p = mcast::ipv4_header(src, dst, 2, 1, 0xc0, true, msg.len(), IP_ID.fetch_add(1, Ordering::Relaxed) as u16);
                p.extend_from_slice(&msg);
                send_eth(c, Group::V4(dst).mac(), EtherType::Ipv4, &p);
            }
            mcast::Out::Mld { ifindex, dst, msg } => {
                let Some(c) = nic::card_of_index(ifindex).filter(|&c| nic::is_present(c)) else { continue };
                let src = link_local(c);
                let m = ip6::icmp6(&src, &dst, msg);
                let p = ip6::build(&src, &dst, ip6::NH_ICMPV6, 1, true, &m);
                send_eth(c, ip6::mcast_mac(&dst), EtherType::Unknown(ip6::ETHERTYPE_IPV6), &p);
            }
        }
    }
    nic::flush_all();
}

/// Sends an Ethernet frame of `ty` with `payload` to `dst` on card `c`.
fn send_eth(c: usize, dst: [u8; 6], ty: EtherType, payload: &[u8]) -> bool {
    let mut buf = [0u8; 1518];
    match EthernetFrame::serialize(dst, nic::mac_address(c), ty, payload, &mut buf) {
        Ok(n) => nic::send_frame(c, &buf[..n]).is_ok(),
        Err(_) => false,
    }
}

/// The UDP checksum of `udp` over IPv4's pseudo-header (0 sent as 0xffff).
fn udp4_checksum(src: [u8; 4], dst: [u8; 4], udp: &[u8]) -> u16 {
    let mut ph = Vec::with_capacity(12 + udp.len());
    ph.extend_from_slice(&src);
    ph.extend_from_slice(&dst);
    ph.extend_from_slice(&[0, 17]);
    ph.extend_from_slice(&(udp.len() as u16).to_be_bytes());
    ph.extend_from_slice(udp);
    match mcast::checksum(&ph) {
        0 => 0xffff,
        c => c,
    }
}

/// An IPv4 packet that is not ours arrived on card `c` (address `my_ip`, mask `mask`): a
/// multicast one of a group the card joined, or a broadcast, goes to the sockets the rules
/// let in; an IGMP query schedules reports.
pub fn input4(c: usize, ip: &Ipv4Packet, my_ip: [u8; 4], mask: [u8; 4]) {
    let ifindex = nic::INDEX[c];
    let dst = ip.dst_ip;
    let now = hydra_rt::sys::uptime_ticks();
    if mcast::is_mcast4(dst) {
        if !MC.lock().is_member(0, ifindex, Group::V4(dst)) {
            return;
        }
        match ip.protocol {
            IpProtocol::Unknown(2) => MC.lock().igmp_input(ifindex, ip.payload, now, rand()),
            IpProtocol::Udp => deliver4(ifindex, ip),
            _ => {}
        }
        return;
    }
    let (a, m) = (u32::from_be_bytes(my_ip), u32::from_be_bytes(mask));
    let directed = a != 0 && m != 0 && m < 0xFFFF_FFFE && u32::from_be_bytes(dst) == a | !m;
    if (dst == [255; 4] || directed) && ip.protocol == IpProtocol::Udp {
        deliver4(ifindex, ip);
    }
}

/// A multicast or broadcast UDP datagram to the sockets (review 1: through the
/// prerouting and input hooks when the namespace has rules, as Linux's; nothing copied
/// when no socket has the port).
fn deliver4(ifindex: u32, ip: &Ipv4Packet) {
    let Some(u) = crate::net::udp::UdpPacket::parse(ip.payload) else { return };
    if !stack::udp_port_bound(u.dst_port) {
        return;
    }
    if crate::nft::local_hooks(0) && !crate::fwd::local_accept(ip.src_ip, ip.dst_ip, ip.protocol, ip.payload, ifindex, ip.ttl) {
        return;
    }
    let rx = Rx { src: ip.src_ip, sport: u.src_port, data: u.payload.to_vec(), stamp: stack::arrival_stamp(), dst: ip.dst_ip, iif: ifindex, ttl: ip.ttl, src6: None, dst6: None };
    stack::udp_deliver(rx, u.dst_port, true);
}

/// Sends a multicast or broadcast UDP datagram of namespace `ns` (`dst` a group or a
/// broadcast address) out of interface `oif` (0: the route's) from `src` (0.0.0.0: the
/// interface's address) with TTL `ttl`; with `lp` local members get it too.
#[allow(clippy::too_many_arguments)]
pub fn send_udp4(ns: u32, oif: u32, src: [u8; 4], dst: [u8; 4], sport: u16, dport: u16, data: &[u8], ttl: u8, lp: bool) -> Result<(), i64> {
    if data.len() + 28 > 1500 {
        return Err(EMSGSIZE); // (no fragments: a datagram fits one frame)
    }
    let bcast = !mcast::is_mcast4(dst);
    let ifindex = if oif != 0 {
        if !exists(ns, oif) {
            return Err(ENODEV);
        }
        oif
    } else if src != [0; 4] && !bcast {
        pick_interface(ns, 0, src, Group::V4(dst)).or_else(|_| pick_interface(ns, 0, [0; 4], Group::V4(dst)))?
    } else if bcast && ns == 0 {
        nic::INDEX[crate::iface::route(dst)]
    } else {
        pick_interface(ns, 0, [0; 4], Group::V4(dst))?
    };
    let card = if ns == 0 { nic::card_of_index(ifindex).filter(|&c| nic::is_present(c)) } else { None };
    let src = if src != [0; 4] {
        src
    } else if let Some(c) = card {
        crate::iface::iface(c).lock().ip()
    } else if ifindex == 1 {
        [127, 0, 0, 1]
    } else {
        crate::netns::link_source(dst).unwrap_or([0; 4])
    };
    if ifindex != 1 && card.is_none() && ns == 0 {
        return Err(ENETUNREACH);
    }
    // (w28-v review 1, K7: the kill switch's LAN rule for groups and broadcasts by a card)
    if card.is_some() && !crate::netns::card_ok(stack::send_mark(), dst, Some((17, dport))) {
        return Err(-1); // EPERM
    }
    // (review 1: a multicast TTL of 0 reaches local members only, as on Linux)
    if let Some(c) = card.filter(|_| ttl != 0 || bcast) {
        let mut udp = Vec::with_capacity(8 + data.len());
        udp.extend_from_slice(&sport.to_be_bytes());
        udp.extend_from_slice(&dport.to_be_bytes());
        udp.extend_from_slice(&((8 + data.len()) as u16).to_be_bytes());
        udp.extend_from_slice(&[0, 0]);
        udp.extend_from_slice(data);
        let ck = udp4_checksum(src, dst, &udp);
        udp[6..8].copy_from_slice(&ck.to_be_bytes());
        let mut p = mcast::ipv4_header(src, dst, 17, ttl, 0, false, udp.len(), IP_ID.fetch_add(1, Ordering::Relaxed) as u16);
        p.extend_from_slice(&udp);
        let mac = if bcast { [0xff; 6] } else { Group::V4(dst).mac() };
        send_eth(c, mac, EtherType::Ipv4, &p);
        nic::flush(c);
    }
    // Loopback to local members (Linux's `ip_mc_output`: IP_MULTICAST_LOOP and the
    // interface's membership; broadcasts always)
    let member = MC.lock().is_member(ns, ifindex, Group::V4(dst));
    if lp && (bcast || member) {
        let rx = Rx { src, sport, data: data.to_vec(), stamp: stack::arrival_stamp(), dst, iif: ifindex, ttl, src6: None, dst6: None };
        stack::udp_deliver(rx, dport, true);
    }
    Ok(())
}

/// Sends a UDP datagram of namespace `ns` to IPv6 address `dst` on the link (link-local or
/// multicast) out of `oif` (0: the default card) with hop limit `hops`; with `lp`, a
/// multicast one goes to local members too. A neighbour not known yet is solicited and
/// the datagram dropped (as a lost one).
#[allow(clippy::too_many_arguments)]
pub fn send_udp6(ns: u32, oif: u32, dst: [u8; 16], sport: u16, dport: u16, data: &[u8], hops: u8, lp: bool) -> Result<(), i64> {
    if ns != 0 {
        return Err(ENETUNREACH);
    }
    if data.len() + 48 > 1500 {
        return Err(EMSGSIZE);
    }
    let ifindex = if oif != 0 { oif } else { pick_interface(0, 0, [0; 4], Group::V6(dst))? };
    // (review 2: a group on `lo`, as avahi-daemon uses it, being a loopback interface: local
    // members only, from ::1, as IPv4 groups on `lo` already were; ENETUNREACH before)
    if ifindex == 1 && dst[0] == 0xff {
        let lo6 = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
        if lp && MC.lock().is_member(0, 1, Group::V6(dst)) {
            let rx = Rx { src: stack::V6_WIRE, sport, data: data.to_vec(), stamp: stack::arrival_stamp(), dst: stack::V6_MCAST, iif: 1, ttl: hops, src6: Some(lo6), dst6: Some(dst) };
            stack::udp_deliver(rx, dport, true);
        }
        return Ok(());
    }
    let Some(c) = nic::card_of_index(ifindex).filter(|&c| nic::is_present(c)) else {
        return Err(if exists(0, ifindex) { ENETUNREACH } else { ENODEV });
    };
    // (w28-v review 1, K7: link-local and multicast IPv6 count as the LAN for the kill switch)
    if !crate::netns::lan_ok(stack::send_mark(), dport) {
        return Err(-1); // EPERM
    }
    let src = link_local(c);
    let multicast = dst[0] == 0xff;
    let udp = ip6::udp6(&src, &dst, sport, dport, data);
    let p = ip6::build(&src, &dst, ip6::NH_UDP, hops, false, &udp);
    let mac = if multicast { Some(ip6::mcast_mac(&dst)) } else { NEIGH.lock().lookup(c, &dst) };
    match mac {
        // (review 1: hop limit 0 to a group: local members only)
        Some(_) if multicast && hops == 0 => {}
        Some(m) => {
            send_eth(c, m, EtherType::Unknown(ip6::ETHERTYPE_IPV6), &p);
        }
        None => solicit(c, &dst),
    }
    nic::flush(c);
    if multicast && lp && MC.lock().is_member(0, ifindex, Group::V6(dst)) {
        let rx = Rx { src: stack::V6_WIRE, sport, data: data.to_vec(), stamp: stack::arrival_stamp(), dst: stack::V6_MCAST, iif: ifindex, ttl: hops, src6: Some(src), dst6: Some(dst) };
        stack::udp_deliver(rx, dport, true);
    }
    Ok(())
}

/// A neighbour solicitation for `target` on card `c`.
fn solicit(c: usize, target: &[u8; 16]) {
    NEIGH.lock().ask(c, *target, hydra_rt::sys::uptime_ticks());
    let src = link_local(c);
    let dst = mcast::solicited_node(*target);
    let m = ip6::icmp6(&src, &dst, ip6::ns(target, nic::mac_address(c)));
    let p = ip6::build(&src, &dst, ip6::NH_ICMPV6, 255, false, &m);
    send_eth(c, ip6::mcast_mac(&dst), EtherType::Unknown(ip6::ETHERTYPE_IPV6), &p);
}

/// An IPv6 packet arrived on card `c` from `src_mac`.
pub fn input6(c: usize, src_mac: [u8; 6], payload: &[u8]) {
    let Some(p) = ip6::parse(payload) else { return };
    let ll = link_local(c);
    let ifindex = nic::INDEX[c];
    let multicast = p.dst[0] == 0xff;
    let ours = p.dst == ll || (multicast && (p.dst == mcast::solicited_node(ll) || MC.lock().is_member(0, ifindex, Group::V6(p.dst))));
    if !ours {
        return;
    }
    let now = hydra_rt::sys::uptime_ticks();
    // (review 1: neighbours are learnt only from valid neighbour discovery, below: RFC 4861)
    match p.next {
        ip6::NH_ICMPV6 => {
            let m = p.payload;
            if m.len() < 4 || ip6::l4_checksum(&p.src, &p.dst, ip6::NH_ICMPV6, m) != 0 {
                return;
            }
            match m[0] {
                135 if p.hop_limit == 255 => {
                    let Some((target, sll)) = ip6::parse_ns(m) else { return };
                    // (review 2: the source is unicast or unspecified, RFC 4861 7.1.1)
                    if target != ll || p.src[0] == 0xff {
                        return;
                    }
                    // (a solicitation from an address with its link-layer option: the
                    // sender is a neighbour, RFC 4861 7.2.3)
                    if let (Some(mac), false) = (sll.filter(|m| m[0] & 1 == 0), p.src == [0; 16]) {
                        NEIGH.lock().learn(c, p.src, mac, now);
                    }
                    let (to, solicited) = if p.src == [0; 16] { (mcast::ALL_NODES6, false) } else { (p.src, true) };
                    let a = ip6::icmp6(&ll, &to, ip6::na(&ll, nic::mac_address(c), solicited));
                    let out = ip6::build(&ll, &to, ip6::NH_ICMPV6, 255, false, &a);
                    let mac = if to[0] == 0xff { ip6::mcast_mac(&to) } else { src_mac };
                    send_eth(c, mac, EtherType::Unknown(ip6::ETHERTYPE_IPV6), &out);
                }
                136 if p.hop_limit == 255 => {
                    // (review 1: solicited targets are learnt, a known one changes only with
                    // the override flag: RFC 4861 7.2.5)
                    if let Some((target, Some(mac))) = ip6::parse_na(m) {
                        NEIGH.lock().advert(c, target, mac, m[4] & 0x20 != 0, now);
                    }
                }
                // (review 1: a query comes from a link-local address with hop limit 1:
                // RFC 3810 5.1.14)
                130 if p.hop_limit == 1 && ip6::is_link_local(&p.src) => MC.lock().mld_input(ifindex, m, now, rand()),
                128 if p.src[0] != 0xff && p.src != [0; 16] => {
                    let mut r = m.to_vec();
                    r[0] = 129;
                    let r = ip6::icmp6(&ll, &p.src, r);
                    let out = ip6::build(&ll, &p.src, ip6::NH_ICMPV6, 64, false, &r);
                    send_eth(c, src_mac, EtherType::Unknown(ip6::ETHERTYPE_IPV6), &out);
                }
                _ => {}
            }
        }
        ip6::NH_UDP => {
            let Some((sport, dport, data)) = ip6::parse_udp6(&p.src, &p.dst, p.payload) else { return };
            if !stack::udp_port_bound(dport) {
                return;
            }
            // (review 1: the input hook of the IPv6 and inet tables first)
            let dst4 = if multicast { stack::V6_MCAST } else { stack::V6_LINKLOCAL };
            if !crate::fwd::local_accept6(c, p.src, p.dst, stack::V6_WIRE, dst4, ip6::NH_UDP, p.payload, p.hop_limit) {
                return;
            }
            let rx = Rx {
                src: stack::V6_WIRE,
                sport,
                data: data.to_vec(),
                stamp: stack::arrival_stamp(),
                dst: if multicast { stack::V6_MCAST } else { stack::V6_LINKLOCAL },
                iif: ifindex,
                ttl: p.hop_limit,
                src6: Some(p.src),
                dst6: Some(p.dst),
            };
            stack::udp_deliver(rx, dport, multicast);
        }
        _ => {}
    }
}

// ----------------------------------------------------------------------
// Transmit queue lengths (`SIOCSIFTXQLEN`, `IFLA_TXQLEN`): kept, not used for sending
// ----------------------------------------------------------------------

static TXQ: Mutex<BTreeMap<(u32, u32), u32>> = Mutex::new(BTreeMap::new());

/// Link `index` of namespace `ns`'s transmit queue length (Linux's default 1000).
pub fn txqlen(ns: u32, index: u32) -> u32 {
    TXQ.lock().get(&(ns, index)).copied().unwrap_or(1000)
}

/// Sets it (`MSG_NETS_LINK_SET` op 6): `-ENODEV` for no such link, `-EINVAL` above
/// `i32::MAX` (Linux's `dev_change_tx_queue_len` limit for an `int`).
pub fn set_txqlen(ns: u32, index: u32, v: u32) -> i64 {
    if !exists(ns, index) {
        return -19;
    }
    if v > i32::MAX as u32 {
        return -22;
    }
    TXQ.lock().insert((ns, index), v);
    0
}

/// A new link at `index` starts from the default.
pub fn txq_forget(ns: u32, index: u32) {
    TXQ.lock().remove(&(ns, index));
}
// w27-m end
