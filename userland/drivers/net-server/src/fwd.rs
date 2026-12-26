//! # The packet path through netfilter: hooks, forwarding, NAT (w26-k)
//!
//! The stack's three meeting points with `nft/` (see `nft/path.rs` for the hooks' order):
//!
//! - [`input`]: a packet that came into the current namespace (by the card, addressed to
//!   it, or over a virtual link): prerouting, then input and the local socket, or forward,
//!   postrouting and out again;
//! - [`output`]: a local socket's packet to another host: output, the route, postrouting,
//!   out;
//! - [`gc`]: expired connections go (the timer round).
//!
//! They run only while the namespace needs them (`nft::wanted`: a base chain, tracked
//! connections, or `ip_forward` on); otherwise the stack goes its old way at no cost. The
//! loopback is not hooked (packets between a namespace's own addresses).
//!
//! **Forwarding**: a packet not ours is forwarded when the namespace has `ip_forward` on, or
//! when it came in by a port of a bridge and leaves by the same bridge (bridging, which on
//! Linux needs no `ip_forward` and, without `br_netfilter`, runs no hooks). Its TTL goes
//! down by one (a packet with TTL 1 is dropped: no ICMP "time exceeded" is sent); over a
//! card it leaves with the card's usual TTL (64), over a virtual link with its own.

use crate::net::ipv4::IpProtocol;
use crate::nft::eval::{self as ev, Env, If};
use crate::nft::path::{Packet, PathEnv};
use crate::{iface, netns, nft, nic, stack};

/// The environment the hooks ask: the current namespace's addresses, routes and ports.
pub struct StackEnv;

impl Env for StackEnv {
    fn addr_type(&self, ip: [u8; 4]) -> u32 {
        if stack::is_local(ip) {
            ev::RTN_LOCAL
        } else if ip == [255; 4] || is_card_broadcast(ip) {
            ev::RTN_BROADCAST
        } else if (224..240).contains(&ip[0]) {
            ev::RTN_MULTICAST
        } else {
            ev::RTN_UNICAST
        }
    }

    fn route_oif(&self, ip: [u8; 4]) -> Option<If> {
        route(ip, 0, [0; 4]).map(|(i, _)| i)
    }
}

impl PathEnv for StackEnv {
    fn if_addr(&self, index: u32) -> [u8; 4] {
        if let Some(c) = nic::card_of_index(index) {
            return if netns::cur() == 0 { iface::iface(c).lock().ip() } else { [0; 4] };
        }
        netns::NET.lock().links.get(&index).and_then(|l| l.addrs.first()).map_or([0; 4], |a| a.0)
    }

    fn local_port_used(&self, _ip: [u8; 4], proto: u8, port: u16) -> bool {
        stack::port_used(proto, port)
    }
}

/// Whether `ip` is the broadcast address of namespace 0's card subnets.
fn is_card_broadcast(ip: [u8; 4]) -> bool {
    netns::cur() == 0
        && (0..nic::CARDS).any(|c| {
            let i = iface::iface(c).lock();
            let (a, m) = (u32::from_be_bytes(i.ip()), u32::from_be_bytes(i.subnet_mask()));
            a != 0 && m != 0 && m != u32::MAX && u32::from_be_bytes(ip) == a | !m
        })
}

/// Where a packet leaves the current namespace.
#[derive(Clone, Copy)]
enum Hop {
    /// Over virtual link end `via` (index), to its peer end `peer` in namespace `ns`.
    Link { via: u32, peer: u32, ns: u32 },
    /// Through card `card` to next hop `next`.
    Card { card: usize, next: [u8; 4] },
    /// Through card `card`, its own choice of next hop (no route in the table).
    CardDirect { card: usize },
}

/// Interface `index` as the hooks see a virtual link: a bridge port as its bridge.
fn link_if(index: u32) -> If {
    let net = netns::NET.lock();
    let i = net.seen_on(index);
    let name = net.links.get(&i).map_or("", |l| l.name.as_str());
    If::named(i, name, 1)
}

fn card_if(c: usize) -> If {
    If::named(nic::INDEX[c], nic::NAMES[c], 1)
}

/// The interface a packet from `src` to `dst` leaves the current namespace by and the hop
/// (`oif`: a socket's bound device, 0: none). Review 1: by the source address's card's
/// routes first, as the stack's own path (`stack::send_ip_on`: `lookup_from`, `route_from`):
/// with two cards, a packet leaves by the card its source address belongs to.
fn route(dst: [u8; 4], oif: u32, src: [u8; 4]) -> Option<(If, Hop)> {
    route_m(dst, oif, src, 0, None)
}

/// w28-v: [`route`] for a packet with mark `mark` (the routing rules; a socket bound to a
/// virtual link leaves by it).
fn route_m(dst: [u8; 4], oif: u32, src: [u8; 4], mark: u32, l4: Option<(u8, u16)>) -> Option<(If, Hop)> {
    let ns = netns::cur();
    let link = match netns::bound_link(oif) {
        Some(b) => Some(b),
        None => match netns::pick(dst, src, mark, l4) {
            netns::Pick::Link(via, pns) => Some((via, pns)),
            netns::Pick::Refuse(_) => return None,
            netns::Pick::Card => None,
        },
    };
    if let Some((via, pns)) = link {
        let peer = netns::NET.lock().links.get(&via).map_or(0, |l| l.peer);
        return Some((link_if(via), Hop::Link { via, peer, ns: pns }));
    }
    if ns != 0 {
        return None;
    }
    let hit = match nic::card_of_index(oif) {
        Some(c) => iface::lookup(dst, Some(c)),
        None => iface::lookup_from(src, dst),
    };
    match hit {
        Ok(h) => Some((card_if(h.card), Hop::Card { card: h.card, next: h.next_hop })),
        Err(crate::rtable::ENETUNREACH) if oif == 0 => {
            let c = iface::route_from(src, dst);
            Some((card_if(c), Hop::CardDirect { card: c }))
        }
        Err(_) => None,
    }
}

/// Milliseconds since boot (the connection table's clock).
fn now_ms() -> u64 {
    hydra_rt::sys::uptime_ticks() * 10
}

/// Runs `f` on namespace `ns`'s state when it has hooks to run: `true` when the packet goes
/// on (no state, or no hooks: it does).
fn hooked(ns: u32, f: impl FnOnce(&mut nft::Fw) -> bool) -> bool {
    let mut m = nft::FW.lock();
    match m.get_mut(&ns) {
        Some(fw) if fw.active() => f(fw),
        _ => true,
    }
}

/// A packet that came into the current namespace by interface `iif` (a card's or a virtual
/// link's index) with TTL `ttl`.
pub fn input(src: [u8; 4], dst: [u8; 4], proto: IpProtocol, payload: &[u8], iif: u32, ttl: u8) {
    let ns = netns::cur();
    let now = now_ms();
    let in_if = match nic::card_of_index(iif) {
        Some(c) => card_if(c),
        None => link_if(iif),
    };
    let mut p = Packet { src, dst, proto: proto.as_u8(), ttl, l4: payload.to_vec(), iif: Some(in_if), ..Default::default() };
    // a bridge's ports among themselves: no `ip_forward`, no hooks, no connection, the TTL
    // kept (Linux bridges without `br_netfilter`). Review 1: decided first, on the address as
    // it came (before, a TTL of 1 and a destination NAT onto the same bridge took other ways)
    if !stack::is_local(p.dst) && p.src != [0; 4] {
        if let Some((out_if, hop)) = route(p.dst, 0, p.src) {
            if in_if.index == out_if.index && netns::NET.lock().links.get(&in_if.index).is_some_and(|l| l.kind == crate::vnet::KIND_BRIDGE) {
                let _ = transmit(&p, hop);
                return;
            }
        }
    }
    if !hooked(ns, |f| f.prerouting(&mut p, &StackEnv, now)) {
        return;
    }
    if stack::is_local(p.dst) {
        if hooked(ns, |f| f.input(&mut p, &StackEnv, now)) {
            stack::handle_ip(p.src, p.dst, IpProtocol::from_u8(p.proto), &p.l4);
        }
        return;
    }
    // (review 1: a packet that goes no further takes the connection it opened with it)
    let forget = |p: &Packet| {
        hooked(ns, |f| {
            f.forget(p);
            true
        });
    };
    if p.ttl <= 1 || p.dst == [255; 4] || (224..240).contains(&p.dst[0]) || p.src == [0; 4] || !nft::forwards(ns) {
        forget(&p);
        return;
    }
    // (w28-v review 1, K8: with the packet's protocol and port, for the kill switch's allow
    // list: a container reaches an allowed VPN server only on its port)
    let Some((out_if, hop)) = route_m(p.dst, 0, p.src, 0, netns::l4_of(p.proto, &p.l4)) else {
        forget(&p);
        return;
    };
    // (a destination translated onto a bridge's port goes the forward way, as on Linux,
    // where the translated packet is routed)
    p.ttl -= 1;
    p.oif = Some(out_if);
    // (w28-v review 1, K6: a SYN into or out of a link of a smaller MTU, a tunnel, gets an
    // MSS that fits it)
    if p.proto == 6 {
        let mtu_of = |i: u32| netns::NET.lock().links.get(&i).map(|l| l.mtu);
        let into = if let Hop::Link { via, .. } = hop { mtu_of(via) } else { None };
        let from = mtu_of(iif);
        if let Some(m) = into.into_iter().chain(from).min().filter(|&m| (68..1500).contains(&m)) {
            crate::tun::clamp_mss(&mut p.l4, (m - 40) as u16);
        }
    }
    if hooked(ns, |f| f.forward(&mut p, &StackEnv) && f.postrouting(&mut p, &StackEnv, now)) {
        let _ = transmit(&p, hop);
    }
}

/// A local socket's packet to `dst` (not ours) in a namespace whose hooks run: output,
/// route, postrouting, out (`oif`: the socket's bound device). Dropped packets and packets
/// without a route go nowhere.
/// (w27-m: `Err(EHOSTUNREACH)` when the next hop did not answer ARP, as the stack's own path)
pub fn output(src: [u8; 4], dst: [u8; 4], oif: u32, proto: IpProtocol, payload: &[u8]) -> Result<(), i64> {
    let ns = netns::cur();
    let now = now_ms();
    let mut p = Packet { src, dst, proto: proto.as_u8(), ttl: 64, l4: payload.to_vec(), mark: stack::send_mark(), ..Default::default() };
    if p.src == [0; 4] {
        // (review 1: with the socket's bound device, as the stack's own path chooses)
        p.src = stack::route_source(dst, stack::Hint { src: [0; 4], oif, mark: stack::send_mark() }).unwrap_or([0; 4]);
    }
    if !hooked(ns, |f| f.output(&mut p, &StackEnv, now)) {
        return Ok(());
    }
    // w28-v: the kill switch, for a packet leaving by a card
    let Some((out_if, hop)) = route_m(p.dst, oif, p.src, p.mark, None).filter(|(_, hop)| !matches!(hop, Hop::Card { .. } | Hop::CardDirect { .. }) || netns::card_ok(p.mark, p.dst, netns::l4_of(p.proto, &p.l4))) else {
        hooked(ns, |f| {
            f.forget(&p);
            true
        });
        return Ok(());
    };
    p.oif = Some(out_if);
    if hooked(ns, |f| f.postrouting(&mut p, &StackEnv, now)) && !transmit(&p, hop) {
        return Err(stack::EHOSTUNREACH);
    }
    Ok(())
}

/// Sends packet `p` out by `hop`: `false` when its next hop did not answer ARP (w27-m).
fn transmit(p: &Packet, hop: Hop) -> bool {
    let proto = IpProtocol::from_u8(p.proto);
    let r = match hop {
        Hop::Link { via, peer, ns } => {
            netns::link_push(ns, via, peer, p.src, p.dst, proto, &p.l4, p.ttl);
            Ok(())
        }
        Hop::Card { card, next } => iface::iface(card).lock().send_ipv4_via(p.src, p.dst, next, proto, &p.l4),
        Hop::CardDirect { card } => iface::iface(card).lock().send_ipv4(p.dst, proto, &p.l4),
    };
    !matches!(r, Err(e) if e == iface::ARP_FAILED)
}

/// Expired connections go (the timer round).
pub fn gc() {
    nft::gc(now_ms());
}


// w27-m begin (review 1): multicast, broadcast and IPv6 datagrams through the hooks
/// Whether an IPv4 multicast or broadcast packet that came in by `iif` passes the current
/// namespace's prerouting and input hooks (as Linux's `ip_local_deliver` for them; the
/// destination stays the group or broadcast address: no translation applies to it).
pub fn local_accept(src: [u8; 4], dst: [u8; 4], proto: IpProtocol, payload: &[u8], iif: u32, ttl: u8) -> bool {
    let ns = netns::cur();
    let now = now_ms();
    let in_if = match nic::card_of_index(iif) {
        Some(c) => card_if(c),
        None => link_if(iif),
    };
    let mut p = Packet { src, dst, proto: proto.as_u8(), ttl, l4: payload.to_vec(), iif: Some(in_if), ..Default::default() };
    let ok = hooked(ns, |f| f.prerouting(&mut p, &StackEnv, now)) && hooked(ns, |f| f.input(&mut p, &StackEnv, now));
    if !ok {
        // (review 2: a dropped packet takes the connection it opened with it, as `input`)
        hooked(ns, |f| {
            f.forget(&p);
            true
        });
    }
    ok
}

/// Whether an IPv6 packet (real addresses `src6`, `dst6`, stand-ins `src`, `dst` for the
/// IPv4-only expressions, next header `proto`, its transport `l4`) that came in by card `c`
/// passes the input hook of the IPv6 and inet tables of namespace 0 (`nft::eval::hook6`;
/// IPv6 is not tracked: `ct state` is always new).
#[allow(clippy::too_many_arguments)]
pub fn local_accept6(c: usize, src6: [u8; 16], dst6: [u8; 16], src: [u8; 4], dst: [u8; 4], proto: u8, l4: &[u8], hops: u8) -> bool {
    let mut m = nft::FW.lock();
    let Some(fw) = m.get_mut(&0) else { return true };
    // (review 2: the cached test, no table walk per packet without IPv6 input chains)
    if !fw.rules.on_input6() {
        return true;
    }
    let ct = ev::CtView { state: nft::expr::CT_NEW, ..Default::default() };
    let pkt = ev::Pkt { hook: nft::wire::HOOK_INPUT, src, dst, proto, ttl: hops, l4, iif: Some(card_if(c)), oif: None, mark: 0, ct, v6: Some((src6, dst6)) };
    ev::hook6(&mut fw.rules, &pkt, &StackEnv)
}
// w27-m end
