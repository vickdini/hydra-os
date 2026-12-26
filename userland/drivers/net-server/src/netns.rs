//! # One network stack per network namespace (wave 13, Group FX; decision 46)
//!
//! net-server keeps a TCP/IP stack per network namespace: namespace 0 (the first one) has
//! the network card, DHCP and DNS; each other namespace gets a stack of its own the first
//! time a request names it, with its own sockets, port space, loopback, links' addresses
//! and routes. **Why one server, not one per namespace:** one connection to the network
//! card, one readiness table and event ring that lx-net and the kernel already map (a
//! handle's slot is unique across namespaces), virtual links that are queue moves inside
//! one process, one restart path. The cost: the stacks share net-server's one thread.
//!
//! **How:** the current namespace's stack lives in `stack.rs`'s statics; [`enter`] swaps
//! another one in (three `mem::swap`s). Each request is answered in its namespace: the
//! creating requests carry it (`a[3] >> 32`), every other request names a handle, whose
//! namespace was noted when it was made ([`note`]). The background work (loopback, timers,
//! virtual links) visits every namespace; the card's frames are namespace 0's.
//!
//! Virtual links and routes: [`crate::vnet`]. A namespace's stack goes when the kernel says
//! the namespace is gone (`LX_NOTE_NETNS` to lx-net, which sends `MSG_NETS_NS_GONE`) and
//! its connections are done ([`doom`], [`reap`]); at
//! most `NETS_MAX_STACKS` stacks exist (a new namespace beyond them gets `ENOBUFS`), and each
//! namespace may hold `vnet::MAX_LINKS_PER_NS` link ends. The background round visits only
//! the namespaces with work (loopback, timers); the readiness round only those entered since.
//! DHCP and DNS (`MSG_NETS_DHCP`, `MSG_NETS_RESOLVE`) are namespace 0's: a name looked up from
//! another namespace is resolved through the card's network. No forwarding or NAT between
//! namespaces.

use alloc::collections::{BTreeMap, VecDeque};
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU32, Ordering};
use spin::Mutex;

use crate::net::ipv4::IpProtocol;
use crate::stack::{self, Saved};
use crate::vnet::Net;

/// The namespace whose stack is in `stack.rs`'s statics.
static CUR: AtomicU32 = AtomicU32::new(0);
/// The other namespaces' stacks.
static PARKED: Mutex<BTreeMap<u32, Saved>> = Mutex::new(BTreeMap::new());
/// The namespace of every handle not in namespace 0.
static HANDLE_NS: Mutex<BTreeMap<u32, u32>> = Mutex::new(BTreeMap::new());
/// Links and routes.
pub static NET: Mutex<Net> = Mutex::new(Net::new());
/// Packets sent over a virtual link, waiting for their namespace: `(ns, src, dst, proto,
/// payload, the link end they come in by, TTL)` (w26-k: the end and the TTL).
static INBOX: Mutex<VecDeque<(u32, [u8; 4], [u8; 4], IpProtocol, Vec<u8>, u32, u8)>> = Mutex::new(VecDeque::new());
/// Most packets waiting on virtual links.
const INBOX_MAX: usize = 4096;

/// The current namespace.
pub fn cur() -> u32 {
    CUR.load(Ordering::Relaxed)
}

/// Namespaces entered since the last [`take_touched`] (their sockets' readiness may have
/// moved): the publishing round visits only them.
static TOUCHED: Mutex<alloc::collections::BTreeSet<u32>> = Mutex::new(alloc::collections::BTreeSet::new());

/// Whether a request in namespace `ns` may go on: a known namespace, or room for one more
/// stack (`NETS_MAX_STACKS`).
pub fn admit(ns: u32) -> bool {
    if ns == 0 || ns == cur() {
        return true;
    }
    let parked = PARKED.lock();
    parked.contains_key(&ns) || parked.len() + 1 < hydra_rt::protocol::NETS_MAX_STACKS
}

/// Namespaces the kernel said are gone whose stacks still hold connections.
static DOOMED: Mutex<alloc::collections::BTreeSet<u32>> = Mutex::new(alloc::collections::BTreeSet::new());

/// Namespace `ns` is gone (`MSG_NETS_NS_GONE`): its stack and links go now if it holds
/// nothing, else at the [`reap`] after its last connection is done (a socket closed with data
/// queued still sends it, as on Linux).
pub fn doom(ns: u32) {
    if ns == 0 {
        return;
    }
    DOOMED.lock().insert(ns);
    reap(); // (MSG_NETS_NS_GONE counts as a change itself)
}

/// Drops the gone namespaces whose stacks are empty (closed connections forgotten first);
/// whether one went (wave17 GF: its links went or moved to namespace 0, a change to notify).
pub fn reap() -> bool {
    let mut any = false;
    let doomed: Vec<u32> = DOOMED.lock().iter().copied().collect();
    for ns in doomed {
        let empty = if PARKED.lock().contains_key(&ns) || cur() == ns {
            enter(ns);
            stack::forget_closed();
            let e = stack::is_empty();
            enter(0);
            e
        } else {
            true
        };
        if empty {
            DOOMED.lock().remove(&ns);
            NET.lock().ns_gone(ns);
            TUNS.lock().sweep(&NET.lock()); // w28-v
            RULES.lock().remove(&ns); // (w28-v review 1, K9: its ip rules go with it)
            drop_ns(ns);
            any = true;
        }
    }
    any
}

/// Namespace `ns`'s stack and its handles go.
fn drop_ns(ns: u32) {
    if ns == 0 {
        return;
    }
    if cur() == ns {
        enter(0);
    }
    PARKED.lock().remove(&ns);
    crate::nft::ns_gone(ns); // w26-k: its rules and connections
    crate::mcnet::ns_gone(ns); // w27-m: its multicast memberships
    HANDLE_NS.lock().retain(|_, n| *n != ns);
    TOUCHED.lock().remove(&ns);
    INBOX.lock().retain(|e| e.0 != ns);
}

/// The namespaces entered since the last call (namespace 0 always).
pub fn take_touched() -> Vec<u32> {
    let mut t = core::mem::take(&mut *TOUCHED.lock());
    t.insert(0);
    t.insert(cur());
    t.into_iter().collect()
}

/// The handles of the parked namespaces not in `visited` (their readiness words stand).
pub fn idle_handles(visited: &[u32]) -> Vec<u32> {
    // (one pass over the handle map: no per-stack lists, review: namespace 0's requests must
    // not pay per parked stack)
    HANDLE_NS.lock().iter().filter(|(_, ns)| !visited.contains(ns)).map(|(h, _)| *h).collect()
}

/// Runs `f` in namespace 0 and every namespace with work waiting (loopback packets, armed
/// timers), then goes back to namespace 0: idle stacks are not visited.
pub fn each_busy(mut f: impl FnMut(u32)) {
    let busy: Vec<u32> = PARKED.lock().iter().filter(|(_, s)| s.busy()).map(|(ns, _)| *ns).collect();
    enter(0);
    f(0);
    for ns in busy {
        enter(ns);
        f(ns);
    }
    enter(0);
}

/// Makes namespace `ns`'s stack the current one (a new one for a namespace seen first).
pub fn enter(ns: u32) {
    let old = cur();
    TOUCHED.lock().insert(ns);
    if old == ns {
        return;
    }
    let mut parked = PARKED.lock();
    let mut next = parked.remove(&ns).unwrap_or_else(|| Saved::fresh(stack::generation().wrapping_add(0x1000) & 0xF_FFFF));
    stack::swap(&mut next);
    // (`next` now holds the old namespace's stack)
    parked.insert(old, next);
    CUR.store(ns, Ordering::Relaxed);
}

/// Whether some namespace other than the current one has work waiting.
pub fn others_busy() -> bool {
    !INBOX.lock().is_empty() || PARKED.lock().values().any(|s| s.busy())
}

/// Handle `h` was made in the current namespace.
pub fn note(h: u32) {
    let ns = cur();
    let mut m = HANDLE_NS.lock();
    if ns == 0 {
        m.remove(&h);
    } else {
        m.insert(h, ns);
    }
}

/// Handle `h` is gone.
pub fn forget(h: u32) {
    HANDLE_NS.lock().remove(&h);
}

/// The namespace handle `h` was made in.
pub fn ns_of(h: u32) -> u32 {
    HANDLE_NS.lock().get(&h).copied().unwrap_or(0)
}

/// Marks the readiness slots the other namespaces' handles use (one table for all).
pub fn mark_other_slots(used: &mut [bool]) {
    for s in PARKED.lock().values() {
        for h in s.handles() {
            used[stack::slot_of(h)] = true;
        }
    }
}

/// Whether `ip` is an address of one of the current namespace's virtual links.
pub fn is_link_addr(ip: [u8; 4]) -> bool {
    NET.lock().is_addr(cur(), ip)
}

/// Whether a packet to `ip` leaves the current namespace over a virtual link.
pub fn has_link_route(ip: [u8; 4]) -> bool {
    matches!(pick(ip, [0; 4], stack::send_mark(), None), Pick::Link(..)) // w28-v: as the rules pick
}

/// The source address for `dst` when it leaves by a virtual link.
pub fn link_source(dst: [u8; 4]) -> Option<[u8; 4]> {
    // w28-v: the link the routing rules pick (a tun in table 51820, wg-quick's)
    match pick(dst, [0; 4], stack::send_mark(), None) {
        Pick::Link(via, _) => Some(link_addr(via, dst)).filter(|a| *a != [0; 4]),
        _ => None,
    }
}

/// w26-k: queues a packet sent out of link end `via` for its peer end `peer` in namespace
/// `ns` (the forwarding path: the route was chosen already).
#[allow(clippy::too_many_arguments)]
pub fn link_push(ns: u32, via: u32, peer: u32, src: [u8; 4], dst: [u8; 4], proto: IpProtocol, payload: &[u8], ttl: u8) {
    // w28-v: a tun/tap link's packets go to its program
    if NET.lock().links.get(&via).is_some_and(|l| crate::vnet::is_tun(l.kind)) {
        return link_out(via, ns, src, dst, proto, payload, ttl);
    }
    NET.lock().count(via, payload.len() + 20);
    let mut q = INBOX.lock();
    if q.len() < INBOX_MAX {
        q.push_back((ns, src, dst, proto, payload.to_vec(), peer, ttl));
    }
}

/// Delivers the packets waiting on virtual links (each in its namespace's stack; answers
/// they cause queue behind them); `true` if more wait.
pub fn deliver() -> bool {
    for _ in 0..1024 {
        let Some((ns, src, dst, proto, payload, iif, ttl)) = INBOX.lock().pop_front() else { break };
        enter(ns);
        stack::link_input(src, dst, proto, &payload, iif, ttl);
    }
    enter(0);
    !INBOX.lock().is_empty()
}

// w28-v begin: tun/tap interfaces, the routing rules, the egress policy
use crate::egress::Egress;
use crate::policy::{Found, Rules};
use crate::tun::Tuns;

/// The tun/tap interfaces and their handles.
pub static TUNS: Mutex<Tuns> = Mutex::new(Tuns::new());
/// Namespaces' routing rules (a namespace not listed has the default ones).
pub static RULES: Mutex<BTreeMap<u32, Rules>> = Mutex::new(BTreeMap::new());
/// The first namespace's egress policy (the kill switch, Tor mode).
pub static EGRESS: Mutex<Option<Egress>> = Mutex::new(None);
/// IPv4 identification of the packets handed to tun readers.
static IP_ID: core::sync::atomic::AtomicU16 = core::sync::atomic::AtomicU16::new(1);

/// Where a packet goes, as the routing rules choose.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Pick {
    /// Out of virtual link `via`, taken in namespace `ns` (a tun's: its own).
    Link(u32, u32),
    /// The cards' table decides (namespace 0; elsewhere: nowhere).
    Card,
    /// Refused (`blackhole`/`unreachable`/`prohibit` rule, or the kill switch: `EPERM`).
    Refuse(i64),
}

/// A packet's protocol and destination port (TCP, UDP), for the kill switch's allow list.
pub fn l4_of(proto: u8, payload: &[u8]) -> Option<(u8, u16)> {
    match proto {
        6 | 17 if payload.len() >= 4 => Some((proto, u16::from_be_bytes([payload[2], payload[3]]))),
        _ => Some((proto, 0)),
    }
}

/// Whether the kill switch lets a packet with `mark` to `dst` leave by a card.
pub fn card_ok(mark: u32, dst: [u8; 4], l4: Option<(u8, u16)>) -> bool {
    card_ok_in(cur(), mark, dst, l4)
}

/// Whether the kill switch lets a LAN-only packet (IPv6 link-local or multicast) of the first
/// namespace with `mark` leave by a card.
pub fn lan_ok(mark: u32, port: u16) -> bool {
    EGRESS.lock().as_ref().is_none_or(|e| e.lan_ok(mark, port))
}

fn card_ok_in(ns: u32, mark: u32, dst: [u8; 4], l4: Option<(u8, u16)>) -> bool {
    if ns != 0 {
        return true;
    }
    let (proto, port) = l4.unwrap_or((0, 0));
    EGRESS.lock().as_ref().is_none_or(|e| e.card_ok(mark, dst, proto, port))
}

/// The routing rules' choice for a packet of the current namespace from `src` (0.0.0.0:
/// not chosen yet) to `dst` with `mark`: the main table weighs the virtual links' routes
/// against the cards' (the longer prefix wins; equal: the link's, as before), numbered
/// tables hold links' routes. `l4`: the packet's protocol and port for the kill switch.
pub fn pick(dst: [u8; 4], src: [u8; 4], mark: u32, l4: Option<(u8, u16)>) -> Pick {
    pick_in(cur(), dst, src, mark, l4)
}

/// [`pick`] for namespace `ns` (not entered: `ip route get` makes no stack).
pub fn pick_in(ns: u32, dst: [u8; 4], src: [u8; 4], mark: u32, l4: Option<(u8, u16)>) -> Pick {
    // (the cards' answer first: no interface lock is taken under NET's)
    let card = if ns == 0 { crate::iface::lookup_from(src, dst).ok().map(|h| h.route.prefix) } else { None };
    let found = {
        let net = NET.lock();
        let main = |net: &Net| -> crate::policy::Answer<Pick> {
            let v = net.out_link_p(ns, dst);
            match (v, card) {
                (Some((_, _, p)), Some(c)) if c > p => Some((c, Pick::Card)),
                (Some((via, pns, p)), _) => Some((p, Pick::Link(via, pns))),
                (None, Some(c)) => Some((c, Pick::Card)),
                (None, None) => None,
            }
        };
        let rules = RULES.lock();
        match rules.get(&ns) {
            None => main(&net).map_or(Found::Nothing, |(_, p)| Found::Route(p)),
            Some(r) => r.lookup(mark, src, dst, |t| {
                if t == crate::policy::TABLE_MAIN {
                    main(&net)
                } else {
                    net.out_link_table(ns, dst, t).map(|(via, pns, p)| (p, Pick::Link(via, pns)))
                }
            }),
        }
    };
    let p = match found {
        Found::Route(p) => p,
        Found::Refused(a) => Pick::Refuse(match a {
            crate::policy::ACT_UNREACHABLE => -113,
            crate::policy::ACT_PROHIBIT => -13,
            _ => -22,
        }),
        Found::Nothing => Pick::Card,
    };
    if p == Pick::Card && ns == 0 && !card_ok_in(ns, mark, dst, l4) {
        return Pick::Refuse(-1); // EPERM: the kill switch
    }
    p
}

/// A socket bound to virtual link `oif` (`SO_BINDTODEVICE wg0`): that link, if it is one of
/// the current namespace's and up, with the namespace that takes its packets.
pub fn bound_link(oif: u32) -> Option<(u32, u32)> {
    if oif == 0 || crate::nic::card_of_index(oif).is_some() {
        return None;
    }
    let ns = cur();
    let net = NET.lock();
    let l = net.links.get(&oif).filter(|l| l.ns == ns && l.up)?;
    let pns = if crate::vnet::is_tun(l.kind) { ns } else { net.links.get(&l.peer).map_or(ns, |p| p.ns) };
    Some((oif, pns))
}

/// The source address for `dst` of a socket bound to virtual link `oif`.
pub fn bound_link_source(oif: u32, dst: [u8; 4]) -> Option<[u8; 4]> {
    let (via, _) = bound_link(oif)?;
    Some(link_addr(via, dst))
}

/// The address of link `via` for a packet to `dst` (its subnet's, else its first).
pub fn link_addr(via: u32, dst: [u8; 4]) -> [u8; 4] {
    let net = NET.lock();
    net.links.get(&via).and_then(|l| l.addrs.iter().find(|a| crate::vnet::in_net(dst, a.0, a.1)).or(l.addrs.first()).map(|a| a.0)).unwrap_or([0; 4])
}

/// Sends a packet of a socket bound to a virtual link out of it: `false` when the socket is
/// not bound to one.
pub fn link_send_bound(src: [u8; 4], dst: [u8; 4], oif: u32, proto: IpProtocol, payload: &[u8]) -> bool {
    match bound_link(oif) {
        Some((via, pns)) => {
            link_out(via, pns, src, dst, proto, payload, 64);
            true
        }
        None => false,
    }
}

/// The MTU of the route to `dst` (a link's, else 1500).
pub fn route_mtu(dst: [u8; 4], mark: u32) -> usize {
    match pick(dst, [0; 4], mark, None) {
        Pick::Link(via, _) => NET.lock().links.get(&via).map_or(1500, |l| l.mtu as usize),
        _ => 1500,
    }
}

/// Sends a packet out of virtual link `via` (chosen already): a tun/tap link's goes to its
/// program, another link's to its peer's namespace `peer_ns`.
#[allow(clippy::too_many_arguments)]
pub fn link_out(via: u32, peer_ns: u32, src: [u8; 4], dst: [u8; 4], proto: IpProtocol, payload: &[u8], ttl: u8) {
    let mut net = NET.lock();
    let Some(l) = net.links.get(&via) else { return };
    if crate::vnet::is_tun(l.kind) {
        let id = IP_ID.fetch_add(1, Ordering::Relaxed);
        let pkt = crate::tun::ipv4_packet(src, dst, proto.as_u8(), ttl, id, payload);
        TUNS.lock().push(&mut net, via, dst, pkt);
        return;
    }
    let peer = l.peer;
    net.count(via, payload.len() + 20);
    drop(net);
    let mut q = INBOX.lock();
    if q.len() < INBOX_MAX {
        q.push_back((peer_ns, src, dst, proto, payload.to_vec(), peer, ttl));
    }
}

/// Marks the readiness slots of the tun handles.
pub fn mark_tun_slots(used: &mut [bool]) {
    for &h in TUNS.lock().handles.keys() {
        used[stack::slot_of(h)] = true;
    }
}

/// The tun handles' readiness words: writable; readable while packets wait; an error once
/// their interface was deleted.
pub fn tun_readiness() -> Vec<(u32, u64)> {
    use hydra_rt::protocol::{NETS_R_ERR, NETS_R_IN, NETS_R_OUT};
    let net = NET.lock();
    let t = TUNS.lock();
    t.handles
        .iter()
        .map(|(&h, &i)| {
            let gone = !net.links.contains_key(&i);
            let r = NETS_R_OUT | if t.readable(h) { NETS_R_IN } else { 0 } | if gone { NETS_R_ERR } else { 0 };
            (h, h as u64 | r << 32)
        })
        .collect()
}

/// The program behind tun handle `h` wrote `data`: its IPv4 packets go into the link's
/// namespace (the stack's answers are sent before this returns). `Ok(length)`.
pub fn tun_write(h: u32, data: &[u8]) -> Result<usize, i64> {
    let (ns, iif, pkts) = {
        let mut net = NET.lock();
        TUNS.lock().write(&mut net, h, data)?
    };
    for p in &pkts {
        match crate::tun::parse_ipv4(p) {
            Ok(ip) if crate::tun::martian(ip.src, ip.dst) => TUNS.lock().dropped_in(iif),
            Ok(ip) => {
                enter(ns);
                // (review 2, V5: a source that is one of this namespace's own addresses is a
                // martian too, as on Linux)
                if stack::is_local(ip.src) {
                    TUNS.lock().dropped_in(iif);
                    continue;
                }
                NET.lock().count_in(iif, p.len());
                stack::link_input(ip.src, ip.dst, IpProtocol::from_u8(ip.proto), ip.payload, iif, ip.ttl);
            }
            Err(_) => TUNS.lock().dropped_in(iif),
        }
    }
    enter(0);
    Ok(data.len())
}
// w28-v end
