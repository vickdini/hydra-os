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
    NET.lock().out_link(cur(), ip).is_some()
}

/// The source address for `dst` when it leaves by a virtual link.
pub fn link_source(dst: [u8; 4]) -> Option<[u8; 4]> {
    NET.lock().source_for(cur(), dst)
}

/// Sends a packet over the virtual link its destination is routed to: `false` when none
/// is (namespace 0 then uses its card).
pub fn link_send(src: [u8; 4], dst: [u8; 4], proto: IpProtocol, payload: &[u8]) -> bool {
    let mut net = NET.lock();
    let Some((via, peer_ns)) = net.out_link(cur(), dst) else { return false };
    net.count(via, payload.len() + 20);
    let peer = net.links.get(&via).map_or(0, |l| l.peer);
    drop(net);
    let mut q = INBOX.lock();
    if q.len() < INBOX_MAX {
        q.push_back((peer_ns, src, dst, proto, payload.to_vec(), peer, 64));
    }
    true
}

/// w26-k: queues a packet sent out of link end `via` for its peer end `peer` in namespace
/// `ns` (the forwarding path: the route was chosen already).
#[allow(clippy::too_many_arguments)]
pub fn link_push(ns: u32, via: u32, peer: u32, src: [u8; 4], dst: [u8; 4], proto: IpProtocol, payload: &[u8], ttl: u8) {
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
