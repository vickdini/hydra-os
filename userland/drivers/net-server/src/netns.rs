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
//! Virtual links and routes: [`crate::vnet`]. Not yet: a namespace's stack is not freed
//! when the namespace dies (it is empty once its sockets close); no forwarding or NAT
//! between namespaces.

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
/// Packets sent over a virtual link, waiting for their namespace: `(ns, src, dst, proto, payload)`.
static INBOX: Mutex<VecDeque<(u32, [u8; 4], [u8; 4], IpProtocol, Vec<u8>)>> = Mutex::new(VecDeque::new());
/// Most packets waiting on virtual links.
const INBOX_MAX: usize = 4096;

/// The current namespace.
pub fn cur() -> u32 {
    CUR.load(Ordering::Relaxed)
}

/// Makes namespace `ns`'s stack the current one (a new one for a namespace seen first).
pub fn enter(ns: u32) {
    let old = cur();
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

/// Every namespace that has a stack.
pub fn all() -> Vec<u32> {
    let mut v: Vec<u32> = PARKED.lock().keys().copied().collect();
    v.push(cur());
    v.sort_unstable();
    v.dedup();
    v
}

/// Runs `f` in every namespace's stack, then goes back to namespace 0.
pub fn each(mut f: impl FnMut(u32)) {
    for ns in all() {
        enter(ns);
        f(ns);
    }
    enter(0);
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
    drop(net);
    let mut q = INBOX.lock();
    if q.len() < INBOX_MAX {
        q.push_back((peer_ns, src, dst, proto, payload.to_vec()));
    }
    true
}

/// Delivers the packets waiting on virtual links (each in its namespace's stack; answers
/// they cause queue behind them); `true` if more wait.
pub fn deliver() -> bool {
    for _ in 0..1024 {
        let Some((ns, src, dst, proto, payload)) = INBOX.lock().pop_front() else { break };
        enter(ns);
        stack::link_input(src, dst, proto, &payload);
    }
    enter(0);
    !INBOX.lock().is_empty()
}
