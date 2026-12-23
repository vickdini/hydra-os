//! # Netfilter: nf_tables rule sets, connection tracking, NAT and forwarding (w26-k)
//!
//! Each network namespace has its netfilter state ([`path::Fw`]): an nf_tables rule set
//! (what `nft` and iptables-nft program over `NETLINK_NETFILTER`, relayed by lx-net as
//! `MSG_NETS_NFT`), its tracked connections and its `net.ipv4.ip_forward` switch
//! (`MSG_NETS_FWD`). The packet path (`fwd.rs`) runs a namespace's hooks only while it has a
//! base chain or tracked connections: without, packets go the old way at no cost.
//!
//! - `wire.rs`: the netlink and nf_tables wire format;
//! - `expr.rs`: expressions (and the xtables matches and targets iptables-nft uses);
//! - `rules.rs`: tables, chains, rules, sets; batches, generations, dumps;
//! - `eval.rs`: a hook's chains on a packet;
//! - `ct.rs`: connections and their translations;
//! - `path.rs`: a packet's steps through the hooks.

#![allow(dead_code)] // (constants and helpers of the wire format kept for completeness)
pub mod ct;
pub mod eval;
pub mod expr;
pub mod path;
pub mod rules;
pub mod wire;

use alloc::collections::BTreeMap;
use alloc::vec::Vec;
use spin::Mutex;

pub use path::Fw;

/// Every namespace's state (a namespace with none has no rules and does not forward).
pub static FW: Mutex<BTreeMap<u32, Fw>> = Mutex::new(BTreeMap::new());

/// Whether namespace `ns` needs the hooks or forwards (the packet path's quick test).
pub fn wanted(ns: u32) -> bool {
    FW.lock().get(&ns).is_some_and(|f| f.active() || f.forward)
}

/// Whether namespace `ns`'s packets go through the hooks (a base chain, or tracked
/// connections).
pub fn hooks(ns: u32) -> bool {
    FW.lock().get(&ns).is_some_and(|f| f.active())
}

/// Whether namespace `ns` forwards.
pub fn forwards(ns: u32) -> bool {
    FW.lock().get(&ns).is_some_and(|f| f.forward)
}

/// Runs `f` on namespace `ns`'s state (made when missing).
pub fn with<R>(ns: u32, f: impl FnOnce(&mut Fw) -> R) -> R {
    let mut m = FW.lock();
    f(m.entry(ns).or_insert_with(Fw::new))
}

/// One `NETLINK_NETFILTER` datagram of namespace `ns`: the reply datagram's bytes, and
/// whether the rule set changed.
pub fn request(ns: u32, data: &[u8], who: &rules::Caller) -> (Vec<u8>, bool) {
    let mut out = Vec::new();
    // (review 1: within what the other namespaces leave of the overall budget)
    let mut m = FW.lock();
    let others: usize = m.iter().filter(|(k, _)| **k != ns).map(|(_, f)| f.rules.spent).sum();
    let f = m.entry(ns).or_insert_with(Fw::new);
    f.rules.budget = rules::MAX_COST_ALL.saturating_sub(others).clamp(1, rules::MAX_COST_NS);
    let changed = f.rules.request(data, who, &mut out);
    (out, changed)
}

/// Sets namespace `ns`'s forwarding switch; the old value.
pub fn set_forward(ns: u32, on: bool) -> bool {
    with(ns, |f| core::mem::replace(&mut f.forward, on))
}

/// Namespace `ns` is gone: its rules and connections go.
pub fn ns_gone(ns: u32) {
    FW.lock().remove(&ns);
}

/// Drops expired connections everywhere (`now`: milliseconds).
pub fn gc(now: u64) {
    for f in FW.lock().values_mut() {
        f.gc(now);
    }
}

// ----------------------------------------------------------------------
// Replies larger than lx-net's data region: kept for MSG_NETS_NFT_MORE
// ----------------------------------------------------------------------

/// Replies being fetched in parts: `(ticket, bytes)`, the newest last.
static PENDING: Mutex<Vec<(u64, Vec<u8>)>> = Mutex::new(Vec::new());
static NEXT_TICKET: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(1);
/// Most replies kept at once (the oldest goes first).
const PENDING_MAX: usize = 8;

/// Keeps `reply` for later parts: its ticket.
pub fn keep(reply: Vec<u8>) -> u64 {
    let t = NEXT_TICKET.fetch_add(1, core::sync::atomic::Ordering::Relaxed);
    let mut p = PENDING.lock();
    if p.len() >= PENDING_MAX {
        p.remove(0);
    }
    p.push((t, reply));
    t
}

/// Copies the part of kept reply `ticket` from `from` into `out` (as much as fits): how many
/// bytes; the reply goes once its end was copied. `None`: no such reply.
pub fn part(ticket: u64, from: usize, out: &mut [u8]) -> Option<usize> {
    let mut p = PENDING.lock();
    let i = p.iter().position(|(t, _)| *t == ticket)?;
    let r = &p[i].1;
    let from = from.min(r.len());
    let n = (r.len() - from).min(out.len());
    out[..n].copy_from_slice(&r[from..from + n]);
    if from + n >= r.len() {
        p.remove(i);
    }
    Some(n)
}
