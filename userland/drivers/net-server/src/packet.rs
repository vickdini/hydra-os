//! # Packet taps (wave 15, Group E): `AF_PACKET`'s half in net-server
//!
//! lx-net's `AF_PACKET` sockets each hold a tap here (`MSG_NETS_PKT_*`). Every frame the card
//! hands up ([`tap_in`], from `nic::fetch`) and every frame sent ([`tap_out`], from
//! `nic::send_frame`) is copied into the queue of each tap whose ethertype matches (3,
//! `ETH_P_ALL`: all; frames sent are seen only by those, as on Linux), with its Linux packet
//! type and arrival time. A tap's readiness word says whether frames wait; lx-net takes them
//! one by one, runs the socket's filter and fills its ring.
//!
//! wave16 GN: every card of namespace 0 is tapped; each frame carries its interface index.
//! Only namespace 0's cards are tapped (the virtual links are not). A queue holds at most
//! [`MAX_FRAMES`] frames or [`MAX_BYTES`] bytes; past that, frames are dropped and counted
//! (`PACKET_STATISTICS`).

use alloc::collections::{BTreeMap, VecDeque};
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU32, Ordering};

use spin::Mutex;

/// `ETH_P_ALL`: every frame, sent ones included.
pub const ETH_P_ALL: u16 = 3;
/// Linux packet types.
pub const PACKET_HOST: u8 = 0;
pub const PACKET_BROADCAST: u8 = 1;
pub const PACKET_MULTICAST: u8 = 2;
pub const PACKET_OTHERHOST: u8 = 3;
pub const PACKET_OUTGOING: u8 = 4;

/// Most frames one tap queues.
const MAX_FRAMES: usize = 1024;
/// Most bytes one tap queues.
const MAX_BYTES: usize = 2 << 20;

/// One tap.
struct Tap {
    /// The ethertype taken (host order; [`ETH_P_ALL`]: all; 0: none).
    proto: u16,
    /// `(frame, packet type, arrival ns, interface index)` (wave16 GN: the index).
    queue: VecDeque<(Vec<u8>, u8, u64, u32)>,
    /// Bytes queued.
    bytes: usize,
    /// Frames queued and dropped since the last [`stats`].
    queued: u32,
    dropped: u32,
}

/// The taps, by handle.
static TAPS: Mutex<BTreeMap<u32, Tap>> = Mutex::new(BTreeMap::new());
/// The tap sending right now (its own frame is not copied back to it).
static SENDING: AtomicU32 = AtomicU32::new(0);

/// Opens a tap for `proto`.
pub fn open(h: u32, proto: u16) {
    TAPS.lock().insert(h, Tap { proto, queue: VecDeque::new(), bytes: 0, queued: 0, dropped: 0 });
}

/// Whether `h` is a tap.
pub fn exists(h: u32) -> bool {
    TAPS.lock().contains_key(&h)
}

/// Sets the ethertype of tap `h`.
pub fn set_proto(h: u32, proto: u16) -> bool {
    match TAPS.lock().get_mut(&h) {
        Some(t) => {
            t.proto = proto;
            true
        }
        None => false,
    }
}

/// Closes tap `h`.
pub fn close(h: u32) {
    TAPS.lock().remove(&h);
}

/// Marks the readiness-table slots the taps use.
pub fn mark_slots(used: &mut [bool]) {
    for &h in TAPS.lock().keys() {
        used[crate::stack::slot_of(h)] = true;
    }
}

/// The readiness word of every tap: `(handle, word)` as `stack::readiness` makes them.
pub fn readiness() -> Vec<(u32, u64)> {
    use hydra_rt::protocol::{NETS_R_IN, NETS_R_OUT};
    TAPS.lock()
        .iter()
        .map(|(&h, t)| {
            let r = NETS_R_OUT | if t.queue.is_empty() { 0 } else { NETS_R_IN };
            (h, h as u64 | r << 32)
        })
        .collect()
}

/// The packet type of a received frame by its destination address.
fn kind_of(c: usize, frame: &[u8]) -> u8 {
    let dst = &frame[..6];
    if dst == [0xFF; 6] {
        PACKET_BROADCAST
    } else if dst[0] & 1 != 0 {
        PACKET_MULTICAST
    } else if dst == crate::nic::mac_address(c) {
        PACKET_HOST
    } else {
        PACKET_OTHERHOST
    }
}

fn now_ns() -> u64 {
    let (s, ns) = hydra_rt::sys::clock();
    s * 1_000_000_000 + ns as u64
}

/// Copies `frame` to the taps that take it.
fn tap(c: usize, frame: &[u8], kind: u8, skip: u32) {
    if frame.len() < 14 {
        return;
    }
    let mut taps = TAPS.lock();
    if taps.is_empty() {
        return;
    }
    let ethertype = u16::from_be_bytes([frame[12], frame[13]]);
    let stamp = now_ns();
    for (&h, t) in taps.iter_mut() {
        let wants = t.proto == ETH_P_ALL || (kind != PACKET_OUTGOING && t.proto != 0 && t.proto == ethertype);
        if !wants || h == skip {
            continue;
        }
        if t.queue.len() >= MAX_FRAMES || t.bytes + frame.len() > MAX_BYTES {
            t.dropped = t.dropped.saturating_add(1);
            continue;
        }
        t.bytes += frame.len();
        t.queued = t.queued.saturating_add(1);
        t.queue.push_back((frame.to_vec(), kind, stamp, crate::nic::INDEX[c]));
    }
}

/// A frame card `c` received.
pub fn tap_in(c: usize, frame: &[u8]) {
    if frame.len() >= 14 {
        tap(c, frame, kind_of(c, frame), 0);
    }
}

/// A frame about to be sent on card `c`.
pub fn tap_out(c: usize, frame: &[u8]) {
    tap(c, frame, PACKET_OUTGOING, SENDING.load(Ordering::Relaxed));
}

/// wave16 GN: the card a tap sends on: interface index `ifindex`, or (0) the card the
/// default route goes through (the first card when none has an address).
pub fn card_for(ifindex: u32) -> Option<usize> {
    if ifindex == 0 {
        return Some(crate::iface::default_card().unwrap_or(if crate::nic::is_present(crate::nic::ETH0) {
            crate::nic::ETH0
        } else {
            (0..crate::nic::CARDS).find(|&c| crate::nic::is_present(c)).unwrap_or(crate::nic::ETH0)
        }));
    }
    crate::nic::card_of_index(ifindex)
}

/// Sends `frame` for tap `h` on interface `ifindex` (0: see [`card_for`]): its length, or
/// a negative errno.
pub fn send(h: u32, ifindex: u32, frame: &[u8]) -> i64 {
    if !exists(h) {
        return -9; // EBADF
    }
    let Some(c) = card_for(ifindex) else { return -19 }; // ENODEV
    if !crate::nic::is_present(c) {
        return -100; // ENETDOWN
    }
    if frame.len() < 14 {
        return -22; // EINVAL
    }
    if frame.len() > 1514 {
        return -90; // EMSGSIZE
    }
    SENDING.store(h, Ordering::Relaxed);
    let r = crate::nic::send_frame(c, frame);
    SENDING.store(0, Ordering::Relaxed);
    crate::nic::flush(c);
    match r {
        Ok(()) => frame.len() as i64,
        Err(_) => -105, // ENOBUFS
    }
}

/// The next frame of tap `h` (`peek`: left queued): `Ok(None)` when none waits.
pub fn recv(h: u32, peek: bool) -> Result<Option<(Vec<u8>, u8, u64, u32)>, i64> {
    let mut taps = TAPS.lock();
    let t = taps.get_mut(&h).ok_or(-9i64)?;
    if peek {
        return Ok(t.queue.front().cloned());
    }
    let f = t.queue.pop_front();
    if let Some(f) = &f {
        t.bytes -= f.0.len();
    }
    Ok(f)
}

/// Tap `h`'s counters since the last call: `(queued, dropped)`.
pub fn stats(h: u32) -> Option<(u32, u32)> {
    let mut taps = TAPS.lock();
    let t = taps.get_mut(&h)?;
    let r = (t.queued, t.dropped);
    t.queued = 0;
    t.dropped = 0;
    Some(r)
}
