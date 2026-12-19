//! # net-server: the network cards, through their drivers
//!
//! net-server calls each card's driver directly (server to server) and maps its window (the
//! supervisor allows it): frames go into the window and come back out of it, never through
//! the kernel. Received frames come in batches (`MSG_NET_RECEIVE`, after the driver's
//! interrupt or doorbell was forwarded here); frames to send are queued and go in batches
//! too (`MSG_NET_TRANSMIT_BATCH`, [`flush`]): the main loop flushes after each request and
//! each round of received frames, before answering.
//!
//! wave16 GN: several cards, each with its driver's endpoint ([`ENDPOINTS`]): `eth0` (the
//! e1000 driver, [`ETH0`]) and `usb0` (the USB network class driver, [`USB0`], whose
//! adapter may come and go: [`refresh`]). Everything here takes the card's number.
//!
//! Single-threaded (the main loop): the statics need no locking beyond [`spin::Mutex`]'s
//! interior mutability.

use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use spin::Mutex;

use hydra_rt::protocol::{
    ENDPOINT_NET_DEV, MSG_NET_GET_MAC, MSG_NET_GET_STATUS, MSG_NET_RECEIVE, MSG_NET_REPLY, MSG_NET_TRANSMIT_BATCH,
};
use hydra_rt::{sys, Message, WINDOW_SIZE};

// wave16 GN begin: the cards
/// The wired card (the e1000 driver).
pub const ETH0: usize = 0;
/// The USB network adapter (usbnet-driver).
pub const USB0: usize = 1;
/// w21-w: the Wi-Fi card (the Wi-Fi driver's `ENDPOINT_WIFI_NET`; the driver may start
/// after net-server: its window is attached when it rings, [`attach`]).
pub const WLAN0: usize = 2;
/// Cards net-server knows (w21-w: `wlan0` too).
pub const CARDS: usize = 3;
/// Each card's driver endpoint.
pub const ENDPOINTS: [u32; CARDS] = [ENDPOINT_NET_DEV, hydra_rt::protocol::ENDPOINT_USB_NET, hydra_rt::protocol::ENDPOINT_WIFI_NET];
/// Each card's interface index (`lo` is 1).
pub const INDEX: [u32; CARDS] = [2, hydra_rt::protocol::NETS_USB0_INDEX, hydra_rt::protocol::NETS_WLAN0_INDEX];
/// Each card's interface name.
pub const NAMES: [&str; CARDS] = ["eth0", "usb0", "wlan0"];
/// The cards whose adapter comes and goes (all but `eth0`), and the notification bit their
/// driver's doorbell raises here.
pub const HOTPLUG: [(usize, u64); 2] = [(USB0, hydra_rt::protocol::NOTIFY_NIC2), (WLAN0, hydra_rt::protocol::NOTIFY_NIC3)];

/// The card of interface index `index` (`None`: not a card).
pub fn card_of_index(index: u32) -> Option<usize> {
    INDEX.iter().position(|&i| i == index)
}
// wave16 GN end

/// Largest frame the adapter moves.
const MAX_FRAME: usize = 2048;
/// Frames queued before [`send_frame`] flushes by itself.
const BATCH_FRAMES: usize = 96;

static PRESENT: [AtomicBool; CARDS] = [const { AtomicBool::new(false) }; CARDS];
/// wave16 GN: carrier, as the last link check saw it.
static LINK: [AtomicBool; CARDS] = [const { AtomicBool::new(false) }; CARDS];
/// The driver's window, mapped here (0: none).
static WINDOW: [AtomicU64; CARDS] = [const { AtomicU64::new(0) }; CARDS];
static MAC: [Mutex<[u8; 6]>; CARDS] = [const { Mutex::new([0; 6]) }; CARDS];
/// Frames waiting to be sent, laid out as the batch request wants them.
static TX: [Mutex<(Vec<u8>, usize)>; CARDS] = [const { Mutex::new((Vec::new(), 0)) }; CARDS];
/// Frames received and not yet handed to the stack ([`receive_one`], used while ARP waits).
static RX_QUEUE: [Mutex<Vec<Vec<u8>>>; CARDS] = [const { Mutex::new(Vec::new()) }; CARDS];

// wave16 GN begin: the adapter's state as its driver counts it
/// The driver's status word at the last check (`MSG_NET_GET_STATUS` `args[2]`: bit 0 an
/// adapter is there, bits 16..31 a count of state changes (adapter, link), bits 32..63 the
/// adapter's generation, which moves when an adapter comes or goes: a different one with the
/// adapter still there means it was replaced between two checks).
static WORD: [AtomicU64; CARDS] = [const { AtomicU64::new(0) }; CARDS];
/// Status requests in a row the driver did not answer.
static FAILS: [AtomicU32; CARDS] = [const { AtomicU32::new(0) }; CARDS];
/// A received batch carried another status word (`MSG_NET_RECEIVE` `args[2]`): check now.
static RECHECK: [AtomicBool; CARDS] = [const { AtomicBool::new(false) }; CARDS];
/// A request that uses the window went unanswered in time: the driver may still be working
/// there, so the window is not used until a later request was answered ([`window_ready`]).
static STALE: [AtomicBool; CARDS] = [const { AtomicBool::new(false) }; CARDS];
/// Deadline of the window requests of a card that comes and goes (ticks): net-server never
/// waits long on a USB adapter's driver (the wired card's requests have none, as before).
const USB_DEADLINE: u64 = 100;
/// Unanswered status requests in a row after which the adapter counts as gone (a driver
/// that is busy or restarting misses one or two: its adapter and lease stay).
pub const FAIL_LIMIT: u32 = 3;

/// Whether card `c`'s state should be asked for now (a received batch said it changed).
pub fn recheck_wanted(c: usize) -> bool {
    RECHECK[c].swap(false, Ordering::AcqRel)
}

/// Whether card `c`'s last status request went unanswered.
pub fn failing(c: usize) -> bool {
    FAILS[c].load(Ordering::Acquire) != 0
}
// wave16 GN end

/// Traffic counters per card: packets received, bytes received, packets sent, bytes sent;
/// receive requests made and frames they returned.
pub static PACKETS_RX: [AtomicU64; CARDS] = [const { AtomicU64::new(0) }; CARDS];
pub static BYTES_RX: [AtomicU64; CARDS] = [const { AtomicU64::new(0) }; CARDS];
pub static PACKETS_TX: [AtomicU64; CARDS] = [const { AtomicU64::new(0) }; CARDS];
pub static BYTES_TX: [AtomicU64; CARDS] = [const { AtomicU64::new(0) }; CARDS];
pub static RECV_CALLS: [AtomicU64; CARDS] = [const { AtomicU64::new(0) }; CARDS];
pub static RECV_FRAMES: [AtomicU64; CARDS] = [const { AtomicU64::new(0) }; CARDS];

/// Calls card `c`'s driver.
fn request(c: usize, label: u32, args: [u64; 4]) -> Result<Message, &'static str> {
    request_within(c, label, args, 0)
}

/// [`request`] with a deadline (`ticks`, 0: none); wave16 GN: for status requests, which
/// use no window.
fn request_within(c: usize, label: u32, args: [u64; 4], ticks: u64) -> Result<Message, &'static str> {
    match sys::svc_call(ENDPOINTS[c], Message::new(label as u64, args), ticks) {
        Ok(r) if r.label == MSG_NET_REPLY as u64 && (r.args[0] as i64) >= 0 => Ok(r),
        Ok(_) => Err("the network driver reported an error"),
        Err(_) => Err("the network driver is not running"),
    }
}

// wave16 GN begin
/// Whether card `c`'s window may be used: after a request that timed out, a status request
/// (which uses no window) must be answered first. The driver serves one request at a time,
/// so the old one is over then.
fn window_ready(c: usize) -> bool {
    if !STALE[c].load(Ordering::Acquire) {
        return true;
    }
    match sys::svc_call(ENDPOINTS[c], Message::new(MSG_NET_GET_STATUS as u64, [0; 4]), 20) {
        Ok(_) => {
            STALE[c].store(false, Ordering::Release);
            true
        }
        Err(_) => false,
    }
}

/// A request that uses card `c`'s window: the wired card's as before, an adapter's with a
/// deadline (a timeout marks the window stale).
fn window_request(c: usize, label: u32, args: [u64; 4]) -> Result<Message, &'static str> {
    if c == ETH0 {
        return request(c, label, args);
    }
    match sys::svc_call(ENDPOINTS[c], Message::new(label as u64, args), USB_DEADLINE) {
        Ok(r) if r.label == MSG_NET_REPLY as u64 && (r.args[0] as i64) >= 0 => Ok(r),
        Ok(_) => Err("the network driver reported an error"),
        Err(e) => {
            if e == -110 {
                STALE[c].store(true, Ordering::Release); // ETIMEDOUT
            }
            Err("the network driver did not answer")
        }
    }
}
// wave16 GN end

/// Card `c`'s driver's window.
fn window(c: usize) -> Option<&'static mut [u8]> {
    let w = WINDOW[c].load(Ordering::Acquire);
    (w != 0).then(|| unsafe { core::slice::from_raw_parts_mut(w as *mut u8, WINDOW_SIZE) })
}

/// Maps card `c`'s driver's window (once).
///
/// # Errors
/// If the driver does not run or refuses.
pub fn attach(c: usize) -> Result<(), &'static str> {
    if WINDOW[c].load(Ordering::Acquire) == 0 {
        let w = sys::svc_attach(ENDPOINTS[c]).map_err(|_| "cannot map the network driver's window")?;
        WINDOW[c].store(w, Ordering::Release);
    }
    Ok(())
}

/// Whether card `c`'s driver was attached (it may get an adapter later: `usb0`).
pub fn attached(c: usize) -> bool {
    WINDOW[c].load(Ordering::Acquire) != 0
}

/// Learns card `c`'s MAC address and marks it present.
fn learn_mac(c: usize) -> Result<(), &'static str> {
    let r = request(c, MSG_NET_GET_MAC, [0; 4])?;
    let lo = (r.args[1] as u32).to_le_bytes();
    let hi = (r.args[2] as u16).to_le_bytes();
    *MAC[c].lock() = [lo[0], lo[1], lo[2], lo[3], hi[0], hi[1]];
    PRESENT[c].store(true, Ordering::Release);
    Ok(())
}

/// Maps card `c`'s driver's window and learns the MAC address (a card that is always there).
///
/// # Errors
/// If the driver does not run or refuses.
pub fn init(c: usize) -> Result<(), &'static str> {
    attach(c)?;
    learn_mac(c)
}

// wave16 GN begin
/// What [`refresh`] saw change.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Change {
    Nothing,
    /// The adapter came (its MAC learnt).
    Came,
    /// The adapter went.
    Went,
}

/// Asks card `c`'s driver whether its adapter is there (`usb0`: `MSG_NET_GET_STATUS`
/// `args[2]` bit 0) and its link; returns what changed. A driver that does not answer keeps
/// the state it had until [`FAIL_LIMIT`] requests in a row went unanswered (then: no
/// adapter). An adapter replaced between two checks (the generation moved) goes, and comes
/// again at the next check (wanted at once: [`recheck_wanted`]).
pub fn refresh(c: usize) -> Change {
    if !attached(c) {
        return Change::Nothing;
    }
    let was = is_present(c);
    let (present, link) = match request_within(c, MSG_NET_GET_STATUS, [0; 4], 100) {
        Ok(r) => {
            FAILS[c].store(0, Ordering::Release);
            let old = WORD[c].swap(r.args[2], Ordering::AcqRel);
            let present = r.args[2] & 1 != 0;
            if was && present && r.args[2] >> 32 != old >> 32 {
                RECHECK[c].store(true, Ordering::Release);
                (false, false)
            } else {
                (present, r.args[1] != 0)
            }
        }
        Err(_) => {
            let f = FAILS[c].fetch_add(1, Ordering::AcqRel) + 1;
            if f < FAIL_LIMIT || !was {
                return Change::Nothing;
            }
            FAILS[c].store(0, Ordering::Release);
            (false, false)
        }
    };
    LINK[c].store(present && link, Ordering::Release);
    match (was, present) {
        (false, true) => {
            if learn_mac(c).is_ok() {
                Change::Came
            } else {
                // (asked again at the next check, which comes soon while this counts)
                FAILS[c].store(1, Ordering::Release);
                Change::Nothing
            }
        }
        (true, false) => {
            PRESENT[c].store(false, Ordering::Release);
            RX_QUEUE[c].lock().clear();
            *TX[c].lock() = (Vec::new(), 0);
            Change::Went
        }
        _ => Change::Nothing,
    }
}

/// Whether any card is up.
pub fn any_present() -> bool {
    (0..CARDS).any(is_present)
}

/// Carrier of card `c` at the last check.
pub fn link(c: usize) -> bool {
    LINK[c].load(Ordering::Acquire)
}
// wave16 GN end

/// Whether card `c` and its driver are up.
pub fn is_present(c: usize) -> bool {
    PRESENT[c].load(Ordering::Acquire)
}

/// Card `c`'s MAC address (zeros without one).
pub fn mac_address(c: usize) -> [u8; 6] {
    *MAC[c].lock()
}

/// Whether card `c` has a carrier link (asks the driver; no answer: no carrier).
pub fn is_link_up(c: usize) -> bool {
    link_status(c).unwrap_or(false)
}

/// wave17 GF: card `c`'s carrier as its driver answers (`None`: no answer, the carrier
/// seen before stays, as [`refresh`] does: one lost poll is no link flap).
pub fn link_status(c: usize) -> Option<bool> {
    let up = if is_present(c) { request(c, MSG_NET_GET_STATUS, [0; 4]).ok()?.args[1] != 0 } else { false };
    LINK[c].store(up, Ordering::Release);
    Some(up)
}

/// Queues a frame to send on card `c` ([`flush`] sends the queue).
///
/// # Errors
/// If there is no card or the frame is too long.
pub fn send_frame(c: usize, frame: &[u8]) -> Result<(), &'static str> {
    if !is_present(c) {
        return Err("no network card");
    }
    if frame.is_empty() || frame.len() > MAX_FRAME {
        return Err("Packet exceeds max transmission buffer size (2048 bytes)");
    }
    crate::packet::tap_out(c, frame); // wave15 GE: AF_PACKET taps (ETH_P_ALL)
    let full = {
        let mut tx = TX[c].lock();
        tx.0.extend_from_slice(&(frame.len() as u16).to_le_bytes());
        tx.0.extend_from_slice(frame);
        tx.1 += 1;
        tx.1 >= BATCH_FRAMES || tx.0.len() + 2 + MAX_FRAME > WINDOW_SIZE
    };
    if full {
        flush(c);
    }
    Ok(())
}

/// wave16 GN: sends every card's queued frames.
pub fn flush_all() {
    for c in 0..CARDS {
        flush(c);
    }
}

/// Sends card `c`'s queued frames in one request to its driver.
pub fn flush(c: usize) {
    let (bytes, count) = {
        let mut tx = TX[c].lock();
        if tx.1 == 0 {
            return;
        }
        let count = tx.1;
        tx.1 = 0;
        (core::mem::take(&mut tx.0), count)
    };
    let Some(w) = window(c) else { return };
    if !window_ready(c) {
        return; // (the driver is busy: the frames are dropped, as by a full ring)
    }
    w[..bytes.len()].copy_from_slice(&bytes);
    let sent = match window_request(c, MSG_NET_TRANSMIT_BATCH, [count as u64, 0, 0, 0]) {
        Ok(r) => r.args[1] as usize,
        Err(_) => 0,
    };
    PACKETS_TX[c].fetch_add(sent as u64, Ordering::Relaxed);
    BYTES_TX[c].fetch_add((bytes.len() - 2 * count) as u64, Ordering::Relaxed);
    // Reuse the buffer
    let mut tx = TX[c].lock();
    if tx.0.is_empty() {
        tx.0 = bytes;
        tx.0.clear();
    }
}

/// Fetches a batch of received frames from card `c`'s driver into its queue.
fn fetch(c: usize) -> usize {
    flush(c); // the window is about to be overwritten
    if !window_ready(c) {
        return 0;
    }
    let Ok(r) = window_request(c, MSG_NET_RECEIVE, [0; 4]) else { return 0 };
    let count = r.args[1] as usize;
    // wave16 GN: an adapter that comes and goes sends its status word with each batch
    if c != ETH0 && r.args[2] != WORD[c].load(Ordering::Acquire) {
        RECHECK[c].store(true, Ordering::Release);
    }
    RECV_CALLS[c].fetch_add(1, Ordering::Relaxed);
    RECV_FRAMES[c].fetch_add(count as u64, Ordering::Relaxed);
    let Some(w) = window(c) else { return 0 };
    let mut q = RX_QUEUE[c].lock();
    let mut at = 0;
    for _ in 0..count {
        if at + 2 > WINDOW_SIZE {
            break;
        }
        let len = u16::from_le_bytes([w[at], w[at + 1]]) as usize;
        if at + 2 + len > WINDOW_SIZE {
            break;
        }
        crate::packet::tap_in(c, &w[at + 2..at + 2 + len]); // wave15 GE: AF_PACKET taps
        q.push(w[at + 2..at + 2 + len].to_vec());
        at += 2 + len;
        PACKETS_RX[c].fetch_add(1, Ordering::Relaxed);
        BYTES_RX[c].fetch_add(len as u64, Ordering::Relaxed);
    }
    count
}

/// Hands every frame card `c`'s driver has (one batch) to `handle`; returns how many. The
/// frames are copied out of the window first: `handle` may send (and so flush) meanwhile.
pub fn receive_frames(c: usize, mut handle: impl FnMut(&[u8])) -> usize {
    if !is_present(c) {
        return 0;
    }
    if RX_QUEUE[c].lock().is_empty() {
        fetch(c);
    }
    let frames = core::mem::take(&mut *RX_QUEUE[c].lock());
    for f in &frames {
        handle(f);
    }
    frames.len()
}

/// Takes the next frame card `c` received into `out` (fetching a batch when none waits): for
/// the ARP wait, which polls.
pub fn receive_one(c: usize, out: &mut [u8]) -> Option<usize> {
    if !is_present(c) {
        return None;
    }
    if RX_QUEUE[c].lock().is_empty() {
        fetch(c);
    }
    let mut q = RX_QUEUE[c].lock();
    if q.is_empty() {
        return None;
    }
    let f = q.remove(0);
    let len = f.len().min(out.len());
    out[..len].copy_from_slice(&f[..len]);
    Some(len)
}
