// w26-d begin (the whole file)
//! Link-layer destinations that need no ARP (group 26-D, found by CUPS' snmp backend): a
//! broadcast (255.255.255.255, or the directed broadcast of the card's subnet) goes to the
//! Ethernet broadcast address, an IPv4 multicast group to its 01:00:5e:... address (RFC
//! 1112). Before, a send to 10.0.2.255 ARPed for that address: nobody answers, and the
//! whole server waited in `resolve_next` until the supervisor restarted it as hung. Also a
//! short memory of addresses whose ARP request went unanswered, so that repeated sends to an
//! absent host (a printer switched off) fail at once instead of stalling the server each
//! time. Review 1: no wait at all: a frame for an address not resolved yet waits in
//! [`ArpPending`] while the request is out (the server goes on), and goes when the answer
//! comes. Pure (tested by `tests/host-w26-d`).

use alloc::collections::VecDeque;
use alloc::vec::Vec;

/// The Ethernet destination of IPv4 `dst` sent on a card with address `ip` and mask `mask`
/// when it is a broadcast or multicast, else `None` (ARP decides).
pub fn fixed_mac(ip: [u8; 4], mask: [u8; 4], dst: [u8; 4]) -> Option<[u8; 6]> {
    if dst == [255, 255, 255, 255] {
        return Some([0xFF; 6]);
    }
    if (224..=239).contains(&dst[0]) {
        return Some([0x01, 0x00, 0x5E, dst[1] & 0x7F, dst[2], dst[3]]);
    }
    let m = u32::from_be_bytes(mask);
    // (a /31 has no broadcast address, RFC 3021: both are hosts; a /32 has no peers)
    if m != 0 && m < 0xFFFF_FFFE && ip != [0; 4] {
        let (a, d) = (u32::from_be_bytes(ip), u32::from_be_bytes(dst));
        if a & m == d & m && d | m == u32::MAX {
            return Some([0xFF; 6]);
        }
    }
    None
}

/// Addresses whose ARP request went unanswered, kept this many ticks (2 s).
pub const NEG_TICKS: u64 = 200;
/// How many are kept.
pub const NEG_SLOTS: usize = 16;

/// The unanswered ARP requests: `(card, address, until tick)`.
pub struct ArpMisses {
    slots: [(usize, [u8; 4], u64); NEG_SLOTS],
}

impl ArpMisses {
    pub const fn new() -> Self {
        ArpMisses { slots: [(0, [0; 4], 0); NEG_SLOTS] }
    }

    /// Whether `ip` on `card` went unanswered less than [`NEG_TICKS`] ago.
    pub fn recent(&self, card: usize, ip: [u8; 4], now: u64) -> bool {
        self.slots.iter().any(|&(c, a, until)| c == card && a == ip && now < until)
    }

    /// Notes an unanswered request (the oldest slot is reused).
    pub fn note(&mut self, card: usize, ip: [u8; 4], now: u64) {
        let i = self.slots.iter().position(|&(c, a, _)| c == card && a == ip).unwrap_or_else(|| {
            let mut best = 0;
            for (k, s) in self.slots.iter().enumerate() {
                if s.2 < self.slots[best].2 {
                    best = k;
                }
            }
            best
        });
        self.slots[i] = (card, ip, now + NEG_TICKS);
    }

    /// An answer came (or the address was learnt): forgotten.
    pub fn clear(&mut self, card: usize, ip: [u8; 4]) {
        for s in self.slots.iter_mut() {
            if s.0 == card && s.1 == ip {
                *s = (0, [0; 4], 0);
            }
        }
    }
}
/// How long a request waits for its answer (1 s), and how often it is sent again meanwhile.
pub const ARP_WAIT: u64 = 100;
pub const ARP_RETRY: u64 = 30;
/// Addresses waiting at once, and frames kept for each (as Linux's few per neighbour; the
/// oldest go first).
pub const PEND_SLOTS: usize = 8;
pub const PEND_FRAMES: usize = 3;

struct Waiting {
    card: usize,
    ip: [u8; 4],
    since: u64,
    sent: u64,
    /// The request frame (sent again every [`ARP_RETRY`]).
    request: Vec<u8>,
    /// Ethernet frames whose destination (bytes 0..6) is filled in at the answer.
    frames: VecDeque<Vec<u8>>,
}

/// What [`ArpPending::queue`] did with a frame.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Queued {
    /// Kept; the request goes out now.
    Request,
    /// Kept; a request is out already.
    Waiting,
    /// Not kept: every slot holds a younger wait.
    Full,
}

/// Frames waiting for an ARP answer.
pub struct ArpPending {
    list: Vec<Waiting>,
}

/// What [`ArpPending::tick`] found: requests to send again, and addresses that did not
/// answer in time (their frames dropped).
pub struct Due {
    pub resend: Vec<(usize, Vec<u8>)>,
    pub expired: Vec<(usize, [u8; 4])>,
}

impl ArpPending {
    pub const fn new() -> Self {
        ArpPending { list: Vec::new() }
    }

    /// Keeps `frame` for `ip` on `card`: [`Queued::Request`] when the request (`request`) must
    /// go out now (none is out for it yet), [`Queued::Waiting`] when one is. With every slot
    /// taken, a wait older than [`ARP_RETRY`] makes room (never `keep`'s, the gateway's);
    /// with none that old the new frame is refused ([`Queued::Full`]): a scan of many absent
    /// addresses cannot push out the waits that matter.
    pub fn queue(&mut self, card: usize, ip: [u8; 4], frame: Vec<u8>, request: &[u8], now: u64, keep: [u8; 4]) -> Queued {
        if let Some(w) = self.list.iter_mut().find(|w| w.card == card && w.ip == ip) {
            if w.frames.len() >= PEND_FRAMES {
                w.frames.pop_front();
            }
            w.frames.push_back(frame);
            return Queued::Waiting;
        }
        if self.list.len() >= PEND_SLOTS {
            let old = (0..self.list.len()).filter(|&i| self.list[i].ip != keep && now >= self.list[i].since + ARP_RETRY).min_by_key(|&i| self.list[i].since);
            match old {
                Some(i) => {
                    self.list.remove(i);
                }
                None => return Queued::Full,
            }
        }
        let mut frames = VecDeque::new();
        frames.push_back(frame);
        self.list.push(Waiting { card, ip, since: now, sent: now, request: request.to_vec(), frames });
        Queued::Request
    }

    /// `ip` on `card` answered with `mac` (a reply, or a request of its own): its frames, with
    /// their destination filled in, to send now.
    pub fn answered(&mut self, card: usize, ip: [u8; 4], mac: [u8; 6]) -> Vec<Vec<u8>> {
        let Some(i) = self.list.iter().position(|w| w.card == card && w.ip == ip) else { return Vec::new() };
        let w = self.list.remove(i);
        w.frames
            .into_iter()
            .map(|mut f| {
                if f.len() >= 6 {
                    f[..6].copy_from_slice(&mac);
                }
                f
            })
            .collect()
    }

    /// Whether `ip` on `card` waits for an answer.
    #[allow(dead_code)] // (tests)
    pub fn waiting(&self, card: usize, ip: [u8; 4]) -> bool {
        self.list.iter().any(|w| w.card == card && w.ip == ip)
    }

    /// Whether anything waits (the main loop then looks again soon).
    pub fn busy(&self) -> bool {
        !self.list.is_empty()
    }

    /// A card went: its waits end.
    pub fn forget_card(&mut self, card: usize) {
        self.list.retain(|w| w.card != card);
    }

    /// Requests due again, and the waits that ran out (noted as misses by the caller).
    pub fn tick(&mut self, now: u64) -> Due {
        let mut due = Due { resend: Vec::new(), expired: Vec::new() };
        self.list.retain_mut(|w| {
            if now >= w.since + ARP_WAIT {
                due.expired.push((w.card, w.ip));
                return false;
            }
            if now >= w.sent + ARP_RETRY {
                w.sent = now;
                due.resend.push((w.card, w.request.clone()));
            }
            true
        });
        due
    }
}
// w26-d end
