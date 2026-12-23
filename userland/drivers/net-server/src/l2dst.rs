// w26-d begin (the whole file)
//! Link-layer destinations that need no ARP (group 26-D, found by CUPS' snmp backend): a
//! broadcast (255.255.255.255, or the directed broadcast of the card's subnet) goes to the
//! Ethernet broadcast address, an IPv4 multicast group to its 01:00:5e:... address (RFC
//! 1112). Before, a send to 10.0.2.255 ARPed for that address: nobody answers, and the
//! whole server waited in `resolve_next` until the supervisor restarted it as hung. Also a
//! short memory of addresses whose ARP request went unanswered, so that repeated sends to an
//! absent host (a printer switched off) fail at once instead of stalling the server each
//! time. Pure (tested by `tests/host-w26-d`).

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
    if m != 0 && m != u32::MAX && ip != [0; 4] {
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
// w26-d end
