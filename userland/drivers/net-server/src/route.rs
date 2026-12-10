//! # net-server: which card a packet leaves by (wave16 GN)
//!
//! Pure logic (host-tested in `tests/host-w16-n`): given what each card looks like
//! ([`CardView`], in priority order: wired, USB, later Wi-Fi), [`route`] picks the card for a
//! destination: a card whose subnet holds it, else the default card ([`default_card`]): the
//! first card in priority order that has an address, a carrier and a gateway; else the first
//! with an address and a carrier; else the first with an address. `None`: no card has an
//! address (the caller then keeps the single-card behaviour: the first card).

/// What routing needs to know of one card.
#[derive(Clone, Copy, Default, Debug, PartialEq, Eq)]
pub struct CardView {
    /// The adapter is there.
    pub present: bool,
    /// Carrier.
    pub link: bool,
    pub ip: [u8; 4],
    pub mask: [u8; 4],
    pub gateway: [u8; 4],
}

impl CardView {
    /// Present with an address (DHCP done).
    pub fn up(&self) -> bool {
        self.present && self.ip != [0; 4]
    }

    /// Whether `dst` is in this card's subnet.
    pub fn holds(&self, dst: [u8; 4]) -> bool {
        self.up() && (0..4).all(|i| self.ip[i] & self.mask[i] == dst[i] & self.mask[i])
    }
}

/// The card the default route goes through (see the module comment).
pub fn default_card(cards: &[CardView]) -> Option<usize> {
    let pick = |f: &dyn Fn(&CardView) -> bool| cards.iter().position(|c| c.up() && f(c));
    pick(&|c| c.link && c.gateway != [0; 4]).or_else(|| pick(&|c| c.link)).or_else(|| pick(&|_| true))
}

/// The card a packet to `dst` leaves by.
pub fn route(cards: &[CardView], dst: [u8; 4]) -> Option<usize> {
    cards.iter().position(|c| c.link && c.holds(dst)).or_else(|| cards.iter().position(|c| c.holds(dst))).or_else(|| default_card(cards))
}

/// The card a packet from `src` to `dst` leaves by: a source address that is one card's
/// (a socket bound to it, or answering what came in on it) keeps the packet on that card,
/// as Linux's source-based choice for bound sockets does (the gateway behind another card
/// would drop a packet with a foreign source); else [`route`].
pub fn route_from(cards: &[CardView], src: [u8; 4], dst: [u8; 4]) -> Option<usize> {
    if src != [0; 4] {
        if let Some(c) = cards.iter().position(|c| c.up() && c.ip == src) {
            return Some(c);
        }
    }
    route(cards, dst)
}

/// The DNS server to ask: the primary card's, else (none there) the wired card's.
pub fn dns_choice(primary: [u8; 4], wired: [u8; 4]) -> [u8; 4] {
    if primary == [0; 4] { wired } else { primary }
}

/// The card a DHCP request without a card goes to: the first card (priority order) that is
/// present without an address, else `primary`.
pub fn dhcp_card(cards: &[CardView], primary: usize) -> usize {
    cards.iter().position(|c| c.present && c.ip == [0; 4]).unwrap_or(primary)
}
