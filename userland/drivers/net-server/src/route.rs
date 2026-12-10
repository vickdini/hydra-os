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
