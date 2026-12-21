//! # net-server: the IPv4 routing table of the first namespace (w23-r)
//!
//! Pure logic (host-tested in `tests/host-w23-r`). Before wave 23 a packet's card was
//! picked by [`crate::route`] alone (a card whose subnet holds the destination, else the
//! default card) and `ip route add ... dev wlan0` failed: the cards were not links the
//! table knew. Now every packet of the first namespace goes through [`Table::lookup`]:
//!
//! - **derived routes**, made from the cards as they are ([`derived`]): each card with an
//!   address has its subnet (`proto kernel scope link src <its address>`) and, when DHCP gave
//!   a gateway, a default route (`proto dhcp`), both with the card's metric
//!   ([`card_metric`]: NetworkManager's numbers, wired 100, USB 101, Wi-Fi 600). The default
//!   route with the lowest metric among the cards with a carrier wins, which keeps wave 16's
//!   automatic switch: cable out -> `wlan0`, cable in -> `eth0`.
//! - **user routes** (`ip route add/replace/append/del`, root or `CAP_NET_ADMIN`; lx-net
//!   checks): host and prefix routes, `via` and/or `dev`, `metric`, `src`, `proto`,
//!   `scope`, `onlink`, and the types `blackhole`, `unreachable`, `prohibit`. A user may
//!   delete a derived route too; it stays hidden until the card's next lease
//!   ([`Table::lease_changed`]).
//! - **lookup**: longest prefix, then the lowest metric, then table order. A route whose card
//!   has no carrier is `linkdown` and is used only when no route with a carrier matches
//!   (Linux with `ignore_routes_with_linkdown=1`, falling back to Linux's default, which
//!   uses them). A socket bound to a device (`SO_BINDTODEVICE`, `IP_UNICAST_IF`) looks up
//!   only routes of that card ([`Table::lookup`]'s `oif`).
//! - **a card that goes** (USB adapter or Wi-Fi stick out) takes its user routes along, as
//!   Linux deletes a gone device's routes; a carrier loss only marks them `linkdown`.

use alloc::vec::Vec;

use crate::route::CardView;

pub const EPERM: i64 = -1;
pub const ENOENT: i64 = -2;
pub const ESRCH: i64 = -3;
pub const EACCES: i64 = -13;
pub const EEXIST: i64 = -17;
pub const ENODEV: i64 = -19;
pub const EINVAL: i64 = -22;
pub const ENETUNREACH: i64 = -101;
pub const EHOSTUNREACH: i64 = -113;

/// `rtm_protocol` values.
pub const RTPROT_UNSPEC: u8 = 0;
pub const RTPROT_KERNEL: u8 = 2;
pub const RTPROT_BOOT: u8 = 3;
pub const RTPROT_STATIC: u8 = 4;
pub const RTPROT_DHCP: u8 = 16;
/// `rtm_scope` values.
pub const RT_SCOPE_UNIVERSE: u8 = 0;
pub const RT_SCOPE_LINK: u8 = 253;
pub const RT_SCOPE_HOST: u8 = 254;
pub const RT_SCOPE_NOWHERE: u8 = 255;
/// `rtm_type` values.
pub const RTN_UNSPEC: u8 = 0;
pub const RTN_UNICAST: u8 = 1;
pub const RTN_BLACKHOLE: u8 = 6;
pub const RTN_UNREACHABLE: u8 = 7;
pub const RTN_PROHIBIT: u8 = 8;
/// Netlink request flags that matter to a route change.
pub const NLM_F_REPLACE: u16 = 0x100;
pub const NLM_F_EXCL: u16 = 0x200;
pub const NLM_F_CREATE: u16 = 0x400;
pub const NLM_F_APPEND: u16 = 0x800;

/// No card (`blackhole`, `unreachable`, `prohibit` routes).
pub const NO_CARD: usize = usize::MAX;

/// The metric of card `c`'s derived routes (priority order eth0, usb0, wlan0).
pub fn card_metric(c: usize) -> u32 {
    [100, 101, 600].get(c).copied().unwrap_or(700)
}

/// One route.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Route {
    /// Destination network (host bits clear) and prefix length.
    pub dst: [u8; 4],
    pub prefix: u8,
    /// Next hop (0.0.0.0: the destination is on the link).
    pub gw: [u8; 4],
    /// The card it leaves by ([`NO_CARD`] for the non-unicast types).
    pub card: usize,
    pub metric: u32,
    pub proto: u8,
    pub scope: u8,
    /// `RTN_*`.
    pub kind: u8,
    /// Preferred source (0.0.0.0: the card's address).
    pub src: [u8; 4],
    /// `onlink`: the gateway is on the link even outside the card's subnet.
    pub onlink: bool,
}

impl Default for Route {
    fn default() -> Route {
        Route { dst: [0; 4], prefix: 0, gw: [0; 4], card: NO_CARD, metric: 0, proto: RTPROT_BOOT, scope: RT_SCOPE_UNIVERSE, kind: RTN_UNICAST, src: [0; 4], onlink: false }
    }
}

/// `ip` as a number.
pub fn ip_u32(ip: [u8; 4]) -> u32 {
    u32::from_be_bytes(ip)
}

/// The mask of a prefix length.
pub fn mask(prefix: u8) -> u32 {
    if prefix == 0 {
        0
    } else {
        u32::MAX << (32 - prefix.min(32) as u32)
    }
}

/// Whether `ip` lies in `net/prefix`.
pub fn in_net(ip: [u8; 4], net: [u8; 4], prefix: u8) -> bool {
    ip_u32(ip) & mask(prefix) == ip_u32(net) & mask(prefix)
}

/// The prefix length of a netmask.
pub fn prefix_of(m: [u8; 4]) -> u8 {
    ip_u32(m).count_ones() as u8
}

impl Route {
    /// Whether `dst` is in this route's network.
    pub fn holds(&self, dst: [u8; 4]) -> bool {
        in_net(dst, self.dst, self.prefix)
    }

    /// Whether it needs a card (a unicast route).
    pub fn unicast(&self) -> bool {
        self.kind == RTN_UNICAST
    }

    /// Linux's key of a route in a table: destination, prefix, metric (`EEXIST` when taken).
    fn key(&self) -> ([u8; 4], u8, u32) {
        (self.dst, self.prefix, self.metric)
    }
}

/// The routes made from the cards (see the module comment), in card order: each card's
/// default route (if it has a gateway), then its subnet.
pub fn derived(cards: &[CardView]) -> Vec<Route> {
    let mut out = Vec::new();
    for (c, v) in cards.iter().enumerate() {
        if !v.up() {
            continue;
        }
        let metric = card_metric(c);
        if v.gateway != [0; 4] {
            out.push(Route { dst: [0; 4], prefix: 0, gw: v.gateway, card: c, metric, proto: RTPROT_DHCP, scope: RT_SCOPE_UNIVERSE, kind: RTN_UNICAST, src: v.ip, onlink: false });
        }
        let p = prefix_of(v.mask);
        let net = (ip_u32(v.ip) & mask(p)).to_be_bytes();
        out.push(Route { dst: net, prefix: p, gw: [0; 4], card: c, metric, proto: RTPROT_KERNEL, scope: RT_SCOPE_LINK, kind: RTN_UNICAST, src: v.ip, onlink: false });
    }
    out
}

/// Whether route `r`'s card is there with a carrier (non-unicast routes always are).
pub fn alive(cards: &[CardView], r: &Route) -> bool {
    !r.unicast() || cards.get(r.card).is_some_and(|v| v.present && v.link)
}

/// What a delete names (Linux's `fib_table_delete`: every field given must match; 0, or
/// [`RT_SCOPE_NOWHERE`] for the scope, matches anything).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Pattern {
    pub dst: [u8; 4],
    pub prefix: u8,
    pub gw: [u8; 4],
    pub card: Option<usize>,
    pub metric: u32,
    pub proto: u8,
    pub scope: u8,
    pub kind: u8,
    pub src: [u8; 4],
}

impl Pattern {
    fn matches(&self, r: &Route) -> bool {
        r.dst == (ip_u32(self.dst) & mask(self.prefix)).to_be_bytes()
            && r.prefix == self.prefix
            && (self.gw == [0; 4] || r.gw == self.gw)
            && self.card.is_none_or(|c| r.card == c)
            && (self.metric == 0 || r.metric == self.metric)
            && (self.proto == 0 || r.proto == self.proto)
            && (self.scope == RT_SCOPE_NOWHERE || self.scope == 0 || r.scope == self.scope)
            && (self.kind == 0 || r.kind == self.kind)
            && (self.src == [0; 4] || r.src == self.src)
    }
}

/// The result of a lookup.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Hit {
    pub card: usize,
    /// Where the frame goes on the link: the gateway, or the destination itself.
    pub next_hop: [u8; 4],
    /// The source address for the packet.
    pub src: [u8; 4],
    /// The route that matched.
    pub route: Route,
    /// It matched only among the routes without a carrier.
    pub linkdown: bool,
}

/// The table: the user's routes and the derived routes the user deleted.
#[derive(Default, Debug)]
pub struct Table {
    pub user: Vec<Route>,
    pub hidden: Vec<Route>,
}

impl Table {
    pub const fn new() -> Table {
        Table { user: Vec::new(), hidden: Vec::new() }
    }

    /// Every route, sorted as `ip route` shows them (destination, then prefix, then
    /// metric), with whether it is `linkdown`.
    pub fn routes(&self, cards: &[CardView]) -> Vec<(Route, bool)> {
        let mut all: Vec<Route> = derived(cards).into_iter().filter(|r| !self.hidden.contains(r)).collect();
        all.extend(self.user.iter().copied());
        all.sort_by_key(|r| (ip_u32(r.dst), r.prefix, r.metric));
        all.into_iter().map(|r| (r, !alive(cards, &r))).collect()
    }

    /// The card whose subnet (or one of the user's link routes) holds `gw`, among `only`
    /// (`None`: every card).
    fn gateway_card(&self, cards: &[CardView], gw: [u8; 4], only: Option<usize>) -> Option<usize> {
        let ok = |c: usize| only.is_none_or(|o| o == c);
        if let Some(c) = (0..cards.len()).find(|&c| ok(c) && cards[c].holds(gw)) {
            return Some(c);
        }
        self.user.iter().find(|r| r.unicast() && r.gw == [0; 4] && ok(r.card) && r.holds(gw)).map(|r| r.card)
    }

    /// Adds route `r` (`r.card` [`NO_CARD`]: chosen by the gateway) with the request's
    /// netlink flags. `check` false (a replay after a net-server restart): no checks of the
    /// cards (DHCP may not have answered yet).
    pub fn add(&mut self, cards: &[CardView], mut r: Route, nlflags: u16, check: bool) -> Result<(), i64> {
        if r.prefix > 32 {
            return Err(EINVAL);
        }
        if ip_u32(r.dst) & !mask(r.prefix) != 0 {
            return Err(EINVAL); // "Invalid prefix for given prefix length"
        }
        if r.unicast() {
            if r.card == NO_CARD && r.gw == [0; 4] {
                return Err(EINVAL);
            }
            if check {
                if r.card != NO_CARD && !cards.get(r.card).is_some_and(|v| v.present) {
                    return Err(ENODEV);
                }
                if r.gw != [0; 4] && !r.onlink {
                    let only = (r.card != NO_CARD).then_some(r.card);
                    match self.gateway_card(cards, r.gw, only) {
                        Some(c) => r.card = c,
                        // Linux: a device given -> "Nexthop has invalid gateway" (EINVAL);
                        // none -> "Network is unreachable"
                        None => return Err(if only.is_some() { EINVAL } else { ENETUNREACH }),
                    }
                }
                if r.src != [0; 4] && !cards.iter().any(|v| v.up() && v.ip == r.src) {
                    return Err(EINVAL); // "Invalid prefsrc address"
                }
            } else if r.card == NO_CARD {
                return Err(EINVAL);
            }
            if r.onlink && r.card == NO_CARD {
                return Err(EINVAL);
            }
        } else {
            r.card = NO_CARD;
            r.gw = [0; 4];
        }
        let derived_same: Vec<Route> = derived(cards).into_iter().filter(|d| !self.hidden.contains(d) && d.key() == r.key()).collect();
        let user_same = self.user.iter().position(|u| u.key() == r.key());
        let exists = user_same.is_some() || !derived_same.is_empty();
        if nlflags & NLM_F_REPLACE != 0 {
            if exists {
                match user_same {
                    Some(i) => self.user[i] = r,
                    None => {
                        self.hidden.push(derived_same[0]);
                        self.user.push(r);
                    }
                }
                return Ok(());
            }
            if nlflags & NLM_F_CREATE == 0 {
                return Err(ENOENT);
            }
        } else if nlflags & NLM_F_CREATE == 0 {
            return Err(ENOENT);
        } else if exists && nlflags & NLM_F_EXCL != 0 {
            return Err(EEXIST);
        } else if exists && nlflags & NLM_F_APPEND == 0 {
            // (prepend: Linux puts it first among the equal ones)
            if let Some(i) = user_same {
                self.user.insert(i, r);
                return Ok(());
            }
        }
        if self.user.contains(&r) {
            return Err(EEXIST);
        }
        self.user.push(r);
        Ok(())
    }

    /// Deletes the first route `p` names (user routes first among equals, as they sort after
    /// none of the derived ones of the same key): the deleted route, or `ESRCH`.
    pub fn del(&mut self, cards: &[CardView], p: &Pattern) -> Result<Route, i64> {
        if p.prefix > 32 {
            return Err(EINVAL);
        }
        for (r, _) in self.routes(cards) {
            if !p.matches(&r) {
                continue;
            }
            if let Some(i) = self.user.iter().position(|u| *u == r) {
                self.user.remove(i);
            } else {
                self.hidden.push(r);
            }
            return Ok(r);
        }
        Err(ESRCH)
    }

    /// Card `c` went: its user routes go, its hidden derived routes are forgotten.
    pub fn card_gone(&mut self, c: usize) {
        self.user.retain(|r| r.card != c);
        self.hidden.retain(|r| r.card != c);
    }

    /// Card `c` got a new lease (or lost it): derived routes the user deleted come back.
    pub fn lease_changed(&mut self, c: usize) {
        self.hidden.retain(|r| r.card != c);
    }

    /// The route to `dst` (see the module comment). `oif`: only routes of that card.
    /// Errors: `ENETUNREACH` (no route), `EHOSTUNREACH` (`unreachable`), `EACCES`
    /// (`prohibit`), `EINVAL` (`blackhole`, as Linux answers a send).
    pub fn lookup(&self, cards: &[CardView], dst: [u8; 4], oif: Option<usize>) -> Result<Hit, i64> {
        let all = self.routes(cards);
        let usable = |r: &Route| {
            if r.unicast() {
                // (a card needs its address: the packet's source)
                oif.is_none_or(|o| r.card == o) && cards.get(r.card).is_some_and(|v| v.present && (v.ip != [0; 4] || r.src != [0; 4]))
            } else {
                oif.is_none()
            }
        };
        for linkdown in [false, true] {
            let best = all
                .iter()
                .filter(|(r, down)| *down == linkdown && usable(r) && r.holds(dst))
                // longest prefix, then lowest metric, then the first in table order
                .min_by_key(|(r, _)| (u8::MAX - r.prefix, r.metric));
            if let Some((r, _)) = best {
                return match r.kind {
                    RTN_UNICAST => {
                        let v = &cards[r.card];
                        Ok(Hit {
                            card: r.card,
                            next_hop: if r.gw != [0; 4] { r.gw } else { dst },
                            src: if r.src != [0; 4] { r.src } else { v.ip },
                            route: *r,
                            linkdown,
                        })
                    }
                    RTN_UNREACHABLE => Err(EHOSTUNREACH),
                    RTN_PROHIBIT => Err(EACCES),
                    _ => Err(EINVAL),
                };
            }
        }
        Err(ENETUNREACH)
    }

    /// The default route in use: the lowest metric among the cards with a carrier, else
    /// among all (`None`: no default route).
    pub fn default_route(&self, cards: &[CardView]) -> Option<Route> {
        let all = self.routes(cards);
        for linkdown in [false, true] {
            let best = all.iter().filter(|(r, down)| *down == linkdown && r.prefix == 0 && r.unicast() && cards.get(r.card).is_some_and(|v| v.up())).min_by_key(|(r, _)| r.metric);
            if let Some((r, _)) = best {
                return Some(*r);
            }
        }
        None
    }

    /// The route for a packet from `src` to `dst` without a bound device: a source address of
    /// one card keeps the packet on that card when the card has a route to `dst` (wave 16's
    /// `route_from`: the gateway behind another card would drop a packet with a foreign
    /// source); else [`Table::lookup`].
    pub fn lookup_from(&self, cards: &[CardView], src: [u8; 4], dst: [u8; 4]) -> Result<Hit, i64> {
        if src != [0; 4] {
            if let Some(c) = cards.iter().position(|v| v.up() && v.ip == src) {
                if let Ok(h) = self.lookup(cards, dst, Some(c)) {
                    return Ok(Hit { src, ..h });
                }
            }
        }
        self.lookup(cards, dst, None).map(|h| if src != [0; 4] && cards.iter().any(|v| v.up() && v.ip == src) { Hit { src, ..h } } else { h })
    }
}
