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
use core::cell::RefCell;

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
    pub fn key(&self) -> ([u8; 4], u8, u32) {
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

/// A route's key ([`Route::key`]).
pub type Key = ([u8; 4], u8, u32);

/// The sorted view of the routes for one state of the cards.
type View = (Vec<CardView>, Vec<(Route, bool)>);

/// The table: the user's routes and the derived routes the user deleted.
///
/// Review 1: a user route that replaced a derived one (`ip route replace`) keeps its key
/// (`shadow`) for as long as it is there: the derived route of that key stays out even when
/// it comes back (a new lease, a replay before DHCP answered). Routes replayed for a card
/// that is not there (yet) wait in `pending` until it comes ([`Table::card_came`]) or the
/// replay's grace ends ([`Table::drop_pending`]). The sorted view is cached per state of the
/// cards (a lookup per packet).
#[derive(Default, Debug)]
pub struct Table {
    pub user: Vec<Route>,
    pub hidden: Vec<Route>,
    pub shadow: Vec<Key>,
    /// Replayed routes waiting for their card, with their request's netlink flags.
    pub pending: Vec<(Route, u16)>,
    /// Review 2: the user route the last [`Table::add`] replaced (`NLM_F_REPLACE`), for
    /// lx-net's journal (it drops that route's addition).
    pub replaced: Option<Route>,
    cache: RefCell<Option<View>>,
}

impl Table {
    pub const fn new() -> Table {
        Table { user: Vec::new(), hidden: Vec::new(), shadow: Vec::new(), pending: Vec::new(), replaced: None, cache: RefCell::new(None) }
    }

    /// The table changed: the cached view goes.
    fn touch(&mut self) {
        *self.cache.get_mut() = None;
    }

    /// The sorted view (see [`Table::routes`]), built when the cards or the table changed.
    fn with_routes<R>(&self, cards: &[CardView], f: impl FnOnce(&[(Route, bool)]) -> R) -> R {
        let mut c = self.cache.borrow_mut();
        if !c.as_ref().is_some_and(|(v, _)| v.as_slice() == cards) {
            // user routes first among equal keys (Linux: an added route goes before the
            // existing ones of its key; and a lookup takes the first)
            let mut all: Vec<Route> = self.user.clone();
            all.extend(derived(cards).into_iter().filter(|r| !self.hidden.contains(r) && !(self.shadow.contains(&r.key()) && self.user.iter().any(|u| u.key() == r.key()))));
            all.sort_by_key(|r| (ip_u32(r.dst), r.prefix, r.metric));
            *c = Some((cards.to_vec(), all.into_iter().map(|r| (r, !alive(cards, &r))).collect()));
        }
        f(&c.as_ref().unwrap().1)
    }

    /// Every route, sorted as `ip route` shows them (destination, then prefix, then
    /// metric), with whether it is `linkdown`.
    pub fn routes(&self, cards: &[CardView]) -> Vec<(Route, bool)> {
        self.with_routes(cards, |r| r.to_vec())
    }

    /// Drops the shadow of key `k` when no user route of that key is left.
    fn unshadow(&mut self, k: Key) {
        if !self.user.iter().any(|u| u.key() == k) {
            self.shadow.retain(|x| *x != k);
        }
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
    /// netlink flags: the route as kept (its card resolved). `check` false (a replay after a
    /// net-server restart): no checks of the cards (DHCP may not have answered yet); a route
    /// of a card that is not there waits in `pending`.
    pub fn add(&mut self, cards: &[CardView], r: Route, nlflags: u16, check: bool) -> Result<Route, i64> {
        self.replaced = None;
        let res = self.add_in(cards, r, nlflags, check);
        self.touch();
        res
    }

    fn add_in(&mut self, cards: &[CardView], mut r: Route, nlflags: u16, check: bool) -> Result<Route, i64> {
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
                // review 1: the source must be the route's card's own address (Linux takes
                // any local address; here a source picks its card for later packets)
                if r.src != [0; 4] && !cards.get(r.card).is_some_and(|v| v.up() && v.ip == r.src) {
                    return Err(EINVAL); // "Invalid prefsrc address"
                }
            } else {
                // a replay: a route given only `via` was journaled before its card was known
                // (review 1); the gateway's card now, if it has its lease
                if r.card == NO_CARD && r.gw != [0; 4] {
                    r.card = self.gateway_card(cards, r.gw, None).ok_or(EINVAL)?;
                }
                if r.card == NO_CARD {
                    return Err(EINVAL);
                }
                if !cards.get(r.card).is_some_and(|v| v.present) {
                    // (with its flags: a replace keeps its shadow when the card comes, review 2)
                    if !self.pending.iter().any(|p| p.0 == r) {
                        self.pending.push((r, nlflags));
                    }
                    return Ok(r);
                }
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
            if let Some(i) = user_same {
                // the first user route of the key is replaced (Linux: the first match); a
                // derived one of the key keeps its place after it
                let old = core::mem::replace(&mut self.user[i], r);
                if self.user.iter().filter(|u| **u == r).count() > 1 {
                    self.user.remove(i); // (it was there already: once is enough)
                }
                self.replaced = Some(old);
                return Ok(r);
            }
            if !exists && nlflags & NLM_F_CREATE == 0 {
                return Err(ENOENT);
            }
            // a derived route (or none) of the key: the user's takes its place; the derived
            // one stays out through the shadow while the user's is there (review 2: pushed
            // only on success)
            if !self.shadow.contains(&r.key()) {
                self.shadow.push(r.key());
            }
            if !self.user.contains(&r) {
                self.user.push(r);
            }
            return Ok(r);
        } else if nlflags & NLM_F_CREATE == 0 {
            return Err(ENOENT);
        } else if exists && nlflags & NLM_F_EXCL != 0 {
            return Err(EEXIST);
        }
        // review 2: the very same route twice is EEXIST, prepend or append (Linux)
        if self.user.contains(&r) {
            return Err(EEXIST);
        }
        if exists && nlflags & NLM_F_APPEND == 0 {
            // (prepend: Linux puts it first among the equal ones)
            if let Some(i) = user_same {
                self.user.insert(i, r);
                return Ok(r);
            }
        }
        self.user.push(r);
        Ok(r)
    }

    /// Deletes the first route `p` names (user routes first among equals, as they sort after
    /// none of the derived ones of the same key): the deleted route, or `ESRCH`.
    pub fn del(&mut self, cards: &[CardView], p: &Pattern) -> Result<Route, i64> {
        if p.prefix > 32 {
            return Err(EINVAL);
        }
        let Some(r) = self.with_routes(cards, |all| all.iter().map(|x| x.0).find(|r| p.matches(r))) else { return Err(ESRCH) };
        if let Some(i) = self.user.iter().position(|u| *u == r) {
            self.user.remove(i);
            self.unshadow(r.key());
        } else {
            self.hidden.push(r);
        }
        self.touch();
        Ok(r)
    }

    /// Card `c` went: its user routes go (and those waiting for it), its hidden derived routes
    /// are forgotten.
    pub fn card_gone(&mut self, c: usize) {
        let keys: Vec<Key> = self.user.iter().filter(|r| r.card == c).map(|r| r.key()).collect();
        self.user.retain(|r| r.card != c);
        self.hidden.retain(|r| r.card != c);
        self.pending.retain(|p| p.0.card != c);
        for k in keys {
            self.unshadow(k);
        }
        self.touch();
    }

    /// Card `c` came (`cards` with it there): the replayed routes waiting for it are added,
    /// as their requests asked (a replace with its shadow, review 2).
    pub fn card_came(&mut self, cards: &[CardView], c: usize) {
        let (now, wait): (Vec<(Route, u16)>, Vec<(Route, u16)>) = self.pending.iter().partition(|p| p.0.card == c);
        self.pending = wait;
        for (r, flags) in now {
            let _ = self.add_in(cards, r, flags, false);
        }
        self.replaced = None;
        self.touch();
    }

    /// The replay's grace ended: routes still waiting for their card are dropped (the card
    /// went while net-server was away: Linux deletes a gone device's routes). How many.
    pub fn drop_pending(&mut self) -> usize {
        let n = self.pending.len();
        self.pending.clear();
        n
    }

    /// Card `c`'s lease changed (address, mask or gateway: not a renewal of the same one):
    /// derived routes the user deleted come back.
    pub fn lease_changed(&mut self, c: usize) {
        self.hidden.retain(|r| r.card != c);
        self.touch();
    }

    /// The route to `dst` (see the module comment). `oif`: only routes of that card.
    /// Errors: `ENETUNREACH` (no route), `EHOSTUNREACH` (`unreachable`), `EACCES`
    /// (`prohibit`), `EINVAL` (`blackhole`, as Linux answers a send).
    pub fn lookup(&self, cards: &[CardView], dst: [u8; 4], oif: Option<usize>) -> Result<Hit, i64> {
        self.with_routes(cards, |all| Self::lookup_in(all, cards, dst, oif))
    }

    fn lookup_in(all: &[(Route, bool)], cards: &[CardView], dst: [u8; 4], oif: Option<usize>) -> Result<Hit, i64> {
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
        self.with_routes(cards, |all| {
            for linkdown in [false, true] {
                let best = all.iter().filter(|(r, down)| *down == linkdown && r.prefix == 0 && r.unicast() && cards.get(r.card).is_some_and(|v| v.up())).min_by_key(|(r, _)| r.metric);
                if let Some((r, _)) = best {
                    return Some(*r);
                }
            }
            None
        })
    }

    /// The route for a packet from `src` to `dst` without a bound device: a source address of
    /// one card keeps the packet on that card when the card has a route to `dst` (wave 16's
    /// `route_from`: the gateway behind another card would drop a packet with a foreign
    /// source); else [`Table::lookup`].
    pub fn lookup_from(&self, cards: &[CardView], src: [u8; 4], dst: [u8; 4]) -> Result<Hit, i64> {
        if src != [0; 4] {
            if let Some(c) = cards.iter().position(|v| v.up() && v.ip == src) {
                if let Ok(h) = self.lookup(cards, dst, Some(c)) {
                    // review 1: a card without carrier only when no other card has a live
                    // route (Linux's weak host: the source stays, the card changes)
                    match self.lookup(cards, dst, None) {
                        Ok(o) if h.linkdown && !o.linkdown => return Ok(Hit { src, ..o }),
                        _ => return Ok(Hit { src, ..h }),
                    }
                }
            }
        }
        self.lookup(cards, dst, None).map(|h| if src != [0; 4] && cards.iter().any(|v| v.up() && v.ip == src) { Hit { src, ..h } } else { h })
    }
}
