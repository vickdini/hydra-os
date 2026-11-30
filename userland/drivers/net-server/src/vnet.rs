//! # VNET: virtual links and routes between network stacks (wave 13, Group FX)
//!
//! net-server holds one TCP/IP stack per network namespace (decision 46; `stack.rs` swaps
//! them in, `main.rs` picks one per request): namespace 0 is the first one, with the network
//! card; every other namespace starts with only its loopback. This file is the part between
//! them, pure data (tested on the host, `tests/host-w13-fx`):
//!
//! - **links**: pairs of virtual interfaces (FreeBSD `epair`, Linux `veth`), each end in a
//!   namespace, with its addresses (IPv4 and a prefix length) and its up/down state. A packet
//!   sent out of one end arrives at the other end's namespace (an IP-level link: no ARP, no
//!   Ethernet header; each end has a MAC address for the tools that show one);
//! - **routes** per namespace (a destination prefix, a gateway, the link): the subnets of
//!   the addresses are routes by themselves; others (a default route) are added;
//! - the choices the stack asks for: which link a destination leaves by ([`Net::out_link`]),
//!   which addresses are ours ([`Net::is_addr`]), which source address to use.
//!
//! No forwarding between links and no NAT: a namespace answers only packets addressed to it.

use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::vec::Vec;

const EINVAL: i64 = -22;
const ENODEV: i64 = -19;
const EEXIST: i64 = -17;
const EADDRNOTAVAIL: i64 = -99;
const ESRCH: i64 = -3;

/// Interface indexes of the links start here (1 is every namespace's loopback, 2 the card).
pub const FIRST_INDEX: u32 = 10;
/// Most links.
pub const MAX_LINKS: usize = 256;
/// Most link ends in one namespace other than the first (review: one namespace, or one
/// jail, cannot take every link).
pub const MAX_LINKS_PER_NS: usize = 32;
/// Interface name length (`IFNAMSIZ`, NUL included).
pub const IFNAMSIZ: usize = 16;

/// Link kinds (`NETS_LINK_*`).
pub const KIND_EPAIR: u32 = 2;
/// A Linux `veth` pair.
pub const KIND_VETH: u32 = 3;

/// One end of a link.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Link {
    /// Interface index (unique across namespaces).
    pub index: u32,
    /// Name (`epair0a`, `veth0`, ...).
    pub name: String,
    /// The namespace it is in (0: the first).
    pub ns: u32,
    /// The other end's index.
    pub peer: u32,
    /// `KIND_*`.
    pub kind: u32,
    /// Administratively up.
    pub up: bool,
    /// MAC address (locally administered).
    pub mac: [u8; 6],
    /// IPv4 addresses with prefix lengths.
    pub addrs: Vec<([u8; 4], u8)>,
    /// MTU.
    pub mtu: u32,
    /// `(bytes, packets)` received and sent.
    pub rx: (u64, u64),
    /// See `rx`.
    pub tx: (u64, u64),
}

/// A route: packets to `dst/prefix` go to `gw` (0.0.0.0: on the link itself) out of `link`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Route {
    /// Destination network.
    pub dst: [u8; 4],
    /// Its prefix length.
    pub prefix: u8,
    /// The next hop (0.0.0.0: directly).
    pub gw: [u8; 4],
    /// The link it leaves by.
    pub link: u32,
}

/// The links and the added routes of every namespace.
#[derive(Default, Debug)]
pub struct Net {
    /// Links by index.
    pub links: BTreeMap<u32, Link>,
    /// Added routes by namespace (the address subnets are not listed here).
    pub routes: BTreeMap<u32, Vec<Route>>,
    /// Next interface index.
    next_index: u32,
    /// Next `epairN` number.
    next_epair: u32,
    /// Next `vethN` number.
    next_veth: u32,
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

impl Net {
    /// An empty table.
    pub const fn new() -> Net {
        Net { links: BTreeMap::new(), routes: BTreeMap::new(), next_index: FIRST_INDEX, next_epair: 0, next_veth: 0 }
    }

    fn name_taken(&self, ns: u32, name: &str) -> bool {
        name == "lo" || name == "lo0" || (ns == 0 && (name == "eth0" || name == "em0")) || self.links.values().any(|l| l.ns == ns && l.name == name)
    }

    /// Makes a pair: end A in namespace `ns_a` named `name_a`, end B in `ns_b` named
    /// `name_b` (empty names: `epairNa`/`epairNb`, `vethN`/`vethN+1`). Returns both indexes.
    #[allow(dead_code)] // (the host tests; net-server uses add_pair_at)
    pub fn add_pair(&mut self, kind: u32, ns_a: u32, name_a: &str, ns_b: u32, name_b: &str) -> Result<(u32, u32), i64> {
        self.add_pair_at(kind, ns_a, name_a, ns_b, name_b, 0)
    }

    /// [`Net::add_pair`] with the indexes `at` and `at + 1` (0: the next ones): lx-net's
    /// journal makes the same links again after a restart.
    pub fn add_pair_at(&mut self, kind: u32, ns_a: u32, name_a: &str, ns_b: u32, name_b: &str, at: u32) -> Result<(u32, u32), i64> {
        if at != 0 && (at < FIRST_INDEX || self.links.contains_key(&at) || self.links.contains_key(&(at + 1))) {
            return Err(EEXIST);
        }
        if kind != KIND_EPAIR && kind != KIND_VETH {
            return Err(EINVAL);
        }
        if self.links.len() + 2 > MAX_LINKS {
            return Err(-105); // ENOBUFS
        }
        let ends = |ns: u32| self.links.values().filter(|l| l.ns == ns).count();
        let need_a = if ns_a == ns_b { 2 } else { 1 };
        if (ns_a != 0 && ends(ns_a) + need_a > MAX_LINKS_PER_NS) || (ns_b != 0 && ns_b != ns_a && ends(ns_b) + 1 > MAX_LINKS_PER_NS) {
            return Err(-105);
        }
        let (na, nb) = match (name_a.is_empty(), name_b.is_empty(), kind) {
            (true, true, KIND_EPAIR) => {
                let n = self.next_epair;
                self.next_epair += 1;
                (alloc::format!("epair{}a", n), alloc::format!("epair{}b", n))
            }
            (a_empty, b_empty, _) => {
                let mut auto = || {
                    let n = self.next_veth;
                    self.next_veth += 1;
                    alloc::format!("{}{}", if kind == KIND_EPAIR { "epair" } else { "veth" }, n)
                };
                let a = if a_empty { auto() } else { String::from(name_a) };
                let b = if b_empty { auto() } else { String::from(name_b) };
                (a, b)
            }
        };
        if na.len() >= IFNAMSIZ || nb.len() >= IFNAMSIZ || na.is_empty() || nb.is_empty() {
            return Err(EINVAL);
        }
        if self.name_taken(ns_a, &na) || self.name_taken(ns_b, &nb) || (ns_a == ns_b && na == nb) {
            return Err(EEXIST);
        }
        let ia = if at != 0 { at } else { self.next_index };
        let ib = ia + 1;
        self.next_index = self.next_index.max(ia + 2);
        let mac = |i: u32| [0x02, 0x48, 0x59, (i >> 16) as u8, (i >> 8) as u8, i as u8];
        let link = |index: u32, name: String, ns: u32, peer: u32| Link { index, name, ns, peer, kind, up: false, mac: mac(index), addrs: Vec::new(), mtu: 1500, rx: (0, 0), tx: (0, 0) };
        self.links.insert(ia, link(ia, na, ns_a, ib));
        self.links.insert(ib, link(ib, nb, ns_b, ia));
        Ok((ia, ib))
    }

    /// The link `index` as namespace `ns` sees it.
    fn mine(&mut self, ns: u32, index: u32) -> Result<&mut Link, i64> {
        match self.links.get_mut(&index) {
            Some(l) if l.ns == ns => Ok(l),
            _ => Err(ENODEV),
        }
    }


    /// Up or down.
    pub fn set_up(&mut self, ns: u32, index: u32, up: bool) -> Result<(), i64> {
        self.mine(ns, index)?.up = up;
        Ok(())
    }

    /// Moves link `index` from namespace `from` (the caller's) to namespace `to`: it goes
    /// down and loses its addresses and routes, as on Linux and FreeBSD. The first
    /// namespace may also take back a link from any other (FreeBSD's `-vnet`).
    pub fn move_to(&mut self, from: u32, index: u32, to: u32) -> Result<(), i64> {
        let ok = self.links.get(&index).is_some_and(|l| l.ns == from || from == 0);
        if !ok {
            return Err(ENODEV);
        }
        let (name, old_ns) = {
            let l = &self.links[&index];
            (l.name.clone(), l.ns)
        };
        if old_ns == to {
            return Ok(());
        }
        if self.name_taken(to, &name) {
            return Err(EEXIST);
        }
        if to != 0 && self.links.values().filter(|l| l.ns == to).count() >= MAX_LINKS_PER_NS {
            return Err(-105);
        }
        let l = self.links.get_mut(&index).unwrap();
        l.ns = to;
        l.up = false;
        l.addrs.clear();
        if let Some(r) = self.routes.get_mut(&old_ns) {
            r.retain(|r| r.link != index);
        }
        Ok(())
    }

    /// Renames link `index`.
    pub fn rename(&mut self, ns: u32, index: u32, name: &str) -> Result<(), i64> {
        if name.is_empty() || name.len() >= IFNAMSIZ {
            return Err(EINVAL);
        }
        if self.links.get(&index).is_some_and(|l| l.name == name) {
            return Ok(());
        }
        if self.name_taken(ns, name) {
            return Err(EEXIST);
        }
        self.mine(ns, index)?.name = String::from(name);
        Ok(())
    }

    /// Sets the MTU.
    pub fn set_mtu(&mut self, ns: u32, index: u32, mtu: u32) -> Result<(), i64> {
        if !(68..=65535).contains(&mtu) {
            return Err(EINVAL);
        }
        self.mine(ns, index)?.mtu = mtu;
        Ok(())
    }

    /// Deletes link `index` and its peer (a pair goes as a whole).
    pub fn delete(&mut self, ns: u32, index: u32) -> Result<(), i64> {
        let peer = self.mine(ns, index)?.peer;
        for i in [index, peer] {
            if let Some(l) = self.links.remove(&i) {
                if let Some(r) = self.routes.get_mut(&l.ns) {
                    r.retain(|r| r.link != i);
                }
            }
        }
        Ok(())
    }

    /// Adds (or with `add` false removes) address `ip/prefix` on link `index`.
    pub fn address(&mut self, ns: u32, index: u32, ip: [u8; 4], prefix: u8, add: bool) -> Result<(), i64> {
        if prefix > 32 || ip == [0; 4] {
            return Err(EINVAL);
        }
        if add && self.is_addr(ns, ip) && !self.links.get(&index).is_some_and(|l| l.addrs.iter().any(|a| a.0 == ip)) {
            return Err(EEXIST);
        }
        let l = self.mine(ns, index)?;
        if add {
            match l.addrs.iter_mut().find(|a| a.0 == ip) {
                Some(a) => a.1 = prefix,
                None => {
                    if l.addrs.len() >= 8 {
                        return Err(-28); // ENOSPC
                    }
                    l.addrs.push((ip, prefix));
                }
            }
            Ok(())
        } else {
            let before = l.addrs.len();
            l.addrs.retain(|a| a.0 != ip);
            if l.addrs.len() == before {
                Err(EADDRNOTAVAIL)
            } else {
                Ok(())
            }
        }
    }

    /// Adds (or removes) route `dst/prefix` via `gw` in namespace `ns`. The gateway must be
    /// reachable on one of the namespace's links (its subnet); `link` 0 picks that link.
    pub fn route(&mut self, ns: u32, dst: [u8; 4], prefix: u8, gw: [u8; 4], link: u32, add: bool) -> Result<(), i64> {
        if prefix > 32 {
            return Err(EINVAL);
        }
        let dst = (ip_u32(dst) & mask(prefix)).to_be_bytes();
        if !add {
            let r = self.routes.entry(ns).or_default();
            let before = r.len();
            r.retain(|x| !(x.dst == dst && x.prefix == prefix && (gw == [0; 4] || x.gw == gw)));
            return if r.len() == before { Err(ESRCH) } else { Ok(()) };
        }
        let via = if link != 0 {
            match self.links.get(&link) {
                Some(l) if l.ns == ns => link,
                _ => return Err(ENODEV),
            }
        } else {
            match self.direct(ns, gw) {
                Some(l) => l,
                None => return Err(-101), // ENETUNREACH: no link reaches the gateway
            }
        };
        let r = self.routes.entry(ns).or_default();
        if r.iter().any(|x| x.dst == dst && x.prefix == prefix) {
            return Err(EEXIST);
        }
        r.push(Route { dst, prefix, gw, link: via });
        Ok(())
    }

    /// The up link of namespace `ns` whose subnet holds `ip` (longest prefix).
    pub fn direct(&self, ns: u32, ip: [u8; 4]) -> Option<u32> {
        self.links
            .values()
            .filter(|l| l.ns == ns && l.up)
            .flat_map(|l| l.addrs.iter().map(move |a| (l.index, a.0, a.1)))
            .filter(|&(_, a, p)| in_net(ip, a, p))
            .max_by_key(|&(_, _, p)| p)
            .map(|(i, _, _)| i)
    }

    /// The link a packet to `dst` leaves namespace `ns` by, and its peer's namespace: a
    /// link's own subnet, else the longest matching added route. `None`: no link route (the
    /// first namespace then uses its card).
    pub fn out_link(&self, ns: u32, dst: [u8; 4]) -> Option<(u32, u32)> {
        let via = self.direct(ns, dst).or_else(|| {
            self.routes.get(&ns)?.iter().filter(|r| in_net(dst, r.dst, r.prefix)).max_by_key(|r| r.prefix).map(|r| r.link)
        })?;
        let l = self.links.get(&via).filter(|l| l.up)?;
        let peer = self.links.get(&l.peer).filter(|p| p.up)?;
        Some((via, peer.ns))
    }

    /// Whether `ip` is an address of one of namespace `ns`'s links.
    pub fn is_addr(&self, ns: u32, ip: [u8; 4]) -> bool {
        self.links.values().any(|l| l.ns == ns && l.addrs.iter().any(|a| a.0 == ip))
    }

    /// The source address for a packet to `dst` from namespace `ns`: the address of the
    /// link it leaves by.
    pub fn source_for(&self, ns: u32, dst: [u8; 4]) -> Option<[u8; 4]> {
        let (via, _) = self.out_link(ns, dst)?;
        let l = &self.links[&via];
        l.addrs.iter().find(|a| in_net(dst, a.0, a.1)).or(l.addrs.first()).map(|a| a.0)
    }

    /// Namespace `ns`'s links, by index.
    pub fn in_ns(&self, ns: u32) -> impl Iterator<Item = &Link> {
        self.links.values().filter(move |l| l.ns == ns)
    }

    /// Counts a packet of `bytes` sent out of `via` (and received by its peer).
    pub fn count(&mut self, via: u32, bytes: usize) {
        let peer = match self.links.get_mut(&via) {
            Some(l) => {
                l.tx.0 += bytes as u64;
                l.tx.1 += 1;
                l.peer
            }
            None => return,
        };
        if let Some(p) = self.links.get_mut(&peer) {
            p.rx.0 += bytes as u64;
            p.rx.1 += 1;
        }
    }

    /// Namespace `ns` is gone: its links go back to the first namespace (down, without
    /// addresses), as Linux moves a dying namespace's physical interfaces back and FreeBSD
    /// returns a removed jail's interfaces; its routes go. (Pairs whose both ends were there
    /// are deleted.)
    pub fn ns_gone(&mut self, ns: u32) {
        if ns == 0 {
            return;
        }
        self.routes.remove(&ns);
        let gone: Vec<u32> = self.links.values().filter(|l| l.ns == ns && self.links.get(&l.peer).is_some_and(|p| p.ns == ns)).map(|l| l.index).collect();
        for i in gone {
            self.links.remove(&i);
        }
        let idx: Vec<u32> = self.links.values().filter(|l| l.ns == ns).map(|l| l.index).collect();
        for i in idx {
            let _ = self.move_to(0, i, 0);
        }
    }
}
