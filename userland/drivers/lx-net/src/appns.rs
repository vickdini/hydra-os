// SPDX-License-Identifier: GPL-3.0-only
// w29-p begin (the whole file)
//! # Per-app tunnels: Tor for one network namespace (wave 29, group 29-P; docs/vpn.md)
//!
//! A per-app tunnel is a network namespace of its own (`hydra-vpn tunnel up NAME ...`): the
//! programs bound to it run there and have no other way out. A WireGuard or OpenVPN tunnel's
//! interface is moved into the namespace, so it needs nothing here. A **Tor** tunnel's
//! namespace has only a veth pair to the first namespace, where a Tor of its own listens on
//! the first namespace's end (`TransPort`, `DNSPort`); lx-net then makes every TCP
//! connection of the namespace to that `TransPort` instead, as Tor mode does for the first
//! namespace (`tun::tor_target`), and keeps the original destination for Tor's
//! `SO_ORIGINAL_DST`.
//!
//! The redirection is set from inside the namespace by root of the first user namespace
//! (`hydra-vpnctl nsredir IP:PORT`, the private ioctl `HYDRA_TUNSETNSREDIR` on
//! `/dev/net/tun`), forgotten when the namespace goes (`LX_NOTE_NETNS`). Not kept over an
//! lx-net restart: the namespace then has no route but the veth's /30 and its programs get
//! no network (fails closed) until `hydra-vpn tunnel up` sets it again.
//!
//! Pure logic (no locks, no IPC) so the host tests compile it (`tests/host-w29-p`).

use alloc::collections::{BTreeMap, VecDeque};

/// Most namespaces with a redirection.
pub const MAX_REDIR: usize = 64;
/// Most original destinations kept.
pub const MAX_ORIG: usize = 4096;

/// The TCP redirections of namespaces other than the first.
#[derive(Default)]
pub struct Redirs {
    map: BTreeMap<u32, ([u8; 4], u16)>,
}

impl Redirs {
    pub const fn new() -> Self {
        Redirs { map: BTreeMap::new() }
    }

    /// Sets (port 0: clears) namespace `ns`'s redirection to `ip:port`. `EINVAL` for the
    /// first namespace, a zero, loopback, multicast or broadcast address; `ENOSPC` when full.
    pub fn set(&mut self, ns: u32, ip: [u8; 4], port: u16) -> Result<(), i64> {
        if ns == 0 {
            return Err(-22);
        }
        if port == 0 {
            self.map.remove(&ns);
            return Ok(());
        }
        if ip[0] == 0 || ip[0] == 127 || ip[0] >= 224 {
            return Err(-22);
        }
        if !self.map.contains_key(&ns) && self.map.len() >= MAX_REDIR {
            return Err(-28);
        }
        self.map.insert(ns, (ip, port));
        Ok(())
    }

    pub fn get(&self, ns: u32) -> Option<([u8; 4], u16)> {
        self.map.get(&ns).copied()
    }

    /// The namespace is gone.
    pub fn gone(&mut self, ns: u32) {
        self.map.remove(&ns);
    }

    #[allow(dead_code)]
    pub fn len(&self) -> usize {
        self.map.len()
    }

    /// Where a TCP connection of namespace `ns` to `ip` is made instead, `None`: as asked.
    /// Not redirected: loopback, 0/8, IPv6 (`v6`: Hydra routes none, the namespace has no
    /// route for it), the namespace's own addresses (`local`), and the redirection's own
    /// address (Tor's other ports there, e.g. its `SocksPort`).
    pub fn target(&self, ns: u32, ip: [u8; 4], v6: bool, local: bool) -> Option<([u8; 4], u16)> {
        let (tip, tport) = self.get(ns)?;
        if v6 || local || ip[0] == 127 || ip[0] == 0 || ip == tip {
            return None;
        }
        Some((tip, tport))
    }
}

/// The original destinations of redirected connections, by the client's address and port
/// (as the server, Tor, sees its peer: 127.0.0.1 for the first namespace, the veth address
/// of a tunnel's namespace), with the address the connection was made to instead.
#[derive(Default)]
pub struct Origs {
    map: BTreeMap<([u8; 4], u16), (([u8; 4], u16), ([u8; 4], u16))>,
    order: VecDeque<([u8; 4], u16)>,
}

impl Origs {
    pub const fn new() -> Self {
        Origs { map: BTreeMap::new(), order: VecDeque::new() }
    }

    /// Connection from `client` (its local address and port) to `orig`, made to `to`.
    pub fn note(&mut self, client: ([u8; 4], u16), orig: ([u8; 4], u16), to: ([u8; 4], u16)) {
        if self.map.insert(client, (orig, to)).is_none() {
            self.order.push_back(client);
        }
        while self.order.len() > MAX_ORIG {
            if let Some(k) = self.order.pop_front() {
                self.map.remove(&k);
            }
        }
    }

    /// The server's side: the original destination of the connection from `peer`.
    pub fn orig(&self, peer: ([u8; 4], u16)) -> Option<([u8; 4], u16)> {
        self.map.get(&peer).map(|(o, _)| *o)
    }

    /// The client's side (`getpeername`): the original destination when its connection from
    /// `local` was redirected to `peer`.
    pub fn peer(&self, local: ([u8; 4], u16), peer: ([u8; 4], u16)) -> Option<([u8; 4], u16)> {
        match self.map.get(&local) {
            Some((o, to)) if *to == peer => Some(*o),
            _ => None,
        }
    }

    #[allow(dead_code)]
    pub fn len(&self) -> usize {
        self.map.len()
    }
}

/// `HYDRA_TUNSETNSREDIR`'s argument: IPv4 address, port (little-endian), 2 bytes zero.
pub fn parse_arg(b: &[u8]) -> Result<([u8; 4], u16), i64> {
    if b.len() < 8 || b[6] != 0 || b[7] != 0 {
        return Err(-22);
    }
    Ok(([b[0], b[1], b[2], b[3]], u16::from_le_bytes([b[4], b[5]])))
}

pub fn arg_bytes(ip: [u8; 4], port: u16) -> [u8; 8] {
    let p = port.to_le_bytes();
    [ip[0], ip[1], ip[2], ip[3], p[0], p[1], 0, 0]
}
// w29-p end
