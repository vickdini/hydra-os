// w28-v begin (the whole file)
//! # The egress policy: the VPN kill switch and Tor mode (wave 28, group 28-V)
//!
//! One record for the first namespace (`MSG_NETS_EGRESS`; set by `hydra-vpnctl` through a
//! private ioctl of `/dev/net/tun`, root only; lx-net keeps a copy and reads it back after a
//! restart). While the kill switch is on, a packet that would leave by a card (not by a tun
//! or another virtual link, not to this host) goes only when
//!
//! - its socket carries one of the allowed marks (`SO_MARK`: wireguard-go's fwmark; in Tor
//!   mode lx-net marks the sockets of Tor's own user with [`TOR_MARK`]), or
//! - its destination (and protocol and port, when given) is on the allow list (an OpenVPN
//!   server), or
//! - the LAN is allowed and the destination is a private, link-local or multicast address.
//!
//! Others are refused (`EPERM` to the sender, as Linux's `nft ... reject` answers a local
//! socket; packets the stack makes itself, retransmissions and acknowledgements, are
//! dropped). The tunnel may go down and come back: nothing leaks meanwhile.
//!
//! Tor mode (mode 2) is the same switch plus lx-net's part (`lx-net/src/tun.rs`): TCP
//! connections of other users are made to Tor's `TransPort` instead and their original
//! destination kept for Tor's `SO_ORIGINAL_DST`; DNS goes to Tor's `DNSPort` because the
//! resolver configuration names 127.0.0.1 (`hydra-vpn`); DNS sent anywhere else (a fixed
//! 8.8.8.8, the router) is refused like any other packet, the LAN's resolvers included.

use alloc::vec::Vec;

pub const EPERM: i64 = -1;
pub const EINVAL: i64 = -22;

/// Record size and magic.
pub const RECORD: usize = 256;
pub const MAGIC: u32 = 0x3147_4745; // "EGG1"
/// Modes.
pub const MODE_OFF: u32 = 0;
pub const MODE_VPN: u32 = 1;
pub const MODE_TOR: u32 = 2;
/// Flags.
pub const F_KILLSWITCH: u32 = 1;
pub const F_ALLOW_LAN: u32 = 2;
/// The mark lx-net gives the sockets of Tor's user in Tor mode.
pub const TOR_MARK: u32 = 0x4859_5452;
/// The mark of the stack's accepted TCP connections: their replies may leave by a card with
/// the kill switch on (whoever connected knows the address already; SSH from the LAN or
/// a remote shell keeps working). The routing rules see it as any other mark.
pub const INBOUND_MARK: u32 = 0x4859_494E;
/// hydra-vpn's own resolver's mark ("HYRS", `tools/vpn/hydra-vpn-resolve`): when it is
/// among the marks, it lets out DNS only (ports 53 and 853; review 2, V7).
pub const RESOLVE_MARK: u32 = 0x4859_5253;
/// Most marks and allowed destinations.
pub const MAX_MARKS: usize = 4;
pub const MAX_ALLOW: usize = 16;

/// An allowed destination: `ip/prefix`, protocol (0 any, 6 TCP, 17 UDP), port (0 any).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Allow {
    pub ip: [u8; 4],
    pub prefix: u8,
    pub proto: u8,
    pub port: u16,
}

/// The policy.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Egress {
    pub mode: u32,
    pub flags: u32,
    /// Tor's user (Tor mode).
    pub tor_uid: u32,
    pub trans_port: u16,
    pub dns_port: u16,
    pub marks: Vec<u32>,
    pub allow: Vec<Allow>,
    /// Changes so far (the server counts them).
    pub generation: u32,
    /// The tunnel's interface name, for the status (`wg0`, `tun0`; empty in Tor mode).
    pub ifname: [u8; 16],
    /// The country Tor's exits were asked for (two letters; empty: any), for the status.
    pub country: [u8; 2],
}

fn in_net(ip: [u8; 4], net: [u8; 4], prefix: u8) -> bool {
    let m = if prefix == 0 { 0 } else { u32::MAX << (32 - prefix.min(32) as u32) };
    u32::from_be_bytes(ip) & m == u32::from_be_bytes(net) & m
}

/// Whether `ip` is on the LAN: RFC 1918, link-local, CGNAT is not (a provider's), the
/// limited broadcast and multicast.
pub fn is_lan(ip: [u8; 4]) -> bool {
    in_net(ip, [10, 0, 0, 0], 8) || in_net(ip, [172, 16, 0, 0], 12) || in_net(ip, [192, 168, 0, 0], 16) || in_net(ip, [169, 254, 0, 0], 16) || ip == [255; 4] || (224..240).contains(&ip[0])
}

impl Egress {
    /// Whether the kill switch is on.
    pub fn on(&self) -> bool {
        self.flags & F_KILLSWITCH != 0 && self.mode != MODE_OFF
    }

    /// Whether a packet with `mark` to `dst` (`proto` and `port`: 0 when not known yet, as
    /// at `connect`) may leave by a card.
    pub fn card_ok(&self, mark: u32, dst: [u8; 4], proto: u8, port: u16) -> bool {
        if !self.on() {
            return true;
        }
        if mark == RESOLVE_MARK && self.marks.contains(&mark) {
            return port == 0 || port == 53 || port == 853;
        }
        if mark != 0 && (mark == INBOUND_MARK || self.marks.contains(&mark)) {
            return true;
        }
        // (review 1, K4: not DNS — port 53, DNS over TLS 853 — while on: the router's
        // resolver would see every name, and in Tor mode leak them past Tor. A port not known
        // yet passes here and is checked per packet.)
        if self.flags & F_ALLOW_LAN != 0 && is_lan(dst) && !(port == 53 || port == 853) {
            return true;
        }
        self.allow.iter().any(|a| in_net(dst, a.ip, a.prefix) && (a.proto == 0 || proto == 0 || a.proto == proto) && (a.port == 0 || port == 0 || a.port == port))
    }

    /// Whether a UDP packet to `port` for the LAN only (IPv6 link-local or multicast: no
    /// IPv4 address to test) with `mark` may leave by a card (review 1, K7; review 2, V4:
    /// not DNS, as for the IPv4 LAN).
    pub fn lan_ok(&self, mark: u32, port: u16) -> bool {
        let dns = port == 53 || port == 853;
        if !self.on() {
            return true;
        }
        if mark == RESOLVE_MARK && self.marks.contains(&mark) {
            return dns;
        }
        (mark != 0 && (mark == INBOUND_MARK || self.marks.contains(&mark))) || (self.flags & F_ALLOW_LAN != 0 && !dns)
    }

    /// The record.
    pub fn bytes(&self) -> [u8; RECORD] {
        let mut b = [0u8; RECORD];
        b[0..4].copy_from_slice(&MAGIC.to_le_bytes());
        b[4..8].copy_from_slice(&self.mode.to_le_bytes());
        b[8..12].copy_from_slice(&self.flags.to_le_bytes());
        b[12..16].copy_from_slice(&self.tor_uid.to_le_bytes());
        b[16..18].copy_from_slice(&self.trans_port.to_le_bytes());
        b[18..20].copy_from_slice(&self.dns_port.to_le_bytes());
        b[20..24].copy_from_slice(&(self.marks.len().min(MAX_MARKS) as u32).to_le_bytes());
        for (i, m) in self.marks.iter().take(MAX_MARKS).enumerate() {
            b[24 + i * 4..28 + i * 4].copy_from_slice(&m.to_le_bytes());
        }
        b[40..44].copy_from_slice(&(self.allow.len().min(MAX_ALLOW) as u32).to_le_bytes());
        for (i, a) in self.allow.iter().take(MAX_ALLOW).enumerate() {
            let o = 44 + i * 8;
            b[o..o + 4].copy_from_slice(&a.ip);
            b[o + 4] = a.prefix;
            b[o + 5] = a.proto;
            b[o + 6..o + 8].copy_from_slice(&a.port.to_le_bytes());
        }
        b[172..176].copy_from_slice(&self.generation.to_le_bytes());
        b[176..192].copy_from_slice(&self.ifname);
        b[192..194].copy_from_slice(&self.country);
        b
    }

    /// Parses a record (`EINVAL`: not one, or out of range).
    pub fn parse(b: &[u8]) -> Result<Egress, i64> {
        if b.len() < RECORD {
            return Err(EINVAL);
        }
        let u = |i: usize| u32::from_le_bytes(b[i..i + 4].try_into().unwrap());
        let h = |i: usize| u16::from_le_bytes([b[i], b[i + 1]]);
        if u(0) != MAGIC {
            return Err(EINVAL);
        }
        let mode = u(4);
        let (nm, na) = (u(20) as usize, u(40) as usize);
        if mode > MODE_TOR || nm > MAX_MARKS || na > MAX_ALLOW || u(8) & !(F_KILLSWITCH | F_ALLOW_LAN) != 0 {
            return Err(EINVAL);
        }
        let marks = (0..nm).map(|i| u(24 + i * 4)).collect();
        let mut allow = Vec::with_capacity(na);
        for i in 0..na {
            let o = 44 + i * 8;
            let a = Allow { ip: [b[o], b[o + 1], b[o + 2], b[o + 3]], prefix: b[o + 4], proto: b[o + 5], port: h(o + 6) };
            if a.prefix > 32 {
                return Err(EINVAL);
            }
            allow.push(a);
        }
        let mut ifname = [0u8; 16];
        ifname.copy_from_slice(&b[176..192]);
        ifname[15] = 0;
        if mode == MODE_TOR && (h(16) == 0 || h(18) == 0) {
            return Err(EINVAL);
        }
        Ok(Egress { mode, flags: u(8), tor_uid: u(12), trans_port: h(16), dns_port: h(18), marks, allow, generation: u(172), ifname, country: [b[192], b[193]] })
    }
}
// w28-v end
