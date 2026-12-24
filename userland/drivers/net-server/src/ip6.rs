// w27-m begin (the whole file)
//! IPv6 on the link (wave 27, group 27-M; docs/net-discovery.md): just enough of IPv6 for
//! link-local multicast DNS and its neighbours: the header (with hop-by-hop options
//! skipped), ICMPv6 and UDP checksums, neighbour solicitations and advertisements for the
//! card's link-local address, echo replies, and MLD's hop-by-hop router alert. Global
//! addresses, routing, fragments and SLAAC are not done: net-server's IPv6 is still
//! loopback and link-local only. Pure (tested by `tests/host-w27-m`).

use alloc::vec::Vec;

pub const ETHERTYPE_IPV6: u16 = 0x86DD;
pub const NH_HOPOPT: u8 = 0;
pub const NH_UDP: u8 = 17;
pub const NH_ICMPV6: u8 = 58;
pub const NH_NONE: u8 = 59;
pub const NH_DSTOPT: u8 = 60;

/// The card's link-local address: `fe80::` + modified EUI-64 of its MAC (as lx-net's
/// `link_local6` and Linux's default `addr_gen_mode` 0).
pub fn link_local(mac: [u8; 6]) -> [u8; 16] {
    [0xfe, 0x80, 0, 0, 0, 0, 0, 0, mac[0] ^ 2, mac[1], mac[2], 0xff, 0xfe, mac[3], mac[4], mac[5]]
}

/// Whether `a` is a link-local unicast address (fe80::/10).
pub fn is_link_local(a: &[u8; 16]) -> bool {
    a[0] == 0xfe && a[1] & 0xc0 == 0x80
}

/// A parsed IPv6 packet.
#[derive(Debug, Clone, Copy)]
pub struct Packet<'a> {
    pub src: [u8; 16],
    pub dst: [u8; 16],
    pub hop_limit: u8,
    /// The upper-layer protocol after the hop-by-hop and destination options.
    pub next: u8,
    pub payload: &'a [u8],
    /// A hop-by-hop router alert was there (MLD's messages carry one).
    pub router_alert: bool,
}

/// Parses IPv6 packet `b` (an Ethernet payload).
pub fn parse(b: &[u8]) -> Option<Packet<'_>> {
    if b.len() < 40 || b[0] >> 4 != 6 {
        return None;
    }
    let plen = u16::from_be_bytes([b[4], b[5]]) as usize;
    let body = b.get(40..40 + plen)?;
    let mut src = [0u8; 16];
    let mut dst = [0u8; 16];
    src.copy_from_slice(&b[8..24]);
    dst.copy_from_slice(&b[24..40]);
    let (mut next, mut rest, mut ra) = (b[6], body, false);
    // Options headers (at most a few), as a host takes them: unknown options skipped
    for _ in 0..4 {
        if next != NH_HOPOPT && next != NH_DSTOPT {
            break;
        }
        if rest.len() < 8 {
            return None;
        }
        let len = (rest[1] as usize + 1) * 8;
        let opts = rest.get(2..len)?;
        let mut i = 0;
        while i < opts.len() {
            match opts[i] {
                0 => i += 1,
                t => {
                    let l = *opts.get(i + 1)? as usize;
                    if t == 5 && l == 2 {
                        ra = true;
                    }
                    i += 2 + l;
                }
            }
        }
        next = rest[0];
        rest = &rest[len..];
    }
    Some(Packet { src, dst, hop_limit: b[7], next, payload: rest, router_alert: ra })
}

/// The checksum of an upper-layer message over IPv6's pseudo-header (RFC 8200 8.1).
pub fn l4_checksum(src: &[u8; 16], dst: &[u8; 16], next: u8, msg: &[u8]) -> u16 {
    let mut sum: u32 = 0;
    let mut add = |d: &[u8]| {
        for c in d.chunks(2) {
            sum += (c[0] as u32) << 8 | c.get(1).copied().unwrap_or(0) as u32;
        }
    };
    add(src);
    add(dst);
    add(&(msg.len() as u32).to_be_bytes());
    add(&[0, 0, 0, next]);
    add(msg);
    while sum >> 16 != 0 {
        sum = (sum & 0xFFFF) + (sum >> 16);
    }
    !(sum as u16)
}

/// An IPv6 packet: header, (with `router_alert`) a hop-by-hop header with the router alert
/// option (RFC 2711; value 0 = MLD), then `payload` of protocol `next`.
pub fn build(src: &[u8; 16], dst: &[u8; 16], next: u8, hop_limit: u8, router_alert: bool, payload: &[u8]) -> Vec<u8> {
    let ext = if router_alert { 8 } else { 0 };
    let mut p = Vec::with_capacity(40 + ext + payload.len());
    p.extend_from_slice(&[0x60, 0, 0, 0]);
    p.extend_from_slice(&((ext + payload.len()) as u16).to_be_bytes());
    p.push(if router_alert { NH_HOPOPT } else { next });
    p.push(hop_limit);
    p.extend_from_slice(src);
    p.extend_from_slice(dst);
    if router_alert {
        p.extend_from_slice(&[next, 0, 5, 2, 0, 0, 1, 0]);
    }
    p.extend_from_slice(payload);
    p
}

/// An ICMPv6 message with its checksum filled in (bytes 2..4 of `msg`).
pub fn icmp6(src: &[u8; 16], dst: &[u8; 16], mut msg: Vec<u8>) -> Vec<u8> {
    msg[2] = 0;
    msg[3] = 0;
    let c = l4_checksum(src, dst, NH_ICMPV6, &msg);
    msg[2..4].copy_from_slice(&c.to_be_bytes());
    msg
}

/// A UDP datagram over IPv6 (its checksum is mandatory; 0 is sent as 0xffff).
pub fn udp6(src: &[u8; 16], dst: &[u8; 16], sport: u16, dport: u16, data: &[u8]) -> Vec<u8> {
    let mut m = Vec::with_capacity(8 + data.len());
    m.extend_from_slice(&sport.to_be_bytes());
    m.extend_from_slice(&dport.to_be_bytes());
    m.extend_from_slice(&((8 + data.len()) as u16).to_be_bytes());
    m.extend_from_slice(&[0, 0]);
    m.extend_from_slice(data);
    let c = match l4_checksum(src, dst, NH_UDP, &m) {
        0 => 0xffff,
        c => c,
    };
    m[6..8].copy_from_slice(&c.to_be_bytes());
    m
}

/// A UDP datagram's parts `(source port, destination port, data)` if its checksum is right.
pub fn parse_udp6<'a>(src: &[u8; 16], dst: &[u8; 16], m: &'a [u8]) -> Option<(u16, u16, &'a [u8])> {
    if m.len() < 8 {
        return None;
    }
    let len = u16::from_be_bytes([m[4], m[5]]) as usize;
    if len < 8 || len > m.len() {
        return None;
    }
    let m = &m[..len];
    if u16::from_be_bytes([m[6], m[7]]) == 0 || l4_checksum(src, dst, NH_UDP, m) != 0 {
        return None;
    }
    Some((u16::from_be_bytes([m[0], m[1]]), u16::from_be_bytes([m[2], m[3]]), &m[8..]))
}

/// The Ethernet destination of IPv6 multicast `a` (RFC 2464).
pub fn mcast_mac(a: &[u8; 16]) -> [u8; 6] {
    [0x33, 0x33, a[12], a[13], a[14], a[15]]
}

/// The target of a neighbour solicitation (ICMPv6 135) and the source's link-layer
/// address option, if any.
pub fn parse_ns(msg: &[u8]) -> Option<([u8; 16], Option<[u8; 6]>)> {
    if msg.len() < 24 || msg[0] != 135 || msg[1] != 0 {
        return None;
    }
    let mut t = [0u8; 16];
    t.copy_from_slice(&msg[8..24]);
    Some((t, lladdr_option(&msg[24..], 1)))
}

/// A neighbour advertisement's target and its link-layer address option (ICMPv6 136).
pub fn parse_na(msg: &[u8]) -> Option<([u8; 16], Option<[u8; 6]>)> {
    if msg.len() < 24 || msg[0] != 136 || msg[1] != 0 {
        return None;
    }
    let mut t = [0u8; 16];
    t.copy_from_slice(&msg[8..24]);
    Some((t, lladdr_option(&msg[24..], 2)))
}

/// The link-layer address option of type `ty` (1 source, 2 target) in ND options `o`.
fn lladdr_option(mut o: &[u8], ty: u8) -> Option<[u8; 6]> {
    while o.len() >= 8 {
        let len = o[1] as usize * 8;
        if len == 0 || len > o.len() {
            return None;
        }
        if o[0] == ty && len >= 8 {
            return Some([o[2], o[3], o[4], o[5], o[6], o[7]]);
        }
        o = &o[len..];
    }
    None
}

/// A neighbour advertisement for `target` with our MAC (solicited: an answer; override).
pub fn na(target: &[u8; 16], mac: [u8; 6], solicited: bool) -> Vec<u8> {
    let flags = if solicited { 0x60 } else { 0x20 };
    let mut m = alloc::vec![136, 0, 0, 0, flags, 0, 0, 0];
    m.extend_from_slice(target);
    m.extend_from_slice(&[2, 1]);
    m.extend_from_slice(&mac);
    m
}

/// A neighbour solicitation for `target` from our MAC.
pub fn ns(target: &[u8; 16], mac: [u8; 6]) -> Vec<u8> {
    let mut m = alloc::vec![135, 0, 0, 0, 0, 0, 0, 0];
    m.extend_from_slice(target);
    m.extend_from_slice(&[1, 1]);
    m.extend_from_slice(&mac);
    m
}

/// A small neighbour cache: `(card, address, MAC, tick learnt)`, the oldest replaced.
pub struct Neighbours {
    pub n: Vec<(usize, [u8; 16], [u8; 6], u64)>,
    /// Review 1: the addresses solicited lately `(card, address, tick asked)`: only their
    /// advertisements make new entries (RFC 4861 7.2.5; Linux: an INCOMPLETE entry).
    pub asked: Vec<(usize, [u8; 16], u64)>,
}

/// How long a solicitation waits for its advertisement (ticks: 3 s at 100 Hz).
pub const ASK_TICKS: u64 = 300;

/// How many neighbours are kept.
pub const NEIGHBOURS: usize = 32;

impl Neighbours {
    pub const fn new() -> Self {
        Neighbours { n: Vec::new(), asked: Vec::new() }
    }

    /// `ip` was solicited on `card` at `now`.
    pub fn ask(&mut self, card: usize, ip: [u8; 16], now: u64) {
        self.asked.retain(|a| !(a.0 == card && a.1 == ip) && now.saturating_sub(a.2) <= ASK_TICKS);
        if self.asked.len() >= 8 {
            self.asked.remove(0);
        }
        self.asked.push((card, ip, now));
    }

    /// A neighbour advertisement for `ip` at `mac` (`override_`: its O flag): a solicited
    /// address is learnt; a known one changes its MAC only with O (or keeps the same MAC);
    /// any other is ignored. Whether the cache took it.
    pub fn advert(&mut self, card: usize, ip: [u8; 16], mac: [u8; 6], override_: bool, now: u64) -> bool {
        if let Some(i) = self.asked.iter().position(|a| a.0 == card && a.1 == ip && now.saturating_sub(a.2) <= ASK_TICKS) {
            self.asked.remove(i);
            self.learn(card, ip, mac, now);
            return true;
        }
        match self.n.iter_mut().find(|e| e.0 == card && e.1 == ip) {
            Some(e) if override_ || e.2 == mac => {
                e.2 = mac;
                e.3 = now;
                true
            }
            _ => false,
        }
    }

    /// Learns (or refreshes) `ip` at `mac` on `card`.
    pub fn learn(&mut self, card: usize, ip: [u8; 16], mac: [u8; 6], now: u64) {
        if ip == [0; 16] || mac[0] & 1 != 0 {
            return;
        }
        if let Some(e) = self.n.iter_mut().find(|e| e.0 == card && e.1 == ip) {
            e.2 = mac;
            e.3 = now;
            return;
        }
        if self.n.len() >= NEIGHBOURS {
            let i = (0..self.n.len()).min_by_key(|&i| self.n[i].3).unwrap_or(0);
            self.n.remove(i);
        }
        self.n.push((card, ip, mac, now));
    }

    pub fn lookup(&self, card: usize, ip: &[u8; 16]) -> Option<[u8; 6]> {
        self.n.iter().find(|e| e.0 == card && e.1 == *ip).map(|e| e.2)
    }

    pub fn forget_card(&mut self, card: usize) {
        self.n.retain(|e| e.0 != card);
        self.asked.retain(|e| e.0 != card);
    }
}
// w27-m end
