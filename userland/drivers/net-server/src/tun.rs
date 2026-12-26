// w28-v begin (the whole file)
//! # tun and tap interfaces: `/dev/net/tun`'s half in net-server (wave 28, group 28-V)
//!
//! A program opens `/dev/net/tun` (lx-net's object) and attaches it to an interface with
//! `TUNSETIFF`; lx-net asks for one here (`MSG_NETS_TUN_OPEN`) and gets a handle. The
//! interface is a link of the virtual network (`vnet.rs`, kind `KIND_TUN` or `KIND_TAP`, no
//! peer), so `ip addr`, `ip route`, `ip link set up/mtu/netns` and the routing rules treat it
//! as any link. Its other side is the program:
//!
//! - **out** (the stack routes a packet to the link, [`Tuns::push`]): a tun queues the IPv4
//!   packet, a tap an Ethernet frame (its next hop's MAC as learned from the frames the
//!   program wrote, else broadcast). The handle's readiness word says that packets wait;
//!   lx-net takes them in batches ([`Tuns::recv`]) with the reader's header put in front
//!   (the 4-byte packet information unless `IFF_NO_PI`, the virtio-net header with
//!   `IFF_VNET_HDR`: always "no offload", the stack's packets carry their checksums);
//! - **in** (the program writes, [`Tuns::write`]): the headers go, a virtio-net packet with
//!   `VIRTIO_NET_HDR_F_NEEDS_CSUM` gets its checksum, a TCP GSO packet (wireguard-go
//!   coalesces received segments when the offloads are on) is cut back into segments
//!   ([`tso_segments`]); each IPv4 packet goes into the link's namespace as if received on
//!   the link. A tap answers ARP for the link's addresses itself.
//!
//! Not here: IPv6 packets (dropped and counted: Hydra's stack has no routed IPv6), IPv4
//! fragments (dropped: no reassembly), multi-queue (`IFF_MULTI_QUEUE` is refused with
//! `EINVAL`, as a kernel without it), UDP segmentation offload (`TUN_F_USO4/6` refused, as
//! Linux before 6.2), `TUNSETSTEERINGEBPF`/`TUNSETFILTEREBPF`. The packets are copied once
//! per hop (program -> lx-net -> here and back); a batch of reads is one request.
//!
//! The pure parts (framing, checksums, segmentation, the registry against `vnet::Net`) are
//! tested on the host (`tests/host-w28-v`).

use alloc::collections::{BTreeMap, VecDeque};
use alloc::string::String;
use alloc::vec::Vec;

use crate::vnet::{self, Net, KIND_TAP, KIND_TUN};

pub const EPERM: i64 = -1;
pub const EIO: i64 = -5;
pub const EBADF: i64 = -9;
pub const EBUSY: i64 = -16;
pub const EINVAL: i64 = -22;
pub const EAGAIN: i64 = -11;
pub const EMSGSIZE: i64 = -90;
pub const EBADFD: i64 = -77;

/// `TUNSETIFF` flags.
pub const IFF_TUN: u32 = 0x0001;
pub const IFF_TAP: u32 = 0x0002;
pub const IFF_NAPI: u32 = 0x0010;
pub const IFF_NAPI_FRAGS: u32 = 0x0020;
pub const IFF_NO_CARRIER: u32 = 0x0040;
pub const IFF_MULTI_QUEUE: u32 = 0x0100;
pub const IFF_ATTACH_QUEUE: u32 = 0x0200;
pub const IFF_DETACH_QUEUE: u32 = 0x0400;
pub const IFF_PERSIST: u32 = 0x0800;
pub const IFF_NO_PI: u32 = 0x1000;
pub const IFF_ONE_QUEUE: u32 = 0x2000;
pub const IFF_VNET_HDR: u32 = 0x4000;
pub const IFF_TUN_EXCL: u32 = 0x8000;
/// What `TUN_GET_FEATURES` reports (no multi-queue, no NAPI).
pub const FEATURES: u32 = IFF_TUN | IFF_TAP | IFF_NO_PI | IFF_ONE_QUEUE | IFF_VNET_HDR | IFF_TUN_EXCL | IFF_NO_CARRIER;

/// `TUNSETOFFLOAD` flags.
pub const TUN_F_CSUM: u32 = 0x01;
pub const TUN_F_TSO4: u32 = 0x02;
pub const TUN_F_TSO6: u32 = 0x04;
pub const TUN_F_TSO_ECN: u32 = 0x08;
pub const TUN_F_UFO: u32 = 0x10;
pub const TUN_F_USO4: u32 = 0x20;
pub const TUN_F_USO6: u32 = 0x40;
/// The offloads offered.
pub const OFFLOADS: u32 = TUN_F_CSUM | TUN_F_TSO4 | TUN_F_TSO6 | TUN_F_TSO_ECN;

/// virtio-net header: flags, GSO types.
pub const VNET_F_NEEDS_CSUM: u8 = 1;
pub const VNET_F_DATA_VALID: u8 = 2;
pub const GSO_NONE: u8 = 0;
pub const GSO_TCPV4: u8 = 1;
pub const GSO_UDP: u8 = 3;
pub const GSO_TCPV6: u8 = 4;
pub const GSO_UDP_L4: u8 = 5;
pub const GSO_ECN: u8 = 0x80;
/// The virtio-net header's size (`TUNSETVNETHDRSZ` may make it 12: `num_buffers`).
pub const VNET_HDR: usize = 10;

/// Ethertypes.
pub const ETH_IP: u16 = 0x0800;
pub const ETH_ARP: u16 = 0x0806;
pub const ETH_IPV6: u16 = 0x86DD;

/// Packets one interface queues for its reader (Linux's default `txqueuelen` of a tun is
/// 500), and bytes.
pub const QUEUE_MAX: usize = 500;
pub const QUEUE_BYTES: usize = 2 << 20;
/// The largest packet written or queued (a GSO packet included: 64 KiB and its headers).
pub const MAX_PACKET: usize = 65536 + 64;

// ----------------------------------------------------------------------
// Checksums and IPv4 packets
// ----------------------------------------------------------------------

/// The ones' complement sum of `data` added to `acc` (not folded).
pub fn sum(mut acc: u32, data: &[u8]) -> u32 {
    let mut c = data.chunks_exact(2);
    for w in &mut c {
        acc = acc.wrapping_add(u16::from_be_bytes([w[0], w[1]]) as u32);
        if acc > 0xFFFF_0000 {
            acc = (acc & 0xFFFF) + (acc >> 16);
        }
    }
    if let [b] = c.remainder() {
        acc = acc.wrapping_add((*b as u32) << 8);
    }
    acc
}

/// Folds a sum to 16 bits.
pub fn fold(mut acc: u32) -> u16 {
    while acc > 0xFFFF {
        acc = (acc & 0xFFFF) + (acc >> 16);
    }
    acc as u16
}

/// The IPv4 pseudo-header sum for a transport segment of `len` bytes.
pub fn pseudo(src: [u8; 4], dst: [u8; 4], proto: u8, len: usize) -> u32 {
    let mut a = sum(0, &src);
    a = sum(a, &dst);
    a + proto as u32 + len as u32
}

/// An IPv4 packet `src -> dst` carrying `payload` (no options; DF set, as the stack's).
pub fn ipv4_packet(src: [u8; 4], dst: [u8; 4], proto: u8, ttl: u8, id: u16, payload: &[u8]) -> Vec<u8> {
    let total = 20 + payload.len();
    let mut p = Vec::with_capacity(total);
    p.extend_from_slice(&[0x45, 0]);
    p.extend_from_slice(&(total as u16).to_be_bytes());
    p.extend_from_slice(&id.to_be_bytes());
    p.extend_from_slice(&[0x40, 0, ttl, proto, 0, 0]);
    p.extend_from_slice(&src);
    p.extend_from_slice(&dst);
    let c = !fold(sum(0, &p[..20]));
    p[10..12].copy_from_slice(&c.to_be_bytes());
    p.extend_from_slice(payload);
    p
}

/// An IPv4 packet as the stack takes it: source, destination, protocol, TTL, payload.
#[derive(Debug, PartialEq, Eq)]
pub struct Ip4<'a> {
    pub src: [u8; 4],
    pub dst: [u8; 4],
    pub proto: u8,
    pub ttl: u8,
    pub payload: &'a [u8],
}

/// Why a written packet was not taken (counted per interface).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Drop {
    /// Not IPv4 (IPv6 most likely).
    NotIp4,
    /// Too short, bad header length or checksum, total length past the data.
    Bad,
    /// A fragment (no reassembly).
    Fragment,
}

/// Lowers the MSS option of TCP segment `l4` (a SYN) to `max`, its checksum adjusted (RFC
/// 1624); whether it changed. Review 1, K6: a container's connection forwarded into a
/// tunnel of a smaller MTU (a 1500-byte veth into a 1420-byte wg0) would send segments the
/// tunnel drops; Linux setups clamp the MSS of forwarded SYNs the same way.
pub fn clamp_mss(l4: &mut [u8], max: u16) -> bool {
    if l4.len() < 20 || l4[13] & 0x02 == 0 {
        return false;
    }
    let doff = (l4[12] >> 4) as usize * 4;
    if doff < 20 || doff > l4.len() {
        return false;
    }
    let mut i = 20;
    while i < doff {
        match l4[i] {
            0 => break,
            1 => i += 1,
            kind => {
                if i + 1 >= doff {
                    break;
                }
                let len = l4[i + 1] as usize;
                if len < 2 || i + len > doff {
                    break;
                }
                if kind == 2 && len == 4 {
                    let old = u16::from_be_bytes([l4[i + 2], l4[i + 3]]);
                    if old <= max {
                        return false;
                    }
                    l4[i + 2..i + 4].copy_from_slice(&max.to_be_bytes());
                    let ck = u16::from_be_bytes([l4[16], l4[17]]);
                    // (review 2, V3: at an odd offset the field's bytes sit in two of the
                    // checksum's 16-bit words, high byte low: the same sum byte-swapped)
                    let (o, m) = if (i + 2) % 2 == 1 { (old.swap_bytes(), max.swap_bytes()) } else { (old, max) };
                    let mut s = (!ck) as u32 + (!o) as u32 + m as u32;
                    s = (s & 0xFFFF) + (s >> 16);
                    s = (s & 0xFFFF) + (s >> 16);
                    l4[16..18].copy_from_slice(&(!(s as u16)).to_be_bytes());
                    return true;
                }
                i += len;
            }
        }
    }
    false
}

/// A packet written into a tun/tap that must not enter the stack (review 1, K3): a source
/// of the loopback, "this network" (0/8), multicast or the broadcast address, or a
/// destination of the loopback or 0/8. (A VPN peer must not reach services bound to
/// 127.0.0.1 — Tor's control port, CUPS — nor pose as the machine itself.)
pub fn martian(src: [u8; 4], dst: [u8; 4]) -> bool {
    src[0] == 127 || src[0] == 0 || src[0] >= 224 || dst[0] == 127 || dst[0] == 0
}

/// Parses IPv4 packet `p` (bytes past its total length are padding and go).
pub fn parse_ipv4(p: &[u8]) -> Result<Ip4<'_>, Drop> {
    if p.is_empty() || p[0] >> 4 != 4 {
        return Err(Drop::NotIp4);
    }
    let ihl = (p[0] & 0xF) as usize * 4;
    if ihl < 20 || p.len() < ihl {
        return Err(Drop::Bad);
    }
    let total = u16::from_be_bytes([p[2], p[3]]) as usize;
    if total < ihl || total > p.len() {
        return Err(Drop::Bad);
    }
    if fold(sum(0, &p[..ihl])) != 0xFFFF {
        return Err(Drop::Bad);
    }
    let frag = u16::from_be_bytes([p[6], p[7]]);
    if frag & 0x3FFF != 0 {
        return Err(Drop::Fragment);
    }
    let mut src = [0; 4];
    let mut dst = [0; 4];
    src.copy_from_slice(&p[12..16]);
    dst.copy_from_slice(&p[16..20]);
    Ok(Ip4 { src, dst, proto: p[9], ttl: p[8], payload: &p[ihl..total] })
}

// ----------------------------------------------------------------------
// The program's headers
// ----------------------------------------------------------------------

/// The virtio-net header in front of a packet.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct VnetHdr {
    pub flags: u8,
    pub gso_type: u8,
    pub hdr_len: u16,
    pub gso_size: u16,
    pub csum_start: u16,
    pub csum_offset: u16,
}

impl VnetHdr {
    /// Parses one (little-endian, as on x86: `TUNSETVNETLE`/`BE` change nothing here).
    pub fn parse(b: &[u8]) -> Option<VnetHdr> {
        if b.len() < VNET_HDR {
            return None;
        }
        let u = |i: usize| u16::from_le_bytes([b[i], b[i + 1]]);
        Some(VnetHdr { flags: b[0], gso_type: b[1], hdr_len: u(2), gso_size: u(4), csum_start: u(6), csum_offset: u(8) })
    }
}

/// Completes a partial checksum (`VIRTIO_NET_HDR_F_NEEDS_CSUM`): the 16 bits at
/// `start + offset` hold the pseudo-header's sum; the checksum covers `start..`.
pub fn complete_csum(p: &mut [u8], start: usize, offset: usize) -> bool {
    let at = start + offset;
    if at + 2 > p.len() || start > p.len() {
        return false;
    }
    let c = !fold(sum(0, &p[start..]));
    p[at..at + 2].copy_from_slice(&c.to_be_bytes());
    true
}

/// Cuts TCP/IPv4 GSO packet `p` (an IPv4 header at `l3`, `l3` bytes of link header before
/// it, copied to each segment) into segments of at most `mss` payload bytes, with their
/// lengths, IDs, sequence numbers, flags and checksums made (Linux's `tcp_gso_segment`:
/// FIN and PSH only on the last, CWR only on the first).
pub fn tso_segments(p: &[u8], l3: usize, mss: usize) -> Option<Vec<Vec<u8>>> {
    let ip = p.get(l3..)?;
    if ip.len() < 20 || ip[0] >> 4 != 4 || mss == 0 {
        return None;
    }
    let ihl = (ip[0] & 0xF) as usize * 4;
    if ihl < 20 || ip.len() < ihl + 20 || ip[9] != 6 {
        return None;
    }
    let doff = (ip[ihl + 12] >> 4) as usize * 4;
    if doff < 20 || ip.len() < ihl + doff {
        return None;
    }
    let hdrs = ihl + doff;
    // (the total length of a GSO packet may be anything up to 64 KiB; the data decides)
    let data = &ip[hdrs..];
    let id = u16::from_be_bytes([ip[4], ip[5]]);
    let seq = u32::from_be_bytes([ip[ihl + 4], ip[ihl + 5], ip[ihl + 6], ip[ihl + 7]]);
    let flags = ip[ihl + 13];
    let mut src = [0; 4];
    let mut dst = [0; 4];
    src.copy_from_slice(&ip[12..16]);
    dst.copy_from_slice(&ip[16..20]);
    let n = data.len().div_ceil(mss).max(1);
    let mut out = Vec::with_capacity(n);
    for i in 0..n {
        let chunk = &data[(i * mss).min(data.len())..((i + 1) * mss).min(data.len())];
        let mut s = Vec::with_capacity(l3 + hdrs + chunk.len());
        s.extend_from_slice(&p[..l3]);
        s.extend_from_slice(&ip[..hdrs]);
        s.extend_from_slice(chunk);
        let h = &mut s[l3..];
        h[2..4].copy_from_slice(&((hdrs + chunk.len()) as u16).to_be_bytes());
        h[4..6].copy_from_slice(&id.wrapping_add(i as u16).to_be_bytes());
        h[10..12].copy_from_slice(&[0, 0]);
        let c = !fold(sum(0, &h[..ihl]));
        h[10..12].copy_from_slice(&c.to_be_bytes());
        let t = &mut h[ihl..];
        t[4..8].copy_from_slice(&seq.wrapping_add((i * mss) as u32).to_be_bytes());
        let mut f = flags;
        if i + 1 < n {
            f &= !(0x01 | 0x08); // FIN, PSH
        }
        if i > 0 {
            f &= !0x80; // CWR
        }
        t[13] = f;
        t[16..18].copy_from_slice(&[0, 0]);
        let len = t.len();
        let c = !fold(sum(pseudo(src, dst, 6, len), t));
        t[16..18].copy_from_slice(&c.to_be_bytes());
        out.push(s);
    }
    Some(out)
}

/// What a write of the program comes to: the link-level packets in it (IPv4 packets for a
/// tun, Ethernet frames for a tap), with the headers gone, checksums done and GSO cut.
pub fn unframe(data: &[u8], flags: u32, vnet_sz: usize, offloads: u32) -> Result<Vec<Vec<u8>>, i64> {
    let mut d = data;
    let tap = flags & IFF_TAP != 0;
    if flags & IFF_NO_PI == 0 {
        if d.len() < 4 {
            return Err(EINVAL);
        }
        d = &d[4..];
    }
    let mut hdr = VnetHdr::default();
    if flags & IFF_VNET_HDR != 0 {
        hdr = VnetHdr::parse(d).ok_or(EINVAL)?;
        if d.len() < vnet_sz {
            return Err(EINVAL);
        }
        d = &d[vnet_sz..];
    }
    let min = if tap { 14 } else { 1 };
    if d.len() < min {
        return Err(EINVAL);
    }
    if d.len() > MAX_PACKET {
        return Err(EMSGSIZE);
    }
    let l3 = if tap { 14 } else { 0 };
    let mut p = d.to_vec();
    match hdr.gso_type & !GSO_ECN {
        GSO_NONE => {
            if hdr.flags & VNET_F_NEEDS_CSUM != 0 && !complete_csum(&mut p, hdr.csum_start as usize, hdr.csum_offset as usize) {
                return Err(EINVAL);
            }
            Ok(alloc::vec![p])
        }
        GSO_TCPV4 if offloads & TUN_F_TSO4 != 0 => tso_segments(&p, l3, hdr.gso_size as usize).ok_or(EINVAL),
        // (TCPv6: dropped later with the other IPv6 packets; UDP: never offered)
        GSO_TCPV6 if offloads & TUN_F_TSO6 != 0 => Ok(alloc::vec![p]),
        _ => Err(EINVAL),
    }
}

/// The reader's view of link-level packet `p`: the packet information (flags 0, the
/// protocol) unless `IFF_NO_PI`, then the virtio-net header (no offload) with
/// `IFF_VNET_HDR`.
pub fn frame(p: &[u8], flags: u32, vnet_sz: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(p.len() + 4 + vnet_sz);
    if flags & IFF_NO_PI == 0 {
        let proto = if flags & IFF_TAP != 0 {
            if p.len() >= 14 { u16::from_be_bytes([p[12], p[13]]) } else { 0 }
        } else if p.first().is_some_and(|b| b >> 4 == 6) {
            ETH_IPV6
        } else {
            ETH_IP
        };
        out.extend_from_slice(&[0, 0]);
        out.extend_from_slice(&proto.to_be_bytes());
    }
    if flags & IFF_VNET_HDR != 0 {
        out.resize(out.len() + vnet_sz, 0);
    }
    out.extend_from_slice(p);
    out
}

// ----------------------------------------------------------------------
// Tap: Ethernet and ARP
// ----------------------------------------------------------------------

/// An Ethernet frame.
pub fn eth_frame(dst: [u8; 6], src: [u8; 6], ethertype: u16, payload: &[u8]) -> Vec<u8> {
    let mut f = Vec::with_capacity(14 + payload.len());
    f.extend_from_slice(&dst);
    f.extend_from_slice(&src);
    f.extend_from_slice(&ethertype.to_be_bytes());
    f.extend_from_slice(payload);
    f
}

/// An ARP packet (Ethernet/IPv4): `op` 1 request, 2 reply.
pub fn arp(op: u16, sha: [u8; 6], spa: [u8; 4], tha: [u8; 6], tpa: [u8; 4]) -> Vec<u8> {
    let mut a = alloc::vec![0, 1, 8, 0, 6, 4];
    a.extend_from_slice(&op.to_be_bytes());
    a.extend_from_slice(&sha);
    a.extend_from_slice(&spa);
    a.extend_from_slice(&tha);
    a.extend_from_slice(&tpa);
    a
}

/// An ARP packet's fields: `(op, sender MAC, sender IP, target IP)`.
pub fn parse_arp(p: &[u8]) -> Option<(u16, [u8; 6], [u8; 4], [u8; 4])> {
    if p.len() < 28 || p[0..6] != [0, 1, 8, 0, 6, 4] {
        return None;
    }
    let mut sha = [0; 6];
    let mut spa = [0; 4];
    let mut tpa = [0; 4];
    sha.copy_from_slice(&p[8..14]);
    spa.copy_from_slice(&p[14..18]);
    tpa.copy_from_slice(&p[24..28]);
    Some((u16::from_be_bytes([p[6], p[7]]), sha, spa, tpa))
}

// ----------------------------------------------------------------------
// The interfaces and their handles
// ----------------------------------------------------------------------

/// One tun/tap interface's state beyond its link.
#[derive(Debug)]
pub struct Dev {
    /// `IFF_TUN`/`IFF_TAP`, `IFF_NO_PI`, `IFF_VNET_HDR` as the attached handle set them.
    pub flags: u32,
    pub persist: bool,
    /// `TUNSETOWNER`/`TUNSETGROUP` (`u32::MAX`: none).
    pub owner: u32,
    pub group: u32,
    pub vnet_sz: usize,
    pub offloads: u32,
    /// `TUNSETCARRIER` (on unless turned off; Linux's carrier follows the attached queue).
    pub carrier: bool,
    /// The handle attached now.
    pub attached: Option<u32>,
    /// Packets for the reader (link-level: the headers are put on when read).
    pub queue: VecDeque<Vec<u8>>,
    pub queued_bytes: usize,
    /// Packets dropped: queue full, nobody attached, written but not taken (`Drop`s).
    pub tx_dropped: u64,
    pub rx_dropped: u64,
    /// A tap's neighbours (learned from the frames the program wrote).
    pub neigh: BTreeMap<[u8; 4], [u8; 6]>,
}

/// The interfaces (by interface index) and the handles (by handle) attached to them.
#[derive(Debug, Default)]
pub struct Tuns {
    pub devs: BTreeMap<u32, Dev>,
    pub handles: BTreeMap<u32, u32>,
}

/// Who asks to attach.
#[derive(Debug, Clone, Copy)]
pub struct Who {
    pub admin: bool,
    pub uid: u32,
    pub gid: u32,
}

impl Tuns {
    pub const fn new() -> Tuns {
        Tuns { devs: BTreeMap::new(), handles: BTreeMap::new() }
    }

    /// `TUNSETIFF`: handle `h` attaches to interface `name` in namespace `ns` (made if there
    /// is none and the caller is admin; a name with `%d`, or empty, always makes one):
    /// `(interface index, its name)`.
    pub fn open(&mut self, net: &mut Net, ns: u32, h: u32, flags: u32, name: &str, who: Who) -> Result<(u32, String), i64> {
        if self.handles.contains_key(&h) {
            return Err(EINVAL);
        }
        let tap = match flags & (IFF_TUN | IFF_TAP) {
            IFF_TUN => false,
            IFF_TAP => true,
            _ => return Err(EINVAL),
        };
        if flags & (IFF_MULTI_QUEUE | IFF_NAPI | IFF_NAPI_FRAGS | IFF_ATTACH_QUEUE | IFF_DETACH_QUEUE) != 0 {
            return Err(EINVAL);
        }
        let kind = if tap { KIND_TAP } else { KIND_TUN };
        let existing = if name.is_empty() || name.contains('%') { None } else { net.in_ns(ns).find(|l| l.name == name).map(|l| (l.index, l.kind)) };
        let (index, name) = match existing {
            Some((index, k)) => {
                if !vnet::is_tun(k) || k != kind {
                    return Err(EINVAL);
                }
                let d = self.devs.get(&index).ok_or(EINVAL)?;
                if d.attached.is_some() {
                    return Err(EBUSY);
                }
                if flags & IFF_TUN_EXCL != 0 {
                    return Err(EBUSY);
                }
                let ok = who.admin || (d.owner != u32::MAX && d.owner == who.uid) || (d.group != u32::MAX && d.group == who.gid);
                if !ok {
                    return Err(EPERM);
                }
                (index, String::from(name))
            }
            None => {
                if !who.admin {
                    return Err(EPERM);
                }
                let (index, name) = net.add_tun_at(ns, name, tap, 0)?;
                self.devs.insert(index, Dev { flags: 0, persist: false, owner: u32::MAX, group: u32::MAX, vnet_sz: VNET_HDR, offloads: 0, carrier: flags & IFF_NO_CARRIER == 0, attached: None, queue: VecDeque::new(), queued_bytes: 0, tx_dropped: 0, rx_dropped: 0, neigh: BTreeMap::new() });
                (index, name)
            }
        };
        let d = self.devs.get_mut(&index).unwrap();
        d.flags = flags & (IFF_TUN | IFF_TAP | IFF_NO_PI | IFF_VNET_HDR);
        d.attached = Some(h);
        d.offloads = 0;
        self.handles.insert(h, index);
        Ok((index, name))
    }

    /// The interface of handle `h`, `EBADFD` when it was deleted meanwhile (`ip link del`).
    pub fn dev_of(&self, net: &Net, h: u32) -> Result<u32, i64> {
        let i = *self.handles.get(&h).ok_or(EBADF)?;
        if !net.links.contains_key(&i) || !self.devs.contains_key(&i) {
            return Err(EBADFD);
        }
        Ok(i)
    }

    /// Handle `h` goes: its interface goes too unless persistent.
    pub fn close(&mut self, net: &mut Net, h: u32) {
        let Some(i) = self.handles.remove(&h) else { return };
        let persist = match self.devs.get_mut(&i) {
            Some(d) if d.attached == Some(h) => {
                d.attached = None;
                d.queue.clear();
                d.queued_bytes = 0;
                d.persist
            }
            _ => return,
        };
        if !persist {
            self.devs.remove(&i);
            if let Some(ns) = net.links.get(&i).map(|l| l.ns) {
                let _ = net.delete(ns, i);
            }
        }
    }

    /// Forgets interfaces whose links are gone (deleted, or their namespace went); their
    /// handles stay, reading `EBADFD`.
    pub fn sweep(&mut self, net: &Net) {
        self.devs.retain(|i, _| net.links.contains_key(i));
    }

    /// `MSG_NETS_TUN_SET` op `op` with `value` on handle `h`'s interface.
    pub fn set(&mut self, net: &mut Net, h: u32, op: u64, value: u64) -> Result<(), i64> {
        let i = self.dev_of(net, h)?;
        let d = self.devs.get_mut(&i).unwrap();
        match op {
            1 => d.persist = value != 0,
            2 => d.owner = value as u32,
            3 => d.group = value as u32,
            4 => {
                let f = value as u32;
                if f & !OFFLOADS != 0 {
                    return Err(EINVAL);
                }
                d.offloads = f;
            }
            5 => {
                if !(VNET_HDR..=128).contains(&(value as usize)) {
                    return Err(EINVAL);
                }
                d.vnet_sz = value as usize;
            }
            6 => d.carrier = value != 0,
            _ => return Err(EINVAL),
        }
        Ok(())
    }

    /// Whether interface `index` runs: attached and carrier on (`IFF_RUNNING`, `LOWER_UP`).
    pub fn running(&self, index: u32) -> bool {
        self.devs.get(&index).is_some_and(|d| d.attached.is_some() && d.carrier)
    }

    /// The stack sends IPv4 packet `ip` (whole, header included) out of tun/tap link `index`
    /// (`next`: the next hop, for a tap's MAC): queued for the reader, `false` if dropped.
    pub fn push(&mut self, net: &mut Net, index: u32, next: [u8; 4], ip: Vec<u8>) -> bool {
        let Some(l) = net.links.get(&index) else { return false };
        let (kind, mac, mtu) = (l.kind, l.mac, l.mtu as usize);
        let Some(d) = self.devs.get_mut(&index) else { return false };
        if d.attached.is_none() || !d.carrier || d.queue.len() >= QUEUE_MAX || d.queued_bytes + ip.len() > QUEUE_BYTES || ip.len() > mtu {
            d.tx_dropped += 1;
            return false;
        }
        let pkt = if kind == KIND_TAP {
            let dst = if next == [255; 4] { [0xFF; 6] } else { d.neigh.get(&next).copied().unwrap_or([0xFF; 6]) };
            eth_frame(dst, mac, ETH_IP, &ip)
        } else {
            ip
        };
        let n = pkt.len();
        d.queued_bytes += n;
        d.queue.push_back(pkt);
        net.count(index, n);
        true
    }

    /// Whether packets wait for handle `h`'s reader.
    pub fn readable(&self, h: u32) -> bool {
        self.handles.get(&h).and_then(|i| self.devs.get(i)).is_some_and(|d| d.attached == Some(h) && !d.queue.is_empty())
    }

    /// Takes the waiting packets that fit in `cap` bytes (each a u16 length and the packet
    /// with the reader's headers): `(packets, bytes)`; `EAGAIN` when none waits.
    pub fn recv(&mut self, net: &Net, h: u32, out: &mut [u8]) -> Result<(usize, usize), i64> {
        let i = self.dev_of(net, h)?;
        let d = self.devs.get_mut(&i).unwrap();
        let (mut n, mut at) = (0, 0);
        while let Some(p) = d.queue.front() {
            let f = frame(p, d.flags, d.vnet_sz);
            if f.len() > u16::MAX as usize || at + 2 + f.len() > out.len() {
                if n == 0 && f.len() + 2 > out.len() {
                    // (larger than the whole buffer: dropped, the next one goes)
                    let p = d.queue.pop_front().unwrap();
                    d.queued_bytes -= p.len();
                    d.tx_dropped += 1;
                    continue;
                }
                break;
            }
            out[at..at + 2].copy_from_slice(&(f.len() as u16).to_le_bytes());
            out[at + 2..at + 2 + f.len()].copy_from_slice(&f);
            at += 2 + f.len();
            n += 1;
            let p = d.queue.pop_front().unwrap();
            d.queued_bytes -= p.len();
        }
        if n == 0 {
            return Err(EAGAIN);
        }
        Ok((n, at))
    }

    /// The program behind handle `h` wrote `data`: the IPv4 packets to hand the stack (with
    /// the namespace and interface they come in by); a tap's ARP requests for the link's
    /// addresses are answered (queued for the reader). `EIO` while the link is down.
    pub fn write(&mut self, net: &mut Net, h: u32, data: &[u8]) -> Result<(u32, u32, Vec<Vec<u8>>), i64> {
        let i = self.dev_of(net, h)?;
        let (ns, up, mac, addrs) = {
            let l = &net.links[&i];
            (l.ns, l.up, l.mac, l.addrs.clone())
        };
        let d = self.devs.get_mut(&i).unwrap();
        if !up {
            return Err(EIO);
        }
        if data.is_empty() {
            return Err(EINVAL);
        }
        let pkts = unframe(data, d.flags, d.vnet_sz, d.offloads)?;
        let mut ips = Vec::with_capacity(pkts.len());
        for p in pkts {
            let ip = if d.flags & IFF_TAP != 0 {
                let ety = u16::from_be_bytes([p[12], p[13]]);
                let mut src = [0; 6];
                src.copy_from_slice(&p[6..12]);
                match ety {
                    ETH_ARP => {
                        if let Some((op, sha, spa, tpa)) = parse_arp(&p[14..]) {
                            if spa != [0; 4] && d.neigh.len() < 256 {
                                d.neigh.insert(spa, sha);
                            }
                            if op == 1 && addrs.iter().any(|a| a.0 == tpa) && d.queue.len() < QUEUE_MAX {
                                let f = eth_frame(sha, mac, ETH_ARP, &arp(2, mac, tpa, sha, spa));
                                d.queued_bytes += f.len();
                                d.queue.push_back(f);
                            }
                        }
                        continue;
                    }
                    ETH_IP => {
                        if let Ok(x) = parse_ipv4(&p[14..]) {
                            if x.src != [0; 4] && src[0] & 1 == 0 && d.neigh.len() < 256 {
                                d.neigh.insert(x.src, src);
                            }
                        }
                        p[14..].to_vec()
                    }
                    _ => {
                        d.rx_dropped += 1;
                        continue;
                    }
                }
            } else {
                p
            };
            ips.push(ip);
        }
        Ok((ns, i, ips))
    }

    /// A packet the stack did not take (see [`Drop`]).
    pub fn dropped_in(&mut self, index: u32) {
        if let Some(d) = self.devs.get_mut(&index) {
            d.rx_dropped += 1;
        }
    }
}
// w28-v end
