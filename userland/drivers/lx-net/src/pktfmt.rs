//! # `AF_PACKET` layouts (wave 15, Group E): the `TPACKET_V2` receive ring, `sockaddr_ll`,
//! `tpacket_auxdata`
//!
//! The ring libpcap maps (`PACKET_RX_RING`, `struct tpacket_req`): blocks of whole frames;
//! each frame starts with a `struct tpacket2_hdr` (its status word says who owns it:
//! [`TP_STATUS_KERNEL`] we may fill it, [`TP_STATUS_USER`] the program reads it), then the
//! `struct sockaddr_ll` of the sender, then the frame bytes at `tp_mac` (the offsets Linux's
//! `tpacket_rcv` uses).
//!
//! Pure code: `tests/host-w15-e` runs it on the host.

#![allow(dead_code)]

/// `PACKET_VERSION` values.
pub const TPACKET_V1: u32 = 0;
pub const TPACKET_V2: u32 = 1;
pub const TPACKET_V3: u32 = 2;
/// Frame status bits.
pub const TP_STATUS_KERNEL: u32 = 0;
pub const TP_STATUS_USER: u32 = 1;
pub const TP_STATUS_COPY: u32 = 2;
pub const TP_STATUS_LOSING: u32 = 4;
/// `sizeof(struct tpacket2_hdr)` (what `PACKET_HDRLEN` answers for `TPACKET_V2`).
pub const TPACKET2_HDR: usize = 32;
/// `sizeof(struct sockaddr_ll)`.
pub const SLL_LEN: usize = 20;
/// `TPACKET2_HDRLEN`: the header and the address.
pub const TPACKET2_HDRLEN: usize = 52;
/// Most bytes a ring may take (larger requests get `ENOMEM`; libpcap asks again smaller).
pub const RING_MAX: usize = 64 << 20;
/// `AF_PACKET`.
pub const AF_PACKET: u16 = 17;

const EINVAL: i64 = -22;
const ENOMEM: i64 = -12;

/// `TPACKET_ALIGN`: 16 bytes.
pub const fn align16(x: usize) -> usize {
    (x + 15) & !15
}

/// A checked `struct tpacket_req`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Geometry {
    pub block_size: usize,
    pub block_nr: usize,
    pub frame_size: usize,
    pub frame_nr: usize,
}

impl Geometry {
    /// Checks a `struct tpacket_req` (`block_size, block_nr, frame_size, frame_nr`, u32 each)
    /// for a socket whose frames start `reserve` bytes later: `Ok(None)` tears the ring down
    /// (all zero), as Linux.
    pub fn parse(b: &[u8], reserve: usize) -> Result<Option<Geometry>, i64> {
        if b.len() < 16 {
            return Err(EINVAL);
        }
        let w = |i: usize| u32::from_le_bytes([b[i], b[i + 1], b[i + 2], b[i + 3]]) as usize;
        let g = Geometry { block_size: w(0), block_nr: w(4), frame_size: w(8), frame_nr: w(12) };
        if g.block_nr == 0 {
            return if g.frame_nr == 0 { Ok(None) } else { Err(EINVAL) };
        }
        if g.block_size == 0 || g.block_size % 4096 != 0 {
            return Err(EINVAL);
        }
        // (room for the header and at least one byte of a frame at its raw-socket offset:
        // `tp_mac` is 66 + reserve; wave15 GE review)
        if g.frame_size < offsets(reserve, false).0 + 1 || g.frame_size % 16 != 0 {
            return Err(EINVAL);
        }
        let per = g.block_size / g.frame_size;
        if per == 0 || g.block_nr.checked_mul(per) != Some(g.frame_nr) {
            return Err(EINVAL);
        }
        match g.block_size.checked_mul(g.block_nr) {
            Some(t) if t <= RING_MAX => Ok(Some(g)),
            _ => Err(ENOMEM),
        }
    }

    /// Bytes the ring takes (what is mapped).
    pub fn bytes(&self) -> usize {
        self.block_size * self.block_nr
    }

    /// Where frame `i` starts (frames never cross a block).
    pub fn frame_at(&self, i: usize) -> usize {
        let per = self.block_size / self.frame_size;
        (i / per) * self.block_size + (i % per) * self.frame_size
    }
}

/// Where the frame bytes go in a ring frame, and where the network header is: `(tp_mac,
/// tp_net)` for a `SOCK_RAW` socket (the Ethernet header kept) or a `SOCK_DGRAM` one.
pub fn offsets(reserve: usize, dgram: bool) -> (usize, usize) {
    if dgram {
        let net = align16(TPACKET2_HDRLEN) + 16 + reserve;
        (net, net)
    } else {
        let net = align16(TPACKET2_HDRLEN + 16) + reserve;
        (net - 14, net)
    }
}

/// A `struct tpacket2_hdr`.
pub fn tp2_header(status: u32, len: u32, snaplen: u32, mac: u16, net: u16, ns: u64) -> [u8; TPACKET2_HDR] {
    let mut h = [0u8; TPACKET2_HDR];
    h[0..4].copy_from_slice(&status.to_le_bytes());
    h[4..8].copy_from_slice(&len.to_le_bytes());
    h[8..12].copy_from_slice(&snaplen.to_le_bytes());
    h[12..14].copy_from_slice(&mac.to_le_bytes());
    h[14..16].copy_from_slice(&net.to_le_bytes());
    h[16..20].copy_from_slice(&((ns / 1_000_000_000) as u32).to_le_bytes());
    h[20..24].copy_from_slice(&((ns % 1_000_000_000) as u32).to_le_bytes());
    h
}

/// A `struct sockaddr_ll` for a frame from `mac` with ethertype `proto` (host order).
pub fn sockaddr_ll(proto: u16, ifindex: i32, pkttype: u8, mac: &[u8]) -> [u8; SLL_LEN] {
    let mut s = [0u8; SLL_LEN];
    s[0..2].copy_from_slice(&AF_PACKET.to_le_bytes());
    s[2..4].copy_from_slice(&proto.to_be_bytes());
    s[4..8].copy_from_slice(&ifindex.to_le_bytes());
    s[8..10].copy_from_slice(&1u16.to_le_bytes()); // ARPHRD_ETHER
    s[10] = pkttype;
    s[11] = 6;
    let n = mac.len().min(8);
    s[12..12 + n].copy_from_slice(&mac[..n]);
    s
}

/// A `struct tpacket_auxdata` (the `PACKET_AUXDATA` control message).
pub fn auxdata(len: u32, snaplen: u32, mac: u16, net: u16) -> [u8; 20] {
    let mut a = [0u8; 20];
    a[0..4].copy_from_slice(&TP_STATUS_USER.to_le_bytes());
    a[4..8].copy_from_slice(&len.to_le_bytes());
    a[8..12].copy_from_slice(&snaplen.to_le_bytes());
    a[12..14].copy_from_slice(&mac.to_le_bytes());
    a[14..16].copy_from_slice(&net.to_le_bytes());
    a
}

/// A parsed `struct sockaddr_ll` (`bind`, `sendto`): `(ethertype host order, ifindex,
/// address)`.
pub fn parse_sockaddr_ll(b: &[u8]) -> Result<(u16, i32, [u8; 8], u8), i64> {
    if b.len() < 12 || u16::from_le_bytes([b[0], b[1]]) != AF_PACKET {
        return Err(EINVAL);
    }
    let proto = u16::from_be_bytes([b[2], b[3]]);
    let ifindex = i32::from_le_bytes([b[4], b[5], b[6], b[7]]);
    let halen = if b.len() > 11 { b[11] } else { 0 };
    let mut addr = [0u8; 8];
    let n = b.len().saturating_sub(12).min(8);
    addr[..n].copy_from_slice(&b[12..12 + n]);
    Ok((proto, ifindex, addr, halen))
}
