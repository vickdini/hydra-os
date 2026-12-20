// w21-w begin (the whole file)
//! The data path (step W2): Ethernet frames from net-server into 802.11 data frames to the
//! access point (LLC/SNAP, QoS data when the association has QoS), and data frames from the
//! access point back into Ethernet frames (QoS and HT control fields, A-MSDU subframes,
//! duplicate detection). Written for Hydra from IEEE 802.11-2020 9.3.2 and RFC 1042 (no
//! ported code). Every length is checked; a malformed frame is dropped whole.

use alloc::vec::Vec;

/// RFC 1042 LLC/SNAP header (the ethertype follows).
pub const SNAP: [u8; 6] = [0xaa, 0xaa, 0x03, 0x00, 0x00, 0x00];
/// The bridge-tunnel encapsulation (802.1H) some access points use for IPX and AppleTalk.
pub const SNAP_BRIDGE: [u8; 6] = [0xaa, 0xaa, 0x03, 0x00, 0x00, 0xf8];

/// Largest Ethernet frame net-server sends (without FCS).
pub const ETH_MAX: usize = 1514;

/// An 802.11 data frame (ToDS) to `bssid` from `me` for Ethernet frame `eth` (destination,
/// source, ethertype, payload). `None` if the frame is too short or long, or its source is
/// not this station (a station cannot send for others without four addresses).
pub fn to_80211(eth: &[u8], me: &[u8; 6], bssid: &[u8; 6], qos: bool, seq: u16) -> Option<Vec<u8>> {
    if eth.len() < 14 || eth.len() > ETH_MAX || eth[6..12] != me[..] {
        return None;
    }
    let ethertype = u16::from_be_bytes([eth[12], eth[13]]);
    if ethertype < 0x0600 {
        return None; // (802.3 length frames: not sent)
    }
    let mut f = Vec::with_capacity(eth.len() + 32);
    // data or QoS data, ToDS
    f.extend_from_slice(&[if qos { 0x88 } else { 0x08 }, 0x01, 0, 0]);
    f.extend_from_slice(bssid);
    f.extend_from_slice(me);
    f.extend_from_slice(&eth[0..6]);
    f.extend_from_slice(&((seq & 0xfff) << 4).to_le_bytes());
    if qos {
        f.extend_from_slice(&[0, 0]); // TID 0 (best effort), normal ack
    }
    f.extend_from_slice(&SNAP);
    f.extend_from_slice(&eth[12..]);
    Some(f)
}

/// A received data frame, as far as the receive path needs it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Rx<'a> {
    pub da: [u8; 6],
    pub sa: [u8; 6],
    pub tid: u8,
    pub qos: bool,
    pub seq: u16,
    pub retry: bool,
    pub amsdu: bool,
    /// The frame body (LLC/SNAP and payload, or A-MSDU subframes).
    pub body: &'a [u8],
}

/// Why a data frame was not taken (counters in `wifi status`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Drop {
    /// Not a data frame with a payload (null data, management, control).
    NotData,
    /// Not from our access point to us (or to a group address), or not FromDS.
    NotOurs,
    /// Protected (W2 has no keys).
    Protected,
    Malformed,
    /// A frame we sent ourselves, reflected by the access point (multicast).
    Echo,
}

/// Parses a data frame (without FCS) from access point `bssid` to station `me`.
pub fn parse<'a>(f: &'a [u8], me: &[u8; 6], bssid: &[u8; 6]) -> Result<Rx<'a>, Drop> {
    if f.len() < 24 {
        return Err(Drop::Malformed);
    }
    let (fc0, fc1) = (f[0], f[1]);
    if fc0 & 3 != 0 || (fc0 >> 2) & 3 != 2 {
        return Err(Drop::NotData);
    }
    let sub = fc0 >> 4;
    // null data and QoS null carry nothing; CF subtypes are not used by access points now
    if sub & 0x4 != 0 {
        return Err(Drop::NotData);
    }
    let (to_ds, from_ds) = (fc1 & 1 != 0, fc1 & 2 != 0);
    if to_ds || !from_ds {
        return Err(Drop::NotOurs);
    }
    let a1: [u8; 6] = f[4..10].try_into().unwrap();
    if f[10..16] != bssid[..] || (a1 != *me && a1[0] & 1 == 0) {
        return Err(Drop::NotOurs);
    }
    if fc1 & 0x40 != 0 {
        return Err(Drop::Protected);
    }
    let sa: [u8; 6] = f[16..22].try_into().unwrap();
    if sa == *me {
        return Err(Drop::Echo);
    }
    let seq = u16::from_le_bytes([f[22], f[23]]) >> 4;
    let qos = sub & 0x8 != 0;
    let mut hdr = 24;
    let (mut tid, mut amsdu) = (0u8, false);
    if qos {
        let q = f.get(24..26).ok_or(Drop::Malformed)?;
        tid = q[0] & 0x7;
        amsdu = q[0] & 0x80 != 0;
        hdr = 26;
        // +HTC (the Order bit on a QoS frame): 4 more bytes
        if fc1 & 0x80 != 0 {
            hdr += 4;
        }
    }
    let body = f.get(hdr..).ok_or(Drop::Malformed)?;
    Ok(Rx { da: a1, sa, tid, qos, seq, retry: fc1 & 0x08 != 0, amsdu, body })
}

/// An Ethernet frame for MSDU `body` (LLC/SNAP + payload) from `sa` to `da`.
fn ethernet(da: &[u8; 6], sa: &[u8; 6], body: &[u8], out: &mut Vec<Vec<u8>>) -> bool {
    if body.len() < 8 || (body[..6] != SNAP && body[..6] != SNAP_BRIDGE) {
        return false;
    }
    if body.len() - 6 + 12 > ETH_MAX + 4 {
        return false;
    }
    let mut e = Vec::with_capacity(body.len() + 6);
    e.extend_from_slice(da);
    e.extend_from_slice(sa);
    e.extend_from_slice(&body[6..]);
    out.push(e);
    true
}

/// The Ethernet frames of a received data frame: one, or one per A-MSDU subframe
/// (destination, source, length, then the MSDU, padded to 4 bytes). A malformed subframe
/// ends the walk (the ones before it are kept); `Err` if nothing could be taken.
pub fn to_ethernet(rx: &Rx, me: &[u8; 6]) -> Result<Vec<Vec<u8>>, Drop> {
    let mut out = Vec::new();
    if !rx.amsdu {
        if !ethernet(&rx.da, &rx.sa, rx.body, &mut out) {
            return Err(Drop::Malformed);
        }
        return Ok(out);
    }
    let mut b = rx.body;
    // w22-f (review 1 M2, FragAttacks CVE-2020-24588): the A-MSDU bit is not covered by
    // CCMP's MIC; a frame whose first subframe "destination" is an LLC/SNAP header is a
    // normal MSDU with the bit flipped: dropped, as mac80211 does
    if b.len() >= 6 && b[..6] == SNAP {
        return Err(Drop::Malformed);
    }
    let group_outer = rx.da[0] & 1 != 0;
    while b.len() >= 14 {
        let da: [u8; 6] = b[0..6].try_into().unwrap();
        let sa: [u8; 6] = b[6..12].try_into().unwrap();
        let len = u16::from_be_bytes([b[12], b[13]]) as usize;
        let Some(msdu) = b.get(14..14 + len) else { break };
        // a subframe for another station (a group frame is for everyone) or our own echo
        // (w22-f, review 1 M2: a group frame carries group subframes only, so a holder of
        // the group key cannot send unicast frames as the access point, "Hole 196")
        if (da == *me && !group_outer || da[0] & 1 != 0) && sa != *me {
            let _ = ethernet(&da, &sa, msdu, &mut out);
        }
        let next = (14 + len + 3) & !3;
        if next >= b.len() {
            break;
        }
        b = &b[next..];
    }
    if out.is_empty() {
        Err(Drop::Malformed)
    } else {
        Ok(out)
    }
}

/// Duplicate detection (IEEE 802.11 10.3.2.14) for frames outside a Block Ack agreement:
/// the last sequence number per TID (and one for non-QoS frames).
#[derive(Default)]
pub struct Dups {
    last: [Option<u16>; 9],
}

impl Dups {
    /// Whether the frame is a retransmission of the one before.
    pub fn duplicate(&mut self, rx: &Rx) -> bool {
        if rx.da[0] & 1 != 0 {
            return false; // (group frames carry the access point's own sequence space)
        }
        let i = if rx.qos { rx.tid as usize & 7 } else { 8 };
        let dup = rx.retry && self.last[i] == Some(rx.seq);
        self.last[i] = Some(rx.seq);
        dup
    }

    pub fn clear(&mut self) {
        self.last = [None; 9];
    }
}
// w21-w end
