// w28-v begin (the whole file)
//! The cutting of a large TCP/IPv4 GSO write into two (`/dev/net/tun`, `tun.rs`): a write
//! larger than the window to net-server. No dependencies (host tests: `tests/host-w28-v`).

use alloc::vec::Vec;

/// Cuts a TCP/IPv4 GSO write `d` (`pi` bytes of packet information, a `vnet`-byte
/// virtio-net header, the IPv4 and TCP headers, the data) into two GSO writes each at most
/// `max` bytes, at a multiple of the segment size: the second's sequence number moved on,
/// FIN and PSH only on the second. `None` if it is not one.
pub fn split_gso(d: &[u8], vnet: usize, pi: usize, max: usize) -> Option<(Vec<u8>, Vec<u8>)> {
    if vnet < 10 || d.len() < pi + vnet + 40 {
        return None;
    }
    let h = &d[pi..pi + vnet];
    if h[1] & 0x7F != 1 {
        return None; // (only VIRTIO_NET_HDR_GSO_TCPV4)
    }
    let mss = u16::from_le_bytes([h[4], h[5]]) as usize;
    let l3 = pi + vnet;
    let ip = &d[l3..];
    if ip[0] >> 4 != 4 || ip[9] != 6 || mss == 0 {
        return None;
    }
    let ihl = (ip[0] & 0xF) as usize * 4;
    // (review 1, K1: a header shorter than its minimum is not a packet to cut; the TCP
    // header's fields below are then inside the copy)
    if ihl < 20 {
        return None;
    }
    let doff = (*ip.get(ihl + 12)? >> 4) as usize * 4;
    if doff < 20 {
        return None;
    }
    let hdrs = l3 + ihl + doff;
    if d.len() < hdrs || max <= hdrs + mss {
        return None;
    }
    let k = ((max - hdrs) / mss) * mss;
    if k == 0 || hdrs + k >= d.len() {
        return None;
    }
    let mut a = d[..hdrs + k].to_vec();
    let mut b = d[..hdrs].to_vec();
    b.extend_from_slice(&d[hdrs + k..]);
    if b.len() > max {
        return None;
    }
    for (p, first) in [(&mut a, true), (&mut b, false)] {
        let len = (p.len() - l3) as u16;
        p[l3 + 2..l3 + 4].copy_from_slice(&len.to_be_bytes());
        let t = l3 + ihl;
        if first {
            p[t + 13] &= !(0x01 | 0x08);
        } else {
            let seq = u32::from_be_bytes([p[t + 4], p[t + 5], p[t + 6], p[t + 7]]).wrapping_add(k as u32);
            p[t + 4..t + 8].copy_from_slice(&seq.to_be_bytes());
            p[t + 13] &= !0x80; // CWR
        }
    }
    Some((a, b))
}
// w28-v end
