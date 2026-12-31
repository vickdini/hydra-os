// SPDX-License-Identifier: GPL-3.0-only
//! w30-p: TCP initial sequence numbers, the first ephemeral port of a new stack and the
//! SYN-SENT acknowledgement check (RFC 9293 3.10.7.3, RFC 6528, RFC 6056).
//!
//! Why (VM-proven, docs/vpn.md "wave 30"): a per-app tunnel's namespace is new after
//! `tunnel down`/`up`, so its stack's first connection took port 49152 again, to the same
//! server as the connection just before it; the server still held that 4-tuple in
//! TIME-WAIT. Our initial sequence number was a hash of the clock, below the old one about
//! half of the time, so the server took the SYN for an old duplicate and answered with the
//! old connection's ACK. In SYN-SENT that ACK was dropped without the RST the RFC asks for,
//! so the server never left TIME-WAIT and every SYN retransmission got the same answer:
//! "Failed to connect ... after 32 s". Now (1) such an ACK is answered with
//! `<SEQ=SEG.ACK><CTL=RST>`, which ends the server's TIME-WAIT, (2) the sequence number
//! grows with the clock for the same 4-tuple (RFC 6528), so a new SYN is newer than the old
//! connection's, and (3) a new stack starts its ephemeral ports at a random place.

/// Ticks per second of the clock given to [`iss`] (the PIT, 100 Hz).
pub const TICKS_PER_SEC: u64 = 100;

/// RFC 6528: ISS = M + F(4-tuple, secret); M a 4 µs clock (250 000 a second), F a keyed hash.
///
/// For one 4-tuple the value grows by 2 500 per tick: a later connection to the same peer
/// and ports starts above where the last one ended (it sent less than that much a tick).
pub fn iss(ticks: u64, secret: u64, lip: [u8; 4], lport: u16, rip: [u8; 4], rport: u16) -> u32 {
    let m = ticks.wrapping_mul(250_000 / TICKS_PER_SEC) as u32;
    m.wrapping_add(tuple_hash(secret, lip, lport, rip, rport))
}

/// A keyed mix of the 4-tuple (SipHash-like rounds; not cryptographic, keyed per boot).
pub fn tuple_hash(secret: u64, lip: [u8; 4], lport: u16, rip: [u8; 4], rport: u16) -> u32 {
    let a = u32::from_be_bytes(lip) as u64;
    let b = u32::from_be_bytes(rip) as u64;
    let mut x = secret ^ (a << 32 | b);
    x = mix(x ^ ((lport as u64) << 16 | rport as u64).wrapping_mul(0x9E37_79B9_7F4A_7C15));
    x = mix(x ^ secret.rotate_left(29));
    (x ^ (x >> 32)) as u32
}

/// splitmix64's finaliser.
fn mix(mut z: u64) -> u64 {
    z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    z ^ (z >> 31)
}

/// First ephemeral port of a new stack (RFC 6056): somewhere in `first..=65535` from `seed`.
pub fn first_port(seed: u64, first: u16) -> u16 {
    let span = (u16::MAX - first) as u64 + 1;
    first + (mix(seed) % span) as u16
}

/// RFC 9293 3.10.7.3, SYN-SENT: an ACK not acknowledging our SYN (`SEG.ACK =< ISS` or
/// `SEG.ACK > SND.NXT`), without RST, must be answered with `<SEQ=SEG.ACK><CTL=RST>`.
/// Returns that reset's sequence number, or `None` when there is nothing to answer.
pub fn syn_sent_reset(ack_flag: bool, rst_flag: bool, seg_ack: u32, iss: u32, snd_nxt: u32) -> Option<u32> {
    if !ack_flag || rst_flag {
        return None;
    }
    let ok = (seg_ack.wrapping_sub(iss) as i32) > 0 && (seg_ack.wrapping_sub(snd_nxt) as i32) <= 0;
    if ok { None } else { Some(seg_ack) }
}
