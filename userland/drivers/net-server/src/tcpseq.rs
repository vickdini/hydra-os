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

/// RFC 6528: ISS = M + F(4-tuple, secret); M a 4 µs clock (250 000 a second), F a keyed PRF
/// (SipHash-2-4 with the per-boot key).
///
/// For one 4-tuple the value grows by 2 500 per tick: a later connection to the same peer
/// and ports starts above where the last one ended (it sent less than that much a tick).
pub fn iss(ticks: u64, key: [u64; 2], lip: [u8; 4], lport: u16, rip: [u8; 4], rport: u16) -> u32 {
    let m = ticks.wrapping_mul(250_000 / TICKS_PER_SEC) as u32;
    m.wrapping_add(tuple_hash(key, lip, lport, rip, rport))
}

/// F of RFC 6528: SipHash-2-4 of the 4-tuple under `key` (review 1: a real PRF; the key
/// comes from RDRAND where the CPU has it).
pub fn tuple_hash(key: [u64; 2], lip: [u8; 4], lport: u16, rip: [u8; 4], rport: u16) -> u32 {
    let mut m = [0u8; 12];
    m[..4].copy_from_slice(&lip);
    m[4..6].copy_from_slice(&lport.to_be_bytes());
    m[6..10].copy_from_slice(&rip);
    m[10..12].copy_from_slice(&rport.to_be_bytes());
    let h = siphash24(key, &m);
    (h ^ (h >> 32)) as u32
}

/// SipHash-2-4 (Aumasson and Bernstein) of `msg` under the 128-bit key `k` (k0, k1 as the
/// little-endian halves of the 16 key bytes).
pub fn siphash24(k: [u64; 2], msg: &[u8]) -> u64 {
    let mut v = [k[0] ^ 0x736f_6d65_7073_6575, k[1] ^ 0x646f_7261_6e64_6f6d, k[0] ^ 0x6c79_6765_6e65_7261, k[1] ^ 0x7465_6462_7974_6573];
    fn round(v: &mut [u64; 4]) {
        v[0] = v[0].wrapping_add(v[1]);
        v[1] = v[1].rotate_left(13) ^ v[0];
        v[0] = v[0].rotate_left(32);
        v[2] = v[2].wrapping_add(v[3]);
        v[3] = v[3].rotate_left(16) ^ v[2];
        v[0] = v[0].wrapping_add(v[3]);
        v[3] = v[3].rotate_left(21) ^ v[0];
        v[2] = v[2].wrapping_add(v[1]);
        v[1] = v[1].rotate_left(17) ^ v[2];
        v[2] = v[2].rotate_left(32);
    }
    let mut chunks = msg.chunks_exact(8);
    for c in &mut chunks {
        let m = u64::from_le_bytes([c[0], c[1], c[2], c[3], c[4], c[5], c[6], c[7]]);
        v[3] ^= m;
        round(&mut v);
        round(&mut v);
        v[0] ^= m;
    }
    let rest = chunks.remainder();
    let mut last = (msg.len() as u64 & 0xff) << 56;
    for (i, &b) in rest.iter().enumerate() {
        last |= (b as u64) << (8 * i);
    }
    v[3] ^= last;
    round(&mut v);
    round(&mut v);
    v[0] ^= last;
    v[2] ^= 0xff;
    for _ in 0..4 {
        round(&mut v);
    }
    v[0] ^ v[1] ^ v[2] ^ v[3]
}

/// First ephemeral port of a new stack (RFC 6056): somewhere in `first..=65535`, from the
/// keyed hash of `seed` (the clock and the stack's handle generation).
pub fn first_port(key: [u64; 2], seed: u64, first: u16) -> u16 {
    let span = (u16::MAX - first) as u64 + 1;
    first + (siphash24(key, &seed.to_le_bytes()) % span) as u16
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

/// The SipHash key made from raw samples (RDRAND values, time stamp counter jitter, the
/// clock, addresses): each half a SipHash of all of them under a fixed key and a domain byte.
pub fn key_from(samples: &[u64]) -> [u64; 2] {
    let mut b = [0u8; 8 * 16 + 1];
    let n = samples.len().min(16);
    for (i, v) in samples[..n].iter().enumerate() {
        b[8 * i..8 * i + 8].copy_from_slice(&v.to_le_bytes());
    }
    let fixed = [0x0706_0504_0302_0100, 0x0f0e_0d0c_0b0a_0908];
    let mut out = [0u64; 2];
    for (d, o) in out.iter_mut().enumerate() {
        b[8 * n] = d as u8;
        *o = siphash24(fixed, &b[..8 * n + 1]);
    }
    out
}

/// What to do with an incoming RST (review 1: RFC 5961 section 3, against blind resets).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RstAct {
    /// Reset the connection.
    Reset,
    /// In the window but not at RCV.NXT: send an ACK (the challenge), keep the connection.
    ChallengeAck,
    /// Not acceptable: drop it.
    Drop,
}

/// RFC 9293 3.10.7.3 in SYN-SENT (a RST counts only with an ACK of our SYN:
/// `ISS < SEG.ACK =< SND.NXT`); else RFC 5961 3.2: `SEG.SEQ == RCV.NXT` resets, any other
/// sequence number in `RCV.NXT .. RCV.NXT+RCV.WND` gets a challenge ACK, the rest is dropped.
pub fn rst_action(syn_sent: bool, ack_flag: bool, seq: u32, ack: u32, iss: u32, snd_nxt: u32, rcv_nxt: u32, rcv_wnd: u32) -> RstAct {
    if syn_sent {
        let ok = ack_flag && (ack.wrapping_sub(iss) as i32) > 0 && (ack.wrapping_sub(snd_nxt) as i32) <= 0;
        return if ok { RstAct::Reset } else { RstAct::Drop };
    }
    if seq == rcv_nxt {
        return RstAct::Reset;
    }
    let off = seq.wrapping_sub(rcv_nxt);
    if off < rcv_wnd.max(1) { RstAct::ChallengeAck } else { RstAct::Drop }
}
