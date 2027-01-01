// SPDX-License-Identifier: GPL-3.0-only
use crate::tcpseq::*;

const L: [u8; 4] = [10, 68, 0, 2];
const R: [u8; 4] = [203, 0, 113, 82];

/// The VM case: the same 4-tuple again a few seconds later starts above where the old
/// connection ended (the server's TIME-WAIT takes the new SYN), for any key and any start.
#[test]
fn same_tuple_later_is_newer() {
    for k in 0..2000u64 {
        let key = [k.wrapping_mul(0x2545_F491_4F6C_DD1D) | 1, k ^ 0x55];
        let t0 = k * 7919 % 1_000_000;
        let old = iss(t0, key, L, 49152, R, 8090);
        let old_end = old.wrapping_add(1 + 89 + 1); // SYN, a request, FIN
        for dt in [1u64, 3, 100, 300, 6000] {
            let new = iss(t0 + dt, key, L, 49152, R, 8090);
            assert!((new.wrapping_sub(old_end) as i32) > 0, "key {key:?} t0 {t0} dt {dt}");
        }
    }
}

/// Different tuples (other ports, other peers) are not guessable from each other.
#[test]
fn tuples_spread() {
    let key = [0x1234_5678_9ABC_DEF1, 7];
    let mut seen = std::collections::BTreeSet::new();
    for p in 49152..49152 + 512u16 {
        seen.insert(iss(5, key, L, p, R, 8090));
    }
    assert_eq!(seen.len(), 512);
    assert_ne!(iss(5, key, L, 50000, R, 80), iss(5, key, L, 50000, [203, 0, 113, 81], 80));
    assert_ne!(iss(5, key, L, 50000, R, 80), iss(5, [key[0] ^ 2, key[1]], L, 50000, R, 80));
}

/// SYN-SENT: our SYN's ACK is fine, an ACK of anything else (the old connection's) gets a
/// reset with SEQ=SEG.ACK; no ACK flag or a RST: nothing.
#[test]
fn syn_sent_ack_check() {
    let iss0 = 3_094_156_341u32;
    let nxt = iss0.wrapping_add(1);
    assert_eq!(syn_sent_reset(true, false, nxt, iss0, nxt), None);
    // the TIME-WAIT answer of the VM capture: ack 91 of the old connection
    let old_ack = 3_479_861_449u32.wrapping_add(91);
    assert_eq!(syn_sent_reset(true, false, old_ack, iss0, nxt), Some(old_ack));
    assert_eq!(syn_sent_reset(true, false, iss0, iss0, nxt), Some(iss0));
    assert_eq!(syn_sent_reset(true, false, nxt.wrapping_add(1), iss0, nxt), Some(nxt.wrapping_add(1)));
    assert_eq!(syn_sent_reset(false, false, old_ack, iss0, nxt), None);
    assert_eq!(syn_sent_reset(true, true, old_ack, iss0, nxt), None);
    // around the wrap
    let w = u32::MAX;
    assert_eq!(syn_sent_reset(true, false, 0, w, 0), None);
}

/// A new stack's first port: in range, and not always the same.
#[test]
fn first_ports() {
    let mut seen = std::collections::BTreeSet::new();
    for s in 0..1000u64 {
        let p = first_port([3, 4], s, 49152);
        assert!(p >= 49152);
        seen.insert(p);
    }
    assert!(seen.len() > 900, "{}", seen.len());
    assert!(seen.iter().any(|&p| p > 60000));
    assert_eq!(first_port([3, 4], 7, u16::MAX), u16::MAX);
}

/// SipHash-2-4's reference vectors (the paper's appendix: key 00..0f, messages 00..len-1).
#[test]
fn siphash_vectors() {
    let k = [0x0706_0504_0302_0100u64, 0x0f0e_0d0c_0b0a_0908];
    let m: Vec<u8> = (0u8..64).collect();
    assert_eq!(siphash24(k, &m[..0]), 0x726f_db47_dd0e_0e31);
    assert_eq!(siphash24(k, &m[..1]), 0x74f8_39c5_93dc_67fd);
    assert_eq!(siphash24(k, &m[..8]), 0x93f5_f579_9a93_2462);
    assert_eq!(siphash24(k, &m[..15]), 0xa129_ca61_49be_45e5);
}

/// The key from samples: different samples, different keys; both halves differ.
#[test]
fn key_from_samples() {
    let a = key_from(&[1, 2, 3]);
    assert_ne!(a, key_from(&[1, 2, 4]));
    assert_ne!(a[0], a[1]);
    assert_eq!(a, key_from(&[1, 2, 3]));
}

/// RFC 5961 3.2 and RFC 9293 SYN-SENT for incoming resets.
#[test]
fn rst_rules() {
    let (iss, nxt, rcv, wnd) = (1000u32, 1001u32, 5000u32, 65535u32);
    // SYN-SENT: only with an ACK of our SYN
    assert_eq!(rst_action(true, true, 0, nxt, iss, nxt, 0, 0), RstAct::Reset);
    assert_eq!(rst_action(true, false, 0, 0, iss, nxt, 0, 0), RstAct::Drop);
    assert_eq!(rst_action(true, true, 0, 77, iss, nxt, 0, 0), RstAct::Drop);
    assert_eq!(rst_action(true, true, 0, iss, iss, nxt, 0, 0), RstAct::Drop);
    // synchronized: exactly RCV.NXT resets
    assert_eq!(rst_action(false, false, rcv, 0, iss, nxt, rcv, wnd), RstAct::Reset);
    assert_eq!(rst_action(false, true, rcv, 12345, iss, nxt, rcv, wnd), RstAct::Reset);
    // in the window elsewhere: a challenge ACK, the connection stays
    assert_eq!(rst_action(false, false, rcv + 1, 0, iss, nxt, rcv, wnd), RstAct::ChallengeAck);
    assert_eq!(rst_action(false, false, rcv + wnd - 1, 0, iss, nxt, rcv, wnd), RstAct::ChallengeAck);
    // outside: dropped (a blind guess)
    assert_eq!(rst_action(false, false, rcv + wnd, 0, iss, nxt, rcv, wnd), RstAct::Drop);
    assert_eq!(rst_action(false, false, rcv - 1, 0, iss, nxt, rcv, wnd), RstAct::Drop);
    assert_eq!(rst_action(false, false, rcv.wrapping_add(0x8000_0000), 0, iss, nxt, rcv, wnd), RstAct::Drop);
    // a closed window: only RCV.NXT counts as in the window
    assert_eq!(rst_action(false, false, rcv + 1, 0, iss, nxt, rcv, 0), RstAct::Drop);
    // around the wrap
    let r = u32::MAX - 10;
    assert_eq!(rst_action(false, false, 5, 0, iss, nxt, r, wnd), RstAct::ChallengeAck);
}

// w31-m: RFC 1337, RFC 5961 4.2 and 7
#[test]
fn time_wait_ignores_resets() {
    let (iss, nxt, rcv, wnd) = (1000u32, 1200u32, 5000u32, 0u32);
    // exact RCV.NXT, in the window, anywhere: TIME-WAIT drops every RST (no challenge ACK)
    for seq in [rcv, rcv + 1, rcv + 60000, 7, rcv.wrapping_sub(1)] {
        for ack in [false, true] {
            assert_eq!(seg_action(Phase::TimeWait, true, false, ack, seq, nxt, iss, nxt, rcv, wnd), SegAct::Drop, "seq {seq}");
            assert_eq!(seg_action(Phase::TimeWait, true, true, ack, seq, nxt, iss, nxt, rcv, wnd), SegAct::Drop, "RST+SYN seq {seq}");
        }
    }
    // a synchronized connection still takes an exact one, challenges an in-window one
    assert_eq!(seg_action(Phase::Synchronized, true, false, true, rcv, nxt, iss, nxt, rcv, 8192), SegAct::Reset);
    assert_eq!(seg_action(Phase::Synchronized, true, false, true, rcv + 9, nxt, iss, nxt, rcv, 8192), SegAct::ChallengeAck);
    assert_eq!(seg_action(Phase::Synchronized, true, false, true, rcv + 9000, nxt, iss, nxt, rcv, 8192), SegAct::Drop);
    // SYN-SENT keeps the RFC 9293 rule
    assert_eq!(seg_action(Phase::SynSent, true, false, true, 0, nxt, iss, nxt, 0, 0), SegAct::Reset);
    assert_eq!(seg_action(Phase::SynSent, true, false, false, 0, 0, iss, nxt, 0, 0), SegAct::Drop);
}

#[test]
fn syn_on_synchronized_gets_challenge_ack() {
    let (iss, nxt, rcv, wnd) = (1000u32, 1200u32, 5000u32, 8192u32);
    // in the window, at RCV.NXT, outside it, with and without ACK: always a challenge ACK
    for seq in [rcv, rcv + 1, rcv + wnd - 1, rcv + wnd, rcv.wrapping_sub(1), rcv.wrapping_add(0x8000_0000)] {
        for ack in [false, true] {
            assert_eq!(seg_action(Phase::Synchronized, false, true, ack, seq, nxt, iss, nxt, rcv, wnd), SegAct::ChallengeAck, "seq {seq}");
            assert_eq!(seg_action(Phase::TimeWait, false, true, ack, seq, nxt, iss, nxt, rcv, 0), SegAct::ChallengeAck, "TIME-WAIT seq {seq}");
        }
    }
    // SYN-SENT and SYN-RECEIVED handle SYNs themselves (the SYN-ACK; a retransmitted SYN)
    assert_eq!(seg_action(Phase::SynSent, false, true, true, 0, iss + 1, iss, iss + 1, 0, 0), SegAct::Pass);
    assert_eq!(seg_action(Phase::Other, false, true, false, 0, 0, iss, iss + 1, rcv, wnd), SegAct::Pass);
    // plain segments pass
    assert_eq!(seg_action(Phase::Synchronized, false, false, true, rcv, nxt, iss, nxt, rcv, wnd), SegAct::Pass);
    assert_eq!(seg_action(Phase::TimeWait, false, false, true, rcv, nxt, iss, nxt, rcv, 0), SegAct::Pass);
}

#[test]
fn challenge_acks_rate_limited() {
    let mut l = ChallengeLimit::new();
    // a burst in one second: between limit/2 and limit/2 + limit - 1 go out, the rest not
    let mut rng = 0x1234_5678_9abc_def0u64;
    let mut next = move |_s: u64| {
        rng ^= rng << 13;
        rng ^= rng >> 7;
        rng ^= rng << 17;
        rng
    };
    let mut total = 0u64;
    let mut seen = std::collections::BTreeSet::new();
    for sec in 0..200u64 {
        let t = 1000 + sec * TICKS_PER_SEC;
        let mut n = 0u32;
        for i in 0..5000u64 {
            if l.take(t + i % TICKS_PER_SEC, CHALLENGE_ACK_LIMIT, &mut next) {
                n += 1;
            }
        }
        assert!((500..=1499).contains(&n), "second {sec}: {n}");
        total += n as u64;
        seen.insert(n);
    }
    // about the limit on average, and not the same number every second (CVE-2016-5696)
    let avg = total / 200;
    assert!((900..=1100).contains(&avg), "average {avg}");
    assert!(seen.len() > 100, "{} distinct counts", seen.len());
    // a new second gives a new allowance; the random source is read once a second
    let mut calls = 0;
    let mut l = ChallengeLimit::new();
    for _ in 0..10 {
        l.take(50, 10, |_| {
            calls += 1;
            0
        });
    }
    assert_eq!(calls, 1);
    assert!(!l.take(99, 10, |_| 0), "5 (limit/2 + 0) in the first second, then none");
    assert!(l.take(100, 10, |_| 9));
    // a limit of 0 or 1 still works
    let mut l = ChallengeLimit::new();
    assert!(l.take(0, 1, |_| 5));
    assert!(!l.take(1, 1, |_| 5));
    let mut l = ChallengeLimit::new();
    assert!(!l.take(0, 0, |_| 5));
}
