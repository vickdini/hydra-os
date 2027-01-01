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

// w31-m: TIME-WAIT as Linux's default, RFC 5961 4.2 and 7
#[test]
fn time_wait_takes_only_exact_resets() {
    let (iss, nxt, rcv, wnd) = (1000u32, 1200u32, 5000u32, 0u32);
    // an RST at exactly RCV.NXT ends TIME-WAIT (the w30-p case: a peer in SYN-SENT answers
    // our old ACK with <SEQ=SEG.ACK><CTL=RST>); any other is dropped, no challenge ACK
    for ack in [false, true] {
        assert_eq!(seg_action(Phase::TimeWait, true, false, ack, rcv, nxt, iss, nxt, rcv, wnd), SegAct::Reset);
        assert_eq!(seg_action(Phase::TimeWait, true, true, ack, rcv, nxt, iss, nxt, rcv, wnd), SegAct::Reset, "RST+SYN");
    }
    for seq in [rcv + 1, rcv + 60000, 7, rcv.wrapping_sub(1)] {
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
        }
    }
    // TIME-WAIT: a SYN with ACK, or not above RCV.NXT, still gets a challenge ACK
    for seq in [rcv, rcv.wrapping_sub(1), rcv.wrapping_sub(70000), rcv.wrapping_add(0x8000_0000)] {
        assert_eq!(seg_action(Phase::TimeWait, false, true, false, seq, nxt, iss, nxt, rcv, 0), SegAct::ChallengeAck, "TIME-WAIT seq {seq}");
    }
    for seq in [rcv, rcv + 1, rcv + 70000] {
        assert_eq!(seg_action(Phase::TimeWait, false, true, true, seq, nxt, iss, nxt, rcv, 0), SegAct::ChallengeAck, "TIME-WAIT SYN+ACK seq {seq}");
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

/// Review 1 of w31-m: a new SYN for the 4-tuple in TIME-WAIT, above the old connection's
/// RCV.NXT, reuses it (before: a challenge ACK, the peer's RST dropped, again and again).
#[test]
fn time_wait_reused_by_a_newer_syn() {
    let (iss, nxt) = (1000u32, 1200u32);
    for rcv in [5000u32, u32::MAX - 3, 0] {
        for d in [1u32, 2, 2500, 250_000, 0x7fff_ffff] {
            let seq = rcv.wrapping_add(d);
            assert_eq!(seg_action(Phase::TimeWait, false, true, false, seq, nxt, iss, nxt, rcv, 0), SegAct::Reuse, "rcv {rcv} +{d}");
            // only in TIME-WAIT: a synchronized connection challenges it
            assert_eq!(seg_action(Phase::Synchronized, false, true, false, seq, nxt, iss, nxt, rcv, 8192), SegAct::ChallengeAck);
        }
    }
    // the w30-p client: a later connection's ISS is above the old one's end, so a server in
    // TIME-WAIT takes it as a new connection at once
    let key = [0x0123_4567_89ab_cdefu64, 0xfedc_ba98_7654_3210];
    let old = iss_of(1000, key);
    let old_end = old.wrapping_add(1 + 89 + 1);
    let new = iss_of(1300, key);
    assert_eq!(seg_action(Phase::TimeWait, false, true, false, new, 0, 0, 0, old_end, 0), SegAct::Reuse);
}

fn iss_of(t: u64, key: [u64; 2]) -> u32 {
    iss(t, key, L, 49152, R, 8090)
}

/// Review 1 of w31-m: at most one challenge ACK per connection per 500 ms, as Linux's
/// tcp_invalid_ratelimit; the stack's salt is chosen once and never 0.
#[test]
fn challenge_acks_limited_per_connection_and_salted() {
    let mut last = u64::MAX;
    assert!(conn_challenge_ok(&mut last, 7));
    for t in 8..7 + CHALLENGE_ACK_GAP {
        assert!(!conn_challenge_ok(&mut last, t), "tick {t}");
    }
    assert!(conn_challenge_ok(&mut last, 7 + CHALLENGE_ACK_GAP));
    assert_eq!(last, 7 + CHALLENGE_ACK_GAP);
    // a fresh connection at tick 0 may send one
    let mut last = u64::MAX;
    assert!(conn_challenge_ok(&mut last, 0));
    assert!(!conn_challenge_ok(&mut last, 1));
    // the salt
    let mut l = ChallengeLimit::new();
    let mut made = 0;
    assert_eq!(l.salt(|| { made += 1; 0 }), 1, "0 becomes 1");
    assert_eq!(l.salt(|| { made += 1; 99 }), 1);
    assert_eq!(made, 1);
    let mut l2 = ChallengeLimit::new();
    assert_eq!(l2.salt(|| 0xdead_beef), 0xdead_beef);
    // different salts give different allowances for the same second (two stacks), through
    // allowance_rand, the function stack.rs calls
    let k = [3u64, 4u64];
    let allowance = |salt: u64| {
        let mut l = ChallengeLimit::new();
        let mut n = 0;
        while l.take(500, CHALLENGE_ACK_LIMIT, |sec| allowance_rand(k, sec, salt)) {
            n += 1;
        }
        n
    };
    let counts: std::collections::BTreeSet<u32> = (1..40u64).map(allowance).collect();
    assert!(counts.len() > 30, "{} distinct allowances over 39 salts", counts.len());
}

/// Review 2 of w31-m: allowance_rand depends on the salt, the second and the key (and is
/// SipHash-2-4 of the second and the salt, little-endian).
#[test]
fn allowance_rand_mixes_salt_second_and_key() {
    let k = [0x0706_0504_0302_0100u64, 0x0f0e_0d0c_0b0a_0908];
    let a = allowance_rand(k, 77, 1);
    assert_ne!(a, allowance_rand(k, 77, 2), "salt ignored");
    assert_ne!(a, allowance_rand(k, 78, 1), "second ignored");
    assert_ne!(a, allowance_rand([1, 2], 77, 1), "key ignored");
    assert_eq!(a, allowance_rand(k, 77, 1));
    let mut m = [0u8; 16];
    m[..8].copy_from_slice(&77u64.to_le_bytes());
    m[8..].copy_from_slice(&1u64.to_le_bytes());
    assert_eq!(a, siphash24(k, &m));
    // many salts: the second's allowance (limit/2 + rand % limit) spreads out
    let n: std::collections::BTreeSet<u64> = (1..200u64).map(|s| allowance_rand(k, 5, s) % CHALLENGE_ACK_LIMIT as u64).collect();
    assert!(n.len() > 150, "{} distinct", n.len());
}

/// Review 2 of w31-m: a newer SYN ends TIME-WAIT only where a listener takes it; else a
/// challenge ACK and TIME-WAIT stays. Other actions pass through unchanged.
#[test]
fn time_wait_reuse_needs_a_listener() {
    let (iss, nxt, rcv) = (1000u32, 1200u32, 5000u32);
    let act = seg_action(Phase::TimeWait, false, true, false, rcv + 10, 0, iss, nxt, rcv, 0);
    assert_eq!(act, SegAct::Reuse);
    assert_eq!(tw_syn_action(act, true), SegAct::Reuse);
    assert_eq!(tw_syn_action(act, false), SegAct::ChallengeAck);
    for a in [SegAct::Pass, SegAct::Reset, SegAct::ChallengeAck, SegAct::Drop] {
        assert_eq!(tw_syn_action(a, false), a);
        assert_eq!(tw_syn_action(a, true), a);
    }
}

/// Review 2 of w31-m: the reusing connection's ISS is above the old SND.NXT: the clock's if
/// it is, else SND.NXT + 65537 (also across the wrap).
#[test]
fn reuse_iss_is_above_the_old_connection() {
    assert_eq!(reuse_iss(10_000, 9_000), 10_000);
    assert_eq!(reuse_iss(9_000, 9_000), 9_000 + 65537);
    assert_eq!(reuse_iss(8_000, 9_000), 9_000 + 65537);
    assert_eq!(reuse_iss(5, u32::MAX - 5), 5, "above across the wrap");
    assert_eq!(reuse_iss(u32::MAX - 5, 5), 5 + 65537);
    assert_eq!(reuse_iss(0, u32::MAX - 100), 0);
    assert_eq!(reuse_iss(u32::MAX - 200, u32::MAX - 100), (u32::MAX - 100).wrapping_add(65537));
    for old in [0u32, 1, 0x7fff_ffff, 0x8000_0000, u32::MAX] {
        for clock in [0u32, 7, old, old.wrapping_sub(1), old.wrapping_add(1), old.wrapping_add(0x4000_0000)] {
            let i = reuse_iss(clock, old);
            assert!((i.wrapping_sub(old) as i32) > 0, "clock {clock} old {old}: {i}");
        }
    }
}
