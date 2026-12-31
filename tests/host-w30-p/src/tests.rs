// SPDX-License-Identifier: GPL-3.0-only
use crate::tcpseq::*;

const L: [u8; 4] = [10, 68, 0, 2];
const R: [u8; 4] = [203, 0, 113, 82];

/// The VM case: the same 4-tuple again a few seconds later starts above where the old
/// connection ended (the server's TIME-WAIT takes the new SYN), for any key and any start.
#[test]
fn same_tuple_later_is_newer() {
    for k in 0..2000u64 {
        let key = k.wrapping_mul(0x2545_F491_4F6C_DD1D) | 1;
        let t0 = k * 7919 % 1_000_000;
        let old = iss(t0, key, L, 49152, R, 8090);
        let old_end = old.wrapping_add(1 + 89 + 1); // SYN, a request, FIN
        for dt in [1u64, 3, 100, 300, 6000] {
            let new = iss(t0 + dt, key, L, 49152, R, 8090);
            assert!((new.wrapping_sub(old_end) as i32) > 0, "key {key} t0 {t0} dt {dt}");
        }
    }
}

/// Different tuples (other ports, other peers) are not guessable from each other.
#[test]
fn tuples_spread() {
    let key = 0x1234_5678_9ABC_DEF1;
    let mut seen = std::collections::BTreeSet::new();
    for p in 49152..49152 + 512u16 {
        seen.insert(iss(5, key, L, p, R, 8090));
    }
    assert_eq!(seen.len(), 512);
    assert_ne!(iss(5, key, L, 50000, R, 80), iss(5, key, L, 50000, [203, 0, 113, 81], 80));
    assert_ne!(iss(5, key, L, 50000, R, 80), iss(5, key ^ 2, L, 50000, R, 80));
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
        let p = first_port(s, 49152);
        assert!(p >= 49152);
        seen.insert(p);
    }
    assert!(seen.len() > 900, "{}", seen.len());
    assert!(seen.iter().any(|&p| p > 60000));
    assert_eq!(first_port(7, u16::MAX), u16::MAX);
}
