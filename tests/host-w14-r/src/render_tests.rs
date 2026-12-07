//! The pure parts: encodings, entries, the hang detector, the batch checker.

use crate::render::*;

#[test]
fn entries_round_trip_above_4_gib() {
    for a in [0x1000u64, 0xFFFF_F000, 0x1_2345_6000, 0x7F_FFFF_F000] {
        assert_eq!(pte_addr(pte(a, true)), Some(a));
        assert_eq!(pte_addr(pte(a, false)), Some(a));
        assert_eq!(pde_addr(pde(a)), Some(a));
    }
    assert_eq!(pte(0x1000, true) & 0xE, 0x4, "LLC write-back");
    assert_eq!(pte(0x1000, false) & 0xE, 0, "uncached");
    assert_eq!(pte_addr(0), None);
    assert_eq!(VM_SIZE, 2 << 30);
}

#[test]
fn pd_base_counts_64_byte_units_of_the_table() {
    // entries 16.. start 64 bytes into the table
    assert_eq!(pd_base(16), 1 << 16);
    assert_eq!(pd_base(65536), (65536 * 4 / 64) << 16);
}

#[test]
fn ring_sequences_have_the_documented_shape() {
    let s = start_batch(0x10_0000);
    assert_eq!(s[0], MI_BB_START | BB_PPGTT_HSW | BB_NON_SECURE_HSW);
    assert_eq!(s[0] >> 23, 0x31);
    let f = finish(0x1000, 7);
    assert_eq!(f[0], PIPE_CONTROL);
    assert!(f[1] & PC_CS_STALL != 0 && f[1] & PC_QW_WRITE != 0 && f[1] & PC_GLOBAL_GTT != 0);
    assert_eq!((f[2], f[3]), (0x1000 + HWS_SEQNO, 7));
    assert_eq!(f[5], MI_USER_INTERRUPT);
    let i = invalidate(0x1000);
    assert!(i[1] & PC_TLB_INVALIDATE != 0);
    let c = set_context(0x40_0000, true);
    assert_eq!(c[2], MI_SET_CONTEXT);
    assert_eq!(c[3], 0x40_0000 | CTX_MM_SPACE_GTT | CTX_SAVE_EXT | CTX_RESTORE_EXT | CTX_RESTORE_INHIBIT);
    assert_eq!(set_context(0x40_0000, false)[3] & CTX_RESTORE_INHIBIT, 0);
    let l = load_pd(0x1000, 5 << 16);
    assert_eq!(l[0], mi_lri(2));
    assert_eq!(command_len(l[0]), Some(5));
    assert_eq!(command_len(l[5]), Some(3));
    // every sequence is whole commands
    for seq in [&l[..], &c[..], &f[..], &i[..], &s[..]] {
        let mut k = 0;
        while k < seq.len() {
            k += command_len(seq[k]).unwrap();
        }
        assert_eq!(k, seq.len());
    }
}

#[test]
fn seqno_comparison_wraps() {
    assert!(seqno_passed(5, 5));
    assert!(seqno_passed(6, 5));
    assert!(!seqno_passed(4, 5));
    assert!(seqno_passed(2, u32::MAX - 1));
    assert!(!seqno_passed(u32::MAX - 1, 2));
}

#[test]
fn hang_detector_rules() {
    let mut h = Hang::default();
    assert!(!h.tick(0, false, 1, 0x100));
    assert!(!h.tick(0, true, 1, 0x100));
    // ACTHD stuck past 1.5 s
    assert!(!h.tick(1_400_000, true, 1, 0x100));
    assert!(h.tick(1_600_000, true, 1, 0x100));
    // moving ACTHD but no seqno for 6 s (a loop)
    let mut h = Hang::default();
    let mut t = 0;
    let mut hung = false;
    while t < 7_000_000 && !hung {
        hung = h.tick(t, true, 1, (t / 1000) as u32);
        t += 100_000;
    }
    assert!(hung && t > Hang::SEQNO_US);
    // progress resets both timers; idle stops watching
    let mut h = Hang::default();
    for k in 0..100u32 {
        assert!(!h.tick(k as u64 * 1_000_000, true, k, 0x100));
    }
    assert!(!h.tick(500_000_000, false, 0, 0));
    assert!(!h.tick(500_000_001, true, 0, 0));
}

#[test]
fn checker_passes_crocus_like_batches() {
    let b = [
        0x6904_0000,                    // PIPELINE_SELECT 3D
        0x7801_0008, 1, 2, 3, 4, 5, 6, 7, 8, 9, // STATE_BASE_ADDRESS (10 dwords)
        0x780B_0001,                    // 3DSTATE_VF_STATISTICS
        PIPE_CONTROL, PC_RT_FLUSH | PC_CS_STALL, 0, 0, 0,
        mi_lri(3), 0xB010, 1, 0xB020, 2, 0xB024, 3, // L3 config
        MI_SRM, 0x2358, 0x1000,         // timestamp to a buffer
        MI_LRM, 0x2400, 0x2000,         // MI_PREDICATE_SRC0
        mi(0x2A, 1), 0x2600, 0x2408,    // LOAD_REGISTER_REG GPR0 -> SRC1
        mi(0x0C, 0),                    // MI_PREDICATE
        MI_STORE_DWORD_IMM, 0, 0x3000, 5,
        0x7B00_0005, 0, 3, 0, 1, 0, 0,  // 3DPRIMITIVE
        MI_NOOP,
        MI_BATCH_BUFFER_END,
        0xFFFF_FFFF,                    // (after the end: not looked at)
    ];
    assert_eq!(check_batch(&b), Ok(()));
}

#[test]
fn checker_refuses_what_a_batch_must_not_do() {
    let end = MI_BATCH_BUFFER_END;
    assert_eq!(check_batch(&[MI_STORE_DWORD_IMM | MI_GLOBAL_GTT, 0, 0, 0, end]), Err(Refused::GlobalGtt(0)));
    assert_eq!(check_batch(&[MI_NOOP, PIPE_CONTROL, PC_QW_WRITE | PC_GLOBAL_GTT, 0, 0, 0, end]), Err(Refused::GlobalGtt(1)));
    assert_eq!(check_batch(&[MI_SRM | MI_GLOBAL_GTT, 0x2358, 0, end]), Err(Refused::GlobalGtt(0)));
    // registers outside the list: the ring's, the page directory, the GTT's, fences
    for r in [0x2034u32, 0x2228, 0x2220, 0x20C0, 0x100000, 0x229C, 0x7000, 0xA188] {
        assert_eq!(check_batch(&[mi_lri(1), r, 0, end]), Err(Refused::Register(0, r)), "{:#x}", r);
        assert_eq!(check_batch(&[MI_LRM, r, 0, end]), Err(Refused::Register(0, r)));
    }
    assert!(matches!(check_batch(&[mi(0x2A, 1), 0x2600, 0x2228, end]), Err(Refused::Register(..))));
    // privileged MI commands
    for h in [MI_SET_CONTEXT, mi(0x23, 1) /* UPDATE_GTT */, mi(0x21, 1) /* STORE_DATA_INDEX */, mi(0x26, 2) /* FLUSH_DW */, mi(0x28, 1) /* REPORT_PERF_COUNT */, mi(0x16, 0) /* SEMAPHORE_MBOX */] {
        assert!(matches!(check_batch(&[h, 0, 0, 0, end]), Err(Refused::Command(0, _))), "{:#x}", h);
    }
    assert_eq!(check_batch(&[MI_BB_START | BB_PPGTT_HSW, 0, end]), Err(Refused::Chain(0)));
    // 2D commands, truncation, no end, odd LRI
    assert!(matches!(check_batch(&[0x5430_0006, 0, 0, 0, 0, 0, 0, 0, end]), Err(Refused::Command(0, _))));
    assert_eq!(check_batch(&[0x7801_0008, 1, 2]), Err(Refused::Truncated(0)));
    assert_eq!(check_batch(&[MI_NOOP, MI_NOOP]), Err(Refused::NoEnd));
    assert_eq!(check_batch(&[]), Err(Refused::NoEnd));
    assert!(matches!(check_batch(&[mi(0x22, 2), 0x2600, 1, 0x2604, end]), Err(Refused::Command(..))));
    // an unaligned register
    assert!(matches!(check_batch(&[mi_lri(1), 0x2601, 0, end]), Err(Refused::Register(..))));
}

#[test]
fn command_lengths() {
    assert_eq!(command_len(MI_NOOP), Some(1));
    assert_eq!(command_len(MI_BATCH_BUFFER_END), Some(1));
    assert_eq!(command_len(MI_STORE_DWORD_IMM), Some(4));
    assert_eq!(command_len(mi_lri(4)), Some(9));
    assert_eq!(command_len(PIPE_CONTROL), Some(5));
    assert_eq!(command_len(0x6904_0001), Some(1));
    assert_eq!(command_len(0x780B_0000), Some(1));
    assert_eq!(command_len(0x7801_0008), Some(10));
    assert_eq!(command_len(0x5000_0000), None);
    assert_eq!(command_len(0x2000_0000), None);
}
