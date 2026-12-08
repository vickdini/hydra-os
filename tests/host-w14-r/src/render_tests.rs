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
        0x6101_0008, 1, 2, 3, 4, 5, 6, 7, 8, 9, // STATE_BASE_ADDRESS (10 dwords)
        0x680B_0001,                    // 3DSTATE_VF_STATISTICS (one dword: bit 0 enables)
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
    assert_eq!(check_batch(&[0x6101_0008, 1, 2]), Err(Refused::Truncated(0)));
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
    assert_eq!(command_len(0x680B_0001), Some(1)); // 3DSTATE_VF_STATISTICS
    assert_eq!(command_len(0x6101_0008), Some(10)); // STATE_BASE_ADDRESS
    assert_eq!(command_len(0x7917_0105), Some(0x107)); // 3DSTATE_SO_DECL_LIST: 9-bit length
    assert_eq!(command_len(0x7000_0006), Some(8)); // MEDIA_VFE_STATE (not MFX_PIPE_MODE_SELECT)
    assert_eq!(command(0x7B00_0005).map(|c| c.0), Some("3DPRIMITIVE"));
    assert_eq!(command_len(0x5000_0000), None);
    assert_eq!(command_len(0x2000_0000), None);
}

/// NUC run A2: crocus's first batch was refused at dword 121 (0x08000680, no command):
/// 3DSTATE_VF_STATISTICS (0x680B0001, one dword) had been read as two, and the checker went
/// on inside the next command's data. Decoded right, the same stream passes.
#[test]
fn vf_statistics_is_one_dword() {
    let b = [0x680B_0001, PIPE_CONTROL, PC_CS_STALL, 0, 0, 0, MI_BATCH_BUFFER_END];
    assert_eq!(check_batch(&b), Ok(()));
}

#[test]
fn pipe_control_may_not_write_registers_or_the_status_page() {
    let end = MI_BATCH_BUFFER_END;
    assert_eq!(check_batch(&[PIPE_CONTROL, PC_STORE_DATA_INDEX | PC_QW_WRITE, 0x40, 0, 0, end]), Err(Refused::GlobalGtt(0)));
    assert!(matches!(check_batch(&[PIPE_CONTROL, PC_LRI_POST_SYNC | PC_QW_WRITE, 0x2034, 0, 0, end]), Err(Refused::Register(0, _))));
}

/// Every 3D, media and GPGPU command of Gen 7.5's render engine (Mesa's genxml, the table
/// crocus's own encoders are generated from) passes the checker at every length its field
/// allows, and the decoder stays on the command boundaries in long mixed streams: a command
/// crocus emits can never make the checker read data as a header.
#[test]
fn every_render_command_of_genxml_is_decoded_and_passes() {
    let mut seed = 0x1234_5678_9abc_def0u64;
    let mut rnd = |n: u32| {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        (seed % n as u64) as u32
    };
    let render: Vec<_> = GEN75_COMMANDS.iter().filter(|c| c.1 >> 29 == 3).collect();
    assert!(render.len() > 80, "{} commands", render.len());
    let header = |c: &(u32, u32, u32, u32, u32, u32, &str), len: u32| -> (u32, usize) {
        if c.2 == 0 {
            (c.1, c.5.max(1) as usize)
        } else {
            let field = (len - c.4) << c.3 & c.2;
            (c.1 | field, (((c.1 | field) & c.2) >> c.3) as usize + c.4 as usize)
        }
    };
    for c in &render {
        let min = c.5.max(c.4).max(1);
        for len in [min, min + 1, min + 7] {
            let (h, n) = header(c, len);
            // (a fixed command in its one length only: others are refused, tested below)
            if (c.2 == 0 || c.5 != 0) && len != min {
                continue;
            }
            let mut b = vec![h];
            b.extend(core::iter::repeat(0).take(n - 1));
            if c.1 >> 16 == 0x7A00 && n >= 2 {
                b[1] = PC_CS_STALL;
            }
            b.push(MI_BATCH_BUFFER_END);
            assert_eq!(command_len(h), Some(n), "{} {:#x}", c.6, h);
            assert_eq!(check_batch(&b), Ok(()), "{} {:#x} ({} dwords)", c.6, h, n);
        }
    }
    // Mixed streams with the data dwords set to values that look like other headers
    for _ in 0..200 {
        let mut b = Vec::new();
        let mut starts = Vec::new();
        for _ in 0..60 {
            let c = render[rnd(render.len() as u32) as usize];
            let len = c.5.max(c.4).max(1) + if c.2 == 0 || c.5 != 0 { 0 } else { rnd(5) };
            let (h, n) = header(c, len);
            starts.push(b.len());
            b.push(h);
            for _ in 1..n {
                b.push(if c.1 >> 16 == 0x7A00 { 0 } else { 0x0800_0680 + rnd(4) });
            }
        }
        b.push(MI_BATCH_BUFFER_END);
        assert_eq!(check_batch(&b), Ok(()));
        // the decoder's own walk visits exactly the starts
        let mut i = 0;
        let mut seen = Vec::new();
        while i < b.len() - 1 {
            seen.push(i);
            i += command_len(b[i]).unwrap();
        }
        assert_eq!(seen, starts);
    }
}

/// The MI commands crocus, blorp and mi_builder emit on Haswell (traced from Mesa 26's
/// source) all pass with the registers they use; the rest of the MI commands are refused.
#[test]
fn mi_commands_crocus_uses_pass_and_the_others_are_refused() {
    let end = MI_BATCH_BUFFER_END;
    let ok: &[&[u32]] = &[
        &[MI_NOOP],
        &[mi(0x05, 0)],                                // MI_ARB_CHECK
        &[mi(0x0C, 0)],                                // MI_PREDICATE
        &[mi(0x1A, 2), 0, 0, 0],                       // MI_MATH (3 ALU dwords)
        &[MI_STORE_DWORD_IMM, 0, 0x1000, 1],
        &[mi(0x20, 3), 0, 0x1000, 1, 2],               // MI_STORE_DATA_IMM, a qword
        &[mi_lri(2), 0x2440, 0, 0x2500, 1],            // 3DPRIM_BASE_VERTEX, GPGPU_DISPATCHDIMX
        &[MI_SRM, 0x2290, 0x1000],                     // CS_INVOCATION_COUNT
        &[MI_SRM, 0x2300, 0x1000],                     // HS_INVOCATION_COUNT
        &[MI_LRM, 0x2508, 0x1000],                     // GPGPU_DISPATCHDIMZ
        &[MI_LRM, 0x5284, 0x1000],                     // SO_WRITE_OFFSET1
        &[MI_SRM, 0x5258, 0x1000],                     // SO_PRIM_STORAGE_NEEDED3
        &[mi(0x2A, 1), 0x2678, 0x2400],                // LOAD_REGISTER_REG GPR15 -> SRC0
        &[mi_lri(3), 0xB010, 0, 0xB020, 0, 0xB024, 0],
        &[mi_lri(2), 0xB038, 0, 0xE49C, 0],
    ];
    for c in ok {
        let mut b = c.to_vec();
        b.push(end);
        assert_eq!(check_batch(&b), Ok(()), "{:x?}", c);
    }
    for c in GEN75_COMMANDS.iter().filter(|c| c.1 >> 29 == 0) {
        let op = c.1 >> 23 & 0x3F;
        if [0x00, 0x05, 0x0A, 0x0C, 0x1A, 0x20, 0x22, 0x24, 0x29, 0x2A].contains(&op) {
            continue;
        }
        let n = c.5.max(c.4).max(1) as usize;
        let h = if c.2 == 0 { c.1 } else { c.1 | ((n as u32 - c.4) << c.3) };
        let mut b = vec![h];
        b.extend(core::iter::repeat(0).take(n - 1));
        b.push(end);
        assert!(check_batch(&b).is_err(), "{} passed", c.6);
    }
}

#[test]
fn a_fixed_command_with_another_length_field_is_refused() {
    // review of 14-R: the length field drove the decode even for fixed commands, so a
    // PIPE_CONTROL with field 0xFF hid 252 dwords from the checker (the hardware may stop
    // after its 5). Every fixed command of the table, with every other field value.
    let mut n_fixed = 0;
    for &(mask, value, lmask, shift, bias, fixed, name) in GEN75_COMMANDS {
        if fixed == 0 || lmask == 0 {
            continue;
        }
        n_fixed += 1;
        let base = value & !lmask;
        let right = ((fixed - bias) << shift) & lmask;
        assert_eq!(command(base | right), Some((name, fixed as usize)), "{name}");
        let want = fixed - bias;
        for field in [0, 1, want.wrapping_sub(1), want + 1, lmask >> shift] {
            let f = (field << shift) & lmask;
            if f == right || field > lmask >> shift {
                continue;
            }
            let h = base | f;
            assert!(h & mask == value);
            assert_eq!(command(h), None, "{name} with field {field}");
            // in a batch: refused at that command
            let mut b = vec![h];
            b.extend(std::iter::repeat(0).take(300));
            b.push(MI_BATCH_BUFFER_END);
            assert_eq!(check_batch(&b), Err(Refused::Command(0, h)), "{name} with field {field}");
        }
    }
    assert!(n_fixed > 50, "{n_fixed}");
    // the ones the review named
    for (h, n) in [(PIPE_CONTROL, 5), (MI_SRM, 3)] {
        assert_eq!(command_len(h), Some(n));
    }
    assert_eq!(command_len(PIPE_CONTROL | 0xFF), None);
    assert_eq!(command_len((PIPE_CONTROL & !0xFF) | 2), None);
    // the variable ones keep their field: LRI with 2 registers, SDI's qword form
    assert_eq!(command_len(mi_lri(2)), Some(5));
    assert_eq!(command_len(MI_STORE_DWORD_IMM + 1), Some(5));
}

#[test]
fn chicken_and_scratch_registers_take_only_the_atomics_bits() {
    // review of 14-R: SCRATCH1 and ROW_CHICKEN3 were loadable whole (Linux masks them)
    let lri = |r: u32, v: u32| vec![mi_lri(1), r, v, MI_BATCH_BUFFER_END];
    assert_eq!(check_batch(&lri(0xB038, 1 << 27)), Ok(()));
    assert_eq!(check_batch(&lri(0xB038, 0)), Ok(()));
    assert_eq!(check_batch(&lri(0xB038, 1)), Err(Refused::Register(0, 0xB038)));
    assert_eq!(check_batch(&lri(0xE49C, 1 << 22 | 1 << 6)), Ok(()));
    assert_eq!(check_batch(&lri(0xE49C, 1 << 22)), Ok(()));
    assert_eq!(check_batch(&lri(0xE49C, 0xFFFF_FFFF)), Err(Refused::Register(0, 0xE49C)));
    // never from memory or another register
    assert_eq!(check_batch(&[MI_LRM, 0xE49C, 0x1000, MI_BATCH_BUFFER_END]), Err(Refused::Register(0, 0xE49C)));
    assert_eq!(check_batch(&[MI_LRM, 0x2600, 0x1000, MI_BATCH_BUFFER_END]), Ok(()));
    // the L3 configuration stays whole
    assert_eq!(check_batch(&lri(0xB020, 0xFFFF_FFFC)), Ok(()));
}
