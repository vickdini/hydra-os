//! Group FW's host tests: the rules of `src/personality/fbsd_fw_xlat.rs`.

use crate::personality::fbsd_fw_xlat::*;

/// A present 32-bit DPL-3 read-write data descriptor (Wine's `ldt_make_fs32_entry`: type
/// 0x13, limit `page_size - 1`, base `b`).
fn data32(base: u32, limit: u32) -> u64 {
    let b = base as u64;
    let l = limit as u64;
    (l & 0xffff) | (b & 0xff_ffff) << 16 | 0x13 << 40 | 3 << 45 | 1 << 47 | ((l >> 16) & 0xf) << 48 | 1 << 54 | (b >> 24) << 56
}

// --- i386_ldt_args -------------------------------------------------------

#[test]
fn ldt_args_layout_is_freebsds_packed_one() {
    // struct i386_ldt_args { u_int start; struct user_segment_descriptor *descs __packed; u_int num; }
    let mut b = [0u8; 16];
    b[0..4].copy_from_slice(&7u32.to_le_bytes());
    b[4..12].copy_from_slice(&0x7fff_1234_5678u64.to_le_bytes());
    b[12..16].copy_from_slice(&3u32.to_le_bytes());
    assert_eq!(LdtArgs::parse(&b), LdtArgs { start: 7, descs: 0x7fff_1234_5678, num: 3 });
}

// --- descriptors ----------------------------------------------------------

#[test]
fn wines_fs32_descriptor_is_taken_as_is() {
    let d = data32(0x7ffd_e000, 0xfff);
    assert_eq!(check_desc(d), Ok(d));
}

#[test]
fn null_and_not_present_descriptors() {
    assert_eq!(check_desc(0), Ok(0), "the null descriptor frees an entry");
    // SDT_SYSNULL with the present bit: stored not present (FreeBSD clears sd_p)
    assert_eq!(check_desc(1 << 47), Ok(0));
    // a not-present data descriptor of any DPL is fine
    let np = data32(0x1000, 0xfff) & !(1 << 47) & !(3 << 45);
    assert_eq!(check_desc(np), Ok(np));
}

#[test]
fn system_and_privileged_descriptors_are_refused() {
    // an LDT (type 2), a TSS (9), a call gate (0xc): EACCES
    for ty in [2u64, 9, 0xc] {
        assert_eq!(check_desc(ty << 40 | 1 << 47), Err(EACCES), "system type {ty}");
    }
    // a present DPL-0 data segment: EACCES
    let d0 = data32(0, 0xfffff) & !(3 << 45);
    assert_eq!(check_desc(d0), Err(EACCES));
}

#[test]
fn hydra_keeps_its_ldt_to_32_bit_data() {
    // code (type 0x1b, Wine's cs32 entry on macOS): EACCES, not taken
    let code = data32(0, 0xfffff) & !(0x1f << 40) | 0x1b << 40;
    assert_eq!(check_desc(code), Err(EACCES));
    // 16-bit data (D/B clear): EINVAL; 64-bit (L set): EINVAL
    assert_eq!(check_desc(data32(0, 0xffff) & !(1 << 54)), Err(EINVAL));
    assert_eq!(check_desc(data32(0, 0xffff) | 1 << 53), Err(EINVAL));
}

// --- I386_SET_LDT plans ---------------------------------------------------

#[test]
fn set_ldt_plans() {
    let a = |start: u32, descs: u64, num: u32| LdtArgs { start, descs, num };
    // explicit entries
    assert_eq!(plan_set_ldt(&a(40, 0x1000, 1), 8192), Ok(LdtPlan::Write { start: 40, num: 1 }));
    assert_eq!(plan_set_ldt(&a(8191, 0x1000, 1), 8192), Ok(LdtPlan::Write { start: 8191, num: 1 }));
    assert_eq!(plan_set_ldt(&a(8191, 0x1000, 2), 8192), Err(EINVAL), "past the end");
    assert_eq!(plan_set_ldt(&a(8192, 0x1000, 1), 8192), Err(EINVAL));
    assert_eq!(plan_set_ldt(&a(0, 0x1000, 8193), 8192), Err(EINVAL), "more than an LDT holds");
    assert_eq!(plan_set_ldt(&a(5, 0x1000, 0), 8192), Err(EINVAL));
    // LDT_AUTO_ALLOC takes one descriptor only
    assert_eq!(plan_set_ldt(&a(LDT_AUTO_ALLOC, 0x1000, 1), 8192), Ok(LdtPlan::Auto));
    assert_eq!(plan_set_ldt(&a(LDT_AUTO_ALLOC, 0x1000, 2), 8192), Err(EINVAL));
    // NULL descs frees; 0 and 0 frees everything; clipped at the end
    assert_eq!(plan_set_ldt(&a(0, 0, 0), 8192), Ok(LdtPlan::Free { start: 0, num: 8192 }));
    assert_eq!(plan_set_ldt(&a(8190, 0, 10), 8192), Ok(LdtPlan::Free { start: 8190, num: 2 }));
    assert_eq!(plan_set_ldt(&a(3, 0, 0), 8192), Err(EINVAL));
    assert_eq!(plan_set_ldt(&a(9000, 0, 4), 8192), Ok(LdtPlan::Free { start: 9000, num: 0 }));
}

#[test]
fn auto_slot_starts_at_16_and_skips_used_entries() {
    assert_eq!(auto_slot(&[], 8192), Some(16), "an empty table");
    let mut e = vec![0u64; 20];
    e[16] = data32(0x1000, 0xfff);
    e[17] = data32(0x2000, 0xfff);
    assert_eq!(auto_slot(&e, 8192), Some(18));
    // a not-present data descriptor is still in use (only SDT_SYSNULL is free)
    e[18] = data32(0x3000, 0xfff) & !(1 << 47);
    assert_eq!(auto_slot(&e, 8192), Some(19));
    let full = vec![data32(0, 0xfff); 32];
    assert_eq!(auto_slot(&full, 32), None, "no free entry: ENOSPC");
}

#[test]
fn get_ldt_counts() {
    assert_eq!(get_ldt_count(0, 4, 8192), 4);
    assert_eq!(get_ldt_count(8190, 10, 8192), 2);
    assert_eq!(get_ldt_count(8192, 1, 8192), 0);
    assert_eq!(get_ldt_count(3, 0, 8192), 0);
}

// --- contexts -------------------------------------------------------------

const END: u64 = 0x8000_0000_0000;

fn cur() -> SegState {
    SegState { cs: 0x43, ds: 0x3b, es: 0x3b, fs: 0, gs: 0, fsbase: 0x8_0000_1000, gsbase: 0x7fff_0000, tlsbase: 0x8_0000_1000 }
}
fn code_ok(cs: u16, rip: u64) -> bool {
    cs == 0x43 || (cs == 0x33 && rip <= u32::MAX as u64)
}
fn stack_ok(ss: u16) -> bool {
    ss == 0x3b || ss == 0x2b
}
fn loadable(sel: u16) -> bool {
    sel == 0 || sel == 0x3b || sel == 0x2b || sel == 0x10f // 0x10f: LDT entry 33, RPL 3
}

#[test]
fn sigreturn_into_wines_32_bit_code() {
    // A signal interrupted 32-bit code: cs 0x33, fs = its LDT selector, the FS base the
    // 32-bit thread block's
    let m = CtxSegs {
        flags: MC_HASSEGS | MC_HASBASES | MC_HASTLSBASE,
        cs: 0x33,
        ss: 0x3b,
        rip: 0x7b00_1234,
        ds: 0x3b,
        es: 0x3b,
        fs: 0x10f,
        gs: 0,
        fsbase: 0x7ffd_e000,
        gsbase: 0x7fff_0000,
        tlsbase: 0x1234, // sigreturn leaves the TLS base alone
    };
    let s = plan_context(&m, true, &cur(), END, code_ok, stack_ok, loadable).unwrap();
    assert_eq!((s.cs, s.ds, s.es, s.fs, s.gs), (0x33, 0x3b, 0x3b, 0x10f, 0));
    assert_eq!((s.fsbase, s.gsbase, s.tlsbase), (0x7ffd_e000, 0x7fff_0000, 0x8_0000_1000));
}

#[test]
fn contexts_with_bad_segments_are_refused() {
    let ok = CtxSegs { flags: 0, cs: 0x43, ss: 0x3b, rip: 0x40_0000, ..Default::default() };
    assert!(plan_context(&ok, true, &cur(), END, code_ok, stack_ok, loadable).is_ok());
    // a kernel code segment, Linux's 64-bit code (32-bit code in FreeBSD's layout) above 4 GiB, junk
    for (cs, rip) in [(0x08u64, 0x40_0000u64), (0x33, 0x1_0000_0000), (0x1_0043, 0x40_0000), (0x0, 0x1000)] {
        let m = CtxSegs { cs, rip, ..ok };
        assert_eq!(plan_context(&m, true, &cur(), END, code_ok, stack_ok, loadable), Err(EINVAL), "cs {cs:#x} rip {rip:#x}");
    }
    let m = CtxSegs { ss: 0x10, ..ok };
    assert_eq!(plan_context(&m, true, &cur(), END, code_ok, stack_ok, loadable), Err(EINVAL), "kernel stack segment");
    // unknown mc_flags bits
    let m = CtxSegs { flags: 0x10, ..ok };
    assert_eq!(plan_context(&m, true, &cur(), END, code_ok, stack_ok, loadable), Err(EINVAL));
    // a base outside user space would fault the kernel's wrmsr
    let m = CtxSegs { fsbase: END, ..ok };
    assert_eq!(plan_context(&m, true, &cur(), END, code_ok, stack_ok, loadable), Err(EINVAL));
    let m = CtxSegs { flags: MC_HASTLSBASE, tlsbase: u64::MAX, ..ok };
    assert_eq!(plan_context(&m, false, &cur(), END, code_ok, stack_ok, loadable), Err(EINVAL));
}

#[test]
fn stale_selectors_come_back_null() {
    let m = CtxSegs { flags: MC_HASSEGS, cs: 0x43, ss: 0x3b, rip: 0x1000, ds: 0x3b, es: 0x47, fs: 0x10f, gs: 0x10, ..Default::default() };
    let s = plan_context(&m, true, &cur(), END, code_ok, stack_ok, loadable).unwrap();
    assert_eq!((s.ds, s.es, s.fs, s.gs), (0x3b, 0, 0x10f, 0), "unloadable 0x47 and a kernel selector become null");
}

#[test]
fn setcontext_takes_bases_only_when_flagged() {
    let base = CtxSegs { flags: 0, cs: 0x43, ss: 0x3b, rip: 0x1000, fsbase: 0x5000, gsbase: 0x6000, tlsbase: 0x7000, ..Default::default() };
    // no flags: setcontext keeps the thread's selectors and bases
    let s = plan_context(&base, false, &cur(), END, code_ok, stack_ok, loadable).unwrap();
    assert_eq!((s.fsbase, s.gsbase, s.tlsbase, s.ds), (cur().fsbase, cur().gsbase, cur().tlsbase, cur().ds));
    // _MC_HASBASES and _MC_HASTLSBASE
    let m = CtxSegs { flags: MC_HASBASES | MC_HASTLSBASE, ..base };
    let s = plan_context(&m, false, &cur(), END, code_ok, stack_ok, loadable).unwrap();
    assert_eq!((s.fsbase, s.gsbase, s.tlsbase), (0x5000, 0x6000, 0x7000));
    // sigreturn always takes the bases
    let s = plan_context(&base, true, &cur(), END, code_ok, stack_ok, loadable).unwrap();
    assert_eq!((s.fsbase, s.gsbase, s.tlsbase), (0x5000, 0x6000, cur().tlsbase));
}

#[test]
fn signal_handlers_start_with_freebsds_segments() {
    // Interrupted in 32-bit code: fs names the 32-bit thread block
    let c = SegState { cs: 0x33, ds: 0x3b, es: 0x3b, fs: 0x10f, gs: 0, fsbase: 0x7ffd_e000, gsbase: 0x7fff_0000, tlsbase: 0x8_0000_1000 };
    let h = handler_state(&c, 0x3b);
    assert_eq!((h.ds, h.es, h.fs, h.gs), (0x3b, 0x3b, 0, 0));
    assert_eq!(h.fsbase, 0x8_0000_1000, "the TLS base, so the handler's C library finds its thread");
    assert_eq!(h.gsbase, 0x7fff_0000, "the GS base is kept (Wine's 64-bit thread block)");
    // no TLS base set: the FS base stays
    let c2 = SegState { tlsbase: 0, ..c };
    assert_eq!(handler_state(&c2, 0x3b).fsbase, 0x7ffd_e000);
}

// --- trap numbers ---------------------------------------------------------

#[test]
fn trap_numbers_are_freebsds() {
    assert_eq!(trapno_to_fbsd(14, false), 12, "page fault: T_PAGEFLT (Wine's access violation)");
    assert_eq!(trapno_to_fbsd(13, false), 9, "general protection: T_PROTFLT");
    assert_eq!(trapno_to_fbsd(6, false), 1, "invalid opcode: T_PRIVINFLT");
    assert_eq!(trapno_to_fbsd(3, false), 3, "breakpoint: T_BPTFLT");
    assert_eq!(trapno_to_fbsd(1, false), 10, "debug: T_TRCTRAP");
    assert_eq!(trapno_to_fbsd(17, false), 14, "alignment check: T_ALIGNFLT");
    assert_eq!(trapno_to_fbsd(0, true), 18, "divide error with SIGFPE: T_DIVIDE");
    assert_eq!(trapno_to_fbsd(0, false), 0, "no trap");
    assert_eq!(trapno_to_fbsd(19, false), 29, "SIMD: T_XMMFLT");
}
