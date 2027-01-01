//! The engine against the model GPU: bring-up, address spaces, contexts, submission, the
//! hang reset and the self tests the NUC runs.

use crate::engine::*;
use crate::gtt::Space;
use crate::model::Gpu;
use crate::render::*;
use crate::selftest;

fn up() -> (Gpu, Engine) {
    let mut g = Gpu::new();
    let e = Engine::new(&mut g, Space::new(512 << 20, 640 << 20)).expect("engine up");
    (g, e)
}

#[test]
fn bring_up_programs_the_ring_and_ppgtt() {
    let (mut g, e) = up();
    assert_eq!(g.r32(RCS_BASE + RING_CTL), (RING_BYTES - 4096) | 1);
    assert_eq!(g.r32(RCS_HWS_PGA) as u64 % 4096, 0);
    assert!(g.r32(RCS_BASE + RING_GFX_MODE) & GFX_PPGTT_ENABLE != 0);
    assert!(g.r32(FORCEWAKE_ACK_HSW) & 1 != 0);
    assert_eq!(g.r32(RCS_BASE + RING_MI_MODE) & MI_MODE_STOP_RING, 0);
    assert_eq!(g.r32(GTIMR) & GT_RENDER_USER, 0);
    assert_eq!(e.last_seqno(), 0);
}

#[test]
fn bring_up_fails_cleanly() {
    let mut g = Gpu::new();
    g.no_forcewake = true;
    assert!(matches!(Engine::new(&mut g, Space::new(512 << 20, 640 << 20)), Err(Err::Hardware(_))));
    let mut g = Gpu::new();
    g.no_ring = true;
    assert!(matches!(Engine::new(&mut g, Space::new(512 << 20, 640 << 20)), Err(Err::Hardware(_))));
    let mut g = Gpu::new();
    assert!(matches!(Engine::new(&mut g, Space::new(512 << 20, (512 << 20) + 8192)), Err(Err::NoSpace)));
}

#[test]
fn self_tests_pass_on_the_model() {
    let (mut g, mut e) = up();
    let live = g.dma_live;
    let o = selftest::run_all(&mut e, &mut g);
    for l in &o.lines {
        println!("{}", l);
    }
    assert_eq!(o.failed, 0, "{:#?}", o.lines);
    assert!(o.lines.iter().any(|l| l.contains("ggtt: INFO") && l.contains("dropped by the hardware")));
    assert!(o.lines.iter().any(|l| l.contains("regs: INFO") && l.contains("SRM dropped")));
    // a privileged batch from the global GTT runs them, and its plain stores use the PPGTT
    assert!(o.lines.iter().any(|l| l.contains("regs-secure: INFO") && l.contains("LRI and SRM run, the store went through the PPGTT")));
    assert!(g.bad_commands.is_empty(), "{:x?}", g.bad_commands);
    assert_eq!(g.resets, 2, "one at bring-up, one for the hang");
    // everything the tests made is gone again (the park image stays)
    assert!(g.dma_live <= live + 1, "{} -> {}", live, g.dma_live);
    // the engine still runs batches
    let o2 = selftest::run_all(&mut e, &mut g);
    assert_eq!(o2.failed, 0, "{:#?}", o2.lines);
}

#[test]
fn the_start_s_quick_check_passes_without_a_hang_and_leaves_nothing_behind() {
    let (mut g, mut e) = up();
    let live = g.dma_live;
    let o = selftest::run_quick(&mut e, &mut g);
    assert_eq!(o.failed, 0, "{:#?}", o.lines);
    assert_eq!(g.resets, 1, "the quick check makes no hang");
    assert!(!o.lines.iter().any(|l| l.starts_with("hang")), "{:#?}", o.lines);
    assert!(o.lines.iter().any(|l| l.contains("test rate")), "{:#?}", o.lines);
    assert!(g.dma_live <= live + 1, "{} -> {}", live, g.dma_live);
    // the engine still works after it
    let o2 = selftest::run_all(&mut e, &mut g);
    assert_eq!(o2.failed, 0, "{:#?}", o2.lines);
}

#[test]
fn self_tests_report_a_hardware_that_honours_the_ggtt_bit() {
    let (mut g, mut e) = up();
    g.drop_ggtt = false;
    g.drop_regs = false;
    let o = selftest::run_all(&mut e, &mut g);
    assert_eq!(o.failed, 0);
    assert!(o.lines.iter().any(|l| l.contains("ggtt: INFO") && l.contains("WRITTEN")));
    assert!(o.lines.iter().any(|l| l.contains("LRI and SRM run")));
    assert_eq!(g.ggtt_writes_nonpriv, 1);
}

#[test]
fn contexts_switch_with_their_page_directory_first_and_restore_inhibit_once() {
    let (mut g, mut e) = up();
    let vm = e.vm_new(&mut g).unwrap();
    let b = g.dma(4096).unwrap();
    e.map(&mut g, vm, 0x1000, b, 4096, true).unwrap();
    g.wr(b, MI_BATCH_BUFFER_END);
    let c1 = e.ctx_new(&mut g, vm).unwrap();
    let c2 = e.ctx_new(&mut g, vm).unwrap();
    for c in [c1, c1, c2, c1] {
        let s = e.submit(&mut g, c, 0x1000).unwrap();
        e.wait(&mut g, s, 100).unwrap();
    }
    assert_eq!(g.set_contexts.len(), 3, "a switch only when the context changes");
    assert!(g.set_contexts[0] & CTX_RESTORE_INHIBIT != 0);
    assert!(g.set_contexts[1] & CTX_RESTORE_INHIBIT != 0);
    assert!(g.set_contexts[2] & CTX_RESTORE_INHIBIT == 0, "c1's image is restored");
    assert_eq!(e.stats.switches, 3);
}

#[test]
fn mappings_are_checked_and_unmapped_pages_go_to_scratch() {
    let (mut g, mut e) = up();
    let vm = e.vm_new(&mut g).unwrap();
    let m = g.dma(3 * 4096).unwrap();
    e.map(&mut g, vm, 0x40_0000 - 4096, m, 3 * 4096, true).unwrap(); // crosses a page table
    assert_eq!(e.translate(&mut g, vm, 0x40_0000 - 4096 + 8), Some(m + 8));
    assert_eq!(e.translate(&mut g, vm, 0x40_1000), Some(m + 2 * 4096));
    assert_eq!(e.translate(&mut g, vm, 0x40_2000), None);
    assert_eq!(e.map(&mut g, vm, 0x40_0000, m, 4096, true), Err(Err::Invalid), "overlap");
    assert_eq!(e.map(&mut g, vm, 0x123, m, 4096, true), Err(Err::Invalid), "unaligned");
    assert_eq!(e.map(&mut g, vm, VM_SIZE - 4096, m, 8192, true), Err(Err::Invalid), "past 2 GiB");
    e.unmap(&mut g, vm, 0x40_0000 - 4096).unwrap();
    assert_eq!(e.translate(&mut g, vm, 0x40_0000), None);
    assert_eq!(e.unmap(&mut g, vm, 0x40_0000 - 4096), Err(Err::NotFound));
    // a space with contexts is not freed; without, it is, with its page tables
    let c = e.ctx_new(&mut g, vm).unwrap();
    assert_eq!(e.vm_free(&mut g, vm), Err(Err::Invalid));
    e.ctx_free(&mut g, c).unwrap();
    e.vm_free(&mut g, vm).unwrap();
    assert_eq!(e.ctx_new(&mut g, vm), Err(Err::NotFound));
}

#[test]
fn user_batches_are_checked_and_copied() {
    let (mut g, mut e) = up();
    let vm = e.vm_new(&mut g).unwrap();
    let data = g.dma(4096).unwrap();
    e.map(&mut g, vm, 0x20_0000, data, 4096, true).unwrap();
    let c = e.ctx_new(&mut g, vm).unwrap();
    let bad = [MI_STORE_DWORD_IMM | MI_GLOBAL_GTT, 0, 0, 1, MI_BATCH_BUFFER_END];
    assert!(matches!(e.shadow_batch(&mut g, &bad), Err(Err::Refused(Refused::GlobalGtt(0)))));
    assert_eq!(e.stats.refused, 1);
    // a checked batch runs with privileges from the global GTT: its register load happens
    // (Haswell drops it in batches without privileges) and its store goes through the PPGTT
    let good = [mi_lri(1), CS_GPR0, 0x55, MI_STORE_DWORD_IMM, 0, 0x20_0000, 77, MI_SRM, CS_GPR0, 0x20_0004, MI_BATCH_BUFFER_END, MI_NOOP];
    let (dev, sg, bytes) = e.shadow_batch(&mut g, &good).unwrap();
    let s = e.submit_checked(&mut g, c, sg).unwrap();
    e.wait(&mut g, s, 100).unwrap();
    assert_eq!(g.rd(data), 77);
    assert_eq!(g.rd(data + 4), 0x55);
    e.shadow_free(&mut g, dev, sg, bytes);
}

#[test]
fn the_ring_wraps_without_splitting_a_command() {
    let (mut g, mut e) = up();
    let vm = e.vm_new(&mut g).unwrap();
    let b = g.dma(4096).unwrap();
    let d = g.dma(4096).unwrap();
    e.map(&mut g, vm, 0x1000, b, 4096, true).unwrap();
    e.map(&mut g, vm, 0x2000, d, 4096, true).unwrap();
    let c = e.ctx_new(&mut g, vm).unwrap();
    for i in 0..2000u32 {
        for (k, v) in [MI_STORE_DWORD_IMM, 0, 0x2000, i, MI_BATCH_BUFFER_END, 0].iter().enumerate() {
            g.wr(b + k as u64 * 4, *v);
        }
        let s = e.submit(&mut g, c, 0x1000).unwrap();
        e.wait(&mut g, s, 100).unwrap();
        assert_eq!(g.rd(d), i);
    }
    assert!(g.bad_commands.is_empty());
    assert_eq!(e.last_seqno(), 2000);
}

#[test]
fn a_hang_bans_only_the_guilty_context() {
    let (mut g, mut e) = up();
    let vm = e.vm_new(&mut g).unwrap();
    let b = g.dma(4096).unwrap();
    let lp = g.dma(4096).unwrap();
    e.map(&mut g, vm, 0x1000, b, 4096, true).unwrap();
    e.map(&mut g, vm, 0x3000, lp, 4096, true).unwrap();
    // (w31-g: the good batch stores a value: it must really run, after the reset)
    for (i, d) in [MI_STORE_DWORD_IMM, 0, 0x1800, 0x600D, MI_BATCH_BUFFER_END, MI_NOOP].iter().enumerate() {
        g.wr(b + i as u64 * 4, *d);
    }
    g.wr(lp, MI_BB_START | BB_PPGTT_HSW | BB_NON_SECURE_HSW);
    g.wr(lp + 4, 0x3000);
    let bad = e.ctx_new(&mut g, vm).unwrap();
    let good = e.ctx_new(&mut g, vm).unwrap();
    let s1 = e.submit(&mut g, bad, 0x3000).unwrap();
    let s2 = e.submit(&mut g, good, 0x1000).unwrap();
    assert!(e.wait(&mut g, s2, 20_000).is_ok());
    assert!(e.done(&mut g, s1));
    assert_eq!(e.stats.resets, 1);
    assert_eq!(e.ctx_resets(bad), Some((1, 0)));
    // w31-g: the innocent batch behind the hung one ran again after the reset (it had never
    // run: its context starts fresh), so nothing of its work was lost
    assert_eq!(e.ctx_resets(good), Some((0, 0)));
    assert_eq!(e.stats.replayed, 1);
    assert_eq!(g.rd(b + 0x800), 0x600D);
    assert_eq!(e.submit(&mut g, bad, 0x1000), Err(Err::Banned));
    let s3 = e.submit(&mut g, good, 0x1000).unwrap();
    assert!(e.wait(&mut g, s3, 100).is_ok());
    assert!(e.last_hang.as_deref().unwrap_or("").contains("guilty context"));
}

#[test]
fn a_wait_times_out_without_a_hang_when_the_gpu_is_merely_slow() {
    let (mut g, mut e) = up();
    let vm = e.vm_new(&mut g).unwrap();
    let b = g.dma(4096).unwrap();
    e.map(&mut g, vm, 0x1000, b, 4096, true).unwrap();
    g.wr(b, MI_BATCH_BUFFER_END);
    let c = e.ctx_new(&mut g, vm).unwrap();
    // the ring is stopped: nothing runs
    g.w32(RCS_BASE + RING_MI_MODE, masked_on(MI_MODE_STOP_RING));
    let s = e.submit(&mut g, c, 0x1000).unwrap();
    assert_eq!(e.wait(&mut g, s, 50), Err(Err::Timeout));
    assert_eq!(e.stats.resets, 0);
    g.w32(RCS_BASE + RING_MI_MODE, masked_off(MI_MODE_STOP_RING));
    assert!(e.wait(&mut g, s, 50).is_ok());
}

/// One checked store of `v` at `va` in context `c`, run and its shadow freed.
fn store(g: &mut Gpu, e: &mut Engine, c: u32, va: u32, v: u32) {
    let b = [MI_STORE_DWORD_IMM, 0, va, v, MI_BATCH_BUFFER_END, MI_NOOP];
    let (dev, sg, bytes) = e.shadow_batch(g, &b).unwrap();
    let s = e.submit_checked(g, c, sg).unwrap();
    e.wait(g, s, 100).unwrap();
    e.shadow_free(g, dev, sg, bytes);
}

#[test]
fn a_new_page_table_reaches_the_gpu_without_a_context_switch() {
    // NUC run C: the big test's buffers had zero rows from a 4 MiB boundary on, and later
    // buffers stayed all zero: a buffer bound in a new 4 MiB region of a space whose context
    // was already running went through the directory the engine had cached (the scratch
    // table). The directory is now loaded again before the next batch.
    let (mut g, mut e) = up();
    assert!(g.caches);
    let vm = e.vm_new(&mut g).unwrap();
    let a = g.dma(4096).unwrap();
    e.map(&mut g, vm, 0x20_0000, a, 4096, true).unwrap();
    let c = e.ctx_new(&mut g, vm).unwrap();
    store(&mut g, &mut e, c, 0x20_0000, 1);
    assert_eq!(g.rd(a), 1);
    // same context, a buffer in the next 4 MiB (a new page table)
    let b = g.dma(4096).unwrap();
    e.map(&mut g, vm, 0x60_0000, b, 4096, true).unwrap();
    store(&mut g, &mut e, c, 0x60_0000, 2);
    assert_eq!(g.rd(b), 2, "the write reached the new table's page");
    assert_eq!(e.stats.pd_reloads, 1);
    // an old table: no load needed
    let a2 = g.dma(4096).unwrap();
    e.map(&mut g, vm, 0x20_1000, a2, 4096, true).unwrap();
    store(&mut g, &mut e, c, 0x20_1000, 3);
    assert_eq!(g.rd(a2), 3);
    assert_eq!(e.stats.pd_reloads, 1);
    assert!(g.bad_commands.is_empty(), "{:x?}", g.bad_commands);
}

#[test]
fn shadows_at_reused_global_addresses_never_fault() {
    // NUC run C's hang: FAULT 0x1000a819 (global GTT, page 0x1000a000 = ACTHD's page) on a
    // shadow batch: the global GTT's TLB still had the entry its last unmap cleared. Shadows
    // come and go at the same addresses; each change of entries empties the TLB now.
    let (mut g, mut e) = up();
    let vm = e.vm_new(&mut g).unwrap();
    let d = g.dma(4096).unwrap();
    e.map(&mut g, vm, 0x20_0000, d, 4096, true).unwrap();
    let c = e.ctx_new(&mut g, vm).unwrap();
    for i in 0..50u32 {
        store(&mut g, &mut e, c, 0x20_0000, 100 + i);
        assert_eq!(g.rd(d), 100 + i, "batch {i}");
    }
    assert_eq!(g.ggtt_faults, 0);
    assert_eq!(e.stats.resets, 0);
}

#[test]
fn a_failed_map_leaves_no_entry_behind() {
    // review of 14-R: a page table that could not be made half way left the entries already
    // written live (and no mapping to undo them)
    let (mut g, mut e) = up();
    let vm = e.vm_new(&mut g).unwrap();
    let mem = g.dma(12 << 20).unwrap();
    let live = g.dma_live;
    // 12 MiB from 0x20_0000 spans 4 page tables: the second one fails
    g.dma_left = Some(1);
    assert!(matches!(e.map(&mut g, vm, 0x20_0000, mem, 12 << 20, true), Err(Err::NoMemory)));
    g.dma_left = None;
    assert_eq!(g.dma_live, live, "the table made before the failure went back");
    // nothing mapped: the range is free and maps whole now
    e.map(&mut g, vm, 0x20_0000, mem, 12 << 20, true).unwrap();
    e.unmap(&mut g, vm, 0x20_0000).unwrap();
}

#[test]
fn memory_goes_only_when_nothing_runs() {
    // review of 14-R: vm_free and ctx_free freed after a 2 s wait whose timeout was
    // ignored; a batch that keeps moving is only called hung after 6 s
    let (mut g, mut e) = up();
    let vm = e.vm_new(&mut g).unwrap();
    let c = e.ctx_new(&mut g, vm).unwrap();
    let vm2 = e.vm_new(&mut g).unwrap();
    let c2 = e.ctx_new(&mut g, vm2).unwrap();
    let b = [MI_BATCH_BUFFER_END, MI_NOOP];
    let (_, sg, _) = e.shadow_batch(&mut g, &b).unwrap();
    g.busy_forever = true;
    let s = e.submit_checked(&mut g, c, sg).unwrap();
    let resets = g.resets;
    // the other context goes: the engine is reset first (the batch did not end in 2 s)
    e.ctx_free(&mut g, c2).unwrap();
    assert_eq!(g.resets, resets + 1);
    assert!(e.done(&mut g, s));
    e.vm_free(&mut g, vm2).unwrap();
    // a reset that never finishes: the memory stays
    let c3 = e.ctx_new(&mut g, vm).unwrap();
    let (_, sg2, _) = e.shadow_batch(&mut g, &b).unwrap();
    g.busy_forever = true;
    let _ = e.submit_checked(&mut g, c3, sg2);
    g.stuck_reset = true;
    assert!(e.ctx_free(&mut g, c3).is_err(), "kept");
    assert!(e.ctx_resets(c3).is_some(), "still there");
}

#[test]
fn a_reset_that_keeps_failing_ends_the_wait() {
    // review of 14-R: the wait retried the reset for ever and the driver stopped answering
    let (mut g, mut e) = up();
    let vm = e.vm_new(&mut g).unwrap();
    let c = e.ctx_new(&mut g, vm).unwrap();
    let (_, sg, _) = e.shadow_batch(&mut g, &[MI_BATCH_BUFFER_END, MI_NOOP]).unwrap();
    g.w32(RCS_BASE + RING_MI_MODE, masked_on(MI_MODE_STOP_RING));
    let s = e.submit_checked(&mut g, c, sg).unwrap();
    g.stuck_reset = true;
    assert!(matches!(e.wait(&mut g, s, 60_000), Err(Err::Hardware(_))));
}

// ---------------------------------------------------------------- w31-g: the scheduler

/// A space with a batch page at 0x1000 that stores `v` at 0x1800 and ends; a context in it.
fn store_ctx(g: &mut Gpu, e: &mut Engine, v: u32) -> (u32, u64) {
    let vm = e.vm_new(g).unwrap();
    let b = g.dma(4096).unwrap();
    e.map(g, vm, 0x1000, b, 4096, true).unwrap();
    for (i, d) in [MI_STORE_DWORD_IMM, 0, 0x1800, v, MI_BATCH_BUFFER_END, MI_NOOP].iter().enumerate() {
        g.wr(b + i as u64 * 4, *d);
    }
    (e.ctx_new(g, vm).unwrap(), b)
}

fn stop(g: &mut Gpu) {
    g.w32(RCS_BASE + RING_MI_MODE, masked_on(MI_MODE_STOP_RING));
}

fn go(g: &mut Gpu) {
    g.w32(RCS_BASE + RING_MI_MODE, masked_off(MI_MODE_STOP_RING));
}

#[test]
fn the_compositor_overtakes_a_client_that_queued_many_batches() {
    let (mut g, mut e) = up();
    let (client, _) = store_ctx(&mut g, &mut e, 1);
    let (kwin, kb) = store_ctx(&mut g, &mut e, 2);
    e.ctx_set_priority(kwin, 1).unwrap();
    stop(&mut g);
    let cs: Vec<u32> = (0..20).map(|_| e.submit(&mut g, client, 0x1000).unwrap()).collect();
    // alone, the client fills the ring up to RING_DEPTH_SOLO; the rest waits
    assert_eq!(e.load(), (RING_DEPTH_SOLO, 20 - RING_DEPTH_SOLO));
    let k = e.submit(&mut g, kwin, 0x1000).unwrap();
    go(&mut g);
    // the ring ran what it held; the compositor's batch goes next, before the client's rest
    let mut n = 0;
    while !e.done(&mut g, k) {
        n += 1;
        assert!(n < 100);
    }
    let client_done = cs.iter().filter(|&&t| e.ticket_done(&mut g, t)).count();
    assert!(client_done <= RING_DEPTH_SOLO + RING_DEPTH, "the compositor waited behind {} client batches", client_done);
    assert_eq!(g.rd(kb + 0x800), 2);
    assert!(e.stats.overtakes >= 1);
    // everything finishes; switches: client, compositor, client
    for &t in &cs {
        assert!(e.wait(&mut g, t, 100).is_ok());
    }
    assert_eq!(g.set_contexts.len(), 3);
}

#[test]
fn two_plain_clients_take_turns() {
    let (mut g, mut e) = up();
    let (a, _) = store_ctx(&mut g, &mut e, 1);
    let (b, bb) = store_ctx(&mut g, &mut e, 2);
    stop(&mut g);
    let xs: Vec<u32> = (0..30).map(|_| e.submit(&mut g, a, 0x1000).unwrap()).collect();
    let y = e.submit(&mut g, b, 0x1000).unwrap();
    go(&mut g);
    while !e.done(&mut g, y) {}
    let a_done = xs.iter().filter(|&&t| e.ticket_done(&mut g, t)).count();
    assert!(a_done <= RING_DEPTH_SOLO + RING_DEPTH, "B waited behind {} of A's batches", a_done);
    assert_eq!(g.rd(bb + 0x800), 2);
    assert!(e.wait(&mut g, *xs.last().unwrap(), 100).is_ok());
}

#[test]
fn a_batch_never_goes_before_the_batches_it_depends_on() {
    // implicit sync: the compositor samples a client's buffer; the client's batch that drew
    // it must reach the ring first, whatever the priorities
    let (mut g, mut e) = up();
    let (client, _) = store_ctx(&mut g, &mut e, 1);
    let (kwin, _) = store_ctx(&mut g, &mut e, 2);
    e.ctx_set_priority(kwin, 1).unwrap();
    stop(&mut g);
    let cs: Vec<u32> = (0..12).map(|_| e.submit(&mut g, client, 0x1000).unwrap()).collect();
    let drew = cs[10];
    let sw = g.set_contexts.len();
    let (_, sg, _) = e.shadow_batch(&mut g, &[MI_BATCH_BUFFER_END, MI_NOOP]).unwrap();
    let k = e.submit_checked_after(&mut g, kwin, sg, &[drew]).unwrap();
    go(&mut g);
    while !e.done(&mut g, k) {}
    // it came after the batch it depends on (and the compositor still went before the
    // client's last one)
    assert!(e.ticket_done(&mut g, drew));
    assert!(!e.ticket_done(&mut g, cs[11]) || g.set_contexts.len() == sw + 2, "order {:x?}", g.set_contexts);
    for &t in &cs {
        assert!(e.wait(&mut g, t, 100).is_ok());
    }
}

#[test]
fn the_watchdog_resets_a_batch_that_holds_the_gpu_while_another_program_waits() {
    let (mut g, mut e) = up();
    let (hog, _) = store_ctx(&mut g, &mut e, 1);
    let (kwin, kb) = store_ctx(&mut g, &mut e, 2);
    // a batch that keeps the engine busy (the command streamer moves: not "stuck")
    let t0 = g.now;
    let h = e.submit(&mut g, hog, 0x1000).unwrap();
    g.busy_forever = true;
    let h2 = e.submit(&mut g, hog, 0x1000).unwrap();
    let k = e.submit(&mut g, kwin, 0x1000).unwrap();
    assert!(e.wait(&mut g, k, 10_000).is_ok());
    let took = g.now - t0;
    assert!(took >= Hang::CONTENDED_US && took < Hang::SEQNO_US, "reset after {} us", took);
    assert_eq!(e.stats.watchdog, 1);
    assert_eq!(e.hang.reason, HangReason::Watchdog);
    assert!(e.last_hang.as_deref().unwrap_or("").contains("while another program waited"), "{:?}", e.last_hang);
    assert!(e.ticket_done(&mut g, h) && e.ticket_done(&mut g, h2));
    assert_eq!(e.submit(&mut g, hog, 0x1000), Err(Err::Banned));
    assert_eq!(g.rd(kb + 0x800), 2, "the compositor's batch ran after the reset");
    assert_eq!(e.ctx_resets(kwin), Some((0, 0)));
}

#[test]
fn a_long_batch_alone_is_not_cut_by_the_watchdog() {
    let (mut g, mut e) = up();
    let (c, _) = store_ctx(&mut g, &mut e, 1);
    g.busy_forever = true;
    let s = e.submit(&mut g, c, 0x1000).unwrap();
    assert_eq!(e.wait(&mut g, s, 4000), Err(Err::Timeout));
    assert_eq!(e.stats.resets, 0);
    // (only the 6 s rule applies: no batch finished)
    assert!(e.wait(&mut g, s, 4000).is_ok());
    assert_eq!(e.stats.resets, 1);
    assert_eq!(e.hang.reason, HangReason::NoProgress);
}

#[test]
fn outstanding_tickets_stay_below_the_slots() {
    let (mut g, mut e) = up();
    let (c, _) = store_ctx(&mut g, &mut e, 1);
    // (a slow GPU: its command streamer moves, nothing finishes; not yet a hang)
    g.busy_forever = true;
    let mut ts = Vec::new();
    for _ in 0..MAX_OUTSTANDING {
        ts.push(e.submit(&mut g, c, 0x1000).unwrap());
    }
    // the next one waits 2 s for room, then gives up
    assert_eq!(e.submit(&mut g, c, 0x1000), Err(Err::Timeout));
    assert_eq!(e.stats.resets, 0);
    g.busy_forever = false;
    for &t in &ts {
        assert!(e.wait(&mut g, t, 1000).is_ok());
    }
    // and then well past the slot count and the window, each ticket answers right
    for _ in 0..3 * TICKET_SLOTS {
        let t = e.submit(&mut g, c, 0x1000).unwrap();
        assert!(e.wait(&mut g, t, 100).is_ok());
    }
    assert!(e.ticket_done(&mut g, 0));
}

#[test]
fn a_reset_runs_the_innocent_batches_again_in_their_order() {
    let (mut g, mut e) = up();
    let vm = e.vm_new(&mut g).unwrap();
    let b = g.dma(4096).unwrap();
    let lp = g.dma(4096).unwrap();
    e.map(&mut g, vm, 0x1000, b, 4096, true).unwrap();
    e.map(&mut g, vm, 0x3000, lp, 4096, true).unwrap();
    // two batches of two contexts store to one word: the later one wins
    for (i, d) in [MI_STORE_DWORD_IMM, 0, 0x1800, 0xA, MI_BATCH_BUFFER_END, MI_NOOP].iter().enumerate() {
        g.wr(b + i as u64 * 4, *d);
    }
    for (i, d) in [MI_STORE_DWORD_IMM, 0, 0x1800, 0xB, MI_BATCH_BUFFER_END, MI_NOOP].iter().enumerate() {
        g.wr(b + 0x100 + i as u64 * 4, *d);
    }
    g.wr(lp, MI_BB_START | BB_PPGTT_HSW | BB_NON_SECURE_HSW);
    g.wr(lp + 4, 0x3000);
    let bad = e.ctx_new(&mut g, vm).unwrap();
    let x = e.ctx_new(&mut g, vm).unwrap();
    let y = e.ctx_new(&mut g, vm).unwrap();
    let s0 = e.submit(&mut g, bad, 0x3000).unwrap();
    let sx = e.submit(&mut g, x, 0x1000).unwrap();
    let sy = e.submit(&mut g, y, 0x1100).unwrap();
    assert!(e.wait(&mut g, sy, 20_000).is_ok());
    assert!(e.ticket_done(&mut g, sx) && e.ticket_done(&mut g, s0));
    assert_eq!(g.rd(b + 0x800), 0xB, "x then y, as they came");
    // (three contexts with work: the ring held the hung batch and x; y waited outside it)
    assert_eq!(e.stats.replayed, 1);
    assert_eq!(e.stats.dropped, 1);
}
