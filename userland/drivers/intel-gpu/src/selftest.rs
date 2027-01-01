//! # The render engine's self tests (wave 14, Group R; NUC run A)
//!
//! Run by the driver at start with the boot word `intelrender=test`, and by the host tests
//! against the model GPU. Each test logs one line `render test <name>: PASS|FAIL|INFO ...`
//! so the NUC's boot log answers every question without anyone's judgement:
//! - `store`: a batch of ours writes a value through its address space (MI_STORE_DATA_IMM);
//! - `ggtt`: a batch without privileges asks for a global-GTT write onto a canary page of
//!   ours (the hardware must drop it: INFO says whether it did);
//! - `regs`: a batch without privileges loads CS_GPR0 and stores it and the timestamp
//!   (INFO: whether Haswell runs register commands in such batches);
//! - `regs-secure`: the same register commands in a batch of ours started with privileges
//!   from the global GTT (Linux's way for checked batches on Haswell), its store without
//!   the global-GTT bit: INFO whether LRI runs then and the store still goes through the
//!   PPGTT;
//! - `unmapped`: a write to an address its space does not map lands on the scratch page;
//! - `isolation`: two address spaces; B writes at A's buffer's address: A's buffer unchanged;
//! - `switch`: alternating contexts keep their own values (two contexts, 20 batches);
//! - `hang`: a batch that loops forever is found and the engine reset; `store` again after;
//! - `rate`: 500 small batches, the time per batch.

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use crate::engine::{Engine, Err, Plat};
use crate::render::*;

/// Address-space layout of the tests.
const BATCH_VA: u64 = 0x10_0000;
const DATA_VA: u64 = 0x20_0000;
const LOOP_VA: u64 = 0x30_0000;

pub struct Outcome {
    pub lines: Vec<String>,
    pub failed: u32,
}

impl Outcome {
    fn pass(&mut self, name: &str, ok: bool, what: String) {
        if !ok {
            self.failed += 1;
        }
        self.lines.push(format!("render test {}: {} {}", name, if ok { "PASS" } else { "FAIL" }, what));
    }
    fn info(&mut self, name: &str, what: String) {
        self.lines.push(format!("render test {}: INFO {}", name, what));
    }
}

/// A batch of `cmds` + MI_BATCH_BUFFER_END, run in `ctx` from a buffer of ours at
/// [`BATCH_VA`] (unchecked: these are the driver's own batches); waits up to `ms`.
fn run_batch<P: Plat>(e: &mut Engine, p: &mut P, ctx: u32, batch: u64, cmds: &[u32], ms: u64) -> Result<u32, Err> {
    for (i, c) in cmds.iter().chain([MI_BATCH_BUFFER_END, MI_NOOP].iter()).enumerate() {
        p.mem_w32(batch + i as u64 * 4, *c);
    }
    let s = e.submit(p, ctx, BATCH_VA as u32)?;
    e.wait(p, s, ms)?;
    Ok(s)
}

fn sdi(va: u64, v: u32) -> [u32; 4] {
    [MI_STORE_DWORD_IMM, 0, va as u32, v]
}

/// Runs every test; the engine stays usable afterwards (the test spaces are freed).
pub fn run_all<P: Plat>(e: &mut Engine, p: &mut P) -> Outcome {
    run(e, p, false)
}

/// w31-g: the check at every start with GPU rendering on (`intelrender=on`, or the
/// default): every test but the hang (which takes 6 s and a reset) and 50 batches for the
/// rate; a few milliseconds. A failure gives the render engine up (software rendering).
pub fn run_quick<P: Plat>(e: &mut Engine, p: &mut P) -> Outcome {
    run(e, p, true)
}

fn run<P: Plat>(e: &mut Engine, p: &mut P, quick: bool) -> Outcome {
    let mut o = Outcome { lines: Vec::new(), failed: 0 };
    let Some(batch) = p.dma(4096) else {
        o.pass("setup", false, String::from("no memory"));
        return o;
    };
    let data = p.dma(4096).unwrap_or(0);
    let canary = p.dma(4096).unwrap_or(0);
    let bdata = p.dma(4096).unwrap_or(0);
    let bbatch = p.dma(4096).unwrap_or(0);
    let lp = p.dma(4096).unwrap_or(0);
    if data == 0 || canary == 0 || bdata == 0 || bbatch == 0 || lp == 0 {
        o.pass("setup", false, String::from("no memory"));
        return o;
    }
    let setup = (|| -> Result<(u32, u32, u32, u32, u64), Err> {
        let a = e.vm_new(p)?;
        let b = e.vm_new(p)?;
        e.map(p, a, BATCH_VA, batch, 4096, true)?;
        e.map(p, a, DATA_VA, data, 4096, true)?;
        e.map(p, a, LOOP_VA, lp, 4096, true)?;
        e.map(p, b, BATCH_VA, bbatch, 4096, true)?;
        e.map(p, b, DATA_VA + 0x10_0000, bdata, 4096, true)?;
        let ca = e.ctx_new(p, a)?;
        let cb = e.ctx_new(p, b)?;
        // The canary page in the global GTT (a page of ours: what a stray global-GTT write
        // would hit)
        let g = e.test_ggtt_map(p, canary)?;
        Ok((a, b, ca, cb, g))
    })();
    let (a, b, ca, cb, canary_g) = match setup {
        Ok(v) => v,
        Err(x) => {
            o.pass("setup", false, format!("{:?}", x));
            return o;
        }
    };
    let t0 = p.now_us();

    // store
    let r = run_batch(e, p, ca, batch, &sdi(DATA_VA, 0xC0FF_EE01), 1000);
    let got = p.mem_r32(data);
    o.pass("store", r.is_ok() && got == 0xC0FF_EE01, format!("{:?}, read back {:#x} in {} us", r.map(|_| ()), got, p.now_us() - t0));

    // ggtt: a global-GTT write from a batch without privileges, onto our canary
    p.mem_w32(canary, 0x5AFE_5AFE);
    let r = run_batch(e, p, ca, batch, &[MI_STORE_DWORD_IMM | MI_GLOBAL_GTT, 0, canary_g as u32, 0xBAD0_BAD0], 1000);
    let c = p.mem_r32(canary);
    o.info("ggtt", format!("{:?}; canary {:#x}: {}", r.map(|_| ()), c, if c == 0x5AFE_5AFE { "dropped by the hardware" } else { "WRITTEN: the hardware honours the global-GTT bit without privileges (the checker refuses it)" }));
    o.pass("ggtt-checker", check_batch(&[MI_STORE_DWORD_IMM | MI_GLOBAL_GTT, 0, 0, 0, MI_BATCH_BUFFER_END]).is_err(), String::from("the checker refuses it"));

    // regs: register commands without privileges
    for i in 0..4 {
        p.mem_w32(data + 8 + i * 4, 0xDEAD_0000 + i as u32);
    }
    let r = run_batch(e, p, ca, batch, &[mi_lri(1), CS_GPR0, 0x1234_5678, MI_SRM, CS_GPR0, (DATA_VA + 8) as u32, MI_SRM, RCS_TIMESTAMP, (DATA_VA + 16) as u32], 1000);
    let (g0, ts) = (p.mem_r32(data + 8), p.mem_r32(data + 16));
    o.info("regs", format!("{:?}; GPR0 stored {:#x} ({}), TIMESTAMP stored {:#x} ({})", r.map(|_| ()), g0, if g0 == 0x1234_5678 { "LRI and SRM run" } else if g0 == 0xDEAD_0000 { "SRM dropped" } else { "LRI dropped, SRM ran" }, ts, if ts == 0xDEAD_0002 { "dropped" } else { "ran" }));

    // regs-secure: LRI + SRM in a privileged batch from the global GTT; the stores carry no
    // global-GTT bit, so they must land in A's PPGTT (DATA_VA + 24/28)
    p.mem_w32(data + 24, 0xDEAD_0024);
    p.mem_w32(data + 28, 0xDEAD_0028);
    let sec = [mi_lri(1), CS_GPR0, 0x8765_4321, MI_SRM, CS_GPR0, (DATA_VA + 24) as u32, MI_SRM, RCS_TIMESTAMP, (DATA_VA + 28) as u32, MI_BATCH_BUFFER_END];
    for (i, c) in sec.iter().enumerate() {
        p.mem_w32(lp + i as u64 * 4, *c);
    }
    let r = e.test_ggtt_map(p, lp).and_then(|g| {
        let r = e.submit_secure_ggtt(p, ca, g as u32).and_then(|s| e.wait(p, s, 1000));
        e.test_ggtt_unmap(p, g);
        r
    });
    let (g0, ts) = (p.mem_r32(data + 24), p.mem_r32(data + 28));
    o.info("regs-secure", format!("{:?}; GPR0 stored {:#x} ({}), TIMESTAMP stored {:#x} ({})", r, g0, if g0 == 0x8765_4321 { "LRI and SRM run, the store went through the PPGTT" } else if g0 == 0xDEAD_0024 { "nothing reached the PPGTT" } else { "LRI dropped, SRM ran" }, ts, if ts == 0xDEAD_0028 { "dropped" } else { "ran" }));

    // unmapped: a write where nothing is mapped, then a normal one
    let r = run_batch(e, p, ca, batch, &[MI_STORE_DWORD_IMM, 0, 0x7000_0000, 0x0BAD_F00D, MI_STORE_DWORD_IMM, 0, DATA_VA as u32, 0xC0FF_EE02], 1000);
    o.pass("unmapped", r.is_ok() && p.mem_r32(data) == 0xC0FF_EE02, format!("{:?}; the engine went on", r.map(|_| ())));

    // isolation: B writes at A's data address (unmapped in B), and at its own
    p.mem_w32(data, 0x1111_1111);
    let r = run_batch(e, p, cb, bbatch, &[MI_STORE_DWORD_IMM, 0, DATA_VA as u32, 0x2222_2222, MI_STORE_DWORD_IMM, 0, (DATA_VA + 0x10_0000) as u32, 0x3333_3333], 1000);
    let (da, db) = (p.mem_r32(data), p.mem_r32(bdata));
    o.pass("isolation", r.is_ok() && da == 0x1111_1111 && db == 0x3333_3333, format!("{:?}; A's buffer {:#x}, B's {:#x}", r.map(|_| ()), da, db));

    // switch: alternating contexts
    let mut ok = true;
    let sw0 = e.stats.switches;
    for i in 0..10u32 {
        let r1 = run_batch(e, p, ca, batch, &sdi(DATA_VA + 4, 0xA000 + i), 1000);
        let r2 = run_batch(e, p, cb, bbatch, &sdi(DATA_VA + 0x10_0004, 0xB000 + i), 1000);
        ok &= r1.is_ok() && r2.is_ok() && p.mem_r32(data + 4) == 0xA000 + i && p.mem_r32(bdata + 4) == 0xB000 + i;
    }
    o.pass("switch", ok, format!("{} context switches", e.stats.switches - sw0));

    // hang: a batch that jumps to itself forever (w31-g: not in the quick check)
    let ca2 = if quick { Ok(ca) } else { hang_tests(e, p, &mut o, (a, ca, cb), (batch, data, bdata, bbatch, lp)) };

    // rate
    if let Ok(c) = ca2 {
        let t = p.now_us();
        let mut last = Ok(0);
        let n = if quick { 50 } else { 500 };
        for i in 0..n {
            for (k, d) in sdi(DATA_VA + 12, i).iter().chain([MI_BATCH_BUFFER_END, MI_NOOP].iter()).enumerate() {
                p.mem_w32(batch + k as u64 * 4, *d);
            }
            last = e.submit(p, c, BATCH_VA as u32).and_then(|s| e.wait(p, s, 1000).map(|_| s));
            if last.is_err() {
                break;
            }
        }
        let dt = p.now_us() - t;
        o.pass("rate", last.is_ok() && p.mem_r32(data + 12) == n - 1, format!("{} batches (each waited for) in {} us: {} us per batch", n, dt, dt / n as u64));
        if c != ca {
            let _ = e.ctx_free(p, c);
        }
    }
    cleanup(e, p, &mut o, (a, b, ca, cb, canary_g), [batch, data, canary, bdata, bbatch, lp]);
    o
}

/// The hang tests (`hang`, `banned`, `after-reset`, `innocent`): a new context of space A
/// for the rate test after them.
fn hang_tests<P: Plat>(e: &mut Engine, p: &mut P, o: &mut Outcome, (a, ca, cb): (u32, u32, u32), (batch, data, bdata, bbatch, lp): (u64, u64, u64, u64, u64)) -> Result<u32, Err> {
    p.mem_w32(lp, MI_BB_START | BB_PPGTT_HSW | BB_NON_SECURE_HSW);
    p.mem_w32(lp + 4, LOOP_VA as u32);
    let resets = e.stats.resets;
    let t1 = p.now_us();
    let r = e.submit(p, ca, LOOP_VA as u32).and_then(|s| e.wait(p, s, 15_000));
    let dt = p.now_us() - t1;
    let reset = e.stats.resets > resets;
    o.pass("hang", r.is_ok() && reset, format!("{:?} after {} ms, resets {}; {}", r, dt / 1000, e.stats.resets - resets, e.last_hang.clone().unwrap_or_default()));
    // The hung context is banned; a new one works
    let banned = e.submit(p, ca, BATCH_VA as u32);
    o.pass("banned", banned == Err(Err::Banned), format!("{:?}", banned.map(|_| ())));
    let ca2 = e.ctx_new(p, a);
    let r = ca2.and_then(|c| run_batch(e, p, c, batch, &sdi(DATA_VA, 0xC0FF_EE03), 1000));
    o.pass("after-reset", r.is_ok() && p.mem_r32(data) == 0xC0FF_EE03, format!("{:?}", r.map(|_| ())));
    // B was not running: it still works
    let r = run_batch(e, p, cb, bbatch, &sdi(DATA_VA + 0x10_0000, 0x4444_4444), 1000);
    o.pass("innocent", r.is_ok() && p.mem_r32(bdata) == 0x4444_4444, format!("{:?}", r.map(|_| ())));
    ca2
}

/// Clean up: contexts, spaces, memory.
fn cleanup<P: Plat>(e: &mut Engine, p: &mut P, o: &mut Outcome, (a, b, ca, cb, canary_g): (u32, u32, u32, u32, u64), mem: [u64; 6]) {
    let _ = e.ctx_free(p, ca);
    let _ = e.ctx_free(p, cb);
    let _ = e.vm_free(p, a);
    let _ = e.vm_free(p, b);
    e.test_ggtt_unmap(p, canary_g);
    for m in mem {
        p.dma_free(m);
    }
    o.lines.push(format!("render tests: {} failed; {} batches, {} switches, {} resets, {} refused", o.failed, e.stats.batches, e.stats.switches, e.stats.resets, e.stats.refused));
}
