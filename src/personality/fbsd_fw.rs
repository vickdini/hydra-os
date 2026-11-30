//! # FreeBSD's Wine: the kernel side (wave 13, Group FW)
//!
//! What FreeBSD's Wine (`wine-devel`, built for WoW64) needs from the FreeBSD front end
//! beyond what other FreeBSD programs use; the rules are in [`super::fbsd_fw_xlat`]:
//!
//! - **FreeBSD's selector layout** (in `arch::gdt` and `arch::segments`): FreeBSD programs
//!   run with 64-bit code 0x43, data 0x3b and 32-bit code 0x33, as on FreeBSD; Wine's WoW64
//!   mode far-jumps to 0x33 for 32-bit Windows code. `CR4.FSGSBASE` is on while a FreeBSD
//!   program runs: Wine uses `wrfsbase` on every Windows system call when the CPU has it,
//!   as FreeBSD allows.
//! - **`sysarch`**: `I386_GET_LDT`/`I386_SET_LDT` (the LDT is the Linux layer's, shared
//!   with `modify_ldt`'s code: `compat::linux::ldt`), `I386_GET/SET_FSBASE/GSBASE` and
//!   `AMD64_GET_TLSBASE` (the TLS base apart from the live FS base).
//! - **Signal contexts**: a FreeBSD handler starts with FreeBSD's data selectors and its TLS
//!   base as FS base ([`handler_segments`]); `sigreturn` and `setcontext` restore the code
//!   segment (so 32-bit code can be resumed), the selectors and the bases
//!   ([`context_segments`]).

use super::fbsd_fw_xlat as x;
use crate::compat::linux::vfs::{copy_in, copy_out};

/// The current thread's segment state as the CPU has it (selectors, live bases) and its
/// TLS base.
fn current_state() -> x::SegState {
    let (ds, es, fs, gs) = crate::arch::segments::current_selectors();
    let (fsbase, gsbase) = crate::arch::segments::current_bases();
    let tlsbase = crate::task::with_current_task_mut(|t| t.segs.tls_base).unwrap_or(0);
    x::SegState { cs: 0, ds, es, fs, gs, fsbase, gsbase, tlsbase }
}

/// Makes `s` the current thread's segment state, in its task and in the CPU.
fn apply(s: &x::SegState) {
    x86_64::instructions::interrupts::without_interrupts(|| {
        crate::task::with_current_task_mut(|t| {
            t.segs.ds = s.ds;
            t.segs.es = s.es;
            t.segs.fs = s.fs;
            t.segs.gs = s.gs;
            t.segs.gs_base = s.gsbase;
            t.segs.tls_base = s.tlsbase;
            t.fs_base = s.fsbase;
            let ldt = t.ldt.clone();
            crate::arch::segments::load(&t.segs, t.fs_base, ldt.as_ref());
        });
    });
}

/// The segment parts of a context being built for the current thread: `mc_ds`.. `mc_gs`,
/// `mc_fsbase`, `mc_gsbase`, `mc_tlsbase`.
pub fn context_now() -> (u16, u16, u16, u16, u64, u64, u64) {
    let s = current_state();
    (s.ds, s.es, s.fs, s.gs, s.fsbase, s.gsbase, s.tlsbase)
}

/// FreeBSD's `sendsig`: the handler of a signal runs with the user data selector in `ds` and
/// `es`, null `fs` and `gs`, and the thread's TLS base as its FS base (Wine's 32-bit code may
/// have been interrupted with `fs` naming its 32-bit thread block).
pub fn handler_segments() {
    let s = x::handler_state(&current_state(), crate::arch::gdt::FBSD_UDATA);
    apply(&s);
}

/// The code segment a context returns to after its segment state was checked and made the
/// thread's (`sigret`: `sigreturn`, else `setcontext`); `Err` (EINVAL) changes nothing.
pub fn context_segments(m: &super::fbsd_xlat::Mcontext, sigret: bool) -> Result<u16, i64> {
    let c = x::CtxSegs {
        flags: m.flags,
        cs: m.cs,
        ss: m.ss,
        rip: m.rip,
        ds: m.ds,
        es: m.es,
        fs: m.fs,
        gs: m.gs,
        fsbase: m.fsbase,
        gsbase: m.gsbase,
        tlsbase: m.tlsbase,
    };
    let s = x::plan_context(
        &c,
        sigret,
        &current_state(),
        crate::memory::vm::USER_SPACE_END,
        |cs, rip| crate::arch::segments::frame_ok(true, cs, rip),
        crate::arch::segments::stack_ok,
        crate::arch::segments::loadable,
    )?;
    apply(&s);
    Ok(s.cs)
}

/// The `sysarch` operations of this module (`fbsd_calls::sysarch` sends the ones it does not
/// know here).
pub fn sysarch(op: u64, parms: u64) -> Result<i64, i64> {
    match op {
        x::op::GET_LDT => get_ldt(parms),
        x::op::SET_LDT => set_ldt(parms),
        x::op::I386_GET_FSBASE | x::op::I386_GET_GSBASE => {
            let (fs, gs) = crate::arch::segments::current_bases();
            let v = if op == x::op::I386_GET_FSBASE { fs } else { gs } as u32;
            copy_out(parms, &v.to_le_bytes()).map_err(|_| x::EFAULT)?;
            Ok(0)
        }
        x::op::I386_SET_FSBASE | x::op::I386_SET_GSBASE => {
            let b = copy_in(parms, 4).map_err(|_| x::EFAULT)?;
            let v = u32::from_le_bytes(b[..4].try_into().unwrap()) as u64;
            // ARCH_SET_FS / ARCH_SET_GS: fs (gs) becomes null with this base
            let r = crate::compat::linux::ldt::sys_arch_prctl(if op == x::op::I386_SET_FSBASE { 0x1002 } else { 0x1001 }, v);
            if r < 0 {
                Err(r)
            } else {
                Ok(0)
            }
        }
        x::op::GET_TLSBASE => {
            // FreeBSD: ESRCH until a TLS base was set
            let t = crate::task::with_current_task_mut(|t| t.segs.tls_base).unwrap_or(0);
            if t == 0 {
                return Err(-3);
            }
            copy_out(parms, &t.to_le_bytes()).map_err(|_| x::EFAULT)?;
            Ok(0)
        }
        _ => Err(x::EINVAL),
    }
}

/// `sysarch(I386_GET_LDT, args)`: copies out up to `num` descriptors from `start`; returns
/// how many.
fn get_ldt(parms: u64) -> Result<i64, i64> {
    let a = x::LdtArgs::parse(&copy_in(parms, 16).map_err(|_| x::EFAULT)?);
    let entries = crate::compat::linux::ldt::raw_entries();
    if entries.is_empty() {
        return Ok(0);
    }
    let n = x::get_ldt_count(a.start, a.num, crate::arch::segments::LDT_ENTRIES);
    let mut out = alloc::vec![0u8; n * 8];
    for i in 0..n {
        let d = entries.get(a.start as usize + i).copied().unwrap_or(0);
        out[i * 8..i * 8 + 8].copy_from_slice(&d.to_le_bytes());
    }
    copy_out(a.descs, &out).map_err(|_| x::EFAULT)?;
    Ok(n as i64)
}

/// `sysarch(I386_SET_LDT, args)`: writes (or frees) LDT entries; returns the first one.
fn set_ldt(parms: u64) -> Result<i64, i64> {
    let a = x::LdtArgs::parse(&copy_in(parms, 16).map_err(|_| x::EFAULT)?);
    let max = crate::arch::segments::LDT_ENTRIES;
    let read = |n: usize| -> Result<alloc::vec::Vec<u64>, i64> {
        let b = copy_in(a.descs, n * 8).map_err(|_| x::EFAULT)?;
        b.chunks_exact(8).map(|c| x::check_desc(u64::from_le_bytes(c.try_into().unwrap()))).collect()
    };
    let first = match x::plan_set_ldt(&a, max)? {
        x::LdtPlan::Free { start, num } => {
            // (FreeBSD returns 0 here, not the first entry)
            crate::compat::linux::ldt::write_raw(Some(start), &alloc::vec![0u64; num], true, |_| None)?;
            0
        }
        x::LdtPlan::Write { start, num } => crate::compat::linux::ldt::write_raw(Some(start), &read(num)?, false, |_| None)?,
        x::LdtPlan::Auto => crate::compat::linux::ldt::write_raw(None, &read(1)?, false, |e| x::auto_slot(e, max))?,
    };
    Ok(first as i64)
}
