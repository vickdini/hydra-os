//! # i386 signal frames (wave 16, group 16-I)
//!
//! A 32-bit program's handlers get Linux's i386 frames (`sigframe_ia32`,
//! `rt_sigframe_ia32`, laid out by [`super::frame`]) and leave through `sigreturn` (119)
//! or `rt_sigreturn` (173). `proc::build_frame` calls [`build`] for a task running a
//! 32-bit program; the handler runs in 32-bit code (`proc` sets `cs`/`ss`).

use crate::arch::gdt::{USER32_CS, USER_DS};
use crate::arch::idt::FpuState;
use crate::compat::linux::proc::{self, SigAction, UserRegs};

use super::frame::{self, FrameIn, Regs32};
use super::{read, write, xlat, Call};

/// `SIGSEGV`.
const SIGSEGV: u32 = 11;

/// The size of the thread's FPU image (`XSAVE` area, or the 512-byte `FXSAVE` one).
fn fpu_len() -> usize {
    if crate::arch::idt::use_xsave() {
        crate::arch::idt::xsave_size()
    } else {
        512
    }
}

/// Writes an i386 frame for `sig` on the 32-bit stack and points `regs` at the handler.
/// `false`: no restorer (a 32-bit program must give one: there is no 32-bit vDSO yet), a
/// handler or restorer above 4 GiB, or a stack that cannot take the frame.
pub fn build(regs: &mut UserRegs, fpu: &FpuState, sig: u32, act: &SigAction, old_mask: u64) -> bool {
    if act.handler > u32::MAX as u64 || act.restorer > u32::MAX as u64 {
        return false;
    }
    let (ds, es, fs, gs) = crate::arch::segments::current_selectors();
    let r = Regs32 {
        eax: regs.rax as u32,
        ebx: regs.rbx as u32,
        ecx: regs.rcx as u32,
        edx: regs.rdx as u32,
        esi: regs.rsi as u32,
        edi: regs.rdi as u32,
        ebp: regs.rbp as u32,
        esp: regs.rsp as u32,
        eip: regs.rip as u32,
        eflags: regs.rflags as u32,
        cs: USER32_CS,
        ss: USER_DS,
        ds,
        es,
        fs,
        gs,
    };
    let (info64, (err, trapno, cr2)) = proc::take_siginfo_ia32(sig);
    let (alt_sp, alt_size, _) = proc::alt_stack();
    // An alternate stack set from 64-bit code above 4 GiB is no stack for 32-bit code
    // (SA_ONSTACK)
    if act.flags & 0x0800_0000 != 0 && alt_size != 0 && alt_sp.saturating_add(alt_size) > 0x1_0000_0000 {
        return false;
    }
    let xstate = crate::arch::idt::use_xsave();
    let input = FrameIn {
        regs: r,
        sig,
        handler: act.handler as u32,
        restorer: act.restorer as u32,
        flags: act.flags,
        old_mask,
        info: xlat::siginfo64_to32(&info64),
        fpu: &fpu.0[..fpu_len()],
        xstate,
        xcr0: crate::arch::idt::xcr0(),
        alt: (alt_sp as u32, alt_size.min(u32::MAX as u64) as u32),
        fault: (trapno as u32, err as u32, cr2 as u32),
    };
    let Some(out) = frame::build(&input) else { return false };
    for (addr, bytes) in &out.writes {
        if write(*addr, bytes).is_err() {
            return false;
        }
    }
    let o = out.regs;
    regs.rax = o.eax as u64;
    regs.rcx = o.ecx as u64;
    regs.rdx = o.edx as u64;
    regs.rsp = o.esp as u64;
    regs.rip = o.eip as u64;
    regs.rflags = o.eflags as u64;
    // The handler runs with the user data segment in ds and es (Linux's ia32_setup_frame)
    set_selectors(USER_DS, USER_DS, fs, gs);
    true
}

/// Loads data selectors into the CPU for the return to the program (a selector the CPU
/// would refuse becomes null).
fn set_selectors(ds: u16, es: u16, fs: u16, gs: u16) {
    x86_64::instructions::interrupts::without_interrupts(|| crate::arch::segments::set_current_selectors(ds, es, fs, gs));
}

/// `sigreturn` (`rt`: `rt_sigreturn`): the registers, FPU state, mask (and segments) saved
/// in the frame come back. A frame that cannot be read kills the program with `SIGSEGV`.
pub(super) fn sigreturn(c: &mut Call, rt: bool) -> i64 {
    let esp = c.ctx.rsp as u32;
    let parsed = if rt {
        let uc = frame::rt_sigreturn_uc(esp);
        let sc = uc + frame::UC_MCONTEXT as u64;
        read(uc + frame::UC_SIGMASK as u64, 8).map(|m| (sc, u64::from_le_bytes(m.try_into().unwrap()))).and_then(|(sc, mask)| {
            // The alternate stack the frame records comes back too (errors ignored, as Linux)
            if let Ok(st) = read(uc + 8, 12) {
                if let Ok(s) = c.put(&xlat::stack32_to64(&st)) {
                    let _ = c.sys(131, [s, 0, 0, 0, 0, 0]);
                }
            }
            Ok((sc, mask))
        })
    } else {
        let sc = frame::sigreturn_sc(esp);
        read(sc + frame::EXTRAMASK_FROM_SC, 4).map(|x| (sc, (xlat::rd32(&x, 0) as u64) << 32))
    };
    let Ok((sc_addr, mask_hi)) = parsed else { proc::die_by_signal(SIGSEGV) };
    let Ok(sc) = read(sc_addr, frame::SC_SIZE) else { proc::die_by_signal(SIGSEGV) };
    let rest = frame::restore_sigcontext(&sc, c.ctx.rflags as u32, USER32_CS, USER_DS);
    let mask = if rt { mask_hi } else { mask_hi | rest.oldmask as u64 };
    proc::set_current_mask(mask);

    // The FPU state: the FXSAVE image after the fregs header (and the extended state when
    // the area says it holds XSAVE state); none recorded means a clean FPU
    let mut fpu = FpuState::new();
    if rest.fpstate != 0 {
        let img = rest.fpstate as u64 + frame::FREGS_SIZE as u64;
        let Ok(legacy) = read(img, 512) else { proc::die_by_signal(SIGSEGV) };
        fpu.0[..512].copy_from_slice(&legacy);
        let mxcsr = xlat::rd32(&fpu.0, 24) & 0xFFFF;
        fpu.0[24..28].copy_from_slice(&mxcsr.to_le_bytes());
        fpu.legacy_written();
        restore_xstate(&mut fpu, img);
    }
    // SAFETY: the trap's FPU save area of this thread, restored at its return
    unsafe { *c.fpu = fpu };

    let r = rest.regs;
    let ctx = &mut *c.ctx;
    ctx.rax = r.eax as u64;
    ctx.rbx = r.ebx as u64;
    ctx.rcx = r.ecx as u64;
    ctx.rdx = r.edx as u64;
    ctx.rsi = r.esi as u64;
    ctx.rdi = r.edi as u64;
    ctx.rbp = r.ebp as u64;
    ctx.rsp = r.esp as u64;
    ctx.rip = r.eip as u64;
    ctx.rflags = r.eflags as u64;
    ctx.cs = USER32_CS as u64;
    ctx.ss = USER_DS as u64;
    set_selectors(r.ds, r.es, r.fs, r.gs);
    c.regs_set = true;
    r.eax as i32 as i64
}

/// The extended state of a frame's FPU area whose FXSAVE image is at `img` (its legacy part
/// already in `fpu`), when the software-reserved bytes say it is there and both magics
/// match; the header is made valid for `XRSTOR` (as `proc::restore_xstate`).
fn restore_xstate(fpu: &mut FpuState, img: u64) {
    if !crate::arch::idt::use_xsave() {
        return;
    }
    let size = crate::arch::idt::xsave_size();
    let (magic1, xstate_size) = (xlat::rd32(&fpu.0, 464), xlat::rd32(&fpu.0, 480) as usize);
    if magic1 != frame::FP_XSTATE_MAGIC1 || xstate_size != size {
        return;
    }
    let Ok(ext) = read(img + 512, size - 512 + 4) else { return };
    if xlat::rd32(&ext, size - 512) != frame::FP_XSTATE_MAGIC2 {
        return;
    }
    fpu.0[512..size].copy_from_slice(&ext[..size - 512]);
    let bv = xlat::rd64(&fpu.0, 512) & crate::arch::idt::xcr0();
    fpu.0[512..520].copy_from_slice(&bv.to_le_bytes());
    fpu.0[520..576].fill(0);
}

