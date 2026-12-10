//! # i386 signal frames (wave 16, group 16-I)
//!
//! Linux's ia32 frames (`arch/x86/ia32/ia32_signal.c`, `arch/x86/kernel/fpu/signal.c`):
//! where the frame and the FPU area go, their bytes, and the registers the handler starts
//! with; and the reverse for `sigreturn`/`rt_sigreturn`. Pure (the host tests compile it):
//! the kernel part (`ia32::signal`) gathers the inputs and writes the bytes.
//!
//! - `sigframe_ia32` (handlers without `SA_SIGINFO`): `pretcode`, `sig`, `sigcontext_32`
//!   (88 bytes), an unused `_fpstate_32` (624), `extramask`, `retcode` (732 bytes).
//! - `rt_sigframe_ia32`: `pretcode`, `sig`, `pinfo`, `puc`, `compat_siginfo` (128),
//!   `ucontext_ia32` (116), `retcode` (268 bytes).
//! - The FPU area: the 112-byte `fregs_state` header (the old `fsave` view) and right after
//!   it the FXSAVE/XSAVE image, 64-byte aligned, with the `FP_XSTATE_MAGIC` words when it
//!   holds XSAVE state. `sigcontext.fpstate` points at the header.

use alloc::vec::Vec;

use super::xlat::{rd16, rd32, wr16, wr32};

/// `sizeof(struct sigcontext_32)`.
pub const SC_SIZE: usize = 88;
/// `sizeof(struct sigframe_ia32)`.
pub const SIGFRAME_SIZE: usize = 732;
/// `sizeof(struct rt_sigframe_ia32)`.
pub const RT_SIGFRAME_SIZE: usize = 268;
/// `sizeof(struct ucontext_ia32)`.
pub const UC_SIZE: usize = 116;
/// Offset of the `ucontext_ia32` in the rt frame.
pub const RT_UC: usize = 144;
/// Offset of `uc_mcontext` in `ucontext_ia32`.
pub const UC_MCONTEXT: usize = 20;
/// Offset of `uc_sigmask` in `ucontext_ia32`.
pub const UC_SIGMASK: usize = 108;
/// `sizeof(struct fregs_state)`: the header before the FXSAVE image.
pub const FREGS_SIZE: usize = 112;
/// `FP_XSTATE_MAGIC1`.
pub const FP_XSTATE_MAGIC1: u32 = 0x4650_5853;
/// `FP_XSTATE_MAGIC2`.
pub const FP_XSTATE_MAGIC2: u32 = 0x4650_5845;
/// `uc_flags`: the FPU area holds XSAVE state.
pub const UC_FP_XSTATE: u32 = 1;
/// `SA_SIGINFO`.
pub const SA_SIGINFO: u64 = 4;
/// `SA_ONSTACK`.
pub const SA_ONSTACK: u64 = 0x0800_0000;
/// `SA_RESTORER`.
pub const SA_RESTORER: u64 = 0x0400_0000;
/// `SS_ONSTACK`.
pub const SS_ONSTACK: u32 = 1;
/// `SS_DISABLE`.
pub const SS_DISABLE: u32 = 2;
/// Flags user code may change through `sigreturn`: Linux's `FIX_EFLAGS` (the arithmetic
/// flags, TF, DF, OF, AC and RF; not NT, ID or IOPL).
pub const FIX_EFLAGS: u32 = 0x0005_0DD5;
/// i386 `__NR_sigreturn`.
pub const NR_SIGRETURN: u32 = 119;
/// i386 `__NR_rt_sigreturn`.
pub const NR_RT_SIGRETURN: u32 = 173;

/// A 32-bit program's registers (named as the CPU names them).
#[allow(missing_docs)]
#[derive(Debug, Clone, Copy, Default, PartialEq)]
pub struct Regs32 {
    pub eax: u32,
    pub ebx: u32,
    pub ecx: u32,
    pub edx: u32,
    pub esi: u32,
    pub edi: u32,
    pub ebp: u32,
    pub esp: u32,
    pub eip: u32,
    pub eflags: u32,
    pub cs: u16,
    pub ss: u16,
    pub ds: u16,
    pub es: u16,
    pub fs: u16,
    pub gs: u16,
}

/// Everything a frame is built from.
#[derive(Debug, Clone)]
pub struct FrameIn<'a> {
    /// The interrupted registers.
    pub regs: Regs32,
    /// The signal.
    pub sig: u32,
    /// The handler.
    pub handler: u32,
    /// `sa_restorer` (0: none).
    pub restorer: u32,
    /// `sa_flags`.
    pub flags: u64,
    /// The mask to restore.
    pub old_mask: u64,
    /// `compat_siginfo` (for an rt frame).
    pub info: [u8; 128],
    /// The FPU image (`fxsave64`/`xsave64` layout, `xsize` bytes).
    pub fpu: &'a [u8],
    /// The image holds XSAVE state (`xsize` = the XSAVE size).
    pub xstate: bool,
    /// `XCR0` (for the software-reserved bytes).
    pub xcr0: u64,
    /// The alternate stack: `(sp, size)` (size 0: none).
    pub alt: (u32, u32),
    /// Fault details for `sigcontext`: `(trapno, err, cr2)`.
    pub fault: (u32, u32, u32),
}

/// A built frame: what to write where, and the handler's registers.
#[derive(Debug, Clone, PartialEq)]
pub struct FrameOut {
    /// `(address, bytes)` to write: the FPU area, then the frame.
    pub writes: Vec<(u64, Vec<u8>)>,
    /// The handler's registers (`eip`, `esp`, `eax`, `edx`, `ecx` changed; data segments
    /// the user data segment; `DF` and `TF` cleared).
    pub regs: Regs32,
}

/// The `sigcontext_32` for `r` (`fpstate`: the FPU header's address).
pub fn sigcontext(r: &Regs32, fpstate: u32, oldmask: u32, fault: (u32, u32, u32)) -> [u8; SC_SIZE] {
    let mut sc = [0u8; SC_SIZE];
    wr16(&mut sc, 0, r.gs);
    wr16(&mut sc, 4, r.fs);
    wr16(&mut sc, 8, r.es);
    wr16(&mut sc, 12, r.ds);
    for (i, v) in [r.edi, r.esi, r.ebp, r.esp, r.ebx, r.edx, r.ecx, r.eax].iter().enumerate() {
        wr32(&mut sc, 16 + i * 4, *v);
    }
    wr32(&mut sc, 48, fault.0);
    wr32(&mut sc, 52, fault.1);
    wr32(&mut sc, 56, r.eip);
    wr16(&mut sc, 60, r.cs);
    wr32(&mut sc, 64, r.eflags);
    wr32(&mut sc, 68, r.esp);
    wr16(&mut sc, 72, r.ss);
    wr32(&mut sc, 76, fpstate);
    wr32(&mut sc, 80, oldmask);
    wr32(&mut sc, 84, fault.2);
    sc
}

/// What a `sigcontext_32` restores.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Restored {
    /// Registers (eflags already merged with `FIX_EFLAGS`; cs/ss forced to Hydra's).
    pub regs: Regs32,
    /// `sigcontext.fpstate` (0: none).
    pub fpstate: u32,
    /// `sigcontext.oldmask`.
    pub oldmask: u32,
}

/// Reads a `sigcontext_32` back (`ia32_restore_sigcontext`): `cur_eflags` keeps the bits
/// user code may not change; `cs32`/`ss` are the segments the program must run with.
pub fn restore_sigcontext(sc: &[u8], cur_eflags: u32, cs32: u16, ss: u16) -> Restored {
    let g = |i: usize| rd32(sc, 16 + i * 4);
    let regs = Regs32 {
        gs: rd16(sc, 0),
        fs: rd16(sc, 4),
        es: rd16(sc, 8),
        ds: rd16(sc, 12),
        edi: g(0),
        esi: g(1),
        ebp: g(2),
        esp: g(3),
        ebx: g(4),
        edx: g(5),
        ecx: g(6),
        eax: g(7),
        eip: rd32(sc, 56),
        cs: cs32,
        eflags: (cur_eflags & !FIX_EFLAGS) | (rd32(sc, 64) & FIX_EFLAGS) | 0x202,
        ss,
    };
    Restored { regs, fpstate: rd32(sc, 76), oldmask: rd32(sc, 80) }
}

/// The FPU area: the `fregs_state` header (from the FXSAVE image, as Linux's
/// `convert_from_fxsr`) then the image, with the software-reserved words of an XSAVE one.
pub fn fpu_area(fpu: &[u8], xstate: bool, xcr0: u64) -> Vec<u8> {
    let image_len = fpu.len();
    let mut a = alloc::vec![0u8; FREGS_SIZE];
    let fcw = rd16(fpu, 0) as u32;
    let fsw = rd16(fpu, 2) as u32;
    let ftw = fpu[4];
    let fop = rd16(fpu, 6) as u32;
    // Tag word: an abridged bit set means the register holds something (shown as valid)
    let mut twd = 0u32;
    for i in 0..8 {
        twd |= if ftw >> i & 1 != 0 { 0 } else { 3 } << (i * 2);
    }
    wr32(&mut a, 0, fcw | 0xffff_0000);
    wr32(&mut a, 4, fsw | 0xffff_0000);
    wr32(&mut a, 8, twd | 0xffff_0000);
    wr32(&mut a, 12, rd32(fpu, 8)); // fip
    wr32(&mut a, 16, (rd16(fpu, 12) as u32) | (fop << 16)); // fcs | fop
    wr32(&mut a, 20, rd32(fpu, 16)); // foo
    wr32(&mut a, 24, rd16(fpu, 20) as u32 | 0xffff_0000); // fos
    for i in 0..8 {
        a[28 + i * 10..38 + i * 10].copy_from_slice(&fpu[32 + i * 16..42 + i * 16]);
    }
    wr16(&mut a, 108, fsw as u16); // status
    wr16(&mut a, 110, 0); // magic: X86_FXSR_MAGIC (the FXSAVE image follows)
    let mut img = fpu.to_vec();
    if xstate {
        // fx_sw_reserved_ia32: extended_size counts the header too
        wr32(&mut img, 464, FP_XSTATE_MAGIC1);
        wr32(&mut img, 468, (FREGS_SIZE + image_len + 4) as u32);
        img[472..480].copy_from_slice(&xcr0.to_le_bytes());
        wr32(&mut img, 480, image_len as u32);
        img.extend_from_slice(&FP_XSTATE_MAGIC2.to_le_bytes());
    }
    a.extend_from_slice(&img);
    a
}

/// Builds the frame for `i` (rt with `SA_SIGINFO`), Linux's `get_sigframe` placement:
/// the alternate stack if asked for and not on it already, the FPU image 64-byte aligned
/// below, its header below that, then the frame so that `esp + 4` is 16-byte aligned at
/// the handler. `None`: no restorer, or the frame would wrap below 0.
pub fn build(i: &FrameIn) -> Option<FrameOut> {
    let rt = i.flags & SA_SIGINFO != 0;
    if i.flags & SA_RESTORER == 0 || i.restorer == 0 {
        return None;
    }
    let (alt_sp, alt_size) = i.alt;
    let on_alt = alt_size != 0 && i.regs.esp > alt_sp && i.regs.esp <= alt_sp.wrapping_add(alt_size);
    let mut sp = i.regs.esp as u64;
    if i.flags & SA_ONSTACK != 0 && alt_size != 0 && !on_alt {
        sp = alt_sp as u64 + alt_size as u64;
    }
    // (the top of a stack must be a 32-bit address: the frame's pointers are)
    if sp > 0x1_0000_0000 {
        return None;
    }
    let area = fpu_area(i.fpu, i.xstate, i.xcr0);
    let image_len = (area.len() - FREGS_SIZE) as u64;
    let buf_fx = sp.checked_sub(image_len)? & !63;
    let math = buf_fx.checked_sub(FREGS_SIZE as u64)?;
    let size = if rt { RT_SIGFRAME_SIZE } else { SIGFRAME_SIZE } as u64;
    let frame = ((math.checked_sub(size)? + 4) & !15).checked_sub(4)?;
    let mut f = alloc::vec![0u8; size as usize];
    wr32(&mut f, 0, i.restorer);
    wr32(&mut f, 4, i.sig);
    let mut regs = i.regs;
    let fault = i.fault;
    if rt {
        let info = frame as u32 + 16;
        let uc = frame as u32 + RT_UC as u32;
        wr32(&mut f, 8, info);
        wr32(&mut f, 12, uc);
        f[16..144].copy_from_slice(&i.info);
        let u = RT_UC;
        wr32(&mut f, u, if i.xstate { UC_FP_XSTATE } else { 0 });
        wr32(&mut f, u + 8, alt_sp);
        wr32(&mut f, u + 12, if on_alt { SS_ONSTACK } else if alt_size == 0 { SS_DISABLE } else { 0 });
        wr32(&mut f, u + 16, alt_size);
        let sc = sigcontext(&i.regs, math as u32, i.old_mask as u32, fault);
        f[u + UC_MCONTEXT..u + UC_MCONTEXT + SC_SIZE].copy_from_slice(&sc);
        f[u + UC_SIGMASK..u + UC_SIGMASK + 8].copy_from_slice(&i.old_mask.to_le_bytes());
        // retcode: movl $__NR_rt_sigreturn, %eax; int $0x80 (for debuggers)
        let rc = RT_UC + UC_SIZE;
        f[rc] = 0xb8;
        wr32(&mut f, rc + 1, NR_RT_SIGRETURN);
        f[rc + 5] = 0xcd;
        f[rc + 6] = 0x80;
        regs.edx = info;
        regs.ecx = uc;
    } else {
        let sc = sigcontext(&i.regs, math as u32, i.old_mask as u32, fault);
        f[8..8 + SC_SIZE].copy_from_slice(&sc);
        wr32(&mut f, 720, (i.old_mask >> 32) as u32); // extramask
        // retcode: popl %eax; movl $__NR_sigreturn, %eax; int $0x80
        f[724] = 0x58;
        f[725] = 0xb8;
        wr32(&mut f, 726, NR_SIGRETURN);
        f[730] = 0xcd;
        f[731] = 0x80;
        regs.edx = 0;
        regs.ecx = 0;
    }
    regs.eax = i.sig;
    regs.esp = frame as u32;
    regs.eip = i.handler;
    regs.eflags &= !(0x400 | 0x100); // DF, TF
    Some(FrameOut { writes: alloc::vec![(math, area), (frame, f)], regs })
}

/// Where `sigreturn` (119) finds the `sigcontext_32`: at `esp` (the handler's `ret` popped
/// `pretcode`, the restorer's `popl %eax` the signal number). The extra mask word is at
/// `sc + 712`.
pub fn sigreturn_sc(esp: u32) -> u64 {
    esp as u64
}

/// Offset from `sigreturn_sc` to `extramask`.
pub const EXTRAMASK_FROM_SC: u64 = 712;

/// Where `rt_sigreturn` (173) finds the `ucontext_ia32`: `esp - 4 + 144` (the handler's
/// `ret` popped `pretcode`).
pub fn rt_sigreturn_uc(esp: u32) -> u64 {
    (esp as u64).wrapping_sub(4) + RT_UC as u64
}
