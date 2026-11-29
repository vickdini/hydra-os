//! wave12 CT: the `si_code` of a floating-point exception (`#MF` from the x87 unit, `#XM`
//! from SSE) that a program unmasked: the exception flags it raised, minus the masked ones,
//! as Linux's `FPE_*` code (FreeBSD's personality translates the signal on delivery). Pure
//! code, host-tested (`tests/host-w12-ct`).
//!
//! Until wave 12's 12-C both vectors went to the "unhandled exception" branch, which halts
//! the machine: one `feenableexcept()` and a division by zero stopped Hydra (FreeBSD's
//! `lib/msun` kyua tests, any Linux program doing the same).

/// `FPE_FLTDIV`.
pub const FPE_FLTDIV: i32 = 3;
/// `FPE_FLTOVF`.
pub const FPE_FLTOVF: i32 = 4;
/// `FPE_FLTUND`.
pub const FPE_FLTUND: i32 = 5;
/// `FPE_FLTRES`.
pub const FPE_FLTRES: i32 = 6;
/// `FPE_FLTINV`.
pub const FPE_FLTINV: i32 = 7;

/// The code for the raised, unmasked exception bits `raised` (`IE` 0x1, `DE` 0x2, `ZE` 0x4,
/// `OE` 0x8, `UE` 0x10, `PE` 0x20: the same bits in the x87 status word and `MXCSR`) and
/// the mask bits `masked` (the x87 control word's low 6 bits, `MXCSR >> 7`); invalid
/// first, as Linux's `fpu__exception_code`. 0 when none is left (a spurious trap).
pub fn si_code(raised: u32, masked: u32) -> i32 {
    let e = raised & !masked & 0x3f;
    if e & 0x1 != 0 {
        FPE_FLTINV
    } else if e & 0x4 != 0 {
        FPE_FLTDIV
    } else if e & 0x8 != 0 {
        FPE_FLTOVF
    } else if e & 0x10 != 0 {
        FPE_FLTUND
    } else if e & 0x20 != 0 {
        FPE_FLTRES
    } else if e & 0x2 != 0 {
        FPE_FLTINV // denormal operand: Linux reports it as invalid too
    } else {
        0
    }
}

/// `(raised, masked)` from an FXSAVE image (`fxsave`: at least 32 bytes): the x87 status and
/// control words for `#MF` (vector 16), `MXCSR` for `#XM` (19).
pub fn flags(vector: u64, fxsave: &[u8]) -> (u32, u32) {
    if fxsave.len() < 32 {
        return (0, 0);
    }
    if vector == 16 {
        let fcw = u16::from_le_bytes([fxsave[0], fxsave[1]]) as u32;
        let fsw = u16::from_le_bytes([fxsave[2], fxsave[3]]) as u32;
        (fsw & 0x3f, fcw & 0x3f)
    } else {
        let mxcsr = u32::from_le_bytes([fxsave[24], fxsave[25], fxsave[26], fxsave[27]]);
        (mxcsr & 0x3f, (mxcsr >> 7) & 0x3f)
    }
}
