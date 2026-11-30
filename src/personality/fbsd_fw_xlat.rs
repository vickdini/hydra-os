//! # FreeBSD's Wine: the pure rules (wave 13, Group FW)
//!
//! What FreeBSD's Wine needs from the FreeBSD front end beyond the calls other programs
//! make, written without kernel types so the host tests can run it (`tests/host-w13-fw`);
//! the kernel side is [`super::fbsd_fw`].
//!
//! - **`sysarch(I386_SET_LDT/I386_GET_LDT)`**: Wine's WoW64 mode (32-bit Windows programs
//!   in a 64-bit process) gives each thread an LDT data segment whose base is its 32-bit
//!   thread block, and loads it into `%fs` before running 32-bit code. FreeBSD's rules
//!   (`sys/amd64/amd64/sys_machdep.c`, `amd64_set_ldt`): `struct i386_ldt_args { u_int
//!   start; struct user_segment_descriptor *descs __packed; u_int num; }` (16 bytes: the
//!   pointer at offset 4); a NULL `descs` frees `num` entries from `start` (0 and 0: all);
//!   `start == LDT_AUTO_ALLOC` with `num == 1` takes the first free entry from 16 up; system
//!   descriptors other than the null one are `EACCES`, a present descriptor must be DPL 3
//!   (`EACCES`); the call returns the first entry written. Hydra keeps its LDT rule (see
//!   `arch::segments`): only 32-bit data segments are taken (code segments `EACCES`, 16-bit
//!   or 64-bit data `EINVAL`), so the kernel's `iretq` paths only ever see its own code
//!   segments.
//! - **Contexts**: FreeBSD's `sigreturn` and `setcontext` restore the code and stack
//!   selectors (checked), the data selectors with `_MC_HASSEGS`, and the FS and GS bases
//!   (`sigreturn` always, `setcontext` with `_MC_HASBASES`; the TLS base with
//!   `_MC_HASTLSBASE`, `setcontext` only) ([`plan_context`]). Wine's 32-bit code is
//!   interrupted with `%cs` = 0x33 and `%fs` = its LDT selector, and Wine resumes it through
//!   the signal context.

/// Linux-numbered errors, as the FreeBSD handlers return them (translated on the way out).
pub const EINVAL: i64 = -22;
/// See [`EINVAL`].
pub const EACCES: i64 = -13;
/// See [`EINVAL`].
pub const ENOSPC: i64 = -28;
/// See [`EINVAL`].
pub const EFAULT: i64 = -14;

/// `sysarch` operations FreeBSD's Wine (and its C library) use, beyond the FS/GS/TLS base ones.
pub mod op {
    /// `I386_GET_LDT`.
    pub const GET_LDT: u64 = 0;
    /// `I386_SET_LDT`.
    pub const SET_LDT: u64 = 1;
    /// `I386_GET_FSBASE` (a 32-bit base).
    pub const I386_GET_FSBASE: u64 = 7;
    /// `I386_SET_FSBASE`.
    pub const I386_SET_FSBASE: u64 = 8;
    /// `I386_GET_GSBASE`.
    pub const I386_GET_GSBASE: u64 = 9;
    /// `I386_SET_GSBASE`.
    pub const I386_SET_GSBASE: u64 = 10;
    /// `AMD64_GET_TLSBASE`.
    pub const GET_TLSBASE: u64 = 135;
}

/// `LDT_AUTO_ALLOC`: "any free entry" as `start`.
pub const LDT_AUTO_ALLOC: u32 = 0xffff_ffff;
/// The first entry `LDT_AUTO_ALLOC` hands out (FreeBSD leaves 0-15 to programs that pick
/// entries themselves, as Wine does).
pub const AUTO_FIRST: usize = 16;

/// `struct i386_ldt_args` as amd64 FreeBSD lays it out (16 bytes; `descs` is packed at 4).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LdtArgs {
    /// `start`.
    pub start: u32,
    /// `descs` (0: NULL).
    pub descs: u64,
    /// `num`.
    pub num: u32,
}

impl LdtArgs {
    /// Reads the 16 bytes of the structure.
    pub fn parse(b: &[u8]) -> LdtArgs {
        LdtArgs {
            start: u32::from_le_bytes(b[0..4].try_into().unwrap()),
            descs: u64::from_le_bytes(b[4..12].try_into().unwrap()),
            num: u32::from_le_bytes(b[12..16].try_into().unwrap()),
        }
    }
}

/// Checks one `user_segment_descriptor` a program wants in its LDT and returns the
/// descriptor to store (a null system descriptor is stored not present), or the error.
pub fn check_desc(d: u64) -> Result<u64, i64> {
    let ty = (d >> 40) & 0x1f; // the S bit and the 4-bit type
    let present = d >> 47 & 1 != 0;
    let dpl = (d >> 45) & 3;
    if ty & 0x10 == 0 {
        // System descriptors: only the null one (SDT_SYSNULL), made not present
        return if ty == 0 { Ok(d & !(1 << 47)) } else { Err(EACCES) };
    }
    if present && dpl != 3 {
        return Err(EACCES); // only user (ring-3) descriptors may be present
    }
    if ty & 0x8 != 0 {
        return Err(EACCES); // code: Hydra's LDT holds data segments only
    }
    if present && (d >> 54 & 1 == 0 || d >> 53 & 1 != 0) {
        return Err(EINVAL); // 16-bit (espfix) or long data: not taken
    }
    Ok(d)
}

/// What an `I386_SET_LDT` call does once its arguments are read.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LdtPlan {
    /// Free entries `start..start+num` (clipped to `max`): nothing when there is no LDT.
    Free {
        /// First entry.
        start: usize,
        /// How many.
        num: usize,
    },
    /// Write `num` descriptors (read from `descs`) at `start`.
    Write {
        /// First entry.
        start: usize,
        /// How many.
        num: usize,
    },
    /// Write one descriptor at the first free entry from [`AUTO_FIRST`].
    Auto,
}

/// FreeBSD's range checks of `I386_SET_LDT` (`max`: the most entries an LDT may have).
pub fn plan_set_ldt(a: &LdtArgs, max: usize) -> Result<LdtPlan, i64> {
    let (start, num) = (a.start as usize, a.num as usize);
    if a.descs == 0 {
        let num = if start == 0 && num == 0 { max } else { num };
        if num == 0 {
            return Err(EINVAL);
        }
        return Ok(LdtPlan::Free { start, num: num.min(max.saturating_sub(start)) });
    }
    if num > max {
        return Err(EINVAL);
    }
    if a.start == LDT_AUTO_ALLOC && num == 1 {
        return Ok(LdtPlan::Auto);
    }
    if start >= max || start + num > max || num == 0 {
        return Err(EINVAL);
    }
    Ok(LdtPlan::Write { start, num })
}

/// The first free entry (a null system descriptor) of an LDT with `entries` from
/// [`AUTO_FIRST`] below `max` (entries past the table's end are free).
pub fn auto_slot(entries: &[u64], max: usize) -> Option<usize> {
    (AUTO_FIRST..max).find(|&i| entries.get(i).map_or(true, |d| (d >> 40) & 0x1f == 0))
}

/// The entries `I386_GET_LDT` copies out: `start..start+n` with `n` clipped to `max`
/// (none past it, or for `num` 0).
pub fn get_ldt_count(start: u32, num: u32, max: usize) -> usize {
    let start = start as usize;
    if start >= max || num == 0 {
        0
    } else {
        (num as usize).min(max - start)
    }
}

/// The segment state a thread has, or gets back from a context.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SegState {
    /// `cs` to return to.
    pub cs: u16,
    /// `ds`, `es`, `fs`, `gs`.
    pub ds: u16,
    /// See [`SegState::ds`].
    pub es: u16,
    /// See [`SegState::ds`].
    pub fs: u16,
    /// See [`SegState::ds`].
    pub gs: u16,
    /// The FS and GS bases.
    pub fsbase: u64,
    /// See [`SegState::fsbase`].
    pub gsbase: u64,
    /// The TLS base (FreeBSD's `pcb_tlsbase`).
    pub tlsbase: u64,
}

/// The parts of an `mcontext_t` [`plan_context`] reads.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CtxSegs {
    /// `mc_flags`.
    pub flags: u32,
    /// `mc_cs`, `mc_ss`, `mc_rip`.
    pub cs: u64,
    /// See [`CtxSegs::cs`].
    pub ss: u64,
    /// See [`CtxSegs::cs`].
    pub rip: u64,
    /// `mc_ds`, `mc_es`, `mc_fs`, `mc_gs`.
    pub ds: u16,
    /// See [`CtxSegs::ds`].
    pub es: u16,
    /// See [`CtxSegs::ds`].
    pub fs: u16,
    /// See [`CtxSegs::ds`].
    pub gs: u16,
    /// `mc_fsbase`, `mc_gsbase`, `mc_tlsbase`.
    pub fsbase: u64,
    /// See [`CtxSegs::fsbase`].
    pub gsbase: u64,
    /// See [`CtxSegs::fsbase`].
    pub tlsbase: u64,
}

/// `_MC_HASSEGS`, `_MC_HASBASES`, `_MC_HASTLSBASE`, `_MC_FLAG_MASK`.
pub const MC_HASSEGS: u32 = 0x1;
/// See [`MC_HASSEGS`].
pub const MC_HASBASES: u32 = 0x2;
/// See [`MC_HASSEGS`].
pub const MC_HASTLSBASE: u32 = 0x8;
/// See [`MC_HASSEGS`].
pub const MC_FLAG_MASK: u32 = 0xF;

/// FreeBSD's checks and choices when a context comes back (`sigreturn` when `sigret`, else
/// `setcontext`): unknown `mc_flags` bits `EINVAL`; the code segment must be one of the
/// FreeBSD layout's user code segments (`code_ok(cs, rip)`; `EINVAL`), the stack segment
/// one `iretq` can load (`stack_ok`; `EINVAL`); data selectors (with `_MC_HASSEGS`) that
/// cannot be loaded become null (as a stale one would fault on the way out); bases must be
/// user addresses (below `user_end`; `EINVAL`). `cur` is the thread's state now.
pub fn plan_context(
    m: &CtxSegs,
    sigret: bool,
    cur: &SegState,
    user_end: u64,
    code_ok: impl Fn(u16, u64) -> bool,
    stack_ok: impl Fn(u16) -> bool,
    loadable: impl Fn(u16) -> bool,
) -> Result<SegState, i64> {
    if m.flags & !MC_FLAG_MASK != 0 {
        return Err(EINVAL);
    }
    if m.cs > 0xffff || m.ss > 0xffff || !code_ok(m.cs as u16, m.rip) || !stack_ok(m.ss as u16) {
        return Err(EINVAL);
    }
    let mut s = *cur;
    s.cs = m.cs as u16;
    if m.flags & MC_HASSEGS != 0 {
        let ok = |sel: u16| if loadable(sel) { sel } else { 0 };
        (s.ds, s.es, s.fs, s.gs) = (ok(m.ds), ok(m.es), ok(m.fs), ok(m.gs));
    }
    if sigret || m.flags & MC_HASBASES != 0 {
        if m.fsbase >= user_end || m.gsbase >= user_end {
            return Err(EINVAL);
        }
        s.fsbase = m.fsbase;
        s.gsbase = m.gsbase;
    }
    if !sigret && m.flags & MC_HASTLSBASE != 0 {
        if m.tlsbase >= user_end {
            return Err(EINVAL);
        }
        s.tlsbase = m.tlsbase;
    }
    Ok(s)
}

/// FreeBSD's `mc_trapno` for x86 exception `vector` (FreeBSD numbers its traps itself,
/// `<x86/trap.h>`: a page fault is `T_PAGEFLT` 12, not 14, which is `T_ALIGNFLT`); 0 stays
/// "no trap" unless the signal is `SIGFPE` (`sigfpe`), when it is the divide error. Wine reads
/// it to tell an access violation from the other exceptions.
pub fn trapno_to_fbsd(vector: u64, sigfpe: bool) -> u64 {
    match vector {
        0 if sigfpe => 18, // T_DIVIDE
        0 => 0,
        1 => 10,  // T_TRCTRAP
        2 => 19,  // T_NMI
        3 => 3,   // T_BPTFLT
        4 => 20,  // T_OFLOW
        5 => 21,  // T_BOUND
        6 => 1,   // T_PRIVINFLT
        7 => 22,  // T_DNA
        8 => 23,  // T_DOUBLEFLT
        9 => 24,  // T_FPOPFLT
        10 => 25, // T_TSSFLT
        11 => 26, // T_SEGNPFLT
        12 => 27, // T_STKFLT
        13 => 9,  // T_PROTFLT
        14 => 12, // T_PAGEFLT
        16 => 6,  // T_ARITHTRAP
        17 => 14, // T_ALIGNFLT
        18 => 28, // T_MCHK
        19 => 29, // T_XMMFLT
        _ => 30,  // T_RESERVED
    }
}

/// The segment state a FreeBSD signal handler starts with (FreeBSD's `sendsig`): the user
/// data selector `udata` in `ds` and `es`, null `fs` and `gs`, the TLS base as the FS base
/// when the thread has one (else the FS base it had), the GS base kept.
pub fn handler_state(cur: &SegState, udata: u16) -> SegState {
    SegState {
        ds: udata,
        es: udata,
        fs: 0,
        gs: 0,
        fsbase: if cur.tlsbase != 0 { cur.tlsbase } else { cur.fsbase },
        ..*cur
    }
}
