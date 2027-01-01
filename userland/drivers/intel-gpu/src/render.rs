//! # The render engine's pure parts (wave 14, Group R): Haswell (Gen 7.5)
//!
//! Register offsets, the command encodings the driver writes into its ring, the PPGTT's
//! entries, the hang detector and the batch checker. No hardware access here: the engine
//! (`engine.rs`) and the host tests (`tests/host-w14-r`, with a model GPU that executes
//! these commands) use them. Sources: Intel's Haswell PRMs (vol 2a "MI commands", vol 2c
//! "render engine registers", vol 5 "memory views: GTT and PPGTT"); written for Hydra, not
//! taken from Linux.

use alloc::vec::Vec;

// ---------------------------------------------------------------- registers

/// Forcewake request (multi-threaded form, masked) and its acknowledgement.
pub const FORCEWAKE_MT: u32 = 0xA188;
pub const FORCEWAKE_ACK_HSW: u32 = 0x13_0044;
/// The render engine's ring registers.
pub const RCS_BASE: u32 = 0x2000;
pub const RING_TAIL: u32 = 0x30;
pub const RING_HEAD: u32 = 0x34;
pub const RING_START: u32 = 0x38;
pub const RING_CTL: u32 = 0x3C;
pub const RING_ACTHD: u32 = 0x74;
pub const RING_IPEHR: u32 = 0x68;
pub const RING_INSTDONE: u32 = 0x6C;
pub const RING_MI_MODE: u32 = 0x9C;
pub const RING_IMR: u32 = 0xA8;
pub const RING_EIR: u32 = 0xB0;
pub const RING_PP_DIR_DCLV: u32 = 0x220;
pub const RING_PP_DIR_BASE: u32 = 0x228;
pub const RING_GFX_MODE: u32 = 0x29C;
/// The render engine's status page address (Gen 7).
pub const RCS_HWS_PGA: u32 = 0x4080;
pub const INSTPM: u32 = 0x20C0;
pub const ERROR_GEN6: u32 = 0x40A0;
pub const RCS_FAULT: u32 = 0x4094;
pub const GAM_ECOCHK: u32 = 0x4090;
pub const GAC_ECO_BITS: u32 = 0x1_4090;
/// GT interrupts (the render engine's user interrupt is bit 0).
pub const GTIMR: u32 = 0x4_4014;
pub const GTIIR: u32 = 0x4_4018;
pub const GTIER: u32 = 0x4_401C;
pub const GT_RENDER_USER: u32 = 1;
/// Engine reset (render domain bit 1; the hardware clears it when done).
pub const GDRST: u32 = 0x941C;
/// wave14 GR: GFX_FLSH_CNTL (Linux's GFX_FLSH_CNTL_GEN6): a write empties the global GTT's
/// TLBs; Linux writes it after every change of global-GTT entries (gen6_ggtt_invalidate).
pub const GFX_FLSH_CNTL: u32 = 0x10_1008;
pub const GRDOM_RENDER: u32 = 1 << 1;
/// The command streamer's timestamp (what DRM_IOCTL_I915_REG_READ gives Mesa).
pub const RCS_TIMESTAMP: u32 = 0x2358;
/// General-purpose register 0 of the command streamer (Haswell), for the self test.
pub const CS_GPR0: u32 = 0x2600;

pub const MI_MODE_STOP_RING: u32 = 1 << 8;
pub const MI_MODE_IDLE: u32 = 1 << 9;
pub const GFX_PPGTT_ENABLE: u32 = 1 << 9;
pub const GFX_REPLAY_MODE: u32 = 1 << 11;
pub const GFX_TLB_INVALIDATE_EXPLICIT: u32 = 1 << 13;
pub const INSTPM_FORCE_ORDERING: u32 = 1 << 7;
/// PP_DIR_DCLV: all 2 GiB of the address space are valid.
pub const PP_DIR_DCLV_2G: u32 = 0xFFFF_FFFF;

/// A masked register's write that sets `bits`.
pub const fn masked_on(bits: u32) -> u32 {
    bits << 16 | bits
}

/// A masked register's write that clears `bits`.
pub const fn masked_off(bits: u32) -> u32 {
    bits << 16
}

// ---------------------------------------------------------------- commands

pub const MI_NOOP: u32 = 0;
/// An MI command: opcode `op`, length field `len` (dwords - 2).
pub const fn mi(op: u32, len: u32) -> u32 {
    op << 23 | len
}
pub const MI_USER_INTERRUPT: u32 = mi(0x02, 0);
pub const MI_ARB_ON_OFF: u32 = mi(0x08, 0);
pub const MI_ARB_ENABLE: u32 = 1;
pub const MI_BATCH_BUFFER_END: u32 = mi(0x0A, 0);
pub const MI_SET_CONTEXT: u32 = mi(0x18, 0);
/// MI_SET_CONTEXT's second dword: the image in graphics memory (GGTT), save and restore
/// the extended state, and `RESTORE_INHIBIT` for an image never saved yet.
pub const CTX_MM_SPACE_GTT: u32 = 1 << 8;
pub const CTX_SAVE_EXT: u32 = 1 << 3;
pub const CTX_RESTORE_EXT: u32 = 1 << 2;
pub const CTX_RESTORE_INHIBIT: u32 = 1;
/// MI_STORE_DATA_IMM, 4 dwords (Gen 4-7: header, 0, address, value); bit 22: the address
/// is in the global GTT (privileged).
pub const MI_STORE_DWORD_IMM: u32 = mi(0x20, 2);
pub const MI_GLOBAL_GTT: u32 = 1 << 22;
pub const fn mi_lri(n: u32) -> u32 {
    mi(0x22, 2 * n - 1)
}
/// MI_STORE_REGISTER_MEM, 3 dwords (header, register, address).
pub const MI_SRM: u32 = mi(0x24, 1);
pub const MI_LRM: u32 = mi(0x29, 1);
/// MI_BATCH_BUFFER_START (2 dwords on Gen 7); Haswell's bit 8 = the address is in the
/// PPGTT, bit 13 = the batch runs without privileges.
pub const MI_BB_START: u32 = mi(0x31, 0);
pub const BB_PPGTT_HSW: u32 = 1 << 8;
pub const BB_NON_SECURE_HSW: u32 = 1 << 13;

/// PIPE_CONTROL (5 dwords on Gen 7) and its flags (dword 1).
pub const PIPE_CONTROL: u32 = 0x7A00_0003;
pub const PC_DEPTH_FLUSH: u32 = 1 << 0;
pub const PC_STALL_AT_SCOREBOARD: u32 = 1 << 1;
pub const PC_STATE_INVALIDATE: u32 = 1 << 2;
pub const PC_CONST_INVALIDATE: u32 = 1 << 3;
pub const PC_VF_INVALIDATE: u32 = 1 << 4;
pub const PC_DC_FLUSH: u32 = 1 << 5;
pub const PC_TEXTURE_INVALIDATE: u32 = 1 << 10;
pub const PC_INSTRUCTION_INVALIDATE: u32 = 1 << 11;
pub const PC_RT_FLUSH: u32 = 1 << 12;
pub const PC_QW_WRITE: u32 = 1 << 14;
pub const PC_STORE_DATA_INDEX: u32 = 1 << 21;
pub const PC_LRI_POST_SYNC: u32 = 1 << 23;
pub const PC_TLB_INVALIDATE: u32 = 1 << 18;
pub const PC_CS_STALL: u32 = 1 << 20;
pub const PC_GLOBAL_GTT: u32 = 1 << 24;

/// The status page: where the ring writes the last finished sequence number (bytes).
pub const HWS_SEQNO: u32 = 0xC0;
/// The status page: a scratch quadword for post-sync writes that only stall.
pub const HWS_SCRATCH: u32 = 0x100;
/// The status page: PP_DIR_BASE read back after a page-directory load (a stall).
pub const HWS_PD_READBACK: u32 = 0x180;
/// w31-g: the status page: finished tickets, one quadword slot per ticket modulo 256
/// (bytes 0x800..0x1000; display-server reads them: `MSG_GPU_I915_HWS`).
pub const HWS_TICKETS: u32 = 0x800;

/// A PIPE_CONTROL with `flags`, writing the quadword `data` to global-GTT address `addr`.
pub fn pipe_control(flags: u32, addr: u32, data: u32) -> [u32; 5] {
    [PIPE_CONTROL, flags | PC_QW_WRITE | PC_GLOBAL_GTT | PC_CS_STALL, addr, data, 0]
}

/// What the ring runs before a batch: every cache and the TLBs invalidated (the batch's
/// page tables may have changed since the last one).
pub fn invalidate(hws: u32) -> [u32; 5] {
    pipe_control(PC_TLB_INVALIDATE | PC_INSTRUCTION_INVALIDATE | PC_TEXTURE_INVALIDATE | PC_VF_INVALIDATE | PC_CONST_INVALIDATE | PC_STATE_INVALIDATE, hws + HWS_SCRATCH, 0)
}

/// What the ring runs after a batch: its writes flushed, then the sequence number into the
/// status page, then the user interrupt.
pub fn finish(hws: u32, seqno: u32) -> [u32; 6] {
    let p = pipe_control(PC_RT_FLUSH | PC_DEPTH_FLUSH | PC_DC_FLUSH, hws + HWS_SEQNO, seqno);
    [p[0], p[1], p[2], p[3], p[4], MI_USER_INTERRUPT]
}

/// w31-g: what the ring runs after a user batch: its writes flushed and its ticket into its
/// slot (`slot`: byte offset in the status page), then the ring's sequence number (in that
/// order: a CS stall each), then the user interrupt.
pub fn finish_ticket(hws: u32, seqno: u32, slot: u32, ticket: u32) -> [u32; 11] {
    let a = pipe_control(PC_RT_FLUSH | PC_DEPTH_FLUSH | PC_DC_FLUSH, hws + slot, ticket);
    let b = pipe_control(0, hws + HWS_SEQNO, seqno);
    [a[0], a[1], a[2], a[3], a[4], b[0], b[1], b[2], b[3], b[4], MI_USER_INTERRUPT]
}

/// Loads a page directory (`pd_base`: PP_DIR_BASE's value) for the following batches, and
/// waits for the load by reading the register back into the status page.
pub fn load_pd(hws: u32, pd_base: u32) -> [u32; 8] {
    [
        mi_lri(2),
        RCS_BASE + RING_PP_DIR_DCLV,
        PP_DIR_DCLV_2G,
        RCS_BASE + RING_PP_DIR_BASE,
        pd_base,
        MI_SRM | MI_GLOBAL_GTT,
        RCS_BASE + RING_PP_DIR_BASE,
        hws + HWS_PD_READBACK,
    ]
}

/// Switches to the context image at global-GTT address `image` (4 KiB aligned); `fresh`: never
/// saved yet (nothing to restore).
pub fn set_context(image: u32, fresh: bool) -> [u32; 6] {
    let flags = CTX_MM_SPACE_GTT | CTX_SAVE_EXT | CTX_RESTORE_EXT | if fresh { CTX_RESTORE_INHIBIT } else { 0 };
    [MI_ARB_ON_OFF, MI_NOOP, MI_SET_CONTEXT, image | flags, MI_NOOP, MI_ARB_ON_OFF | MI_ARB_ENABLE]
}

/// Starts a batch at PPGTT address `va`, without privileges.
pub fn start_batch(va: u32) -> [u32; 2] {
    [MI_BB_START | BB_PPGTT_HSW | BB_NON_SECURE_HSW, va]
}

/// Whether sequence number `a` is at or after `b` (wrapping).
pub fn seqno_passed(a: u32, b: u32) -> bool {
    a.wrapping_sub(b) as i32 >= 0
}

// ---------------------------------------------------------------- page tables

/// A GTT or PPGTT page entry (Haswell): the page's address (bits 38:32 in entry bits 10:4),
/// valid, cached in the LLC (`HSW_WB_LLC_AGE3`: coherent with the CPU) or uncached.
pub fn pte(phys: u64, cached: bool) -> u32 {
    (phys as u32 & 0xFFFF_F000) | (((phys >> 28) as u32) & 0x7F0) | if cached { 0x4 } else { 0 } | 1
}

/// The page address an entry points to (`None`: invalid).
pub fn pte_addr(e: u32) -> Option<u64> {
    (e & 1 != 0).then(|| (e & 0xFFFF_F000) as u64 | (((e & 0x7F0) as u64) << 28))
}

/// A page-directory entry (Gen 6/7): the page table's address (bits 39:32 in bits 11:4), valid.
pub fn pde(pt: u64) -> u32 {
    (pt as u32 & 0xFFFF_F000) | (((pt >> 28) as u32) & 0xFF0) | 1
}

/// The page table a directory entry points to.
pub fn pde_addr(e: u32) -> Option<u64> {
    (e & 1 != 0).then(|| (e & 0xFFFF_F000) as u64 | (((e & 0xFF0) as u64) << 28))
}

/// PPGTT size: 512 directory entries of 1024 pages (2 GiB).
pub const PD_ENTRIES: u32 = 512;
pub const PT_ENTRIES: u32 = 1024;
pub const VM_SIZE: u64 = (PD_ENTRIES as u64) * (PT_ENTRIES as u64) * 4096;

/// PP_DIR_BASE for a page directory whose 512 entries sit in global-GTT entries
/// `first_entry..` (its byte offset in the table, in 64-byte units, in bits 31:16).
pub fn pd_base(first_entry: u32) -> u32 {
    (first_entry * 4 / 64) << 16
}

// ---------------------------------------------------------------- hang detection

/// The hang detector: the ring is hung when work is pending and the sequence number has not
/// moved for [`Hang::SEQNO_US`], or the command streamer's address (ACTHD) has not moved
/// for [`Hang::STUCK_US`] (a batch that loops keeps ACTHD moving: the first rule catches it).
#[derive(Debug, Clone, Default)]
pub struct Hang {
    seqno: u32,
    acthd: u32,
    seqno_since: u64,
    acthd_since: u64,
    watching: bool,
    /// w31-g: since when another context has waited behind the running batch.
    contended_since: Option<u64>,
    /// w31-g: which rule found the last hang.
    pub reason: HangReason,
}

/// w31-g: why the hang detector reset the engine.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum HangReason {
    #[default]
    None,
    /// The command streamer's address did not move for [`Hang::STUCK_US`].
    Stuck,
    /// No batch finished for [`Hang::SEQNO_US`].
    NoProgress,
    /// One batch held the engine for [`Hang::CONTENDED_US`] while another context waited.
    Watchdog,
}

impl HangReason {
    pub fn text(self) -> &'static str {
        match self {
            HangReason::None => "work did not end within 2 s before memory went back",
            HangReason::Stuck => "the command streamer stopped for 1.5 s",
            HangReason::NoProgress => "no batch finished for 6 s",
            HangReason::Watchdog => "one batch held the GPU for 2 s while another program waited",
        }
    }
}

impl Hang {
    pub const STUCK_US: u64 = 1_500_000;
    pub const SEQNO_US: u64 = 6_000_000;
    /// w31-g: the watchdog: a batch may hold the engine this long while another context's
    /// work waits behind it (Windows' TDR default is 2 s too). Haswell cannot preempt a
    /// batch, so this is the bound on how long one program can keep the desktop's frame.
    pub const CONTENDED_US: u64 = 2_000_000;

    /// One look at time `now`: `pending` whether batches are unfinished. Whether it is hung.
    pub fn tick(&mut self, now: u64, pending: bool, seqno: u32, acthd: u32) -> bool {
        self.tick_contended(now, pending, seqno, acthd, false)
    }

    /// w31-g: as [`Hang::tick`]; `contended`: another context waits behind the running
    /// batch (the watchdog's rule counts from when that began, or the last batch finished).
    pub fn tick_contended(&mut self, now: u64, pending: bool, seqno: u32, acthd: u32, contended: bool) -> bool {
        if !pending {
            self.watching = false;
            self.contended_since = None;
            return false;
        }
        if !self.watching || seqno != self.seqno {
            self.seqno = seqno;
            self.seqno_since = now;
            self.acthd = acthd;
            self.acthd_since = now;
            self.watching = true;
            self.contended_since = contended.then_some(now);
            return false;
        }
        if acthd != self.acthd {
            self.acthd = acthd;
            self.acthd_since = now;
        }
        if !contended {
            self.contended_since = None;
        } else if self.contended_since.is_none() {
            self.contended_since = Some(now);
        }
        let reason = if now - self.acthd_since > Self::STUCK_US {
            HangReason::Stuck
        } else if now - self.seqno_since > Self::SEQNO_US {
            HangReason::NoProgress
        } else if self.contended_since.is_some_and(|t| now - t > Self::CONTENDED_US) {
            HangReason::Watchdog
        } else {
            return false;
        };
        self.reason = reason;
        true
    }

    /// After a reset: start watching afresh.
    pub fn clear(&mut self) {
        self.watching = false;
        self.contended_since = None;
    }
}

// ---------------------------------------------------------------- the batch checker

/// Why a batch was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refused {
    /// A command that runs off the end of the batch.
    Truncated(usize),
    /// A command privileged programs must not use (MI opcode, or a 2D/blitter command).
    Command(usize, u32),
    /// An address in the global GTT.
    GlobalGtt(usize),
    /// A register outside the allowed list.
    Register(usize, u32),
    /// A jump to another batch (crocus never chains).
    Chain(usize),
    /// No MI_BATCH_BUFFER_END.
    NoEnd,
}

/// The registers a batch may load and store: exactly what Mesa 26's crocus, blorp and
/// mi_builder use on Haswell (traced from the source; docs/intel-render-design.md): pipeline
/// statistics and the timestamp, MI_PREDICATE, the indirect-draw parameters, the command
/// streamer's general-purpose registers, the stream-output counters and offsets, and the L3
/// cache configuration. Without privileges the hardware may still refuse some of them;
/// nothing outside this list reaches it.
pub fn register_allowed(reg: u32) -> bool {
    matches!(reg,
        0x2290..=0x2297   // CS_INVOCATION_COUNT
        | 0x2300..=0x235F // HS/DS/IA/VS/GS/CL/PS statistics, PS_DEPTH_COUNT, TIMESTAMP
        | 0x2400..=0x241F // MI_PREDICATE_SRC0/1, DATA, RESULT
        | 0x2420..=0x2447 // 3DPRIM_END_OFFSET .. 3DPRIM_BASE_VERTEX (indirect draws, blorp's copy)
        | 0x2500..=0x250B // GPGPU_DISPATCHDIMX/Y/Z (indirect compute)
        | 0x2600..=0x267F // CS_GPR0..15 (Haswell; MI_MATH)
        | 0x5200..=0x521F // SO_NUM_PRIMS_WRITTEN0..3
        | 0x5240..=0x525F // SO_PRIM_STORAGE_NEEDED0..3
        | 0x5280..=0x528F // SO_WRITE_OFFSET0..3
        | 0xB010          // L3SQCREG1
        | 0xB020          // L3CNTLREG2
        | 0xB024          // L3CNTLREG3
        | 0xB038          // SCRATCH1
        | 0xE49C          // CHICKEN3
    ) && reg & 3 == 0
}

/// wave14 GR (review): registers a batch may load only some bits of (Linux's Haswell list
/// gives these two a mask): SCRATCH1 only its L3 data-atomics disable (bit 27), ROW_CHICKEN3
/// (masked) only its L3 global-atomics disable (bit 6 and its mask bit 22): what crocus's L3
/// set-up writes. The L3 configuration registers stay whole, as in Linux's list.
pub fn value_allowed(reg: u32, v: u32) -> bool {
    match reg {
        0xB038 => v & !(1 << 27) == 0,
        0xE49C => v & !(1 << 6 | 1 << 22) == 0,
        _ => true,
    }
}

/// Whether [`value_allowed`] restricts `reg` (no load from memory or another register).
pub fn value_checked(reg: u32) -> bool {
    matches!(reg, 0xB038 | 0xE49C)
}

// The render engine's Gen 7.5 commands: header mask and value, length field, bias, from
// Mesa's genxml (tools/genxml_lengths.py; a wrong length would make the checker read data
// as commands: NUC run A2 refused crocus's first batch after 3DSTATE_VF_STATISTICS, 0x680B,
// was decoded as two dwords).
include!("gen75_cmds.rs");

/// The command of Gen 7.5's render engine whose header is `h`: its name and dword length;
/// `None` for anything else (2D, video-engine and reserved headers) and for a command of
/// fixed length whose length field says otherwise (as Linux's CMD_DESC_FIXED: the checker
/// and the hardware must never disagree on where the next command starts; review of 14-R).
pub fn command(h: u32) -> Option<(&'static str, usize)> {
    let &(_, _, lmask, shift, bias, fixed, name) = GEN75_COMMANDS.iter().find(|c| h & c.0 == c.1)?;
    let n = if lmask == 0 { fixed.max(1) } else { ((h & lmask) >> shift) + bias };
    if fixed != 0 && n != fixed {
        return None;
    }
    Some((name, n as usize))
}

/// The table's entry for header `h` whatever its length field says (logs only).
pub fn command_name(h: u32) -> Option<&'static str> {
    GEN75_COMMANDS.iter().find(|c| h & c.0 == c.1).map(|c| c.6)
}

/// The dword length of the command starting with `h` ([`command`]).
pub fn command_len(h: u32) -> Option<usize> {
    command(h).map(|(_, n)| n)
}

/// Checks batch `b` (dwords, from its start to its end) before the render engine runs its
/// checked copy with privileges: every command must be one the engine runs (lengths from
/// genxml), MI commands only from an allowed list, no global-GTT address bit, registers
/// only from [`register_allowed`], no jump to another batch, and an end. The line that
/// keeps privileged registers and the global GTT out of user batches.
pub fn check_batch(b: &[u32]) -> Result<(), Refused> {
    let mut i = 0;
    while i < b.len() {
        let h = b[i];
        let n = command_len(h).ok_or(Refused::Command(i, h))?;
        if i + n > b.len() {
            return Err(Refused::Truncated(i));
        }
        let c = &b[i..i + n];
        if h >> 29 == 0 {
            let op = h >> 23 & 0x3F;
            match op {
                0x00 | 0x05 => {} // MI_NOOP, MI_ARB_CHECK
                0x0A => return Ok(()), // MI_BATCH_BUFFER_END
                0x0C => {} // MI_PREDICATE
                0x1A => {} // MI_MATH (Haswell)
                0x20 => {
                    // MI_STORE_DATA_IMM
                    if h & MI_GLOBAL_GTT != 0 {
                        return Err(Refused::GlobalGtt(i));
                    }
                }
                0x22 => {
                    // MI_LOAD_REGISTER_IMM: (register, value) pairs
                    if n % 2 == 0 {
                        return Err(Refused::Command(i, h));
                    }
                    for p in c[1..].chunks(2) {
                        if !register_allowed(p[0]) || !value_allowed(p[0], p[1]) {
                            return Err(Refused::Register(i, p[0]));
                        }
                    }
                }
                0x24 | 0x29 => {
                    // MI_STORE_REGISTER_MEM, MI_LOAD_REGISTER_MEM
                    if h & MI_GLOBAL_GTT != 0 {
                        return Err(Refused::GlobalGtt(i));
                    }
                    if n < 3 || !register_allowed(c[1]) {
                        return Err(Refused::Register(i, c.get(1).copied().unwrap_or(0)));
                    }
                    // (a register with checked values only from an immediate load)
                    if op == 0x29 && value_checked(c[1]) {
                        return Err(Refused::Register(i, c[1]));
                    }
                }
                0x2A => {
                    // MI_LOAD_REGISTER_REG (Haswell): both registers
                    if n < 3 || !register_allowed(c[1]) || !register_allowed(c[2]) || value_checked(c[2]) {
                        return Err(Refused::Register(i, c.get(1).copied().unwrap_or(0)));
                    }
                }
                0x31 => return Err(Refused::Chain(i)),
                _ => return Err(Refused::Command(i, h)),
            }
        } else if h >> 16 == 0x7A00 {
            // PIPE_CONTROL: no global-GTT post-sync address, no write into the status page
            // (Store Data Index) and no register write (LRI post-sync operation)
            if n >= 2 && c[1] & (PC_GLOBAL_GTT | PC_STORE_DATA_INDEX) != 0 {
                return Err(Refused::GlobalGtt(i));
            }
            if n >= 2 && c[1] & PC_LRI_POST_SYNC != 0 {
                return Err(Refused::Register(i, c.get(2).copied().unwrap_or(0)));
            }
        }
        i += n;
    }
    Err(Refused::NoEnd)
}

/// A batch of dwords as bytes (little endian).
pub fn to_bytes(d: &[u32]) -> Vec<u8> {
    d.iter().flat_map(|v| v.to_le_bytes()).collect()
}
