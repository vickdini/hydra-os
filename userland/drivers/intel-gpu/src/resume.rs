//! w27-a: bringing the display back after suspend to RAM (ACPI S3).
//!
//! S3 powers the display engine off: every register the firmware's GOP driver set up at the
//! cold start is back at its reset value after the wake, and the UEFI firmware does not run
//! GOP again on an S3 resume. A mode set alone (what w26-p did) writes only the pipeline's
//! own registers (PLL, port clock, buffer control, transcoder, pipe, plane); it leaves out
//! what GOP set once: the DDI buffers' voltage swing / pre-emphasis tables (without them a
//! port drives no usable signal), the watermarks and the display arbiter, the VGA plane's
//! disable bit, clock gating and chicken bits, the hot plug detect set-up, the power well
//! request. The order here follows the one Linux's i915 uses on resume (read for the order
//! only): the display core (PCH reset handshake, power well), the clocks (LCPLL, CDCLK
//! source), clock gating and the saved set-up, the DDI buffer translations, hot plug, then
//! the mode set with link training, then the interrupts.
//!
//! The approach: at the driver's first start (the firmware's picture is on the screen, so
//! everything GOP set up works) the registers of [`KEEP`] and the DDI buffer translations
//! are read ([`snapshot`]); after the wake they are compared with what S3 left (each
//! difference is logged: one NUC try tells which registers the sleep lost) and written
//! back ([`prepare`]). When the snapshot found the port's buffer translations all zero, the
//! Haswell PRM's default tables are used ([`DEFAULT_BUF_TRANS`]). A driver started afresh
//! after S3 finds no pipeline running and exits (nothing to take over): the kernel's
//! display check counts a display driver gone after the wake as a failure.
//!
//! Everything is plain logic over the probe's [`Hw`] trait (host-tested in
//! `tests/host-w27-a` against the register model of `tests/host-w14-i`).

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use crate::modeset::Kind;
use crate::probe::{self, Hw};
use crate::regs::*;

/// Registers GOP sets up that no mode set writes, restored after S3 (offset, name, bits
/// never written back: write-1-to-clear status bits).
pub const KEEP: &[(u32, &str, u32)] = &[
    // The VGA plane off (its reset value turns it on, over pipe A)
    (VGACNTRL, "VGACNTRL", 0),
    // Display clock gating and chicken bits
    (0x42000, "DISP_CHICKEN1", 0),
    (0x42004, "DISP_CHICKEN2", 0),
    (0x42020, "DSPCLK_GATE_D", 0),
    (0x42080, "CHICKEN_PAR1_1", 0),
    (0x420B0, "CHICKEN_PIPESL_A", 0),
    (0x420B4, "CHICKEN_PIPESL_B", 0),
    // The display arbiter and the watermarks (a plane with watermark 0 underruns)
    (0x45000, "DISP_ARB_CTL", 0),
    (0x45004, "DISP_ARB_CTL2", 0),
    (0x45100, "WM0_PIPE_A", 0),
    (0x45104, "WM0_PIPE_B", 0),
    (0x45200, "WM0_PIPE_C", 0),
    (0x45108, "WM1_LP", 0),
    (0x4510C, "WM2_LP", 0),
    (0x45110, "WM3_LP", 0),
    (0x45120, "WM1S_LP", 0),
    (0x45124, "WM2S_LP", 0),
    (0x45128, "WM3S_LP", 0),
    (0x45260, "WM_MISC", 0),
    (0x45270, "WM_LINETIME_A", 0),
    // The PCH reset handshake
    (NDE_RSTWRN_OPT, "NDE_RSTWRN_OPT", 0),
    // South display (Lynx Point): chicken bits, clock gating, the raw clock
    (0xC2000, "SOUTH_CHICKEN1", 0),
    (0xC2004, "SOUTH_CHICKEN2", 0),
    (0xC2020, "SOUTH_DSPCLK_GATE_D", 0),
    (0xC6204, "PCH_RAWCLK_FREQ", 0),
    // Hot plug detect: ports B-D (PCH) and A (CPU); the status bits are write-1-to-clear
    (PCH_PORT_HOTPLUG, "SHOTPLUG_CTL", HOTPLUG_STATUS_BITS),
    (DIGITAL_PORT_HOTPLUG_CNTRL, "DIGITAL_PORT_HOTPLUG_CNTRL", 0x3),
];

/// VGACNTRL: bit 31 disables the VGA plane.
pub const VGACNTRL: u32 = 0x41000;
/// VGA plane disabled.
pub const VGA_DISP_DISABLE: u32 = 1 << 31;
/// HSW_NDE_RSTWRN_OPT: bit 4 = the PCH reset handshake.
pub const NDE_RSTWRN_OPT: u32 = 0x46408;
/// The PCH reset handshake enable bit.
pub const RESET_PCH_HANDSHAKE: u32 = 1 << 4;
/// DIGITAL_PORT_HOTPLUG_CNTRL (port A, in the CPU).
pub const DIGITAL_PORT_HOTPLUG_CNTRL: u32 = 0x44030;
/// The status bits (short and long pulse, write-1-to-clear) of ports B, C, D in SHOTPLUG_CTL.
pub const HOTPLUG_STATUS_BITS: u32 = 0x0003_0303;
/// D_COMP (MCHBAR mirror; logged only: written through the PCU mailbox on Haswell).
pub const D_COMP: u32 = 0x145F0C;

// LCPLL_CTL bits (Haswell PRM vol 2c)
/// The PLL off.
pub const LCPLL_PLL_DISABLE: u32 = 1 << 31;
/// The PLL locked.
pub const LCPLL_PLL_LOCK: u32 = 1 << 30;
/// CDCLK frequency select (27:26: 450, 540, 337.5, 675 MHz).
pub const LCPLL_CLK_FREQ_MASK: u32 = 3 << 26;
/// The PLL may power down (package C states).
pub const LCPLL_POWER_DOWN_ALLOW: u32 = 1 << 22;
/// CDCLK from FCLK instead of the LCPLL.
pub const LCPLL_CD_SOURCE_FCLK: u32 = 1 << 21;
/// The switch to/from FCLK done.
pub const LCPLL_CD_SOURCE_FCLK_DONE: u32 = 1 << 19;

/// DDI_BUF_TRANS of port `port` (A..E): 10 entries of two dwords (9 DisplayPort levels,
/// the HDMI level last).
pub const fn ddi_buf_trans(port: usize) -> u32 {
    0x64E00 + 0x60 * port as u32
}
/// Dwords of one port's buffer translations.
pub const BUF_TRANS_DWORDS: usize = 20;

/// The Haswell PRM's DDI buffer translations for DisplayPort and HDMI on ports B-E
/// (vol 12, "DDI buffer translations": the 9 DisplayPort swing/pre-emphasis levels, then
/// the HDMI entry at 800 mV, 0 dB, the default level), used only when no firmware set-up
/// was saved.
pub const DEFAULT_BUF_TRANS: [u32; BUF_TRANS_DWORDS] = [
    0x00FF_FFFF, 0x0006_000E, //
    0x00D7_5FFF, 0x0005_000A, //
    0x00C3_0FFF, 0x0004_0006, //
    0x80AA_AFFF, 0x000B_0000, //
    0x00FF_FFFF, 0x0005_000A, //
    0x00D7_5FFF, 0x000C_0004, //
    0x80C3_0FFF, 0x000B_0000, //
    0x00FF_FFFF, 0x0004_0006, //
    0x80D7_5FFF, 0x000B_0000, //
    0x00FF_FFFF, 0x0004_0006, // HDMI
];

/// What the firmware had set up (read at the first start).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Snapshot {
    /// [`KEEP`]'s values, in its order.
    pub keep: Vec<u32>,
    /// Ports A..E's buffer translations.
    pub buf_trans: Vec<[u32; BUF_TRANS_DWORDS]>,
    /// LCPLL_CTL (compared only).
    pub lcpll: u32,
    /// Read from the firmware's running picture (false: a driver started after S3, or
    /// without the firmware's pipeline; the defaults are used for the buffers).
    pub from_firmware: bool,
    /// w28-f: the GPU has no DDI E (Haswell ULT/ULX, or the CRT fused off): port E's
    /// buffer translation is not written (it does not keep values there: a false
    /// "READ BACK WRONG" on every wake before).
    pub no_ddi_e: bool,
}

/// SFUSE_STRAP: the CRT (DDI E) is fused off (bit 6; bit 7 is the whole display).
pub const SFUSE_CRT_DISABLED: u32 = 1 << 6;

/// w28-f: whether DDI E (the CRT/FDI port) exists: not on Haswell ULT/ULX (device ids
/// 0x0Axx, e.g. the NUC's HD 5000 0x0A26) and not with the CRT fused off. `pci_id` 0 =
/// unknown (then only the fuse decides).
pub fn ddi_e_present(pci_id: u16, sfuse_strap: u32) -> bool {
    if pci_id & 0xFF00 == 0x0A00 {
        return false;
    }
    sfuse_strap & SFUSE_CRT_DISABLED == 0
}

/// Reads the firmware's set-up (`from_firmware`: the firmware's picture is on the screen).
pub fn snapshot(hw: &mut dyn Hw, from_firmware: bool) -> Snapshot {
    let keep = KEEP.iter().map(|(off, _, _)| hw.mmio_r32(*off)).collect();
    let buf_trans = (0..5)
        .map(|p| {
            let mut t = [0u32; BUF_TRANS_DWORDS];
            for (i, v) in t.iter_mut().enumerate() {
                *v = hw.mmio_r32(ddi_buf_trans(p) + 4 * i as u32);
            }
            t
        })
        .collect();
    Snapshot { keep, buf_trans, lcpll: hw.mmio_r32(LCPLL_CTL), from_firmware, no_ddi_e: false }
}

/// Which step of the bring-up failed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Step {
    /// The LCPLL did not lock (or its CDCLK source did not switch back).
    Lcpll,
    /// The display power well did not come on.
    PowerWell,
    /// The current port's DDI buffer translations did not read back as written (review 1:
    /// the suspected cause of the NUC's dark screen: a failed step, so the bring-up tries
    /// again).
    BufTrans,
}

/// A step's log line, prefixed with its number and name.
fn line(log: &mut Vec<String>, n: u32, name: &str, text: String) {
    log.push(format!("resume step {} {}: {}", n, name, text));
}

/// Waits until `(reg & mask) == want`, at most `us`: the last value read and whether it held.
fn wait(hw: &mut dyn Hw, reg: u32, mask: u32, want: u32, us: u64) -> (u32, bool) {
    let t0 = hw.now_us();
    for _ in 0..100_000 {
        let v = hw.mmio_r32(reg);
        if v & mask == want {
            return (v, true);
        }
        if hw.now_us().saturating_sub(t0) > us {
            return (v, false);
        }
        hw.delay_us(10);
    }
    (hw.mmio_r32(reg), false)
}

/// Step 1: the state S3 left, against the snapshot: one line per register that differs
/// (at most 24 named, the rest counted), the buffer translations per port, the power well,
/// LCPLL and D_COMP.
pub fn diff(hw: &mut dyn Hw, snap: &Snapshot, log: &mut Vec<String>) -> usize {
    let mut changed = 0;
    let mut named = Vec::new();
    for (i, (off, name, _)) in KEEP.iter().enumerate() {
        let now = hw.mmio_r32(*off);
        let was = snap.keep.get(i).copied().unwrap_or(0);
        if now != was {
            changed += 1;
            if named.len() < 24 {
                named.push(format!("{} {:#x} was {:#x}", name, now, was));
            }
        }
    }
    let mut ports = Vec::new();
    for p in 0..5usize {
        let mut zero = true;
        let mut differ = 0;
        for i in 0..BUF_TRANS_DWORDS {
            let v = hw.mmio_r32(ddi_buf_trans(p) + 4 * i as u32);
            zero &= v == 0;
            if snap.buf_trans.get(p).map_or(true, |t| t[i] != v) {
                differ += 1;
            }
        }
        if differ > 0 {
            ports.push(format!("{}{}", (b'A' + p as u8) as char, if zero { " (all 0)" } else { "" }));
        }
    }
    line(
        log,
        1,
        "state after S3",
        format!(
            "PWR_WELL_BIOS {:#x} DRIVER {:#x}, LCPLL_CTL {:#x} (was {:#x}), D_COMP {:#x}, SFUSE_STRAP {:#x}, SDEISR {:#x}; {} of {} saved registers differ{}{}; buffer translations differ on ports {}{}",
            hw.mmio_r32(PWR_WELL_BIOS),
            hw.mmio_r32(PWR_WELL_DRIVER),
            hw.mmio_r32(LCPLL_CTL),
            snap.lcpll,
            hw.mmio_r32(D_COMP),
            hw.mmio_r32(SFUSE_STRAP),
            hw.mmio_r32(SDEISR),
            changed,
            KEEP.len(),
            if named.is_empty() { "" } else { ": " },
            named.join(", "),
            if ports.is_empty() { String::from("none") } else { ports.join(" ") },
            if snap.from_firmware { "" } else { " (no firmware snapshot: the PRM defaults are used)" }
        ),
    );
    changed
}

/// Step 2: the LCPLL locked and CDCLK fed by it (Haswell's display clock; WRPLL's
/// reference too). When S3 left it off, powered down or on FCLK, it is brought back as the
/// PRM's LCPLL enable sequence says: power-down not allowed, PLL on, lock waited for, CDCLK
/// back to the LCPLL. (CDCLK's frequency is not changed: that needs the PCU's mailbox.)
pub fn lcpll(hw: &mut dyn Hw, snap: &Snapshot, log: &mut Vec<String>) -> Result<(), Step> {
    let v = hw.mmio_r32(LCPLL_CTL);
    let freq = |v: u32| match (v & LCPLL_CLK_FREQ_MASK) >> 26 {
        0 => "450",
        1 => "540",
        2 => "337.5",
        _ => "675",
    };
    if v & (LCPLL_PLL_DISABLE | LCPLL_PLL_LOCK | LCPLL_CD_SOURCE_FCLK | LCPLL_POWER_DOWN_ALLOW) == LCPLL_PLL_LOCK {
        let note = if snap.lcpll != 0 && (snap.lcpll ^ v) & LCPLL_CLK_FREQ_MASK != 0 { format!(" (CDCLK {} MHz, the firmware had {} MHz: left so)", freq(v), freq(snap.lcpll)) } else { format!(" (CDCLK {} MHz)", freq(v)) };
        line(log, 2, "LCPLL", format!("locked, CDCLK from it, {:#x}: nothing to do{}", v, note));
        return Ok(());
    }
    let mut cur = v;
    if cur & LCPLL_POWER_DOWN_ALLOW != 0 {
        cur &= !LCPLL_POWER_DOWN_ALLOW;
        hw.mmio_w32(LCPLL_CTL, cur);
    }
    let mut locked = true;
    if cur & LCPLL_PLL_DISABLE != 0 || cur & LCPLL_PLL_LOCK == 0 {
        cur &= !LCPLL_PLL_DISABLE;
        hw.mmio_w32(LCPLL_CTL, cur);
        locked = wait(hw, LCPLL_CTL, LCPLL_PLL_LOCK, LCPLL_PLL_LOCK, 5_000).1;
    }
    let mut switched = true;
    if hw.mmio_r32(LCPLL_CTL) & LCPLL_CD_SOURCE_FCLK != 0 {
        let c = hw.mmio_r32(LCPLL_CTL);
        hw.mmio_w32(LCPLL_CTL, c & !LCPLL_CD_SOURCE_FCLK);
        switched = wait(hw, LCPLL_CTL, LCPLL_CD_SOURCE_FCLK_DONE, 0, 1_000).1;
    }
    let after = hw.mmio_r32(LCPLL_CTL);
    line(log, 2, "LCPLL", format!("was {:#x} (off, not locked, power-down allowed or CDCLK on FCLK): now {:#x}, {}{}", v, after, if locked { "locked" } else { "NOT LOCKED within 5 ms" }, if switched { "" } else { ", CDCLK still on FCLK" }));
    if locked && switched {
        Ok(())
    } else {
        Err(Step::Lcpll)
    }
}

/// Step 3: the display power well (pipes B/C, transcoders A-C, the DDI ports B-E): the
/// driver's request (S3 lost it, and GOP's), waited for.
pub fn power_well(hw: &mut dyn Hw, log: &mut Vec<String>) -> Result<(), Step> {
    let before = hw.mmio_r32(PWR_WELL_DRIVER);
    let t0 = hw.now_us();
    if before & PWR_WELL_REQ == 0 {
        hw.mmio_w32(PWR_WELL_DRIVER, before | PWR_WELL_REQ);
    }
    let (after, ok) = wait(hw, PWR_WELL_DRIVER, PWR_WELL_STATE, PWR_WELL_STATE, 20_000);
    line(log, 3, "power well", format!("{:#x} -> {:#x}, {} after {} us", before, after, if ok { "on" } else { "NOT ON" }, hw.now_us().saturating_sub(t0)));
    if ok {
        Ok(())
    } else {
        Err(Step::PowerWell)
    }
}

/// Step 4: the saved set-up written back (only the registers that differ; status bits
/// never), the VGA plane off and the PCH reset handshake on in any case.
pub fn restore(hw: &mut dyn Hw, snap: &Snapshot, log: &mut Vec<String>) -> usize {
    let mut written = Vec::new();
    for (i, (off, name, w1c)) in KEEP.iter().enumerate() {
        let Some(&was) = snap.keep.get(i) else { continue };
        let mut want = was & !w1c;
        if *off == VGACNTRL {
            want |= VGA_DISP_DISABLE;
        }
        if *off == NDE_RSTWRN_OPT {
            want |= RESET_PCH_HANDSHAKE;
        }
        let now = hw.mmio_r32(*off);
        if now & !w1c != want {
            hw.mmio_w32(*off, want);
            written.push(format!("{}={:#x}", name, want));
        }
    }
    // (a posting read: the writes reached the display engine)
    let _ = hw.mmio_r32(VGACNTRL);
    line(log, 4, "saved set-up", if written.is_empty() { String::from("every register as the firmware had it") } else { format!("{} written: {}", written.len(), written.join(" ")) });
    written.len()
}

/// Step 5: the DDI buffer translations of ports B-E: the firmware's (saved) where it had
/// them, else the PRM's defaults; read back.
pub fn buf_trans(hw: &mut dyn Hw, snap: &Snapshot, port: usize, log: &mut Vec<String>) -> bool {
    let mut what = Vec::new();
    let mut ok = true;
    for p in 1..5usize {
        if p == 4 && snap.no_ddi_e && port != 4 {
            what.push(String::from("E absent (no DDI E on this GPU: not written)"));
            continue;
        }
        let saved = snap.buf_trans.get(p).copied().filter(|t| snap.from_firmware && t.iter().any(|v| *v != 0));
        let table = saved.unwrap_or(DEFAULT_BUF_TRANS);
        let mut wrote = 0;
        for (i, v) in table.iter().enumerate() {
            let off = ddi_buf_trans(p) + 4 * i as u32;
            if hw.mmio_r32(off) != *v {
                hw.mmio_w32(off, *v);
                wrote += 1;
            }
        }
        let back = (0..BUF_TRANS_DWORDS).all(|i| hw.mmio_r32(ddi_buf_trans(p) + 4 * i as u32) == table[i]);
        if p == port {
            ok = back;
        }
        what.push(format!("{} {} ({} written{})", (b'A' + p as u8) as char, if saved.is_some() { "firmware's" } else { "defaults" }, wrote, if back { "" } else { ", READ BACK WRONG" }));
    }
    line(log, 5, "DDI buffer translations", what.join(", "));
    ok
}

/// Step 6: hot plug detection on ports B-D (enables in SHOTPLUG_CTL; old status cleared).
pub fn hot_plug(hw: &mut dyn Hw, log: &mut Vec<String>) {
    let before = hw.mmio_r32(PCH_PORT_HOTPLUG);
    let want = (before & !HOTPLUG_STATUS_BITS) | hotplug_enable(1) | hotplug_enable(2) | hotplug_enable(3);
    // (the status bits read back as set are cleared by writing them)
    hw.mmio_w32(PCH_PORT_HOTPLUG, want | (before & HOTPLUG_STATUS_BITS));
    line(log, 6, "hot plug detect", format!("SHOTPLUG_CTL {:#x} -> {:#x}, live SDEISR {:#x}", before, hw.mmio_r32(PCH_PORT_HOTPLUG), hw.mmio_r32(SDEISR)));
}

/// Writes `data` to I2C address `addr` over GMBUS pin pair `pin` (at most 4 bytes: the
/// first dword goes into GMBUS3 before the command), then a STOP cycle.
pub fn gmbus_write(hw: &mut dyn Hw, pin: u32, addr: u8, data: &[u8]) -> Result<(), probe::GmbusErr> {
    use probe::{GMBUS0, GMBUS1, GMBUS1_CYCLE_STOP, GMBUS1_CYCLE_WAIT, GMBUS1_SW_CLR_INT, GMBUS1_SW_RDY, GMBUS2, GMBUS2_ACTIVE, GMBUS2_HW_WAIT, GMBUS2_NAK, GMBUS3};
    let n = data.len().min(4);
    let mut d = 0u32;
    for (i, b) in data[..n].iter().enumerate() {
        d |= (*b as u32) << (8 * i);
    }
    hw.mmio_w32(GMBUS0, pin & 7);
    hw.mmio_w32(GMBUS3, d);
    hw.mmio_w32(GMBUS1, GMBUS1_SW_RDY | GMBUS1_CYCLE_WAIT | ((n as u32) << 16) | ((addr as u32) << 1));
    let (st, ok) = wait_any(hw, GMBUS2, GMBUS2_HW_WAIT | GMBUS2_NAK, 50_000);
    let r = if st & GMBUS2_NAK != 0 {
        Err(probe::GmbusErr::Nak)
    } else if !ok {
        Err(probe::GmbusErr::Timeout)
    } else {
        Ok(())
    };
    if r.is_ok() {
        hw.mmio_w32(GMBUS1, GMBUS1_SW_RDY | GMBUS1_CYCLE_STOP);
        let _ = wait(hw, GMBUS2, GMBUS2_ACTIVE, 0, 10_000);
    } else {
        hw.mmio_w32(GMBUS1, GMBUS1_SW_CLR_INT);
        let _ = wait(hw, GMBUS2, GMBUS2_ACTIVE, 0, 10_000);
        hw.mmio_w32(GMBUS1, 0);
    }
    hw.mmio_w32(GMBUS0, 0);
    r
}

/// Waits until any of `bits` is set in `reg`, at most `us`.
fn wait_any(hw: &mut dyn Hw, reg: u32, bits: u32, us: u64) -> (u32, bool) {
    let t0 = hw.now_us();
    for _ in 0..100_000 {
        let v = hw.mmio_r32(reg);
        if v & bits != 0 {
            return (v, true);
        }
        if hw.now_us().saturating_sub(t0) > us {
            return (v, false);
        }
        hw.delay_us(10);
    }
    (hw.mmio_r32(reg), false)
}

/// The DP++ adapter's TMDS output-enable register (I2C 0x40, offset 0x20; bit 0 set =
/// output off).
pub const DUAL_MODE_TMDS_OEN: u8 = 0x20;

/// Step 7 (HDMI through a DP++ socket, ports C/D): a type 2 adapter's TMDS output on (it
/// lost power in S3; DP++ v1.1 says it comes up on, but a level shifter left off drives
/// nothing). `pin`: the port's GMBUS pin pair.
pub fn dual_mode_output(hw: &mut dyn Hw, pin: u32, log: &mut Vec<String>) {
    let mut id = [0u8; 32];
    if probe::gmbus_read(hw, pin, 0x40, 0, &mut id).is_err() {
        line(log, 7, "DP++ adapter", String::from("no adapter ID at I2C 0x40 (a type 1 adapter or a plain cable): nothing to set"));
        return;
    }
    let a = crate::dp::dual_mode(Some(&id[..]));
    if !a.type2 {
        line(log, 7, "DP++ adapter", String::from("type 1: no TMDS output control"));
        return;
    }
    let mut oen = [0u8; 1];
    let read = probe::gmbus_read(hw, pin, 0x40, DUAL_MODE_TMDS_OEN, &mut oen);
    let text = match read {
        Ok(()) if oen[0] & 1 == 0 => format!("type 2, TMDS output on (register {:#04x})", oen[0]),
        Ok(()) => {
            let w = gmbus_write(hw, pin, 0x40, &[DUAL_MODE_TMDS_OEN, oen[0] & !1]);
            let mut again = [0u8; 1];
            let _ = probe::gmbus_read(hw, pin, 0x40, DUAL_MODE_TMDS_OEN, &mut again);
            format!("type 2, TMDS output was OFF ({:#04x}): turned on ({:?}), now {:#04x}", oen[0], w, again[0])
        }
        Err(e) => format!("type 2, TMDS output register unreadable ({:?})", e),
    };
    line(log, 7, "DP++ adapter", text);
}

/// What the pipeline shows after a mode set ([`check`]).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Check {
    /// PIPECONF's state bit (the pipe runs).
    pub pipe_on: bool,
    /// Frames the frame counter moved within the wait.
    pub frames: u32,
    /// The scan line moved.
    pub line_moves: bool,
    /// The port's buffer is not idle.
    pub buffer_on: bool,
    /// The plane is enabled.
    pub plane_on: bool,
    /// DDI_BUF_CTL, PIPECONF, DDI_FUNC_CTL as read.
    pub buf_ctl: u32,
    pub pipeconf: u32,
    pub func_ctl: u32,
}

impl Check {
    /// The pipeline runs and drives the port (what the driver can see: a monitor's own
    /// opinion of the signal is not visible over HDMI).
    pub fn ok(&self) -> bool {
        self.pipe_on && self.frames > 0 && self.buffer_on && self.plane_on
    }
}

/// Step 9: whether pipe A / transcoder A runs and drives `port`: the pipe's state, its frame
/// counter and scan line over `wait_us` (at 60 Hz a frame is 16.7 ms), the port buffer.
pub fn check(hw: &mut dyn Hw, port: usize, wait_us: u64) -> Check {
    let f0 = hw.mmio_r32(frmcount(0));
    let l0 = hw.mmio_r32(pipedsl(0)) & 0x1FFF;
    let mut moved = false;
    let t0 = hw.now_us();
    while hw.now_us().saturating_sub(t0) < wait_us {
        hw.delay_us(1000);
        if hw.mmio_r32(pipedsl(0)) & 0x1FFF != l0 {
            moved = true;
        }
    }
    let f1 = hw.mmio_r32(frmcount(0));
    let pipeconf = hw.mmio_r32(pipeconf(0));
    let buf_ctl = hw.mmio_r32(ddi_buf_ctl(port));
    Check {
        pipe_on: pipeconf & PIPECONF_STATE != 0,
        frames: f1.wrapping_sub(f0),
        line_moves: moved,
        buffer_on: buf_ctl & DDI_BUF_ENABLE != 0 && buf_ctl & DDI_BUF_IS_IDLE == 0,
        plane_on: hw.mmio_r32(dspcntr(0)) & DSP_ENABLE != 0,
        buf_ctl,
        pipeconf,
        func_ctl: hw.mmio_r32(ddi_func_ctl(0)),
    }
}

/// The check as a log line.
pub fn check_line(c: &Check, port: usize, kind: Kind) -> String {
    format!(
        "{}: pipe {}, {} frames, scan line {}, port {} buffer {} (DDI_BUF_CTL {:#x}), plane {}, PIPECONF {:#x}, DDI_FUNC_CTL {:#x} ({:?})",
        if c.ok() { "OK" } else { "FAILED" },
        if c.pipe_on { "running" } else { "STOPPED" },
        c.frames,
        if c.line_moves { "moving" } else { "still" },
        (b'A' + port as u8) as char,
        if c.buffer_on { "active" } else { "IDLE/OFF" },
        c.buf_ctl,
        if c.plane_on { "on" } else { "OFF" },
        c.pipeconf,
        c.func_ctl,
        kind
    )
}

/// Steps 1-6 (everything before the mode set): the state logged against the snapshot, the
/// LCPLL, the power well, the saved set-up, the buffer translations, hot plug.
pub fn prepare(hw: &mut dyn Hw, snap: &Snapshot, port: usize, log: &mut Vec<String>) -> Result<(), Step> {
    diff(hw, snap, log);
    // (review 1: the PCH reset handshake first, as i915's display core init does)
    pch_handshake(hw, log);
    lcpll(hw, snap, log)?;
    power_well(hw, log)?;
    restore(hw, snap, log);
    let trans_ok = buf_trans(hw, snap, port, log);
    if !trans_ok {
        // (review 2: loud, and the try counts as failed, but the steps go on: a read-back
        // that differs on real hardware for another reason must not leave the screen dark)
        log.push(format!("resume step 5 DDI buffer translations: PORT {}'S TABLE READ BACK WRONG: this try counts as failed; the mode set goes on", (b'A' + port as u8) as char));
    }
    hot_plug(hw, log);
    if trans_ok {
        Ok(())
    } else {
        Err(Step::BufTrans)
    }
}

/// Step 1b: the PCH reset handshake on (NDE_RSTWRN_OPT), before the clocks and the power
/// well.
pub fn pch_handshake(hw: &mut dyn Hw, log: &mut Vec<String>) {
    let before = hw.mmio_r32(NDE_RSTWRN_OPT);
    if before & RESET_PCH_HANDSHAKE == 0 {
        hw.mmio_w32(NDE_RSTWRN_OPT, before | RESET_PCH_HANDSHAKE);
    }
    log.push(format!("resume step 1b PCH reset handshake: NDE_RSTWRN_OPT {:#x} -> {:#x}", before, hw.mmio_r32(NDE_RSTWRN_OPT)));
}

// w27-a review 1: the whole bring-up as one host-testable sequence
/// What the bring-up needs from the driver besides the registers (the driver; a register
/// model in the host tests).
pub trait Driver {
    fn hw(&mut self) -> &mut dyn Hw;
    /// Step 7: the DP++ adapter's output enable (HDMI on a DP++ socket) or the DisplayPort
    /// sink's DPCD again; whether a sink answered (HDMI: always true: no feedback).
    fn sink(&mut self, log: &mut Vec<String>) -> bool;
    /// Step 8: the full mode set of the current mode on the current port.
    fn mode_set(&mut self) -> Result<(), crate::modeset::SetErr>;
    /// What step 8 sets (for its log line).
    fn target(&self) -> String;
    fn pause_ms(&mut self, ms: u64);
    /// A log line, at once (a hang half way still leaves the steps before it).
    fn emit(&mut self, line: &str);
}

/// The bring-up's outcome.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Outcome {
    /// Every step worked and the pipeline runs and drives the port.
    pub ok: bool,
    /// The last try's mode set worked and its check saw the pipeline drive the port (also
    /// when the buffer translations read back wrong: review 2).
    pub pipeline: bool,
    /// The last try's buffer translations of the port read back wrong.
    pub buf_trans_bad: bool,
    /// Tries made.
    pub tries: u32,
    /// The last try failed with no DisplayPort sink answering.
    pub no_sink: bool,
}

/// Pause between two tries.
pub const RETRY_PAUSE_MS: u64 = 200;

/// Steps 1-9, at most `tries` times (a failed step or a failed check: again after
/// [`RETRY_PAUSE_MS`]); every line prefixed `WHY (try N): `.
pub fn bring_up(d: &mut dyn Driver, snap: &Snapshot, port: usize, kind: Kind, why: &str, tries: u32) -> Outcome {
    let mut out = Outcome { ok: false, pipeline: false, buf_trans_bad: false, tries: 0, no_sink: false };
    for attempt in 1..=tries.max(1) {
        out.tries = attempt;
        let mut log = Vec::new();
        let prep = prepare(d.hw(), snap, port, &mut log);
        for l in log.drain(..) {
            d.emit(&format!("{} (try {}): {}", why, attempt, l));
        }
        out.buf_trans_bad = prep == Err(Step::BufTrans);
        match prep {
            Err(e) if e != Step::BufTrans => {
                d.emit(&format!("{} (try {}): FAILED at {:?}", why, attempt, e));
                out.ok = false;
                out.pipeline = false;
                out.no_sink = false;
            }
            _ => {
                let answered = d.sink(&mut log);
                let t0 = d.hw().now_us();
                let r = d.mode_set();
                let dt = d.hw().now_us().saturating_sub(t0);
                log.push(format!("resume step 8 mode set: {}: {:?} in {} us", d.target(), r, dt));
                let c = check(d.hw(), port, 50_000);
                log.push(format!("resume step 9 check: {}", check_line(&c, port, kind)));
                for l in log.drain(..) {
                    d.emit(&format!("{} (try {}): {}", why, attempt, l));
                }
                out.pipeline = r.is_ok() && c.ok();
                out.ok = out.pipeline && !out.buf_trans_bad;
                out.no_sink = !out.pipeline && kind == Kind::Dp && !answered;
                if out.buf_trans_bad {
                    d.emit(&format!("{} (try {}): FAILED at BufTrans (the mode set was made: pipeline {})", why, attempt, if out.pipeline { "runs" } else { "does not run" }));
                }
            }
        }
        if out.ok {
            break;
        }
        if attempt < tries {
            d.pause_ms(RETRY_PAUSE_MS);
        }
    }
    out
}
