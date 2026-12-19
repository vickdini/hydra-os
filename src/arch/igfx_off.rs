//! # Turning the Intel display off before a restart (plain logic, wave 19 group C)
//!
//! The NUC (Haswell HD 5000, HDMI on DDI C through a KVM switch) started without a screen
//! after Hydra's restarts (2026-12-18/19: `[gop] ... still no screen: headless start`),
//! while every start from power-off found it. Hydra's restart left the display running
//! into the reset: pipe, transcoder, DDI buffer, port clock and WRPLL on, the HDMI link
//! cut by the reset itself. Linux's i915 turns every pipe off at shutdown and restart
//! (`i915_driver_shutdown`: `intel_display_driver_shutdown` disables the CRTCs, then
//! `intel_encoder_shutdown_all`), and Ubuntu's restarts on such NUCs come back with the
//! firmware's picture. [`display_off`] does the same disable sequence (Haswell PRM vol 12,
//! "Mode set sequence for DDI", disable part; the order of the driver's
//! `modeset::disable`) on everything that is on, so the next start meets the display, and
//! the monitor, as after a clean shutdown.
//!
//! It runs with interrupts off and the other CPUs stopped (in `power::reboot` and
//! `power::hard_reset`): no locks, no heap, bounded waits. The register access is a trait,
//! so the host tests (`tests/host-w19-c`) run it against a model.

/// The register access [`display_off`] needs.
pub trait Regs {
    /// A dword of the MMIO window (BAR 0) at `off`.
    fn r(&mut self, off: u32) -> u32;
    /// Writes one.
    fn w(&mut self, off: u32, v: u32);
    /// Waits about `us` microseconds.
    fn delay_us(&mut self, us: u32);
}

/// What [`display_off`] did.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct OffReport {
    /// The registers read all ones: the device did not answer (nothing written).
    pub no_answer: bool,
    /// Bit per pipe (A, B, C) whose primary plane or cursor was on.
    pub planes: u8,
    /// Bit per transcoder (A, B, C, EDP) whose pipe or DDI function was on.
    pub transcoders: u8,
    /// Bit per DDI port (A..E) whose buffer was on.
    pub ports: u8,
    /// Bit per PLL turned off: WRPLL 1, WRPLL 2, SPLL.
    pub plls: u8,
    /// Pipes that did not report stopped within [`PIPE_OFF_US`] (the sequence goes on).
    pub pipe_timeouts: u8,
    /// DDI buffers not idle within [`BUF_IDLE_US`] (the sequence goes on).
    pub buf_timeouts: u8,
}

impl OffReport {
    /// Whether anything was on.
    pub fn any(&self) -> bool {
        self.planes | self.transcoders | self.ports | self.plls != 0
    }
}

/// The longest wait for a pipe to stop (more than a frame at 24 Hz).
pub const PIPE_OFF_US: u32 = 100_000;
/// The longest wait for a DDI buffer to go idle.
pub const BUF_IDLE_US: u32 = 10_000;

// Haswell display registers (as in `userland/drivers/intel-gpu/src/regs.rs`)
const fn dspcntr(p: usize) -> u32 {
    0x70180 + 0x1000 * p as u32
}
const fn dspsurf(p: usize) -> u32 {
    0x7019C + 0x1000 * p as u32
}
const fn curcntr(p: usize) -> u32 {
    0x70080 + 0x1000 * p as u32
}
const fn curbase(p: usize) -> u32 {
    0x70084 + 0x1000 * p as u32
}
const fn pf_ctl(p: usize) -> u32 {
    0x68080 + 0x800 * p as u32
}
const fn trans_base(t: usize) -> u32 {
    match t {
        0 => 0x60000,
        1 => 0x61000,
        2 => 0x62000,
        _ => 0x6F000,
    }
}
const fn ddi_func_ctl(t: usize) -> u32 {
    trans_base(t) + 0x400
}
const fn pipeconf(t: usize) -> u32 {
    match t {
        0 => 0x70008,
        1 => 0x71008,
        2 => 0x72008,
        _ => 0x7F008,
    }
}
const fn ddi_buf_ctl(port: usize) -> u32 {
    0x64000 + 0x100 * port as u32
}
const fn dp_tp_ctl(port: usize) -> u32 {
    0x64040 + 0x100 * port as u32
}
const fn port_clk_sel(port: usize) -> u32 {
    0x46100 + 4 * port as u32
}
const fn trans_clk_sel(t: usize) -> u32 {
    0x46140 + 4 * t as u32
}
/// WRPLL_CTL1, WRPLL_CTL2, SPLL_CTL (enable: bit 31 in all three).
pub const PLL_CTL: [u32; 3] = [0x46040, 0x46060, 0x46020];
const ENABLE: u32 = 1 << 31;
const PIPECONF_STATE: u32 = 1 << 30;
const DDI_BUF_IS_IDLE: u32 = 1 << 7;
const PORT_CLK_NONE: u32 = 7 << 29;

/// The pipe that feeds transcoder `t` given its DDI function control `f` (the EDP
/// transcoder takes it from bits 14:12: 5 B, 6 C, else A).
fn pipe_of(t: usize, f: u32) -> usize {
    if t < 3 {
        return t;
    }
    match (f >> 12) & 7 {
        5 => 1,
        6 => 2,
        _ => 0,
    }
}

/// Waits until `(r(reg) & mask) == want`, at most `us` (steps of 10 us): whether it did.
fn wait(hw: &mut dyn Regs, reg: u32, mask: u32, want: u32, us: u32) -> bool {
    let mut left = us;
    loop {
        let v = hw.r(reg);
        if v == u32::MAX {
            return false;
        }
        if v & mask == want {
            return true;
        }
        if left == 0 {
            return false;
        }
        hw.delay_us(10);
        left = left.saturating_sub(10);
    }
}

/// Turns off every plane, cursor, pipe, transcoder, DDI port and display PLL that is on, in
/// the PRM's disable order: per transcoder whose pipe or DDI function is on: its pipe's
/// cursor and plane, the pipe (waits until stopped), the panel fitter, the DDI function;
/// then the ports it used: DisplayPort transport, buffer (waits until idle), transcoder and
/// port clocks; the PLLs the ports used last. Planes and cursors on pipes without a running
/// transcoder go off too. The power wells stay as they are (the reset takes them).
///
/// Not handled (review 1, L2): the sprite planes (Hydra's driver never enables them; the
/// pipe going off stops their scan-out anyway) and the eDP panel's power sequencer and
/// backlight (PP_CONTROL, BLC_PWM: the NUC has no internal panel; on a laptop the panel
/// would lose power with the reset without the T3 power-down sequence).
pub fn display_off(hw: &mut dyn Regs) -> OffReport {
    let mut rep = OffReport::default();
    // (a device that does not answer, D3 or gone, reads all ones everywhere)
    if hw.r(pipeconf(0)) == u32::MAX && hw.r(ddi_buf_ctl(0)) == u32::MAX {
        rep.no_answer = true;
        return rep;
    }
    let mut used_ports: u8 = 0;
    // (review 1, L1: a transcoder's clock goes after its port's buffer is idle, as i915)
    let mut trans_port: [Option<usize>; 3] = [None; 3];
    let mut trans_clock_owed: u8 = 0;
    for t in 0..4 {
        let f = hw.r(ddi_func_ctl(t));
        let conf = hw.r(pipeconf(t));
        if f == u32::MAX || (f & ENABLE == 0 && conf & (ENABLE | PIPECONF_STATE) == 0) {
            continue;
        }
        rep.transcoders |= 1 << t;
        let pipe = pipe_of(t, f);
        planes_off(hw, pipe, &mut rep);
        if conf & ENABLE != 0 {
            hw.w(pipeconf(t), conf & !ENABLE);
        }
        if !wait(hw, pipeconf(t), PIPECONF_STATE, 0, PIPE_OFF_US) {
            rep.pipe_timeouts += 1;
        }
        let pf = hw.r(pf_ctl(pipe));
        if pf != u32::MAX && pf & ENABLE != 0 {
            hw.w(pf_ctl(pipe), 0);
        }
        if f & ENABLE != 0 {
            let port = ((f >> 28) & 7).min(4) as usize;
            used_ports |= 1 << port;
            if t < 3 {
                trans_port[t] = Some(port);
            }
            hw.w(ddi_func_ctl(t), f & !ENABLE & !(7 << 28));
        }
        if t < 3 {
            trans_clock_owed |= 1 << t;
        }
    }
    for p in 0..3 {
        planes_off(hw, p, &mut rep);
    }
    // The ports: those a transcoder used, and any other buffer left on
    let mut plls: u8 = 0;
    for port in 0..5 {
        let b = hw.r(ddi_buf_ctl(port));
        if b == u32::MAX {
            continue;
        }
        let on = b & ENABLE != 0;
        if !on && used_ports & (1 << port) == 0 {
            continue;
        }
        if on {
            rep.ports |= 1 << port;
            hw.w(ddi_buf_ctl(port), b & !ENABLE);
        }
        let tp = hw.r(dp_tp_ctl(port));
        if tp != u32::MAX && tp & ENABLE != 0 {
            hw.w(dp_tp_ctl(port), tp & !ENABLE);
        }
        if on && !wait(hw, ddi_buf_ctl(port), DDI_BUF_IS_IDLE, DDI_BUF_IS_IDLE, BUF_IDLE_US) {
            rep.buf_timeouts += 1;
        }
        // The clocks of the transcoders that fed this port
        for t in 0..3 {
            if trans_port[t] == Some(port) && trans_clock_owed & (1 << t) != 0 {
                trans_clock_off(hw, t);
                trans_clock_owed &= !(1 << t);
            }
        }
        // (port A, eDP, has no clock select of its own on Haswell)
        if port > 0 {
            let clk = hw.r(port_clk_sel(port));
            if clk != u32::MAX && clk & PORT_CLK_NONE != PORT_CLK_NONE {
                match clk >> 29 {
                    4 => plls |= 1,
                    5 => plls |= 2,
                    3 => plls |= 4,
                    _ => {}
                }
                hw.w(port_clk_sel(port), PORT_CLK_NONE);
            }
        }
    }
    // The clocks of running transcoders whose function named no port
    for t in 0..3 {
        if trans_clock_owed & (1 << t) != 0 {
            trans_clock_off(hw, t);
        }
    }
    // The PLLs the ports used (a PLL on without a port is left: the firmware's or another
    // user's, as the driver's own disable does)
    for (i, &reg) in PLL_CTL.iter().enumerate() {
        if plls & (1 << i) == 0 {
            continue;
        }
        let v = hw.r(reg);
        if v != u32::MAX && v & ENABLE != 0 {
            hw.w(reg, v & !ENABLE);
            rep.plls |= 1 << i;
        }
    }
    rep
}

/// Transcoder `t`'s clock select to none (when it names a port).
fn trans_clock_off(hw: &mut dyn Regs, t: usize) {
    let v = hw.r(trans_clk_sel(t));
    if v != u32::MAX && v != 0 {
        hw.w(trans_clk_sel(t), 0);
    }
}

/// Pipe `p`'s cursor and primary plane off (the surface write arms the plane change).
fn planes_off(hw: &mut dyn Regs, p: usize, rep: &mut OffReport) {
    let cur = hw.r(curcntr(p));
    if cur != u32::MAX && cur & 0x3F != 0 {
        hw.w(curcntr(p), 0);
        hw.w(curbase(p), 0);
        rep.planes |= 1 << p;
    }
    let ctl = hw.r(dspcntr(p));
    if ctl != u32::MAX && ctl & ENABLE != 0 {
        hw.w(dspcntr(p), ctl & !ENABLE);
        let s = hw.r(dspsurf(p));
        hw.w(dspsurf(p), s);
        rep.planes |= 1 << p;
    }
}

/// The boot log's words for a report: `[power] display off: ...`.
pub fn describe(r: &OffReport, out: &mut dyn core::fmt::Write) -> core::fmt::Result {
    if r.no_answer {
        return write!(out, "the device did not answer (nothing to turn off)");
    }
    if !r.any() {
        return write!(out, "nothing was on");
    }
    write!(out, "planes {:#05b}, transcoders {:#06b}, ports {:#07b}, PLLs {:#05b} turned off", r.planes, r.transcoders, r.ports, r.plls)?;
    if r.pipe_timeouts + r.buf_timeouts > 0 {
        write!(out, " ({} pipe(s) not stopped, {} buffer(s) not idle in time)", r.pipe_timeouts, r.buf_timeouts)?;
    }
    Ok(())
}

// w19-c begin
/// Turns the Intel display off before a restart ([`display_off`]), lock-free and
/// without the heap, with interrupts off: on a Haswell display at 00:02.0 whose register
/// window is below 4 GiB, whether Hydra's driver ran or the firmware's picture stayed.
/// None without such a device (VMs).
#[cfg(target_os = "uefi")]
pub fn display_off_now() -> Option<OffReport> {
    use crate::arch::pci;
    let ids = pci::pci_read_u32(0, 2, 0, 0);
    if ids & 0xFFFF != 0x8086 || pci::pci_read_u8(0, 2, 0, 0x0B) != 0x03 || !super::igfx::haswell_display((ids >> 16) as u16) {
        return None;
    }
    // (memory decoding must be on for the window to answer)
    if pci::pci_read_u16(0, 2, 0, 0x04) & 0x2 == 0 {
        return None;
    }
    let lo = pci::pci_read_u32(0, 2, 0, 0x10);
    let hi = if (lo >> 1) & 3 == 2 { pci::pci_read_u32(0, 2, 0, 0x14) as u64 } else { 0 };
    let bar = (lo & !0xF) as u64 | hi << 32;
    if lo & 1 != 0 || bar == 0 || bar >= 4 << 30 {
        return None;
    }
    struct Mmio(u64);
    impl Regs for Mmio {
        fn r(&mut self, off: u32) -> u32 {
            // SAFETY: inside BAR 0's 2 MiB of registers, below 4 GiB (in the direct map)
            unsafe { ((self.0 + off as u64) as *const u32).read_volatile() }
        }
        fn w(&mut self, off: u32, v: u32) {
            // SAFETY: as above
            unsafe { ((self.0 + off as u64) as *mut u32).write_volatile(v) }
        }
        fn delay_us(&mut self, us: u32) {
            // (review 1, L3: by the clock when it runs; interrupts are off and it may stand
            // still, then reads of the I/O delay port, about a microsecond each, bound it)
            let now = || crate::arch::pit::now_ns_bounded().unwrap_or(0);
            let mut wait = super::acpi_s5::SpinWait::new_us(now(), us as u64);
            while wait.more(now()) {
                // SAFETY: port 0x80 (POST codes) is the usual I/O delay
                unsafe {
                    let _ = x86_64::instructions::port::Port::<u8>::new(0x80).read();
                }
            }
        }
    }
    // (review 1, M2: the same device after the BAR reads)
    if pci::pci_read_u32(0, 2, 0, 0) != ids {
        return None;
    }
    let virt = crate::memory::frame_allocator::phys_to_virt(bar) as u64;
    Some(display_off(&mut Mmio(virt)))
}

/// Host builds (unit tests): no display.
#[cfg(not(target_os = "uefi"))]
pub fn display_off_now() -> Option<OffReport> {
    None
}
// w19-c end
