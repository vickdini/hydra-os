//! The display pipeline: what the firmware left running ([`read_state`]), the timing
//! register values for a mode, page flips and the cursor, and the full mode set for HDMI
//! and DisplayPort on a DDI port ([`disable`], [`enable`]), in the order of the Haswell
//! PRM's DDI enable/disable sequences (vol 12, "Mode set sequence for DDI"):
//! clocks (PLL, port clock), for DisplayPort the buffer and link training, the transcoder
//! clock, timings and M/N, the transcoder's DDI function, the pipe, the plane; disabling
//! in reverse. The driver always uses pipe A with transcoder A for the external ports.
//!
//! All of it is plain logic over the probe's [`Hw`] trait (the same register access the
//! kernel's probe uses), so host tests run it against a register model.

use crate::dp;
use crate::edid::Mode;
use crate::probe::{self, Hw};
use crate::regs::*;
use crate::wrpll;

/// What drives a port.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    /// HDMI (or DVI) over TMDS.
    Hdmi,
    /// DisplayPort single stream.
    Dp,
}

/// The pipeline the firmware (or we) left running.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Current {
    /// Transcoder (0 A, 1 B, 2 C, 3 EDP).
    pub trans: usize,
    /// Pipe feeding it (0 A, 1 B, 2 C).
    pub pipe: usize,
    /// DDI port (0 A .. 4 E).
    pub port: usize,
    /// HDMI/DVI or DisplayPort.
    pub kind: Kind,
    /// The timings (clock from the PLL or the M/N values; 0 if unknown).
    pub mode: Mode,
    /// Plane control, stride (bytes) and surface (graphics address).
    pub plane_ctl: u32,
    pub stride: u32,
    pub surface: u32,
    /// The port's DDI_BUF_CTL and clock select.
    pub buf_ctl: u32,
    pub port_clk: u32,
    /// DisplayPort lanes (from the function control).
    pub lanes: u32,
}

/// The six timing register values (HTOTAL, HBLANK, HSYNC, VTOTAL, VBLANK, VSYNC) and
/// PIPESRC for `m` (each field "count - 1", end in the high half).
pub fn timing_regs(m: &Mode) -> ([u32; 6], u32) {
    let f = |a: u16, b: u16| ((b as u32 - 1) << 16) | (a as u32 - 1);
    (
        [
            f(m.hdisplay, m.htotal),
            f(m.hdisplay, m.htotal),
            f(m.hsync_start, m.hsync_end),
            f(m.vdisplay, m.vtotal),
            f(m.vdisplay, m.vtotal),
            f(m.vsync_start, m.vsync_end),
        ],
        ((m.hdisplay as u32 - 1) << 16) | (m.vdisplay as u32 - 1),
    )
}

/// The mode the timing registers `r` describe (clock 0: the caller fills it in).
pub fn mode_from_regs(r: &[u32; 6]) -> Mode {
    let lo = |v: u32| (v & 0x1FFF) as u16 + 1;
    let hi = |v: u32| ((v >> 16) & 0x1FFF) as u16 + 1;
    Mode {
        clock: 0,
        hdisplay: lo(r[0]),
        htotal: hi(r[0]),
        hsync_start: lo(r[2]),
        hsync_end: hi(r[2]),
        vdisplay: lo(r[3]),
        vtotal: hi(r[3]),
        vsync_start: lo(r[5]),
        vsync_end: hi(r[5]),
        phsync: false,
        pvsync: false,
        preferred: false,
    }
}

/// The running pipeline, if any transcoder's DDI function is on (the first one).
pub fn read_state(hw: &mut dyn Hw) -> Option<Current> {
    for t in 0..4 {
        let f = hw.mmio_r32(ddi_func_ctl(t));
        if f & DDI_FUNC_ENABLE == 0 || hw.mmio_r32(pipeconf(t)) & PIPECONF_ENABLE == 0 {
            continue;
        }
        let port = ((f >> 28) & 7) as usize;
        let kind = match (f >> 24) & 7 {
            0 | 1 => Kind::Hdmi,
            _ => Kind::Dp,
        };
        // The EDP transcoder takes its pipe from bits 14:12 (0: A always on, 4 A, 5 B, 6 C)
        let pipe = if t == 3 {
            match (f >> 12) & 7 {
                5 => 1,
                6 => 2,
                _ => 0,
            }
        } else {
            t
        };
        let base = trans_base(t);
        let mut r = [0u32; 6];
        for (i, off) in [HTOTAL, HBLANK, HSYNC, VTOTAL, VBLANK, VSYNC].iter().enumerate() {
            r[i] = hw.mmio_r32(base + off);
        }
        let mut mode = mode_from_regs(&r);
        mode.phsync = f & DDI_PHSYNC != 0;
        mode.pvsync = f & DDI_PVSYNC != 0;
        let port_clk = hw.mmio_r32(port_clk_sel(port));
        let lanes = match (f >> 1) & 7 {
            0 => 1,
            1 => 2,
            _ => 4,
        };
        mode.clock = match kind {
            Kind::Hdmi => match port_clk >> 29 {
                4 | 5 => wrpll::Dividers::from_ctl(hw.mmio_r32(WRPLL_CTL[(port_clk >> 29) as usize - 4])).clock_hz().div_ceil(1000) as u32,
                _ => 0,
            },
            Kind::Dp => {
                let link_khz: u64 = match port_clk >> 29 {
                    0 => 540_000,
                    1 => 270_000,
                    2 => 162_000,
                    _ => 0,
                };
                let m = (hw.mmio_r32(base + LINK_M1) & 0xFF_FFFF) as u64;
                let n = hw.mmio_r32(base + LINK_N1) as u64;
                if n == 0 {
                    0
                } else {
                    ((m * link_khz + n / 2) / n) as u32
                }
            }
        };
        return Some(Current {
            trans: t,
            pipe,
            port,
            kind,
            mode,
            plane_ctl: hw.mmio_r32(dspcntr(pipe)),
            stride: hw.mmio_r32(dspstride(pipe)),
            surface: hw.mmio_r32(dspsurf(pipe)),
            buf_ctl: hw.mmio_r32(ddi_buf_ctl(port)),
            port_clk,
            lanes,
        });
    }
    None
}

/// Waits until `(reg & mask) == want`, at most `us`: whether it happened.
pub fn wait_for(hw: &mut dyn Hw, reg: u32, mask: u32, want: u32, us: u64) -> bool {
    let t0 = hw.now_us();
    for _ in 0..1_000_000 {
        if hw.mmio_r32(reg) & mask == want {
            return true;
        }
        if hw.now_us().saturating_sub(t0) > us {
            return false;
        }
        hw.delay_us(10);
    }
    false
}

/// Shows surface `surf` (graphics address) with `stride` bytes per line on pipe `pipe`'s
/// primary plane (32-bit BGRX, linear): the plane control first, the surface last (its
/// write arms the change for the next vertical blank).
pub fn flip(hw: &mut dyn Hw, pipe: usize, surf: u32, stride: u32) {
    let ctl = hw.mmio_r32(dspcntr(pipe));
    let want = (ctl & !(DSP_FORMAT_MASK | DSP_TILED)) | DSP_ENABLE | DSP_FORMAT_BGRX8888;
    if want != ctl {
        hw.mmio_w32(dspcntr(pipe), want);
    }
    if hw.mmio_r32(dspstride(pipe)) != stride {
        hw.mmio_w32(dspstride(pipe), stride);
    }
    hw.mmio_w32(dsplinoff(pipe), 0);
    hw.mmio_w32(dsptileoff(pipe), 0);
    hw.mmio_w32(dspsurf(pipe), surf);
}

/// Whether the flip to `surf` reached the screen (the live surface is it).
pub fn flip_done(hw: &mut dyn Hw, pipe: usize, surf: u32) -> bool {
    hw.mmio_r32(dspsurflive(pipe)) & !0xFFF == surf & !0xFFF
}

/// The CURPOS value for (x, y) (sign-magnitude fields).
pub fn cursor_pos(x: i32, y: i32) -> u32 {
    let f = |v: i32| if v < 0 { 0x8000 | (v.unsigned_abs() & 0x7FF) } else { v as u32 & 0x7FF };
    f(y) << 16 | f(x)
}

/// The 64x64 ARGB cursor at graphics address `base` (0: hidden) at (x, y).
pub fn cursor(hw: &mut dyn Hw, pipe: usize, base: u32, x: i32, y: i32) {
    if base == 0 {
        hw.mmio_w32(curcntr(pipe), 0);
        hw.mmio_w32(curbase(pipe), 0);
        return;
    }
    hw.mmio_w32(curpos(pipe), cursor_pos(x, y));
    if hw.mmio_r32(curcntr(pipe)) & 0x3F != CUR_MODE_64_ARGB {
        hw.mmio_w32(curcntr(pipe), CUR_MODE_64_ARGB);
    }
    hw.mmio_w32(curbase(pipe), base);
}

/// Why a mode set failed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SetErr {
    /// No WRPLL setting for the clock.
    Pll,
    /// The PLL or a pipe did not respond in time.
    Timeout,
    /// The sink's link cannot carry the mode.
    Link,
    /// Link training failed.
    Training(dp::TrainErr),
    /// AUX failed.
    Aux,
}

/// Turns the running pipeline `c` off: plane and cursor, pipe (waits for it to stop), the
/// transcoder's DDI function, the port's buffer (waits for idle), DisplayPort transport,
/// the clocks and the WRPLL it used.
pub fn disable(hw: &mut dyn Hw, c: &Current) -> Result<(), SetErr> {
    hw.mmio_w32(curcntr(c.pipe), 0);
    hw.mmio_w32(curbase(c.pipe), 0);
    let ctl = hw.mmio_r32(dspcntr(c.pipe));
    hw.mmio_w32(dspcntr(c.pipe), ctl & !DSP_ENABLE);
    let surf = hw.mmio_r32(dspsurf(c.pipe));
    hw.mmio_w32(dspsurf(c.pipe), surf);
    let conf = hw.mmio_r32(pipeconf(c.trans));
    hw.mmio_w32(pipeconf(c.trans), conf & !PIPECONF_ENABLE);
    let stopped = wait_for(hw, pipeconf(c.trans), PIPECONF_STATE, 0, 100_000);
    let f = hw.mmio_r32(ddi_func_ctl(c.trans));
    hw.mmio_w32(ddi_func_ctl(c.trans), f & !DDI_FUNC_ENABLE & !(7 << 28));
    let b = hw.mmio_r32(ddi_buf_ctl(c.port));
    hw.mmio_w32(ddi_buf_ctl(c.port), b & !DDI_BUF_ENABLE);
    if c.kind == Kind::Dp {
        let tp = hw.mmio_r32(dp_tp_ctl(c.port));
        hw.mmio_w32(dp_tp_ctl(c.port), tp & !DP_TP_ENABLE);
    }
    wait_for(hw, ddi_buf_ctl(c.port), DDI_BUF_IS_IDLE, DDI_BUF_IS_IDLE, 10_000);
    if c.trans < 3 {
        hw.mmio_w32(trans_clk_sel(c.trans), 0);
    }
    hw.mmio_w32(port_clk_sel(c.port), PORT_CLK_NONE);
    if let 4 | 5 = c.port_clk >> 29 {
        let i = (c.port_clk >> 29) as usize - 4;
        let v = hw.mmio_r32(WRPLL_CTL[i]);
        hw.mmio_w32(WRPLL_CTL[i], v & !WRPLL_ENABLE);
    }
    if stopped {
        Ok(())
    } else {
        Err(SetErr::Timeout)
    }
}

/// How to reach the sink for DisplayPort: AUX control register and clock divider.
#[derive(Clone, Copy, Debug)]
pub struct Aux {
    /// The channel's control register.
    pub ctl: u32,
    /// Its 2x bit clock divider.
    pub div: u32,
}

/// [`dp::Link`] over the hardware: AUX, and the source's pattern/drive on `port`.
struct HwLink<'a> {
    hw: &'a mut dyn Hw,
    port: usize,
    aux: Aux,
    buf_base: u32,
}

impl dp::Link for HwLink<'_> {
    fn set_source(&mut self, p: dp::Pattern, index: u32) {
        let pat = match p {
            dp::Pattern::One => DP_TP_PAT1,
            dp::Pattern::Two => DP_TP_PAT2,
            dp::Pattern::Idle => DP_TP_IDLE,
            dp::Pattern::Normal => DP_TP_NORMAL,
        };
        let tp = self.hw.mmio_r32(dp_tp_ctl(self.port));
        self.hw.mmio_w32(dp_tp_ctl(self.port), (tp & !(7 << 8)) | DP_TP_ENABLE | pat);
        let want = self.buf_base | ddi_buf_trans_sel(index);
        if self.hw.mmio_r32(ddi_buf_ctl(self.port)) != want {
            self.hw.mmio_w32(ddi_buf_ctl(self.port), want);
            self.hw.delay_us(600);
        }
    }
    fn dpcd_write(&mut self, addr: u32, b: &[u8]) -> Result<(), ()> {
        probe::dpcd_write(self.hw, self.aux.ctl, self.aux.div, addr, b).map_err(|_| ())
    }
    fn dpcd_read(&mut self, addr: u32, b: &mut [u8]) -> Result<(), ()> {
        probe::dpcd_read(self.hw, self.aux.ctl, self.aux.div, addr, b).map_err(|_| ())
    }
    fn delay_us(&mut self, us: u64) {
        self.hw.delay_us(us);
    }
}

/// A mode set: what to show and where.
#[derive(Clone, Copy, Debug)]
pub struct Target {
    /// DDI port (1 B .. 4 E).
    pub port: usize,
    /// HDMI or DisplayPort.
    pub kind: Kind,
    /// The mode.
    pub mode: Mode,
    /// The plane's first picture: surface (graphics address) and stride.
    pub surface: u32,
    pub stride: u32,
    /// DisplayPort: the AUX channel and the sink's capabilities (DPCD 0x000..0x00F).
    pub aux: Option<Aux>,
    pub dpcd: [u8; 16],
    /// HDMI: the DDI_BUF_CTL bits besides enable to use (the firmware's, when known).
    pub hdmi_buf: u32,
}

/// Brings up pipe A / transcoder A on `t.port` with `t.mode` (the pipeline must be off):
/// HDMI through WRPLL 1, DisplayPort through the LCPLL tap of the chosen link rate with
/// link training. Returns the DisplayPort link used (None for HDMI).
pub fn enable(hw: &mut dyn Hw, t: &Target) -> Result<Option<dp::LinkConfig>, SetErr> {
    const TRANS: usize = 0;
    const PIPE: usize = 0;
    let m = &t.mode;
    let mut link = None;
    // 1. Clocks
    match t.kind {
        Kind::Hdmi => {
            let (d, _) = wrpll::calc(m.clock, 5000).ok_or(SetErr::Pll)?;
            hw.mmio_w32(WRPLL_CTL[0], d.ctl());
            hw.delay_us(20);
            hw.mmio_w32(port_clk_sel(t.port), PORT_CLK_WRPLL1);
        }
        Kind::Dp => {
            let cfg = dp::choose(&t.dpcd, m.clock, 24).ok_or(SetErr::Link)?;
            hw.mmio_w32(port_clk_sel(t.port), cfg.port_clock());
            link = Some(cfg);
        }
    }
    // 2. The port's buffer (and for DisplayPort, the link)
    match (t.kind, link) {
        (Kind::Dp, Some(cfg)) => {
            let aux = t.aux.ok_or(SetErr::Aux)?;
            let mut tp = DP_TP_ENABLE | DP_TP_PAT1;
            if cfg.enhanced {
                tp |= DP_TP_ENHANCED_FRAMING;
            }
            hw.mmio_w32(dp_tp_ctl(t.port), tp);
            let base = DDI_BUF_ENABLE | ddi_buf_width(cfg.lanes);
            hw.mmio_w32(ddi_buf_ctl(t.port), base | ddi_buf_trans_sel(0));
            hw.delay_us(600);
            let interval = match t.dpcd[DPCD_INTERVAL] & 0x7F {
                0 => 400,
                n => n as u64 * 4000,
            };
            let mut l = HwLink { hw, port: t.port, aux, buf_base: base };
            dp::train(&mut l, &cfg, interval).map_err(SetErr::Training)?;
        }
        _ => {
            hw.mmio_w32(ddi_buf_ctl(t.port), DDI_BUF_ENABLE | (t.hdmi_buf & !DDI_BUF_ENABLE & !DDI_BUF_IS_IDLE));
        }
    }
    // 3. Transcoder clock, timings, source size, M/N
    hw.mmio_w32(trans_clk_sel(TRANS), trans_clk_port(t.port));
    let (r, src) = timing_regs(m);
    let base = trans_base(TRANS);
    for (i, off) in [HTOTAL, HBLANK, HSYNC, VTOTAL, VBLANK, VSYNC].iter().enumerate() {
        hw.mmio_w32(base + off, r[i]);
    }
    hw.mmio_w32(base + PIPESRC, src);
    if let Some(cfg) = link {
        let (dm, dn, lm, ln) = dp::m_n(m.clock, 24, &cfg);
        hw.mmio_w32(base + DATA_M1, dm);
        hw.mmio_w32(base + DATA_N1, dn);
        hw.mmio_w32(base + LINK_M1, lm);
        hw.mmio_w32(base + LINK_N1, ln);
        hw.mmio_w32(msa_misc(TRANS), MSA_SYNC_CLK | MSA_8_BPC);
    }
    // 4. The transcoder's DDI function
    let mut f = DDI_FUNC_ENABLE | ddi_func_port(t.port) | DDI_BPC_8;
    if m.phsync {
        f |= DDI_PHSYNC;
    }
    if m.pvsync {
        f |= DDI_PVSYNC;
    }
    f |= match (t.kind, link) {
        (Kind::Dp, Some(cfg)) => DDI_MODE_DP_SST | ddi_dp_width(cfg.lanes),
        _ => DDI_MODE_HDMI,
    };
    hw.mmio_w32(ddi_func_ctl(TRANS), f);
    // 5. The pipe
    hw.mmio_w32(pipeconf(TRANS), PIPECONF_ENABLE);
    if !wait_for(hw, pipeconf(TRANS), PIPECONF_STATE, PIPECONF_STATE, 100_000) {
        return Err(SetErr::Timeout);
    }
    // 6. DisplayPort: pixels instead of the idle pattern
    if t.kind == Kind::Dp {
        let tp = hw.mmio_r32(dp_tp_ctl(t.port));
        hw.mmio_w32(dp_tp_ctl(t.port), (tp & !(7 << 8)) | DP_TP_NORMAL);
    }
    // 7. The plane
    hw.mmio_w32(dspcntr(PIPE), DSP_ENABLE | DSP_FORMAT_BGRX8888 | DSP_TRICKLE_FEED_DISABLE);
    flip(hw, PIPE, t.surface, t.stride);
    Ok(link)
}

/// DPCD byte 0x00E (training read interval) in the capabilities.
const DPCD_INTERVAL: usize = 0x0E;

/// Asks for the display power well (pipes and transcoders A-C, the DDI ports B-E) and
/// waits for it: whether it is on.
pub fn power_well_on(hw: &mut dyn Hw) -> bool {
    let v = hw.mmio_r32(PWR_WELL_DRIVER);
    if v & PWR_WELL_REQ == 0 {
        hw.mmio_w32(PWR_WELL_DRIVER, v | PWR_WELL_REQ);
    }
    wait_for(hw, PWR_WELL_DRIVER, PWR_WELL_STATE, PWR_WELL_STATE, 20_000)
}
