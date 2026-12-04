//! Haswell (Gen 7.5) display registers the driver uses: offsets in the MMIO window (BAR 0,
//! `GTTMMADR`) and their bits. Source: Intel's public "Intel OpenSource HD Graphics
//! Programmer's Reference Manual (PRM) for the 2013 Intel Core Processor Family (Haswell)",
//! Volume 2c (Display Engine Registers) and Volume 12 (Display); names as in that manual
//! and in the MIT-licensed igt-gpu-tools register lists.

/// The global GTT inside the MMIO window (the second 2 MiB).
pub const GTT_OFFSET: u32 = 2 << 20;
/// Size of the MMIO window (registers + GTT).
pub const MMIO_SIZE: usize = 4 << 20;

// ---- power wells
/// HSW_PWR_WELL_CTL1: the firmware's request.
pub const PWR_WELL_BIOS: u32 = 0x45400;
/// HSW_PWR_WELL_CTL2: the driver's request.
pub const PWR_WELL_DRIVER: u32 = 0x45404;
/// Request bit.
pub const PWR_WELL_REQ: u32 = 1 << 31;
/// State bit (the well is on).
pub const PWR_WELL_STATE: u32 = 1 << 30;

// ---- clocks
/// LCPLL_CTL.
pub const LCPLL_CTL: u32 = 0x130040;
/// SPLL_CTL.
pub const SPLL_CTL: u32 = 0x46020;
/// WRPLL_CTL1 / 2.
pub const WRPLL_CTL: [u32; 2] = [0x46040, 0x46060];
/// WRPLL enable.
pub const WRPLL_ENABLE: u32 = 1 << 31;
/// WRPLL reference: the LCPLL's 2700 MHz.
pub const WRPLL_REF_LCPLL: u32 = 3 << 28;
/// PORT_CLK_SEL for port 0 (A) .. 4 (E).
pub const fn port_clk_sel(port: usize) -> u32 {
    0x46100 + 4 * port as u32
}
/// PORT_CLK_SEL values.
pub const PORT_CLK_LCPLL_2700: u32 = 0 << 29;
/// LCPLL 1350 MHz (HBR).
pub const PORT_CLK_LCPLL_1350: u32 = 1 << 29;
/// LCPLL 810 MHz (RBR).
pub const PORT_CLK_LCPLL_810: u32 = 2 << 29;
/// SPLL.
pub const PORT_CLK_SPLL: u32 = 3 << 29;
/// WRPLL 1 (WRPLL 2 is the next value).
pub const PORT_CLK_WRPLL1: u32 = 4 << 29;
/// No clock.
pub const PORT_CLK_NONE: u32 = 7 << 29;
/// TRANS_CLK_SEL for transcoder 0 (A) .. 2 (C).
pub const fn trans_clk_sel(t: usize) -> u32 {
    0x46140 + 4 * t as u32
}
/// TRANS_CLK_SEL: the clock of port `port` (1 = B ... 4 = E); 0 disables.
pub const fn trans_clk_port(port: usize) -> u32 {
    ((port as u32) + 1) << 29
}

// ---- transcoders (0 A, 1 B, 2 C, 3 EDP)
/// A transcoder's register base (timings).
pub const fn trans_base(t: usize) -> u32 {
    match t {
        0 => 0x60000,
        1 => 0x61000,
        2 => 0x62000,
        _ => 0x6F000,
    }
}
/// Timing registers (offsets from the transcoder's base).
pub const HTOTAL: u32 = 0x00;
/// HBLANK.
pub const HBLANK: u32 = 0x04;
/// HSYNC.
pub const HSYNC: u32 = 0x08;
/// VTOTAL.
pub const VTOTAL: u32 = 0x0C;
/// VBLANK.
pub const VBLANK: u32 = 0x10;
/// VSYNC.
pub const VSYNC: u32 = 0x14;
/// PIPESRC (on the pipe's side of the same block).
pub const PIPESRC: u32 = 0x1C;
/// DATA_M1 / N1 (DisplayPort).
pub const DATA_M1: u32 = 0x30;
/// DATA_N1.
pub const DATA_N1: u32 = 0x34;
/// LINK_M1.
pub const LINK_M1: u32 = 0x40;
/// LINK_N1.
pub const LINK_N1: u32 = 0x44;
/// TRANS_DDI_FUNC_CTL.
pub const fn ddi_func_ctl(t: usize) -> u32 {
    trans_base(t) + 0x400
}
/// TRANS_MSA_MISC.
pub const fn msa_misc(t: usize) -> u32 {
    trans_base(t) + 0x410
}
/// DDI_FUNC_CTL bits.
pub const DDI_FUNC_ENABLE: u32 = 1 << 31;
/// Port select (bits 30:28).
pub const fn ddi_func_port(port: usize) -> u32 {
    (port as u32 & 7) << 28
}
/// Mode: HDMI.
pub const DDI_MODE_HDMI: u32 = 0 << 24;
/// Mode: DVI.
pub const DDI_MODE_DVI: u32 = 1 << 24;
/// Mode: DisplayPort SST.
pub const DDI_MODE_DP_SST: u32 = 2 << 24;
/// 8 bits per colour (field 22:20 = 0).
pub const DDI_BPC_8: u32 = 0 << 20;
/// Positive vertical sync.
pub const DDI_PVSYNC: u32 = 1 << 17;
/// Positive horizontal sync.
pub const DDI_PHSYNC: u32 = 1 << 16;
/// DisplayPort width field (bits 3:1): lanes - 1 for 1, 2, 4.
pub const fn ddi_dp_width(lanes: u32) -> u32 {
    ((if lanes == 0 { 0 } else { lanes - 1 }) & 7) << 1
}
/// MSA misc: synchronous clock, 8 bpc RGB.
pub const MSA_SYNC_CLK: u32 = 1 << 0;
/// MSA misc: 8 bits per colour.
pub const MSA_8_BPC: u32 = 1 << 5;

// ---- pipes (0 A, 1 B, 2 C; the EDP transcoder's conf is at 0x7F008)
/// PIPECONF / TRANSCONF.
pub const fn pipeconf(t: usize) -> u32 {
    match t {
        0 => 0x70008,
        1 => 0x71008,
        2 => 0x72008,
        _ => 0x7F008,
    }
}
/// Enable.
pub const PIPECONF_ENABLE: u32 = 1 << 31;
/// State (running).
pub const PIPECONF_STATE: u32 = 1 << 30;
/// Frame counter.
pub const fn frmcount(p: usize) -> u32 {
    0x70040 + 0x1000 * p as u32
}
/// Scan line.
pub const fn pipedsl(p: usize) -> u32 {
    0x70000 + 0x1000 * p as u32
}

// ---- primary planes
/// DSPCNTR.
pub const fn dspcntr(p: usize) -> u32 {
    0x70180 + 0x1000 * p as u32
}
/// DSPLINOFF.
pub const fn dsplinoff(p: usize) -> u32 {
    0x70184 + 0x1000 * p as u32
}
/// DSPSTRIDE.
pub const fn dspstride(p: usize) -> u32 {
    0x70188 + 0x1000 * p as u32
}
/// DSPSURF (a write arms the update at the next vertical blank).
pub const fn dspsurf(p: usize) -> u32 {
    0x7019C + 0x1000 * p as u32
}
/// DSPTILEOFF.
pub const fn dsptileoff(p: usize) -> u32 {
    0x701A4 + 0x1000 * p as u32
}
/// DSPSURFLIVE: the surface being scanned out now.
pub const fn dspsurflive(p: usize) -> u32 {
    0x701AC + 0x1000 * p as u32
}
/// Plane enable.
pub const DSP_ENABLE: u32 = 1 << 31;
/// Pixel format field (29:26).
pub const DSP_FORMAT_MASK: u32 = 0xF << 26;
/// 32-bit BGRX 8:8:8:8 (what the firmware's framebuffer and DRM's XRGB8888 are).
pub const DSP_FORMAT_BGRX8888: u32 = 6 << 26;
/// X tiling.
pub const DSP_TILED: u32 = 1 << 10;
/// Trickle feed off.
pub const DSP_TRICKLE_FEED_DISABLE: u32 = 1 << 14;

// ---- cursors
/// CURCNTR.
pub const fn curcntr(p: usize) -> u32 {
    0x70080 + 0x1000 * p as u32
}
/// CURBASE (a write arms the update).
pub const fn curbase(p: usize) -> u32 {
    0x70084 + 0x1000 * p as u32
}
/// CURPOS.
pub const fn curpos(p: usize) -> u32 {
    0x70088 + 0x1000 * p as u32
}
/// Cursor mode: 64x64 ARGB.
pub const CUR_MODE_64_ARGB: u32 = 0x27;

// ---- DDI ports (0 A .. 4 E)
/// DDI_BUF_CTL.
pub const fn ddi_buf_ctl(port: usize) -> u32 {
    0x64000 + 0x100 * port as u32
}
/// DP_TP_CTL.
pub const fn dp_tp_ctl(port: usize) -> u32 {
    0x64040 + 0x100 * port as u32
}
/// DP_TP_STATUS.
pub const fn dp_tp_status(port: usize) -> u32 {
    0x64044 + 0x100 * port as u32
}
/// DDI buffer enable.
pub const DDI_BUF_ENABLE: u32 = 1 << 31;
/// DDI buffer idle status.
pub const DDI_BUF_IS_IDLE: u32 = 1 << 7;
/// Port A present (strap, DDI_BUF_CTL_A bit 0).
pub const DDI_A_DETECTED: u32 = 1 << 0;
/// The buffer translation select field (27:24).
pub const fn ddi_buf_trans_sel(i: u32) -> u32 {
    (i & 0xF) << 24
}
/// DDI width (lanes) field (3:1) in DDI_BUF_CTL.
pub const fn ddi_buf_width(lanes: u32) -> u32 {
    ((if lanes == 0 { 0 } else { lanes - 1 }) & 7) << 1
}
/// DP_TP_CTL enable.
pub const DP_TP_ENABLE: u32 = 1 << 31;
/// DP_TP_CTL: SST mode (bit 27 clear), enhanced framing.
pub const DP_TP_ENHANCED_FRAMING: u32 = 1 << 18;
/// Link training pattern field (10:8): pattern 1, 2, idle, normal.
pub const DP_TP_PAT1: u32 = 0 << 8;
/// Pattern 2.
pub const DP_TP_PAT2: u32 = 1 << 8;
/// Idle pattern.
pub const DP_TP_IDLE: u32 = 2 << 8;
/// Normal (pixels).
pub const DP_TP_NORMAL: u32 = 3 << 8;
/// DP_TP_STATUS: idle done.
pub const DP_TP_IDLE_DONE: u32 = 1 << 25;

// ---- south display (Lynx Point)
/// SFUSE_STRAP.
pub const SFUSE_STRAP: u32 = 0xC2014;
/// Port B, C, D detected bits.
pub const SFUSE_DDIB: u32 = 1 << 2;
/// Port C.
pub const SFUSE_DDIC: u32 = 1 << 1;
/// Port D.
pub const SFUSE_DDID: u32 = 1 << 0;
/// SDEISR / IMR / IIR / IER.
pub const SDEISR: u32 = 0xC4000;
/// SDEIMR.
pub const SDEIMR: u32 = 0xC4004;
/// SDEIIR.
pub const SDEIIR: u32 = 0xC4008;
/// SDEIER.
pub const SDEIER: u32 = 0xC400C;
/// PCH_PORT_HOTPLUG.
pub const PCH_PORT_HOTPLUG: u32 = 0xC4030;
/// Hot-plug enable bits for ports B, C, D (bit 4 of each byte).
pub const fn hotplug_enable(port: usize) -> u32 {
    1 << (4 + 8 * (port as u32 - 1))
}
/// SDE hot-plug bits (CPT/LPT layout): port B 21, C 22, D 23.
pub const fn sde_hotplug(port: usize) -> u32 {
    1 << (20 + port as u32)
}

// ---- display engine interrupts (IVB/HSW layout)
/// DEISR.
pub const DEISR: u32 = 0x44000;
/// DEIMR.
pub const DEIMR: u32 = 0x44004;
/// DEIIR.
pub const DEIIR: u32 = 0x44008;
/// DEIER.
pub const DEIER: u32 = 0x4400C;
/// Master interrupt enable.
pub const DE_MASTER: u32 = 1 << 31;
/// PCH (south) event.
pub const DE_PCH_EVENT: u32 = 1 << 28;
/// Vertical blank of pipe `p`.
pub const fn de_vblank(p: usize) -> u32 {
    1 << (5 * p as u32)
}
/// Primary plane flip done on pipe `p`.
pub const fn de_flip_done(p: usize) -> u32 {
    1 << (3 + 5 * p as u32)
}
/// Unclaimed register access (FPGA_DBG bit 31).
pub const FPGA_DBG: u32 = 0x42300;
