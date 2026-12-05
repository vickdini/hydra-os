//! The Intel driver's pure parts: EDID modes, WRPLL dividers, GTT entries and space,
//! DisplayPort link choice, M/N and training, the mode set against the register model.

use crate::dp::{self, Link, Pattern};
use crate::edid::{self, Mode};
use crate::gtt;
use crate::model::*;
use crate::modeset::{self, Kind, Target};
use crate::regs::*;
use crate::wrpll;

fn m1080() -> Mode {
    edid::dmt(1920, 1080, 60).unwrap()
}

/// An EDID with `dtd` as its first detailed timing, established 1024x768@60, standard
/// 1280x1024@60, a name, and a CTA block with one more detailed timing (1280x720).
fn edid_with(dtd: &Mode) -> Vec<u8> {
    let mut e = vec![0u8; 256];
    e[..8].copy_from_slice(&[0, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0]);
    e[18] = 1;
    e[19] = 4;
    e[36] = 0x08;
    for i in 0..8 {
        e[38 + 2 * i] = 1;
        e[39 + 2 * i] = 1;
    }
    e[38] = (1280 / 8 - 31) as u8;
    e[39] = 0x80; // 5:4, 60 Hz
    e[54..72].copy_from_slice(&edid::descriptor(dtd));
    let name = [0, 0, 0, 0xFC, 0, b'T', b'E', b'S', b'T', b' ', b'M', b'O', b'N', b'\n', b' ', b' ', b' ', b' '];
    e[72..90].copy_from_slice(&name);
    e[126] = 1;
    let s = e[..127].iter().fold(0u8, |a, x| a.wrapping_add(*x));
    e[127] = 0u8.wrapping_sub(s);
    let b = &mut e[128..];
    b[0] = 2;
    b[1] = 3;
    b[2] = 4;
    b[4..22].copy_from_slice(&edid::descriptor(&edid::dmt(1280, 720, 60).unwrap()));
    let s = b[..127].iter().fold(0u8, |a, x| a.wrapping_add(*x));
    b[127] = 0u8.wrapping_sub(s);
    e
}

#[test]
fn edid_modes_preferred_first() {
    let e = edid_with(&m1080());
    assert!(edid::valid(&e));
    let ms = edid::modes(&e, 300_000);
    assert!(ms[0].preferred && ms[0].same_timing(&m1080()), "{:?}", ms[0]);
    assert_eq!(ms[0].refresh_mhz(), 60_000);
    let sizes: Vec<(u16, u16)> = ms.iter().map(|m| (m.hdisplay, m.vdisplay)).collect();
    assert!(sizes.contains(&(1280, 720)), "CTA detailed timing: {:?}", sizes);
    assert!(sizes.contains(&(1024, 768)), "established: {:?}", sizes);
    assert!(sizes.contains(&(1280, 1024)), "standard: {:?}", sizes);
    assert_eq!(ms.iter().filter(|m| m.preferred).count(), 1);
    assert_eq!(edid::name(&e), Some("TEST MON"));
    // a clock limit drops the 1080p mode
    assert!(edid::modes(&e, 120_000).iter().all(|m| m.clock <= 120_000));
}

#[test]
fn edid_descriptor_round_trip_and_bad_input() {
    for d in edid::DMT {
        let mut m = edid::dmt(d.0, d.1, d.2).unwrap();
        m.clock = m.clock / 10 * 10; // EDID clocks are in 10 kHz steps
        let back = edid::detailed(&edid::descriptor(&m)).unwrap();
        assert!(back.same_timing(&m), "{:?} vs {:?}", back, m);
    }
    assert!(edid::modes(&[0u8; 128], 1 << 30).is_empty());
    let mut e = edid_with(&m1080());
    e[60] ^= 0xFF;
    assert!(!edid::valid(&e), "checksum");
}

#[test]
fn wrpll_common_clocks() {
    // 148.5 MHz: VCO 2970 = 2700 * 22 / 20, / (5 * 4): exact
    let (d, ppm) = wrpll::calc(148_500, 0).unwrap();
    assert_eq!(ppm, 0);
    assert_eq!(d.clock_hz(), 148_500_000);
    assert!((2_400_000..=4_800_000).contains(&d.vco_khz()));
    for khz in [25_175u32, 27_000, 40_000, 65_000, 74_250, 83_500, 85_500, 106_500, 108_000, 146_250, 148_500, 241_500, 297_000] {
        let (d, ppm) = wrpll::calc(khz, 5000).unwrap_or_else(|| panic!("no dividers for {}", khz));
        assert!(ppm < 1000, "{} kHz: {} ppm", khz, ppm);
        assert!(d.p % 2 == 0 && (2..=64).contains(&d.p));
        assert!((2_400_000..=4_800_000).contains(&d.vco_khz()), "{} kHz vco {}", khz, d.vco_khz());
        let refdiv = 2 * wrpll::REF_KHZ / d.r2 as u64;
        assert!((48_000..=400_000).contains(&refdiv), "{} kHz ref/r {}", khz, refdiv);
        assert_eq!(wrpll::Dividers::from_ctl(d.ctl()), d);
        assert_eq!(d.ctl() & WRPLL_ENABLE, WRPLL_ENABLE);
    }
    assert!(wrpll::calc(1_000, 5000).is_none(), "below the PLL's range");
}

#[test]
fn gtt_entries_and_space() {
    for pa in [0x1000u64, 0xBB80_0000, 0x4_2345_6000, 0x7F_FFFF_F000] {
        assert_eq!(gtt::pte_addr(gtt::pte(pa)), Some(pa));
        assert_eq!(gtt::pte(pa) & 0xE, 0, "uncached");
    }
    assert_eq!(gtt::pte_addr(0), None);
    let mut s = gtt::Space::new(0x1000_0000, 0x1100_0000);
    let total = s.available();
    let a = s.alloc(8_294_400, 0x4_0000).unwrap();
    assert_eq!(a % 0x4_0000, 0);
    let b = s.alloc(16384, 4096).unwrap();
    assert!(b >= a + 8_294_400 || b + 16384 <= a);
    assert!(s.alloc(32 << 20, 4096).is_none(), "too big");
    s.free(a, 8_294_400);
    s.free(b, 16384);
    assert_eq!(s.available(), total, "merged back");
    assert_eq!(s.alloc(total, 4096), Some(0x1000_0000));
}

#[test]
fn dp_link_choice_and_m_n() {
    // 4 lanes HBR2-capable sink: 1080p60 fits RBR x4
    let caps = [0x12, 0x14, 0x84];
    let c = dp::choose(&caps, 148_500, 24).unwrap();
    assert_eq!((c.rate, c.lanes, c.enhanced), (0x06, 4, true));
    assert_eq!(c.port_clock(), PORT_CLK_LCPLL_810);
    // 2 lanes only: HBR x2
    let c2 = dp::choose(&[0x11, 0x0A, 0x02], 148_500, 24).unwrap();
    assert_eq!((c2.rate, c2.lanes), (0x0A, 2));
    // 4K60 does not fit a 2-lane HBR sink
    assert!(dp::choose(&[0x11, 0x0A, 0x02], 533_250, 24).is_none());
    let (dm, dn, lm, ln) = dp::m_n(148_500, 24, &c);
    assert_eq!(dn, 0x80_0000);
    assert_eq!(ln, 0x80_0000);
    assert_eq!(dm >> 25, 63, "TU 64");
    // data M/N = 148500*24 / (162000*4*8), link M/N = 148500/162000
    assert_eq!((dm & 0xFF_FFFF) as u64, 148_500u64 * 24 * 0x80_0000 / (162_000 * 32));
    assert_eq!(lm as u64, 148_500u64 * 0x80_0000 / 162_000);
}

/// A sink that wants swing `need_v` / pre-emphasis `need_p` before its clocks recover, and
/// equalises `eq_after` rounds later.
struct Sink {
    lanes: u32,
    need_v: u8,
    need_p: u8,
    eq_after: u32,
    v: u8,
    p: u8,
    pattern: u8,
    eq_rounds: u32,
    source: Vec<(Pattern, u32)>,
    fail_eq: bool,
}

impl Link for Sink {
    fn set_source(&mut self, p: Pattern, index: u32) {
        self.source.push((p, index));
    }
    fn dpcd_write(&mut self, addr: u32, b: &[u8]) -> Result<(), ()> {
        match addr {
            0x102 => {
                self.pattern = b[0] & 3;
                if b.len() > 1 {
                    self.v = b[1] & 3;
                    self.p = (b[1] >> 3) & 3;
                }
            }
            0x103 => {
                self.v = b[0] & 3;
                self.p = (b[0] >> 3) & 3;
            }
            _ => {}
        }
        Ok(())
    }
    fn dpcd_read(&mut self, addr: u32, b: &mut [u8]) -> Result<(), ()> {
        assert_eq!(addr, 0x202);
        let cr = self.v >= self.need_v && self.p >= self.need_p;
        let mut lane = if cr { 1u8 } else { 0 };
        if self.pattern == 2 {
            self.eq_rounds += 1;
            if cr && self.eq_rounds > self.eq_after && !self.fail_eq {
                lane |= 6;
            }
        }
        let l2 = lane | lane << 4;
        b[0] = l2;
        b[1] = if self.lanes > 2 { l2 } else { 0 };
        b[2] = if lane & 7 == 7 { 1 } else { 0 };
        b[3] = 0;
        let req = self.need_v | self.need_p << 2;
        b[4] = req | req << 4;
        b[5] = req | req << 4;
        Ok(())
    }
    fn delay_us(&mut self, _: u64) {}
}

fn sink(need_v: u8, need_p: u8) -> Sink {
    Sink { lanes: 4, need_v, need_p, eq_after: 1, v: 0, p: 0, pattern: 0, eq_rounds: 0, source: vec![], fail_eq: false }
}

#[test]
fn dp_training_follows_the_sink() {
    let cfg = dp::choose(&[0x12, 0x14, 0x84], 148_500, 24).unwrap();
    let mut s = sink(1, 1);
    let t = dp::train(&mut s, &cfg, 400).unwrap();
    assert_eq!((t.swing, t.preemph), (1, 1));
    assert_eq!(t.cr_rounds, 2);
    assert_eq!(s.source.last().unwrap().0, Pattern::Idle);
    assert!(s.source.iter().any(|(p, i)| *p == Pattern::Two && *i == dp::drive_index(1, 1)));
    assert_eq!(s.pattern, 0, "training off at the end");
    // an easy sink trains at once
    let mut s = sink(0, 0);
    assert_eq!(dp::train(&mut s, &cfg, 400).unwrap().cr_rounds, 1);
    // a sink that never equalises
    let mut s = sink(0, 0);
    s.fail_eq = true;
    assert_eq!(dp::train(&mut s, &cfg, 400), Err(dp::TrainErr::Equalisation));
    // a sink that wants more than the buffer gives: swing 3 -> capped at 2, gives up
    let mut s = sink(3, 0);
    assert_eq!(dp::train(&mut s, &cfg, 400), Err(dp::TrainErr::ClockRecovery));
}

#[test]
fn drive_levels_map_to_the_buffer_table() {
    assert_eq!(dp::drive_index(0, 0), 0);
    assert_eq!(dp::drive_index(0, 3), 3);
    assert_eq!(dp::drive_index(1, 2), 6);
    assert_eq!(dp::drive_index(2, 1), 8);
    assert_eq!(dp::drive_index(2, 3), 8, "capped");
}

#[test]
fn timing_registers_round_trip() {
    let m = m1080();
    let (r, src) = modeset::timing_regs(&m);
    assert_eq!(r[0], (2199 << 16) | 1919);
    assert_eq!(r[2], (2051 << 16) | 2007);
    assert_eq!(src, (1919 << 16) | 1079);
    let mut back = modeset::mode_from_regs(&r);
    back.clock = m.clock;
    back.phsync = m.phsync;
    back.pvsync = m.pvsync;
    assert!(back.same_timing(&m));
    assert_eq!(modeset::cursor_pos(-5, 7), 7 << 16 | 0x8005);
}

/// The firmware's state as GOP leaves HDMI on port B: WRPLL 1 at 148.5 MHz, transcoder A,
/// pipe A, plane at surface 0, 1080p.
fn firmware_hdmi(m: &mut Model) {
    let (d, _) = wrpll::calc(148_500, 0).unwrap();
    m.regs.insert(WRPLL_CTL[0], d.ctl());
    m.regs.insert(port_clk_sel(1), PORT_CLK_WRPLL1);
    m.regs.insert(trans_clk_sel(0), trans_clk_port(1));
    let (r, src) = modeset::timing_regs(&m1080());
    for (i, off) in [HTOTAL, HBLANK, HSYNC, VTOTAL, VBLANK, VSYNC].iter().enumerate() {
        m.regs.insert(0x60000 + off, r[i]);
    }
    m.regs.insert(0x6001C, src);
    m.regs.insert(ddi_func_ctl(0), DDI_FUNC_ENABLE | ddi_func_port(1) | DDI_MODE_HDMI | DDI_PHSYNC | DDI_PVSYNC);
    m.regs.insert(pipeconf(0), PIPECONF_ENABLE | PIPECONF_STATE);
    m.regs.insert(ddi_buf_ctl(1), DDI_BUF_ENABLE);
    m.regs.insert(dspcntr(0), DSP_ENABLE | DSP_FORMAT_BGRX8888);
    m.regs.insert(dspstride(0), 7680);
    m.regs.insert(dspsurf(0), 0);
}

#[test]
fn read_state_of_the_firmware_hdmi_pipeline() {
    let mut m = Model::new();
    firmware_hdmi(&mut m);
    let c = modeset::read_state(&mut m).unwrap();
    assert_eq!((c.trans, c.pipe, c.port, c.kind), (0, 0, 1, Kind::Hdmi));
    assert!(c.mode.same_timing(&m1080()), "{:?}", c.mode);
    assert_eq!(c.stride, 7680);
    assert!(m.writes.is_empty(), "reading writes nothing");
    assert!(modeset::read_state(&mut Model::new()).is_none());
}

#[test]
fn hdmi_modeset_off_and_on_again() {
    let mut m = Model::new();
    firmware_hdmi(&mut m);
    let c = modeset::read_state(&mut m).unwrap();
    modeset::disable(&mut m, &c).unwrap();
    assert_eq!(m.reg(pipeconf(0)) & PIPECONF_ENABLE, 0);
    assert_eq!(m.reg(ddi_func_ctl(0)) & DDI_FUNC_ENABLE, 0);
    assert_eq!(m.reg(port_clk_sel(1)), PORT_CLK_NONE);
    assert_eq!(m.reg(WRPLL_CTL[0]) & WRPLL_ENABLE, 0);
    assert_eq!(m.reg(dspcntr(0)) & DSP_ENABLE, 0);
    // order: plane before pipe before function before buffer before clocks
    let pos = |off: u32| m.writes.iter().position(|w| w.0 == off).unwrap();
    assert!(pos(dspcntr(0)) < pos(pipeconf(0)));
    assert!(pos(pipeconf(0)) < pos(ddi_func_ctl(0)));
    assert!(pos(ddi_func_ctl(0)) < pos(ddi_buf_ctl(1)));
    assert!(pos(ddi_buf_ctl(1)) < pos(port_clk_sel(1)));
    m.writes.clear();
    let mode = edid::dmt(1280, 720, 60).unwrap();
    let t = Target { port: 2, kind: Kind::Hdmi, mode, surface: 0x1000_0000, stride: 5120, aux: None, dpcd: [0; 16], hdmi_buf: 0 };
    assert_eq!(modeset::enable(&mut m, &t), Ok(None));
    let c2 = modeset::read_state(&mut m).unwrap();
    assert_eq!((c2.port, c2.kind), (2, Kind::Hdmi));
    assert!(c2.mode.same_timing(&mode), "{:?}", c2.mode);
    assert_eq!(c2.mode.clock, 74_250);
    assert_eq!(m.reg(dspsurf(0)), 0x1000_0000);
    assert_eq!(m.reg(trans_clk_sel(0)), trans_clk_port(2));
    let pos = |off: u32| m.writes.iter().position(|w| w.0 == off).unwrap();
    assert!(pos(WRPLL_CTL[0]) < pos(port_clk_sel(2)));
    assert!(pos(port_clk_sel(2)) < pos(ddi_buf_ctl(2)));
    assert!(pos(ddi_func_ctl(0)) < pos(pipeconf(0)));
    assert!(pos(pipeconf(0)) < pos(dspsurf(0)));
}

#[test]
fn dp_modeset_trains_over_aux() {
    let mut m = Model::new();
    let mut s = Sink2::default();
    s.dpcd.insert(0, 0x12);
    s.dpcd.insert(1, 0x0A);
    s.dpcd.insert(2, 0x82);
    // the sink is happy at once: lanes 0/1 CR+EQ+lock, aligned
    s.dpcd.insert(0x202, 0x77);
    s.dpcd.insert(0x204, 0x01);
    m.sinks.insert(0xE4210, s);
    let mut caps = [0u8; 16];
    crate::probe::dpcd_read(&mut m, 0xE4210, crate::probe::AUX_DIV_PCH, 0, &mut caps).unwrap();
    let t = Target {
        port: 2,
        kind: Kind::Dp,
        mode: m1080(),
        surface: 0x1000_0000,
        stride: 7680,
        aux: Some(modeset::Aux { ctl: 0xE4210, div: crate::probe::AUX_DIV_PCH }),
        dpcd: caps,
        hdmi_buf: 0,
    };
    let link = modeset::enable(&mut m, &t).unwrap().unwrap();
    assert_eq!((link.rate, link.lanes), (0x0A, 2));
    let sink = &m.sinks[&0xE4210];
    assert!(sink.writes.iter().any(|(a, b)| *a == 0x100 && b[..2] == [0x0A, 0x82]), "{:?}", sink.writes);
    assert_eq!(sink.dpcd[&0x102], 0, "training pattern off");
    assert_eq!(m.reg(dp_tp_ctl(2)) & (7 << 8), DP_TP_NORMAL);
    assert_eq!(m.reg(port_clk_sel(2)), PORT_CLK_LCPLL_1350);
    let c = modeset::read_state(&mut m).unwrap();
    assert_eq!((c.kind, c.lanes, c.mode.clock), (Kind::Dp, 2, 148_500));
}

type Sink2 = crate::model::Sink;

#[test]
fn power_well_and_flip() {
    let mut m = Model::new();
    assert!(modeset::power_well_on(&mut m));
    assert_eq!(m.reg(PWR_WELL_DRIVER) & PWR_WELL_STATE, PWR_WELL_STATE);
    m.regs.insert(dspcntr(0), DSP_ENABLE | DSP_TILED | (2 << 26));
    modeset::flip(&mut m, 0, 0x2000_0000, 7680);
    assert_eq!(m.reg(dspcntr(0)), DSP_ENABLE | DSP_FORMAT_BGRX8888);
    assert_eq!(m.writes.last().unwrap(), &(dspsurf(0), 0x2000_0000), "the surface last");
    assert!(!modeset::flip_done(&mut m, 0, 0x2000_0000));
    m.regs.insert(dspsurflive(0), 0x2000_0000);
    assert!(modeset::flip_done(&mut m, 0, 0x2000_0000));
    modeset::cursor(&mut m, 0, 0x3000_0000, 10, -3);
    assert_eq!(m.reg(curcntr(0)), CUR_MODE_64_ARGB);
    assert_eq!(m.reg(curpos(0)), 0x8003 << 16 | 10);
    assert_eq!(m.writes.last().unwrap().0, curbase(0));
    modeset::cursor(&mut m, 0, 0, 0, 0);
    assert_eq!(m.reg(curcntr(0)), 0);
}

// ---- run 3: restarts, DP++ adapters, DisplayPort sinks ----

#[test]
fn a_restarted_driver_keeps_the_shown_range_out_of_use() {
    let mut s = gtt::Space::new(256 << 20, 2 << 30);
    let shown = (256 << 20) + (8 << 20);
    assert!(s.take(shown, 8_294_400 + 4096));
    // Allocations go around it
    for _ in 0..4 {
        let a = s.alloc(8 << 20, 256 << 10).unwrap();
        assert!(a + (8 << 20) <= shown || a >= shown + 8_294_400 + 4096, "{:#x}", a);
    }
    // Not twice; given back it is free again
    assert!(!s.take(shown, 4096));
    s.free(shown, 8_294_400 + 4096);
    assert!(s.take(shown, 4096));
}

#[test]
fn dual_mode_adapters_limit_hdmi() {
    // Nothing at 0x40 (the NUC's run 2: a passive cable): type 1, 165 MHz
    assert_eq!(dp::dual_mode(None), dp::DualMode { type2: false, max_tmds_khz: 165_000 });
    let mut id = [0xFFu8; 32];
    assert_eq!(dp::dual_mode(Some(&id)).max_tmds_khz, 165_000);
    id[..16].copy_from_slice(b"DP-HDMI ADAPTOR\x04");
    id[0x10] = 0xA0;
    id[0x1D] = 120; // 300 MHz
    assert_eq!(dp::dual_mode(Some(&id)), dp::DualMode { type2: true, max_tmds_khz: 300_000 });
    id[0x10] = 0x00; // type 1 with the ID string
    assert_eq!(dp::dual_mode(Some(&id)).max_tmds_khz, 165_000);
}

#[test]
fn dp_sinks_are_described_and_their_link_checked() {
    let mut c = [0u8; 16];
    c[0] = 0x12;
    c[1] = 0x14;
    c[2] = 0x84;
    assert_eq!(dp::describe(&c), "DPCD 1.2, 5.4 Gb/s x 4 lanes, a DisplayPort monitor");
    c[5] = 0x01 | 2 << 1;
    assert!(dp::describe(&c).ends_with("branch device (converter to DVI/HDMI)"));
    assert!(dp::link_ok(&[0x77, 0x77, 0x01], 4));
    assert!(dp::link_ok(&[0x77, 0x00, 0x01], 2));
    assert!(!dp::link_ok(&[0x77, 0x00, 0x01], 4));
    assert!(!dp::link_ok(&[0x17, 0x77, 0x01], 4)); // lane 1 lost equalisation
    assert!(!dp::link_ok(&[0x77, 0x77, 0x00], 4)); // not aligned
}

#[test]
fn cursor_positions_never_overflow() {
    assert_eq!(modeset::cursor_pos(i32::MIN, 5), 5 << 16 | 0x8000);
    assert_eq!(modeset::cursor_pos(-3, -1), (0x8000 | 1) << 16 | 0x8000 | 3);
}
