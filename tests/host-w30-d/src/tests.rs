//! 30-D's tests: the dark start (a monitor the firmware did not light).

use crate::dark::{self, Plan, Why};
use crate::edid::{self, Mode};
use crate::model::{self, Model, Sink};
use crate::modeset::{self, Kind};
use crate::probe::Hw;
use crate::regs::*;
use crate::resume::{self, KEEP};

/// The model with an LCPLL that locks when enabled (as host-w27-a's).
struct M(Model);

impl Hw for M {
    fn cfg_r32(&mut self, d: u8, f: u8, o: u8) -> u32 {
        self.0.cfg_r32(d, f, o)
    }
    fn mmio_r32(&mut self, off: u32) -> u32 {
        self.0.mmio_r32(off)
    }
    fn mmio_w32(&mut self, off: u32, v: u32) {
        if off == LCPLL_CTL {
            let mut v = if v & resume::LCPLL_PLL_DISABLE == 0 { v | resume::LCPLL_PLL_LOCK } else { v & !resume::LCPLL_PLL_LOCK };
            if v & resume::LCPLL_CD_SOURCE_FCLK == 0 {
                v &= !resume::LCPLL_CD_SOURCE_FCLK_DONE;
            }
            self.0.writes.push((off, v));
            self.0.regs.insert(off, v);
            return;
        }
        self.0.mmio_w32(off, v)
    }
    fn phys_r8(&mut self, pa: u64) -> Option<u8> {
        self.0.phys_r8(pa)
    }
    fn now_us(&mut self) -> u64 {
        self.0.now_us()
    }
    fn delay_us(&mut self, us: u64) {
        self.0.delay_us(us)
    }
}

fn m1080() -> Mode {
    Mode { clock: 148_500, hdisplay: 1920, hsync_start: 2008, hsync_end: 2052, htotal: 2200, vdisplay: 1080, vsync_start: 1084, vsync_end: 1089, vtotal: 1125, phsync: true, pvsync: true, preferred: true }
}

fn m720() -> Mode {
    Mode { clock: 74_250, hdisplay: 1280, hsync_start: 1390, hsync_end: 1430, htotal: 1650, vdisplay: 720, vsync_start: 725, vsync_end: 730, vtotal: 750, phsync: true, pvsync: true, preferred: false }
}

/// 3840x2160 at 30 Hz (297 MHz).
fn m4k30() -> Mode {
    Mode { clock: 297_000, hdisplay: 3840, hsync_start: 4016, hsync_end: 4104, htotal: 4400, vdisplay: 2160, vsync_start: 2168, vsync_end: 2178, vtotal: 2250, phsync: true, pvsync: true, preferred: false }
}

/// An EDID with these detailed timings (the first preferred), established 1024x768, and a
/// monitor name.
fn edid_with(modes: &[Mode], name: &str) -> Vec<u8> {
    let mut e = model::edid(0, 1);
    for (i, m) in modes.iter().take(3).enumerate() {
        e[54 + 18 * i..72 + 18 * i].copy_from_slice(&edid::descriptor(m));
    }
    let d = 54 + 18 * 3;
    e[d..d + 18].copy_from_slice(&[0; 18]);
    e[d + 3] = 0xFC;
    let n = name.as_bytes();
    e[d + 5..d + 5 + n.len()].copy_from_slice(n);
    e[d + 5 + n.len()] = b'\n';
    e[36] |= 0x08; // established: 1024x768 at 60 Hz
    e[127] = 0;
    let sum = e.iter().take(127).fold(0u8, |a, x| a.wrapping_add(*x));
    e[127] = 0u8.wrapping_sub(sum);
    assert!(edid::valid(&e));
    e
}

/// The NUC's monitor (Smart M50C) on port C's DDC (GMBUS pin 4).
fn nuc_monitor(m: &mut Model) {
    m.ddc.insert(4, edid_with(&[m1080(), m720()], "Smart M50C"));
    m.regs.insert(SDEISR, sde_hotplug(2));
}

#[test]
fn the_preferred_mode_is_chosen_without_a_firmware_framebuffer() {
    let e = edid_with(&[m1080(), m720()], "M");
    let m = dark::choose(&e, Kind::Hdmi, &[0; 16], 300_000, None).unwrap();
    assert!(m.same_timing(&m1080()), "{:?}", m);
}

#[test]
fn a_preferred_mode_below_50_hz_gives_way_to_the_largest_one_at_60() {
    let e = edid_with(&[m4k30(), m1080(), m720()], "4K");
    let m = dark::choose(&e, Kind::Hdmi, &[0; 16], 300_000, None).unwrap();
    assert!(m.same_timing(&m1080()), "{:?}", m);
    // the adapter's limit leaves out what it cannot pass
    let m = dark::choose(&e, Kind::Hdmi, &[0; 16], 100_000, None).unwrap();
    assert!(m.same_timing(&m720()), "{:?}", m);
}

#[test]
fn with_a_firmware_framebuffer_its_size_is_chosen_or_the_largest_that_fits() {
    let e = edid_with(&[m1080(), m720()], "M");
    let m = dark::choose(&e, Kind::Hdmi, &[0; 16], 300_000, Some((1024, 768))).unwrap();
    assert_eq!((m.hdisplay, m.vdisplay), (1024, 768), "the established timing of the framebuffer's size");
    let m = dark::choose(&e, Kind::Hdmi, &[0; 16], 300_000, Some((1600, 900))).unwrap();
    assert_eq!((m.hdisplay, m.vdisplay), (1280, 720), "the largest inside 1600x900");
    assert!(dark::choose(&e, Kind::Hdmi, &[0; 16], 300_000, Some((640, 400))).is_none());
    assert!(dark::choose(&[0; 128], Kind::Hdmi, &[0; 16], 300_000, None).is_none(), "no EDID, no mode");
}

#[test]
fn the_framebuffer_layout_and_the_show_word() {
    assert_eq!(dark::fb_layout(&m1080()), (7680, 7680 * 1080));
    let mut m = m720();
    m.hdisplay = 1366;
    let (stride, bytes) = dark::fb_layout(&m);
    assert_eq!(stride, 5504, "a multiple of 64 bytes");
    assert_eq!(bytes % 4096, 0);
    assert!(bytes >= 5504 * 720);
    let w = dark::show_arg(&m1080(), 7680);
    assert_eq!((w & 0xFFFF, w >> 16 & 0xFFFF, w >> 32), (1920, 1080, 1920));
}

#[test]
fn the_watermarks_match_the_nuc_firmware_at_1080p() {
    assert_eq!(dark::wm0(&m1080()), dark::FW_WM0_1080P);
    assert_eq!(dark::wm0(&m720()) >> 16, 60);
    assert_eq!(dark::wm0(&m4k30()) >> 16, 127, "at most the field");
    // 2200 pixels at 148.5 MHz: 14.8 us = 119 eighths; at a 450 MHz CDCLK 39
    assert_eq!(dark::linetime(&m1080(), 450_000), 39 << 16 | 119);
    assert_eq!(dark::cdclk_khz(0), 450_000);
    assert_eq!(dark::cdclk_khz(2 << 26), 337_500);
}

#[test]
fn the_snapshot_gets_watermarks_only_where_the_firmware_left_0() {
    let mut m = Model::new();
    let mut s = resume::snapshot(&mut m, false);
    let filled = dark::fill_snapshot(&mut s, &m1080(), 0);
    assert_eq!(filled.len(), 2, "{:?}", filled);
    let wm = KEEP.iter().position(|k| k.0 == dark::WM0_PIPE_A).unwrap();
    let lt = KEEP.iter().position(|k| k.0 == dark::WM_LINETIME_A).unwrap();
    assert_eq!(s.keep[wm], 0x0078_3818);
    assert_eq!(s.keep[lt], 39 << 16 | 119);
    // the firmware's own values stay
    m.regs.insert(dark::WM0_PIPE_A, 0x0010_1010);
    let mut s = resume::snapshot(&mut m, false);
    let filled = dark::fill_snapshot(&mut s, &m1080(), 0);
    assert_eq!(filled.len(), 1);
    assert_eq!(s.keep[wm], 0x0010_1010);
}

#[test]
fn a_line_up_at_the_start_is_tried_at_once_and_a_late_one_after_the_debounce() {
    let mut p = Plan::new(1_000_000, 1 << 2);
    assert_eq!(p.tick(1_000_000, 1 << 2, &[1, 2, 3]), vec![(1, Why::Probe), (2, Why::HotPlug), (3, Why::Probe)]);
    // nothing new until the next probe round
    assert!(p.tick(1_050_000, 1 << 2, &[1, 2, 3]).iter().all(|(_, w)| *w == Why::HotPlug));
    let mut p = Plan::new(0, 0);
    let _ = p.tick(0, 0, &[2]);
    // port C comes up at 5 s (the KVM switched to us)
    assert!(p.tick(5_000_000, 1 << 2, &[2]).is_empty(), "not before the debounce");
    assert!(p.tick(5_000_000 + dark::DEBOUNCE_US - 1, 1 << 2, &[2]).is_empty());
    assert_eq!(p.tick(5_000_000 + dark::DEBOUNCE_US, 1 << 2, &[2]), vec![(2, Why::HotPlug)]);
}

#[test]
fn failed_tries_back_off_and_a_new_edge_starts_over() {
    let mut p = Plan::new(0, 1 << 2);
    assert_eq!(p.tick(0, 1 << 2, &[2]), vec![(2, Why::HotPlug)]);
    p.failed(0, 2, Why::HotPlug);
    assert!(p.tick(1_000_000, 1 << 2, &[2]).is_empty(), "2 s after the first failure");
    assert_eq!(p.tick(2_000_000, 1 << 2, &[2]), vec![(2, Why::HotPlug)]);
    p.failed(2_000_000, 2, Why::HotPlug);
    assert!(p.tick(6_000_000, 1 << 2, &[2]).is_empty(), "5 s after the second");
    assert_eq!(p.tick(7_000_000, 1 << 2, &[2]), vec![(2, Why::HotPlug)]);
    for k in 0..10 {
        p.failed(7_000_000 + k, 2, Why::HotPlug);
    }
    assert_eq!(p.fails[2], 12);
    // unplugged and plugged again: at once after the debounce
    let _ = p.tick(8_000_000, 0, &[2]);
    let _ = p.tick(9_000_000, 1 << 2, &[2]);
    assert_eq!(p.tick(9_000_000 + dark::DEBOUNCE_US, 1 << 2, &[2]), vec![(2, Why::HotPlug)]);
    assert_eq!(p.fails[2], 0);
}

#[test]
fn ports_whose_line_is_down_are_probed_every_ten_seconds() {
    let mut p = Plan::new(0, 0);
    assert_eq!(p.tick(0, 0, &[2, 3]), vec![(2, Why::Probe), (3, Why::Probe)]);
    p.failed(0, 2, Why::Probe);
    assert!(p.tick(dark::PROBE_US - 1, 0, &[2, 3]).is_empty());
    assert_eq!(p.tick(dark::PROBE_US, 0, &[2, 3]).len(), 2);
}

#[test]
fn the_fused_ports_are_the_candidates() {
    assert_eq!(dark::ports(0), vec![1, 2, 3]);
    assert_eq!(dark::ports(SFUSE_DDIC | SFUSE_DDID), vec![2, 3]);
}

#[test]
fn hdmi_without_a_sink_on_aux_and_displayport_with_one() {
    let mut m = Model::new();
    assert_eq!(dark::detect(&mut m, 2).0, Kind::Hdmi);
    let mut s = Sink::default();
    s.dpcd.insert(0, 0x12);
    s.dpcd.insert(1, 0x0A);
    s.dpcd.insert(2, 0x84);
    m.sinks.insert(0xE4310, s);
    let (k, d) = dark::detect(&mut m, 3);
    assert_eq!(k, Kind::Dp);
    assert_eq!(d[0], 0x12);
    // port B is the HDMI socket: never asked on AUX
    assert_eq!(dark::detect(&mut m, 1).0, Kind::Hdmi);
}

#[test]
fn the_framebuffer_is_mapped_at_graphics_address_0() {
    let mut m = Model::new();
    dark::map_at_zero(&mut m, 0x1_2345_6000, 3 * 4096);
    assert_eq!(m.reg(GTT_OFFSET), crate::gtt::pte(0x1_2345_6000));
    assert_eq!(m.reg(GTT_OFFSET + 8), crate::gtt::pte(0x1_2345_8000));
    assert_eq!(m.reg(GTT_OFFSET + 12), 0);
}

/// A display the firmware never touched (everything 0 but the LCPLL's lock, as the BIOS
/// leaves it), the NUC's monitor on port C.
fn cold_nuc() -> M {
    let mut m = M(Model::new());
    m.0.regs.insert(LCPLL_CTL, resume::LCPLL_PLL_LOCK);
    nuc_monitor(&mut m.0);
    m.0.running_counters = vec![0];
    m
}

#[test]
fn a_cold_display_is_lit_with_the_monitors_mode() {
    let mut m = cold_nuc();
    let mut log = Vec::new();
    resume::hot_plug(&mut m, &mut log);
    let mut snap = resume::snapshot(&mut m, false);
    let (kind, dpcd) = dark::detect(&mut m, 2);
    let e = dark::read_edid(&mut m, 2, kind);
    assert_eq!(edid::name(&e), Some("Smart M50C"));
    let mode = dark::choose(&e, kind, &dpcd, 300_000, None).unwrap();
    let (stride, bytes) = dark::fb_layout(&mode);
    dark::map_at_zero(&mut m, 0x8000_0000, bytes);
    let filled = dark::fill_snapshot(&mut snap, &mode, m.mmio_r32(LCPLL_CTL));
    assert!(!filled.is_empty());
    let t = dark::target(&mut m, 2, kind, dpcd, mode, 0, stride);
    let mut lines = Vec::new();
    let out = dark::light(&mut m, &snap, t, "monitor on", &mut |l| lines.push(String::from(l)), &mut |_| {});
    assert!(out.pipeline, "{:?}\n{}", out, lines.join("\n"));
    assert!(out.ok, "the PRM's buffer translations read back");
    // what runs now is what a takeover reads
    let c = modeset::read_state(&mut m).expect("a pipeline");
    assert_eq!((c.trans, c.pipe, c.port, c.kind), (0, 0, 2, Kind::Hdmi));
    assert_eq!((c.mode.hdisplay, c.mode.vdisplay, c.mode.htotal), (1920, 1080, 2200));
    assert!(c.mode.clock.abs_diff(148_500) < 150, "{}", c.mode.clock);
    assert_eq!((c.surface, c.stride), (0, 7680));
    assert!(c.plane_ctl & DSP_ENABLE != 0);
    // the cold set-up: power well, VGA plane off, watermarks, the PRM's buffer
    // translations for C, hot plug on
    assert!(m.0.reg(PWR_WELL_DRIVER) & PWR_WELL_STATE != 0);
    assert!(m.0.reg(resume::VGACNTRL) & resume::VGA_DISP_DISABLE != 0);
    assert_eq!(m.0.reg(dark::WM0_PIPE_A), 0x0078_3818);
    assert_eq!(m.0.reg(resume::ddi_buf_trans(2)), resume::DEFAULT_BUF_TRANS[0]);
    assert!(m.0.reg(PCH_PORT_HOTPLUG) & hotplug_enable(2) != 0);
    assert!(lines.iter().any(|l| l.starts_with("monitor on (try 1): resume step 8 mode set")), "{}", lines.join("\n"));
}

#[test]
fn a_type_2_adapter_with_its_output_off_is_turned_on() {
    // (the model's GMBUS answers only address 0x50: a type 1 adapter or a plain cable, as
    // for the NUC's port C in the model; the step is logged)
    let mut m = cold_nuc();
    let snap = resume::snapshot(&mut m, false);
    let t = dark::target(&mut m, 2, Kind::Hdmi, [0; 16], m1080(), 0, 7680);
    let mut lines = Vec::new();
    let _ = dark::light(&mut m, &snap, t, "monitor on", &mut |l| lines.push(String::from(l)), &mut |_| {});
    assert!(lines.iter().any(|l| l.contains("step 7 DP++ adapter")), "{}", lines.join("\n"));
}

#[test]
fn a_pipe_that_does_not_run_fails_the_light_up() {
    let mut m = cold_nuc();
    m.0.running_counters.clear(); // the frame counter stands
    let snap = resume::snapshot(&mut m, false);
    let t = dark::target(&mut m, 2, Kind::Hdmi, [0; 16], m1080(), 0, 7680);
    let out = dark::light(&mut m, &snap, t, "monitor on", &mut |_| {}, &mut |_| {});
    assert!(!out.pipeline);
    assert_eq!(out.tries, 2, "one more try");
}

#[test]
fn the_evidence_line_names_each_port_and_its_edid() {
    let mut m = cold_nuc();
    let l = dark::evidence(&mut m, &[1, 2, 3]);
    assert!(l.contains("C Hdmi EDID 128 bytes (Smart M50C)"), "{}", l);
    assert!(l.contains("B Hdmi EDID none"), "{}", l);
    assert!(l.contains("monitors on ports 010"), "{}", l);
    assert!(m.0.writes.iter().all(|(off, _)| !(0x60000..0x80000).contains(off)), "the evidence touches no pipeline register");
}
