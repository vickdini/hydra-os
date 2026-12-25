//! 27-A's tests: the display bring-up after S3, the hot plug watch, the sleep test words.

use crate::acpi_s5::*;
use crate::edid::Mode;
use crate::model::Model;
use crate::modeset::{self, Kind, Target};
use crate::probe::Hw;
use crate::regs::*;
use crate::resume::{self, Snapshot, BUF_TRANS_DWORDS, KEEP};
use crate::watch::{self, Action, Verdict, Watch};
use crate::wrpll;

/// The model with an LCPLL that locks when enabled and switches its CDCLK source at once.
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

/// The NUC's cold start: GOP drives HDMI on port C (a DP++ socket) with 1080p, and has set
/// up what a mode set does not write.
fn firmware_nuc(m: &mut Model) {
    let (d, _) = wrpll::calc(148_500, 0).unwrap();
    m.regs.insert(LCPLL_CTL, resume::LCPLL_PLL_LOCK);
    m.regs.insert(PWR_WELL_BIOS, PWR_WELL_REQ | PWR_WELL_STATE);
    m.regs.insert(WRPLL_CTL[0], d.ctl());
    m.regs.insert(port_clk_sel(2), PORT_CLK_WRPLL1);
    m.regs.insert(trans_clk_sel(0), trans_clk_port(2));
    let (r, src) = modeset::timing_regs(&m1080());
    for (i, off) in [HTOTAL, HBLANK, HSYNC, VTOTAL, VBLANK, VSYNC].iter().enumerate() {
        m.regs.insert(0x60000 + off, r[i]);
    }
    m.regs.insert(0x6001C, src);
    m.regs.insert(ddi_func_ctl(0), DDI_FUNC_ENABLE | ddi_func_port(2) | DDI_MODE_HDMI | DDI_PHSYNC | DDI_PVSYNC);
    m.regs.insert(pipeconf(0), PIPECONF_ENABLE | PIPECONF_STATE);
    m.regs.insert(ddi_buf_ctl(2), DDI_BUF_ENABLE);
    m.regs.insert(dspcntr(0), DSP_ENABLE | DSP_FORMAT_BGRX8888);
    m.regs.insert(dspstride(0), 7680);
    m.regs.insert(resume::VGACNTRL, resume::VGA_DISP_DISABLE | 0x8E);
    m.regs.insert(0x45100, 0x0028_1010);
    m.regs.insert(0x45108, 0x8410_0C0C);
    m.regs.insert(0x42020, 0x1000_0000);
    m.regs.insert(resume::NDE_RSTWRN_OPT, resume::RESET_PCH_HANDSHAKE);
    // hot plug on B-D, with port C's status bits set (write-1-to-clear)
    m.regs.insert(PCH_PORT_HOTPLUG, hotplug_enable(1) | hotplug_enable(2) | hotplug_enable(3) | 0x0000_0300);
    for p in 1..5 {
        for i in 0..BUF_TRANS_DWORDS {
            m.regs.insert(resume::ddi_buf_trans(p) + 4 * i as u32, 0x0100_0000 * p as u32 + i as u32 + 1);
        }
    }
    m.regs.insert(SDEISR, sde_hotplug(2) | sde_hotplug(3));
    m.running_counters = vec![0];
}

/// What S3 leaves: every display register at 0 (the PCI side, GMBUS and AUX models stay).
fn s3(m: &mut Model) {
    m.regs.clear();
    m.writes.clear();
    m.running_counters.clear();
}

#[test]
fn the_snapshot_reads_what_gop_set_up() {
    let mut m = Model::new();
    firmware_nuc(&mut m);
    let s = resume::snapshot(&mut m, true);
    assert_eq!(s.keep.len(), KEEP.len());
    let vga = KEEP.iter().position(|k| k.0 == resume::VGACNTRL).unwrap();
    assert_eq!(s.keep[vga], resume::VGA_DISP_DISABLE | 0x8E);
    assert_eq!(s.buf_trans.len(), 5);
    assert_eq!(s.buf_trans[2][0], 0x0200_0001);
    assert_eq!(s.lcpll, resume::LCPLL_PLL_LOCK);
    assert!(m.writes.is_empty(), "the snapshot only reads");
}

#[test]
fn prepare_after_s3_writes_back_what_s3_lost() {
    let mut m = M(Model::new());
    firmware_nuc(&mut m.0);
    let snap = resume::snapshot(&mut m, true);
    s3(&mut m.0);
    m.0.regs.insert(LCPLL_CTL, resume::LCPLL_PLL_LOCK);
    let mut log = Vec::new();
    resume::prepare(&mut m, &snap, 2, &mut log).unwrap();
    for l in &log {
        println!("{}", l);
    }
    assert!(log[0].starts_with("resume step 1 state after S3:"), "{}", log[0]);
    assert!(log[0].contains("differ: VGACNTRL 0x0 was 0x8000008e"), "{}", log[0]);
    assert!(log[0].contains("buffer translations differ on ports B (all 0) C (all 0)"), "{}", log[0]);
    // restored, the status bits not
    assert_eq!(m.0.reg(resume::VGACNTRL), resume::VGA_DISP_DISABLE | 0x8E);
    assert_eq!(m.0.reg(0x45100), 0x0028_1010);
    assert_eq!(m.0.reg(0x45108), 0x8410_0C0C);
    assert_eq!(m.0.reg(resume::NDE_RSTWRN_OPT) & resume::RESET_PCH_HANDSHAKE, resume::RESET_PCH_HANDSHAKE);
    assert_eq!(m.0.reg(PCH_PORT_HOTPLUG) & resume::HOTPLUG_STATUS_BITS, 0);
    assert_eq!(m.0.reg(PCH_PORT_HOTPLUG) & hotplug_enable(2), hotplug_enable(2));
    for i in 0..BUF_TRANS_DWORDS {
        assert_eq!(m.0.reg(resume::ddi_buf_trans(2) + 4 * i as u32), 0x0200_0000 + i as u32 + 1);
    }
    assert_eq!(m.0.reg(PWR_WELL_DRIVER) & PWR_WELL_STATE, PWR_WELL_STATE);
    // order: the power well before the registers inside it, the buffers before hot plug
    let pos = |off: u32| m.0.writes.iter().position(|w| w.0 == off).unwrap();
    assert!(pos(PWR_WELL_DRIVER) < pos(resume::VGACNTRL));
    assert!(pos(PWR_WELL_DRIVER) < pos(resume::ddi_buf_trans(2)));
    assert!(pos(resume::ddi_buf_trans(2)) < pos(PCH_PORT_HOTPLUG) || m.0.writes.iter().filter(|w| w.0 == PCH_PORT_HOTPLUG).count() > 1);
    // then the mode set and the check: the pipeline runs and drives port C
    let t = Target { port: 2, kind: Kind::Hdmi, mode: m1080(), surface: 0x1000_0000, stride: 7680, aux: None, dpcd: [0; 16], hdmi_buf: 0 };
    modeset::enable(&mut m, &t).unwrap();
    m.0.running_counters = vec![0];
    m.0.regs.insert(pipedsl(0), 5);
    let c = resume::check(&mut m, 2, 50_000);
    assert!(c.ok(), "{:?}", c);
    assert!(resume::check_line(&c, 2, Kind::Hdmi).starts_with("OK: pipe running"));
}

#[test]
fn without_a_firmware_snapshot_the_prm_defaults_are_written() {
    let mut m = M(Model::new());
    m.0.regs.insert(LCPLL_CTL, resume::LCPLL_PLL_LOCK);
    let snap = resume::snapshot(&mut m, false);
    let mut log = Vec::new();
    assert!(resume::buf_trans(&mut m, &snap, 2, &mut log));
    for p in 1..5 {
        for i in 0..BUF_TRANS_DWORDS {
            assert_eq!(m.0.reg(resume::ddi_buf_trans(p) + 4 * i as u32), resume::DEFAULT_BUF_TRANS[i]);
        }
    }
    assert!(log[0].contains("C defaults (20 written)"), "{}", log[0]);
    // a snapshot of zeros (a driver started after S3) counts as none
    let blank = Snapshot { from_firmware: true, buf_trans: vec![[0; BUF_TRANS_DWORDS]; 5], ..Snapshot::default() };
    let mut log = Vec::new();
    resume::buf_trans(&mut m, &blank, 2, &mut log);
    assert!(log[0].contains("C defaults (0 written)"), "{}", log[0]);
}

#[test]
fn lcpll_is_brought_back_when_s3_left_it_off() {
    let mut m = M(Model::new());
    let snap = Snapshot { lcpll: resume::LCPLL_PLL_LOCK, ..Snapshot::default() };
    // locked: nothing written
    m.0.regs.insert(LCPLL_CTL, resume::LCPLL_PLL_LOCK);
    let mut log = Vec::new();
    resume::lcpll(&mut m, &snap, &mut log).unwrap();
    assert!(m.0.writes.is_empty());
    assert!(log[0].contains("nothing to do"), "{}", log[0]);
    // off, power-down allowed, CDCLK on FCLK: all three undone, in that order
    m.0.regs.insert(LCPLL_CTL, resume::LCPLL_PLL_DISABLE | resume::LCPLL_POWER_DOWN_ALLOW | resume::LCPLL_CD_SOURCE_FCLK | resume::LCPLL_CD_SOURCE_FCLK_DONE);
    let mut log = Vec::new();
    resume::lcpll(&mut m, &snap, &mut log).unwrap();
    let v = m.0.reg(LCPLL_CTL);
    assert_eq!(v & (resume::LCPLL_PLL_DISABLE | resume::LCPLL_POWER_DOWN_ALLOW | resume::LCPLL_CD_SOURCE_FCLK), 0, "{:#x}", v);
    assert_ne!(v & resume::LCPLL_PLL_LOCK, 0);
    assert_eq!(m.0.writes.len(), 3, "{:x?}", m.0.writes);
    assert!(log[0].contains("locked"), "{}", log[0]);
    // a PLL that never locks: the step fails
    let mut plain = Model::new();
    plain.regs.insert(LCPLL_CTL, resume::LCPLL_PLL_DISABLE);
    assert_eq!(resume::lcpll(&mut plain, &snap, &mut Vec::new()), Err(resume::Step::Lcpll));
}

#[test]
fn the_check_sees_a_stopped_pipeline() {
    let mut m = Model::new();
    let c = resume::check(&mut m, 2, 50_000);
    assert!(!c.ok());
    assert!(resume::check_line(&c, 2, Kind::Hdmi).starts_with("FAILED: pipe STOPPED, 0 frames"));
    // running but the port buffer idle (no signal on the port)
    firmware_nuc(&mut m);
    m.regs.insert(ddi_buf_ctl(2), DDI_BUF_ENABLE | DDI_BUF_IS_IDLE);
    let c = resume::check(&mut m, 2, 50_000);
    assert!(c.pipe_on && c.frames > 0 && !c.buffer_on && !c.ok(), "{:?}", c);
}

#[test]
fn gmbus_write_without_a_device_is_a_nak() {
    let mut m = Model::new();
    let r = resume::gmbus_write(&mut m, 4, 0x40, &[0x20, 0]);
    assert_eq!(r, Err(crate::probe::GmbusErr::Nak));
    assert_eq!(m.reg(crate::probe::GMBUS0), 0);
    // the data dword went into GMBUS3 before the command
    let p3 = m.writes.iter().position(|w| w.0 == crate::probe::GMBUS3).unwrap();
    let p1 = m.writes.iter().position(|w| w.0 == crate::probe::GMBUS1).unwrap();
    assert!(p3 < p1);
    assert_eq!(m.writes[p3].1, 0x0020);
    assert_eq!(m.writes[p1].1 & 0x1FF << 16, 2 << 16);
    let mut log = Vec::new();
    resume::dual_mode_output(&mut m, 4, &mut log);
    assert!(log[0].contains("no adapter ID"), "{}", log[0]);
}

// ---- the hot plug watch ----

const S: u64 = 1_000_000;

#[test]
fn a_steady_line_is_ok_after_three_seconds() {
    let mut w = Watch::start(10 * S, true, true);
    assert_eq!(w.poll(11 * S), Action::None);
    assert_eq!(w.verdict(11 * S, true), Verdict::Pending);
    assert_eq!(w.verdict(13 * S + 1, true), Verdict::Ok);
    assert_eq!(Verdict::Ok.code(), 0);
}

#[test]
fn a_monitor_that_comes_back_late_gets_one_debounced_mode_set() {
    let mut w = Watch::start(10 * S, false, true);
    assert_eq!(w.verdict(14 * S, true), Verdict::NoMonitor);
    w.edge(15 * S, true);
    // a short bounce: no mode set yet
    assert_eq!(w.poll(15 * S + 500_000), Action::None);
    assert_eq!(w.poll(16 * S), Action::ModeSet);
    w.set_result(true);
    assert_eq!(w.poll(16 * S + 100_000), Action::None, "once per edge");
    assert_eq!(w.verdict(17 * S, true), Verdict::Pending);
    assert_eq!(w.verdict(19 * S + 1, true), Verdict::Ok);
    assert_eq!((w.edges, w.sets_total), (1, 1));
}

#[test]
fn a_flapping_line_gets_at_most_max_sets_then_fails() {
    // the NUC after S3: up 1.5 s, down 0.5 s, for minutes
    let mut w = Watch::start(0, true, true);
    let mut t = 0;
    let mut sets = 0;
    for _ in 0..60 {
        w.edge(t + 1, false);
        t += S / 2;
        w.edge(t, true);
        for k in 0..30 {
            if w.poll(t + k * 50_000) == Action::ModeSet {
                sets += 1;
                w.set_result(true);
            }
        }
        t += 3 * S / 2;
    }
    assert_eq!(sets, watch::MAX_SETS);
    assert!(matches!(w.verdict(t, true), Verdict::Failed(_)), "{:?}", w.verdict(t, true));
    assert_eq!(Verdict::Failed("x").code(), -5);
}

#[test]
fn a_line_that_never_stays_up_never_gets_a_mode_set_and_stays_pending() {
    let mut w = Watch::start(0, true, true);
    let mut t = 0;
    for _ in 0..100 {
        w.edge(t + 1, false);
        t += 300_000;
        w.edge(t, true);
        assert_eq!(w.poll(t + 500_000), Action::None);
        t += 600_000;
    }
    assert_eq!(w.sets_total, 0);
    assert_eq!(w.verdict(t, true), Verdict::Pending);
}

#[test]
fn the_budget_starts_over_after_a_quiet_minute() {
    let mut w = Watch::start(0, true, true);
    let mut t = S;
    for _ in 0..watch::MAX_SETS {
        w.edge(t, false);
        w.edge(t + 1000, true);
        assert_eq!(w.poll(t + 1000 + S), Action::ModeSet);
        t += 2 * S;
    }
    w.edge(t, false);
    w.edge(t + 1000, true);
    assert_eq!(w.poll(t + 2 * S), Action::None);
    assert!(w.failed.is_some());
    // (failed stays failed until a new start: a re-init)
    let mut w = Watch::start(0, true, true);
    for i in 0..watch::MAX_SETS as u64 {
        w.edge(S + i * 2 * S, false);
        w.edge(S + i * 2 * S + 1, true);
        assert_eq!(w.poll(S + i * 2 * S + 1 + S), Action::ModeSet);
    }
    let t = 100 * S;
    w.edge(t, false);
    w.edge(t + 1, true);
    assert_eq!(w.poll(t + 1 + S), Action::ModeSet, "a quiet minute refilled the budget");
}

#[test]
fn a_pipe_that_does_not_run_fails_after_the_grace_time() {
    let w = Watch::start(0, true, false);
    assert_eq!(w.verdict(S, false), Verdict::Pending);
    assert!(matches!(w.verdict(3 * S, false), Verdict::Failed("the mode set failed")));
    let w = Watch::start(0, true, true);
    assert!(matches!(w.verdict(3 * S, false), Verdict::Failed("the pipe does not run or drive the port")));
}

// ---- the sleep test words and sums ----

#[test]
fn the_w27a_words_are_read() {
    let o = SleepOptions::parse(b"rtcwake=20 displaycheck=30 displayfail=once");
    assert_eq!((o.rtc_wake, o.display_check, o.display_fail, o.unknown), (Some(20), Some(30), DisplayFail::Once, 0));
    let o = SleepOptions::parse(b"displayfail,rtcwake=5");
    assert_eq!((o.rtc_wake, o.display_fail), (Some(5), DisplayFail::Always));
    for bad in [&b"rtcwake=0"[..], b"rtcwake=86400", b"rtcwake=x", b"displaycheck=0", b"displaycheck=601"] {
        let o = SleepOptions::parse(bad);
        assert_eq!((o.rtc_wake, o.display_check, o.unknown), (None, None, 1), "{:?}", core::str::from_utf8(bad));
    }
    assert_eq!(SleepOptions::parse(b"").display_fail, DisplayFail::No);
}

#[test]
fn the_alarm_time_and_the_cmos_encodings() {
    assert_eq!(alarm_after(10, 59, 50, 20), (11, 0, 10));
    assert_eq!(alarm_after(23, 59, 59, 2), (0, 0, 1));
    assert_eq!(alarm_after(0, 0, 0, 86_399), (23, 59, 59));
    assert_eq!(rtc_encode(59, true), 0x59);
    assert_eq!(rtc_decode(0x59, true), 59);
    assert_eq!(rtc_encode(59, false), 59);
    for h in 0..24u8 {
        for (bcd, h24) in [(true, true), (true, false), (false, true), (false, false)] {
            assert_eq!(rtc_hour_decode(rtc_hour_encode(h, bcd, h24), bcd, h24), h, "h {} bcd {} 24h {}", h, bcd, h24);
        }
    }
    assert_eq!(rtc_hour_encode(0, true, false), 0x12, "12 AM");
    assert_eq!(rtc_hour_encode(12, true, false), 0x92, "12 PM");
    assert_eq!(rtc_hour_encode(13, true, false), 0x81);
    assert_eq!(PM1_RTC, 1 << 10);
    assert_ne!(PM1_STS_CLEAR & PM1_RTC, 0, "the RTC status is cleared with the others");
}

#[test]
fn the_display_check_steps() {
    use DisplayAnswer::*;
    let n = |a, ms, second, f| display_next(a, ms, 20_000, second, f);
    assert_eq!(n(Ok, 0, false, DisplayFail::No), DisplayNext::Done);
    assert_eq!(n(NoMonitor, 0, false, DisplayFail::No), DisplayNext::Done);
    assert_eq!(n(NoCheck, 0, false, DisplayFail::No), DisplayNext::Done);
    assert_eq!(n(Pending, 19_999, false, DisplayFail::No), DisplayNext::Wait);
    assert_eq!(n(Pending, 20_000, false, DisplayFail::No), DisplayNext::ReInit);
    assert_eq!(n(Failed, 1, false, DisplayFail::No), DisplayNext::ReInit);
    assert_eq!(n(Pending, 20_000, true, DisplayFail::No), DisplayNext::Restart);
    assert_eq!(n(Failed, 1, true, DisplayFail::No), DisplayNext::Restart);
    // the tests: once = the re-init path, always = the restart path (also without a driver)
    assert_eq!(n(NoCheck, 0, false, DisplayFail::Once), DisplayNext::ReInit);
    assert_eq!(n(NoCheck, 0, true, DisplayFail::Once), DisplayNext::Done);
    assert_eq!(n(Ok, 0, true, DisplayFail::Always), DisplayNext::Restart);
    assert_eq!(display_answer(0), Ok);
    assert_eq!(display_answer(1), Pending);
    assert_eq!(display_answer(2), NoMonitor);
    assert_eq!(display_answer(-5), Failed);
}
