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
    // (review 1: SHOTPLUG_CTL is written twice, by step 4 and step 6: the last write counts;
    // the PCH reset handshake before the power well)
    let pos = |off: u32| m.0.writes.iter().position(|w| w.0 == off).unwrap();
    let last = |off: u32| m.0.writes.iter().rposition(|w| w.0 == off).unwrap();
    assert!(pos(resume::NDE_RSTWRN_OPT) < pos(PWR_WELL_DRIVER));
    assert!(pos(PWR_WELL_DRIVER) < pos(resume::VGACNTRL));
    assert!(pos(PWR_WELL_DRIVER) < pos(resume::ddi_buf_trans(2)));
    assert!(last(resume::ddi_buf_trans(2) + 4 * (BUF_TRANS_DWORDS as u32 - 1)) < last(PCH_PORT_HOTPLUG));
    assert!(log.iter().position(|l| l.starts_with("resume step 1b PCH reset handshake")).unwrap() < log.iter().position(|l| l.starts_with("resume step 3 power well")).unwrap());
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
    // (review 1: against the PRM's values, not the table against itself: DP level 0 and
    // the HDMI entry, 800 mV / 0 dB)
    for p in 1..5 {
        let at = |m: &mut M, i: u32| m.0.reg(resume::ddi_buf_trans(p) + 4 * i);
        assert_eq!((at(&mut m, 0), at(&mut m, 1)), (0x00FF_FFFF, 0x0006_000E), "port {}", p);
        assert_eq!((at(&mut m, 18), at(&mut m, 19)), (0x00FF_FFFF, 0x0004_0006), "port {}", p);
        assert_eq!(m.0.writes.iter().filter(|w| (resume::ddi_buf_trans(p)..resume::ddi_buf_trans(p) + 0x50).contains(&w.0)).count(), BUF_TRANS_DWORDS);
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
    let mut w = Watch::start(10 * S, true, true, false);
    assert_eq!(w.poll(11 * S), Action::None);
    assert_eq!(w.verdict(11 * S, true), Verdict::Pending);
    assert_eq!(w.verdict(13 * S + 1, true), Verdict::Ok);
    assert_eq!(Verdict::Ok.code(), 0);
}

#[test]
fn a_monitor_that_comes_back_late_gets_one_debounced_mode_set() {
    let mut w = Watch::start(10 * S, false, true, false);
    assert_eq!(w.verdict(14 * S, true), Verdict::NoMonitor);
    w.edge(15 * S, true);
    // a short bounce: no mode set yet
    assert_eq!(w.poll(15 * S + 500_000), Action::None);
    assert_eq!(w.poll(16 * S), Action::ModeSet);
    w.mode_set_done(16 * S, true, false);
    assert_eq!(w.poll(16 * S + 100_000), Action::None, "once per edge");
    assert_eq!(w.verdict(17 * S, true), Verdict::Pending);
    assert_eq!(w.verdict(19 * S + 1, true), Verdict::Ok);
    assert_eq!((w.edges, w.sets_total), (1, 1));
}

#[test]
fn a_flapping_line_gets_at_most_max_sets_then_fails() {
    // the NUC after S3: up 1.5 s, down 0.5 s, for minutes
    let mut w = Watch::start(0, true, true, false);
    let mut t = 0;
    let mut sets = 0;
    for _ in 0..60 {
        w.edge(t + 1, false);
        t += S / 2;
        w.edge(t, true);
        for k in 0..30 {
            if w.poll(t + k * 50_000) == Action::ModeSet {
                sets += 1;
                w.mode_set_done(t + k * 50_000, true, false);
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
    let mut w = Watch::start(0, true, true, false);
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

/// MAX_SETS + 1 edges within a minute: the budget is spent and the display failed.
fn spend_the_budget() -> (Watch, u64) {
    let mut w = Watch::start(0, true, true, false);
    let mut t = S;
    for _ in 0..watch::MAX_SETS {
        w.edge(t, false);
        w.edge(t + 1000, true);
        assert_eq!(w.poll(t + 1000 + S), Action::ModeSet);
        w.mode_set_done(t + 1000 + S, true, false);
        t += 2 * S;
    }
    w.edge(t, false);
    w.edge(t + 1000, true);
    assert_eq!(w.poll(t + 2 * S), Action::None);
    assert!(w.failed.is_some());
    assert!(matches!(w.verdict(t + 2 * S, true), Verdict::Failed(_)));
    (w, t + 2 * S)
}

#[test]
fn the_budget_starts_over_after_a_quiet_minute() {
    // within the budget: a quiet minute refills it
    let mut w = Watch::start(0, true, true, false);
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
fn a_spent_budget_recovers_on_a_replug_an_hour_later() {
    // review 1 (G1): a monitor KVM-switched 4 times in a minute, replugged an hour later
    let (mut w, t) = spend_the_budget();
    let t = t + 3600 * S;
    w.edge(t, false);
    assert!(w.failed.is_none(), "the quiet hour ended the failure");
    w.edge(t + 2 * S, true);
    assert_eq!(w.poll(t + 3 * S + 1000), Action::ModeSet);
    w.mode_set_done(t + 3 * S + 1000, true, false);
    assert_eq!(w.verdict(t + 7 * S, true), Verdict::Ok);
}

#[test]
fn a_spent_budget_recovers_when_the_line_stays_up_a_minute() {
    let (mut w, t) = spend_the_budget();
    assert_eq!(w.poll(t + 30 * S), Action::None);
    assert!(w.failed.is_some(), "not yet");
    // a minute after the last edge: whole again; the last edge came after the last mode set,
    // so one more mode set for it
    assert_eq!(w.poll(t + 61 * S), Action::ModeSet);
    assert!(w.failed.is_none());
    w.mode_set_done(t + 61 * S, true, false);
    assert_eq!(w.verdict(t + 65 * S, true), Verdict::Ok);
}

#[test]
fn retrainings_take_from_the_budget() {
    let mut w = Watch::start(0, true, true, false);
    for k in 0..watch::MAX_SETS as u64 {
        assert!(w.take_set(S + k * 2 * S));
        w.mode_set_done(S + k * 2 * S, true, false);
    }
    assert!(!w.take_set(10 * S), "the budget is spent");
    assert!(matches!(w.verdict(10 * S, true), Verdict::Failed(f) if f.contains("DisplayPort link")));
    assert!(!w.take_set(11 * S));
    // (a minute quiet with the line up: whole again)
    assert_eq!(w.poll(10 * S + 60 * S), Action::None);
    assert!(w.failed.is_none() && w.take_set(71 * S));
}

#[test]
fn any_mode_set_handles_an_edge_before_it() {
    // review 1 (m3): display-server's mode set right after a replug: no second one from the
    // watch, and its outcome is the state
    let mut w = Watch::start(0, false, true, false);
    w.edge(5 * S, true);
    w.mode_set_done(5 * S + 300_000, false, false);
    assert_eq!(w.poll(7 * S), Action::None);
    assert!(w.bring_up_failed);
    assert!(matches!(w.verdict(8 * S, true), Verdict::Failed("the mode set failed")));
    w.mode_set_done(9 * S, true, false);
    assert_eq!(w.verdict(12 * S + 1, true), Verdict::Ok);
}

#[test]
fn displayport_without_a_sink_answering_is_never_a_failure() {
    // review 1 (S2): a DisplayPort monitor switched off or slow to wake fails link training
    let w = Watch::start(0, true, false, true);
    assert_eq!(w.verdict(3 * S, false), Verdict::NoSink);
    assert_eq!(w.verdict(60 * S, false), Verdict::NoSink, "the check's window decides, not the driver");
    assert_eq!(Verdict::NoSink.code(), 3);
    let w = Watch::start(0, false, false, true);
    assert_eq!(w.verdict(S, false), Verdict::NoSink);
    assert_eq!(w.verdict(3 * S, false), Verdict::NoMonitor);
    // the sink answers later: the link check trains again, and it works
    let mut w = Watch::start(0, true, false, true);
    assert!(w.take_set(10 * S));
    w.mode_set_done(10 * S, true, false);
    assert!(!w.no_sink);
    assert_eq!(w.verdict(14 * S, true), Verdict::Ok);
    // a sink that answers and still fails training is a failure
    let w = Watch::start(0, true, false, false);
    assert!(matches!(w.verdict(3 * S, false), Verdict::Failed(_)));
}

#[test]
fn the_picture_follows_a_monitor_moved_to_another_port() {
    let b = 1 << 1;
    let c = 1 << 2;
    let d = 1 << 3;
    // review 1 (G2): moved from C to B while asleep: before = the state before the sleep
    assert_eq!(watch::moved_to(c, b, 2), Some(1));
    assert_eq!(watch::moved_to(c, d, 2), Some(3));
    // still on its port: nothing; a second monitor plugged in: nothing
    assert_eq!(watch::moved_to(c, c | b, 2), None);
    // the port's monitor gone, the other one was there before: nothing to move to
    assert_eq!(watch::moved_to(c | b, b, 2), None);
    assert_eq!(watch::moved_to(c, 0, 2), None);
    // comparing with the state after the wake (the old bug) never moves
    assert_eq!(watch::moved_to(b, b, 2), None);
}

#[test]
fn a_pipe_that_does_not_run_fails_after_the_grace_time() {
    let w = Watch::start(0, true, false, false);
    assert_eq!(w.verdict(S, false), Verdict::Pending);
    assert!(matches!(w.verdict(3 * S, false), Verdict::Failed("the mode set failed")));
    let w = Watch::start(0, true, true, false);
    assert!(matches!(w.verdict(3 * S, false), Verdict::Failed("the pipe does not run or drive the port")));
}

// ---- the sleep test words and sums ----

#[test]
fn the_w27a_words_are_read() {
    // review 1 (m6): below 5 s counts as 5 (OK needs 3 s steady after the re-init)
    assert_eq!(SleepOptions::parse(b"displaycheck=1").display_check, Some(DISPLAY_CHECK_MIN_S));
    assert_eq!(SleepOptions::parse(b"displaycheck=5").display_check, Some(5));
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
    // review 1: after the re-init a failure waits for the window's end
    assert_eq!(n(Failed, 1, true, DisplayFail::No), DisplayNext::Wait);
    assert_eq!(n(Failed, 20_000, true, DisplayFail::No), DisplayNext::Restart);
    // the tests: once = the re-init path, always = the restart path (also without a driver)
    assert_eq!(n(NoCheck, 0, false, DisplayFail::Once), DisplayNext::ReInit);
    assert_eq!(n(NoCheck, 0, true, DisplayFail::Once), DisplayNext::Done);
    assert_eq!(n(Ok, 0, true, DisplayFail::Always), DisplayNext::Wait);
    assert_eq!(n(Ok, 20_000, true, DisplayFail::Always), DisplayNext::Restart);
    assert_eq!(display_answer(0), Ok);
    assert_eq!(display_answer(1), Pending);
    assert_eq!(display_answer(2), NoMonitor);
    assert_eq!(display_answer(-5), Failed);
}

#[test]
fn a_display_driver_gone_after_the_wake_is_a_failure() {
    // review 1 (S1): intel-gpu died or was restarted (a fresh one finds no pipeline)
    use DisplayAnswer::*;
    assert_eq!(display_answer_of(false, true, None), Failed);
    assert_eq!(display_answer_of(false, false, None), NoCheck, "a VM: nothing to check");
    assert_eq!(display_answer_of(true, true, None), Pending, "no answer in time");
    assert_eq!(display_answer_of(true, true, Some(0)), Ok);
    assert_eq!(display_answer_of(true, true, Some(-5)), Failed);
    // so: one re-init (nothing to re-init), then the restart at the window's end
    assert_eq!(display_next(Failed, 1_000, 30_000, false, DisplayFail::No), DisplayNext::ReInit);
    assert_eq!(display_next(Failed, 30_000, 30_000, true, DisplayFail::No), DisplayNext::Restart);
}

// ---- the whole bring-up (resume::bring_up) against the register model ----

/// The model with port C's DDI buffer translations stuck at 0 (writes lost).
struct Stuck(M);

impl Hw for Stuck {
    fn cfg_r32(&mut self, d: u8, f: u8, o: u8) -> u32 {
        self.0.cfg_r32(d, f, o)
    }
    fn mmio_r32(&mut self, off: u32) -> u32 {
        self.0.mmio_r32(off)
    }
    fn mmio_w32(&mut self, off: u32, v: u32) {
        if (resume::ddi_buf_trans(2)..resume::ddi_buf_trans(2) + 0x50).contains(&off) {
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

/// A driver for `resume::bring_up`: the first `fail_sets` mode sets fail, the sink answers
/// or not; what it was asked is recorded.
struct TestDriver<H: Hw> {
    hw: H,
    kind: Kind,
    fail_sets: u32,
    sets: u32,
    sink_answers: bool,
    sinks_asked: u32,
    pauses: Vec<u64>,
    lines: Vec<String>,
}

impl<H: Hw> TestDriver<H> {
    fn new(hw: H, kind: Kind) -> Self {
        TestDriver { hw, kind, fail_sets: 0, sets: 0, sink_answers: true, sinks_asked: 0, pauses: Vec::new(), lines: Vec::new() }
    }
}

impl<H: Hw> resume::Driver for TestDriver<H> {
    fn hw(&mut self) -> &mut dyn Hw {
        &mut self.hw
    }
    fn sink(&mut self, log: &mut Vec<String>) -> bool {
        self.sinks_asked += 1;
        log.push(String::from("resume step 7 sink (test)"));
        self.sink_answers
    }
    fn mode_set(&mut self) -> Result<(), modeset::SetErr> {
        self.sets += 1;
        if self.sets <= self.fail_sets {
            return Err(if self.kind == Kind::Dp { modeset::SetErr::Training(crate::dp::TrainErr::ClockRecovery) } else { modeset::SetErr::Timeout });
        }
        let t = Target { port: 2, kind: Kind::Hdmi, mode: m1080(), surface: 0x1000_0000, stride: 7680, aux: None, dpcd: [0; 16], hdmi_buf: 0 };
        modeset::enable(&mut self.hw, &t).map(|_| ())
    }
    fn target(&self) -> String {
        String::from("1920x1080 on port C (test)")
    }
    fn pause_ms(&mut self, ms: u64) {
        self.pauses.push(ms);
    }
    fn emit(&mut self, line: &str) {
        self.lines.push(String::from(line));
    }
}

/// The NUC after S3 (LCPLL locked by the model at once), its snapshot from the cold start.
fn after_s3() -> (M, Snapshot) {
    let mut m = M(Model::new());
    firmware_nuc(&mut m.0);
    let snap = resume::snapshot(&mut m, true);
    s3(&mut m.0);
    m.0.regs.insert(LCPLL_CTL, resume::LCPLL_PLL_LOCK);
    // a running pipe's counters (the check)
    m.0.running_counters = vec![0];
    m.0.regs.insert(pipedsl(0), 5);
    (m, snap)
}

#[test]
fn the_bring_up_runs_its_steps_in_order_once_when_it_works() {
    let (m, snap) = after_s3();
    let mut d = TestDriver::new(m, Kind::Hdmi);
    let out = resume::bring_up(&mut d, &snap, 2, Kind::Hdmi, "resume", 2);
    for l in &d.lines {
        println!("{}", l);
    }
    assert_eq!(out, resume::Outcome { ok: true, pipeline: true, buf_trans_bad: false, tries: 1, no_sink: false });
    assert!(d.pauses.is_empty());
    let at = |p: &str| d.lines.iter().position(|l| l.starts_with(&format!("resume (try 1): resume step {}", p))).unwrap_or_else(|| panic!("no step {}", p));
    let order = ["1 ", "1b ", "2 ", "3 ", "4 ", "5 ", "6 ", "7 ", "8 ", "9 "];
    for w in order.windows(2) {
        assert!(at(w[0]) < at(w[1]), "step {} before {}", w[0], w[1]);
    }
    assert!(d.lines[at("9 ")].contains("check: OK"), "{}", d.lines[at("9 ")]);
    // the buffers before the port's buffer control (the mode set)
    let first_ctl = d.hw.0.writes.iter().position(|w| w.0 == ddi_buf_ctl(2)).unwrap();
    let last_trans = d.hw.0.writes.iter().rposition(|w| w.0 == resume::ddi_buf_trans(2)).unwrap();
    assert!(last_trans < first_ctl);
}

#[test]
fn a_failed_mode_set_is_tried_once_more_after_a_pause() {
    let (m, snap) = after_s3();
    let mut d = TestDriver::new(m, Kind::Hdmi);
    d.fail_sets = 1;
    let out = resume::bring_up(&mut d, &snap, 2, Kind::Hdmi, "resume", 2);
    assert_eq!(out, resume::Outcome { ok: true, pipeline: true, buf_trans_bad: false, tries: 2, no_sink: false });
    assert_eq!(d.pauses, vec![resume::RETRY_PAUSE_MS]);
    assert!(d.lines.iter().any(|l| l.starts_with("resume (try 1): resume step 8 mode set") && l.contains("Err(Timeout)")));
    assert!(d.lines.iter().any(|l| l.starts_with("resume (try 2): resume step 9 check: OK")));
    // both failing: no third try, no pause after the last
    let (m, snap) = after_s3();
    let mut d = TestDriver::new(m, Kind::Hdmi);
    d.fail_sets = 5;
    let out = resume::bring_up(&mut d, &snap, 2, Kind::Hdmi, "re-init", 2);
    assert_eq!(out, resume::Outcome { ok: false, pipeline: false, buf_trans_bad: false, tries: 2, no_sink: false });
    assert_eq!((d.sets, d.pauses.len()), (2, 1));
}

#[test]
fn buffer_translations_that_do_not_read_back_fail_the_step() {
    // review 1 (m1): the suspected cause: a failed try, logged loudly, tried again;
    // review 2 (r5): the mode set is still made (a false mismatch never leaves it dark),
    // and a running pipeline is told apart
    let (m, snap) = after_s3();
    let mut d = TestDriver::new(Stuck(m), Kind::Hdmi);
    let out = resume::bring_up(&mut d, &snap, 2, Kind::Hdmi, "resume", 2);
    for l in &d.lines {
        println!("{}", l);
    }
    assert_eq!(out, resume::Outcome { ok: false, pipeline: true, buf_trans_bad: true, tries: 2, no_sink: false });
    assert_eq!(d.sets, 2, "the mode set on every try");
    assert_eq!(d.pauses, vec![resume::RETRY_PAUSE_MS]);
    assert!(d.lines.iter().any(|l| l.contains("PORT C'S TABLE READ BACK WRONG")));
    assert!(d.lines.iter().any(|l| l.starts_with("resume (try 2): FAILED at BufTrans (the mode set was made: pipeline runs)")));
    assert!(d.lines.iter().any(|l| l.starts_with("resume (try 1): resume step 6 hot plug")), "the steps after it still run");
}

#[test]
fn displayport_with_no_sink_answering_is_told_apart() {
    let (m, snap) = after_s3();
    let mut d = TestDriver::new(m, Kind::Dp);
    d.fail_sets = 5;
    d.sink_answers = false;
    let out = resume::bring_up(&mut d, &snap, 2, Kind::Dp, "resume", 2);
    assert_eq!(out, resume::Outcome { ok: false, pipeline: false, buf_trans_bad: false, tries: 2, no_sink: true });
    // the watch it starts says no sink, never Failed
    let w = Watch::start(0, true, out.pipeline, out.no_sink);
    assert_eq!(w.verdict(30 * S, false), Verdict::NoSink);
    // a sink that answers but fails training: a failure
    let (m, snap) = after_s3();
    let mut d = TestDriver::new(m, Kind::Dp);
    d.fail_sets = 5;
    let out = resume::bring_up(&mut d, &snap, 2, Kind::Dp, "resume", 2);
    assert!(!out.ok && !out.no_sink);
}

// ---- review 2 ----

/// The kernel's display check driven by the watch's answers, one question a second, the
/// re-init starting the watch afresh as the driver does: what it ends with.
fn run_check(mut w: Watch, pipe_ok: bool, reinit: impl Fn(u64) -> Watch, limit_s: u64) -> (DisplayNext, u64, bool) {
    let limit_ms = limit_s * 1000;
    let mut second = false;
    let mut t0 = 0u64;
    let mut reinited = false;
    for k in 0..10 * limit_s {
        let now = k * S;
        w.poll(now);
        let ans = display_answer(w.verdict(now, pipe_ok).code());
        match display_next(ans, (now - t0) / 1000, limit_ms, second, DisplayFail::No) {
            DisplayNext::Wait => {}
            DisplayNext::ReInit => {
                w = reinit(now);
                second = true;
                reinited = true;
                t0 = now;
            }
            n => return (n, now, reinited),
        }
    }
    panic!("the check never ended");
}

#[test]
fn a_displayport_monitor_in_standby_never_restarts_the_machine() {
    // review 2 (R1): HPD high, no AUX answer for the whole check (and after the re-init)
    let start = Watch::start(0, true, false, true);
    let (n, at, reinited) = run_check(start, false, |t| Watch::start(t, true, false, true), 30);
    assert_eq!(n, DisplayNext::Done, "counted as no monitor at the window's end");
    assert!(!reinited, "no re-init for a sink that does not answer");
    assert_eq!(at, 30 * S);
    assert_eq!(display_answer(3), DisplayAnswer::NoSink);
    assert_eq!(display_next(DisplayAnswer::NoSink, 29_999, 30_000, false, DisplayFail::No), DisplayNext::Wait);
    assert_eq!(display_next(DisplayAnswer::NoSink, 30_000, 30_000, true, DisplayFail::No), DisplayNext::Done);
    // the test switch still forces the restart path
    assert_eq!(display_next(DisplayAnswer::NoSink, 0, 30_000, false, DisplayFail::Always), DisplayNext::ReInit);
    // a failing HDMI pipeline (no such excuse): re-init, then restart
    let (n, _, reinited) = run_check(Watch::start(0, true, false, false), false, |t| Watch::start(t, true, false, false), 30);
    assert_eq!((n, reinited), (DisplayNext::Restart, true));
    // a healthy display: done after 3 s steady
    let (n, at, _) = run_check(Watch::start(0, true, true, false), true, |t| Watch::start(t, true, true, false), 30);
    assert_eq!((n, at), (DisplayNext::Done, 3 * S));
}

#[test]
fn link_losses_days_apart_never_spend_the_budget() {
    // review 2 (r6)
    let mut w = Watch::start(0, true, true, false);
    for day in 0..10u64 {
        let t = (day + 1) * 86_400 * S;
        assert!(w.take_set(t), "day {}", day);
        w.mode_set_done(t, true, false);
    }
    assert!(w.failed.is_none());
}

#[test]
fn a_flapped_then_unplugged_monitor_is_no_monitor() {
    // review 2 (r7)
    let (mut w, t) = spend_the_budget();
    w.edge(t + S, false);
    assert!(matches!(w.verdict(t + 2 * S, true), Verdict::Failed(_)), "not steady yet");
    assert_eq!(w.verdict(t + 4 * S + 1, true), Verdict::NoMonitor);
    assert_eq!(w.poll(t + 4 * S + 1), Action::None);
    assert!(w.failed.is_none(), "the steady down line ended the failure");
    // plugged in again later: a mode set for it
    w.edge(t + 10 * S, true);
    assert_eq!(w.poll(t + 11 * S + 1), Action::ModeSet);
}

// w28-f: no DDI E on Haswell ULT (the NUC's HD 5000, 0x0A26): port E's table is not written
// and no "READ BACK WRONG" is logged for it
#[test]
fn port_e_is_left_alone_without_a_ddi_e() {
    assert!(!resume::ddi_e_present(0x0A26, 0x6));
    assert!(!resume::ddi_e_present(0x0A16, 0));
    assert!(!resume::ddi_e_present(0x0412, resume::SFUSE_CRT_DISABLED));
    assert!(resume::ddi_e_present(0x0412, 0x6));
    assert!(resume::ddi_e_present(0, 0));
    let mut m = M(Model::new());
    m.0.regs.insert(LCPLL_CTL, resume::LCPLL_PLL_LOCK);
    let mut snap = resume::snapshot(&mut m, false);
    snap.no_ddi_e = true;
    let mut log = Vec::new();
    assert!(resume::buf_trans(&mut m, &snap, 2, &mut log));
    assert!(log[0].contains("E absent"), "{}", log[0]);
    assert!(!log[0].contains("READ BACK WRONG"), "{}", log[0]);
    assert!(log[0].contains("D defaults (20 written)"), "{}", log[0]);
    let e = resume::ddi_buf_trans(4);
    assert_eq!(m.0.writes.iter().filter(|w| (e..e + 0x50).contains(&w.0)).count(), 0);
}
