//! 19-C's tests: the display turned off before a restart against a register model, the
//! restart test words and plan, the screen search's reconnect rounds in the report line.

use crate::acpi_s5::{others_stopped, restart_plan, restart_steps, ResetStep, RestartTest, SpinWait};
use crate::gop_connect::{ConnectReport, GopTest, RECONNECT_WAITS_MS};
use crate::igfx_off::{describe, display_off, OffReport, Regs, BUF_IDLE_US, PIPE_OFF_US};
use std::collections::HashMap;

// ---------------------------------------------------------------- the register model

/// Haswell display registers with the two status bits the sequence waits for: a pipe's
/// state (PIPECONF bit 30) follows its enable after `pipe_lag_us`, a DDI buffer's idle bit
/// (DDI_BUF_CTL bit 7) is set once it is off.
struct Model {
    regs: HashMap<u32, u32>,
    writes: Vec<(u32, u32)>,
    waited_us: u64,
    /// Pipes stop this long after their enable goes (None: never).
    pipe_lag_us: Option<u64>,
    pipe_off_at: HashMap<u32, u64>,
    all_ones: bool,
}

const PIPECONF_A: u32 = 0x70008;
const PIPECONF_B: u32 = 0x71008;
const DSPCNTR_A: u32 = 0x70180;
const DSPSURF_A: u32 = 0x7019C;
const CURCNTR_A: u32 = 0x70080;
const DDI_FUNC_A: u32 = 0x60400;
const DDI_FUNC_EDP: u32 = 0x6F400;
const PIPECONF_EDP: u32 = 0x7F008;
const DDI_BUF_C: u32 = 0x64200;
const DDI_BUF_D: u32 = 0x64300;
const DP_TP_D: u32 = 0x64340;
const PORT_CLK_C: u32 = 0x46108;
const PORT_CLK_D: u32 = 0x4610C;
const TRANS_CLK_A: u32 = 0x46140;
const WRPLL1: u32 = 0x46040;
const SPLL: u32 = 0x46020;
const PF_CTL_A: u32 = 0x68080;

impl Model {
    fn new() -> Self {
        Model { regs: HashMap::new(), writes: Vec::new(), waited_us: 0, pipe_lag_us: Some(20_000), pipe_off_at: HashMap::new(), all_ones: false }
    }

    /// What the NUC's firmware left (probe of 2026-12-07, logs-gpu-render-a): pipe A,
    /// transcoder A, HDMI on DDI C through WRPLL 1, 1920x1080, plane A on.
    fn nuc() -> Self {
        let mut m = Model::new();
        for (r, v) in [
            (PIPECONF_A, 0xC000_0000u32),
            (DDI_FUNC_A, 0xa003_0000),
            (DSPCNTR_A, 0x9800_0000),
            (DSPSURF_A, 0x0000_0000),
            (DDI_BUF_C, 0x8000_0000),
            (PORT_CLK_C, 0x8000_0000),
            (0x46100, 0xe000_0000),
            (0x46104, 0xe000_0000),
            (0x46110, 0xe000_0000),
            (TRANS_CLK_A, 0x6000_0000),
            (WRPLL1, 0xb016_0414),
            (0x61400, 0x0003_0000),
            (0x62400, 0x0003_0000),
            (DDI_FUNC_EDP, 0x0003_0000),
            (0x64000, 0x0000_0080),
        ] {
            m.regs.insert(r, v);
        }
        m
    }

    fn get(&self, r: u32) -> u32 {
        *self.regs.get(&r).unwrap_or(&0)
    }

    fn written(&self, r: u32) -> Option<usize> {
        self.writes.iter().position(|&(o, _)| o == r)
    }
}

impl Regs for Model {
    fn r(&mut self, off: u32) -> u32 {
        if self.all_ones {
            return u32::MAX;
        }
        let mut v = self.get(off);
        if let Some(&at) = self.pipe_off_at.get(&off) {
            if self.waited_us >= at {
                v &= !(1 << 30);
                self.regs.insert(off, v);
            }
        }
        v
    }
    fn w(&mut self, off: u32, v: u32) {
        self.writes.push((off, v));
        let mut v = v;
        if matches!(off, 0x70008 | 0x71008 | 0x72008 | 0x7F008) && v & (1 << 31) == 0 {
            if let Some(lag) = self.pipe_lag_us {
                self.pipe_off_at.insert(off, self.waited_us + lag);
            }
        }
        if (0x64000..0x64500).contains(&off) && off & 0xFF == 0 && v & (1 << 31) == 0 {
            v |= 1 << 7;
        }
        self.regs.insert(off, v);
    }
    fn delay_us(&mut self, us: u32) {
        self.waited_us += us as u64;
    }
}

// ---------------------------------------------------------------- display off

#[test]
fn nuc_hdmi_pipeline_goes_off_in_the_prm_order() {
    let mut m = Model::nuc();
    let r = display_off(&mut m);
    assert_eq!(r, OffReport { planes: 0b001, transcoders: 0b0001, ports: 0b00100, plls: 0b001, ..Default::default() });
    // Everything off
    assert_eq!(m.get(DSPCNTR_A) & (1 << 31), 0);
    assert_eq!(m.get(PIPECONF_A) & (3 << 30), 0, "pipe stopped");
    assert_eq!(m.get(DDI_FUNC_A) & (1 << 31 | 7 << 28), 0);
    assert_eq!(m.get(DDI_BUF_C) & (1 << 31), 0);
    assert_eq!(m.get(PORT_CLK_C), 0xE000_0000, "port clock none");
    assert_eq!(m.get(TRANS_CLK_A), 0);
    assert_eq!(m.get(WRPLL1) & (1 << 31), 0);
    assert_eq!(m.get(WRPLL1) & !(1 << 31), 0xb016_0414 & !(1 << 31), "only the enable bit goes");
    // Order: plane, its surface (arm), pipe, function, buffer, transcoder and port clocks, PLL
    let at = |r: u32| m.written(r).unwrap_or_else(|| panic!("{:#x} not written", r));
    assert!(at(DSPCNTR_A) < at(DSPSURF_A));
    assert!(at(DSPSURF_A) < at(PIPECONF_A));
    assert!(at(PIPECONF_A) < at(DDI_FUNC_A));
    assert!(at(DDI_FUNC_A) < at(DDI_BUF_C));
    assert!(at(DDI_BUF_C) < at(PORT_CLK_C));
    assert!(at(TRANS_CLK_A) < at(PORT_CLK_C));
    assert!(at(DDI_BUF_C) < at(TRANS_CLK_A), "review 1 L1: the transcoder clock after the buffer is off and idle");
    assert!(at(PORT_CLK_C) < at(WRPLL1));
    assert_eq!(m.written(WRPLL1), Some(m.writes.len() - 1), "the PLL last");
    // The waits: the pipe's 20 ms, not the bound
    assert!(m.waited_us >= 20_000 && m.waited_us < 30_000, "waited {} us", m.waited_us);
    // Nothing else touched: other transcoders, port A's strap, the power wells, the panel fitter
    for r in [0x61400, 0x62400, DDI_FUNC_EDP, 0x64000, 0x45400, 0x45404, PF_CTL_A, 0x46100, 0x46104, 0x46110] {
        assert!(m.written(r).is_none(), "{:#x} written", r);
    }
    let mut s = String::new();
    describe(&r, &mut s).unwrap();
    assert_eq!(s, "planes 0b001, transcoders 0b0001, ports 0b00100, PLLs 0b001 turned off");
}

#[test]
fn nothing_on_means_no_writes() {
    let mut m = Model::new();
    let r = display_off(&mut m);
    assert!(!r.any() && !r.no_answer);
    assert!(m.writes.is_empty(), "{:x?}", m.writes);
    let mut s = String::new();
    describe(&r, &mut s).unwrap();
    assert_eq!(s, "nothing was on");
}

#[test]
fn a_device_that_does_not_answer_is_left_alone() {
    let mut m = Model::nuc();
    m.all_ones = true;
    let r = display_off(&mut m);
    assert!(r.no_answer);
    assert!(m.writes.is_empty());
    let mut s = String::new();
    describe(&r, &mut s).unwrap();
    assert!(s.contains("did not answer"));
}

#[test]
fn a_pipe_that_never_stops_costs_the_bound_only() {
    let mut m = Model::nuc();
    m.pipe_lag_us = None;
    let r = display_off(&mut m);
    assert_eq!(r.pipe_timeouts, 1);
    assert_eq!(r.buf_timeouts, 0);
    // the rest of the sequence still ran
    assert_eq!(m.get(DDI_BUF_C) & (1 << 31), 0);
    assert_eq!(m.get(WRPLL1) & (1 << 31), 0);
    assert!(m.waited_us >= PIPE_OFF_US as u64 && m.waited_us <= PIPE_OFF_US as u64 + BUF_IDLE_US as u64 + 100, "waited {}", m.waited_us);
    let mut s = String::new();
    describe(&r, &mut s).unwrap();
    assert!(s.ends_with("(1 pipe(s) not stopped, 0 buffer(s) not idle in time)"), "{}", s);
}

#[test]
fn displayport_on_the_edp_transcoder_from_pipe_b_with_the_spll_unused() {
    let mut m = Model::new();
    // EDP transcoder fed by pipe B (bits 14:12 = 5), DP SST on DDI D through LCPLL 2700
    m.regs.insert(DDI_FUNC_EDP, 1 << 31 | 3 << 28 | 2 << 24 | 5 << 12);
    m.regs.insert(PIPECONF_EDP, 0xC000_0000);
    m.regs.insert(0x71180, 0x9800_0000); // DSPCNTR_B
    m.regs.insert(DDI_BUF_D, 0x8000_0000);
    m.regs.insert(DP_TP_D, 0x8000_0300);
    m.regs.insert(PORT_CLK_D, 0x0000_0000); // LCPLL 2700
    m.regs.insert(SPLL, 0x8000_0000); // on, but no port uses it
    m.regs.insert(PIPECONF_B, 0); // pipe B's own transcoder is off
    let r = display_off(&mut m);
    assert_eq!(r.transcoders, 0b1000);
    assert_eq!(r.planes, 0b010, "pipe B's plane");
    assert_eq!(r.ports, 0b01000);
    assert_eq!(r.plls, 0, "LCPLL is not turned off, nor an unused SPLL");
    assert_eq!(m.get(DP_TP_D) & (1 << 31), 0);
    assert_eq!(m.get(PORT_CLK_D), 0xE000_0000);
    assert_eq!(m.get(SPLL), 0x8000_0000);
    assert!(m.written(0x46140 + 12).is_none(), "the EDP transcoder has no clock select");
}

#[test]
fn a_stray_plane_and_cursor_on_a_stopped_pipe_go_off() {
    let mut m = Model::new();
    m.regs.insert(0x72180, 0x9800_0000); // DSPCNTR_C
    m.regs.insert(0x70080, 0x27); // CURCNTR_A, 64x64 ARGB
    let r = display_off(&mut m);
    assert_eq!(r.planes, 0b101);
    assert_eq!(r.transcoders, 0);
    assert_eq!(m.get(0x72180) & (1 << 31), 0);
    assert_eq!(m.get(CURCNTR_A), 0);
}

// ---------------------------------------------------------------- restart test words

#[test]
fn restart_words_parse() {
    assert_eq!(RestartTest::parse(b""), RestartTest::default());
    let t = RestartTest::parse(b"reset=efi display=keep\n");
    assert_eq!(t.first, Some(ResetStep::EfiCold));
    assert!(t.keeps_display());
    assert_eq!(t.unknown, 0);
    for (w, s) in [
        (&b"reset=full"[..], ResetStep::FullCf9),
        (b"reset=CF9FULL", ResetStep::FullCf9),
        (b"reset=acpi", ResetStep::AcpiRegister),
        (b"Reset=Kbd", ResetStep::Keyboard),
        (b"reset=keyboard", ResetStep::Keyboard),
        (b"reset=warm", ResetStep::WarmCf9),
        (b"reset=cf9warm", ResetStep::WarmCf9),
    ] {
        assert_eq!(RestartTest::parse(w).first, Some(s), "{:?}", core::str::from_utf8(w));
    }
    // later words win; commas and NULs separate too; unknown ones are counted
    let t = RestartTest::parse(b"display=keep,display=off\0reset=acpi reset=nonsense bogus");
    assert_eq!(t.first, Some(ResetStep::AcpiRegister));
    assert!(!t.keeps_display());
    assert_eq!(t.keep_display, Some(false));
    assert_eq!(t.unknown, 2);
}

#[test]
fn boot_words_count_only_the_restart_words() {
    let t = RestartTest::from_boot_words(b"verbose cpus=2 reset=warm intelrender gop=late display=keep");
    assert_eq!(t.first, Some(ResetStep::WarmCf9));
    assert!(t.keeps_display());
    assert_eq!(t.unknown, 0);
    assert_eq!(RestartTest::from_boot_words(b"reset=x").unknown, 1);
    assert_eq!(RestartTest::from_boot_words(b"noreset=efi").first, None);
}

#[test]
fn the_file_wins_over_the_boot_words() {
    let boot = RestartTest::from_boot_words(b"reset=acpi display=keep");
    let file = RestartTest::parse(b"display=off");
    let t = RestartTest::merged(boot, Some(file));
    assert_eq!(t.first, Some(ResetStep::AcpiRegister), "the boot word's reset stays");
    assert!(!t.keeps_display(), "the file's display=off wins");
    assert_eq!(RestartTest::merged(boot, None), boot);
    let t = RestartTest::merged(RestartTest::default(), Some(RestartTest::parse(b"reset=efi")));
    assert_eq!(t.first, Some(ResetStep::EfiCold));
    assert!(!t.keeps_display(), "off by default");
}

#[test]
fn the_plan_puts_the_chosen_reset_first_once() {
    let nuc = restart_steps(Some((1, 0xCF9, 0x06)), true);
    let (p, n) = restart_plan(nuc, &RestartTest::default());
    assert_eq!(&p[..n], &nuc[..], "no test words: the usual order");
    assert!(!p[..n].contains(&ResetStep::EfiCold));
    let (p, n) = restart_plan(nuc, &RestartTest::parse(b"reset=acpi"));
    assert_eq!(&p[..n], &[ResetStep::AcpiRegister, ResetStep::FullCf9, ResetStep::Keyboard, ResetStep::WarmCf9]);
    let (p, n) = restart_plan(nuc, &RestartTest::parse(b"reset=efi"));
    assert_eq!(&p[..n], &[ResetStep::EfiCold, ResetStep::FullCf9, ResetStep::AcpiRegister, ResetStep::Keyboard, ResetStep::WarmCf9]);
    let (p, n) = restart_plan(nuc, &RestartTest::parse(b"reset=warm"));
    assert_eq!(&p[..n], &[ResetStep::WarmCf9, ResetStep::FullCf9, ResetStep::AcpiRegister, ResetStep::Keyboard]);
}

// ---------------------------------------------------------------- the screen search

#[test]
fn gop_late_word() {
    let none = |_: &[u8]| false;
    assert_eq!(GopTest::from(Some(b"late"), none), GopTest { disconnect: true, no_retry: false, late: true });
    assert_eq!(GopTest::from(None, |w: &[u8]| w == b"gop=late"), GopTest { disconnect: true, no_retry: false, late: true });
    // none wins over late (no retry at all)
    let both = |w: &[u8]| w == b"gop=late" || w == b"gop=none";
    assert_eq!(GopTest::from(None, both), GopTest { disconnect: true, no_retry: true, late: false });
}

#[test]
fn reconnect_rounds_in_the_line() {
    assert_eq!(RECONNECT_WAITS_MS.iter().sum::<u64>(), 3000, "3 s at most");
    let found = ConnectReport { displays: 1, displays_ok: 1, rounds: 2, found_round: 2, found: true, ..Default::default() };
    assert_eq!(
        found.line(Some(1504)),
        "[gop] no screen at first look; ConnectController on 1 display controller(s) (1 ok); 2 reconnect round(s) (wait, DisconnectController, ConnectController), screen in round 2; screen found; took 1504 ms"
    );
    let none = ConnectReport { displays: 1, displays_ok: 1, rounds: 3, ..Default::default() };
    assert!(none.line(None).ends_with("3 reconnect round(s) (wait, DisconnectController, ConnectController); still no screen: headless start (no framebuffer console)"));
    let late = ConnectReport { disconnected: 1, displays: 1, displays_ok: 1, late: true, rounds: 1, found_round: 1, found: true, ..Default::default() };
    assert!(late.line(None).contains("(1 ok) (not counted: test word gop=late); 1 reconnect round(s)"));
    // without rounds the 18-C line stays as it was
    let nuc = ConnectReport { displays: 1, displays_ok: 1, found: true, cycles: 1, ..Default::default() };
    assert_eq!(nuc.line(Some(42)), "[gop] no screen at first look; ConnectController on 1 display controller(s) (1 ok); screen found; took 42 ms");
}

// ---------------------------------------------------------------- review 1

#[test]
fn a_running_transcoder_without_a_port_still_loses_its_clock() {
    let mut m = Model::new();
    m.regs.insert(PIPECONF_A, 0xC000_0000);
    m.regs.insert(TRANS_CLK_A, 0x6000_0000);
    let r = display_off(&mut m);
    assert_eq!(r.transcoders, 1);
    assert_eq!(m.get(TRANS_CLK_A), 0);
    assert!(m.written(TRANS_CLK_A) > m.written(PIPECONF_A));
}

#[test]
fn hard_reset_turns_the_display_off_only_alone() {
    assert!(others_stopped(1, false, 0), "one CPU");
    assert!(others_stopped(0, false, 0));
    assert!(!others_stopped(4, false, 0), "a panic: the others still run");
    assert!(!others_stopped(4, true, 2), "not all stopped");
    assert!(others_stopped(4, true, 3), "after stop_others");
}

#[test]
fn microsecond_waits_follow_the_clock_and_are_bounded_without_it() {
    // a running clock: the end decides, however many reads
    let mut w = SpinWait::new_us(1_000, 10);
    let mut t = 1_000;
    let mut n = 0;
    while w.more(t) {
        t += 100;
        n += 1;
    }
    assert_eq!(n, 100, "10 us in steps of 100 ns");
    // a clock standing still: at most `us` reads
    let mut w = SpinWait::new_us(5, 50);
    let mut n = 0;
    while w.more(5) {
        n += 1;
        assert!(n < 1000);
    }
    assert_eq!(n, 50);
}
