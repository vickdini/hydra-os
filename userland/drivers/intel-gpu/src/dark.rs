//! w30-d: lighting a monitor the firmware did not light.
//!
//! The NUC's firmware (its GOP driver) looks for a monitor once, at the start: with the
//! monitor off or the KVM switch on the other computer it finds none and sets up nothing
//! (no mode, and on that NUC no framebuffer either: Hydra then starts without a screen,
//! `[boot] no screen`). Before wave 30 the driver only took over the firmware's running
//! pipeline, so nothing ever lit the monitor when it came later.
//!
//! Now the driver starts **dark** when no pipeline runs: it watches the hot plug lines of
//! ports B-D (and every [`PROBE_US`] asks each port's DDC for an EDID, for a KVM switch that
//! hides the hot plug line), and when a monitor answers it
//! 1. picks a mode ([`choose`]): the monitor's preferred mode (at least 50 Hz), or, when the
//!    firmware gave a framebuffer but drove nothing, a mode of that framebuffer's size;
//! 2. without a firmware framebuffer asks the kernel for one (`SCREEN_LATE_FB`: memory the
//!    kernel keeps for the whole boot) and maps it at graphics address 0, where GOP puts
//!    its own (the console reaches it through the aperture, as it reaches GOP's);
//! 3. brings the display up from cold ([`light`]): the same steps as the resume after S3
//!    (`resume::bring_up`: PCH handshake, LCPLL, power well, the saved set-up, the DDI
//!    buffer translations, hot plug, the DP++ adapter, the full mode set, the check),
//!    with watermarks of its own when the firmware left them at 0 ([`fill_snapshot`]);
//! 4. tells the kernel (`SCREEN_LATE_SHOW`): the console comes up on the new screen and
//!    the boot goes on as if the screen had been there (display-server, then the desktop
//!    the start held back).
//!
//! The register sequences are those of Intel's Haswell PRM (vol 12 "Display", the DDI mode
//! set sequence; vol 2c for the registers); the watermarks are an estimate calibrated on
//! the NUC's own firmware values (see [`wm0`]). Plain logic over the probe's [`Hw`] trait:
//! host-tested in `tests/host-w30-d` against the register model of `tests/host-w14-i`.

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use crate::dp;
use crate::edid::{self, Mode};
use crate::modeset::{self, Aux, Kind, Target};
use crate::probe::{self, Hw};
use crate::regs::*;
use crate::resume;

/// The hot plug line must stay up this long before a try.
pub const DEBOUNCE_US: u64 = 300_000;
/// Ports whose line is down are asked for an EDID this often (a KVM switch may answer DDC
/// with its own copy of the monitor's EDID while it hides the hot plug line).
pub const PROBE_US: u64 = 10_000_000;
/// Waits after failed tries on a port (the last one repeats): a monitor still waking.
pub const BACKOFF_US: [u64; 5] = [2_000_000, 5_000_000, 15_000_000, 30_000_000, 60_000_000];
/// The largest framebuffer asked of the kernel (a 4K picture is 32 MiB).
pub const MAX_FB: u64 = 64 << 20;

/// The AUX channel of DDI port `port` (A in the CPU, B-D in the PCH).
pub fn aux_of(port: usize, lcpll: u32) -> Option<Aux> {
    probe::AUX_CHANNELS.iter().find(|(l, _)| (*l as u8 - b'A') as usize == port).map(|(_, ctl)| Aux {
        ctl: *ctl,
        div: if port == 0 { probe::aux_div_port_a(lcpll) } else { probe::AUX_DIV_PCH },
    })
}

/// The GMBUS pin pair of DDI port `port` (B 5, C 4, D 6).
pub fn gmbus_pin(port: usize) -> Option<u32> {
    match port {
        1 => Some(5),
        2 => Some(4),
        3 => Some(6),
        _ => None,
    }
}

/// The port's letter.
pub fn letter(port: usize) -> char {
    (b'A' + port as u8) as char
}

/// The external ports (B-D) the fuses say exist (SFUSE_STRAP bits 2:0 = B C D; all three
/// when the register reads 0, as in a register model without fuses).
pub fn ports(sfuse: u32) -> Vec<usize> {
    let bits = [(1usize, SFUSE_DDIB), (2, SFUSE_DDIC), (3, SFUSE_DDID)];
    let present: Vec<usize> = bits.iter().filter(|(_, b)| sfuse & b != 0).map(|(p, _)| *p).collect();
    if present.is_empty() {
        alloc::vec![1, 2, 3]
    } else {
        present
    }
}

/// Ports B-D whose hot plug line is up now (bit per port).
pub fn plugged(hw: &mut dyn Hw) -> u32 {
    let isr = hw.mmio_r32(SDEISR);
    (1..=3).filter(|p| isr & sde_hotplug(*p) != 0).fold(0, |a, p| a | 1 << p)
}

/// What drives the monitor on `port`: DisplayPort when a sink answers on its AUX channel
/// (not port B, the NUC's HDMI socket), else HDMI signalling; and the DPCD (zero for HDMI).
pub fn detect(hw: &mut dyn Hw, port: usize) -> (Kind, [u8; 16]) {
    let lcpll = hw.mmio_r32(LCPLL_CTL);
    let mut c = [0u8; 16];
    match aux_of(port, lcpll) {
        Some(a) if port != 1 && probe::dpcd_read(hw, a.ctl, a.div, 0, &mut c).is_ok() && c[0] != 0 => (Kind::Dp, c),
        _ => (Kind::Hdmi, [0; 16]),
    }
}

/// The EDID of the monitor on `port` (`kind`), empty if none answers.
pub fn read_edid(hw: &mut dyn Hw, port: usize, kind: Kind) -> Vec<u8> {
    let lcpll = hw.mmio_r32(LCPLL_CTL);
    match kind {
        Kind::Hdmi => gmbus_pin(port).and_then(|pin| probe::gmbus_edid(hw, pin).ok()).unwrap_or_default(),
        Kind::Dp => aux_of(port, lcpll).and_then(|a| probe::aux_edid(hw, a.ctl, a.div).ok()).unwrap_or_default(),
    }
}

/// The fastest pixel clock HDMI signalling on `port` passes, and what drives it: port B is
/// the NUC's HDMI socket (Haswell's DDI: 300 MHz); ports C and D are DP++ sockets whose
/// HDMI mode goes through a dual-mode adapter (its registers at I2C 0x40 tell type 2's
/// limit; type 1: 165 MHz).
pub fn hdmi_limit(hw: &mut dyn Hw, port: usize) -> (u32, String) {
    if port == 1 {
        return (300_000, String::from("HDMI socket"));
    }
    let Some(pin) = gmbus_pin(port) else {
        return (165_000, String::from("unknown socket"));
    };
    let mut id = [0u8; 32];
    let got = probe::gmbus_read(hw, pin, 0x40, 0, &mut id).is_ok();
    let a = dp::dual_mode(got.then_some(&id[..]));
    (a.max_tmds_khz, format!("DP++ socket in HDMI mode, {} adapter{}", if a.type2 { "type 2" } else { "type 1" }, if got { "" } else { " (no adapter ID: passive)" }))
}

/// The mode to light the monitor with, from its EDID `e`: with the firmware's framebuffer
/// `fb` (width, height) a mode of exactly that size (nearest 60 Hz), else the largest that
/// fits inside it; without one the monitor's preferred mode if it refreshes at 50 Hz or
/// more, else its largest mode that does, else the preferred one anyway. DisplayPort: only
/// modes the sink's link carries (`dpcd`). `None`: no usable mode.
pub fn choose(e: &[u8], kind: Kind, dpcd: &[u8; 16], hdmi_max: u32, fb: Option<(u32, u32)>) -> Option<Mode> {
    let ms: Vec<Mode> = edid::modes(e, hdmi_max).into_iter().filter(|m| m.sane() && (kind == Kind::Hdmi || dp::choose(dpcd, m.clock, 24).is_some())).collect();
    let near60 = |m: &&Mode| m.refresh_mhz().abs_diff(60_000);
    let area = |m: &Mode| m.hdisplay as u32 * m.vdisplay as u32;
    if let Some((w, h)) = fb {
        if let Some(m) = ms.iter().filter(|m| m.hdisplay as u32 == w && m.vdisplay as u32 == h).min_by_key(near60) {
            return Some(*m);
        }
        let fit = ms.iter().filter(|m| m.hdisplay as u32 <= w && m.vdisplay as u32 <= h);
        let best = fit.map(|m| (area(m), u32::MAX - m.refresh_mhz().abs_diff(60_000), *m)).max_by_key(|(a, r, _)| (*a, *r));
        return best.map(|(_, _, m)| m);
    }
    let first = *ms.first()?;
    if first.refresh_mhz() >= 49_500 {
        return Some(first);
    }
    let best = ms.iter().filter(|m| m.refresh_mhz() >= 49_500).map(|m| (area(m), u32::MAX - m.refresh_mhz().abs_diff(60_000), *m)).max_by_key(|(a, r, _)| (*a, *r));
    Some(best.map_or(first, |(_, _, m)| m))
}

/// The framebuffer for mode `m`: its stride in bytes (32-bit pixels, a multiple of 64 as the
/// primary plane wants) and its size in whole pages.
pub fn fb_layout(m: &Mode) -> (u32, u64) {
    let stride = (m.hdisplay as u32 * 4).next_multiple_of(64);
    (stride, (stride as u64 * m.vdisplay as u64).next_multiple_of(4096))
}

/// The `SCREEN_LATE_SHOW` argument: width, height, stride in pixels.
pub fn show_arg(m: &Mode, stride: u32) -> u64 {
    m.hdisplay as u64 | (m.vdisplay as u64) << 16 | ((stride / 4) as u64) << 32
}

// Watermarks (Haswell PRM vol 2c: WM0_PIPE_A primary bits 22:16, sprite 14:8, cursor 5:0;
// WM_LINETIME_A line time bits 8:0 and the IPS line time bits 24:16, in 1/8 us)
/// WM0_PIPE_A.
pub const WM0_PIPE_A: u32 = 0x45100;
/// WM_LINETIME_A.
pub const WM_LINETIME_A: u32 = 0x45270;
/// The NUC's firmware values at 1920x1080, 148.5 MHz (register dump of 2026-12-07):
/// WM0_PIPE_A 0x00783818 (primary 120, sprite 56, cursor 24).
pub const FW_WM0_1080P: u32 = 0x0078_3818;

/// WM0_PIPE_A for mode `m`. The PRM's formula needs the memory latencies the PCU reports
/// (the driver does not read them); this estimate scales the NUC firmware's primary value
/// for 1920x1080 at 148.5 MHz (120 FIFO lines, i.e. about 12.7 us of fetch at 4 bytes per
/// pixel) with the pixel clock, at least 8 and at most the field's 127; sprite and cursor
/// as the firmware had them (the sprite plane stays off; the cursor is 64x64).
pub fn wm0(m: &Mode) -> u32 {
    let pri = (120u64 * m.clock as u64).div_ceil(148_500).clamp(8, 127) as u32;
    pri << 16 | (FW_WM0_1080P & 0xFFFF)
}

/// WM_LINETIME_A for mode `m` with display clock `cdclk_khz`: one line's time in 1/8 us
/// at the pixel clock (bits 8:0) and at the display clock (IPS, bits 24:16), each at most
/// 511.
pub fn linetime(m: &Mode, cdclk_khz: u32) -> u32 {
    let t = |khz: u32| if khz == 0 { 0 } else { ((m.htotal as u64 * 8000 + khz as u64 / 2) / khz as u64).min(511) as u32 };
    t(cdclk_khz) << 16 | t(m.clock)
}

/// CDCLK from LCPLL_CTL's frequency field (450, 540, 337.5, 675 MHz).
pub fn cdclk_khz(lcpll: u32) -> u32 {
    match (lcpll & resume::LCPLL_CLK_FREQ_MASK) >> 26 {
        0 => 450_000,
        1 => 540_000,
        2 => 337_500,
        _ => 675_000,
    }
}

/// The snapshot for a cold bring-up of mode `m`: where the firmware left pipe A's
/// watermarks at 0 (it never drove the pipe) our own values, so that `resume::restore`
/// writes them (and a later resume after S3 too). Returns what it filled in, for the log.
pub fn fill_snapshot(snap: &mut resume::Snapshot, m: &Mode, lcpll: u32) -> Vec<String> {
    let mut out = Vec::new();
    for (reg, val) in [(WM0_PIPE_A, wm0(m)), (WM_LINETIME_A, linetime(m, cdclk_khz(lcpll)))] {
        if let Some(i) = resume::KEEP.iter().position(|(off, _, _)| *off == reg) {
            if snap.keep.get(i).copied() == Some(0) {
                snap.keep[i] = val;
                out.push(format!("{}={:#x}", resume::KEEP[i].1, val));
            }
        }
    }
    out
}

/// Why a port is tried.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Why {
    /// Its hot plug line came up (and stayed up [`DEBOUNCE_US`]), or was up at the start.
    HotPlug,
    /// The periodic EDID probe of a port whose line is down.
    Probe,
}

/// When to try which port (plain logic over microseconds).
#[derive(Clone, Debug, Default)]
pub struct Plan {
    /// Per port: the line up since (None: down).
    up_since: [Option<u64>; 5],
    /// Per port: the line was up at the start (counts as debounced).
    at_start: [bool; 5],
    /// Per port: no try before this time.
    next_try: [u64; 5],
    /// Per port: failed tries since its line last came up.
    pub fails: [u32; 5],
    /// The next EDID probe of the ports whose line is down.
    next_probe: u64,
    /// Tries made.
    pub tries: u32,
}

impl Plan {
    /// A plan at `now` with the lines `plugged` (bit per port): a line up at the start
    /// counts as debounced, and the first probe is at once.
    pub fn new(now: u64, plugged: u32) -> Plan {
        let mut p = Plan { next_probe: now, ..Plan::default() };
        for port in 1..=3 {
            if plugged & 1 << port != 0 {
                p.up_since[port] = Some(now);
                p.at_start[port] = true;
            }
        }
        p
    }

    /// The ports to try now (of `ports`), given the lines `plugged`.
    pub fn tick(&mut self, now: u64, plugged: u32, ports: &[usize]) -> Vec<(usize, Why)> {
        let mut out = Vec::new();
        let probe = now >= self.next_probe;
        if probe {
            self.next_probe = now + PROBE_US;
        }
        for &p in ports {
            if p >= 5 {
                continue;
            }
            if plugged & 1 << p != 0 {
                if self.up_since[p].is_none() {
                    // A new edge: the backoff starts over (a monitor plugged in again)
                    self.up_since[p] = Some(now);
                    self.fails[p] = 0;
                    self.next_try[p] = 0;
                }
                let since = self.up_since[p].unwrap_or(now);
                if (self.at_start[p] || now.saturating_sub(since) >= DEBOUNCE_US) && now >= self.next_try[p] {
                    out.push((p, Why::HotPlug));
                }
            } else {
                self.up_since[p] = None;
                self.at_start[p] = false;
                if probe && now >= self.next_try[p] {
                    out.push((p, Why::Probe));
                }
            }
        }
        self.tries += out.len() as u32;
        out
    }

    /// A try on `port` failed at `now`; `sink`: a monitor answered (an EDID came) but no
    /// picture followed. The next try waits ([`BACKOFF_US`]): always after a hot plug try,
    /// and after a probe that found a monitor and failed to light it (a KVM switch that
    /// answers DDC with its hot plug line down: two mode sets per try, so not every
    /// [`PROBE_US`] forever). A probe of an empty port keeps its pace. A new hot plug edge
    /// starts the backoff over ([`Plan::tick`]).
    pub fn failed(&mut self, now: u64, port: usize, why: Why, sink: bool) {
        if port >= 5 {
            return;
        }
        if why == Why::HotPlug || sink {
            let i = (self.fails[port] as usize).min(BACKOFF_US.len() - 1);
            self.fails[port] += 1;
            self.next_try[port] = now + BACKOFF_US[i];
        }
    }

    /// Whether a try on `port` logs in full (its steps, its monitor): the first three
    /// tries since the last edge, then the 4th, 8th, 16th, ... (a monitor that never lights
    /// does not flood the log; the one-line failure is always logged).
    pub fn loud(&self, port: usize) -> bool {
        let f = self.fails.get(port).copied().unwrap_or(0);
        f < 3 || (f + 1).is_power_of_two()
    }
}

// Review round 1: the kernel's SCREEN_LATE_SHOW, retried; a restarted driver's adoption

/// SCREEN_LATE_SHOW tries at most (a refusal is retried this often, [`SHOW_PAUSE_MS`] apart).
pub const SHOW_TRIES: u32 = 4;
/// The pause between two SCREEN_LATE_SHOW tries.
pub const SHOW_PAUSE_MS: u64 = 500;
const EBUSY: i64 = -16;
const ENXIO: i64 = -6;

/// Sends SCREEN_LATE_SHOW with `send` until it is taken, at most [`SHOW_TRIES`] times. Stops
/// at 0 (taken), EBUSY (a late screen is already shown) and ENXIO (the start has a screen,
/// or no framebuffer memory is left to show: nothing a retry changes). Returns the last
/// answer and the tries.
pub fn show_with_retry(send: &mut dyn FnMut() -> i64, pause: &mut dyn FnMut(u64)) -> (i64, u32) {
    let mut r = 0;
    for k in 1..=SHOW_TRIES {
        r = send();
        if r == 0 || r == EBUSY || r == ENXIO {
            return (r, k);
        }
        if k < SHOW_TRIES {
            pause(SHOW_PAUSE_MS);
        }
    }
    (r, SHOW_TRIES)
}

/// A driver started on a start without a screen (`noscreen`) that finds a pipeline running:
/// its predecessor lit the monitor with the kernel's framebuffer and died before the kernel
/// took the screen. The SCREEN_LATE_SHOW argument for it when the plane shows graphics
/// address 0 with the plane enabled, the first GTT entry (`pte0`) points at the kernel's framebuffer memory
/// (`phys`, SCREEN_LATE_FB's answer: <= 0 when there is none, or a screen was already
/// taken) and the mode is known; `None` otherwise.
pub fn adopt_show(c: &modeset::Current, pte0: u32, phys: i64) -> Option<u64> {
    // (the plane must be on: a predecessor that died in the middle of a mode set left a
    // black pipeline, not a picture to hand over)
    if phys <= 0 || c.plane_ctl & DSP_ENABLE == 0 || c.surface & !0xFFF != 0 || c.mode.hdisplay == 0 || c.mode.vdisplay == 0 || c.stride < c.mode.hdisplay as u32 * 4 {
        return None;
    }
    (crate::gtt::pte_addr(pte0) == Some(phys as u64)).then(|| show_arg(&c.mode, c.stride))
}

/// The framebuffer bytes of a running pipeline (stride x lines, whole pages).
pub fn live_bytes(c: &modeset::Current) -> u64 {
    (c.stride as u64 * c.mode.vdisplay as u64).next_multiple_of(4096)
}

/// The cold bring-up as `resume::bring_up` sees it: one target, no driver state.
pub struct Light<'a> {
    pub hw: &'a mut dyn Hw,
    pub t: Target,
    pub emit: &'a mut dyn FnMut(&str),
    pub pause: &'a mut dyn FnMut(u64),
}

impl resume::Driver for Light<'_> {
    fn hw(&mut self) -> &mut dyn Hw {
        self.hw
    }
    fn sink(&mut self, log: &mut Vec<String>) -> bool {
        let port = self.t.port;
        if self.t.kind == Kind::Hdmi {
            if let (2 | 3, Some(pin)) = (port, gmbus_pin(port)) {
                resume::dual_mode_output(self.hw, pin, log);
            }
            true
        } else {
            let (_, dpcd) = detect(self.hw, port);
            if dpcd[0] != 0 {
                self.t.dpcd = dpcd;
            }
            log.push(format!("resume step 7 DisplayPort sink: DPCD {:02x?}{}", &dpcd[..4], if dpcd[0] == 0 { " (no sink answers on AUX)" } else { "" }));
            dpcd[0] != 0
        }
    }
    fn mode_set(&mut self) -> Result<(), modeset::SetErr> {
        if let Some(c) = modeset::read_state(self.hw) {
            let _ = modeset::disable(self.hw, &c);
        }
        modeset::enable(self.hw, &self.t).map(|_| ())
    }
    fn target(&self) -> String {
        let m = &self.t.mode;
        format!("{}x{} ({} kHz) on port {} ({:?}), surface {:#x} stride {}", m.hdisplay, m.vdisplay, m.clock, letter(self.t.port), self.t.kind, self.t.surface, self.t.stride)
    }
    fn pause_ms(&mut self, ms: u64) {
        (self.pause)(ms)
    }
    fn emit(&mut self, line: &str) {
        (self.emit)(line)
    }
}

/// The target for lighting `port` (`kind`, sink capabilities `dpcd`) with mode `m`, showing
/// `surface` (graphics address) with `stride` bytes per line.
pub fn target(hw: &mut dyn Hw, port: usize, kind: Kind, dpcd: [u8; 16], m: Mode, surface: u32, stride: u32) -> Target {
    let lcpll = hw.mmio_r32(LCPLL_CTL);
    Target { port, kind, mode: m, surface, stride, aux: if kind == Kind::Dp { aux_of(port, lcpll) } else { None }, dpcd, hdmi_buf: 0 }
}

/// Maps `bytes` of physical memory at `phys` at graphics address 0 (uncached GTT entries,
/// as GOP's framebuffer is mapped); the last entry read back.
pub fn map_at_zero(hw: &mut dyn Hw, phys: u64, bytes: u64) {
    let pages = bytes.div_ceil(4096);
    for k in 0..pages {
        hw.mmio_w32(GTT_OFFSET + k as u32 * 4, crate::gtt::pte(phys + k * 4096));
    }
    if pages > 0 {
        let _ = hw.mmio_r32(GTT_OFFSET + (pages as u32 - 1) * 4);
    }
}

/// Steps 1-9 of `resume::bring_up` from cold for target `t` (two tries), every line to
/// `emit` prefixed with `why`.
pub fn light(hw: &mut dyn Hw, snap: &resume::Snapshot, t: Target, why: &str, emit: &mut dyn FnMut(&str), pause: &mut dyn FnMut(u64)) -> resume::Outcome {
    let (port, kind) = (t.port, t.kind);
    let mut l = Light { hw, t, emit, pause };
    resume::bring_up(&mut l, snap, port, kind, why, 2)
}

/// The dark start's evidence line: the hot plug lines, the clocks and the power well, and
/// per port whether an EDID answers.
pub fn evidence(hw: &mut dyn Hw, ports: &[usize]) -> String {
    let mut per = Vec::new();
    for &p in ports {
        let (kind, _) = detect(hw, p);
        let e = read_edid(hw, p, kind);
        per.push(format!("{} {:?} EDID {}", letter(p), kind, if e.is_empty() { String::from("none") } else { format!("{} bytes ({})", e.len(), edid::name(&e).unwrap_or("no name")) }));
    }
    format!(
        "SDEISR {:#x} (monitors on ports {:03b}, bits D C B), SHOTPLUG_CTL {:#x}, LCPLL_CTL {:#x}, PWR_WELL_DRIVER {:#x}, WM0_PIPE_A {:#x}, buffer translations of C {}; {}",
        hw.mmio_r32(SDEISR),
        plugged(hw) >> 1,
        hw.mmio_r32(PCH_PORT_HOTPLUG),
        hw.mmio_r32(LCPLL_CTL),
        hw.mmio_r32(PWR_WELL_DRIVER),
        hw.mmio_r32(WM0_PIPE_A),
        if (0..resume::BUF_TRANS_DWORDS).any(|i| hw.mmio_r32(resume::ddi_buf_trans(2) + 4 * i as u32) != 0) { "set" } else { "all 0" },
        per.join(", ")
    )
}
