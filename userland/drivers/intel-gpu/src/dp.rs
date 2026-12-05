//! DisplayPort for the DDI ports: the link configuration for a mode (rate, lanes, M/N
//! values) and link training (clock recovery, then channel equalisation), as the
//! DisplayPort standard's link training procedure and the Haswell PRM's DDI sequence
//! describe it. The training is plain logic over [`Link`] (AUX and the source's pattern
//! and drive level), so host tests run it against model sinks.

/// DPCD addresses.
pub const DPCD_REV: u32 = 0x000;
/// Max link rate code.
pub const DPCD_MAX_LINK_RATE: u32 = 0x001;
/// Max lane count (bits 4:0), enhanced framing (bit 7).
pub const DPCD_MAX_LANE_COUNT: u32 = 0x002;
/// Training AUX read interval.
pub const DPCD_TRAINING_AUX_RD_INTERVAL: u32 = 0x00E;
/// Link bandwidth set.
pub const DPCD_LINK_BW_SET: u32 = 0x100;
/// Lane count set.
pub const DPCD_LANE_COUNT_SET: u32 = 0x101;
/// Training pattern set.
pub const DPCD_TRAINING_PATTERN_SET: u32 = 0x102;
/// Training lane 0 set (lanes 1-3 follow).
pub const DPCD_TRAINING_LANE0_SET: u32 = 0x103;
/// Lane 0/1 status (2/3 at 0x203).
pub const DPCD_LANE0_1_STATUS: u32 = 0x202;
/// Adjust request lanes 0/1 (2/3 at 0x207).
pub const DPCD_ADJUST_REQUEST_LANE0_1: u32 = 0x206;
/// Sink power state.
pub const DPCD_SET_POWER: u32 = 0x600;

/// Link rate codes: 1.62, 2.7, 5.4 Gbit/s per lane.
pub const RATES: [(u8, u32); 3] = [(0x06, 162_000), (0x0A, 270_000), (0x14, 540_000)];

/// A link configuration.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LinkConfig {
    /// Rate code (DPCD 0x100).
    pub rate: u8,
    /// Link symbol clock in kHz (the rate / 10).
    pub link_khz: u32,
    /// Lanes (1, 2, 4).
    pub lanes: u32,
    /// Enhanced framing.
    pub enhanced: bool,
}

impl LinkConfig {
    /// The PORT_CLK_SEL value of this rate (the LCPLL taps).
    pub fn port_clock(&self) -> u32 {
        match self.rate {
            0x06 => crate::regs::PORT_CLK_LCPLL_810,
            0x0A => crate::regs::PORT_CLK_LCPLL_1350,
            _ => crate::regs::PORT_CLK_LCPLL_2700,
        }
    }
}

/// The smallest link (lowest rate, then fewest lanes) the sink supports that carries
/// `clock_khz` at `bpp` bits per pixel; `caps` is DPCD 0x000.. (at least 3 bytes).
pub fn choose(caps: &[u8], clock_khz: u32, bpp: u32) -> Option<LinkConfig> {
    if caps.len() < 3 {
        return None;
    }
    let max_rate = caps[1];
    let max_lanes = (caps[2] & 0x1F) as u32;
    let need = clock_khz as u64 * bpp as u64;
    for (code, khz) in RATES {
        if code > max_rate {
            break;
        }
        for lanes in [1u32, 2, 4] {
            if lanes > max_lanes {
                break;
            }
            if khz as u64 * lanes as u64 * 8 >= need {
                return Some(LinkConfig { rate: code, link_khz: khz, lanes, enhanced: caps[2] & 0x80 != 0 });
            }
        }
    }
    None
}

/// The data and link M/N values for the transcoder (DATA_M1 with the transfer unit size
/// 64, DATA_N1, LINK_M1, LINK_N1): data M/N = pixel bits / link bits, link M/N = pixel
/// clock / link symbol clock, with N = 2^23 (both M below 2^24).
pub fn m_n(clock_khz: u32, bpp: u32, link: &LinkConfig) -> (u32, u32, u32, u32) {
    const N: u64 = 0x80_0000;
    let data_m = (clock_khz as u64 * bpp as u64 * N / (link.link_khz as u64 * link.lanes as u64 * 8)) as u32;
    let link_m = (clock_khz as u64 * N / link.link_khz as u64) as u32;
    let tu = 63u32 << 25; // TU size 64, minus one
    (tu | (data_m & 0xFF_FFFF), N as u32, link_m & 0xFF_FFFF, N as u32)
}

/// Source training patterns.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Pattern {
    /// Pattern 1 (clock recovery).
    One,
    /// Pattern 2 (channel equalisation).
    Two,
    /// Idle pattern.
    Idle,
    /// Normal pixels.
    Normal,
}

/// What training needs from the hardware.
pub trait Link {
    /// The source sends `p` with drive level `index` (Haswell DDI buffer translation entry:
    /// see [`drive_index`]).
    fn set_source(&mut self, p: Pattern, index: u32);
    /// DPCD write.
    fn dpcd_write(&mut self, addr: u32, b: &[u8]) -> Result<(), ()>;
    /// DPCD read.
    fn dpcd_read(&mut self, addr: u32, b: &mut [u8]) -> Result<(), ()>;
    /// Waits.
    fn delay_us(&mut self, us: u64);
}

/// The highest pre-emphasis level the Haswell DDI buffer offers at voltage swing level
/// `v` (400/600/800 mV: 9.5/6/3.5 dB); swing level 3 (1200 mV) is not offered.
pub fn max_preemph(v: u8) -> u8 {
    match v {
        0 => 3,
        1 => 2,
        _ => 1,
    }
}

/// The DDI buffer translation entry (PRM's DisplayPort table order) for swing `v` and
/// pre-emphasis `p`: 0-3 at 400 mV, 4-6 at 600 mV, 7-8 at 800 mV.
pub fn drive_index(v: u8, p: u8) -> u32 {
    let p = p.min(max_preemph(v.min(2))) as u32;
    match v.min(2) {
        0 => p,
        1 => 4 + p,
        _ => 7 + p,
    }
}

/// The result of training.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Trained {
    /// Final voltage swing level.
    pub swing: u8,
    /// Final pre-emphasis level.
    pub preemph: u8,
    /// Clock recovery rounds.
    pub cr_rounds: u32,
    /// Equalisation rounds.
    pub eq_rounds: u32,
}

/// Why training failed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TrainErr {
    /// AUX failed.
    Aux,
    /// Clock recovery never completed.
    ClockRecovery,
    /// Channel equalisation never completed.
    Equalisation,
}

fn lane_bits(status: &[u8; 6], lane: u32) -> u8 {
    (status[(lane / 2) as usize] >> (4 * (lane % 2))) & 0xF
}

fn requested(status: &[u8; 6], lanes: u32) -> (u8, u8) {
    let mut v = 0u8;
    let mut p = 0u8;
    for l in 0..lanes {
        let r = (status[4 + (l / 2) as usize] >> (4 * (l % 2))) & 0xF;
        v = v.max(r & 3);
        p = p.max((r >> 2) & 3);
    }
    let v = v.min(2);
    (v, p.min(max_preemph(v)))
}

fn lane_set(v: u8, p: u8) -> u8 {
    let mut b = v | (p << 3);
    if v >= 2 {
        b |= 1 << 2; // max swing reached
    }
    if p >= max_preemph(v) {
        b |= 1 << 5; // max pre-emphasis reached
    }
    b
}

fn read_status<L: Link>(l: &mut L) -> Result<[u8; 6], TrainErr> {
    let mut s = [0u8; 6];
    l.dpcd_read(DPCD_LANE0_1_STATUS, &mut s).map_err(|_| TrainErr::Aux)?;
    Ok(s)
}

/// Trains `cfg`'s link: clock recovery with pattern 1 (up to 5 rounds at one swing, the
/// swing raised as the sink asks), then equalisation with pattern 2 (up to 5 rounds),
/// then training off. `interval_us` is the sink's equalisation read interval. Leaves the
/// source sending the idle pattern on success.
pub fn train<L: Link>(l: &mut L, cfg: &LinkConfig, interval_us: u64) -> Result<Trained, TrainErr> {
    let lanes = cfg.lanes;
    l.dpcd_write(DPCD_SET_POWER, &[1]).map_err(|_| TrainErr::Aux)?;
    l.dpcd_write(DPCD_LINK_BW_SET, &[cfg.rate, lanes as u8 | if cfg.enhanced { 0x80 } else { 0 }]).map_err(|_| TrainErr::Aux)?;
    let (mut v, mut p) = (0u8, 0u8);
    l.set_source(Pattern::One, drive_index(v, p));
    let mut set = [0u8; 5];
    set[0] = 0x21; // pattern 1, scrambling off
    for b in set[1..=lanes as usize].iter_mut() {
        *b = lane_set(v, p);
    }
    l.dpcd_write(DPCD_TRAINING_PATTERN_SET, &set[..=lanes as usize]).map_err(|_| TrainErr::Aux)?;
    // Clock recovery
    let mut rounds = 0;
    let mut same = 0;
    loop {
        rounds += 1;
        l.delay_us(100);
        let s = read_status(l)?;
        if (0..lanes).all(|n| lane_bits(&s, n) & 1 != 0) {
            break;
        }
        let (nv, np) = requested(&s, lanes);
        if nv == v {
            same += 1;
        } else {
            same = 0;
        }
        if same >= 5 || rounds > 20 || (v >= 2 && nv >= 2 && same >= 1 && np == p) {
            l.set_source(Pattern::Idle, 0);
            let _ = l.dpcd_write(DPCD_TRAINING_PATTERN_SET, &[0]);
            return Err(TrainErr::ClockRecovery);
        }
        v = nv;
        p = np;
        l.set_source(Pattern::One, drive_index(v, p));
        let b = [lane_set(v, p); 4];
        l.dpcd_write(DPCD_TRAINING_LANE0_SET, &b[..lanes as usize]).map_err(|_| TrainErr::Aux)?;
    }
    let cr_rounds = rounds;
    // Channel equalisation
    l.set_source(Pattern::Two, drive_index(v, p));
    let mut set = [0u8; 5];
    set[0] = 0x22; // pattern 2, scrambling off
    for b in set[1..=lanes as usize].iter_mut() {
        *b = lane_set(v, p);
    }
    l.dpcd_write(DPCD_TRAINING_PATTERN_SET, &set[..=lanes as usize]).map_err(|_| TrainErr::Aux)?;
    let mut eq = 0;
    loop {
        eq += 1;
        l.delay_us(interval_us.max(400));
        let s = read_status(l)?;
        let cr = (0..lanes).all(|n| lane_bits(&s, n) & 1 != 0);
        let done = (0..lanes).all(|n| lane_bits(&s, n) & 7 == 7) && s[2] & 1 != 0;
        if done {
            break;
        }
        if !cr || eq >= 5 {
            l.set_source(Pattern::Idle, 0);
            let _ = l.dpcd_write(DPCD_TRAINING_PATTERN_SET, &[0]);
            return Err(TrainErr::Equalisation);
        }
        let (nv, np) = requested(&s, lanes);
        v = nv;
        p = np;
        l.set_source(Pattern::Two, drive_index(v, p));
        let b = [lane_set(v, p); 4];
        l.dpcd_write(DPCD_TRAINING_LANE0_SET, &b[..lanes as usize]).map_err(|_| TrainErr::Aux)?;
    }
    l.set_source(Pattern::Idle, drive_index(v, p));
    l.dpcd_write(DPCD_TRAINING_PATTERN_SET, &[0]).map_err(|_| TrainErr::Aux)?;
    Ok(Trained { swing: v, preemph: p, cr_rounds, eq_rounds: eq })
}

/// A DisplayPort dual-mode (DP++) adapter as its I2C registers at address 0x40 describe it
/// (VESA DisplayPort Dual-Mode Standard: the ID "DP-HDMI ADAPTOR\x04" at 0x00, the
/// adaptor ID at 0x10, type 2's maximum TMDS clock at 0x1D in 2.5 MHz steps).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DualMode {
    /// Type 2 (says so in its adaptor ID); type 1 otherwise.
    pub type2: bool,
    /// The fastest pixel clock (kHz) it passes in HDMI mode.
    pub max_tmds_khz: u32,
}

/// The adapter of a DP++ socket driven in HDMI mode, from the first 32 bytes at I2C address
/// 0x40 (`None`: nothing answered there, so a type 1 adapter that does not implement the
/// registers, or a plain cable). Type 1: 165 MHz.
pub fn dual_mode(id: Option<&[u8]>) -> DualMode {
    const TYPE1: DualMode = DualMode { type2: false, max_tmds_khz: 165_000 };
    let Some(b) = id else { return TYPE1 };
    if b.len() < 0x1E || &b[..16] != b"DP-HDMI ADAPTOR\x04" {
        return TYPE1;
    }
    if b[0x10] & 0xF0 == 0xA0 {
        let max = b[0x1D] as u32 * 2500;
        return DualMode { type2: true, max_tmds_khz: if max >= 165_000 { max } else { 165_000 } };
    }
    TYPE1
}

/// The sink as its DPCD receiver capabilities (0x000-0x00F) describe it, for the log: the
/// revision, link rate and lanes, and whether it is a branch device (a converter: its
/// downstream port type from DOWNSTREAMPORT_PRESENT, 0x005 bits 2:1).
pub fn describe(c: &[u8; 16]) -> alloc::string::String {
    let rate = match c[1] {
        0x06 => "1.62",
        0x0A => "2.7",
        0x14 => "5.4",
        _ => "?",
    };
    let mut s = alloc::format!("DPCD {}.{}, {} Gb/s x {} lanes", c[0] >> 4, c[0] & 0xF, rate, c[2] & 0x1F);
    if c[5] & 1 != 0 {
        let t = match c[5] >> 1 & 3 {
            0 => "DisplayPort",
            1 => "VGA",
            2 => "DVI/HDMI",
            _ => "other",
        };
        s.push_str(alloc::format!(", branch device (converter to {})", t).as_str());
    } else {
        s.push_str(", a DisplayPort monitor");
    }
    s
}

/// Whether a trained link still holds: every one of `lanes` lanes has clock recovery,
/// channel equalisation and symbol lock, and the lanes are aligned (`s` = DPCD 0x202-0x204,
/// as the DP 1.2 standard's lane status bytes).
pub fn link_ok(s: &[u8; 3], lanes: u32) -> bool {
    if lanes == 0 || lanes > 4 {
        return false;
    }
    let all = (0..lanes).all(|l| (s[l as usize / 2] >> (4 * (l % 2))) & 0x7 == 0x7);
    all && s[2] & 1 != 0
}
