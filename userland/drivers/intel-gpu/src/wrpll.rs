//! The Haswell WRPLL for HDMI/DVI: dividers for a pixel clock, from the PLL's description
//! in Intel's Haswell PRM (vol 12, "WRPLL"): the 2700 MHz LCPLL reference, the VCO at
//! `ref * N2 / R2` (2400-4800 MHz, `ref * 2 / R2` between 48 and 400 MHz), the output
//! `VCO / (5 * P)` with an even post divider P of 2-64. The search picks the dividers with
//! the smallest error (ties: the higher reference, then the lower VCO).

/// The LCPLL reference in kHz.
pub const REF_KHZ: u64 = 2_700_000;
const VCO_MIN: u64 = 2_400_000;
const VCO_MAX: u64 = 4_800_000;
const REFDIV_MIN: u64 = 48_000;
const REFDIV_MAX: u64 = 400_000;

/// WRPLL dividers (the register's fields).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Dividers {
    /// R2 (bits 7:0).
    pub r2: u32,
    /// N2 (bits 23:16).
    pub n2: u32,
    /// P (bits 13:8).
    pub p: u32,
}

impl Dividers {
    /// The pixel clock these give, in Hz.
    pub fn clock_hz(&self) -> u64 {
        REF_KHZ * 1000 * self.n2 as u64 / (self.r2 as u64 * 5 * self.p as u64)
    }
    /// The VCO in kHz.
    pub fn vco_khz(&self) -> u64 {
        REF_KHZ * self.n2 as u64 / self.r2 as u64
    }
    /// The WRPLL_CTL value (enabled, LCPLL reference).
    pub fn ctl(&self) -> u32 {
        crate::regs::WRPLL_ENABLE | crate::regs::WRPLL_REF_LCPLL | (self.n2 & 0xFF) << 16 | (self.p & 0x3F) << 8 | (self.r2 & 0xFF)
    }
    /// Reads the fields back from a WRPLL_CTL value.
    pub fn from_ctl(v: u32) -> Dividers {
        Dividers { r2: v & 0xFF, n2: (v >> 16) & 0xFF, p: (v >> 8) & 0x3F }
    }
}

/// The dividers for pixel clock `khz` and their error in parts per million (`None` when
/// no setting is within `max_ppm`).
pub fn calc(khz: u32, max_ppm: u64) -> Option<(Dividers, u64)> {
    let target = khz as u64 * 1000; // Hz
    if target == 0 {
        return None;
    }
    let mut best: Option<(Dividers, u64)> = None;
    let r2_min = (2 * REF_KHZ).div_ceil(REFDIV_MAX);
    let r2_max = 2 * REF_KHZ / REFDIV_MIN;
    for r2 in r2_min..=r2_max.min(255) {
        for p in (2..=64u64).step_by(2) {
            // n2 = target * 5 * p * r2 / ref, rounded
            let num = target * 5 * p * r2;
            let den = REF_KHZ * 1000;
            let n2 = (num + den / 2) / den;
            if n2 == 0 || n2 > 255 {
                continue;
            }
            let vco = REF_KHZ * n2 / r2;
            if !(VCO_MIN..=VCO_MAX).contains(&vco) {
                continue;
            }
            let d = Dividers { r2: r2 as u32, n2: n2 as u32, p: p as u32 };
            let got = REF_KHZ * 1000 * n2 / (r2 * 5 * p);
            let ppm = got.abs_diff(target) * 1_000_000 / target;
            let better = match best {
                None => true,
                Some((b, bp)) => ppm < bp || (ppm == bp && (r2 < b.r2 as u64 || (r2 == b.r2 as u64 && vco < b.vco_khz()))),
            };
            if better {
                best = Some((d, ppm));
            }
        }
    }
    best.filter(|(_, ppm)| *ppm <= max_ppm)
}
