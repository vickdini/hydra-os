// w21-w begin (the whole file)
//! The TX power of each rate (step W2): the efuse's calibrated base per channel group, the
//! power-by-rate offsets and the **world regulatory domain's** power limits, as Linux rtw88
//! computes them (`rtw_phy_get_tx_power_index` and its helpers in `phy.c`:
//! `rtw_parse_tbl_bb_pg`, `rtw_phy_tx_power_by_rate_config`, `rtw_parse_tbl_txpwr_lmt`,
//! `rtw_xref_txpwr_lmt`, `rtw_phy_tx_power_limit_config`, `rtw_get_channel_group`), and the
//! 8821C's TX AGC registers (`rtw8821c_set_tx_power_index` in `rtw8821c.c`). Ported under
//! the BSD-3-Clause licence (see `THIRD-PARTY.md`).
//!
//! Hydra has no country setting, so the limit is Linux's `RTW_REGD_WW`: for every rate
//! section, channel and width, the **lowest** limit any regulatory domain of Realtek's table
//! gives (FCC, ETSI, MKK, IC, KCC, ACMA, Chile, Ukraine, Mexico, CN, Qatar, UK). Only 20 MHz
//! and one spatial stream are used (the 8821C is 1T1R; W2 joins at 20 MHz).
//!
//! Differences from Linux (both make the power lower or equal, never higher):
//! - an index that would go below 0 is 0 (Linux's `u8` arithmetic would wrap it to the
//!   maximum);
//! - an efuse without TX power calibration (a base above the maximum index, 0xff) uses
//!   [`DEFAULT_BASE`] instead of the raw value.

use crate::tables::{BB_PG, TXPWR_LMT};

/// `max_power_index` of the 8821C.
pub const MAX_INDEX: u8 = 0x3f;
/// The base index taken when the efuse has none (a conservative value: about half of the
/// usual calibrated 2.4 GHz bases).
pub const DEFAULT_BASE: u8 = 0x20;

/// Descriptor rates (`enum rtw_desc_rate`).
pub const RATE_1M: u8 = 0x00;
pub const RATE_11M: u8 = 0x03;
pub const RATE_6M: u8 = 0x04;
pub const RATE_54M: u8 = 0x0b;
pub const RATE_MCS0: u8 = 0x0c;
pub const RATE_MCS7: u8 = 0x13;
pub const RATE_MCS31: u8 = 0x2b;
pub const RATE_VHT1SS_MCS0: u8 = 0x2c;
pub const RATE_VHT1SS_MCS9: u8 = 0x35;
/// `DESC_RATE_MAX`.
pub const RATE_MAX: usize = 0x54;

/// Rate sections (`enum rtw_rate_section`) this chip uses.
pub const RS_CCK: usize = 0;
pub const RS_OFDM: usize = 1;
pub const RS_HT_1S: usize = 2;
pub const RS_VHT_1S: usize = 4;
const RS_NUM: usize = 10;

/// The rates of each section used here (`rtw_cck_rates`, ...), in register order.
pub const CCK: [u8; 4] = [0x00, 0x01, 0x02, 0x03];
pub const OFDM: [u8; 8] = [0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b];
pub const HT_1S: [u8; 8] = [0x0c, 0x0d, 0x0e, 0x0f, 0x10, 0x11, 0x12, 0x13];
pub const VHT_1S: [u8; 10] = [0x2c, 0x2d, 0x2e, 0x2f, 0x30, 0x31, 0x32, 0x33, 0x34, 0x35];

fn section(rs: usize) -> &'static [u8] {
    match rs {
        RS_CCK => &CCK,
        RS_OFDM => &OFDM,
        RS_HT_1S => &HT_1S,
        _ => &VHT_1S,
    }
}

/// The 2.4 GHz part of one RF path's efuse TX power table (`struct rtw_2g_txpwr_idx`, the
/// one-stream fields).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Pwr2g {
    pub cck_base: [u8; 6],
    pub bw40_base: [u8; 5],
    pub ht_1s_ofdm: i8,
    pub ht_1s_bw20: i8,
}

/// The 5 GHz part (`struct rtw_5g_txpwr_idx`, the one-stream fields).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Pwr5g {
    pub bw40_base: [u8; 14],
    pub ht_1s_ofdm: i8,
    pub ht_1s_bw20: i8,
}

/// Path A's TX power table.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Efuse {
    pub g2: Pwr2g,
    pub g5: Pwr5g,
}

/// `struct rtw_txpwr_idx` is 42 bytes; the table starts at 0x10 of the logical map.
pub const TABLE_OFF: usize = 0x10;
pub const PATH_SIZE: usize = 42;

/// A signed 4-bit field (`s8 x:4`).
fn s4(v: u8) -> i8 {
    ((v << 4) as i8) >> 4
}

/// Path A's table from logical map `log` (`rtw8821c_read_efuse`: RFE types 2 and 4 take
/// path B's 2.4 GHz part for path A).
pub fn parse(log: &[u8], rfe_option: u8) -> Option<Efuse> {
    let p0 = log.get(TABLE_OFF..TABLE_OFF + PATH_SIZE)?;
    let p1 = log.get(TABLE_OFF + PATH_SIZE..TABLE_OFF + 2 * PATH_SIZE)?;
    let g2src = if rfe_option == 2 || rfe_option == 4 { p1 } else { p0 };
    let mut e = Efuse::default();
    e.g2.cck_base.copy_from_slice(&g2src[0..6]);
    e.g2.bw40_base.copy_from_slice(&g2src[6..11]);
    e.g2.ht_1s_ofdm = s4(g2src[11] & 0xf);
    e.g2.ht_1s_bw20 = s4(g2src[11] >> 4);
    e.g5.bw40_base.copy_from_slice(&p0[18..32]);
    e.g5.ht_1s_ofdm = s4(p0[32] & 0xf);
    e.g5.ht_1s_bw20 = s4(p0[32] >> 4);
    Some(e)
}

/// `rtw_get_channel_group`.
pub fn channel_group(ch: u8, rate: u8) -> usize {
    match ch {
        1 | 2 | 36 | 38 | 40 | 42 => 0,
        3..=5 | 44 | 46 | 48 | 50 => 1,
        6..=8 | 52 | 54 | 56 | 58 => 2,
        9..=11 | 60 | 62 | 64 => 3,
        12 | 13 | 100 | 102 | 104 | 106 => 4,
        14 => {
            if rate <= RATE_11M {
                5
            } else {
                4
            }
        }
        108 | 110 | 112 | 114 => 5,
        116 | 118 | 120 | 122 => 6,
        124 | 126 | 128 | 130 => 7,
        132 | 134 | 136 | 138 => 8,
        140 | 142 | 144 => 9,
        149 | 151 | 153 | 155 => 10,
        157 | 159 | 161 => 11,
        165 | 167 | 169 | 171 => 12,
        173 | 175 | 177 => 13,
        _ => 0,
    }
}

/// `rtw_channel_idx_5g`.
const CH_5G: [u8; 49] = [
    36, 38, 40, 42, 44, 46, 48, 52, 54, 56, 58, 60, 62, 64, 100, 102, 104, 106, 108, 110, 112, 116, 118, 120, 122, 124, 126, 128, 132, 134, 136, 138, 140, 142, 144, 149, 151, 153, 155, 157, 159, 161, 165, 167, 169, 171, 173, 175, 177,
];

/// `rtw_channel_to_idx`.
fn ch_idx(band5: bool, ch: u8) -> Option<usize> {
    if band5 {
        CH_5G.iter().position(|&c| c == ch)
    } else if (1..=14).contains(&ch) {
        Some(ch as usize - 1)
    } else {
        None
    }
}

fn base_valid(b: u8) -> u8 {
    if b > MAX_INDEX {
        DEFAULT_BASE
    } else {
        b
    }
}

/// The efuse base of `rate` at 20 MHz on `ch` (`rtw_phy_get_2g/5g_tx_power_index`, one
/// stream, `txgi_factor` 1).
pub fn base(e: &Efuse, ch: u8, rate: u8) -> i32 {
    let group = channel_group(ch, rate);
    let mcs = (RATE_MCS0..=RATE_MCS31).contains(&rate) || rate >= RATE_VHT1SS_MCS0;
    if ch <= 14 {
        let mut p = if rate <= RATE_11M { base_valid(e.g2.cck_base[group.min(5)]) as i32 } else { base_valid(e.g2.bw40_base[group.min(4)]) as i32 };
        if (RATE_6M..=RATE_54M).contains(&rate) {
            p += e.g2.ht_1s_ofdm as i32;
        }
        if mcs {
            p += e.g2.ht_1s_bw20 as i32;
        }
        p
    } else {
        let mut p = base_valid(e.g5.bw40_base[group.min(13)]) as i32;
        if mcs {
            p += e.g5.ht_1s_bw20 as i32;
        } else {
            p += e.g5.ht_1s_ofdm as i32;
        }
        p
    }
}

/// The power-by-rate table, path A: `[band][rate]` offsets (BCD values of the table, minus
/// their section's base: `rtw_phy_tx_power_by_rate_config`), and each section's base.
pub struct ByRate {
    pub offset: [[i8; RATE_MAX]; 2],
    pub base: [[i8; RS_NUM]; 2],
}

fn bcd(v: u32, i: u32) -> i8 {
    let b = (v >> (8 * i)) & 0xff;
    ((b >> 4) * 10 + (b & 0xf)) as i8
}

/// `rtw_phy_get_rate_values_of_txpwr_by_rate` for the path A registers the 8821C's table
/// uses (0xc20..0xc44): the rates and their values.
fn pg_rates(addr: u32, data: u32) -> Option<([u8; 4], [i8; 4])> {
    let rates: [u8; 4] = match addr {
        0xc20 => [0x00, 0x01, 0x02, 0x03],
        0xc24 => [0x04, 0x05, 0x06, 0x07],
        0xc28 => [0x08, 0x09, 0x0a, 0x0b],
        0xc2c => [0x0c, 0x0d, 0x0e, 0x0f],
        0xc30 => [0x10, 0x11, 0x12, 0x13],
        0xc34 => [0x14, 0x15, 0x16, 0x17],
        0xc38 => [0x18, 0x19, 0x1a, 0x1b],
        0xc3c => [0x2c, 0x2d, 0x2e, 0x2f],
        0xc40 => [0x30, 0x31, 0x32, 0x33],
        0xc44 => [0x34, 0x35, 0x36, 0x37],
        0xc48 => [0x38, 0x39, 0x3a, 0x3b],
        0xc4c => [0x3c, 0x3d, 0x3e, 0x3f],
        _ => return None,
    };
    Some((rates, [bcd(data, 0), bcd(data, 1), bcd(data, 2), bcd(data, 3)]))
}

/// The two-stream sections' rates (for the base computation only).
const HT_2S: [u8; 8] = [0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b];
const VHT_2S: [u8; 10] = [0x36, 0x37, 0x38, 0x39, 0x3a, 0x3b, 0x3c, 0x3d, 0x3e, 0x3f];

impl ByRate {
    /// From the generated `BB_PG` table (path A rows).
    pub fn load() -> ByRate {
        let mut b = ByRate { offset: [[0; RATE_MAX]; 2], base: [[0; RS_NUM]; 2] };
        for &(band, path, _txnum, addr, _mask, data) in BB_PG {
            if path != 0 || band > 1 {
                continue;
            }
            if let Some((rates, vals)) = pg_rates(addr, data) {
                for i in 0..4 {
                    b.offset[band as usize][rates[i] as usize] = vals[i];
                }
            }
        }
        // rtw_phy_tx_power_by_rate_config: each section relative to its base rate (the
        // last, or MCS7 for the VHT sections)
        let sections: [(usize, &[u8]); 6] = [(RS_CCK, &CCK), (RS_OFDM, &OFDM), (RS_HT_1S, &HT_1S), (3, &HT_2S), (RS_VHT_1S, &VHT_1S), (5, &VHT_2S)];
        for band in 0..2 {
            for (rs, rates) in sections {
                let bi = if rates.len() == 10 { rates[7] } else { rates[rates.len() - 1] };
                let base = b.offset[band][bi as usize];
                b.base[band][rs] = base;
                for &r in rates {
                    b.offset[band][r as usize] = b.offset[band][r as usize].wrapping_sub(base);
                }
            }
        }
        b
    }
}

/// The world domain's limit (relative to the power-by-rate base, as Linux keeps it) for
/// rate section `rs` at 20 MHz on `ch`: the lowest limit of any regulatory domain of the
/// table, cross-referenced between HT and VHT at 5 GHz (`rtw_xref_5g_txpwr_lmt`). `None`:
/// the table has no limit there (Linux: the maximum index).
pub fn ww_limit_raw(band5: bool, rs: usize, ch: u8) -> Option<i8> {
    let lim = |rs: usize| -> Option<i8> {
        let idx = ch_idx(band5, ch)?;
        let mut m: Option<i8> = None;
        for &(regd, band, bw, r, c, l) in TXPWR_LMT {
            if band as usize != band5 as usize || bw != 0 || r as usize != rs || regd > 11 {
                continue;
            }
            if ch_idx(band5, c) != Some(idx) {
                continue;
            }
            let l = l.clamp(-(MAX_INDEX as i8), MAX_INDEX as i8);
            m = Some(m.map_or(l, |x: i8| x.min(l)));
        }
        m
    };
    let own = lim(rs);
    if band5 && (rs == RS_HT_1S || rs == RS_VHT_1S) {
        // xref: an unassigned one of the pair takes the other's
        let other = lim(if rs == RS_HT_1S { RS_VHT_1S } else { RS_HT_1S });
        return own.or(other);
    }
    own
}

// w25-w begin
/// The limit of regulatory domain `regd` (`regd.rs`'s numbers, rtw88's `RTW_REGD_*`) for
/// rate section `rs` at 20 MHz on `ch`, HT/VHT cross-referenced at 5 GHz; the world
/// domain's ([`ww_limit_raw`]: the lowest of all) for [`crate::regd::WW`] or where the
/// table has nothing for `regd` (never above what step W2 used without a country).
pub fn regd_limit_raw(regd: u8, band5: bool, rs: usize, ch: u8) -> Option<i8> {
    if regd >= crate::regd::WW {
        return ww_limit_raw(band5, rs, ch);
    }
    let lim = |rs: usize| -> Option<i8> {
        let idx = ch_idx(band5, ch)?;
        TXPWR_LMT
            .iter()
            .find(|&&(r, band, bw, x, c, _)| r == regd && band as usize == band5 as usize && bw == 0 && x as usize == rs && ch_idx(band5, c) == Some(idx))
            .map(|e| e.5.clamp(-(MAX_INDEX as i8), MAX_INDEX as i8))
    };
    let own = lim(rs);
    let own = if band5 && (rs == RS_HT_1S || rs == RS_VHT_1S) { own.or_else(|| lim(if rs == RS_HT_1S { RS_VHT_1S } else { RS_HT_1S })) } else { own };
    own.or_else(|| ww_limit_raw(band5, rs, ch))
}
// w25-w end

/// What [`index`] found for one rate (for the log and the tests).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Parts {
    pub base: i32,
    pub by_rate: i8,
    pub limit: i8,
    pub index: u8,
}

/// The rate section of `rate` (`rtw_phy_rate_to_rate_section`), one-stream rates only.
pub fn rate_section(rate: u8) -> Option<usize> {
    match rate {
        0x00..=0x03 => Some(RS_CCK),
        0x04..=0x0b => Some(RS_OFDM),
        0x0c..=0x13 => Some(RS_HT_1S),
        0x2c..=0x35 => Some(RS_VHT_1S),
        _ => None,
    }
}

/// `rtw_phy_get_tx_power_index` for path A, 20 MHz, the world domain.
pub fn index(e: &Efuse, br: &ByRate, ch: u8, rate: u8) -> Parts {
    let band5 = ch > 14;
    let b = band5 as usize;
    let base = base(e, ch, rate);
    let by_rate = br.offset[b][rate as usize % RATE_MAX];
    let rs = rate_section(rate).unwrap_or(RS_OFDM);
    // rtw_phy_tx_power_limit_config: the limit relative to the section's by-rate base
    // (path 0's); no entry: the maximum index (then the by-rate offset decides)
    // w25-w: the limit of the country's domain (the world domain's without one)
    let limit = match regd_limit_raw(crate::regd::power_domain(ch), band5, rs, ch) {
        Some(l) => l.saturating_sub(br.base[b][rs]),
        None => (MAX_INDEX as i8).saturating_sub(br.base[b][rs]),
    };
    let p = base + by_rate.min(limit) as i32;
    Parts { base, by_rate, limit, index: p.clamp(0, MAX_INDEX as i32) as u8 }
}

/// The TX AGC register writes for channel `ch` (`rtw8821c_set_tx_power_index`, path A):
/// `(register, value)`, four rates per register at `0x1d00 + (rate & 0xfc)`. CCK rates
/// are 0 at 5 GHz (they are never sent there).
pub fn agc_writes(e: &Efuse, br: &ByRate, ch: u8) -> alloc::vec::Vec<(u32, u32)> {
    let mut out = alloc::vec::Vec::new();
    let mut word = 0u32;
    for rs in [RS_CCK, RS_OFDM, RS_HT_1S, RS_VHT_1S] {
        for &rate in section(rs) {
            let idx = if rs == RS_CCK && ch > 14 { 0 } else { index(e, br, ch, rate).index };
            let shift = (rate & 3) as u32;
            word |= (idx as u32) << (shift * 8);
            if shift == 3 || rate == RATE_VHT1SS_MCS9 {
                out.push((0x1d00 + (rate & 0xfc) as u32, word));
                word = 0;
            }
        }
    }
    out
}
// w21-w end
