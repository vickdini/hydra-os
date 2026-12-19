//! The baseband and RF ("PHY"): the conditional register tables, RF register access, the
//! 8821C's PHY set-up and channel switch, the receive gain. Ported from Linux's `phy.c`
//! (`rtw_parse_tbl_phy_cond`, `check_positive`, `rtw_phy_setup_phy_cond`, `rtw_phy_cfg_*`,
//! `rtw_phy_read_rf`, `rtw_phy_write_rf_reg_sipi`, `rtw_phy_dig_write`), `mac.c`
//! (`rtw_set_channel_mac`) and `rtw8821c.c` (`rtw8821c_phy_set_param`,
//! `rtw8821c_set_channel*`, `rtw8821c_switch_rf_set`) under the BSD-3-Clause licence (see
//! `THIRD-PARTY.md`).
//!
//! Not ported in this step (they matter for sending): TX power tables and limits, power
//! tracking, IQ calibration, the CCK packet-detection and EDCCA tuning, beamforming.

use crate::hw::{Bus, Hw, Res};
use crate::regs::*;

/// The driver's side of a table condition (`struct rtw_phy_cond`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Cond {
    pub cut: u8,
    pub pkg: u8,
    pub intf: u8,
    pub rfe: u8,
}

/// `INTF_USB`.
pub const INTF_USB: u8 = 1 << 1;

impl Cond {
    /// `rtw_phy_setup_phy_cond` for USB.
    pub fn new(cut_version: u8, pkg_type: u8, rfe: u8) -> Cond {
        Cond { cut: if cut_version != 0 { cut_version } else { 15 }, pkg: if pkg_type != 0 { pkg_type } else { 15 }, intf: INTF_USB, rfe }
    }

    /// `check_positive`: whether table condition word `w0` holds for this chip.
    pub fn holds(&self, w0: u32) -> bool {
        let rfe = (w0 & 0xff) as u8;
        let intf = ((w0 >> 8) & 0xf) as u8;
        let pkg = ((w0 >> 12) & 0xf) as u8;
        let cut = ((w0 >> 24) & 0xf) as u8;
        !(cut != 0 && cut != self.cut) && !(pkg != 0 && pkg != self.pkg) && !(intf != 0 && intf != self.intf) && rfe == self.rfe
    }
}

/// `(address, value)` pairs of `table` that apply to `cond` (`rtw_parse_tbl_phy_cond`).
/// Words with bit 31 open, continue or end a condition block (bits 28..29: IF, ELIF, ELSE,
/// ENDIF); words with bit 30 check the condition opened last.
pub fn select(table: &[u32], cond: &Cond, mut f: impl FnMut(u32, u32)) {
    let (mut matched, mut skipped) = (true, false);
    let mut pos = 0u32;
    for p in table.chunks_exact(2) {
        let (w0, w1) = (p[0], p[1]);
        if w0 & (1 << 31) != 0 {
            match (w0 >> 28) & 3 {
                3 => {
                    matched = true;
                    skipped = false;
                }
                2 => matched = !skipped,
                _ => pos = w0,
            }
        } else if w0 & (1 << 30) != 0 {
            if !skipped {
                if cond.holds(pos) {
                    matched = true;
                    skipped = true;
                } else {
                    matched = false;
                    skipped = false;
                }
            } else {
                matched = false;
            }
        } else if matched {
            f(w0, w1);
        }
    }
}

/// An entry of a table, applied (`rtw_phy_cfg_mac`, `_agc`, `_bb`, `_rf`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    Mac,
    Agc,
    Bb,
    RfA,
}

/// Loads `table` (with the conditions for `cond`) into the chip.
pub fn load<B: Bus>(hw: &mut Hw<B>, table: &[u32], kind: Kind, cond: &Cond) -> Res<()> {
    let mut err = None;
    select(table, cond, |addr, data| {
        if err.is_some() {
            return;
        }
        let r = match kind {
            Kind::Mac => hw.w8(addr, data as u8),
            Kind::Agc => hw.w32(addr, data),
            Kind::Bb => match addr {
                0xfe => Ok(hw.delay_ms(50)),
                0xfd => Ok(hw.delay_ms(5)),
                0xfc => Ok(hw.delay_ms(1)),
                0xfb => Ok(hw.delay_us(50)),
                0xfa => Ok(hw.delay_us(5)),
                0xf9 => Ok(hw.delay_us(1)),
                _ => hw.w32(addr, data),
            },
            Kind::RfA => match addr {
                0xffe => Ok(hw.delay_ms(50)),
                0xfe => Ok(hw.delay_us(100)),
                _ => write_rf(hw, addr, RFREG_MASK, data).map(|_| hw.delay_us(1)),
            },
        };
        if let Err(e) = r {
            err = Some(e);
        }
    });
    err.map_or(Ok(()), Err)
}

/// `rf_base_addr[A]`, `rf_sipi_addr[A]`.
const RF_BASE_A: u32 = 0x2800;
const RF_SIPI_A: u32 = 0xc90;

/// `rtw_phy_read_rf` (path A): a direct read.
pub fn read_rf<B: Bus>(hw: &mut Hw<B>, addr: u32, mask: u32) -> Res<u32> {
    hw.r32_mask(RF_BASE_A + ((addr & 0xff) << 2), mask & RFREG_MASK)
}

/// `rtw_phy_write_rf_reg_sipi` (path A): through the serial interface; a partial mask
/// reads the old value first.
pub fn write_rf<B: Bus>(hw: &mut Hw<B>, addr: u32, mask: u32, mut data: u32) -> Res<()> {
    let addr = addr & 0xff;
    let mask = mask & RFREG_MASK;
    if mask != RFREG_MASK {
        let old = read_rf(hw, addr, RFREG_MASK)?;
        data = (old & !mask) | (data << crate::hw::ffs(mask));
    }
    hw.w32(RF_SIPI_A, ((addr << 20) | (data & 0x000f_ffff)) & 0x0fff_ffff)?;
    hw.delay_us(13);
    Ok(())
}

/// What [`set_param`] read back for the channel switch (`hal->ch_param`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ChParam(pub [u32; 3]);

/// `rtw8821c_phy_set_param` (without the TX power-tracking and beamforming state, which
/// only the sending side uses; their register writes are kept).
pub fn set_param<B: Bus>(hw: &mut Hw<B>, cond: &Cond, btg_agc: bool, crystal_cap: u8) -> Res<ChParam> {
    // power on BB/RF domain, toggle BB reset
    let mut val = hw.r8(REG_SYS_FUNC_EN)?;
    val |= BIT_FEN_PCIEA as u8;
    hw.w8(REG_SYS_FUNC_EN, val)?;
    val |= (BIT_FEN_BB_RSTB | BIT_FEN_BB_GLB_RST) as u8;
    hw.w8(REG_SYS_FUNC_EN, val)?;
    val &= !((BIT_FEN_BB_RSTB | BIT_FEN_BB_GLB_RST) as u8);
    hw.w8(REG_SYS_FUNC_EN, val)?;
    val |= (BIT_FEN_BB_RSTB | BIT_FEN_BB_GLB_RST) as u8;
    hw.w8(REG_SYS_FUNC_EN, val)?;
    hw.w8(REG_RF_CTRL, (BIT_RF_EN | BIT_RF_RSTB | BIT_RF_SDM_RSTB) as u8)?;
    hw.delay_us(10);
    hw.w8(REG_WLRF1 + 3, (BIT_RF_EN | BIT_RF_RSTB | BIT_RF_SDM_RSTB) as u8)?;
    hw.delay_us(10);
    // pre init before header files config
    hw.w32_clr(REG_RXPSEL, BIT_RX_PSEL_RST)?;
    // rtw_phy_load_tables: MAC, BB, AGC, (AGC for BT-shared antennas), RF A
    load(hw, crate::tables::MAC, Kind::Mac, cond)?;
    load(hw, crate::tables::BB, Kind::Bb, cond)?;
    load(hw, crate::tables::AGC, Kind::Agc, cond)?;
    if btg_agc {
        load(hw, crate::tables::AGC_BTG_TYPE2, Kind::Agc, cond)?;
    }
    load(hw, crate::tables::RF_A, Kind::RfA, cond)?;
    let cap = (crystal_cap & 0x3f) as u32;
    hw.w32_mask(REG_AFE_XTAL_CTRL, 0x7e00_0000, cap)?;
    hw.w32_mask(REG_AFE_PLL_CTRL, 0x7e, cap)?;
    hw.w32_mask(REG_CCK0_FAREPORT, (1 << 18) | (1 << 22), 0)?;
    // post init after header files config
    hw.w32_set(REG_RXPSEL, BIT_RX_PSEL_RST)?;
    let ch = ChParam([hw.r32_mask(REG_TXSF2, MASKDWORD)?, hw.r32_mask(REG_TXSF6, MASKDWORD)?, hw.r32_mask(REG_TXFILTER, MASKDWORD)?]);
    // rtw_phy_init: the DIG history starts from the current IGI
    hw.r32_mask(0xc50, 0x7f)?;
    // cck_pd_default
    hw.r8(REG_CSRATIO)?;
    // rtw8821c_pwrtrack_init: the current swing index
    hw.r32_mask(REG_TXSCALE_A, 0xffe0_0000)?;
    // rtw8821c_phy_bf_init: rtw_bf_phy_init, then the grouping bitmap
    bf_phy_init(hw)?;
    hw.w32(0x1C94, 0xAFFF_AFFF)?;
    Ok(ch)
}

/// `rtw_bf_phy_init` of `bf.c` (the beamforming defaults; nothing is sounded).
fn bf_phy_init<B: Bus>(hw: &mut Hw<B>) -> Res<()> {
    let retry_limit = 0xAu32;
    let ndpa_rate = 0x10u8;
    let ack_policy = 3u8;
    let mut t = hw.r32(REG_MU_TX_CTL)?;
    t |= BIT_MU_P1_WAIT_STATE_EN;
    t &= !BIT_MASK_R_MU_RL;
    t |= (retry_limit << BIT_SHIFT_R_MU_RL) & BIT_MASK_R_MU_RL;
    t &= !BIT_EN_MU_MIMO;
    t &= !BIT_MASK_R_MU_TABLE_VALID;
    hw.w32(REG_MU_TX_CTL, t)?;
    hw.w8(REG_WMAC_MU_BF_OPTION, (ack_policy << BIT_SHIFT_WMAC_TXMU_ACKPOLICY) | BIT_WMAC_TXMU_ACKPOLICY_EN as u8)?;
    hw.w16(REG_WMAC_MU_BF_CTL, 0)?;
    hw.w32_set(REG_TXBF_CTRL, BIT_USE_NDPA_PARAMETER)?;
    hw.w8(REG_NDPA_OPT_CTRL, ndpa_rate)?;
    // DESC_RATE6M
    hw.w32_mask(REG_BBPSF_CTRL, BIT_MASK_CSI_RATE, 0x04)
}

/// `RTW_CHANNEL_WIDTH_20`.
pub const BW_20: u8 = 0;

/// `rtw8821c_set_channel` at 20 MHz (the scan's width): BB, BB swing, MAC, RF, RX DFIR.
/// `rfe_btg`: 2.4 GHz goes through the BT-shared front end; `swing`: the efuse TX BB
/// swing settings `(2.4 GHz, 5 GHz)`.
pub fn set_channel<B: Bus>(hw: &mut Hw<B>, ch: u8, chp: &ChParam, rfe_btg: bool, swing: (u8, u8)) -> Res<()> {
    let primary = 0u8;
    // --- BB
    if ch <= 14 {
        hw.w32_mask(REG_RXPSEL, 1 << 28, 1)?;
        hw.w32_mask(REG_CCK_CHECK, 1 << 7, 0)?;
        hw.w32_mask(REG_ENTXCCK, 1 << 18, 0)?;
        hw.w32_mask(REG_RXCCAMSK, 0x0000_FC00, 15)?;
        hw.w32_mask(REG_TXSCALE_A, 0xf00, 0)?;
        hw.w32_mask(REG_CLKTRK, 0x1ffe_0000, 0x96a)?;
        // (world regulatory domain: not SRRC)
        if ch == 14 {
            hw.w32_mask(REG_TXSF2, MASKDWORD, 0x0000_b81c)?;
            hw.w32_mask(REG_TXSF6, MASKLWORD, 0x0000)?;
            hw.w32_mask(REG_TXFILTER, MASKDWORD, 0x0000_3667)?;
        } else {
            hw.w32_mask(REG_TXSF2, MASKDWORD, chp.0[0])?;
            hw.w32_mask(REG_TXSF6, MASKLWORD, chp.0[1] & MASKLWORD)?;
            hw.w32_mask(REG_TXFILTER, MASKDWORD, chp.0[2])?;
        }
    } else if ch > 35 {
        hw.w32_mask(REG_ENTXCCK, 1 << 18, 1)?;
        hw.w32_mask(REG_CCK_CHECK, 1 << 7, 1)?;
        hw.w32_mask(REG_RXPSEL, 1 << 28, 0)?;
        hw.w32_mask(REG_RXCCAMSK, 0x0000_FC00, 15)?;
        match ch {
            36..=64 => hw.w32_mask(REG_TXSCALE_A, 0xf00, 1)?,
            100..=144 => hw.w32_mask(REG_TXSCALE_A, 0xf00, 2)?,
            149.. => hw.w32_mask(REG_TXSCALE_A, 0xf00, 3)?,
            _ => {}
        }
        match ch {
            36..=48 => hw.w32_mask(REG_CLKTRK, 0x1ffe_0000, 0x494)?,
            52..=64 => hw.w32_mask(REG_CLKTRK, 0x1ffe_0000, 0x453)?,
            100..=116 => hw.w32_mask(REG_CLKTRK, 0x1ffe_0000, 0x452)?,
            118..=177 => hw.w32_mask(REG_CLKTRK, 0x1ffe_0000, 0x412)?,
            _ => {}
        }
    }
    // 20 MHz
    let v = (hw.r32_mask(REG_ADCCLK, MASKDWORD)? & 0xffcf_fc00) | 0x1001_0000;
    hw.w32_mask(REG_ADCCLK, MASKDWORD, v)?;
    hw.w32_mask(REG_ADC160, 1 << 30, 1)?;
    // --- BB swing (rtw8821c_get_bb_swing), then rtw8821c_pwrtrack_init's read
    let mut s = if ch <= 14 { swing.0 } else { swing.1 };
    if s > 9 {
        s = 0;
    }
    const SWING: [u32; 4] = [0x200, 0x16a, 0x101, 0x0b6];
    hw.w32_mask(REG_TXSCALE_A, 0xffe0_0000, SWING[(s / 3) as usize])?;
    hw.r32_mask(REG_TXSCALE_A, 0xffe0_0000)?;
    // --- MAC (rtw_set_channel_mac)
    hw.w8(REG_DATA_SC, primary & 0xf)?;
    let v = hw.r32(REG_WMAC_TRXPTCL_CTL)? & !BIT_RFMOD;
    hw.w32(REG_WMAC_TRXPTCL_CTL, v)?;
    let v = (hw.r32(REG_AFE_CTRL1)? & !BIT_MAC_CLK_SEL) | (MAC_CLK_HW_DEF_80M << BIT_SHIFT_MAC_CLK_SEL);
    hw.w32(REG_AFE_CTRL1, v)?;
    hw.w8(REG_USTIME_TSF, MAC_CLK_SPEED as u8)?;
    hw.w8(REG_USTIME_EDCA, MAC_CLK_SPEED as u8)?;
    let mut v8 = hw.r8(REG_CCK_CHECK)? & !(BIT_CHECK_CCK_EN as u8);
    if ch > 14 {
        v8 |= BIT_CHECK_CCK_EN as u8;
    }
    hw.w8(REG_CCK_CHECK, v8)?;
    // --- RF
    let mut rf18 = read_rf(hw, 0x18, RFREG_MASK)?;
    rf18 &= !(RF18_BAND_MASK | RF18_CHANNEL_MASK | RF18_RFSI_MASK | RF18_BW_MASK);
    rf18 |= if ch <= 14 { RF18_BAND_2G } else { RF18_BAND_5G };
    rf18 |= ch as u32 & RF18_CHANNEL_MASK;
    if (100..=140).contains(&ch) {
        rf18 |= RF18_RFSI_GE;
    } else if ch > 140 {
        rf18 |= RF18_RFSI_GT;
    }
    rf18 |= RF18_BW_20M;
    if ch <= 14 {
        switch_rf_set(hw, if rfe_btg { RfSet::Btg } else { RfSet::Wlg })?;
        write_rf(hw, RF_LUTDBG, 1 << 6, 1)?;
        write_rf(hw, 0x64, 0xf, 0xf)?;
    } else {
        switch_rf_set(hw, RfSet::Wla)?;
        write_rf(hw, RF_LUTDBG, 1 << 6, 0)?;
    }
    write_rf(hw, 0x18, RFREG_MASK, rf18)?;
    write_rf(hw, RF_XTALX2, 1 << 19, 0)?;
    write_rf(hw, RF_XTALX2, 1 << 19, 1)?;
    // --- RX DFIR for 20 MHz
    hw.w32_mask(REG_ACBB0, (1 << 29) | (1 << 28), 0x2)?;
    hw.w32_mask(REG_ACBBRXFIR, (1 << 29) | (1 << 28), 0x2)?;
    hw.w32_mask(REG_TXDFIR, 1 << 31, 0x1)?;
    hw.w32_mask(REG_CHFIR, 1 << 31, 0x0)?;
    Ok(())
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum RfSet {
    Btg,
    Wlg,
    Wla,
}

/// `rtw8821c_switch_rf_set`.
fn switch_rf_set<B: Bus>(hw: &mut Hw<B>, set: RfSet) -> Res<()> {
    hw.w32_set(REG_DMEM_CTRL, BIT_WL_RST)?;
    hw.w32_set(REG_SYS_CTRL, BIT_FEN_EN)?;
    let mut reg = hw.r32(REG_RFECTL)?;
    match set {
        RfSet::Btg => {
            reg |= B_BTG_SWITCH;
            reg &= !(B_CTRL_SWITCH | B_WL_SWITCH | B_WLG_SWITCH | B_WLA_SWITCH);
            hw.w32_mask(REG_ENRXCCA, MASKBYTE2, BTG_CCA)?;
            hw.w32_mask(REG_ENTXCCK, MASKLWORD, BTG_LNA)?;
        }
        RfSet::Wlg => {
            reg |= B_WL_SWITCH | B_WLG_SWITCH;
            reg &= !(B_BTG_SWITCH | B_CTRL_SWITCH | B_WLA_SWITCH);
            hw.w32_mask(REG_ENRXCCA, MASKBYTE2, WLG_CCA)?;
            hw.w32_mask(REG_ENTXCCK, MASKLWORD, WLG_LNA)?;
        }
        RfSet::Wla => {
            reg |= B_WL_SWITCH | B_WLA_SWITCH;
            reg &= !(B_BTG_SWITCH | B_CTRL_SWITCH | B_WLG_SWITCH);
        }
    }
    hw.w32(REG_RFECTL, reg)
}

/// `DIG_CVRG_MIN`: the initial gain for the widest coverage (scans).
pub const DIG_CVRG_MIN: u8 = 0x1c;

/// `rtw_phy_dig_write` (one RF path; the 8821C's DIG register is 0xc50, mask 0x7f).
pub fn dig_write<B: Bus>(hw: &mut Hw<B>, igi: u8) -> Res<()> {
    hw.w32_mask(0xc50, 0x7f, igi as u32)
}
