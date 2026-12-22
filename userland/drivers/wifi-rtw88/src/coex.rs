//! Wi-Fi/Bluetooth coexistence, Wi-Fi-only: the 8821CU shares its antenna path with its
//! Bluetooth half, and the path must be given to Wi-Fi or nothing is received. Ported from
//! Linux's `coex.c` (`rtw_coex_power_on_setting`, `__rtw_coex_init_hw_config`,
//! `rtw_coex_set_ant_path`, `rtw_coex_coex_ctrl_owner`, `rtw_coex_set_gnt_*`,
//! `rtw_coex_write_indirect_reg`, `rtw_coex_set_wl_pri_mask`, `rtw_coex_write_scbd`,
//! `rtw_coex_monitor_bt_enable`, `rtw_coex_table`) and `rtw8821c.c`
//! (`rtw8821c_coex_cfg_init`, `_ant_switch`, `_gnt_debug`, `_rfe_type`, the shared-antenna
//! table) under the BSD-3-Clause licence (see `THIRD-PARTY.md`).
//!
//! Hydra has no Bluetooth driver yet, so this is always Linux's "Wi-Fi only" set-up
//! (`COEX_SET_ANT_WONLY`): GNT_BT software-low, GNT_WL software-high, the path owned by
//! Wi-Fi, the antenna switch to Wi-Fi. Not ported: the firmware's TDMA and BT-info commands,
//! and the run-time coexistence mechanism (they only matter with Bluetooth running).

use crate::hw::{Bus, Hw, Res};
use crate::regs::*;

/// `struct rtw_coex_rfe`, from the efuse RFE option (`rtw8821c_coex_cfg_rfe_type`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Rfe {
    pub module_type: u8,
    pub ant_switch_polarity: bool,
    pub ant_switch_exist: bool,
    pub wlg_at_btg: bool,
}

pub fn rfe(rfe_option: u8) -> Rfe {
    let mut r = Rfe { module_type: rfe_option, ant_switch_polarity: false, ant_switch_exist: true, wlg_at_btg: false };
    match rfe_option {
        2 | 10 | 7 | 15 => r.wlg_at_btg = true,
        3 | 11 => r.ant_switch_polarity = true,
        4 | 12 => {
            r.wlg_at_btg = true;
            r.ant_switch_polarity = true;
        }
        5 | 13 | 6 | 14 => r.ant_switch_exist = false,
        _ => {}
    }
    r
}

/// `COEX_SWITCH_TO_*` positions used.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Pos {
    Bt,
    Wlg,
}

/// Scoreboard bits (`COEX_SCBD_ACTIVE`, `COEX_SCBD_ONOFF`) and Wi-Fi priority bits
/// (`COEX_WLPRI_*`) of `coex.h`'s enums.
const COEX_SCBD_ACTIVE: u32 = 1 << 0;
const COEX_SCBD_ONOFF: u32 = 1 << 1;
const COEX_WLPRI_TX_RSP: u32 = 3;
const COEX_WLPRI_TX_BEACON: u32 = 4;
const COEX_WLPRI_TX_BEACONQ: u32 = 27;

/// `COEX_GNT_SET_SW_LOW`, `COEX_GNT_SET_SW_HIGH`.
const GNT_SW_LOW: u32 = 0x1;
const GNT_SW_HIGH: u32 = 0x3;

/// `rtw_coex_write_indirect_reg` (the LTE coexistence control register).
fn write_indirect<B: Bus>(hw: &mut Hw<B>, addr: u16, mask: u32, val: u32) -> Res<()> {
    let shift = crate::hw::ffs(mask);
    let tmp = hw.ltecoex_read(addr)?;
    hw.ltecoex_write(addr, (tmp & !mask) | ((val << shift) & mask))
}

fn set_gnt_bt<B: Bus>(hw: &mut Hw<B>, state: u32) -> Res<()> {
    write_indirect(hw, LTE_COEX_CTRL as u16, 0xc000, state)?;
    write_indirect(hw, LTE_COEX_CTRL as u16, 0x0c00, state)
}

fn set_gnt_wl<B: Bus>(hw: &mut Hw<B>, state: u32) -> Res<()> {
    write_indirect(hw, LTE_COEX_CTRL as u16, 0x3000, state)?;
    write_indirect(hw, LTE_COEX_CTRL as u16, 0x0300, state)
}

/// `rtw_coex_coex_ctrl_owner` (the 8821C has no BTG register).
fn ctrl_owner<B: Bus>(hw: &mut Hw<B>, wifi: bool) -> Res<()> {
    let bit = (BIT_LTE_MUX_CTRL_PATH >> 24) as u8;
    if wifi {
        hw.w8_set(REG_SYS_SDIO_CTRL + 3, bit)
    } else {
        hw.w8_clr(REG_SYS_SDIO_CTRL + 3, bit)
    }
}

/// `rtw8821c_coex_cfg_ant_switch` with `COEX_SWITCH_CTRL_BY_BBSW` (the only control type
/// used here).
fn ant_switch<B: Bus>(hw: &mut Hw<B>, r: &Rfe, pos: Pos) -> Res<()> {
    // (wlg_at_btg: Linux turns the position into WLG_BT, or WLA with inverted polarity; with
    // BBSW control, WLG_BT and WLA give the same values as below)
    let polarity_inverse = r.ant_switch_polarity;
    let mut wlg_bt = false;
    if r.wlg_at_btg {
        if r.ant_switch_polarity {
            // (COEX_SWITCH_TO_WLA: the "other" position's value)
            return bbsw(hw, if !polarity_inverse { 0x1 } else { 0x2 });
        }
        wlg_bt = true;
    }
    let regval = if wlg_bt {
        if r.module_type != 0x4 && r.module_type != 0x2 {
            0x3
        } else if !polarity_inverse {
            0x2
        } else {
            0x1
        }
    } else {
        match pos {
            Pos::Wlg => {
                if !polarity_inverse {
                    0x2
                } else {
                    0x1
                }
            }
            Pos::Bt => {
                if !polarity_inverse {
                    0x1
                } else {
                    0x2
                }
            }
        }
    };
    bbsw(hw, regval)
}

/// The BB-software control: DPDT through RFE_ctrl8/9 and the switch value, then the
/// control type (not BT).
fn bbsw<B: Bus>(hw: &mut Hw<B>, regval: u32) -> Res<()> {
    hw.w32_clr(REG_LED_CFG, BIT_DPDT_SEL_EN)?;
    hw.w32_set(REG_LED_CFG, BIT_DPDT_WL_SEL)?;
    hw.w8_mask(REG_RFE_CTRL8, BIT_MASK_RFE_SEL89, DPDT_CTRL_PIN as u8)?;
    hw.w32_mask(REG_RFE_CTRL8, BIT_MASK_R_RFE_SEL_15, regval)?;
    hw.w8_set(REG_CTRL_TYPE, BIT_CTRL_TYPE1 as u8)?;
    hw.w8_set(REG_CTRL_TYPE, BIT_CTRL_TYPE2 as u8)
}

/// `rtw_coex_table(.., 1)`: only with a shared antenna (`table_sant_8821c[1]`; Linux's
/// non-shared case `1 - 100` falls outside its table and writes nothing).
fn table<B: Bus>(hw: &mut Hw<B>, share_ant: bool) -> Res<()> {
    if share_ant {
        hw.w32(REG_BT_COEX_TABLE0, 0x5555_5555)?;
        hw.w32(REG_BT_COEX_TABLE1, 0x5555_5555)?;
        hw.w32(REG_BT_COEX_BRK_TABLE, 0xf0ff_ffff)?;
    }
    Ok(())
}

/// `rtw_coex_monitor_bt_enable` (scoreboard): whether Bluetooth is off.
fn bt_disabled<B: Bus>(hw: &mut Hw<B>) -> Res<bool> {
    Ok(hw.r16(REG_WIFI_BT_INFO)? as u32 & !BIT_BT_INT_EN & COEX_SCBD_ONOFF == 0)
}

/// `rtw8821c_coex_cfg_gnt_debug`.
fn gnt_debug<B: Bus>(hw: &mut Hw<B>) -> Res<()> {
    hw.w32_clr(REG_PAD_CTRL1, BIT_BTGP_SPI_EN)?;
    hw.w32_clr(REG_PAD_CTRL1, BIT_BTGP_JTAG_EN)?;
    hw.w32_clr(REG_GPIO_MUXCFG, BIT_FSPI_EN)?;
    hw.w32_clr(REG_PAD_CTRL1, BIT_LED1DIS)?;
    hw.w32_clr(REG_SYS_SDIO_CTRL, BIT_SDIO_INT)?;
    hw.w32_clr(REG_SYS_SDIO_CTRL, BIT_DBG_GNT_WL_BT)
}

/// `rtw_coex_power_on_setting`: returns whether Bluetooth is off (the scoreboard).
pub fn power_on_setting<B: Bus>(hw: &mut Hw<B>, rfe_option: u8, share_ant: bool) -> Res<bool> {
    // BB on (0x948 becomes writable)
    hw.w8_set(REG_SYS_FUNC_EN, (BIT_FEN_BB_GLB_RST | BIT_FEN_BB_RSTB) as u8)?;
    let bt_off = bt_disabled(hw)?;
    let r = rfe(rfe_option);
    // antenna path to BT (COEX_SET_ANT_POWERON); the owner is Wi-Fi if BT is off
    ctrl_owner(hw, bt_off)?;
    ant_switch(hw, &r, Pos::Bt)?;
    table(hw, share_ant)?;
    // "red x issue"
    hw.w8(0xff1a, 0x0)?;
    gnt_debug(hw)?;
    Ok(bt_off)
}

/// `__rtw_coex_init_hw_config` in its Wi-Fi-only form.
pub fn init_wifi_only<B: Bus>(hw: &mut Hw<B>, rfe_option: u8, share_ant: bool) -> Res<()> {
    // kt_ver
    hw.r8(0xf1)?;
    bt_disabled(hw)?;
    hw.w8_set(REG_BCN_CTRL, BIT_EN_BCN_FUNCTION as u8)?;
    let r = rfe(rfe_option);
    // rtw8821c_coex_cfg_init
    hw.w8_set(REG_BCN_CTRL, BIT_EN_BCN_FUNCTION as u8)?;
    hw.w8_mask(REG_BT_TDMA_TIME, BIT_MASK_SAMPLE_RATE, 0x5)?;
    hw.w8(REG_BT_STAT_CTRL, BT_CNT_ENABLE as u8)?;
    hw.w32_set(REG_GPIO_MUXCFG, BIT_BT_PTA_EN)?;
    hw.w32_set(REG_GPIO_MUXCFG, BIT_PO_BT_PTA_PINS)?;
    hw.w8_set(REG_QUEUE_CTRL, BIT_PTA_WL_TX_EN as u8)?;
    hw.w8_clr(REG_QUEUE_CTRL, BIT_PTA_EDCCA_EN as u8)?;
    hw.w16_set(REG_BT_COEX_V2, BIT_GNT_BT_POLARITY as u16)?;
    hw.w8_mask(REG_BT_COEX_TABLE_H + 3, BIT_BCN_QUEUE, BCN_PRI_EN as u8)?;
    // high priority: TX responses, beacons, the beacon queue
    for bit in [COEX_WLPRI_TX_RSP, COEX_WLPRI_TX_BEACON, COEX_WLPRI_TX_BEACONQ] {
        hw.w8_mask(REG_BT_COEX_TABLE_H + bit / 8, 1 << (bit % 8), 1)?;
    }
    // COEX_SET_ANT_WONLY
    set_gnt_bt(hw, GNT_SW_LOW)?;
    set_gnt_wl(hw, GNT_SW_HIGH)?;
    ctrl_owner(hw, true)?;
    ant_switch(hw, &r, Pos::Wlg)?;
    // scoreboard: Wi-Fi active and on (rtw_coex_write_scbd)
    hw.w16(REG_WIFI_BT_INFO, (0x2 | COEX_SCBD_ACTIVE | COEX_SCBD_ONOFF | BIT_BT_INT_EN) as u16)?;
    table(hw, share_ant)
}

// w25-w begin: Bluetooth sharing the antenna (step W6)
// Ported from `coex.c` (`rtw_coex_set_ant_path` COEX_SET_ANT_2G / COEX_SET_ANT_5G,
// `rtw_coex_table`, `rtw_coex_tdma` + `rtw_coex_set_tdma`, `rtw_coex_tdma_timer_base`,
// `rtw_coex_action_wl_only`, `_wl_not_connected`, `_bt_idle`, `_wl_under5g`,
// `rtw_coex_monitor_bt_enable`), `fw.c` (`rtw_fw_coex_tdma_type`, `rtw_fw_bt_wifi_control`)
// and `rtw8821c.c` (`table_sant_8821c`, `tdma_sant_8821c`, `_coex_cfg_ant_switch`'s PTA
// control) under the BSD-3-Clause licence. Not ported: Bluetooth's info C2H (its profiles:
// A2DP, HID, PAN) and the firmware's BT reports, so the "Bluetooth connected" cases use
// rtw88's connected-idle tables; non-shared-antenna modules keep the Wi-Fi-only set-up.

use crate::chip::Chip;
use crate::txdesc::Mailbox;

/// `COEX_GNT_SET_HW_PTA`.
const GNT_HW_PTA: u32 = 0x0;
/// Scoreboard bit `COEX_SCBD_TDMA`.
const COEX_SCBD_TDMA: u32 = 1 << 9;
/// `H2C_CMD_COEX_TDMA_TYPE`, `H2C_CMD_BT_WIFI_CONTROL`, `COEX_H2C69_TDMA_SLOT`,
/// `PARA1_H2C69_TDMA_2SLOT`.
pub const H2C_COEX_TDMA_TYPE: u32 = 0x60;
pub const H2C_BT_WIFI_CONTROL: u32 = 0x69;
pub const H2C69_TDMA_SLOT: u8 = 0xb;
pub const PARA1_TDMA_2SLOT: u8 = 0x1;

/// `table_sant_8821c` cases used: (TABLE0, TABLE1).
pub fn table_sant(case: u8) -> (u32, u32) {
    match case {
        0 | 1 => (0x5555_5555, 0x5555_5555),
        2 => (0x6655_5555, 0x6655_5555),
        10 => (0x6655_5555, 0x6a5a_5a5a),
        11 => (0x6655_5555, 0xaaaa_aaaa),
        12 => (0x6655_5555, 0x6a5a_5aaa),
        _ => (0x5555_5555, 0x5555_5555),
    }
}

/// `tdma_sant_8821c` cases used.
pub fn tdma_sant(case: u8) -> [u8; 5] {
    match case {
        3 => [0x61, 0x35, 0x03, 0x11, 0x11],
        7 => [0x61, 0x35, 0x03, 0x11, 0x10],
        _ => [0; 5],
    }
}

/// `rtw_fw_coex_tdma_type`.
pub fn tdma_cmd(p: [u8; 5]) -> Mailbox {
    (H2C_COEX_TDMA_TYPE | (p[0] as u32) << 8 | (p[1] as u32) << 16 | (p[2] as u32) << 24, p[3] as u32 | (p[4] as u32) << 8)
}

/// `rtw_fw_bt_wifi_control(COEX_H2C69_TDMA_SLOT, 2-slot)` (a beacon interval of 80 to 179
/// TU: Hydra's networks' 100 TU).
pub fn timer_base_cmd() -> Mailbox {
    (H2C_BT_WIFI_CONTROL | (H2C69_TDMA_SLOT as u32) << 8 | (PARA1_TDMA_2SLOT as u32) << 16, 0)
}

/// What the antenna does.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Mode {
    /// Bluetooth off (or knob `coex-wifi-only`): the start-up's set-up (`COEX_SET_ANT_WONLY`).
    WifiOnly,
    /// Bluetooth on, Wi-Fi not connected: PTA, table 1, no TDMA.
    NotConnected,
    /// Bluetooth on, Wi-Fi connected on 2.4 GHz and quiet: PTA, table 10, TDMA 3.
    Idle2g,
    /// ... and busy: PTA, table 12, TDMA 7.
    Busy2g,
    /// Bluetooth on, Wi-Fi on 5 GHz: Wi-Fi keeps the 5 GHz path (`COEX_SET_ANT_5G`), table 0,
    /// no TDMA.
    Band5g,
}

impl Mode {
    pub fn name(self) -> &'static str {
        match self {
            Mode::WifiOnly => "Wi-Fi only (Bluetooth off)",
            Mode::NotConnected => "shared with Bluetooth (Wi-Fi not connected: table 1, no TDMA)",
            Mode::Idle2g => "shared with Bluetooth on 2.4 GHz (table 10, TDMA 3)",
            Mode::Busy2g => "shared with Bluetooth on 2.4 GHz, Wi-Fi busy (table 12, TDMA 7)",
            Mode::Band5g => "Wi-Fi on 5 GHz, Bluetooth on 2.4 GHz (table 0, no TDMA)",
        }
    }

    pub fn tdma(self) -> bool {
        matches!(self, Mode::Idle2g | Mode::Busy2g)
    }
}

/// The mode for Bluetooth `bt_on`, the link (connected, channel, busy) and the knob.
pub fn choose(bt_on: bool, wifi_only: bool, share_ant: bool, connected: bool, channel: u8, busy: bool) -> Mode {
    if !bt_on || wifi_only || !share_ant {
        return Mode::WifiOnly;
    }
    if !connected {
        Mode::NotConnected
    } else if channel > 14 {
        Mode::Band5g
    } else if busy {
        Mode::Busy2g
    } else {
        Mode::Idle2g
    }
}

/// The coexistence state of a link: the mode in force, the watchdog.
#[derive(Clone, Debug)]
pub struct Coex {
    pub mode: Mode,
    /// Knob `coex-wifi-only` (boot word `rtwcoexwonly`).
    pub wifi_only: bool,
    pub at: u64,
    pub tx_at: u64,
    pub rx_at: u64,
    /// Bluetooth's scoreboard said it is on at the last look.
    pub bt_on: bool,
    pub changes: u32,
}

impl Default for Coex {
    fn default() -> Coex {
        Coex { mode: Mode::WifiOnly, wifi_only: false, at: 0, tx_at: 0, rx_at: 0, bt_on: false, changes: 0 }
    }
}

/// `rtw_coex_monitor_bt_enable`'s scoreboard read: whether Bluetooth is on.
pub fn bt_on<B: Bus>(hw: &mut Hw<B>) -> Res<bool> {
    Ok(!bt_disabled(hw)?)
}

/// `rtw_coex_table`: the shared-antenna table `case`.
fn set_table<B: Bus>(hw: &mut Hw<B>, case: u8) -> Res<()> {
    let (t0, t1) = table_sant(case);
    hw.w32(REG_BT_COEX_TABLE0, t0)?;
    hw.w32(REG_BT_COEX_TABLE1, t1)?;
    hw.w32(REG_BT_COEX_BRK_TABLE, 0xf0ff_ffff)
}

/// `rtw8821c_coex_cfg_ant_switch(COEX_SWITCH_CTRL_BY_PTA)` (an RFE with WLG at BTG stays
/// under BB-software control, as rtw88 forces it).
fn pta_switch<B: Bus>(hw: &mut Hw<B>, r: &Rfe) -> Res<()> {
    if r.wlg_at_btg {
        return ant_switch(hw, r, Pos::Wlg);
    }
    hw.w32_clr(REG_LED_CFG, BIT_DPDT_SEL_EN)?;
    hw.w32_set(REG_LED_CFG, BIT_DPDT_WL_SEL)?;
    hw.w8_mask(REG_RFE_CTRL8, BIT_MASK_RFE_SEL89, PTA_CTRL_PIN as u8)?;
    hw.w32_mask(REG_RFE_CTRL8, BIT_MASK_R_RFE_SEL_15, if !r.ant_switch_polarity { 0x2 } else { 0x1 })?;
    hw.w8_set(REG_CTRL_TYPE, BIT_CTRL_TYPE1 as u8)?;
    hw.w8_set(REG_CTRL_TYPE, BIT_CTRL_TYPE2 as u8)
}

impl<B: Bus> Chip<B> {
    /// Puts the antenna in `mode` (`rtw_coex_set_ant_path` + `rtw_coex_table` +
    /// `rtw_coex_tdma`), and Wi-Fi's scoreboard (TDMA bit).
    pub fn coex_apply(&mut self, mode: Mode) -> Res<()> {
        let r = rfe(self.p.efuse.rfe_option);
        let (table, tdma) = match mode {
            Mode::WifiOnly => {
                // (back to the start-up's COEX_SET_ANT_WONLY)
                set_gnt_bt(&mut self.hw, GNT_SW_LOW)?;
                set_gnt_wl(&mut self.hw, GNT_SW_HIGH)?;
                ctrl_owner(&mut self.hw, true)?;
                ant_switch(&mut self.hw, &r, Pos::Wlg)?;
                (1, 0)
            }
            Mode::Band5g => {
                set_gnt_bt(&mut self.hw, GNT_HW_PTA)?;
                set_gnt_wl(&mut self.hw, GNT_SW_HIGH)?;
                ctrl_owner(&mut self.hw, true)?;
                // (COEX_SWITCH_TO_WLA: the "BT" position's value under BB-software control)
                ant_switch(&mut self.hw, &r, Pos::Bt)?;
                (0, 0)
            }
            m => {
                set_gnt_bt(&mut self.hw, GNT_HW_PTA)?;
                set_gnt_wl(&mut self.hw, GNT_HW_PTA)?;
                ctrl_owner(&mut self.hw, true)?;
                pta_switch(&mut self.hw, &r)?;
                match m {
                    Mode::Idle2g => (10, 3),
                    Mode::Busy2g => (12, 7),
                    _ => (1, 0),
                }
            }
        };
        if self.p.efuse.share_ant {
            set_table(&mut self.hw, table)?;
        }
        self.mailbox(timer_base_cmd())?;
        self.mailbox(tdma_cmd(tdma_sant(tdma)))?;
        let scbd = 0x2 | COEX_SCBD_ACTIVE | COEX_SCBD_ONOFF | if tdma != 0 { COEX_SCBD_TDMA } else { 0 };
        self.hw.w16(REG_WIFI_BT_INFO, (scbd | BIT_BT_INT_EN) as u16)?;
        self.hw.bus.flush()
    }
}
// w25-w end
