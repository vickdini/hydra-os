//! The efuse: the chip's one-time-programmable memory (MAC address, RF board options,
//! crystal calibration). Reading the physical map and turning it into the logical map are
//! Linux's `efuse.c` (`rtw_dump_physical_efuse_map`, `rtw_dump_logical_efuse_map`); the
//! 8821C's fields are `rtw8821c_read_efuse` and `struct rtw8821c_efuse` of `rtw8821c.c` and
//! `rtw8821c.h`, and the defaults `rtw_chip_efuse_info_setup` of `main.c`. Ported under the
//! BSD-3-Clause licence (see `THIRD-PARTY.md`).

use alloc::vec;
use alloc::vec::Vec;

use crate::hw::{Bus, Error, Hw, Res};
use crate::regs::*;

/// The 8821C's sizes (`phy_efuse_size`, `ptct_efuse_size`, `log_efuse_size`).
pub const PHYSICAL_SIZE: usize = 512;
pub const PROTECT_SIZE: usize = 96;
pub const LOGICAL_SIZE: usize = 512;

/// Reads the physical map (`rtw_dump_physical_efuse_map`; the 8821C has no efuse grant).
pub fn read_physical<B: Bus>(hw: &mut Hw<B>) -> Res<Vec<u8>> {
    // the Wi-Fi bank
    hw.w32_mask(REG_LDO_EFUSE_CTRL, BIT_MASK_EFUSE_BANK_SEL, 0)?;
    // 2.5 V LDO off (rtw8821c_cfg_ldo25)
    let ldo = hw.r8(REG_LDO_EFUSE_CTRL + 3)?;
    hw.w8(REG_LDO_EFUSE_CTRL + 3, ldo & !(1 << 7))?;
    let mut ctl = hw.r32(REG_EFUSE_CTRL)?;
    let mut map = vec![0u8; PHYSICAL_SIZE];
    for (addr, b) in map.iter_mut().enumerate() {
        ctl &= !(BIT_MASK_EF_DATA | BITS_EF_ADDR);
        ctl |= (addr as u32 & BIT_MASK_EF_ADDR) << BIT_SHIFT_EF_ADDR;
        hw.w32(REG_EFUSE_CTRL, ctl & !BIT_EF_FLAG)?;
        let mut tries = 0u32;
        loop {
            hw.delay_us(1);
            ctl = hw.r32(REG_EFUSE_CTRL)?;
            if ctl & BIT_EF_FLAG != 0 {
                break;
            }
            tries += 1;
            if tries >= 10000 {
                return Err(Error::new("efuse read timed out", addr as u32));
            }
        }
        *b = (ctl & BIT_MASK_EF_DATA) as u8;
    }
    Ok(map)
}

/// The logical map of physical map `phy` (`rtw_dump_logical_efuse_map`): blocks of up to
/// four 2-byte words, each with a 1- or 2-byte header. `None`: a block runs past the map.
pub fn logical(phy: &[u8]) -> Option<Vec<u8>> {
    let end = PHYSICAL_SIZE.min(phy.len()).saturating_sub(PROTECT_SIZE);
    let mut log = vec![0xffu8; LOGICAL_SIZE];
    let mut i = 0usize;
    while i < end {
        let hdr1 = phy[i];
        let hdr2 = phy.get(i + 1).copied().unwrap_or(0xff);
        if hdr1 == 0xff || (hdr1 & 0x1f == 0xf && hdr2 == 0xff) {
            break;
        }
        let (blk, word_en) = if hdr1 & 0x1f == 0xf {
            i += 2;
            ((((hdr2 & 0xf0) >> 1) | ((hdr1 >> 5) & 0x07)) as usize, hdr2 & 0xf)
        } else {
            i += 1;
            (((hdr1 & 0xf0) >> 4) as usize, hdr1 & 0xf)
        };
        for w in 0..4 {
            if word_en & (1 << w) != 0 {
                continue;
            }
            let l = (blk << 3) + (w << 1);
            if i + 1 > end || l + 1 > LOGICAL_SIZE {
                return None;
            }
            // (Linux checks `phy_idx + 1 > size`, then reads phy_idx + 1: the byte at the
            // end of the usable part may be read; it is part of the map)
            log[l] = phy[i];
            log[l + 1] = *phy.get(i + 1)?;
            i += 2;
        }
    }
    Some(log)
}

/// What the driver uses of the 8821C's logical map (after the defaults of
/// `rtw_chip_efuse_info_setup`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Info {
    pub mac: [u8; 6],
    pub rfe_option: u8,
    pub pkg_type: u8,
    pub rfe_btg: bool,
    pub rf_board_option: u8,
    pub crystal_cap: u8,
    pub pa_type: u8,
    pub lna_type_2g: u8,
    pub lna_type_5g: u8,
    pub channel_plan: u8,
    pub country: [u8; 2],
    pub bt_setting: u8,
    pub thermal_meter: u8,
    pub tx_bb_swing_2g: u8,
    pub tx_bb_swing_5g: u8,
    pub btcoex: bool,
    pub share_ant: bool,
}

/// Offsets in the 8821C's logical map (`struct rtw8821c_efuse`).
pub mod off {
    pub const CHANNEL_PLAN: usize = 0xb8;
    pub const XTAL_K: usize = 0xb9;
    pub const THERMAL_METER: usize = 0xba;
    pub const PA_TYPE: usize = 0xbc;
    pub const LNA_TYPE_2G: usize = 0xbd;
    pub const LNA_TYPE_5G: usize = 0xbf;
    pub const RF_BOARD_OPTION: usize = 0xc1;
    pub const RF_BT_SETTING: usize = 0xc3;
    pub const TX_BB_SWING_2G: usize = 0xc6;
    pub const TX_BB_SWING_5G: usize = 0xc7;
    pub const RFE_OPTION: usize = 0xca;
    pub const COUNTRY_CODE: usize = 0xcb;
    /// The USB variant's MAC address (`struct rtw8821cu_efuse`, at 0x100 + 7).
    pub const USB_MAC: usize = 0x107;
}

/// The fields of logical map `log` (`rtw8821c_read_efuse` for USB, then the defaults).
pub fn parse(log: &[u8]) -> Option<Info> {
    if log.len() < LOGICAL_SIZE {
        return None;
    }
    let g = |o: usize| log[o];
    let ff0 = |v: u8| if v == 0xff { 0 } else { v };
    let rfe_option = g(off::RFE_OPTION) & 0x1f;
    let mut mac = [0u8; 6];
    mac.copy_from_slice(&log[off::USB_MAC..off::USB_MAC + 6]);
    let rf_board_option = ff0(g(off::RF_BOARD_OPTION));
    let bt_setting = g(off::RF_BT_SETTING);
    Some(Info {
        mac,
        rfe_option,
        pkg_type: (g(off::RFE_OPTION) >> 5) & 1,
        rfe_btg: matches!(rfe_option, 0x2 | 0x4 | 0x7 | 0xa | 0xc | 0xf),
        rf_board_option,
        crystal_cap: ff0(g(off::XTAL_K)),
        pa_type: ff0(g(off::PA_TYPE)),
        lna_type_2g: ff0(g(off::LNA_TYPE_2G)),
        lna_type_5g: ff0(g(off::LNA_TYPE_5G)),
        channel_plan: if g(off::CHANNEL_PLAN) == 0xff { 0x7f } else { g(off::CHANNEL_PLAN) },
        country: [g(off::COUNTRY_CODE), g(off::COUNTRY_CODE + 1)],
        bt_setting,
        thermal_meter: g(off::THERMAL_METER),
        tx_bb_swing_2g: ff0(g(off::TX_BB_SWING_2G)),
        tx_bb_swing_5g: ff0(g(off::TX_BB_SWING_5G)),
        btcoex: rf_board_option & 0xe0 == 0x20,
        share_ant: bt_setting & 1 != 0,
    })
}

/// Whether `mac` is a usable unicast address (`is_valid_ether_addr`).
pub fn mac_valid(mac: &[u8; 6]) -> bool {
    mac[0] & 1 == 0 && mac.iter().any(|&b| b != 0)
}

/// The RFE types the 8821C supports (`rtw8821c_rfe_defs`: 0, 2, 4, 6), and whether its
/// type takes the second AGC table (`agc_btg_type2`: 2 and 4).
pub fn rfe_supported(rfe: u8) -> Option<bool> {
    match rfe {
        0 | 6 => Some(false),
        2 | 4 => Some(true),
        _ => None,
    }
}
