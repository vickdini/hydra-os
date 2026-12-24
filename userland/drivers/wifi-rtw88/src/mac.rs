//! The MAC: power on and off, the TX/RX FIFO and queue set-up, the 8821C's protocol
//! defaults, the receive filter, the station port. Ported from Linux's `mac.c`
//! (`rtw_mac_pre_system_cfg`, `rtw_mac_power_switch`, `__rtw_mac_init_system_cfg`,
//! `txdma_queue_mapping`, `rtw_set_trx_fifo_info`, `__priority_queue_cfg`, `init_h2c`,
//! `rtw_drv_info_cfg`), `rtw8821c.c` (`rtw8821c_mac_init`, the page and RQPN tables), `usb.c`
//! (`rtw_usb_init_burst_pkt_len`), `sec.c` (`rtw_sec_enable_sec_engine`) and `mac80211.c`
//! / `main.c` (the station port of `rtw_ops_add_interface`) under the BSD-3-Clause licence
//! (see `THIRD-PARTY.md`).

use crate::hw::{Bus, Error, Hw, Res};
use crate::pwrseq;
use crate::regs::*;

/// USB `rpwm_addr` (`rtw_chip_parameter_setup`).
const RPWM_ADDR: u32 = 0xfe58;

/// `rtw_mac_pre_system_cfg` (USB, 3081 CPU).
fn pre_system_cfg<B: Bus>(hw: &mut Hw<B>) -> Res<()> {
    hw.w8(REG_RSV_CTRL, 0)?;
    // pin mux
    let v = hw.r32(REG_PAD_CTRL1)? | BIT_PAPE_WLBT_SEL | BIT_LNAON_WLBT_SEL;
    hw.w32(REG_PAD_CTRL1, v)?;
    let v = hw.r32(REG_LED_CFG)? & !(BIT_PAPE_SEL_EN | BIT_LNAON_SEL_EN);
    hw.w32(REG_LED_CFG, v)?;
    let v = hw.r32(REG_GPIO_MUXCFG)? | BIT_WLRFE_4_5_EN;
    hw.w32(REG_GPIO_MUXCFG, v)?;
    // BB and RF off
    let v = hw.r8(REG_SYS_FUNC_EN)? & !((BIT_FEN_BB_RSTB | BIT_FEN_BB_GLB_RST) as u8);
    hw.w8(REG_SYS_FUNC_EN, v)?;
    let v = hw.r8(REG_RF_CTRL)? & !((BIT_RF_SDM_RSTB | BIT_RF_RSTB | BIT_RF_EN) as u8);
    hw.w8(REG_RF_CTRL, v)?;
    let v = hw.r32(REG_WLRF1)? & !BIT_WLRF1_BBRF_EN;
    hw.w32(REG_WLRF1, v)
}

/// `rtw_mac_power_switch`: `Ok(false)` if the MAC already was in the asked state.
fn power_switch<B: Bus>(hw: &mut Hw<B>, on: bool) -> Res<bool> {
    let rpwm = hw.r8(RPWM_ADDR)?;
    // the firmware still runs: toggle RPWM
    if hw.r16(REG_MCUFW_CTRL)? == 0xC078 {
        let rpwm = (rpwm ^ BIT_RPWM_TOGGLE as u8) & BIT_RPWM_TOGGLE as u8;
        hw.w8(RPWM_ADDR, rpwm)?;
    }
    let cur = if hw.r8(REG_CR)? == 0xea {
        false
    } else {
        hw.r8(REG_SYS_STATUS1 + 1)? & 1 == 0
    };
    if on == cur {
        return Ok(false);
    }
    let r = pwrseq::run(hw, if on { pwrseq::CARD_ENABLE } else { pwrseq::CARD_DISABLE });
    if on {
        hw.w8_clr(REG_SYS_STATUS1 + 1, 1)?;
    }
    r.map(|_| true)
}

/// `rtw_mac_power_on`: the MAC on (off and on again if it already was).
pub fn power_on<B: Bus>(hw: &mut Hw<B>) -> Res<()> {
    pre_system_cfg(hw)?;
    if !power_switch(hw, true)? {
        // (Linux ignores how the power-off went)
        let _ = power_switch(hw, false);
        pre_system_cfg(hw)?;
        if !power_switch(hw, true)? {
            return Err(Error::new("the MAC does not power on", REG_CR));
        }
    }
    // __rtw_mac_init_system_cfg
    let v = hw.r32(REG_CPU_DMEM_CON)? | BIT_WL_PLATFORM_RST | BIT_DDMA_EN;
    hw.w32(REG_CPU_DMEM_CON, v)?;
    hw.w8_set(REG_SYS_FUNC_EN + 1, SYS_FUNC_EN_8821C)?;
    let v = (hw.r8(REG_CR_EXT + 3)? & 0xF0) | 0x0C;
    hw.w8(REG_CR_EXT + 3, v)?;
    let t = hw.r32(REG_MCUFW_CTRL)?;
    if t & BIT_BOOT_FSPI_EN != 0 {
        hw.w32(REG_MCUFW_CTRL, t & !BIT_BOOT_FSPI_EN)?;
        let v = hw.r32(REG_GPIO_MUXCFG)? & !BIT_FSPI_EN;
        hw.w32(REG_GPIO_MUXCFG, v)?;
    }
    Ok(())
}

/// `rtw_mac_power_off`.
pub fn power_off<B: Bus>(hw: &mut Hw<B>) -> Res<()> {
    power_switch(hw, false).map(|_| ())
}

/// The 8821C's `sys_func_en`.
const SYS_FUNC_EN_8821C: u8 = 0xD8;

/// `RTW_DMA_MAPPING_*`.
pub const DMA_EXTRA: u8 = 0;
pub const DMA_LOW: u8 = 1;
pub const DMA_NORMAL: u8 = 2;
pub const DMA_HIGH: u8 = 3;

/// `struct rtw_rqpn`: `(vo, vi, be, bk, mg, hi)`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Rqpn {
    pub vo: u8,
    pub vi: u8,
    pub be: u8,
    pub bk: u8,
    pub mg: u8,
    pub hi: u8,
}

/// `rqpn_table_8821c`, by the number of bulk OUT endpoints (USB: 2..=4).
pub const RQPN: [Rqpn; 5] = [
    Rqpn { vo: DMA_NORMAL, vi: DMA_NORMAL, be: DMA_LOW, bk: DMA_LOW, mg: DMA_EXTRA, hi: DMA_HIGH },
    Rqpn { vo: DMA_NORMAL, vi: DMA_NORMAL, be: DMA_LOW, bk: DMA_LOW, mg: DMA_EXTRA, hi: DMA_HIGH },
    Rqpn { vo: DMA_NORMAL, vi: DMA_NORMAL, be: DMA_NORMAL, bk: DMA_HIGH, mg: DMA_HIGH, hi: DMA_HIGH },
    Rqpn { vo: DMA_NORMAL, vi: DMA_NORMAL, be: DMA_LOW, bk: DMA_LOW, mg: DMA_HIGH, hi: DMA_HIGH },
    Rqpn { vo: DMA_NORMAL, vi: DMA_NORMAL, be: DMA_LOW, bk: DMA_LOW, mg: DMA_EXTRA, hi: DMA_HIGH },
];

/// `page_table_8821c`: `(hq, nq, lq, exq, gapq)` by the number of bulk OUT endpoints.
pub const PAGES: [(u16, u16, u16, u16, u16); 5] = [(16, 16, 16, 14, 1), (16, 16, 16, 14, 1), (16, 16, 0, 0, 1), (16, 16, 16, 0, 1), (16, 16, 16, 14, 1)];

/// The bulk OUT pipe a DMA mapping goes to (`dma_mapping_to_ep`).
pub fn pipe_of(mapping: u8) -> usize {
    match mapping {
        DMA_HIGH => 0,
        DMA_NORMAL => 1,
        DMA_LOW => 2,
        _ => 3,
    }
}

/// The reserved pages (`rtw_set_trx_fifo_info`, 3081 CPU, no CSI buffer).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Fifo {
    pub txff_pg_num: u16,
    pub rsvd_pg_num: u16,
    pub acq_pg_num: u16,
    pub rsvd_boundary: u16,
    pub rsvd_fw_txbuf_addr: u16,
    pub rsvd_h2cq_addr: u16,
}

/// The 8821C's FIFO layout (TX FIFO 64 KiB in 128-byte pages, 8 driver pages).
pub fn fifo() -> Fifo {
    let txff_pg_num = (65536 / 128) as u16;
    let rsvd_drv = 8u16;
    let rsvd_pg_num = rsvd_drv + (RSVD_PG_H2C_EXTRAINFO_NUM + RSVD_PG_H2C_STATICINFO_NUM + RSVD_PG_H2CQ_NUM + RSVD_PG_CPU_INSTRUCTION_NUM + RSVD_PG_FW_TXBUF_NUM) as u16;
    // from the top: the firmware's TX buffer, CPU instructions, the H2C queue, static and
    // extra H2C info, the driver's pages (which start at the boundary)
    let rsvd_fw_txbuf_addr = txff_pg_num - RSVD_PG_FW_TXBUF_NUM as u16;
    let rsvd_h2cq_addr = rsvd_fw_txbuf_addr - RSVD_PG_CPU_INSTRUCTION_NUM as u16 - RSVD_PG_H2CQ_NUM as u16;
    Fifo { txff_pg_num, rsvd_pg_num, acq_pg_num: txff_pg_num - rsvd_pg_num, rsvd_boundary: txff_pg_num - rsvd_pg_num, rsvd_fw_txbuf_addr, rsvd_h2cq_addr }
}

/// `rtw_mac_init` for USB with `bulkout` bulk OUT endpoints at `speed`: queue mapping,
/// FIFO pages, H2C queue, the 8821C's MAC defaults, RX driver info, the USB burst size.
pub fn init<B: Bus>(hw: &mut Hw<B>, bulkout: usize, speed: UsbSpeed) -> Res<Fifo> {
    if !(2..=4).contains(&bulkout) {
        return Err(Error::new("unsupported number of bulk OUT endpoints", bulkout as u32));
    }
    // txdma_queue_mapping
    let q = RQPN[bulkout];
    let map = (q.hi as u32 & 3) << 14 | (q.mg as u32 & 3) << 12 | (q.bk as u32 & 3) << 10 | (q.be as u32 & 3) << 8 | (q.vi as u32 & 3) << 6 | (q.vo as u32 & 3) << 4;
    hw.w16(REG_TXDMA_PQ_MAP, map as u16)?;
    hw.w8(REG_CR, 0)?;
    hw.w8(REG_CR, MAC_TRX_ENABLE as u8)?;
    hw.w32(REG_H2CQ_CSR, BIT_H2CQ_FULL)?;
    hw.w8_set(REG_TXDMA_PQ_MAP, BIT_RXDMA_ARBBW_EN as u8)?;
    // priority_queue_cfg
    let f = fifo();
    let (hq, nq, lq, exq, gapq) = PAGES[bulkout];
    let pubq = f.acq_pg_num - hq - lq - nq - exq - gapq;
    hw.w16(REG_FIFOPAGE_INFO_1, hq)?;
    hw.w16(REG_FIFOPAGE_INFO_2, lq)?;
    hw.w16(REG_FIFOPAGE_INFO_3, nq)?;
    hw.w16(REG_FIFOPAGE_INFO_4, exq)?;
    hw.w16(REG_FIFOPAGE_INFO_5, pubq)?;
    hw.w32_set(REG_RQPN_CTRL_2, BIT_LD_RQPN)?;
    hw.w16(REG_FIFOPAGE_CTRL_2, f.rsvd_boundary)?;
    hw.w8_set(REG_FWHW_TXQ_CTRL + 2, (BIT_EN_WR_FREE_TAIL >> 16) as u8)?;
    hw.w16(REG_BCNQ_BDNY_V1, f.rsvd_boundary)?;
    hw.w16(REG_FIFOPAGE_CTRL_2 + 2, f.rsvd_boundary)?;
    hw.w16(REG_BCNQ1_BDNY_V1, f.rsvd_boundary)?;
    hw.w32(REG_RXFF_BNDY, 16384 - C2H_PKT_BUF - 1)?;
    hw.w8_mask(REG_AUTO_LLT_V1, BIT_MASK_BLK_DESC_NUM, 3)?;
    hw.w8(REG_AUTO_LLT_V1 + 3, 3)?;
    hw.w8_set(REG_TXDMA_OFFSET_CHK + 1, 1 << 1)?;
    hw.w8_set(REG_AUTO_LLT_V1, BIT_AUTO_INIT_LLT_V1 as u8)?;
    if !hw.ready(REG_AUTO_LLT_V1, BIT_AUTO_INIT_LLT_V1, 0)? {
        return Err(Error::new("LLT initialisation did not finish", REG_AUTO_LLT_V1));
    }
    hw.w8(REG_CR + 3, 0)?;
    // init_h2c
    let h2cq_addr = (f.rsvd_h2cq_addr as u32) << TX_PAGE_SIZE_SHIFT;
    let h2cq_size = RSVD_PG_H2CQ_NUM << TX_PAGE_SIZE_SHIFT;
    let v = (hw.r32(REG_H2C_HEAD)? & 0xFFFC_0000) | h2cq_addr;
    hw.w32(REG_H2C_HEAD, v)?;
    let v = (hw.r32(REG_H2C_READ_ADDR)? & 0xFFFC_0000) | h2cq_addr;
    hw.w32(REG_H2C_READ_ADDR, v)?;
    let v = (hw.r32(REG_H2C_TAIL)? & 0xFFFC_0000) | (h2cq_addr + h2cq_size);
    hw.w32(REG_H2C_TAIL, v)?;
    let v = (hw.r8(REG_H2C_INFO)? & 0xFC) | 0x01;
    hw.w8(REG_H2C_INFO, v)?;
    let v = (hw.r8(REG_H2C_INFO)? & 0xFB) | 0x04;
    hw.w8(REG_H2C_INFO, v)?;
    let v = (hw.r8(REG_TXDMA_OFFSET_CHK + 1)? & 0x7f) | 0x80;
    hw.w8(REG_TXDMA_OFFSET_CHK + 1, v)?;
    let wp = hw.r32(REG_H2C_PKT_WRITEADDR)? & 0x3FFFF;
    let rp = hw.r32(REG_H2C_PKT_READADDR)? & 0x3FFFF;
    let free = if wp >= rp { h2cq_size.wrapping_sub(wp - rp) } else { rp - wp };
    if free != h2cq_size {
        return Err(Error::new("H2C queue mismatch", free));
    }
    mac_init_8821c(hw)?;
    // rtw_drv_info_cfg
    hw.w8(REG_RX_DRVINFO_SZ, PHY_STATUS_SIZE as u8)?;
    let v = (hw.r8(REG_TRXFF_BNDY + 1)? & 0xF0) | 0xF;
    hw.w8(REG_TRXFF_BNDY + 1, v)?;
    hw.w32_set(REG_RCR, BIT_APP_PHYSTS)?;
    hw.w32_clr(REG_WMAC_OPTION_FUNCTION + 4, (1 << 8) | (1 << 9))?;
    // rtw_usb_interface_cfg: rtw_usb_init_burst_pkt_len
    let burst = match speed {
        UsbSpeed::Super => BIT_DMA_BURST_SIZE_1024,
        UsbSpeed::High => BIT_DMA_BURST_SIZE_512,
        UsbSpeed::Full => BIT_DMA_BURST_SIZE_64,
    };
    let rxdma = ((BIT_DMA_BURST_CNT | BIT_DMA_MODE) & !BIT_DMA_BURST_SIZE) | ((burst << crate::hw::ffs(BIT_DMA_BURST_SIZE)) & BIT_DMA_BURST_SIZE);
    hw.w8(REG_RXDMA_MODE, rxdma as u8)?;
    hw.w16_set(REG_TXDMA_OFFSET_CHK, BIT_DROP_DATA_EN as u16)?;
    Ok(f)
}

/// The device's USB speed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UsbSpeed {
    Full,
    High,
    Super,
}

/// `rtw8821c_mac_init`.
fn mac_init_8821c<B: Bus>(hw: &mut Hw<B>) -> Res<()> {
    // protocol configuration
    hw.w8(REG_AMPDU_MAX_TIME_V1, WLAN_AMPDU_MAX_TIME as u8)?;
    hw.w8_set(REG_TX_HANG_CTRL, BIT_EN_EOF_V1 as u8)?;
    let pre_txcnt = WLAN_PRE_TXCNT_TIME_TH | BIT_EN_PRECNT;
    hw.w8(REG_PRECNT_CTRL, (pre_txcnt & 0xFF) as u8)?;
    hw.w8(REG_PRECNT_CTRL + 1, (pre_txcnt >> 8) as u8)?;
    let v = WLAN_RTS_LEN_TH | (WLAN_RTS_TX_TIME_TH << 8) | (WLAN_MAX_AGG_PKT_LIMIT << 16) | (WLAN_RTS_MAX_AGG_PKT_LIMIT << 24);
    hw.w32(REG_PROT_MODE_CTRL, v)?;
    hw.w16(REG_BAR_MODE_CTRL + 2, (WLAN_BAR_RETRY_LIMIT | WLAN_RA_TRY_RATE_AGG_LIMIT << 8) as u16)?;
    hw.w8(REG_FAST_EDCA_VOVI_SETTING, FAST_EDCA_VO_TH as u8)?;
    hw.w8(REG_FAST_EDCA_VOVI_SETTING + 2, FAST_EDCA_VI_TH as u8)?;
    hw.w8(REG_FAST_EDCA_BEBK_SETTING, FAST_EDCA_BE_TH as u8)?;
    hw.w8(REG_FAST_EDCA_BEBK_SETTING + 2, FAST_EDCA_BK_TH as u8)?;
    hw.w8_set(REG_INIRTS_RATE_SEL, 1 << 5)?;
    // EDCA configuration
    hw.w8_clr(REG_TIMER0_SRC_SEL, BIT_TSFT_SEL_TIMER0 as u8)?;
    // Linux clears TXPAUSE here (16-bit write); Hydra keeps every TX queue paused
    // (0x522 = 0xff, the byte above as Linux writes it): W1 never transmits
    hw.w16(REG_TXPAUSE, 0x00ff)?;
    hw.w8(REG_SLOT, WLAN_SLOT_TIME as u8)?;
    hw.w8(REG_PIFS, WLAN_PIFS_TIME as u8)?;
    hw.w32(REG_SIFS, WLAN_SIFS_CFG)?;
    hw.w16(REG_EDCA_VO_PARAM + 2, WLAN_VO_TXOP_LIMIT as u16)?;
    hw.w16(REG_EDCA_VI_PARAM + 2, WLAN_VI_TXOP_LIMIT as u16)?;
    hw.w32(REG_RD_NAV_NXT, WLAN_NAV_CFG)?;
    hw.w16(REG_RXTSF_OFFSET_CCK, WLAN_RX_TSF_CFG as u16)?;
    // beacon control: TSF and related functions
    hw.w8_set(REG_BCN_CTRL, BIT_EN_BCN_FUNCTION as u8)?;
    // send-beacon registers
    hw.w32(REG_TBTT_PROHIBIT, WLAN_TBTT_TIME)?;
    hw.w8(REG_DRVERLYINT, WLAN_DRV_EARLY_INT as u8)?;
    hw.w8(REG_BCNDMATIM, WLAN_BCN_DMA_TIME as u8)?;
    hw.w8_clr(REG_TX_PTCL_CTRL + 1, (BIT_SIFS_BK_EN >> 8) as u8)?;
    // WMAC configuration
    hw.w16(REG_RXFLTMAP0, WLAN_RX_FILTER0 as u16)?;
    hw.w16(REG_RXFLTMAP1, WLAN_RX_FILTER1 as u16)?;
    hw.w16(REG_RXFLTMAP2, WLAN_RX_FILTER2 as u16)?;
    hw.w32(REG_RCR, WLAN_RCR_CFG)?;
    // w27-m: the multicast hash filter open (all groups: mDNS, IPv6 neighbour discovery);
    // with it zero, BIT_AM lets no multicast frame through
    hw.w32(REG_MAR, 0xFFFF_FFFF)?;
    hw.w32(REG_MAR + 4, 0xFFFF_FFFF)?;
    hw.w8(REG_RX_PKT_LIMIT, WLAN_RXPKT_MAX_SZ_512 as u8)?;
    hw.w8(REG_TCR + 2, WLAN_TX_FUNC_CFG2 as u8)?;
    hw.w8(REG_TCR + 1, WLAN_TX_FUNC_CFG1 as u8)?;
    hw.w8(REG_ACKTO_CCK, 0x40)?;
    hw.w8_set(REG_WMAC_TRXPTCL_CTL_H, 1 << 1)?;
    hw.w8_set(REG_SND_PTCL_CTRL, BIT_DIS_CHK_VHTSIGB_CRC as u8)?;
    hw.w32(REG_WMAC_OPTION_FUNCTION + 8, WLAN_MAC_OPT_FUNC2)?;
    hw.w8(REG_WMAC_OPTION_FUNCTION + 4, WLAN_MAC_OPT_NORM_FUNC1 as u8)
}

/// `rtw_sec_enable_sec_engine` (default key search).
pub fn sec_engine<B: Bus>(hw: &mut Hw<B>) -> Res<()> {
    let cr = hw.r16(REG_CR)? | RTW_SEC_ENGINE_EN as u16;
    hw.w16(REG_CR, cr)?;
    let c = hw.r16(RTW_SEC_CONFIG)? as u32 | RTW_SEC_TX_DEC_EN | RTW_SEC_RX_DEC_EN | RTW_SEC_TX_UNI_USE_DK | RTW_SEC_RX_UNI_USE_DK | RTW_SEC_TX_BC_USE_DK | RTW_SEC_RX_BC_USE_DK;
    hw.w16(RTW_SEC_CONFIG, c as u16)
}

/// The receive configuration Linux starts from (`rtw_core_init`, plus `BIT_VHT_DACK` of
/// `rtw_chip_parameter_setup`).
pub const RCR_DEFAULT: u32 = BIT_APP_FCS | BIT_APP_MIC | BIT_APP_ICV | BIT_PKTCTL_DLEN | BIT_HTC_LOC_CTRL | BIT_APP_PHYSTS | BIT_AB | BIT_AM | BIT_APM | BIT_VHT_DACK;

/// The receive configuration while scanning: mac80211 asks for every BSS's beacons and
/// probe responses (`FIF_BCN_PRBRESP_PROMISC`: the BSSID checks off, `rtw_ops_configure_filter`).
pub const RCR_SCAN: u32 = RCR_DEFAULT & !(BIT_CBSSID_BCN | BIT_CBSSID_DATA);

/// Port 0 as a station that is not associated (`rtw_ops_add_interface` and
/// `rtw_vif_port_config`: MAC address, `RTW_NET_NO_LINK`, beacon control).
pub fn station_port<B: Bus>(hw: &mut Hw<B>, mac: &[u8; 6]) -> Res<()> {
    for (i, b) in mac.iter().enumerate() {
        hw.w8(0x0610 + i as u32, *b)?;
    }
    hw.w32_mask(0x0100, 0x30000, 0)?; // RTW_NET_NO_LINK
    hw.w8_mask(0x0550, 0xff, BIT_EN_BCN_FUNCTION as u8)
}
