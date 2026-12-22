// w25-w begin (the whole file)
//! The firmware's leisure power save (LPS, step W6, wave 25), ported from Linux rtw88 under
//! the BSD-3-Clause licence (see `THIRD-PARTY.md`): `H2C_CMD_SET_PWR_MODE` and its enter and
//! leave settings (`rtw_enter_lps_core`, `rtw_leave_lps_core` and the `REG_TCR` check of
//! `ps.c`, `rtw_fw_set_pwr_mode` of `fw.c`), the station's reserved pages the firmware sends
//! from while in LPS (PS-Poll, QoS Null, Null: `rtw_add_rsvd_page_sta`,
//! `rtw_build_rsvd_page`, `rtw_fw_download_rsvd_page`, `rtw_send_rsvd_page_h2c`,
//! `rtw_tx_rsvd_page_pkt_info_update`), and the watchdog's rule (`rtw_watch_dog_work`: LPS
//! only while associated and at most [`THRESHOLD`] packets each way per [`WATCHDOG_MS`]).
//!
//! On USB rtw88's deep power save and link power save are empty (`rtw_usb_ops`): LPS is the
//! firmware's alone (RF off between the beacons it wakes for). Not ported: LPS "PG" (power
//! gating, `RSVD_LPS_PG_*` pages: the RTL8821C supports the LCLK deep mode only, unused on
//! USB) and the firmware's LPS C2H check (`FW_FEATURE_LPS_C2H`: `REG_TCR` is polled, which
//! rtw88 does for firmware without it).
//!
//! Off by default (knob `lps`, boot word `rtwlps`): whether it is harmless on the user's
//! adapter is measured on the NUC (docs/wifi-plan.md 15).

use alloc::vec::Vec;

use crate::chip::Chip;
use crate::hw::{Bus, Res};
use crate::txdesc::{self, Mailbox, Pkt};

/// `H2C_CMD_RSVD_PAGE`, `H2C_CMD_SET_PWR_MODE`.
pub const H2C_RSVD_PAGE: u32 = 0x00;
pub const H2C_SET_PWR_MODE: u32 = 0x20;
/// `enum rtw_lps_mode`, `enum rtw_pwr_state`.
pub const MODE_ACTIVE: u8 = 0;
pub const MODE_LPS: u8 = 1;
pub const RF_OFF: u8 = 0x0;
pub const ALL_ON: u8 = 0xc;
/// The watchdog's period (ms) and `RTW_LPS_THRESHOLD` (packets per period, either way).
pub const WATCHDOG_MS: u64 = 2000;
pub const THRESHOLD: u64 = 50;
/// `REG_TCR`, `BIT_PWRMGT_HWDATA_EN`; `LEAVE_LPS_TRY_CNT` reads 20 ms apart.
pub const REG_TCR: u32 = 0x0604;
pub const BIT_PWRMGT_HWDATA_EN: u32 = 1 << 7;
pub const LEAVE_TRIES: u32 = 5;
/// The chip's reserved page size and TX descriptor size (`page_size`, `tx_pkt_desc_sz`).
pub const PAGE: usize = 128;
pub const DESC: usize = txdesc::SIZE;

/// `rtw_fw_set_pwr_mode`'s mailbox command.
pub fn pwr_mode(mode: u8, rlbm: u8, smart_ps: u8, awake: u8, port: u8, state: u8) -> Mailbox {
    (H2C_SET_PWR_MODE | (mode as u32 & 0x7f) << 8 | (rlbm as u32 & 0xf) << 16 | (smart_ps as u32 & 0xf) << 20 | (awake as u32) << 24, (port as u32 & 7) << 5 | (state as u32) << 8)
}

/// `rtw_enter_lps_core`: LPS, RLBM 1, smart PS 2 (Null frames, not PS-Poll, to fetch
/// buffered frames), every beacon, RF off.
pub fn enter_cmd(port: u8) -> Mailbox {
    pwr_mode(MODE_LPS, 1, 2, 1, port, RF_OFF)
}

/// `rtw_leave_lps_core` (mode active, all on).
pub fn leave_cmd(port: u8) -> Mailbox {
    pwr_mode(MODE_ACTIVE, 0, 0, 1, port, ALL_ON)
}

/// `rtw_send_rsvd_page_h2c`: the pages of probe response (none: 0), PS-Poll, Null, QoS Null.
pub fn rsvd_page_cmd(ps_poll: u8, null: u8, qos_null: u8) -> Mailbox {
    (H2C_RSVD_PAGE | (ps_poll as u32) << 16 | (null as u32) << 24, qos_null as u32)
}

/// `ieee80211_pspoll_get`: PS-Poll with the AID (two top bits set), the BSSID, our address.
pub fn ps_poll(aid: u16, bssid: &[u8; 6], me: &[u8; 6]) -> Vec<u8> {
    let mut f = alloc::vec![0xa4, 0x00];
    f.extend_from_slice(&(aid | 0xc000).to_le_bytes());
    f.extend_from_slice(bssid);
    f.extend_from_slice(me);
    f
}

/// `ieee80211_nullfunc_get`: Null (or QoS Null, TID 7) to the access point (To DS).
pub fn null(bssid: &[u8; 6], me: &[u8; 6], qos: bool) -> Vec<u8> {
    let mut f = alloc::vec![if qos { 0xc8 } else { 0x48 }, 0x01, 0, 0];
    f.extend_from_slice(bssid);
    f.extend_from_slice(me);
    f.extend_from_slice(bssid);
    f.extend_from_slice(&[0, 0]);
    if qos {
        f.extend_from_slice(&7u16.to_le_bytes());
    }
    f
}

/// `rtw_tx_rsvd_page_pkt_info_update` for a station page: management queue, the band's
/// lowest rate, the descriptor first.
fn page_desc(frame: &[u8], band5: bool, ps_poll: bool, qos_null: bool) -> Vec<u8> {
    let p = Pkt {
        size: frame.len() as u32,
        qsel: txdesc::QSEL_MGMT,
        rate_id: if band5 { txdesc::RATEID_G } else { txdesc::RATEID_B_20M },
        rate: if band5 { 0x04 } else { 0x00 },
        use_rate: true,
        dis_rate_fallback: true,
        nav_use_hdr: ps_poll,
        dis_qselseq: !ps_poll,
        en_hwseq: !ps_poll,
        bt_null: qos_null,
        ..Pkt::default()
    };
    let mut v = txdesc::fill_pkt(&p).to_vec();
    v.extend_from_slice(frame);
    v
}

/// The reserved pages (`rtw_build_rsvd_page`): page 0 a dummy (one zero byte, its
/// descriptor made by the download), then PS-Poll, QoS Null and Null, each with its
/// descriptor on its own page. The buffer and the pages of PS-Poll, Null, QoS Null.
pub struct Pages {
    pub buf: Vec<u8>,
    pub ps_poll: u8,
    pub null: u8,
    pub qos_null: u8,
}

pub fn build(aid: u16, bssid: &[u8; 6], me: &[u8; 6], band5: bool) -> Pages {
    let margin = PAGE - DESC;
    let pkts = [page_desc(&ps_poll(aid, bssid, me), band5, true, false), page_desc(&null(bssid, me, true), band5, false, true), page_desc(&null(bssid, me, false), band5, false, false)];
    // (page 0: the dummy plus the download's descriptor)
    let mut total = (1 + DESC).div_ceil(PAGE);
    let mut at = Vec::new();
    for p in &pkts {
        at.push(total as u8);
        total += p.len().div_ceil(PAGE);
    }
    let mut buf = alloc::vec![0u8; (total - 1) * PAGE + margin];
    for (p, &pg) in pkts.iter().zip(at.iter()) {
        let o = margin + PAGE * (pg as usize - 1);
        buf[o..o + p.len()].copy_from_slice(p);
    }
    Pages { buf, ps_poll: at[0], qos_null: at[1], null: at[2] }
}

impl<B: Bus> Chip<B> {
    /// `rtw_fw_download_rsvd_page` + `rtw_send_rsvd_page_h2c` for the station joined to
    /// `bssid` with `aid`: the pages to the driver's reserved area (at the reserved
    /// boundary, `rsvd_drv_addr`), the dummy again (its own descriptor), their locations.
    pub fn lps_pages(&mut self, aid: u16, bssid: &[u8; 6], me: &[u8; 6], band5: bool) -> Res<()> {
        let p = build(aid, bssid, me, band5);
        let (addr, hi) = (self.fifo.rsvd_boundary, self.hi_pipe());
        crate::fw::write_rsvd_page(&mut self.hw, addr, &p.buf, addr, hi)?;
        crate::fw::write_rsvd_page(&mut self.hw, addr, &[0u8], addr, hi)?;
        self.mailbox(rsvd_page_cmd(p.ps_poll, p.null, p.qos_null))?;
        self.hw.bus.flush()
    }

    /// `__rtw_enter_lps` (port 0).
    pub fn lps_enter(&mut self) -> Res<()> {
        self.mailbox(enter_cmd(crate::join::PORT))?;
        self.hw.bus.flush()
    }

    /// `rtw_leave_lps_core`: the command, then the firmware's Null frame (it clears
    /// `BIT_PWRMGT_HWDATA_EN` once the access point acknowledged it); after
    /// [`LEAVE_TRIES`] reads the bit is cleared here. `Ok(false)` then (rtw88 warns).
    pub fn lps_leave(&mut self) -> Res<bool> {
        self.mailbox(leave_cmd(crate::join::PORT))?;
        for i in 0..LEAVE_TRIES {
            if self.hw.r32(REG_TCR)? & BIT_PWRMGT_HWDATA_EN == 0 {
                return Ok(true);
            }
            if i + 1 < LEAVE_TRIES {
                self.hw.delay_ms(20);
            }
        }
        self.hw.w32_clr(REG_TCR, BIT_PWRMGT_HWDATA_EN)?;
        self.hw.bus.flush()?;
        Ok(false)
    }
}

/// The link's LPS state and the watchdog's rule.
#[derive(Clone, Debug, Default)]
pub struct Lps {
    /// Knob `lps`.
    pub enabled: bool,
    /// The reserved pages of this association are in the chip.
    pub pages: bool,
    pub active: bool,
    /// The watchdog's last run (ms) and the packet counts then.
    pub at: u64,
    pub tx_at: u64,
    pub rx_at: u64,
    pub enters: u32,
    pub leaves: u32,
    pub leave_warnings: u32,
    /// Why LPS is not on now (for `wifi status`).
    pub why_not: &'static str,
}

/// What the watchdog does at a run: enter, leave, nothing.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Step {
    Enter,
    Leave,
    Nothing,
}

impl Lps {
    /// A watchdog run at `now` with the link's packet counts: `allowed` false (not
    /// associated, a background scan, Bluetooth's TDMA, beacons missed) leaves LPS.
    pub fn watchdog(&mut self, now: u64, tx: u64, rx: u64, allowed: bool, why_not: &'static str) -> Step {
        if now < self.at + WATCHDOG_MS && self.at != 0 {
            return Step::Nothing;
        }
        let busy = tx.saturating_sub(self.tx_at) > THRESHOLD || rx.saturating_sub(self.rx_at) > THRESHOLD;
        let first = self.at == 0;
        self.at = now.max(1);
        self.tx_at = tx;
        self.rx_at = rx;
        let ok = self.enabled && self.pages && allowed;
        self.why_not = if !self.enabled {
            "off (knob lps not set)"
        } else if !allowed {
            why_not
        } else if !self.pages {
            "the reserved pages are not in the chip"
        } else if busy {
            "traffic above 50 packets per 2 s"
        } else {
            ""
        };
        match (self.active, ok && !busy && !first) {
            (false, true) => Step::Enter,
            (true, false) => Step::Leave,
            _ => Step::Nothing,
        }
    }
}
// w25-w end
