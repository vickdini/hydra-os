// w21-w begin (the whole file)
//! What the chip needs to join a network and to send (step W2), ported from Linux rtw88
//! under the BSD-3-Clause licence (see `THIRD-PARTY.md`): the mailbox H2C commands
//! (`rtw_fw_send_h2c_command` in `fw.c`), the TX power of the channel
//! (`rtw_phy_set_tx_power_level`), the firmware's IQ calibration (`rtw8821c_do_iqk`), the
//! station port's BSSID, network type and AID (`rtw_vif_port_config`), media status, default
//! port and rate adaptation (`rtw_fw_media_status_report`, `rtw_fw_default_port`,
//! `rtw_update_sta_info` + `rtw_fw_send_ra_info` of `main.c`/`fw.c`), the EDCA parameters
//! (`__rtw_conf_tx` of `mac80211.c`) and the bulk OUT pipe of each queue (`rtw_usb_parse`'s
//! `qsel_to_ep`).
//!
//! **The TX rule.** The queues are opened ([`Chip::tx_open`]) only to join or while joined,
//! only on a channel [`crate::scan::tx_allowed`] accepts (world regulatory domain), and only
//! after the TX power of that channel was written (world-domain limits, `txpower.rs`). Every
//! channel change, every scan and leaving close them again (`REG_TXPAUSE` 0xff).

use alloc::vec::Vec;

use crate::chip::Chip;
use crate::hw::{Bus, Error, Res};
use crate::mac;
use crate::phy;
use crate::regs::*;
use crate::txdesc::{self, RaInfo};
use crate::txpower;

/// `RTW_NET_NO_LINK`, `RTW_NET_MGD_LINKED`.
pub const NET_NO_LINK: u32 = 0;
pub const NET_MGD_LINKED: u32 = 2;
/// The station's MAC ID and port (one interface: 0, as Linux's first vif).
pub const MAC_ID: u8 = 0;
pub const PORT: u8 = 0;
/// IQ calibration: reads of `RF_DTXLOK` 20 ms apart, 300 ms in all as Linux waits
/// (`rtw8821c_do_iqk`'s `read_poll_timeout(..., 20000, 300000, ...)`; review 1 M3: the join
/// runs in the main loop).
pub const IQK_TRIES: u32 = 15;

/// The rate adaptation the firmware gets for the access point (`rtw_update_sta_info`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Rates {
    pub ra: RaInfo,
    /// The highest rate (`get_highest_ht_tx_rate` / 54M / 11M) for the descriptor.
    pub top: u8,
    pub mask: u64,
}

/// Legacy rates in mac80211's bitmap order, 2.4 GHz (CCK then OFDM) and 5 GHz (OFDM).
const BITRATES_2G: [u8; 12] = [2, 4, 11, 22, 12, 18, 24, 36, 48, 72, 96, 108];
const BITRATES_5G: [u8; 8] = [12, 18, 24, 36, 48, 72, 96, 108];

/// `RA_MASK_*` of `main.c`.
const RA_MASK_HT_RATES_1SS: u64 = 0xff000;
const RA_MASK_OFDM_RATES: u64 = 0x00ff0;
const RA_MASK_CCK_IN_BG: u64 = 0x00005;
const RA_MASK_CCK_IN_HT: u64 = 0x00005;
const RA_MASK_OFDM_IN_HT_2G: u64 = 0x00010;
const RA_MASK_OFDM_IN_HT_5G: u64 = 0x00030;
const RA_MASK_CCK_RATES: u64 = 0x0000f;

/// `rtw_update_sta_info` for a one-stream station at 20 MHz: the rates the access point
/// offers (`legacy`, 500 kbit/s units) and its HT MCS 0..7 mask (`ht`), `sgi`: short GI.
pub fn rates_for(band5: bool, legacy: &[u8], ht: Option<u8>, sgi: bool) -> Rates {
    let mut supp = 0u64;
    let table: &[u8] = if band5 { &BITRATES_5G } else { &BITRATES_2G };
    for r in legacy {
        if let Some(i) = table.iter().position(|&x| x == r & 0x7f) {
            supp |= 1 << i;
        }
    }
    let mut mask = 0u64;
    if let Some(m) = ht {
        mask |= (m as u64) << 12;
    }
    mask &= RA_MASK_HT_RATES_1SS;
    let bak;
    let rate_id;
    let top;
    if band5 {
        mask |= supp << 4;
        bak = mask;
        if ht.is_some() {
            mask &= RA_MASK_HT_RATES_1SS | RA_MASK_OFDM_IN_HT_5G;
            rate_id = txdesc::RATEID_GN_N1SS;
            top = txpower::RATE_MCS7;
        } else {
            rate_id = txdesc::RATEID_G;
            top = txpower::RATE_54M;
        }
    } else {
        mask |= supp;
        bak = mask;
        if ht.is_some() {
            mask &= RA_MASK_HT_RATES_1SS | RA_MASK_CCK_IN_HT | RA_MASK_OFDM_IN_HT_2G;
            rate_id = txdesc::RATEID_BGN_20M_1SS;
            top = txpower::RATE_MCS7;
        } else if supp <= 0xf {
            rate_id = txdesc::RATEID_B_20M;
            top = txpower::RATE_11M;
        } else {
            mask &= RA_MASK_OFDM_RATES | RA_MASK_CCK_IN_BG;
            rate_id = txdesc::RATEID_BG;
            top = txpower::RATE_54M;
        }
    }
    // rtw_rate_mask_recover (the RSSI level is 0: every rate)
    if mask & !(RA_MASK_CCK_RATES | RA_MASK_OFDM_RATES) == 0 {
        mask |= bak & !(RA_MASK_CCK_RATES | RA_MASK_OFDM_RATES);
    }
    if mask == 0 {
        mask |= bak & (RA_MASK_CCK_RATES | RA_MASK_OFDM_RATES);
    }
    let ra = RaInfo { mac_id: MAC_ID, rate_id, init_ra_lv: 1, sgi: ht.is_some() && sgi, bw: 0, ldpc: false, no_update: false, vht: 0, mask: mask as u32 };
    Rates { ra, top, mask }
}

/// The bulk OUT pipe of queue selector `qsel` (`qsel_to_ep` from the RQPN table).
pub fn pipe_of_qsel(bulkout: usize, qsel: u32) -> usize {
    let q = mac::RQPN[bulkout.min(4)];
    let m = match qsel {
        0 | 3 => q.be,
        1 | 2 => q.bk,
        4 | 5 => q.vi,
        6 | 7 => q.vo,
        txdesc::QSEL_MGMT => q.mg,
        _ => q.hi,
    };
    mac::pipe_of(m).min(bulkout.saturating_sub(1))
}

/// EDCA register of each access category in WMM order (BE, BK, VI, VO).
const EDCA: [u32; 4] = [REG_EDCA_BE_PARAM, REG_EDCA_BK_PARAM, REG_EDCA_VI_PARAM, REG_EDCA_VO_PARAM];

impl<B: Bus> Chip<B> {
    // (w25-w: `mailbox` moved to chip.rs, so coex.rs builds without this file)

    /// `rtw_phy_set_tx_power_level` for channel `ch` (20 MHz, path A, the world domain),
    /// capped at [`Chip::power_cap`].
    pub fn set_tx_power(&mut self, ch: u8) -> Res<()> {
        let br = txpower::ByRate::load();
        let cap = self.power_cap;
        let mut w = txpower::agc_writes(&self.p.txpwr, &br, ch);
        for (_, v) in w.iter_mut() {
            let mut b = v.to_le_bytes();
            for x in b.iter_mut() {
                *x = (*x).min(cap);
            }
            *v = u32::from_le_bytes(b);
        }
        for &(r, v) in &w {
            self.hw.w32(r, v)?;
        }
        self.agc = w;
        Ok(())
    }

    /// `rtw8821c_do_iqk`: the firmware's IQ calibration; waits for its done mark in
    /// `RF_DTXLOK` (Linux goes on after its tries too). Returns the fail mask.
    pub fn iqk(&mut self, segment: bool) -> Res<u8> {
        let seq = self.next_h2c_seq();
        self.h2c(txdesc::iqk(seq, false, segment))?;
        for _ in 0..IQK_TRIES {
            if phy::read_rf(&mut self.hw, RF_DTXLOK, RFREG_MASK)? == 0xabcde {
                break;
            }
            self.hw.delay_ms(20);
        }
        phy::write_rf(&mut self.hw, RF_DTXLOK, RFREG_MASK, 0)?;
        Ok(self.hw.r32_mask(REG_IQKFAILMSK, 0xff)? as u8)
    }

    /// Opens the TX queues (`REG_TXPAUSE` 0). Only [`Chip::join_prepare`] calls it.
    fn tx_open(&mut self) -> Res<()> {
        self.hw.w8(REG_TXPAUSE, 0)?;
        self.tx_on = true;
        Ok(())
    }

    /// Before joining `bssid` on channel `ch`: the channel, its TX power, the BSSID and the
    /// beacon filter, then (if `tx_ok`: the world domain allows sending there) the TX queues
    /// and the IQ calibration (`rtw_ops_mgd_prepare_tx`). Without `tx_ok` the queues stay
    /// closed and joining cannot start.
    pub fn join_prepare(&mut self, ch: u8, bssid: &[u8; 6], tx_ok: bool) -> Res<u8> {
        // (review 1 L1: the chip layer checks the world domain's TX channels itself, whatever
        // the caller says: 1-11, 36-48, 149-165 only)
        let tx_ok = tx_ok && crate::scan::tx_allowed(ch, true);
        self.set_channel(ch)?;
        self.set_tx_power(ch)?;
        for (i, b) in bssid.iter().enumerate() {
            self.hw.w8(0x0618 + i as u32, *b)?;
        }
        self.hw.w32(REG_RCR, mac::RCR_DEFAULT | BIT_CBSSID_BCN)?;
        if !tx_ok {
            return Err(Error::new("transmitting on this channel is not allowed (world regulatory domain)", ch as u32));
        }
        // anything failing once the queues are open closes them again (`tx_interlock`
        // clears `tx_on` before its write: `send` refuses even if the write fails)
        let r = self.tx_open().and_then(|()| self.iqk(false)).and_then(|f| self.hw.bus.flush().map(|()| f));
        if r.is_err() {
            let _ = self.tx_interlock();
        }
        r
    }

    // w25-w begin
    /// Roaming's background scan: the TX queues closed, every BSS's beacons, channel `ch`
    /// (`rtw_core_scan_start` + `rtw_set_channel`, as mac80211's software scan does while
    /// associated). The link's BSSID, AID and media status stay.
    pub fn off_channel(&mut self, ch: u8) -> Res<()> {
        self.tx_interlock()?;
        self.hw.w32(REG_RCR, mac::RCR_SCAN)?;
        self.set_channel(ch)
    }

    /// Back on the joined network's channel `ch` after [`Chip::off_channel`]: the channel,
    /// its TX power, our BSSID's beacons only, the TX queues open again (no new IQ
    /// calibration: the channel is the one calibrated at the join). The queues stay closed
    /// if the channel may not be sent on (cannot happen while joined there).
    pub fn home(&mut self, ch: u8) -> Res<()> {
        self.set_channel(ch)?;
        self.set_tx_power(ch)?;
        self.hw.w32(REG_RCR, mac::RCR_DEFAULT | BIT_CBSSID_BCN)?;
        if !crate::scan::tx_allowed(ch, true) {
            return Err(Error::new("transmitting on this channel is not allowed (regulatory domain)", ch as u32));
        }
        self.tx_open()?;
        self.hw.bus.flush()
    }
    // w25-w end

    /// Associated (`rtw_ops_bss_info_changed` ASSOC and `rtw_ops_sta_add`): network type and
    /// AID, the firmware's media status, default port and rate adaptation, the response
    /// rates, the EDCA parameters of the access point's WMM element.
    pub fn joined(&mut self, aid: u16, rates: &Rates, band5: bool, wmm: Option<[(u8, u8, u8, u16); 4]>, short_slot: bool) -> Res<()> {
        self.hw.w32_mask(0x0100, 0x30000, NET_MGD_LINKED)?;
        self.hw.w32_mask(0x06a8, 0x7ff, aid as u32 & 0x7ff)?;
        self.mailbox(txdesc::media_status(MAC_ID, true))?;
        self.mailbox(txdesc::ra_info(&rates.ra))?;
        self.mailbox(txdesc::default_port(PORT, MAC_ID))?;
        self.hw.w32(REG_RRSR, if band5 { RRSR_INIT_5G } else { RRSR_INIT_2G })?;
        if let Some(p) = wmm {
            let slot: u32 = if short_slot || band5 { 9 } else { 20 };
            let sifs: u32 = if band5 { 16 } else { 10 };
            for (ac, &(aifsn, ecw_min, ecw_max, txop)) in p.iter().enumerate() {
                let r = EDCA[ac];
                self.hw.w32_mask(r, BIT_MASK_TXOP_LMT, txop as u32)?;
                self.hw.w32_mask(r, 0xf000, ecw_max as u32)?;
                self.hw.w32_mask(r, 0x0f00, ecw_min as u32)?;
                self.hw.w32_mask(r, 0x00ff, (aifsn as u32 * slot + sifs).min(0xff))?;
            }
        }
        self.hw.bus.flush()
    }

    /// Leaving or lost: the firmware's media status, no link, no BSSID, the scan's receive
    /// configuration, the TX queues closed.
    pub fn left(&mut self) -> Res<()> {
        let r1 = self.tx_interlock();
        let r2 = self.mailbox(txdesc::media_status(MAC_ID, false));
        self.hw.w32_mask(0x0100, 0x30000, NET_NO_LINK)?;
        self.hw.w32_mask(0x06a8, 0x7ff, 0)?;
        for i in 0..6 {
            self.hw.w8(0x0618 + i, 0)?;
        }
        self.hw.w32(REG_RCR, mac::RCR_DEFAULT)?;
        r1?;
        r2?;
        self.hw.bus.flush()
    }

    /// Sends one frame (descriptor included) on its queue's pipe. Refused while the TX
    /// queues are closed.
    pub fn send(&mut self, pkt: &[u8], qsel: u32) -> Res<()> {
        if !self.tx_on {
            return Err(Error::new("TX queues closed", qsel));
        }
        let pipe = pipe_of_qsel(self.bulkout, qsel);
        self.hw.bus.bulk_out(pipe, pkt)
    }
}

/// The frames' bulk OUT pipes' packet size at `speed` (descriptor padding, `txdesc::packet`).
pub fn bulk_mps(speed: mac::UsbSpeed) -> usize {
    match speed {
        mac::UsbSpeed::Full => 64,
        mac::UsbSpeed::High => 512,
        mac::UsbSpeed::Super => 1024,
    }
}

/// Every TX AGC write the chip got for a channel, as text (`wifi status`).
pub fn agc_text(w: &[(u32, u32)]) -> alloc::string::String {
    let mut s = alloc::string::String::new();
    let mut v: Vec<u8> = Vec::new();
    for &(_, x) in w {
        v.extend_from_slice(&x.to_le_bytes());
    }
    let (min, max) = v.iter().filter(|&&b| b != 0).fold((u8::MAX, 0u8), |(a, b), &x| (a.min(x), b.max(x)));
    if max > 0 {
        let _ = core::fmt::Write::write_fmt(&mut s, format_args!("index {}..{} of {}", min, max, txpower::MAX_INDEX));
    }
    s
}
// w21-w end
