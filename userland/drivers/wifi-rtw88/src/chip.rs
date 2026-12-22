//! The bring-up, in Linux rtw88's order: `rtw_chip_info_setup` (chip parameters, the efuse
//! read with the MAC and firmware briefly on, the hardware feature report), then
//! `rtw_core_start` (`rtw_power_on`: MAC on, firmware, MAC/BB/RF set-up, the two H2C info
//! packets, coexistence; the security engine; the receive configuration), then the station
//! port and the scan's channel changes. Ported from `main.c`, `fw.c` (`rtw_fw_send_h2c_packet`)
//! and `mac80211.c` under the BSD-3-Clause licence (see `THIRD-PARTY.md`).
//!
//! Differences from Linux, all on the sending side (W1 only listens):
//! - no TX power tables are loaded and `REG_TXPAUSE` stops every TX queue after start-up;
//! - the coexistence is the Wi-Fi-only one (Hydra has no Bluetooth stack yet): no TDMA
//!   H2C, no Bluetooth info queries;
//! - no calibration (IQK/DPK run only before transmitting) and no dynamic mechanisms
//!   (DIG stays at its scan value while scanning).

use alloc::vec::Vec;

use crate::coex;
use crate::efuse;
use crate::fw;
use crate::hw::{Bus, Error, Hw, Res};
use crate::mac::{self, Fifo, UsbSpeed};
use crate::phy::{self, ChParam, Cond};
use crate::regs::*;
use crate::txdesc;

/// `C2H_HW_FEATURE_DUMP` (asked for) and `C2H_HW_FEATURE_REPORT` (the answer).
const C2H_HW_FEATURE_DUMP: u8 = 0xfd;
const C2H_HW_FEATURE_REPORT: u8 = 0x19;

/// What the probe learnt.
#[derive(Clone, Copy, Debug, Default)]
pub struct Probed {
    pub chip_version: u32,
    pub cut: u8,
    pub rf_2t2r: bool,
    pub efuse: efuse::Info,
    /// The efuse MAC address was not usable (a locally administered one is used).
    pub mac_fallback: bool,
    pub hw_feature: [u8; HW_FEATURE_LEN as usize],
    /// The RFE type takes the second AGC table.
    pub btg_agc: bool,
    /// w21-w: path A's TX power calibration (efuse).
    pub txpwr: crate::txpower::Efuse,
}

pub struct Chip<B: Bus> {
    pub hw: Hw<B>,
    pub bulkout: usize,
    pub speed: UsbSpeed,
    pub p: Probed,
    pub fifo: Fifo,
    pub chp: ChParam,
    pub channel: u8,
    pub running: bool,
    /// The TX queues are paused only after the firmware download, not right after the
    /// power-on (review 2: a test knob, boot word `rtwlatepause`, in case the download
    /// stalls with the queues paused on real hardware; the MAC set-up still writes 0xff).
    pub late_pause: bool,
    h2c_seq: u16,
    // w21-w begin
    /// The next mailbox of the mailbox H2C commands (`h2c.last_box_num`).
    pub(crate) box_num: u8,
    /// The TX queues are open (only while joining or joined, on a channel where the world
    /// domain allows transmitting: `join.rs`).
    pub tx_on: bool,
    /// Highest TX power index written (a test knob; [`crate::txpower::MAX_INDEX`]: none).
    pub power_cap: u8,
    /// The TX AGC registers written for the current channel.
    pub agc: Vec<(u32, u32)>,
    // w21-w end
    // w22-f begin
    /// The key table entries this driver wrote (bit n: entry n), and the pairwise key's.
    pub cam_used: u32,
    pub pairwise_cam: Option<u8>,
    // w22-f end
}

impl<B: Bus> Chip<B> {
    // w25-w begin (moved from join.rs: coex.rs needs it, also in host builds without join.rs)
    /// `rtw_fw_send_h2c_command`: one 8-byte command through the next of the four
    /// mailboxes, once the firmware took the mailbox's last one.
    pub fn mailbox(&mut self, m: txdesc::Mailbox) -> Res<()> {
        let b = self.box_num as u32 & 3;
        let mut free = false;
        for _ in 0..30 {
            if (self.hw.r8(REG_HMETFR)? >> b) & 1 == 0 {
                free = true;
                break;
            }
            self.hw.delay_us(100);
        }
        if !free {
            return Err(Error::new("the firmware did not take its mailbox command", b));
        }
        self.hw.w32(REG_HMEBOX0_EX + 4 * b, m.1)?;
        self.hw.w32(REG_HMEBOX0 + 4 * b, m.0)?;
        self.box_num = ((b + 1) & 3) as u8;
        Ok(())
    }

    /// w25-w review 1: `__rtw_mac_flush_prio_queue` (mac.c, BSD-3-Clause): whether every
    /// priority queue's reserved pages are free again (`rtw8821c`'s `prioq_addrs`: the
    /// reserved count at `REG_FIFOPAGE_INFO_n`, the free count 2 bytes on).
    ///
    /// Review 2: first the bus must report every bulk OUT transfer finished (at most 100
    /// ms; the frames are in the chip then), otherwise `false`. Then, after a 20 ms step,
    /// the queues are polled every 20 ms, at most `polls` times, and must read empty twice
    /// in a row. `false`: frames still in the chip, or not known to be there.
    pub fn tx_drained(&mut self, polls: u32) -> Res<bool> {
        self.hw.bus.flush()?;
        if !self.hw.bus.wait_out(100)? {
            return Ok(false);
        }
        let mut streak = 0;
        for _ in 0..polls.max(2) {
            self.hw.delay_us(20_000);
            let mut empty = true;
            for q in [REG_FIFOPAGE_INFO_1, REG_FIFOPAGE_INFO_2, REG_FIFOPAGE_INFO_3, REG_FIFOPAGE_INFO_4] {
                if self.hw.r16(q)? != self.hw.r16(q + 2)? {
                    empty = false;
                    break;
                }
            }
            streak = if empty { streak + 1 } else { 0 };
            if streak >= 2 {
                return Ok(true);
            }
        }
        Ok(false)
    }
    // w25-w end

    pub fn new(bus: B, bulkout: usize, speed: UsbSpeed) -> Chip<B> {
        Chip { hw: Hw::new(bus), bulkout, speed, p: Probed::default(), fifo: Fifo::default(), chp: ChParam([0; 3]), channel: 0, running: false, late_pause: false, h2c_seq: 0, box_num: 0, tx_on: false, power_cap: crate::txpower::MAX_INDEX, agc: Vec::new(), cam_used: 0, pairwise_cam: None }
    }

    /// The bulk OUT pipe of the high queue (beacon, H2C).
    pub fn hi_pipe(&self) -> usize {
        mac::pipe_of(mac::RQPN[self.bulkout.min(4)].hi)
    }

    fn cond(&self) -> Cond {
        Cond::new(self.p.cut, self.p.efuse.pkg_type, self.p.efuse.rfe_option)
    }

    /// `rtw_chip_parameter_setup`, `rtw_chip_efuse_info_setup` and the RFE check of
    /// `rtw_chip_board_info_setup`. `random` gives a fallback MAC address if the efuse has
    /// none. The chip is powered off again at the end, as in Linux.
    pub fn probe(&mut self, fw_data: &[u8], h: &fw::Header, random: [u8; 6]) -> Res<()> {
        if !(2..=4).contains(&self.bulkout) {
            return Err(Error::new("unsupported number of bulk OUT endpoints", self.bulkout as u32));
        }
        // w21-w (review 1 L2): an earlier instance of this driver may have been killed while
        // joined, its queues open: they are paused before anything else touches the chip
        // (best effort: a MAC that is off ignores it, and the power-on pauses them again).
        // Not with the `late-pause` knob, which must not pause before the download.
        if !self.late_pause {
            let _ = self.tx_interlock();
        }
        let v = self.hw.r32(REG_SYS_CFG1)?;
        self.p.chip_version = v;
        self.p.cut = ((v >> 12) & 0xf) as u8;
        self.p.rf_2t2r = v & BIT_RF_TYPE_ID != 0;
        // rtw_chip_efuse_enable
        mac::power_on(&mut self.hw)?;
        if !self.late_pause {
            self.tx_interlock()?;
        }
        self.hw.w8(REG_C2HEVT, C2H_HW_FEATURE_DUMP)?;
        let hi = self.hi_pipe();
        if let Err(e) = fw::download(&mut self.hw, fw_data, h, 0, hi).and_then(|()| self.tx_interlock()) {
            let _ = mac::power_off(&mut self.hw);
            return Err(e);
        }
        self.h2c_seq = 0;
        let r = self.efuse_and_features(random);
        // rtw_chip_efuse_disable
        let off = mac::power_off(&mut self.hw);
        r?;
        off
    }

    fn efuse_and_features(&mut self, random: [u8; 6]) -> Res<()> {
        let phy_map = efuse::read_physical(&mut self.hw)?;
        let log = efuse::logical(&phy_map).ok_or(Error::new("efuse map is corrupt", 0))?;
        let mut info = efuse::parse(&log).ok_or(Error::new("efuse map too short", log.len() as u32))?;
        self.p.txpwr = crate::txpower::parse(&log, info.rfe_option).unwrap_or_default(); // w21-w
        // rtw_dump_hw_feature
        let id = self.hw.r8(REG_C2HEVT)?;
        if id != C2H_HW_FEATURE_REPORT {
            return Err(Error::new("no hardware feature report", id as u32));
        }
        for i in 0..HW_FEATURE_LEN {
            self.p.hw_feature[i as usize] = self.hw.r8(REG_C2HEVT + 2 + i)?;
        }
        self.hw.w8(REG_C2HEVT, 0)?;
        // rtw_check_supported_rfe
        self.p.btg_agc = efuse::rfe_supported(info.rfe_option).ok_or(Error::new("unsupported RFE type", info.rfe_option as u32))?;
        if !efuse::mac_valid(&info.mac) {
            let mut m = random;
            m[0] = (m[0] & 0xfe) | 0x02; // unicast, locally administered
            info.mac = m;
            self.p.mac_fallback = true;
        }
        self.p.efuse = info;
        Ok(())
    }

    /// `rtw_fw_send_h2c_packet` (USB: on the high queue's pipe).
    pub(crate) fn h2c(&mut self, pkt: [u8; txdesc::H2C_PKT_SIZE]) -> Res<()> {
        let p = txdesc::h2c_packet(&pkt);
        let hi = self.hi_pipe();
        self.hw.bus.bulk_out(hi, &p)?;
        self.h2c_seq = self.h2c_seq.wrapping_add(1);
        Ok(())
    }

    /// `rtw_core_start` (with `rtw_power_on`), then the station port without a link and the
    /// TX interlock.
    pub fn start(&mut self, fw_data: &[u8], h: &fw::Header) -> Res<()> {
        mac::power_on(&mut self.hw)?;
        if !self.late_pause {
            self.tx_interlock()?;
        }
        let hi = self.hi_pipe();
        let r = self.start_on(fw_data, h, hi);
        if r.is_err() {
            let _ = mac::power_off(&mut self.hw);
        }
        r
    }

    fn start_on(&mut self, fw_data: &[u8], h: &fw::Header, hi: usize) -> Res<()> {
        fw::download(&mut self.hw, fw_data, h, 0, hi)?;
        self.tx_interlock()?;
        self.h2c_seq = 0;
        self.fifo = mac::init(&mut self.hw, self.bulkout, self.speed)?;
        let cond = self.cond();
        self.chp = phy::set_param(&mut self.hw, &cond, self.p.btg_agc, self.p.efuse.crystal_cap)?;
        // H2C after the HCI started
        let seq = self.h2c_seq;
        self.h2c(txdesc::general_info(seq, (self.fifo.rsvd_fw_txbuf_addr - self.fifo.rsvd_boundary) as u8))?;
        let (rf, ant) = if self.p.rf_2t2r { (txdesc::FW_RF_2T2R, 3) } else { (txdesc::FW_RF_1T1R, 1) };
        let seq = self.h2c_seq;
        self.h2c(txdesc::phydm_info(seq, self.p.efuse.rfe_option, rf, self.p.cut, ant, ant))?;
        let e = self.p.efuse;
        coex::power_on_setting(&mut self.hw, e.rfe_option, e.share_ant)?;
        coex::init_wifi_only(&mut self.hw, e.rfe_option, e.share_ant)?;
        mac::sec_engine(&mut self.hw)?;
        self.hw.w32(REG_RCR, mac::RCR_DEFAULT)?;
        mac::station_port(&mut self.hw, &e.mac)?;
        self.tx_interlock()?;
        self.hw.bus.flush()?;
        self.running = true;
        Ok(())
    }

    /// Every TX queue paused (W1 is receive-only: nothing may go on the air).
    /// w21-w: also closes the queues `join.rs` opened.
    pub fn tx_interlock(&mut self) -> Res<()> {
        self.tx_on = false;
        self.hw.w8(REG_TXPAUSE, 0xff)
    }

    /// w21-w: the sequence number the next H2C packet gets.
    pub(crate) fn next_h2c_seq(&self) -> u16 {
        self.h2c_seq
    }

    /// The scan's receive configuration (every BSS's beacons and probe responses) and DIG
    /// at its maximum coverage (`rtw_core_scan_start`).
    pub fn scan_start(&mut self) -> Res<()> {
        self.tx_interlock()?; // w21-w: no TX during a scan
        self.hw.w32(REG_RCR, mac::RCR_SCAN)?;
        phy::dig_write(&mut self.hw, phy::DIG_CVRG_MIN)?;
        self.hw.bus.flush()
    }

    /// Back to the normal receive configuration (`rtw_core_scan_complete`).
    pub fn scan_end(&mut self) -> Res<()> {
        self.hw.w32(REG_RCR, mac::RCR_DEFAULT)?;
        self.tx_interlock()?;
        self.hw.bus.flush()
    }

    /// Tunes channel `ch` (20 MHz). Only world-domain channels are accepted.
    pub fn set_channel(&mut self, ch: u8) -> Res<()> {
        if crate::scan::allowed(ch).is_none() {
            return Err(Error::new("channel outside the world domain", ch as u32));
        }
        let e = self.p.efuse;
        phy::set_channel(&mut self.hw, ch, &self.chp, e.rfe_btg, (e.tx_bb_swing_2g, e.tx_bb_swing_5g))?;
        // (rtw_set_channel would set the TX power level here; W1 does not transmit)
        self.tx_interlock()?;
        self.hw.bus.flush()?;
        self.channel = ch;
        Ok(())
    }

    /// `rtw_power_off` (Wi-Fi-only coexistence: nothing to tell Bluetooth).
    pub fn stop(&mut self) -> Res<()> {
        self.running = false;
        // (w21-w, review 1 L2: once more if the write failed)
        if self.tx_interlock().is_err() {
            let _ = self.tx_interlock();
        }
        mac::power_off(&mut self.hw)
    }

    /// The `wifi status` lines about the chip.
    pub fn describe(&self) -> Vec<(&'static str, alloc::string::String)> {
        use alloc::format;
        let e = &self.p.efuse;
        let m = e.mac;
        alloc::vec![
            ("chip", format!("RTL8821C cut {} ({})", (b'A' + self.p.cut) as char, if self.p.rf_2t2r { "2T2R" } else { "1T1R" })),
            ("mac", format!("{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}{}", m[0], m[1], m[2], m[3], m[4], m[5], if self.p.mac_fallback { " (random: efuse empty)" } else { "" })),
            ("rfe", format!("{} (pkg {}, btg {})", e.rfe_option, e.pkg_type, e.rfe_btg)),
            ("bt", format!("{} (Wi-Fi only coexistence)", if e.btcoex { "present" } else { "absent" })),
        ]
    }
}
