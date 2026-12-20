// w21-w begin (the whole file)
//! The station's link (step W2): joining an open network, the frames on the way in and
//! out, the link's state for `wifi status` and net-server. Written for Hydra.
//!
//! It sits between the chip ([`Chip`], any [`Bus`]: the USB device protocol in the driver,
//! a register model with a scripted access point in the host tests) and the pure parts:
//! [`Sta`] (authentication, association, Block Ack, beacon loss), `data.rs` (802.11 data
//! frames to Ethernet and back) and `reorder.rs` (A-MPDU reordering). Time is in
//! milliseconds.

use alloc::collections::VecDeque;
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::fmt::Write;

use crate::chip::Chip;
use crate::data::{self, Drop, Dups};
use crate::hw::Bus;
use crate::ieee80211::Bss;
use crate::join::{self, Rates};
use crate::reorder::Reorder;
use crate::scan::{self, Entry, Table};
use crate::sta::{Assoc, Caps, Event, Sta, State};
use crate::txdesc;

/// Ethernet frames kept for net-server (older ones are dropped).
pub const RX_QUEUE: usize = 256;
/// How long a scan's results serve a `wifi connect` without a new scan (ms).
pub const FRESH_SCAN_MS: u64 = 30_000;
/// `C2H_RA_RPT`: the firmware's rate report.
pub const C2H_RA_RPT: u8 = 0x0c;
/// How long data frames are dropped at once after a failed bulk OUT transfer (ms).
pub const TX_STALL_MS: u64 = 1000;
/// The privacy bit of the capability field (WEP or better).
pub const CAP_PRIVACY: u16 = 1 << 4;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Counters {
    pub tx: u64,
    pub tx_bytes: u64,
    pub tx_dropped: u64,
    pub rx: u64,
    pub rx_bytes: u64,
    pub rx_dropped: u64,
    pub rx_dups: u64,
    pub mgmt_tx: u64,
    pub mgmt_tx_errors: u64,
    pub protected: u64,
}

pub struct Link {
    pub sta: Sta,
    dups: Dups,
    pub reorder: Reorder,
    /// Ethernet frames received for net-server.
    pub rx: VecDeque<Vec<u8>>,
    pub rates: Option<Rates>,
    /// Moves on with each association (net-server: a fresh DHCP lease).
    pub generation: u32,
    pub channel: u8,
    seq_qos: u16,
    seq: u16,
    pub last_error: String,
    /// Knob `fix-rate`: data at the band's lowest rate, no rate adaptation.
    pub fix_rate: bool,
    /// The bulk OUT packet size (descriptor padding).
    pub mps: usize,
    pub n: Counters,
    pub connected_at: u64,
    pub iqk_fail: u8,
    /// The firmware's last rate report: descriptor rate, short GI.
    pub tx_rate: Option<(u8, bool)>,
    /// A bulk OUT transfer failed (the pipe stays full or is wedged): frames are dropped at
    /// once until then (review 2), so a batch does not wait 300 ms per frame.
    pub tx_stalled_until: u64,
    /// Log lines for the driver to print (the host tests read them too).
    pub log: Vec<String>,
}

/// Open network or not (`wifi connect` joins open ones only in W2).
pub fn is_open(b: &Bss) -> bool {
    b.rsn.is_none() && b.wpa.is_none() && b.capability & CAP_PRIVACY == 0
}

/// The channel a scan entry's network is on.
pub fn channel_of(e: &Entry) -> u8 {
    if e.bss.channel != 0 {
        e.bss.channel
    } else {
        e.tuned
    }
}

/// The network to join for `ssid`: the strongest open one Hydra may transmit to.
pub fn pick<'a>(t: &'a Table, ssid: &[u8]) -> Result<&'a Entry, &'static str> {
    let named: Vec<&Entry> = t.entries.iter().filter(|e| &e.bss.ssid[..e.bss.ssid_len as usize] == ssid).collect();
    if named.is_empty() {
        return Err("network not found (not heard in the scan)");
    }
    let open: Vec<&&Entry> = named.iter().filter(|e| is_open(&e.bss)).collect();
    if open.is_empty() {
        return Err("the network is secured (WPA2/WPA3): Hydra joins open networks only so far (WPA2 comes in step W3)");
    }
    open.iter()
        .filter(|e| scan::tx_allowed(channel_of(e), e.tuned == channel_of(e)))
        .max_by_key(|e| e.signal)
        .map(|e| **e)
        .ok_or("the network is on a channel where the world regulatory domain does not allow transmitting (12-14 or DFS 52-144)")
}

/// `ssid=NAME` of `/etc/hydra/wifi.conf` (lines with `#` are comments). The name is the
/// bytes after `ssid=` up to the end of the line, without trailing spaces, tabs or `\r`
/// (review 1 L4; an SSID that ends in a space cannot be named here).
pub fn parse_conf(text: &[u8]) -> Option<Vec<u8>> {
    let t = core::str::from_utf8(text).ok()?;
    for l in t.lines() {
        let l = l.trim_end_matches([' ', '\t', '\r']);
        if l.trim_start().starts_with('#') {
            continue;
        }
        if let Some(v) = l.trim_start().strip_prefix("ssid=") {
            if !v.is_empty() && v.len() <= 32 {
                return Some(v.as_bytes().to_vec());
            }
        }
    }
    None
}

/// The name of descriptor rate `r` (`DESC_RATE*`).
pub fn rate_name(r: u8, sgi: bool) -> String {
    const LEGACY: [&str; 12] = ["1", "2", "5.5", "11", "6", "9", "12", "18", "24", "36", "48", "54"];
    match r {
        0..=11 => format!("{} Mbit/s", LEGACY[r as usize]),
        0x0c..=0x2b => format!("HT MCS {}{}", r - 0x0c, if sgi { " SGI" } else { "" }),
        0x2c..=0x53 => format!("VHT {}SS MCS {}{}", (r - 0x2c) / 10 + 1, (r - 0x2c) % 10, if sgi { " SGI" } else { "" }),
        _ => format!("rate {:#x}", r),
    }
}

fn mac_text(m: &[u8; 6]) -> String {
    format!("{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}", m[0], m[1], m[2], m[3], m[4], m[5])
}

impl Link {
    pub fn new(me: [u8; 6], mps: usize) -> Link {
        Link {
            sta: Sta::new(me),
            dups: Dups::default(),
            reorder: Reorder::default(),
            rx: VecDeque::new(),
            rates: None,
            generation: 0,
            channel: 0,
            seq_qos: 0,
            seq: 0,
            last_error: String::new(),
            fix_rate: false,
            mps,
            n: Counters::default(),
            connected_at: 0,
            iqk_fail: 0,
            tx_rate: None,
            tx_stalled_until: 0,
            log: Vec::new(),
        }
    }

    pub fn set_caps(&mut self, c: Caps) {
        self.sta.caps = c;
    }

    pub fn connected(&self) -> bool {
        self.sta.state == State::Connected
    }

    pub fn joining(&self) -> bool {
        matches!(self.sta.state, State::Auth | State::Assoc)
    }

    /// Starts joining the network of scan entry `e`.
    pub fn connect<B: Bus>(&mut self, chip: &mut Chip<B>, e: &Entry, now: u64) -> Result<(), String> {
        if self.sta.state != State::Idle {
            self.disconnect(chip, "joining another network");
        }
        self.last_error.clear();
        if !is_open(&e.bss) {
            return Err(self.fail("the network is secured: open networks only so far (WPA2 comes in step W3)"));
        }
        let ch = channel_of(e);
        let ok = scan::tx_allowed(ch, e.tuned == ch);
        match chip.join_prepare(ch, &e.bss.bssid, ok) {
            Ok(fail) => self.iqk_fail = fail,
            Err(err) => {
                let _ = chip.left();
                return Err(self.fail(&format!("{}", err)));
            }
        }
        self.channel = ch;
        self.n = Counters::default();
        self.tx_rate = None;
        let mut s = String::new();
        scan::ssid_text(&mut s, &e.bss.ssid[..e.bss.ssid_len as usize]);
        self.log.push(format!("joining {} ({}) on channel {}, signal {} dBm", s, mac_text(&e.bss.bssid), ch, e.signal));
        let ev = self.sta.join(e.bss.clone(), now);
        self.handle(chip, ev, now);
        Ok(())
    }

    fn fail(&mut self, why: &str) -> String {
        self.last_error = String::from(why);
        self.log.push(format!("not connected: {}", why));
        String::from(why)
    }

    /// Leaves the network (`wifi disconnect`, the adapter going, another network).
    pub fn disconnect<B: Bus>(&mut self, chip: &mut Chip<B>, why: &str) {
        let was = self.sta.state;
        let ev = self.sta.leave();
        // (the deauthentication goes out before the queues close)
        self.handle(chip, ev, 0);
        self.down(chip);
        self.connected_at = 0;
        if was != State::Idle {
            self.log.push(format!("left the network: {}", why));
        }
    }

    fn down<B: Bus>(&mut self, chip: &mut Chip<B>) {
        if let Err(e) = chip.left() {
            self.log.push(format!("leaving: {}", e));
        }
        self.reorder.clear();
        self.dups.clear();
        self.rates = None;
        self.rx.clear();
        self.tx_rate = None;
    }

    fn handle<B: Bus>(&mut self, chip: &mut Chip<B>, ev: Vec<Event>, now: u64) {
        for e in ev {
            match e {
                Event::Send(f) => self.send_mgmt(chip, &f),
                Event::Associated(a) => self.associated(chip, &a, now),
                Event::Down(why, code) => {
                    let was = self.connected_at != 0;
                    self.down(chip);
                    self.connected_at = 0;
                    let t = if code != 0 { format!("{} (802.11 code {})", why, code) } else { String::from(why) };
                    self.log.push(format!("{}: {}", if was { "link down" } else { "not connected" }, t));
                    self.last_error = t;
                }
                Event::BaStart { tid, ssn, size } => {
                    self.log.push(format!("block ack for TID {}: window {} from {}", tid, size, ssn));
                    let f = self.reorder.start(tid, ssn, size);
                    self.deliver(f);
                }
                Event::BaStop { tid } => {
                    let f = self.reorder.stop(tid);
                    self.deliver(f);
                }
            }
        }
    }

    fn send_mgmt<B: Bus>(&mut self, chip: &mut Chip<B>, f: &[u8]) {
        let band5 = self.channel > 14;
        let bmc = f.len() > 4 && f[4] & 1 != 0;
        let pkt = txdesc::packet(txdesc::mgmt_pkt(f.len(), band5, bmc), f, self.mps);
        match chip.send(&pkt, txdesc::QSEL_MGMT) {
            Ok(()) => self.n.mgmt_tx += 1,
            Err(e) => {
                self.n.mgmt_tx_errors += 1;
                self.log.push(format!("management frame not sent: {}", e));
            }
        }
    }

    fn associated<B: Bus>(&mut self, chip: &mut Chip<B>, a: &Assoc, now: u64) {
        let band5 = self.channel > 14;
        let sgi = a.ht.is_some_and(|c| c & (1 << 5) != 0);
        let r = join::rates_for(band5, &a.rates, a.ht.map(|_| a.ht_mcs), sgi);
        if let Err(e) = chip.joined(a.aid, &r, band5, a.wmm, a.short_slot) {
            self.log.push(format!("association set-up: {}", e));
        }
        self.rates = Some(r);
        self.generation = self.generation.wrapping_add(1);
        self.connected_at = now.max(1);
        self.seq = 0;
        self.seq_qos = 0;
        self.log.push(format!("connected: AID {}, {}{}, rate mask {:#x}", a.aid, if a.ht.is_some() { "HT20" } else { "legacy" }, if a.qos { ", QoS" } else { "" }, r.mask));
    }

    fn deliver(&mut self, frames: Vec<Vec<u8>>) {
        for f in frames {
            self.n.rx += 1;
            self.n.rx_bytes += f.len() as u64;
            if self.rx.len() >= RX_QUEUE {
                self.rx.pop_front();
                self.n.rx_dropped += 1;
            }
            self.rx.push_back(f);
        }
    }

    /// A received 802.11 frame (without FCS) at `signal` dBm.
    pub fn on_frame<B: Bus>(&mut self, chip: &mut Chip<B>, f: &[u8], signal: Option<i8>, now: u64) {
        if f.len() < 2 || self.sta.state == State::Idle {
            return;
        }
        match (f[0] >> 2) & 3 {
            0 => {
                let ev = self.sta.on_mgmt(f, signal, now);
                self.handle(chip, ev, now);
            }
            2 if self.connected() => {
                let Some(bssid) = self.sta.bssid() else { return };
                let me = self.sta.me;
                match data::parse(f, &me, &bssid) {
                    Ok(rx) => {
                        self.sta.heard(now);
                        if self.dups.duplicate(&rx) {
                            self.n.rx_dups += 1;
                            return;
                        }
                        let frames = match data::to_ethernet(&rx, &me) {
                            Ok(v) => v,
                            Err(_) => {
                                self.n.rx_dropped += 1;
                                return;
                            }
                        };
                        // group frames carry the access point's own sequence space: never
                        // through a Block Ack window (review 1 M1, as mac80211)
                        let group = rx.da[0] & 1 != 0;
                        let out = match (rx.qos && !group, self.reorder.window(rx.tid)) {
                            (true, Some(w)) => w.add(rx.seq, frames, now),
                            _ => frames,
                        };
                        self.deliver(out);
                    }
                    Err(Drop::Protected) => self.n.protected += 1,
                    Err(Drop::Malformed) => self.n.rx_dropped += 1,
                    Err(_) => {}
                }
            }
            _ => {}
        }
    }

    /// A firmware message (C2H) from the receive path: the rate report.
    pub fn on_c2h(&mut self, b: &[u8]) {
        if b.len() >= 4 && b[0] == C2H_RA_RPT && b[3] == join::MAC_ID {
            self.tx_rate = Some((b[2] & 0x7f, b[2] & 0x80 != 0));
        }
    }

    /// Whether data frames are dropped at once now (see [`Link::tx_stalled_until`]).
    pub fn tx_stalled(&self, now: u64) -> bool {
        now < self.tx_stalled_until
    }

    /// An Ethernet frame from net-server at `now` (ms). `false`: dropped (not connected, bad
    /// frame, the chip refused it, TX stalled).
    pub fn send_eth<B: Bus>(&mut self, chip: &mut Chip<B>, eth: &[u8], now: u64) -> bool {
        if self.tx_stalled(now) {
            self.n.tx_dropped += 1;
            return false;
        }
        let (Some(bssid), Some(r), true) = (self.sta.bssid(), self.rates, self.connected()) else {
            self.n.tx_dropped += 1;
            return false;
        };
        let qos = self.sta.assoc.as_ref().is_some_and(|a| a.qos);
        let seq = if qos { &mut self.seq_qos } else { &mut self.seq };
        let s = *seq;
        let Some(f) = data::to_80211(eth, &self.sta.me, &bssid, qos, s) else {
            self.n.tx_dropped += 1;
            return false;
        };
        *seq = (s + 1) & 0xfff;
        let mut p = txdesc::data_pkt(f.len(), 0, r.ra.rate_id, r.top, s);
        if self.fix_rate {
            p.use_rate = true;
            p.dis_rate_fallback = true;
            p.rate = if self.channel > 14 { 0x04 } else { 0x00 };
        }
        let pkt = txdesc::packet(p, &f, self.mps);
        match chip.send(&pkt, 0) {
            Ok(()) => {
                self.n.tx += 1;
                self.n.tx_bytes += eth.len() as u64;
                true
            }
            Err(e) => {
                self.n.tx_dropped += 1;
                // (at most once per TX_STALL_MS: frames in the stall do not get here)
                self.log.push(format!("TX stalled ({}): data frames dropped for {} ms", e, TX_STALL_MS));
                self.tx_stalled_until = now + TX_STALL_MS;
                false
            }
        }
    }

    /// Timeouts: joining retries, beacon loss, the reorder windows.
    pub fn tick<B: Bus>(&mut self, chip: &mut Chip<B>, now: u64) {
        let ev = self.sta.tick(now);
        self.handle(chip, ev, now);
        if self.reorder.waiting() {
            let f = self.reorder.timeouts(now);
            self.deliver(f);
        }
    }

    /// The link's lines of `wifi status` (`link:` first when connected).
    pub fn status(&self, s: &mut String, now: u64) {
        let Some(b) = &self.sta.bss else {
            let _ = writeln!(s, "link: not connected");
            return;
        };
        let mut name = String::new();
        scan::ssid_text(&mut name, &b.ssid[..b.ssid_len as usize]);
        match self.sta.state {
            State::Connected => {
                let sig = self.sta.signal.map(|x| format!("{} dBm", x)).unwrap_or_else(|| String::from("?"));
                let _ = writeln!(s, "link: connected to {} ({}), channel {} ({} GHz, 20 MHz), signal {}, {} s", name, mac_text(&b.bssid), self.channel, if self.channel > 14 { "5" } else { "2.4" }, sig, now.saturating_sub(self.connected_at) / 1000);
                if let Some(a) = &self.sta.assoc {
                    let mut l = String::new();
                    for r in &a.rates {
                        let v = r & 0x7f;
                        let _ = write!(l, "{}{} ", v / 2, if v % 2 == 1 { ".5" } else { "" });
                    }
                    let _ = writeln!(s, "rates: {}Mbit/s{}{}", l, if a.ht.is_some() { format!(", HT MCS 0-7 (mask {:#04x})", a.ht_mcs) } else { String::new() }, if self.fix_rate { "; data at the lowest rate (fix-rate)" } else { "" });
                    let _ = writeln!(s, "association: AID {}, {}{}", a.aid, if a.qos { "QoS (WMM)" } else { "no QoS" }, if self.sta.caps.ampdu { "" } else { ", A-MPDU declined (no-ampdu)" });
                }
                if let Some((r, g)) = self.tx_rate {
                    let _ = writeln!(s, "tx rate: {} (firmware's rate adaptation)", rate_name(r, g));
                }
                let n = &self.n;
                let _ = writeln!(s, "traffic: sent {} frames ({} bytes, {} dropped), received {} frames ({} bytes, {} dropped, {} duplicates, {} protected ignored), {} beacons", n.tx, n.tx_bytes, n.tx_dropped, n.rx, n.rx_bytes, n.rx_dropped, n.rx_dups, n.protected, self.sta.beacons);
            }
            State::Auth | State::Assoc => {
                let _ = writeln!(s, "link: joining {} ({}), channel {} ({})", name, mac_text(&b.bssid), self.channel, if self.sta.state == State::Auth { "authentication" } else { "association" });
            }
            State::Idle => {
                let _ = writeln!(s, "link: not connected");
            }
        }
    }
}
// w21-w end
