//! The scan: the world regulatory domain's channels, the table of networks seen, and the
//! text `wifi scan` prints. Written for Hydra.
//!
//! Hydra has no country setting, so it uses the world domain ("00" in Linux's wireless-regdb):
//! 2.4 GHz channels 1–11 may transmit, 12–14 and every 5 GHz channel are "no initiating
//! radiation" (NO-IR), and 52–144 also need DFS. W1 never transmits at all; `Channel::active`
//! says where a later active scan (probe requests) would be allowed.

use alloc::string::String;
use alloc::vec::Vec;
use core::fmt::Write;

use crate::ieee80211::Bss;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Channel {
    pub number: u8,
    /// Whether a probe request may be sent (world domain: 2.4 GHz channels 1–11 only).
    pub active: bool,
    pub dfs: bool,
}

const fn ch(number: u8, active: bool, dfs: bool) -> Channel {
    Channel { number, active, dfs }
}

/// The world domain's channels the RTL8821C can tune (20 MHz).
pub const WORLD: &[Channel] = &[
    ch(1, true, false), ch(2, true, false), ch(3, true, false), ch(4, true, false),
    ch(5, true, false), ch(6, true, false), ch(7, true, false), ch(8, true, false),
    ch(9, true, false), ch(10, true, false), ch(11, true, false),
    ch(12, false, false), ch(13, false, false), ch(14, false, false),
    ch(36, false, false), ch(40, false, false), ch(44, false, false), ch(48, false, false),
    ch(52, false, true), ch(56, false, true), ch(60, false, true), ch(64, false, true),
    ch(100, false, true), ch(104, false, true), ch(108, false, true), ch(112, false, true),
    ch(116, false, true), ch(120, false, true), ch(124, false, true), ch(128, false, true),
    ch(132, false, true), ch(136, false, true), ch(140, false, true), ch(144, false, true),
    ch(149, false, false), ch(153, false, false), ch(157, false, false), ch(161, false, false),
    ch(165, false, false),
];

/// Whether `number` is a channel of the world domain.
pub fn allowed(number: u8) -> Option<&'static Channel> {
    WORLD.iter().find(|c| c.number == number)
}

/// How long each channel is listened to (beacons come every ~102 ms).
pub const DWELL_MS: u64 = 120;

/// The networks seen in one scan.
pub struct Entry {
    pub bss: Bss,
    /// The strongest signal seen (dBm) and the channel the radio was on then.
    pub signal: i8,
    pub tuned: u8,
    pub frames: u32,
}

pub const MAX_ENTRIES: usize = 256;

#[derive(Default)]
pub struct Table {
    pub entries: Vec<Entry>,
}

impl Table {
    pub fn clear(&mut self) {
        self.entries.clear();
    }

    /// Records a beacon or probe response heard on channel `tuned`. A frame naming another
    /// channel (a neighbour's leakage) is kept with its own channel but only updates an entry.
    pub fn add(&mut self, mut bss: Bss, signal: Option<i8>, tuned: u8) {
        if bss.channel == 0 {
            bss.channel = tuned;
        }
        let signal = signal.unwrap_or(-100);
        if let Some(e) = self.entries.iter_mut().find(|e| e.bss.bssid == bss.bssid) {
            e.frames = e.frames.saturating_add(1);
            if signal > e.signal || (bss.channel == tuned && e.tuned != e.bss.channel) {
                e.signal = e.signal.max(signal);
                e.tuned = tuned;
            }
            if e.bss.hidden() && !bss.hidden() {
                e.bss.ssid = bss.ssid;
                e.bss.ssid_len = bss.ssid_len;
            }
            if e.bss.rsn.is_none() && bss.rsn.is_some() {
                e.bss.rsn = bss.rsn;
            }
            return;
        }
        if self.entries.len() < MAX_ENTRIES {
            self.entries.push(Entry { bss, signal, tuned, frames: 1 });
        }
    }

    /// The `wifi scan` text: one line per network, strongest first.
    pub fn report(&self) -> String {
        let mut v: Vec<&Entry> = self.entries.iter().collect();
        v.sort_by(|a, b| b.signal.cmp(&a.signal).then(a.bss.bssid.cmp(&b.bss.bssid)));
        let mut s = String::new();
        let _ = writeln!(s, "{:<17}  {:>3}  {:>4}  {:<10}  SSID", "BSSID", "CH", "dBm", "SECURITY");
        for e in v {
            let b = &e.bss;
            let m = b.bssid;
            let _ = write!(
                s,
                "{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}  {:>3}  {:>4}  {:<10}  ",
                m[0], m[1], m[2], m[3], m[4], m[5], b.channel, e.signal, b.security().name()
            );
            if b.hidden() {
                s.push_str("(hidden)");
            } else {
                ssid_text(&mut s, b.ssid());
            }
            s.push('\n');
        }
        let _ = writeln!(s, "{} network(s)", self.entries.len());
        s
    }
}

/// An SSID as text: UTF-8 when it is, with control characters and bytes that are not
/// UTF-8 written as \xNN.
pub fn ssid_text(s: &mut String, ssid: &[u8]) {
    match core::str::from_utf8(ssid) {
        Ok(t) => {
            for c in t.chars() {
                // (review 1 L6: bidi controls too, so a name cannot reorder the line)
                if c.is_control() || c == '\\' || matches!(c, '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}') {
                    let _ = write!(s, "\\x{:02x}", c as u32);
                } else {
                    s.push(c);
                }
            }
        }
        Err(_) => {
            for &b in ssid {
                if (0x20..0x7f).contains(&b) && b != b'\\' {
                    s.push(b as char);
                } else {
                    let _ = write!(s, "\\x{:02x}", b);
                }
            }
        }
    }
}

// w21-w begin
/// Whether Hydra may transmit on channel `number` (step W2, world regulatory domain, no
/// country setting): 2.4 GHz channels 1–11 always; 5 GHz 36–48 (UNII-1) and 149–165
/// (UNII-3) only to join a network whose beacons were heard on that channel
/// (`beacon_heard`: the "beacon hint" Linux applies to the world domain's NO-IR
/// channels); never 12–14, never the DFS channels 52–144, never outside the world domain.
/// w25-w: with a country set (`regd.rs`) its rules instead: its channels, DFS ones only after
/// a beacon heard there.
pub fn tx_allowed(number: u8, beacon_heard: bool) -> bool {
    allowed(number).is_some() && crate::regd::tx_allowed(number, beacon_heard)
}
// w21-w end
