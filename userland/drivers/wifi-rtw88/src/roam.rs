// w25-w begin (the whole file)
//! Roaming within one network (step W6, wave 25), written for Hydra (no ported code): when
//! the joined access point's signal is weak, a background scan listens on the other
//! channels between short visits home; an access point of the same network (SSID), with the
//! same security, clearly stronger than ours (by [`HYSTERESIS_DB`]) is joined with a
//! reassociation request (no Fast Transition, 802.11r). The link (`link.rs`) runs the scan
//! and the move; this file holds the rules, so the host tests can check them alone.
//!
//! The rules:
//! - a background scan starts only while the port is open, the signal (smoothed beacon
//!   signal) is at or below [`WEAK_DBM`], the link is at least [`MIN_AGE_MS`] old, and the
//!   last one was [`Roam::interval`] ago (from [`SCAN_EVERY_MS`], doubling up to
//!   [`SCAN_MAX_MS`] while nothing better is found; back to the start after a roam or when
//!   the signal is good again);
//! - each channel is listened to for [`DWELL_MS`], with [`HOME_MS`] at home between two
//!   (frames for us are buffered by the access point: Null frame with Power Management set
//!   before leaving, clear when back; ours are held);
//! - a candidate: same SSID, another BSSID, the same `eapol::choose` result as the link's
//!   security, a channel we may send on (`scan::tx_allowed`, its beacon heard there), and a
//!   signal at least our signal + [`HYSTERESIS_DB`]; the strongest wins.

use alloc::vec::Vec;

use crate::eapol::{self, Sec};
use crate::scan::{self, Entry, Table};

/// At or below this signal (dBm) a background scan looks for a better access point.
pub const WEAK_DBM: i8 = -70;
/// A candidate must be this much stronger (dB) than the current access point.
pub const HYSTERESIS_DB: i8 = 8;
/// The link must be this old (ms) before its first background scan.
pub const MIN_AGE_MS: u64 = 10_000;
/// Background scans at most this often at first (ms), then backing off to [`SCAN_MAX_MS`].
pub const SCAN_EVERY_MS: u64 = 60_000;
pub const SCAN_MAX_MS: u64 = 300_000;
/// Time on each other channel, and at home between two (ms).
pub const DWELL_MS: u64 = 120;
pub const HOME_MS: u64 = 300;
/// Frames held for the access point while off the channel (more are dropped).
pub const HELD_MAX: usize = 64;
/// review 1: polls (20 ms each) for the PM=1 Null frame to leave the chip before a
/// background-scan channel ([`crate::chip::Chip::tx_drained`]): 100 ms at most.
pub const DRAIN_POLLS: u32 = 5;

/// The roaming state of a link.
#[derive(Clone, Debug)]
pub struct Roam {
    /// When the next background scan may start (ms).
    pub next_scan: u64,
    /// The wait before the next one (ms).
    pub interval: u64,
    pub scans: u32,
    pub roams: u32,
    /// The last roam: when (ms), from, to.
    pub last: Option<(u64, [u8; 6], [u8; 6])>,
    /// The last background scan found nothing better (its best signal for the log).
    pub last_best: Option<i8>,
}

impl Default for Roam {
    fn default() -> Roam {
        Roam { next_scan: 0, interval: SCAN_EVERY_MS, scans: 0, roams: 0, last: None, last_best: None }
    }
}

impl Roam {
    /// A new link (joined at `now`): the first scan not before [`MIN_AGE_MS`].
    pub fn joined(&mut self, now: u64) {
        self.next_scan = now + MIN_AGE_MS;
        self.interval = SCAN_EVERY_MS;
    }

    /// Whether a background scan is due at `now` with `signal` (dBm).
    pub fn due(&mut self, signal: Option<i8>, now: u64) -> bool {
        let Some(sig) = signal else { return false };
        if sig > WEAK_DBM {
            // (the signal is good again: the back-off starts over)
            self.interval = SCAN_EVERY_MS;
            return false;
        }
        now >= self.next_scan
    }

    /// A background scan started at `now`.
    pub fn started(&mut self, now: u64) {
        self.scans += 1;
        self.next_scan = now + self.interval;
    }

    /// It found nothing better: the next one waits longer.
    pub fn nothing(&mut self, best: Option<i8>, now: u64) {
        self.last_best = best;
        self.interval = (self.interval * 2).min(SCAN_MAX_MS);
        self.next_scan = now + self.interval;
    }

    /// We roamed at `now` from `from` to `to`.
    pub fn roamed(&mut self, from: [u8; 6], to: [u8; 6], now: u64) {
        self.roams += 1;
        self.last = Some((now, from, to));
        self.last_best = None;
    }
}

/// Whether `cand` (dBm) is clearly better than `cur`.
pub fn better(cur: i8, cand: i8) -> bool {
    cand as i16 >= cur as i16 + HYSTERESIS_DB as i16
}

/// The channels a background scan listens on, `home` left out: those the regulatory domain
/// in force lets us send on (after a beacon for passive ones).
pub fn channels(home: u8) -> Vec<u8> {
    scan::WORLD.iter().map(|c| c.number).filter(|&c| c != home && scan::tx_allowed(c, true)).collect()
}

/// The access point to roam to from `cur` (BSSID `cur_bssid`, joined with `sec`, signal
/// `signal`) in `t`, if one is clearly better; also the best signal seen of the network.
pub fn candidate<'a>(t: &'a Table, ssid: &[u8], cur_bssid: &[u8; 6], sec: &Sec, signal: i8) -> (Option<&'a Entry>, Option<i8>) {
    let mut best: Option<&Entry> = None;
    let mut seen: Option<i8> = None;
    for e in &t.entries {
        if e.bss.ssid() != ssid || e.bss.bssid == *cur_bssid {
            continue;
        }
        seen = Some(seen.map_or(e.signal, |s| s.max(e.signal)));
        if eapol::choose(&e.bss).ok() != Some(*sec) {
            continue;
        }
        let ch = crate::link::channel_of(e);
        if !scan::tx_allowed(ch, e.tuned == ch) || !better(signal, e.signal) {
            continue;
        }
        if best.is_none_or(|b| e.signal > b.signal) {
            best = Some(e);
        }
    }
    (best, seen)
}
// w25-w end
