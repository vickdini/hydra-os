// w25-w begin (the whole file)
//! PMKSA caching (IEEE 802.11-2020 12.6.10.3, wave 25): the PMK and PMKID of a finished
//! WPA3-SAE join are kept per (BSSID, SSID), so the next join of the same access point skips
//! SAE: open-system authentication, the PMKID in the association request's RSN element, then
//! the 4-way handshake with the cached PMK. Written for Hydra (no ported code).
//!
//! Rules (as wpa_supplicant's `pmksa_cache.c` behaves, written from its documentation):
//! - lifetime [`LIFETIME_MS`] (12 h, `dot11RSNAConfigPMKLifetime` 43200 s) from the SAE
//!   exchange that made the entry (using it does not extend it);
//! - at most [`MAX`] entries; a new one pushes out the oldest;
//! - an entry is tied to the password it came from (a 16-byte tag of the password's key,
//!   never the password): another password for the SSID misses, and [`Cache::forget_other`]
//!   drops the entries of the old one;
//! - the access point answering status 53 (invalid PMKID), refusing the open-system
//!   authentication, naming another PMKID in message 1, or a handshake that fails after a
//!   cached join drops the entry: the next join runs SAE (the link does that).
//!
//! The PMK is wiped when an entry goes. Nothing here is logged.

use alloc::vec::Vec;

use crate::crypto::wipe;

/// How long an entry is good for (ms): 12 hours.
pub const LIFETIME_MS: u64 = 12 * 3600 * 1000;
/// Entries kept at most.
pub const MAX: usize = 32;

/// One cached PMKSA.
pub struct Entry {
    pub bssid: [u8; 6],
    ssid: [u8; 16],
    /// The tag of the password's key it came from ([`tag`]).
    pw: [u8; 16],
    pub pmk: [u8; 32],
    pub pmkid: [u8; 16],
    /// When the SAE exchange made it (ms).
    pub at: u64,
}

impl Drop for Entry {
    fn drop(&mut self) {
        wipe(&mut self.pmk);
        wipe(&mut self.pw);
    }
}

fn h16(b: &[u8]) -> [u8; 16] {
    let d = crate::sha256::digest(b);
    let mut h = [0u8; 16];
    h.copy_from_slice(&d[..16]);
    h
}

/// The tag of a password's key (`Psk::pmk`): 16 bytes of its SHA-256 with a domain label,
/// so the tag is not the key's own digest kept elsewhere.
pub fn tag(key: &[u8; 32]) -> [u8; 16] {
    let mut b = [0u8; 48];
    b[..16].copy_from_slice(b"hydra-pmksa-tag\0");
    b[16..].copy_from_slice(key);
    let t = h16(&b);
    wipe(&mut b);
    t
}

#[derive(Default)]
pub struct Cache {
    v: Vec<Entry>,
}

impl Cache {
    pub fn len(&self) -> usize {
        self.v.len()
    }

    pub fn is_empty(&self) -> bool {
        self.v.is_empty()
    }

    /// Drops the entries older than [`LIFETIME_MS`] at `now`.
    pub fn expire(&mut self, now: u64) {
        self.v.retain(|e| now.saturating_sub(e.at) < LIFETIME_MS);
    }

    /// Adds (or replaces) the entry of `bssid`/`ssid`.
    pub fn add(&mut self, bssid: [u8; 6], ssid: &[u8], pw: [u8; 16], pmk: &[u8; 32], pmkid: &[u8; 16], now: u64) {
        let s = h16(ssid);
        self.v.retain(|e| !(e.bssid == bssid && e.ssid == s));
        self.expire(now);
        while self.v.len() >= MAX {
            // (the oldest goes)
            let i = self.v.iter().enumerate().min_by_key(|(_, e)| e.at).map(|(i, _)| i).unwrap_or(0);
            self.v.remove(i);
        }
        self.v.push(Entry { bssid, ssid: s, pw, pmk: *pmk, pmkid: *pmkid, at: now });
    }

    /// The entry for `bssid`/`ssid` made with password tag `pw`, if it is still good at
    /// `now`. An entry of the same access point from another password is dropped.
    pub fn get(&mut self, bssid: &[u8; 6], ssid: &[u8], pw: &[u8; 16], now: u64) -> Option<&Entry> {
        self.expire(now);
        let s = h16(ssid);
        self.v.retain(|e| !(e.bssid == *bssid && e.ssid == s && e.pw != *pw));
        self.v.iter().find(|e| e.bssid == *bssid && e.ssid == s)
    }

    /// Whether an entry for `bssid`/`ssid` and password tag `pw` is good at `now` (no change).
    pub fn has(&self, bssid: &[u8; 6], ssid: &[u8], pw: &[u8; 16], now: u64) -> bool {
        let s = h16(ssid);
        self.v.iter().any(|e| e.bssid == *bssid && e.ssid == s && e.pw == *pw && now.saturating_sub(e.at) < LIFETIME_MS)
    }

    /// Drops the entry of `bssid`/`ssid` (the access point did not take it).
    pub fn remove(&mut self, bssid: &[u8; 6], ssid: &[u8]) -> bool {
        let s = h16(ssid);
        let n = self.v.len();
        self.v.retain(|e| !(e.bssid == *bssid && e.ssid == s));
        self.v.len() != n
    }

    /// Drops every entry of `ssid` (`wifi disconnect`: the password is forgotten).
    pub fn forget_ssid(&mut self, ssid: &[u8]) {
        let s = h16(ssid);
        self.v.retain(|e| e.ssid != s);
    }

    /// Drops the entries of `ssid` made with another password than tag `pw` (a new
    /// password was given).
    pub fn forget_other(&mut self, ssid: &[u8], pw: &[u8; 16]) {
        let s = h16(ssid);
        self.v.retain(|e| e.ssid != s || e.pw == *pw);
    }

    pub fn clear(&mut self) {
        self.v.clear();
    }
}
// w25-w end
