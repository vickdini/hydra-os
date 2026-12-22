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
//!   cached join is a *strike* ([`Cache::strike`], review 1): the first one keeps the entry
//!   for one more try (one forged frame does not cost the cache), the second drops it and
//!   the next join runs SAE (the link does that). A join that works clears the strike.
//!
//! The entries live in fixed slots (no vector that moves or reallocates them, review 1):
//! a vacated slot is wiped in place, so no PMK copy stays behind in freed memory. Nothing
//! here is logged.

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
    /// Failed cached joins since the last good one ([`Cache::strike`]).
    pub strikes: u8,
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

pub struct Cache {
    v: [Option<Entry>; MAX],
}

impl Default for Cache {
    fn default() -> Cache {
        Cache { v: core::array::from_fn(|_| None) }
    }
}

/// Wipes and empties a slot (the entry's `Drop` wipes its key; the slot's bytes are then
/// those of `None`, and the key's bytes stay zero underneath).
fn vacate(slot: &mut Option<Entry>) {
    if let Some(e) = slot.as_mut() {
        wipe(&mut e.pmk);
        wipe(&mut e.pw);
        e.pmkid = [0; 16];
    }
    *slot = None;
}

impl Cache {
    pub fn len(&self) -> usize {
        self.v.iter().filter(|e| e.is_some()).count()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    fn drop_if(&mut self, mut f: impl FnMut(&Entry) -> bool) -> usize {
        let mut n = 0;
        for slot in self.v.iter_mut() {
            if slot.as_ref().is_some_and(&mut f) {
                vacate(slot);
                n += 1;
            }
        }
        n
    }

    fn find(&self, bssid: &[u8; 6], s: &[u8; 16]) -> Option<usize> {
        self.v.iter().position(|e| e.as_ref().is_some_and(|e| e.bssid == *bssid && e.ssid == *s))
    }

    /// Drops the entries older than [`LIFETIME_MS`] at `now`.
    pub fn expire(&mut self, now: u64) {
        self.drop_if(|e| now.saturating_sub(e.at) >= LIFETIME_MS);
    }

    /// Adds (or replaces) the entry of `bssid`/`ssid`. The key is copied straight into its
    /// slot.
    pub fn add(&mut self, bssid: [u8; 6], ssid: &[u8], pw: [u8; 16], pmk: &[u8; 32], pmkid: &[u8; 16], now: u64) {
        let s = h16(ssid);
        self.expire(now);
        let i = match self.find(&bssid, &s).or_else(|| self.v.iter().position(|e| e.is_none())) {
            Some(i) => i,
            // (the oldest goes)
            None => self.v.iter().enumerate().min_by_key(|(_, e)| e.as_ref().map_or(0, |e| e.at)).map(|(i, _)| i).unwrap_or(0),
        };
        vacate(&mut self.v[i]);
        let e = self.v[i].insert(Entry { bssid, ssid: s, pw, pmk: [0; 32], pmkid: *pmkid, at: now, strikes: 0 });
        e.pmk.copy_from_slice(pmk);
    }

    /// The entry for `bssid`/`ssid` made with password tag `pw`, if it is still good at
    /// `now`. An entry of the same access point from another password is dropped.
    pub fn get(&mut self, bssid: &[u8; 6], ssid: &[u8], pw: &[u8; 16], now: u64) -> Option<&Entry> {
        self.expire(now);
        let s = h16(ssid);
        self.drop_if(|e| e.bssid == *bssid && e.ssid == s && e.pw != *pw);
        let i = self.find(bssid, &s)?;
        self.v[i].as_ref()
    }

    /// Whether an entry for `bssid`/`ssid` and password tag `pw` is good at `now` (no change).
    pub fn has(&self, bssid: &[u8; 6], ssid: &[u8], pw: &[u8; 16], now: u64) -> bool {
        let s = h16(ssid);
        self.v.iter().flatten().any(|e| e.bssid == *bssid && e.ssid == s && e.pw == *pw && now.saturating_sub(e.at) < LIFETIME_MS)
    }

    /// The strikes of the entry of `bssid`/`ssid` (`None`: no entry).
    pub fn strikes(&self, bssid: &[u8; 6], ssid: &[u8]) -> Option<u8> {
        let s = h16(ssid);
        self.find(bssid, &s).and_then(|i| self.v[i].as_ref()).map(|e| e.strikes)
    }

    /// A cached join of `bssid`/`ssid` failed (review 1): the first strike keeps the entry
    /// for one more try (`false`), the second drops it (`true`; also `true` without one).
    pub fn strike(&mut self, bssid: &[u8; 6], ssid: &[u8]) -> bool {
        let s = h16(ssid);
        let Some(i) = self.find(bssid, &s) else { return true };
        let Some(e) = self.v[i].as_mut() else { return true };
        if e.strikes == 0 {
            e.strikes = 1;
            return false;
        }
        vacate(&mut self.v[i]);
        true
    }

    /// A cached join of `bssid`/`ssid` worked: its strike goes.
    pub fn good(&mut self, bssid: &[u8; 6], ssid: &[u8]) {
        let s = h16(ssid);
        if let Some(e) = self.find(bssid, &s).and_then(|i| self.v[i].as_mut()) {
            e.strikes = 0;
        }
    }

    /// Drops the entry of `bssid`/`ssid` (the access point did not take it).
    pub fn remove(&mut self, bssid: &[u8; 6], ssid: &[u8]) -> bool {
        let s = h16(ssid);
        self.drop_if(|e| e.bssid == *bssid && e.ssid == s) != 0
    }

    /// Drops every entry of `bssid`, whatever its SSID (review 2).
    pub fn remove_bssid(&mut self, bssid: &[u8; 6]) -> usize {
        self.drop_if(|e| e.bssid == *bssid)
    }

    /// Drops every entry of `ssid` (`wifi disconnect`: the password is forgotten).
    pub fn forget_ssid(&mut self, ssid: &[u8]) {
        let s = h16(ssid);
        self.drop_if(|e| e.ssid == s);
    }

    /// Drops the entries of `ssid` made with another password than tag `pw` (a new
    /// password was given).
    pub fn forget_other(&mut self, ssid: &[u8], pw: &[u8; 16]) {
        let s = h16(ssid);
        self.drop_if(|e| e.ssid == s && e.pw != *pw);
    }

    pub fn clear(&mut self) {
        self.drop_if(|_| true);
    }
}
// w25-w end
