// w21-w begin (the whole file)
//! Which network to be on and when to try (review 1: the driver's join decisions as a
//! pure state machine, under host tests). Written for Hydra. Time is in ticks (10 ms).
//!
//! - `wifi connect SSID` names the network ([`Plan::connect`]); it stays wanted until
//!   `wifi disconnect` ([`Plan::disconnect`]).
//! - `/etc/hydra/wifi.conf` names one while nothing is wanted and `wifi disconnect` was not
//!   used ([`Plan::conf_due`], [`Plan::conf_found`]).
//! - A join is never started inside a request: the request records it, the main loop
//!   starts it after the answer ([`Plan::next`]), so `wifi connect` and the supervisor's
//!   pings never wait on a join.

use alloc::vec::Vec;

/// Ticks between looks at `wifi.conf` while not connected.
pub const CONF_TICKS: u64 = 1000;
/// Ticks between attempts to join the wanted network again.
pub const REJOIN_TICKS: u64 = 3000;

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Plan {
    /// The network to be on.
    pub target: Option<Vec<u8>>,
    /// A join to start once no scan runs.
    pub want: Option<Vec<u8>>,
    /// `wifi disconnect` happened: `wifi.conf` is not followed.
    pub auto_off: bool,
    pub next_conf: u64,
    pub next_join: u64,
    /// w22-f: the wanted network came from `wifi.conf` (its `psk=` may be read again).
    pub from_conf: bool,
}

/// What the main loop does now.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Act {
    Nothing,
    /// Join this network from the scan table.
    Join(Vec<u8>),
    /// Scan, then join it.
    Scan(Vec<u8>),
}

impl Plan {
    /// `wifi connect`: `true` if a scan must come first (the table does not have it).
    pub fn connect(&mut self, ssid: Vec<u8>, in_table: bool) -> bool {
        self.auto_off = false;
        self.from_conf = false;
        self.target = Some(ssid.clone());
        self.want = Some(ssid);
        !in_table
    }

    pub fn disconnect(&mut self) {
        self.target = None;
        self.want = None;
        self.auto_off = true;
        self.from_conf = false;
    }

    /// The adapter is new (set up again): try at once.
    pub fn adapter_ready(&mut self) {
        self.next_conf = 0;
        self.next_join = 0;
    }

    /// The adapter went: no join waits.
    pub fn adapter_gone(&mut self) {
        self.want = None;
    }

    /// Whether to look at `wifi.conf` now (and when next).
    /// w22-f: `need_key`: the network from `wifi.conf` lost its PMK (review 1 M3): the file
    /// is read again (its `psk=` may have been corrected).
    pub fn conf_due(&mut self, now: u64, idle: bool, scanning: bool, need_key: bool) -> bool {
        if (self.target.is_some() && !(self.from_conf && need_key)) || self.auto_off || !idle || scanning || self.want.is_some() || now < self.next_conf {
            return false;
        }
        self.next_conf = now + CONF_TICKS;
        true
    }

    pub fn conf_found(&mut self, ssid: Vec<u8>) {
        if self.target.is_none() && !self.auto_off {
            self.target = Some(ssid);
            self.next_join = 0;
            self.from_conf = true;
        }
    }

    /// w22-f: a failed handshake is tried again in `ticks` (sooner or later than the usual
    /// [`REJOIN_TICKS`], review 2 M-B).
    pub fn rejoin_in(&mut self, now: u64, ticks: u64) {
        if self.target.is_some() {
            self.next_join = now + ticks;
        }
    }

    /// A join was started (or could not start): the next attempt waits.
    pub fn tried(&mut self, now: u64) {
        self.next_join = now + REJOIN_TICKS;
    }

    /// A scan for a join could not start.
    pub fn scan_failed(&mut self) {
        self.want = None;
    }

    /// The next step. `idle`: not joined and not joining.
    pub fn next(&mut self, now: u64, idle: bool, scanning: bool) -> Act {
        if scanning {
            return Act::Nothing;
        }
        if let Some(w) = self.want.take() {
            return Act::Join(w);
        }
        if !idle {
            return Act::Nothing;
        }
        match &self.target {
            Some(t) if now >= self.next_join => {
                let t = t.clone();
                self.next_join = now + REJOIN_TICKS;
                self.want = Some(t.clone());
                Act::Scan(t)
            }
            _ => Act::Nothing,
        }
    }

    /// `wifi status` says "connecting" while a join waits.
    pub fn connecting(&self) -> bool {
        self.want.is_some()
    }
}
// w21-w end
