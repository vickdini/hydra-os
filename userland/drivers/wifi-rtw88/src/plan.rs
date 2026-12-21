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

/// Ticks between looks at `wifi.conf` (10 s): while not connected, and while the target came
/// from the file (a changed file replaces it, w23-n).
pub const CONF_TICKS: u64 = 1000;
/// w23-n review 1 M5: a changed file the network came from is read again this soon (2 s), and
/// counts only if it reads the same then (an editor that truncates the file and then writes
/// it must not drop the link for a moment).
pub const CONF_CONFIRM_TICKS: u64 = 200;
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
    /// w23-n: a keyed digest of the `wifi.conf` text last read (`None`: not read since the
    /// adapter came, or the file was missing): a changed file replaces a target that came
    /// from it.
    pub conf_digest: Option<[u8; 32]>,
    /// w23-n review 1 M5: a changed text (its digest; `Some(None)`: the file missing) seen
    /// once, waiting to be seen again before it counts.
    pub conf_pending: Option<Option<[u8; 32]>>,
}

/// w23-n: what reading `wifi.conf` again means for the network to be on.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Conf {
    /// Nothing to do (`fresh`: the file changed, so its `psk=` is taken again).
    Same { fresh: bool },
    /// The file names a network and nothing else is wanted: join it.
    New,
    /// The file changed and names another network than the one taken from it: leave the
    /// old one (if joined or joining) and join the new one.
    Replace,
    /// The file no longer names a network (removed, or its `ssid=` line gone): the network
    /// taken from it is not wanted any more (leave it).
    Dropped,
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
        self.conf_pending = None; // w23-n review 2 L-5
        self.target = Some(ssid.clone());
        self.want = Some(ssid);
        !in_table
    }

    pub fn disconnect(&mut self) {
        self.target = None;
        self.want = None;
        self.auto_off = true;
        self.from_conf = false;
        self.conf_digest = None; // w23-n
        self.conf_pending = None;
    }

    /// The adapter is new (set up again): try at once.
    pub fn adapter_ready(&mut self) {
        self.next_conf = 0;
        self.next_join = 0;
    }

    /// The adapter went: no join waits.
    /// w23-n: a network that came from `wifi.conf` is forgotten with it, and the file is read
    /// afresh when an adapter comes (NUC 2026-12-21: after an edit of the file the driver
    /// kept hunting the old SSID, even across an unplug); a `wifi connect` network stays
    /// wanted.
    pub fn adapter_gone(&mut self) {
        self.want = None;
        if self.from_conf {
            self.target = None;
            self.from_conf = false;
        }
        self.conf_digest = None;
        self.conf_pending = None;
        self.next_conf = 0;
    }

    /// Whether to look at `wifi.conf` now (and when next).
    /// w22-f: `need_key`: the network from `wifi.conf` lost its PMK (review 1 M3): the file
    /// is read again (its `psk=` may have been corrected). w23-n: a network taken from the
    /// file is looked at every [`CONF_TICKS`], also while joined or joining (a changed file
    /// replaces it, [`Plan::conf_read`]); a `wifi connect` network never.
    pub fn conf_due(&mut self, now: u64, idle: bool, scanning: bool, need_key: bool) -> bool {
        let _ = need_key;
        let follows = self.target.is_none() || self.from_conf;
        if !follows || self.auto_off || scanning || self.want.is_some() || now < self.next_conf {
            return false;
        }
        // (nothing new is looked for while a join of another network runs)
        if self.target.is_none() && !idle {
            return false;
        }
        self.next_conf = now + CONF_TICKS;
        true
    }

    /// w23-n: the file was read: `digest` of its text (keyed, see `main.rs`; `None` when it
    /// is missing), `ssid` the network it names. Says what the caller does ([`Conf`]): on
    /// `Replace` and `Dropped` it leaves the old network.
    ///
    /// Review 1 M5: while the file is followed (the network came from it, or nothing is
    /// wanted; review 2 L-6: the first read too), a change counts only once the same changed
    /// text was read twice in a row ([`CONF_CONFIRM_TICKS`] apart): before that the answer is
    /// `Same { fresh: false }` and [`Plan::conf_unsettled`] is true (the caller takes no
    /// `psk=` from such a text). A half-written file is never joined; the first join after
    /// boot or a replug waits 2 s more (beside the adapter's start and its scan).
    pub fn conf_read(&mut self, digest: Option<[u8; 32]>, ssid: Option<Vec<u8>>) -> Conf {
        let follows = (self.from_conf || self.target.is_none()) && !self.auto_off;
        if follows && digest != self.conf_digest && self.conf_pending != Some(digest) {
            self.conf_pending = Some(digest);
            // (conf_due set the next look CONF_TICKS ahead: sooner, to confirm it)
            self.next_conf = self.next_conf.saturating_sub(CONF_TICKS - CONF_CONFIRM_TICKS);
            return Conf::Same { fresh: false };
        }
        self.conf_pending = None;
        let fresh = digest != self.conf_digest;
        self.conf_digest = digest;
        match ssid {
            Some(s) if self.target.is_none() => {
                if self.auto_off {
                    return Conf::Same { fresh };
                }
                self.conf_found(s);
                Conf::New
            }
            Some(s) if self.from_conf && fresh && self.target.as_deref() != Some(&s[..]) => {
                self.target = Some(s);
                self.want = None;
                self.next_join = 0;
                Conf::Replace
            }
            None if self.from_conf && fresh => {
                self.target = None;
                self.want = None;
                self.from_conf = false;
                Conf::Dropped
            }
            _ => Conf::Same { fresh },
        }
    }

    /// Review 1 M5: a changed `wifi.conf` was read once and waits to be confirmed.
    pub fn conf_unsettled(&self) -> bool {
        self.conf_pending.is_some()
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
