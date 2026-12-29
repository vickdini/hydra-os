//! # The receive-path watchdog (w28-f)
//!
//! On the NUC (I218-V, 2026-12-26) the adapter came back from its fifth S3 wake with the
//! link up at 1 Gb/s and frames going out, but it never received another one: the good
//! packets counter stayed where it was, the receive ring's head stayed at 0 with 255 free
//! descriptors, and nothing was counted as missed or bad. NetworkManager still showed the
//! card connected. This watchdog notices such a dead receive path from what the driver
//! sees (frames sent, frames received, the ring's head moving) and asks for a re-init of
//! the adapter, then for a re-init with a PHY power cycle, with growing pauses between
//! tries while it stays dead. A frame received ends it all.
//!
//! Pure logic on uptime ticks (100 per second), so the host tests run it
//! (`tests/host-w28-f`).

/// Ticks per second of `sys::uptime_ticks`.
pub const HZ: u64 = 100;
/// How long frames must go out with none coming in before the path counts as dead.
pub const SILENT_TICKS: u64 = 15 * HZ;
/// Frames sent in that time, and at that rate over a longer silence (an idle card that
/// sends little is never "dead": ARP, DHCP and TCP retries all send; each normally gets an
/// answer within a second).
pub const MIN_TX: u64 = 12;
/// The window of the sending rate over a longer silence: MIN_TX frames per minute.
pub const RATE_TICKS: u64 = 60 * HZ;
/// Pause after the n-th re-init that did not help before the next one (the last value
/// repeats).
pub const BACKOFF_TICKS: [u64; 4] = [30 * HZ, 120 * HZ, 600 * HZ, 1800 * HZ];
/// From this try on the re-init power-cycles the PHY too (PCH adapters)...
pub const PHY_CYCLE_FROM: u32 = 2;
/// ...up to this try (review 1: a healthy but silent segment, a cable to a peer that never
/// answers, must not get its carrier dropped every 30 min for ever).
pub const PHY_CYCLE_TO: u32 = 3;
/// After this many fruitless re-inits the watch gives up until a frame comes in (about
/// 73 min with the pauses above).
pub const MAX_ATTEMPTS: u32 = 6;

/// What the driver should do after a check.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Action {
    /// Nothing.
    Fine,
    /// Frames come in again after `n` re-inits (for the log).
    Back(u32),
    /// `n` re-inits did not help: no more until a frame comes in (logged once).
    GaveUp(u32),
    /// Re-initialise the adapter: try `attempt` (1, 2, ...), with a PHY power cycle when
    /// `phy_cycle`. `silent_ticks`: how long nothing came in; `tx`: frames sent meanwhile;
    /// `rx_off`: the receive unit was found switched off.
    Reinit { attempt: u32, phy_cycle: bool, silent_ticks: u64, tx: u64, rx_off: bool },
}

/// The watchdog's state.
#[derive(Clone, Copy, Debug, Default)]
pub struct RxWatch {
    /// Last time a frame came in (or the watch was (re)started, or the link came up).
    last_rx: u64,
    /// Frames sent since then.
    tx_since: u64,
    /// The receive ring's head at the last check.
    last_head: u32,
    /// Re-inits since the last received frame.
    attempts: u32,
    /// No re-init before this tick.
    not_before: u64,
    /// The link was up at the last check.
    link: bool,
}

impl RxWatch {
    /// A watch starting at `now` (after the adapter's set-up).
    pub fn new(now: u64) -> Self {
        RxWatch { last_rx: now, ..Default::default() }
    }

    /// The adapter was set up again at `now` (a resume or a re-init): the clock starts
    /// again; the count of fruitless re-inits stays.
    pub fn restart(&mut self, now: u64, head: u32) {
        self.last_rx = now;
        self.tx_since = 0;
        self.last_head = head;
    }

    /// `n` frames received at `now`. Returns the re-inits it took when this ends a dead
    /// spell that needed them (for the log), else 0.
    pub fn received(&mut self, n: u64, now: u64) -> u32 {
        if n == 0 {
            return 0;
        }
        self.last_rx = now;
        self.tx_since = 0;
        let a = core::mem::take(&mut self.attempts).min(MAX_ATTEMPTS);
        self.not_before = 0;
        a
    }

    /// `n` frames sent.
    pub fn sent(&mut self, n: u64) {
        self.tx_since = self.tx_since.saturating_add(n);
    }

    /// A check at `now`: `link_up` the carrier, `rx_enabled` the receive unit's enable bit,
    /// `head` the receive ring's head register.
    pub fn check(&mut self, now: u64, link_up: bool, rx_enabled: bool, head: u32) -> Action {
        // The hardware stored frames the driver has not fetched yet: the path works
        if head != self.last_head {
            self.last_head = head;
            let a = self.received(1, now);
            self.link = link_up;
            return if a != 0 { Action::Back(a) } else { Action::Fine };
        }
        if !link_up {
            // No carrier: nothing to expect; the clock starts when it comes back
            self.link = false;
            self.last_rx = now;
            self.tx_since = 0;
            return Action::Fine;
        }
        if !self.link {
            self.link = true;
            self.last_rx = now;
            self.tx_since = 0;
        }
        let silent = now.saturating_sub(self.last_rx);
        // (and at MIN_TX per RATE_TICKS on average over the silence at least: a card that
        // sends a frame a minute with no answer, on a quiet cable, is not dead; ARP retries
        // to a gateway that never answers, about one a second, are)
        let busy = self.tx_since >= MIN_TX && self.tx_since.saturating_mul(RATE_TICKS) >= MIN_TX.saturating_mul(silent);
        let dead = !rx_enabled || (silent >= SILENT_TICKS && busy);
        if !dead || now < self.not_before {
            return Action::Fine;
        }
        if self.attempts >= MAX_ATTEMPTS {
            if self.attempts == MAX_ATTEMPTS {
                self.attempts += 1; // (logged once)
                return Action::GaveUp(MAX_ATTEMPTS);
            }
            return Action::Fine;
        }
        self.attempts += 1;
        let i = (self.attempts as usize - 1).min(BACKOFF_TICKS.len() - 1);
        self.not_before = now + BACKOFF_TICKS[i];
        let a = Action::Reinit { attempt: self.attempts, phy_cycle: (PHY_CYCLE_FROM..=PHY_CYCLE_TO).contains(&self.attempts), silent_ticks: silent, tx: self.tx_since, rx_off: !rx_enabled };
        self.restart(now, 0);
        a
    }
}

// w29-n begin: the cable's replug after a wake
/// The cable pulled and put back after a wake while nothing has come in since it: the
/// receive side is set up again (the NUC, 2026-12-29: a replug did not bring a dead receive
/// path back, though the w28 notes said it would; a link change alone re-programs nothing).
/// Once per wake: the re-init's own link change does not count, and a re-init that did not
/// help leaves the rest to the watchdog.
#[derive(Clone, Copy, Debug, Default)]
pub struct Replug {
    /// 0: waiting for the first link up after the set-up; 1: up; 2: down after an up.
    state: u8,
    /// A frame came in since the set-up.
    rx_seen: bool,
    /// The adapter was set up after a wake (not at boot).
    armed: bool,
    /// The replug's re-init was asked for since the wake.
    used: bool,
}

impl Replug {
    /// The adapter was set up after a wake.
    pub fn wake(&mut self) {
        *self = Replug { armed: true, ..Default::default() };
    }

    /// The adapter was set up again (a re-init): the link's history starts again; whether
    /// the replug's re-init was used this wake stays.
    pub fn reinit(&mut self) {
        self.state = 0;
        self.rx_seen = false;
    }

    /// Frames came in.
    pub fn received(&mut self) {
        self.rx_seen = true;
    }

    /// The link went `up` or down: whether to re-initialise now.
    pub fn link(&mut self, up: bool) -> bool {
        match (self.state, up) {
            (0, true) => self.state = 1,
            (1, false) => self.state = 2,
            (2, true) => {
                self.state = 1;
                if self.armed && !self.rx_seen && !self.used {
                    self.used = true;
                    return true;
                }
            }
            _ => {}
        }
        false
    }
}
// w29-n end
