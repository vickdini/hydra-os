//! w27-a: hot plug on the current port, debounced and bounded, and the display's state
//! after a resume (what the kernel's display check asks: `MSG_POWER_DISPLAY`).
//!
//! On the NUC's first real S3 the monitor's hot plug line went off and on every few seconds
//! for minutes (`hot plug: monitors on ports 110 -> 100`, `100 -> 110`): a monitor that gets
//! no valid signal drops HPD, wakes, looks again. A mode set on every such edge would be a
//! loop; none at all leaves a monitor that came out of standby late without a signal it
//! locks to. So: a mode set only after the line stayed up [`DEBOUNCE_US`] after it came
//! back, at most [`MAX_SETS`] of them, the count starting over only after [`QUIET_US`]
//! without an edge. When the budget is spent and the line still goes off and on, the
//! display counts as failed (the kernel's safety net then re-initializes once, or restarts
//! the machine during a sleep test) until the line has been quiet for [`QUIET_US`]: then
//! the budget is whole again (review 1). DisplayPort's retrainings after a lost link take
//! from the same budget ([`Watch::take_set`]), and every mode set is recorded
//! ([`Watch::mode_set_done`]), so the state never goes stale.
//!
//! Plain logic over times in microseconds: host-tested in `tests/host-w27-a`.

/// The line must stay up this long after it came back before a mode set.
pub const DEBOUNCE_US: u64 = 1_000_000;
/// No edge for this long after the last mode set (or the start): the display is settled.
pub const STABLE_US: u64 = 3_000_000;
/// Mode sets for hot plug edges before the count starts over.
pub const MAX_SETS: u32 = 3;
/// No edge for this long: the count of mode sets starts over.
pub const QUIET_US: u64 = 60_000_000;
/// A pipe that does not run this long after the start (or a re-init) is a failure.
pub const PIPE_GRACE_US: u64 = 2_000_000;

/// What the caller should do now.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Action {
    /// Nothing.
    None,
    /// A mode set of the current mode on the current port.
    ModeSet,
}

/// The display's state.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Verdict {
    /// The pipe runs and the monitor's line has been up and steady.
    Ok,
    /// The line has been down and steady (no monitor, or it is switched off): nothing the
    /// driver can fix; not a failure.
    NoMonitor,
    /// DisplayPort: the line is up but no sink answers on AUX (a monitor in standby, or slow
    /// to wake): not the driver's failure either; the kernel's display check waits for it
    /// within its window and then counts it as no monitor, never restarts for it (review 2).
    NoSink,
    /// Not settled yet.
    Pending,
    /// The display did not come back (why).
    Failed(&'static str),
}

impl Verdict {
    /// The status word of `MSG_POWER_DISPLAY`'s answer: 0 ok, 1 pending, 2 no monitor,
    /// 3 no DisplayPort sink answering, -5 failed.
    pub fn code(&self) -> i64 {
        match self {
            Verdict::Ok => 0,
            Verdict::Pending => 1,
            Verdict::NoMonitor => 2,
            Verdict::NoSink => 3,
            Verdict::Failed(_) => -5,
        }
    }
}

/// The current port's hot plug line over time.
#[derive(Clone, Debug, Default)]
pub struct Watch {
    /// When the watch (re)started: a resume or a re-init.
    pub start: u64,
    /// The line now.
    pub up: bool,
    /// The last edge (0: none since the start).
    pub last_edge: u64,
    /// Edges since the start.
    pub edges: u32,
    /// Mode sets made for edges since the count started over.
    pub sets: u32,
    /// Mode sets made since the start.
    pub sets_total: u32,
    /// The last of them.
    pub last_set: u64,
    /// The bring-up (or the last mode set) failed.
    pub bring_up_failed: bool,
    /// ... with no DisplayPort sink answering on AUX (a monitor switched off or slow to
    /// wake: not the driver's failure; review 1).
    pub no_sink: bool,
    /// Why it failed for good (the budget spent with the line still going off and on).
    pub failed: Option<&'static str>,
}

impl Watch {
    /// A new watch at `now` (the line `up`; `ok`: the bring-up's mode set worked).
    pub fn start(now: u64, up: bool, ok: bool, no_sink: bool) -> Watch {
        Watch { start: now, up, bring_up_failed: !ok, no_sink: !ok && no_sink, ..Watch::default() }
    }

    /// The line changed to `up` at `now`.
    pub fn edge(&mut self, now: u64, up: bool) {
        if up == self.up {
            return;
        }
        if self.last_edge.max(self.last_set) != 0 && now.saturating_sub(self.last_edge.max(self.last_set)) >= QUIET_US {
            self.sets = 0;
            self.failed = None;
        }
        self.up = up;
        self.last_edge = now.max(1);
        self.edges += 1;
    }

    /// What to do at `now` (called every ~50 ms): a mode set when the line came back and
    /// stayed up [`DEBOUNCE_US`] since an edge after the last mode set, within the budget.
    pub fn poll(&mut self, now: u64) -> Action {
        if self.failed.is_some() && self.settled(now) {
            // quiet for a minute with the line up, or down and steady (unplugged, switched
            // off): the budget is whole again
            self.failed = None;
            self.sets = 0;
        }
        if self.failed.is_some() || !self.up || self.last_edge == 0 || self.last_edge <= self.last_set {
            return Action::None;
        }
        if now.saturating_sub(self.last_edge) < DEBOUNCE_US {
            return Action::None;
        }
        if self.sets >= MAX_SETS {
            self.failed = Some("the monitor's hot plug line keeps going off and on after the mode sets");
            return Action::None;
        }
        self.sets += 1;
        self.sets_total += 1;
        self.last_set = now;
        Action::ModeSet
    }

    /// A mode set for something other than an edge (DisplayPort's retraining after a lost
    /// link) at `now`: whether the budget allows it (taken then); a spent budget is a
    /// failure, as for edges.
    pub fn take_set(&mut self, now: u64) -> bool {
        // (review 2: the quiet rule as for edges: link losses days apart never add up)
        let last = self.last_edge.max(self.last_set);
        if last != 0 && now.saturating_sub(last) >= QUIET_US {
            self.sets = 0;
            self.failed = None;
        }
        if self.failed.is_some() {
            return false;
        }
        if self.sets >= MAX_SETS {
            self.failed = Some("the DisplayPort link keeps getting lost after the retrainings");
            return false;
        }
        self.sets += 1;
        self.sets_total += 1;
        self.last_set = now.max(1);
        true
    }

    /// Any mode set done at `now` (asked for by the watch, display-server, a reset, a
    /// retraining): its outcome (`no_sink`: DisplayPort with no sink answering on AUX). An
    /// edge before it is handled by it.
    pub fn mode_set_done(&mut self, now: u64, ok: bool, no_sink: bool) {
        self.bring_up_failed = !ok;
        self.no_sink = !ok && no_sink;
        self.last_set = self.last_set.max(now.max(1));
    }

    /// The line has settled at `now` after a spent budget: up and quiet for [`QUIET_US`], or
    /// down and steady for [`STABLE_US`].
    fn settled(&self, now: u64) -> bool {
        let since = now.saturating_sub(self.last_edge.max(self.last_set));
        if self.up {
            since >= QUIET_US
        } else {
            since >= STABLE_US
        }
    }

    /// The state at `now`; `pipe_ok`: the pipeline runs and drives the port (`resume::check`).
    pub fn verdict(&self, now: u64, pipe_ok: bool) -> Verdict {
        let since = now.saturating_sub(self.start.max(self.last_edge).max(self.last_set));
        if let Some(f) = self.failed {
            // (review 2: a flapped-then-unplugged monitor is no monitor, not a failure)
            if !self.up && since >= STABLE_US {
                return Verdict::NoMonitor;
            }
            return Verdict::Failed(f);
        }
        if self.bring_up_failed && self.no_sink {
            // DisplayPort with no sink answering (switched off, slow to wake): never a
            // failure of the driver; the line down and steady is no monitor, else no sink
            // (the link check trains again once the sink answers)
            return if !self.up && since >= STABLE_US { Verdict::NoMonitor } else { Verdict::NoSink };
        }
        if !pipe_ok || self.bring_up_failed {
            if now.saturating_sub(self.start.max(self.last_set)) >= PIPE_GRACE_US && (self.sets >= MAX_SETS || !self.up || self.last_edge <= self.last_set) {
                return Verdict::Failed(if self.bring_up_failed { "the mode set failed" } else { "the pipe does not run or drive the port" });
            }
            return Verdict::Pending;
        }
        if !self.up {
            return if since >= STABLE_US { Verdict::NoMonitor } else { Verdict::Pending };
        }
        if since >= STABLE_US {
            Verdict::Ok
        } else {
            Verdict::Pending
        }
    }
}

/// The port the picture should move to after the hot plug lines went from `before` to `now`
/// (bit masks of ports B-D, bits 1-3) with the picture on `port`: none while `port` has its
/// monitor; else the first port that gained one. Also after a resume, with `before` the
/// state before the sleep (review 1: a monitor moved to another port while asleep).
pub fn moved_to(before: u32, now: u32, port: usize) -> Option<usize> {
    if now & (1 << port) != 0 {
        return None;
    }
    (1..=3usize).find(|p| now & (1 << p) != 0 && before & (1 << p) == 0)
}
