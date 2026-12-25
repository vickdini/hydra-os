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
//! the machine during a sleep test).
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
    /// Not settled yet.
    Pending,
    /// The display did not come back (why).
    Failed(&'static str),
}

impl Verdict {
    /// The status word of `MSG_POWER_DISPLAY`'s answer: 0 ok, 1 pending, 2 no monitor,
    /// -5 failed.
    pub fn code(&self) -> i64 {
        match self {
            Verdict::Ok => 0,
            Verdict::Pending => 1,
            Verdict::NoMonitor => 2,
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
    /// Why it failed for good (the budget spent with the line still going off and on).
    pub failed: Option<&'static str>,
}

impl Watch {
    /// A new watch at `now` (the line `up`; `ok`: the bring-up's mode set worked).
    pub fn start(now: u64, up: bool, ok: bool) -> Watch {
        Watch { start: now, up, bring_up_failed: !ok, ..Watch::default() }
    }

    /// The line changed to `up` at `now`.
    pub fn edge(&mut self, now: u64, up: bool) {
        if up == self.up {
            return;
        }
        if self.last_edge != 0 && now.saturating_sub(self.last_edge) >= QUIET_US {
            self.sets = 0;
        }
        self.up = up;
        self.last_edge = now.max(1);
        self.edges += 1;
    }

    /// What to do at `now` (called every ~50 ms): a mode set when the line came back and
    /// stayed up [`DEBOUNCE_US`] since an edge after the last mode set, within the budget.
    pub fn poll(&mut self, now: u64) -> Action {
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

    /// The outcome of a mode set [`poll`](Self::poll) asked for.
    pub fn set_result(&mut self, ok: bool) {
        self.bring_up_failed = !ok;
    }

    /// The state at `now`; `pipe_ok`: the pipeline runs and drives the port (`resume::check`).
    pub fn verdict(&self, now: u64, pipe_ok: bool) -> Verdict {
        if let Some(f) = self.failed {
            return Verdict::Failed(f);
        }
        let since = now.saturating_sub(self.start.max(self.last_edge).max(self.last_set));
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
