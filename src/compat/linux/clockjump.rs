//! # Deadlines on clocks that jump (w26-p review 2; plain logic, host-tested)
//!
//! The wall clock (`CLOCK_REALTIME`) jumps against the monotonic clock when it is set
//! (`settimeofday`, `clock_settime`, `adjtimex`) and at a wake from S3; `CLOCK_BOOTTIME`
//! jumps at a wake (it counts the time asleep). A timer or sleep for a time of such a
//! clock keeps that time ("the target") and works its monotonic deadline out again after
//! every jump (as Linux's `clock_was_set`). The kernel (`ptimer`, `process`
//! `sleep_until_clock`) and lx-ipc's timerfds share these sums; `tests/host-w26-p` tests
//! them.

/// The monotonic time (ns) at which a clock that reads `base_now` at monotonic time
/// `mono_now` reads `target`: `mono_now` when that is passed.
pub fn deadline_after(mono_now: u64, base_now: i128, target: i128) -> u64 {
    let left = target - base_now;
    if left <= 0 {
        mono_now
    } else {
        mono_now.saturating_add(left.min(u64::MAX as i128) as u64)
    }
}

/// The monotonic time (ns) at which a clock `offset` ns ahead of the monotonic one reads
/// `target` (0 when that is before boot).
pub fn mono_of(target: i128, offset: i128) -> u64 {
    (target - offset).clamp(0, u64::MAX as i128) as u64
}

/// Whether a `TFD_TIMER_CANCEL_ON_SET` timer armed with the wall clock's offset
/// `armed_off` is canceled now that the offset is `off_now` (any set of the wall clock
/// moves it; Linux cancels on every `clock_was_set`, a wake from S3 included).
pub fn cancel_due(cancel_on_set: bool, armed_off: i64, off_now: i64) -> bool {
    cancel_on_set && armed_off != off_now
}

/// Whether the clock jumped since the sleeper last looked: `seen` is the count of
/// `clock_was_set` wake-ups it worked its deadline out at, `now` the count now; `seen` is
/// moved on. (Only then is the deadline worked out again: between jumps the clock runs
/// with the monotonic one, and working it out at every wake-up would chase a clock read
/// late.)
pub fn jumped(seen: &mut u64, now: u64) -> bool {
    if *seen == now {
        false
    } else {
        *seen = now;
        true
    }
}

/// A periodic timer's target after `periods` more expiries of `interval_ns` each.
pub fn advance(target: i128, periods: u64, interval_ns: i128) -> i128 {
    target + periods as i128 * interval_ns
}
