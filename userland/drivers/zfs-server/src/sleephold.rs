//! # No pool write during a suspend to RAM (w30-n)
//!
//! The kernel's sleep path commits the pool and holds it ([`crate::zfs::fsproto::FS_SLEEP_HOLD`])
//! before it suspends the drivers, and lets go ([`crate::zfs::fsproto::FS_SLEEP_RELEASE`])
//! after their resume. Meanwhile this server makes no commit (the only way its changes reach
//! the disk): before, the kernel's `txgd` (every 5 s), an `fsync` or the dirty-data threshold
//! could commit between the sleep's commit and the disk driver's suspend, or have a commit
//! held in the suspended driver over the sleep (the NUC's boot log showed commits around S3).
//! Requests are still served: their changes stay in memory and in the intent log (kept RAM,
//! not the disk), so a kill meanwhile loses nothing a power loss would not: writes wait
//! (EAGAIN) before they would fill the log's generation (review 2) or the dirty data reaches
//! its cap ([`write_waits`]); other requests' small records share a 256 KiB margin.
//! (A zfs-server restart during a hold ends the hold: the new instance's replay commits.)

use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use crate::zfs::fsproto::SLEEP_HOLD_MAX_S;

static HELD: AtomicBool = AtomicBool::new(false);
/// Uptime ticks (100 per second) when the hold began.
static SINCE: AtomicU64 = AtomicU64::new(0);
/// Commits refused while held (reported at the release).
static REFUSED: AtomicU64 = AtomicU64::new(0);
/// w30-n review 1: write requests refused while held (review 3: each retry counts; the
/// dirty-data cap or the intent log's margin).
static WRITES_WAITED: AtomicU64 = AtomicU64::new(0);
/// w30-n review 1: while held, the dirty data may grow to this many times the commit
/// threshold (`dmu::DIRTY_SYNC_THRESHOLD`); further writes wait (EAGAIN, the kernel's client
/// and vfs-server ask again) instead of filling the server's memory.
pub const HELD_DIRTY_FACTOR: usize = 4;

/// Whether the pool is held now (`now`: uptime ticks); a hold past [`SLEEP_HOLD_MAX_S`]
/// ends by itself (a sleep path that never released it must not stop commits for ever).
pub fn held_at(now: u64) -> bool {
    if !HELD.load(Ordering::Acquire) {
        return false;
    }
    if expired(SINCE.load(Ordering::Acquire), now) {
        HELD.store(false, Ordering::Release);
        crate::println!("[zfs-server] sleep hold: not released after {} s: commits again", SLEEP_HOLD_MAX_S);
        return false;
    }
    true
}

/// Uptime ticks (100 per second).
#[cfg(target_os = "none")]
fn now() -> u64 {
    hydra_rt::sys::uptime_ticks()
}
/// The host tests' clock (`HOST_NOW`, set by the tests).
#[cfg(not(target_os = "none"))]
fn now() -> u64 {
    HOST_NOW.load(Ordering::Relaxed)
}
#[cfg(not(target_os = "none"))]
pub static HOST_NOW: AtomicU64 = AtomicU64::new(0);

/// The host tests' stand-in for a new server process (review 3): its statics start unheld.
#[cfg(not(target_os = "none"))]
pub fn host_new_instance() {
    HELD.store(false, Ordering::SeqCst);
    REFUSED.store(0, Ordering::SeqCst);
    WRITES_WAITED.store(0, Ordering::SeqCst);
}

/// Whether the pool is held now.
pub fn held() -> bool {
    held_at(now())
}

/// Whether a hold that began at `since` (ticks) is past its limit at `now`.
pub fn expired(since: u64, now: u64) -> bool {
    now.saturating_sub(since) > SLEEP_HOLD_MAX_S * 100
}

/// The hold begins (after the sleep's commit).
pub fn hold() {
    SINCE.store(now(), Ordering::Release);
    REFUSED.store(0, Ordering::Relaxed);
    WRITES_WAITED.store(0, Ordering::Relaxed);
    HELD.store(true, Ordering::Release);
}

/// w30-n review 1: the hold ends if there is one: `Some((commits refused, writes refused))`
/// when the pool was held, `None` when not (a release at power-off or restart, sent always).
pub fn release_if_held() -> Option<(u64, u64)> {
    if !HELD.swap(false, Ordering::AcqRel) {
        return None;
    }
    Some((REFUSED.swap(0, Ordering::Relaxed), WRITES_WAITED.swap(0, Ordering::Relaxed)))
}

/// w30-n review 2: room kept free in the intent log's generation while held: a write of
/// `len` bytes waits unless `len` plus this still fits (its record's header, and the small
/// records of other requests meanwhile).
pub const HELD_LOG_MARGIN: usize = 256 * 1024;

/// w30-n review 1: whether a write of `len` bytes must wait now: held, and `dirty` blocks
/// at [`HELD_DIRTY_FACTOR`] times the commit threshold `threshold` or more, or (review 2)
/// the intent log's generation (`log_room`: its free bytes, `None` without a usable log)
/// too full for it and [`HELD_LOG_MARGIN`]. Writes never fill the log while held: a change
/// it cannot take would switch it off (its commit is refused), and a kill would lose it.
/// (review 3) Other requests are not held back: their records are small and share the
/// margin; only very many of them (setxattr with large values) could still fill it.
pub fn write_waits(dirty: usize, threshold: usize, log_room: Option<usize>, len: usize) -> bool {
    let log_full = log_room.is_some_and(|r| r < len.saturating_add(HELD_LOG_MARGIN));
    if (dirty < threshold.saturating_mul(HELD_DIRTY_FACTOR) && !log_full) || !held() {
        return false;
    }
    WRITES_WAITED.fetch_add(1, Ordering::Relaxed);
    true
}

/// A commit was refused because of the hold.
pub fn refused() {
    REFUSED.fetch_add(1, Ordering::Relaxed);
}
