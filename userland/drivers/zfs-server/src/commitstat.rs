// w27-f begin (the whole file)
//! What commits cost (wave 27, 27-F): `docker run --rm hello-world` took 9.3 s on the NUC's
//! SSD and 2 s in a VM whose disk is the host's page cache. Every `fsync` commits the open
//! transaction group (the data, the dnodes, the bitmap, a disk flush, the uberblock, a flush),
//! so a disk's write and flush latency is paid once per fsync. Counted here: commits, their
//! time, the disk requests (writes, blocks, flushes and the flushes' time), and which commits
//! an fsync asked for; one line every [`REPORT_EVERY`] commits (or 30 s after the last line
//! when there were some), and a line for each commit over [`SLOW_MS`] (at most one in 10 s):
//!   [zfs-server] commits: N (F for fsync) in T s: mean M ms, max X ms; writes W (B blocks,
//!   R us each); flushes K, U us each
use core::sync::atomic::{AtomicU64, Ordering::Relaxed};

/// Commits between two report lines.
pub const REPORT_EVERY: u64 = 256;
/// A commit slower than this is logged on its own.
pub const SLOW_MS: u64 = 250;

static COMMITS: AtomicU64 = AtomicU64::new(0);
static FSYNC_COMMITS: AtomicU64 = AtomicU64::new(0);
static COMMIT_US: AtomicU64 = AtomicU64::new(0);
static MAX_US: AtomicU64 = AtomicU64::new(0);
static WRITES: AtomicU64 = AtomicU64::new(0);
static BLOCKS: AtomicU64 = AtomicU64::new(0);
static WRITE_US: AtomicU64 = AtomicU64::new(0);
static FLUSHES: AtomicU64 = AtomicU64::new(0);
static FLUSH_US: AtomicU64 = AtomicU64::new(0);
static SINCE_US: AtomicU64 = AtomicU64::new(0);
static LAST_SLOW_US: AtomicU64 = AtomicU64::new(0);

static IN_FSYNC: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);

/// Whether the request being served is an `FS_SYNC` (the kernel sends it for fsync,
/// fdatasync, syncfs and sync; the txgd's commits are `FS_SYNC_IF_DIRTY`).
pub fn in_fsync() -> bool {
    IN_FSYNC.load(Relaxed)
}

/// Marks the request being served (see [`in_fsync`]).
pub fn set_fsync(on: bool) {
    IN_FSYNC.store(on, Relaxed);
}

/// Microseconds of the wall clock (the kernel's, nanosecond resolution; not the request's
/// frozen time).
pub fn now_us() -> u64 {
    let (s, ns) = crate::arch::rtc::real();
    s * 1_000_000 + ns as u64 / 1000
}

/// One disk write request of `blocks` blocks that took `us`.
pub fn write(blocks: u64, us: u64) {
    WRITES.fetch_add(1, Relaxed);
    BLOCKS.fetch_add(blocks, Relaxed);
    WRITE_US.fetch_add(us, Relaxed);
}

/// One disk cache flush that took `us`.
pub fn flush(us: u64) {
    FLUSHES.fetch_add(1, Relaxed);
    FLUSH_US.fetch_add(us, Relaxed);
}

/// One commit that took `us` (`fsync`: an fsync/fdatasync/syncfs asked for it).
pub fn commit(us: u64, fsync: bool, txg: u64) {
    let n = COMMITS.fetch_add(1, Relaxed) + 1;
    if fsync {
        FSYNC_COMMITS.fetch_add(1, Relaxed);
    }
    COMMIT_US.fetch_add(us, Relaxed);
    MAX_US.fetch_max(us, Relaxed);
    let now = now_us();
    if SINCE_US.load(Relaxed) == 0 {
        SINCE_US.store(now, Relaxed);
    }
    if us >= SLOW_MS * 1000 && now.saturating_sub(LAST_SLOW_US.load(Relaxed)) > 10_000_000 {
        LAST_SLOW_US.store(now, Relaxed);
        crate::println!("[zfs-server] slow commit: TXG #{} took {} ms{}", txg, us / 1000, if fsync { " (fsync)" } else { "" });
    }
    if n >= REPORT_EVERY || now.saturating_sub(SINCE_US.load(Relaxed)) > 30_000_000 {
        report(now);
    }
}

/// The report line, and the counters start again.
pub fn report(now: u64) {
    let n = COMMITS.swap(0, Relaxed);
    if n == 0 {
        return;
    }
    let f = FSYNC_COMMITS.swap(0, Relaxed);
    let cu = COMMIT_US.swap(0, Relaxed);
    let mx = MAX_US.swap(0, Relaxed);
    let w = WRITES.swap(0, Relaxed);
    let b = BLOCKS.swap(0, Relaxed);
    let wu = WRITE_US.swap(0, Relaxed);
    let k = FLUSHES.swap(0, Relaxed);
    let ku = FLUSH_US.swap(0, Relaxed);
    let since = SINCE_US.swap(now, Relaxed);
    crate::println!(
        "[zfs-server] commits: {} ({} for fsync) in {} s: mean {}.{} ms, max {} ms; writes {} ({} blocks, {} us each); flushes {}, {} us each",
        n,
        f,
        now.saturating_sub(since) / 1_000_000,
        cu / n / 1000,
        cu / n / 100 % 10,
        mx / 1000,
        w,
        b,
        if w > 0 { wu / w } else { 0 },
        k,
        if k > 0 { ku / k } else { 0 }
    );
}
// w27-f end
