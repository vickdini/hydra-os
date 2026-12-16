//! w17-d: a diagnostic log of the pointer's way to the screen (wave 17, group 17-D).
//!
//! The display service records, with its own clock (`SCREEN_NOW`, nanoseconds), each cursor
//! move the compositor asks for (`CURSOR`/`CURSOR2` with a position), each `PAGE_FLIP` and
//! the end of each picture's copy. The main loop prints the records when the console comes
//! in front of the session (Ctrl+Alt+F1), so the printing never competes with the
//! measurement; `tools/ptrlat/ptrlat.py` matches the cursor moves with the moves a host
//! script sent through QEMU and gives the pointer's latency.
//!
//! Off by default (w17-e): nothing is recorded or printed until the kernel sets
//! `SCREEN_DEBUG_PTRLAT` in the status page (`linux prof ptrlat on` in the Hydra shell);
//! the main loop copies that bit into [`ON`].
//!
//! Lines: `[ptrlat] B n` (a block of n records follows), then `[ptrlat] ` followed by
//! records `K,t,a,b;` (K: `C` cursor move to `a,b`; `F` flip; `P` copy done, `a` = copy
//! microseconds; `I` cursor image; t: microseconds since the previous record, the first of a
//! block absolute), `[ptrlat] E` at the end.

use core::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};

/// Recording is on (w17-e: off by default).
pub static ON: AtomicBool = AtomicBool::new(false);

/// Records kept (a ring: older ones are overwritten).
const N: usize = 32768;
static T: [AtomicU64; N] = [const { AtomicU64::new(0) }; N];
static V: [AtomicU64; N] = [const { AtomicU64::new(0) }; N];
/// Records written so far (the next index), and printed so far.
static HEAD: AtomicUsize = AtomicUsize::new(0);
static PRINTED: AtomicUsize = AtomicUsize::new(0);

pub const CURSOR: u64 = 1;
pub const FLIP: u64 = 2;
pub const COPIED: u64 = 3;
pub const IMAGE: u64 = 4;

/// Records event `kind` at `t` nanoseconds with values `a`, `b` (28 bits each, signed).
pub fn push(t: u64, kind: u64, a: i64, b: i64) {
    if !ON.load(Ordering::Relaxed) {
        return;
    }
    let i = HEAD.fetch_add(1, Ordering::AcqRel) % N;
    let m = (1u64 << 28) - 1;
    V[i].store(kind << 56 | ((a as u64) & m) << 28 | ((b as u64) & m), Ordering::Relaxed);
    T[i].store(t, Ordering::Release);
}

fn sx(v: u64) -> i64 {
    ((v << 36) as i64) >> 36
}

/// Prints the records not printed yet (at most the ring's size).
pub fn dump() {
    let head = HEAD.load(Ordering::Acquire);
    let mut from = PRINTED.swap(head, Ordering::AcqRel);
    if head.saturating_sub(from) > N {
        from = head - N;
    }
    if from == head {
        return;
    }
    hydra_rt::println!("[ptrlat] B {}", head - from);
    let mut line = alloc::string::String::new();
    let mut prev = 0u64;
    let mut k = 0;
    for j in from..head {
        let i = j % N;
        let (t, v) = (T[i].load(Ordering::Acquire), V[i].load(Ordering::Relaxed));
        let c = match v >> 56 {
            CURSOR => 'C',
            FLIP => 'F',
            COPIED => 'P',
            _ => 'I',
        };
        let tu = t / 1000;
        let dt: i64 = if j == from { tu as i64 } else { tu as i64 - prev as i64 };
        prev = tu;
        let _ = core::fmt::Write::write_fmt(&mut line, format_args!("{},{},{},{};", c, dt, sx(v >> 28 & ((1 << 28) - 1)), sx(v & ((1 << 28) - 1))));
        k += 1;
        if k == 40 {
            hydra_rt::println!("[ptrlat] {}", line);
            line.clear();
            k = 0;
        }
    }
    if !line.is_empty() {
        hydra_rt::println!("[ptrlat] {}", line);
    }
    hydra_rt::println!("[ptrlat] E");
}
