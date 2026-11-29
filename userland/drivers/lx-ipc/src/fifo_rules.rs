//! # When a FIFO's read end sees the hang-up (wave 13, Group FC)
//!
//! A FIFO counts its writers as they open (`wgen`); each read end remembers, when it opens,
//! `wgen` minus the writers attached at that moment (FreeBSD's `f_seqcount = fi_wgen -
//! fi_writers`, Linux's `f_version` against `w_counter`). With no writer left, a read end sees
//! `POLLHUP` only if a writer was attached to it at some point: one that was there when it
//! opened, or one that came later. A reader that opens after the last writer left sees no
//! end of file (FreeBSD's `fifo_kqueue` tests; Linux's `pipe_poll`). Plain logic, host-tested
//! in `tests/host-w13-fc`.

/// The mark a read end keeps when it opens: the writer count so far minus the writers
/// attached now (other than itself, for an `O_RDWR` end).
pub fn rgen_at_open(wgen: u64, writers_now: u64) -> u64 {
    wgen.saturating_sub(writers_now)
}

/// Whether a read end with mark `rgen` sees the hang-up: no writer is attached and some
/// writer was attached since it opened (`wgen != rgen`). `None` (an end the bookkeeping does
/// not know, e.g. after a restart): the hang-up shows, as before.
pub fn sees_hup(writers_now: u64, wgen: u64, rgen: Option<u64>) -> bool {
    writers_now == 0 && rgen.is_none_or(|g| g != wgen)
}
