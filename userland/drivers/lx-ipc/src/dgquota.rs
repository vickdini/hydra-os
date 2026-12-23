//! w26-n: what unread AF_UNIX datagrams may take of lx-ipc's shared arena (`unix.rs`,
//! `docs/unix-dgram.md` "The shared arena"). Pure: the host tests build it alone
//! (tests/host-w26-n).
//!
//! The caps, in the order [`Quota::take`] checks them:
//! 1. a sender without privilege (not euid 0, no `CAP_SYS_RESOURCE`): its user's datagrams
//!    at most [`UID_DGRAM_MAX`], and all datagrams at most [`DGRAM_MAX`];
//! 2. a privileged sender: not capped by user, and all datagrams up to [`DGRAM_HARD`]: past
//!    what unprivileged users can fill, so root's `/dev/log` and `sd_notify` datagrams get
//!    through even when several users filled their share.
//!
//! What is over a cap fails the send with `ENOBUFS` at once (a blocking sender too: it does
//! not wait as for its send buffer).

use alloc::collections::BTreeMap;

/// One user's datagrams not read yet, in arena bytes (unprivileged senders).
pub const UID_DGRAM_MAX: u64 = 16 << 20;
/// All datagrams not read yet, for an unprivileged sender.
pub const DGRAM_MAX: u64 = 48 << 20;
/// All datagrams not read yet, for a privileged one (the arena is 128 MiB: 64 MiB always
/// stay for connections: D-Bus, Wayland, X).
pub const DGRAM_HARD: u64 = 64 << 20;

/// The arena bytes taken, in all and by user.
#[derive(Default)]
pub struct Quota {
    pub total: u64,
    pub by_uid: BTreeMap<u32, u64>,
}

impl Quota {
    pub const fn new() -> Self {
        Quota { total: 0, by_uid: BTreeMap::new() }
    }

    /// Takes `c` bytes for a datagram user `uid` sends (`privileged`: euid 0 or
    /// `CAP_SYS_RESOURCE`); false, nothing taken, when over a cap.
    pub fn take(&mut self, uid: u32, privileged: bool, c: u64) -> bool {
        // (the overall cap first: the privileged one is higher, so a full share of the
        // unprivileged users never shuts root out; then the user's own, unprivileged only)
        let cap = if privileged { DGRAM_HARD } else { DGRAM_MAX };
        if self.total + c > cap {
            return false;
        }
        let mine = self.by_uid.get(&uid).copied().unwrap_or(0);
        if !privileged && mine + c > UID_DGRAM_MAX {
            return false;
        }
        self.by_uid.insert(uid, mine + c);
        self.total += c;
        true
    }

    /// What a restart finds taken again (over the caps or not).
    pub fn force(&mut self, uid: u32, c: u64) {
        *self.by_uid.entry(uid).or_insert(0) += c;
        self.total += c;
    }

    /// Gives back what [`Quota::take`] or [`Quota::force`] took.
    pub fn give(&mut self, uid: u32, c: u64) {
        if c == 0 {
            return;
        }
        if let Some(e) = self.by_uid.get_mut(&uid) {
            *e = e.saturating_sub(c);
            if *e == 0 {
                self.by_uid.remove(&uid);
            }
        }
        self.total = self.total.saturating_sub(c);
    }

    /// User `uid`'s bytes (the host tests').
    #[allow(dead_code)]
    pub fn of(&self, uid: u32) -> u64 {
        self.by_uid.get(&uid).copied().unwrap_or(0)
    }
}
