//! lx-ipc's datagram arena caps (`dgquota.rs`, docs/unix-dgram.md "The shared arena").
use crate::dgquota::{Quota, DGRAM_HARD, DGRAM_MAX, UID_DGRAM_MAX};

const D: u64 = 200_032; // one large datagram's arena cost

/// Sends datagrams of `D` bytes for `uid` until one is refused: how many went.
fn fill(q: &mut Quota, uid: u32, privileged: bool) -> u64 {
    let mut n = 0;
    while q.take(uid, privileged, D) {
        n += 1;
        assert!(n < 10_000);
    }
    n
}

#[test]
fn a_user_is_capped_at_its_share() {
    let mut q = Quota::new();
    let n = fill(&mut q, 65534, false);
    assert_eq!(n, UID_DGRAM_MAX / D);
    assert!(q.of(65534) <= UID_DGRAM_MAX);
    // (ENOBUFS for it, not for another user)
    assert!(!q.take(65534, false, D));
    assert!(q.take(1000, false, D));
    // a read gives back: it may send again
    q.give(65534, D);
    assert!(q.take(65534, false, D));
}

#[test]
fn several_users_fill_the_total_and_root_still_sends() {
    let mut q = Quota::new();
    let mut uid = 60000;
    while q.take(uid, false, D) || {
        uid += 1;
        q.take(uid, false, D)
    } {}
    // the unprivileged total is reached by several users, none past its own share
    assert!(uid - 60000 >= 2);
    assert!(q.total + D > DGRAM_MAX);
    assert!(q.by_uid.values().all(|&b| b <= UID_DGRAM_MAX));
    assert!(!q.take(uid + 1, false, D));
    // root (or CAP_SYS_RESOURCE) gets through: /dev/log, sd_notify
    assert!(q.take(0, true, D));
    assert!(q.take(0, true, 64));
    // up to the hard ceiling only: the connections' part of the arena stays
    let before = q.total;
    fill(&mut q, 0, true);
    assert!(q.total <= DGRAM_HARD && q.total > before);
    assert!(!q.take(0, true, D));
}

#[test]
fn root_is_not_capped_by_user() {
    let mut q = Quota::new();
    let n = fill(&mut q, 0, true);
    assert_eq!(n, DGRAM_HARD / D);
    assert!(q.of(0) > UID_DGRAM_MAX);
}

#[test]
fn give_back_and_restart() {
    let mut q = Quota::new();
    assert!(q.take(5, false, 100));
    q.force(5, UID_DGRAM_MAX); // (a restart takes what was queued, over the cap or not)
    assert_eq!(q.of(5), UID_DGRAM_MAX + 100);
    assert!(!q.take(5, false, 1));
    q.give(5, UID_DGRAM_MAX + 100);
    assert_eq!((q.of(5), q.total), (0, 0));
    assert!(q.by_uid.is_empty());
    q.give(5, 10); // (nothing to give: stays 0)
    assert_eq!(q.total, 0);
}
