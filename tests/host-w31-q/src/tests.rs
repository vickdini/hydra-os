//! Group 31-Q's host tests of the `/dev/ntsync` state machine: see `lib.rs`.
//!
//! The cases follow `Documentation/userspace-api/ntsync.rst` rule by rule; the threaded
//! ones put the core under a real lock with real threads, as the kernel does (one lock per
//! instance, the waker satisfying the waiter).
use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

use crate::ntsync_core::*;

fn done(b: Result<Begin, i32>) -> Outcome {
    match b {
        Ok(Begin::Done(o)) => o,
        other => panic!("expected an immediate outcome, got {:?}", other),
    }
}

fn pending(b: Result<Begin, i32>) -> WaitId {
    match b {
        Ok(Begin::Wait(w)) => w,
        other => panic!("expected to wait, got {:?}", other),
    }
}

fn ok(index: u32) -> Outcome {
    Outcome { index, abandoned: false }
}

// ---------------------------------------------------------------------------------------
// Semaphores
// ---------------------------------------------------------------------------------------

#[test]
fn sem_create_release_read() {
    let mut c = Core::new();
    assert_eq!(c.create_sem(3, 2), Err(EINVAL), "count above max");
    let s = c.create_sem(2, 2).unwrap();
    assert_eq!(c.sem_read(s), Ok((2, 2)));
    assert_eq!(c.sem_release(s, 1).map(|r| r.0), Err(EOVERFLOW), "past the maximum");
    assert_eq!(c.sem_read(s), Ok((2, 2)), "a failed release changes nothing");
    assert_eq!(done(c.wait_begin(&[s], false, 1, None)), ok(0));
    assert_eq!(done(c.wait_begin(&[s], false, 1, None)), ok(0));
    assert_eq!(c.sem_read(s), Ok((0, 2)));
    let w = pending(c.wait_begin(&[s], false, 1, None));
    assert_eq!(c.wait_poll(w), None);
    let (prev, woken) = c.sem_release(s, 2).unwrap();
    assert_eq!(prev, 0);
    assert_eq!(woken, vec![w]);
    assert_eq!(c.wait_poll(w), Some(ok(0)));
    assert_eq!(c.sem_read(s), Ok((1, 2)), "the waker took one for the waiter");
    assert_eq!(c.waiting(), 0);
}

#[test]
fn sem_release_overflow_of_u32() {
    let mut c = Core::new();
    let s = c.create_sem(u32::MAX - 1, u32::MAX).unwrap();
    assert_eq!(c.sem_release(s, 2).map(|r| r.0), Err(EOVERFLOW));
    assert_eq!(c.sem_release(s, 1).map(|r| r.0), Ok(u32::MAX - 1));
    assert_eq!(c.sem_release(s, 0).map(|r| r.0), Ok(u32::MAX), "adding 0 is allowed");
}

#[test]
fn sem_one_post_wakes_one_waiter_in_order() {
    let mut c = Core::new();
    let s = c.create_sem(0, 10).unwrap();
    let w1 = pending(c.wait_begin(&[s], false, 1, None));
    let w2 = pending(c.wait_begin(&[s], false, 2, None));
    let w3 = pending(c.wait_begin(&[s], false, 3, None));
    let (_, woken) = c.sem_release(s, 1).unwrap();
    assert_eq!(woken, vec![w1], "first come, first served");
    let (_, woken) = c.sem_release(s, 3).unwrap();
    assert_eq!(woken, vec![w2, w3]);
    assert_eq!(c.sem_read(s), Ok((1, 10)), "three posted, two taken");
}

// ---------------------------------------------------------------------------------------
// Mutexes
// ---------------------------------------------------------------------------------------

#[test]
fn mutex_create_rules() {
    let mut c = Core::new();
    assert_eq!(c.create_mutex(0, 1), Err(EINVAL));
    assert_eq!(c.create_mutex(5, 0), Err(EINVAL));
    let m = c.create_mutex(5, 2).unwrap();
    assert_eq!(c.mutex_read(m), Ok((5, 2, false)));
    let m0 = c.create_mutex(0, 0).unwrap();
    assert_eq!(c.mutex_read(m0), Ok((0, 0, false)));
}

#[test]
fn mutex_recursion_and_unlock_rules() {
    let mut c = Core::new();
    let m = c.create_mutex(0, 0).unwrap();
    assert_eq!(done(c.wait_begin(&[m], false, 7, None)), ok(0));
    assert_eq!(done(c.wait_begin(&[m], false, 7, None)), ok(0), "the owner takes it again");
    assert_eq!(c.mutex_read(m), Ok((7, 2, false)));
    let other = pending(c.wait_begin(&[m], false, 8, None));
    assert_eq!(c.mutex_unlock(m, 0).map(|r| r.0), Err(EINVAL), "owner 0");
    assert_eq!(c.mutex_unlock(m, 8).map(|r| r.0), Err(EPERM), "not the owner");
    let (prev, woken) = c.mutex_unlock(m, 7).unwrap();
    assert_eq!((prev, woken.len()), (2, 0), "still held once");
    let (prev, woken) = c.mutex_unlock(m, 7).unwrap();
    assert_eq!((prev, woken), (1, vec![other]));
    assert_eq!(c.wait_poll(other), Some(ok(0)));
    assert_eq!(c.mutex_read(m), Ok((8, 1, false)));
    assert_eq!(c.mutex_unlock(m, 7).map(|r| r.0), Err(EPERM));
}

#[test]
fn mutex_recursion_count_cannot_overflow() {
    let mut c = Core::new();
    let m = c.create_mutex(3, u32::MAX).unwrap();
    let w = pending(c.wait_begin(&[m], false, 3, None));
    assert!(c.wait_cancel(w).is_none());
    let (prev, _) = c.mutex_unlock(m, 3).unwrap();
    assert_eq!(prev, u32::MAX);
    assert_eq!(done(c.wait_begin(&[m], false, 3, None)), ok(0));
}

#[test]
fn mutex_abandonment() {
    let mut c = Core::new();
    let m = c.create_mutex(0, 0).unwrap();
    assert_eq!(done(c.wait_begin(&[m], false, 1, None)), ok(0));
    assert_eq!(done(c.wait_begin(&[m], false, 1, None)), ok(0));
    let w = pending(c.wait_begin(&[m], false, 2, None));
    assert_eq!(c.mutex_kill(m, 0), Err(EINVAL));
    assert_eq!(c.mutex_kill(m, 2), Err(EPERM), "not the owner");
    // owner 1's thread died holding it (twice): wineserver reports it
    let woken = c.mutex_kill(m, 1).unwrap();
    assert_eq!(woken, vec![w]);
    assert_eq!(c.wait_poll(w), Some(Outcome { index: 0, abandoned: true }), "EOWNERDEAD");
    assert_eq!(c.mutex_read(m), Ok((2, 1, false)), "acquired, count 1, no longer abandoned");
    // killed with nobody waiting: reads report EOWNERDEAD until someone takes it
    c.mutex_kill(m, 2).unwrap();
    assert_eq!(c.mutex_read(m), Ok((0, 0, true)));
    assert_eq!(c.mutex_unlock(m, 2).map(|r| r.0), Err(EPERM), "the dead owner has lost it");
    assert_eq!(done(c.wait_begin(&[m], false, 9, None)), Outcome { index: 0, abandoned: true });
    assert_eq!(done(c.wait_begin(&[m], false, 9, None)), ok(0), "reported once");
}

// ---------------------------------------------------------------------------------------
// Events
// ---------------------------------------------------------------------------------------

#[test]
fn events_auto_and_manual() {
    let mut c = Core::new();
    let a = c.create_event(false, true);
    let m = c.create_event(true, true);
    assert_eq!(c.event_read(a), Ok((false, true)));
    assert_eq!(c.event_read(m), Ok((true, true)));
    assert_eq!(done(c.wait_begin(&[a], false, 1, None)), ok(0));
    assert_eq!(c.event_read(a), Ok((false, false)), "auto-reset: designaled by the wait");
    assert_eq!(done(c.wait_begin(&[m], false, 1, None)), ok(0));
    assert_eq!(c.event_read(m), Ok((true, true)), "manual-reset: stays signaled");
    assert_eq!(c.event_reset(m), Ok(true));
    assert_eq!(c.event_reset(m), Ok(false));
    let w1 = pending(c.wait_begin(&[a], false, 1, None));
    let w2 = pending(c.wait_begin(&[a], false, 2, None));
    let (prev, woken) = c.event_set(a).unwrap();
    assert_eq!((prev, woken), (false, vec![w1]), "an auto-reset set satisfies one");
    assert_eq!(c.event_read(a), Ok((false, false)));
    let (_, woken) = c.event_set(a).unwrap();
    assert_eq!(woken, vec![w2]);
    let v1 = pending(c.wait_begin(&[m], false, 1, None));
    let v2 = pending(c.wait_begin(&[m], false, 2, None));
    let (_, woken) = c.event_set(m).unwrap();
    assert_eq!(woken, vec![v1, v2], "a manual-reset set satisfies all");
    assert_eq!(c.event_read(m), Ok((true, true)));
}

#[test]
fn event_pulse() {
    let mut c = Core::new();
    let a = c.create_event(false, false);
    let m = c.create_event(true, false);
    assert_eq!(c.event_pulse(a).map(|r| r.1.len()), Ok(0));
    assert_eq!(c.event_read(a), Ok((false, false)), "a pulse with no waiter leaves nothing");
    let w1 = pending(c.wait_begin(&[a], false, 1, None));
    let w2 = pending(c.wait_begin(&[a], false, 2, None));
    let (prev, woken) = c.event_pulse(a).unwrap();
    assert_eq!((prev, woken), (false, vec![w1]), "auto-reset pulse: one waiter");
    assert_eq!(c.event_read(a), Ok((false, false)));
    assert_eq!(c.wait_poll(w2), None);
    let v1 = pending(c.wait_begin(&[m], false, 1, None));
    let v2 = pending(c.wait_begin(&[m], false, 2, None));
    let (_, woken) = c.event_pulse(m).unwrap();
    assert_eq!(woken, vec![v1, v2], "manual-reset pulse: every waiter");
    assert_eq!(c.event_read(m), Ok((true, false)), "and unsignaled afterwards");
    // a pulse on a signaled event reports it and leaves it unsignaled
    c.event_set(m).unwrap();
    assert_eq!(c.event_pulse(m).map(|r| r.0), Ok(true));
    assert_eq!(c.event_read(m), Ok((true, false)));
}

#[test]
fn kind_mismatch_is_einval() {
    let mut c = Core::new();
    let s = c.create_sem(0, 1).unwrap();
    let e = c.create_event(false, false);
    assert_eq!(c.event_set(s).map(|r| r.0), Err(EINVAL));
    assert_eq!(c.sem_release(e, 1).map(|r| r.0), Err(EINVAL));
    assert_eq!(c.mutex_unlock(e, 1).map(|r| r.0), Err(EINVAL));
    assert_eq!(c.mutex_read(s), Err(EINVAL));
    assert_eq!(c.wait_begin(&[e], false, 1, Some(s)), Err(EINVAL), "an alert must be an event");
}

// ---------------------------------------------------------------------------------------
// Wait-any
// ---------------------------------------------------------------------------------------

#[test]
fn wait_any_rules() {
    let mut c = Core::new();
    let s = c.create_sem(0, 5).unwrap();
    let e = c.create_event(true, false);
    assert_eq!(c.wait_begin(&[s], false, 0, None), Err(EINVAL), "owner 0");
    assert_eq!(c.wait_begin(&[s, 999], false, 1, None), Err(EINVAL), "unknown object");
    let many = vec![s; MAX_WAIT_COUNT + 1];
    assert_eq!(c.wait_begin(&many, false, 1, None), Err(EINVAL));
    let sixty_four = vec![s; MAX_WAIT_COUNT];
    let w = pending(c.wait_begin(&sixty_four, false, 1, None));
    c.wait_cancel(w);
    // the lowest index of an object listed twice
    c.event_set(e).unwrap();
    assert_eq!(done(c.wait_begin(&[s, e, s, e], false, 1, None)), ok(1));
    c.event_reset(e).unwrap();
    let w = pending(c.wait_begin(&[e, s, s], false, 1, None));
    let (_, woken) = c.sem_release(s, 1).unwrap();
    assert_eq!(woken, vec![w]);
    assert_eq!(c.wait_poll(w), Some(ok(1)));
    assert_eq!(c.sem_read(s), Ok((0, 5)), "taken once");
    // no objects at all: only the alert can end it
    let alert = c.create_event(false, false);
    let w = pending(c.wait_begin(&[], false, 1, Some(alert)));
    let (_, woken) = c.event_set(alert).unwrap();
    assert_eq!(woken, vec![w]);
    assert_eq!(c.wait_poll(w), Some(ok(0)), "index = count = 0");
}

#[test]
fn wait_any_alert() {
    let mut c = Core::new();
    let s = c.create_sem(0, 5).unwrap();
    let alert = c.create_event(false, true);
    let s2 = c.create_sem(1, 5).unwrap();
    assert_eq!(done(c.wait_begin(&[s, s2], false, 1, Some(alert))), ok(1), "objects before the alert");
    assert_eq!(done(c.wait_begin(&[s, s2], false, 1, Some(alert))), ok(2), "then the alert: index = count");
    assert_eq!(c.event_read(alert), Ok((false, false)), "the auto-reset alert was consumed");
    let w = pending(c.wait_begin(&[s], false, 1, Some(alert)));
    let (_, woken) = c.event_set(alert).unwrap();
    assert_eq!(woken, vec![w]);
    assert_eq!(c.wait_poll(w), Some(ok(1)));
    // the same event in objs and as the alert: it counts as the object
    let e = c.create_event(false, false);
    let w = pending(c.wait_begin(&[s, e], false, 1, Some(e)));
    c.event_set(e).unwrap();
    assert_eq!(c.wait_poll(w), Some(ok(1)));
    assert_eq!(c.event_read(e), Ok((false, false)));
}

#[test]
fn wait_any_takes_an_abandoned_mutex() {
    let mut c = Core::new();
    let s = c.create_sem(0, 1).unwrap();
    let m = c.create_mutex(4, 1).unwrap();
    let w = pending(c.wait_begin(&[s, m], false, 5, None));
    c.mutex_kill(m, 4).unwrap();
    assert_eq!(c.wait_poll(w), Some(Outcome { index: 1, abandoned: true }), "index still set");
}

#[test]
fn cancel_gives_back_a_satisfied_wait() {
    let mut c = Core::new();
    let s = c.create_sem(0, 2).unwrap();
    let w = pending(c.wait_begin(&[s], false, 1, None));
    c.sem_release(s, 1).unwrap();
    // the waiter's timeout fired after the post: it has the count, the wait succeeded
    assert_eq!(c.wait_cancel(w), Some(ok(0)));
    assert_eq!(c.sem_read(s), Ok((0, 2)));
    // cancelled before: nothing taken, and a later post is not spent on it
    let w = pending(c.wait_begin(&[s], false, 1, None));
    assert_eq!(c.wait_cancel(w), None);
    let (_, woken) = c.sem_release(s, 1).unwrap();
    assert!(woken.is_empty());
    assert_eq!(c.sem_read(s), Ok((1, 2)));
    assert_eq!(c.waiting(), 0);
}

// ---------------------------------------------------------------------------------------
// Wait-all
// ---------------------------------------------------------------------------------------

#[test]
fn wait_all_rules() {
    let mut c = Core::new();
    let s = c.create_sem(1, 5).unwrap();
    let e = c.create_event(false, true);
    assert_eq!(c.wait_begin(&[s, s], true, 1, None), Err(EINVAL), "listed twice");
    assert_eq!(c.wait_begin(&[s, e], true, 1, Some(e)), Err(EINVAL), "also the alert");
    assert_eq!(done(c.wait_begin(&[s, e], true, 1, None)), ok(0), "index 0");
    assert_eq!(c.sem_read(s), Ok((0, 5)));
    assert_eq!(c.event_read(e), Ok((false, false)));
    assert_eq!(done(c.wait_begin(&[], true, 1, None)), ok(0), "nothing to wait for");
}

#[test]
fn wait_all_takes_nothing_until_all_are_signaled() {
    let mut c = Core::new();
    let a = c.create_sem(0, 5).unwrap();
    let b = c.create_sem(0, 5).unwrap();
    let m = c.create_mutex(0, 0).unwrap();
    let w = pending(c.wait_begin(&[a, b, m], true, 1, None));
    assert!(c.sem_release(a, 1).unwrap().1.is_empty());
    assert_eq!(c.sem_read(a), Ok((1, 5)), "nothing taken yet");
    // another thread takes the mutex and the first semaphore meanwhile
    assert_eq!(done(c.wait_begin(&[m], false, 2, None)), ok(0));
    assert!(c.sem_release(b, 1).unwrap().1.is_empty(), "the mutex is held");
    assert_eq!(done(c.wait_begin(&[a], false, 2, None)), ok(0));
    let (_, woken) = c.mutex_unlock(m, 2).unwrap();
    assert!(woken.is_empty(), "a is gone again");
    assert_eq!(c.mutex_read(m), Ok((0, 0, false)));
    let (_, woken) = c.sem_release(a, 2).unwrap();
    assert_eq!(woken, vec![w]);
    assert_eq!(c.wait_poll(w), Some(ok(0)));
    assert_eq!(c.sem_read(a), Ok((1, 5)));
    assert_eq!(c.sem_read(b), Ok((0, 5)));
    assert_eq!(c.mutex_read(m), Ok((1, 1, false)));
}

#[test]
fn wait_all_waiters_before_wait_any_waiters() {
    let mut c = Core::new();
    let a = c.create_sem(0, 5).unwrap();
    let b = c.create_sem(1, 5).unwrap();
    let any = pending(c.wait_begin(&[a], false, 1, None));
    let all = pending(c.wait_begin(&[a, b], true, 2, None));
    let (_, woken) = c.sem_release(a, 1).unwrap();
    assert_eq!(woken, vec![all], "the wait-all waiter is tried first, though it came later");
    assert_eq!(c.wait_poll(any), None);
    c.wait_cancel(any);
}

#[test]
fn wait_all_alert_and_priority() {
    let mut c = Core::new();
    let a = c.create_sem(0, 5).unwrap();
    let b = c.create_sem(1, 5).unwrap();
    let alert = c.create_event(true, false);
    let w = pending(c.wait_begin(&[a, b], true, 1, Some(alert)));
    let (_, woken) = c.event_set(alert).unwrap();
    assert_eq!(woken, vec![w]);
    assert_eq!(c.wait_poll(w), Some(ok(2)), "alert: index = count");
    assert_eq!(c.sem_read(b), Ok((1, 5)), "and nothing else taken");
    // both conditions at once: the objects win
    c.sem_release(a, 1).unwrap();
    assert_eq!(done(c.wait_begin(&[a, b], true, 1, Some(alert))), ok(0));
    assert_eq!(c.event_read(alert), Ok((true, true)));
}

#[test]
fn wait_all_abandoned() {
    let mut c = Core::new();
    let m1 = c.create_mutex(0, 0).unwrap();
    let m2 = c.create_mutex(3, 1).unwrap();
    let w = pending(c.wait_begin(&[m1, m2], true, 4, None));
    c.mutex_kill(m2, 3).unwrap();
    assert_eq!(c.wait_poll(w), Some(Outcome { index: 0, abandoned: true }));
    assert_eq!(c.mutex_read(m1), Ok((4, 1, false)));
    assert_eq!(c.mutex_read(m2), Ok((4, 1, false)));
}

#[test]
fn wait_all_recursive_mutex_of_the_same_owner() {
    let mut c = Core::new();
    let m = c.create_mutex(6, 1).unwrap();
    let e = c.create_event(true, true);
    assert_eq!(done(c.wait_begin(&[m, e], true, 6, None)), ok(0));
    assert_eq!(c.mutex_read(m), Ok((6, 2, false)));
    assert!(matches!(c.wait_begin(&[m, e], true, 7, None), Ok(Begin::Wait(_))));
}

#[test]
fn destroying_objects() {
    let mut c = Core::new();
    let s = c.create_sem(0, 1).unwrap();
    let e = c.create_event(false, false);
    assert_eq!(c.objects(), 2);
    c.destroy(s);
    assert_eq!(c.objects(), 1);
    assert_eq!(c.sem_read(s), Err(EINVAL));
    assert_eq!(c.wait_begin(&[s], false, 1, None), Err(EINVAL));
    let e2 = c.create_event(false, false);
    assert_ne!(e2, s, "ids are not reused while the counter runs");
    let _ = e;
}

// ---------------------------------------------------------------------------------------
// Under threads: the kernel's shape (one lock per instance, the waker satisfies, the woken
// thread collects; a timeout cancels)
// ---------------------------------------------------------------------------------------

struct Rig {
    core: Mutex<Core>,
    cv: Condvar,
}

impl Rig {
    fn new() -> Arc<Rig> {
        Arc::new(Rig { core: Mutex::new(Core::new()), cv: Condvar::new() })
    }

    /// A blocking wait, as `ntsync.rs` does it; `None` on timeout.
    fn wait(&self, objs: &[ObjId], all: bool, owner: u32, alert: Option<ObjId>, timeout: Option<Duration>) -> Option<Outcome> {
        let deadline = timeout.map(|t| Instant::now() + t);
        let mut g = self.core.lock().unwrap();
        let id = match g.wait_begin(objs, all, owner, alert).unwrap() {
            Begin::Done(o) => return Some(o),
            Begin::Wait(id) => id,
        };
        loop {
            if let Some(o) = g.wait_poll(id) {
                return Some(o);
            }
            match deadline {
                Some(d) => {
                    let now = Instant::now();
                    if now >= d {
                        return g.wait_cancel(id);
                    }
                    g = self.cv.wait_timeout(g, d - now).unwrap().0;
                },
                None => g = self.cv.wait(g).unwrap(),
            }
        }
    }

    fn with<R>(&self, f: impl FnOnce(&mut Core) -> R) -> R {
        let r = f(&mut self.core.lock().unwrap());
        self.cv.notify_all();
        r
    }
}

/// Dining philosophers with wait-all on two mutexes each: never two holders of one fork,
/// nobody starves, everything is released at the end.
#[test]
fn threads_wait_all_is_atomic() {
    const N: usize = 5;
    const ROUNDS: usize = 300;
    let rig = Rig::new();
    let forks: Vec<ObjId> = (0..N).map(|_| rig.with(|c| c.create_mutex(0, 0).unwrap())).collect();
    let held: Arc<Vec<AtomicU32>> = Arc::new((0..N).map(|_| AtomicU32::new(0)).collect());
    let meals = Arc::new(AtomicU64::new(0));
    let mut ts = Vec::new();
    for p in 0..N {
        let (rig, forks, held, meals) = (rig.clone(), forks.clone(), held.clone(), meals.clone());
        ts.push(std::thread::spawn(move || {
            let owner = p as u32 + 100;
            let (l, r) = (forks[p], forks[(p + 1) % N]);
            for _ in 0..ROUNDS {
                let o = rig.wait(&[l, r], true, owner, None, None).unwrap();
                assert_eq!(o, ok(0));
                for f in [p, (p + 1) % N] {
                    assert_eq!(held[f].fetch_add(1, Ordering::SeqCst), 0, "fork {} held twice", f);
                }
                std::hint::spin_loop();
                for f in [p, (p + 1) % N] {
                    held[f].fetch_sub(1, Ordering::SeqCst);
                }
                rig.with(|c| {
                    c.mutex_unlock(l, owner).unwrap();
                    c.mutex_unlock(r, owner).unwrap();
                });
                meals.fetch_add(1, Ordering::Relaxed);
            }
        }));
    }
    for t in ts {
        t.join().unwrap();
    }
    assert_eq!(meals.load(Ordering::Relaxed), (N * ROUNDS) as u64);
    rig.with(|c| {
        for &f in &forks {
            assert_eq!(c.mutex_read(f), Ok((0, 0, false)));
        }
        assert_eq!(c.waiting(), 0);
    });
}

/// Producers post, consumers wait on two semaphores (wait-any) with a timeout: every unit
/// posted is taken exactly once, timeouts lose nothing.
#[test]
fn threads_semaphores_conserve_counts() {
    let rig = Rig::new();
    let a = rig.with(|c| c.create_sem(0, 1000).unwrap());
    let b = rig.with(|c| c.create_sem(0, 1000).unwrap());
    let taken = Arc::new(AtomicU64::new(0));
    let stop = Arc::new(AtomicBool::new(false));
    let mut consumers = Vec::new();
    for i in 0..6u32 {
        let (rig, taken, stop) = (rig.clone(), taken.clone(), stop.clone());
        consumers.push(std::thread::spawn(move || {
            let mut timeouts = 0u32;
            while !stop.load(Ordering::Acquire) {
                match rig.wait(&[a, b], false, i + 1, None, Some(Duration::from_micros(200))) {
                    Some(o) => {
                        assert!(o.index < 2);
                        taken.fetch_add(1, Ordering::Relaxed);
                    },
                    None => timeouts += 1,
                }
            }
            timeouts
        }));
    }
    let mut producers = Vec::new();
    for p in 0..3 {
        let rig = rig.clone();
        producers.push(std::thread::spawn(move || {
            let s = if p % 2 == 0 { a } else { b };
            let mut posted = 0u64;
            while posted < 2000 {
                let n = 1 + (posted % 3) as u32;
                if rig.with(|c| c.sem_release(s, n)).is_ok() {
                    posted += n as u64;
                } else {
                    std::thread::yield_now();
                }
            }
            posted
        }));
    }
    let posted: u64 = producers.into_iter().map(|t| t.join().unwrap()).sum();
    // let the consumers drain what is left
    let t0 = Instant::now();
    while rig.with(|c| c.sem_read(a).unwrap().0 + c.sem_read(b).unwrap().0) > 0 {
        assert!(t0.elapsed() < Duration::from_secs(20), "consumers stuck");
        std::thread::sleep(Duration::from_millis(1));
    }
    stop.store(true, Ordering::Release);
    rig.with(|_| ());
    let timeouts: u32 = consumers.into_iter().map(|t| t.join().unwrap()).sum();
    assert_eq!(taken.load(Ordering::Relaxed), posted, "posted {} taken {} ({} timeouts)", posted, taken.load(Ordering::Relaxed), timeouts);
    rig.with(|c| assert_eq!(c.waiting(), 0));
}

/// A thread dies holding a mutex; the emulator reports it (`MUTEX_KILL`): the thread
/// waiting for it gets it, abandoned, with an alertable wait still armed.
#[test]
fn threads_abandoned_mutex_on_thread_exit() {
    let rig = Rig::new();
    let m = rig.with(|c| c.create_mutex(0, 0).unwrap());
    let alert = rig.with(|c| c.create_event(false, false));
    let (tx, rx) = std::sync::mpsc::channel();
    let r2 = rig.clone();
    let owner_thread = std::thread::spawn(move || {
        assert_eq!(r2.wait(&[m], false, 11, None, None), Some(ok(0)));
        tx.send(()).unwrap();
        // the thread exits without releasing
    });
    rx.recv().unwrap();
    let r3 = rig.clone();
    let waiter = std::thread::spawn(move || r3.wait(&[m], false, 12, Some(alert), Some(Duration::from_secs(10))));
    owner_thread.join().unwrap();
    std::thread::sleep(Duration::from_millis(20));
    // wineserver's thread-exit path
    rig.with(|c| c.mutex_kill(m, 11).unwrap());
    assert_eq!(waiter.join().unwrap(), Some(Outcome { index: 0, abandoned: true }));
    rig.with(|c| assert_eq!(c.mutex_read(m), Ok((12, 1, false))));
}

/// An alertable wait ends by its alert (a user APC) while the objects stay unsignaled, and a
/// timed wait times out without taking anything.
#[test]
fn threads_alert_and_timeout() {
    let rig = Rig::new();
    let s = rig.with(|c| c.create_sem(0, 1).unwrap());
    let alert = rig.with(|c| c.create_event(false, false));
    let r2 = rig.clone();
    let t0 = Instant::now();
    assert_eq!(r2.wait(&[s], false, 1, Some(alert), Some(Duration::from_millis(30))), None);
    assert!(t0.elapsed() >= Duration::from_millis(30));
    let waiter = std::thread::spawn(move || r2.wait(&[s], true, 1, Some(alert), Some(Duration::from_secs(10))));
    std::thread::sleep(Duration::from_millis(20));
    rig.with(|c| c.event_set(alert).unwrap());
    assert_eq!(waiter.join().unwrap(), Some(ok(1)));
    rig.with(|c| {
        assert_eq!(c.sem_read(s), Ok((0, 1)));
        assert_eq!(c.event_read(alert), Ok((false, false)));
        assert_eq!(c.waiting(), 0);
    });
}

/// Pulses race with waiters coming and going: a manual pulse satisfies exactly the threads
/// that were waiting when it came, and the event is never left signaled.
#[test]
fn threads_pulse_reaches_only_present_waiters() {
    let rig = Rig::new();
    let e = rig.with(|c| c.create_event(true, false));
    let hits = Arc::new(AtomicU64::new(0));
    let mut ts = Vec::new();
    for i in 0..4u32 {
        let (rig, hits) = (rig.clone(), hits.clone());
        ts.push(std::thread::spawn(move || {
            for _ in 0..200 {
                if rig.wait(&[e], false, i + 1, None, Some(Duration::from_millis(2))).is_some() {
                    hits.fetch_add(1, Ordering::Relaxed);
                }
            }
        }));
    }
    let mut woken_total = 0u64;
    let mut seen: HashMap<u64, ()> = HashMap::new();
    let t0 = Instant::now();
    while t0.elapsed() < Duration::from_millis(500) {
        let (prev, woken) = rig.with(|c| c.event_pulse(e).unwrap());
        assert!(!prev, "the event is never left signaled");
        for w in &woken {
            assert!(seen.insert(*w, ()).is_none(), "a waiter woken twice");
        }
        woken_total += woken.len() as u64;
        std::thread::sleep(Duration::from_micros(300));
    }
    for t in ts {
        t.join().unwrap();
    }
    assert_eq!(hits.load(Ordering::Relaxed), woken_total, "every hit is a pulse's waiter, every such waiter a hit");
}

// w31-q: magic2's rule for /proc/self/fd/N/rest
#[test]
fn magic2_split_own_fd() {
    use crate::magic2::split_own_fd as s;
    assert_eq!(s(b"/proc/self/fd/22/from-host/bin/x", 7), Some((22, &b"from-host/bin/x"[..])));
    assert_eq!(s(b"/proc/thread-self/fd/3/a", 7), Some((3, &b"a"[..])));
    assert_eq!(s(b"/proc/7/fd/3/a", 7), Some((3, &b"a"[..])));
    assert_eq!(s(b"/proc/self/fd/3//a", 7), Some((3, &b"a"[..])));
    // another process, no rest, dot names, odd numbers: the ordinary path
    assert_eq!(s(b"/proc/8/fd/3/a", 7), None);
    assert_eq!(s(b"/proc/self/fd/3", 7), None);
    assert_eq!(s(b"/proc/self/fd/3/", 7), None);
    assert_eq!(s(b"/proc/self/fd/3/..", 7), None);
    assert_eq!(s(b"/proc/self/fd/3/../x", 7), None);
    assert_eq!(s(b"/proc/self/fd/3/./x", 7), None);
    assert_eq!(s(b"/proc/self/fd/03/x", 7), None);
    assert_eq!(s(b"/proc/self/fd/x/y", 7), None);
    assert_eq!(s(b"/proc/self/cwd/x", 7), None);
    assert_eq!(s(b"/tmp/self/fd/3/x", 7), None);
    assert_eq!(s(b"proc/self/fd/3/x", 7), None);
    assert_eq!(s(b"/proc/self/fd/99999999999/x", 7), None);
}

// w31-q: magic2's *at forms (the path slots the rule rewrites)
#[test]
fn magic2_at_form() {
    use crate::magic2::{at_form, NUMBERS};
    const AT: u64 = -100i64 as u64;
    assert_eq!(at_form(82, [1, 2, 0, 0, 0, 0]), Some((316, [AT, 1, AT, 2, 0, 0], &[(0usize, 1usize), (2, 3)][..])));
    assert_eq!(at_form(88, [9, 2, 0, 0, 0, 0]), Some((266, [9, AT, 2, 0, 0, 0], &[(1usize, 2usize)][..])));
    assert_eq!(at_form(84, [5, 0, 0, 0, 0, 0]), Some((263, [AT, 5, 0x200, 0, 0, 0], &[(0usize, 1usize)][..])));
    assert_eq!(at_form(133, [5, 0o10600, 0, 0, 0, 0]).map(|f| f.0), Some(259));
    assert_eq!(at_form(265, [3, 4, 5, 6, 0x400, 0]).map(|f| f.1), Some([3, 4, 5, 6, 0x400, 0]));
    for n in NUMBERS {
        assert!(at_form(n, [0; 6]).is_some(), "{n}");
    }
    assert_eq!(at_form(2, [0; 6]), None);
}
