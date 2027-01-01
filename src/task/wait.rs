//! # Task Subsystem: Event Wait Queues
//!
//! Lets a task sleep until an event source (a pipe, socket, terminal or device interrupt)
//! wakes it, instead of re-checking every timer tick.
//!
//! ## Architectural Role & Design Rationale
//!
//! The waiting protocol avoids lost wakeups without holding locks across the sleep:
//!
//! 1. register the current task on every queue it depends on (`WaitQueue::register`);
//! 2. check the condition (and pending signals) and return if satisfied;
//! 3. sleep with [`wait`], optionally until a deadline;
//! 4. repeat (waking removes the task from the queue).
//!
//! A wakeup that lands between steps 1 and 3 marks the task, so step 3 returns at once.
//!
//! Wakeups may come from interrupt handlers, which must not take the scheduler lock (the
//! interrupted code may hold it). `WaitQueue::wake_all` therefore records woken tasks in
//! a fixed lock-free ring that the scheduler drains on its next pass (or right away when its
//! lock is free).
//!
//! ## Key Types & Interfaces
//!
//! - `WaitQueue`: Interrupt-safe queue of task IDs waiting on a single event source.
//! - `QueueRef`: Either a `'static` or `Arc`-shared reference to a `WaitQueue`.
//! - `WaitSet` & `Deadline`: Multi-queue and timer-deadline aggregator for `poll`/`select`/`epoll`.
//! - [`wait`], `wake_process_deferred`, `wakes_pending`: Core event-sleep and deferred-wakeup entry points.
//!
//! ## Hardware & Dependency Context
//!
//! - **Interrupt Safety**: Disables CPU interrupts briefly (`without_interrupts`) when mutating
//!   a queue's waiter vector and posts wakeups to the lock-free `PENDING` atomic ring.
//! - **Timers**: Consults [`crate::arch::pit::ticks`] for deadline expiration.

use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use spin::Mutex;

use super::SCHEDULER;

/// Woken task ids (+1; 0 = empty slot) not yet applied by the scheduler.
static PENDING: [AtomicU64; 64] = [const { AtomicU64::new(0) }; 64];
/// The ring overflowed: wake every task in an event wait (each re-checks its condition).
static OVERFLOW: AtomicBool = AtomicBool::new(false);

/// Enqueues `id` into the lock-free `PENDING` wakeup ring, setting `OVERFLOW` if all slots are full.
///
/// # Arguments
///
/// * `id` - 64-bit task ID (or task ID bitwise-ORed with `PROCESS_WAKE`).
fn defer_wake(id: u64) {
    crate::compat::linux::prof::wake_requested(id);
    for slot in PENDING.iter() {
        if slot.compare_exchange(0, id + 1, Ordering::AcqRel, Ordering::Relaxed).is_ok() {
            return;
        }
    }
    OVERFLOW.store(true, Ordering::Release);
}

/// Marks a whole-process wakeup (a signal arrived) in the ring.
const PROCESS_WAKE: u64 = 1 << 62;

/// Wakes every thread of process `tgid` (as for a newly pending signal) without taking
/// the scheduler lock, for code that may run under it (task exit paths).
///
/// # Arguments
///
/// * `tgid` - Thread Group ID (process ID) to wake.
pub fn wake_process_deferred(tgid: u64) {
    defer_wake(tgid | PROCESS_WAKE);
    flush();
}

// wave16 GK begin
/// The calling task's next event wait returns at once instead of sleeping (its caller then
/// checks its condition again): the task's own wakeup mark, set under the scheduler lock
/// (not through the wakeup ring, whose overflow wakes only sleeping tasks). For a check
/// that could not be made because a lock was busy (`compat::linux::proc::signal_pending`):
/// a wakeup that arrived just before it was taken by the task's previous wait, so sleeping
/// now could sleep for ever (a `SIGKILL` to a child in `pause()` was lost this way: cgdeleg
/// timed out in the IOMMU suite now and then). A mark no wait takes only makes a later
/// wait return once early, which every waiter allows (it checks its condition again).
pub fn recheck_current() {
    crate::task::with_current_task_mut(|t| t.wake_pending = true);
}
// wave16 GK end

/// True if wakeups are waiting for the scheduler (the idle loop then reschedules).
///
/// # Returns
///
/// `true` if deferred wakeups exist in the pending ring or overflow occurred.
pub fn wakes_pending() -> bool {
    OVERFLOW.load(Ordering::Acquire) || PENDING.iter().any(|s| s.load(Ordering::Acquire) != 0)
}

/// Takes the recorded wakeups: calls `wake(id, whole_process)` for each, and returns
/// whether the ring overflowed (every waiting task must then be woken).
///
/// # Arguments
///
/// * `wake` - Closure invoked with `(id, whole_process)` for each pending wakeup slot.
///
/// # Returns
///
/// `true` if ring overflowed requiring a global sweep, `false` otherwise.
pub(super) fn drain(mut wake: impl FnMut(u64, bool)) -> bool {
    for slot in PENDING.iter() {
        let v = slot.swap(0, Ordering::AcqRel);
        if v != 0 {
            let v = v - 1;
            wake(v & !PROCESS_WAKE, v & PROCESS_WAKE != 0);
        }
    }
    OVERFLOW.swap(false, Ordering::AcqRel)
}

/// Applies recorded wakeups now if the scheduler lock is free (it is otherwise applied by
/// the lock holder's next scheduling pass).
fn flush() {
    if let Some(mut sched) = SCHEDULER.try_lock() {
        sched.apply_wakes();
    }
}

/// Tasks waiting for one event source. Usable from interrupt handlers.
pub struct WaitQueue {
    /// Interrupt-safe spinlock-protected list of waiting task IDs.
    waiters: Mutex<Vec<u64>>,
    /// How many times [`wake_all`](Self::wake_all) ran, waiters or not: the owner's state
    /// changes as an edge-triggered `epoll` watch sees them (Linux reports such a watch
    /// again after each wakeup of its file).
    wakes: core::sync::atomic::AtomicU64,
}

impl WaitQueue {
    /// Creates an empty `WaitQueue`.
    pub const fn new() -> Self {
        Self { waiters: Mutex::new(Vec::new()), wakes: core::sync::atomic::AtomicU64::new(0) }
    }

    /// How many times [`wake_all`](Self::wake_all) has run.
    pub fn wakes(&self) -> u64 {
        self.wakes.load(core::sync::atomic::Ordering::Acquire)
    }

    /// Creates a new `WaitQueue` wrapped in an [`Arc`].
    ///
    /// # Returns
    ///
    /// An [`Arc<WaitQueue>`] reference.
    pub fn new_shared() -> Arc<Self> {
        Arc::new(Self::new())
    }

    /// Adds the current task (once). Call before checking the condition being waited for.
    pub fn register(&self) {
        self.register_id(SCHEDULER.lock().current_task_id().0);
    }

    /// Registers task `id` in the waiter list with interrupts disabled if not already present.
    ///
    /// # Arguments
    ///
    /// * `id` - 64-bit Task ID to register.
    fn register_id(&self, id: u64) {
        x86_64::instructions::interrupts::without_interrupts(|| {
            let mut w = self.waiters.lock();
            if !w.contains(&id) {
                w.push(id);
            }
        });
    }

    /// Removes the current task (when it stops waiting without being woken).
    pub fn unregister(&self) {
        let id = SCHEDULER.lock().current_task_id().0;
        x86_64::instructions::interrupts::without_interrupts(|| self.waiters.lock().retain(|&w| w != id));
    }

    /// Wakes every registered task. Never allocates or blocks; safe in interrupt handlers.
    pub fn wake_all(&self) {
        self.wakes.fetch_add(1, core::sync::atomic::Ordering::AcqRel);
        let any = x86_64::instructions::interrupts::without_interrupts(|| {
            let mut w = self.waiters.lock();
            let any = !w.is_empty();
            for id in w.drain(..) {
                defer_wake(id);
            }
            any
        });
        if any {
            flush();
            crate::arch::smp::kick_idle();
        }
    }
}

/// A queue a waiter depends on: a static one (the terminal) or one owned by an object.
#[derive(Clone)]
pub enum QueueRef {
    /// Reference to a global static `WaitQueue`.
    Static(&'static WaitQueue),
    /// Reference-counted handle to a dynamically allocated `WaitQueue`.
    Shared(Arc<WaitQueue>),
}

impl core::ops::Deref for QueueRef {
    type Target = WaitQueue;
    /// Dereferences this wrapper to the underlying [`WaitQueue`].
    ///
    /// # Returns
    ///
    /// Reference to the underlying [`WaitQueue`].
    fn deref(&self) -> &WaitQueue {
        match self {
            QueueRef::Static(q) => q,
            QueueRef::Shared(q) => q,
        }
    }
}

/// The queues one blocking call (`poll`, `select`, a socket read...) waits on.
///
/// `polled` is set when some object has no queue: its readiness can change unannounced,
/// so the waiter re-checks every tick, as before event-driven waiting existed.
pub struct WaitSet {
    /// Event wait queues registered in this set.
    queues: Vec<QueueRef>,
    /// True if at least one monitored resource lacks an event queue and requires per-tick polling.
    pub polled: bool,
    /// Objects that become ready at a time (timers): the wait ends at the earliest.
    deadlines: Vec<Arc<dyn Deadline>>,
}

/// Something that becomes ready at a known timer tick (a `timerfd`).
pub trait Deadline: Send + Sync {
    /// The tick at which it next becomes ready, if armed.
    ///
    /// # Returns
    ///
    /// `Some(u64)` timer tick deadline, or `None` if disarmed.
    fn next_tick(&self) -> Option<u64>;

    /// The exact time (nanoseconds since boot) it next becomes ready, when it knows one
    /// finer than a tick.
    fn next_ns(&self) -> Option<u64> {
        None
    }
}

impl WaitSet {
    /// Creates an empty `WaitSet` with no queues or deadlines.
    ///
    /// # Returns
    ///
    /// An empty [`WaitSet`].
    pub fn new() -> Self {
        Self { queues: Vec::new(), polled: false, deadlines: Vec::new() }
    }

    /// Adds a `QueueRef` to the set of queues this wait depends on.
    ///
    /// # Arguments
    ///
    /// * `q` - Queue reference to add.
    pub fn add(&mut self, q: QueueRef) {
        self.queues.push(q);
    }

    /// Also ends waits when `d` becomes ready (checked each time the set sleeps).
    ///
    /// # Arguments
    ///
    /// * `d` - Shared dynamic trait object implementing [`Deadline`].
    pub fn add_deadline(&mut self, d: Arc<dyn Deadline>) {
        self.deadlines.push(d);
    }

    /// Registers the current task on every queue (repeat before each condition check).
    pub fn register(&self) {
        if self.queues.is_empty() {
            return;
        }
        let id = SCHEDULER.lock().current_task_id().0;
        for q in &self.queues {
            q.register_id(id);
        }
    }

    /// Sleeps until a queue is woken, a signal arrives, or tick `deadline` passes.
    ///
    /// # Arguments
    ///
    /// * `deadline` - Optional maximum timer tick to sleep until.
    pub fn wait(&self, deadline: Option<u64>) {
        // A deadline that knows its exact time (a timerfd): wait precisely
        if self.deadlines.iter().any(|d| d.next_ns().is_some()) {
            return self.wait_ns(deadline.map(|t| t * crate::arch::pit::tick_ns()));
        }
        let deadline = self.deadlines.iter().filter_map(|d| d.next_tick()).fold(deadline, |acc, t| Some(acc.map_or(t, |a| a.min(t))));
        let deadline = if self.polled {
            let next = crate::arch::pit::ticks() + 1;
            Some(deadline.map_or(next, |d| d.min(next)))
        } else {
            deadline
        };
        wait(deadline);
    }
}

impl WaitSet {
    /// As [`WaitSet::wait`], with a deadline in nanoseconds since boot (to within a
    /// fraction of a millisecond).
    pub fn wait_ns(&self, deadline_ns: Option<u64>) {
        wait_ns(self.deadline_ns(deadline_ns));
    }

    /// w31-q: as [`Self::wait_ns`], for a wait that holds things on its stack (descriptors,
    /// a waiter entry that wakers would satisfy): killed (retired) while asleep, the task is
    /// woken to unwind, as a forwarded call's wait is, instead of dying where it sits. The
    /// caller checks [`super::current_retired`] after each sleep.
    pub fn wait_ns_unwinding(&self, deadline_ns: Option<u64>) {
        wait_ns_unwinding(self.deadline_ns(deadline_ns));
    }

    /// The nearest of `deadline_ns` and this set's deadlines (and the next tick if polled).
    fn deadline_ns(&self, deadline_ns: Option<u64>) -> Option<u64> {
        let tick_ns = crate::arch::pit::tick_ns();
        let mut deadline = deadline_ns;
        for d in &self.deadlines {
            if let Some(t) = d.next_ns().or_else(|| d.next_tick().map(|t| t * tick_ns)) {
                deadline = Some(deadline.map_or(t, |a| a.min(t)));
            }
        }
        if self.polled {
            let next = (crate::arch::pit::ticks() + 1) * tick_ns;
            deadline = Some(deadline.map_or(next, |d| d.min(next)));
        }
        deadline
    }
}

impl Drop for WaitSet {
    /// Automatically unregisters this task from all subscribed wait queues when dropped.
    fn drop(&mut self) {
        for q in &self.queues {
            q.unregister();
        }
    }
}

/// Sleeps the current task until a wait queue it registered on wakes it, a signal is
/// posted to its process, or tick `deadline` passes. Returns at once if a wakeup arrived
/// since the previous wait. Callers re-check their condition afterwards.
///
/// # Arguments
///
/// * `deadline` - Optional PIT tick deadline after which sleep terminates.
pub fn wait_ns(deadline_ns: Option<u64>) {
    if !super::is_active() || !crate::arch::pit::is_active() {
        crate::arch::pit::sleep_ticks(1);
        return;
    }
    if deadline_ns.map_or(false, |d| crate::arch::pit::now_ns() >= d) {
        return;
    }
    let sleeping = SCHEDULER.lock().event_wait_current_ns(deadline_ns);
    if sleeping {
        super::yield_now();
    }
}

/// w31-q: [`wait_ns`] for a task that must unwind when it is killed while asleep
/// ([`WaitSet::wait_ns_unwinding`]): marked as the scheduler's `lx_wait` in the same lock
/// as it blocks, so `retire_task` wakes it instead of setting it dead; retired already, it
/// does not sleep.
pub fn wait_ns_unwinding(deadline_ns: Option<u64>) {
    if !super::is_active() || !crate::arch::pit::is_active() {
        crate::arch::pit::sleep_ticks(1);
        return;
    }
    if deadline_ns.map_or(false, |d| crate::arch::pit::now_ns() >= d) {
        return;
    }
    let sleeping = {
        let mut s = SCHEDULER.lock();
        s.event_wait_current_ns(deadline_ns)
            && s.current_task_mut(|t| {
                t.lx_wait = !t.retired;
                if t.retired {
                    t.state = super::TaskState::Running;
                    t.event_wait = false;
                }
                !t.retired
            })
            .unwrap_or(false)
    };
    if sleeping {
        super::yield_now();
    }
}

/// Sleeps the current task until a wait queue it registered on wakes it, a signal is
/// posted to its process, or tick `deadline` passes (see [`wait_ns`] for a precise one).
pub fn wait(deadline: Option<u64>) {
    if !super::is_active() || !crate::arch::pit::is_active() {
        crate::arch::pit::sleep_ticks(1);
        return;
    }
    if deadline.map_or(false, |d| crate::arch::pit::ticks() >= d) {
        return;
    }
    let sleeping = SCHEDULER.lock().event_wait_current(deadline);
    if sleeping {
        super::yield_now();
    }
}
