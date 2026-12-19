//! # A spin lock whose waiters give up the kernel lock (wave 18, group 18-D)
//!
//! [`YieldLock`] guards the per-process state a task may hold while it waits for the disk:
//! an address space (`Mm`), a descriptor table (`FdTable`), an open file description
//! (`OpenFile`) and a cached file's page list. A plain spin lock taken under the kernel lock
//! (`arch::smp::bkl_enter`) by a second task, while its holder waited outside the kernel
//! lock for a driver call, spun with the kernel lock held: the holder could never take the
//! kernel lock back to finish (the machine hung, 17-E). The scheduler's hand-off exclusion
//! kept every other task out of the kernel during such calls for that reason
//! (docs/handoff-exclusion.md).
//!
//! A contended [`YieldLock::lock`] spins briefly (a holder in a lock-free path lets go within
//! microseconds), then, when the caller holds the kernel lock as a task, it waits the way
//! `ipc::service::hold_window` waits for a window: the kernel lock given up, interrupts on, as
//! a preemption point, yielding the CPU and then sleeping briefly between looks. Callers
//! without the kernel lock (the lock-free copies of `crate::lx`), interrupt handlers and code
//! under the scheduler's lock spin as before.
//!
//! The lock word is the holder's task id plus one (0: free), so a fault handler can tell its
//! own task's lock (a recursive fault) from another thread's ([`YieldLock::held_by_me`]).
//!
//! Waiting gives up the kernel lock in the middle of kernel code: a caller must not hold a
//! plain spin lock that other kernel code takes, and must not rely on the kernel lock to
//! keep state it looked at before the call unchanged.

use core::cell::UnsafeCell;
use core::ops::{Deref, DerefMut};
use core::sync::atomic::{AtomicU64, Ordering};

/// Contended acquisitions (diagnostics: `linux prof`'s lock line, the task dump).
pub static CONTENDED: AtomicU64 = AtomicU64::new(0);
/// Contended acquisitions that waited outside the kernel lock.
pub static WAITED: AtomicU64 = AtomicU64::new(0);
/// Spins before a waiter gives up the kernel lock.
const SPINS: u32 = 4096;

/// A mutual-exclusion lock whose contended waiters give up the kernel lock (see the module).
pub struct YieldLock<T: ?Sized> {
    /// Holder's task id + 1; 0 when free.
    owner: AtomicU64,
    data: UnsafeCell<T>,
}

unsafe impl<T: ?Sized + Send> Send for YieldLock<T> {}
unsafe impl<T: ?Sized + Send> Sync for YieldLock<T> {}

/// Access to a [`YieldLock`]'s value; the lock is released when it is dropped.
pub struct YieldGuard<'a, T: ?Sized + 'a> {
    lock: &'a YieldLock<T>,
}

unsafe impl<T: ?Sized + Sync> Sync for YieldGuard<'_, T> {}

/// The calling task's lock word (its id + 1).
#[cfg(target_os = "uefi")]
#[inline]
fn me() -> u64 {
    crate::task::CURRENT_TID.load(Ordering::Relaxed) + 1
}

/// Host builds: one task per test thread.
#[cfg(not(target_os = "uefi"))]
#[inline]
fn me() -> u64 {
    1
}

impl<T> YieldLock<T> {
    /// A free lock holding `data`.
    pub const fn new(data: T) -> Self {
        Self { owner: AtomicU64::new(0), data: UnsafeCell::new(data) }
    }

    /// The value, the lock consumed.
    pub fn into_inner(self) -> T {
        self.data.into_inner()
    }
}

impl<T: ?Sized> YieldLock<T> {
    /// Takes the lock, waiting for it if another task holds it (see the module).
    #[inline]
    pub fn lock(&self) -> YieldGuard<'_, T> {
        let me = me();
        if self.owner.compare_exchange(0, me, Ordering::Acquire, Ordering::Relaxed).is_ok() {
            return YieldGuard { lock: self };
        }
        self.lock_slow(me)
    }

    #[cold]
    fn lock_slow(&self, me: u64) -> YieldGuard<'_, T> {
        CONTENDED.fetch_add(1, Ordering::Relaxed);
        let mut waited = false;
        loop {
            for _ in 0..SPINS {
                if self.owner.load(Ordering::Relaxed) == 0 && self.owner.compare_exchange(0, me, Ordering::Acquire, Ordering::Relaxed).is_ok() {
                    return YieldGuard { lock: self };
                }
                relax();
            }
            if may_wait() {
                if !waited {
                    waited = true;
                    WAITED.fetch_add(1, Ordering::Relaxed);
                }
                wait_outside(&|| self.owner.load(Ordering::Relaxed) != 0);
            }
        }
    }

    /// Takes the lock if it is free.
    #[inline]
    pub fn try_lock(&self) -> Option<YieldGuard<'_, T>> {
        if self.owner.compare_exchange(0, me(), Ordering::Acquire, Ordering::Relaxed).is_ok() {
            Some(YieldGuard { lock: self })
        } else {
            None
        }
    }

    /// Whether some task holds the lock.
    #[inline]
    pub fn is_locked(&self) -> bool {
        self.owner.load(Ordering::Relaxed) != 0
    }

    /// Whether the calling task holds the lock.
    #[inline]
    pub fn held_by_me(&self) -> bool {
        self.owner.load(Ordering::Relaxed) == me()
    }

    /// The holder's task id (`None`: free), for diagnostics.
    pub fn holder(&self) -> Option<u64> {
        match self.owner.load(Ordering::Relaxed) {
            0 => None,
            o => Some(o - 1),
        }
    }

    /// The value, through exclusive access to the lock itself.
    pub fn get_mut(&mut self) -> &mut T {
        self.data.get_mut()
    }
}

impl<T: Default> Default for YieldLock<T> {
    fn default() -> Self {
        Self::new(T::default())
    }
}

impl<T: ?Sized + core::fmt::Debug> core::fmt::Debug for YieldLock<T> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self.try_lock() {
            Some(g) => f.debug_struct("YieldLock").field("data", &&*g).finish(),
            None => f.write_str("YieldLock { <locked> }"),
        }
    }
}

impl<T: ?Sized> Deref for YieldGuard<'_, T> {
    type Target = T;
    #[inline]
    fn deref(&self) -> &T {
        unsafe { &*self.lock.data.get() }
    }
}

impl<T: ?Sized> DerefMut for YieldGuard<'_, T> {
    #[inline]
    fn deref_mut(&mut self) -> &mut T {
        unsafe { &mut *self.lock.data.get() }
    }
}

impl<T: ?Sized> Drop for YieldGuard<'_, T> {
    #[inline]
    fn drop(&mut self) {
        self.lock.owner.store(0, Ordering::Release);
    }
}

/// One step of a spin wait.
#[inline]
fn relax() {
    #[cfg(target_os = "uefi")]
    crate::arch::smp::serve_tlb();
    core::hint::spin_loop();
}

/// Whether a contended caller may wait outside the kernel lock: a task (multitasking on)
/// holding the kernel lock, not inside the scheduler's lock.
#[cfg(target_os = "uefi")]
fn may_wait() -> bool {
    crate::task::is_active() && crate::arch::smp::bkl_held() && !crate::task::SCHEDULER.is_locked()
}

#[cfg(not(target_os = "uefi"))]
fn may_wait() -> bool {
    false
}

/// Waits while `busy()` holds, with the kernel lock given up and interrupts on, as a
/// preemption point: the CPU is yielded for a while, then the task sleeps 100 us at a time
/// (as `ipc::service::hold_window` waits). Returns holding the kernel lock again.
#[cfg(target_os = "uefi")]
pub fn wait_outside(busy: &dyn Fn() -> bool) {
    crate::arch::smp::bkl_exit();
    crate::task::preemptible(|| {
        let was = x86_64::instructions::interrupts::are_enabled();
        x86_64::instructions::interrupts::enable();
        let mut looks = 0u32;
        while busy() {
            looks += 1;
            if looks < 256 {
                crate::task::yield_now();
            } else {
                crate::task::sleep_until_ns(crate::arch::pit::now_ns() + 100_000);
            }
            // Resumed after a switch, the CPU holds the kernel lock: not while waiting
            crate::arch::smp::bkl_exit();
        }
        if !was {
            x86_64::instructions::interrupts::disable();
        }
    });
    crate::arch::smp::bkl_enter();
}

#[cfg(not(target_os = "uefi"))]
pub fn wait_outside(busy: &dyn Fn() -> bool) {
    while busy() {
        core::hint::spin_loop();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lock_try_and_holder() {
        let l = YieldLock::new(5u32);
        assert!(!l.is_locked());
        {
            let mut g = l.lock();
            *g += 1;
            assert!(l.is_locked());
            assert!(l.held_by_me());
            assert_eq!(l.holder(), Some(0));
            assert!(l.try_lock().is_none());
        }
        assert!(!l.is_locked());
        assert_eq!(*l.try_lock().unwrap(), 6);
        assert_eq!(l.into_inner(), 6);
    }
}
