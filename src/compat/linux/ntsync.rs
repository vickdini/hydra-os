// w31-q begin (the whole file)
//! # `/dev/ntsync`: NT synchronization objects for Wine and Proton (Steam stage S4)
//!
//! Character device 10:125 (Linux's is a misc device with a dynamic minor; the number is
//! not part of the interface), mode 0666 as Linux makes it. Written from Linux's uAPI
//! header `linux/ntsync.h` and `Documentation/userspace-api/ntsync.rst`, not from the
//! Linux driver. The object semantics are [`super::ntsync_core`]; this file is the glue:
//!
//! - Each open of the device is one instance (Wine: one per wineserver, that is per
//!   prefix). `NTSYNC_IOC_CREATE_SEM`/`_MUTEX`/`_EVENT` on it return a new descriptor for
//!   the object (close-on-exec); the object goes away with its last descriptor (they are
//!   shared by `dup`, `fork` and `SCM_RIGHTS` like any device file: wineserver hands them
//!   to its clients that way).
//! - The object ioctls (`SEM_RELEASE`, `MUTEX_UNLOCK`, `MUTEX_KILL`, `EVENT_SET`/`RESET`/
//!   `PULSE`, the `*_READ`s) go on the object's descriptor; `EINVAL` on an object of
//!   another kind, `ENOTTY` for an unknown request.
//! - `NTSYNC_IOC_WAIT_ANY`/`WAIT_ALL` go on the device's descriptor with an array of
//!   object descriptors (all of this instance, else `EINVAL`), an absolute timeout in ns
//!   on `CLOCK_MONOTONIC` (`CLOCK_REALTIME` with `NTSYNC_WAIT_REALTIME`; `u64::MAX`:
//!   none), a mutex owner id and an optional alert event. The waiter sleeps on a queue of
//!   its own, which the signaling thread wakes after it has already given the waiter its
//!   objects ([`super::ntsync_core`]), so a wake costs one thread, not all of the prefix's.
//!   A signal ends the wait with `ERESTARTSYS` (restarted under `SA_RESTART`, `EINTR`
//!   otherwise, as Linux), unless the waiter was satisfied first: then it has the objects
//!   and succeeds.
//!
//! Mutex abandonment is not detected here (as on Linux): wineserver reports a dead
//! thread's mutexes with `NTSYNC_IOC_MUTEX_KILL`.

use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU64, Ordering};
use spin::Mutex;

use super::chardev::CharDevice;
use super::ntsync_core::{Begin, Core, ObjId, Outcome, WaitId, MAX_WAIT_COUNT};
use super::vfs::{copy_in, copy_out};
use crate::task::wait::{QueueRef, WaitQueue, WaitSet};

/// The minor number (misc major 10).
pub const MINOR: u64 = 125;
/// The device number.
pub const RDEV: u64 = super::chardev::makedev(10, MINOR);

const EINVAL: i64 = -22;
const ENOTTY: i64 = -25;
const EMFILE: i64 = -24;
const ETIMEDOUT: i64 = -110;
const EOWNERDEAD: i64 = -130;

// The requests (`_IOW`/`_IOR`/`_IOWR` of type 'N').
const IOC_CREATE_SEM: u32 = 0x4008_4E80;
const IOC_SEM_RELEASE: u32 = 0xC004_4E81;
const IOC_WAIT_ANY: u32 = 0xC028_4E82;
const IOC_WAIT_ALL: u32 = 0xC028_4E83;
const IOC_CREATE_MUTEX: u32 = 0x4008_4E84;
const IOC_MUTEX_UNLOCK: u32 = 0xC008_4E85;
const IOC_MUTEX_KILL: u32 = 0x4004_4E86;
const IOC_CREATE_EVENT: u32 = 0x4008_4E87;
const IOC_EVENT_SET: u32 = 0x8004_4E88;
const IOC_EVENT_RESET: u32 = 0x8004_4E89;
const IOC_EVENT_PULSE: u32 = 0x8004_4E8A;
const IOC_SEM_READ: u32 = 0x8008_4E8B;
const IOC_MUTEX_READ: u32 = 0x8008_4E8C;
const IOC_EVENT_READ: u32 = 0x8008_4E8D;

/// `NTSYNC_WAIT_REALTIME`.
const WAIT_REALTIME: u32 = 1;

static NEXT_INSTANCE: AtomicU64 = AtomicU64::new(1);
/// Waits made and waits that slept (`/proc`-less counters for the tests' logs).
static WAITS: AtomicU64 = AtomicU64::new(0);
static SLEPT: AtomicU64 = AtomicU64::new(0);

/// (waits, of which slept) since boot.
pub fn counters() -> (u64, u64) {
    (WAITS.load(Ordering::Relaxed), SLEPT.load(Ordering::Relaxed))
}

struct State {
    core: Core,
    /// The sleeping waiters' own queues.
    queues: BTreeMap<WaitId, Arc<WaitQueue>>,
}

/// One open of `/dev/ntsync`.
struct Instance {
    id: u64,
    /// The process that opened it (for the log line).
    pid: u64,
    /// Waits made on it, and of those the ones that slept.
    waits: AtomicU64,
    slept: AtomicU64,
    st: Mutex<State>,
}

impl Drop for Instance {
    /// Its device descriptor and every object's are closed: one line for the logs (the
    /// NUC test plan looks for it to see that a Wine prefix used ntsync).
    fn drop(&mut self) {
        crate::kprintln!("[ntsync] instance {} (pid {}) closed: {} waits, {} slept", self.id, self.pid, self.waits.load(Ordering::Relaxed), self.slept.load(Ordering::Relaxed));
    }
}

impl Instance {
    /// Wakes the threads of `woken` (the lock is no longer held).
    fn wake(&self, woken: Vec<WaitId>) {
        if woken.is_empty() {
            return;
        }
        let qs: Vec<Arc<WaitQueue>> = {
            let st = self.st.lock();
            woken.iter().filter_map(|w| st.queues.get(w).cloned()).collect()
        };
        for q in qs {
            q.wake_all();
        }
    }
}

/// The device's descriptor.
struct DevFile(Arc<Instance>);

/// An object's descriptor.
struct ObjFile {
    inst: Arc<Instance>,
    id: ObjId,
}

impl Drop for ObjFile {
    fn drop(&mut self) {
        self.inst.st.lock().core.destroy(self.id);
    }
}

/// Opens the device: a new instance.
pub fn open(_flags: u32) -> Result<Arc<dyn CharDevice>, i64> {
    let pid = super::proc::current_ids().1;
    let id = NEXT_INSTANCE.fetch_add(1, Ordering::Relaxed);
    crate::kprintln!("[ntsync] instance {} opened by pid {}", id, pid);
    let inst = Arc::new(Instance { id, pid, waits: AtomicU64::new(0), slept: AtomicU64::new(0), st: Mutex::new(State { core: Core::new(), queues: BTreeMap::new() }) });
    Ok(Arc::new(DevFile(inst)))
}

fn u32_at(b: &[u8], o: usize) -> u32 {
    u32::from_le_bytes(b[o..o + 4].try_into().unwrap())
}

fn u64_at(b: &[u8], o: usize) -> u64 {
    u64::from_le_bytes(b[o..o + 8].try_into().unwrap())
}

fn errno(e: i32) -> i64 {
    -(e as i64)
}

/// Writes two `u32`s (a `struct ntsync_*_args`) to `arg`.
fn out2(arg: u64, a: u32, b: u32) -> Result<(), i64> {
    let mut v = [0u8; 8];
    v[..4].copy_from_slice(&a.to_le_bytes());
    v[4..].copy_from_slice(&b.to_le_bytes());
    copy_out(arg, &v)
}

impl DevFile {
    /// Installs a descriptor for new object `id` (made under the lock).
    fn install(&self, id: Result<ObjId, i32>) -> i64 {
        let id = match id {
            Ok(id) => id,
            Err(e) => return errno(e),
        };
        // the descriptor owns the object from here: dropping it (EMFILE) destroys it
        let dev: Arc<dyn CharDevice> = Arc::new(ObjFile { inst: self.0.clone(), id });
        crate::task::with_current_fds_mut(|fds| match fds.alloc_fd(crate::fs::FileDescriptor::Device(dev)) {
            Ok(fd) => {
                fds.set_cloexec(fd, true);
                fd as i64
            },
            Err(_) => EMFILE,
        })
    }

    /// This instance's object behind descriptor `fd`, with the descriptor's file held.
    fn resolve(&self, fd: u32) -> Result<(Arc<dyn CharDevice>, ObjId), i64> {
        let d = crate::task::with_current_fds_mut(|fds| match fds.get(fd as usize) {
            Some(crate::fs::FileDescriptor::Device(d)) => Some(d.clone()),
            _ => None,
        })
        .ok_or(EINVAL)?;
        match d.ntsync_obj() {
            Some((inst, id)) if inst == self.0.id => Ok((d, id)),
            _ => Err(EINVAL),
        }
    }

    fn wait(&self, arg: u64, all: bool) -> i64 {
        let a = match copy_in(arg, 40) {
            Ok(a) => a,
            Err(e) => return e,
        };
        let (timeout, objs_ptr, count) = (u64_at(&a, 0), u64_at(&a, 8), u32_at(&a, 16));
        let (flags, owner, alert_fd, pad) = (u32_at(&a, 24), u32_at(&a, 28), u32_at(&a, 32), u32_at(&a, 36));
        if flags & !WAIT_REALTIME != 0 || pad != 0 || count as usize > MAX_WAIT_COUNT {
            return EINVAL;
        }
        let fds = if count == 0 {
            Vec::new()
        } else {
            match copy_in(objs_ptr, count as usize * 4) {
                Ok(f) => f,
                Err(e) => return e,
            }
        };
        // the files stay held until the wait ends (a close meanwhile cannot destroy them)
        let mut held = Vec::with_capacity(count as usize + 1);
        let mut objs = Vec::with_capacity(count as usize);
        for i in 0..count as usize {
            match self.resolve(u32_at(&fds, i * 4)) {
                Ok((d, id)) => {
                    held.push(d);
                    objs.push(id);
                },
                Err(e) => return e,
            }
        }
        let alert = if alert_fd == 0 {
            None
        } else {
            match self.resolve(alert_fd) {
                Ok((d, id)) => {
                    held.push(d);
                    Some(id)
                },
                Err(e) => return e,
            }
        };
        let deadline = if timeout == u64::MAX {
            None
        } else if flags & WAIT_REALTIME != 0 {
            let now = crate::arch::pit::now_ns() as i128;
            let (rs, rns) = crate::arch::rtc::now();
            let offset = rs as i128 * 1_000_000_000 + rns as i128 - now;
            Some((timeout as i128 - offset).max(0) as u64)
        } else {
            Some(timeout)
        };
        WAITS.fetch_add(1, Ordering::Relaxed);
        self.0.waits.fetch_add(1, Ordering::Relaxed);
        let q = WaitQueue::new_shared();
        let begin = {
            let mut st = self.0.st.lock();
            let b = st.core.wait_begin(&objs, all, owner, alert);
            if let Ok(Begin::Wait(id)) = b {
                st.queues.insert(id, q.clone());
            }
            b
        };
        let id = match begin {
            Err(e) => return errno(e),
            Ok(Begin::Done(o)) => return finish(arg, o),
            Ok(Begin::Wait(id)) => id,
        };
        SLEPT.fetch_add(1, Ordering::Relaxed);
        self.0.slept.fetch_add(1, Ordering::Relaxed);
        let mut waits = WaitSet::new();
        waits.add(QueueRef::Shared(q));
        let r = loop {
            waits.register();
            // (w31-q review: killed while asleep, it is woken to leave the wait here, so
            // wakers no longer pick it and its descriptors in `held` are dropped)
            let interrupted = super::proc::signal_pending() || crate::task::current_retired();
            let timed_out = deadline.is_some_and(|d| crate::arch::pit::now_ns() >= d);
            {
                let mut st = self.0.st.lock();
                if let Some(o) = st.core.wait_poll(id) {
                    st.queues.remove(&id);
                    break Ok(o);
                }
                if interrupted || timed_out {
                    st.queues.remove(&id);
                    break match st.core.wait_cancel(id) {
                        Some(o) => Ok(o),
                        None if interrupted => Err(super::proc::ERESTARTSYS),
                        None => Err(ETIMEDOUT),
                    };
                }
            }
            waits.wait_ns_unwinding(deadline);
        };
        drop(held);
        match r {
            Ok(o) => finish(arg, o),
            Err(e) => e,
        }
    }
}

/// Writes a successful wait's index back (`EOWNERDEAD` if it took an abandoned mutex).
fn finish(arg: u64, o: Outcome) -> i64 {
    if let Err(e) = copy_out(arg + 20, &o.index.to_le_bytes()) {
        return e;
    }
    if o.abandoned { EOWNERDEAD } else { 0 }
}

impl CharDevice for DevFile {
    fn read(&self, _buf: &mut [u8]) -> i64 {
        EINVAL
    }

    fn ioctl(&self, cmd: u64, arg: u64) -> i64 {
        let two = || copy_in(arg, 8).map(|a| (u32_at(&a, 0), u32_at(&a, 4)));
        match cmd as u32 {
            IOC_CREATE_SEM => match two() {
                Ok((count, max)) => {
                    let id = self.0.st.lock().core.create_sem(count, max);
                    self.install(id)
                },
                Err(e) => e,
            },
            IOC_CREATE_MUTEX => match two() {
                Ok((owner, count)) => {
                    let id = self.0.st.lock().core.create_mutex(owner, count);
                    self.install(id)
                },
                Err(e) => e,
            },
            IOC_CREATE_EVENT => match two() {
                Ok((manual, signaled)) => {
                    let id = self.0.st.lock().core.create_event(manual != 0, signaled != 0);
                    self.install(Ok(id))
                },
                Err(e) => e,
            },
            IOC_WAIT_ANY => self.wait(arg, false),
            IOC_WAIT_ALL => self.wait(arg, true),
            _ => ENOTTY,
        }
    }

    fn poll_events(&self) -> u32 {
        0
    }

    fn add_wait_queues(&self, _waits: &mut WaitSet) {}

    fn rdev(&self) -> u64 {
        RDEV
    }

    fn path(&self) -> String {
        String::from("/dev/ntsync")
    }

    fn set_nonblock(&self, _on: bool) {}

    fn nonblock(&self) -> bool {
        false
    }
}

impl CharDevice for ObjFile {
    fn read(&self, _buf: &mut [u8]) -> i64 {
        EINVAL
    }

    fn ioctl(&self, cmd: u64, arg: u64) -> i64 {
        let id = self.id;
        let inst = &self.inst;
        let r: Result<i64, i64> = (|| match cmd as u32 {
            IOC_SEM_RELEASE => {
                let add = u32_at(&copy_in(arg, 4)?, 0);
                let r = inst.st.lock().core.sem_release(id, add);
                let (prev, woken) = r.map_err(errno)?;
                inst.wake(woken);
                copy_out(arg, &prev.to_le_bytes())?;
                Ok(0)
            },
            IOC_MUTEX_UNLOCK => {
                let owner = u32_at(&copy_in(arg, 8)?, 0);
                let r = inst.st.lock().core.mutex_unlock(id, owner);
                let (prev, woken) = r.map_err(errno)?;
                inst.wake(woken);
                out2(arg, owner, prev)?;
                Ok(0)
            },
            IOC_MUTEX_KILL => {
                let owner = u32_at(&copy_in(arg, 4)?, 0);
                let r = inst.st.lock().core.mutex_kill(id, owner);
                inst.wake(r.map_err(errno)?);
                Ok(0)
            },
            IOC_EVENT_SET | IOC_EVENT_PULSE => {
                let r = {
                    let mut st = inst.st.lock();
                    if cmd as u32 == IOC_EVENT_SET { st.core.event_set(id) } else { st.core.event_pulse(id) }
                };
                let (prev, woken) = r.map_err(errno)?;
                inst.wake(woken);
                copy_out(arg, &(prev as u32).to_le_bytes())?;
                Ok(0)
            },
            IOC_EVENT_RESET => {
                let prev = inst.st.lock().core.event_reset(id).map_err(errno)?;
                copy_out(arg, &(prev as u32).to_le_bytes())?;
                Ok(0)
            },
            IOC_SEM_READ => {
                let (count, max) = inst.st.lock().core.sem_read(id).map_err(errno)?;
                out2(arg, count, max)?;
                Ok(0)
            },
            IOC_MUTEX_READ => {
                let (owner, count, dead) = inst.st.lock().core.mutex_read(id).map_err(errno)?;
                if dead {
                    out2(arg, 0, 0)?;
                    return Err(EOWNERDEAD);
                }
                out2(arg, owner, count)?;
                Ok(0)
            },
            IOC_EVENT_READ => {
                let (manual, signaled) = inst.st.lock().core.event_read(id).map_err(errno)?;
                out2(arg, manual as u32, signaled as u32)?;
                Ok(0)
            },
            IOC_CREATE_SEM | IOC_CREATE_MUTEX | IOC_CREATE_EVENT | IOC_WAIT_ANY | IOC_WAIT_ALL => Err(EINVAL),
            _ => Err(ENOTTY),
        })();
        r.unwrap_or_else(|e| e)
    }

    fn poll_events(&self) -> u32 {
        0
    }

    fn add_wait_queues(&self, _waits: &mut WaitSet) {}

    fn rdev(&self) -> u64 {
        0
    }

    fn path(&self) -> String {
        String::from("anon_inode:ntsync")
    }

    fn set_nonblock(&self, _on: bool) {}

    fn nonblock(&self) -> bool {
        false
    }

    fn ntsync_obj(&self) -> Option<(u64, u32)> {
        Some((self.inst.id, self.id))
    }
}

// w31-q end
