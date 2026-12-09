//! # Workqueue threads for libdispatch's global queues (wave 15 stage 2 step 2, Group O;
//! wave15 GO)
//!
//! What XNU's `pthread_workqueue.c` does for a process, reduced to what libdispatch's global
//! queues use (`dispatch_async`, groups, `dispatch_apply`):
//!
//! - **`WQOPS_QUEUE_REQTHREADS`** (`_pthread_workqueue_addthreads`) adds thread requests, each
//!   with its priority (a QoS bucket: a hint, Hydra's scheduler has none). A parked worker of
//!   the process takes one; while there are more requests than parked workers, new workers
//!   are made, up to [`WQ_CONSTRAINED`] for plain requests and [`WQ_THREADS_MAX`] in all
//!   (overcommit requests may go past the first limit). Requests beyond that wait for a
//!   worker to come back.
//! - A **new worker** gets its own stack mapping as XNU lays it out (a guard page, 512 KiB of
//!   stack, the `pthread_s` at the top), its TSD in `%gs`, and starts at libpthread's
//!   `start_wqthread` with XNU's registers: `rdi` = its `pthread_s`, `rsi` = its port, `rdx` =
//!   the stack's lowest address, `rcx` = 0 (no kevents), `r8` = the upcall flags
//!   (`WQ_FLAG_THREAD_NEWSPI | TSD_BASE_SET | PRIO_QOS | qos`, `OVERCOMMIT`), `r9` = 0.
//! - **`WQOPS_THREAD_RETURN`** parks the worker. When a request comes, the call does not
//!   return to its caller: the worker starts over at `start_wqthread` on the same stack with
//!   `WQ_FLAG_THREAD_REUSE` ([`apply_restart`], after the dispatcher put the caller's
//!   registers back). A worker parked for [`IDLE_NS`] ends: it starts over with
//!   `nkevents = WORKQ_EXIT_THREAD_NKEVENT`, and libpthread's `pthread_exit` unmaps its stack.
//!   A signal for a parked worker is delivered, then the worker parks again (the call is
//!   restarted, never interrupted: libpthread treats a return as a bug).
//! - **Lifetime:** a process's workqueue goes when it ends or execs ([`on_exit`]); a fork's
//!   child starts without one, as on XNU.
//!
//! Not here: kevent and workloop threads (`WQ_FLAG_THREAD_KEVENT`/`WORKLOOP`, needed by
//! dispatch sources, timers and `dispatch_main`), the event manager thread, and QoS
//! scheduling.
//!
//! Locks: [`WQS`] and [`RESTART`] are leaves, taken with interrupts off: nothing else is
//! taken while either is held (thread creation, waits and wake-ups happen with both
//! released). [`on_exit`] may run under the scheduler's lock (the exit path), so nothing
//! here takes the scheduler's lock while holding them.

use alloc::collections::BTreeMap;
use alloc::sync::Arc;
use spin::Mutex;

use super::mac_layouts as ml;
use super::linux_call;
use crate::arch::syscall::SyscallFrame;
use crate::task::wait::WaitQueue;

const EINVAL: i64 = -22;
const ENOTSUP: i64 = -95;
/// Restart after a handler, whatever its `SA_RESTART` (Linux's `ERESTARTNOINTR`).
const ERESTARTNOINTR: i64 = -513;

use super::mac_workq_rules::*;

struct Workq {
    pool: Pool,
    /// Parked workers wait here.
    q: Arc<WaitQueue>,
    /// Threads that ended while workers were being made (a new worker can end before its
    /// maker notes it): such a worker is not noted.
    early_gone: alloc::vec::Vec<u64>,
}

/// Every process's workqueue (by process id).
static WQS: Mutex<BTreeMap<u64, Workq>> = Mutex::new(BTreeMap::new());

/// Registers a worker starts over with, by thread id, with its process id
/// ([`apply_restart`]; a process's entries go with it in [`on_exit`]).
static RESTART: Mutex<BTreeMap<u64, (u64, ml::ThreadStart)>> = Mutex::new(BTreeMap::new());

fn wqs<R>(f: impl FnOnce(&mut BTreeMap<u64, Workq>) -> R) -> R {
    x86_64::instructions::interrupts::without_interrupts(|| f(&mut WQS.lock()))
}

/// Process `pid` ended or exec'd: its workqueue goes.
pub fn on_exit(pid: u64) {
    let gone = wqs(|m| m.remove(&pid));
    x86_64::instructions::interrupts::without_interrupts(|| RESTART.lock().retain(|_, e| e.0 != pid));
    if let Some(w) = gone {
        w.q.wake_all();
    }
}

/// Thread `tid` of process `pid` ended, however (`bsdthread_terminate`, a signal, the
/// thread-exit path): a worker that ends so (not through the idle exit) is one worker less;
/// no start-over is left for its id. Leaf locks only: may run under the scheduler's lock.
pub fn thread_gone(pid: u64, tid: u64) {
    wqs(|m| {
        if let Some(w) = m.get_mut(&pid) {
            if w.pool.workers.contains_key(&tid) {
                w.pool.gone(tid);
            } else if (w.pool.threads as usize) > w.pool.workers.len() && w.early_gone.len() < 64 {
                // (workers are being made: this may be one not noted yet)
                w.early_gone.push(tid);
            }
        }
    });
    x86_64::instructions::interrupts::without_interrupts(|| {
        let mut r = RESTART.lock();
        if !r.is_empty() {
            r.remove(&tid);
        }
    });
}

/// `workq_kernreturn(options, item, affinity, prio)`.
pub fn workq_kernreturn(f: &SyscallFrame, a: [u64; 6]) -> i64 {
    let [op, item, n, prio, _, _] = a;
    match op {
        WQOPS_QUEUE_NEWSPISUPP | WQOPS_SET_EVENT_MANAGER_PRIORITY => 0,
        WQOPS_SHOULD_NARROW => 0, // (no: Hydra does not narrow)
        WQOPS_SETUP_DISPATCH => {
            // struct workq_dispatch_config: version, flags, serial-number and label offsets
            if item == 0 || n < 8 {
                return EINVAL;
            }
            0
        }
        WQOPS_QUEUE_REQTHREADS | WQOPS_QUEUE_REQTHREADS2 => request(f, n as i32, prio),
        WQOPS_THREAD_RETURN => thread_return(),
        WQOPS_THREAD_KEVENT_RETURN | WQOPS_THREAD_WORKLOOP_RETURN => EINVAL, // (no such workers)
        _ => {
            super::macos::note_missing(368, Some(op));
            ENOTSUP
        }
    }
}

/// `WQOPS_QUEUE_REQTHREADS(n, priority)`.
fn request(f: &SyscallFrame, n: i32, pp: u64) -> i64 {
    if n <= 0 {
        return EINVAL;
    }
    let (_, pid) = crate::compat::linux::proc::current_ids();
    let Some(reg) = super::mac_thread::registration(pid) else { return EINVAL };
    if reg.wqthread == 0 {
        return EINVAL;
    }
    let flags = upcall_flags(pp);
    let (make, q, wake) = wqs(|m| {
        let w = m.entry(pid).or_insert_with(|| Workq { pool: Pool::default(), q: WaitQueue::new_shared(), early_gone: alloc::vec::Vec::new() });
        let make = w.pool.request(n as u32, flags);
        (make, w.q.clone(), w.pool.idle > 0)
    });
    if wake {
        q.wake_all();
    }
    for i in 0..make {
        // (the request it serves is taken now: a parked worker may have taken them all)
        let Some(fl) = wqs(|m| m.get_mut(&pid).and_then(|w| w.pool.take())) else {
            wqs(|m| m.get_mut(&pid).map(|w| w.pool.unmade()));
            continue;
        };
        if let Err(e) = spawn(f, pid, &reg, fl) {
            // this request waits for a worker; the workers not made are not counted
            wqs(|m| {
                if let Some(w) = m.get_mut(&pid) {
                    w.pool.pending.push_front(fl);
                    for _ in i..make {
                        w.pool.unmade();
                    }
                }
            });
            crate::kprintln!("[persona] macOS process {}: no workqueue thread ({})", pid, e);
            break;
        }
    }
    0
}

/// Makes a worker serving a request with flags `fl`.
fn spawn(f: &SyscallFrame, pid: u64, reg: &ml::Registration, fl: u32) -> Result<(), i64> {
    let size = worker_alloc(reg.pthsize);
    // PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS
    let base = linux_call(9, [0, size, 3, 0x22, u64::MAX, 0]);
    if base < 0 {
        return Err(base);
    }
    let base = base as u64;
    // the guard page at the lowest address
    linux_call(10, [base, PAGE, 0, 0, 0, 0]);
    let s = worker_start(reg, base, fl, 0);
    match super::mac_thread::spawn_started(f, s) {
        Ok(tid) => {
            wqs(|m| {
                if let Some(w) = m.get_mut(&pid) {
                    if let Some(i) = w.early_gone.iter().position(|&t| t == tid) {
                        // it ended already: not a worker any more
                        w.early_gone.swap_remove(i);
                        w.pool.unmade();
                    } else {
                        w.pool.workers.insert(tid, base);
                    }
                    if w.pool.threads as usize == w.pool.workers.len() {
                        w.early_gone.clear();
                    }
                }
            });
            Ok(())
        }
        Err(e) => {
            linux_call(11, [base, size, 0, 0, 0, 0]);
            Err(e)
        }
    }
}

/// `WQOPS_THREAD_RETURN`: parks the calling worker until a request comes (it then starts
/// over, [`apply_restart`]) or it idled long enough (it starts over to end).
fn thread_return() -> i64 {
    let (tid, pid) = crate::compat::linux::proc::current_ids();
    let Some(reg) = super::mac_thread::registration(pid) else { return EINVAL };
    // A new worker can finish its first request before its maker (back from the clone)
    // has noted it: wait for that, briefly.
    let mut tries = 0u32;
    let (q, base) = loop {
        let found = wqs(|m| match m.get(&pid) {
            None => Err(()),
            Some(w) => Ok(w.pool.workers.get(&tid).map(|&b| (w.q.clone(), b))),
        });
        match found {
            Ok(Some(x)) => break x,
            Ok(None) if tries < 2000 => {
                tries += 1;
                crate::task::yield_now();
            }
            _ => return EINVAL, // not a worker
        }
    };
    let deadline = crate::arch::pit::now_ns().saturating_add(IDLE_NS);
    let mut parked = false;
    loop {
        q.register();
        // what to do, decided under the lock: Some(Some(flags)) work, Some(None) end, None wait
        let now = crate::arch::pit::now_ns();
        let step = wqs(|m| {
            let Some(w) = m.get_mut(&pid) else { return Some(None) };
            if let Some(fl) = w.pool.take() {
                if parked {
                    w.pool.idle -= 1;
                }
                return Some(Some(fl));
            }
            if now >= deadline {
                if parked {
                    w.pool.idle -= 1;
                }
                w.pool.gone(tid);
                return Some(None);
            }
            if !parked {
                w.pool.idle += 1;
                parked = true;
            }
            None
        });
        match step {
            Some(Some(fl)) => {
                q.unregister();
                set_restart(tid, pid, worker_start(&reg, base, fl | FLAG_REUSE, 0));
                return 0;
            }
            Some(None) => {
                q.unregister();
                set_restart(tid, pid, worker_start(&reg, base, FLAG_NEWSPI | FLAG_PRIO_QOS | QOS_LEGACY | FLAG_REUSE, EXIT_NKEVENT));
                return 0;
            }
            None => {}
        }
        if crate::compat::linux::proc::signal_pending() && crate::compat::linux::proc::deliverable_pending() {
            // delivered on the way out; the call is made again and parks again
            q.unregister();
            wqs(|m| {
                if let Some(w) = m.get_mut(&pid) {
                    w.pool.idle = w.pool.idle.saturating_sub(1);
                }
            });
            return ERESTARTNOINTR;
        }
        crate::task::wait::wait_ns(Some(deadline));
    }
}

fn set_restart(tid: u64, pid: u64, s: ml::ThreadStart) {
    x86_64::instructions::interrupts::without_interrupts(|| RESTART.lock().insert(tid, (pid, s)));
}

/// After a macOS call's result is in the frame: a worker given work (or told to end) leaves
/// `workq_kernreturn` at `start_wqthread` instead (its `%gs` is already its TSD).
pub fn apply_restart(frame: &mut SyscallFrame) {
    let (tid, pid) = crate::compat::linux::proc::current_ids();
    let Some((owner, s)) = x86_64::instructions::interrupts::without_interrupts(|| RESTART.lock().remove(&tid)) else { return };
    if owner != pid {
        return; // (another process's, left behind: never applied to this thread)
    }
    frame.rip = s.rip;
    frame.rsp = s.rsp;
    frame.rdi = s.rdi;
    frame.rsi = super::mach_traps::thread_port(tid) as u64;
    frame.rdx = s.rdx;
    frame.r10 = 0;
    frame.r8 = s.r8;
    frame.r9 = s.r9;
    frame.rax = 0;
    frame.rbp = 0;
    frame.rflags &= !(1 | 0x100 | 0x400); // CF, TF, DF
}

/// Whether any worker waits to start over (a cheap test for the dispatcher).
pub fn restart_pending() -> bool {
    x86_64::instructions::interrupts::without_interrupts(|| !RESTART.lock().is_empty())
}
