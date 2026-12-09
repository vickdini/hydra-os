//! # The macOS personality, stage 2: threads, workqueues, psynch, `__semwait_signal`
//! (wave 15, Group N; wave15 GN)
//!
//! libpthread's kernel interface, done in the kernel for stage 2 step 1 (design 6.8):
//!
//! - **`bsdthread_register`** keeps, per process, where libpthread's threads start and where
//!   their TSD lies ([`super::mac_layouts::Registration`]), and writes back the reply: ulock
//!   mutexes by default (`_PTHREAD_REG_DEFAULT_USE_ULOCK`: mutexes and the condition variables
//!   used with them take `ulock_wait`/`ulock_wake`, which stage 1 put on the futex). No
//!   optional features are announced (no workqueue kevents, no QoS): libpthread then keeps to
//!   plain threads.
//! - **`bsdthread_create`** makes the thread with the Linux layer's `clone` (`CLONE_VM |
//!   CLONE_THREAD | ...`, like FreeBSD's `thr_new`). The new thread does not resume where its
//!   creator called: the scheduler takes its start registers (`rip` = libpthread's
//!   `thread_start`, `rdi`..`r9` as XNU sets them) and its `%gs` base (the TSD) from
//!   [`take_start`] while it builds the task, so no register of the creator leaks into it and
//!   no other thread can see a half-made one.
//! - **`bsdthread_terminate`** unmaps the thread's stack (when given) and ends the thread.
//! - **workqueues:** `workq_open` and the `workq_kernreturn` operations libdispatch's start-up
//!   asks (`WQOPS_QUEUE_NEWSPISUPP`, `SHOULD_NARROW`, `SET_EVENT_MANAGER_PRIORITY`) are
//!   accepted; requests for workqueue threads answer `ENOTSUP` (stage 2 builds them with
//!   mach-server's work loops).
//! - **psynch** (`psynch_mutexwait`/`mutexdrop`, `cvwait`/`cvsignal`/`cvbroad`/`cvclrprepost`)
//!   for the mutexes that ask for the kernel (`PTHREAD_MUTEX_POLICY_FAIRSHARE_NP`): a wait
//!   queue per object of the calling process, with XNU's "prepost" for a drop that
//!   comes before its waiter. Keys are private to the process: a process cannot wait on
//!   or wake another process's objects (process-shared psynch objects are not supported).
//! - **`__semwait_signal`** with no semaphores (Hydra's libsystem_kernel sleeps with it):
//!   a timed wait, `ETIMEDOUT` when the time passed, `EINTR` for a signal.
//! - **Lifetime:** a process's registration, semaphores and psynch objects are dropped when it
//!   ends ([`on_exit`]); objects with only a prepost are capped per process.

use alloc::collections::BTreeMap;
use alloc::vec::Vec;
use spin::Mutex;

use super::mac_layouts as ml;
use super::{linux_call, Ret};
use crate::arch::syscall::SyscallFrame;
use crate::compat::linux::vfs::{copy_in, copy_out};
use crate::task::TaskId;

const EFAULT: i64 = -14;
const EINVAL: i64 = -22;
const EINTR: i64 = -4;
const ENOTSUP: i64 = -95;
const ETIMEDOUT: i64 = -110;

/// The registration of every process that made one (by process id).
static REGS: Mutex<BTreeMap<u64, ml::Registration>> = Mutex::new(BTreeMap::new());

/// Start registers waiting for the thread their creator is making (by creator thread id).
static STARTS: Mutex<BTreeMap<u64, ml::ThreadStart>> = Mutex::new(BTreeMap::new());

fn tgid() -> u64 {
    crate::compat::linux::proc::current_ids().1
}

/// A new program in process `pid` (exec): it registers again.
pub fn on_exec(pid: u64) {
    x86_64::instructions::interrupts::without_interrupts(|| REGS.lock().remove(&pid));
}

/// `fork`'s child keeps its parent's registration (XNU copies it with the proc). Called by
/// the scheduler while it builds the child (`spawn_clone`, scheduler lock held), so the copy
/// is there before the child can run, exec or create a thread; no sweep here (it would ask
/// the process table).
pub fn on_fork(parent: u64, child: u64) {
    x86_64::instructions::interrupts::without_interrupts(|| {
        let mut m = REGS.lock();
        if let Some(r) = m.get(&parent).copied() {
            m.insert(child, r);
        }
    });
}

/// Process `pid` ended (its last thread): its registration, semaphores and psynch objects go,
/// so nothing of it is left in the kernel's tables.
pub fn on_exit(pid: u64) {
    x86_64::instructions::interrupts::without_interrupts(|| {
        REGS.lock().remove(&pid);
        SEMS.lock().retain(|&(p, _), _| p != pid);
        OBJS.lock().retain(|k, _| k.space != pid && k.space != pid | SEM_SPACE);
    });
}

/// `bsdthread_register(threadstart, wqthread, pthsize, data, data_size, dispatchqueue_offset)`.
pub fn bsdthread_register(a: [u64; 6]) -> Result<i64, i64> {
    let [threadstart, wqthread, pthsize, data, data_size, dq] = a;
    let n = if data != 0 { (data_size as usize).min(ml::REG_DATA_LEN) } else { 0 };
    if data != 0 && data_size < 8 {
        return Err(EINVAL);
    }
    let bytes = if n > 0 { copy_in(data, n).map_err(|_| EFAULT)? } else { Vec::new() };
    let reg = ml::parse_registration(threadstart, wqthread, pthsize, &bytes, if data != 0 { data_size } else { 0 }, dq, crate::memory::vm::USER_SPACE_END)?;
    let pid = tgid();
    if x86_64::instructions::interrupts::without_interrupts(|| REGS.lock().contains_key(&pid)) {
        return Err(EINVAL); // one registration per process (XNU)
    }
    // The reply first: a failed copy leaves the process unregistered (it may try again)
    if n > 0 {
        copy_out(data, &ml::registration_reply(&bytes, 0)).map_err(|_| EFAULT)?;
    }
    let live = |p: u64| crate::compat::linux::proc::process_exists(p) && !crate::compat::linux::proc::has_exited(p);
    // (who is alive is asked before REGS is taken: the scheduler takes REGS under its lock)
    let gone: Vec<u64> = {
        let keys: Vec<u64> = x86_64::instructions::interrupts::without_interrupts(|| {
            let m = REGS.lock();
            if m.len() > 64 { m.keys().copied().collect() } else { Vec::new() }
        });
        keys.into_iter().filter(|&p| !live(p)).collect()
    };
    x86_64::instructions::interrupts::without_interrupts(|| {
        let mut m = REGS.lock();
        for p in &gone {
            m.remove(p);
        }
        if m.contains_key(&pid) {
            return Err(EINVAL); // another thread registered meanwhile
        }
        m.insert(pid, reg);
        // wave15 GO: workqueue threads (mac_workq.rs): the features Darling's libpthread
        // requires once any is announced, and kevent delivery (libdispatch's global queues
        // need it announced; its kevent workqueue calls themselves are refused)
        Ok(WQ_FEATURES)
    })
}

// wave15 GO begin: workqueue threads (mac_workq.rs)
/// `PTHREAD_FEATURE_DISPATCHFUNC | FINEPRIO | BSDTHREADCTL | SETSELF | QOS_MAINTENANCE |
/// KEVENT | QOS_DEFAULT`.
pub const WQ_FEATURES: i64 = 0x01 | 0x02 | 0x04 | 0x08 | 0x10 | 0x40 | 0x4000_0000;

/// Process `pid`'s registration.
pub fn registration(pid: u64) -> Option<ml::Registration> {
    x86_64::instructions::interrupts::without_interrupts(|| REGS.lock().get(&pid).copied())
}

/// Makes a thread of the calling process that starts as `s` says (a workqueue worker): its
/// thread id. As [`bsdthread_create`], from the creator's frame `f`.
pub fn spawn_started(f: &SyscallFrame, s: ml::ThreadStart) -> Result<u64, i64> {
    let (me, _) = crate::compat::linux::proc::current_ids();
    x86_64::instructions::interrupts::without_interrupts(|| STARTS.lock().insert(me, s));
    const CLONE: u64 = 0x100 | 0x200 | 0x400 | 0x800 | 0x1_0000 | 0x4_0000;
    let mut g = SyscallFrame {
        r9: 0,
        r8: 0,
        r10: 0,
        rdx: 0,
        rsi: s.rsp,
        rdi: CLONE,
        rax: 56,
        r15: f.r15,
        r14: f.r14,
        r13: f.r13,
        r12: f.r12,
        rbp: 0,
        rbx: f.rbx,
        rip: s.rip,
        rflags: f.rflags & !(0x100 | 0x400),
        rsp: s.rsp,
    };
    let tid = crate::compat::linux::dispatch_linux_syscall(&mut g);
    x86_64::instructions::interrupts::without_interrupts(|| STARTS.lock().remove(&me));
    if tid < 0 {
        return Err(tid);
    }
    Ok(tid as u64)
}
// wave15 GO end

/// The start of the thread the calling thread is creating, taken by the scheduler while it
/// builds the new task (`task::scheduler::spawn_clone`): its registers with `rsi` = the new
/// thread's port, and its `%gs` base.
pub fn take_start(creator: u64, child: u64) -> Option<(ml::ThreadStart, u64)> {
    STARTS.lock().remove(&creator).map(|s| (s, super::mach_traps::thread_port(child) as u64))
}

/// `bsdthread_create(func, func_arg, stack, pthread, flags)`: the pthread pointer.
pub fn bsdthread_create(f: &SyscallFrame, a: [u64; 6]) -> Result<i64, i64> {
    let pid = tgid();
    let reg = x86_64::instructions::interrupts::without_interrupts(|| REGS.lock().get(&pid).copied());
    let s = ml::thread_start(reg.as_ref(), a[0], a[1], a[2], a[3], a[4], crate::memory::vm::USER_SPACE_END)?;
    let (me, _) = crate::compat::linux::proc::current_ids();
    x86_64::instructions::interrupts::without_interrupts(|| STARTS.lock().insert(me, s));
    // VM FS FILES SIGHAND THREAD SYSVSEM: a thread of this process; the registers come from
    // the start above (take_start), not from this frame
    const CLONE: u64 = 0x100 | 0x200 | 0x400 | 0x800 | 0x1_0000 | 0x4_0000;
    let mut g = SyscallFrame {
        r9: 0,
        r8: 0,
        r10: 0,
        rdx: 0,
        rsi: s.rsp,
        rdi: CLONE,
        rax: 56,
        r15: f.r15,
        r14: f.r14,
        r13: f.r13,
        r12: f.r12,
        rbp: 0,
        rbx: f.rbx,
        rip: s.rip,
        rflags: f.rflags & !(0x100 | 0x400), // TF, DF
        rsp: s.rsp,
    };
    let tid = crate::compat::linux::dispatch_linux_syscall(&mut g);
    // (taken by the scheduler; still here only when no task was made)
    x86_64::instructions::interrupts::without_interrupts(|| STARTS.lock().remove(&me));
    if tid < 0 {
        return Err(tid);
    }
    Ok(a[3] as i64)
}

/// `bsdthread_terminate(stackaddr, size, kthport, sem)`: frees the thread's stack (when it
/// is given; libpthread passes its own allocation), signals `sem` (a Mach semaphore of the
/// process, for a custom stack's owner), and ends the thread.
pub fn bsdthread_terminate(a: [u64; 6]) -> i64 {
    let (addr, size) = (a[0], a[1]);
    if addr != 0 && size != 0 {
        if let Some((p, n)) = super::mac_abi::page_span(addr, size) {
            if p.checked_add(n).is_some_and(|e| e <= crate::memory::vm::USER_SPACE_END) {
                linux_call(11, [p, n, 0, 0, 0, 0]);
            }
        }
    }
    // (after the stack is gone, as XNU: its owner may reuse it)
    if a[3] as u32 != 0 {
        super::mach_traps::sem_signal(a[3] as u32); // wave15 GO: mach-server's semaphores
    }
    linux_call(60, [0; 6])
}

/// `workq_open()`: accepted (the workqueue is made on first use).
pub fn workq_open() -> i64 {
    0
}

// (wave15 GO: workq_kernreturn is mac_workq::workq_kernreturn)

/// `bsdthread_ctl(cmd, arg1, arg2, arg3)`: the QoS and scheduling hints are accepted and
/// ignored (no QoS classes in Hydra's scheduler).
pub fn bsdthread_ctl(cmd: u64) -> i64 {
    match cmd {
        // BSDTHREAD_CTL_SET_QOS 0x10, QOS_OVERRIDE_START/END/DISPATCH/RESET 0x20..0x80,
        // SET_SELF 0x100, QOS_MAX_PARALLELISM 0x400, WORKQ_ALLOW_KILL 0x1000
        0x10 | 0x20 | 0x40 | 0x80 | 0x100 | 0x200 | 0x800 | 0x1000 => 0,
        0x400 => crate::arch::smp::online() as i64,
        _ => {
            super::macos::note_missing(478, Some(cmd));
            ENOTSUP
        }
    }
}

// ----------------------------------------------------------------------
// Waits: __semwait_signal and psynch
// ----------------------------------------------------------------------

/// Sleeps until `deadline` (boot-clock nanoseconds): `ETIMEDOUT` then, `EINTR` for a signal.
fn sleep_until(deadline: u64) -> i64 {
    loop {
        if crate::arch::pit::now_ns() >= deadline {
            return ETIMEDOUT;
        }
        if crate::compat::linux::proc::signal_pending() && crate::compat::linux::proc::deliverable_pending() {
            return EINTR;
        }
        crate::task::wait::wait_ns(Some(deadline));
    }
}

/// `__semwait_signal(cond_sem, mutex_sem, timeout, relative, tv_sec, tv_nsec)` without
/// semaphores (both 0): a timed sleep. With semaphores: `EINVAL` (stage 1's Mach semaphores
/// are no real ones; mach-server's will be).
pub fn semwait_signal(a: [u64; 6]) -> i64 {
    if a[0] as u32 != 0 || a[1] as u32 != 0 {
        super::macos::note_missing(334, Some(a[0]));
        return EINVAL;
    }
    let (rs, rn) = crate::arch::rtc::now();
    let now_rt = rs.saturating_mul(1_000_000_000).saturating_add(rn as u64);
    match ml::semwait_deadline(a[2] as u32 as u64, a[3] as u32 as u64, a[4], a[5], crate::arch::pit::now_ns(), now_rt) {
        Ok(d) => sleep_until(d),
        Err(e) => e,
    }
}

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
enum Kind {
    Mutex,
    Cv,
    Sem,
}

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
struct Key {
    space: u64,
    addr: u64,
    kind: Kind,
}

/// One psynch object: its sleepers (FIFO), the woken ones not yet back (with `true` when the
/// object was destroyed under them) and the wakes that came before their waiter.
#[derive(Default)]
struct Obj {
    waiters: Vec<TaskId>,
    woken: Vec<(TaskId, bool)>,
    prepost: u32,
}

impl Obj {
    fn idle(&self) -> bool {
        self.waiters.is_empty() && self.woken.is_empty() && self.prepost == 0
    }
}

static OBJS: Mutex<BTreeMap<Key, Obj>> = Mutex::new(BTreeMap::new());

/// The most objects one process keeps that have only a prepost (nobody waiting): a drop or
/// signal for an object nobody waits on would otherwise make a new entry each time. Entries
/// with sleepers are bounded by the process's threads.
const OBJS_PER_PROCESS: usize = 4096;

/// The space of a semaphore key (beside the process id of psynch keys).
const SEM_SPACE: u64 = 1 << 63;

/// A wait ended because its object went (`semaphore_destroy`, or the process's objects were
/// dropped): `KERN_TERMINATED` for a semaphore, a spurious wake-up for psynch.
const TERMINATED: i64 = -1000;

/// The psynch key space: the process (its threads share it; the process id is dropped from
/// the tables when the process ends, `on_exit`, so a later process with the same id starts
/// with none).
fn space() -> u64 {
    tgid()
}

fn me() -> TaskId {
    crate::task::SCHEDULER.lock().current_task_id()
}

fn key(addr: u64, kind: Kind) -> Result<Key, i64> {
    if addr == 0 || addr & 3 != 0 || addr >= crate::memory::vm::USER_SPACE_END {
        return Err(EINVAL);
    }
    Ok(Key { space: space(), addr, kind })
}

/// Waits on `k` unless a prepost is there: 0 when woken (or a prepost was taken),
/// `ETIMEDOUT`, `EINTR`.
fn wait_on(k: Key, deadline: Option<u64>) -> i64 {
    let task = me();
    {
        let mut m = OBJS.lock();
        let o = m.entry(k).or_default();
        if o.prepost > 0 {
            o.prepost -= 1;
            if o.idle() {
                m.remove(&k);
            }
            return 0;
        }
        o.waiters.push(task);
    }
    loop {
        {
            let mut m = OBJS.lock();
            // (gone, or this task no longer in it: the object was destroyed or dropped)
            let Some(o) = m.get_mut(&k) else { return TERMINATED };
            if let Some(i) = o.woken.iter().position(|&(t, _)| t == task) {
                let (_, ended) = o.woken.remove(i);
                if o.idle() {
                    m.remove(&k);
                }
                return if ended { TERMINATED } else { 0 };
            }
            if !o.waiters.contains(&task) {
                return TERMINATED;
            }
            let end = if deadline.is_some_and(|d| crate::arch::pit::now_ns() >= d) {
                Some(ETIMEDOUT)
            } else if crate::compat::linux::proc::signal_pending() && crate::compat::linux::proc::deliverable_pending() {
                Some(EINTR)
            } else {
                None
            };
            if let Some(e) = end {
                o.waiters.retain(|&t| t != task);
                if o.idle() {
                    m.remove(&k);
                }
                return e;
            }
        }
        crate::task::wait::wait_ns(deadline);
    }
}

/// Wakes up to `n` sleepers of `k`; with nobody asleep and `prepost`, the next waiter will
/// not sleep (XNU's prepost). Answers how many were woken.
fn wake(k: Key, n: usize, prepost: bool) -> usize {
    wake_as(k, n, prepost, false)
}

/// [`wake`]; `ended`: the sleepers learn that the object went (`TERMINATED`).
fn wake_as(k: Key, n: usize, prepost: bool, ended: bool) -> usize {
    let ids: Vec<TaskId> = {
        let mut m = OBJS.lock();
        if !m.contains_key(&k) {
            // Nobody waits: only a prepost would be kept, within the process's budget
            let full = || {
                let lo = Key { space: k.space, addr: 0, kind: Kind::Mutex };
                let hi = Key { space: k.space, addr: u64::MAX, kind: Kind::Sem };
                m.range(lo..=hi).count() >= OBJS_PER_PROCESS
            };
            if !prepost || full() {
                return 0;
            }
        }
        let o = m.entry(k).or_default();
        let take = o.waiters.len().min(n);
        let ids: Vec<TaskId> = o.waiters.drain(..take).collect();
        o.woken.extend(ids.iter().map(|&t| (t, ended)));
        if ids.is_empty() && prepost {
            o.prepost = o.prepost.saturating_add(1).min(1 << 20);
        }
        if o.idle() {
            m.remove(&k);
        }
        ids
    };
    if !ids.is_empty() {
        let mut s = crate::task::SCHEDULER.lock();
        for id in &ids {
            s.wake_task(id.0);
        }
    }
    ids.len()
}

/// The deadline of `psynch_cvwait`'s `(sec, nsec)` (absolute, realtime clock; 0/0: none).
fn cv_deadline(sec: u64, nsec: u64) -> Option<u64> {
    if sec == 0 && nsec as u32 == 0 {
        return None;
    }
    let (rs, rn) = crate::arch::rtc::now();
    let now_rt = rs.saturating_mul(1_000_000_000).saturating_add(rn as u64);
    let want = sec.saturating_mul(1_000_000_000).saturating_add(nsec as u32 as u64);
    Some(crate::arch::pit::now_ns().saturating_add(want.saturating_sub(now_rt)))
}

/// A psynch call (`nr` = its BSD number); the 7th and 8th arguments of `psynch_cvwait` come
/// from the caller's stack. Results: the 32-bit "update value" libpthread reads (it only
/// tells -1, the error, from the rest), or an errno.
pub fn psynch(f: &SyscallFrame, nr: u64, a: [u64; 6]) -> Ret {
    let r = match nr {
        // psynch_mutexwait(mutex, mgen, ugen, tid, flags): blocks until a drop
        301 => match key(a[0], Kind::Mutex) {
            // (libpthread only tells -1 from the rest: 0, so no mgen of 0xFFFFFFFF looks
            // like an error with the carry clear)
            Ok(k) => match wait_on(k, None) {
                0 => Ok(0),
                TERMINATED => Err(EINTR), // (it waits again)
                e => Err(e),
            },
            Err(e) => Err(e),
        },
        // psynch_mutexdrop(mutex, mgen, ugen, tid, flags): wakes one waiter
        302 => key(a[0], Kind::Mutex).map(|k| {
            wake(k, 1, true);
            0
        }),
        // psynch_cvbroad(cv, cvlsgen, cvudgen, flags, mutex, mugen, tid)
        303 => key(a[0], Kind::Cv).map(|k| {
            wake(k, usize::MAX, false);
            0
        }),
        // psynch_cvsignal(cv, cvlsgen, cvugen, thread, mutex, mugen, tid, flags)
        304 => key(a[0], Kind::Cv).map(|k| {
            wake(k, 1, false);
            0
        }),
        // psynch_cvwait(cv, cvlsgen, cvugen, mutex, mugen, flags, sec, nsec)
        305 => (|| -> Result<i64, i64> {
            let k = key(a[0], Kind::Cv)?;
            let sp = |n| ml::stack_arg_addr(f.rsp, n).ok_or(EFAULT).and_then(|p| copy_in(p, 8).map_err(|_| EFAULT)).map(|b| u64::from_le_bytes(b[..8].try_into().unwrap()));
            let (sec, nsec) = (sp(7)?, sp(8)?);
            // the mutex the caller let go of for the kernel to drop: libpthread passes it only
            // when its sequence words show a waiter in the kernel (`_PTHREAD_MTX_OPT_NOTIFY`,
            // as for psynch_mutexdrop), so the prepost a missing sleeper gets is XNU's too
            if a[3] != 0 {
                wake(key(a[3], Kind::Mutex)?, 1, true);
            }
            match wait_on(k, cv_deadline(sec, nsec)) {
                0 => Ok(0),
                TERMINATED => Err(EINTR), // (a spurious wake-up for libpthread)
                e => Err(e),
            }
        })(),
        // psynch_cvclrprepost: nothing kept to clear
        312 => Ok(0),
        _ => Err(ENOTSUP),
    };
    Ret::of(match r {
        Ok(v) => v,
        Err(e) => e,
    })
}

// ----------------------------------------------------------------------
// Mach semaphores (semaphore_create/destroy, the semaphore traps)
// ----------------------------------------------------------------------

/// The semaphores each process made: (process id, port name). A name is valid only in the
/// process that made it (XNU: a right in its task), so no process can signal or wait on
/// another's.
static SEMS: Mutex<BTreeMap<(u64, u32), ()>> = Mutex::new(BTreeMap::new());

/// The most semaphores one process keeps.
const SEMS_PER_PROCESS: usize = 4096;

fn sem_key(name: u32) -> Option<Key> {
    let pid = tgid();
    SEMS.lock().contains_key(&(pid, name)).then_some(Key { space: pid | SEM_SPACE, addr: name as u64, kind: Kind::Sem })
}

/// `semaphore_create(task, policy, value)`: a new semaphore's port name (`name`, from the
/// trap layer's name space) with `value` waits it lets through; `None` for a bad value or
/// too many.
pub fn sem_create(name: u32, value: i32) -> Option<u32> {
    if value < 0 {
        return None;
    }
    let pid = tgid();
    {
        // (a process's semaphores go when it ends: on_exit)
        let mut m = SEMS.lock();
        if m.range((pid, 0)..=(pid, u32::MAX)).count() >= SEMS_PER_PROCESS {
            return None;
        }
        m.insert((pid, name), ());
    }
    if value > 0 {
        let k = Key { space: pid | SEM_SPACE, addr: name as u64, kind: Kind::Sem };
        let mut o = OBJS.lock();
        o.entry(k).or_default().prepost = value as u32;
    }
    Some(name)
}

/// `semaphore_destroy(task, semaphore)`: false if it is not one of the caller's. Its
/// sleepers wake with `KERN_TERMINATED` (XNU); its count goes. The entry stays while woken
/// sleepers have not yet seen that (the last one removes it).
pub fn sem_destroy(name: u32) -> bool {
    let Some(k) = sem_key(name) else { return false };
    SEMS.lock().remove(&(tgid(), name));
    wake_as(k, usize::MAX, false, true);
    let mut m = OBJS.lock();
    if let Some(o) = m.get_mut(&k) {
        o.prepost = 0;
        if o.idle() {
            m.remove(&k);
        }
    }
    true
}

/// `semaphore_signal(_all)`: `KERN_SUCCESS` or `KERN_INVALID_ARGUMENT` (4).
pub fn sem_signal(name: u32, all: bool) -> i64 {
    match sem_key(name) {
        Some(k) => {
            wake(k, if all { usize::MAX } else { 1 }, !all);
            0
        }
        None => 4,
    }
}

/// `semaphore_wait` / `semaphore_timedwait` (`timeout_ns` relative): `KERN_SUCCESS`,
/// `KERN_OPERATION_TIMED_OUT` (49), `KERN_ABORTED` (14) for a signal, or
/// `KERN_INVALID_ARGUMENT` (4).
pub fn sem_wait(name: u32, timeout_ns: Option<u64>) -> i64 {
    let Some(k) = sem_key(name) else { return 4 };
    let deadline = timeout_ns.map(|t| crate::arch::pit::now_ns().saturating_add(t));
    match wait_on(k, deadline) {
        0 => 0,
        ETIMEDOUT => 49,
        TERMINATED => 37, // KERN_TERMINATED
        _ => 14,
    }
}
