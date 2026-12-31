//! # Linux Process-Attribute System Calls
//!
//! Resource limits, robust futex lists, `rseq`, and process-group/session identifiers.
//! Hydra has no process tree yet (milestone 2), so every process is its own process
//! group and session leader with PID 1 as its parent.

const EFAULT: i64 = -14;
const EINVAL: i64 = -22;
const EPERM: i64 = -1;
const ENOSYS: i64 = -38;

const NR_GETRLIMIT: u64 = 97;
const NR_REBOOT: u64 = 169;
const NR_GETPPID: u64 = 110;
const NR_GETPGRP: u64 = 111;
const NR_SET_ROBUST_LIST: u64 = 273;
const NR_GET_ROBUST_LIST: u64 = 274;
const NR_RSEQ: u64 = 334;
const NR_NANOSLEEP: u64 = 35;
const NR_CLOCK_NANOSLEEP: u64 = 230;
const NR_KILL: u64 = 62;
const NR_PRCTL: u64 = 157;
const NR_TKILL: u64 = 200;
const NR_SCHED_SETAFFINITY: u64 = 203;
const NR_SCHED_GETAFFINITY: u64 = 204;
const NR_TGKILL: u64 = 234;

const PR_SET_PDEATHSIG: u64 = 1;
const PR_GET_DUMPABLE: u64 = 3;
const PR_SET_DUMPABLE: u64 = 4;
const PR_SET_NAME: u64 = 15;
const PR_GET_NAME: u64 = 16;
const PR_CAPBSET_READ: u64 = 23;
const PR_SET_CHILD_SUBREAPER: u64 = 36;
const PR_SET_NO_NEW_PRIVS: u64 = 38;
const PR_GET_NO_NEW_PRIVS: u64 = 39;
const PR_GET_AUXV: u64 = 0x4155_5856;

/// The calling process's auxiliary vector.
///
/// # Returns
///
/// Raw ELF auxiliary vector bytes stored in the current process's memory manager.
pub fn current_auxv() -> alloc::vec::Vec<u8> {
    super::mm::current_mm().map(|mm| mm.lock().auxv.clone()).unwrap_or_default()
}

/// Copies byte data to user virtual address space after prefaulting.
///
/// # Arguments
///
/// * `ptr` - User destination address.
/// * `data` - Source bytes to copy.
///
/// # Returns
///
/// `0` on success, or `-EFAULT` if destination pages cannot be mapped.
fn copy_out(ptr: u64, data: &[u8]) -> i64 {
    if !crate::memory::vm::prefault_current(ptr, data.len() as u64, true) {
        return EFAULT;
    }
    unsafe { core::ptr::copy_nonoverlapping(data.as_ptr(), ptr as *mut u8, data.len()) };
    0
}

/// Sleeps until `deadline_ns` on the boot clock, waking early (with `EINTR`) for signals.
/// Deadlines of interrupted sleeps, by thread, so a transparent restart (after a stop
/// signal or an ignored signal) sleeps only for the remaining time.
static SLEEP_DEADLINES: spin::Mutex<alloc::collections::BTreeMap<u64, u64>> = spin::Mutex::new(alloc::collections::BTreeMap::new());
/// w26-p review 2: the same for sleeps on the wall clock or `CLOCK_BOOTTIME`
/// ([`sleep_until_clock`]): their time on their own clock, so a restart still follows it.
static SLEEP_TARGETS: spin::Mutex<alloc::collections::BTreeMap<u64, (super::ptimer::Base, i128)>> = spin::Mutex::new(alloc::collections::BTreeMap::new());

/// Sleeps until `deadline_ns` (boot clock). If a signal interrupts the sleep, the remaining
/// time is written to `rem` (when given) and the call reports `ERESTART_RESTARTBLOCK`.
///
/// # Arguments
///
/// * `deadline_ns` - Absolute monotonic deadline in nanoseconds.
/// * `rem` - Optional user pointer to write remaining duration if interrupted (`0` if null).
///
/// # Returns
///
/// `0` if full duration elapsed, or `-ERESTART_RESTARTBLOCK` if interrupted by a signal.
fn sleep_until(deadline_ns: u64, rem: u64) -> i64 {
    loop {
        let now = crate::arch::pit::now_ns();
        if now >= deadline_ns {
            return 0;
        }
        if super::proc::signal_pending() {
            let (tid, _) = super::proc::current_ids();
            SLEEP_DEADLINES.lock().insert(tid, deadline_ns);
            if rem != 0 && crate::memory::vm::prefault_current(rem, 16, true) {
                let left = deadline_ns - now;
                unsafe {
                    *(rem as *mut i64) = (left / 1_000_000_000) as i64;
                    *((rem + 8) as *mut i64) = (left % 1_000_000_000) as i64;
                }
            }
            return super::proc::ERESTART_RESTARTBLOCK;
        }
        // Until the deadline (to within a fraction of a millisecond) or a signal
        crate::task::wait::wait_ns(Some(deadline_ns));
    }
}

/// w26-p: as [`sleep_until`], until time `target` of clock `base` (the wall clock or
/// `CLOCK_BOOTTIME`): the monotonic deadline is worked out again whenever the clock was set
/// (`ptimer::clock_was_set`: `settimeofday`, `clock_settime`, a wake from S3).
fn sleep_until_clock(base: super::ptimer::Base, target: i128, rem: u64) -> i64 {
    // (between two jumps the clock runs with the monotonic one: the deadline is worked
    // out again only when `clock_was_set` woke CLOCK_SET)
    let mut seen = super::ptimer::CLOCK_SET.wakes();
    let mut deadline = super::ptimer::mono_deadline(base, target);
    loop {
        super::ptimer::CLOCK_SET.register();
        if super::clockjump::jumped(&mut seen, super::ptimer::CLOCK_SET.wakes()) {
            deadline = super::ptimer::mono_deadline(base, target);
        }
        let now = crate::arch::pit::now_ns();
        if now >= deadline {
            super::ptimer::CLOCK_SET.unregister();
            return 0;
        }
        if super::proc::signal_pending() {
            super::ptimer::CLOCK_SET.unregister();
            let (tid, _) = super::proc::current_ids();
            SLEEP_TARGETS.lock().insert(tid, (base, target));
            if rem != 0 && crate::memory::vm::prefault_current(rem, 16, true) {
                let left = deadline - now;
                unsafe {
                    *(rem as *mut i64) = (left / 1_000_000_000) as i64;
                    *((rem + 8) as *mut i64) = (left % 1_000_000_000) as i64;
                }
            }
            return super::proc::ERESTART_RESTARTBLOCK;
        }
        crate::task::wait::wait_ns(Some(deadline));
    }
}

/// Reads a 16-byte `struct timespec` from user space and converts it to nanoseconds.
///
/// # Arguments
///
/// * `ptr` - User virtual pointer to `struct timespec`.
///
/// # Returns
///
/// `Some(nanoseconds)` if valid, or `None` if invalid or memory cannot be accessed.
fn read_timespec_ns(ptr: u64) -> Option<u64> {
    if !crate::memory::vm::prefault_current(ptr, 16, false) {
        return None;
    }
    let (s, ns) = unsafe { (*(ptr as *const i64), *((ptr + 8) as *const i64)) };
    if s < 0 || !(0..1_000_000_000).contains(&ns) {
        return None;
    }
    Some(s as u64 * 1_000_000_000 + ns as u64)
}

/// `sizeof(struct robust_list_head)`: the only length `set_robust_list` accepts.
const ROBUST_HEAD_LEN: u64 = 24;

/// `get_robust_list(pid, head_ptr, len_ptr)`: the robust list head thread `pid` (0: the
/// caller) registered. Linux needs ptrace read access to another thread (EPERM): the same
/// process, `CAP_SYS_PTRACE`, or a target whose real, effective and saved ids are all the
/// caller's real ids.
fn get_robust_list(pid: i32, head_ptr: u64, len_ptr: u64) -> i64 {
    const ESRCH: i64 = -3;
    const CAP_SYS_PTRACE: u64 = 1 << 19;
    let me = crate::task::with_current_task_mut(|t| (t.id, t.tgid, t.uid, t.gid, t.caps.has(CAP_SYS_PTRACE)));
    let Some((my_id, my_tgid, my_uid, my_gid, ptrace_cap)) = me else { return ESRCH };
    let head = if pid == 0 {
        crate::task::with_current_task_mut(|t| t.robust_list).unwrap_or(0)
    } else if pid < 0 {
        return ESRCH;
    } else {
        // wave17 G17-A: inward (one outside the caller's view: ESRCH)
        let view = crate::lx::procview::ProcView::current();
        let Some(sys) = view.inward_with(|| super::proc::PROCS.lock(), pid as u64) else { return ESRCH };
        let id = crate::task::TaskId(sys);
        let found = crate::task::SCHEDULER.lock().with_task_mut(id, |t| {
            let same_ids = [t.uid, t.euid, t.suid] == [my_uid; 3] && [t.gid, t.egid, t.sgid] == [my_gid; 3];
            (t.robust_list, t.tgid == my_tgid || id == my_id || ptrace_cap || same_ids)
        });
        match found {
            None => return ESRCH,
            Some((_, false)) => return EPERM,
            Some((h, true)) => h,
        }
    };
    if len_ptr == 0 || !crate::memory::vm::prefault_current(len_ptr, 8, true) {
        return EFAULT;
    }
    unsafe { core::ptr::write_unaligned(len_ptr as *mut u64, ROBUST_HEAD_LEN) };
    if head_ptr == 0 || !crate::memory::vm::prefault_current(head_ptr, 8, true) {
        return EFAULT;
    }
    unsafe { core::ptr::write_unaligned(head_ptr as *mut u64, head) };
    0
}

/// Handles process-attribute system calls; `None` if `num` is not one of them.
///
/// # Arguments
///
/// * `num` - System call number.
/// * `a` - System call argument register array `[arg0..arg5]`.
///
/// # Returns
///
/// * `Some(result)` if the system call is handled by this dispatcher.
/// * `None` if `num` does not belong to process-attribute system calls.
pub fn dispatch(num: u64, a: [u64; 6]) -> Option<i64> {
    Some(match num {
        NR_SET_ROBUST_LIST => {
            // Walked when the thread exits or calls execve (futex::exit_robust_list)
            if a[1] != ROBUST_HEAD_LEN {
                EINVAL
            } else {
                crate::task::with_current_task_mut(|t| t.robust_list = a[0]);
                0
            }
        }
        NR_GET_ROBUST_LIST => get_robust_list(a[0] as i32, a[1], a[2]),
        NR_RSEQ => ENOSYS,
        115 => super::proc::sys_getgroups(a[0], a[1]),
        73 => super::locks::flock(a[0], a[1]),
        // sync_file_range: writeback hint; data reaches the pool with the next transaction group
        277 => 0,
        // fadvise64: access-pattern hints (no read-ahead policy to tune)
        221 => 0,
        // alarm / getitimer / setitimer
        37 => super::itimer::sys_alarm(a[0]),
        36 => super::itimer::sys_getitimer(a[0], a[1]),
        38 => super::itimer::sys_setitimer(a[0], a[1], a[2]),
        424 => super::pidfd::sys_pidfd_send_signal(a[0], a[1], a[2], a[3]),
        // inotify_init / inotify_init1 / add_watch / rm_watch
        253 => super::inotify::sys_init1(0),
        294 => super::inotify::sys_init1(a[0]),
        254 => super::inotify::sys_add_watch(a[0], a[1], a[2]),
        255 => super::inotify::sys_rm_watch(a[0], a[1]),
        // pause: sleep until a signal is delivered (a posted signal wakes the event wait)
        34 => loop {
            if super::proc::signal_pending() {
                break -4; // EINTR (never restarted)
            }
            crate::task::wait::wait(None);
        },
        // getrusage(who, struct rusage *): user and system time (RUSAGE_SELF: the process,
        // RUSAGE_THREAD: this thread, RUSAGE_CHILDREN: the children waited for), w30-n: and
        // the page faults (ru_minflt, ru_majflt); the other fields stay zero
        98 => {
            let who = a[0] as i32;
            if !(-1..=1).contains(&who) {
                EINVAL
            } else {
                // (w30-n: this CPU's faults not yet added to the calling thread count for it;
                // review 1: read with them, no task switch in between)
                let ((user, sys), (minflt, majflt)) = crate::task::with_pending_faults(|pend| match who {
                    1 => {
                        let (u, s, f) = crate::task::with_current_task_mut(|t| (t.ticks_run - t.ticks_sys.min(t.ticks_run), t.ticks_sys, t.faults)).unwrap_or((0, 0, [0; 2]));
                        let (all, maj) = (f[0] + pend[0], f[1] + pend[1]);
                        ((u, s), (all - maj.min(all), maj))
                    }
                    _ => {
                        let (_, pid) = super::proc::current_ids();
                        let c = super::proc::cpu_times(pid);
                        let f = super::proc::fault_counts(pid);
                        if who == 0 {
                            let (all, maj) = (f[0] + f[1] + pend[0], f[1] + pend[1]);
                            ((c.0, c.1), (all - maj.min(all), maj))
                        } else {
                            ((c.2, c.3), (f[2], f[3]))
                        }
                    }
                });
                let hz = crate::arch::pit::frequency_hz().max(1);
                let mut ru = [0u8; 144];
                for (i, ticks) in [user, sys].into_iter().enumerate() {
                    let us = ticks * 1_000_000 / hz;
                    ru[i * 16..i * 16 + 8].copy_from_slice(&(us / 1_000_000).to_le_bytes());
                    ru[i * 16 + 8..i * 16 + 16].copy_from_slice(&(us % 1_000_000).to_le_bytes());
                }
                ru[64..72].copy_from_slice(&minflt.to_le_bytes());
                ru[72..80].copy_from_slice(&majflt.to_le_bytes());
                copy_out(a[1], &ru)
            }
        }
        229 => {
            // clock_getres: 1 ns for the clocks read with sub-tick resolution (REALTIME,
            // MONOTONIC, MONOTONIC_RAW, BOOTTIME and their alarm forms); the tick (10 ms)
            // for the coarse clocks and for CPU time, which is counted in ticks
            let res: i64 = match a[0] as i32 {
                0 | 1 | 4 | 7 | 8 | 9 | 11 => 1,
                2 | 3 | 5 | 6 => 10_000_000,
                c if c < 0 => 10_000_000, // per-process / per-thread CPU clocks
                _ => return Some(EINVAL),
            };
            if a[1] != 0 {
                if !crate::memory::vm::prefault_current(a[1], 16, true) {
                    return Some(EFAULT);
                }
                unsafe {
                    *(a[1] as *mut i64) = 0;
                    *((a[1] + 8) as *mut i64) = res;
                }
            }
            0
        }
        23 => super::select::sys_select(a),
        270 => super::select::sys_pselect6(a),
        201 => {
            // time(tloc)
            let now = crate::arch::rtc::now().0 as i64;
            if a[0] != 0 {
                if !crate::memory::vm::prefault_current(a[0], 8, true) {
                    return Some(EFAULT);
                }
                unsafe { *(a[0] as *mut i64) = now };
            }
            now
        }
        NR_NANOSLEEP | NR_CLOCK_NANOSLEEP => {
            let (req, abs, rem) = if num == NR_NANOSLEEP { (a[0], false, a[1]) } else { (a[2], a[1] & 1 != 0, a[3]) };
            // A transparently restarted sleep continues toward its original deadline
            let (tid, _) = super::proc::current_ids();
            let saved = SLEEP_DEADLINES.lock().remove(&tid);
            // (w26-p review 2: a sleep on the wall clock or CLOCK_BOOTTIME continues toward
            // its time on that clock)
            let saved_clock = SLEEP_TARGETS.lock().remove(&tid);
            if super::proc::take_restart_flag() {
                if let Some((b, target)) = saved_clock {
                    return Some(sleep_until_clock(b, target, if abs { 0 } else { rem }));
                }
                if let Some(deadline) = saved {
                    return Some(sleep_until(deadline, if abs { 0 } else { rem }));
                }
            }
            let ns = match read_timespec_ns(req) {
                Some(ns) => ns,
                None => return Some(EINVAL),
            };
            let now = crate::arch::pit::now_ns();
            // w26-p: a CLOCK_REALTIME absolute sleep follows the wall clock (set, or moved on
            // by a wake) and a CLOCK_BOOTTIME sleep counts the time asleep: both wait for a
            // time of their own clock, looked at again whenever the clock was set
            let clk = if num == NR_CLOCK_NANOSLEEP { a[0] } else { 1 };
            let base = match clk {
                0 | 8 if abs => Some(super::ptimer::Base::Wall),
                7 | 9 => Some(super::ptimer::Base::Boot),
                _ => None,
            };
            if let Some(b) = base {
                let target = if abs { ns as i128 } else { super::ptimer::base_now(b) + ns as i128 };
                return Some(sleep_until_clock(b, target, if abs { 0 } else { rem }));
            }
            let deadline = if abs { ns } else { now + ns };
            sleep_until(deadline, if abs { 0 } else { rem })
        }
        NR_GETRLIMIT => super::limits::rlimit(num, a),
        NR_REBOOT => sys_reboot(a[0] as u32, a[1] as u32, a[2] as u32, a[3]), // w26-p: a[3] the suspend's test words
        NR_GETPPID => super::proc::getppid(),
        NR_GETPGRP => super::proc::getpgid(0),
        // pid_t arguments are 32-bit: sign-extend from the low half of the register
        // PID namespace: 1 is the namespace's init
        // (wave17 G17-A: the IDs as the caller names them: the calls ask the process view)
        NR_KILL => super::proc::sys_kill(a[0] as i32 as i64, a[1]),
        NR_TKILL => super::proc::sys_tkill(a[0] as u32 as u64, a[1]),
        NR_TGKILL => super::proc::sys_tgkill(a[0] as u32 as u64, a[1] as u32 as u64, a[2]),
        NR_SCHED_GETAFFINITY => {
            // Every CPU online, in a mask sized as the kernel's cpumask (8 bytes)
            if (a[1] as usize) < 8 {
                EINVAL
            } else {
                let n = crate::arch::smp::online().min(64);
                let bits: u64 = if n >= 64 { u64::MAX } else { (1u64 << n) - 1 };
                let mask = bits.to_le_bytes().to_vec();
                match copy_out(a[2], &mask) {
                    0 => 8,
                    e => e,
                }
            }
        }
        NR_SCHED_SETAFFINITY => super::limits::sched_setaffinity(a[0], a[1], a[2]),
        99 => {
            // sysinfo
            let fa = crate::memory::frame_allocator::FRAME_ALLOCATOR.lock();
            let (total, free) = (fa.total_usable_memory(), fa.free_memory());
            drop(fa);
            let mut b = [0u8; 112];
            // (w26-p review 2: the uptime counts the time asleep, as Linux's)
            b[0..8].copy_from_slice(&(crate::arch::rtc::boot_ns() / 1_000_000_000).to_le_bytes());
            b[32..40].copy_from_slice(&total.to_le_bytes());
            b[40..48].copy_from_slice(&free.to_le_bytes());
            let procs = super::proc::process_count() as u16;
            b[80..82].copy_from_slice(&procs.to_le_bytes());
            b[104..108].copy_from_slice(&1u32.to_le_bytes()); // mem_unit
            copy_out(a[0], &b)
        }
        // mlock, munlock, mlockall, munlockall, mlock2
        149 | 150 | 151 | 152 | 325 => super::limits::mlock(num, a),
        // ioprio_set / ioprio_get
        251 | 252 => super::limits::ioprio(num, a[0], a[1], a[2]),
        239 => {
            // get_mempolicy: one NUMA node, so always MPOL_DEFAULT
            if a[0] != 0 {
                match copy_out(a[0], &0i32.to_le_bytes()) {
                    0 => {}
                    e => return Some(e),
                }
            }
            0
        }
        140 => super::limits::getpriority(a[0], a[1]),
        141 => super::limits::setpriority(a[0], a[1], a[2]),
        142 => super::limits::sched_set(a[0], None, a[1]),
        143 => super::limits::sched_getparam(a[0], a[1]),
        144 => super::limits::sched_set(a[0], Some(a[1]), a[2]),
        145 => super::limits::sched_getscheduler(a[0]),
        146 => match a[0] {
            1 | 2 => 99,
            0 | 3 | 5 => 0,
            _ => EINVAL,
        },
        147 => match a[0] {
            1 | 2 => 1,
            0 | 3 | 5 => 0,
            _ => EINVAL,
        },
        303 => super::fanotify::name_to_handle_at(a[0], a[1], a[2], a[3], a[4]),
        125 => {
            // capget: root holds every capability, other users none
            let version = match super::vfs::copy_in(a[0], 4) {
                Ok(v) => u32::from_le_bytes(v[..4].try_into().unwrap()),
                Err(e) => return Some(e),
            };
            let words = match version {
                0x1998_0330 => 1,
                0x2007_1026 | 0x2008_0522 => 2,
                _ => {
                    // Unknown version: report the preferred one
                    let _ = copy_out(a[0], &0x2008_0522u32.to_le_bytes());
                    return Some(if a[1] == 0 { 0 } else { EINVAL });
                }
            };
            if a[1] == 0 {
                return Some(0);
            }
            // w29-a: of the thread the header names (its pid, as the caller's PID namespace
            // shows it; 0: the caller): Linux answers for any thread (getpcaps, libcap)
            let pid = match super::vfs::copy_in(a[0], 8) {
                Ok(v) => i32::from_le_bytes(v[4..8].try_into().unwrap()),
                Err(e) => return Some(e),
            };
            if pid < 0 {
                return Some(-22); // EINVAL (Linux: a negative pid)
            }
            let caps = if pid == 0 {
                crate::task::with_current_task_mut(|t| t.caps).unwrap_or(crate::task::tcb::Caps::for_euid(0))
            } else {
                let sys = crate::lx::procview::ProcView::current().inward_with(|| super::proc::PROCS.lock(), pid as u64);
                match sys.and_then(|s| crate::task::SCHEDULER.lock().with_task_mut(crate::task::TaskId(s), |t| t.caps)) {
                    Some(c) => c,
                    None => return Some(-3), // ESRCH
                }
            };
            let mut data = alloc::vec![0u8; 12 * words];
            for w in 0..words {
                // effective, permitted (inheritable stays empty)
                let (e, p) = ((caps.effective >> (32 * w)) as u32, (caps.permitted >> (32 * w)) as u32);
                data[w * 12..w * 12 + 4].copy_from_slice(&e.to_le_bytes());
                data[w * 12 + 4..w * 12 + 8].copy_from_slice(&p.to_le_bytes());
            }
            copy_out(a[1], &data)
        }
        126 => {
            // capset (own process): permitted may only shrink, effective must stay within it
            let head = match super::vfs::copy_in(a[0], 8) {
                Ok(v) => v,
                Err(e) => return Some(e),
            };
            let words = match u32::from_le_bytes(head[..4].try_into().unwrap()) {
                0x1998_0330 => 1,
                0x2007_1026 | 0x2008_0522 => 2,
                _ => return Some(EINVAL),
            };
            let pid = i32::from_le_bytes(head[4..8].try_into().unwrap());
            if pid != 0 && pid as u64 != super::proc::current_ids().1 {
                return Some(EPERM);
            }
            let data = match super::vfs::copy_in(a[1], 12 * words) {
                Ok(v) => v,
                Err(e) => return Some(e),
            };
            let (mut eff, mut perm) = (0u64, 0u64);
            for w in 0..words {
                eff |= (u32::from_le_bytes(data[w * 12..w * 12 + 4].try_into().unwrap()) as u64) << (32 * w);
                perm |= (u32::from_le_bytes(data[w * 12 + 4..w * 12 + 8].try_into().unwrap()) as u64) << (32 * w);
            }
            crate::task::with_current_task_mut(|t| {
                if words == 1 {
                    // A v1 caller cannot see the upper capabilities: keep them as they are
                    eff |= t.caps.effective & !0xFFFF_FFFF;
                    perm |= t.caps.permitted & !0xFFFF_FFFF;
                }
                if perm & !t.caps.permitted != 0 || eff & !perm != 0 {
                    return EPERM;
                }
                t.caps.permitted = perm;
                t.caps.effective = eff;
                0
            })
            .unwrap_or(EPERM)
        }
        NR_PRCTL => match a[0] {
            super::abac::PR_HYDRA_ACCESS => super::abac::prctl(a),
            PR_GET_AUXV => {
                let auxv = current_auxv();
                let n = auxv.len().min(a[2] as usize);
                if n > 0 {
                    let r = copy_out(a[1], &auxv[..n]);
                    if r != 0 {
                        return Some(r);
                    }
                }
                auxv.len() as i64
            }
            // wave10 G7b-1: names, dumpable, parent-death signal and subreaper are kept (the
            // same records lx-proc sets)
            PR_SET_NAME | PR_GET_NAME | PR_SET_PDEATHSIG | 2 | PR_SET_DUMPABLE | PR_GET_DUMPABLE | PR_SET_CHILD_SUBREAPER | 37 => prctl_attr(a),
            // PR_GET_SECCOMP, PR_SET_SECCOMP, PR_SET_NO_NEW_PRIVS, PR_GET_NO_NEW_PRIVS
            21 | 22 | PR_SET_NO_NEW_PRIVS | PR_GET_NO_NEW_PRIVS => super::seccomp::prctl(a[0], a[1], a[2]).unwrap_or(EINVAL),
            8 => {
                // PR_SET_KEEPCAPS
                if a[1] > 1 {
                    return Some(EINVAL);
                }
                crate::task::with_current_task_mut(|t| t.caps.keep = a[1] == 1);
                0
            }
            7 => crate::task::with_current_task_mut(|t| t.caps.keep as i64).unwrap_or(0), // PR_GET_KEEPCAPS
            47 => 0, // PR_CAP_AMBIENT
            24 => 0,     // PR_CAPBSET_DROP
            PR_CAPBSET_READ => 1,
            // w22-s: PR_SET_PTRACER (Yama): which process may ptrace the caller (crashpad's
            // handler, set by every Chromium/Electron child). Hydra's ptrace follows the
            // plain uid / CAP_SYS_PTRACE rule (no Yama scope), so every value is accepted, as
            // Ubuntu's kernel does for an existing process, 0 or PR_SET_PTRACER_ANY
            0x5961_6d61 => 0,
            // w22-s: PR_GET_SECUREBITS (setpriv, which apt's sandbox runs): only
            // SECBIT_KEEP_CAPS (bit 4) is kept here (PR_SET_KEEPCAPS)
            27 => (crate::task::with_current_task_mut(|t| t.caps.keep as i64).unwrap_or(0)) << 4,
            // w22-s: PR_SET_VMA (Chromium, Electron, glibc): PR_SET_VMA_ANON_NAME names an
            // anonymous mapping for /proc/<pid>/maps. The name is not kept (maps shows the
            // mapping without it), the call succeeds as on Ubuntu's kernel
            0x5356_4d41 if a[1] == 0 => 0,
            o => {
                prctl_unknown(o);
                EINVAL
            }
        },
        _ => return None,
    })
}

/// w22-s: an option `prctl` does not know (EINVAL) is named once in the kernel log, so the
/// next program that needs one shows which.
fn prctl_unknown(option: u64) {
    use core::sync::atomic::{AtomicU64, Ordering};
    // (options 0..127 one bit each; every larger one shares the last bit)
    static SEEN: [AtomicU64; 2] = [AtomicU64::new(0), AtomicU64::new(0)];
    let o = option.min(127);
    let bit = 1u64 << (o % 64);
    if SEEN[o as usize / 64].fetch_or(bit, Ordering::Relaxed) & bit != 0 {
        return;
    }
    let exe = crate::task::with_current_task_mut(|t| alloc::string::String::from(t.exe_path())).unwrap_or_default();
    crate::kprintln!("lx: prctl option {} ({:#x}) is not supported (EINVAL), first asked by {}", option, option, exe);
}

// wave10 G7b-1 begin
/// `prctl`'s names, dumpable flag, parent-death signal and subreaper on the kernel's
/// records (`lx::proc`'s attributes, which lx-proc sets the same way): `PR_SET_NAME`,
/// `PR_GET_NAME`, `PR_SET_PDEATHSIG`, `PR_GET_PDEATHSIG`, `PR_SET_DUMPABLE`,
/// `PR_GET_DUMPABLE`, `PR_SET_CHILD_SUBREAPER`, `PR_GET_CHILD_SUBREAPER`.
fn prctl_attr(a: [u64; 6]) -> i64 {
    use crate::lx::proc as mech;
    let (tid, pid) = super::proc::current_ids();
    match a[0] {
        PR_SET_NAME => {
            // Up to 15 bytes and the NUL (a longer name is cut, as Linux does)
            let mut comm = [0u8; 16];
            for i in 0..15 {
                match super::vfs::copy_in(a[1] + i as u64, 1) {
                    Ok(b) if b[0] != 0 => comm[i] = b[0],
                    Ok(_) => break,
                    Err(e) => return e,
                }
            }
            mech::thread_attrs_set(tid, pid, |t| t.comm = Some(comm));
            0
        }
        PR_GET_NAME => {
            let exe = crate::task::with_current_task_mut(|t| alloc::string::String::from(t.exe_path())).unwrap_or_default();
            copy_out(a[1], &mech::comm_or_exe(tid, &exe))
        }
        PR_SET_PDEATHSIG => {
            if a[1] > 64 {
                return EINVAL;
            }
            mech::thread_attrs_set(tid, pid, |t| t.pdeathsig = a[1] as u32);
            0
        }
        2 => copy_out(a[1], &(mech::thread_attrs(tid).pdeathsig as i32).to_le_bytes()),
        PR_SET_DUMPABLE => {
            if a[1] > 1 {
                return EINVAL;
            }
            mech::proc_attrs_set(pid, |p| p.dumpable = a[1] as u8);
            0
        }
        PR_GET_DUMPABLE => mech::proc_attrs(pid).dumpable as i64,
        PR_SET_CHILD_SUBREAPER => {
            mech::proc_attrs_set(pid, |p| p.subreaper = a[1] != 0);
            0
        }
        _ => copy_out(a[1], &(mech::proc_attrs(pid).subreaper as i32).to_le_bytes()),
    }
}
// wave10 G7b-1 end

/// `reboot(2)`: powers the machine off, halts or restarts it (after committing the pool),
/// as systemd and login managers do at the end of a shutdown. Needs `CAP_SYS_BOOT` and
/// the magic numbers that guard against stray calls.
///
/// # Arguments
/// * `magic` - `LINUX_REBOOT_MAGIC1`.
/// * `magic2` - One of the `LINUX_REBOOT_MAGIC2*` values.
/// * `cmd` - What to do (`LINUX_REBOOT_CMD_*`).
///
/// # Returns
/// `0` for the commands that return (Ctrl+Alt+Del handling), or a negative error.
fn sys_reboot(magic: u32, magic2: u32, cmd: u32, arg: u64) -> i64 {
    const MAGIC1: u32 = 0xfee1_dead;
    const MAGIC2: [u32; 4] = [672274793, 85072278, 369367448, 537993216];
    const CMD_RESTART: u32 = 0x0123_4567;
    const CMD_HALT: u32 = 0xcdef_0123;
    const CMD_POWER_OFF: u32 = 0x4321_fedc;
    const CMD_CAD_ON: u32 = 0x89ab_cdef;
    const CMD_CAD_OFF: u32 = 0;
    // wave15 GQ: Hydra's own commands (Linux answers EINVAL): the shutdown or restart is
    // starting (hydra-logind, before it ends every process): its screen shows now
    const CMD_HYDRA_SHUTTING_DOWN: u32 = 0x4859_4400;
    const CMD_HYDRA_RESTARTING: u32 = 0x4859_4401;
    // w26-p: suspend to RAM (hydra-logind's Suspend; Linux has no such command: EINVAL
    // there): returns after the wake (0) or when the sleep was given up (-errno); `arg`:
    // NULL or the test words (`fail=NAME`, `nos3`; arch::acpi_s5::SleepOptions)
    const CMD_HYDRA_SUSPEND: u32 = 0x4859_5300;
    // Linux checks the capability first: without it the answer is EPERM whatever the
    // arguments
    if !crate::task::with_current_task_mut(|t| t.caps.has(crate::task::tcb::Caps::SYS_BOOT)).unwrap_or(false) {
        return -1; // EPERM
    }
    if magic != MAGIC1 || !MAGIC2.contains(&magic2) {
        return -22; // EINVAL
    }
    match cmd {
        CMD_POWER_OFF | CMD_HALT => crate::arch::power::power_off(),
        CMD_RESTART => crate::arch::power::reboot(),
        CMD_CAD_ON | CMD_CAD_OFF => 0,
        // wave15 GQ
        CMD_HYDRA_SHUTTING_DOWN | CMD_HYDRA_RESTARTING => {
            crate::arch::power::announce(cmd == CMD_HYDRA_RESTARTING);
            0
        }
        // w26-p begin
        CMD_HYDRA_SUSPEND => {
            let words = if arg == 0 {
                alloc::vec::Vec::new()
            } else {
                match super::vfs::user_cstr(arg) {
                    Ok(w) => w,
                    Err(e) => return e,
                }
            };
            suspend(&words)
        }
        // w26-p end
        _ => -22,
    }
}

// w26-p begin
/// The suspend of [`sys_reboot`] (the kernel's sleep path; host builds: not supported).
#[cfg(target_os = "uefi")]
fn suspend(words: &[u8]) -> i64 {
    crate::arch::sleep::suspend(words)
}

#[cfg(not(target_os = "uefi"))]
fn suspend(_words: &[u8]) -> i64 {
    -95
}
// w26-p end
