//! # Linux ABI Compatibility Subsystem
//!
//! Provides in-kernel translation and execution of Linux x86_64 system calls
//! allowing unmodified standard binaries (e.g. musl, BusyBox, Qt6/KDE runtimes)
//! to execute natively on Hydra Microkernel.

#[cfg(target_os = "uefi")]
pub mod abac;
#[cfg(target_os = "uefi")]
pub mod abac_core;
#[cfg(target_os = "uefi")]
pub mod acl;
#[cfg(target_os = "uefi")]
pub mod admin;
#[cfg(target_os = "uefi")]
pub mod aio;
#[cfg(target_os = "uefi")]
pub mod blockdev;
#[cfg(target_os = "uefi")]
pub mod bpf;
#[cfg(target_os = "uefi")]
pub mod chardev;
// wave13 GSA: cgroup v2 interface files and their rules
#[cfg(target_os = "uefi")]
pub mod cgroup;
#[cfg(target_os = "uefi")]
pub mod cgroup_rules;
#[cfg(target_os = "uefi")]
pub mod devices;
// w20-k: the device mapper (/dev/mapper/control, dm-N block devices, dm-crypt)
#[cfg(target_os = "uefi")]
pub mod dm;
/// wave15 GD: DMI, PCI and USB information in sysfs, `/dev/bus/usb` (diagnostics stick D1).
pub mod hwinfo;
pub mod argnorm; // w19-a: 32-bit system call arguments
pub mod fsprobe; // wave16 GM
#[cfg(target_os = "uefi")]
pub mod drm;
#[cfg(target_os = "uefi")]
pub mod efivars;
#[cfg(target_os = "uefi")]
pub mod epoll;
#[cfg(target_os = "uefi")]
pub mod evdev;
#[cfg(target_os = "uefi")]
pub mod ns;
#[cfg(target_os = "uefi")]
pub mod fs;
#[cfg(target_os = "uefi")]
pub mod fuse;
#[cfg(target_os = "uefi")]
pub mod fuse_svc; // wave9 G6b-2
#[cfg(target_os = "uefi")]
pub mod itimer;
#[cfg(target_os = "uefi")]
pub mod inotify;
#[cfg(target_os = "uefi")]
pub mod io_uring;
#[cfg(target_os = "uefi")]
pub mod futex;
#[cfg(target_os = "uefi")]
pub mod memfd;
#[cfg(target_os = "uefi")]
pub mod misc;
#[cfg(target_os = "uefi")]
pub mod execve;
#[cfg(target_os = "uefi")]
pub mod mm;
#[cfg(target_os = "uefi")]
pub mod mount;
// wave8 GF begin: a mount namespace's whole table as bytes (vfs-server <-> the kernel's copy)
pub mod mntrec;
// wave8 GF end
#[cfg(target_os = "uefi")]
pub mod extra;
#[cfg(target_os = "uefi")]
pub mod fanotify;
#[cfg(target_os = "uefi")]
pub mod limits;
#[cfg(target_os = "uefi")]
pub mod live;
#[cfg(target_os = "uefi")]
pub mod locks;
#[cfg(target_os = "uefi")]
pub mod landlock;
/// Segment calls for 32-bit code: set_thread_area, get_thread_area, modify_ldt, arch_prctl.
#[cfg(target_os = "uefi")]
pub mod ldt;
#[cfg(target_os = "uefi")]
pub mod proc;
#[cfg(target_os = "uefi")]
pub mod pidfd;
#[cfg(target_os = "uefi")]
pub mod perf;
#[cfg(target_os = "uefi")]
pub mod pty;
#[cfg(target_os = "uefi")]
pub mod prof;
#[cfg(target_os = "uefi")]
pub mod ptrace;
#[cfg(target_os = "uefi")]
pub mod recent;
#[cfg(target_os = "uefi")]
pub mod process;
#[cfg(target_os = "uefi")]
pub mod ptimer;
pub mod clockjump; // w26-p review 2: deadlines on clocks that jump (plain logic)
#[cfg(target_os = "uefi")]
pub mod rtnetlink;
#[cfg(target_os = "uefi")]
pub mod seccomp;
#[cfg(target_os = "uefi")]
pub mod select;
#[cfg(target_os = "uefi")]
pub mod snd;
#[cfg(target_os = "uefi")]
pub mod syscalls;
#[cfg(target_os = "uefi")]
pub mod sysv;
#[cfg(target_os = "uefi")]
pub mod tty;
#[cfg(target_os = "uefi")]
pub mod types;
#[cfg(target_os = "uefi")]
pub mod unix;
#[cfg(target_os = "uefi")]
pub mod userfaultfd;
#[cfg(target_os = "uefi")]
pub mod vfs;
#[cfg(target_os = "uefi")]
pub mod xfer;
/// wave13 G13C: per-process I/O counters (`/proc/<pid>/io`)
pub mod ioacct;
// wave16 GI begin: 32-bit (i386) programs
#[cfg(target_os = "uefi")]
pub mod ia32;
// wave16 GI end
// wave16 GR: the screen as a picture for hydra-shot (device 1:250)
#[cfg(target_os = "uefi")]
pub mod screen;
// w23-n: the Wi-Fi driver for the NetworkManager stand-in (device 1:251)
#[cfg(target_os = "uefi")]
pub mod wifictl;
// w24-t: /dev/rfkill, the Bluetooth adapter's switch (device 10:242)
#[cfg(target_os = "uefi")]
pub mod rfkill;
// w25-t: /dev/uhid, user-space HID devices (device 10:239; bluetoothd's HID over GATT)
#[cfg(target_os = "uefi")]
pub mod uhid;
#[cfg(target_os = "uefi")]
pub mod uhid_xlate;
// w31-q: /dev/ntsync, NT synchronization objects for Wine and Proton (device 10:125)
#[cfg(target_os = "uefi")]
pub mod ntsync;
pub mod ntsync_core;
// w31-q: rename/link through the caller's own /proc/self/fd/N/... (pressure-vessel)
pub mod magic2;
// w26-d: USB printers: usbfs on their /dev/bus/usb nodes, /dev/usb/lpN (usblp.rs; usbfs.rs is
// its URB machine)
pub mod usbfs;
#[cfg(target_os = "uefi")]
pub mod usblp;
// w28-s: usbfs for every other USB device (usbdevfs.rs; usbgen.rs is its URB machine)
pub mod usbgen;
#[cfg(target_os = "uefi")]
pub mod usbdevfs;
// w30-u: the USB camera's /dev/video0, sysfs and udev files (video-server serves the node)
#[cfg(target_os = "uefi")]
pub mod v4l2dev;
/// wave13 G13C: udev's name encoding for the device records
pub mod udev_names;
// A host test build (not the UEFI target) supplies these modules itself: the real files it
// compiles and stubs for the rest (`tests/host-t29`).
#[cfg(not(target_os = "uefi"))]
pub use crate::compat::linux_host::*;

use alloc::string::String;
use alloc::vec::Vec;
use spin::Mutex;
use x86_64::VirtAddr;

use crate::arch::syscall::SyscallFrame;
pub use epoll::*;
pub use memfd::*;
pub use syscalls::*;
pub use types::*;

/// Linux ABI subsystem diagnostic counters.
#[derive(Debug, Clone, Copy, Default)]
pub struct LinuxSyscallStats {
    /// Total number of Linux system calls intercepted.
    pub total_calls: u64,
    /// Number of file and I/O system calls dispatched (`read`, `write`, `openat`, etc.).
    pub io_calls: u64,
    /// Number of virtual memory management calls dispatched (`mmap`, `brk`, `mprotect`).
    pub memory_calls: u64,
    /// Number of process lifecycle calls dispatched (`clone`, `exit`, `wait4`).
    pub process_calls: u64,
    /// Number of architecture-specific control calls dispatched (`arch_prctl`).
    pub arch_prctl_calls: u64,
    /// Number of time/clock system calls dispatched (`clock_gettime`, `nanosleep`).
    pub time_calls: u64,
    /// Number of unhandled or unimplemented Linux system call numbers.
    pub unknown_calls: u64,
}

/// Global diagnostic counter singleton tracking Linux ABI system call activity.
pub static LINUX_STATS: Mutex<LinuxSyscallStats> = Mutex::new(LinuxSyscallStats {
    total_calls: 0,
    io_calls: 0,
    memory_calls: 0,
    process_calls: 0,
    arch_prctl_calls: 0,
    time_calls: 0,
    unknown_calls: 0,
});

/// Answers, without the kernel lock, the system calls that only read the caller's own
/// identity (`getpid`, `gettid`, `getppid`, `getuid`, `getgid`, `geteuid`, `getegid`) and
/// private futex wakes: many threads call them at once, and the lock would make each wait for
/// the others' whole system calls. Identities come from a per-CPU cache (no lock); a wake
/// takes the futex queue's lock, and the scheduler's when it wakes a waiter.
///
/// Called at system call entry with interrupts off. Pending signals are delivered at the
/// next trap or system call (within a tick).
///
/// # Returns
/// The result, or `None` when the call must take the normal path: another call, a Hydra
/// (non-Linux) task, a task with a seccomp filter or a tracer, or system call tracing on.
pub fn fast_syscall(frame: &SyscallFrame) -> Option<i64> {
    const GETPPID: u64 = 110;
    const FUTEX: u64 = 202;
    let nr = frame.rax;
    let slot = match nr {
        SYS_GETPID => 2,
        SYS_GETTID => 3,
        GETPPID => 4,
        SYS_GETUID => 5,
        SYS_GETGID => 6,
        SYS_GETEUID => 7,
        SYS_GETEGID => 8,
        // Only a private wake; anything else about futexes takes the normal path
        FUTEX if futex::fast_wake_op(frame.rsi as i32, frame.r9 as u32) => 9,
        _ => return None,
    };
    if TRACE_SYSCALLS.load(core::sync::atomic::Ordering::Relaxed) {
        return None;
    }
    let answers = ident_answers()?;
    if nr == FUTEX {
        return Some(futex::fast_wake(answers[9 - 2], frame.rdi, frame.rdx as u32, frame.rsi as i32, frame.r9 as u32));
    }
    Some(answers[slot - 2] as i64)
}

/// The calling task's answers to the identity calls and its address space (getpid,
/// gettid, getppid, getuid, getgid, geteuid, getegid, futex space), from this CPU's cache
/// when nothing changed since it was filled (no lock), otherwise computed and cached.
///
/// # Returns
/// `None` for a task the fast path does not serve (a Hydra task, or one with a seccomp
/// filter or a tracer).
fn ident_answers() -> Option<[u64; 8]> {
    use core::sync::atomic::Ordering::{Acquire, Relaxed, Release};
    let cpu = crate::arch::percpu::cpu().min(crate::arch::smp::MAX_CPUS - 1);
    let cache = &IDENT_CACHE[cpu];
    let epoch = IDENT_EPOCH.load(Acquire);
    let tid = crate::task::CURRENT_TID.load(Acquire);
    // This CPU's answers for the task it runs, if nothing changed since (no lock at all)
    if tid != 0 && cache[1].load(Relaxed) == tid && cache[0].load(Acquire) == epoch {
        let mut a = [0u64; 8];
        for (k, v) in a.iter_mut().enumerate() {
            *v = cache[2 + k].load(Relaxed);
        }
        return Some(a);
    }
    // This task's seccomp filter and tracer (other tasks' do not matter)
    let (linux, filtered, tgid, tid, ids, space) = crate::task::with_current_task_mut(|t| {
        (
            t.personality == crate::task::TaskPersonality::Linux,
            t.seccomp.mode != 0,
            t.tgid,
            t.id.0,
            [t.uid, t.gid, t.euid, t.egid],
            t.mm.as_ref().map_or(t.tgid, |m| alloc::sync::Arc::as_ptr(m) as u64),
        )
    })?;
    if !linux || filtered || ptrace::is_traced(tid) {
        return None;
    }
    let answers = [
        // (wave17 G17-A: the task's own view IDs: its numbers in its own PID namespace)
        crate::lx::procview_kernel::own_number(tgid),
        crate::lx::procview_kernel::own_number(tid),
        proc::getppid() as u64,
        ns::id_for_caller(ids[0], false) as u64,
        ns::id_for_caller(ids[1], true) as u64,
        ns::id_for_caller(ids[2], false) as u64,
        ns::id_for_caller(ids[3], true) as u64,
        space,
    ];
    // Kept under the epoch read before they were computed: a change meanwhile makes them
    // stale at once (only this CPU writes its cache, with interrupts off)
    cache[0].store(0, Release);
    for (k, v) in answers.iter().enumerate() {
        cache[2 + k].store(*v, Relaxed);
    }
    cache[1].store(tid, Relaxed);
    cache[0].store(epoch, Release);
    Some(answers)
}

/// Bumped by whatever can change what the identity system calls answer (credentials,
/// namespaces, execve, seccomp, ptrace, a task's exit, a new parent): the per-CPU cached
/// answers of [`fast_syscall`] are then stale. Starts at 1 (0 marks an empty cache).
static IDENT_EPOCH: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(1);

/// Per CPU: the epoch and task of the cached answers, then getpid, gettid, getppid, getuid,
/// getgid, geteuid, getegid and the futex address space.
static IDENT_CACHE: [[core::sync::atomic::AtomicU64; 10]; crate::arch::smp::MAX_CPUS] =
    [const { [const { core::sync::atomic::AtomicU64::new(0) }; 10] }; crate::arch::smp::MAX_CPUS];

/// The identity epoch (see [`IDENT_EPOCH`]): `crate::lx`'s per-CPU caller identities are
/// valid while it stays the same.
pub fn ident_epoch() -> u64 {
    IDENT_EPOCH.load(core::sync::atomic::Ordering::Acquire)
}

/// Something that the identity system calls answer may have changed (see [`IDENT_EPOCH`]).
pub fn ident_changed() {
    IDENT_EPOCH.fetch_add(1, core::sync::atomic::Ordering::AcqRel);
}

/// Whether system call `nr` may change what the identity calls answer: the set*id family,
/// setgroups, capset, execve(at), prctl, seccomp, ptrace, unshare and setns.
pub fn changes_identity(nr: u64) -> bool {
    matches!(nr, 59 | 322 | 101 | 105 | 106 | 113 | 114 | 116 | 117 | 119 | 122 | 123 | 126 | 157 | 272 | 308 | 317)
}

// wave10 G8-1 begin
/// [`changes_identity`] for a call with first argument `arg0`: of `ptrace`'s requests only
/// those that make or end a tracing (TRACEME, ATTACH, SEIZE, DETACH; a traced thread takes
/// no lock-free path) change what the cached identities say. The requests on an attached
/// tracee (PEEK/POKE/GETREGS/CONT/SINGLESTEP...) no longer make every thread in the system
/// rebuild its cache.
pub fn changes_identity_of(nr: u64, arg0: u64) -> bool {
    if nr == 101 {
        return matches!(arg0, 0 | 16 | 17 | 0x4206);
    }
    changes_identity(nr)
}
// wave10 G8-1 end

/// High-level Linux system call dispatcher called by the hardware SYSCALL trampoline
/// when the active task personality is set to Linux.
///
/// # Arguments
///
/// * `frame` - Mutable reference to the saved user CPU register frame on the kernel stack.
///
/// # Returns
///
/// The 64-bit integer result or negative errno code returned to user space.
pub fn dispatch_linux_syscall(frame: &mut SyscallFrame) -> i64 {
    let num = frame.rax;
    let arg0 = frame.rdi;
    let arg1 = frame.rsi;
    let arg2 = frame.rdx;
    let arg3 = frame.r10;
    let arg4 = frame.r8;
    let arg5 = frame.r9;

    {
        let mut stats = LINUX_STATS.lock();
        stats.total_calls += 1;
    }

    let t0 = prof::start();
    if let seccomp::Verdict::Return(r) = seccomp::check(frame) {
        prof::syscall(num, t0);
        return r;
    }
    let _ = (num, arg0, arg1, arg2, arg3, arg4, arg5);
    // wave15 GO begin: mach-server's private numbers serve macOS programs only (their Mach
    // traps reach it through `linux_call`); a Linux process gets ENOSYS
    if (crate::ipc::protocol::LX_MACH_MSG..=crate::ipc::protocol::LX_MACH_MSG + 0xF).contains(&num)
        && crate::task::current_personality() != crate::task::TaskPersonality::MacOs
    {
        prof::syscall(num, t0);
        return -38;
    }
    // wave15 GO end
    // w19-a: the 32-bit arguments as Linux reads them (`argnorm`), for the call only: the
    // program gets its registers back as it left them
    let mut cut = frame_args(frame);
    let orig = argnorm::normalize(num, &mut cut);
    if orig.is_some() {
        set_frame_args(frame, &cut);
    }
    // Calls moved to the ring-3 Linux server (wave 3: the forwarding table, `crate::lx`)
    // (w31-q: a name call (rename, link, symlink, mkdir, unlink, ...) through the caller's own
    // /proc/self/fd/N/...: `magic2`)
    let r = match magic2::two_path(frame, num).or_else(|| crate::lx::forward(frame)) {
        Some(r) => r,
        None => dispatch_checked(frame),
    };
    if let Some(o) = orig {
        let mut now = frame_args(frame);
        argnorm::restore(num, &mut now, &o);
        set_frame_args(frame, &now);
    }
    ioacct::syscall_done(num, r); // wave13 G13C: /proc/<pid>/io
    // w27-c review 1 (K2): a memory.max check the call's kernel-side page fills made due
    if cgroup::MEM_LIMITED.load(core::sync::atomic::Ordering::Relaxed) {
        cgroup::syscall_end();
    }
    prof::syscall(num, t0);
    if t0 != 0 {
        prof::slow(num, r, arg0, arg1, arg2, t0);
    }
    if t0 != 0 && (num == SYS_POLL || num == SYS_PPOLL) {
        slow_poll(arg0, arg1, t0, r);
    }
    r
}

// w19-a begin
/// The six argument registers of a system call (`rdi`, `rsi`, `rdx`, `r10`, `r8`, `r9`).
#[inline]
pub(crate) fn frame_args(f: &SyscallFrame) -> [u64; 6] {
    [f.rdi, f.rsi, f.rdx, f.r10, f.r8, f.r9]
}

/// Sets the six argument registers of a system call (see [`frame_args`]).
#[inline]
pub(crate) fn set_frame_args(f: &mut SyscallFrame, a: &[u64; 6]) {
    f.rdi = a[0];
    f.rsi = a[1];
    f.rdx = a[2];
    f.r10 = a[3];
    f.r8 = a[4];
    f.r9 = a[5];
}
// w19-a end

/// Logs a `poll`/`ppoll` that blocked for longer than half a second while profiling: the
/// program, how long, and each descriptor it waited on (as `/proc/self/fd` shows it, with
/// the peer process of a Unix socket). Fixed multi-second waits are usually a service
/// that never answers.
///
/// # Arguments
/// * `fds_ptr`, `nfds` - The call's `struct pollfd` array (still the caller's memory).
/// * `t0` - Start time from [`prof::start`].
/// * `ret` - The call's result.
fn slow_poll(fds_ptr: u64, nfds: u64, t0: u64, ret: i64) {
    if t0 == 0 {
        return;
    }
    let ms = crate::arch::pit::now_ns().saturating_sub(t0) / 1_000_000;
    if ms < 500 {
        return;
    }
    let exe = crate::task::with_current_task_mut(|t| alloc::string::String::from(t.exe_path())).unwrap_or_default();
    let (_, pid) = proc::current_ids();
    let tid = crate::task::CURRENT_TID.load(core::sync::atomic::Ordering::Relaxed);
    crate::kprintln!("[prof] slow poll: pid {} tid {} {} {} fds, waited {} ms -> {}", pid, tid, exe, nfds, ms, ret);
    if fds_ptr == 0 {
        return;
    }
    for i in 0..nfds.min(8) {
        // struct pollfd { int fd; short events; short revents; }
        let p = (fds_ptr + i * 8) as *const i32;
        let fd = unsafe { core::ptr::read_unaligned(p) };
        let ev = unsafe { core::ptr::read_unaligned((p as *const i16).add(2)) };
        if fd < 0 {
            continue;
        }
        let link = vfs::fd_link(&alloc::format!("/proc/self/fd/{}", fd)).unwrap_or_default();
        crate::kprintln!("[prof]   fd {} events {:#x} {}", fd, ev, link);
    }
}

/// Runs a system call that seccomp has already allowed. Calls made by the kernel on a
/// program's behalf (see [`nested`]) start here: seccomp filters only the program's own calls.
///
/// # Arguments
///
/// * `frame` - Saved user registers holding the call number and arguments.
///
/// # Returns
///
/// The call's result or a negative errno.
pub(crate) fn dispatch_checked(frame: &mut SyscallFrame) -> i64 {
    let num = frame.rax;
    let arg0 = frame.rdi;
    let arg1 = frame.rsi;
    let arg2 = frame.rdx;
    let arg3 = frame.r10;
    let arg4 = frame.r8;
    let arg5 = frame.r9;
    // wave16 GK begin: ppoll's signal mask (arg3, `sigsetsize` arg4), in force during the
    // wait only, as pselect6's: a signal it lets through ends the wait with EINTR and its
    // handler runs under it (`ppoll(NULL, 0, NULL, &mask)` waits as `sigsuspend`). The call
    // itself runs as a ppoll without a mask.
    if num == SYS_PPOLL && arg3 != 0 {
        if arg4 != 8 {
            return -EINVAL;
        }
        if !user_ok(arg3, 8, false) {
            return -EFAULT;
        }
        // SAFETY: the 8 bytes were just made present
        let mask = unsafe { *(arg3 as *const u64) };
        let old = proc::temp_mask(mask);
        frame.r10 = 0;
        let r = dispatch_checked(frame);
        frame.r10 = arg3;
        if let Some(old) = old {
            proc::end_temp_mask(old);
            if r == proc::ERESTARTSYS {
                return -EINTR;
            }
        }
        return r;
    }
    // wave16 GK end
    match num {
        317 => return seccomp::sys_seccomp(arg0, arg1, arg2),
        101 => return ptrace::sys_ptrace(arg0, arg1, arg2, arg3),
        323 => return userfaultfd::sys_userfaultfd(arg0),
        298 => return perf::sys_perf_event_open(arg0, arg1, arg2, arg3, arg4),

        // syslog, ustat, sysfs, vhangup, acct, swapon, swapoff, quotactl, quotactl_fd
        103 | 136 | 139 | 153 | 163 | 167 | 168 | 179 | 443 => return admin::dispatch(num, [arg0, arg1, arg2, arg3, arg4, arg5]),
        // fanotify_init, fanotify_mark, open_by_handle_at
        300 | 301 => return fanotify::dispatch(num, [arg0, arg1, arg2, arg3, arg4, arg5]),
        304 => return fanotify::open_by_handle_at(arg0, arg1, arg2),
        // io_uring_setup, io_uring_enter, io_uring_register
        425..=427 => return io_uring::dispatch(frame, num, [arg0, arg1, arg2, arg3, arg4, arg5]),
        // landlock_create_ruleset, landlock_add_rule, landlock_restrict_self
        444..=446 => return landlock::dispatch(num, [arg0, arg1, arg2, arg3, arg4, arg5]),
        // preadv, pwritev, preadv2, pwritev2, sendfile, copy_file_range, splice, tee, vmsplice
        295 | 296 | 327 | 328 | 40 | 326 | 275 | 276 | 278 => return xfer::dispatch(frame, num),
        // open_tree, move_mount, fsopen, fsconfig, fsmount, fspick, mount_setattr
        428..=433 | 442 => {
            if let Err(e) = landlock::check_mount() {
                return e;
            }
            // (w26-k: a plain open_tree of a path is an O_PATH openat, forwarded as one)
            if num == 428 {
                if let Some(r) = mount::open_tree_plain(frame, arg0, arg1, arg2) {
                    return r;
                }
            }
            return mount::dispatch_new(num, [arg0, arg1, arg2, arg3, arg4, arg5]);
        }
        // statmount, listmount
        457 | 458 => return mount::dispatch_new(num, [arg0, arg1, arg2, arg3, arg4, arg5]),
        // pivot_root, mount, umount2
        155 | 165 | 166 => {
            if let Err(e) = landlock::check_mount() {
                return e;
            }
            if let Some(r) = mount::dispatch(num, [arg0, arg1, arg2, arg3, arg4, arg5]) {
                return r;
            }
        }
        // io_setup, io_destroy, io_getevents, io_submit, io_cancel, io_pgetevents
        206..=210 | 333 => return aio::dispatch(frame, num),
        // openat2, epoll_pwait2, pidfd_getfd, process_madvise, process_mrelease
        437 | 441 | 438 | 440 | 448 => return recent::dispatch(frame, num),
        // modify_ldt; set_thread_area and get_thread_area exist only in the 32-bit table
        // (int $0x80, see ldt::int80), as on Linux
        154 => return ldt::sys_modify_ldt(arg0, arg1, arg2),
        205 | 211 => return -ENOSYS,
        // futex_waitv, futex_wake, futex_wait, futex_requeue
        449 => return futex::sys_futex_waitv(arg0, arg1, arg2, arg3, arg4),
        454 => return futex::sys_futex_wake(arg0, arg1, arg2, arg3),
        455 => return futex::sys_futex_wait(arg0, arg1, arg2, arg3, arg4, arg5),
        456 => return futex::sys_futex_requeue(arg0, arg1, arg2, arg3),
        // rt_sigqueueinfo, rt_tgsigqueueinfo
        129 => return proc::sys_rt_sigqueueinfo(arg0 as u32 as u64, None, arg1, arg2),
        297 => return proc::sys_rt_sigqueueinfo(arg0 as u32 as u64, Some(arg1 as u32 as u64), arg2, arg3),
        // System V shared memory's mapping half: shmat (after lx-ipc's answer), shmdt (every
        // other System V call is lx-ipc's)
        30 | 67 => {
            if let Some(r) = sysv::dispatch(num, [arg0, arg1, arg2, arg3, arg4, arg5]) {
                return r;
            }
        }
        // mq_open, mq_unlink, mq_timedsend, mq_timedreceive, mq_notify, mq_getsetattr
        // readahead, mbind, set_mempolicy, migrate_pages, move_pages, process_vm_readv/writev,
        // kcmp, sched_setattr/getattr, set_mempolicy_home_node, cachestat, mseal
        // adjtimex, clock_adjtime, settimeofday, clock_settime,
        // pkey_mprotect, memfd_secret, map_shadow_stack, lsm_get/set_self_attr, lsm_list_modules
        187 | 237 | 238 | 256 | 279 | 310..=312 | 314 | 315 | 450 | 451 | 462 | 159 | 305 | 164 | 227 | 329 | 447 | 453 | 459..=461 => {
            if let Some(r) = extra::dispatch(num, [arg0, arg1, arg2, arg3, arg4, arg5]) {
                return r;
            }
        }
        // setns
        308 => return ns::sys_setns(arg0, arg1),

        222..=226 => {
            if let Some(r) = ptimer::dispatch(num, [arg0, arg1, arg2, arg3, arg4, arg5]) {
                return r;
            }
        }
        78 | 100 | 132 | 135 | 148 | 219 | 235 | 261 | 309 | 324 => {
            if let Some(r) = misc::dispatch(num, [arg0, arg1, arg2, arg3, arg4, arg5]) {
                return r;
            }
        }
        // (w28-v: SIOCGIFHWADDR on /dev/net/tun is the attached interface's: lx-net's)
        16 if ((0x8910..=0x8933).contains(&arg1) || arg1 == 0x8942) && !(arg1 == 0x8927 && crate::lx::obj::current_kind(arg0) == Some(crate::ipc::protocol::LX_OBJ_KIND_TUN)) => {
            // Network interface queries (SIOCGIF*) on a socket
            if let Some(r) = rtnetlink::interface_ioctl(arg1, arg2) {
                return r;
            }
        }
        272 => return ns::sys_unshare(arg0),
        _ => {}
    }

    if let Some(r) = dispatch_process_calls(frame, num, [arg0, arg1, arg2, arg3, arg4, arg5]) {
        LINUX_STATS.lock().process_calls += 1;
        return r;
    }

    if let Some(r) = process::dispatch(num, [arg0, arg1, arg2, arg3, arg4, arg5]) {
        LINUX_STATS.lock().process_calls += 1;
        return r;
    }

    if let Some(r) = chardev::dispatch(num, [arg0, arg1, arg2, arg3, arg4, arg5]) {
        return r;
    }

    if let Some(r) = vfs::dispatch(num, [arg0, arg1, arg2, arg3, arg4, arg5]) {
        LINUX_STATS.lock().io_calls += 1;
        return r;
    }

    if matches!(num, SYS_MMAP | SYS_MUNMAP | SYS_MPROTECT | SYS_BRK | SYS_MREMAP | SYS_MADVISE | SYS_MINCORE | SYS_MSYNC) {
        if let Some(mm) = mm::current_mm() {
            LINUX_STATS.lock().memory_calls += 1;
            return match num {
                SYS_MMAP => mm::sys_mmap(&mm, arg0, arg1, arg2, arg3, (arg4 as i32) as i64, arg5),
                SYS_MUNMAP => mm::sys_munmap(&mm, arg0, arg1),
                SYS_MPROTECT => mm::sys_mprotect(&mm, arg0, arg1, arg2),
                SYS_BRK => mm::sys_brk(&mm, arg0),
                SYS_MREMAP => mm::sys_mremap(&mm, arg0, arg1, arg2, arg3, arg4),
                SYS_MADVISE => mm::sys_madvise(&mm, arg0, arg1, arg2),
                SYS_MINCORE => mm::sys_mincore(&mm, arg0, arg1, arg2),
                _ => mm::sys_msync(&mm, arg0, arg1, arg2),
            };
        }
    }

    match num {
        SYS_READ => {
            // sys_read(fd: int, buf: void*, count: size_t)
            let fd = arg0 as usize;
            let ptr = arg1 as *mut u8;
            let count = (arg2 as usize).min(1024 * 1024);
            if ptr.is_null() && count > 0 {
                return -EFAULT;
            }
            if count == 0 {
                return 0;
            }

            if !crate::memory::vm::prefault_current(ptr as u64, count as u64, true) {
                return -EFAULT;
            }

            let slice = unsafe { core::slice::from_raw_parts_mut(ptr, count) };
            let read_errno = |e: &'static str| match e {
                // Write-only or O_PATH
                "File not opened for reading" => -EBADF,
                e => crate::fs::fd::io_errno(e).unwrap_or(-EIO),
            };
            // Files outside the descriptor table's lock (a FUSE daemon may take a while)
            if let Some(mut desc) = vnode_desc(fd) {
                return desc.read(slice).map_or_else(read_errno, |n| n as i64);
            }
            crate::task::with_current_fds_mut(|fds| {
                if let Some(desc) = fds.get_mut(fd) {
                    desc.read(slice).map_or_else(read_errno, |n| n as i64)
                } else {
                    -EBADF
                }
            })
        }

        SYS_WRITE => {
            // sys_write(fd: int, buf: const void*, count: size_t)
            let fd = arg0 as usize;
            let ptr = arg1 as *const u8;
            let count = arg2 as usize;
            if ptr.is_null() && count > 0 {
                return -EFAULT;
            }
            if count == 0 {
                return 0;
            }
            if !crate::memory::vm::prefault_current(ptr as u64, count as u64, false) {
                return -EFAULT;
            }

            let slice = unsafe { core::slice::from_raw_parts(ptr, count) };
            // Files outside the descriptor table's lock (a FUSE daemon may take a while)
            if let Some(mut desc) = vnode_desc(fd) {
                return desc.write(slice).map_or_else(write_errno, |n| n as i64);
            }
            let res = crate::task::with_current_fds_mut(|fds| {
                if let Some(desc) = fds.get_mut(fd) {
                    match desc.write(slice) {
                        Ok(n) => n as i64,
                        Err(e) => write_errno(e),
                    }
                } else {
                    -EBADF
                }
            });
            res
        }

        SYS_OPEN => {
            // sys_open(filename: const char*, flags: int, mode: mode_t)
            let path_ptr = arg0 as *const u8;
            let flags = arg1 as u64;
            let path = match read_user_string(path_ptr) {
                Some(p) => p,
                None => return -EFAULT,
            };

            open_path(&path, flags)
        }

        SYS_CLOSE => {
            // sys_close(fd: int)
            let fd = arg0 as usize;
            crate::task::with_current_fds_mut(|fds| {
                match fds.close(fd) {
                    Ok(_) => 0,
                    Err(_) => -EBADF,
                }
            })
        }

        SYS_STAT | SYS_LSTAT => {
            // sys_stat(filename: const char*, statbuf: struct stat*)
            let path_ptr = arg0 as *const u8;
            let stat_ptr = arg1 as *mut LinuxStat;
            if !user_ok(arg1, core::mem::size_of::<LinuxStat>() as u64, true) {
                return -EFAULT;
            }
            let path = match read_user_string(path_ptr) {
                Some(p) => p,
                None => return -EFAULT,
            };

            let mut statbuf = LinuxStat::default();
            if let Some(pseudo) = fs::match_pseudo_path(&path) {
                pseudo.stat(&mut statbuf);
                unsafe { *stat_ptr = statbuf; }
                0
            } else {
                match crate::fs::ZfsClient::file_stat(&path) {
                    Ok(st) => {
                        let is_dir = st.obj_type == crate::fs::zfs::DnodeType::Directory;
                        statbuf.st_dev = 2;
                        statbuf.st_ino = st.obj_id;
                        statbuf.st_nlink = 1;
                        statbuf.st_size = st.size as i64;
                        statbuf.st_mode = if is_dir { S_IFDIR | 0o755 } else { S_IFREG | 0o644 };
                        statbuf.st_blksize = 4096;
                        unsafe { *stat_ptr = statbuf; }
                        0
                    }
                    Err(_) => -ENOENT,
                }
            }
        }

        SYS_FSTAT => {
            // sys_fstat(fd: int, statbuf: struct stat*)
            let fd = arg0 as usize;
            let stat_ptr = arg1 as *mut LinuxStat;
            if !user_ok(arg1, core::mem::size_of::<LinuxStat>() as u64, true) {
                return -EFAULT;
            }

            let mut statbuf = LinuxStat::default();
            crate::task::with_current_fds_mut(|fds| {
                if let Some(desc) = fds.get(fd) {
                    match desc {
                        crate::fs::FileDescriptor::ConsoleIn
                        | crate::fs::FileDescriptor::ConsoleOut
                        | crate::fs::FileDescriptor::ConsoleErr => {
                            statbuf.st_mode = S_IFCHR | 0o666;
                            statbuf.st_rdev = 5;
                            unsafe { *stat_ptr = statbuf; }
                            0
                        }
                        crate::fs::FileDescriptor::File { path, .. } => {
                            if let Ok(st) = crate::fs::ZfsClient::file_stat(path) {
                                let is_dir = st.obj_type == crate::fs::zfs::DnodeType::Directory;
                                statbuf.st_mode = if is_dir { S_IFDIR | 0o755 } else { S_IFREG | 0o644 };
                                statbuf.st_size = st.size as i64;
                                statbuf.st_blksize = 4096;
                                unsafe { *stat_ptr = statbuf; }
                                0
                            } else {
                                -ENOENT
                            }
                        }
                        crate::fs::FileDescriptor::PipeRead(_) | crate::fs::FileDescriptor::PipeWrite(_) => {
                            statbuf.st_mode = S_IFIFO | 0o600;
                            unsafe { *stat_ptr = statbuf; }
                            0
                        }
                        _ => {
                            statbuf.st_mode = S_IFREG | 0o644;
                            unsafe { *stat_ptr = statbuf; }
                            0
                        }
                    }
                } else {
                    -EBADF
                }
            })
        }

        SYS_LSEEK => {
            // sys_lseek(fd: int, offset: off_t, whence: int)
            // whence: 0 = SEEK_SET, 1 = SEEK_CUR, 2 = SEEK_END
            let fd = arg0 as usize;
            let offset = arg1 as i64;
            let whence = arg2 as u32;

            crate::task::with_current_fds_mut(|fds| {
                if let Some(desc) = fds.get_mut(fd) {
                    match desc {
                        crate::fs::FileDescriptor::File { path, cursor, .. } => {
                            let file_size = crate::fs::ZfsClient::file_stat(path).map(|st| st.size).unwrap_or(0) as i64;
                            // (wave7 G7-7: SEEK_CUR in one step on the shared offset)
                            if whence == 1 {
                                return cursor.seek_by(offset).map_or_else(|e| e, |p| p as i64);
                            }
                            let new_cursor = match whence {
                                0 => offset,
                                // (past i64::MAX: EOVERFLOW, the offset kept — 7-7 review)
                                2 => match file_size.checked_add(offset) {
                                    Some(v) => v,
                                    None => return -75,
                                },
                                _ => return -EINVAL,
                            };
                            if new_cursor < 0 {
                                return -EINVAL;
                            }
                            cursor.set(new_cursor as usize);
                            new_cursor
                        }
                        // memfd_create files (and /proc snapshots): seekable like files
                        crate::fs::FileDescriptor::MemFd { memfd, .. } => {
                            let mut m = memfd.lock();
                            let size = m.size() as i64;
                            let new_cursor = match whence {
                                0 => offset,
                                1 => m.cursor as i64 + offset,
                                2 => size + offset,
                                3 if offset < size => offset, // SEEK_DATA: no holes
                                4 if offset < size => size,   // SEEK_HOLE: only past the end
                                3 | 4 => return -ENXIO,
                                _ => return -EINVAL,
                            };
                            if new_cursor < 0 {
                                return -EINVAL;
                            }
                            m.cursor = new_cursor as usize;
                            new_cursor
                        }
                        _ => -ESPIPE,
                    }
                } else {
                    -EBADF
                }
            })
        }

        SYS_MMAP => {
            // sys_mmap(addr: void*, length: size_t, prot: int, flags: int, fd: int, offset: off_t)
            let _hint_addr = arg0;
            let length = arg1 as usize;
            let _prot = arg2;
            let flags = arg3;
            let fd = arg4 as i32;

            if length == 0 {
                return -EINVAL;
            }

            let aligned_len = (length + 4095) & !4095;

            // Check if fd is a shared memory descriptor (memfd)
            if fd >= 0 {
                let is_memfd = crate::task::with_current_fds_mut(|fds| {
                    if let Some(crate::fs::FileDescriptor::MemFd { memfd, .. }) = fds.get(fd as usize) {
                        Some(memfd.clone())
                    } else {
                        None
                    }
                });

                if let Some(memfd) = is_memfd {
                    let frames = match memfd.lock().frames_for(aligned_len) {
                        Some(f) => f,
                        None => return -ENOMEM,
                    };
                    return match crate::memory::vm::map_into_kernel_space(&frames, true) {
                        Some(vaddr) => vaddr as i64,
                        None => -ENOMEM,
                    };
                }
            }

            // Strategy: Anonymous memory allocation via kernel heap/frame allocator
            if (flags & MAP_ANONYMOUS) != 0 || fd == -1 {
                let buffer = alloc::vec![0u8; aligned_len].into_boxed_slice();
                let vaddr = buffer.as_ptr() as u64;

                // Mark pages USER_ACCESSIBLE
                if let Err(_) = crate::memory::paging::make_user_accessible(VirtAddr::new(vaddr), aligned_len) {
                    return -ENOMEM;
                }

                // Prevent Rust from deallocating the buffer when it goes out of scope
                core::mem::forget(buffer);
                vaddr as i64
            } else {
                // File-backed mapping
                let fd = fd as usize;
                let mut data = alloc::vec![0u8; aligned_len];
                let _bytes_read = crate::task::with_current_fds_mut(|fds| {
                    if let Some(desc) = fds.get_mut(fd) {
                        desc.read(&mut data).unwrap_or(0)
                    } else {
                        0
                    }
                });

                let buffer = data.into_boxed_slice();
                let vaddr = buffer.as_ptr() as u64;
                if let Err(_) = crate::memory::paging::make_user_accessible(VirtAddr::new(vaddr), aligned_len) {
                    return -ENOMEM;
                }
                core::mem::forget(buffer);
                vaddr as i64
            }
        }

        SYS_MPROTECT => {
            // sys_mprotect(addr: void*, len: size_t, prot: int)
            // Memory is already user-accessible in our flat identity mapping; return success
            0
        }

        SYS_MUNMAP => {
            // sys_munmap(addr: void*, length: size_t)
            // In microkernel environment, memory cleanup is reclaimed on task exit
            0
        }

        SYS_BRK => {
            // sys_brk(new_brk: void*)
            let new_brk = arg0;
            crate::task::with_current_task_mut(|task| {
                if new_brk == 0 || new_brk == task.brk {
                    task.brk as i64
                } else if new_brk > task.brk {
                    let diff = (new_brk - task.brk) as usize;
                    let aligned_diff = (diff + 4095) & !4095;
                    // Allocate new backing pages
                    let buf = alloc::vec![0u8; aligned_diff].into_boxed_slice();
                    let vaddr = buf.as_ptr() as u64;
                    let _ = crate::memory::paging::make_user_accessible(VirtAddr::new(vaddr), aligned_diff);
                    core::mem::forget(buf);
                    task.brk = new_brk;
                    task.brk as i64
                } else {
                    task.brk as i64
                }
            }).unwrap_or(0)
        }

        SYS_RT_SIGACTION | SYS_RT_SIGPROCMASK => {
            // Signal management stubs (successful no-op for musl/glibc startup)
            0
        }

        SYS_IOCTL => {
            // sys_ioctl(fd, request, arg) on a descriptor no handler above claimed (the
            // terminals, sockets, devices and files have theirs, and a descriptor that is
            // not open is EBADF there). Linux: FIONBIO and FIOASYNC are generic file
            // requests and succeed; anything else is not for this file (ENOTTY), on fds
            // 0-2 too: a redirected stdin/stdout is no terminal (isatty false). The user
            // pointer is never touched (this used to write a window size to it unchecked,
            // a kernel write to any address)
            match arg1 {
                0x5421 | 0x5452 => 0, // FIONBIO, FIOASYNC
                _ => -ENOTTY,
            }
        }

        SYS_READV => {
            // sys_readv(fd: int, iov: const struct iovec*, iovcnt: int)
            let fd = arg0 as usize;
            let iov_ptr = arg1 as *const LinuxIovec;
            let iovcnt = arg2 as usize;
            if !crate::memory::vm::prefault_current(iov_ptr as u64, (iovcnt * core::mem::size_of::<LinuxIovec>()) as u64, false) {
                return -EFAULT;
            }
            let mut total = 0i64;
            for i in 0..iovcnt {
                let iov = unsafe { *iov_ptr.add(i) };
                if iov.iov_len == 0 {
                    continue;
                }
                if !crate::memory::vm::prefault_current(iov.iov_base, iov.iov_len, true) {
                    return if total > 0 { total } else { -EFAULT };
                }
                let slice = unsafe { core::slice::from_raw_parts_mut(iov.iov_base as *mut u8, iov.iov_len as usize) };
                let res = crate::task::with_current_fds_mut(|fds| match fds.get_mut(fd) {
                    Some(desc) => desc.read(slice).map(|n| n as i64).unwrap_or(-EIO),
                    None => -EBADF,
                });
                if res < 0 {
                    return if total > 0 { total } else { res };
                }
                total += res;
                if (res as u64) < iov.iov_len {
                    break;
                }
            }
            total
        }

        SYS_PREAD64 | SYS_PWRITE64 => {
            // sys_pread64/pwrite64(fd: int, buf: void*, count: size_t, offset: loff_t)
            let fd = arg0 as usize;
            let count = arg2 as usize;
            let offset = arg3 as usize;
            let is_read = num == SYS_PREAD64;
            // Linux: a negative offset is EINVAL
            if (arg3 as i64) < 0 {
                return -EINVAL;
            }
            if count == 0 {
                return 0;
            }
            if !crate::memory::vm::prefault_current(arg1, count as u64, is_read) {
                return -EFAULT;
            }
            // Devices with positions (/proc/<pid>/mem), outside the table's lock
            let dev = crate::task::with_current_fds_mut(|fds| match fds.get(fd) {
                Some(crate::fs::FileDescriptor::Device(d)) => Some(d.clone()),
                _ => None,
            });
            if let Some(d) = dev {
                let r = if is_read {
                    d.pread(unsafe { core::slice::from_raw_parts_mut(arg1 as *mut u8, count) }, offset as u64)
                } else {
                    d.pwrite(unsafe { core::slice::from_raw_parts(arg1 as *const u8, count) }, offset as u64)
                };
                if let Some(r) = r {
                    return r;
                }
            }
            let io = |desc: &mut crate::fs::FileDescriptor| {
                let res = if is_read {
                    desc.pread(unsafe { core::slice::from_raw_parts_mut(arg1 as *mut u8, count) }, offset)
                } else {
                    desc.pwrite(unsafe { core::slice::from_raw_parts(arg1 as *const u8, count) }, offset)
                };
                match res {
                    Ok(n) => n as i64,
                    Err(crate::fs::fd::EFBIG_MSG) => write_errno(crate::fs::fd::EFBIG_MSG),
                    Err(e) => crate::fs::fd::io_errno(e).unwrap_or(-ESPIPE),
                }
            };
            // Files outside the descriptor table's lock
            if let Some(mut desc) = vnode_desc(fd) {
                return io(&mut desc);
            }
            crate::task::with_current_fds_mut(|fds| match fds.get_mut(fd) {
                Some(desc) => io(desc),
                None => -EBADF,
            })
        }

        SYS_WRITEV => {
            // sys_writev(fd: int, iov: const struct iovec*, iovcnt: int)
            let fd = arg0 as usize;
            let iov_ptr = arg1 as *const LinuxIovec;
            let iovcnt = arg2 as usize;
            if iov_ptr.is_null() && iovcnt > 0 {
                return -EFAULT;
            }

            if !crate::memory::vm::prefault_current(iov_ptr as u64, (iovcnt * core::mem::size_of::<LinuxIovec>()) as u64, false) {
                return -EFAULT;
            }
            let mut total_written = 0i64;
            for i in 0..iovcnt {
                let iov = unsafe { *iov_ptr.add(i) };
                if !crate::memory::vm::prefault_current(iov.iov_base, iov.iov_len, false) {
                    return if total_written > 0 { total_written } else { -EFAULT };
                }
                if iov.iov_len > 0 && iov.iov_base != 0 {
                    let slice = unsafe { core::slice::from_raw_parts(iov.iov_base as *const u8, iov.iov_len as usize) };
                    let res = crate::task::with_current_fds_mut(|fds| {
                        if let Some(desc) = fds.get_mut(fd) {
                            desc.write(slice).map(|n| n as i64).unwrap_or_else(write_errno)
                        } else {
                            -EBADF
                        }
                    });
                    if res < 0 {
                        return if total_written > 0 { total_written } else { res };
                    }
                    total_written += res;
                    // w30-n review 3: a short write ends it (as Linux: the next buffer must
                    // not land after a gap)
                    if (res as u64) < iov.iov_len {
                        break;
                    }
                }
            }
            total_written
        }

        SYS_ACCESS => {
            // sys_access(pathname: const char*, mode: int)
            let path_ptr = arg0 as *const u8;
            let path = match read_user_string(path_ptr) {
                Some(p) => p,
                None => return -EFAULT,
            };

            if fs::match_pseudo_path(&path).is_some() || crate::fs::ZfsClient::file_stat(&path).is_ok() {
                0
            } else {
                -ENOENT
            }
        }


        SYS_SCHED_YIELD => {
            crate::task::yield_now();
            0
        }

        SYS_DUP => {
            let oldfd = arg0 as usize;
            crate::task::with_current_fds_mut(|fds| {
                if let Some(desc) = fds.get(oldfd).cloned() {
                    match fds.alloc_fd(desc) {
                        Ok(newfd) => newfd as i64,
                        Err(_) => -EMFILE,
                    }
                } else {
                    -EBADF
                }
            })
        }

        SYS_DUP2 | SYS_DUP3 => {
            let oldfd = arg0 as usize;
            let newfd = arg1 as usize;
            crate::task::with_current_fds_mut(|fds| {
                match fds.dup2(oldfd, newfd) {
                    Ok(fd) => fd as i64,
                    Err(_) => -EBADF,
                }
            })
        }

        // wave10 G10-C: every socket family Linux programs use is a service's (lx-net: AF_INET,
        // AF_INET6, AF_NETLINK; lx-ipc: AF_UNIX); the calls on a socket descriptor go to its
        // owner by descriptor. What reaches the kernel is another family or a descriptor that
        // is no socket.
        SYS_SOCKET | SYS_SOCKETPAIR => -EAFNOSUPPORT,
        SYS_BIND | SYS_LISTEN | SYS_ACCEPT | SYS_ACCEPT4 | SYS_CONNECT | SYS_SENDTO | SYS_RECVFROM | SYS_SENDMSG | SYS_RECVMSG | SYS_SHUTDOWN | SYS_GETSOCKNAME | SYS_GETPEERNAME | 54 | 55 | 299 | 307 => {
            if crate::task::with_current_fds_mut(|fds| fds.get(arg0 as usize).is_some()) {
                -ENOTSOCK
            } else {
                -EBADF
            }
        }

        SYS_NANOSLEEP => {
            // sys_nanosleep(req: const struct timespec*, rem: struct timespec*)
            let req_ptr = arg0 as *const LinuxTimespec;
            if !user_ok(arg0, 16, false) {
                return -EFAULT;
            }
            let req = unsafe { *req_ptr };
            let ms = (req.tv_sec as u64 * 1000) + (req.tv_nsec as u64 / 1_000_000);
            crate::task::sleep_ms(ms);
            0
        }

        SYS_GETPID => {
            let tgid = crate::task::with_current_task_mut(|t| t.tgid).unwrap_or(0);
            crate::lx::procview_kernel::own_number(tgid) as i64 // wave17 G17-A
        }

        SYS_GETTID => {
            let tid = crate::task::SCHEDULER.lock().current_task_id().0;
            crate::lx::procview_kernel::own_number(tid) as i64 // wave17 G17-A
        }

        SYS_CLONE => {
            // sys_clone(flags: unsigned long, child_stack: void*, ptid: int*, ctid: int*, newtls: unsigned long)
            {
                let mut stats = LINUX_STATS.lock();
                stats.process_calls += 1;
            }
            // w18-d: the child's tables are made before the scheduler's lock (H2)
            let mut prep = match crate::task::scheduler::clone_prepare(arg0) {
                Ok(p) => p,
                Err(_) => return -ENOMEM,
            };
            let r = crate::task::SCHEDULER.lock().spawn_clone_prepared(frame, [arg0, arg1, arg2, arg3, arg4], &mut prep);
            drop(prep); // (unused after a failure: dropped after the scheduler's lock)
            crate::task::scheduler::finish_clone();
            match r {
                Ok(child_id) => child_id.0 as i64,
                Err(_) => -ENOMEM,
            }
        }

        SYS_EXIT => {
            crate::task::exit();
        }

        SYS_EXIT_GROUP => {
            crate::task::exit_group();
        }

        SYS_UNAME => {
            // sys_uname(buf: struct utsname*)
            let buf_ptr = arg0 as *mut LinuxUtsname;
            if !user_ok(arg0, core::mem::size_of::<LinuxUtsname>() as u64, true) {
                return -EFAULT;
            }
            let mut u = LinuxUtsname::default();
            // The host and domain names of the caller's UTS namespace
            let (host, dom) = extra::uts_names();
            u.nodename = [0; 65];
            u.domainname = [0; 65];
            u.nodename[..host.len().min(64)].copy_from_slice(&host.as_bytes()[..host.len().min(64)]);
            u.domainname[..dom.len().min(64)].copy_from_slice(&dom.as_bytes()[..dom.len().min(64)]);
            unsafe {
                *buf_ptr = u;
            }
            0
        }

        SYS_FCNTL => {
            // sys_fcntl(fd: int, cmd: int, arg: unsigned long)
            // F_GETFD (1), F_SETFD (2), F_GETFL (3), F_SETFL (4)
            let _fd = arg0 as usize;
            let cmd = arg1 as u32;
            match cmd {
                1 => 0, // FD_CLOEXEC is 0
                2 => 0,
                3 => 2, // O_RDWR
                4 => 0,
                _ => 0,
            }
        }

        SYS_FTRUNCATE => {
            // sys_ftruncate(fd: int, length: off_t)
            let fd = arg0 as usize;
            // A negative off_t is EINVAL, as Linux
            if (arg1 as i64) < 0 {
                return -EINVAL;
            }
            let length = arg1 as usize;
            let res = crate::task::with_current_fds_mut(|fds| {
                if let Some(crate::fs::FileDescriptor::MemFd { memfd, flags }) = fds.get(fd) {
                    // wave13 GFG: not open for writing EINVAL, the seals EPERM (as Linux and
                    // FreeBSD; a Wayland client's buffer is sealed against shrinking)
                    if flags & 3 == 0 {
                        return Err(-EINVAL);
                    }
                    let mut m = memfd.lock();
                    memfd::resize_sealed(m.seals, m.size(), length)?;
                    m.truncate(length).map(|()| 0)
                } else if let Some(crate::fs::FileDescriptor::File { .. }) = fds.get(fd) {
                    Ok(0)
                } else {
                    Err(-EBADF)
                }
            });
            match res {
                Ok(v) => v,
                Err(e) => e,
            }
        }

        SYS_GETCWD => {
            // sys_getcwd(buf: char*, size: size_t)
            let buf_ptr = arg0 as *mut u8;
            let size = arg1 as usize;
            if size == 0 || !user_ok(arg0, size.min(2) as u64, true) {
                return -EFAULT;
            }
            let cwd = b"/\0";
            if size < cwd.len() {
                return -ERANGE;
            }
            unsafe {
                core::ptr::copy_nonoverlapping(cwd.as_ptr(), buf_ptr, cwd.len());
            }
            buf_ptr as i64
        }

        SYS_CHDIR => {
            0 // Support root chdir
        }

        SYS_GETTIMEOFDAY => {
            // sys_gettimeofday(tv: struct timeval*, tz: struct timezone*)
            let tv_ptr = arg0 as *mut LinuxTimeval;
            if !tv_ptr.is_null() {
                if !crate::memory::vm::prefault_current(arg0, 16, true) {
                    return -EFAULT;
                }
                let (s, ns) = crate::arch::rtc::now();
                let (secs, usecs) = (s as i64, (ns / 1000) as i64);
                unsafe {
                    (*tv_ptr).tv_sec = secs;
                    (*tv_ptr).tv_usec = usecs;
                }
            }
            0
        }

        SYS_GETUID => {
            let id = crate::task::with_current_task_mut(|t| t.uid).unwrap_or(0);
            ns::id_for_caller(id, false) as i64
        }
        SYS_GETGID => {
            let id = crate::task::with_current_task_mut(|t| t.gid).unwrap_or(0);
            ns::id_for_caller(id, true) as i64
        }
        SYS_GETEUID => {
            let id = crate::task::with_current_task_mut(|t| t.euid).unwrap_or(0);
            ns::id_for_caller(id, false) as i64
        }
        SYS_GETEGID => {
            let id = crate::task::with_current_task_mut(|t| t.egid).unwrap_or(0);
            ns::id_for_caller(id, true) as i64
        }


        SYS_GETRESUID => {
            // sys_getresuid(ruid: uid_t*, euid: uid_t*, suid: uid_t*)
            let ruid_p = arg0 as *mut u32;
            let euid_p = arg1 as *mut u32;
            let suid_p = arg2 as *mut u32;
            let Some(ids) = crate::task::with_current_task_mut(|t| [t.uid, t.euid, t.suid]) else { return -EFAULT };
            let ids = ids.map(|id| ns::id_for_caller(id, false));
            unsafe {
                if user_ok(ruid_p as u64, 4, true) { *ruid_p = ids[0]; }
                if user_ok(euid_p as u64, 4, true) { *euid_p = ids[1]; }
                if user_ok(suid_p as u64, 4, true) { *suid_p = ids[2]; }
            }
            0
        }


        SYS_GETRESGID => {
            // sys_getresgid(rgid: gid_t*, egid: gid_t*, sgid: gid_t*)
            let rgid_p = arg0 as *mut u32;
            let egid_p = arg1 as *mut u32;
            let sgid_p = arg2 as *mut u32;
            let Some(ids) = crate::task::with_current_task_mut(|t| [t.gid, t.egid, t.sgid]) else { return -EFAULT };
            let ids = ids.map(|id| ns::id_for_caller(id, true));
            unsafe {
                if user_ok(rgid_p as u64, 4, true) { *rgid_p = ids[0]; }
                if user_ok(egid_p as u64, 4, true) { *egid_p = ids[1]; }
                if user_ok(sgid_p as u64, 4, true) { *sgid_p = ids[2]; }
            }
            0
        }

        SYS_CAPGET => {
            // sys_capget(hdrp: cap_user_header_t, datap: cap_user_data_t)
            let datap = arg1 as *mut u32;
            crate::task::with_current_task_mut(|t| {
                let is_root = t.euid == 0;
                let cap_mask = if is_root { 0xFFFF_FFFFu32 } else { 0u32 };
                if user_ok(arg1, 12, true) {
                    unsafe {
                        *datap = cap_mask;
                        *datap.add(1) = cap_mask;
                        *datap.add(2) = 0;
                    }
                }
                0
            }).unwrap_or(0)
        }

        SYS_CAPSET => {
            crate::task::with_current_task_mut(|t| {
                if t.euid == 0 {
                    0
                } else {
                    -EPERM
                }
            }).unwrap_or(-EPERM)
        }

        SYS_ARCH_PRCTL => {
            // sys_arch_prctl(code: int, addr: unsigned long)
            {
                let mut stats = LINUX_STATS.lock();
                stats.arch_prctl_calls += 1;
            }
            ldt::sys_arch_prctl(arg0, arg1)
        }

        SYS_FUTEX => {
            // sys_futex(uaddr: int*, op: int, val: int, timeout: const struct timespec*, uaddr2: int*, val3: int)
            {
                let mut stats = LINUX_STATS.lock();
                stats.process_calls += 1;
            }
            futex::dispatch_futex(arg0, arg1 as i32, arg2 as u32, arg3, arg4, arg5 as u32)
        }

        SYS_SET_TID_ADDRESS => {
            // sys_set_tid_address(tidptr: int*)
            let tidptr = arg0;
            crate::task::with_current_task_mut(|t| {
                t.clear_child_tid = tidptr;
            });
            crate::task::SCHEDULER.lock().current_task_id().0 as i64
        }

        SYS_CLOCK_GETTIME => {
            // sys_clock_gettime(clk_id: clockid_t, tp: struct timespec*)
            let tp_ptr = arg1 as *mut LinuxTimespec;
            if tp_ptr.is_null() || !crate::memory::vm::prefault_current(arg1, 16, true) {
                return -EFAULT;
            }
            // CLOCK_REALTIME(_COARSE/_ALARM) is wall-clock time; the others count from boot
            let (secs, nsecs) = match arg0 {
                0 | 5 | 8 | 11 => {
                    let (s, ns) = crate::arch::rtc::now();
                    (s as i64, ns as i64)
                }
                // CLOCK_PROCESS_CPUTIME_ID, CLOCK_THREAD_CPUTIME_ID: CPU time, not time since boot
                2 | 3 => {
                    let ticks = if arg0 == 2 {
                        let (_, pid) = proc::current_ids();
                        let c = proc::cpu_times(pid);
                        c.0 + c.1
                    } else {
                        crate::task::with_current_task_mut(|t| t.ticks_run).unwrap_or(0)
                    };
                    let hz = crate::arch::pit::frequency_hz().max(1);
                    ((ticks / hz) as i64, ((ticks % hz) * (1_000_000_000 / hz)) as i64)
                }
                // w26-p: CLOCK_BOOTTIME(_ALARM) counts the time asleep (S3), as Linux's
                7 | 9 => {
                    let ns = crate::arch::rtc::boot_ns();
                    ((ns / 1_000_000_000) as i64, (ns % 1_000_000_000) as i64)
                }
                _ => {
                    let ns = crate::arch::pit::now_ns();
                    ((ns / 1_000_000_000) as i64, (ns % 1_000_000_000) as i64)
                }
            };
            unsafe {
                (*tp_ptr).tv_sec = secs;
                (*tp_ptr).tv_nsec = nsecs;
            }
            0
        }

        SYS_OPENAT => {
            // sys_openat(dirfd: int, pathname: const char*, flags: int, mode: mode_t)
            let path_ptr = arg1 as *const u8;
            let flags = arg2 as u64;
            let path = match read_user_string(path_ptr) {
                Some(p) => p,
                None => return -EFAULT,
            };

            open_path(&path, flags)
        }

        SYS_NEWFSTATAT => {
            // sys_newfstatat(dirfd: int, pathname: const char*, statbuf: struct stat*, flags: int)
            let path_ptr = arg1 as *const u8;
            let stat_ptr = arg2 as *mut LinuxStat;
            if !user_ok(arg2, core::mem::size_of::<LinuxStat>() as u64, true) {
                return -EFAULT;
            }
            let path = match read_user_string(path_ptr) {
                Some(p) => p,
                None => return -EFAULT,
            };

            let mut statbuf = LinuxStat::default();
            if let Some(pseudo) = fs::match_pseudo_path(&path) {
                pseudo.stat(&mut statbuf);
                unsafe { *stat_ptr = statbuf; }
                0
            } else {
                match crate::fs::ZfsClient::file_stat(&path) {
                    Ok(st) => {
                        let is_dir = st.obj_type == crate::fs::zfs::DnodeType::Directory;
                        statbuf.st_dev = 2;
                        statbuf.st_ino = st.obj_id;
                        statbuf.st_nlink = 1;
                        statbuf.st_size = st.size as i64;
                        statbuf.st_mode = if is_dir { S_IFDIR | 0o755 } else { S_IFREG | 0o644 };
                        statbuf.st_blksize = 4096;
                        unsafe { *stat_ptr = statbuf; }
                        0
                    }
                    Err(_) => -ENOENT,
                }
            }
        }

        SYS_GETRANDOM => {
            // sys_getrandom(buf: void*, buflen: size_t, flags: unsigned int)
            let buf_ptr = arg0 as *mut u8;
            let buflen = arg1 as usize;
            if buflen == 0 {
                return 0; // (a slice from a null pointer is undefined behaviour)
            }
            if !user_ok(arg0, buflen as u64, true) {
                return -EFAULT;
            }
            let slice = unsafe { core::slice::from_raw_parts_mut(buf_ptr, buflen) };
            crate::arch::random::fill(slice);
            buflen as i64
        }

        SYS_POLL | SYS_PPOLL => {
            // sys_poll(fds: struct pollfd*, nfds: nfds_t, timeout_msecs: int)
            // sys_ppoll(fds: struct pollfd*, nfds: nfds_t, tmo_p: const struct timespec*, sigmask: const sigset_t*)
            let fds_ptr = arg0 as *mut LinuxPollFd;
            let nfds = arg1 as usize;
            // The timeout in nanoseconds (None: wait indefinitely)
            let timeout: Option<u64> = if num == SYS_PPOLL {
                let ts_ptr = arg2 as *const LinuxTimespec;
                if ts_ptr.is_null() {
                    None
                } else if !user_ok(arg2, 16, false) {
                    return -EFAULT;
                } else {
                    let ts = unsafe { *ts_ptr };
                    if ts.tv_sec < 0 || !(0..1_000_000_000).contains(&ts.tv_nsec) {
                        return -EINVAL;
                    }
                    Some((ts.tv_sec as u64).saturating_mul(1_000_000_000).saturating_add(ts.tv_nsec as u64))
                }
            } else if (arg2 as i32) < 0 {
                None
            } else {
                Some(arg2 as i32 as u64 * 1_000_000)
            };
            let timeout_ms: i64 = match timeout {
                None => -1,
                Some(0) => 0,
                Some(ns) => ns.div_ceil(1_000_000).min(i32::MAX as u64) as i64,
            };

            // wave16 GS: as Linux, no more entries than RLIMIT_NOFILE allows descriptors
            if nfds > limits::nofile() {
                return -EINVAL;
            }
            if nfds > 0 && !user_ok(arg0, (nfds as u64).saturating_mul(8), true) {
                return -EFAULT;
            }
            let deadline = timeout.map(|ns| crate::arch::pit::now_ns().saturating_add(ns));
            if nfds == 0 {
                // A plain sleep, ended early by a signal
                while let Some(d) = deadline {
                    if crate::arch::pit::now_ns() >= d {
                        break;
                    }
                    if proc::signal_pending() {
                        return -EINTR;
                    }
                    crate::task::wait::wait_ns(Some(d));
                }
                if deadline.is_none() {
                    // wave16 GK: until a signal delivery acts on (a busy process table
                    // answers "no" and the next wait returns at once: not a reason to
                    // return 0; an ignored signal is dropped and the wait goes on, as on
                    // Linux). ppoll's mask is in force here (below).
                    loop {
                        if proc::deliverable_pending() {
                            return -EINTR;
                        }
                        crate::task::wait::wait_ns(None);
                    }
                }
                return 0;
            }
            let mut waits = crate::task::wait::WaitSet::new();
            crate::task::with_current_fds_mut(|fds| {
                for i in 0..nfds {
                    let fd = unsafe { (*fds_ptr.add(i)).fd };
                    if fd >= 0 {
                        if let Some(desc) = fds.get(fd as usize) {
                            fds.add_wait_queues_for(desc, &mut waits);
                        }
                    }
                }
            });

            loop {
                waits.register();
                let mut ready_count = 0;
                crate::task::with_current_fds_mut(|fds| {
                    for i in 0..nfds {
                        unsafe {
                            let pfd = &mut *fds_ptr.add(i);
                            pfd.revents = 0;
                            if pfd.fd < 0 {
                                continue;
                            }
                            if let Some(desc) = fds.get(pfd.fd as usize) {
                                let ev = fds.readiness(desc) as i16;
                                let matched = ev & (pfd.events | (EPOLLERR as i16) | (EPOLLHUP as i16));
                                if matched != 0 {
                                    pfd.revents = matched;
                                    ready_count += 1;
                                }
                            } else {
                                pfd.revents = EPOLLNVAL as i16;
                                ready_count += 1;
                            }
                        }
                    }
                });

                if ready_count > 0 || timeout_ms == 0 {
                    return ready_count as i64;
                }

                if deadline.is_some_and(|d| crate::arch::pit::now_ns() >= d) {
                    return 0;
                }
                if proc::signal_pending() {
                    return proc::ERESTARTSYS;
                }
                waits.wait_ns(deadline);
            }
        }

        SYS_EPOLL_CREATE | SYS_EPOLL_CREATE1 => {
            // sys_epoll_create(size: int)
            // sys_epoll_create1(flags: int)
            let cloexec = num == SYS_EPOLL_CREATE1 && arg0 as u32 & EPOLL_CLOEXEC != 0;
            let ep = EpollInstance::new();
            let desc = crate::fs::FileDescriptor::Epoll(ep);
            crate::task::with_current_fds_mut(|fds| match fds.alloc_fd(desc) {
                Ok(fd) => {
                    fds.set_cloexec(fd, cloexec);
                    fd as i64
                }
                Err(_) => -EMFILE,
            })
        }

        SYS_EPOLL_CTL => {
            // sys_epoll_ctl(epfd: int, op: int, fd: int, event: struct epoll_event*)
            let epfd = arg0 as usize;
            let op = arg1 as i32;
            let target_fd = arg2 as i32;
            let ev_ptr = arg3 as *const LinuxEpollEvent;

            let ev = if !ev_ptr.is_null() && op != EPOLL_CTL_DEL {
                if !user_ok(arg3, core::mem::size_of::<LinuxEpollEvent>() as u64, false) {
                    return -EFAULT;
                }
                Some(unsafe { core::ptr::read_unaligned(ev_ptr) })
            } else {
                None
            };

            // The target's open file, looked up before the instance is locked: a watch is
            // for that file (and an fd that is not open is EBADF, as Linux)
            let (epoll_arc, file) = crate::task::with_current_fds_mut(|fds| {
                let ep = match fds.get(epfd) {
                    Some(crate::fs::FileDescriptor::Epoll(ep)) => Some(ep.clone()),
                    _ => None,
                };
                (ep, fds.get(target_fd as usize).map(|d| d.object_id()))
            });

            let (epoll_arc, file) = match (epoll_arc, file) {
                (Some(ep), Some(f)) => (ep, f),
                _ => return -EBADF,
            };

            let mut ep = epoll_arc.lock();
            match ep.ctl(op, target_fd, ev) {
                Ok(()) => {
                    if op == EPOLL_CTL_ADD {
                        ep.set_file(target_fd, file);
                    }
                    0
                }
                Err(e) => e,
            }
        }

        SYS_EPOLL_WAIT | SYS_EPOLL_PWAIT => {
            // sys_epoll_wait(epfd: int, events: struct epoll_event*, maxevents: int, timeout: int)
            let epfd = arg0 as usize;
            let events_ptr = arg1 as *mut LinuxEpollEvent;
            let maxevents = arg2 as i32;
            let timeout_ms = arg3 as i32;

            if events_ptr.is_null() || maxevents <= 0 {
                return -EINVAL;
            }
            if !user_ok(arg1, maxevents as u64 * core::mem::size_of::<LinuxEpollEvent>() as u64, true) {
                return -EFAULT;
            }

            let epoll_arc = crate::task::with_current_fds_mut(|fds| {
                if let Some(crate::fs::FileDescriptor::Epoll(ep)) = fds.get(epfd) {
                    Some(ep.clone())
                } else {
                    None
                }
            });

            let epoll_arc = match epoll_arc {
                Some(ep) => ep,
                None => return -EBADF,
            };

            let deadline = if timeout_ms < 0 { None } else { Some(crate::arch::pit::now_ns() + timeout_ms as u64 * 1_000_000) };
            let mut generation = epoll_arc.lock().generation;
            let mut waits = epoll_wait_set(&epoll_arc);

            loop {
                // Another thread changed the interest list: watch what it added
                let now_gen = epoll_arc.lock().generation;
                if now_gen != generation {
                    generation = now_gen;
                    waits = epoll_wait_set(&epoll_arc);
                }
                waits.register();
                let ready = epoll_collect_ready(&epoll_arc, maxevents as usize);
                if !ready.is_empty() {
                    let count = ready.len();
                    for (i, ev) in ready.into_iter().enumerate() {
                        unsafe {
                            core::ptr::write_unaligned(events_ptr.add(i), ev);
                        }
                    }
                    return count as i64;
                }

                if timeout_ms == 0 {
                    return 0;
                }

                if deadline.is_some_and(|d| crate::arch::pit::now_ns() >= d) {
                    return 0;
                }
                if proc::signal_pending() {
                    return proc::ERESTARTSYS;
                }
                waits.wait_ns(deadline);
            }
        }

        SYS_MEMFD_CREATE => {
            // sys_memfd_create(name: const char*, flags: unsigned int)
            let name_ptr = arg0 as *const u8;
            let flags = arg1 as u32;
            if name_ptr.is_null() {
                return -EFAULT;
            }
            // Validate flags against Linux MFD_ALL_FLAGS. Chromium explicitly calls
            // memfd_create with ~0 to check if the kernel properly rejects invalid flags.
            const MFD_ALL_FLAGS: u32 = 0x0001 | 0x0002 | 0x0004 | 0x0008 | 0x0010 | (0x3f << 26);
            if flags & !MFD_ALL_FLAGS != 0 {
                return -EINVAL;
            }
            // (w26-k review 2: MFD_EXEC with MFD_NOEXEC_SEAL contradict each other, as Linux)
            if flags & 0x0018 == 0x0018 {
                return -EINVAL;
            }
            let name = match read_user_string(name_ptr) {
                Some(n) if n.len() <= 249 => n,
                Some(_) => return -EINVAL,
                None => return -EFAULT,
            };
            let memfd = MemFd::new(&name);
            // w26-k (review 1): MFD_NOEXEC_SEAL: a memfd that is never run
            if flags & 0x0008 != 0 {
                memfd.lock().noexec = true;
            }
            let desc = crate::fs::FileDescriptor::MemFd {
                memfd,
                flags: 2, // O_RDWR
            };
            crate::task::with_current_fds_mut(|fds| {
                match fds.alloc_fd(desc) {
                    Ok(fd) => {
                        if flags & memfd::MFD_CLOEXEC != 0 {
                            fds.set_cloexec(fd, true);
                        }
                        fd as i64
                    }
                    Err(_) => -EMFILE,
                }
            })
        }

        // pkey_alloc: return ENOSPC (-28) indicating hardware or OS does not support protection keys
        330 => -28,
        // pkey_free: return EINVAL (-22)
        331 => -22,

        _ => {
            let mut stats = LINUX_STATS.lock();
            stats.unknown_calls += 1;
            drop(stats);
            report_unimplemented(num, [arg0, arg1, arg2]);
            -ENOSYS
        }
    }
}

const ERANGE: i64 = 34;

/// Whether `len` bytes of the caller's memory at `ptr` may be read (or written): never
/// null, and faulted in. The calls below dereference user pointers directly after it.
fn user_ok(ptr: u64, len: u64, write: bool) -> bool {
    ptr != 0 && crate::memory::vm::prefault_current(ptr, len, write)
}

/// Reads a NUL-terminated C string from user space (up to 4096 bytes).
///
/// # Arguments
///
/// * `ptr` - User virtual pointer to the NUL-terminated C string.
///
/// # Returns
///
/// `Some(String)` if successfully read and valid UTF-8, or `None` if null or invalid UTF-8.
fn read_user_string(ptr: *const u8) -> Option<String> {
    if ptr.is_null() {
        return None;
    }
    let mut bytes = Vec::new();
    let mut offset = 0;
    while offset < 4096 {
        let at = ptr as u64 + offset as u64;
        if (offset == 0 || at % 4096 == 0) && !crate::memory::vm::prefault_current(at, 1, false) {
            return None;
        }
        let b = unsafe { *ptr.add(offset) };
        if b == 0 {
            break;
        }
        bytes.push(b);
        offset += 1;
    }
    String::from_utf8(bytes).ok()
}

/// Opens a path or pseudopath and allocates a file descriptor.
///
/// # Arguments
///
/// * `path` - Target file path string.
/// * `flags` - Linux open flags bitmask (access modes, append).
///
/// # Returns
///
/// Newly allocated descriptor index on success, or a negative Linux errno on error.
fn open_path(path: &str, flags: u64) -> i64 {
    // Check if opening pseudo-file
    if let Some(_) = fs::match_pseudo_path(path) {
        let desc = crate::fs::FileDescriptor::File {
            path: String::from(path),
            cursor: crate::fs::FileCursor::new(0),
            readable: true,
            writable: true,
            append: false,
            shown: None,
            node: 0,
        };
        return crate::task::with_current_fds_mut(|fds| {
            fds.alloc_fd(desc).map(|fd| fd as i64).unwrap_or(-EMFILE)
        });
    }

    let readable = (flags & 3) == 0 || (flags & 3) == 2;
    let writable = (flags & 3) == 1 || (flags & 3) == 2;
    let append = (flags & 0o2000) != 0;

    if writable {
        let _ = crate::fs::ZfsClient::touch_file(path);
    } else {
        // Readonly check
        if crate::fs::ZfsClient::file_stat(path).is_err() {
            return -ENOENT;
        }
    }

    let desc = crate::fs::FileDescriptor::File {
        path: String::from(path),
        cursor: crate::fs::FileCursor::new(0),
        readable,
        writable,
        append,
        shown: None,
        node: 0,
    };

    crate::task::with_current_fds_mut(|fds| {
        fds.alloc_fd(desc).map(|fd| fd as i64).unwrap_or(-EMFILE)
    })
}

/// When set, every Linux system call is logged with its arguments and result
/// (`linux trace on|off`).
pub static TRACE_SYSCALLS: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);

/// Only trace processes whose executable path contains this text (empty = all).
pub static TRACE_FILTER: Mutex<String> = Mutex::new(String::new());

/// True if the running process passes the trace filter.
///
/// # Returns
///
/// `true` if tracing is unconstrained or matches the current executable path; `false` otherwise.
pub fn trace_matches_current() -> bool {
    let filter = TRACE_FILTER.lock();
    filter.is_empty() || crate::task::with_current_task_mut(|t| t.exe_path().contains(filter.as_str())).unwrap_or(false)
}

/// Bitmap of syscall numbers already reported as unimplemented (each is logged once).
static REPORTED_ENOSYS: Mutex<[u64; 8]> = Mutex::new([0; 8]);

/// Logs the first use of an unimplemented system call to the console and serial port.
///
/// # Arguments
///
/// * `num` - Unimplemented system call number.
/// * `args` - First three system call arguments for diagnostic logging.
fn report_unimplemented(num: u64, args: [u64; 3]) {
    // wave12 GFS: a FreeBSD private number its service did not take (a descriptor that is not
    // one of the service's, the service not up): ENOSYS quietly, FreeBSD's C library falls back
    if (0x6740..0x6780).contains(&num) {
        return;
    }
    if num >= 512 {
        crate::kprintln!("[linux] unimplemented syscall {} ({:#x}, {:#x}, {:#x})", num, args[0], args[1], args[2]);
        return;
    }
    let mut seen = REPORTED_ENOSYS.lock();
    let (w, b) = ((num / 64) as usize, num % 64);
    if seen[w] & (1 << b) == 0 {
        seen[w] |= 1 << b;
        drop(seen);
        let pid = crate::task::SCHEDULER.lock().current_task_id().0;
        crate::kprintln!("[linux] pid {}: unimplemented syscall {} ({:#x}, {:#x}, {:#x}) -> ENOSYS", pid, num, args[0], args[1], args[2]);
    }
}

/// Process lifecycle and signal system calls that need the syscall frame.
const CLONE_PIDFD: u64 = 0x1000;
const CLONE_CLEAR_SIGHAND: u64 = 0x1_0000_0000;
const CLONE_INTO_CGROUP: u64 = 0x2_0000_0000;

/// Creates a thread or process for `clone`/`clone3` (`args` as `clone` takes them:
/// flags with the exit signal, stack, parent_tid, child_tid, tls) and stores a pidfd for
/// the child at `pidfd_ptr` when asked to.
///
/// # Arguments
///
/// * `frame` - Saved register frame of parent.
/// * `args` - Clone arguments: `[clone_flags, stack_ptr, parent_tid_ptr, child_tid_ptr, tls_ptr]`.
/// * `pidfd_ptr` - Optional user pointer to write child's pidfd descriptor into.
///
/// # Returns
///
/// Child thread/process ID on success, or a negative Linux errno on error.
fn do_clone(frame: &mut SyscallFrame, mut args: [u64; 5], pidfd_ptr: Option<u64>) -> i64 {
    const CLONE_VFORK: u64 = 0x4000;
    const CLONE_PARENT: u64 = 0x8000;
    args[0] &= !CLONE_PIDFD;
    if let Err(e) = ns::check_clone(args[0]) {
        return e;
    }
    // wave10 G10-C: pidfds are lx-ipc's alone: with lx-ipc not running (nor restarting), a
    // clone that asks for one fails before any child exists
    if pidfd_ptr.is_some() && !crate::lx::ipc_usable() {
        return -EIO;
    }
    // CLONE_PARENT (spawn_clone makes our parent the child's): refused to a PID namespace's init and to init
    let sibling = args[0] & (CLONE_PARENT | types::CLONE_THREAD) == CLONE_PARENT;
    if sibling && (proc::current_ids().1 == 1 || proc::is_pid_ns_init(proc::current_ids().1)) {
        return -EINVAL;
    }
    if args[0] & types::CLONE_THREAD == 0 {
        if let Err(e) = ns::check_fork() {
            return e;
        }
        if !limits::may_fork() {
            return -EAGAIN;
        }
    }
    // w27-c: a control group's pids.max (threads count too)
    if !cgroup::may_clone() {
        return -EAGAIN;
    }
    // w18-d: the child's tables are made before the scheduler's lock (H2)
    let mut prep = match crate::task::scheduler::clone_prepare(args[0]) {
        Ok(p) => p,
        Err(_) => {
            cgroup::clone_done();
            return -ENOMEM;
        }
    };
    let r = crate::task::SCHEDULER.lock().spawn_clone_prepared(frame, args, &mut prep);
    drop(prep); // (unused after a failure: dropped after the scheduler's lock)
    crate::task::scheduler::finish_clone();
    cgroup::clone_done(); // w27-c review 1 (K6): the child counts now (or the clone failed)
    let child = match r {
        Ok(id) => id.0,
        Err(_) => return -ENOMEM,
    };
    ns::after_clone(child, args[0]);
    {
        let (tid, tgid) = proc::current_ids();
        let thread = args[0] & types::CLONE_THREAD != 0;
        limits::on_clone(tid, tgid, child, if thread { tgid } else { child }, thread);
    }
    if ptrace::active() {
        // A traced parent's child may be traced too; the parent reports the event
        let child_tgid = if args[0] & types::CLONE_THREAD != 0 { proc::current_ids().1 } else { child };
        ptrace::on_clone(frame, child_tgid, child, args[0]);
    }
    if args[0] & (types::CLONE_VM | types::CLONE_THREAD) == 0 {
        // The copied address space keeps the shared memory attachments
        sysv::on_fork(proc::current_ids().1, child);
    }
    if args[0] & types::CLONE_THREAD == 0 {
        // The Linux server learns it too (before any call of the child can reach it)
        crate::lx::note(crate::ipc::protocol::LX_NOTE_FORK, proc::current_ids().1, child, 0);
        // wave10 G7b-1: the child starts with this thread's name and the dumpable flag
        let (me_tid, me_pid) = proc::current_ids();
        crate::lx::proc::attrs_on_fork(me_tid, me_pid, child);
    }
    if args[0] & (types::CLONE_FS | types::CLONE_FILES | types::CLONE_THREAD) == types::CLONE_FS {
        // Shares our root and working directory, which live in the descriptor table
        proc::set_fs_peer(child, proc::current_ids().1);
    }
    if let Some(ptr) = pidfd_ptr {
        // Group 13: pidfds are lx-ipc's (wave10 G10-C: if lx-ipc failed it after all, the
        // child exists: -1 as "no descriptor", never an errno as a descriptor number)
        let fd = crate::lx::call_plain(crate::ipc::protocol::LX_KCALL_PIDFD, [child, 0, 0, 0, 0, 0]).max(-1) as i32;
        if !crate::memory::vm::prefault_current(ptr, 4, true) {
            return -EFAULT;
        }
        unsafe { core::ptr::write_unaligned(ptr as *mut i32, fd) };
    }
    if args[0] & CLONE_VFORK != 0 {
        // The parent sleeps until the child execs or exits (it borrows our memory)
        while !proc::vfork_released(child) {
            crate::task::sleep_ticks(1);
        }
        ptrace::on_vfork_done(frame, child);
    }
    child as i64
}

/// Implements the Linux `clone3(2)` system call.
///
/// # Arguments
///
/// * `frame` - Saved caller register frame.
/// * `args_ptr` - User virtual pointer to `struct clone_args`.
/// * `size` - Size of `struct clone_args` in bytes.
///
/// # Returns
///
/// Child thread/process ID on success, or a negative Linux errno on error.
fn sys_clone3(frame: &mut SyscallFrame, args_ptr: u64, size: u64) -> i64 {
    // CLONE_ARGS_SIZE_VER0 is 64 bytes; later fields (set_tid, cgroup) must be unused
    if size < 64 || size > 4096 || !crate::memory::vm::prefault_current(args_ptr, size, false) {
        return if size < 64 || size > 4096 { -EINVAL } else { -EFAULT };
    }
    let field = |i: u64| -> u64 {
        if (i + 1) * 8 <= size {
            unsafe { core::ptr::read_unaligned((args_ptr + i * 8) as *const u64) }
        } else {
            0
        }
    };
    let (flags, pidfd, child_tid, parent_tid, exit_signal, stack, stack_size, tls) =
        (field(0), field(1), field(2), field(3), field(4), field(5), field(6), field(7));
    let (set_tid_size, cgroup) = (field(9), field(10));
    if exit_signal > 64 || set_tid_size != 0 || (flags & CLONE_INTO_CGROUP != 0 && cgroup != 0) {
        return -EINVAL;
    }
    if (stack == 0) != (stack_size == 0) {
        return -EINVAL;
    }
    // The child starts with the top of the given stack
    let sp = if stack != 0 { stack + stack_size } else { 0 };
    let clone_flags = (flags & !(CLONE_CLEAR_SIGHAND | CLONE_INTO_CGROUP) & 0xFFFF_FF00) | exit_signal;
    let pidfd_ptr = if flags & CLONE_PIDFD != 0 { Some(pidfd) } else { None };
    let child = do_clone(frame, [clone_flags, sp, parent_tid, child_tid, tls], pidfd_ptr);
    if child > 0 && flags & CLONE_CLEAR_SIGHAND != 0 {
        proc::reset_handlers(child as u64);
    }
    // wave16 GS: the child as the caller's view shows it (wave17 G17-A: outward)
    if child > 0 {
        child_seen(child as u64)
    } else {
        child
    }
}

/// wave17 G17-A: a new child's (or thread's) ID as the calling parent's view shows it
/// (outward): its number in the parent's PID namespace.
fn child_seen(child: u64) -> i64 {
    let view = crate::lx::procview::ProcView::current();
    view.outward_with(|| proc::PROCS.lock(), child) as i64
}

/// Dispatches frame-dependent process lifecycle and signal system calls.
///
/// # Arguments
///
/// * `frame` - Mutable saved register frame.
/// * `num` - System call number.
/// * `a` - System call argument register array `[arg0..arg5]`.
///
/// # Returns
///
/// * `Some(result)` if the system call is handled here.
/// * `None` if the call is not handled by this dispatcher.
fn dispatch_process_calls(frame: &mut SyscallFrame, num: u64, a: [u64; 6]) -> Option<i64> {
    const CLONE_VM: u64 = 0x100;
    const CLONE_VFORK: u64 = 0x4000;
    let fpu = crate::arch::syscall::SYSCALL_FPU.load(core::sync::atomic::Ordering::Acquire);
    Some(match num {
        15 => proc::sys_rt_sigreturn(frame),
        13 => proc::sys_rt_sigaction(a[0], a[1], a[2], a[3]),
        14 => proc::sys_rt_sigprocmask(a[0], a[1], a[2], a[3]),
        127 => proc::sys_rt_sigpending(a[0], a[1]),
        128 => proc::sys_rt_sigtimedwait(a[0], a[1], a[2], a[3]),
        130 => proc::sys_rt_sigsuspend(a[0], a[1]),
        131 => proc::sys_sigaltstack(a[0], a[1], frame.rsp),
        61 => {
            // (wave17 G17-A: the selector as the caller names it; sys_wait4 asks the view)
            proc::sys_wait4(a[0] as i32 as i64, a[1], a[2], a[3])
        }
        247 => proc::sys_waitid(a[0], a[1], a[2], a[3]),
        59 => {
            let r = execve::sys_execve(frame, fpu, -100, a[0], a[1], a[2], 0);
            exec_done(frame, fpu, r)
        }
        322 => {
            let r = execve::sys_execve(frame, fpu, a[0] as i32 as i64, a[1], a[2], a[3], a[4]);
            exec_done(frame, fpu, r)
        }
        56 | 57 | 58 => {
            let args = match num {
                56 => [a[0], a[1], a[2], a[3], a[4]],
                57 => [17, 0, 0, 0, 0],                           // fork: SIGCHLD
                _ => [CLONE_VM | CLONE_VFORK | 17, 0, 0, 0, 0],   // vfork
            };
            // clone(CLONE_PIDFD) stores the pidfd where parent_tid points
            let pidfd_ptr = if num == 56 && args[0] & CLONE_PIDFD != 0 { Some(a[2]) } else { None };
            if pidfd_ptr.is_some() && args[0] & CLONE_PARENT_SETTID != 0 {
                return Some(-EINVAL);
            }
            // wave16 GS: the child as the caller's view shows it (wave17 G17-A: outward)
            match do_clone(frame, args, pidfd_ptr) {
                c if c > 0 => child_seen(c as u64),
                e => e,
            }
        }
        435 => sys_clone3(frame, a[0], a[1]),
        60 => {
            let (_, pid) = proc::current_ids();
            if proc::PROCS.lock().get(&pid).map_or(false, |p| p.threads_alive() <= 1) {
                proc::set_exit_status(pid, proc::wait_status_exit(a[0] as i32));
            }
            crate::task::exit();
        }
        231 => {
            let (_, pid) = proc::current_ids();
            proc::set_exit_status(pid, proc::wait_status_exit(a[0] as i32));
            crate::task::exit_group();
        }
        _ => return None,
    })
}

// wave16 GI begin
/// After `execve` from 64-bit code (`r`: its result): a 32-bit program now in place starts
/// in 32-bit code, which `sysretq` cannot reach, so the return is by `iretq` with the
/// 32-bit code segment. (A 32-bit caller's `int $0x80` returns by `iretq` already.)
fn exec_done(frame: &mut SyscallFrame, fpu: *mut crate::arch::idt::FpuState, r: i64) -> i64 {
    #[cfg(target_os = "uefi")]
    if r == 0 && !fpu.is_null() {
        let (on, in_call) = crate::task::with_current_task_mut(|t| (t.ia32.on, t.ia32.in_call)).unwrap_or((false, false));
        if on && !in_call {
            ident_changed();
            let regs = proc::UserRegs { rip: frame.rip & 0xFFFF_FFFF, rsp: frame.rsp & 0xFFFF_FFFF, rflags: 0x202, ..Default::default() };
            // SAFETY: the new program's entry and stack (below 4 GiB), a clean FPU
            unsafe { proc::return_to_user(&regs, &*fpu, crate::arch::gdt::USER32_CS) }
        }
    }
    let _ = (frame, fpu);
    r
}

/// The kernel side of a 32-bit program's call (`ia32`): the 64-bit call `frame` as the
/// program's own would run after seccomp (forwarded to its service, or answered here).
#[cfg(target_os = "uefi")]
pub(crate) fn dispatch_unfiltered(frame: &mut SyscallFrame) -> i64 {
    let num = frame.rax;
    let r = match crate::lx::forward(frame) {
        Some(r) => r,
        None => dispatch_checked(frame),
    };
    ioacct::syscall_done(num, r);
    r
}
// wave16 GI end

/// Makes system call `num` with `args` on behalf of the calling program, as if it had made
/// it itself (same descriptor table, same user memory, same blocking), without seccomp.
///
/// # Arguments
///
/// * `frame` - The program's saved registers (copied; only the call registers change).
/// * `num` - System call number.
/// * `args` - The six argument registers.
///
/// # Returns
///
/// The call's result or a negative errno.
pub(crate) fn nested(frame: &SyscallFrame, num: u64, args: [u64; 6]) -> i64 {
    let mut f = nested_frame(frame, num, args);
    dispatch_checked(&mut f)
}

/// wave13 GKW: [`nested`] for a file call (openat2's and Capsicum's step-by-step walks in
/// `recent`): forwarded as the program's own call would be (vfs-server, lx-proc), the kernel's
/// dispatcher only for what nothing forwards.
pub(crate) fn nested_fs(frame: &SyscallFrame, num: u64, args: [u64; 6]) -> i64 {
    let mut f = nested_frame(frame, num, args);
    // (a FreeBSD caller's Capsicum walk keeps the kernel's code: the file service would answer
    // its stat calls in FreeBSD's layout, which the walk does not read)
    #[cfg(target_os = "uefi")]
    if crate::personality::lx_pers() != crate::ipc::protocol::LX_PERS_FREEBSD {
        if let Some(r) = crate::lx::forward(&f) {
            return r;
        }
    }
    dispatch_checked(&mut f)
}

/// The program's registers `frame` with call `num` and `args` in the call registers.
fn nested_frame(frame: &SyscallFrame, num: u64, args: [u64; 6]) -> SyscallFrame {
    // SAFETY: SyscallFrame is plain register data (repr(C), no references)
    let mut f: SyscallFrame = unsafe { core::ptr::read(frame) };
    f.rax = num;
    f.rdi = args[0];
    f.rsi = args[1];
    f.rdx = args[2];
    f.r10 = args[3];
    f.r8 = args[4];
    f.r9 = args[5];
    f
}

/// wave9 G6b-4: [`nested`] for an io_uring request or an aio operation: routed like the
/// program's own call (to the descriptor's owner: vfs-server, lx-net, lx-ipc, a device
/// service; [`crate::lx::uring::route`]), the kernel's code when the kernel owns it or the
/// requests stay in the kernel (`lx=kernel`, `lx.uring=kernel`).
pub(crate) fn nested_routed(frame: &SyscallFrame, num: u64, args: [u64; 6]) -> i64 {
    let mut f = nested_frame(frame, num, args);
    #[cfg(target_os = "uefi")]
    if let Some(r) = crate::lx::uring::route(&f) {
        return r;
    }
    dispatch_checked(&mut f)
}

/// The errno of a failed descriptor write (`ENOSPC` for `/dev/full`, otherwise `EIO`).
/// Descriptor `fd` if it is an open file in a file system (sharing its open file with the
/// table: I/O through it moves the same offset).
fn vnode_desc(fd: usize) -> Option<crate::fs::FileDescriptor> {
    crate::task::with_current_fds_mut(|fds| match fds.get(fd) {
        Some(d @ crate::fs::FileDescriptor::Vnode(_)) => Some(d.clone()),
        _ => None,
    })
}

fn write_errno(e: &'static str) -> i64 {
    if let Some(n) = crate::fs::fd::io_errno(e) {
        return n;
    }
    match e {
        crate::fs::fd::ENOSPC_MSG => -28,
        crate::fs::fd::EFBIG_MSG => {
            // Past the file-size limit: SIGXFSZ too
            let (tid, pid) = proc::current_ids();
            proc::post_thread(pid, tid, 25);
            -27
        }
        // Read-only or O_PATH
        "File not opened for writing" => -EBADF,
        _ => -EIO,
    }
}
