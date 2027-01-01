//! # Linux Compatibility: Pseudo-Filesystem Emulation (`/dev`, `/sys`, parts of `/proc`)
//!
//! Provides synthetic in-memory emulation for essential Linux virtual files (`/dev/null`,
//! `/dev/zero`, `/dev/full`, `/dev/urandom`, the CPU ranges under `/sys/devices/system/cpu`,
//! the cgroup v2 interface files, the `/proc/<pid>/ns/*` descriptors). Since wave 13 the
//! `/proc` files themselves are lx-proc's (every `/proc` path call goes there); what stays
//! here is the kernel's text lx-proc asks for or other kernel code reads:
//! [`proc_pid_file_text`] (per-process files such as `comm` and `status`),
//! [`mountinfo_for`] / [`mounts_for`] (through `lx::procx`), [`uuid_text`] (the boot ID).
//!
//! ## Architectural Role & Design Rationale
//! Standard C libraries (`musl`, `glibc`), dynamic linkers, and system utilities query
//! `/dev` and `/proc` during startup to seed random number generators, discover memory
//! and CPU topology, and inspect the current process's executable path or auxiliary vector.
//! This module synthesizes these files on-the-fly from live kernel state without requiring
//! backing storage on the ZFS pool.
//!
//! ## Key Types & Interfaces
//! - [`PseudoFile`]: Enumeration of supported virtual device and `/proc` nodes.
//! - [`match_pseudo_path()`]: Resolves a canonical path string to a [`PseudoFile`] variant.
//! - [`proc_link()`]: Resolves dynamic `/proc/self/cwd`, `/proc/self/exe`, `/proc/<pid>/root` and `/proc/<pid>/exe` symbolic links.
//!
//! ## Hardware & Dependency Context
//! - CPU Privilege Level: Ring 0 (Kernel)
//! - Randomness: `/dev/urandom` and `/dev/random` read the kernel generator
//!   ([`crate::arch::random::fill`], ChaCha20 seeded from RDSEED/RDRAND, the TSC and the
//!   PIT).
//! - Concurrency: Stateless enum variants reading atomic/spinlock-guarded kernel metrics.

use crate::compat::linux::types::*;

/// Identifies an emulated Linux virtual file under `/dev` or `/proc`.
pub enum PseudoFile {
    /// `/dev/null`: discards all writes and immediately returns EOF (`0` bytes) on read.
    DevNull,
    /// `/dev/zero`: discards all writes and fills read buffers with zero bytes (`0x00`).
    DevZero,
    /// `/dev/full`: reads zeros; every write fails with `ENOSPC`.
    DevFull,
    /// `/dev/urandom` and `/dev/random`: generates pseudo-random bytes on read.
    DevUrandom,
    /// The kernel release and compiler banner (`/proc/version`'s text, for the admin interface;
    /// lx-proc serves the file).
    ProcVersion,
    /// `/sys/devices/system/cpu/{online,possible,present}`: the CPUs ("0-3").
    CpuRange,
    // wave13 GSA begin: every interface file of a group, served by `super::cgroup`
    /// `/sys/fs/cgroup<group>/cgroup.<file>`: an interface file of a control group (`group` is
    /// empty for the root), e.g. `cgroup.procs` (writing a process ID moves the process there).
    Cgroup(alloc::string::String, super::cgroup::Kind),
    // wave13 GSA end
    /// `/proc/<pid>/ns/<kind>` (the path after `/proc/`): a namespace descriptor (what `setns`
    /// takes), opened by lx-proc's magic-link follow; reads nothing, `stat`s as the namespace.
    ProcNs(alloc::string::String),
}

/// Where the cgroup v2 hierarchy is mounted.
pub const CGROUP_ROOT: &str = "/sys/fs/cgroup";

/// The mounts a Linux system has, as Hydra presents them: the pool at `/` (device 8:1,
/// mount id 2069 = what `statx` reports for its files), and the pseudo file systems.
const MOUNTINFO: &str = "2069 1 8:1 / / rw,relatime shared:1 - zfs hydrapool/root rw,xattr
22 2069 0:22 / /proc rw,nosuid,nodev,noexec,relatime shared:2 - proc proc rw
23 2069 0:23 / /sys rw,nosuid,nodev,noexec,relatime shared:3 - sysfs sysfs rw
27 23 0:27 / /sys/fs/cgroup rw,nosuid,nodev,noexec,relatime shared:7 - cgroup2 cgroup2 rw,nsdelegate,memory_recursiveprot
24 2069 0:6 / /dev rw,nosuid,relatime shared:4 - devtmpfs udev rw,mode=755
25 24 0:25 / /dev/pts rw,nosuid,noexec,relatime shared:5 - devpts devpts rw,gid=5,mode=620,ptmxmode=000
26 2069 0:26 / /run rw,nosuid,nodev,noexec,relatime shared:6 - tmpfs tmpfs rw,mode=755
";

/// What `/proc/self/mountinfo` shows the caller (its mount namespace's table, or Hydra's
/// fixed layout).
pub fn mountinfo_text() -> alloc::string::String {
    super::mount::mountinfo(super::proc::current_ids().1).unwrap_or_else(|| alloc::format!("{}{}", MOUNTINFO, super::fuse::ns0_mountinfo_text()))
}

// wave11 GP begin: lx-proc's `/proc/<pid>/mountinfo` and `mounts` (through `lx::procx`)
/// `/proc/<pid>/mountinfo` of process `pid` (system-wide ID): its mount namespace's table,
/// or Hydra's fixed layout.
pub fn mountinfo_for(pid: u64) -> alloc::string::String {
    super::mount::mountinfo(pid).unwrap_or_else(|| alloc::format!("{}{}", MOUNTINFO, super::fuse::ns0_mountinfo_text()))
}

/// `/proc/<pid>/mounts` of process `pid` (system-wide ID).
pub fn mounts_for(pid: u64) -> alloc::string::String {
    super::mount::mounts(pid).unwrap_or_else(|| alloc::format!("{}{}", MOUNTS, super::fuse::ns0_mounts_text()))
}
// wave11 GP end

const MOUNTS: &str = "hydrapool/root / zfs rw,relatime,xattr 0 0
proc /proc proc rw,nosuid,nodev,noexec,relatime 0 0
sysfs /sys sysfs rw,nosuid,nodev,noexec,relatime 0 0
cgroup2 /sys/fs/cgroup cgroup2 rw,nosuid,nodev,noexec,relatime,nsdelegate,memory_recursiveprot 0 0
udev /dev devtmpfs rw,nosuid,relatime,mode=755 0 0
devpts /dev/pts devpts rw,nosuid,noexec,relatime,gid=5,mode=620,ptmxmode=000 0 0
tmpfs /run tmpfs rw,nosuid,nodev,noexec,relatime,mode=755 0 0
";

/// Matches a normalized filesystem path against known `/dev` and `/proc` pseudo-files.
///
/// # Arguments
/// * `path` - Absolute path string to inspect.
///
/// # Returns
/// * `Some(PseudoFile)` if `path` names a recognized virtual device or `/proc` entry.
/// * `None` if `path` should be resolved against the real ZFS filesystem.
pub fn match_pseudo_path(path: &str) -> Option<PseudoFile> {
    match path {
        "/dev/null" => Some(PseudoFile::DevNull),
        "/dev/zero" => Some(PseudoFile::DevZero),
        "/dev/full" => Some(PseudoFile::DevFull),
        "/dev/urandom" | "/dev/random" => Some(PseudoFile::DevUrandom),
        "/sys/devices/system/cpu/online" | "/sys/devices/system/cpu/possible" | "/sys/devices/system/cpu/present" => Some(PseudoFile::CpuRange),
        // wave13 G13C: the kernel's `/proc` files went (KW: every `/proc` path call is lx-proc's),
        // except the namespace descriptors lx-proc's magic-link follow opens as kernel files
        // (`lx::magic`, LX_MAGIC_NS): `fstat` and `setns` read them by path
        p if p.starts_with("/proc/") && p[6..].contains("/ns/") && super::ns::is_ns_file(&p[6..]) => Some(PseudoFile::ProcNs(alloc::string::String::from(&p[6..]))),
        // wave13 GSA: a control group's interface files
        p => super::cgroup::file_of(p).map(|(group, kind)| PseudoFile::Cgroup(group, kind)),
    }
}

/// Whether `path` names a dynamic `/proc` directory like `/proc/self/task`,
/// `/proc/self/fd`, `/proc/<pid>/task`, `/proc/<pid>/fd`.
pub fn is_proc_dir(path: &str) -> bool {
    let clean = path.trim_end_matches('/');
    let Some(rest) = clean.strip_prefix("/proc/") else { return false };
    let numeric = |s: &str| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit());
    // /proc/<pid> itself (and /proc/self, /proc/thread-self followed)
    let Some((who, dir)) = rest.split_once('/') else { return rest == "self" || rest == "thread-self" || numeric(rest) };
    (who == "self" || who == "thread-self" || numeric(who)) && (dir == "task" || dir == "fd" || dir == "ns")
}

/// A process's arguments as they are now in its memory, by Linux's rules: the whole
/// argument area; or, when the program overwrote the area's final NUL (setproctitle), the
/// text up to the first NUL, which may run on into the environment. `None` when the process
/// has no address space or its exec did not record the area.
pub(crate) fn live_cmdline(pid: u64) -> Option<alloc::vec::Vec<u8>> {
    let mm = crate::task::SCHEDULER.lock().with_process(pid, |t| t.mm.clone()).flatten()?;
    let (start, end, env_end) = mm.lock().args;
    if start == 0 || end <= start {
        return None;
    }
    // At most a page past the arguments' end when they run into the environment
    let read = |from: u64, to: u64| -> Option<alloc::vec::Vec<u8>> {
        let mut out = alloc::vec::Vec::with_capacity((to - from) as usize);
        let mut at = from;
        while at < to {
            let n = (to - at).min(4096 - at % 4096);
            out.extend_from_slice(&super::extra::remote_copy(&mm, at, None, n)?);
            at += n;
        }
        Some(out)
    };
    let mut text = read(start, end.min(start + 128 * 1024))?;
    if text.last() == Some(&0) {
        return Some(text);
    }
    if env_end > end {
        text.extend_from_slice(&read(end, env_end.min(end + 4096)).unwrap_or_default());
    }
    if let Some(nul) = text.iter().position(|&b| b == 0) {
        text.truncate(nul + 1);
    }
    Some(text)
}

// wave10 G7b-2 begin
/// `Some(())` when the caller may read process `pid`'s memory facts as far as dumpable goes:
/// itself, a dumpable process, or `CAP_SYS_PTRACE` (as `lx::info::may_see`).
fn may_read_undumpable(pid: u64) -> Option<()> {
    if pid == super::proc::current_ids().1 || crate::lx::proc::proc_attrs(pid).dumpable == 1 {
        return Some(());
    }
    let caps = crate::task::with_current_task_mut(|t| if t.caps.in_userns { 0 } else { t.caps.effective }).unwrap_or(0);
    // (CAP_SYS_PTRACE)
    (caps & (1 << 19) != 0).then_some(())
}

/// A process's environment as it is now in its memory (`/proc/<pid>/environ`: the area
/// after the arguments, at most 128 KiB). `None` when the process has no address space or
/// its exec did not record the area.
pub(crate) fn live_environ(pid: u64) -> Option<alloc::vec::Vec<u8>> {
    let mm = crate::task::SCHEDULER.lock().with_process(pid, |t| t.mm.clone()).flatten()?;
    let (start, end, env_end) = mm.lock().args;
    if start == 0 || env_end <= end {
        return None;
    }
    let to = env_end.min(end + 128 * 1024);
    let mut out = alloc::vec::Vec::with_capacity((to - end) as usize);
    let mut at = end;
    while at < to {
        let n = (to - at).min(4096 - at % 4096);
        out.extend_from_slice(&super::extra::remote_copy(&mm, at, None, n)?);
        at += n;
    }
    Some(out)
}
// wave10 G7b-2 end

/// Text of `/proc/<pid>/cmdline`, `comm` or `fdinfo/<fd>` (`rest` is the path after
/// `/proc/`), or `None` if the process or descriptor does not exist.
///
/// D-Bus needs these to identify its peers: it reads the `Pid:` line of a pidfd's `fdinfo`
/// (without it the peer's pid is unknown, logged as `pid=18446744073709551615`) and names
/// the peer by its `cmdline`.
///
/// Takes the scheduler lock and the process's descriptor table lock, so it must be called
/// with neither held (when the file is opened, not when it is read).
///
/// # Arguments
///
/// * `rest` - Path suffix following `/proc/`.
///
/// # Returns
///
/// Generated byte contents of the target `/proc` file, or `None` if process or entry not found.
pub fn proc_pid_file_text(rest: &str) -> Option<alloc::vec::Vec<u8>> {
    let (who, file) = rest.split_once('/')?;
    // wave17 G17-A: the IDs are the reader's view IDs (inward: one outside its view is not
    // there); the IDs shown are outward
    let view = crate::lx::procview::ProcView::current();
    let pid = match who {
        "self" | "thread-self" => super::proc::current_ids().1,
        n => view.inward_with(|| super::proc::PROCS.lock(), n.parse().ok()?)?,
    };
    // task/<tid>/<file>: a thread's own status, stat or comm
    let (file, tid) = match file.strip_prefix("task/") {
        Some(r) => {
            let (t, f) = r.split_once('/')?;
            let t: u64 = view.inward_with(|| super::proc::PROCS.lock(), t.parse().ok()?)?;
            if !super::proc::thread_ids_of(pid).contains(&t) {
                return None;
            }
            (f, t)
        }
        None => (file, pid),
    };
    if file == "maps" {
        // Another process's mappings (debuggers, profilers)
        super::extra::may_access(pid).ok()?;
        may_read_undumpable(pid)?;
        let mm = crate::task::SCHEDULER.lock().with_process(pid, |t| t.mm.clone()).flatten()?;
        let text = mm.lock().maps_text();
        return Some(text.into_bytes());
    }
    if file == "limits" {
        return Some(super::limits::limits_text(pid).into_bytes());
    }
    if file == "auxv" {
        // Another process's auxiliary vector (debuggers find where a program was loaded)
        super::extra::may_access(pid).ok()?;
        may_read_undumpable(pid)?;
        let mm = crate::task::SCHEDULER.lock().with_process(pid, |t| t.mm.clone()).flatten()?;
        let auxv = mm.lock().auxv.clone();
        return Some(auxv);
    }
    if file == "cgroup" {
        // cgroup v2 only. libsystemd finds the hierarchy's root from pid 1's group (the
        // init process Hydra does not have: it is the kernel's)
        let group = super::proc::PROCS.lock().get(&pid).map(|p| p.cgroup.clone());
        let path = match (group, pid) {
            // (w27-c: from the reader's cgroup namespace's root)
            (Some(g), _) => super::cgroup::shown_path(g.as_deref().unwrap_or("")),
            (None, 1) => alloc::string::String::from("/init.scope"),
            (None, _) => return None,
        };
        return Some(alloc::format!("0::{}\n", path).into_bytes());
    }
    // The descriptor table has its own lock, taken after the scheduler's is released
    let (exe, cmdline, ids) = crate::task::SCHEDULER
        .lock()
        .with_process(pid, |t| (alloc::string::String::from(t.exe_path()), t.cmdline.clone(), [t.uid, t.euid, t.suid, t.gid, t.egid, t.sgid]))?;
    match file {
        "status" => {
            // The fields tools read: name, ids, parent (login managers walk it to a session)
            let tracer = super::ptrace::tracer_of(pid);
            let (nnp, seccomp_mode) = super::seccomp::status_of(pid);
            // NStgid/NSpid: the ID in each PID namespace the process is in, from the reader's
            // down to its own (wave16 GS: every task has a number in each)
            let ns_ids = |chain: alloc::vec::Vec<u64>| {
                let parts: alloc::vec::Vec<alloc::string::String> = chain.iter().map(|v| alloc::format!("{}", v)).collect();
                parts.join("\t")
            };
            let (shown, ppid, nstgid, nspid, tracer) = {
                let procs = super::proc::PROCS.lock();
                let ppid = procs.get(&pid).map_or(0, |p| view.outward(&*procs, p.ppid));
                ((view.outward(&*procs, pid), view.outward(&*procs, tid)), ppid, ns_ids(view.chain(&*procs, pid)), ns_ids(view.chain(&*procs, tid)), view.outward(&*procs, tracer))
            };
            let name: alloc::string::String = exe.rsplit('/').next().unwrap_or("").chars().take(15).collect();
            // Memory use (Wine's tasklist, ps and top read it); peaks are not kept: the current values
            let (vm, anon, file) = crate::task::SCHEDULER
                .lock()
                .with_process(pid, |t| t.mm.clone())
                .flatten()
                .map_or((0, 0, 0), |mm| mm.lock().memory_usage());
            let kib = |pages: u64| pages * 4;
            // w29-a: the thread's capability sets (effective, permitted, bounding)
            let caps = crate::task::SCHEDULER.lock().with_task_mut(crate::task::TaskId(tid), |t| [t.caps.effective, t.caps.permitted, t.caps.bound]).unwrap_or([0; 3]);
            let mem = alloc::format!(
                "VmPeak:	{} kB
VmSize:	{} kB
VmHWM:	{} kB
VmRSS:	{} kB
RssAnon:	{} kB
RssFile:	{} kB
VmSwap:	0 kB
CapInh:	0000000000000000
CapPrm:	{:016x}
CapEff:	{:016x}
CapBnd:	{:016x}
CapAmb:	0000000000000000
",
                vm / 1024, vm / 1024, kib(anon + file), kib(anon + file), kib(anon), kib(file), caps[1], caps[0], caps[2]
            );
            Some(
                alloc::format!(
                    "Name:	{}
State:	R (running)
Tgid:	{}
Pid:	{}
PPid:	{}
TracerPid:	{}
Uid:	{}	{}	{}	{}
Gid:	{}	{}	{}	{}
NStgid:	{}
NSpid:	{}
VmLck:	{} kB
{}NoNewPrivs:	{}
Seccomp:	{}
Seccomp_filters:	{}
",
                    name, shown.0, shown.1, ppid, tracer, ids[0], ids[1], ids[2], ids[1], ids[3], ids[4], ids[5], ids[4], nstgid, nspid,
                    super::limits::locked_kib(pid), mem, nnp as u8, seccomp_mode, super::seccomp::filters_of(pid)
                )
                .into_bytes(),
            )
        }
        "stat" => {
            // The 52 fields of proc(5); those Hydra does not keep (fault counts, memory
            // addresses) are 0
            // wave9 G7a: the tree through the process-identity primitive
            let (ppid, pgid, sid, threads, start, zombie) =
                crate::lx::proc::task_tree(pid).map_or((0, pid, pid, 1, 0, false), |t| (t.ppid, t.pgid, t.sid, t.threads as usize, t.start, t.zombie));
            // (wave17 G17-A: the IDs outward, as the reader's view shows them)
            let [shown, ppid, pgid, sid] = {
                let procs = super::proc::PROCS.lock();
                [pid, ppid, pgid, sid].map(|i| view.outward(&*procs, i))
            };
            let comm: alloc::string::String = exe.rsplit('/').next().unwrap_or("").chars().take(15).collect();
            // CPU time (user, system, waited-for children's), in clock ticks
            let cpu = super::proc::cpu_times(pid);
            let ct = super::proc::to_clock_ticks;
            let cpu = (ct(cpu.0), ct(cpu.1), ct(cpu.2), ct(cpu.3));
            // R: a thread running or ready to run; S: all of them waiting
            let state = if zombie {
                'Z'
            } else if crate::task::SCHEDULER.lock().process_runnable(pid) {
                'R'
            } else {
                'S'
            };
            let mut text = alloc::format!(
                "{} ({}) {} {} {} {} 0 -1 4194304 0 0 0 0 {} {} {} {} {} {} {} 0 {}",
                shown,
                comm,
                state,
                ppid,
                pgid,
                sid,
                cpu.0,
                cpu.1,
                cpu.2,
                cpu.3,
                20 + super::extra::sched_of(tid).1,
                super::extra::sched_of(tid).1,
                threads,
                start
            );
            // vsize (bytes) and rss (pages)
            let (vm, anon, file) = crate::task::SCHEDULER
                .lock()
                .with_process(pid, |t| t.mm.clone())
                .flatten()
                .map_or((0, 0, 0), |mm| mm.lock().memory_usage());
            text.push_str(&alloc::format!(" {} {}", vm, anon + file));
            for _ in 25..=52 {
                text.push_str(" 0");
            }
            text.push('\n');
            Some(text.into_bytes())
        }
        "statm" => {
            // In pages: size resident shared text lib data dt (shared: the file pages;
            // text and data are not told apart, data is the private resident part)
            let (vm, anon, file) = crate::task::SCHEDULER
                .lock()
                .with_process(pid, |t| t.mm.clone())
                .flatten()
                .map_or((0, 0, 0), |mm| mm.lock().memory_usage());
            Some(alloc::format!("{} {} {} 0 0 {} 0
", vm / 4096, anon + file, file, anon).into_bytes())
        }
        "cmdline" => Some(live_cmdline(pid).unwrap_or_else(|| cmdline.map(|c| c.to_vec()).unwrap_or_default())),
        "comm" => {
            // The executable's file name, truncated to TASK_COMM_LEN - 1 bytes (wave10
            // G7b-1: or the thread's PR_SET_NAME name)
            let c = crate::lx::proc::comm_or_exe(tid, &exe);
            let mut comm: alloc::vec::Vec<u8> = c.iter().copied().take_while(|&b| b != 0).collect();
            comm.push(b'\n');
            Some(comm)
        }
        f => {
            let fd: usize = f.strip_prefix("fdinfo/")?.parse().ok()?;
            // Only fdinfo needs the table: holding a reference to another process's table
            // can make this caller the one that closes its files when that process exits
            let fds = crate::task::SCHEDULER.lock().with_process(pid, |t| t.fds.clone())?;
            let (pos, cloexec, pidfd) = {
                let table = fds.lock();
                let desc = table.get(fd)?;
                let pos = match desc {
                    crate::fs::FileDescriptor::File { cursor, .. } => cursor.get() as u64,
                    _ => 0,
                };
                let pidfd = match desc {
                    crate::fs::FileDescriptor::Device(d) => d.as_server().filter(|o| o.kind() == crate::ipc::protocol::LX_OBJ_KIND_PIDFD).map(|o| o.tag()),
                    _ => None,
                };
                (pos, table.cloexec(fd), pidfd)
            };
            let flags = 0o2 | if cloexec { 0o2000000 } else { 0 };
            let mut text = alloc::format!("pos:\t{}\nflags:\t0{:o}\nmnt_id:\t2069\n", pos, flags);
            if let Some(p) = pidfd {
                // -1 once the process has exited, as Linux reports it
                let alive = crate::task::SCHEDULER.lock().with_process(p, |_| ()).is_some();
                let shown = if alive { p as i64 } else { -1 };
                text.push_str(&alloc::format!("Pid:\t{}\nNSpid:\t{}\n", shown, shown));
            }
            Some(text.into_bytes())
        }
    }
}

impl PseudoFile {
    /// Synthesizes data for a read operation on this pseudo-file starting at `cursor`.
    ///
    /// # Arguments
    /// * `cursor` - Current byte offset within the open file description.
    /// * `buf` - Destination slice to fill with synthesized bytes.
    ///
    /// # Returns
    /// Number of bytes written into `buf` (`0` indicates end-of-file).
    pub fn read(&self, cursor: usize, buf: &mut [u8]) -> usize {
        match self {
            PseudoFile::DevNull => 0,
            PseudoFile::DevZero | PseudoFile::DevFull => {
                buf.fill(0);
                buf.len()
            }
            PseudoFile::DevUrandom => {
                crate::arch::random::fill(buf);
                buf.len()
            }
            PseudoFile::ProcVersion => {
                let content = b"Linux version 6.8.0-hydra (gcc-13 / rustc-1.80) #1 SMP PREEMPT Hydra Microkernel\n";
                read_slice(content, cursor, buf)
            }
            PseudoFile::CpuRange => {
                let n = crate::arch::smp::online();
                let text = if n > 1 { alloc::format!("0-{}\n", n - 1) } else { alloc::string::String::from("0\n") };
                read_slice(text.as_bytes(), cursor, buf)
            }
            PseudoFile::Cgroup(group, kind) => read_slice(super::cgroup::text(group, *kind).as_bytes(), cursor, buf), // wave13 GSA
            PseudoFile::ProcNs(_) => 0,
        }
    }

    /// Handles a write operation on this pseudo-file.
    ///
    /// Character devices (`/dev/null`, `/dev/zero`, `/dev/urandom`) absorb all bytes;
    /// `/proc` entries are read-only and return `0`.
    ///
    /// # Arguments
    /// * `buf` - Slice of bytes written by the caller.
    ///
    /// # Returns
    /// Number of bytes consumed (`buf.len()` for `/dev/*`, `0` for `/proc/*`).
    pub fn write(&self, buf: &[u8]) -> usize {
        match self {
            PseudoFile::DevNull | PseudoFile::DevZero | PseudoFile::DevUrandom => buf.len(),
            // wave13 GSA: a process ID ("0": the writer) moves that whole process into the
            // group, under the delegation rules (`super::cgroup::write` gives the errors)
            PseudoFile::Cgroup(group, kind) => super::cgroup::write(group, *kind, buf).unwrap_or(0),
            _ => 0,
        }
    }

    /// Populates a [`LinuxStat`] buffer with synthetic inode metadata for this pseudo-file.
    ///
    /// # Arguments
    /// * `statbuf` - Mutable [`LinuxStat`] structure to fill.
    pub fn stat(&self, statbuf: &mut LinuxStat) {
        statbuf.st_dev = 1;
        statbuf.st_ino = 1;
        statbuf.st_nlink = 1;
        statbuf.st_uid = 0;
        statbuf.st_gid = 0;
        statbuf.st_blksize = 4096;

        match self {
            PseudoFile::DevNull | PseudoFile::DevZero | PseudoFile::DevFull | PseudoFile::DevUrandom => {
                statbuf.st_mode = S_IFCHR | 0o666;
                statbuf.st_size = 0;
            }
            PseudoFile::Cgroup(group, kind) => super::cgroup::stat(group, *kind, statbuf), // wave13 GSA
            PseudoFile::ProcNs(rest) => {
                // ns/<kind> stats as the namespace (nsfs inodes are regular files, 0444): its
                // inode number and nsfs's device (0:4), as lx-proc's `stat` of the link shows
                // them (programs compare them to tell namespaces apart)
                statbuf.st_mode = S_IFREG | 0o444;
                statbuf.st_size = 0;
                // (w26-k: a thread's and a pinned namespace's too: `ns::ns_ino_of_rest`)
                if let Some(ino) = super::ns::ns_ino_of_rest(rest) {
                    statbuf.st_ino = ino;
                    statbuf.st_dev = 4;
                }
            }
            _ => {
                statbuf.st_mode = S_IFREG | 0o444;
                statbuf.st_size = 512;
            }
        }
    }
}

/// This boot's ID (`/proc/sys/kernel/random/boot_id`), drawn on first use.
static BOOT_ID: spin::Mutex<Option<[u8; 16]>> = spin::Mutex::new(None);

/// A random (version 4) UUID as text with a newline: this boot's ID (`boot`), or a new one.
pub fn uuid_text(boot: bool) -> alloc::string::String {
    let mut b = [0u8; 16];
    if boot {
        let mut id = BOOT_ID.lock();
        b = *id.get_or_insert_with(|| {
            let mut n = [0u8; 16];
            crate::arch::random::fill(&mut n);
            n
        });
    } else {
        crate::arch::random::fill(&mut b);
    }
    b[6] = (b[6] & 0x0f) | 0x40;
    b[8] = (b[8] & 0x3f) | 0x80;
    let h = |r: core::ops::Range<usize>| b[r].iter().map(|x| alloc::format!("{:02x}", x)).collect::<alloc::string::String>();
    alloc::format!("{}-{}-{}-{}-{}\n", h(0..4), h(4..6), h(6..8), h(8..10), h(10..16))
}

/// Copies a window of `data` starting at `cursor` into `buf`.
///
/// # Arguments
///
/// * `data` - Source byte slice.
/// * `cursor` - Starting offset within `data`.
/// * `buf` - Destination buffer slice.
///
/// # Returns
///
/// Number of bytes copied into `buf`.
fn read_slice(data: &[u8], cursor: usize, buf: &mut [u8]) -> usize {
    if cursor >= data.len() {
        return 0;
    }
    let available = &data[cursor..];
    let to_copy = available.len().min(buf.len());
    buf[..to_copy].copy_from_slice(&available[..to_copy]);
    to_copy
}

/// Resolves the target of a `/proc/self/*` symbolic link (`/proc/self/exe`, `/proc/self/cwd`).
///
/// # Arguments
/// * `path` - Absolute `/proc` path to inspect.
///
/// # Returns
/// * `Some(String)` containing the target path if `path` is a known `/proc/self` symlink.
/// * `None` if `path` is not a dynamic `/proc` symlink.
pub fn proc_link(path: &str) -> Option<alloc::string::String> {
    if let Some(rest) = path.strip_prefix("/proc/").filter(|r| r.contains("/ns/")) {
        return super::ns::ns_link(rest);
    }
    match path {
        // /proc/self and /proc/thread-self link to the caller's own entries
        // (wave17 G17-A: the caller's own view IDs)
        "/proc/self" => {
            let (_, pid) = super::proc::current_ids();
            Some(alloc::format!("{}", crate::lx::procview_kernel::own_number(pid)))
        }
        "/proc/thread-self" => {
            let (tid, pid) = super::proc::current_ids();
            let own = crate::lx::procview_kernel::own_number;
            Some(alloc::format!("{}/task/{}", own(pid), own(tid)))
        }
        "/proc/self/cwd" => Some(crate::task::with_current_fds_mut(|fds| fds.cwd_path.clone())),
        "/proc/self/exe" => crate::task::with_current_task_mut(|t| alloc::string::String::from(t.exe_path())),
        // A process's root directory. Every Linux process shares the caller's root, so it
        // is "/" as the caller sees it. PipeWire opens it to tell host clients from
        // Flatpak sandboxes (".flatpak-info" in the client's root); a failure makes it
        // treat every client, the session manager included, as sandboxed.
        "/proc/self/root" => Some(alloc::string::String::from("/")),
        _ => {
            // /proc/<pid>/root and /proc/<pid>/exe of another process (KWin reads the exe
            // link of a Wayland client to decide which privileged protocols it may bind)
            let (pid, entry) = path.strip_prefix("/proc/")?.split_once('/')?;
            // (wave17 G17-A: inward; one outside the caller's view is not there)
            let view = crate::lx::procview::ProcView::current();
            let pid: u64 = view.inward_with(|| super::proc::PROCS.lock(), pid.parse().ok()?)?;
            match entry {
                // Opened and walked through in that process's root (see vfs::resolve);
                // readlink shows "/" (readlink_at)
                "root" => None,
                "exe" => crate::task::SCHEDULER.lock().exe_of(pid),
                _ => None,
            }
        }
    }
}
