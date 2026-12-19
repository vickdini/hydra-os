//! fs.rs: the pseudo files of /dev, the CPU range and the cgroup files (matching, contents,
//! writes, stat), the `/proc` texts the kernel still makes for lx-proc, and the links.
//! (wave13 13-C: the kernel's `/proc` files went: every `/proc` path call is lx-proc's.)
mod common;
use common::*;
use lx::fs::{self as pfs, PseudoFile};

fn text(p: &str) -> String {
    let f = pfs::match_pseudo_path(p).unwrap_or_else(|| panic!("{} not served", p));
    let mut out = Vec::new();
    let mut b = [0u8; 97];
    loop {
        let n = f.read(out.len(), &mut b);
        if n == 0 {
            break;
        }
        out.extend_from_slice(&b[..n]);
        if out.len() > 200_000 {
            break;
        }
    }
    String::from_utf8(out).unwrap()
}

fn pid_text(rest: &str) -> Option<String> {
    pfs::proc_pid_file_text(rest).map(|v| String::from_utf8_lossy(&v).into_owned())
}

#[test]
fn devices() {
    let _e = setup();
    let mut b = [7u8; 8];
    assert_eq!(pfs::match_pseudo_path("/dev/null").unwrap().read(0, &mut b), 0);
    assert_eq!(pfs::match_pseudo_path("/dev/zero").unwrap().read(0, &mut b), 8);
    assert_eq!(b, [0; 8]);
    b = [7; 8];
    assert_eq!(pfs::match_pseudo_path("/dev/full").unwrap().read(0, &mut b), 8);
    assert_eq!(b, [0; 8]);
    assert_eq!(pfs::match_pseudo_path("/dev/random").unwrap().read(0, &mut b), 8);
    assert_eq!(pfs::match_pseudo_path("/dev/urandom").unwrap().write(b"x"), 1);
    assert_eq!(pfs::match_pseudo_path("/dev/null").unwrap().write(b"abc"), 3);
    assert_eq!(pfs::match_pseudo_path("/dev/full").unwrap().write(b"abc"), 0);
    assert_eq!(PseudoFile::ProcVersion.write(b"abc"), 0);
    assert!(pfs::match_pseudo_path("/dev/sda").is_none());
    assert!(pfs::match_pseudo_path("/etc/passwd").is_none());
}

#[test]
fn proc_paths_are_not_the_kernels() {
    let _e = setup();
    // (wave13 13-C) lx-proc serves all of /proc: the kernel matches none of it any more
    for p in [
        "/proc/version", "/proc/meminfo", "/proc/swaps", "/proc/filesystems", "/proc/cpuinfo", "/proc/stat", "/proc/uptime",
        "/proc/loadavg", "/proc/keys", "/proc/locks", "/proc/net/tcp", "/proc/self/net/unix", "/proc/asound/cards",
        "/proc/sys/kernel/msgmax", "/proc/sys/user/max_user_namespaces", "/proc/sys/kernel/random/boot_id", "/proc/self/maps",
        "/proc/self/auxv", "/proc/self/mountinfo", "/proc/123/mountinfo", "/proc/mounts", "/proc/self/comm", "/proc/self/status",
        "/proc/self/oom_score_adj", "/proc/self/uid_map", "/proc/self/ns", "/proc/self/task", "/proc/self",
    ] {
        assert!(pfs::match_pseudo_path(p).is_none(), "{}", p);
    }
    // Namespace descriptors stay (lx-proc's follow of ns/<kind> opens them as kernel files)
    let mut st = lx::types::LinuxStat::default();
    let ns = pfs::match_pseudo_path("/proc/self/ns/mnt").expect("ns descriptor");
    ns.stat(&mut st);
    assert_eq!(st.st_mode, 0o100444);
    let mut b0 = [0u8; 8];
    assert_eq!(ns.read(0, &mut b0), 0);
    // The version banner stays for the admin interface
    let mut b = [0u8; 64];
    let n = PseudoFile::ProcVersion.read(0, &mut b);
    assert!(b[..n].starts_with(b"Linux version 6.8.0-hydra"));
    // CPUs
    assert_eq!(text("/sys/devices/system/cpu/online"), "0-1\n");
    hydra_hosttests_t26::fake::arch::CPUS.set(1);
    assert_eq!(text("/sys/devices/system/cpu/possible"), "0\n");
    hydra_hosttests_t26::fake::arch::CPUS.set(2);
}

#[test]
fn uuids() {
    let _e = setup();
    let a = pfs::uuid_text(true);
    let b = pfs::uuid_text(true);
    assert_eq!(a, b);
    assert_eq!(a.len(), 37);
    assert_eq!(&a[14..15], "4");
    let u1 = pfs::uuid_text(false);
    let u2 = pfs::uuid_text(false);
    assert_ne!(u1, u2);
}

#[test]
fn mount_tables() {
    let _e = setup();
    // Mount tables (lx-proc's through LX_INFO_PROCX): Hydra's fixed layout in the initial namespace
    assert!(pfs::mountinfo_text().starts_with("2069 1 8:1 / / rw,relatime shared:1 - zfs hydrapool/root rw,xattr\n"));
    assert!(pfs::mountinfo_for(100).contains("/sys/fs/cgroup"));
    assert!(pfs::mounts_for(100).starts_with("hydrapool/root / zfs"));
    assert!(pfs::mounts_for(100).contains("devpts /dev/pts"));
}

#[test]
fn stat_of_pseudo_files() {
    let _e = setup();
    let st = |p: &str| {
        let mut s = lx::types::LinuxStat::default();
        pfs::match_pseudo_path(p).unwrap().stat(&mut s);
        s
    };
    assert_eq!(st("/dev/zero").st_mode, 0o020666);
    assert_eq!(st("/sys/fs/cgroup/cgroup.procs").st_mode, 0o100644);
    let mut v = lx::types::LinuxStat::default();
    PseudoFile::ProcVersion.stat(&mut v);
    assert_eq!((v.st_mode, v.st_size), (0o100444, 512));
}

#[test]
fn cgroups() {
    let _e = setup();
    // (wave13 GSA: the group exists once vfs-server made its directory)
    lx::cgroup::made("/app.slice", (0, 0)).unwrap();
    // (wave13 GSA: a moved process must be a task: its uids are checked)
    task::add_process(200, 0);
    lx::proc::add(201, 1);
    lx::proc::with(201, |p| p.cgroup = Some("/app.slice".into()));
    lx::proc::add(202, 1);
    lx::proc::with(202, |p| {
        p.cgroup = Some("/app.slice".into());
        p.zombie = true;
    });
    assert_eq!(text("/sys/fs/cgroup/app.slice/cgroup.procs"), "201\n");
    let root = text("/sys/fs/cgroup/cgroup.procs");
    assert!(root.contains("200\n") && root.contains("100\n") && !root.contains("201"));
    assert!(pfs::match_pseudo_path("/sys/fs/cgroupx/cgroup.procs").is_none());
    assert!(pfs::match_pseudo_path("/sys/fs/cgroup/a/other").is_none());
    // Writing a pid moves the process; 0 is the writer; garbage and missing pids fail
    let f = pfs::match_pseudo_path("/sys/fs/cgroup/app.slice/cgroup.procs").unwrap();
    assert_eq!(f.write(b"200\n"), 4);
    assert_eq!(lx::proc::with(200, |p| p.cgroup.clone()).as_deref(), Some("/app.slice"));
    assert_eq!(f.write(b"0"), 1);
    assert_eq!(lx::proc::with(100, |p| p.cgroup.clone()).as_deref(), Some("/app.slice"));
    assert_eq!(f.write(b"x"), 0);
    assert_eq!(f.write(b"999"), 0);
    let r = pfs::match_pseudo_path("/sys/fs/cgroup/cgroup.procs").unwrap();
    assert_eq!(r.write(b"200"), 3);
    assert!(lx::proc::with(200, |p| p.cgroup.is_none()));
    // /proc/<pid>/cgroup
    assert_eq!(pid_text("201/cgroup").unwrap(), "0::/app.slice\n");
    assert_eq!(pid_text("200/cgroup").unwrap(), "0::/\n");
    assert_eq!(pid_text("1/cgroup").unwrap(), "0::/init.scope\n");
    lx::proc::PROCS.lock().remove(&1);
    assert_eq!(pid_text("1/cgroup").unwrap(), "0::/init.scope\n");
    assert!(pid_text("999/cgroup").is_none());
}

#[test]
fn pid_files() {
    let _e = setup();
    lx::proc::with(task::SELF_PID, |p| {
        p.ppid = 1;
        p.threads = vec![100, 104];
        p.ns.pid_inits = vec![100];
    });
    task::current(|t| {
        t.exe = "/usr/bin/a-very-long-program-name".into();
        t.cmdline = Some(b"prog\0arg\0".to_vec());
        t.uid = 5;
        t.euid = 6;
    });
    lx::ptrace::TRACER.set(42);
    assert_eq!(pid_text("self/comm").unwrap(), "a-very-long-pro\n");
    let st = pid_text("self/status").unwrap();
    assert!(st.starts_with("Name:\ta-very-long-pro\nState:\tR (running)\nTgid:\t100\nPid:\t100\nPPid:\t1\nTracerPid:\t42\n"));
    assert!(st.contains("Uid:\t5\t6\t0\t6\n"));
    // (the host stand-in of the process view has no PID namespace: NStgid is the one ID;
    // nested chains are tested in tests/host-w17-a)
    assert!(st.contains("NStgid:\t100\n"));
    assert!(st.contains("VmLck:\t12 kB\n"));
    assert!(st.contains("NoNewPrivs:\t1\nSeccomp:\t2\n"));
    // A thread's own status
    let t = pid_text("100/task/104/status").unwrap();
    assert!(t.contains("Pid:\t104\n") && t.contains("NSpid:\t104\n"));
    assert!(pid_text("100/task/105/status").is_none());
    assert!(pid_text("100/task/x/status").is_none());
    assert!(pid_text("100/task/104").is_none());
    // stat: 52 fields
    let s = pid_text("self/stat").unwrap();
    let fields: Vec<&str> = s.trim_end().split(' ').collect();
    assert_eq!(fields.len(), 52);
    assert_eq!(fields[0], "100");
    assert_eq!(fields[1], "(a-very-long-pro)");
    assert_eq!(fields[2], "R");
    assert_eq!(fields[13], "10"); // utime in clock ticks
    assert_eq!(fields[18], "5"); // nice
    task::current(|t| t.runnable = false);
    assert_eq!(pid_text("self/stat").unwrap().split(' ').nth(2), Some("S"));
    lx::proc::with(task::SELF_PID, |p| p.zombie = true);
    assert_eq!(pid_text("self/stat").unwrap().split(' ').nth(2), Some("Z"));
    lx::proc::with(task::SELF_PID, |p| p.zombie = false);
    // statm, with memory
    let mm = std::sync::Arc::new(hydra_hosttests_t26::sync::YieldLock::new(hydra_hosttests_t26::memory::vm::Mm { usage: (8192 * 4096, 7, 3), ..Default::default() }));
    task::current(|t| t.mm = Some(mm.clone()));
    assert_eq!(pid_text("self/statm").unwrap(), "8192 10 3 0 0 7 0\n");
    assert!(pid_text("self/status").unwrap().contains("VmRSS:\t40 kB\n"));
    // cmdline: the recorded one when the memory has no argument area
    assert_eq!(pfs::proc_pid_file_text("self/cmdline").unwrap(), b"prog\0arg\0");
    // maps, limits, auxv; another process the caller may not inspect
    assert_eq!(pid_text("self/maps").unwrap(), "");
    assert_eq!(pid_text("self/limits").unwrap(), "Limit for 100\n");
    assert_eq!(pfs::proc_pid_file_text("self/auxv").unwrap(), Vec::<u8>::new());
    task::add_process(300, 0);
    lx::extra::deny(300);
    assert!(pid_text("300/maps").is_none());
    assert!(pid_text("300/auxv").is_none());
    // Missing process, malformed paths
    assert!(pid_text("999/comm").is_none());
    assert!(pid_text("abc/comm").is_none());
    assert!(pid_text("self").is_none());
    assert!(pid_text("self/fdinfo/x").is_none());
    assert!(pid_text("self/unknown").is_none());
}

#[test]
fn live_cmdline_from_memory() {
    let _e = setup();
    // The argument area in (host) memory: "a\0bb\0" then the environment
    let area = hydra_hosttests_t26::fake::leak(b"a\0bb\0ENV=1\0".to_vec());
    let mm = std::sync::Arc::new(hydra_hosttests_t26::sync::YieldLock::new(hydra_hosttests_t26::memory::vm::Mm { args: (area, area + 5, area + 11), ..Default::default() }));
    task::current(|t| t.mm = Some(mm.clone()));
    assert_eq!(pfs::proc_pid_file_text("self/cmdline").unwrap(), b"a\0bb\0");
    // setproctitle overwrote the final NUL: the text up to the first NUL, into the environment
    let area2 = hydra_hosttests_t26::fake::leak(b"title-long-ENV\0rest".to_vec());
    mm.lock().args = (area2, area2 + 5, area2 + 19);
    assert_eq!(pfs::proc_pid_file_text("self/cmdline").unwrap(), b"title-long-ENV\0");
    // No environment after it
    mm.lock().args = (area2, area2 + 5, area2 + 5);
    assert_eq!(pfs::proc_pid_file_text("self/cmdline").unwrap(), b"title");
    // Unreadable memory: the recorded command line
    mm.lock().args = (16, 32, 32);
    task::current(|t| t.cmdline = Some(b"rec\0".to_vec()));
    assert_eq!(pfs::proc_pid_file_text("self/cmdline").unwrap(), b"rec\0");
    mm.lock().args = (0, 0, 0);
    assert_eq!(pfs::proc_pid_file_text("self/cmdline").unwrap(), b"rec\0");
}

#[test]
fn proc_links() {
    let _e = setup();
    assert_eq!(pfs::proc_link("/proc/self").unwrap(), "100");
    assert_eq!(pfs::proc_link("/proc/thread-self").unwrap(), "100/task/100");
    task::with_current_fds_mut(|t| t.cwd_path = "/home/u".into());
    assert_eq!(pfs::proc_link("/proc/self/cwd").unwrap(), "/home/u");
    assert_eq!(pfs::proc_link("/proc/self/exe").unwrap(), "/usr/bin/test-program");
    assert_eq!(pfs::proc_link("/proc/self/root").unwrap(), "/");
    assert_eq!(pfs::proc_link("/proc/self/ns/mnt").unwrap(), "mnt:[4026531840]");
    task::add_process(330, 0);
    task::with_other(330, |t| t.exe = "/bin/kwin".into());
    assert_eq!(pfs::proc_link("/proc/330/exe").unwrap(), "/bin/kwin");
    assert!(pfs::proc_link("/proc/330/root").is_none());
    assert!(pfs::proc_link("/proc/330/cwd").is_none());
    assert!(pfs::proc_link("/proc/abc/exe").is_none());
    assert!(pfs::proc_link("/etc").is_none());
    assert!(pfs::proc_link("/proc/version").is_none());
}

// wave18 G18-A review 1: a tree's stale-group sweep runs once per boot, marked done only when
// it ends; a second caller waits while it runs, and a sweep that did not finish is redone
#[test]
fn cgroup_sweep_once_and_waited_for() {
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::Arc;
    const TOP: u64 = 0x18a0_0001;
    assert!(lx::cgroup::sweep_begin(TOP));
    lx::cgroup::sweep_end(TOP, false); // not finished: the next population sweeps again
    assert!(lx::cgroup::sweep_begin(TOP));
    let ended = Arc::new(AtomicBool::new(false));
    let e2 = ended.clone();
    let waiter = std::thread::spawn(move || {
        let again = lx::cgroup::sweep_begin(TOP);
        (again, e2.load(Ordering::SeqCst))
    });
    std::thread::sleep(std::time::Duration::from_millis(50));
    ended.store(true, Ordering::SeqCst);
    lx::cgroup::sweep_end(TOP, true);
    // (the waiter returned only after the sweep ended, and does not sweep again)
    assert_eq!(waiter.join().unwrap(), (false, true));
    assert!(!lx::cgroup::sweep_begin(TOP));
}
