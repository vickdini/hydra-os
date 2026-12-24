//! The cgroup v2 controllers' rules (w27-c).
use crate::cgroup_rules::*;

fn ctls_with(groups: &[(&str, u8)]) -> Ctls {
    let mut c = Ctls::new();
    for (g, sub) in groups {
        c.insert(String::from(*g), Ctl { subtree: *sub, ..Ctl::default() });
    }
    c
}

#[test]
fn files_and_names() {
    assert_eq!(kind_of("memory.max"), Some(Kind::MemoryMax));
    assert_eq!(kind_of("pids.max"), Some(Kind::PidsMax));
    assert_eq!(kind_of("cpu.weight"), Some(Kind::CpuWeight));
    assert_eq!(kind_of("cgroup.kill"), Some(Kind::Kill));
    assert_eq!(kind_of("memory.bogus"), None);
    assert_eq!(kind_of("io.max"), None);
    assert_eq!(file_of("/sys/fs/cgroup/docker/x/memory.max"), Some(("/docker/x", Kind::MemoryMax)));
    // vfs-server's list (fsproto.rs) has every name, in the same order
    let src = std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/../../src/fs/zfs/fsproto.rs")).unwrap();
    let list = src.split("pub const CGROUP_FILES").nth(1).unwrap();
    let list = &list[..list.find("\n];").unwrap()];
    let names: Vec<&str> = list.split("b\"").skip(1).map(|s| &s[..s.find('"').unwrap()]).collect();
    let ours: Vec<&str> = FILES.iter().map(|f| f.0).collect();
    assert_eq!(names, ours);
    assert!(list.contains(&format!("[&[u8]; {}]", FILES.len())));
}

#[test]
fn modes() {
    assert_eq!(mode_of(Kind::MemoryCurrent), 0o444);
    assert_eq!(mode_of(Kind::MemoryStat), 0o444);
    assert_eq!(mode_of(Kind::PidsEvents), 0o444);
    assert_eq!(mode_of(Kind::MemoryMax), 0o644);
    assert_eq!(mode_of(Kind::Kill), 0o200);
    assert!(!may_open_write(true, 0, Kind::MemoryCurrent, 0));
    assert!(may_open_write(true, 0, Kind::Kill, 0));
}

#[test]
fn controllers_follow_the_parent() {
    assert_eq!(controllers_text(CTL_ALL), "cpu memory pids\n");
    assert_eq!(controllers_text(CTL_MEMORY | CTL_PIDS), "memory pids\n");
    assert_eq!(controllers_text(0), "\n");
    let mut c = ctls_with(&[("", 0), ("/a", 0), ("/a/b", 0)]);
    assert_eq!(available(&c, ""), CTL_ALL);
    assert_eq!(available(&c, "/a"), 0);
    // the root enables memory and pids; /a has them; /a/b not yet
    assert_eq!(set_subtree(&mut c, "", b"+memory +pids"), Ok(()));
    assert_eq!(available(&c, "/a"), CTL_MEMORY | CTL_PIDS);
    assert_eq!(available(&c, "/a/b"), 0);
    // /a cannot enable cpu (it has not got it): ENOENT; nor a name that is no controller
    assert_eq!(set_subtree(&mut c, "/a", b"+cpu"), Err(ENOENT));
    assert_eq!(set_subtree(&mut c, "/a", b"+io"), Err(EINVAL));
    assert_eq!(set_subtree(&mut c, "/a", b"+memory"), Ok(()));
    assert_eq!(available(&c, "/a/b"), CTL_MEMORY);
    // the root cannot take memory away while /a enables it below: EBUSY
    assert_eq!(set_subtree(&mut c, "", b"-memory"), Err(EBUSY));
    // the last word counts
    assert_eq!(subtree_control_write(b"+memory -memory", CTL_ALL, 0), Ok((0, CTL_MEMORY)));
    assert_eq!(subtree_control_write(b"-pids +pids", CTL_ALL, CTL_PIDS), Ok((CTL_PIDS, 0)));
    // files exist where the parent enabled the controller
    assert!(present(Kind::MemoryMax, false, available(&c, "/a/b")));
    assert!(!present(Kind::PidsMax, false, available(&c, "/a/b")));
    assert!(present(Kind::PidsMax, false, available(&c, "/a")));
    assert!(present(Kind::Procs, false, 0));
    // the root: core files, cpu.stat and memory.stat; no limits, no cgroup.kill
    assert!(present(Kind::Procs, true, CTL_ALL));
    assert!(present(Kind::MemoryStat, true, CTL_ALL));
    assert!(present(Kind::CpuStat, true, CTL_ALL));
    assert!(!present(Kind::MemoryMax, true, CTL_ALL));
    assert!(!present(Kind::PidsCurrent, true, CTL_ALL));
    assert!(!present(Kind::Kill, true, CTL_ALL));
}

#[test]
fn turning_a_controller_off_resets_the_children() {
    let mut c = ctls_with(&[("", CTL_ALL), ("/a", 0), ("/a/b", 0)]);
    c.get_mut("/a").unwrap().mem_max = 1 << 20;
    c.get_mut("/a").unwrap().pids_max = 10;
    assert_eq!(set_subtree(&mut c, "", b"-memory"), Ok(()));
    assert_eq!(c["/a"].mem_max, MAX);
    assert_eq!(c["/a"].pids_max, 10, "pids stays");
    assert_eq!(available(&c, "/a"), CTL_CPU | CTL_PIDS);
}

#[test]
fn limits_parse_as_linux() {
    assert_eq!(parse_max(b"max\n", true), Ok(MAX));
    assert_eq!(parse_max(b"67108864", true), Ok(64 << 20));
    assert_eq!(parse_max(b"64m", true), Ok(64 << 20));
    assert_eq!(parse_max(b"64M\n", true), Ok(64 << 20));
    assert_eq!(parse_max(b"1G", true), Ok(1 << 30));
    assert_eq!(parse_max(b"4k", true), Ok(4096));
    assert_eq!(parse_max(b"64m", false), Err(EINVAL));
    assert_eq!(parse_max(b"-1", true), Err(EINVAL));
    assert_eq!(parse_max(b"", true), Err(EINVAL));
    assert_eq!(parse_max(b"m", true), Err(EINVAL));
    assert_eq!(parse_max(b"99999999999999999999", true), Err(EINVAL));
    assert_eq!(parse_max(b"20000000000000t", true), Err(EINVAL));
    assert_eq!(parse_max(b"100", false), Ok(100));
    assert_eq!(max_text(MAX), "max\n");
    assert_eq!(max_text(5), "5\n");
    assert_eq!(parse_cpu_max(b"max", CPU_PERIOD), Ok((MAX, CPU_PERIOD)));
    assert_eq!(parse_cpu_max(b"50000 100000\n", CPU_PERIOD), Ok((50000, 100000)));
    assert_eq!(parse_cpu_max(b"20000", 50000), Ok((20000, 50000)));
    assert_eq!(parse_cpu_max(b"500 100000", CPU_PERIOD), Err(EINVAL));
    assert_eq!(parse_cpu_max(b"max 10", CPU_PERIOD), Err(EINVAL));
    assert_eq!(parse_cpu_max(b"", CPU_PERIOD), Err(EINVAL));
    assert_eq!(parse_cpu_max(b"1 2 3", CPU_PERIOD), Err(EINVAL));
    assert_eq!(cpu_max_text(&Ctl::default()), "max 100000\n");
    assert_eq!(parse_weight(b"100"), Ok(100));
    assert_eq!(parse_weight(b"0"), Err(ERANGE));
    assert_eq!(parse_weight(b"10001"), Err(ERANGE));
    assert_eq!(parse_flag(b"1\n", false), Ok(true));
    assert_eq!(parse_flag(b"0", false), Err(EINVAL));
    assert_eq!(parse_flag(b"0", true), Ok(false));
}

#[test]
fn limits_apply_up_the_tree() {
    let mut c = ctls_with(&[("", CTL_ALL), ("/d", CTL_MEMORY | CTL_PIDS), ("/d/x", 0), ("/e", 0)]);
    c.get_mut("/d").unwrap().pids_max = 100;
    c.get_mut("/d/x").unwrap().pids_max = 3;
    let l = limiting(&c, "/d/x", CTL_PIDS);
    assert_eq!(l.iter().map(|x| x.0).collect::<Vec<_>>(), vec!["/d/x", "/d"]);
    // /e's parent (the root) enabled everything; cpu of /d/x is not on (/d did not enable it)
    assert_eq!(limiting(&c, "/d/x", CTL_CPU).iter().map(|x| x.0).collect::<Vec<_>>(), vec!["/d"]);
    assert!(limiting(&c, "", CTL_PIDS).is_empty());
    // three tasks in /d/x: no fourth
    assert_eq!(over_limit(&[("/d/x", 3, 3), ("/d", 3, 100)], 1), Some("/d/x"));
    assert_eq!(over_limit(&[("/d/x", 2, 3), ("/d", 2, 100)], 1), None);
    // the outer limit broken too: it is the one named
    assert_eq!(over_limit(&[("/d/x", 3, 3), ("/d", 100, 100)], 1), Some("/d"));
    assert_eq!(over_limit(&[("/d/x", 1 << 30, MAX)], 1), None);
    // memory: over when the use is past the limit
    assert_eq!(over_limit(&[("/m", 64 << 20, 64 << 20)], 0), None);
    assert_eq!(over_limit(&[("/m", (64 << 20) + 1, 64 << 20)], 0), Some("/m"));
}

#[test]
fn oom_takes_the_largest_or_the_group() {
    assert_eq!(oom_victims(&[(10, 5), (11, 50), (12, 7)], false), vec![11]);
    assert_eq!(oom_victims(&[(12, 50), (11, 50)], false), vec![11]);
    assert_eq!(oom_victims(&[(10, 5), (11, 50)], true), vec![10, 11]);
    assert!(oom_victims(&[], false).is_empty());
}

#[test]
fn delegated_users_set_the_limits_below() {
    // user 1000 was given /user (root's parent): its own limits stay root's to set
    assert!(!may_set(false, 1000, Kind::MemoryMax, 1000, 0));
    assert!(may_set(false, 1000, Kind::Procs, 1000, 0));
    assert!(may_set(false, 1000, Kind::SubtreeControl, 1000, 0));
    // a group it made below: its own
    assert!(may_set(false, 1000, Kind::MemoryMax, 1000, 1000));
    assert!(may_set(false, 1000, Kind::PidsMax, 1000, 1000));
    assert!(!may_set(false, 1001, Kind::PidsMax, 1000, 1000));
    assert!(may_set(true, 0, Kind::MemoryMax, 0, 0));
    assert!(!may_set(true, 0, Kind::MemoryCurrent, 0, 0));
}

#[test]
fn texts() {
    let mut c = Ctl::default();
    c.ev_oom_kill = 2;
    c.ev_max = 3;
    assert_eq!(memory_events_text(&c), "low 0\nhigh 0\nmax 3\noom 0\noom_kill 2\noom_group_kill 0\n");
    assert!(memory_stat_text(4096, 8192).starts_with("anon 4096\nfile 8192\n"));
    assert_eq!(pids_events_text(&c), "max 0\n");
    assert!(cpu_stat_text(3, 4).starts_with("usage_usec 7\nuser_usec 3\nsystem_usec 4\n"));
    let mut g = Groups::new();
    made(&mut g, "/a/b", (0, 0)).unwrap();
    made(&mut g, "/a/c", (0, 0)).unwrap();
    assert_eq!(stat_text(&g, "/a"), "nr_descendants 2\nnr_dying_descendants 0\n");
    assert_eq!(stat_text(&g, ""), "nr_descendants 3\nnr_dying_descendants 0\n");
}

#[test]
fn paths_in_a_cgroup_namespace() {
    assert_eq!(ns_relative("", "/a/b"), "/a/b");
    assert_eq!(ns_relative("", ""), "/");
    assert_eq!(ns_relative("/docker/x", "/docker/x"), "/");
    assert_eq!(ns_relative("/docker/x", "/docker/x/y"), "/y");
    assert_eq!(ns_relative("/docker/x", "/docker/z"), "/../z");
    assert_eq!(ns_relative("/docker/x", "/user.slice"), "/../../user.slice");
    assert_eq!(ns_relative("/docker/x", ""), "/../..");
    assert_eq!(ns_relative("/docker/x", "/docker/xy"), "/../xy");
}
