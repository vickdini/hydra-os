//! The cgroup v2 delegation rules (wave 13, Group SA).

use crate::cgroup_rules::*;

const U: &str = "/user.slice/user-1000.slice/user@1000.service";

fn owners() -> Owners {
    let mut o = Owners::new();
    // root gave user 1000 its manager's subtree (as hydra-logind does at login)
    o.insert(U.into(), (1000, 1000));
    o
}

#[test]
fn names_of_interface_files() {
    assert_eq!(file_of("/sys/fs/cgroup/cgroup.procs"), Some(("", Kind::Procs)));
    assert_eq!(file_of("/sys/fs/cgroup/a/b/cgroup.events"), Some(("/a/b", Kind::Events)));
    assert_eq!(file_of("/sys/fs/cgroup/a/cgroup.subtree_control"), Some(("/a", Kind::SubtreeControl)));
    assert_eq!(file_of("/sys/fs/cgroup/a/cgroup.controllers"), Some(("/a", Kind::Controllers)));
    assert_eq!(file_of("/sys/fs/cgroup/a/cgroup.threads"), Some(("/a", Kind::Threads)));
    assert_eq!(file_of("/sys/fs/cgroup/a/cgroup.type"), Some(("/a", Kind::Type)));
    assert_eq!(file_of("/sys/fs/cgroup/a/memory.current"), None);
    assert_eq!(file_of("/sys/fs/cgroupx/cgroup.procs"), None);
    assert_eq!(file_of("/sys/fs/cgroup/a/../cgroup.procs"), None);
    assert_eq!(file_of("/sys/fs/cgroup//cgroup.procs"), None);
    assert_eq!(file_of("/sys/fs/cgroup"), None);
    assert_eq!(kind_of("cgroup.procs"), Some(Kind::Procs));
    assert_eq!(kind_of("cgroup.max.depth"), None);
}

#[test]
fn ancestors() {
    assert!(within("/a/b", "/a"));
    assert!(within("/a", "/a"));
    assert!(within("/a", ""));
    assert!(!within("/ab", "/a"));
    assert!(!within("/a", "/a/b"));
    assert_eq!(common_ancestor("/a/b/c", "/a/b/d"), "/a/b");
    assert_eq!(common_ancestor("/a/b", "/a/b/d"), "/a/b");
    assert_eq!(common_ancestor("/a/b/d", "/a/b"), "/a/b");
    assert_eq!(common_ancestor("/a", "/b"), "");
    assert_eq!(common_ancestor("", "/b"), "");
    assert_eq!(common_ancestor("/ab/c", "/a/c"), "");
}

#[test]
fn owners_are_inherited() {
    let o = owners();
    assert_eq!(owner_of(&o, U), (1000, 1000));
    assert_eq!(owner_of(&o, &format!("{U}/app.slice/app-x.scope")), (1000, 1000));
    assert_eq!(owner_of(&o, "/user.slice/user-1000.slice"), (0, 0));
    assert_eq!(owner_of(&o, "/user.slice/user-1000.slice/user@1000.servicex"), (0, 0));
    assert_eq!(owner_of(&o, ""), (0, 0));
    let mut o2 = o.clone();
    o2.insert(format!("{U}/app.slice/root.scope"), (0, 0));
    assert_eq!(owner_of(&o2, &format!("{U}/app.slice/root.scope/x")), (0, 0));
}

#[test]
fn opening_for_writing() {
    assert!(may_open_write(0, Kind::Procs, 0));
    assert!(may_open_write(1000, Kind::Procs, 1000));
    assert!(!may_open_write(1001, Kind::Procs, 1000));
    assert!(!may_open_write(1000, Kind::Procs, 0));
    assert!(may_open_write(1000, Kind::SubtreeControl, 1000));
    // read-only files, even for root
    assert!(!may_open_write(0, Kind::Events, 0));
    assert!(!may_open_write(0, Kind::Controllers, 0));
    assert_eq!(mode_of(Kind::Events), 0o444);
    assert_eq!(mode_of(Kind::Procs), 0o644);
}

#[test]
fn moving_within_the_delegated_subtree() {
    let o = owners();
    let dbus = format!("{U}/app.slice/dbus.service");
    let app = format!("{U}/app.slice/app-firefox-1.scope");
    // the owner moves its own process inside its subtree
    assert_eq!(may_move(&o, 1000, (1000, 1000), &dbus, &app), Ok(()));
    assert_eq!(may_move(&o, 1000, (1000, 1000), &app, U), Ok(()));
    // a process whose effective (or real) uid is the writer's
    assert_eq!(may_move(&o, 1000, (0, 1000), &dbus, &app), Ok(()));
    // another user's process, even inside the subtree
    assert_eq!(may_move(&o, 1000, (1001, 1001), &dbus, &app), Err(EACCES));
    // another user
    assert_eq!(may_move(&o, 1001, (1001, 1001), &dbus, &app), Err(EACCES));
    // root may do anything
    assert_eq!(may_move(&o, 0, (1001, 1001), "", &app), Ok(()));
}

#[test]
fn nothing_outside_the_subtree() {
    let o = owners();
    let app = format!("{U}/app.slice/app-x.scope");
    let session = "/user.slice/user-1000.slice/session-2.scope";
    // out of root's session scope: the common ancestor (user-1000.slice) is root's
    assert_eq!(may_move(&o, 1000, (1000, 1000), session, &app), Err(EACCES));
    // into a group outside the subtree
    assert_eq!(may_move(&o, 1000, (1000, 1000), &app, session), Err(EACCES));
    assert_eq!(may_move(&o, 1000, (1000, 1000), &app, ""), Err(EACCES));
    assert_eq!(may_move(&o, 1000, (1000, 1000), &app, "/user.slice/user-1001.slice/user@1001.service"), Err(EACCES));
    // another user's delegated subtree
    let mut o2 = o.clone();
    o2.insert("/user.slice/user-1001.slice/user@1001.service".into(), (1001, 1001));
    assert_eq!(may_move(&o2, 1000, (1000, 1000), &app, "/user.slice/user-1001.slice/user@1001.service/x"), Err(EACCES));
}

#[test]
fn populated_groups() {
    let groups = ["", "/a/b", "/c"];
    assert!(populated("/a", groups.iter().copied()));
    assert!(populated("/a/b", groups.iter().copied()));
    assert!(!populated("/a/b/c", groups.iter().copied()));
    assert!(!populated("/ab", groups.iter().copied()));
    assert!(populated("", groups.iter().copied()));
    assert!(!populated("/x", [].iter().copied()));
    assert_eq!(events_text(true), "populated 1\nfrozen 0\n");
    assert_eq!(events_text(false), "populated 0\nfrozen 0\n");
}

#[test]
fn pids_and_controllers() {
    assert_eq!(parse_pid(b"42\n"), Ok(42));
    assert_eq!(parse_pid(b" 0 "), Ok(0));
    assert_eq!(parse_pid(b"x"), Err(EINVAL));
    assert_eq!(parse_pid(b"-1"), Err(EINVAL));
    assert_eq!(parse_pid(b""), Err(EINVAL));
    assert_eq!(subtree_control_write(b""), Ok(()));
    assert_eq!(subtree_control_write(b"\n"), Ok(()));
    assert_eq!(subtree_control_write(b"-memory"), Ok(()));
    assert_eq!(subtree_control_write(b"+cpu +memory"), Err(ENOENT));
    assert_eq!(subtree_control_write(b"cpu"), Err(EINVAL));
    assert_eq!(subtree_control_write(b"+"), Err(EINVAL));
}
