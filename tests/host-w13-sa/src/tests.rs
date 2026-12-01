//! The cgroup v2 delegation rules (wave 13, Group SA).

use crate::cgroup_rules::*;

const U: &str = "/user.slice/user-1000.slice/user@1000.service";

/// The table as hydra-logind leaves it at login: root made the user's slice and manager's
/// group and gave the manager's group (and app.slice, dbus.service) to user 1000.
fn groups() -> Groups {
    let mut g = Groups::new();
    made(&mut g, "/user.slice/user-1000.slice/session-2.scope", (0, 0)).unwrap();
    for x in ["", "/app.slice", "/app.slice/dbus.service"] {
        made(&mut g, &format!("{U}{x}"), (0, 0)).unwrap();
        g.insert(format!("{U}{x}"), (1000, 1000));
    }
    g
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
    assert_eq!(file_of("/sys/fs/cgroup/a\nb/cgroup.procs"), None);
    assert_eq!(file_of("/sys/fs/cgroup"), None);
    assert_eq!(kind_of("cgroup.procs"), Some(Kind::Procs));
    assert_eq!(kind_of("cgroup.max.depth"), None);
}

#[test]
fn group_names() {
    assert!(group_ok("/a/b.scope"));
    assert!(group_ok("/app-org.kde.konsole-540.scope/tab(551).scope"));
    assert!(!group_ok("a"));
    assert!(!group_ok("/a/"));
    assert!(!group_ok("/a//b"));
    assert!(!group_ok("/a/./b"));
    assert!(!group_ok("/a/.."));
    assert!(!group_ok("/a\nb"));
    assert!(!group_ok("/a\tb"));
    assert!(!group_ok("/a\x7fb"));
    assert!(!group_ok(&format!("/{}", "x".repeat(256))));
    assert!(!group_ok(&format!("/{}", "a/".repeat(600))));
    assert!(name_ok("x"));
    assert!(!name_ok(""));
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
    assert_eq!(parent_of("/a/b"), "/a");
    assert_eq!(parent_of("/a"), "");
    assert_eq!(parent_of(""), "");
}

#[test]
fn the_table_of_groups() {
    let mut g = Groups::new();
    assert!(exists(&g, ""));
    assert!(!exists(&g, "/x"));
    // a group made by a user is the user's; an unknown ancestor (left by an earlier boot) is root's
    made(&mut g, "/old/new", (1000, 100)).unwrap();
    assert_eq!(owner_of(&g, "/old/new"), (1000, 100));
    assert_eq!(owner_of(&g, "/old"), (0, 0));
    assert!(exists(&g, "/old"));
    // made again: the owner stays
    made(&mut g, "/old/new", (5, 5)).unwrap();
    assert_eq!(owner_of(&g, "/old/new"), (1000, 100));
    assert_eq!(made(&mut g, "/bad\nname", (0, 0)), Err(EINVAL));
    assert_eq!(made(&mut g, "relative", (0, 0)), Err(EINVAL));
    // removed: forgotten with everything below; made again it starts afresh
    removed(&mut g, "/old");
    assert!(!exists(&g, "/old") && !exists(&g, "/old/new"));
    made(&mut g, "/old", (7, 7)).unwrap();
    assert_eq!(owner_of(&g, "/old"), (7, 7));
    // rmdir of a populated group or of the root: EBUSY
    assert_eq!(may_remove("/old", true), Err(EBUSY));
    assert_eq!(may_remove("", false), Err(EBUSY));
    assert_eq!(may_remove("/old", false), Ok(()));
}

#[test]
fn opening_for_writing() {
    assert!(may_open_write(true, 0, Kind::Procs, 0));
    assert!(may_open_write(false, 1000, Kind::Procs, 1000));
    assert!(!may_open_write(false, 1001, Kind::Procs, 1000));
    assert!(!may_open_write(false, 1000, Kind::Procs, 0));
    // a jailed or namespaced root is not privileged: an ordinary uid 0
    assert!(!may_open_write(false, 0, Kind::Procs, 1000));
    assert!(may_open_write(false, 1000, Kind::SubtreeControl, 1000));
    // read-only files, even for root
    assert!(!may_open_write(true, 0, Kind::Events, 0));
    assert!(!may_open_write(true, 0, Kind::Controllers, 0));
    assert_eq!(mode_of(Kind::Events), 0o444);
    assert_eq!(mode_of(Kind::Procs), 0o644);
}

#[test]
fn moving_within_the_delegated_subtree() {
    let mut g = groups();
    let dbus = format!("{U}/app.slice/dbus.service");
    let app = format!("{U}/app.slice/app-firefox-1.scope");
    made(&mut g, &app, (1000, 1000)).unwrap();
    // the owner moves its own process inside its subtree
    assert_eq!(may_move(&g, false, 1000, (1000, 1000), &dbus, &app), Ok(()));
    assert_eq!(may_move(&g, false, 1000, (1000, 1000), &app, U), Ok(()));
    // its real or saved uid is the writer's
    assert_eq!(may_move(&g, false, 1000, (0, 1000), &dbus, &app), Ok(()));
    assert_eq!(may_move(&g, false, 1000, (1000, 0), &dbus, &app), Ok(()));
    // a root process that only set its effective uid to the user's: refused
    assert_eq!(may_move(&g, false, 1000, (0, 0), &dbus, &app), Err(EACCES));
    // another user's process, even inside the subtree
    assert_eq!(may_move(&g, false, 1000, (1001, 1001), &dbus, &app), Err(EACCES));
    // another user
    assert_eq!(may_move(&g, false, 1001, (1001, 1001), &dbus, &app), Err(EACCES));
    // the privileged root may do anything, into groups that exist
    assert_eq!(may_move(&g, true, 0, (1001, 1001), "", &app), Ok(()));
    assert_eq!(may_move(&g, true, 0, (1001, 1001), "", "/made/up"), Err(ENOENT));
    // a jailed root (not privileged) is an ordinary uid 0
    assert_eq!(may_move(&g, false, 0, (0, 0), "", &app), Err(EACCES));
    assert_eq!(may_move(&g, false, 0, (0, 0), &app, ""), Err(EACCES));
}

#[test]
fn nothing_outside_the_subtree() {
    let mut g = groups();
    let app = format!("{U}/app.slice/app-x.scope");
    made(&mut g, &app, (1000, 1000)).unwrap();
    let session = "/user.slice/user-1000.slice/session-2.scope";
    // out of root's session scope: the common ancestor (user-1000.slice) is root's
    assert_eq!(may_move(&g, false, 1000, (1000, 1000), session, &app), Err(EACCES));
    // into a group outside the subtree
    assert_eq!(may_move(&g, false, 1000, (1000, 1000), &app, session), Err(EACCES));
    assert_eq!(may_move(&g, false, 1000, (1000, 1000), &app, ""), Err(EACCES));
    // into a group that does not exist (no directory)
    assert_eq!(may_move(&g, false, 1000, (1000, 1000), &app, &format!("{U}/made-up")), Err(ENOENT));
    // another user's delegated subtree
    made(&mut g, "/user.slice/user-1001.slice/user@1001.service/x", (1001, 1001)).unwrap();
    assert_eq!(may_move(&g, false, 1000, (1000, 1000), &app, "/user.slice/user-1001.slice/user@1001.service/x"), Err(EACCES));
}

#[test]
fn who_sees_which_process() {
    assert!(pid_visible(None, 5, &[]));
    assert!(pid_visible(None, 5, &[40]));
    // inside the PID namespace whose init is 40: itself and its members
    assert!(pid_visible(Some(40), 40, &[]));
    assert!(pid_visible(Some(40), 41, &[40]));
    assert!(pid_visible(Some(40), 51, &[40, 50]));
    assert!(!pid_visible(Some(40), 5, &[]));
    assert!(!pid_visible(Some(50), 41, &[40]));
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
