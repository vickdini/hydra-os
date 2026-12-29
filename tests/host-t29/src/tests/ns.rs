//! `src/compat/linux/ns.rs`: user, PID, network, mount, IPC, UTS and cgroup namespaces
//! (clone/unshare/setns rules, ID maps, the /proc files, the process view they give).

use super::common::*;
use crate::compat::linux::ns::{self, *};
use crate::fs::FileDescriptor;
use crate::task::with_current_fds_mut;
use crate::lx::procview::{ProcView, NO_PID};
use alloc::sync::Arc;

const EPERM: i64 = -1;
const ESRCH: i64 = -3;
const EBADF: i64 = -9;
const ENOMEM: i64 = -12;
const EINVAL: i64 = -22;
const ENOSPC: i64 = -28;
const EUSERS: i64 = -87;

const CLONE_FS: u64 = 0x200;
const CLONE_THREAD: u64 = 0x10000;
const CAP_SYS_ADMIN: u64 = 1 << 21;
const CAP_SYS_RESOURCE: u64 = 1 << 24;

fn user_proc(pid: u64, uid: u32) {
    spawn_as(pid, 1, uid, uid);
    run(pid);
}

fn caps(pid: u64, c: u64) {
    fake::task(pid, |t| {
        t.caps.effective = c;
        t.caps.in_userns = false;
    });
}

fn ns_of(pid: u64) -> ns::Ns {
    linux::proc::PROCS.lock().get(&pid).unwrap().ns.clone()
}

/// wave17 G17-A: system-wide ID `sys` as the running process sees it (the process view's
/// outward rule: 0 outside its view).
fn shown(sys: u64) -> u64 {
    ProcView::current().outward(&*linux::proc::PROCS.lock(), sys)
}

/// wave17 G17-A: the task the running process names `id` (inward; `NO_PID`: none).
fn named(id: u64) -> u64 {
    ProcView::current().inward(&*linux::proc::PROCS.lock(), id).unwrap_or(NO_PID)
}

/// Opens `/proc/<who>/ns/<kind>` as a descriptor of the current process.
fn open_ns(fd: usize, who: &str, kind: &str) {
    with_current_fds_mut(|f| f.install(fd, FileDescriptor::file(&format!("/proc/{who}/ns/{kind}"))));
}

#[test]
fn check_clone_rules() {
    let _g = setup();
    user_proc(700, 1000);
    assert_eq!(check_clone(0), Ok(()));
    assert_eq!(check_clone(CLONE_NEWUSER | CLONE_THREAD), Err(EINVAL));
    assert_eq!(check_clone(CLONE_NEWUSER | CLONE_FS), Err(EINVAL));
    assert_eq!(check_clone(CLONE_NEWPID | CLONE_THREAD), Err(EINVAL));
    assert_eq!(check_clone(CLONE_NEWNET), Err(EPERM), "needs CAP_SYS_ADMIN");
    assert_eq!(check_clone(CLONE_NEWNET | CLONE_NEWUSER), Ok(()), "a new user namespace provides it");
    caps(700, CAP_SYS_ADMIN);
    assert_eq!(check_clone(CLONE_NEWNET | CLONE_NEWPID), Ok(()));
}

#[test]
fn clone_into_new_namespaces() {
    let _g = setup();
    user_proc(710, 1000);
    spawn_as(711, 710, 1000, 1000);
    // (wave16 GS: spawn_clone starts the new PID namespace before the child runs)
    on_spawn(711, 711, 710, CLONE_NEWPID);
    after_clone(711, CLONE_NEWUSER | CLONE_NEWNET | CLONE_NEWPID | CLONE_NEWNS | CLONE_NEWUTS | CLONE_NEWIPC | CLONE_NEWCGROUP);
    let n = ns_of(711);
    assert!(n.user.is_some() && n.net != 0 && n.pid != 0 && n.mnt != 0 && n.uts != 0 && n.ipc != 0 && n.cgroup != 0);
    assert_eq!(n.pid_inits, vec![711], "the child is its PID namespace's init");
    assert!(fake::called("mount::copy_ns(0,"), "the mount table is copied");
    assert_eq!(fake::task(711, |t| (t.caps.in_userns, t.caps.effective)), Some((true, (1 << 41) - 1)));
    // The child sees itself as PID 1, its parent as is
    run(711);
    assert_eq!(shown(711), 1);
    assert_eq!(named(1), 711);
    // (wave16 GS: the parent is outside: 0; a number no task has: nothing)
    assert_eq!(shown(710), 0);
    assert_eq!(named(5), NO_PID);
    assert_eq!(named(710), NO_PID, "a system-wide ID is no name inside");
    assert!(net_isolated());
    assert_eq!(ipc_ns(), n.ipc);
    // A thread or a clone without namespace flags changes nothing
    let before = ns_of(710);
    after_clone(710, CLONE_NEWNET | CLONE_THREAD);
    after_clone(710, 0);
    assert_eq!(ns_of(710).net, before.net);
    // In the parent: nothing changed
    run(710);
    assert!(!net_isolated());
    assert_eq!(shown(711), 711);
    assert_eq!(named(711), 711);
}

#[test]
fn unshare_rules() {
    let _g = setup();
    user_proc(720, 1000);
    assert_eq!(sys_unshare(1), EINVAL, "an unknown flag");
    assert_eq!(sys_unshare(0), 0);
    assert_eq!(sys_unshare(CLONE_FS), 0, "nothing to do for CLONE_FS");
    assert_eq!(sys_unshare(CLONE_NEWNET), EPERM);
    add_thread(720, 721);
    assert_eq!(sys_unshare(CLONE_NEWUSER), EINVAL, "two threads");
    remove_thread(720, 721);
    let epoch = linux::ident_epoch();
    assert_eq!(sys_unshare(CLONE_NEWUSER | CLONE_NEWNET | CLONE_NEWPID | CLONE_NEWNS | CLONE_NEWUTS), 0);
    // wave17 G17-A: the identity caches (which hold the process view) are refreshed
    assert!(linux::ident_epoch() > epoch, "unshare(CLONE_NEWPID) bumps the identity epoch");
    let n = ns_of(720);
    assert!(n.user.is_some() && n.net != 0 && n.mnt != 0 && n.uts != 0);
    assert_eq!(n.pid, 0, "a new PID namespace is for the children");
    assert!(n.pid_for_children.is_some());
    assert!(fake::task(720, |t| t.caps.in_userns).unwrap());
    assert!(fake::called("mount::copy_ns("));
    // The first child becomes the namespace's init, the next joins it
    assert_eq!(check_fork(), Ok(()), "the child will be the init");
    spawn_as(722, 720, 1000, 1000);
    let c = ns_of(722);
    assert_eq!(c.pid, n.pid_for_children.unwrap());
    assert_eq!(c.pid_inits, vec![722]);
    assert_eq!(c.pid_for_children, None);
    spawn_as(723, 720, 1000, 1000);
    assert_eq!(ns_of(723).pid_inits, vec![722]);
    assert_eq!(check_fork(), Ok(()));
    // Once the init is gone, no new process can enter the namespace
    linux::proc::PROCS.lock().get_mut(&722).unwrap().zombie = true;
    assert_eq!(check_fork(), Err(ENOMEM));
    run(723);
    assert_eq!(check_fork(), Err(ENOMEM));
    assert_eq!(named(1), 722);
}

fn remove_thread(pid: u64, tid: u64) {
    fake::remove_task(tid);
    linux::proc::thread_exited(pid, tid, 0, 0, (0, 0));
}


/// Makes process `pid` the running one with `CAP_SETUID` and `CAP_SETGID` in its own user
/// namespace (`caps` marks them as the namespace's, not the system's).
fn privileged_writer(pid: u64) {
    run(pid);
    caps(pid, (1 << 6) | (1 << 7));
}

#[test]
fn privileged_maps_and_nesting() {
    // wave13 13-C: rewritten for KW's rule (as Linux): a map is written with CAP_SETUID /
    // CAP_SETGID in the *parent* of the namespace whose map it is, so the privileged writes
    // come from a process in that parent, not from the namespace's own process
    let _g = setup();
    user_proc(734, 0); // the writer, in the initial namespace
    user_proc(735, 0);
    assert_eq!(sys_unshare(CLONE_NEWUSER), 0);
    // Capabilities inside the new namespace do not count for its own maps
    caps(735, (1 << 6) | (1 << 7));
    assert_eq!(write_file("735/uid_map", b"0 100000 65536"), EPERM, "the namespace's own capabilities");
    // Root with CAP_SETUID/SETGID in the parent (the initial namespace): any map
    privileged_writer(734);
    assert_eq!(write_file("735/uid_map", b"0 100000 65536"), 14);
    assert_eq!(write_file("735/gid_map", b"0 100000 65536"), 14);
    assert_eq!(write_file("735/setgroups", b"deny"), EPERM, "after gid_map");
    run(735);
    assert_eq!(id_for_caller(100_005, false), 5);
    assert_eq!(id_for_caller(5, false), 65534);
    // A nested namespace maps through both: its writer is a process of the first one
    spawn_as(737, 735, 0, 0);
    assert!(Arc::ptr_eq(ns_of(737).user.as_ref().unwrap(), ns_of(735).user.as_ref().unwrap()), "the child shares the first namespace");
    run(735);
    assert_eq!(sys_unshare(CLONE_NEWUSER), 0);
    privileged_writer(737);
    assert_eq!(write_file("735/uid_map", b"10 5 1"), 6);
    run(735);
    assert_eq!(id_for_caller(100_005, false), 10);
    assert_eq!(id_for_caller(100_006, false), 65534);
    // The initial namespace's writer is not in the nested one's parent: no privilege there
    privileged_writer(734);
    assert_eq!(write_file("735/gid_map", b"10 5 1"), EPERM, "the grandparent's capabilities");
    // Unprivileged in a nested namespace: the creator's ID as the parent sees it
    user_proc(736, 0);
    assert_eq!(sys_unshare(CLONE_NEWUSER), 0);
    privileged_writer(734);
    assert_eq!(write_file("736/uid_map", b"1000 0 1"), 8);
    assert_eq!(write_file("736/gid_map", b"1000 0 1"), 8);
    run(736);
    assert_eq!(sys_unshare(CLONE_NEWUSER), 0, "a child of the mapped namespace");
    caps(736, 0);
    assert_eq!(write_file("self/uid_map", b"0 999 1"), EPERM, "999 is not the creator in the parent");
    assert_eq!(write_file("self/uid_map", b"0 1000 1"), 8, "1000 is the creator as the parent sees it");
    assert_eq!(write_file("self/gid_map", b"0 1000 1"), EPERM, "groups only after setgroups deny");
    assert_eq!(write_file("self/setgroups", b"deny"), 4);
    assert_eq!(write_file("self/gid_map", b"0 1000 1"), 8);
}

#[test]
fn user_namespace_limits() {
    let _g = setup();
    user_proc(740, 1000);
    assert_eq!(max_user_namespaces_text(), "63621\n");
    assert_eq!(set_max_user_namespaces(b"5"), EPERM, "needs CAP_SYS_RESOURCE");
    caps(740, CAP_SYS_RESOURCE);
    assert_eq!(set_max_user_namespaces(b"5"), EPERM, "the initial namespace's limit is fixed");
    assert_eq!(sys_unshare(CLONE_NEWUSER), 0);
    assert_eq!(set_max_user_namespaces(b"x"), EINVAL);
    caps(740, CAP_SYS_RESOURCE);
    assert_eq!(set_max_user_namespaces(b"1\n"), 2);
    assert_eq!(max_user_namespaces_text(), "1\n");
    // One child namespace allowed below
    let base = ns_of(740).user.clone();
    assert_eq!(sys_unshare(CLONE_NEWUSER), 0);
    assert_eq!(max_user_namespaces_text(), "1\n", "inherited");
    let child = ns_of(740).user.clone();
    linux::proc::PROCS.lock().get_mut(&740).unwrap().ns.user = base.clone();
    assert_eq!(sys_unshare(CLONE_NEWUSER), ENOSPC, "the limit of the namespace above");
    // A namespace that is gone no longer counts
    drop(child);
    linux::proc::PROCS.lock().get_mut(&740).unwrap().ns.user = base.clone();
    assert_eq!(sys_unshare(CLONE_NEWUSER), 0, "the first child is gone: room again");
    // clone with CLONE_NEWUSER over the limit: the child stays in the parent's namespace
    let _second = ns_of(740).user.clone();
    linux::proc::PROCS.lock().get_mut(&740).unwrap().ns.user = base.clone();
    spawn_as(741, 740, 1000, 1000);
    after_clone(741, CLONE_NEWUSER);
    assert!(std::sync::Arc::ptr_eq(ns_of(741).user.as_ref().unwrap(), base.as_ref().unwrap()));
}

#[test]
fn user_namespace_depth() {
    let _g = setup();
    user_proc(745, 1000);
    for _ in 0..32 {
        assert_eq!(sys_unshare(CLONE_NEWUSER), 0);
    }
    assert_eq!(sys_unshare(CLONE_NEWUSER), EUSERS, "33 levels");
}

#[test]
fn proc_ns_files() {
    let _g = setup();
    user_proc(750, 0);
    assert!(is_ns_file("self/uid_map"));
    assert!(is_ns_file("750/ns/net"));
    assert!(is_ns_file("thread-self/setgroups"));
    assert!(is_ns_file("self/ns/pid_for_children"));
    assert!(!is_ns_file("self/ns/bogus"));
    assert!(!is_ns_file("abc/uid_map"));
    assert!(!is_ns_file("/uid_map"));
    assert!(!is_ns_file("self"));
    assert!(!is_ns_file("self/status"));
    // Initial namespaces show Linux's well-known numbers
    assert_eq!(ns_link("self/ns/user").unwrap(), "user:[4026531837]");
    assert_eq!(ns_link("750/ns/pid").unwrap(), "pid:[4026531836]");
    assert_eq!(ns_link("self/ns/pid_for_children").unwrap(), "pid:[4026531836]");
    assert_eq!(ns_link("self/ns/cgroup").unwrap(), "cgroup:[4026531835]");
    assert_eq!(ns_link("self/ns/bogus"), None);
    assert_eq!(ns_link("self/uid_map"), None);
    assert_eq!(ns_link("4242/ns/net"), None);
    assert_eq!(ns_link("x/ns/net"), None);
    // New ones get fresh numbers; a PID namespace for children has none until its init
    assert_eq!(sys_unshare(CLONE_NEWNET | CLONE_NEWPID), 0);
    let net = ns_link("self/ns/net").unwrap();
    assert!(net.starts_with("net:[") && net != "net:[4026531840]");
    assert_eq!(ns_link("self/ns/pid_for_children"), None);
    spawn(751, 750);
    let pfc = ns_link("self/ns/pid_for_children").unwrap();
    assert_eq!(pfc, ns_link("751/ns/pid").unwrap());
}

#[test]
fn setns_through_proc_files() {
    let _g = setup();
    user_proc(760, 0);
    spawn(761, 760);
    run(761);
    assert_eq!(sys_unshare(CLONE_NEWNET | CLONE_NEWUTS | CLONE_NEWIPC | CLONE_NEWCGROUP | CLONE_NEWNS), 0);
    let theirs = ns_of(761);
    run(760);
    // Bad descriptors
    assert_eq!(sys_setns(9, 0), EBADF);
    with_current_fds_mut(|f| f.install(3, FileDescriptor::ConsoleOut));
    assert_eq!(sys_setns(3, 0), EINVAL, "not a namespace file");
    with_current_fds_mut(|f| f.install(4, FileDescriptor::file("/etc/passwd")));
    assert_eq!(sys_setns(4, 0), EINVAL);
    open_ns(5, "761", "bogus");
    assert_eq!(sys_setns(5, 0), EINVAL);
    open_ns(6, "4242", "net");
    assert_eq!(sys_setns(6, 0), ESRCH);
    // Join the network namespace
    open_ns(7, "761", "net");
    assert_eq!(sys_setns(7, CLONE_NEWUTS), EINVAL, "nstype must match");
    assert_eq!(sys_setns(7, CLONE_NEWNET), 0);
    assert_eq!(ns_of(760).net, theirs.net);
    for (fd, kind) in [(8, "uts"), (9, "ipc"), (10, "cgroup")] {
        open_ns(fd, "761", kind);
        assert_eq!(sys_setns(fd as u64, 0), 0, "{kind}");
    }
    let mine = ns_of(760);
    assert_eq!((mine.uts, mine.ipc, mine.cgroup), (theirs.uts, theirs.ipc, theirs.cgroup));
    // The mount namespace: root and working directory move to its root
    fake::task(761, |t| {
        let mut f = t.fds.lock();
        f.root_ino = 77;
        f.root_mnt = 3;
    });
    with_current_fds_mut(|f| f.cwd_path = "/home".into());
    open_ns(11, "761", "mnt");
    assert_eq!(sys_setns(11, 0), 0);
    assert_eq!(with_current_fds_mut(|f| (f.root_ino, f.cwd_ino, f.cwd_mnt, f.cwd_path.clone())), (77, 77, 3, "/".to_string()));
    // Without CAP_SYS_ADMIN: EPERM
    caps(760, 0);
    assert_eq!(sys_setns(7, 0), EPERM);
}

#[test]
fn setns_user_and_pid_namespaces() {
    let _g = setup();
    user_proc(770, 1000);
    spawn_as(771, 770, 1000, 1000);
    run(771);
    assert_eq!(sys_unshare(CLONE_NEWUSER | CLONE_NEWPID), 0);
    spawn_as(772, 771, 1000, 1000); // init of 771's PID namespace
    run(770);
    // Joining a user namespace we own (below ours) works; it gives capabilities there
    open_ns(3, "771", "user");
    add_thread(770, 773);
    assert_eq!(sys_setns(3, CLONE_NEWUSER), EINVAL, "multithreaded");
    remove_thread(770, 773);
    assert_eq!(sys_setns(3, CLONE_NEWUSER), 0);
    assert!(fake::task(770, |t| t.caps.in_userns).unwrap());
    assert_eq!(sys_setns(3, CLONE_NEWUSER), EINVAL, "already in it");
    // PID namespace: for children, only one below ours
    open_ns(4, "772", "pid");
    let epoch = linux::ident_epoch();
    assert_eq!(sys_setns(4, 0), 0);
    // wave17 G17-A: the identity caches (which hold the process view) are refreshed
    assert!(linux::ident_epoch() > epoch, "setns to a PID namespace bumps the identity epoch");
    assert_eq!(ns_of(770).pid_for_children, Some(ns_of(772).pid));
    open_ns(5, "770", "pid");
    assert_eq!(sys_setns(5, 0), 0, "our own PID namespace: children stay in it");
    assert_eq!(ns_of(770).pid_for_children, None);
    // From inside, the outer namespace cannot be joined
    run(772);
    open_ns(3, "770", "pid");
    caps(772, CAP_SYS_ADMIN);
    // (wave16 GS: 770 is not even a name inside: no such process)
    assert_eq!(sys_setns(3, 0), -3);
    // Another user's namespace: EPERM
    user_proc(774, 2000);
    assert_eq!(sys_unshare(CLONE_NEWUSER), 0);
    run(770);
    caps(770, 0);
    fake::task(770, |t| t.euid = 1000);
    // (back in the initial namespace for this check)
    linux::proc::PROCS.lock().get_mut(&770).unwrap().ns.user = None;
    open_ns(6, "774", "user");
    assert_eq!(sys_setns(6, 0), EPERM);
    // Joining the initial namespace again from inside one: EPERM (not below ours)
    run(774);
    open_ns(3, "770", "user");
    assert_eq!(sys_setns(3, 0), EPERM);
}

#[test]
fn setns_through_a_pidfd() {
    let _g = setup();
    user_proc(780, 0);
    spawn(781, 780);
    run(781);
    assert_eq!(sys_unshare(CLONE_NEWNET | CLONE_NEWUTS), 0);
    let theirs = ns_of(781);
    run(780);
    let fd = linux::pidfd::install(781, false) as u64;
    assert_eq!(sys_setns(fd, 0), EINVAL, "a pidfd needs the namespaces named");
    assert_eq!(sys_setns(fd, 1), EINVAL, "not a namespace flag");
    assert_eq!(sys_setns(fd, CLONE_NEWNET | CLONE_NEWUTS), 0);
    assert_eq!((ns_of(780).net, ns_of(780).uts), (theirs.net, theirs.uts));
    // The same user namespace together with others: EINVAL (w29-a review 2: Linux's
    // userns_install; nsenter leaves CLONE_NEWUSER out for a target in its own namespace)
    assert_eq!(sys_setns(fd, CLONE_NEWUSER | CLONE_NEWNET), EINVAL);
    // A pidfd of a process that is gone
    let gone = linux::pidfd::install(4242, false) as u64;
    assert_eq!(sys_setns(gone, CLONE_NEWNET), ESRCH);
}

#[test]
fn for_child_without_new_pid_namespace() {
    let _g = setup();
    let n = Ns::default();
    let c = n.for_child(5);
    assert_eq!(c.pid, 0);
    assert!(c.pid_inits.is_empty());
}

/// wave 7, Group 7-3: the mount namespace notes for vfs-server (LX_NOTE_MNTNS = 10).
#[test]
fn mount_namespace_notes() {
    let _g = setup();
    const GONE: u64 = u64::MAX;
    // No vfs-server: nothing posted
    user_proc(790, 0);
    caps(790, CAP_SYS_ADMIN);
    assert_eq!(sys_unshare(CLONE_NEWNS), 0);
    assert!(!fake::called("lx::note_to("));
    // vfs-server hosts the file service: made (from the initial one)
    fake::set_ret("lx::vfs_host", 2);
    user_proc(791, 0);
    caps(791, CAP_SYS_ADMIN);
    fake::take_calls();
    assert_eq!(sys_unshare(CLONE_NEWNS), 0);
    let a = ns_of(791).mnt;
    assert_eq!(fake::take_calls().iter().filter(|c| c.starts_with("lx::note_to(")).cloned().collect::<Vec<_>>(), vec![format!("lx::note_to(2,10,{a},0,0)")]);
    // Unsharing again: the new one made from `a`, and `a` gone (nobody else in it)
    assert_eq!(sys_unshare(CLONE_NEWNS), 0);
    let b = ns_of(791).mnt;
    let notes: Vec<String> = fake::take_calls().into_iter().filter(|c| c.starts_with("lx::note_to(")).collect();
    assert_eq!(notes, vec![format!("lx::note_to(2,10,{b},{a},0)"), format!("lx::note_to(2,10,{a},{GONE},0)")]);
    // A clone into a new one: made from the parent's
    spawn_as(792, 791, 0, 0);
    after_clone(792, CLONE_NEWNS);
    let c = ns_of(792).mnt;
    assert!(fake::take_calls().contains(&format!("lx::note_to(2,10,{c},{b},0)")));
    // Leaving with others still in it: not gone; the last one leaving: gone
    spawn_as(793, 791, 0, 0);
    ns::mntns_left(b);
    assert!(!fake::called("lx::note_to("), "791 and 793 are still in it");
    linux::proc::PROCS.lock().get_mut(&791).unwrap().zombie = true;
    linux::proc::PROCS.lock().get_mut(&793).unwrap().zombie = true;
    ns::mntns_left(b);
    assert_eq!(fake::take_calls().into_iter().filter(|c| c.starts_with("lx::note_to(")).collect::<Vec<_>>(), vec![format!("lx::note_to(2,10,{b},{GONE},0)")]);
    // The initial namespace is never reported
    ns::mntns_left(0);
    ns::note_mntns(0, 5);
    assert!(!fake::called("lx::note_to("));
    fake::set_ret("lx::vfs_host", 0);
}

// ---------------------------------------------------------------- wave10 G7b-1: lx-proc's helpers

#[test]
fn ns_fd_target_and_facts() {
    let _g = setup();
    user_proc(790, 1000);
    spawn_as(791, 790, 1000, 1000);
    run(791);
    assert_eq!(sys_unshare(CLONE_NEWUSER | CLONE_NEWUTS | CLONE_NEWPID), 0);
    spawn_as(792, 791, 1000, 1000); // init of 791's PID namespace
    run(790);
    // the descriptor's target, as setns reads it
    open_ns(3, "791", "uts");
    let t = with_current_fds_mut(|f| ns_fd_target(f, 3, 0));
    assert_eq!(t, Ok((791, CLONE_NEWUTS)));
    assert_eq!(with_current_fds_mut(|f| ns_fd_target(f, 3, CLONE_NEWNET)), Err(EINVAL), "kind mismatch");
    assert_eq!(with_current_fds_mut(|f| ns_fd_target(f, 9, 0)), Err(EBADF));
    with_current_fds_mut(|f| f.install(4, FileDescriptor::file("/etc/passwd")));
    assert_eq!(with_current_fds_mut(|f| ns_fd_target(f, 4, 0)), Err(EINVAL));
    // facts of 791 seen from 790: its own user namespace (owned by 1000, below ours), a PID
    // namespace for its children only (its own is ours), one thread
    let f = ns_facts(791, 790).unwrap();
    let n = ns_of(791);
    assert_eq!(f[6], n.uts);
    assert_eq!(f[8], 1000, "owner");
    assert_eq!(f[9], 1, "within ours, not ours");
    assert_eq!(f[10], 0, "the same PID namespace");
    assert_eq!(f[11], 1);
    // 792 lives in the new PID namespace: below ours
    assert_eq!(ns_facts(792, 790).unwrap()[10], 1);
    // 790 seen from 791: same? no; within? no (ours is the initial one, theirs below)
    let g = ns_facts(790, 791).unwrap();
    assert_eq!(g[9], 0);
    assert_eq!(g[8], 0, "the initial namespace: owner 0");
    assert_eq!(ns_facts(790, 790).unwrap()[9], 3, "its own: within and the same");
    assert_eq!(ns_facts(792, 791).unwrap()[10], 1);
    assert_eq!(ns_facts(790, 792).unwrap()[10], 2, "above: neither");
    assert!(ns_facts(4242, 790).is_none());
}

#[test]
fn approved_unshare_and_setns_run_only_the_mechanism() {
    let _g = setup();
    user_proc(795, 1000);
    // without CAP_SYS_ADMIN: refused, unless lx-proc decided (and marked the call)
    assert_eq!(sys_unshare(CLONE_NEWUTS), EPERM);
    crate::lx::proc::approve(795, 272, CLONE_NEWNET);
    assert_eq!(sys_unshare(CLONE_NEWUTS), EPERM, "approved for other flags");
    crate::lx::proc::approve(795, 272, CLONE_NEWUTS);
    assert_eq!(sys_unshare(CLONE_NEWUTS), 0);
    assert_ne!(ns_of(795).uts, 0);
    assert_eq!(sys_unshare(CLONE_NEWNET), EPERM, "the mark was used up");
    // the single-thread rule holds even when approved
    add_thread(795, 797);
    crate::lx::proc::approve(795, 272, CLONE_NEWUSER);
    assert_eq!(sys_unshare(CLONE_NEWUSER), EINVAL);
    remove_thread(795, 797);
    spawn_as(796, 1, 1000, 1000);
    run(796);
    caps(796, CAP_SYS_ADMIN);
    assert_eq!(sys_unshare(CLONE_NEWNET | CLONE_NEWUTS), 0);
    run(795);
    open_ns(3, "796", "uts");
    assert_eq!(sys_setns(3, 0), EPERM);
    // approved for another target (the descriptor was swapped meanwhile): the kernel's checks
    let key_of = |pid: u64, kinds: u64| {
        let i = crate::lx::proc::NsIds::of(&ns_of(pid));
        crate::lx::proc::rules::setns_key(pid, kinds, &[i.user, i.pid, i.pid_for_children, i.net, i.mnt, i.ipc, i.uts, i.cgroup])
    };
    crate::lx::proc::approve(795, 308, key_of(795, CLONE_NEWUTS));
    assert_eq!(sys_setns(3, 0), EPERM, "bound to another target");
    crate::lx::proc::approve(795, 308, key_of(796, CLONE_NEWNET));
    assert_eq!(sys_setns(3, 0), EPERM, "bound to other kinds");
    // (w29-a review 2: an approval is no capability: joining needs CAP_SYS_ADMIN over the
    // namespace's owner whatever lx-proc decided; 795 has none)
    crate::lx::proc::approve(795, 308, key_of(796, CLONE_NEWUTS));
    assert_eq!(sys_setns(3, 0), EPERM, "approved, but without CAP_SYS_ADMIN");
    assert_ne!(ns_of(795).uts, ns_of(796).uts);
    caps(795, CAP_SYS_ADMIN);
    crate::lx::proc::approve(795, 308, key_of(796, CLONE_NEWUTS));
    assert_eq!(sys_setns(3, 0), 0);
    assert_eq!(ns_of(795).uts, ns_of(796).uts);
    caps(795, 0);
    // w26-k review 1: a network namespace needs CAP_SYS_ADMIN over its owner even when
    // approved (796's was made in the first user namespace)
    open_ns(4, "796", "net");
    crate::lx::proc::approve(795, 308, key_of(796, CLONE_NEWNET));
    assert_eq!(sys_setns(4, 0), EPERM, "not over the namespace's owner");
    assert_ne!(ns_of(795).net, ns_of(796).net);
    // an early error takes the mark too
    crate::lx::proc::approve(795, 308, 1);
    assert_eq!(sys_setns(99, 0), EBADF);
    assert!(crate::lx::proc::take_approval_mark(795, 308).is_none());
}

// w25-s: /proc/sys/kernel/hostname and domainname writes (compat/linux/extra.rs `uts_write`)
#[test]
fn uts_names_through_proc_sys_kernel() {
    use crate::compat::linux::extra::{uts_names, uts_write};
    let _g = setup();
    user_proc(770, 0);
    caps(770, 0);
    assert_eq!(uts_write(false, b"box\n", 0), EPERM, "needs CAP_SYS_ADMIN");
    assert_eq!(uts_names().0, "hydra", "unchanged without the capability");
    caps(770, CAP_SYS_ADMIN);
    assert_eq!(uts_write(false, b"box\n", 0), 4);
    assert_eq!(uts_write(true, b"example.org", 0), 11);
    assert_eq!(uts_names(), ("box".into(), "example.org".into()));
    // (review 1) at an offset: continued there; past the end: nothing changes, all taken
    assert_eq!(uts_write(false, b"es\n", 3), 3);
    assert_eq!(uts_names().0, "boxes");
    assert_eq!(uts_write(false, b"zz", 9), 2);
    assert_eq!(uts_names().0, "boxes");
    // not UTF-8: refused, the name stays
    assert_eq!(uts_write(false, b"bad\xff\n", 0), -22);
    assert_eq!(uts_names().0, "boxes");
    // cut at 64 bytes, the whole write taken (Linux's proc_dostring); a character cut there
    // is left out
    assert_eq!(uts_write(false, &[b'x'; 70], 0), 70);
    assert_eq!(uts_names().0.len(), 64);
    let mut w = vec![b'a'; 63];
    w.extend_from_slice("\u{e9}".as_bytes());
    assert_eq!(uts_write(false, &w, 0), 65);
    assert_eq!(uts_names().0, "a".repeat(63));
    // a UTS namespace of its own: the name there only
    spawn(771, 770);
    run(771);
    caps(771, CAP_SYS_ADMIN);
    assert_eq!(sys_unshare(CLONE_NEWUTS), 0);
    assert_eq!(uts_write(false, b"inner\n", 0), 6);
    assert_eq!(uts_names().0, "inner");
    run(770);
    assert_eq!(uts_names().0, "a".repeat(63), "the parent's namespace keeps its name");
}

// w29-a: capabilities of a user namespace hold over the namespaces it owns only
#[test]
fn user_namespace_capabilities_reach_only_owned_namespaces() {
    use crate::compat::linux::extra::{uts_names, uts_write};
    let _g = setup();
    // A user namespace made together with a UTS namespace owns it
    user_proc(780, 1000);
    assert_eq!(sys_unshare(CLONE_NEWUSER | CLONE_NEWUTS | CLONE_NEWNS), 0);
    let n = ns_of(780);
    assert_eq!(caps_over(0, n.uts) & CAP_SYS_ADMIN, CAP_SYS_ADMIN);
    assert_eq!(caps_over(0, n.mnt) & CAP_SYS_ADMIN, CAP_SYS_ADMIN);
    assert_eq!(caps_over(780, n.uts) & CAP_SYS_ADMIN, CAP_SYS_ADMIN, "by thread id too");
    assert_eq!(uts_write(false, b"inside\n", 0), 7);
    assert_eq!(uts_names().0, "inside");
    // ... and one made later, from inside it
    user_proc(781, 1000);
    assert_eq!(sys_unshare(CLONE_NEWUSER), 0);
    assert_eq!(caps_over(0, 0), 0, "nothing over the initial namespaces");
    assert_eq!(uts_write(false, b"leak\n", 0), EPERM, "the initial UTS namespace is not its");
    assert_ne!(uts_names().0, "leak");
    assert_eq!(sys_unshare(CLONE_NEWUTS), 0);
    assert_eq!(caps_over(0, ns_of(781).uts) & CAP_SYS_ADMIN, CAP_SYS_ADMIN);
    // A namespace made outside (by root), then a user namespace: not owned
    user_proc(782, 0);
    assert_eq!(sys_unshare(CLONE_NEWUTS), 0);
    let outer = ns_of(782).uts;
    assert_eq!(caps_over(0, outer), (1 << 41) - 1, "root of the system holds everything everywhere");
    assert_eq!(sys_unshare(CLONE_NEWUSER), 0);
    assert_eq!(caps_over(0, outer), 0, "root's own UTS namespace is outside its new user namespace");
    assert_eq!(uts_write(false, b"leak\n", 0), EPERM);
    // A nested user namespace: nothing over what its parent owns (the owner must be the
    // caller's user namespace or lie below it)
    user_proc(783, 1000);
    assert_eq!(sys_unshare(CLONE_NEWUSER | CLONE_NEWUTS), 0);
    let parent_uts = ns_of(783).uts;
    assert_eq!(sys_unshare(CLONE_NEWUSER), 0);
    assert_eq!(caps_over(0, parent_uts), 0, "a child user namespace has no capabilities over its parent's namespaces");
    assert_eq!(sys_unshare(CLONE_NEWUTS), 0);
    assert_eq!(caps_over(0, ns_of(783).uts) & CAP_SYS_ADMIN, CAP_SYS_ADMIN);
}

// w29-a review 1: setns into a mount/UTS/IPC/cgroup/PID namespace needs CAP_SYS_ADMIN over
// its owner, also when lx-proc approved
#[test]
fn setns_needs_capabilities_over_the_namespaces_owner() {
    let _g = setup();
    // 786: a process in the initial namespaces (the target)
    user_proc(786, 1000);
    // 785: root of a user namespace of its own, with UTS, mount and IPC namespaces it made
    user_proc(785, 1000);
    assert_eq!(sys_unshare(CLONE_NEWUSER | CLONE_NEWUTS | CLONE_NEWNS | CLONE_NEWIPC), 0);
    let mine = ns_of(785);
    for (fd, kind, flag) in [(3, "uts", CLONE_NEWUTS), (4, "mnt", CLONE_NEWNS), (5, "ipc", CLONE_NEWIPC)] {
        open_ns(fd, "786", kind);
        assert_eq!(sys_setns(fd as u64, flag), EPERM, "the initial {kind} namespace is not its");
        let i = crate::lx::proc::NsIds::of(&ns_of(786));
        let key = crate::lx::proc::rules::setns_key(786, flag, &[i.user, i.pid, i.pid_for_children, i.net, i.mnt, i.ipc, i.uts, i.cgroup]);
        crate::lx::proc::approve(785, 308, key);
        assert_eq!(sys_setns(fd as u64, flag), EPERM, "{kind}: approved, still not over its owner");
    }
    assert_eq!(ns_of(785).uts, mine.uts);
    assert_eq!(ns_of(785).mnt, mine.mnt);
    // a namespace its user namespace owns: 787 joins 785's user namespace first, then its UTS
    user_proc(787, 1000);
    caps(787, CAP_SYS_ADMIN);
    open_ns(6, "785", "user");
    open_ns(7, "785", "uts");
    assert_eq!(sys_setns(6, CLONE_NEWUSER), 0);
    assert_eq!(sys_setns(7, CLONE_NEWUTS), 0, "owned by the user namespace it is now in");
    assert_eq!(ns_of(787).uts, mine.uts);
}

fn open_pidfd(fd: usize, pid: u64) {
    with_current_fds_mut(|f| f.install(fd, FileDescriptor::PidFd(Arc::new(pid))));
}

fn setns_key_of(pid: u64, kinds: u64) -> u64 {
    let i = crate::lx::proc::NsIds::of(&ns_of(pid));
    crate::lx::proc::rules::setns_key(pid, kinds, &[i.user, i.pid, i.pid_for_children, i.net, i.mnt, i.ipc, i.uts, i.cgroup])
}

// w29-a review 2: CLONE_NEWUSER into the user namespace one is already in is EINVAL, also
// combined with other kinds and also when approved: it must not stand in for CAP_SYS_ADMIN
// (an unprivileged process could otherwise enter a same-user service's mount namespace)
#[test]
fn a_no_op_newuser_in_setns_is_no_capability() {
    let _g = setup();
    // 840: same user, a mount and UTS namespace of its own (made with CAP_SYS_ADMIN)
    user_proc(840, 1000);
    caps(840, CAP_SYS_ADMIN);
    assert_eq!(sys_unshare(CLONE_NEWNS | CLONE_NEWUTS), 0);
    caps(840, 0);
    let theirs = ns_of(840);
    // 841: unprivileged, the initial namespaces
    user_proc(841, 1000);
    open_pidfd(3, 840);
    for kinds in [CLONE_NEWUSER | CLONE_NEWNS, CLONE_NEWUSER | CLONE_NEWUTS, CLONE_NEWUSER | CLONE_NEWNS | CLONE_NEWUTS, CLONE_NEWUSER] {
        assert_eq!(sys_setns(3, kinds), EINVAL, "{kinds:#x}");
        crate::lx::proc::approve(841, 308, setns_key_of(840, kinds));
        assert_eq!(sys_setns(3, kinds), EINVAL, "{kinds:#x} approved");
    }
    // without CLONE_NEWUSER: CAP_SYS_ADMIN, approved or not
    crate::lx::proc::approve(841, 308, setns_key_of(840, CLONE_NEWNS));
    assert_eq!(sys_setns(3, CLONE_NEWNS), EPERM);
    open_ns(4, "840", "mnt");
    crate::lx::proc::approve(841, 308, setns_key_of(840, CLONE_NEWNS));
    assert_eq!(sys_setns(4, 0), EPERM);
    assert_ne!(ns_of(841).mnt, theirs.mnt);
    assert_ne!(ns_of(841).uts, theirs.uts);
}

// w29-a review 2: setns(pidfd, CLONE_NEWUSER | x): with the user namespace joined, the
// caller's capabilities are that namespace's, over what it owns only
#[test]
fn setns_newuser_combined_with_other_kinds() {
    let _g = setup();
    // 850: a user namespace with a mount namespace it made
    user_proc(850, 1000);
    assert_eq!(sys_unshare(CLONE_NEWUSER | CLONE_NEWNS), 0);
    // 851: the same user, initial namespaces, no capabilities: joins both (nsenter -U -m)
    user_proc(851, 1000);
    open_pidfd(3, 850);
    assert_eq!(sys_setns(3, CLONE_NEWUSER | CLONE_NEWNS), 0);
    assert_eq!(ns_of(851).mnt, ns_of(850).mnt);
    assert!(Arc::ptr_eq(ns_of(851).user.as_ref().unwrap(), ns_of(850).user.as_ref().unwrap()));
    // 853: a UTS namespace made in the initial user namespace, then a user namespace
    user_proc(853, 1000);
    caps(853, CAP_SYS_ADMIN);
    assert_eq!(sys_unshare(CLONE_NEWUTS), 0);
    assert_eq!(sys_unshare(CLONE_NEWUSER), 0);
    // 852 may join 853's user namespace (its owner) but not that UTS namespace with it
    user_proc(852, 1000);
    open_pidfd(3, 853);
    assert_eq!(sys_setns(3, CLONE_NEWUSER | CLONE_NEWUTS), EPERM);
    assert_ne!(ns_of(852).uts, ns_of(853).uts);
    assert!(ns_of(852).user.is_none(), "nothing joined");
}

// w29-a review 2: a PID namespace made by clone belongs to the user namespace made with it
// (nsenter -t P -U -m -p of bwrap, rootless containers, Chromium's zygote)
#[test]
fn clone_records_the_owner_of_its_new_pid_namespace() {
    let _g = setup();
    user_proc(860, 1000);
    spawn_as(861, 860, 1000, 1000);
    on_spawn(861, 861, 860, CLONE_NEWPID);
    after_clone(861, CLONE_NEWUSER | CLONE_NEWPID | CLONE_NEWNS);
    let n = ns_of(861);
    assert_ne!(n.pid, 0);
    assert_eq!(caps_over(861, n.pid) & CAP_SYS_ADMIN, CAP_SYS_ADMIN, "its user namespace owns its PID namespace");
    // the creating user joins all three
    user_proc(862, 1000);
    open_pidfd(3, 861);
    assert_eq!(sys_setns(3, CLONE_NEWUSER | CLONE_NEWNS | CLONE_NEWPID), 0);
    assert_eq!(ns_of(862).mnt, n.mnt);
    assert_eq!(ns_of(862).pid_for_children, Some(n.pid));
}
