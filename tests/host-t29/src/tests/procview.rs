//! wave17 G17-A review: the process view's kernel adapter (`src/lx/procview_kernel.rs`) on
//! the real process table: where a task is (`World::place`), the views of processes in PID
//! namespaces and jails, numbering, and the `ACTIVE` flags.

use super::common::*;
use crate::compat::linux::proc::{Process, PROCS};
use crate::lx::procview::{ProcView, World};
use crate::lx::procview_kernel::{self as pk, ACTIVE, ACTIVE_JAIL, ACTIVE_NS};
use crate::personality::fbsd_jail;
use core::sync::atomic::Ordering;

fn with_proc<R>(pid: u64, f: impl FnOnce(&mut Process) -> R) -> R {
    f(PROCS.lock().get_mut(&pid).expect("process"))
}

/// Host process `host`; it unshares a PID namespace whose init is `host + 1`; `host + 2` is
/// a child of the init with a second thread `host + 3`.
fn namespace(host: u64) {
    spawn(host, 0);
    run(host);
    assert_eq!(linux::ns::sys_unshare(linux::ns::CLONE_NEWPID), 0);
    spawn(host + 1, host);
    spawn(host + 2, host + 1);
    add_thread(host + 2, host + 3);
}

#[test]
fn place_names_processes_and_their_live_threads() {
    let _g = setup();
    namespace(4000);
    let procs = PROCS.lock();
    assert_eq!(procs.place(4002).map(|p| p.tgid), Some(4002));
    assert_eq!(procs.place(4003).map(|p| p.tgid), Some(4002), "a thread: its process");
    assert_eq!(procs.place(4003).map(|p| p.inits.to_vec()), Some(vec![4001]));
    assert!(procs.place(4999).is_none());
}

#[test]
fn a_zombie_s_thread_ids_name_nothing_but_the_zombie_stays() {
    let _g = setup();
    namespace(4010);
    linux::proc::thread_exited(4012, 4013, 0, 0, (0, 0));
    linux::proc::thread_exited(4012, 4012, 0, 0, (0, 0));
    let procs = PROCS.lock();
    assert!(procs.get(&4012).is_some_and(|p| p.zombie));
    assert!(procs.place(4013).is_none(), "Linux: a zombie's thread IDs are gone (ESRCH)");
    assert_eq!(procs.place(4012).map(|p| p.tgid), Some(4012), "the zombie itself until reaped");
    let ns = ProcView::of(&*procs, 4011);
    assert!(ns.sees(&*procs, 4012));
    // (an ID no task has any more, with a number in the namespace still: a gone group or
    // session leader is one. Seeing is about the number; whether it exists is the caller's
    // check on the table, as kill's ESRCH)
    assert!(ns.sees(&*procs, 4013));
}

#[test]
fn views_in_a_pid_namespace_number_processes_and_threads() {
    let _g = setup();
    namespace(4020);
    assert!(ACTIVE.load(Ordering::Acquire) & ACTIVE_NS != 0, "set before the task runs");
    let procs = PROCS.lock();
    let host = ProcView::of(&*procs, 4020);
    assert!(host.is_host(), "unshare(CLONE_NEWPID) moves the children only");
    let ns = ProcView::of(&*procs, 4022);
    assert_eq!(ns, ProcView::of(&*procs, 4021), "the init shares its namespace's view");
    assert_eq!(ns.outward(&*procs, 4021), 1);
    assert_eq!(ns.outward(&*procs, 4022), 2);
    assert_eq!(ns.outward(&*procs, 4023), 3, "a thread has its own number");
    assert_eq!(ns.outward(&*procs, 4020), 0, "outside the namespace: 0");
    assert_eq!(ns.inward(&*procs, 1), Some(4021));
    assert_eq!(ns.inward(&*procs, 3), Some(4023));
    assert_eq!(ns.inward(&*procs, 4020), None);
    assert_eq!(host.outward(&*procs, 4023), 4023);
    drop(procs);
    assert_eq!(pk::own_number(4022), 2);
    assert_eq!(pk::own_number(4020), 4020);
}

#[test]
fn jails_hide_from_lookups_not_numbers_and_nest() {
    let _g = setup();
    spawn(4030, 0);
    spawn(4031, 4030);
    spawn(4032, 4031);
    spawn(4033, 4031);
    pk::note_jail();
    fbsd_jail::set_parent(31, 0);
    fbsd_jail::set_parent(32, 31);
    with_proc(4031, |p| p.ns.jail = 31);
    with_proc(4032, |p| p.ns.jail = 31);
    with_proc(4033, |p| p.ns.jail = 32);
    assert!(ACTIVE.load(Ordering::Acquire) & ACTIVE_JAIL != 0);
    let procs = PROCS.lock();
    let j = ProcView::of(&*procs, 4032);
    assert!(!j.is_host());
    assert!(j.sees(&*procs, 4031) && j.sees(&*procs, 4033), "its jail and the jail inside it");
    assert!(!j.sees(&*procs, 4030), "not the host's");
    assert_eq!(j.inward(&*procs, 4030), None, "lookups: ESRCH");
    assert_eq!(j.outward(&*procs, 4030), 4030, "review M1: a jail does not renumber or hide numbers");
    let inner = ProcView::of(&*procs, 4033);
    assert!(!inner.sees(&*procs, 4031), "the parent jail is outside");
    assert!(inner.sees(&*procs, 4033));
    assert!(ProcView::of(&*procs, 4030).sees(&*procs, 4033), "the host sees every jail");
    drop(procs);
    for p in [4031, 4032, 4033] {
        with_proc(p, |p| p.ns.jail = 0);
    }
}

#[test]
fn active_ns_goes_with_the_last_namespace_and_active_jail_stays() {
    let _g = setup();
    // (other tests' numbers: none of their tasks is left)
    pk::note_gone(&PROCS.lock(), Some(u64::MAX));
    namespace(4040);
    assert!(ACTIVE.load(Ordering::Acquire) & ACTIVE_NS != 0);
    // the child is reaped: its init still lives, nothing pruned
    {
        let mut procs = PROCS.lock();
        procs.remove(&4042);
        pk::note_gone(&procs, Some(4041));
    }
    assert!(ACTIVE.load(Ordering::Acquire) & ACTIVE_NS != 0);
    assert_eq!(pk::own_number(4042), 2, "pruned only when its namespace's init is gone");
    // the init is reaped: the namespace goes, and the flag with it
    {
        let mut procs = PROCS.lock();
        procs.remove(&4041);
        pk::note_gone(&procs, Some(4041));
    }
    assert_eq!(ACTIVE.load(Ordering::Acquire) & ACTIVE_NS, 0, "the fast path is back");
    assert_eq!(pk::own_number(4042), 4042, "its numbers went");
    assert_eq!(pk::own_number(4041), 4041);
    pk::note_jail();
    pk::note_gone(&PROCS.lock(), Some(4041));
    assert!(ACTIVE.load(Ordering::Acquire) & ACTIVE_JAIL != 0, "a jail flag is never cleared");
}

#[test]
fn the_namespace_s_exit_and_reap_free_its_numbers() {
    let _g = setup();
    pk::note_gone(&PROCS.lock(), Some(u64::MAX));
    namespace(4050);
    // the child exits (a zombie of the init), then the init: the orphaned zombie is reaped
    // at once, the init stays a zombie of its parent outside
    for (pid, tids) in [(4052, &[4053, 4052][..]), (4051, &[4051][..])] {
        for &t in tids {
            linux::proc::thread_exited(pid, t, 0, 0, (0, 0));
        }
    }
    assert!(!PROCS.lock().contains_key(&4052));
    assert!(ACTIVE.load(Ordering::Acquire) & ACTIVE_NS != 0, "the init's zombie keeps the namespace");
    assert_eq!(pk::own_number(4051), 1);
    // its parent reaps it (here the shell's `take_status`; a wait does the same)
    assert!(linux::proc::take_status(4051).is_some());
    assert_eq!(ACTIVE.load(Ordering::Acquire) & ACTIVE_NS, 0);
    assert_eq!(pk::own_number(4051), 4051);
}
