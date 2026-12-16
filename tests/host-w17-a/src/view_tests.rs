//! The process view through its interface: a caller's [`ProcView`] and its questions
//! (`sees`, `outward`, `inward`, `chain`, `list`) on a small system ([`Sys`]).

use crate::lx::procview::{jail_within, PidSpaces, ProcView, PRUNE_EVERY};
use crate::world::Sys;

const NEG1: u64 = -1i64 as u64;

/// Host processes 1 (init), 10 and 11; 100 makes a PID namespace (`unshare -p --fork`),
/// whose members are 105 and 107; 107 makes another below it, 110, with member 111.
fn nested() -> Sys {
    let mut s = Sys::default();
    s.spawn(1, 0, false).spawn(10, 1, false).spawn(11, 10, false);
    s.spawn(100, 10, true).spawn(105, 100, false).spawn(107, 105, false);
    s.spawn(110, 107, true).spawn(111, 110, false);
    s
}

#[test]
fn the_host_view_is_the_identity() {
    let s = nested();
    let v = s.view(10);
    assert_eq!(v, ProcView::HOST);
    assert!(v.is_host());
    for id in [1, 10, 100, 111, 4711] {
        assert!(v.sees(&s, id));
        assert_eq!(v.outward(&s, id), id);
        assert_eq!(v.inward(&s, id), Some(id));
    }
    assert_eq!(v.outward(&s, 0), 0);
    // the calls' "self", "any" and group forms are theirs to handle
    assert_eq!(v.inward(&s, 0), None);
    assert_eq!(v.inward(&s, NEG1), None);
    assert_eq!(v.inward(&s, (-5i64) as u64), None);
}

#[test]
fn init_is_one_in_each_namespace() {
    let s = nested();
    let outer = s.view(105);
    let inner = s.view(111);
    assert_eq!(outer.init(), Some(100));
    assert_eq!(inner.init(), Some(110));
    assert_eq!(outer.outward(&s, 100), 1);
    assert_eq!(inner.outward(&s, 110), 1);
    assert_eq!(outer.inward(&s, 1), Some(100));
    assert_eq!(inner.inward(&s, 1), Some(110));
    // the inits see themselves as 1 too
    assert_eq!(s.view(100).outward(&s, 100), 1);
    assert_eq!(s.view(110).outward(&s, 110), 1);
}

#[test]
fn nested_namespaces_number_each_level() {
    let s = nested();
    let (outer, inner) = (s.view(100), s.view(110));
    // members count up from 2 in the outer namespace, the inner one's tasks too
    assert_eq!([105, 107, 110, 111].map(|p| outer.outward(&s, p)), [2, 3, 4, 5]);
    assert_eq!(inner.outward(&s, 111), 2);
    // the host sees system-wide IDs
    assert_eq!(ProcView::HOST.outward(&s, 111), 111);
    // NStgid: from the reader's namespace down to the task's own
    assert_eq!(ProcView::HOST.chain(&s, 111), vec![111, 5, 2]);
    assert_eq!(outer.chain(&s, 111), vec![5, 2]);
    assert_eq!(inner.chain(&s, 111), vec![2]);
    assert_eq!(outer.chain(&s, 105), vec![2]);
    assert_eq!(ProcView::HOST.chain(&s, 10), vec![10]);
    // a task outside the reader's view has no chain
    assert_eq!(inner.chain(&s, 105), Vec::<u64>::new());
    assert_eq!(s.spaces.own(111), 2);
    assert_eq!(s.spaces.own_in_ns(111), Some(2));
    assert_eq!(s.spaces.own_in_ns(10), None);
    assert_eq!(s.spaces.own(10), 10);
    assert_eq!(s.spaces.namespaces(), 2);
}

#[test]
fn outward_is_zero_and_inward_not_found_outside_the_view() {
    let s = nested();
    let (outer, inner) = (s.view(105), s.view(111));
    // outward: the init's parent (10) and the host's processes are outside: 0
    assert_eq!(outer.outward(&s, 10), 0);
    assert_eq!(outer.outward(&s, 1), 0);
    assert_eq!(inner.outward(&s, 105), 0, "an outer member is invisible inside");
    assert!(!inner.sees(&s, 105));
    assert!(!outer.sees(&s, 11));
    // inward: a free number names nothing; a system-wide ID is not a name inside
    assert_eq!(outer.inward(&s, 9), None);
    assert_eq!(outer.inward(&s, 105), None);
    assert_eq!(inner.inward(&s, 3), None);
    assert_eq!(outer.inward(&s, 0), None);
    assert_eq!(outer.inward(&s, NEG1), None);
}

#[test]
fn view_ids_round_trip() {
    let mut s = nested();
    s.thread(111, 112).thread(105, 106);
    let views = [ProcView::HOST, s.view(100), s.view(110)];
    let tasks = [1, 10, 11, 100, 105, 106, 107, 110, 111, 112];
    for v in views {
        for sys in tasks {
            let shown = v.outward(&s, sys);
            if v.sees(&s, sys) {
                assert_ne!(shown, 0, "{v:?} sees {sys}");
                assert_eq!(v.inward(&s, shown), Some(sys), "{v:?}: {sys} -> {shown} -> back");
            } else {
                assert_eq!(shown, 0, "{v:?} does not see {sys}");
            }
        }
    }
    // threads have numbers of their own, after the tasks made before them
    assert_eq!(s.view(110).outward(&s, 112), 3);
    assert_eq!(s.spaces.own(112), 3);
}

#[test]
fn a_task_that_exited_or_was_pruned() {
    let mut s = nested();
    s.spawn(108, 105, false);
    let v = s.view(105);
    assert_eq!(v.outward(&s, 108), 6, "after 105, 107, 110 and 111");
    // reaped: it keeps its number until the next prune (system-wide IDs are never reused,
    // so the number names nothing alive and the call's own lookup answers ESRCH)
    s.reap(108);
    assert_eq!(v.inward(&s, 6), Some(108));
    // pruned: gone from the view
    s.prune();
    assert_eq!(v.outward(&s, 108), 0);
    assert_eq!(v.inward(&s, 6), None);
    assert!(!v.sees(&s, 108));
    // the number is not handed out again at once
    s.spawn(109, 105, false);
    assert_eq!(v.outward(&s, 109), 7);
    // a namespace whose tasks are all gone is dropped
    for p in [111, 110] {
        s.reap(p);
    }
    s.prune();
    assert_eq!(s.spaces.namespaces(), 1);
    // the host still shows a gone task's ID as it is
    assert_eq!(ProcView::HOST.outward(&s, 108), 108);
}

#[test]
fn jails_hide_the_processes_outside() {
    // jail 1 on the host, jail 2 inside it, jail 3 its sibling
    let mut s = Sys::default();
    s.jail(1, 0).jail(2, 1).jail(3, 0);
    s.spawn(1, 0, false).spawn(20, 1, false).spawn(21, 1, false).spawn(22, 1, false).spawn(23, 1, false);
    s.attach(20, 1).attach(21, 2).attach(22, 3);
    let (j1, j2, host) = (s.view(20), s.view(21), s.view(23));
    assert_eq!(j1, ProcView::new(None, 1));
    assert!(host.is_host());
    // a jailed caller sees its jail and the jails below it; no renumbering
    assert!(j1.sees(&s, 20) && j1.sees(&s, 21));
    assert!(!j1.sees(&s, 22) && !j1.sees(&s, 23) && !j1.sees(&s, 1));
    assert!(!j2.sees(&s, 20), "a parent jail is invisible from below");
    assert_eq!(j1.outward(&s, 21), 21);
    // (review M1: a jail hides from listings and lookups, not from the numbers shown: a
    // jexec'd shell's parent and process group outside the jail keep their IDs)
    assert_eq!(j1.outward(&s, 23), 23);
    assert_eq!(j1.outward(&s, 1), 1);
    assert_eq!(j1.inward_ns(&s, 23), Some(23), "a process group's ID is not hidden");
    assert_eq!(j1.inward(&s, 21), Some(21));
    assert_eq!(j1.inward(&s, 22), None);
    assert_eq!(j2.inward(&s, 20), None);
    // the host sees every jail
    assert!(host.sees(&s, 21) && host.sees(&s, 22));
    // listings
    assert_eq!(j1.list(&s), vec![20, 21]);
    assert_eq!(j2.list(&s), vec![21]);
    assert_eq!(host.list(&s), vec![1, 20, 21, 22, 23]);
    // a thread of a process outside the jail is outside too
    s.thread(23, 24);
    assert_eq!(j1.inward(&s, 24), None);
    assert_eq!(j1.outward(&s, 24), 24);
    // a gone task is not hidden by a jail (it shows nothing of another jail)
    assert_eq!(j1.inward(&s, 999), Some(999));
}

#[test]
fn a_jail_inside_a_pid_namespace() {
    // 100 is the init of a PID namespace; 105 and 106 are in it, 106 jailed in jail 7
    let mut s = Sys::default();
    s.jail(7, 0);
    s.spawn(1, 0, false).spawn(100, 1, true).spawn(105, 100, false).spawn(106, 100, false).spawn(107, 106, false);
    s.attach(106, 7).attach(107, 7);
    let jailed = s.view(106);
    assert_eq!(jailed, ProcView::new(Some(100), 7));
    // numbers of the namespace, members of the jail only
    assert_eq!(jailed.outward(&s, 107), 4);
    assert_eq!(jailed.outward(&s, 105), 2, "in the namespace, outside the jail: its number");
    assert_eq!(jailed.outward(&s, 100), 1, "the namespace's init, outside the jail");
    assert_eq!(jailed.outward(&s, 1), 0, "outside the namespace");
    assert_eq!(jailed.inward_ns(&s, 2), Some(105));
    assert_eq!(jailed.inward_ns(&s, 9), None);
    assert_eq!(jailed.inward(&s, 4), Some(107));
    assert_eq!(jailed.inward(&s, 2), None);
    assert_eq!(jailed.inward(&s, 1), None);
    assert_eq!(jailed.list(&s), vec![3, 4]);
    // the namespace's other members see the jailed ones
    let free = s.view(105);
    assert_eq!(free.list(&s), vec![1, 2, 3, 4]);
    assert_eq!(free.outward(&s, 106), 3);
    // the host sees all by system-wide IDs
    assert_eq!(ProcView::HOST.list(&s), vec![1, 100, 105, 106, 107]);
    // a jailed process of the host does not see into the namespace's other jails
    s.spawn(30, 1, false).attach(30, 7);
    let host_jailed = s.view(30);
    assert_eq!(host_jailed.init(), None);
    assert_eq!(host_jailed.list(&s), vec![30, 106, 107]);
    assert_eq!(host_jailed.outward(&s, 106), 106, "jails do not renumber");
}

#[test]
fn listings_are_the_visible_processes_by_view_ids() {
    let s = nested();
    assert_eq!(s.view(105).list(&s), vec![1, 2, 3, 4, 5]);
    assert_eq!(s.view(111).list(&s), vec![1, 2]);
    assert_eq!(ProcView::HOST.list(&s), vec![1, 10, 11, 100, 105, 107, 110, 111]);
}

#[test]
fn the_jail_rule() {
    // a on the host, b and c below a, d below c
    let parents = |j: u32| match j {
        1 => 0,
        2 | 3 => 1,
        4 => 3,
        _ => 0,
    };
    assert!(jail_within(4, 1, parents) && jail_within(4, 3, parents) && jail_within(3, 3, parents));
    assert!(jail_within(4, 0, parents), "the host sees every jail");
    assert!(!jail_within(1, 3, parents), "not upwards");
    assert!(!jail_within(2, 3, parents), "not a sibling");
    assert!(!jail_within(0, 1, parents), "not the host from a jail");
    // a broken table (a loop) does not hang
    assert!(!jail_within(5, 6, |j| j));
}

#[test]
fn prune_is_due_every_so_often() {
    let mut v = PidSpaces::new();
    let mut due = 0;
    for i in 0..(PRUNE_EVERY * 2) {
        if v.add(1000 + i, &[1000]) {
            due += 1;
            v.prune(|_| true);
        }
    }
    assert_eq!(due, 2);
    assert!(!v.add(5, &[]), "first-namespace tasks are not recorded");
}

#[test]
fn adding_twice_keeps_the_number() {
    let mut s = nested();
    s.spaces.add(105, &[100]);
    assert_eq!(s.view(100).outward(&s, 105), 2);
    s.spawn(120, 105, false);
    assert_eq!(s.view(100).outward(&s, 120), 6, "the next free number");
}
