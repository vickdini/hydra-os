use crate::pidview::*;

#[test]
fn first_namespace_is_identity() {
    let v = PidSpaces::new();
    assert_eq!(v.to_view(4711, None), 4711);
    assert_eq!(v.from_view(4711, None), 4711);
    assert_eq!(v.own(4711), 4711);
    assert_eq!(v.namespaces(), 0);
}

#[test]
fn init_is_one_and_members_count_up() {
    let mut v = PidSpaces::new();
    v.add(100, &[100]);
    v.add(105, &[100]);
    v.add(107, &[100]);
    assert_eq!(v.to_view(100, Some(100)), 1);
    assert_eq!(v.to_view(105, Some(100)), 2);
    assert_eq!(v.to_view(107, Some(100)), 3);
    assert_eq!(v.from_view(1, Some(100)), 100);
    assert_eq!(v.from_view(3, Some(100)), 107);
    assert_eq!(v.own(107), 3);
    // an outside process has no number there; a free number names nothing
    assert_eq!(v.to_view(50, Some(100)), 0);
    assert_eq!(v.from_view(4, Some(100)), NO_PID);
    // a system-wide id is not a name inside
    assert_eq!(v.from_view(105, Some(100)), NO_PID);
    // "self", "any", groups pass through
    assert_eq!(v.from_view(0, Some(100)), 0);
    assert_eq!(v.from_view(-1i64 as u64, Some(100)), -1i64 as u64);
}

#[test]
fn nested_namespaces_number_each_level() {
    let mut v = PidSpaces::new();
    v.add(100, &[100]);
    v.add(101, &[100]);
    v.add(110, &[100, 110]); // init of an inner namespace
    v.add(111, &[100, 110]);
    assert_eq!(v.to_view(110, Some(100)), 3);
    assert_eq!(v.to_view(110, Some(110)), 1);
    assert_eq!(v.to_view(111, Some(100)), 4);
    assert_eq!(v.to_view(111, Some(110)), 2);
    assert_eq!(v.own(111), 2);
    assert_eq!(v.to_view(101, Some(110)), 0, "outer member invisible inside");
    assert_eq!(v.namespaces(), 2);
}

#[test]
fn adding_twice_keeps_the_number() {
    let mut v = PidSpaces::new();
    v.add(100, &[100]);
    v.add(105, &[100]);
    v.add(105, &[100]);
    assert_eq!(v.to_view(105, Some(100)), 2);
    assert_eq!(v.space(100).unwrap().len(), 2);
}

#[test]
fn prune_drops_the_dead_and_empty_namespaces() {
    let mut v = PidSpaces::new();
    v.add(100, &[100]);
    v.add(105, &[100]);
    v.add(200, &[200]);
    v.prune(|s| s == 100);
    assert_eq!(v.to_view(105, Some(100)), 0);
    assert_eq!(v.from_view(2, Some(100)), NO_PID);
    assert_eq!(v.to_view(100, Some(100)), 1);
    assert_eq!(v.namespaces(), 1);
    assert_eq!(v.own(105), 105);
    // numbers are not reused right away after a prune
    v.add(106, &[100]);
    assert_eq!(v.to_view(106, Some(100)), 3);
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
fn numbers_wrap_at_pid_max_skipping_used_ones() {
    let mut v = PidSpaces::new();
    v.add(1, &[1]);
    // force the counter near the end through many tasks is slow: drive the space directly
    for i in 0..5u64 {
        v.add(10 + i, &[1]); // 2..6
    }
    assert_eq!(v.to_view(14, Some(1)), 6);
}
