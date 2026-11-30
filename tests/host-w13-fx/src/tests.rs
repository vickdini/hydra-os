//! Capsicum rules: rights sets, limits, the per-call needs, capability-mode rules.
use crate::personality::fbsd_cap_rules::*;

fn a(v: &[u64]) -> [u64; 6] {
    let mut x = [0u64; 6];
    x[..v.len()].copy_from_slice(v);
    x
}

#[test]
fn rights_sets() {
    assert!(Rights::ALL.valid());
    assert!(Rights::NONE.valid());
    assert!(Rights::ALL.is_all());
    assert!(!Rights::NONE.is_all());
    let r = Rights::of(CAP_READ | CAP_FSTAT, CAP_IOCTL);
    assert!(r.valid());
    assert!(r.has(CAP_READ) && r.has(CAP_FSTAT) && r.has(CAP_IOCTL));
    assert!(!r.has(CAP_WRITE));
    assert!(!r.has(CAP_PREAD), "CAP_PREAD needs CAP_SEEK too");
    assert!(Rights::ALL.contains(&r));
    assert!(!r.contains(&Rights::ALL));
    // an index-1 right is told apart by its index bit
    assert_eq!(Rights::one(CAP_IOCTL).0[0], capright(0, 0));
    assert_eq!(Rights::one(CAP_READ).0[1], capright(1, 0));
}

#[test]
fn invalid_rights() {
    // version bits, a missing index bit, an index bit in the wrong word, an unknown right
    assert!(!Rights([CAP_READ | 1 << 62, capright(1, 0)]).valid());
    assert!(!Rights([0x1, capright(1, 0)]).valid());
    assert!(!Rights([CAP_READ, capright(0, 0)]).valid());
    assert!(!Rights([capright(0, 1 << 50), capright(1, 0)]).valid());
}

#[test]
fn limit_rights_only_narrows() {
    let mut e = CapEntry::ALL;
    assert!(e.is_all());
    e.limit_rights(Rights::of(CAP_READ | CAP_WRITE, 0)).unwrap();
    assert!(!e.is_all());
    assert_eq!(e.limit_rights(Rights::of(CAP_READ | CAP_SEEK, 0)), Err(ENOTCAPABLE));
    e.limit_rights(Rights::of(CAP_READ, 0)).unwrap();
    assert_eq!(e.rights, Rights::of(CAP_READ, 0));
    assert_eq!(e.limit_rights(Rights([1 << 62, 0])), Err(-22));
}

#[test]
fn dropping_ioctl_and_fcntl_clears_lists() {
    let mut e = CapEntry::ALL;
    e.limit_rights(Rights::of(CAP_READ, 0)).unwrap();
    assert_eq!(e.ioctls, Some(vec![]));
    assert_eq!(e.fcntls, 0);
    assert!(!e.ioctl_ok(0x4004667f));
    let mut f = CapEntry::ALL;
    f.limit_rights(Rights::of(CAP_READ | CAP_FCNTL, CAP_IOCTL)).unwrap();
    assert_eq!(f.ioctls, None);
    assert_eq!(f.fcntls, CAP_FCNTL_ALL);
}

#[test]
fn ioctl_and_fcntl_limits() {
    let mut e = CapEntry::ALL;
    e.limit_ioctls(&[1, 2, 3]).unwrap();
    assert!(e.ioctl_ok(2) && !e.ioctl_ok(4));
    // compared as 32-bit commands, as FreeBSD's ioctl truncates them
    assert!(e.ioctl_ok(0xffff_ffff_0000_0002));
    assert_eq!(e.limit_ioctls(&[1, 4]), Err(ENOTCAPABLE));
    e.limit_ioctls(&[3]).unwrap();
    assert_eq!(e.limit_ioctls(&[1, 3]), Err(ENOTCAPABLE), "never more commands than now");
    assert_eq!(e.limit_ioctls(&vec![0; IOCTLS_MAX_COUNT + 1]), Err(-22));
    e.limit_fcntls(1 << 3).unwrap();
    assert_eq!(e.limit_fcntls(1 << 4), Err(ENOTCAPABLE));
    assert_eq!(e.limit_fcntls(1 << 9), Err(-22));
}

#[test]
fn capmode_list() {
    for nr in [3, 4, 6, 499, 516, 517, 533, 552, 560, 601] {
        assert!(cap_enabled(nr), "{nr}");
    }
    // open, execve, connect, bind, __getcwd, mount, procctl, wait6, jail
    for nr in [5, 59, 98, 104, 326, 21, 544, 532, 338] {
        assert!(!cap_enabled(nr), "{nr}");
    }
    assert!(!cap_enabled(0x1_0003));
    assert!(CAP_ENABLED.windows(2).all(|w| w[0] < w[1]), "sorted for binary_search");
}

#[test]
fn capmode_rules() {
    assert_eq!(capmode_rule(37, &a(&[100, 0]), 100), Ok(()));
    assert_eq!(capmode_rule(37, &a(&[101, 0]), 100), Err(ECAPMODE));
    assert_eq!(capmode_rule(37, &a(&[0, 0]), 100), Err(ECAPMODE), "no process groups");
    assert_eq!(capmode_rule(133, &a(&[3, 0, 1, 0, 0x1000, 16]), 1), Err(ECAPMODE));
    assert_eq!(capmode_rule(133, &a(&[3, 0, 1, 0, 0, 0]), 1), Ok(()));
    assert_eq!(capmode_rule(571, &a(&[1, 2, 0o600]), 1), Ok(()), "SHM_ANON");
    assert_eq!(capmode_rule(571, &a(&[0x7000, 2]), 1), Err(ECAPMODE));
    assert_eq!(capmode_rule(570, &a(&[0x1000, 8, 0x2000, 0x3000, 0, 0]), 1), Ok(()));
    assert_eq!(capmode_rule(570, &a(&[0x1000, 8, 0, 0, 0x2000, 1]), 1), Err(ECAPMODE));
    assert_eq!(capmode_rule(202, &a(&[0x1000, 2, 0, 0, 0x2000, 4]), 1), Err(ECAPMODE));
    assert_eq!(capmode_rule(488, &a(&[3, 1, -1i64 as u64, 8, 0x1000]), 1), Ok(()));
    assert_eq!(capmode_rule(488, &a(&[3, 2, 55, 8, 0x1000]), 1), Err(ECAPMODE));
    assert_eq!(capmode_rule(3, &a(&[0]), 1), Ok(()));
}

#[test]
fn needs_per_call() {
    assert_eq!(need(3, &a(&[4])).fds, vec![(0, Rights::one(CAP_READ))]);
    assert_eq!(need(4, &a(&[4])).fds, vec![(0, Rights::one(CAP_WRITE))]);
    assert_eq!(need(6, &a(&[4])).fds, vec![], "close needs nothing");
    assert_eq!(need(41, &a(&[4])).fds, vec![], "dup needs nothing");
    let f = need(92, &a(&[4, 4, 0]));
    assert_eq!(f.fcntl_bit, 1 << 4);
    assert_eq!(need(92, &a(&[4, 1, 0])).fds, vec![], "F_GETFD");
    assert_eq!(need(92, &a(&[4, 12, 0])).fds, vec![(0, Rights::one(CAP_FLOCK))]);
    let i = need(54, &a(&[4, 0x4004667f]));
    assert_eq!(i.ioctl, Some(0x4004667f));
    assert_eq!(need(54, &a(&[4, 0x20006601])).fds, vec![], "FIOCLEX");
    // mmap: anonymous needs nothing; a shared writable map needs CAP_MMAP_W
    assert_eq!(need(477, &a(&[0, 4096, 3, 0x1002, -1i64 as u64, 0])).fds, vec![]);
    let m = need(477, &a(&[0, 4096, 3, 1, 5, 0]));
    assert_eq!(m.fds[0].0, 4);
    assert!(m.fds[0].1.has(CAP_MMAP_W) && m.fds[0].1.has(CAP_MMAP_R));
    let p = need(477, &a(&[0, 4096, 3, 2, 5, 0]));
    assert!(!p.fds[0].1.has(CAP_MMAP_W), "private writable maps need no CAP_MMAP_W");
    let s = need(133, &a(&[3, 0, 1, 0, 0x1000, 16]));
    assert!(s.fds[0].1.has(CAP_CONNECT));
    let k = need(560, &a(&[3, 0x1000, 1, 0x2000, 0]));
    assert!(k.fds[0].1.has(CAP_KQUEUE_CHANGE) && !k.fds[0].1.has(CAP_KQUEUE_EVENT));
    let c = need(569, &a(&[3, 0, 4, 0x1000]));
    assert_eq!(c.fds, vec![(0, Rights::one(CAP_READ)), (2, Rights::one(CAP_PWRITE))]);
    assert_eq!(need(601, &a(&[3])).fds, vec![(0, Rights::one(CAP_PDWAIT))]);
}

#[test]
fn openat_rights_and_lookups() {
    let n = need(499, &a(&[3, 0x1000, 0, 0]));
    assert_eq!(n.lookups.len(), 1);
    assert_eq!(n.fds, vec![(0, Rights::of(CAP_LOOKUP | CAP_READ, 0))]);
    let w = open_rights(0x1 | 0x200);
    assert!(w.has(CAP_WRITE) && w.has(CAP_SEEK) && w.has(CAP_CREATE) && !w.has(CAP_READ));
    let t = open_rights(0x2 | 0x400);
    assert!(t.has(CAP_READ) && t.has(CAP_WRITE) && t.has(CAP_FTRUNCATE) && !t.has(CAP_SEEK));
    assert!(open_rights(0x40000).has(CAP_FEXECVE));
    assert!(open_rights(0x80).has(CAP_FSYNC));
    assert!(open_rights(0x20).has(CAP_FLOCK));
    let r = need(501, &a(&[3, 0x1000, 4, 0x2000]));
    assert_eq!(r.lookups.len(), 2);
    assert_eq!(r.fds[0], (0, Rights::one(CAP_RENAMEAT_SOURCE)));
    assert_eq!(r.fds[1], (2, Rights::one(CAP_RENAMEAT_TARGET)));
    let sl = need(502, &a(&[0x1000, 5, 0x2000]));
    assert_eq!(sl.lookups[0].dirfd, 1);
    let iw = need(593, &a(&[3, 4, 0x1000, 1]));
    assert_eq!(iw.lookups[0].dirfd, 1);
    assert!(iw.fds.contains(&(0, Rights::one(CAP_INOTIFY_ADD))));
    assert_eq!(inherits_from(499), Some(0));
    assert_eq!(inherits_from(541), Some(0));
    assert_eq!(inherits_from(3), None);
}

#[test]
fn follow_rules() {
    let o = need(499, &a(&[3, 0, 0x100])).lookups[0];
    assert!(!follows(&o, &a(&[3, 0, 0x100])), "O_NOFOLLOW");
    assert!(follows(&o, &a(&[3, 0, 0])));
    let l = need(495, &a(&[3, 0, 4, 0, 0])).lookups[0];
    assert!(!follows(&l, &a(&[3, 0, 4, 0, 0])), "linkat follows only with AT_SYMLINK_FOLLOW");
    assert!(follows(&l, &a(&[3, 0, 4, 0, 0x400])));
    let u = need(503, &a(&[3, 0, 0])).lookups[0];
    assert!(!follows(&u, &a(&[3, 0, 0])));
    let st = need(552, &a(&[3, 0, 0, 0x4000])).lookups[0];
    assert!(empty_path(&st, &a(&[3, 0, 0, 0x4000]), true));
    assert!(!empty_path(&st, &a(&[3, 0, 0, 0]), true));
    assert!(!empty_path(&st, &a(&[3, 0, 0, 0x4000]), false));
    let fa = need(489, &a(&[3, 0, 0, 0x200])).lookups[0];
    assert!(!follows(&fa, &a(&[3, 0, 0, 0x200])));
}

#[test]
fn lexical_beneath() {
    assert_eq!(beneath_lexical(b"a/b/c"), Ok(()));
    assert_eq!(beneath_lexical(b"a/../b"), Ok(()));
    assert_eq!(beneath_lexical(b"./a/./"), Ok(()));
    assert_eq!(beneath_lexical(b".."), Err(ENOTCAPABLE));
    assert_eq!(beneath_lexical(b"a/../../b"), Err(ENOTCAPABLE));
    assert_eq!(beneath_lexical(b"/etc/passwd"), Err(ENOTCAPABLE));
    assert_eq!(beneath_lexical(b""), Ok(()));
}

#[test]
fn errno_numbers() {
    assert_eq!(ENOTCAPABLE, -(512 + 93));
    assert_eq!(ECAPMODE, -(512 + 94));
    // clear of the restart codes (-512..=-516)
    assert!(ENOTCAPABLE < -516 && ECAPMODE < -516);
}
