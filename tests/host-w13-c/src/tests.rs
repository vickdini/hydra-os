use crate::ioacct::{account, counted, family, Acct, Table};
use crate::udev_names::{decode, encode, generic_part_name};

// ---- /proc/<pid>/io counters -------------------------------------------------------

#[test]
fn families_match_linux_numbers() {
    for nr in [0u64, 17, 19, 295, 327] {
        assert_eq!(family(nr), Some(true), "read family {nr}");
        assert!(counted(nr));
    }
    for nr in [1u64, 18, 20, 296, 328] {
        assert_eq!(family(nr), Some(false), "write family {nr}");
        assert!(counted(nr));
    }
    for nr in [2u64, 3, 21, 39, 41, 44, 45, 46, 47, 232, 326 + 3] {
        assert_eq!(family(nr), None);
    }
    assert!(counted(40) && counted(326), "sendfile and copy_file_range");
    assert!(!counted(2) && !counted(3) && !counted(44) && !counted(45));
}

#[test]
fn account_counts_calls_and_positive_bytes() {
    let mut a = Acct::default();
    account(&mut a, 0, 100);
    account(&mut a, 0, -11); // EAGAIN: a call, no bytes
    account(&mut a, 0, 0); // end of file
    account(&mut a, 1, 7);
    account(&mut a, 20, 9);
    account(&mut a, 1, -32); // EPIPE
    assert_eq!((a.syscr, a.rchar), (3, 100));
    assert_eq!((a.syscw, a.wchar), (3, 16));
    assert_eq!((a.read_bytes, a.write_bytes), (0, 0), "storage bytes come from files only");
    account(&mut a, 40, 50); // sendfile: both sides
    assert_eq!((a.syscr, a.rchar, a.syscw, a.wchar), (4, 150, 4, 66));
    account(&mut a, 2, 5); // open: nothing
    assert_eq!((a.syscr, a.syscw), (4, 4));
}

#[test]
fn text_has_linux_fields_in_order() {
    let a = Acct { rchar: 1, wchar: 2, syscr: 3, syscw: 4, read_bytes: 5, write_bytes: 6 };
    assert_eq!(a.text(), "rchar: 1\nwchar: 2\nsyscr: 3\nsyscw: 4\nread_bytes: 5\nwrite_bytes: 6\ncancelled_write_bytes: 0\n");
    assert_eq!(a.words(), [1, 2, 3, 4, 5, 6, 0]);
}

#[test]
fn threads_fold_into_process_and_process_into_parent() {
    let t = Table::new();
    // process 100 (leader 100, threads 101, 102); parent 50
    t.with(100, |a| account(a, 0, 10));
    t.with(101, |a| account(a, 0, 20));
    t.with(102, |a| account(a, 1, 30));
    t.with(102, |a| a.write_bytes += 30);
    assert_eq!(t.total(100, &[100, 101, 102]).rchar, 30);
    assert_eq!(t.total(100, &[100, 101, 102]).wchar, 30);
    // thread 101 exits: its counts stay the process's
    t.thread_exited(100, 101);
    assert_eq!(t.get(101), Acct::default());
    let tot = t.total(100, &[100, 102]);
    assert_eq!((tot.rchar, tot.syscr, tot.wchar, tot.write_bytes), (30, 2, 30, 30));
    // the leader exiting first moves nothing (its entry is the process's)
    t.thread_exited(100, 100);
    assert_eq!(t.total(100, &[102]).rchar, 30);
    t.thread_exited(100, 102);
    assert_eq!(t.len(), 1, "only the process entry is left");
    // the process ends: its total goes to the parent, its entry goes
    t.with(50, |a| account(a, 1, 1));
    t.process_ended(100, &[], 50);
    assert_eq!(t.get(100), Acct::default());
    let p = t.get(50);
    assert_eq!((p.rchar, p.wchar, p.syscw, p.write_bytes), (30, 31, 2, 30));
    assert_eq!(t.len(), 1);
}

#[test]
fn process_ended_without_parent_or_counts_leaves_nothing() {
    let t = Table::new();
    t.process_ended(7, &[], 1); // nothing counted: the parent gets no entry
    assert_eq!(t.len(), 0);
    t.with(8, |a| account(a, 0, 4));
    t.with(9, |a| account(a, 0, 6)); // a live thread at the end (folded in too)
    t.process_ended(8, &[8, 9], 0);
    assert_eq!(t.len(), 0);
    t.with(10, |a| account(a, 0, 4));
    t.process_ended(10, &[], 10); // its own parent: dropped, not looped
    assert_eq!(t.len(), 0);
}

#[test]
fn shards_keep_threads_apart() {
    let t = Table::new();
    for tid in 1..=200u64 {
        t.with(tid, |a| account(a, 0, tid as i64));
    }
    assert_eq!(t.len(), 200);
    for tid in 1..=200u64 {
        assert_eq!(t.get(tid).rchar, tid);
    }
    let all: Vec<u64> = (1..=200).collect();
    assert_eq!(t.total(1, &all).rchar, (1..=200).sum::<u64>());
}

// ---- udev name encoding --------------------------------------------------------------

#[test]
fn encode_matches_blkid() {
    assert_eq!(encode("Basic data partition"), "Basic\\x20data\\x20partition");
    assert_eq!(encode("HYDRA-LIVE"), "HYDRA-LIVE");
    assert_eq!(encode("a/b\\c"), "a\\x2fb\\x5cc");
    assert_eq!(encode("#+-.:=@_"), "#+-.:=@_");
    assert_eq!(encode("Daten Ä"), "Daten\\x20Ä");
    assert_eq!(encode("tab\there"), "tab\\x09here");
}

#[test]
fn decode_inverts_encode() {
    for s in ["Basic data partition", "My Disk (2)", "x\\y", "Ünïcødé label", "", "plain"] {
        assert_eq!(decode(&encode(s)), s);
    }
    // a lone backslash or a bad escape stays as it is
    assert_eq!(decode("a\\x"), "a\\x");
    assert_eq!(decode("a\\xzz"), "a\\xzz");
}

#[test]
fn generic_names() {
    for n in ["Basic data partition", "basic data partition", "Microsoft basic data", "EFI System Partition", "Linux filesystem", " primary "] {
        assert!(generic_part_name(n), "{n}");
    }
    for n in ["HYDRA", "Windows", "Backup disk", "data", "Basic data partition 2"] {
        assert!(!generic_part_name(n), "{n}");
    }
}

#[test]
fn exited_thread_still_listed_counts_once() {
    // review: a reader whose thread list still has the exited thread sees its counts once
    let t = Table::new();
    t.with(300, |a| account(a, 0, 5));
    t.with(301, |a| account(a, 0, 7));
    let before = t.total(300, &[300, 301]);
    t.thread_exited(300, 301);
    assert_eq!(t.total(300, &[300, 301]), before, "listed and folded: once");
    assert_eq!(t.total(300, &[300]), before, "no longer listed: once");
}

#[test]
fn concurrent_readers_never_see_a_dip() {
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::Arc;
    let t: Arc<Table> = Arc::new(Table::new());
    t.with(400, |a| account(a, 0, 1));
    for tid in 401..=440u64 {
        t.with(tid, |a| account(a, 0, 1));
    }
    let want = t.total(400, &(400..=440).collect::<Vec<_>>()).rchar;
    let done = Arc::new(AtomicBool::new(false));
    let started = Arc::new(AtomicBool::new(false));
    let (t2, d2, s2) = (t.clone(), done.clone(), started.clone());
    let reader = std::thread::spawn(move || {
        let mut n = 0;
        while n == 0 || !d2.load(Ordering::Relaxed) {
            s2.store(true, Ordering::Relaxed);
            // (the thread list a reader took before the exits: every thread)
            assert_eq!(t2.total(400, &(400..=440).collect::<Vec<_>>()).rchar, want);
            n += 1;
        }
        n
    });
    while !started.load(Ordering::Relaxed) {
        std::hint::spin_loop();
    }
    for tid in 401..=440u64 {
        t.thread_exited(400, tid);
    }
    done.store(true, Ordering::Relaxed);
    assert!(reader.join().unwrap() > 0);
    assert_eq!(t.total(400, &[400]).rchar, want);
}

// w19-b: udisks2-inhibit's rule (the kernel honours UDISKS_IGNORE while it exists)
#[test]
fn udisks_inhibit_rule() {
    use crate::udev_names::sets_udisks_ignore;
    assert!(sets_udisks_ignore("SUBSYSTEM==\"block\", ENV{UDISKS_IGNORE}=\"1\"\n"));
    assert!(sets_udisks_ignore("# udisks2-inhibit\n\nSUBSYSTEM==\"block\",ENV{UDISKS_IGNORE}=\"1\""));
    assert!(sets_udisks_ignore("ENV{UDISKS_IGNORE}=\"1\", SUBSYSTEM==\"block\", TAG+=\"x\""));
    assert!(!sets_udisks_ignore("# SUBSYSTEM==\"block\", ENV{UDISKS_IGNORE}=\"1\""));
    assert!(!sets_udisks_ignore("SUBSYSTEM==\"block\", KERNEL==\"sda*\", ENV{UDISKS_IGNORE}=\"1\""));
    assert!(!sets_udisks_ignore("SUBSYSTEM==\"block\", ENV{UDISKS_IGNORE}=\"0\""));
    assert!(!sets_udisks_ignore("SUBSYSTEM==\"input\", ENV{UDISKS_IGNORE}=\"1\""));
    assert!(!sets_udisks_ignore("ENV{UDISKS_IGNORE}==\"1\", SUBSYSTEM==\"block\""));
    assert!(!sets_udisks_ignore(""));
}
