//! Group FC (wave 13) host tests.

use crate::personality::fbsd_fnx::*;

fn kev(ident: u64, filter: i16, flags: u16, fflags: u32, data: i64) -> Kevent {
    Kevent { ident, filter, flags, fflags, data, udata: 0x1234, ext: [0; 4] }
}

fn proc_target(seq: u64) -> Target {
    Target { proc_exists: true, proc_seq: seq, ..Default::default() }
}

fn alive() -> Probe {
    Probe::default()
}

fn exited(status: i64) -> Probe {
    Probe { active: true, data: status, ..Default::default() }
}

// ---------------------------------------------------------------- EVFILT_PROC

#[test]
fn proc_knote_has_ev_clear() {
    let mut k = KqCore::new();
    k.apply(&kev(50, filt::PROC, ev::ADD, note::EXIT, 0), &proc_target(0)).unwrap();
    assert_ne!(k.notes[&(50, filt::PROC)].flags & ev::CLEAR, 0);
    assert!(k.watches_procs());
    assert!(!k.needs_poll(), "processes wake the waiter, no polling");
}

#[test]
fn proc1_fork_exec_exit_all_reported() {
    // NetBSD's t_proc1 as FreeBSD runs it: NOTE_EXIT | NOTE_FORK | NOTE_EXEC on a child
    let mut k = KqCore::new();
    k.apply(&kev(50, filt::PROC, ev::ADD | ev::ENABLE, note::EXIT | note::FORK | note::EXEC, 0), &proc_target(7)).unwrap();
    // an event before the knote was added is not reported
    k.proc_events(&[ProcEv { seq: 7, pid: 50, kind: note::FORK, child: 51 }]);
    assert!(k.collect(1, 0, |_| alive()).is_empty());
    k.proc_events(&[ProcEv { seq: 8, pid: 50, kind: note::FORK, child: 52 }]);
    let e = k.collect(1, 0, |_| alive());
    assert_eq!(e.len(), 1);
    assert_eq!(e[0].fflags, note::FORK);
    assert_eq!(e[0].flags & ev::EOF, 0);
    // EV_CLEAR: reported once
    assert!(k.collect(1, 0, |_| alive()).is_empty());
    k.proc_events(&[ProcEv { seq: 9, pid: 52, kind: note::EXEC, child: 0 }, ProcEv { seq: 10, pid: 50, kind: note::EXEC, child: 0 }]);
    let e = k.collect(1, 0, |_| alive());
    assert_eq!(e[0].fflags, note::EXEC);
    let e = k.collect(1, 0, |_| exited(0x100));
    assert_eq!(e[0].fflags, note::EXIT);
    assert_eq!(e[0].data, 0x100);
    assert_ne!(e[0].flags & ev::EOF, 0);
    assert!(k.notes.is_empty(), "an exited process's knote goes");
}

#[test]
fn fork_and_exit_together_in_one_event() {
    let mut k = KqCore::new();
    k.apply(&kev(50, filt::PROC, ev::ADD, note::EXIT | note::FORK, 0), &proc_target(0)).unwrap();
    k.proc_events(&[ProcEv { seq: 1, pid: 50, kind: note::FORK, child: 51 }]);
    let e = k.collect(4, 0, |_| exited(0));
    assert_eq!(e.len(), 1);
    assert_eq!(e[0].fflags, note::FORK | note::EXIT);
}

#[test]
fn events_not_asked_for_are_not_reported() {
    let mut k = KqCore::new();
    k.apply(&kev(50, filt::PROC, ev::ADD, note::EXIT, 0), &proc_target(0)).unwrap();
    k.proc_events(&[ProcEv { seq: 1, pid: 50, kind: note::FORK, child: 51 }, ProcEv { seq: 2, pid: 50, kind: note::EXEC, child: 0 }]);
    assert!(k.collect(4, 0, |_| alive()).is_empty());
    // an exit without NOTE_EXIT asked: the knote goes quietly
    let mut k = KqCore::new();
    k.apply(&kev(50, filt::PROC, ev::ADD, note::FORK, 0), &proc_target(0)).unwrap();
    assert!(k.collect(4, 0, |_| exited(0)).is_empty());
    assert!(k.notes.is_empty());
}

#[test]
fn track_adds_a_child_knote_with_note_child() {
    let mut k = KqCore::new();
    k.apply(&kev(50, filt::PROC, ev::ADD, note::EXIT | note::FORK | note::TRACK, 0), &proc_target(0)).unwrap();
    let g = k.generation;
    k.proc_events(&[ProcEv { seq: 1, pid: 50, kind: note::FORK, child: 60 }]);
    assert!(k.generation > g, "the waiter starts watching the new knote");
    let child = &k.notes[&(60, filt::PROC)];
    assert_eq!(child.child_of, 50);
    assert_eq!(child.udata, 0x1234);
    let e = k.collect(8, 0, |_| alive());
    assert_eq!(e.len(), 2);
    let parent = e.iter().find(|e| e.ident == 50).unwrap();
    assert_eq!(parent.fflags, note::FORK);
    let c = e.iter().find(|e| e.ident == 60).unwrap();
    assert_eq!(c.fflags, note::CHILD);
    assert_eq!(c.data, 50);
    // the child is followed: its own fork adds a grandchild, its exit is reported
    k.proc_events(&[ProcEv { seq: 2, pid: 60, kind: note::FORK, child: 61 }]);
    assert!(k.notes.contains_key(&(61, filt::PROC)));
    let e = k.collect(8, 0, |kn| if kn.ident == 60 { exited(0) } else { alive() });
    let c = e.iter().find(|e| e.ident == 60).unwrap();
    assert_eq!(c.fflags, note::FORK | note::EXIT);
    assert_eq!(e.iter().find(|e| e.ident == 61).unwrap().fflags, note::CHILD);
}

#[test]
fn child_exit_before_note_child_comes_next() {
    let mut k = KqCore::new();
    k.apply(&kev(50, filt::PROC, ev::ADD, note::EXIT | note::TRACK, 0), &proc_target(0)).unwrap();
    k.proc_events(&[ProcEv { seq: 1, pid: 50, kind: note::FORK, child: 60 }]);
    let e = k.collect(8, 0, |kn| if kn.ident == 60 { exited(0) } else { alive() });
    assert_eq!(e.len(), 1);
    assert_eq!(e[0].fflags, note::CHILD);
    let e = k.collect(8, 0, |kn| if kn.ident == 60 { exited(0) } else { alive() });
    assert_eq!(e[0].ident, 60);
    assert_eq!(e[0].fflags, note::EXIT);
}

#[test]
fn proc_events_seen_once_per_knote() {
    let mut k = KqCore::new();
    k.apply(&kev(50, filt::PROC, ev::ADD, note::FORK, 0), &proc_target(0)).unwrap();
    let evs = [ProcEv { seq: 1, pid: 50, kind: note::FORK, child: 51 }];
    k.proc_events(&evs);
    assert_eq!(k.collect(8, 0, |_| alive()).len(), 1);
    k.proc_events(&evs);
    assert!(k.collect(8, 0, |_| alive()).is_empty());
}

// ---------------------------------------------------------------- EVFILT_VNODE notices

#[test]
fn inotify_masks_to_notes() {
    const IN_MODIFY: u32 = 0x2;
    const IN_ATTRIB: u32 = 0x4;
    const IN_MOVED_FROM: u32 = 0x40;
    const IN_MOVED_TO: u32 = 0x80;
    const IN_CREATE: u32 = 0x100;
    const IN_DELETE: u32 = 0x200;
    const IN_DELETE_SELF: u32 = 0x400;
    const IN_MOVE_SELF: u32 = 0x800;
    const IN_ISDIR: u32 = 0x4000_0000;
    assert_eq!(inotify_to_note(IN_MODIFY, false), note::WRITE);
    assert_eq!(inotify_to_note(IN_ATTRIB, false), note::ATTRIB);
    assert_eq!(inotify_to_note(IN_DELETE_SELF, false), note::DELETE);
    assert_eq!(inotify_to_note(IN_MOVE_SELF, false), note::RENAME);
    // a directory: entries change its contents, subdirectories its link count
    assert_eq!(inotify_to_note(IN_CREATE, true), note::WRITE);
    assert_eq!(inotify_to_note(IN_DELETE, true), note::WRITE);
    assert_eq!(inotify_to_note(IN_CREATE | IN_ISDIR, true), note::WRITE | note::LINK);
    assert_eq!(inotify_to_note(IN_DELETE | IN_ISDIR, true), note::WRITE | note::LINK);
    // a subdirectory renamed within: no link change
    assert_eq!(inotify_batch(&[IN_MOVED_FROM | IN_ISDIR, IN_MOVED_TO | IN_ISDIR], true), note::WRITE);
    // moved in or out: a link change
    assert_eq!(inotify_batch(&[IN_MOVED_TO | IN_ISDIR], true), note::WRITE | note::LINK);
    assert_eq!(inotify_batch(&[IN_MOVED_FROM | IN_ISDIR], true), note::WRITE | note::LINK);
    // files moved: contents only
    assert_eq!(inotify_batch(&[IN_MOVED_FROM, IN_MOVED_TO], true), note::WRITE);
    assert_eq!(dir_link_change(&[IN_MOVED_TO | IN_ISDIR, IN_MOVED_TO | IN_ISDIR, IN_MOVED_FROM | IN_ISDIR]), 1);
}

#[test]
fn parse_inotify_events() {
    let mut b = Vec::new();
    for (wd, mask, cookie, name) in [(1i32, 0x2u32, 0u32, &b""[..]), (2, 0x100, 7, &b"abc\0\0\0\0\0"[..])] {
        b.extend_from_slice(&wd.to_le_bytes());
        b.extend_from_slice(&mask.to_le_bytes());
        b.extend_from_slice(&cookie.to_le_bytes());
        b.extend_from_slice(&(name.len() as u32).to_le_bytes());
        b.extend_from_slice(name);
    }
    assert_eq!(parse_inotify(&b), vec![(1, 0x2, 0), (2, 0x100, 7)]);
    // a cut record is not read
    assert_eq!(parse_inotify(&b[..20]), vec![(1, 0x2, 0)]);
}

fn tgt_fd(file: usize) -> Target {
    Target { file: Some(file), ..Default::default() }
}

#[test]
fn primed_at_add_reports_a_change_before_the_first_wait() {
    let mut k = KqCore::new();
    k.apply(&kev(3, filt::VNODE, ev::ADD | ev::ONESHOT, note::WRITE | note::ATTRIB, 0), &tgt_fd(9)).unwrap();
    k.prime_vnodes(|_| Some(([10, 1, 1, 1], false)));
    // the file was written right after EV_ADD: the first collect sees it
    let e = k.collect(8, 0, |_| Probe { vnode: [10, 2, 1, 2], ..Default::default() });
    assert_eq!(e.len(), 1);
    assert_eq!(e[0].fflags, note::WRITE);
}

#[test]
fn directory_link_count_from_notices_only() {
    let mut k = KqCore::new();
    let all = note::DELETE | note::WRITE | note::EXTEND | note::ATTRIB | note::LINK | note::RENAME;
    k.apply(&kev(3, filt::VNODE, ev::ADD | ev::ONESHOT, all, 0), &tgt_fd(9)).unwrap();
    k.prime_vnodes(|_| Some(([3, 1, 3, 1], true)));
    // a file made in it: ZFS counts the entry in the link count, FreeBSD reports no NOTE_LINK
    k.note_vnodes(|kn| inotify_batch(&[0x100], kn.is_dir));
    let e = k.collect(8, 0, |_| Probe { vnode: [4, 2, 4, 2], is_dir: true, ..Default::default() });
    assert_eq!(e[0].fflags & note::LINK, 0);
    assert_ne!(e[0].fflags & note::WRITE, 0);
    // a subdirectory made in it: NOTE_LINK
    let mut k = KqCore::new();
    k.apply(&kev(3, filt::VNODE, ev::ADD | ev::ONESHOT, all, 0), &tgt_fd(9)).unwrap();
    k.prime_vnodes(|_| Some(([3, 1, 3, 1], true)));
    k.note_vnodes(|kn| inotify_batch(&[0x100 | 0x4000_0000], kn.is_dir));
    let e = k.collect(8, 0, |_| Probe { vnode: [4, 2, 4, 2], is_dir: true, ..Default::default() });
    assert_ne!(e[0].fflags & note::LINK, 0);
}

#[test]
fn rename_comes_from_the_notice() {
    let mut k = KqCore::new();
    k.apply(&kev(3, filt::VNODE, ev::ADD | ev::ONESHOT, note::RENAME, 0), &tgt_fd(9)).unwrap();
    k.prime_vnodes(|_| Some(([10, 1, 1, 1], false)));
    k.note_vnodes(|kn| inotify_batch(&[0x800], kn.is_dir));
    // (the rename also changed ctime: ATTRIB was not asked for)
    let e = k.collect(8, 0, |_| Probe { vnode: [10, 1, 1, 2], ..Default::default() });
    assert_eq!(e[0].fflags, note::RENAME);
    assert!(k.notes.is_empty(), "EV_ONESHOT");
}

#[test]
fn notices_only_for_flags_asked_for() {
    let mut k = KqCore::new();
    k.apply(&kev(3, filt::VNODE, ev::ADD, note::DELETE, 0), &tgt_fd(9)).unwrap();
    k.prime_vnodes(|_| Some(([10, 1, 1, 1], false)));
    k.note_vnodes(|_| note::WRITE | note::RENAME);
    assert!(k.collect(8, 0, |_| Probe { vnode: [10, 1, 1, 1], ..Default::default() }).is_empty());
}

#[test]
fn ev_clear_read_fires_on_arrivals_not_reads() {
    // libkqueue's test_kevent_socket_clear: fill twice, one event with data 2; drain one
    // byte: no new event; a new byte: an event again
    let mut k = KqCore::new();
    k.apply(&kev(3, filt::READ, ev::ADD | ev::CLEAR, 0, 0), &tgt_fd(5)).unwrap();
    let p = |n: i64| Probe { active: n > 0, data: n, edge: n as u64, ..Default::default() };
    let e = k.collect(8, 0, |_| p(2));
    assert_eq!(e.len(), 1);
    assert_eq!(e[0].data, 2);
    assert!(k.collect(8, 0, |_| p(1)).is_empty());
    assert!(k.collect(8, 0, |_| p(1)).is_empty());
    let e = k.collect(8, 0, |_| p(2));
    assert_eq!(e.len(), 1);
    // EOF still fires after a read
    let mut eof = p(1);
    eof.eof = true;
    eof.edge = 99;
    assert_eq!(k.collect(8, 0, |_| eof).len(), 1);
}

// ---------------------------------------------------------------- kinfo_file

mod kinfo {
    use crate::personality::fbsd_kinfo::*;

    #[test]
    fn layout_full_and_packed() {
        let mut k = from_link(7, b"/tmp/x", 0o2 | 0o2000 | 0o4000, 42);
        k.set_attr(0o100644, 1000, 1, 99, 0, 5);
        let b = k.bytes(false);
        assert_eq!(b.len(), KINFO_FILE_SIZE);
        let i32_at = |o: usize| i32::from_le_bytes(b[o..o + 4].try_into().unwrap());
        let u64_at = |o: usize| u64::from_le_bytes(b[o..o + 8].try_into().unwrap());
        assert_eq!(i32_at(0), 1392);
        assert_eq!(i32_at(4), ty::VNODE);
        assert_eq!(i32_at(8), 7);
        assert_eq!(i32_at(16), fl::READ | fl::WRITE | fl::APPEND | fl::NONBLOCK);
        assert_eq!(u64_at(24), 42);
        assert_eq!(i32_at(32), vt::VREG);
        // (absolute offsets from FreeBSD 15.1's sys/user.h, offsetof printed by clang-15 for
        // x86_64-unknown-freebsd15.1: kf_file_type 32, nlink 280, fsid 288, rdev 296,
        // fileid 304, size 312, mode 328, kf_status 336, kf_path 368, sizeof 1392)
        assert_eq!(u64_at(280), 1); // kf_file_nlink
        assert_eq!(u64_at(288), 5); // kf_file_fsid
        assert_eq!(u64_at(304), 99); // kf_file_fileid
        assert_eq!(u64_at(312), 1000); // kf_file_size
        assert_eq!(u16::from_le_bytes([b[328], b[329]]), 0o100644 as u16); // kf_file_mode
        assert_eq!(i32_at(320), 5); // kf_file_fsid_freebsd11
        assert_eq!(u16::from_le_bytes([b[336], b[337]]), KF_ATTR_VALID); // kf_status
        assert_eq!(&b[PATH_OFF..PATH_OFF + 7], b"/tmp/x\0");
        let p = k.bytes(true);
        assert_eq!(p.len(), (PATH_OFF + 7).div_ceil(8) * 8);
        assert_eq!(i32::from_le_bytes(p[0..4].try_into().unwrap()) as usize, p.len());
    }

    #[test]
    fn kinds_from_link_text() {
        assert_eq!(from_link(3, b"pipe:[1234]", 0, 0).kftype, ty::PIPE);
        assert_eq!(from_link(3, b"socket:[1]", 2, 0).kftype, ty::SOCKET);
        assert_eq!(from_link(3, b"anon_inode:[kqueue]", 2, 0).kftype, ty::KQUEUE);
        assert_eq!(from_link(3, b"anon_inode:[eventfd]", 2, 0).kftype, ty::EVENTFD);
        assert_eq!(from_link(3, b"anon_inode:inotify", 0, 0).kftype, ty::INOTIFY);
        assert_eq!(from_link(3, b"anon_inode:[pidfd]", 0, 0).kftype, ty::PROCDESC);
        let s = from_link(3, b"/memfd:shm (deleted)", 2, 0);
        assert_eq!((s.kftype, s.path.as_slice()), (ty::SHM, &b"memfd:shm"[..]));
        let t = from_link(0, b"/dev/pts/3", 2, 0);
        assert_eq!((t.kftype, t.path.as_slice()), (ty::PTS, &b"/dev/pts/3"[..]));
        let mut f = from_link(4, b"/tmp/fifo", 0, 0);
        f.set_attr(0o010644, 0, 1, 5, 0, 0);
        assert_eq!((f.kftype, f.vtype), (ty::FIFO, vt::VFIFO));
        assert_eq!(from_link(4, b"anon_inode:[weird]", 0, 0).kftype, ty::UNKNOWN);
    }

    #[test]
    fn open_flags() {
        assert_eq!(flags_from_linux(0), fl::READ);
        assert_eq!(flags_from_linux(1), fl::WRITE);
        assert_eq!(flags_from_linux(0o10000000), 0, "O_PATH: neither");
        assert_eq!(flags_from_linux(0o4010002), fl::READ | fl::WRITE | fl::FSYNC);
    }

    #[test]
    fn special_records() {
        let c = special(fdt::CWD, b"/root");
        assert_eq!((c.kftype, c.vtype, c.fd), (ty::VNODE, vt::VDIR, -1));
        assert_eq!(special(fdt::TEXT, b"/bin/sh").vtype, vt::VREG);
    }
}

// ---------------------------------------------------------------- ki_pctcpu

#[test]
fn pctcpu_decays_toward_the_rate() {
    use crate::rt_fbsd::{pctcpu_next, FSCALE};
    const S: u64 = 1_000_000_000;
    // first look: the lifetime average (half a CPU over 10 s)
    let p0 = pctcpu_next(None, 5 * S, 0, 10 * S);
    assert_eq!(p0, FSCALE / 2);
    // busy for a long time: toward one CPU
    let mut prev = (5 * S, 10 * S, p0);
    for i in 1..=200u64 {
        let run = 5 * S + i * S;
        let now = 10 * S + i * S;
        let v = pctcpu_next(Some(prev), run, 0, now);
        assert!(v >= prev.2, "rises while busy");
        prev = (run, now, v);
    }
    assert!(prev.2 > FSCALE * 99 / 100);
    // then idle: decays, about e^-1 after 20 s (the first-order rule gives (20/21)^20 = 0.38)
    let busy = prev.2;
    for _ in 0..20 {
        let v = pctcpu_next(Some(prev), prev.0, 0, prev.1 + S);
        prev = (prev.0, prev.1 + S, v);
    }
    assert!(prev.2 < busy * 45 / 100 && prev.2 > busy * 30 / 100, "{}", prev.2);
    // the same instant asked twice: unchanged
    assert_eq!(pctcpu_next(Some(prev), prev.0, 0, prev.1), prev.2);
}

// ---------------------------------------------------------------- procctl reaper tree

mod reap {
    use crate::personality::fbsd_reap::*;

    fn n(pid: u64, ppid: u64, reaper: bool) -> Node {
        Node { pid, ppid, reaper, zombie: false, stopped: false }
    }

    #[test]
    fn reaper_lists_and_subtrees() {
        // 1 init; 10 reaper; 11 child of 10 with 12 under it; 13 a nested reaper with 14
        let t = [n(1, 1, false), n(10, 1, true), n(11, 10, false), n(12, 11, false), n(13, 10, true), n(14, 13, false), n(20, 1, false)];
        assert_eq!(reaper_of(&t, 10, true), Some(10));
        assert_eq!(reaper_of(&t, 12, true), Some(10));
        assert_eq!(reaper_of(&t, 14, true), Some(13));
        assert_eq!(reaper_of(&t, 13, false), Some(10));
        assert_eq!(reaper_of(&t, 20, true), None, "init is no reaper here");
        let l: Vec<(u64, u64)> = reap_list(&t, 10).iter().map(|(x, s)| (x.pid, *s)).collect();
        assert_eq!(l, vec![(11, 11), (12, 11), (13, 13)], "14 belongs to the nested reaper");
        let d: Vec<u64> = descendants(&t, 10).iter().map(|(x, _)| x.pid).collect();
        assert_eq!(d, vec![11, 12, 13, 14], "kill reaches every descendant");
        assert!(descendants(&t, 20).is_empty());
    }
}

#[test]
fn ev_clear_read_on_a_growing_file_fires_on_each_append() {
    // tail -f: EVFILT_READ|EV_CLEAR on a file; data = size - offset, edge = size
    let mut k = KqCore::new();
    k.apply(&kev(3, filt::READ, ev::ADD | ev::CLEAR, 0, 0), &tgt_fd(5)).unwrap();
    let f = |size: u64, off: u64| Probe { active: size > off, data: (size - off) as i64, edge: size, ..Default::default() };
    assert_eq!(k.collect(8, 0, |_| f(26, 0))[0].data, 26);
    assert!(k.collect(8, 0, |_| f(26, 26)).is_empty(), "read to the end");
    // a shorter append than the first read: still an event
    assert_eq!(k.collect(8, 0, |_| f(40, 26))[0].data, 14);
    assert!(k.collect(8, 0, |_| f(40, 40)).is_empty());
    assert_eq!(k.collect(8, 0, |_| f(45, 40))[0].data, 5);
}

#[test]
fn ev_clear_read_with_an_edge_count_that_moves_on_reads() {
    // a server object whose readiness edge count grows on every change of its word
    let mut k = KqCore::new();
    k.apply(&kev(3, filt::READ, ev::ADD | ev::CLEAR, 0, 0), &tgt_fd(5)).unwrap();
    let p = |n: i64, edge: u64| Probe { active: n > 0, data: n, edge, ..Default::default() };
    assert_eq!(k.collect(8, 0, |_| p(2, 5)).len(), 1);
    assert!(k.collect(8, 0, |_| p(1, 6)).is_empty(), "a read");
    assert_eq!(k.collect(8, 0, |_| p(2, 7)).len(), 1, "an arrival");
}

#[test]
fn signal_knotes_report_ev_clear() {
    let mut k = KqCore::new();
    k.apply(&kev(30, filt::SIGNAL, ev::ADD, 0, 0), &Target { sig_count: 0, ..Default::default() }).unwrap();
    let e = k.collect(8, 0, |_| Probe { data: 1, ..Default::default() });
    assert_eq!(e[0].flags & ev::CLEAR, ev::CLEAR);
}

#[test]
fn fifo_hangup_rules() {
    use crate::fifo_rules::*;
    // a writer opened first, then the reader: when the writer closes, the reader sees HUP
    let wgen = 1;
    let r = rgen_at_open(wgen, 1);
    assert!(!sees_hup(1, wgen, Some(r)), "writer still there");
    assert!(sees_hup(0, wgen, Some(r)), "the writer it saw left");
    // the reader opened first, a writer came and went
    let r = rgen_at_open(0, 0);
    assert!(sees_hup(0, 1, Some(r)));
    // a new reader after the last writer left: no EOF
    let r = rgen_at_open(1, 0);
    assert!(!sees_hup(0, 1, Some(r)));
    // ... until a writer comes and goes again
    assert!(sees_hup(0, 2, Some(r)));
    // unknown end (after a restart): HUP as before
    assert!(sees_hup(0, 0, None));
}
