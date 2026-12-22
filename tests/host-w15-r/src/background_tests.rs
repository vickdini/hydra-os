//! wave25 GL: the full copy in the background (`Background` in zfs-server's `zfs/toram.rs`),
//! on the real ZFS code: the pool runs on the RAM disk over the stick from the start, the
//! session writes, deletes and commits while the blocks are copied and checked, the stick is
//! let go at the end and never written; a damaged block on the stick stops the copy and the
//! session goes on over the stick; a restarted server takes the copy up again; the session's
//! writes are never compared with the stick.

use super::*;
use crate::zfs::fsproto::*;

/// Runs the copy to its end in steps of `budget`, calling `between(step number)` between
/// them (the session's requests).
fn drive(s: &mut ZfsServer, bg: &mut Background, budget: u32, log: &mut Log, between: &mut dyn FnMut(&mut ZfsServer, u32, BgPhase)) -> Step {
    for i in 0..1_000_000u32 {
        match bg.step(s, budget, log) {
            Step::More => between(s, i, bg.phase),
            done => return done,
        }
    }
    panic!("the background copy never ended");
}

/// A stick as [`stick_with_files`] gives, with a larger file too (the copy then takes many
/// steps).
fn bigger_stick() -> (Stick, ZfsServer) {
    let (stick, mut s) = stick_with_files();
    file(&mut s, "/usr/lib/large", "lib.so", b"LARGE-LIBRARY", 3000);
    s.sync().unwrap();
    s.sync().unwrap();
    drop(s);
    let s = ZfsServer::on(stick.vdev());
    (stick, s)
}

#[test]
fn background_copy_with_the_session_writing_meanwhile() {
    let _g = lock();
    let (stick, mut s) = bigger_stick();
    let before: Vec<u8> = stick.bytes().to_vec();
    let ram = Ram::new();
    let mut log = Log::default();
    let mut bg = Background::start(&mut s, ram.disk(false), &mut log).unwrap();
    // The pool runs on the RAM disk at once, over the stick
    let d = s.dmu.spa.vdev.mem_disk().expect("on the RAM disk from the start");
    assert!(!d.is_full() && d.lower().is_some());
    assert_eq!(log.states, vec![TORAM_ST_COPYING]);
    // The session: new files, one rewritten, one deleted, commits, while the copy runs; and
    // a new file in each phase (its first and a later step)
    let mut phases: Vec<(BgPhase, u32)> = Vec::new();
    let mut writes: Vec<String> = Vec::new();
    let mut between = |s: &mut ZfsServer, i: u32, ph: BgPhase| {
        match i {
            0 => {
                file(s, "/home/live", "during.txt", b"WRITTEN-DURING-COPY", 30);
                s.sync().unwrap();
            }
            2 => {
                let d = dirs(s, "/usr/share/other");
                s.unlink(d, b"big.bin").unwrap();
                file(s, "/usr/share/other", "big.bin", b"REWRITTEN-BIG-FILE", 25);
                s.sync().unwrap();
                s.sync().unwrap();
            }
            5 => {
                file(s, "/tmp", "scratch", b"SCRATCH-THEN-GONE", 40);
                s.sync().unwrap();
                let t = dirs(s, "/tmp");
                s.unlink(t, b"scratch").unwrap();
                s.sync().unwrap();
                s.sync().unwrap();
            }
            _ => {}
        }
        let n = match phases.iter_mut().find(|(p, _)| *p == ph) {
            Some(e) => {
                e.1 += 1;
                e.1
            }
            None => {
                phases.push((ph, 0));
                0
            }
        };
        if n == 0 || n == 3 {
            let name = format!("{:?}-{}.txt", ph, n);
            file(s, "/home/live", &name, b"PHASE-WRITE", 3);
            s.sync().unwrap();
            writes.push(name);
        }
    };
    let st = match drive(&mut s, &mut bg, 1, &mut log, &mut between) {
        Step::Done(st) => st,
        other => panic!("{:?}", other),
    };
    let seen: Vec<BgPhase> = phases.iter().map(|p| p.0).collect();
    assert_eq!(seen, vec![BgPhase::Copy, BgPhase::Walk, BgPhase::ReadBack], "writes in every phase");
    assert_eq!(log.states, vec![TORAM_ST_COPYING, TORAM_ST_VERIFYING]);
    assert!(st.copied > 3000 && st.checked > 3000, "most blocks checked by their checksums: {:?}", st);
    assert!(bg.passes > 1, "the walk began again after the pool moved on");
    let d = s.dmu.spa.vdev.mem_disk().unwrap();
    assert!(d.is_full() && d.lower().is_none(), "the stick is let go");
    assert_eq!(d.held(), s.dmu.spa.allocated_blocks, "every block in use is in RAM");
    assert_eq!(stick.bytes(), &before[..], "the stick was never written");

    // The stick is pulled: everything reads from RAM, old files and the session's
    stick.bytes().fill(0);
    assert_eq!(read_all(&mut s, "/opt/hydra-install/image.zst").unwrap(), content(b"INSTALLER-BLOCK", 12));
    assert_eq!(read_all(&mut s, "/usr/lib/large/lib.so").unwrap(), content(b"LARGE-LIBRARY", 3000));
    assert_eq!(read_all(&mut s, "/usr/share/other/big.bin").unwrap(), content(b"REWRITTEN-BIG-FILE", 25));
    assert_eq!(read_all(&mut s, "/home/live/during.txt").unwrap(), content(b"WRITTEN-DURING-COPY", 30));
    for w in &writes {
        assert_eq!(read_all(&mut s, &format!("/home/live/{}", w)).unwrap(), content(b"PHASE-WRITE", 3), "{}", w);
    }
    assert!(read_all(&mut s, "/tmp/scratch").is_err());
    // ...and the session goes on writing into RAM
    file(&mut s, "/home/live", "after.txt", b"AFTER-THE-PULL", 4);
    s.sync().unwrap();
    assert_eq!(read_all(&mut s, "/home/live/after.txt").unwrap(), content(b"AFTER-THE-PULL", 4));
    assert!(stick.bytes().iter().all(|&b| b == 0));
}

#[test]
fn background_copy_in_big_steps_matches_a_quiet_pool() {
    let _g = lock();
    let (stick, mut s) = stick_with_files();
    let used = s.dmu.spa.allocated_blocks;
    let ram = Ram::new();
    let mut log = Log::default();
    let mut bg = Background::start(&mut s, ram.disk(false), &mut log).unwrap();
    let st = match drive(&mut s, &mut bg, 64, &mut log, &mut |_, _, _| {}) {
        Step::Done(st) => st,
        other => panic!("{:?}", other),
    };
    // Nothing written: every block in use copied once, and checked once (checksum or
    // read-back), nothing "moved"
    assert_eq!(st.copied, used, "{:?}", st);
    assert_eq!(st.checked + st.readback, used, "{:?}", st);
    assert_eq!(bg.moved, 0);
    assert!(log.progress > 0);
    stick.bytes().fill(0);
    assert_eq!(read_all(&mut s, "/usr/share/other/big.bin").unwrap(), content(b"OTHER-FILE-BLOCK", 20));
}

#[test]
fn background_copy_finds_a_damaged_block_and_goes_on_over_the_stick() {
    let _g = lock();
    let (stick, mut s) = stick_with_files();
    // A block of a file no one reads during the copy: damaged on the stick
    let b = stick.find(b"OTHER-FILE-BLOCK").unwrap();
    stick.bytes()[b * 4096 + 100] ^= 0xFF;
    let ram = Ram::new();
    let mut log = Log::default();
    let mut bg = Background::start(&mut s, ram.disk(false), &mut log).unwrap();
    // (the session writes before the first step)
    file(&mut s, "/home/live", "kept.txt", b"KEPT-IN-RAM", 5);
    s.sync().unwrap();
    let mut between = |_: &mut ZfsServer, _: u32, _: BgPhase| {};
    match drive(&mut s, &mut bg, 4, &mut log, &mut between) {
        Step::Failed(e) => {
            assert!(matches!(e, BgError::Bad(_)), "{:?}", e);
            assert!(e.text().contains("checksum") || e.text().contains("differs"), "{:?}", e)
        }
        other => panic!("the damaged block was not found: {:?}", other),
    }
    let held = s.dmu.spa.vdev.mem_disk().unwrap().held();
    let forgot = give_up_background(&mut s, true);
    let d = s.dmu.spa.vdev.mem_disk().unwrap();
    assert!(forgot > 0 && d.held() == held - forgot, "the copied blocks are forgotten");
    assert!(!d.is_full() && d.lower().is_some(), "the stick stays below");
    // The session's write is still there (in RAM), the rest reads from the stick
    assert_eq!(read_all(&mut s, "/home/live/kept.txt").unwrap(), content(b"KEPT-IN-RAM", 5));
    assert_eq!(read_all(&mut s, "/opt/hydra-install/image.zst").unwrap(), content(b"INSTALLER-BLOCK", 12));
    stick.bytes()[b * 4096 + 100] ^= 0xFF;
    assert_eq!(read_all(&mut s, "/usr/share/other/big.bin").unwrap(), content(b"OTHER-FILE-BLOCK", 20));
}

#[test]
fn background_copy_is_taken_up_again_after_a_restart() {
    let _g = lock();
    let (stick, mut s) = stick_with_files();
    let ram = Ram::new();
    let mut log = Log::default();
    let mut bg = Background::start(&mut s, ram.disk(false), &mut log).unwrap();
    for _ in 0..3 {
        assert!(matches!(bg.step(&mut s, 1, &mut log), Step::More));
    }
    file(&mut s, "/home/live", "before-restart.txt", b"BEFORE-RESTART", 6);
    s.sync().unwrap();
    s.sync().unwrap();
    drop(bg);
    drop(s);
    // The restarted server: the RAM disk over the stick again (the written flags kept)
    let mut d = ram.resume(false).unwrap();
    d.set_lower(Some(Box::new(stick.vdev())));
    let written = (0..BLOCKS).filter(|&b| d.was_written(b)).count();
    assert!(written > 0, "the session's writes are marked in the table");
    let mut s = ZfsServer::on(Vdev::mem(d));
    let mut log = Log::default();
    let mut bg = Background::attach(&mut s, &mut log);
    match drive(&mut s, &mut bg, 8, &mut log, &mut |_, _, _| {}) {
        Step::Done(_) => {}
        other => panic!("{:?}", other),
    }
    stick.bytes().fill(0);
    assert_eq!(read_all(&mut s, "/home/live/before-restart.txt").unwrap(), content(b"BEFORE-RESTART", 6));
    assert_eq!(read_all(&mut s, "/usr/share/other/big.bin").unwrap(), content(b"OTHER-FILE-BLOCK", 20));
}

#[test]
fn written_blocks_stay_marked_and_copies_never_overwrite_them() {
    let _g = lock();
    let stick = Stick::new();
    stick.bytes()[10 * 4096..12 * 4096].fill(0x11);
    let ram = Ram::new();
    let mut d = ram.disk(false);
    d.set_lower(Some(Box::new(stick.vdev())));
    d.write(11, &[0x22u8; 4096]).unwrap();
    let mut buf = vec![0u8; 4 * 4096];
    // The copy of 10..12 takes block 10 from the stick, keeps the session's block 11
    assert_eq!(d.copy_from_lower(10, 2, &mut buf).unwrap(), 1);
    let mut b = vec![0u8; 2 * 4096];
    d.read(10, &mut b).unwrap();
    assert!(b[..4096].iter().all(|&x| x == 0x11) && b[4096..].iter().all(|&x| x == 0x22));
    assert!(!d.was_written(10) && d.was_written(11));
    // Freed: the slot goes back, the mark stays (a check never compares it with the stick)
    d.discard(11);
    assert!(!d.holds(11) && d.was_written(11));
    d.copy_from_lower(11, 1, &mut buf).unwrap();
    assert!(d.holds(11) && d.was_written(11));
    // The reserve of a background copy is kept from the session's writes
    let room = d.room();
    d.set_reserve(5);
    assert_eq!(d.room(), room - 5);
    // A given-up copy forgets the copied blocks only
    d.set_reserve(0);
    assert_eq!(d.drop_clean(), 1);
    assert!(!d.holds(10) && d.holds(11));
    // Full: the stick is let go
    d.set_full();
    assert!(d.is_full() && d.lower().is_none());
    // Resumed: the marks are read back with the slots
    drop(d);
    let r = ram.resume(false).unwrap();
    assert!(r.holds(11) && r.was_written(11) && !r.holds(10));
}



#[test]
fn kernel_follows_a_copy_behind_the_desktop() {
    let _g = lock();
    use crate::fs::toram::*;
    let mut p = page(TORAM_ST_COPYING, TORAM_MODE_FULL, 1, "Copying Hydra into memory: 1 of 9", "14000 MiB of RAM");
    p[TS_BACKGROUND..TS_BACKGROUND + 8].copy_from_slice(&1u64.to_le_bytes());
    *TEST_PAGE.lock() = Some(p.clone());
    // zfs-server registered while copying: the fixed line, not the moving one
    assert_eq!(after_start().as_deref(), Some(BACKGROUND_LINE));
    assert!(!runs_from_ram(), "not yet");
    let f = String::from_utf8(run_file().unwrap()).unwrap();
    assert!(f.contains("background=1\n") && f.contains("state=copying\n") && f.contains("stick_removable=0\n"), "{}", f);
    // The copy ends: the next look sees it
    let mut done = page(TORAM_ST_ACTIVE, TORAM_MODE_FULL, 9, "Hydra runs from memory: you can remove the USB stick", "14000 MiB of RAM");
    done[TS_BACKGROUND..TS_BACKGROUND + 8].copy_from_slice(&1u64.to_le_bytes());
    done[TS_DONE_MS..TS_DONE_MS + 8].copy_from_slice(&95_000u64.to_le_bytes());
    *TEST_PAGE.lock() = Some(done.clone());
    assert!(runs_from_ram());
    let f = String::from_utf8(run_file().unwrap()).unwrap();
    assert!(f.contains("stick_removable=1\n") && f.contains("done_ms=95000\n"), "{}", f);
    let line = background_outcome(&status().unwrap()).unwrap();
    assert!(line.contains("can be removed") && line.contains("95000 ms"), "{}", line);
    // Given up: partial, the stick stays
    *TEST_PAGE.lock() = Some(p);
    after_start();
    let mut part = page(TORAM_ST_ACTIVE, TORAM_MODE_PARTIAL, 10, "The copy into memory did not work: keep the USB stick in", "block 5 differs");
    part[TS_BACKGROUND..TS_BACKGROUND + 8].copy_from_slice(&1u64.to_le_bytes());
    *TEST_PAGE.lock() = Some(part);
    assert!(!runs_from_ram());
    let st = status().unwrap();
    assert_eq!((st.mode_name(), st.stick_removable()), ("partial", false));
    assert!(background_outcome(&st).unwrap().contains("must stay in"));
    *TEST_PAGE.lock() = None;
}

#[test]
fn kernel_word_for_a_copy_before_the_desktop() {
    let w = crate::fs::toram::zfs_words(true, b"toram=full toram_wait", 16000);
    assert_eq!(w, vec!["toram=full", "ram_mib=16000", "toram_wait=1"]);
    assert_eq!(crate::fs::toram::zfs_words(true, b"", 16000).len(), 2, "background by default");
}

// ---- wave25 GL review 1 ----

/// The blocks in use held in RAM, of those in use.
fn copied_share(s: &ZfsServer) -> (u64, u64) {
    let d = s.dmu.spa.vdev.mem_disk().unwrap();
    let used = s.dmu.spa.allocated_blocks;
    ((0..BLOCKS).filter(|&b| s.dmu.spa.block_used(b) && d.holds(b)).count() as u64, used)
}

fn put_stick(s: &mut ZfsServer, v: Vdev) {
    s.dmu.spa.vdev.mem_disk_mut().unwrap().set_lower(Some(Box::new(v)));
}

#[test]
fn stick_pulled_at_ninety_percent_keeps_ram_and_the_copy_goes_on_when_it_is_back() {
    let _g = lock();
    let (stick, mut s) = bigger_stick();
    let ram = Ram::new();
    let mut log = Log::default();
    let mut bg = Background::start(&mut s, ram.disk(false), &mut log).unwrap();
    // To about 90 % of the copy
    loop {
        assert!(matches!(bg.step(&mut s, 1, &mut log), Step::More));
        let (held, used) = copied_share(&s);
        if held * 10 >= used * 9 {
            break;
        }
    }
    assert_eq!(bg.phase, BgPhase::Copy);
    let held = s.dmu.spa.vdev.mem_disk().unwrap().held();
    // Pulled: the stick answers nothing
    put_stick(&mut s, unsafe { Vdev::ram_at(stick.0, 0) });
    for _ in 0..3 {
        match bg.step(&mut s, 8, &mut log) {
            Step::Stalled(BgError::Gone(_)) => {}
            other => panic!("a pulled stick stalls the copy: {:?}", other),
        }
    }
    let d = s.dmu.spa.vdev.mem_disk().unwrap();
    assert_eq!(d.held(), held, "nothing in RAM is forgotten");
    assert!(d.lower_failed() && !d.is_full());
    assert_eq!(log.states, vec![TORAM_ST_COPYING], "still copying");
    // What is in RAM still reads (the installer's image was copied first: low blocks)
    assert_eq!(read_all(&mut s, "/opt/hydra-install/image.zst").unwrap(), content(b"INSTALLER-BLOCK", 12));
    // The session writes meanwhile
    file(&mut s, "/home/live", "while-gone.txt", b"WHILE-THE-STICK-WAS-OUT", 3);
    s.sync().unwrap();
    // Put back (the same stick): the copy goes on to its end
    put_stick(&mut s, stick.vdev());
    match drive(&mut s, &mut bg, 8, &mut log, &mut |_, _, _| {}) {
        Step::Done(_) => {}
        other => panic!("{:?}", other),
    }
    let d = s.dmu.spa.vdev.mem_disk().unwrap();
    assert!(d.is_full() && d.lower().is_none());
    stick.bytes().fill(0);
    assert_eq!(read_all(&mut s, "/usr/lib/large/lib.so").unwrap(), content(b"LARGE-LIBRARY", 3000));
    assert_eq!(read_all(&mut s, "/home/live/while-gone.txt").unwrap(), content(b"WHILE-THE-STICK-WAS-OUT", 3));
}

#[test]
fn stick_pulled_during_the_check_resumes_the_walk() {
    let _g = lock();
    let (stick, mut s) = bigger_stick();
    let ram = Ram::new();
    let mut log = Log::default();
    let mut bg = Background::start(&mut s, ram.disk(false), &mut log).unwrap();
    while bg.phase == BgPhase::Copy {
        assert!(matches!(bg.step(&mut s, 1, &mut log), Step::More));
    }
    // Blocks freed and written anew: the walk will have to copy some late
    let d = dirs(&mut s, "/usr/share/other");
    s.unlink(d, b"big.bin").unwrap();
    file(&mut s, "/usr/share/other", "big.bin", b"REWRITTEN-BIG-FILE", 25);
    s.sync().unwrap();
    put_stick(&mut s, unsafe { Vdev::ram_at(stick.0, 0) });
    let mut stalled = 0;
    for _ in 0..20 {
        match bg.step(&mut s, 4, &mut log) {
            Step::Stalled(BgError::Gone(_)) => stalled += 1,
            Step::More => {}
            other => panic!("{:?}", other),
        }
    }
    assert!(stalled > 0, "the check needs the stick (read back)");
    put_stick(&mut s, stick.vdev());
    match drive(&mut s, &mut bg, 8, &mut log, &mut |_, _, _| {}) {
        Step::Done(_) => {}
        other => panic!("{:?}", other),
    }
    stick.bytes().fill(0);
    assert_eq!(read_all(&mut s, "/usr/share/other/big.bin").unwrap(), content(b"REWRITTEN-BIG-FILE", 25));
    assert_eq!(read_all(&mut s, "/usr/lib/large/lib.so").unwrap(), content(b"LARGE-LIBRARY", 3000));
}

#[test]
fn a_stick_that_answers_but_fails_reads_is_tried_again_then_given_up_keeping_ram() {
    let _g = lock();
    let (stick, mut s) = bigger_stick();
    let ram = Ram::new();
    let mut log = Log::default();
    let mut bg = Background::start(&mut s, ram.disk(false), &mut log).unwrap();
    for _ in 0..3 {
        assert!(matches!(bg.step(&mut s, 1, &mut log), Step::More));
    }
    // A stick whose later half cannot be read (its first block still answers)
    put_stick(&mut s, unsafe { Vdev::ram_at(stick.0, 64) });
    let mut stalls = 0;
    let e = loop {
        match bg.step(&mut s, 8, &mut log) {
            Step::Stalled(BgError::Read(_)) => stalls += 1,
            Step::Failed(e) => break e,
            Step::More => {}
            other => panic!("{:?}", other),
        }
    };
    assert!(matches!(e, BgError::Read(_)), "{:?}", e);
    assert_eq!(stalls, READ_STALLS - 1, "tried again before giving up");
    let held = s.dmu.spa.vdev.mem_disk().unwrap().held();
    assert_eq!(give_up_background(&mut s, false), 0, "a read error forgets nothing");
    let d = s.dmu.spa.vdev.mem_disk().unwrap();
    assert_eq!(d.held(), held);
    assert!(!d.lower_failed(), "the stick answers: not taken as pulled");
    // Whole again: everything reads (RAM or stick)
    put_stick(&mut s, stick.vdev());
    assert_eq!(read_all(&mut s, "/usr/lib/large/lib.so").unwrap(), content(b"LARGE-LIBRARY", 3000));
}

#[test]
fn clean_blocks_kept_after_a_give_up_make_room_for_writes_only_when_needed() {
    let _g = lock();
    let stick = Stick::new();
    for b in 0..8usize {
        stick.bytes()[b * 4096..(b + 1) * 4096].fill(b as u8 + 1);
    }
    let ram = Ram::new();
    let mut d = ram.disk(false);
    d.set_lower(Some(Box::new(stick.vdev())));
    d.set_limit(6);
    let mut buf = vec![0u8; 8 * 4096];
    assert_eq!(d.copy_from_lower(0, 4, &mut buf).unwrap(), 4);
    d.write(20, &[0xAA; 4096]).unwrap();
    d.write(21, &[0xBB; 4096]).unwrap();
    // Full: without keep_clean a write fails
    assert_eq!(d.room(), 0);
    assert_eq!(d.write(22, &[0xCC; 4096]), Err(RAM_FULL));
    d.keep_clean();
    assert_eq!(d.room(), 4, "the clean blocks count as room");
    // A write takes a clean block's slot; that block reads from the stick again
    d.write(22, &[0xCC; 4096]).unwrap();
    assert_eq!(d.room(), 3);
    assert_eq!(d.held(), 6);
    let mut b = vec![0u8; 4096];
    for blk in 0..4u64 {
        d.read(blk, &mut b).unwrap();
        assert!(b.iter().all(|&x| x == blk as u8 + 1), "block {}", blk);
    }
    // Writes over a clean block make it written (no longer counted as room)
    let before = d.room();
    let clean_one = (0..4u64).find(|&x| d.holds(x)).unwrap();
    d.write(clean_one, &[0xDD; 4096]).unwrap();
    assert_eq!(d.room(), before - 1);
    // The session's writes are never given up
    for k in 0..3u64 {
        let _ = d.write(30 + k, &[0xEE; 4096]);
    }
    for (blk, v) in [(20u64, 0xAAu8), (21, 0xBB), (22, 0xCC), (clean_one, 0xDD)] {
        d.read(blk, &mut b).unwrap();
        assert!(b.iter().all(|&x| x == v), "block {}", blk);
    }
    assert_eq!(d.write(40, &[1; 4096]), Err(RAM_FULL), "no clean block left");
}

#[test]
fn a_pulled_stick_fails_fast_in_the_copy() {
    let _g = lock();
    // (review 2: a stick with a pool, so it is known again when back)
    let (stick, _s) = stick_with_files();
    let ram = Ram::new();
    let mut d = ram.disk(false);
    d.set_lower(Some(Box::new(unsafe { Vdev::ram_at(stick.0, 0) })));
    let mut buf = vec![0u8; 4096];
    match d.copy_from_lower(5, 1, &mut buf) {
        Err(BgError::Gone(_)) => {}
        other => panic!("{:?}", other),
    }
    assert!(d.lower_failed(), "latched: later reads fail at once");
    // Back: the copy reads again
    d.set_lower(Some(Box::new(stick.vdev())));
    assert_eq!(d.copy_from_lower(5, 1, &mut buf).unwrap(), 1);
    assert!(!d.lower_failed());
}

#[test]
fn kernel_says_when_the_stick_must_go_back() {
    let _g = lock();
    use crate::fs::toram::*;
    let mut p = page(TORAM_ST_COPYING, TORAM_MODE_FULL, 1, "Put the USB stick back: Hydra is not yet wholly in memory", "14000 MiB of RAM");
    p[TS_BACKGROUND..TS_BACKGROUND + 8].copy_from_slice(&1u64.to_le_bytes());
    p[TS_STICK_GONE..TS_STICK_GONE + 8].copy_from_slice(&1u64.to_le_bytes());
    *TEST_PAGE.lock() = Some(p);
    let st = status().unwrap();
    assert!(st.stick_gone && !st.stick_removable());
    let f = String::from_utf8(run_file().unwrap()).unwrap();
    assert!(f.contains("stick_gone=1\n") && f.contains("state=copying\n") && f.contains("line=Put the USB stick back"), "{}", f);
    *TEST_PAGE.lock() = None;
}

#[test]
fn install_mode_line_says_the_stick_stays_until_the_last_page() {
    let l = line(TORAM_ST_ACTIVE, Mode::Install, 0, 0);
    assert!(l.contains("must stay in until the installer's last page"), "{}", l);
}

#[test]
fn another_disk_in_place_of_the_pulled_stick_is_not_read() {
    let _g = lock();
    let (stick, mut s) = bigger_stick();
    let ram = Ram::new();
    let mut log = Log::default();
    let mut bg = Background::start(&mut s, ram.disk(false), &mut log).unwrap();
    for _ in 0..4 {
        assert!(matches!(bg.step(&mut s, 1, &mut log), Step::More));
    }
    put_stick(&mut s, unsafe { Vdev::ram_at(stick.0, 0) });
    assert!(matches!(bg.step(&mut s, 4, &mut log), Step::Stalled(BgError::Gone(_))));
    // Another stick answers where the pool's was: the copy keeps waiting, reads stay refused
    let other = Stick::new();
    other.bytes()[..4096].fill(0x5A);
    put_stick(&mut s, other.vdev());
    let held = s.dmu.spa.vdev.mem_disk().unwrap().held();
    for _ in 0..3 {
        match bg.step(&mut s, 4, &mut log) {
            Step::Stalled(BgError::Gone(e)) => assert!(e.contains("not this USB stick"), "{}", e),
            other => panic!("{:?}", other),
        }
    }
    let d = s.dmu.spa.vdev.mem_disk().unwrap();
    assert_eq!(d.held(), held, "nothing copied from the other disk");
    assert!(d.lower_failed());
    // The right stick: on to the end
    put_stick(&mut s, stick.vdev());
    match drive(&mut s, &mut bg, 8, &mut log, &mut |_, _, _| {}) {
        Step::Done(_) => {}
        other => panic!("{:?}", other),
    }
    stick.bytes().fill(0);
    assert_eq!(read_all(&mut s, "/usr/lib/large/lib.so").unwrap(), content(b"LARGE-LIBRARY", 3000));
}

// ---- wave25 GL review 2 ----

/// A copy of the stick that was booted since: the same label, a newer uberblock in its ring.
fn used_copy_of(stick: &Stick) -> Stick {
    let other = Stick::new();
    other.bytes().copy_from_slice(stick.bytes());
    other.bytes()[4096 + 64] ^= 0xFF;
    assert_eq!(other.bytes()[..4096], stick.bytes()[..4096], "the same label");
    other
}

/// A block in use that is not in RAM yet.
fn not_in_ram(s: &ZfsServer) -> u64 {
    let d = s.dmu.spa.vdev.mem_disk().unwrap();
    (0..BLOCKS).find(|&b| s.dmu.spa.block_used(b) && !d.holds(b)).unwrap()
}

#[test]
fn a_stick_with_the_same_label_but_other_uberblocks_is_not_taken_back() {
    let _g = lock();
    let (stick, mut s) = bigger_stick();
    let ram = Ram::new();
    let mut log = Log::default();
    let mut bg = Background::start(&mut s, ram.disk(false), &mut log).unwrap();
    for _ in 0..4 {
        assert!(matches!(bg.step(&mut s, 1, &mut log), Step::More));
    }
    put_stick(&mut s, unsafe { Vdev::ram_at(stick.0, 0) });
    assert!(matches!(bg.step(&mut s, 4, &mut log), Step::Stalled(BgError::Gone(_))));
    let held = s.dmu.spa.vdev.mem_disk().unwrap().held();
    let missing = not_in_ram(&s);
    // A blank disk (no label) and a used copy of the stick: neither is read
    for other in [Stick::new(), used_copy_of(&stick)] {
        put_stick(&mut s, other.vdev());
        for _ in 0..3 {
            match bg.step(&mut s, 4, &mut log) {
                Step::Stalled(BgError::Gone(e)) => assert!(e.contains("not this USB stick") || e.contains("does not answer"), "{}", e),
                other => panic!("{:?}", other),
            }
        }
        // The session's reads of blocks not in RAM stay refused, past the rechecks too
        let d = s.dmu.spa.vdev.mem_disk().unwrap();
        let mut b = vec![0u8; 4096];
        for _ in 0..2 * LOWER_RECHECK + 2 {
            assert!(d.read(missing, &mut b).is_err());
        }
        assert!(d.lower_failed());
        assert_eq!(d.held(), held, "nothing copied from the other disk");
    }
    // The pool's own stick: taken back by the session's reads and the copy
    put_stick(&mut s, stick.vdev());
    {
        let d = s.dmu.spa.vdev.mem_disk().unwrap();
        let mut b = vec![0u8; 4096];
        let ok = (0..LOWER_RECHECK + 1).filter(|_| d.read(missing, &mut b).is_ok()).count();
        assert!(ok > 0 && !d.lower_failed(), "the pool's stick is read again");
    }
    match drive(&mut s, &mut bg, 8, &mut log, &mut |_, _, _| {}) {
        Step::Done(_) => {}
        other => panic!("{:?}", other),
    }
    stick.bytes().fill(0);
    assert_eq!(read_all(&mut s, "/usr/lib/large/lib.so").unwrap(), content(b"LARGE-LIBRARY", 3000));
}

#[test]
fn a_stick_swapped_during_the_wait_after_a_failed_read_is_caught() {
    let _g = lock();
    let (stick, mut s) = bigger_stick();
    let ram = Ram::new();
    let mut log = Log::default();
    let mut bg = Background::start(&mut s, ram.disk(false), &mut log).unwrap();
    for _ in 0..3 {
        assert!(matches!(bg.step(&mut s, 1, &mut log), Step::More));
    }
    // A read fails (the stick answers): the copy waits before it tries again ...
    put_stick(&mut s, unsafe { Vdev::ram_at(stick.0, 64) });
    loop {
        match bg.step(&mut s, 8, &mut log) {
            Step::Stalled(BgError::Read(_)) => break,
            Step::More => {}
            other => panic!("{:?}", other),
        }
    }
    assert!(!s.dmu.spa.vdev.mem_disk().unwrap().lower_failed(), "not taken as pulled");
    // ... and meanwhile the stick is swapped for a used copy (no read failed in between)
    let other = used_copy_of(&stick);
    put_stick(&mut s, other.vdev());
    let held = s.dmu.spa.vdev.mem_disk().unwrap().held();
    match bg.step(&mut s, 8, &mut log) {
        Step::Stalled(BgError::Gone(e)) => assert!(e.contains("not this USB stick"), "{}", e),
        other => panic!("the swap is caught at the next step: {:?}", other),
    }
    let d = s.dmu.spa.vdev.mem_disk().unwrap();
    assert!(d.lower_failed());
    assert_eq!(d.held(), held);
    // Also without a stall: the stick is asked again every VERIFY_EVERY_MS
    put_stick(&mut s, stick.vdev());
    assert!(matches!(bg.step(&mut s, 1, &mut log), Step::More));
    put_stick(&mut s, other.vdev());
    log.clock += VERIFY_EVERY_MS;
    assert!(matches!(bg.step(&mut s, 1, &mut log), Step::Stalled(BgError::Gone(_))));
    put_stick(&mut s, stick.vdev());
    match drive(&mut s, &mut bg, 8, &mut log, &mut |_, _, _| {}) {
        Step::Done(_) => {}
        other => panic!("{:?}", other),
    }
    stick.bytes().fill(0);
    assert_eq!(read_all(&mut s, "/usr/lib/large/lib.so").unwrap(), content(b"LARGE-LIBRARY", 3000));
}

#[test]
fn a_block_given_up_for_a_write_reads_right_from_the_stick() {
    let _g = lock();
    let (stick, mut s) = bigger_stick();
    let ram = Ram::new();
    let mut log = Log::default();
    let mut bg = Background::start(&mut s, ram.disk(false), &mut log).unwrap();
    loop {
        assert!(matches!(bg.step(&mut s, 1, &mut log), Step::More));
        let (held, used) = copied_share(&s);
        if held * 10 >= used * 7 {
            break;
        }
    }
    drop(bg);
    // Given up over a stick that answers: the copied blocks stay, clean; no room beyond them
    assert_eq!(give_up_background(&mut s, false), 0);
    let before: Vec<u64> = {
        let d = s.dmu.spa.vdev.mem_disk_mut().unwrap();
        let held = d.held();
        d.set_limit(held);
        (0..BLOCKS).filter(|&b| d.holds(b)).collect()
    };
    // The session writes: its blocks take clean blocks' slots
    file(&mut s, "/home/live", "evicts.bin", b"WRITTEN-OVER-CLEAN-SLOTS", 40);
    s.sync().unwrap();
    let d = s.dmu.spa.vdev.mem_disk().unwrap();
    let evicted = before.iter().filter(|&&b| !d.holds(b)).count();
    assert!(evicted >= 40, "clean blocks given up: {}", evicted);
    // Every file reads as it was (the given-up blocks from the stick)
    assert_eq!(read_all(&mut s, "/usr/lib/large/lib.so").unwrap(), content(b"LARGE-LIBRARY", 3000));
    assert_eq!(read_all(&mut s, "/opt/hydra-install/image.zst").unwrap(), content(b"INSTALLER-BLOCK", 12));
    assert_eq!(read_all(&mut s, "/home/live/evicts.bin").unwrap(), content(b"WRITTEN-OVER-CLEAN-SLOTS", 40));
    let _ = stick;
}
