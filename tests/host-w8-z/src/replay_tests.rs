//! The intent log end to end on the real ZFS code: requests as the main loop serves them
//! (`durable::before`, `serve`, `durable::after`), a simulated kill (the server's memory
//! goes, the RAM disk and the kept log stay), a re-import and the replay.

use crate::durable;
use crate::zfs::fsproto::*;
use crate::zfs::server::{ZfsServer, ZFS_SERVER};
use crate::zfs::spa::Vdev;
use crate::zil;
use std::collections::BTreeMap;
use std::sync::Mutex;

/// The server's statics are global: one test at a time.
static SERIAL: Mutex<()> = Mutex::new(());

const POOL_BYTES: usize = 64 * 1024 * 1024;

/// Page-aligned zeroed memory that lives for the test run.
fn leak_zeroed(bytes: usize) -> *mut u8 {
    let l = std::alloc::Layout::from_size_align(bytes, 4096).unwrap();
    let p = unsafe { std::alloc::alloc_zeroed(l) };
    assert!(!p.is_null());
    p
}

/// A machine: the pool's RAM disk and the kept log object (both survive a kill).
struct Machine {
    disk: *mut u8,
    log: *mut u8,
    /// The kept object exists (an instance made it before).
    log_made: bool,
    /// With an intent log (false: the server as it was before wave 8).
    with_log: bool,
}

impl Machine {
    fn new() -> Self {
        Self { disk: leak_zeroed(POOL_BYTES), log: leak_zeroed(durable::LOG_BYTES), log_made: false, with_log: true }
    }

    /// Starts a server instance: import (or create), then the log's replay.
    fn start(&mut self) -> durable::Recovered {
        let vdev = unsafe { Vdev::ram_at(self.disk, (POOL_BYTES / 4096) as u64) };
        *ZFS_SERVER.lock() = Some(ZfsServer::on(vdev));
        if !self.with_log {
            return durable::Recovered::default();
        }
        let existed = self.log_made;
        self.log_made = true;
        let buf = unsafe { std::slice::from_raw_parts_mut(self.log, durable::LOG_BYTES) };
        durable::recover(buf, existed)
    }

    /// The process dies: everything in its memory goes.
    fn kill(&mut self) {
        durable::detach();
        *ZFS_SERVER.lock() = None;
    }

    fn log_bytes(&self) -> &'static mut [u8] {
        unsafe { std::slice::from_raw_parts_mut(self.log, durable::LOG_BYTES) }
    }

    fn disk_bytes(&self) -> &'static mut [u8] {
        unsafe { std::slice::from_raw_parts_mut(self.disk, POOL_BYTES) }
    }
}

/// One request as the main loop serves it; returns `(status, value, reply)`.
fn req(op: u32, params: impl FnOnce(&mut Writer)) -> (i64, u64, Vec<u8>) {
    let mut buf = vec![0u8; EVENT_OFFSET];
    let len = {
        let mut w = Writer::new(&mut buf);
        params(&mut w);
        w.len()
    };
    let r = buf[..len].to_vec();
    let mut out = vec![0u8; EVENT_OFFSET];
    crate::compat::linux::inotify::take();
    let before = durable::before(crate::arch::rtc::real());
    let (status, value, n) = crate::serve::serve(op, &r, &mut out);
    durable::after(before, op, &r, status, value);
    crate::compat::linux::inotify::take();
    (status, value, out[..n].to_vec())
}

fn root() -> u64 {
    req(FS_ROOT, |_| {}).1
}

fn ok(r: (i64, u64, Vec<u8>)) -> u64 {
    assert!(r.0 >= 0, "request failed: {}", r.0);
    r.1
}

fn mkdir(dir: u64, name: &str) -> u64 {
    ok(req(FS_MKDIR, |w| {
        w.u64(dir);
        w.bytes(name.as_bytes());
        w.u64(0o755);
        w.u64(1000);
        w.u64(1000);
    }))
}

fn create(dir: u64, name: &str) -> u64 {
    ok(req(FS_CREATE, |w| {
        w.u64(dir);
        w.bytes(name.as_bytes());
        w.u64(0o644);
        w.u64(1000);
        w.u64(1000);
    }))
}

fn write(ino: u64, off: u64, data: &[u8]) {
    // (as the kernel sends them: at most MAX_IO bytes per request)
    for (i, part) in data.chunks(MAX_IO).enumerate() {
        let n = ok(req(FS_WRITE, |w| {
            w.u64(ino);
            w.u64(off + (i * MAX_IO) as u64);
            w.bytes(part);
            w.u64(0);
        }));
        assert_eq!(n as usize, part.len());
    }
}

fn lookup(dir: u64, name: &str) -> Result<u64, i64> {
    let r = req(FS_LOOKUP, |w| {
        w.u64(dir);
        w.bytes(name.as_bytes());
    });
    if r.0 < 0 {
        Err(r.0)
    } else {
        Ok(r.1)
    }
}

fn unlink(dir: u64, name: &str) {
    ok(req(FS_UNLINK, |w| {
        w.u64(dir);
        w.bytes(name.as_bytes());
    }));
}

fn rename(sdir: u64, sname: &str, ddir: u64, dname: &str) {
    ok(req(FS_RENAME, |w| {
        w.u64(sdir);
        w.bytes(sname.as_bytes());
        w.u64(ddir);
        w.bytes(dname.as_bytes());
    }));
}

fn getattr(ino: u64) -> Option<Attr> {
    let r = req(FS_GETATTR, |w| {
        w.u64(ino);
    });
    (r.0 >= 0).then(|| Reader::new(&r.2).attr())
}

fn read_all(ino: u64) -> Vec<u8> {
    let size = getattr(ino).unwrap().size;
    let mut out = Vec::new();
    while (out.len() as u64) < size {
        let off = out.len() as u64;
        let r = req(FS_READ, |w| {
            w.u64(ino);
            w.u64(off);
            w.u64(MAX_IO as u64);
        });
        assert!(r.0 >= 0 && r.1 > 0);
        out.extend_from_slice(&r.2);
    }
    out
}

fn sync() {
    ok(req(FS_SYNC, |_| {}));
}

fn txg() -> u64 {
    ZFS_SERVER.lock().as_ref().unwrap().dmu.ub.txg
}

/// Every name under `dir`, recursively: path -> (ino, mode, nlink, size, data or link
/// target, mtime, ctime).
type Tree = BTreeMap<String, (u64, u32, u32, u64, Vec<u8>, (i64, u32), (i64, u32))>;

fn tree(dir: u64, prefix: &str, out: &mut Tree) {
    let mut cookie = 0;
    loop {
        let r = req(FS_READDIR, |w| {
            w.u64(dir);
            w.u64(cookie);
            w.u64(64);
        });
        assert!(r.0 >= 0);
        if r.1 == 0 {
            break;
        }
        let mut rd = Reader::new(&r.2);
        for _ in 0..r.1 {
            let e = rd.entry();
            cookie = e.next_cookie;
            let name = String::from_utf8(e.name.clone()).unwrap();
            if name == "." || name == ".." {
                continue;
            }
            let path = format!("{}/{}", prefix, name);
            let a = getattr(e.ino).unwrap();
            let content = if a.is_dir() {
                Vec::new()
            } else if a.mode & 0o170000 == 0o120000 {
                req(FS_READLINK, |w| {
                    w.u64(e.ino);
                })
                .2
            } else {
                read_all(e.ino)
            };
            out.insert(path.clone(), (e.ino, a.mode, a.nlink, a.size, content, a.mtime, a.ctime));
            if a.is_dir() {
                tree(e.ino, &path, out);
            }
        }
    }
}

fn whole_tree() -> Tree {
    let mut t = Tree::new();
    tree(root(), "", &mut t);
    t
}

/// The same tree without the times (for runs on different clocks).
fn shape(t: &Tree) -> BTreeMap<String, (u64, u32, u32, u64, Vec<u8>)> {
    t.iter().map(|(k, v)| (k.clone(), (v.0, v.1, v.2, v.3, v.4.clone()))).collect()
}

fn pattern(seed: u64, n: usize) -> Vec<u8> {
    (0..n).map(|i| (i as u64 * 31 + seed * 7 + (i as u64 >> 9)) as u8).collect()
}

/// A fresh machine with a pool (created and committed) and the log started.
fn fresh() -> Machine {
    let mut m = Machine::new();
    let r = m.start();
    assert!(!r.matched);
    m
}

/// A workload of every kind of change; returns the inode numbers it made.
fn workload(tag: u64) -> Vec<u64> {
    let r = root();
    let d = mkdir(r, &format!("w{}", tag));
    let sub = mkdir(d, "sub");
    let f = create(d, "file");
    write(f, 0, &pattern(tag, 10_000));
    write(f, 5_000, b"overwritten in the middle");
    let g = create(sub, "g");
    write(g, 0, &pattern(tag + 1, 200_000));
    ok(req(FS_SYMLINK, |w| {
        w.u64(d);
        w.bytes(b"link");
        w.bytes(b"file");
        w.u64(1000);
        w.u64(1000);
    }));
    ok(req(FS_LINK, |w| {
        w.u64(f);
        w.u64(sub);
        w.bytes(b"hard");
    }));
    let h = create(d, "gone");
    unlink(d, "gone");
    rename(sub, "g", d, "g2");
    ok(req(FS_SETATTR, |w| {
        w.u64(f);
        w.setattr(&SetAttr { mode: Some(0o600), ..SetAttr::default() });
    }));
    ok(req(FS_SETATTR, |w| {
        w.u64(g);
        w.setattr(&SetAttr { size: Some(70_000), ..SetAttr::default() });
    }));
    ok(req(FS_SETXATTR, |w| {
        w.u64(f);
        w.bytes(b"user.test");
        w.bytes(b"value");
        w.u64(0);
    }));
    let e = mkdir(d, "empty");
    ok(req(FS_RMDIR, |w| {
        w.u64(d);
        w.bytes(b"empty");
    }));
    // A request that fails changes nothing and is not logged
    assert_eq!(
        req(FS_MKDIR, |w| {
            w.u64(d);
            w.bytes(b"sub");
            w.u64(0o755);
            w.u64(0);
            w.u64(0);
        })
        .0,
        EEXIST
    );
    // Reuse of the freed object numbers
    let n1 = create(d, "new1");
    let n2 = mkdir(d, "new2");
    vec![d, sub, f, g, h, e, n1, n2]
}

#[test]
fn acknowledged_changes_survive_a_kill() {
    let _s = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let mut m = fresh();
    let base = txg();
    let inos = workload(1);
    // Nothing was committed: all of it is in the log only
    assert_eq!(txg(), base);
    let before = whole_tree();
    m.kill();
    let r = m.start();
    assert!(r.matched && !r.given_up && !r.torn);
    assert_eq!(r.replayed.mismatches, 0);
    assert!(r.replayed.applied >= 15, "{:?}", r);
    // Committed by the replay
    assert!(r.txg > base);
    // The same tree, object numbers, data and times
    assert_eq!(whole_tree(), before);
    assert_eq!(lookup(inos[0], "new1"), Ok(inos[6]));
    let xattr = req(FS_GETXATTR, |w| {
        w.u64(inos[2]);
        w.bytes(b"user.test");
    });
    assert_eq!(&xattr.2[..], b"value");
    m.kill();
}

#[test]
fn without_the_log_a_kill_loses_the_changes() {
    // The problem this log solves, shown on the same code
    let _s = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let mut m = Machine::new();
    m.with_log = false;
    m.start();
    workload(2);
    let r = root();
    assert!(lookup(r, "w2").is_ok());
    m.kill();
    m.start();
    assert_eq!(lookup(root(), "w2"), Err(ENOENT));
    m.kill();
}

#[test]
fn object_numbers_match_a_run_without_a_kill() {
    let _s = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    // Run A: workload, commit, more work (with frees and reuse), kill, replay, more work
    let mut a = fresh();
    workload(3);
    sync();
    let r0 = root();
    let d = lookup(r0, "w3").unwrap();
    for i in 0..20 {
        create(d, &format!("f{}", i));
    }
    for i in (0..20).step_by(3) {
        unlink(d, &format!("f{}", i));
    }
    let after_kill_expected: Vec<u64>;
    a.kill();
    let r = a.start();
    assert_eq!(r.replayed.mismatches, 0);
    after_kill_expected = (0..5).map(|i| create(d, &format!("post{}", i))).collect();
    let tree_a = shape(&whole_tree());
    a.kill();
    // Run B: the same without the kill
    let mut b = fresh();
    workload(3);
    sync();
    let d = lookup(root(), "w3").unwrap();
    for i in 0..20 {
        create(d, &format!("f{}", i));
    }
    for i in (0..20).step_by(3) {
        unlink(d, &format!("f{}", i));
    }
    let post: Vec<u64> = (0..5).map(|i| create(d, &format!("post{}", i))).collect();
    assert_eq!(post, after_kill_expected);
    assert_eq!(shape(&whole_tree()), tree_a);
    b.kill();
}

#[test]
fn an_unlinked_open_file_lives_on_after_the_replay() {
    let _s = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let mut m = fresh();
    let r = root();
    let f = create(r, "held");
    write(f, 0, b"still here");
    ok(req(FS_OPEN_REF, |w| {
        w.u64(f);
    }));
    // A commit: the open count is now only in the log's state record
    sync();
    unlink(r, "held");
    assert!(getattr(f).is_some());
    m.kill();
    let rec = m.start();
    assert_eq!(rec.replayed.mismatches, 0);
    // Unlinked, still open: readable
    let a = getattr(f).expect("the open file was freed");
    assert_eq!(a.nlink, 0);
    assert_eq!(read_all(f), b"still here");
    // A second kill after the replay's commit: the state record carries it
    m.kill();
    let rec = m.start();
    assert!(rec.matched);
    assert_eq!(read_all(f), b"still here");
    // The last close frees it, and its number is reused
    ok(req(FS_RELEASE, |w| {
        w.u64(f);
    }));
    let g = create(root(), "reuse");
    assert_eq!(g, f);
    m.kill();
}

#[test]
fn a_torn_last_record_loses_only_that_change() {
    let _s = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let mut m = fresh();
    let r = root();
    let a = mkdir(r, "a");
    let used_before_b = durable::used();
    mkdir(r, "b");
    m.kill();
    // The kill came while "b" was being written into the log
    let start = {
        let log = zil::Log::attach(m.log_bytes());
        zil::HDR_SIZE + log.header().unwrap().area * log.area_size()
    };
    m.log_bytes()[start + used_before_b + zil::REC_HEAD + 3] ^= 0xFF;
    let rec = m.start();
    assert!(rec.matched && rec.torn);
    assert_eq!(rec.replayed.applied, 1);
    assert_eq!(lookup(root(), "a"), Ok(a));
    assert_eq!(lookup(root(), "b"), Err(ENOENT));
    m.kill();
}

#[test]
fn a_log_of_an_older_generation_is_ignored() {
    let _s = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let mut m = fresh();
    let r = root();
    mkdir(r, "x");
    create(r, "y");
    // An open file unlinked in this generation: only the log knows it is still open
    let held = create(r, "held");
    write(held, 0, b"open after unlink");
    ok(req(FS_OPEN_REF, |w| {
        w.u64(held);
    }));
    unlink(r, "held");
    let old_header = m.log_bytes()[..zil::HDR_SIZE].to_vec();
    let t0 = txg();
    // The txgd's commit; the kill came right after the commit and the new generation's
    // state record, before its header
    ok(req(FS_SYNC_IF_DIRTY, |_| {}));
    assert!(txg() > t0);
    let before = whole_tree();
    m.kill();
    m.log_bytes()[..zil::HDR_SIZE].copy_from_slice(&old_header);
    let rec = m.start();
    // Not replayed (the pool is past the log's generation): nothing done twice
    assert!(!rec.matched);
    assert!(rec.handles_from_older);
    assert_eq!(whole_tree(), before);
    // The handle counts came from the older generation: the unlinked file is still there
    assert_eq!(getattr(held).map(|a| a.nlink), Some(0));
    assert_eq!(read_all(held), b"open after unlink");
    ok(req(FS_RELEASE, |w| {
        w.u64(held);
    }));
    assert!(getattr(held).is_none() || getattr(held).unwrap().mode == 0);
    assert_eq!(create(root(), "reuse"), held);
    m.kill();
}

#[test]
fn repeated_commits_at_the_same_txg_never_bring_old_records_back() {
    let _s = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let mut m = fresh();
    let f = create(root(), "f");
    sync();
    // Handle requests change no block: the txgd's commits find nothing to write and keep
    // the txg, yet each starts a new generation (in alternating areas)
    ok(req(FS_OPEN_REF, |w| {
        w.u64(f);
    }));
    ok(req(FS_OPEN_REF, |w| {
        w.u64(f);
    }));
    let t = txg();
    for _ in 0..3 {
        ok(req(FS_SYNC_IF_DIRTY, |_| {}));
    }
    assert_eq!(txg(), t);
    m.kill();
    let r = m.start();
    assert!(r.matched);
    // The two open requests are in the state record now, not replayed again
    assert_eq!(r.replayed.applied, 0);
    let open = ZFS_SERVER.lock().as_ref().unwrap().durable_state();
    assert_eq!(crate::zil::decode_state(&open).unwrap().0.get(&f), Some(&2));
    m.kill();
}

#[test]
fn replaying_twice_gives_the_same_pool() {
    let _s = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let mut m = fresh();
    workload(4);
    m.kill();
    // The state a second restart would find if the first died before its commit: the
    // disk and the log as they are now, with one attempt counted
    let disk = m.disk_bytes().to_vec();
    let mut log = m.log_bytes().to_vec();
    zil::Log::attach(&mut log).begin_replay();
    let r1 = m.start();
    assert_eq!(r1.replayed.mismatches, 0);
    let t1 = whole_tree();
    m.kill();
    m.disk_bytes().copy_from_slice(&disk);
    m.log_bytes().copy_from_slice(&log);
    let r2 = m.start();
    assert!(r2.matched && !r2.given_up);
    assert_eq!(r2.replayed, r1.replayed);
    assert_eq!(whole_tree(), t1);
    // And the restart after a finished replay replays nothing more
    m.kill();
    let r3 = m.start();
    assert!(r3.matched);
    assert_eq!(r3.replayed.applied, 0);
    assert_eq!(whole_tree(), t1);
    m.kill();
}

#[test]
fn a_log_that_keeps_failing_is_given_up() {
    let _s = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let mut m = fresh();
    mkdir(root(), "doomed");
    m.kill();
    {
        let mut log = zil::Log::attach(m.log_bytes());
        for _ in 0..zil::MAX_ATTEMPTS {
            log.begin_replay();
        }
    }
    let r = m.start();
    assert!(r.matched && r.given_up);
    assert_eq!(lookup(root(), "doomed"), Err(ENOENT));
    // A fresh log was started: the next kill keeps the next changes
    mkdir(root(), "kept");
    m.kill();
    let r = m.start();
    assert!(r.matched && !r.given_up);
    assert!(lookup(root(), "kept").is_ok());
    m.kill();
}

#[test]
fn a_full_log_forces_a_commit() {
    let _s = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let mut m = fresh();
    let f = create(root(), "big");
    let t0 = txg();
    let chunk = pattern(9, MAX_IO);
    let total = durable::COMMIT_AT + 4 * MAX_IO;
    let mut off = 0;
    while off < total {
        write(f, off as u64, &chunk);
        off += MAX_IO;
        assert!(durable::used() <= durable::COMMIT_AT + MAX_IO + 4096);
    }
    assert!(txg() > t0, "no commit");
    m.kill();
    let r = m.start();
    assert_eq!(r.replayed.mismatches, 0);
    let data = read_all(lookup(root(), "big").unwrap());
    assert_eq!(data.len(), total);
    assert!(data.chunks(MAX_IO).all(|c| c == &chunk[..]));
    m.kill();
}

#[test]
fn the_txgd_commit_restarts_the_log() {
    let _s = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let mut m = fresh();
    let empty = durable::used();
    mkdir(root(), "a");
    assert!(durable::used() > empty);
    ok(req(FS_SYNC_IF_DIRTY, |_| {}));
    assert_eq!(durable::used(), empty);
    // Requests that change nothing are not logged
    lookup(root(), "a").unwrap();
    getattr(root()).unwrap();
    assert_eq!(durable::used(), empty);
    m.kill();
}

#[test]
fn a_log_of_another_pool_is_ignored() {
    let _s = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let mut m = fresh();
    mkdir(root(), "mine");
    m.kill();
    // Another disk under the same kept log
    let other = Machine::new();
    m.disk = other.disk;
    let r = m.start();
    assert!(!r.matched);
    assert_eq!(lookup(root(), "mine"), Err(ENOENT));
    m.kill();
}

// Review 8z: a given-up log loses its changes but not the open handle counts
#[test]
fn a_given_up_log_still_keeps_the_open_handles() {
    let _s = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let mut m = fresh();
    let r = root();
    let f = create(r, "held");
    write(f, 0, b"open");
    ok(req(FS_OPEN_REF, |w| {
        w.u64(f);
    }));
    sync();
    unlink(r, "held");
    sync();
    // Changes after the last commit, then a log that made 3 starts fail
    mkdir(root(), "lost");
    m.kill();
    {
        let mut log = zil::Log::attach(m.log_bytes());
        for _ in 0..zil::MAX_ATTEMPTS {
            log.begin_replay();
        }
    }
    let rec = m.start();
    assert!(rec.given_up);
    assert_eq!(rec.dropped, 1);
    assert_eq!(lookup(root(), "lost"), Err(ENOENT));
    // The unlinked file is still open: not freed, readable
    assert_eq!(getattr(f).map(|a| a.nlink), Some(0));
    assert_eq!(read_all(f), b"open");
    ok(req(FS_RELEASE, |w| {
        w.u64(f);
    }));
    assert_eq!(create(root(), "reuse"), f);
    m.kill();
}

// Review 8z: a log switched off (a failed commit) does not commit on every change; the
// next txgd commit starts it again
#[test]
fn a_switched_off_log_does_not_commit_per_request() {
    let _s = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let mut m = fresh();
    durable::switch_off();
    assert!(!durable::active());
    let t = txg();
    for i in 0..20 {
        mkdir(root(), &format!("d{}", i));
    }
    assert_eq!(txg(), t, "no commit per request");
    ok(req(FS_SYNC_IF_DIRTY, |_| {}));
    assert!(txg() > t);
    assert!(durable::active(), "on again after the commit");
    mkdir(root(), "after");
    m.kill();
    let rec = m.start();
    assert!(rec.matched);
    assert!(lookup(root(), "after").is_ok());
    m.kill();
}

// wave8 GB begin
/// Appending to files deleted right away (zfsbench append_64k): the log drops their writes
/// instead of forcing commits, and a kill still replays everything else exactly (the
/// object numbers of files created after the drop included).
#[test]
fn deleted_files_data_is_dropped_instead_of_committed() {
    let _s = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let mut m = fresh();
    let keep = create(root(), "keep");
    write(keep, 0, b"kept data");
    let t0 = txg();
    let c0 = durable::COMPACTIONS.load(std::sync::atomic::Ordering::Relaxed);
    let chunk = pattern(5, MAX_IO);
    let rep = 8 * 1024 * 1024;
    for r in 0..5u64 {
        let f = create(root(), "zbtmp");
        let mut off = 0;
        while off < rep {
            write(f, off as u64, &chunk);
            off += MAX_IO;
        }
        unlink(root(), "zbtmp");
        write(keep, 9 + r, b"+");
        assert!(durable::used() <= durable::COMMIT_AT + MAX_IO + 4096);
    }
    assert_eq!(txg(), t0, "a commit was forced");
    assert!(durable::COMPACTIONS.load(std::sync::atomic::Ordering::Relaxed) > c0, "no compaction");
    let after = create(root(), "after");
    write(after, 0, b"after");
    let before = whole_tree();
    m.kill();
    let r = m.start();
    assert!(r.matched && !r.torn, "{:?}", r);
    assert_eq!(r.replayed.mismatches, 0, "{:?}", r);
    assert_eq!(whole_tree(), before);
    assert_eq!(lookup(root(), "after"), Ok(after));
    assert_eq!(read_all(keep), b"kept data+++++".to_vec());
    assert!(lookup(root(), "zbtmp").is_err());
    m.kill();
}
// wave8 GB end

// wave23 23-D begin: readdir-plus (`FS_READDIR_PLUS`)

fn symlink(dir: u64, name: &str, target: &[u8]) -> u64 {
    ok(req(FS_SYMLINK, |w| {
        w.u64(dir);
        w.bytes(name.as_bytes());
        w.bytes(target);
        w.u64(1000);
        w.u64(1000);
    }))
}

/// One readdir-plus request: `(entries, status)`.
fn plus(dir: u64, cookie: u64, max: u64, budget: u64, flags: u64) -> Vec<PlusEntry> {
    let r = req(FS_READDIR_PLUS, |w| {
        w.u64(dir);
        w.u64(cookie);
        w.u64(max);
        w.u64(budget);
        w.u64(flags);
    });
    assert!(r.0 >= 0, "readdir-plus failed: {}", r.0);
    let mut rd = Reader::new(&r.2);
    (0..r.1).map(|_| rd.plus_entry()).collect()
}

/// Every entry of `dir` by plain `FS_READDIR`: (name, ino, dtype, next cookie).
fn plain_list(dir: u64) -> Vec<(Vec<u8>, u64, u8, u64)> {
    let mut out = Vec::new();
    let mut cookie = 0;
    loop {
        let r = req(FS_READDIR, |w| {
            w.u64(dir);
            w.u64(cookie);
            w.u64(7);
        });
        assert!(r.0 >= 0);
        if r.1 == 0 {
            return out;
        }
        let mut rd = Reader::new(&r.2);
        for _ in 0..r.1 {
            let e = rd.entry();
            cookie = e.next_cookie;
            out.push((e.name, e.ino, e.dtype, e.next_cookie));
        }
    }
}

fn same_attr(a: &Attr, b: &Attr) -> bool {
    (a.ino, a.mode, a.nlink, a.uid, a.gid, a.rdev, a.size, a.blocks) == (b.ino, b.mode, b.nlink, b.uid, b.gid, b.rdev, b.size, b.blocks)
        && (a.atime, a.mtime, a.ctime, a.generation, a.birth_txg, a.has_xattr) == (b.atime, b.mtime, b.ctime, b.generation, b.birth_txg, b.has_xattr)
}

/// A directory of files (names of many lengths), a subdirectory, a hard link, a short and a
/// long symbolic link.
fn plus_dir() -> (u64, u64, u64) {
    let r = root();
    let d = mkdir(r, "plusdir");
    for i in 0..40 {
        let f = create(d, &format!("f{}{}", i, "x".repeat(i * 3)));
        write(f, 0, &pattern(i as u64, i * 100));
    }
    let sub = mkdir(d, "sub");
    let f0 = lookup(d, "f0").unwrap();
    ok(req(FS_LINK, |w| {
        w.u64(f0);
        w.u64(sub);
        w.bytes(b"hard");
    }));
    let short = symlink(d, "short", b"../somewhere/else");
    let long = symlink(d, "long", "/very/long/target/".repeat(20).as_bytes());
    (d, short, long)
}

#[test]
fn readdir_plus_gives_the_entries_of_readdir_with_their_attributes() {
    let _g = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let _m = fresh();
    let (d, short, long) = plus_dir();
    let want = plain_list(d);
    let got = plus(d, 0, 10_000, 0, PLUS_ATTRS | PLUS_LINKS);
    assert_eq!(got.len(), want.len());
    for (p, w) in got.iter().zip(&want) {
        assert_eq!((&p.e.name, p.e.ino, p.e.dtype, p.e.next_cookie), (&w.0, w.1, w.2, w.3));
        let a = p.attr.as_ref().expect("attributes with every entry");
        assert!(same_attr(a, &getattr(p.e.ino).unwrap()), "{:?}", String::from_utf8_lossy(&p.e.name));
        if p.e.ino == short {
            assert_eq!(p.link.as_deref(), Some(&b"../somewhere/else"[..]));
        } else {
            assert!(p.link.is_none(), "only an inline link has its target: {:?}", String::from_utf8_lossy(&p.e.name));
        }
    }
    assert!(got.iter().any(|p| p.e.ino == long));
    // "." and "..": the directory and its parent
    assert_eq!(got[0].attr.as_ref().unwrap().ino, d);
    assert_eq!(got[1].attr.as_ref().unwrap().ino, root());
}

#[test]
fn readdir_plus_without_flags_sends_no_attributes() {
    let _g = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let _m = fresh();
    let (d, _, _) = plus_dir();
    let got = plus(d, 0, 10_000, 0, 0);
    assert_eq!(got.len(), plain_list(d).len());
    assert!(got.iter().all(|p| p.attr.is_none() && p.link.is_none()));
    // links only: none without the attributes either
    let got = plus(d, 0, 10_000, 0, PLUS_LINKS);
    assert!(got.iter().all(|p| p.attr.is_none() && p.link.is_none()));
}

#[test]
fn readdir_plus_stops_at_the_dirent_budget() {
    let _g = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let _m = fresh();
    let (d, _, _) = plus_dir();
    let want = plain_list(d);
    for k in [1usize, 2, 5, 17, want.len()] {
        let budget: usize = want[..k].iter().map(|w| dirent64_len(w.0.len())).sum();
        let got = plus(d, 0, 10_000, budget as u64, PLUS_ATTRS);
        assert_eq!(got.len(), k, "budget {}", budget);
        // one byte less: one entry less (but never none)
        let got = plus(d, 0, 10_000, budget as u64 - 1, PLUS_ATTRS);
        assert_eq!(got.len(), (k - 1).max(1), "budget {}", budget - 1);
    }
    // the first entry always comes, even when it alone is past the budget
    assert_eq!(plus(d, 0, 10_000, 1, PLUS_ATTRS).len(), 1);
    // max still counts
    assert_eq!(plus(d, 0, 3, 0, PLUS_ATTRS).len(), 3);
}

#[test]
fn readdir_plus_pages_through_a_directory_like_readdir() {
    let _g = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let _m = fresh();
    let (d, _, _) = plus_dir();
    let want = plain_list(d);
    let mut got = Vec::new();
    let mut cookie = 0;
    loop {
        let b = plus(d, cookie, 1000, 200, PLUS_ATTRS | PLUS_LINKS);
        if b.is_empty() {
            break;
        }
        cookie = b.last().unwrap().e.next_cookie;
        got.extend(b.into_iter().map(|p| (p.e.name, p.e.ino, p.e.dtype, p.e.next_cookie)));
    }
    assert_eq!(got, want);
}

#[test]
fn readdir_plus_of_a_non_directory_fails_as_readdir() {
    let _g = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let _m = fresh();
    let (d, short, _) = plus_dir();
    let r = req(FS_READDIR_PLUS, |w| {
        for v in [short, 0, 10, 0, PLUS_ATTRS] {
            w.u64(v);
        }
    });
    let p = req(FS_READDIR, |w| {
        for v in [short, 0, 10] {
            w.u64(v);
        }
    });
    assert!(r.0 < 0);
    assert_eq!(r.0, p.0);
    let _ = d;
}

#[test]
fn readdir_plus_is_not_logged() {
    let _g = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let _m = fresh();
    let (d, _, _) = plus_dir();
    sync();
    let pending = || ZFS_SERVER.lock().as_ref().unwrap().dmu.has_pending_changes();
    assert!(!pending());
    for _ in 0..50 {
        plus(d, 0, 10_000, 0, PLUS_ATTRS | PLUS_LINKS);
    }
    assert!(!pending(), "a listing changed nothing to commit");
}

/// A descriptor whose object was unlinked (with no open reference yet) and whose number went
/// to a new symbolic link writes or truncates nothing there: the target stays readable (the
/// plusstorm run: an append grew a link's target to 254 bytes and readlink panicked).
#[test]
fn a_reused_object_number_of_a_symlink_is_not_written() {
    let _g = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let _m = fresh();
    let d = mkdir(root(), "reuse");
    let f = create(d, "file");
    write(f, 0, b"abc");
    unlink(d, "file");
    let l = symlink(d, "link", b"n12");
    assert_eq!(l, f, "the freed object number is the next one given");
    let w = req(FS_WRITE, |w| {
        w.u64(l);
        w.u64(3);
        w.bytes(&[7u8; 251]);
        w.u64(0);
    });
    assert_eq!(w.0, EINVAL, "a write into a link");
    let t = req(FS_SETATTR, |w| {
        w.u64(l);
        w.setattr(&SetAttr { size: Some(0), ..Default::default() });
    });
    assert_eq!(t.0, EINVAL, "a truncation of a link");
    let r = req(FS_READLINK, |w| {
        w.u64(l);
    });
    assert_eq!(r.2[..r.1 as usize].to_vec(), b"n12".to_vec());
    assert_eq!(getattr(l).unwrap().size, 3);
}

/// Review 1: a huge dirent budget (a 1 MiB `getdents64` buffer) and `max` list no more
/// entries than the reply window carries (each read with its attributes and sent), and
/// paging with it still gives every entry once.
#[test]
fn readdir_plus_with_a_huge_budget_stops_at_the_window() {
    let _g = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let _m = fresh();
    let d = mkdir(root(), "huge");
    let n = 3000;
    for i in 0..n {
        create(d, &format!("entry-with-a-longer-name-{:05}", i));
    }
    let read = || crate::serve::PLUS_ATTRS_READ.load(std::sync::atomic::Ordering::Relaxed);
    let r0 = read();
    let first = plus(d, 0, 1 << 20, 1 << 20, PLUS_ATTRS | PLUS_LINKS);
    assert_eq!(read() - r0, first.len() as u64, "attributes read and not sent");
    let one = plus_entry_len("entry-with-a-longer-name-00000".len(), true, None);
    assert!(first.len() < n + 2, "the window cannot carry them all");
    assert!(first.len() * one <= EVENT_OFFSET && (first.len() + 2) * one > EVENT_OFFSET - one, "{} entries: not a full window", first.len());
    assert!(first.iter().all(|p| p.attr.is_some()), "every entry sent has its attributes");
    let mut names = std::collections::BTreeSet::new();
    let mut cookie = 0;
    loop {
        let got = plus(d, cookie, 1 << 20, 1 << 20, PLUS_ATTRS | PLUS_LINKS);
        if got.is_empty() {
            break;
        }
        for p in &got {
            assert!(names.insert(p.e.name.clone()), "listed twice");
        }
        cookie = got.last().unwrap().e.next_cookie;
    }
    assert_eq!(names.len(), n + 2);
}

/// After a restart (no dnode cached), with one dnode changed since the commit and one
/// object freed: the listing's attributes are those of `FS_GETATTR` (dnodes read a block at
/// a time, the changed one from the cache).
#[test]
fn readdir_plus_reads_uncached_and_changed_dnodes_right() {
    let _g = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let mut m = fresh();
    let (d, short, _) = plus_dir();
    sync();
    m.kill();
    let r = m.start();
    assert!(r.matched, "{:?}", r);
    let f1 = lookup(d, "f1xxx").unwrap();
    ok(req(FS_SETATTR, |w| {
        w.u64(f1);
        w.setattr(&SetAttr { mode: Some(0o640), ..Default::default() });
    }));
    unlink(d, "f2xxxxxx");
    let got = plus(d, 0, 10_000, 0, PLUS_ATTRS | PLUS_LINKS);
    assert_eq!(got.len(), plain_list(d).len());
    for p in &got {
        let a = p.attr.as_ref().expect("attributes with every entry");
        assert!(same_attr(a, &getattr(p.e.ino).unwrap()), "{:?}", String::from_utf8_lossy(&p.e.name));
        if p.e.ino == f1 {
            assert_eq!(a.mode & 0o7777, 0o640);
        }
        if p.e.ino == short {
            assert_eq!(p.link.as_deref(), Some(&b"../somewhere/else"[..]));
        }
    }
    m.kill();
}
// wave23 23-D end

// wave24 24-O begin: an open checks the generation its lookup saw (docs/path-cache-design.md 9)

/// `FS_LOOKUP` with the generation of its reply's data.
fn lookup_gen(dir: u64, name: &str) -> (u64, u64) {
    let r = req(FS_LOOKUP, |w| {
        w.u64(dir);
        w.bytes(name.as_bytes());
    });
    assert!(r.0 >= 0, "lookup {}: {}", name, r.0);
    assert!(r.2.len() >= 8, "no generation in the lookup's reply");
    (r.1, u64::from_le_bytes(r.2[..8].try_into().unwrap()))
}

/// `FS_OPEN_REF` of the 16-byte form: `(status, the generation answered)`.
fn open_ref_gen(ino: u64, gen: u64) -> (i64, u64) {
    let r = req(FS_OPEN_REF, |w| {
        w.u64(ino);
        w.u64(gen_word(gen));
    });
    (r.0, r.1)
}

fn open_count(f: u64) -> Option<u32> {
    let open = ZFS_SERVER.lock().as_ref().unwrap().durable_state();
    crate::zil::decode_state(&open).unwrap().0.get(&f).copied()
}

#[test]
fn an_open_of_a_reused_object_number_is_refused() {
    let _s = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let mut m = fresh();
    let r = root();
    let f = create(r, "a");
    let (ino, g_old) = lookup_gen(r, "a");
    assert_eq!(ino, f);
    assert_eq!(getattr(f).unwrap().generation, g_old);
    // the file goes between the lookup and the open; the next create takes its number
    unlink(r, "a");
    let f2 = create(r, "b");
    assert_eq!(f2, f, "the free list hands the number out again (LIFO)");
    let (_, g_new) = lookup_gen(r, "b");
    assert_ne!(gen_word(g_new), gen_word(g_old));
    // the open with the old generation: refused, nothing counted, nothing logged
    let used = durable::used();
    assert_eq!(open_ref_gen(f, g_old).0, ESTALE);
    assert_eq!(open_count(f), None);
    assert_eq!(durable::used(), used, "a refused open is logged");
    // a free object is refused as well
    unlink(r, "b");
    assert_eq!(open_ref_gen(f, g_new).0, ESTALE);
    assert_eq!(open_count(f), None);
    m.kill();
    let rec = m.start();
    assert_eq!(rec.replayed.mismatches, 0);
    assert_eq!(open_count(f), None);
    m.kill();
}

#[test]
fn a_normal_open_is_unaffected() {
    let _s = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let mut m = fresh();
    let r = root();
    let f = create(r, "a");
    write(f, 0, b"data");
    let (_, g) = lookup_gen(r, "a");
    // the 16-byte form answers the generation and counts the reference
    assert_eq!(open_ref_gen(f, g), (0, g));
    assert_eq!(open_count(f), Some(1));
    // no check (0) and the old 8-byte form: counted; the old form answers 0
    assert_eq!(open_ref_gen(f, 0), (0, g));
    let r8 = req(FS_OPEN_REF, |w| {
        w.u64(f);
    });
    assert_eq!((r8.0, r8.1), (0, 0));
    assert_eq!(open_count(f), Some(3));
    // the opens are logged and replayed (no mismatch for either form)
    unlink(r, "a");
    m.kill();
    let rec = m.start();
    assert_eq!(rec.replayed.mismatches, 0);
    assert_eq!(open_count(f), Some(3));
    assert_eq!(read_all(f), b"data");
    for _ in 0..3 {
        ok(req(FS_RELEASE, |w| {
            w.u64(f);
        }));
    }
    assert_eq!(open_count(f), None);
    m.kill();
}

#[test]
fn a_generation_past_32_bits_is_checked_by_its_low_bits() {
    assert!(gen_ok(5, 0));
    assert!(gen_ok(5, 5));
    assert!(!gen_ok(5, 6));
    assert!(gen_ok((1 << 32) + 5, 5));
    assert!(!gen_ok((1 << 32) + 5, (1 << 32) + 6));
    // a generation with low bits 0 is not checked
    assert_eq!(gen_word(1 << 32), 0);
    assert!(gen_ok(7, 1 << 32));
}
// wave24 24-O end

// w30-n: the sleep's hold of the pool (zfs-server's sleephold.rs): the hold commits, no
// commit reaches the disk until the release (the acknowledged changes stay in the log),
// the release commits them as the next TXG; a hold never released ends by itself.
#[test]
fn a_sleep_hold_keeps_the_disk_unchanged_until_the_release() {
    let _s = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    crate::sleephold::HOST_NOW.store(1000, std::sync::atomic::Ordering::Relaxed);
    let mut m = fresh();
    workload(1);
    let held = ok(req(FS_SLEEP_HOLD, |_| {}));
    assert_eq!(held, txg());
    let disk_then = m.disk_bytes().to_vec();
    // Changes during the hold: acknowledged (in the log), not committed
    let inos = workload(2);
    assert_eq!(req(FS_SYNC, |_| {}).0, -11);
    assert_eq!(req(FS_SYNC, |_| {}).0, -11);
    assert_eq!(req(FS_SYNC_IF_DIRTY, |_| {}).1, 0);
    assert_eq!(txg(), held);
    assert!(m.disk_bytes()[..] == disk_then[..], "a pool write during the hold");
    let before = whole_tree();
    // The release: the waited changes as the next TXG
    let t = ok(req(FS_SLEEP_RELEASE, |_| {}));
    assert_eq!(t, held + 1);
    assert_eq!(txg(), held + 1);
    assert!(m.disk_bytes()[..] != disk_then[..]);
    assert_eq!(whole_tree(), before);
    assert!(lookup(inos[0], "new1").is_ok());
    // Commits again as before
    workload(3);
    ok(req(FS_SYNC, |_| {}));
    assert_eq!(txg(), held + 2);
    m.kill();
}

#[test]
fn a_kill_during_a_sleep_hold_loses_nothing_and_a_lost_release_expires() {
    let _s = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let now = &crate::sleephold::HOST_NOW;
    now.store(5000, std::sync::atomic::Ordering::Relaxed);
    let mut m = fresh();
    let held = ok(req(FS_SLEEP_HOLD, |_| {}));
    workload(1);
    let before = whole_tree();
    assert_eq!(req(FS_SYNC, |_| {}).0, -11);
    m.kill();
    // The changes of the hold come back from the log
    let r = m.start();
    assert!(r.matched && !r.given_up, "{:?}", r);
    assert_eq!(whole_tree(), before);
    // (the hold is the module's: a new instance's first commit would still wait; its
    // limit lets it go) A hold past SLEEP_HOLD_MAX_S ends by itself
    assert!(crate::sleephold::held_at(5000 + SLEEP_HOLD_MAX_S * 100));
    now.store(5000 + SLEEP_HOLD_MAX_S * 100 + 1, std::sync::atomic::Ordering::Relaxed);
    assert!(!crate::sleephold::held());
    workload(2);
    ok(req(FS_SYNC, |_| {}));
    assert!(txg() > held);
    m.kill();
}

// w30-n review 1: a release with no hold (sent at every power-off and restart) changes
// nothing; a snapshot waits while held; the dirty data's cap while held.
#[test]
fn a_release_without_a_hold_and_a_snapshot_while_held() {
    let _s = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    crate::sleephold::HOST_NOW.store(9000, std::sync::atomic::Ordering::Relaxed);
    let mut m = fresh();
    workload(1);
    sync();
    let t = txg();
    workload(2);
    // No hold: answers 0 and commits nothing (the power-off's own commit follows)
    let r = req(FS_SLEEP_RELEASE, |_| {});
    assert_eq!((r.0, r.1), (0, 0));
    assert_eq!(txg(), t);
    sync();
    let held = ok(req(FS_SLEEP_HOLD, |_| {}));
    let snap = req(FS_SNAPSHOT, |w| {
        w.u64(0);
        w.bytes(b"w30n");
    });
    assert_eq!(snap.0, -11, "a snapshot while held");
    assert_eq!(txg(), held);
    // The release commits as before; then the snapshot works
    ok(req(FS_SLEEP_RELEASE, |_| {}));
    assert!(req(FS_SNAPSHOT, |w| {
        w.u64(0);
        w.bytes(b"w30n");
    })
    .0 >= 0);
    m.kill();
}

#[test]
fn writes_wait_at_the_dirty_cap_only_while_held() {
    let _s = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    use crate::sleephold::{write_waits, HELD_DIRTY_FACTOR};
    let t = crate::zfs::dmu::DIRTY_SYNC_THRESHOLD;
    crate::sleephold::HOST_NOW.store(20000, std::sync::atomic::Ordering::Relaxed);
    let mut m = fresh();
    // Not held: never
    assert!(!write_waits(t * HELD_DIRTY_FACTOR * 2, t, Some(0), 1));
    ok(req(FS_SLEEP_HOLD, |_| {}));
    assert!(!write_waits(t * HELD_DIRTY_FACTOR - 1, t, None, 1 << 20));
    assert!(write_waits(t * HELD_DIRTY_FACTOR, t, None, 1));
    // (review 2) the log's room: the write and the margin must fit
    let margin = crate::sleephold::HELD_LOG_MARGIN;
    assert!(!write_waits(0, t, Some(margin + 4096), 4096));
    assert!(write_waits(0, t, Some(margin + 4095), 4096));
    // Writes below the cap are taken while held
    let f = create(root(), "held");
    write(f, 0, &pattern(7, 8192));
    let r = req(FS_SLEEP_RELEASE, |_| {});
    assert!(r.0 >= 0);
    assert_eq!(read_all(f), pattern(7, 8192));
    // After the release: never again
    assert!(!write_waits(t * HELD_DIRTY_FACTOR * 2, t, Some(0), 1));
    m.kill();
}

// w30-n review 2: through the FS_WRITE path: while held, writes fill the intent log's
// generation only up to its margin, then wait (EAGAIN) with the log still on; a kill then
// loses none of the acknowledged writes; after the release the waiting write goes through.
#[test]
fn a_held_write_waits_before_the_log_would_switch_off() {
    let _s = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    crate::sleephold::HOST_NOW.store(30000, std::sync::atomic::Ordering::Relaxed);
    let mut m = fresh();
    let f = create(root(), "big");
    sync();
    let held = ok(req(FS_SLEEP_HOLD, |_| {}));
    let mut acked = 0usize;
    let data = pattern(11, 64 * 1024);
    let refused = loop {
        let r = req(FS_WRITE, |w| {
            w.u64(f);
            w.u64(acked as u64);
            w.bytes(&data[..MAX_IO.min(data.len())]);
            w.u64(0);
        });
        if r.0 < 0 {
            break r.0;
        }
        acked += r.1 as usize;
        assert!(acked < 40 << 20, "no write waited");
    };
    assert_eq!(refused, -11);
    assert!(durable::active(), "the log switched off");
    assert!(durable::room().unwrap() < crate::sleephold::HELD_LOG_MARGIN + MAX_IO);
    assert!(acked > 16 << 20, "waited early: {}", acked);
    assert_eq!(txg(), held);
    let before = read_all(f);
    assert_eq!(before.len(), acked);
    // A kill during the hold: every acknowledged write comes back from the log (review 3:
    // the new process starts unheld, as a restarted zfs-server does)
    m.kill();
    crate::sleephold::host_new_instance();
    let r = m.start();
    assert!(r.matched && !r.given_up && !r.torn, "{:?}", r);
    assert_eq!(read_all(f), before);
    assert!(!crate::sleephold::held());
    // Writes go through again
    let r = req(FS_WRITE, |w| {
        w.u64(f);
        w.u64(acked as u64);
        w.bytes(&data[..MAX_IO.min(data.len())]);
        w.u64(0);
    });
    assert!(r.0 >= 0);
    m.kill();
}
