//! wave15 GR: the live session copied into RAM, on the real ZFS code: the mode chosen from
//! the RAM, the RAM disk, a full and an install copy of a RAM "stick" with their checks, a
//! bad block on the stick, the stick left unchanged by the session's writes, freed blocks
//! given back, a restarted server resuming the copy; the kernel's status page and words;
//! the start menu's letters.

use crate::zfs::server::ZfsServer;
use crate::zfs::spa::Vdev;
use crate::zfs::toram::*;
use std::sync::Mutex;

/// The pool's statics and the kernel's status page are global: one test at a time.
static SERIAL: Mutex<()> = Mutex::new(());

const POOL_BYTES: usize = 64 * 1024 * 1024;
const BLOCKS: u64 = (POOL_BYTES / 4096) as u64;

fn lock() -> std::sync::MutexGuard<'static, ()> {
    SERIAL.lock().unwrap_or_else(|e| e.into_inner())
}

/// Page-aligned zeroed memory that lives for the test run.
fn leak_zeroed(bytes: usize) -> *mut u8 {
    let l = std::alloc::Layout::from_size_align(bytes, 4096).unwrap();
    let p = unsafe { std::alloc::alloc_zeroed(l) };
    assert!(!p.is_null());
    p
}

/// A RAM disk's memory: the table and the slots, kept across a simulated restart.
struct Ram {
    table: *mut u32,
    data: *mut u8,
}

impl Ram {
    fn new() -> Self {
        Ram { table: leak_zeroed(BLOCKS as usize * 4) as *mut u32, data: leak_zeroed(POOL_BYTES) }
    }

    fn disk(&self, full: bool) -> MemDisk {
        unsafe { MemDisk::new(self.table, self.data, BLOCKS, full) }
    }

    fn resume(&self, full: bool) -> Result<MemDisk, &'static str> {
        unsafe { MemDisk::resume(self.table, self.data, BLOCKS, full) }
    }
}

/// The "stick": a RAM pool.
struct Stick(*mut u8);

impl Stick {
    fn new() -> Self {
        Stick(leak_zeroed(POOL_BYTES))
    }

    fn vdev(&self) -> Vdev {
        unsafe { Vdev::ram_at(self.0, BLOCKS) }
    }

    fn bytes(&self) -> &'static mut [u8] {
        unsafe { std::slice::from_raw_parts_mut(self.0, POOL_BYTES) }
    }

    /// The first block holding `pattern` at its start.
    fn find(&self, pattern: &[u8]) -> Option<usize> {
        self.bytes().chunks(4096).position(|b| b.starts_with(pattern))
    }
}

/// What the copy reported.
#[derive(Default)]
struct Log {
    states: Vec<u64>,
    progress: u64,
    clock: u64,
}

impl Report for Log {
    fn state(&mut self, state: u64, _mode: Mode) {
        self.states.push(state);
    }
    fn progress(&mut self, _done: u64, _total: u64, _held: u64) {
        self.progress += 1;
    }
    fn now_ms(&mut self) -> u64 {
        self.clock += 1;
        self.clock
    }
}

/// `mkdir -p` of `path`'s directories; the last one's inode.
fn dirs(s: &mut ZfsServer, path: &str) -> u64 {
    let mut d = s.root_obj();
    for part in path.split('/').filter(|p| !p.is_empty()) {
        d = match s.lookup(d, part.as_bytes()) {
            Ok(i) => i,
            Err(_) => s.mkdir(d, part.as_bytes(), 0o755, 0, 0).unwrap(),
        };
    }
    d
}

/// A file of `blocks` blocks, each starting with `tag` and its number.
fn file(s: &mut ZfsServer, dir: &str, name: &str, tag: &[u8], blocks: usize) -> u64 {
    let d = dirs(s, dir);
    let ino = s.create(d, name.as_bytes(), 0o644, 0, 0).unwrap();
    s.write(ino, 0, &content(tag, blocks), None).unwrap();
    ino
}

fn content(tag: &[u8], blocks: usize) -> Vec<u8> {
    let mut v = vec![0u8; blocks * 4096];
    for b in 0..blocks {
        let blk = &mut v[b * 4096..(b + 1) * 4096];
        blk[..tag.len()].copy_from_slice(tag);
        blk[tag.len()] = b as u8;
        for (i, x) in blk[tag.len() + 1..].iter_mut().enumerate() {
            *x = (i * 7 + b) as u8;
        }
    }
    v
}

fn read_all(s: &mut ZfsServer, path: &str) -> Result<Vec<u8>, i64> {
    let root = s.root_obj();
    let ino = crate::fs::client::resolve_at(s, root, path.as_bytes(), true)?;
    let size = s.getattr(ino)?.size as usize;
    let mut buf = vec![0u8; size];
    let n = s.read(ino, 0, &mut buf)?;
    buf.truncate(n);
    Ok(buf)
}

/// A stick with a pool: an installer file, another file, imported again (a cold cache, as
/// at boot).
fn stick_with_files() -> (Stick, ZfsServer) {
    let stick = Stick::new();
    let mut s = ZfsServer::on(stick.vdev());
    file(&mut s, "/opt/hydra-install", "image.zst", b"INSTALLER-BLOCK", 12);
    file(&mut s, "/usr/share/other", "big.bin", b"OTHER-FILE-BLOCK", 20);
    s.sync().unwrap();
    s.sync().unwrap();
    drop(s);
    let s = ZfsServer::on(stick.vdev());
    (stick, s)
}

const OK_FITS: &dyn Fn(u64) -> Result<(), String> = &|_| Ok(());

// ------------------------------------------------------------------------------------------
// The mode
// ------------------------------------------------------------------------------------------

#[test]
fn ask_words() {
    assert_eq!(Ask::parse("auto"), Some(Ask::Auto));
    assert_eq!(Ask::parse("full"), Some(Ask::Full));
    assert_eq!(Ask::parse("on"), Some(Ask::Full));
    assert_eq!(Ask::parse("install"), Some(Ask::Install));
    assert_eq!(Ask::parse("off"), Some(Ask::Off));
    assert_eq!(Ask::parse("stick"), Some(Ask::Off));
    assert_eq!(Ask::parse("maybe"), None);
}

/// The stick of 2026-12-08 uses 7,454 MiB: the NUC (14,172 MiB) and a 12 GiB machine (about
/// 11,200 MiB usable, just) copy all of it, a 6 GiB one (5,068 MiB) the installer, 3 GiB nothing.
#[test]
fn auto_mode_from_measured_numbers() {
    let used = 7454;
    assert_eq!(decide(Ask::Auto, 14172, used).0, Mode::Full);
    assert_eq!(decide(Ask::Auto, 13250, used).0, Mode::Full);
    assert_eq!(decide(Ask::Auto, used + GROWTH_MIB + FULL_LEFT_MIB, used).0, Mode::Full);
    assert_eq!(decide(Ask::Auto, used + GROWTH_MIB + FULL_LEFT_MIB - 1, used).0, Mode::Install);
    // 12 GiB: about 11,200 MiB usable, just enough
    assert_eq!(decide(Ask::Auto, 11200, used).0, Mode::Full);
    assert_eq!(decide(Ask::Auto, 11000, used).0, Mode::Install);
    assert_eq!(decide(Ask::Auto, 5068, used).0, Mode::Install);
    assert_eq!(decide(Ask::Auto, INSTALL_MIN_MIB, used).0, Mode::Install);
    assert_eq!(decide(Ask::Auto, INSTALL_MIN_MIB - 1, used).0, Mode::Off);
    assert_eq!(decide(Ask::Auto, 2000, used).0, Mode::Off);
    // A small pool fits into less
    assert_eq!(decide(Ask::Auto, 5068, 1000).0, Mode::Full);
    // The reason names the numbers
    let (_, why) = decide(Ask::Auto, 14172, used);
    assert!(why.contains("14172 MiB") && why.contains("7966 MiB"), "{}", why);
}

#[test]
fn asked_modes_are_tighter_but_still_checked() {
    let used = 7454;
    let need = used + GROWTH_MIB;
    assert_eq!(decide(Ask::Full, need + FULL_FORCED_LEFT_MIB, used).0, Mode::Full);
    let (m, why) = decide(Ask::Full, need + FULL_FORCED_LEFT_MIB - 1, used);
    assert_eq!(m, Mode::Off);
    assert!(why.contains("too little"), "{}", why);
    assert_eq!(decide(Ask::Install, 3000, used).0, Mode::Install);
    assert_eq!(decide(Ask::Install, 2000, used).0, Mode::Off);
    assert_eq!(decide(Ask::Off, 64000, used).0, Mode::Off);
}

#[test]
fn installer_set_fits() {
    // The stick of 2026-12-08 with its library list (2026-12-09): 2,968 MiB; a 6 GiB machine
    // (5,068 MiB) runs from the stick by itself, copies when asked at the start menu
    assert!(install_fits(Ask::Auto, 5068, 2968).is_err());
    assert!(install_fits(Ask::Install, 5068, 2968).is_ok());
    assert!(install_fits(Ask::Auto, 7100, 2968).is_ok(), "8 GiB");
    assert!(install_fits(Ask::Auto, 5068, 2523).is_ok());
    assert!(install_fits(Ask::Auto, 4800, 2523).is_err());
    assert!(install_fits(Ask::Auto, 4800, 2523).unwrap_err().starts_with(NO_ROOM));
    assert!(install_fits(Ask::Install, 3000, 1400).is_ok());
    let e = install_fits(Ask::Install, 2900, 1400).unwrap_err();
    assert!(e.contains("1400 MiB") && e.contains("2900 MiB"), "{}", e);
}

#[test]
fn list_file_and_texts() {
    // (a `#` starts a comment only at the start of a line: inside a path it is part of it)
    let l = parse_list(b"# extra files\n/usr/bin/foo\n  /usr/lib/bar  \nrelative/path\n\n/x\r\n/a/b#c\n  # /comment\n");
    assert_eq!(l, vec!["/usr/bin/foo", "/usr/lib/bar", "/x", "/a/b#c"]);
    assert_eq!(size_text(1_908_414), "7.8 GB");
    assert_eq!(size_text(200), "0 MB");
    assert_eq!(size_text(100_000), "409 MB");
    use crate::zfs::fsproto::*;
    assert_eq!(line(TORAM_ST_COPYING, Mode::Full, 50, 100), "Copying Hydra into memory: 0 MB of 0 MB (50 %)");
    assert!(line(TORAM_ST_COPYING, Mode::Install, 1, 4).starts_with("Copying the installer"));
    assert_eq!(line(TORAM_ST_VERIFYING, Mode::Full, 3, 4), "Checking the copy in memory (75 %)");
    assert!(line(TORAM_ST_ACTIVE, Mode::Full, 0, 0).contains("remove the USB stick"));
    assert!(line(TORAM_ST_ACTIVE, Mode::Install, 0, 0).contains("USB stick must stay in"));
    assert!(line(TORAM_ST_FELL_BACK, Mode::Full, 0, 0).contains("from the USB stick"));
    assert_eq!(line(TORAM_ST_OFF, Mode::Off, 0, 0), "");
    assert_eq!(Mode::Full.code(), TORAM_MODE_FULL);
}

// ------------------------------------------------------------------------------------------
// The RAM disk
// ------------------------------------------------------------------------------------------

#[test]
fn ram_disk_blocks_and_slots() {
    let ram = Ram::new();
    let mut d = ram.disk(true);
    assert_eq!(d.held(), 0);
    // A run of copied blocks takes consecutive slots
    let p = d.place_run(100, 3).unwrap();
    unsafe { std::ptr::write_bytes(p, 0xAB, 3 * 4096) };
    assert!(d.holds(100) && d.holds(102) && !d.holds(103));
    assert!(d.place_run(101, 2).is_none(), "a block placed twice");
    assert!(d.place_run(BLOCKS - 1, 2).is_none(), "past the end");
    let mut buf = vec![0u8; 3 * 4096];
    d.read(100, &mut buf).unwrap();
    assert!(buf.iter().all(|&b| b == 0xAB));
    // Full: a block not held is free space, read as zeroes
    let mut one = vec![0xFFu8; 4096];
    d.read(5000, &mut one).unwrap();
    assert!(one.iter().all(|&b| b == 0));
    // A write takes a new slot; a discard gives it back and the next write reuses it
    d.write(7, &[1u8; 4096]).unwrap();
    assert_eq!((d.held(), d.slots_used()), (4, 4));
    d.discard(7);
    assert_eq!((d.held(), d.slots_used()), (3, 4));
    assert!(!d.holds(7));
    d.write(9, &[2u8; 4096]).unwrap();
    assert_eq!((d.held(), d.slots_used()), (4, 4));
    d.read(9, &mut one).unwrap();
    assert!(one.iter().all(|&b| b == 2));
    assert!(d.read(BLOCKS - 1, &mut buf).is_err());
    // unplace: a failed run is forgotten
    d.place_run(200, 2).unwrap();
    d.unplace(200, 2);
    assert!(!d.holds(200) && !d.holds(201));
}

#[test]
fn ram_disk_resumes_after_a_restart() {
    let ram = Ram::new();
    let mut d = ram.disk(true);
    d.place_run(10, 4).unwrap();
    d.write(50, &[3u8; 4096]).unwrap();
    d.discard(11);
    let held = d.held();
    drop(d);
    let mut r = ram.resume(true).unwrap();
    assert_eq!(r.held(), held);
    assert!(r.holds(10) && !r.holds(11) && r.holds(50));
    let mut b = vec![0u8; 4096];
    r.read(50, &mut b).unwrap();
    assert!(b.iter().all(|&x| x == 3));
    // The free slot is used again, not a new one
    let slots = r.slots_used();
    r.write(60, &[4u8; 4096]).unwrap();
    assert_eq!(r.slots_used(), slots);
    // A damaged table is refused
    unsafe { *ram.table.add(70) = *ram.table.add(10) };
    assert!(ram.resume(true).is_err());
    unsafe { *ram.table.add(70) = BLOCKS as u32 + 5 };
    assert!(ram.resume(true).is_err());
}

#[test]
fn ram_disk_over_the_stick() {
    let _g = lock();
    let stick = Stick::new();
    stick.bytes()[42 * 4096..43 * 4096].fill(0x5A);
    let ram = Ram::new();
    let mut d = ram.disk(false);
    d.set_lower(Some(Box::new(stick.vdev())));
    d.write(43, &[9u8; 4096]).unwrap();
    let mut b = vec![0u8; 3 * 4096];
    d.read(41, &mut b).unwrap();
    assert!(b[..4096].iter().all(|&x| x == 0));
    assert!(b[4096..8192].iter().all(|&x| x == 0x5A), "a block not in RAM comes from the stick");
    assert!(b[8192..].iter().all(|&x| x == 9), "a written block comes from RAM");
    assert!(stick.bytes()[43 * 4096..44 * 4096].iter().all(|&x| x == 0), "the stick is never written");
}

// ------------------------------------------------------------------------------------------
// The copy
// ------------------------------------------------------------------------------------------

#[test]
fn full_copy_runs_from_ram_and_leaves_the_stick_alone() {
    let _g = lock();
    let (stick, mut s) = stick_with_files();
    let used = s.dmu.spa.allocated_blocks;
    let ram = Ram::new();
    let mut log = Log::default();
    let st = run(&mut s, Mode::Full, ram.disk(true), &[], OK_FITS, &mut log).unwrap();
    use crate::zfs::fsproto::*;
    assert_eq!(log.states, vec![TORAM_ST_COPYING, TORAM_ST_VERIFYING]);
    assert!(log.progress > 0);
    assert_eq!(st.copied, used, "every used block copied");
    assert_eq!(st.late, 0);
    assert!(st.checked > 0 && st.checked + st.readback == used, "every block checked once: {:?}", st);
    let disk = s.dmu.spa.vdev.mem_disk().expect("the pool runs on the RAM disk");
    assert!(disk.is_full() && disk.held() == used);

    // The stick goes away: zeroed, the session still reads its files from RAM
    let before: Vec<u8> = stick.bytes().to_vec();
    stick.bytes().fill(0);
    assert_eq!(read_all(&mut s, "/opt/hydra-install/image.zst").unwrap(), content(b"INSTALLER-BLOCK", 12));
    assert_eq!(read_all(&mut s, "/usr/share/other/big.bin").unwrap(), content(b"OTHER-FILE-BLOCK", 20));
    // ...and writes into RAM only
    file(&mut s, "/home/hydra", "new.txt", b"WRITTEN-IN-RAM", 3);
    s.sync().unwrap();
    s.sync().unwrap();
    assert!(stick.bytes().iter().all(|&b| b == 0), "the stick was written");
    stick.bytes().copy_from_slice(&before);
    drop(s);

    // A restarted server: the RAM disk again, the new file there
    let mem = ram.resume(true).unwrap();
    let mut s2 = ZfsServer::on(Vdev::mem(mem));
    assert_eq!(read_all(&mut s2, "/home/hydra/new.txt").unwrap(), content(b"WRITTEN-IN-RAM", 3));
    assert_eq!(read_all(&mut s2, "/opt/hydra-install/image.zst").unwrap(), content(b"INSTALLER-BLOCK", 12));
    assert_eq!(stick.bytes(), &before[..], "the stick never changed");
    // The stick's own pool is the one from before the session
    let mut s3 = ZfsServer::on(stick.vdev());
    assert!(read_all(&mut s3, "/home/hydra/new.txt").is_err());
}

#[test]
fn freed_blocks_give_their_memory_back() {
    let _g = lock();
    let (_stick, mut s) = stick_with_files();
    let ram = Ram::new();
    run(&mut s, Mode::Full, ram.disk(true), &[], OK_FITS, &mut Log::default()).unwrap();
    let held0 = s.dmu.spa.vdev.mem_disk().unwrap().held();
    file(&mut s, "/tmp", "large", b"LARGE-TEMP", 600);
    for _ in 0..3 {
        s.sync().unwrap();
    }
    let held1 = s.dmu.spa.vdev.mem_disk().unwrap().held();
    assert!(held1 >= held0 + 600, "{} {}", held0, held1);
    let tmp = dirs(&mut s, "/tmp");
    s.unlink(tmp, b"large").unwrap();
    for _ in 0..4 {
        s.sync().unwrap();
    }
    let d = s.dmu.spa.vdev.mem_disk().unwrap();
    assert!(d.held() < held0 + 100, "held {} after the delete (before {}, with the file {})", d.held(), held0, held1);
    // The held blocks are the pool's used ones
    assert_eq!(d.held(), s.dmu.spa.allocated_blocks);
}

#[test]
fn a_bad_block_on_the_stick_stops_the_copy() {
    let _g = lock();
    let (stick, mut s) = stick_with_files();
    let b = stick.find(b"OTHER-FILE-BLOCK").expect("the file's block on the stick");
    stick.bytes()[b * 4096 + 100] ^= 0xFF;
    let ram = Ram::new();
    let e = run(&mut s, Mode::Full, ram.disk(true), &[], OK_FITS, &mut Log::default()).unwrap_err();
    assert!(!e.is_empty());
    assert!(s.dmu.spa.vdev.mem_disk().is_none(), "the pool still runs on the stick");
    // And in install mode, where the bad file is not copied, its directory still is: fine
    let (stick, mut s) = stick_with_files();
    let b = stick.find(b"INSTALLER-BLOCK").unwrap();
    stick.bytes()[b * 4096 + 100] ^= 0xFF;
    let ram = Ram::new();
    assert!(run(&mut s, Mode::Install, ram.disk(false), &[], OK_FITS, &mut Log::default()).is_err());
    assert!(s.dmu.spa.vdev.mem_disk().is_none());
}

#[test]
fn install_copy_takes_the_installer_files() {
    let _g = lock();
    let (stick, mut s) = stick_with_files();
    let ram = Ram::new();
    let set = std::cell::Cell::new(0u64);
    let fits = |mib: u64| -> Result<(), String> {
        set.set(mib);
        Ok(())
    };
    let st = run(&mut s, Mode::Install, ram.disk(false), &[], &fits, &mut Log::default()).unwrap();
    assert!(st.objects >= 1, "{:?}", st);
    let d = s.dmu.spa.vdev.mem_disk().unwrap();
    assert!(!d.is_full());
    assert!(d.held() < s.dmu.spa.allocated_blocks, "only part of the pool");
    // The installer's blocks are in RAM: they read right with the stick's copy spoilt;
    // the other file's are not (they come from the stick)
    let ib = stick.find(b"INSTALLER-BLOCK").unwrap();
    let ob = stick.find(b"OTHER-FILE-BLOCK").unwrap();
    assert!(d.holds(ib as u64));
    assert!(!d.holds(ob as u64));
    stick.bytes()[ib * 4096..(ib + 1) * 4096].fill(0);
    assert_eq!(read_all(&mut s, "/opt/hydra-install/image.zst").unwrap(), content(b"INSTALLER-BLOCK", 12));
    assert_eq!(read_all(&mut s, "/usr/share/other/big.bin").unwrap(), content(b"OTHER-FILE-BLOCK", 20));
    // Writes go to RAM, not to the stick
    let snapshot: Vec<u8> = stick.bytes().to_vec();
    file(&mut s, "/home/hydra", "x", b"INSTALL-MODE-WRITE", 2);
    s.sync().unwrap();
    assert_eq!(stick.bytes(), &snapshot[..]);
    // A restart: the head was copied, so the pool imports from RAM over the stick
    drop(s);
    let mut mem = ram.resume(false).unwrap();
    mem.set_lower(Some(Box::new(stick.vdev())));
    let mut s2 = ZfsServer::on(Vdev::mem(mem));
    assert_eq!(read_all(&mut s2, "/home/hydra/x").unwrap(), content(b"INSTALL-MODE-WRITE", 2));
    assert_eq!(read_all(&mut s2, "/usr/share/other/big.bin").unwrap(), content(b"OTHER-FILE-BLOCK", 20));
}

#[test]
fn install_copy_that_does_not_fit_changes_nothing() {
    let _g = lock();
    let (_stick, mut s) = stick_with_files();
    let ram = Ram::new();
    let no = |mib: u64| -> Result<(), String> { Err(format!("{} MiB do not fit", mib)) };
    let e = run(&mut s, Mode::Install, ram.disk(false), &[], &no, &mut Log::default()).unwrap_err();
    assert!(e.contains("do not fit"));
    assert!(s.dmu.spa.vdev.mem_disk().is_none());
    assert!(read_all(&mut s, "/opt/hydra-install/image.zst").is_ok());
    // A RAM disk smaller than the pool is refused at once
    let small = unsafe { MemDisk::new(ram.table, ram.data, BLOCKS / 2, true) };
    assert!(run(&mut s, Mode::Full, small, &[], OK_FITS, &mut Log::default()).is_err());
    assert!(run(&mut s, Mode::Off, ram.disk(true), &[], OK_FITS, &mut Log::default()).is_err());
}

#[test]
fn extra_paths_from_the_list() {
    let _g = lock();
    let (stick, mut s) = stick_with_files();
    let ram = Ram::new();
    let extra = parse_list(b"/usr/share/other\n");
    run(&mut s, Mode::Install, ram.disk(false), &extra, OK_FITS, &mut Log::default()).unwrap();
    let d = s.dmu.spa.vdev.mem_disk().unwrap();
    assert!(d.holds(stick.find(b"OTHER-FILE-BLOCK").unwrap() as u64));
}

// ------------------------------------------------------------------------------------------
// The kernel's side
// ------------------------------------------------------------------------------------------

/// A status page as zfs-server writes it.
fn page(state: u64, mode: u64, seq: u64, line: &str, why: &str) -> Vec<u8> {
    use crate::zfs::fsproto::*;
    let mut p = vec![0u8; 4096];
    let mut w = |off: usize, v: u64| p[off..off + 8].copy_from_slice(&v.to_le_bytes());
    w(TS_MAGIC, TORAM_MAGIC);
    w(TS_STATE, state);
    w(TS_MODE, mode);
    w(TS_SEQ, seq);
    w(TS_RAM_BYTES, 7454 << 20);
    w(TS_RAM_MIB, 13250);
    w(TS_COPY_MS, 123_573);
    w(TS_VERIFY_MS, 6367);
    p[TS_LINE..TS_LINE + line.len()].copy_from_slice(line.as_bytes());
    p[TS_WHY..TS_WHY + why.len()].copy_from_slice(why.as_bytes());
    p
}

#[test]
fn kernel_words_for_zfs_server() {
    use crate::fs::toram::zfs_words;
    assert!(zfs_words(false, b"toram=full", 14000).is_empty(), "an installed system: no words");
    assert_eq!(zfs_words(true, b"", 14000), vec!["toram=auto", "ram_mib=14000"]);
    assert_eq!(zfs_words(true, b"quiet toram=install", 6000), vec!["toram=install", "ram_mib=6000"]);
    assert_eq!(zfs_words(true, b"toram=off", 6000)[0], "toram=off");
    assert_eq!(zfs_words(true, b"toram=bogus", 6000)[0], "toram=auto");
}

#[test]
fn kernel_reads_the_status_page() {
    let _g = lock();
    use crate::fs::toram::*;
    use crate::zfs::fsproto::*;
    *TEST_PAGE.lock() = None;
    assert!(status().is_none() && poll().is_none() && run_file().is_none());
    // Copying: a new line each time the page changes
    *TEST_PAGE.lock() = Some(page(TORAM_ST_COPYING, TORAM_MODE_FULL, 1, "Copying Hydra into memory: 1 of 2", "why"));
    assert_eq!(poll(), Some((String::from("Copying Hydra into memory: 1 of 2"), true)));
    assert_eq!(poll(), None, "no change");
    *TEST_PAGE.lock() = Some(page(TORAM_ST_VERIFYING, TORAM_MODE_FULL, 2, "Checking", "why"));
    assert_eq!(poll(), Some((String::from("Checking"), true)));
    // Done: the stick may go
    *TEST_PAGE.lock() = Some(page(TORAM_ST_ACTIVE, TORAM_MODE_FULL, 3, "Hydra runs from memory", "13250 MiB of RAM"));
    assert_eq!(poll().map(|p| p.1), Some(false));
    assert!(!runs_from_ram());
    assert_eq!(after_start().as_deref(), Some("Hydra runs from memory"));
    assert!(runs_from_ram());
    let f = String::from_utf8(run_file().unwrap()).unwrap();
    assert!(f.contains("mode=full\n") && f.contains("state=active\n") && f.contains("stick_removable=1\n"), "{}", f);
    assert!(f.contains("ram_mib=13250\n") && f.contains("why=13250 MiB of RAM\n"), "{}", f);
    // Install mode: the stick stays
    *TEST_PAGE.lock() = Some(page(TORAM_ST_ACTIVE, TORAM_MODE_INSTALL, 4, "", "x"));
    assert_eq!(after_start(), None);
    assert!(!runs_from_ram());
    assert!(String::from_utf8(run_file().unwrap()).unwrap().contains("stick_removable=0"));
    // Fell back
    *TEST_PAGE.lock() = Some(page(TORAM_ST_FELL_BACK, TORAM_MODE_FULL, 5, "did not work", "a bad block"));
    after_start();
    assert!(!runs_from_ram());
    let st = status().unwrap();
    assert_eq!((st.state_name(), st.stick_removable()), ("fell-back", false));
    // No magic: no page
    let mut bad = page(TORAM_ST_ACTIVE, TORAM_MODE_FULL, 6, "", "");
    bad[0] ^= 1;
    *TEST_PAGE.lock() = Some(bad);
    assert!(status().is_none());
    *TEST_PAGE.lock() = None;
}

#[test]
fn start_menu_letters() {
    use crate::arch::bootwords::*;
    assert_eq!(menu_choice('m'), Some(TORAM_FULL));
    assert_eq!(menu_choice('M'), Some(TORAM_FULL));
    assert_eq!(menu_choice('i'), Some(TORAM_INSTALL));
    assert_eq!(menu_choice('S'), Some(TORAM_OFF));
    assert_eq!(menu_choice('1'), Some(""));
    // The words the kernel passes on
    let w = crate::fs::toram::zfs_words(true, TORAM_INSTALL.as_bytes(), 5000);
    assert_eq!(w[0], "toram=install");
}

/// The live stick's Linux system is in `/ubuntu`: the installer's paths are looked up
/// there, absolute symbolic links resolved inside it.
#[test]
fn install_paths_are_inside_the_linux_root() {
    let _g = lock();
    let stick = Stick::new();
    let mut s = ZfsServer::on(stick.vdev());
    file(&mut s, "/ubuntu/opt/hydra-install", "image.zst", b"UBUNTU-INSTALLER", 4);
    file(&mut s, "/ubuntu/usr/bin", "python3.12", b"UBUNTU-PYTHON-BIN", 2);
    file(&mut s, "/ubuntu/usr/share/x", "other", b"UBUNTU-OTHER-FILE", 2);
    let bin = dirs(&mut s, "/ubuntu/usr/bin");
    s.symlink(bin, b"python3", b"/usr/bin/python3.12", 0, 0).unwrap();
    s.sync().unwrap();
    s.sync().unwrap();
    drop(s);
    let mut s = ZfsServer::on(stick.vdev());
    let ram = Ram::new();
    let st = run(&mut s, Mode::Install, ram.disk(false), &[], OK_FITS, &mut Log::default()).unwrap();
    assert!(st.objects >= 2, "{:?}", st);
    let d = s.dmu.spa.vdev.mem_disk().unwrap();
    assert!(d.holds(stick.find(b"UBUNTU-INSTALLER").unwrap() as u64));
    assert!(d.holds(stick.find(b"UBUNTU-PYTHON-BIN").unwrap() as u64), "the link's target");
    assert!(!d.holds(stick.find(b"UBUNTU-OTHER-FILE").unwrap() as u64));
}

#[test]
fn a_line_when_nothing_is_copied() {
    for a in [Ask::Auto, Ask::Full, Ask::Install, Ask::Off] {
        let l = off_line(a);
        assert!(l.contains("USB stick") && l.len() < 80, "{}", l);
    }
    assert!(off_line(Ask::Full).starts_with("Too little memory"));
    assert!(NO_ROOM_LINE.len() < 80);
}

// ------------------------------------------------------------------------------------------
// wave15 GR review fixes
// ------------------------------------------------------------------------------------------

#[test]
fn the_ram_disk_has_a_budget() {
    // The budget: the RAM less what the start menu's choice must leave free
    assert_eq!(slot_limit(Mode::Full, 13_250), (13_250 - FULL_FORCED_LEFT_MIB) * 256);
    assert_eq!(slot_limit(Mode::Install, 5_068), (5_068 - INSTALL_FORCED_LEFT_MIB) * 256);
    assert_eq!(slot_limit(Mode::Off, 13_250), 0);
    assert_eq!(slot_limit(Mode::Install, 1_000), 0);
    // A full copy chosen by `decide` always fits its budget (with the session's growth)
    for ram in [10_000u64, 11_202, 13_250, 30_000] {
        let (m, _) = decide(Ask::Full, ram, 7_454);
        if m == Mode::Full {
            assert!(slot_limit(m, ram) >= (7_454 + GROWTH_MIB) * 256, "{}", ram);
        }
    }
    let ram = Ram::new();
    let mut d = ram.disk(true);
    d.set_limit(10);
    assert_eq!(d.limit(), 10);
    assert!(d.place_run(0, 11).is_none(), "a copy past the budget");
    d.place_run(0, 8).unwrap();
    assert_eq!(d.room(), 2);
    d.write(100, &[1u8; 8192]).unwrap();
    assert_eq!(d.room(), 0);
    let e = d.write(200, &[1u8; 4096]).unwrap_err();
    assert!(e.contains("out of space") && e.contains("RAM disk is full"), "{}", e);
    // A freed slot is used again (the budget counts slots, which keep their pages)
    d.discard(3);
    assert_eq!(d.room(), 1);
    d.write(200, &[1u8; 4096]).unwrap();
    assert_eq!(d.slots_used(), 10);
    // At most the disk's blocks
    d.set_limit(u64::MAX);
    assert_eq!(d.limit(), BLOCKS);
}

#[test]
fn writes_past_the_budget_fail_with_enospc() {
    let _g = lock();
    let (_stick, mut s) = stick_with_files();
    let used = s.dmu.spa.allocated_blocks;
    let ram = Ram::new();
    let mut disk = ram.disk(true);
    disk.set_limit(used + 1600);
    run(&mut s, Mode::Full, disk, &[], OK_FITS, &mut Log::default()).unwrap();
    let d = dirs(&mut s, "/tmp");
    let ino = s.create(d, b"big", 0o644, 0, 0).unwrap();
    let mut res = Ok(0);
    for i in 0..1600u64 {
        res = s.write(ino, i * 4096, &[7u8; 4096], None);
        if res.is_err() {
            break;
        }
    }
    assert_eq!(res, Err(crate::zfs::fsproto::ENOSPC), "a write past the RAM disk's budget");
    // The pool still commits what was written before, within the budget
    s.sync().unwrap();
    let disk = s.dmu.spa.vdev.mem_disk().unwrap();
    assert!(disk.slots_used() <= used + 1600);
    // Deleting makes room again
    s.unlink(d, b"big").unwrap();
    for _ in 0..3 {
        s.sync().unwrap();
    }
    let ino = s.create(d, b"small", 0o644, 0, 0).unwrap();
    s.write(ino, 0, &[8u8; 4096], None).unwrap();
}

#[test]
fn metadata_changes_stop_at_the_budget_and_every_commit_fits() {
    let _g = lock();
    // (review: create, mkdir, symlink, rename, setattr and xattrs dirty blocks too; a mkdir
    // loop near the margin must end in ENOSPC, never in a commit out of slots)
    use crate::zfs::zpl::{ram_fits, RAM_META_RESERVE, RAM_WRITE_RESERVE};
    assert!(ram_fits(100, 10, RAM_META_RESERVE, 1000));
    assert!(!ram_fits(750, 10, RAM_META_RESERVE, 1000));
    assert!(!ram_fits(u64::MAX, 1, 0, 10), "no wrap");
    assert!(RAM_WRITE_RESERVE > RAM_META_RESERVE);
    let (_stick, mut s) = stick_with_files();
    let used = s.dmu.spa.allocated_blocks;
    let ram = Ram::new();
    let mut disk = ram.disk(true);
    disk.set_limit(used + 1400);
    run(&mut s, Mode::Full, disk, &[], OK_FITS, &mut Log::default()).unwrap();
    let d = dirs(&mut s, "/tmp");
    // A write stops first (it leaves the metadata reserve)...
    let f = s.create(d, b"f", 0o644, 0, 0).unwrap();
    assert_eq!(s.write(f, 0, &vec![1u8; 4096 * 600], None), Err(crate::zfs::fsproto::ENOSPC));
    // ...then metadata changes, committed now and then as the server does
    let mut stopped = false;
    for i in 0..20_000u32 {
        let name = format!("d{}", i);
        match s.mkdir(d, name.as_bytes(), 0o755, 0, 0) {
            Err(e) if e == crate::zfs::fsproto::ENOSPC => {
                stopped = true;
                break;
            }
            r => {
                r.unwrap();
            }
        }
        if i % 64 == 63 {
            s.sync().expect("a commit within the budget");
        }
    }
    assert!(stopped, "mkdir stops at the budget");
    let more = s.symlink(d, b"l", b"/x", 0, 0);
    assert_eq!(more, Err(crate::zfs::fsproto::ENOSPC));
    s.sync().expect("the last commit fits");
    // Deletes still work (they may use the last reserve), and make room again
    s.rmdir(d, b"d0").unwrap();
    s.unlink(d, b"f").unwrap();
    for _ in 0..3 {
        s.sync().unwrap();
    }
    s.mkdir(d, b"again", 0o755, 0, 0).unwrap();
    s.sync().unwrap();
    let disk = s.dmu.spa.vdev.mem_disk().unwrap();
    assert!(disk.slots_used() <= used + 1400);
}

#[test]
fn a_pulled_stick_fails_at_once_afterwards() {
    let _g = lock();
    // (review 2: a stick with a pool, so it is known again when back)
    let (stick, _s) = stick_with_files();
    let ram = Ram::new();
    let mut d = ram.disk(false);
    // A stick shorter than the disk: a read past its end fails, but the stick answers, so
    // that is the read's own error and nothing is latched (review)
    d.set_lower(Some(Box::new(unsafe { Vdev::ram_at(stick.0, BLOCKS / 2) })));
    let mut b = vec![0u8; 4096];
    d.read(10, &mut b).unwrap();
    assert!(d.read(BLOCKS / 2 + 5, &mut b).is_err());
    assert!(!d.lower_failed(), "a past-end read is no pulled stick");
    d.read(10, &mut b).unwrap();
    // A stick that answers nothing (pulled): latched
    d.set_lower(Some(Box::new(unsafe { Vdev::ram_at(stick.0, 0) })));
    assert!(d.read(10, &mut b).is_err());
    assert!(d.lower_failed());
    // From now on the stick is not tried again: every read fails at once...
    d.set_lower(Some(Box::new(unsafe { Vdev::ram_at(stick.0, BLOCKS) })));
    assert_eq!(d.read(10, &mut b), Err(LOWER_GONE));
    // ...but blocks in RAM still read
    d.write(11, &[5u8; 4096]).unwrap();
    d.read(11, &mut b).unwrap();
    assert!(b.iter().all(|&x| x == 5));
    // ...until a recheck finds the stick back (every LOWER_RECHECK refused reads)
    let mut refused = 1;
    while d.read(10, &mut b) == Err(LOWER_GONE) {
        refused += 1;
        assert!(refused <= LOWER_RECHECK, "the stick is asked again");
    }
    assert!(!d.lower_failed());
    assert_eq!(refused, LOWER_RECHECK - 1, "the LOWER_RECHECKth read asks the stick again");
}

#[test]
fn a_restart_checks_the_newest_uberblock() {
    let _g = lock();
    let (stick, mut s) = stick_with_files();
    let guid = s.dmu.spa.label.pool_guid;
    let ram = Ram::new();
    run(&mut s, Mode::Full, ram.disk(true), &[], OK_FITS, &mut Log::default()).unwrap();
    file(&mut s, "/home", "x", b"AFTER-COPY", 2);
    s.sync().unwrap();
    drop(s);
    let d = ram.resume(true).unwrap();
    d.check_resume(guid).unwrap();
    assert!(d.check_resume(guid ^ 1).is_err(), "another pool");
    // The newest uberblock's dnode array block damaged in RAM: refused, and the import
    // through `try_on` fails without a panic
    let mut blk = vec![0u8; 4096];
    d.read(0, &mut blk).unwrap();
    let label: crate::zfs::types::VdevLabel = unsafe { std::ptr::read_unaligned(blk.as_ptr() as *const _) };
    let mut best: Option<crate::zfs::types::Uberblock> = None;
    for slot in 0..label.ub_count {
        d.read(label.ub_start + slot, &mut blk).unwrap();
        let u: crate::zfs::types::Uberblock = unsafe { std::ptr::read_unaligned(blk.as_ptr() as *const _) };
        if u.is_valid() && best.map_or(true, |b| u.txg > b.txg) {
            best = Some(u);
        }
    }
    let bp = best.unwrap().meta_dnode.blkptr[0];
    let p = d.ptr(bp.block).unwrap();
    unsafe { *p.add(7) ^= 0xFF };
    assert!(d.check_resume(guid).is_err());
    unsafe { *p.add(7) ^= 0xFF };
    d.check_resume(guid).unwrap();
    // No valid uberblock at all
    for slot in 0..label.ub_count {
        if let Some(p) = d.ptr(label.ub_start + slot) {
            unsafe { *p ^= 0xFF };
        }
    }
    assert!(d.check_resume(guid).is_err());
    assert!(ZfsServer::try_on(Vdev::mem(d)).is_err(), "an import that fails gives the disk back");
    drop(stick);
}

#[test]
fn a_failure_asked_for_leaves_the_pool_on_the_stick() {
    let _g = lock();
    struct Failing(Log);
    impl Report for Failing {
        fn state(&mut self, s: u64, m: Mode) {
            self.0.state(s, m)
        }
        fn progress(&mut self, d: u64, t: u64, h: u64) {
            self.0.progress(d, t, h)
        }
        fn now_ms(&mut self) -> u64 {
            self.0.now_ms()
        }
        fn test_failure(&mut self) -> Option<String> {
            Some(String::from("asked for"))
        }
    }
    let (_stick, mut s) = stick_with_files();
    let ram = Ram::new();
    let e = run(&mut s, Mode::Full, ram.disk(true), &[], OK_FITS, &mut Failing(Log::default())).unwrap_err();
    assert_eq!(e, "asked for");
    assert!(s.dmu.spa.vdev.mem_disk().is_none(), "the pool still runs on the stick");
    assert_eq!(read_all(&mut s, "/opt/hydra-install/image.zst").unwrap(), content(b"INSTALLER-BLOCK", 12));
    // The kernel passes the word on
    let w = crate::fs::toram::zfs_words(true, b"toram=full toram_fail", 9000);
    assert_eq!(w, vec!["toram=full", "ram_mib=9000", "toram_fail=1"]);
}

// wave25 GL: the full copy in the background (its tests use the helpers above)
#[path = "background_tests.rs"]
mod background;
