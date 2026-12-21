//! Group 23-U's host tests: `src/fs/wbuf.rs`, the run of gathered writes of a USB disk, with
//! the same steps as `src/fs/blockdev.rs` takes them (`write_buffered`, `wb_drain`, `wb_read`)
//! against a model disk.
#![cfg(test)]
extern crate alloc;

#[path = "../../../src/fs/wbuf.rs"]
mod wbuf;

use wbuf::{Need, NeedBlock, Run, Runs, BLOCK};

const MAX: usize = 1 << 20;
const RUNS: usize = 16;
const TOTAL: usize = 4 << 20;

/// A disk and the run in front of it, as `fs::blockdev` uses them.
struct Disk {
    media: Vec<u8>,
    runs: Runs,
    /// Disk requests: block reads, writes (one per drained run or direct write).
    reads: usize,
    writes: usize,
}

impl Disk {
    fn new(bytes: usize) -> Disk {
        let media = (0..bytes).map(|i| (i * 7 + 3) as u8).collect();
        Disk { media, runs: Runs::new(MAX, RUNS, TOTAL), reads: 0, writes: 0 }
    }

    fn read_block(&mut self, b: u64) -> Vec<u8> {
        self.reads += 1;
        self.media[b as usize * BLOCK..(b as usize + 1) * BLOCK].to_vec()
    }

    /// `wb_drain`
    fn drain(&mut self) {
        let runs = self.runs.take();
        assert!(self.runs.is_empty());
        self.write_runs(runs);
    }

    fn write_runs(&mut self, runs: Vec<Run>) {
        let mut last = 0;
        for mut run in runs {
            assert!(run.start >= last, "by block, none touching");
            last = run.end() + 1;
            for b in run.partial() {
                let d = self.read_block(b);
                run.fill(b, &d);
            }
            assert!(run.partial().is_empty());
            assert!(run.bytes() <= MAX + BLOCK);
            let at = run.start as usize * BLOCK;
            self.media[at..at + run.data.len()].copy_from_slice(&run.data);
            self.writes += 1;
        }
    }

    /// `write_buffered`
    fn write(&mut self, off: u64, data: &[u8]) {
        if off % BLOCK as u64 == 0 && data.len() % BLOCK == 0 && data.len() >= 256 * 1024 {
            self.drain();
            self.media[off as usize..off as usize + data.len()].copy_from_slice(data);
            self.writes += 1;
            return;
        }
        let mut drains = 0;
        loop {
            match self.runs.put(off, data) {
                Ok(()) => break,
                Err(Need::Drain) => {
                    drains += 1;
                    // (review 1: a drained set always takes the write: no endless drains)
                    assert!(drains < 2, "a write fits an empty set");
                    self.drain();
                }
                Err(Need::TooBig) => {
                    self.drain();
                    self.media[off as usize..off as usize + data.len()].copy_from_slice(data);
                    self.writes += 1;
                    return;
                }
                Err(Need::WriteRun(i)) => {
                    let r = self.runs.take_run(i);
                    self.write_runs(vec![r]);
                }
                Err(Need::Block(b)) => {
                    let d = self.read_block(b);
                    self.runs.fill(b, &d, off, data.len());
                }
            }
        }
        assert!(self.runs.runs.len() <= RUNS);
        assert!(self.runs.bytes() <= TOTAL + 2 * BLOCK);
    }

    /// `wb_read`
    fn read(&mut self, off: u64, len: usize) -> Vec<u8> {
        let mut buf = if self.runs.covers(off, len) { vec![0xEE; len] } else { self.media[off as usize..off as usize + len].to_vec() };
        self.runs.overlay(off, &mut buf);
        buf
    }
}

/// A small random number generator (xorshift).
struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
    fn below(&mut self, n: u64) -> u64 {
        self.next() % n
    }
}

#[test]
fn mkfs_fat_pattern_is_a_few_large_writes() {
    // mkfs.fat -F32 of a 3.8 GB stick: 32 reserved sectors one by one, the boot sector and
    // its backup again, then two FATs of 7,400 sectors each, one sector at a time, the root
    // cluster: about 15,000 writes of 512 bytes, all next to each other
    let mut d = Disk::new(16 << 20);
    let mut want = d.media.clone();
    let mut w = |d: &mut Disk, off: u64, data: &[u8]| {
        want[off as usize..off as usize + data.len()].copy_from_slice(data);
        d.write(off, data);
    };
    let sector = |v: u8| vec![v; 512];
    for s in 0..32u64 {
        w(&mut d, s * 512, &sector(0));
    }
    w(&mut d, 0, &[0xEB; 90]); // the boot sector's first 90 bytes (struct msdos_boot_sector)
    w(&mut d, 6 * 512, &sector(0xB0));
    let mut n = 0;
    for f in 0..2u64 {
        for s in 0..7400u64 {
            w(&mut d, (32 + f * 7400 + s) * 512, &sector(if s == 0 { 0xF8 } else { 0 }));
            n += 1;
        }
    }
    w(&mut d, (32 + 2 * 7400) * 512, &vec![0u8; 4096]);
    d.drain();
    assert_eq!(d.media, want);
    assert_eq!(d.reads, 0, "no block read first");
    // 7.3 MiB in 1 MiB runs (before: about two requests per sector, 30,000)
    assert!(d.writes <= 9, "{} disk writes for {} sector writes", d.writes, n);
}

#[test]
fn partial_sector_reads_the_block_once() {
    let mut d = Disk::new(1 << 20);
    let mut want = d.media.clone();
    for (off, len) in [(100u64, 10usize), (4000, 200), (8192 + 7, 1)] {
        let data: Vec<u8> = (0..len).map(|i| i as u8 ^ 0x5A).collect();
        want[off as usize..off as usize + len].copy_from_slice(&data);
        d.write(off, &data);
    }
    assert_eq!(d.reads, 3, "blocks 0, 1 (the write over 4096) and 2 are read once each");
    assert_eq!(d.read(0, 3 * 4096), want[..3 * 4096]);
    d.drain();
    assert_eq!(d.media, want);
    assert_eq!(d.reads, 3);
}

#[test]
fn reads_see_the_run_and_the_disk() {
    let mut d = Disk::new(1 << 20);
    let mut want = d.media.clone();
    let data = vec![0x11u8; 1024];
    d.write(512, &data);
    want[512..1536].copy_from_slice(&data);
    assert_eq!(d.read(0, 4096), want[..4096]);
    assert_eq!(d.read(700, 10), want[700..710]);
    assert!(d.runs.covers(512, 1024));
    assert!(!d.runs.covers(0, 1024));
    // the run's whole sectors cover the read: the disk is not needed
    assert_eq!(d.read(600, 100), want[600..700]);
    assert_eq!(d.media[512], (512 * 7 + 3) as u8, "not on the disk yet");
}

#[test]
fn writes_elsewhere_make_more_runs() {
    let mut d = Disk::new(8 << 20);
    d.write(0, &[1u8; 512]);
    d.write(4 << 20, &[2u8; 512]);
    assert_eq!(d.writes, 0);
    assert_eq!(d.runs.runs.len(), 2);
    // a write just before a run joins it (the run grows down)
    d.write((4 << 20) - 512, &[3u8; 512]);
    assert_eq!(d.runs.runs.len(), 2);
    // a write bridging two runs needs them written first
    d.write(4096, &[4u8; 512]);
    d.write(3 * 4096, &[5u8; 512]);
    assert_eq!(d.runs.runs.len(), 3);
    d.write(4096 + 512, &vec![6u8; 2 * 4096]);
    assert_eq!(d.writes, 3, "the three runs written");
    d.drain();
    assert_eq!(d.media[(4 << 20) - 1], 3);
    assert_eq!(d.media[4 << 20], 2);
    assert_eq!(d.media[0], 1);
    assert_eq!(d.media[4096], 4);
    assert_eq!(d.media[4096 + 512], 6);
    assert_eq!(d.media[3 * 4096], 6, "the later write wins");
}

#[test]
fn fat_driver_pattern_keeps_its_runs() {
    // fusefatfs after each FUSE write: the file's clusters, a FAT sector, the directory entry's
    // sector (the same two sectors again and again)
    let mut d = Disk::new(64 << 20);
    let mut want = d.media.clone();
    let mut data_at = 8u64 << 20;
    for i in 0..400u64 {
        let chunk = vec![i as u8; 128 * 1024];
        for (off, buf) in [(data_at, &chunk[..]), (40 * 512 + (i / 64) * 512, &[i as u8; 512][..]), (4 << 20, &[i as u8; 512][..])] {
            want[off as usize..off as usize + buf.len()].copy_from_slice(buf);
            d.write(off, buf);
        }
        data_at += 128 * 1024;
    }
    d.drain();
    assert_eq!(d.media, want);
    // 50 MiB of data in 1 MiB runs, the FAT and directory blocks rewritten in memory
    assert!(d.writes < 160, "{} disk writes", d.writes);
    assert!(d.reads <= 4, "{} block reads", d.reads);
}

#[test]
fn the_run_stays_within_its_limit() {
    let mut d = Disk::new(8 << 20);
    for s in 0..(3 << 20) / 512 {
        d.write(s * 512, &[s as u8; 512]);
    }
    assert!(d.writes >= 2);
    d.drain();
    for s in 0..(3 << 20) / 512usize {
        assert_eq!(d.media[s * 512], s as u8);
    }
}

#[test]
fn random_writes_and_reads_match_a_plain_disk() {
    for seed in 1..40u64 {
        let mut r = Rng(seed.wrapping_mul(0x9E37_79B9_7F4A_7C15));
        let size = 4 << 20;
        let mut d = Disk::new(size);
        let mut want = d.media.clone();
        for _ in 0..400 {
            let near = d.runs.runs.first().map_or(0, |r| r.start) * BLOCK as u64;
            let off = match r.below(4) {
                0 => r.below(size as u64 - 70_000),
                1 => (near + r.below(16384)).min(size as u64 - 70_000),
                2 => near.saturating_sub(r.below(8192)),
                _ => r.below(64) * 512,
            };
            let len = match r.below(4) {
                0 => 512,
                1 => 1 + r.below(5000) as usize,
                2 => 4096 * (1 + r.below(16) as usize),
                _ => 1 + r.below(65_000) as usize,
            };
            if r.below(3) == 0 {
                assert_eq!(d.read(off, len), want[off as usize..off as usize + len], "seed {}", seed);
            } else {
                let data: Vec<u8> = (0..len).map(|_| r.next() as u8).collect();
                want[off as usize..off as usize + len].copy_from_slice(&data);
                d.write(off, &data);
            }
            if r.below(50) == 0 {
                d.drain();
                assert_eq!(d.media, want, "seed {}", seed);
            }
        }
        d.drain();
        assert_eq!(d.media, want, "seed {}", seed);
    }
}

// review 1: writes bigger than a run, unaligned or at an unaligned offset, are not gathered
// (they made the glue drain forever); random sizes up to 2.5 MiB at random offsets match a
// plain disk
#[test]
fn big_unaligned_writes_go_straight() {
    let mut d = Disk::new(8 << 20);
    let mut want = d.media.clone();
    for (off, len) in [(0u64, (2 << 20) + 512), (512, 1 << 20), (0, (1 << 20) + 512), (4096 - 1, (1 << 20) - 4096 + 2), (100, 3 << 20)] {
        let data: Vec<u8> = (0..len).map(|i| (i * 13 + off as usize) as u8).collect();
        d.write(4096 * 3 + 7, &[1u8; 100]);
        want[4096 * 3 + 7..4096 * 3 + 107].fill(1);
        d.write(off, &data);
        want[off as usize..off as usize + len].copy_from_slice(&data);
        assert!(d.runs.is_empty(), "drained before the big write");
        assert_eq!(d.media, want, "{} bytes at {}", len, off);
    }
    let mut r = Rng(0x1234_5678_9ABC_DEF1);
    for _ in 0..300 {
        let len = 1 + r.below(5 << 19) as usize;
        let off = r.below((8 << 20) - len as u64);
        let data: Vec<u8> = (0..len).map(|_| r.next() as u8).collect();
        d.write(off, &data);
        want[off as usize..off as usize + len].copy_from_slice(&data);
        if r.below(10) == 0 {
            let at = r.below(8 << 19);
            assert_eq!(d.read(at, 70_000), want[at as usize..at as usize + 70_000]);
        }
    }
    d.drain();
    assert_eq!(d.media, want);
    let mut small = Runs::new(8192, 4, 1 << 20);
    assert_eq!(small.put(100, &[1u8; 8192]), Err(Need::TooBig), "three blocks for a two-block run");
    let mut tight = Runs::new(MAX, 4, 8192);
    assert_eq!(tight.put(0, &[1u8; 12288]), Err(Need::TooBig), "more than the whole set");
}

#[test]
fn big_aligned_writes_go_straight() {
    let mut d = Disk::new(8 << 20);
    d.write(512, &[9u8; 512]);
    d.write(1 << 20, &vec![7u8; 1 << 20]);
    assert_eq!(d.writes, 2, "the run, then the write");
    assert!(d.runs.is_empty());
    assert_eq!(d.media[512], 9);
}

#[test]
fn set_limits() {
    let mut r = Runs::new(MAX, 2, 3 * 4096);
    assert_eq!(r.put(0, &[1u8; 4096]), Ok(()));
    assert_eq!(r.put(1 << 20, &[1u8; 4096]), Ok(()));
    assert_eq!(r.put(2 << 20, &[1u8; 4096]), Err(Need::Drain), "two runs at most");
    assert_eq!(r.put(4096, &[1u8; 8192]), Err(Need::Drain), "three blocks at most");
    let mut one = Runs::new(8192, 4, 1 << 20);
    one.put(0, &[1u8; 8192]).unwrap();
    assert_eq!(one.put(8192, &[1u8; 512]), Err(Need::WriteRun(0)), "a full run is written alone");
    assert_eq!(r.put(4096, &[1u8; 4096]), Ok(()));
    assert_eq!(r.put((1 << 20) + 100, &[1u8; 10]), Ok(()), "inside a run");
    assert_eq!(r.put(3 << 20, &[1u8; 100]), Err(Need::Drain));
    let v = r.take();
    assert_eq!(v.iter().map(|x| x.start).collect::<Vec<_>>(), vec![0, 256]);
    assert!(r.is_empty());
    assert_eq!(r.put(3 << 20, &[1u8; 100]), Err(Need::Block(768)), "no run made for a write that needs a block");
    assert!(r.runs.is_empty());
}

#[test]
fn joins_rules() {
    let mut r = Run::new(0);
    assert!(r.joins(5 << 20, 512, MAX), "an empty run takes any write");
    assert!(!r.joins(0, MAX + 1, MAX));
    r.put(8192, &[1u8; 512]).unwrap();
    assert_eq!((r.start, r.end()), (2, 3));
    assert!(r.joins(12288, 10, MAX), "touching after");
    assert!(r.joins(4096, 4096, MAX), "touching before");
    assert!(!r.joins(16384, 10, MAX), "a block apart");
    assert!(!r.joins(0, 4096, MAX), "a block apart before");
    assert_eq!(r.put(8192 + 600, &[2u8; 10]), Err(NeedBlock(2)), "part of a sector not held");
    assert_eq!(r.put(8192 + 100, &[2u8; 10]), Ok(()), "part of a sector held");
}

#[test]
fn read_ahead_of_small_reads_in_a_row() {
    use wbuf::Ahead;
    let disk: Vec<u8> = (0..1 << 20).map(|i: u32| (i * 13) as u8).collect();
    let mut a = Ahead::new();
    let max = 240 * 1024;
    let fetched = core::cell::Cell::new(0);
    let read = |a: &mut Ahead, off: u64, len: usize| -> Vec<u8> {
        let mut buf = vec![0u8; len];
        if !a.get(off, &mut buf) {
            match a.plan(off, len, max, disk.len() as u64) {
                Some((at, n)) => {
                    fetched.set(fetched.get() + 1);
                    a.set(at, disk[at as usize..at as usize + n].to_vec());
                    assert!(a.get(off, &mut buf));
                }
                None => buf.copy_from_slice(&disk[off as usize..off as usize + len]),
            }
        }
        a.seen(off, len);
        buf
    };
    // the first read is not in a row; then 32 KiB clusters one after another
    let mut off = 65536u64;
    for _ in 0..30 {
        assert_eq!(read(&mut a, off, 32768), disk[off as usize..off as usize + 32768]);
        off += 32768;
    }
    assert_eq!(fetched.get(), 5, "29 reads of 32 KiB in a row (928 KiB): 5 pieces of 240 KiB, not 29 reads");
    // up to the disk's end
    let end = disk.len() as u64 - 4096;
    read(&mut a, end - 8192, 8192);
    assert_eq!(read(&mut a, end, 4096), disk[end as usize..]);
    // a large read is not read ahead; a write drops what was read
    assert_eq!(a.plan(0, max, max, disk.len() as u64), None);
    a.clear();
    let mut b = [0u8; 16];
    assert!(!a.get(end, &mut b));
}
