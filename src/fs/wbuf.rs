//! # Gathered writes of a removable disk (wave 23, group 23-U)
//!
//! Runs of a disk's 4 KiB blocks holding data a program wrote and the disk has not got yet,
//! with one bit per 512-byte sector saying which bytes are written. [`super::blockdev`] keeps
//! a few runs per USB disk ([`Runs`]): a program's small writes next to each other (mkfs.fat
//! writes its FATs one 512-byte sector at a time: 15,000 writes for a 4 GB stick) become a
//! few large disk writes, a write of part of a block no longer reads the block first, and a
//! FAT driver's writes of file data, its FAT sector and its directory entry, again and again,
//! stay three runs. Reads of the disk see the runs ([`Runs::overlay`]); they are written when
//! a write does not fit, at `fsync`, `sync` and the writer's close, and a second after the
//! first write.
//!
//! Pure logic, host-tested (`tests/host-w23-u`).

use alloc::vec::Vec;

/// Bytes of a block.
pub const BLOCK: usize = 4096;
/// Bytes of a sector (the unit of [`Run::valid`]).
pub const SECTOR: usize = 512;
/// All eight sectors of a block written.
const FULL: u8 = 0xFF;

/// A write that needs the disk's copy of a block first: it covers part of a sector the run
/// does not hold yet. The caller reads `block` and gives it to [`Run::fill`].
#[derive(Debug, PartialEq, Eq)]
pub struct NeedBlock(pub u64);

/// What a write into [`Runs`] needs first.
#[derive(Debug, PartialEq, Eq)]
pub enum Need {
    /// The disk's copy of this block ([`Runs::fill`]), then the write again.
    Block(u64),
    /// The runs written to the disk and emptied ([`Runs::take`]), then the write again.
    Drain,
    /// This run (full) written to the disk ([`Runs::take_run`]), then the write again.
    WriteRun(usize),
    /// (review 1) The write's blocks are more than a run or the whole set may hold: not
    /// gathered (the runs written first, then the write straight to the disk). Without it
    /// such a write asked for a drain again and again.
    TooBig,
}

/// A disk's runs: none touches another; at most `count` of them, each at most `run_max`
/// bytes, all together at most `total` bytes (soft: a block filled may pass it).
pub struct Runs {
    /// The runs, in no order.
    pub runs: Vec<Run>,
    run_max: usize,
    count: usize,
    total: usize,
}

impl Runs {
    /// No runs, with these limits.
    pub const fn new(run_max: usize, count: usize, total: usize) -> Runs {
        Runs { runs: Vec::new(), run_max, count, total }
    }

    /// Bytes held (whole blocks).
    pub fn bytes(&self) -> usize {
        self.runs.iter().map(|r| r.bytes()).sum()
    }

    /// Whether nothing is held.
    pub fn is_empty(&self) -> bool {
        self.runs.iter().all(|r| r.is_empty())
    }

    /// The runs, by block, leaving none.
    pub fn take(&mut self) -> Vec<Run> {
        let mut v: Vec<Run> = core::mem::take(&mut self.runs).into_iter().filter(|r| !r.is_empty()).collect();
        v.sort_by_key(|r| r.start);
        v
    }

    /// Run `i`, leaving the others.
    pub fn take_run(&mut self, i: usize) -> Run {
        self.runs.swap_remove(i)
    }

    /// Puts runs back (a drain that could not write them now).
    pub fn restore(&mut self, runs: Vec<Run>) {
        self.runs.extend(runs);
    }

    /// Copies `src`, written at byte `off`, into the run its blocks touch (or a new one).
    pub fn put(&mut self, off: u64, src: &[u8]) -> Result<(), Need> {
        if src.is_empty() {
            return Ok(());
        }
        let (first, end) = blocks_of(off, src.len());
        if (end - first) as usize * BLOCK > self.run_max.min(self.total) {
            return Err(Need::TooBig);
        }
        let touched: Vec<usize> = (0..self.runs.len()).filter(|&i| !self.runs[i].valid.is_empty() && self.runs[i].joins(off, src.len(), usize::MAX)).collect();
        let i = match touched[..] {
            [] => {
                if self.runs.len() >= self.count || self.bytes() + (end - first) as usize * BLOCK > self.total || (end - first) as usize * BLOCK > self.run_max {
                    return Err(Need::Drain);
                }
                // (a write needing a block first makes no run yet: `fill` does)
                let mut r = Run::new(first);
                r.put(off, src).map_err(|NeedBlock(b)| Need::Block(b))?;
                self.runs.push(r);
                return Ok(());
            }
            [i] => i,
            _ => return Err(Need::Drain), // (it would join two runs)
        };
        let r = &self.runs[i];
        let grown = (end.max(r.end()) - first.min(r.start)) as usize * BLOCK;
        if grown > self.run_max {
            return Err(Need::WriteRun(i)); // (the others stay: a FAT sector is written again soon)
        }
        if self.bytes() - r.bytes() + grown > self.total {
            return Err(Need::Drain);
        }
        self.runs[i].put(off, src).map_err(|NeedBlock(b)| Need::Block(b))
    }

    /// The disk's copy of `block`, asked for by [`Runs::put`] of `len` bytes at `off`, under
    /// what the runs hold: into the run that write touches (or a new one).
    pub fn fill(&mut self, block: u64, disk: &[u8], off: u64, len: usize) {
        match self.runs.iter().position(|r| !r.valid.is_empty() && r.joins(off, len, usize::MAX)) {
            Some(i) => self.runs[i].fill(block, disk),
            None => {
                let mut r = Run::new(block);
                r.fill(block, disk);
                self.runs.push(r);
            }
        }
    }

    /// Whether every byte of `off..off + len` is held (runs never touch: by one run).
    pub fn covers(&self, off: u64, len: usize) -> bool {
        self.runs.iter().any(|r| r.covers(off, len))
    }

    /// [`Run::overlay`] of every run; the bytes that came from them.
    pub fn overlay(&self, off: u64, buf: &mut [u8]) -> usize {
        self.runs.iter().map(|r| r.overlay(off, buf)).sum()
    }
}

/// Written blocks `start..start + valid.len()` of a disk.
pub struct Run {
    /// The first block.
    pub start: u64,
    /// The blocks' bytes (`valid.len() * BLOCK`).
    pub data: Vec<u8>,
    /// Per block: bit `i` = sector `i` of the block holds written data.
    pub valid: Vec<u8>,
}

/// The blocks `first..end` bytes `off..off + len` touch.
fn blocks_of(off: u64, len: usize) -> (u64, u64) {
    let b = BLOCK as u64;
    (off / b, (off + len as u64).div_ceil(b))
}

impl Run {
    /// An empty run at block `start`.
    pub fn new(start: u64) -> Run {
        Run { start, data: Vec::new(), valid: Vec::new() }
    }

    /// One past the last block.
    pub fn end(&self) -> u64 {
        self.start + self.valid.len() as u64
    }

    /// Bytes held (whole blocks).
    pub fn bytes(&self) -> usize {
        self.data.len()
    }

    /// Whether no sector is held.
    pub fn is_empty(&self) -> bool {
        self.valid.iter().all(|&v| v == 0)
    }

    /// Whether a write of `len` bytes at byte `off` may go into this run: its blocks touch or
    /// overlap the run's, and the run stays within `max` bytes. An empty run takes any.
    pub fn joins(&self, off: u64, len: usize, max: usize) -> bool {
        let (first, end) = blocks_of(off, len);
        if self.valid.is_empty() {
            return (end - first) as usize * BLOCK <= max;
        }
        if first > self.end() || end < self.start {
            return false;
        }
        (end.max(self.end()) - first.min(self.start)) as usize * BLOCK <= max
    }

    /// Grows the run to cover blocks `first..end` (new blocks unwritten).
    fn cover(&mut self, first: u64, end: u64) {
        if self.valid.is_empty() {
            self.start = first;
        }
        if first < self.start {
            let n = (self.start - first) as usize;
            self.valid.splice(0..0, core::iter::repeat(0).take(n));
            self.data.splice(0..0, core::iter::repeat(0).take(n * BLOCK));
            self.start = first;
        }
        if end > self.end() {
            let n = (end - self.end()) as usize;
            self.valid.extend(core::iter::repeat(0).take(n));
            self.data.extend(core::iter::repeat(0).take(n * BLOCK));
        }
    }

    /// Copies `src`, written at byte `off`, into the run (which must [`Run::joins`] it). A
    /// sector it covers only in part and the run does not hold yet needs the disk's copy of
    /// its block first: then nothing is copied and that block is asked for.
    pub fn put(&mut self, off: u64, src: &[u8]) -> Result<(), NeedBlock> {
        if src.is_empty() {
            return Ok(());
        }
        let end = off + src.len() as u64;
        let s = SECTOR as u64;
        // The first and the last sector may be covered in part
        for sec in [off / s, (end - 1) / s] {
            let (a, b) = (sec * s, sec * s + s);
            let partial = off > a || end < b;
            let block = a / BLOCK as u64;
            if partial && !self.holds_sector(sec) {
                return Err(NeedBlock(block));
            }
        }
        let (first, last) = blocks_of(off, src.len());
        self.cover(first, last);
        let base = self.start * BLOCK as u64;
        let at = (off - base) as usize;
        self.data[at..at + src.len()].copy_from_slice(src);
        // Every sector touched is now held (the partial ones were held before)
        for sec in off / s..end.div_ceil(s) {
            let rel = sec - self.start * (BLOCK / SECTOR) as u64;
            self.valid[(rel / 8) as usize] |= 1 << (rel % 8);
        }
        Ok(())
    }

    /// Whether the run holds sector `sec` (of the disk, 512-byte units).
    fn holds_sector(&self, sec: u64) -> bool {
        let block = sec / (BLOCK / SECTOR) as u64;
        if block < self.start || block >= self.end() {
            return false;
        }
        self.valid[(block - self.start) as usize] & (1 << (sec % 8)) != 0
    }

    /// The disk's copy of `block` (`BLOCK` bytes) under what the run holds: the sectors not
    /// written yet are taken from it; the block is then held whole. A block outside the run
    /// is added (the run grows to it).
    pub fn fill(&mut self, block: u64, disk: &[u8]) {
        if self.valid.is_empty() {
            self.cover(block, block + 1);
        } else {
            self.cover(block.min(self.start), (block + 1).max(self.end()));
        }
        let i = (block - self.start) as usize;
        let v = self.valid[i];
        for k in 0..BLOCK / SECTOR {
            if v & (1 << k) == 0 {
                let at = i * BLOCK + k * SECTOR;
                self.data[at..at + SECTOR].copy_from_slice(&disk[k * SECTOR..(k + 1) * SECTOR]);
            }
        }
        self.valid[i] = FULL;
    }

    /// Blocks not held whole: before the run is written, the disk's copy of each is needed
    /// ([`Run::fill`]).
    pub fn partial(&self) -> Vec<u64> {
        self.valid.iter().enumerate().filter(|(_, &v)| v != FULL).map(|(i, _)| self.start + i as u64).collect()
    }

    /// Whether every byte of `off..off + len` is held.
    pub fn covers(&self, off: u64, len: usize) -> bool {
        if len == 0 {
            return true;
        }
        let s = SECTOR as u64;
        (off / s..(off + len as u64).div_ceil(s)).all(|sec| self.holds_sector(sec))
    }

    /// Copies what the run holds of bytes `off..off + buf.len()` over `buf` (a read: the disk's
    /// bytes, then this); returns how many bytes came from the run.
    pub fn overlay(&self, off: u64, buf: &mut [u8]) -> usize {
        if buf.is_empty() || self.valid.is_empty() {
            return 0;
        }
        let s = SECTOR as u64;
        let end = off + buf.len() as u64;
        let base = self.start * BLOCK as u64;
        let mut n = 0;
        let first = (off / s).max(self.start * (BLOCK / SECTOR) as u64);
        let last = end.div_ceil(s).min(self.end() * (BLOCK / SECTOR) as u64);
        for sec in first..last {
            if !self.holds_sector(sec) {
                continue;
            }
            let (a, b) = ((sec * s).max(off), (sec * s + s).min(end));
            buf[(a - off) as usize..(b - off) as usize].copy_from_slice(&self.data[(a - base) as usize..(b - base) as usize]);
            n += (b - a) as usize;
        }
        n
    }
}

/// Read-ahead of a disk read in small pieces one after another (exfat-fuse reads a file a
/// cluster, 32 KiB, at a time: each a USB command, about 8 MB/s from a stick that gives 30):
/// such a read fetches the next `max` bytes, and the reads after it are answered from them.
/// Any write to the disk drops them ([`Ahead::clear`]).
pub struct Ahead {
    at: u64,
    data: Vec<u8>,
    /// Where the last read ended.
    next: u64,
}

impl Ahead {
    /// Nothing read ahead.
    pub const fn new() -> Ahead {
        Ahead { at: 0, data: Vec::new(), next: u64::MAX }
    }

    /// Copies bytes `off..off + buf.len()` into `buf` if they were read ahead.
    pub fn get(&self, off: u64, buf: &mut [u8]) -> bool {
        let end = off + buf.len() as u64;
        if self.data.is_empty() || off < self.at || end > self.at + self.data.len() as u64 {
            return false;
        }
        let a = (off - self.at) as usize;
        buf.copy_from_slice(&self.data[a..a + buf.len()]);
        true
    }

    /// For a read of `len` bytes at `off` (not read ahead) on a disk of `bytes`: the piece to
    /// read instead, `(start, length)` (block-aligned, at most `max`), when it follows the last
    /// read and is smaller than `max`.
    pub fn plan(&self, off: u64, len: usize, max: usize, bytes: u64) -> Option<(u64, usize)> {
        if off != self.next || len >= max / 2 {
            return None;
        }
        let start = off - off % BLOCK as u64;
        let n = ((bytes - start).min(max as u64) as usize) / BLOCK * BLOCK;
        (start + n as u64 >= off + len as u64).then_some((start, n))
    }

    /// The bytes read at `at` ([`Ahead::plan`]).
    pub fn set(&mut self, at: u64, data: Vec<u8>) {
        self.at = at;
        self.data = data;
    }

    /// A read of `len` bytes at `off` ended.
    pub fn seen(&mut self, off: u64, len: usize) {
        self.next = off + len as u64;
    }

    /// The disk was written: what was read ahead may be old.
    pub fn clear(&mut self) {
        self.data = Vec::new();
    }
}
