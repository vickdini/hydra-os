//! wave16 GS: a process's descriptor slots, in chunks of [`CHUNK`] made when one of their
//! slots is first used and freed when their last one closes (Linux's table is one array of
//! pointers; with a hard `RLIMIT_NOFILE` of 524288 a dense array of whole descriptors would
//! make `dup2(0, 524287)` cost tens of megabytes of kernel heap, copied by every `fork`).
//!
//! - Memory follows the open descriptors: one chunk per 64 slots in use, plus one pointer per
//!   64 slots up to the highest open one.
//! - Each chunk has a bitmap of its used slots and one of their close-on-exec flags.
//! - The lowest free slot comes from a hint (every slot below it is in use: Linux's
//!   `next_fd`) and the chunks' bitmaps, so filling a table costs no more than its chunks.
//!
//! Generic over the descriptor type for the host tests (`tests/host-w16-s`).

use alloc::boxed::Box;
use alloc::vec::Vec;

/// Slots per chunk (one bit each in a chunk's bitmaps).
pub const CHUNK: usize = 64;

#[derive(Clone)]
struct Chunk<T> {
    d: [Option<T>; CHUNK],
    /// Bit `b`: slot `b` holds a descriptor.
    used: u64,
    /// Bit `b`: slot `b`'s close-on-exec flag (only for used slots).
    cloexec: u64,
}

/// The slots (see the module's text).
#[derive(Clone)]
pub struct Slots<T> {
    chunks: Vec<Option<Box<Chunk<T>>>>,
    /// Every slot below it is in use.
    free_hint: usize,
    /// How many slots are in use.
    open: usize,
}

impl<T: Clone> Default for Slots<T> {
    fn default() -> Self {
        Self::new()
    }
}

impl<T: Clone> Slots<T> {
    /// No slot in use.
    pub const fn new() -> Self {
        Self { chunks: Vec::new(), free_hint: 0, open: 0 }
    }

    /// One past the highest slot that may be in use (a multiple of [`CHUNK`]).
    pub fn len(&self) -> usize {
        self.chunks.len() * CHUNK
    }

    /// Whether no slot is in use.
    pub fn is_empty(&self) -> bool {
        self.open == 0
    }

    /// How many slots are in use.
    pub fn open(&self) -> usize {
        self.open
    }

    /// How many chunks exist (the host tests' memory check).
    pub fn chunks_made(&self) -> usize {
        self.chunks.iter().filter(|c| c.is_some()).count()
    }

    /// Slot `i`'s descriptor.
    pub fn get(&self, i: usize) -> Option<&T> {
        self.chunks.get(i / CHUNK)?.as_ref()?.d[i % CHUNK].as_ref()
    }

    /// Slot `i`'s descriptor, to change in place (its flags stay).
    pub fn get_mut(&mut self, i: usize) -> Option<&mut T> {
        self.chunks.get_mut(i / CHUNK)?.as_mut()?.d[i % CHUNK].as_mut()
    }

    /// Puts `v` in slot `i` (close-on-exec off), or empties it (`None`); the slot's
    /// previous descriptor.
    pub fn set(&mut self, i: usize, v: Option<T>) -> Option<T> {
        let Some(v) = v else { return self.take(i) };
        let (c, b) = (i / CHUNK, i % CHUNK);
        if self.chunks.len() <= c {
            self.chunks.resize_with(c + 1, || None);
        }
        let ch = self.chunks[c].get_or_insert_with(|| Box::new(Chunk { d: core::array::from_fn(|_| None), used: 0, cloexec: 0 }));
        ch.used |= 1 << b;
        ch.cloexec &= !(1 << b);
        let old = ch.d[b].replace(v);
        if old.is_none() {
            self.open += 1;
        }
        old
    }

    /// Empties slot `i`; its descriptor (`None`: it was empty).
    pub fn take(&mut self, i: usize) -> Option<T> {
        let (c, b) = (i / CHUNK, i % CHUNK);
        let ch = self.chunks.get_mut(c)?.as_mut()?;
        let v = ch.d[b].take()?;
        ch.used &= !(1 << b);
        ch.cloexec &= !(1 << b);
        self.open -= 1;
        if ch.used == 0 {
            self.chunks[c] = None;
            while matches!(self.chunks.last(), Some(None)) {
                self.chunks.pop();
            }
            if self.chunks.capacity() > 64 && self.chunks.len() < self.chunks.capacity() / 4 {
                self.chunks.shrink_to_fit();
            }
        }
        if i < self.free_hint {
            self.free_hint = i;
        }
        Some(v)
    }

    /// The lowest free slot in `min..limit`.
    pub fn lowest_free(&self, min: usize, limit: usize) -> Option<usize> {
        let start = min.max(self.free_hint);
        let mut c = start / CHUNK;
        loop {
            let base = c * CHUNK;
            if base >= limit {
                return None;
            }
            let used = self.chunks.get(c).and_then(|x| x.as_ref()).map_or(0, |x| x.used);
            let mut free = !used;
            if start > base {
                free &= !0u64 << (start - base);
            }
            if free != 0 {
                let i = base + free.trailing_zeros() as usize;
                return (i < limit).then_some(i);
            }
            c += 1;
        }
    }

    /// Puts `v` in the lowest free slot in `min..limit`; the slot (`Err(v)`: none is free).
    pub fn alloc(&mut self, min: usize, limit: usize, v: T) -> Result<usize, T> {
        let Some(i) = self.lowest_free(min, limit) else { return Err(v) };
        self.set(i, Some(v));
        if min <= self.free_hint {
            // (every slot from the hint up to `i` was in use)
            self.free_hint = i + 1;
        }
        Ok(i)
    }

    /// Slot `i`'s close-on-exec flag.
    pub fn cloexec(&self, i: usize) -> bool {
        self.chunks.get(i / CHUNK).and_then(|c| c.as_ref()).is_some_and(|c| c.cloexec & (1 << (i % CHUNK)) != 0)
    }

    /// Sets slot `i`'s close-on-exec flag (nothing for an empty slot).
    pub fn set_cloexec(&mut self, i: usize, on: bool) {
        if let Some(c) = self.chunks.get_mut(i / CHUNK).and_then(|c| c.as_mut()) {
            let bit = 1u64 << (i % CHUNK);
            if c.used & bit != 0 {
                if on {
                    c.cloexec |= bit;
                } else {
                    c.cloexec &= !bit;
                }
            }
        }
    }

    /// The slots in use, lowest first.
    pub fn iter(&self) -> impl Iterator<Item = (usize, &T)> {
        self.chunks.iter().enumerate().filter_map(|(c, ch)| ch.as_ref().map(|ch| (c, ch))).flat_map(|(c, ch)| ch.d.iter().enumerate().filter_map(move |(b, d)| d.as_ref().map(|d| (c * CHUNK + b, d))))
    }

    /// The numbers of the slots in use, lowest first.
    pub fn indices(&self) -> Vec<usize> {
        self.iter().map(|(i, _)| i).collect()
    }
}
