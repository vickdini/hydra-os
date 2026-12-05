//! The global GTT: its entries (Haswell layout, PRM vol 2c "GTT page table entries":
//! address bits 31:12 in place, bits 38:32 in entry bits 10:4, bit 0 valid, cache control
//! in bits 3:1 with 0 = uncached, which scanout wants) and the driver's allocator of
//! graphics addresses for scanout buffers and cursors.

use alloc::vec::Vec;

/// Page size.
pub const PAGE: u64 = 4096;

/// The entry for page `phys` (uncached).
pub fn pte(phys: u64) -> u32 {
    (phys as u32 & 0xFFFF_F000) | (((phys >> 28) as u32) & 0x7F0) | 1
}

/// The page address an entry points to, `None` when invalid.
pub fn pte_addr(e: u32) -> Option<u64> {
    (e & 1 != 0).then(|| (e & 0xFFFF_F000) as u64 | (((e & 0x7F0) as u64) << 28))
}

/// First-fit allocator of graphics addresses in `[base, end)`, in pages.
#[derive(Debug, Clone)]
pub struct Space {
    /// Free ranges (start, length), sorted, merged.
    free: Vec<(u64, u64)>,
}

impl Space {
    /// The range `[base, end)` (page-aligned) is free.
    pub fn new(base: u64, end: u64) -> Space {
        let b = base.div_ceil(PAGE) * PAGE;
        let e = end / PAGE * PAGE;
        Space { free: if e > b { alloc::vec![(b, e - b)] } else { Vec::new() } }
    }

    /// `len` bytes (rounded up to pages, aligned to `align`, a power of two): the address.
    pub fn alloc(&mut self, len: u64, align: u64) -> Option<u64> {
        let len = len.div_ceil(PAGE).max(1) * PAGE;
        let align = align.max(PAGE);
        for i in 0..self.free.len() {
            let (s, l) = self.free[i];
            let a = s.div_ceil(align) * align;
            if a + len > s + l {
                continue;
            }
            let mut parts = Vec::new();
            if a > s {
                parts.push((s, a - s));
            }
            if a + len < s + l {
                parts.push((a + len, s + l - a - len));
            }
            self.free.splice(i..i + 1, parts);
            return Some(a);
        }
        None
    }

    /// Takes the free range `[addr, addr + len)` (whole pages) out of the free list (a
    /// range still shown when a restarted driver starts): whether it was all free.
    pub fn take(&mut self, addr: u64, len: u64) -> bool {
        let a = addr / PAGE * PAGE;
        let e = (addr + len).div_ceil(PAGE) * PAGE;
        let Some(i) = self.free.iter().position(|(s, l)| *s <= a && e <= s + l) else {
            return false;
        };
        let (s, l) = self.free[i];
        let mut parts = Vec::new();
        if a > s {
            parts.push((s, a - s));
        }
        if e < s + l {
            parts.push((e, s + l - e));
        }
        self.free.splice(i..i + 1, parts);
        true
    }

    /// Gives `[addr, addr + len)` back.
    pub fn free(&mut self, addr: u64, len: u64) {
        let len = len.div_ceil(PAGE).max(1) * PAGE;
        let i = self.free.partition_point(|(s, _)| *s < addr);
        self.free.insert(i, (addr, len));
        // Merge with the neighbours
        if i + 1 < self.free.len() && self.free[i].0 + self.free[i].1 == self.free[i + 1].0 {
            self.free[i].1 += self.free[i + 1].1;
            self.free.remove(i + 1);
        }
        if i > 0 && self.free[i - 1].0 + self.free[i - 1].1 == self.free[i].0 {
            self.free[i - 1].1 += self.free[i].1;
            self.free.remove(i);
        }
    }

    /// Free bytes.
    pub fn available(&self) -> u64 {
        self.free.iter().map(|f| f.1).sum()
    }
}
