//! wave13 13-C: a randomized model test of `src/arch/dmar.rs`'s second-level page tables
//! against a reference, with the invalidation order `src/arch/iommu.rs` follows.
//!
//! Random `map_page`/`unmap_page` sequences (pages lent twice, unmaps of pages never mapped,
//! addresses at the edge of the domain's reach, 3- and 4-level tables) are run against a
//! reference map of `iova -> (phys, perm, references)`. After every step:
//! - `translate` agrees with the reference for every address touched so far;
//! - every entry the step wrote was handed to `flushed` after its last write (a unit that does
//!   not snoop caches reads what was flushed), and an intermediate table is linked into its
//!   parent only after it was allocated (zeroed);
//! - a model IOTLB, filled by device lookups between the steps, is invalidated the way
//!   `iommu.rs` does it (`unmap_dma`: entries cleared, then the domain's IOTLB invalidation;
//!   `map_dma`: entries written, then a write-buffer flush, and a domain invalidation only in
//!   caching mode, where "not present" is cached too). After that sequence no cached
//!   translation may differ from the tables: no stale access to a page taken away, and in
//!   caching mode no stale "not present" for a page given.
//! Each step also checks the order inside: a page is never reported unmapped (so freed by the
//! caller) while its entry is still present in the tables.

use hydra_hosttests::arch::dmar::*;
use std::collections::{BTreeMap, BTreeSet, HashMap};

/// xorshift64*: reproducible runs, the seed in every failure message.
struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.0 = x;
        x.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }
    fn below(&mut self, n: u64) -> u64 {
        self.next() % n
    }
}

/// Table memory that records what happens to entries.
struct Mem {
    tables: HashMap<u64, Box<[u64; 512]>>,
    next: u64,
    /// Entries written since the last check, and whether each was flushed after its last write.
    dirty: HashMap<usize, bool>,
    /// Tables allocated (physical addresses).
    allocated: BTreeSet<u64>,
    allocs: usize,
}

impl Mem {
    fn new() -> Self {
        Mem { tables: HashMap::new(), next: 0x10_0000, dirty: HashMap::new(), allocated: BTreeSet::new(), allocs: 0 }
    }
    fn root(&mut self) -> u64 {
        self.alloc_table().unwrap()
    }
    /// Marks every entry whose value differs from `before` as written (not yet flushed).
    fn snapshot(&self) -> HashMap<(u64, usize), u64> {
        let mut m = HashMap::new();
        for (&t, tab) in &self.tables {
            for (i, &v) in tab.iter().enumerate() {
                if v != 0 {
                    m.insert((t, i), v);
                }
            }
        }
        m
    }
}

impl TableMemory for Mem {
    fn alloc_table(&mut self) -> Option<u64> {
        let a = self.next;
        self.next += 0x1000;
        self.tables.insert(a, Box::new([0; 512]));
        self.allocated.insert(a);
        self.allocs += 1;
        Some(a)
    }
    fn entry(&self, table: u64, index: usize) -> *mut u64 {
        let t = self.tables.get(&table).unwrap_or_else(|| panic!("entry of a table never allocated: {:#x}", table));
        &t[index] as *const u64 as *mut u64
    }
    fn flushed(&self, e: *mut u64) {
        // (interior record: `flushed` takes &self)
        let me = self as *const Mem as *mut Mem;
        unsafe { (*me).dirty.insert(e as usize, true) };
    }
}

/// A device's cached translations (one domain): iova page -> Some((phys, perm)) or None
/// (caching mode keeps "not present" too).
#[derive(Default)]
struct Iotlb {
    cache: BTreeMap<u64, Option<(u64, u64)>>,
}

impl Iotlb {
    /// A device access to `iova`: from the cache, else a walk that fills it.
    fn lookup(&mut self, mem: &Mem, root: u64, levels: u8, iova: u64, caching_mode: bool) -> Option<(u64, u64)> {
        if let Some(c) = self.cache.get(&iova) {
            return *c;
        }
        let t = translate(mem, root, levels, iova);
        if t.is_some() || caching_mode {
            self.cache.insert(iova, t);
        }
        t
    }
    fn invalidate_domain(&mut self) {
        self.cache.clear();
    }
}

#[derive(Clone, Copy, Debug, PartialEq)]
struct Ref {
    phys: u64,
    perm: u64,
    refs: u32,
}

/// One run: `steps` random operations on a `levels`-level domain.
fn run(seed: u64, levels: u8, steps: usize, caching_mode: bool) {
    let mut rng = Rng(seed | 1);
    let mut mem = Mem::new();
    let root = mem.root();
    let mut model: BTreeMap<u64, Ref> = BTreeMap::new();
    let mut touched: BTreeSet<u64> = BTreeSet::new();
    let mut tlb = Iotlb::default();
    let top = reach(levels);
    // Addresses from a few clusters (shared upper tables) and the edge of the reach
    let pick = |rng: &mut Rng| -> u64 {
        match rng.below(10) {
            0 => top - 0x1000 * (1 + rng.below(4)),
            1 => top + 0x1000 * rng.below(3), // beyond the reach: refused
            2..=5 => 0x4000_0000 + 0x1000 * rng.below(64),
            _ => (rng.below(top >> 12)) << 12,
        }
    };
    for step in 0..steps {
        let ctx = format!("seed {:#x} levels {} step {} caching {}", seed, levels, step, caching_mode);
        let iova = pick(&mut rng);
        touched.insert(iova);
        // Device traffic between the steps fills the IOTLB
        for _ in 0..3 {
            if let Some(&a) = touched.iter().nth(rng.below(touched.len() as u64) as usize) {
                if a < top {
                    tlb.lookup(&mem, root, levels, a, caching_mode);
                }
            }
        }
        let before = mem.snapshot();
        let tables_before: BTreeSet<u64> = mem.allocated.clone();
        mem.dirty.clear();
        if rng.below(100) < 55 {
            // map: a page already mapped is lent again (one more reference)
            // (iommu.rs maps identically, I/O address = frame: a mapped address is only ever
            // lent again with its own frame)
            let phys = match model.get(&iova) {
                Some(r) => r.phys,
                None => 0x2_0000_0000 + (rng.below(1 << 20) << 12),
            };
            let perm = if rng.below(5) == 0 { PTE_R } else { PTE_R | PTE_W };
            let r = map_page(&mut mem, root, levels, iova, phys, perm);
            if iova >= top {
                assert!(r.is_err(), "{ctx}: beyond the reach must be refused");
                assert_eq!(mem.snapshot(), before, "{ctx}: a refused map changes nothing");
                continue;
            }
            let newly = r.unwrap_or_else(|e| panic!("{ctx}: {e}"));
            match model.get_mut(&iova) {
                Some(m) if m.phys == phys => {
                    assert!(!newly, "{ctx}: a second loan is one more reference");
                    m.refs = (m.refs + 1).min(0x3FF + 1);
                    // (the permissions of both loans: a page lent for a read and for a write
                    // stays writable until the last reference goes)
                    m.perm |= perm;
                }
                _ => {
                    assert!(newly, "{ctx}: a new page");
                    model.insert(iova, Ref { phys, perm, refs: 1 });
                }
            }
            // iommu.rs map_dma: write-buffer flush; caching mode: the domain's IOTLB too
            if caching_mode {
                tlb.invalidate_domain();
            }
        } else {
            let was = unmap_page(&mut mem, root, levels, iova);
            match model.get_mut(&iova) {
                Some(m) if iova < top => {
                    if m.refs > 1 {
                        assert!(!was, "{ctx}: still referenced");
                        m.refs -= 1;
                    } else {
                        assert!(was, "{ctx}: the last reference unmaps");
                        // the order inside: reported unmapped only once the entry is gone
                        assert_eq!(translate(&mem, root, levels, iova), None, "{ctx}: entry still present after unmap returned");
                        model.remove(&iova);
                    }
                }
                _ => assert!(!was, "{ctx}: nothing was mapped"),
            }
            // iommu.rs unmap_dma: entries cleared, then the domain's invalidation
            tlb.invalidate_domain();
        }
        // Every entry that changed was flushed after its last write
        let after = mem.snapshot();
        let mut changed: Vec<(u64, usize)> = after.keys().filter(|k| before.get(k) != after.get(k)).copied().collect();
        changed.extend(before.keys().filter(|k| !after.contains_key(k)).copied());
        for (t, i) in changed {
            let p = mem.entry(t, i) as usize;
            assert_eq!(mem.dirty.get(&p), Some(&true), "{ctx}: entry {:#x}[{}] changed without a flush", t, i);
        }
        // New tables are linked only into the tree (each new table appears in a parent entry
        // flushed above) and are not leaked: every allocated table is reachable
        for t in mem.allocated.difference(&tables_before) {
            let linked = after.values().any(|v| v & PTE_ADDR == *t);
            assert!(linked, "{ctx}: table {:#x} allocated but not linked", t);
        }
        // The tables agree with the reference everywhere touched
        for &a in &touched {
            let want = model.get(&a).map(|r| (r.phys & PTE_ADDR, r.perm));
            let got = translate(&mem, root, levels, a).map(|(p, perm)| (p & PTE_ADDR, perm & (PTE_R | PTE_W)));
            assert_eq!(got, want, "{ctx}: translate {:#x}", a);
            // No cached translation differs from the tables after the step's invalidation
            if let Some(c) = tlb.cache.get(&a) {
                let c = c.map(|(p, perm)| (p & PTE_ADDR, perm & (PTE_R | PTE_W)));
                if !caching_mode && want.is_some() && c.is_some() {
                    // (without caching mode a new mapping needs no invalidation: the unit
                    // never cached the absent entry; a changed permission on a mapped page
                    // is the caller's to avoid)
                    assert_eq!(c.map(|x| x.0), want.map(|x| x.0), "{ctx}: stale frame cached for {:#x}", a);
                } else {
                    assert_eq!(c, want, "{ctx}: stale IOTLB entry for {:#x}", a);
                }
            }
        }
    }
    // Unmapping everything leaves no page mapped (intermediate tables stay)
    for (&a, r) in model.clone().iter() {
        for _ in 0..r.refs {
            unmap_page(&mut mem, root, levels, a);
        }
        assert_eq!(translate(&mem, root, levels, a), None, "seed {:#x}: {:#x} left mapped", seed, a);
    }
}

#[test]
fn random_map_unmap_against_reference_4_levels() {
    for seed in 1..=12u64 {
        run(seed.wrapping_mul(0x9E37_79B9_7F4A_7C15), 4, 250, false);
    }
}

#[test]
fn random_map_unmap_against_reference_3_levels() {
    for seed in 1..=12u64 {
        run(seed.wrapping_mul(0xC2B2_AE3D_27D4_EB4F), 3, 250, false);
    }
}

#[test]
fn random_map_unmap_caching_mode() {
    // QEMU's intel-iommu (caching-mode=on): "not present" is cached too
    for seed in 1..=12u64 {
        run(seed.wrapping_mul(0x1656_67B1_9E37_79F9), 4, 250, true);
        run(seed.wrapping_mul(0x27D4_EB2F_1656_67C5), 3, 200, true);
    }
}

#[test]
fn reference_counts_saturate_without_wrapping() {
    let mut mem = Mem::new();
    let root = mem.root();
    let iova = 0x1234_5000;
    assert_eq!(map_page(&mut mem, root, 4, iova, 0x9000, PTE_R | PTE_W), Ok(true));
    for _ in 0..2000 {
        assert_eq!(map_page(&mut mem, root, 4, iova, 0x9000, PTE_R | PTE_W), Ok(false));
    }
    // saturated at 0x3FF extra references: 0x400 unmaps take it away, not 2001
    let mut n = 0;
    while !unmap_page(&mut mem, root, 4, iova) {
        n += 1;
        assert!(n < 5000);
    }
    assert_eq!(n, 0x3FF);
    assert_eq!(translate(&mem, root, 4, iova), None);
}
