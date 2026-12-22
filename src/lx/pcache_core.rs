//! # The path and attribute cache's tables and walk (wave 22, group 22-C)
//!
//! The kernel-independent half of [`super::pcache`] (`docs/path-cache-design.md`), so the
//! host tests compile it as it is (`tests/host-w22-c`): three set-associative tables of
//! atomic words (names, attributes, link targets) read without a lock, the walk over them,
//! the `stat`/`statx` encoders, and the fill/forget operations with their generation rules.
//!
//! - **Readers** take no lock: each set has a sequence word (odd while a writer changes the
//!   set); a reader looks through the set's ways in place, copies the entry it finds, and
//!   retries when the word moved, then gives up
//!   ([`Got::Busy`]). Every field is an atomic word, so a torn copy is detected, never
//!   undefined.
//! - **Writers** (fills, forgets) take [`Cache::w`], a spin lock.
//! - **Staleness:** name entries carry the names epoch and their directory's slot
//!   generation ([`DIRGENS`] slots); attribute and link entries the attributes epoch.
//!   Forgetting all names, all attributes, or one directory's names moves one of those on.
//! - **Fills racing forgets:** every forget moves the generation [`Cache::gen`] on and is
//!   kept in a ring of the last [`RING`] forgets; a fill names the generation its call
//!   started at, and each of its records is dropped when a forget since then touched it
//!   (all of them when more than [`RING`] forgets came in between).

use alloc::boxed::Box;
use alloc::vec::Vec;
use core::sync::atomic::{fence, AtomicU32, AtomicU64, Ordering};

/// Ways per set.
pub const WAYS: usize = 8;
/// Name sets (x [`WAYS`] entries) of the small tables ([`Cache::new`]; [`Cache::sized`]
/// multiplies the sets).
pub const NAME_SETS: usize = 4096;
/// Attribute sets.
pub const ATTR_SETS: usize = 2048;
/// Link sets.
pub const LINK_SETS: usize = 128;
/// Longest name kept.
pub const NAME_MAX_KEPT: usize = 48;
/// Longest link target kept.
pub const LINK_MAX_KEPT: usize = 120;
/// Directory generation slots (forgetting a directory's names moves its slot on).
pub const DIRGENS: usize = 4096;
/// Forgets kept for the fill check.
pub const RING: usize = 256;
/// Symbolic links followed in one walk at most (`ELOOP` after).
pub const SYMLOOP_MAX: u32 = 40;
/// Longest path the cache walks (longer ones go to the file service).
pub const PATH_KEPT: usize = 1024;

const NW: usize = 3 + NAME_MAX_KEPT / 8; // dir, child, gen word (dirgen | epoch), name
const AW: usize = 12;
const LW: usize = 2 + LINK_MAX_KEPT / 8;

/// A name's child word for "no such name".
const NEG: u64 = u64::MAX;

const ENOENT: i64 = -2;
const EACCES: i64 = -13;
const ENOTDIR: i64 = -20;
const EINVAL: i64 = -22;
const ENAMETOOLONG: i64 = -36;
const ELOOP: i64 = -40;

const S_IFMT: u32 = 0o170000;
const S_IFDIR: u32 = 0o040000;
const S_IFLNK: u32 = 0o120000;
const S_IFREG: u32 = 0o100000;
const S_IFCHR: u32 = 0o020000;

/// `CAP_DAC_OVERRIDE`, `CAP_DAC_READ_SEARCH` (bit numbers).
const CAP_DAC_OVERRIDE: u32 = 1;
const CAP_DAC_READ_SEARCH: u32 = 2;

/// The attributes the cache keeps of an object (those `stat` and the walk need).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PAttr {
    /// Object number.
    pub ino: u64,
    /// `st_mode`.
    pub mode: u32,
    /// Links.
    pub nlink: u32,
    /// Owner.
    pub uid: u32,
    /// Group.
    pub gid: u32,
    /// Device number.
    pub rdev: u64,
    /// Size.
    pub size: u64,
    /// 512-byte blocks.
    pub blocks: u64,
    /// Access time (seconds, nanoseconds).
    pub atime: (i64, u32),
    /// Modification time.
    pub mtime: (i64, u32),
    /// Change time.
    pub ctime: (i64, u32),
    /// The object has extended attributes (so perhaps an ACL).
    pub has_xattr: bool,
    /// wave24 24-O: the object's generation (the tables keep its low [`GEN_BITS`] bits; 0:
    /// not known). A name entry carries the generation its lookup saw: the walk takes the
    /// attributes only when they are of that object (docs/path-cache-design.md 9).
    pub gen: u64,
}

// wave24 24-O begin
/// Bits of a generation the tables keep (with the name's child, below 2^40, in one word).
pub const GEN_BITS: u32 = 24;
/// Children of name entries are below this (others are not kept by name).
pub const CHILD_LIMIT: u64 = 1 << 40;

/// The kept bits of generation `g`.
pub fn gen_kept(g: u64) -> u64 {
    g & ((1 << GEN_BITS) - 1)
}
// wave24 24-O end

impl PAttr {
    /// A directory.
    pub fn is_dir(&self) -> bool {
        self.mode & S_IFMT == S_IFDIR
    }
    /// A symbolic link.
    pub fn is_link(&self) -> bool {
        self.mode & S_IFMT == S_IFLNK
    }
}

/// What a table read found.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Got<T> {
    /// The entry.
    Yes(T),
    /// Not there.
    No,
    /// The set kept changing while read.
    Busy,
}

/// One table: `sets` x [`WAYS`] entries of `w` words, a sequence word per set.
struct Table {
    words: Box<[AtomicU64]>,
    seq: Box<[AtomicU32]>,
    sets: usize,
    w: usize,
}

impl Table {
    /// The table, or `None` when the memory is not there (review L2: a table made at run
    /// time must not panic the kernel).
    fn try_new(sets: usize, w: usize) -> Option<Self> {
        let mut words = Vec::new();
        words.try_reserve_exact(sets * WAYS * w).ok()?;
        words.extend((0..sets * WAYS * w).map(|_| AtomicU64::new(0)));
        let mut seq = Vec::new();
        seq.try_reserve_exact(sets).ok()?;
        seq.extend((0..sets).map(|_| AtomicU32::new(0)));
        Some(Self { words: words.into_boxed_slice(), seq: seq.into_boxed_slice(), sets, w })
    }

    /// Looks for the entry of set `set` that `hit` accepts (given a way's word reader) and
    /// copies it into `out` (`w` words), consistently: `Yes(())`, `No`, or `Busy` when the
    /// set kept changing. Only the words `hit` reads and the entry found are read.
    fn find(&self, set: usize, hit: impl Fn(&dyn Fn(usize) -> u64) -> bool, out: &mut [u64]) -> Got<()> {
        let base = set * WAYS * self.w;
        for _ in 0..8 {
            let s1 = self.seq[set].load(Ordering::Acquire);
            if s1 & 1 != 0 {
                core::hint::spin_loop();
                continue;
            }
            let mut found = false;
            for way in 0..WAYS {
                let at = base + way * self.w;
                let get = |i: usize| self.words[at + i].load(Ordering::Relaxed);
                if hit(&get) {
                    for (i, o) in out.iter_mut().enumerate().take(self.w) {
                        *o = get(i);
                    }
                    found = true;
                    break;
                }
            }
            fence(Ordering::Acquire);
            if self.seq[set].load(Ordering::Relaxed) == s1 {
                return if found { Got::Yes(()) } else { Got::No };
            }
        }
        Got::Busy
    }

    /// Writes way `way` of set `set` (the writer lock held).
    fn write(&self, set: usize, way: usize, vals: &[u64]) {
        let base = (set * WAYS + way) * self.w;
        // (the same entry again, as most of a fill's records are: no write, so readers on
        // other CPUs keep their copy of the line and need not retry)
        if (0..self.w).all(|i| self.words[base + i].load(Ordering::Relaxed) == vals.get(i).copied().unwrap_or(0)) {
            return;
        }
        self.seq[set].fetch_add(1, Ordering::Relaxed);
        fence(Ordering::Release);
        for i in 0..self.w {
            self.words[base + i].store(vals.get(i).copied().unwrap_or(0), Ordering::Relaxed);
        }
        self.seq[set].fetch_add(1, Ordering::Release);
    }

    /// Word `i` of way `way` of set `set` (the writer lock held: no one else changes it).
    fn word(&self, set: usize, way: usize, i: usize) -> u64 {
        self.words[(set * WAYS + way) * self.w + i].load(Ordering::Relaxed)
    }

    fn clear(&self) {
        self.clear_sets(0, self.sets);
    }

    /// Empties sets `from..to` (the writer lock held).
    fn clear_sets(&self, from: usize, to: usize) {
        for s in from..to.min(self.sets) {
            self.seq[s].fetch_add(1, Ordering::Relaxed);
            fence(Ordering::Release);
            for i in 0..WAYS * self.w {
                self.words[s * WAYS * self.w + i].store(0, Ordering::Relaxed);
            }
            self.seq[s].fetch_add(1, Ordering::Release);
        }
    }
}

/// One forget, for the fill check.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
enum Forget {
    #[default]
    None,
    Name(u64, u64),
    Dir(u64),
    Attr(u64),
    Object(u64),
    Names,
    All,
}

struct WState {
    ring: [Forget; RING],
    rr: u32,
}

/// Counters.
#[derive(Default)]
pub struct Stats {
    /// Name records taken / dropped by fills.
    pub filled: AtomicU64,
    /// See [`Stats::filled`].
    pub dropped: AtomicU64,
    /// Fills refused whole (another mount table, an old generation).
    pub refused: AtomicU64,
    /// Forgets.
    pub forgets: AtomicU64,
    /// Forgets of every name or of everything (epoch moves).
    pub wipes: AtomicU64,
    /// Walk misses by what was not there: a name (last component / before it), an object's
    /// attributes (last / before), a link target; (wave24 24-O) a name whose object's
    /// attributes were of another generation.
    pub miss: [AtomicU64; 6],
}

/// The cache.
pub struct Cache {
    names: Table,
    attrs: Table,
    links: Table,
    dirgen: Box<[AtomicU64]>,
    names_epoch: AtomicU64,
    attrs_epoch: AtomicU64,
    /// The generation (moves at every forget).
    pub gen: AtomicU64,
    /// The pool root's object (0: not known yet).
    pub root: AtomicU64,
    /// The initial namespace's mount table generation the entries are for.
    pub mnt_gen: AtomicU64,
    w: spin::Mutex<WState>,
    /// Counters.
    pub stats: Stats,
}

/// FNV-1a.
fn fnv(seed: u64, b: &[u8]) -> u64 {
    let mut h = 0xcbf2_9ce4_8422_2325u64 ^ seed.wrapping_mul(0x9E37_79B9_7F4A_7C15);
    for &x in b {
        h ^= x as u64;
        h = h.wrapping_mul(0x0000_0100_0000_01b3);
    }
    h
}

fn mix(x: u64) -> u64 {
    let mut z = x.wrapping_add(0x9E37_79B9_7F4A_7C15);
    z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    z ^ (z >> 31)
}

/// `name` packed into words (zero-padded).
fn pack(name: &[u8], out: &mut [u64]) {
    for (i, w) in out.iter_mut().enumerate() {
        let mut b = [0u8; 8];
        let s = i * 8;
        if s < name.len() {
            let e = (s + 8).min(name.len());
            b[..e - s].copy_from_slice(&name[s..e]);
        }
        *w = u64::from_le_bytes(b);
    }
}

/// How the cache was asked: a caller and a path.
#[derive(Clone, Copy, Debug)]
pub struct Who<'a> {
    /// Effective (file system) user.
    pub uid: u32,
    /// Effective group.
    pub gid: u32,
    /// Supplementary groups.
    pub groups: &'a [u32],
    /// Effective capabilities.
    pub caps: u64,
    /// The access policies apply to the caller (a directory not everyone may search is
    /// theirs to decide: the walk gives up).
    pub abac: bool,
}

impl Who<'_> {
    fn has_cap(&self, cap: u32) -> bool {
        self.uid == 0 || self.caps & (1 << cap) != 0
    }
    fn in_group(&self, g: u32) -> bool {
        self.gid == g || self.groups.contains(&g)
    }
}

/// Why a walk could not answer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Why {
    /// An entry the walk needs is not there (a fill helps).
    Miss,
    /// The walk cannot decide here (`..`, an ACL, a policy, a busy set, a long path...).
    Bail(u8),
}

/// [`Why::Bail`] reasons.
pub const BAIL_DOTDOT: u8 = 0;
/// See [`BAIL_DOTDOT`].
pub const BAIL_ACL: u8 = 1;
/// See [`BAIL_DOTDOT`].
pub const BAIL_POLICY: u8 = 2;
/// See [`BAIL_DOTDOT`].
pub const BAIL_BUSY: u8 = 3;
/// See [`BAIL_DOTDOT`].
pub const BAIL_LONG: u8 = 4;
/// See [`BAIL_DOTDOT`].
pub const BAIL_EMPTY: u8 = 5;
/// See [`BAIL_DOTDOT`]: `proc` in the caller's root (another service's).
pub const BAIL_PSEUDO: u8 = 6;
/// Reasons, for the counters.
pub const BAIL_REASONS: usize = 10;

/// What a walk ended with: the object, or an error answer (`ENOENT`, `ENOTDIR`, ...), or no
/// answer.
pub type Walked = Result<Result<PAttr, i64>, Why>;

impl Cache {
    /// Empty tables of the small size (32,768 names, 16,384 attributes, 1,024 links: 4 MiB).
    pub fn new() -> Self {
        Self::sized(1)
    }

    /// Empty tables `x` times the small size (`x` a power of two).
    pub fn sized(x: usize) -> Self {
        Self::try_sized(x).expect("path cache tables")
    }

    /// [`Self::sized`], or `None` when the memory for the tables is not there.
    pub fn try_sized(x: usize) -> Option<Self> {
        let x = x.max(1).next_power_of_two();
        let mut dirgen = Vec::new();
        dirgen.try_reserve_exact(DIRGENS).ok()?;
        dirgen.extend((0..DIRGENS).map(|_| AtomicU64::new(0)));
        Some(Self {
            names: Table::try_new(NAME_SETS * x, NW)?,
            attrs: Table::try_new(ATTR_SETS * x, AW)?,
            links: Table::try_new(LINK_SETS * x, LW)?,
            dirgen: dirgen.into_boxed_slice(),
            names_epoch: AtomicU64::new(1),
            attrs_epoch: AtomicU64::new(1),
            gen: AtomicU64::new(1),
            root: AtomicU64::new(0),
            mnt_gen: AtomicU64::new(u64::MAX),
            w: spin::Mutex::new(WState { ring: [Forget::None; RING], rr: 0 }),
            stats: Stats::default(),
        })
    }

    /// Name entries the tables hold at most.
    pub fn name_capacity(&self) -> usize {
        self.names.sets * WAYS
    }

    /// wave23 23-D: attribute entries the tables hold at most.
    pub fn attr_capacity(&self) -> usize {
        self.attrs.sets * WAYS
    }

    /// Bytes held by the tables.
    pub fn bytes(&self) -> usize {
        (self.names.words.len() + self.attrs.words.len() + self.links.words.len() + self.dirgen.len()) * 8
            + (self.names.seq.len() + self.attrs.seq.len() + self.links.seq.len()) * 4
    }

    // ------------------------------------------------------------------
    // Lookups
    // ------------------------------------------------------------------

    fn name_set(&self, dir: u64, name: &[u8]) -> usize {
        (fnv(dir, name) as usize) & (self.names.sets - 1)
    }

    fn dirgen_of(&self, dir: u64) -> u64 {
        self.dirgen[(mix(dir) as usize) & (DIRGENS - 1)].load(Ordering::Acquire)
    }

    /// What `name` in `dir` is: `Yes(Some(child))`, `Yes(None)` (no such name).
    pub fn name(&self, dir: u64, name: &[u8]) -> Got<Option<u64>> {
        match self.name_gen(dir, name) {
            Got::Yes(c) => Got::Yes(c.map(|c| c.0)),
            Got::No => Got::No,
            Got::Busy => Got::Busy,
        }
    }

    /// wave24 24-O: [`Self::name`] with the child's generation as its lookup saw it (the
    /// kept bits, [`gen_kept`]; 0: not known).
    pub fn name_gen(&self, dir: u64, name: &[u8]) -> Got<Option<(u64, u64)>> {
        if name.len() > NAME_MAX_KEPT || dir == 0 {
            return Got::No;
        }
        let set = self.name_set(dir, name);
        let mut key = [0u64; NAME_MAX_KEPT / 8];
        pack(name, &mut key);
        let epoch = self.names_epoch.load(Ordering::Acquire);
        let gw = self.dirgen_of(dir) << 32 | (epoch & 0xFFFF_FFFF);
        // (only the words of the name's length are compared: the rest are zero in both)
        let kw = name.len().div_ceil(8).max(1);
        let mut e = [0u64; NW];
        let hit = |get: &dyn Fn(usize) -> u64| get(0) == dir && get(2) == gw && get(1) != 0 && (0..kw).all(|i| get(3 + i) == key[i]) && (kw == key.len() || get(3 + kw) == 0);
        match self.names.find(set, hit, &mut e) {
            Got::Yes(()) => Got::Yes(if e[1] == NEG { None } else { Some((e[1] & (CHILD_LIMIT - 1), e[1] >> 40)) }),
            Got::No => Got::No,
            Got::Busy => Got::Busy,
        }
    }

    fn attr_set(&self, ino: u64) -> usize {
        (mix(ino) as usize) & (self.attrs.sets - 1)
    }

    /// The attributes of `ino`.
    pub fn attr(&self, ino: u64) -> Got<PAttr> {
        if ino == 0 {
            return Got::No;
        }
        let set = self.attr_set(ino);
        let epoch = self.attrs_epoch.load(Ordering::Acquire);
        let mut e = [0u64; AW];
        match self.attrs.find(set, |get| get(0) == ino && get(11) == epoch, &mut e) {
            Got::No => return Got::No,
            Got::Busy => return Got::Busy,
            Got::Yes(()) => {}
        }
        Got::Yes(PAttr {
            ino,
            mode: e[1] as u32,
            nlink: (e[1] >> 32) as u32,
            uid: e[2] as u32,
            gid: (e[2] >> 32) as u32,
            rdev: e[3],
            size: e[4],
            blocks: e[5],
            atime: (e[6] as i64, e[9] as u32),
            mtime: (e[7] as i64, (e[9] >> 32) as u32),
            ctime: (e[8] as i64, e[10] as u32),
            has_xattr: (e[10] >> 32) & 1 != 0,
            gen: e[10] >> 40,
        })
    }

    fn link_set(&self, ino: u64) -> usize {
        (mix(ino ^ 0x5555) as usize) & (self.links.sets - 1)
    }

    /// The target of link `ino`, copied into `out`: its length.
    pub fn link(&self, ino: u64, out: &mut [u8; LINK_MAX_KEPT]) -> Got<usize> {
        if ino == 0 {
            return Got::No;
        }
        let set = self.link_set(ino);
        let epoch = self.attrs_epoch.load(Ordering::Acquire);
        let mut e = [0u64; LW];
        match self.links.find(set, |get| get(0) == ino && get(1) >> 16 == epoch && (get(1) & 0xFFFF) as usize <= LINK_MAX_KEPT, &mut e) {
            Got::No => return Got::No,
            Got::Busy => return Got::Busy,
            Got::Yes(()) => {}
        }
        let n = (e[1] & 0xFFFF) as usize;
        for (i, w) in e[2..].iter().enumerate() {
            for (j, x) in w.to_le_bytes().iter().enumerate() {
                if i * 8 + j < n {
                    out[i * 8 + j] = *x;
                }
            }
        }
        Got::Yes(n)
    }

    // ------------------------------------------------------------------
    // Fills and forgets (the writer lock)
    // ------------------------------------------------------------------

    /// Picks the way for `key` in a set: the entry with the same key, an empty or stale one
    /// (an old epoch or directory generation), or the next in round robin.
    fn way_for(t: &Table, set: usize, same: impl Fn(usize) -> bool, stale: impl Fn(usize) -> bool, rr: &mut u32) -> usize {
        for w in 0..WAYS {
            if same(w) {
                return w;
            }
        }
        for w in 0..WAYS {
            if t.word(set, w, 0) == 0 || stale(w) {
                return w;
            }
        }
        *rr = rr.wrapping_add(1);
        (*rr as usize) % WAYS
    }

    fn put_name(&self, st: &mut WState, dir: u64, name: &[u8], child: Option<u64>, gen: u64) {
        if name.len() > NAME_MAX_KEPT || name.is_empty() || dir == 0 || child == Some(0) || child == Some(NEG) || dir == NEG {
            return;
        }
        // (wave24 24-O: the child and its generation share a word)
        if child.is_some_and(|c| c >= CHILD_LIMIT) {
            return;
        }
        let set = self.name_set(dir, name);
        let mut key = [0u64; NAME_MAX_KEPT / 8];
        pack(name, &mut key);
        let t = &self.names;
        let epoch = self.names_epoch.load(Ordering::Acquire) & 0xFFFF_FFFF;
        let w = Self::way_for(
            t,
            set,
            |w| t.word(set, w, 0) == dir && (0..key.len()).all(|i| t.word(set, w, 3 + i) == key[i]),
            |w| t.word(set, w, 2) != (self.dirgen_of(t.word(set, w, 0)) << 32 | epoch),
            &mut st.rr,
        );
        let mut v = [0u64; NW];
        v[0] = dir;
        v[1] = child.map_or(NEG, |c| c | gen_kept(gen) << 40);
        v[2] = self.dirgen_of(dir) << 32 | (self.names_epoch.load(Ordering::Acquire) & 0xFFFF_FFFF);
        v[3..].copy_from_slice(&key);
        t.write(set, w, &v);
    }

    fn put_attr(&self, st: &mut WState, a: &PAttr) {
        if a.ino == 0 {
            return;
        }
        let set = self.attr_set(a.ino);
        let t = &self.attrs;
        let epoch = self.attrs_epoch.load(Ordering::Acquire);
        let w = Self::way_for(t, set, |w| t.word(set, w, 0) == a.ino, |w| t.word(set, w, 11) != epoch, &mut st.rr);
        let v = [
            a.ino,
            a.mode as u64 | (a.nlink as u64) << 32,
            a.uid as u64 | (a.gid as u64) << 32,
            a.rdev,
            a.size,
            a.blocks,
            a.atime.0 as u64,
            a.mtime.0 as u64,
            a.ctime.0 as u64,
            a.atime.1 as u64 | (a.mtime.1 as u64) << 32,
            a.ctime.1 as u64 | (a.has_xattr as u64) << 32 | gen_kept(a.gen) << 40,
            self.attrs_epoch.load(Ordering::Acquire),
        ];
        t.write(set, w, &v);
    }

    fn put_link(&self, st: &mut WState, ino: u64, target: &[u8]) {
        if ino == 0 || target.len() > LINK_MAX_KEPT {
            return;
        }
        let set = self.link_set(ino);
        let t = &self.links;
        let epoch = self.attrs_epoch.load(Ordering::Acquire);
        let w = Self::way_for(t, set, |w| t.word(set, w, 0) == ino, |w| t.word(set, w, 1) >> 16 != epoch, &mut st.rr);
        let mut v = [0u64; LW];
        v[0] = ino;
        v[1] = target.len() as u64 | self.attrs_epoch.load(Ordering::Acquire) << 16;
        pack(target, &mut v[2..]);
        t.write(set, w, &v);
    }

    fn remove_name(&self, dir: u64, name: &[u8]) {
        if name.len() > NAME_MAX_KEPT {
            return;
        }
        let set = self.name_set(dir, name);
        let mut key = [0u64; NAME_MAX_KEPT / 8];
        pack(name, &mut key);
        let t = &self.names;
        for w in 0..WAYS {
            if t.word(set, w, 0) == dir && (0..key.len()).all(|i| t.word(set, w, 3 + i) == key[i]) {
                t.write(set, w, &[]);
            }
        }
    }

    fn remove_attr(&self, ino: u64) {
        let set = self.attr_set(ino);
        for w in 0..WAYS {
            if self.attrs.word(set, w, 0) == ino {
                self.attrs.write(set, w, &[]);
            }
        }
        let set = self.link_set(ino);
        for w in 0..WAYS {
            if self.links.word(set, w, 0) == ino {
                self.links.write(set, w, &[]);
            }
        }
    }

    fn note(&self, st: &mut WState, f: Forget) {
        if matches!(f, Forget::Names | Forget::All) {
            self.stats.wipes.fetch_add(1, Ordering::Relaxed);
        }
        let g = self.gen.fetch_add(1, Ordering::AcqRel) + 1;
        st.ring[(g as usize) % RING] = f;
        self.stats.forgets.fetch_add(1, Ordering::Relaxed);
    }

    /// Forgets what `name` in `dir` is.
    pub fn forget_name(&self, dir: u64, name: &[u8]) {
        let mut st = self.w.lock();
        self.note(&mut st, Forget::Name(dir, fnv(dir, name)));
        self.remove_name(dir, name);
    }

    /// Forgets every name in `dir`.
    pub fn forget_dir(&self, dir: u64) {
        let mut st = self.w.lock();
        self.note(&mut st, Forget::Dir(dir));
        self.dirgen[(mix(dir) as usize) & (DIRGENS - 1)].fetch_add(1, Ordering::AcqRel);
    }

    /// Forgets the attributes (and link target) of `ino`.
    pub fn forget_attr(&self, ino: u64) {
        let mut st = self.w.lock();
        self.note(&mut st, Forget::Attr(ino));
        self.remove_attr(ino);
    }

    /// Forgets everything of object `ino`: its attributes, link target, and the names in
    /// it.
    pub fn forget_object(&self, ino: u64) {
        let mut st = self.w.lock();
        self.note(&mut st, Forget::Object(ino));
        self.remove_attr(ino);
        self.dirgen[(mix(ino) as usize) & (DIRGENS - 1)].fetch_add(1, Ordering::AcqRel);
    }

    /// Forgets every name.
    pub fn forget_names(&self) {
        let mut st = self.w.lock();
        self.note(&mut st, Forget::Names);
        self.names_epoch.fetch_add(1, Ordering::AcqRel);
    }

    /// Forgets everything.
    pub fn forget_all(&self) {
        let mut st = self.w.lock();
        self.note(&mut st, Forget::All);
        self.names_epoch.fetch_add(1, Ordering::AcqRel);
        self.attrs_epoch.fetch_add(1, Ordering::AcqRel);
    }

    /// Empties the tables a piece at a time (review L2: no multi-millisecond stretch with
    /// the writer lock held): everything is forgotten at once by the epochs, then the ways
    /// are emptied `chunk` sets at a time, each piece through `piece` (the kernel runs it with
    /// interrupts off) with the writer lock taken for that piece only.
    pub fn clear_in_pieces(&self, chunk: usize, piece: &dyn Fn(&dyn Fn())) {
        self.forget_all();
        let chunk = chunk.max(1);
        for t in [&self.names, &self.attrs, &self.links] {
            let mut from = 0;
            while from < t.sets {
                piece(&|| {
                    let _st = self.w.lock();
                    t.clear_sets(from, from + chunk);
                });
                from += chunk;
            }
        }
    }

    /// Empties the tables (the epochs would do; this also frees the ways).
    pub fn clear(&self) {
        let mut st = self.w.lock();
        self.note(&mut st, Forget::All);
        self.names_epoch.fetch_add(1, Ordering::AcqRel);
        self.attrs_epoch.fetch_add(1, Ordering::AcqRel);
        self.names.clear();
        self.attrs.clear();
        self.links.clear();
    }

    /// Whether forget `f` (made after the fill's call started) makes fill record `r` stale.
    fn stale(f: Forget, r: &Rec) -> bool {
        match (f, r) {
            (Forget::All, _) => true,
            (Forget::Names, Rec::Name { .. }) => true,
            (Forget::Name(d, h), Rec::Name { dir, name, .. }) => d == *dir && h == fnv(*dir, name),
            (Forget::Dir(d) | Forget::Object(d), Rec::Name { dir, .. }) => d == *dir,
            (Forget::Attr(i) | Forget::Object(i), Rec::Attr(a)) => i == a.ino,
            (Forget::Attr(i) | Forget::Object(i), Rec::Link { ino, .. }) => i == *ino,
            _ => false,
        }
    }

    /// Takes fill `buf` (see [`parse`]) made by a call that started at generation `gen32`
    /// (low 32 bits) for the initial namespace's table `mnt_now` (its generation now): the
    /// records taken.
    pub fn fill(&self, buf: &[u8], gen32: u64, mnt_now: u64) -> usize {
        let Some((hdr_mnt, root, recs)) = parse(buf) else {
            self.stats.refused.fetch_add(1, Ordering::Relaxed);
            return 0;
        };
        let mut st = self.w.lock();
        if !self.fill_mnt(hdr_mnt, mnt_now) {
            return 0;
        }
        if root != 0 {
            self.root.store(root, Ordering::Release);
        }
        self.take(&mut st, recs, gen32).unwrap_or(0)
    }

    /// (The writer lock held.) Whether a fill made for mount table generation `hdr_mnt` may
    /// go in, the table being at `mnt_now`; the entries become that table's (another table:
    /// everything goes).
    fn fill_mnt(&self, hdr_mnt: u64, mnt_now: u64) -> bool {
        if hdr_mnt != mnt_now {
            self.stats.refused.fetch_add(1, Ordering::Relaxed);
            return false;
        }
        if self.mnt_gen.load(Ordering::Acquire) != mnt_now {
            self.names_epoch.fetch_add(1, Ordering::AcqRel);
            self.attrs_epoch.fetch_add(1, Ordering::AcqRel);
            self.mnt_gen.store(mnt_now, Ordering::Release);
        }
        true
    }

    /// (The writer lock held.) Takes records `recs` of a fill whose call started at
    /// generation `gen32`, each unless a forget since then touched it: the records taken;
    /// `None` when more than [`RING`] forgets came in between (nothing taken).
    fn take<'a>(&self, st: &mut WState, recs: impl IntoIterator<Item = Rec<'a>>, gen32: u64) -> Option<usize> {
        let now = self.gen.load(Ordering::Acquire);
        let since = (now as u32).wrapping_sub(gen32 as u32) as usize;
        if since >= RING {
            self.stats.refused.fetch_add(1, Ordering::Relaxed);
            return None;
        }
        let mut taken = 0;
        for r in recs {
            let stale = (0..since).any(|k| Self::stale(st.ring[((now as usize).wrapping_sub(k)) % RING], &r));
            if stale {
                self.stats.dropped.fetch_add(1, Ordering::Relaxed);
                continue;
            }
            match r {
                Rec::Name { dir, name, child, gen } => self.put_name(st, dir, name, child, gen),
                Rec::Attr(a) => self.put_attr(st, &a),
                Rec::Link { ino, target } => self.put_link(st, ino, target),
            }
            taken += 1;
        }
        self.stats.filled.fetch_add(taken as u64, Ordering::Relaxed);
        Some(taken)
    }

    // wave23 23-D begin: readdir-plus
    /// Takes a listing of directory `dir` (readdir-plus: its entries' names, attributes and
    /// link targets, `docs/path-cache-design.md` section 8) made by a request that started at
    /// generation `gen32` with the initial namespace's mount table at `hdr_mnt` (now
    /// `mnt_now`), with the same rules as [`Self::fill`]: `chunk` entries per hold of the
    /// writer lock, each hold run through `piece` (the kernel: interrupts off for it only).
    /// The records taken.
    pub fn fill_listing(&self, dir: u64, ents: &[Listed<'_>], gen32: u64, hdr_mnt: u64, mnt_now: u64, chunk: usize, piece: &dyn Fn(&dyn Fn())) -> usize {
        let taken = core::cell::Cell::new(0usize);
        let stop = core::cell::Cell::new(false);
        for part in ents.chunks(chunk.max(1)) {
            if stop.get() {
                break;
            }
            piece(&|| {
                let mut st = self.w.lock();
                if !self.fill_mnt(hdr_mnt, mnt_now) {
                    stop.set(true);
                    return;
                }
                match self.take(&mut st, part.iter().flat_map(|e| e.recs(dir)), gen32) {
                    Some(n) => taken.set(taken.get() + n),
                    None => stop.set(true),
                }
            });
        }
        taken.get()
    }
    // wave23 23-D end

    // ------------------------------------------------------------------
    // The walk
    // ------------------------------------------------------------------

    /// Search permission on directory `a` for `who` (vfs-server's `walk::search_known`).
    fn search(who: &Who, a: &PAttr) -> Result<Result<(), i64>, Why> {
        if !a.is_dir() {
            return Ok(Err(ENOTDIR));
        }
        if who.has_cap(CAP_DAC_READ_SEARCH) || who.has_cap(CAP_DAC_OVERRIDE) {
            return Ok(Ok(()));
        }
        // (an ACL would have to be read: the service decides)
        if a.has_xattr {
            return Err(Why::Bail(BAIL_ACL));
        }
        let bits = if a.uid == who.uid {
            (a.mode >> 6) & 7
        } else if who.in_group(a.gid) {
            (a.mode >> 3) & 7
        } else {
            a.mode & 7
        };
        if bits & 1 == 0 {
            return Ok(Err(EACCES));
        }
        if a.mode & 0o111 != 0o111 && who.abac {
            return Err(Why::Bail(BAIL_POLICY));
        }
        Ok(Ok(()))
    }

    fn got<T>(g: Got<T>) -> Result<Option<T>, Why> {
        match g {
            Got::Yes(v) => Ok(Some(v)),
            Got::No => Ok(None),
            Got::Busy => Err(Why::Bail(BAIL_BUSY)),
        }
    }

    fn need_attr(&self, ino: u64) -> Result<PAttr, Why> {
        Self::got(self.attr(ino))?.ok_or(Why::Miss)
    }

    /// Walks `path` for `who` from `start` (a relative path's directory; 0: the caller's
    /// root) with the caller's root `croot` (0: the pool's root; absolute paths and links
    /// start there); `follow`: the last component's symbolic link too.
    pub fn walk(&self, who: &Who, croot: u64, start: u64, path: &[u8], follow: bool) -> Walked {
        let root = if croot != 0 { croot } else { self.root.load(Ordering::Acquire) };
        if root == 0 {
            return Err(Why::Miss);
        }
        if path.is_empty() {
            return Err(Why::Bail(BAIL_EMPTY));
        }
        if path.len() >= PATH_KEPT {
            return Err(Why::Bail(BAIL_LONG));
        }
        // The rest of the path to walk, in `rest[pos..len]`
        let mut rest = [0u8; PATH_KEPT];
        let mut tmp = [0u8; PATH_KEPT];
        rest[..path.len()].copy_from_slice(path);
        let (mut pos, mut len) = (0usize, path.len());
        let mut trailing = path.ends_with(b"/");
        let follow_last = follow || trailing;
        let mut cur = if path[0] == b'/' { root } else if start == 0 { root } else { start };
        let mut known: Option<PAttr> = None;
        let mut links = 0u32;
        loop {
            while pos < len && rest[pos] == b'/' {
                pos += 1;
            }
            if pos >= len {
                break;
            }
            let s = pos;
            while pos < len && rest[pos] != b'/' {
                pos += 1;
            }
            let comp_end = pos;
            let mut k = pos;
            while k < len && rest[k] == b'/' {
                k += 1;
            }
            let is_last = k >= len;
            let comp = &rest[s..comp_end];
            if comp.len() > 255 {
                return Ok(Err(ENAMETOOLONG));
            }
            let ca = match known {
                Some(a) if a.ino == cur => a,
                _ => self.need_attr(cur).inspect_err(|_| {
                    self.stats.miss[3].fetch_add(1, Ordering::Relaxed);
                })?,
            };
            if let Err(e) = Self::search(who, &ca)? {
                return Ok(Err(e));
            }
            known = Some(ca);
            if comp == b"." {
                continue;
            }
            if comp == b".." {
                return Err(Why::Bail(BAIL_DOTDOT));
            }
            // (`proc` in the caller's root is the process service's: vfs-server sends it there,
            // whatever directory the pool has by that name)
            if cur == root && comp == b"proc" {
                return Err(Why::Bail(BAIL_PSEUDO));
            }
            if comp.len() > NAME_MAX_KEPT {
                return Err(Why::Bail(BAIL_LONG));
            }
            let (next, ngen) = match Self::got(self.name_gen(cur, comp))? {
                None => {
                    self.stats.miss[if is_last { 0 } else { 1 }].fetch_add(1, Ordering::Relaxed);
                    return Err(Why::Miss);
                }
                Some(None) => return Ok(Err(ENOENT)),
                Some(Some(n)) => n,
            };
            let na = self.need_attr(next).inspect_err(|_| {
                self.stats.miss[if is_last { 2 } else { 3 }].fetch_add(1, Ordering::Relaxed);
            })?;
            // wave24 24-O: attributes of another object than the name led to (its number was
            // given to a new object, and one of the two entries is older): a miss, the fill
            // brings both again
            if ngen != 0 && na.gen != 0 && ngen != gen_kept(na.gen) {
                self.stats.miss[5].fetch_add(1, Ordering::Relaxed);
                return Err(Why::Miss);
            }
            if na.is_link() && (!is_last || follow_last) {
                links += 1;
                if links > SYMLOOP_MAX {
                    return Ok(Err(ELOOP));
                }
                let mut t = [0u8; LINK_MAX_KEPT];
                let tn = Self::got(self.link(next, &mut t))?.ok_or(Why::Miss).inspect_err(|_| {
                    self.stats.miss[4].fetch_add(1, Ordering::Relaxed);
                })?;
                if tn == 0 {
                    return Ok(Err(ENOENT));
                }
                let target = &t[..tn];
                if target[0] == b'/' {
                    cur = root;
                    known = None;
                }
                if is_last && target.ends_with(b"/") {
                    trailing = true;
                }
                // rest = target + "/" + rest[pos..len]
                let tail = &rest[pos..len];
                let n = tn + 1 + tail.len();
                if n >= PATH_KEPT {
                    return Err(Why::Bail(BAIL_LONG));
                }
                tmp[..tn].copy_from_slice(target);
                tmp[tn] = b'/';
                tmp[tn + 1..n].copy_from_slice(tail);
                rest[..n].copy_from_slice(&tmp[..n]);
                pos = 0;
                len = n;
                continue;
            }
            if !is_last && !na.is_dir() {
                return Ok(Err(ENOTDIR));
            }
            cur = next;
            known = Some(na);
        }
        let a = match known {
            Some(a) if a.ino == cur => a,
            _ => self.need_attr(cur)?,
        };
        if trailing && !a.is_dir() {
            return Ok(Err(ENOTDIR));
        }
        Ok(Ok(a))
    }
}

impl Default for Cache {
    fn default() -> Self {
        Self::new()
    }
}


// ----------------------------------------------------------------------
// The fill records (vfs-server -> kernel)
// ----------------------------------------------------------------------

/// Record kinds.
pub const REC_NAME: u8 = 1;
/// See [`REC_NAME`].
pub const REC_ATTR: u8 = 2;
/// See [`REC_NAME`].
pub const REC_LINK: u8 = 3;
/// The header: mount table generation, pool root.
pub const HDR_LEN: usize = 16;
/// Largest fill.
pub const FILL_MAX: usize = 4096;
/// Bytes of an attribute record after its kind (wave24 24-O: and the generation's 4 bytes).
pub const ATTR_REC_LEN: usize = 8 + 4 * 4 + 8 * 3 + (8 + 4) * 3 + 1 + 4;

/// One fill record.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Rec<'a> {
    /// `name` in `dir` is `child` (`None`: no such name).
    Name {
        /// Directory.
        dir: u64,
        /// Name.
        name: &'a [u8],
        /// Its object.
        child: Option<u64>,
        /// wave24 24-O: its generation as the lookup saw it (0: not known).
        gen: u64,
    },
    /// Attributes.
    Attr(PAttr),
    /// A link's target.
    Link {
        /// The link.
        ino: u64,
        /// Its target.
        target: &'a [u8],
    },
}

// wave23 23-D begin: readdir-plus
/// One entry of a directory listing for [`Cache::fill_listing`].
#[derive(Clone, Copy, Debug)]
pub struct Listed<'a> {
    /// Its name, when the cache may keep it (`None`: `.`, `..`, a name another service may
    /// serve there, a mount point, a long name: only its attributes are kept).
    pub name: Option<&'a [u8]>,
    /// Its object.
    pub child: u64,
    /// The object's attributes (`ino` = `child`).
    pub attr: Option<PAttr>,
    /// A symbolic link's target.
    pub link: Option<&'a [u8]>,
}

impl<'a> Listed<'a> {
    /// Its fill records in directory `dir`.
    fn recs(&self, dir: u64) -> impl Iterator<Item = Rec<'a>> {
        let child = self.child;
        [
            // (wave24 24-O: the listing read the name and the attributes together)
            self.name.map(|name| Rec::Name { dir, name, child: Some(child), gen: self.attr.filter(|a| a.ino == child).map_or(0, |a| a.gen) }),
            self.attr.filter(|a| a.ino == child && a.ino != 0).map(Rec::Attr),
            self.link.filter(|t| t.len() <= LINK_MAX_KEPT && self.attr.is_some_and(|a| a.is_link())).map(|target| Rec::Link { ino: child, target }),
        ]
        .into_iter()
        .flatten()
    }
}

/// The names other services serve and where (review 1: one source with vfs-server, in the
/// shared `fsproto.rs`).
pub use crate::fs::zfs::fsproto::{is_cgroup_file, may_serve, served_under};
// wave23 23-D end

fn rd64(b: &[u8], o: &mut usize) -> Option<u64> {
    let v = u64::from_le_bytes(b.get(*o..*o + 8)?.try_into().ok()?);
    *o += 8;
    Some(v)
}

fn rd32(b: &[u8], o: &mut usize) -> Option<u32> {
    let v = u32::from_le_bytes(b.get(*o..*o + 4)?.try_into().ok()?);
    *o += 4;
    Some(v)
}

/// The header and records of fill `b`; `None` if malformed.
pub fn parse(b: &[u8]) -> Option<(u64, u64, Vec<Rec<'_>>)> {
    if b.len() > FILL_MAX {
        return None;
    }
    let mut o = 0;
    let mnt = rd64(b, &mut o)?;
    let root = rd64(b, &mut o)?;
    let mut v = Vec::new();
    while o < b.len() {
        let kind = b[o];
        o += 1;
        match kind {
            REC_NAME => {
                let dir = rd64(b, &mut o)?;
                let child = rd64(b, &mut o)?;
                let gen = rd32(b, &mut o)? as u64; // wave24 24-O
                let n = *b.get(o)? as usize;
                o += 1;
                let name = b.get(o..o + n)?;
                o += n;
                v.push(Rec::Name { dir, name, child: if child == 0 { None } else { Some(child) }, gen });
            }
            REC_ATTR => {
                let ino = rd64(b, &mut o)?;
                let mode = rd32(b, &mut o)?;
                let nlink = rd32(b, &mut o)?;
                let uid = rd32(b, &mut o)?;
                let gid = rd32(b, &mut o)?;
                let rdev = rd64(b, &mut o)?;
                let size = rd64(b, &mut o)?;
                let blocks = rd64(b, &mut o)?;
                let mut t = [(0i64, 0u32); 3];
                for x in t.iter_mut() {
                    *x = (rd64(b, &mut o)? as i64, rd32(b, &mut o)?);
                }
                let x = *b.get(o)? != 0;
                o += 1;
                let gen = rd32(b, &mut o)? as u64; // wave24 24-O
                v.push(Rec::Attr(PAttr { ino, mode, nlink, uid, gid, rdev, size, blocks, atime: t[0], mtime: t[1], ctime: t[2], has_xattr: x, gen }));
            }
            REC_LINK => {
                let ino = rd64(b, &mut o)?;
                let n = u16::from_le_bytes(b.get(o..o + 2)?.try_into().ok()?) as usize;
                o += 2;
                let target = b.get(o..o + n)?;
                o += n;
                v.push(Rec::Link { ino, target });
            }
            _ => return None,
        }
    }
    Some((mnt, root, v))
}

/// Writes the header of a fill into `out`.
pub fn put_header(out: &mut Vec<u8>, mnt_gen: u64, root: u64) {
    out.extend_from_slice(&mnt_gen.to_le_bytes());
    out.extend_from_slice(&root.to_le_bytes());
}

/// Appends a name record (nothing if the fill would grow past [`FILL_MAX`]).
pub fn put_name_rec(out: &mut Vec<u8>, dir: u64, name: &[u8], child: Option<u64>) {
    put_name_rec_gen(out, dir, name, child.map(|c| (c, 0)));
}

/// wave24 24-O: [`put_name_rec`] with the child's generation as the lookup saw it (0: not
/// known; its low 32 bits travel).
pub fn put_name_rec_gen(out: &mut Vec<u8>, dir: u64, name: &[u8], child: Option<(u64, u64)>) {
    if name.len() > NAME_MAX_KEPT || out.len() + 22 + name.len() > FILL_MAX {
        return;
    }
    out.push(REC_NAME);
    out.extend_from_slice(&dir.to_le_bytes());
    out.extend_from_slice(&child.map_or(0, |c| c.0).to_le_bytes());
    out.extend_from_slice(&(child.map_or(0, |c| c.1) as u32).to_le_bytes());
    out.push(name.len() as u8);
    out.extend_from_slice(name);
}

/// Appends an attribute record.
pub fn put_attr_rec(out: &mut Vec<u8>, a: &PAttr) {
    if out.len() + 1 + ATTR_REC_LEN > FILL_MAX {
        return;
    }
    out.push(REC_ATTR);
    for v in [a.ino] {
        out.extend_from_slice(&v.to_le_bytes());
    }
    for v in [a.mode, a.nlink, a.uid, a.gid] {
        out.extend_from_slice(&v.to_le_bytes());
    }
    for v in [a.rdev, a.size, a.blocks] {
        out.extend_from_slice(&v.to_le_bytes());
    }
    for (s, ns) in [a.atime, a.mtime, a.ctime] {
        out.extend_from_slice(&(s as u64).to_le_bytes());
        out.extend_from_slice(&ns.to_le_bytes());
    }
    out.push(a.has_xattr as u8);
    out.extend_from_slice(&(a.gen as u32).to_le_bytes()); // wave24 24-O
}

/// Appends a link record.
pub fn put_link_rec(out: &mut Vec<u8>, ino: u64, target: &[u8]) {
    if target.len() > LINK_MAX_KEPT || out.len() + 11 + target.len() > FILL_MAX {
        return;
    }
    out.push(REC_LINK);
    out.extend_from_slice(&ino.to_le_bytes());
    out.extend_from_slice(&(target.len() as u16).to_le_bytes());
    out.extend_from_slice(target);
}

// ----------------------------------------------------------------------
// Answers (vfs-server's `calls/enc.rs` and `calls/stat.rs`, byte for byte)
// ----------------------------------------------------------------------

/// `st_dev` of pool objects.
pub const ZFS_DEV: u64 = 0x0801;
/// `struct stat` size.
pub const STAT_SIZE: usize = 144;
/// `struct statx` size.
pub const STATX_SIZE: usize = 256;
const CONSOLE_DEV: u64 = 0x19;
const CONSOLE_INO: u64 = 0x401;

fn put32(b: &mut [u8], off: usize, v: u32) {
    b[off..off + 4].copy_from_slice(&v.to_le_bytes());
}

fn put64(b: &mut [u8], off: usize, v: u64) {
    b[off..off + 8].copy_from_slice(&v.to_le_bytes());
}

/// `struct stat` of `a` (with the console fix-up).
pub fn stat_bytes(a: &PAttr) -> [u8; STAT_SIZE] {
    let mut b = [0u8; STAT_SIZE];
    put64(&mut b, 0, ZFS_DEV);
    put64(&mut b, 8, a.ino);
    put64(&mut b, 16, a.nlink as u64);
    put32(&mut b, 24, a.mode);
    put32(&mut b, 28, a.uid);
    put32(&mut b, 32, a.gid);
    put64(&mut b, 40, a.rdev);
    put64(&mut b, 48, a.size);
    put64(&mut b, 56, 4096);
    put64(&mut b, 64, a.blocks);
    for (off, (s, ns)) in [(72, a.atime), (88, a.mtime), (104, a.ctime)] {
        put64(&mut b, off, s as u64);
        put64(&mut b, off + 8, ns as u64);
    }
    if is_console(a) {
        b[0..8].copy_from_slice(&CONSOLE_DEV.to_le_bytes());
        b[8..16].copy_from_slice(&CONSOLE_INO.to_le_bytes());
        b[40..48].copy_from_slice(&((4u64 << 8) | 1).to_le_bytes());
    }
    b
}

/// `struct statx` of `a` (with the console fix-up).
pub fn statx_bytes(a: &PAttr) -> [u8; STATX_SIZE] {
    let mut b = [0u8; STATX_SIZE];
    put32(&mut b, 0, 0x17FF);
    put32(&mut b, 4, 4096);
    put32(&mut b, 16, a.nlink);
    put32(&mut b, 20, a.uid);
    put32(&mut b, 24, a.gid);
    b[28..30].copy_from_slice(&(a.mode as u16).to_le_bytes());
    put64(&mut b, 32, a.ino);
    put64(&mut b, 40, a.size);
    put64(&mut b, 48, a.blocks);
    for (off, (s, ns)) in [(64, a.atime), (80, a.ctime), (96, a.ctime), (112, a.mtime)] {
        put64(&mut b, off, s as u64);
        put32(&mut b, off + 8, ns);
    }
    put32(&mut b, 128, ((a.rdev >> 8) & 0xFFF) as u32);
    put32(&mut b, 132, (a.rdev & 0xFF) as u32);
    put32(&mut b, 136, ((ZFS_DEV >> 8) & 0xFFF) as u32);
    put32(&mut b, 140, (ZFS_DEV & 0xFF) as u32);
    put64(&mut b, 144, 20 + (ZFS_DEV & 0xFFFF));
    if is_console(a) {
        b[32..40].copy_from_slice(&CONSOLE_INO.to_le_bytes());
        b[128..132].copy_from_slice(&4u32.to_le_bytes());
        b[132..136].copy_from_slice(&1u32.to_le_bytes());
        b[136..140].copy_from_slice(&(((CONSOLE_DEV >> 8) & 0xFFF) as u32).to_le_bytes());
        b[140..144].copy_from_slice(&((CONSOLE_DEV & 0xFF) as u32).to_le_bytes());
        b[144..152].copy_from_slice(&(20 + (CONSOLE_DEV & 0xFFFF)).to_le_bytes());
    }
    b
}

/// A console terminal node (4:0..63): its stat shows the console's numbers.
fn is_console(a: &PAttr) -> bool {
    let (major, minor) = ((a.rdev >> 8) & 0xFFF, (a.rdev & 0xFF) | ((a.rdev >> 12) & 0xFFF00));
    a.mode & S_IFMT == S_IFCHR && major == 4 && minor <= 63
}

/// Whether `a` may be an in-memory tmpfs file (a regular file of size 0: the kernel's
/// `fs::tmem` holds its size).
pub fn tmem_candidate(a: &PAttr) -> bool {
    a.mode & S_IFMT == S_IFREG && a.size == 0
}

/// `access`'s answer for object `a` and the real or effective ids `uid`/`gid` (vfs-server's
/// `calls/stat.rs::access` for read and existence checks: the kernel's `may_access`);
/// `None`: the service decides (an ACL, a write or execute check).
pub fn access_answer(who: &Who, a: &PAttr, uid: u32, gid: u32, mode: u32) -> Option<i64> {
    if mode == 0 {
        return Some(0);
    }
    if mode != 4 {
        return None;
    }
    if uid == 0 {
        return Some(0);
    }
    // (an ACL decides for objects that may have one, except for root above)
    if a.has_xattr {
        return None;
    }
    let ingroup = |g: u32| g == gid || who.groups.contains(&g);
    let bits = if a.uid == uid {
        (a.mode >> 6) & 7
    } else if ingroup(a.gid) {
        (a.mode >> 3) & 7
    } else {
        a.mode & 7
    };
    Some(if bits & mode == mode { 0 } else { EACCES })
}

/// `readlink`'s answer: `EINVAL` for an object that is no link.
pub fn readlink_check(a: &PAttr) -> Result<(), i64> {
    if a.is_link() {
        Ok(())
    } else {
        Err(EINVAL)
    }
}
