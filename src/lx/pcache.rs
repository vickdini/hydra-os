//! # The kernel's path and attribute cache (wave 22, group 22-C)
//!
//! A cache of the file service's answers in front of vfs-server (`docs/path-cache-design.md`):
//! the `stat` family, `access` and `readlink` of a Linux program in the initial mount
//! namespace are answered on the lock-free path from the cached names, attributes and link
//! targets ([`pcache_core`](super::pcache_core)) when every step of the walk is there; else
//! the call goes to vfs-server as before, with [`LX_CALL_PCFILL`] when an entry was missing,
//! and vfs-server sends the steps of its walk back ([`LX_FH_PCACHE`] sub-op
//! [`LX_PC_FILL`]).
//!
//! - **Coherence:** vfs-server tells the kernel what it forgets in its own caches (sub-ops
//!   `LX_PC_FORGET_*`), the kernel's own changes forget here ([`kernel_changed`]), fills made
//!   while something changed are dropped (the generation in the call's flags).
//! - **Switch:** `linux pcache on|off` ([`set_on`]), the boot word `lx.pcache=off`.
//! - **vfs-server offline:** nothing is answered; the tables are emptied when it comes back.

use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use super::pcache_core::{self as core_, Cache, PAttr, Who, Why};
use crate::ipc::protocol::{LxCall, LX_AT_CWD, LX_AT_DIR, LX_AT_FILE, LX_CALL_PCFILL, LX_FS_ABAC, LX_FS_FOREIGN, LX_FS_LANDLOCK, LX_FS_MOUNTS};

/// The switch (`linux pcache on|off`, boot word `lx.pcache=off`).
pub static ON: AtomicBool = AtomicBool::new(true);

static CACHE: spin::Once<Cache> = spin::Once::new();

/// Counters: hits, misses, error answers among the hits, calls not tried.
static HITS: AtomicU64 = AtomicU64::new(0);
static MISSES: AtomicU64 = AtomicU64::new(0);
static NEG_HITS: AtomicU64 = AtomicU64::new(0);
static BAILS: [AtomicU64; core_::BAIL_REASONS] = [const { AtomicU64::new(0) }; core_::BAIL_REASONS];
/// Calls not tried (caller state) / answers not copied out (a page not there).
static NOT_TRIED: AtomicU64 = AtomicU64::new(0);
static COPY_FAILS: AtomicU64 = AtomicU64::new(0);
/// Why calls were not tried: flags, namespace, root mount, cwd mount, personality, redirect.
static STATE_WHY: [AtomicU64; 6] = [const { AtomicU64::new(0) }; 6];
/// Whether vfs-server was online at the last look (an offline spell empties the tables).
static VFS_SEEN: AtomicBool = AtomicBool::new(false);
/// Fill calls and the time the kernel spent in them (copy-in, parse, writes).
static FILL_CALLS: AtomicU64 = AtomicU64::new(0);
static FILL_NS: AtomicU64 = AtomicU64::new(0);

// wave23 23-D begin: readdir-plus
/// The readdir-plus switch (`linux pcache plus on|off`, boot word `lx.pcplus=off`): the
/// kernel's `getdents64` asks zfs-server for each entry's attributes and keeps them here.
pub static PLUS: AtomicBool = AtomicBool::new(true);
/// Entries of a directory past this many (by directory position, about 32 bytes an entry)
/// get no attributes: one huge directory must not push everything else out of the tables
/// (`linux pcache plus N`; 0: the default, an eighth of the attribute table).
static PLUS_MAX: AtomicU64 = AtomicU64::new(0);
/// Listings filled, their entries and records taken, listings refused (another mount
/// table, too many forgets meanwhile), the time spent filling, listings not tried (past
/// the limit, another mount, a foreign descriptor).
static LIST_CALLS: AtomicU64 = AtomicU64::new(0);
static LIST_ENTRIES: AtomicU64 = AtomicU64::new(0);
static LIST_RECS: AtomicU64 = AtomicU64::new(0);
static LIST_REFUSED: AtomicU64 = AtomicU64::new(0);
static LIST_NS: AtomicU64 = AtomicU64::new(0);
static LIST_SKIPPED: AtomicU64 = AtomicU64::new(0);
/// Names not kept from listings because another service may serve them there, or because
/// a FUSE mount covers them.
static LIST_SERVED: AtomicU64 = AtomicU64::new(0);
/// Entries per hold of the writer lock (interrupts off for each).
const LIST_CHUNK: usize = 32;
/// Bytes of directory per entry, for [`PLUS_MAX`].
const DIR_BYTES_PER_ENTRY: u64 = 32;
// wave23 23-D end

/// Bail reason: the caller's state (another namespace, root, policy, personality).
const BAIL_STATE: u8 = 8;
/// Bail reason: an in-memory tmpfs file, or an answer that could not be copied.
const BAIL_OTHER: u8 = 9;

const AT_SYMLINK_NOFOLLOW: u64 = 0x100;
const AT_EACCESS: u64 = 0x200;
const AT_EMPTY_PATH: u64 = 0x1000;
const EINVAL: i64 = -22;

/// The tables, made at the first use; `None` when their memory is not there (review L2:
/// `linux pcache on` after a boot with `lx.pcache=off` makes them at run time).
fn cache() -> Option<&'static Cache> {
    CACHE
        .try_call_once(|| {
            // (4 MiB of tables per step: x8 (32 MiB: 262,144 names, 131,072 attributes) with
            // a heap of 640 MiB or more, i.e. 4 GB of memory or more)
            let (lo, hi) = crate::memory::heap::range();
            let heap = hi.saturating_sub(lo) as usize;
            Cache::try_sized(if heap >= 640 << 20 { 8 } else if heap >= 384 << 20 { 4 } else if heap >= 256 << 20 { 2 } else { 1 }).ok_or(())
        })
        .ok()
}

/// Makes the tables (at boot, with interrupts on: 4 to 32 MiB).
pub fn init() {
    if ON.load(Ordering::Acquire) && cache().is_none() {
        ON.store(false, Ordering::Release);
        crate::kprintln!("[lx] path cache: no memory for its tables, off");
    }
}

/// Empties the tables a piece at a time, interrupts off only for each piece (64 sets).
fn clear_pieces(c: &Cache) {
    c.clear_in_pieces(64, &|f| x86_64::instructions::interrupts::without_interrupts(f));
}

/// The boot words: `lx.pcache=off`.
pub fn boot_words(words: &[u8]) {
    for w in words.split(|c| matches!(c, b' ' | b'\t' | b'+' | 0)) {
        if w == b"lx.pcache=off" {
            ON.store(false, Ordering::Release);
        }
        plus_boot_word(w); // wave23 23-D
    }
}

/// Switches the cache on or off (off: emptied, nothing answered or filled).
pub fn set_on(on: bool) {
    if let Some(c) = CACHE.get() {
        // (off: nothing answered from now, then emptied; on: emptied first, so nothing kept
        // from before the off spell is ever answered)
        if !on {
            ON.store(false, Ordering::Release);
        }
        clear_pieces(c);
        if on {
            ON.store(true, Ordering::Release);
        }
    } else if on {
        if cache().is_some() {
            ON.store(true, Ordering::Release);
        } else {
            crate::kprintln!("[lx] path cache: no memory for its tables, stays off");
        }
    }
}

/// Empties the tables.
pub fn flush() {
    if let Some(c) = CACHE.get() {
        clear_pieces(c);
    }
}

/// Whether call `nr` is one the cache may answer.
#[inline]
pub fn wants(nr: u64) -> bool {
    matches!(nr, 4 | 6 | 262 | 332 | 21 | 269 | 439 | 89 | 267) && ON.load(Ordering::Relaxed)
}

/// What [`answer`] did.
pub enum Outcome {
    /// Answered: the result.
    Hit(i64),
    /// An entry was missing: forward with a fill asked for.
    Miss,
    /// Not answered: forward.
    Bail,
}

fn bail(r: u8) -> Outcome {
    BAILS[(r as usize).min(core_::BAIL_REASONS - 1)].fetch_add(1, Ordering::Relaxed);
    Outcome::Bail
}

/// Asks for a fill in call `c` (its flags: [`LX_CALL_PCFILL`] and the generation).
pub fn ask_fill(c: &mut LxCall) {
    if let Some(k) = CACHE.get() {
        c.flags |= LX_CALL_PCFILL | (k.gen.load(Ordering::Acquire) & 0xFFFF_FFFF) << 32;
    }
}

/// Tries to answer call `c` (filled as for vfs-server: ids, root, working directory,
/// directory descriptor, `fs_flags`) from the tables. Lock-free path: interrupts off, no
/// page is faulted in.
pub fn answer(c: &LxCall) -> Outcome {
    let Some(k) = CACHE.get() else { return Outcome::Bail };
    if !ON.load(Ordering::Relaxed) {
        return Outcome::Bail;
    }
    // (vfs-server came back after an offline spell: what was kept may be old)
    if !VFS_SEEN.load(Ordering::Acquire) {
        return Outcome::Bail;
    }
    let why = [
        c.fs_flags & (LX_FS_FOREIGN | LX_FS_MOUNTS | LX_FS_LANDLOCK) != 0,
        c.mnt_ns != 0,
        c.root_mnt != 0,
        c.cwd_mnt != 0,
        c.pers != 0,
        c.redirs != 0,
    ];
    if let Some(i) = why.iter().position(|&x| x) {
        NOT_TRIED.fetch_add(1, Ordering::Relaxed);
        STATE_WHY[i].fetch_add(1, Ordering::Relaxed);
        return bail(BAIL_STATE);
    }
    // (the tables are for another mount table, or were never filled: a fill makes them
    // this table's)
    if k.mnt_gen.load(Ordering::Acquire) != crate::compat::linux::mount::vfs_gen(0).unwrap_or(u64::MAX) {
        MISSES.fetch_add(1, Ordering::Relaxed);
        return Outcome::Miss;
    }
    let a = c.args;
    let nr = c.nr;
    // (path pointer, follow, uses the directory descriptor)
    let (path_ptr, flags, at) = match nr {
        4 => (a[0], 0, false),
        6 => (a[0], AT_SYMLINK_NOFOLLOW, false),
        262 => (a[1], a[3], true),
        332 => (a[1], a[2], true),
        21 => (a[0], 0, false),
        269 => (a[1], 0, true),
        439 => (a[1], a[3], true),
        89 => (a[0], AT_SYMLINK_NOFOLLOW, false),
        267 => (a[1], AT_SYMLINK_NOFOLLOW, true),
        _ => return Outcome::Bail,
    };
    let mut path = [0u8; core_::PATH_KEPT];
    let Some(n) = super::copy::read_user_str_nofault(path_ptr, &mut path) else { return bail(core_::BAIL_LONG) };
    let path = &path[..n];
    // (review L3: what vfs-server checks before its walk, the service answers, so the errno
    // is its own whatever the walk would meet: a mode beyond R/W/X, a readlink of size 0, a
    // component longer than 255 bytes anywhere in the path)
    let early = match nr {
        21 => a[1] as u32 & !7 != 0,
        269 | 439 => a[2] as u32 & !7 != 0,
        89 => a[2] == 0,
        267 => a[3] == 0,
        _ => false,
    };
    if early || path.split(|&b| b == b'/').any(|c| c.len() > 255) {
        return bail(BAIL_OTHER);
    }
    if path.is_empty() {
        // `fstatat(fd, "", AT_EMPTY_PATH)`, `statx(fd, "", AT_EMPTY_PATH)`: the descriptor's
        // own object (a pool object vfs-server holds a handle of)
        if matches!(nr, 262 | 332) && flags & AT_EMPTY_PATH != 0 && matches!(c.at_kind, LX_AT_FILE | LX_AT_DIR) && c.at_mnt == 0 && super::fileh::plain_ino(c.at_ino) && c.at_ino != 0 {
            let ng = (c.ngroups as usize).min(c.groups.len());
            let who = Who { uid: c.euid, gid: c.egid, groups: &c.groups[..ng], caps: c.caps, abac: c.fs_flags & LX_FS_ABAC != 0 };
            return match k.attr(c.at_ino) {
                core_::Got::Yes(attr) => match result(k, c, &who, &attr, flags) {
                    Some(r) => {
                        HITS.fetch_add(1, Ordering::Relaxed);
                        Outcome::Hit(match r {
                            Ok(v) => v,
                            Err(e) => e,
                        })
                    }
                    None => bail(BAIL_OTHER),
                },
                core_::Got::No => {
                    MISSES.fetch_add(1, Ordering::Relaxed);
                    Outcome::Miss
                }
                core_::Got::Busy => bail(core_::BAIL_BUSY),
            };
        }
        return bail(core_::BAIL_EMPTY);
    }
    // Where a relative path starts (vfs-server's `node_in` for the initial namespace)
    let start = if path[0] == b'/' {
        0
    } else if at && c.at_kind != LX_AT_CWD {
        if !matches!(c.at_kind, LX_AT_FILE | LX_AT_DIR) || c.at_mnt != 0 {
            return bail(BAIL_STATE);
        }
        c.at_ino
    } else {
        c.cwd
    };
    // (a caller in a chroot: its root is where absolute paths start; `..` is never walked
    // here, so the walk cannot leave it)
    if c.root != 0 && (c.root == super::fileh::PROC_CWD || !super::fileh::plain_ino(c.root)) {
        return bail(BAIL_STATE);
    }
    // (a relative path from "the pool's root" (0) is not one from a chroot's root)
    if path[0] != b'/' && start == 0 && c.root != 0 {
        return bail(BAIL_STATE);
    }
    if start == super::fileh::PROC_CWD || (start != 0 && !super::fileh::plain_ino(start)) {
        return bail(BAIL_STATE);
    }
    let ng = (c.ngroups as usize).min(c.groups.len());
    let who = Who { uid: c.euid, gid: c.egid, groups: &c.groups[..ng], caps: c.caps, abac: c.fs_flags & LX_FS_ABAC != 0 };
    let follow = flags & AT_SYMLINK_NOFOLLOW == 0;
    let r = match k.walk(&who, c.root, start, path, follow) {
        Ok(r) => r,
        Err(Why::Miss) => {
            MISSES.fetch_add(1, Ordering::Relaxed);
            return Outcome::Miss;
        }
        Err(Why::Bail(b)) => return bail(b),
    };
    let r = match r {
        Err(e) => {
            // (readlink of size 0 is EINVAL before the walk: the service says so)
            if matches!(nr, 89 | 267) && (if nr == 89 { a[2] } else { a[3] }) == 0 {
                return bail(BAIL_OTHER);
            }
            NEG_HITS.fetch_add(1, Ordering::Relaxed);
            Err(e)
        }
        Ok(attr) => match result(k, c, &who, &attr, flags) {
            Some(r) => r,
            None => return bail(BAIL_OTHER),
        },
    };
    HITS.fetch_add(1, Ordering::Relaxed);
    Outcome::Hit(match r {
        Ok(v) => v,
        Err(e) => e,
    })
}

/// The answer of call `c` for the object `a` its walk found; `None`: the service answers.
fn result(k: &Cache, c: &LxCall, who: &Who, a: &PAttr, flags: u64) -> Option<Result<i64, i64>> {
    let args = c.args;
    // (an in-memory tmpfs file: its size is the kernel's tmem's, the service overlays it)
    if core_::tmem_candidate(a) && crate::fs::tmem::maybe(a.ino) {
        return None;
    }
    match c.nr {
        4 | 6 | 262 => {
            let out = if c.nr == 262 { args[2] } else { args[1] };
            let b = core_::stat_bytes(a);
            if !super::copy::write_user_nofault(out, &b) {
                COPY_FAILS.fetch_add(1, Ordering::Relaxed);
                return None;
            }
            Some(Ok(0))
        }
        332 => {
            let b = core_::statx_bytes(a);
            if !super::copy::write_user_nofault(args[4], &b) {
                COPY_FAILS.fetch_add(1, Ordering::Relaxed);
                return None;
            }
            Some(Ok(0))
        }
        21 | 269 | 439 => {
            let mode = if c.nr == 21 { args[1] } else { args[2] } as u32;
            if mode & !7 != 0 {
                return Some(Err(EINVAL));
            }
            // (ABAC may take away what the modes allow: the service asks)
            if c.fs_flags & LX_FS_ABAC != 0 && mode != 0 {
                return None;
            }
            let (uid, gid) = if c.nr == 439 && flags & AT_EACCESS != 0 { (c.euid, c.egid) } else { (c.uid, c.gid) };
            core_::access_answer(who, a, uid, gid, mode).map(|r| if r == 0 { Ok(0) } else { Err(r) })
        }
        89 | 267 => {
            let (buf, size) = if c.nr == 89 { (args[1], args[2]) } else { (args[2], args[3]) };
            if size == 0 {
                return None;
            }
            if let Err(e) = core_::readlink_check(a) {
                return Some(Err(e));
            }
            let mut t = [0u8; core_::LINK_MAX_KEPT];
            let n = match k.link(a.ino, &mut t) {
                core_::Got::Yes(n) => n,
                _ => return None,
            };
            let m = n.min(size as usize);
            if !super::copy::write_user_nofault(buf, &t[..m]) {
                COPY_FAILS.fetch_add(1, Ordering::Relaxed);
                return None;
            }
            Some(Ok(m as i64))
        }
        _ => None,
    }
}

// ----------------------------------------------------------------------
// vfs-server's operations (`SYS_LX_OBJ` op `LX_FH_PCACHE`)
// ----------------------------------------------------------------------

/// `LX_FH_PCACHE(sub | len << 8, b, c)` of vfs-server's host: a fill (`b` = buffer,
/// `c` = the call's generation), or a forget (`b` = object; `c` = a name's address).
pub fn ctl(a: u64, b: u64, c: u64) -> i64 {
    use crate::ipc::protocol::{LX_PC_FILL, LX_PC_FORGET_ALL, LX_PC_FORGET_ATTR, LX_PC_FORGET_DIR, LX_PC_FORGET_NAME, LX_PC_FORGET_NAMES, LX_PC_FORGET_OBJECT};
    let Some(k) = CACHE.get() else { return 0 };
    let sub = a & 0xFF;
    let len = (a >> 8) as usize;
    let off = !ON.load(Ordering::Acquire);
    match sub {
        LX_PC_FILL => {
            if off || len > core_::FILL_MAX {
                return 0;
            }
            let t0 = crate::arch::pit::now_ns();
            let Ok(buf) = crate::compat::linux::vfs::copy_in(b, len) else { return -14 };
            let mnt = crate::compat::linux::mount::vfs_gen(0).unwrap_or(u64::MAX);
            let n = x86_64::instructions::interrupts::without_interrupts(|| k.fill(&buf, c, mnt)) as i64;
            FILL_CALLS.fetch_add(1, Ordering::Relaxed);
            FILL_NS.fetch_add(crate::arch::pit::now_ns().saturating_sub(t0), Ordering::Relaxed);
            n
        }
        LX_PC_FORGET_NAME => {
            if len > 255 {
                return EINVAL;
            }
            let Ok(name) = crate::compat::linux::vfs::copy_in(c, len) else { return -14 };
            x86_64::instructions::interrupts::without_interrupts(|| k.forget_name(b, &name));
            0
        }
        LX_PC_FORGET_DIR => {
            x86_64::instructions::interrupts::without_interrupts(|| k.forget_dir(b));
            0
        }
        LX_PC_FORGET_ATTR => {
            x86_64::instructions::interrupts::without_interrupts(|| k.forget_attr(b));
            0
        }
        LX_PC_FORGET_OBJECT => {
            x86_64::instructions::interrupts::without_interrupts(|| k.forget_object(b));
            0
        }
        LX_PC_FORGET_NAMES => {
            x86_64::instructions::interrupts::without_interrupts(|| k.forget_names());
            0
        }
        LX_PC_FORGET_ALL => {
            x86_64::instructions::interrupts::without_interrupts(|| k.forget_all());
            0
        }
        _ => EINVAL,
    }
}

// wave23 23-D begin: readdir-plus (`docs/path-cache-design.md` section 8)
/// A listing the cache will take: the generations its request started at.
#[derive(Clone, Copy, Debug)]
pub struct ListTok {
    gen32: u64,
    mnt: u64,
}

/// The kernel's `getdents64` is about to list directory `ino` (a descriptor opened in mount
/// `mnt`, `foreign`: through another process's root) from `cookie`: `Some` when the listing
/// should come with attributes for the cache. Read before the request (the generations).
pub fn listing_begin(ino: u64, mnt: usize, foreign: bool, cookie: u64) -> Option<ListTok> {
    if !PLUS.load(Ordering::Relaxed) || !ON.load(Ordering::Relaxed) || !VFS_SEEN.load(Ordering::Acquire) {
        return None;
    }
    let k = CACHE.get()?;
    // (the initial namespace's pool tree only: another namespace's objects are in mounts
    // 1.., FUSE files are their daemon's)
    if mnt != 0 || foreign || ino == 0 || !super::fileh::plain_ino(ino) || crate::compat::linux::fuse::is_fuse(ino) || cookie >= plus_limit(k) {
        LIST_SKIPPED.fetch_add(1, Ordering::Relaxed);
        return None;
    }
    let mnt = crate::compat::linux::mount::vfs_gen(0)?;
    Some(ListTok { gen32: k.gen.load(Ordering::Acquire) & 0xFFFF_FFFF, mnt })
}

/// The directory position past which entries get no attributes ([`PLUS_MAX`]).
fn plus_limit(k: &Cache) -> u64 {
    let n = match PLUS_MAX.load(Ordering::Relaxed) {
        0 => (k.attr_capacity() / 8) as u64,
        n => n,
    };
    n.saturating_mul(DIR_BYTES_PER_ENTRY)
}

/// `linux pcache plus N`: entries of a directory that get attributes (0: the default).
pub fn set_plus_max(n: u64) {
    PLUS_MAX.store(n, Ordering::Relaxed);
}

/// Pool object `a` as the cache keeps it.
fn pattr(a: &crate::fs::zfs::zpl::Attr) -> PAttr {
    PAttr { ino: a.ino, mode: a.mode, nlink: a.nlink, uid: a.uid, gid: a.gid, rdev: a.rdev, size: a.size, blocks: a.blocks, atime: a.atime, mtime: a.mtime, ctime: a.ctime, has_xattr: a.has_xattr, gen: a.generation }
}

/// Whether a name another service may serve ([`core_::may_serve`]) is a plain entry of `dir`
/// for every caller: `dir` is not the `under` directory of its parent (vfs-server's
/// `served::plain_for_all`, by the same lookups).
fn plain_for_all(dir: u64, under: &[u8]) -> bool {
    use crate::fs::ZfsClient;
    let Ok(parent) = ZfsClient::lookup_in(dir, b"..") else { return false };
    match ZfsClient::lookup_in(parent, under) {
        Ok(x) => x != dir,
        Err(e) => e == -2,
    }
}

/// The kernel's `getdents64` listed `ents` of directory `dir` with a request that started at
/// `tok`: the names, attributes and link targets go into the tables (entries the caller got;
/// names another service may serve there, or a FUSE mount covers, are not kept).
pub fn listing_fill(dir: u64, ents: &[crate::fs::zfs::fsproto::PlusEntry], tok: ListTok) {
    let Some(k) = CACHE.get() else { return };
    if !ON.load(Ordering::Acquire) || ents.is_empty() {
        return;
    }
    let t0 = crate::arch::pit::now_ns();
    let mnt_now = crate::compat::linux::mount::vfs_gen(0).unwrap_or(u64::MAX);
    if tok.mnt != mnt_now {
        LIST_REFUSED.fetch_add(1, Ordering::Relaxed);
        return;
    }
    // (the initial namespace's FUSE mount points: a name covered by one is the mount's)
    let mps: alloc::vec::Vec<u64> = if crate::compat::linux::fuse::ns0_any() {
        crate::compat::linux::fuse::ns0_snapshot().iter().map(|m| m.mountpoint).collect()
    } else {
        alloc::vec::Vec::new()
    };
    // (review 1: a mount made while the snapshot was taken: refused, not kept from an older
    // list)
    if crate::compat::linux::mount::vfs_gen(0).unwrap_or(u64::MAX) != mnt_now {
        LIST_REFUSED.fetch_add(1, Ordering::Relaxed);
        return;
    }
    // (per kind of served name, whether this directory is where it is served: asked once)
    let mut plain: [Option<bool>; 3] = [None; 3];
    let mut list = alloc::vec::Vec::with_capacity(ents.len());
    for pe in ents {
        let name = &pe.e.name[..];
        let child = pe.e.ino;
        let attr = pe.attr.as_ref().filter(|a| a.ino == child).map(pattr);
        if name == b"." || name == b".." {
            list.push(core_::Listed { name: None, child, attr, link: None });
            continue;
        }
        let mut keep = !name.is_empty() && name.len() <= core_::NAME_MAX_KEPT && child != 0 && super::fileh::plain_ino(child) && !crate::compat::linux::fuse::is_fuse(child);
        if keep && !mps.is_empty() && mps.contains(&child) {
            keep = false;
            LIST_SERVED.fetch_add(1, Ordering::Relaxed);
        }
        if keep && core_::may_serve(name) {
            keep = match core_::served_under(name) {
                None => false,
                Some(under) => {
                    let i = match under {
                        b"pts" => 0,
                        b"dev" => 1,
                        _ => 2,
                    };
                    *plain[i].get_or_insert_with(|| plain_for_all(dir, under))
                }
            };
            if !keep {
                LIST_SERVED.fetch_add(1, Ordering::Relaxed);
            }
        }
        list.push(core_::Listed { name: keep.then_some(name), child, attr, link: pe.link.as_deref() });
    }
    let n = k.fill_listing(dir, &list, tok.gen32, tok.mnt, mnt_now, LIST_CHUNK, &|f| x86_64::instructions::interrupts::without_interrupts(f));
    LIST_CALLS.fetch_add(1, Ordering::Relaxed);
    LIST_ENTRIES.fetch_add(ents.len() as u64, Ordering::Relaxed);
    LIST_RECS.fetch_add(n as u64, Ordering::Relaxed);
    LIST_NS.fetch_add(crate::arch::pit::now_ns().saturating_sub(t0), Ordering::Relaxed);
}

/// The boot word `lx.pcplus=off`.
fn plus_boot_word(w: &[u8]) {
    if w == b"lx.pcplus=off" {
        PLUS.store(false, Ordering::Release);
    }
}
// wave23 23-D end

/// The kernel changed pool object `ino` (0: names, or everything) itself (its own ZFS
/// client: writes and attribute changes through handles, links, renames, removals).
pub fn kernel_changed(ino: u64) {
    let Some(k) = CACHE.get() else { return };
    x86_64::instructions::interrupts::without_interrupts(|| if ino == 0 { k.forget_all() } else { k.forget_object(ino) });
}

/// vfs-server's state now (`online`): coming back empties the tables.
pub fn vfs_online(online: bool) {
    let was = VFS_SEEN.swap(online, Ordering::AcqRel);
    if online && !was {
        if let Some(k) = CACHE.get() {
            x86_64::instructions::interrupts::without_interrupts(|| k.forget_all());
        }
    }
}

/// The file service is online (the lock-free path saw it): after an offline spell the
/// tables start over.
#[inline]
pub fn vfs_seen() {
    if !VFS_SEEN.load(Ordering::Relaxed) {
        vfs_online(true);
    }
}

/// One line for `linux pcache stats` and `linux prof show`.
pub fn summary() -> alloc::string::String {
    let Some(k) = CACHE.get() else { return alloc::string::String::from("path cache: not made") };
    let b: alloc::vec::Vec<u64> = BAILS.iter().map(|x| x.load(Ordering::Relaxed)).collect();
    alloc::format!(
        "path cache {}: {} hits ({} error answers), {} misses, not answered: ..{} acl {} policy {} busy {} long {} empty {} proc {} state {} other {}; copy-out faults {}; fills: {} records, {} dropped, {} refused; {} forgets ({} of all); {} KiB",
        if ON.load(Ordering::Relaxed) { "on" } else { "off" },
        HITS.load(Ordering::Relaxed),
        NEG_HITS.load(Ordering::Relaxed),
        MISSES.load(Ordering::Relaxed),
        b[0],
        b[1],
        b[2],
        b[3],
        b[4],
        b[5],
        b[6],
        b[8],
        b[9],
        COPY_FAILS.load(Ordering::Relaxed),
        k.stats.filled.load(Ordering::Relaxed),
        k.stats.dropped.load(Ordering::Relaxed),
        k.stats.refused.load(Ordering::Relaxed),
        k.stats.forgets.load(Ordering::Relaxed),
        k.stats.wipes.load(Ordering::Relaxed),
        k.bytes() / 1024
    ) + &alloc::format!(
        " (misses: name {}/{} attrs {}/{} link {}; last/before; generation {})",
        k.stats.miss[0].load(Ordering::Relaxed),
        k.stats.miss[1].load(Ordering::Relaxed),
        k.stats.miss[2].load(Ordering::Relaxed),
        k.stats.miss[3].load(Ordering::Relaxed),
        k.stats.miss[4].load(Ordering::Relaxed),
        k.stats.miss[5].load(Ordering::Relaxed)
    ) + &alloc::format!(
        " (fill calls {}, {} ns each)",
        FILL_CALLS.load(Ordering::Relaxed),
        FILL_NS.load(Ordering::Relaxed) / FILL_CALLS.load(Ordering::Relaxed).max(1)
    ) + &alloc::format!(
        " (readdir-plus {}: {} listings, {} entries, {} records, {} refused, {} not tried, {} names served elsewhere, {} ns each; limit {} entries)",
        if PLUS.load(Ordering::Relaxed) { "on" } else { "off" },
        LIST_CALLS.load(Ordering::Relaxed),
        LIST_ENTRIES.load(Ordering::Relaxed),
        LIST_RECS.load(Ordering::Relaxed),
        LIST_REFUSED.load(Ordering::Relaxed),
        LIST_SKIPPED.load(Ordering::Relaxed),
        LIST_SERVED.load(Ordering::Relaxed),
        LIST_NS.load(Ordering::Relaxed) / LIST_CALLS.load(Ordering::Relaxed).max(1),
        plus_limit(k) / DIR_BYTES_PER_ENTRY
    ) + &alloc::format!(
        " (state: flags {} ns {} root-mnt {} cwd-mnt {} pers {} redir {})",
        STATE_WHY[0].load(Ordering::Relaxed),
        STATE_WHY[1].load(Ordering::Relaxed),
        STATE_WHY[2].load(Ordering::Relaxed),
        STATE_WHY[3].load(Ordering::Relaxed),
        STATE_WHY[4].load(Ordering::Relaxed),
        STATE_WHY[5].load(Ordering::Relaxed)
    )
}

/// Clears the counters.
pub fn reset_stats() {
    for c in [&HITS, &MISSES, &NEG_HITS, &NOT_TRIED, &COPY_FAILS, &FILL_CALLS, &FILL_NS, &LIST_CALLS, &LIST_ENTRIES, &LIST_RECS, &LIST_REFUSED, &LIST_NS, &LIST_SKIPPED, &LIST_SERVED] {
        c.store(0, Ordering::Relaxed);
    }
    for c in STATE_WHY.iter().chain(BAILS.iter()) {
        c.store(0, Ordering::Relaxed);
    }
    if let Some(k) = CACHE.get() {
        for c in [&k.stats.filled, &k.stats.dropped, &k.stats.refused, &k.stats.forgets, &k.stats.wipes].into_iter().chain(k.stats.miss.iter()) {
            c.store(0, Ordering::Relaxed);
        }
    }
}
