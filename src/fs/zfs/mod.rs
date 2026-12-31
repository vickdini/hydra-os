//! # OpenZFS: the Kernel's Side of the ZFS File Server
//!
//! Hydra's OpenZFS implementation (Storage Pool Allocator, DMU, ZAP directories, POSIX
//! layer) is the ZFS file server, a Ring 3 program (`userland/drivers/zfs-server`) that the
//! supervisor starts after the disk driver; it owns the pool. The kernel's file layer
//! ([`crate::fs::client`], the Linux VFS) talks to it through [`ZfsServer`], which has the
//! server's ZPL operations as methods: each is a request over
//! [`crate::ipc::protocol::ENDPOINT_ZFS_SERVER`] ([`fsproto`] describes them).
//!
//! ## Key Types & Interfaces
//! - [`ZfsServer`] & [`with_server`]: the file server, as the kernel calls it.
//! - [`init_server`]: checks the server is up and learns the pool's root directory.
//! - [`types`]: on-disk structures and mode bits (shared with the server).
//! - [`fsproto`]: the requests, their types (`Attr`, `SetAttr`, ...) and encoding.
//!
//! ## Concurrency
//! A request runs the server in the caller's place ([`crate::ipc::service::call`], a
//! hand-off: callers hold the vnode or address-space locks); nothing else runs until it
//! answers, so requests are serialized and the window is the caller's for the duration.

pub mod fsproto;
pub mod types;

/// The ZPL's types and error numbers, under the path the kernel always used.
pub mod zpl {
    pub use super::fsproto::{
        Attr, ReaddirEntry, SetAttr, EEXIST, EFBIG, EINVAL, EIO, EISDIR, ELOOP, EMLINK, ENAMETOOLONG, ENOENT, ENOSPC,
        ENOTDIR, ENOTEMPTY, EPERM, EXDEV,
    };

    /// Result of a ZPL operation (negative Linux errno on failure).
    pub type ZplResult<T> = Result<T, i64>;
}

/// Directory entries as listed by the shell.
pub mod zap {
    pub use super::fsproto::ZapEntry;
}

pub use crate::ipc::protocol::ENDPOINT_ZFS_SERVER;
pub use types::{DnodeType, ZFS_BLOCK_SIZE};

use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use crate::ipc::service;
use crate::ipc::Message;
use fsproto::*;

/// Set when the file server was told to find the pool on a USB disk (by the supervisor,
/// which passes it `disk=usb`). Read by [`disk_info`] and the `usbdisk` shell command.
/// (Moved here from the shell's `usbdisk` command.)
pub static POOL_ON_USB: AtomicBool = AtomicBool::new(false);

/// What the disk driver reports about the pool's disk (`disks`, `zpool status`).
#[derive(Clone)]
pub struct DiskInfo {
    /// Drive model.
    pub model: alloc::string::String,
    /// Size in 512-byte sectors.
    pub sectors: u64,
    /// Whether the driver uses 48-bit addressing.
    pub lba48: bool,
    /// Whether the driver uses bus-master DMA.
    pub dma: bool,
}

/// Asks the disk driver about its disk; `None` if there is no disk driver (the pool is
/// then on a RAM disk).
///
/// # Returns
///
/// An [`Option<DiskInfo>`] containing information about the disk driver, or `None` if unavailable.
pub fn disk_info() -> Option<DiskInfo> {
    use crate::ipc::protocol::{ENDPOINT_BLOCK_DEV, ENDPOINT_USB_DISK, MSG_BLOCK_GET_SIZE, MSG_BLOCK_REPLY};
    // The pool's disk (the pool view, unit 0): the USB driver's when the file server was
    // told the pool is on a USB disk, else the ATA/SATA driver's
    let endpoint = if POOL_ON_USB.load(Ordering::Acquire) {
        ENDPOINT_USB_DISK
    } else {
        ENDPOINT_BLOCK_DEV
    };
    if !service::is_online(endpoint) {
        return None;
    }
    let _window = service::hold_window(endpoint);
    let r = service::call(endpoint, Message::new(MSG_BLOCK_GET_SIZE), service::CALL_TIMEOUT_TICKS).ok()?;
    if r.label != MSG_BLOCK_REPLY || (r.args[0] as i64) < 0 {
        return None;
    }
    let window = service::window(endpoint)?;
    let model = core::str::from_utf8(&window[..40]).unwrap_or("").trim_end_matches(|c: char| c == ' ' || c == '\0');
    Some(DiskInfo { model: alloc::string::String::from(model), sectors: r.args[1] * 8, lba48: r.args[2] != 0, dma: r.args[3] != 0 })
}

/// How long a request may take: a commit of a large transaction group takes a while.
const TIMEOUT_TICKS: u64 = 12_000;

/// Root directory of the pool (0 until [`init_server`]).
static ROOT: AtomicU64 = AtomicU64::new(0);

/// The file server, as the kernel calls it: its ZPL operations, one request each.
pub struct ZfsServer {
    root: u64,
    /// The server's window while this client uses it (taken by the first request; let go
    /// before waiting for a FUSE daemon, which may need the file server to answer)
    window: Option<service::WindowGuard>,
}

/// Checks the file server is running and learns the pool's root directory.
pub fn init_server() {
    let mut s = ZfsServer { root: 0, window: None };
    match s.request(FS_ROOT, |_| {}) {
        Ok((root, _)) => ROOT.store(root, Ordering::Release),
        Err(e) => crate::println!("[!] OpenZFS: the file server is not available (error {})", e),
    }
}

/// Runs `f` with the file server, or fails with `-EIO` if it is not running.
///
/// # Arguments
/// * `f` - A closure invoked with a mutable reference to [`ZfsServer`].
///
/// # Returns
///
/// The result returned by `f`, or `-EIO` if the file server is not running.
pub fn with_server<R>(f: impl FnOnce(&mut ZfsServer) -> Result<R, i64>) -> Result<R, i64> {
    let root = ROOT.load(Ordering::Acquire);
    if root == 0 {
        return Err(EIO);
    }
    f(&mut ZfsServer { root, window: None })
}

/// For a write or truncation by the calling task: its groups (effective, then
/// supplementary) if it lacks `CAP_FSETID`, so set-ID bits go (`None`: they stay).
fn kill_suid() -> Option<alloc::vec::Vec<u32>> {
    let (fsetid, egid) = crate::task::with_current_task_mut(|t| (t.caps.has(1 << 4), t.egid)).unwrap_or((true, 0));
    if fsetid {
        return None;
    }
    let mut g = alloc::vec![egid];
    g.extend(crate::compat::linux::proc::supplementary_groups());
    Some(g)
}

use crate::compat::linux::fuse;

/// Attributes of pool objects, so `stat` and permission checks need no request to the file
/// server. Every change to an object goes through this client, which forgets what it
/// changes: the cache never differs from the pool.
static ATTRS: spin::Mutex<alloc::collections::BTreeMap<u64, Attr>> = spin::Mutex::new(alloc::collections::BTreeMap::new());
/// Most objects kept (the cache starts over when full).
const ATTRS_MAX: usize = 16384;

/// Counts forgettings: a reply asked for before one is not kept (it may be older than the
/// change that caused it).
static ATTR_GEN: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);

fn attr_gen() -> u64 {
    ATTR_GEN.load(core::sync::atomic::Ordering::Acquire)
}

/// The cached attributes of `ino`.
fn cached_attr(ino: u64) -> Option<Attr> {
    x86_64::instructions::interrupts::without_interrupts(|| ATTRS.lock().get(&ino).copied())
}

/// Keeps the attributes of `ino` read by a request made at generation `gen` (unless
/// something was forgotten since).
fn cache_attr(ino: u64, a: Attr, gen: u64) {
    x86_64::instructions::interrupts::without_interrupts(|| {
        let mut c = ATTRS.lock();
        if attr_gen() != gen {
            return;
        }
        if c.len() >= ATTRS_MAX {
            c.clear();
        }
        c.insert(ino, a);
    })
}

/// Forgets the attributes of `ino` (it changed).
fn forget_attr(ino: u64) {
    x86_64::instructions::interrupts::without_interrupts(|| {
        let mut c = ATTRS.lock();
        ATTR_GEN.fetch_add(1, core::sync::atomic::Ordering::AcqRel);
        c.remove(&ino);
    });
    // wave7 G7-2: the file service's caches follow the kernel's changes
    crate::lx::fileh::kernel_changed(ino);
}

// wave7 G7-2 begin
/// Forgets the attributes of `ino`: the file service changed it (`lx::fileh`).
pub fn forget_attr_of(ino: u64) {
    forget_attr(ino);
}

// wave10 GV1 begin
/// In-memory tmpfs file `ino` lost a name through vfs-server (`LX_TMEM_UNLINKED`): it goes
/// when it has none left and is not open.
pub fn tmem_unlinked(ino: u64) {
    forget_attr_of(ino);
    let _ = with_server(|s| {
        s.tmem_unlinked(ino);
        Ok(())
    });
}
// wave10 GV1 end
// wave7 G7-2 end

/// Forgets every object's attributes (a change whose objects are not all known here: a
/// name removed or moved changes the link count of the object it named).
pub fn forget_all_attrs() {
    x86_64::instructions::interrupts::without_interrupts(|| {
        let mut c = ATTRS.lock();
        ATTR_GEN.fetch_add(1, core::sync::atomic::Ordering::AcqRel);
        c.clear();
    });
}

/// What a name lookup or path walk found: the object (and mount), the rest of the path at a
/// FUSE mount, or ENOENT/ENOTDIR.
type Found = Result<(u64, usize, Option<Vec<u8>>), i64>;

/// Results of lookups and path walks, keyed by the whole request (kind, directories,
/// mounts, path): a `stat` or `open` of a known path needs no request to the file server.
/// Any change to a name (creating, removing, linking, renaming) forgets them all.
static NAMES: spin::Mutex<alloc::collections::BTreeMap<Vec<u8>, Found>> = spin::Mutex::new(alloc::collections::BTreeMap::new());
/// Most results kept (the cache starts over when full).
const NAMES_MAX: usize = 8192;
static NAMES_GEN: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);

/// For each cached path walk (same key as [`NAMES`]), the directories it went through that
/// not everyone may search: the caller's search permission is checked on those each time
/// (the result itself does not depend on who asked).
static SEARCH_DIRS: spin::Mutex<alloc::collections::BTreeMap<Vec<u8>, Vec<u64>>> = spin::Mutex::new(alloc::collections::BTreeMap::new());

fn names_gen() -> u64 {
    NAMES_GEN.load(core::sync::atomic::Ordering::Acquire)
}

fn cached_name(key: &[u8]) -> Option<Found> {
    x86_64::instructions::interrupts::without_interrupts(|| NAMES.lock().get(key).cloned())
}

/// Keeps a result asked for at generation `gen` (unless a name changed since; errors other
/// than ENOENT/ENOTDIR are not kept).
fn cache_name(key: Vec<u8>, found: &Found, gen: u64) {
    if matches!(found, Err(e) if *e != ENOENT && *e != ENOTDIR) {
        return;
    }
    x86_64::instructions::interrupts::without_interrupts(|| {
        let mut c = NAMES.lock();
        if names_gen() != gen {
            return;
        }
        if c.len() >= NAMES_MAX {
            c.clear();
            SEARCH_DIRS.lock().clear();
        }
        c.insert(key, found.clone());
    })
}

/// Keeps the directories a cached walk went through (see [`SEARCH_DIRS`]).
fn cache_search_dirs(key: Vec<u8>, dirs: Vec<u64>, gen: u64) {
    x86_64::instructions::interrupts::without_interrupts(|| {
        if names_gen() != gen {
            return;
        }
        let mut c = SEARCH_DIRS.lock();
        if c.len() >= NAMES_MAX {
            c.clear();
        }
        c.insert(key, dirs);
    })
}

fn cached_search_dirs(key: &[u8]) -> Vec<u64> {
    x86_64::instructions::interrupts::without_interrupts(|| SEARCH_DIRS.lock().get(key).cloned().unwrap_or_default())
}

// wave22 22-C begin: open references linger after the last close
//
// The first open of an object asks zfs-server for an open reference (`FS_OPEN_REF`) and the
// last close gives it back (`FS_RELEASE`): two round trips (and two ZIL records) for every
// open/close pair of a file nobody else holds (about 17 of an `open`+`close`'s 28 us). The
// last [`LINGER_MAX`] closed objects keep their reference for up to [`LINGER_NS`]: an open
// in that time asks nothing. An object the file service or the kernel reports removed gives
// its reference back at the end of that call ([`linger_drop`]), so the space of an unlinked
// file comes back as before. `linux pcache linger off` / boot word `lx.linger=off`.

/// The switch.
pub static LINGER_ON: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(true);
/// Objects whose reference lingers at most.
const LINGER_MAX: usize = 512;
/// How long a reference lingers.
const LINGER_NS: u64 = 2_000_000_000;
/// Lingering references: object -> when its last close was, and the closes in time order
/// (entries whose object was taken or put again since are skipped when they come up).
pub struct Linger {
    /// (wave24 24-O: object -> (time of its last close, its generation))
    map: alloc::collections::BTreeMap<u64, (u64, u64)>,
    order: alloc::collections::VecDeque<(u64, u64)>,
}
static LINGER: spin::Mutex<Linger> = spin::Mutex::new(Linger { map: alloc::collections::BTreeMap::new(), order: alloc::collections::VecDeque::new() });
/// Opens that found their reference lingering, and references given back by age, by
/// number, or because the object went (since boot).
pub static LINGER_STATS: [core::sync::atomic::AtomicU64; 4] = [const { core::sync::atomic::AtomicU64::new(0) }; 4];

/// The boot words: `lx.linger=off`.
pub fn linger_boot_words(words: &[u8]) {
    for w in words.split(|c| matches!(c, b' ' | b'\t' | b'+' | 0)) {
        if w == b"lx.linger=off" {
            LINGER_ON.store(false, core::sync::atomic::Ordering::Release);
        }
    }
}

impl Linger {
    /// Takes `ino`'s lingering reference, if it has one: its generation (wave24 24-O).
    fn take(&mut self, ino: u64) -> Option<u64> {
        let hit = self.map.remove(&ino).map(|e| e.1);
        if hit.is_some() {
            LINGER_STATS[0].fetch_add(1, core::sync::atomic::Ordering::Relaxed);
        }
        hit
    }

    /// wave24 24-O: the generation of `ino`'s lingering reference, if it has one.
    fn gen_of(&self, ino: u64) -> Option<u64> {
        self.map.get(&ino).map(|e| e.1)
    }

    /// The last close of `ino` (of generation `gen`) at `now`: its reference lingers.
    fn put(&mut self, ino: u64, now: u64, gen: u64) {
        self.map.insert(ino, (now, gen));
        self.order.push_back((now, ino));
        // (taken and put again many times within the time: the order gets rebuilt)
        if self.order.len() > 4 * LINGER_MAX + 64 {
            let mut v: alloc::vec::Vec<(u64, u64)> = self.map.iter().map(|(&i, &(t, _))| (t, i)).collect();
            v.sort_unstable();
            self.order = v.into_iter().collect();
        }
    }

    /// The references whose time is up at `now`, and the oldest beyond [`LINGER_MAX`]: out
    /// of the table, into `out` (to be given back outside the lock).
    fn reap(&mut self, now: u64, out: &mut alloc::vec::Vec<u64>) {
        use core::sync::atomic::Ordering::Relaxed;
        while let Some(&(t, ino)) = self.order.front() {
            if self.map.get(&ino).map(|e| e.0) != Some(t) {
                self.order.pop_front();
                continue;
            }
            let old = now.saturating_sub(t) > LINGER_NS;
            if !old && self.map.len() <= LINGER_MAX {
                break;
            }
            self.order.pop_front();
            self.map.remove(&ino);
            out.push(ino);
            LINGER_STATS[if old { 1 } else { 2 }].fetch_add(1, Relaxed);
        }
    }
}

/// Whether `ino`'s reference may linger after its last close (not when lingering is off, for
/// in-memory files or FUSE objects). Asked before the reference counts' lock is taken.
fn may_linger(ino: u64) -> bool {
    LINGER_ON.load(core::sync::atomic::Ordering::Relaxed) && !crate::fs::tmem::maybe(ino) && !fuse::is_fuse(ino)
}

/// Gives references `inos` back to the file server.
fn give_back(inos: alloc::vec::Vec<u64>) {
    for ino in inos {
        let _ = with_server(|s| {
            s.take_window();
            let _ = s.request(FS_RELEASE, |w| {
                w.u64(ino);
            });
            Ok(())
        });
        crate::fs::tmem::released(ino);
    }
}

/// Gives back the references whose time is up: from `txgd` every few seconds, so an idle
/// system keeps none for long.
pub fn linger_expire() {
    let mut out = alloc::vec::Vec::new();
    let now = crate::arch::pit::now_ns();
    x86_64::instructions::interrupts::without_interrupts(|| LINGER.lock().reap(now, &mut out));
    give_back(out);
}

/// Object `ino` was removed (or changed): its lingering reference goes back at the end of
/// the current system call (the file server is not called from inside its own client).
pub fn linger_drop(ino: u64) {
    let had = x86_64::instructions::interrupts::without_interrupts(|| LINGER.lock().map.remove(&ino).is_some());
    if had {
        LINGER_STATS[3].fetch_add(1, core::sync::atomic::Ordering::Relaxed);
        crate::fs::fd::after_close(alloc::boxed::Box::new(move || {
            let _ = with_server(|s| {
                s.take_window();
                let _ = s.request(FS_RELEASE, |w| {
                    w.u64(ino);
                });
                Ok(())
            });
            crate::fs::tmem::released(ino);
        }));
    }
}

/// Gives every lingering reference back (`linux pcache linger off`, and before a pool
/// commit: `sync`, shutdown, snapshots).
pub fn linger_flush() {
    let all: alloc::vec::Vec<u64> = x86_64::instructions::interrupts::without_interrupts(|| {
        let mut l = LINGER.lock();
        l.order.clear();
        core::mem::take(&mut l.map).into_keys().collect()
    });
    give_back(all);
}

/// Lingering stops for good and every lingering reference goes back (before the last commit
/// at shutdown: references put back in between would stay held through it).
pub fn linger_stop() {
    LINGER_ON.store(false, core::sync::atomic::Ordering::Release);
    linger_flush();
}

/// One line for `linux pcache stats`.
pub fn linger_summary() -> alloc::string::String {
    use core::sync::atomic::Ordering::Relaxed;
    alloc::format!(
        "open references linger {}: {} held, {} opens found one, given back {} by age, {} by number, {} removed objects",
        if LINGER_ON.load(Relaxed) { "on" } else { "off" },
        x86_64::instructions::interrupts::without_interrupts(|| LINGER.lock().map.len()),
        LINGER_STATS[0].load(Relaxed),
        LINGER_STATS[1].load(Relaxed),
        LINGER_STATS[2].load(Relaxed),
        LINGER_STATS[3].load(Relaxed)
    )
}
// wave22 22-C end

/// Open references to pool objects (descriptors, mappings, the page cache) beyond what
/// the file server was told: it hears of the first and the last ([`ZfsServer::open_ref`]).
/// wave24 24-O: object -> (references, its generation as the file server's answer to the
/// first said; 0: not known). While a reference is held the object cannot be freed, so its
/// number holds that generation: an open of another one is refused here.
static OPEN_REFS: spin::Mutex<alloc::collections::BTreeMap<u64, (u64, u64)>> = spin::Mutex::new(alloc::collections::BTreeMap::new());

// wave24 24-O begin: refused opens (docs/path-cache-design.md 9)
/// Opens refused because the object number holds another object than the opener's lookup
/// saw: by the kernel's own count (a reference held or lingering), by the file server.
pub static STALE_OPENS: [core::sync::atomic::AtomicU64; 2] = [const { core::sync::atomic::AtomicU64::new(0) }; 2];
// wave24 24-O end

/// Targets of symbolic links, so a path through one (Wine's `dosdevices/c:`, at every file
/// a Windows program opens) needs no request to the file server. A link's target never
/// changes; its object number is only reused after a name is removed, which forgets them
/// all with the lookups ([`forget_names`]).
static LINKS: spin::Mutex<alloc::collections::BTreeMap<u64, Vec<u8>>> = spin::Mutex::new(alloc::collections::BTreeMap::new());
/// Most targets kept (the cache starts over when full).
const LINKS_MAX: usize = 4096;

fn cached_link(ino: u64) -> Option<Vec<u8>> {
    x86_64::instructions::interrupts::without_interrupts(|| LINKS.lock().get(&ino).cloned())
}

/// Keeps the target of `ino` read by a request made at generation `gen` (unless a name
/// changed since).
fn cache_link(ino: u64, target: &[u8], gen: u64) {
    x86_64::instructions::interrupts::without_interrupts(|| {
        let mut c = LINKS.lock();
        if names_gen() != gen {
            return;
        }
        if c.len() >= LINKS_MAX {
            c.clear();
        }
        c.insert(ino, target.to_vec());
    })
}

/// Forgets every lookup's result (a name changed).
pub fn forget_names() {
    x86_64::instructions::interrupts::without_interrupts(|| {
        let mut c = NAMES.lock();
        NAMES_GEN.fetch_add(1, core::sync::atomic::Ordering::AcqRel);
        c.clear();
        SEARCH_DIRS.lock().clear();
        LINKS.lock().clear();
    });
}

/// The key of a lookup: its kind, numbers and bytes.
fn name_key(kind: u8, nums: &[u64], bytes: &[u8]) -> Vec<u8> {
    let mut k = Vec::with_capacity(1 + nums.len() * 8 + bytes.len());
    k.push(kind);
    for n in nums {
        k.extend_from_slice(&n.to_le_bytes());
    }
    k.extend_from_slice(bytes);
    k
}

/// Forgets the attributes of an object when dropped: at the end of a change to it, after
/// the request (a lookup racing with the change may have kept the old ones).
struct Changed(u64);

impl Drop for Changed {
    fn drop(&mut self) {
        forget_attr(self.0);
    }
}

impl ZfsServer {
    /// Sends request `op` with the parameters `params` writes; returns `(value, reply
    /// bytes)` and hands the operation's inotify events to the kernel's watchers.
    ///
    /// # Arguments
    /// * `op` - The operation identifier.
    /// * `params` - A closure that encodes parameters into the shared window.
    ///
    /// # Returns
    ///
    /// A tuple `(value, reply_len)` on success, or a negative errno error code on failure.
    /// Takes the server's window for this task until the client is done (no other task's
    /// request or reply can pass meanwhile).
    fn take_window(&mut self) {
        if self.window.is_none() {
            self.window = Some(service::hold_window(ENDPOINT_ZFS_SERVER));
        }
    }

    fn request(&mut self, op: u32, params: impl FnOnce(&mut Writer)) -> Result<(u64, usize), i64> {
        // The request and its reply pass through the server's window: this task's until
        // the client is done (or turns to a FUSE file system)
        self.take_window();
        let window = match service::window(ENDPOINT_ZFS_SERVER) {
            Some(w) => w,
            None => {
                crate::task::supervisor::revive(ENDPOINT_ZFS_SERVER);
                service::window(ENDPOINT_ZFS_SERVER).ok_or(EIO)?
            }
        };
        // args[0]: how many bytes the parameters take (the server copies only those)
        let len = {
            let mut w = Writer::new(&mut window[..EVENT_OFFSET]);
            params(&mut w);
            w.len()
        };
        let t0 = crate::compat::linux::prof::start();
        let reply = service::call(ENDPOINT_ZFS_SERVER, Message::with_args(op, [len as u64, 0, 0, 0]), TIMEOUT_TICKS).map_err(|_| EIO);
        crate::compat::linux::prof::fs_request(op, t0);
        let reply = reply?;
        if reply.label != FS_REPLY {
            return Err(EIO);
        }
        let events = reply.args[3] as usize;
        // (wave9 G6b-1: vfs-server's watches get the events of the kernel's requests too)
        // (wave9 G9-C: the kernel's own inotify instances and fanotify groups are gone)
        if events > 0 && crate::lx::notifyfwd::want_zfs() {
            let mut r = Reader::new(&window[EVENT_OFFSET..EVENT_OFFSET + EVENT_SPACE]);
            for _ in 0..events {
                let e = r.event();
                crate::lx::notifyfwd::zfs_event(e.ino, e.mask, e.cookie, &e.name);
            }
        }
        match reply.args[0] as i64 {
            e if e < 0 => Err(e),
            _ => Ok((reply.args[1], reply.args[2] as usize)),
        }
    }

    /// The reply data of the last request.
    ///
    /// # Arguments
    /// * `len` - Length in bytes of the reply to retrieve.
    ///
    /// # Returns
    ///
    /// A static byte slice referencing the reply window data.
    fn reply(&self, len: usize) -> &'static [u8] {
        service::window(ENDPOINT_ZFS_SERVER).map_or(&[][..], |w| &w[..len.min(EVENT_OFFSET)])
    }

    /// Root directory object ID of the pool.
    ///
    /// # Returns
    ///
    /// The object ID of the root directory.
    pub fn root_obj(&self) -> u64 {
        self.root
    }

    /// Looks up `name` in directory `dir`.
    ///
    /// # Arguments
    /// * `dir` - Object ID of the directory to search in.
    /// * `name` - The byte slice file/directory name to look up.
    ///
    /// # Returns
    ///
    /// The target object ID on success, or a negative errno error code on failure.
    pub fn lookup(&mut self, dir: u64, name: &[u8]) -> Result<u64, i64> {
        if fuse::is_fuse(dir) {
            self.window = None;
            return fuse::lookup(dir, name);
        }
        let key = name_key(0, &[dir], name);
        if let Some(f) = cached_name(&key) {
            return f.map(|f| f.0);
        }
        let gen = names_gen();
        let r = self.request(FS_LOOKUP, |w| {
            w.u64(dir);
            w.bytes(name);
        })
        .map(|r| (r.0, 0, None));
        cache_name(key, &r, gen);
        r.map(|f| f.0)
    }

    /// Resolves `path` inside `root` relative to `base` (symbolic links expanded), in one
    /// request.
    ///
    /// # Arguments
    /// * `root` - Root object ID boundary.
    /// * `base` - Starting directory object ID.
    /// * `path` - Path byte slice to resolve.
    /// * `follow_last` - Whether to resolve symbolic links on the final path component.
    ///
    /// # Returns
    ///
    /// The resolved object ID on success, or a negative errno error code on failure.
    pub fn resolve_in(&mut self, root: u64, base: u64, path: &[u8], follow_last: bool) -> Result<u64, i64> {
        self.resolve_in_dirs(root, base, path, follow_last).map(|r| r.0)
    }

    /// [`Self::resolve_in`], with the directories the walk went through that not everyone
    /// may search (all three `x` bits set): a Linux system call checks the caller's search
    /// permission on them.
    pub fn resolve_in_dirs(&mut self, root: u64, base: u64, path: &[u8], follow_last: bool) -> Result<(u64, Vec<u64>), i64> {
        if path.len() > 4096 {
            return Err(ENAMETOOLONG);
        }
        // Through the initial namespace's FUSE mounts (not checked: see resolve_mnt)
        if fuse::ns0_any() || fuse::is_fuse(base) || fuse::is_fuse(root) {
            let list = fuse::ns0_list();
            return self.resolve_mnt(root, fuse::ns0_mnt_of(root), base, fuse::ns0_mnt_of(base), path, follow_last, &list).map(|r| (r.0, Vec::new()));
        }
        let key = name_key(1, &[root, base, follow_last as u64], path);
        if let Some(f) = cached_name(&key) {
            return f.map(|f| (f.0, cached_search_dirs(&key)));
        }
        let gen = names_gen();
        let r = self.request(FS_RESOLVE, |w| {
            w.u64(root);
            w.u64(base);
            w.u64(follow_last as u64);
            w.bytes(path);
        });
        let r = r.map(|(ino, len)| {
            let mut dirs = Vec::new();
            if len > 0 {
                let mut rd = Reader::new(self.reply(len));
                let n = rd.u64().min(256);
                dirs = (0..n).map(|_| rd.u64()).collect();
            }
            (ino, dirs)
        });
        let found: Found = r.as_ref().map(|(ino, _)| (*ino, 0, None)).map_err(|e| *e);
        cache_name(key.clone(), &found, gen);
        if let Ok((_, dirs)) = &r {
            cache_search_dirs(key, dirs.clone(), gen);
        }
        r
    }

    /// Resolves `path` through a mount table (see [`FS_RESOLVE_MNT`]).
    ///
    /// # Arguments
    /// * `root`, `root_mnt` - Root directory and the mount (1-based, 0 = none) it lies in.
    /// * `base`, `base_mnt` - Starting directory and its mount.
    /// * `path` - Path byte slice.
    /// * `follow_last` - Whether to follow a symbolic link in the last component.
    /// * `mounts` - `(mountpoint, mounted root, parent mount)` per mount.
    ///
    /// # Returns
    ///
    /// The object ID and the mount it lies in, or a negative errno.
    #[allow(clippy::too_many_arguments)]
    pub fn resolve_mnt(
        &mut self,
        root: u64,
        root_mnt: usize,
        base: u64,
        base_mnt: usize,
        path: &[u8],
        follow_last: bool,
        mounts: &[(u64, u64, usize)],
    ) -> Result<(u64, usize), i64> {
        if path.len() > 4096 {
            return Err(ENAMETOOLONG);
        }
        if path.is_empty() {
            return Err(ENOENT);
        }
        // The file server walks the pool; a FUSE file system's part is walked here, and
        // the walk goes back and forth at mount points
        let follow = follow_last || path.ends_with(b"/");
        let (mut cur, mut mnt) = if path[0] == b'/' { (root, root_mnt) } else { (base, base_mnt) };
        let mut rest = path.to_vec();
        let mut links = 0u32;
        for _ in 0..64 {
            let stopped = if fuse::is_fuse(cur) {
                self.window = None;
                match fuse::walk(cur, mnt, &rest, follow, mounts, root, root_mnt, &mut links)? {
                    fuse::Walk::Done(i, m) => return self.trailing_dir(path, (i, m)),
                    fuse::Walk::Out(i, m, r) => (i, m, r),
                }
            } else {
                match self.resolve_mnt_raw(root, root_mnt, cur, mnt, &rest, follow, mounts)? {
                    (i, m, None) => return Ok((i, m)),
                    (i, m, Some(r)) => (i, m, r),
                }
            };
            (cur, mnt, rest) = stopped;
            if rest.is_empty() {
                return self.trailing_dir(path, (cur, mnt));
            }
        }
        Err(ELOOP)
    }

    /// `found`, or `ENOTDIR` if `path` ends with a slash and it is not a directory.
    fn trailing_dir(&mut self, path: &[u8], found: (u64, usize)) -> Result<(u64, usize), i64> {
        if path.ends_with(b"/") && !self.getattr(found.0)?.is_dir() {
            return Err(ENOTDIR);
        }
        Ok(found)
    }

    /// One [`FS_RESOLVE_MNT`] request: `(object, mount, None)`, or a FUSE mount's root, the
    /// mount and the rest of the path when the walk entered one.
    #[allow(clippy::too_many_arguments)]
    fn resolve_mnt_raw(
        &mut self,
        root: u64,
        root_mnt: usize,
        base: u64,
        base_mnt: usize,
        path: &[u8],
        follow_last: bool,
        mounts: &[(u64, u64, usize)],
    ) -> Result<(u64, usize, Option<Vec<u8>>), i64> {
        let mut nums = alloc::vec![root, root_mnt as u64, base, base_mnt as u64, follow_last as u64, mounts.len() as u64];
        for m in mounts {
            nums.extend_from_slice(&[m.0, m.1, m.2 as u64]);
        }
        let key = name_key(2, &nums, path);
        if let Some(f) = cached_name(&key) {
            return f;
        }
        let gen = names_gen();
        let r = self.resolve_mnt_request(root, root_mnt, base, base_mnt, path, follow_last, mounts);
        cache_name(key, &r, gen);
        r
    }

    /// The request of [`Self::resolve_mnt_raw`].
    #[allow(clippy::too_many_arguments)]
    fn resolve_mnt_request(
        &mut self,
        root: u64,
        root_mnt: usize,
        base: u64,
        base_mnt: usize,
        path: &[u8],
        follow_last: bool,
        mounts: &[(u64, u64, usize)],
    ) -> Result<(u64, usize, Option<Vec<u8>>), i64> {
        let (v, len) = self.request(FS_RESOLVE_MNT, |w| {
            w.u64(root);
            w.u64(root_mnt as u64);
            w.u64(base);
            w.u64(base_mnt as u64);
            w.u64(follow_last as u64);
            w.bytes(path);
            w.u64(mounts.len() as u64);
            for m in mounts {
                w.u64(m.0);
                w.u64(m.1);
                w.u64(m.2 as u64);
            }
        })?;
        let mnt = (v >> MNT_SHIFT) as usize;
        if len > 0 {
            let mut r = Reader::new(self.reply(len));
            let _ = r.u64();
            let rest = r.bytes().to_vec();
            let root = mounts.get(mnt.wrapping_sub(1)).map(|m| m.1).ok_or(EIO)?;
            return Ok((root, mnt, Some(rest)));
        }
        Ok((v & ((1u64 << MNT_SHIFT) - 1), mnt, None))
    }

    /// Attributes of `ino`.
    ///
    /// # Arguments
    /// * `ino` - Object ID / inode number.
    ///
    /// # Returns
    ///
    /// The object's [`Attr`] record on success, or a negative errno error code on failure.
    pub fn getattr(&mut self, ino: u64) -> Result<Attr, i64> {
        if fuse::is_fuse(ino) {
            self.window = None;
            return fuse::getattr(ino);
        }
        // wave9 GM: an in-memory tmpfs file shows its object's size, blocks and data times
        let mem = crate::fs::tmem::get(ino);
        if let Some(mut a) = cached_attr(ino) {
            if let Some(t) = &mem {
                t.overlay(&mut a);
            }
            return Ok(a);
        }
        let gen = attr_gen();
        let (_, len) = self.request(FS_GETATTR, |w| {
            w.u64(ino);
        })?;
        let mut a = Reader::new(self.reply(len)).attr();
        cache_attr(ino, a, gen);
        if let Some(t) = &mem {
            t.overlay(&mut a);
        }
        Ok(a)
    }

    /// Changes attributes of `ino`; returns the new ones.
    ///
    /// # Arguments
    /// * `ino` - Object ID / inode number.
    /// * `set` - Attributes to update.
    ///
    /// # Returns
    ///
    /// The updated [`Attr`] record on success, or a negative errno error code on failure.
    pub fn setattr(&mut self, ino: u64, mut set: SetAttr) -> Result<Attr, i64> {
        if fuse::is_fuse(ino) {
            self.window = None;
            // (wave17 GB, review 1: its inotify events)
            return fuse::setattr(ino, set).inspect(|a| fuse::set_changed(ino, &set, a));
        }
        // A truncation by a caller without CAP_FSETID drops the set-ID bits, as a write does
        if let (Some(_), None, Some(groups)) = (set.size, set.mode, if set.size.is_some() { kill_suid() } else { None }) {
            let a = self.getattr(ino)?;
            let m = super::zfs::fsproto::suid_killed(a.mode & 0o7777, a.gid, &groups);
            if m != a.mode & 0o7777 && a.mode & 0o170000 != 0o040000 {
                set.mode = Some(m);
            }
        }
        // wave9 GM begin: an in-memory tmpfs file: the size is its object's (the pool object
        // stays empty), data times set here become the file's again
        let mem = crate::fs::tmem::get(ino);
        let mut cut = None;
        if let Some(t) = &mem {
            cut = set.size.take();
            if set.mtime.is_some() {
                t.times_set();
            }
            if set.mode.is_none() && set.uid.is_none() && set.gid.is_none() && set.atime.is_none() && set.mtime.is_none() && !set.kill_suid {
                if let Some(size) = cut {
                    t.truncate(size)?;
                }
                return self.getattr(ino);
            }
        }
        // wave9 GM end
        let changed = Changed(ino);
        let (_, len) = self.request(FS_SETATTR, |w| {
            w.u64(ino);
            w.setattr(&set);
        })?;
        let mut a = Reader::new(self.reply(len)).attr();
        drop(changed);
        cache_attr(ino, a, attr_gen());
        if let Some(t) = &mem {
            // wave9 GM: the data is cut only once the pool's part of the call succeeded
            if let Some(size) = cut {
                t.truncate(size)?;
            }
            t.overlay(&mut a);
        }
        // The page cache: pages past a new size go
        if let Some(size) = set.size {
            crate::compat::linux::mm::cache_truncated(ino, size);
        }
        Ok(a)
    }

    /// Reads from `ino` at `offset` into `buf`; returns the bytes read.
    ///
    /// # Arguments
    /// * `ino` - Object ID to read from.
    /// * `offset` - Byte offset within the object.
    /// * `buf` - Destination buffer for read bytes.
    ///
    /// # Returns
    ///
    /// The number of bytes actually read on success, or a negative errno error code on failure.
    pub fn read(&mut self, ino: u64, offset: u64, buf: &mut [u8]) -> Result<usize, i64> {
        if fuse::is_fuse(ino) {
            self.window = None;
            return fuse::read(ino, offset, buf);
        }
        // wave9 GM: an in-memory tmpfs file
        if let Some(t) = crate::fs::tmem::get(ino) {
            return Ok(t.read(offset, buf));
        }
        let mut done = 0;
        while done < buf.len() {
            let want = (buf.len() - done).min(MAX_IO);
            let (n, _) = self.request(FS_READ, |w| {
                w.u64(ino);
                w.u64(offset + done as u64);
                w.u64(want as u64);
            })?;
            let n = n as usize;
            buf[done..done + n].copy_from_slice(self.reply(n));
            done += n;
            if n < want {
                break;
            }
        }
        Ok(done)
    }

    /// Writes `data` to `ino` at `offset`; returns the bytes written.
    ///
    /// # Arguments
    /// * `ino` - Object ID to write to.
    /// * `offset` - Byte offset within the object.
    /// * `data` - Byte slice to write.
    ///
    /// # Returns
    ///
    /// The number of bytes actually written on success, or a negative errno error code on failure.
    pub fn write(&mut self, ino: u64, offset: u64, data: &[u8]) -> Result<usize, i64> {
        if fuse::is_fuse(ino) {
            self.window = None;
            // (wave17 GB, review 1: IN_MODIFY)
            return fuse::write(ino, offset, data).inspect(|&n| if n > 0 { fuse::changed(ino, 0x2) });
        }
        // wave9 GM: an in-memory tmpfs file (vfs-server asks the kernel for its size and
        // times, so no change note)
        if let Some(t) = crate::fs::tmem::get(ino) {
            // A writer without CAP_FSETID drops the set-ID bits, as on the pool path
            if let Some(groups) = kill_suid() {
                let a = self.getattr(ino)?;
                if a.mode & 0o6000 != 0 {
                    let m = super::zfs::fsproto::suid_killed(a.mode & 0o7777, a.gid, &groups);
                    if m != a.mode & 0o7777 {
                        self.setattr(ino, SetAttr { mode: Some(m), ..Default::default() })?;
                    }
                }
            }
            return t.write(Some(offset), data);
        }
        let _changed = Changed(ino);
        let mut done = 0;
        let mut failed = None;
        let mut held_ms = 0u64; // w30-n review 1
        // w30-n review 2: after a wait for the hold, the caller's buffer is copied chunk by
        // chunk with the user-copy routine (a buffer another thread unmapped meanwhile is
        // EFAULT, not a kernel-mode fault that kills the task holding the server's window),
        // and each chunk goes to the page cache at once; `cached`: the bytes already there
        // (review 3: the user range as the memory layout says: on the late higher-half path
        // the kernel's heap sits at its low identity address, in a GiB slot the kernel keeps)
        let user_buf = !data.is_empty() && crate::memory::vm::is_user_range(data.as_ptr() as u64, data.len() as u64);
        let mut cached = 0usize;
        let mut copy: alloc::vec::Vec<u8> = alloc::vec::Vec::new();
        let killed = || crate::compat::linux::proc::fatal_signal_pending();
        while done < data.len() || data.is_empty() {
            let mut chunk = &data[done..(done + MAX_IO).min(data.len())];
            if held_ms > 0 && user_buf {
                copy.resize(chunk.len(), 0);
                if let Err(e) = crate::lx::copy::read_user(chunk.as_ptr() as u64, &mut copy) {
                    failed = Some(e);
                    break;
                }
                chunk = &copy[..];
            }
            let kill = kill_suid();
            let sent = self.request(FS_WRITE, |w| {
                w.u64(ino);
                w.u64(offset + done as u64);
                w.bytes(chunk);
                // Set-ID bits go for a writer without CAP_FSETID: its groups decide set-group-ID
                w.u64(kill.is_some() as u64);
                if let Some(g) = &kill {
                    w.u64(g.len().min(64) as u64);
                    for &x in g.iter().take(64) {
                        w.u64(x as u64);
                    }
                }
            });
            let n = match sent {
                Ok((n, _)) => n,
                // w30-n review 1: the pool is held by a sleep and its dirty data at the cap:
                // the write waits for the release, the window given back meanwhile (the
                // sleep path's release goes through it)
                // (review 2: not for a killed task: EINTR, or the part written, as a write
                // a signal ends)
                Err(-11) if held_ms < (SLEEP_HOLD_MAX_S + 10) * 1000 && !killed() => {
                    if held_ms == 0 && user_buf {
                        // (what was written so far, while the buffer is as it was)
                        crate::compat::linux::mm::cache_written(ino, offset, &data[..done]);
                        cached = done;
                    }
                    self.window = None;
                    crate::task::sleep_ms(20);
                    held_ms += 20;
                    continue;
                }
                Err(-11) => {
                    // (the guard above found it killed, or waited its limit)
                    failed = Some(if held_ms < (SLEEP_HOLD_MAX_S + 10) * 1000 { -4 } else { -11 });
                    break;
                }
                Err(e) => {
                    failed = Some(e);
                    break;
                }
            };
            if held_ms > 0 && user_buf {
                crate::compat::linux::mm::cache_written(ino, offset + done as u64, &chunk[..(n as usize).min(chunk.len())]);
                cached = done + (n as usize).min(chunk.len());
            }
            done += n as usize;
            if (n as usize) < chunk.len() || data.is_empty() {
                break;
            }
        }
        // The page cache takes what reached the file, even when a later part failed
        // (w30-n review 2: after a wait, the copied chunks went there one by one)
        if cached == 0 {
            crate::compat::linux::mm::cache_written(ino, offset, &data[..done]);
        }
        match failed {
            Some(e) if done == 0 => Err(e),
            _ => Ok(done),
        }
    }

    /// Creates regular file `name` in `dir`.
    ///
    /// # Arguments
    /// * `dir` - Parent directory object ID.
    /// * `name` - Name of the new file.
    /// * `perm` - File permissions and mode bits.
    /// * `uid` - Owner user ID.
    /// * `gid` - Owner group ID.
    ///
    /// # Returns
    ///
    /// The newly created object ID on success, or a negative errno error code on failure.
    pub fn create(&mut self, dir: u64, name: &[u8], perm: u32, uid: u32, gid: u32) -> Result<u64, i64> {
        if fuse::is_fuse(dir) {
            self.window = None;
            return fuse::create(dir, name, perm);
        }
        let r = self.request(FS_CREATE, |w| {
            w.u64(dir);
            w.bytes(name);
            w.u64(perm as u64);
            w.u64(uid as u64);
            w.u64(gid as u64);
        })
        .map(|r| {
            forget_attr(r.0);
            r.0
        });
        forget_attr(dir);
        forget_names();
        r
    }

    /// Creates a device node, FIFO or socket `name` in `dir`.
    ///
    /// # Arguments
    /// * `dir` - Parent directory object ID.
    /// * `name` - Name of the special file.
    /// * `mode` - File type and permission bits.
    /// * `rdev` - Device major/minor ID if device node.
    /// * `uid` - Owner user ID.
    /// * `gid` - Owner group ID.
    ///
    /// # Returns
    ///
    /// The newly created object ID on success, or a negative errno error code on failure.
    pub fn mknod(&mut self, dir: u64, name: &[u8], mode: u32, rdev: u64, uid: u32, gid: u32) -> Result<u64, i64> {
        if fuse::is_fuse(dir) {
            self.window = None;
            return fuse::mknod(dir, name, mode, rdev);
        }
        let r = self.request(FS_MKNOD, |w| {
            w.u64(dir);
            w.bytes(name);
            w.u64(mode as u64);
            w.u64(rdev);
            w.u64(uid as u64);
            w.u64(gid as u64);
        })
        .map(|r| {
            forget_attr(r.0);
            r.0
        });
        forget_attr(dir);
        forget_names();
        r
    }

    /// Creates directory `name` in `dir`.
    ///
    /// # Arguments
    /// * `dir` - Parent directory object ID.
    /// * `name` - Name of the new directory.
    /// * `perm` - Directory permission bits.
    /// * `uid` - Owner user ID.
    /// * `gid` - Owner group ID.
    ///
    /// # Returns
    ///
    /// The newly created directory object ID on success, or a negative errno error code on failure.
    pub fn mkdir(&mut self, dir: u64, name: &[u8], perm: u32, uid: u32, gid: u32) -> Result<u64, i64> {
        if fuse::is_fuse(dir) {
            self.window = None;
            return fuse::mkdir(dir, name, perm);
        }
        let r = self.request(FS_MKDIR, |w| {
            w.u64(dir);
            w.bytes(name);
            w.u64(perm as u64);
            w.u64(uid as u64);
            w.u64(gid as u64);
        })
        .map(|r| {
            forget_attr(r.0);
            r.0
        });
        forget_attr(dir);
        forget_names();
        r
    }

    /// Creates symbolic link `name` in `dir` pointing at `target`.
    ///
    /// # Arguments
    /// * `dir` - Parent directory object ID.
    /// * `name` - Name of the symbolic link.
    /// * `target` - Target path the symlink points to.
    /// * `uid` - Owner user ID.
    /// * `gid` - Owner group ID.
    ///
    /// # Returns
    ///
    /// The newly created symlink object ID on success, or a negative errno error code on failure.
    pub fn symlink(&mut self, dir: u64, name: &[u8], target: &[u8], uid: u32, gid: u32) -> Result<u64, i64> {
        if fuse::is_fuse(dir) {
            self.window = None;
            return fuse::symlink(dir, name, target);
        }
        let r = self.request(FS_SYMLINK, |w| {
            w.u64(dir);
            w.bytes(name);
            w.bytes(target);
            w.u64(uid as u64);
            w.u64(gid as u64);
        })
        .map(|r| {
            forget_attr(r.0);
            r.0
        });
        forget_attr(dir);
        forget_names();
        r
    }

    /// Extended attribute `name` of `ino`.
    pub fn getxattr(&mut self, ino: u64, name: &[u8]) -> Result<Vec<u8>, i64> {
        if fuse::is_fuse(ino) {
            self.window = None;
            return fuse::getxattr(ino, name);
        }
        let (_, got) = self.request(FS_GETXATTR, |w| {
            w.u64(ino);
            w.bytes(name);
        })?;
        Ok(self.reply(got).to_vec())
    }

    /// Sets extended attribute `name` of `ino` (`flags`: `XATTR_CREATE`, `XATTR_REPLACE`).
    pub fn setxattr(&mut self, ino: u64, name: &[u8], value: &[u8], flags: u32) -> Result<(), i64> {
        if fuse::is_fuse(ino) {
            self.window = None;
            return fuse::setxattr(ino, name, value, flags);
        }
        let _changed = Changed(ino);
        self.request(FS_SETXATTR, |w| {
            w.u64(ino);
            w.bytes(name);
            w.bytes(value);
            w.u64(flags as u64);
        })
        .map(|_| ())
    }

    /// `ino`'s extended attribute names, each NUL-terminated.
    pub fn listxattr(&mut self, ino: u64) -> Result<Vec<u8>, i64> {
        if fuse::is_fuse(ino) {
            self.window = None;
            return fuse::listxattr(ino);
        }
        let (_, got) = self.request(FS_LISTXATTR, |w| {
            w.u64(ino);
        })?;
        Ok(self.reply(got).to_vec())
    }

    /// Removes extended attribute `name` of `ino`.
    pub fn removexattr(&mut self, ino: u64, name: &[u8]) -> Result<(), i64> {
        if fuse::is_fuse(ino) {
            self.window = None;
            return fuse::removexattr(ino, name);
        }
        let _changed = Changed(ino);
        self.request(FS_REMOVEXATTR, |w| {
            w.u64(ino);
            w.bytes(name);
        })
        .map(|_| ())
    }

    /// Target of symbolic link `ino`.
    ///
    /// # Arguments
    /// * `ino` - Object ID of the symbolic link.
    ///
    /// # Returns
    ///
    /// A byte vector of the target path on success, or a negative errno error code on failure.
    pub fn readlink(&mut self, ino: u64) -> Result<Vec<u8>, i64> {
        if fuse::is_fuse(ino) {
            self.window = None;
            return fuse::readlink(ino);
        }
        if let Some(t) = cached_link(ino) {
            return Ok(t);
        }
        let gen = names_gen();
        let (n, _) = self.request(FS_READLINK, |w| {
            w.u64(ino);
        })?;
        let target = self.reply(n as usize).to_vec();
        cache_link(ino, &target, gen);
        Ok(target)
    }

    /// Adds hard link `name` in `dir` to `ino`.
    ///
    /// # Arguments
    /// * `ino` - Target object ID to link to.
    /// * `dir` - Directory object ID where the new link will reside.
    /// * `name` - Name of the new link.
    ///
    /// # Returns
    ///
    /// `Ok(())` on success, or a negative errno error code on failure.
    pub fn link(&mut self, ino: u64, dir: u64, name: &[u8]) -> Result<(), i64> {
        if fuse::is_fuse(ino) || fuse::is_fuse(dir) {
            self.window = None;
            return fuse::link(ino, dir, name);
        }
        // wave9 GM: a /dev/shm file's data cannot follow a name elsewhere
        if !crate::fs::tmem::may_move(ino, dir) {
            return Err(-18); // EXDEV
        }
        let r = self.request(FS_LINK, |w| {
            w.u64(ino);
            w.u64(dir);
            w.bytes(name);
        })
        .map(|_| ());
        forget_all_attrs();
        forget_names();
        // wave7 G7-2: the file service forgets exactly these (link counts, the directory)
        crate::lx::fileh::kernel_changed(ino);
        crate::lx::fileh::kernel_changed(dir);
        r
    }

    /// Removes `name` (not a directory) from `dir`.
    ///
    /// # Arguments
    /// * `dir` - Parent directory object ID.
    /// * `name` - Name of the entry to unlink.
    ///
    /// # Returns
    ///
    /// `Ok(())` on success, or a negative errno error code on failure.
    pub fn unlink(&mut self, dir: u64, name: &[u8]) -> Result<(), i64> {
        if fuse::is_fuse(dir) {
            self.window = None;
            return fuse::unlink(dir, name);
        }
        let gone = self.lookup(dir, name).ok();
        let r = self.request(FS_UNLINK, |w| {
            w.u64(dir);
            w.bytes(name);
        })
        .map(|_| ());
        forget_all_attrs();
        forget_names();
        // wave7 G7-2
        crate::lx::fileh::kernel_changed(dir);
        if let Some(g) = gone {
            crate::lx::fileh::kernel_changed(g);
        }
        // The page cache no longer keeps the file (and its space) alive
        if let (Ok(()), Some(ino)) = (&r, gone) {
            crate::compat::linux::mm::cache_forget(ino);
            self.tmem_unlinked(ino); // wave9 GM
        }
        r
    }

    // wave9 GM begin
    /// An in-memory tmpfs file lost a name: it goes when it has none left and is not open
    /// (else at its last close).
    fn tmem_unlinked(&mut self, ino: u64) {
        if crate::fs::tmem::get(ino).is_none() {
            return;
        }
        let linked = matches!(self.getattr(ino), Ok(a) if a.nlink > 0);
        let open = x86_64::instructions::interrupts::without_interrupts(|| OPEN_REFS.lock().contains_key(&ino));
        crate::fs::tmem::unlinked(ino, linked, open);
    }
    // wave9 GM end

    /// Removes empty directory `name` from `dir`.
    ///
    /// # Arguments
    /// * `dir` - Parent directory object ID.
    /// * `name` - Name of the empty directory to remove.
    ///
    /// # Returns
    ///
    /// `Ok(())` on success, or a negative errno error code on failure.
    pub fn rmdir(&mut self, dir: u64, name: &[u8]) -> Result<(), i64> {
        if fuse::is_fuse(dir) {
            self.window = None;
            return fuse::rmdir(dir, name);
        }
        let gone = self.lookup(dir, name).ok();
        let r = self.request(FS_RMDIR, |w| {
            w.u64(dir);
            w.bytes(name);
        })
        .map(|_| ());
        forget_all_attrs();
        forget_names();
        // wave7 G7-2
        crate::lx::fileh::kernel_changed(dir);
        if let Some(g) = gone {
            crate::lx::fileh::kernel_changed(g);
        }
        r
    }

    /// Renames `sdir/sname` to `ddir/dname`.
    ///
    /// # Arguments
    /// * `sdir` - Source parent directory object ID.
    /// * `sname` - Source entry name.
    /// * `ddir` - Destination parent directory object ID.
    /// * `dname` - Destination entry name.
    ///
    /// # Returns
    ///
    /// `Ok(())` on success, or a negative errno error code on failure.
    pub fn rename(&mut self, sdir: u64, sname: &[u8], ddir: u64, dname: &[u8]) -> Result<(), i64> {
        if fuse::is_fuse(sdir) || fuse::is_fuse(ddir) {
            self.window = None;
            return fuse::rename(sdir, sname, ddir, dname);
        }
        // A file the rename replaces
        let replaced = self.lookup(ddir, dname).ok();
        let moved = self.lookup(sdir, sname).ok();
        // wave9 GM: a /dev/shm file's data cannot follow a name elsewhere
        if moved.is_some_and(|m| !crate::fs::tmem::may_move(m, ddir)) {
            return Err(-18); // EXDEV
        }
        let r = self.request(FS_RENAME, |w| {
            w.u64(sdir);
            w.bytes(sname);
            w.u64(ddir);
            w.bytes(dname);
        })
        .map(|_| ());
        forget_all_attrs();
        forget_names();
        // wave7 G7-2
        for i in [Some(sdir), Some(ddir), replaced, moved].into_iter().flatten() {
            crate::lx::fileh::kernel_changed(i);
        }
        if let (Ok(()), Some(ino)) = (&r, replaced) {
            crate::compat::linux::mm::cache_forget(ino);
            if Some(ino) != moved {
                self.tmem_unlinked(ino); // wave9 GM
            }
        }
        r
    }

    /// Up to `max` entries of `dir` from `cookie` on.
    ///
    /// # Arguments
    /// * `dir` - Directory object ID.
    /// * `cookie` - Pagination cookie to continue listing from.
    /// * `max` - Maximum number of entries to read.
    ///
    /// # Returns
    ///
    /// A vector of [`ReaddirEntry`] items on success, or a negative errno error code on failure.
    pub fn readdir(&mut self, dir: u64, cookie: u64, max: usize) -> Result<Vec<ReaddirEntry>, i64> {
        if fuse::is_fuse(dir) {
            self.window = None;
            return fuse::readdir(dir, cookie, max);
        }
        let (count, len) = self.request(FS_READDIR, |w| {
            w.u64(dir);
            w.u64(cookie);
            w.u64(max as u64);
        })?;
        let mut r = Reader::new(self.reply(len));
        Ok((0..count).map(|_| r.entry()).collect())
    }

    // wave23 23-D begin: readdir-plus
    /// Up to `max` entries of `dir` from `cookie` on whose `linux_dirent64` records take at
    /// most `budget` bytes (the first one always comes), with each entry's attributes and
    /// inline link targets as `flags` asks ([`fsproto::FS_READDIR_PLUS`]). `Err(-ENOSYS)`:
    /// a zfs-server without it.
    pub fn readdir_plus(&mut self, dir: u64, cookie: u64, max: usize, budget: usize, flags: u64) -> Result<Vec<fsproto::PlusEntry>, i64> {
        // (review 1: not the server's "no such request", which turns readdir-plus off)
        if fuse::is_fuse(dir) {
            return Err(fsproto::PLUS_NOT_HERE);
        }
        let (count, len) = self.request(fsproto::FS_READDIR_PLUS, |w| {
            w.u64(dir);
            w.u64(cookie);
            w.u64(max as u64);
            w.u64(budget as u64);
            w.u64(flags);
        })?;
        // (review 1: no more entries than the reply can hold, whatever the count says)
        let len = len.min(EVENT_OFFSET);
        let count = count.min((len / fsproto::plus_entry_len(0, false, None)) as u64);
        let mut r = Reader::new(self.reply(len));
        Ok((0..count).map(|_| r.plus_entry()).collect())
    }
    // wave23 23-D end

    /// `(total blocks, free blocks, inodes in use)` (zeros if the server is unavailable).
    ///
    /// # Returns
    ///
    /// A `(total_blocks, free_blocks, inodes_in_use)` tuple.
    pub fn statfs(&mut self) -> (u64, u64, u64) {
        match self.request(FS_STATFS, |_| {}) {
            Ok((_, len)) => {
                let mut r = Reader::new(self.reply(len));
                (r.u64(), r.u64(), r.u64())
            }
            Err(_) => (0, 0, 0),
        }
    }

    /// A descriptor opened `ino` (an unlinked inode lives until its last close).
    ///
    /// # Arguments
    /// * `ino` - Inode object ID being opened.
    pub fn open_ref(&mut self, ino: u64) {
        let _ = self.open_ref_gen(ino, 0);
    }

    /// [`Self::open_ref`] for an opener whose lookup saw generation `want` (wave24 24-O; 0:
    /// no check): `ESTALE`, and no reference, when the object number now holds another
    /// object (the file was removed and its number given to a new one between the lookup
    /// and this open). Checked here while a reference is held or lingering (its generation
    /// is known and cannot change), else by the file server with the first reference. Other
    /// failures of the request keep the reference counted, as before.
    pub fn open_ref_gen(&mut self, ino: u64, want: u64) -> Result<(), i64> {
        if fuse::is_fuse(ino) {
            self.window = None;
            fuse::open_ref(ino);
            return Ok(());
        }
        // Only the first reference is the server's business (it keeps an unlinked object
        // until the last goes): the kernel counts the others. The window is taken first, so
        // the count and the request change together for every task (each open and close
        // was a request: ~15,000 for a Wine start; the page cache keeps a reference on
        // each file it holds, so reopening those costs nothing)
        self.take_window();
        // wave22 22-C: a reference still lingering from its last close is the server's
        // already. The count and the lingering table change under the count's lock together
        // (review: a last close and an open racing on two CPUs lost a release otherwise); the
        // references whose time is up go back here too.
        let now = crate::arch::pit::now_ns();
        let mut expired = alloc::vec::Vec::new();
        // (wave24 24-O: `Err(())`: refused by the generation known here; `Ok(None)`: counted;
        // `Ok(Some(have))`: the first reference, from the server, which checks `want`, or
        // from the lingering one of generation `have`)
        let step = x86_64::instructions::interrupts::without_interrupts(|| {
            let mut c = OPEN_REFS.lock();
            let mut l = LINGER.lock();
            let known = match c.get(&ino) {
                Some(&(n, g)) if n > 0 => Some(g),
                _ => l.gen_of(ino),
            };
            if known.is_some_and(|g| g != 0 && !fsproto::gen_ok(g, want)) {
                return Err(());
            }
            let e = c.entry(ino).or_insert((0, 0));
            e.0 += 1;
            let step = if e.0 == 1 {
                match l.take(ino) {
                    Some(g) => {
                        e.1 = g;
                        Ok(None)
                    }
                    None => Ok(Some(0)),
                }
            } else {
                Ok(None)
            };
            l.reap(now, &mut expired);
            step
        });
        let r = match step {
            Err(()) => {
                STALE_OPENS[0].fetch_add(1, core::sync::atomic::Ordering::Relaxed);
                Err(ESTALE)
            }
            Ok(None) => Ok(()),
            Ok(Some(_)) => {
                let r = self.request(FS_OPEN_REF, |w| {
                    w.u64(ino);
                    w.u64(fsproto::gen_word(want));
                });
                // (the window is held from before the count changed to here: no other
                // reference of this object came or went meanwhile)
                x86_64::instructions::interrupts::without_interrupts(|| {
                    let mut c = OPEN_REFS.lock();
                    match r {
                        Err(ESTALE) => {
                            if let Some(e) = c.get_mut(&ino) {
                                e.0 -= 1;
                                if e.0 == 0 {
                                    c.remove(&ino);
                                }
                            }
                        }
                        Ok((g, _)) => {
                            if let Some(e) = c.get_mut(&ino) {
                                e.1 = g;
                            }
                        }
                        Err(_) => {}
                    }
                });
                match r {
                    Err(ESTALE) => {
                        STALE_OPENS[1].fetch_add(1, core::sync::atomic::Ordering::Relaxed);
                        Err(ESTALE)
                    }
                    _ => Ok(()),
                }
            }
        };
        self.give_back_here(expired);
        r
    }

    /// A descriptor on `ino` was closed.
    ///
    /// # Arguments
    /// * `ino` - Inode object ID being released.
    pub fn release(&mut self, ino: u64) {
        if fuse::is_fuse(ino) {
            self.window = None;
            return fuse::release(ino);
        }
        self.take_window();
        // wave22 22-C: the reference lingers (an open again soon asks nothing); the oldest or
        // expired ones go. Under the count's lock, as in `open_ref`.
        let linger = may_linger(ino);
        let now = crate::arch::pit::now_ns();
        let mut gone = alloc::vec::Vec::new();
        x86_64::instructions::interrupts::without_interrupts(|| {
            let mut c = OPEN_REFS.lock();
            let mut gen = 0;
            let last = match c.get_mut(&ino) {
                Some(e) if e.0 > 1 => {
                    e.0 -= 1;
                    false
                }
                Some(e) => {
                    gen = e.1;
                    c.remove(&ino);
                    true
                }
                // Not counted here (cannot happen): the server's count decides
                None => true,
            };
            let mut l = LINGER.lock();
            if last {
                // (a reference already lingering, an uncounted release: the server's count
                // decides, so this one goes)
                if linger && !l.map.contains_key(&ino) {
                    l.put(ino, now, gen);
                } else {
                    gone.push(ino);
                }
            }
            l.reap(now, &mut gone);
        });
        self.give_back_here(gone);
    }

    /// Gives references `inos` back through this client (its window is held).
    fn give_back_here(&mut self, inos: alloc::vec::Vec<u64>) {
        for ino in inos {
            let _ = self.request(FS_RELEASE, |w| {
                w.u64(ino);
            });
            crate::fs::tmem::released(ino); // wave9 GM
        }
    }

    /// Reports inotify event `mask` for `ino` (and its directory).
    ///
    /// # Arguments
    /// * `ino` - Inode object ID.
    /// * `mask` - Inotify event bitmask.
    pub fn notify_file(&mut self, ino: u64, mask: u32) {
        if fuse::is_fuse(ino) {
            self.window = None;
            fuse::changed(ino, mask); // wave17 GB (review 1): IN_CLOSE_WRITE
            return;
        }
        let _ = self.request(FS_NOTIFY, |w| {
            w.u64(ino);
            w.u64(mask as u64);
        });
    }

    /// Commits the open transaction group; returns its number.
    ///
    /// # Returns
    ///
    /// The transaction group number committed on success, or a negative errno error code on failure.
    pub fn sync(&mut self) -> Result<u64, i64> {
        self.request(FS_SYNC, |_| {}).map(|r| r.0)
    }

    /// w30-n: the sleep path's commit, then no pool write until [`ZfsServer::sleep_release`]
    /// (`FS_SLEEP_HOLD`); returns the committed transaction group.
    pub fn sleep_hold(&mut self) -> Result<u64, i64> {
        self.request(FS_SLEEP_HOLD, |_| {}).map(|r| r.0)
    }

    /// w30-n: the end of [`ZfsServer::sleep_hold`] (`FS_SLEEP_RELEASE`): what changed meanwhile is
    /// committed.
    pub fn sleep_release(&mut self) -> Result<u64, i64> {
        self.request(FS_SLEEP_RELEASE, |_| {}).map(|r| r.0)
    }

    /// Commits if there are uncommitted changes; returns whether it did.
    ///
    /// # Returns
    ///
    /// `Ok(true)` if changes were synced, `Ok(false)` if not dirty, or a negative errno error code on failure.
    pub fn sync_if_dirty(&mut self) -> Result<bool, i64> {
        self.request(FS_SYNC_IF_DIRTY, |_| {}).map(|r| r.0 != 0)
    }

    /// Snapshots dataset `dataset_index` as `snap_name`; returns its transaction group.
    ///
    /// # Arguments
    /// * `dataset_index` - Index of the dataset to snapshot.
    /// * `snap_name` - Name for the created snapshot.
    ///
    /// # Returns
    ///
    /// The transaction group number of the snapshot on success, or a negative errno error code on failure.
    pub fn snapshot(&mut self, dataset_index: usize, snap_name: &str) -> Result<u64, i64> {
        let r = self.request(FS_SNAPSHOT, |w| {
            w.u64(dataset_index as u64);
            w.bytes(snap_name.as_bytes());
        })
        .map(|r| r.0);
        forget_names();
        crate::lx::fileh::kernel_changed(0); // wave7 G7-2
        r
    }

    /// `(total bytes, allocated bytes, free bytes, committed txg, open txg)`.
    ///
    /// # Returns
    ///
    /// A tuple `(total_bytes, allocated_bytes, free_bytes, committed_txg, open_txg)` on success, or an errno code on failure.
    pub fn pool_status(&mut self) -> Result<(u64, u64, u64, u64, u64), i64> {
        let (_, len) = self.request(FS_POOL_STATUS, |_| {})?;
        let mut r = Reader::new(self.reply(len));
        Ok((r.u64(), r.u64(), r.u64(), r.u64(), r.u64()))
    }

    /// `(birth txg, has blocks, checksum of its first block pointer)` of object `ino`.
    ///
    /// # Arguments
    /// * `ino` - Inode object ID.
    ///
    /// # Returns
    ///
    /// A tuple `(birth_txg, has_blocks, checksum_words)` on success, or an errno code on failure.
    pub fn object_info(&mut self, ino: u64) -> Result<(u64, bool, [u64; 4]), i64> {
        let (_, len) = self.request(FS_OBJECT_INFO, |w| {
            w.u64(ino);
        })?;
        let mut r = Reader::new(self.reply(len));
        Ok((r.u64(), r.u64() != 0, [r.u64(), r.u64(), r.u64(), r.u64()]))
    }

    /// Datasets and snapshots: `(name, mount point, txg, is snapshot)`.
    ///
    /// # Returns
    ///
    /// A vector of dataset/snapshot tuples `(name, mount_point, txg, is_snapshot)` on success, or an errno code on failure.
    pub fn datasets(&mut self) -> Result<Vec<(alloc::string::String, alloc::string::String, u64, bool)>, i64> {
        let (count, len) = self.request(FS_DATASETS, |_| {})?;
        let mut r = Reader::new(self.reply(len));
        Ok((0..count)
            .map(|_| {
                let name = alloc::string::String::from_utf8_lossy(r.bytes()).into_owned();
                let mount = alloc::string::String::from_utf8_lossy(r.bytes()).into_owned();
                (name, mount, r.u64(), r.u64() != 0)
            })
            .collect())
    }

    /// Runs the server's self test, block verification, or tree check (`zfs` command);
    /// output appears on the console.
    ///
    /// # Arguments
    /// * `op` - Diagnostic operation opcode.
    /// * `path` - Target dataset or object path string.
    /// * `repair` - Whether to attempt repair during check.
    ///
    /// # Returns
    ///
    /// `Ok(())` on success, or a negative errno error code on failure.
    pub fn diagnostic(&mut self, op: u32, path: &str, repair: bool) -> Result<(), i64> {
        let r = self.request(op, |w| {
            w.bytes(path.as_bytes());
            w.u64(repair as u64);
        })
        .map(|_| ());
        forget_all_attrs();
        forget_names();
        crate::lx::fileh::kernel_changed(0); // wave7 G7-2
        r
    }
}
