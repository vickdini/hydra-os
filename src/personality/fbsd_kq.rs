//! # FreeBSD personality: `kqueue`, `kqueuex`, `kevent` (wave 12, Group FN)
//!
//! Design 3.4: kqueue is a second encoding of the readiness engine epoll uses, not a new
//! engine. A kqueue descriptor holds a [`Kqueue`]: the knotes ([`KqCore`], the pure rules in
//! [`super::fbsd_fnx`]) and a wait queue for changes. `kevent` applies the change list, then
//! collects events exactly as `epoll_wait` does: the watched descriptors' readiness
//! (`FdTable::readiness`, the server objects' readiness words) and their wait queues
//! (`FdTable::add_wait_queues_for`) in one [`WaitSet`], plus the kqueue's own sources:
//!
//! | Filter | Source |
//! |---|---|
//! | `EVFILT_READ`/`WRITE` | the descriptor's readiness; `data` = bytes readable (`FIONREAD` on a server object, the pipe's count, `size - offset` for a file), writable room; `EV_EOF` on hang-up; `EV_CLEAR` by the readiness word's edge count |
//! | `EVFILT_TIMER` | a deadline in the wait (`NOTE_SECONDS/MSECONDS/USECONDS/NSECONDS`, `NOTE_ABSTIME`) |
//! | `EVFILT_SIGNAL` | a per-process count of signals posted ([`count_signal`], called where the kernel posts signals; ignored ones count too) |
//! | `EVFILT_USER` | `NOTE_TRIGGER` and the `NOTE_FF*` flags |
//! | `EVFILT_PROC` | `NOTE_EXIT` with the wait status, from the process table and [`on_exit`]; `NOTE_FORK`/`NOTE_EXEC` from [`on_fork`]/[`on_exec`], `NOTE_TRACK` adds a knote per child (`NOTE_CHILD`); woken by exits, forks and execs (wave13 FC) |
//! | `EVFILT_VNODE` | the file's size, mtime, link count and ctime (`NOTE_WRITE`, `EXTEND`, `ATTRIB`, `LINK`, `DELETE`), plus vfs-server's inotify notices (`NOTE_RENAME`, a directory's `NOTE_LINK`), which also wake the waiter (wave13 FC, [`VnWatch`]); looked at again every [`POLL_NS`] only where no notice can come |
//!
//! A kqueue is not inherited across `fork` (`FdTable::fork_copy` drops it in the child, see
//! [`is_kqueue`]). Linux's epoll is untouched: none of this runs for a Linux process.

use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::sync::{Arc, Weak};
use alloc::vec::Vec;
use core::sync::atomic::{AtomicUsize, Ordering};
use spin::Mutex;

use super::fbsd_fnx::{error_event, ev, filt, fd_filter, inotify_batch, parse_inotify, Kevent, KqCore, Probe, ProcEv, Target, KEVENT_SIZE};
use crate::compat::linux::chardev::CharDevice;
use crate::compat::linux::vfs::{copy_in, copy_out};
use crate::fs::FileDescriptor;
use crate::task::wait::{QueueRef, WaitQueue, WaitSet};

const EBADF: i64 = -9;
const EFAULT: i64 = -14;
const EINVAL: i64 = -22;
const EMFILE: i64 = -24;
/// A signal ends a waiting `kevent` with `EINTR`, never a restart (FreeBSD's kqueue_scan
/// turns ERESTART into EINTR: the change list must not be applied twice).
const EINTR: i64 = -4;

/// How often knotes without a wakeup of their own (files, vnodes, processes) are looked at
/// again while `kevent` waits: 100 ms (`tail -f` follows a growing file at that pace).
pub const POLL_NS: u64 = 100_000_000;

/// Most changes or events one `kevent` call takes (FreeBSD has no limit; it works in
/// chunks of 8). Larger lists are cut, as a short read would be.
const MAX_BATCH: usize = 4096;

/// One kqueue.
pub struct Kqueue {
    /// The knotes.
    core: Mutex<KqCore>,
    /// Woken by every change of the knote set and by `NOTE_TRIGGER` (a thread waiting in
    /// `kevent` must start watching what another thread added).
    changed: Arc<WaitQueue>,
    /// The process that made it (its signals feed `EVFILT_SIGNAL`).
    tgid: u64,
    /// Whether it counts signals of `tgid` ([`SIG_PIDS`]).
    counts_signals: core::sync::atomic::AtomicBool,
    /// Whether it ever had an `EVFILT_PROC` knote (counted in [`PROC_WATCH`]).
    watches_procs: core::sync::atomic::AtomicBool,
    /// `KQUEUE_CPONFORK`: `fork`'s child gets a copy (FreeBSD 15's `kqueuex` flag).
    cponfork: bool,
    /// Some descriptor knote watches a regular file (no wait queue announces its growth:
    /// `kevent` looks again every [`POLL_NS`] unless [`VnWatch`] covers it), as of the last
    /// collect.
    file_knotes: core::sync::atomic::AtomicBool,
    /// wave13 FC: the inotify instance that brings vfs-server's change notices for the
    /// watched vnodes and files.
    watch: Mutex<VnWatch>,
    /// wave13 FC: some knote watches a by-path file (`FileDescriptor::File`), which no notice
    /// covers: `kevent` keeps looking again every [`POLL_NS`] whatever the watches cover.
    path_knotes: core::sync::atomic::AtomicBool,
}

// wave13 FC begin
/// The change notices of one kqueue's vnodes (`EVFILT_VNODE`, and `EVFILT_READ` on a
/// regular file): an inotify instance of vfs-server the kernel made for the kqueue and keeps
/// outside every descriptor table, with one watch per watched inode
/// ([`LX_KCALL_KQWATCH`](crate::ipc::protocol::LX_KCALL_KQWATCH): by inode, no path). Its
/// readiness wakes a waiting `kevent`; the events are read into a kernel buffer
/// (`lx::call_obj_kbuf`) and turned into `NOTE_*` flags ([`inotify_batch`]). Where this cannot
/// work (vfs-server not running, a node outside the pool such as a tmpfs file, the watch
/// limit) the knote is looked at again every [`POLL_NS`] as before. The watches count
/// against the user's inotify watch limit (vfs-server's `MAX_USER_WATCHES`), shared with the
/// user's own inotify instances, and the instance against its instance limit.
#[derive(Default)]
struct VnWatch {
    /// The instance (a server object), once made.
    obj: Option<FileDescriptor>,
    /// Making it failed (vfs-server not running, the user's instance limit): poll, and try
    /// again from this time on (ns since boot; 0: not failed).
    failed: u64,
    /// Watch descriptor by inode, and back.
    wds: BTreeMap<u64, i32>,
    by_wd: BTreeMap<i32, u64>,
    /// Inodes a watch could not be added for, or whose watch went (polled).
    unwatched: usize,
}

/// The inotify mask asked for every watched node (`IN_MODIFY`, `IN_ATTRIB`, `IN_MOVED_*`,
/// `IN_CREATE`, `IN_DELETE`, `IN_DELETE_SELF`, `IN_MOVE_SELF`).
const KQ_IN_MASK: u64 = 0x2 | 0x4 | 0x40 | 0x80 | 0x100 | 0x200 | 0x400 | 0x800;
/// `IN_IGNORED`: the watch went (its node was removed, or vfs-server took it back).
const IN_IGNORED: u32 = 0x8000;
// wave13 FC end

/// The live kqueues by object address (what `FileDescriptor::object_id` gives for their
/// descriptors): a descriptor's `Arc<dyn CharDevice>` is turned back into its kqueue here.
static KQS: Mutex<BTreeMap<usize, Weak<Kqueue>>> = Mutex::new(BTreeMap::new());
/// How many kqueues are alive (0: `fork` of a Linux process does not look at all).
static LIVE: AtomicUsize = AtomicUsize::new(0);

impl Drop for Kqueue {
    fn drop(&mut self) {
        let me = self as *const Kqueue as *const u8 as usize;
        x86_64::instructions::interrupts::without_interrupts(|| KQS.lock().remove(&me));
        LIVE.fetch_sub(1, Ordering::Relaxed);
        if self.counts_signals.load(Ordering::Relaxed) {
            sig_unwatch(self.tgid);
        }
        if self.watches_procs.load(Ordering::Relaxed) {
            PROC_WATCH.fetch_sub(1, Ordering::Relaxed);
        }
    }
}

impl CharDevice for Kqueue {
    fn read(&self, _buf: &mut [u8]) -> i64 {
        EINVAL
    }
    fn poll_events(&self) -> u32 {
        // Readable when a knote that needs no descriptor is ready (timers, user events, and
        // wave13 FC: signals counted, process events waiting); descriptor knotes cannot be
        // looked at here (the table is locked by the caller)
        let c = self.core.lock();
        let now = crate::arch::pit::now_ns();
        let ready = c.ready_without_probe(now)
            || c.notes.values().any(|k| {
                k.enabled
                    && match k.filter {
                        filt::SIGNAL => sig_count(self.tgid, super::abi::freebsd_sig_to_internal(k.ident).unwrap_or(0)) > k.base,
                        filt::PROC => k.child_of != 0 || k.pflags != 0,
                        _ => false,
                    }
            });
        if ready {
            0x0001
        } else {
            0
        }
    }
    fn add_wait_queues(&self, waits: &mut WaitSet) {
        waits.add(QueueRef::Shared(self.changed.clone()));
    }
    fn rdev(&self) -> u64 {
        0
    }
    fn path(&self) -> String {
        String::from("anon_inode:[kqueue]")
    }
    fn set_nonblock(&self, _on: bool) {}
    fn nonblock(&self) -> bool {
        false
    }
}

/// Whether descriptor `d` is a kqueue (`fork` leaves those out of the child).
pub fn is_kqueue(d: &FileDescriptor) -> bool {
    LIVE.load(Ordering::Relaxed) != 0
        && matches!(d, FileDescriptor::Device(_)) && x86_64::instructions::interrupts::without_interrupts(|| KQS.lock().contains_key(&d.object_id()))
}

/// Descriptor `fd` (open file `id`) of the calling process was closed: its knotes go from
/// the process's kqueues, as FreeBSD's `knote_fdclose` does (a later open or accept that
/// lands on the same number and object address must not inherit them). One relaxed load
/// when no kqueue lives. Runs under the descriptor table's lock (leaf locks only).
pub fn on_close(fd: usize, id: usize) {
    if LIVE.load(Ordering::Relaxed) == 0 {
        return;
    }
    let (_, tgid) = crate::compat::linux::proc::current_ids();
    // (the kqueues are taken out of the registry's lock first: dropping the last reference to
    // one takes that lock again)
    let kqs: Vec<Arc<Kqueue>> = x86_64::instructions::interrupts::without_interrupts(|| KQS.lock().values().filter_map(|w| w.upgrade()).collect());
    for kq in &kqs {
        if kq.tgid != tgid && kq.tgid != 0 {
            continue;
        }
        // (no wakeup from under the table's lock: a waiter sees the new generation when it
        // next wakes, and the closed file's own queue no longer concerns it)
        kq.core.lock().drop_fd(fd as u64, id);
    }
}

/// The kqueue at descriptor `fd` of the caller.
fn kqueue_at(fd: u64) -> Result<Arc<Kqueue>, i64> {
    let id = crate::task::with_current_fds_mut(|fds| fds.get(fd as i32 as usize).filter(|d| matches!(d, FileDescriptor::Device(_))).map(|d| d.object_id()));
    let id = id.ok_or(EBADF)?;
    x86_64::instructions::interrupts::without_interrupts(|| KQS.lock().get(&id).and_then(|w| w.upgrade())).ok_or(EBADF)
}

/// A new kqueue object holding `core`, registered.
fn make(core: KqCore, tgid: u64, cponfork: bool) -> Arc<Kqueue> {
    let kq = Arc::new(Kqueue { core: Mutex::new(core), changed: WaitQueue::new_shared(), tgid, counts_signals: core::sync::atomic::AtomicBool::new(false), watches_procs: core::sync::atomic::AtomicBool::new(false), cponfork, file_knotes: core::sync::atomic::AtomicBool::new(false), watch: Mutex::new(VnWatch::default()), path_knotes: core::sync::atomic::AtomicBool::new(false) });
    let id = Arc::as_ptr(&kq) as *const u8 as usize;
    x86_64::instructions::interrupts::without_interrupts(|| KQS.lock().insert(id, Arc::downgrade(&kq)));
    LIVE.fetch_add(1, Ordering::Relaxed);
    kq
}

/// What `fork`'s child gets for descriptor `d`: `None` when it is no kqueue (it is copied
/// as usual), `Some(None)` for a kqueue (not inherited), `Some(Some(copy))` for a
/// `KQUEUE_CPONFORK` kqueue (a copy of its knotes; signals are not counted for the copy).
pub fn fork_kqueue(d: &FileDescriptor) -> Option<Option<FileDescriptor>> {
    if LIVE.load(Ordering::Relaxed) == 0 {
        return None;
    }
    let FileDescriptor::Device(_) = d else { return None };
    let kq = x86_64::instructions::interrupts::without_interrupts(|| KQS.lock().get(&d.object_id()).and_then(|w| w.upgrade()))?;
    if !kq.cponfork {
        return Some(None);
    }
    // (wave13 FC: the copy keeps the vnode knotes' last states, so a change after the fork
    // is reported in the child too; it makes its own notice watches on its first wait)
    let core = kq.core.lock().clone();
    let dev: Arc<dyn CharDevice> = make(core, 0, true);
    Some(Some(FileDescriptor::Device(dev)))
}

/// FreeBSD `kqueue()` (`kqueuex(flags)`: `KQUEUE_CLOEXEC` 1, `KQUEUE_CPONFORK` 2).
pub fn kqueue(flags: u64) -> i64 {
    if flags & !3 != 0 {
        return EINVAL;
    }
    let (_, tgid) = crate::compat::linux::proc::current_ids();
    let kq = make(KqCore::new(), tgid, flags & 2 != 0);
    let dev: Arc<dyn CharDevice> = kq;
    crate::task::with_current_fds_mut(|fds| match fds.alloc_fd(FileDescriptor::Device(dev)) {
        Ok(fd) => {
            fds.set_cloexec(fd, flags & 1 != 0);
            fd as i64
        }
        Err(_) => EMFILE,
    })
}

// ----------------------------------------------------------------------
// Signals and exits (EVFILT_SIGNAL, EVFILT_PROC)
// ----------------------------------------------------------------------

/// How many kqueues count signals (0: [`count_signal`] is one relaxed load).
static SIG_WATCH: AtomicUsize = AtomicUsize::new(0);
/// Per watched process: signals posted, by internal number, and how many kqueues watch.
static SIG_PIDS: Mutex<BTreeMap<u64, ([u64; 65], usize)>> = Mutex::new(BTreeMap::new());

/// Called wherever the kernel posts signal `sig` (internal number) to process `pid`, also
/// one it ignores: the `EVFILT_SIGNAL` counts. Never blocks for long (a leaf lock; it may
/// run under the process table's and the scheduler's locks).
#[inline]
pub fn count_signal(pid: u64, sig: u32) {
    if SIG_WATCH.load(Ordering::Relaxed) == 0 || sig == 0 || sig > 64 {
        return;
    }
    x86_64::instructions::interrupts::without_interrupts(|| {
        if let Some(e) = SIG_PIDS.lock().get_mut(&pid) {
            e.0[sig as usize] += 1;
        }
    });
}

fn sig_watch(pid: u64) {
    x86_64::instructions::interrupts::without_interrupts(|| {
        let mut m = SIG_PIDS.lock();
        m.entry(pid).or_insert(([0; 65], 0)).1 += 1;
    });
    SIG_WATCH.fetch_add(1, Ordering::Relaxed);
}

fn sig_unwatch(pid: u64) {
    x86_64::instructions::interrupts::without_interrupts(|| {
        let mut m = SIG_PIDS.lock();
        if let Some(e) = m.get_mut(&pid) {
            e.1 -= 1;
            if e.1 == 0 {
                m.remove(&pid);
            }
        }
    });
    SIG_WATCH.fetch_sub(1, Ordering::Relaxed);
}

fn sig_count(pid: u64, sig: u32) -> u64 {
    x86_64::instructions::interrupts::without_interrupts(|| SIG_PIDS.lock().get(&pid).map_or(0, |e| e.0[sig.min(64) as usize]))
}

/// How many kqueues have had `EVFILT_PROC` knotes (0: [`on_exit`] is one relaxed load).
static PROC_WATCH: AtomicUsize = AtomicUsize::new(0);
/// Recent exits of processes while someone watched: `(pid, wait status)`, newest last.
static EXITS: Mutex<Vec<(u64, i32)>> = Mutex::new(Vec::new());
const EXITS_MAX: usize = 256;

/// Called when process `pid` exits with wait status `status` (internal signal numbers):
/// `EVFILT_PROC` reports it even after the parent reaped the child. A leaf lock; runs
/// under the process table's and the scheduler's locks.
#[inline]
pub fn on_exit(pid: u64, status: i32) {
    if PROC_WATCH.load(Ordering::Relaxed) == 0 {
        return;
    }
    x86_64::instructions::interrupts::without_interrupts(|| {
        let mut e = EXITS.lock();
        if e.len() >= EXITS_MAX {
            e.remove(0);
        }
        e.push((pid, status));
    });
}

// wave13 FC begin
/// Process events (`fork`, `execve`) while some kqueue watched processes: newest last.
static PROC_EVS: Mutex<alloc::collections::VecDeque<ProcEv>> = Mutex::new(alloc::collections::VecDeque::new());
const PROC_EVS_MAX: usize = 1024;
/// The number of the newest process event.
static PROC_SEQ: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);
/// Woken by every process event (exits wake `pidfd::EXIT_WQ`, which kevent waits on too).
static PROC_WQ: WaitQueue = WaitQueue::new();

fn proc_event(pid: u64, kind: u32, child: u64) {
    x86_64::instructions::interrupts::without_interrupts(|| {
        let mut e = PROC_EVS.lock();
        if e.len() >= PROC_EVS_MAX {
            e.pop_front();
        }
        let seq = PROC_SEQ.fetch_add(1, Ordering::Relaxed) + 1;
        e.push_back(ProcEv { seq, pid, kind, child });
    });
    PROC_WQ.wake_all();
}

/// Called when process `parent` made process `child` (`fork`, `vfork`, `rfork`, `clone`
/// without `CLONE_THREAD`): `EVFILT_PROC` `NOTE_FORK` (and `NOTE_TRACK`'s child knotes).
/// One relaxed load while no kqueue watches processes. May run under the scheduler's lock
/// (leaf locks and a deferred wake only).
#[inline]
pub fn on_fork(parent: u64, child: u64) {
    if PROC_WATCH.load(Ordering::Relaxed) == 0 {
        return;
    }
    proc_event(parent, super::fbsd_fnx::note::FORK, child);
}

/// Called when process `pid` replaced its program (`execve`): `EVFILT_PROC` `NOTE_EXEC`.
#[inline]
pub fn on_exec(pid: u64) {
    if PROC_WATCH.load(Ordering::Relaxed) == 0 {
        return;
    }
    proc_event(pid, super::fbsd_fnx::note::EXEC, 0);
}

/// The process events after number `since`.
fn proc_events_since(since: u64) -> Vec<ProcEv> {
    x86_64::instructions::interrupts::without_interrupts(|| PROC_EVS.lock().iter().filter(|e| e.seq > since).copied().collect())
}
// wave13 FC end

/// A wait status with the internal signal number turned into FreeBSD's.
fn fbsd_status(st: i32) -> i64 {
    let sig = st & 0x7f;
    if sig == 0 || sig == 0x7f {
        return st as i64;
    }
    ((st & !0x7f) | super::abi::internal_sig_to_freebsd(sig as u32) as i32) as i64
}

/// `EVFILT_PROC`: whether `pid` exists (a zombie counts) and its exit status if it ended.
fn proc_state(pid: u64) -> (bool, Option<i32>) {
    let found = crate::compat::linux::proc::PROCS.lock().get(&pid).map(|p| (p.zombie, p.exit_status));
    match found {
        Some((true, st)) => (true, Some(st.unwrap_or(0))),
        Some((false, _)) => (true, None),
        None => {
            let st = x86_64::instructions::interrupts::without_interrupts(|| EXITS.lock().iter().rev().find(|e| e.0 == pid).map(|e| e.1));
            (false, st)
        }
    }
}

// ----------------------------------------------------------------------
// Process descriptors (pdfork): the Linux layer's pidfds, with their pids remembered here
// ----------------------------------------------------------------------

/// The pid of each process descriptor `pdfork` made, by the descriptor's object id.
static PDS: Mutex<BTreeMap<usize, u64>> = Mutex::new(BTreeMap::new());
const PDS_MAX: usize = 4096;

/// Remembers that the descriptor with object id `id` is process `pid`'s.
pub fn procdesc_note(id: usize, pid: u64) {
    x86_64::instructions::interrupts::without_interrupts(|| {
        let mut m = PDS.lock();
        if m.len() >= PDS_MAX {
            let k = *m.keys().next().unwrap();
            m.remove(&k);
        }
        m.insert(id, pid);
    });
    if !PROC_SEEN.swap(true, Ordering::Relaxed) {
        // (exits are recorded from now on: a process descriptor may be waited on by kevent
        // after its process was reaped)
        PROC_WATCH.fetch_add(1, Ordering::Relaxed);
    }
}

/// Whether process descriptors made [`on_exit`] record exits.
static PROC_SEEN: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);

/// The pid behind the process descriptor with object id `id`.
pub fn procdesc_pid(id: usize) -> Option<u64> {
    x86_64::instructions::interrupts::without_interrupts(|| PDS.lock().get(&id).copied())
}

/// wave13 GFX (review): the descriptor with object id `id` closed for good: its entry goes
/// (an object later made at the same address is not taken for it), and its pid.
pub fn procdesc_forget(id: usize) -> Option<u64> {
    x86_64::instructions::interrupts::without_interrupts(|| PDS.lock().remove(&id))
}

// ----------------------------------------------------------------------
// kevent
// ----------------------------------------------------------------------

/// What one descriptor knote saw, gathered with the table locked.
struct Seen {
    desc: FileDescriptor,
    bits: u32,
}

/// The readiness of descriptor knote `k`, `fd` its descriptor (gathered beforehand), with
/// `scratch` 8 bytes of the caller's stack for `FIONREAD`.
fn probe_fd(k: &super::fbsd_fnx::Knote, seen: Option<&Seen>, scratch: u64) -> Probe {
    let Some(s) = seen else { return Probe { gone: true, ..Default::default() } };
    if s.desc.object_id() != k.file {
        return Probe { gone: true, ..Default::default() };
    }
    const S_IFMT: u32 = 0o170000;
    const S_IFDIR: u32 = 0o040000;
    const POLLIN: u32 = 0x1;
    const POLLOUT: u32 = 0x4;
    const POLLERR: u32 = 0x8;
    const POLLHUP: u32 = 0x10;
    const POLLRDHUP: u32 = 0x2000;
    match k.filter {
        filt::VNODE => match &s.desc {
            FileDescriptor::Vnode(f) => {
                let ino = f.lock().ino;
                match crate::fs::ZfsClient::getattr(ino) {
                    Ok(a) => Probe { vnode: [a.size, tns(a.mtime), a.nlink as u64, tns(a.ctime)], is_dir: a.mode & S_IFMT == S_IFDIR, ..Default::default() },
                    Err(_) => Probe { vnode: [0, 0, 0, 0], ..Default::default() },
                }
            }
            _ => Probe::default(),
        },
        filt::READ => match &s.desc {
            FileDescriptor::Vnode(f) => {
                let (ino, off) = {
                    let f = f.lock();
                    (f.ino, f.offset)
                };
                let size = crate::fs::ZfsClient::getattr(ino).map_or(0, |a| a.size);
                let data = size.saturating_sub(off) as i64;
                Probe { active: data > 0 || k.sfflags & super::fbsd_fnx::note::FILE_POLL != 0, data, edge: size, ..Default::default() }
            }
            FileDescriptor::PipeRead(p) => {
                let (n, w) = {
                    let p = p.lock();
                    (p.available_read(), p.writers_count())
                };
                Probe { active: n > 0, data: n as i64, eof: w == 0, edge: n as u64, ..Default::default() }
            }
            d => {
                let active = s.bits & POLLIN != 0;
                let eof = s.bits & (POLLHUP | POLLRDHUP) != 0;
                let edges = if let FileDescriptor::Device(dev) = d { dev.edges() } else { None };
                let mut data = if active { 1 } else { 0 };
                if active && matches!(d, FileDescriptor::Device(dev) if dev.as_server().is_some()) && k.ident <= i32::MAX as u64 {
                    // The bytes waiting, from the object's owner
                    if super::linux_call(16, [k.ident, 0x541B, scratch, 0, 0, 0]) == 0 {
                        if let Ok(b) = copy_in(scratch, 4) {
                            data = i32::from_le_bytes(b[..4].try_into().unwrap()).max(0) as i64;
                        }
                    }
                    // (wave13 FC: the owner took its notices with that call: a hang-up it
                    // saw meanwhile shows now)
                    if let FileDescriptor::Device(dev) = d {
                        if dev.poll_events() & (POLLHUP | POLLRDHUP) != 0 {
                            return Probe { active: true, data, eof: true, edge: edges.unwrap_or(data as u64 ^ (((s.bits | POLLHUP) as u64) << 32)), ..Default::default() };
                        }
                    }
                }
                let ready = active || eof;
                Probe { active: ready, data, eof, edge: edges.unwrap_or(data as u64 ^ ((s.bits as u64) << 32)), ..Default::default() }
            }
        },
        filt::WRITE | filt::EMPTY => match &s.desc {
            FileDescriptor::PipeWrite(p) => {
                let (n, r) = {
                    let p = p.lock();
                    (p.available_write(), p.readers_count())
                };
                Probe { active: n > 0, data: n as i64, eof: r == 0, edge: n as u64, ..Default::default() }
            }
            FileDescriptor::Vnode(_) => Probe { active: true, data: 0, edge: 0, ..Default::default() },
            d => {
                let active = s.bits & POLLOUT != 0;
                let eof = s.bits & (POLLHUP | POLLERR) != 0;
                let edges = if let FileDescriptor::Device(dev) = d { dev.edges() } else { None };
                let mut data = if k.filter == filt::EMPTY { 0 } else if active { 65536 } else { 0 };
                // wave13 FC: a pipe's or FIFO's room, from lx-ipc (FreeBSD's FIONSPACE)
                if active && k.filter == filt::WRITE && k.ident <= i32::MAX as u64 && is_pipe_obj(d) && super::linux_call(16, [k.ident, 0x4004_6676, scratch, 0, 0, 0]) == 0 {
                    if let Ok(b) = copy_in(scratch, 4) {
                        data = i32::from_le_bytes(b[..4].try_into().unwrap()).max(0) as i64;
                    }
                }
                Probe { active: active || eof, data, eof, edge: edges.unwrap_or(data as u64 ^ ((s.bits as u64) << 32)), ..Default::default() }
            }
        },
        _ => Probe::default(),
    }
}

// wave13 FC begin
/// Whether `d` is one of lx-ipc's pipe or FIFO ends.
fn is_pipe_obj(d: &FileDescriptor) -> bool {
    use crate::ipc::protocol::{LX_OBJ_KIND_PIPE_R, LX_OBJ_KIND_PIPE_RW, LX_OBJ_KIND_PIPE_W};
    matches!(d, FileDescriptor::Device(dev) if dev.as_server().is_some_and(|o| matches!(o.kind(), LX_OBJ_KIND_PIPE_R | LX_OBJ_KIND_PIPE_W | LX_OBJ_KIND_PIPE_RW)))
}

/// Before a `kevent` that does not wait: one empty call to each service whose objects
/// the kqueue watches, so the service has taken the notices the kernel posted before (a
/// close of the other end) and its readiness words are current (a call carries the
/// notice ring's position). Only for FreeBSD's polls with a zero timeout.
fn sync_services(kq: &Kqueue) {
    let fds_watched: Vec<u64> = kq.core.lock().notes.values().filter(|k| fd_filter(k.filter)).map(|k| k.ident).collect();
    if fds_watched.is_empty() {
        return;
    }
    let mut devs: BTreeMap<u32, Arc<dyn CharDevice>> = BTreeMap::new();
    crate::task::with_current_fds_mut(|fds| {
        for fd in fds_watched {
            if let Some(FileDescriptor::Device(d)) = fds.get(fd as usize) {
                if let Some(o) = d.as_server() {
                    devs.entry(o.svc() as u32).or_insert_with(|| d.clone());
                }
            }
        }
    });
    for d in devs.values() {
        let _ = crate::lx::call_obj(crate::ipc::protocol::LX_NULL_NR, [0; 6], d);
    }
}
// wave13 FC end

/// A file time as nanoseconds.
fn tns(t: (i64, u32)) -> u64 {
    (t.0 as u64).wrapping_mul(1_000_000_000).wrapping_add(t.1 as u64)
}

/// FreeBSD `kevent(kq, changelist, nchanges, eventlist, nevents, timeout)`; `scratch` is
/// room on the caller's stack (16 bytes) for the calls the probes make.
pub fn kevent(kqfd: u64, changes: u64, nchanges: u64, events: u64, nevents: u64, timeout: u64, scratch: u64) -> i64 {
    let nchanges = nchanges as i32;
    let nevents = nevents as i32;
    if nchanges < 0 || nevents < 0 {
        return EINVAL;
    }
    let kq = match kqueue_at(kqfd) {
        Ok(k) => k,
        Err(e) => return e,
    };
    let (nchanges, nevents) = ((nchanges as usize).min(MAX_BATCH), (nevents as usize).min(MAX_BATCH));
    let deadline = if timeout != 0 {
        let b = match copy_in(timeout, 16) {
            Ok(b) => b,
            Err(_) => return EFAULT,
        };
        let (s, ns) = (i64::from_le_bytes(b[0..8].try_into().unwrap()), i64::from_le_bytes(b[8..16].try_into().unwrap()));
        if s < 0 || !(0..1_000_000_000).contains(&ns) {
            return EINVAL;
        }
        Some(crate::arch::pit::now_ns().saturating_add((s as u64).saturating_mul(1_000_000_000)).saturating_add(ns as u64))
    } else {
        None
    };

    // wave15 GN begin: the work is kevent_core's (macOS's kevent calls use it too)
    let raw = if nchanges > 0 {
        match copy_in(changes, nchanges * KEVENT_SIZE) {
            Ok(b) => b,
            Err(_) => return EFAULT,
        }
    } else {
        Vec::new()
    };
    match kevent_core(&kq, &raw, nevents, deadline, scratch, false, &super::abi::FREEBSD_ERRNO) {
        Ok(list) => write_events(events, &list),
        Err(e) => e,
    }
}

/// The kqueue of descriptor `fd` of the caller (`EBADF` if it is none).
pub fn kqueue_of(fd: u64) -> Result<Arc<Kqueue>, i64> {
    kqueue_at(fd)
}

/// `kevent`'s work on kqueue `kq`: applies the change list `raw` (FreeBSD records), then
/// collects up to `nevents` events, waiting until `deadline` (boot-clock nanoseconds; `None`:
/// no limit). Errors of changes become `EV_ERROR` events (their `data` in `errnos`' numbers)
/// while there is room, else the call fails with the error. `errors_only`
/// (macOS's `KEVENT_FLAG_ERROR_EVENTS`): only the change list's error events, no collection.
pub fn kevent_core(kq: &Arc<Kqueue>, raw: &[u8], nevents: usize, deadline: Option<u64>, scratch: u64, errors_only: bool, errnos: &[u8; 134]) -> Result<Vec<Kevent>, i64> {
    let kq = kq.clone();
    // 1. The change list. Errors (and EV_RECEIPT) go to the event list while it has room.
    let mut out: Vec<Kevent> = Vec::new();
    if !raw.is_empty() {
        let (_, tgid) = crate::compat::linux::proc::current_ids();
        let (secs, nanos) = crate::arch::rtc::now();
        for chunk in raw.chunks_exact(KEVENT_SIZE) {
            let c = Kevent::decode(chunk);
            let now = crate::arch::pit::now_ns();
            let mut t = Target { now, rt_offset: (secs * 1_000_000_000 + nanos as u64).saturating_sub(now), proc_seq: PROC_SEQ.load(Ordering::Relaxed), ..Default::default() };
            if fd_filter(c.filter) {
                t.file = crate::task::with_current_fds_mut(|fds| fds.get(c.ident as i32 as usize).map(|d| d.object_id()).filter(|_| c.ident <= i32::MAX as u64));
            }
            let mut sig = 0u32;
            if c.filter == filt::SIGNAL {
                sig = super::abi::freebsd_sig_to_internal(c.ident).unwrap_or(0);
                if sig != 0 && !kq.counts_signals.swap(true, Ordering::Relaxed) {
                    sig_watch(kq.tgid);
                }
                t.sig_count = sig_count(tgid, sig);
            }
            if c.filter == filt::PROC && c.flags & ev::ADD != 0 {
                // (before the lookup: an exit right after it is recorded)
                if !kq.watches_procs.swap(true, Ordering::Relaxed) {
                    PROC_WATCH.fetch_add(1, Ordering::Relaxed);
                }
                // (wave13 GFX, wave17 G17-A: not a process outside the caller's view)
                let view = crate::lx::procview::ProcView::current();
                t.proc_exists = proc_state(c.ident).0 && view.sees(&*crate::compat::linux::proc::PROCS.lock(), c.ident);
            }
            let r = if c.filter == filt::SIGNAL && sig == 0 {
                Err(EINVAL)
            } else {
                // (EVFILT_SIGNAL knotes keep the internal number as their count's index)
                kq.core.lock().apply(&c, &t)
            };
            match r {
                Ok(()) => {
                    if c.flags & ev::RECEIPT != 0 && out.len() < nevents {
                        out.push(error_event(&c, 0));
                    }
                }
                Err(e) => {
                    if out.len() < nevents {
                        out.push(error_event(&c, super::abi::bsd_errno(errnos, (-e) as u64) as i64));
                    } else {
                        return Err(e);
                    }
                }
            }
        }
        kq.changed.wake_all();
        // wave13 FC: new vnode knotes take their node's state now and get their notices
        refresh_vnodes(&kq);
    }
    if !out.is_empty() || nevents == 0 || errors_only {
        return Ok(out);
    }

    // 2. Wait for events, as epoll_wait does
    // (wave13 FC: a kqueue copied on fork makes its notice watches on its first wait; watches
    // whose knotes went (a close, EV_ONESHOT) are given back)
    if kq.watch.lock().obj.is_none() && kq.core.lock().watches_vnodes() {
        refresh_vnodes(&kq);
    } else {
        trim_watches(&kq);
    }
    // (wave13 FC: a poll sees the services' current readiness)
    if deadline.is_some_and(|d| d <= crate::arch::pit::now_ns()) {
        sync_services(&kq);
    }
    let mut generation = u64::MAX;
    let mut waits = WaitSet::new();
    loop {
        let now_gen = kq.core.lock().generation;
        if now_gen != generation {
            generation = now_gen;
            waits = wait_set(&kq);
        }
        waits.register();
        let ready = collect(&kq, nevents, scratch);
        if !ready.is_empty() {
            return Ok(ready);
        }
        let now = crate::arch::pit::now_ns();
        if deadline.is_some_and(|d| now >= d) {
            return Ok(Vec::new());
        }
        // (wave13 FC: a signal delivery would only discard, such as a child's SIGCHLD
        // without a handler, does not end the wait: FreeBSD never makes it pending)
        if crate::compat::linux::proc::signal_pending() && crate::compat::linux::proc::deliverable_pending() {
            return Err(EINTR);
        }
        let (next, poll) = {
            let c = kq.core.lock();
            // (wave13 FC: vnodes and files only while their notices cannot come)
            let files = c.watches_vnodes() || kq.file_knotes.load(Ordering::Relaxed);
            (c.next_deadline(), c.needs_poll() || kq.path_knotes.load(Ordering::Relaxed) || (files && !watch_covers(&kq)))
        };
        let mut until = deadline;
        for t in [next, poll.then(|| now + POLL_NS)].into_iter().flatten() {
            until = Some(until.map_or(t, |u| u.min(t)));
        }
        waits.wait_ns(until);
    }
}
// wave15 GN end

/// The kqueue's change queue and the wait queues of every descriptor it watches.
fn wait_set(kq: &Arc<Kqueue>) -> WaitSet {
    let fds_watched: Vec<u64> = kq.core.lock().notes.values().filter(|k| fd_filter(k.filter)).map(|k| k.ident).collect();
    let mut waits = WaitSet::new();
    waits.add(QueueRef::Shared(kq.changed.clone()));
    // wave13 FC: process events and the vnode notices wake the waiter
    if kq.core.lock().watches_procs() {
        waits.add(QueueRef::Static(&PROC_WQ));
        waits.add(QueueRef::Static(&crate::compat::linux::pidfd::EXIT_WQ));
    }
    let obj = kq.watch.lock().obj.clone();
    crate::task::with_current_fds_mut(|fds| {
        for fd in fds_watched {
            if let Some(d) = fds.get(fd as usize) {
                fds.add_wait_queues_for(d, &mut waits);
            }
        }
        if let Some(o) = &obj {
            fds.add_wait_queues_for(o, &mut waits);
        }
    });
    waits
}

// wave13 FC begin
/// Whether every watched vnode and file has a notice watch (no polling needed).
fn watch_covers(kq: &Kqueue) -> bool {
    let w = kq.watch.lock();
    w.obj.is_some() && w.failed == 0 && w.unwatched == 0
}

/// The inode of each vnode or file-read knote of `kq` whose descriptor still holds the
/// file it was added for, by `(ident, filter)`.
fn vnode_targets(kq: &Kqueue) -> BTreeMap<(u64, i16), u64> {
    let ks: Vec<(u64, i16, usize)> = kq.core.lock().notes.values().filter(|k| matches!(k.filter, filt::VNODE | filt::READ)).map(|k| (k.ident, k.filter, k.file)).collect();
    let mut out = BTreeMap::new();
    if ks.is_empty() {
        return out;
    }
    crate::task::with_current_fds_mut(|fds| {
        for (fd, f, file) in ks {
            if let Some(d @ FileDescriptor::Vnode(v)) = fds.get(fd as usize) {
                if d.object_id() == file {
                    out.insert((fd, f), v.lock().ino);
                }
            }
        }
    });
    out
}

/// After a change list: primes the new `EVFILT_VNODE` knotes with their node's state (a
/// change between `EV_ADD` and the next `kevent` is reported), then adds and removes
/// notice watches so exactly the watched inodes have one.
fn refresh_vnodes(kq: &Arc<Kqueue>) {
    let targets = vnode_targets(kq);
    if targets.is_empty() && kq.watch.lock().wds.is_empty() {
        return;
    }
    const S_IFMT: u32 = 0o170000;
    const S_IFDIR: u32 = 0o040000;
    // 1. The state of every watched inode (directories need watches of their own kind)
    let mut state: BTreeMap<u64, ([u64; 4], bool)> = BTreeMap::new();
    for ino in targets.values() {
        if !state.contains_key(ino) {
            if let Ok(a) = crate::fs::ZfsClient::getattr(*ino) {
                state.insert(*ino, ([a.size, tns(a.mtime), a.nlink as u64, tns(a.ctime)], a.mode & S_IFMT == S_IFDIR));
            }
        }
    }
    kq.core.lock().prime_vnodes(|k| targets.get(&(k.ident, k.filter)).and_then(|i| state.get(i)).copied());
    // 2. The watches
    let want: BTreeMap<u64, bool> = targets.values().filter_map(|i| state.get(i).map(|s| (*i, s.1))).collect();
    let (obj, failed) = {
        let w = kq.watch.lock();
        (w.obj.clone(), w.failed)
    };
    // (a failure is tried again after 5 s: vfs-server may have been restarting)
    if failed != 0 && crate::arch::pit::now_ns() < failed.saturating_add(5_000_000_000) {
        return;
    }
    let obj = match obj {
        Some(o) => o,
        None if want.is_empty() => return,
        None => match make_watch_obj() {
            Some(o) => {
                let mut w = kq.watch.lock();
                w.obj = Some(o.clone());
                w.failed = 0;
                drop(w);
                o
            }
            None => {
                kq.watch.lock().failed = crate::arch::pit::now_ns().max(1);
                return;
            }
        },
    };
    let FileDescriptor::Device(dev) = &obj else { return };
    let have: Vec<(u64, i32)> = kq.watch.lock().wds.iter().map(|(i, w)| (*i, *w)).collect();
    for (ino, wd) in have {
        if !want.contains_key(&ino) {
            let _ = crate::lx::call_obj(255, [0, wd as u64, 0, 0, 0, 0], dev);
            let mut w = kq.watch.lock();
            w.wds.remove(&ino);
            w.by_wd.remove(&wd);
        }
    }
    let mut unwatched = targets.len().saturating_sub(want.len()).min(1);
    for (ino, is_dir) in want {
        if kq.watch.lock().wds.contains_key(&ino) {
            continue;
        }
        let wd = crate::lx::call_obj(crate::ipc::protocol::LX_KCALL_KQWATCH, [0, ino, KQ_IN_MASK, is_dir as u64, 0, 0], dev);
        if wd >= 0 {
            let mut w = kq.watch.lock();
            w.wds.insert(ino, wd as i32);
            w.by_wd.insert(wd as i32, ino);
        } else {
            unwatched += 1;
        }
    }
    kq.watch.lock().unwatched = unwatched;
}

/// Removes the notice watches no knote needs any more (cheap: no attributes are read).
fn trim_watches(kq: &Arc<Kqueue>) {
    if kq.watch.lock().wds.is_empty() {
        return;
    }
    let want: alloc::collections::BTreeSet<u64> = vnode_targets(kq).into_values().collect();
    let gone: Vec<(u64, i32)> = kq.watch.lock().wds.iter().filter(|(i, _)| !want.contains(i)).map(|(i, w)| (*i, *w)).collect();
    if gone.is_empty() {
        return;
    }
    let Some(FileDescriptor::Device(dev)) = kq.watch.lock().obj.clone() else { return };
    for (ino, wd) in gone {
        let _ = crate::lx::call_obj(255, [0, wd as u64, 0, 0, 0, 0], &dev);
        let mut w = kq.watch.lock();
        w.wds.remove(&ino);
        w.by_wd.remove(&wd);
    }
}

/// A new inotify instance of vfs-server for a kqueue, taken out of the caller's descriptor
/// table at once (the program never sees it). `None`: vfs-server could not make one.
fn make_watch_obj() -> Option<FileDescriptor> {
    const IN_NONBLOCK: u64 = 0o4000;
    const IN_CLOEXEC: u64 = 0o2000000;
    let fd = crate::lx::call_plain(294, [IN_NONBLOCK | IN_CLOEXEC, 0, 0, 0, 0, 0]);
    if fd < 0 {
        return None;
    }
    let d = crate::task::with_current_fds_mut(|fds| fds.set_fd(fd as usize, None))?;
    match &d {
        FileDescriptor::Device(dev) if dev.as_server().is_some() => Some(d),
        _ => None,
    }
}

/// Reads the queued notices of `kq` (non-blocking, into a kernel buffer): the event masks by
/// watched inode. A lost watch (`IN_IGNORED`) is forgotten (its knote is polled from then).
fn drain_notices(kq: &Kqueue) -> BTreeMap<u64, Vec<u32>> {
    let mut out: BTreeMap<u64, Vec<u32>> = BTreeMap::new();
    let Some(FileDescriptor::Device(dev)) = kq.watch.lock().obj.clone() else { return out };
    let mut buf = alloc::vec![0u8; 2048];
    for _ in 0..16 {
        let n = crate::lx::call_obj_kbuf(&dev, false, &[], &mut buf);
        if n <= 0 {
            break;
        }
        for (wd, mask, _cookie) in parse_inotify(&buf[..(n as usize).min(buf.len())]) {
            let ino = kq.watch.lock().by_wd.get(&wd).copied();
            let Some(ino) = ino else { continue };
            if mask & IN_IGNORED != 0 {
                let mut w = kq.watch.lock();
                w.by_wd.remove(&wd);
                w.wds.remove(&ino);
                w.unwatched += 1;
            }
            out.entry(ino).or_default().push(mask);
        }
    }
    out
}
// wave13 FC end

/// The pending events of `kq` (at most `max`).
fn collect(kq: &Arc<Kqueue>, max: usize, scratch: u64) -> Vec<Kevent> {
    // The descriptors and their readiness, with the table locked once
    let fds_watched: Vec<u64> = kq.core.lock().notes.values().filter(|k| fd_filter(k.filter)).map(|k| k.ident).collect();
    let mut seen: BTreeMap<u64, Seen> = BTreeMap::new();
    if !fds_watched.is_empty() {
        crate::task::with_current_fds_mut(|fds| {
            for fd in fds_watched {
                if let Some(d) = fds.get(fd as usize) {
                    seen.insert(fd, Seen { desc: d.clone(), bits: fds.readiness(d) });
                }
            }
        });
    }
    let files = seen.values().any(|s| matches!(s.desc, FileDescriptor::Vnode(_) | FileDescriptor::File { .. }));
    kq.file_knotes.store(files, Ordering::Relaxed);
    kq.path_knotes.store(seen.values().any(|s| matches!(s.desc, FileDescriptor::File { .. })), Ordering::Relaxed);
    // wave13 FC: the process events since the knotes last looked, and the vnode notices
    {
        let since = kq.core.lock().notes.values().filter(|k| k.filter == filt::PROC).map(|k| k.pseq).min();
        if let Some(since) = since {
            let evs = proc_events_since(since);
            if !evs.is_empty() {
                kq.core.lock().proc_events(&evs);
            }
        }
    }
    if kq.watch.lock().obj.is_some() {
        let notices = drain_notices(kq);
        if !notices.is_empty() {
            let inos: BTreeMap<u64, u64> = seen.iter().filter_map(|(fd, s)| if let FileDescriptor::Vnode(v) = &s.desc { Some((*fd, v.lock().ino)) } else { None }).collect();
            kq.core.lock().note_vnodes(|k| match inos.get(&k.ident).and_then(|i| notices.get(i)) {
                Some(m) => inotify_batch(m, k.is_dir),
                None => 0,
            });
        }
    }
    let (_, tgid) = crate::compat::linux::proc::current_ids();
    let now = crate::arch::pit::now_ns();
    // The probes may call other services (FIONREAD, a file's attributes): the knotes are
    // copied out, probed without the lock, then the core decides with the answers
    let keys: Vec<super::fbsd_fnx::Knote> = kq.core.lock().notes.values().filter(|k| k.enabled).cloned().collect();
    let mut answers: BTreeMap<(u64, i16), Probe> = BTreeMap::new();
    for k in &keys {
        let p = match k.filter {
            filt::SIGNAL => {
                let sig = super::abi::freebsd_sig_to_internal(k.ident).unwrap_or(0);
                Probe { data: sig_count(tgid, sig) as i64, ..Default::default() }
            }
            filt::PROCDESC => match seen.get(&k.ident).filter(|s| s.desc.object_id() == k.file).and_then(|s| procdesc_pid(s.desc.object_id())) {
                None => Probe { gone: true, ..Default::default() },
                Some(pid) => match proc_state(pid) {
                    (_, Some(st)) => Probe { active: true, data: fbsd_status(st), ..Default::default() },
                    _ => Probe::default(),
                },
            },
            filt::PROC => match proc_state(k.ident) {
                (_, Some(st)) => Probe { active: true, data: fbsd_status(st), ..Default::default() },
                (true, None) => Probe::default(),
                (false, None) => Probe { gone: true, ..Default::default() },
            },
            filt::TIMER | filt::USER => continue,
            _ => probe_fd(k, seen.get(&k.ident), scratch),
        };
        answers.insert((k.ident, k.filter), p);
    }
    let r = kq.core.lock().collect(max, now, |k| answers.get(&(k.ident, k.filter)).copied().unwrap_or_default());
    r
}

fn write_events(events: u64, list: &[Kevent]) -> i64 {
    if list.is_empty() {
        return 0;
    }
    let mut b = Vec::with_capacity(list.len() * KEVENT_SIZE);
    for e in list {
        b.extend_from_slice(&e.encode());
    }
    match copy_out(events, &b) {
        Ok(_) => list.len() as i64,
        Err(_) => EFAULT,
    }
}
