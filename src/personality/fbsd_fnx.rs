//! # FreeBSD personality: kqueue and socket constants, the pure parts (wave 12, Group FN)
//!
//! Everything here is plain data and logic with no kernel state, so the host crate
//! `tests/host-w12-fn` builds it from this very file:
//!
//! - **`struct kevent`** (FreeBSD 12 and later, 64 bytes: `ident`, `filter`, `flags`,
//!   `fflags`, `data`, `udata`, `ext[4]`) and its constants ([`ev`], [`filt`], [`note`]);
//! - **the kqueue core** ([`KqCore`]): the knotes of one kqueue keyed `(ident, filter)` and
//!   what `kevent` does with them: the change list (`EV_ADD`, `EV_DELETE`, `EV_ENABLE`,
//!   `EV_DISABLE`, `EV_CLEAR`, `EV_ONESHOT`, `EV_DISPATCH`, `EV_RECEIPT`, `NOTE_TRIGGER`) and
//!   the event list. The core never looks at descriptors or processes itself: the kernel
//!   side ([`super::fbsd_kq`]) answers a [`Probe`] per knote from the same readiness the
//!   epoll engine reads (the descriptors' readiness words and wait queues), so kqueue is a
//!   second encoding of that engine (design 3.4), not a new one;
//! - **socket constants** the kernel needs before a call can be routed (`socket`'s domain
//!   and type flags, `accept4`'s flags): [`socket_domain`], [`sock_flags`];
//! - **the generic `ioctl` split** ([`ioctl_route`]): FreeBSD's file `ioctl`s (`'f'` group)
//!   become Linux numbers; every other command goes to the object's owner unchanged, which
//!   decodes it by `LxCall::pers` (terminals in tty-server, sockets in lx-net).

use alloc::collections::BTreeMap;
use alloc::vec::Vec;

/// `sizeof(struct kevent)` on FreeBSD 12 and later (amd64).
pub const KEVENT_SIZE: usize = 64;

/// FreeBSD `EV_*` flags (`sys/event.h`).
#[allow(missing_docs)]
pub mod ev {
    pub const ADD: u16 = 0x0001;
    pub const DELETE: u16 = 0x0002;
    pub const ENABLE: u16 = 0x0004;
    pub const DISABLE: u16 = 0x0008;
    pub const FORCEONESHOT: u16 = 0x0100;
    pub const KEEPUDATA: u16 = 0x0200;
    pub const ONESHOT: u16 = 0x0010;
    pub const CLEAR: u16 = 0x0020;
    pub const RECEIPT: u16 = 0x0040;
    pub const DISPATCH: u16 = 0x0080;
    pub const EOF: u16 = 0x8000;
    pub const ERROR: u16 = 0x4000;
}

/// FreeBSD `EVFILT_*` filters.
#[allow(missing_docs)]
pub mod filt {
    pub const READ: i16 = -1;
    pub const WRITE: i16 = -2;
    pub const AIO: i16 = -3;
    pub const VNODE: i16 = -4;
    pub const PROC: i16 = -5;
    pub const SIGNAL: i16 = -6;
    pub const TIMER: i16 = -7;
    pub const PROCDESC: i16 = -8;
    pub const FS: i16 = -9;
    pub const LIO: i16 = -10;
    pub const USER: i16 = -11;
    pub const SENDFILE: i16 = -12;
    pub const EMPTY: i16 = -13;
}

/// FreeBSD `NOTE_*` filter flags.
#[allow(missing_docs)]
pub mod note {
    // EVFILT_USER
    pub const FFNOP: u32 = 0;
    pub const FFAND: u32 = 0x4000_0000;
    pub const FFOR: u32 = 0x8000_0000;
    pub const FFCOPY: u32 = 0xc000_0000;
    pub const FFCTRLMASK: u32 = 0xc000_0000;
    pub const FFLAGSMASK: u32 = 0x00ff_ffff;
    pub const TRIGGER: u32 = 0x0100_0000;
    // EVFILT_READ / EVFILT_WRITE
    pub const LOWAT: u32 = 0x0001;
    pub const FILE_POLL: u32 = 0x0002;
    // EVFILT_VNODE
    pub const DELETE: u32 = 0x0001;
    pub const WRITE: u32 = 0x0002;
    pub const EXTEND: u32 = 0x0004;
    pub const ATTRIB: u32 = 0x0008;
    pub const LINK: u32 = 0x0010;
    pub const RENAME: u32 = 0x0020;
    pub const REVOKE: u32 = 0x0040;
    // EVFILT_PROC
    pub const EXIT: u32 = 0x8000_0000;
    pub const FORK: u32 = 0x4000_0000;
    pub const EXEC: u32 = 0x2000_0000;
    pub const PDATAMASK: u32 = 0x000f_ffff;
    // wave13 FC: NOTE_TRACK follows the process across fork; the child's knote reports
    // NOTE_CHILD once with the parent's pid in `data`
    pub const TRACK: u32 = 0x0000_0001;
    pub const TRACKERR: u32 = 0x0000_0002;
    pub const CHILD: u32 = 0x0000_0004;
    // EVFILT_TIMER
    pub const SECONDS: u32 = 0x0001;
    pub const MSECONDS: u32 = 0x0002;
    pub const USECONDS: u32 = 0x0004;
    pub const NSECONDS: u32 = 0x0008;
    pub const ABSTIME: u32 = 0x0010;
}

/// Linux errno values the core answers with (negative, as the kernel's calls do).
#[allow(missing_docs)]
pub mod err {
    pub const ENOENT: i64 = -2;
    pub const ESRCH: i64 = -3;
    pub const EBADF: i64 = -9;
    pub const EINVAL: i64 = -22;
    pub const ENOMEM: i64 = -12;
}

/// One `struct kevent`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Kevent {
    /// Identifier: a descriptor, a pid, a signal number, a timer or user id.
    pub ident: u64,
    /// `EVFILT_*`.
    pub filter: i16,
    /// `EV_*`.
    pub flags: u16,
    /// Filter flags (`NOTE_*`).
    pub fflags: u32,
    /// Filter data.
    pub data: i64,
    /// Opaque user data, returned as given.
    pub udata: u64,
    /// `ext[4]`: `ext[0]`/`ext[1]` are filter-specific, `ext[2]`/`ext[3]` the caller's.
    pub ext: [u64; 4],
}

impl Kevent {
    /// Decodes a `struct kevent` from its 64 bytes.
    pub fn decode(b: &[u8]) -> Kevent {
        let q = |o: usize| u64::from_le_bytes(b[o..o + 8].try_into().unwrap());
        Kevent {
            ident: q(0),
            filter: i16::from_le_bytes([b[8], b[9]]),
            flags: u16::from_le_bytes([b[10], b[11]]),
            fflags: u32::from_le_bytes(b[12..16].try_into().unwrap()),
            data: q(16) as i64,
            udata: q(24),
            ext: [q(32), q(40), q(48), q(56)],
        }
    }

    /// The 64 bytes of this event.
    pub fn encode(&self) -> [u8; KEVENT_SIZE] {
        let mut b = [0u8; KEVENT_SIZE];
        b[0..8].copy_from_slice(&self.ident.to_le_bytes());
        b[8..10].copy_from_slice(&self.filter.to_le_bytes());
        b[10..12].copy_from_slice(&self.flags.to_le_bytes());
        b[12..16].copy_from_slice(&self.fflags.to_le_bytes());
        b[16..24].copy_from_slice(&self.data.to_le_bytes());
        b[24..32].copy_from_slice(&self.udata.to_le_bytes());
        for (i, e) in self.ext.iter().enumerate() {
            b[32 + i * 8..40 + i * 8].copy_from_slice(&e.to_le_bytes());
        }
        b
    }
}

/// Whether filter `f` watches a descriptor (its `ident` is one).
pub fn fd_filter(f: i16) -> bool {
    matches!(f, filt::READ | filt::WRITE | filt::VNODE | filt::EMPTY | filt::PROCDESC)
}

/// The period (or delay) in nanoseconds of an `EVFILT_TIMER` with `data` in the unit
/// `fflags` names (milliseconds by default). `None`: a negative value or an unknown unit.
pub fn timer_ns(data: i64, fflags: u32) -> Option<u64> {
    if data < 0 {
        return None;
    }
    let d = data as u64;
    let unit = fflags & (note::SECONDS | note::MSECONDS | note::USECONDS | note::NSECONDS);
    Some(match unit {
        0 | note::MSECONDS => d.saturating_mul(1_000_000),
        note::SECONDS => d.saturating_mul(1_000_000_000),
        note::USECONDS => d.saturating_mul(1_000),
        note::NSECONDS => d,
        _ => return None,
    })
}

/// `EVFILT_USER`: the stored filter flags after a change with `fflags` (`NOTE_FFAND`,
/// `NOTE_FFOR`, `NOTE_FFCOPY` on the low 24 bits).
pub fn user_fflags(old: u32, fflags: u32) -> u32 {
    let v = fflags & note::FFLAGSMASK;
    match fflags & note::FFCTRLMASK {
        note::FFAND => old & v,
        note::FFOR => old | v,
        note::FFCOPY => v,
        _ => old,
    }
}

/// What the kernel found for one knote ([`KqCore::collect`]'s question).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Probe {
    /// The descriptor (or process) is gone: the knote goes without an event.
    pub gone: bool,
    /// The condition holds (readable, writable, exited, ...).
    pub active: bool,
    /// The filter's `data` (bytes readable or writable, exit status, signal count, ...).
    pub data: i64,
    /// End of file / hang-up (`EV_EOF`).
    pub eof: bool,
    /// For `EV_CLEAR`: a count that changes whenever the object becomes ready anew (a
    /// readiness word's edge count, or the data itself); for `EVFILT_VNODE` the file's
    /// state ([`vnode_changes`]).
    pub edge: u64,
    /// `EVFILT_VNODE`: `(size, mtime, nlink, ctime)`.
    pub vnode: [u64; 4],
    /// wave13 FC: `EVFILT_VNODE`: the watched node is a directory (its link count is not
    /// compared: ZFS counts every entry; `NOTE_LINK` comes from the change notices instead).
    pub is_dir: bool,
}

/// wave13 FC: the `NOTE_*` flags of one inotify event `mask` on a watched node (`is_dir`:
/// the node is a directory; the event's own `IN_ISDIR` says whether the *entry* is one).
/// A directory's contents change with every entry change (`NOTE_WRITE`), its link count
/// when a subdirectory is made or removed in it (`NOTE_LINK`; moves are counted by
/// [`dir_link_change`]); a moved node reports `NOTE_RENAME`, a removed one `NOTE_DELETE`.
pub fn inotify_to_note(mask: u32, is_dir: bool) -> u32 {
    const IN_MODIFY: u32 = 0x2;
    const IN_ATTRIB: u32 = 0x4;
    const IN_MOVED_FROM: u32 = 0x40;
    const IN_MOVED_TO: u32 = 0x80;
    const IN_CREATE: u32 = 0x100;
    const IN_DELETE: u32 = 0x200;
    const IN_DELETE_SELF: u32 = 0x400;
    const IN_MOVE_SELF: u32 = 0x800;
    const IN_ISDIR: u32 = 0x4000_0000;
    let mut f = 0;
    if mask & IN_MODIFY != 0 {
        f |= note::WRITE;
    }
    if mask & IN_ATTRIB != 0 {
        f |= note::ATTRIB;
    }
    if mask & IN_DELETE_SELF != 0 {
        f |= note::DELETE;
    }
    if mask & IN_MOVE_SELF != 0 {
        f |= note::RENAME;
    }
    if is_dir && mask & (IN_CREATE | IN_DELETE | IN_MOVED_FROM | IN_MOVED_TO) != 0 {
        f |= note::WRITE;
        if mask & IN_ISDIR != 0 && mask & (IN_CREATE | IN_DELETE) != 0 {
            f |= note::LINK;
        }
    }
    f
}

/// wave13 FC: the net link-count change of a watched directory from the moves in a batch
/// of inotify events on it (`+1` per subdirectory moved in, `-1` per one moved out; a
/// rename within the directory gives one of each: 0).
pub fn dir_link_change(masks: &[u32]) -> i64 {
    const IN_MOVED_FROM: u32 = 0x40;
    const IN_MOVED_TO: u32 = 0x80;
    const IN_ISDIR: u32 = 0x4000_0000;
    let mut n = 0i64;
    for &m in masks {
        if m & IN_ISDIR == 0 {
            continue;
        }
        if m & IN_MOVED_TO != 0 {
            n += 1;
        }
        if m & IN_MOVED_FROM != 0 {
            n -= 1;
        }
    }
    n
}

/// wave13 FC: the `NOTE_*` flags of a batch of inotify event masks on one watched node.
pub fn inotify_batch(masks: &[u32], is_dir: bool) -> u32 {
    let mut f = masks.iter().fold(0, |f, &m| f | inotify_to_note(m, is_dir));
    if is_dir && dir_link_change(masks) != 0 {
        f |= note::LINK;
    }
    f
}

/// wave13 FC: one `struct inotify_event` read back: `(wd, mask, cookie)` of each event in
/// `buf` (16-byte header plus `len` name bytes each).
pub fn parse_inotify(buf: &[u8]) -> Vec<(i32, u32, u32)> {
    let mut out = Vec::new();
    let mut o = 0;
    while o + 16 <= buf.len() {
        let wd = i32::from_le_bytes(buf[o..o + 4].try_into().unwrap());
        let mask = u32::from_le_bytes(buf[o + 4..o + 8].try_into().unwrap());
        let cookie = u32::from_le_bytes(buf[o + 8..o + 12].try_into().unwrap());
        let len = u32::from_le_bytes(buf[o + 12..o + 16].try_into().unwrap()) as usize;
        out.push((wd, mask, cookie));
        o += 16 + len;
    }
    out
}

/// The `NOTE_*` changes between two `EVFILT_VNODE` states `(size, mtime, nlink, ctime)`.
pub fn vnode_changes(old: [u64; 4], new: [u64; 4]) -> u32 {
    let mut f = 0;
    if new[0] > old[0] {
        f |= note::EXTEND | note::WRITE;
    } else if new[0] != old[0] || new[1] != old[1] {
        f |= note::WRITE;
    }
    if new[2] != old[2] {
        f |= note::LINK;
    }
    if new[2] == 0 && old[2] != 0 {
        f |= note::DELETE;
    }
    if new[3] != old[3] && f & (note::WRITE | note::EXTEND) == 0 {
        f |= note::ATTRIB;
    }
    f
}

/// One knote.
#[derive(Clone, Debug, Default)]
pub struct Knote {
    /// `ident` and `filter`: the key.
    pub ident: u64,
    /// See `ident`.
    pub filter: i16,
    /// The flags that stay with the knote (`EV_ONESHOT`, `EV_CLEAR`, `EV_DISPATCH`,
    /// `EV_RECEIPT`).
    pub flags: u16,
    /// The filter flags asked for (for `EVFILT_USER`: the stored ones).
    pub sfflags: u32,
    /// The `data` given (a timer's period, a low-water mark).
    pub sdata: i64,
    /// The caller's `udata`.
    pub udata: u64,
    /// `ext[]` as given.
    pub ext: [u64; 4],
    /// Not `EV_DISABLE`d.
    pub enabled: bool,
    /// The open file it watches (descriptor filters; the kernel's object id).
    pub file: usize,
    /// `EV_CLEAR`: the edge count last reported (`u64::MAX`: none yet).
    pub last_edge: u64,
    /// `EVFILT_TIMER`: the next expiry (ns since boot) and the period (0: one-shot).
    pub deadline: u64,
    /// See `deadline`.
    pub period: u64,
    /// `EVFILT_USER`: triggered.
    pub triggered: bool,
    /// `EVFILT_SIGNAL`: the signal count already reported.
    pub base: u64,
    /// `EVFILT_VNODE`: the state last seen, and whether it was seen yet.
    pub vsnap: [u64; 4],
    /// See `vsnap`.
    pub primed: bool,
    /// `EVFILT_VNODE`: changes seen but not reported yet.
    pub vpending: u32,
    /// wave13 FC: `EVFILT_VNODE`: the node is a directory (see [`Probe::is_dir`]).
    pub is_dir: bool,
    /// wave13 FC: `EVFILT_PROC`: `NOTE_FORK`/`NOTE_EXEC` seen but not reported yet.
    pub pflags: u32,
    /// wave13 FC: `EVFILT_PROC`: a knote `NOTE_TRACK` made for a child: its `NOTE_CHILD`
    /// (with this parent pid in `data`) is still to be reported (0: none).
    pub child_of: u64,
    /// wave13 FC: `EVFILT_PROC`: the last process event ([`ProcEv::seq`]) looked at.
    pub pseq: u64,
    /// wave13 FC: `EV_CLEAR` on `EVFILT_READ`: the `data` last reported or seen.
    pub last_data: i64,
}

/// wave13 FC: one process event the kernel recorded for `EVFILT_PROC` (`fork` or `execve`
/// of a process while some kqueue watched processes).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ProcEv {
    /// Increasing number of the event.
    pub seq: u64,
    /// The process it happened to.
    pub pid: u64,
    /// `note::FORK` or `note::EXEC`.
    pub kind: u32,
    /// `NOTE_FORK`: the new child's pid.
    pub child: u64,
}

/// The persistent flags a change may set on a knote.
const KEEP: u16 = ev::ONESHOT | ev::CLEAR | ev::DISPATCH | ev::RECEIPT;

/// The knotes of one kqueue, and `kevent`'s rules for them.
#[derive(Default, Clone)]
pub struct KqCore {
    /// The knotes by `(ident, filter)`.
    pub notes: BTreeMap<(u64, i16), Knote>,
    /// Incremented by every change of the knote set.
    pub generation: u64,
}

/// What [`KqCore::apply`] needs to know about the target, found by the kernel beforehand.
#[derive(Clone, Copy, Debug, Default)]
pub struct Target {
    /// The open file at descriptor `ident` (descriptor filters), `None` if not open.
    pub file: Option<usize>,
    /// `EVFILT_PROC`: the process exists.
    pub proc_exists: bool,
    /// `EVFILT_SIGNAL`: the process's current count of signal `ident`.
    pub sig_count: u64,
    /// The time now (ns since boot) and the realtime clock's offset (`NOTE_ABSTIME`).
    pub now: u64,
    /// See `now`: realtime ns = boot ns + `rt_offset`.
    pub rt_offset: u64,
    /// wave13 FC: `EVFILT_PROC`: the newest process event's number now (the knote reports
    /// only later ones).
    pub proc_seq: u64,
}

impl KqCore {
    /// An empty kqueue.
    pub fn new() -> Self {
        Self::default()
    }

    /// One entry of the change list. `Ok(())` or the (negative, Linux) errno that the event
    /// list reports with `EV_ERROR` (or `kevent` returns).
    pub fn apply(&mut self, c: &Kevent, t: &Target) -> Result<(), i64> {
        let key = (c.ident, c.filter);
        match c.filter {
            filt::READ | filt::WRITE | filt::VNODE | filt::PROC | filt::PROCDESC | filt::SIGNAL | filt::TIMER | filt::USER | filt::EMPTY => {}
            _ => return Err(err::EINVAL),
        }
        if fd_filter(c.filter) && c.flags & ev::DELETE == 0 && t.file.is_none() {
            return Err(err::EBADF);
        }
        if c.filter == filt::SIGNAL && !(1..=128).contains(&c.ident) {
            return Err(err::EINVAL);
        }
        if c.filter == filt::TIMER && c.flags & (ev::ADD | ev::DELETE) == ev::ADD && timer_ns(c.data, c.fflags).is_none() {
            return Err(err::EINVAL);
        }
        if c.flags & ev::DELETE != 0 {
            return match self.notes.remove(&key) {
                Some(_) => {
                    self.generation += 1;
                    Ok(())
                }
                None if fd_filter(c.filter) && t.file.is_none() => Err(err::EBADF),
                None => Err(err::ENOENT),
            };
        }
        let exists = self.notes.contains_key(&key);
        if !exists && c.flags & ev::ADD == 0 {
            return Err(err::ENOENT);
        }
        if !exists {
            if c.filter == filt::PROC && !t.proc_exists {
                return Err(err::ESRCH);
            }
            let mut k = Knote { ident: c.ident, filter: c.filter, enabled: true, last_edge: u64::MAX, file: t.file.unwrap_or(0), ..Default::default() };
            if c.filter == filt::SIGNAL {
                k.base = t.sig_count;
            }
            if c.filter == filt::USER {
                k.sfflags = 0;
            }
            if c.filter == filt::PROC {
                k.pseq = t.proc_seq;
            }
            self.notes.insert(key, k);
        }
        let k = self.notes.get_mut(&key).unwrap();
        if c.flags & ev::ADD != 0 {
            k.flags = (k.flags & !KEEP) | (c.flags & KEEP);
            if c.filter == filt::PROC || c.filter == filt::SIGNAL {
                // (wave13 FC: FreeBSD's filt_procattach and filt_sigattach set EV_CLEAR)
                k.flags |= ev::CLEAR;
            }
            if c.flags & ev::KEEPUDATA == 0 || !exists {
                k.udata = c.udata;
            }
            k.ext = c.ext;
            if c.filter != filt::USER {
                k.sfflags = c.fflags;
                k.sdata = c.data;
            }
            if fd_filter(c.filter) {
                k.file = t.file.unwrap_or(0);
            }
            if c.filter == filt::TIMER {
                // A timer knote is (re)armed by EV_ADD
                let ns = timer_ns(c.data, c.fflags).unwrap_or(0);
                if c.fflags & note::ABSTIME != 0 {
                    let rt_now = t.now.saturating_add(t.rt_offset);
                    k.deadline = t.now + ns.saturating_sub(rt_now);
                    k.period = 0;
                } else {
                    k.deadline = t.now.saturating_add(ns);
                    k.period = if c.flags & ev::ONESHOT != 0 { 0 } else { ns.max(1) };
                }
            }
            if !exists {
                k.enabled = true;
            }
        }
        if c.filter == filt::USER {
            k.sfflags = user_fflags(k.sfflags, c.fflags);
            if c.fflags & note::TRIGGER != 0 {
                k.triggered = true;
            }
        }
        if c.flags & ev::DISABLE != 0 {
            k.enabled = false;
        }
        if c.flags & ev::ENABLE != 0 {
            k.enabled = true;
        }
        self.generation += 1;
        Ok(())
    }

    /// Drops the knotes on descriptor `fd` (it was closed or now names another file).
    pub fn drop_fd(&mut self, fd: u64, file: usize) {
        let before = self.notes.len();
        self.notes.retain(|&(id, f), k| !(id == fd && fd_filter(f) && k.file == file));
        if self.notes.len() != before {
            self.generation += 1;
        }
    }

    /// The earliest timer expiry of an enabled timer knote.
    pub fn next_deadline(&self) -> Option<u64> {
        self.notes.values().filter(|k| k.filter == filt::TIMER && k.enabled).map(|k| k.deadline).min()
    }

    /// Whether some knote can only be found ready by looking again later. wave13 FC:
    /// processes have a wakeup of their own now (fork, exec and exit wake the waiters), and
    /// vnodes theirs while the kernel's change notices work ([`KqCore::watches_vnodes`]).
    pub fn needs_poll(&self) -> bool {
        self.notes.values().any(|k| k.enabled && k.filter == filt::EMPTY)
    }

    /// wave13 FC: whether some enabled knote watches a vnode (`EVFILT_VNODE`).
    pub fn watches_vnodes(&self) -> bool {
        self.notes.values().any(|k| k.enabled && k.filter == filt::VNODE)
    }

    /// wave13 FC: whether some knote watches a process (`EVFILT_PROC`, `EVFILT_PROCDESC`).
    pub fn watches_procs(&self) -> bool {
        self.notes.values().any(|k| matches!(k.filter, filt::PROC | filt::PROCDESC))
    }

    /// wave13 FC: takes the process events `evs` (in `seq` order): `NOTE_FORK`/`NOTE_EXEC`
    /// for the knotes that asked, and for `NOTE_TRACK` a knote on each new child (it reports
    /// `NOTE_CHILD` with the parent's pid once, then the same events its parent's knote
    /// asked for, and follows its own children).
    pub fn proc_events(&mut self, evs: &[ProcEv]) {
        let mut changed = false;
        for e in evs {
            let mut children: Vec<Knote> = Vec::new();
            for k in self.notes.values_mut() {
                if k.filter != filt::PROC || k.ident != e.pid || e.seq <= k.pseq {
                    continue;
                }
                k.pseq = e.seq;
                k.pflags |= e.kind & k.sfflags & (note::FORK | note::EXEC);
                if e.kind == note::FORK && k.sfflags & note::TRACK != 0 && e.child != 0 {
                    children.push(Knote {
                        ident: e.child,
                        filter: filt::PROC,
                        flags: k.flags | ev::CLEAR,
                        sfflags: k.sfflags,
                        udata: k.udata,
                        ext: k.ext,
                        enabled: true,
                        last_edge: u64::MAX,
                        child_of: e.pid,
                        pseq: e.seq,
                        ..Default::default()
                    });
                }
            }
            for c in children {
                let key = (c.ident, c.filter);
                if let Some(old) = self.notes.get_mut(&key) {
                    // (already watched: it reports NOTE_CHILD, as FreeBSD's re-registration does)
                    old.child_of = c.child_of;
                } else {
                    self.notes.insert(key, c);
                }
                changed = true;
            }
        }
        if changed {
            self.generation += 1;
        }
    }

    /// wave13 FC: gives the not yet primed `EVFILT_VNODE` knotes their node's state now
    /// (`state`: `(size, mtime, nlink, ctime)` and whether it is a directory; `None`: not
    /// known), so a change right after `EV_ADD` is reported by the next `kevent`.
    pub fn prime_vnodes(&mut self, mut state: impl FnMut(&Knote) -> Option<([u64; 4], bool)>) {
        for k in self.notes.values_mut() {
            if k.filter == filt::VNODE && !k.primed {
                if let Some((v, d)) = state(k) {
                    k.vsnap = v;
                    k.is_dir = d;
                    k.primed = true;
                }
            }
        }
    }

    /// wave13 FC: adds the `NOTE_*` flags `flags(k)` (from change notices) to the pending
    /// changes of every enabled `EVFILT_VNODE` knote (only the flags it asked for).
    pub fn note_vnodes(&mut self, mut flags: impl FnMut(&Knote) -> u32) {
        for k in self.notes.values_mut() {
            if k.filter == filt::VNODE && k.enabled {
                k.vpending |= flags(k) & k.sfflags;
            }
        }
    }

    /// The pending events, at most `max`, given `probe` for every knote that needs one
    /// (descriptors, processes, signals) and the time `now`. Applies `EV_CLEAR`,
    /// `EV_ONESHOT` and `EV_DISPATCH` to the knotes that fired.
    pub fn collect(&mut self, max: usize, now: u64, mut probe: impl FnMut(&Knote) -> Probe) -> Vec<Kevent> {
        let mut out = Vec::new();
        let mut remove = Vec::new();
        for (key, k) in self.notes.iter_mut() {
            if out.len() >= max {
                break;
            }
            if !k.enabled {
                continue;
            }
            let mut e = Kevent { ident: k.ident, filter: k.filter, flags: k.flags & (ev::ONESHOT | ev::CLEAR | ev::DISPATCH), fflags: 0, data: 0, udata: k.udata, ext: k.ext };
            let fire = match k.filter {
                filt::TIMER => {
                    if now < k.deadline {
                        false
                    } else {
                        let n = if k.period > 0 { 1 + (now - k.deadline) / k.period } else { 1 };
                        e.data = n as i64;
                        if k.period > 0 {
                            k.deadline = k.deadline.saturating_add(n.saturating_mul(k.period));
                        } else {
                            remove.push(*key);
                        }
                        true
                    }
                }
                filt::USER => {
                    if k.triggered {
                        e.fflags = k.sfflags & note::FFLAGSMASK;
                        if k.flags & ev::CLEAR != 0 {
                            k.triggered = false;
                        }
                        true
                    } else {
                        false
                    }
                }
                filt::SIGNAL => {
                    let p = probe(k);
                    let n = (p.data as u64).saturating_sub(k.base);
                    if n > 0 {
                        e.data = n as i64;
                        k.base = p.data as u64;
                        true
                    } else {
                        false
                    }
                }
                filt::PROC | filt::PROCDESC => {
                    // wave13 FC: NOTE_CHILD first (its data is the parent), then the
                    // accumulated NOTE_FORK/NOTE_EXEC, with NOTE_EXIT once it ended
                    if k.child_of != 0 {
                        e.fflags = note::CHILD;
                        e.data = core::mem::take(&mut k.child_of) as i64;
                        true
                    } else {
                        let p = probe(k);
                        let mut ff = core::mem::take(&mut k.pflags);
                        if p.active {
                            if k.sfflags & note::EXIT != 0 {
                                ff |= note::EXIT;
                                e.data = p.data;
                            }
                            e.flags |= ev::EOF | ev::ONESHOT;
                            remove.push(*key);
                        } else if p.gone {
                            remove.push(*key);
                        }
                        e.fflags = ff;
                        ff != 0
                    }
                }
                filt::VNODE => {
                    let p = probe(k);
                    if p.gone {
                        remove.push(*key);
                        false
                    } else if !k.primed {
                        k.primed = true;
                        k.vsnap = p.vnode;
                        k.is_dir = p.is_dir;
                        // (notices that came before the first look still count)
                        if k.vpending != 0 {
                            e.fflags = core::mem::take(&mut k.vpending);
                            true
                        } else {
                            false
                        }
                    } else {
                        let mut ch = vnode_changes(k.vsnap, p.vnode);
                        if k.is_dir {
                            // (wave13 FC: a ZFS directory's link count moves with every
                            // entry: the notices say when a subdirectory came or went)
                            ch &= !note::LINK;
                        }
                        k.vpending |= ch & k.sfflags;
                        k.vsnap = p.vnode;
                        if k.vpending != 0 {
                            e.fflags = core::mem::take(&mut k.vpending);
                            true
                        } else {
                            false
                        }
                    }
                }
                _ => {
                    // READ, WRITE, EMPTY: a descriptor's readiness
                    let p = probe(k);
                    if p.gone {
                        remove.push(*key);
                        false
                    } else {
                        let lowat = if k.sfflags & note::LOWAT != 0 && k.sdata > 0 { k.sdata } else { 1 };
                        let ready = p.eof || (p.active && (p.data >= lowat || p.data == 0));
                        let mut fresh = k.flags & ev::CLEAR == 0 || p.edge != k.last_edge;
                        // wave13 FC: with EV_CLEAR only new data (or EOF) fires again: a
                        // read that leaves bytes behind is no new event (FreeBSD activates
                        // the knote on arrivals, not on reads)
                        if fresh && k.flags & ev::CLEAR != 0 && k.filter == filt::READ && k.last_edge != u64::MAX && !p.eof && (p.edge < k.last_edge || p.data < k.last_data) {
                            k.last_edge = p.edge;
                            k.last_data = p.data;
                            fresh = false;
                        }
                        if ready && fresh {
                            e.data = p.data;
                            if p.eof {
                                e.flags |= ev::EOF;
                            }
                            if k.flags & ev::CLEAR != 0 {
                                k.last_edge = p.edge;
                                k.last_data = p.data;
                            }
                            true
                        } else {
                            // (the data seen now: a later arrival is told by more data than
                            // this, a read by less)
                            if k.flags & ev::CLEAR != 0 && k.last_edge != u64::MAX {
                                k.last_data = p.data;
                            }
                            false
                        }
                    }
                }
            };
            if fire {
                if k.flags & ev::ONESHOT != 0 {
                    remove.push(*key);
                } else if k.flags & ev::DISPATCH != 0 {
                    k.enabled = false;
                }
                out.push(e);
            }
        }
        if !remove.is_empty() {
            for key in remove {
                self.notes.remove(&key);
            }
            self.generation += 1;
        }
        out
    }

    /// Whether a knote that needs no descriptor is ready now (timers, user events): the
    /// kqueue descriptor's own readiness for `poll`.
    pub fn ready_without_probe(&self, now: u64) -> bool {
        self.notes.values().any(|k| k.enabled && ((k.filter == filt::TIMER && now >= k.deadline) || (k.filter == filt::USER && k.triggered)))
    }
}

/// The `EV_ERROR` event that reports change `c`'s result (`errno` already in FreeBSD's
/// numbering; 0 for `EV_RECEIPT`'s success).
pub fn error_event(c: &Kevent, errno: i64) -> Kevent {
    Kevent { ident: c.ident, filter: c.filter, flags: ev::ERROR, fflags: 0, data: errno, udata: c.udata, ext: c.ext }
}

// ----------------------------------------------------------------------
// Socket constants the kernel needs (routing happens on them)
// ----------------------------------------------------------------------

/// FreeBSD `SOCK_CLOEXEC`.
pub const FBSD_SOCK_CLOEXEC: u64 = 0x1000_0000;
/// FreeBSD `SOCK_NONBLOCK`.
pub const FBSD_SOCK_NONBLOCK: u64 = 0x2000_0000;
/// Linux `SOCK_CLOEXEC`.
pub const LINUX_SOCK_CLOEXEC: u64 = 0o2000000;
/// Linux `SOCK_NONBLOCK`.
pub const LINUX_SOCK_NONBLOCK: u64 = 0o4000;

/// FreeBSD address family `d` as Linux's (`AF_UNSPEC` 0, `AF_UNIX` 1, `AF_INET` 2 are the
/// same; `AF_INET6` 28 is Linux's 10). `None`: a family Hydra has no sockets for (FreeBSD's
/// `AF_ROUTE` 17 included: routing sockets are not served yet).
pub fn socket_domain(d: u64) -> Option<u64> {
    match d {
        0 | 1 | 2 => Some(d),
        28 => Some(10),
        38 => Some(16), // wave13 GFX: AF_NETLINK (ifconfig, route: lx-net's routing netlink)
        _ => None,
    }
}

/// Linux's address family `d` as FreeBSD's.
pub fn domain_to_fbsd(d: u64) -> u64 {
    match d {
        10 => 28,
        _ => d,
    }
}

/// `socket`'s type (or `accept4`'s flags) with FreeBSD's `SOCK_CLOEXEC`/`SOCK_NONBLOCK`
/// as Linux's; `None` for other unknown bits.
pub fn sock_flags(t: u64) -> Option<u64> {
    let base = t & !(FBSD_SOCK_CLOEXEC | FBSD_SOCK_NONBLOCK);
    if base & !0xff != 0 {
        return None;
    }
    let mut l = base;
    if t & FBSD_SOCK_CLOEXEC != 0 {
        l |= LINUX_SOCK_CLOEXEC;
    }
    if t & FBSD_SOCK_NONBLOCK != 0 {
        l |= LINUX_SOCK_NONBLOCK;
    }
    Some(l)
}

// ----------------------------------------------------------------------
// fcntl record locks. wave12 FN temporary: replaced by FS's vfs-server rows (struct flock is
// the file service's layout)
// ----------------------------------------------------------------------

/// FreeBSD `F_GETLK`/`F_SETLK`/`F_SETLKW` (11, 12, 13) as Linux's (5, 6, 7).
pub fn lock_cmd(cmd: u64) -> Option<u64> {
    match cmd {
        11 => Some(5),
        12 => Some(6),
        13 => Some(7),
        _ => None,
    }
}

/// FreeBSD `struct flock` (`l_start, l_len, l_pid, l_type, l_whence, l_sysid`; `F_RDLCK` 1,
/// `F_UNLCK` 2, `F_WRLCK` 3) as Linux's (`l_type, l_whence, l_start, l_len, l_pid`; 0, 2,
/// 1). `None`: an unknown lock type.
pub fn flock_in(f: &[u8]) -> Option<[u8; 32]> {
    let ty = match i16::from_le_bytes([f[20], f[21]]) {
        1 => 0i16,
        2 => 2,
        3 => 1,
        _ => return None,
    };
    let mut l = [0u8; 32];
    l[0..2].copy_from_slice(&ty.to_le_bytes());
    l[2..4].copy_from_slice(&f[22..24]); // l_whence
    l[8..16].copy_from_slice(&f[0..8]); // l_start
    l[16..24].copy_from_slice(&f[8..16]); // l_len
    l[24..28].copy_from_slice(&f[16..20]); // l_pid
    Some(l)
}

/// Linux `struct flock` (an `F_GETLK` answer) as FreeBSD's.
pub fn flock_out(l: &[u8]) -> [u8; 32] {
    let ty = match i16::from_le_bytes([l[0], l[1]]) {
        0 => 1i16,
        1 => 3,
        _ => 2,
    };
    let mut f = [0u8; 32];
    f[0..8].copy_from_slice(&l[8..16]);
    f[8..16].copy_from_slice(&l[16..24]);
    f[16..20].copy_from_slice(&l[24..28]);
    f[20..22].copy_from_slice(&ty.to_le_bytes());
    f[22..24].copy_from_slice(&l[2..4]);
    f
}

// ----------------------------------------------------------------------
// poll's event bits
// ----------------------------------------------------------------------

/// FreeBSD `poll` events asked for, as Linux's: `POLLRDNORM` (what FreeBSD's resolver asks
/// for) is also `POLLIN` (Hydra's readiness words carry `POLLIN`), `POLLWRBAND` 0x100 is
/// 0x200, `POLLRDHUP` 0x4000 is 0x2000; `POLLINIGNEOF` 0x2000 is dropped.
pub fn poll_in(e: u16) -> u16 {
    let mut l = e & 0x00ff; // IN PRI OUT(=WRNORM) ERR HUP NVAL RDNORM RDBAND
    if e & 0x40 != 0 {
        l |= 0x1;
    }
    if e & 0x100 != 0 {
        l |= 0x200;
    }
    if e & 0x4000 != 0 {
        l |= 0x2000;
    }
    l
}

/// Linux `revents` back in FreeBSD's bits, for the events `asked` (FreeBSD's): `POLLIN`
/// answers an asked `POLLRDNORM` too.
pub fn poll_out(r: u16, asked: u16) -> u16 {
    let mut f = r & 0x00ff;
    if r & 0x1 != 0 && asked & 0x40 != 0 {
        f |= 0x40;
    }
    if r & 0x1 != 0 && asked & 0x1 == 0 {
        f &= !0x1;
    }
    if r & 0x200 != 0 {
        f |= 0x100;
    }
    if r & 0x2000 != 0 {
        f |= 0x4000;
    }
    f
}

// ----------------------------------------------------------------------
// The generic ioctl
// ----------------------------------------------------------------------

/// What a FreeBSD `ioctl` command becomes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Ioctl {
    /// The Linux command with the same argument.
    Linux(u64),
    /// `FIOCLEX` (true) / `FIONCLEX` (false): the descriptor's close-on-exec flag.
    Cloexec(bool),
    /// `FIODTYPE`, `FIONWRITE`, `FIONSPACE`, `FIOGETOWN`/`FIOSETOWN`: answered with an int (0).
    Zero,
    /// Any other command: to the object's owner unchanged (it decodes FreeBSD's command by
    /// `LxCall::pers`).
    Pass,
}

/// FreeBSD's `_IO*` encoding: `(inout << 29) | (len << 16) | (group << 8) | num`.
pub const fn fbsd_ioc(inout: u64, group: u8, num: u8, len: u64) -> u64 {
    (inout << 29) | ((len & 0x1fff) << 16) | ((group as u64) << 8) | num as u64
}

/// FreeBSD `IOC_VOID`, `IOC_OUT`, `IOC_IN` (bits 29-31 of a command).
pub const IOC_VOID: u64 = 1;
/// See [`IOC_VOID`].
pub const IOC_OUT: u64 = 2;
/// See [`IOC_VOID`].
pub const IOC_IN: u64 = 4;

/// `FIOCLEX` `_IO('f', 1)`.
pub const FIOCLEX: u64 = fbsd_ioc(IOC_VOID, b'f', 1, 0);
/// `FIONCLEX` `_IO('f', 2)`.
pub const FIONCLEX: u64 = fbsd_ioc(IOC_VOID, b'f', 2, 0);
/// `FIONREAD` `_IOR('f', 127, int)`.
pub const FIONREAD: u64 = fbsd_ioc(IOC_OUT, b'f', 127, 4);
/// `FIONBIO` `_IOW('f', 126, int)`.
pub const FIONBIO: u64 = fbsd_ioc(IOC_IN, b'f', 126, 4);
/// `FIOASYNC` `_IOW('f', 125, int)`.
pub const FIOASYNC: u64 = fbsd_ioc(IOC_IN, b'f', 125, 4);
/// `FIOSETOWN` `_IOW('f', 124, int)`.
pub const FIOSETOWN: u64 = fbsd_ioc(IOC_IN, b'f', 124, 4);
/// `FIOGETOWN` `_IOR('f', 123, int)`.
pub const FIOGETOWN: u64 = fbsd_ioc(IOC_OUT, b'f', 123, 4);
/// `FIODTYPE` `_IOR('f', 122, int)`.
pub const FIODTYPE: u64 = fbsd_ioc(IOC_OUT, b'f', 122, 4);
/// `FIONWRITE` `_IOR('f', 119, int)`.
pub const FIONWRITE: u64 = fbsd_ioc(IOC_OUT, b'f', 119, 4);
/// `FIONSPACE` `_IOR('f', 118, int)`.
pub const FIONSPACE: u64 = fbsd_ioc(IOC_OUT, b'f', 118, 4);

/// The route of FreeBSD `ioctl` command `cmd` (only its low 32 bits count: FreeBSD's
/// `ioctl` takes an `unsigned long` but commands are 32-bit).
pub fn ioctl_route(cmd: u64) -> Ioctl {
    match cmd & 0xffff_ffff {
        FIOCLEX => Ioctl::Cloexec(true),
        FIONCLEX => Ioctl::Cloexec(false),
        FIONREAD => Ioctl::Linux(0x541B),
        FIONBIO => Ioctl::Linux(0x5421),
        FIOASYNC => Ioctl::Linux(0x5452),
        FIOSETOWN => Ioctl::Linux(0x8901),
        FIOGETOWN => Ioctl::Linux(0x8903),
        FIODTYPE | FIONWRITE | FIONSPACE => Ioctl::Zero,
        _ => Ioctl::Pass,
    }
}
