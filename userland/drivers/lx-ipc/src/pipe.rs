//! Pipes (`pipe`, `pipe2`), moved here from the kernel's `src/fs/pipe.rs` (wave 5, step 4).
//!
//! A pipe is a 64 KiB byte queue with read ends and write ends; each end is a server
//! object (one slot per open end; `dup` and `fork` share the kernel's descriptor, so the
//! server sees one slot per end). `poll` and `epoll` read the ends' readiness words: a
//! read end is readable while bytes wait and hangs up when no write end is left; a write
//! end is writable while `PIPE_BUF` bytes fit and errs when no read end is left.
//!
//! **Blocking without tying up a worker:** a `read` of an empty pipe and a `write` that
//! does not fit answer "pending"; the write that brings bytes hands them straight to the
//! waiting readers (into their memory) and completes them, and the read that makes room
//! takes the waiting writers' bytes from their memory. A signal answers `ERESTARTSYS`
//! (restarted under `SA_RESTART`, as on Linux) or, for a writer that wrote part, the count.
//! A write to a pipe with no read end posts `SIGPIPE` and fails with `EPIPE`.
//!
//! **FreeBSD pipes are bidirectional** (wave 12, Group FS): a `pipe`/`pipe2` from a FreeBSD
//! program (`LxCall::pers` 2) is two pipes, one each way, and each end is the read end of
//! one and the write end of the other ([`Pipes::duplex`]); its readiness word is the union
//! of both sides ([`Pipes::fix_dup`]). Linux pipes are unchanged. Each pipe's kept record
//! names its peer, so a restart pairs the ends again.

use alloc::collections::{BTreeMap, VecDeque};
use alloc::vec::Vec;

use hydra_rt::protocol::*;
use hydra_rt::sys;

use crate::arena::{self, Chain};
use crate::client::Cx;
use crate::fdio::{kbuf, sigpipe, Iov};
use crate::kstore;
use crate::lock::YLock;

const EAGAIN: i64 = -11;
const EBADF: i64 = -9;
const EFAULT: i64 = -14;
const EINVAL: i64 = -22;
const EPIPE: i64 = -32;
const EPERM: i64 = -1;
const EBUSY: i64 = -16;
const ENOMEM: i64 = -12;
const ENOTTY: i64 = -25;
const ERESTARTSYS: i64 = -512;

const O_NONBLOCK: u64 = 0o4000;
const O_CLOEXEC: u64 = 0o2000000;
const O_DIRECT: u64 = 0o40000;
const O_ACCMODE: u64 = 3;

/// Writes of at most this many bytes are never split (`PIPE_BUF`).
const PIPE_BUF: usize = 4096;
/// The default capacity, and the most an unprivileged `F_SETPIPE_SZ` gives (Linux's
/// `/proc/sys/fs/pipe-max-size` is 1 MiB).
const DEFAULT_CAP: usize = 65536;
const MAX_CAP: usize = 1 << 20;

const POLLIN: u32 = 0x0001;
const POLLOUT: u32 = 0x0004;
const POLLERR: u32 = 0x0008;
const POLLHUP: u32 = 0x0010;
const POLLRDNORM: u32 = 0x0040;
const POLLWRNORM: u32 = 0x0100;

/// A reader waiting for bytes (its call is pending).
struct RWait {
    id: u64,
    tgid: u64,
    iov: Iov,
}

/// A writer waiting for room (its call is pending): `done` of its `total` bytes are in.
struct WWait {
    id: u64,
    tgid: u64,
    tid: u64,
    iov: Iov,
    total: usize,
    done: usize,
}

struct Pipe {
    /// Its id (`kstore`: its record).
    id: u64,
    /// wave9 GX3: the bytes, in the (kept) arena.
    buf: Chain,
    /// Partial answers of waiting calls, published after the record write.
    pend: kstore::Pend,
    cap: usize,
    /// Open ends (slots).
    rslots: Vec<u32>,
    wslots: Vec<u32>,
    rwait: VecDeque<RWait>,
    wwait: VecDeque<WWait>,
    ino: u64,
    /// A FIFO (`mkfifo` node `ino`): found again by its node until no end is left.
    fifo: bool,
    /// wave24 24-O: a FIFO's node generation (the low 32 bits the open's walk saw; 0: not
    /// known): a newer node under the same number is another FIFO, with a pipe of its own.
    gen: u64,
    /// wave12 GFS: the other pipe of a FreeBSD bidirectional pair (0: none); in the kept
    /// record, so a restart pairs the ends again.
    peer: u64,
    /// wave13 FC: a FIFO a FreeBSD program made: FreeBSD's 16 KiB buffer, and writable
    /// from `PIPE_BUF` (512) bytes of room on (FreeBSD's `EVFILT_WRITE` and `poll`).
    fbsd: bool,
    /// wave13 FC: FIFO writers opened so far, and per read end its mark ([`crate::fifo_rules`]):
    /// a read end sees the hang-up only if a writer was attached to it at some point, as
    /// Linux's `w_counter` and FreeBSD's fifo EOF state (a new reader sees no EOF). Not in the
    /// kept record (nor `fbsd`): after an lx-ipc restart every FIFO read end with no writer
    /// sees the hang-up, and a FreeBSD FIFO has Linux's write threshold, as before wave 13.
    wgen: u64,
    rgen: BTreeMap<u32, u64>,
}

/// An `open` of a FIFO waiting for the other side (its end's slot is counted already, as
/// Linux counts a waiting reader or writer).
struct OWait {
    c: LxCall,
    slot: u32,
    kind: u32,
    pipe: u64,
    /// The open's flags (wave7 G7-5: `args[1]` of `LX_KCALL_FIFO` and `open`, `args[2]` of
    /// `openat`).
    flags: u64,
}

struct Pipes {
    pipes: BTreeMap<u64, Pipe>,
    /// Slot -> (pipe, is a write end).
    ends: BTreeMap<u32, (u64, bool)>,
    /// FIFO ends opened `O_RDWR` (in `ends` as read ends, in both slot lists).
    rw: alloc::collections::BTreeSet<u32>,
    /// FIFO node (inode, generation) -> its pipe.
    fifos: BTreeMap<(u64, u64), u64>,
    /// FIFO opens waiting for the other side.
    owait: Vec<OWait>,
    /// wave12 GFS: the ends of FreeBSD's bidirectional pipes: slot -> (the pipe it reads,
    /// the pipe it writes). Such an end is in `ends` as the read end of the first.
    duplex: BTreeMap<u32, (u64, u64)>,
    /// wave12 GFS: during a restart, the FreeBSD ends that write a pipe not restored yet.
    pending_w: BTreeMap<u64, Vec<u32>>,
}

static PIPES: YLock<Pipes> = YLock::new(Pipes { pipes: BTreeMap::new(), ends: BTreeMap::new(), rw: alloc::collections::BTreeSet::new(), fifos: BTreeMap::new(), owait: Vec::new(), duplex: BTreeMap::new(), pending_w: BTreeMap::new() });

// wave12 GFS begin
impl Pipes {
    /// The readiness words of the bidirectional ends of pipe `id` (after its `publish`): the
    /// read side's bits from the pipe the end reads, the write side's from the one it writes.
    fn fix_dup(&self, id: u64, event: bool) {
        if self.duplex.is_empty() {
            return;
        }
        let Some(p) = self.pipes.get(&id) else { return };
        for &s in p.rslots.iter().chain(p.wslots.iter()) {
            if let Some(&(rd, wr)) = self.duplex.get(&s) {
                let rev = self.pipes.get(&rd).map_or(POLLHUP, |r| r.read_bits());
                let wev = self.pipes.get(&wr).map_or(POLLERR, |w| w.write_bits());
                crate::obj::set_ready_ev(s, rev | wev, 0, event);
            }
        }
    }
}
// wave12 GFS end

/// Answers to give once the lock is let go: `(request id, result)`.
type Done = Vec<(u64, i64)>;

/// Most data bytes in one arena segment of a pipe.
const SEG_MAX: usize = 65536;
/// A new segment is made at least this big (later small writes go into its room).
const SEG_MIN: usize = 4096;

impl Pipe {
    fn new(id: u64, ino: u64, fifo: bool) -> Self {
        Pipe { id, buf: Chain::new(), pend: Vec::new(), cap: DEFAULT_CAP, rslots: Vec::new(), wslots: Vec::new(), rwait: VecDeque::new(), wwait: VecDeque::new(), ino, fifo, gen: 0, peer: 0, fbsd: false, wgen: 0, rgen: BTreeMap::new() }
    }

    /// Bytes waiting.
    fn len(&self) -> usize {
        self.buf.bytes
    }

    fn room(&self) -> usize {
        self.cap.saturating_sub(self.len())
    }

    /// wave9 GX3: adds `data` behind the bytes waiting (into the arena); `false` if the
    /// arena is full (nothing added).
    fn put(&mut self, data: &[u8]) -> bool {
        let a = arena::get();
        let (segs, bytes) = (self.buf.segs.len(), self.buf.bytes);
        let n = self.buf.append(a, data);
        let mut rest = &data[n..];
        while !rest.is_empty() {
            let chunk = rest.len().min(SEG_MAX);
            let spare = SEG_MIN.saturating_sub(arena::HDR + chunk);
            if !self.buf.push(a, &[], &rest[..chunk], spare) {
                // (undo: the new segments go, the tail's bytes are cut back)
                while self.buf.segs.len() > segs {
                    let t = self.buf.segs.pop_back().unwrap();
                    a.free(t.unit, t.units as usize);
                }
                if let Some(t) = self.buf.segs.back_mut() {
                    t.len -= n as u32;
                }
                self.buf.bytes = bytes;
                return false;
            }
            rest = &rest[chunk..];
        }
        true
    }

    /// The first `n` bytes waiting (a copy).
    fn peek(&self, n: usize) -> Vec<u8> {
        let mut v = Vec::with_capacity(n);
        self.buf.copy(arena::get(), 0, n, &mut v);
        v
    }

    /// wave9 GX3: writes the pipe's record (its bytes are in the arena: the record says
    /// where), then lets go of the arena space the change freed.
    fn persist(&mut self) {
        if kstore::kept(self.id) {
            let mut w = kstore::W::new(kstore::K_PIPE);
            w.u32(self.cap as u32).u64(self.ino).u8(self.fifo as u8).raw(&self.buf.image());
            // wave12 GFS: the pair's other pipe (after the image: older records end there)
            // (wave24 24-O: then a FIFO's node generation; the peer word is written for it)
            if self.peer != 0 || self.gen != 0 {
                w.u64(self.peer);
            }
            if self.gen != 0 {
                w.u64(self.gen);
            }
            if !kstore::put_logged(self.id, &w.0) {
                // (the old record still names the space freed: it stays taken)
                kstore::flush(&mut self.pend);
                return;
            }
        }
        self.buf.release(arena::get());
        kstore::flush(&mut self.pend);
    }

    /// The pipe is gone: its bytes and record.
    fn dispose(&mut self) {
        self.buf.clear();
        self.buf.release(arena::get());
        kstore::release(self.id);
    }

    /// Sets the ends' readiness words (`arrived`: bytes came in; `left`: room was made).
    fn publish(&self, arrived: bool, left: bool) {
        let rev = self.read_bits();
        for &s in &self.rslots {
            crate::obj::set_ready_ev(s, self.read_bits_of(s, rev), 0, arrived);
        }
        let wev = self.write_bits();
        for &s in &self.wslots {
            crate::obj::set_ready_ev(s, wev, 0, left);
        }
    }

    /// The read ends' readiness bits.
    fn read_bits(&self) -> u32 {
        let mut rev = if self.len() > 0 { POLLIN | POLLRDNORM } else { 0 };
        if self.wslots.is_empty() {
            rev |= POLLHUP;
        }
        rev
    }

    /// wave13 FC: read end `s`'s bits (`rev`: [`Pipe::read_bits`]): a FIFO end sees the
    /// hang-up only once a writer opened after it did.
    fn read_bits_of(&self, s: u32, rev: u32) -> u32 {
        if self.fifo && rev & POLLHUP != 0 && !crate::fifo_rules::sees_hup(self.wslots.len() as u64, self.wgen, self.rgen.get(&s).copied()) {
            rev & !POLLHUP
        } else {
            rev
        }
    }

    /// wave13 FC: the room from which the pipe counts as writable (FreeBSD's FIFOs: 512).
    fn pipe_buf(&self) -> usize {
        if self.fbsd {
            512
        } else {
            PIPE_BUF
        }
    }

    /// The write ends' readiness bits.
    fn write_bits(&self) -> u32 {
        let mut wev = if self.room() >= self.pipe_buf().min(self.cap) { POLLOUT | POLLWRNORM } else { 0 };
        if self.rslots.is_empty() {
            wev |= POLLERR;
        }
        wev
    }

    /// Hands buffered bytes to waiting readers (each takes what is there, up to its size).
    fn feed_readers(&mut self, done: &mut Done) {
        while self.len() > 0 {
            let Some(r) = self.rwait.pop_front() else { break };
            let n = r.iov.total().min(self.len());
            let data = self.peek(n);
            match r.iov.scatter_later(r.id, &data) {
                Ok(()) => {
                    self.buf.consume(n);
                    // wave9 GX3: its answer if lx-ipc dies before it is given
                    self.pend.push((r.id, n as i64));
                    done.push((r.id, n as i64))
                }
                // Its memory went bad: the bytes stay for the next reader
                Err(e) => done.push((r.id, e)),
            }
        }
    }

    /// Takes waiting writers' bytes while there is room (oldest first; a write of at most
    /// `PIPE_BUF` bytes goes in whole or waits).
    fn feed_writers(&mut self, done: &mut Done) {
        loop {
            let room = self.room();
            let Some(w) = self.wwait.front_mut() else { break };
            let left = w.total - w.done;
            if room == 0 || (w.total <= PIPE_BUF && room < left) {
                break;
            }
            let n = left.min(room);
            let got = w.iov.gather_later(w.id, w.done, n);
            let got = match got {
                Ok(data) if self.put(&data) => Ok(()),
                Ok(_) => Err(ENOMEM),
                Err(e) => Err(e),
            };
            let w = self.wwait.front_mut().unwrap();
            match got {
                Ok(()) => {
                    w.done += n;
                    // wave9 GX3: its bytes so far are its answer if lx-ipc dies now
                    let (wid, wd) = (w.id, w.done as i64);
                    self.pend.push((wid, wd));
                    if w.done == w.total {
                        let w = self.wwait.pop_front().unwrap();
                        done.push((w.id, w.total as i64));
                    }
                }
                Err(e) => {
                    let w = self.wwait.pop_front().unwrap();
                    done.push((w.id, if w.done > 0 { w.done as i64 } else { e }));
                }
            }
        }
    }

    /// Moves bytes along after a change: writers' bytes in, readers' bytes out.
    fn settle(&mut self, done: &mut Done) {
        for _ in 0..64 {
            let before = (self.len(), self.rwait.len(), self.wwait.len());
            self.feed_readers(done);
            self.feed_writers(done);
            if (self.len(), self.rwait.len(), self.wwait.len()) == before {
                break;
            }
        }
    }
}

fn finish(done: Done) {
    for (id, r) in done {
        let _ = sys::lx_complete(id, r);
    }
}

/// `pipe(fds)` (22) and `pipe2(fds, flags)` (293).
pub fn create(cx: &Cx) -> (i64, u64) {
    let flags = if cx.nr == 293 { cx.args[1] } else { 0 };
    if flags & !(O_NONBLOCK | O_CLOEXEC | O_DIRECT) != 0 {
        return (EINVAL, 0);
    }
    // wave12 GFS: a FreeBSD program's pipe is bidirectional
    if cx.c.pers == LX_PERS_FREEBSD {
        return create_duplex(cx, flags);
    }
    let r = match crate::obj::alloc(LX_OBJ_KIND_PIPE_R) {
        Ok(s) => s,
        Err(e) => return (e, 0),
    };
    let w = match crate::obj::alloc(LX_OBJ_KIND_PIPE_W) {
        Ok(s) => s,
        Err(e) => {
            crate::obj::free(r);
            return (e, 0);
        }
    };
    let id = kstore::id();
    let ino = {
        let mut p = PIPES.lock();
        let ino = 0x6000_0000 + id;
        let mut pipe = Pipe::new(id, ino, false);
        pipe.rslots.push(r);
        pipe.wslots.push(w);
        pipe.persist();
        p.pipes.insert(id, pipe);
        p.ends.insert(r, (id, false));
        p.ends.insert(w, (id, true));
        p.pipes[&id].publish(false, false);
        ino
    };
    let key = kstore::key(id);
    let name = alloc::format!("pipe:[{}]", ino);
    let f = (flags & (O_NONBLOCK | O_CLOEXEC)) as u32;
    let fr = match crate::obj::install_keyed(cx, r, LX_OBJ_KIND_PIPE_R, f, 0o10600, cx.c.euid, cx.c.egid, name.as_bytes(), ino, key) {
        Ok(fd) => fd,
        Err(e) => {
            forget(r);
            forget(w);
            return (e, 0);
        }
    };
    let fw = match crate::obj::install_keyed(cx, w, LX_OBJ_KIND_PIPE_W, f, 0o10600, cx.c.euid, cx.c.egid, name.as_bytes(), ino, key) {
        Ok(fd) => fd,
        Err(e) => {
            // The read end is installed: closing it tells us (the kernel does on exit too);
            // the write end was never seen
            forget(w);
            return (e, 0);
        }
    };
    let mut sv = [0u8; 8];
    sv[0..4].copy_from_slice(&(fr as i32).to_le_bytes());
    sv[4..8].copy_from_slice(&(fw as i32).to_le_bytes());
    match cx.copy_out(cx.args[0], &sv) {
        Ok(()) => (0, 0),
        // (the descriptors stay, as on Linux: the caller's memory was bad)
        Err(e) => (if e == 0 { EFAULT } else { e }, 0),
    }
}

// wave12 GFS begin
/// FreeBSD's `pipe2(fds, flags)`: two pipes, one each way; `fds[0]` reads the first and
/// writes the second, `fds[1]` the other way round.
fn create_duplex(cx: &Cx, flags: u64) -> (i64, u64) {
    let k = LX_OBJ_KIND_PIPE_RW;
    let e0 = match crate::obj::alloc(k) {
        Ok(s) => s,
        Err(e) => return (e, 0),
    };
    let e1 = match crate::obj::alloc(k) {
        Ok(s) => s,
        Err(e) => {
            crate::obj::free(e0);
            return (e, 0);
        }
    };
    let (a, b) = (kstore::id(), kstore::id());
    let ino = {
        let mut ps = PIPES.lock();
        let ino = 0x6000_0000 + a;
        let mut pa = Pipe::new(a, ino, false);
        pa.peer = b;
        pa.rslots.push(e0);
        pa.wslots.push(e1);
        pa.persist();
        let mut pb = Pipe::new(b, 0x6000_0000 + b, false);
        pb.peer = a;
        pb.rslots.push(e1);
        pb.wslots.push(e0);
        pb.persist();
        ps.pipes.insert(a, pa);
        ps.pipes.insert(b, pb);
        ps.ends.insert(e0, (a, false));
        ps.ends.insert(e1, (b, false));
        ps.duplex.insert(e0, (a, b));
        ps.duplex.insert(e1, (b, a));
        ps.fix_dup(a, false);
        ino
    };
    let name = alloc::format!("pipe:[{}]", ino);
    let f = (flags & (O_NONBLOCK | O_CLOEXEC)) as u32;
    let fr = match crate::obj::install_keyed(cx, e0, k, f, 0o10600, cx.c.euid, cx.c.egid, name.as_bytes(), ino, kstore::key(a)) {
        Ok(fd) => fd,
        Err(e) => {
            forget(e0);
            forget(e1);
            return (e, 0);
        }
    };
    let fw = match crate::obj::install_keyed(cx, e1, k, f, 0o10600, cx.c.euid, cx.c.egid, name.as_bytes(), ino, kstore::key(b)) {
        Ok(fd) => fd,
        Err(e) => {
            forget(e1);
            return (e, 0);
        }
    };
    let mut sv = [0u8; 8];
    sv[0..4].copy_from_slice(&(fr as i32).to_le_bytes());
    sv[4..8].copy_from_slice(&(fw as i32).to_le_bytes());
    match cx.copy_out(cx.args[0], &sv) {
        Ok(()) => (0, 0),
        Err(e) => (if e == 0 { EFAULT } else { e }, 0),
    }
}
// wave12 GFS end

/// An end that never got a descriptor: as if closed.
fn forget(slot: u32) {
    closed(slot);
    crate::obj::set_ready(slot, 0, 0);
    crate::obj::free(slot);
}

/// `read`/`readv`/`write`/`writev`/`ioctl` on a pipe end (slot `cx.c.obj`).
pub fn io(cx: &Cx) -> (i64, u64) {
    let slot = cx.c.obj as u32;
    match cx.nr {
        0 | 19 => read(cx, slot),
        1 | 20 => write(cx, slot),
        16 => (ioctl(cx, slot), 0),
        276 => (tee(cx, slot), 0),
        LX_KCALL_REOPEN => reopen(cx, slot),
        LX_KCALL_FCNTL => (fcntl(cx, slot), 0),
        _ => (EINVAL, 0),
    }
}

fn read(cx: &Cx, slot: u32) -> (i64, u64) {
    let iov = match Iov::of_call(cx) {
        Ok(v) => v,
        Err(e) => return (e, 0),
    };
    let want = iov.total();
    let mut done = Done::new();
    // wave9 GX3: safe to send again until the bytes are taken
    kstore::resend_safe(cx.page(), cx.id, true);
    let r = {
        let mut ps = PIPES.lock();
        let Some(&(id, false)) = ps.ends.get(&slot) else { return (EBADF, 0) };
        let p = ps.pipes.get_mut(&id).unwrap();
        if want == 0 {
            (0, 0)
        } else if p.len() > 0 {
            let n = want.min(p.len());
            let data = p.peek(n);
            match iov.scatter(cx, &data) {
                Ok(()) => {
                    p.buf.consume(n);
                    p.settle(&mut done);
                    p.persist();
                    kstore::partial(cx.page(), cx.id, n as i64);
                    p.publish(false, true);
                    ps.fix_dup(id, true); // wave12 GFS
                    (n as i64, 0)
                }
                Err(e) => (e, 0),
            }
        } else if p.wslots.is_empty() {
            (0, 0)
        } else if cx.nonblock() || kbuf(cx) {
            (EAGAIN, 0)
        } else {
            p.rwait.push_back(RWait { id: cx.id, tgid: cx.c.tgid, iov });
            (0, LX_REPLY_PENDING)
        }
    };
    finish(done);
    r
}

fn write(cx: &Cx, slot: u32) -> (i64, u64) {
    let iov = match Iov::of_call(cx) {
        Ok(v) => v,
        Err(e) => return (e, 0),
    };
    let total = iov.total();
    let mut done = Done::new();
    // wave9 GX3: safe to send again until its bytes are in
    kstore::resend_safe(cx.page(), cx.id, true);
    let r = {
        let mut ps = PIPES.lock();
        // (wave12 GFS: a FreeBSD end writes its other pipe)
        let id = match (ps.duplex.get(&slot), ps.ends.get(&slot)) {
            (Some(&(_, wr)), _) => wr,
            (None, Some(&(id, w))) if w || ps.rw.contains(&slot) => id,
            _ => return (EBADF, 0),
        };
        // (a FreeBSD end whose other pipe did not come back after a restart: no reader)
        let Some(p) = ps.pipes.get_mut(&id) else { return (EPIPE, 0) };
        if p.rslots.is_empty() {
            drop(ps);
            if !kbuf(cx) {
                sigpipe(cx.c.tgid, cx.c.tid);
            }
            return (EPIPE, 0);
        }
        if total == 0 {
            return (0, 0);
        }
        // Bytes go straight to waiting readers, then into the buffer (behind earlier
        // waiting writers, whose bytes come first)
        let room = if p.wwait.is_empty() { p.room() + p.rwait.iter().map(|r| r.iov.total()).sum::<usize>() } else { 0 };
        let atomic = total <= PIPE_BUF;
        let now = if atomic { if room >= total { total } else { 0 } } else { room.min(total) };
        let mut wrote = 0;
        if now > 0 {
            match iov.gather(cx, 0, now) {
                Ok(data) => {
                    if !p.put(&data) {
                        return (ENOMEM, 0);
                    }
                    wrote = now;
                    p.settle(&mut done);
                    p.persist();
                    kstore::partial(cx.page(), cx.id, wrote as i64);
                    p.publish(true, false);
                }
                Err(e) => return (e, 0),
            }
        }
        let res = if wrote == total {
            (total as i64, 0)
        } else if cx.nonblock() || kbuf(cx) {
            (if wrote > 0 { wrote as i64 } else { EAGAIN }, 0)
        } else {
            if wrote > 0 {
                // wave9 GX3: waiting with bytes in: they are its answer if lx-ipc dies
                kstore::partial(core::ptr::null_mut(), cx.id, wrote as i64);
            }
            p.wwait.push_back(WWait { id: cx.id, tgid: cx.c.tgid, tid: cx.c.tid, iov, total, done: wrote });
            (0, LX_REPLY_PENDING)
        };
        // wave12 GFS: a FreeBSD end's word shows both of its pipes
        if wrote > 0 {
            ps.fix_dup(id, true);
        }
        res
    };
    finish(done);
    r
}

fn ioctl(cx: &Cx, slot: u32) -> i64 {
    // wave13 FC begin: FreeBSD's FIONSPACE (_IOR('f', 118, int)): the room of the pipe an
    // end writes (kqueue's EVFILT_WRITE data)
    if cx.args[1] & 0xffff_ffff == 0x4004_6676 && cx.c.pers == LX_PERS_FREEBSD {
        let n = {
            let ps = PIPES.lock();
            let w = match ps.duplex.get(&slot) {
                Some(&(_, w)) => Some(w),
                None => ps.ends.get(&slot).filter(|e| e.1 || ps.rw.contains(&slot)).map(|e| e.0),
            };
            match w {
                Some(id) => ps.pipes.get(&id).map_or(0, |p| p.room()),
                None if ps.ends.contains_key(&slot) => 0,
                None => return EBADF,
            }
        };
        return match cx.copy_out(cx.args[2], &(n as i32).to_le_bytes()) {
            Ok(()) => 0,
            Err(e) => e,
        };
    }
    // wave13 FC end
    match cx.args[1] {
        0x541B => {
            // FIONREAD
            let n = {
                let ps = PIPES.lock();
                match ps.ends.get(&slot) {
                    // (wave13 FC: FreeBSD's write end of a FIFO has nothing to read)
                    Some(&(_, true)) if cx.c.pers == LX_PERS_FREEBSD => 0,
                    Some(&(id, _)) => ps.pipes[&id].len(),
                    None => return EBADF,
                }
            };
            match cx.copy_out(cx.args[2], &(n as i32).to_le_bytes()) {
                Ok(()) => 0,
                Err(e) => e,
            }
        }
        0x5452 => 0, // FIOASYNC
        _ => ENOTTY,
    }
}

/// `tee(in, out, len, flags)` (the kernel put the write end's slot in `args[1]`): copies up
/// to `len` bytes of read end `slot`'s pipe into the other pipe without taking them;
/// `-EAGAIN` when nothing is there or nothing fits (the kernel waits).
fn tee(cx: &Cx, slot: u32) -> i64 {
    let out = cx.args[1] as u32;
    let mut done = Done::new();
    let r = {
        let mut ps = PIPES.lock();
        let (Some(&(src, false)), Some(&(dst, true))) = (ps.ends.get(&slot), ps.ends.get(&out)) else { return EINVAL };
        if src == dst {
            return EINVAL;
        }
        let s = &ps.pipes[&src];
        if s.len() == 0 {
            return if s.wslots.is_empty() { 0 } else { EAGAIN };
        }
        let d = &ps.pipes[&dst];
        if d.rslots.is_empty() {
            return EPIPE;
        }
        let n = s.len().min(d.room()).min(cx.args[2] as usize);
        if n == 0 {
            return EAGAIN;
        }
        let data = s.peek(n);
        let d = ps.pipes.get_mut(&dst).unwrap();
        if !d.put(&data) {
            return ENOMEM;
        }
        d.settle(&mut done);
        d.persist();
        d.publish(true, false);
        ps.fix_dup(dst, true); // wave12 GFS
        n as i64
    };
    finish(done);
    r
}

/// `fcntl` commands of pipes (`LX_KCALL_FCNTL(fd, cmd, arg)`): `F_GETPIPE_SZ` (1032),
/// `F_SETPIPE_SZ` (1031).
fn fcntl(cx: &Cx, slot: u32) -> i64 {
    let mut ps = PIPES.lock();
    let Some(&(id, _)) = ps.ends.get(&slot) else { return EBADF };
    let p = ps.pipes.get_mut(&id).unwrap();
    match cx.args[1] {
        1032 => p.cap as i64,
        1031 => {
            let want = cx.args[2] as usize;
            // Rounded up to a power of two of pages, as Linux does
            let size = want.max(4096).next_power_of_two();
            if size > MAX_CAP && !cx.has_cap(24) {
                return EPERM;
            }
            if size > 1 << 28 {
                return EINVAL;
            }
            if size < p.len() {
                return EBUSY;
            }
            p.cap = size;
            let mut done = Done::new();
            p.settle(&mut done);
            p.persist();
            p.publish(false, true);
            ps.fix_dup(id, true); // wave12 GFS
            drop(ps);
            finish(done);
            size as i64
        }
        _ => EINVAL,
    }
}

/// `LX_KCALL_REOPEN(fd, flags)`: opening `/proc/self/fd/N` of a pipe end gives a new end
/// of the same pipe, of the access asked for.
fn reopen(cx: &Cx, slot: u32) -> (i64, u64) {
    let flags = cx.args[1];
    let write = match flags & O_ACCMODE {
        0 => false,
        1 => true,
        _ => return (EINVAL, 0),
    };
    let kind = if write { LX_OBJ_KIND_PIPE_W } else { LX_OBJ_KIND_PIPE_R };
    let new = match crate::obj::alloc(kind) {
        Ok(s) => s,
        Err(e) => return (e, 0),
    };
    let ino = {
        let mut ps = PIPES.lock();
        let Some(&(id, _)) = ps.ends.get(&slot) else {
            crate::obj::free(new);
            return (EBADF, 0);
        };
        ps.ends.insert(new, (id, write));
        let p = ps.pipes.get_mut(&id).unwrap();
        if write {
            p.wslots.push(new);
        } else {
            p.rslots.push(new);
        }
        p.publish(false, false);
        let r = (p.ino, kstore::key(id));
        ps.fix_dup(id, false); // wave12 GFS
        r
    };
    let (ino, key) = ino;
    let name = alloc::format!("pipe:[{}]", ino);
    match crate::obj::install_keyed(cx, new, kind, (flags & (O_NONBLOCK | O_CLOEXEC)) as u32, 0o10600, cx.c.euid, cx.c.egid, name.as_bytes(), ino, key) {
        Ok(fd) => (fd, 0),
        Err(e) => {
            forget(new);
            (e, 0)
        }
    }
}

/// The last descriptor of end `slot` went away.
pub fn closed(slot: u32) {
    let mut done = Done::new();
    let mut pipe_signals: Vec<(u64, u64)> = Vec::new();
    {
        let mut ps = PIPES.lock();
        // wave12 GFS: a FreeBSD end is also the write end of its other pipe
        if let Some((_, wr)) = ps.duplex.remove(&slot) {
            drop_writer(&mut ps, wr, slot, &mut done);
        }
        let Some((id, write)) = ps.ends.remove(&slot) else { return };
        // (an O_RDWR FIFO end is a reader and a writer)
        let both = ps.rw.remove(&slot);
        let p = ps.pipes.get_mut(&id).unwrap();
        if both {
            p.wslots.retain(|&s| s != slot);
        }
        if write || both {
            p.wslots.retain(|&s| s != slot);
            if p.wslots.is_empty() {
                // End of file for every waiting reader
                for r in p.rwait.drain(..) {
                    done.push((r.id, 0));
                }
            }
        }
        if !write {
            p.rslots.retain(|&s| s != slot);
            p.rgen.remove(&slot); // wave13 FC
            if p.rslots.is_empty() {
                for w in p.wwait.drain(..) {
                    if w.done > 0 {
                        done.push((w.id, w.done as i64));
                    } else {
                        pipe_signals.push((w.tgid, w.tid));
                        done.push((w.id, EPIPE));
                    }
                }
            }
        }
        if p.rslots.is_empty() && p.wslots.is_empty() {
            if p.fifo {
                let key = (p.ino, p.gen);
                ps.fifos.remove(&key);
            }
            if let Some(mut p) = ps.pipes.remove(&id) {
                p.dispose();
            }
        } else {
            p.publish(false, false);
            ps.fix_dup(id, false); // wave12 GFS
        }
    }
    for (tgid, tid) in pipe_signals {
        sigpipe(tgid, tid);
    }
    finish(done);
}

/// wave12 GFS: slot `slot` is no longer a write end of pipe `id` (a FreeBSD end closed):
/// end of file for its waiting readers when it was the last one.
fn drop_writer(ps: &mut Pipes, id: u64, slot: u32, done: &mut Done) {
    let Some(p) = ps.pipes.get_mut(&id) else { return };
    p.wslots.retain(|&s| s != slot);
    if p.wslots.is_empty() {
        for r in p.rwait.drain(..) {
            done.push((r.id, 0));
        }
    }
    if p.rslots.is_empty() && p.wslots.is_empty() {
        if let Some(mut p) = ps.pipes.remove(&id) {
            p.dispose();
        }
    } else {
        p.publish(false, false);
        ps.fix_dup(id, false);
    }
}

/// A signal arrived for the caller of pending call `id`: `true` if it was one of ours.
pub fn interrupted(id: u64) -> bool {
    // A FIFO open waiting for the other side: its end goes
    let ow = {
        let mut ps = PIPES.lock();
        ps.owait.iter().position(|w| w.c.id == id).map(|i| ps.owait.remove(i))
    };
    if let Some(w) = ow {
        forget(w.slot);
        let _ = sys::lx_complete(id, ERESTARTSYS);
        return true;
    }
    let r = {
        let mut ps = PIPES.lock();
        let mut found = None;
        for p in ps.pipes.values_mut() {
            if let Some(i) = p.rwait.iter().position(|r| r.id == id) {
                p.rwait.remove(i);
                found = Some(ERESTARTSYS);
                break;
            }
            if let Some(i) = p.wwait.iter().position(|w| w.id == id) {
                let w = p.wwait.remove(i).unwrap();
                found = Some(if w.done > 0 { w.done as i64 } else { ERESTARTSYS });
                break;
            }
        }
        found
    };
    match r {
        Some(v) => {
            let _ = sys::lx_complete(id, v);
            true
        }
        None => false,
    }
}

/// Process `tgid` ended: its waiting calls are gone.
pub fn on_exit(tgid: u64) {
    let gone: Vec<u32> = {
        let mut ps = PIPES.lock();
        let (g, keep): (Vec<OWait>, Vec<OWait>) = core::mem::take(&mut ps.owait).into_iter().partition(|w| w.c.tgid == tgid);
        ps.owait = keep;
        g.into_iter().map(|w| w.slot).collect()
    };
    for s in gone {
        forget(s);
    }
    let mut ps = PIPES.lock();
    for p in ps.pipes.values_mut() {
        p.rwait.retain(|r| r.tgid != tgid);
        p.wwait.retain(|w| w.tgid != tgid);
    }
}

/// Whether slot `slot` is a pipe end (for `fstat`-like questions of other modules).
#[allow(dead_code)]
pub fn is_pipe(slot: u32) -> bool {
    PIPES.lock().ends.contains_key(&slot)
}

// ----------------------------------------------------------------------
// FIFOs (`mkfifo` nodes)
// ----------------------------------------------------------------------

/// `LX_KCALL_FIFO(ino, flags)`: the kernel's `open` of FIFO node `ino` (permissions checked
/// already). As on Linux: a reader waits for a writer and a writer for a reader (unless
/// `O_NONBLOCK`: a reader goes on, a writer fails with `ENXIO`), `O_RDWR` never waits; the
/// pipe lives while any end is open, and its bytes go with it.
/// (wave24 24-O: `args[2]`: the node's generation as the kernel's walk saw it, 0: not known.)
pub fn fifo_open(cx: &Cx) -> (i64, u64) {
    fifo_open_node(cx, cx.args[0], cx.args[2] & 0xFFFF_FFFF, cx.args[1])
}

// wave7 G7-5 begin
/// vfs-server's `open`/`openat` of FIFO node `cx.c.redir_obj`, redirected here (the
/// permission check was vfs-server's): as [`fifo_open`].
pub fn fifo_open_redirected(cx: &Cx) -> (i64, u64) {
    let flags = if cx.nr == 2 { cx.args[1] } else { cx.args[2] };
    // (wave24 24-O: the redirect's tail is the node's generation as vfs-server's walk saw it)
    fifo_open_node(cx, cx.c.redir_obj, cx.c.redir_tail as u64, flags)
}
// wave7 G7-5 end

/// Opens FIFO node `ino` of generation `gen` with open flags `flags` for call `cx`.
fn fifo_open_node(cx: &Cx, ino: u64, gen: u64, flags: u64) -> (i64, u64) {
    const ENXIO: i64 = -6;
    let acc = flags & O_ACCMODE;
    let nonblock = flags & O_NONBLOCK != 0;
    let kind = match acc {
        0 => LX_OBJ_KIND_PIPE_R,
        1 => LX_OBJ_KIND_PIPE_W,
        2 => LX_OBJ_KIND_PIPE_RW,
        _ => return (EINVAL, 0),
    };
    let slot = match crate::obj::alloc(kind) {
        Ok(s) => s,
        Err(e) => return (e, 0),
    };
    let mut ready: Vec<OWait> = Vec::new();
    let wait = {
        let mut ps = PIPES.lock();
        let id = match ps.fifos.get(&(ino, gen)) {
            Some(&id) => id,
            None => {
                let id = kstore::id();
                let mut p = Pipe::new(id, ino, true);
                p.gen = gen; // wave24 24-O
                // wave13 FC: a FreeBSD program's FIFO has FreeBSD's buffer size
                if cx.c.pers == LX_PERS_FREEBSD {
                    p.cap = 16384;
                    p.fbsd = true;
                }
                p.persist();
                ps.pipes.insert(id, p);
                ps.fifos.insert((ino, gen), id);
                id
            }
        };
        let (readers, writers) = {
            let p = &ps.pipes[&id];
            (!p.rslots.is_empty(), !p.wslots.is_empty())
        };
        if kind == LX_OBJ_KIND_PIPE_W && !readers && nonblock {
            drop(ps);
            crate::obj::free(slot);
            // (a pipe made for nothing goes again)
            let mut ps = PIPES.lock();
            if ps.pipes.get(&id).is_some_and(|p| p.rslots.is_empty() && p.wslots.is_empty()) {
                if let Some(mut p) = ps.pipes.remove(&id) {
                    p.dispose();
                }
                ps.fifos.remove(&(ino, gen));
            }
            return (ENXIO, 0);
        }
        let p = ps.pipes.get_mut(&id).unwrap();
        if kind != LX_OBJ_KIND_PIPE_R {
            p.wslots.push(slot);
            p.wgen += 1; // wave13 FC
        }
        if kind != LX_OBJ_KIND_PIPE_W {
            p.rslots.push(slot);
            // wave13 FC: the writers attached now (not this end) count as seen
            let others = p.wslots.iter().filter(|&&w| w != slot).count() as u64;
            let g = crate::fifo_rules::rgen_at_open(p.wgen, others);
            p.rgen.insert(slot, g);
        }
        p.publish(false, false);
        ps.ends.insert(slot, (id, kind == LX_OBJ_KIND_PIPE_W));
        if kind == LX_OBJ_KIND_PIPE_RW {
            ps.rw.insert(slot);
        }
        // Opens waiting for this side go on
        let mut keep = Vec::new();
        for w in core::mem::take(&mut ps.owait) {
            let wakes = w.pipe == id && ((w.kind == LX_OBJ_KIND_PIPE_R && kind != LX_OBJ_KIND_PIPE_R) || (w.kind == LX_OBJ_KIND_PIPE_W && kind != LX_OBJ_KIND_PIPE_W));
            if wakes {
                ready.push(w);
            } else {
                keep.push(w);
            }
        }
        ps.owait = keep;
        let must_wait = !nonblock && ((kind == LX_OBJ_KIND_PIPE_R && !writers) || (kind == LX_OBJ_KIND_PIPE_W && !readers));
        if must_wait {
            ps.owait.push(OWait { c: cx.c, slot, kind, pipe: id, flags });
        }
        (must_wait, id)
    };
    let (wait, id) = wait;
    for w in ready {
        let wcx = Cx::from_call(&w.c, core::ptr::null_mut());
        let r = install_end(&wcx, w.slot, w.kind, w.flags, ino, kstore::key(w.pipe));
        let _ = sys::lx_complete(w.c.id, r);
    }
    if wait {
        return (0, LX_REPLY_PENDING);
    }
    (install_end(cx, slot, kind, flags, ino, kstore::key(id)), 0)
}

/// Gives FIFO end `slot` its descriptor in the caller's table (`forget` on failure).
fn install_end(cx: &Cx, slot: u32, kind: u32, flags: u64, ino: u64, key: u64) -> i64 {
    let name = alloc::format!("pipe:[{}]", ino);
    match crate::obj::install_keyed(cx, slot, kind, (flags & (O_NONBLOCK | O_CLOEXEC)) as u32, 0o10600, cx.c.euid, cx.c.egid, name.as_bytes(), ino, key) {
        Ok(fd) => fd,
        Err(e) => {
            forget(slot);
            e
        }
    }
}

// wave9 GX3 begin: a Transparent restart takes the pipes back
/// A restarted lx-ipc: pipe `id` from its record `rec`, with the ends `(slot, kind)` the
/// kernel still has. Returns whether the pipe lives, and the ends that could not be taken
/// back (they go dead). Nobody waits yet: waiting calls are sent again by the kernel.
#[allow(dead_code)] // (linux-server never restores)
pub fn restore(id: u64, rec: &[u8], ends: &[(u32, u32)]) -> (bool, Vec<u32>) {
    let all: Vec<u32> = ends.iter().map(|e| e.0).collect();
    let parsed = (|| {
        let mut r = kstore::R::new(rec);
        if r.u8()? != kstore::K_PIPE {
            return None;
        }
        let (cap, ino, fifo) = (r.u32()? as usize, r.u64()?, r.u8()? != 0);
        let img = r.raw(arena::IMG)?;
        if !(4096..=1 << 28).contains(&cap) {
            return None;
        }
        let chain = Chain::restore(arena::get(), img)?;
        // wave12 GFS: a FreeBSD pair's other pipe (records before wave 12 end here)
        let peer = r.u64().unwrap_or(0);
        let gen = r.u64().unwrap_or(0); // wave24 24-O
        Some((cap, ino, fifo, chain, peer, gen))
    })();
    let Some((cap, ino, fifo, chain, peer, gen)) = parsed else { return (false, all) };
    let mut p = Pipe::new(id, ino, fifo);
    p.peer = peer;
    p.gen = gen;
    p.buf = chain;
    p.cap = cap.max(p.buf.bytes.next_power_of_two().min(1 << 28));
    let mut dead = Vec::new();
    let mut ps = PIPES.lock();
    for &(slot, kind) in ends {
        if !crate::obj::reserve(slot, kind) {
            dead.push(slot);
            continue;
        }
        // wave12 GFS: a FreeBSD end reads this pipe and writes the peer (which may come
        // back before or after this one: `pending_w` keeps its writers meanwhile)
        if peer != 0 && kind == LX_OBJ_KIND_PIPE_RW {
            p.rslots.push(slot);
            ps.ends.insert(slot, (id, false));
            ps.duplex.insert(slot, (id, peer));
            match ps.pipes.get_mut(&peer) {
                Some(q) => q.wslots.push(slot),
                None => ps.pending_w.entry(peer).or_default().push(slot),
            }
            continue;
        }
        if kind != LX_OBJ_KIND_PIPE_W {
            p.rslots.push(slot);
        }
        if kind != LX_OBJ_KIND_PIPE_R {
            p.wslots.push(slot);
        }
        ps.ends.insert(slot, (id, kind == LX_OBJ_KIND_PIPE_W));
        if kind == LX_OBJ_KIND_PIPE_RW {
            ps.rw.insert(slot);
        }
    }
    if p.rslots.is_empty() && p.wslots.is_empty() {
        p.dispose();
        return (false, dead);
    }
    // wave12 GFS: the peer's ends that came back first write this pipe
    if let Some(w) = ps.pending_w.remove(&id) {
        p.wslots.extend(w);
    }
    if fifo {
        ps.fifos.insert((ino, gen), id);
    }
    p.publish(true, true);
    ps.pipes.insert(id, p);
    ps.fix_dup(id, true);
    if peer != 0 {
        ps.fix_dup(peer, true);
    }
    (true, dead)
}

/// Pipes and bytes in them (the restart's log line).
#[allow(dead_code)] // (linux-server never restores)
pub fn count() -> (usize, usize) {
    let ps = PIPES.lock();
    (ps.pipes.len(), ps.pipes.values().map(|p| p.len()).sum())
}
// wave9 GX3 end
