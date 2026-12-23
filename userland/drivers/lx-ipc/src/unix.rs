//! Unix sockets (`AF_UNIX`), moved here from the kernel's `src/compat/linux/unix.rs`
//! (wave 5, step 4). D-Bus and Wayland run on them.
//!
//! - **Sockets** are server objects (one slot per open socket; a connection waiting in a
//!   listener's queue has no slot until `accept`). Stream, datagram and seqpacket types;
//!   `socketpair`, `bind`, `listen`, `connect`, `accept`, the send and receive calls,
//!   `shutdown`, `getsockname`/`getpeername`, the socket options the kernel had, `FIONREAD`,
//!   `SIOCOUTQ` and `/proc/net/unix`.
//! - **Datagram sockets** (w26-n, `docs/unix-dgram.md`): each has a receive queue of its own
//!   (a *box*: a [`Pair`] whose queue 0 it reads), so a bound socket takes datagrams from
//!   any sender (`sendto`/`sendmsg` with a path or an abstract name), `connect` only sets
//!   the default peer, and `socketpair` makes two sockets each other's peer. Linux's rules:
//!   who may send to a connected socket (`EPERM`), the queue limit
//!   (`net.unix.max_dgram_qlen`, except between two sockets connected to each other), the
//!   sender's send buffer (each datagram charges it until read), `EMSGSIZE` above it,
//!   autobind (`bind` with only the family, or a send with `SO_PASSCRED`).
//! - **Names:** a path name is the socket node in the file system; the kernel makes it
//!   (`bind`) or checks it (`connect`: a socket, writable by the caller) in the caller's
//!   context and gives us its inode (`LxCall::ino`): a socket is found by its node, under
//!   any name the node gets. Abstract names are ours alone.
//! - **Descriptors in messages** (`SCM_RIGHTS`): the kernel keeps them while they are in
//!   flight (`LX_OBJ_TAKE`); a message holds the tokens, the receiver gets them installed
//!   (`LX_OBJ_GIVE`, with `MSG_CMSG_CLOEXEC`), and what is not received (a socket closed with
//!   its queue full, a `read`, a control buffer too small: `MSG_CTRUNC`) is let go
//!   (`LX_OBJ_DROP`). Any descriptor can travel: files, DRM, memfd, pipes, other sockets.
//!   A socket whose own receive queue holds a Unix socket cannot be sent (`ETOOMANYREFS`):
//!   such cycles would keep each other alive forever (the kernel's rule, kept).
//! - **Credentials:** `SO_PEERCRED` (the peer's process and effective IDs at `connect` or
//!   `socketpair`), `SCM_CREDENTIALS` with `SO_PASSCRED` (the sender's process and real IDs
//!   as the kernel gave them with the call, attached to every message; w26-n: a sender's
//!   own `SCM_CREDENTIALS` is taken only when Linux's rule allows it: its own process and
//!   one of its real, effective or saved IDs, anything with `CAP_SYS_ADMIN` / `CAP_SETUID`
//!   / `CAP_SETGID`; else the send fails with `EPERM`).
//! - **Blocking without tying up a worker:** a receive with nothing to read, a send with no
//!   room, an `accept` with nobody connecting answer "pending"; the call that unblocks them
//!   completes them, working on the waiter's memory and descriptor table by its request.

use alloc::collections::{BTreeMap, BTreeSet, VecDeque};
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU64, Ordering};

use hydra_rt::protocol::*;
use hydra_rt::sys;

use crate::arena::{self, Chain};
use crate::client::Cx;
use crate::fdio::{kbuf, sigpipe, Iov};
use crate::kstore;
use crate::lock::YLock;

const EPERM: i64 = -1;
const ENOENT: i64 = -2;
const EBADF: i64 = -9;
const EAGAIN: i64 = -11;
const EFAULT: i64 = -14;
const EINVAL: i64 = -22;
const ENOTTY: i64 = -25;
const EPIPE: i64 = -32;
const EMSGSIZE: i64 = -90;
const ENOBUFS: i64 = -105;
const EPROTOTYPE: i64 = -91;
const ENOPROTOOPT: i64 = -92;
const EPROTONOSUPPORT: i64 = -93;
const EOPNOTSUPP: i64 = -95;
const EADDRINUSE: i64 = -98;
const EISCONN: i64 = -106;
const ENOTCONN: i64 = -107;
const ETOOMANYREFS: i64 = -109;
const ECONNREFUSED: i64 = -111;
const ENOTSOCK: i64 = -88;
const ERESTARTSYS: i64 = -512;

const AF_UNIX: u16 = 1;
const SOCK_STREAM: u32 = 1;
const SOCK_DGRAM: u32 = 2;
const SOCK_SEQPACKET: u32 = 5;
const SOCK_NONBLOCK: u64 = 0x800;
const SOCK_CLOEXEC: u64 = 0x80000;
const SOL_SOCKET: u32 = 1;
const SCM_RIGHTS: i32 = 1;
const SCM_CREDENTIALS: i32 = 2;

const MSG_PEEK: u64 = 0x2;
const MSG_CTRUNC: u32 = 0x8;
const MSG_TRUNC: u32 = 0x20;
const MSG_DONTWAIT: u64 = 0x40;
const MSG_NOSIGNAL: u64 = 0x4000;
const MSG_CMSG_CLOEXEC: u64 = 0x4000_0000;

/// Bytes a direction buffers before writers wait (Linux's default `wmem`).
const BUFFER_LIMIT: usize = 212_992;
/// Most descriptors one message may carry (`SCM_MAX_FD`).
const MAX_FDS: usize = 253;
/// wave9 GX3: most messages waiting in one direction (each takes at least one arena unit:
/// counts like Linux's per-message overhead, so tiny sends cannot fill the arena).
const QSEGS_MAX: usize = 2048;

const POLLIN: u32 = 0x1;
const POLLOUT: u32 = 0x4;
const POLLHUP: u32 = 0x10;
const POLLRDHUP: u32 = 0x2000;

// w26-n begin: datagram sockets
const AF_UNSPEC: u16 = 0;
const MSG_OOB: u64 = 0x1;
/// `recv` flag: answer the datagram's whole length (`MSG_TRUNC` as a flag in, not out).
const MSG_TRUNC_IN: u64 = 0x20;
/// Linux's `sysctl_wmem_max`/`rmem_max` and the floors of `SO_SNDBUF`/`SO_RCVBUF`.
const WMEM_MAX: u32 = 212_992;
const SOCK_MIN_SNDBUF: u32 = 4608;
const SOCK_MIN_RCVBUF: u32 = 2304;
/// `net.unix.max_dgram_qlen` as Ubuntu boots with it (systemd's `50-default.conf`; the
/// kernel's own default is 10): a receiver holding more than this many datagrams makes
/// senders wait (`EAGAIN`), unless the sender is its connected peer and it the sender's.
/// lx-proc shows it as `/proc/sys/net/unix/max_dgram_qlen`.
pub const MAX_DGRAM_QLEN: usize = 512;
/// A datagram socket's peer that closed (`send` answers `ECONNREFUSED` once, as Linux).
const DEAD: u64 = u64::MAX;
/// What [`read_dest`] answers when a path name's node can only be found in the caller's
/// context: the call goes back to the kernel, which resolves it (or asks vfs-server).
const NEED_KERNEL: i64 = i64::MIN + 7;
const CAP_SETGID: u64 = 1 << 6;
const CAP_SETUID: u64 = 1 << 7;
const CAP_NET_ADMIN: u64 = 1 << 12;
const CAP_SYS_ADMIN: u64 = 1 << 21;

/// What a datagram costs its sender's send buffer while it waits to be read: Linux's
/// `skb->truesize` for a Unix datagram of `len` bytes (the `sk_buff`, the head's slab size
/// with its `skb_shared_info`, the page fragments beyond `SKB_MAX_ALLOC`). Senders wait
/// when their datagrams in flight reach `SO_SNDBUF`, as on Linux (278 one-byte datagrams
/// to a peer that does not read).
fn truesize(len: usize) -> usize {
    const SKB_MAX_ALLOC: usize = 16384 - 320;
    let frags = if len > SKB_MAX_ALLOC { ((((len - SKB_MAX_ALLOC).min(17 * 4096)) + 4095) & !4095).min(len) } else { 0 };
    let head = len - frags;
    256 + (head + 320).max(512).next_power_of_two() + frags
}

/// A socket's send buffer use (w26-n): bytes of its datagrams not read yet. Shared with
/// the datagrams in flight, which give their charge back when read even after the
/// socket closed (`sid` 0 then: nobody to wake).
struct Wmem {
    sid: AtomicU64,
    bytes: AtomicU64,
}

impl Wmem {
    fn new(sid: u64) -> Arc<Wmem> {
        Arc::new(Wmem { sid: AtomicU64::new(sid), bytes: AtomicU64::new(0) })
    }

    /// A datagram's charge back (changed only under the owner's lock).
    fn sub(&self, c: u32) {
        self.bytes.store(self.bytes.load(Ordering::Relaxed).saturating_sub(c as u64), Ordering::Relaxed);
    }

    fn get(&self) -> usize {
        self.bytes.load(Ordering::Relaxed) as usize
    }
}

/// w26-n review 1: what a box (a datagram socket's receive queue) holds at most, in bytes
/// of the arena (data and metadata): a full box makes senders wait as a full queue does.
/// Linux has no such cap (its senders' `SO_SNDBUF` and `max_dgram_qlen` bound a queue, at
/// some 109 MB); here all queues share one arena. A box that holds nothing always takes
/// one datagram (the largest a send buffer allows).
const BOX_MAX: usize = 1 << 20;
/// What one user's datagrams not read yet may take of the arena (root's are not capped
/// apart from [`DGRAM_MAX`]): beyond it, sends fail with `ENOBUFS` (as a failed `skb`
/// allocation on Linux).
const UID_DGRAM_MAX: u64 = 16 << 20;
/// What all datagrams not read yet may take of the arena (128 MiB): the rest stays for
/// connections (D-Bus, Wayland, X), which datagrams can never fill.
const DGRAM_MAX: u64 = 48 << 20;

/// w26-n review 1: the arena bytes of datagrams not read yet, all and by user.
static DG_TOTAL: AtomicU64 = AtomicU64::new(0);
static DG_UID: YLock<BTreeMap<u32, u64>> = YLock::new(BTreeMap::new());

/// What a datagram takes of the arena: its bytes and its metadata.
fn arena_cost(len: usize, nfds: usize) -> u64 {
    (len + 32 + nfds * 12) as u64
}

/// Takes `c` arena bytes for a datagram of user `uid`: false (nothing taken) when over the
/// user's or the overall cap.
fn dg_take(uid: u32, c: u64) -> bool {
    if DG_TOTAL.load(Ordering::Relaxed) + c > DGRAM_MAX {
        return false;
    }
    let mut m = DG_UID.lock();
    let e = m.entry(uid).or_insert(0);
    if uid != 0 && *e + c > UID_DGRAM_MAX {
        if *e == 0 {
            m.remove(&uid);
        }
        return false;
    }
    *e += c;
    DG_TOTAL.fetch_add(c, Ordering::Relaxed);
    true
}

/// What a restart finds taken again (over the caps or not).
#[allow(dead_code)] // (linux-server never restores)
fn dg_force(uid: u32, c: u64) {
    *DG_UID.lock().entry(uid).or_insert(0) += c;
    DG_TOTAL.fetch_add(c, Ordering::Relaxed);
}

/// Gives back what [`dg_take`] took.
fn dg_give(uid: u32, c: u64) {
    if c == 0 {
        return;
    }
    let mut m = DG_UID.lock();
    if let Some(e) = m.get_mut(&uid) {
        *e = e.saturating_sub(c);
        if *e == 0 {
            m.remove(&uid);
        }
    }
    let t = DG_TOTAL.load(Ordering::Relaxed);
    DG_TOTAL.store(t.saturating_sub(c), Ordering::Relaxed);
}

/// A datagram's charges, given back when it is read or goes: its sender's send buffer and
/// the arena bytes its user took.
struct Charge {
    wm: Arc<Wmem>,
    c: u32,
    uid: u32,
    cost: u64,
}

impl Charge {
    fn give_back(self) -> Arc<Wmem> {
        self.wm.sub(self.c);
        dg_give(self.uid, self.cost);
        self.wm
    }
}
// w26-n end

/// `struct ucred`.
#[derive(Clone, Copy, PartialEq, Eq)]
struct Ucred {
    pid: u32,
    uid: u32,
    gid: u32,
}

impl Ucred {
    fn of(c: &LxCall) -> Self {
        Self { pid: c.tgid as u32, uid: c.euid, gid: c.egid }
    }

    /// w26-n: what `SCM_CREDENTIALS` carries by default: the process and its real IDs (as
    /// Linux's `scm_send`; `SO_PEERCRED` has the effective ones, [`Ucred::of`]).
    fn scm_of(c: &LxCall) -> Self {
        Self { pid: c.tgid as u32, uid: c.uid, gid: c.gid }
    }

    fn bytes(&self) -> [u8; 12] {
        let mut b = [0u8; 12];
        b[0..4].copy_from_slice(&self.pid.to_le_bytes());
        b[4..8].copy_from_slice(&self.uid.to_le_bytes());
        b[8..12].copy_from_slice(&self.gid.to_le_bytes());
        b
    }
}

/// A socket name: a path (as given, and its node: number and generation word) or an
/// abstract name.
#[derive(Clone)]
enum Addr {
    Path { shown: Vec<u8>, ino: u64, gen: u64 },
    Abstract(Vec<u8>),
}

impl Addr {
    /// The name's key in [`Unix::names`] for a socket of network namespace `ns`.
    ///
    /// w26-n review 1: a path name's node is its number and generation word (24-O's
    /// `gen_word`: a number ZFS hands out again after an unlink is another node, Linux's
    /// `ECONNREFUSED`). The numbers are one space: pool objects, tmpfs and bind mounts (pool
    /// trees) plain, FUSE nodes tagged with their connection (generation 0, as 24-O), so a
    /// node on another mount never has a pool node's key. An abstract name is its network
    /// namespace's (Linux: `sock_net`), from [`LxCall::net_ns`] when the socket was made.
    fn key(&self, ns: u32) -> Vec<u8> {
        match self {
            Addr::Path { ino, gen, .. } => {
                let mut k = alloc::vec![1u8];
                k.extend_from_slice(&ino.to_le_bytes());
                k.extend_from_slice(&gen.to_le_bytes());
                k
            }
            Addr::Abstract(name) => {
                let mut k = alloc::vec![0u8];
                k.extend_from_slice(&ns.to_le_bytes());
                k.extend_from_slice(name);
                k
            }
        }
    }

    fn sockaddr(addr: Option<&Addr>) -> Vec<u8> {
        let mut b = AF_UNIX.to_le_bytes().to_vec();
        match addr {
            Some(Addr::Path { shown, .. }) => {
                b.extend_from_slice(shown);
                b.push(0);
            }
            Some(Addr::Abstract(name)) => {
                b.push(0);
                b.extend_from_slice(name);
            }
            None => {}
        }
        b
    }
}

/// One send: the descriptors (kernel tokens) and credentials with its bytes (wave9 GX3:
/// the bytes are in the queue's arena chain, segment for segment).
struct Segment {
    fds: Vec<u64>,
    /// The slots of the Unix sockets among `fds` (for the cycle rule).
    unix_in: Vec<u32>,
    cred: Ucred,
    /// w26-n: a datagram's: the sender's name when it sent it (`recvfrom` shows it), the
    /// sender (its id then) and what it charges the sender's send buffer until read.
    from: Option<Addr>,
    sender: u64,
    charge: u32,
    wm: Option<Arc<Wmem>>,
    /// w26-n review 1: the user whose arena quota it takes and how much ([`dg_take`]).
    quid: u32,
    cost: u64,
}

impl Segment {
    /// w26-n review 1: its charges, once.
    fn take_charge(&mut self) -> Option<Charge> {
        let wm = self.wm.take()?;
        Some(Charge { wm, c: self.charge, uid: self.quid, cost: core::mem::take(&mut self.cost) })
    }

    fn plain(fds: Vec<u64>, unix_in: Vec<u32>, cred: Ucred) -> Self {
        Segment { fds, unix_in, cred, from: None, sender: 0, charge: 0, wm: None, quid: 0, cost: 0 }
    }
}

/// One direction of a connection.
#[derive(Default)]
struct Queue {
    segs: VecDeque<Segment>,
    /// wave9 GX3: the bytes, one arena segment per [`Segment`] (with its descriptors and
    /// credentials as the segment's metadata, for a restarted lx-ipc).
    chain: Chain,
    /// The writing side shut down or closed: readers see end-of-file once drained.
    write_closed: bool,
    /// The reading side closed: writers get `EPIPE`.
    read_closed: bool,
}

/// A connection: side `s` (socket `socks[s]`) reads `q[s]` and writes `q[1 - s]`.
struct Pair {
    q: [Queue; 2],
    socks: [u64; 2],
}

impl Queue {
    /// Data bytes of segment `i` not taken yet.
    fn seg_data(&self, a: &arena::Arena, i: usize) -> &'static [u8] {
        let d = self.chain.data(a, i);
        let p = if i == 0 { self.chain.head_pos as usize } else { 0 };
        // SAFETY: the arena lives for the process ('static); the segment is ours under the
        // owner's lock while the slice is used
        unsafe { core::slice::from_raw_parts(d.as_ptr().add(p.min(d.len())), d.len() - p.min(d.len())) }
    }

    /// Takes `n` bytes from the front: segments emptied go (a segment whose descriptors
    /// were not taken stays).
    fn consume(&mut self, n: usize) {
        let mut left = n.min(self.chain.bytes);
        while let Some(h) = self.chain.segs.front() {
            let avail = (h.len - self.chain.head_pos) as usize;
            if left < avail {
                self.chain.head_pos += left as u32;
                self.chain.bytes -= left;
                return;
            }
            if !self.segs.front().is_some_and(|s| s.fds.is_empty()) {
                // (descriptors not taken: only its bytes go)
                self.chain.head_pos += avail as u32;
                self.chain.bytes -= avail;
                return;
            }
            if left == 0 && avail > 0 {
                return;
            }
            left -= avail;
            self.chain.pop_front();
            self.segs.pop_front();
        }
    }

    /// Takes the head segment out.
    fn pop(&mut self) -> Option<Segment> {
        let s = self.segs.pop_front()?;
        self.chain.pop_front();
        Some(s)
    }

    /// Empties the queue: the descriptors still in it.
    fn drain(&mut self) -> Vec<u64> {
        let mut fds = Vec::new();
        for mut s in self.segs.drain(..) {
            fds.append(&mut s.fds);
            // (w26-n: a datagram's charge goes back to its sender)
            if let Some(c) = s.take_charge() {
                c.give_back();
            }
        }
        self.chain.clear();
        fds
    }

    /// wave9 GX3: a segment's metadata: credentials, the descriptors' tokens, the slots of
    /// the Unix sockets among them.
    fn meta(seg: &Segment) -> Vec<u8> {
        let mut m = Vec::with_capacity(16 + seg.fds.len() * 8 + seg.unix_in.len() * 4);
        m.extend_from_slice(&seg.cred.bytes());
        m.extend_from_slice(&(seg.fds.len() as u16).to_le_bytes());
        m.extend_from_slice(&(seg.unix_in.len() as u16).to_le_bytes());
        for t in &seg.fds {
            m.extend_from_slice(&t.to_le_bytes());
        }
        for s in &seg.unix_in {
            m.extend_from_slice(&s.to_le_bytes());
        }
        // w26-n: a datagram's sender, charge and name (absent for a stream's segment)
        if seg.sender != 0 || seg.from.is_some() {
            let mut w = kstore::W::new(0);
            w.u64(seg.sender).u32(seg.charge);
            addr_rec(&mut w, seg.from.as_ref());
            m.extend_from_slice(&w.0[1..]);
        }
        m
    }

    /// The segment a restored metadata describes (`None`: damaged).
    #[allow(dead_code)] // (linux-server never restores)
    fn seg_of(m: &[u8]) -> Option<Segment> {
        let mut r = kstore::R::new(m);
        let cred = Ucred { pid: r.u32()?, uid: r.u32()?, gid: r.u32()? };
        let (nf, nu) = (r.u16()? as usize, r.u16()? as usize);
        if nf > MAX_FDS || nu > nf {
            return None;
        }
        let mut fds = Vec::with_capacity(nf);
        for _ in 0..nf {
            fds.push(r.u64()?);
        }
        let mut unix_in = Vec::with_capacity(nu);
        for _ in 0..nu {
            unix_in.push(r.u32()?);
        }
        let mut seg = Segment::plain(fds, unix_in, cred);
        // w26-n: a datagram's trailer (the sender's charge goes back to the restored
        // socket of that id, `restore`)
        if let Some(sender) = r.u64() {
            seg.sender = sender;
            seg.charge = r.u32()?;
            seg.from = addr_parse(&mut r)?;
        }
        Some(seg)
    }

    /// Data bytes waiting.
    fn bytes(&self) -> usize {
        self.chain.bytes
    }

    /// w26-n review 1: a box past [`BOX_MAX`] (one that holds something).
    fn over_box(&self) -> bool {
        !self.segs.is_empty() && self.chain.bytes + self.segs.len() * 32 >= BOX_MAX
    }

    /// w26-n review 1: a box with room again (for the senders waiting for it).
    fn box_room(&self) -> bool {
        self.segs.len() <= MAX_DGRAM_QLEN && !self.over_box()
    }

    fn flags(&self) -> u8 {
        self.write_closed as u8 | (self.read_closed as u8) << 1
    }
}

enum State {
    Unconnected,
    Listening { pending: VecDeque<u64>, cred: Ucred },
    Connected { pair: u64, side: usize, peer_cred: Ucred, peer_addr: Option<Addr> },
    /// w26-n: a datagram socket (always, from its start): `rq` its box (the connection
    /// record whose queue 0 it reads), `peer` the socket `connect` or `socketpair` gave it
    /// (0 none, [`DEAD`] one that closed), its name then, its credentials (`socketpair`
    /// only, as Linux), and the sockets whose peer it is.
    Dgram { rq: u64, peer: u64, peer_addr: Option<Addr>, peer_cred: Option<Ucred>, rpeers: Vec<u64> },
}

/// What a waiting receiver does with what it gets.
#[derive(Clone, Copy, PartialEq, Eq)]
enum RecvKind {
    /// `read`/`readv`: descriptors that arrive are closed.
    Read,
    /// `recvfrom(.., src, addrlen)` (w26-n: the address buffer too).
    From(u64, u64),
    /// `recvmsg(msg)`; `mmsg`: one of `recvmmsg`'s (its length goes after it).
    Msg { msg: u64, mmsg: bool },
}

/// A call waiting on a socket (its call is pending; `c` is the call as the kernel gave it).
enum Wait {
    Recv { c: LxCall, iov: Iov, kind: RecvKind, flags: u64 },
    /// (`tokrec`: the record of its descriptors' tokens, 0 none; w26-n: a datagram's
    /// destination (`None`: the peer) and the credentials it carries)
    Send { c: LxCall, iov: Iov, total: usize, done: usize, flags: u64, fds: Vec<u64>, unix_in: Vec<u32>, mmsg: Option<u64>, tokrec: u64, dest: Option<Addr>, cred: Ucred },
    Accept { c: LxCall, addr: u64, len: u64, flags: u64 },
}

impl Wait {
    fn call(&self) -> &LxCall {
        match self {
            Wait::Recv { c, .. } | Wait::Send { c, .. } | Wait::Accept { c, .. } => c,
        }
    }
}

struct Sock {
    ty: u32,
    state: State,
    local: Option<Addr>,
    passcred: bool,
    shut_rd: bool,
    /// wave12 GFN: FreeBSD's `SO_NOSIGPIPE` (sends act as with `MSG_NOSIGNAL`; not kept
    /// across an lx-ipc restart).
    nosigpipe: bool,
    /// Its slot (none while it waits in a listener's queue).
    slot: Option<u32>,
    ino: u64,
    waits: VecDeque<Wait>,
    /// wave9 GX3: the listener whose queue it waits in (0: none), and its place there.
    listener: u64,
    seq: u64,
    /// w26-n: `shutdown(SHUT_WR)` of a datagram socket (a connection's is its queue's
    /// `write_closed`); `SO_SNDBUF`/`SO_RCVBUF` as Linux shows them (not kept across a
    /// restart); its datagrams not read yet.
    shut_wr: bool,
    sndbuf: u32,
    rcvbuf: u32,
    wmem: Arc<Wmem>,
    /// w26-n review 1: the network namespace it was made in (its abstract names').
    ns: u32,
}

impl Sock {
    /// w26-n: whether it is a datagram socket's state.
    fn dgram(&self) -> bool {
        matches!(self.state, State::Dgram { .. })
    }

    /// w26-n: a datagram socket's peer (0 none, [`DEAD`]).
    fn peer(&self) -> u64 {
        match self.state {
            State::Dgram { peer, .. } => peer,
            _ => 0,
        }
    }
}

struct Unix {
    socks: BTreeMap<u64, Sock>,
    by_slot: BTreeMap<u32, u64>,
    pairs: BTreeMap<u64, Pair>,
    names: BTreeMap<Vec<u8>, u64>,
    /// wave9 GX3: the next place in a listener's queue (restarts keep the order).
    seq: u64,
    /// w26-n: datagram senders waiting for room in a receiver's queue, by receiver, and
    /// the receiver each waits for (review 1: each once, in their order; a closing sender
    /// leaves; room wakes them one at a time).
    blocked_on: BTreeMap<u64, VecDeque<u64>>,
    blocked_at: BTreeMap<u64, u64>,
    /// w26-n: the next autobind name (5 hex digits).
    autobind: u32,
}

static U: YLock<Unix> = YLock::new(Unix { socks: BTreeMap::new(), by_slot: BTreeMap::new(), pairs: BTreeMap::new(), names: BTreeMap::new(), seq: 1, blocked_on: BTreeMap::new(), blocked_at: BTreeMap::new(), autobind: 1 });

/// Work for after the lock: answers, tokens to let go, `SIGPIPE`s.
#[derive(Default)]
struct After {
    done: Vec<(u64, i64)>,
    drop: Vec<u64>,
    pipe: Vec<u64>,
    /// wave9 GX3: token records to clear once the tokens are queued (written) or let go.
    rel: Vec<u64>,
}

impl After {
    fn run(self) {
        if !self.drop.is_empty() {
            drop_tokens(&self.drop);
        }
        for id in self.rel {
            kstore::release(id);
        }
        for tgid in self.pipe {
            sigpipe(tgid, 0);
        }
        for (id, r) in self.done {
            let _ = sys::lx_complete(id, r);
        }
    }
}

fn drop_tokens(t: &[u64]) {
    for chunk in t.chunks(512) {
        let _ = sys::lx_obj(LX_OBJ_DROP, chunk.as_ptr() as u64, chunk.len() as u64, 0);
    }
}

impl Unix {
    /// w26-n review 1: sender `s` waits for room in receiver `r`'s box.
    fn block(&mut self, r: u64, s: u64) {
        match self.blocked_at.insert(s, r) {
            Some(old) if old == r => return,
            Some(old) => self.unblock_in(old, s),
            None => {}
        }
        self.blocked_on.entry(r).or_default().push_back(s);
    }

    fn unblock_in(&mut self, r: u64, s: u64) {
        if let Some(v) = self.blocked_on.get_mut(&r) {
            v.retain(|&x| x != s);
            if v.is_empty() {
                self.blocked_on.remove(&r);
            }
        }
    }

    /// The first sender waiting for receiver `r` (which no longer waits for it).
    fn pop_blocked(&mut self, r: u64) -> Option<u64> {
        let v = self.blocked_on.get_mut(&r)?;
        let s = v.pop_front();
        if v.is_empty() {
            self.blocked_on.remove(&r);
        }
        let s = s?;
        self.blocked_at.remove(&s);
        Some(s)
    }

    /// The senders waiting for receiver `r` (which no longer wait for it).
    fn unblock_all(&mut self, r: u64) -> Vec<u64> {
        let v: Vec<u64> = self.blocked_on.remove(&r).map_or_else(Vec::new, |v| v.into_iter().collect());
        for s in &v {
            if self.blocked_at.get(s) == Some(&r) {
                self.blocked_at.remove(s);
            }
        }
        v
    }

    /// Sender `s` closed: it waits for nobody.
    fn unblock_sender(&mut self, s: u64) {
        if let Some(r) = self.blocked_at.remove(&s) {
            self.unblock_in(r, s);
        }
    }

    /// (w26-n review 1: of network namespace `ns`, for its abstract names)
    fn new_sock(&mut self, ty: u32, ns: u32) -> u64 {
        let sid = kstore::id();
        let mut sock = Sock { ty, state: State::Unconnected, local: None, passcred: false, shut_rd: false, nosigpipe: false, slot: None, ino: 0x5000_0000 + sid, waits: VecDeque::new(), listener: 0, seq: 0, shut_wr: false, sndbuf: WMEM_MAX, rcvbuf: WMEM_MAX, wmem: Wmem::new(sid), ns };
        if ty == SOCK_DGRAM {
            // w26-n: its own receive queue, written before the socket that names it
            let rq = self.new_pair(sid, 0);
            self.persist_pair(rq);
            sock.state = State::Dgram { rq, peer: 0, peer_addr: None, peer_cred: None, rpeers: Vec::new() };
        }
        self.socks.insert(sid, sock);
        self.persist_sock(sid);
        sid
    }

    /// A new connection between sockets `x` (side 0) and `y` (side 1): its id.
    fn new_pair(&mut self, x: u64, y: u64) -> u64 {
        let pid = kstore::id();
        self.pairs.insert(pid, Pair { q: [Queue::default(), Queue::default()], socks: [x, y] });
        pid
    }

    /// wave9 GX3: writes socket `sid`'s record (what it is, its state and names).
    fn persist_sock(&self, sid: u64) {
        if !kstore::kept(sid) {
            return;
        }
        let Some(s) = self.socks.get(&sid) else { return };
        let mut w = kstore::W::new(kstore::K_USOCK);
        let none = Ucred { pid: 0, uid: 0, gid: 0 };
        // (w26-n: a datagram socket is state 3: its box as the connection, side 0, its peer
        // in the place of the listener queue's order, which it never has)
        let (st, pair, side, cred, peer, seq) = match &s.state {
            State::Unconnected => (0u8, 0u64, 0u8, none, None, s.seq),
            State::Listening { cred, .. } => (1, 0, 0, *cred, None, s.seq),
            State::Connected { pair, side, peer_cred, peer_addr } => (2, *pair, *side as u8, *peer_cred, peer_addr.as_ref(), s.seq),
            State::Dgram { rq, peer, peer_addr, peer_cred, .. } => (3, *rq, peer_cred.is_some() as u8, peer_cred.unwrap_or(none), peer_addr.as_ref(), *peer),
        };
        w.u8(s.ty as u8).u8(st).u8(s.passcred as u8 | (s.shut_rd as u8) << 1 | (s.shut_wr as u8) << 2).u64(s.ino).u64(pair).u8(side).u64(s.listener).u64(seq).raw(&cred.bytes());
        addr_rec(&mut w, s.local.as_ref());
        addr_rec(&mut w, peer);
        // (review 1: appended: its network namespace)
        w.u32(s.ns);
        kstore::put_logged(sid, &w.0);
    }

    /// wave9 GX3: writes connection `pid`'s record (its two queues: where their bytes are in
    /// the arena), then lets go of the arena space its changes freed.
    fn persist_pair(&mut self, pid: u64) {
        let Some(p) = self.pairs.get_mut(&pid) else { return };
        if kstore::kept(pid) {
            let mut w = kstore::W::new(kstore::K_UPAIR);
            w.u64(p.socks[0]).u64(p.socks[1]);
            for q in &p.q {
                w.u8(q.flags()).raw(&q.chain.image());
            }
            if !kstore::put_logged(pid, &w.0) {
                // (the old record still names the space freed: it stays taken)
                return;
            }
        }
        let a = arena::get();
        p.q[0].chain.release(a);
        p.q[1].chain.release(a);
    }

    /// Connection `pid` is gone: its queues' descriptors (to let go), bytes and record.
    fn dispose_pair(&mut self, pid: u64) -> Vec<u64> {
        let Some(mut p) = self.pairs.remove(&pid) else { return Vec::new() };
        let mut fds = p.q[0].drain();
        fds.append(&mut p.q[1].drain());
        let a = arena::get();
        p.q[0].chain.release(a);
        p.q[1].chain.release(a);
        kstore::release(pid);
        fds
    }

    fn pair_of(&self, sid: u64) -> Option<(u64, usize)> {
        match self.socks.get(&sid)?.state {
            State::Connected { pair, side, .. } => Some((pair, side)),
            _ => None,
        }
    }

    /// w26-n: the queue socket `sid` reads: its connection's side, or its box.
    fn rq_of(&self, sid: u64) -> Option<(u64, usize)> {
        match self.socks.get(&sid)?.state {
            State::Connected { pair, side, .. } => Some((pair, side)),
            State::Dgram { rq, .. } => Some((rq, 0)),
            _ => None,
        }
    }

    /// w26-n: datagram socket `sid`'s receive queue.
    fn dq(&self, sid: u64) -> Option<&Queue> {
        match self.socks.get(&sid)?.state {
            State::Dgram { rq, .. } => self.pairs.get(&rq).map(|p| &p.q[0]),
            _ => None,
        }
    }

    /// w26-n: whether datagram socket `to` takes no more from `from` now (Linux's
    /// `unix_recvq_full` unless the two are connected to each other).
    fn dgram_full_for(&self, to: u64, from: u64) -> bool {
        let Some(t) = self.socks.get(&to) else { return false };
        self.dq(to).is_some_and(|q| (t.peer() != from && q.segs.len() > MAX_DGRAM_QLEN) || q.over_box())
    }

    /// The socket's poll bits (as the kernel's `UnixSocket::poll_events`).
    fn events(&self, sid: u64) -> u32 {
        let Some(s) = self.socks.get(&sid) else { return POLLHUP };
        match &s.state {
            State::Listening { pending, .. } => {
                if pending.is_empty() {
                    0
                } else {
                    POLLIN
                }
            }
            State::Connected { pair, side, .. } => {
                let p = &self.pairs[pair];
                let (readable, eof) = (!p.q[*side].segs.is_empty(), p.q[*side].write_closed);
                let (room, peer_gone) = (p.q[1 - side].bytes() < BUFFER_LIMIT && p.q[1 - side].segs.len() < QSEGS_MAX, p.q[1 - side].read_closed);
                let mut ev = 0;
                if readable || eof || s.shut_rd {
                    ev |= POLLIN;
                }
                if eof {
                    ev |= POLLRDHUP;
                }
                if room && !peer_gone {
                    ev |= POLLOUT;
                }
                if eof && peer_gone {
                    ev |= POLLHUP;
                }
                ev
            }
            State::Unconnected => POLLOUT | POLLHUP,
            // w26-n: Linux's `unix_dgram_poll`
            State::Dgram { peer, .. } => {
                let mut ev = 0;
                if self.dq(sid).is_some_and(|q| !q.segs.is_empty()) {
                    ev |= POLLIN;
                }
                if s.shut_rd {
                    ev |= POLLIN | POLLRDHUP;
                }
                if s.shut_rd && s.shut_wr {
                    ev |= POLLHUP;
                }
                // writable: a quarter of the send buffer free, and a connected peer that is
                // not full (unless it is connected back)
                let mut writable = s.wmem.get() * 4 <= s.sndbuf as usize;
                if writable && *peer != 0 && *peer != DEAD && self.dgram_full_for(*peer, sid) {
                    writable = false;
                }
                if writable {
                    ev |= POLLOUT;
                }
                ev
            }
        }
    }

    fn publish(&self, sid: u64, event: bool) {
        if let Some(slot) = self.socks.get(&sid).and_then(|s| s.slot) {
            let size = self.rq_of(sid).map_or(0, |(p, side)| self.pairs[&p].q[side].bytes());
            crate::obj::set_ready_ev(slot, self.events(sid), size as u64, event);
        }
    }

    /// Whether Unix sockets wait in `sid`'s receive queue (or, listening, in a pending
    /// connection's).
    fn holds_unix_in_flight(&self, sid: u64) -> bool {
        let in_queue = |pair: u64, side: usize| self.pairs.get(&pair).is_some_and(|p| p.q[side].segs.iter().any(|s| !s.unix_in.is_empty()));
        match &self.socks.get(&sid).map(|s| &s.state) {
            Some(State::Connected { pair, side, .. }) => in_queue(*pair, *side),
            Some(State::Dgram { rq, .. }) => in_queue(*rq, 0),
            Some(State::Listening { pending, .. }) => pending.iter().any(|&p| self.pair_of(p).is_some_and(|(pair, side)| in_queue(pair, side))),
            _ => false,
        }
    }
}
// ----------------------------------------------------------------------
// Receiving and sending
// ----------------------------------------------------------------------

/// What one receive took.
struct Got {
    data: Vec<u8>,
    fds: Vec<u64>,
    cred: Option<Ucred>,
    truncated: bool,
    /// w26-n: a datagram's: its whole length (`MSG_TRUNC` in the flags answers it), its
    /// sender's name (`Some(None)`: none), and its charge given back to its sender.
    full: usize,
    from: Option<Option<Addr>>,
    released: Option<Charge>,
}

impl Got {
    fn empty() -> Self {
        Got { data: Vec::new(), fds: Vec::new(), cred: None, truncated: false, full: 0, from: None, released: None }
    }
}

/// Stream read: as many bytes as fit, never past a segment carrying descriptors once data
/// has been taken, and never beyond the first segment that carries some.
fn take_stream(q: &mut Queue, max: usize, peek: bool) -> Got {
    let a = arena::get();
    let mut data = Vec::new();
    let mut fds = Vec::new();
    let cred = q.segs.front().map(|s| s.cred);
    let mut i = 0;
    while data.len() < max && i < q.segs.len() {
        if !data.is_empty() && !q.segs[i].fds.is_empty() {
            break;
        }
        let d = q.seg_data(a, i);
        let take = d.len().min(max - data.len());
        data.extend_from_slice(&d[..take]);
        let seg = &mut q.segs[i];
        let had_fds = !seg.fds.is_empty();
        if !peek {
            fds.append(&mut seg.fds);
            seg.unix_in.clear();
        }
        i += 1;
        if had_fds {
            break;
        }
    }
    if !peek {
        q.consume(data.len());
    }
    let full = data.len();
    Got { data, fds, cred, truncated: false, full, ..Got::empty() }
}

/// Record read: one whole message (the rest of it is discarded if the buffer is short).
fn take_record(q: &mut Queue, max: usize, peek: bool, dgram: bool) -> Got {
    let d = q.seg_data(arena::get(), 0);
    let n = d.len().min(max);
    let data = d[..n].to_vec();
    let truncated = d.len() > n;
    let full = d.len();
    let head = q.segs.front().unwrap();
    let cred = Some(head.cred);
    let from = if dgram { Some(head.from.clone()) } else { None };
    if peek {
        return Got { data, fds: Vec::new(), cred, truncated, full, from, released: None };
    }
    let mut seg = q.pop().unwrap();
    let released = seg.take_charge();
    Got { data, fds: seg.fds, cred, truncated, full, from, released }
}

/// Takes from socket `sid`'s receive queue: `Ok(None)` if it would wait.
fn try_take(u: &mut Unix, sid: u64, max: usize, peek: bool) -> Result<Option<Got>, i64> {
    let (ty, shut_rd, dgram) = match u.socks.get(&sid) {
        Some(s) => (s.ty, s.shut_rd, s.dgram()),
        None => return Err(EBADF),
    };
    let Some((pair, side)) = u.rq_of(sid) else { return Err(ENOTCONN) };
    let q = &mut u.pairs.get_mut(&pair).unwrap().q[side];
    // (w26-n: a datagram socket shut for reading still gives what is queued, as Linux)
    if !q.segs.is_empty() && (!shut_rd || dgram) {
        let g = if ty == SOCK_STREAM { take_stream(q, max, peek) } else { take_record(q, max, peek, dgram) };
        return Ok(Some(g));
    }
    if q.write_closed || shut_rd {
        return Ok(Some(Got::empty()));
    }
    Ok(None)
}

/// w26-n: writes socket address `sa` for a receive's `msg_name`/`src_addr` (`ptr`, room
/// `cap`): truncated to the room, the full length answered (FreeBSD: the length copied).
fn name_out(cx: &Cx, ptr: u64, cap: usize, sa: &[u8]) -> Result<u32, i64> {
    if ptr == 0 {
        return Ok(0);
    }
    let fsa;
    let sa = if is_fbsd(cx) {
        fsa = crate::fbsd::sa_out(sa);
        &fsa[..]
    } else {
        sa
    };
    cx.copy_out_any(ptr, &sa[..sa.len().min(cap)])?;
    Ok(if is_fbsd(cx) { sa.len().min(cap) } else { sa.len() } as u32)
}

/// w26-n: a datagram's sender's name as `recvfrom` gives it: none (length 0) when the
/// sender had no name.
fn from_sockaddr(from: &Option<Addr>) -> Vec<u8> {
    match from {
        Some(a) => Addr::sockaddr(Some(a)),
        None => Vec::new(),
    }
}

/// Hands what a receive took to its caller (`cx`: the call, served now or completed later):
/// the bytes, the descriptors and credentials (`recvmsg`), the message header's fields.
fn deliver(cx: &Cx, iov: &Iov, kind: RecvKind, flags: u64, passcred: bool, mut g: Got, after: &mut After) -> i64 {
    if let Err(e) = iov.scatter(cx, &g.data) {
        after.drop.extend(g.fds);
        return e;
    }
    // (w26-n: MSG_TRUNC in the flags: a record's whole length, as Linux; a stream's take)
    let n = if flags & MSG_TRUNC_IN != 0 { g.full.max(g.data.len()) as i64 } else { g.data.len() as i64 };
    match kind {
        RecvKind::Read => {
            after.drop.extend(g.fds);
            n
        }
        RecvKind::From(addr, len_ptr) => {
            after.drop.extend(g.fds);
            if len_ptr != 0 {
                // w26-n: a datagram's sender (none: length 0, as for connected sockets)
                let r = match &g.from {
                    Some(from) if addr != 0 => cx.copy_in(len_ptr, 4).and_then(|b| name_out(cx, addr, u32::from_le_bytes(b[..4].try_into().unwrap()) as usize, &from_sockaddr(from))),
                    _ => Ok(0),
                };
                match r {
                    Ok(l) => {
                        let _ = cx.copy_out(len_ptr, &l.to_le_bytes());
                    }
                    Err(e) => return e,
                }
            }
            n
        }
        RecvKind::Msg { msg, mmsg } => {
            let r = (|| -> Result<i64, i64> {
                let mut hdr = msghdr_in(cx, msg)?;
                let (control, cap) = (Cx::u64_at(&hdr, 32), Cx::u64_at(&hdr, 40) as usize);
                let cred = if passcred { g.cred } else { None };
                // msg_namelen: a datagram's sender (w26-n), else 0 (connected sockets);
                // msg_controllen, msg_flags: the header goes back whole (one copy, through
                // the page when the kernel gave room). (Review 1: the name first: a name
                // that cannot be written fails the call before descriptors are installed;
                // they are let go.)
                let namelen = match &g.from {
                    Some(from) => match name_out(cx, Cx::u64_at(&hdr, 0), u32::from_le_bytes(hdr[8..12].try_into().unwrap()) as usize, &from_sockaddr(from)) {
                        Ok(n) => n,
                        Err(e) => {
                            after.drop.append(&mut g.fds);
                            return Err(e);
                        }
                    },
                    None => 0,
                };
                let (used, mut mflags) = build_control(cx, control, cap, core::mem::take(&mut g.fds), cred, flags & MSG_CMSG_CLOEXEC != 0, after)?;
                if g.truncated {
                    mflags |= MSG_TRUNC;
                }
                hdr[8..12].copy_from_slice(&namelen.to_le_bytes());
                hdr[40..48].copy_from_slice(&(used as u64).to_le_bytes());
                hdr[48..52].copy_from_slice(&mflags.to_le_bytes());
                msghdr_out(cx, msg, &hdr)?;
                if mmsg {
                    cx.copy_out(msg + 56, &(n as u32).to_le_bytes())?;
                    return Ok(1);
                }
                Ok(n)
            })();
            r.unwrap_or_else(|e| e)
        }
    }
}

/// Builds the received control messages into the caller's buffer: installs descriptors
/// (letting go of those that do not fit: `MSG_CTRUNC`) and adds credentials.
fn build_control(cx: &Cx, ptr: u64, cap: usize, fds: Vec<u64>, cred: Option<Ucred>, cloexec: bool, after: &mut After) -> Result<(usize, u32), i64> {
    let mut out = Vec::new();
    let mut flags = 0;
    if !fds.is_empty() {
        let room = if cap >= 16 { (cap - 16) / 4 } else { 0 };
        if room < fds.len() {
            flags |= MSG_CTRUNC;
        }
        let mut fds = fds;
        let extra = fds.split_off(room.min(fds.len()));
        after.drop.extend(extra);
        let mut nums = Vec::new();
        if !fds.is_empty() {
            let mut ents: Vec<u64> = Vec::with_capacity(fds.len() * 2);
            for &t in &fds {
                ents.push(t);
                ents.push(u64::MAX);
            }
            let r = sys::lx_obj(LX_OBJ_GIVE, cx.id, ents.as_mut_ptr() as u64, fds.len() as u64 | if cloexec { (0o2000000u64) << 32 } else { 0 });
            for i in 0..fds.len() {
                let fd = ents[i * 2 + 1];
                if fd == u64::MAX {
                    after.drop.push(ents[i * 2]);
                } else {
                    nums.push(fd as i32);
                }
            }
            if let Err(e) = r {
                if nums.is_empty() {
                    return Err(e);
                }
                flags |= MSG_CTRUNC;
            }
        }
        if !nums.is_empty() {
            let clen = 16 + 4 * nums.len();
            out.extend_from_slice(&(clen as u64).to_le_bytes());
            out.extend_from_slice(&(SOL_SOCKET as i32).to_le_bytes());
            out.extend_from_slice(&SCM_RIGHTS.to_le_bytes());
            for n in nums {
                out.extend_from_slice(&n.to_le_bytes());
            }
            out.resize(align8(out.len()), 0);
        }
    }
    if let Some(mut c) = cred {
        c.pid = crate::pid_seen(cx, c.pid); // wave16 GS: as the reader's PID namespace shows it
        if out.len() + 28 <= cap {
            out.extend_from_slice(&28u64.to_le_bytes());
            out.extend_from_slice(&(SOL_SOCKET as i32).to_le_bytes());
            out.extend_from_slice(&SCM_CREDENTIALS.to_le_bytes());
            out.extend_from_slice(&c.bytes());
            out.resize(align8(out.len()), 0);
        } else {
            flags |= MSG_CTRUNC;
        }
    }
    if is_fbsd(cx) {
        out = crate::fbsd::cmsgs_out(&out); // (the same lengths)
    }
    let used = out.len().min(cap);
    if used > 0 {
        cx.copy_out(ptr, &out[..used])?;
    }
    Ok((used, flags))
}

fn align8(n: usize) -> usize {
    (n + 7) & !7
}

/// The descriptors the `SCM_RIGHTS` messages of a control buffer name, kept by the kernel
/// from now on: `(tokens, slots of the Unix sockets among them, the SCM_CREDENTIALS the
/// sender claims, checked by [`claim_ok`])` (w26-n: the claim).
fn parse_control(cx: &Cx, ptr: u64, len: u64) -> Result<(Vec<u64>, Vec<(u32, u32)>, Option<Ucred>), i64> {
    if ptr == 0 || len < 16 {
        return Ok((Vec::new(), Vec::new(), None));
    }
    if len > 65536 {
        return Err(EINVAL);
    }
    let buf = cx.copy_in(ptr, len as usize)?;
    let buf = if is_fbsd(cx) { crate::fbsd::cmsgs_in(&buf).ok_or(EINVAL)? } else { buf };
    let mut fds: Vec<u64> = Vec::new();
    let mut claim = None;
    let mut off = 0;
    while off + 16 <= buf.len() {
        let clen = u64::from_le_bytes(buf[off..off + 8].try_into().unwrap()) as usize;
        let level = i32::from_le_bytes(buf[off + 8..off + 12].try_into().unwrap());
        let ty = i32::from_le_bytes(buf[off + 12..off + 16].try_into().unwrap());
        if clen < 16 || off + clen > buf.len() {
            return Err(EINVAL);
        }
        if level == SOL_SOCKET as i32 && ty == SCM_RIGHTS {
            for c in buf[off + 16..off + clen].chunks_exact(4) {
                let fd = i32::from_le_bytes([c[0], c[1], c[2], c[3]]);
                if fd < 0 {
                    return Err(EBADF);
                }
                fds.push(fd as u64);
                if fds.len() > MAX_FDS {
                    return Err(EINVAL);
                }
            }
        }
        // w26-n: SCM_CREDENTIALS: what the sender claims, taken only when Linux's rule
        // allows it (else EPERM); without one its own are attached
        if level == SOL_SOCKET as i32 && ty == SCM_CREDENTIALS && !is_fbsd(cx) {
            if clen != 16 + 12 {
                return Err(EINVAL);
            }
            let w = |o: usize| u32::from_le_bytes(buf[off + 16 + o..off + 20 + o].try_into().unwrap());
            let c = Ucred { pid: w(0), uid: w(4), gid: w(8) };
            claim = Some(claim_ok(cx, c)?);
        }
        off += align8(clen);
    }
    if fds.is_empty() {
        return Ok((Vec::new(), Vec::new(), claim));
    }
    // [fd, token, what] each; the kernel keeps them all or none
    let mut ents: Vec<u64> = Vec::with_capacity(fds.len() * 3);
    for &fd in &fds {
        ents.extend_from_slice(&[fd, 0, 0]);
    }
    sys::lx_obj(LX_OBJ_TAKE, cx.id, ents.as_mut_ptr() as u64, fds.len() as u64)?;
    let mut tokens = Vec::with_capacity(fds.len());
    let mut socks = Vec::new();
    for i in 0..fds.len() {
        tokens.push(ents[i * 3 + 1]);
        let what = ents[i * 3 + 2];
        if what >> 63 == 1 && (what >> 32) as u32 & 0xFFFF == LX_OBJ_KIND_UNIX {
            socks.push((what as u32, i as u32));
        }
    }
    Ok((tokens, socks, claim))
}

/// w26-n: an `SCM_CREDENTIALS` claim of call `cx`'s sender as Linux's `scm_check_creds`
/// takes it: its own process (or any with `CAP_SYS_ADMIN`, from the host's process view),
/// one of its real, effective or saved user IDs (any with `CAP_SETUID`), the same for the
/// group (`CAP_SETGID`); `EINVAL` for -1, else `EPERM`. The answer is the credentials as
/// the receiver gets them (the process by its system-wide number).
fn claim_ok(cx: &Cx, c: Ucred) -> Result<Ucred, i64> {
    let k = &cx.c;
    if c.uid == u32::MAX || c.gid == u32::MAX {
        return Err(EINVAL);
    }
    let own = c.pid as u64 == k.own_pid() || (!k.in_own_view() && c.pid as u64 == k.tgid);
    let pid = if own {
        k.tgid as u32
    } else if k.caps & CAP_SYS_ADMIN != 0 && !k.in_own_view() {
        c.pid
    } else {
        return Err(EPERM);
    };
    let uid_ok = [k.uid, k.euid, k.suid].contains(&c.uid) || k.caps & CAP_SETUID != 0;
    let gid_ok = [k.gid, k.egid, k.sgid].contains(&c.gid) || k.caps & CAP_SETGID != 0;
    if !uid_ok || !gid_ok {
        return Err(EPERM);
    }
    Ok(Ucred { pid, uid: c.uid, gid: c.gid })
}

/// Puts what a send carries into socket `sid`'s peer's queue: `Ok(bytes queued)` (maybe
/// fewer than `data`, for a stream with little room; 0 with nothing queued when there is no
/// room at all), `Err(EPIPE)` when the peer is gone. The descriptors go with the first
/// segment queued.
fn put(u: &mut Unix, sid: u64, data: &[u8], fds: &mut Vec<u64>, unix_in: &mut Vec<u32>, cred: Ucred) -> Result<usize, i64> {
    let ty = u.socks[&sid].ty;
    let Some((pair, side)) = u.pair_of(sid) else { return Err(ENOTCONN) };
    let q = &mut u.pairs.get_mut(&pair).unwrap().q[1 - side];
    if q.read_closed || q.write_closed {
        return Err(EPIPE);
    }
    let record = ty != SOCK_STREAM;
    let room = BUFFER_LIMIT.saturating_sub(q.bytes());
    let fits = if record { room >= data.len() || q.segs.is_empty() } else { room > 0 || data.is_empty() };
    if !fits || q.segs.len() >= QSEGS_MAX {
        return Ok(0);
    }
    let n = if record { data.len() } else { room.min(data.len()) };
    if n == 0 && fds.is_empty() && !record {
        return Ok(0);
    }
    let seg = Segment::plain(core::mem::take(fds), core::mem::take(unix_in), cred);
    // wave9 GX3: the bytes and the segment's metadata into the arena
    if !q.chain.push(arena::get(), &Queue::meta(&seg), &data[..n], 0) {
        *fds = seg.fds;
        *unix_in = seg.unix_in;
        return Err(ENOBUFS);
    }
    q.segs.push_back(seg);
    Ok(n)
}

/// After socket `sid`'s receive queue changed: waiting receivers on it get what is there,
/// waiting senders on its peer put what fits, until nothing moves.
fn settle(u: &mut Unix, sid: u64, after: &mut After) {
    let Some((pair, side)) = u.pair_of(sid) else { return };
    let mut pend = kstore::Pend::new();
    let socks = u.pairs[&pair].socks;
    for _ in 0..64 {
        let mut moved = false;
        // Receivers of this side
        let rsid = socks[side];
        let n = u.socks.get(&rsid).map_or(0, |s| s.waits.iter().filter(|w| matches!(w, Wait::Recv { .. })).count());
        for _ in 0..n {
            let Some(pos) = u.socks.get(&rsid).and_then(|s| s.waits.iter().position(|w| matches!(w, Wait::Recv { .. }))) else { break };
            let (max, peek) = match &u.socks[&rsid].waits[pos] {
                Wait::Recv { iov, flags, .. } => (iov.total(), flags & MSG_PEEK != 0),
                _ => unreachable!(),
            };
            match try_take(u, rsid, max, peek) {
                Ok(None) => break,
                r => {
                    let Some(Wait::Recv { c, iov, kind, flags }) = u.socks.get_mut(&rsid).unwrap().waits.remove(pos) else { unreachable!() };
                    let passcred = u.socks[&rsid].passcred;
                    let res = match r {
                        Ok(Some(g)) => {
                            if !g.fds.is_empty() && !peek {
                                // wave9 GX3: the removal is written before the descriptors
                                // are installed (and earlier answers with it)
                                u.persist_pair(pair);
                                kstore::flush(&mut pend);
                            }
                            let cx = Cx::from_call(&c, core::ptr::null_mut());
                            deliver(&cx, &iov, kind, flags, passcred, g, after)
                        }
                        Err(e) => e,
                        Ok(None) => unreachable!(),
                    };
                    if res > 0 && !peek {
                        // wave9 GX3: its answer if lx-ipc dies before it is given
                        pend.push((c.id, res));
                    }
                    after.done.push((c.id, res));
                    moved = true;
                    if peek {
                        continue;
                    }
                }
            }
        }
        // Senders of the other side, into this side's queue
        let wsid = socks[1 - side];
        loop {
            let Some(pos) = u.socks.get(&wsid).and_then(|s| s.waits.iter().position(|w| matches!(w, Wait::Send { .. }))) else { break };
            let Some(Wait::Send { c, iov, total, mut done, flags, mut fds, mut unix_in, mmsg, tokrec, dest, cred }) = u.socks.get_mut(&wsid).unwrap().waits.remove(pos) else { unreachable!() };
            let ty = u.socks[&wsid].ty;
            let want = if ty == SOCK_STREAM { (total - done).min(BUFFER_LIMIT) } else { total };
            let data = match iov.gather_later(c.id, done, want) {
                Ok(d) => d,
                Err(e) => {
                    after.drop.append(&mut fds);
                    after.done.push((c.id, if done > 0 { done as i64 } else { e }));
                    continue;
                }
            };
            match put(u, wsid, &data, &mut fds, &mut unix_in, cred) {
                Ok(0) if !(data.is_empty() && total == 0) => {
                    // Still no room: back in its place
                    u.socks.get_mut(&wsid).unwrap().waits.insert(pos, Wait::Send { c, iov, total, done, flags, fds, unix_in, mmsg, tokrec, dest, cred });
                    break;
                }
                Ok(n) => {
                    done += n;
                    moved = true;
                    if done >= total || ty != SOCK_STREAM {
                        let r = finish_send(&c, done as i64, mmsg);
                        pend.push((c.id, r));
                        after.rel.push(tokrec);
                        after.done.push((c.id, r));
                    } else {
                        if mmsg.is_none() {
                            pend.push((c.id, done as i64));
                        }
                        u.socks.get_mut(&wsid).unwrap().waits.insert(pos, Wait::Send { c, iov, total, done, flags, fds, unix_in, mmsg, tokrec, dest, cred });
                    }
                }
                Err(e) => {
                    after.drop.append(&mut fds);
                    if e == EPIPE && done == 0 && flags & MSG_NOSIGNAL == 0 {
                        after.pipe.push(c.tgid);
                    }
                    after.done.push((c.id, if done > 0 { done as i64 } else { e }));
                }
            }
        }
        if !moved {
            break;
        }
    }
    // wave9 GX3: the queues' change is written, then the waiting calls' answers
    u.persist_pair(pair);
    kstore::flush(&mut pend);
    u.publish(socks[0], true);
    u.publish(socks[1], true);
}

/// The result of a send that finished (for `sendmmsg`, its length goes after the header).
fn finish_send(c: &LxCall, n: i64, mmsg: Option<u64>) -> i64 {
    if let Some(m) = mmsg {
        let _ = sys::lx_write(c.id, m + 56, &(n as u32).to_le_bytes());
        return 1;
    }
    n
}

/// A receive on socket `sid` (`max` bytes into `iov`): at once, or pending.
fn recv(cx: &Cx, sid: u64, iov: Iov, kind: RecvKind, flags: u64) -> (i64, u64) {
    let mut after = After::default();
    let r = 'r: {
        let mut u = U.lock();
        let peek = flags & MSG_PEEK != 0;
        let nonblock = cx.nonblock() || flags & MSG_DONTWAIT != 0 || kbuf(cx);
        let dgram = u.socks.get(&sid).is_some_and(|s| s.dgram());
        if dgram {
            // w26-n: Linux: MSG_OOB is not for datagrams; a socket shut for reading with
            // nothing queued answers EAGAIN when it may not wait (0 when it may)
            if flags & MSG_OOB != 0 {
                break 'r (EOPNOTSUPP, 0);
            }
            if nonblock && u.dq(sid).is_some_and(|q| q.segs.is_empty()) {
                break 'r (EAGAIN, 0);
            }
        }
        match try_take(&mut u, sid, iov.total(), peek) {
            Err(e) => (e, 0),
            Ok(Some(mut g)) => {
                let passcred = u.socks[&sid].passcred;
                if !g.fds.is_empty() && !peek {
                    // wave9 GX3: descriptors installed cannot be installed again: the
                    // message's removal is written first (a crash then loses it: EIO)
                    kstore::partial(cx.page(), cx.id, 0);
                    if let Some((pair, _)) = u.rq_of(sid) {
                        u.persist_pair(pair);
                    }
                }
                let mut work = Dwork::default();
                if dgram && !peek {
                    let rel = g.released.take();
                    work.release(&u, rel);
                    work.shrank(&mut u, sid);
                }
                let r = deliver(cx, &iov, kind, flags, passcred, g, &mut after);
                if !peek {
                    if dgram {
                        dgram_pump(&mut u, work, &mut after);
                    } else {
                        settle(&mut u, sid, &mut after);
                    }
                    kstore::partial(cx.page(), cx.id, r);
                }
                (r, 0)
            }
            Ok(None) if nonblock => (EAGAIN, 0),
            Ok(None) => {
                u.socks.get_mut(&sid).unwrap().waits.push_back(Wait::Recv { c: cx.c, iov, kind, flags });
                (0, LX_REPLY_PENDING)
            }
        }
    };
    after.run();
    r
}

/// A send on socket `sid`: the bytes of `iov` with the descriptors of `control`.
fn send(cx: &Cx, sid: u64, iov: Iov, control: (u64, u64), flags: u64, mmsg: Option<u64>) -> (i64, u64) {
    let total = iov.total();
    let (ty, nosigpipe, sndbuf, dgram) = match U.lock().socks.get(&sid) {
        Some(s) => (s.ty, s.nosigpipe, s.sndbuf, s.dgram()),
        None => return (EBADF, 0),
    };
    // w26-n: write, writev, send on a datagram socket: to its peer
    if dgram {
        return dgram_send(cx, sid, iov, control, flags, mmsg, None);
    }
    // wave12 GFN: SO_NOSIGPIPE: no SIGPIPE for this send (nor for it waiting later)
    let flags = if nosigpipe { flags | MSG_NOSIGNAL } else { flags };
    // (w26-n: a record above the send buffer, as Linux: `sk_sndbuf - 32`)
    if ty != SOCK_STREAM && total > (sndbuf as usize).saturating_sub(32) {
        return (EMSGSIZE, 0);
    }
    if control.0 != 0 && control.1 >= 16 {
        // wave9 GX3: descriptors taken cannot be taken again
        kstore::partial(cx.page(), cx.id, 0);
    }
    let (mut fds, socks, claim) = match parse_control(cx, control.0, control.1) {
        Ok(f) => f,
        Err(e) => return (e, 0),
    };
    // wave9 GX3: the tokens taken are written down until they are queued or let go
    let tokrec = token_record(&fds);
    let mut after = After::default();
    let r = 'r: {
        let mut u = U.lock();
        // The cycle rule: a socket whose own queue holds a Unix socket does not travel
        let mut unix_in = Vec::new();
        for &(slot, _) in &socks {
            if let Some(&s) = u.by_slot.get(&slot) {
                if u.holds_unix_in_flight(s) {
                    after.drop.append(&mut fds);
                    break 'r (ETOOMANYREFS, 0);
                }
            }
            unix_in.push(slot);
        }
        if !unix_in.is_empty() && INFLIGHT_SENT.fetch_add(unix_in.len() as u64, core::sync::atomic::Ordering::Relaxed) > 256 {
            // Many sockets sent since the last collection: collect before slots run out
            drop(u);
            gc();
            u = U.lock();
        }
        let nonblock = cx.nonblock() || flags & MSG_DONTWAIT != 0 || kbuf(cx);
        // (w26-n: the process and real IDs, or the sender's claim Linux allows)
        let cred = claim.unwrap_or(Ucred::scm_of(&cx.c));
        let first = if ty == SOCK_STREAM { total.min(BUFFER_LIMIT) } else { total };
        let data = match iov.gather(cx, 0, first) {
            Ok(d) => d,
            Err(e) => {
                after.drop.append(&mut fds);
                break 'r (e, 0);
            }
        };
        match put(&mut u, sid, &data, &mut fds, &mut unix_in, cred) {
            Err(e) => {
                after.drop.append(&mut fds);
                if e == EPIPE && flags & MSG_NOSIGNAL == 0 && !kbuf(cx) {
                    after.pipe.push(cx.c.tgid);
                }
                (e, 0)
            }
            Ok(n) => {
                if n > 0 || (total == 0 && ty != SOCK_STREAM) {
                    // wave9 GX3: what went in is its answer if lx-ipc dies now
                    let (pair, side) = u.pair_of(sid).unwrap();
                    let peer = u.pairs[&pair].socks[1 - side];
                    settle(&mut u, peer, &mut after);
                    kstore::partial(cx.page(), cx.id, if mmsg.is_none() { n as i64 } else { 0 });
                }
                if n >= total && (n > 0 || fds.is_empty()) {
                    (finish_now(cx, n as i64, mmsg), 0)
                } else if nonblock {
                    after.drop.append(&mut fds);
                    (if n > 0 { finish_now(cx, n as i64, mmsg) } else { EAGAIN }, 0)
                } else {
                    if n > 0 && mmsg.is_none() {
                        kstore::partial(core::ptr::null_mut(), cx.id, n as i64);
                    }
                    u.socks.get_mut(&sid).unwrap().waits.push_back(Wait::Send { c: cx.c, iov, total, done: n, flags, fds, unix_in, mmsg, tokrec, dest: None, cred });
                    (0, LX_REPLY_PENDING)
                }
            }
        }
    };
    if r.1 & LX_REPLY_PENDING == 0 {
        after.rel.push(tokrec);
    }
    after.run();
    r
}

// ----------------------------------------------------------------------
// w26-n begin: datagram sockets (`docs/unix-dgram.md`)
// ----------------------------------------------------------------------

/// What a datagram send found.
enum Put {
    /// Queued in this receiver's box.
    Done,
    /// The receiver (this socket) holds its most: wait until it reads.
    Full(u64),
    /// The sender's own buffer is full: wait until its datagrams are read.
    Mem,
}

/// What datagram sockets' changes leave to do: receivers whose queue grew (their waiting
/// receives), senders to try again (their buffer emptied, their receiver read or went),
/// boxes to write, sockets whose poll bits may have changed.
#[derive(Default)]
struct Dwork {
    grew: Vec<u64>,
    retry: Vec<u64>,
    /// Review 1: receivers with room again: their waiting senders go one at a time
    /// while room lasts (not all at every read).
    wake: BTreeSet<u64>,
    boxes: BTreeSet<u64>,
    publish: BTreeSet<u64>,
}

impl Dwork {
    /// A datagram's charge goes back to its sender (which may write again).
    fn release(&mut self, u: &Unix, r: Option<Charge>) {
        let Some(ch) = r else { return };
        let w = ch.give_back();
        let s = w.sid.load(Ordering::Relaxed);
        if let Some(sock) = u.socks.get(&s) {
            self.publish.insert(s);
            if sock.waits.iter().any(|w| matches!(w, Wait::Send { .. })) {
                self.retry.push(s);
            }
        }
    }

    /// Receiver `r`'s queue shrank: the senders waiting for room in it try again (one at
    /// a time while there is room); the sockets connected to it may write again.
    fn shrank(&mut self, u: &mut Unix, r: u64) {
        if u.blocked_on.contains_key(&r) {
            self.wake.insert(r);
        }
        self.publish.insert(r);
        if let Some(State::Dgram { rq, rpeers, .. }) = u.socks.get(&r).map(|s| &s.state) {
            self.boxes.insert(*rq);
            self.publish.extend(rpeers.iter().copied());
        }
    }
}

/// Datagram socket `sid`'s box: what it holds goes (descriptors let go, charges back).
fn purge_box(u: &mut Unix, sid: u64, work: &mut Dwork, after: &mut After) {
    let Some(State::Dgram { rq, .. }) = u.socks.get(&sid).map(|s| &s.state) else { return };
    let rq = *rq;
    let segs: Vec<Segment> = match u.pairs.get_mut(&rq) {
        Some(p) if !p.q[0].segs.is_empty() => {
            let v = p.q[0].segs.drain(..).collect();
            p.q[0].chain.clear();
            v
        }
        _ => return,
    };
    for mut s in segs {
        after.drop.append(&mut s.fds);
        let rel = s.take_charge();
        work.release(u, rel);
    }
    work.shrank(u, sid);
}

/// Datagram socket `sid`'s peer becomes `new` (0: none) with name `addr`. A socket that had
/// another peer loses what its queue holds (Linux's `unix_dgram_disconnected`).
fn set_peer(u: &mut Unix, sid: u64, new: u64, addr: Option<Addr>, work: &mut Dwork, after: &mut After) {
    let old = u.socks.get(&sid).map_or(0, |s| s.peer());
    if old != new {
        if old != 0 && old != DEAD {
            if let Some(State::Dgram { rpeers, .. }) = u.socks.get_mut(&old).map(|s| &mut s.state) {
                rpeers.retain(|&x| x != sid);
            }
            work.publish.insert(old);
        }
        if new != 0 {
            if let Some(State::Dgram { rpeers, .. }) = u.socks.get_mut(&new).map(|s| &mut s.state) {
                if !rpeers.contains(&sid) {
                    rpeers.push(sid);
                }
            }
        }
    }
    if let Some(State::Dgram { peer, peer_addr, peer_cred, .. }) = u.socks.get_mut(&sid).map(|s| &mut s.state) {
        *peer = new;
        *peer_addr = addr;
        *peer_cred = None;
    }
    if old != 0 && old != new {
        purge_box(u, sid, work, after);
    }
    u.persist_sock(sid);
    // (who may send to it changed: the senders waiting for it look again)
    let v = u.unblock_all(sid);
    work.retry.extend(v);
    work.publish.insert(sid);
}

/// w26-n: an autobind name for socket `sid` (Linux's: an abstract name of five hex
/// digits): `EAGAIN` when all are taken.
fn autobind(u: &mut Unix, sid: u64) -> i64 {
    for _ in 0..0x10_0000 {
        let n = u.autobind & 0xF_FFFF;
        u.autobind = u.autobind.wrapping_add(1);
        let mut name = alloc::vec![0u8; 5];
        for (i, b) in name.iter_mut().enumerate() {
            *b = b"0123456789abcdef"[((n >> (16 - 4 * i)) & 0xF) as usize];
        }
        let a = Addr::Abstract(name);
        let key = a.key(u.socks[&sid].ns);
        if u.names.get(&key).is_some_and(|s| u.socks.contains_key(s)) {
            continue;
        }
        u.names.insert(key, sid);
        u.socks.get_mut(&sid).unwrap().local = Some(a);
        u.persist_sock(sid);
        return 0;
    }
    EAGAIN
}

/// One datagram from socket `sid` to `dest` (`None`: its peer), as Linux's
/// `unix_dgram_sendmsg` after the checks of the call: queued, or why it waits, or the error.
#[allow(clippy::too_many_arguments)]
fn dgram_put(u: &mut Unix, sid: u64, dest: Option<&Addr>, data: &[u8], fds: &mut Vec<u64>, unix_in: &mut Vec<u32>, cred: Ucred, quid: u32, work: &mut Dwork, after: &mut After) -> Result<Put, i64> {
    let (shut_wr, wmem, sndbuf, peer) = match u.socks.get(&sid) {
        Some(s) => (s.shut_wr, s.wmem.clone(), s.sndbuf, s.peer()),
        None => return Err(EBADF),
    };
    if shut_wr {
        return Err(EPIPE);
    }
    if wmem.get() >= sndbuf as usize {
        return Ok(Put::Mem);
    }
    let to = match dest {
        Some(a) => {
            let Some(&t) = u.names.get(&a.key(u.socks[&sid].ns)).filter(|t| u.socks.contains_key(t)) else { return Err(ECONNREFUSED) };
            if u.socks[&t].ty != SOCK_DGRAM {
                return Err(EPROTOTYPE);
            }
            t
        }
        None if peer == 0 => return Err(ENOTCONN),
        None if peer == DEAD || !u.socks.contains_key(&peer) => {
            // The peer closed: refused once, then not connected (Linux)
            set_peer(u, sid, 0, None, work, after);
            return Err(ECONNREFUSED);
        }
        None => peer,
    };
    let (op, shut_rd) = (u.socks[&to].peer(), u.socks[&to].shut_rd);
    if op != 0 && op != sid {
        return Err(EPERM);
    }
    if shut_rd {
        return Err(EPIPE);
    }
    if u.dgram_full_for(to, sid) {
        return Ok(Put::Full(to));
    }
    let from = u.socks[&sid].local.clone();
    let charge = truesize(data.len()) as u32;
    let Some(State::Dgram { rq, .. }) = u.socks.get(&to).map(|s| &s.state) else { return Err(ECONNREFUSED) };
    let rq = *rq;
    // (review 1: one user's datagrams, and all, take only their share of the arena)
    let cost = arena_cost(data.len(), fds.len());
    if !dg_take(quid, cost) {
        return Err(ENOBUFS);
    }
    let seg = Segment { fds: core::mem::take(fds), unix_in: core::mem::take(unix_in), cred, from, sender: sid, charge, wm: Some(wmem.clone()), quid, cost };
    let q = &mut u.pairs.get_mut(&rq).unwrap().q[0];
    if !q.chain.push(arena::get(), &Queue::meta(&seg), data, 0) {
        dg_give(quid, cost);
        *fds = seg.fds;
        *unix_in = seg.unix_in;
        return Err(ENOBUFS);
    }
    q.segs.push_back(seg);
    let full = !q.box_room();
    wmem.bytes.fetch_add(charge as u64, Ordering::Relaxed);
    work.grew.push(to);
    work.boxes.insert(rq);
    work.publish.insert(to);
    work.publish.insert(sid);
    if full {
        // (the sockets connected to it stop being writable)
        if let Some(State::Dgram { rpeers, .. }) = u.socks.get(&to).map(|s| &s.state) {
            work.publish.extend(rpeers.iter().copied());
        }
    }
    Ok(Put::Done)
}

/// Serves the receives waiting on datagram socket `r` from its queue.
fn serve_dgram(u: &mut Unix, r: u64, work: &mut Dwork, after: &mut After, pend: &mut kstore::Pend) {
    let Some((rq, _)) = u.rq_of(r) else { return };
    loop {
        let Some(pos) = u.socks.get(&r).and_then(|s| s.waits.iter().position(|w| matches!(w, Wait::Recv { .. }))) else { break };
        let (max, peek) = match &u.socks[&r].waits[pos] {
            Wait::Recv { iov, flags, .. } => (iov.total(), flags & MSG_PEEK != 0),
            _ => unreachable!(),
        };
        let got = match try_take(u, r, max, peek) {
            Ok(None) => break,
            g => g,
        };
        let Some(Wait::Recv { c, iov, kind, flags }) = u.socks.get_mut(&r).unwrap().waits.remove(pos) else { unreachable!() };
        let passcred = u.socks[&r].passcred;
        let res = match got {
            Ok(Some(mut g)) => {
                if !peek {
                    let rel = g.released.take();
                    work.release(u, rel);
                    work.shrank(u, r);
                    if !g.fds.is_empty() {
                        // wave9 GX3: the removal is written before the descriptors are
                        // installed (and earlier answers with it)
                        u.persist_pair(rq);
                        kstore::flush(pend);
                    }
                }
                let cx = Cx::from_call(&c, core::ptr::null_mut());
                deliver(&cx, &iov, kind, flags, passcred, g, after)
            }
            Err(e) => e,
            Ok(None) => unreachable!(),
        };
        if res > 0 && !peek {
            pend.push((c.id, res));
        }
        after.done.push((c.id, res));
    }
    work.boxes.insert(rq);
    work.publish.insert(r);
}

/// Tries the datagram sends waiting on socket `s` again, in their order, until one still
/// has to wait.
fn retry_dgram(u: &mut Unix, s: u64, work: &mut Dwork, after: &mut After, pend: &mut kstore::Pend) {
    loop {
        let Some(pos) = u.socks.get(&s).and_then(|x| x.waits.iter().position(|w| matches!(w, Wait::Send { .. }))) else { break };
        let Some(Wait::Send { c, iov, total, done, flags, mut fds, mut unix_in, mmsg, tokrec, dest, cred }) = u.socks.get_mut(&s).unwrap().waits.remove(pos) else { unreachable!() };
        let data = match iov.gather_later(c.id, 0, total) {
            Ok(d) => d,
            Err(e) => {
                after.drop.append(&mut fds);
                after.rel.push(tokrec);
                after.done.push((c.id, e));
                continue;
            }
        };
        match dgram_put(u, s, dest.as_ref(), &data, &mut fds, &mut unix_in, cred, c.euid, work, after) {
            Ok(Put::Done) => {
                let r = finish_send(&c, total as i64, mmsg);
                pend.push((c.id, r));
                after.rel.push(tokrec);
                after.done.push((c.id, r));
            }
            Ok(w) => {
                if let Put::Full(t) = w {
                    u.block(t, s);
                }
                u.socks.get_mut(&s).unwrap().waits.insert(pos, Wait::Send { c, iov, total, done, flags, fds, unix_in, mmsg, tokrec, dest, cred });
                break;
            }
            Err(e) => {
                after.drop.append(&mut fds);
                after.rel.push(tokrec);
                after.done.push((c.id, e));
            }
        }
    }
}

/// Works off what datagram changes left (receivers served, senders tried again), then
/// writes the boxes before the answers (wave9 GX3) and publishes the poll bits.
///
/// Review 1: each turn answers waiting calls or ends: a receiver served stops at its
/// first receive left waiting, a sender tried stops at its first send left waiting, and a
/// receiver with room wakes one waiting sender (one that has to wait again means no room:
/// the receiver's turn ends). The work is the calls answered plus one turn per socket
/// touched, not a pass over all waiting senders per datagram read.
fn dgram_pump(u: &mut Unix, mut work: Dwork, after: &mut After) {
    let mut pend = kstore::Pend::new();
    loop {
        if let Some(r) = work.grew.pop() {
            serve_dgram(u, r, &mut work, after, &mut pend);
        } else if let Some(s) = work.retry.pop() {
            retry_dgram(u, s, &mut work, after, &mut pend);
        } else if let Some(r) = work.wake.pop_first() {
            if !u.dq(r).is_some_and(|q| q.box_room()) {
                continue;
            }
            if let Some(s) = u.pop_blocked(r) {
                retry_dgram(u, s, &mut work, after, &mut pend);
                work.wake.insert(r);
            }
        } else {
            break;
        }
    }
    for b in core::mem::take(&mut work.boxes) {
        u.persist_pair(b);
    }
    kstore::flush(&mut pend);
    for s in work.publish {
        u.publish(s, true);
    }
}

/// The destination of a datagram send: a `sockaddr_un` of `len` bytes at `ptr`. A path
/// name's node comes from vfs-server in the caller's context (a call the kernel sent with
/// it), or from the kernel ([`LxCall::ino`]); else [`NEED_KERNEL`].
fn read_dest(cx: &Cx, ptr: u64, len: u64) -> Result<Addr, i64> {
    if !(3..=110).contains(&len) {
        return Err(EINVAL);
    }
    let b = fbsd_sa(cx, cx.copy_in(ptr, len as usize)?);
    if b.len() < 3 || u16::from_le_bytes([b[0], b[1]]) != AF_UNIX {
        return Err(EINVAL);
    }
    let name = &b[2..];
    if name[0] == 0 {
        return Ok(Addr::Abstract(name[1..].to_vec()));
    }
    let path = name[..name.iter().position(|&c| c == 0).unwrap_or(name.len())].to_vec();
    if cx.c.obj_flags & LX_OBJ_FLAGS_VFSCTX != 0 {
        return match sock_node(cx, LX_VFS_SOCK_CHECK, &path) {
            Ok((ino, gen)) => {
                VFS_NODES.fetch_add(1, Ordering::Relaxed);
                Ok(Addr::Path { shown: path, ino, gen })
            }
            Err(None) => Err(NEED_KERNEL),
            Err(Some(e)) => Err(e),
        };
    }
    if cx.c.ino != 0 && (cx.c.ino as i64) > 0 {
        return Ok(Addr::Path { shown: path, ino: cx.c.ino, gen: cx.c.fh_off });
    }
    // (review 1: the kernel's lookup failed: its error, after the checks before it)
    if (cx.c.ino as i64) < 0 && cx.c.ino != NEED_KERNEL as u64 {
        return Err(cx.c.ino as i64);
    }
    Err(NEED_KERNEL)
}

/// A datagram send on socket `sid` (`dest`: `None` for its peer).
fn dgram_send(cx: &Cx, sid: u64, iov: Iov, control: (u64, u64), flags: u64, mmsg: Option<u64>, dest: Option<Addr>) -> (i64, u64) {
    let total = iov.total();
    if flags & MSG_OOB != 0 {
        return (EOPNOTSUPP, 0);
    }
    {
        let mut u = U.lock();
        let Some(s) = u.socks.get(&sid) else { return (EBADF, 0) };
        if dest.is_none() && s.peer() == 0 {
            return (ENOTCONN, 0);
        }
        // Linux: a sender with SO_PASSCRED gets a name, so its datagrams carry one
        if s.passcred && s.local.is_none() {
            let r = autobind(&mut u, sid);
            if r < 0 {
                return (r, 0);
            }
        }
        if total > (u.socks[&sid].sndbuf as usize).saturating_sub(32) {
            return (EMSGSIZE, 0);
        }
    }
    if control.0 != 0 && control.1 >= 16 {
        // wave9 GX3: descriptors taken cannot be taken again
        kstore::partial(cx.page(), cx.id, 0);
    }
    let (mut fds, socks, claim) = match parse_control(cx, control.0, control.1) {
        Ok(f) => f,
        Err(e) => return (e, 0),
    };
    let tokrec = token_record(&fds);
    let mut after = After::default();
    let r = 'r: {
        let mut u = U.lock();
        let mut unix_in = Vec::new();
        for &(slot, _) in &socks {
            if let Some(&s) = u.by_slot.get(&slot) {
                if u.holds_unix_in_flight(s) {
                    after.drop.append(&mut fds);
                    break 'r (ETOOMANYREFS, 0);
                }
            }
            unix_in.push(slot);
        }
        if !unix_in.is_empty() && INFLIGHT_SENT.fetch_add(unix_in.len() as u64, Ordering::Relaxed) > 256 {
            drop(u);
            gc();
            u = U.lock();
        }
        if !u.socks.contains_key(&sid) {
            after.drop.append(&mut fds);
            break 'r (EBADF, 0);
        }
        let nonblock = cx.nonblock() || flags & MSG_DONTWAIT != 0 || kbuf(cx);
        let cred = claim.unwrap_or(Ucred::scm_of(&cx.c));
        let data = match iov.gather(cx, 0, total) {
            Ok(d) => d,
            Err(e) => {
                after.drop.append(&mut fds);
                break 'r (e, 0);
            }
        };
        let mut work = Dwork::default();
        let res = dgram_put(&mut u, sid, dest.as_ref(), &data, &mut fds, &mut unix_in, cred, cx.c.euid, &mut work, &mut after);
        let r = match res {
            Ok(Put::Done) => {
                // wave9 GX3: what went in is its answer if lx-ipc dies now
                kstore::partial(cx.page(), cx.id, if mmsg.is_none() { total as i64 } else { 0 });
                (finish_now(cx, total as i64, mmsg), 0)
            }
            Ok(_) if nonblock => {
                after.drop.append(&mut fds);
                (EAGAIN, 0)
            }
            Ok(w) => {
                if let Put::Full(t) = w {
                    u.block(t, sid);
                }
                u.socks.get_mut(&sid).unwrap().waits.push_back(Wait::Send { c: cx.c, iov, total, done: 0, flags, fds, unix_in, mmsg, tokrec, dest, cred });
                (0, LX_REPLY_PENDING)
            }
            Err(e) => {
                after.drop.append(&mut fds);
                (e, 0)
            }
        };
        dgram_pump(&mut u, work, &mut after);
        r
    };
    if r.1 & LX_REPLY_PENDING == 0 {
        after.rel.push(tokrec);
    }
    after.run();
    r
}

/// w26-n: `connect` of datagram socket `sid` (`AF_UNSPEC`: no peer).
fn dgram_connect_call(cx: &Cx, sid: u64) -> (i64, u64) {
    let (ptr, len) = (cx.args[1], cx.args[2]);
    if len < 2 {
        return (EINVAL, 0);
    }
    let fam = match cx.copy_in(ptr, 2) {
        Ok(b) => fbsd_sa(cx, b),
        Err(e) => return (e, 0),
    };
    if fam.len() >= 2 && u16::from_le_bytes([fam[0], fam[1]]) == AF_UNSPEC {
        return (dgram_connect(sid, None), 0);
    }
    match read_dest(cx, ptr, len) {
        Ok(a) => (dgram_connect(sid, Some(a)), 0),
        Err(NEED_KERNEL) => {
            VFS_TO_KERNEL.fetch_add(1, Ordering::Relaxed);
            hydra_rt::svcrt::redirect(cx.page(), 0, 0, 0)
        }
        Err(e) => (e, 0),
    }
}

/// w26-n: `sendto` on datagram socket `sid`.
fn dgram_sendto_call(cx: &Cx, sid: u64) -> (i64, u64) {
    let a = cx.args;
    let dest = if a[4] != 0 && a[5] != 0 {
        match read_dest(cx, a[4], a[5]) {
            Ok(d) => Some(d),
            Err(NEED_KERNEL) => {
                VFS_TO_KERNEL.fetch_add(1, Ordering::Relaxed);
                return hydra_rt::svcrt::redirect(cx.page(), 0, 0, 0);
            }
            Err(e) => return (e, 0),
        }
    } else {
        None
    };
    let mut c = cx.c;
    c.obj_flags &= !LX_OBJ_FLAGS_VFSCTX;
    let cx2 = Cx::from_call(&c, cx.page());
    dgram_send(&cx2, sid, Iov::one(a[1], a[2]), (0, 0), a[3], None, dest)
}

/// `connect` of datagram socket `sid`: `addr` its peer from now on (`None`: `AF_UNSPEC`,
/// none). Linux: refused to a socket connected to another (`EPERM`).
fn dgram_connect(sid: u64, addr: Option<Addr>) -> i64 {
    let mut after = After::default();
    let r = 'r: {
        let mut u = U.lock();
        let mut work = Dwork::default();
        let Some(addr) = addr else {
            set_peer(&mut u, sid, 0, None, &mut work, &mut after);
            dgram_pump(&mut u, work, &mut after);
            break 'r 0;
        };
        if u.socks[&sid].passcred && u.socks[&sid].local.is_none() {
            let e = autobind(&mut u, sid);
            if e < 0 {
                break 'r e;
            }
        }
        let Some(&t) = u.names.get(&addr.key(u.socks[&sid].ns)).filter(|t| u.socks.contains_key(t)) else { break 'r ECONNREFUSED };
        if u.socks[&t].ty != SOCK_DGRAM {
            break 'r EPROTOTYPE;
        }
        let op = u.socks[&t].peer();
        if op != 0 && op != sid {
            break 'r EPERM;
        }
        let shown = u.socks[&t].local.clone().or(Some(addr));
        set_peer(&mut u, sid, t, shown, &mut work, &mut after);
        dgram_pump(&mut u, work, &mut after);
        0
    };
    after.run();
    r
}

/// `shutdown` of datagram socket `sid` (Linux: its own directions only; waiting receives
/// answer 0, waiting sends `EPIPE`).
fn dgram_shutdown(sid: u64, how: u64) -> i64 {
    let mut after = After::default();
    {
        let mut u = U.lock();
        let s = u.socks.get_mut(&sid).unwrap();
        if how != 1 {
            s.shut_rd = true;
        }
        if how != 0 {
            s.shut_wr = true;
        }
        u.persist_sock(sid);
        let mut work = Dwork::default();
        work.grew.push(sid);
        work.retry.push(sid);
        work.publish.insert(sid);
        dgram_pump(&mut u, work, &mut after);
    }
    after.run();
    0
}

/// Datagram socket `sid` closed (taken out of the table already, `state` its state): its
/// queue goes, the sockets connected to it see it gone, senders waiting for it fail.
fn dgram_closed(u: &mut Unix, sid: u64, state: State, wmem: &Arc<Wmem>, after: &mut After) {
    let State::Dgram { rq, peer, rpeers, .. } = state else { return };
    let mut work = Dwork::default();
    wmem.sid.store(0, Ordering::Relaxed);
    let segs: Vec<Segment> = u.pairs.get_mut(&rq).map_or_else(Vec::new, |p| p.q[0].segs.drain(..).collect());
    for mut s in segs {
        after.drop.append(&mut s.fds);
        let rel = s.take_charge();
        work.release(u, rel);
    }
    if let Some(p) = u.pairs.get_mut(&rq) {
        p.q[0].chain.clear();
    }
    let mut fds = u.dispose_pair(rq);
    after.drop.append(&mut fds);
    for x in rpeers {
        if let Some(State::Dgram { peer, .. }) = u.socks.get_mut(&x).map(|s| &mut s.state) {
            if *peer == sid {
                *peer = DEAD;
                u.persist_sock(x);
                work.publish.insert(x);
                work.retry.push(x);
            }
        }
    }
    if peer != 0 && peer != DEAD {
        if let Some(State::Dgram { rpeers, .. }) = u.socks.get_mut(&peer).map(|s| &mut s.state) {
            rpeers.retain(|&x| x != sid);
        }
        work.publish.insert(peer);
    }
    let v = u.unblock_all(sid);
    work.retry.extend(v);
    dgram_pump(u, work, after);
}
// w26-n end

/// wave9 GX3: a record of tokens taken for a send (0: none, or too many to record).
fn token_record(fds: &[u64]) -> u64 {
    if fds.is_empty() || fds.len() > kstore::TOKENS_MAX || !kstore::active() {
        return 0;
    }
    let id = kstore::id();
    let mut w = kstore::W::new(kstore::K_TOKENS);
    w.u8(fds.len() as u8);
    for &t in fds {
        w.u64(t);
    }
    if !kstore::put_logged(id, &w.0) {
        kstore::release(id);
        return 0;
    }
    id
}

fn finish_now(cx: &Cx, n: i64, mmsg: Option<u64>) -> i64 {
    if let Some(m) = mmsg {
        return match cx.copy_out(m + 56, &(n as u32).to_le_bytes()) {
            Ok(()) => 1,
            Err(e) => e,
        };
    }
    n
}

// ----------------------------------------------------------------------
// The calls
// ----------------------------------------------------------------------

/// The socket of the call's descriptor.
fn sid_of(cx: &Cx) -> Result<u64, i64> {
    U.lock().by_slot.get(&(cx.c.obj as u32)).copied().ok_or(ENOTSOCK)
}

/// Gives socket `sid` a slot and a descriptor in the caller's table.
fn install(u: &mut Unix, cx: &Cx, sid: u64, flags: u64) -> Result<i64, i64> {
    let slot = crate::obj::alloc(LX_OBJ_KIND_UNIX)?;
    let ino = u.socks[&sid].ino;
    u.socks.get_mut(&sid).unwrap().slot = Some(slot);
    u.by_slot.insert(slot, sid);
    u.publish(sid, false);
    let name = alloc::format!("socket:[{}]", ino);
    let f = (flags & (SOCK_NONBLOCK | SOCK_CLOEXEC)) as u32;
    match crate::obj::install_keyed(cx, slot, LX_OBJ_KIND_UNIX, f, 0o140777, cx.c.euid, cx.c.egid, name.as_bytes(), ino, kstore::key(sid)) {
        Ok(fd) => Ok(fd),
        Err(e) => {
            u.by_slot.remove(&slot);
            u.socks.get_mut(&sid).unwrap().slot = None;
            crate::obj::set_ready(slot, 0, 0);
            crate::obj::free(slot);
            Err(e)
        }
    }
}

fn sock_type(ty: u64) -> Result<u32, i64> {
    match ty as u32 & 0xf {
        t @ (SOCK_STREAM | SOCK_DGRAM | SOCK_SEQPACKET) => Ok(t),
        _ => Err(EPROTONOSUPPORT),
    }
}

/// `socket(AF_UNIX, type, protocol)` (41) and `socketpair(AF_UNIX, type, protocol, sv)` (53).
pub fn create(cx: &Cx) -> (i64, u64) {
    let a = cx.args;
    if a[0] != AF_UNIX as u64 {
        return (-97, 0); // EAFNOSUPPORT
    }
    if cx.nr == 41 && a[2] != 0 && a[2] != 1 {
        return (EPROTONOSUPPORT, 0);
    }
    let ty = match sock_type(a[1]) {
        Ok(t) => t,
        Err(e) => return (e, 0),
    };
    let mut u = U.lock();
    if cx.nr == 41 {
        let sid = u.new_sock(ty, cx.c.net_ns);
        return match install(&mut u, cx, sid, a[1]) {
            Ok(fd) => (fd, 0),
            Err(e) => {
                u.socks.remove(&sid);
                kstore::release(sid);
                (e, 0)
            }
        };
    }
    let me = Ucred::of(&cx.c);
    if ty == SOCK_DGRAM {
        return dgram_pair(u, cx, me);
    }
    let (x, y) = (u.new_sock(ty, cx.c.net_ns), u.new_sock(ty, cx.c.net_ns));
    let pid = u.new_pair(x, y);
    u.socks.get_mut(&x).unwrap().state = State::Connected { pair: pid, side: 0, peer_cred: me, peer_addr: None };
    u.socks.get_mut(&y).unwrap().state = State::Connected { pair: pid, side: 1, peer_cred: me, peer_addr: None };
    u.persist_pair(pid);
    u.persist_sock(x);
    u.persist_sock(y);
    let fx = match install(&mut u, cx, x, a[1]) {
        Ok(fd) => fd,
        Err(e) => {
            u.socks.remove(&x);
            u.socks.remove(&y);
            u.dispose_pair(pid);
            kstore::release(x);
            kstore::release(y);
            return (e, 0);
        }
    };
    let fy = match install(&mut u, cx, y, a[1]) {
        Ok(fd) => fd,
        Err(e) => {
            // x's descriptor stays until the program closes it (the kernel tells us);
            // y was never seen: as if closed
            close_sock(&mut u, y, &mut After::default());
            return (e, 0);
        }
    };
    drop(u);
    let mut sv = [0u8; 8];
    sv[0..4].copy_from_slice(&(fx as i32).to_le_bytes());
    sv[4..8].copy_from_slice(&(fy as i32).to_le_bytes());
    match cx.copy_out(a[3], &sv) {
        Ok(()) => (0, 0),
        Err(e) => (if e == 0 { EFAULT } else { e }, 0),
    }
}

/// w26-n: `socketpair(AF_UNIX, SOCK_DGRAM)`: two datagram sockets, each the other's peer
/// (with the creator's credentials, as Linux).
fn dgram_pair(mut u: crate::lock::YGuard<'_, Unix>, cx: &Cx, me: Ucred) -> (i64, u64) {
    let a = cx.args;
    let (x, y) = (u.new_sock(SOCK_DGRAM, cx.c.net_ns), u.new_sock(SOCK_DGRAM, cx.c.net_ns));
    for (s, p) in [(x, y), (y, x)] {
        if let Some(State::Dgram { peer, peer_cred, rpeers, .. }) = u.socks.get_mut(&s).map(|k| &mut k.state) {
            *peer = p;
            *peer_cred = Some(me);
            rpeers.push(p);
        }
        u.persist_sock(s);
    }
    let fx = match install(&mut u, cx, x, a[1]) {
        Ok(fd) => fd,
        Err(e) => {
            let mut after = After::default();
            close_sock(&mut u, x, &mut after);
            close_sock(&mut u, y, &mut after);
            drop(u);
            after.run();
            return (e, 0);
        }
    };
    let fy = match install(&mut u, cx, y, a[1]) {
        Ok(fd) => fd,
        Err(e) => {
            let mut after = After::default();
            close_sock(&mut u, y, &mut after);
            drop(u);
            after.run();
            return (e, 0);
        }
    };
    drop(u);
    let mut sv = [0u8; 8];
    sv[0..4].copy_from_slice(&(fx as i32).to_le_bytes());
    sv[4..8].copy_from_slice(&(fy as i32).to_le_bytes());
    match cx.copy_out(a[3], &sv) {
        Ok(()) => (0, 0),
        Err(e) => (if e == 0 { EFAULT } else { e }, 0),
    }
}

/// Reads a `sockaddr_un` (`ino`: the node the kernel resolved for a path name).
fn read_addr(cx: &Cx, ptr: u64, len: u64) -> Result<Addr, i64> {
    if !(2..=110).contains(&len) {
        return Err(EINVAL);
    }
    let b = fbsd_sa(cx, cx.copy_in(ptr, len as usize)?);
    if u16::from_le_bytes([b[0], b[1]]) != AF_UNIX {
        return Err(EINVAL);
    }
    let name = &b[2..];
    if name.is_empty() {
        return Err(EINVAL); // (w26-n: autobind: `bind` checks for it first)
    }
    if name[0] == 0 {
        return Ok(Addr::Abstract(name[1..].to_vec()));
    }
    let end = name.iter().position(|&c| c == 0).unwrap_or(name.len());
    if cx.c.ino == 0 || (cx.c.ino as i64) < 0 {
        return Err(ENOENT);
    }
    Ok(Addr::Path { shown: name[..end].to_vec(), ino: cx.c.ino, gen: cx.c.fh_off })
}

// wave7 G7-5 begin: socket nodes by vfs-server
/// The path name of the `sockaddr_un` of `bind`/`connect` call `cx` (`None`: abstract,
/// another family, or unreadable: the ordinary code decides).
fn path_of(cx: &Cx) -> Option<Vec<u8>> {
    let len = cx.args[2];
    if !(3..=110).contains(&len) {
        return None;
    }
    let b = fbsd_sa(cx, cx.copy_in(cx.args[1], len as usize).ok()?);
    if u16::from_le_bytes([b[0], b[1]]) != AF_UNIX || b[2] == 0 {
        return None;
    }
    let name = &b[2..];
    Some(name[..name.iter().position(|&c| c == 0).unwrap_or(name.len())].to_vec())
}

/// vfs-server's operation `op` (`LX_VFS_SOCK_*`) on socket node `path` for call `cx`:
/// `Ok(ino)`, `Err(None)` when the kernel must do it (nothing changed), `Err(Some(e))`.
fn sock_node(cx: &Cx, op: u64, path: &[u8]) -> Result<(u64, u64), Option<i64>> {
    let cs = core::mem::size_of::<LxCall>();
    let mut input = Vec::with_capacity(cs + 8 + path.len());
    // SAFETY: LxCall is plain repr(C) data
    input.extend_from_slice(unsafe { core::slice::from_raw_parts(&cx.c as *const LxCall as *const u8, cs) });
    input.extend_from_slice(&op.to_le_bytes());
    input.extend_from_slice(path);
    // (review 1: vfs-server writes the node's generation word here)
    let mut gen = [0u8; 8];
    let r = hydra_rt::svccall::dcall(LXS_VFS, LX_VFS_OP_SOCK, &input, &mut gen);
    // (vfs-server's own answer, or not running, restarting, not allowed)
    if matches!(r, LX_VFS_KERNEL | -1 | -4 | -5 | -38) {
        return Err(None);
    }
    if r < 0 {
        return Err(Some(r));
    }
    Ok((r as u64, u64::from_le_bytes(gen)))
}

/// Unix socket nodes made and checked by vfs-server, and handed back to the kernel, since
/// start.
pub static VFS_NODES: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);
/// See [`VFS_NODES`].
pub static VFS_TO_KERNEL: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);

/// `bind` or `connect` the kernel sent with the caller's file context
/// (`LX_OBJ_FLAGS_VFSCTX`) instead of a node it resolved: a path name's node comes from
/// vfs-server; when vfs-server cannot, the call goes back to the kernel's code (its
/// `vfs_resolve`), which nothing here has changed yet.
fn by_vfs(cx: &Cx, sid: u64) -> (i64, u64) {
    let bind_call = cx.nr == 49;
    let mut c = cx.c;
    c.obj_flags &= !LX_OBJ_FLAGS_VFSCTX;
    // (read once here; a path name's node, and the address bind/connect use, come from it)
    let Some(path) = path_of(cx) else {
        let cx2 = Cx::from_call(&c, cx.page());
        return (if bind_call { bind(&cx2, sid) } else { connect(&cx2, sid) }, 0);
    };
    // (a socket bound already: no node is made for nothing)
    if bind_call && U.lock().socks.get(&sid).is_none_or(|s| s.local.is_some()) {
        return (EINVAL, 0);
    }
    let op = if bind_call { LX_VFS_SOCK_MAKE } else { LX_VFS_SOCK_CHECK };
    let (ino, gen) = match sock_node(cx, op, &path) {
        Ok(i) => i,
        Err(None) => {
            VFS_TO_KERNEL.fetch_add(1, core::sync::atomic::Ordering::Relaxed);
            return hydra_rt::svcrt::redirect(cx.page(), 0, 0, 0);
        }
        Err(Some(e)) => return (if bind_call && e == -17 { EADDRINUSE } else { e }, 0),
    };
    VFS_NODES.fetch_add(1, core::sync::atomic::Ordering::Relaxed);
    c.ino = ino;
    let cx2 = Cx::from_call(&c, cx.page());
    // The address as read once above (the caller's memory is not read again)
    let addr = Addr::Path { shown: path.clone(), ino, gen };
    if !bind_call {
        return (connect_addr(&cx2, sid, addr), 0);
    }
    let r = bind_addr(sid, addr);
    if r < 0 {
        // (only the node made above: vfs-server checks the name still leads to it)
        let _ = sock_node(cx, LX_VFS_SOCK_REMOVE | ino << 8, &path);
    }
    (r, 0)
}
// wave7 G7-5 end

/// Writes a socket address to (`addr`, `*len_ptr`), truncated to the caller's buffer, with
/// the full length stored, as Linux does.
fn put_sockaddr(cx: &Cx, addr: u64, len_ptr: u64, sa: &[u8]) -> Result<(), i64> {
    if addr == 0 || len_ptr == 0 {
        return Ok(());
    }
    let cap = u32::from_le_bytes(cx.copy_in(len_ptr, 4)?[..4].try_into().unwrap()) as usize;
    let fsa;
    let sa = if is_fbsd(cx) {
        fsa = crate::fbsd::sa_out(sa);
        &fsa[..]
    } else {
        sa
    };
    cx.copy_out_any(addr, &sa[..sa.len().min(cap)])?;
    // (wave12 GFN: FreeBSD answers the length it copied, Linux the full one)
    let n = if is_fbsd(cx) { sa.len().min(cap) } else { sa.len() };
    cx.copy_out(len_ptr, &(n as u32).to_le_bytes())
}

// wave12 GFN begin: FreeBSD callers (LxCall::pers 2): sockaddr_un with sun_len, the 48-byte
// msghdr, cmsghdr with socklen_t, SOL_SOCKET 0xffff, LOCAL_PEERCRED (lx-net's fbsd.rs layouts)
/// Whether call `cx` comes from a FreeBSD program.
fn is_fbsd(cx: &Cx) -> bool {
    cx.c.pers == crate::fbsd::PERS_FREEBSD
}

/// A caller's `sockaddr` in Linux's form.
fn fbsd_sa(cx: &Cx, b: Vec<u8>) -> Vec<u8> {
    if is_fbsd(cx) {
        crate::fbsd::sa_in(&b)
    } else {
        b
    }
}

/// A caller's `struct msghdr` in Linux's form (56 bytes).
fn msghdr_in(cx: &Cx, msg: u64) -> Result<Vec<u8>, i64> {
    if is_fbsd(cx) {
        cx.copy_in(msg, 48).map(|h| crate::fbsd::msghdr_in(&h))
    } else {
        cx.copy_in(msg, 56)
    }
}

/// Writes a Linux-form `struct msghdr` back in the caller's form.
fn msghdr_out(cx: &Cx, msg: u64, hdr: &[u8]) -> Result<(), i64> {
    if is_fbsd(cx) {
        cx.copy_out(msg, &crate::fbsd::msghdr_out(hdr))
    } else {
        cx.copy_out(msg, hdr)
    }
}

/// FreeBSD `SOL_LOCAL` options keep a mark of their own after [`fbsd_pre`].
const FBSD_LOCAL_OPT: u64 = 0x1_0000;

/// A FreeBSD caller's scalar arguments as Linux's: `MSG_*` flags, `SOL_SOCKET` options;
/// `SOL_LOCAL` (level 0) options are marked for [`sockopt_get`].
pub fn fbsd_pre(c: &mut LxCall) {
    if c.pers != crate::fbsd::PERS_FREEBSD {
        return;
    }
    if matches!(c.nr, 54 | 55) && c.args[1] as u32 == 0 {
        c.args[2] = FBSD_LOCAL_OPT | c.args[2] as u32 as u64;
        return;
    }
    crate::fbsd::pre_args(c.pers, c.nr, &mut c.args);
}
// wave12 GFN end

fn bind(cx: &Cx, sid: u64) -> i64 {
    // w26-n: a bare family (length 2): autobind, as Linux
    if cx.args[2] == 2 {
        let fam = match cx.copy_in(cx.args[1], 2) {
            Ok(b) => fbsd_sa(cx, b),
            Err(e) => return e,
        };
        if fam.len() >= 2 && u16::from_le_bytes([fam[0], fam[1]]) == AF_UNIX {
            let mut u = U.lock();
            if u.socks[&sid].local.is_some() {
                return EINVAL;
            }
            return autobind(&mut u, sid);
        }
        return EINVAL;
    }
    match read_addr(cx, cx.args[1], cx.args[2]) {
        Ok(a) => bind_addr(sid, a),
        Err(e) => e,
    }
}

/// `bind` of socket `sid` to `addr` (read once by the caller: wave7 G7-5).
fn bind_addr(sid: u64, addr: Addr) -> i64 {
    let mut u = U.lock();
    if u.socks[&sid].local.is_some() {
        return EINVAL;
    }
    let key = addr.key(u.socks[&sid].ns);
    // A path name was just made as a fresh node: an entry under it belongs to a socket
    // whose node was unlinked (and whose number the pool reused): replaced
    if matches!(addr, Addr::Abstract(_)) && u.names.get(&key).is_some_and(|s| u.socks.contains_key(s)) {
        return EADDRINUSE;
    }
    u.names.insert(key, sid);
    u.socks.get_mut(&sid).unwrap().local = Some(addr);
    u.persist_sock(sid);
    0
}

fn listen(cx: &Cx, sid: u64) -> i64 {
    let mut u = U.lock();
    let s = u.socks.get_mut(&sid).unwrap();
    if s.ty == SOCK_DGRAM {
        return EOPNOTSUPP;
    }
    match s.state {
        State::Listening { .. } => 0,
        State::Unconnected => {
            if s.local.is_none() {
                return EINVAL; // autobind is not supported
            }
            s.state = State::Listening { pending: VecDeque::new(), cred: Ucred::of(&cx.c) };
            u.publish(sid, false);
            u.persist_sock(sid);
            0
        }
        State::Connected { .. } | State::Dgram { .. } => EINVAL,
    }
}

fn connect(cx: &Cx, sid: u64) -> i64 {
    match read_addr(cx, cx.args[1], cx.args[2]) {
        Ok(a) => connect_addr(cx, sid, a),
        Err(e) => e,
    }
}

/// `connect` of socket `sid` to `addr` (read once by the caller: wave7 G7-5).
fn connect_addr(cx: &Cx, sid: u64, addr: Addr) -> i64 {
    let mut after = After::default();
    let r = 'r: {
        let mut u = U.lock();
        let ty = u.socks[&sid].ty;
        if !matches!(u.socks[&sid].state, State::Unconnected) {
            break 'r EISCONN;
        }
        let Some(&lsid) = u.names.get(&addr.key(u.socks[&sid].ns)) else { break 'r ECONNREFUSED };
        let Some(l) = u.socks.get(&lsid) else { break 'r ECONNREFUSED };
        if l.ty != ty {
            break 'r EPROTOTYPE;
        }
        let listen_cred = match &l.state {
            State::Listening { cred, .. } => *cred,
            _ => break 'r ECONNREFUSED,
        };
        let l_local = l.local.clone();
        let me = Ucred::of(&cx.c);
        let lns = u.socks[&lsid].ns;
        let server = u.new_sock(ty, lns);
        let pid = u.new_pair(sid, server);
        let my_local = u.socks[&sid].local.clone();
        let seq = u.seq;
        u.seq += 1;
        {
            let s = u.socks.get_mut(&server).unwrap();
            s.local = l_local.clone();
            s.state = State::Connected { pair: pid, side: 1, peer_cred: me, peer_addr: my_local };
            s.listener = lsid;
            s.seq = seq;
        }
        u.socks.get_mut(&sid).unwrap().state = State::Connected { pair: pid, side: 0, peer_cred: listen_cred, peer_addr: l_local };
        if let State::Listening { pending, .. } = &mut u.socks.get_mut(&lsid).unwrap().state {
            pending.push_back(server);
        }
        // wave9 GX3: the connection, then the sockets that name it
        u.persist_pair(pid);
        u.persist_sock(server);
        u.persist_sock(sid);
        u.publish(sid, false);
        u.publish(lsid, true);
        accept_waiting(&mut u, lsid, &mut after);
        0
    };
    after.run();
    r
}

/// Takes the next connection of listener `lsid` for the accept call `cx`: its descriptor.
fn take_conn(u: &mut Unix, cx: &Cx, lsid: u64, addr: u64, len: u64, flags: u64) -> Option<i64> {
    let conn = match &mut u.socks.get_mut(&lsid)?.state {
        State::Listening { pending, .. } => pending.pop_front()?,
        _ => return Some(EINVAL),
    };
    let peer = match &u.socks[&conn].state {
        State::Connected { peer_addr, .. } => peer_addr.clone(),
        _ => None,
    };
    let r = match install(u, cx, conn, flags) {
        Ok(fd) => {
            // wave9 GX3: out of the listener's queue
            u.socks.get_mut(&conn).unwrap().listener = 0;
            u.persist_sock(conn);
            let _ = put_sockaddr(cx, addr, len, &Addr::sockaddr(peer.as_ref()));
            fd
        }
        Err(e) => {
            // Back at the head of the queue
            if let State::Listening { pending, .. } = &mut u.socks.get_mut(&lsid).unwrap().state {
                pending.push_front(conn);
            }
            e
        }
    };
    u.publish(lsid, false);
    Some(r)
}

/// Completes the accept calls waiting on listener `lsid` while connections wait.
fn accept_waiting(u: &mut Unix, lsid: u64, after: &mut After) {
    loop {
        let has = matches!(&u.socks[&lsid].state, State::Listening { pending, .. } if !pending.is_empty());
        if !has {
            break;
        }
        let Some(pos) = u.socks[&lsid].waits.iter().position(|w| matches!(w, Wait::Accept { .. })) else { break };
        let Some(Wait::Accept { c, addr, len, flags }) = u.socks.get_mut(&lsid).unwrap().waits.remove(pos) else { unreachable!() };
        let cx = Cx::from_call(&c, core::ptr::null_mut());
        let r = take_conn(u, &cx, lsid, addr, len, flags).unwrap_or(EINVAL);
        after.done.push((c.id, r));
    }
}

fn accept(cx: &Cx, sid: u64, flags: u64) -> (i64, u64) {
    if flags & !(SOCK_NONBLOCK | SOCK_CLOEXEC) != 0 {
        return (EINVAL, 0);
    }
    let mut u = U.lock();
    if u.socks[&sid].ty == SOCK_DGRAM {
        return (EOPNOTSUPP, 0);
    }
    if !matches!(u.socks[&sid].state, State::Listening { .. }) {
        return (EINVAL, 0);
    }
    if let Some(r) = take_conn(&mut u, cx, sid, cx.args[1], cx.args[2], flags) {
        return (r, 0);
    }
    if cx.nonblock() {
        return (EAGAIN, 0);
    }
    u.socks.get_mut(&sid).unwrap().waits.push_back(Wait::Accept { c: cx.c, addr: cx.args[1], len: cx.args[2], flags });
    (0, LX_REPLY_PENDING)
}

fn sockopt_get(cx: &Cx, sid: u64) -> i64 {
    let (level, opt, val, len_ptr) = (cx.args[1], cx.args[2], cx.args[3], cx.args[4]);
    // wave12 GFN: FreeBSD's LOCAL_PEERCRED (SOL_LOCAL 0, 1): the peer's struct xucred
    if is_fbsd(cx) && level as u32 == 0 && opt == FBSD_LOCAL_OPT | 1 {
        let cred = match &U.lock().socks[&sid].state {
            State::Connected { peer_cred, .. } => Some(*peer_cred),
            State::Listening { cred, .. } => Some(*cred),
            State::Dgram { peer_cred, .. } => *peer_cred,
            State::Unconnected => None,
        };
        let Some(c) = cred else { return ENOTCONN };
        let x = crate::fbsd::xucred(c.uid, &[c.gid], crate::pid_seen(cx, c.pid)); // wave16 GS
        let r: Result<i64, i64> = (|| {
            let cap = u32::from_le_bytes(cx.copy_in(len_ptr, 4)?[..4].try_into().unwrap()) as usize;
            cx.copy_out_any(val, &x[..x.len().min(cap)])?;
            cx.copy_out(len_ptr, &(x.len().min(cap) as u32).to_le_bytes())?;
            Ok(0)
        })();
        return r.unwrap_or_else(|e| e);
    }
    // wave12 GFN: FreeBSD's SO_NOSIGPIPE
    if is_fbsd(cx) && level == crate::fbsd::FBSD_SOL_SOCKET && opt == crate::fbsd::FBSD_SO_NOSIGPIPE {
        let on = U.lock().socks[&sid].nosigpipe as u32;
        let r: Result<i64, i64> = (|| {
            let cap = u32::from_le_bytes(cx.copy_in(len_ptr, 4)?[..4].try_into().unwrap()) as usize;
            cx.copy_out_any(val, &on.to_le_bytes()[..4.min(cap)])?;
            cx.copy_out(len_ptr, &(4.min(cap) as u32).to_le_bytes())?;
            Ok(0)
        })();
        return r.unwrap_or_else(|e| e);
    }
    if level as u32 != SOL_SOCKET {
        return ENOPROTOOPT;
    }
    let int = |v: u32| v.to_le_bytes().to_vec();
    let bytes = {
        let u = U.lock();
        let s = &u.socks[&sid];
        match opt {
            3 => int(s.ty),                                   // SO_TYPE
            4 => int(0),                                      // SO_ERROR
            7 if s.dgram() => int(s.sndbuf),                  // w26-n: SO_SNDBUF
            8 if s.dgram() => int(s.rcvbuf),                  // w26-n: SO_RCVBUF
            7 | 8 => int(BUFFER_LIMIT as u32),                // SO_SNDBUF, SO_RCVBUF
            16 => int(s.passcred as u32),                     // SO_PASSCRED
            17 => match &s.state {
                // SO_PEERCRED
                // (wave16 GS: the pid as the reader's PID namespace shows it)
                State::Connected { peer_cred, .. } => Ucred { pid: crate::pid_seen(cx, peer_cred.pid), ..*peer_cred }.bytes().to_vec(),
                State::Listening { cred, .. } => Ucred { pid: crate::pid_seen(cx, cred.pid), ..*cred }.bytes().to_vec(),
                State::Dgram { peer_cred: Some(c), .. } => Ucred { pid: crate::pid_seen(cx, c.pid), ..*c }.bytes().to_vec(),
                State::Unconnected | State::Dgram { .. } => Ucred { pid: 0, uid: u32::MAX, gid: u32::MAX }.bytes().to_vec(),
            },
            77 => {
                // SO_PEERPIDFD: a pidfd for the peer process
                let pid = match &s.state {
                    State::Connected { peer_cred, .. } => peer_cred.pid as u64,
                    State::Dgram { peer_cred: Some(c), .. } => c.pid as u64,
                    _ => 0,
                };
                drop(u);
                if pid == 0 {
                    return -61; // ENODATA
                }
                let fd = crate::pidfd::open_for(cx, pid, 0);
                if fd < 0 {
                    return fd;
                }
                int(fd as u32)
            }
            30 => int(matches!(s.state, State::Listening { .. }) as u32), // SO_ACCEPTCONN
            38 => int(0),                                                 // SO_PROTOCOL
            39 => int(AF_UNIX as u32),                                    // SO_DOMAIN
            20 | 21 => alloc::vec![0u8; 16],                              // SO_RCVTIMEO, SO_SNDTIMEO
            _ => return ENOPROTOOPT,
        }
    };
    let r: Result<i64, i64> = (|| {
        let cap = u32::from_le_bytes(cx.copy_in(len_ptr, 4)?[..4].try_into().unwrap()) as usize;
        cx.copy_out_any(val, &bytes[..bytes.len().min(cap)])?;
        cx.copy_out(len_ptr, &(bytes.len().min(cap) as u32).to_le_bytes())?;
        Ok(0)
    })();
    r.unwrap_or_else(|e| e)
}

fn sockopt_set(cx: &Cx, sid: u64) -> i64 {
    let (level, opt, val, len) = (cx.args[1], cx.args[2], cx.args[3], cx.args[4]);
    // wave12 GFN: FreeBSD's SO_NOSIGPIPE (SOL_SOCKET 0xffff, 0x800; pre_args keeps them)
    if is_fbsd(cx) && level == crate::fbsd::FBSD_SOL_SOCKET && opt == crate::fbsd::FBSD_SO_NOSIGPIPE {
        if len < 4 {
            return EINVAL;
        }
        return match cx.copy_in(val, 4) {
            Ok(v) => {
                U.lock().socks.get_mut(&sid).unwrap().nosigpipe = u32::from_le_bytes(v[..4].try_into().unwrap()) != 0;
                0
            }
            Err(e) => e,
        };
    }
    if level as u32 != SOL_SOCKET {
        return ENOPROTOOPT;
    }
    // w26-n: SO_SNDBUF/SO_RCVBUF (and the FORCE forms with CAP_NET_ADMIN) as Linux:
    // twice the value, at most twice net.core.[wr]mem_max, at least the floors
    if matches!(opt, 7 | 8 | 32 | 33) {
        if len < 4 {
            return EINVAL;
        }
        let v = match cx.copy_in(val, 4) {
            Ok(v) => u32::from_le_bytes(v[..4].try_into().unwrap()),
            Err(e) => return e,
        };
        let force = opt >= 32;
        if force && cx.c.caps & CAP_NET_ADMIN == 0 {
            return EPERM;
        }
        let v = if force { (v as i32).max(0) as u32 } else { v.min(WMEM_MAX) };
        let snd = opt == 7 || opt == 32;
        let v = v.saturating_mul(2).max(if snd { SOCK_MIN_SNDBUF } else { SOCK_MIN_RCVBUF });
        let mut after = After::default();
        {
            let mut u = U.lock();
            let s = u.socks.get_mut(&sid).unwrap();
            if snd {
                s.sndbuf = v;
            } else {
                s.rcvbuf = v;
            }
            if s.dgram() {
                // (a larger buffer lets waiting senders go on)
                let mut work = Dwork::default();
                work.retry.push(sid);
                work.publish.insert(sid);
                dgram_pump(&mut u, work, &mut after);
            }
        }
        after.run();
        return 0;
    }
    if opt == 16 {
        // SO_PASSCRED
        if len < 4 {
            return EINVAL;
        }
        match cx.copy_in(val, 4) {
            Ok(v) => {
                let mut u = U.lock();
                u.socks.get_mut(&sid).unwrap().passcred = u32::from_le_bytes(v[..4].try_into().unwrap()) != 0;
                u.persist_sock(sid);
            }
            Err(e) => return e,
        }
    }
    0 // buffer sizes, timeouts and the like are accepted and ignored
}

fn shutdown(sid: u64, how: u64) -> i64 {
    if how > 2 {
        return EINVAL;
    }
    if U.lock().socks.get(&sid).is_some_and(|s| s.dgram()) {
        return dgram_shutdown(sid, how);
    }
    let mut after = After::default();
    let r = {
        let mut u = U.lock();
        let Some((pair, side)) = u.pair_of(sid) else { return ENOTCONN };
        if how != 1 {
            u.socks.get_mut(&sid).unwrap().shut_rd = true;
            u.persist_sock(sid);
        }
        if how != 0 {
            u.pairs.get_mut(&pair).unwrap().q[1 - side].write_closed = true;
        }
        let socks = u.pairs[&pair].socks;
        settle(&mut u, socks[0], &mut after);
        settle(&mut u, socks[1], &mut after);
        0
    };
    after.run();
    r
}

/// The calls on a Unix socket (slot `cx.c.obj`): the socket calls, and `read`, `write`,
/// `readv`, `writev`, `ioctl`.
pub fn call(cx: &Cx) -> (i64, u64) {
    let sid = match sid_of(cx) {
        Ok(s) => s,
        Err(e) => return (e, 0),
    };
    let a = cx.args;
    // wave9 GX3: the receive and send calls are safe to send again until their change is
    // written
    if matches!(cx.nr, 0 | 1 | 19 | 20 | 44 | 45 | 46 | 47 | 299 | 307) {
        kstore::resend_safe(cx.page(), cx.id, true);
    }
    match cx.nr {
        0 | 19 => match Iov::of_call(cx) {
            Ok(iov) => recv(cx, sid, iov, RecvKind::Read, 0),
            Err(e) => (e, 0),
        },
        1 | 20 => match Iov::of_call(cx) {
            Ok(iov) => send(cx, sid, iov, (0, 0), 0, None),
            Err(e) => (e, 0),
        },
        16 => (ioctl(cx, sid), 0),
        // w26-n: a datagram socket's connect (any address family) and sendto
        42 if U.lock().socks.get(&sid).is_some_and(|s| s.dgram()) => dgram_connect_call(cx, sid),
        44 if U.lock().socks.get(&sid).is_some_and(|s| s.dgram()) => dgram_sendto_call(cx, sid),
        49 | 42 if cx.c.obj_flags & LX_OBJ_FLAGS_VFSCTX != 0 => by_vfs(cx, sid), // wave7 G7-5
        49 => (bind(cx, sid), 0),
        50 => (listen(cx, sid), 0),
        42 => (connect(cx, sid), 0),
        43 => accept(cx, sid, 0),
        288 => accept(cx, sid, a[3]),
        44 => {
            // sendto(fd, buf, len, flags, dest, addrlen): a stream's (w26-n: Linux's
            // answers) EOPNOTSUPP unconnected, EISCONN connected; a seqpacket's ignored
            let ty = U.lock().socks[&sid].ty;
            if a[4] != 0 && ty == SOCK_STREAM {
                return (if U.lock().pair_of(sid).is_none() { EOPNOTSUPP } else { EISCONN }, 0);
            }
            send(cx, sid, Iov::one(a[1], a[2]), (0, 0), a[3], None)
        }
        45 => recv(cx, sid, Iov::one(a[1], a[2]), RecvKind::From(a[4], a[5]), a[3]),
        46 => sendmsg(cx, sid, a[1], a[2], None),
        47 => recvmsg(cx, sid, a[1], a[2], false),
        307 | 299 => mmsg(cx, sid),
        48 => (shutdown(sid, a[1]), 0),
        51 => {
            let sa = Addr::sockaddr(U.lock().socks[&sid].local.as_ref());
            (put_sockaddr(cx, a[1], a[2], &sa).map_or_else(|e| e, |()| 0), 0)
        }
        52 => {
            let peer = match &U.lock().socks[&sid].state {
                State::Connected { peer_addr, .. } => Some(Addr::sockaddr(peer_addr.as_ref())),
                State::Dgram { peer, peer_addr, .. } if *peer != 0 => Some(Addr::sockaddr(peer_addr.as_ref())),
                _ => None,
            };
            match peer {
                Some(sa) => (put_sockaddr(cx, a[1], a[2], &sa).map_or_else(|e| e, |()| 0), 0),
                None => (ENOTCONN, 0),
            }
        }
        54 => (sockopt_set(cx, sid), 0),
        55 => (sockopt_get(cx, sid), 0),
        _ => (EINVAL, 0),
    }
}

fn sendmsg(cx: &Cx, sid: u64, msg: u64, flags: u64, mmsg: Option<u64>) -> (i64, u64) {
    let hdr = match msghdr_in(cx, msg) {
        Ok(h) => h,
        Err(e) => return (e, 0),
    };
    let f = |o: usize| Cx::u64_at(&hdr, o);
    let (name, iov, iovlen, control, controllen) = (f(0), f(16), f(24), f(32), f(40));
    if U.lock().socks.get(&sid).is_some_and(|s| s.dgram()) {
        // w26-n: a datagram's destination (none: the peer; a path name's node from the
        // kernel, which gets the call when it is not resolved yet)
        let namelen = Cx::u64_at(&hdr, 8) as u32 as u64;
        let dest = if name != 0 && namelen != 0 {
            match read_dest(cx, name, namelen) {
                Ok(a) => Some(a),
                Err(NEED_KERNEL) => return hydra_rt::svcrt::redirect(cx.page(), 0, 0, 0),
                Err(e) => return (e, 0),
            }
        } else {
            None
        };
        return match Iov::array(cx, iov, iovlen) {
            Ok(v) => dgram_send(cx, sid, v, (control, controllen), flags, mmsg, dest),
            Err(e) => (e, 0),
        };
    }
    {
        // (w26-n: Linux: a stream's name EOPNOTSUPP unconnected, EISCONN connected; a
        // seqpacket's ignored)
        let u = U.lock();
        if name != 0 && Cx::u64_at(&hdr, 8) as u32 != 0 && u.socks[&sid].ty == SOCK_STREAM {
            return (if u.pair_of(sid).is_none() { EOPNOTSUPP } else { EISCONN }, 0);
        }
    }
    match Iov::array(cx, iov, iovlen) {
        Ok(v) => send(cx, sid, v, (control, controllen), flags, mmsg),
        Err(e) => (e, 0),
    }
}

fn recvmsg(cx: &Cx, sid: u64, msg: u64, flags: u64, mmsg: bool) -> (i64, u64) {
    let hdr = match msghdr_in(cx, msg) {
        Ok(h) => h,
        Err(e) => return (e, 0),
    };
    match Iov::array(cx, Cx::u64_at(&hdr, 16), Cx::u64_at(&hdr, 24)) {
        Ok(v) => recv(cx, sid, v, RecvKind::Msg { msg, mmsg }, flags),
        Err(e) => (e, 0),
    }
}

/// `sendmmsg`/`recvmmsg`: one message at a time (`struct mmsghdr` is 64 bytes). Only the
/// first may wait; later ones stop the call when they would.
fn mmsg(cx: &Cx, sid: u64) -> (i64, u64) {
    let a = cx.args;
    let send = cx.nr == 307;
    if send && cx.c.ino == 0 && U.lock().socks.get(&sid).is_some_and(|s| s.dgram()) {
        // w26-n: a datagram socket's messages to path names need their nodes: the kernel
        // sends them one by one with their nodes (before any of them went here)
        for i in 0..a[2].min(1024) {
            let Ok(h) = msghdr_in(cx, a[1] + i * 64) else { break };
            let (name, namelen) = (Cx::u64_at(&h, 0), Cx::u64_at(&h, 8) as u32 as u64);
            if name == 0 || namelen < 3 {
                continue;
            }
            if cx.copy_in(name, 3).is_ok_and(|b| fbsd_sa(cx, b).get(2).is_some_and(|&c| c != 0)) {
                return hydra_rt::svcrt::redirect(cx.page(), 0, 0, 0);
            }
        }
    }
    let mut done = 0u64;
    while done < a[2] {
        let m = a[1] + done * 64;
        let flags = if done == 0 { a[3] } else { a[3] | MSG_DONTWAIT };
        let (r, f) = if send { sendmsg(cx, sid, m, flags, Some(m)) } else { recvmsg(cx, sid, m, flags, true) };
        if f & LX_REPLY_PENDING != 0 {
            return (r, f);
        }
        if r < 0 {
            if done == 0 {
                return (r, 0);
            }
            break;
        }
        done += 1;
        if !send {
            break; // return what is there rather than waiting for more
        }
    }
    (done as i64, 0)
}

fn ioctl(cx: &Cx, sid: u64) -> i64 {
    let n = {
        let u = U.lock();
        let s = &u.socks[&sid];
        match cx.args[1] {
            // w26-n: a datagram socket's: its first datagram's length, its bytes not read
            0x541B if s.dgram() => u.dq(sid).and_then(|q| q.chain.segs.front()).map_or(0, |s| s.len as usize),
            0x5411 if s.dgram() => s.wmem.get(),
            // FIONREAD / SIOCINQ
            0x541B => u.pair_of(sid).map_or(0, |(p, side)| {
                let q = &u.pairs[&p].q[side];
                if s.ty == SOCK_STREAM {
                    q.bytes()
                } else {
                    q.chain.segs.front().map_or(0, |s| s.len as usize)
                }
            }),
            // SIOCOUTQ: bytes the peer has not read yet
            0x5411 => u.pair_of(sid).map_or(0, |(p, side)| u.pairs[&p].q[1 - side].bytes()),
            r if r & 0xFF00 == 0x5400 => return ENOTTY,
            _ => return EINVAL,
        }
    };
    match cx.copy_out(cx.args[2], &(n as i32).to_le_bytes()) {
        Ok(()) => 0,
        Err(e) => e,
    }
}

// ----------------------------------------------------------------------
// Ends
// ----------------------------------------------------------------------

/// Socket `sid` goes away (its last descriptor closed, or it was never received).
fn close_sock(u: &mut Unix, sid: u64, after: &mut After) {
    let Some(s) = u.socks.remove(&sid) else { return };
    kstore::release(sid);
    if let Some(slot) = s.slot {
        u.by_slot.remove(&slot);
    }
    // (w26-n review 1: a sender that closes waits for nobody)
    u.unblock_sender(sid);
    for w in s.waits {
        // (a descriptor's last close while its call waits cannot happen: the kernel holds
        // the descriptor during the call; these are calls of a process that ended)
        if let Wait::Send { mut fds, tokrec, .. } = w {
            after.drop.append(&mut fds);
            after.rel.push(tokrec);
        }
    }
    // (w26-n: the name goes first: senders tried again below find nobody under it)
    if let Some(addr) = &s.local {
        let key = addr.key(s.ns);
        if u.names.get(&key) == Some(&sid) {
            u.names.remove(&key);
        }
    }
    match s.state {
        st @ State::Dgram { .. } => dgram_closed(u, sid, st, &s.wmem, after),
        State::Connected { pair, side, .. } => {
            let mut gone = {
                let p = u.pairs.get_mut(&pair).unwrap();
                let mine = &mut p.q[side];
                mine.read_closed = true;
                let fds = mine.drain();
                p.q[1 - side].write_closed = true;
                fds
            };
            after.drop.append(&mut gone);
            let other = u.pairs[&pair].socks[1 - side];
            if u.socks.contains_key(&other) {
                // The peer's waiting receivers see end of file, its senders EPIPE
                settle(u, other, after);
                fail_senders(u, other, after);
                u.publish(other, true);
            } else {
                let mut fds = u.dispose_pair(pair);
                after.drop.append(&mut fds);
            }
        }
        State::Listening { pending, .. } => {
            // Connections nobody accepted are refused
            for c in pending {
                close_sock(u, c, after);
            }
        }
        State::Unconnected => {}
    }
}

/// Fails the senders waiting on socket `sid` whose peer is gone (`EPIPE`, or what they sent).
fn fail_senders(u: &mut Unix, sid: u64, after: &mut After) {
    let Some(s) = u.socks.get_mut(&sid) else { return };
    let mut keep = VecDeque::new();
    for w in s.waits.drain(..) {
        match w {
            Wait::Send { c, done, flags, mut fds, mmsg, tokrec, .. } => {
                after.drop.append(&mut fds);
                after.rel.push(tokrec);
                if done > 0 {
                    after.done.push((c.id, finish_send(&c, done as i64, mmsg)));
                } else {
                    if flags & MSG_NOSIGNAL == 0 {
                        after.pipe.push(c.tgid);
                    }
                    after.done.push((c.id, EPIPE));
                }
            }
            w => keep.push_back(w),
        }
    }
    s.waits = keep;
}

/// The last descriptor of socket slot `slot` went away.
pub fn closed(slot: u32) {
    let mut after = After::default();
    {
        let mut u = U.lock();
        if let Some(sid) = u.by_slot.get(&slot).copied() {
            close_sock(&mut u, sid, &mut after);
        }
    }
    after.run();
}

/// A signal for the caller of pending call `id`: `true` if it was one of ours.
pub fn interrupted(id: u64) -> bool {
    let mut after = After::default();
    let found = {
        let mut u = U.lock();
        let mut found = None;
        for s in u.socks.values_mut() {
            if let Some(pos) = s.waits.iter().position(|w| w.call().id == id) {
                found = Some(match s.waits.remove(pos).unwrap() {
                    Wait::Send { done, mut fds, c, mmsg, tokrec, .. } => {
                        after.drop.append(&mut fds);
                        after.rel.push(tokrec);
                        if done > 0 {
                            finish_send(&c, done as i64, mmsg)
                        } else {
                            ERESTARTSYS
                        }
                    }
                    _ => ERESTARTSYS,
                });
                break;
            }
        }
        found
    };
    after.run();
    match found {
        Some(r) => {
            let _ = sys::lx_complete(id, r);
            true
        }
        None => false,
    }
}

/// Process `tgid` ended: its waiting calls are gone.
pub fn on_exit(tgid: u64) {
    let mut after = After::default();
    {
        let mut u = U.lock();
        for s in u.socks.values_mut() {
            let mut keep = VecDeque::new();
            for w in s.waits.drain(..) {
                if w.call().tgid == tgid {
                    if let Wait::Send { mut fds, tokrec, .. } = w {
                        after.drop.append(&mut fds);
                        after.rel.push(tokrec);
                    }
                } else {
                    keep.push_back(w);
                }
            }
            s.waits = keep;
        }
    }
    after.run();
}

/// `/proc/net/unix`: each socket's flags (`__SO_ACCEPTCON` when listening), type, state (1
/// unconnected or listening, 3 connected), inode and name (abstract names with `@`).
pub fn proc_net_unix() -> alloc::string::String {
    let u = U.lock();
    let mut out = alloc::string::String::from("Num       RefCount Protocol Flags    Type St Inode Path\n");
    for s in u.socks.values() {
        let (flags, st) = match &s.state {
            State::Listening { .. } => (0x10000u32, 1u8),
            State::Connected { .. } => (0, 3),
            State::Dgram { peer, .. } => (0, if *peer != 0 && *peer != DEAD { 3 } else { 1 }),
            State::Unconnected => (0, 1),
        };
        let name = match &s.local {
            Some(Addr::Path { shown, .. }) => alloc::format!(" {}", alloc::string::String::from_utf8_lossy(shown)),
            Some(Addr::Abstract(n)) => alloc::format!(" @{}", alloc::string::String::from_utf8_lossy(n)),
            None => alloc::string::String::new(),
        };
        out.push_str(&alloc::format!("0000000000000000: {:08X} {:08X} {:08X} {:04X} {:02X} {:5}{}\n", 2, 0, flags, s.ty, st, s.ino, name));
    }
    out
}

// ----------------------------------------------------------------------
// Garbage collection of sockets in flight
// ----------------------------------------------------------------------

/// Unix sockets in flight (tokens in queues) since the last collection, roughly: a send
/// carrying many starts a collection early.
static INFLIGHT_SENT: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);

/// Collects sockets alive only through queues nobody can read any more (Linux's `unix_gc`):
/// a socket sent through itself, or sockets in each other's queues, all closed by their
/// programs. A socket is a candidate when every kernel reference to it is a token in our
/// queues (`LX_OBJ_REFS` equals its count in flight); candidates reachable from the queue
/// of a socket that is not a candidate live on; the queues of the others are emptied, which
/// lets the kernel drop them (their ends come back as ordinary closes).
pub fn gc() {
    use alloc::collections::BTreeSet;
    INFLIGHT_SENT.store(0, core::sync::atomic::Ordering::Relaxed);
    let mut after = After::default();
    {
        let mut u = U.lock();
        // Each socket's receive queues: its own, and (listening) its pending connections'
        let queues_of = |u: &Unix, sid: u64| -> Vec<(u64, usize)> {
            let mut v = Vec::new();
            if let Some(ps) = u.rq_of(sid) {
                v.push(ps);
            }
            if let Some(State::Listening { pending, .. }) = u.socks.get(&sid).map(|s| &s.state) {
                for &c in pending {
                    if let Some(ps) = u.pair_of(c) {
                        v.push(ps);
                    }
                }
            }
            v
        };
        let mut inflight: BTreeMap<u32, u64> = BTreeMap::new();
        for p in u.pairs.values() {
            for q in &p.q {
                for seg in &q.segs {
                    for &s in &seg.unix_in {
                        *inflight.entry(s).or_insert(0) += 1;
                    }
                }
            }
        }
        if inflight.is_empty() {
            return;
        }
        let cand: BTreeSet<u32> = inflight.iter().filter(|(&s, &n)| sys::lx_obj(LX_OBJ_REFS, s as u64, 0, 0) == Ok(n)).map(|(&s, _)| s).collect();
        if cand.is_empty() {
            return;
        }
        // What the sockets that are not candidates hold is reachable
        let mut stack: Vec<u32> = Vec::new();
        for (&sid, s) in &u.socks {
            if s.slot.is_some_and(|sl| cand.contains(&sl)) || s.slot.is_none() {
                continue;
            }
            for (pair, side) in queues_of(&u, sid) {
                for seg in &u.pairs[&pair].q[side].segs {
                    stack.extend_from_slice(&seg.unix_in);
                }
            }
        }
        let mut alive: BTreeSet<u32> = BTreeSet::new();
        while let Some(s) = stack.pop() {
            if !cand.contains(&s) || !alive.insert(s) {
                continue;
            }
            if let Some(&sid) = u.by_slot.get(&s) {
                for (pair, side) in queues_of(&u, sid) {
                    for seg in &u.pairs[&pair].q[side].segs {
                        stack.extend_from_slice(&seg.unix_in);
                    }
                }
            }
        }
        for s in cand.difference(&alive) {
            let Some(&sid) = u.by_slot.get(s) else { continue };
            for (pair, side) in queues_of(&u, sid) {
                let q = &mut u.pairs.get_mut(&pair).unwrap().q[side];
                let mut fds = q.drain();
                after.drop.append(&mut fds);
                u.persist_pair(pair);
            }
        }
    }
    after.run();
}

/// The main thread, about once a second: collects when sockets are in flight.
pub fn gc_tick() {
    let any = U.lock().pairs.values().any(|p| p.q.iter().any(|q| q.segs.iter().any(|s| !s.unix_in.is_empty())));
    if any {
        gc();
    }
}

// ----------------------------------------------------------------------
// wave9 GX3 begin: kept records, and a Transparent restart taking the sockets back
// ----------------------------------------------------------------------

/// A socket name in a record: 0 none, 1 path (node, shown name), 2 abstract.
fn addr_rec(w: &mut kstore::W, a: Option<&Addr>) {
    match a {
        None => {
            w.u8(0);
        }
        Some(Addr::Path { shown, ino, gen }) => {
            // (review 1: kind 3 with the generation; 1 was without)
            w.u8(3).u64(*ino).u64(*gen).bytes(shown);
        }
        Some(Addr::Abstract(n)) => {
            w.u8(2).bytes(n);
        }
    }
}

#[allow(dead_code)] // (linux-server never restores)
fn addr_parse(r: &mut kstore::R) -> Option<Option<Addr>> {
    Some(match r.u8()? {
        0 => None,
        1 => {
            let ino = r.u64()?;
            Some(Addr::Path { ino, gen: 0, shown: r.bytes()?.to_vec() })
        }
        3 => {
            let (ino, gen) = (r.u64()?, r.u64()?);
            Some(Addr::Path { ino, gen, shown: r.bytes()?.to_vec() })
        }
        2 => Some(Addr::Abstract(r.bytes()?.to_vec())),
        _ => return None,
    })
}

/// What a socket's record says.
#[allow(dead_code)] // (linux-server never restores)
struct SockRec {
    ty: u32,
    st: u8,
    passcred: bool,
    shut_rd: bool,
    shut_wr: bool,
    ino: u64,
    pair: u64,
    side: usize,
    listener: u64,
    seq: u64,
    cred: Ucred,
    local: Option<Addr>,
    peer: Option<Addr>,
    ns: u32,
}

#[allow(dead_code)] // (linux-server never restores)
fn parse_sock(d: &[u8]) -> Option<SockRec> {
    let mut r = kstore::R::new(d);
    if r.u8()? != kstore::K_USOCK {
        return None;
    }
    let ty = r.u8()? as u32;
    let st = r.u8()?;
    let fl = r.u8()?;
    let (ino, pair, side, listener, seq) = (r.u64()?, r.u64()?, r.u8()? as usize, r.u64()?, r.u64()?);
    let cred = Ucred { pid: r.u32()?, uid: r.u32()?, gid: r.u32()? };
    let local = addr_parse(&mut r)?;
    let peer = addr_parse(&mut r)?;
    let ns = r.u32().unwrap_or(0);
    if !matches!(ty, SOCK_STREAM | SOCK_DGRAM | SOCK_SEQPACKET) || st > 3 || side > 1 {
        return None;
    }
    Some(SockRec { ty, st, passcred: fl & 1 != 0, shut_rd: fl & 2 != 0, shut_wr: fl & 4 != 0, ino, pair, side, listener, seq, cred, local, peer, ns })
}

/// A connection's record: its sockets and its two queues (chains restored in the arena,
/// segments' metadata read back), `None` if any part fails its checks (nothing kept).
#[allow(dead_code)] // (linux-server never restores)
fn parse_pair(d: &[u8], drop: &mut Vec<u64>) -> Option<Pair> {
    let a = arena::get();
    let mut r = kstore::R::new(d);
    if r.u8()? != kstore::K_UPAIR {
        return None;
    }
    let socks = [r.u64()?, r.u64()?];
    let mut q: [Queue; 2] = [Queue::default(), Queue::default()];
    let mut ok = true;
    for qi in q.iter_mut() {
        let (Some(fl), Some(img)) = (r.u8(), r.raw(arena::IMG)) else {
            ok = false;
            break;
        };
        qi.write_closed = fl & 1 != 0;
        qi.read_closed = fl & 2 != 0;
        let Some(chain) = Chain::restore(a, img) else {
            ok = false;
            break;
        };
        qi.chain = chain;
        for i in 0..qi.chain.segs.len() {
            match Queue::seg_of(qi.chain.meta(a, i)) {
                Some(mut s) => {
                    // (the head's descriptors went with its first bytes taken)
                    if i == 0 && qi.chain.head_pos > 0 {
                        s.fds.clear();
                        s.unix_in.clear();
                    }
                    qi.segs.push_back(s)
                }
                None => {
                    ok = false;
                    break;
                }
            }
        }
        if !ok {
            break;
        }
    }
    if !ok {
        for qi in q.iter_mut() {
            for s in qi.segs.iter_mut() {
                drop.append(&mut s.fds);
            }
            qi.segs.clear();
            qi.chain.clear();
            qi.chain.release(a);
        }
        return None;
    }
    Some(Pair { q, socks })
}

/// A restarted lx-ipc: the Unix sockets and connections from their records (`(id, data)`),
/// and the kernel's live socket objects `(slot, key)`. Returns the ids that live on and the
/// slots that could not be taken back (they go dead). Sockets whose last descriptor went
/// while lx-ipc was away are closed now (their peers see end of file); nobody waits yet:
/// waiting calls are sent again by the kernel.
#[allow(dead_code)] // (linux-server never restores)
pub fn restore(socks: &[(u64, &[u8])], pairs: &[(u64, &[u8])], objs: &[(u32, u64)], tokens: &[(u64, &[u8])]) -> (Vec<u64>, Vec<u32>) {
    let mut dead = Vec::new();
    let mut after = After::default();
    let live = {
        let mut u = U.lock();
        let mut recs: BTreeMap<u64, SockRec> = socks.iter().filter_map(|&(id, d)| parse_sock(d).map(|s| (id, s))).collect();
        // Connections: each socket that names one must be named back at its side
        for &(pid, d) in pairs {
            let Some(mut p) = parse_pair(d, &mut after.drop) else { continue };
            // (w26-n: a datagram socket's box names it at side 0)
            let named = (0..2).any(|s| recs.get(&p.socks[s]).is_some_and(|r| r.pair == pid && ((r.st == 2 && r.side == s) || (r.st == 3 && s == 0))));
            if named {
                u.pairs.insert(pid, p);
            } else {
                for q in p.q.iter_mut() {
                    after.drop.append(&mut q.drain());
                    q.chain.release(arena::get());
                }
            }
        }
        // Sockets (a connected one without its connection fails)
        let mut max_seq = 0;
        for (&sid, r) in recs.iter_mut() {
            let state = match r.st {
                0 => State::Unconnected,
                1 => State::Listening { pending: VecDeque::new(), cred: r.cred },
                3 => {
                    // w26-n: a datagram socket (its peer where the order is kept)
                    if !u.pairs.get(&r.pair).is_some_and(|p| p.socks[0] == sid) {
                        continue;
                    }
                    let peer_cred = (r.side == 1).then_some(r.cred);
                    let st = State::Dgram { rq: r.pair, peer: r.seq, peer_addr: r.peer.take(), peer_cred, rpeers: Vec::new() };
                    u.socks.insert(sid, Sock { ty: r.ty, state: st, local: r.local.take(), passcred: r.passcred, shut_rd: r.shut_rd, nosigpipe: false, slot: None, ino: r.ino, waits: VecDeque::new(), listener: 0, seq: 0, shut_wr: r.shut_wr, sndbuf: WMEM_MAX, rcvbuf: WMEM_MAX, wmem: Wmem::new(sid), ns: r.ns });
                    continue;
                }
                _ => {
                    if !u.pairs.get(&r.pair).is_some_and(|p| p.socks[r.side] == sid) {
                        continue;
                    }
                    State::Connected { pair: r.pair, side: r.side, peer_cred: r.cred, peer_addr: r.peer.take() }
                }
            };
            max_seq = max_seq.max(r.seq);
            u.socks.insert(sid, Sock { ty: r.ty, state, local: r.local.take(), passcred: r.passcred, shut_rd: r.shut_rd, nosigpipe: false, slot: None, ino: r.ino, waits: VecDeque::new(), listener: r.listener, seq: r.seq, shut_wr: false, sndbuf: WMEM_MAX, rcvbuf: WMEM_MAX, wmem: Wmem::new(sid), ns: r.ns });
        }
        u.seq = max_seq + 1;
        dgram_restored(&mut u);
        for &(slot, sid) in objs {
            let ok = u.socks.get(&sid).is_some_and(|s| s.slot.is_none()) && crate::obj::reserve(slot, LX_OBJ_KIND_UNIX);
            if !ok {
                dead.push(slot);
                continue;
            }
            u.socks.get_mut(&sid).unwrap().slot = Some(slot);
            u.by_slot.insert(slot, sid);
        }
        // Connections waiting in listeners (in their order); a socket with a slot was
        // accepted already
        let mut waiting: Vec<(u64, u64, u64)> = Vec::new();
        for (&sid, s) in u.socks.iter() {
            if s.listener != 0 && s.slot.is_none() {
                waiting.push((s.listener, s.seq, sid));
            }
        }
        waiting.sort();
        let mut gone: Vec<u64> = Vec::new();
        for (l, _, sid) in waiting {
            match u.socks.get_mut(&l).map(|ls| &mut ls.state) {
                Some(State::Listening { pending, .. }) => pending.push_back(sid),
                _ => gone.push(sid),
            }
        }
        let accepted: Vec<u64> = u.socks.iter().filter(|(_, s)| s.listener != 0 && s.slot.is_some()).map(|(&k, _)| k).collect();
        for sid in accepted {
            u.socks.get_mut(&sid).unwrap().listener = 0;
            u.persist_sock(sid);
        }
        // Names
        let named: Vec<(Vec<u8>, u64, bool)> = u.socks.iter().filter_map(|(&sid, s)| s.local.as_ref().map(|a| (a.key(s.ns), sid, matches!(s.state, State::Listening { .. })))).collect();
        for (k, sid, listening) in named {
            if listening || !u.names.contains_key(&k) {
                u.names.insert(k, sid);
            }
        }
        // Sockets closed while lx-ipc was away (no slot, not waiting in a listener)
        for (&sid, s) in u.socks.iter() {
            if s.slot.is_none() && s.listener == 0 {
                gone.push(sid);
            }
        }
        for sid in gone {
            close_sock(&mut u, sid, &mut after);
        }
        // Connections no socket names any more
        let orphans: Vec<u64> = u.pairs.iter().filter(|(_, p)| !p.socks.iter().any(|s| u.socks.contains_key(s))).map(|(&k, _)| k).collect();
        for pid in orphans {
            let mut fds = u.dispose_pair(pid);
            after.drop.append(&mut fds);
        }
        // Tokens a send took but had not queued when lx-ipc died: let go (those a queue
        // names were queued after all)
        let queued: alloc::collections::BTreeSet<u64> = u.pairs.values().flat_map(|p| p.q.iter()).flat_map(|q| q.segs.iter()).flat_map(|s| s.fds.iter().copied()).collect();
        for &(_, d) in tokens {
            let mut r = kstore::R::new(d);
            if r.u8() != Some(kstore::K_TOKENS) {
                continue;
            }
            let n = r.u8().unwrap_or(0) as usize;
            for _ in 0..n {
                match r.u64() {
                    Some(t) if !queued.contains(&t) => after.drop.push(t),
                    _ => {}
                }
            }
        }
        let ids: Vec<u64> = u.socks.keys().copied().collect();
        for &sid in &ids {
            u.publish(sid, true);
        }
        let mut live = ids;
        live.extend(u.pairs.keys().copied());
        live
    };
    after.run();
    (live, dead)
}

/// w26-n: a restored lx-ipc's datagram sockets: who is whose peer (a peer not restored
/// closed: [`DEAD`]), and the datagrams queued charged to their senders again.
#[allow(dead_code)] // (linux-server never restores)
fn dgram_restored(u: &mut Unix) {
    let ids: Vec<(u64, u64)> = u.socks.iter().filter(|(_, s)| s.dgram()).map(|(&k, s)| (k, s.peer())).collect();
    for (sid, peer) in ids {
        if peer == 0 || peer == DEAD {
            continue;
        }
        if u.socks.get(&peer).is_some_and(|p| p.dgram()) {
            if let Some(State::Dgram { rpeers, .. }) = u.socks.get_mut(&peer).map(|p| &mut p.state) {
                rpeers.push(sid);
            }
        } else if let Some(State::Dgram { peer, .. }) = u.socks.get_mut(&sid).map(|s| &mut s.state) {
            *peer = DEAD;
        }
    }
    let wm: BTreeMap<u64, Arc<Wmem>> = u.socks.iter().filter(|(_, s)| s.dgram()).map(|(&k, s)| (k, s.wmem.clone())).collect();
    let boxes: Vec<u64> = u.socks.values().filter_map(|s| match s.state {
        State::Dgram { rq, .. } => Some(rq),
        _ => None,
    }).collect();
    for b in boxes {
        let Some(p) = u.pairs.get_mut(&b) else { continue };
        for seg in p.q[0].segs.iter_mut() {
            if let Some(w) = wm.get(&seg.sender) {
                w.bytes.fetch_add(seg.charge as u64, Ordering::Relaxed);
                seg.wm = Some(w.clone());
                // (review 1: its arena share again, by the user it carries; its charge
                // stands for its size, which the record does not keep apart)
                seg.quid = seg.cred.uid;
                seg.cost = seg.charge as u64;
                dg_force(seg.quid, seg.cost);
            }
        }
    }
}

/// Unix sockets and connections (the restart's log line).
#[allow(dead_code)] // (linux-server never restores)
pub fn count() -> (usize, usize) {
    let u = U.lock();
    (u.socks.len(), u.pairs.len())
}
// wave9 GX3 end
