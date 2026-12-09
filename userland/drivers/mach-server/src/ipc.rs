//! # The Mach IPC tables (wave 15 stage 2 step 2, Group O; wave15 GO)
//!
//! Pure state (no system calls), so the host tests (`tests/host-w15-o`) run it as it is:
//! spaces (one per process, by process id), ports, port sets, rights, queued messages,
//! semaphores, notifications and the callers waiting for any of them. `main.rs` reads and
//! writes the callers' memory and answers the kernel; everything here works on bytes
//! already read and says what to write and whom to wake ([`Ipc::take_effects`]).
//!
//! ## Rights
//! A space maps names to entries (XNU's `ipc_entry`): a port's receive right and send
//! rights share one name (with a user-reference count for send rights), each send-once right
//! has a name of its own, a dead name keeps its references, a port set has its name. Every
//! operation looks the name up in the **caller's** space and checks the right it needs, so a
//! process can only use rights it made or was sent. Names are `n << 8 | 0x0B`, never one of
//! the reserved kernel-object names (`mach_msg::reserved_name`).
//!
//! `srights`/`sorights` count a port's send and send-once rights that exist (in spaces, in
//! messages, held for notifications or as special ports); `mscount` the send rights made.
//! When the last send right goes, a no-senders request is answered; when the receive right
//! goes, the port dies: its queue is destroyed, every send right becomes a dead name and
//! dead-name requests are answered; a destroyed send-once right sends a send-once
//! notification. A process that ends gives everything up ([`Ipc::drop_space`]).
//!
//! ## Waiting
//! A receive with nothing queued, a semaphore wait, and a send to a full queue wait: the
//! caller's request is kept ([`Waiter`]) and answered later. A receive is answered with
//! `next::RCV_READY` after its message was set aside for the thread (`staged`), and the
//! kernel makes the receive again, which takes it: so the message is written by the call of
//! the receiving thread itself (and its out-of-line memory mapped there).

use alloc::boxed::Box;
use alloc::collections::{BTreeMap, BTreeSet, VecDeque};
use alloc::vec::Vec;

use crate::mach_msg as mm;
use crate::mach_msg::{kr, next, Desc, Header, SenderIds};

/// A process id (a space's key).
pub type Tgid = u64;
/// A port's or port set's identity (never reused).
pub type ObjId = u64;
/// The kernel's request id of a waiting call.
pub type ReqId = u64;

/// `MACH_PORT_DEAD`.
pub const PORT_DEAD: u32 = u32::MAX;
/// The default queue limit (`MACH_PORT_QLIMIT_DEFAULT`).
pub const QLIMIT_DEFAULT: u32 = 5;
/// The largest queue limit (`MACH_PORT_QLIMIT_MAX`).
pub const QLIMIT_MAX: u32 = 1024;
/// Names one space may hold.
pub const NAMES_MAX: usize = 1 << 16;
/// Semaphores one process may hold (15-N's limit).
pub const SEMS_MAX: u32 = 4096;
/// Bytes of messages (inline and out-of-line) one process may have queued.
pub const QUEUED_PER_SENDER: u64 = 64 << 20;
/// Bytes of messages queued in all.
pub const QUEUED_TOTAL: u64 = 512 << 20;
/// The largest semaphore count.
pub const SEM_COUNT_MAX: i64 = i32::MAX as i64;
/// What a message costs the budgets besides its bytes: the `Msg`, its queue slot and its
/// vectors (counted high, so the budgets bound the service's real memory).
pub const MSG_OVERHEAD: u64 = 256;
/// What each descriptor costs besides its out-of-line bytes (its `Item`).
pub const DESC_OVERHEAD: u64 = 64;
/// What each right of an out-of-line port array costs (its `Right`).
pub const RIGHT_OVERHEAD: u64 = 16;
/// Messages a queue holds at most, send-once ones and server-made ones included (XNU lets
/// send-once messages past the queue limit; here they may go this far).
pub const QUEUE_HARD: usize = 2 * QLIMIT_MAX as usize;
/// Server-made messages (notifications, replies to task-port requests) one queue holds at
/// most: more are dropped (their rights released).
pub const SERVER_MSGS_PER_PORT: usize = 256;
/// Ports (and semaphores) one process may have made that are alive.
pub const PORTS_PER_SPACE: u32 = 16384;
/// Ports alive in all.
pub const PORTS_TOTAL: usize = 1 << 18;
/// Bytes of messages the processes of one user (effective uid) may have queued (root: no
/// such limit).
pub const QUEUED_PER_UID: u64 = 4 * QUEUED_PER_SENDER;
/// Of [`QUEUED_TOTAL`], what only root may use.
pub const QUEUED_ROOT_RESERVE: u64 = 64 << 20;
/// Ports (semaphores included) the processes of one user may have made that are alive
/// (root: no such limit).
pub const PORTS_PER_UID: u32 = 4 * PORTS_PER_SPACE;
/// Of [`PORTS_TOTAL`], what only root may use.
pub const PORTS_ROOT_RESERVE: usize = PORTS_PER_SPACE as usize;
/// The uid of a space not seen yet (counted as an ordinary user).
pub const UID_UNKNOWN: u32 = u32::MAX;

/// The budget cost of a send (its bytes and overheads).
pub fn sent_cost(s: &Sent) -> u64 {
    MSG_OVERHEAD
        + (s.inline.len() + mm::HEADER) as u64
        + s.descs.len() as u64 * DESC_OVERHEAD
        + s.ool.iter().map(|v| v.len() as u64).sum::<u64>()
        + s.ool_names.iter().map(|v| v.len() as u64 * (4 + RIGHT_OVERHEAD)).sum::<u64>()
}

/// The budget cost of a server-made message.
fn server_cost(m: &Msg) -> u64 {
    MSG_OVERHEAD + (m.inline.len() + mm::HEADER) as u64 + m.items.len() as u64 * DESC_OVERHEAD
}

/// Who is calling.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Caller {
    /// Its process (the space).
    pub tgid: Tgid,
    /// Its thread.
    pub tid: u64,
    /// Its ids (for trailers).
    pub ids: SenderIds,
}

/// A right in flight (in a message, held for a notification or as a special port).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Right {
    /// No right (`MACH_PORT_NULL`).
    None,
    /// A send right.
    Send(ObjId),
    /// A send-once right.
    SendOnce(ObjId),
    /// A receive right.
    Recv(ObjId),
    /// A dead name.
    Dead,
}

/// What a message carries beside its inline data.
#[derive(Clone, Debug)]
pub enum Item {
    /// A port descriptor (guarded: `(flags, context)`) and the type it is received as
    /// (kept for a null or dead right too, as XNU does: MIG checks it).
    Port(Right, Option<(u16, u64)>, u8),
    /// Out-of-line memory.
    Ool {
        /// The bytes.
        data: Vec<u8>,
        /// `copy`.
        copy: u8,
        /// Volatile.
        volatile: bool,
    },
    /// Out-of-line rights.
    OolPorts(Vec<Right>, u8),
    /// A name every space has already (a kernel object's fixed name), with its type.
    Name(u32, u8),
}

/// A queued message.
#[derive(Clone, Debug)]
pub struct Msg {
    /// `msgh_id`.
    pub id: i32,
    /// Complex (descriptors follow).
    pub complex: bool,
    /// What the destination right was (`MOVE_SEND` or `MOVE_SEND_ONCE`, as received).
    pub dest_type: u8,
    /// The reply right.
    pub reply: Right,
    /// The descriptors' contents.
    pub items: Vec<Item>,
    /// Inline data after the descriptors.
    pub inline: Vec<u8>,
    /// The sender's ids.
    pub sender: SenderIds,
    /// The process whose budget it counts against (its sender; for a server-made message
    /// the owner of the port it went to; 0: none).
    pub from: Tgid,
    /// The user whose budget it counts against.
    pub uid: u32,
    /// Bytes counted against the budgets.
    pub cost: u64,
    /// A server-made message: the port whose count of those it is in (0: a sent one).
    pub sport: ObjId,
}

impl Msg {
    /// The size of the header, body and inline data (`msgh_size` as received).
    pub fn size(&self) -> usize {
        let d: usize = self
            .items
            .iter()
            .map(|i| match i {
                Item::Port(_, None, _) | Item::Name(..) => 12,
                _ => 16,
            })
            .sum();
        mm::HEADER + if self.complex { 4 + d } else { 0 } + self.inline.len()
    }

    /// The out-of-line regions' sizes (memory, then each port array as 4 bytes a name).
    pub fn ool_sizes(&self) -> Vec<u64> {
        self.items
            .iter()
            .filter_map(|i| match i {
                Item::Ool { data, .. } => Some(data.len() as u64),
                Item::OolPorts(r, _) => Some(r.len() as u64 * 4),
                _ => None,
            })
            .collect()
    }

    /// The pages a receiver maps for the out-of-line regions.
    pub fn ool_pages(&self) -> u64 {
        mm::ool_layout(&self.ool_sizes()).0
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Kind {
    Normal,
    Sem,
}

#[derive(Debug)]
struct Port {
    /// The receive right's holder: `(space, name)`; `None` while it is in a message.
    recv: Option<(Tgid, u32)>,
    queue: VecDeque<Msg>,
    qlimit: u32,
    seqno: u32,
    mscount: u32,
    srights: u32,
    sorights: u32,
    pset: Option<ObjId>,
    context: u64,
    guarded: bool,
    /// No-senders request: the notify port's send-once right and the sync count.
    nsreq: Option<(ObjId, u32)>,
    /// Receivers waiting on the port itself.
    rcv_waiters: VecDeque<ReqId>,
    /// Senders waiting for room.
    snd_waiters: VecDeque<ReqId>,
    kind: Kind,
    /// A semaphore's count and its owner's space (for the limit).
    sem: i64,
    sem_owner: Tgid,
    sem_waiters: VecDeque<ReqId>,
    /// The entries naming it: `(space, name)`.
    holders: BTreeSet<(Tgid, u32)>,
    /// While its receive right is in a message: the port that message was sent to.
    transit: Option<ObjId>,
    /// The process that made it (its count of ports).
    maker: Tgid,
    /// The user whose count of ports it is in.
    uid: Option<u32>,
    /// Server-made messages for it not yet received or dropped.
    smsgs: usize,
}

impl Port {
    fn new(kind: Kind) -> Self {
        Port {
            recv: None,
            queue: VecDeque::new(),
            qlimit: QLIMIT_DEFAULT,
            seqno: 0,
            mscount: 0,
            srights: 0,
            sorights: 0,
            pset: None,
            context: 0,
            guarded: false,
            nsreq: None,
            rcv_waiters: VecDeque::new(),
            snd_waiters: VecDeque::new(),
            kind,
            sem: 0,
            sem_owner: 0,
            sem_waiters: VecDeque::new(),
            holders: BTreeSet::new(),
            transit: None,
            maker: 0,
            uid: None,
            smsgs: 0,
        }
    }
}

#[derive(Debug)]
struct Pset {
    owner: (Tgid, u32),
    members: Vec<ObjId>,
    waiters: VecDeque<ReqId>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Obj {
    Port(ObjId),
    Pset(ObjId),
    Dead,
}

#[derive(Clone, Copy, Debug)]
struct Entry {
    obj: Obj,
    recv: bool,
    srefs: u32,
    so: bool,
    dead: u32,
    /// A dead-name request: the notify port's send-once right.
    dnreq: Option<ObjId>,
}

#[derive(Debug, Default)]
struct Space {
    names: BTreeMap<u32, Entry>,
    /// Port -> its send/receive name.
    rev: BTreeMap<ObjId, u32>,
    next: u32,
    /// Special ports (`task_set_special_port`): each holds a send right.
    special: BTreeMap<u32, ObjId>,
    sems: u32,
    queued: u64,
    /// Ports it made that are alive.
    ports: u32,
    /// Its effective uid as last seen ([`Ipc::note_uid`]).
    uid: u32,
}

/// A send that waits for room, kept whole to be made again.
#[derive(Clone, Debug)]
pub struct Sent {
    /// The header as sent.
    pub header: Header,
    /// The descriptors as sent.
    pub descs: Vec<Desc>,
    /// Inline data after the descriptors.
    pub inline: Vec<u8>,
    /// Each out-of-line memory descriptor's bytes (in descriptor order).
    pub ool: Vec<Vec<u8>>,
    /// Each out-of-line port descriptor's names (in descriptor order).
    pub ool_names: Vec<Vec<u32>>,
    /// `MACH_SEND_*` options.
    #[allow(dead_code)]
    pub option: u64,
}

/// What a waiting call waits for.
#[derive(Debug)]
pub enum Wait {
    /// A message on a port or set (`name`: what it received on).
    Recv(u32),
    /// A semaphore.
    Sem(#[allow(dead_code)] ObjId),
    /// Room in a queue; then (`then_rcv`) the receive part of the call.
    Send(Box<Sent>, bool),
}

/// A waiting call.
#[derive(Debug)]
pub struct Waiter {
    /// Who.
    pub caller: Caller,
    /// Deadline (monotonic nanoseconds).
    pub deadline: Option<u64>,
    /// What for.
    pub what: Wait,
    /// The object it is queued on.
    obj: ObjId,
}

/// Something `main.rs` must do after the tables' lock is let go.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Effect {
    /// Answer request `id` with `result`; `staged`: a message was set aside for that
    /// `(process, thread)`: if the answer cannot be given, call [`Ipc::unstage`].
    Complete(ReqId, i64, Option<(Tgid, u64)>),
}

/// A message ready for a receiver: the bytes for its buffer and out-of-line regions to
/// write at offsets of the region mapped for it.
#[derive(Debug, Default)]
pub struct Delivery {
    /// Header, body, inline data and trailer.
    pub bytes: Vec<u8>,
    /// `(offset in the mapped span, bytes)`.
    pub ool: Vec<(u64, Vec<u8>)>,
}

/// The result of a receive.
#[derive(Debug)]
pub enum Rcv {
    /// Write this and answer `KERN_SUCCESS`.
    Done(Delivery),
    /// Answer this (an error, or `next::STAGE | pages`); `size`: the header's needed size
    /// to write for `MACH_RCV_TOO_LARGE` with `MACH_RCV_LARGE`.
    Answer(i64, Option<u32>),
    /// Nothing yet: keep the call waiting.
    Wait,
}

/// A thread's set-aside message.
#[derive(Debug)]
struct Staged {
    rcv_name: u32,
    port: ObjId,
    msg: Msg,
}

/// All of the IPC state.
#[derive(Debug, Default)]
pub struct Ipc {
    spaces: BTreeMap<Tgid, Space>,
    ports: BTreeMap<ObjId, Port>,
    psets: BTreeMap<ObjId, Pset>,
    next_id: ObjId,
    waiters: BTreeMap<ReqId, Waiter>,
    staged: BTreeMap<(Tgid, u64), Staged>,
    effects: Vec<Effect>,
    queued_total: u64,
    /// Bytes queued (and kept by waiting sends) by user.
    uid_queued: BTreeMap<u32, u64>,
    /// Live ports made by user.
    uid_ports: BTreeMap<u32, u32>,
    /// Task-port requests that failed or gave no right: `(process, id, first word, code)`,
    /// for the log ([`Ipc::take_refusals`]).
    refusals: Vec<(Tgid, i32, u32, i64)>,
}

/// Counts for logs and tests.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Counts {
    /// Spaces.
    pub spaces: usize,
    /// Live ports (semaphores included).
    pub ports: usize,
    /// Port sets.
    pub psets: usize,
    /// Queued messages.
    pub msgs: usize,
    /// Waiting calls.
    pub waiters: usize,
    /// Set-aside messages.
    pub staged: usize,
    /// Bytes queued.
    pub bytes: u64,
}

fn kernel_ids() -> SenderIds {
    SenderIds::default()
}

impl Ipc {
    /// Empty tables.
    pub fn new() -> Self {
        Ipc { next_id: 1, ..Default::default() }
    }

    /// The answers to give (and empties the list).
    pub fn take_effects(&mut self) -> Vec<Effect> {
        core::mem::take(&mut self.effects)
    }

    /// The refused task-port requests since the last call.
    pub fn take_refusals(&mut self) -> Vec<(Tgid, i32, u32, i64)> {
        core::mem::take(&mut self.refusals)
    }

    /// Counts.
    pub fn counts(&self) -> Counts {
        Counts {
            spaces: self.spaces.len(),
            ports: self.ports.len(),
            psets: self.psets.len(),
            msgs: self.ports.values().map(|p| p.queue.len()).sum::<usize>(),
            waiters: self.waiters.len(),
            staged: self.staged.len(),
            bytes: self.queued_total,
        }
    }

    /// Bytes counted against process `t`'s budget, and against user `uid`'s.
    pub fn queued_of(&self, t: Tgid, uid: u32) -> (u64, u64) {
        (self.spaces.get(&t).map_or(0, |s| s.queued), self.uid_queued.get(&uid).copied().unwrap_or(0))
    }

    /// Names in process `t`'s space.
    pub fn names_of(&self, t: Tgid) -> usize {
        self.spaces.get(&t).map_or(0, |s| s.names.len())
    }

    fn new_id(&mut self) -> ObjId {
        let i = self.next_id;
        self.next_id += 1;
        i
    }

    fn space(&mut self, t: Tgid) -> &mut Space {
        self.spaces.entry(t).or_insert_with(|| Space { next: 0x10, uid: UID_UNKNOWN, ..Default::default() })
    }

    /// A fresh name in space `t` (`None` when it is full).
    fn fresh_name(&mut self, t: Tgid) -> Option<u32> {
        let s = self.space(t);
        if s.names.len() >= NAMES_MAX {
            return None;
        }
        loop {
            let idx = s.next & 0xFF_FFFF;
            s.next = if idx >= 0xFF_FFFF { 0x10 } else { idx + 1 };
            let name = (idx << 8) | 0x0B;
            if idx >= 0x10 && !s.names.contains_key(&name) {
                return Some(name);
            }
        }
    }

    fn entry(&self, t: Tgid, name: u32) -> Option<Entry> {
        self.spaces.get(&t)?.names.get(&name).copied()
    }

    fn set_entry(&mut self, t: Tgid, name: u32, e: Entry) {
        let s = self.space(t);
        if let Obj::Port(p) = e.obj {
            if !e.so {
                s.rev.insert(p, name);
            }
        }
        s.names.insert(name, e);
        if let Obj::Port(p) = e.obj {
            if let Some(port) = self.ports.get_mut(&p) {
                port.holders.insert((t, name));
            }
        }
    }

    fn remove_entry(&mut self, t: Tgid, name: u32) -> Option<Entry> {
        let s = self.spaces.get_mut(&t)?;
        let e = s.names.remove(&name)?;
        if let Obj::Port(p) = e.obj {
            if !e.so && s.rev.get(&p) == Some(&name) {
                s.rev.remove(&p);
            }
            if let Some(port) = self.ports.get_mut(&p) {
                port.holders.remove(&(t, name));
            }
        }
        Some(e)
    }

    fn done(&mut self, id: ReqId, r: i64) {
        self.effects.push(Effect::Complete(id, r, None));
    }

    // ------------------------------------------------------------------
    // Rights: making, releasing, death
    // ------------------------------------------------------------------

    /// A new port with its receive right in `t` (and a send right if `send`).
    fn make_port(&mut self, t: Tgid, kind: Kind, send: bool) -> Result<(u32, ObjId), i64> {
        if self.spaces.get(&t).is_some_and(|s| s.ports >= PORTS_PER_SPACE) {
            return Err(kr::RESOURCE_SHORTAGE);
        }
        let uid = self.port_room(t).ok_or(kr::RESOURCE_SHORTAGE)?;
        let name = self.fresh_name(t).ok_or(kr::NO_SPACE)?;
        let id = self.new_id();
        let mut p = Port::new(kind);
        p.recv = Some((t, name));
        p.maker = t;
        p.uid = Some(uid);
        self.space(t).ports += 1;
        *self.uid_ports.entry(uid).or_default() += 1;
        if send {
            p.srights = 1;
            p.mscount = 1;
        }
        self.ports.insert(id, p);
        self.set_entry(t, name, Entry { obj: Obj::Port(id), recv: true, srefs: send as u32, so: false, dead: 0, dnreq: None });
        Ok((name, id))
    }

    /// One send right less of port `p` (its no-senders request may fire).
    fn release_send(&mut self, p: ObjId) {
        let Some(port) = self.ports.get_mut(&p) else { return };
        port.srights = port.srights.saturating_sub(1);
        let mut fire = None;
        if port.srights == 0 && port.kind == Kind::Normal {
            if let Some((notify, sync)) = port.nsreq {
                if port.mscount >= sync {
                    port.nsreq = None;
                    fire = Some((notify, port.mscount));
                }
            }
        }
        // (a semaphore whose last right went: it goes)
        let gone = port.kind == Kind::Sem && port.srights == 0 && port.recv.is_none();
        if let Some((notify, ms)) = fire {
            let mut body = mm::NDR.to_vec();
            body.extend_from_slice(&ms.to_le_bytes());
            self.notify(notify, mm::NOTIFY_NO_SENDERS, body);
        }
        if gone {
            self.kill_port(p);
        }
    }

    /// A send-once right of `p` destroyed unused: a send-once notification to `p`.
    fn release_send_once(&mut self, p: ObjId) {
        if self.ports.contains_key(&p) {
            self.notify(p, mm::NOTIFY_SEND_ONCE, mm::NDR.to_vec());
        }
    }

    /// Lets a right in flight go.
    fn release(&mut self, r: Right) {
        match r {
            Right::Send(p) => self.release_send(p),
            Right::SendOnce(p) => self.release_send_once(p),
            Right::Recv(p) => self.kill_port(p),
            Right::None | Right::Dead => {}
        }
    }

    /// Lets every right of message `m` go and gives its bytes back to the budgets.
    fn destroy_msg(&mut self, m: Msg) {
        self.uncount(&m);
        self.release(m.reply);
        for it in m.items {
            match it {
                Item::Port(r, _, _) => self.release(r),
                Item::OolPorts(rs, _) => {
                    for r in rs {
                        self.release(r);
                    }
                }
                Item::Ool { .. } | Item::Name(..) => {}
            }
        }
    }

    fn uncount(&mut self, m: &Msg) {
        self.uncharge(m.from, m.uid, m.cost);
        if m.sport != 0 {
            if let Some(p) = self.ports.get_mut(&m.sport) {
                p.smsgs = p.smsgs.saturating_sub(1);
            }
        }
    }

    // ------------------------------------------------------------------
    // Budgets
    // ------------------------------------------------------------------

    /// Process `t`'s effective uid is `uid` (each call: a process's uid may change).
    pub fn note_uid(&mut self, t: Tgid, uid: u32) {
        self.space(t).uid = uid;
    }

    fn space_uid(&self, t: Tgid) -> u32 {
        self.spaces.get(&t).map_or(UID_UNKNOWN, |s| s.uid)
    }

    /// Whether `cost` more bytes fit the budgets of process `t` and user `uid`.
    fn fits(&self, t: Tgid, uid: u32, cost: u64) -> bool {
        let mine = self.spaces.get(&t).map_or(0, |s| s.queued);
        let theirs = self.uid_queued.get(&uid).copied().unwrap_or(0);
        let cap = if uid == 0 { QUEUED_TOTAL } else { QUEUED_TOTAL - QUEUED_ROOT_RESERVE };
        mine + cost <= QUEUED_PER_SENDER && (uid == 0 || theirs + cost <= QUEUED_PER_UID) && self.queued_total + cost <= cap
    }

    fn charge(&mut self, t: Tgid, uid: u32, cost: u64) {
        self.queued_total += cost;
        if t != 0 {
            self.space(t).queued += cost;
        }
        *self.uid_queued.entry(uid).or_default() += cost;
    }

    fn uncharge(&mut self, t: Tgid, uid: u32, cost: u64) {
        self.queued_total = self.queued_total.saturating_sub(cost);
        if t != 0 {
            if let Some(s) = self.spaces.get_mut(&t) {
                s.queued = s.queued.saturating_sub(cost);
            }
        }
        if let Some(q) = self.uid_queued.get_mut(&uid) {
            *q = q.saturating_sub(cost);
            if *q == 0 {
                self.uid_queued.remove(&uid);
            }
        }
    }

    /// Whether process `t` may make one more port: `Some(its uid)`, counted from then on.
    fn port_room(&self, t: Tgid) -> Option<u32> {
        let uid = self.space_uid(t);
        let cap = if uid == 0 { PORTS_TOTAL } else { PORTS_TOTAL - PORTS_ROOT_RESERVE };
        let theirs = self.uid_ports.get(&uid).copied().unwrap_or(0);
        (self.ports.len() < cap && (uid == 0 || theirs < PORTS_PER_UID)).then_some(uid)
    }

    /// A waiting call leaves the table (a waiting send gives its bytes back).
    fn take_waiter(&mut self, id: ReqId) -> Option<Waiter> {
        let w = self.waiters.remove(&id)?;
        if let Wait::Send(s, _) = &w.what {
            self.uncharge(w.caller.tgid, w.caller.ids.euid, sent_cost(s));
        }
        Some(w)
    }

    /// A kernel notification (`id`, body after the header) sent to the send-once right of
    /// `to` (which it consumes).
    fn notify(&mut self, to: ObjId, id: i32, body: Vec<u8>) {
        let Some(p) = self.ports.get_mut(&to) else { return };
        p.sorights = p.sorights.saturating_sub(1);
        let m = Msg { id, complex: false, dest_type: mm::MOVE_SEND_ONCE, reply: Right::None, items: Vec::new(), inline: body, sender: kernel_ids(), from: 0, uid: 0, cost: 0, sport: 0 };
        self.enqueue_server(to, m);
    }

    /// The receive right of `p` is gone: the port dies.
    fn kill_port(&mut self, p: ObjId) {
        let mut work = alloc::vec![p];
        while let Some(p) = work.pop() {
            let Some(mut port) = self.ports.remove(&p) else { continue };
            if port.maker != 0 {
                if let Some(s) = self.spaces.get_mut(&port.maker) {
                    s.ports = s.ports.saturating_sub(1);
                }
            }
            if let Some(u) = port.uid {
                if let Some(n) = self.uid_ports.get_mut(&u) {
                    *n = n.saturating_sub(1);
                    if *n == 0 {
                        self.uid_ports.remove(&u);
                    }
                }
            }
            if let Some(s) = port.pset.take() {
                if let Some(set) = self.psets.get_mut(&s) {
                    set.members.retain(|&m| m != p);
                }
            }
            for id in port.rcv_waiters.drain(..).chain(port.sem_waiters.drain(..)) {
                let r = if port.kind == Kind::Sem { kr::TERMINATED } else { kr::RCV_PORT_DIED };
                if self.take_waiter(id).is_some() {
                    self.done(id, r);
                }
            }
            for id in port.snd_waiters.drain(..) {
                if self.take_waiter(id).is_some() {
                    self.done(id, kr::SEND_INVALID_DEST);
                }
            }
            if port.kind == Kind::Sem {
                if let Some(s) = self.spaces.get_mut(&port.sem_owner) {
                    s.sems = s.sems.saturating_sub(1);
                }
            }
            // Every name of it becomes a dead name (receive names go)
            let holders: Vec<(Tgid, u32)> = port.holders.iter().copied().collect();
            for (t, name) in holders {
                let Some(mut e) = self.entry(t, name) else { continue };
                if let Some(s) = self.spaces.get_mut(&t) {
                    if s.rev.get(&p) == Some(&name) {
                        s.rev.remove(&p);
                    }
                }
                let refs = e.srefs + e.so as u32;
                if refs == 0 {
                    // a receive-only name
                    if let Some(s) = self.spaces.get_mut(&t) {
                        s.names.remove(&name);
                    }
                    if let Some(n) = e.dnreq {
                        self.release_send_once(n);
                    }
                    continue;
                }
                e.obj = Obj::Dead;
                e.recv = false;
                e.srefs = 0;
                e.so = false;
                e.dead = e.dead.saturating_add(refs);
                let dn = e.dnreq.take();
                if let Some(s) = self.spaces.get_mut(&t) {
                    s.names.insert(name, e);
                }
                if let Some(n) = dn {
                    let mut body = mm::NDR.to_vec();
                    body.extend_from_slice(&name.to_le_bytes());
                    self.notify(n, mm::NOTIFY_DEAD_NAME, body);
                }
            }
            if let Some((n, _)) = port.nsreq.take() {
                self.release_send_once(n);
            }
            // Its messages go, with their rights (receive rights in them die too)
            let msgs: Vec<Msg> = port.queue.drain(..).collect();
            for m in msgs {
                self.uncount(&m);
                self.release(m.reply);
                for it in m.items {
                    match it {
                        Item::Port(Right::Recv(q), _, _) => work.push(q),
                        Item::Port(r, _, _) => self.release(r),
                        Item::OolPorts(rs, _) => {
                            for r in rs {
                                if let Right::Recv(q) = r {
                                    work.push(q);
                                } else {
                                    self.release(r);
                                }
                            }
                        }
                        Item::Ool { .. } | Item::Name(..) => {}
                    }
                }
            }
            // Messages set aside for a thread from this port stay theirs (already taken)
        }
    }

    fn kill_pset(&mut self, s: ObjId) {
        let Some(set) = self.psets.remove(&s) else { return };
        for m in set.members {
            if let Some(p) = self.ports.get_mut(&m) {
                p.pset = None;
            }
        }
        for id in set.waiters {
            if self.take_waiter(id).is_some() {
                self.done(id, kr::RCV_PORT_DIED);
            }
        }
    }

    // ------------------------------------------------------------------
    // Copy in (sender's space -> a right in flight) and out
    // ------------------------------------------------------------------

    /// What name `name` with disposition `d` of space `t` would take (without changing
    /// anything): the port, or an error. `MACH_PORT_NULL`/`DEAD` give `Right::None`/`Dead`.
    fn check_copyin(&self, t: Tgid, name: u32, d: u8, uses: &BTreeMap<u32, (u32, u32, u32)>) -> Result<Right, i64> {
        if name == 0 {
            return Ok(Right::None);
        }
        if name == PORT_DEAD {
            return Ok(Right::Dead);
        }
        if mm::reserved_name(name) {
            // (kernel objects travel nowhere: the receiver gets MACH_PORT_NULL)
            return Ok(Right::None);
        }
        let e = self.entry(t, name).ok_or(kr::SEND_INVALID_RIGHT)?;
        let (ms, so, rv) = uses.get(&name).copied().unwrap_or((0, 0, 0));
        match (e.obj, d) {
            (Obj::Dead, mm::MOVE_SEND | mm::COPY_SEND | mm::MOVE_SEND_ONCE) => Ok(Right::Dead),
            (Obj::Port(p), mm::MOVE_SEND) if e.srefs > ms => Ok(Right::Send(p)),
            (Obj::Port(p), mm::COPY_SEND) if e.srefs > 0 => Ok(Right::Send(p)),
            (Obj::Port(p), mm::MAKE_SEND) if e.recv => Ok(Right::Send(p)),
            (Obj::Port(p), mm::MAKE_SEND_ONCE) if e.recv => Ok(Right::SendOnce(p)),
            (Obj::Port(p), mm::MOVE_SEND_ONCE) if e.so && so == 0 => Ok(Right::SendOnce(p)),
            (Obj::Port(p), mm::MOVE_RECEIVE) if e.recv && rv == 0 => {
                let port = self.ports.get(&p).ok_or(kr::SEND_INVALID_RIGHT)?;
                if port.kind != Kind::Normal || port.guarded {
                    return Err(kr::SEND_INVALID_RIGHT);
                }
                Ok(Right::Recv(p))
            }
            _ => Err(kr::SEND_INVALID_RIGHT),
        }
    }

    /// Takes the right `check_copyin` allowed.
    fn do_copyin(&mut self, t: Tgid, name: u32, d: u8) -> Right {
        if name == 0 || mm::reserved_name(name) {
            return Right::None;
        }
        if name == PORT_DEAD {
            return Right::Dead;
        }
        let Some(mut e) = self.entry(t, name) else { return Right::None };
        let r = match (e.obj, d) {
            (Obj::Dead, mm::COPY_SEND) => return Right::Dead,
            (Obj::Dead, _) => {
                e.dead = e.dead.saturating_sub(1);
                if e.dead == 0 {
                    self.remove_entry(t, name);
                } else {
                    self.space(t).names.insert(name, e);
                }
                return Right::Dead;
            }
            (Obj::Port(p), mm::MOVE_SEND) => {
                e.srefs -= 1;
                if e.srefs > 0 {
                    // (more references stay: the message gets a new right)
                    if let Some(port) = self.ports.get_mut(&p) {
                        port.srights += 1;
                    }
                }
                Right::Send(p)
            }
            (Obj::Port(p), mm::COPY_SEND) => {
                if let Some(port) = self.ports.get_mut(&p) {
                    port.srights += 1;
                }
                Right::Send(p)
            }
            (Obj::Port(p), mm::MAKE_SEND) => {
                if let Some(port) = self.ports.get_mut(&p) {
                    port.srights += 1;
                    port.mscount = port.mscount.wrapping_add(1);
                }
                Right::Send(p)
            }
            (Obj::Port(p), mm::MAKE_SEND_ONCE) => {
                if let Some(port) = self.ports.get_mut(&p) {
                    port.sorights += 1;
                }
                Right::SendOnce(p)
            }
            (Obj::Port(p), mm::MOVE_SEND_ONCE) => {
                self.remove_entry(t, name);
                if let Some(n) = e.dnreq {
                    self.release_send_once(n);
                }
                return Right::SendOnce(p);
            }
            (Obj::Port(p), mm::MOVE_RECEIVE) => {
                e.recv = false;
                // waiters on it lose it; it leaves its set
                let mut ids = Vec::new();
                if let Some(port) = self.ports.get_mut(&p) {
                    port.recv = None;
                    ids.extend(port.rcv_waiters.drain(..));
                    if let Some(s) = port.pset.take() {
                        if let Some(set) = self.psets.get_mut(&s) {
                            set.members.retain(|&m| m != p);
                        }
                    }
                }
                for id in ids {
                    if self.take_waiter(id).is_some() {
                        self.done(id, kr::RCV_PORT_CHANGED);
                    }
                }
                Right::Recv(p)
            }
            _ => return Right::None,
        };
        if e.srefs == 0 && !e.recv && !e.so {
            self.remove_entry(t, name);
            if let Some(n) = e.dnreq {
                // the name went with a dead-name request on it: port-deleted
                let mut body = mm::NDR.to_vec();
                body.extend_from_slice(&name.to_le_bytes());
                self.notify(n, mm::NOTIFY_PORT_DELETED, body);
            }
        } else {
            self.space(t).names.insert(name, e);
        }
        r
    }

    /// Puts right `r` into space `t`: its name and the type the receiver sees.
    fn copyout(&mut self, t: Tgid, r: Right) -> (u32, u8) {
        match r {
            Right::None => (0, 0),
            Right::Dead => (PORT_DEAD, 0),
            Right::Send(p) | Right::SendOnce(p) | Right::Recv(p) if !self.ports.contains_key(&p) => (PORT_DEAD, 0),
            Right::Send(p) => {
                let have = self.spaces.get(&t).and_then(|s| s.rev.get(&p).copied());
                if let Some(name) = have {
                    let mut e = self.entry(t, name).unwrap();
                    if e.srefs > 0 {
                        // merged: one send right less in the world
                        if let Some(port) = self.ports.get_mut(&p) {
                            port.srights = port.srights.saturating_sub(1);
                        }
                    }
                    e.srefs = e.srefs.saturating_add(1);
                    self.space(t).names.insert(name, e);
                    return (name, mm::MOVE_SEND);
                }
                match self.fresh_name(t) {
                    Some(name) => {
                        self.set_entry(t, name, Entry { obj: Obj::Port(p), recv: false, srefs: 1, so: false, dead: 0, dnreq: None });
                        (name, mm::MOVE_SEND)
                    }
                    None => {
                        self.release_send(p);
                        (PORT_DEAD, 0)
                    }
                }
            }
            Right::SendOnce(p) => match self.fresh_name(t) {
                Some(name) => {
                    self.set_entry(t, name, Entry { obj: Obj::Port(p), recv: false, srefs: 0, so: true, dead: 0, dnreq: None });
                    (name, mm::MOVE_SEND_ONCE)
                }
                None => {
                    self.release_send_once(p);
                    (PORT_DEAD, 0)
                }
            },
            Right::Recv(p) => {
                let have = self.spaces.get(&t).and_then(|s| s.rev.get(&p).copied());
                let name = match have {
                    Some(n) => {
                        let mut e = self.entry(t, n).unwrap();
                        e.recv = true;
                        self.space(t).names.insert(n, e);
                        n
                    }
                    None => match self.fresh_name(t) {
                        Some(n) => {
                            self.set_entry(t, n, Entry { obj: Obj::Port(p), recv: true, srefs: 0, so: false, dead: 0, dnreq: None });
                            n
                        }
                        None => {
                            self.kill_port(p);
                            return (PORT_DEAD, 0);
                        }
                    },
                };
                if let Some(port) = self.ports.get_mut(&p) {
                    port.recv = Some((t, name));
                    port.transit = None;
                }
                (name, mm::PORT_RECEIVE)
            }
        }
    }

    // ------------------------------------------------------------------
    // Sending
    // ------------------------------------------------------------------

    /// `mach_msg` send. `Ok(None)`: sent; `Ok(Some(sent))`: the queue is full and the caller
    /// should wait (`wait_send`); `Err`: the `mach_msg_return_t`. Nothing of the sender's
    /// rights changes unless the message is sent.
    pub fn send(&mut self, c: &Caller, s: Sent) -> Result<Option<Box<Sent>>, i64> {
        let h = s.header;
        let rd = h.remote_disp();
        if !mm::dest_disp(rd) {
            return Err(kr::SEND_INVALID_HEADER);
        }
        let ld = h.local_disp();
        if h.local != 0 && h.local != PORT_DEAD && !matches!(ld, mm::MAKE_SEND | mm::MAKE_SEND_ONCE | mm::COPY_SEND | mm::MOVE_SEND | mm::MOVE_SEND_ONCE) {
            return Err(kr::SEND_INVALID_REPLY);
        }
        // The destination
        let task_req = h.remote == mm::TASK_SELF && mm::server_task_request(h.id);
        let dest = if task_req {
            None
        } else {
            if mm::reserved_name(h.remote) || h.remote == 0 {
                return Err(kr::SEND_INVALID_DEST);
            }
            match self.check_copyin(c.tgid, h.remote, rd, &BTreeMap::new()) {
                Ok(Right::Send(p)) | Ok(Right::SendOnce(p)) => Some(p),
                _ => return Err(kr::SEND_INVALID_DEST),
            }
        };
        // The budgets (first: a send that waits keeps its bytes too, counted while it waits)
        let cost = sent_cost(&s);
        if !self.fits(c.tgid, c.ids.euid, cost) {
            return Err(kr::SEND_NO_BUFFER);
        }
        if let Some(p) = dest {
            let port = self.ports.get(&p).ok_or(kr::SEND_INVALID_DEST)?;
            if port.kind != Kind::Normal {
                return Err(kr::SEND_INVALID_DEST);
            }
            // (send-once rights and replies do not wait for the queue limit, XNU's
            // exemption, up to a hard limit)
            let so = matches!(rd, mm::MOVE_SEND_ONCE | mm::MAKE_SEND_ONCE);
            if so && port.queue.len() >= QUEUE_HARD {
                return Err(kr::SEND_NO_BUFFER);
            }
            if !so && port.queue.len() >= port.qlimit as usize {
                return Ok(Some(Box::new(s)));
            }
        }
        // Check every right first (a name used twice must have the references for both)
        let mut uses: BTreeMap<u32, (u32, u32, u32)> = BTreeMap::new();
        let count = |uses: &mut BTreeMap<u32, (u32, u32, u32)>, name: u32, d: u8| {
            let u = uses.entry(name).or_insert((0, 0, 0));
            match d {
                mm::MOVE_SEND => u.0 += 1,
                mm::MOVE_SEND_ONCE => u.1 += 1,
                mm::MOVE_RECEIVE => u.2 += 1,
                _ => {}
            }
        };
        let check = |me: &Self, uses: &mut BTreeMap<u32, (u32, u32, u32)>, name: u32, d: u8| -> Result<Right, i64> {
            if name != 0 && name != PORT_DEAD && !mm::valid_disp(d) {
                return Err(kr::SEND_INVALID_TYPE);
            }
            let r = me.check_copyin(c.tgid, name, d, uses)?;
            count(uses, name, d);
            Ok(r)
        };
        if let Some(_p) = dest {
            check(self, &mut uses, h.remote, rd).map_err(|_| kr::SEND_INVALID_DEST)?;
        }
        if h.local != 0 {
            check(self, &mut uses, h.local, ld).map_err(|_| kr::SEND_INVALID_REPLY)?;
        }
        let (mut oi, mut pi) = (0usize, 0usize);
        for d in &s.descs {
            match *d {
                Desc::Port { name, disp } | Desc::Guarded { name, disp, .. } => {
                    let r = check(self, &mut uses, name, disp)?;
                    if let (Right::Recv(q), Some(p)) = (r, dest) {
                        if self.circular(q, p) {
                            return Err(kr::SEND_INVALID_RIGHT); // (a port sent in itself)
                        }
                    }
                }
                Desc::Ool { size, .. } => {
                    if s.ool.get(oi).map(|v| v.len()) != Some(size as usize) {
                        return Err(kr::SEND_INVALID_MEMORY);
                    }
                    oi += 1;
                }
                Desc::OolPorts { count: n, disp, .. } => {
                    let names = s.ool_names.get(pi).ok_or(kr::SEND_INVALID_MEMORY)?;
                    if names.len() != n as usize {
                        return Err(kr::SEND_INVALID_MEMORY);
                    }
                    for &name in names {
                        let r = check(self, &mut uses, name, disp)?;
                        if let (Right::Recv(q), Some(p)) = (r, dest) {
                            if self.circular(q, p) {
                                return Err(kr::SEND_INVALID_RIGHT);
                            }
                        }
                    }
                    pi += 1;
                }
            }
        }
        // Commit: take the rights
        let dest_right = dest.map(|_| self.do_copyin(c.tgid, h.remote, rd));
        let reply = if h.local != 0 { self.do_copyin(c.tgid, h.local, ld) } else { Right::None };
        let mut items = Vec::with_capacity(s.descs.len());
        let (mut ool, mut names) = (s.ool.into_iter(), s.ool_names.into_iter());
        for d in &s.descs {
            items.push(match *d {
                Desc::Port { name, disp } => Item::Port(self.do_copyin(c.tgid, name, disp), None, mm::received_type(disp)),
                Desc::Guarded { name, disp, flags, context } => Item::Port(self.do_copyin(c.tgid, name, disp), Some((flags, context)), mm::received_type(disp)),
                Desc::Ool { copy, volatile, .. } => Item::Ool { data: ool.next().unwrap_or_default(), copy, volatile },
                Desc::OolPorts { disp, .. } => {
                    let ns = names.next().unwrap_or_default();
                    let rs = ns.iter().map(|&n| self.do_copyin(c.tgid, n, disp)).collect();
                    Item::OolPorts(rs, disp)
                }
            });
        }
        let m = Msg { id: h.id, complex: h.complex(), dest_type: mm::received_type(rd), reply, items, inline: s.inline, sender: c.ids, from: c.tgid, uid: c.ids.euid, cost, sport: 0 };
        self.charge(c.tgid, c.ids.euid, cost);
        match dest_right {
            None => {
                // the task port's requests: answered here
                let m2 = m;
                self.task_request(c, m2);
            }
            Some(Right::SendOnce(p)) => {
                if let Some(port) = self.ports.get_mut(&p) {
                    port.sorights = port.sorights.saturating_sub(1);
                }
                self.enqueue(p, m);
            }
            Some(Right::Send(p)) => {
                self.enqueue(p, m);
                self.release_send(p);
            }
            Some(_) => self.destroy_msg(m),
        }
        Ok(None)
    }

    /// Keeps a send that found the queue full waiting (until `deadline`).
    pub fn wait_send(&mut self, id: ReqId, c: &Caller, s: Box<Sent>, then_rcv: bool, deadline: Option<u64>) -> Result<(), i64> {
        let p = match self.entry(c.tgid, s.header.remote).map(|e| e.obj) {
            Some(Obj::Port(p)) => p,
            _ => return Err(kr::SEND_INVALID_DEST),
        };
        let port = self.ports.get_mut(&p).ok_or(kr::SEND_INVALID_DEST)?;
        port.snd_waiters.push_back(id);
        self.charge(c.tgid, c.ids.euid, sent_cost(&s));
        self.waiters.insert(id, Waiter { caller: *c, deadline, what: Wait::Send(s, then_rcv), obj: p });
        Ok(())
    }

    /// Puts a server-made message `m` on `p`'s queue, within the limits for those (over
    /// them it is dropped and its rights released). It counts against the budgets of the
    /// port's receiver (or its maker while the receive right travels): one process's ports
    /// cannot take the others' room.
    fn enqueue_server(&mut self, p: ObjId, mut m: Msg) {
        let cost = server_cost(&m);
        let Some(port) = self.ports.get(&p) else {
            self.destroy_msg(m);
            return;
        };
        let owner = port.recv.map_or(port.maker, |r| r.0);
        let uid = self.space_uid(owner);
        if port.queue.len() >= QUEUE_HARD || port.smsgs >= SERVER_MSGS_PER_PORT || owner == 0 || !self.fits(owner, uid, cost) {
            self.destroy_msg(m);
            return;
        }
        m.from = owner;
        m.uid = uid;
        m.cost = cost;
        m.sport = p;
        self.ports.get_mut(&p).unwrap().smsgs += 1;
        self.charge(owner, uid, cost);
        self.enqueue(p, m);
    }

    /// Whether sending the receive right of `q` to `p` would make a cycle: `p` is `q`, or
    /// `p`'s receive right is (through messages) in a message on `q` (XNU's circularity
    /// check). Such ports could never be received again.
    fn circular(&self, q: ObjId, p: ObjId) -> bool {
        let mut x = p;
        for _ in 0..4096 {
            if x == q {
                return true;
            }
            match self.ports.get(&x).and_then(|port| port.transit) {
                Some(d) => x = d,
                None => return false,
            }
        }
        true // (too deep: refused)
    }

    /// Puts `m` on `p`'s queue (or straight to a waiting receiver).
    fn enqueue(&mut self, p: ObjId, m: Msg) {
        if !self.ports.contains_key(&p) {
            self.destroy_msg(m);
            return;
        }
        // receive rights in it are in transit to `p`
        let mut moved = Vec::new();
        for it in &m.items {
            match it {
                Item::Port(Right::Recv(q), _, _) => moved.push(*q),
                Item::OolPorts(rs, _) => moved.extend(rs.iter().filter_map(|r| if let Right::Recv(q) = r { Some(*q) } else { None })),
                _ => {}
            }
        }
        for q in moved {
            if let Some(port) = self.ports.get_mut(&q) {
                port.transit = Some(p);
            }
        }
        let port = self.ports.get_mut(&p).unwrap();
        port.queue.push_back(m);
        self.feed(p);
    }

    /// Hands queued messages of `p` to waiting receivers (on it or its set).
    fn feed(&mut self, p: ObjId) {
        loop {
            let Some(port) = self.ports.get_mut(&p) else { return };
            if port.queue.is_empty() {
                return;
            }
            let id = match port.rcv_waiters.pop_front() {
                Some(id) => id,
                None => match port.pset.and_then(|s| self.psets.get_mut(&s)).and_then(|s| s.waiters.pop_front()) {
                    Some(id) => id,
                    None => return,
                },
            };
            let Some(w) = self.take_waiter(id) else { continue };
            let Wait::Recv(rcv_name) = w.what else { continue };
            let port = self.ports.get_mut(&p).unwrap();
            let m = port.queue.pop_front().unwrap();
            let key = (w.caller.tgid, w.caller.tid);
            if let Some(old) = self.staged.remove(&key) {
                // (cannot happen: one call per thread)
                self.destroy_msg(old.msg);
            }
            self.staged.insert(key, Staged { rcv_name, port: p, msg: m });
            self.effects.push(Effect::Complete(id, next::RCV_READY, Some(key)));
            self.room(p);
        }
    }

    /// A message left `p`'s queue: a waiting sender may go on.
    fn room(&mut self, p: ObjId) {
        loop {
            let Some(port) = self.ports.get_mut(&p) else { return };
            if port.queue.len() >= port.qlimit as usize {
                return;
            }
            let Some(id) = port.snd_waiters.pop_front() else { return };
            let Some(w) = self.take_waiter(id) else { continue };
            let Wait::Send(s, then_rcv) = w.what else { continue };
            let r = match self.send(&w.caller, *s) {
                Ok(None) => {
                    if then_rcv {
                        next::SEND_DONE
                    } else {
                        kr::SUCCESS
                    }
                }
                Ok(Some(s)) => {
                    // (full again: wait on)
                    let _ = self.wait_send(id, &w.caller, s, then_rcv, w.deadline);
                    return;
                }
                Err(e) => e,
            };
            self.done(id, r);
        }
    }

    // ------------------------------------------------------------------
    // Receiving
    // ------------------------------------------------------------------

    /// `mach_msg` receive on `rcv_name` into a buffer of `rcv_size`; `ool_base`: the span the
    /// kernel mapped for the out-of-line regions (`LX_MACH_MSG_OOL`), if any. `may_wait`:
    /// whether a missing message waits (false with a zero timeout).
    pub fn receive(&mut self, c: &Caller, rcv_name: u32, option: u64, rcv_size: usize, ool_base: Option<u64>, may_wait: bool) -> Rcv {
        if !mm::trailer_type_ok(option) {
            return Rcv::Answer(kr::RCV_INVALID_TRAILER, None);
        }
        let key = (c.tgid, c.tid);
        // A message set aside for this thread
        if let Some(st) = self.staged.remove(&key) {
            if ool_base == Some(0) {
                // (the kernel could not map the regions: the message is given up)
                self.destroy_msg(st.msg);
                return Rcv::Answer(kr::RCV_INVALID_DATA, None);
            }
            if st.rcv_name == rcv_name {
                return self.deliver(c, st.port, st.msg, option, rcv_size, ool_base, true);
            }
            self.unstage_msg(st);
        }
        if ool_base.is_some() {
            return Rcv::Answer(kr::RCV_INVALID_DATA, None);
        }
        let Some(e) = self.entry(c.tgid, rcv_name) else { return Rcv::Answer(kr::RCV_INVALID_NAME, None) };
        let (from, msg) = match e.obj {
            Obj::Port(p) if e.recv => {
                let port = self.ports.get_mut(&p).unwrap();
                if port.pset.is_some() {
                    return Rcv::Answer(kr::RCV_IN_SET, None);
                }
                if port.kind != Kind::Normal {
                    return Rcv::Answer(kr::RCV_INVALID_NAME, None);
                }
                (p, port.queue.pop_front())
            }
            Obj::Pset(s) => {
                let members = self.psets.get(&s).map(|x| x.members.clone()).unwrap_or_default();
                let mut found = (s, None);
                for m in members {
                    if let Some(port) = self.ports.get_mut(&m) {
                        if let Some(msg) = port.queue.pop_front() {
                            found = (m, Some(msg));
                            break;
                        }
                    }
                }
                found
            }
            _ => return Rcv::Answer(kr::RCV_INVALID_NAME, None),
        };
        match msg {
            Some(m) => {
                self.room(from);
                self.deliver(c, from, m, option, rcv_size, None, false)
            }
            None if !may_wait => Rcv::Answer(kr::RCV_TIMED_OUT, None),
            None => Rcv::Wait,
        }
    }

    /// Keeps a receive waiting (after [`Ipc::receive`] said [`Rcv::Wait`]).
    pub fn wait_receive(&mut self, id: ReqId, c: &Caller, rcv_name: u32, deadline: Option<u64>) {
        let obj = match self.entry(c.tgid, rcv_name).map(|e| e.obj) {
            Some(Obj::Port(p)) => {
                if let Some(port) = self.ports.get_mut(&p) {
                    port.rcv_waiters.push_back(id);
                }
                p
            }
            Some(Obj::Pset(s)) => {
                if let Some(set) = self.psets.get_mut(&s) {
                    set.waiters.push_back(id);
                }
                s
            }
            _ => {
                self.done(id, kr::RCV_INVALID_NAME);
                return;
            }
        };
        self.waiters.insert(id, Waiter { caller: *c, deadline, what: Wait::Recv(rcv_name), obj });
    }

    /// A staged message whose answer could not be given goes back to its queue's head.
    pub fn unstage(&mut self, key: (Tgid, u64)) {
        if let Some(st) = self.staged.remove(&key) {
            self.unstage_msg(st);
        }
    }

    fn unstage_msg(&mut self, st: Staged) {
        match self.ports.get_mut(&st.port) {
            Some(port) => {
                port.queue.push_front(st.msg);
                self.feed(st.port);
            }
            None => self.destroy_msg(st.msg),
        }
    }

    /// Writes message `m` (from port `p`) out for the receiver: size check, out-of-line
    /// staging, rights into its space, trailer.
    #[allow(clippy::too_many_arguments)]
    fn deliver(&mut self, c: &Caller, p: ObjId, m: Msg, option: u64, rcv_size: usize, ool_base: Option<u64>, staged: bool) -> Rcv {
        let tsize = mm::trailer_size(option);
        let need = m.size() + tsize;
        if need > rcv_size {
            if option & mm::RCV_LARGE != 0 {
                let size = m.size() as u32;
                // stays first in its queue
                match self.ports.get_mut(&p) {
                    Some(port) => port.queue.push_front(m),
                    None => self.destroy_msg(m),
                }
                return Rcv::Answer(kr::RCV_TOO_LARGE, Some(size + tsize as u32));
            }
            self.destroy_msg(m);
            return Rcv::Answer(kr::RCV_TOO_LARGE, None);
        }
        let pages = m.ool_pages();
        let base = match (pages, ool_base) {
            (0, _) => 0,
            (_, Some(b)) => b,
            (n, None) => {
                if n > next::STAGE_PAGES as u64 {
                    self.destroy_msg(m);
                    return Rcv::Answer(kr::RCV_TOO_LARGE, None);
                }
                // set aside; the kernel maps the pages and asks again
                let rcv_name = self.staged_name(c, p);
                self.staged.insert((c.tgid, c.tid), Staged { rcv_name, port: p, msg: m });
                return Rcv::Answer(next::STAGE | n as i64, None);
            }
        };
        let _ = staged;
        self.uncount(&m);
        // The header: reply right first (it becomes the remote port), the destination's
        // receive name the local one
        let (seqno, context, local) = match self.ports.get_mut(&p) {
            Some(port) => {
                let s = port.seqno;
                port.seqno = port.seqno.wrapping_add(1);
                (s, port.context, port.recv.filter(|r| r.0 == c.tgid).map_or(0, |r| r.1))
            }
            None => (0, 0, 0),
        };
        let (rname, rtype) = self.copyout(c.tgid, m.reply);
        let h = Header { bits: mm::bits(rtype, m.dest_type, m.complex), size: m.size() as u32, remote: rname, local, voucher: 0, id: m.id };
        let mut out = Vec::with_capacity(need);
        out.extend_from_slice(&h.bytes());
        let mut ool = Vec::new();
        if m.complex {
            out.extend_from_slice(&(m.items.len() as u32).to_le_bytes());
            let (_, offs) = mm::ool_layout(&m.ool_sizes());
            let mut k = 0;
            for it in m.items {
                let d = match it {
                    Item::Port(r, g, want) => {
                        let (name, ty) = self.copyout(c.tgid, r);
                        let ty = if ty == 0 { want } else { ty };
                        match g {
                            None => Desc::Port { name, disp: ty },
                            Some((flags, context)) => Desc::Guarded { name, disp: ty, flags, context },
                        }
                    }
                    Item::Name(name, ty) => Desc::Port { name, disp: ty },
                    Item::Ool { data, copy, volatile } => {
                        let off = offs[k];
                        k += 1;
                        let size = data.len() as u32;
                        let addr = if size == 0 { 0 } else { base + off };
                        if size > 0 {
                            ool.push((off, data));
                        }
                        Desc::Ool { addr, size, dealloc: false, copy, volatile }
                    }
                    Item::OolPorts(rs, disp) => {
                        let off = offs[k];
                        k += 1;
                        let count = rs.len() as u32;
                        let mut names = Vec::with_capacity(rs.len() * 4);
                        let mut ty = mm::received_type(disp);
                        for r in rs {
                            let (n, t) = self.copyout(c.tgid, r);
                            if t != 0 {
                                ty = t;
                            }
                            names.extend_from_slice(&n.to_le_bytes());
                        }
                        let addr = if count == 0 { 0 } else { base + off };
                        if count > 0 {
                            ool.push((off, names));
                        }
                        Desc::OolPorts { addr, count, disp: ty, dealloc: false, copy: 0 }
                    }
                };
                out.extend_from_slice(&d.bytes());
            }
        }
        out.extend_from_slice(&m.inline);
        out.extend_from_slice(&mm::trailer(tsize, seqno, &m.sender, context));
        Rcv::Done(Delivery { bytes: out, ool })
    }

    /// The name the receiver used for port `p` when its message is set aside (the port's
    /// receive name, or its set's).
    fn staged_name(&self, c: &Caller, p: ObjId) -> u32 {
        let Some(port) = self.ports.get(&p) else { return 0 };
        if let Some(s) = port.pset {
            if let Some(set) = self.psets.get(&s) {
                if set.owner.0 == c.tgid {
                    return set.owner.1;
                }
            }
        }
        port.recv.filter(|r| r.0 == c.tgid).map_or(0, |r| r.1)
    }

    // ------------------------------------------------------------------
    // Waiting calls: timeouts and signals
    // ------------------------------------------------------------------

    fn unlink(&mut self, id: ReqId, w: &Waiter) {
        if let Some(p) = self.ports.get_mut(&w.obj) {
            p.rcv_waiters.retain(|&x| x != id);
            p.snd_waiters.retain(|&x| x != id);
            p.sem_waiters.retain(|&x| x != id);
        }
        if let Some(s) = self.psets.get_mut(&w.obj) {
            s.waiters.retain(|&x| x != id);
        }
    }

    /// The waiting calls whose deadline passed (`now`): answered with their timeout code.
    pub fn expire(&mut self, now: u64) {
        let due: Vec<ReqId> = self.waiters.iter().filter(|(_, w)| w.deadline.is_some_and(|d| d <= now)).map(|(&id, _)| id).collect();
        for id in due {
            let w = self.take_waiter(id).unwrap();
            self.unlink(id, &w);
            let r = match w.what {
                Wait::Recv(_) => kr::RCV_TIMED_OUT,
                Wait::Sem(_) => kr::OPERATION_TIMED_OUT,
                Wait::Send(..) => kr::SEND_TIMED_OUT,
            };
            self.done(id, r);
        }
    }

    /// The earliest deadline of a waiting call.
    pub fn next_deadline(&self) -> Option<u64> {
        self.waiters.values().filter_map(|w| w.deadline).min()
    }

    /// A signal came for waiting call `id`: it ends (interrupted).
    pub fn interrupt(&mut self, id: ReqId) {
        if let Some(w) = self.take_waiter(id) {
            self.unlink(id, &w);
            let r = match w.what {
                Wait::Recv(_) => kr::RCV_INTERRUPTED,
                Wait::Sem(_) => kr::ABORTED,
                Wait::Send(..) => kr::SEND_INTERRUPTED,
            };
            self.done(id, r);
        }
    }

    // ------------------------------------------------------------------
    // Processes
    // ------------------------------------------------------------------

    /// Process `t` ended: every right of it goes (receive rights die, send rights are
    /// released, send-once rights send their notification), its sets and semaphores go,
    /// its waiting calls and set-aside messages are dropped.
    pub fn drop_space(&mut self, t: Tgid) {
        let ids: Vec<ReqId> = self.waiters.iter().filter(|(_, w)| w.caller.tgid == t).map(|(&id, _)| id).collect();
        for id in ids {
            let w = self.take_waiter(id).unwrap();
            self.unlink(id, &w);
        }
        let keys: Vec<(Tgid, u64)> = self.staged.keys().filter(|k| k.0 == t).copied().collect();
        for k in keys {
            let st = self.staged.remove(&k).unwrap();
            self.destroy_msg(st.msg);
        }
        let Some(mut s) = self.spaces.remove(&t) else { return };
        for (_, p) in core::mem::take(&mut s.special) {
            self.release_send(p);
        }
        for (name, e) in core::mem::take(&mut s.names) {
            match e.obj {
                Obj::Port(p) => {
                    if let Some(port) = self.ports.get_mut(&p) {
                        port.holders.remove(&(t, name));
                    }
                    if let Some(n) = e.dnreq {
                        self.release_send_once(n);
                    }
                    if e.srefs > 0 {
                        self.release_send(p);
                    }
                    if e.so {
                        self.release_send_once(p);
                    }
                    if e.recv {
                        self.kill_port(p);
                    }
                }
                Obj::Pset(x) => self.kill_pset(x),
                Obj::Dead => {
                    if let Some(n) = e.dnreq {
                        self.release_send_once(n);
                    }
                }
            }
        }
        // (semaphores whose rights all went died with them; a space made again later
        // starts empty)
        self.spaces.remove(&t);
    }

    /// `fork`: the child inherits the parent's special ports (a send right each), nothing
    /// else (XNU: a new space).
    pub fn fork(&mut self, parent: Tgid, child: Tgid) {
        let sp: Vec<(u32, ObjId)> = self.spaces.get(&parent).map(|s| s.special.iter().map(|(&k, &v)| (k, v)).collect()).unwrap_or_default();
        if sp.is_empty() {
            return;
        }
        self.drop_space(child);
        let uid = self.space_uid(parent);
        self.space(child).uid = uid;
        for (k, p) in sp {
            if let Some(port) = self.ports.get_mut(&p) {
                port.srights += 1;
                self.space(child).special.insert(k, p);
            }
        }
    }

    /// Thread `tid` of `t` called `execve`: a message set aside for it goes.
    pub fn exec(&mut self, t: Tgid, tid: u64) {
        if let Some(st) = self.staged.remove(&(t, tid)) {
            self.unstage_msg(st);
        }
    }

    // ------------------------------------------------------------------
    // Port calls (the traps and their MIG forms)
    // ------------------------------------------------------------------

    /// `mach_reply_port` / `thread_get_special_reply_port`: a new receive right's name (0 if
    /// the space is full).
    pub fn reply_port(&mut self, c: &Caller) -> u32 {
        self.make_port(c.tgid, Kind::Normal, false).map_or(0, |(n, _)| n)
    }

    /// `mach_port_allocate(task, right)`.
    pub fn allocate(&mut self, c: &Caller, right: u32) -> Result<u32, i64> {
        match right {
            mm::RIGHT_RECEIVE => self.make_port(c.tgid, Kind::Normal, false).map(|(n, _)| n),
            mm::RIGHT_PORT_SET => {
                let name = self.fresh_name(c.tgid).ok_or(kr::NO_SPACE)?;
                let id = self.new_id();
                self.psets.insert(id, Pset { owner: (c.tgid, name), members: Vec::new(), waiters: VecDeque::new() });
                self.space(c.tgid).names.insert(name, Entry { obj: Obj::Pset(id), recv: false, srefs: 0, so: false, dead: 0, dnreq: None });
                Ok(name)
            }
            mm::RIGHT_DEAD_NAME => {
                let name = self.fresh_name(c.tgid).ok_or(kr::NO_SPACE)?;
                self.space(c.tgid).names.insert(name, Entry { obj: Obj::Dead, recv: false, srefs: 0, so: false, dead: 1, dnreq: None });
                Ok(name)
            }
            _ => Err(kr::INVALID_VALUE),
        }
    }

    /// `mach_port_construct(task, options, context)`: flags `MPO_QLIMIT` (qlimit),
    /// `MPO_INSERT_SEND_RIGHT`, `MPO_CONTEXT_AS_GUARD` (a guarded port) are kept; the rest
    /// are hints.
    pub fn construct(&mut self, c: &Caller, flags: u32, qlimit: u32, context: u64) -> Result<u32, i64> {
        let (name, p) = self.make_port(c.tgid, Kind::Normal, flags & 0x10 != 0)?;
        let port = self.ports.get_mut(&p).unwrap();
        if flags & 0x2 != 0 {
            port.qlimit = qlimit.min(QLIMIT_MAX);
        }
        port.context = context;
        port.guarded = flags & 0x1 != 0;
        Ok(name)
    }

    /// `mach_port_destruct(task, name, srdelta, guard)`: the receive right goes (and
    /// `-srdelta` send references).
    pub fn destruct(&mut self, c: &Caller, name: u32, srdelta: i32, guard: u64) -> i64 {
        let Some(e) = self.entry(c.tgid, name) else { return kr::INVALID_NAME };
        let Obj::Port(p) = e.obj else { return kr::INVALID_RIGHT };
        if !e.recv {
            return kr::INVALID_RIGHT;
        }
        if srdelta > 0 || (-(srdelta as i64)) as u32 > e.srefs {
            return kr::INVALID_VALUE;
        }
        if let Some(port) = self.ports.get(&p) {
            if port.guarded && port.context != guard {
                return kr::INVALID_ARGUMENT;
            }
        }
        if srdelta < 0 {
            let r = self.mod_refs(c, name, mm::RIGHT_SEND, srdelta);
            if r != kr::SUCCESS {
                return r;
            }
        }
        if let Some(port) = self.ports.get_mut(&p) {
            port.guarded = false;
        }
        self.mod_refs(c, name, mm::RIGHT_RECEIVE, -1)
    }

    /// `mach_port_deallocate(task, name)`: one send, send-once or dead-name reference.
    pub fn deallocate(&mut self, c: &Caller, name: u32) -> i64 {
        if name == 0 || name == PORT_DEAD || mm::reserved_name(name) {
            return kr::SUCCESS;
        }
        let Some(e) = self.entry(c.tgid, name) else { return kr::INVALID_NAME };
        match e.obj {
            Obj::Dead => self.mod_refs(c, name, mm::RIGHT_DEAD_NAME, -1),
            Obj::Port(_) if e.so => self.mod_refs(c, name, mm::RIGHT_SEND_ONCE, -1),
            Obj::Port(_) if e.srefs > 0 => self.mod_refs(c, name, mm::RIGHT_SEND, -1),
            _ => kr::INVALID_RIGHT,
        }
    }

    /// `mach_port_destroy(task, name)`: every right the name holds goes.
    pub fn destroy(&mut self, c: &Caller, name: u32) -> i64 {
        if mm::reserved_name(name) {
            return kr::SUCCESS;
        }
        let Some(e) = self.entry(c.tgid, name) else { return kr::INVALID_NAME };
        match e.obj {
            Obj::Pset(_) => self.mod_refs(c, name, mm::RIGHT_PORT_SET, -1),
            Obj::Dead => self.mod_refs(c, name, mm::RIGHT_DEAD_NAME, -(e.dead as i32)),
            Obj::Port(p) => {
                if let Some(port) = self.ports.get(&p) {
                    if e.recv && port.guarded {
                        return kr::INVALID_RIGHT;
                    }
                }
                if e.so {
                    return self.mod_refs(c, name, mm::RIGHT_SEND_ONCE, -1);
                }
                if e.srefs > 0 {
                    self.mod_refs(c, name, mm::RIGHT_SEND, -(e.srefs as i32));
                }
                if e.recv {
                    self.mod_refs(c, name, mm::RIGHT_RECEIVE, -1);
                }
                kr::SUCCESS
            }
        }
    }

    /// `mach_port_mod_refs(task, name, right, delta)`.
    pub fn mod_refs(&mut self, c: &Caller, name: u32, right: u32, delta: i32) -> i64 {
        if mm::reserved_name(name) {
            return kr::SUCCESS;
        }
        if name == 0 || name == PORT_DEAD {
            return kr::INVALID_NAME;
        }
        let Some(mut e) = self.entry(c.tgid, name) else { return kr::INVALID_NAME };
        let t = c.tgid;
        match (right, e.obj) {
            (mm::RIGHT_SEND, Obj::Port(p)) if !e.so => {
                if delta == 0 {
                    return kr::SUCCESS;
                }
                let n = e.srefs as i64 + delta as i64;
                if n < 0 || (e.srefs == 0 && delta > 0) {
                    return kr::INVALID_VALUE;
                }
                if n > u32::MAX as i64 / 2 {
                    return kr::UREFS_OVERFLOW;
                }
                e.srefs = n as u32;
                if e.srefs == 0 {
                    self.release_send(p);
                    if !e.recv {
                        self.remove_entry(t, name);
                        if let Some(nr) = e.dnreq {
                            let mut body = mm::NDR.to_vec();
                            body.extend_from_slice(&name.to_le_bytes());
                            self.notify(nr, mm::NOTIFY_PORT_DELETED, body);
                        }
                        return kr::SUCCESS;
                    }
                }
                self.space(t).names.insert(name, e);
                kr::SUCCESS
            }
            (mm::RIGHT_RECEIVE, Obj::Port(p)) if e.recv => {
                if delta == 0 {
                    return kr::SUCCESS;
                }
                if delta != -1 {
                    return kr::INVALID_VALUE;
                }
                if self.ports.get(&p).is_some_and(|x| x.guarded) {
                    return kr::INVALID_RIGHT;
                }
                e.recv = false;
                if let Some(port) = self.ports.get_mut(&p) {
                    port.recv = None;
                    port.holders.remove(&(t, name));
                }
                if e.srefs == 0 {
                    if let Some(s) = self.spaces.get_mut(&t) {
                        s.names.remove(&name);
                        s.rev.remove(&p);
                    }
                } else {
                    self.space(t).names.insert(name, e);
                    if let Some(port) = self.ports.get_mut(&p) {
                        port.holders.insert((t, name));
                    }
                }
                self.kill_port(p);
                kr::SUCCESS
            }
            (mm::RIGHT_SEND_ONCE, Obj::Port(p)) if e.so => {
                match delta {
                    0 => return kr::SUCCESS,
                    -1 => {}
                    _ => return kr::INVALID_VALUE,
                }
                self.remove_entry(t, name);
                if let Some(nr) = e.dnreq {
                    self.release_send_once(nr);
                }
                if let Some(port) = self.ports.get_mut(&p) {
                    port.sorights = port.sorights.saturating_sub(1);
                }
                self.notify(p, mm::NOTIFY_SEND_ONCE, mm::NDR.to_vec());
                kr::SUCCESS
            }
            (mm::RIGHT_PORT_SET, Obj::Pset(s)) => {
                match delta {
                    0 => return kr::SUCCESS,
                    -1 => {}
                    _ => return kr::INVALID_VALUE,
                }
                if let Some(sp) = self.spaces.get_mut(&t) {
                    sp.names.remove(&name);
                }
                self.kill_pset(s);
                kr::SUCCESS
            }
            (mm::RIGHT_DEAD_NAME, Obj::Dead) => {
                let n = e.dead as i64 + delta as i64;
                if n < 0 {
                    return kr::INVALID_VALUE;
                }
                e.dead = n as u32;
                if e.dead == 0 {
                    if let Some(sp) = self.spaces.get_mut(&t) {
                        sp.names.remove(&name);
                    }
                    if let Some(nr) = e.dnreq {
                        self.release_send_once(nr);
                    }
                } else {
                    self.space(t).names.insert(name, e);
                }
                kr::SUCCESS
            }
            (mm::RIGHT_DEAD_NAME, Obj::Port(_)) if delta == 0 => kr::SUCCESS,
            (r, _) if r > mm::RIGHT_DEAD_NAME => kr::INVALID_VALUE,
            _ => kr::INVALID_RIGHT,
        }
    }

    /// `mach_port_type(task, name)`.
    pub fn port_type(&self, c: &Caller, name: u32) -> Result<u32, i64> {
        if mm::reserved_name(name) {
            return Ok(mm::port_type(mm::RIGHT_SEND));
        }
        let e = self.entry(c.tgid, name).ok_or(kr::INVALID_NAME)?;
        let mut t = 0;
        match e.obj {
            Obj::Dead => t |= mm::port_type(mm::RIGHT_DEAD_NAME),
            Obj::Pset(_) => t |= mm::port_type(mm::RIGHT_PORT_SET),
            Obj::Port(_) => {
                if e.recv {
                    t |= mm::port_type(mm::RIGHT_RECEIVE);
                }
                if e.srefs > 0 {
                    t |= mm::port_type(mm::RIGHT_SEND);
                }
                if e.so {
                    t |= mm::port_type(mm::RIGHT_SEND_ONCE);
                }
            }
        }
        if e.dnreq.is_some() {
            t |= mm::TYPE_DNREQUEST;
        }
        Ok(t)
    }

    /// `mach_port_get_refs(task, name, right)`.
    pub fn get_refs(&self, c: &Caller, name: u32, right: u32) -> Result<u32, i64> {
        if mm::reserved_name(name) {
            return Ok(if right == mm::RIGHT_SEND { 1 } else { 0 });
        }
        let e = self.entry(c.tgid, name).ok_or(kr::INVALID_NAME)?;
        Ok(match (right, e.obj) {
            (mm::RIGHT_SEND, Obj::Port(_)) => e.srefs,
            (mm::RIGHT_RECEIVE, Obj::Port(_)) => e.recv as u32,
            (mm::RIGHT_SEND_ONCE, Obj::Port(_)) => e.so as u32,
            (mm::RIGHT_PORT_SET, Obj::Pset(_)) => 1,
            (mm::RIGHT_DEAD_NAME, Obj::Dead) => e.dead,
            (r, _) if r <= mm::RIGHT_DEAD_NAME => 0,
            _ => return Err(kr::INVALID_VALUE),
        })
    }

    /// `mach_port_insert_right(task, name, poly, poly_disp)`: the right `poly` (a name of
    /// the caller's with a disposition) put under `name` (free, or naming the same port).
    pub fn insert_right(&mut self, c: &Caller, name: u32, poly: u32, disp: u8) -> i64 {
        if name == 0 || name == PORT_DEAD || mm::reserved_name(name) || name & 0xFF != 0x0B && self.entry(c.tgid, name).is_none() {
            return kr::INVALID_VALUE;
        }
        if !matches!(disp, mm::MAKE_SEND | mm::COPY_SEND | mm::MOVE_SEND | mm::MAKE_SEND_ONCE | mm::MOVE_SEND_ONCE) {
            return kr::INVALID_VALUE;
        }
        let r = match self.check_copyin(c.tgid, poly, disp, &BTreeMap::new()) {
            Ok(r) => r,
            Err(_) => return kr::INVALID_CAPABILITY,
        };
        let p = match r {
            Right::Send(p) | Right::SendOnce(p) => p,
            _ => return kr::INVALID_CAPABILITY,
        };
        match self.entry(c.tgid, name) {
            Some(e) if e.obj != Obj::Port(p) => return kr::NAME_EXISTS,
            Some(e) if matches!(r, Right::SendOnce(_)) || e.so => return kr::RIGHT_EXISTS,
            None if matches!(r, Right::Send(_)) && self.spaces.get(&c.tgid).is_some_and(|s| s.rev.contains_key(&p)) => return kr::RIGHT_EXISTS,
            _ => {}
        }
        if self.spaces.get(&c.tgid).is_some_and(|s| s.names.len() >= NAMES_MAX) {
            return kr::NO_SPACE;
        }
        let r = self.do_copyin(c.tgid, poly, disp);
        match r {
            Right::Send(p) => match self.entry(c.tgid, name) {
                Some(mut e) => {
                    if e.srefs > 0 {
                        if let Some(port) = self.ports.get_mut(&p) {
                            port.srights = port.srights.saturating_sub(1);
                        }
                    }
                    e.srefs += 1;
                    self.space(c.tgid).names.insert(name, e);
                }
                None => self.set_entry(c.tgid, name, Entry { obj: Obj::Port(p), recv: false, srefs: 1, so: false, dead: 0, dnreq: None }),
            },
            Right::SendOnce(p) => self.set_entry(c.tgid, name, Entry { obj: Obj::Port(p), recv: false, srefs: 0, so: true, dead: 0, dnreq: None }),
            _ => return kr::INVALID_CAPABILITY,
        }
        kr::SUCCESS
    }

    /// `mach_port_extract_right(task, name, disp)`: the right taken out of the caller's
    /// space as a right in flight (for the MIG reply).
    fn extract_right(&mut self, c: &Caller, name: u32, disp: u8) -> Result<Right, i64> {
        if !mm::valid_disp(disp) {
            return Err(kr::INVALID_VALUE);
        }
        self.check_copyin(c.tgid, name, disp, &BTreeMap::new()).map_err(|_| kr::INVALID_RIGHT)?;
        Ok(self.do_copyin(c.tgid, name, disp))
    }

    fn pset_of(&self, c: &Caller, name: u32) -> Result<ObjId, i64> {
        match self.entry(c.tgid, name).ok_or(kr::INVALID_NAME)?.obj {
            Obj::Pset(s) => Ok(s),
            _ => Err(kr::INVALID_RIGHT),
        }
    }

    fn recv_of(&self, c: &Caller, name: u32) -> Result<ObjId, i64> {
        let e = self.entry(c.tgid, name).ok_or(kr::INVALID_NAME)?;
        match e.obj {
            Obj::Port(p) if e.recv => Ok(p),
            _ => Err(kr::INVALID_RIGHT),
        }
    }

    /// `mach_port_move_member(task, member, after)`: into set `after` (0: out of any).
    pub fn move_member(&mut self, c: &Caller, member: u32, after: u32) -> i64 {
        let p = match self.recv_of(c, member) {
            Ok(p) => p,
            Err(e) => return e,
        };
        let s = if after == 0 {
            None
        } else {
            match self.pset_of(c, after) {
                Ok(s) => Some(s),
                Err(e) => return e,
            }
        };
        if let Some(old) = self.ports.get_mut(&p).and_then(|x| x.pset.take()) {
            if let Some(set) = self.psets.get_mut(&old) {
                set.members.retain(|&m| m != p);
            }
        }
        if let Some(s) = s {
            self.join(p, s);
        }
        kr::SUCCESS
    }

    fn join(&mut self, p: ObjId, s: ObjId) {
        let ids: Vec<ReqId> = match self.ports.get_mut(&p) {
            Some(port) => {
                port.pset = Some(s);
                port.rcv_waiters.drain(..).collect()
            }
            None => return,
        };
        for id in ids {
            if self.take_waiter(id).is_some() {
                self.done(id, kr::RCV_PORT_CHANGED);
            }
        }
        if let Some(set) = self.psets.get_mut(&s) {
            if !set.members.contains(&p) {
                set.members.push(p);
            }
        }
        self.feed(p);
    }

    /// `mach_port_insert_member(task, name, pset)`.
    pub fn insert_member(&mut self, c: &Caller, name: u32, pset: u32) -> i64 {
        let (p, s) = match (self.recv_of(c, name), self.pset_of(c, pset)) {
            (Ok(p), Ok(s)) => (p, s),
            (Err(e), _) | (_, Err(e)) => return e,
        };
        if self.ports.get(&p).and_then(|x| x.pset).is_some() {
            return kr::ALREADY_IN_SET;
        }
        self.join(p, s);
        kr::SUCCESS
    }

    /// `mach_port_extract_member(task, name, pset)`.
    pub fn extract_member(&mut self, c: &Caller, name: u32, pset: u32) -> i64 {
        let (p, s) = match (self.recv_of(c, name), self.pset_of(c, pset)) {
            (Ok(p), Ok(s)) => (p, s),
            (Err(e), _) | (_, Err(e)) => return e,
        };
        if self.ports.get(&p).and_then(|x| x.pset) != Some(s) {
            return kr::NOT_IN_SET;
        }
        self.ports.get_mut(&p).unwrap().pset = None;
        if let Some(set) = self.psets.get_mut(&s) {
            set.members.retain(|&m| m != p);
        }
        kr::SUCCESS
    }

    /// `mach_port_guard` / `unguard`: on a receive right.
    pub fn guard(&mut self, c: &Caller, name: u32, guard: u64, on: bool) -> i64 {
        let p = match self.recv_of(c, name) {
            Ok(p) => p,
            Err(e) => return e,
        };
        let port = self.ports.get_mut(&p).unwrap();
        if on {
            if port.guarded {
                return kr::INVALID_ARGUMENT;
            }
            port.guarded = true;
            port.context = guard;
        } else {
            if !port.guarded || port.context != guard {
                return kr::INVALID_ARGUMENT;
            }
            port.guarded = false;
        }
        kr::SUCCESS
    }

    /// `mach_port_get_attributes(task, name, flavor)`: the words of the answer (at most
    /// `max`).
    pub fn get_attributes(&self, c: &Caller, name: u32, flavor: u32) -> Result<Vec<u32>, i64> {
        let p = self.recv_of(c, name)?;
        let port = self.ports.get(&p).ok_or(kr::INVALID_RIGHT)?;
        Ok(match flavor {
            // MACH_PORT_LIMITS_INFO
            1 => alloc::vec![port.qlimit],
            // MACH_PORT_RECEIVE_STATUS: mach_port_status_t
            2 => {
                let set = port.pset.and_then(|s| self.psets.get(&s)).map_or(0, |s| s.owner.1);
                alloc::vec![set, port.seqno, port.mscount, port.qlimit, port.queue.len() as u32, port.sorights, (port.srights > 0) as u32, 0, port.nsreq.is_some() as u32, 0]
            }
            // MACH_PORT_DNREQUESTS_SIZE
            3 => alloc::vec![0],
            // MACH_PORT_INFO_EXT: status + flags + timestamp + reserved
            7 => {
                let set = port.pset.and_then(|s| self.psets.get(&s)).map_or(0, |s| s.owner.1);
                let mut v = alloc::vec![set, port.seqno, port.mscount, port.qlimit, port.queue.len() as u32, port.sorights, (port.srights > 0) as u32, 0, port.nsreq.is_some() as u32, 0];
                v.extend_from_slice(&[0; 7]);
                v
            }
            _ => return Err(kr::INVALID_ARGUMENT),
        })
    }

    /// `mach_port_set_attributes(task, name, flavor, info)`: the queue limit.
    pub fn set_attributes(&mut self, c: &Caller, name: u32, flavor: u32, info: &[u32]) -> i64 {
        let p = match self.recv_of(c, name) {
            Ok(p) => p,
            Err(e) => return e,
        };
        match flavor {
            1 => {
                let Some(&q) = info.first() else { return kr::INVALID_VALUE };
                if q > QLIMIT_MAX {
                    return kr::INVALID_VALUE;
                }
                self.ports.get_mut(&p).unwrap().qlimit = q;
                self.room(p);
                kr::SUCCESS
            }
            // (importance, tempowner, denap...: hints)
            _ => kr::SUCCESS,
        }
    }

    /// `mach_port_get_context` / `set_context`.
    pub fn context(&mut self, c: &Caller, name: u32, set: Option<u64>) -> Result<u64, i64> {
        let p = self.recv_of(c, name)?;
        let port = self.ports.get_mut(&p).unwrap();
        if let Some(v) = set {
            if port.guarded {
                return Err(kr::INVALID_ARGUMENT);
            }
            port.context = v;
        }
        Ok(port.context)
    }

    /// `mach_port_set_mscount`.
    pub fn set_mscount(&mut self, c: &Caller, name: u32, ms: u32) -> i64 {
        match self.recv_of(c, name) {
            Ok(p) => {
                self.ports.get_mut(&p).unwrap().mscount = ms;
                kr::SUCCESS
            }
            Err(e) => e,
        }
    }

    /// `mach_port_get_srights`.
    pub fn get_srights(&self, c: &Caller, name: u32) -> Result<u32, i64> {
        let p = self.recv_of(c, name)?;
        Ok(self.ports.get(&p).map_or(0, |x| x.srights))
    }

    /// `mach_port_request_notification(task, name, id, sync, notify, notify_disp)`: the old
    /// request's send-once right comes back as `previous` (a name in the caller's space).
    pub fn request_notification(&mut self, c: &Caller, name: u32, id: i32, sync: u32, notify: u32, ndisp: u8) -> Result<u32, i64> {
        // The notify right: a send-once right (made or moved) or none
        let nr = if notify == 0 {
            Right::None
        } else {
            if !matches!(ndisp, mm::MAKE_SEND_ONCE | mm::MOVE_SEND_ONCE) {
                return Err(kr::INVALID_CAPABILITY);
            }
            match self.check_copyin(c.tgid, notify, ndisp, &BTreeMap::new()) {
                Ok(Right::SendOnce(_)) => {}
                _ => return Err(kr::INVALID_CAPABILITY),
            }
            Right::None // (taken below, once the request is accepted)
        };
        let _ = nr;
        let e = self.entry(c.tgid, name).ok_or(kr::INVALID_NAME)?;
        match id {
            mm::NOTIFY_DEAD_NAME => {
                if e.obj == Obj::Dead {
                    // already dead: the notification comes at once
                    let take = if notify != 0 { self.do_copyin(c.tgid, notify, ndisp) } else { Right::None };
                    if let Right::SendOnce(n) = take {
                        let mut body = mm::NDR.to_vec();
                        body.extend_from_slice(&name.to_le_bytes());
                        self.notify(n, mm::NOTIFY_DEAD_NAME, body);
                    }
                    return Ok(0);
                }
                if !(e.srefs > 0 || e.so) {
                    return Err(kr::INVALID_RIGHT);
                }
                let take = if notify != 0 { self.do_copyin(c.tgid, notify, ndisp) } else { Right::None };
                let mut e = self.entry(c.tgid, name).ok_or(kr::INVALID_NAME)?;
                let old = e.dnreq.take();
                if let Right::SendOnce(n) = take {
                    e.dnreq = Some(n);
                }
                self.space(c.tgid).names.insert(name, e);
                Ok(old.map_or(0, |o| self.copyout(c.tgid, Right::SendOnce(o)).0))
            }
            mm::NOTIFY_NO_SENDERS => {
                let p = self.recv_of(c, name)?;
                let take = if notify != 0 { self.do_copyin(c.tgid, notify, ndisp) } else { Right::None };
                let port = self.ports.get_mut(&p).unwrap();
                let old = port.nsreq.take();
                if let Right::SendOnce(n) = take {
                    port.nsreq = Some((n, sync));
                    if port.srights == 0 && port.mscount >= sync {
                        // no senders now: at once
                        let ms = port.mscount;
                        port.nsreq = None;
                        let mut body = mm::NDR.to_vec();
                        body.extend_from_slice(&ms.to_le_bytes());
                        self.notify(n, mm::NOTIFY_NO_SENDERS, body);
                    }
                }
                Ok(old.map_or(0, |(o, _)| self.copyout(c.tgid, Right::SendOnce(o)).0))
            }
            // (port-destroyed and send-possible requests are accepted and never fire)
            mm::NOTIFY_PORT_DESTROYED | 66 => {
                self.recv_of(c, name).or_else(|_| if e.srefs > 0 { Ok(0) } else { Err(kr::INVALID_RIGHT) })?;
                let take = if notify != 0 { self.do_copyin(c.tgid, notify, ndisp) } else { Right::None };
                self.release(take);
                Ok(0)
            }
            _ => Err(kr::INVALID_VALUE),
        }
    }

    // ------------------------------------------------------------------
    // Special ports
    // ------------------------------------------------------------------

    /// `task_get_special_port(task, which)`: a send right (in flight) for the reply.
    fn get_special(&mut self, c: &Caller, which: u32) -> Right {
        match self.spaces.get(&c.tgid).and_then(|s| s.special.get(&which)).copied() {
            Some(p) if self.ports.contains_key(&p) => {
                self.ports.get_mut(&p).unwrap().srights += 1;
                Right::Send(p)
            }
            _ => Right::None,
        }
    }

    /// `task_set_special_port(task, which, right)`.
    fn set_special(&mut self, c: &Caller, which: u32, r: Right) -> i64 {
        if !(1..=10).contains(&which) || matches!(which, 1 | 2 | 3) {
            self.release(r);
            return kr::INVALID_ARGUMENT;
        }
        let old = match r {
            Right::Send(p) => self.space(c.tgid).special.insert(which, p),
            Right::None | Right::Dead => self.space(c.tgid).special.remove(&which),
            other => {
                self.release(other);
                return kr::INVALID_ARGUMENT;
            }
        };
        if let Some(o) = old {
            self.release_send(o);
        }
        kr::SUCCESS
    }

    // ------------------------------------------------------------------
    // Semaphores
    // ------------------------------------------------------------------

    /// `semaphore_create(task, policy, value)`: a send right (in flight) to a new semaphore.
    fn sem_create(&mut self, c: &Caller, value: i32) -> Result<Right, i64> {
        if value < 0 {
            return Err(kr::INVALID_ARGUMENT);
        }
        if self.space(c.tgid).sems >= SEMS_MAX {
            return Err(kr::RESOURCE_SHORTAGE);
        }
        let uid = self.port_room(c.tgid).ok_or(kr::RESOURCE_SHORTAGE)?;
        *self.uid_ports.entry(uid).or_default() += 1;
        let id = self.new_id();
        let mut p = Port::new(Kind::Sem);
        p.uid = Some(uid);
        p.sem = value as i64;
        p.sem_owner = c.tgid;
        p.srights = 1;
        self.ports.insert(id, p);
        self.space(c.tgid).sems += 1;
        Ok(Right::Send(id))
    }

    /// The semaphore a name of the caller's sends to.
    fn sem_of(&self, c: &Caller, name: u32) -> Option<ObjId> {
        let e = self.entry(c.tgid, name)?;
        match e.obj {
            Obj::Port(p) if e.srefs > 0 && self.ports.get(&p).is_some_and(|x| x.kind == Kind::Sem) => Some(p),
            _ => None,
        }
    }

    /// `semaphore_signal` (`all`: `semaphore_signal_all`): `KERN_SUCCESS` or
    /// `KERN_INVALID_ARGUMENT`.
    pub fn sem_signal(&mut self, c: &Caller, name: u32, all: bool) -> i64 {
        let Some(p) = self.sem_of(c, name) else { return kr::INVALID_ARGUMENT };
        loop {
            let port = self.ports.get_mut(&p).unwrap();
            let Some(id) = port.sem_waiters.pop_front() else {
                if !all {
                    port.sem = (port.sem + 1).min(SEM_COUNT_MAX);
                } else if port.sem < 0 {
                    port.sem = 0;
                }
                return kr::SUCCESS;
            };
            if self.take_waiter(id).is_some() {
                self.done(id, kr::SUCCESS);
                if !all {
                    return kr::SUCCESS;
                }
            }
        }
    }

    /// `semaphore_wait` (and the timed form: `timeout` given; 0 does not wait):
    /// `Some(result)` now, `None`: wait (`wait_sem`).
    pub fn sem_wait(&mut self, c: &Caller, name: u32, timeout_zero: bool) -> Option<i64> {
        let Some(p) = self.sem_of(c, name) else { return Some(kr::INVALID_ARGUMENT) };
        let port = self.ports.get_mut(&p).unwrap();
        if port.sem > 0 {
            port.sem -= 1;
            return Some(kr::SUCCESS);
        }
        if timeout_zero {
            return Some(kr::OPERATION_TIMED_OUT);
        }
        None
    }

    /// Keeps a semaphore wait waiting.
    pub fn wait_sem(&mut self, id: ReqId, c: &Caller, name: u32, deadline: Option<u64>) {
        let Some(p) = self.sem_of(c, name) else {
            self.done(id, kr::INVALID_ARGUMENT);
            return;
        };
        self.ports.get_mut(&p).unwrap().sem_waiters.push_back(id);
        self.waiters.insert(id, Waiter { caller: *c, deadline, what: Wait::Sem(p), obj: p });
    }

    /// `semaphore_destroy`: its waiters end with `KERN_TERMINATED`.
    fn sem_destroy(&mut self, c: &Caller, r: Right) -> i64 {
        let Right::Send(p) = r else {
            self.release(r);
            return kr::INVALID_ARGUMENT;
        };
        let ok = self.ports.get(&p).is_some_and(|x| x.kind == Kind::Sem && x.sem_owner == c.tgid);
        if !ok {
            self.release(r);
            return kr::INVALID_ARGUMENT;
        }
        // (every name of it becomes a dead name; its waiters see TERMINATED)
        self.kill_port(p);
        kr::SUCCESS
    }

    // ------------------------------------------------------------------
    // MIG requests to the task port
    // ------------------------------------------------------------------

    /// Serves a request to the task port (`mm::server_task_request`) and queues its reply
    /// on the reply right.
    fn task_request(&mut self, c: &Caller, mut m: Msg) {
        self.uncount(&m);
        let reply = core::mem::replace(&mut m.reply, Right::None);
        let body = m.inline.clone();
        let rd = |o: usize| body.get(8 + o..12 + o).map_or(0, |v| u32::from_le_bytes(v.try_into().unwrap()));
        let rd64 = |o: usize| (rd(o) as u64) | (rd(o + 4) as u64) << 32;
        let mut items_in: Vec<Item> = core::mem::take(&mut m.items);
        let port_in = |items: &mut Vec<Item>| -> Right {
            match items.first_mut() {
                Some(Item::Port(r, _, _)) => core::mem::replace(r, Right::None),
                _ => Right::None,
            }
        };
        // (reply: complex with one port, or simple words after NDR + RetCode)
        enum Out {
            Code(i64, Vec<u8>),
            Port(Right, u8),
        }
        let out = match m.id {
            3201 => match self.port_type(c, rd(0)) {
                Ok(t) => Out::Code(0, t.to_le_bytes().to_vec()),
                Err(e) => Out::Code(e, Vec::new()),
            },
            3204 => match self.allocate(c, rd(4)) {
                Ok(n) => Out::Code(0, n.to_le_bytes().to_vec()),
                Err(e) => Out::Code(e, Vec::new()),
            },
            3205 => Out::Code(self.destroy(c, rd(0)), Vec::new()),
            3206 => Out::Code(self.deallocate(c, rd(0)), Vec::new()),
            3207 => match self.get_refs(c, rd(0), rd(4)) {
                Ok(n) => Out::Code(0, n.to_le_bytes().to_vec()),
                Err(e) => Out::Code(e, Vec::new()),
            },
            3208 => Out::Code(self.mod_refs(c, rd(0), rd(4), rd(8) as i32), Vec::new()),
            3210 => Out::Code(self.set_mscount(c, rd(0), rd(4)), Vec::new()),
            3212 => Out::Code(self.move_member(c, rd(0), rd(4)), Vec::new()),
            3215 => match self.extract_right(c, rd(0), rd(4) as u8) {
                Ok(r) => Out::Port(r, mm::received_type(rd(4) as u8)),
                Err(e) => Out::Code(e, Vec::new()),
            },
            3217 => match self.get_attributes(c, rd(0), rd(4)) {
                Ok(v) => {
                    let n = v.len().min(rd(8) as usize);
                    let mut b = (n as u32).to_le_bytes().to_vec();
                    for w in &v[..n] {
                        b.extend_from_slice(&w.to_le_bytes());
                    }
                    Out::Code(0, b)
                }
                Err(e) => Out::Code(e, Vec::new()),
            },
            3218 => {
                let n = (rd(8) as usize).min(17);
                let info: Vec<u32> = (0..n).map(|i| rd(12 + 4 * i)).collect();
                Out::Code(self.set_attributes(c, rd(0), rd(4), &info), Vec::new())
            }
            3222 => match self.get_srights(c, rd(0)) {
                Ok(n) => Out::Code(0, n.to_le_bytes().to_vec()),
                Err(e) => Out::Code(e, Vec::new()),
            },
            3226 => Out::Code(self.insert_member(c, rd(0), rd(4)), Vec::new()),
            3227 => Out::Code(self.extract_member(c, rd(0), rd(4)), Vec::new()),
            3228 => match self.context(c, rd(0), None) {
                Ok(v) => Out::Code(0, v.to_le_bytes().to_vec()),
                Err(e) => Out::Code(e, Vec::new()),
            },
            3229 => match self.context(c, rd(0), Some(rd64(4))) {
                Ok(_) => Out::Code(0, Vec::new()),
                Err(e) => Out::Code(e, Vec::new()),
            },
            3233 => Out::Code(self.guard(c, rd(0), rd64(4), true), Vec::new()),
            3234 => Out::Code(self.guard(c, rd(0), rd64(4), false), Vec::new()),
            // task_get_special_port(task, which)
            3409 => {
                let which = rd(0);
                let r = match which {
                    // (the task, its name port and the host are the kernel's fixed names:
                    // the reply carries them as names the receiver already has)
                    1 | 3 | 2 => Right::None,
                    w => self.get_special(c, w),
                };
                match which {
                    1 | 3 => Out::Code(-1, mm::TASK_SELF.to_le_bytes().to_vec()),
                    2 => Out::Code(-1, mm::HOST_SELF.to_le_bytes().to_vec()),
                    _ => Out::Port(r, mm::MOVE_SEND),
                }
            }
            // task_set_special_port(task, which, port): complex (the port first, then NDR
            // and which after the descriptor)
            3410 => {
                let r = port_in(&mut items_in);
                let which = body.get(8..12).map_or(0, |v| u32::from_le_bytes(v.try_into().unwrap()));
                Out::Code(self.set_special(c, which, r), Vec::new())
            }
            // semaphore_create(task, policy, value)
            3418 => match self.sem_create(c, rd(4) as i32) {
                Ok(r) => Out::Port(r, mm::MOVE_SEND),
                Err(e) => Out::Code(e, Vec::new()),
            },
            // semaphore_destroy(task, semaphore): complex
            3419 => {
                let r = port_in(&mut items_in);
                Out::Code(self.sem_destroy(c, r), Vec::new())
            }
            _ => Out::Code(kr::MIG_BAD_ID, Vec::new()),
        };
        // rights the request carried that were not used
        for it in items_in {
            match it {
                Item::Port(r, _, _) => self.release(r),
                Item::OolPorts(rs, _) => rs.into_iter().for_each(|r| self.release(r)),
                Item::Ool { .. } | Item::Name(..) => {}
            }
        }
        let code = match &out {
            Out::Code(c, _) => *c,
            Out::Port(..) => 0,
        };
        if code != 0 && code != -1 && self.refusals.len() < 64 {
            self.refusals.push((c.tgid, m.id, rd(0), code));
        }
        let rid = m.id.wrapping_add(100);
        let rm = match out {
            // (-1: a fixed kernel-object name, sent as a plain port descriptor)
            Out::Code(-1, name) => {
                let n = u32::from_le_bytes(name[..4].try_into().unwrap());
                Msg { id: rid, complex: true, dest_type: 0, reply: Right::None, items: alloc::vec![Item::Name(n, mm::MOVE_SEND)], inline: Vec::new(), sender: kernel_ids(), from: 0, uid: 0, cost: 0, sport: 0 }
            }
            Out::Code(code, words) => {
                let mut inline = mm::NDR.to_vec();
                inline.extend_from_slice(&(code as i32).to_le_bytes());
                if code == 0 {
                    inline.extend_from_slice(&words);
                }
                Msg { id: rid, complex: false, dest_type: 0, reply: Right::None, items: Vec::new(), inline, sender: kernel_ids(), from: 0, uid: 0, cost: 0, sport: 0 }
            }
            Out::Port(r, ty) => Msg { id: rid, complex: true, dest_type: 0, reply: Right::None, items: alloc::vec![Item::Port(r, None, ty)], inline: Vec::new(), sender: kernel_ids(), from: 0, uid: 0, cost: 0, sport: 0 },
        };
        self.reply_to(reply, rm);
    }

    /// Sends a server-made reply to right `to` (consumed).
    fn reply_to(&mut self, to: Right, mut m: Msg) {
        match to {
            Right::SendOnce(p) => {
                if let Some(port) = self.ports.get_mut(&p) {
                    port.sorights = port.sorights.saturating_sub(1);
                }
                m.dest_type = mm::MOVE_SEND_ONCE;
                self.enqueue_server(p, m);
            }
            Right::Send(p) => {
                m.dest_type = mm::MOVE_SEND;
                self.enqueue_server(p, m);
                self.release_send(p);
            }
            other => {
                self.release(other);
                self.destroy_msg(m);
            }
        }
    }
}
