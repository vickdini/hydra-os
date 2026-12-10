//! lx-net's kept state (wave 8, Group X2): one record per socket in the service's kept-state
//! object (`hydra_rt::kept`), so that a restarted lx-net takes its sockets back
//! (the Transparent restart class, `docs/linux-services-design.md` section 5).
//!
//! - **A record per socket** (an Internet socket: [`crate::inet`]; a netlink socket:
//!   [`crate::netlink`]): what the socket is (its kind, its net-server handles, its
//!   addresses, flags and options), never pointers. Its first byte says whose it is
//!   ([`KIND_INET`], [`KIND_NETLINK`]).
//! - **The key of the kernel object** is the record's number plus one (`LxObjDesc::key`), so
//!   the kernel's list of live objects (`LX_SVC_LIST`) names the record of each one.
//! - **Writes**: a socket writes its record when its image changed (each socket keeps the
//!   image it last wrote, so an unchanged socket costs a comparison, not a checksum), before
//!   the answer of the call that changed it leaves the worker. A record is cleared when the
//!   socket's last descriptor goes.
//!
//! In linux-server (which builds these files for `lx.net=linux`) no kept object is opened:
//! every function here does nothing and sockets get record 0 ("not kept").

use alloc::vec::Vec;

use hydra_rt::kept::{Adopted, Kept};

use crate::lock::YLock;

/// The record layout's version ("NET" 1).
pub const LAYOUT: u32 = 0x4E45_5401;
/// Bytes of a record.
pub const REC: usize = 160;
/// Records (sockets that survive a restart; more are made, but not kept).
pub const COUNT: usize = 2048;
/// Bytes of the kept-state object.
pub const SIZE: usize = (Kept::size_for(COUNT, REC) + 0xFFF) & !0xFFF;

/// A record's first byte: an Internet socket.
pub const KIND_INET: u8 = 1;
/// A record's first byte: a netlink socket.
pub const KIND_NETLINK: u8 = 2;

struct State {
    k: Kept,
    /// Records in use (taken by [`alloc`], even before their first write), a bit each.
    used: Vec<u64>,
}

static KEPT: YLock<Option<State>> = YLock::new(None);

/// Takes the kept-state area of `size` bytes at `base` (the address `lx_svc_kept` gave).
///
/// # Safety
///
/// `base` must point to `size` bytes of writable memory owned by this process for its life.
pub unsafe fn open(base: *mut u8, size: usize) -> Adopted {
    // SAFETY: the caller's promise
    let (k, a) = unsafe { Kept::open(base, size, LAYOUT, REC) };
    let mut used = alloc::vec![0u64; k.count().div_ceil(64)];
    for i in 0..k.count() {
        if k.get(i).is_some() {
            used[i / 64] |= 1 << (i % 64);
        }
    }
    // (the last record holds net-server's epoch: never a socket's)
    if k.count() > 0 {
        let e = k.count() - 1;
        used[e / 64] |= 1 << (e % 64);
    }
    *KEPT.lock() = Some(State { k, used });
    ACTIVE.store(true, core::sync::atomic::Ordering::Relaxed);
    a
}

/// Whether a kept-state area is open (lx-net; never in linux-server).
pub fn kept_active() -> bool {
    ACTIVE.load(core::sync::atomic::Ordering::Relaxed)
}

/// Whether [`open`] took a kept-state area (read without the lock, on every send).
static ACTIVE: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);

/// A free record for a new socket: its number plus one, 0 when none (not kept).
pub fn alloc() -> u32 {
    let mut g = KEPT.lock();
    let Some(st) = g.as_mut() else { return 0 };
    let n = st.k.count();
    for (w, word) in st.used.iter_mut().enumerate() {
        if *word != u64::MAX {
            let b = (!*word).trailing_zeros() as usize;
            let i = w * 64 + b;
            if i >= n {
                return 0;
            }
            *word |= 1 << b;
            return i as u32 + 1;
        }
    }
    0
}

/// A record's first byte: net-server's instance epoch the kept handles belong to (the last
/// record, never handed out by [`alloc`]).
pub const KIND_EPOCH: u8 = 3;

/// The record holding the epoch (the last one).
fn epoch_rec(st: &State) -> usize {
    st.k.count() - 1
}

/// The net-server epoch the kept handles belong to (`None`: never written).
pub fn epoch() -> Option<u64> {
    let g = KEPT.lock();
    let st = g.as_ref()?;
    let d = st.k.get(epoch_rec(st))?;
    let mut r = Reader::new(d);
    (r.u8()? == KIND_EPOCH).then_some(())?;
    r.u64()
}

/// Records net-server's current epoch for the kept handles.
pub fn set_epoch(e: u64) {
    let mut g = KEPT.lock();
    let Some(st) = g.as_mut() else { return };
    let i = epoch_rec(st);
    let mut b = alloc::vec![KIND_EPOCH];
    b.extend_from_slice(&e.to_le_bytes());
    st.k.put(i, &b);
}

/// Writes record `rec` (a number from [`alloc`]): `false` if it does not fit.
pub fn put(rec: u32, data: &[u8]) -> bool {
    if rec == 0 {
        return false;
    }
    let mut g = KEPT.lock();
    let Some(st) = g.as_mut() else { return false };
    st.k.put(rec as usize - 1, data)
}

/// Clears record `rec` and lets it go.
pub fn clear(rec: u32) {
    if rec == 0 {
        return;
    }
    let mut g = KEPT.lock();
    let Some(st) = g.as_mut() else { return };
    let i = rec as usize - 1;
    st.k.clear(i);
    if let Some(w) = st.used.get_mut(i / 64) {
        *w &= !(1 << (i % 64));
    }
}

/// Record `rec`'s data (a copy), if it has any.
pub fn get(rec: u32) -> Option<Vec<u8>> {
    if rec == 0 {
        return None;
    }
    let g = KEPT.lock();
    g.as_ref()?.k.get(rec as usize - 1).map(|d| d.to_vec())
}

/// Clears every record not in `keep` (record numbers): after a restart, the records of
/// sockets the kernel no longer lists (closed meanwhile) or that were not adopted.
pub fn keep_only(keep: &[u32]) {
    let mut g = KEPT.lock();
    let Some(st) = g.as_mut() else { return };
    for i in 0..st.k.count() {
        let rec = i as u32 + 1;
        if i + 1 < st.k.count() && st.used[i / 64] & (1 << (i % 64)) != 0 && !keep.contains(&rec) {
            st.k.clear(i);
            st.used[i / 64] &= !(1 << (i % 64));
        }
    }
}

// ----------------------------------------------------------------------
// The byte image (little-endian), shared by inet and netlink
// ----------------------------------------------------------------------

/// Reads little-endian numbers from a record.
pub struct Reader<'a> {
    b: &'a [u8],
    p: usize,
}

impl<'a> Reader<'a> {
    pub fn new(b: &'a [u8]) -> Self {
        Self { b, p: 0 }
    }

    pub fn u8(&mut self) -> Option<u8> {
        let v = *self.b.get(self.p)?;
        self.p += 1;
        Some(v)
    }

    pub fn u16(&mut self) -> Option<u16> {
        let v = u16::from_le_bytes(self.b.get(self.p..self.p + 2)?.try_into().ok()?);
        self.p += 2;
        Some(v)
    }

    pub fn u32(&mut self) -> Option<u32> {
        let v = u32::from_le_bytes(self.b.get(self.p..self.p + 4)?.try_into().ok()?);
        self.p += 4;
        Some(v)
    }

    pub fn u64(&mut self) -> Option<u64> {
        let v = u64::from_le_bytes(self.b.get(self.p..self.p + 8)?.try_into().ok()?);
        self.p += 8;
        Some(v)
    }

    pub fn ip(&mut self) -> Option<[u8; 4]> {
        let v: [u8; 4] = self.b.get(self.p..self.p + 4)?.try_into().ok()?;
        self.p += 4;
        Some(v)
    }

    /// What is left.
    pub fn rest(&self) -> &'a [u8] {
        &self.b[self.p.min(self.b.len())..]
    }
}

/// Flags of an Internet socket's record ([`InetRec::flags`]).
pub const K_STREAM: u16 = 1;
pub const K_SHUT_RD: u16 = 2;
pub const K_UDP_USED: u16 = 4;
pub const K_V6: u16 = 8;
pub const K_RAW: u16 = 16;
/// wave13 GFX: the record carries its network namespace (records of an older lx-net do not:
/// their sockets are in namespace 0).
pub const K_NS: u16 = 0x4000;
/// (Set by [`InetRec::encode`] when there is a peer.)
const K_PEER: u16 = 32;

/// What a record says about an Internet socket (its options follow it in the record:
/// `sockopt::Options::save`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct InetRec {
    /// `K_*` flags.
    pub flags: u16,
    /// Its net-server handles: ICMP, listener, bind, TCP, UDP (0: none).
    pub handles: [u32; 5],
    pub bound_port: u16,
    pub bound_ip: [u8; 4],
    pub peer: Option<([u8; 4], u16)>,
    /// The creator's effective user (for `/proc/net`).
    pub uid: u32,
    /// The number `/proc` shows (`socket:[inode]`).
    pub inode: u64,
    /// wave13 GFX: its network namespace (net-server's stack; 0 the first).
    pub ns: u32,
}

impl InetRec {
    /// Bytes of an encoded record before its options (the tests check `encode` against it).
    #[allow(dead_code)]
    pub const LEN: usize = 1 + 2 + 20 + 2 + 4 + 4 + 2 + 4 + 8 + 4;

    /// Appends the record (kind byte first) to `out`.
    pub fn encode(&self, out: &mut Vec<u8>) {
        out.push(KIND_INET);
        let f = (self.flags & !K_PEER) | if self.peer.is_some() { K_PEER } else { 0 } | K_NS;
        out.extend_from_slice(&f.to_le_bytes());
        for h in self.handles {
            out.extend_from_slice(&h.to_le_bytes());
        }
        out.extend_from_slice(&self.bound_port.to_le_bytes());
        out.extend_from_slice(&self.bound_ip);
        let (pip, pport) = self.peer.unwrap_or(([0; 4], 0));
        out.extend_from_slice(&pip);
        out.extend_from_slice(&pport.to_le_bytes());
        out.extend_from_slice(&self.uid.to_le_bytes());
        out.extend_from_slice(&self.inode.to_le_bytes());
        out.extend_from_slice(&self.ns.to_le_bytes()); // wave13 GFX
    }

    /// The record at the start of `d` and what follows it (the options), `None` if `d` is
    /// not an Internet socket's record or is cut short.
    pub fn decode(d: &[u8]) -> Option<(Self, &[u8])> {
        let mut r = Reader::new(d);
        if r.u8()? != KIND_INET {
            return None;
        }
        let f = r.u16()?;
        let mut handles = [0u32; 5];
        for h in handles.iter_mut() {
            *h = r.u32()?;
        }
        let bound_port = r.u16()?;
        let bound_ip = r.ip()?;
        let pip = r.ip()?;
        let pport = r.u16()?;
        let uid = r.u32()?;
        let inode = r.u64()?;
        let ns = if f & K_NS != 0 { r.u32()? } else { 0 }; // wave13 GFX (older records: none)
        let rec = Self { flags: f & !(K_PEER | K_NS), handles, bound_port, bound_ip, peer: (f & K_PEER != 0).then_some((pip, pport)), uid, inode, ns };
        Some((rec, r.rest()))
    }
}

/// What a record says about a netlink socket.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct NlRec {
    /// A routing socket (else a uevent one).
    pub route: bool,
    pub port: u32,
    pub groups: u32,
    /// wave16 GN: the network namespace it was made in (records written before have none:
    /// namespace 0).
    pub ns: u32,
}

impl NlRec {
    /// The record's bytes (kind byte first).
    pub fn encode(&self) -> Vec<u8> {
        let mut b = alloc::vec![KIND_NETLINK, self.route as u8];
        b.extend_from_slice(&self.port.to_le_bytes());
        b.extend_from_slice(&self.groups.to_le_bytes());
        b.extend_from_slice(&self.ns.to_le_bytes()); // wave16 GN
        b
    }

    /// The record in `d`, `None` if it is not a netlink socket's record or is cut short.
    pub fn decode(d: &[u8]) -> Option<Self> {
        let mut r = Reader::new(d);
        if r.u8()? != KIND_NETLINK {
            return None;
        }
        let (route, port, groups) = (r.u8()? != 0, r.u32()?, r.u32()?);
        // wave16 GN: the namespace, if the record has one (an older record ends here)
        let ns = if r.rest().is_empty() { 0 } else { r.u32()? };
        Some(Self { route, port, groups, ns })
    }
}
