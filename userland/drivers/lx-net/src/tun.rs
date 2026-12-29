// w28-v begin (the whole file)
//! # `/dev/net/tun` (wave 28, group 28-V)
//!
//! Character device 10:200, Linux's tun driver as programs see it: `open` makes an object
//! of this service (the kernel routes the one device number here, `chardev.rs`); `TUNSETIFF`
//! attaches it to a tun or tap interface in net-server (`MSG_NETS_TUN_OPEN`, the opener's
//! network namespace), whose packets the program then reads and writes, one per call.
//! net-server keeps the interface and does the framing (`net-server/src/tun.rs`); this file
//! keeps the object: the handle, a few packets taken ahead (one request takes what waits),
//! blocking reads (the kernel's net wait on the handle's readiness word), `poll` bits, the
//! ioctls. A program needs `CAP_NET_ADMIN` in the namespace to make an interface, or must be
//! the owner (`TUNSETOWNER`) or in the group (`TUNSETGROUP`) of a persistent one.
//!
//! Also here (Hydra's VPN modes, docs/vpn.md): the egress policy's copy (the private ioctls
//! `HYDRA_TUNSETEGRESS`/`HYDRA_TUNGETEGRESS`, root only, used by `hydra-vpnctl`), the marks
//! it gives sockets, and Tor mode's redirection of TCP connections to Tor's `TransPort`
//! with their original destinations for Tor's `SO_ORIGINAL_DST`.
//!
//! Not kept across a restart of lx-net or net-server: the program's reads then fail with
//! `EBADFD` (wireguard-go and OpenVPN exit, their tools start them again).

use alloc::collections::{BTreeMap, VecDeque};
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;

use hydra_rt::protocol::*;

use crate::client::Cx;
use crate::lock::YLock;
use crate::socket::{Out, Prog};

const EPERM: i64 = -1;
const EFAULT: i64 = -14;
const EINVAL: i64 = -22;
const ENOTTY: i64 = -25;
const EAGAIN: i64 = -11;
const EMSGSIZE: i64 = -90;
const EBADFD: i64 = -77;
const ENOENT: i64 = -2;
const CAP_NET_ADMIN: u32 = 12;

/// The device number.
pub const RDEV: u64 = (10 << 8) | 200;

/// ioctls (`_IOW('T', ...)`).
const TUNSETNOCSUM: u64 = 0x400454c8;
const TUNSETDEBUG: u64 = 0x400454c9;
const TUNSETIFF: u64 = 0x400454ca;
const TUNSETPERSIST: u64 = 0x400454cb;
const TUNSETOWNER: u64 = 0x400454cc;
const TUNSETLINK: u64 = 0x400454cd;
const TUNSETGROUP: u64 = 0x400454ce;
const TUNGETFEATURES: u64 = 0x800454cf;
const TUNSETOFFLOAD: u64 = 0x400454d0;
const TUNSETTXFILTER: u64 = 0x400454d1;
const TUNGETIFF: u64 = 0x800454d2;
const TUNGETSNDBUF: u64 = 0x800454d3;
const TUNSETSNDBUF: u64 = 0x400454d4;
const TUNATTACHFILTER: u64 = 0x401054d5;
const TUNDETACHFILTER: u64 = 0x401054d6;
const TUNGETVNETHDRSZ: u64 = 0x800454d7;
const TUNSETVNETHDRSZ: u64 = 0x400454d8;
const TUNSETQUEUE: u64 = 0x400454d9;
const TUNSETIFINDEX: u64 = 0x400454da;
const TUNGETFILTER: u64 = 0x801054db;
const TUNSETVNETLE: u64 = 0x400454dc;
const TUNGETVNETLE: u64 = 0x800454dd;
const TUNSETVNETBE: u64 = 0x400454de;
const TUNGETVNETBE: u64 = 0x800454df;
const TUNSETSTEERINGEBPF: u64 = 0x800454e0;
const TUNSETFILTEREBPF: u64 = 0x800454e1;
const TUNSETCARRIER: u64 = 0x400454e2;
const TUNGETDEVNETNS: u64 = 0x54e3;
const SIOCGIFHWADDR: u64 = 0x8927;
/// Hydra's own: the egress policy record (256 bytes) in and out.
pub const HYDRA_TUNSETEGRESS: u64 = 0x410054f0;
pub const HYDRA_TUNGETEGRESS: u64 = 0x810054f1;
// w29-p begin: a per-app Tor tunnel's namespace: its TCP redirection (8 bytes in and out;
// lx-net/src/appns.rs)
pub const HYDRA_TUNSETNSREDIR: u64 = 0x400854f2;
pub const HYDRA_TUNGETNSREDIR: u64 = 0x800854f3;
// w29-p end

/// `TUNSETIFF` flags (see net-server's `tun.rs`).
const IFF_TUN: u32 = 0x0001;
const IFF_TAP: u32 = 0x0002;
const IFF_NO_CARRIER: u32 = 0x0040;
const IFF_MULTI_QUEUE: u32 = 0x0100;
const IFF_PERSIST: u32 = 0x0800;
const IFF_NO_PI: u32 = 0x1000;
const IFF_ONE_QUEUE: u32 = 0x2000;
const IFF_VNET_HDR: u32 = 0x4000;
const IFF_TUN_EXCL: u32 = 0x8000;
const FEATURES: u32 = IFF_TUN | IFF_TAP | IFF_NO_PI | IFF_ONE_QUEUE | IFF_VNET_HDR | IFF_TUN_EXCL | IFF_NO_CARRIER;

/// One open `/dev/net/tun`.
struct Tun {
    /// The network namespace of the opener.
    ns: u32,
    /// net-server's handle once attached, and the net-server instance it belongs to.
    h: Option<u32>,
    gen: u64,
    /// The flags `TUNSETIFF` kept; `IFF_PERSIST` as last set.
    flags: u32,
    persist: bool,
    /// Packets taken from net-server, for the next reads.
    ahead: VecDeque<Vec<u8>>,
    sndbuf: i32,
    vnet_sz: i32,
}

static TUNS: YLock<BTreeMap<u32, Arc<YLock<Tun>>>> = YLock::new(BTreeMap::new());

fn tun_of(slot: u32) -> Option<Arc<YLock<Tun>>> {
    TUNS.lock().get(&slot).cloned()
}

/// Whether any `/dev/net/tun` is open (net-server's events must reach the main thread).
pub fn any() -> bool {
    !TUNS.lock().is_empty()
}

/// `open("/dev/net/tun")` (`LX_KCALL_DEVOPEN`).
pub fn dev_open(cx: &Cx, flags: u64) -> i64 {
    let slot = match crate::obj::alloc(LX_OBJ_KIND_TUN) {
        Ok(s) => s,
        Err(e) => return e,
    };
    let t = Tun { ns: cx.c.net_ns, h: None, gen: crate::netc::gen(), flags: 0, persist: false, ahead: VecDeque::new(), sndbuf: i32::MAX, vnet_sz: 10 };
    TUNS.lock().insert(slot, Arc::new(YLock::new(t)));
    crate::socket::relay_keep();
    crate::obj::set_ready(slot, 0x4, 0);
    match crate::obj::install(cx, slot, LX_OBJ_KIND_TUN, flags as u32 & 0o2004000, 0o020666, 0, 0, b"/dev/net/tun") {
        Ok(fd) => fd,
        Err(e) => {
            closed(slot);
            crate::obj::set_ready(slot, 0, 0);
            crate::obj::free(slot);
            e
        }
    }
}

/// The last descriptor went: the interface is detached (and goes unless persistent).
pub fn closed(slot: u32) {
    let t = TUNS.lock().remove(&slot);
    if let Some(t) = t {
        let t = t.lock();
        if let (Some(h), true) = (t.h, t.gen == crate::netc::gen()) {
            crate::netc::tun_close(h);
        }
    }
}

/// The handle of `t` if it is attached to an interface of the live net-server instance.
fn handle(t: &Tun) -> Result<u32, i64> {
    match t.h {
        Some(h) if t.gen == crate::netc::gen() => Ok(h),
        _ => Err(EBADFD),
    }
}

/// The poll bits: writable; readable while a packet waits; an error once detached by a
/// deletion (or net-server gone).
fn poll_bits(t: &Tun) -> u32 {
    let mut b = 0x4;
    let Ok(h) = handle(t) else {
        return if t.h.is_some() { b | 0x8 } else { b };
    };
    let (ready, gone) = crate::netc::tun_ready(h);
    if ready || !t.ahead.is_empty() {
        b |= 0x1;
    }
    if gone {
        b |= 0x8;
    }
    b
}

/// Writes slot `slot`'s readiness word.
pub fn refresh(slot: u32, event: bool) {
    if let Some(t) = tun_of(slot) {
        let bits = poll_bits(&t.lock());
        crate::obj::set_ready_ev(slot, bits, 0, event && bits & 1 != 0);
    }
}

/// The main thread: net-server's events for `handles` (`None`: all): the slots whose
/// readiness may have changed.
pub fn notified(handles: Option<&[u32]>) -> Vec<u32> {
    let all: Vec<(u32, Option<u32>)> = TUNS.lock().iter().map(|(s, t)| (*s, t.lock().h)).collect();
    all.into_iter().filter(|(_, h)| match (handles, h) { (_, None) => false, (None, _) => true, (Some(hs), Some(h)) => hs.contains(h) }).map(|(s, _)| s).collect()
}

/// One attempt at call `cx` on its `/dev/net/tun` object.
pub fn call(cx: &Cx, prog: &mut Prog) -> Out {
    let slot = cx.c.obj as u32;
    let Some(t) = tun_of(slot) else { return Out::Done(-9) };
    let a = cx.args;
    let r = match cx.nr {
        0 | 19 => return read(cx, &t, prog),
        1 => match cx.copy_in_any(a[1], (a[2] as usize).min(65536 + 64)) {
            Ok(d) => write(&t, &d, a[2] as usize),
            Err(e) => e,
        },
        20 => match gather(cx, a[1], a[2]) {
            Ok(d) => {
                let n = d.len();
                write(&t, &d, n)
            }
            Err(e) => e,
        },
        16 => ioctl(cx, &t, a[1], a[2]),
        _ => EINVAL,
    };
    Out::Done(r)
}

fn write(t: &Arc<YLock<Tun>>, d: &[u8], asked: usize) -> i64 {
    if asked > 65536 + 64 {
        return EMSGSIZE;
    }
    let h = match handle(&t.lock()) {
        Ok(h) => h,
        Err(e) => return e,
    };
    if d.len() > crate::netc::REGION {
        // A GSO packet larger than the window to net-server: sent in two halves
        let (vnet, no_pi) = {
            let s = t.lock();
            (if s.flags & IFF_VNET_HDR != 0 { s.vnet_sz as usize } else { 0 }, s.flags & IFF_NO_PI != 0)
        };
        let Some((a, b)) = crate::gso::split_gso(d, vnet, if no_pi { 0 } else { 4 }, crate::netc::REGION) else { return EMSGSIZE };
        return match crate::netc::tun_send(h, &a).and_then(|_| crate::netc::tun_send(h, &b)) {
            Ok(_) => d.len() as i64,
            Err(e) => e,
        };
    }
    match crate::netc::tun_send(h, d) {
        Ok(n) => n as i64,
        Err(e) => e,
    }
}

/// `read`/`readv`: one packet (cut to the buffer, as Linux's tun), waiting for one unless
/// non-blocking.
fn read(cx: &Cx, t: &Arc<YLock<Tun>>, prog: &mut Prog) -> Out {
    let a = cx.args;
    let mut s = t.lock();
    let h = match handle(&s) {
        Ok(h) => h,
        Err(e) => return Out::Done(e),
    };
    if s.ahead.is_empty() {
        let snap = crate::netc::word_raw(h);
        match crate::netc::tun_recv(h) {
            // (review 1, K2: all of the batch net-server took off its queue; a batch is
            // bounded there, and the next is asked for only once these are read)
            Ok(v) => s.ahead.extend(v),
            Err(e) => return Out::Done(e),
        }
        if s.ahead.is_empty() {
            if crate::netc::tun_ready(h).1 {
                return Out::Done(EBADFD);
            }
            if cx.nonblock() {
                return Out::Done(EAGAIN);
            }
            prog.wait_on = Some((h, snap));
            return prog.wait(None);
        }
    }
    let p = s.ahead.pop_front().unwrap();
    drop(s);
    let r = if cx.nr == 0 {
        let n = p.len().min(a[2] as usize);
        cx.copy_out_any(a[1], &p[..n]).map_or(EFAULT, |()| n as i64)
    } else {
        scatter(cx, a[1], a[2], &p).map_or_else(|e| e, |n| n as i64)
    };
    Out::Done(r)
}

/// The bytes of `n` iovecs at `iov`.
fn gather(cx: &Cx, iov: u64, n: u64) -> Result<Vec<u8>, i64> {
    let raw = cx.copy_in_any(iov, (n.min(64) as usize) * 16)?;
    let mut out = Vec::new();
    for c in raw.chunks_exact(16) {
        let (base, len) = (Cx::u64_at(c, 0), Cx::u64_at(c, 8) as usize);
        if len > 65536 + 64 - out.len() {
            return Err(EMSGSIZE);
        }
        if len > 0 {
            out.extend_from_slice(&cx.copy_in_any(base, len)?);
        }
    }
    Ok(out)
}

/// Writes `data` over `n` iovecs at `iov`: how many bytes went.
fn scatter(cx: &Cx, iov: u64, n: u64, data: &[u8]) -> Result<usize, i64> {
    let raw = cx.copy_in_any(iov, (n.min(64) as usize) * 16)?;
    let mut done = 0;
    for c in raw.chunks_exact(16) {
        let (base, len) = (Cx::u64_at(c, 0), Cx::u64_at(c, 8) as usize);
        let k = len.min(data.len() - done);
        if k > 0 {
            cx.copy_out_any(base, &data[done..done + k]).map_err(|_| EFAULT)?;
        }
        done += k;
    }
    Ok(done)
}

fn int_at(cx: &Cx, arg: u64) -> Result<i32, i64> {
    cx.copy_in(arg, 4).map(|b| i32::from_le_bytes(b[..4].try_into().unwrap()))
}

fn put_int(cx: &Cx, arg: u64, v: i32) -> i64 {
    cx.copy_out(arg, &v.to_le_bytes()).map_or_else(|e| e, |()| 0)
}

/// An `ifreq` with `name` and the 16-bit flags.
fn ifreq(name: &str, flags: u32) -> [u8; 40] {
    let mut b = [0u8; 40];
    let n = name.len().min(15);
    b[..n].copy_from_slice(&name.as_bytes()[..n]);
    b[16..18].copy_from_slice(&(flags as u16).to_le_bytes());
    b
}

fn ioctl(cx: &Cx, t: &Arc<YLock<Tun>>, cmd: u64, arg: u64) -> i64 {
    match cmd {
        TUNGETFEATURES => return put_int(cx, arg, FEATURES as i32),
        TUNSETIFF => return setiff(cx, t, arg),
        HYDRA_TUNSETEGRESS | HYDRA_TUNGETEGRESS => return egress_ioctl(cx, cmd, arg),
        HYDRA_TUNSETNSREDIR | HYDRA_TUNGETNSREDIR => return nsredir_ioctl(cx, cmd, arg), // w29-p
        TUNGETSNDBUF => return put_int(cx, arg, t.lock().sndbuf),
        TUNSETSNDBUF => {
            return match int_at(cx, arg) {
                Ok(v) if v > 0 => {
                    t.lock().sndbuf = v;
                    0
                }
                Ok(_) => EINVAL,
                Err(e) => e,
            }
        }
        TUNGETVNETHDRSZ => return put_int(cx, arg, t.lock().vnet_sz),
        TUNSETVNETHDRSZ => {
            let v = match int_at(cx, arg) {
                Ok(v) => v,
                Err(e) => return e,
            };
            // (review 1, K10: kept only once net-server took it; the same bounds before
            // attaching)
            if !(10..=128).contains(&v) {
                return EINVAL;
            }
            if let Ok(h) = handle(&t.lock()) {
                if let Err(e) = crate::netc::tun_set(h, NETS_TUN_VNETHDR, v as u64) {
                    return e;
                }
            }
            t.lock().vnet_sz = v;
            return 0;
        }
        TUNSETVNETLE => return int_at(cx, arg).map_or_else(|e| e, |v| if v != 0 { 0 } else { EINVAL }),
        TUNGETVNETLE => return put_int(cx, arg, 1),
        TUNSETVNETBE | TUNGETVNETBE => return EINVAL,
        TUNSETQUEUE | TUNSETSTEERINGEBPF | TUNSETFILTEREBPF | TUNATTACHFILTER | TUNGETFILTER => return EINVAL,
        TUNSETIFINDEX => return if t.lock().h.is_some() { -16 } else { 0 },
        TUNGETDEVNETNS => return -95,
        TUNSETNOCSUM | TUNSETDEBUG | TUNDETACHFILTER => return 0,
        _ => {}
    }
    let (h, ns) = {
        let s = t.lock();
        match handle(&s) {
            Ok(h) => (h, s.ns),
            Err(e) => return e,
        }
    };
    match cmd {
        TUNGETIFF => match crate::netc::tun_info(h) {
            Ok((_, name, flags, ..)) => {
                let f = (flags & (IFF_TUN | IFF_TAP | IFF_NO_PI | IFF_VNET_HDR | IFF_PERSIST)) | if t.lock().persist { IFF_PERSIST } else { 0 };
                cx.copy_out(arg, &ifreq(&name, f)[..18]).map_or_else(|e| e, |()| 0)
            }
            Err(e) => e,
        },
        TUNSETPERSIST => {
            let on = arg != 0;
            match crate::netc::tun_set(h, NETS_TUN_PERSIST, on as u64) {
                Ok(()) => {
                    t.lock().persist = on;
                    0
                }
                Err(e) => e,
            }
        }
        TUNSETOWNER => crate::netc::tun_set(h, NETS_TUN_OWNER, arg as u32 as u64).map_or_else(|e| e, |()| 0),
        TUNSETGROUP => crate::netc::tun_set(h, NETS_TUN_GROUP, arg as u32 as u64).map_or_else(|e| e, |()| 0),
        TUNSETOFFLOAD => crate::netc::tun_set(h, NETS_TUN_OFFLOAD, arg).map_or_else(|e| e, |()| 0),
        TUNSETCARRIER => match int_at(cx, arg) {
            Ok(v) => crate::netc::tun_set(h, NETS_TUN_CARRIER, (v != 0) as u64).map_or_else(|e| e, |()| 0),
            Err(e) => e,
        },
        TUNSETLINK => {
            // (only Ethernet for a tap, "none" for a tun: what they are)
            if arg == 1 || arg == 0xFFFE { 0 } else { EINVAL }
        }
        TUNSETTXFILTER => 0,
        SIOCGIFHWADDR => {
            let (idx, ..) = match crate::netc::tun_info(h) {
                Ok(x) => x,
                Err(e) => return e,
            };
            let Some(i) = crate::netc::iflist(ns).into_iter().find(|i| i.index == idx) else { return -19 };
            let mut b = ifreq(&i.name, 0);
            let tap = i.kind == NETS_LINK_TAP;
            b[16..18].copy_from_slice(&(if tap { 1u16 } else { 0xFFFE }).to_le_bytes());
            if tap {
                b[18..24].copy_from_slice(&i.mac);
            }
            cx.copy_out(arg, &b[..24]).map_or_else(|e| e, |()| 0)
        }
        _ => ENOTTY,
    }
}

/// `TUNSETIFF`: attaches the object to an interface (made, or a persistent one).
fn setiff(cx: &Cx, t: &Arc<YLock<Tun>>, arg: u64) -> i64 {
    let req = match cx.copy_in(arg, 18) {
        Ok(r) => r,
        Err(e) => return e,
    };
    let end = req[..16].iter().position(|&b| b == 0).unwrap_or(16);
    let name = String::from_utf8_lossy(&req[..end]).into_owned();
    let flags = u16::from_le_bytes([req[16], req[17]]) as u32;
    if flags & IFF_MULTI_QUEUE != 0 {
        return EINVAL;
    }
    let mut s = t.lock();
    if s.h.is_some() {
        return EINVAL; // (already attached, as Linux's -EINVAL)
    }
    let admin = crate::inet::cap_over(cx, CAP_NET_ADMIN, s.ns);
    match crate::netc::tun_open(s.ns, flags, &name, admin, cx.c.euid, cx.c.egid) {
        Ok((h, _index, name, kept)) => {
            s.h = Some(h);
            s.gen = crate::netc::gen();
            s.flags = kept;
            if s.vnet_sz != 10 {
                let _ = crate::netc::tun_set(h, NETS_TUN_VNETHDR, s.vnet_sz as u64);
            }
            if flags & IFF_PERSIST != 0 {
                // (not a TUNSETIFF flag on Linux; ignored there too)
            }
            drop(s);
            let out = ifreq(&name, kept);
            cx.copy_out(arg, &out[..18]).map_or_else(|e| e, |()| 0)
        }
        Err(e) => e,
    }
}

// ----------------------------------------------------------------------
// The egress policy (kill switch, Tor mode): lx-net's copy
// ----------------------------------------------------------------------

/// What lx-net needs of the policy.
#[derive(Clone, Copy, Debug, Default)]
struct View {
    tor: bool,
    tor_uid: u32,
    trans_port: u16,
    allow_lan: bool,
    /// w29-p: the policy lets Tor's mark out in another mode (a per-app Tor tunnel's Tor
    /// runs as Tor's user): its sockets get the mark then too.
    tor_mark: bool,
}

/// The copy, and whether it was read from net-server since it (or we) started.
static VIEW: YLock<Option<(View, u64)>> = YLock::new(None);

/// The mark of Tor's own sockets in Tor mode (net-server's `egress::TOR_MARK`).
const TOR_MARK: u32 = 0x4859_5452;

fn view_of(rec: &[u8]) -> View {
    let u = |i: usize| u32::from_le_bytes(rec[i..i + 4].try_into().unwrap());
    let magic = u(0) == 0x3147_4745;
    let nm = (u(20) as usize).min(4);
    let tor_mark = magic && (0..nm).any(|i| u(24 + i * 4) == TOR_MARK); // w29-p
    View { tor: u(4) == 2 && magic, tor_uid: u(12), trans_port: u16::from_le_bytes([rec[16], rec[17]]), allow_lan: u(8) & 2 != 0, tor_mark }
}

/// The policy as net-server holds it (read again after a net-server restart).
fn view() -> View {
    let g = crate::netc::gen();
    if let Some((v, at)) = *VIEW.lock() {
        if at == g {
            return v;
        }
    }
    // (review 1, K5: a failed read is not cached, and keeps the last policy known: Tor mode
    // goes on redirecting until net-server answers)
    match crate::netc::egress(None) {
        Ok(r) => {
            let v = view_of(&r);
            *VIEW.lock() = Some((v, crate::netc::gen()));
            v
        }
        Err(_) => VIEW.lock().map(|(v, _)| v).unwrap_or_default(),
    }
}

/// `HYDRA_TUNSETEGRESS` / `HYDRA_TUNGETEGRESS`: root of the first namespace only.
fn egress_ioctl(cx: &Cx, cmd: u64, arg: u64) -> i64 {
    if cmd == HYDRA_TUNGETEGRESS {
        return match crate::netc::egress(None) {
            Ok(r) => cx.copy_out(arg, &r).map_or_else(|e| e, |()| 0),
            Err(e) => e,
        };
    }
    if cx.c.euid != 0 || cx.c.net_ns != 0 || cx.c.user_ns != 0 || !cx.has_cap(CAP_NET_ADMIN) {
        return EPERM;
    }
    let rec = match cx.copy_in(arg, NETS_EGRESS_RECORD) {
        Ok(r) => r,
        Err(e) => return e,
    };
    match crate::netc::egress(Some(&rec)) {
        Ok(r) => {
            *VIEW.lock() = Some((view_of(&r), crate::netc::gen()));
            0
        }
        Err(e) => e,
    }
}

/// The mark net-server routes a socket's packets with: its `SO_MARK`, else in Tor mode
/// [`TOR_MARK`] for Tor's own user (its relay connections may leave by the card).
pub fn mark_for(uid: u32, so_mark: u32, ns: u32) -> u32 {
    if so_mark != 0 || ns != 0 {
        return so_mark;
    }
    let v = view();
    // (w29-p: also when the policy lets Tor's mark out in another mode; never for root)
    if (v.tor || (v.tor_mark && v.tor_uid != 0)) && uid == v.tor_uid {
        TOR_MARK
    } else {
        0
    }
}

/// Tor mode: where a TCP connection of user `uid` in namespace `ns` to `ip:port` is made
/// instead (Tor's `TransPort` on 127.0.0.1), `None` to make it as asked.
pub fn tor_target(ns: u32, uid: u32, ip: [u8; 4], _port: u16) -> Option<([u8; 4], u16)> {
    if ns != 0 {
        // w29-p: a per-app Tor tunnel's namespace (every user there)
        // (the table's lock is not held over the address lookup, a call to net-server)
        NSREDIR.lock().get(ns)?;
        let local = crate::netc::is_local_in(ns, ip);
        return NSREDIR.lock().target(ns, ip, crate::netc::is_v6(ip), local);
    }
    let v = view();
    if !v.tor || uid == v.tor_uid || v.trans_port == 0 {
        return None;
    }
    let lan = [[10, 0, 0, 0], [172, 16, 0, 0], [192, 168, 0, 0], [169, 254, 0, 0]].iter().zip([8u8, 12, 16, 16]).any(|(n, p)| {
        let m = u32::MAX << (32 - p);
        u32::from_be_bytes(ip) & m == u32::from_be_bytes(*n) & m
    });
    if ip[0] == 127 || ip == [0; 4] || crate::netc::is_v6(ip) || (v.allow_lan && lan) || crate::netc::is_local_in(0, ip) {
        return None;
    }
    Some(([127, 0, 0, 1], v.trans_port))
}

// w29-p: by the client's address and port (the first namespace's and the per-app Tor
// tunnels' clients share the table), with where the connection was made to
/// The original destinations of redirected connections.
static ORIG: YLock<crate::appns::Origs> = YLock::new(crate::appns::Origs::new());
/// w29-p: the per-app Tor tunnels' redirections, by namespace.
static NSREDIR: YLock<crate::appns::Redirs> = YLock::new(crate::appns::Redirs::new());

/// Notes that the redirected connection from `lip:lport` to `to` was for `dst`.
pub fn note_orig(lip: [u8; 4], lport: u16, dst: ([u8; 4], u16), to: ([u8; 4], u16)) {
    // (the first namespace's connections to 127.0.0.1 come from 127.0.0.1)
    let lip = if lip == [0; 4] && to.0[0] == 127 { [127, 0, 0, 1] } else { lip };
    ORIG.lock().note((lip, lport), dst, to);
}

/// `SO_ORIGINAL_DST` of an accepted connection from `rip:rport`: the `sockaddr_in` the
/// client asked for (`ENOENT` when it was not redirected).
pub fn orig_dst(rip: [u8; 4], rport: u16) -> Result<[u8; 16], i64> {
    let (ip, port) = ORIG.lock().orig((rip, rport)).ok_or(ENOENT)?;
    let mut b = [0u8; 16];
    b[0..2].copy_from_slice(&2u16.to_le_bytes());
    b[2..4].copy_from_slice(&port.to_be_bytes());
    b[4..8].copy_from_slice(&ip);
    Ok(b)
}

/// w29-p: `HYDRA_TUNSETNSREDIR` / `HYDRA_TUNGETNSREDIR`, for the caller's own namespace
/// (not the first); setting it: root of the first user namespace with `CAP_NET_ADMIN`.
fn nsredir_ioctl(cx: &Cx, cmd: u64, arg: u64) -> i64 {
    let ns = cx.c.net_ns;
    if cmd == HYDRA_TUNGETNSREDIR {
        let (ip, port) = NSREDIR.lock().get(ns).unwrap_or(([0; 4], 0));
        return cx.copy_out(arg, &crate::appns::arg_bytes(ip, port)).map_or_else(|e| e, |()| 0);
    }
    if cx.c.euid != 0 || cx.c.user_ns != 0 || !cx.has_cap(CAP_NET_ADMIN) {
        return EPERM;
    }
    let b = match cx.copy_in(arg, 8) {
        Ok(b) => b,
        Err(e) => return e,
    };
    let (ip, port) = match crate::appns::parse_arg(&b) {
        Ok(v) => v,
        Err(e) => return e,
    };
    match NSREDIR.lock().set(ns, ip, port) {
        Ok(()) => {
            hydra_rt::println!("[lx-net] namespace {}: TCP redirected to {}.{}.{}.{}:{} (a per-app Tor tunnel)", ns, ip[0], ip[1], ip[2], ip[3], port);
            0
        }
        Err(e) => e,
    }
}

/// w29-p: network namespace `ns` is gone: its redirection goes.
pub fn ns_gone(ns: u32) {
    NSREDIR.lock().gone(ns);
}
// w28-v end

// w28-v begin
/// `getpeername` of a TCP connection (local port `lport`, peer `rip:rport`): the original
/// destination when Tor mode redirected it.
pub fn peer_of(lip: [u8; 4], lport: u16, rip: [u8; 4], rport: u16) -> ([u8; 4], u16) {
    // (w29-p: the entry says where the connection was made to: Tor mode's TransPort or a
    // per-app Tor tunnel's)
    let lip = if lip == [0; 4] && rip[0] == 127 { [127, 0, 0, 1] } else { lip };
    ORIG.lock().peer((lip, lport), (rip, rport)).unwrap_or((rip, rport))
}
// w28-v end
