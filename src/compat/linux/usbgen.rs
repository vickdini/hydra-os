// w28-s begin (the whole file)
#![allow(missing_docs)] // (record fields as in docs/usbfs.md)
//! # usbfs for any USB device: the URB machine (pure; docs/usbfs.md)
//!
//! libusb (and so adb, libmtp, SANE, fwupd, flashers) drives a device through its
//! `/dev/bus/usb/BBB/DDD` file: `USBDEVFS_CLAIMINTERFACE`, then URBs (`USBDEVFS_SUBMITURB`,
//! collected with `USBDEVFS_REAPURB[NDELAY]` once `poll` says `POLLOUT`, cancelled with
//! `USBDEVFS_DISCARDURB`). For the devices no native Hydra driver has, the transfers go to
//! usb-driver one at a time (`MSG_USBDEV_XFER`, `userland/drivers/usb-driver/src/xfer.rs`);
//! this file is the part without system calls (`usbdevfs.rs` is the glue): the URB records
//! of one open file, how a URB becomes driver transfers ("pieces": at most
//! [`USBDEV_XFER_MAX`] bytes, or [`USBDEV_ISO_PACKETS`] isochronous packets, each), how
//! their results become the URB's, and the ioctls' rules (claims, alternate settings,
//! configuration). It reaches user memory through [`UserMem`] and the driver through
//! [`Dev`], so `tests/host-w28-s` drives it with libusb's sequences against fakes.
//!
//! - control URBs run at submit (usb-driver's control transfers are synchronous), done at
//!   once; `SET_CONFIGURATION` and `SET_INTERFACE` inside them take the ioctls' paths;
//! - bulk and interrupt URBs: pieces queued in order; a short IN piece ends the URB (the
//!   pieces after it are cancelled); any error ends it;
//! - isochronous URBs: each piece's packets come back with their own lengths and statuses;
//!   the URB's status is 0 and `error_count` counts the failed packets (as Linux).
//!
//! An endpoint used without a claim claims its interface (as Linux's usbfs); an interface a
//! native driver has stays refused (`EBUSY`, from usb-driver).

use alloc::collections::VecDeque;
use alloc::vec::Vec;

pub use super::usbfs::UserMem;
use crate::ipc::protocol::{USBDEV_ISO_PACKETS, USBDEV_XFER_MAX};

#[allow(dead_code, missing_docs, clippy::all)]
#[path = "../../../userland/drivers/usb-driver/src/udesc.rs"]
pub mod udesc;
#[allow(dead_code, missing_docs, clippy::all)]
#[path = "../../../userland/drivers/usb-driver/src/isoch.rs"]
pub mod isoch;

#[allow(dead_code, missing_docs, clippy::all)]
#[path = "../../../userland/drivers/sound-server/src/uac.rs"]
pub mod uac;
// w30-u: USB cameras (video-server's pure part: the kernel picks the camera it announces)
#[allow(dead_code, missing_docs, clippy::all)]
#[path = "../../../userland/drivers/video-server/src/uvc.rs"]
pub mod uvc;

pub use isoch::Reaped;

pub const EPERM: i64 = -1;
pub const ENOENT: i64 = -2;
pub const EINTR: i64 = -4;
pub const EIO: i64 = -5;
pub const EAGAIN: i64 = -11;
pub const ENOMEM: i64 = -12;
pub const EFAULT: i64 = -14;
pub const EBUSY: i64 = -16;
pub const ENODEV: i64 = -19;
pub const EINVAL: i64 = -22;
pub const ENOTTY: i64 = -25;
pub const EPIPE: i64 = -32;
pub const ENODATA: i64 = -61;
pub const ECONNRESET: i64 = -104;
pub const ETIMEDOUT: i64 = -110;

/// URB types.
pub const URB_TYPE_ISO: u8 = 0;
pub const URB_TYPE_INTERRUPT: u8 = 1;
pub const URB_TYPE_CONTROL: u8 = 2;
pub const URB_TYPE_BULK: u8 = 3;
/// URB flags we act on.
pub const URB_SHORT_NOT_OK: u32 = 0x01;
pub const URB_ISO_ASAP: u32 = 0x02;
pub const URB_ZERO_PACKET: u32 = 0x40;
/// `struct usbdevfs_urb` without its packets, and the offsets written back.
pub const URB_SIZE: usize = 56;
const URB_STATUS: u64 = 4;
const URB_ACTUAL: u64 = 28;
const URB_START_FRAME: u64 = 32;
const URB_ERRORS: u64 = 40;
/// `struct usbdevfs_iso_packet_desc`.
const ISO_DESC: usize = 12;
/// Largest URB (as Linux's default `usbfs_memory_mb` allows one).
pub const URB_MAX: usize = 1 << 20;
/// Most packets of one isochronous URB (Linux: 128).
pub const ISO_MAX: usize = 128;
/// URBs one open file may have at once.
pub const URBS_MAX: usize = 128;

/// Review 1 (U2): the bytes all open files' URBs may hold at once (as Linux's
/// `usbfs_memory_mb`, 16 MiB): a program queueing OUT data a device never takes cannot fill
/// the kernel's heap; past it a submit is `ENOMEM`.
pub const MEM_BUDGET: usize = 16 << 20;
static MEM_USED: core::sync::atomic::AtomicUsize = core::sync::atomic::AtomicUsize::new(0);

/// Adds `len` bytes to [`MEM_USED`] if they fit in [`MEM_BUDGET`].
fn reserve(len: usize) -> bool {
    use core::sync::atomic::Ordering::{AcqRel, Acquire};
    MEM_USED.try_update(AcqRel, Acquire, |u| (u + len <= MEM_BUDGET).then_some(u + len)).is_ok()
}

/// The bytes the URBs of all files hold now (for the tests).
pub fn mem_used() -> usize {
    MEM_USED.load(core::sync::atomic::Ordering::Acquire)
}

/// `USBDEVFS_GET_CAPABILITIES`: zero-length packets, reaping after a disconnect, dropping
/// privileges. (No `NO_PACKET_SIZE_LIM` and no `BULK_CONTINUATION`: libusb then submits bulk
/// transfers as URBs of 16 KiB and ends a transfer at a short one itself.)
pub const CAPS: u32 = 0x01 | 0x10 | 0x40;

/// The device as usb-driver lists it and this file needs it.
#[derive(Clone, Debug, Default)]
pub struct DevInfo {
    /// usb-driver's handle.
    pub handle: u32,
    pub bus: u32,
    pub devnum: u32,
    /// usb-driver's speed ID (1 full, 2 low, 3 high, 4+ super).
    pub speed: u8,
    /// Driven by usb-driver itself (hub, keyboard, disk): read-only here.
    pub internal: bool,
    /// The configuration in use (or the first, when none is set yet) and its descriptor.
    pub config_value: u8,
    pub conf: Vec<u8>,
    /// Device descriptor, then every configuration descriptor (what `read` returns).
    pub desc: Vec<u8>,
}

/// The driver side, for one device (the glue: `usbdevfs.rs`; fakes in the host tests).
pub trait Dev {
    /// Claims `iface` in alternate `alt` of configuration `config` for this open file
    /// (`EBUSY`: another file or a native driver has it). Claiming one of its own again
    /// selects the alternate setting.
    fn claim(&self, config: u8, iface: u8, alt: u8) -> i64;
    fn release(&self, iface: u8) -> i64;
    /// A control transfer (IN data returned).
    fn control(&self, setup: [u8; 8], out: &[u8], timeout_ms: u32) -> Result<Vec<u8>, i64>;
    /// Queues one driver transfer (`EAGAIN`: no room now).
    fn submit(&self, ep: u8, kind: u8, zero: bool, tag: u32, packets: &[u32], data: &[u8], len: usize) -> i64;
    fn cancel(&self, tag: u32) -> i64;
    fn clear_halt(&self, ep: u8, host_only: bool) -> i64;
    /// A finished transfer of this file, if it came.
    fn take_done(&self, tag: u32) -> Option<Reaped>;
    /// A new tag (unique among the files' transfers in flight).
    fn new_tag(&self) -> u32;
    /// `USBDEVFS_SETCONFIGURATION`: 0 or `EBUSY` (interfaces of it are claimed).
    fn set_config(&self, value: u8) -> i64;
    /// Review 1 (U9): driver transfers whose URBs ended without them (their interface was
    /// released or set again: the driver dropped them) are no longer waited for.
    fn forget(&self, _tags: &[u32]) {}
}

/// One driver transfer of a URB.
#[derive(Clone, Debug)]
struct Piece {
    tag: u32,
    /// Its bytes of the URB's buffer.
    off: usize,
    len: usize,
    /// Its packets (isochronous).
    pk0: usize,
    npk: usize,
    /// OUT data (until sent).
    data: Vec<u8>,
    sent: bool,
    /// Not sent and never will be (the URB ended early).
    dropped: bool,
    cancelled: bool,
    done: Option<Reaped>,
}

/// One submitted URB.
#[derive(Clone, Debug)]
struct Urb {
    /// Its address in the program (what reaping returns; 0 for a synchronous transfer).
    uptr: u64,
    kind: u8,
    ep: u8,
    flags: u32,
    buffer: u64,
    len: usize,
    /// Isochronous packet lengths.
    iso: Vec<u32>,
    pieces: Vec<Piece>,
    /// The URB's result once done.
    done: bool,
    status: i64,
    actual: usize,
    /// In the order the URBs finished (reaped in it).
    seq: u64,
    /// Control IN data.
    data: Vec<u8>,
    /// Its isochronous results: (actual, status) per packet.
    iso_res: Vec<(u32, i32)>,
    discarded: bool,
    /// Review 1 (U11): a synchronous transfer (`USBDEVFS_BULK`) of the thread `uptr` names
    /// (never reaped as a URB).
    sync: bool,
}

/// The usbfs state of one open file of a device.
pub struct UsbGen {
    pub info: DevInfo,
    /// Interfaces this file claimed, with their alternate settings.
    pub claimed: Vec<(u8, u8)>,
    /// `USBDEVFS_DROP_PRIVILEGES`: only the interfaces in this mask may be claimed.
    pub allowed_mask: u32,
    /// `USBDEVFS_DROP_PRIVILEGES` was called (any mask, `0xffffffff` too: review round 2).
    pub dropped: bool,
    urbs: VecDeque<Urb>,
    seq: u64,
    /// The device went: pending URBs end with `ENODEV`, new ones are refused.
    pub gone: bool,
    /// Review 1 (U2): the bytes this file's URBs count in [`MEM_BUDGET`].
    charged: usize,
}

impl Drop for UsbGen {
    fn drop(&mut self) {
        MEM_USED.fetch_sub(self.charged, core::sync::atomic::Ordering::AcqRel);
    }
}

/// What a blocking call does: return, or wait and ask again.
pub enum Outcome {
    Ret(i64),
    Block,
}

fn le32(b: &[u8], at: usize) -> u32 {
    u32::from_le_bytes([b[at], b[at + 1], b[at + 2], b[at + 3]])
}
fn le64(b: &[u8], at: usize) -> u64 {
    let mut a = [0u8; 8];
    a.copy_from_slice(&b[at..at + 8]);
    u64::from_le_bytes(a)
}

/// The interface classes of configuration descriptor `conf` (each interface's first
/// alternate setting; w28-s: disks and printers usb-driver drives have their own faces).
pub fn iface_classes(conf: &[u8]) -> Vec<u8> {
    let mut v: Vec<u8> = Vec::new();
    let mut at = 0;
    while at + 2 <= conf.len() {
        let len = conf[at] as usize;
        if len < 2 || at + len > conf.len() {
            break;
        }
        let d = &conf[at..at + len];
        if d[1] == 4 && len >= 9 && d[3] == 0 {
            v.push(d[5]);
        }
        at += len;
    }
    v
}

/// Whether a device usb-driver drives itself is a disk or a printer (their own faces in
/// `hwinfo.rs` and `usblp.rs`: usbfs leaves them out, even before those lists are read).
pub fn other_face(internal: bool, confs: &[Vec<u8>]) -> bool {
    internal && confs.iter().any(|c| iface_classes(c).iter().any(|&k| k == 7 || k == 8))
}

/// The interfaces of configuration `conf` and their alternate settings' endpoints:
/// `(interface, alternate, endpoints)`.
pub fn interfaces(conf: &[u8]) -> Vec<(u8, u8, Vec<udesc::EpDesc>)> {
    let mut v: Vec<(u8, u8, Vec<udesc::EpDesc>)> = Vec::new();
    let mut at = 0;
    while at + 2 <= conf.len() {
        let len = conf[at] as usize;
        if len < 2 || at + len > conf.len() {
            break;
        }
        let d = &conf[at..at + len];
        if d[1] == 4 && len >= 9 && !v.iter().any(|e| e.0 == d[2] && e.1 == d[3]) {
            if let Some(a) = udesc::find_alt(conf, d[2], d[3]) {
                v.push((d[2], d[3], a.eps));
            }
        }
        at += len;
    }
    v
}

impl UsbGen {
    pub fn new(info: DevInfo) -> Self {
        UsbGen { info, claimed: Vec::new(), allowed_mask: u32::MAX, dropped: false, urbs: VecDeque::new(), seq: 0, gone: false, charged: 0 }
    }

    /// URBs not finished (for tests and logs).
    /// The budget charged again for the URBs held now (after URBs went).
    fn recharge(&mut self) {
        let now: usize = self.urbs.iter().map(|u| if u.kind == URB_TYPE_CONTROL { u.data.len() + 8 } else { u.len }).sum();
        use core::sync::atomic::Ordering::AcqRel;
        if now > self.charged {
            MEM_USED.fetch_add(now - self.charged, AcqRel);
        } else {
            MEM_USED.fetch_sub(self.charged - now, AcqRel);
        }
        self.charged = now;
    }

    pub fn pending(&self) -> usize {
        self.urbs.iter().filter(|u| !u.done).count()
    }

    pub fn reapable(&self) -> bool {
        self.urbs.iter().any(|u| u.done && !u.sync)
    }

    /// `poll` bits: `POLLOUT | POLLWRNORM` when a URB can be reaped, `POLLERR | POLLHUP`
    /// once the device went.
    pub fn poll_bits(&self) -> u32 {
        let mut b = 0;
        if self.reapable() {
            b |= 0x4 | 0x100;
        }
        if self.gone {
            b |= 0x8 | 0x10;
        }
        b
    }

    /// The alternate setting `iface` is in for this file (0 when not claimed).
    fn alt_of(&self, iface: u8) -> u8 {
        self.claimed.iter().find(|c| c.0 == iface).map_or(0, |c| c.1)
    }

    /// The interface whose current alternate setting has endpoint `ep`, and the endpoint.
    fn iface_of_ep(&self, ep: u8) -> Option<(u8, udesc::EpDesc)> {
        for (i, a, eps) in interfaces(&self.info.conf) {
            if a != self.alt_of(i) {
                continue;
            }
            if let Some(e) = eps.iter().find(|e| e.addr == ep) {
                return Some((i, *e));
            }
        }
        None
    }

    fn eps_of(&self, iface: u8) -> Vec<u8> {
        let alt = self.alt_of(iface);
        interfaces(&self.info.conf).into_iter().find(|e| e.0 == iface && e.1 == alt).map(|e| e.2.iter().map(|d| d.addr).collect()).unwrap_or_default()
    }

    /// The device went (unplugged, usb-driver restarted).
    pub fn disconnect(&mut self) {
        self.gone = true;
        self.claimed.clear();
        for i in 0..self.urbs.len() {
            if !self.urbs[i].done {
                self.finish(i, ENODEV);
            }
        }
    }

    fn finish(&mut self, i: usize, status: i64) {
        self.seq += 1;
        let u = &mut self.urbs[i];
        u.done = true;
        u.status = status;
        u.seq = self.seq;
    }

    /// `USBDEVFS_CLAIMINTERFACE` (and the implicit claims).
    pub fn claim(&mut self, iface: u8, dev: &dyn Dev) -> i64 {
        if self.gone {
            return ENODEV;
        }
        if iface >= 32 || !interfaces(&self.info.conf).iter().any(|e| e.0 == iface) {
            return EINVAL;
        }
        if self.allowed_mask & (1 << iface) == 0 {
            return EPERM;
        }
        if self.claimed.iter().any(|c| c.0 == iface) {
            return 0;
        }
        if self.info.internal {
            return EBUSY;
        }
        let r = dev.claim(self.info.config_value, iface, 0);
        if r == 0 {
            self.claimed.push((iface, 0));
        }
        r
    }

    /// Ends the URBs on endpoints of `iface` that are not done: their transfers left the
    /// driver with the claim (`ENOENT`, as Linux kills them).
    fn end_iface_urbs(&mut self, iface: u8, dev: &dyn Dev) {
        let eps = self.eps_of(iface);
        let mut tags = Vec::new();
        for i in 0..self.urbs.len() {
            let u = &self.urbs[i];
            if !u.done && u.kind != URB_TYPE_CONTROL && eps.contains(&u.ep) {
                tags.extend(u.pieces.iter().filter(|p| p.sent && p.done.is_none()).map(|p| p.tag));
                for p in self.urbs[i].pieces.iter_mut() {
                    if p.done.is_none() {
                        p.dropped = true;
                    }
                }
                self.finish(i, ENOENT);
            }
        }
        if !tags.is_empty() {
            dev.forget(&tags);
        }
    }

    /// `USBDEVFS_RELEASEINTERFACE`.
    pub fn release(&mut self, iface: u8, dev: &dyn Dev) -> i64 {
        if !self.claimed.iter().any(|c| c.0 == iface) {
            return EINVAL;
        }
        self.end_iface_urbs(iface, dev);
        self.claimed.retain(|c| c.0 != iface);
        if !self.gone {
            dev.release(iface);
        }
        0
    }

    /// `USBDEVFS_SETINTERFACE`: claims it if needed, ends its pending URBs and claims it again
    /// in alternate `alt` (usb-driver sets the endpoints up and sends `SET_INTERFACE`).
    pub fn set_interface(&mut self, iface: u8, alt: u8, dev: &dyn Dev) -> i64 {
        if !interfaces(&self.info.conf).iter().any(|e| e.0 == iface && e.1 == alt) {
            return EINVAL;
        }
        let r = self.claim(iface, dev);
        if r != 0 {
            return r;
        }
        self.end_iface_urbs(iface, dev);
        let r = dev.claim(self.info.config_value, iface, alt);
        if r == 0 {
            for c in self.claimed.iter_mut() {
                if c.0 == iface {
                    c.1 = alt;
                }
            }
        } else {
            // (review 1, U7: the driver let the old claim go first: not ours any more)
            self.claimed.retain(|c| c.0 != iface);
        }
        r
    }

    /// `USBDEVFS_SETCONFIGURATION`.
    pub fn set_configuration(&mut self, value: i32, dev: &dyn Dev) -> i64 {
        if self.gone {
            return ENODEV;
        }
        if value == self.info.config_value as i32 {
            return 0;
        }
        if !self.claimed.is_empty() || self.info.internal || !(0..256).contains(&value) {
            return EBUSY;
        }
        dev.set_config(value as u8)
    }

    /// `USBDEVFS_CLEAR_HALT` (`host_only`: `USBDEVFS_RESETEP`).
    pub fn clear_halt(&mut self, ep: u8, host_only: bool, dev: &dyn Dev) -> i64 {
        let Some((iface, _)) = self.iface_of_ep(ep) else { return ENOENT };
        let r = self.claim(iface, dev);
        if r != 0 {
            return r;
        }
        dev.clear_halt(ep, host_only)
    }

    /// A control transfer for `USBDEVFS_CONTROL` and control URBs: `SET_CONFIGURATION` and
    /// `SET_INTERFACE` take the ioctls' paths, a request to an interface or endpoint claims
    /// it first.
    pub fn control(&mut self, setup: [u8; 8], out: &[u8], timeout_ms: u32, dev: &dyn Dev) -> Result<Vec<u8>, i64> {
        if self.gone {
            return Err(ENODEV);
        }
        let (rt, req) = (setup[0], setup[1]);
        let value = u16::from_le_bytes([setup[2], setup[3]]);
        let index = u16::from_le_bytes([setup[4], setup[5]]);
        if rt == 0x00 && req == 9 {
            return match self.set_configuration(value as i32, dev) {
                0 => Ok(Vec::new()),
                e => Err(e),
            };
        }
        if rt == 0x01 && req == 11 {
            return match self.set_interface(index as u8, value as u8, dev) {
                0 => Ok(Vec::new()),
                e => Err(e),
            };
        }
        match rt & 0x1F {
            1 => {
                let r = self.claim(index as u8, dev);
                if r != 0 {
                    return Err(r);
                }
            }
            2 => {
                let Some((iface, _)) = self.iface_of_ep(index as u8) else { return Err(ENOENT) };
                let r = self.claim(iface, dev);
                if r != 0 {
                    return Err(r);
                }
            }
            _ => {}
        }
        dev.control(setup, out, timeout_ms)
    }

    /// `USBDEVFS_SUBMITURB` of the `struct usbdevfs_urb` at `uptr` (its first [`URB_SIZE`]
    /// bytes `raw`).
    pub fn submit(&mut self, mem: &dyn UserMem, dev: &dyn Dev, uptr: u64, raw: &[u8]) -> i64 {
        if raw.len() < URB_SIZE {
            return EFAULT;
        }
        if self.gone {
            return ENODEV;
        }
        let (kind, ep) = (raw[0], raw[1]);
        let flags = le32(raw, 8);
        let buffer = le64(raw, 16);
        let len = le32(raw, 24) as i32;
        if len < 0 || len as usize > URB_MAX {
            return EINVAL;
        }
        let len = len as usize;
        if self.urbs.len() >= URBS_MAX {
            return ENOMEM;
        }
        if self.urbs.iter().any(|u| u.uptr == uptr && !u.sync) {
            return EINVAL;
        }
        let mut u = Urb { uptr, kind, ep, flags, buffer, len, iso: Vec::new(), pieces: Vec::new(), done: false, status: 0, actual: 0, seq: 0, data: Vec::new(), iso_res: Vec::new(), discarded: false, sync: false };
        if kind == URB_TYPE_CONTROL {
            if ep & 0x7F != 0 || len < 8 {
                return EINVAL;
            }
            let s = match mem.read(buffer, 8) {
                Ok(s) => s,
                Err(e) => return e,
            };
            let mut setup = [0u8; 8];
            setup.copy_from_slice(&s);
            let wlen = u16::from_le_bytes([setup[6], setup[7]]) as usize;
            if wlen + 8 > len || wlen > 4096 {
                return EINVAL;
            }
            let input = setup[0] & 0x80 != 0;
            let out = if !input && wlen > 0 {
                match mem.read(buffer + 8, wlen) {
                    Ok(d) => d,
                    Err(e) => return e,
                }
            } else {
                Vec::new()
            };
            match self.control(setup, &out, 5000, dev) {
                Ok(d) => {
                    if input {
                        u.actual = d.len().min(wlen);
                        u.data = d;
                        u.data.truncate(u.actual);
                    } else {
                        u.actual = wlen;
                    }
                }
                Err(e) if e == EPERM || e == EBUSY || e == ENOENT || e == ENODEV => return e,
                Err(e) => u.status = e,
            }
            self.seq += 1;
            u.done = true;
            u.seq = self.seq;
            self.urbs.push_back(u);
            return 0;
        }
        let Some((iface, desc)) = self.iface_of_ep(ep) else { return ENOENT };
        // the URB's type against the endpoint's (a bulk URB on an interrupt endpoint is
        // taken as interrupt, as Linux does)
        let dkind = match (kind, desc.kind) {
            (URB_TYPE_ISO, 1) => 1u8,
            (URB_TYPE_BULK, 2) => 2,
            (URB_TYPE_BULK | URB_TYPE_INTERRUPT, 3) => 3,
            (URB_TYPE_INTERRUPT, 2) => 2,
            _ => return EINVAL,
        };
        if !self.claimed.iter().any(|c| c.0 == iface) {
            let r = self.claim(iface, dev);
            if r != 0 {
                return r;
            }
        }
        let is_in = ep & 0x80 != 0;
        if dkind == 1 {
            let n = le32(raw, 36) as usize;
            if n == 0 || n > ISO_MAX {
                return EINVAL;
            }
            let d = match mem.read(uptr + URB_SIZE as u64, n * ISO_DESC) {
                Ok(d) => d,
                Err(e) => return e,
            };
            u.iso = d.chunks_exact(ISO_DESC).map(|c| le32(c, 0)).collect();
            let total: u64 = u.iso.iter().map(|&l| l as u64).sum();
            if total > len as u64 || u.iso.iter().any(|&l| l as usize > USBDEV_XFER_MAX) {
                return EINVAL;
            }
            // (review 1, U1: a packet longer than the endpoint's interval payload is
            // `EMSGSIZE` at once, as Linux's; usb-driver refuses it too)
            let x = isoch::ep_extra(&self.info.conf, iface, self.alt_of(iface), ep);
            let esit = isoch::ep_context(self.info.speed as u32, 1, ep, desc.interval, &x).esit;
            if u.iso.iter().any(|&l| !isoch::iso_packet_fits(l, esit)) {
                return isoch::EMSGSIZE;
            }
        }
        // (review 1, U2: the budget before the data is copied in)
        // (review round 2: reserved at once, so two files cannot both pass the check; the
        // push's `recharge` then counts the URB itself in place of the reservation)
        if !reserve(len) {
            return ENOMEM;
        }
        self.charged += len;
        let data = if !is_in && len > 0 {
            match mem.read(buffer, len) {
                Ok(d) => d,
                Err(e) => {
                    self.recharge();
                    return e;
                }
            }
        } else {
            Vec::new()
        };
        u.pieces = split(&u.iso, len, dkind == 1);
        for p in u.pieces.iter_mut() {
            p.tag = dev.new_tag();
            if !is_in {
                p.data = data[p.off..p.off + p.len].to_vec();
            }
        }
        u.kind = if dkind == 1 { URB_TYPE_ISO } else if dkind == 3 { URB_TYPE_INTERRUPT } else { URB_TYPE_BULK };
        self.urbs.push_back(u);
        self.recharge();
        self.progress(dev);
        0
    }

    /// Moves the pending URBs on: pieces queued on the driver (in order per endpoint),
    /// finished pieces taken, URBs finished.
    pub fn progress(&mut self, dev: &dyn Dev) {
        if self.gone {
            return;
        }
        let mut blocked: Vec<u8> = Vec::new();
        for i in 0..self.urbs.len() {
            if self.urbs[i].done {
                continue;
            }
            let ep = self.urbs[i].ep;
            let dkind = match self.urbs[i].kind {
                URB_TYPE_ISO => 1u8,
                URB_TYPE_INTERRUPT => 3,
                _ => 2,
            };
            let zero_last = self.urbs[i].flags & URB_ZERO_PACKET != 0;
            let npieces = self.urbs[i].pieces.len();
            // queue what is not queued yet
            for k in 0..npieces {
                if blocked.contains(&ep) {
                    break;
                }
                let u = &mut self.urbs[i];
                let p = &u.pieces[k];
                if p.sent || p.dropped {
                    continue;
                }
                let pk = &u.iso[p.pk0..p.pk0 + p.npk];
                let r = dev.submit(ep, dkind, zero_last && k + 1 == npieces, p.tag, pk, &p.data, p.len);
                if r == 0 {
                    let p = &mut u.pieces[k];
                    p.sent = true;
                    p.data = Vec::new();
                } else if r == EAGAIN {
                    blocked.push(ep);
                } else {
                    if r == ENODEV {
                        self.disconnect();
                        return;
                    }
                    // the rest is not sent; the URB ends once what was sent came back
                    if u.status == 0 {
                        u.status = r;
                    }
                    for p in u.pieces[k..].iter_mut() {
                        p.dropped = true;
                    }
                    self.cancel_sent(i, dev);
                    break;
                }
            }
            // take finished pieces
            let u = &mut self.urbs[i];
            for p in u.pieces.iter_mut() {
                if p.sent && p.done.is_none() {
                    p.done = dev.take_done(p.tag);
                }
            }
            // (a later URB of the endpoint never jumps ahead of this one's unsent pieces)
            if self.urbs[i].pieces.iter().any(|p| !p.sent && !p.dropped) {
                if !blocked.contains(&ep) {
                    blocked.push(ep);
                }
            }
            self.evaluate(i, dev);
        }
    }

    /// Cancels URB `i`'s pieces in flight.
    fn cancel_sent(&mut self, i: usize, dev: &dyn Dev) {
        for p in self.urbs[i].pieces.iter_mut() {
            if p.sent && p.done.is_none() && !p.cancelled {
                p.cancelled = true;
                dev.cancel(p.tag);
            }
        }
    }

    /// Finishes URB `i` if its pieces allow.
    fn evaluate(&mut self, i: usize, dev: &dyn Dev) {
        let u = &self.urbs[i];
        if u.done {
            return;
        }
        let is_in = u.ep & 0x80 != 0;
        if u.kind == URB_TYPE_ISO {
            if u.pieces.iter().all(|p| p.done.is_some() || p.dropped) {
                let mut res = Vec::with_capacity(u.iso.len());
                for p in &u.pieces {
                    for j in 0..p.npk {
                        let r = p.done.as_ref().and_then(|d| d.packets.get(j).copied()).unwrap_or((0, ECONNRESET as i32));
                        res.push(r);
                    }
                }
                let actual = res.iter().map(|r| r.0 as usize).sum();
                let st = if u.discarded { ECONNRESET } else { u.status };
                let u = &mut self.urbs[i];
                u.iso_res = res;
                u.actual = actual;
                self.finish(i, st);
            }
            return;
        }
        // bulk / interrupt: in order, until a short or failed piece
        let mut actual = 0usize;
        let mut status = u.status;
        let mut ended = false;
        for p in &u.pieces {
            if p.dropped {
                continue;
            }
            let Some(d) = p.done.as_ref() else {
                if ended {
                    continue;
                }
                return; // (still in flight)
            };
            if ended {
                continue;
            }
            actual += (d.actual as usize).min(p.len);
            if d.status != 0 {
                if status == 0 {
                    status = d.status as i64;
                }
                ended = true;
            } else if is_in && (d.actual as usize) < p.len {
                if u.flags & URB_SHORT_NOT_OK != 0 && status == 0 {
                    status = -121; // EREMOTEIO
                }
                ended = true;
            }
        }
        if ended && u.pieces.iter().any(|p| p.sent && p.done.is_none()) {
            // a short or failed piece: the later ones are cancelled and the URB ends when
            // they are back
            let want: Vec<usize> = (0..u.pieces.len()).filter(|&k| u.pieces[k].sent && u.pieces[k].done.is_none()).collect();
            let u = &mut self.urbs[i];
            for k in want {
                if !u.pieces[k].cancelled {
                    u.pieces[k].cancelled = true;
                    dev.cancel(u.pieces[k].tag);
                }
            }
            for p in u.pieces.iter_mut() {
                if !p.sent {
                    p.dropped = true;
                }
            }
            return;
        }
        if ended || u.pieces.iter().all(|p| p.done.is_some() || p.dropped) {
            if u.discarded && status == 0 {
                status = ECONNRESET;
            }
            let u = &mut self.urbs[i];
            for p in u.pieces.iter_mut() {
                if !p.sent {
                    p.dropped = true;
                }
            }
            u.actual = actual;
            self.finish(i, status);
        }
    }

    /// `USBDEVFS_REAPURB[NDELAY]`: the first finished URB is written back (status, actual
    /// length, error count, packets, IN data) and its address stored at `arg`.
    pub fn reap(&mut self, mem: &dyn UserMem, dev: &dyn Dev, arg: u64, nodelay: bool) -> Outcome {
        self.progress(dev);
        let Some(i) = self.urbs.iter().enumerate().filter(|(_, u)| u.done && !u.sync).min_by_key(|(_, u)| u.seq).map(|(i, _)| i) else {
            if self.gone {
                return Outcome::Ret(ENODEV);
            }
            return if nodelay { Outcome::Ret(EAGAIN) } else { Outcome::Block };
        };
        match self.write_back(mem, i) {
            Ok(()) => {}
            Err(e) => return Outcome::Ret(e),
        }
        if let Err(e) = mem.write(arg, &self.urbs[i].uptr.to_le_bytes()) {
            return Outcome::Ret(e);
        }
        self.urbs.remove(i);
        self.recharge();
        Outcome::Ret(0)
    }

    /// Writes URB `i`'s results into the program's URB and buffer.
    fn write_back(&self, mem: &dyn UserMem, i: usize) -> Result<(), i64> {
        let u = &self.urbs[i];
        let is_in = u.ep & 0x80 != 0;
        if u.kind == URB_TYPE_CONTROL {
            if !u.data.is_empty() {
                mem.write(u.buffer + 8, &u.data[..u.data.len().min(u.len - 8)])?;
            }
        } else if is_in {
            for p in &u.pieces {
                if let Some(d) = p.done.as_ref() {
                    let n = if u.kind == URB_TYPE_ISO { d.data.len().min(p.len) } else { (d.actual as usize).min(d.data.len()).min(p.len) };
                    if n > 0 {
                        mem.write(u.buffer + p.off as u64, &d.data[..n])?;
                    }
                }
            }
        }
        mem.write(u.uptr + URB_STATUS, &(u.status as i32).to_le_bytes())?;
        mem.write(u.uptr + URB_ACTUAL, &(u.actual as i32).to_le_bytes())?;
        if u.kind == URB_TYPE_ISO {
            let errors = u.iso_res.iter().filter(|r| r.1 != 0).count() as i32;
            mem.write(u.uptr + URB_START_FRAME, &0i32.to_le_bytes())?;
            mem.write(u.uptr + URB_ERRORS, &errors.to_le_bytes())?;
            let mut d = Vec::with_capacity(u.iso.len() * ISO_DESC);
            for (k, &l) in u.iso.iter().enumerate() {
                let (a, st) = u.iso_res.get(k).copied().unwrap_or((0, ECONNRESET as i32));
                d.extend_from_slice(&l.to_le_bytes());
                d.extend_from_slice(&a.to_le_bytes());
                // (the packet's status as Linux stores it: 0 or a negative errno)
                d.extend_from_slice(&st.to_le_bytes());
            }
            mem.write(u.uptr + URB_SIZE as u64, &d)?;
        } else {
            mem.write(u.uptr + URB_ERRORS, &0i32.to_le_bytes())?;
        }
        Ok(())
    }

    /// `USBDEVFS_DISCARDURB` of the URB at `uptr`: its pieces in flight are cancelled and it
    /// ends with `ECONNRESET` once they are back (reaped then); `EINVAL` when no such URB
    /// waits.
    pub fn discard(&mut self, dev: &dyn Dev, uptr: u64) -> i64 {
        let Some(i) = self.urbs.iter().position(|u| u.uptr == uptr && !u.sync) else { return EINVAL };
        if self.urbs[i].done {
            return EINVAL;
        }
        self.urbs[i].discarded = true;
        if self.urbs[i].status == 0 {
            self.urbs[i].status = ECONNRESET;
        }
        for p in self.urbs[i].pieces.iter_mut() {
            if !p.sent {
                p.dropped = true;
            }
        }
        self.cancel_sent(i, dev);
        self.evaluate(i, dev);
        if !self.urbs[i].done && self.urbs[i].pieces.iter().all(|p| p.dropped || p.done.is_some()) {
            self.finish(i, ECONNRESET);
        }
        0
    }

    /// A synchronous transfer's URB (`USBDEVFS_BULK`): submitted with address 0; [`Self::sync_result`]
    /// reads it back.
    /// (`thread`: the calling thread; review 1, U11: one synchronous transfer per thread, as
    /// Linux, not per file: a thread blocked in a BULK IN no longer makes another thread's
    /// BULK OUT on the same file `EBUSY`.)
    pub fn sync_submit(&mut self, mem: &dyn UserMem, dev: &dyn Dev, thread: u64, ep: u8, len: usize, data: u64) -> i64 {
        let mut raw = [0u8; URB_SIZE];
        raw[0] = URB_TYPE_BULK;
        raw[1] = ep;
        raw[16..24].copy_from_slice(&data.to_le_bytes());
        raw[24..28].copy_from_slice(&(len as i32).to_le_bytes());
        if self.urbs.iter().any(|u| u.sync && u.uptr == thread) {
            return EBUSY;
        }
        let n = self.urbs.len();
        let r = self.submit(mem, dev, u64::MAX, &raw);
        if r == 0 && self.urbs.len() > n {
            // (the new one is the last pushed)
            if let Some(i) = self.urbs.iter().rposition(|u| u.uptr == u64::MAX && !u.sync) {
                self.urbs[i].uptr = thread;
                self.urbs[i].sync = true;
            }
        }
        r
    }

    /// The synchronous transfer: `Some(bytes or errno)` once done (IN data written), `None`
    /// while in flight. `cancel`: its time ran out (cancelled; `ETIMEDOUT` once back).
    pub fn sync_result(&mut self, mem: &dyn UserMem, dev: &dyn Dev, thread: u64, cancel: bool) -> Option<i64> {
        self.progress(dev);
        let i = self.urbs.iter().position(|u| u.sync && u.uptr == thread)?;
        if cancel && !self.urbs[i].done && !self.urbs[i].discarded {
            self.urbs[i].discarded = true;
            self.urbs[i].status = ETIMEDOUT;
            for p in self.urbs[i].pieces.iter_mut() {
                if !p.sent {
                    p.dropped = true;
                }
            }
            self.cancel_sent(i, dev);
            self.evaluate(i, dev);
        }
        if !self.urbs[i].done {
            if self.gone {
                self.urbs.remove(i);
                self.recharge();
                return Some(ENODEV);
            }
            return None;
        }
        let u = self.urbs.remove(i)?;
        self.recharge();
        if u.ep & 0x80 != 0 {
            for p in &u.pieces {
                if let Some(d) = p.done.as_ref() {
                    let n = (d.actual as usize).min(d.data.len()).min(p.len);
                    if n > 0 && mem.write(u.buffer + p.off as u64, &d.data[..n]).is_err() {
                        return Some(EFAULT);
                    }
                }
            }
        }
        Some(if u.discarded && u.status == ETIMEDOUT { ETIMEDOUT } else if u.status != 0 { u.status } else { u.actual as i64 })
    }

    /// The file's last close (also a killed program's): its transfers are cancelled with the
    /// claims (usb-driver drops an interface's transfers with it).
    pub fn close(&mut self, dev: &dyn Dev) {
        for i in 0..self.urbs.len() {
            if !self.urbs[i].done {
                self.cancel_sent(i, dev);
            }
        }
        self.urbs.clear();
        self.recharge();
        let claimed = core::mem::take(&mut self.claimed);
        if !self.gone {
            for (iface, _) in claimed {
                dev.release(iface);
            }
        }
    }

    /// The tags of this file's pieces still in flight (the glue drops their late results).
    pub fn tags_in_flight(&self) -> Vec<u32> {
        self.urbs.iter().flat_map(|u| u.pieces.iter().filter(|p| p.sent && !p.dropped && p.done.is_none()).map(|p| p.tag)).collect()
    }
}

/// A URB's pieces: bulk and interrupt at most [`USBDEV_XFER_MAX`] bytes each; isochronous at
/// most [`USBDEV_ISO_PACKETS`] packets and [`USBDEV_XFER_MAX`] bytes each.
fn split(iso: &[u32], len: usize, is_iso: bool) -> Vec<Piece> {
    let mut v = Vec::new();
    let blank = |off: usize, len: usize, pk0: usize, npk: usize| Piece { tag: 0, off, len, pk0, npk, data: Vec::new(), sent: false, dropped: false, cancelled: false, done: None };
    if !is_iso {
        if len == 0 {
            v.push(blank(0, 0, 0, 0));
        }
        let mut off = 0;
        while off < len {
            let n = (len - off).min(USBDEV_XFER_MAX);
            v.push(blank(off, n, 0, 0));
            off += n;
        }
        return v;
    }
    let (mut k, mut off) = (0usize, 0usize);
    while k < iso.len() {
        let (mut n, mut bytes) = (0usize, 0usize);
        while k + n < iso.len() && n < USBDEV_ISO_PACKETS && bytes + iso[k + n] as usize <= USBDEV_XFER_MAX {
            bytes += iso[k + n] as usize;
            n += 1;
        }
        let n = n.max(1);
        v.push(blank(off, bytes, k, n));
        off += bytes;
        k += n;
    }
    v
}

/// `USBDEVFS_CONNECTINFO`'s answer: device number, slow (low speed).
pub fn connectinfo(devnum: u32, speed: u8) -> [u8; 8] {
    super::usbfs::connectinfo(devnum, speed)
}

/// The `driver` name `USBDEVFS_GETDRIVER` reports for an interface held by client `owner`
/// (an endpoint), or by usb-driver itself (`internal`, with the interface's class).
pub fn driver_name(owner: u32, internal: bool, class: u8) -> &'static str {
    use crate::ipc::protocol::*;
    if internal {
        return match class {
            3 => "usbhid",
            8 => "usb-storage",
            9 => "hub",
            _ => "usb",
        };
    }
    match owner {
        ENDPOINT_USBFS => "usbfs",
        ENDPOINT_USB_NET => "cdc_ether",
        ENDPOINT_WIFI => "rtw88_8821cu",
        ENDPOINT_BT => "btusb",
        ENDPOINT_USB_LP => "usblp",
        ENDPOINT_LX_SOUND => "snd-usb-audio",
        ENDPOINT_LX_VIDEO => "uvcvideo", // w30-u
        _ => "hydra",
    }
}
// w28-s end
