// w26-d begin (the whole file)
#![allow(missing_docs)] // (the Linux constants and ioctl numbers speak for themselves)
//! # usbfs for USB printers: the URB machine (pure)
//!
//! libusb, and through it CUPS' `usb` backend, drives a USB device through its
//! `/dev/bus/usb/BBB/DDD` file: `USBDEVFS_CLAIMINTERFACE`, then transfers submitted as URBs
//! (`USBDEVFS_SUBMITURB`), finished ones collected with `USBDEVFS_REAPURBNDELAY` once
//! `poll` says `POLLOUT`, cancelled with `USBDEVFS_DISCARDURB` when its timer runs out.
//! Hydra offers this for printers only: the transfers go to the printer class driver
//! (`userland/drivers/usb-printer`, [`LpDriver`]), which owns the printer's interface.
//!
//! This file is the part without system calls (`usblp.rs` is the glue): the URB records,
//! their queue per open file, and the ioctls' rules. It talks to user memory through
//! [`UserMem`] and to the driver through [`LpDriver`], so `tests/host-w26-d` drives it with
//! libusb's sequences against fakes.
//!
//! How each transfer runs:
//! - control: sent at once (the driver filters what a printer's user may send); done at
//!   submit, reaped later;
//! - bulk OUT: the data is handed to the driver's queue (as much as it takes; the rest at
//!   later polls); done when the driver's count of written bytes passes the URB's end;
//! - bulk IN: done when the printer sent something (the driver keeps it);
//! - interrupt and isochronous: refused (`EINVAL`): printers have none.

use alloc::collections::VecDeque;
use alloc::vec::Vec;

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

// The ioctls (x86_64 numbers; `linux/usbdevice_fs.h`)
pub const USBDEVFS_CONTROL: u64 = 0xC018_5500;
pub const USBDEVFS_BULK: u64 = 0xC018_5502;
pub const USBDEVFS_RESETEP: u64 = 0x8004_5503;
pub const USBDEVFS_SETINTERFACE: u64 = 0x8008_5504;
pub const USBDEVFS_SETCONFIGURATION: u64 = 0x8004_5505;
pub const USBDEVFS_GETDRIVER: u64 = 0x4104_5508;
pub const USBDEVFS_SUBMITURB: u64 = 0x8038_550A;
pub const USBDEVFS_DISCARDURB: u64 = 0x0000_550B;
pub const USBDEVFS_REAPURB: u64 = 0x4008_550C;
pub const USBDEVFS_REAPURBNDELAY: u64 = 0x4008_550D;
pub const USBDEVFS_DISCSIGNAL: u64 = 0x8010_550E;
pub const USBDEVFS_CLAIMINTERFACE: u64 = 0x8004_550F;
pub const USBDEVFS_RELEASEINTERFACE: u64 = 0x8004_5510;
pub const USBDEVFS_CONNECTINFO: u64 = 0x4008_5511;
pub const USBDEVFS_IOCTL: u64 = 0xC010_5512;
pub const USBDEVFS_RESET: u64 = 0x0000_5514;
pub const USBDEVFS_CLEAR_HALT: u64 = 0x8004_5515;
pub const USBDEVFS_DISCONNECT: u64 = 0x0000_5516;
pub const USBDEVFS_CONNECT: u64 = 0x0000_5517;
pub const USBDEVFS_GET_CAPABILITIES: u64 = 0x8004_551A;
pub const USBDEVFS_DISCONNECT_CLAIM: u64 = 0x8108_551B;
pub const USBDEVFS_DROP_PRIVILEGES: u64 = 0x4004_551E;
pub const USBDEVFS_GET_SPEED: u64 = 0x0000_551F;

/// `USBDEVFS_GET_CAPABILITIES` bits we report: zero-length packets, bulk continuation,
/// no packet size limit (the driver splits), and dropping privileges.
pub const USBDEVFS_CAP_ZERO_PACKET: u32 = 0x01;
pub const USBDEVFS_CAP_BULK_CONTINUATION: u32 = 0x02;
pub const USBDEVFS_CAP_NO_PACKET_SIZE_LIM: u32 = 0x04;
pub const USBDEVFS_CAP_REAP_AFTER_DISCONNECT: u32 = 0x10;
pub const USBDEVFS_CAP_DROP_PRIVILEGES: u32 = 0x40;
pub const CAPS: u32 = USBDEVFS_CAP_ZERO_PACKET | USBDEVFS_CAP_BULK_CONTINUATION | USBDEVFS_CAP_NO_PACKET_SIZE_LIM | USBDEVFS_CAP_REAP_AFTER_DISCONNECT | USBDEVFS_CAP_DROP_PRIVILEGES;

/// URB types.
pub const URB_TYPE_ISO: u8 = 0;
pub const URB_TYPE_INTERRUPT: u8 = 1;
pub const URB_TYPE_CONTROL: u8 = 2;
pub const URB_TYPE_BULK: u8 = 3;
/// `struct usbdevfs_urb` (without iso frames) and the offsets we use.
pub const URB_SIZE: usize = 56;
const URB_STATUS: usize = 4;
const URB_ACTUAL: usize = 28;
const URB_ERRORS: usize = 40;
/// Largest transfer one URB may move (as Linux's default `usbfs_memory_mb` share).
pub const URB_MAX: usize = 1 << 20;
/// URBs one open file may have in flight.
pub const URBS_MAX: usize = 64;

/// User memory of the calling process.
pub trait UserMem {
    fn read(&self, addr: u64, len: usize) -> Result<Vec<u8>, i64>;
    fn write(&self, addr: u64, data: &[u8]) -> Result<(), i64>;
}

/// The printer driver (`MSG_USBLP_*`), for one printer.
pub trait LpDriver {
    /// Hands print data over: `(bytes taken, written, queued)`.
    fn write(&self, data: &[u8]) -> Result<(usize, u64, u64), i64>;
    /// `(written, queued, bytes to read)`.
    fn state(&self) -> Result<(u64, u64, usize), i64>;
    fn read(&self, cap: usize) -> Result<Vec<u8>, i64>;
    /// A control transfer: IN data, or for OUT the bytes sent as `len` zeros' count.
    fn control(&self, setup: [u8; 8], out: &[u8], timeout_ms: u32) -> Result<Vec<u8>, i64>;
    fn flush(&self) -> Result<usize, i64>;
}

/// Who holds each printer: one open file at a time (Linux: one usbfs claim of an interface;
/// usblp's open is exclusive), so two programs' bytes never interleave. The glue keeps one
/// [`Owners`] table behind a lock; tests keep theirs in a cell.
pub trait Claims {
    /// Takes `printer` for `who` (`true` also when `who` holds it already).
    fn take(&self, printer: u32, who: u64) -> bool;
    /// Gives `printer` back, if `who` holds it.
    fn free(&self, printer: u32, who: u64);
}

/// The printers' holders.
#[derive(Default, Debug)]
pub struct Owners {
    held: Vec<(u32, u64)>,
}

impl Owners {
    pub const fn new() -> Self {
        Owners { held: Vec::new() }
    }
    pub fn take(&mut self, printer: u32, who: u64) -> bool {
        match self.held.iter().find(|h| h.0 == printer) {
            Some(h) => h.1 == who,
            None => {
                self.held.push((printer, who));
                true
            }
        }
    }
    pub fn free(&mut self, printer: u32, who: u64) {
        self.held.retain(|h| !(h.0 == printer && h.1 == who));
    }
    pub fn holder(&self, printer: u32) -> Option<u64> {
        self.held.iter().find(|h| h.0 == printer).map(|h| h.1)
    }
}

static NEXT_OWNER: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(1);

/// A new holder's token (one per open file).
pub fn new_owner() -> u64 {
    NEXT_OWNER.fetch_add(1, core::sync::atomic::Ordering::Relaxed)
}

/// The printer behind a usbfs file (from the driver's list).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub struct PrinterPort {
    pub id: u32,
    pub config_value: u8,
    pub iface: u8,
    pub alt: u8,
    pub ep_out: u8,
    pub ep_in: u8,
    /// USB speed in usb-driver's terms (1 full, 2 low, 3 high, 4+ super).
    pub speed: u8,
}

/// What a transfer still waits for.
#[derive(Clone, Debug, PartialEq, Eq)]
enum Wait {
    /// OUT data not yet taken by the driver.
    Push(Vec<u8>),
    /// All taken: done when `written` reaches this.
    Written(u64),
    /// An IN transfer: done when data came.
    Data,
    Done,
}

/// One submitted URB.
#[derive(Clone, Debug)]
struct Urb {
    /// Its address in the program (what reaping returns).
    uptr: u64,
    kind: u8,
    ep: u8,
    buffer: u64,
    len: usize,
    wait: Wait,
    status: i64,
    actual: usize,
    /// IN data to copy into the buffer when reaped (after the setup packet for control).
    data: Vec<u8>,
}

/// The usbfs state of one open printer file.
pub struct Usbfs {
    pub port: PrinterPort,
    pub claimed: bool,
    /// This file's token in [`Claims`].
    pub who: u64,
    /// A synchronous `USBDEVFS_BULK` handed OUT data to the driver (no URB records it): the
    /// last close flushes then too (review 2: a program killed inside the call).
    pub bulk_dirty: bool,
    /// The program asked to drop the right to claim (`USBDEVFS_DROP_PRIVILEGES`): only the
    /// interfaces in this mask may be claimed.
    pub allowed_mask: u32,
    urbs: VecDeque<Urb>,
    /// The printer went: every pending URB fails with `ENODEV`, new ones are refused.
    pub gone: bool,
}

/// What one `ioctl` does to the queue, for the glue: nothing more, or a blocking wait the
/// glue does (REAPURB).
pub enum Outcome {
    Ret(i64),
    /// `USBDEVFS_REAPURB` with nothing done yet: the glue waits and asks again.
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

impl Usbfs {
    pub fn new(port: PrinterPort) -> Self {
        Usbfs { port, claimed: false, who: new_owner(), bulk_dirty: false, allowed_mask: u32::MAX, urbs: VecDeque::new(), gone: false }
    }

    /// URBs waiting (for tests and logs).
    pub fn pending(&self) -> usize {
        self.urbs.iter().filter(|u| u.wait != Wait::Done).count()
    }

    /// Whether a finished URB waits to be reaped (`POLLOUT`).
    pub fn reapable(&self) -> bool {
        self.urbs.iter().any(|u| u.wait == Wait::Done)
    }

    /// `poll` bits: `POLLOUT | POLLWRNORM` when a URB can be reaped, `POLLERR | POLLHUP`
    /// once the printer went.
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

    /// The printer went (unplugged, its driver ended).
    pub fn disconnect(&mut self) {
        self.gone = true;
        for u in self.urbs.iter_mut() {
            if u.wait != Wait::Done {
                u.wait = Wait::Done;
                u.status = ENODEV;
            }
        }
    }

    fn our_ep(&self, ep: u8) -> bool {
        ep == self.port.ep_out || (self.port.ep_in != 0 && ep == self.port.ep_in)
    }

    /// `USBDEVFS_SUBMITURB` of the `struct usbdevfs_urb` at `uptr` (its bytes `raw`).
    pub fn submit(&mut self, mem: &dyn UserMem, drv: &dyn LpDriver, claims: &dyn Claims, uptr: u64, raw: &[u8]) -> i64 {
        if raw.len() < URB_SIZE {
            return EFAULT;
        }
        if self.gone {
            return ENODEV;
        }
        let (kind, ep) = (raw[0], raw[1]);
        let buffer = le64(raw, 16);
        let len = le32(raw, 24) as i32;
        if len < 0 || len as usize > URB_MAX {
            return EINVAL;
        }
        let len = len as usize;
        if self.urbs.len() >= URBS_MAX {
            return ENOMEM;
        }
        if self.urbs.iter().any(|u| u.uptr == uptr) {
            return EINVAL;
        }
        let mut u = Urb { uptr, kind, ep, buffer, len, wait: Wait::Done, status: 0, actual: 0, data: Vec::new() };
        match kind {
            URB_TYPE_CONTROL => {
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
                if wlen + 8 > len {
                    return EINVAL;
                }
                // usbfs does SET_CONFIGURATION / SET_INTERFACE itself; libusb never sends them
                // as URBs: refused
                let input = setup[0] & 0x80 != 0;
                let out = if !input && wlen > 0 {
                    match mem.read(buffer + 8, wlen) {
                        Ok(d) => d,
                        Err(e) => return e,
                    }
                } else {
                    Vec::new()
                };
                match drv.control(setup, &out, 5000) {
                    Ok(d) => {
                        if input {
                            u.actual = d.len().min(wlen);
                            u.data = d;
                            u.data.truncate(u.actual);
                        } else {
                            u.actual = wlen;
                        }
                    }
                    Err(EPERM) => return EPERM,
                    Err(e) => u.status = e,
                }
            }
            URB_TYPE_BULK => {
                // (the endpoint first: a bad one leaves no claim behind)
                if !self.our_ep(ep) {
                    return ENOENT;
                }
                if !self.claimed {
                    // (Linux claims the interface of an endpoint used without a claim; a
                    // printer's is claimed once by this file)
                    let r = self.claim(self.port.iface, claims);
                    if r != 0 {
                        return r;
                    }
                }
                if ep & 0x80 != 0 {
                    u.wait = Wait::Data;
                } else {
                    let data = if len > 0 {
                        match mem.read(buffer, len) {
                            Ok(d) => d,
                            Err(e) => return e,
                        }
                    } else {
                        Vec::new()
                    };
                    u.wait = if data.is_empty() {
                        // (a zero-length packet: done as soon as what came before is)
                        match drv.state() {
                            Ok((_, q, _)) => Wait::Written(q),
                            Err(e) => {
                                u.status = e;
                                Wait::Done
                            }
                        }
                    } else {
                        Wait::Push(data)
                    };
                }
            }
            _ => return EINVAL,
        }
        self.urbs.push_back(u);
        self.progress(drv);
        0
    }

    /// Moves the pending URBs on: OUT data handed over, OUT ends reached, IN data taken.
    pub fn progress(&mut self, drv: &dyn LpDriver) {
        if self.gone {
            return;
        }
        let mut state: Option<(u64, u64, usize)> = None;
        let mut out_blocked = false;
        for i in 0..self.urbs.len() {
            let u = &mut self.urbs[i];
            match &mut u.wait {
                Wait::Push(rest) => {
                    if out_blocked {
                        continue;
                    }
                    match drv.write(rest) {
                        Ok((k, w, q)) => {
                            state = Some((w, q, state.map_or(0, |s| s.2)));
                            rest.drain(..k.min(rest.len()));
                            if rest.is_empty() {
                                u.wait = Wait::Written(q);
                            } else {
                                out_blocked = true; // (later URBs wait their turn)
                            }
                        }
                        Err(e) => {
                            u.status = e;
                            u.wait = Wait::Done;
                            if e == ENODEV {
                                self.disconnect();
                                return;
                            }
                        }
                    }
                }
                Wait::Data => {
                    let avail = match state {
                        Some(s) => s.2,
                        None => match drv.state() {
                            Ok(s) => {
                                state = Some(s);
                                s.2
                            }
                            Err(e) => {
                                if e == ENODEV {
                                    self.disconnect();
                                    return;
                                }
                                0
                            }
                        },
                    };
                    if avail > 0 && u.len > 0 {
                        if let Ok(d) = drv.read(u.len) {
                            if !d.is_empty() {
                                u.actual = d.len();
                                u.data = d;
                                u.wait = Wait::Done;
                                state = None;
                            }
                        }
                    } else if u.len == 0 {
                        u.wait = Wait::Done;
                    }
                }
                _ => {}
            }
        }
        // OUT ends: from the driver's written count
        if self.urbs.iter().any(|u| matches!(u.wait, Wait::Written(_))) {
            let written = match state {
                Some(s) => Some(s.0),
                None => match drv.state() {
                    Ok(s) => Some(s.0),
                    Err(ENODEV) => {
                        self.disconnect();
                        return;
                    }
                    Err(_) => None,
                },
            };
            if let Some(w) = written {
                for u in self.urbs.iter_mut() {
                    if let Wait::Written(end) = u.wait {
                        if w >= end {
                            u.actual = u.len;
                            u.wait = Wait::Done;
                        }
                    }
                }
            }
        }
    }

    /// `USBDEVFS_REAPURB(NDELAY)`: the first finished URB is written back (status, actual
    /// length, IN data) and its address stored at `arg`. `EAGAIN` with none (NDELAY), or
    /// [`Outcome::Block`]; `ENODEV` once the printer went and nothing is left.
    pub fn reap(&mut self, mem: &dyn UserMem, drv: &dyn LpDriver, arg: u64, nodelay: bool) -> Outcome {
        self.progress(drv);
        let Some(i) = self.urbs.iter().position(|u| u.wait == Wait::Done) else {
            if self.gone {
                return Outcome::Ret(ENODEV);
            }
            return if nodelay { Outcome::Ret(EAGAIN) } else { Outcome::Block };
        };
        // (written back first: a fault leaves the URB to be reaped again)
        let u = &self.urbs[i];
        if !u.data.is_empty() {
            let at = if u.kind == URB_TYPE_CONTROL { u.buffer + 8 } else { u.buffer };
            let n = u.data.len().min(u.len.saturating_sub(if u.kind == URB_TYPE_CONTROL { 8 } else { 0 }));
            if let Err(e) = mem.write(at, &u.data[..n]) {
                return Outcome::Ret(e);
            }
        }
        let mut st = [0u8; 4];
        st.copy_from_slice(&(u.status as i32).to_le_bytes());
        if let Err(e) = mem.write(u.uptr + URB_STATUS as u64, &st) {
            return Outcome::Ret(e);
        }
        if let Err(e) = mem.write(u.uptr + URB_ACTUAL as u64, &(u.actual as i32).to_le_bytes()) {
            return Outcome::Ret(e);
        }
        let _ = mem.write(u.uptr + URB_ERRORS as u64, &0i32.to_le_bytes());
        if let Err(e) = mem.write(arg, &u.uptr.to_le_bytes()) {
            return Outcome::Ret(e);
        }
        self.urbs.remove(i);
        Outcome::Ret(0)
    }

    /// `USBDEVFS_DISCARDURB` of the URB at `uptr`: it ends with `ECONNRESET` (what came of it
    /// so far stays counted); OUT data the driver has not sent yet is dropped when this was
    /// the last OUT URB. `EINVAL` when no such URB waits.
    pub fn discard(&mut self, drv: &dyn LpDriver, uptr: u64) -> i64 {
        let Some(i) = self.urbs.iter().position(|u| u.uptr == uptr) else { return EINVAL };
        if self.urbs[i].wait == Wait::Done {
            return EINVAL; // (finished: the caller reaps it as it is)
        }
        let last_out = !self.urbs.iter().skip(i + 1).any(|u| u.ep & 0x80 == 0 && u.kind == URB_TYPE_BULK && u.wait != Wait::Done);
        let u = &mut self.urbs[i];
        if matches!(u.wait, Wait::Written(_)) && last_out {
            let _ = drv.flush();
        }
        if let Wait::Push(rest) = &u.wait {
            u.actual = u.len - rest.len();
        }
        u.wait = Wait::Done;
        u.status = ECONNRESET;
        0
    }

    /// `USBDEVFS_CLAIMINTERFACE`: only the printer interface exists for this file (`EINVAL`
    /// for others), not after `USBDEVFS_DROP_PRIVILEGES` left it out (`EPERM`), and only
    /// while no other file (usbfs or `/dev/usb/lpN`) holds the printer (`EBUSY`).
    pub fn claim(&mut self, iface: u8, claims: &dyn Claims) -> i64 {
        if iface != self.port.iface || iface >= 32 {
            return EINVAL;
        }
        if self.allowed_mask & (1 << iface) == 0 {
            return EPERM;
        }
        if self.claimed {
            return 0;
        }
        if !claims.take(self.port.id, self.who) {
            return EBUSY;
        }
        self.claimed = true;
        0
    }

    /// `USBDEVFS_RELEASEINTERFACE`: pending transfers end (`ENOENT`, as Linux kills them).
    pub fn release(&mut self, iface: u8, claims: &dyn Claims) -> i64 {
        if iface != self.port.iface || !self.claimed {
            return EINVAL;
        }
        self.claimed = false;
        claims.free(self.port.id, self.who);
        for u in self.urbs.iter_mut() {
            if u.wait != Wait::Done && u.kind == URB_TYPE_BULK {
                u.wait = Wait::Done;
                u.status = ENOENT;
            }
        }
        0
    }

    /// The file's last close (also a killed program's): OUT data of its URBs that the driver
    /// has not sent yet is dropped (it must not print into the next job), then the printer
    /// is given back. `true` when the driver's queue was flushed.
    pub fn close(&mut self, drv: &dyn LpDriver, claims: &dyn Claims) -> bool {
        let out_pending = self.bulk_dirty || self.urbs.iter().any(|u| u.kind == URB_TYPE_BULK && u.ep & 0x80 == 0 && matches!(u.wait, Wait::Push(_) | Wait::Written(_)));
        let flushed = out_pending && !self.gone && drv.flush().is_ok();
        self.urbs.clear();
        if self.claimed {
            self.claimed = false;
            claims.free(self.port.id, self.who);
        }
        flushed
    }

    /// A synchronous `USBDEVFS_BULK` step: `Some(result)` when finished (bytes moved or an
    /// errno), `None` to wait and ask again. `started` carries the OUT end across calls.
    pub fn bulk_step(&mut self, drv: &dyn LpDriver, claims: &dyn Claims, ep: u8, data: &mut Vec<u8>, len: usize, end: &mut Option<u64>) -> Option<Result<usize, i64>> {
        if self.gone {
            return Some(Err(ENODEV));
        }
        if !self.our_ep(ep) {
            return Some(Err(ENOENT));
        }
        if !self.claimed {
            let r = self.claim(self.port.iface, claims);
            if r != 0 {
                return Some(Err(r));
            }
        }
        if ep & 0x80 != 0 {
            return match drv.read(len) {
                Ok(d) if !d.is_empty() => {
                    *data = d;
                    Some(Ok(data.len()))
                }
                Ok(_) if len == 0 => Some(Ok(0)),
                Ok(_) => None,
                Err(e) => Some(Err(e)),
            };
        }
        let total = len;
        while !data.is_empty() {
            match drv.write(data) {
                Ok((k, _, q)) => {
                    if k > 0 {
                        self.bulk_dirty = true;
                    }
                    data.drain(..k.min(data.len()));
                    if data.is_empty() {
                        *end = Some(q);
                    }
                    if k == 0 {
                        return None;
                    }
                }
                Err(e) => return Some(Err(e)),
            }
        }
        if end.is_none() {
            *end = Some(drv.state().map(|s| s.1).unwrap_or(0));
        }
        match drv.state() {
            Ok((w, _, _)) if w >= end.unwrap_or(0) => {
                // (all of it written: nothing of this call left in the driver's queue)
                self.bulk_dirty = false;
                Some(Ok(total))
            }
            Ok(_) => None,
            Err(e) => Some(Err(e)),
        }
    }
}

/// The `struct usbdevfs_ctrltransfer` of `USBDEVFS_CONTROL`: setup packet, timeout (ms),
/// data pointer.
pub fn parse_ctrltransfer(b: &[u8]) -> Option<([u8; 8], u32, u64)> {
    if b.len() < 24 {
        return None;
    }
    let mut s = [0u8; 8];
    s.copy_from_slice(&b[..8]);
    Some((s, le32(b, 8), le64(b, 16)))
}

/// The `struct usbdevfs_bulktransfer` of `USBDEVFS_BULK`: endpoint, length, timeout (ms),
/// data pointer.
pub fn parse_bulktransfer(b: &[u8]) -> Option<(u8, usize, u32, u64)> {
    if b.len() < 24 {
        return None;
    }
    Some((le32(b, 0) as u8, le32(b, 4) as usize, le32(b, 8), le64(b, 16)))
}

/// `USBDEVFS_CONNECTINFO`'s answer: device number, slow (low speed).
pub fn connectinfo(devnum: u32, speed: u8) -> [u8; 8] {
    let mut b = [0u8; 8];
    b[..4].copy_from_slice(&devnum.to_le_bytes());
    b[4] = (speed == 2) as u8;
    b
}

/// `USBDEVFS_GET_SPEED`'s answer (Linux's `enum usb_device_speed`) from usb-driver's speed.
pub fn linux_speed(speed: u8) -> i64 {
    match speed {
        2 => 1, // low
        1 => 2, // full
        3 => 3, // high
        4 => 5, // super
        5.. => 6, // super plus
        _ => 0,
    }
}
// w26-d end
