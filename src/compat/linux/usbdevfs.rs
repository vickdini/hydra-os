// w28-s begin (the whole file)
#![allow(missing_docs)] // (record fields as in docs/usbfs.md)
//! # usbfs for any USB device (group 28-S, docs/usbfs.md)
//!
//! `/dev/bus/usb/BBB/DDD` of every device usb-driver lists that is no USB disk and no
//! printer (those have their own faces: `hwinfo.rs`, `usblp.rs`): what libusb opens, so adb,
//! libmtp (MTP phones), SANE scanners, fwupd and flashers work. The URB machine is
//! [`super::usbgen`]; this file is its glue:
//!
//! - **the device list** ([`refresh`]): usb-driver's `MSG_USBDEV_LIST`, each new device's
//!   descriptors and strings (`MSG_USBDEV_DESCRIPTOR`), a device number of its own (from 16
//!   up, kept while it is there), read again when usb-driver rings the kernel's doorbell
//!   ([`USBDEV_SIGNAL_PLUG`]: a device came or went), in a kernel task that then rewrites the
//!   USB part of the device tree and announces "add" / "remove" (uevents; hydra-logind gives
//!   the node to the active session's user: the `uaccess` tag, as Ubuntu's udev rules do for
//!   phones, cameras, audio and the like);
//! - **the calls to usb-driver**: as client [`ENDPOINT_USBFS`] (the kernel stamps it,
//!   `ipc::service::usbfs_caller`), in its own part of the window; claims are usb-driver's
//!   per client, so which open file has which interface is kept here ([`CLAIMS`]);
//! - **finished transfers** ([`reap_driver`]): usb-driver's doorbell ([`USBDEV_SIGNAL_URB`])
//!   counts them; the next look of any file reaps all of the kernel's and keeps each until
//!   its file takes it ([`DONE`]); waiters (`REAPURB`, `poll`) sleep on [`WQ`];
//! - **sysfs** ([`usb_generic_entries`]): the device and interface directories with the
//!   attributes libusb and udev rules read (`descriptors`, `bConfigurationValue`, `busnum`,
//!   `devnum`, `idVendor`, ..., `modalias`), `/sys/dev/char/189:N`, and the udev record
//!   `/run/udev/data/c189:N` (`ID_MTP_DEVICE`, `uaccess`).

use alloc::collections::BTreeMap;
use alloc::format;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use spin::Mutex;

use super::chardev::{makedev, CharDevice};
use super::hwinfo::{Entry, Stale};
use super::usbgen::{self, isoch, Dev, DevInfo, Outcome, Reaped, UsbGen, UserMem};
use crate::ipc::protocol::*;
use crate::sync::YieldLock;
use crate::task::wait::{QueueRef, WaitQueue, WaitSet};

use usbgen::{EBUSY, EFAULT, EINTR, EINVAL, EIO, ENODATA, ENODEV, ENOTTY, EPERM, ETIMEDOUT};

// The ioctls (x86_64 numbers; `linux/usbdevice_fs.h`)
use super::usbfs::{
    USBDEVFS_BULK, USBDEVFS_CLAIMINTERFACE, USBDEVFS_CLEAR_HALT, USBDEVFS_CONNECT, USBDEVFS_CONNECTINFO, USBDEVFS_CONTROL, USBDEVFS_DISCARDURB, USBDEVFS_DISCONNECT, USBDEVFS_DISCONNECT_CLAIM, USBDEVFS_DISCSIGNAL, USBDEVFS_DROP_PRIVILEGES,
    USBDEVFS_GETDRIVER, USBDEVFS_GET_CAPABILITIES, USBDEVFS_GET_SPEED, USBDEVFS_IOCTL, USBDEVFS_REAPURB, USBDEVFS_REAPURBNDELAY, USBDEVFS_RELEASEINTERFACE, USBDEVFS_RESET, USBDEVFS_RESETEP, USBDEVFS_SETCONFIGURATION, USBDEVFS_SETINTERFACE,
    USBDEVFS_SUBMITURB,
};

/// Group `plugdev` (Ubuntu's fixed GID 46) shares the nodes of the devices that may be used
/// (0664); the active session's user gets them (`uaccess`).
const PLUGDEV_GID: u32 = 46;
/// Device numbers of these devices: from here up (the disks count from 2, printers from 64).
const DEVNUM_FIRST: u32 = 16;
const DEVNUM_LAST: u32 = 63;

/// A device of usb-driver's list.
#[derive(Clone, Debug, Default)]
pub struct GenDev {
    pub handle: u32,
    pub vid: u16,
    pub pid: u16,
    pub bcd: u16,
    pub class: [u8; 3],
    pub speed: u8,
    pub root_port: u8,
    pub tier: u8,
    pub route: u32,
    pub nconf: u8,
    pub internal: bool,
    /// usb-driver's configuration value (0: none set yet).
    pub cur_config: u8,
    /// Device descriptor, then every configuration descriptor.
    pub desc: Vec<u8>,
    /// The configurations' descriptors, by index.
    pub confs: Vec<Vec<u8>>,
    pub strings: [String; 3],
    /// Where it sits: bus and device number (0: not placed).
    pub bus: u32,
    pub dev: u32,
    /// usb-driver's generation it is from (its restart makes new handles).
    pub gen: u64,
}

impl GenDev {
    fn minor(&self) -> u32 {
        (self.bus - 1) * 128 + self.dev - 1
    }

    /// The configuration in use, or the one a claim selects (the first).
    pub fn config_value(&self) -> u8 {
        let want = WANT_CONFIG.lock().iter().find(|w| w.0 == self.handle).map(|w| w.1);
        if let Some(v) = want {
            return v;
        }
        if self.cur_config != 0 {
            return self.cur_config;
        }
        self.confs.first().map_or(1, |c| usbgen::udesc::config_value(c).max(1))
    }

    /// The descriptor of the configuration with value `v` (the first if none has it).
    pub fn conf(&self, v: u8) -> Vec<u8> {
        self.confs.iter().find(|c| usbgen::udesc::config_value(c) == v).or(self.confs.first()).cloned().unwrap_or_default()
    }

    fn info(&self) -> DevInfo {
        let v = self.config_value();
        DevInfo { handle: self.handle, bus: self.bus, devnum: self.dev, speed: self.speed, internal: self.internal, config_value: v, conf: self.conf(v), desc: self.desc.clone() }
    }

    /// The name of its sysfs directory: `B-P[.H...]`.
    pub fn sysname(&self) -> String {
        let mut path = format!("{}", self.root_port.max(1));
        for t in 0..self.tier.min(5) {
            path.push_str(&format!(".{}", (self.route >> (4 * t as u32)) & 0xF));
        }
        format!("{}-{}", self.bus, path)
    }
}

/// The devices, from usb-driver's last list.
static DEVS: Mutex<Vec<GenDev>> = Mutex::new(Vec::new());
/// Device numbers given (handle, bus, number), kept while the device is there.
static DEVNUMS: Mutex<Vec<(u32, u32, u32)>> = Mutex::new(Vec::new());
/// `USBDEVFS_SETCONFIGURATION` choices: (handle, value).
static WANT_CONFIG: Mutex<Vec<(u32, u8)>> = Mutex::new(Vec::new());
/// Which open file has which interface: (handle, interface, file).
static CLAIMS: Mutex<Vec<(u32, u8, u64)>> = Mutex::new(Vec::new());
/// Transfers in flight: tag -> (file, length, isochronous).
static INFLIGHT: Mutex<BTreeMap<u32, (u64, usize, bool)>> = Mutex::new(BTreeMap::new());
/// Finished transfers not yet taken by their file.
static DONE: Mutex<BTreeMap<u32, Reaped>> = Mutex::new(BTreeMap::new());
/// usb-driver's doorbell for finished transfers: counted, and the count the last reap saw.
static URB_EVENTS: AtomicU64 = AtomicU64::new(1);
static REAPED_AT: AtomicU64 = AtomicU64::new(0);
/// When the driver was last reaped (ticks): a look after 5 ticks reaps anyway.
static REAP_TICK: AtomicU64 = AtomicU64::new(0);
/// usb-driver's generation: counts its going away.
static GEN: AtomicU64 = AtomicU64::new(1);
static NEXT_TAG: AtomicU32 = AtomicU32::new(1);
static NEXT_FILE: AtomicU64 = AtomicU64::new(1);
/// Woken when transfers finished or devices went.
pub static WQ: WaitQueue = WaitQueue::new();
/// The list must be read again (a device came or went, or it was never read).
static STALE_LIST: AtomicBool = AtomicBool::new(true);

// ---------------------------------------------------------------------------------------
// Calls to usb-driver
// ---------------------------------------------------------------------------------------

/// One request as the kernel's usbfs: `input` at the start of its part of the window, the
/// reply, and the first `out(reply)` bytes of that part afterwards.
fn call(label: u32, args: [u64; 4], input: &[u8], out: impl Fn(&[u64; 4]) -> usize) -> Result<([u64; 4], Vec<u8>), i64> {
    use crate::ipc::service;
    if !service::is_online(ENDPOINT_USB_DEV) {
        return Err(ENODEV);
    }
    let _w = service::hold_window(ENDPOINT_USB_DEV);
    let base = usbdev_region(ENDPOINT_USBFS);
    {
        let w = service::window(ENDPOINT_USB_DEV).ok_or(EIO)?;
        if w.len() < base + USBDEV_REGION {
            return Err(EIO);
        }
        let n = input.len().min(USBDEV_REGION);
        w[base..base + n].copy_from_slice(&input[..n]);
    }
    let r = service::usbfs_caller(|| service::call(ENDPOINT_USB_DEV, crate::ipc::Message::with_args(label, args), 400)).map_err(|e| if e == ETIMEDOUT { EIO } else { ENODEV })?;
    if r.label != MSG_USBDEV_REPLY {
        return Err(EIO);
    }
    if (r.args[0] as i64) < 0 {
        return Err(r.args[0] as i64);
    }
    let n = out(&r.args).min(USBDEV_REGION);
    let w = service::window(ENDPOINT_USB_DEV).ok_or(EIO)?;
    Ok((r.args, w[base..base + n].to_vec()))
}

/// usb-driver's finished transfers of the kernel, into [`DONE`] (all of them, for every
/// file; a tag nobody waits for any more is dropped).
fn reap_driver() {
    let now = URB_EVENTS.load(Ordering::Acquire);
    REAPED_AT.store(now, Ordering::Release);
    REAP_TICK.store(crate::arch::pit::ticks(), Ordering::Relaxed);
    for _ in 0..16 {
        let r = call(MSG_USBDEV_REAP, [0, USBDEV_REGION as u64, 0, 0], &[], |a| a[1] as usize);
        let Ok((a, w)) = r else { return };
        let recs = {
            let inflight = INFLIGHT.lock();
            isoch::parse_reaped(&w, a[0] as usize, |tag| inflight.get(&tag).map_or(0, |e| if e.2 { e.1 } else { 0 }))
        };
        {
            let mut inflight = INFLIGHT.lock();
            let mut done = DONE.lock();
            for rec in recs {
                if inflight.remove(&rec.tag).is_some() {
                    done.insert(rec.tag, rec);
                }
            }
        }
        if a[2] == 0 {
            return;
        }
    }
}

/// Whether a reap is due: the doorbell rang since the last one, or 5 ticks went by with
/// transfers in flight.
fn reap_due() -> bool {
    if URB_EVENTS.load(Ordering::Acquire) != REAPED_AT.load(Ordering::Acquire) {
        return true;
    }
    !INFLIGHT.lock().is_empty() && crate::arch::pit::ticks() >= REAP_TICK.load(Ordering::Relaxed) + 5
}

/// The kernel's doorbell from usb-driver (`supervisor::on_usbdev_signal`): finished
/// transfers wake the waiters (and the sound service), a device that came or went has the
/// list read again in a task; usb-driver gone (`u64::MAX`): every file's device is gone.
pub fn on_signal(bits: u64) {
    if bits == u64::MAX {
        GEN.fetch_add(1, Ordering::AcqRel);
        INFLIGHT.lock().clear();
        DONE.lock().clear();
        CLAIMS.lock().clear();
        WQ.wake_all();
        plug_changed();
        return;
    }
    if bits & USBDEV_SIGNAL_URB != 0 {
        URB_EVENTS.fetch_add(1, Ordering::AcqRel);
        WQ.wake_all();
        crate::ipc::service::notify(ENDPOINT_LX_SOUND, NOTIFY_USB_XFER);
    }
    if bits & USBDEV_SIGNAL_PLUG != 0 {
        plug_changed();
    }
}

static TASK: AtomicBool = AtomicBool::new(false);
static PENDING: AtomicBool = AtomicBool::new(false);

fn plug_changed() {
    STALE_LIST.store(true, Ordering::Release);
    PENDING.store(true, Ordering::Release);
    if !TASK.swap(true, Ordering::AcqRel) {
        crate::task::spawn("usb-devices", task, crate::task::TaskPriority::Normal);
    }
}

/// Reads the list again, rewrites the USB part of the device tree, announces the changes.
fn task() {
    loop {
        crate::task::sleep_ms(100);
        PENDING.store(false, Ordering::Release);
        crate::fs::blockdev::queued_io(|| {
            let (added, removed) = refresh();
            super::devices::usb_rewrite();
            if !added.is_empty() || !removed.is_empty() {
                WQ.wake_all();
                announce(&added, &removed);
            }
        });
        if !PENDING.load(Ordering::Acquire) {
            TASK.store(false, Ordering::Release);
            if !PENDING.load(Ordering::Acquire) || TASK.swap(true, Ordering::AcqRel) {
                break;
            }
        }
    }
    crate::task::exit();
}

/// The devices the other faces show (USB disks, printers): `(root port, route)`.
fn others() -> Vec<(u8, u32)> {
    let mut v: Vec<(u8, u32)> = super::hwinfo::usb_disk_places();
    v.extend(super::usblp::printer_places());
    v
}

/// A string descriptor as text (UTF-16LE, printable ASCII kept).
fn string_text(d: &[u8]) -> String {
    if d.len() < 2 || d[1] != 3 {
        return String::new();
    }
    let n = (d[0] as usize).min(d.len());
    d[2..n].chunks_exact(2).map(|c| u16::from_le_bytes([c[0], c[1]])).map(|u| if (0x20..0x7F).contains(&u) { u as u8 as char } else { '?' }).collect::<String>().trim().into()
}

/// The list read again if a device came or went since the last read (at boot: the device
/// tree's first writing, `devices::populate`).
pub fn refresh_if_stale() {
    if STALE_LIST.load(Ordering::Acquire) {
        let _ = refresh();
    }
}

/// Reads usb-driver's list again (each new device's descriptors and strings); returns the
/// devices that came and went.
pub fn refresh() -> (Vec<GenDev>, Vec<GenDev>) {
    STALE_LIST.store(false, Ordering::Release);
    let gen = GEN.load(Ordering::Acquire);
    let r = call(MSG_USBDEV_LIST, [0, (USBDEV_REGION / USBDEV_RECORD) as u64, 0, 0], &[], |a| (a[0] as usize).min(USBDEV_REGION / USBDEV_RECORD) * USBDEV_RECORD);
    let old = DEVS.lock().clone();
    let Ok((a, recs)) = r else {
        if !old.is_empty() {
            DEVS.lock().clear();
            return (Vec::new(), old);
        }
        return (Vec::new(), Vec::new());
    };
    let skip = others();
    let mut list: Vec<GenDev> = Vec::new();
    for i in 0..(a[0] as usize).min(recs.len() / USBDEV_RECORD) {
        let r = &recs[i * USBDEV_RECORD..(i + 1) * USBDEV_RECORD];
        let le16 = |at: usize| u16::from_le_bytes([r[at], r[at + 1]]);
        let le32 = |at: usize| u32::from_le_bytes([r[at], r[at + 1], r[at + 2], r[at + 3]]);
        let mut d = GenDev {
            handle: le32(0),
            vid: le16(4),
            pid: le16(6),
            class: [r[8], r[9], r[10]],
            speed: r[11],
            root_port: r[12],
            tier: r[13],
            nconf: r[14].max(1),
            internal: r[15] & USBDEV_F_INTERNAL != 0,
            route: le32(16),
            cur_config: r[20],
            bcd: le16(24),
            gen,
            ..Default::default()
        };
        // hubs are the root hubs' business here; disks and printers have their own faces
        if d.class[0] == 9 || skip.contains(&(d.root_port, d.route)) {
            continue;
        }
        if let Some(o) = old.iter().find(|o| o.handle == d.handle && o.gen == gen) {
            d.desc = o.desc.clone();
            d.confs = o.confs.clone();
            d.strings = o.strings.clone();
            d.bus = o.bus;
            d.dev = o.dev;
        } else {
            let Ok((_, dd)) = call(MSG_USBDEV_DESCRIPTOR, [d.handle as u64, 0x0100, 0, 0], &[], |a| a[0] as usize) else { continue };
            if dd.len() < 18 {
                continue;
            }
            let mut desc = dd.clone();
            for k in 0..d.nconf.min(8) {
                if let Ok((_, c)) = call(MSG_USBDEV_DESCRIPTOR, [d.handle as u64, 0x0200 | k as u64, 0, 0], &[], |a| a[0] as usize) {
                    desc.extend_from_slice(&c);
                    d.confs.push(c);
                }
            }
            for (k, &idx) in [dd[14], dd[15], dd[16]].iter().enumerate() {
                if idx != 0 {
                    if let Ok((_, s)) = call(MSG_USBDEV_DESCRIPTOR, [d.handle as u64, 0x0300 | idx as u64, 0, 0], &[], |a| a[0] as usize) {
                        d.strings[k] = string_text(&s);
                    }
                }
            }
            d.desc = desc;
            crate::kprintln!("[usbfs] device {:04x}:{:04x} {} {} (handle {}, {} configuration(s){})", d.vid, d.pid, d.strings[0], d.strings[1], d.handle, d.confs.len(), if d.internal { ", driven by usb-driver" } else { "" });
        }
        list.push(d);
    }
    // places: bus by speed, a number of its own
    {
        let mut nums = DEVNUMS.lock();
        nums.retain(|e| list.iter().any(|d| d.handle == e.0 && d.gen == gen));
        for d in list.iter_mut() {
            let bus = if d.speed >= 4 { 2u32 } else { 1 };
            let n = match nums.iter().find(|e| e.0 == d.handle && e.1 == bus) {
                Some(e) => Some(e.2),
                None => (DEVNUM_FIRST..=DEVNUM_LAST).find(|n| !nums.iter().any(|e| e.1 == bus && e.2 == *n)).inspect(|&n| nums.push((d.handle, bus, n))),
            };
            match n {
                Some(n) => {
                    d.bus = bus;
                    d.dev = n;
                }
                None => {
                    d.bus = 0;
                    d.dev = 0;
                }
            }
        }
    }
    list.retain(|d| d.dev != 0);
    let added: Vec<GenDev> = list.iter().filter(|d| !old.iter().any(|o| o.handle == d.handle && o.gen == d.gen)).cloned().collect();
    let removed: Vec<GenDev> = old.iter().filter(|o| !list.iter().any(|d| d.handle == o.handle && d.gen == o.gen)).cloned().collect();
    for o in &removed {
        crate::kprintln!("[usbfs] device {:04x}:{:04x} (handle {}) gone", o.vid, o.pid, o.handle);
        CLAIMS.lock().retain(|c| c.0 != o.handle);
        WANT_CONFIG.lock().retain(|c| c.0 != o.handle);
    }
    *DEVS.lock() = list;
    (added, removed)
}

/// The device behind `/dev/bus/usb` minor `minor`.
pub fn device_at_minor(minor: u32) -> Option<GenDev> {
    DEVS.lock().iter().find(|d| d.dev != 0 && d.minor() == minor).cloned()
}

fn present(handle: u32, gen: u64) -> bool {
    gen == GEN.load(Ordering::Acquire) && DEVS.lock().iter().any(|d| d.handle == handle && d.gen == gen)
}

// ---------------------------------------------------------------------------------------
// The driver side of one open file
// ---------------------------------------------------------------------------------------

/// The calling process's memory.
struct Mem;

impl UserMem for Mem {
    fn read(&self, addr: u64, len: usize) -> Result<Vec<u8>, i64> {
        if len == 0 {
            return Ok(Vec::new());
        }
        super::vfs::copy_in(addr, len)
    }
    fn write(&self, addr: u64, data: &[u8]) -> Result<(), i64> {
        if data.is_empty() {
            return Ok(());
        }
        super::vfs::copy_out(addr, data)
    }
}

/// [`Dev`] for file `file` of device `handle`.
struct KDev {
    handle: u32,
    file: u64,
}

impl Dev for KDev {
    fn claim(&self, config: u8, iface: u8, alt: u8) -> i64 {
        {
            let c = CLAIMS.lock();
            if c.iter().any(|c| c.0 == self.handle && c.1 == iface && c.2 != self.file) {
                return EBUSY;
            }
        }
        let r = call(MSG_USBDEV_CLAIM, [self.handle as u64, config as u64, iface as u64 | (alt as u64) << 8, 0], &[], |_| 0);
        match r {
            Ok(_) => {
                let mut c = CLAIMS.lock();
                if !c.iter().any(|c| c.0 == self.handle && c.1 == iface) {
                    c.push((self.handle, iface, self.file));
                }
                0
            }
            Err(e) => e,
        }
    }

    fn release(&self, iface: u8) -> i64 {
        CLAIMS.lock().retain(|c| !(c.0 == self.handle && c.1 == iface && c.2 == self.file));
        call(MSG_USBDEV_RELEASE, [self.handle as u64, iface as u64, 0, 0], &[], |_| 0).map_or_else(|e| e, |_| 0)
    }

    fn control(&self, setup: [u8; 8], out: &[u8], timeout_ms: u32) -> Result<Vec<u8>, i64> {
        let len = u16::from_le_bytes([setup[6], setup[7]]) as usize;
        let internal = DEVS.lock().iter().find(|d| d.handle == self.handle).is_some_and(|d| d.internal);
        // a device usb-driver drives itself: its descriptors only (usb-driver reads them)
        if internal {
            if setup[0] == 0x80 && setup[1] == 6 {
                let ti = u16::from_le_bytes([setup[2], setup[3]]);
                let (_, mut d) = call(MSG_USBDEV_DESCRIPTOR, [self.handle as u64, ti as u64, 0, 0], &[], |a| a[0] as usize)?;
                d.truncate(len);
                return Ok(d);
            }
            return Err(EPERM);
        }
        let word = u64::from_le_bytes(setup);
        let input = setup[0] & 0x80 != 0;
        let (a, d) = call(MSG_USBDEV_CONTROL, [self.handle as u64, word, 0, timeout_ms.clamp(1, 2000) as u64], if input { &[] } else { out }, |a| if input { a[0] as usize } else { 0 })?;
        let _ = a;
        Ok(d)
    }

    fn submit(&self, ep: u8, kind: u8, zero: bool, tag: u32, packets: &[u32], data: &[u8], len: usize) -> i64 {
        let mut input = Vec::new();
        let mut np = 0usize;
        if kind == 1 {
            for &l in packets {
                input.extend_from_slice(&l.to_le_bytes());
            }
            np = packets.len();
            while input.len() % 4 != 0 {
                input.push(0);
            }
        }
        input.extend_from_slice(data);
        if input.len() > USBDEV_REGION {
            return EINVAL;
        }
        let req = isoch::XferReq { handle: self.handle, ep, kind, flags: if zero { USBDEV_XF_ZERO as u8 } else { 0 }, tag, len, off: 0, packets: np };
        INFLIGHT.lock().insert(tag, (self.file, len, kind == 1));
        match call(MSG_USBDEV_XFER, isoch::xfer_args(&req), &input, |_| 0) {
            Ok(_) => 0,
            Err(e) => {
                INFLIGHT.lock().remove(&tag);
                e
            }
        }
    }

    fn cancel(&self, tag: u32) -> i64 {
        call(MSG_USBDEV_CANCEL, [self.handle as u64, tag as u64, 0, 0], &[], |_| 0).map_or_else(|e| e, |_| 0)
    }

    fn clear_halt(&self, ep: u8, host_only: bool) -> i64 {
        call(MSG_USBDEV_CLEAR_HALT, [self.handle as u64, ep as u64 | (host_only as u64) << 8, 0, 0], &[], |_| 0).map_or_else(|e| e, |_| 0)
    }

    fn take_done(&self, tag: u32) -> Option<Reaped> {
        if let Some(r) = DONE.lock().remove(&tag) {
            return Some(r);
        }
        if reap_due() {
            reap_driver();
            return DONE.lock().remove(&tag);
        }
        None
    }

    fn new_tag(&self) -> u32 {
        loop {
            let t = NEXT_TAG.fetch_add(1, Ordering::Relaxed);
            if t != 0 {
                return t;
            }
        }
    }

    fn set_config(&self, value: u8) -> i64 {
        if CLAIMS.lock().iter().any(|c| c.0 == self.handle) {
            return EBUSY;
        }
        let ok = DEVS.lock().iter().find(|d| d.handle == self.handle).is_some_and(|d| d.confs.iter().any(|c| usbgen::udesc::config_value(c) == value) && (d.cur_config == 0 || d.cur_config == value || !d.internal));
        if !ok {
            return EINVAL;
        }
        let mut w = WANT_CONFIG.lock();
        w.retain(|c| c.0 != self.handle);
        w.push((self.handle, value));
        0
    }
}

// ---------------------------------------------------------------------------------------
// The file
// ---------------------------------------------------------------------------------------

/// An open `/dev/bus/usb/BBB/DDD` of a device in [`DEVS`].
pub struct GenFile {
    minor: u32,
    dev: GenDev,
    id: u64,
    st: YieldLock<UsbGen>,
    pos: Mutex<u64>,
    writable: bool,
    nonblock: AtomicBool,
}

/// Opens `/dev/bus/usb` minor `minor` if it is one of these devices.
pub fn open(minor: u32, flags: u32) -> Option<Result<Arc<dyn CharDevice>, i64>> {
    let d = device_at_minor(minor)?;
    let writable = flags & 3 != 0;
    let st = YieldLock::new(UsbGen::new(d.info()));
    let id = NEXT_FILE.fetch_add(1, Ordering::Relaxed);
    Some(Ok(Arc::new(GenFile { minor, dev: d, id, st, pos: Mutex::new(0), writable, nonblock: AtomicBool::new(flags & 0o4000 != 0) })))
}

/// Waits for finished transfers (or a tick); `false` when a signal is pending.
fn wait_some() -> bool {
    if super::proc::signal_pending() {
        return false;
    }
    let mut ws = WaitSet::new();
    ws.add(QueueRef::Static(&WQ));
    ws.register();
    let seen = URB_EVENTS.load(Ordering::Acquire);
    if seen == REAPED_AT.load(Ordering::Acquire) {
        ws.wait(Some(crate::arch::pit::ticks() + 2));
    }
    WQ.unregister();
    true
}

fn read_u32(mem: &Mem, arg: u64) -> Result<u32, i64> {
    let b = mem.read(arg, 4)?;
    Ok(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
}

impl GenFile {
    fn kdev(&self) -> KDev {
        KDev { handle: self.dev.handle, file: self.id }
    }

    fn check_gone(&self, st: &mut UsbGen) {
        if !st.gone && !present(self.dev.handle, self.dev.gen) {
            st.disconnect();
            self.forget(st);
        }
    }

    /// Drops this file's claims and transfers from the tables.
    fn forget(&self, st: &UsbGen) {
        CLAIMS.lock().retain(|c| c.2 != self.id);
        let tags = st.tags_in_flight();
        let mut i = INFLIGHT.lock();
        let mut d = DONE.lock();
        for t in tags {
            i.remove(&t);
            d.remove(&t);
        }
        i.retain(|_, v| v.0 != self.id);
    }

    /// `USBDEVFS_GETDRIVER` / the `DISCONNECT` checks: who has interface `iface`.
    fn holder(&self, iface: u8) -> Option<(u32, bool, u8)> {
        if CLAIMS.lock().iter().any(|c| c.0 == self.dev.handle && c.1 == iface) {
            return Some((ENDPOINT_USBFS, false, 0));
        }
        let (a, w) = call(MSG_USBDEV_CLAIMS, [self.dev.handle as u64, 0, 0, 0], &[], |a| a[0] as usize * 8).ok()?;
        for k in 0..(a[0] as usize).min(w.len() / 8) {
            let r = &w[k * 8..k * 8 + 8];
            if r[0] == iface {
                let owner = u32::from_le_bytes([r[4], r[5], r[6], r[7]]);
                return Some((owner, r[2] & 1 != 0, r[3]));
            }
        }
        None
    }

    fn ioctl_inner(&self, cmd: u64, arg: u64) -> i64 {
        let dev = self.kdev();
        let mem = Mem;
        let needs_write = !matches!(cmd, USBDEVFS_GET_CAPABILITIES | USBDEVFS_CONNECTINFO | USBDEVFS_GET_SPEED | USBDEVFS_GETDRIVER);
        if needs_write && !self.writable {
            return EPERM;
        }
        match cmd {
            USBDEVFS_GET_CAPABILITIES => mem.write(arg, &usbgen::CAPS.to_le_bytes()).map_or_else(|e| e, |_| 0),
            USBDEVFS_GET_SPEED => super::usbfs::linux_speed(self.dev.speed),
            USBDEVFS_CONNECTINFO => mem.write(arg, &usbgen::connectinfo(self.dev.dev, self.dev.speed)).map_or_else(|e| e, |_| 0),
            USBDEVFS_GETDRIVER => {
                let Ok(iface) = read_u32(&mem, arg) else { return EFAULT };
                match self.holder(iface as u8) {
                    Some((owner, internal, class)) => {
                        let name = usbgen::driver_name(owner, internal, class);
                        let mut b = [0u8; 256];
                        b[..name.len()].copy_from_slice(name.as_bytes());
                        mem.write(arg + 4, &b).map_or_else(|e| e, |_| 0)
                    }
                    None => ENODATA,
                }
            }
            USBDEVFS_IOCTL => {
                // struct usbdevfs_ioctl { int ifno; int ioctl_code; void *data; }
                let Ok(b) = mem.read(arg, 16) else { return EFAULT };
                let ifno = u32::from_le_bytes([b[0], b[1], b[2], b[3]]) as u8;
                let code = u32::from_le_bytes([b[4], b[5], b[6], b[7]]) as u64;
                match code {
                    USBDEVFS_DISCONNECT => match self.holder(ifno) {
                        // a native driver's interface stays its own (released only by
                        // stopping that driver: docs/usbfs.md)
                        Some((ENDPOINT_USBFS, _, _)) | None => ENODATA,
                        Some(_) => EBUSY,
                    },
                    USBDEVFS_CONNECT => 0,
                    _ => ENOTTY,
                }
            }
            USBDEVFS_DISCONNECT | USBDEVFS_CONNECT => 0,
            USBDEVFS_SETCONFIGURATION => {
                let Ok(v) = read_u32(&mem, arg) else { return EFAULT };
                let mut st = self.st.lock();
                self.check_gone(&mut st);
                let r = st.set_configuration(v as i32, &dev);
                if r == 0 {
                    let d = DEVS.lock().iter().find(|d| d.handle == self.dev.handle).cloned();
                    if let Some(d) = d {
                        st.info.config_value = d.config_value();
                        st.info.conf = d.conf(st.info.config_value);
                    }
                }
                r
            }
            USBDEVFS_CLAIMINTERFACE | USBDEVFS_DISCONNECT_CLAIM => {
                let Ok(iface) = read_u32(&mem, arg) else { return EFAULT };
                let mut st = self.st.lock();
                self.check_gone(&mut st);
                if iface >= 32 {
                    return EINVAL;
                }
                st.claim(iface as u8, &dev)
            }
            USBDEVFS_RELEASEINTERFACE => {
                let Ok(iface) = read_u32(&mem, arg) else { return EFAULT };
                let mut st = self.st.lock();
                if iface >= 32 {
                    return EINVAL;
                }
                st.release(iface as u8, &dev)
            }
            USBDEVFS_SETINTERFACE => {
                let Ok(b) = mem.read(arg, 8) else { return EFAULT };
                let (iface, alt) = (u32::from_le_bytes([b[0], b[1], b[2], b[3]]), u32::from_le_bytes([b[4], b[5], b[6], b[7]]));
                let mut st = self.st.lock();
                self.check_gone(&mut st);
                if iface >= 32 || alt > 255 {
                    return EINVAL;
                }
                st.set_interface(iface as u8, alt as u8, &dev)
            }
            USBDEVFS_DROP_PRIVILEGES => {
                let Ok(m) = read_u32(&mem, arg) else { return EFAULT };
                self.st.lock().allowed_mask &= m;
                0
            }
            USBDEVFS_DISCSIGNAL => 0, // (accepted; no signal is sent on a disconnect)
            USBDEVFS_RESET => {
                // usb-driver keeps the device's address: a port reset is not passed on; the
                // claimed interfaces are set up afresh (their endpoints reset, halts cleared)
                let mut st = self.st.lock();
                self.check_gone(&mut st);
                if st.gone {
                    return ENODEV;
                }
                let claimed = st.claimed.clone();
                for (iface, alt) in claimed {
                    st.set_interface(iface, alt, &dev);
                }
                0
            }
            USBDEVFS_RESETEP | USBDEVFS_CLEAR_HALT => {
                let Ok(ep) = read_u32(&mem, arg) else { return EFAULT };
                let mut st = self.st.lock();
                self.check_gone(&mut st);
                st.clear_halt(ep as u8, cmd == USBDEVFS_RESETEP, &dev)
            }
            USBDEVFS_SUBMITURB => {
                let raw = match mem.read(arg, usbgen::URB_SIZE) {
                    Ok(r) => r,
                    Err(e) => return e,
                };
                let mut st = self.st.lock();
                self.check_gone(&mut st);
                st.submit(&mem, &dev, arg, &raw)
            }
            USBDEVFS_DISCARDURB => self.st.lock().discard(&dev, arg),
            USBDEVFS_REAPURB | USBDEVFS_REAPURBNDELAY => {
                let nodelay = cmd == USBDEVFS_REAPURBNDELAY || self.nonblock.load(Ordering::Relaxed);
                loop {
                    let o = {
                        let mut st = self.st.lock();
                        self.check_gone(&mut st);
                        st.reap(&mem, &dev, arg, nodelay)
                    };
                    match o {
                        Outcome::Ret(r) => return r,
                        Outcome::Block => {
                            if !wait_some() {
                                return EINTR;
                            }
                        }
                    }
                }
            }
            USBDEVFS_CONTROL => {
                let Ok(b) = mem.read(arg, 24) else { return EFAULT };
                let Some((s, timeout, data)) = super::usbfs::parse_ctrltransfer(&b) else { return EINVAL };
                let len = u16::from_le_bytes([s[6], s[7]]) as usize;
                if len > 4096 {
                    return EINVAL;
                }
                let input = s[0] & 0x80 != 0;
                let out = if !input && len > 0 {
                    match mem.read(data, len) {
                        Ok(d) => d,
                        Err(e) => return e,
                    }
                } else {
                    Vec::new()
                };
                let r = {
                    let mut st = self.st.lock();
                    self.check_gone(&mut st);
                    st.control(s, &out, if timeout == 0 { 2000 } else { timeout }, &dev)
                };
                match r {
                    Ok(d) => {
                        if input {
                            let n = d.len().min(len);
                            if let Err(e) = mem.write(data, &d[..n]) {
                                return e;
                            }
                            n as i64
                        } else {
                            len as i64
                        }
                    }
                    Err(e) => e,
                }
            }
            USBDEVFS_BULK => {
                let Ok(b) = mem.read(arg, 24) else { return EFAULT };
                let Some((ep, len, timeout, data)) = super::usbfs::parse_bulktransfer(&b) else { return EINVAL };
                if len > usbgen::URB_MAX {
                    return EINVAL;
                }
                {
                    let mut st = self.st.lock();
                    self.check_gone(&mut st);
                    let r = st.sync_submit(&mem, &dev, ep, len, data);
                    if r != 0 {
                        return r;
                    }
                }
                let deadline = if timeout == 0 { u64::MAX } else { crate::arch::pit::ticks() + (timeout as u64).div_ceil(10) };
                let mut cancelled = false;
                loop {
                    let cancel = !cancelled && (crate::arch::pit::ticks() >= deadline || super::proc::signal_pending());
                    cancelled |= cancel;
                    let r = {
                        let mut st = self.st.lock();
                        self.check_gone(&mut st);
                        st.sync_result(&mem, &dev, cancel)
                    };
                    if let Some(r) = r {
                        return if r == ETIMEDOUT && super::proc::signal_pending() { EINTR } else { r };
                    }
                    wait_some();
                }
            }
            _ => ENOTTY,
        }
    }
}

impl CharDevice for GenFile {
    fn read(&self, buf: &mut [u8]) -> i64 {
        let mut pos = self.pos.lock();
        let d = &self.dev.desc;
        let at = (*pos as usize).min(d.len());
        let n = buf.len().min(d.len() - at);
        buf[..n].copy_from_slice(&d[at..at + n]);
        *pos += n as u64;
        n as i64
    }

    fn write(&self, _data: &[u8]) -> i64 {
        EINVAL
    }

    fn pread(&self, buf: &mut [u8], offset: u64) -> Option<i64> {
        let d = &self.dev.desc;
        let at = (offset as usize).min(d.len());
        let n = buf.len().min(d.len() - at);
        buf[..n].copy_from_slice(&d[at..at + n]);
        Some(n as i64)
    }

    fn seek(&self, offset: i64, whence: u32) -> Option<i64> {
        let mut pos = self.pos.lock();
        let base = match whence {
            0 => 0,
            1 => *pos as i64,
            2 => self.dev.desc.len() as i64,
            _ => return Some(EINVAL),
        };
        match base.checked_add(offset) {
            Some(p) if p >= 0 => *pos = p as u64,
            _ => return Some(EINVAL),
        }
        Some(*pos as i64)
    }

    fn ioctl(&self, cmd: u64, arg: u64) -> i64 {
        self.ioctl_inner(cmd, arg)
    }

    fn poll_events(&self) -> u32 {
        // (an ioctl of another thread holds it, waiting for the driver: looked at again)
        let Some(mut st) = self.st.try_lock() else { return 0 };
        self.check_gone(&mut st);
        if st.pending() > 0 {
            st.progress(&self.kdev());
        }
        st.poll_bits()
    }

    fn add_wait_queues(&self, waits: &mut WaitSet) {
        waits.add(QueueRef::Static(&WQ));
        // (finished transfers ring the doorbell; a missed one is found at the next tick)
        if self.st.try_lock().is_none_or(|st| st.pending() > 0) {
            waits.polled = true;
        }
    }

    fn rdev(&self) -> u64 {
        makedev(189, self.minor as u64)
    }

    fn path(&self) -> String {
        format!("/dev/bus/usb/{:03}/{:03}", self.minor / 128 + 1, self.minor % 128 + 1)
    }

    fn set_nonblock(&self, on: bool) {
        self.nonblock.store(on, Ordering::Relaxed);
    }

    fn nonblock(&self) -> bool {
        self.nonblock.load(Ordering::Relaxed)
    }

    fn lock_access(&self) -> (bool, bool) {
        (true, self.writable)
    }

    fn stat(&self) -> super::types::LinuxStat {
        let mut st = super::types::LinuxStat::default();
        st.st_dev = 6;
        st.st_ino = self.rdev() | 0x3_0000_0000;
        st.st_mode = if self.dev.internal { 0o020644 } else { 0o020664 };
        st.st_nlink = 1;
        st.st_gid = if self.dev.internal { 0 } else { PLUGDEV_GID };
        st.st_rdev = self.rdev();
        st.st_size = self.dev.desc.len() as i64;
        st.st_blksize = 4096;
        st
    }
}

impl Drop for GenFile {
    fn drop(&mut self) {
        // The last close, also of a killed program: its transfers are cancelled and its
        // interfaces given back, after the caller's locks are released (driver calls)
        let info = self.st.get_mut().info.clone();
        let mut st = core::mem::replace(self.st.get_mut(), UsbGen::new(info));
        let (handle, id, gen) = (self.dev.handle, self.id, self.dev.gen);
        if st.claimed.is_empty() && st.pending() == 0 {
            return;
        }
        crate::fs::fd::after_close(alloc::boxed::Box::new(move || {
            if !present(handle, gen) {
                st.gone = true;
            }
            st.close(&KDev { handle, file: id });
            CLAIMS.lock().retain(|c| c.2 != id);
            INFLIGHT.lock().retain(|_, v| v.0 != id);
        }));
    }
}

// ---------------------------------------------------------------------------------------
// sysfs, /dev and the udev records
// ---------------------------------------------------------------------------------------

fn file(path: String, content: impl Into<Vec<u8>>, mode: u32) -> Entry {
    Entry::File(path, content.into(), mode)
}

/// What udev's rules and hwdb would say of a device: MTP / PTP (libmtp, libgphoto2), adb,
/// audio, video.
fn kinds(d: &GenDev) -> (bool, bool, bool) {
    let ifs = usbgen::interfaces(&d.conf(d.config_value()));
    let conf = d.conf(d.config_value());
    let mut mtp = false;
    let mut ptp = false;
    let mut adb = false;
    for (i, a, _) in &ifs {
        if *a != 0 {
            continue;
        }
        if let Some(c) = iface_class(&conf, *i) {
            match c {
                (6, 1, 1) => ptp = true,
                (0xFF, 0x42, 1) | (0xFF, 0x42, 3) => adb = true,
                _ => {}
            }
        }
    }
    // Android phones in MTP mode: a vendor interface named "MTP" (libmtp's probe asks for
    // the string; here the device's product string or the PTP class says it)
    if ptp && (d.strings[1].contains("MTP") || d.strings[1].to_ascii_lowercase().contains("android") || d.vid == 0x18D1) {
        mtp = true;
    }
    if d.strings[1].contains("MTP") {
        mtp = true;
    }
    (mtp, ptp, adb)
}

/// Class, subclass and protocol of interface `iface` (alternate 0) of configuration `conf`.
fn iface_class(conf: &[u8], iface: u8) -> Option<(u8, u8, u8)> {
    usbgen::udesc::find_alt(conf, iface, 0).map(|a| (a.class, a.subclass, a.protocol))
}

/// The udev properties of device `d` (its record and its database file).
fn props(d: &GenDev) -> Vec<(String, String)> {
    let p = |k: &str, v: String| (String::from(k), v);
    let (mtp, ptp, adb) = kinds(d);
    let mut v = alloc::vec![
        p("DEVTYPE", String::from("usb_device")),
        p("DRIVER", String::from("usb")),
        p("PRODUCT", format!("{:x}/{:x}/{:x}", d.vid, d.pid, d.bcd)),
        p("TYPE", format!("{}/{}/{}", d.class[0], d.class[1], d.class[2])),
        p("BUSNUM", format!("{:03}", d.bus)),
        p("DEVNUM", format!("{:03}", d.dev)),
        p("ID_BUS", String::from("usb")),
        p("ID_VENDOR_ID", format!("{:04x}", d.vid)),
        p("ID_MODEL_ID", format!("{:04x}", d.pid)),
        p("ID_REVISION", format!("{:04x}", d.bcd)),
    ];
    if !d.strings[0].is_empty() {
        v.push(p("ID_VENDOR", d.strings[0].replace(' ', "_")));
    }
    if !d.strings[1].is_empty() {
        v.push(p("ID_MODEL", d.strings[1].replace(' ', "_")));
    }
    if !d.strings[2].is_empty() {
        v.push(p("ID_SERIAL_SHORT", d.strings[2].clone()));
    }
    v.push(p("ID_SERIAL", format!("{}_{}{}", d.strings[0].replace(' ', "_"), d.strings[1].replace(' ', "_"), if d.strings[2].is_empty() { String::new() } else { format!("_{}", d.strings[2]) })));
    if mtp {
        v.push(p("ID_MTP_DEVICE", String::from("1")));
        v.push(p("ID_MEDIA_PLAYER", String::from("1")));
    }
    if ptp && !mtp {
        v.push(p("ID_GPHOTO2", String::from("1")));
    }
    if adb {
        v.push(p("ID_ADB", String::from("1")));
    }
    v
}

/// The devices' entries for the USB part of the device tree (on controller 0's buses, as the
/// disks and printers), the descriptors each node reads (`(minor, bytes)`), and the names
/// the other faces' stale lists must keep (`(directory, name)`).
pub fn usb_generic_entries(controllers: &[String]) -> (Vec<Entry>, Vec<(u32, Vec<u8>)>, Vec<(String, String)>, Vec<Stale>) {
    let mut out = Vec::new();
    let mut nodes = Vec::new();
    let mut keep = Vec::new();
    let mut stale = Vec::new();
    let Some(slot) = controllers.first() else { return (out, nodes, keep, stale) };
    let list = DEVS.lock().clone();
    let mut records: Vec<String> = Vec::new();
    for d in &list {
        let (bus, dev) = (d.bus, d.dev);
        let name = d.sysname();
        let hub = format!("usb{}", bus);
        let rel = format!("devices/pci0000:00/{}/{}/{}", slot, hub, name);
        let ddir = format!("/sys/{}", rel);
        let minor = d.minor();
        nodes.push((minor, d.desc.clone()));
        let dd = &d.desc;
        let b = |at: usize| dd.get(at).copied().unwrap_or(0);
        let sup = d.speed >= 4;
        let bcd_usb = u16::from_le_bytes([b(2), b(3)]);
        let version = format!("{:2x}.{:02x}", bcd_usb >> 8, bcd_usb & 0xFF);
        let speed = match d.speed {
            1 => "12",
            2 => "1.5",
            3 => "480",
            4 => "5000",
            5 => "10000",
            _ => "480",
        };
        let v = d.config_value();
        let conf = d.conf(v);
        let (nif, attr, power) = if conf.len() >= 9 { (conf[4], conf[7], conf[8]) } else { (1, 0x80, 50) };
        let mut attrs: Vec<(&str, String)> = alloc::vec![
            ("idVendor", format!("{:04x}\n", d.vid)),
            ("idProduct", format!("{:04x}\n", d.pid)),
            ("bcdDevice", format!("{:04x}\n", d.bcd)),
            ("bDeviceClass", format!("{:02x}\n", b(4))),
            ("bDeviceSubClass", format!("{:02x}\n", b(5))),
            ("bDeviceProtocol", format!("{:02x}\n", b(6))),
            ("bNumConfigurations", format!("{}\n", d.confs.len().max(1))),
            ("bConfigurationValue", format!("{}\n", v)),
            ("bNumInterfaces", format!("{:2}\n", nif)),
            ("bMaxPacketSize0", format!("{}\n", b(7))),
            ("bmAttributes", format!("{:02x}\n", attr)),
            ("bMaxPower", format!("{}mA\n", power as u32 * if sup { 8 } else { 2 })),
            ("busnum", format!("{}\n", bus)),
            ("devnum", format!("{}\n", dev)),
            ("devpath", format!("{}\n", name.split_once('-').map_or("", |x| x.1))),
            ("speed", format!("{}\n", speed)),
            ("version", format!("{}\n", version)),
            ("maxchild", String::from("0\n")),
            ("authorized", String::from("1\n")),
            ("configuration", String::from("\n")),
            ("rx_lanes", String::from("1\n")),
            ("tx_lanes", String::from("1\n")),
            ("removable", String::from("removable\n")),
            ("quirks", String::from("0x0\n")),
            ("avoid_reset_quirk", String::from("0\n")),
            ("ltm_capable", String::from("no\n")),
        ];
        for (k, s) in ["manufacturer", "product", "serial"].iter().zip(d.strings.iter()) {
            if !s.is_empty() {
                attrs.push((k, format!("{}\n", s)));
            }
        }
        for (k, val) in attrs {
            out.push(file(format!("{}/{}", ddir, k), val.into_bytes(), 0o444));
        }
        out.push(file(format!("{}/descriptors", ddir), d.desc.clone(), 0o444));
        out.push(file(
            format!("{}/uevent", ddir),
            format!("MAJOR=189\nMINOR={}\nDEVNAME=bus/usb/{:03}/{:03}\nDEVTYPE=usb_device\nDRIVER=usb\nPRODUCT={:x}/{:x}/{:x}\nTYPE={}/{}/{}\nBUSNUM={:03}\nDEVNUM={:03}\n", minor, bus, dev, d.vid, d.pid, d.bcd, b(4), b(5), b(6), bus, dev).into_bytes(),
            0o644,
        ));
        out.push(file(format!("{}/dev", ddir), format!("189:{}\n", minor).into_bytes(), 0o444));
        out.push(Entry::Link(format!("{}/subsystem", ddir), String::from("../../../../../bus/usb")));
        out.push(Entry::Link(format!("{}/driver", ddir), String::from("../../../../../bus/usb/drivers/usb")));
        // the interfaces of the configuration in use (alternate 0)
        let mut seen: Vec<u8> = Vec::new();
        for (i, a, eps) in usbgen::interfaces(&conf) {
            if a != 0 || seen.contains(&i) {
                continue;
            }
            seen.push(i);
            let Some((c, s, p)) = iface_class(&conf, i) else { continue };
            let ifname = format!("{}:{}.{}", name, v, i);
            let idir = format!("{}/{}", ddir, ifname);
            for (k, val) in [
                ("bInterfaceClass", format!("{:02x}", c)),
                ("bInterfaceSubClass", format!("{:02x}", s)),
                ("bInterfaceProtocol", format!("{:02x}", p)),
                ("bInterfaceNumber", format!("{:02x}", i)),
                ("bAlternateSetting", format!("{:2}", 0)),
                ("bNumEndpoints", format!("{:02x}", eps.len())),
                ("authorized", String::from("1")),
                ("supports_autosuspend", String::from("0")),
            ] {
                out.push(file(format!("{}/{}", idir, k), format!("{}\n", val).into_bytes(), 0o444));
            }
            let alias = format!("usb:v{:04X}p{:04X}d{:04X}dc{:02X}dsc{:02X}dp{:02X}ic{:02X}isc{:02X}ip{:02X}in{:02X}", d.vid, d.pid, d.bcd, b(4), b(5), b(6), c, s, p, i);
            out.push(file(format!("{}/modalias", idir), format!("{}\n", alias).into_bytes(), 0o444));
            out.push(file(format!("{}/uevent", idir), format!("DEVTYPE=usb_interface\nPRODUCT={:x}/{:x}/{:x}\nTYPE={}/{}/{}\nINTERFACE={}/{}/{}\nMODALIAS={}\n", d.vid, d.pid, d.bcd, b(4), b(5), b(6), c, s, p, alias).into_bytes(), 0o644));
            out.push(Entry::Link(format!("{}/subsystem", idir), String::from("../../../../../../bus/usb")));
            out.push(Entry::Link(format!("/sys/bus/usb/devices/{}", ifname), format!("../../../{}/{}", rel, ifname)));
            keep.push((String::from("/sys/bus/usb/devices"), ifname));
        }
        out.push(Entry::Link(format!("/sys/bus/usb/devices/{}", name), format!("../../../{}", rel)));
        out.push(Entry::Link(format!("/sys/dev/char/189:{}", minor), format!("../../{}", rel)));
        keep.push((String::from("/sys/bus/usb/devices"), name.clone()));
        keep.push((format!("/sys/devices/pci0000:00/{}/{}", slot, hub), name.clone()));
        let dn = format!("{:03}", dev);
        keep.push((format!("/dev/bus/usb/{:03}", bus), dn.clone()));
        if d.internal {
            out.push(Entry::Node(format!("/dev/bus/usb/{:03}/{}", bus, dn), super::hwinfo::usb_rdev(bus, dev), 0o644));
        } else {
            out.push(Entry::NodeGid(format!("/dev/bus/usb/{:03}/{}", bus, dn), super::hwinfo::usb_rdev(bus, dev), PLUGDEV_GID, 0o664));
        }
        // the udev record: hydra-logind gives the node to the active session's user
        let rec = record(d, slot, 1_000_000);
        out.push(file(format!("/run/udev/data/c189:{}", minor), rec.db_text().into_bytes(), 0o644));
        records.push(format!("c189:{}", minor));
    }
    stale.push(Stale { dir: String::from("/run/udev/data"), prefix: String::from("c189:"), keep: records });
    (out, nodes, keep, stale)
}

/// Device `d`'s udev record (its database file, its announcements).
fn record(d: &GenDev, slot: &str, usec: u64) -> crate::lx::uevent::DevRecord {
    crate::lx::uevent::DevRecord {
        devpath: format!("/devices/pci0000:00/{}/usb{}/{}", slot, d.bus, d.sysname()),
        subsystem: "usb",
        devtype: Some("usb_device"),
        node: Some((format!("bus/usb/{:03}/{:03}", d.bus, d.dev), 189, d.minor())),
        props: props(d),
        tags: if d.internal { Vec::new() } else { alloc::vec!["uaccess"] },
        usec,
    }
}

/// "add" and "remove" for the devices that came and went.
fn announce(added: &[GenDev], removed: &[GenDev]) {
    let Some(slot) = super::hwinfo::xhci_slots().into_iter().next() else { return };
    let usec = crate::arch::pit::ticks() * 10_000;
    let gone: Vec<_> = removed.iter().filter(|d| d.dev != 0).map(|d| record(d, &slot, usec)).collect();
    if !gone.is_empty() {
        crate::lx::hotplug::announce_now("remove", &gone);
    }
    let new: Vec<_> = added.iter().map(|d| record(d, &slot, usec)).collect();
    if !new.is_empty() {
        crate::lx::hotplug::announce_now("add", &new);
    }
}
// w28-s end
