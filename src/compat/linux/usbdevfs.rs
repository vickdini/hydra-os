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
const EACCES: i64 = -13;
const ESRCH: i64 = -3;
const ENOMEM: i64 = -12;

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
/// w30-n: the sound service's readings of UAC2 devices' rates `(handle, uac::rate_mask)`
/// (`LX_SND_USB_RATES`), for card 1's choice ([`audio_card`]).
static RATE_REPORTS: Mutex<Vec<(u32, u64)>> = Mutex::new(Vec::new());
/// w30-n: card 1 as announced before a reading changed the choice (`Some`: the device task
/// announces the change).
static CARD_WAS: Mutex<Option<Option<(GenDev, usbgen::uac::UacOut)>>> = Mutex::new(None);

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
    // Review 1 (the KDE freeze lead): a hand-off call stops every other task until usb-driver
    // answers, and a program's control transfer may take 2 s (a device that NAKs): the whole
    // system stood still meanwhile. usbfs's callers hold no kernel lock (a file's YieldLock,
    // whose waiters give the kernel lock up), so the calls are queued: only the caller waits,
    // without being interrupted (the window part must not be reused under usb-driver's
    // feet). A poll (`poll_events`, maybe under the poller's locks) keeps the hand-off.
    let queued = !in_poll();
    let _w = if queued { service::hold_window_queued(ENDPOINT_USB_DEV) } else { service::hold_window(ENDPOINT_USB_DEV) };
    let base = usbdev_region(ENDPOINT_USBFS);
    {
        let w = service::window(ENDPOINT_USB_DEV).ok_or(EIO)?;
        if w.len() < base + USBDEV_REGION {
            return Err(EIO);
        }
        let n = input.len().min(USBDEV_REGION);
        w[base..base + n].copy_from_slice(&input[..n]);
    }
    let msg = crate::ipc::Message::with_args(label, args);
    // (review round 2, N3: only usb-driver's absence is ENODEV, which ends a file's device
    // for good; a busy request table or a timeout is EIO)
    let r = service::usbfs_caller(|| if queued { service::call_queued_uninterruptible(ENDPOINT_USB_DEV, msg, 400) } else { service::call(ENDPOINT_USB_DEV, msg, 400) }).map_err(|e| if e == ENODEV || e == ESRCH { ENODEV } else { EIO })?;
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

/// Tasks inside a file's `poll_events` (their driver calls stay hand-offs).
static POLLING: Mutex<Vec<u64>> = Mutex::new(Vec::new());

fn current_task() -> u64 {
    crate::task::SCHEDULER.lock().current_task_id().0
}

fn in_poll() -> bool {
    let me = current_task();
    POLLING.lock().contains(&me)
}

/// Runs `f` as a poll (see [`call`]).
fn as_poll<R>(f: impl FnOnce() -> R) -> R {
    let me = current_task();
    POLLING.lock().push(me);
    let r = f();
    let mut p = POLLING.lock();
    if let Some(i) = p.iter().rposition(|&t| t == me) {
        p.swap_remove(i);
    }
    r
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
        // (review 1: the records say their own lengths; a file that forgot a tag meanwhile
        // no longer misreads the records after it)
        let recs = isoch::parse_reaped(&w, a[0] as usize);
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
        RATE_REPORTS.lock().clear(); // w30-n: (handles are usb-driver's)
        WQ.wake_all();
        plug_changed();
        return;
    }
    if bits & USBDEV_SIGNAL_URB != 0 {
        URB_EVENTS.fetch_add(1, Ordering::AcqRel);
        WQ.wake_all();
        crate::ipc::service::notify(ENDPOINT_LX_SOUND, NOTIFY_USB_XFER);
        crate::ipc::service::notify(ENDPOINT_LX_VIDEO, NOTIFY_USB_XFER); // w30-u
    }
    if bits & USBDEV_SIGNAL_PLUG != 0 {
        plug_changed();
    }
}

static TASK: AtomicBool = AtomicBool::new(false);
static PENDING: AtomicBool = AtomicBool::new(false);

fn plug_changed() {
    // (review 1, A4: the sound service checks card 1's device at once)
    crate::ipc::service::notify(ENDPOINT_LX_SOUND, NOTIFY_USB_PLUG);
    crate::ipc::service::notify(ENDPOINT_LX_VIDEO, NOTIFY_USB_PLUG); // w30-u: the camera
    STALE_LIST.store(true, Ordering::Release);
    run_task();
}

/// The device task runs (again).
fn run_task() {
    PENDING.store(true, Ordering::Release);
    if !TASK.swap(true, Ordering::AcqRel) {
        crate::task::spawn("usb-devices", task, crate::task::TaskPriority::Normal);
    }
}

/// w30-n: `LX_SND_USB_RATES`: the sound service read USB audio device `handle`'s UAC2
/// rates (`mask`, `uac::rate_mask`; 0: forget the reading). When that changes card 1 (the
/// UAC2 device announced is one the service skips, or the other way round), the device
/// task rewrites card 1's files and announces the change (docs/usbfs.md section 2: before,
/// such a device stayed announced as card 1 while the service played on the next one).
pub fn uac2_report(handle: u32, mask: u64) -> i64 {
    if handle == 0 {
        return EINVAL;
    }
    let devs = DEVS.lock().clone();
    let was = audio_card(&devs);
    {
        let mut r = RATE_REPORTS.lock();
        if r.iter().any(|e| *e == (handle, mask)) {
            return 0;
        }
        r.retain(|(h, _)| *h != handle);
        if mask != 0 {
            r.push((handle, mask));
        }
    }
    let now = audio_card(&devs);
    if !same_card(&was, &now) {
        crate::kprintln!("[usbfs] card 1: the sound service's reading of device {} changes it ({:?} -> {:?})", handle, was.as_ref().map(|c| c.0.handle), now.as_ref().map(|c| c.0.handle));
        let mut w = CARD_WAS.lock();
        if w.is_none() {
            *w = Some(was);
        }
        drop(w);
        run_task();
    }
    0
}

/// w30-n: the same card 1 (device and stream rates).
fn same_card(a: &Option<(GenDev, usbgen::uac::UacOut)>, b: &Option<(GenDev, usbgen::uac::UacOut)>) -> bool {
    match (a, b) {
        (None, None) => true,
        (Some((x, xo)), Some((y, yo))) => x.handle == y.handle && x.gen == y.gen && xo.rates == yo.rates,
        _ => false,
    }
}

/// Reads the list again, rewrites the USB part of the device tree, announces the changes.
fn task() {
    loop {
        crate::task::sleep_ms(100);
        PENDING.store(false, Ordering::Release);
        crate::fs::blockdev::queued_io(|| {
            let old = DEVS.lock().clone();
            let (added, removed) = refresh();
            let new = DEVS.lock().clone();
            // (w30-n: the readings of devices that went are dropped)
            RATE_REPORTS.lock().retain(|(h, _)| new.iter().any(|d| d.handle == *h));
            let card_was = CARD_WAS.lock().take();
            super::devices::usb_rewrite();
            if !added.is_empty() || !removed.is_empty() || card_was.is_some() {
                WQ.wake_all();
                announce(&old, &new, &added, &removed, card_was);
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
        // (review round 2, N3: a failed call is not every device gone: the list stays and
        // is read again next time; only usb-driver's absence empties it)
        if r.as_ref().err() == Some(&ENODEV) && !crate::ipc::service::is_online(ENDPOINT_USB_DEV) && !old.is_empty() {
            DEVS.lock().clear();
            CLAIMS.lock().clear();
            return (Vec::new(), old);
        }
        STALE_LIST.store(true, Ordering::Release);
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
            if usbgen::other_face(d.internal, &d.confs) {
                continue;
            }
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
        // (review 1, U2: a failed allocation is ENOMEM, not the kernel's end)
        if addr == 0 || !crate::memory::vm::prefault_current(addr, len as u64, false) {
            return Err(EFAULT);
        }
        let mut v: Vec<u8> = Vec::new();
        v.try_reserve_exact(len).map_err(|_| ENOMEM)?;
        v.resize(len, 0);
        // SAFETY: the range was faulted in readable for the current process
        unsafe { core::ptr::copy_nonoverlapping(addr as *const u8, v.as_mut_ptr(), len) };
        Ok(v)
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
        // (review 1: reserved before the driver call, so two files cannot both claim while
        // the first one's call is under way; given back when the driver refuses)
        let reserved = {
            let mut c = CLAIMS.lock();
            if c.iter().any(|c| c.0 == self.handle && c.1 == iface && c.2 != self.file) {
                return EBUSY;
            }
            if c.iter().any(|c| c.0 == self.handle && c.1 == iface) {
                false
            } else {
                c.push((self.handle, iface, self.file));
                true
            }
        };
        let r = call(MSG_USBDEV_CLAIM, [self.handle as u64, config as u64, iface as u64 | (alt as u64) << 8, 0], &[], |_| 0);
        match r {
            Ok(_) => 0,
            Err(e) => {
                // (review 1, U7: a refused claim, also a SET_INTERFACE's new one, leaves no
                // claim of this file behind: the driver dropped its old one first)
                let _ = reserved;
                CLAIMS.lock().retain(|c| !(c.0 == self.handle && c.1 == iface && c.2 == self.file));
                e
            }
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

    fn forget(&self, tags: &[u32]) {
        let mut i = INFLIGHT.lock();
        let mut d = DONE.lock();
        for t in tags {
            i.remove(t);
            d.remove(t);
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
    // Review round 2 (N1): this waited only when no doorbell had rung since the last reap;
    // a doorbell nobody here reaps (none at boot: the counters start apart; the sound
    // service's transfers ring it too; URBs whose pieces were never sent reach no reap)
    // made every caller loop without sleeping, in the kernel, holding the kernel lock:
    // the machine hung. Now an unreaped doorbell is reaped here (the caller's next look
    // finds what came), and otherwise the caller always sleeps (2 ticks at most, the
    // doorbell wakes it).
    if URB_EVENTS.load(Ordering::Acquire) != REAPED_AT.load(Ordering::Acquire) {
        reap_driver();
        return true;
    }
    let mut ws = WaitSet::new();
    ws.add(QueueRef::Static(&WQ));
    ws.register();
    if URB_EVENTS.load(Ordering::Acquire) == REAPED_AT.load(Ordering::Acquire) {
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
                // (review 1, U10: after DROP_PRIVILEGES, as Linux: EACCES)
                if st.dropped {
                    return EACCES;
                }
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
                let mut st = self.st.lock();
                st.allowed_mask &= m;
                st.dropped = true;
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
                if st.dropped {
                    return EACCES; // (review 1, U10)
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
                    let r = st.sync_submit(&mem, &dev, current_task(), ep, len, data);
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
                        st.sync_result(&mem, &dev, current_task(), cancel)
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
            as_poll(|| st.progress(&self.kdev()));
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
        st.st_gid = if user_access(&self.dev) { PLUGDEV_GID } else { 0 };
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
            // (review 1, U9: no tag of this file is waited for any more)
            let mut i = INFLIGHT.lock();
            let tags: Vec<u32> = i.iter().filter(|(_, v)| v.0 == id).map(|(t, _)| *t).collect();
            let mut d = DONE.lock();
            for t in tags {
                i.remove(&t);
                d.remove(&t);
            }
            drop((i, d));
            // (review round 2, N3: a claim the tables still give this file, e.g. after a
            // disconnect, is given back too, else the interface stays EBUSY for others)
            if !CLAIMS.lock().iter().any(|c| c.2 == id) {
                return;
            }
        }
        crate::fs::fd::after_close(alloc::boxed::Box::new(move || {
            if !present(handle, gen) {
                st.gone = true;
            }
            st.close(&KDev { handle, file: id });
            let left: Vec<u8> = CLAIMS.lock().iter().filter(|c| c.0 == handle && c.2 == id).map(|c| c.1).collect();
            if !st.gone {
                for iface in left {
                    let _ = usbgen::Dev::release(&KDev { handle, file: id }, iface);
                }
            }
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

/// Review 1 (U3): whether the session user gets device `d`'s node (`plugdev`, `uaccess`), as
/// Ubuntu's rules give it: MTP and PTP devices (libmtp, libgphoto2), adb and fastboot
/// (android-udev-rules), smart-card readers (class 0x0B). Every other node stays
/// `0664 root:root` (a Wi-Fi stick, a Bluetooth controller, a USB network adapter: their
/// native drivers' devices are not the user's to drive).
fn user_access(d: &GenDev) -> bool {
    if d.internal {
        return false;
    }
    let (mtp, ptp, adb) = kinds(d);
    if mtp || ptp || adb {
        return true;
    }
    let conf = d.conf(d.config_value());
    usbgen::interfaces(&conf).iter().any(|(i, a, _)| *a == 0 && iface_class(&conf, *i).is_some_and(|c| c.0 == 0x0B))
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
        } else if user_access(d) {
            out.push(Entry::NodeGid(format!("/dev/bus/usb/{:03}/{}", bus, dn), super::hwinfo::usb_rdev(bus, dev), PLUGDEV_GID, 0o664));
        } else {
            // (review 1, U3: Ubuntu's default, root:root 0664)
            out.push(Entry::Node(format!("/dev/bus/usb/{:03}/{}", bus, dn), super::hwinfo::usb_rdev(bus, dev), 0o664));
        }
        // the udev record: hydra-logind gives the node to the active session's user
        let rec = record(d, slot, 1_000_000);
        out.push(file(format!("/run/udev/data/c189:{}", minor), rec.db_text().into_bytes(), 0o644));
        records.push(format!("c189:{}", minor));
    }
    stale.push(Stale { dir: String::from("/run/udev/data"), prefix: String::from("c189:"), keep: records });
    sound_entries(&list, slot, &mut out, &mut stale);
    super::v4l2dev::entries(&list, slot, &mut out, &mut stale); // w30-u
    (out, nodes, keep, stale)
}

/// w28-s: the USB audio device that is ALSA card 1, as the sound service picks it
/// (`userland/drivers/sound-server/src/usbaudio.rs`: the first with a 16-bit stereo playback
/// stream), and that stream.
/// (Review 1, A7: the lowest handle, the device plugged in first, as the sound service
/// chooses: `usbaudio::find`.)
pub fn audio_card(list: &[GenDev]) -> Option<(GenDev, usbgen::uac::UacOut)> {
    // (review round 2, R1: the sound service's choice, `uac::pick`)
    let mut cands: Vec<(GenDev, usbgen::uac::UacOut)> = Vec::new();
    for d in list {
        if d.internal || d.dev == 0 {
            continue;
        }
        let conf = d.confs.first().cloned().unwrap_or_default();
        if let Some(o) = usbgen::uac::find_playback(&conf) {
            cands.push((d.clone(), o));
        }
    }
    let mut keys: Vec<(u32, usbgen::uac::UacOut)> = cands.iter().map(|(d, o)| (d.handle, o.clone())).collect();
    // w30-n: the sound service's readings of UAC2 rates: a device it skips is not card 1,
    // one it read has those rates (`/proc/asound/card1/stream0`)
    usbgen::uac::apply_reports(&mut keys, &RATE_REPORTS.lock());
    let i = usbgen::uac::pick(&keys, true)?;
    let (h, o) = keys.swap_remove(i);
    let d = cands.into_iter().find(|(d, _)| d.handle == h)?.0;
    Some((d, o))
}

/// Card 1's sysfs path below `/sys` (under its AudioControl interface, as Linux).
fn card1_path(d: &GenDev, o: &usbgen::uac::UacOut, slot: &str) -> String {
    let name = d.sysname();
    format!("devices/pci0000:00/{}/usb{}/{}/{}:{}.{}/sound/card1", slot, d.bus, name, name, d.config_value(), o.ac_iface)
}

/// Card 1's nodes: (name, minor).
const CARD1_NODES: [(&str, u32); 2] = [("controlC1", 32), ("pcmC1D0p", 48)];

/// Card 1's udev records: the card, then its nodes.
fn sound_records(d: &GenDev, o: &usbgen::uac::UacOut, slot: &str, usec: u64) -> Vec<crate::lx::uevent::DevRecord> {
    let p = |k: &str, v: String| (String::from(k), v);
    let id_path = format!("pci-{}-usb-0:{}:{}.{}", slot, d.sysname().split_once('-').map_or("1", |x| x.1), d.config_value(), o.ac_iface);
    let tag: String = id_path.chars().map(|c| if c.is_ascii_alphanumeric() { c } else { '_' }).collect();
    let model = if d.strings[1].is_empty() { String::from("USB_Audio") } else { d.strings[1].replace(' ', "_") };
    let vendor = if d.strings[0].is_empty() { format!("{:04x}", d.vid) } else { d.strings[0].replace(' ', "_") };
    let card = format!("/{}", card1_path(d, o, slot));
    let mut props = alloc::vec![
        p("ID_PATH", id_path.clone()),
        p("ID_PATH_TAG", tag.clone()),
        p("SOUND_INITIALIZED", String::from("1")),
        p("ID_BUS", String::from("usb")),
        p("ID_VENDOR_ID", format!("{:04x}", d.vid)),
        p("ID_MODEL_ID", format!("{:04x}", d.pid)),
        p("ID_VENDOR", vendor),
        p("ID_MODEL", model),
        p("ID_ID", format!("usb-{:04x}_{:04x}-{:02x}", d.vid, d.pid, o.ac_iface)),
        p("ID_USB_INTERFACE_NUM", format!("{:02x}", o.ac_iface)),
        p("ID_USB_DRIVER", String::from("snd-usb-audio")),
    ];
    let lower = d.strings[1].to_ascii_lowercase();
    if lower.contains("headset") {
        props.push(p("SOUND_FORM_FACTOR", String::from("headset")));
    } else if lower.contains("speaker") {
        props.push(p("SOUND_FORM_FACTOR", String::from("speaker")));
    }
    let mut v = alloc::vec![crate::lx::uevent::DevRecord { devpath: card.clone(), subsystem: "sound", devtype: None, node: None, props, tags: alloc::vec!["seat"], usec }];
    for (name, minor) in CARD1_NODES {
        v.push(crate::lx::uevent::DevRecord {
            devpath: format!("{}/{}", card, name),
            subsystem: "sound",
            devtype: None,
            node: Some((format!("snd/{}", name), 116, minor)),
            props: alloc::vec![p("ID_PATH", id_path.clone()), p("ID_PATH_TAG", tag.clone())],
            tags: alloc::vec!["seat", "uaccess"],
            usec,
        });
    }
    v
}

/// Card 1's sysfs files, nodes and udev records; the stale lists take them away with the
/// device.
fn sound_entries(list: &[GenDev], slot: &str, out: &mut Vec<Entry>, stale: &mut Vec<Stale>) {
    let card = audio_card(list);
    let mut keep_class: Vec<String> = Vec::new();
    let mut keep_snd: Vec<String> = Vec::new();
    let mut keep_char: Vec<String> = Vec::new();
    let mut keep_db: Vec<String> = Vec::new();
    if let Some((d, o)) = card.as_ref() {
        let rel = card1_path(d, o, slot);
        let cdir = format!("/sys/{}", rel);
        let id = usbgen::uac::card_id(if d.strings[1].is_empty() { "USB Audio" } else { &d.strings[1] });
        out.push(file(format!("{}/uevent", cdir), "", 0o644));
        out.push(file(format!("{}/id", cdir), format!("{}\n", id), 0o444));
        out.push(file(format!("{}/number", cdir), "1\n", 0o444));
        out.push(Entry::Link(format!("{}/subsystem", cdir), String::from("../../../../../../../../class/sound")));
        out.push(Entry::Link(format!("{}/device", cdir), format!("../../../{}:{}.{}", d.sysname(), d.config_value(), o.ac_iface)));
        out.push(Entry::Link(String::from("/sys/class/sound/card1"), format!("../../{}", rel)));
        keep_class.push(String::from("card1"));
        for (name, minor) in CARD1_NODES {
            let ndir = format!("{}/{}", cdir, name);
            out.push(file(format!("{}/uevent", ndir), format!("MAJOR=116\nMINOR={}\nDEVNAME=snd/{}\n", minor, name), 0o644));
            out.push(file(format!("{}/dev", ndir), format!("116:{}\n", minor), 0o444));
            if name.starts_with("pcm") {
                out.push(file(format!("{}/pcm_class", ndir), "generic\n", 0o444));
            }
            out.push(Entry::Link(format!("{}/subsystem", ndir), String::from("../../../../../../../../../class/sound")));
            out.push(Entry::Link(format!("{}/device", ndir), String::from("../../card1")));
            out.push(Entry::Link(format!("/sys/class/sound/{}", name), format!("../../{}/{}", rel, name)));
            out.push(Entry::Link(format!("/sys/dev/char/116:{}", minor), format!("../../{}/{}", rel, name)));
            // anyone may play sound, as card 0 (the desktop's user owns the seat)
            out.push(Entry::NodeGid(format!("/dev/snd/{}", name), super::chardev::makedev(116, minor as u64), 29, 0o666));
            keep_class.push(String::from(name));
            keep_snd.push(String::from(name));
            keep_char.push(format!("116:{}", minor));
        }
        for rec in sound_records(d, o, slot, 1_000_000) {
            out.push(file(format!("/run/udev/data/{}", rec.db_name()), rec.db_text().into_bytes(), 0o644));
            keep_db.push(rec.db_name());
        }
        // (/proc/asound/card1: lx-proc's names, the text from asound_text)
    }
    stale.push(Stale { dir: String::from("/sys/class/sound"), prefix: String::from("card1"), keep: keep_class.iter().filter(|n| n.as_str() == "card1").cloned().collect() });
    for (name, minor) in CARD1_NODES {
        let k = |v: &Vec<String>, n: &str| v.iter().filter(|x| x.as_str() == n).cloned().collect::<Vec<String>>();
        stale.push(Stale { dir: String::from("/sys/class/sound"), prefix: String::from(name), keep: k(&keep_class, name) });
        stale.push(Stale { dir: String::from("/dev/snd"), prefix: String::from(name), keep: k(&keep_snd, name) });
        stale.push(Stale { dir: String::from("/sys/dev/char"), prefix: format!("116:{}", minor), keep: k(&keep_char, &format!("116:{}", minor)) });
        stale.push(Stale { dir: String::from("/run/udev/data"), prefix: format!("c116:{}", minor), keep: k(&keep_db, &format!("c116:{}", minor)) });
    }
    stale.push(Stale { dir: String::from("/run/udev/data"), prefix: String::from("+sound:card1"), keep: keep_db.iter().filter(|n| n.starts_with('+')).cloned().collect() });
}

/// w28-s: the text of card 1's `/proc/asound` files (`path` after `/proc/asound/`), and its
/// lines of the shared ones (`cards`, `devices`, `pcm`); `None`: not card 1's.
pub fn asound_text(path: &str) -> Option<String> {
    let (d, o) = audio_card(&DEVS.lock())?;
    let product = if d.strings[1].is_empty() { String::from("USB Audio") } else { d.strings[1].clone() };
    let id = usbgen::uac::card_id(&product);
    let speed = match d.speed {
        3 => "high speed",
        4.. => "super speed",
        _ => "full speed",
    };
    Some(match path {
        "cards" => format!(" 1 [{:<15}]: USB-Audio - {}\n                      {} {} at usb-hydra-{}, {}\n", id, product, d.strings[0], product, d.sysname(), speed),
        "devices" => String::from(" 32: [ 1]   : control\n 48: [ 1- 0]: digital audio playback\n"),
        "pcm" => String::from("01-00: USB Audio : USB Audio : playback 1\n"),
        "card1/id" => format!("{}\n", id),
        "card1/usbid" => format!("{:04x}:{:04x}\n", d.vid, d.pid),
        "card1/stream0" => format!(
            "{} {} at usb-hydra-{}, {}\n\nPlayback:\n  Interface {}\n    Altset {}\n    Format: S16_LE\n    Channels: 2\n    Endpoint: {:#04x} (OUT)\n    Rates: {}\n",
            d.strings[0],
            product,
            d.sysname(),
            speed,
            o.iface,
            o.alt,
            o.ep,
            if o.rates.is_empty() { String::from("(the clock's)") } else { o.rates.iter().map(|r| format!("{}", r)).collect::<Vec<_>>().join(", ") }
        ),
        "card1/pcm0p/info" | "card1/pcm0p/sub0/info" => String::from("card: 1\ndevice: 0\nsubdevice: 0\nstream: PLAYBACK\nid: USB Audio\nname: USB Audio\nsubname: subdevice #0\nclass: 0\nsubclass: 0\nsubdevices_count: 1\nsubdevices_avail: 1\n"),
        "card1/pcm0p/sub0/status" | "card1/pcm0p/sub0/hw_params" | "card1/pcm0p/sub0/sw_params" => String::from("closed\n"),
        _ => return None,
    })
}

/// Device `d`'s udev record (its database file, its announcements).
fn record(d: &GenDev, slot: &str, usec: u64) -> crate::lx::uevent::DevRecord {
    crate::lx::uevent::DevRecord {
        devpath: format!("/devices/pci0000:00/{}/usb{}/{}", slot, d.bus, d.sysname()),
        subsystem: "usb",
        devtype: Some("usb_device"),
        node: Some((format!("bus/usb/{:03}/{:03}", d.bus, d.dev), 189, d.minor())),
        props: props(d),
        tags: if user_access(d) { alloc::vec!["uaccess"] } else { Vec::new() },
        usec,
    }
}

/// "add" and "remove" for the devices that came and went.
/// (Review 1, A7: card 1 is the whole list's choice before and after, not the changed
/// devices': a second USB audio device plugged in or out leaves the first one's card alone.)
/// (w30-n: `card_was`, card 1 before a reading of the sound service changed it, when one did.)
fn announce(old: &[GenDev], new_list: &[GenDev], added: &[GenDev], removed: &[GenDev], card_was: Option<Option<(GenDev, usbgen::uac::UacOut)>>) {
    let Some(slot) = super::hwinfo::xhci_slots().into_iter().next() else { return };
    let usec = crate::arch::pit::ticks() * 10_000;
    let (was, now) = (card_was.unwrap_or_else(|| audio_card(old)), audio_card(new_list));
    let same = matches!((&was, &now), (Some((a, _)), Some((b, _))) if a.handle == b.handle && a.gen == b.gen);
    // (w28-s: card 1's records go before its device, and come after it; w30-u: the
    // camera's video0 too)
    let (video_gone, video_new) = super::v4l2dev::announce(old, new_list, &slot, usec);
    let mut gone: Vec<_> = video_gone;
    if let (false, Some((d, o))) = (same, was.as_ref()) {
        let mut recs = sound_records(d, o, &slot, usec);
        recs.reverse();
        gone.extend(recs);
    }
    gone.extend(removed.iter().filter(|d| d.dev != 0).map(|d| record(d, &slot, usec)));
    if !gone.is_empty() {
        crate::lx::hotplug::announce_now("remove", &gone);
    }
    let mut new: Vec<_> = added.iter().map(|d| record(d, &slot, usec)).collect();
    if let (false, Some((d, o))) = (same, now.as_ref()) {
        new.extend(sound_records(d, o, &slot, usec));
    }
    new.extend(video_new);
    if !new.is_empty() {
        crate::lx::hotplug::announce_now("add", &new);
    }
}
// w28-s end
