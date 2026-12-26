// w26-d begin (the whole file)
#![allow(missing_docs)] // (record fields as in docs/printing.md)
//! # USB printers for Linux programs (group 26-D, docs/printing.md)
//!
//! The printer class driver (`userland/drivers/usb-printer`, [`ENDPOINT_USB_LP`]) drives the
//! printers; this file gives them their Linux faces:
//!
//! - **usbfs** on the printer's `/dev/bus/usb/BBB/DDD` (major 189): what libusb uses, and so
//!   CUPS' `usb` backend (Ubuntu builds it with libusb). Reads return the descriptors; the
//!   `USBDEVFS_*` ioctls run through the URB machine of [`super::usbfs`]. Other devices'
//!   nodes stay read-only ([`super::hwinfo::usb_open`]).
//! - **usblp**: `/dev/usb/lpN` (major 180, group lp): `write` prints, `read` returns what the
//!   printer sent, and Linux's `LPIOC_*` / `LPGETSTATUS` ioctls.
//! - **sysfs**: the printer's USB device and interface directories (with `descriptors`,
//!   `uevent`, the `usbmisc/lpN` class device) next to the USB disks', so libusb's (libudev's)
//!   enumeration finds it ([`usb_printer_entries`], called by `hwinfo`).
//!
//! The driver's list is read again when it rings its doorbell ([`on_signal`]: a printer came
//! or went), in a kernel task, which then rewrites the USB part of the device tree.

use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use alloc::format;
use spin::Mutex;

use super::chardev::{makedev, CharDevice};
use super::hwinfo::{Entry, Stale, UsbDisk};
use super::usbfs::{self, Claims, LpDriver, Owners, PrinterPort, UserMem, Usbfs};
use crate::sync::YieldLock;

/// The class driver's descriptor rules (the device ID's length, both byte orders), shared
/// with it.
#[allow(dead_code, missing_docs)]
#[path = "../../../userland/drivers/usb-printer/src/class.rs"]
mod lpclass;
use crate::ipc::protocol::*;
use crate::task::wait::WaitSet;

const EINTR: i64 = -4;
const EIO: i64 = -5;
const ENXIO: i64 = -6;
const EAGAIN: i64 = -11;
const EFAULT: i64 = -14;
const ENODEV: i64 = -19;
const EINVAL: i64 = -22;
const ENOTTY: i64 = -25;
const EBUSY: i64 = -16;
const ETIMEDOUT: i64 = -110;

/// usblp's major (`/dev/usb/lpN`).
pub const LP_MAJOR: u64 = 180;
/// Group `lp` (Ubuntu's fixed GID 7) owns `/dev/usb/lpN`.
const LP_GID: u32 = 7;

/// A printer of the driver's list, with what the device files need.
#[derive(Clone, Debug, Default)]
pub struct Printer {
    pub id: u32,
    pub vid: u16,
    pub pid: u16,
    pub bcd: u16,
    pub iface: u8,
    pub alt: u8,
    pub protocol: u8,
    pub ep_out: u8,
    pub ep_in: u8,
    pub config_value: u8,
    pub speed: u8,
    pub root_port: u8,
    pub tier: u8,
    pub route: u32,
    pub mps_out: u16,
    pub mps_in: u16,
    /// Device descriptor, then the configuration descriptors.
    pub desc: Vec<u8>,
    pub strings: [String; 3],
    /// The IEEE 1284 device ID's text (sysfs `ieee1284_id`, as Linux's usblp shows it).
    pub ieee1284: Vec<u8>,
    /// Where `hwinfo` placed it: bus, device number (0: not placed yet).
    pub bus: u32,
    pub dev: u32,
}

impl Printer {
    fn port(&self) -> PrinterPort {
        PrinterPort { id: self.id, config_value: self.config_value, iface: self.iface, alt: self.alt, ep_out: self.ep_out, ep_in: self.ep_in, speed: self.speed }
    }
    fn minor(&self) -> u32 {
        (self.bus - 1) * 128 + self.dev - 1
    }
}

/// The printers (from the driver's last list), in the driver's order: `lpN` is the Nth.
static PRINTERS: Mutex<Vec<Printer>> = Mutex::new(Vec::new());

// ---------------------------------------------------------------------------------------
// Calls to the driver
// ---------------------------------------------------------------------------------------

/// One request to the printer driver: data `input` at the window's start, the reply, and
/// the first `out(reply)` bytes of the window afterwards.
fn call(label: u32, args: [u64; 4], input: &[u8], out: impl Fn(&[u64; 4]) -> usize) -> Result<([u64; 4], Vec<u8>), i64> {
    use crate::ipc::service;
    if !service::is_online(ENDPOINT_USB_LP) {
        return Err(ENODEV);
    }
    let _w = service::hold_window(ENDPOINT_USB_LP);
    if !input.is_empty() {
        let w = service::window(ENDPOINT_USB_LP).ok_or(EIO)?;
        let n = input.len().min(w.len());
        w[..n].copy_from_slice(&input[..n]);
    }
    let r = service::call(ENDPOINT_USB_LP, crate::ipc::Message::with_args(label, args), 300).map_err(|e| if e == ETIMEDOUT { EIO } else { ENODEV })?;
    if r.label != MSG_USBLP_REPLY {
        return Err(EIO);
    }
    if (r.args[0] as i64) < 0 {
        return Err(r.args[0] as i64);
    }
    let n = out(&r.args);
    let data = if n > 0 {
        let w = service::window(ENDPOINT_USB_LP).ok_or(EIO)?;
        w[..n.min(w.len())].to_vec()
    } else {
        Vec::new()
    };
    Ok((r.args, data))
}

/// The driver, for one printer.
struct Drv(u32);

impl LpDriver for Drv {
    fn write(&self, data: &[u8]) -> Result<(usize, u64, u64), i64> {
        let n = data.len().min(128 * 1024);
        let (a, _) = call(MSG_USBLP_WRITE, [self.0 as u64, n as u64, 0, 0], &data[..n], |_| 0)?;
        Ok((a[0] as usize, a[1], a[2]))
    }
    fn state(&self) -> Result<(u64, u64, usize), i64> {
        let (a, _) = call(MSG_USBLP_STATE, [self.0 as u64, 0, 0, 0], &[], |_| 0)?;
        Ok((a[0], a[1], a[2] as usize))
    }
    fn read(&self, cap: usize) -> Result<Vec<u8>, i64> {
        let cap = cap.min(64 * 1024);
        call(MSG_USBLP_READ, [self.0 as u64, cap as u64, 0, 0], &[], |a| (a[0] as usize).min(cap)).map(|r| r.1)
    }
    fn control(&self, setup: [u8; 8], out: &[u8], timeout_ms: u32) -> Result<Vec<u8>, i64> {
        let len = u16::from_le_bytes([setup[6], setup[7]]) as usize;
        let input = setup[0] & 0x80 != 0;
        call(MSG_USBLP_CONTROL, [self.0 as u64, u64::from_le_bytes(setup), timeout_ms.clamp(1, 2000) as u64, 0], out, |a| if input { (a[0] as usize).min(len) } else { 0 }).map(|r| r.1)
    }
    fn flush(&self) -> Result<usize, i64> {
        call(MSG_USBLP_FLUSH, [self.0 as u64, 0, 0, 0], &[], |_| 0).map(|r| r.0[0] as usize)
    }
}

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

/// The text of a raw `GET_DEVICE_ID` answer (its length as the class driver reads it: big
/// endian, else little endian, else all of it), printable ASCII only, at most 1022 bytes.
fn device_id_text(d: &[u8]) -> Vec<u8> {
    lpclass::device_id_text(d).unwrap_or(&[]).iter().copied().filter(|c| (0x20..0x7F).contains(c)).collect()
}

/// Who holds each printer (a usbfs claim or an open `/dev/usb/lpN`).
static OWNERS: Mutex<Owners> = Mutex::new(Owners::new());

/// [`OWNERS`] (each look a short lock).
struct KClaims;

impl Claims for KClaims {
    fn take(&self, printer: u32, who: u64) -> bool {
        OWNERS.lock().take(printer, who)
    }
    fn free(&self, printer: u32, who: u64) {
        OWNERS.lock().free(printer, who)
    }
}

/// Device numbers given to printers (by driver id), kept while the printer is there, so a
/// stick coming or going does not renumber it.
static DEVNUMS: Mutex<Vec<(u32, u32, u32)>> = Mutex::new(Vec::new());

/// Reads the driver's list again (and each printer's descriptors and strings). Keeps the
/// places `hwinfo` gave the printers that are still there.
pub fn refresh() {
    let Ok((a, recs)) = call(MSG_USBLP_LIST, [0; 4], &[], |a| (a[0] as usize) * USBLP_RECORD) else {
        let mut p = PRINTERS.lock();
        if !p.is_empty() {
            crate::kprintln!("[usblp] the printer driver is not there: {} printer(s) dropped", p.len());
            p.clear();
        }
        return;
    };
    let old = PRINTERS.lock().clone();
    let mut list = Vec::new();
    for i in 0..(a[0] as usize).min(8) {
        let r = &recs[i * USBLP_RECORD..(i + 1) * USBLP_RECORD];
        let le16 = |at: usize| u16::from_le_bytes([r[at], r[at + 1]]);
        let le32 = |at: usize| u32::from_le_bytes([r[at], r[at + 1], r[at + 2], r[at + 3]]);
        let id = le32(0);
        let mut p = Printer {
            id,
            vid: le16(4),
            pid: le16(6),
            bcd: le16(8),
            iface: r[10],
            alt: r[11],
            protocol: r[12],
            ep_out: r[13],
            ep_in: r[14],
            config_value: r[15],
            speed: r[16],
            root_port: r[17],
            tier: r[18],
            route: le32(20),
            mps_out: le16(24),
            mps_in: le16(26),
            ..Default::default()
        };
        if let Some(o) = old.iter().find(|o| o.id == id) {
            p.desc = o.desc.clone();
            p.strings = o.strings.clone();
            p.ieee1284 = o.ieee1284.clone();
            p.bus = o.bus;
            p.dev = o.dev;
        } else {
            if let Ok((_, d)) = call(MSG_USBLP_DESC, [id as u64, 0, 0, 0], &[], |a| a[0] as usize) {
                p.desc = d;
            }
            if let Ok((_, s)) = call(MSG_USBLP_STRINGS, [id as u64, 0, 0, 0], &[], |a| a[0] as usize) {
                for (k, part) in s.split(|&c| c == 0).take(3).enumerate() {
                    p.strings[k] = part.iter().map(|&c| if (0x20..0x7F).contains(&c) { c as char } else { '?' }).collect();
                }
            }
            if let Ok((_, d)) = call(MSG_USBLP_DEVID, [id as u64, 0, 0, 0], &[], |a| a[0] as usize) {
                p.ieee1284 = device_id_text(&d);
            }
            crate::kprintln!("[usblp] printer {}: {:04x}:{:04x} {} {} (interface {}, protocol {})", id, p.vid, p.pid, p.strings[0], p.strings[1], p.iface, p.protocol);
        }
        list.push(p);
    }
    for o in &old {
        if !list.iter().any(|p| p.id == o.id) {
            crate::kprintln!("[usblp] printer {} ({:04x}:{:04x}) gone", o.id, o.vid, o.pid);
        }
    }
    *PRINTERS.lock() = list;
}

static TASK: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);
static PENDING: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);

/// The driver's doorbell (or its end): the list is read again in a task (the hook runs
/// inside the driver's own call, which must not wait for the driver).
pub fn on_signal(_bits: u64) {
    use core::sync::atomic::Ordering;
    PENDING.store(true, Ordering::Release);
    if !TASK.swap(true, Ordering::AcqRel) {
        crate::task::spawn("usb-printers", task, crate::task::TaskPriority::Normal);
    }
}

fn task() {
    use core::sync::atomic::Ordering;
    loop {
        crate::task::sleep_ms(100);
        PENDING.store(false, Ordering::Release);
        crate::fs::blockdev::queued_io(|| {
            refresh();
            super::devices::usb_rewrite();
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

// ---------------------------------------------------------------------------------------
// sysfs and /dev
// ---------------------------------------------------------------------------------------

fn file(path: String, content: impl Into<Vec<u8>>, mode: u32) -> Entry {
    Entry::File(path, content.into(), mode)
}

/// The printers' entries for the USB part of the device tree: on controller 0's buses
/// (bus 1 below SuperSpeed, bus 2 for it), with device numbers from 64 up that each
/// printer keeps while it is there (the disks, `hwinfo::usb_entries`, count from 2). Also the descriptors each printer's usbfs node reads
/// (`(minor, bytes)`); the printers' places are noted for [`open_usbfs`].
pub fn usb_printer_entries(controllers: &[String], _disks: &[(usize, UsbDisk)]) -> (Vec<Entry>, Vec<(u32, Vec<u8>)>, Vec<Stale>) {
    let mut out = Vec::new();
    let mut nodes = Vec::new();
    let mut stale = Vec::new();
    let Some(slot) = controllers.first() else { return (out, nodes, stale) };
    let mut list = PRINTERS.lock();
    // Device numbers: each printer keeps the one it got (as Linux gives one per device at
    // its arrival); a new one takes the lowest free number from 64 up, apart from the
    // disks' (numbered from 2 by `hwinfo`), so no disk coming or going moves it.
    let mut nums = DEVNUMS.lock();
    nums.retain(|e| list.iter().any(|p| p.id == e.0));
    for (n, p) in list.iter_mut().enumerate() {
        let sup = p.speed >= 4;
        let bus = if sup { 2u32 } else { 1 };
        let dev = match nums.iter().find(|e| e.0 == p.id && e.1 == bus) {
            Some(e) => e.2,
            None => match (64u32..128).find(|d| !nums.iter().any(|e| e.1 == bus && e.2 == *d)) {
                Some(d) => {
                    nums.push((p.id, bus, d));
                    d
                }
                None => {
                    // (64 printers on one bus: no number left; none is shared)
                    crate::kprintln!("[usblp] printer {}: no device number left on bus {}: no device files", p.id, bus);
                    p.bus = 0;
                    p.dev = 0;
                    continue;
                }
            },
        };
        p.bus = bus;
        p.dev = dev;
        let mut path = format!("{}", p.root_port.max(1));
        for t in 0..p.tier.min(5) {
            path.push_str(&format!(".{}", (p.route >> (4 * t as u32)) & 0xF));
        }
        let name = format!("{}-{}", bus, path);
        let hub = format!("usb{}", bus);
        let ddir = format!("/sys/devices/pci0000:00/{}/{}/{}", slot, hub, name);
        let minor = p.minor();
        nodes.push((minor, p.desc.clone()));
        let dd = &p.desc;
        let b = |at: usize| dd.get(at).copied().unwrap_or(0);
        let (class, sub, proto, mps0) = (b(4), b(5), b(6), b(7));
        let version = if sup { " 3.00" } else if b(3) == 2 && b(2) >= 0x10 { " 2.10" } else { " 2.00" };
        let speed = match p.speed {
            1 => "12",
            2 => "1.5",
            3 => "480",
            4 => "5000",
            5 => "10000",
            _ => "480",
        };
        let nconf = b(17).max(1);
        // the configuration in use: its interface count, attributes, power
        let conf = dd.get(18..).unwrap_or(&[]);
        let (nif, attr, power) = if conf.len() >= 9 { (conf[4], conf[7], conf[8]) } else { (1, 0xC0, 50) };
        let mut attrs: Vec<(&str, String)> = alloc::vec![
            ("idVendor", format!("{:04x}\n", p.vid)),
            ("idProduct", format!("{:04x}\n", p.pid)),
            ("bcdDevice", format!("{:04x}\n", p.bcd)),
            ("bDeviceClass", format!("{:02x}\n", class)),
            ("bDeviceSubClass", format!("{:02x}\n", sub)),
            ("bDeviceProtocol", format!("{:02x}\n", proto)),
            ("bNumConfigurations", format!("{}\n", nconf)),
            ("bConfigurationValue", format!("{}\n", p.config_value)),
            ("bNumInterfaces", format!("{:2}\n", nif)),
            ("bMaxPacketSize0", format!("{}\n", mps0)),
            ("bmAttributes", format!("{:02x}\n", attr)),
            ("bMaxPower", format!("{}mA\n", power as u32 * if sup { 8 } else { 2 })),
            ("busnum", format!("{}\n", bus)),
            ("devnum", format!("{}\n", dev)),
            ("devpath", format!("{}\n", path)),
            ("speed", format!("{}\n", speed)),
            ("version", format!("{}\n", version)),
            ("maxchild", String::from("0\n")),
            ("authorized", String::from("1\n")),
            ("configuration", String::from("\n")),
            ("rx_lanes", String::from("1\n")),
            ("tx_lanes", String::from("1\n")),
            ("removable", String::from("removable\n")),
        ];
        for (k, s) in ["manufacturer", "product", "serial"].iter().zip(p.strings.iter()) {
            if !s.is_empty() {
                attrs.push((k, format!("{}\n", s)));
            }
        }
        for (k, v) in attrs {
            out.push(file(format!("{}/{}", ddir, k), v.into_bytes(), 0o444));
        }
        out.push(file(format!("{}/descriptors", ddir), p.desc.clone(), 0o444));
        out.push(file(
            format!("{}/uevent", ddir),
            format!("MAJOR=189\nMINOR={}\nDEVNAME=bus/usb/{:03}/{:03}\nDEVTYPE=usb_device\nDRIVER=usb\nPRODUCT={:x}/{:x}/{:x}\nTYPE={}/{}/{}\nBUSNUM={:03}\nDEVNUM={:03}\n", minor, bus, dev, p.vid, p.pid, p.bcd, class, sub, proto, bus, dev, ).into_bytes(),
            0o644,
        ));
        out.push(Entry::Link(format!("{}/subsystem", ddir), String::from("../../../../../bus/usb")));
        out.push(Entry::Link(format!("{}/driver", ddir), String::from("../../../../../bus/usb/drivers/usb")));
        let ifname = format!("{}:{}.{}", name, p.config_value, p.iface);
        let idir = format!("{}/{}", ddir, ifname);
        let neps = 1 + (p.ep_in != 0) as u8;
        for (k, v) in [
            ("bInterfaceClass", String::from("07")),
            ("bInterfaceSubClass", String::from("01")),
            ("bInterfaceProtocol", format!("{:02x}", p.protocol)),
            ("bInterfaceNumber", format!("{:02x}", p.iface)),
            ("bAlternateSetting", format!("{:2}", p.alt)),
            ("bNumEndpoints", format!("{:02x}", neps)),
        ] {
            out.push(file(format!("{}/{}", idir, k), format!("{}\n", v).into_bytes(), 0o444));
        }
        let alias = format!("usb:v{:04X}p{:04X}d{:04X}dc{:02X}dsc{:02X}dp{:02X}ic07isc01ip{:02X}in{:02X}", p.vid, p.pid, p.bcd, class, sub, proto, p.protocol, p.iface);
        out.push(file(format!("{}/modalias", idir), format!("{}\n", alias).into_bytes(), 0o444));
        out.push(file(format!("{}/uevent", idir), format!("DEVTYPE=usb_interface\nDRIVER=usblp\nPRODUCT={:x}/{:x}/{:x}\nTYPE={}/{}/{}\nINTERFACE=7/1/{}\nMODALIAS={}\n", p.vid, p.pid, p.bcd, class, sub, proto, p.protocol, alias).into_bytes(), 0o644));
        let mut id = p.ieee1284.clone();
        id.push(b'\n');
        out.push(file(format!("{}/ieee1284_id", idir), id, 0o444));
        out.push(Entry::Link(format!("{}/subsystem", idir), String::from("../../../../../../bus/usb")));
        out.push(Entry::Link(format!("{}/driver", idir), String::from("../../../../../../bus/usb/drivers/usblp")));
        // the usblp class device
        let lp = format!("lp{}", n);
        let cdir = format!("{}/usbmisc/{}", idir, lp);
        out.push(file(format!("{}/dev", cdir), format!("{}:{}\n", LP_MAJOR, n).into_bytes(), 0o444));
        out.push(file(format!("{}/uevent", cdir), format!("MAJOR={}\nMINOR={}\nDEVNAME=usb/{}\n", LP_MAJOR, n, lp).into_bytes(), 0o644));
        out.push(Entry::Link(format!("{}/subsystem", cdir), String::from("../../../../../../../../class/usbmisc")));
        out.push(Entry::Link(format!("{}/device", cdir), String::from("../..")));
        out.push(Entry::Link(format!("/sys/class/usbmisc/{}", lp), format!("../../devices/pci0000:00/{}/{}/{}/{}/usbmisc/{}", slot, hub, name, ifname, lp)));
        out.push(Entry::Link(format!("/sys/dev/char/{}:{}", LP_MAJOR, n), format!("../../devices/pci0000:00/{}/{}/{}/{}/usbmisc/{}", slot, hub, name, ifname, lp)));
        out.push(Entry::Link(format!("/sys/bus/usb/devices/{}", name), format!("../../../devices/pci0000:00/{}/{}/{}", slot, hub, name)));
        out.push(Entry::Link(format!("/sys/bus/usb/devices/{}", ifname), format!("../../../devices/pci0000:00/{}/{}/{}/{}", slot, hub, name, ifname)));
        out.push(Entry::NodeGid(format!("/dev/bus/usb/{:03}/{:03}", bus, dev), super::hwinfo::usb_rdev(bus, dev), LP_GID, 0o664));
        out.push(Entry::NodeGid(format!("/dev/usb/{}", lp), makedev(LP_MAJOR, n as u64), LP_GID, 0o660));
    }
    out.push(Entry::Dir(String::from("/sys/bus/usb/drivers/usblp")));
    out.push(Entry::Dir(String::from("/sys/class/usbmisc")));
    out.push(Entry::Dir(String::from("/dev/usb")));
    // the lpN names of printers that went (written before this list was shorter)
    let keep: Vec<String> = (0..list.len()).map(|i| format!("lp{}", i)).collect();
    for dir in ["/dev/usb", "/sys/class/usbmisc"] {
        stale.push(Stale { dir: String::from(dir), prefix: String::from("lp"), keep: keep.clone() });
    }
    stale.push(Stale { dir: String::from("/sys/dev/char"), prefix: format!("{}:", LP_MAJOR), keep: (0..list.len()).map(|i| format!("{}:{}", LP_MAJOR, i)).collect() });
    (out, nodes, stale)
}

// ---------------------------------------------------------------------------------------
// usbfs: /dev/bus/usb/BBB/DDD of a printer
// ---------------------------------------------------------------------------------------

/// The printer behind `/dev/bus/usb` minor `minor`, if one is.
pub fn printer_at_minor(minor: u32) -> Option<Printer> {
    PRINTERS.lock().iter().find(|p| p.dev != 0 && p.minor() == minor).cloned()
}

/// w28-s: the printers' places `(root port, route)` (usbfs leaves them to this file).
pub fn printer_places() -> Vec<(u8, u32)> {
    PRINTERS.lock().iter().map(|p| (p.root_port, p.route)).collect()
}

fn present(id: u32) -> bool {
    PRINTERS.lock().iter().any(|p| p.id == id)
}

/// An open usbfs file of a printer.
pub struct UsbfsFile {
    minor: u32,
    p: Printer,
    /// (a lock whose waiters give up the kernel lock: its holder may wait for the driver)
    st: YieldLock<Usbfs>,
    pos: Mutex<u64>,
    writable: bool,
    nonblock: core::sync::atomic::AtomicBool,
}

/// Opens a printer's usbfs node (`None`: the minor is no printer's).
pub fn open_usbfs(minor: u32, flags: u32) -> Option<Result<Arc<dyn CharDevice>, i64>> {
    let p = printer_at_minor(minor)?;
    let writable = flags & 3 != 0;
    let st = YieldLock::new(Usbfs::new(p.port()));
    Some(Ok(Arc::new(UsbfsFile { minor, p, st, pos: Mutex::new(0), writable, nonblock: core::sync::atomic::AtomicBool::new(flags & 0o4000 != 0) })))
}

/// Waits one tick; `false` when a signal is pending.
fn tick() -> bool {
    if super::proc::signal_pending() {
        return false;
    }
    crate::task::wait::wait(Some(crate::arch::pit::ticks() + 1));
    true
}

impl UsbfsFile {
    fn drv(&self) -> Drv {
        Drv(self.p.id)
    }

    fn check_gone(&self, st: &mut Usbfs) {
        if !st.gone && !present(self.p.id) {
            st.disconnect();
        }
    }

    fn ioctl_inner(&self, cmd: u64, arg: u64) -> i64 {
        use usbfs::*;
        let drv = self.drv();
        let mem = Mem;
        let needs_write = !matches!(cmd, USBDEVFS_GET_CAPABILITIES | USBDEVFS_CONNECTINFO | USBDEVFS_GET_SPEED | USBDEVFS_GETDRIVER);
        if needs_write && !self.writable {
            return EPERM;
        }
        match cmd {
            USBDEVFS_GET_CAPABILITIES => match mem.write(arg, &CAPS.to_le_bytes()) {
                Ok(()) => 0,
                Err(e) => e,
            },
            USBDEVFS_GET_SPEED => linux_speed(self.p.speed),
            USBDEVFS_CONNECTINFO => match mem.write(arg, &connectinfo(self.p.dev, self.p.speed)) {
                Ok(()) => 0,
                Err(e) => e,
            },
            USBDEVFS_GETDRIVER => {
                // usblp "drives" the printer interface while nobody has claimed it here
                let Ok(b) = mem.read(arg, 4) else { return EFAULT };
                let iface = u32::from_le_bytes([b[0], b[1], b[2], b[3]]);
                if iface != self.p.iface as u32 {
                    return ENODATA;
                }
                ENODATA // (no kernel driver to detach: libusb then claims directly)
            }
            USBDEVFS_DISCONNECT | USBDEVFS_CONNECT => 0,
            USBDEVFS_IOCTL => {
                // USBDEVFS_DISCONNECT / CONNECT through the generic ioctl
                let Ok(b) = mem.read(arg, 16) else { return EFAULT };
                let code = u32::from_le_bytes([b[4], b[5], b[6], b[7]]) as u64;
                if code == 0x5516 || code == 0x5517 {
                    0
                } else {
                    ENOTTY
                }
            }
            USBDEVFS_SETCONFIGURATION => {
                let Ok(b) = mem.read(arg, 4) else { return EFAULT };
                let v = i32::from_le_bytes([b[0], b[1], b[2], b[3]]);
                // only the configuration the printer is in (the driver chose it)
                if v == self.p.config_value as i32 {
                    0
                } else {
                    -16 // EBUSY
                }
            }
            USBDEVFS_CLAIMINTERFACE | USBDEVFS_DISCONNECT_CLAIM => {
                let Ok(b) = mem.read(arg, 4) else { return EFAULT };
                let iface = u32::from_le_bytes([b[0], b[1], b[2], b[3]]);
                let mut st = self.st.lock();
                self.check_gone(&mut st);
                if st.gone {
                    return ENODEV;
                }
                if iface < 32 {
                    st.claim(iface as u8, &KClaims)
                } else {
                    EINVAL
                }
            }
            USBDEVFS_RELEASEINTERFACE => {
                let Ok(b) = mem.read(arg, 4) else { return EFAULT };
                let iface = u32::from_le_bytes([b[0], b[1], b[2], b[3]]);
                self.st.lock().release(iface as u8, &KClaims)
            }
            USBDEVFS_SETINTERFACE => {
                let Ok(b) = mem.read(arg, 8) else { return EFAULT };
                let (iface, alt) = (u32::from_le_bytes([b[0], b[1], b[2], b[3]]), u32::from_le_bytes([b[4], b[5], b[6], b[7]]));
                if iface == self.p.iface as u32 && alt == self.p.alt as u32 {
                    0
                } else {
                    EINVAL
                }
            }
            USBDEVFS_DROP_PRIVILEGES => {
                let Ok(b) = mem.read(arg, 4) else { return EFAULT };
                let mut st = self.st.lock();
                st.allowed_mask &= u32::from_le_bytes([b[0], b[1], b[2], b[3]]);
                0
            }
            USBDEVFS_RESET => {
                // A bus reset is not passed on (usb-driver owns the device): the printer's
                // soft reset instead, and its unsent data dropped
                let _ = drv.flush();
                let s = [0x21, 2, 0, 0, self.p.iface, 0, 0, 0];
                let _ = drv.control(s, &[], 2000);
                0
            }
            USBDEVFS_RESETEP => 0,
            USBDEVFS_CLEAR_HALT => {
                let Ok(b) = mem.read(arg, 4) else { return EFAULT };
                let ep = b[0];
                let s = [0x02, 1, 0, 0, ep, 0, 0, 0];
                match drv.control(s, &[], 2000) {
                    Ok(_) => 0,
                    Err(e) => e,
                }
            }
            USBDEVFS_SUBMITURB => {
                let raw = match mem.read(arg, URB_SIZE) {
                    Ok(r) => r,
                    Err(e) => return e,
                };
                let mut st = self.st.lock();
                self.check_gone(&mut st);
                st.submit(&mem, &drv, &KClaims, arg, &raw)
            }
            USBDEVFS_DISCARDURB => self.st.lock().discard(&drv, arg),
            USBDEVFS_REAPURB | USBDEVFS_REAPURBNDELAY => {
                let nodelay = cmd == USBDEVFS_REAPURBNDELAY || self.nonblock.load(core::sync::atomic::Ordering::Relaxed);
                loop {
                    let o = {
                        let mut st = self.st.lock();
                        self.check_gone(&mut st);
                        st.reap(&mem, &drv, arg, nodelay)
                    };
                    match o {
                        Outcome::Ret(r) => return r,
                        Outcome::Block => {
                            if !tick() {
                                return EINTR;
                            }
                        }
                    }
                }
            }
            USBDEVFS_CONTROL => {
                let Ok(b) = mem.read(arg, 24) else { return EFAULT };
                let Some((s, timeout, data)) = parse_ctrltransfer(&b) else { return EINVAL };
                let len = u16::from_le_bytes([s[6], s[7]]) as usize;
                let input = s[0] & 0x80 != 0;
                let out = if !input && len > 0 {
                    match mem.read(data, len) {
                        Ok(d) => d,
                        Err(e) => return e,
                    }
                } else {
                    Vec::new()
                };
                match drv.control(s, &out, if timeout == 0 { 2000 } else { timeout }) {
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
                let Some((ep, len, timeout, data)) = parse_bulktransfer(&b) else { return EINVAL };
                if len > URB_MAX {
                    return EINVAL;
                }
                let mut buf = if ep & 0x80 == 0 {
                    match mem.read(data, len) {
                        Ok(d) => d,
                        Err(e) => return e,
                    }
                } else {
                    Vec::new()
                };
                let deadline = if timeout == 0 { u64::MAX } else { crate::arch::pit::ticks() + (timeout as u64 + 9) / 10 };
                let mut end = None;
                loop {
                    let r = self.st.lock().bulk_step(&drv, &KClaims, ep, &mut buf, len, &mut end);
                    match r {
                        Some(Ok(n)) => {
                            if ep & 0x80 != 0 {
                                if let Err(e) = mem.write(data, &buf[..n.min(len)]) {
                                    return e;
                                }
                            }
                            return n as i64;
                        }
                        Some(Err(e)) => return e,
                        None => {
                            if crate::arch::pit::ticks() >= deadline {
                                return ETIMEDOUT;
                            }
                            if !tick() {
                                return EINTR;
                            }
                        }
                    }
                }
            }
            _ => ENOTTY,
        }
    }
}


impl CharDevice for UsbfsFile {
    fn read(&self, buf: &mut [u8]) -> i64 {
        let mut pos = self.pos.lock();
        let at = (*pos as usize).min(self.p.desc.len());
        let n = buf.len().min(self.p.desc.len() - at);
        buf[..n].copy_from_slice(&self.p.desc[at..at + n]);
        *pos += n as u64;
        n as i64
    }

    fn write(&self, _data: &[u8]) -> i64 {
        EINVAL
    }

    fn pread(&self, buf: &mut [u8], offset: u64) -> Option<i64> {
        let at = (offset as usize).min(self.p.desc.len());
        let n = buf.len().min(self.p.desc.len() - at);
        buf[..n].copy_from_slice(&self.p.desc[at..at + n]);
        Some(n as i64)
    }

    fn seek(&self, offset: i64, whence: u32) -> Option<i64> {
        let mut pos = self.pos.lock();
        let base = match whence {
            0 => 0,
            1 => *pos as i64,
            2 => self.p.desc.len() as i64,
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
        // (an ioctl of another thread holds it, waiting for the driver: looked at again at
        // the next tick)
        let Some(mut st) = self.st.try_lock() else { return 0 };
        self.check_gone(&mut st);
        if st.pending() > 0 {
            st.progress(&self.drv());
        }
        st.poll_bits()
    }

    fn add_wait_queues(&self, waits: &mut WaitSet) {
        // the driver announces nothing: pending transfers are looked at every tick
        if self.st.try_lock().map_or(true, |st| st.pending() > 0) {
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
        self.nonblock.store(on, core::sync::atomic::Ordering::Relaxed);
    }

    fn nonblock(&self) -> bool {
        self.nonblock.load(core::sync::atomic::Ordering::Relaxed)
    }

    fn lock_access(&self) -> (bool, bool) {
        (true, self.writable)
    }

    fn stat(&self) -> super::types::LinuxStat {
        let mut st = super::types::LinuxStat::default();
        st.st_dev = 6;
        st.st_ino = self.rdev() | 0x3_0000_0000;
        st.st_mode = 0o020664;
        st.st_nlink = 1;
        st.st_gid = LP_GID;
        st.st_rdev = self.rdev();
        st.st_size = self.p.desc.len() as i64;
        st.st_blksize = 4096;
        st
    }
}

impl Drop for UsbfsFile {
    fn drop(&mut self) {
        // The last close, also of a killed or crashed program: its OUT data the driver has not
        // sent yet is dropped (else it printed into the next job), then the printer is given
        // back; after the caller's locks are released (a driver call)
        let port = self.p.port();
        let mut st = core::mem::replace(self.st.get_mut(), Usbfs::new(port));
        if !st.claimed && st.pending() == 0 {
            return;
        }
        crate::fs::fd::after_close(alloc::boxed::Box::new(move || {
            if st.close(&Drv(port.id), &KClaims) {
                crate::kprintln!("[usblp] printer {}: closed with data queued: dropped", port.id);
            }
        }));
    }
}

// ---------------------------------------------------------------------------------------
// usblp: /dev/usb/lpN
// ---------------------------------------------------------------------------------------

// Linux's usblp ioctls (`drivers/usb/class/usblp.c`): `_IOC(dir, 'P', nr, len)`
const IOCNR_GET_DEVICE_ID: u64 = 1;
const IOCNR_GET_PROTOCOLS: u64 = 2;
const IOCNR_SET_PROTOCOL: u64 = 3;
const IOCNR_HP_SET_CHANNEL: u64 = 4;
const IOCNR_GET_BUS_ADDRESS: u64 = 5;
const IOCNR_GET_VID_PID: u64 = 6;
const IOCNR_SOFT_RESET: u64 = 7;
/// `LPGETSTATUS` (`linux/lp.h`).
const LPGETSTATUS: u64 = 0x060B;

/// An open `/dev/usb/lpN`.
pub struct LpFile {
    index: u32,
    id: u32,
    /// Its token in [`OWNERS`] (the open is exclusive, as usblp's).
    who: u64,
    nonblock: core::sync::atomic::AtomicBool,
}

/// Opens `/dev/usb/lp<minor>`.
pub fn open_lp(minor: u32, flags: u32) -> Result<Arc<dyn CharDevice>, i64> {
    let id = PRINTERS.lock().get(minor as usize).map(|p| p.id).ok_or(ENXIO)?;
    let who = usbfs::new_owner();
    if !KClaims.take(id, who) {
        return Err(EBUSY);
    }
    Ok(Arc::new(LpFile { index: minor, id, who, nonblock: core::sync::atomic::AtomicBool::new(flags & 0o4000 != 0) }))
}

impl Drop for LpFile {
    fn drop(&mut self) {
        // (its queued data still prints: as usblp's close, which does not cancel it)
        KClaims.free(self.id, self.who);
    }
}

impl LpFile {
    fn printer(&self) -> Option<Printer> {
        PRINTERS.lock().iter().find(|p| p.id == self.id).cloned()
    }
}

impl CharDevice for LpFile {
    fn read(&self, buf: &mut [u8]) -> i64 {
        let drv = Drv(self.id);
        loop {
            match drv.read(buf.len()) {
                Ok(d) if !d.is_empty() => {
                    buf[..d.len()].copy_from_slice(&d);
                    return d.len() as i64;
                }
                Ok(_) if buf.is_empty() => return 0,
                Ok(_) => {
                    if self.nonblock.load(core::sync::atomic::Ordering::Relaxed) {
                        return EAGAIN;
                    }
                    if self.printer().is_none() {
                        return ENODEV;
                    }
                    if !tick() {
                        return EINTR;
                    }
                }
                Err(e) => return e,
            }
        }
    }

    /// Hands the data to the driver; blocks while its queue is full (as usblp blocks while
    /// its transfers are out). Returns once all of it is queued.
    fn write(&self, data: &[u8]) -> i64 {
        let drv = Drv(self.id);
        let mut done = 0usize;
        while done < data.len() {
            match drv.write(&data[done..]) {
                Ok((k, _, _)) if k > 0 => done += k,
                Ok(_) => {
                    if self.nonblock.load(core::sync::atomic::Ordering::Relaxed) {
                        return if done > 0 { done as i64 } else { EAGAIN };
                    }
                    if !tick() {
                        return if done > 0 { done as i64 } else { EINTR };
                    }
                }
                Err(e) => return if done > 0 { done as i64 } else { e },
            }
        }
        done as i64
    }

    fn ioctl(&self, cmd: u64, arg: u64) -> i64 {
        let drv = Drv(self.id);
        let mem = Mem;
        let Some(p) = self.printer() else { return ENODEV };
        if cmd == LPGETSTATUS {
            let s = [0xA1, 1, 0, 0, p.iface, 0, 1, 0];
            return match drv.control(s, &[], 2000) {
                Ok(d) if !d.is_empty() => match mem.write(arg, &(d[0] as i32).to_le_bytes()) {
                    Ok(()) => 0,
                    Err(e) => e,
                },
                Ok(_) => EIO,
                Err(e) => e,
            };
        }
        if (cmd >> 8) & 0xFF != b'P' as u64 {
            return ENOTTY;
        }
        let nr = cmd & 0xFF;
        let len = ((cmd >> 16) & 0x3FFF) as usize;
        let put = |b: &[u8]| -> i64 {
            let n = b.len().min(len);
            match mem.write(arg, &b[..n]) {
                Ok(()) => n as i64,
                Err(e) => e,
            }
        };
        match nr {
            IOCNR_GET_DEVICE_ID => match call(MSG_USBLP_DEVID, [self.id as u64, 1, 0, 0], &[], |a| a[0] as usize) {
                Ok((_, d)) => put(&d),
                Err(e) => e,
            },
            IOCNR_GET_PROTOCOLS => {
                let mut b = [0u8; 8];
                b[..4].copy_from_slice(&(p.protocol as i32).to_le_bytes());
                b[4..].copy_from_slice(&1i32.checked_shl(p.protocol as u32).unwrap_or(0).to_le_bytes());
                if put(&b) < 0 { EFAULT } else { 0 }
            }
            IOCNR_SET_PROTOCOL => {
                if arg == p.protocol as u64 {
                    0
                } else {
                    EINVAL
                }
            }
            IOCNR_HP_SET_CHANNEL => EINVAL,
            IOCNR_GET_BUS_ADDRESS => {
                let mut b = [0u8; 8];
                b[..4].copy_from_slice(&(p.bus as i32).to_le_bytes());
                b[4..].copy_from_slice(&(p.dev as i32).to_le_bytes());
                if put(&b) < 0 { EFAULT } else { 0 }
            }
            IOCNR_GET_VID_PID => {
                let mut b = [0u8; 8];
                b[..4].copy_from_slice(&(p.vid as i32).to_le_bytes());
                b[4..].copy_from_slice(&(p.pid as i32).to_le_bytes());
                if put(&b) < 0 { EFAULT } else { 0 }
            }
            IOCNR_SOFT_RESET => {
                let _ = drv.flush();
                let s = [0x21, 2, 0, 0, p.iface, 0, 0, 0];
                match drv.control(s, &[], 2000) {
                    Ok(_) => 0,
                    Err(e) => e,
                }
            }
            _ => ENOTTY,
        }
    }

    fn poll_events(&self) -> u32 {
        match Drv(self.id).state() {
            Ok((w, q, rx)) => {
                let mut b = 0;
                if rx > 0 {
                    b |= 0x1 | 0x40;
                }
                if q.saturating_sub(w) < 128 * 1024 {
                    b |= 0x4 | 0x100;
                }
                b
            }
            Err(_) => 0x8 | 0x10,
        }
    }

    fn add_wait_queues(&self, waits: &mut WaitSet) {
        waits.polled = true;
    }

    fn rdev(&self) -> u64 {
        makedev(LP_MAJOR, self.index as u64)
    }

    fn path(&self) -> String {
        format!("/dev/usb/lp{}", self.index)
    }

    fn set_nonblock(&self, on: bool) {
        self.nonblock.store(on, core::sync::atomic::Ordering::Relaxed);
    }

    fn nonblock(&self) -> bool {
        self.nonblock.load(core::sync::atomic::Ordering::Relaxed)
    }
}
// w26-d end
