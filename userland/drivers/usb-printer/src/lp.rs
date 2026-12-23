// w26-d begin (the whole file)
//! The printer class driver's logic, apart from the system calls (so `tests/host-w26-d`
//! runs it against a fake printer): finding printers among usb-driver's devices, setting
//! one up (claim, `GET_DEVICE_ID`, the IN queue), the print data going out in bulk OUT
//! transfers, what the printer sends back kept for the reader, and the requests the kernel
//! forwards for Linux programs (`/dev/usb/lpN` and usbfs on `/dev/bus/usb`).
//!
//! Bytes count as written once the controller reported their transfer finished; a printer
//! that is busy (out of paper, warming up) holds its transfers (NAKs), so `queued - written`
//! grows and writers wait, as on Linux. Only one printer has OUT transfers in flight at a
//! time: usb-driver counts finished OUT transfers per client, not per device.

use alloc::collections::VecDeque;
use alloc::string::String;
use alloc::vec::Vec;

use crate::class::{self, PrinterIf};

pub const EPERM: i64 = -1;
pub const EIO: i64 = -5;
pub const ENODEV: i64 = -19;
pub const EINVAL: i64 = -22;

/// Printers driven at once.
pub const MAX_PRINTERS: usize = 4;
/// Print data waiting to be sent per printer (beyond: a write takes less).
pub const TX_MAX: usize = 256 * 1024;
/// Data from the printer kept for readers (beyond: the oldest is dropped).
pub const RX_MAX: usize = 64 * 1024;
/// Largest bulk OUT transfer (usb-driver's `USBDEV_OUT_MAX`).
pub const OUT_CHUNK: usize = 16384;
/// OUT transfers in flight at most.
pub const OUT_INFLIGHT: usize = 12;
/// IN transfers kept queued, and their size.
pub const IN_DEPTH: u32 = 2;
pub const IN_SIZE: u32 = 8192;

/// One device of usb-driver's list.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct DevRec {
    pub handle: u32,
    pub vendor: u16,
    pub product: u16,
    pub speed: u8,
    pub root_port: u8,
    pub tier: u8,
    pub configs: u8,
    pub flags: u8,
    pub route: u32,
    pub bcd: u16,
}

/// What a poll of usb-driver returned.
#[derive(Clone, Debug, Default)]
pub struct Polled {
    /// Finished IN transfers: handle, endpoint, status (0 done, 1 error, 2 stall), data.
    pub ins: Vec<(u32, u8, u8, Vec<u8>)>,
    pub out_done: u32,
    pub out_failed: u32,
    pub seq: u32,
}

/// usb-driver's device protocol, as the driver uses it (`main.rs`: the system calls; the
/// host tests: a fake).
pub trait Usb {
    fn list(&mut self) -> Result<Vec<DevRec>, i64>;
    /// Events after `after`: `(kinds and handles, last sequence, epoch, lost)`.
    fn events(&mut self, after: u32) -> Result<(Vec<(u32, u32)>, u32, u64, bool), i64>;
    fn descriptor(&mut self, h: u32, ty: u8, index: u8) -> Result<Vec<u8>, i64>;
    fn claim(&mut self, h: u32, config: u8, iface: u8, alt: u8) -> Result<(), i64>;
    fn release(&mut self, h: u32, iface: u8);
    /// A control transfer: IN data returned, OUT data from `out`.
    fn control(&mut self, h: u32, setup: [u8; 8], out: &[u8], timeout_ms: u32) -> Result<Vec<u8>, i64>;
    /// Bulk OUT transfers queued: how many were taken.
    fn bulk_out(&mut self, h: u32, ep: u8, chunks: &[&[u8]]) -> Result<usize, i64>;
    fn in_start(&mut self, h: u32, ep: u8, size: u32, depth: u32) -> Result<(), i64>;
    fn poll(&mut self) -> Result<Polled, i64>;
}

/// A setup packet.
pub fn setup(req_type: u8, req: u8, value: u16, index: u16, len: u16) -> [u8; 8] {
    let mut s = [0u8; 8];
    s[0] = req_type;
    s[1] = req;
    s[2..4].copy_from_slice(&value.to_le_bytes());
    s[4..6].copy_from_slice(&index.to_le_bytes());
    s[6..8].copy_from_slice(&len.to_le_bytes());
    s
}

/// A printer being driven.
pub struct Printer {
    /// Our number for it (never reused while this driver runs).
    pub id: u32,
    pub dev: DevRec,
    pub pif: PrinterIf,
    /// The device descriptor and the configuration descriptors as read.
    pub device_desc: Vec<u8>,
    pub configs: Vec<Vec<u8>>,
    /// Manufacturer, product, serial number strings.
    pub strings: [String; 3],
    /// The last `GET_DEVICE_ID` answer (raw: with its length bytes).
    pub device_id: Vec<u8>,
    /// Print data not yet handed to usb-driver.
    tx: VecDeque<u8>,
    /// Bytes of each OUT transfer in flight, oldest first.
    inflight: VecDeque<usize>,
    /// Bytes taken from writers, and bytes whose transfer finished (or failed).
    pub queued: u64,
    pub written: u64,
    pub out_errors: u64,
    rx: VecDeque<u8>,
    pub rx_dropped: u64,
    pub in_errors: u64,
    pub gone: bool,
}

impl Printer {
    #[allow(dead_code)]
    pub fn tx_pending(&self) -> usize {
        self.tx.len()
    }
    pub fn rx_len(&self) -> usize {
        self.rx.len()
    }
    pub fn idle(&self) -> bool {
        self.tx.is_empty() && self.inflight.is_empty()
    }
}

/// The driver's state.
pub struct Driver {
    pub printers: Vec<Printer>,
    next_id: u32,
    /// Devices looked at that have no printer function, or whose set-up failed for good.
    ignored: Vec<u32>,
    /// Set-up attempts per device (a busy or slow device gets 3).
    tries: Vec<(u32, u8)>,
    /// Free devices skipped because another driver held all their interfaces at the look
    /// (Wi-Fi, Bluetooth and USB network drivers probe new devices too): looked at again.
    /// `(handle, looks, next look at tick)`: every second for 3 looks, then every 5 s
    /// (review 2: a Wi-Fi or Bluetooth dongle stays held for good).
    held_elsewhere: Vec<(u32, u32, u64)>,
    /// The main loop's clock (ticks), set before each scan.
    pub now: u64,
    /// usb-driver did not answer the last look (busy, e.g. its own set-ups or a disk): the
    /// next scan looks again (before, the device was missed until it was plugged again).
    relook: bool,
    /// Devices usb-driver drives itself (HID, storage) already looked at for a printer
    /// interface (review 2: noted once, never silently skipped).
    internal_seen: Vec<u32>,
    pub seq: u32,
    pub epoch: u64,
    /// The list of printers changed (the kernel is told: its device files).
    pub changed: bool,
    /// Bumped at each change: the kernel's view of the list.
    pub generation: u32,
    /// The printer whose OUT transfers are in flight.
    out_owner: Option<u32>,
    pub log: Vec<String>,
}

impl Default for Driver {
    fn default() -> Self {
        Self::new()
    }
}

impl Driver {
    pub fn new() -> Self {
        Driver { printers: Vec::new(), next_id: 1, ignored: Vec::new(), tries: Vec::new(), held_elsewhere: Vec::new(), now: 0, relook: false, internal_seen: Vec::new(), seq: 0, epoch: 0, changed: false, generation: 0, out_owner: None, log: Vec::new() }
    }

    fn note(&mut self, s: String) {
        if self.log.len() < 64 {
            self.log.push(s);
        }
    }

    pub fn by_id(&mut self, id: u32) -> Option<&mut Printer> {
        self.printers.iter_mut().find(|p| p.id == id && !p.gone)
    }

    fn mark_changed(&mut self) {
        self.changed = true;
        self.generation = self.generation.wrapping_add(1);
    }

    fn drop_handle(&mut self, h: u32, why: &str) {
        let mut gone = Vec::new();
        self.printers.retain(|p| {
            if p.dev.handle == h {
                gone.push(p.id);
                false
            } else {
                true
            }
        });
        for id in gone {
            if self.out_owner == Some(id) {
                self.out_owner = None;
            }
            self.note(alloc::format!("printer {} gone: {}", id, why));
            self.mark_changed();
        }
    }

    /// Takes usb-driver's hot-plug events; looks at new devices.
    pub fn scan(&mut self, usb: &mut dyn Usb) {
        let mut look = self.wants_look();
        for _ in 0..16 {
            let (evs, last, epoch, lost) = match usb.events(self.seq) {
                Ok(e) => e,
                Err(e) => {
                    if !self.relook {
                        self.note(alloc::format!("usb-driver's events: error {} (asked again)", e));
                    }
                    self.relook = true;
                    return;
                }
            };
            if epoch != self.epoch {
                if self.epoch != 0 {
                    let hs: Vec<u32> = self.printers.iter().map(|p| p.dev.handle).collect();
                    for h in hs {
                        self.drop_handle(h, "the USB driver restarted");
                    }
                }
                self.epoch = epoch;
                self.ignored.clear();
                self.tries.clear();
                self.seq = 0;
                look = true;
                if evs.is_empty() {
                    self.seq = last;
                    break;
                }
                continue;
            }
            if lost {
                look = true;
                if let Ok(l) = usb.list() {
                    let gone: Vec<u32> = self.printers.iter().map(|p| p.dev.handle).filter(|h| !l.iter().any(|d| d.handle == *h)).collect();
                    for h in gone {
                        self.drop_handle(h, "unplugged (events were lost)");
                    }
                }
            }
            let n = evs.len();
            for (kind, h) in evs {
                match kind {
                    1 => look = true,
                    2 => {
                        self.drop_handle(h, "unplugged");
                        self.ignored.retain(|&x| x != h);
                        self.held_elsewhere.retain(|x| x.0 != h);
                        self.internal_seen.retain(|&x| x != h);
                        self.tries.retain(|t| t.0 != h);
                    }
                    _ => {}
                }
            }
            self.seq = last;
            if n < 64 {
                break;
            }
        }
        if look {
            self.look(usb);
        }
    }

    /// Whether a look at usb-driver's list is due without an event: set-ups to try again, or
    /// devices another driver held at the last look.
    pub fn wants_look(&self) -> bool {
        self.printers.len() < MAX_PRINTERS && (self.relook || self.tries.iter().any(|t| t.1 < 3) || self.held_elsewhere.iter().any(|h| self.now >= h.2))
    }

    /// Looks at the free devices of usb-driver's list for a printer function.
    pub fn look(&mut self, usb: &mut dyn Usb) {
        let list = match usb.list() {
            Ok(l) => l,
            Err(e) => {
                if !self.relook {
                    self.note(alloc::format!("usb-driver's device list: error {} (asked again)", e));
                }
                self.relook = true;
                return;
            }
        };
        self.relook = false;
        let before = core::mem::take(&mut self.held_elsewhere);
        for d in list {
            if self.printers.len() >= MAX_PRINTERS {
                break;
            }
            if d.handle != 0 && d.flags & 1 != 0 && !self.internal_seen.contains(&d.handle) {
                // a device usb-driver took as HID or storage: say so when it has a printer
                // interface (it is not driven as a printer then; usb-driver logs why)
                self.internal_seen.push(d.handle);
                if let Ok(c) = usb.descriptor(d.handle, 2, 0) {
                    let f = class::find_interfaces(&c);
                    if !f.is_empty() {
                        self.note(alloc::format!("{:04x}:{:04x}: has a printer interface, but usb-driver drives the device itself (HID/storage): not driven as a printer", d.vendor, d.product));
                    }
                }
            }
            if d.handle == 0 || d.flags & 3 != 0 || self.ignored.contains(&d.handle) || self.printers.iter().any(|p| p.dev.handle == d.handle) {
                // (claimed by another driver, not driven by usb-driver itself: it may let go)
                if d.handle != 0 && d.flags & 3 == 2 && !self.ignored.contains(&d.handle) && !self.printers.iter().any(|p| p.dev.handle == d.handle) {
                    let looks = before.iter().find(|h| h.0 == d.handle).map_or(0, |h| h.1) + 1;
                    self.held_elsewhere.push((d.handle, looks, self.now + if looks >= 3 { 500 } else { 100 }));
                    if looks == 1 {
                        self.note(alloc::format!("{:04x}:{:04x}: held by another driver: looked at again", d.vendor, d.product));
                    }
                }
                continue;
            }
            if self.tries.iter().any(|t| t.0 == d.handle && t.1 >= 3) {
                continue;
            }
            match self.probe(usb, d) {
                Ok(Some(p)) => {
                    let (m, md, _) = class::id_summary(class::device_id_text(&p.device_id).unwrap_or(&[]));
                    self.note(alloc::format!(
                        "printer {}: {:04x}:{:04x} interface {} alt {} protocol {} OUT {:#x} IN {:#x}: {} {} ({})",
                        p.id,
                        d.vendor,
                        d.product,
                        p.pif.iface,
                        p.pif.alt,
                        p.pif.protocol,
                        p.pif.ep_out,
                        p.pif.ep_in,
                        m,
                        md,
                        p.strings[1]
                    ));
                    self.tries.retain(|t| t.0 != d.handle);
                    self.printers.push(p);
                    self.mark_changed();
                }
                Ok(None) => self.ignored.push(d.handle),
                Err(e) => {
                    let n = match self.tries.iter_mut().find(|t| t.0 == d.handle) {
                        Some(t) => {
                            t.1 += 1;
                            t.1
                        }
                        None => {
                            self.tries.push((d.handle, 1));
                            1
                        }
                    };
                    self.note(alloc::format!("{:04x}:{:04x}: set-up failed ({}), attempt {} of 3", d.vendor, d.product, e, n));
                }
            }
        }
    }

    /// Reads a device's descriptors; sets a printer function up. `Ok(None)`: no printer.
    fn probe(&mut self, usb: &mut dyn Usb, d: DevRec) -> Result<Option<Printer>, i64> {
        let mut configs = Vec::new();
        let mut found = Vec::new();
        for i in 0..d.configs.clamp(1, 4) {
            let c = usb.descriptor(d.handle, 2, i)?;
            // (a short or broken answer, e.g. just after a replug: tried again, not taken as
            // "no printer" for good)
            if c.len() < 9 || c[1] != 2 || (u16::from_le_bytes([c[2], c[3]]) as usize) > c.len() {
                return Err(EIO);
            }
            // (review 2: the first configuration only, the one usb-driver sets up and judges;
            // the others' descriptors are kept for the device files)
            if i == 0 {
                found.extend(class::find_interfaces(&c));
            }
            configs.push(c);
        }
        if class::ipp_usb_only(&found) {
            self.note(alloc::format!("{:04x}:{:04x}: IPP over USB only (not driven yet)", d.vendor, d.product));
            return Ok(None);
        }
        // (the same rule usb-driver uses to leave the device's other interfaces to us)
        let Some(pif) = class::drivable(&found) else {
            if !found.is_empty() {
                self.note(alloc::format!("{:04x}:{:04x}: no printer interface this driver speaks (protocols {:?})", d.vendor, d.product, found.iter().map(|p| p.protocol).collect::<Vec<u8>>()));
            }
            return Ok(None);
        };
        let device_desc = usb.descriptor(d.handle, 1, 0)?;
        usb.claim(d.handle, pif.config_value, pif.iface, pif.alt)?;
        let mut strings = [String::new(), String::new(), String::new()];
        for (k, at) in [14usize, 15, 16].into_iter().enumerate() {
            if let Some(&i) = device_desc.get(at) {
                if i != 0 {
                    if let Ok(s) = usb.descriptor(d.handle, 3, i) {
                        strings[k] = class::string_ascii(&s);
                    }
                }
            }
        }
        let mut p = Printer {
            id: self.next_id,
            dev: d,
            pif,
            device_desc,
            configs,
            strings,
            device_id: Vec::new(),
            tx: VecDeque::new(),
            inflight: VecDeque::new(),
            queued: 0,
            written: 0,
            out_errors: 0,
            rx: VecDeque::new(),
            rx_dropped: 0,
            in_errors: 0,
            gone: false,
        };
        p.device_id = read_device_id(usb, &p).unwrap_or_default();
        if pif.ep_in != 0 {
            if let Err(e) = usb.in_start(d.handle, pif.ep_in, IN_SIZE.max(pif.mps_in as u32), IN_DEPTH) {
                usb.release(d.handle, pif.iface);
                return Err(e);
            }
        }
        self.next_id += 1;
        Ok(Some(p))
    }

    /// Takes up to `data.len()` bytes for printer `id`: how many (0 when its queue is full).
    pub fn write(&mut self, usb: &mut dyn Usb, id: u32, data: &[u8]) -> Result<usize, i64> {
        let p = self.by_id(id).ok_or(ENODEV)?;
        let n = data.len().min(TX_MAX - p.tx.len());
        p.tx.extend(&data[..n]);
        p.queued += n as u64;
        self.pump(usb);
        Ok(n)
    }

    /// Hands print data to usb-driver (one printer at a time).
    pub fn pump(&mut self, usb: &mut dyn Usb) {
        if self.out_owner.is_some_and(|o| self.printers.iter().all(|p| p.id != o)) {
            self.out_owner = None;
        }
        let order: Vec<usize> = match self.out_owner {
            Some(o) => self.printers.iter().position(|p| p.id == o).into_iter().collect(),
            None => (0..self.printers.len()).collect(),
        };
        for i in order {
            let p = &mut self.printers[i];
            if p.tx.is_empty() || p.gone {
                continue;
            }
            let room = OUT_INFLIGHT.saturating_sub(p.inflight.len());
            let mut chunks: Vec<Vec<u8>> = Vec::new();
            let mut at = 0usize;
            let (a, b) = p.tx.as_slices();
            while chunks.len() < room && at < p.tx.len() {
                let n = (p.tx.len() - at).min(OUT_CHUNK);
                let mut c = Vec::with_capacity(n);
                for k in at..at + n {
                    c.push(if k < a.len() { a[k] } else { b[k - a.len()] });
                }
                chunks.push(c);
                at += n;
            }
            if chunks.is_empty() {
                continue;
            }
            let refs: Vec<&[u8]> = chunks.iter().map(|c| c.as_slice()).collect();
            match usb.bulk_out(p.dev.handle, p.pif.ep_out, &refs) {
                Ok(k) => {
                    let k = k.min(chunks.len());
                    for c in &chunks[..k] {
                        p.inflight.push_back(c.len());
                        p.tx.drain(..c.len());
                    }
                    if !p.inflight.is_empty() {
                        self.out_owner = Some(p.id);
                    }
                }
                Err(e) => {
                    // (gone, or the endpoint is refused: the data is lost)
                    let lost = p.tx.len() as u64;
                    p.tx.clear();
                    p.written += lost;
                    p.out_errors += 1;
                    if e == ENODEV {
                        p.gone = true;
                    }
                }
            }
            break; // (one printer's transfers in flight)
        }
    }

    /// One poll of usb-driver: finished transfers; returns whether something moved.
    pub fn poll(&mut self, usb: &mut dyn Usb) -> bool {
        let Ok(r) = usb.poll() else { return false };
        let mut moved = !r.ins.is_empty() || r.out_done + r.out_failed > 0;
        if let Some(o) = self.out_owner {
            if let Some(p) = self.printers.iter_mut().find(|p| p.id == o) {
                for k in 0..(r.out_done + r.out_failed) {
                    let Some(n) = p.inflight.pop_front() else { break };
                    p.written += n as u64;
                    if k >= r.out_done {
                        p.out_errors += 1;
                    }
                }
                if p.inflight.is_empty() {
                    self.out_owner = None;
                }
            } else {
                self.out_owner = None;
            }
        }
        for (h, ep, status, data) in r.ins {
            let Some(p) = self.printers.iter_mut().find(|p| p.dev.handle == h && p.pif.ep_in == ep) else { continue };
            if status != 0 {
                p.in_errors += 1;
                continue;
            }
            for &b in &data {
                if p.rx.len() >= RX_MAX {
                    p.rx.pop_front();
                    p.rx_dropped += 1;
                }
                p.rx.push_back(b);
            }
        }
        if r.seq != self.seq {
            self.scan(usb);
            moved = true;
        }
        self.pump(usb);
        moved
    }

    /// Takes up to `buf.len()` bytes the printer sent.
    pub fn read(&mut self, id: u32, buf: &mut [u8]) -> Result<usize, i64> {
        let p = self.by_id(id).ok_or(ENODEV)?;
        let n = buf.len().min(p.rx.len());
        for (i, b) in p.rx.drain(..n).enumerate() {
            buf[i] = b;
        }
        Ok(n)
    }

    /// Drops the print data not yet handed to usb-driver: the bytes dropped (they count as
    /// written: a writer waiting for them ends).
    pub fn flush(&mut self, id: u32) -> Result<usize, i64> {
        let p = self.by_id(id).ok_or(ENODEV)?;
        let n = p.tx.len();
        p.tx.clear();
        p.written += n as u64;
        Ok(n)
    }

    /// A control transfer for a Linux program (usbfs, the usblp ioctls), within what a
    /// printer's user may send: standard requests to the device (`GET_DESCRIPTOR`,
    /// `GET_STATUS`, `GET_CONFIGURATION`), class requests to the printer interface
    /// (`GET_DEVICE_ID` with its interface in the index's high byte, `GET_PORT_STATUS`,
    /// `SOFT_RESET`), vendor requests to the device or that interface, and
    /// `CLEAR_FEATURE(ENDPOINT_HALT)` / `GET_STATUS` of its endpoints. Not
    /// `SET_CONFIGURATION`, `SET_ADDRESS` or `SET_INTERFACE` (usbfs does those itself).
    pub fn control(&mut self, usb: &mut dyn Usb, id: u32, s: [u8; 8], out: &[u8], timeout_ms: u32) -> Result<Vec<u8>, i64> {
        let p = self.by_id(id).ok_or(ENODEV)?;
        if !control_allowed(&p.pif, &s) {
            return Err(EPERM);
        }
        let h = p.dev.handle;
        let r = usb.control(h, s, out, timeout_ms);
        if r == Err(ENODEV) {
            self.drop_handle(h, "gone");
        }
        r
    }

    /// `GET_DEVICE_ID` again (the kernel's ioctls ask for a fresh one).
    pub fn refresh_device_id(&mut self, usb: &mut dyn Usb, id: u32) -> Result<Vec<u8>, i64> {
        let p = self.by_id(id).ok_or(ENODEV)?;
        let d = read_device_id(usb, p)?;
        let p = self.by_id(id).ok_or(ENODEV)?;
        p.device_id = d.clone();
        Ok(d)
    }
}

/// `GET_DEVICE_ID` of printer `p`.
fn read_device_id(usb: &mut dyn Usb, p: &Printer) -> Result<Vec<u8>, i64> {
    let index = (p.pif.iface as u16) << 8 | p.pif.alt as u16;
    let s = setup(0xA1, class::GET_DEVICE_ID, p.pif.config_value.saturating_sub(1) as u16, index, class::DEVICE_ID_MAX as u16);
    let mut d = usb.control(p.dev.handle, s, &[], 2000)?;
    d.truncate(class::DEVICE_ID_MAX);
    Ok(d)
}

/// Whether a Linux program may send control request `s` to a printer with interface
/// `pif` (see [`Driver::control`]).
pub fn control_allowed(pif: &PrinterIf, s: &[u8; 8]) -> bool {
    let (rt, req) = (s[0], s[1]);
    let index = u16::from_le_bytes([s[4], s[5]]);
    let len = u16::from_le_bytes([s[6], s[7]]) as usize;
    if len > 4096 {
        return false;
    }
    let input = rt & 0x80 != 0;
    let (kind, recipient) = ((rt >> 5) & 3, rt & 0x1F);
    let ours_ep = |e: u16| e as u8 == pif.ep_out || (pif.ep_in != 0 && e as u8 == pif.ep_in);
    match (kind, recipient) {
        // standard, device: GET_STATUS, GET_DESCRIPTOR, GET_CONFIGURATION
        (0, 0) => input && matches!(req, 0 | 6 | 8),
        // standard, interface: GET_STATUS, GET_INTERFACE of ours
        (0, 1) => input && matches!(req, 0 | 10) && index as u8 == pif.iface,
        // standard, endpoint: GET_STATUS, CLEAR_FEATURE (halt) of ours
        (0, 2) => matches!(req, 0 | 1) && ours_ep(index),
        // class, interface: the printer requests (GET_DEVICE_ID names the interface in the
        // high byte; the others in the low byte)
        (1, 1) => match req {
            class::GET_DEVICE_ID => input && (index >> 8) as u8 == pif.iface,
            class::GET_PORT_STATUS => input && index as u8 == pif.iface,
            class::SOFT_RESET => !input && (index as u8 == pif.iface || (index >> 8) as u8 == pif.iface),
            _ => index as u8 == pif.iface,
        },
        // vendor: to the device, or to our interface
        (2, 0) => true,
        (2, 1) => index as u8 == pif.iface,
        _ => false,
    }
}
// w26-d end
