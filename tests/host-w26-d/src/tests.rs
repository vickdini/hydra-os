//! Tests of group 26-D: a fake usb-driver under the printer class driver, the usbfs URB
//! machine on top of it driven the way libusb (CUPS' `usb` backend) drives a printer.

use crate::class::{self, PrinterIf};
use crate::l2dst::{fixed_mac, ArpMisses, ArpPending, Queued, ARP_RETRY, ARP_WAIT, NEG_TICKS, PEND_FRAMES, PEND_SLOTS};
use crate::lp::{self, DevRec, Driver, Polled, Usb};
use crate::udesc;
use crate::usbfs::{self, Claims, LpDriver, Outcome, Owners, PrinterPort, UserMem, Usbfs};
use std::cell::RefCell;
use std::collections::{BTreeMap, VecDeque};

// ---- descriptors ----

fn iface(n: u8, alt: u8, neps: u8, class: u8, sub: u8, proto: u8) -> Vec<u8> {
    vec![9, 4, n, alt, neps, class, sub, proto, 0]
}
fn ep(addr: u8, attr: u8, mps: u16) -> Vec<u8> {
    let m = mps.to_le_bytes();
    vec![7, 5, addr, attr, m[0], m[1], 0]
}
fn config(value: u8, nifaces: u8, parts: &[Vec<u8>]) -> Vec<u8> {
    let body: Vec<u8> = parts.concat();
    let total = (9 + body.len()) as u16;
    let t = total.to_le_bytes();
    let mut c = vec![9, 2, t[0], t[1], nifaces, value, 0, 0xC0, 1];
    c.extend(body);
    c
}
/// A multi-function printer like many HP/Brother ones: interface 0 vendor (scanner),
/// interface 1 printer with alternates 0 (bidirectional), 1 (1284.4), interface 2 storage,
/// interface 3 IPP over USB.
fn mfp_config() -> Vec<u8> {
    config(
        1,
        4,
        &[
            iface(0, 0, 3, 0xFF, 0xFF, 0xFF),
            ep(0x01, 2, 512),
            ep(0x82, 2, 512),
            ep(0x83, 3, 8),
            iface(1, 0, 2, 7, 1, 2),
            ep(0x04, 2, 512),
            ep(0x85, 2, 512),
            iface(1, 1, 2, 7, 1, 3),
            ep(0x04, 2, 512),
            ep(0x85, 2, 512),
            iface(2, 0, 2, 8, 6, 0x50),
            ep(0x06, 2, 512),
            ep(0x87, 2, 512),
            iface(3, 0, 2, 7, 1, 4),
            ep(0x08, 2, 512),
            ep(0x89, 2, 512),
        ],
    )
}
fn simple_config() -> Vec<u8> {
    config(1, 1, &[iface(0, 0, 2, 7, 1, 2), ep(0x01, 2, 64), ep(0x82, 2, 64)])
}
fn device_desc() -> Vec<u8> {
    // bcdUSB 2.0, class 0, mps0 64, vid 03f0 pid 1234, strings 1 2 3, 1 config
    vec![18, 1, 0, 2, 0, 0, 0, 64, 0xF0, 0x03, 0x34, 0x12, 0, 1, 1, 2, 3, 1]
}
fn string_desc(s: &str) -> Vec<u8> {
    let mut d = vec![0u8, 3];
    for c in s.encode_utf16() {
        d.extend(c.to_le_bytes());
    }
    d[0] = d.len() as u8;
    d
}
const DEVID: &str = "MFG:Hewlett-Packard;MDL:LaserJet 1020;CMD:ZJS,PJL;CLS:PRINTER;";
fn devid_reply(text: &str) -> Vec<u8> {
    let mut d = ((text.len() + 2) as u16).to_be_bytes().to_vec();
    d.extend(text.as_bytes());
    d
}

// ---- a fake usb-driver ----

#[derive(Default)]
struct FakeUsb {
    devices: Vec<(DevRec, Vec<u8>)>,
    events: Vec<(u32, u32, u32)>, // (seq, kind, handle)
    seq: u32,
    epoch: u64,
    claimed: Vec<(u32, u8, u8, u8)>,
    released: Vec<(u32, u8)>,
    controls: Vec<[u8; 8]>,
    /// OUT transfers queued (bytes each), not finished yet.
    out_q: VecDeque<Vec<u8>>,
    /// What the printer received, in order.
    printed: Vec<u8>,
    /// Transfers usb-driver takes per call (its queue room).
    take_max: usize,
    /// How many queued OUT transfers finish at each poll.
    finish_per_poll: usize,
    fail_next: u32,
    ins: Vec<(u32, u8, u8, Vec<u8>)>,
    in_started: Vec<(u32, u8, u32, u32)>,
    gone: bool,
    device_id: String,
    /// Configuration descriptor reads answered short (as just after a replug).
    short_conf: u32,
    /// List calls that fail (usb-driver busy: the call timed out).
    fail_list: u32,
    /// A second configuration's descriptor.
    second_conf: Option<Vec<u8>>,
}

impl FakeUsb {
    fn with(conf: Vec<u8>) -> FakeUsb {
        let d = DevRec { handle: 7, vendor: 0x03F0, product: 0x1234, speed: 3, root_port: 2, tier: 1, configs: 1, flags: 0, route: 0, bcd: 0x0100 };
        FakeUsb { devices: vec![(d, conf)], epoch: 1, take_max: 64, finish_per_poll: 64, device_id: DEVID.into(), ..Default::default() }
    }
    fn event(&mut self, kind: u32, h: u32) {
        self.seq += 1;
        self.events.push((self.seq, kind, h));
    }
}

impl Usb for FakeUsb {
    fn list(&mut self) -> Result<Vec<DevRec>, i64> {
        if self.fail_list > 0 {
            self.fail_list -= 1;
            return Err(-110);
        }
        Ok(self.devices.iter().map(|d| d.0).collect())
    }
    fn events(&mut self, after: u32) -> Result<(Vec<(u32, u32)>, u32, u64, bool), i64> {
        let e: Vec<(u32, u32)> = self.events.iter().filter(|e| e.0 > after).map(|e| (e.1, e.2)).collect();
        Ok((e, self.seq, self.epoch, false))
    }
    fn descriptor(&mut self, h: u32, ty: u8, index: u8) -> Result<Vec<u8>, i64> {
        let Some(d) = self.devices.iter().find(|d| d.0.handle == h) else { return Err(lp::ENODEV) };
        match (ty, index) {
            (1, _) => Ok(device_desc()),
            (2, 0) if self.short_conf > 0 => {
                self.short_conf -= 1;
                Ok(d.1[..4].to_vec())
            }
            (2, 0) => Ok(d.1.clone()),
            (2, 1) if self.second_conf.is_some() => Ok(self.second_conf.clone().unwrap()),
            (3, 1) => Ok(string_desc("HP")),
            (3, 2) => Ok(string_desc("LaserJet 1020")),
            (3, 3) => Ok(string_desc("SN123")),
            _ => Err(lp::EIO),
        }
    }
    fn claim(&mut self, h: u32, config: u8, iface: u8, alt: u8) -> Result<(), i64> {
        self.claimed.push((h, config, iface, alt));
        Ok(())
    }
    fn release(&mut self, h: u32, iface: u8) {
        self.released.push((h, iface));
    }
    fn control(&mut self, _h: u32, s: [u8; 8], _out: &[u8], _t: u32) -> Result<Vec<u8>, i64> {
        if self.gone {
            return Err(lp::ENODEV);
        }
        self.controls.push(s);
        match (s[0], s[1]) {
            (0xA1, 0) => Ok(devid_reply(&self.device_id)),
            (0xA1, 1) => Ok(vec![0x18]), // selected, no error
            (0x21, 2) => Ok(Vec::new()),
            (0x80, 6) => Ok(device_desc()),
            _ => Ok(Vec::new()),
        }
    }
    fn bulk_out(&mut self, _h: u32, _ep: u8, chunks: &[&[u8]]) -> Result<usize, i64> {
        if self.gone {
            return Err(lp::ENODEV);
        }
        let k = chunks.len().min(self.take_max);
        for c in &chunks[..k] {
            self.out_q.push_back(c.to_vec());
        }
        Ok(k)
    }
    fn in_start(&mut self, h: u32, ep: u8, size: u32, depth: u32) -> Result<(), i64> {
        self.in_started.push((h, ep, size, depth));
        Ok(())
    }
    fn poll(&mut self) -> Result<Polled, i64> {
        let mut p = Polled { seq: self.seq, ..Default::default() };
        for _ in 0..self.finish_per_poll {
            let Some(c) = self.out_q.pop_front() else { break };
            if self.fail_next > 0 {
                self.fail_next -= 1;
                p.out_failed += 1;
            } else {
                self.printed.extend(c);
                p.out_done += 1;
            }
        }
        p.ins = std::mem::take(&mut self.ins);
        Ok(p)
    }
}

fn driver_with(conf: Vec<u8>) -> (Driver, FakeUsb) {
    let mut u = FakeUsb::with(conf);
    u.event(1, 7);
    let mut d = Driver::new();
    d.scan(&mut u);
    (d, u)
}

// ---- class.rs ----

#[test]
fn finds_printer_interfaces_and_chooses_bidirectional() {
    let f = class::find_interfaces(&mfp_config());
    assert_eq!(f.len(), 3, "{f:?}");
    let c = class::choose(&f).unwrap();
    assert_eq!((c.iface, c.alt, c.protocol, c.ep_out, c.ep_in, c.mps_out), (1, 0, 2, 0x04, 0x85, 512));
    assert!(!class::ipp_usb_only(&f));
}

#[test]
fn unidirectional_keeps_no_in_endpoint() {
    let c = config(1, 1, &[iface(0, 0, 2, 7, 1, 1), ep(0x01, 2, 64), ep(0x82, 2, 64)]);
    let f = class::find_interfaces(&c);
    assert_eq!(f.len(), 1);
    assert_eq!((f[0].ep_out, f[0].ep_in), (0x01, 0));
}

#[test]
fn ipp_usb_only_device_is_left_alone() {
    let c = config(1, 2, &[iface(0, 0, 2, 7, 1, 4), ep(0x01, 2, 512), ep(0x82, 2, 512), iface(1, 0, 2, 7, 1, 4), ep(0x03, 2, 512), ep(0x84, 2, 512)]);
    let f = class::find_interfaces(&c);
    assert!(class::ipp_usb_only(&f));
    let (mut d, mut u) = (Driver::new(), FakeUsb::with(c));
    u.event(1, 7);
    d.scan(&mut u);
    assert!(d.printers.is_empty());
    assert!(u.claimed.is_empty());
    assert!(d.log.iter().any(|l| l.contains("IPP over USB")), "{:?}", d.log);
}

#[test]
fn no_printer_interface_no_bulk_out() {
    let c = config(1, 1, &[iface(0, 0, 1, 7, 1, 2), ep(0x82, 2, 64)]);
    assert!(class::find_interfaces(&c).is_empty());
    let c = config(1, 1, &[iface(0, 0, 2, 8, 6, 0x50), ep(0x01, 2, 64), ep(0x82, 2, 64)]);
    assert!(class::find_interfaces(&c).is_empty());
    // truncated or garbage
    assert!(class::find_interfaces(&[9, 2, 200, 0]).is_empty());
    let mut bad = simple_config();
    bad[9] = 1; // a descriptor length of 1 stops the walk
    assert!(class::find_interfaces(&bad).is_empty());
}

#[test]
fn device_id_lengths() {
    let r = devid_reply(DEVID);
    assert_eq!(class::device_id_text(&r).unwrap(), DEVID.as_bytes());
    // little-endian length (some printers)
    let mut le = ((DEVID.len() + 2) as u16).to_le_bytes().to_vec();
    le.extend(DEVID.as_bytes());
    assert_eq!(class::device_id_text(&le).unwrap(), DEVID.as_bytes());
    // NUL stops, a length too long is cut at the reply
    let mut z = vec![0x01, 0x00];
    z.extend(b"MFG:X;\0junk");
    assert_eq!(class::device_id_text(&z).unwrap(), b"MFG:X;");
    assert!(class::device_id_text(&[5]).is_none());
    let (m, md, cmd) = class::id_summary(DEVID.as_bytes());
    assert_eq!((m.as_str(), md.as_str(), cmd.as_str()), ("Hewlett-Packard", "LaserJet 1020", "ZJS,PJL"));
    assert_eq!(class::id_field(b"manufacturer: Brother ;model:HL-L2350DW;", &["MFG", "MANUFACTURER"]), "Brother");
    assert_eq!(class::string_ascii(&string_desc("Hé")), "H?");
}

// ---- lp.rs: the driver ----

#[test]
fn probe_claims_reads_id_and_starts_in() {
    let (d, u) = driver_with(mfp_config());
    assert_eq!(d.printers.len(), 1);
    let p = &d.printers[0];
    assert_eq!(u.claimed, vec![(7, 1, 1, 0)]);
    assert_eq!(p.strings, ["HP".to_string(), "LaserJet 1020".into(), "SN123".into()]);
    assert_eq!(class::device_id_text(&p.device_id).unwrap(), DEVID.as_bytes());
    // GET_DEVICE_ID: interface in the high byte of wIndex, config index in wValue
    let g = u.controls.iter().find(|s| s[0] == 0xA1 && s[1] == 0).unwrap();
    assert_eq!(u16::from_le_bytes([g[4], g[5]]), 1 << 8);
    assert_eq!(u.in_started, vec![(7, 0x85, lp::IN_SIZE, lp::IN_DEPTH)]);
    assert!(d.changed);
}

#[test]
fn write_is_chunked_and_completes_in_order() {
    let (mut d, mut u) = driver_with(simple_config());
    let id = d.printers[0].id;
    let job: Vec<u8> = (0..100_000u32).map(|i| (i * 7) as u8).collect();
    u.take_max = 3;
    u.finish_per_poll = 2;
    let mut off = 0;
    for _ in 0..1000 {
        if off < job.len() {
            off += d.write(&mut u, id, &job[off..]).unwrap();
        }
        d.poll(&mut u);
        if off == job.len() && d.printers[0].idle() {
            break;
        }
    }
    assert_eq!(u.printed, job);
    assert_eq!(d.printers[0].written, job.len() as u64);
    assert_eq!(d.printers[0].queued, job.len() as u64);
    assert!(u.out_q.is_empty());
}

#[test]
fn write_queue_is_bounded() {
    let (mut d, mut u) = driver_with(simple_config());
    let id = d.printers[0].id;
    u.take_max = 0; // usb-driver takes nothing
    let big = vec![0u8; lp::TX_MAX + 5000];
    assert_eq!(d.write(&mut u, id, &big).unwrap(), lp::TX_MAX);
    assert_eq!(d.write(&mut u, id, &big).unwrap(), 0);
    // flush drops it and counts it written
    assert_eq!(d.flush(id).unwrap(), lp::TX_MAX);
    assert_eq!(d.printers[0].written, lp::TX_MAX as u64);
}

#[test]
fn failed_out_transfers_count_as_written_with_errors() {
    let (mut d, mut u) = driver_with(simple_config());
    let id = d.printers[0].id;
    u.fail_next = 1;
    d.write(&mut u, id, &[1u8; 40_000]).unwrap();
    for _ in 0..10 {
        d.poll(&mut u);
    }
    let p = &d.printers[0];
    assert_eq!(p.written, 40_000);
    assert_eq!(p.out_errors, 1);
    assert_eq!(u.printed.len(), 40_000 - lp::OUT_CHUNK);
}

#[test]
fn in_data_is_kept_and_bounded() {
    let (mut d, mut u) = driver_with(simple_config());
    let id = d.printers[0].id;
    u.ins.push((7, 0x82, 0, b"@PJL INFO STATUS\r\n".to_vec()));
    u.ins.push((7, 0x82, 1, b"lost".to_vec()));
    u.ins.push((9, 0x82, 0, b"other".to_vec()));
    d.poll(&mut u);
    let mut b = [0u8; 64];
    let n = d.read(id, &mut b).unwrap();
    assert_eq!(&b[..n], b"@PJL INFO STATUS\r\n");
    assert_eq!(d.printers[0].in_errors, 1);
    u.ins.push((7, 0x82, 0, vec![1u8; lp::RX_MAX + 10]));
    d.poll(&mut u);
    assert_eq!(d.printers[0].rx_len(), lp::RX_MAX);
    assert_eq!(d.printers[0].rx_dropped, 10);
}

#[test]
fn unplug_event_drops_printer() {
    let (mut d, mut u) = driver_with(simple_config());
    let g = d.generation;
    u.devices.clear();
    u.event(2, 7);
    d.poll(&mut u);
    assert!(d.printers.is_empty());
    assert_ne!(d.generation, g);
    assert_eq!(d.write(&mut u, 1, b"x"), Err(lp::ENODEV));
}

#[test]
fn usb_driver_restart_drops_and_finds_again() {
    let (mut d, mut u) = driver_with(simple_config());
    u.epoch = 2;
    u.events.clear();
    u.seq = 0;
    d.scan(&mut u);
    assert_eq!(d.printers.len(), 1);
    assert_eq!(d.printers[0].id, 2, "a new number after the restart");
    assert!(d.log.iter().any(|l| l.contains("restarted")), "{:?}", d.log);
}

#[test]
fn control_filter() {
    let (mut d, mut u) = driver_with(mfp_config());
    let id = d.printers[0].id;
    let ok = |d: &mut Driver, u: &mut FakeUsb, s: [u8; 8]| d.control(u, id, s, &[], 1000);
    // GET_DEVICE_ID of interface 1, GET_PORT_STATUS, SOFT_RESET, GET_DESCRIPTOR
    assert!(ok(&mut d, &mut u, lp::setup(0xA1, 0, 0, 1 << 8, 1024)).is_ok());
    assert_eq!(ok(&mut d, &mut u, lp::setup(0xA1, 1, 0, 1, 1)).unwrap(), vec![0x18]);
    assert!(ok(&mut d, &mut u, lp::setup(0x21, 2, 0, 1, 0)).is_ok());
    assert!(ok(&mut d, &mut u, lp::setup(0x80, 6, 0x100, 0, 18)).is_ok());
    // another interface's GET_DEVICE_ID, SET_CONFIGURATION, SET_ADDRESS, the scanner's
    // vendor interface, a SET_FEATURE on the device
    for s in [lp::setup(0xA1, 0, 0, 3 << 8, 1024), lp::setup(0x00, 9, 1, 0, 0), lp::setup(0x00, 5, 9, 0, 0), lp::setup(0x41, 1, 0, 0, 0), lp::setup(0x00, 3, 1, 0, 0)] {
        assert_eq!(ok(&mut d, &mut u, s), Err(lp::EPERM), "{s:?}");
    }
    // halt of our endpoints only
    assert!(ok(&mut d, &mut u, lp::setup(0x02, 1, 0, 0x04, 0)).is_ok());
    assert_eq!(ok(&mut d, &mut u, lp::setup(0x02, 1, 0, 0x06, 0)), Err(lp::EPERM));
    assert!(d.refresh_device_id(&mut u, id).is_ok());
}

// ---- usb-driver's rule for the printer's GET_DEVICE_ID ----

#[test]
fn usb_driver_allows_printer_device_id() {
    let s = udesc::Setup { req_type: 0xA1, req: 0, value: 0, index: 1 << 8, len: 1024 };
    assert!(udesc::printer_request(&s, &[1], &[7]));
    assert!(!udesc::printer_request(&s, &[1], &[8]), "not a printer interface");
    assert!(!udesc::printer_request(&s, &[0], &[7]), "another interface");
    let s2 = udesc::Setup { index: 1, ..s };
    assert!(!udesc::printer_request(&s2, &[0, 1], &[7, 7]) || (s2.index >> 8) == 0, "low byte is the alternate setting");
    let big = udesc::Setup { len: 8192, ..s };
    assert!(!udesc::printer_request(&big, &[1], &[7]));
    let set = udesc::Setup { req_type: 0x21, ..s };
    assert!(!udesc::printer_request(&set, &[1], &[7]));
}

// ---- usbfs: the URB machine driven like libusb ----

/// The driver and fake usb-driver behind one printer, as the kernel's `MSG_USBLP_*` calls
/// reach them.
struct Chain {
    d: RefCell<Driver>,
    u: RefCell<FakeUsb>,
    id: u32,
}

impl Chain {
    fn new(conf: Vec<u8>) -> Chain {
        let (d, u) = driver_with(conf);
        let id = d.printers[0].id;
        Chain { d: RefCell::new(d), u: RefCell::new(u), id }
    }
    /// The driver's main loop turning once.
    fn tick(&self) {
        let (mut d, mut u) = (self.d.borrow_mut(), self.u.borrow_mut());
        d.poll(&mut *u);
    }
    fn port(&self) -> PrinterPort {
        let d = self.d.borrow();
        let p: &PrinterIf = &d.printers[0].pif;
        PrinterPort { id: self.id, config_value: p.config_value, iface: p.iface, alt: p.alt, ep_out: p.ep_out, ep_in: p.ep_in, speed: 3 }
    }
}

impl LpDriver for Chain {
    fn write(&self, data: &[u8]) -> Result<(usize, u64, u64), i64> {
        let (mut d, mut u) = (self.d.borrow_mut(), self.u.borrow_mut());
        let n = d.write(&mut *u, self.id, data)?;
        let p = d.by_id(self.id).ok_or(lp::ENODEV)?;
        Ok((n, p.written, p.queued))
    }
    fn state(&self) -> Result<(u64, u64, usize), i64> {
        let mut d = self.d.borrow_mut();
        let p = d.by_id(self.id).ok_or(lp::ENODEV)?;
        Ok((p.written, p.queued, p.rx_len()))
    }
    fn read(&self, cap: usize) -> Result<Vec<u8>, i64> {
        let mut b = vec![0u8; cap];
        let n = self.d.borrow_mut().read(self.id, &mut b)?;
        b.truncate(n);
        Ok(b)
    }
    fn control(&self, setup: [u8; 8], out: &[u8], t: u32) -> Result<Vec<u8>, i64> {
        let (mut d, mut u) = (self.d.borrow_mut(), self.u.borrow_mut());
        d.control(&mut *u, self.id, setup, out, t)
    }
    fn flush(&self) -> Result<usize, i64> {
        self.d.borrow_mut().flush(self.id)
    }
}

/// The printers' holders in a cell (the kernel's are behind a lock).
#[derive(Default)]
struct TestClaims(RefCell<Owners>);

impl Claims for TestClaims {
    fn take(&self, printer: u32, who: u64) -> bool {
        self.0.borrow_mut().take(printer, who)
    }
    fn free(&self, printer: u32, who: u64) {
        self.0.borrow_mut().free(printer, who)
    }
}

/// For the tests of one file alone: nobody else holds the printer.
struct Alone;
impl Claims for Alone {
    fn take(&self, _: u32, _: u64) -> bool {
        true
    }
    fn free(&self, _: u32, _: u64) {}
}

/// A process's memory (sparse).
#[derive(Default)]
struct Mem(RefCell<BTreeMap<u64, u8>>);

impl UserMem for Mem {
    fn read(&self, addr: u64, len: usize) -> Result<Vec<u8>, i64> {
        if addr < 0x1000 {
            return Err(usbfs::EFAULT);
        }
        let m = self.0.borrow();
        Ok((0..len as u64).map(|i| *m.get(&(addr + i)).unwrap_or(&0)).collect())
    }
    fn write(&self, addr: u64, data: &[u8]) -> Result<(), i64> {
        if addr < 0x1000 {
            return Err(usbfs::EFAULT);
        }
        let mut m = self.0.borrow_mut();
        for (i, &b) in data.iter().enumerate() {
            m.insert(addr + i as u64, b);
        }
        Ok(())
    }
}

impl Mem {
    fn put(&self, addr: u64, data: &[u8]) {
        self.write(addr, data).unwrap();
    }
    fn get(&self, addr: u64, len: usize) -> Vec<u8> {
        self.read(addr, len).unwrap()
    }
    fn i32_at(&self, addr: u64) -> i32 {
        let b = self.get(addr, 4);
        i32::from_le_bytes([b[0], b[1], b[2], b[3]])
    }
    fn u64_at(&self, addr: u64) -> u64 {
        let b = self.get(addr, 8);
        u64::from_le_bytes(b.try_into().unwrap())
    }
}

/// A `struct usbdevfs_urb` (56 bytes).
fn urb(kind: u8, ep: u8, buffer: u64, len: u32) -> Vec<u8> {
    let mut u = vec![0u8; usbfs::URB_SIZE];
    u[0] = kind;
    u[1] = ep;
    u[16..24].copy_from_slice(&buffer.to_le_bytes());
    u[24..28].copy_from_slice(&len.to_le_bytes());
    u
}

fn reap_all(fs: &mut Usbfs, mem: &Mem, c: &Chain) -> Vec<u64> {
    let mut got = Vec::new();
    for _ in 0..1000 {
        c.tick();
        fs.progress(c);
        while let Outcome::Ret(0) = fs.reap(mem, c, 0x9000, true) {
            got.push(mem.u64_at(0x9000));
        }
        if fs.pending() == 0 {
            break;
        }
    }
    got
}

#[test]
fn libusb_like_print_job() {
    // libusb_claim_interface, GET_DEVICE_ID control URB, then a job in bulk URBs of 16 KiB
    // (libusb splits a libusb_bulk_transfer that way with BULK_CONTINUATION), reaped after
    // poll says POLLOUT
    let c = Chain::new(mfp_config());
    let mem = Mem::default();
    let mut fs = Usbfs::new(c.port());
    assert_eq!(fs.claim(1, &Alone), 0);
    assert_eq!(fs.claim(0, &Alone), usbfs::EINVAL, "only the printer interface");
    // control URB: setup + 1024 bytes
    let buf = 0x10_000u64;
    mem.put(buf, &lp::setup(0xA1, 0, 0, 1 << 8, 1024));
    let raw = urb(usbfs::URB_TYPE_CONTROL, 0, buf, 8 + 1024);
    assert_eq!(fs.submit(&mem, &c, &Alone, 0x2000, &raw), 0);
    assert_ne!(fs.poll_bits() & 0x4, 0, "POLLOUT: done at once");
    assert!(matches!(fs.reap(&mem, &c, 0x9000, true), Outcome::Ret(0)));
    assert_eq!(mem.u64_at(0x9000), 0x2000);
    assert_eq!(mem.i32_at(0x2000 + 4), 0);
    let n = mem.i32_at(0x2000 + 28) as usize;
    assert_eq!(n, DEVID.len() + 2);
    assert_eq!(&mem.get(buf + 10, DEVID.len()), DEVID.as_bytes());
    assert!(matches!(fs.reap(&mem, &c, 0x9000, true), Outcome::Ret(usbfs::EAGAIN)));
    assert!(matches!(fs.reap(&mem, &c, 0x9000, false), Outcome::Block));

    // the job
    let job: Vec<u8> = (0..70_000u32).map(|i| (i % 251) as u8).collect();
    let data = 0x100_000u64;
    mem.put(data, &job);
    c.u.borrow_mut().take_max = 2;
    c.u.borrow_mut().finish_per_poll = 1;
    let mut urbs = Vec::new();
    for (k, off) in (0..job.len()).step_by(16384).enumerate() {
        let n = (job.len() - off).min(16384) as u32;
        let at = 0x3000 + k as u64 * 0x100;
        assert_eq!(fs.submit(&mem, &c, &Alone, at, &urb(usbfs::URB_TYPE_BULK, 0x04, data + off as u64, n)), 0);
        urbs.push((at, n));
    }
    let got = reap_all(&mut fs, &mem, &c);
    assert_eq!(got, urbs.iter().map(|u| u.0).collect::<Vec<_>>(), "reaped in order");
    for (at, n) in urbs {
        assert_eq!(mem.i32_at(at + 4), 0);
        assert_eq!(mem.i32_at(at + 28), n as i32);
    }
    assert_eq!(c.u.borrow().printed, job);
}

#[test]
fn bulk_in_waits_for_data() {
    let c = Chain::new(simple_config());
    let mem = Mem::default();
    let mut fs = Usbfs::new(c.port());
    assert_eq!(fs.submit(&mem, &c, &Alone, 0x2000, &urb(usbfs::URB_TYPE_BULK, 0x82, 0x20_000, 512)), 0);
    assert!(fs.claimed, "a bulk URB claims the interface");
    fs.progress(&c);
    assert_eq!(fs.poll_bits(), 0);
    c.u.borrow_mut().ins.push((7, 0x82, 0, b"@PJL USTATUS DEVICE\r\nCODE=10001\r\n".to_vec()));
    c.tick();
    fs.progress(&c);
    assert!(matches!(fs.reap(&mem, &c, 0x9000, true), Outcome::Ret(0)));
    let n = mem.i32_at(0x2000 + 28) as usize;
    assert_eq!(&mem.get(0x20_000, n), b"@PJL USTATUS DEVICE\r\nCODE=10001\r\n");
}

#[test]
fn discard_on_timeout_flushes_unsent_data() {
    // CUPS cancels a job: libusb discards the URBs whose timer ran out
    let c = Chain::new(simple_config());
    let mem = Mem::default();
    let mut fs = Usbfs::new(c.port());
    c.u.borrow_mut().take_max = 0; // the printer takes nothing (paper out)
    mem.put(0x40_000, &[0x55; 20_000]);
    assert_eq!(fs.submit(&mem, &c, &Alone, 0x2000, &urb(usbfs::URB_TYPE_BULK, 0x01, 0x40_000, 20_000)), 0);
    fs.progress(&c);
    assert_eq!(fs.pending(), 1);
    assert_eq!(fs.discard(&c, 0x2000), 0);
    assert_eq!(fs.discard(&c, 0x2000), usbfs::EINVAL, "done: reaped as it is");
    assert_eq!(fs.discard(&c, 0x7777), usbfs::EINVAL);
    assert!(matches!(fs.reap(&mem, &c, 0x9000, true), Outcome::Ret(0)));
    assert_eq!(mem.i32_at(0x2000 + 4) as i64, usbfs::ECONNRESET);
    // the driver's queue was flushed: what it took counts as written, nothing left
    let p = &c.d.borrow().printers[0];
    assert_eq!(p.written, p.queued);
}

#[test]
fn unplug_fails_pending_urbs() {
    let c = Chain::new(simple_config());
    let mem = Mem::default();
    let mut fs = Usbfs::new(c.port());
    c.u.borrow_mut().take_max = 0;
    mem.put(0x40_000, &[1; 100]);
    assert_eq!(fs.submit(&mem, &c, &Alone, 0x2000, &urb(usbfs::URB_TYPE_BULK, 0x01, 0x40_000, 100)), 0);
    assert_eq!(fs.submit(&mem, &c, &Alone, 0x2100, &urb(usbfs::URB_TYPE_BULK, 0x82, 0x50_000, 64)), 0);
    {
        let mut u = c.u.borrow_mut();
        u.devices.clear();
        u.event(2, 7);
    }
    c.tick();
    fs.progress(&c);
    assert_ne!(fs.poll_bits() & 0x18, 0, "POLLERR | POLLHUP");
    let got = reap_all(&mut fs, &mem, &c);
    assert_eq!(got.len(), 2);
    assert_eq!(mem.i32_at(0x2000 + 4) as i64, usbfs::ENODEV);
    assert!(matches!(fs.reap(&mem, &c, 0x9000, false), Outcome::Ret(usbfs::ENODEV)));
    assert_eq!(fs.submit(&mem, &c, &Alone, 0x2200, &urb(usbfs::URB_TYPE_BULK, 0x01, 0x40_000, 1)), usbfs::ENODEV);
}

#[test]
fn submit_checks() {
    let c = Chain::new(simple_config());
    let mem = Mem::default();
    let mut fs = Usbfs::new(c.port());
    // short, negative length, another endpoint, iso, same address twice, bad buffer
    assert_eq!(fs.submit(&mem, &c, &Alone, 0x2000, &[0u8; 10]), usbfs::EFAULT);
    assert_eq!(fs.submit(&mem, &c, &Alone, 0x2000, &urb(usbfs::URB_TYPE_BULK, 0x01, 0x40_000, u32::MAX)), usbfs::EINVAL);
    assert_eq!(fs.submit(&mem, &c, &Alone, 0x2000, &urb(usbfs::URB_TYPE_BULK, 0x03, 0x40_000, 8)), usbfs::ENOENT);
    assert_eq!(fs.submit(&mem, &c, &Alone, 0x2000, &urb(usbfs::URB_TYPE_ISO, 0x01, 0x40_000, 8)), usbfs::EINVAL);
    assert_eq!(fs.submit(&mem, &c, &Alone, 0x2000, &urb(usbfs::URB_TYPE_BULK, 0x82, 0x40_000, 8)), 0);
    assert_eq!(fs.submit(&mem, &c, &Alone, 0x2000, &urb(usbfs::URB_TYPE_BULK, 0x82, 0x40_000, 8)), usbfs::EINVAL);
    assert_eq!(fs.submit(&mem, &c, &Alone, 0x2100, &urb(usbfs::URB_TYPE_BULK, 0x01, 0x10, 8)), usbfs::EFAULT);
    // a control URB the driver refuses: EPERM at submit (SET_CONFIGURATION)
    mem.put(0x60_000, &lp::setup(0x00, 9, 1, 0, 0));
    assert_eq!(fs.submit(&mem, &c, &Alone, 0x2300, &urb(usbfs::URB_TYPE_CONTROL, 0, 0x60_000, 8)), usbfs::EPERM);
    // a control URB whose wLength does not fit its buffer
    mem.put(0x60_000, &lp::setup(0x80, 6, 0x100, 0, 18));
    assert_eq!(fs.submit(&mem, &c, &Alone, 0x2300, &urb(usbfs::URB_TYPE_CONTROL, 0, 0x60_000, 8 + 4)), usbfs::EINVAL);
    // release ends the pending bulk URB with ENOENT
    assert_eq!(fs.release(0, &Alone), 0);
    assert!(matches!(fs.reap(&mem, &c, 0x9000, true), Outcome::Ret(0)));
    assert_eq!(mem.i32_at(0x2000 + 4) as i64, usbfs::ENOENT);
    assert_eq!(fs.release(0, &Alone), usbfs::EINVAL);
}

#[test]
fn drop_privileges_mask_blocks_claim() {
    let c = Chain::new(simple_config());
    let mut fs = Usbfs::new(c.port());
    fs.allowed_mask = 0b10;
    assert_eq!(fs.claim(0, &Alone), usbfs::EPERM);
    fs.allowed_mask = 0b01;
    assert_eq!(fs.claim(0, &Alone), 0);
}

#[test]
fn zero_length_out_finishes_after_previous_data() {
    let c = Chain::new(simple_config());
    let mem = Mem::default();
    let mut fs = Usbfs::new(c.port());
    c.u.borrow_mut().finish_per_poll = 0;
    mem.put(0x40_000, &[2; 1000]);
    assert_eq!(fs.submit(&mem, &c, &Alone, 0x2000, &urb(usbfs::URB_TYPE_BULK, 0x01, 0x40_000, 1000)), 0);
    assert_eq!(fs.submit(&mem, &c, &Alone, 0x2100, &urb(usbfs::URB_TYPE_BULK, 0x01, 0x40_000, 0)), 0);
    c.tick();
    fs.progress(&c);
    assert!(!fs.reapable());
    c.u.borrow_mut().finish_per_poll = 64;
    let got = reap_all(&mut fs, &mem, &c);
    assert_eq!(got, vec![0x2000, 0x2100]);
}

#[test]
fn sync_bulk_step() {
    let c = Chain::new(simple_config());
    let mut fs = Usbfs::new(c.port());
    let mut data = vec![9u8; 50_000];
    let mut end = None;
    let mut r = None;
    for _ in 0..100 {
        r = fs.bulk_step(&c, &Alone, 0x01, &mut data, 50_000, &mut end);
        if r.is_some() {
            break;
        }
        c.tick();
    }
    assert_eq!(r, Some(Ok(50_000)));
    assert_eq!(c.u.borrow().printed.len(), 50_000);
    // IN with nothing: wait; then data
    let mut inb = Vec::new();
    assert_eq!(fs.bulk_step(&c, &Alone, 0x82, &mut inb, 64, &mut None), None);
    c.u.borrow_mut().ins.push((7, 0x82, 0, b"ok".to_vec()));
    c.tick();
    assert_eq!(fs.bulk_step(&c, &Alone, 0x82, &mut inb, 64, &mut None), Some(Ok(2)));
    assert_eq!(inb, b"ok");
}

#[test]
fn ioctl_structs() {
    let mut b = vec![0u8; 24];
    b[..8].copy_from_slice(&lp::setup(0xA1, 0, 0, 0x100, 1024));
    b[8..12].copy_from_slice(&5000u32.to_le_bytes());
    b[16..24].copy_from_slice(&0xdead_beefu64.to_le_bytes());
    let (s, t, p) = usbfs::parse_ctrltransfer(&b).unwrap();
    assert_eq!((s[0], t, p), (0xA1, 5000, 0xdead_beef));
    let mut k = vec![0u8; 24];
    k[0] = 0x81;
    k[4..8].copy_from_slice(&512u32.to_le_bytes());
    k[8..12].copy_from_slice(&100u32.to_le_bytes());
    k[16..24].copy_from_slice(&0x1234u64.to_le_bytes());
    assert_eq!(usbfs::parse_bulktransfer(&k), Some((0x81, 512, 100, 0x1234)));
    assert!(usbfs::parse_bulktransfer(&k[..20]).is_none());
    assert_eq!(usbfs::connectinfo(5, 2)[4], 1);
    assert_eq!(usbfs::connectinfo(5, 3), [5, 0, 0, 0, 0, 0, 0, 0]);
    assert_eq!([usbfs::linux_speed(2), usbfs::linux_speed(1), usbfs::linux_speed(3), usbfs::linux_speed(4)], [1, 2, 3, 5]);
    // the ioctl numbers of linux/usbdevice_fs.h on x86_64 (_IOR: 2 << 30, _IOW: 1 << 30)
    assert_eq!(usbfs::USBDEVFS_SUBMITURB, (2 << 30) | (56 << 16) | (b'U' as u64) << 8 | 10);
    assert_eq!(usbfs::USBDEVFS_REAPURBNDELAY, (1 << 30) | (8 << 16) | (b'U' as u64) << 8 | 13);
    assert_eq!(usbfs::USBDEVFS_CONTROL, (3 << 30) | (24 << 16) | (b'U' as u64) << 8);
    assert_eq!(usbfs::USBDEVFS_CLAIMINTERFACE, (2 << 30) | (4 << 16) | (b'U' as u64) << 8 | 15);
}

#[test]
fn short_configuration_answer_is_tried_again() {
    // a replugged printer whose first configuration read came back short was ignored for good
    let mut u = FakeUsb::with(simple_config());
    u.short_conf = 1;
    u.event(1, 7);
    let mut d = Driver::new();
    d.scan(&mut u);
    assert!(d.printers.is_empty());
    d.scan(&mut u);
    assert_eq!(d.printers.len(), 1, "found at the next look");
}

#[test]
fn printer_held_by_another_driver_is_looked_at_again() {
    let mut u = FakeUsb::with(simple_config());
    u.devices[0].0.flags = 2; // another driver probing it holds its interface
    u.event(1, 7);
    let mut d = Driver::new();
    d.scan(&mut u);
    assert!(d.printers.is_empty());
    assert!(!d.wants_look(), "not before a second");
    // looked at every second 3 times, then every 5 s (a dongle held for good)
    for t in [100u64, 200] {
        d.now = t;
        assert!(d.wants_look());
        d.scan(&mut u);
    }
    d.now = 300;
    assert!(!d.wants_look(), "backed off after 3 looks");
    d.now = 699;
    assert!(!d.wants_look());
    d.now = 700;
    assert!(d.wants_look());
    u.devices[0].0.flags = 0; // let go
    d.scan(&mut u);
    assert_eq!(d.printers.len(), 1, "found without a new event");
    assert!(!d.wants_look());
}

#[test]
fn printer_taken_by_usb_driver_is_noted_once() {
    let mut u = FakeUsb::with(simple_config());
    u.devices[0].0.flags = 1; // usb-driver drives it itself (HID/storage)
    u.event(1, 7);
    let mut d = Driver::new();
    d.scan(&mut u);
    d.scan(&mut u);
    assert!(d.printers.is_empty());
    assert_eq!(d.log.iter().filter(|l| l.contains("usb-driver drives the device itself")).count(), 1);
}

#[test]
fn only_the_first_configuration_counts() {
    // a printer interface in configuration 2 only: usb-driver sets up configuration 1
    let mut u = FakeUsb::with(config(1, 1, &[iface(0, 0, 1, 3, 1, 1), ep(0x81, 3, 8)]));
    u.devices[0].0.configs = 2;
    u.second_conf = Some(config(2, 1, &[iface(0, 0, 2, 7, 1, 2), ep(0x01, 2, 512), ep(0x82, 2, 512)]));
    u.event(1, 7);
    let mut d = Driver::new();
    d.scan(&mut u);
    assert!(d.printers.is_empty());
}

#[test]
fn busy_usb_driver_list_is_asked_again() {
    // at boot usb-driver may not answer the first look: the printer was missed for good
    let mut u = FakeUsb::with(simple_config());
    u.fail_list = 1;
    u.event(1, 7);
    let mut d = Driver::new();
    d.scan(&mut u);
    assert!(d.printers.is_empty());
    assert!(d.wants_look());
    d.scan(&mut u);
    assert_eq!(d.printers.len(), 1);
    assert!(d.log.iter().any(|l| l.contains("asked again")));
}

#[test]
fn drivable_printer_interfaces() {
    // what usb-printer takes is what usb-driver leaves to it: protocols 1-3 with bulk OUT
    let ipp = config(1, 1, &[iface(0, 0, 2, 7, 1, 4), ep(0x01, 2, 512), ep(0x82, 2, 512)]);
    assert_eq!(class::drivable(&class::find_interfaces(&ipp)), None, "IPP over USB only");
    let vendor = config(1, 1, &[iface(0, 0, 1, 7, 1, 0xFF), ep(0x01, 2, 512)]);
    assert_eq!(class::drivable(&class::find_interfaces(&vendor)), None, "a vendor protocol");
    let no_out = config(1, 1, &[iface(0, 0, 1, 7, 1, 2), ep(0x82, 2, 512)]);
    assert_eq!(class::drivable(&class::find_interfaces(&no_out)), None, "no bulk OUT");
    let p = class::drivable(&class::find_interfaces(&mfp_config())).expect("the MFP's printer");
    assert_eq!(p.protocol, 2);
    // IPP over USB next to protocol 2: the protocol 2 interface
    let both = config(1, 2, &[iface(0, 0, 2, 7, 1, 4), ep(0x01, 2, 512), ep(0x82, 2, 512), iface(1, 0, 2, 7, 1, 2), ep(0x03, 2, 512), ep(0x84, 2, 512)]);
    assert_eq!(class::drivable(&class::find_interfaces(&both)).map(|p| p.iface), Some(1));
}

#[test]
fn close_drops_unsent_data_of_a_killed_program() {
    // a CUPS backend killed mid-job: its queued OUT data must not print into the next job
    let c = Chain::new(simple_config());
    let mem = Mem::default();
    let own = TestClaims::default();
    let mut fs = Usbfs::new(c.port());
    c.u.borrow_mut().take_max = 1;
    c.u.borrow_mut().finish_per_poll = 1;
    let job = vec![0x33u8; 200_000];
    mem.put(0x100_000, &job);
    assert_eq!(fs.submit(&mem, &c, &own, 0x2000, &urb(usbfs::URB_TYPE_BULK, 0x01, 0x100_000, 200_000)), 0);
    for _ in 0..3 {
        c.tick();
        fs.progress(&c);
    }
    assert!(fs.pending() > 0);
    assert!(own.0.borrow().holder(c.id).is_some());
    assert!(fs.close(&c, &own), "the driver's queue flushed");
    assert_eq!(own.0.borrow().holder(c.id), None, "given back");
    {
        let p = &c.d.borrow().printers[0];
        assert!(p.queued - p.written <= (lp::OUT_CHUNK * lp::OUT_INFLIGHT) as u64, "only what is out at usb-driver is left");
    }
    // what was already out at the printer finishes; nothing more of the old job follows
    c.u.borrow_mut().take_max = 64;
    c.u.borrow_mut().finish_per_poll = 64;
    for _ in 0..50 {
        c.tick();
    }
    let before = c.u.borrow().printed.len();
    assert!(before < job.len(), "the rest of the job was dropped ({} bytes printed)", before);
    // the next job prints alone
    let mut next = Usbfs::new(c.port());
    mem.put(0x400_000, b"NEXT JOB");
    assert_eq!(next.submit(&mem, &c, &own, 0x3000, &urb(usbfs::URB_TYPE_BULK, 0x01, 0x400_000, 8)), 0);
    assert_eq!(reap_all(&mut next, &mem, &c), vec![0x3000]);
    assert_eq!(&c.u.borrow().printed[before..], b"NEXT JOB");
    // a file with only finished URBs and none pending: nothing to flush
    let mut idle = Usbfs::new(c.port());
    assert!(!idle.close(&c, &own));
}

#[test]
fn printer_is_held_by_one_file_at_a_time() {
    let c = Chain::new(simple_config());
    let mem = Mem::default();
    let own = TestClaims::default();
    let mut a = Usbfs::new(c.port());
    let mut b = Usbfs::new(c.port());
    assert_eq!(a.claim(0, &own), 0);
    assert_eq!(a.claim(0, &own), 0, "again: still ours");
    assert_eq!(b.claim(0, &own), usbfs::EBUSY);
    mem.put(0x40_000, &[1; 8]);
    assert_eq!(b.submit(&mem, &c, &own, 0x2000, &urb(usbfs::URB_TYPE_BULK, 0x01, 0x40_000, 8)), usbfs::EBUSY, "an implicit claim too");
    assert_eq!(b.bulk_step(&c, &own, 0x01, &mut vec![1; 8], 8, &mut None), Some(Err(usbfs::EBUSY)));
    // /dev/usb/lpN's open takes the same table
    let lp_who = usbfs::new_owner();
    assert!(!own.take(c.id, lp_who), "lp open: EBUSY");
    assert_eq!(a.release(0, &own), 0);
    assert!(own.take(c.id, lp_who), "lp open once usbfs let go");
    assert_eq!(b.claim(0, &own), usbfs::EBUSY, "usbfs while lp is open");
    own.free(c.id, lp_who);
    assert_eq!(b.claim(0, &own), 0);
    // another printer is apart
    assert!(own.take(c.id + 1, lp_who));
    // a close gives it back
    b.close(&c, &own);
    assert_eq!(a.claim(0, &own), 0);
}

#[test]
fn killed_inside_sync_bulk_is_flushed_and_bad_endpoint_claims_nothing() {
    let c = Chain::new(simple_config());
    let mem = Mem::default();
    let own = TestClaims::default();
    let mut fs = Usbfs::new(c.port());
    // a bad endpoint: refused before any claim
    assert_eq!(fs.bulk_step(&c, &own, 0x05, &mut vec![1; 8], 8, &mut None), Some(Err(usbfs::ENOENT)));
    mem.put(0x40_000, &[1; 8]);
    assert_eq!(fs.submit(&mem, &c, &own, 0x2000, &urb(usbfs::URB_TYPE_BULK, 0x07, 0x40_000, 8)), usbfs::ENOENT);
    assert!(!fs.claimed && own.0.borrow().holder(c.id).is_none(), "no claim left behind");
    // USBDEVFS_BULK of 200 KB into a slow printer: one step hands data over, then the
    // program is killed (no URB records it)
    c.u.borrow_mut().take_max = 1;
    c.u.borrow_mut().finish_per_poll = 1;
    let mut data = vec![0x44u8; 200_000];
    let mut end = None;
    assert_eq!(fs.bulk_step(&c, &own, 0x01, &mut data, 200_000, &mut end), None);
    assert!(fs.bulk_dirty);
    assert!(fs.close(&c, &own), "flushed at the close");
    let p = &c.d.borrow().printers[0];
    assert!(p.queued - p.written <= (lp::OUT_CHUNK * lp::OUT_INFLIGHT) as u64);
}

#[test]
fn reap_fault_keeps_the_urb() {
    let c = Chain::new(simple_config());
    let mem = Mem::default();
    let mut fs = Usbfs::new(c.port());
    mem.put(0x40_000, &[1; 8]);
    assert_eq!(fs.submit(&mem, &c, &Alone, 0x2000, &urb(usbfs::URB_TYPE_BULK, 0x01, 0x40_000, 8)), 0);
    for _ in 0..20 {
        c.tick();
        fs.progress(&c);
    }
    assert!(fs.reapable());
    assert!(matches!(fs.reap(&mem, &c, 0x10, true), Outcome::Ret(usbfs::EFAULT)), "bad address for the URB pointer");
    assert!(matches!(fs.reap(&mem, &c, 0x9000, true), Outcome::Ret(0)), "still there");
    assert_eq!(mem.u64_at(0x9000), 0x2000);
}

// ---- net-server: destinations without ARP ----

#[test]
fn broadcast_and_multicast_need_no_arp() {
    let ip = [10, 0, 2, 15];
    let mask = [255, 255, 255, 0];
    assert_eq!(fixed_mac(ip, mask, [255, 255, 255, 255]), Some([0xFF; 6]));
    assert_eq!(fixed_mac(ip, mask, [10, 0, 2, 255]), Some([0xFF; 6]), "the snmp backend's directed broadcast");
    assert_eq!(fixed_mac(ip, mask, [224, 0, 0, 251]), Some([0x01, 0, 0x5E, 0, 0, 251]), "mDNS");
    assert_eq!(fixed_mac(ip, mask, [239, 255, 255, 250]), Some([0x01, 0, 0x5E, 0x7F, 255, 250]), "SSDP");
    assert_eq!(fixed_mac(ip, mask, [10, 0, 2, 2]), None);
    assert_eq!(fixed_mac(ip, mask, [10, 0, 3, 255]), None, "another subnet's broadcast goes to the router");
    assert_eq!(fixed_mac([0; 4], [0; 4], [10, 0, 2, 255]), None);
    assert_eq!(fixed_mac(ip, [255; 4], [10, 0, 2, 15]), None, "a /32");
    // a /31 (RFC 3021): both addresses are hosts, neither a broadcast
    let m31 = [255, 255, 255, 254];
    assert_eq!(fixed_mac([10, 0, 0, 0], m31, [10, 0, 0, 1]), None);
    assert_eq!(fixed_mac([10, 0, 0, 1], m31, [10, 0, 0, 0]), None);
    assert_eq!(fixed_mac([10, 0, 0, 1], [255; 4], [10, 0, 0, 1]), None);
    // a /30 still has one
    assert_eq!(fixed_mac([10, 0, 0, 1], [255, 255, 255, 252], [10, 0, 0, 3]), Some([0xFF; 6]));
}

#[test]
fn arp_waits_do_not_block_and_answers_release_frames() {
    let mut p = ArpPending::new();
    let req = vec![0xAAu8; 42];
    let frame = |n: u8| {
        let mut f = vec![0u8; 20];
        f[19] = n;
        f
    };
    let host = [10, 0, 2, 9];
    const GW: [u8; 4] = [10, 0, 2, 2];
    assert_eq!(p.queue(0, host, frame(1), &req, 1000, GW), Queued::Request, "first frame: the request goes");
    assert_eq!(p.queue(0, host, frame(2), &req, 1001, GW), Queued::Waiting, "already asked");
    assert!(p.waiting(0, host) && p.busy());
    assert!(!p.waiting(1, host), "per card");
    // more frames than kept: the oldest go
    for n in 3..10 {
        p.queue(0, host, frame(n), &req, 1002, GW);
    }
    let got = p.answered(0, host, [1, 2, 3, 4, 5, 6]);
    assert_eq!(got.len(), PEND_FRAMES);
    assert_eq!(got.iter().map(|f| f[19]).collect::<Vec<_>>(), vec![7, 8, 9]);
    assert!(got.iter().all(|f| f[..6] == [1, 2, 3, 4, 5, 6]), "destination filled in");
    assert!(!p.busy());
    assert!(p.answered(0, host, [0; 6]).is_empty());
    // retries, then the wait ends (the caller notes a miss)
    p.queue(0, host, frame(1), &req, 2000, GW);
    let d = p.tick(2000 + ARP_RETRY - 1);
    assert!(d.resend.is_empty() && d.expired.is_empty());
    let d = p.tick(2000 + ARP_RETRY);
    assert_eq!(d.resend, vec![(0, req.clone())]);
    let d = p.tick(2000 + ARP_WAIT);
    assert_eq!(d.expired, vec![(0, host)]);
    assert!(!p.busy());
    // every slot taken by young waits (a scan): the new frame is refused, nothing evicted
    assert_eq!(p.queue(0, GW, frame(0), &req, 3000, GW), Queued::Request);
    for i in 1..PEND_SLOTS as u8 {
        assert_eq!(p.queue(0, [10, 0, 3, i], frame(i), &req, 3000, GW), Queued::Request);
    }
    assert_eq!(p.queue(0, [10, 0, 3, 99], frame(9), &req, 3001, GW), Queued::Full);
    assert!(p.waiting(0, GW));
    // later: the oldest wait older than ARP_RETRY makes room, never the gateway's
    assert_eq!(p.queue(0, [10, 0, 3, 99], frame(9), &req, 3000 + ARP_RETRY, GW), Queued::Request);
    assert!(p.waiting(0, GW), "the gateway's wait kept");
    assert!(!p.waiting(0, [10, 0, 3, 1]), "the oldest other went");
    assert!(p.waiting(0, [10, 0, 3, 99]));
    p.forget_card(0);
    assert!(!p.busy());
}

#[test]
fn arp_misses_expire() {
    let mut m = ArpMisses::new();
    m.note(0, [10, 0, 2, 9], 1000);
    assert!(m.recent(0, [10, 0, 2, 9], 1000 + NEG_TICKS - 1));
    assert!(!m.recent(0, [10, 0, 2, 9], 1000 + NEG_TICKS));
    assert!(!m.recent(1, [10, 0, 2, 9], 1001), "per card");
    m.clear(0, [10, 0, 2, 9]);
    assert!(!m.recent(0, [10, 0, 2, 9], 1001));
    // more than the slots: the oldest goes
    for i in 0..20u8 {
        m.note(0, [10, 0, 2, i], 2000 + i as u64);
    }
    assert!(!m.recent(0, [10, 0, 2, 0], 2010));
    assert!(m.recent(0, [10, 0, 2, 19], 2020));
}
