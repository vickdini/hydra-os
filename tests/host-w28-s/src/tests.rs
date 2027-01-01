//! Group 28-S's host tests: isochronous endpoint contexts and TD counts, the reap records,
//! and the generic usbfs URB machine against a fake usb-driver.

use std::cell::RefCell;
use std::collections::{BTreeMap, HashMap};

use crate::ipc::protocol::*;
use crate::linux::usbgen::isoch::{self, EpExtra};
use crate::linux::usbgen::{self, Dev, DevInfo, Outcome, Reaped, UsbGen, UserMem};

// ---------------------------------------------------------------------------------------
// isoch.rs
// ---------------------------------------------------------------------------------------

#[test]
fn full_speed_iso_out_context() {
    // QEMU's usb-audio: endpoint 0x01, 192-byte packets every frame
    let x = EpExtra { raw_mps: 192, ..Default::default() };
    let c = isoch::ep_context(1, 1, 0x01, 1, &x);
    assert_eq!((c.dw0 >> 16) & 0xFF, 3, "1 ms = 2^3 x 125 us");
    assert_eq!((c.dw1 >> 3) & 7, 1, "isoch OUT");
    assert_eq!((c.dw1 >> 1) & 3, 0, "no error retries for isochronous endpoints");
    assert_eq!(c.dw1 >> 16, 192);
    assert_eq!(c.esit, 192);
    assert_eq!(c.dw4 >> 16, 192);
    assert_eq!(c.max_burst, 0);
}

#[test]
fn high_bandwidth_iso_in_context() {
    // a UVC camera: 3 x 1024 bytes per microframe, bInterval 1
    let x = EpExtra { raw_mps: 0x1400 | 1024, ..Default::default() };
    let c = isoch::ep_context(3, 1, 0x81, 1, &x);
    assert_eq!((c.dw1 >> 3) & 7, 5, "isoch IN");
    assert_eq!(c.max_burst, 2);
    assert_eq!((c.dw1 >> 8) & 0xFF, 2);
    assert_eq!(c.dw1 >> 16, 1024, "the packet size without the transaction bits");
    assert_eq!(c.esit, 3072);
    assert_eq!((c.dw0 >> 16) & 0xFF, 0, "every microframe");
    // a full-speed interval of 4 frames: 2^(4-1) frames = 64 x 125 us = 2^6
    let c = isoch::ep_context(1, 1, 0x81, 4, &EpExtra { raw_mps: 64, ..Default::default() });
    assert_eq!((c.dw0 >> 16) & 0xFF, 6);
}

#[test]
fn super_speed_iso_context_uses_companion() {
    let x = EpExtra { raw_mps: 1024, ss_burst: 3, ss_attr: 1, ss_bytes: 8192 };
    let c = isoch::ep_context(4, 1, 0x82, 1, &x);
    assert_eq!(c.max_burst, 3);
    assert_eq!((c.dw0 >> 8) & 3, 1, "Mult");
    assert_eq!(c.esit, 8192, "wBytesPerInterval");
    // without a byte count: mps x bursts x mult
    let c = isoch::ep_context(4, 1, 0x82, 1, &EpExtra { ss_bytes: 0, ..x });
    assert_eq!(c.esit, 1024 * 4 * 2);
    // an ESIT over 64 KiB: its high byte in dword 0
    let c = isoch::ep_context(4, 1, 0x82, 1, &EpExtra { raw_mps: 1024, ss_burst: 15, ss_attr: 2, ss_bytes: 0 });
    assert_eq!(c.esit, 1024 * 16 * 3);
    assert_eq!(c.dw0 >> 24, (1024 * 16 * 3) >> 16);
}

#[test]
fn interrupt_intervals_match_the_hid_rule() {
    assert_eq!(isoch::xhci_interval(1, 3, 10), 6); // 10 ms -> 64 x 125 us (8 ms)
    assert_eq!(isoch::xhci_interval(2, 3, 1), 3);
    assert_eq!(isoch::xhci_interval(3, 3, 4), 3); // 2^(4-1) microframes
    assert_eq!(isoch::xhci_interval(4, 1, 16), 15);
    assert_eq!(isoch::xhci_interval(1, 1, 0), 3, "bInterval 0 taken as 1");
}

#[test]
fn iso_td_burst_counts() {
    assert_eq!(isoch::iso_counts(192, 192, 0), (0, 0));
    assert_eq!(isoch::iso_counts(0, 192, 0), (0, 0), "a zero-length TD is one packet");
    assert_eq!(isoch::iso_counts(3072, 1024, 2), (0, 2), "one burst of 3");
    assert_eq!(isoch::iso_counts(2048, 1024, 2), (0, 1));
    assert_eq!(isoch::iso_counts(5000, 1024, 1), (2, 0), "5 packets in bursts of 2: 3 bursts, the last of 1");
    assert_eq!(isoch::iso_counts(3072, 1024, 0), (2, 0));
    let c = isoch::iso_trb_control(192, 192, 0, false, true);
    assert_eq!((c >> 10) & 0x3F, 5, "Isoch TRB");
    assert!(c & 1 << 31 != 0, "SIA");
    assert!(c & 1 << 9 != 0, "BEI");
    assert!(c & 1 << 5 != 0, "IOC");
    assert!(c & 1 << 2 == 0, "no ISP for OUT");
    assert!(isoch::iso_trb_control(192, 192, 0, true, false) & 1 << 2 != 0);
}

#[test]
fn completion_codes_as_urb_status() {
    assert_eq!(isoch::errno_of(1), 0);
    assert_eq!(isoch::errno_of(13), 0);
    assert_eq!(isoch::errno_of(6), -32);
    assert_eq!(isoch::errno_of(3), -75);
    assert_eq!(isoch::errno_of(4), -71);
    assert_eq!(isoch::errno_of(23), -18);
    assert_eq!(isoch::errno_of(26), -104);
    assert_eq!(isoch::errno_of(99), -5);
}

#[test]
fn xfer_args_round_trip_and_iso_layout() {
    let r = isoch::XferReq { handle: 7, ep: 0x81, kind: 1, flags: 1, tag: 0xDEAD_BEEF, len: 384, off: 64, packets: 2 };
    assert_eq!(isoch::parse_xfer(isoch::xfer_args(&r)), r);
    let mut w = vec![0u8; 1024];
    w[64..68].copy_from_slice(&192u32.to_le_bytes());
    w[68..72].copy_from_slice(&192u32.to_le_bytes());
    let (lens, data) = isoch::iso_layout(&w, 64, 2, 384, 32).unwrap();
    assert_eq!(lens, vec![192, 192]);
    assert_eq!(data, 72);
    assert!(isoch::iso_layout(&w, 64, 2, 383, 32).is_none(), "lengths must sum to the length");
    assert!(isoch::iso_layout(&w, 64, 0, 0, 32).is_none());
    assert!(isoch::iso_layout(&w, 64, 33, 384, 32).is_none());
    assert!(isoch::iso_layout(&w, 1020, 2, 384, 32).is_none(), "past the window");
}

#[test]
fn reap_records_parse_back() {
    let mut w = vec![0u8; 4096];
    let mut at = 0;
    // bulk IN of 5 bytes
    w[at..at + 16].copy_from_slice(&isoch::reap_header(1, 0, 5, 0, 0x81, 2));
    w[at + 16..at + 21].copy_from_slice(b"hello");
    at += isoch::reap_record_len(0, 5);
    assert_eq!(at, 24);
    // bulk OUT, stalled
    w[at..at + 16].copy_from_slice(&isoch::reap_header(2, -32, 0, 0, 0x02, 2));
    at += isoch::reap_record_len(0, 0);
    // iso IN of 2 packets of 4 bytes (8 data bytes), one missed
    w[at..at + 16].copy_from_slice(&isoch::reap_header(3, 0, 8, 2, 0x83, 1));
    w[at + 16..at + 20].copy_from_slice(&4u32.to_le_bytes());
    w[at + 24..at + 28].copy_from_slice(&0u32.to_le_bytes());
    w[at + 28..at + 32].copy_from_slice(&(-18i32).to_le_bytes());
    w[at + 32..at + 36].copy_from_slice(b"abcd");
    let v = isoch::parse_reaped(&w, 3);
    assert_eq!(v.len(), 3);
    assert_eq!(v[0].data, b"hello");
    assert_eq!(v[1].status, -32);
    assert!(v[1].data.is_empty());
    assert_eq!(v[2].packets, vec![(4, 0), (0, -18)]);
    assert_eq!(&v[2].data[..4], b"abcd");
    assert_eq!(v[2].data.len(), 8);
    // an isochronous OUT record has no data (VM 2026-12-26: the kernel waited for 1536
    // bytes that never came, so no OUT URB was ever reaped)
    let mut o = vec![0u8; 64];
    o[..16].copy_from_slice(&isoch::reap_header(9, 0, 0, 2, 0x01, 1));
    o[16..20].copy_from_slice(&192u32.to_le_bytes());
    o[24..28].copy_from_slice(&192u32.to_le_bytes());
    o[32..48].copy_from_slice(&isoch::reap_header(10, 0, 0, 0, 0x02, 2));
    let r = isoch::parse_reaped(&o[..48], 2);
    assert_eq!(r.len(), 2);
    assert!(r[0].data.is_empty());
    assert_eq!(r[0].packets, vec![(192, 0), (192, 0)]);
    assert_eq!(r[1].tag, 10);
    // a record cut short is not taken
    assert_eq!(isoch::parse_reaped(&w[..30], 3).len(), 1);
    // (review round 1: an iso IN header saying more data than the window holds is cut)
    let mut c = vec![0u8; 24];
    c[..16].copy_from_slice(&isoch::reap_header(4, 0, 9999, 1, 0x83, 1));
    c[16..20].copy_from_slice(&9999u32.to_le_bytes());
    assert!(isoch::parse_reaped(&c, 1).len() <= 1);
}

#[test]
fn ring_positions() {
    assert_eq!(isoch::ring_next(0, 256), (1, false));
    assert_eq!(isoch::ring_next(253, 256), (254, false));
    assert_eq!(isoch::ring_next(254, 256), (0, true), "index 255 is the link");
    assert_eq!(isoch::ring_used(10, 20, 256), 10);
    assert_eq!(isoch::ring_used(250, 5, 256), 10);
}

#[test]
fn usbfs_device_requests_without_a_claim() {
    assert!(isoch::usbfs_device_request(0x80, 6, 255, true), "GET_DESCRIPTOR always");
    assert!(isoch::usbfs_device_request(0x80, 0, 2, true), "GET_STATUS");
    assert!(!isoch::usbfs_device_request(0x00, 9, 0, false), "never SET_CONFIGURATION");
    assert!(!isoch::usbfs_device_request(0x00, 5, 0, false), "never SET_ADDRESS");
    assert!(isoch::usbfs_device_request(0xC0, 0x33, 16, false), "vendor to the device");
    assert!(!isoch::usbfs_device_request(0xC0, 0x33, 16, true), "not while a native driver has a part of it");
    assert!(!isoch::usbfs_device_request(0xC1, 0x33, 16, false), "interfaces need the claim");
    assert!(!isoch::usbfs_device_request(0xC0, 0x33, 4097, false));
}

#[test]
fn ep_extra_reads_the_companion() {
    // config: interface 0 alt 1 with an iso IN endpoint and its SS companion
    let conf: Vec<u8> = vec![
        9, 2, 41, 0, 1, 1, 0, 0x80, 50, // config (total patched below is not checked)
        9, 4, 0, 0, 0, 0xFF, 0, 0, 0, // iface 0 alt 0, no endpoints
        9, 4, 0, 1, 1, 0xFF, 0, 0, 0, // iface 0 alt 1
        7, 5, 0x81, 1, 0x00, 0x04, 1, // iso IN, 1024
        6, 0x30, 3, 1, 0x00, 0x20, // companion: burst 3, mult 1, 8192 bytes
    ];
    let x = isoch::ep_extra(&conf, 0, 1, 0x81);
    assert_eq!(x, EpExtra { raw_mps: 1024, ss_burst: 3, ss_attr: 1, ss_bytes: 8192 });
    assert_eq!(isoch::ep_extra(&conf, 0, 0, 0x81), EpExtra::default());
}

// ---------------------------------------------------------------------------------------
// usbgen.rs against a fake driver
// ---------------------------------------------------------------------------------------

/// A process's memory: sparse bytes.
#[derive(Default)]
struct FakeMem(RefCell<HashMap<u64, u8>>);

impl FakeMem {
    fn put(&self, at: u64, b: &[u8]) {
        let mut m = self.0.borrow_mut();
        for (i, &x) in b.iter().enumerate() {
            m.insert(at + i as u64, x);
        }
    }
    fn get(&self, at: u64, n: usize) -> Vec<u8> {
        let m = self.0.borrow();
        (0..n).map(|i| *m.get(&(at + i as u64)).unwrap_or(&0)).collect()
    }
    fn i32_at(&self, at: u64) -> i32 {
        let b = self.get(at, 4);
        i32::from_le_bytes([b[0], b[1], b[2], b[3]])
    }
}

impl UserMem for FakeMem {
    fn read(&self, addr: u64, len: usize) -> Result<Vec<u8>, i64> {
        if addr == 0xBAD {
            return Err(-14);
        }
        Ok(self.get(addr, len))
    }
    fn write(&self, addr: u64, data: &[u8]) -> Result<(), i64> {
        self.put(addr, data);
        Ok(())
    }
}

#[derive(Default)]
struct FakeDev {
    claims: RefCell<Vec<(u8, u8, u8)>>,
    busy: RefCell<Vec<u8>>,
    /// (ep, kind, zero, tag, packets, data, len)
    submitted: RefCell<Vec<(u8, u8, bool, u32, Vec<u32>, Vec<u8>, usize)>>,
    cancelled: RefCell<Vec<u32>>,
    done: RefCell<BTreeMap<u32, Reaped>>,
    room: RefCell<usize>,
    tag: RefCell<u32>,
    controls: RefCell<Vec<[u8; 8]>>,
    released: RefCell<Vec<u8>>,
    configs: RefCell<Vec<u8>>,
}

impl FakeDev {
    fn new() -> Self {
        let d = FakeDev::default();
        *d.room.borrow_mut() = 100;
        d
    }
    fn finish(&self, tag: u32, status: i32, data: &[u8], actual: u32) {
        let s = self.submitted.borrow();
        let e = s.iter().find(|e| e.3 == tag).unwrap();
        let packets = if e.1 == 1 { e.4.iter().map(|&l| (l, 0)).collect() } else { Vec::new() };
        self.done.borrow_mut().insert(tag, Reaped { tag, status, actual, ep: e.0, kind: e.1, packets, data: data.to_vec() });
    }
    fn tags(&self) -> Vec<u32> {
        self.submitted.borrow().iter().map(|e| e.3).collect()
    }
}

impl Dev for FakeDev {
    fn claim(&self, config: u8, iface: u8, alt: u8) -> i64 {
        if self.busy.borrow().contains(&iface) {
            return -16;
        }
        self.claims.borrow_mut().push((config, iface, alt));
        0
    }
    fn release(&self, iface: u8) -> i64 {
        self.released.borrow_mut().push(iface);
        0
    }
    fn control(&self, setup: [u8; 8], _out: &[u8], _t: u32) -> Result<Vec<u8>, i64> {
        self.controls.borrow_mut().push(setup);
        let len = u16::from_le_bytes([setup[6], setup[7]]) as usize;
        Ok(vec![0x5A; len.min(4)])
    }
    fn submit(&self, ep: u8, kind: u8, zero: bool, tag: u32, packets: &[u32], data: &[u8], len: usize) -> i64 {
        let mut room = self.room.borrow_mut();
        if *room == 0 {
            return -11;
        }
        *room -= 1;
        self.submitted.borrow_mut().push((ep, kind, zero, tag, packets.to_vec(), data.to_vec(), len));
        0
    }
    fn cancel(&self, tag: u32) -> i64 {
        self.cancelled.borrow_mut().push(tag);
        0
    }
    fn clear_halt(&self, _ep: u8, _h: bool) -> i64 {
        0
    }
    fn take_done(&self, tag: u32) -> Option<Reaped> {
        self.done.borrow_mut().remove(&tag)
    }
    fn new_tag(&self) -> u32 {
        let mut t = self.tag.borrow_mut();
        *t += 1;
        *t
    }
    fn set_config(&self, v: u8) -> i64 {
        self.configs.borrow_mut().push(v);
        0
    }
}

/// An MTP-like configuration (interface 0: bulk IN 0x81, bulk OUT 0x02, interrupt IN 0x83)
/// with an audio-like interface 1 (alternate 0 empty, alternate 1 iso OUT 0x04).
fn conf() -> Vec<u8> {
    vec![
        9, 2, 0, 0, 2, 1, 0, 0x80, 50, //
        9, 4, 0, 0, 3, 6, 1, 1, 0, //
        7, 5, 0x81, 2, 0x00, 0x02, 0, //
        7, 5, 0x02, 2, 0x00, 0x02, 0, //
        7, 5, 0x83, 3, 0x40, 0x00, 4, //
        9, 4, 1, 0, 0, 1, 2, 0, 0, //
        9, 4, 1, 1, 1, 1, 2, 0, 0, //
        9, 5, 0x04, 0x09, 0xC0, 0x00, 1, 0, 0, //
    ]
}

fn gen_info() -> DevInfo {
    DevInfo { handle: 1, bus: 1, devnum: 16, speed: 3, internal: false, config_value: 1, conf: conf(), desc: Vec::new() }
}

/// w31-m: the URB memory of all files counts in one budget (usbgen's `MEM_USED`, a static):
/// tests running at once hold some of it, so `urb_memory_has_a_budget` saw less room (or a
/// different `before`) under parallel load. A file made by [`gen`] holds this lock shared;
/// the budget test holds it alone.
static URB_MEM: std::sync::RwLock<()> = std::sync::RwLock::new(());

/// A file with the shared hold on [`URB_MEM`] (the file goes first, then the hold).
struct Gen {
    g: UsbGen,
    _held: std::sync::RwLockReadGuard<'static, ()>,
}

impl core::ops::Deref for Gen {
    type Target = UsbGen;
    fn deref(&self) -> &UsbGen {
        &self.g
    }
}

impl core::ops::DerefMut for Gen {
    fn deref_mut(&mut self) -> &mut UsbGen {
        &mut self.g
    }
}

fn gen() -> Gen {
    let held = URB_MEM.read().unwrap_or_else(|e| e.into_inner());
    Gen { g: UsbGen::new(gen_info()), _held: held }
}

/// A `struct usbdevfs_urb` at `at` in `mem`.
fn urb(mem: &FakeMem, at: u64, kind: u8, ep: u8, flags: u32, buffer: u64, len: i32, packets: &[u32]) -> Vec<u8> {
    let mut u = vec![0u8; 56];
    u[0] = kind;
    u[1] = ep;
    u[8..12].copy_from_slice(&flags.to_le_bytes());
    u[16..24].copy_from_slice(&buffer.to_le_bytes());
    u[24..28].copy_from_slice(&len.to_le_bytes());
    u[36..40].copy_from_slice(&(packets.len() as i32).to_le_bytes());
    mem.put(at, &u);
    for (k, &l) in packets.iter().enumerate() {
        mem.put(at + 56 + k as u64 * 12, &l.to_le_bytes());
    }
    u
}

fn reap(g: &mut UsbGen, mem: &FakeMem, dev: &FakeDev) -> Option<u64> {
    match g.reap(mem, dev, 0x9000, true) {
        Outcome::Ret(0) => Some(u64::from_le_bytes(mem.get(0x9000, 8).try_into().unwrap())),
        _ => None,
    }
}

#[test]
fn bulk_out_splits_and_claims_on_first_use() {
    let (mem, dev, mut g) = (FakeMem::default(), FakeDev::new(), gen());
    let data: Vec<u8> = (0..40000u32).map(|i| i as u8).collect();
    mem.put(0x10000, &data);
    let raw = urb(&mem, 0x1000, usbgen::URB_TYPE_BULK, 0x02, usbgen::URB_ZERO_PACKET, 0x10000, 40000, &[]);
    assert_eq!(g.submit(&mem, &dev, 0x1000, &raw), 0);
    assert_eq!(dev.claims.borrow().as_slice(), &[(1, 0, 0)], "the endpoint's interface claimed");
    let s = dev.submitted.borrow().clone();
    assert_eq!(s.len(), 2);
    assert_eq!((s[0].6, s[1].6), (USBDEV_XFER_MAX, 40000 - USBDEV_XFER_MAX));
    assert_eq!(&s[1].5[..], &data[USBDEV_XFER_MAX..]);
    assert!(!s[0].2 && s[1].2, "the zero-length packet flag on the last piece only");
    assert_eq!(reap(&mut g, &mem, &dev), None);
    dev.finish(s[0].3, 0, &[], USBDEV_XFER_MAX as u32);
    assert_eq!(reap(&mut g, &mem, &dev), None, "half of it");
    dev.finish(s[1].3, 0, &[], (40000 - USBDEV_XFER_MAX) as u32);
    assert_eq!(g.poll_bits() & 4, 0, "(poll looks after progress)");
    g.progress(&dev);
    assert_eq!(g.poll_bits() & 4, 4, "POLLOUT once finished");
    assert_eq!(reap(&mut g, &mem, &dev), Some(0x1000));
    assert_eq!(mem.i32_at(0x1000 + 4), 0);
    assert_eq!(mem.i32_at(0x1000 + 28), 40000);
}

#[test]
fn short_bulk_in_ends_the_urb_and_cancels_the_rest() {
    let (mem, dev, mut g) = (FakeMem::default(), FakeDev::new(), gen());
    let raw = urb(&mem, 0x1000, usbgen::URB_TYPE_BULK, 0x81, 0, 0x20000, 70000, &[]);
    assert_eq!(g.submit(&mem, &dev, 0x1000, &raw), 0);
    let tags = dev.tags();
    assert_eq!(tags.len(), 3);
    dev.finish(tags[0], 0, b"short answer", 12);
    g.progress(&dev);
    assert_eq!(dev.cancelled.borrow().as_slice(), &tags[1..], "the later pieces cancelled");
    assert_eq!(reap(&mut g, &mem, &dev), None, "until they are back");
    dev.finish(tags[1], -104, &[], 0);
    dev.finish(tags[2], -104, &[], 0);
    assert_eq!(reap(&mut g, &mem, &dev), Some(0x1000));
    assert_eq!(mem.i32_at(0x1004), 0, "a short transfer is no error");
    assert_eq!(mem.i32_at(0x1000 + 28), 12);
    assert_eq!(mem.get(0x20000, 12), b"short answer");
}

#[test]
fn short_not_ok_reports_eremoteio() {
    let (mem, dev, mut g) = (FakeMem::default(), FakeDev::new(), gen());
    let raw = urb(&mem, 0x1000, usbgen::URB_TYPE_BULK, 0x81, usbgen::URB_SHORT_NOT_OK, 0x20000, 512, &[]);
    assert_eq!(g.submit(&mem, &dev, 0x1000, &raw), 0);
    dev.finish(dev.tags()[0], 0, b"ab", 2);
    assert_eq!(reap(&mut g, &mem, &dev), Some(0x1000));
    assert_eq!(mem.i32_at(0x1004), -121);
}

#[test]
fn iso_urb_packets_and_error_count() {
    let (mem, dev, mut g) = (FakeMem::default(), FakeDev::new(), gen());
    let lens = vec![192u32; 40];
    mem.put(0x30000, &vec![7u8; 192 * 40]);
    let raw = urb(&mem, 0x2000, usbgen::URB_TYPE_ISO, 0x04, usbgen::URB_ISO_ASAP, 0x30000, 192 * 40, &lens);
    // not claimed in alternate 1 yet: the endpoint is not in alternate 0
    assert_eq!(g.submit(&mem, &dev, 0x2000, &raw), usbgen::ENOENT);
    assert_eq!(g.set_interface(1, 1, &dev), 0);
    assert_eq!(dev.claims.borrow().as_slice(), &[(1, 1, 0), (1, 1, 1)]);
    assert_eq!(g.submit(&mem, &dev, 0x2000, &raw), 0);
    let s = dev.submitted.borrow().clone();
    assert_eq!(s.len(), 2, "32 packets, then 8");
    assert_eq!((s[0].4.len(), s[1].4.len()), (32, 8));
    assert_eq!(s[0].1, 1);
    dev.finish(s[0].3, 0, &[], 192 * 32);
    {
        let s1 = s[1].3;
        let mut done = dev.done.borrow_mut();
        let mut packets = vec![(192, 0); 8];
        packets[3] = (0, -18);
        done.insert(s1, Reaped { tag: s1, status: 0, actual: 192 * 7, ep: 0x04, kind: 1, packets, data: Vec::new() });
    }
    assert_eq!(reap(&mut g, &mem, &dev), Some(0x2000));
    assert_eq!(mem.i32_at(0x2004), 0);
    assert_eq!(mem.i32_at(0x2000 + 40), 1, "error_count");
    assert_eq!(mem.i32_at(0x2000 + 28), 192 * 39);
    let p = 0x2000 + 56 + (32 + 3) * 12;
    assert_eq!(mem.i32_at(p + 4), 0);
    assert_eq!(mem.i32_at(p + 8), -18, "the missed packet's status");
    assert_eq!(mem.i32_at(0x2000 + 56 + 4), 192);
}

#[test]
fn a_full_endpoint_keeps_the_order() {
    let (mem, dev, mut g) = (FakeMem::default(), FakeDev::new(), gen());
    *dev.room.borrow_mut() = 1;
    let a = urb(&mem, 0x1000, usbgen::URB_TYPE_BULK, 0x02, 0, 0x10000, 100, &[]);
    let b = urb(&mem, 0x1100, usbgen::URB_TYPE_BULK, 0x02, 0, 0x11000, 100, &[]);
    assert_eq!(g.submit(&mem, &dev, 0x1000, &a), 0);
    assert_eq!(g.submit(&mem, &dev, 0x1100, &b), 0, "queued here");
    assert_eq!(dev.submitted.borrow().len(), 1);
    dev.finish(dev.tags()[0], 0, &[], 100);
    *dev.room.borrow_mut() = 1;
    assert_eq!(reap(&mut g, &mem, &dev), Some(0x1000));
    assert_eq!(dev.submitted.borrow().len(), 2, "the second sent once there was room");
}

#[test]
fn discard_and_disconnect() {
    let (mem, dev, mut g) = (FakeMem::default(), FakeDev::new(), gen());
    let raw = urb(&mem, 0x1000, usbgen::URB_TYPE_INTERRUPT, 0x83, 0, 0x10000, 64, &[]);
    assert_eq!(g.submit(&mem, &dev, 0x1000, &raw), 0);
    assert_eq!(g.discard(&dev, 0x1000), 0);
    assert_eq!(g.discard(&dev, 0x1234), usbgen::EINVAL);
    assert_eq!(dev.cancelled.borrow().len(), 1);
    assert_eq!(reap(&mut g, &mem, &dev), None, "until the driver gave it back");
    dev.finish(dev.tags()[0], -104, &[], 0);
    assert_eq!(reap(&mut g, &mem, &dev), Some(0x1000));
    assert_eq!(mem.i32_at(0x1004), -104);
    // a pending URB when the device goes
    let raw = urb(&mem, 0x1100, usbgen::URB_TYPE_BULK, 0x81, 0, 0x10000, 64, &[]);
    assert_eq!(g.submit(&mem, &dev, 0x1100, &raw), 0);
    g.disconnect();
    assert_eq!(g.poll_bits() & 0x18, 0x18, "POLLERR | POLLHUP");
    assert_eq!(reap(&mut g, &mem, &dev), Some(0x1100));
    assert_eq!(mem.i32_at(0x1104), -19);
    assert!(matches!(g.reap(&mem, &dev, 0x9000, false), Outcome::Ret(-19)), "nothing left: ENODEV, no block");
    assert_eq!(g.submit(&mem, &dev, 0x1200, &raw), usbgen::ENODEV);
}

#[test]
fn claims_refused_and_released() {
    let (mem, dev, mut g) = (FakeMem::default(), FakeDev::new(), gen());
    dev.busy.borrow_mut().push(0);
    let raw = urb(&mem, 0x1000, usbgen::URB_TYPE_BULK, 0x81, 0, 0x10000, 64, &[]);
    assert_eq!(g.submit(&mem, &dev, 0x1000, &raw), usbgen::EBUSY, "a native driver's interface");
    assert_eq!(g.claim(0, &dev), usbgen::EBUSY);
    assert_eq!(g.claim(5, &dev), usbgen::EINVAL, "no such interface");
    g.allowed_mask = 0;
    assert_eq!(g.claim(1, &dev), usbgen::EPERM, "after USBDEVFS_DROP_PRIVILEGES");
    g.allowed_mask = u32::MAX;
    assert_eq!(g.claim(1, &dev), 0);
    assert_eq!(g.release(1, &dev), 0);
    assert_eq!(g.release(1, &dev), usbgen::EINVAL);
    assert_eq!(dev.released.borrow().as_slice(), &[1]);
    // a device usb-driver drives itself
    let mut k = UsbGen::new(DevInfo { internal: true, ..g.info.clone() });
    assert_eq!(k.claim(0, &dev), usbgen::EBUSY);
}

#[test]
fn release_and_alternates_end_pending_urbs() {
    let (mem, dev, mut g) = (FakeMem::default(), FakeDev::new(), gen());
    let raw = urb(&mem, 0x1000, usbgen::URB_TYPE_BULK, 0x81, 0, 0x10000, 64, &[]);
    assert_eq!(g.submit(&mem, &dev, 0x1000, &raw), 0);
    assert_eq!(g.release(0, &dev), 0);
    assert_eq!(reap(&mut g, &mem, &dev), Some(0x1000));
    assert_eq!(mem.i32_at(0x1004), -2, "ENOENT, as Linux kills them");
    assert!(g.tags_in_flight().is_empty());
}

#[test]
fn control_urbs_and_their_special_requests() {
    let (mem, dev, mut g) = (FakeMem::default(), FakeDev::new(), gen());
    // GET_DESCRIPTOR (device): straight to the driver, done at once
    mem.put(0x4000, &[0x80, 6, 0, 1, 0, 0, 18, 0]);
    let raw = urb(&mem, 0x1000, usbgen::URB_TYPE_CONTROL, 0, 0, 0x4000, 8 + 18, &[]);
    assert_eq!(g.submit(&mem, &dev, 0x1000, &raw), 0);
    assert_eq!(reap(&mut g, &mem, &dev), Some(0x1000));
    assert_eq!(mem.i32_at(0x1000 + 28), 4);
    assert_eq!(mem.get(0x4008, 4), vec![0x5A; 4]);
    // SET_INTERFACE as a control URB: the ioctl's path (a claim in alternate 1)
    mem.put(0x4100, &[0x01, 11, 1, 0, 1, 0, 0, 0]);
    let raw = urb(&mem, 0x1100, usbgen::URB_TYPE_CONTROL, 0, 0, 0x4100, 8, &[]);
    assert_eq!(g.submit(&mem, &dev, 0x1100, &raw), 0);
    assert_eq!(dev.claims.borrow().last(), Some(&(1, 1, 1)));
    assert_eq!(dev.controls.borrow().len(), 1, "not sent as a control transfer");
    // a class request to interface 0 claims it
    let r = g.control([0x21, 0x66, 0, 0, 0, 0, 0, 0], &[], 100, &dev);
    assert!(r.is_ok());
    assert!(dev.claims.borrow().contains(&(1, 0, 0)));
    // SET_CONFIGURATION while interfaces are claimed: refused
    assert_eq!(g.set_configuration(2, &dev), usbgen::EBUSY);
    assert_eq!(g.set_configuration(1, &dev), 0, "the one in use");
}

#[test]
fn synchronous_bulk_and_its_timeout() {
    let (mem, dev, mut g) = (FakeMem::default(), FakeDev::new(), gen());
    assert_eq!(g.sync_submit(&mem, &dev, 7, 0x81, 64, 0x50000), 0);
    assert_eq!(g.sync_result(&mem, &dev, 7, false), None);
    assert_eq!(g.sync_result(&mem, &dev, 7, true), None, "cancelled: back when the driver says");
    dev.finish(dev.tags()[0], -104, &[], 0);
    assert_eq!(g.sync_result(&mem, &dev, 7, false), Some(usbgen::ETIMEDOUT));
    assert_eq!(g.sync_submit(&mem, &dev, 7, 0x81, 64, 0x50000), 0);
    dev.finish(dev.tags()[1], 0, b"xyz", 3);
    assert_eq!(g.sync_result(&mem, &dev, 7, false), Some(3));
    assert_eq!(mem.get(0x50000, 3), b"xyz");
    assert!(!g.reapable(), "synchronous transfers are never reaped");
}

#[test]
fn bad_urbs_refused() {
    let (mem, dev, mut g) = (FakeMem::default(), FakeDev::new(), gen());
    let raw = urb(&mem, 0x1000, usbgen::URB_TYPE_ISO, 0x81, 0, 0x10000, 64, &[64]);
    assert_eq!(g.submit(&mem, &dev, 0x1000, &raw), usbgen::EINVAL, "an iso URB on a bulk endpoint");
    let raw = urb(&mem, 0x1000, usbgen::URB_TYPE_BULK, 0x85, 0, 0x10000, 64, &[]);
    assert_eq!(g.submit(&mem, &dev, 0x1000, &raw), usbgen::ENOENT, "no such endpoint");
    let raw = urb(&mem, 0x1000, usbgen::URB_TYPE_BULK, 0x81, 0, 0x10000, -1, &[]);
    assert_eq!(g.submit(&mem, &dev, 0x1000, &raw), usbgen::EINVAL);
    let raw = urb(&mem, 0x1000, usbgen::URB_TYPE_BULK, 0x02, 0, 0xBAD, 64, &[]);
    assert_eq!(g.submit(&mem, &dev, 0x1000, &raw), -14, "unreadable OUT data");
    assert_eq!(g.set_interface(1, 1, &dev), 0);
    let raw = urb(&mem, 0x1000, usbgen::URB_TYPE_ISO, 0x04, 0, 0x10000, 100, &[64, 64]);
    assert_eq!(g.submit(&mem, &dev, 0x1000, &raw), usbgen::EINVAL, "packets longer than the buffer");
    let raw = urb(&mem, 0x1000, usbgen::URB_TYPE_ISO, 0x04, 0, 0x10000, 100, &[]);
    assert_eq!(g.submit(&mem, &dev, 0x1000, &raw), usbgen::EINVAL, "no packets");
    // a bulk URB on an interrupt endpoint is taken as interrupt
    let raw = urb(&mem, 0x1000, usbgen::URB_TYPE_BULK, 0x83, 0, 0x10000, 64, &[]);
    assert_eq!(g.submit(&mem, &dev, 0x1000, &raw), 0);
    assert_eq!(dev.submitted.borrow().last().unwrap().1, 3);
    assert_eq!(g.submit(&mem, &dev, 0x1000, &raw), usbgen::EINVAL, "the same URB twice");
}

#[test]
fn close_cancels_and_releases() {
    let (mem, dev, mut g) = (FakeMem::default(), FakeDev::new(), gen());
    let raw = urb(&mem, 0x1000, usbgen::URB_TYPE_BULK, 0x81, 0, 0x10000, 64, &[]);
    assert_eq!(g.submit(&mem, &dev, 0x1000, &raw), 0);
    g.close(&dev);
    assert_eq!(dev.cancelled.borrow().len(), 1);
    assert_eq!(dev.released.borrow().as_slice(), &[0]);
}

#[test]
fn interfaces_of_a_configuration() {
    let v = usbgen::interfaces(&conf());
    assert_eq!(v.len(), 3);
    assert_eq!((v[0].0, v[0].1, v[0].2.len()), (0, 0, 3));
    assert_eq!((v[2].0, v[2].1), (1, 1));
    assert_eq!(v[2].2[0].kind, 1);
    // a descriptor that lies about its length ends the walk
    let mut bad = conf();
    bad[9] = 200;
    assert!(usbgen::interfaces(&bad).is_empty());
}

#[test]
fn driver_names() {
    assert_eq!(usbgen::driver_name(ENDPOINT_USBFS, false, 0), "usbfs");
    assert_eq!(usbgen::driver_name(0, true, 3), "usbhid");
    assert_eq!(usbgen::driver_name(0, true, 8), "usb-storage");
    assert_eq!(usbgen::driver_name(ENDPOINT_BT, false, 0xE0), "btusb");
    assert_eq!(usbgen::driver_name(ENDPOINT_LX_SOUND, false, 1), "snd-usb-audio");
}

#[test]
fn window_parts_do_not_overlap() {
    let clients = [ENDPOINT_USB_NET, ENDPOINT_WIFI, ENDPOINT_BT, ENDPOINT_USB_LP, ENDPOINT_USBFS, ENDPOINT_LX_SOUND];
    let mut parts: Vec<usize> = clients.iter().map(|&c| usbdev_region(c)).collect();
    parts.sort();
    parts.dedup();
    assert_eq!(parts.len(), clients.len());
    assert!(parts.iter().all(|&p| p + USBDEV_REGION <= USBDEV_WINDOW_PAGES as usize * 4096));
    assert!(USBDEV_XFER_MAX + USBDEV_XFER_HEADER + USBDEV_ISO_PACKETS * 8 <= USBDEV_REGION, "a reaped transfer fits one part");
    assert!(USBDEV_XFER_MAX + USBDEV_ISO_PACKETS * 4 + 4 <= USBDEV_REGION, "a submitted one too");
}

// ---------------------------------------------------------------------------------------
// uac.rs (the sound service's USB audio card, in the kernel through usbgen)
// ---------------------------------------------------------------------------------------

use crate::linux::usbgen::uac;

/// QEMU's `usb-audio` (UAC1, stereo): AudioControl interface 0, AudioStreaming interface 1
/// (alternate 1: 48 kHz 16-bit stereo on isochronous OUT 0x01, 192 bytes, synchronous).
fn qemu_audio_conf() -> Vec<u8> {
    vec![
        9, 2, 0x64, 0, 2, 1, 0, 0xC0, 1, //
        9, 4, 0, 0, 0, 1, 1, 0, 0, // AudioControl
        9, 0x24, 1, 0x00, 0x01, 0x27, 0, 1, 1, // header 1.00, interface 1
        12, 0x24, 2, 1, 0x01, 0x01, 0, 2, 3, 0, 0, 0, // input terminal (USB streaming)
        9, 0x24, 6, 2, 1, 1, 3, 0, 0, // feature unit
        9, 0x24, 3, 3, 0x01, 0x03, 0, 2, 0, // output terminal (speaker)
        9, 4, 1, 0, 0, 1, 2, 0, 0, // AudioStreaming alternate 0
        9, 4, 1, 1, 1, 1, 2, 0, 0, // alternate 1
        7, 0x24, 1, 1, 1, 1, 0, // AS_GENERAL: terminal 1, PCM
        11, 0x24, 2, 1, 2, 2, 16, 1, 0x80, 0xBB, 0x00, // type I: 2 ch, 2 bytes, 16 bits, 48000
        9, 5, 0x01, 0x0D, 0xC0, 0x00, 1, 0, 0, // iso OUT, synchronous, 192 bytes
        7, 0x25, 1, 0x00, 0, 0, 0, // EP_GENERAL: no sampling frequency control
    ]
}

#[test]
fn qemu_usb_audio_is_found() {
    let o = uac::find_playback(&qemu_audio_conf()).expect("a playback stream");
    assert!(!o.uac2);
    assert_eq!((o.ac_iface, o.iface, o.alt, o.ep), (0, 1, 1, 0x01));
    assert_eq!(o.max_packet(), 192);
    assert_eq!(o.sync, 3);
    assert_eq!(o.rates, vec![48000]);
    assert!(!o.freq_ctl);
    assert_eq!(o.packets_per_second(1), 1000);
    assert!(o.takes(48000, 1));
    assert!(!o.takes(44100, 1), "not a rate of it");
    assert!(uac::rate_request(&o, 48000).is_none(), "one rate, no control: no request");
}

#[test]
fn uac1_rates_and_the_endpoint_request() {
    let mut c = qemu_audio_conf();
    // two rates (44100, 48000) and the sampling frequency control
    let at = c.iter().position(|&b| b == 11).unwrap();
    c.splice(at..at + 11, [14u8, 0x24, 2, 1, 2, 2, 16, 2, 0x44, 0xAC, 0x00, 0x80, 0xBB, 0x00]);
    let n = c.len();
    c[n - 4] = 1;
    let o = uac::find_playback(&c).unwrap();
    assert_eq!(o.rates, vec![44100, 48000]);
    assert!(o.freq_ctl);
    let (setup, data) = uac::rate_request(&o, 44100).unwrap();
    assert_eq!(setup, [0x22, 1, 0, 1, 0x01, 0, 3, 0]);
    assert_eq!(data, vec![0x44, 0xAC, 0x00]);
    // 24-bit or mono streams are not taken
    let mut m = qemu_audio_conf();
    let at = m.iter().position(|&b| b == 11).unwrap();
    m[at + 4] = 1;
    assert!(uac::find_playback(&m).is_none());
}

#[test]
fn uac2_clock_and_ranges() {
    let c: Vec<u8> = vec![
        9, 2, 0, 0, 2, 1, 0, 0x80, 50, //
        9, 4, 0, 0, 0, 1, 1, 0x20, 0, // AudioControl, UAC2
        9, 0x24, 1, 0x00, 0x02, 8, 0, 0, 0, // header 2.00
        8, 0x24, 0x0A, 0x29, 1, 7, 0, 0, // clock source 0x29
        17, 0x24, 2, 2, 0x01, 0x01, 0, 0x29, 2, 3, 0, 0, 0, 0, 0, 0, 0, // input terminal 2, clock 0x29
        9, 4, 1, 0, 0, 1, 2, 0x20, 0, //
        9, 4, 1, 1, 2, 1, 2, 0x20, 0, //
        16, 0x24, 1, 2, 0, 1, 1, 0, 0, 0, 2, 3, 0, 0, 0, 0, // AS_GENERAL: terminal 2, PCM, 2 ch
        6, 0x24, 2, 1, 2, 16, // type I: 2-byte subslots, 16 bits
        7, 5, 0x01, 0x05, 0x00, 0x01, 1, // iso OUT, asynchronous, 256 bytes, every microframe
        8, 0x25, 1, 0, 0, 0, 0, 0, // CS endpoint
        7, 5, 0x81, 0x11, 4, 0, 4, // feedback IN (skipped)
    ];
    let mut o = uac::find_playback(&c).unwrap();
    assert!(o.uac2);
    assert_eq!((o.ac_iface, o.clock, o.iface, o.alt, o.ep, o.sync), (0, 0x29, 1, 1, 0x01, 1));
    assert_eq!(uac::range_request(&o), [0xA1, 2, 0, 1, 0, 0x29, 98, 0]);
    // one range 44100..48000 step 3900: 44100 and 48000 both on it
    let mut b = vec![1u8, 0];
    for v in [44100u32, 48000, 3900] {
        b.extend_from_slice(&v.to_le_bytes());
    }
    assert_eq!(uac::parse_ranges(&b), vec![44100, 48000]);
    // discrete rates 32000, 48000, 96000
    let mut b = vec![3u8, 0];
    for r in [32000u32, 48000, 96000] {
        for v in [r, r, 0] {
            b.extend_from_slice(&v.to_le_bytes());
        }
    }
    o.rates = uac::parse_ranges(&b);
    assert_eq!(o.rates, vec![48000]);
    assert_eq!(o.packets_per_second(3), 8000);
    assert!(o.takes(48000, 3), "6 frames in 256 bytes");
    let (setup, data) = uac::rate_request(&o, 48000).unwrap();
    assert_eq!(setup, [0x21, 1, 0, 1, 0, 0x29, 4, 0]);
    assert_eq!(data, 48000u32.to_le_bytes().to_vec());
    assert_eq!(uac::parse_ranges(&[5, 0, 1]), Vec::<u32>::new(), "cut short");
}

#[test]
fn pacer_spreads_the_frames() {
    let mut p = uac::Pacer::new(44100, 1000);
    let v: Vec<u32> = (0..10).map(|_| p.next()).collect();
    assert_eq!(v.iter().sum::<u32>(), 441);
    assert!(v.iter().all(|&n| n == 44 || n == 45));
    let mut p = uac::Pacer::new(48000, 1000);
    assert!((0..100).all(|_| p.next() == 48));
    let mut p = uac::Pacer::new(48000, 8000);
    assert!((0..100).all(|_| p.next() == 6));
    assert_eq!(uac::card_id("QEMU USB Audio"), "QEMUUSBAudio");
    assert_eq!(uac::card_id("--"), "Device");
}

/// Disks and printers usb-driver drives keep their own faces (`hwinfo`, `usblp`): usbfs
/// leaves them out by their interface class, before those lists are read.
#[test]
fn disks_and_printers_are_left_to_their_faces() {
    let conf = |class: u8| {
        let mut c = vec![9u8, 2, 0, 0, 1, 1, 0, 0x80, 50];
        c.extend_from_slice(&[9, 4, 0, 0, 2, class, 6, 80, 0]);
        c.extend_from_slice(&[7, 5, 0x81, 2, 64, 0, 0]);
        c.extend_from_slice(&[9, 4, 0, 1, 0, 0xFF, 0, 0, 0]); // (an alternate: not counted)
        let n = c.len() as u16;
        c[2..4].copy_from_slice(&n.to_le_bytes());
        c
    };
    assert_eq!(usbgen::iface_classes(&conf(8)), vec![8]);
    assert!(usbgen::other_face(true, &[conf(8)]));
    assert!(usbgen::other_face(true, &[conf(7)]));
    assert!(!usbgen::other_face(false, &[conf(8)]), "a disk usb-driver left alone is usbfs's");
    assert!(!usbgen::other_face(true, &[conf(3)]), "HID stays (driver usbhid)");
    assert!(!usbgen::other_face(true, &[]));
}

// ---------------------------------------------------------------------------------------
// Review round 1
// ---------------------------------------------------------------------------------------

#[test]
fn headset_with_buttons_keeps_hid_and_offers_audio() {
    // a headset: 0 AudioControl, 1 and 2 AudioStreaming, 3 HID (the volume buttons)
    let (internal, native) = isoch::native_ifaces(false, &[0, 1, 2, 3], &[3]);
    assert!(!internal, "the audio interfaces stay claimable");
    assert_eq!(native, vec![3]);
    assert_eq!(isoch::claim_check(internal, &native, 1), Ok(()));
    assert_eq!(isoch::claim_check(internal, &native, 0), Ok(()));
    assert_eq!(isoch::claim_check(internal, &native, 3), Err(-16), "HID is usb-driver's: EBUSY");
    // a keyboard (only HID): usb-driver's alone
    let (internal, native) = isoch::native_ifaces(false, &[0, 1], &[0, 1]);
    assert!(internal);
    assert_eq!(isoch::claim_check(internal, &native, 0), Err(-1));
    // a hub or a disk: usb-driver's whole
    assert!(isoch::native_ifaces(true, &[0], &[]).0);
    // no HID at all: nothing native
    let (internal, native) = isoch::native_ifaces(false, &[0, 1], &[]);
    assert!(!internal && native.is_empty());
}

#[test]
fn iso_packets_longer_than_the_esit_are_refused() {
    // full speed, 192-byte packets: ESIT 192
    let esit = 192 * (0 + 1) * (0 + 1);
    assert!(isoch::iso_packet_fits(192, esit));
    assert!(!isoch::iso_packet_fits(193, esit));
    assert!(!isoch::iso_packet_fits(3000, esit));
    assert!(isoch::iso_packet_fits(0, 0));
    assert_eq!(isoch::EMSGSIZE, -90);
    // usbfs: the URB is refused at submit (endpoint 0x04: 192 bytes an interval)
    let (mem, dev, mut g) = (FakeMem::default(), FakeDev::new(), gen());
    assert_eq!(g.set_interface(1, 1, &dev), 0);
    let raw = urb(&mem, 0x2000, usbgen::URB_TYPE_ISO, 0x04, usbgen::URB_ISO_ASAP, 0x30000, 192 + 3000, &[192, 3000]);
    assert_eq!(g.submit(&mem, &dev, 0x2000, &raw), isoch::EMSGSIZE);
    assert!(dev.submitted.borrow().is_empty(), "nothing went to the driver");
    let raw = urb(&mem, 0x2100, usbgen::URB_TYPE_ISO, 0x04, usbgen::URB_ISO_ASAP, 0x30000, 384, &[192, 192]);
    assert_eq!(g.submit(&mem, &dev, 0x2100, &raw), 0);
    // the TRB's TBC (bits 7-8) and TLBPC (16-19) never spill into other fields, whatever
    // the length
    for len in [1u32, 1024, 3072, 65535, 1 << 20] {
        let c = isoch::iso_trb_control(len, 1024, 0, false, false);
        assert_eq!(c >> 10 & 0x3F, 5, "type stays Isoch for {}", len);
        assert_eq!(c & (1 << 31), 1 << 31, "SIA (as soon as possible) for {}", len);
        assert_eq!(c >> 20 & 0x7FF, 0, "frame id not touched for {}", len);
    }
}

#[test]
fn usbfs_class_requests_refused_while_a_native_driver_shares_the_device() {
    // the Bluetooth HCI command is a class request to the device (0x20): refused when
    // another driver holds an interface
    assert!(isoch::usbfs_shared_refused(true, 0x20, true));
    assert!(isoch::usbfs_shared_refused(true, 0x40, true), "vendor too");
    assert!(isoch::usbfs_shared_refused(true, 0xC0, true), "IN as well");
    assert!(!isoch::usbfs_shared_refused(true, 0x21, true), "to its own interface: the claim rule decides");
    assert!(!isoch::usbfs_shared_refused(true, 0x80, true), "standard requests stay (GET_DESCRIPTOR)");
    assert!(!isoch::usbfs_shared_refused(true, 0x20, false), "nobody else: allowed");
    assert!(!isoch::usbfs_shared_refused(false, 0x20, true), "a native client's own rule");
}

#[test]
fn urb_memory_has_a_budget() {
    let _alone = URB_MEM.write().unwrap_or_else(|e| e.into_inner());
    let (mem, dev, mut g) = (FakeMem::default(), FakeDev::new(), UsbGen::new(gen_info()));
    let before = usbgen::mem_used();
    let mut ok = 0;
    let mut refused = false;
    for i in 0..20u64 {
        let at = 0x100000 + i * 0x100;
        let raw = urb(&mem, at, usbgen::URB_TYPE_BULK, 0x81, 0, 0x2000_0000 + i * 0x10_0000, 1 << 20, &[]);
        match g.submit(&mem, &dev, at, &raw) {
            0 => ok += 1,
            usbgen::ENOMEM => {
                refused = true;
                break;
            }
            e => panic!("submit {}: {}", i, e),
        }
    }
    assert!(refused, "past 16 MiB: ENOMEM");
    assert!(ok >= 14 && ok <= 16, "{} MiB taken", ok);
    assert!(usbgen::mem_used() >= before + (ok << 20) - (1 << 20));
    drop(g);
    assert!(usbgen::mem_used() < before + (1 << 20), "given back when the file closes");
}

#[test]
fn synchronous_transfers_are_per_thread() {
    let (mem, dev, mut g) = (FakeMem::default(), FakeDev::new(), gen());
    assert_eq!(g.sync_submit(&mem, &dev, 1, 0x81, 64, 0x50000), 0);
    assert_eq!(g.sync_submit(&mem, &dev, 2, 0x81, 64, 0x60000), 0, "another thread's own");
    let t = dev.tags();
    dev.finish(t[1], 0, b"two", 3);
    assert_eq!(g.sync_result(&mem, &dev, 1, false), None, "thread 1's not done");
    assert_eq!(g.sync_result(&mem, &dev, 2, false), Some(3));
    assert_eq!(mem.get(0x60000, 3), b"two");
    dev.finish(t[0], 0, b"one", 3);
    assert_eq!(g.sync_result(&mem, &dev, 1, false), Some(3));
    assert_eq!(mem.get(0x50000, 3), b"one");
}

// ---------------------------------------------------------------------------------------
// Review round 2
// ---------------------------------------------------------------------------------------

#[test]
fn card_1_is_the_first_device_with_a_usable_rate() {
    let only96 = uac::UacOut { rates: vec![], ..Default::default() };
    let dac48 = uac::UacOut { rates: vec![48000], ..Default::default() };
    // A (handle 1) plays only 96 kHz, B (handle 2) 48 kHz: both choose B
    let c = vec![(1, only96.clone()), (2, dac48.clone())];
    assert_eq!(uac::pick(&c, false), Some(1));
    assert_eq!(uac::pick(&c, true), Some(1), "the kernel's choice is the same");
    // the lowest handle wins among usable ones, whatever the order
    let c = vec![(5, dac48.clone()), (3, dac48.clone()), (1, only96.clone())];
    assert_eq!(uac::pick(&c, false), Some(1));
    // a UAC2 device whose rates were not asked: the kernel counts it, the sound service
    // (which asked, and found none) does not
    let uac2 = uac::UacOut { uac2: true, rates: vec![], ..Default::default() };
    let c = vec![(1, uac2), (2, dac48)];
    assert_eq!(uac::pick(&c, true), Some(0));
    assert_eq!(uac::pick(&c, false), Some(1));
    assert_eq!(uac::pick(&[(1, only96)], false), None);
}


// ---------------------------------------------------------------------------------------
// w30-n: the UAC2 announce gap (the sound service's readings decide the kernel's card 1)
// ---------------------------------------------------------------------------------------

#[test]
fn uac2_readings_make_the_kernels_card_1_the_services() {
    assert_eq!(uac::rate_mask(&[48000]), uac::RATES_READ | 2);
    assert_eq!(uac::rate_mask(&[44100, 48000, 96000]), uac::RATES_READ | 3);
    assert_eq!(uac::rate_mask(&[]), uac::RATES_READ);
    assert_eq!(uac::mask_rates(uac::RATES_READ | 3), vec![44100, 48000]);
    let uac2 = uac::UacOut { uac2: true, rates: vec![], ..Default::default() };
    let dac48 = uac::UacOut { rates: vec![48000], ..Default::default() };
    let both = vec![(1, uac2.clone()), (2, dac48.clone())];
    // no reading yet: the kernel takes the UAC2 device (A), as before
    let mut k = both.clone();
    uac::apply_reports(&mut k, &[]);
    assert_eq!(k[uac::pick(&k, true).unwrap()].0, 1);
    // the service could not read A's rates (or it takes none of 44.1/48 kHz): it plays on
    // B, and the kernel's card 1 is B too (before w30-n: A announced, B played)
    let mut k = both.clone();
    uac::apply_reports(&mut k, &[(1, uac::rate_mask(&[]))]);
    assert_eq!(k[uac::pick(&k, true).unwrap()].0, 2);
    let mut svc = both.clone();
    svc[0].1.rates = vec![];
    assert_eq!(svc[uac::pick(&svc, false).unwrap()].0, 2, "the service's own choice");
    // A read with 48 kHz: card 1 is A, with that rate (stream0's Rates)
    let mut k = both.clone();
    uac::apply_reports(&mut k, &[(1, uac::rate_mask(&[48000]))]);
    let i = uac::pick(&k, true).unwrap();
    assert_eq!((k[i].0, k[i].1.rates.clone()), (1, vec![48000]));
    // a reading never touches a UAC1 device, nor another handle's stream
    let mut k = both.clone();
    uac::apply_reports(&mut k, &[(2, uac::rate_mask(&[])), (7, uac::RATES_READ)]);
    assert_eq!(k.len(), 2);
    assert_eq!(k[uac::pick(&k, true).unwrap()].0, 1);
    // a forgotten reading (0) counts as none
    let mut k = both;
    uac::apply_reports(&mut k, &[(1, 0)]);
    assert_eq!(k[uac::pick(&k, true).unwrap()].0, 1);
}
