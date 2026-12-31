// w26-d begin (the whole crate)
//! # Hydra USB printer class driver (usb-printer)
//!
//! USB printers (interface class 7, subclass 1: unidirectional, bidirectional and IEEE
//! 1284.4 printers) for Linux programs: CUPS' `usb` backend reaches them through libusb and
//! usbfs (`/dev/bus/usb/BBB/DDD`), simple tools through `/dev/usb/lpN` (Linux's usblp).
//! Both device files are the kernel's (`src/compat/linux/usblp.rs`); they forward to this
//! driver, which serves [`ENDPOINT_USB_LP`] (`MSG_USBLP_*`).
//!
//! It runs in Ring 3 with no device memory and no DMA: the printer is reached only through
//! usb-driver's device protocol (`MSG_USBDEV_*`), which claims the printer interface for this
//! process and moves the transfers. Everything the printer sends (descriptors, the 1284
//! device ID, status) is parsed with every length checked (`class.rs`).
//!
//! It polls usb-driver on a timer: every tick while print data is in flight, else every
//! second (hot-plug). When the list of printers changes it rings its doorbell
//! ([`USBLP_SIGNAL_LIST`]): the kernel writes the device files again.

#![no_std]
#![no_main]

extern crate alloc;

mod class;
mod lp;

use alloc::vec::Vec;
use core::cell::Cell;

use hydra_rt::protocol::*;
use hydra_rt::{println, sys, Message, WINDOW_SIZE};

use crate::lp::{DevRec, Driver, Polled, Usb, EINVAL, EIO, ENODEV};

hydra_rt::entry!(main);

const ENOSYS: i64 = -38;
const ETIMEDOUT: i64 = -110;

/// usb-driver's device protocol through the system calls.
struct UsbBus {
    win: *mut u8,
    stale: Cell<bool>,
}

impl UsbBus {
    fn w(&self) -> &'static mut [u8] {
        self.settle();
        // w27-f: its own part of the shared window
        unsafe { core::slice::from_raw_parts_mut(self.win.add(usbdev_region(ENDPOINT_USB_LP)), USBDEV_REGION) }
    }

    /// After a call that timed out, usb-driver may still use the window: a later answered
    /// call tells it is done (as usbnet-driver).
    fn settle(&self) {
        for i in 0..5u64 {
            if !self.stale.get() {
                return;
            }
            match sys::svc_call(ENDPOINT_USB_DEV, Message::new(MSG_USBDEV_LIST as u64, [0, 0, 0, 0]), 100) {
                Ok(_) => self.stale.set(false),
                Err(ETIMEDOUT) => sys::sleep_ms(20 << i),
                Err(_) => self.stale.set(false),
            }
        }
    }

    fn call(&self, label: u32, args: [u64; 4]) -> Result<[u64; 4], i64> {
        self.settle();
        if self.stale.get() {
            return Err(EIO);
        }
        match sys::svc_call(ENDPOINT_USB_DEV, Message::new(label as u64, args), 300) {
            Ok(r) if r.label == MSG_USBDEV_REPLY as u64 && (r.args[0] as i64) >= 0 => Ok(r.args),
            Ok(r) if r.label == MSG_USBDEV_REPLY as u64 => Err(r.args[0] as i64),
            Ok(_) => Err(EIO),
            Err(e) => {
                if e == ETIMEDOUT {
                    self.stale.set(true);
                }
                Err(e)
            }
        }
    }
}

fn u16_at(b: &[u8], at: usize) -> u16 {
    u16::from_le_bytes([b[at], b[at + 1]])
}
fn u32_at(b: &[u8], at: usize) -> u32 {
    u32::from_le_bytes([b[at], b[at + 1], b[at + 2], b[at + 3]])
}

impl Usb for UsbBus {
    fn list(&mut self) -> Result<Vec<DevRec>, i64> {
        let r = self.call(MSG_USBDEV_LIST, [0, (USBDEV_REGION / USBDEV_RECORD) as u64, 0, 0])?;
        let n = (r[0] as usize).min(USBDEV_REGION / USBDEV_RECORD);
        let w = self.w();
        Ok((0..n)
            .map(|i| {
                let e = &w[i * USBDEV_RECORD..(i + 1) * USBDEV_RECORD];
                DevRec {
                    handle: u32_at(e, 0),
                    vendor: u16_at(e, 4),
                    product: u16_at(e, 6),
                    speed: e[11],
                    root_port: e[12],
                    tier: e[13],
                    configs: e[14],
                    flags: e[15],
                    route: u32_at(e, 16),
                    bcd: u16_at(e, 24),
                }
            })
            .collect())
    }

    fn events(&mut self, after: u32) -> Result<(Vec<(u32, u32)>, u32, u64, bool), i64> {
        let r = self.call(MSG_USBDEV_EVENTS, [after as u64, 0, 64, 0])?;
        let n = (r[0] as usize).min(64);
        let w = self.w();
        let evs = (0..n).map(|i| (u32_at(w, i * USBDEV_EVENT_RECORD + 4), u32_at(w, i * USBDEV_EVENT_RECORD + 8))).collect();
        Ok((evs, r[1] as u32, r[2], r[3] != 0))
    }

    fn descriptor(&mut self, h: u32, ty: u8, index: u8) -> Result<Vec<u8>, i64> {
        let n = self.call(MSG_USBDEV_DESCRIPTOR, [h as u64, (ty as u64) << 8 | index as u64, 0, 0])?[0] as usize;
        Ok(self.w()[..n.min(USBDEV_REGION)].to_vec()) // w30-u review 3: whole configurations
    }

    fn claim(&mut self, h: u32, config: u8, iface: u8, alt: u8) -> Result<(), i64> {
        self.call(MSG_USBDEV_CLAIM, [h as u64, config as u64, iface as u64 | (alt as u64) << 8, 0]).map(|_| ())
    }

    fn release(&mut self, h: u32, iface: u8) {
        let _ = self.call(MSG_USBDEV_RELEASE, [h as u64, iface as u64, 0, 0]);
    }

    fn control(&mut self, h: u32, s: [u8; 8], out: &[u8], timeout_ms: u32) -> Result<Vec<u8>, i64> {
        let len = u16::from_le_bytes([s[6], s[7]]) as usize;
        if len > 4096 {
            return Err(EINVAL);
        }
        let input = s[0] & 0x80 != 0;
        if !input {
            let n = out.len().min(len);
            self.w()[..n].copy_from_slice(&out[..n]);
        }
        let n = self.call(MSG_USBDEV_CONTROL, [h as u64, u64::from_le_bytes(s), 0, timeout_ms.clamp(1, 2000) as u64])?[0] as usize;
        Ok(if input { self.w()[..n.min(len)].to_vec() } else { Vec::new() })
    }

    fn bulk_out(&mut self, h: u32, ep: u8, chunks: &[&[u8]]) -> Result<usize, i64> {
        let w = self.w();
        let (mut at, mut n) = (0usize, 0usize);
        for c in chunks {
            if at + 4 + c.len() > USBDEV_REGION || c.len() > USBDEV_OUT_MAX {
                break;
            }
            w[at..at + 4].copy_from_slice(&(c.len() as u32).to_le_bytes());
            w[at + 4..at + 4 + c.len()].copy_from_slice(c);
            at = (at + 4 + c.len() + 3) & !3;
            n += 1;
        }
        if n == 0 {
            return Ok(0);
        }
        self.call(MSG_USBDEV_BULK_OUT, [h as u64, ep as u64, n as u64, 0]).map(|r| r[0] as usize)
    }

    fn in_start(&mut self, h: u32, ep: u8, size: u32, depth: u32) -> Result<(), i64> {
        self.call(MSG_USBDEV_IN_START, [h as u64, ep as u64, size as u64 | (depth as u64) << 32, 0]).map(|_| ())
    }

    fn poll(&mut self) -> Result<Polled, i64> {
        let r = self.call(MSG_USBDEV_POLL, [0, USBDEV_REGION as u64, 0, 0])?;
        let w = self.w();
        let mut p = Polled { ins: Vec::new(), out_done: (r[3] & 0xFFFF_FFFF) as u32, out_failed: (r[3] >> 32) as u32, seq: r[2] as u32 };
        let mut at = 0usize;
        for _ in 0..r[0] {
            if at + 12 > USBDEV_REGION {
                break;
            }
            let len = (u32_at(w, at + 8) as usize).min(USBDEV_REGION - at - 12);
            p.ins.push((u32_at(w, at), w[at + 4], w[at + 5], w[at + 12..at + 12 + len].to_vec()));
            at = (at + 12 + len + 3) & !3;
        }
        Ok(p)
    }
}

fn reply(a: [u64; 4]) -> Message {
    Message::new(MSG_USBLP_REPLY as u64, a)
}
fn err(e: i64) -> Message {
    reply([e as u64, 0, 0, 0])
}

struct St {
    drv: Driver,
    usb: UsbBus,
    win: *mut u8,
}

impl St {
    fn win(&self) -> &'static mut [u8] {
        unsafe { core::slice::from_raw_parts_mut(self.win, WINDOW_SIZE) }
    }

    fn flush_log(&mut self) {
        for l in self.drv.log.drain(..) {
            println!("[usb-printer] {}", l);
        }
    }

    fn state(&mut self, id: u32) -> Message {
        match self.drv.by_id(id) {
            Some(p) => {
                let flags = (p.idle() as u64) << 2 | ((p.out_errors > 0) as u64) << 1;
                reply([p.written, p.queued, p.rx_len() as u64, flags])
            }
            None => reply([ENODEV as u64, 0, 0, 1]),
        }
    }

    fn request(&mut self, m: &Message) -> Message {
        let a = m.args;
        let id = a[0] as u32;
        let w = self.win();
        match m.label as u32 {
            MSG_USBLP_LIST => {
                let mut n = 0usize;
                for p in self.drv.printers.iter().filter(|p| !p.gone) {
                    let at = n * USBLP_RECORD;
                    if at + USBLP_RECORD > WINDOW_SIZE {
                        break;
                    }
                    let r = &mut w[at..at + USBLP_RECORD];
                    r.fill(0);
                    r[0..4].copy_from_slice(&p.id.to_le_bytes());
                    r[4..6].copy_from_slice(&p.dev.vendor.to_le_bytes());
                    r[6..8].copy_from_slice(&p.dev.product.to_le_bytes());
                    r[8..10].copy_from_slice(&p.dev.bcd.to_le_bytes());
                    r[10] = p.pif.iface;
                    r[11] = p.pif.alt;
                    r[12] = p.pif.protocol;
                    r[13] = p.pif.ep_out;
                    r[14] = p.pif.ep_in;
                    r[15] = p.pif.config_value;
                    r[16] = p.dev.speed;
                    r[17] = p.dev.root_port;
                    r[18] = p.dev.tier;
                    r[20..24].copy_from_slice(&p.dev.route.to_le_bytes());
                    r[24..26].copy_from_slice(&p.pif.mps_out.to_le_bytes());
                    r[26..28].copy_from_slice(&p.pif.mps_in.to_le_bytes());
                    r[28..32].copy_from_slice(&p.dev.handle.to_le_bytes());
                    n += 1;
                }
                reply([n as u64, self.drv.generation as u64, 0, 0])
            }
            MSG_USBLP_DESC => {
                let Some(p) = self.drv.by_id(id) else { return err(ENODEV) };
                let mut at = 0usize;
                for d in core::iter::once(&p.device_desc).chain(p.configs.iter()) {
                    if at + d.len() > WINDOW_SIZE {
                        break;
                    }
                    w[at..at + d.len()].copy_from_slice(d);
                    at += d.len();
                }
                reply([at as u64, p.configs.len() as u64, 0, 0])
            }
            MSG_USBLP_STRINGS => {
                let Some(p) = self.drv.by_id(id) else { return err(ENODEV) };
                let mut at = 0usize;
                for s in p.strings.iter() {
                    let b = s.as_bytes();
                    w[at..at + b.len()].copy_from_slice(b);
                    w[at + b.len()] = 0;
                    at += b.len() + 1;
                }
                reply([at as u64, 0, 0, 0])
            }
            MSG_USBLP_DEVID => {
                let d = if a[1] != 0 {
                    match self.drv.refresh_device_id(&mut self.usb, id) {
                        Ok(d) => d,
                        Err(e) => return err(e),
                    }
                } else {
                    match self.drv.by_id(id) {
                        Some(p) => p.device_id.clone(),
                        None => return err(ENODEV),
                    }
                };
                w[..d.len()].copy_from_slice(&d);
                reply([d.len() as u64, 0, 0, 0])
            }
            MSG_USBLP_WRITE => {
                let n = (a[1] as usize).min(WINDOW_SIZE);
                let data: Vec<u8> = w[..n].to_vec();
                match self.drv.write(&mut self.usb, id, &data) {
                    Ok(k) => {
                        let s = self.state(id);
                        reply([k as u64, s.args[0], s.args[1], s.args[3]])
                    }
                    Err(e) => err(e),
                }
            }
            MSG_USBLP_STATE => {
                self.drv.poll(&mut self.usb);
                self.state(id)
            }
            MSG_USBLP_READ => {
                self.drv.poll(&mut self.usb);
                let n = (a[1] as usize).min(WINDOW_SIZE);
                match self.drv.read(id, &mut w[..n]) {
                    Ok(k) => reply([k as u64, 0, 0, 0]),
                    Err(e) => err(e),
                }
            }
            MSG_USBLP_CONTROL => {
                let s = a[1].to_le_bytes();
                let len = (u16::from_le_bytes([s[6], s[7]]) as usize).min(4096);
                let out: Vec<u8> = w[..len].to_vec();
                match self.drv.control(&mut self.usb, id, s, &out, a[2] as u32) {
                    Ok(d) => {
                        let n = d.len().min(len);
                        w[..n].copy_from_slice(&d[..n]);
                        reply([if s[0] & 0x80 != 0 { n } else { len } as u64, 0, 0, 0])
                    }
                    Err(e) => err(e),
                }
            }
            MSG_USBLP_FLUSH => match self.drv.flush(id) {
                Ok(n) => reply([n as u64, 0, 0, 0]),
                Err(e) => err(e),
            },
            _ => err(ENOSYS),
        }
    }
}

fn main(_args: &[&str]) {
    let usbwin = match sys::svc_attach(ENDPOINT_USB_DEV) {
        Ok(w) => w as *mut u8,
        Err(e) => {
            println!("[usb-printer] cannot map the USB device protocol's window: error {}", e);
            return;
        }
    };
    let win = match sys::svc_register(ENDPOINT_USB_LP) {
        Ok(w) => w as *mut u8,
        Err(e) => {
            println!("[usb-printer] cannot register on endpoint {:#x}: error {}", ENDPOINT_USB_LP, e);
            return;
        }
    };
    let mut st = St { drv: Driver::new(), usb: UsbBus { win: usbwin, stale: Cell::new(false) }, win };
    let _ = st.usb.call(MSG_USBDEV_RELEASE, [0, 0, 0, 0]);
    st.drv.now = sys::uptime_ticks();
    st.drv.scan(&mut st.usb);
    st.flush_log();
    println!("[usb-printer] serving endpoint {:#x}: {} printer(s)", ENDPOINT_USB_LP, st.drv.printers.len());
    if core::mem::take(&mut st.drv.changed) {
        sys::svc_signal(ENDPOINT_USB_LP, USBLP_SIGNAL_LIST);
    }
    let mut next_scan = 0u64;
    loop {
        let busy = st.drv.printers.iter().any(|p| !p.idle());
        let timeout = if busy { 1 } else if st.drv.printers.is_empty() { 100 } else { 50 };
        match sys::svc_recv_notify(ENDPOINT_USB_LP, timeout) {
            Ok((0, _)) => {
                // (once a second while there is no printer, or a device to look at again)
                let now = sys::uptime_ticks();
                st.drv.now = now;
                if (st.drv.printers.is_empty() || st.drv.wants_look()) && now >= next_scan {
                    next_scan = now + 100;
                    st.drv.scan(&mut st.usb);
                }
                if !st.drv.printers.is_empty() {
                    st.drv.poll(&mut st.usb);
                }
            }
            Ok((id, m)) => {
                let r = if m.label == MSG_SUPERVISOR_PING as u64 { Message::new(MSG_SUPERVISOR_PONG as u64, [m.args[0], 1, 0, 0]) } else { st.request(&m) };
                let _ = sys::svc_reply(ENDPOINT_USB_LP, id, &r);
            }
            Err(_) => sys::sleep_ms(10),
        }
        st.flush_log();
        if core::mem::take(&mut st.drv.changed) {
            sys::svc_signal(ENDPOINT_USB_LP, USBLP_SIGNAL_LIST);
        }
    }
}
// w26-d end
