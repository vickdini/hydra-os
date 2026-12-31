// wave16 GN begin (the whole crate)
//! # Hydra USB network class driver (usbnet-driver): CDC-ECM, CDC-NCM and RNDIS
//!
//! USB Ethernet adapters and phone tethering (Android: RNDIS, newer phones NCM) as
//! net-server's second card, `usb0` (step D1 of `docs/wifi-plan.md`). It runs in Ring 3 in
//! an address space of its own, with **no device memory and no DMA**: the adapter is reached
//! only through usb-driver's device protocol (`MSG_USBDEV_*`, [`ENDPOINT_USB_DEV`]), which
//! claims its interfaces for this process and moves the transfers. Everything the adapter
//! sends (descriptors, control answers, the frames' framing) is parsed here, with every
//! length checked, so a hostile adapter can at worst crash this process (which restarts).
//!
//! It serves [`ENDPOINT_USB_NET`] with the e1000 driver's protocol (`MSG_NET_*`): net-server
//! does not tell the two apart. When frames arrived or the adapter came, went or changed its
//! link it rings its doorbell; the kernel passes that on to net-server (`NOTIFY_NIC2`).
//!
//! How it learns of transfers and devices: the USB controller's interrupt is forwarded to it
//! (the supervisor's `forward_irq`); it then polls usb-driver (`MSG_USBDEV_POLL`), which
//! returns finished IN transfers and the hot-plug event counter. It also polls on a timer.
//!
//! One adapter at a time (the first one found). Arguments: `prefer=rndis|ecm|ncm` (QEMU's
//! `opt/hydra/usbnet`): the protocol to take when an adapter offers several.

#![no_std]
#![no_main]

extern crate alloc;

mod class;
mod ncm;
mod rndis;

use alloc::collections::VecDeque;
use alloc::vec::Vec;
use core::cell::Cell;

use hydra_rt::protocol::*;
use hydra_rt::{println, sys, Message, WINDOW_SIZE};

use class::{Kind, NetFunc};

hydra_rt::entry!(main);

/// w27-f: records the last `MSG_USBDEV_POLL` returned (`poll`'s loop).
static POLLED: core::sync::atomic::AtomicUsize = core::sync::atomic::AtomicUsize::new(0);

const EIO: i64 = -5;
const ENODEV: i64 = -19;
const ENOSYS: i64 = -38;
const ETIMEDOUT: i64 = -110;

/// Received frames kept for net-server (beyond: dropped and counted).
const RX_MAX: usize = 1024;
/// Transfers waiting to go out (beyond: dropped and counted).
const TX_MAX: usize = 256;
/// IN transfers kept queued on the data endpoint.
const IN_DEPTH: u64 = 8;
/// Largest IN transfer for NCM and RNDIS (blocks of several frames).
const IN_BIG: u32 = 16384;
/// Largest Ethernet frame (no FCS, no VLAN tag).
const MAX_FRAME: usize = 1514;
/// Ticks between looks for new devices while there is no adapter.
const IDLE_SCAN_TICKS: u64 = 20;
/// Set-up attempts of one device before it is left alone (a transient failure, such as a
/// phone still switching to tethering, gets another chance).
const SETUP_TRIES: u8 = 3;
/// Ticks before a failed set-up is tried again (times the attempts so far).
const RETRY_TICKS: u64 = 100;

/// The adapter in use.
struct Adapter {
    handle: u32,
    f: NetFunc,
    mac: [u8; 6],
    link: bool,
    ncm: Option<ncm::Params>,
    rndis_id: u32,
    tx_seq: u16,
}

struct St {
    /// usb-driver's device protocol window (mapped here).
    usb: *mut u8,
    /// Our own window (net-server's frames).
    win: *mut u8,
    epoch: u64,
    seq: u32,
    ad: Option<Adapter>,
    /// Devices looked at that are no network adapter (not looked at again).
    ignored: Vec<u32>,
    /// Devices whose set-up failed: handle, attempts so far, and the tick from which it is
    /// tried again (up to [`SETUP_TRIES`] attempts, [`RETRY_TICKS`] times the attempts apart).
    failed: Vec<(u32, u8, u64)>,
    /// A call to usb-driver went unanswered: it may still be working in the shared window,
    /// which is not touched again until a later call was answered ([`St::settle`]).
    stale: Cell<bool>,
    /// Hot-plug events wait (seen in a poll): looked at in the main loop.
    scan_wanted: bool,
    /// State changes (the adapter, its link) told to net-server: `MSG_NET_GET_STATUS` and
    /// `MSG_NET_RECEIVE` carry them in their status word.
    changes: u16,
    rx: VecDeque<Vec<u8>>,
    tx: VecDeque<Vec<u8>>,
    prefer: Option<Kind>,
    /// Something for net-server (frames, the adapter or its link changed).
    tell: bool,
    /// Polls left at the short interval after traffic (QEMU's xHCI needs the doorbell rung
    /// again for each frame; real controllers raise an interrupt).
    busy: u32,
    next_scan: u64,
    rx_dropped: u64,
    tx_dropped: u64,
    in_errors: u64,
}

fn reply(a: [u64; 4]) -> Message {
    Message::new(MSG_NET_REPLY as u64, a)
}

impl St {
    /// usb-driver's window (once no call that timed out may still be using it).
    fn usb(&self) -> &'static mut [u8] {
        self.settle();
        unsafe { core::slice::from_raw_parts_mut(self.usb.add(usbdev_region(ENDPOINT_USB_NET)), USBDEV_REGION) } // w27-f: its part
    }

    /// After a call that timed out: usb-driver serves one request at a time, so once a
    /// later call is answered the timed-out one is over (an empty `MSG_USBDEV_LIST`, which
    /// writes nothing, is that call).
    fn settle(&self) {
        for i in 0..5u64 {
            if !self.stale.get() {
                return;
            }
            match sys::svc_call(ENDPOINT_USB_DEV, Message::new(MSG_USBDEV_LIST as u64, [0, 0, 0, 0]), 100) {
                Ok(_) => self.stale.set(false),
                Err(ETIMEDOUT) => sys::sleep_ms(20 << i), // (busy: a little longer each time)
                // (not running: a restarted usb-driver has a new window; its epoch tells)
                Err(_) => self.stale.set(false),
            }
        }
    }

    /// The status word net-server reads (see `MSG_NET_GET_STATUS`): bit 0 an adapter is
    /// there, bits 8..15 its protocol, bits 16..31 the state changes, bits 32..63 the
    /// adapter's generation (from usb-driver's epoch and the device's handle: the same after
    /// a restart of this driver, another for another device or after usb-driver restarted).
    fn status_word(&self) -> u64 {
        let base = (self.changes as u64) << 16;
        match self.ad.as_ref() {
            Some(a) => {
                let generation = ((self.epoch as u32) ^ (self.epoch >> 32) as u32 ^ a.handle.wrapping_mul(0x9E37_79B9)) | 1;
                base | 1 | (a.f.kind as u64) << 8 | (generation as u64) << 32
            }
            None => base,
        }
    }

    /// Something net-server must look at changed (the adapter or its link).
    fn changed(&mut self) {
        self.changes = self.changes.wrapping_add(1);
        self.tell = true;
    }

    fn win(&self) -> &'static mut [u8] {
        unsafe { core::slice::from_raw_parts_mut(self.win, WINDOW_SIZE) }
    }

    /// A call to usb-driver: the reply's words, or a negative errno.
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
                // (not answered in time: usb-driver may have taken it and still use the window)
                if e == ETIMEDOUT {
                    self.stale.set(true);
                }
                Err(e)
            }
        }
    }

    /// A control transfer; IN data lands at usb window offset 0, OUT data is taken from there.
    fn control(&self, h: u32, req_type: u8, req: u8, value: u16, index: u16, len: u16) -> Result<usize, i64> {
        let setup = req_type as u64 | (req as u64) << 8 | (value as u64) << 16 | (index as u64) << 32 | (len as u64) << 48;
        self.call(MSG_USBDEV_CONTROL, [h as u64, setup, 0, 0]).map(|r| r[0] as usize)
    }

    /// Descriptor `ty`/`index` of device `h` (a copy).
    fn descriptor(&self, h: u32, ty: u8, index: u8) -> Option<Vec<u8>> {
        let n = self.call(MSG_USBDEV_DESCRIPTOR, [h as u64, (ty as u64) << 8 | index as u64, 0, 0]).ok()?[0] as usize;
        Some(self.usb()[..n.min(USBDEV_REGION)].to_vec()) // w30-u review 3: whole configurations
    }

    /// Takes the hot-plug events since the last look: an adapter that went is dropped; new
    /// devices are looked at.
    fn scan(&mut self) {
        // (devices are looked at again when one was added, the adapter went (another may be
        // there), events were lost, or a set-up may be tried again)
        let now = sys::uptime_ticks();
        let mut added = self.failed.iter().any(|x| x.1 < SETUP_TRIES && now >= x.2);
        loop {
            let Ok(r) = self.call(MSG_USBDEV_EVENTS, [self.seq as u64, 0, 64, 0]) else { return };
            let (n, last, epoch) = (r[0] as usize, r[1] as u32, r[2]);
            if r[3] != 0 {
                added = true; // events lost: what is there is looked at
                // (a lost REMOVE: the adapter's handle may be gone)
                if let Some(h) = self.ad.as_ref().map(|a| a.handle) {
                    if self.listed(h) == Some(false) {
                        self.drop_adapter("unplugged (events were lost)");
                    }
                }
            }
            if epoch != self.epoch {
                // usb-driver restarted: its handles and numbers start anew
                if self.epoch != 0 {
                    println!("[usbnet] the USB driver restarted: looking for the adapter again");
                }
                self.epoch = epoch;
                self.drop_adapter("the USB driver restarted");
                self.ignored.clear();
                self.failed.clear();
                self.seq = 0;
                added = true;
                if n == 0 {
                    self.seq = last;
                    break;
                }
                continue;
            }
            let w = self.usb();
            for i in 0..n {
                let e = &w[i * USBDEV_EVENT_RECORD..(i + 1) * USBDEV_EVENT_RECORD];
                let kind = u32::from_le_bytes([e[4], e[5], e[6], e[7]]);
                let h = u32::from_le_bytes([e[8], e[9], e[10], e[11]]);
                match kind {
                    USBDEV_EV_ADD => added = true,
                    USBDEV_EV_REMOVE if self.ad.as_ref().is_some_and(|a| a.handle == h) => {
                        self.drop_adapter("unplugged");
                        added = true; // another adapter may be there
                    }
                    USBDEV_EV_REMOVE => {
                        self.ignored.retain(|&x| x != h);
                        self.failed.retain(|x| x.0 != h);
                    }
                    _ => {}
                }
            }
            self.seq = last;
            if n < 64 {
                break;
            }
        }
        if added && self.ad.is_none() {
            self.look();
        }
    }

    /// The adapter is gone (or unusable).
    fn drop_adapter(&mut self, why: &str) {
        if let Some(a) = self.ad.take() {
            println!("[usbnet] usb0 ({} adapter {:02x?}) gone: {}", a.f.kind.name(), a.mac, why);
            self.rx.clear();
            self.tx.clear();
            self.changed();
        }
    }

    /// Whether device `h` is in usb-driver's list (`None`: the list could not be read).
    fn listed(&self, h: u32) -> Option<bool> {
        let r = self.call(MSG_USBDEV_LIST, [0, (USBDEV_REGION / USBDEV_RECORD) as u64, 0, 0]).ok()?;
        let n = (r[0] as usize).min(USBDEV_REGION / USBDEV_RECORD);
        let w = self.usb();
        Some((0..n).any(|i| u32::from_le_bytes([w[i * USBDEV_RECORD], w[i * USBDEV_RECORD + 1], w[i * USBDEV_RECORD + 2], w[i * USBDEV_RECORD + 3]]) == h))
    }

    /// A set-up of device `h` failed: tried again later, up to [`SETUP_TRIES`] attempts;
    /// returns the attempts so far.
    fn note_failure(&mut self, h: u32) -> u8 {
        let now = sys::uptime_ticks();
        match self.failed.iter_mut().find(|x| x.0 == h) {
            Some(x) => {
                x.1 = x.1.saturating_add(1);
                x.2 = now + RETRY_TICKS * x.1 as u64;
                x.1
            }
            None => {
                self.failed.push((h, 1, now + RETRY_TICKS));
                1
            }
        }
    }

    /// Looks at the devices nobody drives for a network adapter.
    fn look(&mut self) {
        let Ok(r) = self.call(MSG_USBDEV_LIST, [0, (USBDEV_REGION / USBDEV_RECORD) as u64, 0, 0]) else { return };
        let n = (r[0] as usize).min(USBDEV_REGION / USBDEV_RECORD);
        let mut free = Vec::new();
        for i in 0..n {
            let rec = &self.usb()[i * USBDEV_RECORD..(i + 1) * USBDEV_RECORD];
            let h = u32::from_le_bytes([rec[0], rec[1], rec[2], rec[3]]);
            let flags = rec[15];
            let now = sys::uptime_ticks();
            let given_up = self.failed.iter().any(|&(x, n, at)| x == h && (n >= SETUP_TRIES || now < at));
            if h != 0 && flags & (USBDEV_F_INTERNAL | USBDEV_F_CLAIMED) == 0 && !self.ignored.contains(&h) && !given_up {
                free.push((h, u16::from_le_bytes([rec[4], rec[5]]), u16::from_le_bytes([rec[6], rec[7]]), rec[14]));
            }
        }
        for (h, v, p, configs) in free {
            if self.ad.is_some() {
                break;
            }
            match self.probe(h, configs) {
                Err(()) => {
                    // (a descriptor could not be read: not "no adapter", tried again)
                    let tries = self.note_failure(h);
                    println!("[usbnet] {:04x}:{:04x}: descriptors not readable (attempt {} of {})", v, p, tries, SETUP_TRIES);
                }
                Ok(Some(f)) => match self.setup(h, f) {
                    Ok(a) => {
                        println!(
                            "[usbnet] usb0: {:04x}:{:04x} as {} (configuration {}, interfaces {}+{}, bulk IN {:#x} OUT {:#x}), MAC {:02x?}, link {}",
                            v,
                            p,
                            f.kind.name(),
                            f.config_value,
                            f.comm_iface,
                            f.data_iface,
                            f.ep_in,
                            f.ep_out,
                            a.mac,
                            if a.link { "up" } else { "down" }
                        );
                        self.ad = Some(a);
                        self.failed.retain(|x| x.0 != h);
                        self.changed();
                    }
                    Err(e) => {
                        let _ = self.call(MSG_USBDEV_RELEASE, [h as u64, f.comm_iface as u64, 0, 0]);
                        let _ = self.call(MSG_USBDEV_RELEASE, [h as u64, f.data_iface as u64, 0, 0]);
                        let tries = self.note_failure(h);
                        println!(
                            "[usbnet] {:04x}:{:04x}: {} set-up failed: {} (attempt {} of {})",
                            v,
                            p,
                            f.kind.name(),
                            e,
                            tries,
                            SETUP_TRIES
                        );
                    }
                },
                Ok(None) => self.ignored.push(h),
            }
        }
    }

    /// The network function of device `h` (of its configurations).
    /// `Err`: a configuration descriptor could not be read (tried again later); `Ok(None)`:
    /// the device has no network function.
    fn probe(&mut self, h: u32, configs: u8) -> Result<Option<NetFunc>, ()> {
        let mut found = Vec::new();
        for i in 0..configs.clamp(1, 4) {
            let c = self.descriptor(h, 2, i).ok_or(())?;
            found.extend(class::find_functions(&c));
        }
        Ok(class::choose(&found, self.prefer))
    }

    fn setup(&mut self, h: u32, f: NetFunc) -> Result<Adapter, &'static str> {
        let claim = |st: &St, iface: u8, alt: u8| st.call(MSG_USBDEV_CLAIM, [h as u64, f.config_value as u64, iface as u64 | (alt as u64) << 8, 0]);
        claim(self, f.comm_iface, 0).map_err(|_| "cannot claim the communication interface")?;
        claim(self, f.data_iface, f.data_alt).map_err(|_| "cannot claim the data interface")?;
        let mut a = Adapter { handle: h, f, mac: [0; 6], link: true, ncm: None, rndis_id: 1, tx_seq: 0 };
        let mut in_size = (f.max_segment as u32).clamp(MAX_FRAME as u32 + 4, 2048).max(2048);
        match f.kind {
            Kind::Ecm | Kind::Ncm => {
                if f.mac_string != 0 {
                    if let Some(s) = self.descriptor(h, 3, f.mac_string) {
                        a.mac = class::mac_of_string(&class::string_ascii(&s)).unwrap_or([0; 6]);
                    }
                }
                if f.kind == Kind::Ncm {
                    let n = self.control(h, 0xA1, ncm::GET_NTB_PARAMETERS, 0, f.comm_iface as u16, 28).map_err(|_| "GET_NTB_PARAMETERS failed")?;
                    let p = ncm::parse_params(&self.usb()[..n]).ok_or("bad NTB parameters")?;
                    in_size = p.in_max.clamp(2048, IN_BIG);
                    if p.in_max > IN_BIG {
                        self.usb()[..4].copy_from_slice(&IN_BIG.to_le_bytes());
                        let _ = self.control(h, 0x21, ncm::SET_NTB_INPUT_SIZE, 0, f.comm_iface as u16, 4);
                    }
                    a.ncm = Some(p);
                }
                // SET_ETHERNET_PACKET_FILTER: directed, broadcast, all multicast
                let _ = self.control(h, 0x21, 0x43, 0x000E, f.comm_iface as u16, 0);
            }
            Kind::Rndis => {
                in_size = IN_BIG;
                match self.rndis(&mut a, rndis::init(0, IN_BIG))? {
                    rndis::Reply::Init { status: 0, .. } => {}
                    _ => return Err("RNDIS initialisation refused"),
                }
                if let rndis::Reply::Query { status: 0, info, .. } = self.rndis(&mut a, rndis::query(0, rndis::OID_802_3_PERMANENT_ADDRESS, 48))? {
                    if info.len() >= 6 {
                        a.mac.copy_from_slice(&info[..6]);
                    }
                }
                match self.rndis(&mut a, rndis::set_u32(0, rndis::OID_GEN_CURRENT_PACKET_FILTER, rndis::FILTER_DEFAULT))? {
                    rndis::Reply::Done { status: 0, .. } => {}
                    _ => return Err("the RNDIS packet filter was refused"),
                }
                if let Ok(rndis::Reply::Query { status: 0, info, .. }) = self.rndis(&mut a, rndis::query(0, rndis::OID_GEN_MEDIA_CONNECT_STATUS, 4)) {
                    a.link = info.get(..4).is_some_and(|b| b == [0, 0, 0, 0]);
                }
            }
        }
        if !class::mac_ok(&a.mac) {
            a.mac = class::made_up_mac(h.wrapping_mul(0x9E37_79B9));
        }
        self.call(MSG_USBDEV_IN_START, [h as u64, f.ep_in as u64, in_size as u64 | IN_DEPTH << 32, 0]).map_err(|_| "cannot start the receive queue")?;
        if f.notify_ep != 0 {
            let _ = self.call(MSG_USBDEV_IN_START, [h as u64, f.notify_ep as u64, (f.notify_mps.clamp(8, 64) as u64) | 2 << 32, 0]);
        }
        Ok(a)
    }

    /// One RNDIS control exchange: the message out, then its completion (keepalives and
    /// indications on the way are handled).
    fn rndis(&mut self, a: &mut Adapter, mut msg: Vec<u8>) -> Result<rndis::Reply, &'static str> {
        let id = a.rndis_id;
        a.rndis_id = a.rndis_id.wrapping_add(1).max(1);
        if msg.len() >= 12 {
            msg[8..12].copy_from_slice(&id.to_le_bytes());
        }
        let (h, comm) = (a.handle, a.f.comm_iface as u16);
        self.usb()[..msg.len()].copy_from_slice(&msg);
        if let Err(e) = self.control(h, 0x21, 0x00, 0, comm, msg.len() as u16) {
            println!("[usbnet] RNDIS: SEND_ENCAPSULATED_COMMAND (interface {}, {} bytes) failed: error {}", comm, msg.len(), e);
            return Err("SEND_ENCAPSULATED_COMMAND failed");
        }
        for _ in 0..200 {
            match self.control(h, 0xA1, 0x01, 0, comm, 1025) {
                Ok(n) if n >= 8 => {
                    let r = rndis::parse_reply(&self.usb()[..n]);
                    match r {
                        Some(rndis::Reply::Keepalive { id: k }) => {
                            let m = rndis::keepalive_cmplt(k);
                            self.usb()[..m.len()].copy_from_slice(&m);
                            let _ = self.control(h, 0x21, 0x00, 0, comm, m.len() as u16);
                        }
                        Some(rndis::Reply::Indicate { status }) => self.rndis_status(a, status),
                        Some(r @ (rndis::Reply::Init { .. } | rndis::Reply::Query { .. } | rndis::Reply::Done { .. })) => {
                            let rid = match &r {
                                rndis::Reply::Init { id, .. } | rndis::Reply::Query { id, .. } | rndis::Reply::Done { id, .. } => *id,
                                _ => 0,
                            };
                            if rid == id {
                                return Ok(r);
                            }
                        }
                        _ => {}
                    }
                }
                _ => sys::sleep_ms(2),
            }
        }
        Err("no RNDIS answer")
    }

    fn rndis_status(&mut self, a: &mut Adapter, status: u32) {
        let link = match status {
            rndis::STATUS_MEDIA_CONNECT => true,
            rndis::STATUS_MEDIA_DISCONNECT => false,
            _ => return,
        };
        if a.link != link {
            a.link = link;
            println!("[usbnet] usb0: link {}", if link { "up" } else { "down" });
            self.changed();
        }
    }

    /// Takes the finished transfers from usb-driver: frames to the receive queue, link
    /// notices; queued frames go out.
    /// w27-f review 1 (f8): finished IN transfers until none are left: one poll returns
    /// what fits in this driver's 64 KiB part of usb-driver's window (one or two full
    /// transfers), and a burst's rest would otherwise wait for the next interrupt.
    fn poll(&mut self) {
        for _ in 0..8 {
            POLLED.store(0, core::sync::atomic::Ordering::Relaxed);
            self.poll_once();
            if POLLED.load(core::sync::atomic::Ordering::Relaxed) == 0 {
                break;
            }
            // (review 2: not while the receive queue is half full: a burst would drop
            // frames at RX_MAX; the rest stays in usb-driver for later)
            if self.rx.len() >= RX_MAX / 2 {
                break;
            }
        }
    }

    fn poll_once(&mut self) {
        let Some(h) = self.ad.as_ref().map(|a| a.handle) else { return };
        let r = match self.call(MSG_USBDEV_POLL, [0, USBDEV_REGION as u64, 0, 0]) {
            Ok(r) => r,
            Err(ENODEV) => {
                self.drop_adapter("gone");
                return;
            }
            Err(_) => return,
        };
        let (records, seq) = (r[0] as usize, r[2] as u32);
        POLLED.store(records, core::sync::atomic::Ordering::Relaxed);
        self.busy = if records > 0 || r[3] != 0 { 50 } else { self.busy.saturating_sub(1) };
        let w = self.usb();
        let mut at = 0usize;
        let had = self.rx.len();
        let mut response = false;
        for _ in 0..records {
            if at + 12 > USBDEV_REGION {
                break;
            }
            let rh = u32::from_le_bytes([w[at], w[at + 1], w[at + 2], w[at + 3]]);
            let (ep, status) = (w[at + 4], w[at + 5]);
            let len = (u32::from_le_bytes([w[at + 8], w[at + 9], w[at + 10], w[at + 11]]) as usize).min(USBDEV_REGION - at - 12);
            let data = &w[at + 12..at + 12 + len];
            at = (at + 12 + len + 3) & !3;
            let Some(a) = self.ad.as_mut() else { break };
            if rh != h {
                continue;
            }
            if status != 0 {
                self.in_errors += 1;
                continue;
            }
            if ep == a.f.ep_in {
                let frames: Vec<(usize, usize)> = match a.f.kind {
                    Kind::Ecm => (len >= 14).then_some((0, len.min(MAX_FRAME + 4))).into_iter().collect(),
                    Kind::Ncm => ncm::unwrap(data),
                    Kind::Rndis => rndis::unwrap(data),
                };
                for (o, n) in frames {
                    if n < 14 || n > MAX_FRAME + 4 {
                        continue;
                    }
                    if self.rx.len() >= RX_MAX {
                        self.rx_dropped += 1;
                        continue;
                    }
                    self.rx.push_back(data[o..o + n].to_vec());
                }
            } else if ep == a.f.notify_ep {
                match class::notification(data) {
                    Some((class::NOTIFY_NETWORK_CONNECTION, v)) if a.f.kind != Kind::Rndis => {
                        let link = v != 0;
                        if a.link != link {
                            a.link = link;
                            println!("[usbnet] usb0: link {}", if link { "up" } else { "down" });
                            self.changes = self.changes.wrapping_add(1);
                            self.tell = true;
                        }
                    }
                    // (RESPONSE_AVAILABLE: an indication or a keepalive waits)
                    _ if a.f.kind == Kind::Rndis => response = true,
                    _ => {}
                }
            }
        }
        if self.rx.len() > had {
            self.tell = true;
        }
        if response {
            self.rndis_drain();
        }
        if seq != self.seq {
            // (in the main loop, after the answer: a new device's set-up takes a while and
            // must not hold up net-server's request)
            self.scan_wanted = true;
        }
        self.flush();
    }

    /// RNDIS: a response is available (an indication or a keepalive): fetched and handled.
    fn rndis_drain(&mut self) {
        let Some(mut a) = self.ad.take() else { return };
        for _ in 0..8 {
            match self.control(a.handle, 0xA1, 0x01, 0, a.f.comm_iface as u16, 1025) {
                Ok(n) if n >= 8 => match rndis::parse_reply(&self.usb()[..n]) {
                    Some(rndis::Reply::Keepalive { id }) => {
                        let m = rndis::keepalive_cmplt(id);
                        self.usb()[..m.len()].copy_from_slice(&m);
                        let _ = self.control(a.handle, 0x21, 0x00, 0, a.f.comm_iface as u16, m.len() as u16);
                    }
                    Some(rndis::Reply::Indicate { status }) => self.rndis_status(&mut a, status),
                    _ => {}
                },
                _ => break,
            }
        }
        self.ad = Some(a);
    }

    /// Wraps an Ethernet frame for the adapter and queues it.
    fn queue_frame(&mut self, frame: &[u8]) {
        let Some(a) = self.ad.as_mut() else { return };
        let mut t = Vec::with_capacity(frame.len() + 64);
        match a.f.kind {
            Kind::Ecm => t.extend_from_slice(frame),
            Kind::Rndis => rndis::wrap(frame, &mut t),
            Kind::Ncm => {
                let p = a.ncm.unwrap_or(ncm::Params { in_max: 2048, out_max: 2048, out_divisor: 4, out_remainder: 0, out_align: 4, out_max_datagrams: 1 });
                if !ncm::wrap(frame, a.tx_seq, &p, &mut t) {
                    self.tx_dropped += 1; // larger than the device takes
                    return;
                }
                a.tx_seq = a.tx_seq.wrapping_add(1);
            }
        }
        // A transfer that fills its last packet exactly would need a zero-length packet to
        // end it: one byte more instead (as Linux's usbnet; `ncm::wrap` leaves room for it)
        if t.len() % a.f.mps_out as usize == 0 {
            t.push(0);
        }
        if self.tx.len() >= TX_MAX {
            self.tx_dropped += 1;
            return;
        }
        self.tx.push_back(t);
    }

    /// Hands the queued transfers to usb-driver (as many as its queue takes).
    fn flush(&mut self) {
        let Some((h, ep)) = self.ad.as_ref().map(|a| (a.handle, a.f.ep_out)) else {
            self.tx.clear();
            return;
        };
        while !self.tx.is_empty() {
            let w = self.usb();
            let (mut at, mut n) = (0usize, 0usize);
            for t in self.tx.iter() {
                if at + 4 + t.len() > USBDEV_REGION || n == 32 {
                    break;
                }
                w[at..at + 4].copy_from_slice(&(t.len() as u32).to_le_bytes());
                w[at + 4..at + 4 + t.len()].copy_from_slice(t);
                at = (at + 4 + t.len() + 3) & !3;
                n += 1;
            }
            match self.call(MSG_USBDEV_BULK_OUT, [h as u64, ep as u64, n as u64, 0]) {
                Ok(r) => {
                    let k = (r[0] as usize).min(n);
                    self.tx.drain(..k);
                    if k < n {
                        break; // its queue is full: the rest at the next poll
                    }
                }
                Err(_) => {
                    self.tx_dropped += self.tx.len() as u64;
                    self.tx.clear();
                }
            }
        }
    }

    /// A request from net-server.
    fn request(&mut self, m: &Message) -> Message {
        match m.label as u32 {
            MSG_NET_GET_MAC => {
                let mac = self.ad.as_ref().map_or([0; 6], |a| a.mac);
                reply([0, u32::from_le_bytes([mac[0], mac[1], mac[2], mac[3]]) as u64, u16::from_le_bytes([mac[4], mac[5]]) as u64, 0])
            }
            MSG_NET_GET_STATUS => {
                let link = self.ad.as_ref().is_some_and(|a| a.link);
                reply([0, link as u64, self.status_word(), self.rx_dropped | self.tx_dropped << 32])
            }
            MSG_NET_RECEIVE => {
                if self.rx.is_empty() {
                    self.poll();
                }
                let w = self.win();
                let (mut at, mut n) = (0usize, 0u64);
                while let Some(f) = self.rx.front() {
                    if at + 2 + f.len() > WINDOW_SIZE {
                        break;
                    }
                    w[at..at + 2].copy_from_slice(&(f.len() as u16).to_le_bytes());
                    w[at + 2..at + 2 + f.len()].copy_from_slice(f);
                    at += 2 + f.len();
                    n += 1;
                    self.rx.pop_front();
                }
                reply([0, n, self.status_word(), 0])
            }
            MSG_NET_TRANSMIT_BATCH => {
                if self.ad.is_none() {
                    return reply([ENODEV as u64, 0, 0, 0]);
                }
                // A frame of a bad length is skipped (counted as dropped), the others go; the
                // batch ends where a length runs past the window
                let count = m.args[0] as usize;
                let w = self.win();
                let (mut at, mut sent) = (0usize, 0u64);
                for _ in 0..count {
                    if at + 2 > WINDOW_SIZE {
                        break;
                    }
                    let len = u16::from_le_bytes([w[at], w[at + 1]]) as usize;
                    if at + 2 + len > WINDOW_SIZE {
                        break;
                    }
                    if (14..=MAX_FRAME + 4).contains(&len) {
                        let frame = w[at + 2..at + 2 + len].to_vec();
                        self.queue_frame(&frame);
                        sent += 1;
                    } else {
                        self.tx_dropped += 1;
                    }
                    at += 2 + len;
                }
                self.flush();
                reply([0, sent, 0, 0])
            }
            _ => reply([ENOSYS as u64, 0, 0, 0]),
        }
    }
}

fn main(args: &[&str]) {
    let prefer = args.iter().find_map(|a| a.strip_prefix("prefer=")).and_then(|p| match p {
        "rndis" => Some(Kind::Rndis),
        "ecm" => Some(Kind::Ecm),
        "ncm" => Some(Kind::Ncm),
        _ => None,
    });
    let usb = match sys::svc_attach(ENDPOINT_USB_DEV) {
        Ok(w) => w as *mut u8,
        Err(e) => {
            println!("[usbnet] cannot map the USB device protocol's window: error {}", e);
            return;
        }
    };
    let win = match sys::svc_register(ENDPOINT_USB_NET) {
        Ok(w) => w as *mut u8,
        Err(e) => {
            println!("[usbnet] cannot register on endpoint {:#x}: error {}", ENDPOINT_USB_NET, e);
            return;
        }
    };
    let mut st = St {
        usb,
        win,
        epoch: 0,
        seq: 0,
        ad: None,
        ignored: Vec::new(),
        failed: Vec::new(),
        stale: Cell::new(false),
        scan_wanted: false,
        changes: 0,
        rx: VecDeque::new(),
        tx: VecDeque::new(),
        prefer,
        tell: false,
        busy: 0,
        next_scan: 0,
        rx_dropped: 0,
        tx_dropped: 0,
        in_errors: 0,
    };
    // Claims of an earlier instance of this driver go first
    let _ = st.call(MSG_USBDEV_RELEASE, [0, 0, 0, 0]);
    st.scan();
    println!("[usbnet] serving endpoint {:#x}: {}", ENDPOINT_USB_NET, if st.ad.is_some() { "usb0 ready" } else { "no USB network adapter yet" });
    if st.tell {
        st.tell = false;
        sys::svc_signal(ENDPOINT_USB_NET, 1);
    }
    loop {
        // With an adapter: the controller's interrupt (forwarded) or 50 ms; without: slow
        // looks for one (and at each interrupt, at most every IDLE_SCAN_TICKS)
        let timeout = if st.ad.is_none() { IDLE_SCAN_TICKS * 5 } else if st.busy > 0 { 1 } else { 5 };
        match sys::svc_recv_notify(ENDPOINT_USB_NET, timeout) {
            Ok((0, _)) => {
                if st.ad.is_some() {
                    st.poll();
                } else {
                    let now = sys::uptime_ticks();
                    if now >= st.next_scan {
                        st.next_scan = now + IDLE_SCAN_TICKS;
                        st.scan();
                    }
                }
            }
            Ok((id, m)) if sys::is_power(&m) => {
                let r = sys::power_reply(&m, "usbnet").unwrap_or(m);
                // w26-p: no USB transfers while the machine sleeps
                let _ = sys::svc_reply(ENDPOINT_USB_NET, id, &r);
                if r.args[0] == 0 && m.label as u32 == hydra_rt::protocol::MSG_POWER_SUSPEND {
                    // w28-f: requests meanwhile are answered (EAGAIN), not left to time out
                    sys::power_wait_serving(ENDPOINT_USB_NET, hydra_rt::protocol::MSG_NET_REPLY, "usbnet");
                }
            }
            Ok((id, m)) => {
                let r = if m.label == MSG_SUPERVISOR_PING as u64 { Message::new(MSG_SUPERVISOR_PONG as u64, [m.args[0], 1, 0, 0]) } else { st.request(&m) };
                let _ = sys::svc_reply(ENDPOINT_USB_NET, id, &r);
            }
            Err(_) => sys::sleep_ms(10),
        }
        // Hot-plug events seen in a poll: after the answer, never inside a request
        if core::mem::take(&mut st.scan_wanted) {
            st.scan();
        }
        if st.tell {
            st.tell = false;
            sys::svc_signal(ENDPOINT_USB_NET, 1);
        }
    }
}
// wave16 GN end
