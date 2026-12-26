// wave16 GN begin (the whole file)
//! # The USB device protocol (`MSG_USBDEV_*`, endpoint `ENDPOINT_USB_DEV`; step U1 of
//! `docs/wifi-plan.md`)
//!
//! Drivers in other processes (the USB network class driver now, a Wi-Fi driver later) use
//! the devices this driver has no driver of its own for. They list the devices, follow
//! plug and unplug events, read descriptors, **claim** one interface at a time (exclusive:
//! one client per interface; the kernel lets only the clients the supervisor allowed call,
//! and stamps the caller's endpoint into each request), and then move data:
//! - control transfers through the device's default endpoint (filtered:
//!   [`udesc::control_allowed`]);
//! - bulk OUT transfers, queued on the controller (several in flight, as the proof step
//!   showed matters), their completions counted;
//! - IN queues on bulk or interrupt IN endpoints: `depth` transfers kept queued, the finished
//!   ones copied out at the client's next poll and queued again.
//!
//! The client learns of finished transfers through the kernel: the controller's interrupt
//! is forwarded to it, and it polls ([`MSG_USBDEV_POLL`]). All DMA goes to buffers this
//! driver allocated (its IOMMU domain); the client only ever sees copies in the window.
//! A device that sends more than a buffer holds ends the transfer with an error (babble),
//! which is reported and recovered from: the device cannot write past a buffer.
//!
//! Realtek Wi-Fi sticks that start as a "CD-ROM" ([`udesc::modeswitch`]) get the eject
//! (`storage.rs`, `eject_cdrom`) instead of being set up as a disk.

use alloc::vec::Vec;

use hydra_rt::protocol::*;
use hydra_rt::{println, Message, WINDOW_SIZE};

// w27-f: four clients' parts fit in the window (w28-s: eight, in its larger window)
const _: () = assert!(8 * USBDEV_REGION <= USBDEV_WINDOW_PAGES as usize * 4096);
const _: () = assert!(WINDOW_SIZE > 0);

use crate::udesc::{self, span, Setup};
use crate::{Dma, Ring, Xhci, CC_SHORT_PACKET, CC_STALL, CC_SUCCESS, DEV_CTL_BUF, DEV_IN_CTX, PAGE, TRB_CONFIGURE_EP, TRB_IOC, TRB_ISP, TRB_NORMAL};

const EPERM: i64 = -1;
const ENOENT: i64 = -2;
const EIO: i64 = -5;
const ENOMEM: i64 = -12;
const EBUSY: i64 = -16;
const ENODEV: i64 = -19;
const EINVAL: i64 = -22;
const EMSGSIZE: i64 = -90;
const EOPNOTSUPP: i64 = -95;

/// Most IN transfers one queue keeps.
pub const IN_DEPTH_MAX: usize = 16;
/// OUT transfers one endpoint may have in flight.
pub const OUT_SLOTS: usize = 16;
/// Events kept for clients that fall behind.
const EVENTS_KEPT: usize = 64;

/// An IN queue.
pub struct InQueue {
    /// Buffer size (a power of two) and transfers queued.
    size: usize,
    /// w27-f review 1: each transfer's length (whole packets; at most `size`).
    xfer: usize,
    depth: usize,
    bufs: Dma,
    /// The allocation `bufs` lies in, and its pages (given back on release: [`DmaPool`]).
    base: Dma,
    pages: usize,
    /// The TRB each buffer is queued with (0: not queued).
    trbs: [u64; IN_DEPTH_MAX],
    /// Finished and not yet collected: `(bytes, status, completion number)`.
    done: [Option<(u32, u8, u64)>; IN_DEPTH_MAX],
    /// Completions so far: buffers are handed out in the order they finished (the ring
    /// order), not by buffer number, which differs once buffers were queued again.
    finished: u64,
}

/// The OUT buffers of an endpoint.
pub struct OutSlots {
    bufs: Dma,
    base: Dma,
    pages: usize,
    /// The TRB each slot is in flight with (0: free).
    trbs: [u64; OUT_SLOTS],
}

/// An endpoint of a claimed interface.
pub struct Ep {
    pub addr: u8,
    pub dci: u32,
    /// 2 bulk, 3 interrupt (w28-s: 1 isochronous).
    pub(crate) kind: u8,
    pub(crate) mps: u16,
    pub ring: Ring,
    inq: Option<InQueue>,
    out: Option<OutSlots>,
    /// A transfer failed: the endpoint is reset (and the device's halt cleared on a stall)
    /// at the next poll.
    pub(crate) halted: Option<u32>,
    /// w28-s: transfers one at a time (`xfer.rs`), and the Max Burst Size of its context.
    pub(crate) xf: Option<crate::xfer::XferEp>,
    pub(crate) max_burst: u32,
    /// w28-s review 1: an isochronous endpoint's bytes per service interval (no packet may
    /// be longer).
    pub(crate) esit: u32,
    /// OUT transfers finished and failed since the last poll.
    tx_done: u32,
    tx_failed: u32,
}

/// A claimed interface.
pub struct Claim {
    pub iface: u8,
    /// The alternate setting claimed (for the log of a release).
    pub alt: u8,
    /// The client's endpoint.
    pub owner: u32,
    pub eps: Vec<Ep>,
}

/// A plug or unplug event: `(seq, kind, handle, vendor, product)`.
pub type Event = (u32, u32, u32, u16, u16);

/// Most blocks [`DmaPool`] keeps.
const POOL_MAX: usize = 64;

/// DMA memory of released claims, kept for the next ones (the kernel has no call to give
/// DMA memory back): rings, IN and OUT buffers of a replugged adapter or a restarted client
/// come from here instead of new pages. `(allocation, pages)`.
pub struct DmaPool(Vec<(Dma, usize)>);

impl DmaPool {
    /// `pages` zeroed pages: a kept block of that size, else a new one.
    pub(crate) fn take(&mut self, pages: usize) -> Result<Dma, &'static str> {
        match self.0.iter().position(|b| b.1 == pages) {
            Some(i) => {
                let (d, n) = self.0.swap_remove(i);
                unsafe { core::ptr::write_bytes(d.virt, 0, n * PAGE) };
                Ok(d)
            }
            None => Dma::alloc(pages),
        }
    }

    /// Keeps a block (beyond [`POOL_MAX`] blocks it is left unused: a pool that grew that far
    /// is not what replugs need).
    fn give(&mut self, d: Dma, pages: usize) {
        if self.0.len() < POOL_MAX {
            self.0.push((d, pages));
        }
    }

    /// Keeps a claim's memory (its endpoints must no longer be in the controller's use).
    fn give_claim(&mut self, c: Claim) {
        for e in c.eps {
            self.give(e.ring.mem, 1);
            if let Some(x) = e.xf.as_ref() {
                let (m, n) = x.memory(); // w28-s
                self.give(m, n);
            }
            if let Some(q) = e.inq {
                self.give(q.base, q.pages);
            }
            if let Some(o) = e.out {
                self.give(o.base, o.pages);
            }
        }
    }
}

/// The protocol's state in the driver.
pub struct UsbDevState {
    /// The window of `ENDPOINT_USB_DEV` (null: not registered).
    pub window: *mut u8,
    pub next_handle: u32,
    pub seq: u32,
    pub epoch: u64,
    pub events: Vec<Event>,
    /// Events dropped from the front (a client that asks for older ones is told).
    pub lost_before: u32,
    /// Memory of released claims.
    pub pool: DmaPool,
    /// w28-s: the last completion number of `xfer.rs`'s transfers, and whether some finished
    /// since the kernel's doorbell last rang for them.
    pub xfer_seq: u64,
    pub xfer_signal: bool,
    /// w28-s: devices came or went since the doorbell last rang for them.
    pub plug_signal: bool,
}

impl UsbDevState {
    pub fn new(epoch: u64) -> Self {
        // The sequence numbers start somewhere of their own per instance (from the epoch, below
        // 2^30 so a new client asking "after 0" still sees them all): a client that missed
        // the restart sees the number move in `MSG_USBDEV_POLL` and looks at the events,
        // which tell it the epoch changed (a restarted driver's numbers starting at 0 again
        // could match the old ones)
        let seq = ((epoch >> 12) as u32 & 0x3FFF_FFFF) | 0x100;
        Self { window: core::ptr::null_mut(), next_handle: 1, seq, epoch, events: Vec::new(), lost_before: 0, pool: DmaPool(Vec::new()), xfer_seq: 0, xfer_signal: false, plug_signal: false }
    }
}

/// A reply.
fn reply(a: [i64; 4]) -> Message {
    Message::new(MSG_USBDEV_REPLY as u64, [a[0] as u64, a[1] as u64, a[2] as u64, a[3] as u64])
}

fn result(r: i64) -> Message {
    reply([r, 0, 0, 0])
}

impl Xhci {
    /// A new device was set up (or a hub, a disk, HID): its handle and the add event.
    pub(crate) fn usbdev_added(&mut self, di: usize) {
        let h = self.udev.next_handle;
        self.udev.next_handle = self.udev.next_handle.wrapping_add(1).max(1);
        self.devices[di].handle = h;
        let (v, p) = (self.devices[di].vendor, self.devices[di].product);
        self.usbdev_event(USBDEV_EV_ADD, h, v, p);
        // w20-w: an RTL8821CU Wi-Fi adapter: the kernel starts the Wi-Fi driver
        if RTW8821CU_IDS.contains(&(v, p)) {
            hydra_rt::sys::svc_signal(ENDPOINT_USB_DEV, USBDEV_SIGNAL_WIFI);
        }
        // w24-t: a Bluetooth controller: the kernel starts the Bluetooth service
        if !self.devices[di].internal && udesc::has_bt(&self.devices[di].funcs) {
            hydra_rt::sys::svc_signal(ENDPOINT_USB_DEV, USBDEV_SIGNAL_BT);
        }
    }

    /// Device `di` goes away (its claims with it: [`Xhci::usbdev_detached`]).
    pub(crate) fn usbdev_removed(&mut self, di: usize) {
        let d = &self.devices[di];
        if d.handle != 0 {
            let (h, v, p) = (d.handle, d.vendor, d.product);
            if !d.claims.is_empty() {
                println!("[usb-driver] {}: device {:04x}:{:04x} with claimed interfaces removed", self.loc(di), v, p);
            }
            self.usbdev_event(USBDEV_EV_REMOVE, h, v, p);
        }
    }

    /// The claims of a device that was detached: their memory goes to the pool only if its
    /// slot was disabled (`disabled`); otherwise the controller might still write there, and
    /// it stays unused.
    pub(crate) fn usbdev_detached(&mut self, claims: Vec<Claim>, disabled: bool) {
        if disabled {
            for c in claims {
                self.udev.pool.give_claim(c);
            }
        }
    }

    fn usbdev_event(&mut self, kind: u32, handle: u32, v: u16, p: u16) {
        self.udev.seq = self.udev.seq.wrapping_add(1);
        if self.udev.events.len() >= EVENTS_KEPT {
            let gone = self.udev.events.remove(0);
            self.udev.lost_before = gone.0;
        }
        self.udev.events.push((self.udev.seq, kind, handle, v, p));
        self.udev.plug_signal = true; // w28-s
    }

    /// wave18 GB: the device slot a request is for (`nest.rs`): `None` for the requests that
    /// name no device (the list, the events, a poll of the caller's claims, a release of all
    /// of them), `Some(0)` for a handle that is not there.
    pub(crate) fn usbdev_target(&self, msg: &Message) -> Option<u32> {
        match msg.label as u32 {
            MSG_USBDEV_LIST | MSG_USBDEV_EVENTS | MSG_USBDEV_POLL => None,
            MSG_USBDEV_RELEASE if msg.args[0] == 0 => None,
            _ => Some(self.dev_of_handle(msg.args[0] as u32).map_or(0, |di| self.devices[di].slot)),
        }
    }

    fn dev_of_handle(&self, h: u32) -> Option<usize> {
        if h == 0 {
            return None;
        }
        self.devices.iter().position(|d| d.handle == h)
    }

    /// Whether endpoint `dci` of `slot` belongs to a claimed interface.
    pub(crate) fn is_usbdev_ep(&self, slot: u32, dci: u32) -> bool {
        self.devices.iter().any(|d| d.slot == slot && d.claims.iter().any(|c| c.eps.iter().any(|e| e.dci == dci)))
    }

    /// The ring of a claimed endpoint (for `recover_endpoint`).
    pub(crate) fn usbdev_ring(&self, di: usize, dci: u32) -> Option<&Ring> {
        self.devices[di].claims.iter().flat_map(|c| c.eps.iter()).find(|e| e.dci == dci).map(|e| &e.ring)
    }

    /// The highest DCI of the claimed endpoints of `di` (for the slot context).
    pub(crate) fn usbdev_max_dci(&self, di: usize) -> u32 {
        self.devices[di].claims.iter().flat_map(|c| c.eps.iter()).map(|e| e.dci).max().unwrap_or(1)
    }

    /// A transfer event of a claimed endpoint.
    pub(crate) fn usbdev_xfer(&mut self, slot: u32, dci: u32, trb: u64, code: u32, residual: u32) {
        let Some(di) = self.dev_of_slot(slot) else { return };
        // w28-s: an endpoint with transfer slots
        let at = self.devices[di].claims.iter().enumerate().find_map(|(ci, c)| c.eps.iter().position(|e| e.dci == dci).map(|ei| (ci, ei)));
        if let Some((ci, ei)) = at {
            if self.xfer_event(di, ci, ei, trb, code, residual) {
                return;
            }
        }
        let Some(ep) = self.devices[di].claims.iter_mut().flat_map(|c| c.eps.iter_mut()).find(|e| e.dci == dci) else { return };
        let ok = code == CC_SUCCESS || code == CC_SHORT_PACKET;
        if let Some(q) = ep.inq.as_mut() {
            if let Some(b) = q.trbs[..q.depth].iter().position(|&t| t == trb && t != 0) {
                q.trbs[b] = 0;
                let len = if ok { (q.xfer as u32).saturating_sub(residual) } else { 0 };
                q.finished += 1;
                q.done[b] = Some((len, if ok { 0 } else if code == CC_STALL { 2 } else { 1 }, q.finished));
            }
        }
        if let Some(o) = ep.out.as_mut() {
            if let Some(s) = o.trbs.iter().position(|&t| t == trb && t != 0) {
                o.trbs[s] = 0;
                if ok {
                    ep.tx_done = ep.tx_done.saturating_add(1);
                } else {
                    ep.tx_failed = ep.tx_failed.saturating_add(1);
                }
            }
        }
        // Stopped (26, 27) events come from our own commands
        if !ok && code != 26 && code != 27 && ep.halted.is_none() {
            ep.halted = Some(code);
        }
    }

    /// Serves one `MSG_USBDEV_*` request.
    pub(crate) fn usbdev_request(&mut self, msg: &Message) -> Message {
        if self.udev.window.is_null() {
            return result(ENODEV);
        }
        let a = msg.args;
        let caller = (a[3] >> USBDEV_CALLER_SHIFT) as u32;
        // w27-f: the caller's own part of the window (the clients share one mapping)
        let w = unsafe { core::slice::from_raw_parts_mut(self.udev.window.add(usbdev_region(caller)), USBDEV_REGION) };
        // Only the controller's events: plugged and unplugged devices are handled between
        // requests (wave18 GB: a client asking for the events no longer waits for a new
        // device's set-up, which took about 30 s for a stick on the NUC; the events it asks for
        // come once the set-up is done)
        self.drain_events();
        let r = match msg.label as u32 {
            MSG_USBDEV_LIST => result(self.usbdev_list(w, a[0], a[1])),
            MSG_USBDEV_EVENTS => self.usbdev_events(w, a[0] as u32, a[1], a[2]),
            MSG_USBDEV_DESCRIPTOR => result(self.usbdev_descriptor(w, a[0] as u32, a[1] as u16, a[2])),
            MSG_USBDEV_CLAIM => result(self.usbdev_claim(a[0] as u32, a[1] as u8, a[2] as u8, (a[2] >> 8) as u8, caller)),
            MSG_USBDEV_RELEASE => result(self.usbdev_release(a[0] as u32, a[1] as u8, caller)),
            MSG_USBDEV_CONTROL => result(self.usbdev_control(w, a[0] as u32, Setup::of(a[1]), a[2], a[3], caller)),
            MSG_USBDEV_BULK_OUT => result(self.usbdev_bulk_out(w, a[0] as u32, a[1] as u8, a[2] as usize, caller)),
            MSG_USBDEV_IN_START => result(self.usbdev_in_start(a[0] as u32, a[1] as u8, a[2] as u32 as usize, (a[2] >> 32) as usize, caller)),
            MSG_USBDEV_POLL => self.usbdev_poll(w, a[0], a[1], caller),
            // w28-s: transfers one at a time (xfer.rs)
            MSG_USBDEV_XFER => result(self.xfer_submit(w, a, caller)),
            MSG_USBDEV_REAP => self.xfer_reap(w, a[0], a[1], caller),
            MSG_USBDEV_CANCEL => result(self.xfer_cancel(a[0] as u32, a[1] as u32, caller)),
            MSG_USBDEV_CLEAR_HALT => result(self.xfer_clear_halt(a[0] as u32, a[1] as u8, (a[1] >> 8) & 1 != 0, caller)),
            MSG_USBDEV_CLAIMS => result(self.xfer_claims(w, a[0] as u32, a[1])),
            _ => result(-38),
        };
        if let Some(irq) = self.irq {
            let _ = hydra_rt::sys::irq_ack(irq);
        }
        r
    }

    fn usbdev_list(&self, w: &mut [u8], off: u64, cap: u64) -> i64 {
        // wave18 GB: a device still being set up (no handle yet) is not listed (review 1 M2)
        let ready: Vec<&crate::Device> = self.devices.iter().filter(|d| d.handle != 0).collect();
        let n = (cap.min(ready.len() as u64)) as usize;
        if span(off, n * USBDEV_RECORD, w.len()).is_none() {
            return EINVAL;
        }
        let off = off as usize;
        for (i, d) in ready.iter().take(n).enumerate() {
            let r = &mut w[off + i * USBDEV_RECORD..off + (i + 1) * USBDEV_RECORD];
            r.fill(0);
            r[0..4].copy_from_slice(&d.handle.to_le_bytes());
            r[4..6].copy_from_slice(&d.vendor.to_le_bytes());
            r[6..8].copy_from_slice(&d.product.to_le_bytes());
            r[8..11].copy_from_slice(&d.dclass);
            r[11] = d.speed as u8;
            r[12] = d.port as u8;
            r[13] = d.depth as u8;
            r[14] = d.num_configs;
            // w24-t: claimed once every function with data endpoints is (a composite
            // device's other half stays open to its driver)
            let mut claimed: Vec<u8> = d.claims.iter().map(|c| c.iface).collect();
            claimed.extend_from_slice(&d.native); // w28-s review 1 (a headset's HID buttons)
            r[15] = if d.internal { USBDEV_F_INTERNAL } else { 0 } | if udesc::all_claimed(&d.funcs, &claimed) { USBDEV_F_CLAIMED } else { 0 };
            r[16..20].copy_from_slice(&d.route.to_le_bytes());
            r[20] = d.cur_config;
            r[24..26].copy_from_slice(&d.bcd.to_le_bytes());
            r[28..32].copy_from_slice(&d.claims.first().map_or(0, |c| c.owner).to_le_bytes());
        }
        ready.len() as i64
    }

    fn usbdev_events(&self, w: &mut [u8], after: u32, off: u64, cap: u64) -> Message {
        let newer: Vec<&Event> = self.udev.events.iter().filter(|e| e.0.wrapping_sub(after) as i32 > 0).collect();
        let n = (cap.min(newer.len() as u64)) as usize;
        let Some((off, _)) = span(off, n * USBDEV_EVENT_RECORD, w.len()) else { return result(EINVAL) };
        for (i, e) in newer.iter().take(n).enumerate() {
            let r = &mut w[off + i * USBDEV_EVENT_RECORD..off + (i + 1) * USBDEV_EVENT_RECORD];
            r[0..4].copy_from_slice(&e.0.to_le_bytes());
            r[4..8].copy_from_slice(&e.1.to_le_bytes());
            r[8..12].copy_from_slice(&e.2.to_le_bytes());
            r[12..14].copy_from_slice(&e.3.to_le_bytes());
            r[14..16].copy_from_slice(&e.4.to_le_bytes());
        }
        // Events the client never saw were dropped
        let lost = self.udev.lost_before != 0 && (self.udev.lost_before.wrapping_sub(after) as i32) > 0;
        let last = newer.get(n.wrapping_sub(1)).map_or(self.udev.seq, |e| e.0);
        reply([n as i64, last as i64, self.udev.epoch as i64, lost as i64])
    }

    /// GET_DESCRIPTOR of `ty << 8 | index` into the window.
    fn usbdev_descriptor(&mut self, w: &mut [u8], h: u32, ti: u16, off: u64) -> i64 {
        let Some(di) = self.dev_of_handle(h) else { return ENODEV };
        let Some((off, _)) = span(off, udesc::CONTROL_MAX, w.len()) else { return EINVAL };
        let (ty, index) = ((ti >> 8) as u8, ti as u8);
        let lang = if ty == 3 && index != 0 { 0x0409 } else { 0 };
        let len = match ty {
            1 => 18u16,
            2 => {
                if self.control(di, 0x80, 6, ti, 0, 9).is_err() {
                    return EIO;
                }
                let head = self.devices[di].mem.bytes(DEV_CTL_BUF, 4);
                (u16::from_le_bytes([head[2], head[3]]) as usize).min(PAGE) as u16
            }
            3 => 255,
            _ => return EINVAL,
        };
        match self.control(di, 0x80, 6, ti, lang, len) {
            Ok(n) => {
                let n = n.min(udesc::CONTROL_MAX);
                w[off..off + n].copy_from_slice(self.devices[di].mem.bytes(DEV_CTL_BUF, n));
                n as i64
            }
            Err(_) => EIO,
        }
    }

    /// The whole configuration descriptor with value `value` (`None`: the device has none).
    fn config_with_value(&mut self, di: usize, value: u8) -> Option<Vec<u8>> {
        for index in 0..self.devices[di].num_configs.max(1) as u16 {
            self.control(di, 0x80, 6, 0x0200 | index, 0, 9).ok()?;
            let head = self.devices[di].mem.bytes(DEV_CTL_BUF, 9);
            if udesc::config_value(head) != value {
                continue;
            }
            let total = (u16::from_le_bytes([head[2], head[3]]) as usize).min(PAGE);
            let got = self.control(di, 0x80, 6, 0x0200 | index, 0, total as u16).ok()?;
            return Some(self.devices[di].mem.bytes(DEV_CTL_BUF, got).to_vec());
        }
        None
    }

    fn usbdev_claim(&mut self, h: u32, value: u8, iface: u8, alt: u8, owner: u32) -> i64 {
        let Some(di) = self.dev_of_handle(h) else { return ENODEV };
        // w28-s review 1: a composite device's HID interfaces are driven here, its others
        // are claimable (isoch::native_ifaces)
        if let Err(e) = crate::isoch::claim_check(self.devices[di].internal, &self.devices[di].native, iface) {
            return e;
        }
        if let Some(c) = self.devices[di].claims.iter().find(|c| c.iface == iface) {
            if c.owner != owner {
                return EBUSY;
            }
            // Its own claim again (a restarted client): started afresh
            self.usbdev_release(h, iface, owner);
        }
        let cur = self.devices[di].cur_config;
        if cur != 0 && cur != value && (!self.devices[di].claims.is_empty() || !self.devices[di].native.is_empty()) {
            return EBUSY;
        }
        let Some(conf) = self.config_with_value(di, value) else { return ENOENT };
        let Some(info) = udesc::find_alt(&conf, iface, alt) else { return ENOENT };
        // w28-s: isochronous endpoints are set up too (their transfers: xfer.rs)
        if info.eps.iter().any(|e| e.kind == 0) {
            return EOPNOTSUPP;
        }
        let configured = cur != value; // w27-f
        if cur != value {
            if self.control(di, 0x00, 9, value as u16, 0, 0).is_err() {
                return EIO;
            }
            self.devices[di].cur_config = value;
        }
        // The endpoints' rings
        let mut eps: Vec<Ep> = Vec::new();
        for e in &info.eps {
            let Ok(mem) = self.udev.pool.take(1) else {
                for ep in eps {
                    self.udev.pool.give(ep.ring.mem, 1);
                }
                return ENOMEM;
            };
            // (w27-f review 2: the descriptor's packet size as it is, at least 1: the endpoint
            // context must carry the device's own (xHCI 6.2.3), and an interrupt IN queue's
            // transfers are whole packets of it, udesc::in_buffer; it was raised to 8)
            eps.push(Ep { addr: e.addr, dci: udesc::dci_of(e.addr), kind: e.kind, mps: e.mps.max(1), ring: Ring::new(mem), inq: None, out: None, halted: None, xf: None, max_burst: 0, esit: 0, tx_done: 0, tx_failed: 0 });
        }
        let slot = self.devices[di].slot;
        let mut add = 1u32;
        self.clear_in_ctx(di);
        let speed = self.devices[di].speed;
        for (e, d) in eps.iter_mut().zip(info.eps.iter()) {
            add |= 1 << e.dci;
            let ctx = self.in_ctx(di, 1 + e.dci as usize);
            let is_in = e.addr & 0x80 != 0;
            if e.kind == 1 {
                // w28-s: isochronous (interval, Mult, Max Burst, ESIT payload: isoch.rs)
                let x = crate::isoch::ep_extra(&conf, iface, alt, e.addr);
                let c = crate::isoch::ep_context(speed, 1, e.addr, d.interval, &x);
                e.max_burst = c.max_burst;
                e.esit = c.esit;
                ctx.w32(0, c.dw0);
                ctx.w32(4, c.dw1);
                ctx.w32(16, c.dw4);
                println!("[usb-driver] {}: isochronous endpoint {:#04x}: {} bytes, burst {}, {} bytes per interval, interval 2^{} x 125 us", self.loc(di), e.addr, e.mps, c.max_burst + 1, c.esit, (c.dw0 >> 16) & 0xFF);
            } else if e.kind == 3 {
                // Interrupt: as the HID endpoints (interval in 2^n * 125 us)
                let speed = self.devices[di].speed;
                let interval = if speed <= 2 { (31 - (d.interval.max(1) as u32 * 8).leading_zeros()).clamp(3, 10) } else { (d.interval.clamp(1, 16) as u32) - 1 };
                ctx.w32(0, interval << 16);
                ctx.w32(4, 3 << 1 | (if is_in { 7 } else { 3 }) << 3 | (e.mps as u32) << 16);
                ctx.w32(16, e.mps as u32 | (e.mps as u32) << 16);
            } else {
                ctx.w32(0, 0);
                ctx.w32(4, 3 << 1 | (if is_in { 6 } else { 2 }) << 3 | (e.mps as u32) << 16);
                ctx.w32(16, 1514);
            }
            ctx.w64(8, e.ring.dequeue_pointer());
        }
        self.devices[di].claims.push(Claim { iface, alt, owner, eps });
        self.in_ctx(di, 0).w32(4, add);
        let max = self.max_dci(di);
        self.write_slot_ctx(di, max);
        let input = self.devices[di].mem.phys + DEV_IN_CTX as u64;
        let done = self.command_code(input, TRB_CONFIGURE_EP << 10 | slot << 24, 1000);
        if !matches!(done, Ok((CC_SUCCESS, _))) {
            println!("[usb-driver] {}: claim of interface {}: {:?}", self.loc(di), iface, done);
            // Refused: the endpoints were not added, their rings were never the controller's
            // and go to the pool; a command that never finished may still add them, so then
            // the memory stays unused
            if let Some(c) = self.devices[di].claims.pop() {
                if done.is_ok() {
                    self.udev.pool.give_claim(c);
                }
            }
            return EIO;
        }
        if info.has_alternates && self.control(di, 0x01, 11, alt as u16, iface as u16, 0).is_err() {
            println!("[usb-driver] {}: SET_INTERFACE {} alternate {} refused", self.loc(di), iface, alt);
        }
        // w27-f: the controller starts the new endpoints at DATA0; the device's toggles
        // stay where its last transfers left them unless SET_CONFIGURATION or SET_INTERFACE
        // just reset them. CLEAR_FEATURE(ENDPOINT_HALT) resets them (USB 2.0 9.4.5): without
        // it a claimed-again interface (the Bluetooth service retrying its set-up) lost the
        // device's next packet on each endpoint whose toggle was odd, its first HCI event.
        if !configured && !info.has_alternates {
            for e in &info.eps {
                if self.control_ms(di, 0x02, 1, 0, e.addr as u16, 0, 200).is_err() {
                    println!("[usb-driver] {}: CLEAR_FEATURE(ENDPOINT_HALT) of {:#04x} refused", self.loc(di), e.addr);
                }
            }
        }
        println!(
            "[usb-driver] {}: device {:04x}:{:04x} interface {} (alternate {}, class {:02x}/{:02x}/{:02x}, {} endpoint(s)) claimed by endpoint {:#x}",
            self.loc(di),
            self.devices[di].vendor,
            self.devices[di].product,
            iface,
            alt,
            info.class,
            info.subclass,
            info.protocol,
            info.eps.len(),
            owner
        );
        0
    }

    /// Releases interface `iface` of `h` (every claim of `owner` with `h` 0).
    fn usbdev_release(&mut self, h: u32, iface: u8, owner: u32) -> i64 {
        if h == 0 {
            let all: Vec<(u32, u8)> = self.devices.iter().flat_map(|d| d.claims.iter().filter(|c| c.owner == owner).map(move |c| (d.handle, c.iface))).collect();
            for (h, i) in all {
                self.usbdev_release(h, i, owner);
            }
            return 0;
        }
        let Some(di) = self.dev_of_handle(h) else { return ENODEV };
        let Some(ci) = self.devices[di].claims.iter().position(|c| c.iface == iface) else { return ENOENT };
        if self.devices[di].claims[ci].owner != owner {
            return EPERM;
        }
        let claim = self.devices[di].claims.remove(ci);
        println!("[usb-driver] {}: interface {} (alternate {}) released by endpoint {:#x}", self.loc(di), claim.iface, claim.alt, owner);
        let drop_mask = claim.eps.iter().fold(0u32, |m, e| m | 1 << e.dci);
        if drop_mask != 0 {
            self.clear_in_ctx(di);
            self.in_ctx(di, 0).w32(0, drop_mask);
            self.in_ctx(di, 0).w32(4, 1);
            let max = self.max_dci(di);
            self.write_slot_ctx(di, max);
            let input = self.devices[di].mem.phys + DEV_IN_CTX as u64;
            let slot = self.devices[di].slot;
            if !matches!(self.command_code(input, TRB_CONFIGURE_EP << 10 | slot << 24, 1000), Ok((CC_SUCCESS, _))) {
                // The controller may still use the endpoints: their memory is not reused
                return 0;
            }
        }
        // w28-s review 1: back to alternate setting 0 (a headset leaves its streaming
        // alternate, its bandwidth freed), as a driver's unbind does
        if claim.alt != 0 {
            let _ = self.control_ms(di, 0x01, 11, 0, claim.iface as u16, 0, 200);
        }
        // Its memory goes to the pool for the next claims (the kernel cannot take DMA memory
        // back)
        self.udev.pool.give_claim(claim);
        0
    }

    /// Interfaces and endpoint addresses `owner` claimed on device `di`.
    fn owned(&self, di: usize, owner: u32) -> (Vec<u8>, Vec<u8>) {
        let mut ifaces = Vec::new();
        let mut eps = Vec::new();
        for c in self.devices[di].claims.iter().filter(|c| c.owner == owner) {
            ifaces.push(c.iface);
            eps.extend(c.eps.iter().map(|e| e.addr));
        }
        (ifaces, eps)
    }

    fn usbdev_control(&mut self, w: &mut [u8], h: u32, s: Setup, off: u64, arg3: u64, owner: u32) -> i64 {
        let Some(di) = self.dev_of_handle(h) else { return ENODEV };
        let (ifaces, eps) = self.owned(di, owner);
        // w24-t: a device several clients share: requests to the device go to its half
        let d = &self.devices[di];
        let shared = d.claims.iter().any(|c| c.owner != owner) || !d.native.is_empty();
        // w28-s review 1: usbfs with claims of its own sends no class or vendor request to a
        // device others share (a Bluetooth controller's HCI commands)
        if crate::isoch::usbfs_shared_refused(owner == ENDPOINT_USBFS, s.req_type, shared) {
            return EPERM;
        }
        let classes: Vec<u8> = ifaces.iter().map(|i| d.funcs.iter().find(|f| f.iface == *i).map_or(0xFF, |f| f.class)).collect();
        // w26-d: or a printer's GET_DEVICE_ID (its interface in the index's high byte)
        // w28-s: the kernel's usbfs may also send requests to the device itself without a
        // claim (as Linux's usbfs): the standard reads always, class and vendor requests
        // while no other client has an interface of it
        let usbfs_dev = owner == ENDPOINT_USBFS && !d.internal && crate::isoch::usbfs_device_request(s.req_type, s.req, s.len as usize, shared);
        if !usbfs_dev && (ifaces.is_empty() || !(udesc::control_allowed_shared(&s, &ifaces, &eps, &classes, shared) || udesc::printer_request(&s, &ifaces, &classes))) {
            return EPERM;
        }
        let len = s.len as usize;
        let Some((off, _)) = span(off, len, w.len()) else { return EINVAL };
        let input = s.req_type & 0x80 != 0;
        if !input && len > 0 {
            self.devices[di].mem.bytes_mut(DEV_CTL_BUF, len).copy_from_slice(&w[off..off + len]);
        }
        // w20-w: the caller's timeout (low 32 bits; 0: the most, 2 s)
        let ms = hydra_rt::protocol::usbdev_control_timeout_ms(arg3);
        match self.control_ms(di, s.req_type, s.req, s.value, s.index, s.len, ms) {
            Ok(n) => {
                if input {
                    let n = n.min(len);
                    w[off..off + n].copy_from_slice(self.devices[di].mem.bytes(DEV_CTL_BUF, n));
                }
                n as i64
            }
            Err(e) if e.contains("stall") => -32, // EPIPE, as Linux's usbfs
            Err(_) => EIO,
        }
    }

    /// The claimed endpoint `addr` of `owner` on `h`: `(device, claim, endpoint)` indexes.
    fn find_ep(&self, h: u32, addr: u8, owner: u32) -> Result<(usize, usize, usize), i64> {
        let di = self.dev_of_handle(h).ok_or(ENODEV)?;
        for (ci, c) in self.devices[di].claims.iter().enumerate() {
            if let Some(ei) = c.eps.iter().position(|e| e.addr == addr) {
                return if c.owner == owner { Ok((di, ci, ei)) } else { Err(EPERM) };
            }
        }
        Err(ENOENT)
    }

    fn usbdev_bulk_out(&mut self, w: &[u8], h: u32, addr: u8, count: usize, owner: u32) -> i64 {
        let (di, ci, ei) = match self.find_ep(h, addr, owner) {
            Ok(x) => x,
            Err(e) => return e,
        };
        if addr & 0x80 != 0 {
            return EINVAL;
        }
        let slot = self.devices[di].slot;
        {
            let ep = &mut self.devices[di].claims[ci].eps[ei];
            if ep.out.is_none() {
                let size = udesc::pow2_buffer(USBDEV_OUT_MAX);
                let pages = (OUT_SLOTS + 1) * size / PAGE;
                let Ok(mem) = self.udev.pool.take(pages) else { return ENOMEM };
                // (aligned to the buffer size: no buffer crosses a 64 KiB boundary)
                let skew = (size - (mem.phys as usize % size)) % size;
                ep.out = Some(OutSlots { bufs: mem.at(skew), base: mem, pages, trbs: [0; OUT_SLOTS] });
            }
        }
        let entries = udesc::out_entries(w, count, USBDEV_OUT_MAX); // w27-f (the caller's part)
        if entries.len() < count.min(1) {
            return EMSGSIZE;
        }
        let size = udesc::pow2_buffer(USBDEV_OUT_MAX);
        let mut sent = 0;
        for &(at, len) in &entries {
            let ep = &mut self.devices[di].claims[ci].eps[ei];
            if ep.halted.is_some() {
                break;
            }
            let o = ep.out.as_mut().unwrap();
            let Some(s) = o.trbs.iter().position(|&t| t == 0) else { break };
            o.bufs.bytes_mut(s * size, len).copy_from_slice(&w[at..at + len]);
            let phys = o.bufs.phys + (s * size) as u64;
            o.trbs[s] = ep.ring.push(phys, len as u32, TRB_NORMAL << 10 | TRB_IOC);
            sent += 1;
        }
        if sent > 0 {
            let dci = self.devices[di].claims[ci].eps[ei].dci;
            self.ring_doorbell(slot, dci);
        }
        sent
    }

    fn usbdev_in_start(&mut self, h: u32, addr: u8, size: usize, depth: usize, owner: u32) -> i64 {
        let (di, ci, ei) = match self.find_ep(h, addr, owner) {
            Ok(x) => x,
            Err(e) => return e,
        };
        if addr & 0x80 == 0 || size == 0 || size > USBDEV_IN_MAX || depth == 0 || depth > IN_DEPTH_MAX {
            return EINVAL;
        }
        if self.devices[di].claims[ci].eps[ei].inq.is_some() {
            return EBUSY; // (claim the interface again to start afresh)
        }
        let ep = &self.devices[di].claims[ci].eps[ei];
        let xfer = udesc::in_buffer(size, ep.mps as usize, ep.kind == 3); // w27-f
        let size = udesc::in_stride(xfer);
        let pages = (depth + 1) * size / PAGE + 1;
        let Ok(mem) = self.udev.pool.take(pages) else { return ENOMEM };
        let skew = (size - (mem.phys as usize % size)) % size;
        let ep = &mut self.devices[di].claims[ci].eps[ei];
        ep.inq = Some(InQueue { size, xfer, depth, bufs: mem.at(skew), base: mem, pages, trbs: [0; IN_DEPTH_MAX], done: [None; IN_DEPTH_MAX], finished: 0 });
        self.requeue_in(di, ci, ei);
        0
    }

    /// Queues every buffer of an IN queue that is neither queued nor waiting to be collected.
    fn requeue_in(&mut self, di: usize, ci: usize, ei: usize) {
        let slot = self.devices[di].slot;
        let ep = &mut self.devices[di].claims[ci].eps[ei];
        let Some(q) = ep.inq.as_mut() else { return };
        let mut any = false;
        for b in 0..q.depth {
            if q.trbs[b] == 0 && q.done[b].is_none() {
                let phys = q.bufs.phys + (b * q.size) as u64;
                q.trbs[b] = ep.ring.push(phys, q.xfer as u32, TRB_NORMAL << 10 | TRB_ISP | TRB_IOC);
                any = true;
            }
        }
        if any {
            let dci = ep.dci;
            self.ring_doorbell(slot, dci);
        }
    }

    /// Brings back the endpoints whose transfers failed: Reset Endpoint and its dequeue
    /// pointer past what was queued, the device's halt cleared after a stall, the IN queue
    /// queued again and the OUT transfers in flight counted as failed.
    /// At most one endpoint per call, with short deadlines: this runs inside a client's
    /// poll, in the one thread that also serves keyboard input and disks.
    fn recover_halted(&mut self) {
        for di in 0..self.devices.len() {
            for ci in 0..self.devices[di].claims.len() {
                for ei in 0..self.devices[di].claims[ci].eps.len() {
                    if self.devices[di].claims[ci].eps[ei].xf.is_some() {
                        continue; // w28-s: xfer.rs recovers those
                    }
                    let Some(code) = self.devices[di].claims[ci].eps[ei].halted else { continue };
                    let (dci, addr) = (self.devices[di].claims[ci].eps[ei].dci, self.devices[di].claims[ci].eps[ei].addr);
                    self.stop_endpoint_ms(di, dci, 100);
                    self.recover_endpoint_ms(di, dci, 100);
                    if code == CC_STALL {
                        let _ = self.control_ms(di, 0x02, 1, 0, addr as u16, 0, 100); // CLEAR_FEATURE(ENDPOINT_HALT)
                    }
                    let ep = &mut self.devices[di].claims[ci].eps[ei];
                    ep.halted = None;
                    if let Some(q) = ep.inq.as_mut() {
                        q.trbs = [0; IN_DEPTH_MAX];
                    }
                    if let Some(o) = ep.out.as_mut() {
                        let lost = o.trbs.iter().filter(|&&t| t != 0).count() as u32;
                        o.trbs = [0; OUT_SLOTS];
                        ep.tx_failed = ep.tx_failed.saturating_add(lost);
                    }
                    self.requeue_in(di, ci, ei);
                    return; // (the next one at the next poll)
                }
            }
        }
    }

    fn usbdev_poll(&mut self, w: &mut [u8], off: u64, cap: u64, owner: u32) -> Message {
        // Completions the controller has posted but the interrupt loop has not taken yet (the
        // client may run before usb-driver on the forwarded interrupt)
        self.drain_events();
        self.recover_halted();
        let (start, end) = (off as usize, (off as usize).saturating_add(cap as usize).min(w.len()));
        let mut at = start;
        let (mut records, mut tx_done, mut tx_failed) = (0i64, 0u64, 0u64);
        for di in 0..self.devices.len() {
            let h = self.devices[di].handle;
            for ci in 0..self.devices[di].claims.len() {
                if self.devices[di].claims[ci].owner != owner {
                    continue;
                }
                for ei in 0..self.devices[di].claims[ci].eps.len() {
                    let ep = &mut self.devices[di].claims[ci].eps[ei];
                    tx_done += core::mem::take(&mut ep.tx_done) as u64;
                    tx_failed += core::mem::take(&mut ep.tx_failed) as u64;
                    let addr = ep.addr;
                    let Some(q) = ep.inq.as_mut() else { continue };
                    let mut taken = false;
                    let mut order: [(u64, usize); IN_DEPTH_MAX] = [(u64::MAX, 0); IN_DEPTH_MAX];
                    for b in 0..q.depth {
                        if let Some(d) = q.done[b] {
                            order[b] = (d.2, b);
                        }
                    }
                    order[..q.depth].sort_unstable();
                    for &(n, b) in &order[..q.depth] {
                        if n == u64::MAX {
                            break;
                        }
                        let Some((len, status, _)) = q.done[b] else { continue };
                        let len = (len as usize).min(q.xfer);
                        if udesc::next_record(at, len) > end {
                            break;
                        }
                        w[at..at + udesc::IN_HEADER].copy_from_slice(&udesc::in_record(h, addr, status, len as u32));
                        w[at + udesc::IN_HEADER..at + udesc::IN_HEADER + len].copy_from_slice(q.bufs.bytes(b * q.size, len));
                        at = udesc::next_record(at, len).min(end);
                        q.done[b] = None;
                        records += 1;
                        taken = true;
                    }
                    if taken {
                        self.requeue_in(di, ci, ei);
                    } else if q.trbs[..q.depth].iter().any(|&t| t != 0) {
                        // Transfers still waiting: ring the endpoint again. Real controllers
                        // retry a device's NAKs by themselves; QEMU's xHCI retries a bulk
                        // endpoint only when its doorbell rings (its usb-net never wakes it),
                        // so without this a frame waits for the next completion elsewhere.
                        let (slot, dci) = (self.devices[di].slot, self.devices[di].claims[ci].eps[ei].dci);
                        self.ring_doorbell(slot, dci);
                    }
                }
            }
        }
        reply([records, (at - start) as i64, self.udev.seq as i64, (tx_done | tx_failed << 32) as i64])
    }
}
// wave16 GN end
