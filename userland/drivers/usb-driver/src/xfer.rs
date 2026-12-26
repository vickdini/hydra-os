// w28-s begin (the whole file)
//! # Transfers one at a time (`MSG_USBDEV_XFER`, `MSG_USBDEV_REAP`, `MSG_USBDEV_CANCEL`,
//! `MSG_USBDEV_CLEAR_HALT`, `MSG_USBDEV_CLAIMS`; docs/usbfs.md)
//!
//! The IN queues and OUT batches of `usbdev.rs` suit drivers that stream (a network card);
//! Linux programs (libusb through the kernel's usbfs) and the USB audio stream submit
//! transfers one by one, each of its own length, and want each one back: its status, its
//! length, and for isochronous ones each packet's. Here each endpoint of a claim gets up to
//! [`USBDEV_XFER_SLOTS`] transfer buffers of [`USBDEV_XFER_MAX`] bytes (one TRB each: a
//! buffer aligned to its size never crosses a 64 KiB boundary); a transfer is one TD (bulk,
//! interrupt; a zero-length packet after it is a second TD) or one TD per packet
//! (isochronous, Start Isoch ASAP, an event per packet with interrupts only for the last).
//! Finished transfers wait in their slots until the client reaps them; their completion
//! rings the kernel's doorbell ([`USBDEV_SIGNAL_URB`]), so the kernel's usbfs and the sound
//! service need no forwarded interrupt.
//!
//! An isochronous TD the controller skipped (missed service) is known by the next TD's
//! event: the TDs queued before it that have no event are done with `-EXDEV`.

use alloc::vec::Vec;

use hydra_rt::protocol::*;
use hydra_rt::println;

use crate::isoch::{self, XferReq};
use crate::{Dma, Xhci, PAGE, RING_TRBS, TRB_IOC, TRB_ISP, TRB_NORMAL};

/// Halted endpoints recovered per reap at most (w28-s review round 2).
const RECOVER_PER_CALL: usize = 8;
const ENOENT: i64 = -2;
const EAGAIN: i64 = -11;
const ENOMEM: i64 = -12;
const ENODEV: i64 = -19;
const EINVAL: i64 = -22;
const EPERM: i64 = -1;
const EBUSY: i64 = -16;

/// TRB type No-Op (a cancelled TD's TRBs become these).
const TRB_NOOP: u32 = 8;
/// TRBs of one ring the transfers may use at once (the link and some room for a cancel).
const RING_ROOM: usize = RING_TRBS - 8;

/// One transfer in a slot.
pub struct Xfer {
    pub tag: u32,
    pub kind: u8,
    pub len: u32,
    /// Its TDs: (TRB address, length); isochronous: one per packet.
    tds: Vec<(u64, u32)>,
    /// Per TD: `Some((actual, status))` once its event came.
    res: Vec<Option<(u32, i32)>>,
    pub done: bool,
    /// Its place in the completion order (reaps hand them out in it).
    pub seq: u64,
}

/// An endpoint's transfer slots.
pub struct XferEp {
    bufs: Dma,
    base: Dma,
    pages: usize,
    slots: [Option<Xfer>; USBDEV_XFER_SLOTS],
    /// TDs queued and not finished.
    in_ring: usize,
    /// w28-s review 1: the ring index the controller is known to have passed (the TRB after
    /// the last one with an event, or the dequeue pointer read after a stop): cancelled TDs'
    /// No-Ops stay on the ring until the controller passes them, so the room counts from here.
    deq_idx: usize,
    /// The isochronous TDs in the order they were queued, `(slot, td)`, not yet finished.
    order: Vec<(usize, usize)>,
    /// Log lines left for this endpoint's first transfers and events (diagnostics).
    log_left: u8,
}

impl XferEp {
    /// Its memory, for the pool.
    pub fn memory(&self) -> (Dma, usize) {
        (self.base, self.pages)
    }
}

impl Xhci {
    /// A transfer event of an endpoint with transfer slots; `false` when it is not one of
    /// theirs.
    pub(crate) fn xfer_event(&mut self, di: usize, ci: usize, ei: usize, trb: u64, code: u32, residual: u32) -> bool {
        let seq_next = self.udev.xfer_seq + 1;
        let ep = &mut self.devices[di].claims[ci].eps[ei];
        let Some(x) = ep.xf.as_mut() else { return false };
        // Stopped: our own Stop Endpoint (a cancel); the TD goes on afterwards
        if code == 26 || code == 27 {
            return true;
        }
        // Ring underrun / overrun: an isochronous stream ran dry (no TD named)
        if code == 14 || code == 15 {
            return true;
        }
        let mut hit: Option<(usize, usize)> = None;
        for (s, slot) in x.slots.iter().enumerate() {
            if let Some(t) = slot {
                if t.done {
                    continue;
                }
                if let Some(k) = t.tds.iter().position(|d| d.0 == trb) {
                    hit = Some((s, k));
                    break;
                }
            }
        }
        if x.log_left > 0 {
            x.log_left -= 1;
            println!("[usb-driver] endpoint {:#04x}: transfer event, code {}, residual {}, TRB {:#x}{}", ep.addr, code, residual, trb, if hit.is_none() { " (no transfer of it)" } else { "" });
        }
        let Some((s, k)) = hit else { return true };
        // (w28-s review 1: the controller passed this TRB)
        let ring_phys = ep.ring.mem.phys;
        if trb >= ring_phys {
            x.deq_idx = isoch::ring_next(((trb - ring_phys) / 16) as usize, RING_TRBS).0;
        }
        let mut finished = Vec::new();
        // Isochronous: the TDs queued before this one without an event were skipped
        if ep.kind == 1 {
            if let Some(pos) = x.order.iter().position(|&o| o == (s, k)) {
                for &(ps, pk) in &x.order[..pos] {
                    if let Some(t) = x.slots[ps].as_mut() {
                        if t.res[pk].is_none() {
                            t.res[pk] = Some((0, isoch::EXDEV));
                            x.in_ring = x.in_ring.saturating_sub(1);
                            finished.push(ps);
                        }
                    }
                }
                x.order.drain(..=pos);
            }
        }
        let t = x.slots[s].as_mut().unwrap();
        let st = isoch::errno_of(code);
        let actual = if st == 0 { t.tds[k].1.saturating_sub(residual) } else { 0 };
        if t.res[k].is_none() {
            t.res[k] = Some((actual, st));
            x.in_ring = x.in_ring.saturating_sub(1);
        }
        finished.push(s);
        // A bulk or interrupt failure: the rest of the transfer will not come (the endpoint
        // halts; its recovery ends the others)
        if st != 0 && ep.kind != 1 {
            for r in t.res.iter_mut() {
                if r.is_none() {
                    *r = Some((0, st));
                    x.in_ring = x.in_ring.saturating_sub(1);
                }
            }
        }
        let mut any = false;
        let mut seq = seq_next;
        for s in finished {
            if let Some(t) = x.slots[s].as_mut() {
                if !t.done && t.res.iter().all(|r| r.is_some()) {
                    t.done = true;
                    t.seq = seq;
                    seq += 1;
                    any = true;
                }
            }
        }
        if st != 0 && st != isoch::EXDEV && ep.kind != 1 && ep.halted.is_none() {
            ep.halted = Some(code);
        }
        self.udev.xfer_seq = seq - 1;
        if any {
            self.udev.xfer_signal = true;
        }
        true
    }

    /// The claimed endpoint of a request, as `usbdev.rs`'s `find_ep`.
    fn xfer_ep(&self, h: u32, addr: u8, owner: u32) -> Result<(usize, usize, usize), i64> {
        let di = self.devices.iter().position(|d| d.handle == h && h != 0).ok_or(ENODEV)?;
        for (ci, c) in self.devices[di].claims.iter().enumerate() {
            if let Some(ei) = c.eps.iter().position(|e| e.addr == addr) {
                return if c.owner == owner { Ok((di, ci, ei)) } else { Err(EPERM) };
            }
        }
        Err(ENOENT)
    }

    /// `MSG_USBDEV_XFER`.
    pub(crate) fn xfer_submit(&mut self, w: &[u8], a: [u64; 4], owner: u32) -> i64 {
        let r: XferReq = isoch::parse_xfer(a);
        let (di, ci, ei) = match self.xfer_ep(r.handle, r.ep, owner) {
            Ok(x) => x,
            Err(e) => return e,
        };
        let (kind, mps, max_burst, esit) = {
            let e = &self.devices[di].claims[ci].eps[ei];
            (e.kind, e.mps as u32, e.max_burst, e.esit)
        };
        if r.kind != kind || r.len > USBDEV_XFER_MAX {
            return EINVAL;
        }
        let is_in = r.ep & 0x80 != 0;
        // The packets (isochronous) and where the OUT data is
        let (lens, data_at) = if kind == 1 {
            match isoch::iso_layout(w, r.off, r.packets, r.len, USBDEV_ISO_PACKETS) {
                Some(x) => x,
                None => return EINVAL,
            }
        } else {
            (Vec::new(), r.off)
        };
        // w28-s review 1: no packet longer than the endpoint's interval payload (its TRB's
        // burst count would spill into the other fields)
        if kind == 1 && lens.iter().any(|&l| !isoch::iso_packet_fits(l, esit)) {
            return isoch::EMSGSIZE;
        }
        if !is_in && (data_at > w.len() || r.len > w.len() - data_at) {
            return EINVAL;
        }
        let zlp = kind == 2 && !is_in && r.flags as u64 & USBDEV_XF_ZERO != 0 && r.len > 0 && r.len as u32 % mps == 0;
        let tds_needed = if kind == 1 { lens.len() } else { 1 + zlp as usize };
        if self.devices[di].claims[ci].eps[ei].halted.is_some() {
            return EAGAIN; // (recovered at the next reap)
        }
        // Its slot (and the slots' memory, the first time)
        {
            let ep = &mut self.devices[di].claims[ci].eps[ei];
            if ep.xf.is_none() {
                let size = USBDEV_XFER_MAX;
                let pages = (USBDEV_XFER_SLOTS + 1) * size / PAGE;
                let Ok(mem) = self.udev.pool.take(pages) else { return ENOMEM };
                let skew = (size - (mem.phys as usize % size)) % size;
                let deq_idx = ep.ring.enq;
                ep.xf = Some(XferEp { bufs: mem.at(skew), base: mem, pages, slots: Default::default(), in_ring: 0, deq_idx, order: Vec::new(), log_left: 6 });
            }
        }
        let slot = self.devices[di].slot;
        let ep = &mut self.devices[di].claims[ci].eps[ei];
        let x = ep.xf.as_mut().unwrap();
        if x.slots.iter().flatten().any(|t| t.tag == r.tag) {
            return EINVAL;
        }
        let Some(s) = x.slots.iter().position(|t| t.is_none()) else { return EAGAIN };
        if x.in_ring + tds_needed > RING_ROOM {
            return EAGAIN;
        }
        // w28-s review 1: the ring's live part counts from what the controller passed
        // (cancelled TDs' No-Ops included); with nothing in flight, a stop tells where it is
        if isoch::ring_used(x.deq_idx, ep.ring.enq, RING_TRBS) + tds_needed > RING_ROOM {
            if x.in_ring != 0 {
                return EAGAIN;
            }
            let dci = ep.dci;
            self.stop_endpoint_ms(di, dci, 100);
            self.drain_events();
            let deq = self.ep_dequeue(di, dci);
            let ep = &mut self.devices[di].claims[ci].eps[ei];
            let ring_phys = ep.ring.mem.phys;
            let x = ep.xf.as_mut().unwrap();
            if let Some(p) = deq {
                x.deq_idx = ((p - ring_phys) / 16) as usize % RING_TRBS;
            }
            if isoch::ring_used(x.deq_idx, ep.ring.enq, RING_TRBS) + tds_needed > RING_ROOM {
                return EBUSY;
            }
            return self.xfer_submit(w, a, owner);
        }
        let buf = x.bufs.at(s * USBDEV_XFER_MAX);
        if !is_in && r.len > 0 {
            buf.bytes_mut(0, r.len).copy_from_slice(&w[data_at..data_at + r.len]);
        }
        let mut tds = Vec::with_capacity(tds_needed);
        if kind == 1 {
            let mut at = 0u32;
            for (k, &l) in lens.iter().enumerate() {
                let last = k + 1 == lens.len();
                let c = isoch::iso_trb_control(l, mps, max_burst, is_in, !last);
                let trb = ep.ring.push(buf.phys + at as u64, l, c);
                x.order.push((s, k));
                tds.push((trb, l));
                at += l;
            }
        } else {
            let c = TRB_NORMAL << 10 | TRB_IOC | if is_in { TRB_ISP } else { 0 };
            let trb = ep.ring.push(buf.phys, r.len as u32, c);
            tds.push((trb, r.len as u32));
            if zlp {
                let trb = ep.ring.push(buf.phys, 0, TRB_NORMAL << 10 | TRB_IOC);
                tds.push((trb, 0));
            }
        }
        x.in_ring += tds.len();
        let n = tds.len();
        x.slots[s] = Some(Xfer { tag: r.tag, kind, len: r.len as u32, tds, res: alloc::vec![None; n], done: false, seq: 0 });
        let dci = ep.dci;
        if x.log_left > 0 && kind == 1 {
            x.log_left -= 1;
            let first = x.slots[s].as_ref().map_or(0, |t| t.tds[0].0);
            println!("[usb-driver] endpoint {:#04x}: isochronous transfer of {} packet(s), {} bytes, first TRB {:#x}, {} TD(s) on the ring", r.ep, n, r.len, first, x.in_ring);
        }
        self.ring_doorbell(slot, dci);
        0
    }

    /// `MSG_USBDEV_REAP`: the caller's finished transfers into its part of the window, oldest
    /// first.
    pub(crate) fn xfer_reap(&mut self, w: &mut [u8], off: u64, cap: u64, owner: u32) -> Message {
        self.drain_events();
        self.recover_halted_xfer();
        let start = off as usize;
        let end = (start.saturating_add(cap as usize)).min(w.len());
        if start > end {
            return reply4([EINVAL, 0, 0, 0]);
        }
        // (device, claim, endpoint, slot, seq) of every finished transfer of the caller
        let mut done: Vec<(u64, usize, usize, usize, usize)> = Vec::new();
        for (di, d) in self.devices.iter().enumerate() {
            for (ci, c) in d.claims.iter().enumerate() {
                if c.owner != owner {
                    continue;
                }
                for (ei, e) in c.eps.iter().enumerate() {
                    if let Some(x) = e.xf.as_ref() {
                        for (s, t) in x.slots.iter().enumerate() {
                            if let Some(t) = t {
                                if t.done {
                                    done.push((t.seq, di, ci, ei, s));
                                }
                            }
                        }
                    }
                }
            }
        }
        done.sort_unstable();
        let mut at = start;
        let mut records = 0i64;
        let mut more = 0i64;
        for &(_, di, ci, ei, s) in &done {
            let ep = &mut self.devices[di].claims[ci].eps[ei];
            let addr = ep.addr;
            let x = ep.xf.as_mut().unwrap();
            let t = x.slots[s].as_ref().unwrap();
            let is_in = addr & 0x80 != 0;
            let iso = t.kind == 1;
            let actual: u32 = t.res.iter().map(|r| r.map_or(0, |r| r.0)).sum();
            let status = if iso { 0 } else { t.res.iter().find_map(|r| r.filter(|r| r.1 != 0).map(|r| r.1)).unwrap_or(0) };
            let dlen = if !is_in { 0 } else if iso { t.len as usize } else { actual as usize };
            let np = if iso { t.res.len() } else { 0 };
            let need = isoch::reap_record_len(np, dlen);
            if at + need > end {
                more = 1;
                break;
            }
            // (w28-s review 1: an isochronous record says its own data length)
            w[at..at + 16].copy_from_slice(&isoch::reap_header(t.tag, status, if iso { dlen as u32 } else { actual }, np as u16, addr, t.kind));
            let mut p = at + 16;
            if iso {
                for r in &t.res {
                    let (a, st) = r.unwrap_or((0, isoch::EXDEV));
                    w[p..p + 4].copy_from_slice(&a.to_le_bytes());
                    w[p + 4..p + 8].copy_from_slice(&st.to_le_bytes());
                    p += 8;
                }
            }
            if dlen > 0 {
                w[p..p + dlen].copy_from_slice(x.bufs.bytes(s * USBDEV_XFER_MAX, dlen));
            }
            at += need;
            records += 1;
            x.slots[s] = None;
        }
        reply4([records, (at - start) as i64, more, 0])
    }

    /// `MSG_USBDEV_CANCEL`: the transfer's TDs become No-Ops (the endpoint stopped first;
    /// its dequeue pointer moved past them if it was on one), it ends with `-ECONNRESET`.
    pub(crate) fn xfer_cancel(&mut self, h: u32, tag: u32, owner: u32) -> i64 {
        let Some(di) = self.devices.iter().position(|d| d.handle == h && h != 0) else { return ENODEV };
        let mut at: Option<(usize, usize, usize)> = None;
        for (ci, c) in self.devices[di].claims.iter().enumerate() {
            for (ei, e) in c.eps.iter().enumerate() {
                if let Some(x) = e.xf.as_ref() {
                    if let Some(s) = x.slots.iter().position(|t| t.as_ref().is_some_and(|t| t.tag == tag)) {
                        if c.owner != owner {
                            return EPERM;
                        }
                        at = Some((ci, ei, s));
                    }
                }
            }
        }
        let Some((ci, ei, s)) = at else { return ENOENT };
        if self.devices[di].claims[ci].eps[ei].xf.as_ref().unwrap().slots[s].as_ref().unwrap().done {
            return 0; // (finished meanwhile: reaped as it is)
        }
        let dci = self.devices[di].claims[ci].eps[ei].dci;
        self.stop_endpoint_ms(di, dci, 100);
        self.drain_events();
        let deq = self.ep_dequeue(di, dci);
        let slot_id = self.devices[di].slot;
        let ep = &mut self.devices[di].claims[ci].eps[ei];
        let ring_phys = ep.ring.mem.phys;
        let (enq, cycle) = (ep.ring.enq, ep.ring.cycle);
        let x = ep.xf.as_mut().unwrap();
        if let Some(p) = deq {
            x.deq_idx = ((p.saturating_sub(ring_phys)) / 16) as usize % RING_TRBS;
        }
        let Some(t) = x.slots[s].as_mut() else { return 0 };
        if t.done {
            return 0;
        }
        let mut move_to: Option<u64> = None;
        let mut last_idx = 0usize;
        for (k, &(trb, _)) in t.tds.iter().enumerate() {
            if t.res[k].is_some() {
                continue;
            }
            let idx = ((trb - ring_phys) / 16) as usize;
            last_idx = idx;
            let ctl = ep.ring.mem.r32(idx * 16 + 12);
            ep.ring.mem.w32(idx * 16 + 12, TRB_NOOP << 10 | (ctl & 1));
            if deq == Some(trb) {
                move_to = Some(trb);
            }
            t.res[k] = Some((0, isoch::ECONNRESET));
            x.in_ring = x.in_ring.saturating_sub(1);
        }
        x.order.retain(|o| o.0 != s);
        self.udev.xfer_seq += 1;
        t.done = true;
        t.seq = self.udev.xfer_seq;
        self.udev.xfer_signal = true;
        if move_to.is_some() {
            // past the transfer's last TRB, with the cycle state the controller expects there
            let (nidx, _) = isoch::ring_next(last_idx, RING_TRBS);
            let dcs = if nidx == enq { cycle } else { ep.ring.mem.r32(nidx * 16 + 12) & 1 != 0 };
            let ptr = ring_phys + (nidx * 16) as u64 | dcs as u64;
            x.deq_idx = nidx;
            let _ = self.command_code(ptr, crate::TRB_SET_TR_DEQUEUE << 10 | dci << 16 | slot_id << 24, 100);
        }
        self.ring_doorbell(slot_id, dci);
        0
    }

    /// The controller's dequeue pointer of endpoint `dci` (its output context; after a Stop
    /// Endpoint), without the cycle bit.
    fn ep_dequeue(&self, di: usize, dci: u32) -> Option<u64> {
        let ctx = self.devices[di].mem.at(crate::DEV_OUT_CTX + dci as usize * self.ctx);
        let lo = ctx.r32(8) as u64;
        let hi = ctx.r32(12) as u64;
        let p = (lo | hi << 32) & !0xF;
        (p != 0).then_some(p)
    }

    /// Ends every unfinished transfer of an endpoint with `status` (its TDs are gone from the
    /// controller: the endpoint was reset or dropped).
    fn xfer_end_all(&mut self, di: usize, ci: usize, ei: usize, status: i32) {
        let mut seq = self.udev.xfer_seq;
        let ep = &mut self.devices[di].claims[ci].eps[ei];
        let Some(x) = ep.xf.as_mut() else { return };
        let mut any = false;
        for t in x.slots.iter_mut().flatten() {
            if t.done {
                continue;
            }
            for r in t.res.iter_mut() {
                if r.is_none() {
                    *r = Some((0, status));
                }
            }
            seq += 1;
            t.done = true;
            t.seq = seq;
            any = true;
        }
        x.in_ring = 0;
        x.deq_idx = ep.ring.enq;
        x.order.clear();
        self.udev.xfer_seq = seq;
        if any {
            self.udev.xfer_signal = true;
        }
    }

    /// Halted endpoints with transfer slots: Reset Endpoint, the dequeue pointer past what
    /// was queued (the transfers still on the ring end with the error that halted it), and
    /// the device's halt cleared after a stall. Up to [`RECOVER_PER_CALL`] per call (short
    /// deadlines; review round 2: one per call left a second halted endpoint, a stalled
    /// bulk IN and OUT pair, halted with nothing to trigger its recovery).
    pub(crate) fn recover_halted_xfer(&mut self) {
        let mut left = RECOVER_PER_CALL;
        for di in 0..self.devices.len() {
            for ci in 0..self.devices[di].claims.len() {
                for ei in 0..self.devices[di].claims[ci].eps.len() {
                    let e = &self.devices[di].claims[ci].eps[ei];
                    if e.xf.is_none() {
                        continue;
                    }
                    let Some(code) = e.halted else { continue };
                    let (dci, addr) = (e.dci, e.addr);
                    self.stop_endpoint_ms(di, dci, 100);
                    self.recover_endpoint_ms(di, dci, 100);
                    if code == crate::CC_STALL {
                        let _ = self.control_ms(di, 0x02, 1, 0, addr as u16, 0, 100);
                    }
                    self.devices[di].claims[ci].eps[ei].halted = None;
                    self.xfer_end_all(di, ci, ei, isoch::errno_of(code));
                    left -= 1;
                    if left == 0 {
                        return;
                    }
                }
            }
        }
    }

    /// `MSG_USBDEV_CLEAR_HALT`: the endpoint's transfers end, the controller's side is reset
    /// (Stop and Reset Endpoint; a Configure Endpoint drop and add when it was not halted:
    /// that resets the data toggle too) and the device's halt cleared.
    pub(crate) fn xfer_clear_halt(&mut self, h: u32, addr: u8, host_only: bool, owner: u32) -> i64 {
        let (di, ci, ei) = match self.xfer_ep(h, addr, owner) {
            Ok(x) => x,
            Err(e) => return e,
        };
        let dci = self.devices[di].claims[ci].eps[ei].dci;
        self.stop_endpoint_ms(di, dci, 200);
        self.drain_events();
        let halted = self.recover_endpoint_ms(di, dci, 200);
        if !halted {
            // Drop and add the endpoint again (its context as it is, the dequeue pointer at
            // the ring's enqueue point): the sequence number starts at 0
            let slot = self.devices[di].slot;
            let out = self.devices[di].mem.at(crate::DEV_OUT_CTX + dci as usize * self.ctx);
            let words: [u32; 5] = [out.r32(0), out.r32(4), 0, 0, out.r32(16)];
            let deq = self.devices[di].claims[ci].eps[ei].ring.dequeue_pointer();
            self.clear_in_ctx(di);
            self.in_ctx(di, 0).w32(0, 1 << dci);
            self.in_ctx(di, 0).w32(4, 1 | 1 << dci);
            let max = self.max_dci(di);
            self.write_slot_ctx(di, max);
            let ctx = self.in_ctx(di, 1 + dci as usize);
            // (the output context's EP State bits 0..2 are not input fields)
            ctx.w32(0, words[0] & !7);
            ctx.w32(4, words[1]);
            ctx.w64(8, deq);
            ctx.w32(16, words[4]);
            let input = self.devices[di].mem.phys + crate::DEV_IN_CTX as u64;
            if !matches!(self.command_code(input, crate::TRB_CONFIGURE_EP << 10 | slot << 24, 500), Ok((crate::CC_SUCCESS, _))) {
                println!("[usb-driver] {}: endpoint {:#04x}: toggle reset refused", self.loc(di), addr);
            }
        }
        self.devices[di].claims[ci].eps[ei].halted = None;
        self.xfer_end_all(di, ci, ei, isoch::ECONNRESET);
        if !host_only {
            if self.control_ms(di, 0x02, 1, 0, addr as u16, 0, 500).is_err() {
                return -32; // EPIPE
            }
        }
        0
    }

    /// `MSG_USBDEV_CLAIMS`: the interfaces of a device and who has them.
    pub(crate) fn xfer_claims(&mut self, w: &mut [u8], h: u32, off: u64) -> i64 {
        let Some(di) = self.devices.iter().position(|d| d.handle == h && h != 0) else { return ENODEV };
        let d = &self.devices[di];
        let mut recs: Vec<[u8; 8]> = Vec::new();
        for f in &d.funcs {
            // (w28-s review 1: a composite device's HID interfaces are usb-driver's too)
            if d.internal || d.native.contains(&f.iface) {
                let mut r = [0u8; 8];
                r[0] = f.iface;
                r[2] = 1;
                r[3] = f.class;
                recs.push(r);
            }
        }
        for c in &d.claims {
            let mut r = [0u8; 8];
            r[0] = c.iface;
            r[1] = c.alt;
            r[4..8].copy_from_slice(&c.owner.to_le_bytes());
            recs.push(r);
        }
        let off = off as usize;
        if off > w.len() || recs.len() * 8 > w.len() - off {
            return EINVAL;
        }
        for (i, r) in recs.iter().enumerate() {
            w[off + i * 8..off + i * 8 + 8].copy_from_slice(r);
        }
        recs.len() as i64
    }
}

fn reply4(a: [i64; 4]) -> Message {
    Message::new(MSG_USBDEV_REPLY as u64, [a[0] as u64, a[1] as u64, a[2] as u64, a[3] as u64])
}

use hydra_rt::Message;
// w28-s end
