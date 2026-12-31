// w28-s begin (the whole file)
//! # A USB audio device as ALSA card 1 (docs/usbfs.md, "USB audio")
//!
//! The first USB audio device with a 16-bit stereo playback stream ([`crate::uac`]) is card
//! 1: `controlC1` (116:32) and `pcmC1D0p` (116:48), driven by the same engine as card 0
//! ([`crate::pcm::Engine`]) through [`UsbHw`]. Its ring is this service's own memory (a
//! program's `mmap` maps it as card 0's); the stream goes to the device as isochronous
//! transfers of usb-driver's device protocol (`MSG_USBDEV_XFER`, this service's part 5 of
//! the window): [`pump`] keeps [`DEPTH`] transfers of [`XFER_MS`] ms queued, copying the
//! frames from the ring when it queues them, never past what the program wrote (the engine
//! says how far, [`Hw::filled`]); the position is the ring's bytes played so far (the
//! transfers finished), so frames queued to the device still count in the delay and a
//! program that keeps less queued than the transfers in flight does not underrun at once
//! (PipeWire keeps about one quantum: with the position at the bytes queued its stream
//! ran dry every few hundred ms). The kernel's doorbell (`NOTIFY_USB_XFER`, a transfer
//! finished) and the main thread's ticks call it.
//!
//! The interfaces are claimed while a stream is set up (`PREPARE`) and released when the
//! device's last PCM file closes, so usbfs (libusb) can have the device when nothing plays.

use alloc::collections::VecDeque;
use core::sync::atomic::{AtomicBool, AtomicPtr, AtomicU64, Ordering};
use alloc::string::String;
use alloc::vec::Vec;

use hydra_rt::protocol::*;
use hydra_rt::{println, sys, Message};

use crate::isoch::{self, XferReq};
use crate::params::{HwSetup, BUF_BYTES};
use crate::pcm::Hw;
use crate::uac::{self, Pacer, UacOut};

const ENODEV: i64 = -19;
const EINVAL: i64 = -22;
const EIO: i64 = -5;
const EAGAIN: i64 = -11;
const ETIMEDOUT: i64 = -110;

/// Milliseconds of sound per transfer (4 packets at full speed, 32 at high speed: review
/// round 1, a high-speed device had 3 ms queued with 4 packets a transfer).
pub const XFER_MS: usize = 4;
/// Transfers queued at once (usb-driver keeps up to `USBDEV_XFER_SLOTS` per endpoint).
pub const DEPTH: usize = 6;

/// The device found.
#[derive(Clone, Debug, Default)]
pub struct Found {
    pub handle: u32,
    pub vendor: u16,
    pub product: u16,
    pub speed: u8,
    pub config: u8,
    pub out: UacOut,
    pub name: String,
    pub maker: String,
}

struct State {
    win: *mut u8,
    dev: Option<Found>,
    ring: *mut u8,
    ring_handle: u32,
    claimed: bool,
    running: bool,
    rate: u32,
    /// Bytes of the ring the stream uses (its buffer).
    ring_bytes: u64,
    /// Ring bytes queued since the start.
    cursor: u64,
    inflight: VecDeque<(u32, usize)>,
    next_tag: u32,
    pacer: Pacer,
    /// Transfers finished, and with an error, since the stream started.
    done: u64,
    failed: u64,
    logged_fail: bool,
    /// When a transfer last finished (or the stream started), in ticks.
    progress: u64,
}

// (review round 1, A8: what card 1's engine asks for under its lock is kept out of STATE,
// whose holder may wait for usb-driver)
/// Ring bytes played since the start (the transfers finished: the position).
static PLAYED: AtomicU64 = AtomicU64::new(0);
/// Ring bytes the program wrote since the start (the most `cursor` may reach).
static WRITTEN: AtomicU64 = AtomicU64::new(0);
/// The ring (null until made).
static RING: AtomicPtr<u8> = AtomicPtr::new(core::ptr::null_mut());
/// The device of card 1 as last found (`known`).
static KNOWN: spin::Mutex<Option<Found>> = spin::Mutex::new(None);
/// The device went while a stream had it (the engine's streams are told on the next tick).
static DISCONNECTED: AtomicBool = AtomicBool::new(false);

// SAFETY: the pointers name mappings that live as long as the process; STATE's lock
// serializes their uses
unsafe impl Send for State {}

static STATE: crate::lock::YLock<State> = crate::lock::YLock::new(State {
    win: core::ptr::null_mut(),
    dev: None,
    ring: core::ptr::null_mut(),
    ring_handle: 0,
    claimed: false,
    running: false,
    rate: 0,
    ring_bytes: 0,
    cursor: 0,
    inflight: VecDeque::new(),
    next_tag: 1,
    pacer: Pacer::ZERO,
    done: 0,
    failed: 0,
    logged_fail: false,
    progress: 0,
});

impl State {
    fn set_dev(&mut self, d: Option<Found>) {
        *KNOWN.lock() = d.clone();
        self.dev = d;
    }

    /// The device is gone (unplugged, or usb-driver restarted): the stream ends, a stream
    /// that had it is told (`ENODEV`, `POLLERR`: review round 1, A4).
    fn lost(&mut self) {
        if self.dev.is_some() {
            println!("[sound-server] card 1: the device is gone");
        }
        if self.claimed || self.running {
            DISCONNECTED.store(true, Ordering::Release);
        }
        self.running = false;
        self.inflight.clear();
        self.claimed = false;
        self.rate = 0;
        self.set_dev(None);
    }

    /// Whether usb-driver still has the device (`false` only when it says it has not).
    /// Review round 2 (R3): the same device (vendor, product), and while claimed, still
    /// claimed by this service: after a usb-driver restart a handle may name the device
    /// again, or another one, with no claim.
    fn present(&self) -> bool {
        let Some(d) = self.dev.as_ref() else { return false };
        let h = d.handle;
        match self.call(MSG_USBDEV_DESCRIPTOR, [h as u64, 1 << 8, 0, 0]) {
            Err(ENODEV) => return false,
            Ok(a) => {
                let w = self.region();
                let n = (a[0] as usize).min(w.len());
                if n >= 12 && (u16::from_le_bytes([w[8], w[9]]) != d.vendor || u16::from_le_bytes([w[10], w[11]]) != d.product) {
                    return false;
                }
            }
            Err(_) => return true,
        }
        if self.claimed {
            if let Ok(a) = self.call(MSG_USBDEV_CLAIMS, [h as u64, 0, 0, 0]) {
                let w = self.region();
                let ours = (0..(a[0] as usize).min(w.len() / 8)).any(|k| {
                    let r = &w[k * 8..k * 8 + 8];
                    r[0] == d.out.iface && r[2] & 1 == 0 && u32::from_le_bytes([r[4], r[5], r[6], r[7]]) == ENDPOINT_LX_SOUND
                });
                if !ours {
                    return false;
                }
            }
        }
        true
    }

    fn region(&self) -> &'static mut [u8] {
        // SAFETY: the window is mapped for the process's life (USBDEV_WINDOW_PAGES); this
        // service's part of it is its own
        unsafe { core::slice::from_raw_parts_mut(self.win.add(usbdev_region(ENDPOINT_LX_SOUND)), USBDEV_REGION) }
    }

    fn call(&self, label: u32, args: [u64; 4]) -> Result<[u64; 4], i64> {
        match sys::svc_call(ENDPOINT_USB_DEV, Message::new(label as u64, args), 300) {
            Ok(r) if r.label == MSG_USBDEV_REPLY as u64 && (r.args[0] as i64) >= 0 => Ok(r.args),
            Ok(r) if r.label == MSG_USBDEV_REPLY as u64 => Err(r.args[0] as i64),
            Ok(_) => Err(EIO),
            Err(e) => Err(e),
        }
    }

    fn attach(&mut self) -> bool {
        if self.win.is_null() {
            match sys::svc_attach(ENDPOINT_USB_DEV) {
                Ok(p) => self.win = p as *mut u8,
                Err(_) => return false,
            }
        }
        true
    }

    fn descriptor(&self, h: u32, ty: u8, index: u8) -> Option<Vec<u8>> {
        let n = self.call(MSG_USBDEV_DESCRIPTOR, [h as u64, (ty as u64) << 8 | index as u64, 0, 0]).ok()?[0] as usize;
        Some(self.region()[..n.min(USBDEV_REGION)].to_vec()) // w30-u review 3: whole configurations
    }

    fn string(&self, h: u32, index: u8) -> String {
        if index == 0 {
            return String::new();
        }
        let Some(s) = self.descriptor(h, 3, index) else { return String::new() };
        let units: Vec<u16> = s.get(2..).unwrap_or(&[]).chunks_exact(2).map(|c| u16::from_le_bytes([c[0], c[1]])).collect();
        String::from_utf16_lossy(&units).trim().into()
    }

    fn control(&self, h: u32, setup: [u8; 8], out: &[u8]) -> Result<Vec<u8>, i64> {
        let len = u16::from_le_bytes([setup[6], setup[7]]) as usize;
        if setup[0] & 0x80 == 0 {
            self.region()[..out.len()].copy_from_slice(out);
        }
        let n = self.call(MSG_USBDEV_CONTROL, [h as u64, u64::from_le_bytes(setup), 0, 1000])?[0] as usize;
        Ok(if setup[0] & 0x80 != 0 { self.region()[..n.min(len)].to_vec() } else { Vec::new() })
    }

    /// Looks for the device (usb-driver's list, each configuration's playback stream).
    fn find(&mut self) -> Option<Found> {
        if !self.attach() {
            return None;
        }
        let n = self.call(MSG_USBDEV_LIST, [0, (USBDEV_REGION / USBDEV_RECORD) as u64, 0, 0]).ok()?[0] as usize;
        let recs: Vec<[u8; USBDEV_RECORD]> = {
            let w = self.region();
            (0..n.min(USBDEV_REGION / USBDEV_RECORD)).map(|i| w[i * USBDEV_RECORD..(i + 1) * USBDEV_RECORD].try_into().unwrap_or([0; USBDEV_RECORD])).collect()
        };
        // (review round 2, R1: every candidate's rates first, then `uac::pick`, the
        // kernel's `audio_card` choice: the card it announces)
        let mut cands: Vec<(u32, UacOut)> = Vec::new();
        let mut more: Vec<([u8; USBDEV_RECORD], Vec<u8>, Vec<u8>)> = Vec::new();
        for e in recs {
            let handle = u32::from_le_bytes([e[0], e[1], e[2], e[3]]);
            if e[15] & USBDEV_F_INTERNAL != 0 || handle == 0 {
                continue;
            }
            let Some(dd) = self.descriptor(handle, 1, 0) else { continue };
            let Some(conf) = self.descriptor(handle, 2, 0) else { continue };
            let Some(mut out) = uac::find_playback(&conf) else { continue };
            // (review 1: whether the rates were asked at all: a claim refused, as while
            // libusb holds the AudioControl interface, is not a reading)
            let mut asked = false;
            if out.uac2 {
                // the clock's rates; the request goes to the AudioControl interface, which
                // is claimed for it (usb-driver refuses requests to interfaces not claimed:
                // review round 1, A6)
                let cfg = conf.get(5).copied().unwrap_or(1) as u64;
                match self.call(MSG_USBDEV_CLAIM, [handle as u64, cfg, out.ac_iface as u64, 0]) {
                    Ok(_) => {
                        asked = true;
                        match self.control(handle, uac::range_request(&out), &[]) {
                            Ok(b) => out.rates = uac::parse_ranges(&b),
                            Err(e) => println!("[sound-server] USB audio device {}: its rates not read: {}", handle, e),
                        }
                        let _ = self.call(MSG_USBDEV_RELEASE, [handle as u64, out.ac_iface as u64, 0, 0]);
                    }
                    Err(e) => println!("[sound-server] USB audio device {}: AudioControl interface {} not claimed: {}", handle, out.ac_iface, e),
                }
            }
            if out.rates.is_empty() {
                // (no rate guessed: skipped, as the kernel skips it)
                println!("[sound-server] USB audio device {}: no rate of {:?} it takes", handle, uac::RATES);
            }
            if out.uac2 && asked {
                // w30-n: the kernel announces card 1 by this reading (it does not ask UAC2
                // devices their rates: docs/usbfs.md section 2)
                if let Err(e) = sys::lx_obj(LX_OBJ_SND, LX_SND_USB_RATES, handle as u64, uac::rate_mask(&out.rates)) {
                    println!("[sound-server] USB audio device {}: its rates not told to the kernel: {}", handle, e);
                }
            }
            cands.push((handle, out));
            more.push((e, dd, conf));
        }
        {
            let i = uac::pick(&cands, false)?;
            let (handle, out) = cands.swap_remove(i);
            let (e, dd, conf) = more.swap_remove(i);
            let speed = e[11];
            let name = if dd.len() >= 18 { self.string(handle, dd[15]) } else { String::new() };
            let maker = if dd.len() >= 18 { self.string(handle, dd[14]) } else { String::new() };
            let f = Found {
                handle,
                vendor: u16::from_le_bytes([e[4], e[5]]),
                product: u16::from_le_bytes([e[6], e[7]]),
                speed,
                config: conf.get(5).copied().unwrap_or(1),
                out,
                name: if name.is_empty() { String::from("USB Audio") } else { name },
                maker,
            };
            println!(
                "[sound-server] USB audio device {:04x}:{:04x} {} (UAC{}): interface {} alternate {}, endpoint {:#04x} ({} bytes, {}), rates {:?}: card 1",
                f.vendor,
                f.product,
                f.name,
                if f.out.uac2 { 2 } else { 1 },
                f.out.iface,
                f.out.alt,
                f.out.ep,
                f.out.max_packet(),
                ["no sync", "asynchronous", "adaptive", "synchronous"][f.out.sync as usize & 3],
                f.out.rates
            );
            Some(f)
        }
    }

    fn release(&mut self) {
        if !self.claimed {
            return;
        }
        self.claimed = false;
        if let Some(d) = self.dev.as_ref() {
            let _ = self.call(MSG_USBDEV_RELEASE, [d.handle as u64, d.out.iface as u64, 0, 0]);
            // (the next claim sets the rate again: A3)
            self.rate = 0;
            if d.out.uac2 {
                let _ = self.call(MSG_USBDEV_RELEASE, [d.handle as u64, d.out.ac_iface as u64, 0, 0]);
            }
        }
    }

    /// Cancels the transfers in flight and takes them back.
    fn stop(&mut self) {
        self.running = false;
        let Some(h) = self.dev.as_ref().map(|d| d.handle) else {
            self.inflight.clear();
            return;
        };
        let tags: Vec<u32> = self.inflight.iter().map(|t| t.0).collect();
        for t in tags {
            let _ = self.call(MSG_USBDEV_CANCEL, [h as u64, t as u64, 0, 0]);
        }
        self.reap();
        self.inflight.clear();
    }

    /// Takes the finished transfers.
    fn reap(&mut self) {
        for _ in 0..4 {
            let Ok(a) = self.call(MSG_USBDEV_REAP, [0, USBDEV_REGION as u64, 0, 0]) else { return };
            let recs = isoch::parse_reaped(self.region(), a[0] as usize);
            for r in recs {
                if let Some(i) = self.inflight.iter().position(|t| t.0 == r.tag) {
                    if let Some((_, n)) = self.inflight.remove(i) {
                        PLAYED.fetch_add(n as u64, Ordering::AcqRel);
                    }
                }
                self.done += 1;
                self.progress = sys::uptime_ticks();
                if r.status == ENODEV as i32 || r.packets.iter().any(|p| p.1 == ENODEV as i32) {
                    self.lost();
                    return;
                }
                let bad = r.packets.iter().filter(|p| p.1 != 0 && p.1 != isoch::ECONNRESET).count();
                if bad > 0 || (r.status != 0 && r.status != isoch::ECONNRESET) {
                    self.failed += 1;
                    if !self.logged_fail {
                        self.logged_fail = true;
                        println!("[sound-server] card 1: a transfer failed: status {}, {} of {} packets", r.status, bad, r.packets.len());
                    }
                }
            }
            if a[2] == 0 {
                return;
            }
        }
    }

    /// Keeps the queue full while the stream runs.
    fn pump(&mut self) {
        if !self.running {
            return;
        }
        self.reap();
        // nothing finished for 100 ms with transfers queued: the device may have gone
        // (an unplugged device's transfers never finish; A4)
        if self.running && !self.inflight.is_empty() && sys::uptime_ticks() > self.progress + 10 {
            self.progress = sys::uptime_ticks();
            if !self.present() {
                self.lost();
                return;
            }
        }
        let Some(d) = self.dev.clone() else { return };
        while self.running && self.inflight.len() < DEPTH {
            let pps = d.out.packets_per_second(d.speed);
            let most = (pps as usize * XFER_MS / 1000).clamp(1, USBDEV_ISO_PACKETS);
            // only what the program wrote; less than a packet only when the device would
            // otherwise run dry (the end of a drain)
            let room = WRITTEN.load(Ordering::Acquire).saturating_sub(self.cursor) as usize;
            let mut lens = [0u32; USBDEV_ISO_PACKETS];
            let mut total = 0usize;
            let mut packets = 0usize;
            let mut p = self.pacer;
            while packets < most {
                let mut q = p;
                let l = q.next() * 4;
                if total + l as usize > room {
                    if packets == 0 && room >= 4 && self.inflight.is_empty() {
                        lens[0] = (room & !3) as u32;
                        total = room & !3;
                        packets = 1;
                    }
                    break;
                }
                p = q;
                lens[packets] = l;
                total += l as usize;
                packets += 1;
            }
            if packets == 0 {
                return;
            }
            let data_at = (packets * 4 + 3) & !3;
            if self.ring_bytes == 0 || data_at + total > USBDEV_REGION {
                self.running = false;
                return;
            }
            let w = self.region();
            for (k, l) in lens.iter().take(packets).enumerate() {
                w[k * 4..k * 4 + 4].copy_from_slice(&l.to_le_bytes());
            }
            // the frames from the ring (wrapping at the stream's buffer)
            // SAFETY: the ring is mapped for the process's life, BUF_BYTES long
            let ring = unsafe { core::slice::from_raw_parts(self.ring as *const u8, BUF_BYTES as usize) };
            let rb = (self.ring_bytes as usize).min(ring.len());
            let mut from = (self.cursor % self.ring_bytes) as usize;
            let mut left = total;
            let mut to = data_at;
            while left > 0 {
                let n = left.min(rb - from);
                w[to..to + n].copy_from_slice(&ring[from..from + n]);
                to += n;
                left -= n;
                from = (from + n) % rb;
            }
            let tag = self.next_tag;
            self.next_tag = self.next_tag.wrapping_add(1).max(1);
            let req = XferReq { handle: d.handle, ep: d.out.ep, kind: 1, flags: 0, tag, len: total, off: 0, packets };
            match self.call(MSG_USBDEV_XFER, isoch::xfer_args(&req)) {
                Ok(_) => {
                    self.pacer = p;
                    self.cursor += total as u64;
                    self.inflight.push_back((tag, total));
                }
                Err(EAGAIN) => return,
                Err(e) => {
                    println!("[sound-server] card 1: the device took no transfer: {} (stopped)", e);
                    self.running = false;
                    if e == ENODEV {
                        self.lost();
                    }
                    return;
                }
            }
        }
    }
}

/// The device of card 1, looked for again if there is none.
pub fn device() -> Option<Found> {
    let mut s = STATE.lock();
    if s.dev.is_none() {
        let f = s.find();
        s.set_dev(f);
    }
    s.dev.clone()
}

/// The device of card 1 as last found (no look).
pub fn known() -> Option<Found> {
    KNOWN.lock().clone()
}

/// The rates card 1's engine offers for the device (of [`uac::RATES`]: A2).
pub fn rates_of(d: &Found) -> &'static [u32] {
    static R44: [u32; 1] = [44100];
    static R48: [u32; 1] = [48000];
    match (d.out.rates.contains(&44100), d.out.rates.contains(&48000)) {
        (true, true) => &uac::RATES,
        (true, false) => &R44,
        _ => &R48,
    }
}

/// A device was plugged in or out (`NOTIFY_USB_PLUG`): card 1's device is looked at.
pub fn plug() {
    let mut s = STATE.lock();
    if s.dev.is_some() && !s.present() {
        s.lost();
    }
    // w30-n: with no card 1 device, the devices are looked at now, not at the first open:
    // the UAC2 rates read go to the kernel, which announces card 1 by them
    if s.dev.is_none() {
        let f = s.find();
        s.set_dev(f);
    }
}

/// Whether card 1's device went from a stream since the last call.
pub fn take_disconnect() -> bool {
    DISCONNECTED.swap(false, Ordering::AcqRel)
}

/// The ring's memory handle (for `mmap` answers; made on first use).
pub fn ring_handle() -> u32 {
    let mut s = STATE.lock();
    ensure_ring(&mut s);
    s.ring_handle
}

fn ensure_ring(s: &mut State) -> bool {
    if !s.ring.is_null() {
        return true;
    }
    let Ok(o) = hydra_rt::mem::MemObj::anon(BUF_BYTES as u64) else { return false };
    let Ok(p) = o.map(0, BUF_BYTES as u64, hydra_rt::mem::PROT_RW) else { return false };
    s.ring = p;
    s.ring_handle = o.into_raw();
    RING.store(p, Ordering::Release);
    true
}

/// The device's last PCM file closed: the stream stops, the interfaces go back.
pub fn closed() {
    let mut s = STATE.lock();
    s.stop();
    s.release();
}

/// The doorbell or a tick.
pub fn pump() {
    if let Some(mut s) = STATE.try_lock() {
        s.pump();
    }
}

/// Card 1's view for the engine (used under card 1's engine lock).
pub struct UsbHw;

impl Hw for UsbHw {
    fn now_ns(&self) -> u64 {
        crate::now_ns()
    }

    fn wall_base_ns(&self) -> i64 {
        sys::lx_obj(LX_OBJ_SND, LX_SND_NOW, 1, 0).map_or(0, |v| v as i64)
    }

    fn position(&self, _slot: usize) -> u64 {
        PLAYED.load(Ordering::Acquire)
    }

    fn reset_position(&mut self, _slot: usize) {
        let mut s = STATE.lock();
        s.cursor = 0;
        PLAYED.store(0, Ordering::Release);
        WRITTEN.store(0, Ordering::Release);
    }

    fn filled(&mut self, dir: usize, bytes: u64) {
        if dir == 0 {
            WRITTEN.store(bytes, Ordering::Release);
        }
    }

    fn ring(&mut self, dir: usize) -> Option<&mut [u8]> {
        if dir != 0 {
            return None;
        }
        let mut p = RING.load(Ordering::Acquire);
        if p.is_null() {
            let mut s = STATE.lock();
            if !ensure_ring(&mut s) {
                return None;
            }
            p = s.ring;
        }
        // SAFETY: the ring is mapped read-write for the process's life; card 1's engine
        // lock serializes this service's writes to it (pump only reads what was written)
        Some(unsafe { core::slice::from_raw_parts_mut(p, BUF_BYTES as usize) })
    }

    fn setup(&mut self, dir: usize, hw: &HwSetup) -> Result<usize, i64> {
        if dir != 0 {
            return Err(EINVAL);
        }
        let mut s = STATE.lock();
        if !ensure_ring(&mut s) {
            return Err(EIO);
        }
        s.stop();
        if s.dev.is_none() {
            let f = s.find();
            s.set_dev(f);
        }
        // (a device found before may have gone: unplugged, or usb-driver restarted)
        if !s.claimed {
            if let Some(h) = s.dev.as_ref().map(|d| d.handle) {
                if s.descriptor(h, 1, 0).is_none() {
                    let f = s.find();
                    s.set_dev(f);
                }
            }
        }
        let Some(d) = s.dev.clone() else { return Err(ENODEV) };
        if !d.out.takes(hw.rate, d.speed) {
            println!("[sound-server] card 1: {} Hz is not a rate of the device ({:?})", hw.rate, d.out.rates);
            return Err(EINVAL);
        }
        let fresh = !s.claimed;
        if !s.claimed {
            if d.out.uac2 {
                // (the clock's requests go to the AudioControl interface)
                let _ = s.call(MSG_USBDEV_CLAIM, [d.handle as u64, d.config as u64, d.out.ac_iface as u64, 0]);
            }
            match s.call(MSG_USBDEV_CLAIM, [d.handle as u64, d.config as u64, d.out.iface as u64 | (d.out.alt as u64) << 8, 0]) {
                Ok(_) => s.claimed = true,
                Err(e) => {
                    println!("[sound-server] card 1: interface {} not claimed: {}", d.out.iface, e);
                    if d.out.uac2 {
                        // (review round 2, R5: the AudioControl claim goes back too)
                        let _ = s.call(MSG_USBDEV_RELEASE, [d.handle as u64, d.out.ac_iface as u64, 0, 0]);
                    }
                    if e == ENODEV {
                        s.lost();
                    }
                    return Err(if e == ETIMEDOUT { EIO } else { e });
                }
            }
        }
        // (after every claim too: the device may have been reset or used by libusb at
        // another rate since: A3)
        if s.rate != hw.rate || fresh {
            if let Some((setup, data)) = uac::rate_request(&d.out, hw.rate) {
                if let Err(e) = s.control(d.handle, setup, &data) {
                    // (a device with one rate may refuse the request: it plays that rate)
                    if d.out.rates.as_slice() != [hw.rate] {
                        println!("[sound-server] card 1: rate {} Hz not set: {}", hw.rate, e);
                        s.rate = 0;
                        return Err(if e == ENODEV { ENODEV } else { EIO });
                    }
                    println!("[sound-server] card 1: rate {} Hz not set ({}): the device's only rate", hw.rate, e);
                }
            }
        }
        s.rate = hw.rate;
        s.ring_bytes = hw.buffer_size * hw.frame_bytes;
        s.cursor = 0;
        PLAYED.store(0, Ordering::Release);
        WRITTEN.store(0, Ordering::Release);
        s.pacer = Pacer::new(hw.rate, d.out.packets_per_second(d.speed));
        Ok(0)
    }

    fn trigger(&mut self, dir: usize, run: bool) -> Result<(), i64> {
        if dir != 0 {
            return Err(EINVAL);
        }
        let mut s = STATE.lock();
        if run {
            if s.dev.is_none() || !s.claimed || s.ring_bytes == 0 {
                return Err(ENODEV);
            }
            s.inflight.clear();
            s.done = 0;
            s.failed = 0;
            s.logged_fail = false;
            s.progress = sys::uptime_ticks();
            s.running = true;
            s.pump();
            // (review round 2, R6: a start with nothing written yet is fine, as Linux: the
            // ticks queue the frames once they are there; only a device that took no
            // transfer fails it)
            if !s.running {
                return Err(EIO);
            }
        } else {
            let (done, failed) = (s.done, s.failed);
            s.stop();
            if failed > 0 {
                println!("[sound-server] card 1: {} transfers, {} with failed packets", done, failed);
            }
        }
        Ok(())
    }
}

/// `snd_ctl_card_info` of card 1.
pub fn card_info(d: &Found) -> [u8; 376] {
    let mut b = [0u8; 376];
    b[0..4].copy_from_slice(&1i32.to_le_bytes());
    crate::pcm::put_str(&mut b[8..24], &uac::card_id(&d.name));
    crate::pcm::put_str(&mut b[24..40], "USB-Audio");
    crate::pcm::put_str(&mut b[40..72], &d.name);
    let speed = match d.speed {
        3 => "high speed",
        4.. => "super speed",
        2 => "low speed",
        _ => "full speed",
    };
    let maker = if d.maker.is_empty() { String::new() } else { alloc::format!("{} ", d.maker) };
    crate::pcm::put_str(&mut b[72..152], &alloc::format!("{}{} at usb-hydra, {}", maker, d.name, speed));
    crate::pcm::put_str(&mut b[168..248], "USB Mixer");
    crate::pcm::put_str(&mut b[248..376], &alloc::format!("USB Mixer: usb_id=0x{:04x}{:04x}", d.vendor, d.product));
    b
}

/// The `snd_pcm_info` record of card 1's playback.
pub fn pcm_info(d: &Found, busy: bool) -> [u8; 288] {
    let mut b = [0u8; 288];
    b[12..16].copy_from_slice(&1i32.to_le_bytes());
    let name = "USB Audio";
    b[16..16 + name.len()].copy_from_slice(name.as_bytes());
    let n = d.name.len().min(79);
    b[80..80 + n].copy_from_slice(&d.name.as_bytes()[..n]);
    b[160..172].copy_from_slice(b"subdevice #0");
    b[200..204].copy_from_slice(&1u32.to_le_bytes());
    b[204..208].copy_from_slice(&(!busy as u32).to_le_bytes());
    b
}
// w28-s end
