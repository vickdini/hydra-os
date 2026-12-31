// w30-u begin (the whole file)
//! # The camera on usb-driver (docs/uvc.md, "The service")
//!
//! The USB side of `/dev/video0`: finding the camera in usb-driver's list ([`find`], the
//! same choice as the kernel's announcement, `uvc::pick`), claiming its VideoControl and
//! VideoStreaming interfaces while a file is open, the class requests (probe/commit,
//! controls), and the stream: isochronous IN transfers of usb-driver's device protocol
//! (`MSG_USBDEV_XFER`, this service's part 6 of the window) in the alternate setting the
//! committed payload size needs, or bulk IN transfers; [`pump`] reaps them and feeds each
//! packet to the frame assembler, which writes straight into the program's mapped buffers,
//! and queues them again.

use alloc::collections::VecDeque;
use alloc::string::String;
use alloc::vec::Vec;

use hydra_rt::protocol::*;
use hydra_rt::{println, sys, Message};

use crate::isoch::{self, XferReq};
use crate::uvc::{self, Alt, Camera, Probe};
use crate::v4l2::{self, Cam, Dev};

const ENODEV: i64 = -19;
const EIO: i64 = -5;
const EAGAIN: i64 = -11;
const ENOMEM: i64 = -12;

/// Isochronous transfers kept queued (usb-driver keeps up to `USBDEV_XFER_SLOTS`).
pub const DEPTH: usize = USBDEV_XFER_SLOTS;
/// Bulk transfers kept queued.
pub const BULK_DEPTH: usize = 4;

/// The camera found.
#[derive(Clone, Debug, Default)]
pub struct Found {
    pub handle: u32,
    pub vendor: u16,
    pub product: u16,
    pub speed: u8,
    pub cam: Camera,
    pub name: String,
    /// The kernel's name of the device (`1-2`).
    pub sysname: String,
}

pub struct State {
    win: *mut u8,
    pub dev: Option<Found>,
    claimed: bool,
    /// The alternate setting streaming now (iso), and the committed payload size.
    alt: Option<Alt>,
    payload: usize,
    /// Bulk: bytes of the current payload the queued transfers ask for so far.
    bulk_pos: usize,
    running: bool,
    /// Transfers in flight: tag, bytes asked, packets (0: bulk).
    inflight: VecDeque<(u32, usize, usize)>,
    next_tag: u32,
    /// The buffers' memory (one object for all of them).
    mem: *mut u8,
    mem_len: usize,
    mem_handle: u32,
    /// When a transfer last finished (ticks).
    progress: u64,
    /// Transfers done and failed since the stream started.
    done: u64,
    failed: u64,
    logged_fail: bool,
    /// Review 2: usb-driver's epoch when the camera was found (0: not known).
    epoch: u64,
}

// SAFETY: the pointers name mappings of this process; STATE's lock serializes their uses
unsafe impl Send for State {}

pub static STATE: crate::lock::YLock<State> = crate::lock::YLock::new(State {
    win: core::ptr::null_mut(),
    dev: None,
    claimed: false,
    alt: None,
    payload: 0,
    bulk_pos: 0,
    running: false,
    inflight: VecDeque::new(),
    next_tag: 1,
    mem: core::ptr::null_mut(),
    mem_len: 0,
    mem_handle: 0,
    progress: 0,
    done: 0,
    failed: 0,
    logged_fail: false,
    epoch: 0,
});

fn region_of(win: *mut u8) -> &'static mut [u8] {
    // SAFETY: the window is mapped for the process's life (USBDEV_WINDOW_PAGES); this
    // service's part of it is its own and used under STATE's lock
    unsafe { core::slice::from_raw_parts_mut(win.add(usbdev_region(ENDPOINT_LX_VIDEO)), USBDEV_REGION) }
}

impl State {
    fn region(&self) -> &'static mut [u8] {
        region_of(self.win)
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
        // (review 2: usb-driver gives a whole configuration now, up to its 64 KiB)
        Some(self.region()[..n.min(USBDEV_REGION)].to_vec())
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

    /// Review 2: usb-driver's epoch (`MSG_USBDEV_EVENTS` asked for no records), `None`
    /// when it does not answer.
    fn driver_epoch(&self) -> Option<u64> {
        self.call(MSG_USBDEV_EVENTS, [0, 0, 0, 0]).ok().map(|a| a[2])
    }

    /// Looks for the camera in usb-driver's list (the lowest handle with a usable camera).
    fn find(&mut self) -> Option<Found> {
        if !self.attach() {
            return None;
        }
        self.epoch = self.driver_epoch().unwrap_or(0);
        let n = self.call(MSG_USBDEV_LIST, [0, (USBDEV_REGION / USBDEV_RECORD) as u64, 0, 0]).ok()?[0] as usize;
        let recs: Vec<[u8; USBDEV_RECORD]> = {
            let w = self.region();
            (0..n.min(USBDEV_REGION / USBDEV_RECORD)).map(|i| w[i * USBDEV_RECORD..(i + 1) * USBDEV_RECORD].try_into().unwrap_or([0; USBDEV_RECORD])).collect()
        };
        let mut cands: Vec<(u32, Camera)> = Vec::new();
        let mut more: Vec<[u8; USBDEV_RECORD]> = Vec::new();
        for e in recs {
            let handle = u32::from_le_bytes([e[0], e[1], e[2], e[3]]);
            if e[15] & USBDEV_F_INTERNAL != 0 || handle == 0 {
                continue;
            }
            let Some(conf) = self.descriptor(handle, 2, 0) else { continue };
            if let Some(c) = uvc::parse(&conf) {
                cands.push((handle, c));
                more.push(e);
            }
        }
        let i = uvc::pick(&cands)?;
        let (handle, cam) = cands.swap_remove(i);
        let e = more.swap_remove(i);
        let dd = self.descriptor(handle, 1, 0).unwrap_or_default();
        let (vendor, product) = (u16::from_le_bytes([e[4], e[5]]), u16::from_le_bytes([e[6], e[7]]));
        let mut name = if dd.len() >= 18 { self.string(handle, dd[15]) } else { String::new() };
        if name.is_empty() {
            name = self.string(handle, cam.iface_string);
        }
        let (root, tier, route) = (e[12], e[13], u32::from_le_bytes([e[16], e[17], e[18], e[19]]));
        let mut path = alloc::format!("{}", root.max(1));
        for t in 0..tier.min(5) {
            path.push_str(&alloc::format!(".{}", (route >> (4 * t as u32)) & 0xF));
        }
        let f = Found { handle, vendor, product, speed: e[11], name: uvc::card_name(&name, vendor, product), sysname: alloc::format!("1-{}", path), cam };
        println!(
            "[video-server] camera {:04x}:{:04x} {} ({} speed, UVC {:x}.{:02x}): control interface {}, streaming interface {}, {} formats, {}",
            f.vendor,
            f.product,
            f.name,
            match f.speed {
                3 => "high",
                4.. => "super",
                2 => "low",
                _ => "full",
            },
            f.cam.bcd_uvc >> 8,
            f.cam.bcd_uvc & 0xFF,
            f.cam.vc_iface,
            f.cam.vs_iface,
            f.cam.formats.len(),
            if f.cam.is_bulk() { String::from("bulk") } else { alloc::format!("{} isochronous alternates up to {} bytes", f.cam.alts.len(), f.cam.alts.last().map_or(0, |a| a.bytes)) }
        );
        Some(f)
    }

    /// Whether usb-driver still has the camera (`false` only when it says it has not, or
    /// when it is another instance: review 2, a restarted usb-driver's handles are new and
    /// the old transfers never finish).
    fn present(&self) -> bool {
        let Some(d) = self.dev.as_ref() else { return false };
        let now = self.driver_epoch();
        let ids = self.call(MSG_USBDEV_DESCRIPTOR, [d.handle as u64, 1 << 8, 0, 0]).map(|a| {
            let w = self.region();
            let n = (a[0] as usize).min(w.len());
            (n >= 12).then(|| (u16::from_le_bytes([w[8], w[9]]), u16::from_le_bytes([w[10], w[11]])))
        });
        uvc::still_there(self.epoch, now, ids, (d.vendor, d.product))
    }

    fn claim(&mut self) -> Result<(), i64> {
        if self.claimed {
            return Ok(());
        }
        let Some(d) = self.dev.clone() else { return Err(ENODEV) };
        let cfg = d.cam.config as u64;
        self.call(MSG_USBDEV_CLAIM, [d.handle as u64, cfg, d.cam.vc_iface as u64, 0]).inspect_err(|e| println!("[video-server] control interface {} not claimed: {}", d.cam.vc_iface, e))?;
        if let Err(e) = self.call(MSG_USBDEV_CLAIM, [d.handle as u64, cfg, d.cam.vs_iface as u64, 0]) {
            println!("[video-server] streaming interface {} not claimed: {}", d.cam.vs_iface, e);
            let _ = self.call(MSG_USBDEV_RELEASE, [d.handle as u64, d.cam.vc_iface as u64, 0, 0]);
            return Err(e);
        }
        self.claimed = true;
        Ok(())
    }

    fn release(&mut self) {
        if !self.claimed {
            return;
        }
        self.claimed = false;
        if let Some(d) = self.dev.as_ref() {
            let _ = self.call(MSG_USBDEV_RELEASE, [d.handle as u64, d.cam.vs_iface as u64, 0, 0]);
            let _ = self.call(MSG_USBDEV_RELEASE, [d.handle as u64, d.cam.vc_iface as u64, 0, 0]);
        }
    }

    fn lost(&mut self) {
        if self.dev.is_some() {
            println!("[video-server] the camera is gone");
        }
        self.running = false;
        self.inflight.clear();
        self.claimed = false;
        self.alt = None;
        self.dev = None;
        LOST.fetch_add(1, core::sync::atomic::Ordering::AcqRel);
    }

    /// Cancels the transfers in flight and takes them back.
    fn cancel_all(&mut self) {
        self.running = false;
        let Some(h) = self.dev.as_ref().map(|d| d.handle) else {
            self.inflight.clear();
            return;
        };
        let tags: Vec<u32> = self.inflight.iter().map(|t| t.0).collect();
        for t in tags {
            let _ = self.call(MSG_USBDEV_CANCEL, [h as u64, t as u64, 0, 0]);
        }
        let _ = self.reap_into(None);
        self.inflight.clear();
    }

    /// Packets of one isochronous transfer of `alt`: at most 32, at most 32 KiB, and two
    /// reaped records fit this service's part of the window.
    fn iso_packets(alt: &Alt) -> usize {
        let b = alt.bytes.max(1) as usize;
        let by_size = (USBDEV_XFER_MAX / b).min((USBDEV_REGION / 2 - 512) / b);
        by_size.clamp(1, USBDEV_ISO_PACKETS)
    }

    /// Queues transfers until [`DEPTH`] are in flight.
    fn refill(&mut self) {
        let Some(d) = self.dev.clone() else { return };
        while self.running {
            let (req, asked, packets) = if let Some(alt) = self.alt {
                if self.inflight.len() >= DEPTH {
                    return;
                }
                let n = Self::iso_packets(&alt);
                let w = self.region();
                for k in 0..n {
                    w[k * 4..k * 4 + 4].copy_from_slice(&alt.bytes.to_le_bytes());
                }
                let len = n * alt.bytes as usize;
                (XferReq { handle: d.handle, ep: alt.ep, kind: 1, flags: 0, tag: self.next_tag, len, off: 0, packets: n }, len, n)
            } else if let Some((ep, _)) = d.cam.bulk {
                if self.inflight.len() >= BULK_DEPTH {
                    return;
                }
                // (review 1 F6: a payload longer than one transfer is asked in parts that
                // end where it ends, so a transfer never runs into the next payload)
                let pl = self.payload.max(512);
                let len = (pl - self.bulk_pos % pl).min(USBDEV_XFER_MAX);
                (XferReq { handle: d.handle, ep, kind: 2, flags: 0, tag: self.next_tag, len, off: 0, packets: 0 }, len, 0)
            } else {
                return;
            };
            match self.call(MSG_USBDEV_XFER, isoch::xfer_args(&req)) {
                Ok(_) => {
                    // (review 2: the payload position moves only for a transfer taken)
                    if packets == 0 {
                        let pl = self.payload.max(512);
                        self.bulk_pos = (self.bulk_pos + asked) % pl;
                    }
                    self.inflight.push_back((req.tag, asked, packets));
                    self.next_tag = self.next_tag.wrapping_add(1).max(1);
                }
                Err(EAGAIN) => return,
                Err(e) => {
                    println!("[video-server] the camera took no transfer: {} (stopped)", e);
                    self.running = false;
                    if e == ENODEV {
                        self.lost();
                    }
                    return;
                }
            }
        }
    }

    /// Reaps finished transfers, feeding their data to `dev` (none: dropped).
    fn reap_into(&mut self, mut dev: Option<&mut Dev>) -> Result<(), i64> {
        for _ in 0..16 {
            let a = self.call(MSG_USBDEV_REAP, [0, USBDEV_REGION as u64, 0, 0])?;
            let recs = isoch::parse_reaped(self.region(), a[0] as usize);
            let now = crate::now_ns();
            for r in recs {
                let Some(i) = self.inflight.iter().position(|t| t.0 == r.tag) else { continue };
                let Some((_, asked, packets)) = self.inflight.remove(i) else { continue };
                self.progress = sys::uptime_ticks();
                self.done += 1;
                if r.status == ENODEV as i32 || r.packets.iter().any(|p| p.1 == ENODEV as i32) {
                    self.lost();
                    return Err(ENODEV);
                }
                let bad = r.packets.iter().filter(|p| p.1 != 0 && p.1 != isoch::ECONNRESET).count();
                if bad > 0 || (r.status != 0 && r.status != isoch::ECONNRESET) {
                    self.failed += 1;
                    if !self.logged_fail {
                        self.logged_fail = true;
                        println!("[video-server] a transfer failed: status {}, {} of {} packets", r.status, bad, r.packets.len());
                    }
                }
                let Some(dev) = dev.as_deref_mut() else { continue };
                if self.mem.is_null() {
                    continue;
                }
                // SAFETY: the buffers' memory is mapped read-write for as long as STATE
                // holds it (replaced only under STATE's lock, which is held here)
                let mem = unsafe { core::slice::from_raw_parts_mut(self.mem, self.mem_len) };
                if packets > 0 {
                    let each = asked / packets;
                    for (k, (len, st)) in r.packets.iter().enumerate() {
                        let at = k * each;
                        // (a packet with an error: its frame is bad, review 1 F4: a cut MJPEG
                        // frame must not reach the program as good)
                        if *st != 0 && *st != isoch::ECONNRESET {
                            dev.damaged();
                            continue;
                        }
                        if *len == 0 || at + *len as usize > r.data.len() {
                            continue;
                        }
                        dev.packet(&r.data[at..at + *len as usize], mem, now);
                    }
                } else if r.status == 0 {
                    let n = (r.actual as usize).min(r.data.len());
                    if n < asked {
                        // (a short transfer ends the payload: the next queued sizes count
                        // from a payload's start again)
                        self.bulk_pos = 0;
                    }
                    dev.bulk(&r.data[..n], asked, self.payload, mem, now);
                } else if r.status != isoch::ECONNRESET {
                    // a failed bulk transfer: its payload and frame are bad (review 1 F5);
                    // a stalled endpoint is cleared by usb-driver at the reap
                    dev.bulk_abort();
                    self.bulk_pos = 0;
                }
            }
            if a[2] == 0 {
                break;
            }
        }
        Ok(())
    }
}

/// A failed class request as the program sees it (`ENODEV` stays: the camera went).
fn io_err(e: i64) -> i64 {
    if e == ENODEV {
        ENODEV
    } else {
        EIO
    }
}

/// How many times a camera went (a device made before the last loss is told on the
/// stream thread's next step).
static LOST: core::sync::atomic::AtomicU32 = core::sync::atomic::AtomicU32::new(0);

/// The camera, looked for again if there is none.
pub fn device() -> Option<Found> {
    let mut s = STATE.lock();
    if s.dev.is_none() {
        s.dev = s.find();
    }
    s.dev.clone()
}

/// Claims the camera's interfaces (the first open).
pub fn opened() -> Result<(), i64> {
    STATE.lock().claim()
}

/// The last file closed: the interfaces go back (libusb programs may have the camera).
pub fn closed() {
    let mut s = STATE.lock();
    s.cancel_all();
    s.release();
}

/// A device came or went (`NOTIFY_USB_PLUG`): the camera is looked at.
pub fn plug() {
    let mut s = STATE.lock();
    if s.dev.is_some() && !s.present() {
        s.lost();
    }
}

/// How many times a camera went so far.
pub fn lost_count() -> u32 {
    LOST.load(core::sync::atomic::Ordering::Acquire)
}

/// The buffers' memory handle (for `mmap` answers).
pub fn mem_handle() -> u32 {
    STATE.lock().mem_handle
}

/// The stream's step: reaps, feeds `dev`, queues again; a stream whose transfers stopped
/// finishing for 200 ms asks whether the camera is still there. A stream that ended
/// without the camera going (usb-driver took no transfer) makes `dev` failed (review 1 F8:
/// waiting `DQBUF`s get `EIO`, poll says `POLLERR`).
pub fn pump(dev: &mut Dev) {
    let mut s = STATE.lock();
    if !s.running {
        if dev.streaming && s.dev.is_some() && s.payload != 0 {
            dev.failed = true;
        }
        return;
    }
    if let Err(ENODEV) = s.reap_into(Some(dev)) {
        return;
    }
    if s.running && !s.inflight.is_empty() && sys::uptime_ticks() > s.progress + 20 {
        s.progress = sys::uptime_ticks();
        if !s.present() {
            s.lost();
            return;
        }
    }
    s.refill();
    if !s.running && s.dev.is_some() {
        dev.failed = true;
    }
}

/// Whether a stream runs (the thread's pace).
pub fn running() -> bool {
    STATE.lock().running
}

/// The [`Cam`] of the V4L2 layer on usb-driver (used under the device's lock; takes
/// STATE's: the order is always the device's, then STATE's).
pub struct UsbCam;

impl Cam for UsbCam {
    fn probe(&mut self, ask: &Probe) -> Result<Probe, i64> {
        let mut s = STATE.lock();
        s.claim()?;
        let Some(d) = s.dev.clone() else { return Err(ENODEV) };
        let len = d.cam.probe_len();
        let vs = d.cam.vs_iface;
        // (a refused request, a stall: EIO, as Linux)
        s.control(d.handle, uvc::vs_setup(uvc::SET_CUR, uvc::VS_PROBE_CONTROL, vs, len), &ask.encode(len)).map_err(io_err)?;
        let b = s.control(d.handle, uvc::vs_setup(uvc::GET_CUR, uvc::VS_PROBE_CONTROL, vs, len), &[]).map_err(io_err)?;
        Probe::decode(&b).ok_or(EIO)
    }

    fn start(&mut self, p: &Probe) -> Result<(), i64> {
        let mut s = STATE.lock();
        s.claim()?;
        let Some(d) = s.dev.clone() else { return Err(ENODEV) };
        let len = d.cam.probe_len();
        s.control(d.handle, uvc::vs_setup(uvc::SET_CUR, uvc::VS_COMMIT_CONTROL, d.cam.vs_iface, len), &p.encode(len)).map_err(io_err)?;
        s.payload = p.max_payload as usize;
        s.alt = None;
        if !d.cam.alts.is_empty() {
            // the smallest alternate that holds the payload; a refused one (no bandwidth on
            // the bus) tries the next larger. (Only alternates whose packet fits half of
            // one transfer: a SuperSpeed alternate of 48 KiB an interval would not fit
            // usb-driver's 32 KiB transfers.)
            let alts: Vec<Alt> = d.cam.alts.iter().copied().filter(|a| a.bytes as usize <= USBDEV_XFER_MAX / 2).collect();
            // (review 2: usb-driver gives the old claim up before it tries a new one, so all
            // refused leaves the streaming interface unclaimed: claim_alt claims alternate
            // 0 again; if even that fails, the control interface goes too and the next
            // request claims both afresh)
            let (h, cfg, vs) = (d.handle as u64, d.cam.config as u64, d.cam.vs_iface as u64);
            let got = uvc::claim_alt(&alts, p.max_payload, |alt| {
                s.call(MSG_USBDEV_CLAIM, [h, cfg, vs | (alt as u64) << 8, 0]).map(|_| ()).inspect_err(|e| {
                    if alt != 0 {
                        println!("[video-server] alternate {} refused: {}", alt, e)
                    }
                })
            });
            match got {
                Ok(alt) => s.alt = Some(alt),
                Err((ENODEV, _)) => {
                    s.lost();
                    return Err(ENODEV);
                }
                Err((e, held)) => {
                    if !held {
                        println!("[video-server] streaming interface {} lost its claim: the interfaces are claimed again at the next request", d.cam.vs_iface);
                        s.release();
                    }
                    return Err(e);
                }
            }
            if p.max_payload > s.alt.map_or(0, |a| a.bytes) {
                println!("[video-server] the camera wants {} bytes a packet, the largest alternate takes {}", p.max_payload, s.alt.map_or(0, |a| a.bytes));
            }
        }
        println!(
            "[video-server] stream: format {} frame {} interval {} (max frame {} bytes, payload {}), {}",
            p.format,
            p.frame,
            p.interval,
            p.max_frame,
            p.max_payload,
            match s.alt {
                Some(a) => alloc::format!("alternate {} endpoint {:#04x} ({} bytes)", a.alt, a.ep, a.bytes),
                None => String::from("bulk"),
            }
        );
        s.inflight.clear();
        s.bulk_pos = 0;
        s.done = 0;
        s.failed = 0;
        s.logged_fail = false;
        s.progress = sys::uptime_ticks();
        s.running = true;
        s.refill();
        if !s.running {
            return Err(EIO);
        }
        Ok(())
    }

    fn stop(&mut self) {
        let mut s = STATE.lock();
        let (done, failed) = (s.done, s.failed);
        s.cancel_all();
        if done > 0 {
            println!("[video-server] stream stopped: {} transfers, {} with errors", done, failed);
        }
        // back to alternate 0 (no bandwidth held); a bulk camera is told by a cleared
        // endpoint halt (UVC 1.5, 2.4.3.2.2: CLEAR_FEATURE(ENDPOINT_HALT) stops it)
        let iso = s.alt.take().is_some();
        if let Some(d) = s.dev.clone() {
            if iso {
                let _ = s.call(MSG_USBDEV_CLAIM, [d.handle as u64, d.cam.config as u64, d.cam.vs_iface as u64, 0]);
            } else if let Some((ep, _)) = d.cam.bulk.filter(|_| done > 0 || s.payload != 0) {
                let _ = s.call(MSG_USBDEV_CLEAR_HALT, [d.handle as u64, ep as u64, 0, 0]);
            }
        }
        s.payload = 0;
    }

    fn ctrl_get(&mut self, unit: u8, cs: u8, req: u8, len: usize) -> Result<Vec<u8>, i64> {
        let mut s = STATE.lock();
        s.claim()?;
        let Some(d) = s.dev.clone() else { return Err(ENODEV) };
        let b = s.control(d.handle, uvc::vc_setup(req, cs, unit, d.cam.vc_iface, len), &[])?;
        if b.len() < len {
            return Err(EIO);
        }
        Ok(b)
    }

    fn ctrl_set(&mut self, unit: u8, cs: u8, data: &[u8]) -> Result<(), i64> {
        let mut s = STATE.lock();
        s.claim()?;
        let Some(d) = s.dev.clone() else { return Err(ENODEV) };
        s.control(d.handle, uvc::vc_setup(uvc::SET_CUR, cs, unit, d.cam.vc_iface, data.len()), data).map(|_| ())
    }

    fn alloc(&mut self, bytes: usize) -> Result<(), i64> {
        let mut s = STATE.lock();
        if !s.mem.is_null() {
            let _ = hydra_rt::mem::unmap(s.mem, s.mem_len as u64);
            drop(hydra_rt::mem::MemObj::from_raw(s.mem_handle));
            s.mem = core::ptr::null_mut();
            s.mem_len = 0;
            s.mem_handle = 0;
        }
        if bytes == 0 {
            return Ok(());
        }
        let o = hydra_rt::mem::MemObj::anon(bytes as u64).map_err(|_| ENOMEM)?;
        let p = o.map(0, bytes as u64, hydra_rt::mem::PROT_RW).map_err(|_| ENOMEM)?;
        s.mem = p;
        s.mem_len = bytes;
        s.mem_handle = o.into_raw();
        Ok(())
    }

    fn now_ns(&self) -> u64 {
        crate::now_ns()
    }
}

/// The V4L2 device of camera `f`.
pub fn new_dev(f: &Found) -> Dev {
    v4l2::Dev::new(f.cam.clone(), f.name.clone(), alloc::format!("usb-hydra-{}", f.sysname))
}
// w30-u end
