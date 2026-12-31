// w30-u begin (the whole file)
//! # Hydra's video service (video-server, wave 30, group 30-U)
//!
//! USB webcams (the USB Video Class) as Linux's `/dev/video0` (V4L2, character major 81):
//! what `v4l2-ctl`, ffmpeg, PipeWire's V4L2 source (Kamoso, the desktop portal), and
//! Firefox open. A Linux service on the service runtime (`hydra_rt::svcrt`), endpoint
//! [`ENDPOINT_LX_VIDEO`], service id `LXS_VIDEO`; the kernel sends it the `open` of every
//! device of major 81 and every call on the objects it made (docs/uvc.md).
//!
//! - [`uvc`]: the camera's descriptors, probe/commit, the payload headers, the frame
//!   assembly (pure, host-tested in `tests/host-w30-u`; the kernel includes it for the
//!   device's sysfs files and udev records);
//! - [`v4l2`]: the ioctls, the formats, the buffer queue and the controls (pure,
//!   host-tested);
//! - [`usbcam`]: the camera on usb-driver's device protocol (claims, class requests, the
//!   isochronous or bulk stream);
//! - this file: the service, the files, `mmap` of the buffers (one memory object of this
//!   service; a program's `mmap` at a buffer's offset maps its pages), readiness, the
//!   blocking `DQBUF`, and the stream thread.
//!
//! **A restart of this service** (FailObjects): open files fail with `ENODEV`; programs
//! open the device again.

#![no_std]
#![no_main]

extern crate alloc;

mod intr;
mod lock;
#[allow(dead_code)]
#[path = "../../usb-driver/src/isoch.rs"]
mod isoch;
#[allow(dead_code)]
mod uvc;
mod usbcam;
#[allow(dead_code)]
mod v4l2;

use alloc::collections::{BTreeSet, VecDeque};
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, Ordering};

use hydra_rt::protocol::*;
use hydra_rt::svcrt::{self, objs, Answer, Cx, Event};
use hydra_rt::{println, sys, Message};

use lock::YLock;
use v4l2::Dev;

hydra_rt::entry!(main);

const ERESTARTSYS: i64 = -512;
const EBADF: i64 = -9;
const EFAULT: i64 = -14;
const EAGAIN: i64 = -11;
const ENODEV: i64 = -19;
const ENXIO: i64 = -6;
const EINVAL: i64 = -22;
const ENOTTY: i64 = -25;
const ENOSYS: i64 = -38;

/// The video4linux character major.
const MAJOR: u64 = 81;
/// The largest ioctl record copied (V4L2's are at most 232 bytes).
const ARG_MAX: usize = 1024;

fn makedev(major: u64, minor: u64) -> u64 {
    (major & 0xFFF) << 8 | (minor & 0xFF) | (minor & !0xFF) << 12
}

/// The kernel's monotonic clock (ns).
pub fn now_ns() -> u64 {
    let v = sys::lx_timer(LX_TIMER_NOW, 0, 0);
    if v < 0 {
        sys::uptime_ticks() * 10_000_000
    } else {
        v as u64
    }
}

/// The device (made at the first open; another camera makes it again).
static DEV: YLock<Option<Dev>> = YLock::new(None);
/// The handle of the camera `DEV` is of, and the losses counted when it was made.
static DEV_HANDLE: core::sync::atomic::AtomicU32 = core::sync::atomic::AtomicU32::new(0);
static DEV_LOST: core::sync::atomic::AtomicU32 = core::sync::atomic::AtomicU32::new(0);
/// The open files (their object slots).
static OPEN: YLock<BTreeSet<u32>> = YLock::new(BTreeSet::new());
/// Blocking `DQBUF` calls: request id, file slot, the record's address, the record.
static WAITERS: YLock<Vec<(u64, u32, u64, Vec<u8>)>> = YLock::new(Vec::new());
static RECENT_INTR: spin::Mutex<VecDeque<u64>> = spin::Mutex::new(VecDeque::new());
/// A USB device came or went since the thread last looked.
static PLUG: AtomicBool = AtomicBool::new(false);

fn main(args: &[&str]) {
    if sys::lx_svc(LX_SVC_WHOAMI, 0, 0, 0).is_err() {
        println!("[video-server] no service id names endpoint {:#x}: not started", ENDPOINT_LX_VIDEO);
        sys::exit(0);
    }
    let cfg = svcrt::Config { name: "video-server", endpoint: ENDPOINT_LX_VIDEO, workers: svcrt::workers_arg(args, 3), subscribe: None };
    let mut svc = match svcrt::start(&cfg, serve) {
        Ok(s) => s,
        Err(e) => {
            println!("[video-server] cannot start: {}", e);
            sys::exit_group(1);
        }
    };
    svcrt::notes::init(svc.window().as_mut_ptr(), on_note);
    objs::init(svc.area, ENDPOINT_LX_VIDEO);
    // (a new instance: the last one's objects are not adopted, the kernel fails them)
    start_thread();
    if let Err(e) = svc.online() {
        println!("[video-server] cannot go online: {}", e);
        sys::exit_group(1);
    }
    if let Err(e) = sys::lx_svc(LX_SVC_CLAIM_MAJOR, MAJOR, 0, 0) {
        println!("[video-server] cannot claim major {}: {}", MAJOR, e);
    }
    println!("[video-server] online: USB cameras as /dev/video0 (V4L2)");
    loop {
        match svc.recv(100) {
            Event::Request(id, _) => svc.reply(id, &Message::new(MSG_LX_REPLY as u64, [ENOSYS as u64, 0, 0, 0])),
            Event::Notify(bits) => {
                if bits & NOTIFY_USB_PLUG != 0 {
                    PLUG.store(true, Ordering::Release);
                }
                // (review 1 F1: the stream thread's sleep is a 10 ms tick; a transfer that
                // finished is reaped and the queue refilled at once, unless the device is
                // busy: its holder or the thread pumps soon)
                if bits & NOTIFY_USB_XFER != 0 {
                    if let Some(mut d) = DEV.try_lock() {
                        if let Some(dev) = d.as_mut() {
                            if dev.streaming {
                                usbcam::pump(dev);
                                update_ready(dev);
                            }
                        }
                    }
                    run_waiters_try();
                }
            }
            Event::Idle => {}
        }
        svcrt::notes::drain_all();
        objs::flush();
    }
}

fn on_note(kind: u64, a: u64, b: u64, _c: u64) {
    match kind {
        LX_NOTE_CLOSE if b == LX_OBJ_KIND_V4L2 as u64 => closed(a as u32),
        LX_NOTE_INTERRUPT => interrupted(a),
        _ => {}
    }
}

/// The last descriptor of file `slot` went.
fn closed(slot: u32) {
    let last = {
        let mut o = OPEN.lock();
        if !o.remove(&slot) {
            return;
        }
        o.is_empty()
    };
    {
        let mut d = DEV.lock();
        if let Some(dev) = d.as_mut() {
            dev.closed(slot, &mut usbcam::UsbCam);
        }
        if last {
            usbcam::closed();
        }
    }
    objs::set(slot, 0, 0);
    objs::free(slot);
}

// ------------------------------------------------------------------------------------
// The stream thread
// ------------------------------------------------------------------------------------

/// The stream's thread: plug events, the transfers, readiness, the waiting `DQBUF`s;
/// every 1 ms while streaming, else 10 ms.
extern "C" fn stream_thread(_: u64) -> ! {
    loop {
        if PLUG.swap(false, Ordering::AcqRel) {
            usbcam::plug();
        }
        {
            let mut d = DEV.lock();
            if let Some(dev) = d.as_mut() {
                if usbcam::lost_count() != DEV_LOST.load(Ordering::Acquire) && !dev.gone {
                    dev.disconnect();
                }
                if dev.streaming {
                    usbcam::pump(dev);
                }
                update_ready(dev);
            }
        }
        run_waiters();
        objs::flush();
        sys::sleep_ms(if usbcam::running() { 1 } else { 10 });
    }
}

fn start_thread() {
    const STACK: usize = 256 * 1024;
    let Ok(stack) = sys::map_anon(STACK) else {
        println!("[video-server] no stack for the stream thread");
        return;
    };
    // SAFETY: a fresh stack of its own, 16-byte aligned minus a return address
    if let Err(e) = unsafe { sys::thread_create(stream_thread, stack + STACK as u64 - 8, 0) } {
        println!("[video-server] the stream thread not started: {}", e);
    }
}

/// Every open file's readiness.
fn update_ready(dev: &Dev) {
    let bits = dev.poll_bits();
    for &slot in OPEN.lock().iter() {
        if objs::ready(slot) != bits {
            objs::set(slot, bits, 0);
        }
    }
}

/// Steps the waiting `DQBUF`s: answered once a buffer is done, or the stream ends.
fn run_waiters() {
    let list: Vec<(u64, u32, u64, Vec<u8>)> = core::mem::take(&mut *WAITERS.lock());
    if list.is_empty() {
        return;
    }
    let mut d = DEV.lock();
    for (id, slot, arg, mut rec) in list {
        let r = match d.as_mut() {
            Some(dev) => dev.ioctl(slot, v4l2::VIDIOC_DQBUF, &mut rec, &mut usbcam::UsbCam),
            None => Err(ENODEV),
        };
        match r {
            Err(EAGAIN) => {
                let mut ws = WAITERS.lock();
                if intr::take(&mut RECENT_INTR.lock(), id) {
                    let _ = sys::lx_complete(id, ERESTARTSYS);
                } else {
                    ws.push((id, slot, arg, rec));
                }
            }
            Ok(v) => {
                if sys::lx_write(id, arg, &rec).is_err() {
                    let _ = sys::lx_complete(id, EFAULT);
                } else {
                    let _ = sys::lx_complete(id, v);
                }
            }
            Err(e) => {
                let _ = sys::lx_complete(id, e);
            }
        }
    }
    if let Some(dev) = d.as_ref() {
        update_ready(dev);
    }
}

/// [`run_waiters`] from the main thread: only when the device is free.
fn run_waiters_try() {
    if WAITERS.lock().is_empty() {
        return;
    }
    if DEV.try_lock().is_some() {
        run_waiters();
    }
}

/// A signal for a waiting call: it ends with `ERESTARTSYS`.
fn interrupted(id: u64) {
    let found = {
        let mut ws = WAITERS.lock();
        match ws.iter().position(|w| w.0 == id) {
            Some(i) => {
                ws.remove(i);
                true
            }
            None => {
                intr::note(&mut RECENT_INTR.lock(), id);
                false
            }
        }
    };
    if found {
        let _ = sys::lx_complete(id, ERESTARTSYS);
    }
}

// ------------------------------------------------------------------------------------
// Calls
// ------------------------------------------------------------------------------------

fn serve(c: &LxCall, page: *mut u8) -> Answer {
    svcrt::notes::drain_to(c.note_seq);
    let cx = Cx::from_call(c, page);
    let r = match c.nr {
        LX_KCALL_DEVOPEN => (open(&cx, c.dev, c.args[1]), 0),
        16 if c.obj != LX_OBJ_NONE => ioctl(&cx),
        // (no read/write I/O: uvcvideo has none either, V4L2_CAP_READWRITE is not set)
        0 | 1 if c.obj != LX_OBJ_NONE => (EINVAL, 0),
        9 if c.obj != LX_OBJ_NONE => (mmap(&cx), 0),
        _ => (ENOSYS, 0),
    };
    objs::flush();
    r
}

/// `open` of `/dev/video0`.
fn open(cx: &Cx, rdev: u64, flags: u64) -> i64 {
    let minor = (rdev & 0xFF) | (rdev >> 12) & !0xFF;
    if minor != 0 {
        return ENXIO;
    }
    let Some(f) = usbcam::device() else { return ENODEV };
    {
        let mut d = DEV.lock();
        // a new device for another camera (or the first open), only while no file has it
        let stale = d.as_ref().is_none_or(|x| x.gone) || DEV_HANDLE.load(Ordering::Acquire) != f.handle;
        // (a loss after `device()` found the camera: the next open sees it)
        let lost = usbcam::lost_count();
        if stale && OPEN.lock().is_empty() {
            DEV_LOST.store(lost, Ordering::Release);
            *d = Some(usbcam::new_dev(&f));
            DEV_HANDLE.store(f.handle, Ordering::Release);
        } else if stale {
            return ENODEV;
        }
        if OPEN.lock().is_empty() {
            if let Err(e) = usbcam::opened() {
                return e;
            }
        }
    }
    let slot = match objs::alloc() {
        Ok(s) => s,
        Err(e) => {
            if OPEN.lock().is_empty() {
                usbcam::closed();
            }
            return e;
        }
    };
    let ready = DEV.lock().as_ref().map_or(0, |d| d.poll_bits());
    objs::set(slot, ready, 0);
    OPEN.lock().insert(slot);
    match objs::install_keyed(cx, slot, LX_OBJ_KIND_V4L2, flags as u32 & 0o2004000, 0o020660, b"/dev/video0", 0, makedev(MAJOR, 0)) {
        Ok(fd) => fd,
        Err(e) => {
            let last = {
                let mut o = OPEN.lock();
                o.remove(&slot);
                o.is_empty()
            };
            if last {
                usbcam::closed();
            }
            objs::set(slot, 0, 0);
            objs::free(slot);
            e
        }
    }
}

/// `ioctl`: the record in, the V4L2 layer, the record out.
fn ioctl(cx: &Cx) -> Answer {
    let slot = cx.c.obj as u32;
    if !OPEN.lock().contains(&slot) {
        return (EBADF, 0);
    }
    let (cmd, arg) = (cx.args[1] as u32, cx.args[2]);
    if (cmd >> 8) & 0xFF != b'V' as u32 {
        return (ENOTTY, 0);
    }
    let size = ((cmd >> 16) & 0x3FFF) as usize;
    let dir = cmd >> 30;
    if size > ARG_MAX {
        return (ENOTTY, 0);
    }
    let mut rec = if dir & 1 != 0 {
        match cx.copy_in(arg, size) {
            Ok(b) => b,
            Err(e) => return (e, 0),
        }
    } else {
        alloc::vec![0u8; size]
    };
    if matches!(cmd, v4l2::VIDIOC_G_EXT_CTRLS | v4l2::VIDIOC_S_EXT_CTRLS | v4l2::VIDIOC_TRY_EXT_CTRLS) {
        return (ext_ctrls(cx, cmd, arg, &mut rec), 0);
    }
    let r = {
        let mut d = DEV.lock();
        let Some(dev) = d.as_mut() else { return (ENODEV, 0) };
        let r = dev.ioctl(slot, cmd, &mut rec, &mut usbcam::UsbCam);
        update_ready(dev);
        r
    };
    match r {
        Err(EAGAIN) if cmd == v4l2::VIDIOC_DQBUF && !cx.nonblock() => {
            let mut ws = WAITERS.lock();
            if intr::take(&mut RECENT_INTR.lock(), cx.id) {
                return (ERESTARTSYS, 0);
            }
            ws.push((cx.id, slot, arg, rec));
            (0, LX_REPLY_PENDING)
        }
        Err(e) => (e, 0),
        Ok(v) => {
            if dir & 2 != 0 {
                if let Err(e) = cx.copy_out(arg, &rec) {
                    return (e, 0);
                }
            }
            (v, 0)
        }
    }
}

/// `G/S/TRY_EXT_CTRLS` (review 1 F3: `v4l2-ctl --get-ctrl/--set-ctrl` use them): the
/// record, then its array of controls at the record's pointer.
fn ext_ctrls(cx: &Cx, cmd: u32, arg: u64, rec: &mut [u8]) -> i64 {
    let count = u32::from_le_bytes([rec[4], rec[5], rec[6], rec[7]]) as usize;
    let ptr = u64::from_le_bytes(rec[24..32].try_into().unwrap_or([0; 8]));
    if count == 0 {
        return 0;
    }
    if count > 64 {
        return -7; // E2BIG
    }
    let mut arr = match cx.copy_in(ptr, count * v4l2::EXT_CTRL_LEN) {
        Ok(b) => b,
        Err(e) => return e,
    };
    let r = {
        let mut d = DEV.lock();
        let Some(dev) = d.as_mut() else { return ENODEV };
        if dev.gone {
            return ENODEV;
        }
        dev.ext_ctrls(cmd, &mut arr, &mut usbcam::UsbCam)
    };
    let (res, idx) = match r {
        Ok(()) => (0, count as u32),
        Err((e, i)) => (e, i),
    };
    rec[8..12].copy_from_slice(&idx.to_le_bytes());
    if let Err(e) = cx.copy_out(arg, rec) {
        return e;
    }
    if res == 0 && cmd == v4l2::VIDIOC_G_EXT_CTRLS {
        if let Err(e) = cx.copy_out(ptr, &arr) {
            return e;
        }
    }
    res
}

/// `mmap` of a buffer: its pages of the buffers' memory object (the offset `QUERYBUF`
/// gave).
fn mmap(cx: &Cx) -> i64 {
    let (len, offset) = (cx.args[1] as usize, cx.args[5] as usize);
    let mut d = DEV.lock();
    let Some(dev) = d.as_mut() else { return ENODEV };
    if dev.gone {
        return ENODEV;
    }
    if let Err(e) = dev.map(offset, len) {
        return e;
    }
    let h = usbcam::mem_handle();
    if h == 0 {
        return EINVAL;
    }
    hydra_rt::mem::lx_mmap_answer(h, (offset / v4l2::PAGE) as u64, false)
}
// w30-u end
