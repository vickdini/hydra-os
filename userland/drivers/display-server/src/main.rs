//! # Hydra's display service (display-server, wave 8, Group D)
//!
//! `/dev/dri/card0` out of the kernel (`docs/display-input-design.md`, option B; decision
//! 28): a Linux service on the service runtime (`hydra_rt::svcrt`), service `LXS_DISPLAY`,
//! endpoint 0x23. The kernel routes `open` of character major 226 here (the major this
//! service claims) and every call on its descriptors: `ioctl`, `read` of events, `mmap` of
//! dumb buffers and DMA-BUFs.
//!
//! Two layers in one program:
//! - **the native core** (`native.rs`, and the screen here): the screen the kernel lends
//!   (`SYS_SCREEN`, `src/ipc/screen.rs`), the picture copy, the cursor, the emulated
//!   60 Hz vertical blank;
//! - **the Linux DRM layer** (`kms.rs`, moved from the kernel's `drm.rs`).
//!
//! Threads: the runtime's workers serve the calls; the **screen thread** waits in
//! `SCREEN_WAIT` for the kernel's state changes (Ctrl+Alt+F1/F2: repaint, hold completions
//! back) and the next vertical blank (flip completions); the main thread serves the
//! endpoint, the notifications (closes, interrupted reads) and prints a `[display]` line
//! once a minute while the desktop draws.
//!
//! **Crash policy** (FailObjects, decision 28): the kernel takes the screen back at once;
//! every descriptor of this service fails with `ENODEV` (kwin exits, the desktop session
//! ends); the supervisor restarts the service and SDDM comes back on the console's screen.
//! `lx.display=kernel` / `lx=kernel`: the first `SYS_SCREEN` answers `ENODEV` and the
//! service exits unregistered; the kernel's `drm.rs` serves as before.

#![no_std]
#![no_main]

extern crate alloc;

// wave13 GFG: FreeBSD callers (the ioctl command encoding)
mod fbsd;
// wave14 GV: the virtio-gpu driver as the screen's device
mod gpu;
mod kms;
mod latlog; // w17-d
mod native;
// wave14 GV: the virtio-gpu commands (the 3D ones are built here, run by the driver)
#[path = "../../virtio-gpu/src/cmd.rs"]
mod vcmd;

/// The kernel's protocol (one source: `src/ipc/protocol.rs`).
pub mod proto {
    pub use hydra_rt::protocol::*;
}

use alloc::boxed::Box;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicUsize, Ordering};

use hydra_rt::mem::{MemObj, PROT_RW};
use hydra_rt::protocol::*;
use hydra_rt::svcrt::{self, objs, Answer, Cx, Event};
use hydra_rt::{println, sys, Message};

use crate::kms::{BoMem, Env, Kms};

hydra_rt::entry!(main);

const EINTR: i64 = -4;
const EINVAL: i64 = -22;
const ENOTTY: i64 = -25;
const ENOSYS: i64 = -38;
const ENODEV: i64 = -19;
const ENXIO: i64 = -6;
const EBADF: i64 = -9;
const EAGAIN: i64 = -11;

/// Character major of DRM.
const DRM_MAJOR: u64 = 226;
/// `O_CLOEXEC | O_NONBLOCK`: the flags an installed descriptor takes from the caller.
const FD_FLAGS: u32 = 0o2004000;

/// The device (`None` until the screen is mapped).
static KMS: spin::Mutex<Option<Kms>> = spin::Mutex::new(None);
/// Per live object slot: its kind (`LX_OBJ_KIND_DRM` or `LX_OBJ_KIND_DMABUF`).
static KINDS: spin::Mutex<alloc::collections::BTreeMap<u32, u32>> = spin::Mutex::new(alloc::collections::BTreeMap::new());
/// Blocking reads of DRM files waiting for an event: (request id, slot, buffer, length).
static READS: spin::Mutex<Vec<(u64, u32, u64, usize)>> = spin::Mutex::new(Vec::new());
/// Per worker (by its syscall page): the buffer its latest `mmap` answer named. The kernel
/// reads the answer's memory-object handle after the call returned, so the buffer (and its
/// handle) is kept until that worker's next `mmap`.
static ANSWERED: spin::Mutex<alloc::collections::BTreeMap<usize, alloc::sync::Arc<kms::Bo>>> = spin::Mutex::new(alloc::collections::BTreeMap::new());

/// wave14 GV: the screen is the virtio-gpu driver's (buffers are its DMA memory).
static GPU: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);

/// The screen mapping: the framebuffer's first byte and the status page.
static FB: AtomicU64 = AtomicU64::new(0);
static STATUS: AtomicU64 = AtomicU64::new(0);

// ----------------------------------------------------------------------
// The screen the kernel lends (the native core's hardware side)
// ----------------------------------------------------------------------

/// The firmware framebuffer through `SYS_SCREEN`.
struct FbScreen {
    info: ScreenInfo,
}

fn status_word(i: usize) -> &'static AtomicU32 {
    // SAFETY: the status page is mapped for the service's life; words are aligned
    unsafe { &*((STATUS.load(Ordering::Acquire) as *const AtomicU32).add(i)) }
}

/// The screen's state, from the status page the kernel writes.
fn screen_state() -> u32 {
    status_word(SCREEN_ST_STATE).load(Ordering::SeqCst)
}

impl crate::native::Screen for FbScreen {
    fn size(&self) -> (u32, u32) {
        (self.info.width, self.info.height)
    }

    fn take(&mut self) -> i64 {
        sys::screen(SCREEN_TAKE, 0, 0)
    }

    fn give(&mut self) {
        sys::screen(SCREEN_GIVE, 0, 0);
    }

    fn state(&self) -> u32 {
        screen_state()
    }

    fn begin(&mut self) -> Option<crate::native::Target> {
        // Raise "copying", then look at the state: the kernel's panic path sets the state,
        // then waits for "copying" to drop (the hot keys and a crash zap the mapping)
        let copying = status_word(SCREEN_ST_COPYING);
        copying.store(1, Ordering::SeqCst);
        if screen_state() != SCREEN_SHOWN {
            copying.store(0, Ordering::SeqCst);
            return None;
        }
        Some(crate::native::Target { ptr: FB.load(Ordering::Acquire) as *mut u8, stride: self.info.stride as usize, width: self.info.width, height: self.info.height, bgr: self.info.bgr != 0 })
    }

    fn end(&mut self) {
        status_word(SCREEN_ST_COPYING).store(0, Ordering::SeqCst);
    }

    fn now_ns(&self) -> u64 {
        now_ns()
    }

    // wave15 GQ begin
    fn logo_held(&self) -> bool {
        status_word(SCREEN_ST_LOGO).load(Ordering::SeqCst) != 0
    }

    fn logo_release(&mut self) {
        let w = status_word(SCREEN_ST_LOGO);
        if w.compare_exchange(1, 2, Ordering::SeqCst, Ordering::SeqCst).is_err() {
            return;
        }
        let until = now_ns() + 200_000_000;
        while w.load(Ordering::SeqCst) != 0 && now_ns() < until {
            core::hint::spin_loop();
        }
        w.store(0, Ordering::SeqCst);
    }
    // wave15 GQ end
}

fn now_ns() -> u64 {
    sys::screen(SCREEN_NOW, 0, 0).max(0) as u64
}

// ----------------------------------------------------------------------
// Buffers: memory objects mapped into the service
// ----------------------------------------------------------------------

/// A dumb buffer's memory: an anonymous memory object, mapped here for the copies; programs
/// map the same object through the `mmap` answer (their mappings outlive the service).
/// wave14 GV: with a GPU, DMA memory the GPU driver made (`dev`: its device address).
struct MemBo {
    obj: MemObj,
    addr: *mut u8,
    len: u64,
    dev: Option<u64>,
}

// SAFETY: the mapping is shared memory; the service's access is serialized by KMS
unsafe impl Send for MemBo {}
unsafe impl Sync for MemBo {}

impl BoMem for MemBo {
    fn ptr(&self) -> *mut u8 {
        self.addr
    }
    fn handle(&self) -> u32 {
        self.obj.handle()
    }
    fn dev_addr(&self) -> Option<u64> {
        self.dev
    }
}

impl Drop for MemBo {
    fn drop(&mut self) {
        let _ = hydra_rt::mem::unmap(self.addr, self.len);
    }
}

// ----------------------------------------------------------------------
// The call's environment for the DRM layer
// ----------------------------------------------------------------------

struct CxEnv<'a> {
    cx: &'a Cx,
    // w31-g review 3: render-node waits without the KMS lock (`drm_call`)
    /// Whether the call may end with `EDEFER` to wait outside the lock.
    defer_ok: core::cell::Cell<bool>,
    /// The ticket and time the call asked to wait for.
    deferred: core::cell::Cell<Option<kms::Defer>>,
    /// When the call's first run began (0: not asked yet).
    started: core::cell::Cell<u64>,
    /// w31-g review 4: the first run's ticket sets; a run again; a place among the
    /// workers that wait outside the lock is held.
    kept: core::cell::RefCell<Option<(u64, Vec<Vec<u32>>)>>,
    again: core::cell::Cell<bool>,
    waiting: core::cell::Cell<bool>,
}

impl<'a> CxEnv<'a> {
    fn new(cx: &'a Cx) -> CxEnv<'a> {
        CxEnv {
            cx,
            defer_ok: core::cell::Cell::new(false),
            deferred: core::cell::Cell::new(None),
            started: core::cell::Cell::new(0),
            kept: core::cell::RefCell::new(None),
            again: core::cell::Cell::new(false),
            waiting: core::cell::Cell::new(false),
        }
    }

    /// Whether a signal arrived for the caller (the kernel marks the worker's call).
    fn interrupted(&self) -> bool {
        let p = self.cx.page() as *const hydra_rt::protocol::LxCall;
        // SAFETY: the worker's own syscall page, the call at offset 0; the kernel changes
        // only `flags` while the call is served
        !p.is_null() && unsafe { core::ptr::read_volatile(&(*p).flags) } & hydra_rt::protocol::LX_CALL_INTERRUPTED != 0
    }
}

impl Drop for CxEnv<'_> {
    fn drop(&mut self) {
        if self.waiting.get() {
            WAITING.fetch_sub(1, Ordering::AcqRel);
        }
    }
}

/// w31-g review 4: the workers (`workers=`, 4 by default) and how many of them wait for
/// the GPU outside the KMS lock: at most all but one, so the compositor always finds one.
static WORKERS: AtomicUsize = AtomicUsize::new(4);
static WAITING: AtomicUsize = AtomicUsize::new(0);

impl Env for CxEnv<'_> {
    fn copy_in(&self, ptr: u64, len: usize) -> Result<Vec<u8>, i64> {
        self.cx.copy_in(ptr, len)
    }

    fn copy_out(&self, ptr: u64, data: &[u8]) -> Result<(), i64> {
        self.cx.copy_out(ptr, data)
    }

    fn new_mem(&self, size: u64) -> Result<Box<dyn BoMem>, i64> {
        // wave14 GV: a GPU scans buffers out from memory it can reach
        if GPU.load(Ordering::Acquire) {
            let (h, dev) = gpu::alloc(size)?;
            let obj = MemObj::from_raw(h);
            let addr = obj.map(0, size, PROT_RW)?;
            return Ok(Box::new(MemBo { obj, addr, len: size, dev: Some(dev) }));
        }
        let obj = MemObj::anon(size)?;
        let addr = obj.map(0, size, PROT_RW)?;
        Ok(Box::new(MemBo { obj, addr, len: size, dev: None }))
    }

    fn install_dmabuf(&self, flags: u32, size: u64) -> Result<(i64, u32), i64> {
        let slot = objs::alloc()?;
        KINDS.lock().insert(slot, LX_OBJ_KIND_DMABUF);
        // No fences: always readable and writable; the size is what fstat reports (set
        // before the descriptor exists)
        objs::set(slot, 0x5, size);
        match objs::install_keyed(self.cx, slot, LX_OBJ_KIND_DMABUF, flags & FD_FLAGS, 0o100600, b"/dmabuf:", 0, 0) {
            Ok(fd) => Ok((fd, slot)),
            Err(e) => {
                KINDS.lock().remove(&slot);
                objs::free(slot);
                Err(e)
            }
        }
    }

    fn privileged(&self) -> bool {
        self.cx.has_cap(21) // CAP_SYS_ADMIN
    }

    // wave14 GR: syncobj waits' absolute timeouts
    fn now_ns(&self) -> u64 {
        now_ns()
    }

    fn started_ns(&self) -> u64 {
        if self.started.get() == 0 {
            self.started.set(now_ns().max(1));
        }
        self.started.get()
    }

    fn defer_wait(&self, t: u32, ms: u64) -> bool {
        if !self.defer_ok.get() {
            return false;
        }
        // (review 4: a place among the waiting workers, kept until the call ends; none
        // left: the call is answered EAGAIN, Mesa repeats it)
        let mut busy = false;
        if !self.waiting.get() {
            if WAITING.fetch_add(1, Ordering::AcqRel) + 1 >= WORKERS.load(Ordering::Relaxed) {
                WAITING.fetch_sub(1, Ordering::AcqRel);
                busy = true;
            } else {
                self.waiting.set(true);
            }
        }
        // (review 4: the driver's run now, under the lock: a restart meanwhile is ESTALE)
        self.deferred.set(Some(kms::Defer { t, ms, run: gpu::run(), busy }));
        true
    }

    fn kept_waits(&self) -> Option<(u64, Vec<Vec<u32>>)> {
        self.kept.borrow().clone()
    }

    fn keep_waits(&self, run: u64, sets: Vec<Vec<u32>>) {
        *self.kept.borrow_mut() = Some((run, sets));
    }

    fn again(&self) -> bool {
        self.again.get()
    }

    fn dmabuf_slot(&self, fd: u32) -> Result<u32, i64> {
        let r = sys::lx_obj(LX_OBJ_FD, self.cx.id, fd as u64, 0).map_err(|e| if e == EINVAL { EINVAL } else { EBADF })?;
        if (r >> 32) as u32 & 0x3FFF_FFFF != LX_OBJ_KIND_DMABUF {
            return Err(EINVAL);
        }
        Ok(r as u32)
    }

    // w31-g begin: sync files and syncobj descriptors
    fn install_syncfile(&self, flags: u32) -> Result<(i64, u32), i64> {
        install_sync(self.cx, flags, b"/sync_file")
    }

    fn install_syncobj(&self, flags: u32) -> Result<(i64, u32), i64> {
        install_sync(self.cx, flags, b"/syncobj")
    }

    fn syncfile_slot(&self, fd: u32) -> Result<u32, i64> {
        let r = sys::lx_obj(LX_OBJ_FD, self.cx.id, fd as u64, 0).map_err(|e| if e == EINVAL { EINVAL } else { EBADF })?;
        if (r >> 32) as u32 & 0x3FFF_FFFF != LX_OBJ_KIND_SYNCFILE {
            return Err(EINVAL);
        }
        Ok(r as u32)
    }

    fn pid(&self) -> u64 {
        self.cx.c.tgid
    }

    fn nice(&self) -> bool {
        self.cx.has_cap(23) // CAP_SYS_NICE
    }
    // w31-g end
}

/// w31-g: a new sync or syncobj descriptor (readable: the i915 layer sets it when its fence
/// finished; a fresh one is marked by the next look, at the end of the call).
fn install_sync(cx: &Cx, flags: u32, path: &[u8]) -> Result<(i64, u32), i64> {
    let slot = objs::alloc()?;
    KINDS.lock().insert(slot, LX_OBJ_KIND_SYNCFILE);
    objs::set(slot, 0, 0);
    match objs::install_keyed(cx, slot, LX_OBJ_KIND_SYNCFILE, flags & FD_FLAGS, 0o100600, path, 0, 0) {
        Ok(fd) => {
            SYNC_NEW.store(true, Ordering::Release);
            Ok((fd, slot))
        }
        Err(e) => {
            KINDS.lock().remove(&slot);
            objs::free(slot);
            Err(e)
        }
    }
}

/// w31-g: sync files wait for their fences (the screen thread looks every millisecond), or
/// one was just made (its readiness is set at the end of the call).
static SYNC_WAITING: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);
static SYNC_NEW: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);

/// w31-g: makes the sync files whose fences finished readable (with the KMS lock held).
fn sync_look(k: &mut Kms) {
    if !SYNC_WAITING.load(Ordering::Acquire) && !SYNC_NEW.swap(false, Ordering::AcqRel) {
        return;
    }
    let (ready, waiting) = k.syncfiles_due();
    for slot in ready {
        objs::set(slot, 0x1, 0); // POLLIN
    }
    // (new ones already signalled at their birth: readable now too)
    for (&slot, kind) in KINDS.lock().iter() {
        if *kind == LX_OBJ_KIND_SYNCFILE && objs::ready(slot) == 0 && k.syncfd_ready(slot) {
            objs::set(slot, 0x1, 0);
        }
    }
    // (w31-g review 1: the screen thread may be asleep until a far deadline it computed
    // before sync files waited: woken, it looks every millisecond from now on)
    if waiting && !SYNC_WAITING.swap(true, Ordering::AcqRel) {
        sys::screen(SCREEN_KICK, 0, 0);
    } else if !waiting {
        SYNC_WAITING.store(false, Ordering::Release);
    }
}

// ----------------------------------------------------------------------
// Start
// ----------------------------------------------------------------------

fn main(args: &[&str]) {
    // `lx.display=kernel` / `lx=kernel` (or no service id names the endpoint): the kernel's
    // drm.rs serves; exiting without registering, the supervisor does not restart us
    let mut info = ScreenInfo::default();
    let r = sys::screen(SCREEN_INFO, &mut info as *mut ScreenInfo as u64, 0);
    if r == ENODEV || sys::lx_svc(LX_SVC_WHOAMI, 0, 0, 0).is_err() {
        println!("[display] the kernel serves the display (lx.display=kernel): not started");
        sys::exit(0);
    }
    if r < 0 {
        println!("[display] no screen ({}): not started", r);
        sys::exit(0);
    }
    // (w31-g review 4: four workers: GPU waits outside the KMS lock take at most all but one)
    let workers = svcrt::workers_arg(args, 4);
    WORKERS.store(workers, Ordering::Relaxed);
    let cfg = svcrt::Config { name: "display", endpoint: ENDPOINT_DISPLAY_DEV, workers, subscribe: None };
    let mut svc = match svcrt::start(&cfg, serve) {
        Ok(s) => s,
        Err(e) => {
            println!("[display] cannot start: {}", e);
            sys::exit_group(1);
        }
    };
    svcrt::notes::init(svc.window().as_mut_ptr(), on_note);
    objs::init(svc.area, ENDPOINT_DISPLAY_DEV);
    let base = sys::screen(SCREEN_MAP, 0, 0);
    if base < 0 {
        println!("[display] cannot map the screen: {}", base);
        sys::exit_group(1);
    }
    FB.store(base as u64, Ordering::Release);
    STATUS.store(base as u64 + info.fb_bytes, Ordering::Release);
    let slot_len = info.slot.iter().position(|&c| c == 0).unwrap_or(info.slot.len());
    let slot = alloc::string::String::from_utf8_lossy(&info.slot[..slot_len]).into_owned();
    let mut kms = Kms::new(Box::new(FbScreen { info }), slot, info.refresh_mhz);
    // wave14 GV: a virtio-gpu adapter: pictures go through its driver (no copies)
    if let Some((dev, modes, edid, capsets)) = gpu::probe() {
        println!("[display] virtio-gpu: {} modes (preferred {}x{}), EDID {} bytes", modes.len(), modes[0].0, modes[0].1, edid.len());
        kms.set_gpu(Box::new(dev), modes, edid);
        GPU.store(true, Ordering::Release);
        // wave14 GR: the Intel render engine: the render node speaks i915 (Mesa's crocus)
        if let Some((dev, id, rev)) = gpu::i915() {
            kms.set_i915(Box::new(dev), id, rev);
            println!("[display] i915: render engine of {:04x} rev {:#x}: /dev/dri/renderD128", id, rev);
        }
        // 3D: the render node (Mesa's virgl)
        if capsets > 0 {
            kms.set_virgl(capsets);
            println!("[display] virgl: capability sets {:?} (id, version, size): /dev/dri/renderD128", kms.capsets());
        }
    }
    *KMS.lock() = Some(kms);
    if let Err(e) = svc.online() {
        println!("[display] cannot go online: {}", e);
        sys::exit_group(1);
    }
    // Opens of /dev/dri/card0 come here (after online: the kernel routes them only to a
    // service that serves)
    if let Err(e) = sys::lx_svc(LX_SVC_CLAIM_MAJOR, DRM_MAJOR, 0, 0) {
        println!("[display] cannot claim major {}: {}", DRM_MAJOR, e);
    }
    start_screen_thread();
    println!("[display] serving /dev/dri/card0: {}x{} (stride {}, {}), {} Hz{}", info.width, info.height, info.stride, if info.bgr != 0 { "BGR" } else { "RGB" }, info.refresh_mhz / 1000, if GPU.load(Ordering::Acquire) { ", through virtio-gpu" } else { "" });
    let mut last_report = sys::uptime_ticks();
    let mut last = kms::Stats::default();
    let mut was_hidden = false; // w17-d
    loop {
        match svc.recv(100) {
            Event::Request(id, _) => svc.reply(id, &Message::new(MSG_LX_REPLY as u64, [ENOSYS as u64, 0, 0, 0])),
            Event::Notify(_) | Event::Idle => {}
        }
        svcrt::notes::drain_all();
        objs::flush();
        // w17-d: the pointer latency log, printed when the console comes in front
        // (w17-e: only when switched on, `linux prof ptrlat on`)
        let debug = if STATUS.load(Ordering::Acquire) != 0 { status_word(SCREEN_ST_DEBUG).load(Ordering::Relaxed) } else { 0 };
        latlog::ON.store(debug & SCREEN_DEBUG_PTRLAT != 0, Ordering::Relaxed);
        let hidden = KMS.lock().as_ref().is_some_and(|k| k.hidden());
        if hidden && !was_hidden {
            latlog::dump();
        }
        was_hidden = hidden;
        let now = sys::uptime_ticks();
        if now >= last_report + REPORT_TICKS {
            last_report = now;
            last = report(last);
        }
    }
}

/// How often the `[display]` line comes (ticks: 60 s; the console shows it too).
const REPORT_TICKS: u64 = 6000;

/// The `[display]` line for the last minute, when anything happened.
fn report(last: kms::Stats) -> kms::Stats {
    let (s, hidden) = match KMS.lock().as_ref() {
        Some(k) => (k.stats, k.hidden()),
        None => return last,
    };
    let d = |a: u64, b: u64| a.wrapping_sub(b);
    if d(s.ioctls, last.ioctls) == 0 && d(s.held, last.held) == 0 && d(s.presents, last.presents) == 0 {
        return s;
    }
    let presents = d(s.presents, last.presents);
    let avg = if presents > 0 { d(s.copy_ns, last.copy_ns) / presents / 1000 } else { 0 };
    println!(
        "[display] 60s: ioctls {} ({} behind the console), flips {}, pictures {}, completions {}, held {}, copy avg {} us max {} us, flip to screen max {} us, cursor {} (avg {} us max {} us), written {} of {} kpx, behind the boot screen {}{}",
        d(s.ioctls, last.ioctls),
        d(s.ioctls_hidden, last.ioctls_hidden),
        d(s.flips, last.flips),
        presents,
        d(s.completions, last.completions),
        d(s.held, last.held),
        avg,
        s.copy_max_ns / 1000,
        s.lat_max_ns / 1000,
        d(s.cursor_updates, last.cursor_updates),
        // wave11 GG: the cursor's time and how much of what was composed reached the screen
        d(s.cursor_ns, last.cursor_ns) / d(s.cursor_updates, last.cursor_updates).max(1) / 1000,
        s.cursor_max_ns / 1000,
        d(s.written_px, last.written_px) / 1000,
        d(s.composed_px, last.composed_px) / 1000,
        d(s.logo_held, last.logo_held), // wave15 GQ: pictures held back by the boot logo/text
        if hidden { " [console shown]" } else { "" }
    );
    // wave14 GV: the GPU's side
    if GPU.load(Ordering::Acquire) {
        println!("[display] 60s gpu: presents {} (avg {} us max {} us), replays {}, errors {}, mode changes {}, 3D submissions {}", presents, avg, s.copy_max_ns / 1000, s.gpu_replays, s.gpu_errors, s.mode_changes, s.submits3d);
    }
    // wave14 GI begin: the CPU cache flushes for a device that does not snoop (Intel)
    let (fns, fnum) = (kms::FLUSH_NS.swap(0, Ordering::Relaxed), kms::FLUSH_N.swap(0, Ordering::Relaxed));
    if fnum > 0 {
        println!("[display] 60s gpu flush: {} pictures, avg {} us", fnum, fns / fnum / 1000);
    }
    // wave14 GI end
    // wave14 GR begin: the Intel render node (totals since start)
    for line in KMS.lock().as_mut().map(|k| k.i915_notes()).unwrap_or_default() {
        println!("{}", line);
    }
    if let Some(i) = KMS.lock().as_ref().filter(|k| k.i915()).map(|k| k.i915_stats()) {
        println!("[display] i915 totals: batches {}, relocations {}, binds {}, waits {}, errors {}, scanout buffers {}, flips that waited for the GPU {}", i.execs, i.relocs, i.binds, i.waits, i.errors, i.scanouts, i.flip_waits);
    }
    // wave14 GR end
    if let Some(k) = KMS.lock().as_mut() {
        k.stats.copy_max_ns = 0;
        k.stats.cursor_max_ns = 0;
        k.stats.lat_max_ns = 0;
    }
    let mut s = s;
    s.copy_max_ns = 0;
    s.cursor_max_ns = 0;
    s.lat_max_ns = 0;
    s
}

// ----------------------------------------------------------------------
// The screen thread: state changes and the vertical blank
// ----------------------------------------------------------------------

const SCREEN_STACK: usize = 128 * 1024;

fn start_screen_thread() {
    let Ok(stack) = sys::map_anon(SCREEN_STACK) else {
        println!("[display] no stack for the screen thread");
        sys::exit_group(1);
    };
    // SAFETY: a fresh stack of its own (16-byte aligned, minus a return address)
    if unsafe { sys::thread_create(screen_thread, stack + SCREEN_STACK as u64 - 8, 0) }.is_err() {
        println!("[display] cannot start the screen thread");
        sys::exit_group(1);
    }
}

extern "C" fn screen_thread(_arg: u64) -> ! {
    let mut gen = 0u64;
    loop {
        // wave11 GD: while a flip's copy goes on, no wait (a deadline in the past only
        // reads the state): one band per round, the lock free in between
        // (wave14 GR: a flip waiting for the render engine looks again in a quarter ms)
        let (due, copying, soon) = match KMS.lock().as_ref() {
            Some(k) => (k.next_due(now_ns()), k.copy_pending(), k.copy_deadline(now_ns())),
            None => (None, false, 1),
        };
        // w31-g: sync files wait for the render engine: looked at every millisecond
        let mut deadline = if copying { soon } else { due.unwrap_or(0) };
        if SYNC_WAITING.load(Ordering::Acquire) {
            let t = now_ns() + 1_000_000;
            deadline = if deadline == 0 { t } else { deadline.min(t) };
        }
        let r = sys::screen(SCREEN_WAIT, gen, deadline);
        if r < 0 {
            sys::sleep_ms(10);
            continue;
        }
        let (st, g) = ((r & 0xFF) as u32, (r as u64) >> 8);
        let now = now_ns();
        let mut guard = KMS.lock();
        let Some(k) = guard.as_mut() else { continue };
        // Every change counts, also one that came back to the same state (Ctrl+Alt+F1 and
        // F2 between two wake-ups: the console drew over the picture meanwhile)
        if g != gen {
            gen = g;
            let _ = st;
            k.state_changed();
        }
        if due.is_some_and(|d| now >= d) || k.next_due(now).is_some_and(|d| now >= d) {
            k.vblank_tick(now);
        }
        k.check_gone(now);
        // wave11 GD: the next band of a flip's picture
        k.copy_band();
        sync_look(k); // w31-g
        let woke = core::mem::take(&mut k.woke);
        drop(guard);
        deliver(&woke);
        objs::flush();
    }
}

/// Files whose event queue grew: the reads waiting for them get their events, and their
/// readiness is set. The reads are matched with the events under both locks (KMS, then
/// READS: the order `drm_call` registers a read in), so no event slips between a reader
/// finding none and registering.
fn deliver(woke: &[u32]) {
    for &slot in woke {
        let done: Vec<(u64, u64, Result<Vec<u8>, i64>)> = {
            let mut g = KMS.lock();
            let Some(k) = g.as_mut() else { return };
            let mut r = READS.lock();
            let mut done = Vec::new();
            let mut i = 0;
            while i < r.len() {
                if r[i].1 != slot {
                    i += 1;
                    continue;
                }
                match k.take_events(slot, r[i].3) {
                    Some(res) => {
                        let (id, _, buf, _) = r.remove(i);
                        done.push((id, buf, res));
                    }
                    None => break,
                }
            }
            drop(r);
            objs::set(slot, k.poll_bits(slot), 0);
            done
        };
        for (id, buf, res) in done {
            let res = match res {
                Ok(bytes) => match sys::lx_write(id, buf, &bytes) {
                    Ok(()) => bytes.len() as i64,
                    Err(e) => e,
                },
                Err(e) => e,
            };
            let _ = sys::lx_complete(id, res);
        }
    }
}

// ----------------------------------------------------------------------
// Calls
// ----------------------------------------------------------------------

/// A notification from the kernel.
fn on_note(kind: u64, a: u64, b: u64, _c: u64) {
    match kind {
        LX_NOTE_CLOSE if b == LX_OBJ_KIND_DRM as u64 || b == LX_OBJ_KIND_DMABUF as u64 || b == LX_OBJ_KIND_SYNCFILE as u64 => {
            let slot = a as u32;
            if KINDS.lock().remove(&slot).is_none() {
                return;
            }
            READS.lock().retain(|x| x.1 != slot);
            if let Some(k) = KMS.lock().as_mut() {
                if b == LX_OBJ_KIND_DRM as u64 {
                    k.close(slot);
                } else if b == LX_OBJ_KIND_SYNCFILE as u64 {
                    k.syncfd_closed(slot); // w31-g
                } else {
                    k.dmabuf_closed(slot);
                }
            }
            objs::set(slot, 0, 0);
            objs::free(slot);
        }
        LX_NOTE_INTERRUPT => {
            let found = {
                let mut r = READS.lock();
                let before = r.len();
                r.retain(|x| x.0 != a);
                r.len() != before
            };
            if found {
                let _ = sys::lx_complete(a, EINTR);
            }
        }
        _ => {}
    }
}

/// Serves one forwarded call.
fn serve(c: &LxCall, page: *mut u8) -> Answer {
    svcrt::notes::drain_to(c.note_seq);
    let cx = Cx::from_call(c, page);
    let r = match c.nr {
        LX_KCALL_DEVOPEN => (open_file(&cx), 0),
        _ if c.obj == LX_OBJ_NONE => (ENOSYS, 0),
        n => {
            let slot = c.obj as u32;
            // (the guard must not live through the call: PRIME_HANDLE_TO_FD takes KINDS)
            let kind = KINDS.lock().get(&slot).copied();
            match kind {
                Some(LX_OBJ_KIND_DRM) => drm_call(&cx, slot, n),
                Some(LX_OBJ_KIND_DMABUF) => (dmabuf_call(&cx, slot, n), 0),
                Some(LX_OBJ_KIND_SYNCFILE) => (syncfd_call(&cx, slot, n), 0), // w31-g
                _ => (EBADF, 0),
            }
        }
    };
    // w31-g: sync files whose fences finished become readable
    if let Some(k) = KMS.lock().as_mut() {
        sync_look(k);
    }
    objs::flush();
    r
}

/// `open("/dev/dri/card0")`: a new DRM file (wave14 GV: or `/dev/dri/renderD128`, the
/// render node, when the GPU renders 3D).
fn open_file(cx: &Cx) -> i64 {
    let minor = (cx.c.dev & 0xFF) | ((cx.c.dev >> 12) & 0xFFF00);
    let render = minor == 128 && KMS.lock().as_ref().is_some_and(|k| k.virgl() || k.i915()); // wave14 GR: or i915
    // w19-b: minor 250 (no node: hydra-shot makes one) is a file for the screen picture
    // (`NR_HYDRA_SCREEN_SHOT`), never master, as a render node is, on every device
    let render = render || minor == 250;
    if minor != 0 && !render {
        return ENXIO;
    }
    let slot = match objs::alloc() {
        Ok(s) => s,
        Err(e) => return e,
    };
    KINDS.lock().insert(slot, LX_OBJ_KIND_DRM);
    let opened = KMS.lock().as_mut().map(|k| if render { k.open_render(slot) } else { k.open(slot) }).is_some();
    if !opened {
        KINDS.lock().remove(&slot);
        objs::free(slot);
        return ENODEV;
    }
    objs::set(slot, 0x4, 0);
    let path: &[u8] = if render { b"/dev/dri/renderD128" } else { b"/dev/dri/card0" };
    match objs::install_keyed(cx, slot, LX_OBJ_KIND_DRM, cx.args[1] as u32 & FD_FLAGS, 0o020666, path, 0, cx.c.dev) {
        Ok(fd) => fd,
        Err(e) => {
            KINDS.lock().remove(&slot);
            if let Some(k) = KMS.lock().as_mut() {
                k.close(slot);
            }
            objs::free(slot);
            e
        }
    }
}

/// w31-g review 3: a worker waits out an EAGAIN of the render node (one at a time).
static BACKING_OFF: AtomicBool = AtomicBool::new(false);

/// A call on DRM file `slot`.
fn drm_call(cx: &Cx, slot: u32, nr: u64) -> Answer {
    match nr {
        16 => {
            let env = CxEnv::new(cx);
            // w31-g review 3: GEM_WAIT, SET_DOMAIN and syncobj WAIT wait without the KMS
            // lock: the call takes the tickets under it and ends with EDEFER; this worker
            // waits in the driver, then runs the call again (under the lock: done, the
            // time up, or the next ticket). Review 4: the loop is `kms::call_with_waits`
            // (host-tested): the first run's tickets are kept, a signal answers EINTR, a
            // restart (ESTALE) runs the call again, another error is the answer; at most
            // all workers but one wait (else EAGAIN).
            env.defer_ok.set(true);
            let mut last = (0i64, false, Vec::new(), None, false);
            let mut gone = false;
            let busy = core::cell::Cell::new(false);
            let mut r = kms::call_with_waits(
                || {
                    let out = {
                        let mut g = KMS.lock();
                        let Some(k) = g.as_mut() else {
                            gone = true;
                            return ENODEV;
                        };
                        let before = k.pending.len();
                        // wave13 GFG: a FreeBSD caller's command word in Linux's encoding
                        let r = k.ioctl(&env, slot, fbsd::command(cx.c.pers, cx.args[1]), cx.args[2]);
                        // (wave11 GD: or a flip's copy to make)
                        (r, k.pending.len() > before || k.copy_pending(), core::mem::take(&mut k.woke), k.shot_job.take(), k.take_i915_backoff())
                    };
                    env.again.set(true);
                    if out.0 == kms::EDEFER {
                        deliver(&out.2);
                        if out.1 {
                            sys::screen(SCREEN_KICK, 0, 0);
                        }
                        return kms::EDEFER;
                    }
                    let r = out.0;
                    last = out;
                    r
                },
                || {
                    let d = env.deferred.take();
                    busy.set(d.is_some_and(|d| d.busy));
                    d
                },
                |t, ms, run| gpu::wait_ticket(t, ms, run),
                || now_ns() / 1_000_000,
                || env.interrupted(),
            );
            if gone {
                return (ENODEV, 0);
            }
            let (_, flip, woke, shot, mut backoff) = last;
            // (review 4: no place among the waiting workers: this one yields before the
            // EAGAIN, as a submit over its limit)
            if busy.get() {
                backoff = true;
            }
            // w31-g review 2: a render context with its most batches out: Mesa repeats the
            // EAGAIN at once, so this worker waits a millisecond first, with the KMS lock
            // free (the driver answers at once; the compositor's calls go on meanwhile)
            // Review 3: one worker at a time (two hogs must not leave the compositor's
            // calls without a worker for a millisecond): the other one only yields
            if backoff {
                if BACKING_OFF.compare_exchange(false, true, Ordering::AcqRel, Ordering::Relaxed).is_ok() {
                    sys::sleep_ms(1);
                    BACKING_OFF.store(false, Ordering::Release);
                } else {
                    sys::yield_now();
                }
            }
            // w19-b: a screen shot is made without the lock (review 1)
            if let Some(job) = shot.filter(|_| r == 1) {
                if let Err(e) = job.finish(&env) {
                    r = e;
                }
            }
            deliver(&woke);
            if flip {
                // The screen thread copies the picture and waits for the next blank now
                sys::screen(SCREEN_KICK, 0, 0);
            }
            (r, 0)
        }
        0 => {
            let (buf, len) = (cx.args[1], cx.args[2] as usize);
            let got = {
                let mut g = KMS.lock();
                let Some(k) = g.as_mut() else { return (ENODEV, 0) };
                let got = k.take_events(slot, len);
                if got.is_none() && !cx.nonblock() {
                    // Registered before the lock goes: `deliver` finds it
                    READS.lock().push((cx.id, slot, buf, len));
                    return (0, LX_REPLY_PENDING);
                }
                objs::set(slot, k.poll_bits(slot), 0);
                got
            };
            let r = match got {
                Some(Ok(bytes)) => match cx.copy_out(buf, &bytes) {
                    Ok(()) => bytes.len() as i64,
                    Err(e) => e,
                },
                Some(Err(e)) => e,
                None => EAGAIN,
            };
            (r, 0)
        }
        9 => {
            let (len, offset) = (cx.args[1], cx.args[5]);
            let found = KMS.lock().as_ref().map(|k| k.mmap_file(slot, offset, len));
            let bo = match found {
                Some(Ok(bo)) => bo,
                Some(Err(e)) => return (e, 0),
                None => return (ENODEV, 0),
            };
            let pgoff = offset / 4096 - bo.map_pgoff;
            let ans = hydra_rt::mem::lx_mmap_answer(bo.mem.handle(), pgoff, false);
            keep(cx.page(), bo);
            (ans, 0)
        }
        1 => (EINVAL, 0),
        _ => (ENOSYS, 0),
    }
}

/// w31-g: a call on sync or syncobj descriptor `slot` (ioctl; read and write are refused,
/// as Linux's).
fn syncfd_call(cx: &Cx, slot: u32, nr: u64) -> i64 {
    match nr {
        16 => {
            let env = CxEnv::new(cx);
            match KMS.lock().as_mut() {
                Some(k) => k.syncfd_ioctl(&env, slot, cx.args[1], cx.args[2]).unwrap_or_else(|e| e),
                None => ENODEV,
            }
        }
        0 | 1 => EINVAL,
        _ => ENOSYS,
    }
}

/// A call on DMA-BUF `slot`.
fn dmabuf_call(cx: &Cx, slot: u32, nr: u64) -> i64 {
    match nr {
        16 => match cx.args[1] {
            0x4008_6200 => 0,                // DMA_BUF_IOCTL_SYNC: memory is always coherent
            0x4008_6201 | 0x4004_6201 => 0, // DMA_BUF_SET_NAME
            // w31-g: the render engine's fences on the buffer, out and in
            kms::i915::DMA_BUF_IOCTL_EXPORT_SYNC_FILE | kms::i915::DMA_BUF_IOCTL_IMPORT_SYNC_FILE => dmabuf_sync(cx, slot),
            _ => ENOTTY,
        },
        9 => {
            let (len, offset) = (cx.args[1], cx.args[5]);
            let found = KMS.lock().as_ref().map(|k| k.mmap_dmabuf(slot, offset, len));
            let bo = match found {
                Some(Ok(bo)) => bo,
                Some(Err(e)) => return e,
                None => return ENODEV,
            };
            let ans = hydra_rt::mem::lx_mmap_answer(bo.mem.handle(), offset / 4096, false);
            keep(cx.page(), bo);
            ans
        }
        0 | 1 => EINVAL,
        _ => ENOSYS,
    }
}

/// w31-g: `DMA_BUF_IOCTL_EXPORT_SYNC_FILE` / `IMPORT_SYNC_FILE` ({flags, fd}) on DMA-BUF `slot`.
fn dmabuf_sync(cx: &Cx, slot: u32) -> i64 {
    let (cmd, arg) = (cx.args[1], cx.args[2]);
    let mut a = match cx.copy_in(arg, 8) {
        Ok(a) => a,
        Err(e) => return e,
    };
    let env = CxEnv::new(cx);
    let r = {
        let mut g = KMS.lock();
        let Some(k) = g.as_mut() else { return ENODEV };
        let Some(bo) = k.dmabufs.get(&slot).cloned() else { return EBADF };
        let flags = u32::from_le_bytes(a[0..4].try_into().unwrap());
        if cmd == kms::i915::DMA_BUF_IOCTL_EXPORT_SYNC_FILE {
            k.dmabuf_export_sync(&env, &bo, flags)
        } else {
            let fd = u32::from_le_bytes(a[4..8].try_into().unwrap());
            k.dmabuf_import_sync(&env, &bo, flags, fd).map(|_| -1)
        }
    };
    match r {
        Ok(fd) if fd >= 0 => {
            a[4..8].copy_from_slice(&(fd as u32).to_le_bytes());
            cx.copy_out(arg, &a).map(|()| 0).unwrap_or_else(|e| e)
        }
        Ok(_) => 0,
        Err(e) => e,
    }
}

/// Keeps `bo` alive past the answer (made in syscall page `page`) that names its memory
/// object.
fn keep(page: *mut u8, bo: alloc::sync::Arc<kms::Bo>) {
    let old = ANSWERED.lock().insert(page as usize, bo);
    drop(old);
}

