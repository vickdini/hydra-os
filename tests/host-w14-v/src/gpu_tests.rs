//! display-server's DRM layer (`kms.rs`) through a GPU: resources over the buffers, flips
//! as presents of the damage, the device's cursor, several modes and a mode change, a
//! device reset (the resources made again), framebuffers that go.
//!
//! The dead-resource list of `kms.rs` is one static: the tests that look at destroys run
//! one at a time ([`LOCK`]).

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use crate::fakes::{FakeScreen, ScreenView};
use crate::kms::*;
use crate::proto::{SCREEN_HIDDEN, SCREEN_SHOWN};

static LOCK: Mutex<()> = Mutex::new(());

const W: u32 = 64;
const H: u32 = 32;
const DEV: u64 = 0x4000_0000;

#[derive(Clone, Debug, PartialEq)]
enum Call {
    Create { res: u32, w: u32, h: u32, format: u32, addr: u64 },
    Destroy(u32),
    Present { res: u32, wh: (u32, u32), d: (u32, u32, u32, u32) },
    Cursor { res: u32, x: i32, y: i32, hot: (u32, u32), changed: bool },
}

#[derive(Default)]
struct Dev {
    calls: Mutex<Vec<Call>>,
    gen: AtomicU64,
    fail_present: AtomicU64,
}

struct FakeGpu(Arc<Dev>);

impl Gpu for FakeGpu {
    fn create(&mut self, res: u32, w: u32, h: u32, format: u32, addr: u64) -> Result<(), i64> {
        self.0.calls.lock().unwrap().push(Call::Create { res, w, h, format, addr });
        Ok(())
    }
    fn destroy(&mut self, res: u32) -> Result<(), i64> {
        self.0.calls.lock().unwrap().push(Call::Destroy(res));
        Ok(())
    }
    fn present(&mut self, res: u32, _xy: (u32, u32), wh: (u32, u32), d: (u32, u32, u32, u32)) -> Result<(), i64> {
        self.0.calls.lock().unwrap().push(Call::Present { res, wh, d });
        if self.0.fail_present.load(Ordering::SeqCst) > 0 {
            self.0.fail_present.fetch_sub(1, Ordering::SeqCst);
            // As a reset of the device during the call: a new generation, the call failed
            self.0.gen.fetch_add(1, Ordering::SeqCst);
            return Err(-11);
        }
        Ok(())
    }
    fn cursor(&mut self, res: u32, x: i32, y: i32, hot: (u32, u32), changed: bool) -> Result<(), i64> {
        self.0.calls.lock().unwrap().push(Call::Cursor { res, x, y, hot, changed });
        Ok(())
    }
    fn gen(&self) -> u64 {
        self.0.gen.load(Ordering::SeqCst)
    }
}

impl Dev {
    fn take(&self) -> Vec<Call> {
        core::mem::take(&mut *self.calls.lock().unwrap())
    }
}

/// Buffer memory with a device address (as the driver's DMA memory).
struct DmaMem {
    data: Box<[u8]>,
    dev: Option<u64>,
}

unsafe impl Send for DmaMem {}
unsafe impl Sync for DmaMem {}

impl BoMem for DmaMem {
    fn ptr(&self) -> *mut u8 {
        self.data.as_ptr() as *mut u8
    }
    fn handle(&self) -> u32 {
        1
    }
    fn dev_addr(&self) -> Option<u64> {
        self.dev
    }
}

/// A caller whose buffers are DMA memory at DEV, DEV + 16 MiB, ... (or plain memory).
#[derive(Default)]
struct GpuEnv {
    n: std::cell::Cell<u64>,
    plain: std::cell::Cell<bool>,
}

impl Env for GpuEnv {
    fn copy_in(&self, ptr: u64, len: usize) -> Result<Vec<u8>, i64> {
        Ok(unsafe { core::slice::from_raw_parts(ptr as *const u8, len) }.to_vec())
    }
    fn copy_out(&self, ptr: u64, data: &[u8]) -> Result<(), i64> {
        unsafe { core::ptr::copy_nonoverlapping(data.as_ptr(), ptr as *mut u8, data.len()) };
        Ok(())
    }
    fn new_mem(&self, size: u64) -> Result<Box<dyn BoMem>, i64> {
        let i = self.n.get();
        self.n.set(i + 1);
        let dev = if self.plain.get() { None } else { Some(DEV + (i << 24)) };
        Ok(Box::new(DmaMem { data: vec![0u8; size as usize].into_boxed_slice(), dev }))
    }
    fn install_dmabuf(&self, _flags: u32, _size: u64) -> Result<(i64, u32), i64> {
        Err(-95)
    }
    fn dmabuf_slot(&self, _fd: u32) -> Result<u32, i64> {
        Err(-9)
    }
    fn privileged(&self) -> bool {
        true
    }
}

fn ioc(dir: u64, size: usize, nr: u64) -> u64 {
    dir << 30 | (size as u64) << 16 | 0x64 << 8 | nr
}
fn call(k: &mut Kms, env: &GpuEnv, f: u32, nr: u64, b: &mut [u8]) -> i64 {
    k.ioctl(env, f, ioc(3, b.len(), nr), b.as_mut_ptr() as u64)
}

const MODES: [(u32, u32); 3] = [(W, H), (128, 64), (32, 16)];

fn new() -> (Kms, Arc<ScreenView>, GpuEnv, Arc<Dev>) {
    let (s, v) = FakeScreen::new(W, H, true);
    let mut k = Kms::new(s, "0000:00:02.0".into(), 60_000);
    let dev = Arc::new(Dev::default());
    k.set_gpu(Box::new(FakeGpu(dev.clone())), MODES.to_vec(), vec![0xAA; 128]);
    (k, v, GpuEnv::default(), dev)
}

fn dumb(k: &mut Kms, env: &GpuEnv, f: u32, w: u32, h: u32) -> (u32, u32) {
    let mut b = [0u8; 32];
    put32(&mut b, 0, h);
    put32(&mut b, 4, w);
    put32(&mut b, 8, 32);
    assert_eq!(call(k, env, f, 0xB2, &mut b), 0);
    (get32(&b, 16), get32(&b, 20))
}

fn addfb2(k: &mut Kms, env: &GpuEnv, f: u32, handle: u32, pitch: u32, w: u32, h: u32, fmt: u32) -> i64 {
    let mut b = [0u8; 104];
    put32(&mut b, 4, w);
    put32(&mut b, 8, h);
    put32(&mut b, 12, fmt);
    put32(&mut b, 20, handle);
    put32(&mut b, 36, pitch);
    let r = call(k, env, f, 0xB8, &mut b);
    if r < 0 {
        r
    } else {
        get32(&b, 0) as i64
    }
}

fn fb_of(k: &mut Kms, env: &GpuEnv, f: u32, w: u32, h: u32) -> u32 {
    let (h_, pitch) = dumb(k, env, f, w, h);
    addfb2(k, env, f, h_, pitch, w, h, FMT_XRGB8888) as u32
}

fn setcrtc(k: &mut Kms, env: &GpuEnv, f: u32, fb: u32, w: u32, h: u32) -> i64 {
    let conn = [CONNECTOR_ID];
    let mut b = [0u8; 104];
    put64(&mut b, 0, conn.as_ptr() as u64);
    put32(&mut b, 8, 1);
    put32(&mut b, 12, CRTC_ID);
    put32(&mut b, 16, fb);
    put32(&mut b, 32, 1);
    b[36..104].copy_from_slice(&mode_info_as(w, h, false));
    call(k, env, f, 0xA2, &mut b)
}

fn flip(k: &mut Kms, env: &GpuEnv, f: u32, fb: u32, data: u64) -> i64 {
    let mut b = [0u8; 24];
    put32(&mut b, 0, CRTC_ID);
    put32(&mut b, 4, fb);
    put32(&mut b, 8, 1);
    put64(&mut b, 16, data);
    let r = call(k, env, f, 0xB0, &mut b);
    while k.copy_band() {}
    r
}

fn rmfb(k: &mut Kms, env: &GpuEnv, f: u32, fb: u32) -> i64 {
    let mut b = [0u8; 4];
    put32(&mut b, 0, fb);
    call(k, env, f, 0xAF, &mut b)
}

fn cursor2(k: &mut Kms, env: &GpuEnv, f: u32, flags: u32, handle: u32, x: i32, y: i32, hot: (i32, i32)) -> i64 {
    let mut b = [0u8; 36];
    put32(&mut b, 0, flags);
    put32(&mut b, 4, CRTC_ID);
    put32(&mut b, 8, x as u32);
    put32(&mut b, 12, y as u32);
    put32(&mut b, 16, 64);
    put32(&mut b, 20, 64);
    put32(&mut b, 24, handle);
    put32(&mut b, 28, hot.0 as u32);
    put32(&mut b, 32, hot.1 as u32);
    call(k, env, f, 0xBB, &mut b)
}

/// A compositor's start: a full-screen framebuffer shown.
fn desktop(k: &mut Kms, env: &GpuEnv) -> u32 {
    k.open(7);
    let fb = fb_of(k, env, 7, W, H);
    assert_eq!(setcrtc(k, env, 7, fb, W, H), 0);
    while k.copy_band() {}
    fb
}

#[test]
fn modes_and_edid_are_offered() {
    let (mut k, _v, env, _d) = new();
    k.open(3);
    assert!(k.gpu_mode());
    assert_eq!(k.modes(), &MODES);
    let mut modes = [0u8; 68 * 3];
    let mut props = [0u32; 8];
    let mut vals = [0u64; 8];
    let mut c = [0u8; 80];
    put32(&mut c, 48, CONNECTOR_ID);
    assert_eq!(call(&mut k, &env, 3, 0xA7, &mut c), 0);
    assert_eq!(get32(&c, 32), 3, "three modes");
    put64(&mut c, 8, modes.as_mut_ptr() as u64);
    put64(&mut c, 16, props.as_mut_ptr() as u64);
    put64(&mut c, 24, vals.as_mut_ptr() as u64);
    put32(&mut c, 36, 8);
    put32(&mut c, 40, 0);
    assert_eq!(call(&mut k, &env, 3, 0xA7, &mut c), 0);
    let wh = |i: usize| (u16::from_le_bytes([modes[i * 68 + 4], modes[i * 68 + 5]]) as u32, u16::from_le_bytes([modes[i * 68 + 14], modes[i * 68 + 15]]) as u32);
    let ty = |i: usize| get32(&modes, i * 68 + 32);
    assert_eq!((wh(0), wh(1), wh(2)), (MODES[0], MODES[1], MODES[2]));
    assert_ne!(ty(0) & 0x8, 0, "the first is preferred");
    assert_eq!(ty(1) & 0x8, 0);
    // The EDID property points at the blob
    let n = get32(&c, 36) as usize;
    assert!((0..n).any(|i| vals[i] == EDID_BLOB as u64), "EDID blob among {:?}", &vals[..n]);
    // GETRESOURCES: the largest mode fits the maximum
    let mut r = [0u8; 64];
    assert_eq!(call(&mut k, &env, 3, 0xA0, &mut r), 0);
    assert!(get32(&r, 52) >= 128 && get32(&r, 60) >= 64, "max {}x{}", get32(&r, 52), get32(&r, 60));
}

#[test]
fn framebuffers_are_resources_over_dma_memory() {
    let _l = LOCK.lock().unwrap();
    let (mut k, _v, env, d) = new();
    k.open(7);
    let (h1, p1) = dumb(&mut k, &env, 7, W, H);
    let fb = addfb2(&mut k, &env, 7, h1, p1, W, H, FMT_XRGB8888);
    assert!(fb > 0);
    let (h2, p2) = dumb(&mut k, &env, 7, W, H);
    assert!(addfb2(&mut k, &env, 7, h2, p2, W, H, FMT_ARGB8888) > 0);
    let c = d.take();
    assert_eq!(c.len(), 2);
    let Call::Create { res: r1, w, h, format, addr } = c[0] else { panic!("{c:?}") };
    assert_eq!((w, h, format, addr), (p1 / 4, H, GPU_FORMAT_B8G8R8X8, DEV));
    let Call::Create { res: r2, format, addr, .. } = c[1] else { panic!("{c:?}") };
    assert_eq!((format, addr), (GPU_FORMAT_B8G8R8A8, DEV + (1 << 24)));
    assert_ne!(r1, r2);
    assert!(r1 != 0 && r2 != 0);
}

#[test]
fn memory_the_gpu_cannot_reach_is_refused() {
    let (mut k, _v, env, d) = new();
    k.open(7);
    env.plain.set(true);
    let (h, p) = dumb(&mut k, &env, 7, W, H);
    assert_eq!(addfb2(&mut k, &env, 7, h, p, W, H, FMT_XRGB8888), EINVAL);
    assert!(d.take().iter().all(|c| !matches!(c, Call::Create { .. })));
}

#[test]
fn the_first_picture_is_presented_not_copied() {
    let _l = LOCK.lock().unwrap();
    let (mut k, v, env, d) = new();
    let fb = desktop(&mut k, &env);
    assert!(k.shown());
    let c = d.take();
    let res = match c[0] {
        Call::Create { res, .. } => res,
        _ => panic!("{c:?}"),
    };
    assert!(c.contains(&Call::Present { res, wh: (W, H), d: (0, 0, W, H) }), "{c:?}");
    // Nothing written to the firmware framebuffer
    assert_eq!(v.pixel(0, 0), 0x5555_5555);
    assert_eq!(v.open.load(Ordering::SeqCst), 0, "begin/end balanced");
    assert!(k.stats.presents >= 1);
    let _ = fb;
}

#[test]
fn flips_present_and_complete_at_the_next_blank() {
    let _l = LOCK.lock().unwrap();
    let (mut k, v, env, d) = new();
    let _fb = desktop(&mut k, &env);
    let fb2 = fb_of(&mut k, &env, 7, W, H);
    d.take();
    v.set_now(10 * 16_666_666 + 5);
    assert_eq!(flip(&mut k, &env, 7, fb2, 0x77), 0);
    let c = d.take();
    assert!(c.iter().any(|c| matches!(c, Call::Present { wh: (W, H), .. })), "{c:?}");
    assert!(k.take_events(7, 64).is_none(), "not before the blank");
    let due = k.next_due(v.now.load(Ordering::SeqCst)).unwrap();
    v.set_now(due);
    assert_eq!(k.vblank_tick(due), 1);
    let ev = k.take_events(7, 64).unwrap().unwrap();
    assert_eq!((get32(&ev, 0), get64(&ev, 8)), (EV_FLIP, 0x77));
}

#[test]
fn nothing_is_presented_while_the_console_shows() {
    let _l = LOCK.lock().unwrap();
    let (mut k, v, env, d) = new();
    let fb = desktop(&mut k, &env);
    d.take();
    v.state.store(SCREEN_HIDDEN, Ordering::SeqCst);
    k.state_changed();
    let _ = flip(&mut k, &env, 7, fb, 1);
    assert!(d.take().iter().all(|c| !matches!(c, Call::Present { .. })));
    // Back: the whole picture again
    v.state.store(SCREEN_SHOWN, Ordering::SeqCst);
    k.state_changed();
    while k.copy_band() {}
    let c = d.take();
    assert!(c.iter().any(|c| matches!(c, Call::Present { d: (0, 0, W, H), .. })), "{c:?}");
}

#[test]
fn a_device_reset_makes_the_live_resources_again() {
    let _l = LOCK.lock().unwrap();
    let (mut k, _v, env, d) = new();
    let fb = desktop(&mut k, &env);
    let fb2 = fb_of(&mut k, &env, 7, W, H);
    let made: Vec<u32> = d.take().iter().filter_map(|c| if let Call::Create { res, .. } = c { Some(*res) } else { None }).collect();
    assert_eq!(made.len(), 2);
    // The console took the screen (the kernel reset the device): a new generation
    d.gen.fetch_add(1, Ordering::SeqCst);
    assert_eq!(flip(&mut k, &env, 7, fb2, 5), 0);
    let c = d.take();
    let again: Vec<u32> = c.iter().filter_map(|c| if let Call::Create { res, .. } = c { Some(*res) } else { None }).collect();
    let mut a = again.clone();
    a.sort();
    assert_eq!(a, made, "both made again: {c:?}");
    let first_present = c.iter().position(|c| matches!(c, Call::Present { .. })).unwrap();
    assert!(c.iter().rposition(|c| matches!(c, Call::Create { .. })).unwrap() < first_present, "made before shown");
    assert_eq!(k.stats.gpu_replays, 1);
    let _ = fb;
}

#[test]
fn a_reset_during_a_present_is_retried_whole() {
    let _l = LOCK.lock().unwrap();
    let (mut k, _v, env, d) = new();
    let _fb = desktop(&mut k, &env);
    let fb2 = fb_of(&mut k, &env, 7, W, H);
    d.take();
    d.fail_present.store(1, Ordering::SeqCst);
    assert_eq!(flip(&mut k, &env, 7, fb2, 5), 0);
    let c = d.take();
    let presents: Vec<&Call> = c.iter().filter(|c| matches!(c, Call::Present { .. })).collect();
    assert_eq!(presents.len(), 2, "{c:?}");
    assert!(matches!(presents[1], Call::Present { d: (0, 0, W, H), .. }));
    assert_eq!(k.stats.gpu_errors, 0, "the retry worked");
}

#[test]
fn a_removed_framebuffer_destroys_its_resource() {
    let _l = LOCK.lock().unwrap();
    let (mut k, _v, env, d) = new();
    let _fb = desktop(&mut k, &env);
    let fb2 = fb_of(&mut k, &env, 7, W, H);
    let res2 = d.take().iter().rev().find_map(|c| if let Call::Create { res, .. } = c { Some(*res) } else { None }).unwrap();
    assert_eq!(rmfb(&mut k, &env, 7, fb2), 0);
    // The next call that reaches the device destroys it
    let mut b = [0u8; 64];
    call(&mut k, &env, 7, 0xA0, &mut b);
    k.gpu_sync();
    assert!(d.take().contains(&Call::Destroy(res2)));
}

#[test]
fn mode_change_to_another_listed_mode() {
    let _l = LOCK.lock().unwrap();
    let (mut k, _v, env, d) = new();
    let _fb = desktop(&mut k, &env);
    let big = fb_of(&mut k, &env, 7, 128, 64);
    d.take();
    assert_eq!(setcrtc(&mut k, &env, 7, big, 128, 64), 0);
    assert_eq!((k.width, k.height), (128, 64));
    assert_eq!(k.stats.mode_changes, 1);
    while k.copy_band() {}
    assert!(d.take().iter().any(|c| matches!(c, Call::Present { wh: (128, 64), .. })));
    // A mode not offered
    assert_eq!(setcrtc(&mut k, &env, 7, big, 100, 50), EINVAL);
    // A framebuffer smaller than the mode
    let small = fb_of(&mut k, &env, 7, 32, 16);
    assert_eq!(setcrtc(&mut k, &env, 7, small, 128, 64), ENOSPC);
    // A flip to it is refused too (the device scans it out itself)
    assert_eq!(flip(&mut k, &env, 7, small, 1), ENOSPC);
    // Down to the small mode, then back
    assert_eq!(setcrtc(&mut k, &env, 7, small, 32, 16), 0);
    assert_eq!(setcrtc(&mut k, &env, 7, big, 64, 32), 0);
    assert_eq!((k.width, k.height), (W, H));
    assert_eq!(k.stats.mode_changes, 3);
}

#[test]
fn the_cursor_is_the_devices() {
    let _l = LOCK.lock().unwrap();
    let (mut k, _v, env, d) = new();
    let _fb = desktop(&mut k, &env);
    let (ch, _) = dumb(&mut k, &env, 7, 64, 64);
    d.take();
    // Image + position (CURSOR_BO | CURSOR_MOVE) with a hot spot
    assert_eq!(cursor2(&mut k, &env, 7, 3, ch, 10, 20, (4, 5)), 0);
    let c = d.take();
    let res = c.iter().find_map(|c| if let Call::Create { res, w: 64, h: 64, format: GPU_FORMAT_B8G8R8A8, .. } = c { Some(*res) } else { None }).expect("a 64x64 resource");
    assert!(c.contains(&Call::Cursor { res, x: 10, y: 20, hot: (4, 5), changed: true }), "{c:?}");
    // Moves: no new image
    assert_eq!(cursor2(&mut k, &env, 7, 2, 0, 30, 40, (4, 5)), 0);
    let c = d.take();
    assert!(c.iter().any(|c| matches!(c, Call::Cursor { res: r, x: 30, y: 40, changed: false, .. } if *r == res)), "{c:?}");
    assert!(c.iter().all(|c| !matches!(c, Call::Present { .. })), "a move draws no picture: {c:?}");
    // Hidden
    assert_eq!(cursor2(&mut k, &env, 7, 1, 0, 30, 40, (0, 0)), 0);
    let c = d.take();
    assert!(c.iter().any(|c| matches!(c, Call::Cursor { res: 0, .. })), "{c:?}");
    // A buffer that is not 64x64 cannot be the device's cursor
    let (small, _) = dumb(&mut k, &env, 7, 16, 16);
    let errs = k.stats.gpu_errors;
    let _ = cursor2(&mut k, &env, 7, 1, small, 0, 0, (0, 0));
    assert!(k.stats.gpu_errors > errs || d.take().iter().all(|c| !matches!(c, Call::Create { w: 16, .. })));
}
