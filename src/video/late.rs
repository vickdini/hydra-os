//! # w30-d: the screen that comes late
//!
//! The NUC's firmware lights a monitor only if it sees one at the start. With the monitor
//! off, or the KVM switch on the other computer, its GOP driver gives no framebuffer and
//! Hydra starts without a screen (w18-c: `[boot] no screen`): no console on a screen, no
//! display-server, no desktop; sshd and the rest come up. Since wave 30 the Intel display
//! driver also runs on such a start (`noscreen`): it waits for a monitor and lights it
//! itself (`userland/drivers/intel-gpu/src/dark.rs`). This file is the kernel's side:
//!
//! - [`SCREEN_LATE_FB`]: memory for that framebuffer, contiguous and zeroed, kept for the
//!   whole boot (the console draws into it whatever happens to the driver), taken out of
//!   the CPU's caches (the display engine does not snoop them; the console then reaches the
//!   memory only through the uncached graphics aperture). The driver maps it at graphics
//!   address 0, where GOP puts its own framebuffer, so the console's framebuffer is the
//!   aperture's first bytes (BAR 2), exactly as with GOP's.
//! - [`SCREEN_LATE_SHOW`]: the monitor is lit: the console comes up on the new screen
//!   ([`install_screen`]: `gop::install_late`, write-combining as at the takeover), the
//!   planes are saved for the console (`igfx::resave_planes`), the start counts as one
//!   with a screen, and a task starts display-server (it ended at the boot: no screen) and
//!   then the desktop the boot held back (`admin::boot::after_late_screen`).
//!
//! **Test in QEMU** (no Intel display there): the fw_cfg file `opt/hydra/latescreen=SECS`
//! (`tools/hydra_run.py --late-screen SECS`) on a start without a screen (`--gop none`)
//! sets QEMU's standard VGA to 1280x800 after SECS seconds and installs it the same way
//! ([`start_test`]): the console, display-server and the desktop come late as on the NUC.

use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use crate::ipc::protocol::{ENDPOINT_GPU_DEV, SCREEN_LATE_FB, SCREEN_LATE_SHOW};

const EPERM: i64 = -1;
const ENXIO: i64 = -6;
const ENOMEM: i64 = -12;
const EBUSY: i64 = -16;
const EINVAL: i64 = -22;

/// The largest framebuffer the driver may ask for (a 4K picture is 32 MiB).
const MAX_BYTES: u64 = 64 << 20;

/// The memory [`SCREEN_LATE_FB`] gave (physical address, bytes; 0: none yet).
static FB_PHYS: AtomicU64 = AtomicU64::new(0);
static FB_BYTES: AtomicU64 = AtomicU64::new(0);
/// The late screen is installed (once per boot).
static SHOWN: AtomicBool = AtomicBool::new(false);
/// Serializes [`SCREEN_LATE_FB`].
static LOCK: spin::Mutex<()> = spin::Mutex::new(());
/// Blocks [`SCREEN_LATE_FB`] gave this boot (each is kept: see [`alloc`]).
static ALLOCS: AtomicU64 = AtomicU64::new(0);
/// At most this many blocks per boot: a larger request reuses nothing (the display engine
/// may still scan out the smaller one), so the cap bounds what stays out of use, at most
/// `MAX_ALLOCS * MAX_BYTES` (192 MiB; in practice one 8 MiB block for a 1080p monitor).
const MAX_ALLOCS: u64 = 3;

/// Whether a late screen was installed this boot.
pub fn shown() -> bool {
    SHOWN.load(Ordering::Acquire)
}

/// `SYS_SCREEN`'s late operations: the Intel display driver's only.
pub fn sys_late(op: u64, a: u64) -> i64 {
    if crate::task::current_service() != Some(ENDPOINT_GPU_DEV) || !crate::arch::igfx::active() {
        return EPERM;
    }
    match op {
        SCREEN_LATE_FB => alloc(a),
        SCREEN_LATE_SHOW => show(a),
        _ => EINVAL,
    }
}

/// [`SCREEN_LATE_FB`].
fn alloc(bytes: u64) -> i64 {
    if !crate::arch::boot_services::headless() || shown() {
        return ENXIO;
    }
    if bytes == 0 || bytes > MAX_BYTES {
        return EINVAL;
    }
    let _g = LOCK.lock();
    if FB_BYTES.load(Ordering::Acquire) >= bytes {
        return FB_PHYS.load(Ordering::Acquire) as i64;
    }
    if ALLOCS.load(Ordering::Acquire) >= MAX_ALLOCS {
        crate::kprintln!("[late-screen] no more framebuffer memory for the Intel display driver: {} blocks given this boot already (the most), {} bytes asked", MAX_ALLOCS, bytes);
        return ENOMEM;
    }
    let pages = bytes.div_ceil(4096);
    let Some(f) = crate::ipc::service::ContiguousFrames::allocate(pages) else {
        crate::kprintln!("[late-screen] no {} contiguous pages for the framebuffer", pages);
        return ENOMEM;
    };
    let base = f.base;
    // Kept for the whole boot (also a smaller block asked for before: a monitor with a
    // larger mode came: that one stays out of use)
    core::mem::forget(f);
    // The zeroing went through the cache: out with those lines before the display engine
    // (which does not snoop) and the uncached aperture take the memory
    flush(base, pages * 4096);
    FB_PHYS.store(base, Ordering::Release);
    FB_BYTES.store(pages * 4096, Ordering::Release);
    ALLOCS.fetch_add(1, Ordering::AcqRel);
    crate::kprintln!("[late-screen] {} KiB of framebuffer memory at {:#x} for the Intel display driver (kept for this boot)", pages * 4, base);
    base as i64
}

/// Writes back and drops the cache lines of `[phys, phys + len)` (through the direct map).
fn flush(phys: u64, len: u64) {
    let v = crate::memory::frame_allocator::phys_to_virt(phys) as u64;
    let mut a = v & !63;
    while a < v + len {
        // SAFETY: inside the direct map of memory this file owns
        unsafe { core::arch::x86_64::_mm_clflush(a as *const u8) };
        a += 64;
    }
    // SAFETY: a plain fence
    unsafe { core::arch::x86_64::_mm_mfence() };
}

/// [`SCREEN_LATE_SHOW`].
fn show(a: u64) -> i64 {
    if a == 0 {
        // Lit on the firmware's framebuffer (a start with one, but no picture)
        crate::arch::igfx::resave_planes();
        return 0;
    }
    if shown() {
        return EBUSY;
    }
    if !crate::arch::boot_services::headless() {
        return ENXIO;
    }
    let (w, h, stride) = ((a & 0xFFFF) as usize, (a >> 16 & 0xFFFF) as usize, (a >> 32 & 0xFFFF) as usize);
    let bytes = FB_BYTES.load(Ordering::Acquire);
    if w == 0 || h == 0 || stride < w || (stride * 4 * h) as u64 > bytes {
        return EINVAL;
    }
    let Some(gmadr) = crate::arch::igfx::gmadr() else { return ENXIO };
    install_screen(gmadr, bytes, w, h, stride, "the Intel display driver lit a monitor the firmware had not");
    crate::arch::igfx::resave_planes();
    0
}

/// The console on the screen `phys` (`bytes`, `w` x `h`, `stride` pixels per line, BGR),
/// the start then counts as one with a screen, and the late start of display-server and
/// the desktop.
fn install_screen(phys: u64, bytes: u64, w: usize, h: usize, stride: usize, why: &str) {
    SHOWN.store(true, Ordering::Release);
    // (before the start counts as one with a screen: a desktop start deciding right now
    // waits for display-server)
    crate::admin::boot::late_display_pending(true);
    crate::video::gop::install_late(phys, bytes, w, h, stride);
    crate::arch::boot_services::screen_came();
    crate::kprintln!("[late-screen] the screen came after the start: {}x{} at {:#x} ({}); the console is on it; display-server and the desktop start", w, h, phys, why);
    crate::println!("[*] The screen came after the start ({}x{}): display-server and the desktop start now.", w, h);
    crate::task::spawn("late-screen", late_task, crate::task::TaskPriority::Normal);
}

/// display-server (it ended at the boot: no screen), then the desktop held back.
fn late_task() {
    crate::task::supervisor::wait_all_started();
    let t0 = crate::arch::pit::uptime_ms();
    let ok = crate::task::supervisor::start_late("display_server");
    crate::kprintln!("[late-screen] display-server {} in {} ms", if ok { "started" } else { "did NOT start" }, crate::arch::pit::uptime_ms().saturating_sub(t0));
    crate::admin::boot::late_display_pending(false);
    crate::admin::boot::after_late_screen();
    crate::task::exit();
}

// ---- the QEMU test (fw_cfg opt/hydra/latescreen) ----

/// Seconds to wait before the test's late screen.
static TEST_SECS: AtomicU64 = AtomicU64::new(0);

/// On a start without a screen with the fw_cfg file `opt/hydra/latescreen=SECS`: QEMU's
/// standard VGA comes up as a late screen after SECS seconds.
pub fn start_test() {
    if !crate::arch::boot_services::headless() {
        return;
    }
    let Some(v) = crate::arch::fwcfg::read_file("opt/hydra/latescreen") else { return };
    let secs = core::str::from_utf8(&v).ok().and_then(|s| s.trim().parse::<u64>().ok()).unwrap_or(20).min(3600);
    TEST_SECS.store(secs, Ordering::Release);
    crate::kprintln!("[late-screen] test: QEMU's standard VGA comes as a late screen in {} s", secs);
    crate::task::spawn("late-screen-test", test_task, crate::task::TaskPriority::Normal);
}

fn test_task() {
    crate::task::sleep_ms(TEST_SECS.load(Ordering::Acquire) * 1000);
    let dev = crate::arch::pci::find_all_class(0x03, 0x00).into_iter().find(|d| d.vendor_id == 0x1234 && d.device_id == 0x1111);
    let Some(dev) = dev else {
        crate::kprintln!("[late-screen] test: no QEMU standard VGA (1234:1111)");
        crate::task::exit();
    };
    let lfb = crate::arch::pci::bar_address(&dev, 0);
    if lfb == 0 || shown() {
        crate::task::exit();
    }
    let (w, h) = (1280usize, 800usize);
    // Bochs VBE ("DISPI") registers: index port 0x1CE, data 0x1CF
    let dispi = |i: u16, v: u16| {
        // SAFETY: QEMU's VGA I/O ports, nobody else uses them on a start without a screen
        unsafe {
            x86_64::instructions::port::Port::<u16>::new(0x1CE).write(i);
            x86_64::instructions::port::Port::<u16>::new(0x1CF).write(v);
        }
    };
    dispi(4, 0); // disable
    dispi(1, w as u16);
    dispi(2, h as u16);
    dispi(3, 32);
    dispi(6, w as u16); // virtual width
    dispi(7, h as u16);
    dispi(8, 0);
    dispi(9, 0);
    dispi(4, 0x41); // enabled, linear framebuffer
    let bytes = ((w * h * 4) as u64).next_multiple_of(4096);
    install_screen(lfb, bytes, w, h, w, "test: QEMU's standard VGA, fw_cfg opt/hydra/latescreen");
    crate::task::exit();
}
