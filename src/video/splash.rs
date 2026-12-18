//! # Boot Splash: the Hydra Logo Instead of Boot Messages
//!
//! As on Windows, booting shows the Hydra logo on a black screen with a ring of moving
//! dots under it, not the kernel's messages. The messages still go to the serial port
//! (COM1) and to the console's scrollback, and the console keeps drawing them off screen
//! (the shadow framebuffer a compositor also uses, see [`super::console::release_display`]).
//!
//! The logo stays until:
//! - the desktop (KWin, at the SDDM login screen) takes the screen: it simply draws over it;
//! - the text is needed: the Hydra shell stays instead of the desktop, the desktop is not
//!   installed, Esc is pressed, the desktop has not appeared after [`REVEAL_AFTER_TICKS`],
//!   or the kernel panics. The console then shows everything printed so far.
//!
//! Boot messages on screen (no splash): the UEFI load option `debug` (or `verbose`,
//! `nosplash`) of the boot entry, or QEMU's fw_cfg `opt/hydra/boot` = `debug` or `shell`
//! (the test harnesses).
//!
//! The image is `hydra_logo.bin`, made from `assets/boot/hydra-logo.png` by
//! `tools/boot-logo/make_logo.py`. Drawing uses integer arithmetic only.
//!
//! wave15 GQ:
//! - **Esc** is seen by the keyboard interrupt itself (PS/2, and USB keyboards through the
//!   USB input task: `arch::keyboard::handle_scancode`), which wakes the `splashd` task
//!   ([`start_task`]); the text then comes at once, whoever reads the console. Before the
//!   kernel takes the keyboard over (the firmware's part of the boot) Esc is not read.
//! - **Shutdown and restart** ([`shutdown_screen`], from `arch::power`): when the boot
//!   showed the logo ([`shutdown_wanted`]), the logo comes back with a line of text under it
//!   ("Shutting down", "Restarting", or on the live stick "Remove the USB stick, then press
//!   Enter"); Esc shows the text console for the rest of the shutdown.
//! - **Nothing is ever hidden from the serial port or the boot log**: only the screen is
//!   quiet. A kernel panic or a fatal CPU exception shows the console at once
//!   ([`panic_reveal`]).

use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use spin::Mutex;

/// The logo: `HLG1`, width, height (u16 LE), raw DEFLATE of RGB rows composited on black.
static LOGO: &[u8] = include_bytes!("hydra_logo.bin");

/// Boot messages stay off the screen (set at the start of boot when the splash is wanted).
static QUIET: AtomicBool = AtomicBool::new(false);
/// The logo is on the real screen and the dots move.
static ACTIVE: AtomicBool = AtomicBool::new(false);
/// The console should take the screen back (Esc, or the timeout); done by [`poll`].
static REVEAL_DUE: AtomicBool = AtomicBool::new(false);
/// The desktop is being started (`linux plasma` set it): the logo waits for it.
static DESKTOP_STARTING: AtomicBool = AtomicBool::new(false);
/// Timer ticks (100 Hz) since the splash appeared.
static TICKS: AtomicU32 = AtomicU32::new(0);
/// The text comes back when the desktop has not taken the screen after this many ticks.
const REVEAL_AFTER_TICKS: u32 = 150 * 100;

/// The spinner, drawn by the timer interrupt; the lock also orders drawing against the
/// end of the splash.
static SPINNER: Mutex<Option<Spinner>> = Mutex::new(None);

// wave15 GQ begin
/// The boot showed (or wanted to show) the logo: [`decide`] said so; never changes after.
static WANTED: AtomicBool = AtomicBool::new(false);
/// [`decide`] has run (before it, nothing is known about the boot words).
static DECIDED: AtomicBool = AtomicBool::new(false);
/// The shutdown screen shows (or showed): no timeout brings the text back.
static SHUTTING_DOWN: AtomicBool = AtomicBool::new(false);
/// Esc was pressed during the shutdown: the text console stays for the rest of it.
static SHUTDOWN_TEXT: AtomicBool = AtomicBool::new(false);
/// Wakes `splashd` ([`start_task`]) when the text is asked for.
static WAKE: crate::task::wait::WaitQueue = crate::task::wait::WaitQueue::new();
/// The logo is held for a desktop session that has the screen but has not drawn a picture
/// yet ([`hold_for_session`]): the dots go on until the display service says its first
/// picture that is not all black is coming.
static HOLD: AtomicBool = AtomicBool::new(false);
/// The display service's status word for the hold (`SCREEN_ST_LOGO`: 1 held, 2 the service
/// asks for the screen, 0 free), as an address (0: none).
static HOLD_WORD: core::sync::atomic::AtomicUsize = core::sync::atomic::AtomicUsize::new(0);
/// Ticks the logo has been held.
static HOLD_TICKS: AtomicU32 = AtomicU32::new(0);
/// The longest hold: the session's pictures show after this many ticks whatever they are.
const HOLD_MAX_TICKS: u32 = 120 * 100; // (a cold first start from a stick can be slow; under the 150 s reveal)
/// Switches the screen to the console like Ctrl+Alt+F1 (set by `ipc::screen`; Esc during a
/// hold), as a `fn()` address (0: none).
static CONSOLE_SWITCH: core::sync::atomic::AtomicUsize = core::sync::atomic::AtomicUsize::new(0);
/// Esc (or the timeout) brought the boot's text back: the next session that takes the screen
/// is held behind the text (as behind the logo), not shown black until its first picture.
static BOOT_TEXT: AtomicBool = AtomicBool::new(false);
/// The pending reveal was asked for with Esc (not by the timeout): it also goes through a
/// hold (the console as with Ctrl+Alt+F1), the timeout's does not.
static REVEAL_ESC: AtomicBool = AtomicBool::new(false);
/// The timeout's reveal has fired for this logo (it fires once, at or after
/// [`REVEAL_AFTER_TICKS`], when neither held nor shutting down).
static REVEAL_FIRED: AtomicBool = AtomicBool::new(false);
// wave15 GQ end

/// Whether boot messages stay off the screen (the console checks before drawing).
pub fn is_quiet() -> bool {
    QUIET.load(Ordering::Relaxed)
}

// wave15 GQ begin
/// A display service is lent the screen while the boot logo shows (`ipc::screen`): the logo
/// and its dots stay until the service's first real picture. `word` is the status page's
/// `SCREEN_ST_LOGO` word the service watches; it is set to 1 here. `false` (nothing held,
/// the word stays 0): no boot logo shows (a shutdown screen is never held).
pub fn hold_for_session(word: &'static core::sync::atomic::AtomicU32) -> bool {
    // (after Esc at boot: the text stays as it is until the session's first picture)
    let text = BOOT_TEXT.swap(false, Ordering::AcqRel);
    if !(is_active() || text) || SHUTTING_DOWN.load(Ordering::Relaxed) {
        word.store(0, Ordering::SeqCst);
        return false;
    }
    HOLD_WORD.store(word as *const _ as usize, Ordering::Release);
    HOLD_TICKS.store(0, Ordering::Relaxed);
    word.store(1, Ordering::SeqCst);
    HOLD.store(true, Ordering::Release);
    true
}

/// Whether the logo is held for a desktop session (see [`hold_for_session`]).
pub fn is_held() -> bool {
    HOLD.load(Ordering::Acquire)
}

/// The hold's status word.
fn hold_word() -> Option<&'static core::sync::atomic::AtomicU32> {
    let a = HOLD_WORD.load(Ordering::Acquire);
    // SAFETY: set from a `&'static AtomicU32` by `hold_for_session`
    (a != 0).then(|| unsafe { &*(a as *const core::sync::atomic::AtomicU32) })
}

/// The hold ends: the dots stop (the session's picture comes), the word says so. No lock
/// (also from the timer interrupt, between frames).
fn release_hold() {
    if !HOLD.swap(false, Ordering::AcqRel) {
        return;
    }
    QUIET.store(false, Ordering::Relaxed);
    ACTIVE.store(false, Ordering::Release);
    if let Some(w) = hold_word() {
        w.store(0, Ordering::SeqCst);
    }
}

/// The console takes the screen back from the session (`ipc::screen`: Ctrl+Alt+F1, the
/// service gone): a hold ends, the console's text shows.
pub fn end_hold() {
    if HOLD.load(Ordering::Acquire) {
        ACTIVE.store(false, Ordering::Release);
        // (a frame being drawn ends first)
        drop(SPINNER.lock());
        release_hold();
    }
}

/// Sets the function that switches the screen to the console like Ctrl+Alt+F1.
pub fn set_console_switch(f: fn()) {
    CONSOLE_SWITCH.store(f as usize, Ordering::Release);
}

/// Whether boot messages may go on the firmware's screen (the breadcrumbs ask): only once
/// [`decide`] has run and said "messages" (before it, the boot words are not known yet).
pub fn messages_on_screen() -> bool {
    DECIDED.load(Ordering::Relaxed) && !QUIET.load(Ordering::Relaxed)
}

/// Esc asked for the text during this session (the boot showed the logo): a shutdown shows
/// the console's text (`arch::power` takes the screen back from a desktop for it).
pub fn text_asked() -> bool {
    WANTED.load(Ordering::Relaxed) && SHUTDOWN_TEXT.load(Ordering::Relaxed) && !super::console::panicked()
}

/// Whether a shutdown or restart shows the logo instead of the text: the boot showed the
/// logo (no `debug`, `verbose`, `nosplash`, safe mode or test harness), Esc has not been
/// pressed during this shutdown, and the kernel has not panicked.
pub fn shutdown_wanted() -> bool {
    WANTED.load(Ordering::Relaxed) && !SHUTDOWN_TEXT.load(Ordering::Relaxed) && !super::console::panicked()
}

/// w18-c (review 1): a start without a screen: no logo, no `splashd`, and a shutdown shows
/// no logo either (nothing to draw on).
pub fn no_screen() {
    WANTED.store(false, Ordering::Relaxed);
    QUIET.store(false, Ordering::Relaxed);
}

/// Starts `splashd`, which shows the text console when Esc is pressed or the desktop is
/// too long in coming (the keyboard and timer interrupts only ask; the screen is switched in
/// a task, where the console's locks may be waited for). Once the scheduler runs.
pub fn start_task() {
    if WANTED.load(Ordering::Relaxed) {
        crate::task::spawn("splashd", splashd, crate::task::TaskPriority::High);
    }
}

/// The `splashd` task (see [`start_task`]).
fn splashd() {
    loop {
        WAKE.register();
        if REVEAL_DUE.load(Ordering::Relaxed) {
            WAKE.unregister();
            poll();
            continue;
        }
        crate::task::wait::wait(None);
    }
}

/// Esc from the keyboard interrupt (`arch::keyboard`): `true` if the logo shows, the key
/// then only asks for the text (it does not reach the console or a program).
pub fn escape_pressed() -> bool {
    if !is_active() {
        return false;
    }
    // Esc asks for the text for the rest of this session: a later shutdown shows it too (not
    // so for the timeout's reveal or a panic)
    SHUTDOWN_TEXT.store(true, Ordering::Relaxed);
    REVEAL_ESC.store(true, Ordering::Relaxed);
    request_reveal();
    true
}

/// The shutdown or restart screen: the logo on black with `text` under it, the dots moving
/// under the logo while `spin`. The caller (`arch::power`) has taken the screen back from a
/// desktop session first. Returns whether the logo shows (`false`: the text console stays,
/// as when the boot showed text, or Esc was pressed, or the screen could not be had). Called
/// again, it only changes the text.
pub fn shutdown_screen(text: &str, spin: bool) -> bool {
    if !shutdown_wanted() || !crate::task::is_active() {
        return false;
    }
    // (set first: a hold must not start and the timeout's reveal must not fire while the
    // screen is being taken; if show() fails the text console stays, and SHUTTING_DOWN only
    // keeps those off for the rest of the shutdown, as wanted)
    SHUTTING_DOWN.store(true, Ordering::Relaxed);
    if !is_active() && !show() {
        return false;
    }
    if let Some(s) = SPINNER.lock().as_mut() {
        s.set_text(text, spin);
    }
    true
}
// wave15 GQ end

// wave15 GR begin
/// A line of text under the boot logo while it shows (the live session copied into RAM:
/// its progress, then the outcome), the dots going on. Each line restarts the time after
/// which the text console comes back by itself (a copy may take minutes, and moves on).
/// Nothing when the boot shows text, or during a shutdown.
pub fn boot_line(text: &str) {
    if !is_active() || SHUTTING_DOWN.load(Ordering::Relaxed) {
        return;
    }
    TICKS.store(0, Ordering::Relaxed);
    if let Some(s) = SPINNER.lock().as_mut() {
        s.set_text(text, true);
    }
}
// wave15 GR end

/// Whether the logo is showing.
pub fn is_active() -> bool {
    ACTIVE.load(Ordering::Acquire)
}

/// Decides at the start of boot whether the logo replaces the boot messages: yes, unless
/// the boot entry asks for them (`debug`, `verbose`, `nosplash`) or QEMU's `opt/hydra/boot`
/// is `debug` or `shell`. Allocates nothing (the heap is not set up yet).
pub fn decide() {
    // The boot entry's load options (UTF-16)
    // wave11 GH: the boot words (load options, \hydra\options.txt, the start menu)
    let opts = crate::arch::bootopts::words().text();
    let mut buf = [0u8; 16];
    let fw = crate::arch::fwcfg::read_file_into("opt/hydra/boot", &mut buf).map(|n| &buf[..n]);
    let want = wants_splash(Some(opts), fw);
    QUIET.store(want, Ordering::Relaxed);
    // wave15 GQ begin: what the start menu or a breadcrumb left on the firmware's screen goes
    // (black until the logo comes)
    WANTED.store(want, Ordering::Relaxed);
    DECIDED.store(true, Ordering::Relaxed);
    SHUTTING_DOWN.store(false, Ordering::Relaxed);
    SHUTDOWN_TEXT.store(false, Ordering::Relaxed);
    HOLD.store(false, Ordering::Relaxed);
    BOOT_TEXT.store(false, Ordering::Relaxed);
    REVEAL_ESC.store(false, Ordering::Relaxed);
    if want && !crate::console::is_standalone_video() {
        uefi::system::with_stdout(|o| {
            let _ = o.clear();
        });
    }
    // wave15 GQ end
}

/// UCS-2 load options `opts` as lower-case ASCII (other characters as `?`), at most 256
/// characters: the text and its length.
pub fn options_text(opts: &[u8]) -> ([u8; 256], usize) {
    let mut text = [0u8; 256];
    let mut n = 0;
    for c in opts.chunks_exact(2) {
        if n == text.len() {
            break;
        }
        text[n] = if c[1] == 0 { c[0].to_ascii_lowercase() } else { b'?' };
        n += 1;
    }
    (text, n)
}

/// Whether the logo replaces the boot messages, given the boot entry's load options as
/// lower-case ASCII (`opts`) and QEMU's `opt/hydra/boot` fw_cfg value (`fw`).
pub fn wants_splash(opts: Option<&[u8]>, fw: Option<&[u8]>) -> bool {
    let mut want = true;
    if let Some(text) = opts {
        for word in [&b"debug"[..], b"verbose", b"nosplash"] {
            if text.windows(word.len()).any(|w| w == word) {
                want = false;
            }
        }
    }
    if let Some(v) = fw {
        if v.starts_with(b"debug") || v.starts_with(b"shell") {
            want = false;
        }
    }
    want
}

/// Shows the logo, once the framebuffer console exists ([`super::init_gop`]): the console
/// moves to a black off-screen copy and the logo goes on the real screen.
pub fn start() {
    if !is_quiet() || is_active() {
        return;
    }
    if !show() {
        QUIET.store(false, Ordering::Relaxed);
    }
}

/// Puts the logo on the real screen, the console moving off screen (boot and shutdown):
/// `false` when the console has no framebuffer or does not own the screen.
fn show() -> bool {
    let Some((fb, w, h, stride, bgr)) = super::console::hide_behind_splash() else {
        return false;
    };
    let screen = Screen { fb: fb as *mut u32, w, h, stride, bgr };
    // Black, then the logo centred a little above the middle
    for y in 0..h {
        for x in 0..w {
            screen.put(x, y, 0, 0, 0);
        }
    }
    let logo_h = (h * 38 / 100).min(w * 60 / 100 * 512 / 535).max(16);
    let logo_top = (h * 42 / 100).saturating_sub(logo_h / 2);
    if let Some((lw, lh, rgb)) = decode_logo() {
        let dw = (lw * logo_h / lh).max(1);
        draw_scaled(&screen, &rgb, lw, lh, (w.saturating_sub(dw)) / 2, logo_top, dw, logo_h);
    }
    // The dots: a ring under the logo
    let radius = (h / 36).max(10);
    let dot = (h * 16 / 230).max(32); // in 1/16 pixel
    let cy = (h * 78 / 100).min(h.saturating_sub(radius + 8));
    let half = radius + dot / 16 + 2;
    let spinner = Spinner {
        screen,
        x0: (w / 2).saturating_sub(half),
        y0: cy.saturating_sub(half),
        size: 2 * half,
        radius,
        dot,
        cover: alloc::vec![0u8; 4 * half * half],
        spin: true,
        text_y: (cy + half + h * 3 / 100).min(h.saturating_sub(FONT_H * text_scale(w, h) + 4)), // wave15 GQ
    };
    let mut spinner = spinner;
    spinner.draw(0);
    *SPINNER.lock() = Some(spinner);
    TICKS.store(0, Ordering::Relaxed);
    REVEAL_FIRED.store(false, Ordering::Relaxed); // wave15 GQ
    ACTIVE.store(true, Ordering::Release);
    true
}

/// Timer interrupt (100 Hz, boot processor): moves the dots; asks for the text when the
/// desktop is too long in coming.
pub fn tick() {
    // wave15 GQ begin: held for a session (behind the logo or the boot's text): until it
    // asks (word 2) or the hold is too long
    let held = HOLD.load(Ordering::Acquire);
    if held {
        let ht = HOLD_TICKS.fetch_add(1, Ordering::Relaxed) + 1;
        if ht >= HOLD_MAX_TICKS || hold_word().is_some_and(|w| w.load(Ordering::SeqCst) != 1) {
            release_hold();
            return;
        }
    }
    // wave15 GQ end
    if !ACTIVE.load(Ordering::Acquire) {
        return;
    }
    let t = TICKS.fetch_add(1, Ordering::Relaxed) + 1;
    // (wave15 GQ: not during a shutdown: the stick prompt waits as long as it takes; nor
    // while held: the desktop has the screen)
    // (>=, once: a tick skipped while held or shutting down does not lose it)
    if t >= REVEAL_AFTER_TICKS && !SHUTTING_DOWN.load(Ordering::Relaxed) && !held && !REVEAL_FIRED.swap(true, Ordering::Relaxed) {
        REVEAL_DUE.store(true, Ordering::Relaxed);
        WAKE.wake_all(); // wave15 GQ
    }
    if t % 2 != 0 {
        return;
    }
    if let Some(mut g) = SPINNER.try_lock() {
        if ACTIVE.load(Ordering::Acquire) {
            if let Some(s) = g.as_mut() {
                if s.spin {
                    s.draw(t);
                }
            }
        }
    }
}

/// Esc was pressed: the text console comes back at the next [`poll`] (`splashd`'s, or the
/// console's).
pub fn request_reveal() {
    if is_active() {
        // wave15 GQ: during a shutdown, for the rest of it
        if SHUTTING_DOWN.load(Ordering::Relaxed) {
            SHUTDOWN_TEXT.store(true, Ordering::Relaxed);
        }
        REVEAL_DUE.store(true, Ordering::Relaxed);
        WAKE.wake_all(); // wave15 GQ
    }
}

/// Called where the console waits for keys (task context): shows the text when asked.
pub fn poll() {
    if REVEAL_DUE.swap(false, Ordering::Relaxed) {
        // wave15 GQ: the timeout's reveal when a session took the screen since (a hold
        // began between the tick and here): the session's picture is about to come, the
        // console is not forced over it (Esc's reveal is: Ctrl+Alt+F1)
        if is_held() && !REVEAL_ESC.load(Ordering::Relaxed) {
            return;
        }
        REVEAL_ESC.store(false, Ordering::Relaxed);
        end();
    }
}

/// `linux plasma` is starting the desktop: the logo stays until it shows.
pub fn desktop_starting() {
    DESKTOP_STARTING.store(true, Ordering::Relaxed);
}

/// Whether `linux plasma` started the desktop.
pub fn is_desktop_starting() -> bool {
    DESKTOP_STARTING.load(Ordering::Relaxed)
}

/// Stops the dots (the caller then hands the screen on).
fn stop() -> bool {
    QUIET.store(false, Ordering::Relaxed);
    let was = ACTIVE.swap(false, Ordering::AcqRel);
    if was {
        // Waits for a frame being drawn; later ticks see ACTIVE false
        *SPINNER.lock() = None;
    }
    was
}

/// A compositor takes the screen (it draws over the logo); the console stays off screen.
/// wave15 GQ: not while the logo is held for the session (it ends with the session's first
/// picture, [`hold_for_session`]).
pub fn compositor_took() {
    if is_held() {
        return;
    }
    stop();
}

/// The text console takes the screen back, showing what was printed during boot.
pub fn end() {
    // wave15 GQ begin: held for a desktop session that has the screen: the console comes as
    // with Ctrl+Alt+F1 (the session stays, Ctrl+Alt+F2 shows it)
    if is_held() {
        let f = CONSOLE_SWITCH.load(Ordering::Acquire);
        end_hold();
        if f != 0 {
            // SAFETY: stored from a `fn()` by `set_console_switch`
            unsafe { core::mem::transmute::<usize, fn()>(f)() };
        }
        return;
    }
    // wave15 GQ end
    let quiet = QUIET.load(Ordering::Relaxed);
    if !stop() {
        if quiet && !super::console::display_released() {
            // Before the framebuffer console existed: the firmware console shows the text
            crate::console::redraw_from_scrollback();
        }
        return;
    }
    super::console::reclaim_display();
    crate::console::redraw_from_scrollback();
    // wave15 GQ: the boot's text (not a shutdown's): a session taking the screen next is
    // held behind it
    if WANTED.load(Ordering::Relaxed) && !SHUTTING_DOWN.load(Ordering::Relaxed) {
        BOOT_TEXT.store(true, Ordering::Release);
    }
}

// wave15 GU begin
/// A start error the user must see (the pool's disk not found, the login screen not
/// started): the text console shows as with Esc, with everything printed so far (unlike
/// [`panic_reveal`] it waits for the console's locks, in `splashd`), also over a session
/// held behind the logo; a later shutdown keeps the text. Normal warnings never call this.
/// Nothing happens when the logo is not showing (text boots, the harnesses).
pub fn fatal_reveal() {
    if !is_active() || SHUTTING_DOWN.load(Ordering::Relaxed) {
        return;
    }
    SHUTDOWN_TEXT.store(true, Ordering::Relaxed);
    REVEAL_ESC.store(true, Ordering::Relaxed);
    request_reveal();
}
// wave15 GU end

/// Kernel panic (and wave15 GQ: a fatal CPU exception in the kernel, `arch::idt`): the
/// console shows at once, over the boot logo, the shutdown screen or a desktop session,
/// without waiting on locks the panicking code may hold.
pub fn panic_reveal() {
    QUIET.store(false, Ordering::Relaxed);
    ACTIVE.store(false, Ordering::Release);
    super::console::panic_reclaim();
}

/// The real framebuffer.
struct Screen {
    fb: *mut u32,
    w: usize,
    h: usize,
    stride: usize,
    bgr: bool,
}

// The framebuffer is memory the kernel maps for good
unsafe impl Send for Screen {}

impl Screen {
    #[inline]
    fn put(&self, x: usize, y: usize, r: u8, g: u8, b: u8) {
        if x >= self.w || y >= self.h {
            return;
        }
        let v = if self.bgr {
            (r as u32) << 16 | (g as u32) << 8 | b as u32
        } else {
            (b as u32) << 16 | (g as u32) << 8 | r as u32
        };
        unsafe { self.fb.add(y * self.stride + x).write_volatile(v) };
    }
}

/// The logo's width, height and RGB pixels.
fn decode_logo() -> Option<(usize, usize, Vec<u8>)> {
    if LOGO.len() < 8 || &LOGO[..4] != b"HLG1" {
        return None;
    }
    let w = u16::from_le_bytes([LOGO[4], LOGO[5]]) as usize;
    let h = u16::from_le_bytes([LOGO[6], LOGO[7]]) as usize;
    let rgb = crate::compress::inflate_with_capacity(&LOGO[8..], w * h * 3).ok()?;
    (rgb.len() >= w * h * 3).then_some((w, h, rgb))
}

/// Draws the `sw`×`sh` RGB image scaled to `dw`×`dh` at (`x0`, `y0`): bilinear samples,
/// several per pixel when shrinking.
fn draw_scaled(s: &Screen, rgb: &[u8], sw: usize, sh: usize, x0: usize, y0: usize, dw: usize, dh: usize) {
    // Source position of a destination coordinate, in 1/256 pixel
    let step_x = (sw << 8) / dw;
    let step_y = (sh << 8) / dh;
    let nx = sw.div_ceil(dw).max(1);
    let ny = sh.div_ceil(dh).max(1);
    let sample = |fx: usize, fy: usize| -> [usize; 3] {
        // fx, fy: source position of a pixel centre, 1/256 pixel
        let fx = fx.saturating_sub(128).min((sw - 1) << 8);
        let fy = fy.saturating_sub(128).min((sh - 1) << 8);
        let (x, y) = (fx >> 8, fy >> 8);
        let (ax, ay) = (fx & 255, fy & 255);
        let x1 = (x + 1).min(sw - 1);
        let y1 = (y + 1).min(sh - 1);
        let mut out = [0usize; 3];
        for (c, o) in out.iter_mut().enumerate() {
            let p = |xx: usize, yy: usize| rgb[(yy * sw + xx) * 3 + c] as usize;
            let top = p(x, y) * (256 - ax) + p(x1, y) * ax;
            let bot = p(x, y1) * (256 - ax) + p(x1, y1) * ax;
            *o = (top * (256 - ay) + bot * ay) >> 16;
        }
        out
    };
    for oy in 0..dh {
        for ox in 0..dw {
            let mut acc = [0usize; 3];
            for j in 0..ny {
                for i in 0..nx {
                    let fx = ox * step_x + (step_x * (2 * i + 1)) / (2 * nx);
                    let fy = oy * step_y + (step_y * (2 * j + 1)) / (2 * ny);
                    let v = sample(fx, fy);
                    for c in 0..3 {
                        acc[c] += v[c];
                    }
                }
            }
            let n = nx * ny;
            s.put(x0 + ox, y0 + oy, (acc[0] / n) as u8, (acc[1] / n) as u8, (acc[2] / n) as u8);
        }
    }
}

/// sin(2πi/128) × 1024.
const SIN: [i32; 128] = [
    0, 50, 100, 150, 200, 249, 297, 345, 392, 438, 483, 526, 569, 610, 650, 688, 724, 759, 792, 822, 851, 878, 903, 926,
    946, 964, 980, 993, 1004, 1013, 1019, 1023, 1024, 1023, 1019, 1013, 1004, 993, 980, 964, 946, 926, 903, 878, 851, 822,
    792, 759, 724, 688, 650, 610, 569, 526, 483, 438, 392, 345, 297, 249, 200, 150, 100, 50, 0, -50, -100, -150, -200,
    -249, -297, -345, -392, -438, -483, -526, -569, -610, -650, -688, -724, -759, -792, -822, -851, -878, -903, -926,
    -946, -964, -980, -993, -1004, -1013, -1019, -1023, -1024, -1023, -1019, -1013, -1004, -993, -980, -964, -946, -926,
    -903, -878, -851, -822, -792, -759, -724, -688, -650, -610, -569, -526, -483, -438, -392, -345, -297, -249, -200,
    -150, -100, -50,
];

/// sin of `a` turns/1024, × 1024 (interpolated).
fn sin_turn(a: i32) -> i32 {
    let a = a.rem_euclid(1024);
    let i = (a >> 3) as usize;
    let f = a & 7;
    (SIN[i] * (8 - f) + SIN[(i + 1) % 128] * f) / 8
}

/// Integer square root.
fn isqrt(v: u32) -> u32 {
    if v < 2 {
        return v;
    }
    let mut x = v;
    let mut y = (x + 1) / 2;
    while y < x {
        x = y;
        y = (x + v / x) / 2;
    }
    x
}

/// Dots chasing each other round a ring, slow at the top and fast at the bottom.
struct Spinner {
    screen: Screen,
    /// Top left corner and side of the square the dots move in.
    x0: usize,
    y0: usize,
    size: usize,
    /// Ring radius (pixels) and dot radius (1/16 pixel).
    radius: usize,
    dot: usize,
    /// Coverage of each pixel of the square (0..=16), redrawn each frame.
    cover: Vec<u8>,
    /// wave15 GQ: the dots move (off: the square is black, e.g. while the stick prompt waits).
    spin: bool,
    /// wave15 GQ: the top of the text line under the dots.
    text_y: usize,
}

// wave15 GQ begin
/// The console font's glyph height (pixels).
const FONT_H: usize = super::font::FONT_HEIGHT;
/// The text's colour under the logo.
const TEXT_RGB: (u8, u8, u8) = (225, 230, 235);

/// How many screen pixels a font pixel takes for the text under the logo: 2 on screens at
/// least 1024×720, else 1.
fn text_scale(w: usize, h: usize) -> usize {
    if w >= 1024 && h >= 720 {
        2
    } else {
        1
    }
}

impl Spinner {
    /// Writes `text` centred on the text line (the line blanked first; cut at the screen's
    /// width); `spin` false stops the dots and blanks their square.
    fn set_text(&mut self, text: &str, spin: bool) {
        let s = &self.screen;
        let k = text_scale(s.w, s.h);
        let (cw, ch) = (super::font::FONT_WIDTH * k, FONT_H * k);
        for y in self.text_y..(self.text_y + ch).min(s.h) {
            for x in 0..s.w {
                s.put(x, y, 0, 0, 0);
            }
        }
        let n = text.chars().count().min(s.w / cw);
        let x0 = (s.w - n * cw) / 2;
        for (i, c) in text.chars().take(n).enumerate() {
            let glyph = super::font::get_char_glyph(c);
            for (row, bits) in glyph.iter().enumerate() {
                for col in 0..super::font::FONT_WIDTH {
                    if (bits >> (7 - col)) & 1 == 0 {
                        continue;
                    }
                    for dy in 0..k {
                        for dx in 0..k {
                            let (r, g, b) = TEXT_RGB;
                            s.put(x0 + i * cw + col * k + dx, self.text_y + row * k + dy, r, g, b);
                        }
                    }
                }
            }
        }
        if self.spin && !spin {
            for y in 0..self.size {
                for x in 0..self.size {
                    s.put(self.x0 + x, self.y0 + y, 0, 0, 0);
                }
            }
        }
        self.spin = spin;
    }
}
// wave15 GQ end

/// Dots, ticks between them, and ticks per turn.
const DOTS: u32 = 5;
const DOT_DELAY: u32 = 9;
const CYCLE: u32 = 190;
/// The dots' colour.
const DOT_RGB: (u32, u32, u32) = (215, 250, 240);

impl Spinner {
    /// Draws the frame of tick `t`.
    fn draw(&mut self, t: u32) {
        let size = self.size;
        let cover = &mut self.cover;
        cover.fill(0);
        let c16 = (self.size * 8) as i32; // centre of the square, 1/16 pixel
        let r = self.radius as i32;
        let d = self.dot as i32;
        for i in 0..DOTS {
            let u = (t + CYCLE * 4 - i * DOT_DELAY) % CYCLE;
            let frac = (u * 1024 / CYCLE) as i32;
            // Eased position: speed 1 - 0.8·cos(2π·frac)
            let a = frac - sin_turn(frac) * 130 / 1024;
            let px = c16 + r * 16 * sin_turn(a) / 1024;
            let py = c16 - r * 16 * sin_turn(a + 256) / 1024;
            let reach = (d / 16 + 2) as i32;
            let (bx, by) = (px / 16, py / 16);
            for y in (by - reach).max(0)..=(by + reach).min(self.size as i32 - 1) {
                for x in (bx - reach).max(0)..=(bx + reach).min(self.size as i32 - 1) {
                    let dx = x * 16 + 8 - px;
                    let dy = y * 16 + 8 - py;
                    let dist = isqrt((dx * dx + dy * dy) as u32) as i32;
                    let cov = (d + 8 - dist).clamp(0, 16) as u8;
                    let slot = &mut cover[y as usize * self.size + x as usize];
                    *slot = (*slot).max(cov);
                }
            }
        }
        for y in 0..size {
            for x in 0..size {
                let c = self.cover[y * size + x] as u32;
                let (r, g, b) = DOT_RGB;
                self.screen.put(self.x0 + x, self.y0 + y, (r * c / 16) as u8, (g * c / 16) as u8, (b * c / 16) as u8);
            }
        }
    }
}
