//! wave15 GQ: the quiet start and shutdown (`src/video/splash.rs`): the shutdown screen,
//! Esc from the keyboard interrupt, the logo held for a desktop session's first picture,
//! the breadcrumbs' screen rule. A binary of its own: another file's panic tests leave the
//! console panicked for good, which turns the shutdown screen off.

mod common;

use common::*;
use core::sync::atomic::{AtomicU32, Ordering};
use k::video::console as vc;
use k::video::splash;

/// The kernel's status word for the hold (a static, as the kernel's status page).
static WORD: AtomicU32 = AtomicU32::new(0);

fn cell_lit(mem: &[u8], stride: usize, col: usize, row: usize) -> bool {
    (0..16).any(|y| (0..8).any(|x| px(mem, stride, col * 8 + x, row * 16 + y)[..3] != [0, 0, 0]))
}

/// Pixels of the text colour (225, 230, 235) in rows `y0..y1`.
fn text_px(mem: &[u8], w: usize, y0: usize, y1: usize) -> usize {
    (y0..y1).flat_map(|y| (0..w).map(move |x| (x, y))).filter(|&(x, y)| px(mem, w, x, y)[..3] == [225, 230, 235]).count()
}

/// The dots' square on a 320x240 screen (see `splash::show`): green channel values.
fn dots(mem: &[u8]) -> Vec<u8> {
    (173..201).flat_map(|y| (146..174).map(move |x| (x, y))).map(|(x, y)| px(mem, 320, x, y)[1]).collect()
}

fn quiet_boot() {
    fake::with(|s| {
        s.fwcfg.remove("opt/hydra/boot");
    });
    splash::decide();
}

#[test]
fn the_firmware_screen_is_cleared_for_the_logo_and_crumbs_wait_for_messages() {
    let _g = setup();
    quiet_boot();
    assert!(uefi_fake::take().clears >= 1, "the start menu's text goes");
    assert!(!splash::messages_on_screen());
    fake::with(|s| s.fwcfg.insert("opt/hydra/boot".into(), b"debug".to_vec()));
    splash::decide();
    assert_eq!(uefi_fake::take().clears, 0, "messages: the screen stays");
    assert!(splash::messages_on_screen());
    // No splash task for a boot with messages; one for a quiet boot
    splash::start_task();
    quiet_boot();
    splash::start_task();
}

#[test]
fn the_shutdown_screen_logo_text_and_esc() {
    let _g = setup();
    let mem = video(320, 240);
    // A boot with messages: the shutdown keeps the text console
    fake::with(|s| s.fwcfg.insert("opt/hydra/boot".into(), b"shell".to_vec()));
    splash::decide();
    assert!(!splash::shutdown_wanted());
    assert!(!splash::shutdown_screen("Shutting down", true));
    // A quiet boot whose desktop took the screen and gave it back for the shutdown
    quiet_boot();
    splash::start();
    k::console::enable_standalone_video(true);
    vc::release_display().unwrap();
    assert!(!splash::is_active());
    vc::reclaim_display();
    k::console::print_raw("[power] Committing the pool...\n");
    assert!(splash::shutdown_wanted());
    assert!(splash::shutdown_screen("Shutting down", true));
    assert!(splash::is_active());
    // The logo, the text line under the dots, no console text
    assert!((90..230).any(|x| (50..150).any(|y| px(mem, 320, x, y)[..3] != [0, 0, 0])), "the logo");
    assert!(text_px(mem, 320, 205, 225) > 50, "the text line");
    assert!(!cell_lit(mem, 320, 0, 0));
    // The dots move; no timeout brings the text back during a shutdown
    let first = dots(mem);
    for _ in 0..15_002 {
        splash::tick();
    }
    splash::poll();
    assert!(splash::is_active());
    assert_ne!(dots(mem), first);
    // The stick question: new text, the dots stop and go black
    let before = text_px(mem, 320, 205, 225);
    assert!(splash::shutdown_screen("Remove the USB stick, then press Enter.", false));
    assert_ne!(text_px(mem, 320, 205, 225), before);
    assert!(dots(mem).iter().all(|&g| g == 0));
    splash::tick();
    splash::tick();
    assert!(dots(mem).iter().all(|&g| g == 0), "stopped");
    // A text wider than the screen is cut, not wrapped
    assert!(splash::shutdown_screen(&"x".repeat(100), false));
    // Esc (the keyboard interrupt): the text console for the rest of the shutdown
    assert!(splash::escape_pressed());
    assert!(splash::is_active(), "switched by the task");
    splash::poll();
    assert!(!splash::is_active());
    assert!(cell_lit(mem, 320, 0, 0), "the console shows");
    assert!(!splash::shutdown_wanted());
    assert!(!splash::shutdown_screen("Restarting", true));
    assert!(!splash::escape_pressed(), "no logo: Esc is an ordinary key");
    // Without the scheduler (the emergency shell) nothing shows either
    quiet_boot();
    fake::with(|s| s.scheduler_inactive = true);
    assert!(!splash::shutdown_screen("Shutting down", true));
    fake::with(|s| s.scheduler_inactive = false);
}

#[test]
fn the_shutdown_during_the_boot_logo_only_adds_the_text() {
    let _g = setup();
    let mem = video(320, 240);
    quiet_boot();
    splash::start();
    assert_eq!(text_px(mem, 320, 205, 225), 0);
    assert!(splash::shutdown_screen("Restarting", true));
    assert!(text_px(mem, 320, 205, 225) > 30);
    // The console's Esc (read_key's) as the interrupt's: the text for the rest of it
    splash::request_reveal();
    splash::poll();
    assert!(!splash::is_active());
    assert!(!splash::shutdown_wanted());
}

#[test]
fn the_logo_is_held_until_the_session_draws() {
    let _g = setup();
    let mem = video(320, 240);
    // Nothing to hold without the logo
    WORD.store(7, Ordering::SeqCst);
    assert!(!splash::hold_for_session(&WORD));
    assert_eq!(WORD.load(Ordering::SeqCst), 0);
    quiet_boot();
    splash::start();
    k::console::enable_standalone_video(true);
    // The session takes the screen (ipc::screen: hold, then lend): the dots go on
    assert!(splash::hold_for_session(&WORD));
    assert_eq!(WORD.load(Ordering::SeqCst), 1);
    vc::release_display().unwrap();
    assert!(splash::is_active() && splash::is_held());
    let first = dots(mem);
    splash::tick();
    splash::tick();
    assert_ne!(dots(mem), first, "the dots still move");
    // No reveal timeout while held
    for _ in 0..5_000 {
        splash::tick();
    }
    assert!(splash::is_held());
    // The service's first real picture: it asks (2), the next tick stops the dots (0)
    WORD.store(2, Ordering::SeqCst);
    splash::tick();
    assert!(!splash::is_active() && !splash::is_held());
    assert_eq!(WORD.load(Ordering::SeqCst), 0);
    let now = dots(mem);
    splash::tick();
    assert_eq!(dots(mem), now, "stopped");
    assert!(vc::display_released(), "the session owns the screen");
    vc::reclaim_display();
}

#[test]
fn a_hold_ends_after_two_minutes_or_with_the_console() {
    let _g = setup();
    video(320, 240);
    quiet_boot();
    splash::start();
    k::console::enable_standalone_video(true);
    assert!(splash::hold_for_session(&WORD));
    vc::release_display().unwrap();
    // A session that never draws: the hold ends after 120 s
    for _ in 0..11_999 {
        splash::tick();
    }
    assert!(splash::is_held());
    splash::tick();
    assert!(!splash::is_held());
    assert_eq!(WORD.load(Ordering::SeqCst), 0);
    vc::reclaim_display();
    // Again; the console takes the screen back (Ctrl+Alt+F1, the service gone)
    quiet_boot();
    splash::start();
    assert!(splash::hold_for_session(&WORD));
    vc::release_display().unwrap();
    splash::end_hold();
    assert!(!splash::is_active());
    assert_eq!(WORD.load(Ordering::SeqCst), 0);
    splash::end_hold(); // nothing held: nothing happens
    vc::reclaim_display();
}

static SWITCHED: AtomicU32 = AtomicU32::new(0);
fn switch_to_console() {
    SWITCHED.fetch_add(1, Ordering::SeqCst);
}

#[test]
fn esc_during_a_hold_switches_like_ctrl_alt_f1() {
    let _g = setup();
    let mem = video(320, 240);
    quiet_boot();
    splash::start();
    k::console::enable_standalone_video(true);
    assert!(splash::hold_for_session(&WORD));
    vc::release_display().unwrap();
    // The compositor's take does not end a held logo
    splash::compositor_took();
    assert!(splash::is_held());
    splash::set_console_switch(switch_to_console);
    let n = SWITCHED.load(Ordering::SeqCst);
    assert!(splash::escape_pressed());
    splash::poll();
    assert_eq!(SWITCHED.load(Ordering::SeqCst), n + 1);
    assert!(!splash::is_active());
    assert_eq!(WORD.load(Ordering::SeqCst), 0);
    // (ipc::screen then reclaims the screen: the console's text shows)
    vc::reclaim_display();
    k::console::redraw_from_scrollback();
    let _ = mem;
}

#[test]
fn after_esc_at_boot_the_text_is_held_for_the_session() {
    let _g = setup();
    video(320, 240);
    quiet_boot();
    splash::start();
    k::console::enable_standalone_video(true);
    // Esc: the text comes back, and a shutdown of this session keeps it (review item 3)
    assert!(splash::shutdown_wanted());
    assert!(splash::escape_pressed());
    splash::poll();
    assert!(!splash::is_active() && !vc::display_released());
    assert!(!splash::shutdown_wanted(), "Esc at boot: text at shutdown too");
    // The session takes the screen: held behind the text until its first real picture
    assert!(splash::hold_for_session(&WORD));
    assert_eq!(WORD.load(Ordering::SeqCst), 1);
    vc::release_display().unwrap();
    assert!(splash::is_held());
    for _ in 0..1_000 {
        splash::tick();
    }
    assert!(splash::is_held());
    WORD.store(2, Ordering::SeqCst);
    splash::tick();
    assert!(!splash::is_held());
    assert_eq!(WORD.load(Ordering::SeqCst), 0);
    // Only the first session after the Esc: a later take is not held
    assert!(!splash::hold_for_session(&WORD));
    vc::reclaim_display();
}

#[test]
fn the_timeout_reveal_is_not_lost_and_not_forced_over_a_session() {
    let _g = setup();
    video(320, 240);
    quiet_boot();
    splash::start();
    k::console::enable_standalone_video(true);
    // 50 s of logo, then held past the 150 s mark: no reveal while held
    for _ in 0..5_000 {
        splash::tick();
    }
    assert!(splash::hold_for_session(&WORD));
    vc::release_display().unwrap();
    for _ in 0..11_000 {
        splash::tick();
    }
    assert!(splash::is_held());
    splash::poll();
    assert!(splash::is_held(), "no reveal over the session");
    // The session draws: the hold ends; the logo is gone with it, nothing to reveal
    WORD.store(2, Ordering::SeqCst);
    splash::tick();
    assert!(!splash::is_held() && !splash::is_active());
    vc::reclaim_display();
    // A logo that is never held: the reveal comes at 150 s (once), and the timeout reveal
    // keeps a later shutdown on the logo (only Esc asks for text)
    quiet_boot();
    splash::start();
    for _ in 0..15_000 {
        splash::tick();
    }
    splash::poll();
    assert!(!splash::is_active(), "revealed at 150 s");
    assert!(splash::shutdown_wanted());
    // A reveal due when a hold begins before the poll: the session is not covered
    quiet_boot();
    splash::start();
    for _ in 0..15_000 {
        splash::tick();
    }
    assert!(splash::hold_for_session(&WORD));
    vc::release_display().unwrap();
    splash::poll();
    assert!(splash::is_held(), "the timeout reveal does not end a hold");
    WORD.store(2, Ordering::SeqCst);
    splash::tick();
    vc::reclaim_display();
}
