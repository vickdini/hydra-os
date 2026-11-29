//! The keyboard lights (wave 12, Group CK): the USB report and PS/2 bytes, the PS/2 command
//! exchange (`kbd_led::Ps2Led`), input-server's `EV_LED` writes and `EVIOCGLED`, and
//! usb-driver's `SET_REPORT` request.

use crate::hid;
use crate::kbd_led::*;
use crate::xlate::{self, Answer, Translator, EV_KEY, EV_LED, EV_SYN};

/// One `struct input_event` (24 bytes).
fn ev(ty: u16, code: u16, value: i32) -> [u8; 24] {
    let mut e = [0u8; 24];
    e[..8].copy_from_slice(&1_700_000_000u64.to_le_bytes());
    e[16..18].copy_from_slice(&ty.to_le_bytes());
    e[18..20].copy_from_slice(&code.to_le_bytes());
    e[20..24].copy_from_slice(&value.to_le_bytes());
    e
}

fn evs(list: &[(u16, u16, i32)]) -> Vec<u8> {
    list.iter().flat_map(|&(t, c, v)| ev(t, c, v)).collect()
}

/// `_IOC(dir, 'E', nr, size)`.
fn ioc(dir: u64, nr: u64, size: u64) -> u64 {
    dir << 30 | size << 16 | 0x45 << 8 | nr
}

#[test]
fn usb_report_is_the_ev_led_order() {
    assert_eq!(usb_report(0), 0);
    assert_eq!(usb_report(LED_NUM), 0x01);
    assert_eq!(usb_report(LED_CAPS), 0x02);
    assert_eq!(usb_report(LED_SCROLL), 0x04);
    assert_eq!(usb_report(0xFF), 0x07, "only the three lights");
    assert_eq!(hid::led_report(LED_NUM | LED_CAPS), 0x03);
    assert_eq!(hid::led_report(0xF8), 0);
}

#[test]
fn set_report_request_bytes() {
    // bmRequestType 0x21 (host to device, class, interface), bRequest 0x09, wValue 0x0200
    assert_eq!(hid::SET_REPORT_TYPE, 0x21);
    assert_eq!(hid::SET_REPORT, 0x09);
    assert_eq!(hid::SET_REPORT_OUTPUT, 0x0200);
}

#[test]
fn ps2_byte_is_scroll_num_caps() {
    assert_eq!(ps2_byte(0), 0);
    assert_eq!(ps2_byte(LED_SCROLL), 1);
    assert_eq!(ps2_byte(LED_NUM), 2);
    assert_eq!(ps2_byte(LED_CAPS), 4);
    assert_eq!(ps2_byte(LED_NUM | LED_CAPS | LED_SCROLL), 7);
    assert_eq!(ps2_byte(LED_CAPS | LED_SCROLL), 5);
}

#[test]
fn apply_event_sets_and_clears() {
    assert_eq!(apply_event(0, 1, 1), LED_CAPS);
    assert_eq!(apply_event(LED_CAPS, 1, 0), 0);
    assert_eq!(apply_event(0, 0, 7), LED_NUM, "any non-zero value is on");
    assert_eq!(apply_event(LED_NUM, 2, 1), LED_NUM | LED_SCROLL);
    assert_eq!(apply_event(LED_NUM, 3, 1), LED_NUM, "compose and beyond: not ours");
}

#[test]
fn ps2_exchange_sends_ed_then_the_byte() {
    let mut p = Ps2Led::new();
    assert_eq!(p.request(LED_CAPS, 100), Some(PS2_SET_LEDS));
    assert_eq!(p.stage, Stage::Command);
    // The ACK of 0xED: the LED byte goes next
    assert_eq!(p.on_byte(PS2_ACK, 101), (true, Some(4)));
    assert_eq!(p.stage, Stage::Data);
    // The ACK of the byte: done
    assert_eq!(p.on_byte(PS2_ACK, 102), (true, None));
    assert_eq!(p.stage, Stage::Idle);
    assert_eq!(p.shown, Some(LED_CAPS));
    assert_eq!(p.acked, 1);
    // Asking for what it shows sends nothing
    assert_eq!(p.request(LED_CAPS, 103), None);
}

#[test]
fn ps2_change_during_an_exchange_follows_it() {
    let mut p = Ps2Led::new();
    assert_eq!(p.request(LED_CAPS, 0), Some(PS2_SET_LEDS));
    // Num Lock pressed before the keyboard answered: waits for the exchange
    assert_eq!(p.request(LED_CAPS | LED_NUM, 1), None);
    assert_eq!(p.on_byte(PS2_ACK, 2), (true, Some(4)), "the byte being sent is the old state");
    // Its ACK starts the next exchange with the new state
    assert_eq!(p.on_byte(PS2_ACK, 3), (true, Some(PS2_SET_LEDS)));
    assert_eq!(p.shown, Some(LED_CAPS));
    assert_eq!(p.on_byte(PS2_ACK, 4), (true, Some(6)));
    assert_eq!(p.on_byte(PS2_ACK, 5), (true, None));
    assert_eq!(p.shown, Some(LED_CAPS | LED_NUM));
    assert_eq!(p.acked, 2);
}

#[test]
fn ps2_scancodes_pass_and_stray_acks_are_taken() {
    let mut p = Ps2Led::new();
    // No exchange: keys pass, an ACK is never a key
    assert_eq!(p.on_byte(0x1E, 0), (false, None));
    assert_eq!(p.on_byte(0x9E, 0), (false, None));
    assert_eq!(p.on_byte(0xE0, 0), (false, None));
    assert_eq!(p.on_byte(PS2_ACK, 0), (true, None));
    assert_eq!(p.on_byte(PS2_RESEND, 0), (false, None), "a resend outside an exchange is not ours");
    // During one: a key typed before the ACK still passes
    p.request(LED_NUM, 0);
    assert_eq!(p.on_byte(0x1E, 1), (false, None));
    assert_eq!(p.stage, Stage::Command);
}

#[test]
fn ps2_resend_repeats_the_byte_then_gives_up() {
    let mut p = Ps2Led::new();
    p.request(LED_SCROLL, 0);
    assert_eq!(p.on_byte(PS2_RESEND, 1), (true, Some(PS2_SET_LEDS)));
    assert_eq!(p.on_byte(PS2_ACK, 2), (true, Some(1)));
    assert_eq!(p.on_byte(PS2_RESEND, 3), (true, Some(1)));
    assert_eq!(p.on_byte(PS2_RESEND, 4), (true, Some(1)));
    assert_eq!(p.on_byte(PS2_RESEND, 5), (true, None), "after {} resends the exchange ends", PS2_RESENDS);
    assert_eq!(p.stage, Stage::Idle);
    assert_eq!(p.shown, None);
    assert_eq!(p.failed, 1);
    // The next request tries again
    assert_eq!(p.request(LED_SCROLL, 6), Some(PS2_SET_LEDS));
}

#[test]
fn ps2_missing_keyboard_times_out_without_hanging() {
    let mut p = Ps2Led::new();
    assert_eq!(p.request(LED_CAPS, 1000), Some(PS2_SET_LEDS));
    // No answer; a request within the timeout waits
    assert_eq!(p.request(0, 1000 + PS2_TIMEOUT_TICKS - 1), None);
    // Overdue: given up, and the new state is sent from the start
    assert_eq!(p.request(0, 1000 + PS2_TIMEOUT_TICKS), Some(PS2_SET_LEDS));
    assert_eq!(p.failed, 1);
    // A controller that took no byte (the caller gives up at once)
    p.give_up();
    assert_eq!(p.failed, 2);
    assert_eq!(p.stage, Stage::Idle);
    p.give_up();
    assert_eq!(p.failed, 2, "nothing in progress: nothing more failed");
}

#[test]
fn ev_led_writes_change_the_lights() {
    let w = evs(&[(EV_LED, 1, 1), (EV_SYN, 0, 0)]);
    assert_eq!(xlate::led_write(&w, 0), LED_CAPS);
    let w = evs(&[(EV_LED, 0, 1), (EV_LED, 1, 0), (EV_LED, 2, 1), (EV_SYN, 0, 0)]);
    assert_eq!(xlate::led_write(&w, LED_CAPS), LED_NUM | LED_SCROLL);
    // Other events and other LED codes change nothing
    let w = evs(&[(EV_KEY, 30, 1), (EV_LED, 3, 1), (EV_LED, 8, 1)]);
    assert_eq!(xlate::led_write(&w, LED_NUM), LED_NUM);
    // A partial event at the end is ignored
    let mut w = evs(&[(EV_LED, 1, 1)]);
    w.extend_from_slice(&ev(EV_LED, 0, 1)[..20]);
    assert_eq!(xlate::led_write(&w, 0), LED_CAPS);
    assert_eq!(xlate::led_write(&[], 0x0F), 7, "nothing written: the state, masked");
}

#[test]
fn eviocgled_answers_the_keyboard_lights() {
    let mut t = Translator::new();
    assert_eq!(t.leds, 0);
    assert_eq!(xlate::ioctl(0, ioc(2, 0x19, 8), &t), Answer::Out { data: vec![0; 8], cap: 8, len: true });
    t.leds = LED_NUM | LED_CAPS;
    assert_eq!(xlate::ioctl(0, ioc(2, 0x19, 8), &t), Answer::Out { data: vec![3, 0, 0, 0, 0, 0, 0, 0], cap: 8, len: true });
    assert_eq!(xlate::ioctl(0, ioc(2, 0x19, 1), &t), Answer::Out { data: vec![3, 0, 0, 0, 0, 0, 0, 0], cap: 1, len: true });
    // The mice have no lights
    assert_eq!(xlate::ioctl(1, ioc(2, 0x19, 8), &t), Answer::Out { data: vec![0; 8], cap: 8, len: true });
    // Sound and switch states stay empty
    assert_eq!(xlate::ioctl(0, ioc(2, 0x1a, 8), &t), Answer::Out { data: vec![0; 8], cap: 8, len: true });
}

#[test]
fn the_lights_are_not_in_the_kept_state() {
    // A restarted input-server reads them from the kernel (the kept layout is unchanged)
    let mut t = Translator::new();
    t.leds = LED_CAPS;
    let r = Translator::restore(&t.save()).unwrap();
    assert_eq!(r.leds, 0);
}

#[test]
fn ev_led_writes_keep_hydras_scroll_lock() {
    // KWin writes all three lights; Scroll Lock is toggled by its key in the kernel
    assert_eq!(merge_write(0, LED_CAPS | LED_SCROLL), LED_CAPS);
    assert_eq!(merge_write(LED_SCROLL, 0), LED_SCROLL);
    assert_eq!(merge_write(LED_SCROLL, LED_NUM), LED_NUM | LED_SCROLL);
    assert_eq!(merge_write(LED_NUM | LED_CAPS, LED_NUM), LED_NUM);
}

#[test]
fn the_screen_owner_decides_what_shows() {
    let s = LED_NUM | LED_CAPS | LED_SCROLL;
    assert_eq!(shown(true, s, false), s, "the session's lights while it shows");
    assert_eq!(shown(true, 0xFF, true), 7);
    assert_eq!(shown(false, s, false), 0, "the console keeps no Caps or Num Lock");
    assert_eq!(shown(false, s, true), LED_SCROLL, "the console's scrollback freeze");
    assert_eq!(shown(false, 0, true), LED_SCROLL);
}

#[test]
fn scroll_lock_toggles_once_per_press() {
    // press, typematic repeats, release, press again
    let mut k = ScrollKey::default();
    let mut toggles = 0;
    for b in [SCROLL_MAKE, SCROLL_MAKE, SCROLL_MAKE, SCROLL_BREAK, SCROLL_MAKE, SCROLL_BREAK] {
        match k.step(b, false, false) {
            ScrollAction::Lock { toggle } => toggles += toggle as u32,
            other => panic!("{other:?}"),
        }
    }
    assert_eq!(toggles, 2);
    assert!(!k.held);
    // Other bytes change nothing
    assert_eq!(k.step(0x1E, false, false), ScrollAction::Other);
    assert_eq!(k.step(0x3A, false, true), ScrollAction::Other);
    // The Scroll Lock light is USB bit 0x04 and PS/2 bit 0x01
    assert_eq!(usb_report(LED_SCROLL), 0x04);
    assert_eq!(ps2_byte(LED_SCROLL), 0x01);
}

#[test]
fn ctrl_scroll_lock_traces_once_per_press() {
    let mut k = ScrollKey::default();
    assert_eq!(k.step(SCROLL_MAKE, false, true), ScrollAction::Trace);
    // typematic repeats of the hot key, even with Ctrl let go meanwhile: no key, no toggle
    assert_eq!(k.step(SCROLL_MAKE, false, true), ScrollAction::Swallow);
    assert_eq!(k.step(SCROLL_MAKE, false, false), ScrollAction::Swallow);
    assert_eq!(k.step(SCROLL_BREAK, false, false), ScrollAction::Swallow);
    // then plain Scroll Lock is the lock key again
    assert_eq!(k.step(SCROLL_MAKE, false, false), ScrollAction::Lock { toggle: true });
    // Ctrl pressed while the lock key is held: its repeats stay the lock key's
    assert_eq!(k.step(SCROLL_MAKE, false, true), ScrollAction::Lock { toggle: false });
    assert_eq!(k.step(SCROLL_BREAK, false, true), ScrollAction::Lock { toggle: false });
}

#[test]
fn ctrl_break_is_not_scroll_lock() {
    // Ctrl+Break sends E0 46 / E0 C6: neither the lock nor tracing
    let mut k = ScrollKey::default();
    assert_eq!(k.step(SCROLL_MAKE, true, true), ScrollAction::Other);
    assert_eq!(k.step(SCROLL_MAKE, true, false), ScrollAction::Other);
    assert_eq!(k.step(SCROLL_BREAK, true, false), ScrollAction::Other);
    assert_eq!(k, ScrollKey::default());
}
