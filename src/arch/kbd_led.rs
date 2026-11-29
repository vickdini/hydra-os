//! # Keyboard lights: the bytes and the PS/2 command exchange (wave 12, Group CK)
//!
//! The pure part of the keyboard lights (host-tested in `tests/host-w12-ck`). The state is
//! Linux's `EV_LED` bit order, which is also the USB boot keyboard's output report: bit 0
//! Num Lock, bit 1 Caps Lock, bit 2 Scroll Lock ([`LED_NUM`], [`LED_CAPS`],
//! [`LED_SCROLL`]). The kernel keeps it (`arch/keyboard.rs`), so a restart of input-server
//! or usb-driver puts the lights back as they were.
//!
//! - **USB:** the 1-byte boot-protocol output report ([`usb_report`]) in a HID
//!   `SET_REPORT` (usb-driver).
//! - **PS/2:** command `0xED`, then the LED byte ([`ps2_byte`]: Scroll 1, Num 2, Caps 4),
//!   each answered by `0xFA` (ACK) or `0xFE` (resend). [`Ps2Led`] runs that exchange from
//!   the keyboard interrupt: the caller writes the bytes it returns to port `0x60` and hands
//!   it every byte the keyboard sends; a keyboard that never answers costs one timeout,
//!   never a hang.

/// Num Lock (`LED_NUML`, bit 0).
pub const LED_NUM: u8 = 1;
/// Caps Lock (`LED_CAPSL`, bit 1).
pub const LED_CAPS: u8 = 2;
/// Scroll Lock (`LED_SCROLLL`, bit 2).
pub const LED_SCROLL: u8 = 4;
/// The lights a keyboard has.
pub const LED_MASK: u8 = 7;

/// The PS/2 "set LEDs" command.
pub const PS2_SET_LEDS: u8 = 0xED;
/// The keyboard's acknowledgement.
pub const PS2_ACK: u8 = 0xFA;
/// The keyboard asks for the last byte again.
pub const PS2_RESEND: u8 = 0xFE;
/// How long the keyboard has to answer a byte (timer ticks of 10 ms).
pub const PS2_TIMEOUT_TICKS: u64 = 10;
/// Resends asked for before the exchange is given up.
pub const PS2_RESENDS: u8 = 3;

/// The USB boot keyboard output report of state `leds` (the same bit order).
pub fn usb_report(leds: u8) -> u8 {
    leds & LED_MASK
}

/// The PS/2 LED byte of state `leds`: Scroll Lock 1, Num Lock 2, Caps Lock 4.
pub fn ps2_byte(leds: u8) -> u8 {
    (if leds & LED_SCROLL != 0 { 1 } else { 0 }) | (if leds & LED_NUM != 0 { 2 } else { 0 }) | (if leds & LED_CAPS != 0 { 4 } else { 0 })
}

/// The state with Linux `EV_LED` event `code` set to `value` (codes above Scroll Lock:
/// unchanged; any non-zero value turns a light on, as Linux's input core).
pub fn apply_event(leds: u8, code: u16, value: i32) -> u8 {
    if code > 2 {
        return leds;
    }
    let bit = 1u8 << code;
    if value != 0 {
        leds | bit
    } else {
        leds & !bit
    }
}

/// The session's lights after an `EV_LED` write that asked for `written`: Num and Caps
/// Lock as written, Scroll Lock as it was (Hydra toggles it with its key: KWin's keymap
/// usually has no Scroll Lock indicator and would always write it off).
pub fn merge_write(session: u8, written: u8) -> u8 {
    (written & (LED_NUM | LED_CAPS)) | (session & LED_SCROLL)
}

/// The lights the keyboards show: the screen owner's, as Linux's virtual terminals (the
/// session's while it shows, else the text console's: only its Scroll Lock, the
/// scrollback freeze).
pub fn shown(session_shows: bool, session: u8, console_scroll: bool) -> u8 {
    if session_shows {
        session & LED_MASK
    } else if console_scroll {
        LED_SCROLL
    } else {
        0
    }
}

/// The Scroll Lock key's set-1 make and break codes.
pub const SCROLL_MAKE: u8 = 0x46;
/// See [`SCROLL_MAKE`].
pub const SCROLL_BREAK: u8 = 0xC6;

/// The Scroll Lock key's state: held as the lock key, or held as Ctrl+Scroll Lock (the
/// syscall-tracing hot key). One state for every keyboard.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ScrollKey {
    /// Held as the lock key.
    pub held: bool,
    /// Held as the tracing hot key (its repeats and release are no keys).
    pub trace: bool,
}

/// What a byte means for the Scroll Lock key.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ScrollAction {
    /// Not the Scroll Lock key (another key, or `E0 46`, Ctrl+Break).
    Other,
    /// Ctrl+Scroll Lock pressed: toggle syscall tracing; the byte is no key.
    Trace,
    /// A repeat or the release of the tracing hot key: no key.
    Swallow,
    /// The lock key (passed on as a key).
    Lock {
        /// Its press toggles the lock now (once per press: a PS/2 keyboard repeats the make
        /// code while the key is held).
        toggle: bool,
    },
}

impl ScrollKey {
    /// Byte `b` (after an `0xE0` prefix: `after_e0`), with Ctrl held (`ctrl`).
    pub fn step(&mut self, b: u8, after_e0: bool, ctrl: bool) -> ScrollAction {
        if after_e0 || (b != SCROLL_MAKE && b != SCROLL_BREAK) {
            return ScrollAction::Other;
        }
        if b == SCROLL_BREAK {
            if core::mem::take(&mut self.trace) {
                return ScrollAction::Swallow;
            }
            self.held = false;
            return ScrollAction::Lock { toggle: false };
        }
        if self.trace {
            return ScrollAction::Swallow;
        }
        if self.held {
            return ScrollAction::Lock { toggle: false };
        }
        if ctrl {
            self.trace = true;
            return ScrollAction::Trace;
        }
        self.held = true;
        ScrollAction::Lock { toggle: true }
    }
}

/// Where the PS/2 exchange is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Stage {
    /// Nothing sent.
    Idle,
    /// `0xED` sent; its ACK awaited.
    Command,
    /// The LED byte sent; its ACK awaited.
    Data,
}

/// The PS/2 keyboard's side of the lights: what it was asked for, what it confirmed.
#[derive(Clone, Copy, Debug)]
pub struct Ps2Led {
    /// The state wanted.
    pub want: u8,
    /// The state the keyboard acknowledged last (`None`: not known).
    pub shown: Option<u8>,
    /// The exchange in progress.
    pub stage: Stage,
    /// The state being sent.
    sending: u8,
    /// When the keyboard's answer is overdue (ticks).
    deadline: u64,
    resends: u8,
    /// Exchanges completed (both bytes acknowledged).
    pub acked: u64,
    /// Exchanges given up (no answer in time, too many resends, a controller that took
    /// no byte).
    pub failed: u64,
}

impl Ps2Led {
    /// Nothing wanted, nothing known.
    pub const fn new() -> Self {
        Self { want: 0, shown: None, stage: Stage::Idle, sending: 0, deadline: 0, resends: 0, acked: 0, failed: 0 }
    }

    /// The lights should show `leds` (at tick `now`): the byte to write to the keyboard
    /// now, if any. An exchange in progress picks the new state up when it ends; one that
    /// is overdue is given up first.
    pub fn request(&mut self, leds: u8, now: u64) -> Option<u8> {
        self.want = leds & LED_MASK;
        if self.stage != Stage::Idle {
            if now < self.deadline {
                return None;
            }
            self.give_up();
        }
        if self.shown == Some(self.want) {
            return None;
        }
        self.start(now)
    }

    /// Starts sending the wanted state.
    fn start(&mut self, now: u64) -> Option<u8> {
        self.stage = Stage::Command;
        self.sending = self.want;
        self.deadline = now + PS2_TIMEOUT_TICKS;
        self.resends = 0;
        Some(PS2_SET_LEDS)
    }

    /// Ends the exchange without an answer (the keyboard's lights are then not known).
    pub fn give_up(&mut self) {
        if self.stage != Stage::Idle {
            self.failed += 1;
        }
        self.stage = Stage::Idle;
        self.shown = None;
    }

    /// A byte the keyboard sent (at tick `now`): whether it was part of the exchange (not a
    /// scancode), and the byte to write next, if any. `0xFA` is always taken: no set-1 key
    /// sends it, and a late ACK must not become a key.
    pub fn on_byte(&mut self, b: u8, now: u64) -> (bool, Option<u8>) {
        match (b, self.stage) {
            (PS2_ACK, Stage::Command) => {
                self.stage = Stage::Data;
                self.deadline = now + PS2_TIMEOUT_TICKS;
                (true, Some(ps2_byte(self.sending)))
            }
            (PS2_ACK, Stage::Data) => {
                self.stage = Stage::Idle;
                self.shown = Some(self.sending);
                self.acked += 1;
                // Asked for something else meanwhile: send that too
                let next = if self.want != self.sending { self.start(now) } else { None };
                (true, next)
            }
            (PS2_ACK, Stage::Idle) => (true, None),
            (PS2_RESEND, Stage::Command | Stage::Data) => {
                self.resends += 1;
                if self.resends > PS2_RESENDS {
                    self.give_up();
                    return (true, None);
                }
                self.deadline = now + PS2_TIMEOUT_TICKS;
                (true, Some(if self.stage == Stage::Command { PS2_SET_LEDS } else { ps2_byte(self.sending) }))
            }
            _ => (false, None),
        }
    }
}

impl Default for Ps2Led {
    fn default() -> Self {
        Self::new()
    }
}

// Host tests: tests/host-w12-ck compiles this file with them (wave 12, Group CK)
