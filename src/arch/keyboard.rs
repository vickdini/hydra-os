//! # Architecture Layer: 8042 PS/2 Keyboard Controller & Input Decoder
//!
//! Provides bare-metal driver support for standard PS/2 keyboards, Scancode Set 1 decoding,
//! interrupt ring buffering, and hotkey combinations.
//!
//! ## Architectural Role & Design Rationale
//!
//! To support interactive shell operations and graphical terminals following UEFI `ExitBootServices`,
//! Hydra OS requires an autonomous keyboard driver. The 8042 PS/2 controller generates IRQ 1 (IDT vector 33)
//! whenever a key press or release scancode is ready on I/O port `0x60`. The driver processes Scancode Set 1,
//! maintains Shift/Ctrl/Alt modifier states, and pushes decoded `Key` events onto an internal ring buffer.
//!
//! ## Key Types & Interfaces
//!
//! - `init`: Flushes the 8042 output buffer and enables keyboard scanning with IRQ 1 generation.
//! - `read_key`: Non-blocking poll for the next decoded `Key`.
//! - `get_key`: Blocking read that halts the CPU (`HLT`) until a key arrives.
//! - `on_keyboard_irq`: Interrupt Service Routine invoked on IRQ 1.
//! - `process_scancode`: Decodes raw Scancode Set 1 bytes into ASCII and special key symbols.
//!
//! ## Hardware & Dependency Context
//!
//! - Privilege Level: Ring 0 interrupt service routine and driver routines.
//! - I/O Ports: Data port `0x60`, Status/Command port `0x64`.
//! - Concurrency: Thread-safe via spinlocks and atomic flags.

use core::sync::atomic::{AtomicBool, Ordering};
use spin::Mutex;
use uefi::proto::console::text::{Key, ScanCode};
use uefi::Char16;
use x86_64::instructions::port::Port;

const KEY_BUFFER_CAPACITY: usize = 1024;

struct KeyRingBuffer {
    buffer: [Option<Key>; KEY_BUFFER_CAPACITY],
    head: usize,
    tail: usize,
    count: usize,
}

impl KeyRingBuffer {
    /// Creates a new empty circular key ring buffer.
    ///
    /// # Returns
    ///
    /// An empty `KeyRingBuffer` instance with initialized head and tail indices.
    ///
    /// # Panics
    ///
    /// *Guaranteed to never panic under normal execution.*
    pub const fn new() -> Self {
        Self {
            buffer: [None; KEY_BUFFER_CAPACITY],
            head: 0,
            tail: 0,
            count: 0,
        }
    }

    /// Pushes a decoded key event into the circular ring buffer.
    ///
    /// If the ring buffer is at full capacity (`KEY_BUFFER_CAPACITY`), the incoming
    /// keystroke is dropped to prevent unbounded allocation and memory overflow.
    ///
    /// # Arguments
    ///
    /// * `key` - Decoded keyboard event (`Key::Printable` or `Key::Special`) to append.
    ///
    /// # Panics
    ///
    /// *Guaranteed to never panic under normal execution.*
    pub fn push(&mut self, key: Key) {
        if self.count < KEY_BUFFER_CAPACITY {
            self.buffer[self.tail] = Some(key);
            self.tail = (self.tail + 1) % KEY_BUFFER_CAPACITY;
            self.count += 1;
        }
    }

    /// Pops the next available keystroke from the ring buffer.
    ///
    /// # Returns
    ///
    /// `Some(Key)` containing the oldest unread keystroke if available, or `None` if empty.
    ///
    /// # Panics
    ///
    /// *Guaranteed to never panic under normal execution.*
    pub fn pop(&mut self) -> Option<Key> {
        if self.count == 0 {
            None
        } else {
            let key = self.buffer[self.head].take();
            self.head = (self.head + 1) % KEY_BUFFER_CAPACITY;
            self.count -= 1;
            key
        }
    }

    /// Checks whether the ring buffer contains any unconsumed key events.
    ///
    /// # Returns
    ///
    /// `true` if the ring buffer contains zero keys; `false` otherwise.
    ///
    /// # Panics
    ///
    /// *Guaranteed to never panic under normal execution.*
    #[allow(dead_code)]
    pub fn is_empty(&self) -> bool {
        self.count == 0
    }
}

static SHIFT_HELD: AtomicBool = AtomicBool::new(false);
static CTRL_HELD: AtomicBool = AtomicBool::new(false);
static EXTENDED_PREFIX: AtomicBool = AtomicBool::new(false);
static KEYBOARD_LOCK: Mutex<()> = Mutex::new(());
static KEY_BUFFER: Mutex<KeyRingBuffer> = Mutex::new(KeyRingBuffer::new());

/// Processes a single raw Scancode Set 1 byte and updates modifier states.
///
/// Decodes make codes (key press) and break codes (key release). Handles extended
/// multi-byte prefix sequences (`0xE0`), shift tracking (`Shift_L`, `Shift_R`),
/// and control key modifiers (`Ctrl_L`) to generate translated ASCII characters
/// or special navigation key events.
///
/// # Arguments
///
/// * `scancode` - The raw 8-bit scancode received from the 8042 PS/2 controller data port `0x60`.
///
/// # Returns
///
/// `Some(Key)` containing a decoded printable character (`Key::Printable`) or navigation
/// keycode (`Key::Special`) if the scancode completes an action; `None` if the scancode
/// represents an intermediate escape prefix, key release, or unmapped scan sequence.
///
/// # Panics
///
/// *Guaranteed to never panic under normal execution.*
pub fn process_scancode(scancode: u8) -> Option<Key> {
    if scancode == 0xE0 {
        EXTENDED_PREFIX.store(true, Ordering::SeqCst);
        return None;
    }

    let is_extended = EXTENDED_PREFIX.swap(false, Ordering::SeqCst);
    let is_break = (scancode & 0x80) != 0;
    let make_code = scancode & 0x7F;

    if is_break {
        // Key release
        match make_code {
            0x2A | 0x36 => SHIFT_HELD.store(false, Ordering::SeqCst),
            0x1D => CTRL_HELD.store(false, Ordering::SeqCst),
            _ => {}
        }
        return None;
    }

    // Key press (Make)
    match make_code {
        0x2A | 0x36 => {
            SHIFT_HELD.store(true, Ordering::SeqCst);
            return None;
        }
        0x1D => {
            CTRL_HELD.store(true, Ordering::SeqCst);
            return None;
        }
        _ => {}
    }

    let shift = SHIFT_HELD.load(Ordering::SeqCst);
    let ctrl = CTRL_HELD.load(Ordering::SeqCst);

    if is_extended {
        // Extended keys (arrows, navigation)
        return match make_code {
            0x48 => Some(Key::Special(ScanCode(1))),  // Up
            0x50 => Some(Key::Special(ScanCode(2))),  // Down
            0x4D => Some(Key::Special(ScanCode(3))),  // Right
            0x4B => Some(Key::Special(ScanCode(4))),  // Left
            0x47 => Some(Key::Special(ScanCode(5))),  // Home
            0x4F => Some(Key::Special(ScanCode(6))),  // End
            0x53 => Some(Key::Special(ScanCode(8))),  // Delete
            0x49 => Some(Key::Special(ScanCode(9))),  // PageUp
            0x51 => Some(Key::Special(ScanCode(10))), // PageDown
            _ => None,
        };
    }

    // Standard Scancode Set 1 decoding
    let ch: Option<char> = match make_code {
        0x01 => Some('\x1B'), // Escape
        0x02 => Some(if shift { '!' } else { '1' }),
        0x03 => Some(if shift { '@' } else { '2' }),
        0x04 => Some(if shift { '#' } else { '3' }),
        0x05 => Some(if shift { '$' } else { '4' }),
        0x06 => Some(if shift { '%' } else { '5' }),
        0x07 => Some(if shift { '^' } else { '6' }),
        0x08 => Some(if shift { '&' } else { '7' }),
        0x09 => Some(if shift { '*' } else { '8' }),
        0x0A => Some(if shift { '(' } else { '9' }),
        0x0B => Some(if shift { ')' } else { '0' }),
        0x0C => Some(if shift { '_' } else { '-' }),
        0x0D => Some(if shift { '+' } else { '=' }),
        0x0E => Some('\x08'), // Backspace
        0x0F => Some('\t'),   // Tab
        0x10 => Some(if shift { 'Q' } else { 'q' }),
        0x11 => Some(if shift { 'W' } else { 'w' }),
        0x12 => Some(if shift { 'E' } else { 'e' }),
        0x13 => Some(if shift { 'R' } else { 'r' }),
        0x14 => Some(if shift { 'T' } else { 't' }),
        0x15 => Some(if shift { 'Y' } else { 'y' }),
        0x16 => Some(if shift { 'U' } else { 'u' }),
        0x17 => Some(if shift { 'I' } else { 'i' }),
        0x18 => Some(if shift { 'O' } else { 'o' }),
        0x19 => Some(if shift { 'P' } else { 'p' }),
        0x1A => Some(if shift { '{' } else { '[' }),
        0x1B => Some(if shift { '}' } else { ']' }),
        0x1C => Some('\r'), // Enter
        0x1E => Some(if shift { 'A' } else { 'a' }),
        0x1F => Some(if shift { 'S' } else { 's' }),
        0x20 => Some(if shift { 'D' } else { 'd' }),
        0x21 => Some(if shift { 'F' } else { 'f' }),
        0x22 => Some(if shift { 'G' } else { 'g' }),
        0x23 => Some(if shift { 'H' } else { 'h' }),
        0x24 => Some(if shift { 'J' } else { 'j' }),
        0x25 => Some(if shift { 'K' } else { 'k' }),
        0x26 => Some(if shift { 'L' } else { 'l' }),
        0x27 => Some(if shift { ':' } else { ';' }),
        0x28 => Some(if shift { '"' } else { '\'' }),
        0x29 => Some(if shift { '~' } else { '`' }),
        0x2B => Some(if shift { '|' } else { '\\' }),
        0x2C => Some(if shift { 'Z' } else { 'z' }),
        0x2D => Some(if shift { 'X' } else { 'x' }),
        0x2E => Some(if shift { 'C' } else { 'c' }),
        0x2F => Some(if shift { 'V' } else { 'v' }),
        0x30 => Some(if shift { 'B' } else { 'b' }),
        0x31 => Some(if shift { 'N' } else { 'n' }),
        0x32 => Some(if shift { 'M' } else { 'm' }),
        0x33 => Some(if shift { '<' } else { ',' }),
        0x34 => Some(if shift { '>' } else { '.' }),
        0x35 => Some(if shift { '?' } else { '/' }),
        0x39 => Some(' '), // Space
        _ => None,
    };

    if let Some(mut c) = ch {
        if ctrl && c.is_ascii_alphabetic() {
            // ASCII Control Code 1..26 for Ctrl+A .. Ctrl+Z
            let ascii_val = (c.to_ascii_uppercase() as u8) - b'@';
            c = ascii_val as char;
        }
        if let Ok(c16) = Char16::try_from(c) {
            return Some(Key::Printable(c16));
        }
    }

    None
}

/// Ctrl and Alt held on the console (for the Ctrl+Alt+F2 display switch).
static CONSOLE_CTRL: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);
static CONSOLE_ALT: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);

/// Set by F12; the timer interrupt prints the task list (see `Scheduler::dump_tasks`).
pub static TASK_DUMP_REQUESTED: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);

/// Handles hardware keyboard interrupts triggered on IRQ 1 (IDT Vector 33).
///
/// Reads the scancode from 8042 data port `0x60`, intercepts global hotkeys (such as F12
/// for scheduler task dumps, Ctrl+Scroll Lock for syscall tracing (plain Scroll Lock is a lock key with its light), and Ctrl+Alt+F1/F2 for VT
/// session switching), forwards scancodes to Linux evdev or Wayland if active, or decodes
/// the scancode and queues the resulting `Key` into the thread-safe ring buffer.
///
/// # Panics
///
/// *Guaranteed to never panic under normal execution.*
pub fn on_keyboard_irq() {
    let mut data_port: Port<u8> = Port::new(0x60);
    let scancode = unsafe { data_port.read() };
    // wave12 CK: the keyboard's answers to the LED command are not keys
    let (taken, next) = PS2_LED.lock().on_byte(scancode, crate::arch::pit::ticks());
    if let Some(b) = next {
        if !ps2_write(b) {
            PS2_LED.lock().give_up();
        }
    }
    if taken {
        return;
    }
    handle_scancode(scancode);
}

// wave12 CK begin: the keyboard lights
/// The desktop session's lights (`kbd_led` bit order: Num 1, Caps 2, Scroll 4): Num and
/// Caps from its `EV_LED` writes (KWin's), Scroll Lock toggled here by its key. The one
/// place they are kept, so a restarted input-server or usb-driver puts them back.
static SESSION_LEDS: core::sync::atomic::AtomicU8 = core::sync::atomic::AtomicU8::new(0);
/// The lights last handed to the USB input task (0xFF: none yet).
static USB_SHOWN: core::sync::atomic::AtomicU8 = core::sync::atomic::AtomicU8::new(0xFF);
/// The Scroll Lock key: held as the lock key or as the tracing hot key (a PS/2 keyboard
/// repeats the make code: one action per press). Taken with interrupts off.
static SCROLL_KEY: Mutex<super::kbd_led::ScrollKey> = Mutex::new(super::kbd_led::ScrollKey { held: false, trace: false });
/// The last byte was an `0xE0` prefix (`E0 46` is Ctrl+Break, not Scroll Lock).
static AFTER_E0: AtomicBool = AtomicBool::new(false);
/// The PS/2 keyboard's LED exchange (taken with interrupts off: the keyboard interrupt
/// takes it too).
static PS2_LED: Mutex<super::kbd_led::Ps2Led> = Mutex::new(super::kbd_led::Ps2Led::new());

/// Writes `b` to the PS/2 keyboard (port `0x60`) once the controller's input buffer is
/// empty; `false` when there is no controller (the status port reads `0xFF`) or it stays
/// busy (about a millisecond).
fn ps2_write(b: u8) -> bool {
    let mut status: Port<u8> = Port::new(0x64);
    let mut data: Port<u8> = Port::new(0x60);
    for _ in 0..2000 {
        // SAFETY: the 8042's status and data ports; reading the status has no side effect
        let s = unsafe { status.read() };
        if s == 0xFF {
            return false;
        }
        if s & 0x02 == 0 {
            // SAFETY: the input buffer is empty: the byte goes to the keyboard
            unsafe { data.write(b) };
            return true;
        }
        core::hint::spin_loop();
    }
    false
}

/// The desktop session's lights (`EVIOCGLED`, `LX_OBJ_INPUT_CTL` get).
pub fn leds() -> u8 {
    SESSION_LEDS.load(Ordering::Acquire)
}

/// The lights the keyboards should show: the screen owner's, as Linux's virtual terminals
/// (the session's while it shows; the text console's otherwise: its Scroll Lock, the
/// scrollback freeze of `console::SCROLL_LOCK`; the console keeps no Caps or Num Lock).
pub fn shown_leds() -> u8 {
    super::kbd_led::shown(crate::ipc::input::routing(), leds(), crate::console::SCROLL_LOCK.load(Ordering::Relaxed))
}

/// Puts the lights to [`shown_leds`]: the PS/2 keyboard gets `0xED` and the LED byte
/// (answered in its interrupt), USB keyboards the boot report at the USB input task's next
/// request (woken now). Safe in interrupt handlers (the log task prints the change).
pub fn update_leds() {
    // (the state is read and published under the lock: of two updates racing (an EV_LED
    // write, the Scroll Lock key, a screen switch), the later one's reading is applied last)
    let changed = x86_64::instructions::interrupts::without_interrupts(|| {
        let mut p = PS2_LED.lock();
        let leds = shown_leds();
        if let Some(b) = p.request(leds, crate::arch::pit::ticks()) {
            if !ps2_write(b) {
                p.give_up();
            }
        }
        USB_SHOWN.swap(leds, Ordering::AcqRel) != leds
    });
    if changed {
        super::usb_input::leds_changed();
    }
    LED_LOG.wake_all();
}

/// Wakes the lights' log task.
static LED_LOG: crate::task::wait::WaitQueue = crate::task::wait::WaitQueue::new();

/// Starts the task that logs the lights (`[kbd] LEDs ...`) whenever they change: the
/// changes also come from the keyboard interrupt, which must not print.
pub fn start_led_log() {
    crate::task::spawn("kbd-leds", led_log_task, crate::task::TaskPriority::Normal);
}

/// Logs the lights shown and the session's, with the PS/2 exchange's counts, when they change.
fn led_log_task() {
    use super::kbd_led::{ps2_byte, usb_report};
    let mut last = (0xFFu8, 0xFFu8);
    loop {
        LED_LOG.register();
        let (shown, session) = (shown_leds(), leds());
        if (shown, session) != last {
            LED_LOG.unregister();
            last = (shown, session);
            let (stage, acked, failed) = x86_64::instructions::interrupts::without_interrupts(|| {
                let p = PS2_LED.lock();
                (p.stage, p.acked, p.failed)
            });
            crate::kprintln!(
                "[kbd] LEDs {:#x} shown (num {} caps {} scroll {}, {}), session {:#x}: PS/2 0xED {:#04x} ({:?}, acked {}, failed {}), USB report {:#04x}",
                shown,
                shown & 1,
                (shown >> 1) & 1,
                (shown >> 2) & 1,
                if crate::ipc::input::routing() { "session" } else { "console" },
                session,
                ps2_byte(shown),
                stage,
                acked,
                failed,
                usb_report(shown)
            );
            continue;
        }
        crate::task::wait::wait(Some(crate::arch::pit::ticks() + 100));
    }
}

/// The session's Num and Caps Lock lights become those of `leds` (an `EV_LED` write,
/// through input-server); its Scroll Lock stays Hydra's (toggled by the key).
pub fn set_leds(leds: u8) {
    // (a loop: the Scroll Lock key may toggle its bit in an interrupt meanwhile)
    let mut cur = SESSION_LEDS.load(Ordering::Acquire);
    while let Err(now) = SESSION_LEDS.compare_exchange_weak(cur, super::kbd_led::merge_write(cur, leds), Ordering::AcqRel, Ordering::Acquire) {
        cur = now;
    }
    update_leds();
}

/// Toggles the screen owner's Scroll Lock (the session's light state, or the console's
/// scrollback freeze) and puts the lights up. With interrupts off.
fn scroll_lock_toggle() {
    if crate::ipc::input::routing() {
        SESSION_LEDS.fetch_xor(super::kbd_led::LED_SCROLL, Ordering::AcqRel);
    } else {
        crate::console::toggle_scroll_lock();
    }
    update_leds();
}
// wave12 CK end

/// Enter key presses since boot (wave8 GB).
pub static ENTER_PRESSES: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);

/// Takes one set-1 scancode byte from any keyboard: the PS/2 one (its interrupt) or a USB
/// one (the USB input task translates HID usages to set-1 codes), so both reach the
/// console and the Linux event devices the same way. Called with
/// interrupts off.
///
/// # Arguments
///
/// * `scancode` - Set-1 scancode byte (0xE0 prefixes included).
pub fn handle_scancode(scancode: u8) {
    // wave12 CK: whether this byte follows an 0xE0 prefix
    let after_e0 = AFTER_E0.swap(scancode == 0xE0, Ordering::Relaxed);
    // wave8 GB: Enter presses, whoever gets the key (the live stick's last shutdown step
    // waits for one: crate::arch::power)
    if scancode == 0x1C {
        ENTER_PRESSES.fetch_add(1, core::sync::atomic::Ordering::Relaxed);
    }
    // wave15 GQ: Esc while the Hydra logo shows (boot or shutdown) asks for the text console
    // (`video::splash`'s task switches); the key goes no further
    if scancode == 0x01 && !after_e0 && crate::video::splash::escape_pressed() {
        return;
    }
    if scancode == 0x58 {
        // F12: dump the task list on the serial port (handled by the timer interrupt)
        TASK_DUMP_REQUESTED.store(true, core::sync::atomic::Ordering::Relaxed);
        return;
    }
    // wave12 CK: Ctrl+Scroll Lock toggles Linux syscall tracing (works while a session owns
    // the keyboard; it was plain Scroll Lock before wave 12); plain Scroll Lock is a lock key
    // like Caps and Num Lock: it toggles the screen owner's Scroll Lock and its light, and
    // the session gets the key too
    // (once per press, never after an E0 prefix: E0 46 is Ctrl+Break)
    {
        use super::kbd_led::ScrollAction;
        let action = SCROLL_KEY.lock().step(scancode, after_e0, CONSOLE_CTRL.load(Ordering::Relaxed));
        match action {
            ScrollAction::Trace => {
                let t = &crate::compat::linux::TRACE_SYSCALLS;
                t.store(!t.load(Ordering::Relaxed), Ordering::Relaxed);
                return;
            }
            ScrollAction::Swallow => return,
            ScrollAction::Lock { toggle: true } => scroll_lock_toggle(),
            ScrollAction::Lock { toggle: false } | ScrollAction::Other => {}
        }
    }
    if crate::ipc::input::routing() {
        // A DRM session shows: the keyboard is an evdev device. Ctrl+Alt+F1 switches to
        // the text console (as the VT switch on Linux); the session keeps running.
        use core::sync::atomic::Ordering::Relaxed;
        match scancode {
            0x1D => CONSOLE_CTRL.store(true, Relaxed),
            0x9D => CONSOLE_CTRL.store(false, Relaxed),
            0x38 => CONSOLE_ALT.store(true, Relaxed),
            0xB8 => CONSOLE_ALT.store(false, Relaxed),
            0x3B if CONSOLE_CTRL.load(Relaxed) && CONSOLE_ALT.load(Relaxed) => {
                crate::ipc::input::hotkey_switch(false);
                return;
            }
            0xBB if CONSOLE_CTRL.load(Relaxed) && CONSOLE_ALT.load(Relaxed) => return,
            _ => {}
        }
        crate::ipc::input::push_scancode(scancode);
        return;
    }
    // Ctrl+Alt+F2 on the console switches back to the hidden desktop session
    use core::sync::atomic::Ordering::Relaxed;
    match scancode {
        0x1D => CONSOLE_CTRL.store(true, Relaxed),
        0x9D => CONSOLE_CTRL.store(false, Relaxed),
        0x38 => CONSOLE_ALT.store(true, Relaxed),
        0xB8 => CONSOLE_ALT.store(false, Relaxed),
        0x3C if CONSOLE_CTRL.load(Relaxed) && CONSOLE_ALT.load(Relaxed) && crate::ipc::input::session_hidden() => {
            crate::ipc::input::hotkey_switch(true);
            return;
        }
        _ => {}
    }
    if let Some(key) = process_scancode(scancode) {
        let mut buffer = KEY_BUFFER.lock();
        buffer.push(key);
        drop(buffer);
        crate::compat::linux::tty::INPUT_WQ.wake_all();
    }
}

/// Reads a key event non-blockingly from the keyboard ring buffer or controller port.
///
/// Attempts to pop a decoded keystroke from the interrupt ring buffer with interrupts
/// disabled. If the PIT timer has not yet been initialized (early bootstrap phase) and
/// hardware interrupts are disabled, falls back to directly polling status port `0x64`.
///
/// # Returns
///
/// `Some(Key)` if an unconsumed keystroke is available; `None` otherwise.
///
/// # Panics
///
/// *Guaranteed to never panic under normal execution.*
pub fn read_key() -> Option<Key> {
    // 1. Check if a key was captured asynchronously by the IRQ 1 handler
    if let Some(key) = x86_64::instructions::interrupts::without_interrupts(|| {
        let mut buffer = KEY_BUFFER.lock();
        buffer.pop()
    }) {
        return Some(key);
    }

    // 2. Fallback polling before the IRQ 1 handler is set up (early init). Once it is,
    // polling would race with it and read the same scancode twice.
    if !crate::arch::pit::is_active() && !x86_64::instructions::interrupts::are_enabled() {
        let _guard = KEYBOARD_LOCK.lock();
        let mut status_port: Port<u8> = Port::new(0x64);
        let status = unsafe { status_port.read() };

        if (status & 0x01) != 0 {
            let mut data_port: Port<u8> = Port::new(0x60);
            let scancode = unsafe { data_port.read() };
            return process_scancode(scancode);
        }
    }

    None
}

/// Performs a blocking wait for the next keystroke from the PS/2 keyboard.
///
/// Efficiently halts the CPU via the `HLT` instruction while waiting for hardware
/// interrupts when interrupts are enabled, or spins on the core hint loop if disabled.
///
/// # Returns
///
/// The next decoded `Key` event received from the keyboard.
///
/// # Panics
///
/// *Guaranteed to never panic under normal execution.*
pub fn get_key() -> Key {
    loop {
        if let Some(key) = read_key() {
            return key;
        }
        if x86_64::instructions::interrupts::are_enabled() {
            x86_64::instructions::hlt();
        } else {
            core::hint::spin_loop();
        }
    }
}

/// Configures the 8042 PS/2 keyboard controller to enable scanning and IRQ 1 generation.
///
/// Drains stale bytes from the output buffer, enables PS/2 port 1 (keyboard),
/// sets bit 0 of the controller configuration byte to unmask IRQ 1 interrupts,
/// and transmits the 'Enable Scanning' command (`0xF4`) directly to the keyboard device.
///
/// # Panics
///
/// *Guaranteed to never panic under normal execution.*
pub fn init() {
    unsafe {
        let mut status_port: Port<u8> = Port::new(0x64);
        let mut data_port: Port<u8> = Port::new(0x60);

        // 1. Drain any pending bytes in output buffer
        for _ in 0..100 {
            if (status_port.read() & 0x01) != 0 {
                let _ = data_port.read();
            } else {
                break;
            }
        }

        // 2. Enable first PS/2 port (Keyboard)
        for _ in 0..100 {
            if (status_port.read() & 0x02) == 0 {
                status_port.write(0xAE);
                break;
            }
        }

        // 3. Read 8042 Controller Configuration Byte (Command 0x20)
        for _ in 0..100 {
            if (status_port.read() & 0x02) == 0 {
                status_port.write(0x20);
                break;
            }
        }
        let mut config = 0u8;
        for _ in 0..100 {
            if (status_port.read() & 0x01) != 0 {
                config = data_port.read();
                break;
            }
        }

        // 4. Enable IRQ 1 (bit 0 = 1) and enable first port clock (bit 4 = 0)
        config |= 0x01; // Enable port 1 interrupt
        config &= !0x10; // Enable port 1 clock

        // 5. Write 8042 Controller Configuration Byte (Command 0x60)
        for _ in 0..100 {
            if (status_port.read() & 0x02) == 0 {
                status_port.write(0x60);
                break;
            }
        }
        for _ in 0..100 {
            if (status_port.read() & 0x02) == 0 {
                data_port.write(config);
                break;
            }
        }

        // 6. Send 'Enable Scanning' command (0xF4) to the keyboard device
        for _ in 0..100 {
            if (status_port.read() & 0x02) == 0 {
                data_port.write(0xF4);
                break;
            }
        }
        for _ in 0..100 {
            if (status_port.read() & 0x01) != 0 {
                let _ = data_port.read();
                break;
            }
        }
    }
}

