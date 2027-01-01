//! # The console after boot: the desktop, then `hydra-shell`, watched
//!
//! At the end of boot the kernel's main thread (task 0) comes here. It starts the KDE
//! desktop (unless asked not to), then runs the console shell `hydra-shell` (ring 3) on the
//! text console and watches it: when it ends it is started again (a fresh session, login
//! first).
//!
//! ## The emergency prompt
//! The tiny in-kernel prompt (`crate::shell`) takes the console instead when user space is
//! broken or when asked for:
//! - `hydra-shell` cannot be started (a broken image, no memory);
//! - `hydra-shell` ended 3 times in a row, each within 30 seconds of its start (QEMU's
//!   `opt/hydra/console` fw_cfg value `crash` makes it end at once, to test this);
//! - asked for at boot: QEMU's `opt/hydra/boot` fw_cfg value `emergency`, the boot entry's
//!   option word `emergency`, or a file `\hydra\emergency` on the EFI partition.
//!
//! The prompt asks for the same login as `hydra-shell` (the rules are the kernel's,
//! `session`), when the installed system can check passwords. Its `ushell` command goes back
//! to `hydra-shell`.

use alloc::format;
use alloc::string::String;
use core::sync::atomic::{AtomicBool, Ordering};
use uefi::proto::console::text::Color;

use crate::console::set_color;

/// The emergency prompt was asked for at boot.
static EMERGENCY_AT_BOOT: AtomicBool = AtomicBool::new(false);
/// What asked for it.
static EMERGENCY_BY: spin::Mutex<&'static str> = spin::Mutex::new("");

/// A run of `hydra-shell` shorter than this many ticks counts as a failure (30 s).
const QUICK_EXIT_TICKS: u64 = 30 * 100;
/// Failed runs in a row before the emergency prompt takes over.
const MAX_QUICK_EXITS: u32 = 3;

/// Reads the console's boot options. Called while the firmware's boot services still run
/// (the boot entry's options and the EFI partition are reachable only then).
pub fn discover() {
    let mut cfg = [0u8; 16];
    let fw = crate::arch::fwcfg::read_file_into("opt/hydra/boot", &mut cfg).map(|n| &cfg[..n]);
    let opts = load_options_text();
    discover_with(fw, opts.as_ref().map(|(text, n)| &text[..*n]));
}

/// The decisions of [`discover`], from QEMU's `opt/hydra/boot` fw_cfg value (`fw`) and the
/// boot entry's load options as lower-case ASCII (`opts`, see [`options_text`]).
pub fn discover_with(fw: Option<&[u8]>, opts: Option<&[u8]>) {
    // Whether the load options contain `word` (lower case)
    let say = |word: &[u8]| opts.is_some_and(|text| text.windows(word.len()).any(|w| w == word));
    let by = if fw.is_some_and(|v| v.starts_with(b"emergency")) {
        Some("QEMU fw_cfg opt/hydra/boot=emergency")
    } else if say(b"emergency") {
        Some("boot option 'emergency'")
    } else if crate::fs::bootfs::file_exists("\\hydra\\emergency") {
        Some("file \\hydra\\emergency on the EFI partition")
    } else {
        None
    };
    // The boot entry's `lx` words (the old switch-back words are logged as ignored: wave 10
    // 10-C; `lx.<name>.restart=...` sets a restart class)
    if let Some(text) = opts {
        crate::lx::set_boot_words(text);
    }
    // The FreeBSD stub table of the personality hook (a test switch, `crate::personality`)
    if say(b"persona=fbsd-stub") {
        crate::personality::STUB_BY_BOOT_OPTION.store(true, Ordering::Release);
    }
    // wave12 FK: FreeBSD programs refused again (they run by default since wave 12)
    if say(b"persona=off") {
        crate::personality::OFF_BY_BOOT_OPTION.store(true, Ordering::Release);
    }
    // wave15 GM: macOS programs refused (they run by default since wave 15)
    if say(b"persona=mac-off") {
        crate::personality::MAC_OFF_BY_BOOT_OPTION.store(true, Ordering::Release);
    }
    crate::personality::init();
    if let Some(by) = by {
        *EMERGENCY_BY.lock() = by;
        EMERGENCY_AT_BOOT.store(true, Ordering::Release);
    }
}

/// The boot entry's load options as lower-case ASCII (and how many bytes of it).
fn load_options_text() -> Option<([u8; 512], usize)> {
    // wave11 GH: the boot words (load options, \hydra\options.txt, the start menu)
    let opts = crate::arch::bootopts::ucs2();
    (!opts.is_empty()).then(|| options_text(&opts))
}

/// UCS-2 load options `opts` as lower-case ASCII (other characters as `?`), at most 512
/// characters: the text and its length.
pub fn options_text(opts: &[u8]) -> ([u8; 512], usize) {
    let mut text = [0u8; 512];
    let mut n = 0;
    for c in opts.chunks_exact(2).take(text.len()) {
        text[n] = if c[1] == 0 { c[0].to_ascii_lowercase() } else { b'?' };
        n += 1;
    }
    (text, n)
}

/// After the bare-metal transition, starts the KDE desktop (`linux plasma`) at once, unless
/// a key is already waiting (pressed during boot) or QEMU's `opt/hydra/boot` fw_cfg value
/// asks for the console (`shell`, test harnesses; `emergency`): then the console stays.
/// The console is also reachable from the desktop on the first virtual terminal
/// (Ctrl+Alt+F1).
fn start_desktop(emergency: bool) {
    // wave14 GR begin: NUC run A's GL test (boot word `gltest`), before the desktop
    if !emergency {
        super::gltest::run_if_asked("/ubuntu");
        super::gltest::default_gate("/ubuntu"); // w31-g: `intelrender=on` or the default
    }
    // wave14 GR end
    let key = crate::console::read_key().is_some();
    let asked = crate::arch::fwcfg::read_file("opt/hydra/boot").is_some_and(|v| v.starts_with(b"shell") || v.starts_with(b"emergency"))
        || crate::arch::bootopts::say(&[b"nodesktop"]); // wave11 GH: start menu entry 3
    // w18-c (review 1): a start without a screen starts no desktop (display-server is not
    // running, so SDDM and KWin could only fail); sshd starts as on a console boot
    let headless = crate::arch::boot_services::headless();
    if headless {
        crate::kprintln!("[boot] no screen: the desktop (SDDM, KDE) is not started; remote access starts as on a console boot");
    }
    if key || asked || emergency || headless {
        crate::video::splash::end();
        set_color(Color::LightCyan, Color::Black);
        crate::println!("[*] Hydra shell (the desktop was not started; type 'linux plasma' to start it)");
        set_color(Color::White, Color::Black);
        start_remote(); // wave16 GR
        // w30-d: held back only for the missing screen: it starts when one comes
        if headless && !(key || asked || emergency) {
            crate::kprintln!("[boot] the desktop starts when a monitor is lit (the Intel display driver watches for one)");
            HELD_FOR_SCREEN.store(true, Ordering::Release);
            // (the screen came, and display-server's start ended, since the look above)
            if !crate::arch::boot_services::headless() && !LATE_DISPLAY.load(Ordering::Acquire) {
                after_late_screen();
            }
        }
    } else {
        // w30-d: the screen came late but before this point: display-server first
        wait_late_display();
        set_color(Color::LightCyan, Color::Black);
        crate::println!("[*] Starting KDE Plasma (the Hydra shell is on Ctrl+Alt+F1)");
        set_color(Color::White, Color::Black);
        super::linux::plasma("/ubuntu", false);
        if !crate::video::splash::is_desktop_starting() {
            // No desktop to wait for: the boot logo makes way for the console
            crate::video::splash::end();
        }
    }
}

// w30-d begin: the screen that comes after the start (`video::late`)
/// The desktop was held back only because the start had no screen.
static HELD_FOR_SCREEN: AtomicBool = AtomicBool::new(false);
/// A late screen came and display-server's start for it has not ended yet.
static LATE_DISPLAY: AtomicBool = AtomicBool::new(false);

/// `video::late`: display-server's late start begins (`true`) or ended (`false`).
pub fn late_display_pending(on: bool) {
    LATE_DISPLAY.store(on, Ordering::Release);
}

/// Waits (at most 20 s) for display-server's late start to end.
fn wait_late_display() {
    let mut n = 0;
    while LATE_DISPLAY.load(Ordering::Acquire) && n < 200 {
        crate::task::sleep_ms(100);
        n += 1;
    }
}

/// `video::late`, once display-server runs on the late screen (and the boot, if it decides
/// after that): the desktop the start held back for the missing screen (once).
pub fn after_late_screen() {
    if !HELD_FOR_SCREEN.swap(false, Ordering::AcqRel) {
        return;
    }
    crate::kprintln!("[boot] the screen came after the start: starting the desktop held back for it");
    set_color(Color::LightCyan, Color::Black);
    crate::println!("[*] Starting KDE Plasma (the screen came after the start; the Hydra shell is on Ctrl+Alt+F1)");
    set_color(Color::White, Color::Black);
    super::linux::plasma("/ubuntu", false);
}
// w30-d end

// wave16 GR begin: remote access on a boot without the desktop (hydra-session runs it otherwise)
/// Starts `/usr/local/libexec/hydra-remote-start` (the SSH server when remote access was
/// enabled, the trial boot's sign of life) as root in the background, when it is installed.
fn start_remote() {
    const HOOK: &str = "/usr/local/libexec/hydra-remote-start";
    if crate::fs::ZfsClient::resolve(0, alloc::format!("/ubuntu{}", HOOK).as_bytes(), true).is_err() {
        return;
    }
    if let Err(e) = super::linux::spawn_in_root("/ubuntu", &["/bin/sh", HOOK], 0, 0) {
        crate::kprintln!("[remote] {} not started: {}", HOOK, e);
    }
}
// wave16 GR end

// wave11 GK: (wave11 GH's desktop wait for the Linux services is gone: a call made before
// a service is online waits for its first start, `lx::restart::first_start`)

/// Runs the console for good: the desktop, then `hydra-shell` (started again whenever it
/// ends), or the emergency prompt when it cannot run.
pub fn run() -> ! {
    let at_boot = EMERGENCY_AT_BOOT.load(Ordering::Acquire);
    start_desktop(at_boot);
    let mut emergency: Option<String> = if at_boot { Some(format!("asked for at boot ({})", *EMERGENCY_BY.lock())) } else { None };
    let mut quick_exits = 0u32;
    loop {
        if let Some(reason) = emergency.take() {
            crate::shell::run(&reason);
            quick_exits = 0;
        }
        super::session::begin();
        // QEMU's opt/hydra/console=crash: a hydra-shell that ends at once (tests this fallback)
        let crash = crate::arch::fwcfg::read_file("opt/hydra/console").is_some_and(|v| v.starts_with(b"crash"));
        let args: &[&str] = if crash { &["hydra-shell", "--test-crash"] } else { &["hydra-shell"] };
        let id = match super::launch_shell(args, 1000, 1000) {
            Ok(id) => id,
            Err(e) => {
                emergency = Some(format!("hydra-shell cannot start: {}", e));
                continue;
            }
        };
        let started = crate::arch::pit::ticks();
        // The keys belong to hydra-shell: only check now and then whether it still runs
        while crate::task::is_task_alive(id) {
            crate::task::sleep_ms(50);
        }
        super::revoke_console(id);
        set_color(Color::White, Color::Black);
        if crate::arch::pit::ticks().saturating_sub(started) < QUICK_EXIT_TICKS {
            quick_exits += 1;
        } else {
            quick_exits = 0;
        }
        if quick_exits >= MAX_QUICK_EXITS {
            emergency = Some(format!("hydra-shell ended {} times in a row, each within {} s of its start", quick_exits, QUICK_EXIT_TICKS / 100));
        } else {
            set_color(Color::Yellow, Color::Black);
            crate::println!("[!] The console shell (process {}) ended; starting it again.", id.0);
            set_color(Color::White, Color::Black);
        }
    }
}
