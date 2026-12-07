//! # The boot word `gltest` (wave 14, Group R: NUC run A)
//!
//! A NUC test run has no serial line and no one to type commands, so the run's program is
//! started by the kernel. The kit puts it on the stick's EFI partition as
//! `\hydra\test\i915gl.elf` (never into the pool: the pool's `/bin` is its own dataset, and
//! the stick must stay as it was). With the boot word `gltest` the kernel reads it while
//! the firmware still serves the boot volume ([`stash`]), and before the desktop starts the
//! console writes it into the Linux root's `/tmp`, runs it there as root through the
//! dynamic loader (twice: a second process must find the render node as the first left
//! it), and prints its output, which goes into the boot log on the stick. Bounded: the
//! shell's `timeout` ends the program after 120 s, and the console gives up waiting after
//! 300 s.

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

/// The program, read from the boot volume by [`stash`].
static PROGRAM: spin::Mutex<Option<Vec<u8>>> = spin::Mutex::new(None);

/// Where the kit puts the program on the EFI partition.
const BOOT_PATH: &str = r"\hydra\test\i915gl.elf";

/// Reads the program from the boot volume when `gltest` asks for it (only while the
/// firmware's boot services run: called with the boot files).
pub fn stash() {
    if !crate::arch::bootopts::say(&[b"gltest"]) {
        return;
    }
    match crate::fs::bootfs::read_boot_file(BOOT_PATH) {
        Ok(v) => {
            crate::println!("[gltest] {} ({} bytes) read from the boot volume", BOOT_PATH, v.len());
            *PROGRAM.lock() = Some(v);
        }
        Err(e) => crate::println!("[gltest] cannot read {} from the boot volume: {}", BOOT_PATH, e),
    }
}

/// The program's output file in the Linux root.
const OUT: &str = "/tmp/i915gl.out";

/// What the shell runs in the root (as root): the program twice, with Mesa's loader saying
/// which driver it picks, then the render node's files.
const SCRIPT: &str = "cd /tmp; for i in 1 2; do echo \"--- run $i\"; \
LIBGL_DEBUG=verbose EGL_LOG_LEVEL=info MESA_DEBUG=1 timeout 120 /lib64/ld-linux-x86-64.so.2 /tmp/i915gl; echo \"exit $?\"; done > /tmp/i915gl.out 2>&1; \
ls -l /dev/dri >> /tmp/i915gl.out 2>&1; cat /sys/dev/char/226:128/device/vendor /sys/dev/char/226:128/device/device >> /tmp/i915gl.out 2>&1";

/// Runs the GL test when the boot word `gltest` asks for it (else nothing).
pub fn run_if_asked(root: &str) {
    if !crate::arch::bootopts::say(&[b"gltest"]) {
        return;
    }
    let say = |s: &str| crate::println!("[gltest] {}", s);
    let root = root.trim_end_matches('/');
    let Some(prog) = PROGRAM.lock().take() else {
        return say(r"no test program (the kit puts it on the EFI partition as \hydra\test\i915gl.elf)");
    };
    if crate::fs::ZfsClient::write_file_by_path(&format!("{}/tmp/i915gl", root), &prog).is_err() {
        return say("cannot write the program into the Linux root's /tmp");
    }
    let _ = crate::fs::ZfsClient::write_file_by_path(&format!("{}{}", root, OUT), b"(no output)\n");
    say(&format!("running i915gl ({} bytes) in {}", prog.len(), root));
    let t0 = crate::arch::pit::ticks();
    let tid = match super::linux::spawn_in_root(root, &["/bin/sh", "-c", SCRIPT], 0, 0) {
        Ok(t) => t,
        Err(e) => return say(&format!("cannot start it: {}", e)),
    };
    // (ticks are 10 ms)
    while crate::task::is_task_alive(tid) {
        if crate::arch::pit::ticks() - t0 > 30_000 {
            say("still running after 300 s: not waiting any longer");
            break;
        }
        crate::task::sleep_ms(200);
    }
    let mut out = alloc::vec![0u8; 64 * 1024];
    let n = crate::fs::ZfsClient::read_file_by_path(&format!("{}{}", root, OUT), &mut out).unwrap_or(0);
    out.truncate(n);
    let text = String::from_utf8_lossy(&out);
    for line in text.lines() {
        // (Mesa's EGL extension list is one long line: the log keeps it whole)
        crate::println!("[gltest] {}", line);
    }
    say(&format!("done in {} ms", (crate::arch::pit::ticks() - t0) * 10));
    gate(root, &text);
}

/// Where the gate's answer goes for the session: this boot's ID when KWin may composite
/// on the GPU (`/etc/xdg/plasma-workspace/env/hydra-kwin-gl.sh` compares it with
/// `/proc/sys/kernel/random/boot_id`, so an old marker counts for nothing).
pub const MARKER: &str = "/run/hydra-kwin-gl";

/// Step 4's gate: KWin's OpenGL compositing only in a boot whose GL test passed both runs
/// (crocus drew and read back on this GPU) and that asked for it (boot word `kwingl`).
fn gate(root: &str, out: &str) {
    let passes = out.lines().filter(|l| l.starts_with("I915GL PASS")).count();
    let fails = out.lines().filter(|l| l.starts_with("I915GL FAIL")).count();
    let asked = crate::arch::bootopts::say(&[b"kwingl"]);
    let on = passes >= 2 && fails == 0 && asked;
    let id = if on { crate::compat::linux::fs::uuid_text(true) } else { String::from("off\n") };
    let wrote = crate::fs::ZfsClient::write_file_by_path(&format!("{}{}", root, MARKER), id.as_bytes()).is_ok();
    crate::println!(
        "[gltest] gate: {} passes, {} failures, kwingl {}: KWin GPU compositing {}{}",
        passes,
        fails,
        if asked { "given" } else { "not given" },
        if on { "ON" } else { "off" },
        if wrote { "" } else { " (the marker could not be written: off)" }
    );
}
