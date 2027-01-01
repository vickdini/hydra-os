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
    // (boot word `glany`, VMs only: the basic tests count on any renderer, so the gate and
    // KWin on the GPU can be tried on virgl)
    let script = if crate::arch::bootopts::say(&[b"glany"]) { format!("export I915GL_ANY=1; {}", SCRIPT) } else { String::from(SCRIPT) };
    let tid = match super::linux::spawn_in_root(root, &["/bin/sh", "-c", &script], 0, 0) {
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
    // NUC run B: the results' 28 KiB of the log file were lost (the file held other data
    // there): the summary goes into the log again later, by the sampler
    let summary: Vec<&str> = text.lines().filter(|l| is_result(l)).collect();
    *SUMMARY.lock() = summary.join("\n");
    gate(root, &text);
    // NUC run B: the desktop's CPU use while it runs (KWin on the GPU or in software)
    crate::task::spawn("gltest-cpu", cpu_sampler, crate::task::TaskPriority::Low);
}

/// The test's result lines (kept for the log's second copy).
static SUMMARY: spin::Mutex<String> = spin::Mutex::new(String::new());

/// Whether an output line of i915gl is one of its results (not Mesa's chatter).
fn is_result(l: &str) -> bool {
    l.starts_with("I915GL") || l.starts_with("--- run") || l.starts_with("exit ") || ["test ", "big ", "pattern ", "GL_RENDERER"].iter().any(|p| l.starts_with(&format!("[i915gl] {}", p)))
}

/// A line for the boot log only (not the console: NUC run B's screen filled with samples).
fn log_only(line: &str) {
    crate::arch::bootlog::append(format!("{}\r\n", line).as_bytes());
}

/// While this boot's gate has KWin's GPU compositing on: a death of kwin_wayland by a
/// signal (`compat::linux::proc`) sends new sessions back to software (the marker says
/// "off"; KWin's own restarts in the running session keep their environment). NUC run B.
fn kwin_watch() {
    let deaths = || crate::compat::linux::proc::KWIN_DEATHS.load(core::sync::atomic::Ordering::Acquire);
    let first = deaths();
    while deaths() == first {
        crate::task::sleep_ms(1000);
    }
    let ok = crate::fs::ZfsClient::write_file_by_path(&format!("/ubuntu{}", MARKER), b"off\n").is_ok();
    crate::println!("[gltest] kwin_wayland died by a signal: GPU compositing off for new sessions{}", if ok { "" } else { " (the marker could not be written)" });
}

/// The CPU sampler's output in the Linux root.
const CPU_OUT: &str = "/tmp/hydra-cpu.txt";

/// The sampler (as root in the root): a minute after the test, every 10 s for 15 minutes,
/// `top`'s second picture (the 10 s between its two) cut to the desktop's processes.
const CPU_SCRIPT: &str = "sleep 60; i=0; while [ $i -lt 90 ]; do i=$((i+1)); top -b -n 2 -d 10 -w 200 2>&1 | awk '/^top -/{n++} n==2' | grep -E '^(top -|%Cpu)|kwin_wayland|plasmashell|firefox|Xwayland|konsole|kded6|ksystemstats|Isolated|WebExtensions' | head -14 | sed \"s/^/s$i /\" >> /tmp/hydra-cpu.txt; done";

/// Starts the sampler and copies its lines into the boot log as they come (every 20 s;
/// a shutdown in between loses at most the last ones).
fn cpu_sampler() {
    let root = "/ubuntu";
    let _ = crate::fs::ZfsClient::write_file_by_path(&format!("{}{}", root, CPU_OUT), b"");
    let tid = match super::linux::spawn_in_root(root, &["/bin/sh", "-c", CPU_SCRIPT], 0, 0) {
        Ok(t) => t,
        Err(e) => return crate::println!("[gltest cpu] cannot start the sampler: {}", e),
    };
    crate::println!("[gltest cpu] sampling the desktop's CPU use every 10 s for 15 minutes (top; in the log only)");
    let mut repeated = 0;
    let mut done = 0usize;
    let mut buf = alloc::vec![0u8; 256 * 1024];
    loop {
        let alive = crate::task::is_task_alive(tid);
        crate::task::sleep_ms(20_000);
        let n = crate::fs::ZfsClient::read_file_by_path(&format!("{}{}", root, CPU_OUT), &mut buf).unwrap_or(0);
        // whole lines only
        let end = buf[..n].iter().rposition(|&b| b == b'\n').map_or(0, |i| i + 1);
        if end > done {
            for line in String::from_utf8_lossy(&buf[done..end]).lines() {
                log_only(&format!("[gltest cpu] {}", line));
            }
            done = end;
        }
        // the GL test's results again (2 and 10 minutes after it)
        repeated += 1;
        if repeated == 6 || repeated == 30 {
            for line in SUMMARY.lock().lines() {
                log_only(&format!("[gltest again] {}", line));
            }
        }
        if !alive || n >= buf.len() {
            break;
        }
    }
    crate::println!("[gltest cpu] sampler done");
}

/// Where the gate's answer goes for the session: this boot's ID when KWin may composite
/// on the GPU (`/etc/xdg/plasma-workspace/env/hydra-kwin-gl.sh` compares it with
/// `/proc/sys/kernel/random/boot_id`, so an old marker counts for nothing).
pub const MARKER: &str = "/run/hydra-kwin-gl";

/// Step 4's gate: KWin's OpenGL compositing only in a boot that asked for it (boot word
/// `kwingl`; off by default) and whose whole GL test passed on Haswell in both runs
/// ("I915GL PASS": clears, draw, big, pattern and mipmap drawn and read back on this GPU).
/// NUC run C: the gate on the basic tests alone let KWin composite on a GPU whose big
/// buffers lost their writes (a page-directory reload missing), and the boot froze.
fn gate(root: &str, out: &str) {
    let basic = out.lines().filter(|l| l.starts_with("I915GL BASIC PASS")).count();
    let passes = out.lines().filter(|l| l.starts_with("I915GL PASS")).count();
    let fails = out.lines().filter(|l| l.starts_with("I915GL FAIL")).count();
    let asked = crate::arch::bootopts::say(&[b"kwingl"]);
    let on = passes >= 2 && fails == 0 && asked;
    if on {
        crate::task::spawn("gltest-kwin", kwin_watch, crate::task::TaskPriority::Low);
    }
    let id = if on { crate::compat::linux::fs::uuid_text(true) } else { String::from("off\n") };
    let wrote = crate::fs::ZfsClient::write_file_by_path(&format!("{}{}", root, MARKER), id.as_bytes()).is_ok();
    crate::println!(
        "[gltest] gate: basic (clears, draw) {} of 2, full {} passes, {} failures, kwingl {}: KWin GPU compositing {}{}",
        basic,
        passes,
        fails,
        if asked { "given" } else { "not given" },
        if on { "ON" } else { "off" },
        if wrote { "" } else { " (the marker could not be written: off)" }
    );
}

// w31-g begin
/// The default gate (a boot without `gltest`): when GPU rendering is on by
/// `intelrender=on` or by default ([`crate::arch::igfx::INTELRENDER_DEFAULT`]), the driver
/// ran its quick check at the start (`selftest::run_quick`: contexts, isolation,
/// switches, a burst of batches; no hang); KWin composites on the GPU in this boot when
/// the engine is up and the check passed, unless `kwingl=off`. The marker and the watch are
/// [`gate`]'s: a KWin death by a signal sends new sessions back to software.
pub fn default_gate(root: &str) {
    if crate::arch::bootopts::say(&[b"gltest"]) {
        return; // the GL test's own gate decides
    }
    let words = crate::arch::bootopts::words();
    let rw = crate::arch::igfx::render_words(|w| words.has(w));
    if !rw.quick || !crate::arch::igfx::render_offered() {
        return;
    }
    let root = root.trim_end_matches('/');
    let (bits, failed) = driver_state();
    let refused = crate::arch::bootopts::say(&[b"kwingl=off"]);
    let on = decide(bits, refused);
    if on {
        crate::task::spawn("gltest-kwin", kwin_watch, crate::task::TaskPriority::Low);
    }
    let id = if on { crate::compat::linux::fs::uuid_text(true) } else { String::from("off\n") };
    let wrote = crate::fs::ZfsClient::write_file_by_path(&format!("{}{}", root, MARKER), id.as_bytes()).is_ok();
    crate::println!("{}{}", gate_line(bits, failed, refused, on), if wrote { "" } else { " (the marker could not be written: off)" });
}

/// The driver's answer to `MSG_GPU_I915_STATE` (`GPU_I915_*` bits, failed tests): asked
/// until the start's check ran, for up to 20 s in all (w31-g review 1: a deadline, not a
/// count: a driver that never answers cost 2 s per call; the driver starts with the
/// display, the check takes well under a second on Haswell; 0 when it never answers).
fn driver_state() -> (u64, u64) {
    use crate::ipc::message::Message;
    use crate::ipc::protocol::{ENDPOINT_GPU_DEV, GPU_I915_CHECKED, MSG_GPU_I915_STATE};
    let mut last = (0, 0);
    // (ticks are 10 ms)
    let t0 = crate::arch::pit::ticks();
    loop {
        let spent = crate::arch::pit::ticks().saturating_sub(t0);
        if spent >= 2000 {
            break;
        }
        let left = (2000 - spent).min(200);
        if let Ok(r) = crate::ipc::service::call_queued(ENDPOINT_GPU_DEV, Message::with_args(MSG_GPU_I915_STATE, [0; 4]), left) {
            if r.args[0] == 0 {
                last = (r.args[1], r.args[2]);
                if last.0 & GPU_I915_CHECKED != 0 {
                    break;
                }
            }
        }
        crate::task::sleep_ms(500);
    }
    last
}

/// Whether KWin may composite on the GPU: the engine up and its start check passed, and no
/// `kwingl=off`.
pub fn decide(bits: u64, refused: bool) -> bool {
    use crate::ipc::protocol::{GPU_I915_CHECKED, GPU_I915_PASSED, GPU_I915_UP};
    let all = GPU_I915_UP | GPU_I915_CHECKED | GPU_I915_PASSED;
    bits & all == all && !refused
}

/// The default gate's one log line.
pub fn gate_line(bits: u64, failed: u64, refused: bool, on: bool) -> String {
    use crate::ipc::protocol::{GPU_I915_CHECKED, GPU_I915_PASSED, GPU_I915_UP};
    let engine = if bits & GPU_I915_UP != 0 { "up" } else { "not up" };
    let check = if bits & GPU_I915_CHECKED == 0 {
        String::from("not run")
    } else if bits & GPU_I915_PASSED != 0 {
        String::from("passed")
    } else {
        format!("failed ({} tests)", failed)
    };
    format!(
        "[gltest] default gate: render engine {}, start check {}, kwingl=off {}: KWin GPU compositing {}",
        engine,
        check,
        if refused { "given" } else { "not given" },
        if on { "ON" } else { "off" }
    )
}
// w31-g end
