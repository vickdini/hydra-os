//! # The boot word `gltest` (wave 14, Group R: NUC run A)
//!
//! A NUC test run has no serial line and no one to type commands, so the run's program is
//! started by the kernel: with the boot word `gltest`, before the desktop starts, the
//! console copies `/bin/i915gl.elf` (imported from the boot volume's `\bin` like every
//! test program) into the Linux root's `/tmp`, runs it there as root through the dynamic
//! loader (twice: a second process must find the render node as the first left it), and
//! prints its output, which goes into the boot log on the stick. Bounded: the shell's
//! `timeout` ends the program after 120 s, and the console gives up waiting after 300 s.

use alloc::format;
use alloc::string::String;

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
    let prog = match crate::fs::ZfsClient::file_stat("/bin/i915gl.elf") {
        Ok(st) => {
            let mut buf = alloc::vec![0u8; st.size as usize];
            match crate::fs::ZfsClient::read_file_by_path("/bin/i915gl.elf", &mut buf) {
                Ok(n) if n > 0 => {
                    buf.truncate(n);
                    buf
                }
                _ => return say("cannot read /bin/i915gl.elf"),
            }
        }
        Err(_) => return say("no /bin/i915gl.elf (the kit puts it into the stick's \\bin)"),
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
    for line in String::from_utf8_lossy(&out).lines() {
        // (Mesa's EGL extension list is one long line: the log keeps it whole)
        crate::println!("[gltest] {}", line);
    }
    say(&format!("done in {} ms", (crate::arch::pit::ticks() - t0) * 10));
}
