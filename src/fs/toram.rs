//! # The live session copied into RAM: the kernel's side (wave 15, Group R)
//!
//! On the live stick zfs-server may copy the pool into RAM at start (its `zfs/toram.rs`
//! does the copy and checks it; the stick can then be removed). The kernel:
//!
//! - **asks for it** ([`zfs_words`]): `toram=auto|full|install|off` and `ram_mib=N` for
//!   zfs-server, on a live boot from a stick only (never an installed system, never the
//!   ISO). `auto` unless the boot words (the start menu's letters, `\hydra\options.txt`)
//!   say otherwise;
//! - **shows it**: while zfs-server copies (before it registers) the supervisor polls the
//!   status page ([`poll`]) and puts its line under the boot logo; after the start the
//!   chosen mode and why go to the boot log ([`after_start`]) and to `/run/hydra/toram`
//!   ([`run_file`]);
//! - **knows it afterwards** ([`runs_from_ram`]): the boot log stops writing to a stick that
//!   is gone.
//!
//! The status page is page 0 of a kept memory object of zfs-server (it outlives the
//! server's restarts); its layout is in `zfs/fsproto.rs` (`TS_*`).

use alloc::string::String;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU64, Ordering};

use super::zfs::fsproto::*;

/// What the status page says.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Status {
    /// `TORAM_ST_*`.
    pub state: u64,
    /// `TORAM_MODE_*`.
    pub mode: u64,
    /// Blocks copied so far.
    pub done: u64,
    /// Blocks to copy.
    pub total: u64,
    /// Changes so far.
    pub seq: u64,
    /// Bytes of pool blocks in RAM.
    pub ram_bytes: u64,
    /// RAM the kernel reported (MiB).
    pub ram_mib: u64,
    /// Milliseconds of copying and of checking.
    pub copy_ms: u64,
    /// Milliseconds of checking.
    pub verify_ms: u64,
    /// The line for the screen.
    pub line: String,
    /// Why this mode (or why the copy was given up).
    pub why: String,
    /// wave25 GL: the copy runs in the background (the pool on the RAM disk over the stick).
    pub background: bool,
    /// wave25 GL: milliseconds from the copy's start to its end (0 until then).
    pub done_ms: u64,
    /// wave25 GL review: the background copy waits for the pulled stick (put it back).
    pub stick_gone: bool,
}

/// A little-endian word of the page.
fn word(page: &[u8], off: usize) -> u64 {
    page.get(off..off + 8).map_or(0, |b| u64::from_le_bytes(b.try_into().unwrap()))
}

/// A NUL-terminated text field of the page (printable ASCII kept).
fn field(page: &[u8], off: usize, len: usize) -> String {
    let b = page.get(off..off + len).unwrap_or(&[]);
    let end = b.iter().position(|&c| c == 0).unwrap_or(b.len());
    b[..end].iter().map(|&c| if (0x20..0x7F).contains(&c) { c as char } else { '?' }).collect()
}

impl Status {
    /// Reads a status page (its first [`PAGE_BYTES`] bytes); `None` without the magic.
    pub fn parse(page: &[u8]) -> Option<Status> {
        if word(page, TS_MAGIC) != TORAM_MAGIC {
            return None;
        }
        Some(Status {
            state: word(page, TS_STATE),
            mode: word(page, TS_MODE),
            done: word(page, TS_DONE),
            total: word(page, TS_TOTAL),
            seq: word(page, TS_SEQ),
            ram_bytes: word(page, TS_RAM_BYTES),
            ram_mib: word(page, TS_RAM_MIB),
            copy_ms: word(page, TS_COPY_MS),
            verify_ms: word(page, TS_VERIFY_MS),
            line: field(page, TS_LINE, TS_TEXT_LEN),
            why: field(page, TS_WHY, TS_TEXT_LEN),
            background: word(page, TS_BACKGROUND) == 1,
            done_ms: word(page, TS_DONE_MS),
            stick_gone: word(page, TS_STICK_GONE) == 1,
        })
    }

    /// The mode's name.
    pub fn mode_name(&self) -> &'static str {
        match self.mode {
            TORAM_MODE_FULL => "full",
            TORAM_MODE_INSTALL => "install",
            TORAM_MODE_PARTIAL => "partial", // wave25 GL
            _ => "off",
        }
    }

    /// The state's name.
    pub fn state_name(&self) -> &'static str {
        match self.state {
            TORAM_ST_COPYING => "copying",
            TORAM_ST_VERIFYING => "checking",
            TORAM_ST_ACTIVE => "active",
            TORAM_ST_FELL_BACK => "fell-back",
            TORAM_ST_OFF => "off",
            _ => "none",
        }
    }

    /// The whole pool is in RAM: the stick may be removed.
    pub fn stick_removable(&self) -> bool {
        self.state == TORAM_ST_ACTIVE && self.mode == TORAM_MODE_FULL
    }
}

/// Bytes of the status page read (the words and the text fields).
pub const PAGE_BYTES: usize = TS_MODEL + 64;

/// The status page as zfs-server left it.
#[cfg(target_os = "uefi")]
fn read_page(buf: &mut [u8; PAGE_BYTES]) -> bool {
    use crate::memory::vm::MappedObject;
    let Some(obj) = crate::lx::mem::kept_of_endpoint(crate::ipc::protocol::ENDPOINT_ZFS_SERVER, TORAM_KEY_STATE) else { return false };
    let Some(frame) = obj.get_page(0) else { return false };
    let src = crate::memory::frame_allocator::phys_to_virt(frame.start_address().as_u64());
    for (i, b) in buf.iter_mut().enumerate() {
        // SAFETY: a frame of the object, through the direct map; zfs-server writes it as we read
        *b = unsafe { core::ptr::read_volatile(src.add(i)) };
    }
    true
}

/// Host builds: the page the tests set.
#[cfg(not(target_os = "uefi"))]
pub static TEST_PAGE: spin::Mutex<Option<Vec<u8>>> = spin::Mutex::new(None);

/// Host builds: the page the tests set ([`TEST_PAGE`]).
#[cfg(not(target_os = "uefi"))]
fn read_page(buf: &mut [u8; PAGE_BYTES]) -> bool {
    match TEST_PAGE.lock().as_ref() {
        Some(p) => {
            let n = p.len().min(PAGE_BYTES);
            buf.fill(0);
            buf[..n].copy_from_slice(&p[..n]);
            true
        }
        None => false,
    }
}

/// What the status page says now (`None`: zfs-server made none: not a live stick, or an
/// older zfs-server).
pub fn status() -> Option<Status> {
    let mut buf = [0u8; PAGE_BYTES];
    if !read_page(&mut buf) {
        return None;
    }
    Status::parse(&buf)
}

/// The words for zfs-server: on a live boot from a stick (`live_stick`), what the boot
/// words ask (`toram=...`, `words`: their text) or `auto`, and the RAM (`ram_mib`).
pub fn zfs_words(live_stick: bool, words: &[u8], ram_mib: u64) -> Vec<String> {
    if !live_stick {
        return Vec::new();
    }
    let mut ask = "auto";
    for w in words.split(|&b| b == b' ') {
        if let Some(v) = w.strip_prefix(b"toram=") {
            ask = match v {
                b"full" | b"on" | b"yes" | b"all" => "full",
                b"install" | b"installer" => "install",
                b"off" | b"no" | b"stick" => "off",
                _ => ask,
            };
        }
    }
    let mut v = alloc::vec![alloc::format!("toram={}", ask), alloc::format!("ram_mib={}", ram_mib)];
    // wave25 GL: the full copy before the desktop (not in the background)
    if words.split(|&b| b == b' ').any(|w| w == b"toram_wait") {
        v.push(alloc::format!("toram_wait=1"));
    }
    // wave15 GR review: a test of a failed copy (its memory must go back)
    if words.split(|&b| b == b' ').any(|w| w == b"toram_fail") {
        v.push(alloc::format!("toram_fail=1"));
    }
    v
}

/// The status page's last change seen by [`poll`] (u64::MAX: none yet).
static SEEN_SEQ: AtomicU64 = AtomicU64::new(u64::MAX);
/// The mode once zfs-server has started ([`after_start`]): `TORAM_MODE_*` + 1 when the pool
/// runs from RAM, 0 otherwise.
static RUNNING: AtomicU64 = AtomicU64::new(0);

/// While zfs-server starts: the line for the boot logo when the status page changed since
/// the last call (`Some`), with whether the copy made progress.
pub fn poll() -> Option<(String, bool)> {
    let s = status()?;
    let before = SEEN_SEQ.swap(s.seq, Ordering::AcqRel);
    if before == s.seq {
        return None;
    }
    let copying = s.state == TORAM_ST_COPYING || s.state == TORAM_ST_VERIFYING;
    Some((s.line, copying))
}

/// zfs-server has registered: the outcome for the boot log, and the line for the boot logo
/// (`Some` when there is one to show).
pub fn after_start() -> Option<String> {
    let s = status()?;
    RUNNING.store(if s.state == TORAM_ST_ACTIVE { s.mode + 1 } else { 0 }, Ordering::Release);
    // wave25 GL: a copy behind the desktop: its end is looked for later (`runs_from_ram`)
    let behind = s.background && (s.state == TORAM_ST_COPYING || s.state == TORAM_ST_VERIFYING);
    BACKGROUND.store(behind, Ordering::Release);
    crate::kprintln!(
        "[toram] live session: mode {} ({}{}); {}{}",
        s.mode_name(),
        s.state_name(),
        if behind { " in the background" } else { "" },
        s.why,
        if s.state == TORAM_ST_ACTIVE {
            alloc::format!("; {} MiB of the pool in RAM, copied in {} ms, checked in {} ms", s.ram_bytes >> 20, s.copy_ms, s.verify_ms)
        } else {
            String::new()
        }
    );
    if behind {
        #[cfg(target_os = "uefi")]
        crate::task::spawn("toram-follow", follow, crate::task::TaskPriority::Low);
        return Some(String::from(BACKGROUND_LINE));
    }
    (!s.line.is_empty()).then_some(s.line)
}

// wave25 GL begin
/// The line under the boot logo while the copy goes on behind the desktop.
pub const BACKGROUND_LINE: &str = "Hydra is being copied into memory while it starts: keep the USB stick in until it says so";

/// A copy behind the desktop was going on at the last look ([`after_start`], [`runs_from_ram`]).
static BACKGROUND: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);

/// The outcome of a copy behind the desktop once it ended (`Some(line for the log)`), from a
/// status page; `None` while it goes on. Sets [`RUNNING`].
pub fn background_outcome(s: &Status) -> Option<String> {
    if s.state == TORAM_ST_COPYING || s.state == TORAM_ST_VERIFYING {
        return None;
    }
    RUNNING.store(if s.state == TORAM_ST_ACTIVE { s.mode + 1 } else { 0 }, Ordering::Release);
    Some(if s.stick_removable() {
        alloc::format!("[toram] the copy into memory is done after {} ms ({} MiB): the USB stick can be removed", s.done_ms, s.ram_bytes >> 20)
    } else {
        alloc::format!("[toram] the copy into memory ended as mode {} ({}): {}; the USB stick must stay in", s.mode_name(), s.state_name(), s.why)
    })
}
// wave25 GL end

/// wave25 GL: while the copy goes on behind the desktop: `/run/hydra/toram` is written again
/// every few seconds when the status page changed (the desktop's notice reads its progress
/// and its end), until the copy ended (the end is logged by `runs_from_ram`, through
/// `run_file`). Before wave 25 the file was written once at boot (the copy was done by then).
#[cfg(target_os = "uefi")]
fn follow() {
    let mut seen = u64::MAX;
    let mut gone = false;
    loop {
        crate::task::sleep_ms(FOLLOW_MS);
        let Some(s) = status() else { break };
        // wave25 GL review: the stick pulled before the copy ended, and put back
        if s.stick_gone != gone {
            gone = s.stick_gone;
            if gone {
                crate::kprintln!("[toram] the USB stick was pulled before Hydra was wholly in memory: the copy waits for it (put it back)");
            } else {
                crate::kprintln!("[toram] the USB stick is back: the copy into memory goes on");
            }
        }
        let ending = s.state != TORAM_ST_COPYING && s.state != TORAM_ST_VERIFYING;
        if s.seq != seen || ending {
            seen = s.seq;
            crate::compat::linux::devices::refresh_toram();
        }
        if ending || !BACKGROUND.load(Ordering::Acquire) {
            break;
        }
    }
    crate::task::exit();
}

/// wave25 GL: how often [`follow`] looks (ms).
pub const FOLLOW_MS: u64 = 3000;

/// Whether the whole pool runs from RAM (the stick may be gone).
pub fn runs_from_ram() -> bool {
    // wave25 GL: a copy behind the desktop may have ended since the last look
    if BACKGROUND.load(Ordering::Acquire) {
        if let Some(line) = status().as_ref().and_then(background_outcome) {
            if BACKGROUND.swap(false, Ordering::AcqRel) {
                crate::kprintln!("{}", line);
            }
        }
    }
    RUNNING.load(Ordering::Acquire) == TORAM_MODE_FULL + 1
}

/// `/run/hydra/toram` (for the desktop's notice and the installer): `None` when zfs-server
/// made no status page.
pub fn run_file() -> Option<Vec<u8>> {
    let _ = runs_from_ram(); // wave25 GL: a copy behind the desktop that ended is logged
    let s = status()?;
    Some(
        alloc::format!(
            "mode={}\nstate={}\nstick_removable={}\nram_mib={}\nram_bytes={}\nwhy={}\nbackground={}\ndone={}\ntotal={}\nline={}\ncopy_ms={}\nverify_ms={}\ndone_ms={}\nstick_gone={}\n",
            s.mode_name(),
            s.state_name(),
            s.stick_removable() as u8,
            s.ram_mib,
            s.ram_bytes,
            s.why,
            s.background as u8, // wave25 GL: the copy behind the desktop and its progress
            s.done,
            s.total,
            s.line,
            s.copy_ms,
            s.verify_ms,
            s.done_ms,
            s.stick_gone as u8
        )
        .into_bytes(),
    )
}
