//! # Trial boots and the hardware watchdog's feeding (wave16 GR)
//!
//! `hydra-trial` (`tools/remote/hydra-trial`, in the Ubuntu root) boots a test kernel once
//! through the firmware's `BootNext`, from a boot entry "Hydra trial" whose load options are
//! boot words: `trial` (this is a trial boot), `trialwait=S` (how long the trial may take to
//! come up), `logto=A.B.C.D:PORT` (the network log, [`crate::arch::netlog`]), and for tests
//! `testhang=S`, `testpanic=S`, `testnoup`. The firmware clears `BootNext` when it uses it, so
//! any later restart (a watchdog reset, a panic's restart, the power button) starts the
//! good kernel of `BootOrder` again.
//!
//! **The watchdog** ([`crate::arch::tco`]) is armed on every trial boot, and on normal boots
//! only when `/etc/hydra/watchdog` in the Ubuntu root says `on` (`hydra-watchdog on|off`;
//! the boot words `watchdog=on|off` override it). A kernel task, the feeder, reloads it
//! every [`FEED_PERIOD_MS`] while the system is healthy ([`decide`]):
//! - until the supervisor's first sweep: for at most [`BOOT_LIMIT_S`] seconds of boot;
//! - then: the supervisor sweeps (once a second) and no core service has been dead, faulted,
//!   restarting or deaf to its heartbeats for [`CORE_BAD_MS`] in a row;
//! - on a trial boot, until `/run/hydra/trial-ok` (made by root when sshd, the login screen
//!   or the desktop is up and, w29-n review 3, the network is proven: an inbound ssh
//!   connection or the default gateway answering; `hydra-remote-start`) appears: for at most
//!   `trialwait` seconds.
//!
//! When it stops feeding, the chipset resets the machine within the watchdog's time. A
//! hang with interrupts off everywhere stops the feeder too. A machine without the TCO
//! block restarts itself (an orderly restart) when a trial does not come up in time.
//!
//! Files for userland, in the Ubuntu root: `/run/hydra/boot-image` (the loaded image's
//! path), `/run/hydra/watchdog` (`key=value` lines: found, armed, trial, up, ...).
//!
//! The first part of this file is plain logic (host-tested in `tests/host-w16-r`).

/// How long a trial boot may take to reach sshd or the login screen (`trialwait=S`).
pub const DEFAULT_TRIAL_WAIT_S: u64 = 600;
/// The watchdog's time from the last reload to the reset (`watchdogtime=S`).
pub const DEFAULT_HANG_S: u64 = 60;
/// The longest boot before the supervisor's first sweep.
pub const BOOT_LIMIT_S: u64 = 300;
/// A sweep older than this means the supervisor stopped.
pub const SWEEP_STALE_MS: u64 = 15_000;
/// A core service unwell this long without a break stops the feeding.
pub const CORE_BAD_MS: u64 = 90_000;
/// How often the feeder looks.
pub const FEED_PERIOD_MS: u64 = 2_000;

/// What the boot words ask.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Config {
    /// `trial`: a trial boot.
    pub trial: bool,
    /// `trialwait=S`.
    pub trial_wait_s: u64,
    /// `watchdogtime=S`.
    pub hang_s: u64,
    /// `watchdog=on|off` (`None`: the pool's setting decides).
    pub watchdog: Option<bool>,
    /// `logto=A.B.C.D:PORT`.
    pub logto: Option<([u8; 4], u16)>,
    /// Test words (trial boots only): hang with interrupts off everywhere at `S` s of uptime.
    pub test_hang_s: Option<u64>,
    /// A kernel panic at `S` s of uptime.
    pub test_panic_s: Option<u64>,
    /// `/run/hydra/trial-ok` is not looked at (a trial that never comes up).
    pub test_noup: bool,
}

/// The number after `key` in word `w` (`trialwait=600`).
fn number(w: &[u8], key: &[u8]) -> Option<u64> {
    let v = w.strip_prefix(key)?;
    if v.is_empty() || v.len() > 9 || !v.iter().all(u8::is_ascii_digit) {
        return None;
    }
    Some(v.iter().fold(0u64, |n, d| n * 10 + (d - b'0') as u64))
}

/// `A.B.C.D:PORT` (port 1-65535).
pub fn parse_logto(v: &[u8]) -> Option<([u8; 4], u16)> {
    let colon = v.iter().rposition(|&c| c == b':')?;
    let (host, port) = (&v[..colon], &v[colon + 1..]);
    let port = number(port, b"")?;
    if port == 0 || port > 65535 {
        return None;
    }
    let mut ip = [0u8; 4];
    let mut parts = host.split(|&c| c == b'.');
    for b in ip.iter_mut() {
        let n = number(parts.next()?, b"")?;
        if n > 255 {
            return None;
        }
        *b = n as u8;
    }
    if parts.next().is_some() {
        return None;
    }
    Some((ip, port as u16))
}

impl Config {
    /// The configuration the boot words `text` (whitespace-separated, lower case) give.
    pub fn from_words(text: &[u8]) -> Self {
        let mut c = Config { trial_wait_s: DEFAULT_TRIAL_WAIT_S, hang_s: DEFAULT_HANG_S, ..Default::default() };
        let (mut hang, mut panic, mut noup) = (None, None, false);
        for w in text.split(|c| c.is_ascii_whitespace()).filter(|w| !w.is_empty()) {
            match w {
                b"trial" => c.trial = true,
                b"watchdog=on" => c.watchdog = Some(true),
                b"watchdog=off" => c.watchdog = Some(false),
                b"testnoup" => noup = true,
                _ => {
                    if let Some(n) = number(w, b"trialwait=") {
                        c.trial_wait_s = n.clamp(30, 86_400);
                    } else if let Some(n) = number(w, b"watchdogtime=") {
                        c.hang_s = n.clamp(10, 1200);
                    } else if let Some(v) = w.strip_prefix(b"logto=") {
                        c.logto = parse_logto(v);
                    } else if let Some(n) = number(w, b"testhang=") {
                        hang = Some(n);
                    } else if let Some(n) = number(w, b"testpanic=") {
                        panic = Some(n);
                    }
                }
            }
        }
        // The test words act on trial boots only: a stray word never hurts a normal boot
        if c.trial {
            c.test_hang_s = hang;
            c.test_panic_s = panic;
            c.test_noup = noup;
        }
        c
    }
}

/// `on` / `off` in the pool's setting file (`/etc/hydra/watchdog`); `None` otherwise.
pub fn setting(text: &[u8]) -> Option<bool> {
    let t = text.split(|c| c.is_ascii_whitespace()).find(|w| !w.is_empty())?;
    match t {
        b"on" => Some(true),
        b"off" => Some(false),
        _ => None,
    }
}

/// Whether the watchdog should run: the boot word, else a trial boot, else the pool's
/// setting (off when there is none).
pub fn wanted(c: &Config, pool: Option<bool>) -> bool {
    c.trial || c.watchdog.or(pool).unwrap_or(false)
}

/// Why the feeder stops.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Reason {
    /// The supervisor never swept within [`BOOT_LIMIT_S`].
    BootTooLong,
    /// The supervisor's sweeps stopped.
    SweepsStopped,
    /// A core service has been unwell for [`CORE_BAD_MS`].
    CoreServices,
    /// The trial did not come up within `trialwait`.
    TrialNotUp,
}

impl Reason {
    /// As a number for an atomic (0 is "none").
    pub fn code(r: Option<Reason>) -> u8 {
        match r {
            None => 0,
            Some(Reason::BootTooLong) => 1,
            Some(Reason::SweepsStopped) => 2,
            Some(Reason::CoreServices) => 3,
            Some(Reason::TrialNotUp) => 4,
        }
    }

    /// From [`Reason::code`] (unknown numbers: none).
    pub fn from_code(c: u8) -> Option<Reason> {
        match c {
            1 => Some(Reason::BootTooLong),
            2 => Some(Reason::SweepsStopped),
            3 => Some(Reason::CoreServices),
            4 => Some(Reason::TrialNotUp),
            _ => None,
        }
    }

    /// For the log.
    pub fn text(self) -> &'static str {
        match self {
            Reason::BootTooLong => "the boot did not reach the services' watchdog in time",
            Reason::SweepsStopped => "the supervisor's sweeps stopped",
            Reason::CoreServices => "a core service (file server or Linux layer) stayed unwell",
            Reason::TrialNotUp => "the trial boot did not reach sshd or the login screen in time",
        }
    }
}

/// The feeder's decision at uptime `now_ms`, from the supervisor's health (`sweep_ms`: the
/// last sweep's uptime, 0 = none yet; `bad_since_ms`: since when a core service is unwell,
/// 0 = all well) and whether the trial came up.
pub fn decide(now_ms: u64, sweep_ms: u64, bad_since_ms: u64, c: &Config, up: bool) -> Result<(), Reason> {
    if c.trial && !up && now_ms >= c.trial_wait_s * 1000 {
        return Err(Reason::TrialNotUp);
    }
    if sweep_ms == 0 {
        return if now_ms < BOOT_LIMIT_S * 1000 { Ok(()) } else { Err(Reason::BootTooLong) };
    }
    if now_ms.saturating_sub(sweep_ms) > SWEEP_STALE_MS {
        return Err(Reason::SweepsStopped);
    }
    if bad_since_ms != 0 && now_ms.saturating_sub(bad_since_ms) >= CORE_BAD_MS {
        return Err(Reason::CoreServices);
    }
    Ok(())
}

/// The UEFI file path of a loaded image, from its device path's media file-path nodes
/// (type 4, subtype 4: NUL-ended UCS-2) as `(type, subtype, data)`: joined, `/` as `\`.
pub fn image_path<'a>(nodes: impl Iterator<Item = (u8, u8, &'a [u8])>) -> alloc::string::String {
    let mut out = alloc::string::String::new();
    for (ty, sub, data) in nodes {
        if ty != 4 || sub != 4 {
            continue;
        }
        let units = data.chunks_exact(2).map(|c| u16::from_le_bytes([c[0], c[1]])).take_while(|&u| u != 0);
        let part: alloc::string::String = char::decode_utf16(units).map(|r| r.unwrap_or('?')).map(|ch| if ch == '/' { '\\' } else { ch }).collect();
        if !out.is_empty() && !out.ends_with('\\') && !part.starts_with('\\') {
            out.push('\\');
        }
        out.push_str(&part);
    }
    out
}

/// `/run/hydra/watchdog`'s text.
#[allow(clippy::too_many_arguments)]
pub fn status_text(found: bool, armed: bool, timeout_s: u64, c: &Config, up: bool, stopped: Option<Reason>, last_reset_watchdog: bool, feeds: u64) -> alloc::string::String {
    alloc::format!(
        "found={}\narmed={}\ntimeout={}\ntrial={}\ntrialwait={}\nup={}\nfeeding={}\nlast_reset={}\nfeeds={}\nlogto={}\n",
        found as u8,
        armed as u8,
        timeout_s,
        c.trial as u8,
        c.trial_wait_s,
        up as u8,
        match stopped {
            None => "yes",
            Some(r) => r.text(),
        },
        if last_reset_watchdog { "watchdog" } else { "other" },
        feeds,
        match c.logto {
            Some((ip, port)) => alloc::format!("{}.{}.{}.{}:{}", ip[0], ip[1], ip[2], ip[3], port),
            None => alloc::string::String::from("-"),
        }
    )
}

/// Watchdog resets in a row on normal boots after which the kernel sets
/// `/etc/hydra/watchdog` to `off` (a machine that cannot stay healthy, for example a core
/// service that stays faulted, would otherwise be reset forever).
pub const RESETS_TO_OFF: u32 = 3;

/// `/run/hydra/boot-history` (in the pool: it outlives restarts): the last boot's kind and
/// the watchdog resets in a row of normal boots so far.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct History {
    /// The last boot was a trial boot (`None`: not known).
    pub prev_trial: Option<bool>,
    /// Watchdog resets in a row, each ending a normal boot.
    pub resets: u32,
}

impl History {
    /// From the file's `kind=trial|normal` and `resets=N` lines.
    pub fn parse(text: &[u8]) -> Self {
        let mut h = History::default();
        for line in text.split(|&c| c == b'\n') {
            let line = line.strip_suffix(b"\r").unwrap_or(line);
            if line == b"kind=trial" {
                h.prev_trial = Some(true);
            } else if line == b"kind=normal" {
                h.prev_trial = Some(false);
            } else if let Some(n) = line.strip_prefix(b"resets=") {
                h.resets = core::str::from_utf8(n).ok().and_then(|t| t.trim().parse().ok()).unwrap_or(0);
            }
        }
        h
    }

    /// The file's text for this boot.
    pub fn text(trial: bool, resets: u32) -> alloc::string::String {
        alloc::format!("kind={}\nresets={}\n", if trial { "trial" } else { "normal" }, resets)
    }
}

/// The watchdog resets in a row of normal boots, counted at this boot's start: one more when
/// a watchdog reset ended a normal boot; unchanged when it ended a trial boot (or one of
/// unknown kind), and on trial boots; 0 after any other start.
pub fn reset_streak(h: History, trial: bool, watchdog_reset: bool) -> u32 {
    if trial {
        return h.resets;
    }
    match (watchdog_reset, h.prev_trial) {
        (false, _) => 0,
        (true, Some(false)) => h.resets.saturating_add(1),
        (true, _) => h.resets,
    }
}

#[cfg(target_os = "uefi")]
pub use hw::*;

#[cfg(target_os = "uefi")]
mod hw {
    use super::*;
    use crate::arch::tco;
    use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU8, Ordering};
    use spin::{Mutex, Once};

    /// The boot words' configuration (decided before `ExitBootServices`).
    static CONFIG: Once<Config> = Once::new();
    /// The loaded image's path.
    static IMAGE: Mutex<alloc::string::String> = Mutex::new(alloc::string::String::new());
    /// `/run/hydra/trial-ok` was seen.
    static UP: AtomicBool = AtomicBool::new(false);
    /// The pool's setting (`/etc/hydra/watchdog`), as last read.
    static POOL_SETTING: Mutex<Option<bool>> = Mutex::new(None);

    const ROOT: &str = "/ubuntu";

    /// The configuration (defaults before [`early`]).
    pub fn config() -> Config {
        CONFIG.get().copied().unwrap_or(Config { trial_wait_s: DEFAULT_TRIAL_WAIT_S, hang_s: DEFAULT_HANG_S, ..Default::default() })
    }

    /// Whether this is a trial boot.
    pub fn is_trial() -> bool {
        config().trial
    }

    /// Before `ExitBootServices` (the boot words are known): the configuration and the
    /// loaded image's path, in the log.
    pub fn early() {
        let words = crate::arch::bootopts::words().text();
        let lower: alloc::vec::Vec<u8> = words.iter().map(|c| c.to_ascii_lowercase()).collect();
        let c = *CONFIG.call_once(|| Config::from_words(&lower));
        let mut path = alloc::string::String::new();
        if let Ok(img) = uefi::boot::open_protocol_exclusive::<uefi::proto::loaded_image::LoadedImage>(uefi::boot::image_handle()) {
            if let Some(fp) = img.file_path() {
                path = image_path(fp.node_iter().map(|n| (n.full_type().0 .0, n.full_type().1 .0, n.data())));
            }
        }
        crate::kprintln!("[boot] image: {}", if path.is_empty() { "(unknown: no file path)" } else { &path });
        *IMAGE.lock() = path;
        if c.trial {
            crate::kprintln!(
                "[trial] trial boot: up to {} s to reach sshd or the login screen; watchdog reset {} s after the last sign of health{}{}{}",
                c.trial_wait_s,
                c.hang_s,
                if c.test_hang_s.is_some() { "; test: hang" } else { "" },
                if c.test_panic_s.is_some() { "; test: panic" } else { "" },
                if c.test_noup { "; test: never up" } else { "" }
            );
        }
    }

    /// After the hardware takeover: finds the watchdog, arms it when the boot words ask
    /// (a trial boot, `watchdog=on`), and starts the feeder.
    pub fn after_firmware() {
        let c = config();
        tco::probe();
        if tco::present() && c.watchdog != Some(false) && wanted(&c, None) {
            tco::arm(c.hang_s);
        } else {
            tco::halt_if_running();
        }
        if c.trial && !tco::armed() {
            crate::kprintln!("[trial] no hardware watchdog armed: a hang of this trial boot needs the power button; a trial that does not come up restarts by itself");
        }
        crate::task::spawn("watchdog-feed", feeder, crate::task::TaskPriority::High);
        if c.logto.is_some() {
            crate::arch::netlog::start(c.logto);
        }
    }

    /// The pool's setting file.
    fn read_setting() -> Option<bool> {
        let mut buf = [0u8; 64];
        let n = crate::fs::ZfsClient::read_file_by_path(&alloc::format!("{}/etc/hydra/watchdog", ROOT), &mut buf).ok()?;
        setting(&buf[..n])
    }

    /// `after_pool` finished: from now on a `trial-ok` is this boot's (the old one is gone
    /// and Linux programs, which make it, start only after it).
    static AFTER_POOL: AtomicBool = AtomicBool::new(false);
    /// `/ubuntu/run/hydra` is a root-owned directory nobody else may write (checked by
    /// `after_pool`): only then does the kernel write files there.
    static RUN_OK: AtomicBool = AtomicBool::new(false);
    /// Why the feeder stopped feeding (for the status file; [`Reason::code`]: an atomic, not
    /// a lock the high-priority feeder could spin on while a normal task holds it), and
    /// whether the status file is to be written again.
    static STOPPED: AtomicU8 = AtomicU8::new(0);
    static STATUS_DIRTY: AtomicBool = AtomicBool::new(false);
    /// Watchdog resets in a row of normal boots (as counted at this boot's start), and
    /// whether this boot set `/etc/hydra/watchdog` to `off` because of them.
    static RESETS_IN_ROW: AtomicU32 = AtomicU32::new(0);
    static AUTO_OFF: AtomicBool = AtomicBool::new(false);
    /// The feeder's own restart (a trial that did not come up): the watchdog stays armed
    /// through it ([`before_reset`]).
    static KEEP_ARMED: AtomicBool = AtomicBool::new(false);

    /// Whether `path` (not followed if a link) is a directory owned by root that neither
    /// its group nor others may write.
    fn root_only_dir(path: &str) -> bool {
        match crate::fs::ZfsClient::resolve(0, path.as_bytes(), false).and_then(crate::fs::ZfsClient::getattr) {
            Ok(a) => a.mode & 0o170000 == 0o040000 && a.uid == 0 && a.mode & 0o022 == 0,
            Err(_) => false,
        }
    }

    /// After the file server is up, before any Linux program: a stale `trial-ok` of an
    /// earlier boot goes, the image path is written, and the pool's setting is read.
    pub fn after_pool() {
        let run = alloc::format!("{}/run/hydra", ROOT);
        let _ = crate::fs::ZfsClient::create_dir_all(&run);
        // The files below are written following links: only into a directory that only
        // root can change (/run and /run/hydra both)
        let ok = root_only_dir(&alloc::format!("{}/run", ROOT)) && root_only_dir(&run);
        RUN_OK.store(ok, Ordering::Release);
        if ok {
            // /run is in the pool here (it outlives a restart): this boot's markers start
            // afresh (trial-ok: the trial came up; trial-watch: hydra-remote-start's watcher)
            let _ = crate::fs::ZfsClient::remove_file(&alloc::format!("{}/trial-ok", run));
            let _ = crate::fs::ZfsClient::remove_file(&alloc::format!("{}/trial-watch", run));
            let _ = crate::fs::ZfsClient::remove_file(&alloc::format!("{}/trial-booted", run));
            let img = IMAGE.lock().clone();
            let _ = crate::fs::ZfsClient::write_file_by_path_batch(&alloc::format!("{}/boot-image", run), alloc::format!("{}\n", img).as_bytes());
            // w28-u: this kernel's stamp and the boot-file directory it used (hydra-update)
            let (dir, stamp) = crate::fs::client::BOOT_BIN_DIR.lock().clone().unwrap_or((alloc::string::String::from(r"\bin"), None));
            let (id, ver) = stamp.unwrap_or((alloc::string::String::from("none"), alloc::string::String::from("none")));
            let _ = crate::fs::ZfsClient::write_file_by_path_batch(&alloc::format!("{}/kernel-stamp", run), alloc::format!("id={}\nversion={}\nbootbin={}\n", id, ver, dir).as_bytes());
        } else {
            crate::kprintln!("[trial] {} is not a root-only directory: no status files written there, and a trial cannot be seen as up", run);
        }
        let mut pool = read_setting();
        if ok {
            pool = count_resets(&run, pool);
        }
        *POOL_SETTING.lock() = pool;
        apply_setting(pool);
        write_status();
        AFTER_POOL.store(true, Ordering::Release);
    }

    /// `/run/hydra/boot-history`: counts the watchdog resets in a row of normal boots and,
    /// at [`RESETS_TO_OFF`], sets the pool's setting `on` to `off` (written only into a
    /// root-only `/etc/hydra`). Returns the setting to use now.
    fn count_resets(run: &str, pool: Option<bool>) -> Option<bool> {
        let c = config();
        let path = alloc::format!("{}/boot-history", run);
        let mut buf = [0u8; 128];
        let old = crate::fs::ZfsClient::read_file_by_path(&path, &mut buf).map(|n| History::parse(&buf[..n])).unwrap_or_default();
        let mut streak = reset_streak(old, c.trial, tco::last_reset_was_watchdog());
        let mut pool_now = pool;
        if !c.trial && streak >= RESETS_TO_OFF {
            if c.watchdog == Some(true) {
                crate::kprintln!("[watchdog] {} watchdog resets in a row on normal boots; the boot word watchdog=on keeps it on", streak);
            } else if pool == Some(true) {
                let dir = alloc::format!("{}/etc/hydra", ROOT);
                if root_only_dir(&alloc::format!("{}/etc", ROOT)) && root_only_dir(&dir)
                    && crate::fs::ZfsClient::write_file_by_path_batch(&alloc::format!("{}/watchdog", dir), b"off\n").is_ok()
                {
                    crate::kprintln!("[watchdog] {} watchdog resets in a row on normal boots: /etc/hydra/watchdog set to off (hydra-watchdog on arms it again)", streak);
                    AUTO_OFF.store(true, Ordering::Release);
                    pool_now = Some(false);
                    streak = 0;
                } else {
                    crate::kprintln!("[watchdog] {} watchdog resets in a row on normal boots, but /etc/hydra/watchdog could not be set to off", streak);
                }
            }
        }
        RESETS_IN_ROW.store(streak, Ordering::Relaxed);
        let _ = crate::fs::ZfsClient::write_file_by_path_batch(&path, History::text(c.trial, streak).as_bytes());
        // On disk before a hang can reset the machine again
        let _ = crate::fs::ZfsClient::sync_flush();
        pool_now
    }

    /// Arms or disarms for the pool's setting (not on trial boots, nor against a boot word).
    fn apply_setting(pool: Option<bool>) {
        let c = config();
        if c.trial || c.watchdog.is_some() || !tco::present() {
            return;
        }
        let want = wanted(&c, pool);
        if want && !tco::armed() {
            crate::kprintln!("[watchdog] /etc/hydra/watchdog says on");
            tco::arm(c.hang_s);
        } else if !want && tco::armed() {
            crate::kprintln!("[watchdog] /etc/hydra/watchdog says off: disarmed");
            tco::disarm();
        }
    }

    /// `/run/hydra/watchdog`.
    fn write_status() {
        if !RUN_OK.load(Ordering::Acquire) {
            return;
        }
        let c = config();
        let stopped = Reason::from_code(STOPPED.load(Ordering::Acquire));
        let mut text = status_text(tco::present(), tco::armed(), tco::timeout_s(), &c, UP.load(Ordering::Relaxed), stopped, tco::last_reset_was_watchdog(), tco::FEEDS.load(Ordering::Relaxed));
        text.push_str(&alloc::format!("resets_in_row={}\nauto_off={}\n", RESETS_IN_ROW.load(Ordering::Relaxed), AUTO_OFF.load(Ordering::Acquire) as u8));
        let _ = crate::fs::ZfsClient::write_file_by_path_batch(&alloc::format!("{}/run/hydra/watchdog", ROOT), text.as_bytes());
    }

    /// Whether root made `/run/hydra/trial-ok` (this boot's: only after [`after_pool`]).
    fn trial_ok() -> bool {
        if !AFTER_POOL.load(Ordering::Acquire) || !RUN_OK.load(Ordering::Acquire) {
            return false;
        }
        let path = alloc::format!("{}/run/hydra/trial-ok", ROOT);
        crate::fs::ZfsClient::resolve(0, path.as_bytes(), false).and_then(crate::fs::ZfsClient::getattr).is_ok_and(|a| a.uid == 0)
    }

    /// w28-u: built as the updater test's broken kernel (`HYDRA_TEST_BROKEN_KERNEL=1 cargo build`).
    const BROKEN_TEST_KERNEL: bool = option_env!("HYDRA_TEST_BROKEN_KERNEL").is_some();

    /// The feeder task (see the module's text). It never waits for the file server (a
    /// stalled pool must not cost a healthy machine its reset grace): the file work is
    /// [`io_task`]'s.
    fn feeder() {
        let c = config();
        crate::task::spawn("watchdog-io", io_task, crate::task::TaskPriority::Normal);
        let mut stopped: Option<Reason> = None;
        let mut stopped_at = 0u64;
        let tests_due = c.test_panic_s.is_some() || c.test_hang_s.is_some();
        loop {
            crate::task::sleep_ms(FEED_PERIOD_MS);
            let now = crate::arch::pit::uptime_ms();
            // w28-u: the updater's VM test kernel, broken on purpose (built with
            // HYDRA_TEST_BROKEN_KERNEL set; never in a normal build): a panic 20 s into any boot
            if BROKEN_TEST_KERNEL && now >= 20_000 {
                panic!("HYDRA_TEST_BROKEN_KERNEL: this test kernel is broken on purpose (tools/updater/test/vm-test.sh)");
            }
            // Test words (trial boots only)
            if tests_due {
                if let Some(s) = c.test_panic_s.filter(|&s| now >= s * 1000) {
                    panic!("testpanic={}: the trial boot's test panic", s);
                }
                if let Some(s) = c.test_hang_s.filter(|&s| now >= s * 1000) {
                    crate::kprintln!("[trial] testhang={}: hanging every CPU with interrupts off now", s);
                    crate::arch::bootlog::write_now();
                    crate::task::sleep_ms(1500);
                    crate::arch::smp::hang_all();
                }
            }
            let (sweep, bad) = crate::task::supervisor::health();
            match decide(now, sweep, bad, &c, UP.load(Ordering::Relaxed)) {
                Ok(()) => {
                    // Healthy again after a passing trouble (never after a trial that did
                    // not come up: that one falls back)
                    if let Some(r) = stopped.filter(|&r| r != Reason::TrialNotUp) {
                        stopped = None;
                        STOPPED.store(0, Ordering::Release);
                        STATUS_DIRTY.store(true, Ordering::Release);
                        crate::kprintln!("[watchdog] healthy again after: {}; fed again", r.text());
                    }
                    if stopped.is_none() {
                        tco::feed();
                    }
                }
                Err(r) => {
                    if stopped.is_none() {
                        stopped = Some(r);
                        stopped_at = now;
                        STOPPED.store(Reason::code(Some(r)), Ordering::Release);
                        STATUS_DIRTY.store(true, Ordering::Release);
                        if tco::armed() {
                            crate::kprintln!("[watchdog] no longer fed: {}; the chipset resets the machine within {} s", r.text(), tco::timeout_s());
                        } else {
                            crate::kprintln!("[watchdog] unhealthy: {} (no watchdog armed)", r.text());
                        }
                    }
                    // A trial that did not come up on a machine without an armed watchdog
                    // (or where it did not reset in time): an orderly restart, to the
                    // good kernel of BootOrder (the watchdog stays armed through it, with a
                    // long reload: the restart's own steps are covered)
                    if c.trial && stopped == Some(Reason::TrialNotUp) && (!tco::armed() || now.saturating_sub(stopped_at) > (tco::timeout_s() + 60) * 1000) {
                        crate::kprintln!("[trial] restarting to the good kernel");
                        KEEP_ARMED.store(true, Ordering::Release);
                        // (w23-u review 2: reloaded long before the restart's disk flush (15 s
                        // at most) and pool commit (30 s at most) too, not only after them:
                        // this task feeds no more meanwhile)
                        tco::reload_long();
                        crate::arch::power::reboot();
                    }
                }
            }
        }
    }

    /// The feeder's file work: the trial's sign of life, `hydra-watchdog on|off` (every
    /// 30 s), the status file (on changes, and every 30 s while armed).
    fn io_task() {
        let c = config();
        let mut last_look = 0u64;
        loop {
            crate::task::sleep_ms(FEED_PERIOD_MS);
            if !AFTER_POOL.load(Ordering::Acquire) {
                continue;
            }
            let now = crate::arch::pit::uptime_ms();
            if c.trial && !UP.load(Ordering::Relaxed) && !c.test_noup && trial_ok() {
                UP.store(true, Ordering::Relaxed);
                crate::kprintln!("[trial] the trial boot is up (trial-ok: sshd, the login screen or the desktop, and the network) after {} s", now / 1000);
                STATUS_DIRTY.store(true, Ordering::Release);
            }
            if now.saturating_sub(last_look) >= 30_000 {
                last_look = now;
                if !c.trial {
                    let pool = read_setting();
                    let changed = { let mut p = POOL_SETTING.lock(); let ch = *p != pool; *p = pool; ch };
                    if changed {
                        apply_setting(pool);
                        STATUS_DIRTY.store(true, Ordering::Release);
                    }
                }
                if tco::armed() {
                    STATUS_DIRTY.store(true, Ordering::Release);
                }
            }
            if STATUS_DIRTY.swap(false, Ordering::AcqRel) {
                write_status();
            }
        }
    }

    /// Before a power-off (`power_off`) or a restart through `power::reboot`. Orderly ones
    /// (`reboot`, `hydra-trial reboot`, the desktop's restart) stop the watchdog and put
    /// `NO_REBOOT` back: whether the timer survives the chipset's reset is not known for
    /// every chipset, and a kernel without this driver (an older one, a stick) or a long
    /// stay in the firmware's menus must not be reset. The feeder's own restart (a trial
    /// that did not come up) keeps it armed with a long reload ([`tco::reload_long`]), so a
    /// restart that hangs still ends in a reset to the good kernel (this build's: it halts
    /// or re-arms the timer right after `ExitBootServices`).
    pub fn before_reset(power_off: bool) {
        if !power_off && KEEP_ARMED.load(Ordering::Acquire) {
            tco::reload_long();
        } else {
            tco::disarm();
        }
    }

    /// Before a panic's restart (and the boot log's own restart): the watchdog stays armed
    /// with a long reload, so the wait and the reset steps are covered.
    pub fn before_hard_reset() {
        tco::reload_long();
    }

    /// w19-c: whether the restart under way is the feeder's own (a trial that did not come
    /// up): it must not wait for the file server (the restart test words are not read).
    pub fn feeder_restart() -> bool {
        KEEP_ARMED.load(Ordering::Acquire)
    }
}

/// Host builds (unit tests): nothing to stop.
#[cfg(not(target_os = "uefi"))]
pub fn before_reset(_power_off: bool) {}

/// Host builds (unit tests): nothing to reload.
#[cfg(not(target_os = "uefi"))]
pub fn before_hard_reset() {}

/// Host builds (unit tests): no feeder (w19-c).
#[cfg(not(target_os = "uefi"))]
pub fn feeder_restart() -> bool {
    false
}
