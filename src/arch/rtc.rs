//! # CMOS Real-Time Clock
//!
//! Reads the battery-backed MC146818 RTC once at boot to establish the wall-clock time,
//! then advances it with the PIT tick counter. Provides Unix-epoch timestamps for the
//! filesystem and `CLOCK_REALTIME`.

use core::sync::atomic::{AtomicU64, Ordering};
use x86_64::instructions::port::Port;

/// Unix time (seconds) at PIT tick 0, derived from the RTC reading at boot.
static BOOT_EPOCH: AtomicU64 = AtomicU64::new(0);

/// Reads a single byte from a specified CMOS register index.
///
/// Disables NMI (Non-Maskable Interrupts) by setting bit 7 of the index port `0x70`,
/// writes the target register index, and reads the resulting value from data port `0x71`.
///
/// # Arguments
///
/// * `reg` - CMOS register index (0x00..0x7F) to inspect.
///
/// # Returns
///
/// The 8-bit value stored in the requested CMOS register.
///
/// # Panics
///
/// *Guaranteed to never panic under normal execution.*
fn cmos_read(reg: u8) -> u8 {
    let mut index: Port<u8> = Port::new(0x70);
    let mut data: Port<u8> = Port::new(0x71);
    unsafe {
        index.write(reg | 0x80); // keep NMI disabled while selecting
        data.read()
    }
}

/// Checks whether an internal RTC time update cycle is currently in progress.
///
/// Inspects bit 7 of Status Register A (0x0A). When this bit is set, the RTC is
/// updating its internal registers and reads may produce inconsistent or corrupted values.
///
/// # Returns
///
/// `true` if an update is underway; `false` if safe to read time registers.
///
/// # Panics
///
/// *Guaranteed to never panic under normal execution.*
fn update_in_progress() -> bool {
    cmos_read(0x0A) & 0x80 != 0
}

/// Reads raw CMOS time registers after ensuring no update cycle is occurring.
///
/// # Returns
///
/// A 7-byte array containing `[seconds, minutes, hours, day, month, year, century]`.
///
/// # Panics
///
/// *Guaranteed to never panic under normal execution.*
fn read_raw() -> [u8; 7] {
    while update_in_progress() {}
    [cmos_read(0x00), cmos_read(0x02), cmos_read(0x04), cmos_read(0x07), cmos_read(0x08), cmos_read(0x09), cmos_read(0x32)]
}

/// Computes the number of days from the Unix epoch (1970-01-01) to a given civil date.
///
/// Implements the proleptic Gregorian calendar algorithm.
///
/// # Arguments
///
/// * `y` - Year (e.g., 2026).
/// * `m` - Month (1..=12).
/// * `d` - Day of month (1..=31).
///
/// # Returns
///
/// Number of elapsed days since January 1, 1970 (can be negative for dates prior to 1970).
///
/// # Panics
///
/// *Guaranteed to never panic under normal execution.*
fn days_from_civil(y: i64, m: i64, d: i64) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let mp = (m + 9) % 12;
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

/// Reads the battery-backed RTC and initializes the monotonic system boot epoch.
///
/// Must be invoked once during bootstrap after the PIT timer is active. Samples the
/// RTC repeatedly until two consecutive reads agree to prevent rollover race conditions,
/// converts BCD/binary values to civil time, and stores the Unix epoch baseline.
///
/// # Panics
///
/// *Guaranteed to never panic under normal execution.*
pub fn init() {
    // Read until two consecutive samples agree, so we never catch a rollover mid-read
    let mut a = read_raw();
    loop {
        let b = read_raw();
        if a == b {
            break;
        }
        a = b;
    }
    let status_b = cmos_read(0x0B);
    let bcd = status_b & 0x04 == 0;
    let conv = |v: u8| -> i64 {
        if bcd {
            ((v & 0x0F) + (v >> 4) * 10) as i64
        } else {
            v as i64
        }
    };
    let sec = conv(a[0]);
    let min = conv(a[1]);
    // (w29-n review 1: 12-hour mode: 12 AM is hour 0, 12 PM hour 12)
    let hour = super::acpi_s5::rtc_hour_decode(a[2], bcd, status_b & 0x02 != 0) as i64;
    let day = conv(a[3]);
    let month = conv(a[4]);
    let century = if a[6] != 0 { conv(a[6]) } else { 20 };
    let year = century * 100 + conv(a[5]);

    let unix = days_from_civil(year, month, day) * 86_400 + hour * 3600 + min * 60 + sec;
    let elapsed = crate::arch::pit::ticks() / 100;
    BOOT_EPOCH.store((unix.max(0) as u64).saturating_sub(elapsed), Ordering::SeqCst);
}

/// Returns the current wall-clock time as (seconds, nanoseconds) since the Unix epoch.
///
/// Computes real-time clock values by adding elapsed PIT timer ticks to the initial
/// boot epoch captured by `init()`.
///
/// # Returns
///
/// A tuple `(secs, nanos)` where `secs` is seconds since 1970-01-01T00:00:00Z and
/// `nanos` is sub-second nanoseconds within the current second.
///
/// # Panics
///
/// *Guaranteed to never panic under normal execution.*
pub fn now() -> (u64, u32) {
    let base = BOOT_EPOCH.load(Ordering::Relaxed) as i128 * 1_000_000_000 + crate::arch::pit::now_ns() as i128;
    let t = (base + OFFSET_NS.load(Ordering::Relaxed) as i128).max(0);
    ((t / 1_000_000_000) as u64, (t % 1_000_000_000) as u32)
}

/// Nanoseconds of the wall clock at boot (the CMOS clock's epoch, plus what
/// `settimeofday` adjusted): the wall clock is this plus [`crate::arch::pit::now_ns`].
pub fn wall_base_ns() -> i64 {
    (BOOT_EPOCH.load(Ordering::Relaxed) as i128 * 1_000_000_000 + OFFSET_NS.load(Ordering::Relaxed) as i128) as i64
}

/// Nanoseconds the wall clock was set off the CMOS clock (`settimeofday`, `clock_settime`).
static OFFSET_NS: core::sync::atomic::AtomicI64 = core::sync::atomic::AtomicI64::new(0);

/// Sets the wall clock to `secs` and `nanos` past the epoch (the hardware clock is not
/// written).
pub fn set_now(secs: u64, nanos: u32) {
    let ticks = crate::arch::pit::ticks();
    let freq = crate::arch::pit::frequency_hz().max(1);
    let base = BOOT_EPOCH.load(Ordering::Relaxed) as i128 * 1_000_000_000 + (ticks as i128 * 1_000_000_000) / freq as i128;
    let want = secs as i128 * 1_000_000_000 + nanos as i128;
    OFFSET_NS.store((want - base) as i64, Ordering::Relaxed);
    crate::arch::vdso::publish();
}

// w26-p begin: the wall clock over a sleep (S3), `arch::sleep`
/// The battery clock's time now, in seconds since the epoch (two reads that agree).
pub fn cmos_seconds() -> u64 {
    let mut a = read_raw();
    for _ in 0..10 {
        let b = read_raw();
        if a == b {
            break;
        }
        a = b;
    }
    let status_b = cmos_read(0x0B);
    let bcd = status_b & 0x04 == 0;
    let conv = |v: u8| -> i64 { if bcd { ((v & 0x0F) + (v >> 4) * 10) as i64 } else { v as i64 } };
    let hour = super::acpi_s5::rtc_hour_decode(a[2], bcd, status_b & 0x02 != 0) as i64;
    let century = if a[6] != 0 { conv(a[6]) } else { 20 };
    let year = century * 100 + conv(a[5]);
    let unix = days_from_civil(year, conv(a[4]), conv(a[3])) * 86_400 + hour * 3600 + conv(a[1]) * 60 + conv(a[0]);
    unix.max(0) as u64
}

/// After a wake: the wall clock moves on by `step_ns` (the time asleep, which the monotonic
/// clock does not count).
/// `CLOCK_BOOTTIME` counts it too ([`slept_ns`]). (Interrupts are off here: the timers that
/// depend on the wall clock are moved later, by `compat::linux::ptimer::clock_was_set`.)
pub fn after_sleep(step_ns: u64) {
    OFFSET_NS.fetch_add(step_ns.min(i64::MAX as u64) as i64, Ordering::Relaxed);
    SLEPT_NS.fetch_add(step_ns, Ordering::Relaxed);
    crate::arch::vdso::publish();
}

/// The time spent in S3 since boot (ns): `CLOCK_BOOTTIME` = the monotonic clock + this.
static SLEPT_NS: AtomicU64 = AtomicU64::new(0);

/// See [`SLEPT_NS`].
pub fn slept_ns() -> u64 {
    SLEPT_NS.load(Ordering::Relaxed)
}

/// `CLOCK_BOOTTIME` now (ns since boot, the time asleep included).
pub fn boot_ns() -> u64 {
    crate::arch::pit::now_ns() + slept_ns()
}

/// The wall clock now, in ns since the epoch.
pub fn wall_now_ns() -> i128 {
    let (s, ns) = now();
    s as i128 * 1_000_000_000 + ns as i128
}
// w26-p end

// w27-a begin: the alarm of the sleep test (`rtcwake=S`, `arch::sleep`)
/// Writes a CMOS register (NMI kept disabled while selecting, as [`cmos_read`]).
fn cmos_write(reg: u8, v: u8) {
    let mut index: Port<u8> = Port::new(0x70);
    let mut data: Port<u8> = Port::new(0x71);
    unsafe {
        index.write(reg | 0x80);
        data.write(v);
    }
}

/// Sets the battery clock's alarm `secs` seconds from now (hours, minutes and seconds; the
/// date alarm "any day") and turns its interrupt on (status B's AIE, which the chipset's
/// RTC_EN wake needs): the time it will fire, 24-hour. Interrupts should be off (the
/// alarm's IRQ 8 is not served: [`alarm_off`] clears it after the wake).
pub fn alarm_in(secs: u32) -> (u8, u8, u8) {
    use super::acpi_s5::{alarm_after, rtc_decode, rtc_encode, rtc_hour_decode, rtc_hour_encode};
    let raw = read_raw();
    let b = cmos_read(0x0B);
    let (bcd, h24) = (b & 0x04 == 0, b & 0x02 != 0);
    let (h, m, s) = alarm_after(rtc_hour_decode(raw[2], bcd, h24), rtc_decode(raw[1], bcd), rtc_decode(raw[0], bcd), secs);
    cmos_write(0x0B, b & !0x20);
    cmos_write(0x01, rtc_encode(s, bcd));
    cmos_write(0x03, rtc_encode(m, bcd));
    cmos_write(0x05, rtc_hour_encode(h, bcd, h24));
    // Register D's date alarm (bits 5:0) 0 = any day (Intel's RTC; read-only elsewhere)
    let d = cmos_read(0x0D);
    cmos_write(0x0D, d & 0xC0);
    let _ = cmos_read(0x0C); // old flags cleared
    cmos_write(0x0B, (b & !0x20) | 0x20);
    (h, m, s)
}

/// The alarm's interrupt off again and its flag cleared (after the wake): whether the alarm
/// had fired (status C's AF).
pub fn alarm_off() -> bool {
    let b = cmos_read(0x0B);
    cmos_write(0x0B, b & !0x20);
    cmos_read(0x0C) & 0x20 != 0
}
// w27-a end

// w29-n begin: the battery clock kept in UTC
/// Writes the wall-clock time `secs` (UTC) into the battery clock, in the clock's own format
/// (BCD or binary, 12- or 24-hour, status B), with updates held (SET) while it is written.
fn write_utc(secs: u64) {
    use super::acpi_s5::{civil_from_unix, rtc_encode, rtc_hour_encode};
    let (y, mo, d, h, mi, s, wd) = civil_from_unix(secs);
    x86_64::instructions::interrupts::without_interrupts(|| {
        let b = cmos_read(0x0B);
        let (bcd, h24) = (b & 0x04 == 0, b & 0x02 != 0);
        // (review 1: the century register is the one the FADT names, none when it names none)
        let creg = CENTURY_REG.load(Ordering::Relaxed);
        cmos_write(0x0B, b | 0x80);
        cmos_write(0x00, rtc_encode(s, bcd));
        cmos_write(0x02, rtc_encode(mi, bcd));
        cmos_write(0x04, rtc_hour_encode(h, bcd, h24));
        cmos_write(0x06, rtc_encode(wd, bcd));
        cmos_write(0x07, rtc_encode(d, bcd));
        cmos_write(0x08, rtc_encode(mo, bcd));
        cmos_write(0x09, rtc_encode((y % 100) as u8, bcd));
        if creg >= 0x0E && creg < 0x80 {
            cmos_write(creg, rtc_encode((y / 100) as u8, bcd));
        }
        cmos_write(0x0B, b & !0x80);
    });
}

/// `rtcwrite=off`: the battery clock is never written (review 1).
static WRITE_OFF: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);
/// The FADT's CENTURY field: the CMOS register of the century, 0 when the firmware names
/// none (then none is written).
static CENTURY_REG: core::sync::atomic::AtomicU8 = core::sync::atomic::AtomicU8::new(0);

/// The boot words: `rtcwrite=off`.
pub fn boot_words(words: &[u8]) {
    if words.split(|c| matches!(c, b' ' | b'\t' | b'+' | 0)).any(|w| w == b"rtcwrite=off") {
        WRITE_OFF.store(true, Ordering::Relaxed);
        crate::kprintln!("[rtc] rtcwrite=off: the battery clock is never written");
    }
}

/// The FADT's CENTURY register (`power::discover`).
pub fn set_century_reg(reg: u8) {
    CENTURY_REG.store(reg, Ordering::Relaxed);
}

/// Whether the installed system keeps its battery clock in local time (`/etc/adjtime`'s third
/// line `LOCAL`, as `timedatectl set-local-rtc 1` writes it).
fn adjtime_local() -> bool {
    let mut buf = [0u8; 256];
    let n = crate::fs::ZfsClient::read_file_by_path("/ubuntu/etc/adjtime", &mut buf).unwrap_or(0);
    super::acpi_s5::adjtime_says_local(&buf[..n.min(buf.len())])
}

/// The battery clock brought to the wall clock, in UTC, when it is more than 2 s off. Called
/// by the Linux side's clock calls only while the time is synchronised (adjtimex status
/// without STA_UNSYNC, as NTP clients set it: Linux's 11-minute mode does the same); a plain
/// `date -s` is not written. Not with `rtcwrite=off`; not when `/etc/adjtime` says LOCAL
/// (Hydra reads the battery clock as UTC, so a local-time clock is left alone and the boot
/// starts off by the zone's offset until NTP answers, as before). The NUC's battery clock
/// held local time from the firmware set-up: every boot started an hour ahead until NTP.
pub fn sync_rtc() {
    if WRITE_OFF.load(Ordering::Relaxed) {
        return;
    }
    let (secs, _) = now();
    let rtc = cmos_seconds();
    if !super::acpi_s5::rtc_needs_write(rtc, secs) {
        return;
    }
    static LOGGED: core::sync::atomic::AtomicU32 = core::sync::atomic::AtomicU32::new(0);
    if adjtime_local() {
        if LOGGED.fetch_add(1, Ordering::Relaxed) < 3 {
            crate::kprintln!("[rtc] the battery clock is {} s off, but /etc/adjtime says LOCAL: not written", rtc.abs_diff(secs));
        }
        return;
    }
    if LOGGED.fetch_add(1, Ordering::Relaxed) < 3 {
        crate::kprintln!("[rtc] the battery clock was {} s {} the synchronised time: written in UTC", rtc.abs_diff(secs), if rtc > secs { "ahead of" } else { "behind" });
    }
    write_utc(secs);
}
// w29-n end
