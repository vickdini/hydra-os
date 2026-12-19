// w20-w begin (the whole crate)
//! # Hydra Wi-Fi driver for the RTL8821CU (wifi-rtw88)
//!
//! Step W1 of `docs/wifi-plan.md`: TP-Link's Archer T2UB Nano (0bda:c820) and the other
//! RTL8821CU USB adapters, **receive only**: the chip is brought up as Linux rtw88 does it
//! (power on, efuse, firmware, MAC/BB/RF tables, coexistence in its Wi-Fi-only form), then
//! listens on each channel of the world regulatory domain in turn and collects the
//! beacons and probe responses it hears (`wifi scan`). It sends nothing on the air: every
//! TX queue stays paused (`REG_TXPAUSE`), no TX power is set, no probe request is sent.
//!
//! It runs in Ring 3 in an address space of its own, with no device memory and no DMA: the
//! adapter is reached only through usb-driver's device protocol (`MSG_USBDEV_*`): register
//! reads and writes are vendor control transfers, firmware and H2C commands bulk OUT
//! transfers, received frames come from an IN queue. Everything the adapter sends is parsed
//! with every length checked.
//!
//! The supervisor starts it when usb-driver reports an RTL8821CU (its doorbell on the USB
//! device protocol's endpoint); a boot without one never runs it. The firmware is the
//! pool's Ubuntu copy (`SYS_FIRMWARE`), used only if its SHA-256 is known ([`fw::KNOWN`]).
//!
//! Requests on [`ENDPOINT_WIFI`]: `MSG_WIFI_STATUS`, `MSG_WIFI_SCAN`, `MSG_WIFI_RESULTS`
//! (text in its window; the kernel's `ADMIN_NET`/`NET_WIFI` relays them to hydra-shell's
//! `wifi` command).
//!
//! The chip code (everything but this file, `ieee80211.rs`, `scan.rs`, `usb.rs` and
//! `sha256.rs`) is ported from Linux rtw88 under the BSD-3-Clause licence: see
//! `THIRD-PARTY.md`.

#![no_std]
#![no_main]
// (some helpers and constants serve the host tests and step W2 only)
#![allow(dead_code)]

extern crate alloc;

mod chip;
mod coex;
mod efuse;
mod fw;
mod hw;
mod ieee80211;
mod mac;
mod phy;
mod pwrseq;
mod regs;
mod rx;
mod scan;
mod sha256;
mod tables;
mod txdesc;
mod usb;

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::fmt::Write as _;
use core::sync::atomic::{AtomicBool, AtomicPtr, Ordering};

use hydra_rt::protocol::*;
use hydra_rt::{println, sys, Message, WINDOW_SIZE};

use hw::{Bus, Error, Res};

hydra_rt::entry!(main);

const EIO: i64 = -5;
const EAGAIN: i64 = -11;
const ENODEV: i64 = -19;
const ENOSYS: i64 = -38;
const ETIMEDOUT: i64 = -110;

/// IN transfers kept queued (Linux keeps 8 of `RTW_USB_MAX_RECVBUF_SZ`).
const IN_DEPTH: u64 = 8;
const IN_SIZE: u64 = 32768;
/// Ticks between looks for the adapter while there is none.
const LOOK_TICKS: u64 = 100;
/// Set-up attempts per device; ticks between them (times the attempts so far).
const SETUP_TRIES: u8 = 3;
const RETRY_TICKS: u64 = 500;
/// Timeout of one register transfer (ms; usb-driver's default is 2000): a stalled adapter
/// fails the set-up attempt fast (the first failed transfer ends it).
const CONTROL_MS: u64 = 250;
/// Transfers between yields during the bring-up (about 6000 register transfers: usb-driver,
/// input and the display get the CPU in between).
const YIELD_EVERY: u64 = 32;
/// Largest firmware file taken.
const FW_BUF: usize = 1024 * 1024;

// ---------------------------------------------------------------------------------------
// usb-driver's device protocol (shared by the main loop and the register bus)
// ---------------------------------------------------------------------------------------

static USB_WIN: AtomicPtr<u8> = AtomicPtr::new(core::ptr::null_mut());
static OWN_WIN: AtomicPtr<u8> = AtomicPtr::new(core::ptr::null_mut());
/// A call to usb-driver went unanswered: it may still use the window (see usbnet-driver).
static STALE: AtomicBool = AtomicBool::new(false);
/// Argument `late-pause` (boot word `rtwlatepause`): see [`chip::Chip::late_pause`].
static LATE_PAUSE: AtomicBool = AtomicBool::new(false);
/// The state `MSG_WIFI_STATUS` reports while the main loop is busy (set-up).
static BUSY_TEXT: spin_text::Text = spin_text::Text::new();

mod spin_text {
    //! A short text the bring-up leaves for requests it answers on the way.
    use core::cell::UnsafeCell;
    pub struct Text(UnsafeCell<([u8; 160], usize)>);
    // (one thread)
    unsafe impl Sync for Text {}
    impl Text {
        pub const fn new() -> Text {
            Text(UnsafeCell::new(([0; 160], 0)))
        }
        pub fn set(&self, s: &str) {
            let t = unsafe { &mut *self.0.get() };
            let n = s.len().min(160);
            t.0[..n].copy_from_slice(&s.as_bytes()[..n]);
            t.1 = n;
        }
        pub fn get(&self) -> &[u8] {
            let t = unsafe { &*self.0.get() };
            &t.0[..t.1]
        }
    }
}

fn usb_win() -> &'static mut [u8] {
    settle();
    unsafe { core::slice::from_raw_parts_mut(USB_WIN.load(Ordering::Relaxed), WINDOW_SIZE) }
}

fn own_win() -> &'static mut [u8] {
    unsafe { core::slice::from_raw_parts_mut(OWN_WIN.load(Ordering::Relaxed), WINDOW_SIZE) }
}

/// After a call that timed out: once a later call is answered the old one is over.
fn settle() {
    for i in 0..5u64 {
        if !STALE.load(Ordering::Relaxed) {
            return;
        }
        match sys::svc_call(ENDPOINT_USB_DEV, Message::new(MSG_USBDEV_LIST as u64, [0, 0, 0, 0]), 100) {
            Ok(_) => STALE.store(false, Ordering::Relaxed),
            Err(ETIMEDOUT) => sys::sleep_ms(20 << i),
            Err(_) => STALE.store(false, Ordering::Relaxed),
        }
    }
}

/// A call to usb-driver: the reply's words, or a negative errno.
fn call(label: u32, args: [u64; 4]) -> Result<[u64; 4], i64> {
    settle();
    if STALE.load(Ordering::Relaxed) {
        return Err(EIO);
    }
    match sys::svc_call(ENDPOINT_USB_DEV, Message::new(label as u64, args), 300) {
        Ok(r) if r.label == MSG_USBDEV_REPLY as u64 && (r.args[0] as i64) >= 0 => Ok(r.args),
        Ok(r) if r.label == MSG_USBDEV_REPLY as u64 => Err(r.args[0] as i64),
        Ok(_) => Err(EIO),
        Err(e) => {
            if e == ETIMEDOUT {
                STALE.store(true, Ordering::Relaxed);
            }
            Err(e)
        }
    }
}

fn control(h: u32, req_type: u8, req: u8, value: u16, index: u16, len: u16) -> Result<usize, i64> {
    let setup = req_type as u64 | (req as u64) << 8 | (value as u64) << 16 | (index as u64) << 32 | (len as u64) << 48;
    call(MSG_USBDEV_CONTROL, [h as u64, setup, 0, CONTROL_MS]).map(|r| r[0] as usize)
}

fn reply(a: [u64; 4]) -> Message {
    Message::new(MSG_WIFI_REPLY as u64, a)
}

/// Requests that come in while the main loop is busy (the bring-up takes seconds): the
/// supervisor's heartbeat is answered, `MSG_WIFI_STATUS` with [`BUSY_TEXT`], the rest with
/// `-EAGAIN`.
fn serve_pending() {
    for _ in 0..8 {
        let Ok((id, m)) = sys::svc_recv_notify(ENDPOINT_WIFI, RECV_POLL) else { return };
        if id == 0 {
            return;
        }
        let r = match m.label as u32 {
            MSG_SUPERVISOR_PING => Message::new(MSG_SUPERVISOR_PONG as u64, [m.args[0], 1, 0, 0]),
            MSG_WIFI_STATUS => {
                let t = BUSY_TEXT.get();
                own_win()[..t.len()].copy_from_slice(t);
                reply([0, t.len() as u64, WIFI_STATE_SETUP, 0])
            }
            _ => reply([EAGAIN as u64, 0, 0, 0]),
        };
        let _ = sys::svc_reply(ENDPOINT_WIFI, id, &r);
    }
}

// ---------------------------------------------------------------------------------------
// The register bus over the USB device protocol
// ---------------------------------------------------------------------------------------

/// Linux rtw88's USB register access (`RTW_USB_CMD_REQ` 0x05, read 0xC0, write 0x40,
/// `wValue` the address, `wIndex` 0) and bulk OUT pipes.
pub struct UsbBus {
    h: u32,
    outs: [u8; 4],
    n_out: usize,
    last_serve: u64,
    pub transfers: u64,
}

impl UsbBus {
    fn tick(&mut self) {
        self.transfers += 1;
        if self.transfers % YIELD_EVERY == 0 {
            sys::yield_now();
        }
        let now = sys::uptime_ticks();
        if now >= self.last_serve + 20 {
            self.last_serve = now;
            serve_pending();
        }
    }
}

impl Bus for UsbBus {
    fn read(&mut self, addr: u16, len: u8) -> Res<u32> {
        self.tick();
        let n = control(self.h, 0xC0, 0x05, addr, 0, len as u16).map_err(|e| Error::new("register read failed", (addr as u32) | ((-e) as u32) << 16))?;
        if n < len as usize {
            return Err(Error::new("short register read", addr as u32));
        }
        let w = usb_win();
        let mut b = [0u8; 4];
        b[..len as usize].copy_from_slice(&w[..len as usize]);
        Ok(u32::from_le_bytes(b))
    }

    fn write(&mut self, addr: u16, len: u8, val: u32) -> Res<()> {
        self.tick();
        usb_win()[..len as usize].copy_from_slice(&val.to_le_bytes()[..len as usize]);
        control(self.h, 0x40, 0x05, addr, 0, len as u16).map_err(|e| Error::new("register write failed", (addr as u32) | ((-e) as u32) << 16))?;
        Ok(())
    }

    fn bulk_out(&mut self, pipe: usize, data: &[u8]) -> Res<()> {
        self.tick();
        if pipe >= self.n_out || data.len() > USBDEV_OUT_MAX || data.len() + 4 > WINDOW_SIZE {
            return Err(Error::new("bad bulk OUT transfer", pipe as u32));
        }
        let ep = self.outs[pipe];
        for _ in 0..100 {
            let w = usb_win();
            w[..4].copy_from_slice(&(data.len() as u32).to_le_bytes());
            w[4..4 + data.len()].copy_from_slice(data);
            match call(MSG_USBDEV_BULK_OUT, [self.h as u64, ep as u64, 1, 0]) {
                Ok(r) if r[0] >= 1 => return Ok(()),
                // its queue is full: finished transfers are collected (no IN queue runs
                // during the bring-up, so a poll loses nothing)
                Ok(_) => {
                    let _ = call(MSG_USBDEV_POLL, [0, 0, 0, 0]);
                    sys::sleep_ms(2);
                }
                Err(e) => return Err(Error::new("bulk OUT failed", (-e) as u32)),
            }
        }
        Err(Error::new("bulk OUT queue stays full", ep as u32))
    }

    fn delay_us(&mut self, us: u32) {
        // (shorter waits: a control transfer takes longer than they do)
        if us >= 1000 {
            sys::sleep_ms((us as u64).div_ceil(1000));
        }
    }

    fn flush(&mut self) -> Res<()> {
        Ok(())
    }
}

// ---------------------------------------------------------------------------------------
// The driver
// ---------------------------------------------------------------------------------------

struct Adapter {
    handle: u32,
    vid: u16,
    pid: u16,
    f: usb::Func,
    speed: mac::UsbSpeed,
    chip: chip::Chip<UsbBus>,
    fw_origin: &'static str,
    fw_version: (u16, u8, u8),
}

struct ScanRun {
    next: usize,
    hop_at: u64,
    started: u64,
}

#[derive(Default)]
struct Counters {
    transfers: u64,
    packets: u64,
    c2h: u64,
    crc: u64,
    beacons: u64,
    in_errors: u64,
}

struct St {
    state: u64,
    ad: Option<Adapter>,
    seq: u32,
    epoch: u64,
    ignored: Vec<u32>,
    failed: Vec<(u32, u8, u64)>,
    next_look: u64,
    last_error: String,
    table: scan::Table,
    scan: Option<ScanRun>,
    last_scan: Option<(u64, u64)>,
    n: Counters,
}

impl St {
    /// Looks for an RTL8821CU nobody drives yet and sets it up.
    fn look(&mut self) {
        let Ok(r) = call(MSG_USBDEV_LIST, [0, (WINDOW_SIZE / USBDEV_RECORD) as u64, 0, 0]) else { return };
        let n = (r[0] as usize).min(WINDOW_SIZE / USBDEV_RECORD);
        let now = sys::uptime_ticks();
        let mut cands = Vec::new();
        for i in 0..n {
            let rec = &usb_win()[i * USBDEV_RECORD..(i + 1) * USBDEV_RECORD];
            let h = u32::from_le_bytes([rec[0], rec[1], rec[2], rec[3]]);
            let (v, p) = (u16::from_le_bytes([rec[4], rec[5]]), u16::from_le_bytes([rec[6], rec[7]]));
            let (speed, flags) = (rec[11], rec[15]);
            let given_up = self.failed.iter().any(|&(x, k, at)| x == h && (k >= SETUP_TRIES || now < at));
            if h != 0 && RTW8821CU_IDS.contains(&(v, p)) && flags & (USBDEV_F_INTERNAL | USBDEV_F_CLAIMED) == 0 && !self.ignored.contains(&h) && !given_up {
                cands.push((h, v, p, speed));
            }
        }
        for (h, v, p, speed) in cands {
            if self.ad.is_some() {
                break;
            }
            self.state = WIFI_STATE_SETUP;
            match self.setup(h, v, p, speed) {
                Ok(a) => {
                    let m = a.chip.p.efuse.mac;
                    println!(
                        "[wifi] {:04x}:{:04x}: RTL8821C cut {} ready (interface {}, bulk IN {:#x}, {} bulk OUT), MAC {:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}, RFE {}, firmware {}.{}.{}, {} register transfers; receive only",
                        v, p, (b'A' + a.chip.p.cut) as char, a.f.iface, a.f.bulk_in, a.f.n_out, m[0], m[1], m[2], m[3], m[4], m[5], a.chip.p.efuse.rfe_option, a.fw_version.0, a.fw_version.1, a.fw_version.2, a.chip.hw.bus.transfers
                    );
                    self.ad = Some(a);
                    self.state = WIFI_STATE_READY;
                    self.failed.retain(|x| x.0 != h);
                    self.last_error.clear();
                }
                Err((msg, permanent)) => {
                    let _ = call(MSG_USBDEV_RELEASE, [0, 0, 0, 0]); // (every claim of ours: one adapter at a time)
                    self.state = WIFI_STATE_FAILED;
                    let tries = if permanent { SETUP_TRIES } else { self.note_failure(h) };
                    if permanent {
                        self.ignored.push(h);
                    }
                    println!("[wifi] {:04x}:{:04x}: set-up failed: {} (attempt {} of {})", v, p, msg, tries.min(SETUP_TRIES), SETUP_TRIES);
                    self.last_error = msg;
                }
            }
        }
    }

    fn note_failure(&mut self, h: u32) -> u8 {
        let now = sys::uptime_ticks();
        match self.failed.iter_mut().find(|x| x.0 == h) {
            Some(x) => {
                x.1 = x.1.saturating_add(1);
                x.2 = now + RETRY_TICKS * x.1 as u64;
                x.1
            }
            None => {
                self.failed.push((h, 1, now + RETRY_TICKS));
                1
            }
        }
    }

    /// The adapter's bring-up. `Err((why, permanent))`.
    fn setup(&mut self, h: u32, vid: u16, pid: u16, speed: u8) -> Result<Adapter, (String, bool)> {
        BUSY_TEXT.set("state: setting up the adapter (firmware, MAC, BB and RF tables)\n");
        // the configuration with the vendor interface
        let n = call(MSG_USBDEV_DESCRIPTOR, [h as u64, 2 << 8, 0, 0]).map_err(|e| (format!("configuration descriptor not readable (error {})", -e), false))?;
        let desc = usb_win()[..(n[0] as usize).min(4096)].to_vec();
        let f = usb::find(&desc).ok_or((String::from("no vendor-specific Wi-Fi interface with 2 to 4 bulk OUT endpoints"), true))?;
        call(MSG_USBDEV_CLAIM, [h as u64, f.config_value as u64, f.iface as u64, 0]).map_err(|e| (format!("cannot claim interface {} (error {})", f.iface, -e), false))?;
        // the firmware: the pool's Ubuntu copy, if its hash is known
        let mut raw = alloc::vec![0u8; FW_BUF];
        let got = match sys::firmware(fw::NAME, &mut raw) {
            Ok(n) if n <= FW_BUF => n,
            Ok(n) => return Err((format!("firmware file too large ({} bytes)", n), true)),
            Err(EAGAIN) => return Err((String::from("the file server does not run yet (firmware)"), false)),
            Err(e) => return Err((format!("firmware {} not found in the pool (error {}): install Ubuntu's linux-firmware-realtek (a link is not followed: see the [firmware] line)", fw::NAME, -e), false)),
        };
        raw.truncate(got);
        // (review 1 L4: the supervisor's pings are answered around the decode and the hash)
        serve_pending();
        let data = fw::unpack(&raw).map_err(|e| (String::from(e), true))?;
        drop(raw);
        serve_pending();
        let hash = sha256::digest(&data);
        serve_pending();
        let Some(origin) = fw::known(&hash) else {
            let hex = sha256::hex(&hash);
            return Err((format!("firmware {} has an unknown SHA-256 {} (not used)", fw::NAME, core::str::from_utf8(&hex).unwrap_or("?")), true));
        };
        let hdr = fw::header(&data).ok_or((String::from("firmware header does not match its size"), true))?;
        let speed = match speed {
            1 | 2 => mac::UsbSpeed::Full,
            4.. => mac::UsbSpeed::Super,
            _ => mac::UsbSpeed::High,
        };
        let bus = UsbBus { h, outs: f.bulk_out, n_out: f.n_out, last_serve: sys::uptime_ticks(), transfers: 0 };
        let mut c = chip::Chip::new(bus, f.n_out, speed);
        c.late_pause = LATE_PAUSE.load(Ordering::Relaxed);
        c.probe(&data, &hdr, random_mac()).map_err(|e| (format!("probe: {}", e), false))?;
        BUSY_TEXT.set("state: starting the radio (receive only)\n");
        c.start(&data, &hdr).map_err(|e| (format!("start: {}", e), false))?;
        call(MSG_USBDEV_IN_START, [h as u64, f.bulk_in as u64, IN_SIZE | IN_DEPTH << 32, 0]).map_err(|e| (format!("cannot start the receive queue (error {})", -e), false))?;
        Ok(Adapter { handle: h, vid, pid, f, speed, chip: c, fw_origin: origin, fw_version: (hdr.version, hdr.subversion, hdr.subindex) })
    }

    fn drop_adapter(&mut self, why: &str) {
        if let Some(mut a) = self.ad.take() {
            println!("[wifi] {:04x}:{:04x} gone: {}", a.vid, a.pid, why);
            let _ = a.chip.stop();
            let _ = call(MSG_USBDEV_RELEASE, [0, 0, 0, 0]);
            self.scan = None;
            self.state = WIFI_STATE_NONE;
        }
    }

    /// Hot-plug events: the adapter unplugged, usb-driver restarted.
    fn events(&mut self) {
        loop {
            let Ok(r) = call(MSG_USBDEV_EVENTS, [self.seq as u64, 0, 64, 0]) else { return };
            let (n, last, epoch) = (r[0] as usize, r[1] as u32, r[2]);
            if epoch != self.epoch {
                if self.epoch != 0 {
                    self.drop_adapter("the USB driver restarted");
                }
                self.epoch = epoch;
                self.ignored.clear();
                self.failed.clear();
                self.seq = last;
                return;
            }
            let w = usb_win();
            for i in 0..n {
                let e = &w[i * USBDEV_EVENT_RECORD..(i + 1) * USBDEV_EVENT_RECORD];
                let kind = u32::from_le_bytes([e[4], e[5], e[6], e[7]]);
                let h = u32::from_le_bytes([e[8], e[9], e[10], e[11]]);
                if kind == USBDEV_EV_REMOVE {
                    if self.ad.as_ref().is_some_and(|a| a.handle == h) {
                        self.drop_adapter("unplugged");
                    }
                    self.ignored.retain(|&x| x != h);
                    self.failed.retain(|x| x.0 != h);
                }
            }
            self.seq = last;
            if r[3] != 0 || n < 64 {
                return;
            }
        }
    }

    /// Finished IN transfers: packets parsed, beacons and probe responses into the table.
    fn poll(&mut self) {
        let Some(h) = self.ad.as_ref().map(|a| a.handle) else { return };
        let r = match call(MSG_USBDEV_POLL, [0, WINDOW_SIZE as u64, 0, 0]) {
            Ok(r) => r,
            Err(ENODEV) => {
                self.drop_adapter("gone");
                return;
            }
            Err(_) => return,
        };
        let (records, seq) = (r[0] as usize, r[2] as u32);
        let w = usb_win();
        let mut at = 0usize;
        let Some(a) = self.ad.as_mut() else { return };
        let rfe = a.chip.p.efuse.rfe_option;
        let tuned = a.chip.channel;
        let scanning = self.scan.is_some();
        for _ in 0..records {
            if at + 12 > WINDOW_SIZE {
                break;
            }
            let rh = u32::from_le_bytes([w[at], w[at + 1], w[at + 2], w[at + 3]]);
            let (ep, status) = (w[at + 4], w[at + 5]);
            let len = (u32::from_le_bytes([w[at + 8], w[at + 9], w[at + 10], w[at + 11]]) as usize).min(WINDOW_SIZE - at - 12);
            let data = &w[at + 12..at + 12 + len];
            at = (at + 12 + len + 3) & !3;
            if rh != h || ep != a.f.bulk_in {
                continue;
            }
            if status != 0 {
                self.n.in_errors += 1;
                continue;
            }
            self.n.transfers += 1;
            let (n, table) = (&mut self.n, &mut self.table);
            rx::walk(data, rfe, |s, body| {
                n.packets += 1;
                if s.is_c2h {
                    n.c2h += 1;
                    return;
                }
                if s.crc_err || s.icv_err || body.len() < rx::FCS_LEN {
                    n.crc += 1;
                    return;
                }
                if let Some(bss) = ieee80211::parse(&body[..body.len() - rx::FCS_LEN]) {
                    n.beacons += 1;
                    if scanning {
                        table.add(bss, s.signal, tuned);
                    }
                }
            });
        }
        if seq != self.seq {
            self.events();
        }
    }

    /// Starts a scan: `Ok(milliseconds it takes)`.
    fn scan_start(&mut self) -> Result<u64, i64> {
        let total = scan::WORLD.len() as u64 * scan::DWELL_MS;
        if let Some(s) = &self.scan {
            let done = (sys::uptime_ticks() - s.started) * 10;
            return Ok(total.saturating_sub(done));
        }
        let Some(a) = self.ad.as_mut() else { return Err(if self.state == WIFI_STATE_SETUP { EAGAIN } else { ENODEV }) };
        self.table.clear();
        if let Err(e) = a.chip.scan_start() {
            println!("[wifi] scan: {}", e);
            return Err(EIO);
        }
        self.scan = Some(ScanRun { next: 0, hop_at: 0, started: sys::uptime_ticks() });
        self.scan_step();
        Ok(total)
    }

    /// The next channel of the scan when the dwell on this one is over.
    fn scan_step(&mut self) {
        let now = sys::uptime_ticks();
        let Some(s) = self.scan.as_mut() else { return };
        if now < s.hop_at {
            return;
        }
        let Some(a) = self.ad.as_mut() else {
            self.scan = None;
            return;
        };
        if s.next >= scan::WORLD.len() {
            let _ = a.chip.scan_end();
            self.last_scan = Some((now, self.table.entries.len() as u64));
            println!("[wifi] scan done: {} network(s) on {} channels in {} ms", self.table.entries.len(), scan::WORLD.len(), (now - s.started) * 10);
            self.scan = None;
            return;
        }
        let ch = scan::WORLD[s.next].number;
        s.next += 1;
        s.hop_at = now + scan::DWELL_MS.div_ceil(10);
        if let Err(e) = a.chip.set_channel(ch) {
            println!("[wifi] channel {}: {}", ch, e);
        }
    }

    fn status_text(&self) -> String {
        let mut s = String::new();
        let state = match self.state {
            WIFI_STATE_NONE => "no adapter",
            WIFI_STATE_SETUP => "setting up",
            WIFI_STATE_READY => "ready (receive only: scanning; connecting comes in step W2)",
            _ => "failed",
        };
        let _ = writeln!(s, "state: {}", state);
        if let Some(a) = &self.ad {
            let _ = writeln!(s, "adapter: {:04x}:{:04x} ({:?} speed), interface {}, bulk IN {:#x}, bulk OUT {:02x?}", a.vid, a.pid, a.speed, a.f.iface, a.f.bulk_in, &a.f.bulk_out[..a.f.n_out]);
            for (k, v) in a.chip.describe() {
                let _ = writeln!(s, "{}: {}", k, v);
            }
            let _ = writeln!(s, "firmware: {}.{}.{} ({})", a.fw_version.0, a.fw_version.1, a.fw_version.2, a.fw_origin);
            let _ = writeln!(s, "regulatory: world domain (passive scan on every channel, no transmission)");
            let _ = writeln!(s, "channel: {}", if a.chip.channel == 0 { String::from("none yet") } else { format!("{}", a.chip.channel) });
        }
        let n = &self.n;
        let _ = writeln!(s, "received: {} transfers, {} packets ({} beacons/probe responses, {} firmware messages, {} bad FCS), {} IN errors", n.transfers, n.packets, n.beacons, n.c2h, n.crc, n.in_errors);
        match (&self.scan, self.last_scan) {
            (Some(r), _) => {
                let _ = writeln!(s, "scan: running (channel {} of {})", r.next, scan::WORLD.len());
            }
            (None, Some((at, k))) => {
                let _ = writeln!(s, "last scan: {} network(s), {} s ago", k, (sys::uptime_ticks() - at) / 100);
            }
            _ => {}
        }
        if !self.last_error.is_empty() {
            let _ = writeln!(s, "last error: {}", self.last_error);
        }
        s
    }

    fn request(&mut self, m: &Message) -> Message {
        let put = |t: &str| {
            let n = t.len().min(WINDOW_SIZE);
            own_win()[..n].copy_from_slice(&t.as_bytes()[..n]);
            n as u64
        };
        match m.label as u32 {
            MSG_WIFI_STATUS => {
                let n = put(&self.status_text());
                reply([0, n, self.state, 0])
            }
            MSG_WIFI_SCAN => match self.scan_start() {
                Ok(ms) => reply([0, ms, 0, 0]),
                Err(e) => reply([e as u64, 0, 0, 0]),
            },
            MSG_WIFI_RESULTS => {
                let n = put(&self.table.report());
                reply([0, n, self.scan.is_some() as u64, 0])
            }
            _ => reply([ENOSYS as u64, 0, 0, 0]),
        }
    }
}

/// A locally administered address for an adapter whose efuse has none.
fn random_mac() -> [u8; 6] {
    let t = unsafe { core::arch::x86_64::_rdtsc() } ^ sys::uptime_ticks().rotate_left(32) ^ (sys::clock().1 as u64) << 16;
    let b = t.wrapping_mul(0x9E37_79B9_7F4A_7C15).to_le_bytes();
    [b[0], b[1], b[2], b[3], b[4], b[5]]
}

fn main(args: &[&str]) {
    if args.contains(&"late-pause") {
        LATE_PAUSE.store(true, Ordering::Relaxed);
        println!("[wifi] late-pause: TX queues paused after the firmware download (test knob)");
    }
    let usb = match sys::svc_attach(ENDPOINT_USB_DEV) {
        Ok(w) => w as *mut u8,
        Err(e) => {
            println!("[wifi] cannot map the USB device protocol's window: error {}", e);
            return;
        }
    };
    let win = match sys::svc_register(ENDPOINT_WIFI) {
        Ok(w) => w as *mut u8,
        Err(e) => {
            println!("[wifi] cannot register on endpoint {:#x}: error {}", ENDPOINT_WIFI, e);
            return;
        }
    };
    USB_WIN.store(usb, Ordering::Relaxed);
    OWN_WIN.store(win, Ordering::Relaxed);
    let mut st = St {
        state: WIFI_STATE_NONE,
        ad: None,
        seq: 0,
        epoch: 0,
        ignored: Vec::new(),
        failed: Vec::new(),
        next_look: 0,
        last_error: String::new(),
        table: scan::Table::default(),
        scan: None,
        last_scan: None,
        n: Counters::default(),
    };
    // Claims of an earlier instance of this driver go first
    let _ = call(MSG_USBDEV_RELEASE, [0, 0, 0, 0]);
    st.events();
    println!("[wifi] serving endpoint {:#x}: RTL8821CU driver (step W1: receive only, world regulatory domain)", ENDPOINT_WIFI);
    loop {
        let timeout = if st.scan.is_some() { 1 } else if st.ad.is_some() { 5 } else { 50 };
        match sys::svc_recv_notify(ENDPOINT_WIFI, timeout) {
            Ok((0, _)) => {}
            Ok((id, m)) => {
                let r = if m.label == MSG_SUPERVISOR_PING as u64 { Message::new(MSG_SUPERVISOR_PONG as u64, [m.args[0], 1, 0, 0]) } else { st.request(&m) };
                let _ = sys::svc_reply(ENDPOINT_WIFI, id, &r);
            }
            Err(_) => sys::sleep_ms(10),
        }
        if st.ad.is_some() {
            st.poll();
            st.scan_step();
        } else {
            let now = sys::uptime_ticks();
            if now >= st.next_look {
                st.next_look = now + LOOK_TICKS;
                st.events();
                st.look();
            }
        }
    }
}
// w20-w end
