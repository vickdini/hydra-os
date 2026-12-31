// w20-w begin (the whole crate)
//! # Hydra Wi-Fi driver for the RTL8821CU (wifi-rtw88)
//!
//! Steps W1 to W3 of `docs/wifi-plan.md`: TP-Link's Archer T2UB Nano (0bda:c820) and the
//! other RTL8821CU USB adapters. W1: the chip is brought up as Linux rtw88 does it (power
//! on, efuse, firmware, MAC/BB/RF tables, coexistence in its Wi-Fi-only form), then
//! listens on each channel of the world regulatory domain in turn and collects the
//! beacons and probe responses it hears (`wifi scan`, passive: no probe requests).
//! W2 (w21-w): an 802.11 station for open networks (`wifi connect`, `link.rs`, `sta.rs`):
//! open-system authentication, association (HT20), data frames to and from Ethernet,
//! A-MPDU reordering, beacon loss; `wlan0` for net-server on [`ENDPOINT_WIFI_NET`]. The TX
//! queues (`REG_TXPAUSE`) open only to join or while joined, on a channel the world domain
//! allows transmitting on (`scan::tx_allowed`), with the world domain's TX power limits
//! (`txpower.rs`); scans, channel changes and leaving close them.
//! W3 (w22-f): WPA2-PSK (`eapol.rs`: the 4-way and group key handshakes, `crypto.rs`:
//! PBKDF2/PRF/AES key wrap/CCMP, `sec.rs`: the chip's key table, CCMP in hardware); the
//! driver keeps only the PMK, never logs it and wipes it on `wifi disconnect`.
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
//! Requests on [`ENDPOINT_WIFI`]: `MSG_WIFI_STATUS`, `MSG_WIFI_SCAN`, `MSG_WIFI_RESULTS`,
//! `MSG_WIFI_CONNECT`, `MSG_WIFI_DISCONNECT` (text in its window; the kernel's
//! `ADMIN_NET`/`NET_WIFI` relays them to hydra-shell's `wifi` command). Requests on
//! [`ENDPOINT_WIFI_NET`] (net-server, served through this primary endpoint): `MSG_NET_*`.
//! `/etc/hydra/wifi.conf` (`ssid=NAME`) names an open network to join by itself.
//!
//! The chip code (everything but this file, `ieee80211.rs`, `scan.rs`, `usb.rs`,
//! `sha256.rs` and the station layer `sta.rs`, `link.rs`, `data.rs`, `reorder.rs`) is ported from Linux rtw88 under the BSD-3-Clause licence: see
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
// w21-w: station layer (step W2)
mod data;
mod join;
mod link;
mod plan;
mod reorder;
mod sta;
mod txpower;
// w22-f: WPA2-PSK (step W3)
mod crypto;
mod eapol;
mod rand;
mod sec;
// w23-n: the state and scan table for programs (the NetworkManager stand-in, step W5)
mod ctl;
// w24-w: WPA3-SAE and protected management frames (step W4)
mod kdf;
mod pmf;
mod sae;
// w25-w
mod pmksa;
mod regd;
mod roam;
mod lps;

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::fmt::Write as _;
use core::sync::atomic::{AtomicBool, AtomicPtr, AtomicU64, Ordering};

use hydra_rt::protocol::*;
use hydra_rt::{println, sys, Message, WINDOW_SIZE};

use hw::{Bus, Error, Res};

hydra_rt::entry!(main);

/// w27-f: records the last `MSG_USBDEV_POLL` returned (`poll`'s loop).
static POLLED: core::sync::atomic::AtomicUsize = core::sync::atomic::AtomicUsize::new(0);

const EIO: i64 = -5;
const EAGAIN: i64 = -11;
const EBUSY: i64 = -16;
const ENODEV: i64 = -19;
const EINVAL: i64 = -22;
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
// w21-w begin
/// Highest TX power index with the knob `low-power` (boot word `rtwlowpower`).
const LOW_POWER_INDEX: u8 = 0x18;
// w21-w end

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
// w21-w begin
/// net-server's window ([`ENDPOINT_WIFI_NET`]).
static NET_WIN: AtomicPtr<u8> = AtomicPtr::new(core::ptr::null_mut());
/// The bring-up runs: register transfers answer waiting requests on the way
/// ([`serve_pending`]); afterwards the main loop does.
static BRINGUP: AtomicBool = AtomicBool::new(false);
/// Knobs (driver arguments; boot words `rtwnoampdu`, `rtwfixrate`, `rtwlowpower`).
static NO_AMPDU: AtomicBool = AtomicBool::new(false);
static FIX_RATE: AtomicBool = AtomicBool::new(false);
static LOW_POWER: AtomicBool = AtomicBool::new(false);
// w21-w end
/// w22-f: knob `sw-crypto` (boot word `rtwswcrypto`): CCMP in software, no keys in the chip.
static SW_CRYPTO: AtomicBool = AtomicBool::new(false);
/// w24-w: knobs `no-sae`, `no-pmf` (boot words `rtwnosae`, `rtwnopmf`): WPA3-SAE, PMF off.
static NO_SAE: AtomicBool = AtomicBool::new(false);
static NO_PMF: AtomicBool = AtomicBool::new(false);
/// w25-w: knobs `lps`, `no-roam`, `no-pmksa`, `coex-wifi-only` (boot words `rtwlps`,
/// `rtwnoroam`, `rtwnopmksa`, `rtwcoexwonly`).
static LPS: AtomicBool = AtomicBool::new(false);
static NO_ROAM: AtomicBool = AtomicBool::new(false);
static NO_PMKSA: AtomicBool = AtomicBool::new(false);
static COEX_WONLY: AtomicBool = AtomicBool::new(false);
/// w22-f: `EKEYREJECTED`: a passphrase that cannot be one (8..63 characters, or 64 hex
/// digits).
const EKEYREJECTED: i64 = -129;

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
    // w27-f: its own part of the shared window (the Bluetooth service uses another)
    unsafe { core::slice::from_raw_parts_mut(USB_WIN.load(Ordering::Relaxed).add(usbdev_region(ENDPOINT_WIFI)), USBDEV_REGION) }
}

fn own_win() -> &'static mut [u8] {
    unsafe { core::slice::from_raw_parts_mut(OWN_WIN.load(Ordering::Relaxed), WINDOW_SIZE) }
}

/// w21-w: net-server's window.
fn net_win() -> &'static mut [u8] {
    unsafe { core::slice::from_raw_parts_mut(NET_WIN.load(Ordering::Relaxed), WINDOW_SIZE) }
}

/// w21-w: a reply on [`ENDPOINT_WIFI_NET`].
fn net_reply(a: [u64; 4]) -> Message {
    Message::new(MSG_NET_REPLY as u64, a)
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
            // w21-w: net-server while the adapter is set up: no adapter yet
            MSG_NET_GET_MAC | MSG_NET_GET_STATUS | MSG_NET_RECEIVE => net_reply([0, 0, 0, 0]),
            MSG_NET_TRANSMIT_BATCH => net_reply([ENODEV as u64, 0, 0, 0]),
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
/// w25-w review 2: bulk OUT transfers usb-driver accepted, and those it reported finished
/// or failed (`MSG_USBDEV_POLL` `args[3]`), since the adapter was attached.
static OUT_QUEUED: AtomicU64 = AtomicU64::new(0);
static OUT_DONE: AtomicU64 = AtomicU64::new(0);

/// Counts the OUT transfers a poll's reply reports (finished: low half, failed: high half).
fn count_out_done(r3: u64) {
    OUT_DONE.fetch_add((r3 & 0xffff_ffff) + (r3 >> 32), Ordering::Relaxed);
}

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
        // (w21-w: only during the bring-up; afterwards the main loop answers)
        let now = sys::uptime_ticks();
        if now >= self.last_serve + 20 && BRINGUP.load(Ordering::Relaxed) {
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
        if pipe >= self.n_out || data.len() > USBDEV_OUT_MAX || data.len() + 4 > USBDEV_REGION {
            return Err(Error::new("bad bulk OUT transfer", pipe as u32));
        }
        let ep = self.outs[pipe];
        // (w21-w, review 1 M3: after the bring-up a full queue is waited for 300 ms at most,
        // the frame is dropped then: the main loop must keep answering)
        let deadline = sys::uptime_ticks() + if BRINGUP.load(Ordering::Relaxed) { 1000 } else { 30 };
        for _ in 0..100 {
            if sys::uptime_ticks() > deadline {
                break;
            }
            let w = usb_win();
            w[..4].copy_from_slice(&(data.len() as u32).to_le_bytes());
            w[4..4 + data.len()].copy_from_slice(data);
            match call(MSG_USBDEV_BULK_OUT, [self.h as u64, ep as u64, 1, 0]) {
                Ok(r) if r[0] >= 1 => {
                    OUT_QUEUED.fetch_add(1, Ordering::Relaxed);
                    return Ok(());
                }
                // its queue is full: finished transfers are collected (a poll with no room
                // for records takes no IN transfer: none is lost)
                Ok(_) => {
                    if let Ok(r) = call(MSG_USBDEV_POLL, [0, 0, 0, 0]) {
                        count_out_done(r[3]);
                    }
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

    fn wait_out(&mut self, max_ms: u32) -> Res<bool> {
        let deadline = sys::uptime_ticks() + (max_ms as u64).div_ceil(10);
        loop {
            if OUT_DONE.load(Ordering::Relaxed) >= OUT_QUEUED.load(Ordering::Relaxed) {
                return Ok(true);
            }
            if sys::uptime_ticks() > deadline {
                return Ok(false);
            }
            // (no room for records: no IN transfer is taken, only the OUT counts)
            match call(MSG_USBDEV_POLL, [0, 0, 0, 0]) {
                Ok(r) => count_out_done(r[3]),
                Err(e) => return Err(Error::new("polling the bulk OUT transfers failed", (-e) as u32)),
            }
            sys::sleep_ms(1);
        }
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
    /// w21-w: the station.
    link: link::Link,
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
    // w21-w begin
    /// Which network to be on and when to try (`plan.rs`).
    plan: plan::Plan,
    conf_seen: bool,
    /// State changes for net-server (status word bits 16..31) and a doorbell to ring.
    changes: u16,
    tell: bool,
    /// The link as net-server last saw it: (connected, generation).
    told: (bool, u32),
    // w21-w end
    /// w22-f: the wifi.conf psk= warning was printed.
    conf_psk_warned: bool,
    /// w23-n review 1 L6: the text whose bad `psk=` was reported (once per text).
    conf_psk_err_for: Option<[u8; 32]>,
    /// w23-n: the key of `wifi.conf`'s digest (random per driver start, so the digest of a
    /// file holding a passphrase says nothing outside this process).
    conf_key: [u8; 16],
    // w25-w begin
    /// Random per driver start (`instance=` of `MSG_WIFI_INFO`).
    instance: u64,
    /// Who set the country in force: "conf" (`country=` of wifi.conf, first), "nm" (hydra-nm,
    /// `MSG_WIFI_COUNTRY`), "" none; hydra-nm's choice is kept for when the file drops its own.
    country_from: &'static str,
    nm_country: Option<[u8; 2]>,
    /// The bad `country=` of this text was reported.
    country_err_for: Option<[u8; 32]>,
    // w25-w end
}

impl St {
    /// Looks for an RTL8821CU nobody drives yet and sets it up.
    fn look(&mut self) {
        let Ok(r) = call(MSG_USBDEV_LIST, [0, (USBDEV_REGION / USBDEV_RECORD) as u64, 0, 0]) else { return };
        let n = (r[0] as usize).min(USBDEV_REGION / USBDEV_RECORD);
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
            BRINGUP.store(true, Ordering::Relaxed);
            let r = self.setup(h, v, p, speed);
            BRINGUP.store(false, Ordering::Relaxed);
            match r {
                Ok(a) => {
                    let m = a.chip.p.efuse.mac;
                    println!(
                        "[wifi] {:04x}:{:04x}: RTL8821C cut {} ready (interface {}, bulk IN {:#x}, {} bulk OUT), MAC {:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}, RFE {}, firmware {}.{}.{}, {} register transfers",
                        v, p, (b'A' + a.chip.p.cut) as char, a.f.iface, a.f.bulk_in, a.f.n_out, m[0], m[1], m[2], m[3], m[4], m[5], a.chip.p.efuse.rfe_option, a.fw_version.0, a.fw_version.1, a.fw_version.2, a.chip.hw.bus.transfers
                    );
                    self.ad = Some(a);
                    self.state = WIFI_STATE_READY;
                    self.failed.retain(|x| x.0 != h);
                    self.last_error.clear();
                    self.changed(); // w21-w: wlan0 is there
                    self.plan.adapter_ready();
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
        let desc = usb_win()[..(n[0] as usize).min(USBDEV_REGION)].to_vec(); // w30-u review 3: whole configurations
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
        // (w25-w review 2: a new adapter, new counts)
        OUT_QUEUED.store(0, Ordering::Relaxed);
        OUT_DONE.store(0, Ordering::Relaxed);
        let bus = UsbBus { h, outs: f.bulk_out, n_out: f.n_out, last_serve: sys::uptime_ticks(), transfers: 0 };
        let mut c = chip::Chip::new(bus, f.n_out, speed);
        c.late_pause = LATE_PAUSE.load(Ordering::Relaxed);
        c.probe(&data, &hdr, random_mac()).map_err(|e| (format!("probe: {}", e), false))?;
        BUSY_TEXT.set("state: starting the radio\n");
        c.start(&data, &hdr).map_err(|e| (format!("start: {}", e), false))?;
        call(MSG_USBDEV_IN_START, [h as u64, f.bulk_in as u64, IN_SIZE | IN_DEPTH << 32, 0]).map_err(|e| (format!("cannot start the receive queue (error {})", -e), false))?;
        // w21-w: the station, with the knobs
        if LOW_POWER.load(Ordering::Relaxed) {
            c.power_cap = LOW_POWER_INDEX;
        }
        let mut link = link::Link::new(c.p.efuse.mac, join::bulk_mps(speed));
        link.fix_rate = FIX_RATE.load(Ordering::Relaxed);
        link.set_caps(sta::Caps { ampdu: !NO_AMPDU.load(Ordering::Relaxed), ..sta::Caps::default() });
        link.sw_crypto = SW_CRYPTO.load(Ordering::Relaxed); // w22-f
        // w25-w
        link.lps.enabled = LPS.load(Ordering::Relaxed);
        link.no_roam = NO_ROAM.load(Ordering::Relaxed);
        link.no_pmksa = NO_PMKSA.load(Ordering::Relaxed);
        link.coex.wifi_only = COEX_WONLY.load(Ordering::Relaxed);
        Ok(Adapter { handle: h, vid, pid, f, speed, chip: c, fw_origin: origin, fw_version: (hdr.version, hdr.subversion, hdr.subindex), link })
    }

    fn drop_adapter(&mut self, why: &str) {
        if let Some(mut a) = self.ad.take() {
            println!("[wifi] {:04x}:{:04x} gone: {}", a.vid, a.pid, why);
            let _ = a.chip.stop();
            let _ = call(MSG_USBDEV_RELEASE, [0, 0, 0, 0]);
            self.scan = None;
            self.state = WIFI_STATE_NONE;
            self.plan.adapter_gone();
            self.conf_seen = false; // w23-n: the file is read afresh for the next adapter
            self.changed(); // w21-w: wlan0 is gone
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

    /// Finished IN transfers: packets parsed, beacons and probe responses into the table,
    /// (w21-w) the station's frames to the link.
    /// w27-f review 1 (f8): finished IN transfers until none are left: one poll returns
    /// what fits in this driver's 64 KiB part of usb-driver's window (one or two full
    /// transfers), and a burst's rest would otherwise wait for the next interrupt. Review 2:
    /// not while the link's receive queue is half full (a burst of small frames would push
    /// the oldest out of it, [`link::RX_QUEUE`]): the rest stays in usb-driver for later.
    fn poll(&mut self) {
        for _ in 0..8 {
            POLLED.store(0, core::sync::atomic::Ordering::Relaxed);
            self.poll_once();
            if POLLED.load(core::sync::atomic::Ordering::Relaxed) == 0 {
                break;
            }
            if self.ad.as_ref().map_or(true, |a| a.link.rx.len() >= link::RX_QUEUE / 2) {
                break;
            }
        }
    }

    fn poll_once(&mut self) {
        let Some(h) = self.ad.as_ref().map(|a| a.handle) else { return };
        let r = match call(MSG_USBDEV_POLL, [0, USBDEV_REGION as u64, 0, 0]) {
            Ok(r) => {
                count_out_done(r[3]); // w25-w review 2
                r
            }
            Err(ENODEV) => {
                self.drop_adapter("gone");
                return;
            }
            Err(_) => return,
        };
        let (records, seq) = (r[0] as usize, r[2] as u32);
        POLLED.store(records, core::sync::atomic::Ordering::Relaxed);
        // (w21-w: a copy, since sending a frame uses usb-driver's window)
        let w = if records > 0 { usb_win()[..(r[1] as usize).min(USBDEV_REGION)].to_vec() } else { Vec::new() };
        let mut at = 0usize;
        let Some(a) = self.ad.as_mut() else { return };
        let rfe = a.chip.p.efuse.rfe_option;
        let tuned = a.chip.channel;
        let scanning = self.scan.is_some();
        let now = sys::uptime_ticks() * 10;
        let before = a.link.rx.len();
        for _ in 0..records {
            if at + 12 > w.len() {
                break;
            }
            let rh = u32::from_le_bytes([w[at], w[at + 1], w[at + 2], w[at + 3]]);
            let (ep, status) = (w[at + 4], w[at + 5]);
            let len = (u32::from_le_bytes([w[at + 8], w[at + 9], w[at + 10], w[at + 11]]) as usize).min(w.len() - at - 12);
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
            let (link, chip) = (&mut a.link, &mut a.chip);
            rx::walk(data, rfe, |s, body| {
                n.packets += 1;
                if s.is_c2h {
                    n.c2h += 1;
                    link.on_c2h(body);
                    return;
                }
                if s.crc_err || s.icv_err || body.len() < rx::FCS_LEN {
                    n.crc += 1;
                    return;
                }
                let f = &body[..body.len() - rx::FCS_LEN];
                if let Some(bss) = ieee80211::parse(f) {
                    n.beacons += 1;
                    link.note_bss(&bss); // w24-w review 1: WPA3-only / PMF-required SSIDs
                    if scanning {
                        table.add(bss, s.signal, tuned);
                    }
                }
                if !scanning {
                    link.on_frame_rx(chip, f, s.signal, s.decrypted, now); // w22-f: decrypted
                }
            });
        }
        if a.link.rx.len() > before {
            self.tell = true;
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
        // w21-w: a scan leaves the channel: not while joined or joining
        if a.link.connected() || a.link.joining() {
            return Err(EBUSY);
        }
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
            // (w21-w: a join waiting for it starts in `link_work`)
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
        let state = match self.state() {
            WIFI_STATE_NONE => "no adapter",
            WIFI_STATE_SETUP => "setting up",
            WIFI_STATE_READY => "ready (not connected)",
            WIFI_STATE_CONNECTING if self.plan.connecting() && self.scan.is_some() => "connecting (scanning first)",
            WIFI_STATE_CONNECTING if self.plan.connecting() => "connecting (planned)",
            WIFI_STATE_CONNECTING => "connecting",
            WIFI_STATE_CONNECTED => "connected",
            WIFI_STATE_NEED_KEY => "not connected: the network needs a passphrase (wifi connect asks for it)", // w22-f
            _ => "failed",
        };
        let _ = writeln!(s, "state: {}", state);
        if let Some(a) = &self.ad {
            let _ = writeln!(s, "adapter: {:04x}:{:04x} ({:?} speed), interface {}, bulk IN {:#x}, bulk OUT {:02x?}", a.vid, a.pid, a.speed, a.f.iface, a.f.bulk_in, &a.f.bulk_out[..a.f.n_out]);
            for (k, v) in a.chip.describe() {
                let _ = writeln!(s, "{}: {}", k, v);
            }
            let _ = writeln!(s, "firmware: {}.{}.{} ({})", a.fw_version.0, a.fw_version.1, a.fw_version.2, a.fw_origin);
            // w25-w: the country's rules (regd.rs)
            let _ = writeln!(s, "regulatory: {}{}", regd::text(), match self.country_from {
                "conf" => " [from country= in /etc/hydra/wifi.conf]",
                "nm" => " [from the system's REGDOMAIN, /etc/default/crda]",
                _ => "",
            });
            let _ = writeln!(s, "channel: {}", if a.chip.channel == 0 { String::from("none yet") } else { format!("{}", a.chip.channel) });
            // w21-w: the link
            a.link.status(&mut s, sys::uptime_ticks() * 10);
            let _ = writeln!(s, "tx queues: {}{}", if a.chip.tx_on { "open" } else { "paused" }, if a.chip.agc.is_empty() { String::new() } else { format!(", TX power {}", join::agc_text(&a.chip.agc)) });
            let mut knobs = Vec::new();
            if !a.link.sta.caps.ampdu {
                knobs.push("no-ampdu");
            }
            if a.link.fix_rate {
                knobs.push("fix-rate");
            }
            if a.chip.power_cap < txpower::MAX_INDEX {
                knobs.push("low-power");
            }
            if a.link.sw_crypto {
                knobs.push("sw-crypto");
            }
            // w24-w
            if NO_SAE.load(Ordering::Relaxed) {
                knobs.push("no-sae");
            }
            if NO_PMF.load(Ordering::Relaxed) {
                knobs.push("no-pmf");
            }
            // w25-w
            if a.link.lps.enabled {
                knobs.push("lps");
            }
            if a.link.no_roam {
                knobs.push("no-roam");
            }
            if a.link.no_pmksa {
                knobs.push("no-pmksa");
            }
            if a.link.coex.wifi_only {
                knobs.push("coex-wifi-only");
            }
            if !knobs.is_empty() {
                let _ = writeln!(s, "knobs: {}", knobs.join(", "));
            }
        }
        if let Some(t) = &self.plan.target {
            let mut n = String::new();
            scan::ssid_text(&mut n, t);
            let _ = writeln!(s, "network wanted: {}{}", n, if self.plan.connecting() && self.scan.is_some() { " (scanning first)" } else { "" });
        }
        // w22-f: whether a passphrase is known (never the passphrase or the key)
        if let Some(a) = &self.ad {
            if let Some(p) = &a.link.psk {
                let mut n = String::new();
                scan::ssid_text(&mut n, &p.ssid);
                let _ = writeln!(s, "passphrase: known for {} (kept as its PMK{} until wifi disconnect)", n, if p.password.is_some() && eapol::policy().sae { ", and as the passphrase for WPA3-SAE," } else { "" });
            }
            if !rand::hardware() {
                let _ = writeln!(s, "random numbers: no RDRAND on this CPU (the handshake's nonces come from the time stamp counter)");
            }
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
                reply([0, n, self.state(), 0])
            }
            // (review 2: not while a join waits to start: the scan would clear its table)
            MSG_WIFI_SCAN if self.plan.connecting() && self.scan.is_none() => reply([EBUSY as u64, 0, 0, 0]),
            MSG_WIFI_SCAN => match self.scan_start() {
                Ok(ms) => reply([0, ms, 0, 0]),
                Err(e) => reply([e as u64, 0, 0, 0]),
            },
            MSG_WIFI_RESULTS => {
                let n = put(&self.table.report());
                reply([0, n, self.scan.is_some() as u64, 0])
            }
            // w23-n: for programs (the NetworkManager stand-in through /dev/hydra-wifi)
            MSG_WIFI_INFO => {
                let n = put(&self.info_text());
                reply([0, n, self.state(), 0])
            }
            MSG_WIFI_LIST => {
                let n = put(&ctl::list(&self.table));
                reply([0, n, self.scan.is_some() as u64, 0])
            }
            // w21-w begin
            MSG_WIFI_CONNECT => {
                let len = m.args[0] as usize;
                // w22-f: a passphrase may follow the SSID in the window (args[1] its length)
                let plen = m.args[1] as usize;
                if len == 0 || len > 32 || plen > 64 {
                    own_win()[..(32 + 64).min(WINDOW_SIZE)].fill(0);
                    return reply([EINVAL as u64, 0, 0, 0]);
                }
                let ssid = own_win()[..len].to_vec();
                if plen > 0 {
                    let w = own_win();
                    // w24-w: the PMK, and the passphrase itself for WPA3-SAE
                    let mut secret = w[len..len + plen].to_vec();
                    crypto::wipe(&mut w[len..len + plen]);
                    let ok = secret_pmk(&secret, &ssid).map(|mut p| crypto::wipe(&mut p)).is_some();
                    if !ok {
                        crypto::wipe(&mut secret);
                        return reply([EKEYREJECTED as u64, 0, 0, 0]);
                    }
                    if let Some(a) = self.ad.as_mut() {
                        a.link.set_secret(&ssid, &secret);
                    }
                    crypto::wipe(&mut secret);
                }
                // w22-f (review 2 M-B): a manual connect starts the failure counts again
                if let Some(a) = self.ad.as_mut() {
                    a.link.reset_failures();
                }
                match self.connect(ssid) {
                    Ok(ms) => reply([0, ms, 0, 0]),
                    Err(e) => reply([e as u64, 0, 0, 0]),
                }
            }
            MSG_WIFI_DISCONNECT => {
                self.plan.disconnect();
                if let Some(a) = self.ad.as_mut() {
                    a.link.disconnect(&mut a.chip, "wifi disconnect");
                    a.link.clear_psk(); // w22-f: the PMK is forgotten
                    a.link.need_key = false;
                }
                self.flush_log();
                reply([0, 0, 0, 0])
            }
            // w21-w end
            // w25-w: the system's country (hydra-nm); wifi.conf's country= comes first
            MSG_WIFI_COUNTRY => {
                let c = [m.args[0] as u8, (m.args[0] >> 8) as u8];
                let c = [c[0].to_ascii_uppercase(), c[1].to_ascii_uppercase()];
                if c != *b"00" && regd::lookup(c).is_none() {
                    return reply([EINVAL as u64, 0, 0, 0]);
                }
                let cc = (c != *b"00").then_some(c);
                self.nm_country = cc;
                if self.country_from == "conf" {
                    return reply([EBUSY as u64, 0, 0, 0]);
                }
                self.set_country(cc, if cc.is_some() { "nm" } else { "" });
                reply([0, 0, 0, 0])
            }
            _ => reply([ENOSYS as u64, 0, 0, 0]),
        }
    }

    // w25-w begin
    /// Puts country `cc` in force (`None`: the world domain), set by `from`. A link on a
    /// channel the new rules forbid is left; otherwise its TX power follows the new limits.
    fn set_country(&mut self, cc: Option<[u8; 2]>, from: &'static str) {
        let before = regd::country();
        self.country_from = if cc.is_some() { from } else { "" };
        if before == cc {
            return;
        }
        if regd::set(cc).is_err() {
            return;
        }
        println!("[wifi] regulatory: {}", regd::text());
        if let Some(a) = self.ad.as_mut() {
            if a.link.connected() || a.link.joining() {
                let ch = a.link.channel;
                if !scan::tx_allowed(ch, true) {
                    a.link.disconnect(&mut a.chip, "the new country does not allow this channel");
                } else if let Err(e) = a.chip.set_tx_power(ch) {
                    println!("[wifi] regulatory: TX power not updated: {}", e);
                }
            }
        }
        self.flush_log();
    }

    /// `country=` of wifi.conf (`text` its contents, `digest` its keyed hash).
    fn conf_country(&mut self, text: &[u8], digest: [u8; 32]) {
        match regd::parse_conf(text) {
            Some(Ok(c)) => {
                let cc = (c != *b"00").then_some(c);
                self.set_country(cc, "conf");
                // ("00" in the file: the world domain, and the file still decides)
                self.country_from = "conf";
            }
            Some(Err(why)) => {
                if self.country_err_for != Some(digest) {
                    println!("[wifi] /etc/hydra/wifi.conf: country= ignored: {}", why);
                    self.country_err_for = Some(digest);
                }
            }
            None if self.country_from == "conf" => {
                // (the file no longer names one: the system's, if hydra-nm gave it)
                let nm = self.nm_country;
                self.set_country(nm, "nm");
            }
            None => {}
        }
    }
    // w25-w end

    // w21-w begin: the station
    /// The state `MSG_WIFI_STATUS` reports.
    fn state(&self) -> u64 {
        match &self.ad {
            // w22-f: connected once the port is open (WPA2: after the 4-way handshake)
            Some(a) if a.link.authorized() => WIFI_STATE_CONNECTED,
            Some(a) if a.link.connected() || a.link.joining() || self.plan.connecting() => WIFI_STATE_CONNECTING,
            Some(a) if a.link.need_key => WIFI_STATE_NEED_KEY,
            _ => self.state,
        }
    }

    /// Something net-server must look at changed.
    fn changed(&mut self) {
        self.changes = self.changes.wrapping_add(1);
        self.tell = true;
    }

    /// The status word net-server reads (as usbnet-driver's): bit 0 the adapter is there,
    /// bits 16..31 the changes, bits 32..63 a generation that moves with each association
    /// (net-server: the card went and came, a fresh DHCP lease).
    fn status_word(&self) -> u64 {
        let base = (self.changes as u64) << 16;
        match &self.ad {
            Some(a) => {
                let g = (a.handle.wrapping_mul(0x9E37_79B9) ^ a.link.generation.wrapping_mul(0x85EB_CA6B) ^ (self.epoch as u32)) | 1;
                base | 1 | (g as u64) << 32
            }
            None => base,
        }
    }

    /// `wifi connect`: records the join (the main loop starts it after the answer, review 1
    /// M3); a scan first unless a recent one heard the network. `Ok(milliseconds of the
    /// scan)`.
    fn connect(&mut self, ssid: Vec<u8>) -> Result<u64, i64> {
        let Some(a) = self.ad.as_mut() else { return Err(if self.state == WIFI_STATE_SETUP { EAGAIN } else { ENODEV }) };
        a.link.last_error.clear();
        self.last_error.clear();
        let now = sys::uptime_ticks();
        let fresh = self.scan.is_none() && self.last_scan.is_some_and(|(at, _)| (now - at) * 10 < link::FRESH_SCAN_MS);
        let in_table = fresh && link::pick(&self.table, &ssid).is_ok();
        if !self.plan.connect(ssid, in_table) {
            return Ok(0);
        }
        if a.link.connected() || a.link.joining() {
            a.link.disconnect(&mut a.chip, "joining another network");
            self.flush_log();
        }
        let r = self.scan_start();
        if r.is_err() {
            self.plan.scan_failed();
        }
        r
    }

    /// Joins `ssid` from the scan table (the reason in `last error` if it cannot).
    fn join(&mut self, ssid: &[u8]) {
        let Some(a) = self.ad.as_mut() else { return };
        let now = sys::uptime_ticks();
        self.plan.tried(now);
        match link::pick(&self.table, ssid) {
            Ok(e) => {
                if let Err(err) = a.link.connect(&mut a.chip, e, now * 10) {
                    self.last_error = err;
                }
            }
            Err(why) => {
                // (said once while it stays so: joining again tries every 30 s)
                if a.link.last_error != why {
                    let mut n = String::new();
                    scan::ssid_text(&mut n, ssid);
                    println!("[wifi] not connected to {}: {}", n, why);
                }
                a.link.last_error = String::from(why);
            }
        }
        self.flush_log();
    }

    /// The link's log lines, printed.
    fn flush_log(&mut self) {
        if let Some(a) = self.ad.as_mut() {
            for l in a.link.log.drain(..) {
                println!("[wifi] {}", l);
            }
        }
    }

    /// The station's timers, the link's changes for net-server, joining again, `wifi.conf`.
    fn link_work(&mut self) {
        let now = sys::uptime_ticks();
        let Some(a) = self.ad.as_mut() else { return };
        // (review 1 L6: skipping the station's timers during a scan is safe only because
        // scans are refused while joining or joined, `scan_start`'s EBUSY)
        if self.scan.is_none() {
            a.link.tick(&mut a.chip, now * 10);
        }
        let seen = (a.link.authorized(), a.link.generation); // w22-f: the open port
        // w22-f (review 1 M3, review 2 M-B): a handshake failed but the PMK was kept: again
        // soon, then backing off
        if let Some(ms) = a.link.rejoin_ms.take() {
            self.plan.rejoin_in(now, ms / 10);
        }
        let idle = !a.link.connected() && !a.link.joining();
        let need_key = a.link.need_key; // w22-f
        if !a.link.last_error.is_empty() {
            self.last_error = a.link.last_error.clone();
        }
        self.flush_log();
        if seen != self.told {
            self.told = seen;
            self.changed();
        }
        let scanning = self.scan.is_some();
        // wifi.conf names a network to be on
        if self.plan.conf_due(now, idle, scanning, need_key) {
            self.read_conf(now, need_key);
        }
        // a join asked for (after its scan), or the wanted network again (a failure, the
        // link lost)
        match self.plan.next(now, idle, scanning) {
            plan::Act::Join(ssid) => self.join(&ssid),
            plan::Act::Scan(_) => {
                if self.scan_start().is_err() {
                    self.plan.scan_failed();
                }
            }
            plan::Act::Nothing => {}
        }
    }

    /// `/etc/hydra/wifi.conf` read (again): the network it names, its `psk=` (w22-f), and
    /// w23-n: a changed file replaces the network taken from it, a file that names none any
    /// more drops it (the old network is left in both cases).
    fn read_conf(&mut self, now: u64, need_key: bool) {
        let mut buf = alloc::vec![0u8; WIFI_CONF_MAX];
        let r = match sys::firmware(WIFI_CONF_NAME, &mut buf) {
            Ok(r) => r,
            // (missing: the network taken from it goes; any other error: try again later)
            Err(e) if e == -2 => {
                self.conf_changed(None, None);
                // w25-w: no file, no country of its own
                if self.country_from == "conf" {
                    let nm = self.nm_country;
                    self.set_country(nm, "nm");
                }
                return;
            }
            Err(_) => return,
        };
        // w22-f: bit 32: the file is root's and nobody else may read it
        let (n, private) = (r & 0xffff_ffff, r >> 32 & 1 != 0);
        // review 2 L-3: why the file is not private (bits 33..35)
        let why = match r >> 33 & 7 {
            1 => "the file must belong to root",
            2 => "the file must be readable by root only (chmod 600)",
            3 => "the file is a symbolic link (make it a plain file)",
            4 => "/, /etc and /etc/hydra must belong to root and be writable by root only",
            _ => "the file must belong to root and be readable by nobody else (chmod 600)",
        };
        let text = &buf[..(n as usize).min(WIFI_CONF_MAX)];
        if r >> 33 & 7 == 3 && !self.conf_psk_warned {
            println!("[wifi] /etc/hydra/wifi.conf is not read: {}", why);
            self.conf_psk_warned = true;
        }
        // w23-n: the keyed digest of the text (the private bit too: a chmod counts)
        let mut keyed = alloc::vec::Vec::with_capacity(16 + text.len() + 1);
        keyed.extend_from_slice(&self.conf_key);
        keyed.extend_from_slice(text);
        keyed.push(private as u8);
        let digest = sha256::digest(&keyed);
        crypto::wipe(&mut keyed);
        self.conf_country(text, digest); // w25-w
        let ssid = link::parse_conf(text);
        let fresh = self.conf_changed(Some(digest), ssid.clone());
        if let Some(ssid) = ssid {
            let follows = self.plan.from_conf && self.plan.target.as_deref() == Some(&ssid[..]);
            // (the psk= of a changed file, or again while the network from it lost its PMK;
            // never from a text not yet confirmed, review 1 M5)
            if follows && !self.plan.conf_unsettled() && (fresh || need_key) {
                match link::parse_conf_psk(text) {
                    Some(_) if !private => {
                        if !self.conf_psk_warned {
                            println!("[wifi] /etc/hydra/wifi.conf: psk= ignored: {}", why);
                            self.conf_psk_warned = true;
                        }
                    }
                    Some(Ok(mut secret)) => {
                        // w24-w: the PMK and (for SAE) the passphrase
                        if let Some(a) = self.ad.as_mut() {
                            a.link.set_secret_from_conf(&ssid, &secret, now * 10);
                        }
                        crypto::wipe(&mut secret);
                    }
                    Some(Err(why)) => {
                        // review 1 L6: once per text, not at every read
                        if self.conf_psk_err_for != Some(digest) {
                            println!("[wifi] /etc/hydra/wifi.conf: psk= ignored: {}", why);
                            self.conf_psk_err_for = Some(digest);
                        }
                        // review 1 L5: the file's key changed: the old one goes
                        if fresh {
                            if let Some(a) = self.ad.as_mut() {
                                a.link.clear_psk();
                            }
                        }
                    }
                    // review 1 L5: a changed file without psk= (an open network, or the key
                    // removed): the PMK taken from the old text goes
                    None if fresh => {
                        if let Some(a) = self.ad.as_mut() {
                            a.link.clear_psk();
                        }
                    }
                    None => {}
                }
            }
        }
        crypto::wipe(&mut buf);
    }

    /// w23-n: the plan's answer to a read of `wifi.conf`; leaves the old network when the
    /// file replaced or dropped it. `true` if the file changed.
    fn conf_changed(&mut self, digest: Option<[u8; 32]>, ssid: Option<Vec<u8>>) -> bool {
        let named = ssid.as_ref().map(|s| {
            let mut t = String::new();
            scan::ssid_text(&mut t, s);
            t
        });
        match self.plan.conf_read(digest, ssid) {
            plan::Conf::Same { fresh } => fresh,
            plan::Conf::New => {
                if !self.conf_seen {
                    println!("[wifi] /etc/hydra/wifi.conf: joining {}", named.unwrap_or_default());
                    self.conf_seen = true;
                }
                true
            }
            plan::Conf::Replace => {
                println!("[wifi] /etc/hydra/wifi.conf changed: joining {} instead", named.unwrap_or_default());
                self.conf_seen = true;
                self.conf_psk_warned = false;
                if let Some(a) = self.ad.as_mut() {
                    if a.link.connected() || a.link.joining() {
                        a.link.disconnect(&mut a.chip, "wifi.conf names another network");
                    }
                    a.link.clear_psk();
                    a.link.need_key = false;
                    a.link.reset_failures();
                }
                self.flush_log();
                true
            }
            plan::Conf::Dropped => {
                println!("[wifi] /etc/hydra/wifi.conf no longer names a network: leaving the one it named");
                self.conf_seen = false;
                self.conf_psk_warned = false;
                if let Some(a) = self.ad.as_mut() {
                    if a.link.connected() || a.link.joining() {
                        a.link.disconnect(&mut a.chip, "wifi.conf no longer names it");
                    }
                    a.link.clear_psk();
                    a.link.need_key = false;
                }
                self.flush_log();
                true
            }
        }
    }

    /// w23-n: the `MSG_WIFI_INFO` text (`ctl.rs`).
    fn info_text(&self) -> String {
        let now = sys::uptime_ticks();
        let mut i = ctl::Info { state: self.state(), scanning: self.scan.is_some(), link: "idle", error: &self.last_error, caps: eapol::caps_words(&eapol::policy()), ..ctl::Info::default() };
        i.last_scan = self.last_scan.map(|(at, _)| (now - at) / 100);
        i.target = self.plan.target.as_deref();
        i.from_conf = self.plan.from_conf;
        // w25-w
        i.instance = self.instance;
        i.country = regd::country();
        i.country_from = self.country_from;
        if let Some(a) = &self.ad {
            i.mac = Some(a.chip.p.efuse.mac);
            i.pw_doubt = a.link.pw_doubt; // w24-w review 2
            i.link = if a.link.authorized() {
                "authorized"
            } else if a.link.connected() {
                "associated"
            } else if a.link.joining() {
                "joining"
            } else {
                "idle"
            };
            if a.link.connected() || a.link.joining() {
                i.bss = a.link.sta.bss.as_ref();
                i.channel = a.link.channel;
                i.signal = a.link.sta.signal;
                i.connected_s = (now * 10).saturating_sub(a.link.connected_at) / 1000;
            }
            // w24-w: the method and PMF
            if a.link.connected() || a.link.joining() {
                i.akm = a.link.sec.map(|s| s.word());
                i.pmf = a.link.sec.map(|s| s.pmf());
                i.sae_fallback = a.link.sae_fallback;
                i.td = a.link.td; // (review 2)
            }
            i.generation = a.link.generation;
            // w25-w
            i.pmksa = a.link.pmksa_used && a.link.authorized();
            i.roams = a.link.roam.roams;
            i.lps = a.link.lps.active;
            i.coex_shared = a.link.coex.mode != coex::Mode::WifiOnly;
            i.need_key = a.link.need_key;
            i.psk_for = a.link.psk.as_ref().map(|p| &p.ssid[..]);
            i.tx_kbps = a.link.tx_rate.map_or(0, |(r, g)| ctl::rate_kbps(r, g));
            if !a.link.last_error.is_empty() {
                i.error = &a.link.last_error;
            }
        }
        ctl::info(&i)
    }

    /// A request from net-server ([`ENDPOINT_WIFI_NET`]).
    fn net_request(&mut self, m: &Message) -> Message {
        match m.label as u32 {
            MSG_NET_GET_MAC => {
                let mac = self.ad.as_ref().map_or([0; 6], |a| a.chip.p.efuse.mac);
                net_reply([0, u32::from_le_bytes([mac[0], mac[1], mac[2], mac[3]]) as u64, u16::from_le_bytes([mac[4], mac[5]]) as u64, 0])
            }
            MSG_NET_GET_STATUS => {
                // (w22-f: the link is up for net-server once the port is open)
                let (link, drops) = self.ad.as_ref().map_or((false, 0), |a| (a.link.authorized(), a.link.n.rx_dropped | a.link.n.tx_dropped << 32));
                net_reply([0, link as u64, self.status_word(), drops])
            }
            MSG_NET_RECEIVE => {
                if self.ad.as_ref().is_some_and(|a| a.link.rx.is_empty()) {
                    self.poll();
                }
                let word = self.status_word();
                let Some(a) = self.ad.as_mut() else { return net_reply([0, 0, word, 0]) };
                let w = net_win();
                let (mut at, mut n) = (0usize, 0u64);
                while let Some(f) = a.link.rx.front() {
                    if at + 2 + f.len() > WINDOW_SIZE {
                        break;
                    }
                    w[at..at + 2].copy_from_slice(&(f.len() as u16).to_le_bytes());
                    w[at + 2..at + 2 + f.len()].copy_from_slice(f);
                    at += 2 + f.len();
                    n += 1;
                    a.link.rx.pop_front();
                }
                net_reply([0, n, word, 0])
            }
            MSG_NET_TRANSMIT_BATCH => {
                let Some(a) = self.ad.as_mut() else { return net_reply([ENODEV as u64, 0, 0, 0]) };
                let count = m.args[0] as usize;
                let w = net_win();
                let now = sys::uptime_ticks() * 10;
                let (mut at, mut sent) = (0usize, 0u64);
                for i in 0..count {
                    if at + 2 > WINDOW_SIZE {
                        break;
                    }
                    // (review 2: a failed bulk OUT ends the batch, the rest is dropped)
                    if a.link.tx_stalled(now) {
                        a.link.n.tx_dropped += (count - i) as u64;
                        break;
                    }
                    let len = u16::from_le_bytes([w[at], w[at + 1]]) as usize;
                    if at + 2 + len > WINDOW_SIZE {
                        break;
                    }
                    let frame = w[at + 2..at + 2 + len].to_vec();
                    if (14..=data::ETH_MAX).contains(&len) && a.link.send_eth(&mut a.chip, &frame, now) {
                        sent += 1;
                    } else if !(14..=data::ETH_MAX).contains(&len) {
                        a.link.n.tx_dropped += 1;
                    }
                    at += 2 + len;
                }
                net_reply([0, sent, 0, 0])
            }
            _ => net_reply([ENOSYS as u64, 0, 0, 0]),
        }
    }
    // w21-w end
}

/// w22-f: the PMK for `secret` (a passphrase of 8..63 printable ASCII characters, or 64 hex
/// digits: the PMK itself) and `ssid`; `None` if it is neither.
fn secret_pmk(secret: &[u8], ssid: &[u8]) -> Option<[u8; 32]> {
    link::secret_pmk(secret, ssid)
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
    // w21-w: the station's knobs
    for (word, flag, what) in [
        ("no-ampdu", &NO_AMPDU, "Block Ack requests declined (no A-MPDU reception)"),
        ("fix-rate", &FIX_RATE, "data frames at the band's lowest rate, no rate adaptation"),
        ("low-power", &LOW_POWER, "TX power index capped at 0x18"),
        ("sw-crypto", &SW_CRYPTO, "CCMP in software (no keys in the chip's key table)"),
        ("no-sae", &NO_SAE, "WPA3-SAE off (WPA2/WPA3 networks join with WPA2-PSK)"),
        ("no-pmf", &NO_PMF, "protected management frames off"),
        // w25-w
        ("lps", &LPS, "the firmware's leisure power save on (radio off between beacons while the link is quiet)"),
        ("no-roam", &NO_ROAM, "no roaming between access points of a network"),
        ("no-pmksa", &NO_PMKSA, "no PMKSA caching (every WPA3 join runs SAE)"),
        ("coex-wifi-only", &COEX_WONLY, "the antenna stays Wi-Fi's (no sharing with Bluetooth)"),
    ] {
        if args.contains(&word) {
            flag.store(true, Ordering::Relaxed);
            println!("[wifi] {}: {} (test knob)", word, what);
        }
    }
    // w24-w: what the driver may use
    eapol::set_policy(eapol::Policy { sae: !NO_SAE.load(Ordering::Relaxed), pmf: !NO_PMF.load(Ordering::Relaxed) });
    let usb = match sys::svc_attach(ENDPOINT_USB_DEV) {
        Ok(w) => w as *mut u8,
        Err(e) => {
            println!("[wifi] cannot map the USB device protocol's window: error {}", e);
            return;
        }
    };
    // w21-w: net-server's endpoint first (its requests come through the primary one)
    match sys::svc_register(ENDPOINT_WIFI_NET) {
        Ok(w) => NET_WIN.store(w as *mut u8, Ordering::Relaxed),
        Err(e) => println!("[wifi] cannot register on endpoint {:#x}: error {}; no wlan0", ENDPOINT_WIFI_NET, e),
    }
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
        plan: plan::Plan::default(),
        conf_seen: false,
        changes: 0,
        tell: true,
        told: (false, 0),
        conf_psk_warned: false,
        conf_psk_err_for: None,
        conf_key: [0; 16],
        instance: 0,
        country_from: "",
        nm_country: None,
        country_err_for: None,
    };
    rand::fill(&mut st.conf_key); // w23-n
    // w25-w: this start's instance (hydra-nm sees a restarted driver by it)
    let mut inst = [0u8; 8];
    rand::fill(&mut inst);
    st.instance = u64::from_le_bytes(inst) | 1;
    // Claims of an earlier instance of this driver go first
    let _ = call(MSG_USBDEV_RELEASE, [0, 0, 0, 0]);
    st.events();
    println!("[wifi] serving endpoints {:#x} and {:#x}: RTL8821CU driver (steps W3-W6: open, WPA2-PSK and WPA3-SAE networks, PMKSA caching, roaming, country rules)", ENDPOINT_WIFI, ENDPOINT_WIFI_NET);
    loop {
        let busy = st.ad.as_ref().is_some_and(|a| a.link.connected() || a.link.joining());
        let timeout = if st.scan.is_some() || busy { 1 } else if st.ad.is_some() { 5 } else { 50 };
        match sys::svc_recv_notify(ENDPOINT_WIFI, timeout) {
            Ok((0, _)) => {}
            Ok((id, m)) if sys::is_power(&m) => {
                let r = sys::power_reply(&m, "wifi").unwrap_or(m);
                // w26-p: no USB transfers while the machine sleeps
                let _ = sys::svc_reply(ENDPOINT_WIFI, id, &r);
                if r.args[0] == 0 && m.label as u32 == hydra_rt::protocol::MSG_POWER_SUSPEND {
                    // w28-f: requests meanwhile are answered (EAGAIN), not left to time out
                    sys::power_wait_serving(ENDPOINT_WIFI, hydra_rt::protocol::MSG_WIFI_REPLY, "wifi");
                }
            }
            Ok((id, m)) => {
                let r = match m.label as u32 {
                    MSG_SUPERVISOR_PING => Message::new(MSG_SUPERVISOR_PONG as u64, [m.args[0], 1, 0, 0]),
                    // w21-w: net-server's requests (ENDPOINT_WIFI_NET)
                    MSG_NET_GET_MAC | MSG_NET_GET_STATUS | MSG_NET_RECEIVE | MSG_NET_TRANSMIT_BATCH => st.net_request(&m),
                    _ => st.request(&m),
                };
                let _ = sys::svc_reply(ENDPOINT_WIFI, id, &r);
            }
            Err(_) => sys::sleep_ms(10),
        }
        if st.ad.is_some() {
            st.poll();
            st.scan_step();
            st.link_work();
        } else {
            let now = sys::uptime_ticks();
            if now >= st.next_look {
                st.next_look = now + LOOK_TICKS;
                st.events();
                st.look();
            }
        }
        // w21-w: net-server's doorbell (frames, the adapter or its link changed)
        if core::mem::take(&mut st.tell) && !NET_WIN.load(Ordering::Relaxed).is_null() {
            sys::svc_signal(ENDPOINT_WIFI_NET, 1);
        }
    }
}
// w20-w end
