// w24-t begin (the whole crate)
//! # Hydra's Bluetooth service (bt-hci)
//!
//! Step 1 of `docs/bluetooth-plan.md`: the controller of a USB Bluetooth adapter (the
//! user's RTL8821CU combo stick's Bluetooth half) and the host stack Linux programs use
//! through `AF_BLUETOOTH` sockets: BlueZ's `bluetoothd` (and so KDE's bluedevil),
//! `btmgmt`, `bluetoothctl`, `hciconfig`.
//!
//! - **Transport** (`usb.rs`): the HCI interface (class e0/01/01) claimed through
//!   usb-driver's device protocol (`MSG_USBDEV_*`): commands as class control requests,
//!   events from the interrupt IN endpoint, ACL data on the bulk pipes. usb-driver lets the
//!   Wi-Fi driver claim the same device's vendor interface at the same time.
//! - **Realtek firmware** (`rtl.rs`): a Realtek controller whose ROM still answers Read
//!   Local Version with a known chip's values gets its patch from the pool's Ubuntu copy
//!   (`SYS_FIRMWARE`, `rtl_bt/...`; used only if its SHA-256 is known, [`rtl::KNOWN`], or
//!   with the argument `any-firmware`).
//! - **Host stack** (`host.rs`): the HCI core (init, power, scans, inquiry, names,
//!   connections, Secure Simple Pairing, link keys), the management protocol of Linux's
//!   `HCI_CHANNEL_CONTROL` (`mgmt.rs`, what bluetoothd speaks), L2CAP signalling and
//!   channels (`l2cap.rs`), raw HCI and monitor sockets.
//! - **Fake controller** (`fake.rs`, argument `fake`): a controller with three devices in
//!   range for the tests (no USB).
//!
//! Requests on [`ENDPOINT_BT`]: `MSG_BT_*` from lx-net (the sockets) and the kernel
//! (`/dev/rfkill`, the status text). The doorbell tells lx-net when sockets have news
//! ([`BT_SIGNAL_SOCKETS`]) and the kernel when the adapter or its rfkill state changed
//! ([`BT_SIGNAL_RFKILL`]). It runs in Ring 3 in an address space of its own, with no device
//! memory and no DMA. Written for Hydra (GPL-3.0); no code of Linux's GPL-2 Bluetooth
//! subsystem is used.

#![no_std]
#![no_main]
// (some helpers serve the host tests only)
#![allow(dead_code)]

extern crate alloc;

mod fake;
mod hci;
mod host;
mod l2cap;
mod lepeer;
mod mgmt;
// w25-t: the fake devices' profiles
mod obex;
mod peer;
mod rfcomm;
mod rfpeer;
mod rtl;
mod sdp;
mod sha256;
mod smp;
mod smpcrypto;
mod usb;

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, AtomicPtr, Ordering};

use hydra_rt::protocol::*;
use hydra_rt::{println, sys, Message, WINDOW_SIZE};

hydra_rt::entry!(main);

const EIO: i64 = -5;
const EAGAIN: i64 = -11;
const ENODEV: i64 = -19;
const EINVAL: i64 = -22;
const ENOSYS: i64 = -38;
const ETIMEDOUT: i64 = -110;

/// IN transfers kept queued per pipe, and their sizes (events are at most 257 bytes, ACL
/// packets at most the controller's buffer, 1021 bytes for the RTL8821C).
const IN_DEPTH: u64 = 8;
/// w27-f: event transfers queued (one packet each: an event of 257 bytes is 17 packets of 16).
const EV_DEPTH: u64 = 16;
const EV_SIZE: u64 = 1024;
const ACL_SIZE: u64 = 4096;
/// Ticks between looks for a controller while there is none.
const LOOK_TICKS: u64 = 100;
/// Set-up attempts per device; ticks between them (times the attempts so far).
const SETUP_TRIES: u8 = 3;
const RETRY_TICKS: u64 = 500;
/// Timeout of one command's control transfer (ms).
const CONTROL_MS: u64 = 1000;
/// Longest wait for a command's answer during the firmware download (ms).
const SYNC_MS: u64 = 2000;
/// Largest firmware file read.
const FW_BUF: usize = 320 * 1024;

static USB_WIN: AtomicPtr<u8> = AtomicPtr::new(core::ptr::null_mut());
static OWN_WIN: AtomicPtr<u8> = AtomicPtr::new(core::ptr::null_mut());
/// A call to usb-driver went unanswered: it may still use the window.
static STALE: AtomicBool = AtomicBool::new(false);
/// Argument `any-firmware` (boot word `btanyfw`): a well-formed patch file with an unknown
/// SHA-256 is sent too.
static ANY_FW: AtomicBool = AtomicBool::new(false);

fn usb_win() -> &'static mut [u8] {
    settle();
    // w27-f: its own part of the shared window (the Wi-Fi driver uses another)
    unsafe { core::slice::from_raw_parts_mut(USB_WIN.load(Ordering::Relaxed).add(usbdev_region(ENDPOINT_BT)), USBDEV_REGION) }
}

fn own_win() -> &'static mut [u8] {
    unsafe { core::slice::from_raw_parts_mut(OWN_WIN.load(Ordering::Relaxed), WINDOW_SIZE) }
}

/// The service's clock: milliseconds (10 ms steps).
fn now_ms() -> u64 {
    sys::uptime_ticks() * 10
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
    if USB_WIN.load(Ordering::Relaxed).is_null() {
        return Err(ENODEV);
    }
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

fn reply(a: [u64; 4]) -> Message {
    Message::new(MSG_BT_REPLY as u64, a)
}

fn err(e: i32) -> u64 {
    (-(e as i64)) as u64
}

/// Requests that come in while the firmware download runs: the supervisor's heartbeat is
/// answered, the rest with `-EAGAIN`.
fn serve_pending() {
    for _ in 0..8 {
        let Ok((id, m)) = sys::svc_recv_notify(ENDPOINT_BT, RECV_POLL) else { return };
        if id == 0 {
            return;
        }
        let r = match m.label as u32 {
            MSG_SUPERVISOR_PING => Message::new(MSG_SUPERVISOR_PONG as u64, [m.args[0], 1, 0, 0]),
            _ => reply([EAGAIN as u64, 0, 0, 0]),
        };
        let _ = sys::svc_reply(ENDPOINT_BT, id, &r);
    }
}

// ---------------------------------------------------------------------------------------
// The USB controller
// ---------------------------------------------------------------------------------------

struct Usb {
    h: u32,
    vid: u16,
    pid: u16,
    f: usb::Func,
    /// Realtek: what the set-up did about the firmware (for the status).
    fw: String,
    ev: hci::Reassembly,
    acl: hci::Reassembly,
    in_errors: u64,
    out_failed: u64,
}

/// Sends HCI command packet `pkt` (no type byte) to controller `h`.
fn send_command(h: u32, pkt: &[u8]) -> Result<(), i64> {
    if pkt.len() > 3 + 255 {
        return Err(EINVAL);
    }
    usb_win()[..pkt.len()].copy_from_slice(pkt);
    call(MSG_USBDEV_CONTROL, [h as u64, usb::command_setup(pkt.len() as u16), 0, CONTROL_MS]).map(|_| ())
}

/// Sends ACL packet `pkt` (no type byte) on bulk OUT endpoint `ep`.
fn send_acl(h: u32, ep: u8, pkt: &[u8]) -> Result<bool, i64> {
    if pkt.len() > USBDEV_OUT_MAX {
        return Err(EINVAL);
    }
    let w = usb_win();
    w[..4].copy_from_slice(&(pkt.len() as u32).to_le_bytes());
    w[4..4 + pkt.len()].copy_from_slice(pkt);
    call(MSG_USBDEV_BULK_OUT, [h as u64, ep as u64, 1, 0]).map(|r| r[0] >= 1)
}

/// Finished IN transfers of our claims: `(endpoint, status, bytes)` each.
fn poll_in() -> Result<(Vec<(u8, u8, Vec<u8>)>, u64), i64> {
    let r = call(MSG_USBDEV_POLL, [0, USBDEV_REGION as u64, 0, 0])?;
    let records = r[0] as usize;
    let mut out = Vec::new();
    if records == 0 {
        return Ok((out, r[3] >> 32));
    }
    let w = usb_win()[..(r[1] as usize).min(USBDEV_REGION)].to_vec();
    let mut at = 0usize;
    for _ in 0..records {
        if at + 12 > w.len() {
            break;
        }
        let (ep, status) = (w[at + 4], w[at + 5]);
        let len = (u32::from_le_bytes([w[at + 8], w[at + 9], w[at + 10], w[at + 11]]) as usize).min(w.len() - at - 12);
        out.push((ep, status, w[at + 12..at + 12 + len].to_vec()));
        at = (at + 12 + len + 3) & !3;
    }
    Ok((out, r[3] >> 32))
}

/// A command answered synchronously (the firmware download, before the host stack runs):
/// the Command Complete's return parameters.
fn sync_command(u: &mut Usb, op: u16, params: &[u8]) -> Result<Vec<u8>, String> {
    send_command(u.h, &hci::command(op, params)).map_err(|e| format!("command {:04x} not sent (error {})", op, -e))?;
    let deadline = now_ms() + SYNC_MS;
    let mut events = Vec::new();
    while now_ms() < deadline {
        let (recs, _) = poll_in().map_err(|e| format!("USB poll failed (error {})", -e))?;
        for (ep, status, data) in recs {
            if ep == u.f.ev_in && status == 0 {
                u.ev.push(&data, &mut events);
            }
        }
        for e in events.drain(..) {
            let Some((code, p)) = hci::parse_event(&e) else { continue };
            if code == hci::EV_CMD_COMPLETE {
                if let Some((_, o, ret)) = hci::cmd_complete(p) {
                    if o == op {
                        return Ok(ret.to_vec());
                    }
                }
            } else if code == hci::EV_CMD_STATUS {
                if let Some((st, _, o)) = hci::cmd_status(p) {
                    if o == op && st != 0 {
                        return Err(format!("command {:04x} refused (status {:#04x})", op, st));
                    }
                }
            }
        }
        serve_pending();
        sys::sleep_ms(2);
    }
    Err(format!("command {:04x} not answered", op))
}

/// Reads firmware file `name`: the plain bytes (zstd-decompressed if it is `.zst`).
fn firmware(name: &str) -> Result<Vec<u8>, String> {
    let mut raw = alloc::vec![0u8; FW_BUF];
    let n = match sys::firmware(name, &mut raw) {
        Ok(n) if n <= FW_BUF => n,
        Ok(n) => return Err(format!("{} too large ({} bytes)", name, n)),
        Err(EAGAIN) => return Err(String::from("the file server does not run yet")),
        Err(e) => return Err(format!("{} not found in the pool (error {}): run tools/bluetooth/install-bluetooth.sh (linux-firmware-realtek)", name, -e)),
    };
    raw.truncate(n);
    if !raw.starts_with(&rtl::ZSTD_MAGIC) {
        return Ok(raw);
    }
    if !rtl::zstd_ok(&raw) {
        return Err(format!("{}: not a zstd file Hydra decodes", name));
    }
    let mut out = alloc::vec![0u8; rtl::MAX_FILE];
    let got = ruzstd::FrameDecoder::new().decode_all(&raw, &mut out).map_err(|_| format!("{}: does not decompress", name))?;
    out.truncate(got);
    Ok(out)
}

/// Whether a file's hash is acceptable: `Ok(origin)`.
fn checked(name: &str, d: &[u8]) -> Result<&'static str, String> {
    let h = sha256::digest(d);
    match rtl::known(&h) {
        Some(o) => Ok(o),
        None if ANY_FW.load(Ordering::Relaxed) => Ok("unknown file (any-firmware)"),
        None => {
            let hex = sha256::hex(&h);
            Err(format!("{} has an unknown SHA-256 {} (not used; boot word btanyfw sends it anyway)", name, core::str::from_utf8(&hex).unwrap_or("?")))
        }
    }
}

/// The Realtek part of the set-up: the patch download if the ROM needs it. `Ok(text)`
/// for the status and the log.
fn realtek(u: &mut Usb) -> Result<String, String> {
    let v = sync_command(u, hci::READ_LOCAL_VERSION, &[])?;
    if v.len() < 9 || v[0] != 0 {
        return Err(String::from("Read Local Version failed"));
    }
    let hci_rev = u16::from_le_bytes([v[2], v[3]]);
    let manufacturer = u16::from_le_bytes([v[5], v[6]]);
    let lmp_subver = u16::from_le_bytes([v[7], v[8]]);
    let Some(chip) = rtl::chip_of(lmp_subver, hci_rev) else {
        return Ok(format!("no patch needed (manufacturer {:#06x}, LMP subversion {:#06x}, HCI revision {:#06x}: patched already or not a chip Hydra knows)", manufacturer, lmp_subver, hci_rev));
    };
    println!("[bt] {:04x}:{:04x}: Realtek ROM {:04x} (HCI revision {:#x}): loading {}", u.vid, u.pid, lmp_subver, hci_rev, chip.fw);
    let fw = firmware(chip.fw)?;
    let origin = checked(chip.fw, &fw)?;
    let e = rtl::parse(&fw).map_err(|e| format!("{}: {}", chip.fw, e))?;
    if e.project != chip.project {
        return Err(format!("{} is for project {}, not {} ({})", chip.fw, e.project, chip.project, chip.fw));
    }
    let config = match firmware(chip.config) {
        Ok(c) if rtl::config_ok(&c) => {
            checked(chip.config, &c)?;
            Some(c)
        }
        Ok(_) => return Err(format!("{} is damaged", chip.config)),
        Err(why) => {
            println!("[bt] {} not used: {}", chip.config, why);
            None
        }
    };
    let r = sync_command(u, hci::RTL_READ_ROM_VERSION, &[])?;
    if r.len() < 2 || r[0] != 0 {
        return Err(String::from("Realtek ROM version not readable"));
    }
    let rom = r[1];
    let image = rtl::image(&fw, &e, chip, rom, config.as_deref()).map_err(|e| format!("{}: {}", chip.fw, e))?;
    let frags = rtl::fragments(&image);
    let t0 = now_ms();
    for (i, f) in frags.iter().enumerate() {
        let ret = sync_command(u, hci::RTL_DOWNLOAD, f).map_err(|e| format!("download fragment {} of {}: {}", i + 1, frags.len(), e))?;
        if ret.first() != Some(&0) {
            return Err(format!("download fragment {} of {} refused (status {:#04x})", i + 1, frags.len(), ret.first().copied().unwrap_or(0xff)));
        }
    }
    let v = sync_command(u, hci::READ_LOCAL_VERSION, &[])?;
    let after = if v.len() >= 9 { u16::from_le_bytes([v[7], v[8]]) } else { 0 };
    Ok(format!(
        "{} ({}) ROM version {}, fw version {:#010x}, {} bytes in {} fragments, {} ms; LMP subversion now {:#06x}",
        chip.fw,
        origin,
        rom,
        e.fw_version,
        image.len(),
        frags.len(),
        now_ms() - t0,
        after
    ))
}

// ---------------------------------------------------------------------------------------
// The service
// ---------------------------------------------------------------------------------------

struct St {
    host: host::Host,
    fake: Option<fake::Fake>,
    usb: Option<Usb>,
    seq: u32,
    epoch: u64,
    ignored: Vec<u32>,
    /// w27-f: the last reason a device was ignored, and the last reason a look found nothing
    /// (each logged once).
    ignored_why: String,
    look_note: String,
    failed: Vec<(u32, u8, u64)>,
    next_look: u64,
    last_error: String,
    /// Doorbell bits to ring.
    ring: u64,
    /// The adapter as the kernel last heard of it.
    told: (bool, bool, bool),
    /// This instance (its socket ids mean nothing to another): in `MSG_BT_OPEN` and
    /// `MSG_BT_PENDING` replies.
    nonce: u64,
}

impl St {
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

    /// w27-f: logs `why` a look found no controller, once per new reason (a look runs every
    /// second; the same reason again is only counted).
    fn why_not(&mut self, why: String) {
        if why != self.look_note {
            println!("[bt] {}", why);
            self.look_note = why;
        }
    }

    /// Looks for a Bluetooth controller nobody drives yet and sets it up.
    fn look(&mut self) {
        let r = match call(MSG_USBDEV_LIST, [0, (USBDEV_REGION / USBDEV_RECORD) as u64, 0, 0]) {
            Ok(r) => r,
            Err(e) => {
                // w27-f: (was silent)
                self.why_not(format!("cannot list the USB devices (error {}): looking again in a second", -e));
                return;
            }
        };
        let n = (r[0] as usize).min(USBDEV_REGION / USBDEV_RECORD);
        let now = sys::uptime_ticks();
        let mut cands = Vec::new();
        for i in 0..n {
            let rec = &usb_win()[i * USBDEV_RECORD..(i + 1) * USBDEV_RECORD];
            let h = u32::from_le_bytes([rec[0], rec[1], rec[2], rec[3]]);
            let (v, p) = (u16::from_le_bytes([rec[4], rec[5]]), u16::from_le_bytes([rec[6], rec[7]]));
            let flags = rec[15];
            let given_up = self.failed.iter().any(|&(x, k, at)| x == h && (k >= SETUP_TRIES || now < at));
            if h != 0 && flags & USBDEV_F_INTERNAL == 0 && !self.ignored.contains(&h) && !given_up {
                cands.push((h, v, p));
            }
        }
        for (h, v, p) in cands {
            if self.usb.is_some() {
                break;
            }
            // (its configurations: a device without an HCI interface is not looked at again)
            // w27-f: every reason a device is passed over is logged (the NUC's boot showed
            // nothing at all for the RTL8821CU)
            let n = match call(MSG_USBDEV_DESCRIPTOR, [h as u64, 2 << 8, 0, 0]) {
                Ok(n) => n,
                Err(e) => {
                    self.why_not(format!("{:04x}:{:04x}: configuration descriptor not readable (error {}): trying again in a second", v, p, -e));
                    continue;
                }
            };
            let desc = usb_win()[..(n[0] as usize).min(USBDEV_REGION)].to_vec(); // w30-u review 3: whole configurations
            let Some(f) = usb::find(&desc) else {
                let why = usb::why_not(&desc);
                println!("[bt] {:04x}:{:04x} (device {}) not used until it is plugged in again: {}", v, p, h, why);
                self.ignored_why = format!("{:04x}:{:04x}: {}", v, p, why);
                self.ignored.push(h);
                continue;
            };
            match self.setup(h, v, p, f) {
                Ok(u) => {
                    println!(
                        "[bt] {:04x}:{:04x}: Bluetooth controller (interface {}, events {:#x}, ACL in {:#x} out {:#x}); firmware: {}",
                        v, p, f.iface, f.ev_in, f.acl_in, f.acl_out, u.fw
                    );
                    self.failed.retain(|x| x.0 != h);
                    self.last_error.clear();
                    self.usb = Some(u);
                    self.host.attach(&format!("usb {:04x}:{:04x}", v, p));
                }
                Err((msg, permanent)) => {
                    let _ = call(MSG_USBDEV_RELEASE, [0, 0, 0, 0]);
                    let tries = if permanent { SETUP_TRIES } else { self.note_failure(h) };
                    if permanent {
                        self.ignored.push(h);
                    }
                    println!("[bt] {:04x}:{:04x}: set-up failed: {} (attempt {} of {})", v, p, msg, tries.min(SETUP_TRIES), SETUP_TRIES);
                    self.last_error = msg;
                }
            }
        }
    }

    fn setup(&mut self, h: u32, vid: u16, pid: u16, f: usb::Func) -> Result<Usb, (String, bool)> {
        match call(MSG_USBDEV_CLAIM, [h as u64, f.config_value as u64, f.iface as u64, 0]) {
            Ok(_) => {}
            Err(-16) => return Err((format!("interface {} is claimed by another driver", f.iface), false)),
            Err(e) => return Err((format!("cannot claim interface {} (error {})", f.iface, -e), false)),
        }
        // w27-f: events one packet per transfer (an event of a multiple of the packet size
        // ends no longer transfer: it waited for the next event), so more of them queued
        for (ep, size, depth) in [(f.ev_in, (f.ev_mps as u64).clamp(8, EV_SIZE), EV_DEPTH), (f.acl_in, ACL_SIZE, IN_DEPTH)] {
            call(MSG_USBDEV_IN_START, [h as u64, ep as u64, size | depth << 32, 0]).map_err(|e| (format!("cannot start the IN queue of {:#x} (error {})", ep, -e), false))?;
        }
        let mut u = Usb { h, vid, pid, f, fw: String::from("none needed"), ev: hci::Reassembly::new(false), acl: hci::Reassembly::new(true), in_errors: 0, out_failed: 0 };
        // Realtek's (vendor 0bda, and the OEM sticks with its chips answer manufacturer 93)
        let v = sync_command(&mut u, hci::READ_LOCAL_VERSION, &[]).map_err(|e| (e, false))?;
        let manufacturer = if v.len() >= 7 { u16::from_le_bytes([v[5], v[6]]) } else { 0 };
        if vid == 0x0bda || manufacturer == 93 {
            u.fw = realtek(&mut u).map_err(|e| (e, false))?;
        }
        Ok(u)
    }

    fn drop_usb(&mut self, why: &str) {
        if let Some(u) = self.usb.take() {
            println!("[bt] {:04x}:{:04x} gone: {}", u.vid, u.pid, why);
            let _ = call(MSG_USBDEV_RELEASE, [0, 0, 0, 0]);
            self.host.detach();
        }
    }

    /// Hot-plug events: the controller unplugged, usb-driver restarted.
    fn events(&mut self) {
        loop {
            let Ok(r) = call(MSG_USBDEV_EVENTS, [self.seq as u64, 0, 64, 0]) else { return };
            let (n, last, epoch) = (r[0] as usize, r[1] as u32, r[2]);
            if epoch != self.epoch {
                if self.epoch != 0 {
                    self.drop_usb("the USB driver restarted");
                }
                self.epoch = epoch;
                self.ignored.clear();
                self.failed.clear();
                self.seq = last;
                return;
            }
            let w = usb_win();
            let mut gone = Vec::new();
            for i in 0..n {
                let e = &w[i * USBDEV_EVENT_RECORD..(i + 1) * USBDEV_EVENT_RECORD];
                let kind = u32::from_le_bytes([e[4], e[5], e[6], e[7]]);
                let h = u32::from_le_bytes([e[8], e[9], e[10], e[11]]);
                if kind == USBDEV_EV_REMOVE {
                    gone.push(h);
                }
            }
            for h in gone {
                if self.usb.as_ref().is_some_and(|u| u.h == h) {
                    self.drop_usb("unplugged");
                }
                self.ignored.retain(|&x| x != h);
                self.failed.retain(|x| x.0 != h);
            }
            self.seq = last;
            if r[3] != 0 || n < 64 {
                return;
            }
        }
    }

    /// Moves packets between the host stack and the controller, then its timers.
    fn pump(&mut self) {
        let now = now_ms();
        if let Some(f) = self.fake.as_mut() {
            for _ in 0..64 {
                let mut busy = false;
                while let Some(p) = self.host.take_tx() {
                    f.send(now, &p);
                    busy = true;
                }
                for p in f.poll(now) {
                    self.host.rx(p[0], &p[1..]);
                    busy = true;
                }
                if !busy {
                    break;
                }
            }
            // w25-t: the fake keyboard's "user" types the passkey the host shows (in a real
            // pairing the person does)
            if let Some((addr, pk)) = self.host.le_passkey.take() {
                if addr == fake::DEVICES[fake::KEYBOARD].addr {
                    f.keyboard_passkey(pk);
                }
            }
            for l in core::mem::take(&mut f.log) {
                println!("[bt] {}", l);
            }
        } else if self.usb.is_some() {
            match poll_in() {
                Ok((recs, failed)) => {
                    let u = self.usb.as_mut().unwrap();
                    u.out_failed += failed;
                    let mut evs = Vec::new();
                    let mut acls = Vec::new();
                    for (ep, status, data) in recs {
                        if status != 0 {
                            u.in_errors += 1;
                            if ep == u.f.ev_in {
                                u.ev.reset();
                            } else {
                                u.acl.reset();
                            }
                            continue;
                        }
                        if ep == u.f.ev_in {
                            u.ev.push(&data, &mut evs);
                        } else if ep == u.f.acl_in {
                            u.acl.push(&data, &mut acls);
                        }
                    }
                    for e in evs {
                        self.host.rx(hci::PKT_EVENT, &e);
                    }
                    for a in acls {
                        self.host.rx(hci::PKT_ACL, &a);
                    }
                }
                Err(ENODEV) => {
                    self.drop_usb("gone");
                    return;
                }
                Err(_) => {}
            }
            let Some((h, out)) = self.usb.as_ref().map(|u| (u.h, u.f.acl_out)) else { return };
            for _ in 0..32 {
                let Some(p) = self.host.take_tx() else { break };
                let r = match p[0] {
                    hci::PKT_COMMAND => send_command(h, &p[1..]).map(|_| true),
                    hci::PKT_ACL => send_acl(h, out, &p[1..]),
                    _ => Ok(true),
                };
                match r {
                    Ok(true) => {}
                    // (a full OUT queue: the packet is lost; L2CAP's peers retry)
                    Ok(false) => println!("[bt] ACL packet dropped: the OUT queue is full"),
                    Err(ENODEV) => {
                        self.drop_usb("gone");
                        return;
                    }
                    Err(e) => println!("[bt] packet to the controller failed (error {})", -e),
                }
            }
        }
        self.host.tick(now);
        for l in core::mem::take(&mut self.host.log) {
            println!("[bt] {}", l);
        }
        if self.host.has_dirty() {
            self.ring |= BT_SIGNAL_SOCKETS;
        }
        self.host.rfkill_changed = false;
        // (the kernel takes the state from the doorbell's bits 8..15: bit 7 valid, bit 0
        // an adapter is there, 1 soft blocked, 2 powered)
        let now_state = (self.host.ready(), self.host.blocked, self.host.powered());
        if now_state != self.told {
            self.told = now_state;
            self.ring |= BT_SIGNAL_RFKILL | (0x80 | now_state.0 as u64 | (now_state.1 as u64) << 1 | (now_state.2 as u64) << 2) << 8;
        }
    }

    fn status_text(&self) -> String {
        let mut s = String::new();
        match (&self.usb, &self.fake) {
            (_, Some(f)) => s.push_str(&format!("transport: fake controller ({} commands, {} ACL packets)\n", f.commands, f.acl_in)),
            (Some(u), _) => s.push_str(&format!("transport: usb {:04x}:{:04x} interface {} (IN errors {}, OUT failures {})\nfirmware: {}\n", u.vid, u.pid, u.f.iface, u.in_errors, u.out_failed, u.fw)),
            _ => s.push_str("transport: none (no Bluetooth controller)\n"),
        }
        if !self.last_error.is_empty() {
            s.push_str(&format!("last error: {}\n", self.last_error));
        }
        // w27-f: why nothing was set up
        if !self.ignored_why.is_empty() {
            s.push_str(&format!("ignored: {}\n", self.ignored_why));
        }
        if self.usb.is_none() && !self.look_note.is_empty() {
            s.push_str(&format!("last look: {}\n", self.look_note));
        }
        for &(h, k, _) in &self.failed {
            s.push_str(&format!("device {}: {} failed set-up(s){}\n", h, k, if k >= SETUP_TRIES { " (given up until it is plugged in again)" } else { "" }));
        }
        s.push_str(&self.host.status_text());
        s
    }

    fn request(&mut self, m: &Message) -> Message {
        let a = m.args;
        let w = own_win();
        match m.label as u32 {
            MSG_BT_STATUS => {
                let t = self.status_text();
                let n = t.len().min(WINDOW_SIZE / 2);
                w[WINDOW_SIZE / 2..WINDOW_SIZE / 2 + n].copy_from_slice(&t.as_bytes()[..n]);
                reply([0, n as u64, self.host.ready() as u64, (WINDOW_SIZE / 2) as u64])
            }
            MSG_BT_OPEN => {
                let (dev, ch) = (a[1] as u16, (a[1] >> 16) as u16);
                match self.host.open(a[0], dev, ch, a[2] & BT_F_ADMIN != 0, a[2] & BT_F_RAW != 0) {
                    Ok(id) => reply([0, id as u64, self.nonce, self.host.poll(id) as u64]),
                    Err(e) => reply([err(e), 0, 0, 0]),
                }
            }
            MSG_BT_CLOSE => {
                self.host.close(a[0] as u32);
                reply([0, 0, 0, 0])
            }
            MSG_BT_SEND => {
                let id = a[0] as u32;
                let n = (a[1] as usize).min(WINDOW_SIZE / 2);
                let data = w[..n].to_vec();
                match self.host.send(id, &data) {
                    Ok(k) => reply([k as u64, 0, 0, self.host.poll(id) as u64]),
                    Err(e) => reply([err(e), 0, 0, self.host.poll(id) as u64]),
                }
            }
            MSG_BT_RECV => {
                let id = a[0] as u32;
                match self.host.recv(id, a[2] != 0) {
                    Ok(p) => {
                        let n = p.len().min(a[1] as usize).min(WINDOW_SIZE / 2);
                        w[..n].copy_from_slice(&p[..n]);
                        reply([n as u64, p.len() as u64, 0, self.host.poll(id) as u64])
                    }
                    Err(e) => reply([err(e), 0, 0, self.host.poll(id) as u64]),
                }
            }
            MSG_BT_PENDING => {
                let cap = (a[0] as usize).min(WINDOW_SIZE / 2 / 8);
                let v = self.host.take_dirty(cap);
                for (i, (id, bits)) in v.iter().enumerate() {
                    w[i * 8..i * 8 + 4].copy_from_slice(&id.to_le_bytes());
                    w[i * 8 + 4..i * 8 + 8].copy_from_slice(&bits.to_le_bytes());
                }
                reply([v.len() as u64, self.nonce, 0, 0])
            }
            MSG_BT_CTL => self.ctl(a[0] as u32, a[1], a[2]),
            MSG_BT_RFKILL => {
                if a[0] == 1 {
                    self.host.set_blocked(a[1] != 0);
                }
                let present = self.host.ready() || self.usb.is_some() || self.fake.is_some();
                let bits = present as u64 | (self.host.blocked as u64) << 1 | (self.host.powered() as u64) << 3;
                let mut addr = [0u8; 8];
                addr[..6].copy_from_slice(&self.host.info.addr);
                reply([0, bits, 0, u64::from_le_bytes(addr)])
            }
            _ => reply([ENOSYS as u64, 0, 0, 0]),
        }
    }

    fn ctl(&mut self, id: u32, op: u64, arg: u64) -> Message {
        let w = own_win();
        let ready = |h: &host::Host| h.poll(id) as u64;
        let r: Result<(u64, u64, u64), i32> = match op {
            BT_OP_DEVLIST => {
                let n = if self.host.ready() && arg >= 1 { 1usize } else { 0 };
                w[..4].copy_from_slice(&(n as u32).to_le_bytes());
                if n == 1 {
                    let di = self.host.dev_info().unwrap_or([0; 92]);
                    w[4..6].copy_from_slice(&0u16.to_le_bytes());
                    w[6..8].fill(0);
                    w[8..12].copy_from_slice(&di[16..20]);
                }
                Ok((n as u64, 4 + 8 * n as u64, 0))
            }
            BT_OP_DEVINFO => match self.host.dev_info() {
                Some(di) if arg == 0 => {
                    w[..92].copy_from_slice(&di);
                    Ok((0, 92, 0))
                }
                _ => Err(19),
            },
            BT_OP_DEVUP | BT_OP_DEVDOWN => {
                if arg != 0 {
                    Err(19)
                } else {
                    self.host.dev_power(op == BT_OP_DEVUP).map(|_| (0, 0, 0))
                }
            }
            // w25-t: RFCOMM sockets take `struct sockaddr_rc` (family, address, channel)
            BT_OP_L2_BIND if self.host.is_rc(id) => self.host.rc_bind(id, w[8]).map(|_| (0, 0, 0)),
            BT_OP_L2_LISTEN if self.host.is_rc(id) => self.host.rc_listen(id, arg as usize).map(|_| (0, 0, 0)),
            BT_OP_L2_CONNECT if self.host.is_rc(id) => {
                let mut addr = [0u8; 6];
                addr.copy_from_slice(&w[2..8]);
                self.host.rc_connect(id, addr, w[8]).map(|_| (0, 0, 0))
            }
            BT_OP_L2_ACCEPT if self.host.is_rc(id) => match self.host.rc_accept(id) {
                Ok(nid) => {
                    if let Some(r) = self.host.rc_info(nid) {
                        w[..10].copy_from_slice(&sockaddr_rc(&r.dst, r.channel));
                    }
                    Ok((nid as u64, 10, 0))
                }
                Err(e) => Err(e),
            },
            BT_OP_L2_NAME if self.host.is_rc(id) => match self.host.rc_info(id) {
                Some(r) => {
                    if arg == 0 {
                        w[..10].copy_from_slice(&sockaddr_rc(&self.host.info.addr, r.channel));
                        Ok((0, 10, 0))
                    } else if r.state == host::RcState::Connected {
                        w[..10].copy_from_slice(&sockaddr_rc(&r.dst, r.channel));
                        Ok((0, 10, 0))
                    } else {
                        Err(107)
                    }
                }
                None => Err(107),
            },
            BT_OP_L2_OPTS if self.host.is_rc(id) => {
                if arg == 1 {
                    self.host.l2_set_opts(id, 0, w[4], 0).map(|_| (0, 0, 0))
                } else {
                    match self.host.rc_info(id) {
                        Some(r) => {
                            w[0..2].copy_from_slice(&r.mtu.to_le_bytes());
                            w[2..4].copy_from_slice(&r.mtu.to_le_bytes());
                            w[4] = r.sec;
                            w[5] = 0;
                            Ok((0, 6, 0))
                        }
                        None => Err(9),
                    }
                }
            }
            BT_OP_L2_BIND => {
                let psm = u16::from_le_bytes([w[2], w[3]]);
                let cid = u16::from_le_bytes([w[10], w[11]]);
                self.host.l2_bind(id, psm, cid, w[12]).map(|_| (0, 0, 0))
            }
            BT_OP_L2_LISTEN => self.host.l2_listen(id, arg as usize).map(|_| (0, 0, 0)),
            BT_OP_L2_CONNECT => {
                let psm = u16::from_le_bytes([w[2], w[3]]);
                let cid = u16::from_le_bytes([w[10], w[11]]);
                let mut addr = [0u8; 6];
                addr.copy_from_slice(&w[4..10]);
                if psm == 0 && cid != 0 {
                    // w25-t: a fixed channel (ATT) to an LE device
                    self.host.l2_connect_fixed(id, addr, w[12], cid).map(|_| (0, 0, 0))
                } else {
                    self.host.l2_connect(id, addr, w[12], psm).map(|_| (0, 0, 0))
                }
            }
            BT_OP_L2_ACCEPT => match self.host.l2_accept(id) {
                Ok(nid) => {
                    let l = self.host.l2_info(nid);
                    if let Some(l) = l {
                        w[..14].copy_from_slice(&sockaddr_l2(l.psm, &l.dst, l.dcid, l.dst_type));
                    }
                    Ok((nid as u64, 14, 0))
                }
                Err(e) => Err(e),
            },
            BT_OP_L2_NAME => match self.host.l2_info(id) {
                Some(l) => {
                    let sa = if arg == 0 {
                        sockaddr_l2(l.psm, &self.host.info.addr, if l.fixed_cid != 0 { l.fixed_cid } else { l.scid }, l.src_type)
                    } else {
                        sockaddr_l2(l.psm, &l.dst, if l.fixed_cid != 0 { l.fixed_cid } else { l.dcid }, l.dst_type)
                    };
                    w[..14].copy_from_slice(&sa);
                    Ok((0, 14, 0))
                }
                None => Err(107),
            },
            BT_OP_ERROR => Ok((0, 0, self.host.take_error(id) as u64)),
            BT_OP_L2_OPTS => {
                if arg == 1 {
                    let imtu = u16::from_le_bytes([w[0], w[1]]);
                    self.host.l2_set_opts(id, imtu, w[4], w[5]).map(|_| (0, 0, 0))
                } else {
                    match self.host.l2_info(id) {
                        Some(l) => {
                            w[0..2].copy_from_slice(&l.imtu.to_le_bytes());
                            w[2..4].copy_from_slice(&l.omtu.to_le_bytes());
                            w[4] = l.sec;
                            w[5] = l.mode;
                            // w25-t: a connected socket's link: its level and key size now
                            // (BT_SECURITY reads them, as Linux)
                            let (level, size) = self.host.l2_link_security(id).unwrap_or((0, 0));
                            w[6] = level;
                            w[7] = size;
                            Ok((0, 8, 0))
                        }
                        None => Err(9),
                    }
                }
            }
            BT_OP_SHUTDOWN => {
                self.host.shutdown(id);
                Ok((0, 0, 0))
            }
            BT_OP_HCI_FILTER => {
                let f = if arg == 1 { host::Filter::from_bytes(&w[..16]) } else { None };
                if arg == 1 && f.is_none() {
                    Err(22)
                } else {
                    match self.host.filter(id, f) {
                        Ok(f) => {
                            w[..16].copy_from_slice(&f.to_bytes());
                            Ok((0, 16, 0))
                        }
                        Err(e) => Err(e),
                    }
                }
            }
            _ => Err(22),
        };
        match r {
            Ok((a0, a1, a2)) => reply([a0, a1, a2, ready(&self.host)]),
            Err(e) => reply([err(e), 0, 0, ready(&self.host)]),
        }
    }
}

/// w25-t: Linux's `struct sockaddr_rc` (10 bytes with its padding).
fn sockaddr_rc(addr: &hci::Bdaddr, channel: u8) -> [u8; 10] {
    let mut b = [0u8; 10];
    b[0..2].copy_from_slice(&31u16.to_le_bytes());
    b[2..8].copy_from_slice(addr);
    b[8] = channel;
    b
}

/// Linux's `struct sockaddr_l2` (14 bytes).
fn sockaddr_l2(psm: u16, addr: &hci::Bdaddr, cid: u16, ty: u8) -> [u8; 14] {
    let mut b = [0u8; 14];
    b[0..2].copy_from_slice(&31u16.to_le_bytes());
    b[2..4].copy_from_slice(&psm.to_le_bytes());
    b[4..10].copy_from_slice(addr);
    b[10..12].copy_from_slice(&cid.to_le_bytes());
    b[12] = ty;
    b
}

fn main(args: &[&str]) {
    let fake_mode = args.contains(&"fake");
    if args.contains(&"any-firmware") {
        ANY_FW.store(true, Ordering::Relaxed);
        println!("[bt] any-firmware: patch files with an unknown SHA-256 are sent too (test knob)");
    }
    if !fake_mode {
        match sys::svc_attach(ENDPOINT_USB_DEV) {
            Ok(w) => USB_WIN.store(w as *mut u8, Ordering::Relaxed),
            Err(e) => {
                println!("[bt] cannot map the USB device protocol's window: error {}", e);
                return;
            }
        }
    }
    let win = match sys::svc_register(ENDPOINT_BT) {
        Ok(w) => w as *mut u8,
        Err(e) => {
            println!("[bt] cannot register on endpoint {:#x}: error {}", ENDPOINT_BT, e);
            return;
        }
    };
    OWN_WIN.store(win, Ordering::Relaxed);
    let mut st = St {
        host: host::Host::new(),
        fake: None,
        usb: None,
        seq: 0,
        epoch: 0,
        ignored: Vec::new(),
        ignored_why: String::new(),
        look_note: String::new(),
        failed: Vec::new(),
        next_look: 0,
        last_error: String::new(),
        ring: 0,
        told: (false, false, false),
        nonce: sys::uptime_ticks() << 8 | 1,
    };
    if fake_mode {
        let mut f = fake::Fake::new();
        f.adopt_keys = true; // (w25-t)
        st.fake = Some(f);
        st.host.attach("fake");
        println!("[bt] serving endpoint {:#x}: Bluetooth service with its FAKE controller (test mode: 4 devices in range)", ENDPOINT_BT);
    } else {
        // Claims of an earlier instance go first
        let _ = call(MSG_USBDEV_RELEASE, [0, 0, 0, 0]);
        st.events();
        println!("[bt] serving endpoint {:#x}: Bluetooth service (USB HCI controllers, Realtek firmware, BR/EDR + LE host stack)", ENDPOINT_BT);
    }
    loop {
        let active = st.fake.is_some() || st.usb.is_some();
        let timeout = if active { 1 } else { 50 };
        match sys::svc_recv_notify(ENDPOINT_BT, timeout) {
            Ok((0, _)) => {}
            Ok((id, m)) if sys::is_power(&m) => {
                let r = sys::power_reply(&m, "bt").unwrap_or(m);
                // w26-p: no USB transfers while the machine sleeps
                let _ = sys::svc_reply(ENDPOINT_BT, id, &r);
                if r.args[0] == 0 && m.label as u32 == hydra_rt::protocol::MSG_POWER_SUSPEND {
                    // w28-f: requests meanwhile are answered (EAGAIN), not left to time out
                    sys::power_wait_serving(ENDPOINT_BT, hydra_rt::protocol::MSG_BT_REPLY, "bt");
                }
            }
            Ok((id, m)) => {
                let r = match m.label as u32 {
                    MSG_SUPERVISOR_PING => Message::new(MSG_SUPERVISOR_PONG as u64, [m.args[0], 1, 0, 0]),
                    _ => st.request(&m),
                };
                let _ = sys::svc_reply(ENDPOINT_BT, id, &r);
            }
            Err(_) => sys::sleep_ms(10),
        }
        if st.fake.is_none() && st.usb.is_none() {
            let now = sys::uptime_ticks();
            if now >= st.next_look {
                st.next_look = now + LOOK_TICKS;
                st.events();
                st.look();
            }
        } else if st.usb.is_some() && sys::uptime_ticks() >= st.next_look {
            st.next_look = sys::uptime_ticks() + LOOK_TICKS;
            st.events();
        }
        st.pump();
        let bits = core::mem::take(&mut st.ring);
        if bits != 0 {
            sys::svc_signal(ENDPOINT_BT, bits);
        }
    }
}
// w24-t end
