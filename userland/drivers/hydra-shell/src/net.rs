//! The network commands: `ifconfig`, `dhcp`, `dns`, `ping`, `wget`.
//!
//! The ONE module of hydra-shell that talks to the network. Today it calls the admin
//! interface's temporary network group (`ADMIN_NET`, op group 0x6_), which runs the kernel's
//! network stack. Wave 2 moves the protocols into the ring-3 net-server (group 2): then
//! [`request`] (the only function that reaches the network) sends the same commands to
//! net-server instead, and nothing else in hydra-shell changes.

use alloc::vec::Vec;

use crate::proto::*;
use crate::sys::*;
use crate::{report, Shell};

/// Runs network command `code` with its arguments (they print their own output).
fn request(code: u64, args: &[&str]) {
    let input: Vec<u8> = nul_join(args);
    if let Err(e) = admin(ADMIN_NET, [code, 0, 0, 0], &input) {
        report(&e, "network");
    }
}

pub fn ifconfig(_sh: &mut Shell, args: &[&str]) {
    request(NET_IFCONFIG, args)
}

pub fn dhcp(_sh: &mut Shell, args: &[&str]) {
    request(NET_DHCP, args)
}

pub fn dns(_sh: &mut Shell, args: &[&str]) {
    request(NET_DNS, args)
}

pub fn ping(_sh: &mut Shell, args: &[&str]) {
    request(NET_PING, args)
}

pub fn wget(sh: &mut Shell, args: &[&str]) {
    // The destination is a pool path: relative to the working directory, as for cp
    let mut a: Vec<alloc::string::String> = args.iter().map(|s| alloc::string::String::from(*s)).collect();
    if a.len() >= 4 {
        a[3] = crate::normalize_path(&sh.cwd, &a[3]);
    }
    let refs: Vec<&str> = a.iter().map(|s| s.as_str()).collect();
    request(NET_WGET, &refs)
}

// w20-w begin
/// `wifi [status|scan]`: the Wi-Fi adapter (RTL8821CU, receive only in W1).
pub fn wifi(sh: &mut Shell, args: &[&str]) {
    let op = match args.first().copied() {
        None | Some("status") => WIFI_OP_STATUS,
        Some("scan") => WIFI_OP_SCAN,
        // w21-w: joining and leaving an open network
        Some("connect") if args.len() >= 2 => return wifi_connect(sh, &args[1..]),
        Some("disconnect") => return wifi_disconnect(sh),
        _ => return crate::usage(WIFI_USAGE),
    };
    if op == WIFI_OP_STATUS {
        match admin(ADMIN_NET, [NET_WIFI, WIFI_OP_STATUS, 0, 0], &[]) {
            Ok(out) => print_text(out.get(1..).unwrap_or(&[])),
            Err(e) => {
                report(&e, "wifi");
                sh.status = 1;
            }
        }
        return;
    }
    let ms = match admin(ADMIN_NET, [NET_WIFI, WIFI_OP_SCAN, 0, 0], &[]) {
        Ok(out) if out.len() >= 9 => u64::from_le_bytes([out[1], out[2], out[3], out[4], out[5], out[6], out[7], out[8]]),
        Ok(_) => 0,
        Err(e) => {
            report(&e, "wifi");
            sh.status = 1;
            return;
        }
    };
    hydra_rt::println!("Scanning (listening on each channel, about {} s; Ctrl+C stops waiting)...", (ms + 999) / 1000);
    // Waits for keys meanwhile, so that Ctrl+C stops the wait (the scan goes on)
    for _ in 0..(ms / 100 + 100) {
        let k = read_key(250, u64::MAX);
        if k.kind == KEY_CHAR && (k.code == 3 || k.code == 28) {
            hydra_rt::println!("^C");
            sh.status = 130;
            return;
        }
        match admin(ADMIN_NET, [NET_WIFI, WIFI_OP_RESULTS, 0, 0], &[]) {
            Ok(out) if out.first() == Some(&0) => {
                print_text(&out[1..]);
                return;
            }
            Ok(_) => {}
            Err(e) => {
                report(&e, "wifi");
                sh.status = 1;
                return;
            }
        }
    }
    hydra_rt::println!("wifi: the scan did not finish");
    sh.status = 1;
}

// w21-w begin
const WIFI_USAGE: &str = "wifi [status|scan|connect SSID|connect \"SSID\"|disconnect] (a WPA2 network: connect asks for the passphrase)";
/// The driver's states (`MSG_WIFI_STATUS`), as the status answer's first byte.
const STATE_READY: u8 = 2;
const STATE_FAILED: u8 = 3;
const STATE_CONNECTING: u8 = 4;
const STATE_CONNECTED: u8 = 5;
/// w22-f: the network needs a passphrase.
const STATE_NEED_KEY: u8 = 6;
/// w22-f: passphrases asked for per `wifi connect`.
const PASSPHRASE_TRIES: u32 = 3;

/// `wifi connect SSID`: joins an open network and waits until the driver is associated or
/// gives up. w22-f: a WPA2-PSK network: the driver says it needs a passphrase, which is
/// asked for here without echo (an empty line gives up), sent once to the driver (which
/// keeps only its PMK) and wiped from this program's memory. A quoted SSID (`wifi connect "My  Net "`, the shell's POSIX quoting) is taken
/// byte for byte; unquoted words are joined by single spaces (review 1 L4: the shell has
/// split them already, repeated spaces are gone, so the command says so).
fn wifi_connect(sh: &mut Shell, words: &[&str]) {
    let ssid = words.join(" ");
    if words.len() > 1 {
        hydra_rt::println!("(SSID taken as \"{}\"; quote it to keep spaces exactly: wifi connect \"...\")", ssid);
    }
    if ssid.is_empty() || ssid.len() > WIFI_SSID_MAX {
        hydra_rt::println!("wifi: bad SSID: 1 to {} bytes", WIFI_SSID_MAX);
        sh.status = 1;
        return;
    }
    let ms = match admin(ADMIN_NET, [NET_WIFI, WIFI_OP_CONNECT, 0, 0], ssid.as_bytes()) {
        Ok(out) if out.len() >= 9 => u64::from_le_bytes([out[1], out[2], out[3], out[4], out[5], out[6], out[7], out[8]]),
        Ok(_) => 0,
        Err(e) => {
            report(&e, "wifi");
            sh.status = 1;
            return;
        }
    };
    if ms > 0 {
        hydra_rt::println!("Joining {} (a scan first, about {} s; Ctrl+C stops waiting)...", ssid, (ms + 999) / 1000);
    } else {
        hydra_rt::println!("Joining {} (Ctrl+C stops waiting)...", ssid);
    }
    // about 25 s plus the scan, a status request every 250 ms
    let mut rounds = (ms + 25_000) / 250;
    let mut seen_connecting = false;
    let mut prompts = 0u32;
    let mut i = 0u64;
    while i < rounds {
        i += 1;
        let k = read_key(250, u64::MAX);
        if k.kind == KEY_CHAR && (k.code == 3 || k.code == 28) {
            hydra_rt::println!("^C (the driver goes on joining: `wifi status`, `wifi disconnect`)");
            sh.status = 130;
            return;
        }
        let out = match admin(ADMIN_NET, [NET_WIFI, WIFI_OP_STATUS, 0, 0], &[]) {
            Ok(out) => out,
            Err(e) => {
                report(&e, "wifi");
                sh.status = 1;
                return;
            }
        };
        let state = out.first().copied().unwrap_or(0);
        let text = out.get(1..).unwrap_or(&[]);
        match state {
            STATE_CONNECTED => {
                hydra_rt::println!("Connected to {}", ssid);
                if let Some(l) = line_starting(text, "link:") {
                    hydra_rt::println!("{}", l);
                }
                if let Some(l) = line_starting(text, "security:") {
                    hydra_rt::println!("{}", l);
                }
                // w24-w: WPA3 / PMF (management frame protection)
                for k in ["pmf:", "sae:"] {
                    if let Some(l) = line_starting(text, k) {
                        hydra_rt::println!("{}", l);
                    }
                }
                return;
            }
            // w22-f: a WPA2 network without (or with a refused) passphrase
            STATE_NEED_KEY => {
                if prompts > 0 {
                    if let Some(l) = line_starting(text, "last error:") {
                        hydra_rt::println!("wifi: {}", l.trim_start_matches("last error:").trim());
                    }
                }
                if prompts >= PASSPHRASE_TRIES {
                    hydra_rt::println!("wifi: not connected (no passphrase accepted)");
                    sh.status = 1;
                    return;
                }
                prompts += 1;
                match ask_passphrase(&ssid) {
                    Some(extra) => {
                        hydra_rt::println!("Joining {} with the passphrase (Ctrl+C stops waiting)...", ssid);
                        rounds = (extra + 25_000) / 250;
                        i = 0;
                        seen_connecting = false;
                    }
                    None => {
                        sh.status = 1;
                        return;
                    }
                }
            }
            STATE_CONNECTING => seen_connecting = true,
            // back to ready after trying (or never started within 2 s), or failed
            STATE_READY | STATE_FAILED if seen_connecting || i >= 8 || state == STATE_FAILED => {
                match line_starting(text, "last error:") {
                    Some(l) => hydra_rt::println!("wifi: not connected: {}", l.trim_start_matches("last error:").trim()),
                    None => hydra_rt::println!("wifi: not connected (`wifi status` tells more)"),
                }
                sh.status = 1;
                return;
            }
            _ => {}
        }
    }
    hydra_rt::println!("wifi: still not connected (the driver goes on trying: `wifi status`)");
    sh.status = 1;
}

/// w22-f: asks for `ssid`'s passphrase (no echo) and hands it to the driver: `Some(the
/// scan's milliseconds)`, `None` if the user gave up or the driver refused it.
fn ask_passphrase(ssid: &str) -> Option<u64> {
    loop {
        let mut p = crate::editor::read_input(&alloc::format!("Passphrase for {} (not shown; an empty line gives up): ", ssid), true);
        if p.is_empty() {
            hydra_rt::println!("wifi: no passphrase given");
            return None;
        }
        let hex64 = p.len() == 64 && p.bytes().all(|c| c.is_ascii_hexdigit());
        if !hex64 && (!(8..=63).contains(&p.len()) || !p.bytes().all(|c| (32..=126).contains(&c))) {
            unsafe { p.as_bytes_mut().fill(0) };
            hydra_rt::println!("wifi: a WPA2 passphrase has 8 to 63 characters (or is 64 hex digits)");
            continue;
        }
        let mut input = Vec::with_capacity(ssid.len() + p.len());
        input.extend_from_slice(ssid.as_bytes());
        input.extend_from_slice(p.as_bytes());
        let r = admin(ADMIN_NET, [NET_WIFI, WIFI_OP_CONNECT, ssid.len() as u64, 0], &input);
        // the passphrase does not linger in this program's memory
        for b in input.iter_mut() {
            unsafe { core::ptr::write_volatile(b, 0) };
        }
        unsafe {
            for b in p.as_bytes_mut() {
                core::ptr::write_volatile(b, 0);
            }
        }
        return match r {
            Ok(out) if out.len() >= 9 => Some(u64::from_le_bytes([out[1], out[2], out[3], out[4], out[5], out[6], out[7], out[8]])),
            Ok(_) => Some(0),
            Err(e) => {
                report(&e, "wifi");
                None
            }
        };
    }
}

/// `wifi disconnect`: leaves the network.
fn wifi_disconnect(sh: &mut Shell) {
    match admin(ADMIN_NET, [NET_WIFI, WIFI_OP_DISCONNECT, 0, 0], &[]) {
        Ok(_) => hydra_rt::println!("Disconnected"),
        Err(e) => {
            report(&e, "wifi");
            sh.status = 1;
        }
    }
}

/// The first line of `text` that starts with `prefix`.
fn line_starting(text: &[u8], prefix: &str) -> Option<alloc::string::String> {
    let t = alloc::string::String::from_utf8_lossy(text);
    t.lines().find(|l| l.starts_with(prefix)).map(alloc::string::String::from)
}
// w21-w end

fn print_text(t: &[u8]) {
    hydra_rt::print!("{}", alloc::string::String::from_utf8_lossy(t));
}
// w20-w end
