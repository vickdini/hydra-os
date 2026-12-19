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
const WIFI_USAGE: &str = "wifi [status|scan|connect SSID|connect \"SSID\"|disconnect]";
/// The driver's states (`MSG_WIFI_STATUS`), as the status answer's first byte.
const STATE_READY: u8 = 2;
const STATE_FAILED: u8 = 3;
const STATE_CONNECTING: u8 = 4;
const STATE_CONNECTED: u8 = 5;

/// `wifi connect SSID`: joins an open network and waits until the driver is associated or
/// gives up. A quoted SSID (`wifi connect "My  Net "`, the shell's POSIX quoting) is taken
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
    let rounds = (ms + 25_000) / 250;
    let mut seen_connecting = false;
    for i in 0..rounds {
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
                return;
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
