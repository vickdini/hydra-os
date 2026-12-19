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
        _ => return crate::usage("wifi [status|scan]"),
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

fn print_text(t: &[u8]) {
    hydra_rt::print!("{}", alloc::string::String::from_utf8_lossy(t));
}
// w20-w end
