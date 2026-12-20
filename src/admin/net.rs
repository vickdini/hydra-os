//! # Admin operations for the network commands (op group `0x6_`), TEMPORARY
//!
//! `ifconfig`, `dhcp`, `dns`, `ping` and `wget` of the console, moved from the kernel
//! shell: report operations that print on the caller's standard output.
//!
//! The network itself is the ring-3 `net-server`'s. These operations use the kernel's
//! client of it ([`crate::net`]: the interface's state, DHCP renewal, DNS, ping and HTTP GET
//! on its sockets). Later `hydra-shell`'s network module
//! (`userland/drivers/hydra-shell/src/net.rs`, the only place that uses this group) can talk
//! to net-server directly, and this file goes away.

use alloc::vec;
use uefi::proto::console::text::Color;

use super::proto::*;
use super::{Failure, Failure::*};
use crate::console::set_color;
use crate::println;
use crate::fs::client::ZfsClient;
use crate::net;

/// `ADMIN_NET` (report).
///
/// # Arguments
/// * `code` - `NET_*`.
/// * `args` - The command's arguments.
pub fn run(code: u64, args: &[&str]) -> Result<(), Failure> {
    match code {
        NET_IFCONFIG => ifconfig(args),
        NET_DHCP => dhcp(args),
        NET_DNS => dns(args),
        NET_PING => ping(args),
        NET_WGET => wget(args),
        _ => return Err(Errno(EINVAL)),
    }
    Ok(())
}

/// Helper function to parse a dotted-quad IPv4 string (`"10.0.2.2"`) into `[u8; 4]`.
///
/// # Arguments
/// * `s` - Dotted-quad IPv4 string slice.
///
/// # Returns
///
/// `Some([a, b, c, d])` on successful parse, or `None` if invalid format.
fn parse_ipv4(s: &str) -> Option<[u8; 4]> {
    let mut parts = [0u8; 4];
    let mut part_idx = 0;
    let mut current_val: u16 = 0;
    let mut has_digits = false;

    for &b in s.as_bytes() {
        if b == b'.' {
            if !has_digits || part_idx >= 3 || current_val > 255 {
                return None;
            }
            parts[part_idx] = current_val as u8;
            part_idx += 1;
            current_val = 0;
            has_digits = false;
        } else if b.is_ascii_digit() {
            current_val = current_val * 10 + ((b - b'0') as u16);
            if current_val > 255 {
                return None;
            }
            has_digits = true;
        } else {
            return None;
        }
    }

    if !has_digits || part_idx != 3 || current_val > 255 {
        return None;
    }
    parts[3] = current_val as u8;

    Some(parts)
}
/// `ifconfig` (moved from the kernel shell).
fn ifconfig(_args: &[&str]) {
        set_color(Color::LightCyan, Color::Black);
        println!("=== Hydra OS Network Interfaces ===");

        let mut iface = net::iface();
        if !iface.present {
            set_color(Color::Yellow, Color::Black);
            if !iface.running {
                println!("\nThe network server (net_server) is not running.");
            } else {
                println!("\nNo Ethernet network interface controller detected on PCI bus.");
                println!("Tip: Enable Intel PRO/1000 MT (82540EM) in VirtualBox or -device e1000 in QEMU.");
            }
            set_color(Color::White, Color::Black);
            return;
        }

        if iface.ip == [0, 0, 0, 0] && iface.link {
            set_color(Color::Yellow, Color::Black);
            println!("\n[*] Requesting dynamic DHCP lease for eth0...");
            if let Ok(i) = net::dhcp_renew() {
                iface = i;
            }
        }

        let mac = iface.mac;
        let ip = iface.ip;
        let mask = iface.mask;
        let gw = iface.gateway;
        let dns = iface.dns;
        let [rx_pkts, rx_bytes, tx_pkts, tx_bytes] = iface.eth;
        let [calls, frames] = iface.rx_calls;
        println!("  - Driver RX:         {} requests, {} frames (net-server)", calls, frames);

        set_color(Color::LightGreen, Color::Black);
        println!("\nInterface: eth0 (Intel 82540EM Gigabit Ethernet)");
        set_color(Color::White, Color::Black);
        println!(
            "  - Hardware MAC:      {:02X}:{:02X}:{:02X}:{:02X}:{:02X}:{:02X}",
            mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]
        );
        println!(
            "  - Carrier Link:      {}",
            if iface.link { "UP (1000 Mbps Full-Duplex)" } else { "DOWN (No carrier detected)" }
        );
        println!(
            "  - IPv4 Address:      {}.{}.{}.{}",
            ip[0], ip[1], ip[2], ip[3]
        );
        println!(
            "  - Subnet Mask:       {}.{}.{}.{}",
            mask[0], mask[1], mask[2], mask[3]
        );
        println!(
            "  - Default Gateway:   {}.{}.{}.{}",
            gw[0], gw[1], gw[2], gw[3]
        );
        println!(
            "  - DNS Server:        {}.{}.{}.{}",
            dns[0], dns[1], dns[2], dns[3]
        );
        println!("  - Telemetry RX:      {} packets ({} bytes)", rx_pkts, rx_bytes);
        println!("  - Telemetry TX:      {} packets ({} bytes)", tx_pkts, tx_bytes);
        set_color(Color::White, Color::Black);
    }

/// `dhcp` (moved from the kernel shell).
fn dhcp(_args: &[&str]) {
        set_color(Color::Yellow, Color::Black);
        println!("[*] Broadcasting DHCP Discover query across eth0...");

        match net::dhcp_renew() {
            Ok(lease) => {
                set_color(Color::LightGreen, Color::Black);
                println!("[+] DHCP Lease Successfully Acquired!");
                println!("    - Assigned IP:     {}.{}.{}.{}", lease.ip[0], lease.ip[1], lease.ip[2], lease.ip[3]);
                println!("    - Subnet Mask:     {}.{}.{}.{}", lease.mask[0], lease.mask[1], lease.mask[2], lease.mask[3]);
                println!("    - Default Gateway: {}.{}.{}.{}", lease.gateway[0], lease.gateway[1], lease.gateway[2], lease.gateway[3]);
                println!("    - DNS Server:      {}.{}.{}.{}", lease.dns[0], lease.dns[1], lease.dns[2], lease.dns[3]);
                println!("    - DHCP Server:     {}.{}.{}.{}", lease.dhcp_server[0], lease.dhcp_server[1], lease.dhcp_server[2], lease.dhcp_server[3]);
            }
            Err(e) => {
                set_color(Color::LightRed, Color::Black);
                println!("[!] DHCP configuration failed: {}", e);
            }
        }
        set_color(Color::White, Color::Black);
    }

/// `ping` (moved from the kernel shell).
fn ping(args: &[&str]) {
        if args.is_empty() {
            set_color(Color::LightRed, Color::Black);
            println!("Usage: ping <ip_or_url> (e.g. ping 10.0.2.2 or ping google.com)");
            return;
        }

        let target_str = args[0];
        let clean_target = net::clean_host(target_str);

        let iface = net::iface();
        if iface.ip == [0, 0, 0, 0] && iface.link {
            set_color(Color::Yellow, Color::Black);
            println!("[*] Interface has no IP address. Automatically acquiring DHCP lease...");
            let _ = net::dhcp_renew();
        }

        let target_ip = match parse_ipv4(clean_target) {
            Some(ip) => ip,
            None => {
                set_color(Color::Yellow, Color::Black);
                println!("[*] Resolving domain '{}' via DNS...", clean_target);
                match net::resolve(clean_target) {
                    Ok(ip) => {
                        set_color(Color::LightGreen, Color::Black);
                        println!(
                            "[+] Resolved '{}' -> {}.{}.{}.{}",
                            clean_target, ip[0], ip[1], ip[2], ip[3]
                        );
                        ip
                    }
                    Err(e) => {
                        set_color(Color::LightRed, Color::Black);
                        println!("[!] DNS resolution failed for '{}': {}", clean_target, e);
                        return;
                    }
                }
            }
        };

        set_color(Color::LightCyan, Color::Black);
        println!("PING {}.{}.{}.{} ({}) with 32 bytes of diagnostic data:",
            target_ip[0], target_ip[1], target_ip[2], target_ip[3], clean_target);

        let mut received = 0;
        let mut min_rtt = u64::MAX;
        let mut max_rtt = 0;
        let mut sum_rtt = 0;

        for seq in 1..=4 {
            match net::ping(target_ip, seq) {
                Ok(rtt_ms) => {
                    received += 1;
                    min_rtt = min_rtt.min(rtt_ms);
                    max_rtt = max_rtt.max(rtt_ms);
                    sum_rtt += rtt_ms;
                    set_color(Color::White, Color::Black);
                    println!("Reply from {}.{}.{}.{}: bytes=32 seq={} time={}ms TTL=64",
                        target_ip[0], target_ip[1], target_ip[2], target_ip[3], seq, rtt_ms);
                }
                Err(e) => {
                    set_color(Color::LightRed, Color::Black);
                    println!("Request timed out (seq={}): {}", seq, e);
                }
            }

            // Small delay between pings
            crate::task::sleep_ms(200);
        }

        set_color(Color::Yellow, Color::Black);
        println!("\n--- {} ({}.{}.{}.{}) ping statistics ---",
            clean_target, target_ip[0], target_ip[1], target_ip[2], target_ip[3]);
        println!("4 packets transmitted, {} received, {}% packet loss", received, ((4 - received) * 100) / 4);
        if received > 0 {
            println!("rtt min/avg/max = {}/{}/{} ms", min_rtt, sum_rtt / received, max_rtt);
        }
        set_color(Color::White, Color::Black);
    }

/// `dns` (moved from the kernel shell).
fn dns(args: &[&str]) {
        if args.is_empty() {
            set_color(Color::LightRed, Color::Black);
            println!("Usage: dns <domain_or_url> (e.g. 'dns google.com')");
            return;
        }

        let clean = net::clean_host(args[0]);
        let dns_server = net::iface().dns;
        set_color(Color::Yellow, Color::Black);
        println!(
            "[*] Querying DNS server {}.{}.{}.{} for '{}'...",
            dns_server[0], dns_server[1], dns_server[2], dns_server[3], clean
        );

        match net::resolve(clean) {
            Ok(ip) => {
                set_color(Color::LightGreen, Color::Black);
                println!("Domain:  {}", clean);
                println!("Address: {}.{}.{}.{}", ip[0], ip[1], ip[2], ip[3]);
            }
            Err(e) => {
                set_color(Color::LightRed, Color::Black);
                println!("[!] DNS resolution error: {}", e);
            }
        }
        set_color(Color::White, Color::Black);
    }

/// `wget` (moved from the kernel shell).
fn wget(args: &[&str]) {
        if args.len() < 4 {
            set_color(Color::LightRed, Color::Black);
            println!("Usage: wget <server_ip_or_url> <port> <remote_path> <dest_zfs_path>");
            println!("Example: wget 10.0.2.2 80 /pkg/app.elf /bin/app.elf");
            return;
        }

        let clean_server = net::clean_host(args[0]);
        let ip = match parse_ipv4(clean_server) {
            Some(parsed) => parsed,
            None => {
                set_color(Color::Yellow, Color::Black);
                println!("[*] Resolving '{}' via DNS...", clean_server);
                match net::resolve(clean_server) {
                    Ok(resolved) => {
                        set_color(Color::LightGreen, Color::Black);
                        println!("[+] Resolved '{}' -> {}.{}.{}.{}", clean_server, resolved[0], resolved[1], resolved[2], resolved[3]);
                        resolved
                    }
                    Err(e) => {
                        set_color(Color::LightRed, Color::Black);
                        println!("[!] DNS resolution failed for '{}': {}", clean_server, e);
                        return;
                    }
                }
            }
        };

        let port: u16 = match args[1].parse() {
            Ok(p) => p,
            Err(_) => {
                set_color(Color::LightRed, Color::Black);
                println!("[!] Invalid port number: '{}'", args[1]);
                return;
            }
        };

        let remote_path = args[2];
        let dest_path = args[3];

        set_color(Color::Yellow, Color::Black);
        println!("[*] Connecting to http://{}.{}.{}.{}:{}{} ...", ip[0], ip[1], ip[2], ip[3], port, remote_path);

        let mut download_buf = vec![0u8; 128 * 1024]; // 128 KiB download buffer

        match net::http_get(ip, port, remote_path, &mut download_buf) {
            Ok(bytes_len) => {
                set_color(Color::LightGreen, Color::Black);
                println!("[+] Successfully downloaded {} bytes!", bytes_len);
                println!("[*] Writing payload directly to persistent OpenZFS path '{}'...", dest_path);

                match ZfsClient::write_file_by_path(dest_path, &download_buf[..bytes_len]) {
                    Ok(txg) => {
                        println!("[+] Written to ZFS! Committed in TXG #{}. Checksum verified via Fletcher-4.", txg);
                    }
                    Err(e) => {
                        set_color(Color::LightRed, Color::Black);
                        println!("[!] Failed to commit to ZFS: {}", e);
                    }
                }
            }
            Err(e) => {
                set_color(Color::LightRed, Color::Black);
                println!("[!] HTTP transfer failed: {}", e);
            }
        }
        set_color(Color::White, Color::Black);
    }

// w20-w begin
/// `ADMIN_NET` `NET_WIFI`: one request to the Wi-Fi driver (`MSG_WIFI_*`), its text
/// answer after a state byte (see [`NET_WIFI`]).
pub fn wifi(op: u64, input: &[u8], ssid_len: usize) -> Result<alloc::vec::Vec<u8>, Failure> {
    use crate::ipc::protocol::{ENDPOINT_WIFI, MSG_WIFI_CONNECT, MSG_WIFI_DISCONNECT, MSG_WIFI_REPLY, MSG_WIFI_RESULTS, MSG_WIFI_SCAN, MSG_WIFI_STATUS};
    use crate::ipc::service;
    const ENODEV: i64 = 19;
    let label = match op {
        WIFI_OP_STATUS => MSG_WIFI_STATUS,
        WIFI_OP_SCAN => MSG_WIFI_SCAN,
        WIFI_OP_RESULTS => MSG_WIFI_RESULTS,
        WIFI_OP_CONNECT => MSG_WIFI_CONNECT,       // w21-w
        WIFI_OP_DISCONNECT => MSG_WIFI_DISCONNECT, // w21-w
        _ => return Err(Errno(EINVAL)),
    };
    // w21-w: the SSID to join (1 to 32 bytes); w22-f: `ssid_len` > 0: a passphrase follows it
    let (ssid, pass) = if op == WIFI_OP_CONNECT && ssid_len > 0 && ssid_len < input.len() { input.split_at(ssid_len) } else { (input, &[][..]) };
    if op == WIFI_OP_CONNECT && !ssid_ok(ssid) {
        return Err(Message(EINVAL, "bad SSID: 1 to 32 bytes"));
    }
    if op == WIFI_OP_CONNECT && !pass.is_empty() && !(8..=64).contains(&pass.len()) {
        return Err(Message(EINVAL, "bad passphrase: 8 to 63 characters (or 64 hex digits)"));
    }
    if !service::is_online(ENDPOINT_WIFI) {
        return Err(Message(ENODEV, "no Wi-Fi adapter: the Wi-Fi driver starts when an RTL8821CU adapter is plugged in"));
    }
    let _w = service::hold_window(ENDPOINT_WIFI);
    // w21-w: the SSID goes in the driver's window
    let mut args = [0u64; 4];
    if op == WIFI_OP_CONNECT {
        let w = service::window(ENDPOINT_WIFI).ok_or(Message(EIO, "the Wi-Fi driver has no window"))?;
        w[..ssid.len()].copy_from_slice(ssid);
        w[ssid.len()..ssid.len() + pass.len()].copy_from_slice(pass); // w22-f (the driver wipes it)
        args[0] = ssid.len() as u64;
        args[1] = pass.len() as u64;
    }
    let r = service::call(ENDPOINT_WIFI, crate::ipc::Message::with_args(label, args), 300);
    // w22-f (review 1 L6): the passphrase does not stay in the window, whatever the answer
    // (the driver wipes it too when it reads it)
    if op == WIFI_OP_CONNECT && !pass.is_empty() {
        if let Some(w) = service::window(ENDPOINT_WIFI) {
            for b in w[ssid.len()..ssid.len() + pass.len()].iter_mut() {
                unsafe { core::ptr::write_volatile(b, 0) };
            }
        }
    }
    let r = r.map_err(|_| Message(EIO, "the Wi-Fi driver did not answer"))?;
    if r.label != MSG_WIFI_REPLY {
        return Err(Message(EIO, "the Wi-Fi driver answered something else"));
    }
    let status = r.args[0] as i64;
    match status {
        -19 => return Err(Message(ENODEV, "no Wi-Fi adapter is ready (plugged in? `wifi status` tells)")),
        -11 => return Err(Message(11, "the Wi-Fi adapter is being set up: try again in a few seconds")),
        -22 if op == WIFI_OP_CONNECT => return Err(Message(EINVAL, "bad SSID: 1 to 32 bytes")), // w21-w
        -129 if op == WIFI_OP_CONNECT => return Err(Message(EINVAL, "bad passphrase: 8 to 63 characters 32..126 (or 64 hex digits)")), // w22-f
        s if s < 0 => return Err(Text(-s, alloc::format!("the Wi-Fi driver refused (error {})", -s))),
        _ => {}
    }
    let mut out = alloc::vec::Vec::new();
    if op == WIFI_OP_SCAN || op == WIFI_OP_CONNECT || op == WIFI_OP_DISCONNECT {
        out.push(0);
        out.extend_from_slice(&r.args[1].to_le_bytes());
        return Ok(out);
    }
    let w = service::window(ENDPOINT_WIFI).ok_or(Message(EIO, "the Wi-Fi driver has no window"))?;
    let n = (r.args[1] as usize).min(w.len());
    out.push(r.args[2] as u8);
    out.extend_from_slice(&w[..n]);
    Ok(out)
}

/// w21-w: whether `ssid` can be an SSID (1 to 32 bytes).
pub fn ssid_ok(ssid: &[u8]) -> bool {
    (1..=WIFI_SSID_MAX).contains(&ssid.len())
}
// w20-w end
