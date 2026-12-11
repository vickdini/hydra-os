//! # The boot log over the network (wave16 GR)
//!
//! With the boot word `logto=A.B.C.D:PORT` (a trial boot's entry carries it when
//! `hydra-trial install --log-to` was given; `\hydra\options.txt` can hold it too), a kernel
//! task sends the boot log ([`crate::arch::logring`], from the start of the boot) as UDP
//! datagrams to that address once net-server has an address: plain text, one datagram per
//! line, `HYDRA-LOG <boot> <seq> <line>` (`<boot>`: 8 hex digits, random per boot; `<seq>`:
//! 0, 1, 2, ... per boot). The collector (`tools/remote/logcollect.py`) writes one file per
//! boot. Lines are cut at [`MAX_LINE`] bytes. Nothing is received; the socket is the
//! kernel's own (net-server's `MSG_NETS_UDP_*`).
//!
//! Plain text on the LAN: anybody on it can read it, so it is sent only when asked.
//!
//! **Panics.** The panic handler sends nothing itself: it runs with interrupts off on the
//! CPU that failed, maybe holding locks the IPC path needs, and the card is driven by
//! ring-3 programs (e1000-driver, net-server) it cannot call safely. The panic's text goes
//! into the log as always; the sender task, on another CPU, still sends it while the panic
//! screen waits for its restart (`bootlog::after_panic`, 60 s) if the kernel lock is free
//! and the network service still answers. With one CPU, or a panic that holds the kernel
//! lock (a panic in a kernel task does: the QEMU test's `testpanic`, whose text did not
//! arrive), the panic reaches the lead only through the boot log file the next start saves
//! (`hydra-trial log`).
//!
//! The first part of this file is plain logic (host-tested in `tests/host-w16-r`).

use super::logring::{self, Header};
use alloc::vec::Vec;

/// The longest line sent (longer ones are cut, with `...` at the end).
pub const MAX_LINE: usize = 1200;
/// The most datagrams per round (one round every [`ROUND_MS`]).
pub const PER_ROUND: usize = 200;
/// How often the sender looks for new text.
pub const ROUND_MS: u64 = 300;

/// The log's bytes from stream position `pos` (the head, then the ring as one stream), at
/// most `max`: `(bytes, the position after them, bytes skipped because the ring already
/// wrote over them)`.
pub fn bytes_from(region: &[u8], h: &Header, pos: u64, max: usize) -> (Vec<u8>, u64, u64) {
    let head_len = h.head_len;
    let mut out = Vec::new();
    let mut pos = pos;
    let mut skipped = 0;
    if !h.valid() {
        return (out, pos, 0);
    }
    if pos < head_len {
        let end = (head_len as usize).min(pos as usize + max);
        out.extend_from_slice(&region[logring::HEADER + pos as usize..logring::HEADER + end]);
        pos = end as u64;
        if out.len() >= max || head_len < logring::HEAD as u64 {
            return (out, pos, 0);
        }
    }
    if head_len < logring::HEAD as u64 {
        return (out, pos, 0);
    }
    // The ring: stream position HEAD + q is ring byte q (q < ring_written)
    let ring_pos = pos.max(logring::HEAD as u64) - logring::HEAD as u64;
    let oldest = h.ring_written.saturating_sub(logring::RING as u64);
    let mut q = ring_pos;
    if q < oldest {
        skipped = oldest - q;
        q = oldest;
    }
    let ring = &region[logring::HEADER + logring::HEAD..logring::HEADER + logring::HEAD + logring::RING];
    while q < h.ring_written && out.len() < max {
        let at = (q % logring::RING as u64) as usize;
        let n = (logring::RING - at).min((h.ring_written - q) as usize).min(max - out.len());
        out.extend_from_slice(&ring[at..at + n]);
        q += n as u64;
    }
    (out, logring::HEAD as u64 + q, skipped)
}

/// Splits `pending` into its complete lines (CR LF or LF ended, without the end), keeping
/// the unfinished rest in `pending`. Lines longer than [`MAX_LINE`] are cut.
pub fn take_lines(pending: &mut Vec<u8>) -> Vec<Vec<u8>> {
    let mut lines = Vec::new();
    let mut start = 0;
    for i in 0..pending.len() {
        if pending[i] == b'\n' {
            let mut l = &pending[start..i];
            if l.last() == Some(&b'\r') {
                l = &l[..l.len() - 1];
            }
            lines.push(cut(l));
            start = i + 1;
        }
    }
    pending.drain(..start);
    // A very long unfinished line is sent as it is (cut) rather than held forever
    if pending.len() > 4 * MAX_LINE {
        lines.push(cut(pending));
        pending.clear();
    }
    lines
}

/// `l`, cut at [`MAX_LINE`] bytes.
fn cut(l: &[u8]) -> Vec<u8> {
    if l.len() <= MAX_LINE {
        return l.to_vec();
    }
    let mut v = l[..MAX_LINE - 3].to_vec();
    v.extend_from_slice(b"...");
    v
}

/// One datagram: `HYDRA-LOG <boot> <seq> <line>`.
pub fn frame(boot: u32, seq: u64, line: &[u8]) -> Vec<u8> {
    let mut v = alloc::format!("HYDRA-LOG {:08x} {} ", boot, seq).into_bytes();
    v.extend_from_slice(line);
    v
}

#[cfg(target_os = "uefi")]
pub use hw::*;

#[cfg(target_os = "uefi")]
mod hw {
    use super::*;
    use core::sync::atomic::{AtomicU32, AtomicU64, Ordering};

    /// The collector (`addr << 16 | port`, 0: none).
    static TARGET: AtomicU64 = AtomicU64::new(0);
    /// This boot's number in the datagrams.
    static BOOT: AtomicU32 = AtomicU32::new(0);
    /// Datagrams sent.
    pub static SENT: AtomicU64 = AtomicU64::new(0);

    /// Starts the sender for `logto` (`None`: nothing).
    pub fn start(logto: Option<([u8; 4], u16)>) {
        let Some((ip, port)) = logto else { return };
        TARGET.store((u32::from_le_bytes(ip) as u64) << 16 | port as u64, Ordering::Relaxed);
        let mut r = [0u8; 4];
        crate::arch::random::fill(&mut r);
        BOOT.store(u32::from_le_bytes(r) | 1, Ordering::Relaxed);
        crate::kprintln!("[netlog] the boot log goes to {}.{}.{}.{}:{} (UDP, boot {:08x}) once the network is up", ip[0], ip[1], ip[2], ip[3], port, BOOT.load(Ordering::Relaxed));
        crate::task::spawn("netlog", sender, crate::task::TaskPriority::Normal);
    }

    fn sender() {
        let t = TARGET.load(Ordering::Relaxed);
        let (ip, port) = (((t >> 16) as u32).to_le_bytes(), t as u16);
        let boot = BOOT.load(Ordering::Relaxed);
        // The network: net-server online with an address
        let sock = loop {
            crate::task::sleep_ms(1000);
            if !crate::net::client::service_running() || crate::net::client::iface().ip == [0; 4] {
                continue;
            }
            match crate::net::client::udp_open() {
                Ok(s) => break s,
                Err(_) => continue,
            }
        };
        let mut pos = 0u64;
        let mut seq = 0u64;
        let mut pending = Vec::new();
        let mut errors = 0u32;
        let mut sock = sock;
        loop {
            let Some((bytes, next, skipped)) = crate::arch::bootlog::read_since(pos, 64 * 1024) else {
                crate::task::sleep_ms(ROUND_MS);
                continue;
            };
            pos = next;
            if skipped > 0 {
                pending.extend_from_slice(alloc::format!("\n[netlog: {} bytes of the log were written over before they were sent]\n", skipped).as_bytes());
            }
            pending.extend_from_slice(&bytes);
            let lines = take_lines(&mut pending);
            let mut sent = 0;
            for l in lines {
                let d = frame(boot, seq, &l);
                seq += 1;
                match crate::net::client::udp_send(sock, ip, port, &d) {
                    Ok(_) => {
                        SENT.fetch_add(1, Ordering::Relaxed);
                        errors = 0;
                    }
                    Err(_) => {
                        errors += 1;
                        // net-server restarted: a new socket (the old handle died with it)
                        if errors % 50 == 0 {
                            crate::net::client::udp_close(sock);
                            if let Ok(s) = crate::net::client::udp_open() {
                                sock = s;
                            }
                        }
                    }
                }
                sent += 1;
                if sent % PER_ROUND == 0 {
                    crate::task::sleep_ms(ROUND_MS);
                }
            }
            if bytes.len() < 64 * 1024 {
                crate::task::sleep_ms(ROUND_MS);
            }
        }
    }
}
