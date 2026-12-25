// w23-n begin (the whole file)
//! # The Wi-Fi driver for Linux programs (Wi-Fi step W5, group 23-N)
//!
//! Character device 1:251 (no node is made: the NetworkManager stand-in `hydra-nm` makes one
//! in its private directory with `mknod`). Opening it needs `CAP_NET_ADMIN` outside a user
//! namespace (as nl80211's changes do on Linux). Each `write` is one request to the Wi-Fi
//! driver (`MSG_WIFI_*` on its endpoint, as the console's `wifi` command sends them through
//! `ADMIN_NET`); the following `read`s return its answer, then end of file.
//!
//! Requests (the first byte):
//!
//! | Byte | Request | Answer text |
//! |---|---|---|
//! | `I` | `MSG_WIFI_INFO` | `key=value` lines (`wifi-rtw88/src/ctl.rs`) |
//! | `L` | `MSG_WIFI_LIST` | one `bss ...` line per network |
//! | `S` | `MSG_WIFI_STATUS` | the console's `wifi status` text |
//! | `R` | `MSG_WIFI_RESULTS` | the console's `wifi scan` table |
//! | `C` | `MSG_WIFI_SCAN` | none |
//! | `J` | `MSG_WIFI_CONNECT`: byte 1 the SSID's length (1..=32), byte 2 the passphrase's (0, or 8..=64), then both | none |
//! | `D` | `MSG_WIFI_DISCONNECT` | none |
//! | `K` | `MSG_WIFI_COUNTRY` (w25-w): bytes 1-2 the country (two letters, or `00`) | none |
//! | `B` | `MSG_BT_STATUS` (w27-f): the Bluetooth service's status, not the Wi-Fi driver's | its status text |
//!
//! An answer starts with one line `A1 A2` (the driver's `args[1]` and `args[2]`: the
//! text's length and the state, or the scan's milliseconds), then the text. A refused
//! request fails the `write` with the driver's errno (`ENODEV` without an adapter or driver,
//! `EAGAIN` while it is set up, `EBUSY`, `EINVAL`, `EKEYREJECTED` for a passphrase that
//! cannot be one, `EIO` when the driver does not answer). The passphrase is copied into the
//! driver's window and wiped there and here whatever the answer (the driver keeps only its
//! PMK); it is never logged.

use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use spin::Mutex;

use super::chardev::CharDevice;

/// The device number.
pub const RDEV: u64 = super::chardev::makedev(1, 251);

const EPERM: i64 = -1;
const EIO: i64 = -5;
const ENODEV: i64 = -19;
const EINVAL: i64 = -22;
const EMSGSIZE: i64 = -90;

/// One open file: the last answer and how much of it was read.
struct WifiCtl {
    answer: Mutex<(Vec<u8>, usize)>,
}

/// Opens the device.
pub fn open(_flags: u32) -> Result<Arc<dyn CharDevice>, i64> {
    let admin = crate::task::with_current_task_mut(|t| t.caps.effective & (1u64 << 12) != 0 && !t.caps.in_userns).unwrap_or(false);
    if !admin {
        return Err(EPERM);
    }
    Ok(Arc::new(WifiCtl { answer: Mutex::new((Vec::new(), 0)) }))
}

/// Wipes `b` so the compiler keeps the writes.
fn wipe(b: &mut [u8]) {
    for x in b.iter_mut() {
        unsafe { core::ptr::write_volatile(x, 0) };
    }
}

/// The request in `data` -> the driver's answer (the first line and the text).
fn request(data: &[u8]) -> Result<Vec<u8>, i64> {
    use crate::ipc::protocol::*;
    use crate::ipc::service;
    let op = *data.first().ok_or(EINVAL)?;
    // w27-f: `B`: the Bluetooth service's status text (`MSG_BT_STATUS`), for a look over SSH
    if op == b'B' {
        return bt_status(data);
    }
    let label = match op {
        b'I' => MSG_WIFI_INFO,
        b'L' => MSG_WIFI_LIST,
        b'S' => MSG_WIFI_STATUS,
        b'R' => MSG_WIFI_RESULTS,
        b'C' => MSG_WIFI_SCAN,
        b'J' => MSG_WIFI_CONNECT,
        b'D' => MSG_WIFI_DISCONNECT,
        b'K' => MSG_WIFI_COUNTRY, // w25-w
        _ => return Err(EINVAL),
    };
    let (mut ssid, mut pass): (&[u8], &[u8]) = (&[], &[]);
    if op == b'J' {
        if data.len() < 3 {
            return Err(EINVAL);
        }
        let (sl, pl) = (data[1] as usize, data[2] as usize);
        if !(1..=32).contains(&sl) || (pl != 0 && !(8..=64).contains(&pl)) || data.len() != 3 + sl + pl {
            return Err(EINVAL);
        }
        ssid = &data[3..3 + sl];
        pass = &data[3 + sl..];
    } else if op == b'K' {
        // w25-w: two letters or digits ("00")
        if data.len() != 3 || !data[1..].iter().all(|c| c.is_ascii_alphanumeric()) {
            return Err(EINVAL);
        }
    } else if data.len() != 1 {
        return Err(EINVAL);
    }
    if !service::is_online(ENDPOINT_WIFI) {
        return Err(ENODEV);
    }
    let _w = service::hold_window(ENDPOINT_WIFI);
    let mut args = [0u64; 4];
    if op == b'J' {
        let w = service::window(ENDPOINT_WIFI).ok_or(EIO)?;
        w[..ssid.len()].copy_from_slice(ssid);
        w[ssid.len()..ssid.len() + pass.len()].copy_from_slice(pass);
        args[0] = ssid.len() as u64;
        args[1] = pass.len() as u64;
    }
    if op == b'K' {
        args[0] = data[1] as u64 | (data[2] as u64) << 8;
    }
    let r = service::call(ENDPOINT_WIFI, crate::ipc::Message::with_args(label, args), 300);
    // the passphrase does not stay in the window, whatever the answer
    if op == b'J' && !pass.is_empty() {
        if let Some(w) = service::window(ENDPOINT_WIFI) {
            wipe(&mut w[ssid.len()..ssid.len() + pass.len()]);
        }
    }
    let r = r.map_err(|_| EIO)?;
    if r.label != MSG_WIFI_REPLY {
        return Err(EIO);
    }
    let status = r.args[0] as i64;
    if status < 0 {
        return Err(status);
    }
    let mut out = Vec::new();
    out.extend_from_slice(alloc::format!("{} {}\n", r.args[1], r.args[2]).as_bytes());
    if matches!(op, b'I' | b'L' | b'S' | b'R') {
        let w = service::window(ENDPOINT_WIFI).ok_or(EIO)?;
        let n = (r.args[1] as usize).min(w.len());
        out.extend_from_slice(&w[..n]);
    }
    Ok(out)
}

// w27-f begin
/// `B`: `MSG_BT_STATUS` -> `"<bytes> <adapter ready>\n"`, then the text.
fn bt_status(data: &[u8]) -> Result<Vec<u8>, i64> {
    use crate::ipc::protocol::*;
    use crate::ipc::service;
    if data.len() != 1 {
        return Err(EINVAL);
    }
    if !service::is_online(ENDPOINT_BT) {
        return Err(ENODEV);
    }
    let _w = service::hold_window(ENDPOINT_BT);
    let r = service::call(ENDPOINT_BT, crate::ipc::Message::with_args(MSG_BT_STATUS, [0; 4]), 300).map_err(|_| EIO)?;
    if r.label != MSG_BT_REPLY || (r.args[0] as i64) < 0 {
        return Err(if r.label == MSG_BT_REPLY { r.args[0] as i64 } else { EIO });
    }
    let w = service::window(ENDPOINT_BT).ok_or(EIO)?;
    let off = (r.args[3] as usize).min(w.len());
    let n = (r.args[1] as usize).min(w.len() - off);
    let mut out = Vec::new();
    out.extend_from_slice(alloc::format!("{} {}\n", n, r.args[2]).as_bytes());
    out.extend_from_slice(&w[off..off + n]);
    Ok(out)
}
// w27-f end

impl CharDevice for WifiCtl {
    fn read(&self, buf: &mut [u8]) -> i64 {
        let mut a = self.answer.lock();
        let (data, pos) = &mut *a;
        let n = buf.len().min(data.len() - *pos);
        buf[..n].copy_from_slice(&data[*pos..*pos + n]);
        *pos += n;
        n as i64
    }
    fn write(&self, data: &[u8]) -> i64 {
        if data.len() > 3 + 32 + 64 {
            return EMSGSIZE;
        }
        // (a copy the caller's buffer does not keep: wiped after the request)
        let mut req = data.to_vec();
        let r = request(&req);
        wipe(&mut req);
        let mut a = self.answer.lock();
        match r {
            Ok(v) => {
                *a = (v, 0);
                data.len() as i64
            }
            Err(e) => {
                *a = (Vec::new(), 0);
                e
            }
        }
    }
    fn poll_events(&self) -> u32 {
        0x45 // POLLIN | POLLOUT | POLLRDNORM
    }
    fn add_wait_queues(&self, _waits: &mut crate::task::wait::WaitSet) {}
    fn rdev(&self) -> u64 {
        RDEV
    }
    fn path(&self) -> String {
        String::from("/dev/hydra-wifi")
    }
    fn set_nonblock(&self, _on: bool) {}
    fn nonblock(&self) -> bool {
        false
    }
}
// w23-n end
