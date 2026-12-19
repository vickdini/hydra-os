// w20-w begin (the whole file)
//! `SYS_FIRMWARE`: device firmware for ring-3 drivers, read from the pool's Ubuntu root.
//!
//! Hydra ships no device firmware: a driver that needs a blob (the Wi-Fi driver's
//! `rtw88/rtw8821c_fw.bin`) gets the copy Ubuntu's `linux-firmware` packages installed under
//! `/usr/lib/firmware` (plain, or zstd-compressed with `.zst`, as Ubuntu installs them now).
//! The kernel only reads the file; the driver decompresses it and checks it against its
//! own allow list of SHA-256 sums before the device sees a byte of it.
//!
//! Only the Wi-Fi driver's process may call it (the one service that needs it today), and
//! the name is checked: letters, digits, `_`, `-`, `.`, at most one `/`, no `..`.

use crate::ipc::protocol::{ENDPOINT_WIFI, ENDPOINT_ZFS_SERVER};

const EPERM: i64 = -1;
const ENOENT: i64 = -2;
const EAGAIN: i64 = -11;
const ENOMEM: i64 = -12;
const EINVAL: i64 = -22;
const ENAMETOOLONG: i64 = -36;

/// The firmware directory below the Ubuntu root.
const DIR: &str = "/ubuntu/usr/lib/firmware/";
/// The largest firmware file read.
pub const MAX: usize = 2 * 1024 * 1024;

/// Whether `name` is an acceptable firmware name (relative, no `..`, one level at most).
pub fn valid_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 64
        && name.bytes().filter(|&b| b == b'/').count() <= 1
        && name.split('/').all(|part| !part.is_empty() && !part.starts_with('.'))
        && name.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.' | b'/'))
}

/// `SYS_FIRMWARE(name, buf, cap)`: see [`crate::ipc::protocol::SYS_FIRMWARE`].
pub fn sys_firmware(name: u64, buf: u64, cap: u64) -> i64 {
    if crate::task::current_service() != Some(ENDPOINT_WIFI) {
        return EPERM;
    }
    let mut nb = [0u8; 80];
    let n = match crate::lx::copy::read_user_str(name, &mut nb) {
        Ok(Some(n)) => n,
        Ok(None) => return ENAMETOOLONG,
        Err(e) => return e,
    };
    let Ok(name) = core::str::from_utf8(&nb[..n]) else { return EINVAL };
    if !valid_name(name) {
        return EINVAL;
    }
    if !crate::ipc::service::is_online(ENDPOINT_ZFS_SERVER) {
        return EAGAIN;
    }
    let mut data = alloc::vec::Vec::new();
    if data.try_reserve_exact(MAX).is_err() {
        return ENOMEM;
    }
    data.resize(MAX, 0);
    for suffix in ["", ".zst"] {
        let path = alloc::format!("{}{}{}", DIR, name, suffix);
        let got = match crate::fs::ZfsClient::read_file_by_path(&path, &mut data) {
            Ok(n) => n,
            // review 1 L1: a link (or a directory) is not followed; say so instead of a bare
            // "not found" in the driver's message
            Err(e) => {
                if e == "Target path is not a regular file" {
                    crate::kprintln!("[firmware] {}{} is not a plain file (a link?): not used", name, suffix);
                }
                continue;
            }
        };
        let take = got.min(cap as usize);
        if let Err(e) = crate::lx::copy::write_user(buf, &data[..take]) {
            return e;
        }
        crate::kprintln!("[firmware] {}{} ({} bytes) for the Wi-Fi driver", name, suffix, got);
        return got as i64;
    }
    ENOENT
}
// w20-w end
