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
// w24-t: the Bluetooth service reads its controller's patch files too (`rtl_bt/` only)
use crate::ipc::protocol::{BT_FIRMWARE_DIR, ENDPOINT_BT};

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
    // w24-t: the Wi-Fi driver, or the Bluetooth service for names in `rtl_bt/`
    let caller = crate::task::current_service();
    if caller != Some(ENDPOINT_WIFI) && caller != Some(ENDPOINT_BT) {
        return EPERM;
    }
    let mut nb = [0u8; 80];
    let n = match crate::lx::copy::read_user_str(name, &mut nb) {
        Ok(Some(n)) => n,
        Ok(None) => return ENAMETOOLONG,
        Err(e) => return e,
    };
    let Ok(name) = core::str::from_utf8(&nb[..n]) else { return EINVAL };
    // w21-w: the Wi-Fi settings file (polled by the driver: no log line per read)
    if caller == Some(ENDPOINT_BT) && !name.starts_with(BT_FIRMWARE_DIR) {
        return EPERM;
    }
    if caller == Some(ENDPOINT_WIFI) && name == crate::ipc::protocol::WIFI_CONF_NAME {
        return wifi_conf(buf, cap);
    }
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
        crate::kprintln!("[firmware] {}{} ({} bytes) for the {} driver", name, suffix, got, if caller == Some(ENDPOINT_BT) { "Bluetooth" } else { "Wi-Fi" });
        return got as i64;
    }
    ENOENT
}
// w20-w end

// w21-w begin
/// The Wi-Fi settings file below the Ubuntu root.
const WIFI_CONF: &str = "/ubuntu/etc/hydra/wifi.conf";
/// w22-f: the directories on its way (root's, not writable by others, for `psk=`).
const WIFI_CONF_DIRS: [&str; 3] = ["/ubuntu", "/ubuntu/etc", "/ubuntu/etc/hydra"];

/// Whether the settings file was there at the last read (it is logged when it appears).
static WIFI_CONF_SEEN: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);

/// `SYS_FIRMWARE(WIFI_CONF_NAME, ..)`: `/etc/hydra/wifi.conf` of the Ubuntu root (a plain
/// file of at most `WIFI_CONF_MAX` bytes) -> its size, `-ENOENT` when there is none.
/// w22-f: bit 32 of the answer is set when the file belongs to root and neither its group
/// nor others may read or write it and /ubuntu, /etc, /etc/hydra are root-only writable (the driver takes a `psk=` line only then); bits 33..35: why not (see `WIFI_CONF_NAME`).
fn wifi_conf(buf: u64, cap: u64) -> i64 {
    use core::sync::atomic::Ordering;
    if !crate::ipc::service::is_online(ENDPOINT_ZFS_SERVER) {
        return EAGAIN;
    }
    let max = crate::ipc::protocol::WIFI_CONF_MAX;
    let mut data = alloc::vec::Vec::new();
    if data.try_reserve_exact(max).is_err() {
        return ENOMEM;
    }
    data.resize(max, 0);
    // w22-f (review 1 L7): the file's node is looked up once, its owner and mode checked,
    // then that same node is read; its directory /etc/hydra must be root's and writable by
    // nobody else (else another user could swap the file)
    use crate::fs::zfs::types::DnodeType;
    use crate::fs::ZfsClient;
    let Ok((ino, kind)) = ZfsClient::lookup(WIFI_CONF) else {
        WIFI_CONF_SEEN.store(false, Ordering::Relaxed);
        return ENOENT;
    };
    // review 2 L-3: why it is not private, for the driver's message (bits 33..35):
    // 1 owner, 2 mode, 3 a symbolic link (not read), 4 a directory on the way
    if kind == DnodeType::Symlink {
        return 3 << 33;
    }
    if kind != DnodeType::PlainFile {
        return ENOENT;
    }
    let dir_ok = WIFI_CONF_DIRS.iter().all(|d| {
        ZfsClient::lookup(d)
            .ok()
            .and_then(|(d, _)| ZfsClient::getattr(d).ok())
            .is_some_and(|a| a.uid == 0 && a.mode & 0o022 == 0)
    });
    let why: i64 = match ZfsClient::getattr(ino) {
        Ok(a) if a.uid != 0 => 1,
        Ok(a) if a.mode & 0o077 != 0 => 2,
        Ok(_) if !dir_ok => 4,
        Ok(_) => 0,
        Err(_) => 2,
    };
    let private = why == 0;
    let Ok(got) = ZfsClient::read_file(ino, &mut data, None) else {
        WIFI_CONF_SEEN.store(false, Ordering::Relaxed);
        return ENOENT;
    };
    let got = got.min(max);
    if !WIFI_CONF_SEEN.swap(true, Ordering::Relaxed) {
        crate::kprintln!("[firmware] /etc/hydra/wifi.conf ({} bytes) for the Wi-Fi driver", got);
    }
    let take = got.min(cap as usize);
    let r = crate::lx::copy::write_user(buf, &data[..take]);
    // w22-f: the file may hold a passphrase: no copy stays in the kernel heap
    for b in data.iter_mut() {
        unsafe { core::ptr::write_volatile(b, 0) };
    }
    if let Err(e) = r {
        return e;
    }
    got as i64 | (private as i64) << 32 | why << 33
}
// w21-w end
