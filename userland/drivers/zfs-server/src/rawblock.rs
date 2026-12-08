//! # The kernel's disk requests through this server (wave 14, Group R)
//!
//! NUC run B: the kernel's own disk requests (the boot log on the stick's EFI partition)
//! and this server's (the pool, for vfs-server's clients) used the disk driver's one window
//! at the same time: each overwrote the other's data (28 KiB of the log held a file this
//! server was writing; a block of the pool failed its checksum). The kernel now sends a
//! request for the disk this server uses here ([`FS_RAW_BLOCK`]), and it is made between
//! this server's own: one request at a time in the window. Pure (the host tests give the
//! windows and the driver).

use crate::zfs::fsproto::RAW_MAX;

pub const ENXIO: i64 = -6;
pub const EINVAL: i64 = -22;
pub const EIO: i64 = -5;
pub const EPERM: i64 = -1;

/// The request's parts from `args`: (bytes, first block, endpoint, unit, write).
pub fn decode(a: [u64; 4]) -> (usize, u64, u32, u64, bool) {
    (a[0] as usize, a[2], (a[3] >> 32) as u32, (a[3] >> 1) & 0x7FFF_FFFF, a[3] & 1 != 0)
}

#[allow(dead_code)] // (the host tests; the kernel builds it in fs/blockdev.rs)
/// The `args[3]` of a request for `endpoint`, `unit`, `write` (the kernel's side).
pub fn how(endpoint: u32, unit: u64, write: bool) -> u64 {
    (endpoint as u64) << 32 | (unit & 0x7FFF_FFFF) << 1 | write as u64
}

/// Serves [`crate::zfs::fsproto::FS_RAW_BLOCK`]: `kwin` the kernel's data (start of its
/// window), `disk` this server's disk endpoint (`None`: none attached), `dw` that driver's
/// window, `call` the driver call (label, args) -> (reply status). The data goes through
/// `dw` only here.
pub fn serve(kwin: &mut [u8], a: [u64; 4], disk: Option<u32>, dw: Option<&mut [u8]>, read_label: u32, write_label: u32, call: impl FnOnce(u32, u32, [u64; 4]) -> Result<i64, i64>) -> i64 {
    let (len, block, endpoint, unit, write) = decode(a);
    if len == 0 || len % 4096 != 0 || len > RAW_MAX || len > kwin.len() {
        return EINVAL;
    }
    // (the pool view, unit 0, is this server's own: the kernel never writes there)
    if unit == 0 && write {
        return EPERM;
    }
    if disk != Some(endpoint) {
        return ENXIO;
    }
    let Some(dw) = dw else { return ENXIO };
    if dw.len() < len {
        return EINVAL;
    }
    if write {
        dw[..len].copy_from_slice(&kwin[..len]);
    }
    match call(endpoint, if write { write_label } else { read_label }, [block, (len / 4096) as u64, 0, unit]) {
        Ok(s) if s >= 0 => {
            if !write {
                kwin[..len].copy_from_slice(&dw[..len]);
            }
            0
        }
        Ok(s) => s,
        Err(_) => EIO,
    }
}
