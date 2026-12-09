//! # The kernel's ATA commands through this server (wave15 GD)
//!
//! Disk health tools send ATA commands (SMART, IDENTIFY) to a disk ([`FS_RAW_ATA`], the
//! driver's `MSG_BLOCK_ATA`). When the disk is on the driver this server uses, the driver's
//! one window is shared with this server's own requests, so the kernel's command is made
//! here, between them (as `rawblock.rs` does for the kernel's block requests). Pure (the
//! host tests give the windows and the driver).
//!
//! [`FS_RAW_ATA`]: crate::zfs::fsproto::FS_RAW_ATA

pub const ENXIO: i64 = -6;
pub const EINVAL: i64 = -22;
pub const EIO: i64 = -5;

/// The register set's window offset, the registers left, the data (as `MSG_BLOCK_ATA`).
pub const TF_IN: usize = 0;
pub const TF_OUT: usize = 16;
pub const DATA: usize = 4096;
/// Most data one command reads.
pub const DATA_MAX: usize = 64 * 1024;

/// The request's parts from `args`: (bytes, endpoint, unit).
pub fn decode(a: [u64; 4]) -> (usize, u32, u64) {
    (a[0] as usize, (a[3] >> 32) as u32, (a[3] >> 1) & 0x7FFF_FFFF)
}

#[allow(dead_code)] // (the host tests; the kernel builds it in fs/blockdev.rs)
/// The `args[3]` of a request for `endpoint`, `unit` (the kernel's side).
pub fn how(endpoint: u32, unit: u64) -> u64 {
    (endpoint as u64) << 32 | (unit & 0x7FFF_FFFF) << 1
}

/// Serves `FS_RAW_ATA`: `kwin` the kernel's window, `disk` this server's disk endpoint,
/// `dw` that driver's window, `call` the driver call (label, args) -> (status, bytes read).
/// Returns (status, bytes). The register set goes to `dw` and the registers left and the
/// data come back; the driver checks the command against its allow list.
pub fn serve(kwin: &mut [u8], a: [u64; 4], disk: Option<u32>, dw: Option<&mut [u8]>, label: u32, call: impl FnOnce(u32, u32, [u64; 4]) -> Result<(i64, u64), i64>) -> (i64, u64) {
    let (len, endpoint, unit) = decode(a);
    if len > DATA_MAX || kwin.len() < DATA + len {
        return (EINVAL, 0);
    }
    if disk != Some(endpoint) {
        return (ENXIO, 0);
    }
    let Some(dw) = dw else { return (ENXIO, 0) };
    if dw.len() < DATA + len {
        return (EINVAL, 0);
    }
    // (the registers left are cleared by the driver, not here: a store of ours before the
    // call could be taken for what the driver wrote behind the compiler's back)
    dw[TF_IN..TF_IN + 16].copy_from_slice(&kwin[TF_IN..TF_IN + 16]);
    match call(endpoint, label, [0, len as u64, 0, unit]) {
        Ok((s, n)) => {
            kwin[TF_OUT..TF_OUT + 16].copy_from_slice(&dw[TF_OUT..TF_OUT + 16]);
            let n = if s >= 0 { (n as usize).min(len) } else { 0 };
            kwin[DATA..DATA + n].copy_from_slice(&dw[DATA..DATA + n]);
            (s, n as u64)
        }
        Err(_) => (EIO, 0),
    }
}
