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
    serve_sized(kwin, a, disk, dw, label, 16, TF_OUT, call)
}

// wave15 GE begin
/// The NVMe admin command's layout (`MSG_BLOCK_NVME`): the command's 32 bytes at 0, the
/// completion's 16 at 64, the data at 4096.
pub const NVME_CMD_LEN: usize = 32;
pub const NVME_OUT: usize = 64;

/// [`serve`] for a request of `cmd_len` bytes at 0 whose reply registers are 16 bytes at
/// `out_off` (the ATA layout: 16 and 16; NVMe's: 32 and 64). `FS_RAW_NVME` uses it.
#[allow(clippy::too_many_arguments)]
pub fn serve_sized(kwin: &mut [u8], a: [u64; 4], disk: Option<u32>, dw: Option<&mut [u8]>, label: u32, cmd_len: usize, out_off: usize, call: impl FnOnce(u32, u32, [u64; 4]) -> Result<(i64, u64), i64>) -> (i64, u64) {
    let tf_out = out_off;
    if cmd_len > tf_out || tf_out + 16 > DATA {
        return (EINVAL, 0);
    }
// wave15 GE end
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
    dw[TF_IN..TF_IN + cmd_len].copy_from_slice(&kwin[TF_IN..TF_IN + cmd_len]);
    match call(endpoint, label, [0, len as u64, 0, unit]) {
        Ok((s, n)) => {
            kwin[tf_out..tf_out + 16].copy_from_slice(&dw[tf_out..tf_out + 16]);
            let n = if s >= 0 { (n as usize).min(len) } else { 0 };
            kwin[DATA..DATA + n].copy_from_slice(&dw[DATA..DATA + n]);
            (s, n as u64)
        }
        Err(_) => (EIO, 0),
    }
}
