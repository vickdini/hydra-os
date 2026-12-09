//! # ATA commands passed through to a disk (wave15 GD)
//!
//! Disk health tools (`smartctl`, `hdparm`) talk to a SATA disk with ATA commands: through
//! `SG_IO` and the SCSI/ATA Translation's ATA PASS-THROUGH commands (`ATA_16` 0x85,
//! `ATA_12` 0xA1), or through the older `HDIO_DRIVE_CMD`/`HDIO_DRIVE_TASK` ioctls. This file
//! holds the plain logic both ends share:
//!
//! - the **allow list** ([`allowed`]): the read-only and status commands that may reach a
//!   disk (IDENTIFY, the SMART reads and RETURN STATUS, the log reads, CHECK POWER MODE,
//!   READ NATIVE MAX ADDRESS, the cache flush). Everything else is refused (`EPERM`) until
//!   the diagnostics stick's phase D3 adds warning prompts. The disk driver (ahci-driver,
//!   `MSG_BLOCK_ATA`) checks every command against it, and so does the kernel's Linux layer
//!   before sending one;
//! - the request and reply register sets ([`TaskFile`], [`TaskOut`]) as they travel in the
//!   driver's window (see `MSG_BLOCK_ATA` in `ipc/protocol.rs`);
//! - the Linux side: the `sg_io_hdr` layout, the ATA PASS-THROUGH CDBs ([`parse_sat`]),
//!   the sense data a reply turns into ([`sense_ata`], [`sense_fixed`]), the small SCSI
//!   commands answered without the disk (INQUIRY, READ CAPACITY, TEST UNIT READY), and the
//!   `HDIO_DRIVE_CMD`/`HDIO_DRIVE_TASK` argument arrays.
//!
//! Plain Rust (`core` + `alloc`): the kernel uses it as `crate::fs::atacmd`, ahci-driver and
//! the host tests (`tests/host-w15-d`) include it with `#[path]`.

#![allow(dead_code)]

use alloc::vec::Vec;

/// `EPERM`: the command is not on the allow list.
pub const EPERM: i64 = -1;
/// `EINVAL`: a malformed request.
pub const EINVAL: i64 = -22;

/// Window offset of the request's register set ([`TaskFile::to_bytes`], 16 bytes).
pub const WIN_TF_IN: usize = 0;
/// Window offset of the reply's register set ([`TaskOut::to_bytes`], 16 bytes).
pub const WIN_TF_OUT: usize = 16;
/// Window offset of the data a command reads from the disk.
pub const WIN_DATA: usize = 4096;
/// Most data one command may read (128 sectors).
pub const DATA_MAX: usize = 64 * 1024;

/// ATA command codes on the allow list (and a few that are refused, for the tests).
pub mod op {
    /// IDENTIFY DEVICE.
    pub const IDENTIFY: u8 = 0xEC;
    /// IDENTIFY PACKET DEVICE.
    pub const IDENTIFY_PACKET: u8 = 0xA1;
    /// SMART (sub-command in the features register).
    pub const SMART: u8 = 0xB0;
    /// DEVICE CONFIGURATION (only its IDENTIFY, 0xC2, is allowed).
    pub const DEVICE_CONFIGURATION: u8 = 0xB1;
    /// READ LOG EXT.
    pub const READ_LOG_EXT: u8 = 0x2F;
    /// READ LOG DMA EXT.
    pub const READ_LOG_DMA_EXT: u8 = 0x47;
    /// CHECK POWER MODE.
    pub const CHECK_POWER_MODE: u8 = 0xE5;
    /// CHECK POWER MODE (the old code).
    pub const CHECK_POWER_MODE_OLD: u8 = 0x98;
    /// READ NATIVE MAX ADDRESS.
    pub const READ_NATIVE_MAX: u8 = 0xF8;
    /// READ NATIVE MAX ADDRESS EXT.
    pub const READ_NATIVE_MAX_EXT: u8 = 0x27;
    /// FLUSH CACHE.
    pub const FLUSH_CACHE: u8 = 0xE7;
    /// FLUSH CACHE EXT.
    pub const FLUSH_CACHE_EXT: u8 = 0xEA;
    /// READ VERIFY SECTORS.
    pub const READ_VERIFY: u8 = 0x40;
    /// READ VERIFY SECTORS EXT.
    pub const READ_VERIFY_EXT: u8 = 0x42;
    // Refused (they change the disk or its settings)
    /// SET FEATURES (refused).
    pub const SET_FEATURES: u8 = 0xEF;
    /// SECURITY ERASE UNIT (refused).
    pub const SECURITY_ERASE_UNIT: u8 = 0xF4;
    /// WRITE DMA EXT (refused).
    pub const WRITE_DMA_EXT: u8 = 0x35;
    /// DOWNLOAD MICROCODE (refused).
    pub const DOWNLOAD_MICROCODE: u8 = 0x92;
}

/// SMART sub-commands (the features register of command 0xB0).
pub mod smart {
    /// SMART READ DATA.
    pub const READ_DATA: u8 = 0xD0;
    /// SMART READ ATTRIBUTE THRESHOLDS.
    pub const READ_THRESHOLDS: u8 = 0xD1;
    /// SMART ATTRIBUTE AUTOSAVE (refused).
    pub const AUTOSAVE: u8 = 0xD2;
    /// SMART EXECUTE OFF-LINE IMMEDIATE, the self-tests (refused in D1).
    pub const EXECUTE_OFFLINE: u8 = 0xD4;
    /// SMART READ LOG.
    pub const READ_LOG: u8 = 0xD5;
    /// SMART WRITE LOG (refused).
    pub const WRITE_LOG: u8 = 0xD6;
    /// SMART ENABLE OPERATIONS (refused in D1).
    pub const ENABLE: u8 = 0xD8;
    /// SMART DISABLE OPERATIONS (refused).
    pub const DISABLE: u8 = 0xD9;
    /// SMART RETURN STATUS.
    pub const RETURN_STATUS: u8 = 0xDA;
    /// LBA mid/high every SMART command carries (`0xC24F << 8`).
    pub const LBA_SIGNATURE: u64 = 0xC2_4F00;
    /// LBA mid/high of RETURN STATUS when a threshold is exceeded.
    pub const LBA_EXCEEDED: u64 = 0x2C_F400;
}

/// A command's register set, as the host sends it.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct TaskFile {
    /// Command code.
    pub command: u8,
    /// Features (bits 8..16: the 48-bit form's upper byte).
    pub feature: u16,
    /// Sector count (bits 8..16: the 48-bit form's upper byte).
    pub count: u16,
    /// LBA, 48 bits (a 28-bit command keeps bits 24..28 in `device`).
    pub lba: u64,
    /// Device register.
    pub device: u8,
    /// The 48-bit register form (the upper bytes count).
    pub ext: bool,
}

impl TaskFile {
    /// The 16 bytes in the driver's window: command, feature (2), count (2), LBA (6),
    /// device, flags (bit 0: 48-bit), 3 reserved.
    pub fn to_bytes(&self) -> [u8; 16] {
        let mut b = [0u8; 16];
        b[0] = self.command;
        b[1..3].copy_from_slice(&self.feature.to_le_bytes());
        b[3..5].copy_from_slice(&self.count.to_le_bytes());
        b[5..11].copy_from_slice(&self.lba.to_le_bytes()[..6]);
        b[11] = self.device;
        b[12] = self.ext as u8;
        b
    }

    /// The register set from its window bytes.
    pub fn from_bytes(b: &[u8]) -> Option<Self> {
        if b.len() < 16 {
            return None;
        }
        let mut lba = [0u8; 8];
        lba[..6].copy_from_slice(&b[5..11]);
        Some(Self {
            command: b[0],
            feature: u16::from_le_bytes([b[1], b[2]]),
            count: u16::from_le_bytes([b[3], b[4]]),
            lba: u64::from_le_bytes(lba),
            device: b[11],
            ext: b[12] & 1 != 0,
        })
    }
}

/// The registers a command left (the device-to-host register FIS, or the task file).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct TaskOut {
    /// Status register.
    pub status: u8,
    /// Error register.
    pub error: u8,
    /// Sector count.
    pub count: u16,
    /// LBA, 48 bits.
    pub lba: u64,
    /// Device register.
    pub device: u8,
}

impl TaskOut {
    /// The 16 bytes in the driver's window: status, error, count (2), LBA (6), device.
    pub fn to_bytes(&self) -> [u8; 16] {
        let mut b = [0u8; 16];
        b[0] = self.status;
        b[1] = self.error;
        b[2..4].copy_from_slice(&self.count.to_le_bytes());
        b[4..10].copy_from_slice(&self.lba.to_le_bytes()[..6]);
        b[10] = self.device;
        b
    }

    /// The registers from their window bytes.
    pub fn from_bytes(b: &[u8]) -> Option<Self> {
        if b.len() < 16 {
            return None;
        }
        let mut lba = [0u8; 8];
        lba[..6].copy_from_slice(&b[4..10]);
        Some(Self { status: b[0], error: b[1], count: u16::from_le_bytes([b[2], b[3]]), lba: u64::from_le_bytes(lba), device: b[10] })
    }

    /// Whether the device reported an error (status ERR or DF).
    pub fn failed(&self) -> bool {
        self.status & 0x21 != 0
    }
}

/// The 8-bit count of a command (the 48-bit form's upper byte is ignored by 28-bit
/// commands), 0 meaning 256 where the command counts sectors.
fn count8(tf: &TaskFile) -> usize {
    (tf.count & 0xFF) as usize
}

/// Bytes a log read of `n` sectors moves, if `n` is 1..=128 (the window's data area).
fn log_bytes(n: usize) -> Result<usize, i64> {
    if n == 0 || n * 512 > DATA_MAX {
        Err(EINVAL)
    } else {
        Ok(n * 512)
    }
}

/// The allow list. `Ok(bytes)`: the command may run and reads `bytes` bytes from the disk
/// (0: no data); `Err(EPERM)`: not allowed (it could change the disk, its settings or its
/// firmware); `Err(EINVAL)`: allowed but malformed (a log read of 0 or too many sectors, a
/// SMART command without its signature).
///
/// No command on the list writes to the medium or changes a setting. FLUSH CACHE only
/// writes what the disk already holds in its cache; READ VERIFY reads without moving data.
pub fn allowed(tf: &TaskFile) -> Result<usize, i64> {
    let lba48_count = tf.count as usize;
    // The 48-bit form only for the EXT commands
    if tf.ext && !is_ext(tf.command) {
        return Err(EPERM);
    }
    match tf.command {
        op::IDENTIFY | op::IDENTIFY_PACKET => Ok(512),
        op::SMART => {
            if tf.lba & 0xFF_FF00 != smart::LBA_SIGNATURE {
                return Err(EINVAL);
            }
            match tf.feature as u8 {
                smart::READ_DATA | smart::READ_THRESHOLDS => Ok(512),
                smart::READ_LOG if log_refused((tf.lba & 0xFF) as u8) => Err(EPERM),
                smart::READ_LOG => log_bytes(count8(tf)),
                smart::RETURN_STATUS => Ok(0),
                _ => Err(EPERM),
            }
        }
        // DEVICE CONFIGURATION IDENTIFY only (0xC2); SET/FREEZE/RESTORE change the disk
        op::DEVICE_CONFIGURATION if tf.feature as u8 == 0xC2 => Ok(512),
        op::READ_LOG_EXT | op::READ_LOG_DMA_EXT if log_refused((tf.lba & 0xFF) as u8) => Err(EPERM),
        op::READ_LOG_EXT | op::READ_LOG_DMA_EXT => log_bytes(if tf.ext { lba48_count } else { count8(tf) }),
        op::CHECK_POWER_MODE | op::CHECK_POWER_MODE_OLD => Ok(0),
        op::READ_NATIVE_MAX | op::READ_NATIVE_MAX_EXT => Ok(0),
        op::FLUSH_CACHE | op::FLUSH_CACHE_EXT => Ok(0),
        // At most 256 sectors (the 28-bit form's 0 means 256; the 48-bit form's 0, 65,536)
        op::READ_VERIFY => Ok(0),
        op::READ_VERIFY_EXT if !tf.ext || (1..=256).contains(&lba48_count) => Ok(0),
        op::READ_VERIFY_EXT => Err(EPERM),
        _ => Err(EPERM),
    }
}

/// The commands with a 48-bit (EXT) form.
fn is_ext(command: u8) -> bool {
    matches!(command, op::READ_LOG_EXT | op::READ_LOG_DMA_EXT | op::READ_NATIVE_MAX_EXT | op::FLUSH_CACHE_EXT | op::READ_VERIFY_EXT)
}

/// Logs a read of which has effects: the NCQ command error log (0x10: reading it ends
/// the disk's error state) and the SCT command/status and data transfer logs (0xE0, 0xE1:
/// the SCT interface that D3 opens behind the warning prompts).
pub fn log_refused(log: u8) -> bool {
    matches!(log, 0x10 | 0xE0 | 0xE1)
}

/// A short name of a command, for log lines.
pub fn name(tf: &TaskFile) -> &'static str {
    match (tf.command, tf.feature as u8) {
        (op::IDENTIFY, _) => "IDENTIFY DEVICE",
        (op::IDENTIFY_PACKET, _) => "IDENTIFY PACKET DEVICE",
        (op::SMART, smart::READ_DATA) => "SMART READ DATA",
        (op::SMART, smart::READ_THRESHOLDS) => "SMART READ THRESHOLDS",
        (op::SMART, smart::READ_LOG) => "SMART READ LOG",
        (op::SMART, smart::RETURN_STATUS) => "SMART RETURN STATUS",
        (op::SMART, smart::ENABLE) => "SMART ENABLE OPERATIONS",
        (op::SMART, smart::DISABLE) => "SMART DISABLE OPERATIONS",
        (op::SMART, smart::EXECUTE_OFFLINE) => "SMART EXECUTE OFF-LINE (self-test)",
        (op::SMART, smart::WRITE_LOG) => "SMART WRITE LOG",
        (op::SMART, _) => "SMART (other)",
        (op::READ_LOG_EXT, _) => "READ LOG EXT",
        (op::READ_LOG_DMA_EXT, _) => "READ LOG DMA EXT",
        (op::CHECK_POWER_MODE | op::CHECK_POWER_MODE_OLD, _) => "CHECK POWER MODE",
        (op::SET_FEATURES, _) => "SET FEATURES",
        (op::SECURITY_ERASE_UNIT, _) => "SECURITY ERASE UNIT",
        (op::DOWNLOAD_MICROCODE, _) => "DOWNLOAD MICROCODE",
        _ => "ATA command",
    }
}

// ---------------------------------------------------------------------------------------
// The Linux side: SG_IO
// ---------------------------------------------------------------------------------------

/// `SG_IO`.
pub const SG_IO: u64 = 0x2285;
/// `SG_GET_VERSION_NUM`.
pub const SG_GET_VERSION_NUM: u64 = 0x2282;
/// The sg driver version reported (3.5.27, as Linux).
pub const SG_VERSION: u32 = 30527;
/// `HDIO_GET_IDENTITY`.
pub const HDIO_GET_IDENTITY: u64 = 0x030D;
/// `HDIO_DRIVE_TASK`.
pub const HDIO_DRIVE_TASK: u64 = 0x031E;
/// `HDIO_DRIVE_CMD`.
pub const HDIO_DRIVE_CMD: u64 = 0x031F;
/// `SCSI_IOCTL_GET_IDLUN`.
pub const SCSI_IOCTL_GET_IDLUN: u64 = 0x5382;
/// `SCSI_IOCTL_GET_BUS_NUMBER`.
pub const SCSI_IOCTL_GET_BUS_NUMBER: u64 = 0x5386;

/// `sizeof(struct sg_io_hdr)` on x86_64.
pub const SG_HDR_LEN: usize = 88;
/// `SG_DXFER_NONE`, `SG_DXFER_TO_DEV`, `SG_DXFER_FROM_DEV`, `SG_DXFER_TO_FROM_DEV`.
pub const SG_DXFER_NONE: i32 = -1;
/// Data to the device.
pub const SG_DXFER_TO_DEV: i32 = -2;
/// Data from the device.
pub const SG_DXFER_FROM_DEV: i32 = -3;
/// Data both ways (Linux: from the device).
pub const SG_DXFER_TO_FROM_DEV: i32 = -4;

/// The input half of a `struct sg_io_hdr`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SgHdr {
    /// `SG_DXFER_*`.
    pub dxfer_direction: i32,
    /// CDB length.
    pub cmd_len: u8,
    /// Room for sense data.
    pub mx_sb_len: u8,
    /// Data buffer length.
    pub dxfer_len: u32,
    /// Data buffer.
    pub dxferp: u64,
    /// The CDB.
    pub cmdp: u64,
    /// The sense buffer.
    pub sbp: u64,
    /// Time limit (milliseconds).
    pub timeout_ms: u32,
}

/// Parses the header's 88 bytes. `Err(EINVAL)`: not version 3 (`interface_id` 'S'), a
/// scatter list (`iovec_count`, not supported), or a CDB length outside 6..=16.
pub fn parse_sg_hdr(b: &[u8]) -> Result<SgHdr, i64> {
    if b.len() < SG_HDR_LEN {
        return Err(EINVAL);
    }
    let i32_at = |o: usize| i32::from_le_bytes(b[o..o + 4].try_into().unwrap());
    let u32_at = |o: usize| u32::from_le_bytes(b[o..o + 4].try_into().unwrap());
    let u64_at = |o: usize| u64::from_le_bytes(b[o..o + 8].try_into().unwrap());
    if i32_at(0) != b'S' as i32 {
        return Err(EINVAL);
    }
    if u16::from_le_bytes([b[10], b[11]]) != 0 {
        return Err(EINVAL);
    }
    let h = SgHdr {
        dxfer_direction: i32_at(4),
        cmd_len: b[8],
        mx_sb_len: b[9],
        dxfer_len: u32_at(12),
        dxferp: u64_at(16),
        cmdp: u64_at(24),
        sbp: u64_at(32),
        timeout_ms: u32_at(40),
    };
    if !(6..=16).contains(&h.cmd_len) {
        return Err(EINVAL);
    }
    Ok(h)
}

/// The output half of a `struct sg_io_hdr` (bytes 64..88).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SgResult {
    /// SCSI status (0 good, 2 CHECK CONDITION).
    pub status: u8,
    /// Sense bytes written.
    pub sb_len_wr: u8,
    /// Data bytes not moved.
    pub resid: i32,
    /// Time taken (milliseconds).
    pub duration_ms: u32,
}

impl SgResult {
    /// The 24 bytes at offset 64: status, masked_status, msg_status, sb_len_wr,
    /// host_status, driver_status (`DRIVER_SENSE` 0x08 when sense data was written), resid,
    /// duration, info (`SG_INFO_CHECK` when anything was not good).
    pub fn to_bytes(&self) -> [u8; 24] {
        let mut b = [0u8; 24];
        b[0] = self.status;
        b[1] = self.status >> 1;
        b[3] = self.sb_len_wr;
        let driver: u16 = if self.sb_len_wr > 0 { 0x08 } else { 0 };
        b[6..8].copy_from_slice(&driver.to_le_bytes());
        b[8..12].copy_from_slice(&self.resid.to_le_bytes());
        b[12..16].copy_from_slice(&self.duration_ms.to_le_bytes());
        let info: u32 = if self.status != 0 || self.sb_len_wr > 0 { 1 } else { 0 };
        b[16..20].copy_from_slice(&info.to_le_bytes());
        b
    }
}

/// SCSI status CHECK CONDITION.
pub const CHECK_CONDITION: u8 = 0x02;

/// An ATA PASS-THROUGH request taken from its CDB.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SatReq {
    /// The register set.
    pub tf: TaskFile,
    /// The SAT protocol field (3 non-data, 4 PIO data-in, 6 DMA, 10 UDMA data-in, ...).
    pub protocol: u8,
    /// `CK_COND`: return the registers as sense data even on success.
    pub ck_cond: bool,
    /// `T_DIR`: data from the device.
    pub from_dev: bool,
}

/// Why a CDB is not a request this layer runs: the sense it answers with.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SatErr {
    /// ILLEGAL REQUEST, INVALID FIELD IN CDB (0x24/0x00).
    InvalidField,
    /// ILLEGAL REQUEST, INVALID COMMAND OPERATION CODE (0x20/0x00).
    InvalidOpcode,
}

/// SCSI opcodes of the ATA PASS-THROUGH commands.
pub const ATA_16: u8 = 0x85;
/// ATA PASS-THROUGH (12).
pub const ATA_12: u8 = 0xA1;

/// Parses an `ATA_16` or `ATA_12` CDB. Data-out protocols (PIO data-out 5, UDMA data-out
/// 11) and the others that need more than this layer has (device reset 0/1, response
/// information 15) are invalid fields.
pub fn parse_sat(cdb: &[u8]) -> Result<SatReq, SatErr> {
    let Some(&opcode) = cdb.first() else { return Err(SatErr::InvalidOpcode) };
    let (protocol, flags, tf) = match opcode {
        ATA_16 if cdb.len() >= 16 => {
            let ext = cdb[1] & 1 != 0;
            let hi = |i: usize| if ext { cdb[i] as u64 } else { 0 };
            let tf = TaskFile {
                command: cdb[14],
                feature: (hi(3) as u16) << 8 | cdb[4] as u16,
                count: (hi(5) as u16) << 8 | cdb[6] as u16,
                lba: cdb[8] as u64 | (cdb[10] as u64) << 8 | (cdb[12] as u64) << 16 | hi(7) << 24 | hi(9) << 32 | hi(11) << 40,
                device: cdb[13],
                ext,
            };
            ((cdb[1] >> 1) & 0xF, cdb[2], tf)
        }
        ATA_12 if cdb.len() >= 12 => {
            let tf = TaskFile {
                command: cdb[9],
                feature: cdb[3] as u16,
                count: cdb[4] as u16,
                lba: cdb[5] as u64 | (cdb[6] as u64) << 8 | (cdb[7] as u64) << 16,
                device: cdb[8],
                ext: false,
            };
            ((cdb[1] >> 1) & 0xF, cdb[2], tf)
        }
        ATA_16 | ATA_12 => return Err(SatErr::InvalidField),
        _ => return Err(SatErr::InvalidOpcode),
    };
    let from_dev = flags & 0x08 != 0;
    match protocol {
        // non-data; PIO data-in, DMA, UDMA data-in, NCQ (FPDMA) read
        3 => {}
        4 | 6 | 10 | 12 if from_dev => {}
        _ => return Err(SatErr::InvalidField),
    }
    Ok(SatReq { tf, protocol, ck_cond: flags & 0x20 != 0, from_dev })
}

/// The data a request moves per its CDB's `T_LENGTH`/`BYTE_BLOCK` (and the count), for
/// checking against the header's `dxfer_len`: `None` if the CDB says no data.
pub fn sat_cdb_bytes(cdb: &[u8], tf: &TaskFile) -> Option<usize> {
    let flags = cdb.get(2).copied().unwrap_or(0);
    match flags & 3 {
        0 => None,
        // count in the count field: sectors when BYTE_BLOCK is set, else bytes
        2 => Some(if flags & 4 != 0 { tf.count as usize * 512 } else { tf.count as usize }),
        // in the features field
        1 => Some(if flags & 4 != 0 { tf.feature as usize * 512 } else { tf.feature as usize }),
        _ => Some(0),
    }
}

/// Descriptor-format sense data (`0x72`) with an ATA Status Return descriptor (SAT): the
/// registers a command left. `failed`: the command's error (sense key ABORTED COMMAND);
/// otherwise RECOVERED ERROR, "ATA PASS-THROUGH INFORMATION AVAILABLE" (0x00/0x1D) as a
/// `CK_COND` reply. 22 bytes.
pub fn sense_ata(out: &TaskOut, ext: bool, failed: bool) -> [u8; 22] {
    let mut s = [0u8; 22];
    s[0] = 0x72;
    if failed {
        s[1] = 0x0B; // ABORTED COMMAND
    } else {
        s[1] = 0x01; // RECOVERED ERROR
        s[3] = 0x1D;
    }
    s[7] = 14;
    let d = &mut s[8..];
    d[0] = 0x09;
    d[1] = 0x0C;
    d[2] = ext as u8;
    d[3] = out.error;
    d[4] = (out.count >> 8) as u8;
    d[5] = out.count as u8;
    d[6] = (out.lba >> 24) as u8;
    d[7] = out.lba as u8;
    d[8] = (out.lba >> 32) as u8;
    d[9] = (out.lba >> 8) as u8;
    d[10] = (out.lba >> 40) as u8;
    d[11] = (out.lba >> 16) as u8;
    d[12] = out.device;
    d[13] = out.status;
    s
}

/// Fixed-format sense data (`0x70`): sense key, ASC, ASCQ. 18 bytes.
pub fn sense_fixed(key: u8, asc: u8, ascq: u8) -> [u8; 18] {
    let mut s = [0u8; 18];
    s[0] = 0x70;
    s[2] = key;
    s[7] = 10;
    s[12] = asc;
    s[13] = ascq;
    s
}

/// The sense of a [`SatErr`].
pub fn sense_of(e: SatErr) -> [u8; 18] {
    match e {
        SatErr::InvalidField => sense_fixed(0x05, 0x24, 0x00),
        SatErr::InvalidOpcode => sense_fixed(0x05, 0x20, 0x00),
    }
}

/// What a disk tells the SCSI emulation about itself.
#[derive(Clone, Debug, Default)]
pub struct DiskFacts {
    /// Model (ATA: 40 characters at most).
    pub model: alloc::string::String,
    /// Serial number (may be empty).
    pub serial: alloc::string::String,
    /// Firmware revision (may be empty).
    pub revision: alloc::string::String,
    /// Bytes.
    pub bytes: u64,
    /// Logical sector size.
    pub sector_size: u32,
    /// Removable medium.
    pub removable: bool,
    /// An ATA disk (vendor "ATA", ATA PASS-THROUGH available) rather than a USB one.
    pub ata: bool,
}

/// `text` as a fixed-width ASCII field: printable bytes, space padded or cut.
fn field(text: &str, n: usize) -> Vec<u8> {
    let mut v: Vec<u8> = text.bytes().map(|c| if (0x20..0x7F).contains(&c) { c } else { b' ' }).take(n).collect();
    v.resize(n, b' ');
    v
}

/// The reply of the SCSI commands answered without the disk: `Ok(data)` (cut to the
/// allocation length by the caller) or the sense of a refusal. ATA PASS-THROUGH is not
/// one of them ([`parse_sat`]).
pub fn scsi_emulated(cdb: &[u8], d: &DiskFacts) -> Result<Vec<u8>, SatErr> {
    let Some(&opcode) = cdb.first() else { return Err(SatErr::InvalidOpcode) };
    match opcode {
        // TEST UNIT READY
        0x00 => Ok(Vec::new()),
        // REQUEST SENSE: no sense
        0x03 => Ok(sense_fixed(0, 0, 0).to_vec()),
        // INQUIRY
        0x12 if cdb.len() >= 6 => {
            let evpd = cdb[1] & 1 != 0;
            if !evpd {
                if cdb[2] != 0 {
                    return Err(SatErr::InvalidField);
                }
                let mut v = Vec::with_capacity(36);
                v.push(0x00); // direct-access block device
                v.push(if d.removable { 0x80 } else { 0 });
                v.push(0x06); // SPC-4
                v.push(0x02); // response data format 2
                v.push(31); // additional length
                v.extend_from_slice(&[0, 0, 0x02]); // CmdQue
                // A USB disk's model is INQUIRY's fields: vendor (8), space, product (16),
                // space, revision (4)
                let m = d.model.as_str();
                let (vendor, product, usb_rev) = if d.ata {
                    ("ATA", m, "")
                } else {
                    (m.get(..8).unwrap_or(m).trim(), m.get(9..25).or_else(|| m.get(9..)).unwrap_or("").trim(), m.get(26..30).unwrap_or("").trim())
                };
                v.extend_from_slice(&field(vendor, 8));
                v.extend_from_slice(&field(product, 16));
                let rev = if !d.revision.is_empty() { d.revision.as_str() } else if !usb_rev.is_empty() { usb_rev } else { "1.0" };
                // ATA disks: the last 4 characters of the firmware revision, as libata does
                let rev = if rev.len() > 4 { &rev[rev.len() - 4..] } else { rev };
                v.extend_from_slice(&field(rev, 4));
                return Ok(v);
            }
            match cdb[2] {
                // Supported VPD pages
                0x00 => Ok([0x00, 0x00, 0x00, 0x02, 0x00, 0x80].to_vec()),
                // Unit serial number
                0x80 => {
                    let serial = field(d.serial.trim(), d.serial.trim().len().min(20));
                    let mut v = alloc::vec![0x00, 0x80, 0x00, serial.len() as u8];
                    v.extend_from_slice(&serial);
                    Ok(v)
                }
                _ => Err(SatErr::InvalidField),
            }
        }
        // READ CAPACITY (10)
        0x25 => {
            let ss = d.sector_size.max(1) as u64;
            let last = (d.bytes / ss).saturating_sub(1).min(0xFFFF_FFFF) as u32;
            let mut v = Vec::with_capacity(8);
            v.extend_from_slice(&last.to_be_bytes());
            v.extend_from_slice(&(ss as u32).to_be_bytes());
            Ok(v)
        }
        // SERVICE ACTION IN (16): READ CAPACITY (16)
        0x9E if cdb.len() >= 16 && cdb[1] & 0x1F == 0x10 => {
            let ss = d.sector_size.max(1) as u64;
            let last = (d.bytes / ss).saturating_sub(1);
            let mut v = alloc::vec![0u8; 32];
            v[0..8].copy_from_slice(&last.to_be_bytes());
            v[8..12].copy_from_slice(&(ss as u32).to_be_bytes());
            // logical blocks per physical block exponent (4 KiB physical)
            v[13] = if ss < 4096 { (4096 / ss).trailing_zeros() as u8 } else { 0 };
            Ok(v)
        }
        _ => Err(SatErr::InvalidOpcode),
    }
}

/// The allocation length of an emulated command (how much of its reply the caller wants).
pub fn alloc_len(cdb: &[u8]) -> usize {
    match cdb.first() {
        Some(0x12) if cdb.len() >= 5 => u16::from_be_bytes([cdb[3], cdb[4]]) as usize,
        Some(0x03) if cdb.len() >= 5 => cdb[4] as usize,
        Some(0x25) => 8,
        Some(0x9E) if cdb.len() >= 14 => u32::from_be_bytes([cdb[10], cdb[11], cdb[12], cdb[13]]) as usize,
        _ => 0,
    }
}

// ---------------------------------------------------------------------------------------
// HDIO_DRIVE_CMD / HDIO_DRIVE_TASK (as libata's ata_cmd_ioctl and ata_task_ioctl)
// ---------------------------------------------------------------------------------------

/// `HDIO_DRIVE_CMD`'s `args[4]` (command, sector, feature, nsector) as a register set and
/// the bytes it reads (`512 * nsector`). SMART commands carry their count in nsector and
/// their log address in sector, with the SMART signature added; others their count in
/// sector.
pub fn drive_cmd(args: [u8; 4]) -> (TaskFile, usize) {
    let mut tf = TaskFile { command: args[0], feature: args[2] as u16, device: 0, ..Default::default() };
    if args[0] == op::SMART {
        tf.count = args[3] as u16;
        tf.lba = args[1] as u64 | smart::LBA_SIGNATURE;
    } else {
        tf.count = args[1] as u16;
    }
    (tf, args[3] as usize * 512)
}

/// The `args[4]` a finished `HDIO_DRIVE_CMD` returns: status, error, count.
pub fn drive_cmd_reply(out: &TaskOut) -> [u8; 4] {
    [out.status, out.error, out.count as u8, 0]
}

/// `HDIO_DRIVE_TASK`'s `args[7]` (command, feature, nsector, sector, lcyl, hcyl, select):
/// a non-data command.
pub fn drive_task(args: [u8; 7]) -> TaskFile {
    TaskFile {
        command: args[0],
        feature: args[1] as u16,
        count: args[2] as u16,
        lba: args[3] as u64 | (args[4] as u64) << 8 | (args[5] as u64) << 16,
        device: args[6],
        ext: false,
    }
}

/// The `args[7]` a finished `HDIO_DRIVE_TASK` returns: status, error, nsector, sector,
/// lcyl, hcyl, select.
pub fn drive_task_reply(out: &TaskOut) -> [u8; 7] {
    [out.status, out.error, out.count as u8, out.lba as u8, (out.lba >> 8) as u8, (out.lba >> 16) as u8, out.device]
}

/// The ATA strings of IDENTIFY data (words `at..at + n/2`, two characters per word, high
/// byte first), trimmed.
pub fn id_string(id: &[u8], word: usize, chars: usize) -> alloc::string::String {
    let mut s = alloc::string::String::new();
    for i in 0..chars / 2 {
        let o = (word + i) * 2;
        if o + 1 >= id.len() {
            break;
        }
        for c in [id[o + 1], id[o]] {
            s.push(if (0x20..0x7F).contains(&c) { c as char } else { ' ' });
        }
    }
    alloc::string::String::from(s.trim())
}
