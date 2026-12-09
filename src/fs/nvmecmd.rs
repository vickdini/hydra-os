//! # NVMe commands: the admin pass-through allow list and the queue logic (wave15 GE)
//!
//! The diagnostics tools talk to an NVMe disk with admin commands (`smartctl -a /dev/nvme0`,
//! `nvme smart-log`, `nvme list`): Identify, Get Log Page, Get Features, through the Linux
//! ioctls `NVME_IOCTL_ADMIN_CMD` and `NVME_IOCTL_ADMIN64_CMD`. This file holds the plain
//! logic the kernel's Linux layer and the NVMe driver (`userland/drivers/nvme-driver`)
//! share:
//!
//! - the **allow list** ([`allowed`]): Identify (any CNS: it only reads), Get Log Page for
//!   the error information, SMART / health, firmware slot, commands supported and device
//!   self-test logs (log specific field 0), Get Features (any feature, any select).
//!   Everything else (Format, Sanitize, firmware download and commit, Set Features, Device
//!   Self-test, namespace management, security send/receive, vendor commands) is refused
//!   (`EPERM`) until the diagnostics stick's phase D3 adds warning prompts. The driver
//!   checks every command against it; so does the kernel before sending one;
//! - the request as it travels in the driver's window ([`AdminCmd`], see `MSG_BLOCK_NVME`
//!   in `ipc/protocol.rs`) and the completion that comes back ([`AdminOut`]);
//! - the Linux side: `struct nvme_passthru_cmd` and `nvme_passthru_cmd64` ([`parse_passthru`]);
//! - the queue rings ([`Ring`]: head, tail, the phase bit and its wrap-around), the
//!   completion entry ([`Cqe`]) and the check that a completion is the one waited for
//!   ([`Cqe::matches`]: a controller that writes a bad command ID, queue ID or phase must
//!   not make the driver use a stray entry), the PRP pointers of a contiguous buffer
//!   ([`prps`]) and the Identify data the driver uses ([`CtrlInfo`], [`NsInfo`]).
//!
//! Plain Rust (`core` + `alloc`): the kernel uses it as `crate::fs::nvmecmd`, the NVMe
//! driver and the host tests (`tests/host-w15-e`) include it with `#[path]`.

#![allow(dead_code)]
#![allow(missing_docs)] // (the fields are the NVMe specification's, named as there)

use alloc::string::String;

/// `EPERM`: the command is not on the allow list.
pub const EPERM: i64 = -1;
/// `EINVAL`: a malformed request.
pub const EINVAL: i64 = -22;
/// `EFAULT`.
pub const EFAULT: i64 = -14;

/// Window offset of the request ([`AdminCmd::to_bytes`], 32 bytes).
pub const WIN_CMD: usize = 0;
/// Window offset of the completion ([`AdminOut::to_bytes`], 16 bytes).
pub const WIN_OUT: usize = 64;
/// Window offset of the data the command reads.
pub const WIN_DATA: usize = 4096;
/// Most data one pass-through command may read.
pub const DATA_MAX: usize = 64 * 1024;

/// Admin command opcodes.
pub mod op {
    /// Get Log Page.
    pub const GET_LOG_PAGE: u8 = 0x02;
    /// Identify.
    pub const IDENTIFY: u8 = 0x06;
    /// Get Features.
    pub const GET_FEATURES: u8 = 0x0A;
    // Used by the driver itself, never passed through
    /// Delete I/O Submission Queue.
    pub const DELETE_SQ: u8 = 0x00;
    /// Create I/O Submission Queue.
    pub const CREATE_SQ: u8 = 0x01;
    /// Delete I/O Completion Queue.
    pub const DELETE_CQ: u8 = 0x04;
    /// Create I/O Completion Queue.
    pub const CREATE_CQ: u8 = 0x05;
    /// Abort.
    pub const ABORT: u8 = 0x08;
    /// Set Features (refused for callers).
    pub const SET_FEATURES: u8 = 0x09;
    /// Asynchronous Event Request.
    pub const ASYNC_EVENT: u8 = 0x0C;
    /// Namespace Management (refused).
    pub const NS_MGMT: u8 = 0x0D;
    /// Firmware Commit (refused).
    pub const FW_COMMIT: u8 = 0x10;
    /// Firmware Image Download (refused).
    pub const FW_DOWNLOAD: u8 = 0x11;
    /// Device Self-test (refused until D3).
    pub const SELF_TEST: u8 = 0x14;
    /// Format NVM (refused).
    pub const FORMAT: u8 = 0x80;
    /// Security Send (refused).
    pub const SECURITY_SEND: u8 = 0x81;
    /// Security Receive (refused).
    pub const SECURITY_RECV: u8 = 0x82;
    /// Sanitize (refused).
    pub const SANITIZE: u8 = 0x84;
}

/// I/O command opcodes (the driver's own reads and writes).
pub mod io {
    /// Flush.
    pub const FLUSH: u8 = 0x00;
    /// Write.
    pub const WRITE: u8 = 0x01;
    /// Read.
    pub const READ: u8 = 0x02;
}

/// Log page identifiers on the allow list.
pub mod log {
    /// Error Information.
    pub const ERROR: u8 = 0x01;
    /// SMART / Health Information.
    pub const SMART: u8 = 0x02;
    /// Firmware Slot Information.
    pub const FW_SLOT: u8 = 0x03;
    /// Commands Supported and Effects.
    pub const EFFECTS: u8 = 0x05;
    /// Device Self-test.
    pub const SELF_TEST: u8 = 0x06;
}

/// Identify CNS values the driver uses.
pub mod cns {
    /// Identify Namespace.
    pub const NAMESPACE: u8 = 0x00;
    /// Identify Controller.
    pub const CONTROLLER: u8 = 0x01;
    /// Active Namespace ID list.
    pub const ACTIVE_NS: u8 = 0x02;
    /// Namespace Identification Descriptor list.
    pub const NS_DESC: u8 = 0x03;
}

/// The Linux ioctl numbers (`linux/nvme_ioctl.h`).
pub const NVME_IOCTL_ID: u64 = 0x4E40;
/// `_IOWR('N', 0x41, struct nvme_admin_cmd)` (72 bytes).
pub const NVME_IOCTL_ADMIN_CMD: u64 = 0xC048_4E41;
/// `_IOW('N', 0x42, struct nvme_user_io)` (44 bytes): refused.
pub const NVME_IOCTL_SUBMIT_IO: u64 = 0x402C_4E42;
/// `_IOWR('N', 0x43, struct nvme_passthru_cmd)`: refused.
pub const NVME_IOCTL_IO_CMD: u64 = 0xC048_4E43;
/// `_IO('N', 0x44)`: refused.
pub const NVME_IOCTL_RESET: u64 = 0x4E44;
/// `_IO('N', 0x45)`: refused.
pub const NVME_IOCTL_SUBSYS_RESET: u64 = 0x4E45;
/// `_IO('N', 0x46)`: refused.
pub const NVME_IOCTL_RESCAN: u64 = 0x4E46;
/// `_IOWR('N', 0x47, struct nvme_passthru_cmd64)` (80 bytes).
pub const NVME_IOCTL_ADMIN64_CMD: u64 = 0xC050_4E47;
/// `_IOWR('N', 0x48, struct nvme_passthru_cmd64)`: refused.
pub const NVME_IOCTL_IO64_CMD: u64 = 0xC050_4E48;
/// `_IOWR('N', 0x49, struct nvme_passthru_cmd64)`: refused.
pub const NVME_IOCTL_IO64_CMD_VEC: u64 = 0xC050_4E49;

/// Whether `cmd` is one of the NVMe ioctls (answered or refused by the NVMe code).
pub fn claims(cmd: u64) -> bool {
    matches!(
        cmd,
        NVME_IOCTL_ID
            | NVME_IOCTL_ADMIN_CMD
            | NVME_IOCTL_SUBMIT_IO
            | NVME_IOCTL_IO_CMD
            | NVME_IOCTL_RESET
            | NVME_IOCTL_SUBSYS_RESET
            | NVME_IOCTL_RESCAN
            | NVME_IOCTL_ADMIN64_CMD
            | NVME_IOCTL_IO64_CMD
            | NVME_IOCTL_IO64_CMD_VEC
    )
}

/// One admin command as a caller asks for it: the opcode, the namespace and command dwords
/// 10 to 15. The driver builds the rest of the submission entry itself (its own command
/// ID, the data pointers, no metadata, no fused operation, PRPs only).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct AdminCmd {
    pub opcode: u8,
    pub nsid: u32,
    pub cdw10: u32,
    pub cdw11: u32,
    pub cdw12: u32,
    pub cdw13: u32,
    pub cdw14: u32,
    pub cdw15: u32,
}

impl AdminCmd {
    /// The 32 bytes as they travel in the window: opcode at 0, nsid at 4, cdw10..15 at 8.
    pub fn to_bytes(&self) -> [u8; 32] {
        let mut b = [0u8; 32];
        b[0] = self.opcode;
        b[4..8].copy_from_slice(&self.nsid.to_le_bytes());
        for (i, v) in [self.cdw10, self.cdw11, self.cdw12, self.cdw13, self.cdw14, self.cdw15].iter().enumerate() {
            b[8 + i * 4..12 + i * 4].copy_from_slice(&v.to_le_bytes());
        }
        b
    }

    /// The command from its window bytes (`None` if fewer than 32 or the reserved bytes are
    /// not zero).
    pub fn from_bytes(b: &[u8]) -> Option<Self> {
        if b.len() < 32 || b[1..4].iter().any(|&x| x != 0) {
            return None;
        }
        let d = |i: usize| u32::from_le_bytes([b[i], b[i + 1], b[i + 2], b[i + 3]]);
        Some(Self { opcode: b[0], nsid: d(4), cdw10: d(8), cdw11: d(12), cdw12: d(16), cdw13: d(20), cdw14: d(24), cdw15: d(28) })
    }

    /// Identify with `cns` for namespace `nsid`.
    pub fn identify(cns: u8, nsid: u32) -> Self {
        Self { opcode: op::IDENTIFY, nsid, cdw10: cns as u32, ..Default::default() }
    }

    /// Get Log Page `lid` of `bytes` bytes (a multiple of 4) at byte `offset`.
    pub fn get_log(lid: u8, nsid: u32, bytes: usize, offset: u64) -> Self {
        let numd = (bytes / 4).saturating_sub(1) as u32;
        Self {
            opcode: op::GET_LOG_PAGE,
            nsid,
            cdw10: lid as u32 | (numd & 0xFFFF) << 16,
            cdw11: numd >> 16,
            cdw12: offset as u32,
            cdw13: (offset >> 32) as u32,
            ..Default::default()
        }
    }
}

/// What a command left: completion dword 0 (the command's result) and the status field
/// (status code type and code, `More` and `Do Not Retry` bits: the completion's dword 3
/// bits 17..31 shifted down, as Linux's ioctls return it).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct AdminOut {
    pub result: u32,
    pub status: u16,
}

impl AdminOut {
    /// The 16 bytes in the window: result at 0, status at 4.
    pub fn to_bytes(&self) -> [u8; 16] {
        let mut b = [0u8; 16];
        b[0..4].copy_from_slice(&self.result.to_le_bytes());
        b[4..6].copy_from_slice(&self.status.to_le_bytes());
        b
    }

    pub fn from_bytes(b: &[u8]) -> Option<Self> {
        if b.len() < 16 {
            return None;
        }
        Some(Self { result: u32::from_le_bytes([b[0], b[1], b[2], b[3]]), status: u16::from_le_bytes([b[4], b[5]]) })
    }
}

/// The name of an admin command, for log lines.
pub fn name(c: &AdminCmd) -> &'static str {
    match c.opcode {
        op::GET_LOG_PAGE => "GET LOG PAGE",
        op::IDENTIFY => "IDENTIFY",
        op::GET_FEATURES => "GET FEATURES",
        op::SET_FEATURES => "SET FEATURES",
        op::SELF_TEST => "DEVICE SELF-TEST",
        op::FORMAT => "FORMAT NVM",
        op::SANITIZE => "SANITIZE",
        op::FW_COMMIT => "FIRMWARE COMMIT",
        op::FW_DOWNLOAD => "FIRMWARE DOWNLOAD",
        op::NS_MGMT => "NAMESPACE MANAGEMENT",
        op::SECURITY_SEND => "SECURITY SEND",
        op::SECURITY_RECV => "SECURITY RECEIVE",
        op::CREATE_SQ | op::CREATE_CQ | op::DELETE_SQ | op::DELETE_CQ => "QUEUE MANAGEMENT",
        op::ABORT => "ABORT",
        op::ASYNC_EVENT => "ASYNC EVENT REQUEST",
        0xC0..=0xFF => "VENDOR COMMAND",
        _ => "ADMIN COMMAND",
    }
}

/// Bytes a Get Log Page command reads (its 0's based dword count).
pub fn log_bytes(c: &AdminCmd) -> usize {
    let numd = (c.cdw10 >> 16) as usize | ((c.cdw11 & 0xFFFF) as usize) << 16;
    (numd + 1) * 4
}

/// Whether admin command `c` may reach a disk, and the bytes it reads from the controller
/// (`room`: the caller's buffer; a command that would read more is refused as malformed).
///
/// # Errors
/// `EPERM` for a command not on the allow list, `EINVAL` for one that does not fit.
pub fn allowed(c: &AdminCmd, room: usize) -> Result<usize, i64> {
    let room = room.min(DATA_MAX);
    match c.opcode {
        // Identify: 4 KiB of data structure, whatever the CNS (it reads only). Linux lets a
        // caller give a smaller buffer; the driver reads the 4 KiB and hands back `room`
        op::IDENTIFY => {
            if room == 0 {
                return Err(EINVAL);
            }
            Ok(4096)
        }
        op::GET_LOG_PAGE => {
            let lid = c.cdw10 as u8;
            let lsp = (c.cdw10 >> 8) & 0x7F;
            if !matches!(lid, log::ERROR | log::SMART | log::FW_SLOT | log::EFFECTS | log::SELF_TEST) || lsp != 0 {
                return Err(EPERM);
            }
            let n = log_bytes(c);
            if n > room {
                return Err(EINVAL);
            }
            Ok(n)
        }
        // Get Features: any feature (1..=0x7F, the standard ones), any select (current,
        // default, saved, supported capabilities); the data some return (at most 4 KiB)
        op::GET_FEATURES => {
            let fid = c.cdw10 as u8;
            if fid == 0 || fid >= 0x80 {
                return Err(EPERM);
            }
            Ok(room.min(4096))
        }
        _ => Err(EPERM),
    }
}

/// A Linux `struct nvme_passthru_cmd` (72 bytes) or `nvme_passthru_cmd64` (80 bytes).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Passthru {
    pub cmd: AdminCmd,
    pub flags: u8,
    pub addr: u64,
    pub data_len: u32,
    pub metadata: u64,
    pub metadata_len: u32,
    pub timeout_ms: u32,
}

/// Size of `struct nvme_passthru_cmd` (`wide`: `nvme_passthru_cmd64`).
pub fn passthru_len(wide: bool) -> usize {
    if wide { 80 } else { 72 }
}

/// Byte offset of the `result` field (u32 in the narrow form, u64 in the wide one).
pub fn result_offset(wide: bool) -> usize {
    if wide { 72 } else { 68 }
}

/// Parses a pass-through structure. Metadata buffers, fused operations and SGLs (the
/// `flags` field) are refused (`EINVAL`), as is a data length over [`DATA_MAX`].
pub fn parse_passthru(b: &[u8], wide: bool) -> Result<Passthru, i64> {
    if b.len() < passthru_len(wide) {
        return Err(EFAULT);
    }
    let d = |i: usize| u32::from_le_bytes([b[i], b[i + 1], b[i + 2], b[i + 3]]);
    let q = |i: usize| d(i) as u64 | (d(i + 4) as u64) << 32;
    let p = Passthru {
        cmd: AdminCmd { opcode: b[0], nsid: d(4), cdw10: d(40), cdw11: d(44), cdw12: d(48), cdw13: d(52), cdw14: d(56), cdw15: d(60) },
        flags: b[1],
        metadata: q(16),
        addr: q(24),
        metadata_len: d(32),
        data_len: d(36),
        timeout_ms: d(64),
    };
    if p.flags != 0 || p.metadata != 0 || p.metadata_len != 0 || p.data_len as usize > DATA_MAX || (p.data_len != 0 && p.addr == 0) {
        return Err(EINVAL);
    }
    Ok(p)
}

/// A completion queue entry.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Cqe {
    pub dw0: u32,
    pub sq_head: u16,
    pub sq_id: u16,
    pub cid: u16,
    pub phase: bool,
    /// Status field (dword 3 bits 17..31).
    pub status: u16,
}

impl Cqe {
    /// The entry from its 16 bytes.
    pub fn from_bytes(b: &[u8; 16]) -> Self {
        let d = |i: usize| u32::from_le_bytes([b[i], b[i + 1], b[i + 2], b[i + 3]]);
        let (dw2, dw3) = (d(8), d(12));
        Self { dw0: d(0), sq_head: dw2 as u16, sq_id: (dw2 >> 16) as u16, cid: dw3 as u16, phase: dw3 & (1 << 16) != 0, status: (dw3 >> 17) as u16 }
    }

    /// Whether this entry completes command `cid` of submission queue `sq_id` (an entry
    /// whose phase is current but which names another command or queue is a stray: a
    /// broken or hostile controller's, never taken for the one waited for).
    pub fn matches(&self, cid: u16, sq_id: u16) -> bool {
        self.cid == cid && self.sq_id == sq_id
    }

    /// Status code type (bits 8..10 of the status field) and code (bits 0..7).
    pub fn code(&self) -> (u8, u8) {
        (((self.status >> 8) & 7) as u8, self.status as u8)
    }

    /// Whether the command succeeded.
    pub fn ok(&self) -> bool {
        self.status & 0x7FF == 0
    }
}

/// One side of a queue: a ring of `size` entries. A submission queue's tail is what the
/// host writes; a completion queue's head is what the host reads, with the phase bit that
/// flips each time the ring wraps (an entry is new while its phase bit equals [`Ring::phase`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Ring {
    pub size: u16,
    pub at: u16,
    pub phase: bool,
}

impl Ring {
    /// A fresh ring (completion queues start expecting phase 1).
    pub fn new(size: u16) -> Self {
        Self { size: size.max(2), at: 0, phase: true }
    }

    /// Moves to the next entry, flipping the phase when the ring wraps.
    pub fn advance(&mut self) {
        self.at += 1;
        if self.at >= self.size {
            self.at = 0;
            self.phase = !self.phase;
        }
    }

    /// The entry after `at` (no phase).
    pub fn next(&self) -> u16 {
        if self.at + 1 >= self.size { 0 } else { self.at + 1 }
    }

    /// Whether a submission queue with this tail and the controller's reported `head` is
    /// full (one entry is always left empty).
    pub fn full(&self, head: u16) -> bool {
        self.next() == head
    }
}

/// Byte offset of a doorbell register: submission queue `qid`'s tail (`cq`: completion
/// queue `qid`'s head) with doorbell stride `dstrd` (`CAP.DSTRD`).
pub fn doorbell(qid: u16, cq: bool, dstrd: u8) -> usize {
    0x1000 + (2 * qid as usize + cq as usize) * (4usize << dstrd)
}

/// PRP entries for `len` bytes at device address `base` (4 KiB aligned, contiguous):
/// `(prp1, prp2, list)` where `list` holds the PRP list's entries when more than two pages
/// are needed (it then goes into a page of its own at `list_at`, which `prp2` points to).
pub fn prps(base: u64, len: usize, list_at: u64) -> (u64, u64, alloc::vec::Vec<u64>) {
    let pages = len.div_ceil(4096).max(1);
    match pages {
        1 => (base, 0, alloc::vec::Vec::new()),
        2 => (base, base + 4096, alloc::vec::Vec::new()),
        n => (base, list_at, (1..n).map(|k| base + 4096 * k as u64).collect()),
    }
}

/// What the driver needs from Identify Controller.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CtrlInfo {
    pub vid: u16,
    pub serial: String,
    pub model: String,
    pub firmware: String,
    /// Maximum data transfer size: 2^mdts minimum pages (0: no limit).
    pub mdts: u8,
    pub cntlid: u16,
    /// Number of namespaces.
    pub nn: u32,
    /// Optional admin command support (bit 1 Format, bit 2 firmware, bit 4 self-test).
    pub oacs: u16,
    /// Error log page entries, 0's based.
    pub elpe: u8,
    /// Log page attributes.
    pub lpa: u8,
    /// Warning and critical composite temperature thresholds (kelvin).
    pub wctemp: u16,
    pub cctemp: u16,
    pub subnqn: String,
}

/// An ASCII field of an Identify structure, trailing spaces and zeros dropped.
fn text(b: &[u8]) -> String {
    let s: String = b.iter().map(|&c| if (0x20..0x7F).contains(&c) { c as char } else { ' ' }).collect();
    String::from(s.trim_end())
}

impl CtrlInfo {
    /// Parses Identify Controller (`None` if shorter than 4 KiB).
    pub fn parse(d: &[u8]) -> Option<Self> {
        if d.len() < 4096 {
            return None;
        }
        let w = |i: usize| u16::from_le_bytes([d[i], d[i + 1]]);
        Some(Self {
            vid: w(0),
            serial: text(&d[4..24]),
            model: text(&d[24..64]),
            firmware: text(&d[64..72]),
            mdts: d[77],
            cntlid: w(78),
            oacs: w(256),
            elpe: d[262],
            lpa: d[261],
            wctemp: w(266),
            cctemp: w(268),
            nn: u32::from_le_bytes([d[516], d[517], d[518], d[519]]),
            subnqn: {
                let n = &d[768..1024];
                let end = n.iter().position(|&c| c == 0).unwrap_or(n.len());
                text(&n[..end])
            },
        })
    }

    /// Largest transfer in bytes (`mps`: the memory page size in use, 4 KiB), at most `cap`.
    pub fn max_transfer(&self, cap: usize) -> usize {
        if self.mdts == 0 || self.mdts >= 20 {
            return cap;
        }
        (4096usize << self.mdts).min(cap)
    }
}

/// What the driver needs from Identify Namespace.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct NsInfo {
    /// Size in logical blocks.
    pub blocks: u64,
    /// Logical block size in bytes.
    pub block_size: u32,
    /// Metadata bytes per block in the format in use (the driver uses only formats without).
    pub meta: u16,
}

impl NsInfo {
    /// Parses Identify Namespace (`None` for an inactive namespace: size 0, or a format the
    /// driver cannot use).
    pub fn parse(d: &[u8]) -> Option<Self> {
        if d.len() < 4096 {
            return None;
        }
        let blocks = u64::from_le_bytes(d[0..8].try_into().ok()?);
        let nlbaf = d[25] as usize;
        let flbas = d[26];
        let fmt = (flbas & 0x0F) as usize | ((flbas >> 5) & 3) as usize * 16;
        if fmt > nlbaf || blocks == 0 {
            return None;
        }
        let f = 128 + fmt * 4;
        let meta = u16::from_le_bytes([d[f], d[f + 1]]);
        let lbads = d[f + 2];
        if !(9..=12).contains(&lbads) {
            return None;
        }
        Some(Self { blocks, block_size: 1 << lbads, meta })
    }
}

/// The active namespace IDs of an Active Namespace ID list (zero ends it).
pub fn ns_list(d: &[u8]) -> alloc::vec::Vec<u32> {
    d.chunks_exact(4).map(|c| u32::from_le_bytes([c[0], c[1], c[2], c[3]])).take_while(|&n| n != 0).take(1024).collect()
}

/// The composite temperature of a SMART / Health log page (kelvin; 0 if too short).
pub fn smart_temperature(d: &[u8]) -> u16 {
    if d.len() < 3 { 0 } else { u16::from_le_bytes([d[1], d[2]]) }
}
