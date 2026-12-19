//! # The device-mapper control interface's layout (wave 20, group 20-K)
//!
//! `/dev/mapper/control`'s ioctls carry a `struct dm_ioctl` (312 bytes) followed by the
//! command's data (`include/uapi/linux/dm-ioctl.h`). This module reads and writes that layout:
//! the header, the target specifications of `DM_TABLE_LOAD`, and the result records of
//! `DM_LIST_DEVICES`, `DM_LIST_VERSIONS`, `DM_TABLE_DEPS` and `DM_TABLE_STATUS`, with Linux's
//! alignment (8 bytes) and its "buffer full" rule (the caller retries with a larger buffer).
//! Pure code, host-tested (`tests/host-w20-k`).

use alloc::string::String;
use alloc::vec::Vec;

/// `sizeof(struct dm_ioctl)`.
pub const HEADER: usize = 312;
/// `sizeof(struct dm_target_spec)`.
pub const SPEC: usize = 40;
/// `DM_NAME_LEN`.
pub const NAME_LEN: usize = 128;
/// `DM_UUID_LEN`.
pub const UUID_LEN: usize = 129;
/// The interface version Hydra speaks (Linux 6.16's).
pub const VERSION: [u32; 3] = [4, 50, 0];
/// The largest parameter block taken.
pub const MAX_DATA: usize = 1 << 20;

/// The ioctl type byte.
pub const DM_IOCTL: u64 = 0xfd;
/// Command `DM_VERSION` (`_IOC_NR`).
pub const CMD_VERSION: u32 = 0;
/// Command `DM_REMOVE_ALL` (`_IOC_NR`).
pub const CMD_REMOVE_ALL: u32 = 1;
/// Command `DM_LIST_DEVICES` (`_IOC_NR`).
pub const CMD_LIST_DEVICES: u32 = 2;
/// Command `DM_DEV_CREATE` (`_IOC_NR`).
pub const CMD_DEV_CREATE: u32 = 3;
/// Command `DM_DEV_REMOVE` (`_IOC_NR`).
pub const CMD_DEV_REMOVE: u32 = 4;
/// Command `DM_DEV_RENAME` (`_IOC_NR`).
pub const CMD_DEV_RENAME: u32 = 5;
/// Command `DM_DEV_SUSPEND` (`_IOC_NR`).
pub const CMD_DEV_SUSPEND: u32 = 6;
/// Command `DM_DEV_STATUS` (`_IOC_NR`).
pub const CMD_DEV_STATUS: u32 = 7;
/// Command `DM_DEV_WAIT` (`_IOC_NR`).
pub const CMD_DEV_WAIT: u32 = 8;
/// Command `DM_TABLE_LOAD` (`_IOC_NR`).
pub const CMD_TABLE_LOAD: u32 = 9;
/// Command `DM_TABLE_CLEAR` (`_IOC_NR`).
pub const CMD_TABLE_CLEAR: u32 = 10;
/// Command `DM_TABLE_DEPS` (`_IOC_NR`).
pub const CMD_TABLE_DEPS: u32 = 11;
/// Command `DM_TABLE_STATUS` (`_IOC_NR`).
pub const CMD_TABLE_STATUS: u32 = 12;
/// Command `DM_LIST_VERSIONS` (`_IOC_NR`).
pub const CMD_LIST_VERSIONS: u32 = 13;
/// Command `DM_TARGET_MSG` (`_IOC_NR`).
pub const CMD_TARGET_MSG: u32 = 14;
/// Command `DM_DEV_SET_GEOMETRY` (`_IOC_NR`).
pub const CMD_DEV_SET_GEOMETRY: u32 = 15;
/// Command `DM_DEV_ARM_POLL` (`_IOC_NR`).
pub const CMD_DEV_ARM_POLL: u32 = 16;
/// Command `DM_GET_TARGET_VERSION` (`_IOC_NR`).
pub const CMD_GET_TARGET_VERSION: u32 = 17;

/// `DM_READONLY_FLAG`.
pub const READONLY_FLAG: u32 = 1 << 0;
/// `DM_SUSPEND_FLAG`.
pub const SUSPEND_FLAG: u32 = 1 << 1;
/// `DM_PERSISTENT_DEV_FLAG`.
pub const PERSISTENT_DEV_FLAG: u32 = 1 << 3;
/// `DM_STATUS_TABLE_FLAG`.
pub const STATUS_TABLE_FLAG: u32 = 1 << 4;
/// `DM_ACTIVE_PRESENT_FLAG`.
pub const ACTIVE_PRESENT_FLAG: u32 = 1 << 5;
/// `DM_INACTIVE_PRESENT_FLAG`.
pub const INACTIVE_PRESENT_FLAG: u32 = 1 << 6;
/// `DM_BUFFER_FULL_FLAG`.
pub const BUFFER_FULL_FLAG: u32 = 1 << 8;
/// `DM_QUERY_INACTIVE_TABLE_FLAG`.
pub const QUERY_INACTIVE_TABLE_FLAG: u32 = 1 << 12;
/// `DM_UEVENT_GENERATED_FLAG`.
pub const UEVENT_GENERATED_FLAG: u32 = 1 << 13;
/// `DM_UUID_FLAG`.
pub const UUID_FLAG: u32 = 1 << 14;
/// `DM_SECURE_DATA_FLAG`.
pub const SECURE_DATA_FLAG: u32 = 1 << 15;
/// `DM_DEFERRED_REMOVE`.
pub const DEFERRED_REMOVE: u32 = 1 << 17;

/// `DM_NAME_LIST_FLAG_HAS_UUID` (a `dm_name_list` record's flags).
pub const NAME_LIST_FLAG_HAS_UUID: u32 = 1;
/// `DM_NAME_LIST_FLAG_DOESNT_HAVE_UUID` (a `dm_name_list` record's flags).
pub const NAME_LIST_FLAG_DOESNT_HAVE_UUID: u32 = 2;

/// The command number of ioctl request `cmd` if it is a device-mapper one (`_IOWR(0xfd, n,
/// struct dm_ioctl)`; the size field is not checked, as Linux does not).
pub fn command(cmd: u64) -> Option<u32> {
    if (cmd >> 8) & 0xff == DM_IOCTL {
        Some((cmd & 0xff) as u32)
    } else {
        None
    }
}

/// `struct dm_ioctl`'s fields.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Header {
    /// Interface version (in: the caller's; out: the kernel's).
    pub version: [u32; 3],
    /// Bytes of the whole block, header included.
    pub data_size: u32,
    /// Where the command's data starts.
    pub data_start: u32,
    /// Targets (in: of a table load; out: of the table).
    pub target_count: u32,
    /// Openers of the device (out).
    pub open_count: i32,
    /// `DM_*_FLAG` bits.
    pub flags: u32,
    /// Event number (in: the udev cookie of create/remove/rename/resume).
    pub event_nr: u32,
    /// The device's number (`stat` encoding).
    pub dev: u64,
    /// Device name.
    pub name: String,
    /// Device UUID.
    pub uuid: String,
}

fn u32_at(b: &[u8], at: usize) -> u32 {
    u32::from_le_bytes([b[at], b[at + 1], b[at + 2], b[at + 3]])
}

fn u64_at(b: &[u8], at: usize) -> u64 {
    let mut a = [0u8; 8];
    a.copy_from_slice(&b[at..at + 8]);
    u64::from_le_bytes(a)
}

/// A NUL-terminated string in `b` (all of it when there is no NUL); `None` when not UTF-8.
pub fn cstr(b: &[u8]) -> Option<String> {
    let n = b.iter().position(|&c| c == 0).unwrap_or(b.len());
    core::str::from_utf8(&b[..n]).ok().map(String::from)
}

/// Reads the header of `b` (at least [`HEADER`] bytes). Names that are not NUL-terminated
/// within their fields or not UTF-8 are refused (`EINVAL`).
pub fn parse_header(b: &[u8]) -> Result<Header, i64> {
    if b.len() < HEADER {
        return Err(-22);
    }
    let name_f = &b[48..48 + NAME_LEN];
    let uuid_f = &b[176..176 + UUID_LEN];
    if !name_f.contains(&0) || !uuid_f.contains(&0) {
        return Err(-22);
    }
    Ok(Header {
        version: [u32_at(b, 0), u32_at(b, 4), u32_at(b, 8)],
        data_size: u32_at(b, 12),
        data_start: u32_at(b, 16),
        target_count: u32_at(b, 20),
        open_count: u32_at(b, 24) as i32,
        flags: u32_at(b, 28),
        event_nr: u32_at(b, 32),
        dev: u64_at(b, 40),
        name: cstr(name_f).ok_or(-22i64)?,
        uuid: cstr(uuid_f).ok_or(-22i64)?,
    })
}

/// Writes `h` into the first [`HEADER`] bytes of `b` (names cut to their fields).
pub fn write_header(b: &mut [u8], h: &Header) {
    for (i, v) in h.version.iter().enumerate() {
        b[4 * i..4 * i + 4].copy_from_slice(&v.to_le_bytes());
    }
    b[12..16].copy_from_slice(&h.data_size.to_le_bytes());
    b[16..20].copy_from_slice(&h.data_start.to_le_bytes());
    b[20..24].copy_from_slice(&h.target_count.to_le_bytes());
    b[24..28].copy_from_slice(&h.open_count.to_le_bytes());
    b[28..32].copy_from_slice(&h.flags.to_le_bytes());
    b[32..36].copy_from_slice(&h.event_nr.to_le_bytes());
    b[36..40].fill(0);
    b[40..48].copy_from_slice(&h.dev.to_le_bytes());
    let put = |f: &mut [u8], s: &str| {
        f.fill(0);
        let n = s.len().min(f.len() - 1);
        f[..n].copy_from_slice(&s.as_bytes()[..n]);
    };
    put(&mut b[48..48 + NAME_LEN], &h.name);
    put(&mut b[176..176 + UUID_LEN], &h.uuid);
}

/// Whether `name` may name a mapped device (Linux: not empty, no `/`, shorter than the field;
/// `.` and `..` are refused too, they would make no `/dev/mapper` entry).
pub fn valid_name(name: &str) -> bool {
    !name.is_empty() && name.len() < NAME_LEN && !name.contains('/') && name != "." && name != ".." && !name.chars().any(|c| c.is_control())
}

/// Whether `uuid` may be a device's UUID (printable text shorter than the field). Review 1:
/// no `/` either (Linux takes one, and udev escapes it in `/dev/disk/by-id/dm-uuid-*`; here
/// the kernel makes that link, and cryptsetup and LVM never put one in a UUID).
pub fn valid_uuid(uuid: &str) -> bool {
    uuid.len() < UUID_LEN && !uuid.contains('/') && !uuid.chars().any(|c| c.is_control())
}

/// One `DM_TABLE_LOAD` target: start, length, type, parameters.
pub type RawTarget = (u64, u64, String, String);

/// The `count` target specifications of a `DM_TABLE_LOAD` buffer `b` (the whole parameter
/// block, header included): the first at `data_start`, each next `next` bytes after the
/// previous (8-byte aligned), each followed by its NUL-terminated parameter string.
pub fn parse_targets(b: &[u8], data_start: usize, count: u32) -> Result<Vec<RawTarget>, i64> {
    let end = b.len();
    let mut at = data_start;
    let mut out = Vec::new();
    if count == 0 {
        return Ok(out);
    }
    if at < HEADER || at % 8 != 0 {
        return Err(-22);
    }
    for i in 0..count {
        if i > 0 {
            let next = u32_at(b, at + 20) as usize;
            if next % 8 != 0 || end - at - SPEC <= next || next < SPEC {
                return Err(-22);
            }
            at += next;
        }
        if at.checked_add(SPEC).map_or(true, |e| e >= end) {
            return Err(-22);
        }
        let start = u64_at(b, at);
        let len = u64_at(b, at + 8);
        let ty = cstr(&b[at + 24..at + 40]).ok_or(-22i64)?;
        let params = &b[at + SPEC..end];
        let n = params.iter().position(|&c| c == 0).ok_or(-22i64)?;
        let p = core::str::from_utf8(&params[..n]).map_err(|_| -22i64)?;
        out.push((start, len, ty, String::from(p)));
    }
    Ok(out)
}

fn align8(n: usize) -> usize {
    (n + 7) & !7
}

/// Result records being built in the space after the header (`cap` bytes at most).
pub struct Out {
    /// The records.
    pub buf: Vec<u8>,
    /// Room after the header.
    pub cap: usize,
    /// A record did not fit (`DM_BUFFER_FULL_FLAG`).
    pub full: bool,
}

impl Out {
    /// Empty records with `cap` bytes of room (allocated now: a table status holds a key, and
    /// a buffer that grew would leave copies in freed memory, review 1).
    pub fn new(cap: usize) -> Out {
        Out { buf: Vec::with_capacity(cap), cap, full: false }
    }
}

impl Drop for Out {
    fn drop(&mut self) {
        super::crypt::wipe(&mut self.buf);
    }
}

/// `DM_LIST_DEVICES`: `struct dm_name_list` records `(dev, name, event_nr, uuid)`, the uuid
/// part only when `with_uuid` (`DM_UUID_FLAG`).
pub fn name_list(out: &mut Out, devs: &[(u64, String, u32, String)], with_uuid: bool) {
    let mut last: Option<usize> = None;
    for (dev, name, ev, uuid) in devs {
        let at = out.buf.len();
        let ev_at = align8(at + 12 + name.len() + 1);
        let mut next = ev_at + 8;
        let mut flags = 0;
        if with_uuid {
            if uuid.is_empty() {
                flags |= NAME_LIST_FLAG_DOESNT_HAVE_UUID;
            } else {
                flags |= NAME_LIST_FLAG_HAS_UUID;
                next = align8(next + uuid.len() + 1);
            }
        }
        if next > out.cap {
            out.full = true;
            break;
        }
        out.buf.resize(next, 0);
        out.buf[at..at + 8].copy_from_slice(&dev.to_le_bytes());
        out.buf[at + 8..at + 12].copy_from_slice(&((next - at) as u32).to_le_bytes());
        out.buf[at + 12..at + 12 + name.len()].copy_from_slice(name.as_bytes());
        out.buf[ev_at..ev_at + 4].copy_from_slice(&ev.to_le_bytes());
        out.buf[ev_at + 4..ev_at + 8].copy_from_slice(&flags.to_le_bytes());
        if flags & NAME_LIST_FLAG_HAS_UUID != 0 {
            out.buf[ev_at + 8..ev_at + 8 + uuid.len()].copy_from_slice(uuid.as_bytes());
        }
        last = Some(at);
    }
    if let Some(l) = last {
        out.buf[l + 8..l + 12].copy_from_slice(&0u32.to_le_bytes());
    }
}

/// `DM_LIST_VERSIONS` / `DM_GET_TARGET_VERSION`: `struct dm_target_versions` records.
pub fn versions(out: &mut Out, list: &[(&str, [u32; 3])]) {
    let mut last: Option<usize> = None;
    for (name, v) in list {
        let at = out.buf.len();
        let next = align8(at + 16 + name.len() + 1);
        if next > out.cap {
            out.full = true;
            break;
        }
        out.buf.resize(next, 0);
        out.buf[at..at + 4].copy_from_slice(&((next - at) as u32).to_le_bytes());
        for (i, x) in v.iter().enumerate() {
            out.buf[at + 4 + 4 * i..at + 8 + 4 * i].copy_from_slice(&x.to_le_bytes());
        }
        out.buf[at + 16..at + 16 + name.len()].copy_from_slice(name.as_bytes());
        last = Some(at);
    }
    if let Some(l) = last {
        out.buf[l..l + 4].copy_from_slice(&0u32.to_le_bytes());
    }
}

/// `DM_TABLE_DEPS`: `struct dm_target_deps` (count, padding, the device numbers).
pub fn deps(out: &mut Out, devs: &[u64]) {
    let need = 8 + 8 * devs.len();
    if need > out.cap {
        // (Linux: the count still goes out so the caller knows the size needed)
        if out.cap >= 4 {
            out.buf.resize(4, 0);
            out.buf[..4].copy_from_slice(&(devs.len() as u32).to_le_bytes());
        }
        out.full = true;
        return;
    }
    out.buf.resize(need, 0);
    out.buf[..4].copy_from_slice(&(devs.len() as u32).to_le_bytes());
    for (i, d) in devs.iter().enumerate() {
        out.buf[8 + 8 * i..16 + 8 * i].copy_from_slice(&d.to_le_bytes());
    }
}

/// `DM_TABLE_STATUS`: a `struct dm_target_spec` per target `(start, length, type, status
/// text)`, `next` counted from the start of the records. Returns the bytes used (the end
/// of the last string, before its padding), as Linux sets `data_size`.
pub fn status(out: &mut Out, targets: &[(u64, u64, &str, String)]) -> usize {
    let mut used = 0;
    for (start, len, ty, text) in targets {
        let at = out.buf.len();
        if out.cap <= at || out.cap - at <= SPEC {
            out.full = true;
            break;
        }
        let str_end = at + SPEC + text.len() + 1;
        if str_end >= out.cap {
            out.full = true;
            break;
        }
        out.buf.resize(str_end, 0);
        out.buf[at..at + 8].copy_from_slice(&start.to_le_bytes());
        out.buf[at + 8..at + 16].copy_from_slice(&len.to_le_bytes());
        let n = ty.len().min(15);
        out.buf[at + 24..at + 24 + n].copy_from_slice(&ty.as_bytes()[..n]);
        out.buf[at + SPEC..at + SPEC + text.len()].copy_from_slice(text.as_bytes());
        used = str_end;
        let next = align8(str_end);
        if next > out.cap {
            out.full = true;
            break;
        }
        out.buf[at + 20..at + 24].copy_from_slice(&(next as u32).to_le_bytes());
        out.buf.resize(next, 0);
    }
    used
}
