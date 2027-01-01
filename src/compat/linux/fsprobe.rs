//! # What file system a partition holds (wave16 GM)
//!
//! What `blkid` (udev's `blkid` builtin) reports for a partition, so udisks and Dolphin see a
//! USB stick's file system, label and UUID: FAT12/16/32 (`vfat`), NTFS and exFAT. Pure code
//! over a reader of the partition's bytes; host-tested in `tests/host-w16-m`.
//!
//! - FAT: the boot sector (BPB) names the type and the volume serial (UUID `XXXX-XXXX`); the
//!   label is the root directory's volume label entry (what Windows writes), else the BPB's.
//! - NTFS: `NTFS    ` at byte 3; the UUID is the 64-bit volume serial (16 hex digits, as
//!   blkid); the label is the `$VOLUME_NAME` attribute (0x60) of MFT record 3 (`$Volume`).
//! - exFAT: `EXFAT   ` at byte 3; the UUID is the 32-bit volume serial (`XXXX-XXXX`); the
//!   label is the root directory's volume label entry (type 0x83).
//! - BitLocker (w20-k, as libblkid's `bitlocker.c`): `-FVE-FS-` (Vista, Windows 7+) or
//!   `MSWIN4.1` (To Go) after the boot jump; a Windows 7+ or To Go volume only when the
//!   metadata block its boot sector points to (byte 176, To Go 440) starts `-FVE-FS-` (the
//!   boot sector's GUID is not checked, as blkid); `TYPE=BitLocker`, `USAGE=crypto`;
//!   the version, UUID (volume identifier) and label (the description entry, e.g.
//!   `DESKTOP-1 E: 19/12/2026`) from the FVE metadata block the boot sector points to.
//! - LUKS (w31-s): `LUKS\xba\xbe`, version 1 or 2; `TYPE=crypto_LUKS`, `USAGE=crypto`, the
//!   UUID and (LUKS2) the label from the header.

use alloc::string::String;
use alloc::vec::Vec;

/// A file system found at the start of a partition.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FsInfo {
    /// blkid's `TYPE`: `vfat`, `ntfs`, `exfat`, `zfs_member`.
    pub ty: &'static str,
    /// blkid's `VERSION`.
    pub version: &'static str,
    /// blkid's `UUID`.
    pub uuid: String,
    /// blkid's `LABEL`.
    pub label: String,
}

fn le16(b: &[u8], at: usize) -> u64 {
    u16::from_le_bytes([b[at], b[at + 1]]) as u64
}

fn le32(b: &[u8], at: usize) -> u64 {
    u32::from_le_bytes(b[at..at + 4].try_into().unwrap()) as u64
}

/// A UTF-16LE string (code units `units`) as text; stops at a NUL.
fn utf16(units: &[u8]) -> String {
    let v: Vec<u16> = units.chunks_exact(2).map(|c| u16::from_le_bytes([c[0], c[1]])).take_while(|&c| c != 0).collect();
    char::decode_utf16(v).map(|r| r.unwrap_or('\u{FFFD}')).collect()
}

/// Probes the partition `read` reads (`read(offset, buf)` fills `buf` from byte `offset`,
/// returning false when it cannot). `None`: nothing recognized.
pub fn probe(read: &mut dyn FnMut(u64, &mut [u8]) -> bool) -> Option<FsInfo> {
    let mut s = [0u8; 512];
    if !read(0, &mut s) {
        return None;
    }
    // w31-s: LUKS (its magic at byte 0 is nothing else's)
    if let Some(l) = luks(&s) {
        return Some(l);
    }
    // w20-k: BitLocker first (a BitLocker To Go volume starts like FAT32)
    if let Some(b) = bitlocker(&s, read) {
        return Some(b);
    }
    if &s[3..11] == b"NTFS    " {
        return Some(ntfs(&s, read));
    }
    if &s[3..11] == b"EXFAT   " {
        return Some(exfat(&s, read));
    }
    if s[510] != 0x55 || s[511] != 0xAA {
        return None;
    }
    let mut info = fat_boot(&s)?;
    if let Some(l) = fat_root_label(&s, read) {
        info.label = l;
    }
    Some(info)
}

/// A FAT boot sector: type, serial and the BPB's label.
pub fn fat_boot(s: &[u8]) -> Option<FsInfo> {
    if s.len() < 512 {
        return None;
    }
    let text = |a: usize, n: usize| String::from(core::str::from_utf8(&s[a..a + n]).unwrap_or("").trim_end());
    let (version, id_at, label_at) = if &s[82..87] == b"FAT32" {
        ("FAT32", 0x43, 0x47)
    } else if &s[54..59] == b"FAT16" {
        ("FAT16", 0x27, 0x2B)
    } else if &s[54..59] == b"FAT12" {
        ("FAT12", 0x27, 0x2B)
    } else {
        return None;
    };
    let id = le32(s, id_at);
    let mut label = text(label_at, 11);
    if label == "NO NAME" {
        label.clear();
    }
    Some(FsInfo { ty: "vfat", version, uuid: alloc::format!("{:04X}-{:04X}", id >> 16, id & 0xFFFF), label })
}

/// The volume label entry of a FAT root directory (attribute 0x08, not a long-name part):
/// FAT32's root cluster, FAT12/16's fixed root directory. Its first 4 KiB are looked at.
fn fat_root_label(s: &[u8], read: &mut dyn FnMut(u64, &mut [u8]) -> bool) -> Option<String> {
    let bps = le16(s, 0x0B);
    let spc = s[0x0D] as u64;
    let reserved = le16(s, 0x0E);
    let fats = s[0x10] as u64;
    let root_entries = le16(s, 0x11);
    if !(512..=4096).contains(&bps) || spc == 0 {
        return None;
    }
    let fat32 = &s[82..87] == b"FAT32";
    let fat_size = if fat32 { le32(s, 0x24) } else { le16(s, 0x16) };
    let root_dir = (reserved + fats * fat_size) * bps;
    let at = if fat32 {
        let root_cluster = le32(s, 0x2C);
        let root_sectors = (root_entries * 32).div_ceil(bps);
        root_dir + root_sectors * bps + root_cluster.checked_sub(2)? * spc * bps
    } else {
        root_dir
    };
    let mut d = [0u8; 4096];
    if !read(at, &mut d) {
        return None;
    }
    for e in d.chunks_exact(32) {
        match e[0] {
            0 => break,
            0xE5 => continue,
            _ => {}
        }
        // (a long-name part has attributes 0x0F; a label has VOLUME_ID without DIRECTORY)
        if e[11] & 0x0F != 0x0F && e[11] & 0x18 == 0x08 {
            let l = String::from(core::str::from_utf8(&e[..11]).unwrap_or("").trim_end());
            return (!l.is_empty()).then_some(l);
        }
    }
    None
}

/// NTFS: serial and the label from `$Volume`.
fn ntfs(s: &[u8], read: &mut dyn FnMut(u64, &mut [u8]) -> bool) -> FsInfo {
    let serial = u64::from_le_bytes(s[0x48..0x50].try_into().unwrap());
    let label = ntfs_label(s, read).unwrap_or_default();
    FsInfo { ty: "ntfs", version: "", uuid: alloc::format!("{:016X}", serial), label }
}

/// The size of an NTFS MFT record or index block from its boot sector byte (positive:
/// clusters; negative: 2^-n bytes).
fn ntfs_size(v: u8, cluster: u64) -> u64 {
    let v = v as i8;
    if v < 0 {
        1u64 << (-(v as i32)).min(20)
    } else {
        v as u64 * cluster
    }
}

fn ntfs_label(s: &[u8], read: &mut dyn FnMut(u64, &mut [u8]) -> bool) -> Option<String> {
    let cluster = le16(s, 0x0B) * s[0x0D] as u64;
    let rec = ntfs_size(s[0x40], cluster);
    if cluster == 0 || !(512..=4096).contains(&rec) {
        return None;
    }
    let mft = u64::from_le_bytes(s[0x30..0x38].try_into().unwrap()).checked_mul(cluster)?;
    let mut r = alloc::vec![0u8; rec as usize];
    // (wave16 GM: checked, the boot sector's numbers are any)
    if !read(mft.checked_add(3 * rec)?, &mut r) {
        return None;
    }
    ntfs_volume_name(&mut r, le16(s, 0x0B) as usize)
}

/// The `$VOLUME_NAME` of MFT record `r` (fixups applied in place first; `sector`: the bytes
/// per sector the update sequence protects).
pub fn ntfs_volume_name(r: &mut [u8], sector: usize) -> Option<String> {
    if r.len() < 48 || &r[0..4] != b"FILE" || sector < 256 {
        return None;
    }
    // Update sequence: the last two bytes of each sector hold the sequence number; the
    // array keeps the real ones
    let usa = le16(r, 4) as usize;
    let n = le16(r, 6) as usize;
    if n >= 1 && usa + 2 * n <= r.len() {
        let seq = [r[usa], r[usa + 1]];
        for i in 1..n {
            let end = i * sector;
            if end > r.len() || r[end - 2..end] != seq {
                return None;
            }
            r[end - 2] = r[usa + 2 * i];
            r[end - 1] = r[usa + 2 * i + 1];
        }
    }
    let mut at = le16(r, 0x14) as usize;
    while at + 16 <= r.len() {
        let ty = le32(r, at);
        if ty == 0xFFFF_FFFF {
            break;
        }
        let len = le32(r, at + 4) as usize;
        if len < 16 || at + len > r.len() {
            break;
        }
        if ty == 0x60 && r[at + 8] == 0 {
            let vlen = le32(r, at + 16) as usize;
            let voff = le16(r, at + 20) as usize;
            let a = at + voff;
            return r.get(a..a + vlen).map(utf16);
        }
        at += len;
    }
    None
}

/// exFAT: serial and the label of the root directory.
fn exfat(s: &[u8], read: &mut dyn FnMut(u64, &mut [u8]) -> bool) -> FsInfo {
    let serial = le32(s, 0x64);
    FsInfo { ty: "exfat", version: "1.0", uuid: alloc::format!("{:04X}-{:04X}", serial >> 16, serial & 0xFFFF), label: exfat_label(s, read).unwrap_or_default() }
}

fn exfat_label(s: &[u8], read: &mut dyn FnMut(u64, &mut [u8]) -> bool) -> Option<String> {
    let bps_shift = s[0x6C] as u64;
    let spc_shift = s[0x6D] as u64;
    if !(9..=12).contains(&bps_shift) || spc_shift > 25 {
        return None;
    }
    let heap = le32(s, 0x58) << bps_shift;
    let root = le32(s, 0x60).checked_sub(2)?;
    let mut d = [0u8; 4096];
    // (wave16 GM: checked, the boot sector's numbers are any)
    let at = root.checked_mul(1u64 << (bps_shift + spc_shift)).and_then(|r| r.checked_add(heap))?;
    if !read(at, &mut d) {
        return None;
    }
    exfat_dir_label(&d)
}

/// The volume label entry (type 0x83) of an exFAT directory's first bytes.
pub fn exfat_dir_label(d: &[u8]) -> Option<String> {
    for e in d.chunks_exact(32) {
        match e[0] {
            0 => break,
            0x83 => {
                let n = (e[1] as usize).min(11);
                return Some(utf16(&e[2..2 + 2 * n]));
            }
            _ => {}
        }
    }
    None
}

// w31-s begin: LUKS
/// A LUKS header at the start of a partition (the LUKS1 and LUKS2 on-disk format
/// specifications): magic `LUKS\xba\xbe`, big-endian version 1 or 2 at byte 6, the UUID as
/// text at byte 168 (40 bytes, both versions), LUKS2's label at byte 24 (48 bytes); blkid's
/// `TYPE=crypto_LUKS`, `VERSION` 1 or 2, `USAGE=crypto`. (blkid also looks for LUKS2's second
/// header when the first is damaged; not done.)
pub fn luks(s: &[u8]) -> Option<FsInfo> {
    if s.len() < 256 || &s[0..6] != b"LUKS\xba\xbe" {
        return None;
    }
    let version = match u16::from_be_bytes([s[6], s[7]]) {
        1 => "1",
        2 => "2",
        _ => return None,
    };
    let text = |b: &[u8]| -> String {
        let n = b.iter().position(|&c| c == 0).unwrap_or(b.len());
        core::str::from_utf8(&b[..n]).map(String::from).unwrap_or_default()
    };
    let uuid = text(&s[168..208]);
    if uuid.chars().any(|c| !(c.is_ascii_hexdigit() || c == '-')) {
        return None;
    }
    let label = if version == "2" { text(&s[24..72]) } else { String::new() };
    Some(FsInfo { ty: "crypto_LUKS", version, uuid, label })
}
// w31-s end

// w20-k begin: BitLocker
/// blkid's `USAGE` of a type: `crypto` for encrypted containers, else `filesystem`.
pub fn usage(ty: &str) -> &'static str {
    match ty {
        "BitLocker" | "crypto_LUKS" => "crypto",
        _ => "filesystem",
    }
}

/// A BitLocker volume's boot sector `s`: its FVE metadata (version, volume identifier,
/// description). `None`: not BitLocker (or its metadata offset is not plausible).
fn bitlocker(s: &[u8], read: &mut dyn FnMut(u64, &mut [u8]) -> bool) -> Option<FsInfo> {
    let off = if &s[..11] == b"\xeb\x52\x90-FVE-FS-" {
        // Vista: nothing more is read (as blkid)
        return Some(FsInfo { ty: "BitLocker", version: "", uuid: String::new(), label: String::new() });
    } else if &s[..11] == b"\xeb\x58\x90-FVE-FS-" {
        u64::from_le_bytes(s[176..184].try_into().unwrap())
    } else if &s[..11] == b"\xeb\x58\x90MSWIN4.1" {
        u64::from_le_bytes(s[440..448].try_into().unwrap())
    } else {
        return None;
    };
    if off == 0 || off % 64 != 0 {
        return None;
    }
    let mut h = [0u8; 112];
    if !read(off, &mut h) || &h[..8] != b"-FVE-FS-" {
        return None;
    }
    bitlocker_metadata(&h, |len, buf| {
        buf.resize(len, 0);
        read(off, buf)
    })
}

/// The FVE metadata block's facts from its first 112 bytes `h` (block header and metadata
/// header); `more(len, buf)` reads the block's first `len` bytes for the description.
pub fn bitlocker_metadata(h: &[u8], mut more: impl FnMut(usize, &mut Vec<u8>) -> bool) -> Option<FsInfo> {
    let version = match u16::from_le_bytes([h[10], h[11]]) {
        1 => "1",
        2 => "2",
        _ => "",
    };
    let size = le32(h, 64) as usize;
    let id = &h[80..96];
    let uuid = alloc::format!(
        "{:02x}{:02x}{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        id[3], id[2], id[1], id[0], id[5], id[4], id[7], id[6], id[8], id[9], id[10], id[11], id[12], id[13], id[14], id[15]
    );
    let mut label = String::new();
    // The entries follow the 48-byte metadata header (at 64); at most 64 KiB is read
    if (48..=65536).contains(&size) {
        let mut b = Vec::new();
        if more(64 + size, &mut b) {
            let m = &b[64..];
            let mut at = 48usize;
            while at + 8 < size {
                let esize = le16(m, at) as usize;
                if at % 2 != 0 || esize < 8 || at + esize > size {
                    break;
                }
                if le16(m, at + 2) == 7 && le16(m, at + 4) == 2 {
                    label = utf16(&m[at + 8..at + esize]);
                    break;
                }
                at += esize;
            }
        }
    }
    Some(FsInfo { ty: "BitLocker", version, uuid, label })
}
// w20-k end
