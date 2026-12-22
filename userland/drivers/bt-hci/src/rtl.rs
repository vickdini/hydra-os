// w24-t begin (the whole file)
//! Realtek Bluetooth controllers: the firmware patch ("epatch") file and its download.
//!
//! Written for Hydra from the file format and the vendor commands as they are publicly
//! described (no code of Linux's GPL-2 `btrtl.c` is used):
//!
//! - **The patch file** (`rtl_bt/rtlXXXX_fw.bin`, linux-firmware's redistributable blob):
//!   `"Realtech"` (8 bytes), the firmware version (u32), the number of patches `n` (u16),
//!   then `n` chip ids (u16), `n` patch lengths (u16) and `n` patch offsets (u32), all
//!   little-endian; the patches; and at the very end the extension signature
//!   `51 04 fd 77`. Before the signature, read backwards, come records `data[len], len,
//!   opcode`; opcode 0 with one byte of data is the project id (which chip the file is for),
//!   0xff ends them.
//! - **Which patch**: the one whose chip id is the controller's ROM version + 1 (vendor
//!   command 0xfc6d answers the ROM version). Its last 4 bytes are replaced by the file's
//!   firmware version; the config file (`rtl_bt/rtlXXXX_config.bin`, starting with
//!   `55 ab 23 87`) is appended when there is one.
//! - **Download**: vendor command 0xfc20 per fragment of at most 252 bytes, parameter
//!   `index` then the bytes; the index counts 0..=0x7f and then wraps to 1 (`(i & 0x7f) + 1`);
//!   the last fragment has bit 7 set (and is empty when the size is a multiple of 252). Each
//!   is answered by a Command Complete (status, index).
//! - **Whether at all**: only when Read Local Version shows the ROM's LMP subversion and HCI
//!   revision of a known chip ([`CHIPS`]); a controller already patched (its USB power was
//!   kept) shows other values and is used as it is.

use alloc::vec::Vec;

/// A Realtek chip Hydra knows the patch file of.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Chip {
    /// LMP subversion and HCI revision of the unpatched ROM (Read Local Version).
    pub lmp_subver: u16,
    pub hci_rev: u16,
    /// The project id the patch file names.
    pub project: u8,
    /// Firmware and config file names below the firmware directory.
    pub fw: &'static str,
    pub config: &'static str,
    /// The largest patch (with its config) the chip takes.
    pub max: usize,
}

/// The chips (USB parts with the original "Realtech" patch format). RTL8821C is the user's
/// RTL8821CU combo adapter's Bluetooth half.
pub const CHIPS: &[Chip] = &[
    Chip { lmp_subver: 0x8821, hci_rev: 0x000c, project: 10, fw: "rtl_bt/rtl8821c_fw.bin", config: "rtl_bt/rtl8821c_config.bin", max: 0x10000 },
    Chip { lmp_subver: 0x8822, hci_rev: 0x000b, project: 8, fw: "rtl_bt/rtl8822b_fw.bin", config: "rtl_bt/rtl8822b_config.bin", max: 0x10000 },
    Chip { lmp_subver: 0x8723, hci_rev: 0x000d, project: 9, fw: "rtl_bt/rtl8723d_fw.bin", config: "rtl_bt/rtl8723d_config.bin", max: 0x10000 },
    Chip { lmp_subver: 0x8761, hci_rev: 0x000a, project: 3, fw: "rtl_bt/rtl8761a_fw.bin", config: "rtl_bt/rtl8761a_config.bin", max: 0x10000 },
];

/// The chip whose ROM answers Read Local Version with these values.
pub fn chip_of(lmp_subver: u16, hci_rev: u16) -> Option<&'static Chip> {
    CHIPS.iter().find(|c| c.lmp_subver == lmp_subver && c.hci_rev == hci_rev)
}

/// SHA-256 sums of patch and config files Hydra has checked (linux-firmware 20260319, Ubuntu
/// `linux-firmware-realtek` 20260319.git217ca6e4-0ubuntu1.2): only these are sent to a
/// controller unless the boot word `btanyfw` says otherwise (any well-formed file then).
pub const KNOWN: &[(&str, &str)] = &[
    ("rtl8821c_fw.bin linux-firmware 20260319", "dfe7ef772d078ec09490c02190a32fcd40b3eaf3b040049d8930eb80e6d5743c"),
    ("rtl8821c_config.bin linux-firmware 20260319", "292717b0610ce920f66b734c299d349ea59a4c4400044078d8fc65625f17e382"),
];

/// Which known file `hash` is.
pub fn known(hash: &[u8; 32]) -> Option<&'static str> {
    let hex = crate::sha256::hex(hash);
    KNOWN.iter().find(|k| k.1.as_bytes() == &hex[..]).map(|k| k.0)
}

const SIGNATURE: &[u8; 8] = b"Realtech";
const EXT_SIG: [u8; 4] = [0x51, 0x04, 0xfd, 0x77];
const CONFIG_SIG: [u8; 4] = [0x55, 0xab, 0x23, 0x87];
/// Bytes of the fixed header.
const HEADER: usize = 14;
/// Bytes per download fragment.
pub const FRAG: usize = 252;

/// A parsed patch file.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Epatch {
    pub fw_version: u32,
    pub project: u8,
    /// `(chip id, offset, length)` of each patch, checked to lie in the file.
    pub patches: Vec<(u16, usize, usize)>,
}

/// Parses patch file `f`.
pub fn parse(f: &[u8]) -> Result<Epatch, &'static str> {
    if f.len() < HEADER + 4 + 3 || &f[..8] != SIGNATURE {
        return Err("not a Realtek patch file (no \"Realtech\" signature)");
    }
    if f[f.len() - 4..] != EXT_SIG {
        return Err("the patch file has no extension signature");
    }
    let fw_version = u32::from_le_bytes([f[8], f[9], f[10], f[11]]);
    let n = u16::from_le_bytes([f[12], f[13]]) as usize;
    if n == 0 || n > 64 {
        return Err("the patch file has no (or too many) patches");
    }
    let tables = HEADER + n * 8;
    if tables + 4 > f.len() {
        return Err("the patch file's tables do not fit");
    }
    // the project id, from the records before the extension signature (read backwards)
    let mut pos = f.len() - 4;
    let mut project = None;
    while pos >= tables + 2 {
        let opcode = f[pos - 1];
        let len = f[pos - 2] as usize;
        if opcode == 0xff {
            break;
        }
        if len == 0 || pos < 2 + len || pos - 2 - len < tables {
            return Err("a bad record in the patch file's extension");
        }
        if opcode == 0 && len == 1 {
            project = Some(f[pos - 3]);
            break;
        }
        pos -= 2 + len;
    }
    let project = project.ok_or("the patch file names no project")?;
    let mut patches = Vec::new();
    for i in 0..n {
        let id = u16::from_le_bytes([f[HEADER + 2 * i], f[HEADER + 2 * i + 1]]);
        let l = HEADER + 2 * n + 2 * i;
        let len = u16::from_le_bytes([f[l], f[l + 1]]) as usize;
        let o = HEADER + 4 * n + 4 * i;
        let off = u32::from_le_bytes([f[o], f[o + 1], f[o + 2], f[o + 3]]) as usize;
        if len < 4 || off < tables || off.checked_add(len).is_none_or(|e| e > f.len() - 4) {
            return Err("a patch lies outside the patch file");
        }
        patches.push((id, off, len));
    }
    Ok(Epatch { fw_version, project, patches })
}

/// Checks a config file (`None`: none, or it is malformed and left out).
pub fn config_ok(c: &[u8]) -> bool {
    c.len() >= 6 && c[..4] == CONFIG_SIG && u16::from_le_bytes([c[4], c[5]]) as usize + 6 <= c.len()
}

/// The bytes to download to chip `chip` with ROM version `rom`: the matching patch with its
/// version put in, then the config (if well-formed).
pub fn image(f: &[u8], e: &Epatch, chip: &Chip, rom: u8, config: Option<&[u8]>) -> Result<Vec<u8>, &'static str> {
    if e.project != chip.project {
        return Err("the patch file is for another chip (project id)");
    }
    let want = rom as u16 + 1;
    let &(_, off, len) = e.patches.iter().find(|p| p.0 == want).ok_or("the patch file has no patch for this ROM version")?;
    let mut v = f[off..off + len].to_vec();
    v[len - 4..].copy_from_slice(&e.fw_version.to_le_bytes());
    if let Some(c) = config.filter(|c| config_ok(c)) {
        v.extend_from_slice(c);
    }
    if v.len() > chip.max {
        return Err("the patch is larger than the chip takes");
    }
    Ok(v)
}

/// The download commands' parameters for `image`: `index` byte then up to [`FRAG`] bytes.
pub fn fragments(image: &[u8]) -> Vec<Vec<u8>> {
    let count = image.len() / FRAG + 1;
    let mut v = Vec::with_capacity(count);
    for i in 0..count {
        let mut index = if i > 0x7f { ((i & 0x7f) + 1) as u8 } else { i as u8 };
        let start = i * FRAG;
        let end = if i == count - 1 {
            index |= 0x80;
            image.len()
        } else {
            start + FRAG
        };
        let mut p = Vec::with_capacity(1 + end - start);
        p.push(index);
        p.extend_from_slice(&image[start..end]);
        v.push(p);
    }
    v
}

/// zstd frame magic (Ubuntu installs firmware compressed).
pub const ZSTD_MAGIC: [u8; 4] = [0x28, 0xb5, 0x2f, 0xfd];
/// The largest file decoded (compressed and plain).
pub const MAX_FILE: usize = 256 * 1024;

/// Whether zstd file `d` is one this driver decodes: one frame without a dictionary whose
/// window (or content size) is at most [`MAX_FILE`] (the decoder allocates what a header
/// asks for).
pub fn zstd_ok(d: &[u8]) -> bool {
    if d.len() < 6 || d[..4] != ZSTD_MAGIC || d.len() > MAX_FILE {
        return false;
    }
    let fhd = d[4];
    if fhd & 3 != 0 || fhd & 0x08 != 0 {
        return false; // a dictionary, or the reserved bit
    }
    let single = fhd & 0x20 != 0;
    let fcs_code = fhd >> 6;
    if !single {
        let w = d[5];
        let exp = (w >> 3) as u32 + 10;
        if exp > 20 {
            return false;
        }
        let base = 1usize << exp;
        let size = base + (base / 8) * (w & 7) as usize;
        size <= MAX_FILE
    } else {
        let n = match fcs_code {
            0 => 1,
            1 => 2,
            2 => 4,
            _ => 8,
        };
        if d.len() < 5 + n {
            return false;
        }
        let mut b = [0u8; 8];
        b[..n].copy_from_slice(&d[5..5 + n]);
        let mut size = u64::from_le_bytes(b) as usize;
        if fcs_code == 1 {
            size += 256;
        }
        size <= MAX_FILE
    }
}
// w24-t end
