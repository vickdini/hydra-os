//! # Hardware information for the Linux tools (wave15 GD, diagnostics stick D1)
//!
//! The sysfs files `dmidecode`, `lspci`, `lsusb`, `inxi`, `lshw` and `hwinfo` read, made from
//! what [`crate::arch::hwsnap`] kept at boot and the USB driver's disk list:
//!
//! - `/sys/firmware/dmi/tables/{smbios_entry_point,DMI}` (root only, read only) and
//!   `/sys/class/dmi/id/*` (serial numbers and the UUID root only, as on Linux);
//! - every PCI function under `/sys/bus/pci/devices` with `config` (the first 64 bytes of
//!   its configuration space as at boot: Linux's view for non-root readers), `resource`,
//!   the identity files and `uevent`;
//! - the USB buses of each xHCI controller (two root hubs, USB 2 and USB 3) and the USB
//!   disks on them under `/sys/bus/usb/devices`, with `descriptors`, and `/dev/bus/usb/BBB/DDD`
//!   (major 189) whose reads return the descriptors. USB keyboards, mice and hubs are not
//!   listed yet: the USB driver tells only its disks (a device list waits for wave 15-U).
//!
//! [`entries`] lists what to write; `devices.rs` writes it into the Linux root with the other
//! device files, after removing what a previous boot left that no longer exists
//! ([`stale`]). The parsing and the file contents are plain functions (host-tested in
//! `tests/host-w15-d`).

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use crate::arch::hwsnap::{PciFunc, IORESOURCE_IO, IORESOURCE_MEM, IORESOURCE_MEM_64, IORESOURCE_PREFETCH, IORESOURCE_READONLY};

/// One thing to write into the Linux root.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Entry {
    /// A directory.
    Dir(String),
    /// A regular file: path, content, mode bits.
    File(String, Vec<u8>, u32),
    /// A symbolic link: path, target.
    Link(String, String),
    /// A character device node: path, device number, mode bits (owner root, group root).
    Node(String, u64, u32),
    /// w26-d: a character device node of group `gid`: path, device number, gid, mode bits.
    NodeGid(String, u64, u32, u32),
}

/// Entries of directory `dir` that a previous boot left: those starting with `prefix` and
/// not in `keep`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Stale {
    /// The directory.
    pub dir: String,
    /// Only names starting with this are considered.
    pub prefix: String,
    /// The names that exist now.
    pub keep: Vec<String>,
}

fn file(path: String, content: impl Into<Vec<u8>>, mode: u32) -> Entry {
    Entry::File(path, content.into(), mode)
}

// ---------------------------------------------------------------------------------------
// SMBIOS / DMI
// ---------------------------------------------------------------------------------------

/// The entry point at the start of `head` (at least 32 bytes read from its address):
/// `(entry point length, table address, table length)`. SMBIOS 3 (`_SM3_`, the table's
/// maximum size) or 2 (`_SM_`); `None` for anything else or a bad checksum.
pub fn smbios_entry(head: &[u8]) -> Option<(usize, u64, usize)> {
    let sum = |n: usize| head.get(..n).map(|b| b.iter().fold(0u8, |a, &x| a.wrapping_add(x)));
    if head.starts_with(b"_SM3_") {
        let len = *head.get(6)? as usize;
        if !(0x18..=32).contains(&len) || sum(len)? != 0 {
            return None;
        }
        let size = u32::from_le_bytes(head[0x0C..0x10].try_into().ok()?) as usize;
        let addr = u64::from_le_bytes(head[0x10..0x18].try_into().ok()?);
        return (size > 0 && addr != 0).then_some((len, addr, size.min(1 << 20)));
    }
    if head.starts_with(b"_SM_") {
        let len = *head.get(5)? as usize;
        if !(0x1E..=32).contains(&len) || sum(len)? != 0 || head.get(0x10..0x15)? != b"_DMI_" {
            return None;
        }
        let size = u16::from_le_bytes(head[0x16..0x18].try_into().ok()?) as usize;
        let addr = u32::from_le_bytes(head[0x18..0x1C].try_into().ok()?) as u64;
        return (size > 0 && addr != 0).then_some((len, addr, size));
    }
    None
}

/// The SMBIOS version `(major, minor)` an entry point names.
pub fn smbios_version(entry: &[u8]) -> (u8, u8) {
    if entry.starts_with(b"_SM3_") && entry.len() >= 9 {
        (entry[7], entry[8])
    } else if entry.len() >= 8 {
        (entry[6], entry[7])
    } else {
        (0, 0)
    }
}

/// One SMBIOS structure.
#[derive(Clone, Debug)]
pub struct Structure<'a> {
    /// Structure type.
    pub ty: u8,
    /// The formatted area, header included.
    pub data: &'a [u8],
    /// The strings (index 1 first).
    pub strings: Vec<&'a [u8]>,
}

impl Structure<'_> {
    /// Byte `at` of the formatted area (0 past its end).
    pub fn byte(&self, at: usize) -> u8 {
        self.data.get(at).copied().unwrap_or(0)
    }

    /// The string the byte at `at` refers to, trimmed (empty for none).
    pub fn string(&self, at: usize) -> String {
        let i = self.byte(at) as usize;
        if i == 0 || at >= self.data.len() {
            return String::new();
        }
        self.strings.get(i - 1).map_or_else(String::new, |s| {
            String::from(String::from_utf8_lossy(s).trim()).chars().map(|c| if c.is_control() { ' ' } else { c }).collect()
        })
    }
}

/// The structures of a table, up to the end-of-table structure (type 127) or a malformed
/// one.
pub fn structures(table: &[u8]) -> Vec<Structure<'_>> {
    let mut out = Vec::new();
    let mut at = 0usize;
    while at + 4 <= table.len() {
        let ty = table[at];
        let len = table[at + 1] as usize;
        if len < 4 || at + len > table.len() {
            break;
        }
        let data = &table[at..at + len];
        // The strings: NUL-terminated, the set ends with a second NUL
        let mut p = at + len;
        let mut strings = Vec::new();
        if table.get(p..p + 2) == Some(&[0, 0]) {
            p += 2;
        } else {
            loop {
                let Some(end) = table[p..].iter().position(|&b| b == 0) else { return out };
                strings.push(&table[p..p + end]);
                p += end + 1;
                if table.get(p) == Some(&0) {
                    p += 1;
                    break;
                }
                if p >= table.len() {
                    return out;
                }
            }
        }
        out.push(Structure { ty, data, strings });
        if ty == 127 {
            break;
        }
        at = p;
    }
    out
}

/// The SMBIOS system UUID as Linux shows it (the first three fields little-endian from
/// SMBIOS 2.6 on); `None` when unset (all zeros or all ones).
fn uuid_text(b: &[u8], version: (u8, u8)) -> Option<String> {
    if b.len() < 16 || b.iter().all(|&x| x == 0) || b.iter().all(|&x| x == 0xFF) {
        return None;
    }
    let le = version >= (2, 6);
    let mut u = [0u8; 16];
    u.copy_from_slice(&b[..16]);
    if le {
        u[0..4].reverse();
        u[4..6].reverse();
        u[6..8].reverse();
    }
    let h = |r: core::ops::Range<usize>| u[r].iter().map(|x| format!("{:02x}", x)).collect::<String>();
    Some(format!("{}-{}-{}-{}-{}", h(0..4), h(4..6), h(6..8), h(8..10), h(10..16)))
}

/// `/sys/class/dmi/id`'s files: `(name, value, mode)` (values end in a newline; serial
/// numbers and the UUID are root's alone, 0400).
pub fn dmi_id(table: &[u8], version: (u8, u8)) -> Vec<(&'static str, String, u32)> {
    let st = structures(table);
    let first = |ty: u8| st.iter().find(|s| s.ty == ty);
    let mut v: Vec<(&'static str, String, u32)> = Vec::new();
    let mut put = |name: &'static str, value: String, mode: u32| {
        if !value.is_empty() {
            v.push((name, value, mode));
        }
    };
    if let Some(b) = first(0) {
        put("bios_vendor", b.string(4), 0o444);
        put("bios_version", b.string(5), 0o444);
        put("bios_date", b.string(8), 0o444);
        if b.data.len() >= 0x18 && b.byte(0x14) != 0xFF {
            put("bios_release", format!("{}.{}", b.byte(0x14), b.byte(0x15)), 0o444);
        }
        if b.data.len() >= 0x18 && b.byte(0x16) != 0xFF {
            put("ec_firmware_release", format!("{}.{}", b.byte(0x16), b.byte(0x17)), 0o444);
        }
    }
    if let Some(s) = first(1) {
        put("sys_vendor", s.string(4), 0o444);
        put("product_name", s.string(5), 0o444);
        put("product_version", s.string(6), 0o444);
        put("product_serial", s.string(7), 0o400);
        if s.data.len() >= 0x18 {
            if let Some(u) = uuid_text(&s.data[8..24], version) {
                put("product_uuid", u, 0o400);
            }
        }
        if s.data.len() >= 0x1B {
            put("product_sku", s.string(0x19), 0o444);
            put("product_family", s.string(0x1A), 0o444);
        }
    }
    if let Some(b) = first(2) {
        put("board_vendor", b.string(4), 0o444);
        put("board_name", b.string(5), 0o444);
        put("board_version", b.string(6), 0o444);
        put("board_serial", b.string(7), 0o400);
        put("board_asset_tag", b.string(8), 0o444);
    }
    if let Some(c) = first(3) {
        put("chassis_vendor", c.string(4), 0o444);
        put("chassis_type", format!("{}", c.byte(5) & 0x7F), 0o444);
        put("chassis_version", c.string(6), 0o444);
        put("chassis_serial", c.string(7), 0o400);
        put("chassis_asset_tag", c.string(8), 0o444);
    }
    for e in v.iter_mut() {
        e.1.push('\n');
    }
    v
}

/// The `modalias` of the DMI device (`dmi:bvn...:`), from [`dmi_id`]'s values; spaces,
/// colons and characters other than printable ASCII left out, as Linux's.
pub fn dmi_modalias(id: &[(&'static str, String, u32)]) -> String {
    let get = |n: &str| id.iter().find(|e| e.0 == n).map_or("", |e| e.1.trim_end());
    let mut s = String::from("dmi");
    for (tag, name) in [
        ("bvn", "bios_vendor"),
        ("bvr", "bios_version"),
        ("bd", "bios_date"),
        ("br", "bios_release"),
        ("efr", "ec_firmware_release"),
        ("svn", "sys_vendor"),
        ("pn", "product_name"),
        ("pvr", "product_version"),
        ("rvn", "board_vendor"),
        ("rn", "board_name"),
        ("rvr", "board_version"),
        ("cvn", "chassis_vendor"),
        ("ct", "chassis_type"),
        ("cvr", "chassis_version"),
        ("sku", "product_sku"),
    ] {
        let v = get(name);
        if v.is_empty() && !matches!(tag, "bvn" | "bvr" | "bd" | "svn" | "pn" | "pvr" | "rvn" | "rn" | "rvr" | "cvn" | "ct" | "cvr") {
            continue;
        }
        s.push(':');
        s.push_str(tag);
        s.extend(v.chars().filter(|&c| c != ':' && ('!'..='~').contains(&c)));
    }
    s.push(':');
    s
}

// w27-a begin
/// The names Linux gives ACPI tables in `/sys/firmware/acpi/tables`: the signature, with
/// the instance number (from 1) when a signature appears more than once (SSDT1, SSDT2).
pub fn acpi_table_names(sigs: &[[u8; 4]]) -> Vec<String> {
    let mut seen: Vec<([u8; 4], u32)> = Vec::new();
    sigs.iter()
        .map(|s| {
            let name: String = s.iter().map(|&c| c as char).collect();
            if sigs.iter().filter(|t| *t == s).count() < 2 {
                return name;
            }
            let n = match seen.iter_mut().find(|(t, _)| t == s) {
                Some((_, n)) => {
                    *n += 1;
                    *n
                }
                None => {
                    seen.push((*s, 1));
                    1
                }
            };
            format!("{}{}", name, n)
        })
        .collect()
}

/// The ACPI tables as root-only files (`acpidump`, `cat /sys/firmware/acpi/tables/DSDT`;
/// the lead's dump for the AML work, docs/sleep-power.md section 12).
pub fn acpi_entries(tables: &[([u8; 4], Vec<u8>)]) -> Vec<Entry> {
    let sigs: Vec<[u8; 4]> = tables.iter().map(|t| t.0).collect();
    acpi_table_names(&sigs).into_iter().zip(tables).map(|(n, t)| file(format!("/sys/firmware/acpi/tables/{}", n), t.1.clone(), 0o400)).collect()
}
// w27-a end

/// The DMI files: the raw tables and `/sys/class/dmi/id`.
pub fn dmi_entries(entry: &[u8], table: &[u8]) -> Vec<Entry> {
    let mut out = Vec::new();
    out.push(file(String::from("/sys/firmware/dmi/tables/smbios_entry_point"), entry.to_vec(), 0o400));
    out.push(file(String::from("/sys/firmware/dmi/tables/DMI"), table.to_vec(), 0o400));
    let id = dmi_id(table, smbios_version(entry));
    let dir = "/sys/devices/virtual/dmi/id";
    for (name, value, mode) in &id {
        out.push(file(format!("{}/{}", dir, name), value.clone().into_bytes(), *mode));
    }
    let alias = dmi_modalias(&id);
    out.push(file(format!("{}/modalias", dir), format!("{}\n", alias).into_bytes(), 0o444));
    out.push(file(format!("{}/uevent", dir), format!("MODALIAS={}\n", alias).into_bytes(), 0o644));
    out.push(Entry::Link(format!("{}/subsystem", dir), String::from("../../../../class/dmi")));
    out.push(Entry::Link(String::from("/sys/class/dmi/id"), String::from("../../devices/virtual/dmi/id")));
    out
}

// ---------------------------------------------------------------------------------------
// PCI
// ---------------------------------------------------------------------------------------

/// The expansion ROM's resource `(start, size, flags)` from its register `lo` and what it
/// read after `0xFFFFF800` was written (`mask`): `(0, 0, 0)` for none or one the firmware
/// left unassigned (address 0, or the sizing pattern itself: OVMF leaves that in QEMU).
pub fn rom_resource(lo: u32, mask: u32) -> (u64, u64, u64) {
    let m = mask & 0xFFFF_F800;
    let start = (lo & 0xFFFF_F800) as u64;
    if m == 0 || start == 0 || start == m as u64 {
        return (0, 0, 0);
    }
    (start, (!m).wrapping_add(1) as u64, IORESOURCE_MEM | IORESOURCE_PREFETCH | IORESOURCE_READONLY)
}

/// A base address register's resource `(start, size, flags)` from its value (`lo`, and
/// `hi` for a 64-bit one) and what it read after all ones were written (`lo_mask`,
/// `hi_mask`): `(0, 0, 0)` for none or one the firmware left unassigned.
pub fn bar_resource(lo: u32, hi: u32, lo_mask: u32, hi_mask: u32, is64: bool) -> (u64, u64, u64) {
    if lo_mask == 0 && (!is64 || hi_mask == 0) {
        return (0, 0, 0);
    }
    if lo & 1 != 0 {
        // I/O space: a 16-bit decoder reads zeros in the upper half
        let mut mask = lo_mask & !3;
        if mask & 0xFFFF_0000 == 0 {
            mask |= 0xFFFF_0000;
        }
        let size = (!mask).wrapping_add(1) as u64;
        let start = (lo & !3) as u64;
        return if start == 0 || size == 0 { (0, 0, 0) } else { (start, size, IORESOURCE_IO) };
    }
    let start = (lo & !0xF) as u64 | if is64 { (hi as u64) << 32 } else { 0 };
    let mask = (lo_mask & !0xF) as u64 | if is64 { (hi_mask as u64) << 32 } else { 0xFFFF_FFFF_0000_0000 };
    let size = (!mask).wrapping_add(1);
    if start == 0 || size == 0 || mask == 0xFFFF_FFFF_0000_0000 {
        return (0, 0, 0);
    }
    let mut flags = IORESOURCE_MEM;
    if lo & 8 != 0 {
        flags |= IORESOURCE_PREFETCH;
    }
    if is64 {
        flags |= IORESOURCE_MEM_64;
    }
    (start, size, flags)
}

/// The `resource` file: 13 lines `start end flags` (the 6 BARs, the ROM, then the bridge
/// and SR-IOV windows Linux lists, empty here).
pub fn resource_text(res: &[(u64, u64, u64); 7]) -> String {
    let mut s = String::new();
    for i in 0..13 {
        let (start, size, flags) = if i < 7 { res[i] } else { (0, 0, 0) };
        let end = if size == 0 { 0 } else { start.saturating_add(size - 1) };
        let flags = if i == 6 && size != 0 { flags | IORESOURCE_READONLY } else { flags };
        s.push_str(&format!("0x{:016x} 0x{:016x} 0x{:016x}\n", start, end, flags));
    }
    s
}

/// The slot name of a function (`0000:00:1f.2`).
pub fn slot(f: &PciFunc) -> String {
    format!("0000:{:02x}:{:02x}.{}", f.bus, f.dev, f.func)
}

fn cfg16(c: &[u8], at: usize) -> u16 {
    u16::from_le_bytes([c[at], c[at + 1]])
}

/// The kernel driver name Linux would show for a function Hydra drives (`lspci -k`,
/// `inxi`), if any.
fn pci_driver(class: u32, vendor: u16, device: u16) -> Option<&'static str> {
    match class {
        0x0C_0330 => Some("xhci_hcd"),
        0x0C_0320 => Some("ehci-pci"),
        0x01_0601 => Some("ahci"),
        0x01_0180..=0x01_018F => Some("ata_piix"),
        0x02_0000 if vendor == 0x8086 => Some(if matches!(device, 0x100E | 0x100F | 0x1004 | 0x1000 | 0x1026 | 0x1075) { "e1000" } else { "e1000e" }),
        0x04_0300 => Some("snd_hda_intel"),
        _ => None,
    }
}

/// Classes whose device directory other code writes already (the display adapter, the
/// disk controller, the sound card): their `uevent` and `driver` are left to it.
fn owned_elsewhere(class: u32) -> bool {
    matches!(class >> 16, 0x03 | 0x04) || matches!(class >> 8, 0x0106 | 0x0101)
}

/// The PCI files for the functions found at boot.
pub fn pci_entries(funcs: &[PciFunc]) -> Vec<Entry> {
    let mut out = Vec::new();
    let mut drivers: Vec<&'static str> = Vec::new();
    for f in funcs {
        let c = &f.config;
        if c.len() < 64 {
            continue;
        }
        let name = slot(f);
        let dir = format!("/sys/devices/pci0000:00/{}", name);
        let (vendor, device) = (cfg16(c, 0), cfg16(c, 2));
        let class = (c[0x0B] as u32) << 16 | (c[0x0A] as u32) << 8 | c[0x09] as u32;
        let header = c[0x0E] & 0x7F;
        let (sv, sd) = if header == 0 { (cfg16(c, 0x2C), cfg16(c, 0x2E)) } else { (0, 0) };
        let irq = c[0x3C];
        let modalias = format!("pci:v{:08X}d{:08X}sv{:08X}sd{:08X}bc{:02X}sc{:02X}i{:02X}", vendor, device, sv, sd, c[0x0B], c[0x0A], c[0x09]);
        for (n, v) in [
            ("vendor", format!("0x{:04x}\n", vendor)),
            ("device", format!("0x{:04x}\n", device)),
            ("subsystem_vendor", format!("0x{:04x}\n", sv)),
            ("subsystem_device", format!("0x{:04x}\n", sd)),
            ("class", format!("0x{:06x}\n", class)),
            ("revision", format!("0x{:02x}\n", c[0x08])),
            ("irq", format!("{}\n", if irq == 0xFF { 0 } else { irq })),
            ("modalias", format!("{}\n", modalias)),
            ("resource", resource_text(&f.res)),
            ("enable", String::from("1\n")),
            ("numa_node", String::from("-1\n")),
            ("local_cpulist", String::from("0\n")),
            ("dma_mask_bits", String::from("64\n")),
            ("broken_parity_status", String::from("0\n")),
            ("msi_bus", String::from("1\n")),
        ] {
            out.push(file(format!("{}/{}", dir, n), v.into_bytes(), 0o444));
        }
        // w22-s: readable by everyone (was root's alone), as on Linux, where a user's pcilib
        // (Chromium's GPU information: "Cannot open .../0000:00:02.0/config") reads the
        // header. Linux gives non-root readers the first 64 bytes (the standard header) and
        // root 256 or 4096; one file here cannot answer by reader, so it holds what Linux
        // shows everybody: the 64-byte header, a copy made at boot (no device is read). No
        // capability list for anyone (Hydra's own drivers read the hardware directly).
        out.push(file(format!("{}/config", dir), c[..64].to_vec(), 0o444));
        if !owned_elsewhere(class) {
            let drv = pci_driver(class, vendor, device);
            let mut ue = String::new();
            if let Some(d) = drv {
                ue.push_str(&format!("DRIVER={}\n", d));
                out.push(Entry::Link(format!("{}/driver", dir), format!("../../../bus/pci/drivers/{}", d)));
                if !drivers.contains(&d) {
                    drivers.push(d);
                }
            }
            ue.push_str(&format!(
                "PCI_CLASS={:X}\nPCI_ID={:04X}:{:04X}\nPCI_SUBSYS_ID={:04X}:{:04X}\nPCI_SLOT_NAME={}\nMODALIAS={}\n",
                class, vendor, device, sv, sd, name, modalias
            ));
            out.push(file(format!("{}/uevent", dir), ue.into_bytes(), 0o644));
        }
        out.push(Entry::Link(format!("{}/subsystem", dir), String::from("../../../bus/pci")));
        out.push(Entry::Link(format!("/sys/bus/pci/devices/{}", name), format!("../../../devices/pci0000:00/{}", name)));
    }
    for d in drivers {
        out.push(Entry::Dir(format!("/sys/bus/pci/drivers/{}", d)));
    }
    out
}

/// What a previous boot left of PCI functions that are gone (another machine: a stick
/// moved from one PC to another).
pub fn pci_stale(funcs: &[PciFunc]) -> Vec<Stale> {
    // No snapshot (no PCI found, or none taken): remove nothing
    if funcs.is_empty() {
        return Vec::new();
    }
    let keep: Vec<String> = funcs.iter().map(slot).collect();
    alloc::vec![
        Stale { dir: String::from("/sys/bus/pci/devices"), prefix: String::from("0000:"), keep: keep.clone() },
        Stale { dir: String::from("/sys/devices/pci0000:00"), prefix: String::from("0000:"), keep },
    ]
}

// ---------------------------------------------------------------------------------------
// USB
// ---------------------------------------------------------------------------------------

/// A USB disk as the USB driver lists it (`MSG_BLOCK_LIST`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct UsbDisk {
    /// Root port (1-based).
    pub root_port: u8,
    /// Hubs between the root port and the disk.
    pub tier: u8,
    /// xHCI protocol speed ID (1 full, 2 low, 3 high, 4 SuperSpeed, 5 SuperSpeedPlus).
    pub speed: u8,
    /// Hub ports below the root port, 4 bits per tier.
    pub route: u32,
    /// USB vendor ID.
    pub vid: u16,
    /// USB product ID.
    pub pid: u16,
    /// SCSI INQUIRY vendor and product.
    pub model: String,
    /// USB serial number.
    pub serial: String,
    /// Interface number.
    pub iface: u8,
    // wave16 GM begin
    /// The USB driver's disk number (the block unit is `1 + disk`).
    pub disk: u32,
    /// INQUIRY's vendor (8), product (16) and revision (4) fields, trimmed.
    pub inq_vendor: String,
    /// (INQUIRY product)
    pub inq_product: String,
    /// (INQUIRY revision)
    pub inq_rev: String,
    // wave16 GM end
}

/// The records of a `MSG_BLOCK_LIST` reply (`n` records in `w`).
pub fn parse_block_list(w: &[u8], n: usize) -> Vec<UsbDisk> {
    let rec = crate::ipc::protocol::BLOCK_LIST_RECORD;
    let text = |b: &[u8]| String::from(String::from_utf8_lossy(b).trim_matches(|c: char| c == ' ' || c == '\0'));
    (0..n)
        .filter_map(|i| {
            let r = w.get(i * rec..(i + 1) * rec)?;
            Some(UsbDisk {
                root_port: r[20],
                tier: r[21],
                speed: r[22],
                route: u32::from_le_bytes(r[24..28].try_into().ok()?),
                vid: u16::from_le_bytes([r[28], r[29]]),
                pid: u16::from_le_bytes([r[30], r[31]]),
                model: text(&r[32..72]),
                serial: text(&r[72..104]),
                iface: r[104],
                // wave16 GM begin
                disk: u32::from_le_bytes(r[0..4].try_into().ok()?),
                inq_vendor: text(&r[32..40]),
                inq_product: text(&r[41..57]),
                inq_rev: text(&r[58..62]),
                // wave16 GM end
            })
        })
        .collect()
}

/// Linux's speed file value (Mbit/s) of an xHCI speed ID.
fn usb_speed(id: u8) -> &'static str {
    match id {
        1 => "12",
        2 => "1.5",
        3 => "480",
        4 => "5000",
        5 => "10000",
        _ => "480",
    }
}

/// The `devpath` of a disk below its root port: `P` or `P.H1.H2...`.
fn usb_devpath(d: &UsbDisk) -> String {
    let mut s = format!("{}", d.root_port);
    for t in 0..d.tier.min(5) {
        s.push_str(&format!(".{}", (d.route >> (4 * t as u32)) & 0xF));
    }
    s
}

/// A string descriptor's bytes are not kept; these are the device's descriptors as
/// `descriptors` and usbfs reads return them: the device descriptor, then the
/// configuration descriptor with its interface and endpoints.
#[allow(clippy::too_many_arguments)]
fn usb_descriptors(bcd_usb: u16, class: [u8; 3], mps0: u8, vid: u16, pid: u16, bcd_dev: u16, iface: [u8; 4], endpoints: &[(u8, u8, u16, u8)], power_ma: u16) -> Vec<u8> {
    let mut d = Vec::new();
    d.extend_from_slice(&[18, 1]);
    d.extend_from_slice(&bcd_usb.to_le_bytes());
    d.extend_from_slice(&[class[0], class[1], class[2], mps0]);
    d.extend_from_slice(&vid.to_le_bytes());
    d.extend_from_slice(&pid.to_le_bytes());
    d.extend_from_slice(&bcd_dev.to_le_bytes());
    d.extend_from_slice(&[1, 2, 3, 1]); // iManufacturer, iProduct, iSerial, one configuration
    let total = 9 + 9 + 7 * endpoints.len();
    d.extend_from_slice(&[9, 2]);
    d.extend_from_slice(&(total as u16).to_le_bytes());
    d.extend_from_slice(&[1, 1, 0, 0xE0, (power_ma / 2).min(255) as u8]);
    d.extend_from_slice(&[9, 4, iface[0], 0, endpoints.len() as u8, iface[1], iface[2], iface[3], 0]);
    for &(addr, attr, mps, interval) in endpoints {
        d.push(7);
        d.push(5);
        d.push(addr);
        d.push(attr);
        d.extend_from_slice(&mps.to_le_bytes());
        d.push(interval);
    }
    d
}

/// Device number of `/dev/bus/usb/BBB/DDD` (major 189, minor `(bus - 1) * 128 + dev - 1`).
pub fn usb_rdev(bus: u32, dev: u32) -> u64 {
    super::chardev::makedev(189, ((bus - 1) * 128 + dev - 1) as u64)
}

/// The sysfs attributes of a USB device (`name`, value).
#[allow(clippy::too_many_arguments)]
fn usb_device_attrs(vid: u16, pid: u16, class: [u8; 3], mps0: u8, bus: u32, dev: u32, devpath: &str, speed: &str, version: &str, maxchild: u8, strings: [&str; 3]) -> Vec<(&'static str, String)> {
    let mut v = alloc::vec![
        ("idVendor", format!("{:04x}\n", vid)),
        ("idProduct", format!("{:04x}\n", pid)),
        ("bcdDevice", String::from("0100\n")),
        ("bDeviceClass", format!("{:02x}\n", class[0])),
        ("bDeviceSubClass", format!("{:02x}\n", class[1])),
        ("bDeviceProtocol", format!("{:02x}\n", class[2])),
        ("bNumConfigurations", String::from("1\n")),
        ("bConfigurationValue", String::from("1\n")),
        ("bNumInterfaces", String::from(" 1\n")),
        ("bMaxPacketSize0", format!("{}\n", mps0)),
        ("bmAttributes", String::from("e0\n")),
        ("busnum", format!("{}\n", bus)),
        ("devnum", format!("{}\n", dev)),
        ("devpath", format!("{}\n", devpath)),
        ("speed", format!("{}\n", speed)),
        ("version", format!("{}\n", version)),
        ("maxchild", format!("{}\n", maxchild)),
        ("authorized", String::from("1\n")),
        // lsusb -t reads these three
        ("configuration", String::from("\n")),
        ("rx_lanes", String::from("1\n")),
        ("tx_lanes", String::from("1\n")),
    ];
    for (name, s) in [("manufacturer", strings[0]), ("product", strings[1]), ("serial", strings[2])] {
        if !s.is_empty() {
            v.push((name, format!("{}\n", s)));
        }
    }
    v
}

/// The USB files: for controller `k` (its PCI slot) the buses `2k + 1` (USB 2 root hub) and
/// `2k + 2` (USB 3), and the disks on them (`(controller index, disk)`). Also the
/// descriptors each `/dev/bus/usb` node returns (by minor) and what a previous boot left.
pub fn usb_entries(controllers: &[String], disks: &[(usize, UsbDisk)]) -> (Vec<Entry>, Vec<(u32, Vec<u8>)>, Vec<Stale>) {
    let mut out = Vec::new();
    let mut nodes: Vec<(u32, Vec<u8>)> = Vec::new();
    let mut sys_names: Vec<String> = Vec::new();
    let mut bus_dirs: Vec<String> = Vec::new();
    let mut stale = Vec::new();
    for (k, slot) in controllers.iter().enumerate() {
        let ctrl = format!("/sys/devices/pci0000:00/{}", slot);
        let mut hubs: Vec<String> = Vec::new();
        for (j, super_speed) in [false, true].into_iter().enumerate() {
            let bus = (2 * k + j + 1) as u32;
            let (pid, bcd_usb, proto, mps0, speed, version) =
                if super_speed { (0x0003u16, 0x0300u16, 3u8, 9u8, "5000", " 3.00") } else { (0x0002, 0x0200, 1, 64, "480", " 2.00") };
            let hub = format!("usb{}", bus);
            hubs.push(hub.clone());
            let hdir = format!("{}/{}", ctrl, hub);
            let on_bus: Vec<&UsbDisk> = disks.iter().filter(|(c, d)| *c == k && (d.speed >= 4) == super_speed).map(|(_, d)| d).collect();
            let maxchild = on_bus.iter().map(|d| d.root_port).max().unwrap_or(0).max(4);
            let desc = usb_descriptors(bcd_usb, [9, 0, proto], mps0, 0x1D6B, pid, 0x0100, [0, 9, 0, 0], &[(0x81, 3, 4, 12)], 0);
            nodes.push(((bus - 1) * 128, desc.clone()));
            for (n, v) in usb_device_attrs(0x1D6B, pid, [9, 0, proto], mps0, bus, 1, "0", speed, version, maxchild, ["Hydra xhci-hcd", "xHCI Host Controller", slot]) {
                out.push(file(format!("{}/{}", hdir, n), v.into_bytes(), 0o444));
            }
            out.push(file(format!("{}/removable", hdir), &b"unknown\n"[..], 0o444));
            out.push(file(format!("{}/descriptors", hdir), desc, 0o444));
            out.push(file(
                format!("{}/uevent", hdir),
                format!("MAJOR=189\nMINOR={}\nDEVNAME=bus/usb/{:03}/001\nDEVTYPE=usb_device\nDRIVER=usb\nPRODUCT=1d6b/{:x}/100\nTYPE=9/0/{}\nBUSNUM={:03}\nDEVNUM=001\n", (bus - 1) * 128, bus, pid, proto, bus).into_bytes(),
                0o644,
            ));
            out.push(Entry::Link(format!("{}/subsystem", hdir), String::from("../../../../bus/usb")));
            out.push(Entry::Link(format!("{}/driver", hdir), String::from("../../../../bus/usb/drivers/usb")));
            let ifname = format!("{}-0:1.0", bus);
            let idir = format!("{}/{}", hdir, ifname);
            for (n, v) in [("bInterfaceClass", "09"), ("bInterfaceSubClass", "00"), ("bInterfaceProtocol", "00"), ("bInterfaceNumber", "00"), ("bAlternateSetting", " 0"), ("bNumEndpoints", "01")] {
                out.push(file(format!("{}/{}", idir, n), format!("{}\n", v).into_bytes(), 0o444));
            }
            out.push(file(format!("{}/modalias", idir), format!("usb:v1D6Bp{:04X}d0100dc09dsc00dp{:02X}ic09isc00ip00in00\n", pid, proto).into_bytes(), 0o444));
            out.push(file(format!("{}/uevent", idir), format!("DEVTYPE=usb_interface\nDRIVER=hub\nPRODUCT=1d6b/{:x}/100\nTYPE=9/0/{}\nINTERFACE=9/0/0\n", pid, proto).into_bytes(), 0o644));
            out.push(Entry::Link(format!("{}/subsystem", idir), String::from("../../../../../bus/usb")));
            out.push(Entry::Link(format!("{}/driver", idir), String::from("../../../../../bus/usb/drivers/hub")));
            out.push(Entry::Link(format!("/sys/bus/usb/devices/{}", hub), format!("../../../devices/pci0000:00/{}/{}", slot, hub)));
            out.push(Entry::Link(format!("/sys/bus/usb/devices/{}", ifname), format!("../../../devices/pci0000:00/{}/{}/{}", slot, hub, ifname)));
            sys_names.push(hub.clone());
            sys_names.push(ifname.clone());
            let bdir = format!("{:03}", bus);
            out.push(Entry::Node(format!("/dev/bus/usb/{}/001", bdir), usb_rdev(bus, 1), 0o644));
            let mut bus_nodes = alloc::vec![String::from("001")];
            // The disks on this bus, numbered from 2 in their order
            let mut keep_here = alloc::vec![ifname.clone()];
            for (i, d) in on_bus.iter().enumerate() {
                let dev = i as u32 + 2;
                let path = usb_devpath(d);
                let name = format!("{}-{}", bus, path);
                let ddir = format!("{}/{}", hdir, name);
                let (dmps0, bcd) = if d.speed >= 4 { (9u8, 0x0300u16) } else { (64, 0x0210) };
                let bulk = if d.speed >= 4 { 1024 } else { 512 };
                let desc = usb_descriptors(bcd, [0, 0, 0], dmps0, d.vid, d.pid, 0x0100, [d.iface, 8, 6, 0x50], &[(0x81, 2, bulk, 0), (0x02, 2, bulk, 0)], 500);
                let minor = (bus - 1) * 128 + dev - 1;
                nodes.push((minor, desc.clone()));
                let (vendor, product) = match d.model.split_once(' ') {
                    Some((v, p)) => (v.trim(), p.trim()),
                    None => ("", d.model.trim()),
                };
                let version = if d.speed >= 4 { " 3.00" } else { " 2.10" };
                for (n, v) in usb_device_attrs(d.vid, d.pid, [0, 0, 0], dmps0, bus, dev, &path, usb_speed(d.speed), version, 0, [vendor, product, d.serial.as_str()]) {
                    out.push(file(format!("{}/{}", ddir, n), v.into_bytes(), 0o444));
                }
                out.push(file(format!("{}/removable", ddir), &b"removable\n"[..], 0o444));
                out.push(file(format!("{}/descriptors", ddir), desc, 0o444));
                // w23-u: `1` written here powers the disk off (udisks2's PowerOff: Dolphin's
                // eject; the kernel's `devices::remove_file`)
                out.push(file(format!("{}/remove", ddir), &b""[..], 0o200));
                out.push(file(
                    format!("{}/uevent", ddir),
                    format!("MAJOR=189\nMINOR={}\nDEVNAME=bus/usb/{:03}/{:03}\nDEVTYPE=usb_device\nDRIVER=usb\nPRODUCT={:x}/{:x}/100\nTYPE=0/0/0\nBUSNUM={:03}\nDEVNUM={:03}\n", minor, bus, dev, d.vid, d.pid, bus, dev).into_bytes(),
                    0o644,
                ));
                out.push(Entry::Link(format!("{}/subsystem", ddir), String::from("../../../../../bus/usb")));
                out.push(Entry::Link(format!("{}/driver", ddir), String::from("../../../../../bus/usb/drivers/usb")));
                let ifname = format!("{}:1.{}", name, d.iface);
                let idir = format!("{}/{}", ddir, ifname);
                for (n, v) in [
                    ("bInterfaceClass", String::from("08")),
                    ("bInterfaceSubClass", String::from("06")),
                    ("bInterfaceProtocol", String::from("50")),
                    ("bInterfaceNumber", format!("{:02x}", d.iface)),
                    ("bAlternateSetting", String::from(" 0")),
                    ("bNumEndpoints", String::from("02")),
                ] {
                    out.push(file(format!("{}/{}", idir, n), format!("{}\n", v).into_bytes(), 0o444));
                }
                let alias = format!("usb:v{:04X}p{:04X}d0100dc00dsc00dp00ic08isc06ip50in{:02X}", d.vid, d.pid, d.iface);
                out.push(file(format!("{}/modalias", idir), format!("{}\n", alias).into_bytes(), 0o444));
                out.push(file(format!("{}/uevent", idir), format!("DEVTYPE=usb_interface\nDRIVER=usb-storage\nPRODUCT={:x}/{:x}/100\nTYPE=0/0/0\nINTERFACE=8/6/80\nMODALIAS={}\n", d.vid, d.pid, alias).into_bytes(), 0o644));
                out.push(Entry::Link(format!("{}/subsystem", idir), String::from("../../../../../../bus/usb")));
                out.push(Entry::Link(format!("{}/driver", idir), String::from("../../../../../../bus/usb/drivers/usb-storage")));
                out.push(Entry::Link(format!("/sys/bus/usb/devices/{}", name), format!("../../../devices/pci0000:00/{}/{}/{}", slot, hub, name)));
                out.push(Entry::Link(format!("/sys/bus/usb/devices/{}", ifname), format!("../../../devices/pci0000:00/{}/{}/{}/{}", slot, hub, name, ifname)));
                sys_names.push(name.clone());
                sys_names.push(ifname);
                keep_here.push(name);
                let dn = format!("{:03}", dev);
                out.push(Entry::Node(format!("/dev/bus/usb/{}/{}", bdir, dn), usb_rdev(bus, dev), 0o644));
                bus_nodes.push(dn);
            }
            stale.push(Stale { dir: hdir.clone(), prefix: format!("{}-", bus), keep: keep_here });
            stale.push(Stale { dir: format!("/dev/bus/usb/{}", bdir), prefix: String::new(), keep: bus_nodes });
            bus_dirs.push(bdir);
        }
        stale.push(Stale { dir: ctrl.clone(), prefix: String::from("usb"), keep: hubs });
    }
    for d in ["usb", "hub", "usb-storage"] {
        out.push(Entry::Dir(format!("/sys/bus/usb/drivers/{}", d)));
    }
    out.push(Entry::Dir(String::from("/sys/bus/usb/devices")));
    out.push(Entry::Dir(String::from("/dev/bus/usb")));
    stale.push(Stale { dir: String::from("/sys/bus/usb/devices"), prefix: String::new(), keep: sys_names });
    stale.push(Stale { dir: String::from("/dev/bus/usb"), prefix: String::new(), keep: bus_dirs });
    (out, nodes, stale)
}

// ---------------------------------------------------------------------------------------
// Gathering and the /dev/bus/usb device files
// ---------------------------------------------------------------------------------------

/// The USB disks the USB driver listed at boot ([`capture_usb`]).
static USB_DISKS: spin::Mutex<Vec<UsbDisk>> = spin::Mutex::new(Vec::new());
/// The descriptors behind each `/dev/bus/usb` minor (from the last [`entries`]).
static USB_NODES: spin::Mutex<Vec<(u32, Vec<u8>)>> = spin::Mutex::new(Vec::new());

/// Asks the USB driver for its disks (`MSG_BLOCK_LIST`), at boot right after the disk
/// scan (whose requests to the driver this one joins), and in the hot-plug task (wave18 GB:
/// there a queued call, as the task's other requests, `fs::blockdev::usb_list_records`).
#[cfg(target_os = "uefi")]
pub fn capture_usb() {
    if let Ok(recs) = crate::fs::blockdev::usb_list_records() {
        *USB_DISKS.lock() = parse_block_list(&recs, recs.len() / crate::ipc::protocol::BLOCK_LIST_RECORD);
    }
}

/// Host builds: no USB driver.
#[cfg(not(target_os = "uefi"))]
pub fn capture_usb() {}

/// Host tests: sets the USB disks.
pub fn set_usb_disks(d: Vec<UsbDisk>) {
    *USB_DISKS.lock() = d;
}

// wave16 GM begin
/// The xHCI controllers' PCI slots (the USB driver drives the first).
pub fn xhci_slots() -> Vec<String> {
    crate::arch::hwsnap::pci().iter().filter(|f| f.config.len() >= 12 && f.config[0x0B] == 0x0C && f.config[0x0A] == 0x03 && f.config[0x09] == 0x30).map(slot).collect()
}

/// The USB part alone (after a disk was plugged in or pulled out): the files to write and
/// what to remove first.
pub fn usb_part() -> (Vec<Entry>, Vec<Stale>) {
    let disks: Vec<(usize, UsbDisk)> = USB_DISKS.lock().iter().cloned().map(|d| (0, d)).collect();
    let (mut usb, mut nodes, mut stale) = usb_entries(&xhci_slots(), &disks);
    // w26-d: the USB printers (after the disks on their bus)
    #[cfg(target_os = "uefi")]
    {
        let (pe, pn, ps) = super::usblp::usb_printer_entries(&xhci_slots(), &disks);
        usb.extend(pe);
        nodes.extend(pn);
        stale.extend(ps);
        usb_generic_into(&xhci_slots(), &mut usb, &mut nodes, &mut stale); // w28-s
    }
    *USB_NODES.lock() = nodes;
    (usb, stale)
}

/// w28-s: the USB disks' places `(root port, route)` (usbfs leaves them to this file).
pub fn usb_disk_places() -> Vec<(u8, u32)> {
    USB_DISKS.lock().iter().map(|d| (d.root_port, d.route)).collect()
}

/// w28-s: the other USB devices (`usbdevfs.rs`) into the USB part: their entries and
/// nodes, and their names kept out of the stale lists (else every rewrite removed and made
/// their nodes again, and the session user lost them).
#[cfg(target_os = "uefi")]
fn usb_generic_into(ctrls: &[String], usb: &mut Vec<Entry>, nodes: &mut Vec<(u32, Vec<u8>)>, stale: &mut Vec<Stale>) {
    let (ge, gn, keep, gs) = super::usbdevfs::usb_generic_entries(ctrls);
    usb.extend(ge);
    nodes.extend(gn);
    for st in stale.iter_mut() {
        for (dir, name) in &keep {
            if *dir == st.dir && name.starts_with(st.prefix.as_str()) {
                st.keep.push(name.clone());
            }
        }
    }
    stale.extend(gs);
}

/// Where USB disk `disk` (the driver's number) sits in sysfs: its USB interface directory
/// (`/sys/devices/pci0000:00/<slot>/usb2/2-3/2-3:1.0`), the controller's slot, and the disk's
/// USB facts. `None` when the driver did not list it.
pub fn usb_disk_place(disk: u32) -> Option<(String, String, UsbDisk)> {
    let d = USB_DISKS.lock().iter().find(|d| d.disk == disk).cloned()?;
    let slot = xhci_slots().into_iter().next()?;
    Some((usb_iface_dir(&slot, &d), slot, d))
}

// w23-u begin
/// The driver's number of the USB disk whose USB device directory is `dir`
/// (`/sys/devices/pci0000:00/<slot>/usb2/2-3`, as [`usb_entries`] writes it).
pub fn usb_disk_at(dir: &str) -> Option<u32> {
    let slot = xhci_slots().into_iter().next()?;
    USB_DISKS.lock().iter().find(|d| usb_iface_dir(&slot, d).rsplit_once('/').map(|(p, _)| p) == Some(dir)).map(|d| d.disk)
}
// w23-u end

/// The USB interface directory of disk `d` on the controller in PCI slot `slot` (index 0),
/// as [`usb_entries`] writes it.
pub fn usb_iface_dir(slot: &str, d: &UsbDisk) -> String {
    let bus = if d.speed >= 4 { 2 } else { 1 };
    let name = format!("{}-{}", bus, usb_devpath(d));
    format!("/sys/devices/pci0000:00/{}/usb{}/{}/{}:1.{}", slot, bus, name, name, d.iface)
}

/// udev's `ID_PATH` of a USB disk (`pci-0000:00:14.0-usb-0:3:1.0-scsi-0:0:0:0`).
pub fn usb_id_path(slot: &str, d: &UsbDisk) -> String {
    format!("pci-{}-usb-0:{}:1.{}-scsi-0:0:0:0", slot, usb_devpath(d), d.iface)
}
// wave16 GM end

/// Everything to write (DMI, PCI, USB) and what to remove first.
pub fn entries() -> (Vec<Entry>, Vec<Stale>) {
    let mut out = Vec::new();
    let mut stale = Vec::new();
    if let Some((entry, table)) = crate::arch::hwsnap::smbios() {
        out.extend(dmi_entries(&entry, &table));
    }
    out.extend(acpi_entries(&crate::arch::hwsnap::acpi_tables())); // w27-a
    let funcs = crate::arch::hwsnap::pci();
    if !funcs.is_empty() {
        stale.extend(pci_stale(&funcs));
        out.extend(pci_entries(&funcs));
    }
    // The USB driver drives the first xHCI controller: its disks are on that one
    let ctrls: Vec<String> = funcs.iter().filter(|f| f.config.len() >= 12 && f.config[0x0B] == 0x0C && f.config[0x0A] == 0x03 && f.config[0x09] == 0x30).map(slot).collect();
    let disks: Vec<(usize, UsbDisk)> = USB_DISKS.lock().iter().cloned().map(|d| (0, d)).collect();
    let (usb, mut nodes, usb_stale) = usb_entries(&ctrls, &disks);
    out.extend(usb);
    stale.extend(usb_stale);
    // w26-d: the USB printers (after the disks on their bus)
    #[cfg(target_os = "uefi")]
    {
        let (pe, pn, ps) = super::usblp::usb_printer_entries(&ctrls, &disks);
        out.extend(pe);
        nodes.extend(pn);
        stale.extend(ps);
        usb_generic_into(&ctrls, &mut out, &mut nodes, &mut stale); // w28-s
    }
    *USB_NODES.lock() = nodes;
    (out, stale)
}

/// An open `/dev/bus/usb/BBB/DDD`: reads return the device's descriptors (as usbfs); it
/// cannot send requests to the device (ioctls: `ENOTTY`, writes: `EPERM`).
pub struct UsbNode {
    minor: u32,
    data: Vec<u8>,
    pos: spin::Mutex<u64>,
    nonblock: core::sync::atomic::AtomicBool,
}

/// Opens `/dev/bus/usb` minor `minor`.
pub fn usb_open(minor: u32, flags: u32) -> Result<alloc::sync::Arc<dyn super::chardev::CharDevice>, i64> {
    let data = USB_NODES.lock().iter().find(|(m, _)| *m == minor).map(|(_, d)| d.clone()).ok_or(-6i64)?; // ENXIO
    Ok(alloc::sync::Arc::new(UsbNode { minor, data, pos: spin::Mutex::new(0), nonblock: core::sync::atomic::AtomicBool::new(flags & 0o4000 != 0) }))
}

impl super::chardev::CharDevice for UsbNode {
    fn read(&self, buf: &mut [u8]) -> i64 {
        let mut pos = self.pos.lock();
        let at = (*pos as usize).min(self.data.len());
        let n = buf.len().min(self.data.len() - at);
        buf[..n].copy_from_slice(&self.data[at..at + n]);
        *pos += n as u64;
        n as i64
    }

    fn write(&self, _data: &[u8]) -> i64 {
        -1 // EPERM
    }

    fn pread(&self, buf: &mut [u8], offset: u64) -> Option<i64> {
        let at = (offset as usize).min(self.data.len());
        let n = buf.len().min(self.data.len() - at);
        buf[..n].copy_from_slice(&self.data[at..at + n]);
        Some(n as i64)
    }

    fn seek(&self, offset: i64, whence: u32) -> Option<i64> {
        let mut pos = self.pos.lock();
        let base = match whence {
            0 => 0,
            1 => *pos as i64,
            2 => self.data.len() as i64,
            _ => return Some(-22),
        };
        match base.checked_add(offset) {
            Some(p) if p >= 0 => *pos = p as u64,
            _ => return Some(-22),
        }
        Some(*pos as i64)
    }

    fn poll_events(&self) -> u32 {
        0x5
    }

    fn add_wait_queues(&self, _waits: &mut crate::task::wait::WaitSet) {}

    fn rdev(&self) -> u64 {
        super::chardev::makedev(189, self.minor as u64)
    }

    fn path(&self) -> String {
        format!("/dev/bus/usb/{:03}/{:03}", self.minor / 128 + 1, self.minor % 128 + 1)
    }

    fn set_nonblock(&self, on: bool) {
        self.nonblock.store(on, core::sync::atomic::Ordering::Relaxed);
    }

    fn nonblock(&self) -> bool {
        self.nonblock.load(core::sync::atomic::Ordering::Relaxed)
    }

    fn stat(&self) -> super::types::LinuxStat {
        let mut st = super::types::LinuxStat::default();
        st.st_dev = 6;
        st.st_ino = self.rdev() | 0x3_0000_0000;
        st.st_mode = 0o020644;
        st.st_nlink = 1;
        st.st_rdev = self.rdev();
        st.st_size = self.data.len() as i64;
        st.st_blksize = 4096;
        st
    }
}
