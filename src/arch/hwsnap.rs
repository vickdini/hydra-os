//! # Hardware facts kept from the boot, for the diagnostics tools (wave15 GD)
//!
//! What `dmidecode`, `lspci`, `inxi`, `lshw` and `/proc/cpuinfo` read on Linux, taken once
//! while it is safe to take:
//!
//! - the **SMBIOS** entry point and structure table the firmware gave ([`capture_firmware`],
//!   before the firmware is left: its configuration table names them), copied so the
//!   memory they were in may be reused;
//! - every **PCI** function's configuration space (256 bytes) and the sizes of its base
//!   address registers ([`capture_pci`], after the firmware is left and before any driver
//!   starts: sizing a BAR turns the device's decoding off for a moment);
//! - the boot CPU's **microcode** revision (`IA32_BIOS_SIGN_ID`).
//!
//! The Linux layer turns them into sysfs files (`compat/linux/hwinfo.rs`). Nothing here
//! changes the hardware beyond the BAR sizing, which restores every register it touched.

use alloc::vec::Vec;
use core::sync::atomic::{AtomicU64, Ordering};
use spin::Mutex;

/// One PCI function as it was at boot.
#[derive(Clone)]
pub struct PciFunc {
    /// Bus, device, function.
    pub bus: u8,
    /// Device (slot).
    pub dev: u8,
    /// Function.
    pub func: u8,
    /// Configuration space, the first 256 bytes.
    pub config: Vec<u8>,
    /// Resources as Linux's `resource` file has them: `(start, size, flags)` for BARs 0..6
    /// and the expansion ROM (index 6); size 0 for none.
    pub res: [(u64, u64, u64); 7],
}

/// The SMBIOS entry point and the structure table.
static SMBIOS: Mutex<Option<(Vec<u8>, Vec<u8>)>> = Mutex::new(None);
/// The PCI functions.
static PCI: Mutex<Vec<PciFunc>> = Mutex::new(Vec::new());
/// Microcode revision of the boot CPU (0: unknown).
static UCODE: AtomicU64 = AtomicU64::new(0);
/// w27-a: the firmware's ACPI tables (signature, bytes), in the RSDT/XSDT's order with the
/// DSDT and FACS after the FADT.
static ACPI_TABLES: Mutex<Vec<([u8; 4], Vec<u8>)>> = Mutex::new(Vec::new());

/// w27-a: the ACPI tables taken at boot (`/sys/firmware/acpi/tables`).
pub fn acpi_tables() -> Vec<([u8; 4], Vec<u8>)> {
    ACPI_TABLES.lock().clone()
}

/// w27-a: copies every ACPI table the RSDP names (through the XSDT, else the RSDT), and the
/// FADT's DSDT and FACS; at most 4 MiB a table, 16 MiB in all. Firmware memory, identity
/// mapped: call before the firmware is left.
#[cfg(target_os = "uefi")]
fn capture_acpi() {
    let Some(rsdp) = crate::arch::iommu::acpi_rsdp() else { return };
    let head = phys_bytes(rsdp, 36);
    if &head[..8] != b"RSD PTR " {
        return;
    }
    let u32_at = |b: &[u8], o: usize| u32::from_le_bytes([b[o], b[o + 1], b[o + 2], b[o + 3]]);
    let u64_at = |b: &[u8], o: usize| u32_at(b, o) as u64 | (u32_at(b, o + 4) as u64) << 32;
    let (sdt, entry) = if head[15] >= 2 && u64_at(&head, 24) != 0 { (u64_at(&head, 24), 8usize) } else { (u32_at(&head, 16) as u64, 4usize) };
    if sdt == 0 {
        return;
    }
    let mut total = 0usize;
    let mut out: Vec<([u8; 4], Vec<u8>)> = Vec::new();
    let mut take = |addr: u64, out: &mut Vec<([u8; 4], Vec<u8>)>| -> Option<Vec<u8>> {
        if addr == 0 || addr >= 1 << 40 {
            return None;
        }
        let h = phys_bytes(addr, 8);
        let len = u32_at(&h, 4) as usize;
        if !(24..=4 << 20).contains(&len) || total + len > 16 << 20 || !h[..4].iter().all(|c| c.is_ascii_alphanumeric() || *c == b'_') {
            return None;
        }
        total += len;
        let t = phys_bytes(addr, len);
        out.push(([h[0], h[1], h[2], h[3]], t.clone()));
        Some(t)
    };
    let Some(root) = take(sdt, &mut out) else { return };
    let mut at = 36;
    while at + entry <= root.len().min(36 + 4096 * entry) {
        let t = if entry == 8 { u64_at(&root, at) } else { u32_at(&root, at) as u64 };
        at += entry;
        if let Some(f) = take(t, &mut out) {
            if &f[..4] == b"FACP" {
                let dsdt = if f.len() >= 148 && u64_at(&f, 140) != 0 { u64_at(&f, 140) } else if f.len() >= 44 { u32_at(&f, 40) as u64 } else { 0 };
                let _ = take(dsdt, &mut out);
                let facs = if f.len() >= 140 && u64_at(&f, 132) != 0 { u64_at(&f, 132) } else if f.len() >= 40 { u32_at(&f, 36) as u64 } else { 0 };
                let _ = take(facs, &mut out);
            }
        }
    }
    crate::kprintln!("[hwsnap] ACPI: {} tables ({} bytes) kept for /sys/firmware/acpi/tables", out.len(), total);
    *ACPI_TABLES.lock() = out;
}

/// The SMBIOS entry point and table (copies), if the firmware gave them.
pub fn smbios() -> Option<(Vec<u8>, Vec<u8>)> {
    SMBIOS.lock().clone()
}

/// The PCI functions found at boot.
pub fn pci() -> Vec<PciFunc> {
    PCI.lock().clone()
}

/// The boot CPU's microcode revision (0: unknown).
pub fn ucode() -> u64 {
    UCODE.load(Ordering::Relaxed)
}

/// Linux `IORESOURCE_IO`, `_MEM`, `_PREFETCH`, `_MEM_64`, `_READONLY`.
pub const IORESOURCE_IO: u64 = 0x100;
/// See [`IORESOURCE_IO`].
pub const IORESOURCE_MEM: u64 = 0x200;
/// See [`IORESOURCE_IO`].
pub const IORESOURCE_PREFETCH: u64 = 0x2000;
/// See [`IORESOURCE_IO`].
pub const IORESOURCE_MEM_64: u64 = 0x0010_0000;
/// See [`IORESOURCE_IO`].
pub const IORESOURCE_READONLY: u64 = 0x4000;

/// Copies `len` bytes of physical memory at `addr` (identity-mapped firmware memory).
#[cfg(target_os = "uefi")]
fn phys_bytes(addr: u64, len: usize) -> Vec<u8> {
    let mut v = alloc::vec![0u8; len];
    for (i, b) in v.iter_mut().enumerate() {
        // SAFETY: firmware tables the configuration table names, identity-mapped while
        // the firmware's page tables are in use
        *b = unsafe { core::ptr::read_volatile((addr as usize + i) as *const u8) };
    }
    v
}

/// Takes the SMBIOS tables and the microcode revision. Call before the firmware is left.
#[cfg(target_os = "uefi")]
pub fn capture_firmware() {
    let at = uefi::system::with_config_table(|t| {
        use uefi::table::cfg::ConfigTableEntry as E;
        t.iter().find(|e| e.guid == E::SMBIOS3_GUID).or_else(|| t.iter().find(|e| e.guid == E::SMBIOS_GUID)).map(|e| e.address as u64)
    });
    if let Some(addr) = at {
        let head = phys_bytes(addr, 32);
        if let Some((entry_len, table, table_len)) = crate::compat::linux::hwinfo::smbios_entry(&head) {
            let entry = phys_bytes(addr, entry_len);
            let data = phys_bytes(table, table_len);
            crate::kprintln!("[hwsnap] SMBIOS {} entry at {:#x}: table {} bytes at {:#x}", if head.starts_with(b"_SM3_") { "3" } else { "2" }, addr, table_len, table);
            *SMBIOS.lock() = Some((entry, data));
        } else {
            crate::kprintln!("[hwsnap] SMBIOS entry at {:#x} not recognized", addr);
        }
    } else {
        crate::kprintln!("[hwsnap] the firmware gave no SMBIOS tables");
    }
    capture_acpi(); // w27-a
    // IA32_BIOS_SIGN_ID (0x8B): write 0, CPUID 1, read; the revision is the high half.
    // Real Intel CPUs only: under a hypervisor (CPUID.1:ECX[31]) the write may fault, and
    // the guest's value means nothing anyway.
    // SAFETY: architectural MSR on every Intel CPU since the P6
    unsafe {
        let intel = core::arch::x86_64::__cpuid(0).ebx == 0x756E_6547; // "Genu"
        let guest = core::arch::x86_64::__cpuid(1).ecx & (1 << 31) != 0;
        if intel && !guest {
            x86_64::registers::model_specific::Msr::new(0x8B).write(0);
            let _ = core::arch::x86_64::__cpuid(1);
            UCODE.store(x86_64::registers::model_specific::Msr::new(0x8B).read() >> 32, Ordering::Relaxed);
        }
    }
}

/// Host builds: nothing to take.
#[cfg(not(target_os = "uefi"))]
pub fn capture_firmware() {}

/// Takes every PCI function's configuration space and BAR sizes. Call after the firmware
/// is left and before the drivers start: a BAR is sized with the device's decoding off.
#[cfg(target_os = "uefi")]
pub fn capture_pci() {
    use super::pci::{pci_read_u16, pci_read_u32, pci_read_u8, pci_write_u32};
    let mut found = Vec::new();
    // Every bus (a flat list: bridges are not followed, so a function's sysfs path is always
    // /sys/devices/pci0000:00/<slot>; the real topology is for D2)
    for bus in 0..=255u8 {
        for dev in 0..32u8 {
            if matches!(pci_read_u16(bus, dev, 0, 0), 0xFFFF | 0x0000) {
                continue;
            }
            let funcs = if pci_read_u8(bus, dev, 0, 0x0E) & 0x80 != 0 { 8 } else { 1 };
            for func in 0..funcs {
                if matches!(pci_read_u16(bus, dev, func, 0), 0xFFFF | 0x0000) {
                    continue;
                }
                let mut config = alloc::vec![0u8; 256];
                for off in (0..256).step_by(4) {
                    config[off..off + 4].copy_from_slice(&pci_read_u32(bus, dev, func, off as u8).to_le_bytes());
                }
                let header = config[0x0E] & 0x7F;
                let nbars = match header {
                    0 => 6,
                    1 => 2,
                    _ => 0,
                };
                let mut res = [(0u64, 0u64, 0u64); 7];
                let cmd = pci_read_u16(bus, dev, func, 0x04);
                // Decoding off while the BARs are sized (no other code runs meanwhile)
                // (32-bit writes with 0 in the status half: its bits are write-1-to-clear)
                pci_write_u32(bus, dev, func, 0x04, (cmd & !0x3) as u32);
                let mut i = 0;
                while i < nbars {
                    let off = 0x10 + 4 * i as u8;
                    let lo = pci_read_u32(bus, dev, func, off);
                    pci_write_u32(bus, dev, func, off, 0xFFFF_FFFF);
                    let lo_mask = pci_read_u32(bus, dev, func, off);
                    pci_write_u32(bus, dev, func, off, lo);
                    let mut hi_mask = 0xFFFF_FFFFu32;
                    let mut hi = 0u32;
                    let is64 = lo & 1 == 0 && (lo >> 1) & 3 == 2 && i + 1 < nbars;
                    if is64 {
                        hi = pci_read_u32(bus, dev, func, off + 4);
                        pci_write_u32(bus, dev, func, off + 4, 0xFFFF_FFFF);
                        hi_mask = pci_read_u32(bus, dev, func, off + 4);
                        pci_write_u32(bus, dev, func, off + 4, hi);
                    }
                    res[i] = crate::compat::linux::hwinfo::bar_resource(lo, hi, lo_mask, hi_mask, is64);
                    i += if is64 { 2 } else { 1 };
                }
                // The expansion ROM (0x30, or 0x38 on a bridge), enable bit kept off
                let rom_off = match header {
                    0 => Some(0x30u8),
                    1 => Some(0x38),
                    _ => None,
                };
                if let Some(off) = rom_off {
                    let lo = pci_read_u32(bus, dev, func, off);
                    pci_write_u32(bus, dev, func, off, 0xFFFF_F800);
                    let mask = pci_read_u32(bus, dev, func, off);
                    pci_write_u32(bus, dev, func, off, lo);
                    res[6] = crate::compat::linux::hwinfo::rom_resource(lo, mask);
                }
                pci_write_u32(bus, dev, func, 0x04, cmd as u32);
                found.push(PciFunc { bus, dev, func, config, res });
            }
        }
    }
    crate::kprintln!("[hwsnap] {} PCI functions recorded", found.len());
    *PCI.lock() = found;
}

/// Host builds: nothing to take.
#[cfg(not(target_os = "uefi"))]
pub fn capture_pci() {}

/// Host tests: sets the facts.
#[cfg(not(target_os = "uefi"))]
pub fn set_for_tests(smbios: Option<(Vec<u8>, Vec<u8>)>, pci: Vec<PciFunc>, ucode: u64) {
    *SMBIOS.lock() = smbios;
    *PCI.lock() = pci;
    UCODE.store(ucode, Ordering::Relaxed);
}
