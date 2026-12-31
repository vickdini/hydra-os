//! # The kernel's rules for the AML interpreter (plain logic, w30-a)
//!
//! What firmware methods may touch when [`super::acpi_aml`] runs them, the boot words,
//! the power button's decisions and the small table readings they need. The host unit
//! tests (`tests/host-w30-a`) run these; `docs/aml.md` explains them.

use super::aml::{Access, PciAddr, SPACE_EC, SPACE_IO, SPACE_MEMORY, SPACE_PCI};

/// The boot words of the AML interpreter.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Words {
    /// `aml=off`: no interpreter (the `\_S5`/`\_S3` byte search only, no power button).
    pub off: bool,
    /// `aml.ini`: `_REG` and `_INI` at start, as an OS runs them.
    pub ini: bool,
    /// `aml.pts`: `\_PTS(3)`/`\_SST` before S3 and `\_WAK(3)` after (implies `aml.ini`).
    pub pts: bool,
    /// `aml.log`: every region access in the kernel log.
    pub log: bool,
    /// `aml.button=off`: the power button is not watched.
    pub no_button: bool,
}

impl Words {
    /// The words of the boot line `text`.
    pub fn parse(text: &[u8]) -> Words {
        let mut w = Words::default();
        for word in text.split(|c| c.is_ascii_whitespace()) {
            match word {
                b"aml=off" => w.off = true,
                b"aml.ini" => w.ini = true,
                b"aml.pts" => {
                    w.pts = true;
                    w.ini = true;
                }
                b"aml.log" => w.log = true,
                b"aml.button=off" => w.no_button = true,
                _ => {}
            }
        }
        w
    }
}

/// Why an access was refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Deny {
    /// A port the kernel owns (PCI configuration mechanism, interrupt controllers, timer,
    /// DMA, the keyboard controller's and port 0x92's resets): firmware must use a
    /// PCI_Config region, and the others are the kernel's.
    KernelPort,
    /// SLP_EN in a PM1 control register: only the kernel's sleep and power-off code may
    /// start a sleep.
    SleepEnable,
    /// Memory the firmware's map does not give the firmware (RAM of any kind, the kernel's
    /// image, undescribed addresses), or above 4 GiB (not mapped for it).
    NotFirmware,
    /// A device the kernel owns: the local APIC, an I/O APIC, the HPET, an IOMMU, the
    /// framebuffer.
    Device(&'static str),
    /// A PCI register the kernel and drivers own (command, BARs, expansion ROM), or an
    /// offset past the 256-byte configuration space, or a segment other than 0.
    PciRegister,
    /// Not aligned to its width (PCI configuration and memory): an unaligned access would
    /// reach registers its address does not name.
    Unaligned,
    /// An unusual width (8-byte port access) or an address space with no handler.
    Width,
}

/// I/O ports AML may not use: (first, last).
pub const KERNEL_PORTS: &[(u16, u16)] = &[
    (0x0000, 0x001F), // DMA 1
    (0x0020, 0x0021), // PIC 1
    (0x0040, 0x0043), // PIT
    (0x0064, 0x0064), // keyboard controller command (0xFE: reset)
    (0x0092, 0x0092), // system control port A (fast reset)
    (0x00A0, 0x00A1), // PIC 2
    (0x00C0, 0x00DF), // DMA 2
    (0x04D0, 0x04D1), // ELCR (the interrupt trigger modes)
    (0x0CF8, 0x0CFF), // PCI configuration mechanism 1 (and 0xCF9, the reset control)
];

/// Whether a port access is allowed (the ports alone; see [`Policy::check`] for SLP_EN).
pub fn io_allowed(a: &Access) -> Result<(), Deny> {
    if a.width > 4 || a.width == 0 {
        return Err(Deny::Width);
    }
    let first = a.addr;
    let last = a.addr.saturating_add(a.width as u64 - 1);
    if last > 0xFFFF {
        return Err(Deny::KernelPort);
    }
    if KERNEL_PORTS.iter().any(|&(lo, hi)| first <= hi as u64 && last >= lo as u64) {
        return Err(Deny::KernelPort);
    }
    Ok(())
}

/// SLP_EN, bit 13 of a PM1 control register.
pub const SLP_EN: u64 = 1 << 13;

/// Whether a write of `v` sets SLP_EN in the PM1 control register at `cnt` (a port, or a
/// memory address for a PM1 block in memory space).
pub fn sets_sleep_enable(a: &Access, v: u64, cnt: u64) -> bool {
    if cnt == 0 {
        return false;
    }
    // The byte of the register that holds SLP_EN (bit 5 of its second byte)
    let byte = cnt.saturating_add(1);
    if byte < a.addr || byte >= a.addr.saturating_add(a.width as u64) {
        return false;
    }
    let shift = (byte - a.addr) * 8;
    (v >> shift) & 0x20 != 0
}

/// UEFI memory types (UEFI 2.10 table 7.10) the firmware's AML may touch: reserved,
/// ACPI reclaim and NVS, MMIO and MMIO port space.
pub fn firmware_type(ty: u32) -> bool {
    matches!(ty, 0 | 9 | 10 | 11 | 12)
}

/// The memory AML may touch: the firmware's ranges of the UEFI map (snapshot at boot)
/// less the devices the kernel owns.
#[derive(Clone, Debug, Default)]
pub struct MemMap {
    allowed: alloc::vec::Vec<(u64, u64)>,
    denied: alloc::vec::Vec<(u64, u64, &'static str)>,
}

impl MemMap {
    /// From the UEFI map's entries: (type, start, pages).
    pub fn from_uefi(entries: impl Iterator<Item = (u32, u64, u64)>) -> MemMap {
        let mut m = MemMap::default();
        for (ty, start, pages) in entries {
            if firmware_type(ty) {
                m.allowed.push((start, start.saturating_add(pages.saturating_mul(4096))));
            }
        }
        m
    }

    /// Takes `[start, start+len)` away (`why`: the device).
    pub fn deny(&mut self, start: u64, len: u64, why: &'static str) {
        if len > 0 {
            self.denied.push((start, start.saturating_add(len), why));
        }
    }

    /// Whether `[addr, addr+width)` may be touched.
    pub fn check(&self, addr: u64, width: u8) -> Result<(), Deny> {
        let end = addr.checked_add(width as u64).ok_or(Deny::NotFirmware)?;
        if width == 0 || width > 8 {
            return Err(Deny::Width);
        }
        if addr % width as u64 != 0 {
            return Err(Deny::Unaligned);
        }
        if end > 1 << 32 {
            return Err(Deny::NotFirmware);
        }
        if let Some(&(_, _, why)) = self.denied.iter().find(|&&(s, e, _)| addr < e && end > s) {
            return Err(Deny::Device(why));
        }
        if !self.allowed.iter().any(|&(s, e)| addr >= s && end <= e) {
            return Err(Deny::NotFirmware);
        }
        Ok(())
    }
}

fn le32(b: &[u8], at: usize) -> Option<u64> {
    b.get(at..at + 4).map(|s| u32::from_le_bytes([s[0], s[1], s[2], s[3]]) as u64)
}

fn le64(b: &[u8], at: usize) -> Option<u64> {
    Some(le32(b, at)? | le32(b, at + 4)? << 32)
}

/// The device registers ACPI tables name, for [`MemMap::deny`]: the local APIC and the
/// I/O APICs (MADT), the HPET, the IOMMUs (DMAR's DRHD units). `tables`: (signature,
/// bytes).
pub fn device_ranges<'a>(tables: impl Iterator<Item = (&'a [u8; 4], &'a [u8])>) -> alloc::vec::Vec<(u64, u64, &'static str)> {
    let mut out = alloc::vec::Vec::new();
    for (sig, t) in tables {
        match sig {
            b"APIC" => {
                if let Some(l) = le32(t, 36) {
                    out.push((l, 0x1000, "the local APIC"));
                }
                let mut i = 44;
                while i + 2 <= t.len() {
                    let (ty, len) = (t[i], t[i + 1] as usize);
                    if len < 2 {
                        break;
                    }
                    match ty {
                        1 => {
                            if let Some(a) = le32(t, i + 4) {
                                out.push((a, 0x1000, "an I/O APIC"));
                            }
                        }
                        5 => {
                            if let Some(a) = le64(t, i + 4) {
                                out.push((a, 0x1000, "the local APIC"));
                            }
                        }
                        _ => {}
                    }
                    i += len;
                }
            }
            b"HPET" => {
                if let Some(a) = le64(t, 44) {
                    out.push((a, 0x400, "the HPET"));
                }
            }
            b"DMAR" => {
                let mut i = 48;
                while i + 4 <= t.len() {
                    let ty = u16::from_le_bytes([t[i], t[i + 1]]);
                    let len = u16::from_le_bytes([t[i + 2], t[i + 3]]) as usize;
                    if len < 4 {
                        break;
                    }
                    if ty == 0 {
                        if let Some(a) = le64(t, i + 8) {
                            let pages = 1u64 << (t.get(i + 5).copied().unwrap_or(0) & 0x0F);
                            out.push((a, pages * 0x1000, "an IOMMU"));
                        }
                    }
                    i += len;
                }
            }
            _ => {}
        }
    }
    out
}

/// Whether a PCI configuration access is allowed: aligned, in the first 256 bytes of
/// segment 0; writes not to the command register, the BARs or the ROM address.
pub fn pci_allowed(a: &Access, write: bool) -> Result<(), Deny> {
    let Some(p) = a.pci else { return Err(Deny::PciRegister) };
    if !matches!(a.width, 1 | 2 | 4) {
        return Err(Deny::Width);
    }
    if a.addr % a.width as u64 != 0 {
        return Err(Deny::Unaligned);
    }
    if p.seg != 0 || a.addr + a.width as u64 > 0x100 || p.dev > 31 || p.func > 7 {
        return Err(Deny::PciRegister);
    }
    if write {
        let (lo, hi) = (a.addr, a.addr + a.width as u64 - 1);
        for (r0, r1) in [(0x04u64, 0x05u64), (0x10, 0x27), (0x30, 0x33)] {
            if lo <= r1 && hi >= r0 {
                return Err(Deny::PciRegister);
            }
        }
    }
    Ok(())
}

/// The whole policy, built once before the tables are loaded (no lock is taken per
/// access).
#[derive(Clone, Debug, Default)]
pub struct Policy {
    /// Memory firmware may touch, and devices it may not.
    pub mem: MemMap,
    /// PM1a and PM1b control ports (SLP_EN writes refused).
    pub pm1_cnt: [u16; 2],
    /// PM1a and PM1b control registers in memory space (FADT X_PM1x_CNT_BLK with address
    /// space 0), 0 for none: SLP_EN writes refused there too.
    pub pm1_cnt_mem: [u64; 2],
    /// The PCI Express configuration windows (MCFG): a memory access inside one is a
    /// configuration access, under the PCI rules.
    pub ecam: alloc::vec::Vec<Ecam>,
}

/// One MCFG entry: configuration space of segment `seg`, buses `start..=end`, at `base`
/// (the address of bus 0's function 0, even when `start` is not 0).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Ecam {
    /// The window's base address.
    pub base: u64,
    /// The PCI segment.
    pub seg: u16,
    /// The first bus decoded.
    pub start: u8,
    /// The last bus decoded.
    pub end: u8,
}

impl Ecam {
    /// The window's first and last-plus-one address.
    pub fn range(&self) -> (u64, u64) {
        let lo = self.base.saturating_add((self.start as u64) << 20);
        let hi = self.base.saturating_add(((self.end as u64) + 1) << 20);
        (lo, hi)
    }
}

/// The configuration windows of an MCFG table (entries of 16 bytes after 44).
pub fn mcfg_windows(t: &[u8]) -> alloc::vec::Vec<Ecam> {
    let mut out = alloc::vec::Vec::new();
    if t.get(..4) != Some(b"MCFG") {
        return out;
    }
    let len = le32(t, 4).map_or(t.len(), |l| (l as usize).min(t.len()));
    let mut i = 44;
    while i + 16 <= len {
        if let Some(base) = le64(t, i) {
            out.push(Ecam { base, seg: u16::from_le_bytes([t[i + 8], t[i + 9]]), start: t[i + 10], end: t[i + 11] });
        }
        i += 16;
    }
    out
}

/// The PM1a/PM1b control registers of a FADT that are in memory space (X_PM1a_CNT_BLK at
/// 172, X_PM1b_CNT_BLK at 184: address space 0, the address 4 bytes in), 0 for none.
pub fn fadt_pm1_cnt_mem(fadt: &[u8]) -> [u64; 2] {
    let at = |o: usize| match fadt.get(o) {
        Some(0) => le64(fadt, o + 4).unwrap_or(0),
        _ => 0,
    };
    if fadt.get(..4) != Some(b"FACP") {
        return [0, 0];
    }
    [at(172), at(184)]
}

/// A memory access inside a configuration window, as the configuration access it is; Err
/// when it is in one but cannot be decoded (a bus outside the window's).
pub fn ecam_access(windows: &[Ecam], a: &Access) -> Option<Result<Access, Deny>> {
    let w = windows.iter().find(|w| {
        let (lo, hi) = w.range();
        a.addr < hi && a.addr.saturating_add(a.width as u64) > lo
    })?;
    let (lo, hi) = w.range();
    if a.addr < lo || a.addr.saturating_add(a.width as u64) > hi {
        return Some(Err(Deny::PciRegister));
    }
    let off = a.addr - w.base;
    let bus = off >> 20;
    if bus > 0xFF {
        return Some(Err(Deny::PciRegister));
    }
    let pci = PciAddr { seg: w.seg, bus: bus as u8, dev: ((off >> 15) & 0x1F) as u8, func: ((off >> 12) & 7) as u8 };
    Some(Ok(Access { space: SPACE_PCI, addr: off & 0xFFF, width: a.width, pci: Some(pci) }))
}

impl Policy {
    /// The policy for one access: `write` is the value written, None for a read.
    pub fn check(&self, a: &Access, write: Option<u64>) -> Result<(), Deny> {
        match a.space {
            SPACE_IO => {
                io_allowed(a)?;
                if let Some(v) = write {
                    if self.pm1_cnt.iter().any(|&c| sets_sleep_enable(a, v, c as u64)) {
                        return Err(Deny::SleepEnable);
                    }
                }
                Ok(())
            }
            SPACE_MEMORY => {
                self.mem.check(a.addr, a.width)?;
                if let Some(v) = write {
                    if self.pm1_cnt_mem.iter().any(|&c| sets_sleep_enable(a, v, c)) {
                        return Err(Deny::SleepEnable);
                    }
                }
                // PCI Express configuration space through memory: the PCI rules
                match ecam_access(&self.ecam, a) {
                    Some(Ok(cfg)) => pci_allowed(&cfg, write.is_some()),
                    Some(Err(d)) => Err(d),
                    None => Ok(()),
                }
            }
            SPACE_PCI => pci_allowed(a, write.is_some()),
            // (the EC has 256 byte registers)
            SPACE_EC if a.width == 1 && a.addr <= 0xFF => Ok(()),
            _ => Err(Deny::Width),
        }
    }
}

/// The embedded controller's data and command ports from its `_CRS` (the first two I/O
/// port descriptors), or the usual 0x62/0x66.
pub fn ec_ports(crs: Option<&[u8]>) -> (u16, u16) {
    let mut ports = alloc::vec::Vec::new();
    if let Some(b) = crs {
        let mut i = 0;
        while i < b.len() {
            let tag = b[i];
            if tag & 0x80 != 0 {
                // A large resource: 3-byte header
                if i + 3 > b.len() {
                    break;
                }
                i += 3 + u16::from_le_bytes([b[i + 1], b[i + 2]]) as usize;
                continue;
            }
            let len = (tag & 7) as usize;
            match tag >> 3 {
                0x08 if len >= 7 && i + 8 <= b.len() => ports.push(u16::from_le_bytes([b[i + 2], b[i + 3]])),
                0x09 if len >= 3 && i + 4 <= b.len() => ports.push(u16::from_le_bytes([b[i + 1], b[i + 2]]) & 0x3FF),
                0x0F => break,
                _ => {}
            }
            i += 1 + len;
        }
    }
    if ports.len() >= 2 { (ports[0], ports[1]) } else { (0x62, 0x66) }
}

/// The FADT says the power button is a fixed-feature button (flags bit 4 PWR_BUTTON
/// clear): its press sets PWRBTN_STS in PM1 status.
pub fn fixed_power_button(fadt: &[u8]) -> bool {
    if fadt.len() < 116 || &fadt[..4] != b"FACP" {
        return false;
    }
    let flags = u32::from_le_bytes([fadt[112], fadt[113], fadt[114], fadt[115]]);
    flags & (1 << 4) == 0
}

/// The name of the method for GPE `n`: `_Lnn` (level) or `_Enn` (edge), hex upper case.
pub fn gpe_method(n: u8, level: bool) -> [u8; 4] {
    let h = b"0123456789ABCDEF";
    [b'_', if level { b'L' } else { b'E' }, h[(n >> 4) as usize], h[(n & 15) as usize]]
}

/// GPE `n`'s status port and bit in the GPE0 block (`gpe0`: the block's port, `len`: its
/// length in bytes, status half then enable half).
pub fn gpe_status_bit(gpe0: u16, len: u8, n: u8) -> Option<(u16, u8)> {
    if gpe0 == 0 || (n as u16) >= (len as u16 / 2) * 8 {
        return None;
    }
    Some((gpe0 + n as u16 / 8, 1 << (n % 8)))
}

/// What to do with the button's event enable at a poll: Some(true) set it, Some(false)
/// clear it, None leave it. It is kept set (a wake may clear it), except while a driver
/// has the SCI's interrupt line: then a held level SCI would wake that driver for a whole
/// poll period, so the enable is cleared (chipsets that latch the status without it,
/// Intel's, still report presses).
pub fn button_enable(set_now: bool, sci_claimed: bool) -> Option<bool> {
    match (set_now, sci_claimed) {
        (false, false) => Some(true),
        (true, true) => Some(false),
        _ => None,
    }
}

/// The enable port of a GPE whose status port is `status` (GPE0's enable half follows its
/// status half: GPE0_BLK + GPE0_BLK_LEN / 2).
pub fn gpe_enable_port(status: u16, gpe0_len: u8) -> u16 {
    status.wrapping_add(gpe0_len as u16 / 2)
}

/// The power button watch: a press is passed on unless a suspend is running or ended
/// less than [`QUIET_MS`] ago (the press that woke the machine), and at most once per
/// [`REPEAT_MS`] (a held button sets the status again).
#[derive(Clone, Copy, Debug, Default)]
pub struct Button {
    last_press_ms: Option<u64>,
    sleep_end_ms: Option<u64>,
    sleeping: bool,
}

/// Quiet time after a wake.
pub const QUIET_MS: u64 = 3000;
/// The least time between two passed-on presses.
pub const REPEAT_MS: u64 = 1000;

impl Button {
    /// The sleep path's state at this poll.
    pub fn sleep_state(&mut self, busy: bool, now_ms: u64) {
        if self.sleeping && !busy {
            self.sleep_end_ms = Some(now_ms);
        }
        self.sleeping = busy;
    }

    /// Whether to look at the status at all now (not while a suspend runs).
    pub fn may_poll(&self) -> bool {
        !self.sleeping
    }

    /// A press seen at `now_ms`: whether to pass it on.
    pub fn press(&mut self, now_ms: u64) -> bool {
        if self.sleeping || self.sleep_end_ms.is_some_and(|t| now_ms.saturating_sub(t) < QUIET_MS) {
            return false;
        }
        if self.last_press_ms.is_some_and(|t| now_ms.saturating_sub(t) < REPEAT_MS) {
            return false;
        }
        self.last_press_ms = Some(now_ms);
        true
    }
}

/// What a `Notify` means for the kernel: a power button press (`PNP0C0C`, 0x80) or a
/// sleep button press (`PNP0C0E`, 0x80).
pub fn notify_is_button(hid: Option<&str>, value: u64) -> Option<&'static str> {
    match (hid, value) {
        (Some("PNP0C0C"), 0x80) => Some("power"),
        (Some("PNP0C0E"), 0x80) => Some("sleep"),
        _ => None,
    }
}

/// SCI_EN (bit 0 of PM1 control): the firmware is in ACPI mode, its events are the OS's.
pub fn sci_enabled(pm1_cnt: u16) -> bool {
    pm1_cnt & 1 != 0
}

/// What to do with the interpreter's sleep types beside the byte search's.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SleepTypes {
    /// Both agree.
    Same,
    /// They differ: the byte search's are kept (until the NUC test shows the interpreter's).
    Differ,
    /// Only the interpreter found them: used.
    OnlyAml,
}

/// Chooses between the interpreter's sleep types `aml` and the byte search's `search`.
pub fn choose_sleep_types(aml: (u8, u8), search: Option<(u8, u8)>) -> SleepTypes {
    match search {
        None => SleepTypes::OnlyAml,
        Some(s) if s == aml => SleepTypes::Same,
        Some(_) => SleepTypes::Differ,
    }
}

/// The set-1 scancodes of the ACPI power key (E0 5E, E0 DE): input-server makes them
/// KEY_POWER (116).
pub const POWER_KEY_SCANCODES: [u8; 4] = [0xE0, 0x5E, 0xE0, 0xDE];
