//! # The kernel's rules for the AML interpreter (plain logic, w30-a)
//!
//! What firmware methods may touch when [`super::acpi_aml`] runs them, the boot words,
//! the power button's decisions and the small table readings they need. The host unit
//! tests (`tests/host-w30-a`) run these; `docs/aml.md` explains them.

use super::aml::{Access, SPACE_EC, SPACE_IO, SPACE_MEMORY, SPACE_PCI};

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
    /// DMA): firmware must use a PCI_Config region, and the others are the kernel's.
    KernelPort,
    /// Memory the kernel manages (RAM it allocates), or above 4 GiB (not mapped for it).
    Ram,
    /// A PCI register the kernel and drivers own (command, BARs, expansion ROM), or an
    /// offset past the 256-byte configuration space, or a segment other than 0.
    PciRegister,
    /// An unusual width (8-byte port access).
    Width,
}

/// I/O ports AML may not use: (first, last).
pub const KERNEL_PORTS: &[(u16, u16)] = &[
    (0x0000, 0x001F), // DMA 1
    (0x0020, 0x0021), // PIC 1
    (0x0040, 0x0043), // PIT
    (0x00A0, 0x00A1), // PIC 2
    (0x00C0, 0x00DF), // DMA 2
    (0x04D0, 0x04D1), // ELCR (the interrupt trigger modes)
    (0x0CF8, 0x0CFF), // PCI configuration mechanism 1
];

/// Whether a port access is allowed.
pub fn io_allowed(a: &Access) -> Result<(), Deny> {
    if a.width > 4 {
        return Err(Deny::Width);
    }
    let first = a.addr;
    let last = a.addr + a.width as u64 - 1;
    if last > 0xFFFF {
        return Err(Deny::KernelPort);
    }
    if KERNEL_PORTS.iter().any(|&(lo, hi)| first <= hi as u64 && last >= lo as u64) {
        return Err(Deny::KernelPort);
    }
    Ok(())
}

/// Whether a memory access is allowed: below 4 GiB and in no RAM the kernel manages
/// (`ram`: whether a physical address is such RAM). Firmware regions are ACPI NVS,
/// reserved memory and device registers.
pub fn mem_allowed(a: &Access, ram: impl Fn(u64) -> bool) -> Result<(), Deny> {
    let end = a.addr.checked_add(a.width as u64).ok_or(Deny::Ram)?;
    if end > 1 << 32 || ram(a.addr) || ram(end - 1) {
        return Err(Deny::Ram);
    }
    Ok(())
}

/// Whether a PCI configuration access is allowed: reads anywhere in the first 256 bytes
/// of segment 0; writes not to the command register, the BARs or the ROM address.
pub fn pci_allowed(a: &Access, write: bool) -> Result<(), Deny> {
    let Some(p) = a.pci else { return Err(Deny::PciRegister) };
    if p.seg != 0 || a.addr + a.width as u64 > 0x100 || a.width > 4 || p.dev > 31 || p.func > 7 {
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

/// The policy for one access (`ec`: whether the embedded controller's space is enabled).
pub fn allowed(a: &Access, write: bool, ram: impl Fn(u64) -> bool) -> Result<(), Deny> {
    match a.space {
        SPACE_IO => io_allowed(a),
        SPACE_MEMORY => mem_allowed(a, ram),
        SPACE_PCI => pci_allowed(a, write),
        SPACE_EC => Ok(()),
        _ => Err(Deny::Width),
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

/// The set-1 scancodes of the ACPI power key (E0 5E, E0 DE): input-server makes them
/// KEY_POWER (116).
pub const POWER_KEY_SCANCODES: [u8; 4] = [0xE0, 0x5E, 0xE0, 0xDE];
