//! # The virtio-gpu adapter, the kernel's part (wave 14, Group V)
//!
//! The driver is a ring-3 program (`userland/drivers/virtio-gpu`, service `gpu_driver`,
//! endpoint [`ENDPOINT_GPU_DEV`]). The kernel only
//! - finds the adapter (QEMU's `virtio-vga` / `virtio-vga-gl`, PCI 1af4:1050) and reads its
//!   virtio capabilities from configuration space, which the driver cannot read: where the
//!   common, notification, interrupt-status and device registers are ([`Caps`], passed as
//!   the driver's arguments and grants);
//! - **resets the device** when the screen goes back to the console without the display
//!   service (it died, a kernel panic) or before the console repaints on Ctrl+Alt+F1
//!   ([`reset`]): a virtio-vga shows its VGA side (the firmware framebuffer the console draws
//!   on) again once the virtio side is reset. The reset is written through the virtio
//!   "PCI configuration access" capability, so it needs no mapping, no lock and no user
//!   space (it is safe in the panic path).
//!
//! The capability parsing is pure (a 256-byte image of configuration space), tested on the
//! host (`tests/host-w14-v`).

use alloc::string::String;
use alloc::vec::Vec;

/// The virtio vendor's capability id.
pub const CAP_VENDOR: u8 = 0x09;
/// `cfg_type` of `struct virtio_pci_cap`: the common configuration.
pub const CFG_COMMON: u8 = 1;
/// `cfg_type`: the queue notifications.
pub const CFG_NOTIFY: u8 = 2;
/// `cfg_type`: the interrupt status.
pub const CFG_ISR: u8 = 3;
/// `cfg_type`: the device's own configuration.
pub const CFG_DEVICE: u8 = 4;
/// `cfg_type`: the PCI configuration access window.
pub const CFG_PCI: u8 = 5;
/// Offset of `device_status` in the common configuration.
pub const COMMON_STATUS: u32 = 20;

/// One register region: BAR index, offset in the BAR, length.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Region {
    /// BAR index.
    pub bar: u8,
    /// Offset in the BAR.
    pub offset: u32,
    /// Length in bytes.
    pub length: u32,
}

/// The adapter's virtio capabilities.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Caps {
    /// The common configuration.
    pub common: Option<Region>,
    /// The notification region.
    pub notify: Option<Region>,
    /// `notify_off_multiplier` of the notification capability.
    pub notify_mult: u32,
    /// The interrupt status.
    pub isr: Option<Region>,
    /// The device configuration.
    pub device: Option<Region>,
    /// Configuration-space offset of the PCI configuration access capability.
    pub pci_cfg: Option<u8>,
}

fn rd32(cfg: &[u8; 256], off: usize) -> u32 {
    if off + 4 > 256 {
        return 0;
    }
    u32::from_le_bytes([cfg[off], cfg[off + 1], cfg[off + 2], cfg[off + 3]])
}

/// The virtio capabilities in configuration-space image `cfg` (the first of each kind, as
/// the specification asks drivers to use). Bounded: a broken list ends the walk.
pub fn parse_caps(cfg: &[u8; 256]) -> Caps {
    let mut c = Caps::default();
    // Status bit 4: a capability list
    if cfg[6] & 0x10 == 0 {
        return c;
    }
    let mut ptr = (cfg[0x34] & 0xFC) as usize;
    for _ in 0..48 {
        if ptr < 0x40 || ptr + 16 > 256 {
            break;
        }
        if cfg[ptr] == CAP_VENDOR {
            let kind = cfg[ptr + 3];
            let r = Region { bar: cfg[ptr + 4], offset: rd32(cfg, ptr + 8), length: rd32(cfg, ptr + 12) };
            let slot = match kind {
                CFG_COMMON => Some(&mut c.common),
                CFG_NOTIFY => {
                    if c.notify.is_none() {
                        c.notify_mult = rd32(cfg, ptr + 16);
                    }
                    Some(&mut c.notify)
                }
                CFG_ISR => Some(&mut c.isr),
                CFG_DEVICE => Some(&mut c.device),
                CFG_PCI => {
                    if c.pci_cfg.is_none() {
                        c.pci_cfg = Some(ptr as u8);
                    }
                    None
                }
                _ => None,
            };
            if let Some(s) = slot {
                if s.is_none() && r.bar <= 5 {
                    *s = Some(r);
                }
            }
        }
        ptr = (cfg[ptr + 1] & 0xFC) as usize;
    }
    c
}

/// The driver's arguments for capabilities `c` with BAR addresses `bars` (0: not
/// assigned): `common=`, `notify=`, `mult=`, `isr=`, `device=` physical addresses, or
/// `None` when a required region is missing or its BAR unassigned.
pub fn args(c: &Caps, bars: &[u64; 6]) -> Option<Vec<String>> {
    let at = |r: Option<Region>| -> Option<u64> {
        let r = r?;
        let b = *bars.get(r.bar as usize)?;
        (b != 0).then_some(b + r.offset as u64)
    };
    Some(alloc::vec![
        alloc::format!("common={:#x}", at(c.common)?),
        alloc::format!("notify={:#x}", at(c.notify)?),
        alloc::format!("mult={}", c.notify_mult),
        alloc::format!("isr={:#x}", at(c.isr)?),
        alloc::format!("device={:#x}", at(c.device)?),
    ])
}

/// The page-aligned physical ranges the driver maps: each region's pages (merged when they
/// share pages).
pub fn grants(c: &Caps, bars: &[u64; 6]) -> Vec<(u64, u64)> {
    let mut out: Vec<(u64, u64)> = Vec::new();
    for r in [c.common, c.notify, c.isr, c.device].into_iter().flatten() {
        let Some(&b) = bars.get(r.bar as usize) else { continue };
        if b == 0 {
            continue;
        }
        let start = (b + r.offset as u64) & !0xFFF;
        let end = (b + r.offset as u64 + r.length.max(1) as u64 + 0xFFF) & !0xFFF;
        add_range(&mut out, start, end);
    }
    out
}

/// Adds `[start, end)` to `out`, merging with an overlapping or touching range.
pub fn add_range(out: &mut Vec<(u64, u64)>, start: u64, end: u64) {
    if end <= start {
        return;
    }
    let (mut s, mut e) = (start, end);
    out.retain(|&(b, l)| {
        let (bs, be) = (b, b + l);
        if bs <= e && s <= be {
            s = s.min(bs);
            e = e.max(be);
            false
        } else {
            true
        }
    });
    out.push((s, e - s));
    out.sort_unstable();
}

// ----------------------------------------------------------------------
// The adapter in this machine
// ----------------------------------------------------------------------

#[cfg(target_os = "uefi")]
mod hw {
    use super::*;
    use crate::arch::pci::{self, PciDevice};
    use core::sync::atomic::{AtomicU32, Ordering};

    /// The adapter's bus/device/function (+1; 0: none) and its PCI configuration access
    /// capability's offset (0: none): what [`reset`] needs, lock-free.
    static BDF: AtomicU32 = AtomicU32::new(0);
    static PCI_CFG: AtomicU32 = AtomicU32::new(0);

    /// The adapter, its capabilities and BAR addresses, found once (sizing must not
    /// happen while the driver runs).
    static FOUND: spin::Once<Option<(PciDevice, Caps, [u64; 6])>> = spin::Once::new();

    /// The first virtio-gpu adapter (modern id 1af4:1050), if any.
    pub fn adapter() -> Option<(PciDevice, Caps, [u64; 6])> {
        *FOUND.call_once(|| {
            let dev = pci::find_device(0x1AF4, 0x1050)?;
            let mut cfg = [0u8; 256];
            for i in (0..256).step_by(4) {
                cfg[i..i + 4].copy_from_slice(&pci::pci_read_u32(dev.bus, dev.device, dev.function, i as u8).to_le_bytes());
            }
            let caps = parse_caps(&cfg);
            let mut bars = [0u64; 6];
            for (i, b) in bars.iter_mut().enumerate() {
                *b = pci::bar_address(&dev, i as u8);
            }
            if let Some(off) = caps.pci_cfg {
                PCI_CFG.store(off as u32, Ordering::Release);
            }
            BDF.store(((dev.bus as u32) << 16 | (dev.device as u32) << 8 | dev.function as u32) + 1, Ordering::Release);
            // Read once, here, before the driver starts: the configuration window is shared
            // with it (no lock)
            VIRGL.store(read_virgl(caps.common), Ordering::Release);
            Some((dev, caps, bars))
        })
    }

    /// Resets the adapter's virtio side (device status 0) through the PCI configuration
    /// access capability: the VGA side shows again. No lock, no mapping: callable from the
    /// panic path and with interrupts off. Nothing without an adapter.
    pub fn reset() {
        let key = BDF.load(Ordering::Acquire);
        let cap = PCI_CFG.load(Ordering::Acquire) as u8;
        let (Some((_, caps, _)), true) = (FOUND.get().copied().flatten(), key != 0 && cap != 0) else { return };
        let Some(common) = caps.common else { return };
        let key = key - 1;
        let (b, d, f) = ((key >> 16) as u8, (key >> 8) as u8, key as u8);
        // struct virtio_pci_cfg_cap: cap (bar at +4, offset at +8, length at +12), data at +16
        let word = pci::pci_read_u32(b, d, f, cap + 4);
        pci::pci_write_u32(b, d, f, cap + 4, (word & !0xFF) | common.bar as u32);
        pci::pci_write_u32(b, d, f, cap + 8, common.offset + COMMON_STATUS);
        pci::pci_write_u32(b, d, f, cap + 12, 1);
        pci::pci_write_u32(b, d, f, cap + 16, 0);
        RESETS.fetch_add(1, Ordering::Relaxed);
    }

    /// Resets made (diagnostics).
    pub static RESETS: AtomicU32 = AtomicU32::new(0);

    /// Whether the adapter offers 3D (`VIRTIO_GPU_F_VIRGL`, feature bit 0: QEMU's
    /// `virtio-vga-gl`), as read when the adapter was found. For the render node's records
    /// (`/dev/dri/renderD128`).
    pub fn has_virgl() -> bool {
        adapter().is_some() && VIRGL.load(Ordering::Acquire)
    }

    /// Whether an adapter was found (no probing: for the console's switch).
    pub fn present() -> bool {
        FOUND.get().is_some_and(|f| f.is_some())
    }

    static VIRGL: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);

    /// Feature bit 0 through the configuration window (device feature select 0, then the
    /// device features); called once, from [`adapter`], before the driver runs.
    fn read_virgl(common: Option<Region>) -> bool {
        let key = BDF.load(Ordering::Acquire);
        let cap = PCI_CFG.load(Ordering::Acquire) as u8;
        if key == 0 || cap == 0 {
            return false;
        }
        let Some(common) = common else { return false };
        let key = key - 1;
        let (b, d, f) = ((key >> 16) as u8, (key >> 8) as u8, key as u8);
        let word = pci::pci_read_u32(b, d, f, cap + 4);
        pci::pci_write_u32(b, d, f, cap + 4, (word & !0xFF) | common.bar as u32);
        pci::pci_write_u32(b, d, f, cap + 12, 4);
        pci::pci_write_u32(b, d, f, cap + 8, common.offset);
        pci::pci_write_u32(b, d, f, cap + 16, 0);
        pci::pci_write_u32(b, d, f, cap + 8, common.offset + 4);
        pci::pci_read_u32(b, d, f, cap + 16) & 1 != 0
    }
}

#[cfg(target_os = "uefi")]
pub use hw::{adapter, has_virgl, present, reset, RESETS};

/// Without the hardware (host tests): nothing to reset.
#[cfg(not(target_os = "uefi"))]
pub fn reset() {}

/// Without the hardware (host tests): no adapter.
#[cfg(not(target_os = "uefi"))]
pub fn present() -> bool {
    false
}

/// Without the hardware (host tests): no 3D.
#[cfg(not(target_os = "uefi"))]
pub fn has_virgl() -> bool {
    false
}
