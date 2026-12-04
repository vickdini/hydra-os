//! # The Intel display, the kernel's part (wave 14, Group I)
//!
//! The driver is a ring-3 program (`userland/drivers/intel-gpu`, service `intel_gpu`, on
//! 14-V's endpoint [`crate::ipc::protocol::ENDPOINT_GPU_DEV`]; display-server is its only
//! client). It runs **only when asked**: boot word `intelgpu` (`intelgpu=test` also runs
//! its mode-set self test), an Intel display device at 00:02.0 with its MMIO window below
//! 4 GiB, and not in safe mode. In VMs (no Intel display device) nothing here does anything.
//!
//! The kernel only
//! - passes the driver its MMIO window (BAR 0: registers and the global GTT, granted), its
//!   MSI line, and what the firmware showed ([`args`]); the graphics-only IOMMU unit stays
//!   off (the firmware framebuffer in stolen memory, and the driver's buffers by their
//!   physical addresses in the GTT);
//! - **gives the screen back to the console** without the driver ([`to_console`]): the
//!   primary planes and cursors as the firmware left them (saved before the driver first
//!   starts), written through the direct map, lock-free (also in the panic path). The
//!   firmware's pipe keeps running underneath unless the driver changed the mode; the
//!   driver itself puts the firmware's mode back on `MSG_GPU_RESET`.
//!
//! Register offsets: Intel's Haswell PRM vol 2c (DSPCNTR/DSPSTRIDE/DSPSURF/DSPLINOFF/
//! DSPTILEOFF, CURCNTR/CURBASE).

use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};

/// The planes' registers saved for the console: per pipe DSPCNTR, DSPLINOFF, DSPSTRIDE,
/// DSPSURF, DSPTILEOFF.
pub const PLANE_REGS: [u32; 5] = [0x70180, 0x70184, 0x70188, 0x7019C, 0x701A4];

/// What [`to_console`] writes: (offset, value) pairs, planes first (the surface last, its
/// write arms the change), cursors off. Pure: `saved[p][i]` is pipe `p`'s [`PLANE_REGS`].
pub fn console_writes(saved: &[[u32; 5]; 3]) -> Vec<(u32, u32)> {
    let mut w = Vec::new();
    for (p, regs) in saved.iter().enumerate() {
        let base = 0x1000 * p as u32;
        // cursor off
        w.push((0x70080 + base, 0));
        w.push((0x70084 + base, 0));
        if regs[0] & (1 << 31) == 0 {
            continue;
        }
        for (i, off) in PLANE_REGS.iter().enumerate() {
            if i != 3 {
                w.push((off + base, regs[i]));
            }
        }
        w.push((PLANE_REGS[3] + base, regs[3]));
    }
    w
}

static MMIO: AtomicU64 = AtomicU64::new(0);
static SAVED: [[AtomicU32; 5]; 3] = [const { [const { AtomicU32::new(0) }; 5] }; 3];
static HAVE_SAVED: AtomicBool = AtomicBool::new(false);
/// Times the console took the screen back from the driver (diagnostics).
pub static TO_CONSOLE: AtomicU32 = AtomicU32::new(0);

/// Whether the driver runs this boot (decided once its arguments were made).
pub fn active() -> bool {
    MMIO.load(Ordering::Acquire) != 0
}

/// Puts the firmware's planes back and hides the cursors (the console draws into the
/// firmware framebuffer, which the firmware's plane shows). Lock-free; nothing without the
/// driver.
pub fn to_console() {
    let base = MMIO.load(Ordering::Acquire);
    if base == 0 || !HAVE_SAVED.load(Ordering::Acquire) {
        return;
    }
    let mut saved = [[0u32; 5]; 3];
    for (p, regs) in SAVED.iter().enumerate() {
        for (i, r) in regs.iter().enumerate() {
            saved[p][i] = r.load(Ordering::Relaxed);
        }
    }
    for (off, v) in console_writes(&saved) {
        // SAFETY: inside the MMIO window (below 4 GiB, in the direct map)
        unsafe { ((base + off as u64) as *mut u32).write_volatile(v) };
    }
    TO_CONSOLE.fetch_add(1, Ordering::Relaxed);
}

#[cfg(target_os = "uefi")]
mod machine {
    use super::*;
    use alloc::string::String;
    use crate::arch::pci;

    /// The graphics device at 00:02.0 if it is Intel's display and the driver is asked for.
    pub fn wanted() -> Option<pci::PciDevice> {
        let words = crate::arch::bootopts::words();
        if !(words.has(b"intelgpu") || words.has(b"intelgpu=test")) || words.has(b"safe") {
            return None;
        }
        if !crate::arch::igfx_probe::present() {
            return None;
        }
        let dev = pci::find_all_class(0x03, 0x00).into_iter().find(|d| d.bus == 0 && d.device == 2 && d.function == 0 && d.vendor_id == 0x8086)?;
        let bar = pci::bar_address(&dev, 0);
        (bar != 0 && bar < 4 << 30).then_some(dev)
    }

    fn mmio_of(dev: &pci::PciDevice) -> u64 {
        pci::bar_address(dev, 0)
    }

    /// The driver's arguments: `mmio=` (BAR 0), `irq=` (its MSI line, when it has one),
    /// `fb=<phys>:<width>:<height>:<stride px>` (the firmware framebuffer), `test` with
    /// `intelgpu=test`. Saves the firmware's planes for [`to_console`] the first time.
    pub fn args() -> Option<Vec<String>> {
        let dev = wanted()?;
        let mmio = mmio_of(&dev);
        let virt = crate::memory::frame_allocator::phys_to_virt(mmio) as u64;
        let restart = HAVE_SAVED.load(Ordering::Acquire);
        if !restart {
            for (p, regs) in SAVED.iter().enumerate() {
                for (i, off) in PLANE_REGS.iter().enumerate() {
                    // SAFETY: inside the MMIO window
                    let v = unsafe { ((virt + (off + 0x1000 * p as u32) as u64) as *const u32).read_volatile() };
                    regs[i].store(v, Ordering::Relaxed);
                }
            }
            HAVE_SAVED.store(true, Ordering::Release);
            crate::kprintln!(
                "[igfx] firmware planes saved for the console: A ctl {:#x} surface {:#x} stride {}",
                SAVED[0][0].load(Ordering::Relaxed),
                SAVED[0][3].load(Ordering::Relaxed),
                SAVED[0][2].load(Ordering::Relaxed)
            );
        }
        MMIO.store(virt, Ordering::Release);
        if restart {
            // A restart: the dead driver's surfaces are graphics addresses the new one hands
            // out again: the firmware's planes first (the new driver takes those over)
            to_console();
        }
        let mut a = alloc::vec![alloc::format!("mmio={:#x}", mmio), String::from("dev=00:02.0")];
        if let Some((pa, bytes)) = crate::video::gop::framebuffer_phys() {
            let (w, h, s) = crate::video::gop::get_video_info().map(|v| (v.width, v.height, v.stride)).unwrap_or((0, 0, 0));
            a.push(alloc::format!("fb={:#x}:{}:{}:{}:{}", pa, bytes, w, h, s));
        }
        if crate::arch::bootopts::words().has(b"intelgpu=test") {
            a.push(String::from("test"));
        }
        match crate::ipc::service::msi_line(&dev) {
            Some(line) => a.push(alloc::format!("irq={}", line)),
            None => crate::kprintln!("[igfx] no MSI line for the display; the driver polls"),
        }
        Some(a)
    }

    /// The driver's grant: the whole MMIO window (4 MiB: registers and global GTT).
    pub fn grants() -> Vec<(u64, u64)> {
        match wanted() {
            Some(dev) => alloc::vec![(mmio_of(&dev), 4 << 20)],
            None => Vec::new(),
        }
    }
}

#[cfg(target_os = "uefi")]
pub use machine::{args, grants, wanted};
