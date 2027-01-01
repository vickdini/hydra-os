//! # The Intel display, the kernel's part (wave 14, Group I)
//!
//! The driver is a ring-3 program (`userland/drivers/intel-gpu`, service `intel_gpu`, on
//! 14-V's endpoint [`crate::ipc::protocol::ENDPOINT_GPU_DEV`]; display-server is its only
//! client). It runs **by default** (since 14-R) when a Haswell display device sits at
//! 00:02.0 with its MMIO window below 4 GiB; the boot word `nointelgpu` and safe mode turn
//! it off (`intelgpu=test` also runs its mode-set self test). In VMs (no Intel display device) nothing here does anything.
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
//! ## No IOMMU domain for `intel_gpu` (differs from the wave 14 brief)
//!
//! The brief asked for the driver in its own IOMMU domain. It has none: `iommu::init`
//! leaves a remapping unit whose scope is only graphics devices untranslated ("graphics
//! only; the firmware framebuffer stays untranslated"), and on the NUC's Haswell the
//! integrated GPU sits behind such a unit of its own. So the display engine reads physical
//! memory through the GTT unchecked (reads only: the render engine is never started).
//!
//! **Turning that unit on later** is possible without changing the driver (its GTT
//! entries are physical addresses, which are the I/O addresses under Hydra's identity
//! domains). The kernel would need:
//! 1. a domain for 00:02.0 that maps, before translation is turned on, everything the
//!    display engine already reads: the RMRR(s) the firmware lists for the GPU (stolen
//!    memory: the GOP framebuffer and the GTT's own table), with no gap (a gap is a
//!    black screen or a fault storm while the firmware picture is up, i.e. the console);
//! 2. the driver's `MemObj::dma` buffers mapped into that domain (the service attached to
//!    the device as `gpu_driver` is) and unmapped when freed;
//! 3. on the driver's death, [`to_console`] *before* its buffers are unmapped (else the
//!    plane scans out an unmapped surface: faults until the console is back);
//! 4. a check of the chip against the known integrated-GPU remapping errata (Linux keeps
//!    quirks that turn graphics translation off on some generations);
//! 5. a NUC run to verify it (QEMU's IOMMU has no Intel GPU behind it): `[iommu]` fault
//!    lines, flips, kills.
//!
//! Register offsets: Intel's Haswell PRM vol 2c (DSPCNTR/DSPSTRIDE/DSPSURF/DSPLINOFF/
//! DSPTILEOFF, CURCNTR/CURBASE).

use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};

/// The planes' registers saved for the console: per pipe DSPCNTR, DSPLINOFF, DSPSTRIDE,
/// DSPSURF, DSPTILEOFF.
pub const PLANE_REGS: [u32; 5] = [0x70180, 0x70184, 0x70188, 0x7019C, 0x701A4];

/// What [`to_console`] writes, in order, to `write(offset, value)`: per pipe the cursor off,
/// then (if the firmware showed that plane) its registers, the surface last (its write arms
/// the change). `saved[p][i]` is pipe `p`'s [`PLANE_REGS`]. No heap: the panic path uses it.
pub fn for_console_writes(saved: &[[u32; 5]; 3], mut write: impl FnMut(u32, u32)) {
    for (p, regs) in saved.iter().enumerate() {
        let base = 0x1000 * p as u32;
        write(0x70080 + base, 0);
        write(0x70084 + base, 0);
        if regs[0] & (1 << 31) == 0 {
            continue;
        }
        for (i, off) in PLANE_REGS.iter().enumerate() {
            if i != 3 {
                write(off + base, regs[i]);
            }
        }
        write(PLANE_REGS[3] + base, regs[3]);
    }
}

/// [`for_console_writes`] as a list (the host tests).
pub fn console_writes(saved: &[[u32; 5]; 3]) -> Vec<(u32, u32)> {
    let mut w = Vec::new();
    for_console_writes(saved, |o, v| w.push((o, v)));
    w
}

/// Whether PCI device ID `id` is a Haswell (Gen 7.5) display: 0x04xx (desktop/server),
/// 0x0Axx (ULT, the NUC's 0x0A26), 0x0Cxx (SDV), 0x0Dxx (CRW), with the GT1/GT2/GT3 low
/// bytes x2, x6, xA, xB, xE for x in 0, 1, 2. The register sequences are Haswell's.
pub fn haswell_display(id: u16) -> bool {
    matches!(id >> 8, 0x04 | 0x0A | 0x0C | 0x0D) && matches!(id & 0xF, 0x2 | 0x6 | 0xA | 0xB | 0xE) && (id & 0xF0) <= 0x20
}

/// The global GTT's size in MiB from Haswell's GGC register (PCI config 0x50 of 00:02.0):
/// its GGMS field, bits 9:8 (0: none, 1: 1 MiB, 2: 2 MiB; 3 is reserved: none).
pub fn ggms_mib(ggc: u16) -> u32 {
    match ggc >> 8 & 3 {
        1 => 1,
        2 => 2,
        _ => 0,
    }
}

/// Whether the boot words let the driver run (wave 14 14-R: **on by default** when a
/// Haswell display is present): off with `nointelgpu` and in safe mode (`safe`). The old
/// words `intelgpu` / `intelgpu=test` are still accepted (the latter adds the self test).
pub fn driver_on(has: impl Fn(&[u8]) -> bool) -> bool {
    !has(b"nointelgpu") && !has(b"safe")
}

/// The register window the driver needs: registers (2 MiB) and the global GTT (2 MiB).
pub const MMIO_NEED: u64 = 4 << 20;

static MMIO: AtomicU64 = AtomicU64::new(0);
/// BAR 0's size, measured once before the driver's first start (0: not yet).
static BAR0_SIZE: AtomicU64 = AtomicU64::new(0);
static SAVED: [[AtomicU32; 5]; 3] = [const { [const { AtomicU32::new(0) }; 5] }; 3];
static HAVE_SAVED: AtomicBool = AtomicBool::new(false);
/// Times the console took the screen back from the driver (diagnostics).
pub static TO_CONSOLE: AtomicU32 = AtomicU32::new(0);

/// Whether the driver runs this boot (decided once its arguments were made).
pub fn active() -> bool {
    MMIO.load(Ordering::Acquire) != 0
}

/// Puts the firmware's planes back and hides the cursors (the console draws into the
/// firmware framebuffer, which the firmware's plane shows). Lock-free and without the heap
/// (the panic path); nothing without the driver.
///
/// **Known limit:** only the planes come back, not the firmware's mode. After a mode change
/// (a session's other resolution, or the driver's self test) the pipe keeps the session's
/// timings and source size, so the console shows the top-left part of the firmware
/// framebuffer at that size (readable: the console writes from the top left; the monitor
/// scales it). A full mode set here would need the PLL and port sequence, which is not
/// safe from the panic path. display-server sends no `MSG_GPU_RESET` when its session is
/// hidden (the session keeps its mode while the console shows); the driver's own
/// `MSG_GPU_RESET` handling does restore the firmware's mode.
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
    for_console_writes(&saved, |off, v| {
        // SAFETY: inside the MMIO window (below 4 GiB, in the direct map)
        unsafe { ((base + off as u64) as *mut u32).write_volatile(v) };
    });
    TO_CONSOLE.fetch_add(1, Ordering::Relaxed);
}

// wave14 GR begin
/// Stops the render engine (its ring, then an engine reset), lock-free: when the driver
/// goes away, before its DMA memory (ring, page tables, context images) is freed, and when
/// display-server goes (the buffers its programs' batches use are freed with it). Nothing
/// without the driver. The display is a separate reset domain: the picture stays.
pub fn render_stop() {
    let base = MMIO.load(Ordering::Acquire);
    // (review: only an engine Hydra's driver brought up: a ring the firmware left enabled
    // is not Hydra's to reset when display-server goes)
    if base == 0 || !RENDER_GIVEN.load(Ordering::Acquire) {
        return;
    }
    let w = |off: u32, v: u32| unsafe { ((base + off as u64) as *mut u32).write_volatile(v) };
    // SAFETY: inside the MMIO window (below 4 GiB, in the direct map)
    let r = |off: u32| unsafe { ((base + off as u64) as *const u32).read_volatile() };
    // (w18-c review 1: all ones: the device does not answer (powered down, D3, gone): there
    // is nothing to stop, and the reset poll below would only read all ones until its bound)
    let ctl = r(0x203C);
    if ctl == 0xFFFF_FFFF || ctl & 1 == 0 {
        return; // the ring never ran, or the device is off
    }
    w(0x209C, 1 << 24 | 1 << 8); // MI_MODE: stop the ring
    w(0x941C, 1 << 1); // GDRST: render
    let mut n = 0u32;
    while matches!(r(0x941C), v if v != 0xFFFF_FFFF && v & 2 != 0) && n < 5_000_000 {
        core::hint::spin_loop();
        n += 1;
    }
    w(0x203C, 0); // RING_CTL: off
    RENDER_STOPS.fetch_add(1, Ordering::Relaxed);
}

/// wave14 GR (review): the driver was started with its render engine (word `intelrender`).
pub static RENDER_GIVEN: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);

/// Times [`render_stop`] stopped a running render engine (diagnostics).
pub static RENDER_STOPS: AtomicU32 = AtomicU32::new(0);

// w31-g begin
/// GPU rendering by default: **the one switch to flip** once the NUC test passed. `true`:
/// every boot with the Intel driver runs the render engine with its quick check at the
/// driver's start, and KWin composites on the GPU when the check passed (the gate,
/// `admin::gltest::default_gate`); `intelrender=off` (and safe mode) keep software
/// rendering. `false` (as committed): the same only with the word `intelrender=on`.
pub const INTELRENDER_DEFAULT: bool = false;

/// The render engine's words, decided: whether it runs, with its full self tests, with
/// the quick check at the start (and the desktop's default gate after it).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RenderWords {
    /// The engine runs (the i915 render node is offered).
    pub on: bool,
    /// `intelrender=test`: the full self tests at the driver's first start (with a hang).
    pub test: bool,
    /// `intelrender=on` or the default: the quick check at the start, and KWin on the GPU
    /// when it passed (no `kwingl=off`).
    pub quick: bool,
}

/// The render engine's words with a given default: `intelrender` offers it (the i915
/// render node; KWin on the GPU only through `gltest kwingl`, as before),
/// `intelrender=test` also runs its self tests at the driver's first start,
/// `intelrender=on` (or the default) runs it with the quick check, and `intelrender=off`
/// or safe mode keeps it off (`intelrender=test` still wins: it is asked for by name).
pub fn render_words_with(default: bool, has: impl Fn(&[u8]) -> bool) -> RenderWords {
    let test = has(b"intelrender=test");
    let off = has(b"intelrender=off") || has(b"safe");
    let legacy = has(b"intelrender");
    let quick = !test && !off && (has(b"intelrender=on") || (default && !legacy));
    RenderWords { on: test || quick || (legacy && !off), test, quick }
}

/// [`render_words_with`] with [`INTELRENDER_DEFAULT`].
pub fn render_words(has: impl Fn(&[u8]) -> bool) -> RenderWords {
    render_words_with(INTELRENDER_DEFAULT, has)
}
// w31-g end
// wave14 GR end

#[cfg(target_os = "uefi")]
mod machine {
    use super::*;
    use alloc::string::String;
    use crate::arch::pci;

    /// The graphics device at 00:02.0 if it is Intel's display and the driver is asked for.
    pub fn wanted() -> Option<pci::PciDevice> {
        let words = crate::arch::bootopts::words();
        if !driver_on(|w| words.has(w)) {
            return None;
        }
        if !crate::arch::igfx_probe::present() {
            return None;
        }
        // (w18-c: a start without a screen (no GOP framebuffer) did not start the driver; since
        // w30-d it does: `noscreen`, it lights the monitor itself once one answers)
        let dev = pci::find_all_class(0x03, 0x00).into_iter().find(|d| d.bus == 0 && d.device == 2 && d.function == 0 && d.vendor_id == 0x8086)?;
        if !haswell_display(dev.device_id) {
            crate::kprintln!("[igfx] display {:04x} is not a Haswell display: the driver does not start", dev.device_id);
            return None;
        }
        let bar = pci::bar_address(&dev, 0);
        if bar == 0 || bar >= 4 << 30 {
            return None;
        }
        // The real size (once, before the driver runs: sizing turns memory decoding off for
        // a moment, as Linux's PCI scan does at boot)
        if BAR0_SIZE.load(Ordering::Acquire) == 0 {
            BAR0_SIZE.store(pci::bar_size(&dev, 0).max(1), Ordering::Release);
        }
        let size = BAR0_SIZE.load(Ordering::Acquire);
        if size < MMIO_NEED {
            crate::kprintln!("[igfx] BAR 0 is {} bytes, the driver needs {}: it does not start", size, MMIO_NEED);
            return None;
        }
        Some(dev)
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
        let mut a = alloc::vec![alloc::format!("mmio={:#x}", mmio), String::from("dev=00:02.0")];
        // w30-d: the graphics aperture (where GOP's framebuffer is, and the one the driver
        // lights a late monitor with), and a start without a screen
        let gm = pci::bar_address(&dev, 2);
        if gm != 0 && gm < 4 << 30 {
            a.push(alloc::format!("gmadr={:#x}", gm));
        }
        if crate::video::gop::framebuffer_phys().is_none() {
            a.push(String::from("noscreen"));
        }
        // wave14 GR: the device id and revision (Mesa picks crocus and its tables by them)
        a.push(alloc::format!("pciid={:#x}:{:#x}", dev.device_id, pci::pci_read_u8(dev.bus, dev.device, dev.function, pci::PCI_REG_REVISION)));
        // The firmware's plane (what the console shows), for a restarted driver too: it finds
        // its predecessor's picture on the screen and keeps it until display-server's next
        // one (no flash of the console in between)
        if let Some(p) = (0..3).find(|&p| SAVED[p][0].load(Ordering::Relaxed) & (1 << 31) != 0) {
            a.push(alloc::format!("fwplane={}:{:#x}:{:#x}:{}", p, SAVED[p][0].load(Ordering::Relaxed), SAVED[p][3].load(Ordering::Relaxed), SAVED[p][2].load(Ordering::Relaxed)));
        }
        if restart {
            a.push(String::from("restart"));
        }
        // The global GTT's size: GGC (config 0x50) bits 9:8, GGMS, in MiB of entries
        let ggc = pci::pci_read_u16(dev.bus, dev.device, dev.function, 0x50);
        a.push(alloc::format!("ggtt={}", ggms_mib(ggc)));
        if let Some((pa, bytes)) = crate::video::gop::framebuffer_phys() {
            let (w, h, s) = crate::video::gop::get_video_info().map(|v| (v.width, v.height, v.stride)).unwrap_or((0, 0, 0));
            a.push(alloc::format!("fb={:#x}:{}:{}:{}:{}", pa, bytes, w, h, s));
        }
        // The self test at the first start only (a restart takes over the running picture)
        if !restart && crate::arch::bootopts::words().has(b"intelgpu=test") {
            a.push(String::from("test"));
        }
        // wave14 GR: the render engine (self tests at the first start only)
        let words = crate::arch::bootopts::words();
        let rw = render_words(|w| words.has(w));
        if rw.on {
            super::RENDER_GIVEN.store(true, Ordering::Release);
            a.push(String::from("render"));
            if rw.test && !restart {
                a.push(String::from("rendertest"));
            }
            // w31-g: the quick check at every start (a restart too: a new engine)
            if rw.quick {
                a.push(String::from("renderquick"));
            }
        }
        match crate::ipc::service::msi_line(&dev) {
            Some(line) => a.push(alloc::format!("irq={}", line)),
            None => crate::kprintln!("[igfx] no MSI line for the display; the driver polls"),
        }
        Some(a)
    }

    /// wave14 GR: whether the render node is offered this boot (the driver runs and the
    /// word `intelrender` asks for the render engine): `/sys` and `/dev` records.
    pub fn render_offered() -> bool {
        let words = crate::arch::bootopts::words();
        render_words(|w| words.has(w)).on && wanted().is_some()
    }

    // w30-d begin
    /// The graphics aperture (BAR 2) when the driver runs this boot: the late screen's
    /// framebuffer is its first bytes (graphics address 0).
    pub fn gmadr() -> Option<u64> {
        if !super::active() {
            return None;
        }
        let dev = wanted()?;
        let gm = pci::bar_address(&dev, 2);
        (gm != 0 && gm < 4 << 30).then_some(gm)
    }

    /// The planes as they are now saved for the console (the driver lit a monitor the
    /// firmware had not: its plane shows the console's framebuffer, `video::late`).
    pub fn resave_planes() {
        let virt = MMIO.load(Ordering::Acquire);
        if virt == 0 {
            return;
        }
        for (p, regs) in SAVED.iter().enumerate() {
            for (i, off) in PLANE_REGS.iter().enumerate() {
                // SAFETY: inside the MMIO window
                let v = unsafe { ((virt + (off + 0x1000 * p as u32) as u64) as *const u32).read_volatile() };
                regs[i].store(v, Ordering::Relaxed);
            }
        }
        HAVE_SAVED.store(true, Ordering::Release);
        crate::kprintln!("[igfx] planes saved again for the console (the driver lit the monitor): A ctl {:#x} surface {:#x} stride {}", SAVED[0][0].load(Ordering::Relaxed), SAVED[0][3].load(Ordering::Relaxed), SAVED[0][2].load(Ordering::Relaxed));
    }
    // w30-d end

    /// The driver's grant: the whole MMIO window (4 MiB: registers and global GTT).
    pub fn grants() -> Vec<(u64, u64)> {
        match wanted() {
            Some(dev) => alloc::vec![(mmio_of(&dev), BAR0_SIZE.load(Ordering::Acquire))],
            None => Vec::new(),
        }
    }
}

#[cfg(target_os = "uefi")]
pub use machine::{args, gmadr, grants, render_offered, resave_planes, wanted};

/// w31-g: host builds have no Intel display: the render node is never offered.
#[cfg(not(target_os = "uefi"))]
pub fn render_offered() -> bool {
    false
}
