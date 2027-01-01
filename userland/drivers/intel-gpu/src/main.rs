//! # Hydra's Intel display driver (wave 14, Group I): Haswell (Gen 7.5) display
//!
//! The NUC's HD Graphics 5000 shows the desktop through this ring-3 driver instead of the
//! firmware framebuffer copy: display-server's framebuffers are scanned out directly
//! (page flips on the vertical blank, answered when the new picture is on the screen), the
//! cursor is the hardware cursor, modes come from the monitor's EDID, and a mode set
//! reprograms the pipe, transcoder, DDI port and its clock (HDMI through WRPLL, DisplayPort
//! with link training).
//!
//! It is a second implementation of 14-V's `MSG_GPU_*` interface (`src/ipc/protocol.rs`,
//! endpoint `ENDPOINT_GPU_DEV`): display-server's `gpu.rs` drives it unchanged. Only one
//! of the two GPU drivers runs (each needs its device); this one runs by default on a
//! Haswell display, not with the boot words `nointelgpu` or `safe` (`igfx::driver_on` in
//! `src/arch/igfx.rs`). Arguments (`igfx::args`): `mmio=` (BAR 0, granted), `irq=` (MSI
//! line), `fb=phys:bytes:w:h:stride` (the firmware framebuffer), `gmadr=` (BAR 2),
//! `noscreen` (the kernel started without a screen), `pciid=`, `ggtt=`, `fwplane=` and
//! `restart` (a restarted driver), `test` (the mode-set self test at start, boot word
//! `intelgpu=test`), `render` and `rendertest` (boot words `intelrender`,
//! `intelrender=test`).
//!
//! **Taking over:** the pipeline the firmware's GOP driver left running is read back
//! ([`modeset::read_state`]) and kept: the first mode offered is the firmware's, so the
//! desktop starts without a mode set. When no pipeline runs (the firmware lit no monitor),
//! the driver starts dark and lights the first monitor that answers (`dark_start`,
//! `dark.rs`, wave 30). **Falling back:** any failure before the driver
//! registers leaves the firmware's picture untouched and display-server copies to the
//! framebuffer as before; the console (Ctrl+Alt+F1, a crash of display-server, a panic)
//! gets the firmware's planes back from the kernel (`igfx::to_console`).
//!
//! **Buffers:** `ALLOC` gives contiguous DMA memory (physical addresses: the graphics-only
//! IOMMU unit stays off); a framebuffer resource maps it into the global GTT (uncached
//! entries above 256 MiB of graphics address space, below which the firmware's own
//! mappings stay). The display engine does not snoop the CPU's caches: the driver says so
//! (`GPU_F_CPU_FLUSH`) and display-server flushes the damaged part (and a new cursor image)
//! before it asks for the flip. The driver keeps no buffer state, so a restarted driver
//! serves display-server's replayed resources exactly as the first one did.
//!
//! **No IOMMU domain (differs from the wave 14 brief).** Unlike virtio-gpu's driver, this
//! one gets no DMA domain: Hydra leaves a remapping unit that covers only graphics devices
//! untranslated (`src/arch/iommu.rs`, like Linux's `intel_iommu=igfx_off`; on Intel client
//! chips the integrated GPU has such a unit of its own). The GPU's reads therefore go to
//! physical memory unchecked: a wrong GTT entry could make the display engine read any
//! memory. Without `render` the driver never starts the render engine, so the device only
//! reads; with it, user batches run in their own PPGTT address spaces behind the batch
//! checker (`engine.rs`). GTT entries hold physical addresses, which are also what
//! `MemObj::dma` returns under a translating IOMMU (identity I/O addresses), so turning
//! the unit on later needs no change here; what it needs is in the kernel (see
//! `src/arch/igfx.rs`).
//!
//! The register logic is in the pure modules (`regs`, `edid`, `wrpll`, `gtt`, `dp`,
//! `modeset`, and the probe's GMBUS/AUX code shared with the kernel), tested on the host in
//! `tests/host-w14-i`; the render engine's in `render`/`engine` (`tests/host-w14-r`), the
//! dark start's in `dark` (`tests/host-w30-d`).

#![no_std]
#![no_main]

extern crate alloc;

#[allow(dead_code)] // also the host tests' library
mod dp;
#[allow(dead_code)] // also the host tests' library
mod edid;
#[allow(dead_code)] // wave 14 GR: also the host tests' library
mod engine;
#[allow(dead_code)] // wave 14 GR: also the host tests' library
mod render;
#[allow(dead_code)] // wave 14 GR: also the host tests' library
mod selftest;
#[allow(dead_code)] // also the host tests' library
mod gtt;
#[allow(dead_code)] // also the host tests' library
mod modeset;
#[path = "../../../../src/arch/igfx_probe.rs"]
#[allow(dead_code)]
mod probe;
#[allow(dead_code)] // also the host tests' library
mod regs;
#[allow(dead_code)] // also the host tests' library
mod wrpll;
#[allow(dead_code)] // w27-a: also the host tests' library
mod resume;
#[allow(dead_code)] // w27-a: also the host tests' library
mod watch;
#[allow(dead_code)] // w30-d: also the host tests' library
mod dark;

use alloc::collections::BTreeMap;
use alloc::vec::Vec;

use hydra_rt::mem::MemObj;
use hydra_rt::protocol::{
    ENDPOINT_DISPLAY_DEV, ENDPOINT_GPU_DEV, GPU_F_CPU_FLUSH, GPU_F_EDID, MSG_GPU_ALLOC, MSG_GPU_CURSOR, MSG_GPU_EDID, MSG_GPU_INFO, MSG_GPU_MODE, MSG_GPU_PRESENT, MSG_GPU_REPLY, MSG_GPU_RESET, MSG_GPU_RES_CREATE,
    MSG_GPU_RES_DESTROY, MSG_SUPERVISOR_PING, MSG_SUPERVISOR_PONG,
};
// wave14 GR
use hydra_rt::protocol::{GPU_F_I915, GPU_I915_CHECKED, GPU_I915_PASSED, GPU_I915_UP, GPU_RES_X_TILED, MSG_GPU_I915_CTX, MSG_GPU_I915_STATE, MSG_GPU_I915_EXEC, MSG_GPU_I915_HWS, MSG_GPU_I915_MAP, MSG_GPU_I915_TIMESTAMP, MSG_GPU_I915_VM, MSG_GPU_I915_WAIT, MSG_GPU_STAGING};
use hydra_rt::{println, sys, Message};

use edid::Mode;
use modeset::{Current, Kind, Target};
use probe::Hw;
use regs::*;

hydra_rt::entry!(main);

const EIO: i64 = -5;
const ENOENT: i64 = -2;
const EINVAL: i64 = -22;
const ENOSPC: i64 = -28;
const ETIMEDOUT: i64 = -110;
const ENODEV: i64 = -19; // w30-d

/// The largest buffer display-server may ask for (a 4K picture is 32 MiB).
const MAX_BUF: u64 = 64 << 20;
/// Graphics address space the driver hands out: above the firmware's mappings.
const GTT_BASE: u64 = 256 << 20;
/// The global GTT's reach: 2 MiB of 4-byte entries.
/// The global GTT's reach with the largest table (2 MiB of 4-byte entries); the real one
/// is the kernel's `ggtt=` (the GGC register's GGMS field).
const GTT_END_MAX: u64 = (2 << 20) / 4 * 4096;

/// The MMIO window (wave14 GR: and the render engine's DMA memory and interrupt line).
struct Mmio {
    base: *mut u8,
    /// DMA memory of the render engine: device address -> (object, our mapping, bytes).
    dma: BTreeMap<u64, (MemObj, *mut u8, u64)>,
    irq: Option<u8>,
}

// wave14 GR begin: the render engine's platform
impl engine::Plat for Mmio {
    fn r32(&mut self, off: u32) -> u32 {
        self.mmio_r32(off)
    }
    fn w32(&mut self, off: u32, v: u32) {
        self.mmio_w32(off, v)
    }
    fn now_us(&mut self) -> u64 {
        Hw::now_us(self)
    }
    fn wait_irq(&mut self, ms: u64) {
        match self.irq {
            Some(line) => {
                if sys::irq_wait(line, ms.max(1)).is_ok() {
                    // the render engine's bits; the display's are polled from its registers
                    let gt = self.mmio_r32(render::GTIIR);
                    if gt != 0 {
                        self.mmio_w32(render::GTIIR, gt);
                    }
                    let de = self.mmio_r32(DEIIR);
                    if de != 0 {
                        self.mmio_w32(DEIIR, de);
                    }
                    let _ = sys::irq_ack(line);
                }
            }
            None => sys::sleep_ms(ms.max(1)),
        }
    }
    fn dma(&mut self, bytes: u64) -> Option<u64> {
        let (obj, dev) = MemObj::dma(bytes).ok()?;
        let ptr = obj.map(0, bytes, hydra_rt::mem::PROT_RW).ok()?;
        self.dma.insert(dev, (obj, ptr, bytes));
        Some(dev)
    }
    fn dma_free(&mut self, dev: u64) {
        if let Some((_obj, ptr, bytes)) = self.dma.remove(&dev) {
            let _ = hydra_rt::mem::unmap(ptr, bytes);
        }
    }
    fn mem_r32(&mut self, dev: u64) -> u32 {
        match self.dma.range(..=dev).next_back() {
            // SAFETY: inside our mapping of that object
            Some((&d, &(_, p, len))) if dev + 4 <= d + len => unsafe { core::ptr::read_volatile(p.add((dev - d) as usize) as *const u32) },
            _ => 0,
        }
    }
    fn mem_w32(&mut self, dev: u64, v: u32) {
        if let Some((&d, &(_, p, len))) = self.dma.range(..=dev).next_back() {
            if dev + 4 <= d + len {
                // SAFETY: as above
                unsafe { core::ptr::write_volatile(p.add((dev - d) as usize) as *mut u32, v) }
            }
        }
    }
}
// wave14 GR end

impl Hw for Mmio {
    fn cfg_r32(&mut self, _dev: u8, _func: u8, _off: u8) -> u32 {
        0
    }
    fn mmio_r32(&mut self, off: u32) -> u32 {
        if off as usize >= MMIO_SIZE {
            return 0;
        }
        // SAFETY: inside our mapping of the 4 MiB window
        unsafe { core::ptr::read_volatile(self.base.add(off as usize) as *const u32) }
    }
    fn mmio_w32(&mut self, off: u32, v: u32) {
        if off as usize >= MMIO_SIZE {
            return;
        }
        // SAFETY: as above
        unsafe { core::ptr::write_volatile(self.base.add(off as usize) as *mut u32, v) }
    }
    fn phys_r8(&mut self, _pa: u64) -> Option<u8> {
        None
    }
    fn now_us(&mut self) -> u64 {
        let (s, ns) = sys::clock();
        s * 1_000_000 + ns as u64 / 1000
    }
    fn delay_us(&mut self, us: u64) {
        if us >= 2000 {
            sys::sleep_ms(us / 1000);
            return;
        }
        let end = self.now_us() + us;
        while self.now_us() < end {
            core::hint::spin_loop();
        }
    }
}

/// A framebuffer resource: where its buffer is in graphics address space.
#[derive(Clone, Copy)]
struct Res {
    /// Graphics address of the first mapped page.
    gaddr: u64,
    /// Bytes mapped (whole pages).
    glen: u64,
    /// Device (physical) address of the picture's first byte.
    dev: u64,
    width: u32,
    height: u32,
    stride: u32,
    /// wave14 GR: X-tiled (a picture the render engine drew).
    tiled: bool,
}

#[derive(Default)]
struct Stats {
    presents: u64,
    flips_done: u64,
    flip_timeouts: u64,
    flip_us_max: u64,
    flip_us_sum: u64,
    cursor_moves: u64,
    modesets: u64,
    hotplugs: u64,
    irqs: u64,
    retrains: u64,
}

struct Drv {
    hw: Mmio,
    irq: Option<u8>,
    gen: u64,
    /// The firmware's pipeline (what the console needs back).
    fw: Current,
    /// The pipeline now.
    cur: Current,
    /// The AUX channel of the current port (DisplayPort).
    aux: Option<modeset::Aux>,
    dpcd: [u8; 16],
    edid: Vec<u8>,
    modes: Vec<Mode>,
    res: BTreeMap<u32, Res>,
    space: gtt::Space,
    /// The graphics range of a picture our predecessor left on the screen (kept out of use
    /// until another picture shows).
    inherited: Option<(u64, u64)>,
    /// Cursor: resource shown (0 none).
    cursor_res: u32,
    /// Which ports had a monitor at the last look (bit per port).
    plugged: u32,
    /// HDMI's pixel clock limit on the current port (kHz).
    hdmi_max: u32,
    last_link_check: u64,
    stats: Stats,
    last_report: u64,
    /// wave14 GR: the render engine (boot word `intelrender`).
    engine: Option<engine::Engine>,
    /// w31-g: `GPU_I915_*` bits, and the failed tests of the start's check.
    render_state: u64,
    render_failed: u32,
    /// wave14 GR: the staging memory shared with display-server (batches come through it).
    staging: Option<(MemObj, *mut u8)>,
    /// wave14 GR: checked batch shadows in flight (memory, global-GTT address, sequence
    /// number, bytes).
    shadows: Vec<(u64, u32, u32, u64)>,
    /// wave14 GR: the PCI device id and revision (for Mesa, through display-server).
    pci_id: u16,
    pci_rev: u8,
    /// w27-a: the firmware's display set-up, written back after S3 (`resume`).
    snap: resume::Snapshot,
    /// w27-a: the current port's hot plug line (debounced mode sets) and the display's
    /// state after a resume.
    watch: watch::Watch,
    /// w27-a: the last state the display check was told (logged when it changes).
    told: Option<watch::Verdict>,
    /// w27-a review 1: the plane's tiling and offsets as shown before a mode set (the mode
    /// set shows the surface linear: put back after it).
    plane_extra: PlaneExtra,
}

/// The driver as `resume::bring_up` sees it, for the mode `cur`.
struct Up<'a> {
    d: &'a mut Drv,
    cur: Current,
}

impl resume::Driver for Up<'_> {
    fn hw(&mut self) -> &mut dyn Hw {
        &mut self.d.hw
    }
    fn sink(&mut self, log: &mut Vec<alloc::string::String>) -> bool {
        let port = self.cur.port;
        if self.cur.kind == Kind::Hdmi {
            if let (2 | 3, Some(pin)) = (port, gmbus_pin(port)) {
                resume::dual_mode_output(&mut self.d.hw, pin, log);
            }
            true
        } else {
            self.d.dpcd_for(port, Kind::Dp);
            log.push(alloc::format!("resume step 7 DisplayPort sink: DPCD {:02x?}{}", &self.d.dpcd[..4], if self.d.dpcd[0] == 0 { " (no sink answers on AUX)" } else { "" }));
            self.d.dpcd[0] != 0
        }
    }
    fn mode_set(&mut self) -> Result<(), modeset::SetErr> {
        let c = self.cur;
        self.d.modeset_once(c.mode, c.port, c.kind, c.surface, c.stride)
    }
    fn target(&self) -> alloc::string::String {
        let c = &self.cur;
        alloc::format!("{}x{} ({} kHz) on port {} ({:?}), surface {:#x}", c.mode.hdisplay, c.mode.vdisplay, c.mode.clock, (b'A' + c.port as u8) as char, c.kind, c.surface)
    }
    fn pause_ms(&mut self, ms: u64) {
        sys::sleep_ms(ms);
    }
    fn emit(&mut self, line: &str) {
        println!("[intel-gpu] {}", line);
    }
}

/// The primary plane's X tiling (DSPCNTR bit 10) and its offsets.
#[derive(Clone, Copy, Debug, Default)]
struct PlaneExtra {
    /// The surface they belong to (put back only on it: another picture has its own).
    surface: u32,
    tiled: bool,
    tileoff: u32,
    linoff: u32,
}

// w30-d: `aux_of` and `gmbus_pin` moved to `dark` (its cold bring-up uses them too)
use dark::{aux_of, gmbus_pin};

impl Drv {
    fn lcpll(&mut self) -> u32 {
        self.hw.mmio_r32(LCPLL_CTL)
    }

    /// The EDID of the monitor on `port` (`kind`), empty if none answers.
    fn read_edid(&mut self, port: usize, kind: Kind) -> Vec<u8> {
        let lcpll = self.lcpll();
        match kind {
            Kind::Hdmi => gmbus_pin(port).and_then(|pin| probe::gmbus_edid(&mut self.hw, pin).ok()).unwrap_or_default(),
            Kind::Dp => aux_of(port, lcpll).and_then(|a| probe::aux_edid(&mut self.hw, a.ctl, a.div).ok()).unwrap_or_default(),
        }
    }

    /// Modes for `kind` on the monitor with EDID `e`: the current one (`keep`) first when the
    /// monitor offers it (or when there is no EDID), then the EDID's.
    fn mode_list(e: &[u8], keep: Option<Mode>, kind: Kind, dpcd: &[u8; 16], hdmi_max: u32) -> Vec<Mode> {
        // HDMI on Haswell's DDI up to 300 MHz (less through a DP++ adapter); DisplayPort by
        // the sink's link
        let mut ms: Vec<Mode> = edid::modes(e, hdmi_max).into_iter().filter(|m| kind == Kind::Hdmi || dp::choose(dpcd, m.clock, 24).is_some()).collect();
        if let Some(k) = keep {
            if let Some(i) = ms.iter().position(|m| m.hdisplay == k.hdisplay && m.vdisplay == k.vdisplay && m.htotal == k.htotal && m.vtotal == k.vtotal) {
                let m = ms.remove(i);
                ms.insert(0, m);
            } else if k.clock > 0 {
                ms.insert(0, k);
            }
        }
        ms
    }

    /// New buffer memory of `size` bytes for display-server: contiguous DMA memory shared
    /// with it; its handle there and the device (physical) address. Our own handle goes
    /// (display-server's keeps the memory; it also flushes the CPU caches: `GPU_F_CPU_FLUSH`).
    fn alloc_buf(&mut self, size: u64) -> Result<(u32, u64), i64> {
        if size == 0 || size > MAX_BUF {
            return Err(EINVAL);
        }
        let (obj, dev) = MemObj::dma(size)?;
        let h = obj.share(ENDPOINT_DISPLAY_DEV)?;
        Ok((h, dev))
    }

    fn create(&mut self, id: u32, w: u32, h: u32, dev: u64, tiled: bool) -> Result<(), i64> {
        if id == 0 || w == 0 || h == 0 || w > 8192 || h > 8192 {
            return Err(EINVAL);
        }
        let stride = w * 4;
        // wave14 GR: an X-tiled surface starts on a page and has whole tiles per row (512
        // bytes; the plane takes at most 32 KiB)
        if tiled && (dev & 0xFFF != 0 || stride % 512 != 0 || stride > 32 << 10) {
            return Err(EINVAL);
        }
        // (wave14 GR: the plane reads whole tile rows of 8 lines)
        let len = stride as u64 * if tiled { h.next_multiple_of(8) } else { h } as u64;
        // The only guard on what the display engine reads (no IOMMU domain): the picture
        // must lie inside DMA memory display-server holds (made by our ALLOC, also by a
        // predecessor of ours before a restart), asked of the kernel
        let Some(end) = dev.checked_add(len) else { return Err(EINVAL) };
        if !hydra_rt::mem::dma_held(ENDPOINT_DISPLAY_DEV, dev, len) {
            println!("[intel-gpu] resource {}: {:#x}..{:#x} is not DMA memory display-server holds: refused", id, dev, end);
            return Err(EINVAL);
        }
        let _ = self.destroy(id);
        let first = dev & !0xFFF;
        let glen = (end - first).div_ceil(4096) * 4096;
        // 256 KiB alignment: what the planes want of a linear surface
        let gaddr = self.space.alloc(glen, 256 << 10).ok_or(ENOSPC)?;
        for k in 0..glen / 4096 {
            let idx = (gaddr / 4096 + k) as u32;
            self.hw.mmio_w32(GTT_OFFSET + idx * 4, gtt::pte(first + k * 4096));
        }
        // The last entry read back: the writes reached the GTT
        let _ = self.hw.mmio_r32(GTT_OFFSET + ((gaddr + glen) / 4096 - 1) as u32 * 4);
        self.res.insert(id, Res { gaddr, glen, dev, width: w, height: h, stride, tiled });
        Ok(())
    }

    fn destroy(&mut self, id: u32) -> Result<(), i64> {
        let r = self.res.remove(&id).ok_or(ENOENT)?;
        // Not while it is on the screen: the plane goes to the firmware's surface first
        let live = self.hw.mmio_r32(dspsurf(self.cur.pipe)) as u64 & !0xFFF;
        if live >= r.gaddr && live < r.gaddr + r.glen {
            let (s, st) = (self.fw.surface, self.fw.stride);
            modeset::flip(&mut self.hw, self.cur.pipe, s, st);
            self.wait_flip(s);
        }
        if self.cursor_res == id {
            modeset::cursor(&mut self.hw, self.cur.pipe, 0, 0, 0);
            self.cursor_res = 0;
        }
        for k in 0..r.glen / 4096 {
            self.hw.mmio_w32(GTT_OFFSET + ((r.gaddr / 4096 + k) as u32) * 4, 0);
        }
        self.space.free(r.gaddr, r.glen);
        Ok(())
    }

    /// Waits until the plane shows `surf` (the flip-done interrupt, or polling): whether it
    /// did within 100 ms.
    fn wait_flip(&mut self, surf: u32) -> bool {
        let t0 = self.hw.now_us();
        loop {
            if modeset::flip_done(&mut self.hw, self.cur.pipe, surf) {
                return true;
            }
            if self.hw.now_us() - t0 > 100_000 {
                return false;
            }
            match self.irq {
                Some(line) => {
                    if sys::irq_wait(line, 2).is_ok() {
                        self.stats.irqs += 1;
                        self.ack_irqs();
                    }
                }
                None => sys::sleep_ms(1),
            }
        }
    }

    /// Clears the display engine's and the south display's interrupt bits (hot plug noted).
    fn ack_irqs(&mut self) {
        let de = self.hw.mmio_r32(DEIIR);
        if de != 0 {
            self.hw.mmio_w32(DEIIR, de);
        }
        if de & DE_PCH_EVENT != 0 {
            let sde = self.hw.mmio_r32(SDEIIR);
            self.hw.mmio_w32(SDEIIR, sde);
        }
        if let Some(line) = self.irq {
            let _ = sys::irq_ack(line);
        }
    }

    fn enable_irqs(&mut self) {
        // Hot-plug detection on ports B, C, D (the status bits are write-1-to-clear: the
        // value read back clears them)
        let hp = self.hw.mmio_r32(PCH_PORT_HOTPLUG);
        self.hw.mmio_w32(PCH_PORT_HOTPLUG, hp | hotplug_enable(1) | hotplug_enable(2) | hotplug_enable(3));
        if self.irq.is_none() {
            return;
        }
        let sde = sde_hotplug(1) | sde_hotplug(2) | sde_hotplug(3);
        self.rmw(SDEIIR, 0, 0);
        self.rmw(SDEIMR, sde, 0);
        self.rmw(SDEIER, 0, sde);
        let de = de_flip_done(self.cur.pipe) | DE_PCH_EVENT;
        self.rmw(DEIIR, 0, 0);
        self.rmw(DEIMR, de, 0);
        self.rmw(DEIER, 0, de | DE_MASTER);
    }

    /// Register `off`: bits `clear` cleared, `set` set (both 0: the value written back,
    /// which clears write-1-to-clear status bits).
    fn rmw(&mut self, off: u32, clear: u32, set: u32) {
        let v = self.hw.mmio_r32(off);
        self.hw.mmio_w32(off, (v & !clear) | set);
    }

    fn present(&mut self, id: u32, x: u32, y: u32, w: u32, h: u32, damage: (u32, u32, u32, u32)) -> Result<(), i64> {
        self.stats.presents += 1;
        let pipe = self.cur.pipe;
        if id == 0 {
            let ctl = self.hw.mmio_r32(dspcntr(pipe));
            self.hw.mmio_w32(dspcntr(pipe), ctl & !DSP_ENABLE);
            let s = self.hw.mmio_r32(dspsurf(pipe));
            self.hw.mmio_w32(dspsurf(pipe), s);
            return Ok(());
        }
        let r = *self.res.get(&id).ok_or(ENOENT)?;
        if x as u64 + w as u64 > r.width as u64 || y as u64 + h as u64 > r.height as u64 {
            return Err(EINVAL);
        }
        if (w, h) != (self.cur.mode.hdisplay as u32, self.cur.mode.vdisplay as u32) {
            self.set_size(w, h, &r)?;
        }
        // (display-server flushed the damaged part from the CPU's caches: GPU_F_CPU_FLUSH)
        let _ = damage;
        let t1 = self.hw.now_us();
        let (surf, linoff) = Self::surface_of(&r, x, y);
        self.flip_to(surf, linoff, r.stride, if r.tiled { Some((x, y)) } else { None });
        let ok = self.wait_flip(surf);
        let dt = self.hw.now_us() - t1;
        self.stats.flip_us_max = self.stats.flip_us_max.max(dt);
        self.stats.flip_us_sum += dt;
        if ok {
            self.stats.flips_done += 1;
            self.drop_inherited();
            Ok(())
        } else {
            self.stats.flip_timeouts += 1;
            Err(ETIMEDOUT)
        }
    }

    /// Our predecessor's picture is gone from the screen: its graphics range is ours again.
    fn drop_inherited(&mut self) {
        if let Some((a, l)) = self.inherited.take() {
            self.space.free(a, l);
        }
    }

    /// The plane's surface (4 KiB aligned) and linear offset for resource `r` at (x, y).
    fn surface_of(r: &Res, x: u32, y: u32) -> (u32, u32) {
        let byte = (r.dev & 0xFFF) + y as u64 * r.stride as u64 + x as u64 * 4;
        (r.gaddr as u32, byte as u32)
    }

    /// `tile_xy`: wave14 GR: an X-tiled surface, shown from that pixel (DSPTILEOFF; the
    /// linear offset is not used then).
    fn flip_to(&mut self, surf: u32, linoff: u32, stride: u32, tile_xy: Option<(u32, u32)>) {
        let pipe = self.cur.pipe;
        let ctl = self.hw.mmio_r32(dspcntr(pipe));
        let tiled = if tile_xy.is_some() { DSP_TILED } else { 0 };
        let want = (ctl & !(DSP_FORMAT_MASK | DSP_TILED)) | DSP_ENABLE | DSP_FORMAT_BGRX8888 | tiled;
        if want != ctl {
            self.hw.mmio_w32(dspcntr(pipe), want);
        }
        if self.hw.mmio_r32(dspstride(pipe)) != stride {
            self.hw.mmio_w32(dspstride(pipe), stride);
        }
        match tile_xy {
            Some((x, y)) => {
                self.hw.mmio_w32(dsplinoff(pipe), 0);
                self.hw.mmio_w32(dsptileoff(pipe), (y & 0xFFF) << 16 | (x & 0xFFF));
            }
            None => {
                self.hw.mmio_w32(dsplinoff(pipe), linoff);
                self.hw.mmio_w32(dsptileoff(pipe), 0);
            }
        }
        self.hw.mmio_w32(dspsurf(pipe), surf);
    }

    /// A mode set to the mode of size `w` x `h`, showing `r`.
    fn set_size(&mut self, w: u32, h: u32, r: &Res) -> Result<(), i64> {
        // display-server asks by size only: of the monitor's modes of that size, the one
        // nearest 60 Hz (an EDID often lists 50 Hz TV timings too)
        let Some(m) = self.modes.iter().filter(|m| m.hdisplay as u32 == w && m.vdisplay as u32 == h).min_by_key(|m| m.refresh_mhz().abs_diff(60_000)).copied() else {
            println!("[intel-gpu] no {}x{} mode on this monitor", w, h);
            return Err(EINVAL);
        };
        self.modeset(m, r.gaddr as u32, r.stride).map_err(|_| EIO)
    }

    /// Full mode set of the current port to `m`, showing `surface`/`stride`; on failure the
    /// previous mode is set again.
    fn modeset(&mut self, m: Mode, surface: u32, stride: u32) -> Result<(), modeset::SetErr> {
        let t0 = self.hw.now_us();
        let prev = self.cur;
        let r = self.modeset_once(m, self.cur.port, self.cur.kind, surface, stride);
        let dt = self.hw.now_us() - t0;
        self.stats.modesets += 1;
        match r {
            Ok(()) => {
                println!("[intel-gpu] mode set: {}x{}@{}.{:03} Hz ({} kHz) on port {} ({:?}) in {} ms", m.hdisplay, m.vdisplay, m.refresh_mhz() / 1000, m.refresh_mhz() % 1000, m.clock, (b'A' + self.cur.port as u8) as char, self.cur.kind, dt / 1000);
                Ok(())
            }
            Err(e) => {
                println!("[intel-gpu] mode set to {}x{} FAILED ({:?}) after {} ms; the previous mode again", m.hdisplay, m.vdisplay, e, dt / 1000);
                if let Err(e2) = self.modeset_once(prev.mode, prev.port, prev.kind, prev.surface, prev.stride) {
                    println!("[intel-gpu] the previous mode failed too ({:?})", e2);
                }
                Err(e)
            }
        }
    }

    fn modeset_once(&mut self, m: Mode, port: usize, kind: Kind, surface: u32, stride: u32) -> Result<(), modeset::SetErr> {
        // w27-a review 1: every mode set's outcome goes to the watch (its state never goes
        // stale), and an X-tiled picture stays tiled
        self.save_plane();
        let r = self.modeset_inner(m, port, kind, surface, stride);
        if r.is_ok() {
            self.restore_plane(surface);
        }
        let t = self.hw.now_us();
        let no_sink = kind == Kind::Dp && self.dpcd[0] == 0;
        self.watch.mode_set_done(t, r.is_ok(), no_sink);
        r
    }

    /// The plane's tiling and offsets now (kept while the plane shows a picture).
    fn save_plane(&mut self) {
        let p = self.cur.pipe;
        let ctl = self.hw.mmio_r32(dspcntr(p));
        if ctl & DSP_ENABLE != 0 {
            self.plane_extra = PlaneExtra { surface: self.hw.mmio_r32(dspsurf(p)) & !0xFFF, tiled: ctl & DSP_TILED != 0, tileoff: self.hw.mmio_r32(dsptileoff(p)), linoff: self.hw.mmio_r32(dsplinoff(p)) };
        }
    }

    /// The saved tiling and offsets on the plane again after a mode set (which showed
    /// `surface` linear), the surface written last to arm it.
    fn restore_plane(&mut self, surface: u32) {
        let x = self.plane_extra;
        if (!x.tiled && x.linoff == 0) || x.surface != surface & !0xFFF {
            return;
        }
        let p = self.cur.pipe;
        let ctl = self.hw.mmio_r32(dspcntr(p));
        if x.tiled {
            self.hw.mmio_w32(dspcntr(p), ctl | DSP_TILED);
            self.hw.mmio_w32(dsplinoff(p), 0);
            self.hw.mmio_w32(dsptileoff(p), x.tileoff);
        } else {
            self.hw.mmio_w32(dsplinoff(p), x.linoff);
        }
        self.hw.mmio_w32(dspsurf(p), surface);
    }

    fn modeset_inner(&mut self, m: Mode, port: usize, kind: Kind, surface: u32, stride: u32) -> Result<(), modeset::SetErr> {
        if let Some(c) = modeset::read_state(&mut self.hw) {
            let _ = modeset::disable(&mut self.hw, &c);
        }
        let lcpll = self.lcpll();
        let aux = if kind == Kind::Dp { aux_of(port, lcpll) } else { None };
        let t = Target { port, kind, mode: m, surface, stride, aux, dpcd: self.dpcd, hdmi_buf: self.fw.buf_ctl };
        modeset::enable(&mut self.hw, &t)?;
        self.cur = modeset::read_state(&mut self.hw).ok_or(modeset::SetErr::Timeout)?;
        // The clock as asked (the readout rounds)
        self.cur.mode = m;
        self.aux = aux;
        Ok(())
    }

    fn cursor(&mut self, id: u32, x: i32, y: i32, hot: (u32, u32), changed: bool) -> Result<(), i64> {
        self.stats.cursor_moves += 1;
        let pipe = self.cur.pipe;
        if id == 0 {
            modeset::cursor(&mut self.hw, pipe, 0, 0, 0);
            self.cursor_res = 0;
            return Ok(());
        }
        let r = *self.res.get(&id).ok_or(ENOENT)?;
        if r.width != 64 || r.height < 64 || r.dev & 0xFFF != 0 {
            return Err(EINVAL);
        }
        let _ = changed; // (the image was flushed by display-server)
        self.cursor_res = id;
        let at = |v: i32, h: u32| (v as i64 - h as i64).clamp(-4095, 4095) as i32;
        modeset::cursor(&mut self.hw, pipe, r.gaddr as u32, at(x, hot.0), at(y, hot.1));
        Ok(())
    }

    /// The firmware's picture back (mode, plane), cursor off; every resource goes; a new
    /// generation (display-server makes its resources again).
    fn reset(&mut self) {
        let fw = self.fw;
        if !self.cur.mode.same_timing(&fw.mode) || self.cur.port != fw.port {
            self.dpcd_for(fw.port, fw.kind);
            let _ = self.modeset_once(fw.mode, fw.port, fw.kind, fw.surface, fw.stride);
        }
        modeset::cursor(&mut self.hw, self.cur.pipe, 0, 0, 0);
        self.cursor_res = 0;
        self.hw.mmio_w32(dspcntr(fw.pipe), fw.plane_ctl);
        self.flip_to_raw(fw);
        // (the predecessor's range is free again only once the plane left it)
        if self.wait_flip(fw.surface) {
            self.drop_inherited();
        }
        let ids: Vec<u32> = self.res.keys().copied().collect();
        for id in ids {
            let _ = self.destroy(id);
        }
        self.gen = self.gen.wrapping_add(1);
    }

    fn flip_to_raw(&mut self, fw: Current) {
        self.hw.mmio_w32(dspstride(fw.pipe), fw.stride);
        self.hw.mmio_w32(dsplinoff(fw.pipe), 0);
        self.hw.mmio_w32(dspsurf(fw.pipe), fw.surface);
    }

    fn dpcd_for(&mut self, port: usize, kind: Kind) {
        self.dpcd = [0; 16];
        if kind == Kind::Dp {
            let lcpll = self.lcpll();
            if let Some(a) = aux_of(port, lcpll) {
                let mut c = [0u8; 16];
                if probe::dpcd_read(&mut self.hw, a.ctl, a.div, 0, &mut c).is_ok() {
                    self.dpcd = c;
                }
            }
        }
    }

    /// The fastest pixel clock HDMI signalling on `port` passes, and what drives it: port B
    /// is the NUC's HDMI socket (Haswell's DDI: 300 MHz); ports C and D are DP++ sockets
    /// whose HDMI mode goes through a dual-mode adapter (its registers at I2C 0x40 tell
    /// type 2's limit; type 1: 165 MHz).
    fn hdmi_limit(&mut self, port: usize) -> (u32, alloc::string::String) {
        dark::hdmi_limit(&mut self.hw, port) // w30-d: shared with the cold bring-up
    }

    /// The link on `port` for the log (and the HDMI clock limit): a DisplayPort sink by its
    /// DPCD (a monitor, or an active converter: a branch device), or HDMI signalling.
    fn link_info(&mut self, port: usize, kind: Kind) -> alloc::string::String {
        match kind {
            Kind::Dp => {
                self.hdmi_max = 300_000;
                let d = self.dpcd;
                if d[0] == 0 {
                    alloc::string::String::from("DisplayPort, no DPCD answer")
                } else {
                    alloc::format!("DisplayPort: {}", dp::describe(&d))
                }
            }
            Kind::Hdmi => {
                let (max, what) = self.hdmi_limit(port);
                self.hdmi_max = max;
                alloc::format!("HDMI signalling, {}, up to {} MHz", what, max / 1000)
            }
        }
    }

    /// DisplayPort: the link still trained (the sink's lane status), else trained again by
    /// a mode set of the same mode (a sink that lost it: a converter or monitor power cycle,
    /// a short HPD pulse). Every ~2 s from the idle loop.
    fn check_link(&mut self) {
        if self.cur.kind != Kind::Dp {
            return;
        }
        let now = self.hw.now_us();
        if now - self.last_link_check < 2_000_000 {
            return;
        }
        self.last_link_check = now;
        // w27-a review 2: a sink silent at the bring-up (the DPCD zeroed) is asked again here;
        // while it stays silent nothing is retrained and no budget is spent (a mode set
        // without its DPCD can only fail)
        if self.dpcd[0] == 0 {
            let port = self.cur.port;
            self.dpcd_for(port, Kind::Dp);
            if self.dpcd[0] == 0 {
                return;
            }
            println!("[intel-gpu] DisplayPort sink on port {} answers now: DPCD {:02x?}", (b'A' + port as u8) as char, &self.dpcd[..4]);
            let lcpll = self.lcpll();
            self.aux = aux_of(port, lcpll);
        }
        let Some(a) = self.aux else { return };
        let mut st = [0u8; 3];
        if probe::dpcd_read(&mut self.hw, a.ctl, a.div, dp::DPCD_LANE0_1_STATUS, &mut st).is_err() {
            return; // (no sink: hot plug handles it)
        }
        if !dp::link_ok(&st, self.cur.lanes) {
            // w27-a review 1: retrainings take from the watch's budget (no loop)
            if !self.watch.take_set(now) {
                return;
            }
            println!("[intel-gpu] DisplayPort link lost (lane status {:02x} {:02x} {:02x}): training again ({} of {} mode sets)", st[0], st[1], st[2], self.watch.sets, watch::MAX_SETS);
            self.stats.retrains += 1;
            let (m, s, stv) = (self.cur.mode, self.cur.surface_now(&mut self.hw), self.cur.stride);
            let _ = self.modeset(m, s, stv);
        }
    }

    /// Ports B-D with a monitor now (the live hot-plug state).
    fn plugged_now(&mut self) -> u32 {
        let isr = self.hw.mmio_r32(SDEISR);
        (1..=3).filter(|p| isr & sde_hotplug(*p) != 0).fold(0, |a, p| a | 1 << p)
    }

    /// Hot plug: the current monitor back (DisplayPort: the link trained again; HDMI: its
    /// EDID again), or the monitor moved to another port (a mode set there, the same size
    /// when the monitor has it).
    fn hotplug(&mut self) {
        let now = self.plugged_now();
        let before = self.plugged;
        if now == before {
            return;
        }
        self.plugged = now;
        self.stats.hotplugs += 1;
        let port = self.cur.port;
        // w27-a: the current port's edges go to the watch (a mode set only once the line
        // stayed up, a bounded number of times: no mode set loop on a flapping line)
        let t = self.hw.now_us();
        if (now ^ before) & (1 << port) != 0 {
            self.watch.edge(t, now & (1 << port) != 0);
        }
        println!("[intel-gpu] hot plug: monitors on ports {:03b} -> {:03b} (bits D C B); port {} edges {} since the last start/resume, mode sets {}", before >> 1, now >> 1, (b'A' + port as u8) as char, self.watch.edges, self.watch.sets_total);
        // (w27-a: back on the same port: the kind, the EDID and the mode set come from the
        // watch after the debounce (`watch_poll`), not on every edge of a flapping line)
        if let Some(p) = watch::moved_to(before, now, port) {
            self.move_to(p, false);
        }
    }

    // w27-a begin
    /// The watch's mode set, when the current port's line came back and stayed up.
    fn watch_poll(&mut self) {
        let t = self.hw.now_us();
        if self.watch.poll(t) != watch::Action::ModeSet {
            if let Some(f) = self.watch.failed {
                if self.told != Some(watch::Verdict::Failed(f)) && self.watch.sets_total > 0 {
                    println!("[intel-gpu] display: {} ({} edges, {} mode sets): no more mode sets until the line is quiet for {} s", f, self.watch.edges, self.watch.sets_total, watch::QUIET_US / 1_000_000);
                    self.told = Some(watch::Verdict::Failed(f));
                }
            }
            return;
        }
        let port = self.cur.port;
        println!("[intel-gpu] hot plug: port {} up for {} ms: mode set {} of {} for it", (b'A' + port as u8) as char, watch::DEBOUNCE_US / 1000, self.watch.sets, watch::MAX_SETS);
        // Back on the same port perhaps through another cable or converter (a DP sink
        // answering on AUX now, or none any more): set up again as a move, in the budget
        if self.detect_kind(port) != self.cur.kind {
            self.move_to(port, true);
            return;
        }
        self.edid = self.read_edid(port, self.cur.kind);
        if self.cur.kind == Kind::Dp {
            self.dpcd_for(port, Kind::Dp);
        } else if let (2 | 3, Some(pin)) = (port, gmbus_pin(port)) {
            let mut log = Vec::new();
            resume::dual_mode_output(&mut self.hw, pin, &mut log);
            for l in &log {
                println!("[intel-gpu] {}", l);
            }
        }
        let (m, s, st) = (self.cur.mode, self.cur.surface_now(&mut self.hw), self.cur.stride);
        let ok = self.modeset(m, s, st).is_ok();
        let c = resume::check(&mut self.hw, port, 50_000);
        println!("[intel-gpu] after the hot plug mode set: {}", resume::check_line(&c, port, self.cur.kind));
        let t = self.hw.now_us();
        let no_sink = self.cur.kind == Kind::Dp && self.dpcd[0] == 0;
        self.watch.mode_set_done(t, ok && c.ok(), no_sink);
    }

    /// The whole display bring-up after S3 (or the display check's re-init): the
    /// firmware's set-up back (`resume::prepare`), the DP++ adapter, the mode set of the
    /// current mode on the current port, the check; one more try after 200 ms. Every step
    /// is logged with its register values. Whether the pipeline runs and drives the port.
    fn bring_up(&mut self, why: &str) -> bool {
        let t0 = self.hw.now_us();
        let mut cur = self.cur;
        let port = cur.port;
        // The picture shown now (a re-init while running: flips moved it on since the last
        // mode set; after S3 the plane reads 0: the one saved at the suspend)
        let live = self.hw.mmio_r32(dspsurf(cur.pipe)) & !0xFFF;
        if live != 0 {
            cur.surface = live;
            cur.stride = self.hw.mmio_r32(dspstride(cur.pipe));
            self.save_plane();
        }
        // The monitors before the sleep (or the re-init): a monitor moved to another port
        // while asleep is followed below (review 1)
        let before = self.plugged;
        let snap = self.snap.clone();
        let out = resume::bring_up(&mut Up { d: self, cur }, &snap, port, cur.kind, why, 2);
        // (review 2: buffer translations that read back wrong are logged loudly and failed
        // the tries, but a pipeline that runs is not a dark screen to restart for)
        let mut ok = out.pipeline;
        if out.buf_trans_bad {
            println!("[intel-gpu] {}: WARNING: port {}'s DDI buffer translations do not read back as written (pipeline {})", why, (b'A' + port as u8) as char, if ok { "runs" } else { "does not run" });
        }
        self.enable_irqs();
        let now = self.plugged_now();
        self.plugged = now;
        let up = now & (1 << port) != 0;
        self.watch = watch::Watch::start(self.hw.now_us(), up, ok, out.no_sink);
        self.told = None;
        println!(
            "[intel-gpu] {}: {} in {} ms ({} tries); monitors on ports {:03b} (D C B), before {:03b}, port {} {}",
            why,
            if ok { "the pipeline runs" } else if out.no_sink { "no DisplayPort sink answers (switched off or still waking)" } else { "FAILED: the pipeline does not run" },
            (self.hw.now_us() - t0) / 1000,
            out.tries,
            now >> 1,
            before >> 1,
            (b'A' + port as u8) as char,
            if up { "has its monitor" } else { "has NO monitor (hot plug low)" }
        );
        if let Some(p) = watch::moved_to(before, now, port) {
            println!("[intel-gpu] {}: the monitor is on port {} now: moving the picture there", why, (b'A' + p as u8) as char);
            ok = self.move_to(p, false);
        }
        ok
    }

    /// The display's state for the kernel's display check (`MSG_POWER_DISPLAY` 0): the
    /// verdict's code, frames in 50 ms, the current port's edges and mode sets since the
    /// last start; logged when the verdict changes.
    fn display_state(&mut self) -> [u64; 4] {
        let port = self.cur.port;
        let c = resume::check(&mut self.hw, port, 50_000);
        let v = self.watch.verdict(self.hw.now_us(), c.ok());
        if self.told != Some(v) {
            println!("[intel-gpu] display state: {:?} ({}); hot plug edges {}, mode sets {}", v, resume::check_line(&c, port, self.cur.kind), self.watch.edges, self.watch.sets_total);
            self.told = Some(v);
        }
        [v.code() as u64, c.frames as u64, self.watch.edges as u64, self.watch.sets_total as u64]
    }
    // w27-a end

    /// What drives the monitor on `port` now: DisplayPort when a sink answers on its AUX
    /// channel (a DP monitor or an active converter), else HDMI signalling (port B's HDMI
    /// socket, or a DP++ socket through a passive adapter). The DPCD is kept.
    fn detect_kind(&mut self, port: usize) -> Kind {
        let lcpll = self.lcpll();
        let mut c = [0u8; 16];
        let kind = match aux_of(port, lcpll) {
            Some(a) if port != 1 && probe::dpcd_read(&mut self.hw, a.ctl, a.div, 0, &mut c).is_ok() && c[0] != 0 => Kind::Dp,
            _ => Kind::Hdmi,
        };
        self.dpcd = if kind == Kind::Dp { c } else { [0; 16] };
        kind
    }

    /// The picture moves to the monitor on `port` (`in_budget`: the watch's mode set on the
    /// same port, its count kept; else the watch starts afresh on the new port). Whether
    /// the mode set worked.
    fn move_to(&mut self, port: usize, in_budget: bool) -> bool {
        let kind = self.detect_kind(port);
        let e = self.read_edid(port, kind);
        let link = self.link_info(port, kind);
        println!("[intel-gpu] port {}: {}", (b'A' + port as u8) as char, link);
        let keep = self.cur.mode;
        let modes = Self::mode_list(&e, None, kind, &self.dpcd, self.hdmi_max);
        let m = modes.iter().find(|m| m.hdisplay == keep.hdisplay && m.vdisplay == keep.vdisplay).or(modes.first()).copied().unwrap_or(keep);
        println!("[intel-gpu] monitor now on port {} ({:?}, EDID {} bytes): {}x{}", (b'A' + port as u8) as char, kind, e.len(), m.hdisplay, m.vdisplay);
        let (s, st) = (self.cur.surface_now(&mut self.hw), self.cur.stride);
        self.cur.port = port;
        self.cur.kind = kind;
        let ok = self.modeset_once(m, port, kind, s, st).is_ok();
        if !ok {
            println!("[intel-gpu] the mode set on the new port failed");
        }
        // w27-a: the watch follows the new port
        let t = self.hw.now_us();
        if !in_budget {
            self.watch = watch::Watch::start(t, true, ok, kind == Kind::Dp && self.dpcd[0] == 0);
            self.told = None;
        }
        let lcpll = self.lcpll();
        self.aux = if kind == Kind::Dp { aux_of(port, lcpll) } else { None };
        self.edid = e;
        self.modes = modes;
        ok
    }

    fn report(&mut self) {
        let now = self.hw.now_us();
        if now - self.last_report < 60_000_000 {
            return;
        }
        self.last_report = now;
        let s = &self.stats;
        let n = s.flips_done.max(1);
        println!(
            "[intel-gpu] 60s: presents {}, flips {} (timeouts {}), flip wait avg {} us max {} us, cursor {}, mode sets {}, hot plugs {}, link retrains {}, irqs {}, resources {}",
            s.presents, s.flips_done, s.flip_timeouts, s.flip_us_sum / n, s.flip_us_max, s.cursor_moves, s.modesets, s.hotplugs, s.retrains, s.irqs, self.res.len()
        );
        self.stats = Stats { modesets: self.stats.modesets, hotplugs: self.stats.hotplugs, retrains: self.stats.retrains, ..Stats::default() };
        // w31-g: the render engine's scheduler (totals since start)
        if let Some(e) = self.engine.as_ref() {
            let r = &e.stats;
            let (ring, waiting) = e.load();
            println!(
                "[intel-gpu] render totals: batches {}, switches {}, resets {} (watchdog {}), run again {}, dropped {}, overtakes {}, longest wait for the ring {} us (compositor {} us), now in the ring {}, waiting {}",
                r.batches, r.switches, r.resets, r.watchdog, r.replayed, r.dropped, r.overtakes, r.wait_max_us, r.wait_hi_max_us, ring, waiting
            );
        }
    }

    /// The start's self test (`test`): a full mode set to the same mode, then to another
    /// mode for 3 s, then back; every step logged; the firmware's picture at the end.
    fn self_test(&mut self) {
        let fw = self.fw;
        println!("[intel-gpu] test: start; firmware mode {}x{} ({} kHz) port {} {:?}", fw.mode.hdisplay, fw.mode.vdisplay, fw.mode.clock, (b'A' + fw.port as u8) as char, fw.kind);
        let native = self.modes.first().copied().unwrap_or(fw.mode);
        let frames = |d: &mut Drv| {
            let a = d.hw.mmio_r32(frmcount(0));
            sys::sleep_ms(200);
            d.hw.mmio_r32(frmcount(0)).wrapping_sub(a)
        };
        let r1 = self.modeset(native, fw.surface, fw.stride);
        println!("[intel-gpu] test: same mode again: {:?}, frames in 200 ms: {}", r1, frames(self));
        sys::sleep_ms(2000);
        let other = self.modes.iter().find(|m| m.hdisplay != native.hdisplay && m.hdisplay <= native.hdisplay).copied();
        if let Some(o) = other {
            let r2 = self.modeset(o, fw.surface, fw.stride);
            println!("[intel-gpu] test: other mode {}x{}: {:?}, frames in 200 ms: {}", o.hdisplay, o.vdisplay, r2, frames(self));
            sys::sleep_ms(3000);
        } else {
            println!("[intel-gpu] test: no second mode offered");
        }
        let r3 = self.modeset(fw.mode, fw.surface, fw.stride);
        println!("[intel-gpu] test: back to the firmware's mode: {:?}, frames in 200 ms: {}", r3, frames(self));
    }
}

impl Current {
    /// The surface the plane shows now; w27-a review 2: 0 (S3 left the plane's registers
    /// at reset and the mode set after the wake failed before its plane step): the one
    /// saved at the suspend, never graphics address 0.
    fn surface_now(&self, hw: &mut Mmio) -> u32 {
        let s = hw.mmio_r32(dspsurf(self.pipe));
        if s & !0xFFF == 0 {
            self.surface
        } else {
            s
        }
    }
}

fn arg<'a>(args: &[&'a str], key: &str) -> Option<&'a str> {
    args.iter().find_map(|a| a.strip_prefix(key)?.strip_prefix('='))
}

fn num(s: &str) -> Option<u64> {
    match s.strip_prefix("0x") {
        Some(h) => u64::from_str_radix(h, 16).ok(),
        None => s.parse().ok(),
    }
}

fn reply(a: [u64; 4]) -> Message {
    Message::new(MSG_GPU_REPLY as u64, a)
}

fn main(args: &[&str]) {
    let Some(mmio) = arg(args, "mmio").and_then(num) else {
        println!("[intel-gpu] no MMIO window given");
        return;
    };
    let base = match sys::physmap(mmio, MMIO_SIZE) {
        Ok(p) => p,
        Err(e) => {
            println!("[intel-gpu] cannot map the MMIO window {:#x}: error {}", mmio, e);
            return;
        }
    };
    let mut hw = Mmio { base, dma: BTreeMap::new(), irq: None };
    // w30-d: a power well that does not come on matters only to a running picture (the
    // dark start's cold bring-up asks for it again, after the LCPLL)
    let well = modeset::power_well_on(&mut hw);
    let mut registered = false;
    let live = match modeset::read_state(&mut hw) {
        Some(l) if !well => {
            let _ = l;
            println!("[intel-gpu] the display power well did not come on: leaving the firmware's picture");
            return;
        }
        Some(l) => l,
        // w30-d: no pipeline runs (the firmware lit no monitor): wait for one and light it
        None => match dark_start(&mut hw, args, well) {
            Some(l) => {
                registered = true;
                l
            }
            None => return,
        },
    };
    // w30-d review 1: a running pipeline on a start still without a screen: a driver
    // before this one lit the monitor and died before the kernel took the screen
    if !registered && args.iter().any(|a| *a == "noscreen") {
        adopt_late_screen(&mut hw, &live);
    }
    // The firmware's plane as the kernel saved it before our first start (a restarted
    // driver finds its predecessor's picture on the screen instead)
    let mut fw = live;
    if let Some(v) = arg(args, "fwplane") {
        let f: Vec<u64> = v.split(':').filter_map(num).collect();
        if f.len() == 4 && f[0] as usize == live.pipe {
            fw.plane_ctl = f[1] as u32;
            fw.surface = f[2] as u32;
            fw.stride = f[3] as u32;
        }
    }
    let restart = args.iter().any(|a| *a == "restart");
    // w27-a: the firmware's display set-up, for the resume after S3 (a driver started
    // after a failed resume reads what S3 left: no buffer translations, the defaults then)
    let mut snap = resume::snapshot(&mut hw, true);
    snap.from_firmware = snap.buf_trans.get(live.port).map_or(false, |t| t.iter().any(|v| *v != 0));
    // w28-f: no DDI E on Haswell ULT (the NUC): its buffer translation is left alone
    let early_id = arg(args, "pciid").and_then(|v| v.split(':').next().and_then(num)).unwrap_or(0) as u16;
    snap.no_ddi_e = !resume::ddi_e_present(early_id, hw.mmio_r32(regs::SFUSE_STRAP));
    if snap.no_ddi_e {
        println!("[intel-gpu] no DDI E on this GPU (device {:#06x}): port E's buffer translation is not restored on wake", early_id);
    }
    println!("[intel-gpu] firmware set-up saved for the resume: {} registers, buffer translations of port {} {}", resume::KEEP.len(), (b'A' + live.port as u8) as char, if snap.from_firmware { "kept" } else { "all 0 (the PRM defaults will be used)" });
    // A picture of our predecessor's on the screen: its graphics range stays out of use
    // until display-server's next picture replaces it (no flash of the console between)
    // The GTT's real size (GGC's GGMS field, from the kernel: MiB of entries)
    let gtt_end = match arg(args, "ggtt").and_then(num) {
        Some(mib @ 1..=2) => (mib << 20) / 4 * 4096,
        Some(_) => {
            println!("[intel-gpu] the firmware gave the GTT no space: leaving the firmware's picture");
            return;
        }
        None => (1 << 20) / 4 * 4096,
    }
    .min(GTT_END_MAX);
    if gtt_end <= GTT_BASE {
        println!("[intel-gpu] a GTT of {} MiB leaves nothing above {} MiB: leaving the firmware's picture", gtt_end >> 20, GTT_BASE >> 20);
        return;
    }
    let mut space = gtt::Space::new(GTT_BASE, gtt_end);
    let shown = live.surface as u64 & !0xFFF;
    let inherited = if (GTT_BASE..gtt_end).contains(&shown) {
        let len = live.stride as u64 * live.mode.vdisplay as u64 + hw.mmio_r32(dsplinoff(live.pipe)) as u64 + 4096;
        if space.take(shown, len) {
            Some((shown, len))
        } else {
            // (past the GTT's end: hand out only what lies below it, never that range)
            println!("[intel-gpu] the shown range {:#x}+{:#x} is not all inside our GTT space: kept out of use", shown, len);
            space = gtt::Space::new(GTT_BASE, shown);
            None
        }
    } else {
        None
    };
    // Our predecessor's cursor points into ranges we hand out again: off until display-server
    // shows it again
    modeset::cursor(&mut hw, live.pipe, 0, 0, 0);
    let mut d = Drv {
        hw,
        irq: None,
        gen: sys::getpid() << 40 ^ sys::uptime_ticks() << 8,
        fw,
        cur: live,
        inherited,
        aux: None,
        dpcd: [0; 16],
        edid: Vec::new(),
        modes: Vec::new(),
        res: BTreeMap::new(),
        space,
        cursor_res: 0,
        plugged: 0,
        hdmi_max: 300_000,
        last_link_check: 0,
        stats: Stats::default(),
        last_report: 0,
        engine: None,
        render_state: 0,
        render_failed: 0,
        staging: None,
        shadows: Vec::new(),
        pci_id: 0,
        pci_rev: 0,
        snap,
        watch: watch::Watch::default(),
        told: None,
        plane_extra: PlaneExtra::default(),
    };
    if let Some(v) = arg(args, "pciid") {
        let f: Vec<u64> = v.split(':').filter_map(num).collect();
        if f.len() == 2 {
            d.pci_id = f[0] as u16;
            d.pci_rev = f[1] as u8;
        }
    }
    d.dpcd_for(fw.port, fw.kind);
    let lcpll = d.lcpll();
    d.aux = if fw.kind == Kind::Dp { aux_of(fw.port, lcpll) } else { None };
    d.edid = d.read_edid(fw.port, fw.kind);
    let link = d.link_info(fw.port, fw.kind);
    println!("[intel-gpu] port {}: {}", (b'A' + fw.port as u8) as char, link);
    d.modes = Drv::mode_list(&d.edid, Some(fw.mode), fw.kind, &d.dpcd, d.hdmi_max);
    if d.modes.is_empty() {
        println!("[intel-gpu] no usable mode (firmware clock unknown, no EDID): leaving the firmware's picture");
        return;
    }
    if let Some(line) = arg(args, "irq").and_then(num) {
        match sys::irq_register(line as u8) {
            Ok(()) => {
                d.irq = Some(line as u8);
                d.hw.irq = d.irq;
            }
            Err(e) => println!("[intel-gpu] cannot take interrupt line {}: error {}; polling", line, e),
        }
    }
    d.enable_irqs();
    d.plugged = d.plugged_now();
    d.watch = watch::Watch::start(d.hw.now_us(), d.plugged & (1 << fw.port) != 0, true, false); // w27-a
    let m0 = d.modes[0];
    println!(
        "[intel-gpu] {}: port {} ({:?}), transcoder {}, pipe {}, {}x{} ({} kHz, firmware's), surface {:#x} stride {}; EDID {} bytes ({}), {} modes; monitors on ports {:03b} (D C B); {}",
        if restart { "restarted, keeping the picture on the screen" } else if registered { "lit the monitor itself (w30-d), now serving" } else { "taking over" },
        (b'A' + fw.port as u8) as char,
        fw.kind,
        fw.trans,
        fw.pipe,
        m0.hdisplay,
        m0.vdisplay,
        fw.mode.clock,
        fw.surface,
        fw.stride,
        d.edid.len(),
        edid::name(&d.edid).unwrap_or("no name"),
        d.modes.len(),
        d.plugged >> 1,
        if d.irq.is_some() { "MSI" } else { "polled" }
    );
    // The self test before registering (the supervisor's heartbeats would go unanswered
    // during its seconds; the start waits for the registration, display-server with it)
    if args.iter().any(|a| *a == "test") {
        d.self_test();
    }
    // wave14 GR begin: the render engine (words intelrender, intelrender=test)
    if args.iter().any(|a| *a == "render") {
        d.engine = render_up(&mut d, args.iter().any(|a| *a == "rendertest"), args.iter().any(|a| *a == "renderquick"));
        if d.engine.is_none() {
            d.render_state = GPU_I915_CHECKED; // w31-g: decided: no engine (the gate waits no longer)
        }
    }
    // wave14 GR end
    let endpoint = ENDPOINT_GPU_DEV;
    if !registered {
        if let Err(e) = sys::svc_register(endpoint) {
            println!("[intel-gpu] cannot register on endpoint {:#x}: error {}", endpoint, e);
            return;
        }
    }
    let mut asleep = false; // w26-p
    loop {
        // w31-g: batches waiting for the ring: looked at again every tick (10 ms), else every 0.5 s
        let look = if d.engine.as_ref().is_some_and(|e| e.has_waiting()) { 1 } else { 50 };
        let (id, req) = match sys::svc_recv_notify(endpoint, look) {
            Ok(r) => r,
            Err(_) => continue,
        };
        if id == 0 && asleep {
            continue; // w26-p: no register is touched while the machine sleeps
        }
        if id == 0 {
            // A timeout or a notification: hot plug, interrupts, the minute's report
            if let Some(line) = d.irq {
                if sys::irq_ack(line).unwrap_or(0) > 0 {
                    d.ack_irqs();
                }
            }
            d.hotplug();
            d.watch_poll(); // w27-a
            d.check_link();
            d.report();
            // wave14 GR: hangs are found while nothing waits too
            // (w31-g: and the ring is filled again from the waiting batches)
            if let Some(e) = d.engine.as_mut() {
                e.check_hang(&mut d.hw);
                e.pump(&mut d.hw);
                log_hang(e);
            }
            reap_shadows(&mut d);
            continue;
        }
        let rep = if req.label == MSG_SUPERVISOR_PING as u64 {
            Message::new(MSG_SUPERVISOR_PONG as u64, [req.args[0], 1, 0, 0])
        } else if let Some(r) = power_msg(&mut d, &mut asleep, &req) {
            r // w26-p
        } else {
            let r = handle(&mut d, &req);
            d.hotplug();
            d.report();
            r
        };
        let _ = sys::svc_reply(endpoint, id, &rep);
        // w31-g review 1: after every request too (frequent ones, the cursor's, kept the
        // receive timeout from ever passing: waiting batches and hangs were not looked at)
        if !asleep {
            if let Some(e) = d.engine.as_mut() {
                e.check_hang(&mut d.hw);
                e.pump(&mut d.hw);
                log_hang(e);
            }
        }
    }
}

// w26-p begin: system sleep (docs/sleep-power.md)
/// `MSG_POWER_SUSPEND`: the display interrupts off and the pipe disabled (no scan-out DMA
/// while asleep; the render engine, if on, is given up: its ring does not survive S3).
/// `MSG_POWER_RESUME`: the GTT entries of every resource written again, then (w27-a) the
/// whole bring-up of `Drv::bring_up`: the firmware's set-up S3 lost, the clocks, the power
/// well, the buffer translations, hot plug, the DP++ adapter, the mode set, a check. Another
/// request while asleep waits for the machine to be back, then resumes the same way first.
/// w27-a: `MSG_POWER_DISPLAY` (the kernel's display check after a sleep): `[0]` the
/// display's state, `[1]` one full re-init.
fn power_msg(d: &mut Drv, asleep: &mut bool, req: &Message) -> Option<Message> {
    use hydra_rt::protocol::{MSG_POWER_DISPLAY, MSG_POWER_REPLY, MSG_POWER_RESUME, MSG_POWER_SUSPEND};
    let preply = |s: i64| Message::new(MSG_POWER_REPLY as u64, [s as u64, 0, 0, 0]);
    match req.label as u32 {
        MSG_POWER_SUSPEND => {
            if req.args[0] == 1 {
                println!("[intel-gpu] suspend refused (test switch)");
                return Some(preply(-16));
            }
            if let Some(mut e) = d.engine.take() {
                // (w31-g review 1: every ticket finished, so no sync file waits for ever, and
                // forcewake released; review 2: the engine stops first, then its memory and
                // the batches' shadows go, kept if it did not stop)
                if e.shut_down(&mut d.hw) {
                    for (dev, g, _, bytes) in d.shadows.drain(..) {
                        e.shadow_free(&mut d.hw, dev, g, bytes);
                    }
                } else {
                    println!("[intel-gpu] suspend: the render engine did not stop: its memory is kept");
                    d.shadows.clear();
                }
                println!("[intel-gpu] suspend: the render engine is given up (not restored after S3)");
            }
            d.rmw(DEIER, DE_MASTER, 0);
            // w27-a: the picture shown now (flips moved it on since the last mode set)
            let p = d.cur.pipe;
            d.cur.surface = d.hw.mmio_r32(dspsurf(p)) & !0xFFF;
            d.cur.stride = d.hw.mmio_r32(dspstride(p));
            d.save_plane();
            if let Some(c) = modeset::read_state(&mut d.hw) {
                let _ = modeset::disable(&mut d.hw, &c);
            }
            *asleep = true;
            println!("[intel-gpu] suspended: pipe off");
            Some(preply(0))
        }
        MSG_POWER_RESUME => Some(preply(if *asleep { power_wake(d, asleep) } else { 0 })),
        // w27-a begin
        MSG_POWER_DISPLAY => {
            if *asleep {
                sys::power_wait();
                power_wake(d, asleep);
            }
            if req.args[0] == 1 {
                println!("[intel-gpu] display check: a full re-init asked for");
                let ok = d.bring_up("re-init");
                Some(preply(if ok { 0 } else { -5 }))
            } else {
                let s = d.display_state();
                Some(Message::new(MSG_POWER_REPLY as u64, s))
            }
        }
        // w27-a end
        _ if *asleep => {
            sys::power_wait();
            power_wake(d, asleep);
            None
        }
        _ => None,
    }
}

/// The resume after a sleep: 0 (w27-a: also when the display did not come back: a driver
/// started afresh would find no pipeline to take over and leave the screen dark for good;
/// the watch and the kernel's display check go on from the logged state).
fn power_wake(d: &mut Drv, asleep: &mut bool) -> i64 {
    *asleep = false;
    let res: Vec<Res> = d.res.values().copied().collect();
    let t0 = d.hw.now_us();
    // (the global GTT lives in stolen memory, kept in S3; written again in case)
    for r in &res {
        let first = r.dev & !0xFFF;
        for k in 0..r.glen / 4096 {
            let idx = (r.gaddr / 4096 + k) as u32;
            d.hw.mmio_w32(GTT_OFFSET + idx * 4, gtt::pte(first + k * 4096));
        }
    }
    let cur = d.cur;
    println!("[intel-gpu] resume: {} resources mapped again in {} us; bringing up {}x{} on port {} ({:?})", res.len(), d.hw.now_us() - t0, cur.mode.hdisplay, cur.mode.vdisplay, (b'A' + cur.port as u8) as char, cur.kind);
    let ok = d.bring_up("resume");
    if ok {
        println!("[intel-gpu] resumed: {}x{} on port {}", cur.mode.hdisplay, cur.mode.vdisplay, (b'A' + cur.port as u8) as char);
    } else {
        println!("[intel-gpu] resume: the display did not come back (see the resume steps above); hot plug and the display check go on");
    }
    0
}
// w26-p end

// w30-d begin: the dark start (`dark.rs`): no pipeline ran at our start
/// The firmware framebuffer the kernel named (`fb=phys:bytes:w:h:stride`) as the plane sees
/// it: its graphics address (its offset in the aperture `gmadr=`), width, height, stride in
/// bytes.
#[derive(Clone, Copy, Debug)]
struct GopFb {
    surface: u32,
    width: u32,
    height: u32,
    stride: u32,
}

fn gop_fb(args: &[&str]) -> Option<GopFb> {
    let f: Vec<u64> = arg(args, "fb")?.split(':').filter_map(num).collect();
    let gmadr = arg(args, "gmadr").and_then(num)?;
    if f.len() != 5 || f[0] < gmadr || f[0] - gmadr + f[1] > 256 << 20 || f[2] == 0 || f[3] == 0 {
        return None;
    }
    Some(GopFb { surface: (f[0] - gmadr) as u32, width: f[2] as u32, height: f[3] as u32, stride: f[4] as u32 * 4 })
}

/// No pipeline runs: the firmware lit no monitor (it found none at the start). With
/// `noscreen` (the kernel started without a screen) or a firmware framebuffer in the
/// aperture the driver registers at once (requests other than the supervisor's and the
/// sleep's are refused with `ENODEV`: display-server, if it runs, keeps copying to the
/// firmware framebuffer), watches the hot plug lines and probes DDC, and lights the first
/// monitor that answers (`dark.rs`). The pipeline then, for the takeover as if the firmware
/// had set it (`None`: no way to light anything: the driver ends as before wave 30).
fn dark_start(hw: &mut Mmio, args: &[&str], well: bool) -> Option<Current> {
    use hydra_rt::protocol::{MSG_POWER_DISPLAY, MSG_POWER_REPLY, MSG_POWER_RESUME, MSG_POWER_SUSPEND, SCREEN_LATE_SHOW};
    let noscreen = args.iter().any(|a| *a == "noscreen");
    let gop = if noscreen { None } else { gop_fb(args) };
    if !noscreen && gop.is_none() {
        println!("[intel-gpu] no pipeline running (the firmware showed nothing) and its framebuffer is not in the aperture: leaving it to the firmware framebuffer");
        return None;
    }
    let endpoint = ENDPOINT_GPU_DEV;
    if let Err(e) = sys::svc_register(endpoint) {
        println!("[intel-gpu] cannot register on endpoint {:#x}: error {}", endpoint, e);
        return None;
    }
    let ports = dark::ports(hw.mmio_r32(SFUSE_STRAP));
    let mut log = Vec::new();
    resume::hot_plug(hw, &mut log);
    let mut base = resume::snapshot(hw, false);
    let pci_id = arg(args, "pciid").and_then(|v| v.split(':').next().and_then(num)).unwrap_or(0) as u16;
    base.no_ddi_e = !resume::ddi_e_present(pci_id, hw.mmio_r32(SFUSE_STRAP));
    println!(
        "[intel-gpu] dark start: no picture (the firmware lit no monitor{}); power well {}; waiting for a monitor on ports {}; {}",
        if noscreen { " and gave no framebuffer: Hydra started without a screen" } else { "" },
        if well { "on" } else { "NOT on yet" },
        ports.iter().map(|p| dark::letter(*p)).collect::<alloc::string::String>(),
        dark::evidence(hw, &ports)
    );
    let t0 = hw.now_us();
    let mut plan = dark::Plan::new(t0, dark::plugged(hw));
    let gen = sys::getpid() << 40 ^ sys::uptime_ticks() << 8;
    let mut asleep = false;
    let mut last_lines = 0u32;
    loop {
        let (id, req) = match sys::svc_recv_notify(endpoint, 50) {
            Ok(r) => r,
            Err(_) => continue,
        };
        if id != 0 {
            let preply = |s: i64| Message::new(MSG_POWER_REPLY as u64, [s as u64, 0, 0, 0]);
            let rep = match req.label as u32 {
                _ if req.label == MSG_SUPERVISOR_PING as u64 => Message::new(MSG_SUPERVISOR_PONG as u64, [req.args[0], 1, 0, 0]),
                MSG_POWER_SUSPEND if req.args[0] == 1 => preply(-16),
                MSG_POWER_SUSPEND => {
                    asleep = true;
                    println!("[intel-gpu] dark: suspended (nothing lit)");
                    preply(0)
                }
                MSG_POWER_RESUME | MSG_POWER_DISPLAY => {
                    if asleep {
                        if req.label as u32 == MSG_POWER_DISPLAY {
                            sys::power_wait();
                        }
                        asleep = false;
                        // (S3 lost the hot plug detect set-up)
                        let mut l = Vec::new();
                        resume::hot_plug(hw, &mut l);
                        plan = dark::Plan::new(hw.now_us(), dark::plugged(hw));
                        println!("[intel-gpu] dark: resumed; still waiting for a monitor ({})", l.join("; "));
                    }
                    if req.label as u32 == MSG_POWER_DISPLAY && req.args[0] == 0 {
                        Message::new(MSG_POWER_REPLY as u64, [watch::Verdict::NoMonitor.code() as u64, 0, 0, 0])
                    } else {
                        preply(0)
                    }
                }
                _ => reply([ENODEV as u64, 0, 0, gen]),
            };
            let _ = sys::svc_reply(endpoint, id, &rep);
            continue;
        }
        if asleep {
            continue;
        }
        let now = hw.now_us();
        let lines = dark::plugged(hw);
        if lines != last_lines {
            println!("[intel-gpu] dark: hot plug lines {:03b} -> {:03b} (bits D C B)", last_lines >> 1, lines >> 1);
            last_lines = lines;
        }
        for (port, why) in plan.tick(now, lines, &ports) {
            let loud = plan.loud(port);
            match dark_try(hw, port, why, noscreen, gop, &base, loud) {
                Ok(mut c) => {
                    if noscreen {
                        let (stride, _) = dark::fb_layout(&c.mode);
                        let r = late_show(dark::show_arg(&c.mode, stride));
                        if r == 0 {
                            println!("[intel-gpu] dark: the kernel's console is on the new screen; the boot goes on (display-server, then the desktop) after {} s dark", (hw.now_us() - t0) / 1_000_000);
                        }
                    } else {
                        let r = sys::screen(SCREEN_LATE_SHOW, 0, 0);
                        println!("[intel-gpu] dark: lit on the firmware's framebuffer (planes saved for the console: {})", r);
                    }
                    c.surface &= !0xFFF;
                    return Some(c);
                }
                Err(sink) => plan.failed(hw.now_us(), port, why, sink),
            }
        }
    }
}

/// One try to light the monitor on `port`: its kind and EDID, a mode, the framebuffer (the
/// kernel's, mapped at graphics address 0; or the firmware's), the cold bring-up. The
/// pipeline when it runs.
fn dark_try(hw: &mut Mmio, port: usize, why: dark::Why, noscreen: bool, gop: Option<GopFb>, base: &resume::Snapshot, loud: bool) -> Result<Current, bool> {
    use hydra_rt::protocol::SCREEN_LATE_FB;
    let l = dark::letter(port);
    let (kind, dpcd) = dark::detect(hw, port);
    let e = dark::read_edid(hw, port, kind);
    if e.is_empty() {
        if why == dark::Why::HotPlug && loud {
            println!("[intel-gpu] dark: port {}: hot plug line up, but no EDID answers ({:?}): tried again later", l, kind);
        }
        return Err(false);
    }
    let (hmax, link) = match kind {
        Kind::Hdmi => {
            let (m, w) = dark::hdmi_limit(hw, port);
            (m, alloc::format!("HDMI signalling, {}, up to {} MHz", w, m / 1000))
        }
        Kind::Dp => (300_000, alloc::format!("DisplayPort: {}", dp::describe(&dpcd))),
    };
    let Some(m) = dark::choose(&e, kind, &dpcd, hmax, gop.map(|g| (g.width, g.height))) else {
        println!("[intel-gpu] dark: port {}: EDID {} bytes ({}), but no mode to use{}", l, e.len(), edid::name(&e).unwrap_or("no name"), if gop.is_some() { " inside the firmware's framebuffer" } else { "" });
        return Err(true);
    };
    if loud {
    println!(
        "[intel-gpu] dark: monitor on port {} ({}): {} ({} EDID bytes), {}; lighting it with {}x{}@{}.{:03} Hz ({} kHz)",
        l,
        if why == dark::Why::HotPlug { "hot plug" } else { "EDID probe, hot plug line down" },
        edid::name(&e).unwrap_or("no name"),
        e.len(),
        link,
        m.hdisplay,
        m.vdisplay,
        m.refresh_mhz() / 1000,
        m.refresh_mhz() % 1000,
        m.clock
    );
    }
    let (surface, stride) = match gop {
        Some(g) => (g.surface, g.stride),
        None if noscreen => {
            let (stride, bytes) = dark::fb_layout(&m);
            if bytes > dark::MAX_FB {
                println!("[intel-gpu] dark: a {}x{} framebuffer ({} bytes) is too large", m.hdisplay, m.vdisplay, bytes);
                return Err(true);
            }
            let phys = sys::screen(SCREEN_LATE_FB, bytes, 0);
            if phys <= 0 {
                println!("[intel-gpu] dark: the kernel gave no framebuffer memory ({})", phys);
                return Err(true);
            }
            dark::map_at_zero(hw, phys as u64, bytes);
            println!("[intel-gpu] dark: framebuffer {} bytes at {:#x} (the kernel's), mapped at graphics address 0, stride {}", bytes, phys, stride);
            (0, stride)
        }
        None => return Err(false),
    };
    let mut snap = base.clone();
    let lcpll = hw.mmio_r32(LCPLL_CTL);
    let filled = dark::fill_snapshot(&mut snap, &m, lcpll);
    if !filled.is_empty() {
        println!("[intel-gpu] dark: the firmware left pipe A's watermarks at 0: {}", filled.join(" "));
    }
    let t = dark::target(hw, port, kind, dpcd, m, surface, stride);
    let t1 = hw.now_us();
    let out = dark::light(hw, &snap, t, "monitor on", &mut |x| if loud { println!("[intel-gpu] {}", x) }, &mut |ms| sys::sleep_ms(ms));
    if !out.pipeline {
        if loud {
            println!("[intel-gpu] dark: lighting port {} FAILED after {} tries ({:?}): tried again later", l, out.tries, out);
        } else {
            println!("[intel-gpu] dark: lighting port {} failed again (steps not logged: they were at the earlier tries)", l);
        }
        // (nothing half-lit stays on: the next try starts from off)
        if let Some(c) = modeset::read_state(hw) {
            let _ = modeset::disable(hw, &c);
        }
        return Err(true);
    }
    let Some(mut c) = modeset::read_state(hw) else { return Err(true) };
    c.mode = m;
    println!("[intel-gpu] dark: port {} lit in {} ms ({} tries{}): {}x{} on transcoder {}, pipe {}", l, (hw.now_us() - t1) / 1000, out.tries, if out.buf_trans_bad { ", buffer translations read back wrong" } else { "" }, m.hdisplay, m.vdisplay, c.trans, c.pipe);
    Ok(c)
}

/// w30-d review 1: the driver started on a start without a screen (`noscreen`) and found
/// a pipeline running: when it shows the kernel's framebuffer (graphics address 0, mapped
/// to SCREEN_LATE_FB's memory), its predecessor lit it and died before SCREEN_LATE_SHOW
/// went through: the screen goes to the kernel now (else the start stays without a console
/// and a desktop until the next boot).
fn adopt_late_screen(hw: &mut Mmio, c: &Current) {
    use hydra_rt::protocol::SCREEN_LATE_FB;
    let bytes = dark::live_bytes(c);
    let phys = if c.surface & !0xFFF == 0 && bytes > 0 && bytes <= dark::MAX_FB { sys::screen(SCREEN_LATE_FB, bytes, 0) } else { 0 };
    let pte0 = hw.mmio_r32(GTT_OFFSET);
    match dark::adopt_show(c, pte0, phys) {
        Some(a) => {
            println!("[intel-gpu] dark: a picture lit by the driver before this one ({}x{}), not yet the kernel's screen: handing it over now", c.mode.hdisplay, c.mode.vdisplay);
            if late_show(a) == 0 {
                println!("[intel-gpu] dark: the kernel's console is on the screen lit before this driver's start");
            }
        }
        None => println!(
            "[intel-gpu] dark: a pipeline runs on a start without a screen, but not on the kernel's framebuffer (surface {:#x}, first GTT entry {:#x}, framebuffer {:#x}): the console stays off it",
            c.surface, pte0, phys
        ),
    }
}

/// SCREEN_LATE_SHOW with `arg`, a refusal retried (`dark::show_with_retry`); logged.
fn late_show(arg: u64) -> i64 {
    use hydra_rt::protocol::SCREEN_LATE_SHOW;
    let (r, tries) = dark::show_with_retry(&mut || sys::screen(SCREEN_LATE_SHOW, arg, 0), &mut |ms| sys::sleep_ms(ms));
    if r != 0 {
        println!("[intel-gpu] dark: the kernel refused the new screen ({}, {} tries): the picture stays lit, the console stays off it", r, tries);
    } else if tries > 1 {
        println!("[intel-gpu] dark: the kernel took the new screen at try {}", tries);
    }
    r
}
// w30-d end

// wave14 GR begin
/// The staging memory (1 MiB, shared with display-server): `[handle there, device address]`.
const STAGING: u64 = 1 << 20;
/// display-server's buffers stay below this address in every space (the top is kept free).
const SHADOW_BASE: u64 = render::VM_SIZE - (64 << 20);
const ETIME: i64 = -62;
const EACCES: i64 = -13;

fn staging(d: &mut Drv) -> Result<[u64; 2], i64> {
    if d.engine.is_none() {
        return Err(EINVAL);
    }
    if d.staging.is_none() {
        let (obj, _dev) = MemObj::dma(STAGING)?;
        let p = obj.map(0, STAGING, hydra_rt::mem::PROT_RW)?;
        d.staging = Some((obj, p));
    }
    let (obj, _) = d.staging.as_ref().unwrap();
    Ok([obj.share(ENDPOINT_DISPLAY_DEV)? as u64, 0])
}

/// A new display-server: every address space, context and shadow of the old one goes, and
/// the engine starts afresh (also when the kernel stopped it).
fn render_new_client(d: &mut Drv) {
    let Some(e) = d.engine.as_mut() else { return };
    // (w31-g review 2: the engine stops first, then the shadows go; kept if it did not stop)
    let r = e.forget_all(&mut d.hw);
    if !matches!(r, Err(engine::Err::Hardware("render reset did not finish"))) {
        for (dev, g, _, bytes) in d.shadows.drain(..) {
            e.shadow_free(&mut d.hw, dev, g, bytes);
        }
    } else {
        d.shadows.clear();
    }
    if let Err(x) = r {
        println!("[intel-gpu] render: restarting the engine for a new display-server failed: {:?}", x);
    }
}

fn eng_err(e: engine::Err) -> i64 {
    match e {
        engine::Err::NoMemory => -12,
        engine::Err::NoSpace => ENOSPC,
        engine::Err::NotFound => ENOENT,
        engine::Err::Banned => EIO,
        engine::Err::Refused(_) => EACCES,
        engine::Err::Timeout => ETIME,
        engine::Err::Invalid => EINVAL,
        engine::Err::Again => -11, // EAGAIN: Mesa's intel_ioctl repeats it
        engine::Err::Hardware(_) => EIO,
    }
}

/// Logs a refused batch: why, the command's name, and the dwords around it (the first
/// refusals only: enough to fix the checker from a NUC log).
fn refused_log(dw: &[u32], r: render::Refused) {
    static LOGGED: core::sync::atomic::AtomicU32 = core::sync::atomic::AtomicU32::new(0);
    let at = match r {
        render::Refused::Truncated(i) | render::Refused::Command(i, _) | render::Refused::GlobalGtt(i) | render::Refused::Register(i, _) | render::Refused::Chain(i) => i,
        render::Refused::NoEnd => dw.len(),
    };
    let name = dw.get(at).and_then(|&h| render::command_name(h)).unwrap_or("unknown");
    println!("[intel-gpu] render: batch refused: {:?} ({}) in a batch of {} dwords", r, name, dw.len());
    if LOGGED.fetch_add(1, core::sync::atomic::Ordering::Relaxed) < 3 {
        // the commands before it, as decoded
        let mut i = 0;
        let mut trail: Vec<alloc::string::String> = Vec::new();
        while i < dw.len() && i < at {
            let n = render::command(dw[i]).map(|(n, l)| (n, l)).unwrap_or(("?", 1));
            trail.push(alloc::format!("{}@{}", n.0, i));
            i += n.1.max(1);
        }
        let from = trail.len().saturating_sub(8);
        println!("[intel-gpu] render: before it: {}", trail[from..].join(" "));
        let lo = at.saturating_sub(4);
        let hi = (at + 8).min(dw.len());
        let words: Vec<alloc::string::String> = dw[lo..hi].iter().map(|w| alloc::format!("{:08x}", w)).collect();
        println!("[intel-gpu] render: dwords {}..{}: {}", lo, hi, words.join(" "));
    }
}

/// w31-g: one line per hang: which rule found it, the guilty context, what ran again.
fn log_hang(e: &mut engine::Engine) {
    if let Some(h) = e.last_hang.take() {
        println!("[intel-gpu] render: GPU hang: engine reset: {}", h);
    }
}

/// Frees the shadows whose batches finished.
fn reap_shadows(d: &mut Drv) {
    let Some(e) = d.engine.as_mut() else { return };
    let mut i = 0;
    while i < d.shadows.len() {
        let (dev, g, s, bytes) = d.shadows[i];
        if e.done(&mut d.hw, s) {
            e.shadow_free(&mut d.hw, dev, g, bytes);
            d.shadows.swap_remove(i);
        } else {
            i += 1;
        }
    }
}

/// The `MSG_GPU_I915_*` calls (display-server's i915 render node).
/// wave14 GR: a call for an earlier run of the driver.
const ESTALE: i64 = -116;

fn i915_call(d: &mut Drv, label: u32, a: [u64; 4]) -> Result<[u64; 2], i64> {
    if d.engine.is_none() {
        return Err(EINVAL);
    }
    // wave14 GR: ids of spaces and contexts name this run's only: a call made for the run
    // before a restart (display-server says which, by its process id: the generation's top
    // bits) is refused, never applied to whatever has the same id now
    let run = match label {
        MSG_GPU_I915_MAP => a[0] >> 40,
        MSG_GPU_I915_VM | MSG_GPU_I915_CTX | MSG_GPU_I915_EXEC | MSG_GPU_I915_WAIT => a[2],
        _ => 0,
    };
    if run != 0 && run != sys::getpid() {
        return Err(ESTALE);
    }
    reap_shadows(d);
    let e = d.engine.as_mut().unwrap();
    let hw = &mut d.hw;
    match label {
        MSG_GPU_I915_VM => match a[0] {
            0 => e.vm_new(hw).map(|v| [v as u64, 0]).map_err(eng_err),
            // w31-g review 3: without waiting (EAGAIN while a batch of it runs)
            2 => e.vm_free_now(hw, a[1] as u32).map(|()| [0, 0]).map_err(eng_err),
            _ => {
                let vm = a[1] as u32;
                // (the space is idle when it goes)
                // (vm_free waits, or resets the engine, before the tables go)
                e.vm_free(hw, vm).map(|()| [0, 0]).map_err(eng_err)
            }
        },
        MSG_GPU_I915_CTX => match a[0] {
            0 => e.ctx_new(hw, a[1] as u32).map(|c| [c as u64, 0]).map_err(eng_err),
            1 => e.ctx_free(hw, a[1] as u32).map(|()| [0, 0]).map_err(eng_err),
            // w31-g: its scheduling class (a[3]: > 0 the compositor's, < 0 last)
            3 => e.ctx_set_priority(a[1] as u32, a[3] as i64 as i32).map(|()| [0, 0]).map_err(eng_err),
            _ => e.ctx_resets(a[1] as u32).map(|(g, i)| [g as u64, i as u64]).ok_or(ENOENT),
        },
        MSG_GPU_I915_MAP => {
            let (vm, flags) = (a[0] as u32, (a[0] >> 32) as u32 & 0xFF);
            let (va, dev, len) = (a[1], a[2], a[3]);
            if flags & 2 != 0 {
                return e.unmap(hw, vm, va).map(|()| [0, 0]).map_err(eng_err);
            }
            if len == 0 || va.checked_add(len).map_or(true, |end| end > SHADOW_BASE) {
                return Err(EINVAL);
            }
            // The only guard on what the render engine reaches through this space: memory
            // display-server holds as DMA objects (our ALLOC), asked of the kernel
            if !hydra_rt::mem::dma_held(ENDPOINT_DISPLAY_DEV, dev, len) {
                println!("[intel-gpu] render: map {:#x}+{:#x} is not DMA memory display-server holds: refused", dev, len);
                return Err(EINVAL);
            }
            e.map(hw, vm, va, dev, len, flags & 1 != 0).map(|()| [0, 0]).map_err(eng_err)
        }
        MSG_GPU_I915_EXEC => {
            let (ctx, n) = (a[0] as u32, a[1] as usize);
            let Some((_, p)) = d.staging.as_ref() else { return Err(EINVAL) };
            if n == 0 || n > STAGING as usize / 4 {
                return Err(EINVAL);
            }
            let mut dw = alloc::vec![0u32; n];
            // SAFETY: inside our mapping of the staging memory; copied before it is checked
            unsafe { core::ptr::copy_nonoverlapping(*p as *const u32, dw.as_mut_ptr(), n) };
            e.ctx_vm(ctx).ok_or(ENOENT)?;
            // w31-g: the tickets it must follow (after the dwords: other contexts' last
            // batches on its buffers, the fences it waits for)
            let nd = (a[3] as usize).min(1024);
            if n + nd > STAGING as usize / 4 {
                return Err(EINVAL);
            }
            let mut deps = alloc::vec![0u32; nd];
            // SAFETY: inside our mapping of the staging memory (bounded above)
            unsafe { core::ptr::copy_nonoverlapping((*p as *const u32).add(n), deps.as_mut_ptr(), nd) };
            let (dev, g, bytes) = match e.shadow_batch(hw, &dw) {
                Ok(v) => v,
                Err(x) => {
                    if let engine::Err::Refused(r) = x {
                        refused_log(&dw, r);
                    }
                    return Err(eng_err(x));
                }
            };
            match e.submit_checked_after(hw, ctx, g, &deps) {
                Ok(s) => {
                    d.shadows.push((dev, g, s, bytes));
                    Ok([s as u64, 0])
                }
                Err(x) => {
                    e.shadow_free(hw, dev, g, bytes);
                    Err(eng_err(x))
                }
            }
        }
        MSG_GPU_I915_WAIT => {
            let r = e.wait(hw, a[0] as u32, a[1].min(60_000));
            log_hang(e);
            r.map(|()| [0, 0]).map_err(eng_err)
        }
        MSG_GPU_I915_HWS => {
            let dev = e.hws_dev();
            let obj = hw.dma.get(&dev).map(|(o, _, _)| o).ok_or(EIO)?;
            // (w31-g: the byte offset of the ticket slots in bits 16..31)
            Ok([obj.share(ENDPOINT_DISPLAY_DEV)? as u64, render::HWS_SEQNO as u64 | (render::HWS_TICKETS as u64) << 16])
        }
        _ => {
            let lo = engine::Plat::r32(hw, render::RCS_TIMESTAMP) as u64;
            let hi = engine::Plat::r32(hw, render::RCS_TIMESTAMP + 4) as u64;
            Ok([hi << 32 | lo, 0])
        }
    }
}

/// Brings the render engine up in a global-GTT range of its own (128 MiB: rings, status
/// page, context images and the page directories of up to ~60 address spaces); `test`:
/// the self tests (NUC run A). `None` (logged) when it does not come up: the display works on.
fn render_up(d: &mut Drv, test: bool, quick: bool) -> Option<engine::Engine> {
    let len = 128u64 << 20;
    let Some(g) = d.space.alloc(len, 2 << 20) else {
        println!("[intel-gpu] render: no global-GTT space left for the render engine");
        return None;
    };
    let t0 = d.hw.now_us();
    let mut e = match engine::Engine::new(&mut d.hw, gtt::Space::new(g, g + len)) {
        Ok(e) => e,
        Err(x) => {
            println!("[intel-gpu] render: the engine did not come up: {:?}", x);
            return None;
        }
    };
    println!("[intel-gpu] render: engine up in {} us (ring 32 KiB, PPGTT 2 GiB per address space, GTT {:#x}+{:#x})", d.hw.now_us() - t0, g, len);
    // wave14 GR: what the firmware left of bit-6 swizzling (now off everywhere)
    {
        let (tc, am, da) = e.swizzle_was;
        println!("[intel-gpu] render: swizzling was TILECTL {:#x} ARB_MODE {:#x} DISP_ARB_CTL {:#x}; now off", tc, am, da);
    }
    d.render_state = GPU_I915_UP;
    if test {
        let o = selftest::run_all(&mut e, &mut d.hw);
        for l in &o.lines {
            println!("[intel-gpu] {}", l);
        }
        d.render_state |= GPU_I915_CHECKED | if o.failed == 0 { GPU_I915_PASSED } else { 0 };
        d.render_failed = o.failed;
    } else if quick {
        // w31-g: GPU rendering on (by default or `intelrender=on`): the quick check; a
        // failure gives the engine up (Mesa renders in software, KWin composites in software)
        let t = d.hw.now_us();
        let o = selftest::run_quick(&mut e, &mut d.hw);
        d.render_failed = o.failed;
        if o.failed > 0 {
            for l in &o.lines {
                println!("[intel-gpu] {}", l);
            }
            println!("[intel-gpu] render: the start's check failed ({} tests): the render engine is given up, software rendering", o.failed);
            d.render_state = GPU_I915_CHECKED;
            if !e.shut_down(&mut d.hw) {
                println!("[intel-gpu] render: the render engine did not stop: its memory is kept");
            }
            return None;
        }
        d.render_state |= GPU_I915_CHECKED | GPU_I915_PASSED;
        println!("[intel-gpu] render: the start's check passed in {} us ({})", d.hw.now_us() - t, o.lines.iter().find(|l| l.contains("test rate")).map(|l| l.as_str()).unwrap_or(""));
    }
    Some(e)
}
// wave14 GR end

fn handle(d: &mut Drv, msg: &Message) -> Message {
    let a = msg.args;
    let gen = d.gen;
    let r: Result<[u64; 2], i64> = match msg.label as u32 {
        MSG_GPU_INFO => {
            let mut flags = GPU_F_CPU_FLUSH | (!d.edid.is_empty()) as u64 * GPU_F_EDID | (d.modes.len().min(255) as u64) << 8;
            // wave14 GR: the render engine (a new display-server: what the old one's programs
            // had goes; the kernel stopped the engine when it went)
            if d.engine.is_some() {
                render_new_client(d);
                flags |= GPU_F_I915 | (d.pci_id as u64) << 32 | (d.pci_rev as u64) << 48;
            }
            let m = d.modes[0];
            Ok([flags, (m.hdisplay as u64) << 32 | m.vdisplay as u64])
        }
        MSG_GPU_MODE => match d.modes.get(a[0] as usize) {
            Some(m) => Ok([(m.hdisplay as u64) << 32 | m.vdisplay as u64, m.refresh_mhz() as u64]),
            None => Err(ENOENT),
        },
        MSG_GPU_EDID => {
            let off = a[0] as usize;
            let mut b = [0u8; 16];
            if off < d.edid.len() {
                let n = (d.edid.len() - off).min(16);
                b[..n].copy_from_slice(&d.edid[off..off + n]);
            }
            return reply([0, d.edid.len() as u64, u64::from_le_bytes(b[..8].try_into().unwrap()), u64::from_le_bytes(b[8..].try_into().unwrap())]);
        }
        MSG_GPU_ALLOC => d.alloc_buf(a[0]).map(|(h, dev)| [h as u64, dev]),
        MSG_GPU_RES_CREATE => d.create(a[0] as u32, (a[1] >> 32) as u32, a[1] as u32, a[3], a[2] as u32 & GPU_RES_X_TILED != 0).map(|()| [0, 0]),
        MSG_GPU_RES_DESTROY => d.destroy(a[0] as u32).map(|()| [0, 0]),
        MSG_GPU_PRESENT => {
            let dm = a[3];
            let damage = ((dm & 0xFFFF) as u32, (dm >> 16 & 0xFFFF) as u32, (dm >> 32 & 0xFFFF) as u32, (dm >> 48 & 0xFFFF) as u32);
            d.present(a[0] as u32, (a[1] >> 32) as u32, a[1] as u32, (a[2] >> 32) as u32, a[2] as u32, damage).map(|()| [0, 0])
        }
        MSG_GPU_CURSOR => d.cursor(a[0] as u32, (a[1] >> 32) as i32, a[1] as u32 as i32, ((a[2] >> 32) as u32, a[2] as u32), a[3] & 1 != 0).map(|()| [0, 0]),
        MSG_GPU_RESET => {
            d.reset();
            Ok([0, 0])
        }
        // wave14 GR begin
        MSG_GPU_STAGING => staging(d),
        // w31-g: the kernel's gate asks whether the engine is up and passed its check
        MSG_GPU_I915_STATE => Ok([d.render_state, d.render_failed as u64]),
        MSG_GPU_I915_VM | MSG_GPU_I915_CTX | MSG_GPU_I915_MAP | MSG_GPU_I915_EXEC | MSG_GPU_I915_WAIT | MSG_GPU_I915_HWS | MSG_GPU_I915_TIMESTAMP => i915_call(d, msg.label as u32, a),
        // wave14 GR end
        _ => Err(EINVAL),
    };
    match r {
        Ok([x, y]) => reply([0, x, y, if msg.label as u32 == MSG_GPU_RESET { d.gen } else { gen }]),
        Err(e) => reply([e as u64, 0, 0, d.gen]),
    }
}
