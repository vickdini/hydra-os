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
//! of the two GPU drivers runs (each needs its device); this one only with the boot word
//! `intelgpu` (see `src/arch/igfx.rs`). Arguments: `mmio=` (BAR 0, granted), `irq=` (MSI
//! line), `fb=phys:bytes:w:h:stride` (the firmware framebuffer), `test` (the mode-set self
//! test at start).
//!
//! **Taking over:** the pipeline the firmware's GOP driver left running is read back
//! ([`modeset::read_state`]) and kept: the first mode offered is the firmware's, so the
//! desktop starts without a mode set. **Falling back:** any failure before the driver
//! registers leaves the firmware's picture untouched and display-server copies to the
//! framebuffer as before; the console (Ctrl+Alt+F1, a crash of display-server, a panic)
//! gets the firmware's planes back from the kernel (`igfx::to_console`).
//!
//! **Buffers:** `ALLOC` gives contiguous DMA memory (physical addresses: the graphics-only
//! IOMMU unit stays off); a framebuffer resource maps it into the global GTT (uncached
//! entries above 256 MiB of graphics address space, below which the firmware's own
//! mappings stay). The display engine does not snoop the CPU's caches, so the damaged
//! lines are flushed (`clflush`) before each flip.
//!
//! **No IOMMU domain (differs from the wave 14 brief).** Unlike virtio-gpu's driver, this
//! one gets no DMA domain: Hydra leaves a remapping unit that covers only graphics devices
//! untranslated (`src/arch/iommu.rs`, like Linux's `intel_iommu=igfx_off`; on Intel client
//! chips the integrated GPU has such a unit of its own). The GPU's reads therefore go to
//! physical memory unchecked: a wrong GTT entry could make the display engine read any
//! memory (it only reads; the driver never starts the render engine, so nothing is
//! written by the device). GTT entries hold physical addresses, which are also what
//! `MemObj::dma` returns under a translating IOMMU (identity I/O addresses), so turning
//! the unit on later needs no change here; what it needs is in the kernel (see
//! `src/arch/igfx.rs`).
//!
//! The register logic is in the pure modules (`regs`, `edid`, `wrpll`, `gtt`, `dp`,
//! `modeset`, and the probe's GMBUS/AUX code shared with the kernel), tested on the host in
//! `tests/host-w14-i`.

#![no_std]
#![no_main]

extern crate alloc;

#[allow(dead_code)] // also the host tests' library
mod dp;
#[allow(dead_code)] // also the host tests' library
mod edid;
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

use alloc::collections::BTreeMap;
use alloc::vec::Vec;

use hydra_rt::mem::MemObj;
use hydra_rt::protocol::{
    ENDPOINT_DISPLAY_DEV, ENDPOINT_GPU_DEV, GPU_F_EDID, MSG_GPU_ALLOC, MSG_GPU_CURSOR, MSG_GPU_EDID, MSG_GPU_INFO, MSG_GPU_MODE, MSG_GPU_PRESENT, MSG_GPU_REPLY, MSG_GPU_RESET, MSG_GPU_RES_CREATE,
    MSG_GPU_RES_DESTROY, MSG_SUPERVISOR_PING, MSG_SUPERVISOR_PONG,
};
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

/// The largest buffer display-server may ask for (a 4K picture is 32 MiB).
const MAX_BUF: u64 = 64 << 20;
/// Graphics address space the driver hands out: above the firmware's mappings.
const GTT_BASE: u64 = 256 << 20;
/// The global GTT's reach: 2 MiB of 4-byte entries.
const GTT_END: u64 = (2 << 20) / 4 * 4096;
/// Buffers we keep a handle and mapping to (for the cache flushes) beyond which those not
/// shown by any resource are let go.
const KEEP_UNBOUND: u64 = 128 << 20;

/// The MMIO window.
struct Mmio {
    base: *mut u8,
}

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

/// A buffer made for display-server: our handle and mapping (for the flushes).
struct Buf {
    obj: MemObj,
    ptr: *mut u8,
    dev: u64,
    size: u64,
    /// Resources showing it.
    bound: u32,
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
}

#[derive(Default)]
struct Stats {
    presents: u64,
    flips_done: u64,
    flip_timeouts: u64,
    flip_us_max: u64,
    flip_us_sum: u64,
    flush_us_sum: u64,
    cursor_moves: u64,
    modesets: u64,
    hotplugs: u64,
    irqs: u64,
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
    bufs: Vec<Buf>,
    res: BTreeMap<u32, Res>,
    space: gtt::Space,
    /// Cursor: resource shown (0 none).
    cursor_res: u32,
    /// Which ports had a monitor at the last look (bit per port).
    plugged: u32,
    stats: Stats,
    last_report: u64,
}

/// The AUX channel of DDI port `port` (A in the CPU, B-D in the PCH).
fn aux_of(port: usize, lcpll: u32) -> Option<modeset::Aux> {
    probe::AUX_CHANNELS.iter().find(|(l, _)| (*l as u8 - b'A') as usize == port).map(|(_, ctl)| modeset::Aux {
        ctl: *ctl,
        div: if port == 0 { probe::aux_div_port_a(lcpll) } else { probe::AUX_DIV_PCH },
    })
}

/// The GMBUS pin pair of DDI port `port` (B 5, C 4, D 6).
fn gmbus_pin(port: usize) -> Option<u32> {
    match port {
        1 => Some(5),
        2 => Some(4),
        3 => Some(6),
        _ => None,
    }
}

/// Flushes the CPU caches' lines of `[p, p + len)` to memory.
fn flush(p: *const u8, len: usize) {
    let start = p as usize & !63;
    let end = p as usize + len;
    let mut a = start;
    while a < end {
        // SAFETY: inside one of our mappings (callers bound it)
        unsafe { core::arch::x86_64::_mm_clflush(a as *const u8) };
        a += 64;
    }
    // SAFETY: a fence, no memory access
    unsafe { core::arch::x86_64::_mm_mfence() };
}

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
    fn mode_list(e: &[u8], keep: Option<Mode>, kind: Kind, dpcd: &[u8; 16]) -> Vec<Mode> {
        // HDMI on Haswell's DDI up to 300 MHz; DisplayPort by the sink's link
        let mut ms: Vec<Mode> = edid::modes(e, 300_000).into_iter().filter(|m| kind == Kind::Hdmi || dp::choose(dpcd, m.clock, 24).is_some()).collect();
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

    fn find_buf(&self, dev: u64, len: u64) -> Option<usize> {
        self.bufs.iter().position(|b| dev >= b.dev && dev + len <= b.dev + b.size)
    }

    fn alloc_buf(&mut self, size: u64) -> Result<(u32, u64), i64> {
        if size == 0 || size > MAX_BUF {
            return Err(EINVAL);
        }
        self.trim_bufs();
        let (obj, dev) = MemObj::dma(size)?;
        let ptr = obj.map(0, size, hydra_rt::mem::PROT_RW)?;
        let h = obj.share(ENDPOINT_DISPLAY_DEV)?;
        self.bufs.push(Buf { obj, ptr, dev, size, bound: 0 });
        Ok((h, dev))
    }

    /// Lets go of the oldest buffers no resource shows once we hold too much (their memory
    /// goes when display-server closes them too).
    fn trim_bufs(&mut self) {
        let mut total: u64 = self.bufs.iter().map(|b| b.size).sum();
        let mut i = 0;
        while total > KEEP_UNBOUND && i < self.bufs.len() {
            if self.bufs[i].bound == 0 {
                let b = self.bufs.remove(i);
                total -= b.size;
                let _ = hydra_rt::mem::unmap(b.ptr, b.size);
                drop(b.obj);
            } else {
                i += 1;
            }
        }
    }

    fn create(&mut self, id: u32, w: u32, h: u32, dev: u64) -> Result<(), i64> {
        if id == 0 || w == 0 || h == 0 || w > 8192 || h > 8192 {
            return Err(EINVAL);
        }
        let _ = self.destroy(id);
        let stride = w * 4;
        let len = stride as u64 * h as u64;
        // A buffer we let go of (or never made) is shown without the cache flushes
        let bi = self.find_buf(dev, len);
        if bi.is_none() {
            println!("[intel-gpu] resource {} over memory {:#x} we hold no mapping of: shown without cache flushes", id, dev);
        }
        let first = dev & !0xFFF;
        let glen = (dev + len - first).div_ceil(4096) * 4096;
        // 256 KiB alignment: what the planes want of a linear surface
        let gaddr = self.space.alloc(glen, 256 << 10).ok_or(ENOSPC)?;
        for k in 0..glen / 4096 {
            let idx = (gaddr / 4096 + k) as u32;
            self.hw.mmio_w32(GTT_OFFSET + idx * 4, gtt::pte(first + k * 4096));
        }
        // The last entry read back: the writes reached the GTT
        let _ = self.hw.mmio_r32(GTT_OFFSET + ((gaddr + glen) / 4096 - 1) as u32 * 4);
        if let Some(bi) = bi {
            self.bufs[bi].bound += 1;
        }
        self.res.insert(id, Res { gaddr, glen, dev, width: w, height: h, stride });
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
        if let Some(bi) = self.find_buf(r.dev, r.stride as u64 * r.height as u64) {
            self.bufs[bi].bound = self.bufs[bi].bound.saturating_sub(1);
        }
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
        if x + w > r.width || y + h > r.height {
            return Err(EINVAL);
        }
        if (w, h) != (self.cur.mode.hdisplay as u32, self.cur.mode.vdisplay as u32) {
            self.set_size(w, h, &r)?;
        }
        // The damaged lines to memory (the display engine does not see the CPU's caches)
        let t0 = self.hw.now_us();
        if let Some(bi) = self.find_buf(r.dev, r.stride as u64 * r.height as u64) {
            let (x0, y0, x1, y1) = damage;
            let (y0, y1) = ((y + y0).min(r.height), (y + y1).min(r.height));
            let (x0, x1) = ((x + x0).min(r.width), (x + x1).min(r.width));
            if y1 > y0 && x1 > x0 {
                let off = r.dev - self.bufs[bi].dev;
                for row in y0..y1 {
                    let o = off + row as u64 * r.stride as u64 + x0 as u64 * 4;
                    // SAFETY: inside the buffer's mapping (rows bounded by the resource)
                    flush(unsafe { self.bufs[bi].ptr.add(o as usize) }, (x1 - x0) as usize * 4);
                }
            }
        }
        let t1 = self.hw.now_us();
        self.stats.flush_us_sum += t1 - t0;
        let (surf, linoff) = Self::surface_of(&r, x, y);
        self.flip_to(surf, linoff, r.stride);
        let ok = self.wait_flip(surf);
        let dt = self.hw.now_us() - t1;
        self.stats.flip_us_max = self.stats.flip_us_max.max(dt);
        self.stats.flip_us_sum += dt;
        if ok {
            self.stats.flips_done += 1;
            Ok(())
        } else {
            self.stats.flip_timeouts += 1;
            Err(ETIMEDOUT)
        }
    }

    /// The plane's surface (4 KiB aligned) and linear offset for resource `r` at (x, y).
    fn surface_of(r: &Res, x: u32, y: u32) -> (u32, u32) {
        let byte = (r.dev & 0xFFF) + y as u64 * r.stride as u64 + x as u64 * 4;
        (r.gaddr as u32, byte as u32)
    }

    fn flip_to(&mut self, surf: u32, linoff: u32, stride: u32) {
        let pipe = self.cur.pipe;
        let ctl = self.hw.mmio_r32(dspcntr(pipe));
        let want = (ctl & !(DSP_FORMAT_MASK | DSP_TILED)) | DSP_ENABLE | DSP_FORMAT_BGRX8888;
        if want != ctl {
            self.hw.mmio_w32(dspcntr(pipe), want);
        }
        if self.hw.mmio_r32(dspstride(pipe)) != stride {
            self.hw.mmio_w32(dspstride(pipe), stride);
        }
        self.hw.mmio_w32(dsplinoff(pipe), linoff);
        self.hw.mmio_w32(dsptileoff(pipe), 0);
        self.hw.mmio_w32(dspsurf(pipe), surf);
    }

    /// A mode set to the mode of size `w` x `h`, showing `r`.
    fn set_size(&mut self, w: u32, h: u32, r: &Res) -> Result<(), i64> {
        let Some(m) = self.modes.iter().find(|m| m.hdisplay as u32 == w && m.vdisplay as u32 == h).copied() else {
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
        if changed {
            if let Some(bi) = self.find_buf(r.dev, 64 * 64 * 4) {
                let off = (r.dev - self.bufs[bi].dev) as usize;
                for row in 0..64usize {
                    // SAFETY: the cursor's 64 rows inside the buffer
                    flush(unsafe { self.bufs[bi].ptr.add(off + row * r.stride as usize) }, 256);
                }
            }
        }
        self.cursor_res = id;
        modeset::cursor(&mut self.hw, pipe, r.gaddr as u32, x - hot.0 as i32, y - hot.1 as i32);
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
        println!("[intel-gpu] hot plug: monitors on ports {:03b} -> {:03b} (bits D C B)", before >> 1, now >> 1);
        let port = self.cur.port;
        if now & (1 << port) != 0 && before & (1 << port) == 0 {
            // Back on the same port
            if self.cur.kind == Kind::Dp {
                self.dpcd_for(port, Kind::Dp);
                let (m, s, st) = (self.cur.mode, self.cur.surface_now(&mut self.hw), self.cur.stride);
                let _ = self.modeset(m, s, st);
            }
            self.edid = self.read_edid(port, self.cur.kind);
            return;
        }
        if now & (1 << port) == 0 {
            if let Some(p) = (1..=3usize).find(|p| now & (1 << p) != 0 && before & (1 << p) == 0) {
                self.move_to(p);
            }
        }
    }

    /// The picture moves to the monitor on `port`.
    fn move_to(&mut self, port: usize) {
        let lcpll = self.lcpll();
        let mut c = [0u8; 16];
        let kind = match aux_of(port, lcpll) {
            Some(a) if probe::dpcd_read(&mut self.hw, a.ctl, a.div, 0, &mut c).is_ok() => Kind::Dp,
            _ => Kind::Hdmi,
        };
        self.dpcd = c;
        let e = self.read_edid(port, kind);
        let keep = self.cur.mode;
        let modes = Self::mode_list(&e, None, kind, &self.dpcd);
        let m = modes.iter().find(|m| m.hdisplay == keep.hdisplay && m.vdisplay == keep.vdisplay).or(modes.first()).copied().unwrap_or(keep);
        println!("[intel-gpu] monitor now on port {} ({:?}, EDID {} bytes): {}x{}", (b'A' + port as u8) as char, kind, e.len(), m.hdisplay, m.vdisplay);
        let (s, st) = (self.cur.surface_now(&mut self.hw), self.cur.stride);
        self.cur.port = port;
        self.cur.kind = kind;
        if self.modeset_once(m, port, kind, s, st).is_err() {
            println!("[intel-gpu] the mode set on the new port failed");
        }
        self.edid = e;
        self.modes = modes;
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
            "[intel-gpu] 60s: presents {}, flips {} (timeouts {}), flip wait avg {} us max {} us, flush avg {} us, cursor {}, mode sets {}, hot plugs {}, irqs {}, resources {}, buffers {}",
            s.presents, s.flips_done, s.flip_timeouts, s.flip_us_sum / n, s.flip_us_max, s.flush_us_sum / s.presents.max(1), s.cursor_moves, s.modesets, s.hotplugs, s.irqs, self.res.len(), self.bufs.len()
        );
        self.stats = Stats { modesets: self.stats.modesets, hotplugs: self.stats.hotplugs, ..Stats::default() };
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
    /// The surface the plane shows now.
    fn surface_now(&self, hw: &mut Mmio) -> u32 {
        hw.mmio_r32(dspsurf(self.pipe))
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
    let mut hw = Mmio { base };
    if !modeset::power_well_on(&mut hw) {
        println!("[intel-gpu] the display power well did not come on: leaving the firmware's picture");
        return;
    }
    let Some(fw) = modeset::read_state(&mut hw) else {
        println!("[intel-gpu] no pipeline running (the firmware showed nothing): leaving it to the firmware framebuffer");
        return;
    };
    let mut d = Drv {
        hw,
        irq: None,
        gen: sys::getpid() << 40 ^ sys::uptime_ticks() << 8,
        fw,
        cur: fw,
        aux: None,
        dpcd: [0; 16],
        edid: Vec::new(),
        modes: Vec::new(),
        bufs: Vec::new(),
        res: BTreeMap::new(),
        space: gtt::Space::new(GTT_BASE, GTT_END),
        cursor_res: 0,
        plugged: 0,
        stats: Stats::default(),
        last_report: 0,
    };
    d.dpcd_for(fw.port, fw.kind);
    let lcpll = d.lcpll();
    d.aux = if fw.kind == Kind::Dp { aux_of(fw.port, lcpll) } else { None };
    d.edid = d.read_edid(fw.port, fw.kind);
    d.modes = Drv::mode_list(&d.edid, Some(fw.mode), fw.kind, &d.dpcd);
    if d.modes.is_empty() {
        println!("[intel-gpu] no usable mode (firmware clock unknown, no EDID): leaving the firmware's picture");
        return;
    }
    if let Some(line) = arg(args, "irq").and_then(num) {
        match sys::irq_register(line as u8) {
            Ok(()) => d.irq = Some(line as u8),
            Err(e) => println!("[intel-gpu] cannot take interrupt line {}: error {}; polling", line, e),
        }
    }
    d.enable_irqs();
    d.plugged = d.plugged_now();
    let m0 = d.modes[0];
    println!(
        "[intel-gpu] taking over: port {} ({:?}), transcoder {}, pipe {}, {}x{} ({} kHz, firmware's), surface {:#x} stride {}; EDID {} bytes ({}), {} modes; monitors on ports {:03b} (D C B); {}",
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
    let endpoint = ENDPOINT_GPU_DEV;
    if let Err(e) = sys::svc_register(endpoint) {
        println!("[intel-gpu] cannot register on endpoint {:#x}: error {}", endpoint, e);
        return;
    }
    loop {
        let (id, req) = match sys::svc_recv_notify(endpoint, 50) {
            Ok(r) => r,
            Err(_) => continue,
        };
        if id == 0 {
            // A timeout or a notification: hot plug, interrupts, the minute's report
            if let Some(line) = d.irq {
                if sys::irq_ack(line).unwrap_or(0) > 0 {
                    d.ack_irqs();
                }
            }
            d.hotplug();
            d.report();
            continue;
        }
        let rep = if req.label == MSG_SUPERVISOR_PING as u64 {
            Message::new(MSG_SUPERVISOR_PONG as u64, [req.args[0], 1, 0, 0])
        } else {
            let r = handle(&mut d, &req);
            d.hotplug();
            d.report();
            r
        };
        let _ = sys::svc_reply(endpoint, id, &rep);
    }
}

fn handle(d: &mut Drv, msg: &Message) -> Message {
    let a = msg.args;
    let gen = d.gen;
    let r: Result<[u64; 2], i64> = match msg.label as u32 {
        MSG_GPU_INFO => {
            let flags = (!d.edid.is_empty()) as u64 * GPU_F_EDID | (d.modes.len().min(255) as u64) << 8;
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
        MSG_GPU_RES_CREATE => d.create(a[0] as u32, (a[1] >> 32) as u32, a[1] as u32, a[3]).map(|()| [0, 0]),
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
        _ => Err(EINVAL),
    };
    match r {
        Ok([x, y]) => reply([0, x, y, if msg.label as u32 == MSG_GPU_RESET { d.gen } else { gen }]),
        Err(e) => reply([e as u64, 0, 0, d.gen]),
    }
}
