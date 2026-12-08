//! # The render engine (wave 14, Group R): Haswell's render ring for user batches
//!
//! What runs here, in the driver (not in the kernel): forcewake, the render ring (RCS) and
//! its status page, per-file address spaces (full PPGTT: a page directory of 512 entries
//! kept in the global GTT, page tables in DMA memory, unused entries on a scratch page),
//! hardware contexts (`MI_SET_CONTEXT` images), sequence numbers written after each batch
//! with a user interrupt, hang detection ([`render::Hang`]) and engine reset (GDRST),
//! and the batch checker ([`render::check_batch`]) in front of every user batch, whose
//! checked copy the ring starts with privileges from the global GTT (Linux's way on
//! Haswell, which drops register loads in batches without privileges): a batch reaches only
//! the pages of its own address space and no privileged register or global-GTT address.
//! See `docs/intel-render-design.md`.
//!
//! Generic over [`Plat`] (registers, DMA memory, time) so that `tests/host-w14-r` runs the
//! same code against a model GPU that executes the ring.

use alloc::collections::{BTreeMap, VecDeque};
use alloc::string::String;
use alloc::vec::Vec;

use crate::gtt::Space;
use crate::render::{self, *};

/// The platform under the engine: MMIO registers (the global GTT's entries at
/// [`GTT_REGS`]), contiguous DMA memory by its device address, time, interrupts.
pub trait Plat {
    fn r32(&mut self, off: u32) -> u32;
    fn w32(&mut self, off: u32, v: u32);
    fn now_us(&mut self) -> u64;
    /// Waits up to `ms` for the device's interrupt (or simply sleeps).
    fn wait_irq(&mut self, ms: u64);
    /// `bytes` of new zeroed, physically contiguous memory: its device address.
    fn dma(&mut self, bytes: u64) -> Option<u64>;
    fn dma_free(&mut self, dev: u64);
    fn mem_r32(&mut self, dev: u64) -> u32;
    fn mem_w32(&mut self, dev: u64, v: u32);
}

/// Where the global GTT's entries are in the MMIO window.
pub const GTT_REGS: u32 = 2 << 20;
/// The ring: 32 KiB.
pub const RING_BYTES: u32 = 32 << 10;
/// A context image: Haswell's render context is 17 pages; some room.
pub const CTX_BYTES: u64 = 20 * 4096;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Err {
    /// Forcewake, a ring that did not start, a reset that did not finish.
    Hardware(&'static str),
    NoMemory,
    NoSpace,
    NotFound,
    /// The context was hung and is banned (Mesa makes a new one).
    Banned,
    Refused(Refused),
    Timeout,
    Invalid,
}

/// An address space (one per DRM file).
struct Vm {
    /// The page directory's first global-GTT entry.
    pd_first: u32,
    /// Its graphics address (the range its entries occupy; given back when freed).
    pd_g: u64,
    pts: Vec<Option<u64>>,
    /// Mapped ranges: start -> (device address, bytes).
    maps: BTreeMap<u64, (u64, u64)>,
    /// wave14 GR: a directory entry changed since the engine loaded the directory (a new page
    /// table): Haswell keeps the entries it read at PP_DIR_BASE's load, so the next batch in
    /// this space loads it again (Linux's pd_dirty_rings). Without that, NUC run C: writes
    /// through a new table went to the scratch page (the big test's zero rows).
    pd_dirty: bool,
}

struct Ctx {
    vm: u32,
    image_dev: u64,
    image_g: u32,
    fresh: bool,
    banned: bool,
    /// Hangs this context caused, and resets it saw while it had work queued.
    guilty: u32,
    innocent: u32,
}

#[derive(Debug, Default, Clone)]
pub struct Stats {
    pub batches: u64,
    pub refused: u64,
    pub switches: u64,
    /// wave14 GR: page-directory loads for new page tables (same context).
    pub pd_reloads: u64,
    pub resets: u64,
    pub waits: u64,
    pub wait_us: u64,
}

pub struct Engine {
    space: Space,
    hws_dev: u64,
    hws_g: u32,
    ring_dev: u64,
    ring_g: u32,
    tail: u32,
    scratch_dev: u64,
    scratch_pt: u64,
    /// The engine's own context image (to leave a context that is being freed).
    park_ctx: Option<(u64, u64)>,
    /// The last sequence number emitted.
    seqno: u32,
    /// Unfinished batches: (sequence number, context).
    queue: VecDeque<(u32, u32)>,
    cur_ctx: u32,
    cur_vm: u32,
    /// wave14 GR (review): hang resets that did not finish, in a row.
    reset_failures: u32,
    vms: BTreeMap<u32, Vm>,
    ctxs: BTreeMap<u32, Ctx>,
    next_id: u32,
    pub hang: Hang,
    pub stats: Stats,
    /// What the last reset found (for the log).
    pub last_hang: Option<String>,
    /// wave14 GR: bit-6 swizzling as found (TILECTL, ARB_MODE, DISP_ARB_CTL), now off.
    pub swizzle_was: (u32, u32, u32),
}

// wave14 GR: bit-6 swizzling (Linux's i915_gem_init_swizzling sets these on dual-channel memory)
const TILECTL: u32 = 0x10_1000;
const TILECTL_SWZCTL: u32 = 1 << 0;
const ARB_MODE: u32 = 0x4030;
const ARB_MODE_SWIZZLE_IVB: u32 = 1 << 5;
const DISP_ARB_CTL: u32 = 0x4_5000;
const DISP_TILE_SURFACE_SWIZZLING: u32 = 1 << 13;

fn reg(r: u32) -> u32 {
    RCS_BASE + r
}

impl Engine {
    /// Brings the render engine up: forcewake, PPGTT mode, the status page and the ring,
    /// the user interrupt. `space`: global-GTT addresses the engine may use (its own range).
    pub fn new<P: Plat>(p: &mut P, space: Space) -> Result<Engine, Err> {
        let mut e = Engine {
            space,
            hws_dev: 0,
            hws_g: 0,
            ring_dev: 0,
            ring_g: 0,
            tail: 0,
            scratch_dev: 0,
            scratch_pt: 0,
            park_ctx: None,
            seqno: 0,
            queue: VecDeque::new(),
            cur_ctx: 0,
            cur_vm: 0,
            reset_failures: 0,
            vms: BTreeMap::new(),
            ctxs: BTreeMap::new(),
            next_id: 1,
            hang: Hang::default(),
            stats: Stats::default(),
            last_hang: None,
            swizzle_was: (0, 0, 0),
        };
        forcewake(p)?;
        // A clean engine: a predecessor of ours (a restarted driver) may have left the ring
        // running; the kernel stopped it when that instance went (`igfx::render_stop`)
        p.w32(reg(RING_MI_MODE), masked_on(MI_MODE_STOP_RING));
        p.w32(GDRST, GRDOM_RENDER);
        let t0 = p.now_us();
        while p.r32(GDRST) & GRDOM_RENDER != 0 {
            if p.now_us() - t0 > 500_000 {
                return Err(Err::Hardware("render reset did not finish"));
            }
            p.wait_irq(1);
        }
        e.hws_dev = p.dma(4096).ok_or(Err::NoMemory)?;
        e.hws_g = e.ggtt_map(p, e.hws_dev, 4096)?;
        e.ring_dev = p.dma(RING_BYTES as u64).ok_or(Err::NoMemory)?;
        e.ring_g = e.ggtt_map(p, e.ring_dev, RING_BYTES as u64)?;
        // The scratch page and a page table of nothing but scratch entries: what every
        // unmapped address of every address space points to
        e.scratch_dev = p.dma(4096).ok_or(Err::NoMemory)?;
        e.scratch_pt = p.dma(4096).ok_or(Err::NoMemory)?;
        let s = pte(e.scratch_dev, true);
        for i in 0..PT_ENTRIES as u64 {
            p.mem_w32(e.scratch_pt + i * 4, s);
        }
        e.start(p)?;
        Ok(e)
    }

    /// The engine's registers and ring from scratch (at start and after a reset).
    fn start<P: Plat>(&mut self, p: &mut P) -> Result<(), Err> {
        // PPGTT: page-table reads cached, write-back in the LLC (Haswell)
        let eco = p.r32(GAC_ECO_BITS);
        p.w32(GAC_ECO_BITS, eco | 3 << 8);
        let chk = p.r32(GAM_ECOCHK);
        p.w32(GAM_ECOCHK, (chk & !(3 << 3)) | 3 << 3);
        p.w32(INSTPM, masked_on(INSTPM_FORCE_ORDERING));
        // wave14 GR: no bit-6 swizzling anywhere (GET_TILING tells Mesa so; crocus then
        // (de)tiles on the CPU without it): the render engine (TILECTL, ARB_MODE) and the display
        // engine (DISP_ARB_CTL) agree with that whatever the firmware set
        let (tc, am, da) = (p.r32(TILECTL), p.r32(ARB_MODE), p.r32(DISP_ARB_CTL));
        self.swizzle_was = (tc, am, da);
        p.w32(TILECTL, tc & !TILECTL_SWZCTL);
        p.w32(ARB_MODE, masked_off(ARB_MODE_SWIZZLE_IVB));
        p.w32(DISP_ARB_CTL, da & !DISP_TILE_SURFACE_SWIZZLING);
        p.w32(reg(RING_GFX_MODE), masked_on(GFX_PPGTT_ENABLE | GFX_REPLAY_MODE) | masked_off(GFX_TLB_INVALIDATE_EXPLICIT));
        // The ring: stopped, emptied, the status page, started
        p.w32(reg(RING_MI_MODE), masked_on(MI_MODE_STOP_RING));
        let t0 = p.now_us();
        while p.r32(reg(RING_MI_MODE)) & MI_MODE_IDLE == 0 && p.now_us() - t0 < 100_000 {
            p.wait_irq(1);
        }
        p.w32(reg(RING_CTL), 0);
        p.w32(reg(RING_HEAD), 0);
        p.w32(reg(RING_TAIL), 0);
        p.w32(RCS_HWS_PGA, self.hws_g);
        let _ = p.r32(RCS_HWS_PGA);
        p.w32(reg(RING_START), self.ring_g);
        p.w32(reg(RING_CTL), (RING_BYTES - 4096) | 1);
        let t0 = p.now_us();
        loop {
            let ok = p.r32(reg(RING_CTL)) & 1 != 0 && p.r32(reg(RING_START)) == self.ring_g && p.r32(reg(RING_HEAD)) & 0x1F_FFFC == 0;
            if ok {
                break;
            }
            if p.now_us() - t0 > 200_000 {
                return Err(Err::Hardware("the render ring did not start"));
            }
            p.wait_irq(1);
        }
        p.w32(reg(RING_MI_MODE), masked_off(MI_MODE_STOP_RING));
        self.tail = 0;
        // The user interrupt
        p.w32(reg(RING_IMR), !GT_RENDER_USER);
        let ier = p.r32(GTIER);
        p.w32(GTIER, ier | GT_RENDER_USER);
        let imr = p.r32(GTIMR);
        p.w32(GTIMR, imr & !GT_RENDER_USER);
        p.w32(GTIIR, GT_RENDER_USER);
        // The status page's sequence number: what the ring finished last
        p.mem_w32(self.hws_dev + HWS_SEQNO as u64, self.seqno);
        self.cur_ctx = 0;
        self.cur_vm = 0;
        Ok(())
    }

    /// `bytes` at `dev` into the global GTT (cached): the graphics address.
    fn ggtt_map<P: Plat>(&mut self, p: &mut P, dev: u64, bytes: u64) -> Result<u32, Err> {
        let g = self.space.alloc(bytes, 4096).ok_or(Err::NoSpace)?;
        for k in 0..bytes.div_ceil(4096) {
            p.w32(GTT_REGS + ((g / 4096 + k) as u32) * 4, pte(dev + k * 4096, true));
        }
        let _ = p.r32(GTT_REGS + ((g / 4096) as u32) * 4);
        ggtt_invalidate(p);
        Ok(g as u32)
    }

    fn ggtt_unmap<P: Plat>(&mut self, p: &mut P, g: u64, bytes: u64) {
        for k in 0..bytes.div_ceil(4096) {
            p.w32(GTT_REGS + ((g / 4096 + k) as u32) * 4, 0);
        }
        // (before the memory goes back: no stale translation to it stays in the TLB)
        let _ = p.r32(GTT_REGS + ((g / 4096) as u32) * 4);
        ggtt_invalidate(p);
        self.space.free(g, bytes.div_ceil(4096) * 4096);
    }

    /// The sequence number the ring finished last.
    pub fn completed<P: Plat>(&self, p: &mut P) -> u32 {
        p.mem_r32(self.hws_dev + HWS_SEQNO as u64)
    }

    /// The status page (shared read-only with display-server: BUSY and WAIT read it).
    pub fn hws_dev(&self) -> u64 {
        self.hws_dev
    }

    pub fn last_seqno(&self) -> u32 {
        self.seqno
    }

    // ---------------------------------------------------------- address spaces

    /// A new address space: its id.
    pub fn vm_new<P: Plat>(&mut self, p: &mut P) -> Result<u32, Err> {
        // 512 directory entries in the global GTT, at a 64-byte boundary of the table
        let g = self.space.alloc(PD_ENTRIES as u64 * 4096, 16 * 4096).ok_or(Err::NoSpace)?;
        let first = (g / 4096) as u32;
        let e = pde(self.scratch_pt);
        for i in 0..PD_ENTRIES {
            p.w32(GTT_REGS + (first + i) * 4, e);
        }
        let _ = p.r32(GTT_REGS + first * 4);
        let id = self.next_id;
        self.next_id += 1;
        self.vms.insert(id, Vm { pd_first: first, pd_g: g, pts: alloc::vec![None; PD_ENTRIES as usize], maps: BTreeMap::new(), pd_dirty: true });
        Ok(id)
    }

    /// Frees address space `vm` (its contexts must be gone; nothing of it may be running).
    pub fn vm_free<P: Plat>(&mut self, p: &mut P, vm: u32) -> Result<(), Err> {
        if self.ctxs.values().any(|c| c.vm == vm) {
            return Err(Err::Invalid);
        }
        if !self.vms.contains_key(&vm) {
            return Err(Err::NotFound);
        }
        // wave14 GR (review): the page tables go only when nothing runs
        self.quiesce(p)?;
        let v = self.vms.remove(&vm).ok_or(Err::NotFound)?;
        for i in 0..PD_ENTRIES {
            p.w32(GTT_REGS + (v.pd_first + i) * 4, 0);
        }
        self.space.free(v.pd_g, PD_ENTRIES as u64 * 4096);
        for pt in v.pts.into_iter().flatten() {
            p.dma_free(pt);
        }
        if self.cur_vm == vm {
            self.cur_vm = 0;
        }
        Ok(())
    }

    /// Maps `bytes` of contiguous memory at device address `dev` at `va` in `vm`.
    pub fn map<P: Plat>(&mut self, p: &mut P, vm: u32, va: u64, dev: u64, bytes: u64, cached: bool) -> Result<(), Err> {
        let sp = pte(self.scratch_dev, true);
        let v = self.vms.get_mut(&vm).ok_or(Err::NotFound)?;
        let pages = bytes.div_ceil(4096);
        if va % 4096 != 0 || dev % 4096 != 0 || pages == 0 || va + pages * 4096 > VM_SIZE {
            return Err(Err::Invalid);
        }
        // No overlap with another mapping
        if let Some((&s, &(_, l))) = v.maps.range(..va + pages * 4096).next_back() {
            if s + l.div_ceil(4096) * 4096 > va {
                return Err(Err::Invalid);
            }
        }
        // wave14 GR (review): every page table first, so a failure leaves no entry written
        // (entries without a mapping would outlive the memory they point to)
        let first_pd = (va >> 22) as usize;
        let last_pd = ((va + pages * 4096 - 1) >> 22) as usize;
        let mut fresh: Vec<(usize, u64)> = Vec::new();
        for pd in first_pd..=last_pd {
            if v.pts[pd].is_none() {
                match p.dma(4096) {
                    Some(pt) => fresh.push((pd, pt)),
                    None => {
                        for (_, pt) in fresh {
                            p.dma_free(pt);
                        }
                        return Err(Err::NoMemory);
                    }
                }
            }
        }
        for (pd, pt) in fresh {
            for i in 0..PT_ENTRIES as u64 {
                p.mem_w32(pt + i * 4, sp);
            }
            v.pts[pd] = Some(pt);
            p.w32(GTT_REGS + (v.pd_first + pd as u32) * 4, pde(pt));
            v.pd_dirty = true;
        }
        for k in 0..pages {
            let a = va + k * 4096;
            let pt = v.pts[(a >> 22) as usize].ok_or(Err::NoMemory)?;
            p.mem_w32(pt + ((a >> 12) & 0x3FF) * 4, pte(dev + k * 4096, cached));
        }
        let _ = p.r32(GTT_REGS + v.pd_first * 4);
        v.maps.insert(va, (dev, bytes));
        Ok(())
    }

    /// Unmaps the mapping at `va` in `vm` (its pages point at the scratch page again). The
    /// caller made sure no unfinished batch uses it (its owner frees the memory after this).
    pub fn unmap<P: Plat>(&mut self, p: &mut P, vm: u32, va: u64) -> Result<(), Err> {
        let scratch = pte(self.scratch_dev, true);
        let v = self.vms.get_mut(&vm).ok_or(Err::NotFound)?;
        let (_, bytes) = v.maps.remove(&va).ok_or(Err::NotFound)?;
        for k in 0..bytes.div_ceil(4096) {
            let a = va + k * 4096;
            if let Some(pt) = v.pts[(a >> 22) as usize] {
                p.mem_w32(pt + ((a >> 12) & 0x3FF) * 4, scratch);
            }
        }
        Ok(())
    }

    /// Where `va` of `vm` leads (device address), `None`: the scratch page.
    pub fn translate<P: Plat>(&self, p: &mut P, vm: u32, va: u64) -> Option<u64> {
        let v = self.vms.get(&vm)?;
        let pt = v.pts.get((va >> 22) as usize).copied().flatten()?;
        let a = pte_addr(p.mem_r32(pt + ((va >> 12) & 0x3FF) * 4))?;
        (a != self.scratch_dev).then_some(a + (va & 0xFFF))
    }

    // ---------------------------------------------------------- contexts

    /// A new hardware context in address space `vm`.
    pub fn ctx_new<P: Plat>(&mut self, p: &mut P, vm: u32) -> Result<u32, Err> {
        if !self.vms.contains_key(&vm) {
            return Err(Err::NotFound);
        }
        let dev = p.dma(CTX_BYTES).ok_or(Err::NoMemory)?;
        let g = match self.ggtt_map(p, dev, CTX_BYTES) {
            Ok(g) => g,
            Err(e) => {
                p.dma_free(dev);
                return Err(e);
            }
        };
        let id = self.next_id;
        self.next_id += 1;
        self.ctxs.insert(id, Ctx { vm, image_dev: dev, image_g: g, fresh: true, banned: false, guilty: 0, innocent: 0 });
        Ok(id)
    }

    pub fn ctx_free<P: Plat>(&mut self, p: &mut P, ctx: u32) -> Result<(), Err> {
        if !self.ctxs.contains_key(&ctx) {
            return Err(Err::NotFound);
        }
        // The hardware saves the current context into its image at the next switch: the
        // ring must have left it (and finished its work) before the image goes
        // wave14 GR (review): never while a batch may still run
        self.quiesce(p)?;
        if self.cur_ctx == ctx {
            self.cur_ctx = 0;
            // (the next switch inhibits nothing but saves into a freed image: switch away now)
            self.park(p);
        }
        let c = self.ctxs.remove(&ctx).ok_or(Err::NotFound)?;
        self.ggtt_unmap(p, c.image_g as u64, CTX_BYTES);
        p.dma_free(c.image_dev);
        Ok(())
    }

    /// (hangs caused, resets seen) of context `ctx`.
    pub fn ctx_resets(&self, ctx: u32) -> Option<(u32, u32)> {
        self.ctxs.get(&ctx).map(|c| (c.guilty, c.innocent))
    }

    pub fn ctx_vm(&self, ctx: u32) -> Option<u32> {
        self.ctxs.get(&ctx).map(|c| c.vm)
    }

    /// Leaves the current context for the engine's own (a parking image): after a context
    /// is freed, the next MI_SET_CONTEXT must not save into its memory.
    fn park<P: Plat>(&mut self, p: &mut P) {
        if self.park_ctx.is_none() {
            if let Some(dev) = p.dma(CTX_BYTES) {
                match self.ggtt_map(p, dev, CTX_BYTES) {
                    Ok(g) => self.park_ctx = Some((dev, g as u64)),
                    Err(_) => p.dma_free(dev),
                }
            }
        }
        if let Some((_, g)) = self.park_ctx {
            let mut cmds: Vec<u32> = Vec::new();
            cmds.extend_from_slice(&set_context(g as u32, true));
            self.seqno = self.seqno.wrapping_add(1);
            cmds.extend_from_slice(&finish(self.hws_g, self.seqno));
            if self.emit(p, &cmds).is_ok() {
                self.queue.push_back((self.seqno, 0));
                self.idle(p, 2000);
            }
        }
    }

    // ---------------------------------------------------------- submission

    fn ring_free<P: Plat>(&self, p: &mut P) -> u32 {
        let head = p.r32(reg(RING_HEAD)) & 0x1F_FFFC;
        (head.wrapping_sub(self.tail).wrapping_sub(8)) & (RING_BYTES - 1)
    }

    /// Writes `cmds` into the ring (padded to a quadword; never across the ring's end) and
    /// moves the tail.
    fn emit<P: Plat>(&mut self, p: &mut P, cmds: &[u32]) -> Result<(), Err> {
        let mut n = cmds.len() as u32 * 4;
        if n % 8 != 0 {
            n += 4;
        }
        let to_end = RING_BYTES - self.tail;
        let need = if n > to_end { n + to_end } else { n };
        let t0 = p.now_us();
        while self.ring_free(p) < need {
            if p.now_us() - t0 > 1_000_000 {
                return Err(Err::Timeout);
            }
            p.wait_irq(1);
        }
        if n > to_end {
            for _ in 0..to_end / 4 {
                p.mem_w32(self.ring_dev + self.tail as u64, MI_NOOP);
                self.tail += 4;
            }
            self.tail = 0;
        }
        for &c in cmds {
            p.mem_w32(self.ring_dev + self.tail as u64, c);
            self.tail += 4;
        }
        if cmds.len() % 2 != 0 {
            p.mem_w32(self.ring_dev + self.tail as u64, MI_NOOP);
            self.tail += 4;
        }
        self.tail &= RING_BYTES - 1;
        p.w32(reg(RING_TAIL), self.tail);
        Ok(())
    }

    /// Runs the batch at `va` (in `ctx`'s address space) without privileges. User batches
    /// come from [`Engine::shadow_batch`] (checked, copied into the driver's own buffer).
    /// The sequence number that marks its end.
    pub fn submit<P: Plat>(&mut self, p: &mut P, ctx: u32, va: u32) -> Result<u32, Err> {
        self.submit_start(p, ctx, start_batch(va))
    }

    /// A batch of the driver's own at global-GTT address `g`, started **with privileges**
    /// from the global GTT (as Linux runs checked batches on Haswell); its commands without
    /// the global-GTT bit still use `ctx`'s PPGTT. Only for the self tests (`regs-secure`):
    /// whether that way would let register commands run.
    pub fn submit_secure_ggtt<P: Plat>(&mut self, p: &mut P, ctx: u32, g: u32) -> Result<u32, Err> {
        self.submit_start(p, ctx, [MI_BB_START, g])
    }

    fn submit_start<P: Plat>(&mut self, p: &mut P, ctx: u32, start: [u32; 2]) -> Result<u32, Err> {
        let c = self.ctxs.get(&ctx).ok_or(Err::NotFound)?;
        if c.banned {
            return Err(Err::Banned);
        }
        let (vm, image, fresh) = (c.vm, c.image_g, c.fresh);
        let v = self.vms.get(&vm).ok_or(Err::NotFound)?;
        let (pd, dirty) = (v.pd_first, v.pd_dirty);
        if dirty {
            // (its new entries are in the global GTT: out of the TLBs before the load)
            ggtt_invalidate(p);
        }
        let mut cmds: Vec<u32> = Vec::with_capacity(48);
        if self.cur_ctx != ctx {
            // Page directory first, then the context (Gen 7: PP_DIR_BASE is not in the image)
            cmds.extend_from_slice(&load_pd(self.hws_g, pd_base(pd)));
            cmds.extend_from_slice(&set_context(image, fresh));
            self.stats.switches += 1;
        } else if dirty {
            // wave14 GR: same context, new page tables: the directory again
            cmds.extend_from_slice(&load_pd(self.hws_g, pd_base(pd)));
            self.stats.pd_reloads += 1;
        }
        if let Some(v) = self.vms.get_mut(&vm) {
            v.pd_dirty = false;
        }
        cmds.extend_from_slice(&invalidate(self.hws_g));
        cmds.extend_from_slice(&start);
        let seqno = self.seqno.wrapping_add(1);
        cmds.extend_from_slice(&finish(self.hws_g, seqno));
        self.emit(p, &cmds)?;
        self.seqno = seqno;
        self.cur_ctx = ctx;
        self.cur_vm = vm;
        if let Some(c) = self.ctxs.get_mut(&ctx) {
            c.fresh = false;
        }
        self.queue.push_back((seqno, ctx));
        self.stats.batches += 1;
        Ok(seqno)
    }

    /// Whether `seqno` is finished (and the finished ones retired).
    pub fn done<P: Plat>(&mut self, p: &mut P, seqno: u32) -> bool {
        let c = self.completed(p);
        while let Some(&(s, _)) = self.queue.front() {
            if seqno_passed(c, s) {
                self.queue.pop_front();
            } else {
                break;
            }
        }
        seqno_passed(c, seqno)
    }

    /// Waits up to `ms` for `seqno`, watching for hangs (a hang resets the engine and ends
    /// the wait: the batch is over, with an error for its context).
    pub fn wait<P: Plat>(&mut self, p: &mut P, seqno: u32, ms: u64) -> Result<(), Err> {
        let t0 = p.now_us();
        self.stats.waits += 1;
        loop {
            if self.done(p, seqno) {
                self.stats.wait_us += p.now_us() - t0;
                return Ok(());
            }
            if self.check_hang(p) {
                // wave14 GR (review): a reset that keeps failing ends the wait (the driver
                // must go on answering)
                if self.reset_failures >= 3 {
                    return Err(Err::Hardware("render resets fail"));
                }
                continue;
            }
            if p.now_us() - t0 >= ms * 1000 {
                return Err(Err::Timeout);
            }
            p.wait_irq(1);
        }
    }

    /// wave14 GR (review): nothing runs any more, before memory the engine may reach is
    /// freed: everything queued finished within 2 s, or the engine was reset (the hang
    /// detector may need up to 6 s for a batch that keeps moving). An error (the reset did
    /// not finish): the caller keeps the memory.
    pub fn quiesce<P: Plat>(&mut self, p: &mut P) -> Result<(), Err> {
        let s = self.seqno;
        if self.wait(p, s, 2000).is_ok() {
            return Ok(());
        }
        self.reset(p)
    }

    /// Waits until nothing is queued (at most `ms`).
    pub fn idle<P: Plat>(&mut self, p: &mut P, ms: u64) {
        let s = self.seqno;
        let _ = self.wait(p, s, ms);
    }

    /// The hang detector's look (from waits and the driver's idle loop): whether it found
    /// a hang (and reset the engine).
    pub fn check_hang<P: Plat>(&mut self, p: &mut P) -> bool {
        let pending = !self.done(p, self.seqno);
        let now = p.now_us();
        let (c, acthd) = (self.completed(p), p.r32(reg(RING_ACTHD)));
        if !self.hang.tick(now, pending, c, acthd) {
            return false;
        }
        if self.reset(p).is_ok() {
            self.reset_failures = 0;
        } else {
            self.reset_failures += 1;
        }
        true
    }

    /// Resets the render engine after a hang: the context whose batch ran is banned (Mesa
    /// sees -EIO and makes a new one), every unfinished batch counts as finished, the ring
    /// starts again. Contexts that were only waiting keep their saved images.
    pub fn reset<P: Plat>(&mut self, p: &mut P) -> Result<(), Err> {
        let done = self.completed(p);
        let what = alloc::format!(
            "ACTHD {:#x} IPEHR {:#x} INSTDONE {:#x} EIR {:#x} ERROR {:#x} FAULT {:#x} head {:#x} tail {:#x} seqno {} of {}",
            p.r32(reg(RING_ACTHD)),
            p.r32(reg(RING_IPEHR)),
            p.r32(reg(RING_INSTDONE)),
            p.r32(reg(RING_EIR)),
            p.r32(ERROR_GEN6),
            p.r32(RCS_FAULT),
            p.r32(reg(RING_HEAD)),
            self.tail,
            done,
            self.seqno
        );
        let guilty = self.queue.iter().find(|(s, _)| !seqno_passed(done, *s)).map(|&(_, c)| c).unwrap_or(0);
        for &(s, c) in self.queue.iter() {
            if !seqno_passed(done, s) && c != guilty {
                if let Some(x) = self.ctxs.get_mut(&c) {
                    x.innocent += 1;
                }
            }
        }
        if let Some(c) = self.ctxs.get_mut(&guilty) {
            c.guilty += 1;
            c.banned = true;
        }
        self.queue.clear();
        p.w32(reg(RING_MI_MODE), masked_on(MI_MODE_STOP_RING));
        p.w32(GDRST, GRDOM_RENDER);
        let t0 = p.now_us();
        while p.r32(GDRST) & GRDOM_RENDER != 0 {
            if p.now_us() - t0 > 500_000 {
                self.last_hang = Some(alloc::format!("{}; the reset did not finish", what));
                return Err(Err::Hardware("render reset did not finish"));
            }
            p.wait_irq(1);
        }
        self.stats.resets += 1;
        self.hang.clear();
        let _ = forcewake(p);
        let r = self.start(p);
        self.last_hang = Some(alloc::format!("{}; guilty context {}; reset in {} us", what, guilty, p.now_us() - t0));
        r
    }

    /// The self test's canary: one page of ours in the global GTT (its graphics address).
    pub fn test_ggtt_map<P: Plat>(&mut self, p: &mut P, dev: u64) -> Result<u64, Err> {
        self.ggtt_map(p, dev, 4096).map(|g| g as u64)
    }

    pub fn test_ggtt_unmap<P: Plat>(&mut self, p: &mut P, g: u64) {
        self.ggtt_unmap(p, g, 4096);
    }

    /// Whether the ring runs (the kernel stops it when display-server goes: `igfx::render_stop`).
    pub fn running<P: Plat>(&self, p: &mut P) -> bool {
        p.r32(reg(RING_CTL)) & 1 != 0
    }

    /// Forgets every address space and context (a new display-server: the buffers the old
    /// one's programs used are gone) and starts the engine afresh.
    pub fn forget_all<P: Plat>(&mut self, p: &mut P) -> Result<(), Err> {
        self.queue.clear();
        let ctxs: Vec<u32> = self.ctxs.keys().copied().collect();
        for id in ctxs {
            if let Some(c) = self.ctxs.remove(&id) {
                self.ggtt_unmap(p, c.image_g as u64, CTX_BYTES);
                p.dma_free(c.image_dev);
            }
        }
        let vms: Vec<u32> = self.vms.keys().copied().collect();
        for id in vms {
            if let Some(v) = self.vms.remove(&id) {
                for i in 0..PD_ENTRIES {
                    p.w32(GTT_REGS + (v.pd_first + i) * 4, 0);
                }
                self.space.free(v.pd_g, PD_ENTRIES as u64 * 4096);
                for pt in v.pts.into_iter().flatten() {
                    p.dma_free(pt);
                }
            }
        }
        p.w32(reg(RING_MI_MODE), masked_on(MI_MODE_STOP_RING));
        p.w32(GDRST, GRDOM_RENDER);
        let t0 = p.now_us();
        while p.r32(GDRST) & GRDOM_RENDER != 0 && p.now_us() - t0 < 500_000 {
            p.wait_irq(1);
        }
        self.hang.clear();
        let _ = forcewake(p);
        self.start(p)
    }

    // ---------------------------------------------------------- user batches

    /// Checks `dwords` and copies them into a fresh shadow buffer of the driver's, mapped
    /// only in the global GTT: what [`Engine::submit_checked`] then runs. The program can
    /// write it neither from the CPU nor from the GPU (its batches reach the global GTT only
    /// through the bits the checker refuses). Answers (memory, global-GTT address, bytes);
    /// [`Engine::shadow_free`] once the batch is done.
    pub fn shadow_batch<P: Plat>(&mut self, p: &mut P, dwords: &[u32]) -> Result<(u64, u32, u64), Err> {
        if let Err(r) = render::check_batch(dwords) {
            self.stats.refused += 1;
            return Err(Err::Refused(r));
        }
        let bytes = (dwords.len() as u64 * 4).div_ceil(4096) * 4096;
        let dev = p.dma(bytes).ok_or(Err::NoMemory)?;
        for (i, d) in dwords.iter().enumerate() {
            p.mem_w32(dev + i as u64 * 4, *d);
        }
        match self.ggtt_map(p, dev, bytes) {
            Ok(g) => Ok((dev, g, bytes)),
            Err(e) => {
                p.dma_free(dev);
                Err(e)
            }
        }
    }

    /// Frees a shadow of [`Engine::shadow_batch`] (its batch finished).
    pub fn shadow_free<P: Plat>(&mut self, p: &mut P, dev: u64, g: u32, bytes: u64) {
        self.ggtt_unmap(p, g as u64, bytes);
        p.dma_free(dev);
    }

    /// Runs a checked shadow ([`Engine::shadow_batch`]) in `ctx`: started with privileges
    /// from the global GTT, as Linux runs checked batches on Haswell (which drops register
    /// loads in batches without privileges, NUC run A); its addresses without the
    /// global-GTT bit still go through `ctx`'s PPGTT (NUC run A2, `regs-secure`).
    pub fn submit_checked<P: Plat>(&mut self, p: &mut P, ctx: u32, g: u32) -> Result<u32, Err> {
        self.submit_secure_ggtt(p, ctx, g)
    }
}

/// wave14 GR: empties the global GTT's TLBs after its entries changed (Linux's
/// gen6_ggtt_invalidate). NUC run C: without it a shadow batch at a reused global-GTT
/// address faulted (FAULT 0x1000a819: global GTT, page 0x1000a000 = ACTHD's page) and hung
/// the engine; a stale valid entry would have run a freed page as a privileged batch.
pub fn ggtt_invalidate<P: Plat>(p: &mut P) {
    p.w32(GFX_FLSH_CNTL, 1);
    let _ = p.r32(GFX_FLSH_CNTL);
}

/// Takes forcewake (Haswell's multi-threaded form) and waits for the acknowledgement; the
/// engine keeps it while it runs (power management is a later step).
pub fn forcewake<P: Plat>(p: &mut P) -> Result<(), Err> {
    let t0 = p.now_us();
    while p.r32(FORCEWAKE_ACK_HSW) & 1 != 0 && p.r32(FORCEWAKE_MT) & 1 == 0 {
        if p.now_us() - t0 > 50_000 {
            break;
        }
        p.wait_irq(1);
    }
    p.w32(FORCEWAKE_MT, masked_on(1));
    let t0 = p.now_us();
    while p.r32(FORCEWAKE_ACK_HSW) & 1 == 0 {
        if p.now_us() - t0 > 50_000 {
            return Err(Err::Hardware("no forcewake acknowledgement"));
        }
        p.wait_irq(1);
    }
    Ok(())
}
