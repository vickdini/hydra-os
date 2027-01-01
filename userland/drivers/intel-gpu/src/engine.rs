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

use alloc::collections::{BTreeMap, BTreeSet, VecDeque};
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
    /// w31-g review 1: the context has its most tickets out: try again (Mesa's intel_ioctl
    /// repeats an EAGAIN at once; the KMS lock is free in between).
    Again,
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
    /// (w31-g review 1: `innocent` stays 0: since w31-g an innocent context's batches run
    /// again after a reset, so nothing of it was lost and Mesa need not make a new context:
    /// GET_RESET_STATS reports no pending batch for it.)
    guilty: u32,
    innocent: u32,
    /// w31-g: its scheduling class (> 0: the compositor's, first; < 0: last).
    prio: i32,
    /// w31-g: its image holds a saved state (review 3: a batch of it finished and a later
    /// one of another context did too, so the switch away wrote the image; until then a
    /// replay after a reset starts it with restore inhibited again).
    ran: bool,
}

// w31-g begin: the scheduler (docs/intel-render-design.md §7)
/// How many user batches the ring holds at once: while one runs the next is already there
/// (no idle gap), and a batch of another context waits behind at most this many. Haswell's
/// render ring cannot be preempted in the middle of a batch (Gen 7 has no resumable
/// preemption), so fairness is decided at batch boundaries, in software.
pub const RING_DEPTH: usize = 2;
/// The same when only one context has work (it keeps the GPU fed between the driver's looks;
/// a second context waits behind at most this many).
pub const RING_DEPTH_SOLO: usize = 8;
/// Slots of finished tickets in the status page (render::HWS_TICKETS, 8 bytes each). A new
/// ticket never takes a slot whose ticket is unfinished (numbers are skipped), so a slot
/// always holds its last ticket or a later one of the same slot.
pub const TICKET_SLOTS: u32 = 256;
/// Unfinished tickets of the contexts outside the compositor's class at most, together (the
/// rest of the slots stays for the compositor).
pub const MAX_OUTSTANDING: u32 = 192;
/// w31-g review 1: unfinished tickets of one context at most: a program that queues more
/// gets EAGAIN at once (display-server waits a millisecond with its lock free, Mesa repeats
/// it), no other one waits.
pub const PER_CTX_MAX: usize = 48;


/// A batch waiting for the ring.
#[derive(Debug, Clone)]
struct Job {
    ticket: u32,
    ctx: u32,
    start: [u32; 2],
    /// Tickets of other contexts that must reach the ring first (shared buffers, fences).
    deps: Vec<u32>,
    /// When it was handed in (the scheduler's latency statistics).
    since_us: u64,
}

/// What the ring holds: a user batch (`job`) or the driver's own work (`None`).
#[derive(Debug)]
struct InRing {
    hw: u32,
    ctx: u32,
    /// The address space it runs in (w31-g review 1: vm_free waits for its own batches).
    vm: u32,
    job: Option<Job>,
}

/// w31-g review 1: a freed context's image, kept until the hardware cannot save into it
/// any more: the ring's next context switch after it finished (`after`: that entry's
/// sequence number, `None` until one is emitted), or a reset.
#[derive(Debug)]
struct Grave {
    dev: u64,
    g: u32,
    after: Option<u32>,
}
// w31-g end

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
    // w31-g: the scheduler
    /// Batches of innocent contexts run again after a reset; batches dropped (the guilty
    /// context's later ones, or a freed context's).
    pub replayed: u64,
    pub dropped: u64,
    /// Resets because a batch held the engine for [`Hang::CONTENDED_US`] while another
    /// context waited (the watchdog), out of [`Stats::resets`].
    pub watchdog: u64,
    /// Longest time (us) a batch waited for the ring, of the compositor's and of the others'.
    pub wait_hi_max_us: u64,
    pub wait_max_us: u64,
    /// Times a batch went to the ring before an older one of another context (fairness).
    pub overtakes: u64,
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
    /// w31-g: what the ring holds, in order (sequence numbers are the ring's own; a user
    /// batch's ticket is its own, finished in its status-page slot).
    queue: VecDeque<InRing>,
    /// w31-g: batches waiting for the ring, per context (in order), and their tickets.
    pending: BTreeMap<u32, VecDeque<Job>>,
    pending_set: BTreeSet<u32>,
    /// w31-g: unfinished tickets by slot: (ticket, context).
    live: BTreeMap<u32, (u32, u32)>,
    next_ticket: u32,
    /// w31-g: the context the scheduler chose last, per class (round robin from there).
    rr: BTreeMap<i32, u32>,
    /// w31-g review 1: a context waited for room lately (its context, when): contention
    /// for the watchdog.
    room_wait: Option<(u32, u64)>,
    /// w31-g review 3: the context of the last finished batch: its image is written only at
    /// the switch away, so it counts as having run (`Ctx::ran`) once a later batch of
    /// another context finished (that batch's ring entry switched away from it).
    last_done: u32,
    /// Freed contexts' images not given back yet.
    graves: Vec<Grave>,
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
            pending: BTreeMap::new(),
            pending_set: BTreeSet::new(),
            live: BTreeMap::new(),
            next_ticket: 1,
            rr: BTreeMap::new(),
            room_wait: None,
            last_done: 0,
            graves: Vec::new(),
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
        if let Err(x) = forcewake(p) {
            // w31-g review 3: the request is taken back too (no acknowledgement came: the
            // GT must not stay awake for an engine that never starts)
            p.w32(FORCEWAKE_MT, masked_off(1));
            return Err(x);
        }
        match e.bring_up(p) {
            Ok(()) => Ok(e),
            Err(x) => {
                // w31-g review 2: the ring off, forcewake released and what was made given
                // back (the GT may power down; the driver goes on without rendering)
                p.w32(reg(RING_MI_MODE), masked_on(MI_MODE_STOP_RING));
                p.w32(reg(RING_CTL), 0);
                p.w32(FORCEWAKE_MT, masked_off(1));
                for (dev, g, bytes) in [(e.hws_dev, e.hws_g, 4096u64), (e.ring_dev, e.ring_g, RING_BYTES as u64), (e.scratch_dev, 0, 0), (e.scratch_pt, 0, 0)] {
                    if g != 0 {
                        e.ggtt_unmap(p, g as u64, bytes);
                    }
                    if dev != 0 {
                        p.dma_free(dev);
                    }
                }
                Err(x)
            }
        }
    }

    /// [`Engine::new`]'s steps after forcewake.
    fn bring_up<P: Plat>(&mut self, p: &mut P) -> Result<(), Err> {
        let e = self;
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
        e.start(p)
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
        // wave14 GR (review): the page tables go only when nothing of this space runs
        // (w31-g review 1: its own batches only; a batch that does not end is the hang
        // detector's, which blames the batch for its own run time)
        self.quiesce_vm(p, vm)?;
        self.drop_vm(p, vm)
    }

    /// w31-g review 3: [`Self::vm_free`] without the wait: `Err::Again` while a batch of
    /// `vm` is still in the ring (display-server's retries of spaces it kept: they must not
    /// hold its lock for up to 8 s each).
    pub fn vm_free_now<P: Plat>(&mut self, p: &mut P, vm: u32) -> Result<(), Err> {
        if self.ctxs.values().any(|c| c.vm == vm) {
            return Err(Err::Invalid);
        }
        if !self.vms.contains_key(&vm) {
            return Err(Err::NotFound);
        }
        self.pump(p);
        self.retire(p);
        if self.queue.iter().any(|r| r.vm == vm && r.job.is_some()) {
            return Err(Err::Again);
        }
        self.drop_vm(p, vm)
    }

    /// The end of [`Self::vm_free`]: `vm`'s tables go (nothing of it runs).
    fn drop_vm<P: Plat>(&mut self, p: &mut P, vm: u32) -> Result<(), Err> {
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
        self.ctxs.insert(id, Ctx { vm, image_dev: dev, image_g: g, fresh: true, banned: false, guilty: 0, innocent: 0, prio: 0, ran: false });
        Ok(id)
    }

    pub fn ctx_free<P: Plat>(&mut self, p: &mut P, ctx: u32) -> Result<(), Err> {
        if !self.ctxs.contains_key(&ctx) {
            return Err(Err::NotFound);
        }
        // The hardware saves the current context into its image at the next switch: the
        // image stays until the ring switched away after the context's last batch
        // (w31-g review 1: nothing waits here; its waiting batches are dropped, the ones in
        // the ring run on, a reset drops them: its context is gone)
        self.drop_pending(p, ctx);
        self.retire(p);
        // The ring entry that switches away from it: the first after its last one still in
        // the ring (or the first unfinished one, when its own finished); none yet: the next
        // switch emitted
        let last = self.queue.iter().rposition(|r| r.ctx == ctx && r.job.is_some());
        let after = match last {
            Some(i) => self.queue.get(i + 1).map(|r| r.hw),
            None if self.cur_ctx != ctx => self.queue.front().map(|r| r.hw),
            None => None,
        };
        let c = self.ctxs.remove(&ctx).ok_or(Err::NotFound)?;
        if last.is_none() && self.cur_ctx != ctx && (after.is_none() || c.fresh) {
            // (the ring is empty and left it: its image was saved at the switch away; or it
            // never ran since the last reset: the hardware never held it)
            self.ggtt_unmap(p, c.image_g as u64, CTX_BYTES);
            p.dma_free(c.image_dev);
        } else {
            self.graves.push(Grave { dev: c.image_dev, g: c.image_g, after });
        }
        if self.cur_ctx == ctx {
            // (the next batch switches with a save into the kept image)
            self.cur_ctx = 0;
        }
        self.reap_graves(p);
        Ok(())
    }

    /// w31-g review 1: gives back the images the hardware is done with.
    fn reap_graves<P: Plat>(&mut self, p: &mut P) {
        if self.graves.is_empty() {
            return;
        }
        let c = self.completed(p);
        let (gone, keep): (Vec<Grave>, Vec<Grave>) = core::mem::take(&mut self.graves).into_iter().partition(|g| g.after.is_some_and(|a| seqno_passed(c, a)));
        self.graves = keep;
        for g in gone {
            self.ggtt_unmap(p, g.g as u64, CTX_BYTES);
            p.dma_free(g.dev);
        }
    }

    /// Images kept for freed contexts (tests).
    pub fn graves(&self) -> usize {
        self.graves.len()
    }

    /// (hangs caused, resets seen) of context `ctx`.
    pub fn ctx_resets(&self, ctx: u32) -> Option<(u32, u32)> {
        self.ctxs.get(&ctx).map(|c| (c.guilty, c.innocent))
    }

    /// Context `ctx`'s image (its graphics address: what MI_SET_CONTEXT names; tests).
    pub fn ctx_image(&self, ctx: u32) -> Option<u32> {
        self.ctxs.get(&ctx).map(|c| c.image_g)
    }

    pub fn ctx_vm(&self, ctx: u32) -> Option<u32> {
        self.ctxs.get(&ctx).map(|c| c.vm)
    }

    /// w31-g: context `ctx`'s scheduling class: > 0 first (the compositor's: display-server
    /// gives it to the DRM master's contexts and to CONTEXT_SETPARAM PRIORITY > 0 of a
    /// privileged caller), < 0 last, 0 the rest. Round robin within a class.
    pub fn ctx_set_priority(&mut self, ctx: u32, prio: i32) -> Result<(), Err> {
        let c = self.ctxs.get_mut(&ctx).ok_or(Err::NotFound)?;
        c.prio = prio.signum();
        Ok(())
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
    /// The ticket that marks its end.
    pub fn submit<P: Plat>(&mut self, p: &mut P, ctx: u32, va: u32) -> Result<u32, Err> {
        self.submit_job(p, ctx, start_batch(va), &[])
    }

    /// A batch of the driver's own at global-GTT address `g`, started **with privileges**
    /// from the global GTT (as Linux runs checked batches on Haswell); its commands without
    /// the global-GTT bit still use `ctx`'s PPGTT. Only for the self tests (`regs-secure`):
    /// whether that way would let register commands run.
    pub fn submit_secure_ggtt<P: Plat>(&mut self, p: &mut P, ctx: u32, g: u32) -> Result<u32, Err> {
        self.submit_job(p, ctx, [MI_BB_START, g], &[])
    }

    // w31-g begin: tickets and the scheduler
    /// A ticket's slot in the status page (its byte offset).
    fn slot(t: u32) -> u64 {
        HWS_TICKETS as u64 + (t % TICKET_SLOTS) as u64 * 8
    }

    /// Whether ticket `t` is finished (0: always). Its slot holds the last finished ticket
    /// of that slot; [`MAX_OUTSTANDING`] keeps a newer one from finishing first.
    pub fn ticket_done<P: Plat>(&self, p: &mut P, t: u32) -> bool {
        t == 0 || seqno_passed(p.mem_r32(self.hws_dev + Self::slot(t)), t)
    }

    /// Marks ticket `t` finished from the CPU (a batch dropped, or the guilty one).
    fn ticket_finish<P: Plat>(&mut self, p: &mut P, t: u32) {
        p.mem_w32(self.hws_dev + Self::slot(t), t);
    }

    /// Queues a batch: its ticket. It reaches the ring when the scheduler picks it
    /// ([`Engine::pump`]); every driver call, wait and idle look pumps.
    fn submit_job<P: Plat>(&mut self, p: &mut P, ctx: u32, start: [u32; 2], deps: &[u32]) -> Result<u32, Err> {
        let c = self.ctxs.get(&ctx).ok_or(Err::NotFound)?;
        if c.banned {
            return Err(Err::Banned);
        }
        if !self.vms.contains_key(&c.vm) {
            return Err(Err::NotFound);
        }
        self.make_room(p, ctx)?;
        // (w31-g review 1: a reset while it waited may have banned it)
        if self.ctxs.get(&ctx).is_none_or(|c| c.banned) {
            return Err(Err::Banned);
        }
        let t = self.new_ticket();
        // (only deps that can still be waiting matter; at most one per context is needed)
        let mut d: Vec<u32> = deps.iter().copied().filter(|&x| self.pending_set.contains(&x)).collect();
        d.sort_unstable();
        d.dedup();
        let since_us = p.now_us();
        self.pending.entry(ctx).or_default().push_back(Job { ticket: t, ctx, start, deps: d, since_us });
        self.pending_set.insert(t);
        self.live.insert(t % TICKET_SLOTS, (t, ctx));
        self.stats.batches += 1;
        self.pump(p);
        Ok(t)
    }

    /// The next ticket whose slot is free (make_room left one free).
    fn new_ticket(&mut self) -> u32 {
        let mut t = self.next_ticket;
        while t == 0 || self.live.contains_key(&(t % TICKET_SLOTS)) {
            t = t.wrapping_add(1);
        }
        self.next_ticket = t.wrapping_add(1);
        t
    }

    /// Forgets the finished tickets of [`Engine::live`].
    fn prune<P: Plat>(&mut self, p: &mut P) {
        let hws = self.hws_dev;
        self.live.retain(|&slot, &mut (t, _)| !seqno_passed(p.mem_r32(hws + HWS_TICKETS as u64 + slot as u64 * 8), t));
    }

    /// Whether `ctx` may have one more ticket out: fewer than [`PER_CTX_MAX`] of its own,
    /// and a free slot in its class's share (the compositor may use every slot, the others
    /// [`MAX_OUTSTANDING`] together); else [`Err::Again`] at once. w31-g review 1: the
    /// window was global, so one program's long batch made every other one wait, the
    /// compositor too. Review 2: no wait here (the driver serves one call at a time and
    /// display-server holds its KMS lock meanwhile): display-server backs off.
    fn make_room<P: Plat>(&mut self, p: &mut P, ctx: u32) -> Result<(), Err> {
        let hi = self.ctxs.get(&ctx).is_some_and(|c| c.prio > 0);
        let share = if hi { TICKET_SLOTS as usize } else { MAX_OUTSTANDING as usize };
        for round in 0..2 {
            self.prune(p);
            let mine = self.live.values().filter(|x| x.1 == ctx).count();
            let others = if hi { self.live.len() } else { self.live.values().filter(|x| !self.ctxs.get(&x.1).is_some_and(|c| c.prio > 0)).count() };
            if mine < PER_CTX_MAX && others < share && self.live.len() < TICKET_SLOTS as usize {
                return Ok(());
            }
            if round == 0 {
                self.pump(p);
            }
        }
        self.room_wait = Some((ctx, p.now_us()));
        Err(Err::Again)
    }

    /// Retires what the ring finished and fills it from the waiting batches: the scheduler.
    pub fn pump<P: Plat>(&mut self, p: &mut P) {
        self.retire(p);
        loop {
            let users = self.queue.iter().filter(|r| r.job.is_some()).count();
            let contexts = self.pending.iter().filter(|(_, q)| !q.is_empty()).map(|(&c, _)| c).chain(self.queue.iter().filter(|r| r.job.is_some()).map(|r| r.ctx)).collect::<BTreeSet<u32>>().len();
            let depth = if contexts > 1 { RING_DEPTH } else { RING_DEPTH_SOLO };
            if users >= depth {
                return;
            }
            let Some(ctx) = self.pick() else { return };
            let job = self.pending.get_mut(&ctx).and_then(|q| q.pop_front()).unwrap();
            let t = job.ticket;
            match self.emit_job(p, &job) {
                Ok(hw) => {
                    self.pending_set.remove(&t);
                    if self.pending_set.iter().any(|&o| seqno_passed(t, o) && o != t) {
                        self.stats.overtakes += 1;
                    }
                    let waited = p.now_us().saturating_sub(job.since_us);
                    let hi = self.ctxs.get(&ctx).is_some_and(|c| c.prio > 0);
                    let m = if hi { &mut self.stats.wait_hi_max_us } else { &mut self.stats.wait_max_us };
                    *m = (*m).max(waited);
                    let class = self.ctxs.get(&ctx).map_or(0, |c| c.prio);
                    self.rr.insert(class, ctx);
                    let vm = self.ctxs.get(&ctx).map_or(0, |c| c.vm);
                    self.queue.push_back(InRing { hw, ctx, vm, job: Some(job) });
                }
                Err(Err::NotFound) => {
                    // (its context or space went: nothing to run it in)
                    self.pending_set.remove(&t);
                    self.ticket_finish(p, t);
                    self.stats.dropped += 1;
                }
                Err(_) => {
                    // (the ring stayed full for a second: tried again at the next pump; a hang
                    // is found by the hang detector)
                    self.pending.get_mut(&ctx).unwrap().push_front(job);
                    return;
                }
            }
        }
    }

    /// The context whose first waiting batch goes next: its dependencies are in the ring
    /// or finished; the highest class first, round robin after the last one chosen.
    fn pick(&self) -> Option<u32> {
        let ready = |c: &u32, q: &VecDeque<Job>| -> bool {
            let Some(j) = q.front() else { return false };
            let _ = c;
            j.deps.iter().all(|d| !self.pending_set.contains(d))
        };
        let best = self.pending.iter().filter(|(c, q)| ready(c, q)).map(|(&c, _)| self.ctxs.get(&c).map_or(0, |x| x.prio)).max()?;
        let class: Vec<u32> = self.pending.iter().filter(|(c, q)| ready(c, q) && self.ctxs.get(c).map_or(0, |x| x.prio) == best).map(|(&c, _)| c).collect();
        // (w31-g review 1: one turn per class: the compositor's turns do not reset the others')
        let rr = self.rr.get(&best).copied().unwrap_or(0);
        class.iter().copied().find(|&c| c > rr).or_else(|| class.first().copied())
    }

    /// Writes one job into the ring: its page directory and context when they change, the
    /// caches invalidated, the batch, its ticket and the ring's sequence number. The
    /// sequence number.
    fn emit_job<P: Plat>(&mut self, p: &mut P, job: &Job) -> Result<u32, Err> {
        let ctx = job.ctx;
        let c = self.ctxs.get(&ctx).ok_or(Err::NotFound)?;
        let (vm, image, fresh) = (c.vm, c.image_g, c.fresh);
        let v = self.vms.get(&vm).ok_or(Err::NotFound)?;
        let (pd, dirty) = (v.pd_first, v.pd_dirty);
        if dirty {
            // (its new entries are in the global GTT: out of the TLBs before the load)
            ggtt_invalidate(p);
        }
        let mut cmds: Vec<u32> = Vec::with_capacity(56);
        let switch = self.cur_ctx != ctx;
        if switch {
            // Page directory first, then the context (Gen 7: PP_DIR_BASE is not in the image)
            cmds.extend_from_slice(&load_pd(self.hws_g, pd_base(pd)));
            cmds.extend_from_slice(&set_context(image, fresh));
        } else if dirty {
            // wave14 GR: same context, new page tables: the directory again
            cmds.extend_from_slice(&load_pd(self.hws_g, pd_base(pd)));
        }
        cmds.extend_from_slice(&invalidate(self.hws_g));
        cmds.extend_from_slice(&job.start);
        let seqno = self.seqno.wrapping_add(1);
        cmds.extend_from_slice(&finish_ticket(self.hws_g, seqno, Self::slot(job.ticket) as u32, job.ticket));
        self.emit(p, &cmds)?;
        if switch {
            // (w31-g review 1: this switch saves the context before: a freed one's image may
            // go once it finished)
            for g in self.graves.iter_mut().filter(|g| g.after.is_none()) {
                g.after = Some(seqno);
            }
            self.stats.switches += 1;
        } else if dirty {
            self.stats.pd_reloads += 1;
        }
        if let Some(v) = self.vms.get_mut(&vm) {
            v.pd_dirty = false;
        }
        self.seqno = seqno;
        self.cur_ctx = ctx;
        self.cur_vm = vm;
        if let Some(c) = self.ctxs.get_mut(&ctx) {
            c.fresh = false;
        }
        Ok(seqno)
    }

    /// Drops what the ring finished (its contexts have run).
    fn retire<P: Plat>(&mut self, p: &mut P) {
        let c = self.completed(p);
        while let Some(r) = self.queue.front() {
            if !seqno_passed(c, r.hw) {
                break;
            }
            let r = self.queue.pop_front().unwrap();
            if r.job.is_some() {
                self.note_done(r.ctx);
            }
        }
        self.reap_graves(p);
    }

    /// w31-g review 3: a batch of `ctx` finished (the ring's order): the context of the one
    /// before it, if another, was switched away from, so its image is written.
    fn note_done(&mut self, ctx: u32) {
        if self.last_done != ctx {
            if let Some(x) = self.ctxs.get_mut(&self.last_done) {
                x.ran = true;
            }
            self.last_done = ctx;
        }
    }

    /// Whether batches wait for the ring (the driver then looks again soon).
    pub fn has_waiting(&self) -> bool {
        !self.pending_set.is_empty()
    }

    /// Batches in the ring and waiting (statistics).
    pub fn load(&self) -> (usize, usize) {
        (self.queue.iter().filter(|r| r.job.is_some()).count(), self.pending_set.len())
    }

    /// Whether another context than the one running has work (the watchdog's condition).
    /// w31-g review 1: a context that waited for room in the last 50 ms counts too.
    fn contended_at(&self, now: u64) -> bool {
        let Some(head) = self.queue.iter().find(|r| r.job.is_some()) else { return false };
        let room = self.room_wait.is_some_and(|(c, at)| c != head.ctx && now.saturating_sub(at) < 50_000);
        room || self.queue.iter().any(|r| r.job.is_some() && r.ctx != head.ctx) || self.pending.iter().any(|(&c, q)| c != head.ctx && !q.is_empty())
    }
    // w31-g end

    /// Whether ticket `seqno` is finished (the ring retired and filled again).
    pub fn done<P: Plat>(&mut self, p: &mut P, seqno: u32) -> bool {
        self.pump(p);
        self.ticket_done(p, seqno)
    }

    /// Waits up to `ms` for ticket `seqno`, watching for hangs (a hang resets the engine and
    /// ends the wait when the batch was the guilty one or a dropped one: the batch is over,
    /// with an error for its context; an innocent one runs again).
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

    /// wave14 GR (review): nothing of address space `vm` runs any more, before its page
    /// tables go. w31-g review 1: only its own batches are waited for (the ring runs in
    /// order, so what is before them too), and a batch that does not end is left to the
    /// hang detector (the watchdog while others wait, 1.5 s stuck, 6 s without progress),
    /// which blames a batch for its own run time; never a reset of whatever runs now. At
    /// most 8 s; an error keeps the memory (the caller keeps its buffers).
    fn quiesce_vm<P: Plat>(&mut self, p: &mut P, vm: u32) -> Result<(), Err> {
        let t0 = p.now_us();
        loop {
            self.pump(p);
            self.retire(p);
            if !self.queue.iter().any(|r| r.vm == vm && r.job.is_some()) {
                return Ok(());
            }
            if p.now_us() - t0 > 8_000_000 {
                return Err(Err::Timeout);
            }
            if self.check_hang(p) {
                if self.reset_failures >= 3 {
                    return Err(Err::Hardware("render resets fail"));
                }
                continue;
            }
            p.wait_irq(1);
        }
    }

    /// Waits until nothing is queued (at most `ms`).
    pub fn idle<P: Plat>(&mut self, p: &mut P, ms: u64) {
        let t0 = p.now_us();
        loop {
            self.pump(p);
            if self.queue.is_empty() && self.pending_set.is_empty() {
                return;
            }
            if self.check_hang(p) {
                if self.reset_failures >= 3 {
                    return;
                }
                continue;
            }
            if p.now_us() - t0 >= ms * 1000 {
                return;
            }
            p.wait_irq(1);
        }
    }

    /// The hang detector's look (from waits and the driver's idle loop): whether it found
    /// a hang (and reset the engine).
    pub fn check_hang<P: Plat>(&mut self, p: &mut P) -> bool {
        self.retire(p);
        let pending = !self.queue.is_empty();
        let now = p.now_us();
        let contended = self.contended_at(now);
        let (c, acthd) = (self.completed(p), p.r32(reg(RING_ACTHD)));
        if !self.hang.tick_contended(now, pending, c, acthd, contended) {
            return false;
        }
        if self.hang.reason == HangReason::Watchdog {
            self.stats.watchdog += 1;
        }
        if self.reset(p).is_ok() {
            self.reset_failures = 0;
        } else {
            self.reset_failures += 1;
        }
        true
    }

    /// Resets the render engine after a hang: the context whose batch ran is banned (Mesa
    /// sees -EIO and makes a new one) and its batches are dropped (they count as finished);
    /// w31-g: the other contexts' batches that were in the ring behind it run again, in
    /// their order (their saved images hold their state), and the waiting ones stay.
    pub fn reset<P: Plat>(&mut self, p: &mut P) -> Result<(), Err> {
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
            self.completed(p),
            self.seqno
        );
        // w31-g review 2: the batch the hang is about: the first unfinished one now, before
        // the stop
        let mut head = None;
        for r in self.queue.iter() {
            if let Some(j) = r.job.as_ref() {
                if !self.ticket_done(p, j.ticket) {
                    head = Some((j.ticket, j.ctx));
                    break;
                }
            }
        }
        p.w32(reg(RING_MI_MODE), masked_on(MI_MODE_STOP_RING));
        p.w32(GDRST, GRDOM_RENDER);
        let t0 = p.now_us();
        while p.r32(GDRST) & GRDOM_RENDER != 0 {
            if p.now_us() - t0 > 500_000 {
                // (nothing changes: the batches may still run; the next reset tries again)
                self.last_hang = Some(alloc::format!("{}; the reset did not finish", what));
                return Err(Err::Hardware("render reset did not finish"));
            }
            p.wait_irq(1);
        }
        // w31-g review 1: what finished is read only now the engine is stopped (before,
        // the head could still end and the next batch run: the wrong context was blamed and
        // a finished batch ran twice). A batch is over when its ticket is written.
        // Review 2: the head's context is guilty only if its batch still had not ended when
        // the engine stopped; if it ended just then, nobody is (the batch after it ran for
        // a moment only) and everything unfinished runs again
        let guilty = match head {
            Some((t, c)) if !self.ticket_done(p, t) => c,
            _ => 0,
        };
        let mut replay: Vec<Job> = Vec::new();
        let mut dropped = 0u64;
        for r in core::mem::take(&mut self.queue) {
            let Some(j) = r.job else { continue };
            if self.ticket_done(p, j.ticket) {
                // (its batch finished: the context before it, if another, has its image
                // written now; w31-g review 3: its own is written only at a switch away)
                self.note_done(j.ctx);
                continue;
            }
            if j.ctx == guilty || !self.ctxs.contains_key(&j.ctx) {
                self.ticket_finish(p, j.ticket);
                dropped += 1;
            } else {
                replay.push(j);
            }
        }
        if let Some(c) = self.ctxs.get_mut(&guilty) {
            c.guilty += 1;
            c.banned = true;
        }
        if guilty != 0 {
            dropped += self.drop_pending(p, guilty);
        }
        self.stats.dropped += dropped;
        self.stats.resets += 1;
        self.hang.clear();
        let _ = forcewake(p);
        let r = self.start(p);
        // (the reset emptied the hardware's context: freed images are safe to give back)
        for g in core::mem::take(&mut self.graves) {
            self.ggtt_unmap(p, g.g as u64, CTX_BYTES);
            p.dma_free(g.dev);
        }
        // A context whose image was never written has nothing to restore: restore inhibited
        // (the last one to run had its state in the engine only: the reset lost it, its
        // image holds what an earlier switch away saved, if any)
        // (review 4: the guilty batch began, so its switch saved the context before it)
        if guilty != 0 {
            self.note_done(guilty);
        }
        self.last_done = 0;
        for c in self.ctxs.values_mut() {
            if !c.ran {
                c.fresh = true;
            }
        }
        // The innocent batches that were in the ring run again first, in their order (each
        // had its dependencies in the ring before it); ones that do not fit wait in front
        let n = replay.len() as u64;
        let mut left: Vec<Job> = Vec::new();
        for j in replay {
            if r.is_ok() && left.is_empty() {
                if let Ok(hw) = self.emit_job(p, &j) {
                    let (ctx, vm) = (j.ctx, self.ctxs.get(&j.ctx).map_or(0, |c| c.vm));
                    self.queue.push_back(InRing { hw, ctx, vm, job: Some(j) });
                    continue;
                }
            }
            left.push(j);
        }
        for j in left.into_iter().rev() {
            self.pending_set.insert(j.ticket);
            self.pending.entry(j.ctx).or_default().push_front(j);
        }
        self.stats.replayed += n;
        self.last_hang = Some(alloc::format!("{}; guilty context {} ({}); {} batches of other contexts run again, {} dropped; reset in {} us", what, guilty, self.hang.reason.text(), n, dropped, p.now_us() - t0));
        r
    }

    /// Drops context `ctx`'s waiting batches (they count as finished): how many.
    fn drop_pending<P: Plat>(&mut self, p: &mut P, ctx: u32) -> u64 {
        let Some(q) = self.pending.remove(&ctx) else { return 0 };
        let n = q.len() as u64;
        for j in q {
            self.pending_set.remove(&j.ticket);
            self.ticket_finish(p, j.ticket);
        }
        n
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
        if !self.forget(p) {
            return Err(Err::Hardware("render reset did not finish"));
        }
        let _ = forcewake(p);
        self.start(p)
    }

    /// w31-g review 1: the engine is given up (the start's check failed, S3): everything
    /// forgotten, the ring off and forcewake released, so the GT may power down again.
    /// Whether the engine stopped (review 2: if not, the memory it may use stays: the
    /// caller keeps its shadows too).
    pub fn shut_down<P: Plat>(&mut self, p: &mut P) -> bool {
        let stopped = self.forget(p);
        p.w32(reg(RING_CTL), 0);
        p.w32(reg(RING_IMR), !0);
        p.w32(FORCEWAKE_MT, masked_off(1));
        stopped
    }

    /// Stops the ring and resets the engine (w31-g review 2: first, before any memory it may
    /// use goes): whether the reset finished.
    fn stop_engine<P: Plat>(&mut self, p: &mut P) -> bool {
        p.w32(reg(RING_MI_MODE), masked_on(MI_MODE_STOP_RING));
        p.w32(GDRST, GRDOM_RENDER);
        let t0 = p.now_us();
        while p.r32(GDRST) & GRDOM_RENDER != 0 {
            if p.now_us() - t0 > 500_000 {
                return false;
            }
            p.wait_irq(1);
        }
        true
    }

    /// Stops the engine, then forgets every context and space (their tickets finished).
    /// Review 2: the memory goes only after the stop; if the reset did not finish, the
    /// tickets still finish (nobody waits for ever) but the memory is kept (false).
    fn forget<P: Plat>(&mut self, p: &mut P) -> bool {
        let stopped = self.stop_engine(p);
        // w31-g: every batch in the ring and waiting is over (its ticket counts as finished)
        // Review 3, the trade-off when the reset did not finish: the tickets finish anyway,
        // so display-server may free buffers (its own memory) a batch that still runs maps;
        // this driver keeps what it owns (page tables, images, shadows), but not those.
        // Keeping the tickets open instead would leave every waiter and closed file waiting
        // on a GPU that no longer answers resets (a dead engine, given up next). A reset
        // that does not finish in 500 ms has not been seen on Haswell; the line below
        // names it in the log.
        self.finish_all(p);
        self.hang.clear();
        self.last_done = 0;
        if !stopped {
            self.graves.clear();
            self.ctxs.clear();
            self.vms.clear();
            return false;
        }
        for g in core::mem::take(&mut self.graves) {
            self.ggtt_unmap(p, g.g as u64, CTX_BYTES);
            p.dma_free(g.dev);
        }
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
        true
    }

    /// w31-g review 1: every unfinished ticket counts as finished, the ring's and the waiting
    /// ones (the engine goes: S3, a new display-server), so no sync file waits for ever.
    pub fn finish_all<P: Plat>(&mut self, p: &mut P) {
        let ts: Vec<u32> = self.live.values().map(|x| x.0).chain(self.queue.iter().filter_map(|r| r.job.as_ref().map(|j| j.ticket))).chain(self.pending_set.iter().copied()).collect();
        for t in ts {
            self.ticket_finish(p, t);
        }
        self.queue.clear();
        self.pending.clear();
        self.pending_set.clear();
        self.live.clear();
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

    /// w31-g: as [`Engine::submit_checked`], after the batches of `deps` (tickets of other
    /// contexts: the last ones that used its buffers, the fences it waits for) have reached
    /// the ring: the order Linux's implicit and explicit sync keeps, which the scheduler
    /// would otherwise be free to change.
    pub fn submit_checked_after<P: Plat>(&mut self, p: &mut P, ctx: u32, g: u32, deps: &[u32]) -> Result<u32, Err> {
        self.submit_job(p, ctx, [MI_BB_START, g], deps)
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
