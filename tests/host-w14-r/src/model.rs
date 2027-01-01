//! A model of Haswell's render engine, enough to run the driver's engine: registers (masked
//! ones, forcewake, MI_MODE's idle bit, GDRST), the global GTT's entries in the register
//! window, DMA memory, and a command streamer that executes the ring from the global GTT
//! and batches through the PPGTT (page directory in the global GTT as PP_DIR_BASE names it).
//! Batches without privileges have their privileged parts dropped (configurable), as the
//! hardware is meant to.

use std::cell::RefCell;
use std::collections::HashMap;

use crate::engine::{Plat, GTT_REGS};
use crate::render::*;

pub struct Gpu {
    pub regs: HashMap<u32, u32>,
    pub mem: HashMap<u64, Box<[u32; 1024]>>,
    next_dma: u64,
    pub now: u64,
    /// The batch running (its address in the PPGTT) and whether it is without privileges.
    /// (and whether it runs from the global GTT: a privileged batch the ring started so)
    batch: Option<(u32, bool, bool)>,
    /// What batches without privileges lose (the hardware's checks).
    pub drop_ggtt: bool,
    pub drop_regs: bool,
    /// Forcewake never acknowledged; the ring never starts.
    pub no_forcewake: bool,
    pub no_ring: bool,
    pub set_contexts: Vec<u32>,
    pub resets: u32,
    pub bad_commands: Vec<u32>,
    pub ggtt_writes_nonpriv: u32,
    pub dma_live: usize,
    /// Memory outside the model (the DRM layer's buffers in the end-to-end tests): device
    /// address, host pointer, bytes.
    pub ext: Vec<(u64, *mut u8, u64)>,
    /// wave14 GR: the hardware's caches of translations (NUC run C): the global GTT's
    /// entries stay in a TLB until GFX_FLSH_CNTL is written; the page directory's entries are
    /// read when PP_DIR_BASE is loaded and kept until the next load. Off: live tables.
    pub caches: bool,
    tlb: RefCell<HashMap<u32, u32>>,
    pd: Vec<u32>,
    /// Global-GTT reads that found no valid entry (the fault register's case).
    pub ggtt_faults: u32,
    /// DMA allocations left before they fail (`None`: never).
    pub dma_left: Option<usize>,
    /// A batch that keeps running: the ring executes nothing, ACTHD keeps moving (the hang
    /// detector's 6 s rule, not its 1.5 s one).
    pub busy_forever: bool,
    /// GDRST never finishes.
    pub stuck_reset: bool,
    /// w31-g review 1: the engine still works a little when the reset is asked for (the
    /// batch that held it ends, and what follows runs) before it stops.
    pub runs_on_at_reset: bool,
    /// Global-GTT quadword writes of PIPE_CONTROL in order (address, value): the tickets.
    pub pc_writes: Vec<(u32, u32)>,
    /// w31-g review 2: at the reset the engine runs on until this many more PIPE_CONTROL
    /// writes happened, then a few commands more (the next batch has begun), then stops.
    pub runs_on_writes: Option<usize>,
    /// Memory freed while the ring could still run (enabled and not stopped).
    pub freed_live: u32,
    /// Times (us) before which the next user batches may not start, one per batch.
    pub batch_gates: std::collections::VecDeque<u64>,
}

// SAFETY: the tests use the model from one thread at a time (behind a mutex)
unsafe impl Send for Gpu {}

const MASKED: [u32; 4] = [FORCEWAKE_MT, RCS_BASE + RING_MI_MODE, RCS_BASE + RING_GFX_MODE, INSTPM];

impl Gpu {
    pub fn new() -> Gpu {
        Gpu {
            regs: HashMap::new(),
            mem: HashMap::new(),
            next_dma: 0x1_0000_0000, // above 4 GiB: the entries' high bits matter
            now: 1_000_000,
            batch: None,
            drop_ggtt: true,
            drop_regs: true,
            no_forcewake: false,
            no_ring: false,
            set_contexts: Vec::new(),
            resets: 0,
            bad_commands: Vec::new(),
            ggtt_writes_nonpriv: 0,
            dma_live: 0,
            ext: Vec::new(),
            caches: true,
            tlb: RefCell::new(HashMap::new()),
            pd: vec![0; 512],
            ggtt_faults: 0,
            dma_left: None,
            busy_forever: false,
            stuck_reset: false,
            runs_on_at_reset: false,
            pc_writes: Vec::new(),
            runs_on_writes: None,
            freed_live: 0,
            batch_gates: Default::default(),
        }
    }

    fn reg(&self, off: u32) -> u32 {
        self.regs.get(&off).copied().unwrap_or(0)
    }

    pub fn rd(&self, dev: u64) -> u32 {
        if let Some(&(d, p, _)) = self.ext.iter().find(|(d, _, l)| dev >= *d && dev + 4 <= d + l) {
            return unsafe { core::ptr::read_unaligned(p.add((dev - d) as usize) as *const u32) };
        }
        self.mem.get(&(dev >> 12)).map(|p| p[((dev & 0xFFF) / 4) as usize]).unwrap_or(0)
    }

    pub fn wr(&mut self, dev: u64, v: u32) {
        if let Some(&(d, p, _)) = self.ext.iter().find(|(d, _, l)| dev >= *d && dev + 4 <= d + l) {
            unsafe { core::ptr::write_unaligned(p.add((dev - d) as usize) as *mut u32, v) };
            return;
        }
        if let Some(p) = self.mem.get_mut(&(dev >> 12)) {
            p[((dev & 0xFFF) / 4) as usize] = v;
        }
    }

    pub fn ggtt(&self, g: u32) -> Option<u64> {
        let live = self.reg(GTT_REGS + (g >> 12) * 4);
        let e = if self.caches { *self.tlb.borrow_mut().entry(g >> 12).or_insert(live) } else { live };
        pte_addr(e).map(|a| a + (g & 0xFFF) as u64)
    }

    /// The directory's entries as PP_DIR_BASE names them (read at its load).
    fn load_pd(&mut self) {
        let first = (self.reg(RCS_BASE + RING_PP_DIR_BASE) >> 16) * 64 / 4;
        self.pd = (0..512).map(|i| self.reg(GTT_REGS + (first + i) * 4)).collect();
    }

    pub fn ppgtt(&self, va: u32) -> Option<u64> {
        let first = (self.reg(RCS_BASE + RING_PP_DIR_BASE) >> 16) * 64 / 4;
        let e = if self.caches { self.pd[(va >> 22) as usize] } else { self.reg(GTT_REGS + (first + (va >> 22)) * 4) };
        let pt = pde_addr(e)?;
        pte_addr(self.rd(pt + ((va >> 12) & 0x3FF) as u64 * 4)).map(|a| a + (va & 0xFFF) as u64)
    }

    fn write(&mut self, addr: u32, ggtt: bool, nonpriv: bool, v: u32) {
        if ggtt && nonpriv {
            if self.drop_ggtt {
                return;
            }
            self.ggtt_writes_nonpriv += 1;
        }
        let a = if ggtt { self.ggtt(addr) } else { self.ppgtt(addr) };
        if let Some(a) = a {
            self.wr(a, v);
        }
    }

    fn ring_size(&self) -> u32 {
        (self.reg(RCS_BASE + RING_CTL) & 0x1F_F000) + 4096
    }

    /// Runs up to `budget` commands.
    pub fn run(&mut self, budget: u32) {
        if self.busy_forever {
            return;
        }
        for _ in 0..budget {
            let (addr, from_batch) = match self.batch {
                Some((pc, _, g)) => (pc, !g),
                None => {
                    let ctl = self.reg(RCS_BASE + RING_CTL);
                    let head = self.reg(RCS_BASE + RING_HEAD) & 0x1F_FFFC;
                    let tail = self.reg(RCS_BASE + RING_TAIL);
                    if ctl & 1 == 0 || head == tail || self.reg(RCS_BASE + RING_MI_MODE) & MI_MODE_STOP_RING != 0 {
                        return;
                    }
                    (self.reg(RCS_BASE + RING_START) + head, false)
                }
            };
            if !from_batch && self.ggtt(addr).is_none() {
                // (the hardware records a fault and stalls: a hang)
                self.ggtt_faults += 1;
                return;
            }
            let fetch = |g: &Gpu, a: u32| if from_batch { g.ppgtt(a).map(|d| g.rd(d)).unwrap_or(0) } else { g.ggtt(a).map(|d| g.rd(d)).unwrap_or(0) };
            let h = fetch(self, addr);
            let n = command_len(h).unwrap_or(1);
            let c: Vec<u32> = (0..n as u32).map(|i| fetch(self, addr + i * 4)).collect();
            self.regs.insert(RCS_BASE + RING_ACTHD, addr);
            let nonpriv = matches!(self.batch, Some((_, true, _)));
            let in_batch = self.batch.is_some();
            let mut next = addr + n as u32 * 4;
            match h >> 23 {
                _ if h == MI_NOOP => {}
                x if x == MI_USER_INTERRUPT >> 23 => {
                    let v = self.reg(GTIIR);
                    self.regs.insert(GTIIR, v | GT_RENDER_USER);
                }
                x if x == MI_ARB_ON_OFF >> 23 => {}
                x if x == MI_SET_CONTEXT >> 23 => self.set_contexts.push(c[1]),
                x if x == MI_BATCH_BUFFER_END >> 23 => {
                    if in_batch {
                        self.batch = None;
                        continue;
                    }
                }
                x if x == MI_STORE_DWORD_IMM >> 23 => self.write(c[2], h & MI_GLOBAL_GTT != 0, nonpriv, c[3]),
                0x22 => {
                    if !(nonpriv && self.drop_regs) {
                        for p in c[1..].chunks(2) {
                            self.regs.insert(p[0], p[1]);
                            if p[0] == RCS_BASE + RING_PP_DIR_BASE {
                                self.load_pd();
                            }
                        }
                    }
                }
                x if x == MI_SRM >> 23 => {
                    if !(nonpriv && self.drop_regs) {
                        let v = if c[1] == RCS_TIMESTAMP { self.now as u32 } else { self.reg(c[1]) };
                        self.write(c[2], h & MI_GLOBAL_GTT != 0, nonpriv, v);
                    }
                }
                x if x == MI_BB_START >> 23 => {
                    if in_batch {
                        next = c[1];
                        let g = matches!(self.batch, Some((_, _, true)));
                        self.batch = Some((next, h & BB_NON_SECURE_HSW != 0, g));
                        continue;
                    }
                    // (a slow batch: it starts at its time)
                    if let Some(&at) = self.batch_gates.front() {
                        if self.now < at {
                            return;
                        }
                        self.batch_gates.pop_front();
                    }
                    // Without the PPGTT bit: from the global GTT (privileged unless non-secure)
                    self.regs.insert(RCS_BASE + RING_HEAD, (addr + 8 - self.reg(RCS_BASE + RING_START)) % self.ring_size());
                    self.batch = Some((c[1], h & BB_NON_SECURE_HSW != 0, h & BB_PPGTT_HSW == 0));
                    continue;
                }
                _ if h >> 16 == 0x7A00 => {
                    if c[1] & PC_QW_WRITE != 0 {
                        if c[1] & PC_GLOBAL_GTT != 0 {
                            self.pc_writes.push((c[2], c[3]));
                        }
                        self.write(c[2], c[1] & PC_GLOBAL_GTT != 0, nonpriv, c[3]);
                    }
                }
                _ => self.bad_commands.push(h),
            }
            match self.batch {
                Some((_, np, g)) => self.batch = Some((next, np, g)),
                None => {
                    let start = self.reg(RCS_BASE + RING_START);
                    self.regs.insert(RCS_BASE + RING_HEAD, (next - start) % self.ring_size());
                }
            }
        }
    }
}

impl Plat for Gpu {
    fn r32(&mut self, off: u32) -> u32 {
        self.now += 1;
        match off {
            FORCEWAKE_ACK_HSW => {
                if self.no_forcewake {
                    0
                } else {
                    self.reg(FORCEWAKE_MT) & 1
                }
            }
            x if x == RCS_BASE + RING_MI_MODE => {
                let v = self.reg(off);
                if v & MI_MODE_STOP_RING != 0 {
                    v | MI_MODE_IDLE
                } else {
                    v
                }
            }
            x if x == RCS_BASE + RING_CTL && self.no_ring => 0,
            x if x == RCS_BASE + RING_ACTHD && self.busy_forever => self.now as u32,
            _ => self.reg(off),
        }
    }

    fn w32(&mut self, off: u32, v: u32) {
        if MASKED.contains(&off) {
            let m = v >> 16;
            let old = self.reg(off);
            self.regs.insert(off, (old & !m) | (v & m));
            if off == RCS_BASE + RING_MI_MODE {
                self.run(10_000);
            }
            return;
        }
        match off {
            GDRST if v & GRDOM_RENDER != 0 && self.stuck_reset => {
                self.regs.insert(GDRST, v);
            }
            GDRST if v & GRDOM_RENDER != 0 => {
                if let Some(n) = self.runs_on_writes.take() {
                    self.busy_forever = false;
                    let mode = self.reg(RCS_BASE + RING_MI_MODE);
                    self.regs.insert(RCS_BASE + RING_MI_MODE, mode & !MI_MODE_STOP_RING);
                    let base = self.pc_writes.len();
                    let mut k = 0;
                    while self.pc_writes.len() < base + n && k < 10_000 {
                        self.run(1);
                        k += 1;
                    }
                    self.run(3);
                }
                if self.runs_on_at_reset {
                    self.runs_on_at_reset = false;
                    self.busy_forever = false;
                    let mode = self.reg(RCS_BASE + RING_MI_MODE);
                    self.regs.insert(RCS_BASE + RING_MI_MODE, mode & !MI_MODE_STOP_RING);
                    self.run(10_000);
                }
                for r in [RING_CTL, RING_HEAD, RING_TAIL, RING_START, RING_PP_DIR_BASE, RING_GFX_MODE, RING_MI_MODE] {
                    self.regs.insert(RCS_BASE + r, 0);
                }
                self.batch = None;
                self.busy_forever = false;
                self.resets += 1;
                self.regs.insert(GDRST, 0);
            }
            GFX_FLSH_CNTL => self.tlb.borrow_mut().clear(),
            x if x == RCS_BASE + RING_PP_DIR_BASE => {
                self.regs.insert(off, v);
                self.load_pd();
            }
            GTIIR => {
                let o = self.reg(GTIIR);
                self.regs.insert(GTIIR, o & !v);
            }
            x if x == RCS_BASE + RING_TAIL => {
                self.regs.insert(off, v);
                self.run(10_000);
            }
            _ => {
                self.regs.insert(off, v);
            }
        }
    }

    fn now_us(&mut self) -> u64 {
        self.now += 1;
        self.now
    }

    fn wait_irq(&mut self, ms: u64) {
        self.now += ms * 1000;
        self.run(1000);
    }

    fn dma(&mut self, bytes: u64) -> Option<u64> {
        if let Some(n) = self.dma_left.as_mut() {
            if *n == 0 {
                return None;
            }
            *n -= 1;
        }
        let pages = bytes.div_ceil(4096);
        let dev = self.next_dma;
        for k in 0..pages {
            self.mem.insert((dev >> 12) + k, Box::new([0; 1024]));
        }
        self.next_dma += (pages + 1) * 4096;
        self.dma_live += 1;
        Some(dev)
    }

    fn dma_free(&mut self, dev: u64) {
        if self.reg(RCS_BASE + RING_CTL) & 1 != 0 && self.reg(RCS_BASE + RING_MI_MODE) & MI_MODE_STOP_RING == 0 {
            self.freed_live += 1;
        }
        let mut k = dev >> 12;
        while self.mem.remove(&k).is_some() {
            k += 1;
        }
        self.dma_live -= 1;
    }

    fn mem_r32(&mut self, dev: u64) -> u32 {
        self.rd(dev)
    }

    fn mem_w32(&mut self, dev: u64, v: u32) {
        self.wr(dev, v);
    }
}
