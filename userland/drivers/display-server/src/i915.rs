//! # The i915 render node (wave 14, Group R): what Mesa's crocus calls on Haswell
//!
//! With the Intel driver's render engine (`GPU_F_I915`), `/dev/dri/renderD128` speaks
//! Linux's i915 uAPI, the calls crocus and its libraries really make (traced from Mesa
//! 26.0.8's source: `docs/intel-render-design.md`): GETPARAM, QUERY (answered "not
//! supported" per item, as old kernels), GEM_CREATE, MMAP_OFFSET (then `mmap` on the
//! file), SET_DOMAIN, SET/GET_TILING, SET/GET_CACHING, MADVISE, BUSY, WAIT, CONTEXT_CREATE
//! and DESTROY, CONTEXT_GET/SETPARAM, GET_APERTURE, REG_READ (the timestamp),
//! GET_RESET_STATS, EXECBUFFER2 with relocations and fence arrays, the syncobj calls, and
//! PRIME through the DRM layer's generic code.
//!
//! **Where the work is done:** buffers are the DRM layer's buffers (DMA memory the driver
//! made, so the GPU reaches them by device address); each file has its own GPU address
//! space (the driver's PPGTT) where its buffers get addresses on first use; relocations are
//! applied here, in the buffers (crocus uses them, with `NO_RELOC` when its guesses hold),
//! and the final addresses go back to the caller. The batch's commands go to the driver
//! ([`I915Hw::exec`]), which checks them, copies them into its own memory and runs them
//! without privileges. One render ring runs batches in order, so fence waits between
//! batches need nothing; a syncobj is signalled by the sequence number of its batch.
//!
//! A child of `kms` (it uses the layer's buffers and files).

use super::*;

pub const ETIME: i64 = -62;
/// w31-g: `O_CLOEXEC` for the descriptors made here (Linux's sync files and syncobj
/// descriptors are close-on-exec).
pub const FD_CLOEXEC_FLAG: u32 = 0o2000000;
/// w31-g: the sync-file calls (`linux/sync_file.h`).
pub const SYNC_IOC_MERGE: u64 = 0xC030_3E03;
pub const SYNC_IOC_FILE_INFO: u64 = 0xC038_3E04;
/// w31-g: DMA-BUF's sync-file calls (`linux/dma-buf.h`).
pub const DMA_BUF_IOCTL_EXPORT_SYNC_FILE: u64 = 0xC008_6202;
pub const DMA_BUF_IOCTL_IMPORT_SYNC_FILE: u64 = 0x4008_6203;

/// The driver under the render node (`main.rs`: `MSG_GPU_I915_*`; host tests: the engine on
/// a model GPU).
pub trait I915Hw: Send {
    fn vm_new(&mut self) -> Result<u32, i64>;
    fn vm_free(&mut self, vm: u32) -> Result<(), i64>;
    /// w31-g review 3: [`Self::vm_free`] without waiting for its batches (-EAGAIN while one
    /// runs): the retries of kept spaces.
    fn vm_try_free(&mut self, vm: u32) -> Result<(), i64> {
        self.vm_free(vm)
    }
    fn ctx_new(&mut self, vm: u32) -> Result<u32, i64>;
    fn ctx_free(&mut self, ctx: u32) -> Result<(), i64>;
    /// (hangs it caused, resets it saw).
    fn ctx_resets(&mut self, ctx: u32) -> Result<(u32, u32), i64>;
    fn map(&mut self, vm: u32, va: u64, dev: u64, len: u64, cached: bool) -> Result<(), i64>;
    fn unmap(&mut self, vm: u32, va: u64) -> Result<(), i64>;
    /// Checks and queues `batch`: its ticket. w31-g: it reaches the ring after the batches of
    /// `deps` (tickets of other contexts: the driver's scheduler may otherwise run contexts'
    /// batches in another order than they came).
    fn exec(&mut self, ctx: u32, batch: &[u32], deps: &[u32]) -> Result<u32, i64>;
    /// w31-g: whether ticket `t` is finished (the shared status page's slots; 0: always).
    fn done(&self, t: u32) -> bool;
    /// w31-g: context `ctx`'s scheduling class (> 0: the compositor's, first).
    fn ctx_priority(&mut self, _ctx: u32, _prio: i32) -> Result<(), i64> {
        Ok(())
    }
    fn wait(&mut self, seqno: u32, ms: u64) -> Result<(), i64>;
    fn timestamp(&mut self) -> Result<u64, i64>;
    /// wave14 GR: which run of the driver answered last (a restart makes a new one: every
    /// space, context, sequence number and shared page of the old one is gone).
    fn instance(&self) -> u64 {
        0
    }
    /// wave14 GR: after a restart: the driver's shared memory is found again at the next call.
    fn reattach(&mut self) {}
}

/// Addresses display-server hands out in a file's space (the driver keeps the top 64 MiB
/// for its batch copies).
pub const VA_BASE: u64 = 1 << 20;
pub const VA_END: u64 = (2 << 30) - (64 << 20);
/// Haswell's command-streamer timestamp: 12.5 MHz (80 ns).
pub const TIMESTAMP_HZ: u64 = 12_500_000;
/// The largest batch passed on (crocus's are 20 KiB).
pub const BATCH_MAX: usize = 256 << 10;
/// DRM's `I915_FORMAT_MOD_X_TILED` (an ADDFB2 modifier).
pub const I915_FORMAT_MOD_X_TILED: u64 = 0x0100_0000_0000_0001;
/// The longest a flip waits for the render engine to finish the picture (then it is shown
/// as it is: a hang must not freeze the screen; the reset ends the batch).
pub const SCANOUT_WAIT_NS: u64 = 200_000_000;

#[allow(dead_code)]
fn passed(a: u32, b: u32) -> bool {
    a.wrapping_sub(b) as i32 >= 0
}

/// First-fit allocator of a file's GPU addresses.
#[derive(Debug, Clone)]
pub struct VaSpace {
    free: Vec<(u64, u64)>,
}

impl VaSpace {
    pub fn new(base: u64, end: u64) -> VaSpace {
        VaSpace { free: alloc::vec![(base, end - base)] }
    }

    pub fn alloc(&mut self, len: u64, align: u64) -> Option<u64> {
        // wave14 GR (review): sizes and alignments from programs: nothing larger than the
        // space (an alignment above 2^63 wrapped to 0 and divided by it)
        if len > VA_END || align > VA_END {
            return None;
        }
        let len = len.div_ceil(PAGE).max(1) * PAGE;
        let align = align.max(PAGE).next_power_of_two();
        for i in 0..self.free.len() {
            let (s, l) = self.free[i];
            let a = s.div_ceil(align) * align;
            if a.checked_add(len).map_or(true, |e| e > s + l) {
                continue;
            }
            let mut parts = Vec::new();
            if a > s {
                parts.push((s, a - s));
            }
            if a + len < s + l {
                parts.push((a + len, s + l - a - len));
            }
            self.free.splice(i..i + 1, parts);
            return Some(a);
        }
        None
    }

    /// Takes `[a, a + len)` if all of it is free.
    pub fn take(&mut self, a: u64, len: u64) -> bool {
        // wave14 GR (review): `a` is a program's PINNED offset
        if len > VA_END || a > VA_END {
            return false;
        }
        let len = len.div_ceil(PAGE).max(1) * PAGE;
        let Some(i) = self.free.iter().position(|&(s, l)| a >= s && a + len <= s + l) else { return false };
        let (s, l) = self.free[i];
        let mut parts = Vec::new();
        if a > s {
            parts.push((s, a - s));
        }
        if a + len < s + l {
            parts.push((a + len, s + l - a - len));
        }
        self.free.splice(i..i + 1, parts);
        true
    }

    pub fn free(&mut self, a: u64, len: u64) {
        let len = len.div_ceil(PAGE).max(1) * PAGE;
        let i = self.free.partition_point(|&(s, _)| s < a);
        self.free.insert(i, (a, len));
        // merge with the neighbours
        if i + 1 < self.free.len() && self.free[i].0 + self.free[i].1 == self.free[i + 1].0 {
            self.free[i].1 += self.free[i + 1].1;
            self.free.remove(i + 1);
        }
        if i > 0 && self.free[i - 1].0 + self.free[i - 1].1 == self.free[i].0 {
            self.free[i - 1].1 += self.free[i].1;
            self.free.remove(i);
        }
    }
}

/// A buffer bound in a file's space.
struct Bind {
    va: u64,
    len: u64,
    bo: Arc<Bo>,
}

/// A sync object's fence (w31-g: shared between files through syncobj descriptors).
#[derive(Clone, Default)]
struct Sync {
    submitted: bool,
    /// w31-g: the tickets it waits for (one for a batch's fence; several after an imported
    /// merged sync file); empty when submitted: signalled.
    seqs: Vec<u32>,
}

impl Sync {
    fn at(t: u32) -> Sync {
        Sync { submitted: true, seqs: if t == 0 { Vec::new() } else { alloc::vec![t] } }
    }
}

/// w31-g: a sync object, held by handles of files and by syncobj descriptors.
struct SyncObj {
    fence: Sync,
    refs: u32,
}

/// w31-g: a descriptor of the display service that is not a DRM file: a sync file (a fence:
/// tickets, readable when all are finished) or a syncobj descriptor (a sync object shared).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SyncFd {
    File(Vec<u32>),
    Obj(u32),
}

#[derive(Default)]
struct I915File {
    vm: Option<u32>,
    /// The caller's context ids -> the driver's (0: the default context, made on first use).
    /// wave14 GR: a driver id of 0: none yet (made at the next batch: after a restart of the
    /// driver, or when it was down at CONTEXT_CREATE).
    ctxs: BTreeMap<u32, u32>,
    /// wave14 GR: the caller's contexts whose GPU state a restart of the driver took: their
    /// next batch fails with EIO (crocus then makes a new context and sends all its state
    /// again, and reports the reset to the application) and GET_RESET_STATS counts it.
    lost: alloc::collections::BTreeSet<u32>,
    next_ctx: u32,
    space: Option<VaSpace>,
    binds: BTreeMap<usize, Bind>,
    /// w31-g: syncobj handles -> the shared objects' ids.
    sync: BTreeMap<u32, u32>,
    next_sync: u32,
    /// w31-g: the caller's contexts' priorities (CONTEXT_SETPARAM PRIORITY; the DRM master's
    /// are the compositor's: 1 unless it says otherwise).
    prio: BTreeMap<u32, i64>,
    /// w31-g: the process that made each driver context (the hang line names it).
    owner: BTreeMap<u32, u64>,
    /// w31-g: the file is the DRM master's (the compositor: its contexts go first).
    master: bool,
}

#[derive(Default, Clone, Debug)]
pub struct I915Stats {
    pub execs: u64,
    pub errors: u64,
    pub relocs: u64,
    pub binds: u64,
    pub waits: u64,
    /// Buffers made uncached for the screen; flips that waited for the render engine.
    pub scanouts: u64,
    pub flip_waits: u64,
    /// Binds of 1 MiB or more logged so far (the first ones only).
    pub big_binds: u64,
    /// wave14 GR: restarts of the driver seen (every file's GPU state was lost).
    pub restarts: u64,
    /// w31-g: batches that had to follow another context's (shared buffers, fences), sync
    /// files made and taken in, batches refused because their context hung.
    pub deps: u64,
    pub syncfiles_out: u64,
    pub syncfiles_in: u64,
    pub banned: u64,
}

pub struct I915 {
    pub hw: Box<dyn I915Hw>,
    pub dev_id: u16,
    pub rev: u8,
    files: BTreeMap<u32, I915File>,
    /// The last batch each buffer was in (by its address).
    /// w31-g: (ticket, driver context) of the batches that may still use it (after a batch
    /// the one of that batch: it came after the others; a sync file taken in adds its own).
    busy: BTreeMap<usize, Vec<(u32, u32)>>,
    /// w31-g: the sync objects (by id), their next id.
    syncs: BTreeMap<u32, SyncObj>,
    next_gid: u32,
    /// w31-g: the service's sync and syncobj descriptors (by object slot).
    pub syncfds: BTreeMap<u32, SyncFd>,
    /// w31-g: driver contexts already named in a hang line.
    hung_named: alloc::collections::BTreeSet<u32>,
    /// w31-g review 2: the driver answered EAGAIN (a context with its most tickets out):
    /// the worker waits a little after the call, with the KMS lock free.
    pub backoff: bool,
    /// Tiling (mode, stride) and caching of buffers (by address).
    tiling: BTreeMap<usize, (u32, u32)>,
    caching: BTreeMap<usize, u32>,
    /// Buffers shown on the screen (by address): mapped uncached in every space, as Linux
    /// does for scanout on Haswell (the display engine does not see the LLC).
    scanout: BTreeMap<usize, Weak<Bo>>,
    /// Lines for the log (display-server prints them with its statistics).
    pub notes: Vec<alloc::string::String>,
    pub stats: I915Stats,
    /// wave14 GR: the run of the driver the spaces and contexts belong to.
    instance: u64,
    /// wave14 GR: closed files whose last batch had not finished within the close's wait
    /// (a hang the driver has not reset yet): their space and buffers stay until it has, so
    /// no page the GPU may still write goes back to the allocator.
    closing: Vec<(Vec<u32>, I915File)>,
    /// w31-g review 2: address spaces the driver could not free yet (a batch of theirs
    /// still ran and no reset ended it), with the buffers they had: kept alive and freed
    /// again at the next look ([`I915::reap_closing`]).
    kept_vms: Vec<(u32, Vec<Arc<Bo>>)>,
}

fn key(bo: &Arc<Bo>) -> usize {
    Arc::as_ptr(bo) as usize
}

impl I915 {
    pub fn new(hw: Box<dyn I915Hw>, dev_id: u16, rev: u8) -> I915 {
        let instance = hw.instance();
        I915 {
            hw,
            dev_id,
            rev,
            files: BTreeMap::new(),
            busy: BTreeMap::new(),
            syncs: BTreeMap::new(),
            next_gid: 1,
            syncfds: BTreeMap::new(),
            hung_named: Default::default(),
            backoff: false,
            tiling: BTreeMap::new(),
            caching: BTreeMap::new(),
            scanout: BTreeMap::new(),
            notes: Vec::new(),
            stats: I915Stats::default(),
            instance,
            closing: Vec::new(),
            kept_vms: Vec::new(),
        }
    }

    /// wave14 GR: whether the driver restarted since the spaces and contexts were made; if
    /// so, they are forgotten (the new driver has none of them; its ids may name others'
    /// now): buffers stay (they are this service's memory) and are bound again on use, every
    /// context reports the reset at its next batch, waits for the old work end at once.
    /// NUC run B: `service kill intel_gpu` took KDE down (KWin aborted at every start).
    pub fn check_restart(&mut self) -> bool {
        let now = self.hw.instance();
        if now == self.instance {
            return false;
        }
        self.instance = now;
        self.hw.reattach();
        self.busy.clear();
        // (the old driver's GPU work was stopped when it went: their buffers can go; w31-g
        // review 3: the kept spaces' ids are the old driver's too: the new one may have
        // given them to others)
        self.closing.clear();
        self.kept_vms.clear();
        let mut n = 0;
        for f in self.files.values_mut() {
            if f.vm.is_none() && f.ctxs.is_empty() {
                continue;
            }
            n += 1;
            f.vm = None;
            f.space = None;
            f.binds.clear();
            for (&user, c) in f.ctxs.iter_mut() {
                *c = 0;
                f.lost.insert(user);
            }
        }
        // (the new driver counts from 0 again: what was submitted counts as done)
        for o in self.syncs.values_mut() {
            o.fence.seqs.clear();
        }
        for d in self.syncfds.values_mut() {
            if let SyncFd::File(t) = d {
                t.clear();
            }
        }
        self.stats.restarts += 1;
        self.notes.push(alloc::format!("[display] i915: the driver restarted: the GPU state of {} files is gone (their contexts report a reset; buffers kept)", n));
        true
    }

    /// A render-engine buffer (GEM_CREATE), not a dumb one.
    pub fn render_bo(&self, bo: &Arc<Bo>) -> bool {
        bo.gem.load(Ordering::Relaxed)
    }

    /// Whether crocus made the buffer X-tiled (SET_TILING).
    pub fn x_tiled(&self, bo: &Arc<Bo>) -> bool {
        self.render_bo(bo) && self.tiling.get(&key(bo)).is_some_and(|t| t.0 == 1)
    }

    /// Whether the buffer is shown on the screen (mapped uncached).
    fn is_scanout(&self, bo: &Arc<Bo>) -> bool {
        self.scanout.get(&key(bo)).and_then(|w| w.upgrade()).is_some_and(|b| Arc::ptr_eq(&b, bo))
    }

    /// The buffer is to be shown: mapped uncached from now on, in every space that has it
    /// (the render engine then writes past the LLC, which the display engine does not see).
    /// Whether it was new (the caller then flushes what the LLC holds of it, once).
    pub fn set_scanout(&mut self, bo: &Arc<Bo>) -> bool {
        if self.is_scanout(bo) {
            return false;
        }
        self.scanout.retain(|_, w| w.strong_count() > 0);
        self.scanout.insert(key(bo), Arc::downgrade(bo));
        self.stats.scanouts += 1;
        let k = key(bo);
        let Some(dev) = bo.mem.dev_addr() else { return true };
        let remap: Vec<(u32, u64, u64)> = self.files.values().filter_map(|f| Some((f.vm?, f.binds.get(&k)?))).map(|(vm, b)| (vm, b.va, b.len)).collect();
        for (vm, va, len) in remap {
            let _ = self.hw.unmap(vm, va);
            let _ = self.hw.map(vm, va, dev, len, false);
        }
        true
    }

    /// The render engine's last batch with this buffer, while it runs (`None`: idle).
    pub fn scanout_busy(&mut self, bo: &Arc<Bo>) -> Option<u32> {
        self.check_restart();
        self.bo_busy(bo)
    }

    /// A new buffer at `bo`'s address: what an old one there left goes.
    fn forget(&mut self, bo: &Arc<Bo>) {
        let k = key(bo);
        self.busy.remove(&k);
        self.tiling.remove(&k);
        self.caching.remove(&k);
        self.scanout.remove(&k);
    }

    fn done(&self, s: u32) -> bool {
        self.hw.done(s)
    }

    /// Whether the buffer is idle; a ticket still running on it if not (w31-g review 1: any
    /// of them: only for "busy or not"; waits take [`I915::bo_busy_all`]).
    fn bo_busy(&mut self, bo: &Arc<Bo>) -> Option<u32> {
        self.bo_busy_all(bo).last().copied()
    }

    /// w31-g: the buffer's unfinished tickets (pruned).
    fn bo_busy_all(&mut self, bo: &Arc<Bo>) -> Vec<u32> {
        let k = key(bo);
        let Some(v) = self.busy.get_mut(&k) else { return Vec::new() };
        let hw = &self.hw;
        v.retain(|&(t, _)| !hw.done(t));
        if v.is_empty() {
            self.busy.remove(&k);
            return Vec::new();
        }
        v.iter().map(|&(t, _)| t).collect()
    }

    /// Each ticket of `ts` with up to `ms` of its own (closing files: bounded per ticket).
    fn wait_each(&mut self, ts: &[u32], ms: u64) -> Result<(), i64> {
        for &t in ts {
            self.wait_ms(t, ms)?;
        }
        Ok(())
    }

    /// w31-g: waits up to `ms` in all for every ticket of `ts` (review 2: one deadline for
    /// all, taken from [`Env::now_ns`]: each wait gets only the time the ones before it
    /// left); -ETIME when the time is up first.
    fn wait_all(&mut self, env: &dyn Env, ts: &[u32], ms: u64) -> Result<(), i64> {
        // (review 3: from the call's start: a run again after a wait outside the lock keeps it)
        let deadline = env.started_ns() + ms * 1_000_000;
        for &t in ts {
            if self.done(t) {
                continue;
            }
            let now = env.now_ns();
            if now >= deadline {
                return Err(ETIME);
            }
            self.wait_env(env, t, (deadline - now).div_ceil(1_000_000))?;
        }
        Ok(())
    }

    /// w31-g: a new sync object's id.
    fn sync_new(&mut self, fence: Sync) -> u32 {
        let g = self.next_gid;
        self.next_gid = self.next_gid.wrapping_add(1).max(1);
        self.syncs.insert(g, SyncObj { fence, refs: 1 });
        g
    }

    fn sync_unref(&mut self, g: u32) {
        if let Some(o) = self.syncs.get_mut(&g) {
            o.refs -= 1;
            if o.refs == 0 {
                self.syncs.remove(&g);
            }
        }
    }

    /// w31-g: file `id`'s sync object behind `handle`.
    fn sync_of(&mut self, id: u32, handle: u32) -> Option<&mut SyncObj> {
        let g = *self.files.get(&id)?.sync.get(&handle)?;
        self.syncs.get_mut(&g)
    }

    /// w31-g: whether every ticket of `ts` is finished.
    pub fn all_done(&self, ts: &[u32]) -> bool {
        ts.iter().all(|&t| self.done(t))
    }

    /// w31-g: the sync files whose fences finished since the last look, taken (their
    /// descriptors become readable); `pending`: whether some still wait.
    pub fn syncfiles_signalled(&mut self) -> (Vec<u32>, bool) {
        let mut out = Vec::new();
        let mut waiting = false;
        let slots: Vec<(u32, Vec<u32>)> = self.syncfds.iter().filter_map(|(&s, d)| if let SyncFd::File(t) = d { (!t.is_empty()).then(|| (s, t.clone())) } else { None }).collect();
        for (s, ts) in slots {
            if self.all_done(&ts) {
                if let Some(SyncFd::File(t)) = self.syncfds.get_mut(&s) {
                    t.clear();
                }
                out.push(s);
            } else {
                waiting = true;
            }
        }
        (out, waiting)
    }

    /// w31-g: a sync file's unfinished tickets (`None`: not a sync file).
    fn syncfile(&self, slot: u32) -> Option<Vec<u32>> {
        match self.syncfds.get(&slot) {
            Some(SyncFd::File(t)) => Some(t.iter().copied().filter(|&x| !self.done(x)).collect()),
            _ => None,
        }
    }

    /// w31-g: descriptor `slot` of the service went.
    pub fn syncfd_closed(&mut self, slot: u32) {
        if let Some(SyncFd::Obj(g)) = self.syncfds.remove(&slot) {
            self.sync_unref(g);
        }
    }

    fn wait_ms(&mut self, s: u32, ms: u64) -> Result<(), i64> {
        self.stats.waits += 1;
        if self.done(s) {
            return Ok(());
        }
        self.hw.wait(s, ms)
    }

    /// w31-g review 3: [`Self::wait_ms`] for a program's call: if the caller can, it waits
    /// without the KMS lock ([`EDEFER`]: the call runs again after), so a long wait of one
    /// program holds up no flip, cursor move or other program's call.
    fn wait_env(&mut self, env: &dyn Env, s: u32, ms: u64) -> Result<(), i64> {
        if self.done(s) {
            // (review 4: a deferred wait was counted when it was handed over)
            if !env.again() {
                self.stats.waits += 1;
            }
            return Ok(());
        }
        if env.defer_wait(s, ms) {
            return Err(EDEFER);
        }
        self.wait_ms(s, ms)
    }

    /// w31-g review 4: the ticket sets of the call's first run, if this is a run again (a
    /// restart since: none left, the old driver's work counts as finished).
    fn kept_sets(&self, env: &dyn Env) -> Option<Vec<Vec<u32>>> {
        env.kept_waits().map(|(run, sets)| if run == self.instance { sets } else { Vec::new() })
    }

    /// w31-g review 4: a wait handed to the caller keeps the first run's ticket sets (and
    /// counts once).
    fn handed_over<T>(&mut self, env: &dyn Env, r: Result<T, i64>, sets: &[Vec<u32>]) -> Result<T, i64> {
        if matches!(r, Err(EDEFER)) && env.kept_waits().is_none() {
            env.keep_waits(self.instance, sets.to_vec());
            self.stats.waits += 1;
        }
        r
    }

    /// File `id`'s address space (made on first use).
    fn vm(&mut self, id: u32) -> Result<u32, i64> {
        let f = self.files.entry(id).or_default();
        if let Some(v) = f.vm {
            return Ok(v);
        }
        let v = self.hw.vm_new()?;
        let f = self.files.get_mut(&id).unwrap();
        f.vm = Some(v);
        f.space = Some(VaSpace::new(VA_BASE, VA_END));
        Ok(v)
    }

    /// The driver's context for the caller's `ctx` (0: the file's default one), made now if
    /// it has none yet (wave14 GR).
    fn ctx(&mut self, id: u32, ctx: u32) -> Result<u32, i64> {
        match self.files.get(&id).and_then(|f| f.ctxs.get(&ctx)).copied() {
            Some(c) if c != 0 => return Ok(c),
            None if ctx != 0 => return Err(ENOENT),
            _ => {}
        }
        let vm = self.vm(id)?;
        let c = self.hw.ctx_new(vm)?;
        let f = self.files.get_mut(&id).unwrap();
        f.ctxs.insert(ctx, c);
        let prio = f.prio.get(&ctx).copied().unwrap_or(if f.master { 1 } else { 0 });
        self.set_prio(c, prio);
        Ok(c)
    }

    /// w31-g: tells the driver a context's class (its errors count for nothing: an old driver).
    fn set_prio(&mut self, c: u32, prio: i64) {
        if c != 0 && prio != 0 {
            let _ = self.hw.ctx_priority(c, prio.signum() as i32);
        }
    }

    /// `bo`'s address in file `id`'s space (bound on first use; `want`: a fixed address).
    fn bind(&mut self, id: u32, bo: &Arc<Bo>, align: u64, want: Option<u64>) -> Result<u64, i64> {
        let vm = self.vm(id)?;
        let f = self.files.get_mut(&id).unwrap();
        if let Some(b) = f.binds.get(&key(bo)) {
            return match want {
                Some(w) if w != b.va => Err(EINVAL),
                _ => Ok(b.va),
            };
        }
        let dev = bo.mem.dev_addr().ok_or(EINVAL)?;
        let space = f.space.as_mut().unwrap();
        let va = match want {
            Some(w) => {
                if w % PAGE != 0 || !space.take(w, bo.size) {
                    return Err(EINVAL);
                }
                w
            }
            // (an alignment beyond the space: EINVAL, as Linux)
            None if align > VA_END => return Err(EINVAL),
            None => space.alloc(bo.size, align).ok_or(ENOSPC)?,
        };
        let cached = !self.is_scanout(bo); // wave14 GR: shown buffers uncached
        if let Err(e) = self.hw.map(vm, va, dev, bo.size, cached) {
            self.files.get_mut(&id).unwrap().space.as_mut().unwrap().free(va, bo.size);
            return Err(e);
        }
        self.stats.binds += 1;
        // (NUC run A3: 1024x1024 read-backs partly wrong: where the big buffers went)
        if bo.size >= 1 << 20 && self.stats.big_binds < 24 {
            self.stats.big_binds += 1;
            self.notes.push(alloc::format!("[display] i915 bind: file {} {} KiB at {:#x} -> device {:#x} ({})", id, bo.size >> 10, va, dev, if cached { "cached" } else { "uncached" }));
        }
        self.files.get_mut(&id).unwrap().binds.insert(key(bo), Bind { va, len: bo.size, bo: bo.clone() });
        Ok(va)
    }

    /// Unbinds the buffers of file `id` that no handle of `handles` names any more and that
    /// are idle (busy ones wait for a later call).
    pub fn unbind_unused(&mut self, id: u32, handles: &BTreeMap<u32, Arc<Bo>>) {
        self.check_restart();
        self.reap_closing();
        let Some(f) = self.files.get(&id) else { return };
        let Some(vm) = f.vm else { return };
        let gone: Vec<usize> = f.binds.iter().filter(|(_, b)| !handles.values().any(|h| Arc::ptr_eq(h, &b.bo))).map(|(&k, _)| k).collect();
        for k in gone {
            let busy = self.busy.get(&k).is_some_and(|v| v.iter().any(|&(s, _)| !self.done(s)));
            if busy {
                continue;
            }
            let f = self.files.get_mut(&id).unwrap();
            if let Some(b) = f.binds.remove(&k) {
                let _ = self.hw.unmap(vm, b.va);
                f.space.as_mut().unwrap().free(b.va, b.len);
                if Arc::strong_count(&b.bo) <= 1 {
                    self.busy.remove(&k);
                    self.tiling.remove(&k);
                    self.caching.remove(&k);
                }
            }
        }
    }

    /// File `id` closed: its work finishes, its buffers are unbound, its contexts and space go.
    pub fn close(&mut self, id: u32) {
        self.check_restart();
        self.reap_closing();
        let Some(f) = self.files.remove(&id) else { return };
        // (w31-g: every unfinished ticket on its buffers: the scheduler may finish them in
        // any order between contexts)
        let mut last: Vec<u32> = f.binds.keys().filter_map(|k| self.busy.get(k)).flat_map(|v| v.iter().map(|&(t, _)| t)).filter(|&t| !self.done(t)).collect();
        last.sort_unstable();
        last.dedup();
        if !last.is_empty() {
            // wave14 GR: still running after the wait (a hang not reset yet): keep it all
            if self.wait_each(&last, 5000).is_err() && !self.all_done(&last) && !self.check_restart() {
                self.notes.push(alloc::format!("[display] i915: file {} closed with work still running (tickets {:?}): its buffers stay until it ends", id, &last[..last.len().min(4)]));
                self.closing.push((last, f));
                return;
            }
        }
        self.finish_close(f);
    }

    /// wave14 GR: the closed files whose last batch has ended now go.
    pub fn reap_closing(&mut self) {
        // (w31-g review 2: spaces kept after a failed free: tried again, their buffers go
        // once it worked. Review 3: one per look, without waiting (this runs under the KMS
        // lock), the oldest first; a space the driver does not know (ENOENT) is gone
        // already; another error may be a restart: its check forgets them all)
        if !self.kept_vms.is_empty() {
            let (vm, bos) = self.kept_vms.remove(0);
            match self.hw.vm_try_free(vm) {
                Ok(()) | Err(ENOENT) => drop(bos),
                Err(_) => {
                    if !self.check_restart() {
                        self.kept_vms.push((vm, bos));
                    }
                }
            }
        }
        let mut i = 0;
        while i < self.closing.len() {
            if self.all_done(&self.closing[i].0) {
                let (_, f) = self.closing.remove(i);
                self.finish_close(f);
            } else {
                i += 1;
            }
        }
    }

    /// wave14 GR: closed files still waiting for their last batch (tests and statistics).
    #[allow(dead_code)] // (the host tests)
    pub fn closing_files(&self) -> usize {
        self.closing.len()
    }

    /// w31-g review 2: address spaces kept after a failed free (tests).
    #[allow(dead_code)] // (the host tests)
    pub fn kept_spaces(&self) -> usize {
        self.kept_vms.len()
    }

    /// The end of [`Self::close`]: the space unmapped, contexts and space freed, buffers let go.
    fn finish_close(&mut self, f: I915File) {
        // w31-g: its handles on sync objects (descriptors may still hold them)
        for &g in f.sync.values() {
            self.sync_unref(g);
        }
        if let Some(vm) = f.vm {
            for b in f.binds.values() {
                let _ = self.hw.unmap(vm, b.va);
            }
            for &c in f.ctxs.values().filter(|&&c| c != 0) {
                let _ = self.hw.ctx_free(c);
            }
            // (w31-g review 2: a space the driver cannot free yet keeps its buffers alive:
            // a batch of it may still reach them; freed again at the next look)
            if self.hw.vm_free(vm).is_err() && !self.check_restart() {
                let bos: Vec<Arc<Bo>> = f.binds.values().map(|b| b.bo.clone()).collect();
                self.notes.push(alloc::format!("[display] i915: an address space could not be freed yet (its batch still runs): {} buffers kept until it can", bos.len()));
                self.kept_vms.push((vm, bos));
            }
        }
        for (k, b) in f.binds {
            if Arc::strong_count(&b.bo) <= 1 {
                self.busy.remove(&k);
                self.tiling.remove(&k);
                self.caching.remove(&k);
            }
        }
    }
}

impl Kms {
    /// wave14 GR: the i915 render engine (the Intel driver's `GPU_F_I915`).
    pub fn set_i915(&mut self, hw: Box<dyn I915Hw>, dev_id: u16, rev: u8) {
        self.i915 = Some(I915::new(hw, dev_id, rev));
    }

    /// wave14 GR: the render node's counters.
    pub fn i915_stats(&self) -> I915Stats {
        self.i915.as_ref().map(|i| i.stats.clone()).unwrap_or_default()
    }

    /// Closed render files still waiting for their last batch (their buffers kept).
    #[allow(dead_code)] // (the host tests)
    pub fn i915_closing(&self) -> usize {
        self.i915.as_ref().map_or(0, |i| i.closing_files())
    }

    /// w31-g review 2: address spaces the driver could not free yet (tests).
    #[allow(dead_code)] // (the host tests)
    pub fn i915_kept_spaces(&self) -> usize {
        self.i915.as_ref().map_or(0, |i| i.kept_spaces())
    }

    /// w31-g review 2: whether the last call got EAGAIN from the driver (the worker then
    /// waits a little with the KMS lock free).
    pub fn take_i915_backoff(&mut self) -> bool {
        self.i915.as_mut().is_some_and(|i| core::mem::take(&mut i.backoff))
    }

    /// wave14 GR: a render-engine buffer becomes a framebuffer: uncached from now on, and
    /// what the LLC holds of it written out once (the CPU's `clflush` reaches the LLC).
    pub(super) fn scanout_uncached(&mut self, bo: &Arc<Bo>) {
        let Some(i) = self.i915.as_mut() else { return };
        if i.set_scanout(bo) {
            flush_range(bo.mem.ptr(), bo.size);
        }
    }

    /// wave14 GR: the picture to show is still being drawn by the render engine (the flip
    /// waits for its batch, at most [`SCANOUT_WAIT_NS`] from the flip): implicit ordering
    /// between KWin's rendering and the scanout, as Linux's.
    pub(super) fn scanout_wait(&mut self) -> bool {
        let Some(fb) = self.scanout.clone().filter(|f| f.gpu_drawn) else {
            self.scanout_waiting = false;
            return false;
        };
        let since = self.dirty_since;
        let now = self.screen.now_ns();
        let Some(i) = self.i915.as_mut() else { return false };
        if i.scanout_busy(&fb.bo).is_some() && now.saturating_sub(since) < SCANOUT_WAIT_NS {
            if !self.scanout_waiting {
                i.stats.flip_waits += 1;
                self.scanout_waiting = true;
            }
            return true;
        }
        self.scanout_waiting = false;
        false
    }

    /// wave14 GR: when the screen thread looks again (absolute ns): soon while a flip waits
    /// for the render engine, at once for a copy.
    pub fn copy_deadline(&self, now_ns: u64) -> u64 {
        if self.scanout_waiting {
            now_ns + 250_000
        } else {
            1
        }
    }

    /// wave14 GR: the render node's lines for the log, taken.
    pub fn i915_notes(&mut self) -> Vec<alloc::string::String> {
        self.i915.as_mut().map(|i| core::mem::take(&mut i.notes)).unwrap_or_default()
    }

    /// wave14 GR: whether the render node speaks i915.
    pub fn i915(&self) -> bool {
        self.i915.is_some()
    }

    /// The i915 calls on render-node file `id` (`nr`: the ioctl number; `b`: its argument).
    pub(super) fn i915_ioctl(&mut self, env: &dyn Env, id: u32, nr: u64, b: &mut [u8]) -> Result<i64, i64> {
        let master = self.is_master(id);
        if let Some(i) = self.i915.as_mut() {
            i.check_restart();
            i.files.entry(id).or_default().master = master;
        }
        let r = self.i915_call(env, id, nr, b);
        // w31-g review 3: EAGAIN (a full queue; Mesa repeats the call) is no error.
        if r.is_err() && r != Err(-11) && r != Err(EDEFER) {
            if let Some(i) = self.i915.as_mut() {
                i.stats.errors += 1;
            }
        }
        r
    }

    fn bo_i915(&self, id: u32, handle: u32) -> Result<Arc<Bo>, i64> {
        self.bo(id, handle)
    }

    fn i915_call(&mut self, env: &dyn Env, id: u32, nr: u64, b: &mut [u8]) -> Result<i64, i64> {
        match nr {
            0x46 => {
                // GETPARAM
                let i = self.i915.as_ref().ok_or(ENODEV)?;
                let v: i32 = match get32(b, 0) {
                    4 => i.dev_id as i32,             // CHIPSET_ID
                    32 => i.rev as i32,               // REVISION
                    40 => 4,                          // MMAP_GTT_VERSION: MMAP_OFFSET exists
                    50 => 1,                          // HAS_CONTEXT_ISOLATION: the render engine
                    51 => TIMESTAMP_HZ as i32,        // CS_TIMESTAMP_FREQUENCY
                    44 => 1,                          // w31-g: HAS_EXEC_FENCE (sync files in and out)
                    49 => 1,                          // w31-g: HAS_EXEC_FENCE_ARRAY (syncobjs)
                    _ => return Err(EINVAL),
                };
                env.copy_out(get64(b, 8), &v.to_le_bytes())?;
                Ok(0)
            }
            0x5b => {
                // GEM_CREATE: size in, handle out
                let size = get64(b, 0);
                if size == 0 {
                    return Err(EINVAL);
                }
                let bo = self.new_bo(env, id, size)?;
                bo.gem.store(true, Ordering::Relaxed);
                if let Some(i) = self.i915.as_mut() {
                    i.forget(&bo);
                }
                let size = bo.size;
                let h = self.file(id)?.add_handle(bo)?;
                put64(b, 0, size);
                put32(b, 8, h);
                Ok(0)
            }
            0x64 => {
                // MMAP_GTT / MMAP_OFFSET: the fake offset to mmap the file at (every kind maps
                // the same pages, coherent with the GPU through the LLC)
                let bo = self.bo_i915(id, get32(b, 0))?;
                put64(b, 8, bo.map_pgoff * PAGE);
                Ok(0)
            }
            0x5e => Err(EOPNOTSUPP), // legacy GEM_MMAP: MMAP_OFFSET instead
            0x5f => {
                // SET_DOMAIN: the CPU waits for the GPU's work on it
                // (w31-g review 1: every unfinished ticket: after IMPORT_SYNC_FILE a buffer
                // holds several, finished in any order; review 4: a run again waits for the
                // first run's)
                let kept = self.i915.as_ref().ok_or(ENODEV)?.kept_sets(env);
                let ts = match kept {
                    Some(v) => v.concat(),
                    None => {
                        let bo = self.bo_i915(id, get32(b, 0))?;
                        self.i915.as_mut().ok_or(ENODEV)?.bo_busy_all(&bo)
                    }
                };
                let i = self.i915.as_mut().ok_or(ENODEV)?;
                let r = i.wait_all(env, &ts, 60_000);
                i.handed_over(env, r, &[ts])?;
                Ok(0)
            }
            0x57 => {
                // BUSY
                let bo = self.bo_i915(id, get32(b, 0))?;
                let i = self.i915.as_mut().ok_or(ENODEV)?;
                put32(b, 4, if i.bo_busy(&bo).is_some() { 0x1_0001 } else { 0 });
                Ok(0)
            }
            0x6c => {
                // GEM_WAIT: timeout in ns (negative: forever); -ETIME when still busy
                let t = get64(b, 8) as i64;
                // (review 4: a run again waits for the first run's tickets)
                let kept = self.i915.as_ref().ok_or(ENODEV)?.kept_sets(env);
                let ts = match kept {
                    Some(v) => v.concat(),
                    None => {
                        let bo = self.bo_i915(id, get32(b, 0))?;
                        self.i915.as_mut().ok_or(ENODEV)?.bo_busy_all(&bo)
                    }
                };
                let i = self.i915.as_mut().ok_or(ENODEV)?;
                if ts.is_empty() {
                    return Ok(0);
                }
                if t == 0 {
                    return Err(ETIME);
                }
                let ms = if t < 0 { 60_000 } else { (t as u64).div_ceil(1_000_000) };
                let r = i.wait_all(env, &ts, ms);
                i.handed_over(env, r, &[ts])?;
                if t > 0 {
                    put64(b, 8, (t as u64 / 2) as u64);
                }
                Ok(0)
            }
            0x61 => {
                // SET_TILING: kept for GET_TILING and sharing; no swizzling on Hydra
                let bo = self.bo_i915(id, get32(b, 0))?;
                let (mode, stride) = (get32(b, 4), get32(b, 8));
                if mode > 2 {
                    return Err(EINVAL);
                }
                let i = self.i915.as_mut().ok_or(ENODEV)?;
                i.tiling.insert(key(&bo), (mode, if mode == 0 { 0 } else { stride }));
                put32(b, 12, 0);
                Ok(0)
            }
            0x62 => {
                // GET_TILING
                let bo = self.bo_i915(id, get32(b, 0))?;
                let i = self.i915.as_ref().ok_or(ENODEV)?;
                let (mode, _) = i.tiling.get(&key(&bo)).copied().unwrap_or((0, 0));
                put32(b, 4, mode);
                put32(b, 8, 0);
                put32(b, 12, 0);
                Ok(0)
            }
            0x6f | 0x70 => {
                // SET_CACHING / GET_CACHING (1: cached in the LLC, the default)
                let bo = self.bo_i915(id, get32(b, 0))?;
                let i = self.i915.as_mut().ok_or(ENODEV)?;
                if nr == 0x6f {
                    let c = get32(b, 4);
                    if c > 2 {
                        return Err(EINVAL);
                    }
                    i.caching.insert(key(&bo), c);
                } else {
                    put32(b, 4, i.caching.get(&key(&bo)).copied().unwrap_or(1));
                }
                Ok(0)
            }
            0x66 => {
                // MADVISE: memory is never purged here: always retained
                self.bo_i915(id, get32(b, 0))?;
                put32(b, 8, 1);
                Ok(0)
            }
            0x63 => {
                // GET_APERTURE
                put64(b, 0, VA_END - VA_BASE);
                put64(b, 8, VA_END - VA_BASE);
                Ok(0)
            }
            0x6d => {
                // CONTEXT_CREATE (_EXT without extensions)
                // (the plain call's pad and the _EXT call's flags and extensions: all 0)
                if get32(b, 4) != 0 || get64(b, 8) != 0 {
                    return Err(EINVAL);
                }
                let i = self.i915.as_mut().ok_or(ENODEV)?;
                // (wave14 GR: while the driver is down or restarting the context is made at
                // its first batch: crocus aborts when this fails)
                let c = match i.vm(id).and_then(|vm| i.hw.ctx_new(vm)) {
                    Ok(c) => c,
                    Err(e) if e == ENODEV || e == EIO => 0,
                    Err(e) => return Err(e),
                };
                let f = i.files.entry(id).or_default();
                f.next_ctx += 1;
                let user = f.next_ctx;
                f.ctxs.insert(user, c);
                // w31-g: the compositor's contexts go first (KWin is the DRM master)
                let prio = if f.master { 1 } else { 0 };
                if prio != 0 {
                    f.prio.insert(user, prio);
                }
                if c != 0 {
                    f.owner.insert(c, env.pid());
                }
                i.set_prio(c, prio);
                put32(b, 0, user);
                Ok(0)
            }
            0x6e => {
                // CONTEXT_DESTROY
                let user = get32(b, 0);
                let i = self.i915.as_mut().ok_or(ENODEV)?;
                if user == 0 {
                    return Err(ENOENT);
                }
                let f = i.files.get_mut(&id).ok_or(ENOENT)?;
                let c = f.ctxs.remove(&user).ok_or(ENOENT)?;
                f.lost.remove(&user);
                f.prio.remove(&user);
                f.owner.remove(&c);
                if c != 0 {
                    // (a driver that went meanwhile took it already)
                    let _ = i.hw.ctx_free(c);
                }
                Ok(0)
            }
            0x74 | 0x75 => {
                // CONTEXT_GETPARAM / SETPARAM
                let (user, param, value) = (get32(b, 0), get64(b, 8), get64(b, 16));
                let i = self.i915.as_mut().ok_or(ENODEV)?;
                if user != 0 && !i.files.get(&id).is_some_and(|f| f.ctxs.contains_key(&user)) {
                    return Err(ENOENT);
                }
                if nr == 0x74 {
                    let v = match param {
                        3 => 1u64 << 31, // GTT_SIZE
                        // PRIORITY (w31-g: as set; the master's contexts are high)
                        6 => i.files.get(&id).map_or(0, |f| f.prio.get(&user).copied().unwrap_or(if f.master { 1 } else { 0 })) as u64,
                        8 => 0,          // RECOVERABLE: a hung context is banned
                        _ => return Err(EINVAL),
                    };
                    put64(b, 16, v);
                    Ok(0)
                } else {
                    match param {
                        8 => Ok(0),
                        // w31-g: PRIORITY (Linux: -1023..1023; above 0 needs CAP_SYS_NICE, or
                        // here the DRM master, the compositor); the driver has three classes
                        6 => {
                            let v = value as i64;
                            if !(-1023..=1023).contains(&v) {
                                return Err(EINVAL);
                            }
                            let master = i.files.get(&id).is_some_and(|f| f.master);
                            if v > 0 && !master && !env.nice() {
                                return Err(EPERM);
                            }
                            let f = i.files.entry(id).or_default();
                            f.prio.insert(user, v);
                            let c = f.ctxs.get(&user).copied().unwrap_or(0);
                            if c != 0 {
                                let _ = i.hw.ctx_priority(c, v.signum() as i32);
                            }
                            Ok(0)
                        }
                        _ => Err(EINVAL),
                    }
                }
            }
            0x72 => {
                // GET_RESET_STATS
                let user = get32(b, 0);
                let i = self.i915.as_mut().ok_or(ENODEV)?;
                let f = i.files.entry(id).or_default();
                let c = match f.ctxs.get(&user) {
                    Some(&c) => c,
                    None if user == 0 => 0,
                    None => return Err(ENOENT),
                };
                // wave14 GR: a restart of the driver counts as a reset this context did not
                // cause (crocus then replaces it; robust contexts report it)
                let (guilty, innocent) = if f.lost.contains(&user) {
                    (0, 1)
                } else if c != 0 {
                    i.hw.ctx_resets(c).unwrap_or((0, 0))
                } else {
                    (0, 0)
                };
                put32(b, 8, i.stats.restarts as u32);
                put32(b, 12, guilty);
                put32(b, 16, innocent);
                Ok(0)
            }
            0x71 => {
                // REG_READ: the render engine's timestamp only (bit 0: the 64-bit read)
                if get64(b, 0) & !1 != 0x2358 {
                    return Err(EINVAL);
                }
                let i = self.i915.as_mut().ok_or(ENODEV)?;
                put64(b, 8, i.hw.timestamp()?);
                Ok(0)
            }
            0x73 => Err(ENODEV), // USERPTR: not offered
            0x79 => {
                // QUERY: every item "not supported" (as kernels before the query existed)
                let (n, ptr) = (get32(b, 0), get64(b, 8));
                if n > 64 {
                    return Err(EINVAL);
                }
                for k in 0..n as u64 {
                    let mut item = env.copy_in(ptr + k * 24, 24)?;
                    put32(&mut item, 8, EINVAL as i32 as u32);
                    env.copy_out(ptr + k * 24, &item)?;
                }
                Ok(0)
            }
            0x69 => self.i915_exec(env, id, b),
            _ => Err(EINVAL),
        }
    }

    /// EXECBUFFER2: binds the buffers, applies the relocations, hands the batch to the
    /// driver, signals the fences.
    fn i915_exec(&mut self, env: &dyn Env, id: u32, b: &mut [u8]) -> Result<i64, i64> {
        const HANDLE_LUT: u64 = 1 << 12;
        const BATCH_FIRST: u64 = 1 << 18;
        const FENCE_ARRAY: u64 = 1 << 19;
        const FENCE_IN: u64 = 1 << 16;
        const FENCE_OUT: u64 = 1 << 17;
        const PINNED: u64 = 1 << 4;
        let (objs_ptr, count) = (get64(b, 0), get32(b, 8) as usize);
        let (start, len) = (get32(b, 12) as u64, get32(b, 16) as u64);
        let (ncliprects, cliprects) = (get32(b, 28) as usize, get64(b, 32));
        let flags = get64(b, 40);
        let user_ctx = get64(b, 48) as u32;
        // the render ring only (DEFAULT 0 or RENDER 1)
        // (w31-g: sync files in (FENCE_IN: rsvd2's low half) and out (FENCE_OUT: its high half))
        if flags & 0x3F > 1 || count == 0 || count > 4096 || start % 8 != 0 {
            return Err(EINVAL);
        }
        // w31-g: a sync file to wait for
        let fence_in: Vec<u32> = if flags & FENCE_IN != 0 {
            let slot = env.syncfile_slot(get32(b, 56))?;
            self.i915.as_ref().ok_or(ENODEV)?.syncfile(slot).ok_or(EINVAL)?
        } else {
            Vec::new()
        };
        let raw = env.copy_in(objs_ptr, count * 56)?;
        let mut objs = raw.clone();
        let mut bos = Vec::with_capacity(count);
        for k in 0..count {
            bos.push(self.bo_i915(id, get32(&raw, k * 56))?);
        }
        let fences = if flags & FENCE_ARRAY != 0 && ncliprects > 0 {
            if ncliprects > 4096 {
                return Err(EINVAL);
            }
            env.copy_in(cliprects, ncliprects * 8)?
        } else {
            Vec::new()
        };
        let i = self.i915.as_mut().ok_or(ENODEV)?;
        // wave14 GR: the context's GPU state went with a restart of the driver: EIO once
        // (crocus makes a new context and sends its whole state again); while the driver is
        // down, EIO too (crocus's answer to EIO is to try again, to anything else abort())
        if i.files.get_mut(&id).is_some_and(|f| f.lost.remove(&user_ctx)) {
            return Err(EIO);
        }
        let ctx = i.ctx(id, user_ctx).map_err(|e| if e == ENODEV { EIO } else { e })?;
        // fences to wait for (w31-g: their batches reach the ring first: the driver's
        // scheduler keeps that order)
        let mut deps: Vec<u32> = fence_in;
        for fe in fences.chunks(8) {
            let (h, fl) = (get32(fe, 0), get32(fe, 4));
            let s = i.sync_of(id, h).map(|o| o.fence.clone()).ok_or(ENOENT)?;
            if fl & 1 != 0 {
                if !s.submitted {
                    return Err(EINVAL);
                }
                deps.extend(s.seqs.iter().copied());
            }
        }
        // w31-g: implicit sync across contexts: the last batches of other contexts on its
        // buffers go first (the same context's run in order anyway)
        for bo in &bos {
            if let Some(v) = i.busy.get(&key(bo)) {
                deps.extend(v.iter().filter(|&&(_, c)| c != ctx).map(|&(t, _)| t));
            }
        }
        deps.retain(|&t| !i.done(t));
        deps.sort_unstable();
        deps.dedup();
        // addresses
        let mut vas = Vec::with_capacity(count);
        for (k, bo) in bos.iter().enumerate() {
            let o = &raw[k * 56..k * 56 + 56];
            let want = (get64(o, 32) & PINNED != 0).then(|| get64(o, 24));
            vas.push(i.bind(id, bo, get64(o, 16), want)?);
        }
        // relocations, in the buffers (Gen 7: 32-bit addresses)
        for (k, bo) in bos.iter().enumerate() {
            let o = &raw[k * 56..k * 56 + 56];
            let (n, ptr) = (get32(o, 4) as usize, get64(o, 8));
            if n == 0 {
                continue;
            }
            if n > 1 << 16 {
                return Err(EINVAL);
            }
            let rel = env.copy_in(ptr, n * 32)?;
            for r in rel.chunks(32) {
                let t = get32(r, 0) as usize;
                let tk = if flags & HANDLE_LUT != 0 {
                    if t >= count {
                        return Err(EINVAL);
                    }
                    t
                } else {
                    (0..count).find(|&k| get32(&raw, k * 56) == t as u32).ok_or(ENOENT)?
                };
                let (delta, off, presumed) = (get32(r, 4) as u64, get64(r, 8), get64(r, 16));
                let target = vas[tk];
                if presumed == target {
                    continue;
                }
                if off.checked_add(4).map_or(true, |e| e > bo.size) || off % 4 != 0 {
                    return Err(EINVAL);
                }
                let v = (target + delta) as u32;
                // SAFETY: inside the buffer's mapping (bounded by its size above)
                unsafe { core::ptr::write_unaligned(bo.mem.ptr().add(off as usize) as *mut u32, v) };
                self.i915.as_mut().unwrap().stats.relocs += 1;
            }
        }
        let i = self.i915.as_mut().unwrap();
        // the batch's commands
        let bk = if flags & BATCH_FIRST != 0 { 0 } else { count - 1 };
        let bb = &bos[bk];
        let blen = if len == 0 { bb.size.saturating_sub(start) } else { len };
        if blen == 0 || blen % 4 != 0 || start + blen > bb.size || blen as usize > BATCH_MAX {
            return Err(EINVAL);
        }
        let mut dw = alloc::vec![0u32; blen as usize / 4];
        // SAFETY: inside the batch buffer's mapping (bounded above)
        unsafe { core::ptr::copy_nonoverlapping(bb.mem.ptr().add(start as usize) as *const u32, dw.as_mut_ptr(), dw.len()) };
        if !deps.is_empty() {
            i.stats.deps += 1;
        }
        let s = match i.hw.exec(ctx, &dw, &deps) {
            Ok(s) => s,
            // (the driver went or restarted under the batch: its context's state is gone)
            Err(_) if i.check_restart() => {
                i.files.get_mut(&id).map(|f| f.lost.remove(&user_ctx));
                return Err(EIO);
            }
            Err(e) if e == ENODEV => return Err(EIO),
            Err(e) => {
                // w31-g: one line per context that hung the GPU, naming its process (Mesa
                // makes a new context and goes on; its later batches here fail with EIO)
                if e == -11 {
                    i.backoff = true; // EAGAIN
                }
                if e == EIO && i.hung_named.insert(ctx) {
                    i.stats.banned += 1;
                    let pid = i.files.get(&id).and_then(|f| f.owner.get(&ctx)).copied().unwrap_or_else(|| env.pid());
                    i.notes.push(alloc::format!("[display] i915: GPU hang: a context of process {} (file {}) hung the GPU and is banned: its batches fail with EIO (Mesa makes a new context)", pid, id));
                }
                return Err(e);
            }
        };
        i.stats.execs += 1;
        for bo in &bos {
            // (it came after every other batch on the buffer: its ticket alone says when it
            // is idle)
            i.busy.insert(key(bo), alloc::vec![(s, ctx)]);
        }
        let outs: Vec<u32> = fences.chunks(8).filter(|fe| get32(fe, 4) & 2 != 0).map(|fe| get32(fe, 0)).collect();
        for h in outs {
            if let Some(o) = i.sync_of(id, h) {
                o.fence = Sync::at(s);
            }
        }
        // w31-g: a sync file of this batch (FENCE_OUT)
        if flags & FENCE_OUT != 0 {
            let (fd, slot) = env.install_syncfile(FD_CLOEXEC_FLAG)?;
            let i = self.i915.as_mut().unwrap();
            i.syncfds.insert(slot, SyncFd::File(alloc::vec![s]));
            i.stats.syncfiles_out += 1;
            put32(b, 60, fd as u32);
        }
        // the addresses back to the caller (its next NO_RELOC guesses)
        for (k, va) in vas.iter().enumerate() {
            put64(&mut objs, k * 56 + 24, *va);
        }
        env.copy_out(objs_ptr, &objs)?;
        Ok(0)
    }

    /// The syncobj calls (`nr` 0xBF..0xCF) on render-node file `id`.
    pub(super) fn i915_syncobj(&mut self, env: &dyn Env, id: u32, nr: u64, b: &mut [u8]) -> Result<i64, i64> {
        let now = env.now_ns();
        let i = self.i915.as_mut().ok_or(ENODEV)?;
        i.check_restart();
        i.files.entry(id).or_default();
        match nr {
            0xBF => {
                // CREATE (flag 1: signalled)
                if i.files[&id].sync.len() >= 65536 {
                    return Err(ENOMEM);
                }
                let signalled = get32(b, 4) & 1 != 0;
                let g = i.sync_new(Sync { submitted: signalled, seqs: Vec::new() });
                let f = i.files.get_mut(&id).unwrap();
                f.next_sync += 1;
                let h = f.next_sync;
                f.sync.insert(h, g);
                put32(b, 0, h);
                Ok(0)
            }
            0xC0 => {
                let g = i.files.get_mut(&id).unwrap().sync.remove(&get32(b, 0)).ok_or(EINVAL)?;
                i.sync_unref(g);
                Ok(0)
            }
            0xC4 | 0xC5 => {
                // RESET / SIGNAL: {handles, count}
                let (ptr, n) = (get64(b, 0), get32(b, 8) as usize);
                if n > 4096 {
                    return Err(EINVAL);
                }
                let hs = env.copy_in(ptr, n * 4)?;
                for h in hs.chunks(4) {
                    let o = i.sync_of(id, get32(h, 0)).ok_or(EINVAL)?;
                    o.fence = Sync { submitted: nr == 0xC5, seqs: Vec::new() };
                }
                Ok(0)
            }
            0xC3 => {
                // WAIT: {handles, absolute timeout, count, flags (1 all, 2 for submit), first}
                let (ptr, timeout, n, flags) = (get64(b, 0), get64(b, 8) as i64, get32(b, 16) as usize, get32(b, 20));
                if n == 0 || n > 4096 {
                    return Err(EINVAL);
                }
                // (review 4: a run again waits for the fences the first run took: the
                // objects may be gone, reset or fenced again meanwhile)
                let seqs: Vec<Vec<u32>> = match i.kept_sets(env) {
                    Some(v) if v.len() == n => v,
                    Some(_) => alloc::vec![Vec::new(); n],
                    None => {
                        let hs = env.copy_in(ptr, n * 4)?;
                        let mut seqs: Vec<Vec<u32>> = Vec::with_capacity(n);
                        for h in hs.chunks(4) {
                            let s = i.sync_of(id, get32(h, 0)).map(|o| o.fence.clone()).ok_or(EINVAL)?;
                            if !s.submitted {
                                // (nothing submits on our behalf later: waiting for submit times out)
                                return Err(if flags & 2 != 0 { ETIME } else { EINVAL });
                            }
                            seqs.push(s.seqs);
                        }
                        seqs
                    }
                };
                // (w31-g review 1: an absolute deadline, at most 60 s away; the time left is
                // recomputed at every pass: slices never end the wait early)
                // (review 3: the 60 s from the call's start: runs again after waits outside
                // the lock keep it)
                let start = env.started_ns();
                let deadline = if timeout <= now as i64 { now } else { (timeout as u64).min(start + 60_000_000_000) };
                let all = flags & 1 != 0;
                // w31-g: the scheduler finishes different contexts' tickets in any order: all
                // of them for "all", any one object's for "any" (looked at in short slices)
                loop {
                    let t_now = env.now_ns();
                    let ms = if t_now >= deadline { 0 } else { (deadline - t_now).div_ceil(1_000_000) };
                    let first = seqs.iter().position(|ts| i.all_done(ts));
                    let ok = if all { seqs.iter().all(|ts| i.all_done(ts)) } else { first.is_some() };
                    if ok {
                        put32(b, 24, first.unwrap_or(0) as u32);
                        return Ok(0);
                    }
                    if ms == 0 {
                        return Err(ETIME);
                    }
                    let t = seqs.iter().flatten().copied().find(|&t| !i.done(t)).unwrap_or(0);
                    let slice = if all { ms } else { ms.min(5) };
                    match i.wait_env(env, t, slice) {
                        Ok(()) => {}
                        Err(e) if e == ETIME => {}
                        Err(e) => return i.handed_over(env, Err(e), &seqs),
                    }
                }
            }
            0xC1 => {
                // HANDLE_TO_FD: {handle, flags, fd}; flag 1: a sync file of its fence now
                // (w31-g: else a descriptor of the sync object itself, shared)
                let (h, fl) = (get32(b, 0), get32(b, 4));
                if fl & !1 != 0 {
                    return Err(EINVAL);
                }
                let g = *i.files[&id].sync.get(&h).ok_or(ENOENT)?;
                if fl & 1 != 0 {
                    let fence = i.syncs.get(&g).map(|o| o.fence.clone()).ok_or(ENOENT)?;
                    if !fence.submitted {
                        return Err(EINVAL);
                    }
                    let ts: Vec<u32> = fence.seqs.iter().copied().filter(|&t| !i.done(t)).collect();
                    let (fd, slot) = env.install_syncfile(FD_CLOEXEC_FLAG)?;
                    let i = self.i915.as_mut().unwrap();
                    i.syncfds.insert(slot, SyncFd::File(ts));
                    i.stats.syncfiles_out += 1;
                    put32(b, 8, fd as u32);
                } else {
                    let (fd, slot) = env.install_syncobj(FD_CLOEXEC_FLAG)?;
                    let i = self.i915.as_mut().unwrap();
                    if let Some(o) = i.syncs.get_mut(&g) {
                        o.refs += 1;
                    }
                    i.syncfds.insert(slot, SyncFd::Obj(g));
                    put32(b, 8, fd as u32);
                }
                Ok(0)
            }
            0xC2 => {
                // FD_TO_HANDLE: {handle, flags, fd}; flag 1: the sync file's fence into the
                // existing handle (w31-g: else a new handle on the shared sync object)
                let (h, fl, fd) = (get32(b, 0), get32(b, 4), get32(b, 8));
                if fl & !1 != 0 {
                    return Err(EINVAL);
                }
                let slot = env.syncfile_slot(fd)?;
                match (fl & 1 != 0, i.syncfds.get(&slot).cloned()) {
                    (true, Some(SyncFd::File(ts))) => {
                        let ts: Vec<u32> = ts.into_iter().filter(|&t| !i.done(t)).collect();
                        let o = i.sync_of(id, h).ok_or(ENOENT)?;
                        o.fence = Sync { submitted: true, seqs: ts };
                        i.stats.syncfiles_in += 1;
                        Ok(0)
                    }
                    (false, Some(SyncFd::Obj(g))) => {
                        let o = i.syncs.get_mut(&g).ok_or(EINVAL)?;
                        o.refs += 1;
                        let f = i.files.get_mut(&id).unwrap();
                        f.next_sync += 1;
                        let nh = f.next_sync;
                        f.sync.insert(nh, g);
                        put32(b, 0, nh);
                        Ok(0)
                    }
                    _ => Err(EINVAL),
                }
            }
            _ => Err(EOPNOTSUPP), // timelines
        }
    }

    // w31-g begin: sync files (the descriptors Mesa's EGL_ANDROID_native_fence_sync, KWin and
    // Firefox pass between processes) and DMA-BUF fences
    /// A call on sync or syncobj descriptor `slot` (`SYNC_IOC_MERGE`, `SYNC_IOC_FILE_INFO`).
    pub fn syncfd_ioctl(&mut self, env: &dyn Env, slot: u32, cmd: u64, arg: u64) -> Result<i64, i64> {
        let i = self.i915.as_mut().ok_or(ENODEV)?;
        i.check_restart();
        let mine = i.syncfile(slot);
        match cmd {
            SYNC_IOC_MERGE => {
                // {name[32], fd2, fence (out), flags, pad}
                let mut m = env.copy_in(arg, 48)?;
                let a = mine.ok_or(ENOTTY)?;
                let other = env.syncfile_slot(get32(&m, 32))?;
                let bts = self.i915.as_ref().unwrap().syncfile(other).ok_or(EINVAL)?;
                let mut ts = a;
                ts.extend(bts);
                ts.sort_unstable();
                ts.dedup();
                let (fd, s) = env.install_syncfile(FD_CLOEXEC_FLAG)?;
                let i = self.i915.as_mut().unwrap();
                i.syncfds.insert(s, SyncFd::File(ts));
                put32(&mut m, 36, fd as u32);
                env.copy_out(arg, &m)?;
                Ok(0)
            }
            SYNC_IOC_FILE_INFO => {
                // {name[32], status, flags, num_fences, pad, sync_fence_info}
                let mut m = env.copy_in(arg, 56)?;
                let ts = mine.ok_or(ENOTTY)?;
                if get32(&m, 36) != 0 {
                    return Err(EINVAL);
                }
                let signalled = ts.is_empty();
                m[..32].fill(0);
                m[..10].copy_from_slice(b"i915 fence");
                put32(&mut m, 32, signalled as u32);
                let want = get32(&m, 40) as usize;
                let n = ts.len().max(1);
                if want == 0 {
                    put32(&mut m, 40, n as u32);
                } else {
                    if want < n {
                        return Err(EINVAL);
                    }
                    // one sync_fence_info each: {obj_name[32], driver_name[32], status, flags, timestamp_ns}
                    let ptr = get64(&m, 48);
                    for k in 0..n {
                        let mut e = alloc::vec![0u8; 80];
                        e[..4].copy_from_slice(b"i915");
                        e[32..36].copy_from_slice(b"i915");
                        put32(&mut e, 64, (ts.get(k).is_none()) as u32);
                        env.copy_out(ptr + k as u64 * 80, &e)?;
                    }
                    put32(&mut m, 40, n as u32);
                }
                env.copy_out(arg, &m)?;
                Ok(0)
            }
            _ => Err(ENOTTY),
        }
    }

    /// Whether descriptor `slot` is a sync file now readable (its fence finished).
    pub fn syncfd_ready(&self, slot: u32) -> bool {
        match self.i915.as_ref().and_then(|i| i.syncfds.get(&slot).map(|d| (i, d))) {
            Some((i, SyncFd::File(ts))) => i.all_done(ts),
            Some((_, SyncFd::Obj(_))) => true,
            None => true,
        }
    }

    /// `DMA_BUF_IOCTL_EXPORT_SYNC_FILE` on the buffer behind DMA-BUF `bo`: a sync file of the
    /// render engine's work on it (flags: 1 read, 2 write: both wait for all of it here).
    pub fn dmabuf_export_sync(&mut self, env: &dyn Env, bo: &Arc<Bo>, flags: u32) -> Result<i64, i64> {
        if flags & !3 != 0 || flags == 0 {
            return Err(EINVAL);
        }
        let i = self.i915.as_mut().ok_or(ENOTTY)?;
        i.check_restart();
        let ts = i.bo_busy_all(bo);
        let (fd, slot) = env.install_syncfile(FD_CLOEXEC_FLAG)?;
        let i = self.i915.as_mut().unwrap();
        i.syncfds.insert(slot, SyncFd::File(ts));
        i.stats.syncfiles_out += 1;
        Ok(fd)
    }

    /// `DMA_BUF_IOCTL_IMPORT_SYNC_FILE`: the buffer's later users wait for the sync file too.
    pub fn dmabuf_import_sync(&mut self, env: &dyn Env, bo: &Arc<Bo>, flags: u32, fd: u32) -> Result<i64, i64> {
        if flags & !3 != 0 || flags == 0 {
            return Err(EINVAL);
        }
        let slot = env.syncfile_slot(fd)?;
        let i = self.i915.as_mut().ok_or(ENOTTY)?;
        i.check_restart();
        let ts = i.syncfile(slot).ok_or(EINVAL)?;
        let v = i.busy.entry(key(bo)).or_default();
        for t in ts {
            if !v.iter().any(|&(x, _)| x == t) {
                v.push((t, 0));
            }
        }
        i.stats.syncfiles_in += 1;
        Ok(0)
    }

    /// w31-g: sync files whose fences finished since the last look (they become readable),
    /// and whether some still wait (the screen thread then looks again soon).
    pub fn syncfiles_due(&mut self) -> (Vec<u32>, bool) {
        match self.i915.as_mut() {
            Some(i) => {
                i.check_restart();
                i.syncfiles_signalled()
            }
            None => (Vec::new(), false),
        }
    }

    /// w31-g: a sync or syncobj descriptor went.
    pub fn syncfd_closed(&mut self, slot: u32) {
        if let Some(i) = self.i915.as_mut() {
            i.syncfd_closed(slot);
        }
    }
    // w31-g end
}
