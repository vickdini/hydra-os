//! End to end: display-server's i915 render node (`kms.rs` + `i915.rs`) on the driver's
//! render engine (`engine.rs`) on the model GPU. The calls crocus makes, in its order:
//! VERSION, GETPARAM, QUERY, GEM_CREATE, CONTEXT_CREATE, MMAP_OFFSET, SYNCOBJ_CREATE,
//! EXECBUFFER2 with relocations and a fence array, SYNCOBJ_WAIT, BUSY, WAIT,
//! GET_RESET_STATS; a refused batch; a hang; closing the file.

use std::cell::Cell;
use std::sync::{Arc, Mutex};

use crate::engine::{Engine, Plat};
use crate::gtt::Space;
use crate::kms::i915::I915Hw;
use crate::kms::*;
use crate::model::Gpu;
use crate::render::*;

struct Shared {
    e: Engine,
    g: Gpu,
    /// The driver's run (a restart: a new engine, a new number); `down`: no driver answers.
    inst: u64,
    down: bool,
    /// Waits give up at once (a hang the driver has not reset within the caller's wait).
    slow_reset: bool,
    /// w31-g: the dependencies each batch came with; the priorities set; no pumping on looks.
    deps_seen: Vec<Vec<u32>>,
    prios: Vec<(u32, i32)>,
    frozen: bool,
    /// w31-g review 1: the next waits answer ETIME at once (a slice that ended early).
    early_etime: u32,
    /// The first wait that is not answered early lets a busy GPU run again.
    release_on_wait: bool,
    /// The driver refuses to free address spaces (a batch of theirs still runs).
    vm_free_fails: bool,
    /// w31-g review 3: the non-waiting frees asked for.
    try_frees: u32,
}

struct ModelHw(Arc<Mutex<Shared>>);

fn err(e: crate::engine::Err) -> i64 {
    match e {
        crate::engine::Err::Banned => -5,
        crate::engine::Err::Refused(_) => -13,
        crate::engine::Err::Timeout => -62,
        crate::engine::Err::NotFound => -2,
        _ => -22,
    }
}

impl I915Hw for ModelHw {
    fn instance(&self) -> u64 {
        self.0.lock().unwrap().inst
    }
    fn vm_new(&mut self) -> Result<u32, i64> {
        let s = &mut *self.0.lock().unwrap();
        if s.down {
            return Err(-19);
        }
        s.e.vm_new(&mut s.g).map_err(err)
    }
    fn vm_free(&mut self, vm: u32) -> Result<(), i64> {
        let s = &mut *self.0.lock().unwrap();
        if s.vm_free_fails {
            return Err(-62);
        }
        s.e.vm_free(&mut s.g, vm).map_err(err)
    }
    fn vm_try_free(&mut self, vm: u32) -> Result<(), i64> {
        let s = &mut *self.0.lock().unwrap();
        s.try_frees += 1;
        if s.vm_free_fails {
            return Err(-11);
        }
        s.e.vm_free_now(&mut s.g, vm).map_err(err)
    }
    fn ctx_new(&mut self, vm: u32) -> Result<u32, i64> {
        let s = &mut *self.0.lock().unwrap();
        if s.down {
            return Err(-19);
        }
        s.e.ctx_new(&mut s.g, vm).map_err(err)
    }
    fn ctx_free(&mut self, ctx: u32) -> Result<(), i64> {
        let s = &mut *self.0.lock().unwrap();
        s.e.ctx_free(&mut s.g, ctx).map_err(err)
    }
    fn ctx_resets(&mut self, ctx: u32) -> Result<(u32, u32), i64> {
        self.0.lock().unwrap().e.ctx_resets(ctx).ok_or(-2)
    }
    fn map(&mut self, vm: u32, va: u64, dev: u64, len: u64, cached: bool) -> Result<(), i64> {
        let s = &mut *self.0.lock().unwrap();
        s.e.map(&mut s.g, vm, va, dev, len, cached).map_err(err)
    }
    fn unmap(&mut self, vm: u32, va: u64) -> Result<(), i64> {
        let s = &mut *self.0.lock().unwrap();
        s.e.unmap(&mut s.g, vm, va).map_err(err)
    }
    fn exec(&mut self, ctx: u32, batch: &[u32], deps: &[u32]) -> Result<u32, i64> {
        // as the driver: a checked shadow in the global GTT, started with privileges
        let s = &mut *self.0.lock().unwrap();
        if s.down {
            return Err(-19);
        }
        s.e.ctx_vm(ctx).ok_or(-2)?;
        s.deps_seen.push(deps.to_vec());
        let (_, g, _) = s.e.shadow_batch(&mut s.g, batch).map_err(err)?;
        s.e.submit_checked_after(&mut s.g, ctx, g, deps).map_err(err)
    }
    fn done(&self, t: u32) -> bool {
        // (the driver's loop fills the ring every 10 ms: here at every look)
        let s = &mut *self.0.lock().unwrap();
        if !s.frozen {
            s.e.pump(&mut s.g);
        }
        s.e.ticket_done(&mut s.g, t)
    }
    fn ctx_priority(&mut self, ctx: u32, prio: i32) -> Result<(), i64> {
        let s = &mut *self.0.lock().unwrap();
        s.prios.push((ctx, prio));
        s.e.ctx_set_priority(ctx, prio).map_err(err)
    }
    fn wait(&mut self, seqno: u32, ms: u64) -> Result<(), i64> {
        let s = &mut *self.0.lock().unwrap();
        if s.slow_reset {
            return Err(-62);
        }
        if s.early_etime > 0 {
            s.early_etime -= 1;
            return Err(-62);
        }
        if s.release_on_wait {
            s.release_on_wait = false;
            s.g.busy_forever = false;
        }
        s.e.wait(&mut s.g, seqno, ms).map_err(err)
    }
    fn timestamp(&mut self) -> Result<u64, i64> {
        Ok(12345)
    }
}

/// Buffers in host memory, registered with the model at their device addresses.
struct Mem {
    data: Box<[u8]>,
    dev: u64,
}
unsafe impl Send for Mem {}
unsafe impl Sync for Mem {}
impl BoMem for Mem {
    fn ptr(&self) -> *mut u8 {
        self.data.as_ptr() as *mut u8
    }
    fn handle(&self) -> u32 {
        1
    }
    fn dev_addr(&self) -> Option<u64> {
        Some(self.dev)
    }
}

struct TEnv {
    hw: Arc<Mutex<Shared>>,
    n: Cell<u64>,
    /// w31-g: the descriptors made: (fd, slot, kind: 0 DMA-BUF, 1 sync/syncobj).
    fds: std::cell::RefCell<Vec<(i64, u32, u8)>>,
    /// w31-g review 3: the caller waits without the KMS lock (`drm_call`'s EDEFER).
    defer: Cell<bool>,
    deferred: Cell<Option<Defer>>,
    started: Cell<u64>,
    kept: std::cell::RefCell<Option<(u64, Vec<Vec<u32>>)>>,
    again: Cell<bool>,
}

impl TEnv {
    /// w31-g review 4: a new call (drm_call makes a new environment for each).
    fn fresh(&self) {
        self.started.set(0);
        self.deferred.set(None);
        *self.kept.borrow_mut() = None;
        self.again.set(false);
    }
}

impl TEnv {
    fn install(&self, kind: u8) -> (i64, u32) {
        let mut f = self.fds.borrow_mut();
        let n = f.len() as i64;
        f.push((100 + n, 1000 + n as u32, kind));
        (100 + n, 1000 + n as u32)
    }
    fn slot_of(&self, fd: u32, kind: u8) -> Result<u32, i64> {
        self.fds.borrow().iter().find(|x| x.0 == fd as i64).map(|x| if x.2 == kind { Ok(x.1) } else { Err(-22) }).unwrap_or(Err(-9))
    }
}

impl Env for TEnv {
    fn copy_in(&self, ptr: u64, len: usize) -> Result<Vec<u8>, i64> {
        Ok(unsafe { core::slice::from_raw_parts(ptr as *const u8, len) }.to_vec())
    }
    fn copy_out(&self, ptr: u64, data: &[u8]) -> Result<(), i64> {
        unsafe { core::ptr::copy_nonoverlapping(data.as_ptr(), ptr as *mut u8, data.len()) };
        Ok(())
    }
    fn new_mem(&self, size: u64) -> Result<Box<dyn BoMem>, i64> {
        let i = self.n.get();
        self.n.set(i + 1);
        let m = Mem { data: vec![0u8; size as usize].into_boxed_slice(), dev: 0x40_0000_0000 + (i << 24) };
        self.hw.lock().unwrap().g.ext.push((m.dev, m.data.as_ptr() as *mut u8, size));
        Ok(Box::new(m))
    }
    fn install_dmabuf(&self, _flags: u32, _size: u64) -> Result<(i64, u32), i64> {
        Ok(self.install(0))
    }
    fn dmabuf_slot(&self, fd: u32) -> Result<u32, i64> {
        self.slot_of(fd, 0)
    }
    fn install_syncfile(&self, _flags: u32) -> Result<(i64, u32), i64> {
        Ok(self.install(1))
    }
    fn install_syncobj(&self, _flags: u32) -> Result<(i64, u32), i64> {
        Ok(self.install(1))
    }
    fn syncfile_slot(&self, fd: u32) -> Result<u32, i64> {
        self.slot_of(fd, 1)
    }
    fn pid(&self) -> u64 {
        4242
    }
    fn privileged(&self) -> bool {
        false
    }
    fn now_ns(&self) -> u64 {
        // (w31-g review 1: the model's clock, so deadlines pass as the model GPU waits)
        1_000_000_000 + self.hw.lock().unwrap().g.now * 1000
    }
    fn started_ns(&self) -> u64 {
        if self.started.get() == 0 {
            self.started.set(self.now_ns());
        }
        self.started.get()
    }
    fn defer_wait(&self, t: u32, ms: u64) -> bool {
        if self.defer.get() {
            self.deferred.set(Some(Defer { t, ms, run: 0, busy: false }));
            self.again.set(true);
        }
        self.defer.get()
    }
    fn kept_waits(&self) -> Option<(u64, Vec<Vec<u32>>)> {
        self.kept.borrow().clone()
    }
    fn keep_waits(&self, run: u64, sets: Vec<Vec<u32>>) {
        *self.kept.borrow_mut() = Some((run, sets));
    }
    fn again(&self) -> bool {
        self.again.get()
    }
}

fn ioc(size: usize, nr: u64) -> u64 {
    3 << 30 | (size as u64) << 16 | 0x64 << 8 | nr
}

fn setup() -> (Kms, TEnv, Arc<Mutex<Shared>>) {
    let mut g = Gpu::new();
    let e = Engine::new(&mut g, Space::new(512 << 20, 640 << 20)).unwrap();
    let hw = Arc::new(Mutex::new(Shared { e, g, inst: 1, down: false, slow_reset: false, deps_seen: Vec::new(), prios: Vec::new(), frozen: false, early_etime: 0, release_on_wait: false, vm_free_fails: false, try_frees: 0 }));
    let (screen, _view) = crate::fakes::FakeScreen::new(64, 32, false);
    let mut k = Kms::new(screen, String::from("0000:00:02.0"), 60_000);
    k.set_i915(Box::new(ModelHw(hw.clone())), 0x0A26, 9);
    k.open_render(7);
    (k, TEnv { hw: hw.clone(), n: Cell::new(0), fds: Default::default(), defer: Cell::new(false), deferred: Cell::new(None), started: Cell::new(0), kept: Default::default(), again: Cell::new(false) }, hw)
}

fn call(k: &mut Kms, env: &TEnv, nr: u64, b: &mut [u8]) -> i64 {
    k.ioctl(env, 7, ioc(b.len(), nr), b.as_mut_ptr() as u64)
}

fn p32(b: &mut [u8], o: usize, v: u32) {
    b[o..o + 4].copy_from_slice(&v.to_le_bytes());
}
fn p64(b: &mut [u8], o: usize, v: u64) {
    b[o..o + 8].copy_from_slice(&v.to_le_bytes());
}
fn g32(b: &[u8], o: usize) -> u32 {
    u32::from_le_bytes(b[o..o + 4].try_into().unwrap())
}
fn g64(b: &[u8], o: usize) -> u64 {
    u64::from_le_bytes(b[o..o + 8].try_into().unwrap())
}

fn create(k: &mut Kms, env: &TEnv, size: u64) -> u32 {
    let mut b = [0u8; 16];
    p64(&mut b, 0, size);
    assert_eq!(call(k, env, 0x5b, &mut b), 0);
    g32(&b, 8)
}

fn ptr(k: &Kms, h: u32) -> *mut u8 {
    k.files.get(&7).unwrap().handles.get(&h).unwrap().mem.ptr()
}

fn put_dwords(p: *mut u8, d: &[u32]) {
    for (i, v) in d.iter().enumerate() {
        unsafe { core::ptr::write_unaligned(p.add(i * 4) as *mut u32, *v) };
    }
}

/// EXECBUFFER2 of `objs` (handle, relocations), batch first, handle LUT, with a fence array.
fn exec(k: &mut Kms, env: &TEnv, ctx: u32, objs: &[(u32, Vec<[u8; 32]>)], fences: &[(u32, u32)], len: u32) -> (i64, Vec<u8>) {
    exec_on(k, env, 7, ctx, objs, fences, len)
}

/// [`exec`] on file `file`.
fn exec_on(k: &mut Kms, env: &TEnv, file: u32, ctx: u32, objs: &[(u32, Vec<[u8; 32]>)], fences: &[(u32, u32)], len: u32) -> (i64, Vec<u8>) {
    let mut o = vec![0u8; objs.len() * 56];
    let relocs: Vec<Vec<u8>> = objs.iter().map(|(_, r)| r.concat()).collect();
    for (i, (h, r)) in objs.iter().enumerate() {
        p32(&mut o, i * 56, *h);
        p32(&mut o, i * 56 + 4, r.len() as u32);
        p64(&mut o, i * 56 + 8, relocs[i].as_ptr() as u64);
    }
    let mut f = vec![0u8; fences.len() * 8];
    for (i, (h, fl)) in fences.iter().enumerate() {
        p32(&mut f, i * 8, *h);
        p32(&mut f, i * 8 + 4, *fl);
    }
    let mut b = [0u8; 64];
    p64(&mut b, 0, o.as_ptr() as u64);
    p32(&mut b, 8, objs.len() as u32);
    p32(&mut b, 16, len);
    p32(&mut b, 28, fences.len() as u32);
    p64(&mut b, 32, f.as_ptr() as u64);
    p64(&mut b, 40, 1 | 1 << 11 | 1 << 12 | 1 << 18 | if fences.is_empty() { 0 } else { 1 << 19 });
    p64(&mut b, 48, ctx as u64);
    let r = k.ioctl(env, file, ioc(b.len(), 0x69), b.as_mut_ptr() as u64);
    (r, o)
}

fn reloc(target: u32, delta: u32, offset: u64, presumed: u64) -> [u8; 32] {
    let mut r = [0u8; 32];
    p32(&mut r, 0, target);
    p32(&mut r, 4, delta);
    p64(&mut r, 8, offset);
    p64(&mut r, 16, presumed);
    r
}

#[test]
fn crocus_like_session() {
    let (mut k, env, hw) = setup();
    // VERSION: i915
    let mut name = [0u8; 16];
    let mut v = [0u8; 64];
    p64(&mut v, 16, name.len() as u64);
    p64(&mut v, 24, name.as_mut_ptr() as u64);
    assert_eq!(call(&mut k, &env, 0x00, &mut v), 0);
    assert_eq!(&name[..4], b"i915");
    // GETPARAM: chipset, timestamp frequency, mmap version; an unknown one
    for (param, want) in [(4u32, 0x0A26i32), (32, 9), (51, 12_500_000), (40, 4)] {
        let mut out = 0i32;
        let mut b = [0u8; 16];
        p32(&mut b, 0, param);
        p64(&mut b, 8, &mut out as *mut i32 as u64);
        assert_eq!(call(&mut k, &env, 0x46, &mut b), 0);
        assert_eq!(out, want);
    }
    let mut b = [0u8; 16];
    p32(&mut b, 0, 46);
    assert_eq!(call(&mut k, &env, 0x46, &mut b), -22);
    // QUERY: the item says "not supported"
    let mut item = [0u8; 24];
    p64(&mut item, 0, 1);
    let mut q = [0u8; 16];
    p32(&mut q, 0, 1);
    p64(&mut q, 8, item.as_mut_ptr() as u64);
    assert_eq!(call(&mut k, &env, 0x79, &mut q), 0);
    assert_eq!(g32(&item, 8) as i32, -22);
    // buffers, a context, a syncobj
    let batch = create(&mut k, &env, 4096);
    let data = create(&mut k, &env, 8192);
    let mut c = [0u8; 8];
    assert_eq!(call(&mut k, &env, 0x6d, &mut c), 0);
    let ctx = g32(&c, 0);
    assert_eq!(ctx, 1);
    let mut m = [0u8; 32];
    p32(&mut m, 0, data);
    assert_eq!(call(&mut k, &env, 0x64, &mut m), 0);
    assert!(g64(&m, 8) % 4096 == 0);
    let mut sy = [0u8; 8];
    assert_eq!(k.ioctl(&env, 7, ioc(8, 0xBF), sy.as_mut_ptr() as u64), 0);
    let sync = g32(&sy, 0);
    // a batch that stores through a relocated address
    put_dwords(ptr(&k, batch), &[MI_STORE_DWORD_IMM, 0, 0, 0xABCD, MI_BATCH_BUFFER_END, 0]);
    let (r, objs) = exec(&mut k, &env, ctx, &[(batch, vec![reloc(1, 0x10, 8, 0)]), (data, vec![])], &[(sync, 2)], 24);
    assert_eq!(r, 0);
    let data_va = g64(&objs, 56 + 24);
    assert!(data_va >= 1 << 20 && data_va % 4096 == 0);
    // the fence, then the data
    let mut handles = [sync];
    let mut w = [0u8; 40];
    p64(&mut w, 0, handles.as_mut_ptr() as u64);
    p64(&mut w, 8, i64::MAX as u64);
    p32(&mut w, 16, 1);
    p32(&mut w, 20, 1);
    assert_eq!(k.ioctl(&env, 7, ioc(40, 0xC3), w.as_mut_ptr() as u64), 0);
    assert_eq!(unsafe { core::ptr::read_unaligned(ptr(&k, data).add(0x10) as *const u32) }, 0xABCD);
    // BUSY and WAIT: idle
    let mut bz = [0u8; 8];
    p32(&mut bz, 0, data);
    assert_eq!(call(&mut k, &env, 0x57, &mut bz), 0);
    assert_eq!(g32(&bz, 4), 0);
    let mut wt = [0u8; 16];
    p32(&mut wt, 0, data);
    p64(&mut wt, 8, 0);
    assert_eq!(call(&mut k, &env, 0x6c, &mut wt), 0);
    // again with the right guess: no relocation written
    let relocs = k.i915_stats().relocs;
    put_dwords(ptr(&k, batch), &[MI_STORE_DWORD_IMM, 0, data_va as u32 + 0x20, 0x1234, MI_BATCH_BUFFER_END, 0]);
    let (r, _) = exec(&mut k, &env, ctx, &[(batch, vec![reloc(1, 0x20, 8, data_va)]), (data, vec![])], &[], 24);
    assert_eq!(r, 0);
    assert_eq!(k.i915_stats().relocs, relocs);
    assert_eq!(unsafe { core::ptr::read_unaligned(ptr(&k, data).add(0x20) as *const u32) }, 0x1234);
    // a refused batch: -EACCES, nothing runs
    put_dwords(ptr(&k, batch), &[MI_STORE_DWORD_IMM | MI_GLOBAL_GTT, 0, 0x1000, 1, MI_BATCH_BUFFER_END, 0]);
    let (r, _) = exec(&mut k, &env, ctx, &[(batch, vec![])], &[], 24);
    assert_eq!(r, -13);
    // reset stats: nothing so far
    let mut rs = [0u8; 24];
    p32(&mut rs, 0, ctx);
    assert_eq!(call(&mut k, &env, 0x72, &mut rs), 0);
    assert_eq!((g32(&rs, 12), g32(&rs, 16)), (0, 0));
    // a jump to another batch is refused too (crocus never chains)
    let lp = create(&mut k, &env, 4096);
    put_dwords(ptr(&k, lp), &[MI_BB_START | BB_PPGTT_HSW | BB_NON_SECURE_HSW, 0, MI_BATCH_BUFFER_END, 0]);
    let (r, _) = exec(&mut k, &env, ctx, &[(lp, vec![])], &[], 16);
    assert_eq!(r, -13);
    // GEM_CLOSE of the data buffer unbinds it (its address is free again)
    let binds = k.i915_stats().binds;
    let mut gc = [0u8; 8];
    p32(&mut gc, 0, data);
    assert_eq!(call(&mut k, &env, 0x09, &mut gc), 0);
    let d2 = create(&mut k, &env, 8192);
    put_dwords(ptr(&k, batch), &[MI_STORE_DWORD_IMM, 0, 0, 7, MI_BATCH_BUFFER_END, 0]);
    let (r, objs) = exec(&mut k, &env, ctx, &[(batch, vec![reloc(1, 0, 8, 0)]), (d2, vec![])], &[], 24);
    assert_eq!(r, 0);
    assert_eq!(g64(&objs, 56 + 24), data_va, "the freed address is used again");
    assert_eq!(k.i915_stats().binds, binds + 1);
    // CONTEXT_DESTROY, then closing the file frees the space
    let mut cd = [0u8; 8];
    p32(&mut cd, 0, ctx);
    assert_eq!(call(&mut k, &env, 0x6e, &mut cd), 0);
    assert_eq!(call(&mut k, &env, 0x6e, &mut cd), -2);
    k.close(7);
    assert!(hw.lock().unwrap().g.bad_commands.is_empty());
}

#[test]
fn a_hang_through_the_render_node() {
    let (mut k, env, hw) = setup();
    let batch = create(&mut k, &env, 4096);
    let mut c = [0u8; 8];
    assert_eq!(call(&mut k, &env, 0x6d, &mut c), 0);
    let ctx = g32(&c, 0);
    put_dwords(ptr(&k, batch), &[MI_BATCH_BUFFER_END, 0]);
    let (r, _) = exec(&mut k, &env, ctx, &[(batch, vec![])], &[], 8);
    assert_eq!(r, 0);
    // hang the engine as a hardware fault would: the ring stops with work queued (the
    // checker refuses the loops a program could write)
    {
        let s = &mut *hw.lock().unwrap();
        s.g.w32(RCS_BASE + RING_MI_MODE, masked_on(MI_MODE_STOP_RING));
    }
    let (r, _) = exec(&mut k, &env, ctx, &[(batch, vec![])], &[], 8);
    assert_eq!(r, 0);
    let mut wt = [0u8; 16];
    p32(&mut wt, 0, batch);
    p64(&mut wt, 8, u64::MAX); // forever
    assert_eq!(call(&mut k, &env, 0x6c, &mut wt), 0, "the reset ends the wait");
    let mut rs = [0u8; 24];
    p32(&mut rs, 0, ctx);
    assert_eq!(call(&mut k, &env, 0x72, &mut rs), 0);
    assert_eq!(g32(&rs, 12), 1, "batch_active: the context's batch was running");
    let (r, _) = exec(&mut k, &env, ctx, &[(batch, vec![])], &[], 8);
    assert_eq!(r, -5, "banned");
    // a new context works
    let mut c2 = [0u8; 8];
    assert_eq!(call(&mut k, &env, 0x6d, &mut c2), 0);
    let (r, _) = exec(&mut k, &env, g32(&c2, 0), &[(batch, vec![])], &[], 8);
    assert_eq!(r, 0);
}

#[test]
fn bad_calls_are_refused() {
    let (mut k, env, _hw) = setup();
    let batch = create(&mut k, &env, 4096);
    // unknown handle, unknown context, the blitter ring, out fences, a batch past the end
    let (r, _) = exec(&mut k, &env, 0, &[(999, vec![])], &[], 8);
    assert_eq!(r, -2);
    let (r, _) = exec(&mut k, &env, 42, &[(batch, vec![])], &[], 8);
    assert_eq!(r, -2);
    let (r, _) = exec(&mut k, &env, 0, &[(batch, vec![])], &[], 8192);
    assert_eq!(r, -22);
    // a relocation outside the buffer
    put_dwords(ptr(&k, batch), &[MI_BATCH_BUFFER_END, 0]);
    let (r, _) = exec(&mut k, &env, 0, &[(batch, vec![reloc(0, 0, 4096, 0)])], &[], 8);
    assert_eq!(r, -22);
    // REG_READ only the timestamp
    let mut rr = [0u8; 16];
    p64(&mut rr, 0, 0x2358 | 1);
    assert_eq!(call(&mut k, &env, 0x71, &mut rr), 0);
    assert_eq!(g64(&rr, 8), 12345);
    p64(&mut rr, 0, 0x2034);
    assert_eq!(call(&mut k, &env, 0x71, &mut rr), -22);
    // syncobj wait on one never submitted
    let mut sy = [0u8; 8];
    assert_eq!(k.ioctl(&env, 7, ioc(8, 0xBF), sy.as_mut_ptr() as u64), 0);
    let mut hs = [g32(&sy, 0)];
    let mut w = [0u8; 40];
    p64(&mut w, 0, hs.as_mut_ptr() as u64);
    p32(&mut w, 16, 1);
    assert_eq!(k.ioctl(&env, 7, ioc(40, 0xC3), w.as_mut_ptr() as u64), -22);
    // the default context (0) is made on first use
    let (r, _) = exec(&mut k, &env, 0, &[(batch, vec![])], &[], 8);
    assert_eq!(r, 0);
    // step 4: the card node speaks i915 too (KWin's GBM and EGL on crocus), but GETFB2
    // (0xCE) stays KMS's there
    k.open(8);
    let mut b = [0u8; 16];
    p64(&mut b, 0, 4096);
    assert_eq!(k.ioctl(&env, 8, ioc(16, 0x5b), b.as_mut_ptr() as u64), 0);
    let mut f2 = [0u8; 104];
    assert_eq!(k.ioctl(&env, 8, ioc(104, 0xCE), f2.as_mut_ptr() as u64), -2, "GETFB2 of no framebuffer: ENOENT, not a syncobj call");
}

// ---------------------------------------------------------------- step 4: KWin on crocus

#[derive(Debug, Clone, PartialEq)]
enum Shown {
    Create { res: u32, format: u32 },
    Present { res: u32 },
}

/// The Intel display as display-server sees it (`GPU_F_CPU_FLUSH`), recording its calls.
struct RecGpu(Arc<Mutex<Vec<Shown>>>);

impl crate::kms::Gpu for RecGpu {
    fn create(&mut self, res: u32, _w: u32, _h: u32, format: u32, _addr: u64) -> Result<(), i64> {
        self.0.lock().unwrap().push(Shown::Create { res, format });
        Ok(())
    }
    fn destroy(&mut self, _res: u32) -> Result<(), i64> {
        Ok(())
    }
    fn present(&mut self, res: u32, _xy: (u32, u32), _wh: (u32, u32), _d: (u32, u32, u32, u32)) -> Result<(), i64> {
        self.0.lock().unwrap().push(Shown::Present { res });
        Ok(())
    }
    fn cursor(&mut self, _res: u32, _x: i32, _y: i32, _hot: (u32, u32), _changed: bool) -> Result<(), i64> {
        Ok(())
    }
    fn gen(&self) -> u64 {
        0
    }
    fn cpu_flush(&self) -> bool {
        true
    }
}

/// The raw PPGTT entry of `va` in the space the engine ran last.
fn pte_of(hw: &Arc<Mutex<Shared>>, va: u64) -> u32 {
    let s = hw.lock().unwrap();
    let first = (s.g.regs.get(&(RCS_BASE + RING_PP_DIR_BASE)).copied().unwrap_or(0) >> 16) * 64 / 4;
    let pde = s.g.regs.get(&(crate::engine::GTT_REGS + (first + (va as u32 >> 22)) * 4)).copied().unwrap_or(0);
    let pt = pde_addr(pde).unwrap();
    s.g.rd(pt + ((va >> 12) & 0x3FF) * 4)
}

#[test]
fn kwin_shows_a_buffer_crocus_drew() {
    let (mut k, env, hw) = setup();
    let shown = Arc::new(Mutex::new(Vec::new()));
    k.set_gpu(Box::new(RecGpu(shown.clone())), vec![(64, 32)], Vec::new());
    // KWin opens the card node (master): it speaks i915
    k.open(8);
    let mut name = [0u8; 16];
    let mut v = [0u8; 64];
    p64(&mut v, 16, name.len() as u64);
    p64(&mut v, 24, name.as_mut_ptr() as u64);
    assert_eq!(k.ioctl(&env, 8, ioc(64, 0x00), v.as_mut_ptr() as u64), 0);
    assert_eq!(&name[..4], b"i915");
    // GBM's scanout buffer: GEM_CREATE + SET_TILING X (128 x 32 pixels, pitch 512)
    let mut c = [0u8; 16];
    p64(&mut c, 0, 512 * 32);
    assert_eq!(k.ioctl(&env, 8, ioc(16, 0x5b), c.as_mut_ptr() as u64), 0);
    let fbh = g32(&c, 8);
    let mut t = [0u8; 16];
    p32(&mut t, 0, fbh);
    p32(&mut t, 4, 1);
    p32(&mut t, 8, 512);
    assert_eq!(k.ioctl(&env, 8, ioc(16, 0x61), t.as_mut_ptr() as u64), 0);
    // and a batch buffer; KWin draws into the scanout buffer (bound cached so far)
    let mut c = [0u8; 16];
    p64(&mut c, 0, 4096);
    assert_eq!(k.ioctl(&env, 8, ioc(16, 0x5b), c.as_mut_ptr() as u64), 0);
    let bb = g32(&c, 8);
    let bp = k.files.get(&8).unwrap().handles.get(&bb).unwrap().mem.ptr();
    put_dwords(bp, &[MI_STORE_DWORD_IMM, 0, 0, 0x00FF_00FF, MI_BATCH_BUFFER_END, 0]);
    let (r, objs) = exec_on(&mut k, &env, 8, 0, &[(bb, vec![reloc(1, 0, 8, 0)]), (fbh, vec![])], &[], 24);
    assert_eq!(r, 0);
    let va = g64(&objs, 56 + 24);
    assert_eq!(pte_of(&hw, va) & 0x4, 0x4, "an ordinary buffer: cached in the LLC");
    // ADDFB2 without modifiers: X-tiled from SET_TILING, made uncached, resource tiled
    let mut f = [0u8; 104];
    p32(&mut f, 4, 128);
    p32(&mut f, 8, 32);
    p32(&mut f, 12, u32::from_le_bytes(*b"XR24"));
    p32(&mut f, 20, fbh);
    p32(&mut f, 36, 512);
    assert_eq!(k.ioctl(&env, 8, ioc(104, 0xB8), f.as_mut_ptr() as u64), 0);
    let fb = g32(&f, 0);
    let res = match shown.lock().unwrap().last().cloned() {
        Some(Shown::Create { res, format }) => {
            assert_eq!(format & crate::proto::GPU_RES_X_TILED, crate::proto::GPU_RES_X_TILED);
            res
        }
        x => panic!("no resource: {x:?}"),
    };
    assert_eq!(k.i915_stats().scanouts, 1);
    let (r, _) = exec_on(&mut k, &env, 8, 0, &[(bb, vec![reloc(1, 0, 8, va)]), (fbh, vec![])], &[], 24);
    assert_eq!(r, 0);
    assert_eq!(pte_of(&hw, va) & 0x4, 0, "a shown buffer: uncached (the display engine does not see the LLC)");
    // a buffer of the wrong pitch cannot be shown tiled
    let mut c = [0u8; 16];
    p64(&mut c, 0, 300 * 4 * 32);
    assert_eq!(k.ioctl(&env, 8, ioc(16, 0x5b), c.as_mut_ptr() as u64), 0);
    let odd = g32(&c, 8);
    p32(&mut t, 0, odd);
    p32(&mut t, 8, 1200);
    assert_eq!(k.ioctl(&env, 8, ioc(16, 0x61), t.as_mut_ptr() as u64), 0);
    let mut f2 = f;
    p32(&mut f2, 4, 300);
    p32(&mut f2, 20, odd);
    p32(&mut f2, 36, 1200);
    assert_eq!(k.ioctl(&env, 8, ioc(104, 0xB8), f2.as_mut_ptr() as u64), -22);
    // the flip waits while the render engine still draws the picture (the ring stopped)
    {
        let s = &mut *hw.lock().unwrap();
        s.g.w32(RCS_BASE + RING_MI_MODE, masked_on(MI_MODE_STOP_RING));
    }
    let (r, _) = exec_on(&mut k, &env, 8, 0, &[(bb, vec![reloc(1, 0, 8, va)]), (fbh, vec![])], &[], 24);
    assert_eq!(r, 0);
    shown.lock().unwrap().clear();
    let flushes = FLUSH_N.load(std::sync::atomic::Ordering::SeqCst);
    let mut pf = [0u8; 24];
    p32(&mut pf, 0, CRTC_ID);
    p32(&mut pf, 4, fb);
    p32(&mut pf, 8, 1);
    assert_eq!(k.ioctl(&env, 8, ioc(24, 0xB0), pf.as_mut_ptr() as u64), 0);
    assert!(k.copy_band(), "waits for the batch");
    assert!(k.copy_deadline(0) > 1);
    assert!(shown.lock().unwrap().is_empty(), "nothing shown before the picture is done");
    assert_eq!(k.i915_stats().flip_waits, 1);
    // the batch ends: the picture goes out, with no CPU flush (uncached)
    {
        let s = &mut *hw.lock().unwrap();
        s.g.w32(RCS_BASE + RING_MI_MODE, masked_off(MI_MODE_STOP_RING));
        s.g.run(1000);
    }
    assert!(!k.copy_band());
    assert_eq!(shown.lock().unwrap().as_slice(), &[Shown::Present { res }]);
    assert_eq!(FLUSH_N.load(std::sync::atomic::Ordering::SeqCst), flushes, "no CPU flush for a buffer the GPU drew");
    assert_eq!(k.copy_deadline(0), 1);
}

/// The driver restarts (`service kill intel_gpu`, NUC run B): a new engine with nothing of
/// the old one. KWin's crocus must go on: its context's next batch fails with EIO (crocus
/// makes a new context and sends its state again), GET_RESET_STATS reports the reset, the
/// old fences are done, buffers keep their contents and get addresses again; a file opened
/// after the restart works at once; while the driver is down, CONTEXT_CREATE still works
/// and batches fail with EIO (never what makes crocus abort).
fn restart(hw: &Arc<Mutex<Shared>>) {
    let s = &mut *hw.lock().unwrap();
    s.e = Engine::new(&mut s.g, Space::new(512 << 20, 640 << 20)).unwrap();
    s.inst += 1;
}

#[test]
fn crocus_goes_on_after_the_driver_restarts() {
    let (mut k, env, hw) = setup();
    let batch = create(&mut k, &env, 4096);
    let data = create(&mut k, &env, 8192);
    let mut c = [0u8; 8];
    assert_eq!(call(&mut k, &env, 0x6d, &mut c), 0);
    let ctx = g32(&c, 0);
    let mut sy = [0u8; 8];
    assert_eq!(k.ioctl(&env, 7, ioc(8, 0xBF), sy.as_mut_ptr() as u64), 0);
    let sync = g32(&sy, 0);
    put_dwords(ptr(&k, batch), &[MI_STORE_DWORD_IMM, 0, 0, 0x1111, MI_BATCH_BUFFER_END, 0]);
    let (r, objs) = exec(&mut k, &env, ctx, &[(batch, vec![reloc(1, 0x10, 8, 0)]), (data, vec![])], &[(sync, 2)], 24);
    assert_eq!(r, 0);
    let va = g64(&objs, 56 + 24);
    // the default context too
    put_dwords(ptr(&k, batch), &[MI_STORE_DWORD_IMM, 0, 0, 0x2222, MI_BATCH_BUFFER_END, 0]);
    assert_eq!(exec(&mut k, &env, 0, &[(batch, vec![reloc(1, 0x14, 8, 0)]), (data, vec![])], &[], 24).0, 0);

    restart(&hw);
    // old fences: done at once (the new engine counts from 0)
    let mut handles = [sync];
    let mut w = [0u8; 40];
    p64(&mut w, 0, handles.as_mut_ptr() as u64);
    p64(&mut w, 8, 0);
    p32(&mut w, 16, 1);
    p32(&mut w, 20, 1);
    assert_eq!(k.ioctl(&env, 7, ioc(40, 0xC3), w.as_mut_ptr() as u64), 0);
    // BUSY: idle
    let mut bz = [0u8; 8];
    p32(&mut bz, 0, data);
    assert_eq!(call(&mut k, &env, 0x57, &mut bz), 0);
    assert_eq!(g32(&bz, 4), 0);
    // the reset is reported (not caused by this context)
    let mut rs = [0u8; 24];
    p32(&mut rs, 0, ctx);
    assert_eq!(call(&mut k, &env, 0x72, &mut rs), 0);
    assert_eq!((g32(&rs, 12), g32(&rs, 16)), (0, 1));
    // the next batch on the old context: EIO, once
    put_dwords(ptr(&k, batch), &[MI_STORE_DWORD_IMM, 0, 0, 0x3333, MI_BATCH_BUFFER_END, 0]);
    assert_eq!(exec(&mut k, &env, ctx, &[(batch, vec![reloc(1, 0x18, 8, va)]), (data, vec![])], &[], 24).0, -5);
    assert_eq!(exec(&mut k, &env, 0, &[(batch, vec![reloc(1, 0x18, 8, va)]), (data, vec![])], &[], 24).0, -5);
    // crocus: a new context, the old one destroyed, the batch again
    let mut c2 = [0u8; 8];
    assert_eq!(call(&mut k, &env, 0x6d, &mut c2), 0);
    let ctx2 = g32(&c2, 0);
    let mut cd = [0u8; 8];
    p32(&mut cd, 0, ctx);
    assert_eq!(call(&mut k, &env, 0x6e, &mut cd), 0);
    let (r, objs) = exec(&mut k, &env, ctx2, &[(batch, vec![reloc(1, 0x18, 8, 0)]), (data, vec![])], &[], 24);
    assert_eq!(r, 0);
    let va2 = g64(&objs, 56 + 24);
    let mut handles = [0u32; 1];
    let _ = &mut handles;
    let mut wt = [0u8; 16];
    p32(&mut wt, 0, data);
    p64(&mut wt, 8, u64::MAX >> 1);
    assert_eq!(call(&mut k, &env, 0x6c, &mut wt), 0);
    let dp = ptr(&k, data);
    let rd = |o: usize| unsafe { core::ptr::read_unaligned(dp.add(o) as *const u32) };
    assert_eq!((rd(0x10), rd(0x14), rd(0x18)), (0x1111, 0x2222, 0x3333), "contents kept, the new batch ran (va {va:#x} -> {va2:#x})");
    // the default context works again too
    put_dwords(ptr(&k, batch), &[MI_STORE_DWORD_IMM, 0, 0, 0x4444, MI_BATCH_BUFFER_END, 0]);
    assert_eq!(exec(&mut k, &env, 0, &[(batch, vec![reloc(1, 0x1C, 8, 0)]), (data, vec![])], &[], 24).0, 0);
    assert_eq!(call(&mut k, &env, 0x6c, &mut wt), 0);
    assert_eq!(rd(0x1C), 0x4444);
    // a file opened after the restart: no reset to report, works at once
    k.open_render(8);
    let mut gb = [0u8; 16];
    p64(&mut gb, 0, 4096);
    assert_eq!(k.ioctl(&env, 8, ioc(16, 0x5b), gb.as_mut_ptr() as u64), 0);
    let b8 = g32(&gb, 8);
    let p8 = k.files.get(&8).unwrap().handles.get(&b8).unwrap().mem.ptr();
    put_dwords(p8, &[MI_STORE_DWORD_IMM, 0, 0, 0x5555, MI_BATCH_BUFFER_END, 0]);
    assert_eq!(exec_on(&mut k, &env, 8, 0, &[(b8, vec![reloc(0, 0x40, 8, 0)])], &[], 24).0, 0);
    assert_eq!(k.i915_stats().restarts, 1);

    // the driver down: CONTEXT_CREATE works, batches fail with EIO; up again: they run
    hw.lock().unwrap().down = true;
    let mut c3 = [0u8; 8];
    assert_eq!(call(&mut k, &env, 0x6d, &mut c3), 0);
    let ctx3 = g32(&c3, 0);
    assert_eq!(exec(&mut k, &env, ctx3, &[(batch, vec![reloc(1, 0x20, 8, 0)]), (data, vec![])], &[], 24).0, -5);
    restart(&hw);
    hw.lock().unwrap().down = false;
    // (the restart took ctx2's state: EIO once, then a new one)
    assert_eq!(exec(&mut k, &env, ctx3, &[(batch, vec![reloc(1, 0x20, 8, 0)]), (data, vec![])], &[], 24).0, -5);
    put_dwords(ptr(&k, batch), &[MI_STORE_DWORD_IMM, 0, 0, 0x6666, MI_BATCH_BUFFER_END, 0]);
    assert_eq!(exec(&mut k, &env, ctx3, &[(batch, vec![reloc(1, 0x20, 8, 0)]), (data, vec![])], &[], 24).0, 0);
    assert_eq!(call(&mut k, &env, 0x6c, &mut wt), 0);
    assert_eq!(rd(0x20), 0x6666);
    k.close(7);
    k.close(8);
    assert!(hw.lock().unwrap().g.bad_commands.is_empty());
}

#[test]
fn a_file_closed_on_a_hung_batch_keeps_its_pages_until_the_reset() {
    // the lead's question after run B: a client dying mid-batch must not give pages back to
    // the allocator while the GPU may still write them through its space
    let (mut k, env, hw) = setup();
    let batch = create(&mut k, &env, 4096);
    let data = create(&mut k, &env, 4096);
    put_dwords(ptr(&k, batch), &[MI_STORE_DWORD_IMM, 0, 0, 0x1234, MI_BATCH_BUFFER_END, 0]);
    let (r, o) = exec(&mut k, &env, 0, &[(batch, vec![reloc(1, 0, 8, 0)]), (data, vec![])], &[], 24);
    assert_eq!(r, 0);
    let va = g64(&o, 56 + 48);
    {
        let s = &mut *hw.lock().unwrap();
        s.g.w32(RCS_BASE + RING_MI_MODE, masked_on(MI_MODE_STOP_RING));
    }
    assert_eq!(exec(&mut k, &env, 0, &[(batch, vec![reloc(1, 0, 8, 0)]), (data, vec![])], &[], 24).0, 0);
    let mem = k.files.get(&7).unwrap().handles.get(&data).unwrap().clone();
    let weak = Arc::downgrade(&mem);
    drop(mem);
    // the hang is not reset within the close's 5 s wait (the driver's detector needs up to
    // 6 s for a batch that moves but never ends)
    hw.lock().unwrap().slow_reset = true;
    k.close(7);
    assert_eq!(k.i915_closing(), 1, "the file waits for its batch");
    assert!(weak.upgrade().is_some(), "its buffer is not freed");
    assert_ne!(pte_of(&hw, va) & 1, 0, "and still mapped");
    // the reset ends the batch: the next call lets it all go
    {
        let s = &mut *hw.lock().unwrap();
        s.slow_reset = false;
        let seq = s.e.last_seqno();
        let _ = s.e.wait(&mut s.g, seq, 10_000);
    }
    k.open_render(8);
    k.close(8);
    assert_eq!(k.i915_closing(), 0);
    assert!(weak.upgrade().is_none(), "freed after the reset");
}

#[test]
fn hostile_sizes_alignments_and_offsets_are_refused_not_fatal() {
    // review of 14-R: exec_object2.alignment above 2^63 made next_power_of_two() wrap to 0
    // and display-server divide by it; a PINNED offset near 2^64 overflowed `a + len`
    use crate::kms::i915::{VaSpace, VA_BASE, VA_END};
    let mut s = VaSpace::new(VA_BASE, VA_END);
    for align in [(1u64 << 63) + 1, u64::MAX, 1 << 40] {
        assert_eq!(s.alloc(4096, align), None, "{align:#x}");
    }
    assert_eq!(s.alloc(u64::MAX, 0), None);
    assert_eq!(s.alloc(u64::MAX - 4095, 4096), None);
    assert!(!s.take(u64::MAX - 100, 4096));
    assert!(!s.take(VA_BASE, u64::MAX));
    assert!(!s.take(VA_END - 4096, u64::MAX - 10));
    // the space is untouched
    assert_eq!(s.alloc(4096, 4096), Some(VA_BASE));
    assert!(s.take(VA_BASE + 4096, 4096));
}

// ---------------------------------------------------------------- w31-g

fn ring(hw: &Arc<Mutex<Shared>>, on: bool) {
    let s = &mut *hw.lock().unwrap();
    s.g.w32(RCS_BASE + RING_MI_MODE, if on { masked_off(MI_MODE_STOP_RING) } else { masked_on(MI_MODE_STOP_RING) });
    s.g.run(10_000);
    s.e.pump(&mut s.g);
}

fn ctx_create(k: &mut Kms, env: &TEnv, file: u32) -> u32 {
    let mut c = [0u8; 8];
    assert_eq!(k.ioctl(env, file, ioc(8, 0x6d), c.as_mut_ptr() as u64), 0);
    g32(&c, 0)
}

fn syncobj(k: &mut Kms, env: &TEnv, file: u32, signalled: bool) -> u32 {
    let mut sy = [0u8; 8];
    p32(&mut sy, 4, signalled as u32);
    assert_eq!(k.ioctl(env, file, ioc(8, 0xBF), sy.as_mut_ptr() as u64), 0);
    g32(&sy, 0)
}

/// SYNCOBJ_HANDLE_TO_FD / FD_TO_HANDLE: (result, handle, fd).
fn sync_fd(k: &mut Kms, env: &TEnv, file: u32, nr: u64, handle: u32, flags: u32, fd: i32) -> (i64, u32, i32) {
    let mut b = [0u8; 16];
    p32(&mut b, 0, handle);
    p32(&mut b, 4, flags);
    p32(&mut b, 8, fd as u32);
    let r = k.ioctl(env, file, ioc(16, nr), b.as_mut_ptr() as u64);
    (r, g32(&b, 0), g32(&b, 8) as i32)
}

fn sync_wait(k: &mut Kms, env: &TEnv, file: u32, h: u32, timeout: u64) -> i64 {
    let mut handles = [h];
    let mut w = [0u8; 40];
    p64(&mut w, 0, handles.as_mut_ptr() as u64);
    p64(&mut w, 8, timeout);
    p32(&mut w, 16, 1);
    p32(&mut w, 20, 1);
    k.ioctl(env, file, ioc(40, 0xC3), w.as_mut_ptr() as u64)
}

fn batch_on(k: &mut Kms, env: &TEnv, file: u32) -> u32 {
    let mut c = [0u8; 16];
    p64(&mut c, 0, 4096);
    assert_eq!(k.ioctl(env, file, ioc(16, 0x5b), c.as_mut_ptr() as u64), 0);
    let h = g32(&c, 8);
    put_dwords(k.files.get(&file).unwrap().handles.get(&h).unwrap().mem.ptr(), &[MI_BATCH_BUFFER_END, 0]);
    h
}

#[test]
fn a_sync_file_carries_a_fence_from_one_process_to_another() {
    // Firefox's GPU process renders and hands a sync file to another process, which makes
    // its batch wait for it (EGL_ANDROID_native_fence_sync: crocus's fence_get_fd and
    // create_fence_fd)
    let (mut k, env, hw) = setup();
    k.open_render(9);
    let b7 = batch_on(&mut k, &env, 7);
    let b9 = batch_on(&mut k, &env, 9);
    let c7 = ctx_create(&mut k, &env, 7);
    let c9 = ctx_create(&mut k, &env, 9);
    let s7 = syncobj(&mut k, &env, 7, false);
    // a syncobj nothing signalled yet has no fence to export
    assert_eq!(sync_fd(&mut k, &env, 7, 0xC1, s7, 1, -1).0, -22);
    ring(&hw, false);
    let (r, _) = exec_on(&mut k, &env, 7, c7, &[(b7, vec![])], &[(s7, 2)], 8);
    assert_eq!(r, 0);
    let (r, _, fd) = sync_fd(&mut k, &env, 7, 0xC1, s7, 1, -1);
    assert_eq!(r, 0);
    let slot = env.slot_of(fd as u32, 1).unwrap();
    assert!(!k.syncfd_ready(slot), "the batch has not run");
    // SYNC_IOC_FILE_INFO: active, one fence
    let mut info = [0u8; 56];
    assert_eq!(k.syncfd_ioctl(&env, slot, crate::kms::i915::SYNC_IOC_FILE_INFO, info.as_mut_ptr() as u64), Ok(0));
    assert_eq!((g32(&info, 32), g32(&info, 40)), (0, 1));
    // the other process takes it into a syncobj of its own and its batch waits for it
    let s9 = syncobj(&mut k, &env, 9, true);
    assert_eq!(sync_fd(&mut k, &env, 9, 0xC2, s9, 1, fd).0, 0);
    assert_eq!(sync_wait(&mut k, &env, 9, s9, 0), -62, "not signalled yet");
    let (r, _) = exec_on(&mut k, &env, 9, c9, &[(b9, vec![])], &[(s9, 1)], 8);
    assert_eq!(r, 0);
    let t7 = hw.lock().unwrap().deps_seen.last().unwrap().clone();
    assert_eq!(t7.len(), 1, "the batch follows the other process's one");
    // merged with a signalled one: still the same fence
    let done = syncobj(&mut k, &env, 7, true);
    let (_, _, fd2) = sync_fd(&mut k, &env, 7, 0xC1, done, 1, -1);
    let slot2 = env.slot_of(fd2 as u32, 1).unwrap();
    assert!(k.syncfd_ready(slot2), "a signalled syncobj's sync file is readable at once");
    let mut m = [0u8; 48];
    p32(&mut m, 32, fd2 as u32);
    assert_eq!(k.syncfd_ioctl(&env, slot, crate::kms::i915::SYNC_IOC_MERGE, m.as_mut_ptr() as u64), Ok(0));
    let merged = env.slot_of(g32(&m, 36), 1).unwrap();
    assert!(!k.syncfd_ready(merged));
    // the GPU runs: the sync files become readable (the screen thread's look)
    ring(&hw, true);
    let (ready, waiting) = k.syncfiles_due();
    assert!(ready.contains(&slot) && ready.contains(&merged) && !waiting, "{ready:?}");
    assert!(k.syncfd_ready(slot));
    assert_eq!(sync_wait(&mut k, &env, 9, s9, 0), 0);
    let mut info = [0u8; 56];
    assert_eq!(k.syncfd_ioctl(&env, slot, crate::kms::i915::SYNC_IOC_FILE_INFO, info.as_mut_ptr() as u64), Ok(0));
    assert_eq!(g32(&info, 32), 1, "signalled");
    assert!(k.i915_stats().syncfiles_out >= 2 && k.i915_stats().syncfiles_in == 1);
    k.syncfd_closed(slot);
    assert!(k.syncfd_ready(slot), "a closed slot is gone");
}

#[test]
fn a_syncobj_descriptor_shares_one_object_between_files() {
    let (mut k, env, hw) = setup();
    k.open_render(9);
    let b7 = batch_on(&mut k, &env, 7);
    let c7 = ctx_create(&mut k, &env, 7);
    let s7 = syncobj(&mut k, &env, 7, false);
    let (r, _, fd) = sync_fd(&mut k, &env, 7, 0xC1, s7, 0, -1);
    assert_eq!(r, 0);
    let (r, h9, _) = sync_fd(&mut k, &env, 9, 0xC2, 0, 0, fd);
    assert_eq!(r, 0);
    // a sync-file import of a syncobj descriptor is refused, and the other way round
    assert_eq!(sync_fd(&mut k, &env, 9, 0xC2, h9, 1, fd).0, -22);
    ring(&hw, false);
    let (r, _) = exec_on(&mut k, &env, 7, c7, &[(b7, vec![])], &[(s7, 2)], 8);
    assert_eq!(r, 0);
    assert_eq!(sync_wait(&mut k, &env, 9, h9, 0), -62, "the other file sees the fence");
    ring(&hw, true);
    assert_eq!(sync_wait(&mut k, &env, 9, h9, 0), 0);
    // the first file goes: the object stays for the second
    k.close(7);
    assert_eq!(sync_wait(&mut k, &env, 9, h9, 0), 0);
}

#[test]
fn execbuffer_fence_out_and_in() {
    let (mut k, env, hw) = setup();
    k.open_render(9);
    let b7 = batch_on(&mut k, &env, 7);
    let b9 = batch_on(&mut k, &env, 9);
    let c7 = ctx_create(&mut k, &env, 7);
    let c9 = ctx_create(&mut k, &env, 9);
    // GETPARAM HAS_EXEC_FENCE
    let mut out = 0i32;
    let mut g = [0u8; 16];
    p32(&mut g, 0, 44);
    p64(&mut g, 8, &mut out as *mut i32 as u64);
    assert_eq!(k.ioctl(&env, 7, ioc(16, 0x46), g.as_mut_ptr() as u64), 0);
    assert_eq!(out, 1);
    ring(&hw, false);
    let mut o = vec![0u8; 56];
    p32(&mut o, 0, b7);
    let mut b = [0u8; 64];
    p64(&mut b, 0, o.as_ptr() as u64);
    p32(&mut b, 8, 1);
    p32(&mut b, 16, 8);
    p64(&mut b, 40, 1 | 1 << 12 | 1 << 18 | 1 << 17);
    p64(&mut b, 48, c7 as u64);
    assert_eq!(k.ioctl(&env, 7, ioc(64, 0x69), b.as_mut_ptr() as u64), 0);
    let fd = g32(&b, 60);
    let slot = env.slot_of(fd, 1).unwrap();
    assert!(!k.syncfd_ready(slot));
    let mut o = vec![0u8; 56];
    p32(&mut o, 0, b9);
    let mut b = [0u8; 64];
    p64(&mut b, 0, o.as_ptr() as u64);
    p32(&mut b, 8, 1);
    p32(&mut b, 16, 8);
    p64(&mut b, 40, 1 | 1 << 12 | 1 << 18 | 1 << 16);
    p64(&mut b, 48, c9 as u64);
    p32(&mut b, 56, fd);
    assert_eq!(k.ioctl(&env, 9, ioc(64, 0x69), b.as_mut_ptr() as u64), 0);
    assert_eq!(hw.lock().unwrap().deps_seen.last().unwrap().len(), 1, "FENCE_IN: after the other batch");
    // a descriptor that is no sync file
    p32(&mut b, 56, 7777);
    assert_eq!(k.ioctl(&env, 9, ioc(64, 0x69), b.as_mut_ptr() as u64), -9);
    ring(&hw, true);
    let (ready, _) = k.syncfiles_due();
    assert!(ready.contains(&slot));
}

#[test]
fn a_buffer_shared_by_two_contexts_orders_their_batches() {
    // implicit sync: the scheduler may run contexts in any order, so a batch on a buffer
    // another context's unfinished batch used follows that batch; the same context's do not
    // need it (one context runs in order)
    let (mut k, env, hw) = setup();
    let batch = create(&mut k, &env, 4096);
    let data = create(&mut k, &env, 4096);
    put_dwords(ptr(&k, batch), &[MI_BATCH_BUFFER_END, 0]);
    let a = ctx_create(&mut k, &env, 7);
    let b = ctx_create(&mut k, &env, 7);
    ring(&hw, false);
    assert_eq!(exec(&mut k, &env, a, &[(batch, vec![]), (data, vec![])], &[], 8).0, 0);
    assert_eq!(exec(&mut k, &env, a, &[(batch, vec![]), (data, vec![])], &[], 8).0, 0);
    assert!(hw.lock().unwrap().deps_seen.last().unwrap().is_empty(), "same context: no dependency");
    assert_eq!(exec(&mut k, &env, b, &[(batch, vec![]), (data, vec![])], &[], 8).0, 0);
    assert_eq!(hw.lock().unwrap().deps_seen.last().unwrap().len(), 1, "the other context's last batch");
    ring(&hw, true);
    // all idle: no dependency any more
    assert_eq!(exec(&mut k, &env, a, &[(batch, vec![]), (data, vec![])], &[], 8).0, 0);
    assert!(hw.lock().unwrap().deps_seen.last().unwrap().is_empty());
    assert!(k.i915_stats().deps >= 1);
}

#[test]
fn the_compositor_s_contexts_go_first_and_others_may_only_lower_theirs() {
    let (mut k, env, hw) = setup();
    // KWin: the card node, master
    k.open(8);
    let kc = ctx_create(&mut k, &env, 8);
    let mut gp = [0u8; 24];
    p32(&mut gp, 0, kc);
    p64(&mut gp, 8, 6);
    assert_eq!(k.ioctl(&env, 8, ioc(24, 0x74), gp.as_mut_ptr() as u64), 0);
    assert_eq!(g64(&gp, 16), 1, "the master's contexts are high");
    assert!(hw.lock().unwrap().prios.iter().any(|&(_, p)| p == 1));
    // a client: higher is refused (no CAP_SYS_NICE), lower is taken
    let c = ctx_create(&mut k, &env, 7);
    let mut sp = [0u8; 24];
    p32(&mut sp, 0, c);
    p64(&mut sp, 8, 6);
    p64(&mut sp, 16, 512);
    assert_eq!(call(&mut k, &env, 0x75, &mut sp), -1);
    p64(&mut sp, 16, (-300i64) as u64);
    assert_eq!(call(&mut k, &env, 0x75, &mut sp), 0);
    assert_eq!(hw.lock().unwrap().prios.last().copied().map(|x| x.1), Some(-1));
    p64(&mut sp, 16, 5000);
    assert_eq!(call(&mut k, &env, 0x75, &mut sp), -22);
    let mut gp = [0u8; 24];
    p32(&mut gp, 0, c);
    p64(&mut gp, 8, 6);
    assert_eq!(call(&mut k, &env, 0x74, &mut gp), 0);
    assert_eq!(g64(&gp, 16) as i64, -300);
}

#[test]
fn dma_buf_sync_files_out_and_in() {
    let (mut k, env, hw) = setup();
    // (w31-g review 1: each context its own batch buffer: the dependency can only come from
    // the imported sync file)
    let batch = create(&mut k, &env, 4096);
    let batch2 = create(&mut k, &env, 4096);
    let data = create(&mut k, &env, 4096);
    let other = create(&mut k, &env, 4096);
    put_dwords(ptr(&k, batch), &[MI_BATCH_BUFFER_END, 0]);
    put_dwords(ptr(&k, batch2), &[MI_BATCH_BUFFER_END, 0]);
    let a = ctx_create(&mut k, &env, 7);
    let b = ctx_create(&mut k, &env, 7);
    ring(&hw, false);
    assert_eq!(exec(&mut k, &env, a, &[(batch, vec![]), (data, vec![])], &[], 8).0, 0);
    let bo = k.files.get(&7).unwrap().handles.get(&data).unwrap().clone();
    let fd = k.dmabuf_export_sync(&env, &bo, 2).unwrap();
    let slot = env.slot_of(fd as u32, 1).unwrap();
    assert!(!k.syncfd_ready(slot));
    assert_eq!(k.dmabuf_export_sync(&env, &bo, 0), Err(-22));
    // taken into another buffer nobody used: it is busy now, and its next user (of another
    // context) follows the fence
    let ob = k.files.get(&7).unwrap().handles.get(&other).unwrap().clone();
    let mut bz = [0u8; 8];
    p32(&mut bz, 0, other);
    assert_eq!(call(&mut k, &env, 0x57, &mut bz), 0);
    assert_eq!(g32(&bz, 4), 0, "idle before");
    assert_eq!(k.dmabuf_import_sync(&env, &ob, 1, fd as u32), Ok(0));
    assert_eq!(call(&mut k, &env, 0x57, &mut bz), 0);
    assert_ne!(g32(&bz, 4), 0, "busy with the imported fence");
    let t_a = hw.lock().unwrap().e.last_seqno();
    let _ = t_a;
    assert_eq!(exec(&mut k, &env, b, &[(batch2, vec![]), (other, vec![])], &[], 8).0, 0);
    assert_eq!(hw.lock().unwrap().deps_seen.last().unwrap().len(), 1, "the imported fence");
    // GEM_WAIT without time: still busy
    let mut wt = [0u8; 16];
    p32(&mut wt, 0, other);
    assert_eq!(call(&mut k, &env, 0x6c, &mut wt), -62);
    ring(&hw, true);
    assert!(k.syncfd_ready(slot));
    assert_eq!(call(&mut k, &env, 0x6c, &mut wt), 0);
    // an idle buffer's sync file is readable at once
    let fd = k.dmabuf_export_sync(&env, &bo, 1).unwrap();
    assert!(k.syncfd_ready(env.slot_of(fd as u32, 1).unwrap()));
}

#[test]
fn a_buffer_with_several_fences_waits_for_all_of_them() {
    // w31-g review 1: after IMPORT_SYNC_FILE a buffer holds tickets of several contexts,
    // finished in any order; GEM_WAIT waited for the last one only
    let (mut k, env, hw) = setup();
    let fb = create(&mut k, &env, 4096);
    let batch = create(&mut k, &env, 4096);
    let batch2 = create(&mut k, &env, 4096);
    let data = create(&mut k, &env, 4096);
    let other = create(&mut k, &env, 4096);
    for h in [fb, batch, batch2] {
        put_dwords(ptr(&k, h), &[MI_BATCH_BUFFER_END, 0]);
    }
    let f = ctx_create(&mut k, &env, 7);
    let b = ctx_create(&mut k, &env, 7);
    let a = ctx_create(&mut k, &env, 7);
    // a's batches go last (a lower priority): they wait while others have work
    let mut sp = [0u8; 24];
    p32(&mut sp, 0, a);
    p64(&mut sp, 8, 6);
    p64(&mut sp, 16, (-300i64) as u64);
    assert_eq!(call(&mut k, &env, 0x75, &mut sp), 0);
    ring(&hw, false);
    for _ in 0..40 {
        assert_eq!(exec(&mut k, &env, f, &[(fb, vec![])], &[], 8).0, 0);
    }
    assert_eq!(exec(&mut k, &env, b, &[(batch2, vec![]), (other, vec![])], &[], 8).0, 0);
    assert_eq!(exec(&mut k, &env, a, &[(batch, vec![]), (data, vec![])], &[], 8).0, 0);
    // data: a's ticket, then b's (imported)
    let bo = k.files.get(&7).unwrap().handles.get(&data).unwrap().clone();
    let ob = k.files.get(&7).unwrap().handles.get(&other).unwrap().clone();
    let fd = k.dmabuf_export_sync(&env, &ob, 2).unwrap();
    assert_eq!(k.dmabuf_import_sync(&env, &bo, 1, fd as u32), Ok(0));
    // the ring runs what it holds (the flood's first batches); nothing more goes in until
    // the wait's own looks
    {
        let s = &mut *hw.lock().unwrap();
        s.frozen = true;
        s.g.w32(RCS_BASE + RING_MI_MODE, masked_off(MI_MODE_STOP_RING));
    }
    let mut wt = [0u8; 16];
    p32(&mut wt, 0, data);
    p64(&mut wt, 8, u64::MAX);
    assert_eq!(call(&mut k, &env, 0x6c, &mut wt), 0);
    let mut bz = [0u8; 8];
    p32(&mut bz, 0, data);
    assert_eq!(call(&mut k, &env, 0x57, &mut bz), 0);
    assert_eq!(g32(&bz, 4), 0, "idle after GEM_WAIT: every fence finished");
    hw.lock().unwrap().frozen = false;
}

#[test]
fn a_wait_for_all_of_several_syncobjs_goes_on_to_its_deadline() {
    // w31-g review 1: WAIT_ALL took its whole time as one slice and then answered ETIME,
    // even with time left (an infinite timeout too)
    let (mut k, env, hw) = setup();
    k.open_render(9);
    let b7 = batch_on(&mut k, &env, 7);
    let b9 = batch_on(&mut k, &env, 9);
    let c7 = ctx_create(&mut k, &env, 7);
    let c9 = ctx_create(&mut k, &env, 9);
    let s7 = syncobj(&mut k, &env, 7, false);
    let s7b = syncobj(&mut k, &env, 7, false);
    let (_, _, fd) = sync_fd(&mut k, &env, 7, 0xC1, s7b, 0, -1);
    let (_, h9, _) = sync_fd(&mut k, &env, 9, 0xC2, 0, 0, fd);
    // a GPU that is slow for now: both batches wait
    hw.lock().unwrap().g.busy_forever = true;
    assert_eq!(exec_on(&mut k, &env, 7, c7, &[(b7, vec![])], &[(s7, 2)], 8).0, 0);
    assert_eq!(exec_on(&mut k, &env, 9, c9, &[(b9, vec![])], &[(h9, 2)], 8).0, 0);
    {
        let s = &mut *hw.lock().unwrap();
        s.frozen = true;
        s.early_etime = 2;
        s.release_on_wait = true;
    }
    let mut handles = [s7, s7b];
    let mut w = [0u8; 40];
    p64(&mut w, 0, handles.as_mut_ptr() as u64);
    p64(&mut w, 8, i64::MAX as u64);
    p32(&mut w, 16, 2);
    p32(&mut w, 20, 1);
    let r = k.ioctl(&env, 7, ioc(40, 0xC3), w.as_mut_ptr() as u64);
    hw.lock().unwrap().frozen = false;
    assert_eq!(r, 0, "two early answers did not end the wait");
}

#[test]
fn the_hang_line_names_the_process() {
    let (mut k, env, hw) = setup();
    let batch = create(&mut k, &env, 4096);
    let ctx = ctx_create(&mut k, &env, 7);
    put_dwords(ptr(&k, batch), &[MI_BATCH_BUFFER_END, 0]);
    ring(&hw, false);
    assert_eq!(exec(&mut k, &env, ctx, &[(batch, vec![])], &[], 8).0, 0);
    let mut wt = [0u8; 16];
    p32(&mut wt, 0, batch);
    p64(&mut wt, 8, u64::MAX);
    assert_eq!(call(&mut k, &env, 0x6c, &mut wt), 0, "the reset ends the wait");
    let _ = k.i915_notes();
    assert_eq!(exec(&mut k, &env, ctx, &[(batch, vec![])], &[], 8).0, -5);
    assert_eq!(exec(&mut k, &env, ctx, &[(batch, vec![])], &[], 8).0, -5);
    let notes = k.i915_notes();
    assert_eq!(notes.iter().filter(|l| l.contains("GPU hang") && l.contains("process 4242")).count(), 1, "{notes:?}");
    assert_eq!(k.i915_stats().banned, 1);
}

#[test]
fn gem_wait_keeps_one_deadline_for_all_fences() {
    // w31-g review 2: each fence had the whole time, so N fences finishing one after the
    // other could take N times it and still report success
    let (mut k, env, hw) = setup();
    let batch = create(&mut k, &env, 4096);
    let batch2 = create(&mut k, &env, 4096);
    let data = create(&mut k, &env, 4096);
    let other = create(&mut k, &env, 4096);
    put_dwords(ptr(&k, batch), &[MI_BATCH_BUFFER_END, 0]);
    put_dwords(ptr(&k, batch2), &[MI_BATCH_BUFFER_END, 0]);
    let a = ctx_create(&mut k, &env, 7);
    let b = ctx_create(&mut k, &env, 7);
    // the two batches start 90 ms and 180 ms from now
    {
        let s = &mut *hw.lock().unwrap();
        let now = s.g.now;
        s.g.batch_gates.extend([now + 90_000, now + 180_000]);
    }
    assert_eq!(exec(&mut k, &env, a, &[(batch, vec![]), (data, vec![])], &[], 8).0, 0);
    assert_eq!(exec(&mut k, &env, b, &[(batch2, vec![]), (other, vec![])], &[], 8).0, 0);
    // data: a's ticket, then b's (imported)
    let bo = k.files.get(&7).unwrap().handles.get(&data).unwrap().clone();
    let ob = k.files.get(&7).unwrap().handles.get(&other).unwrap().clone();
    let fd = k.dmabuf_export_sync(&env, &ob, 2).unwrap();
    assert_eq!(k.dmabuf_import_sync(&env, &bo, 1, fd as u32), Ok(0));
    let t0 = env.now_ns();
    let mut wt = [0u8; 16];
    p32(&mut wt, 0, data);
    p64(&mut wt, 8, 100_000_000);
    assert_eq!(call(&mut k, &env, 0x6c, &mut wt), -62, "the second fence comes after the 100 ms");
    let took = env.now_ns() - t0;
    assert!(took < 130_000_000, "waited {} ms for a 100 ms timeout", took / 1_000_000);
    // later both are done
    let mut wt = [0u8; 16];
    p32(&mut wt, 0, data);
    p64(&mut wt, 8, 1_000_000_000);
    assert_eq!(call(&mut k, &env, 0x6c, &mut wt), 0);
}

#[test]
fn a_space_the_driver_cannot_free_keeps_its_buffers_until_it_can() {
    // w31-g review 2: the error of vm_free was ignored and the buffers went
    let (mut k, env, hw) = setup();
    let batch = create(&mut k, &env, 4096);
    put_dwords(ptr(&k, batch), &[MI_BATCH_BUFFER_END, 0]);
    let ctx = ctx_create(&mut k, &env, 7);
    assert_eq!(exec(&mut k, &env, ctx, &[(batch, vec![])], &[], 8).0, 0);
    let bo = k.files.get(&7).unwrap().handles.get(&batch).unwrap().clone();
    hw.lock().unwrap().vm_free_fails = true;
    k.close(7);
    assert_eq!(k.i915_kept_spaces(), 1);
    assert!(Arc::strong_count(&bo) >= 2, "the space still holds the buffer");
    // the next look frees it
    hw.lock().unwrap().vm_free_fails = false;
    k.open_render(9);
    k.close(9);
    assert_eq!(k.i915_kept_spaces(), 0);
    assert_eq!(Arc::strong_count(&bo), 1, "only the test holds it now");
}

#[test]
fn a_kept_space_is_forgotten_when_the_driver_restarts() {
    // w31-g review 3: the kept ids were the old driver's; after a restart the retry freed
    // whatever the new driver had given that id to
    let (mut k, env, hw) = setup();
    let batch = create(&mut k, &env, 4096);
    put_dwords(ptr(&k, batch), &[MI_BATCH_BUFFER_END, 0]);
    let ctx = ctx_create(&mut k, &env, 7);
    assert_eq!(exec(&mut k, &env, ctx, &[(batch, vec![])], &[], 8).0, 0);
    let bo = k.files.get(&7).unwrap().handles.get(&batch).unwrap().clone();
    hw.lock().unwrap().vm_free_fails = true;
    k.close(7);
    assert_eq!(k.i915_kept_spaces(), 1);
    // the restart between the failed free and the retry
    restart(&hw);
    hw.lock().unwrap().vm_free_fails = false;
    // another file gets the new driver's first space (the old id again)
    k.open_render(9);
    let b9 = batch_on(&mut k, &env, 9);
    let c9 = ctx_create(&mut k, &env, 9);
    assert_eq!(exec_on(&mut k, &env, 9, c9, &[(b9, vec![])], &[], 8).0, 0);
    assert_eq!(k.i915_kept_spaces(), 0, "the restart forgot the old driver's kept spaces");
    assert_eq!(Arc::strong_count(&bo), 1);
    hw.lock().unwrap().try_frees = 0;
    k.open_render(11);
    k.close(11);
    assert_eq!(hw.lock().unwrap().try_frees, 0, "no free of the old id reached the new driver");
    // file 9's space still works
    assert_eq!(exec_on(&mut k, &env, 9, c9, &[(b9, vec![])], &[], 8).0, 0);
}

#[test]
fn kept_spaces_are_retried_one_per_look_without_waiting() {
    // w31-g review 3: every close retried every kept space, each with a wait of up to 8 s
    let (mut k, env, hw) = setup();
    for f in [7u32, 9, 11] {
        if f != 7 {
            k.open_render(f);
        }
        let b = batch_on(&mut k, &env, f);
        let c = ctx_create(&mut k, &env, f);
        assert_eq!(exec_on(&mut k, &env, f, c, &[(b, vec![])], &[], 8).0, 0);
    }
    hw.lock().unwrap().vm_free_fails = true;
    for f in [7u32, 9, 11] {
        k.close(f);
    }
    assert_eq!(k.i915_kept_spaces(), 3);
    hw.lock().unwrap().try_frees = 0;
    k.open_render(13);
    k.close(13);
    assert_eq!(hw.lock().unwrap().try_frees, 1, "one retry per look");
    assert_eq!(k.i915_kept_spaces(), 3, "still refused: kept");
    hw.lock().unwrap().vm_free_fails = false;
    for n in 0..3 {
        k.open_render(20 + n);
        k.close(20 + n);
    }
    assert_eq!(k.i915_kept_spaces(), 0);
}

#[test]
fn waits_happen_without_the_kms_lock_when_the_caller_can() {
    // w31-g review 3: GEM_WAIT, SET_DOMAIN and syncobj WAIT waited inside the call, with
    // display-server's KMS lock held: every flip and other program's call waited too
    let (mut k, env, hw) = setup();
    let batch = create(&mut k, &env, 4096);
    let data = create(&mut k, &env, 4096);
    put_dwords(ptr(&k, batch), &[MI_BATCH_BUFFER_END, 0]);
    let ctx = ctx_create(&mut k, &env, 7);
    let s = syncobj(&mut k, &env, 7, false);
    ring(&hw, false);
    assert_eq!(exec(&mut k, &env, ctx, &[(batch, vec![]), (data, vec![])], &[(s, 2)], 8).0, 0);
    env.defer.set(true);
    let (ioctls, waits) = (k.stats.ioctls, k.i915_stats().waits);
    let t0 = env.now_ns();
    let mut wt = [0u8; 16];
    p32(&mut wt, 0, data);
    p64(&mut wt, 8, 200_000_000);
    assert_eq!(call(&mut k, &env, 0x6c, &mut wt), EDEFER, "GEM_WAIT hands the wait to the caller");
    assert_eq!(env.now_ns(), t0, "nothing waited inside the call");
    let d = env.deferred.take().expect("a ticket to wait for");
    assert!(!d.busy && d.ms >= 199 && d.ms <= 200, "{:?}", d);
    let t = d.t;
    // the caller waits (no lock), the time passes: the call again answers ETIME
    assert_eq!(ModelHw(hw.clone()).wait(t, d.ms), Err(-62));
    assert_eq!(call(&mut k, &env, 0x6c, &mut wt), -62, "the deadline counts from the call's start");
    assert!(env.deferred.take().is_none());
    // (review 4: one call, one wait in the statistics; the EDEFER is no error)
    assert_eq!((k.stats.ioctls, k.i915_stats().waits), (ioctls + 1, waits + 1));
    assert_eq!(k.i915_stats().errors, 1, "only the ETIME counted");

    // SET_DOMAIN: review 4: while the lock is free the first batch ends and another is
    // submitted on the buffer: the run again waits for the first run's ticket only
    env.fresh();
    let mut sd = [0u8; 12];
    p32(&mut sd, 0, data);
    assert_eq!(call(&mut k, &env, 0x5f, &mut sd), EDEFER);
    assert_eq!(env.deferred.take().map(|d| d.t), Some(t));
    ring(&hw, true);
    assert_eq!(ModelHw(hw.clone()).wait(t, 100), Ok(()));
    ring(&hw, false);
    env.defer.set(false);
    assert_eq!(exec(&mut k, &env, ctx, &[(batch, vec![]), (data, vec![])], &[(s, 2)], 8).0, 0);
    env.defer.set(true);
    assert_eq!(call(&mut k, &env, 0x5f, &mut sd), 0, "the first run's work finished");
    assert!(env.deferred.take().is_none());

    // syncobj WAIT: review 4: the object is destroyed while the lock is free; the run
    // again still waits for the fence the first run took (no EINVAL), then finishes
    env.fresh();
    let h = [s];
    let mut w = [0u8; 40];
    p64(&mut w, 0, h.as_ptr() as u64);
    p64(&mut w, 8, env.now_ns() + 1_000_000_000);
    p32(&mut w, 16, 1);
    p32(&mut w, 20, 1);
    assert_eq!(k.ioctl(&env, 7, ioc(40, 0xC3), w.as_mut_ptr() as u64), EDEFER);
    let t4 = env.deferred.take().unwrap().t;
    assert_ne!(t4, t);
    let mut ds = [0u8; 8];
    p32(&mut ds, 0, s);
    env.defer.set(false);
    assert_eq!(k.ioctl(&env, 7, ioc(8, 0xC0), ds.as_mut_ptr() as u64), 0);
    env.defer.set(true);
    assert_eq!(k.ioctl(&env, 7, ioc(40, 0xC3), w.as_mut_ptr() as u64), EDEFER, "still waiting for the first fence");
    assert_eq!(env.deferred.take().map(|d| d.t), Some(t4));
    ring(&hw, true);
    assert_eq!(ModelHw(hw.clone()).wait(t4, 100), Ok(()));
    assert_eq!(k.ioctl(&env, 7, ioc(40, 0xC3), w.as_mut_ptr() as u64), 0, "the original fence finished");
}

#[test]
fn a_syncobj_fenced_again_during_the_wait_does_not_change_it() {
    // w31-g review 4: the run again took the object's new fence (not finished: ETIME)
    let (mut k, env, hw) = setup();
    let batch = create(&mut k, &env, 4096);
    put_dwords(ptr(&k, batch), &[MI_BATCH_BUFFER_END, 0]);
    let ctx = ctx_create(&mut k, &env, 7);
    let s = syncobj(&mut k, &env, 7, false);
    ring(&hw, false);
    assert_eq!(exec(&mut k, &env, ctx, &[(batch, vec![])], &[(s, 2)], 8).0, 0);
    env.defer.set(true);
    let h = [s];
    let mut w = [0u8; 40];
    p64(&mut w, 0, h.as_ptr() as u64);
    p64(&mut w, 8, env.now_ns() + 50_000_000);
    p32(&mut w, 16, 1);
    p32(&mut w, 20, 1);
    assert_eq!(k.ioctl(&env, 7, ioc(40, 0xC3), w.as_mut_ptr() as u64), EDEFER);
    let t = env.deferred.take().unwrap().t;
    // the first batch ends; a second one (never run) fences the object again
    ring(&hw, true);
    assert_eq!(ModelHw(hw.clone()).wait(t, 100), Ok(()));
    ring(&hw, false);
    env.defer.set(false);
    assert_eq!(exec(&mut k, &env, ctx, &[(batch, vec![])], &[(s, 2)], 8).0, 0);
    env.defer.set(true);
    assert_eq!(k.ioctl(&env, 7, ioc(40, 0xC3), w.as_mut_ptr() as u64), 0);
}

#[test]
fn a_restart_during_the_outside_wait_ends_it() {
    // w31-g review 4: the kept tickets are the old driver's: they count as finished
    let (mut k, env, hw) = setup();
    let batch = create(&mut k, &env, 4096);
    let data = create(&mut k, &env, 4096);
    put_dwords(ptr(&k, batch), &[MI_BATCH_BUFFER_END, 0]);
    let ctx = ctx_create(&mut k, &env, 7);
    ring(&hw, false);
    assert_eq!(exec(&mut k, &env, ctx, &[(batch, vec![]), (data, vec![])], &[], 8).0, 0);
    env.defer.set(true);
    let mut sd = [0u8; 12];
    p32(&mut sd, 0, data);
    assert_eq!(call(&mut k, &env, 0x5f, &mut sd), EDEFER);
    restart(&hw);
    assert_eq!(call(&mut k, &env, 0x5f, &mut sd), 0);
}

#[test]
fn the_call_loop_waits_runs_again_and_answers() {
    // w31-g review 4: main.rs drm_call's loop (kms::call_with_waits) with fakes
    use std::cell::RefCell;
    let d = |ms| Some(Defer { t: 5, ms, run: 9, busy: false });
    // a wait that finishes: the call runs again and answers
    let runs = Cell::new(0);
    let waits = RefCell::new(Vec::new());
    let r = call_with_waits(
        || {
            runs.set(runs.get() + 1);
            if runs.get() == 1 { EDEFER } else { 0 }
        },
        || d(100),
        |t, ms, run| {
            waits.borrow_mut().push((t, ms, run));
            Ok(())
        },
        || 0,
        || false,
    );
    assert_eq!((r, runs.get()), (0, 2));
    assert_eq!(*waits.borrow(), vec![(5, 20, 9)], "in slices of at most 20 ms, with the run taken");
    // ETIME slices up to the deadline, then the run again answers
    let now = Cell::new(0u64);
    let runs = Cell::new(0);
    let slices = Cell::new(0);
    let r = call_with_waits(
        || {
            runs.set(runs.get() + 1);
            if runs.get() == 1 { EDEFER } else { -62 }
        },
        || d(50),
        |_, ms, _| {
            slices.set(slices.get() + 1);
            now.set(now.get() + ms);
            Err(-62)
        },
        || now.get(),
        || false,
    );
    assert_eq!((r, runs.get(), now.get()), (-62, 2, 50));
    assert_eq!(slices.get(), 3);
    // a signal: EINTR between slices
    let r = call_with_waits(|| EDEFER, || d(1000), |_, _, _| Err(-62), || 0, || true);
    assert_eq!(r, -4);
    // a restart (ESTALE): the call runs again at once; another error is the answer
    let runs = Cell::new(0);
    let r = call_with_waits(
        || {
            runs.set(runs.get() + 1);
            if runs.get() < 3 { EDEFER } else { 0 }
        },
        || d(1000),
        |_, _, _| Err(-116),
        || 0,
        || false,
    );
    assert_eq!((r, runs.get()), (0, 3));
    let runs = Cell::new(0);
    let r = call_with_waits(
        || {
            runs.set(runs.get() + 1);
            EDEFER
        },
        || d(1000),
        |_, _, _| Err(-19),
        || 0,
        || false,
    );
    assert_eq!((r, runs.get()), (-19, 1), "no run again under the lock");
    // every other worker waits already: EAGAIN at once, no wait
    let r = call_with_waits(|| EDEFER, || Some(Defer { t: 5, ms: 1000, run: 9, busy: true }), |_, _, _| panic!("no wait"), || 0, || false);
    assert_eq!(r, -11);
    // an answer that is no EDEFER comes back as it is
    assert_eq!(call_with_waits(|| -22, || None, |_, _, _| Ok(()), || 0, || false), -22);
}
