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
    fn vm_new(&mut self) -> Result<u32, i64> {
        let s = &mut *self.0.lock().unwrap();
        s.e.vm_new(&mut s.g).map_err(err)
    }
    fn vm_free(&mut self, vm: u32) -> Result<(), i64> {
        let s = &mut *self.0.lock().unwrap();
        s.e.vm_free(&mut s.g, vm).map_err(err)
    }
    fn ctx_new(&mut self, vm: u32) -> Result<u32, i64> {
        let s = &mut *self.0.lock().unwrap();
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
    fn exec(&mut self, ctx: u32, batch: &[u32]) -> Result<u32, i64> {
        // as the driver: a shadow at the top of the space
        let s = &mut *self.0.lock().unwrap();
        let vm = s.e.ctx_vm(ctx).ok_or(-2)?;
        let va = (2u64 << 30) - (32 << 20);
        let _ = s.e.unmap(&mut s.g, vm, va);
        s.e.shadow_batch(&mut s.g, vm, va, batch).map_err(err)?;
        s.e.submit(&mut s.g, ctx, va as u32).map_err(err)
    }
    fn completed(&self) -> u32 {
        let s = &mut *self.0.lock().unwrap();
        s.e.completed(&mut s.g)
    }
    fn wait(&mut self, seqno: u32, ms: u64) -> Result<(), i64> {
        let s = &mut *self.0.lock().unwrap();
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
        Err(-95)
    }
    fn dmabuf_slot(&self, _fd: u32) -> Result<u32, i64> {
        Err(-9)
    }
    fn privileged(&self) -> bool {
        false
    }
    fn now_ns(&self) -> u64 {
        1_000_000_000
    }
}

fn ioc(size: usize, nr: u64) -> u64 {
    3 << 30 | (size as u64) << 16 | 0x64 << 8 | nr
}

fn setup() -> (Kms, TEnv, Arc<Mutex<Shared>>) {
    let mut g = Gpu::new();
    let e = Engine::new(&mut g, Space::new(512 << 20, 640 << 20)).unwrap();
    let hw = Arc::new(Mutex::new(Shared { e, g }));
    let (screen, _view) = crate::fakes::FakeScreen::new(64, 32, false);
    let mut k = Kms::new(screen, String::from("0000:00:02.0"), 60_000);
    k.set_i915(Box::new(ModelHw(hw.clone())), 0x0A26, 9);
    k.open_render(7);
    (k, TEnv { hw: hw.clone(), n: Cell::new(0) }, hw)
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
    let r = call(k, env, 0x69, &mut b);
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
    // card0's calls stay KMS-only: i915 calls on a non-render file are refused
    k.open(8);
    let mut b = [0u8; 16];
    p64(&mut b, 0, 4096);
    assert_eq!(k.ioctl(&env, 8, ioc(16, 0x5b), b.as_mut_ptr() as u64), -22);
}
