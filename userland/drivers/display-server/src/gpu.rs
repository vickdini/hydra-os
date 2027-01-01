//! # The virtio-gpu driver as the screen's device (wave 14, Group V)
//!
//! When the supervisor started the virtio-gpu driver (`userland/drivers/virtio-gpu`,
//! endpoint `ENDPOINT_GPU_DEV`), the DRM layer (`kms.rs`) shows pictures through it instead
//! of copying them to the firmware framebuffer: dumb buffers are DMA memory the driver
//! makes ([`alloc`]), framebuffers are host resources over them, a flip is a transfer and a
//! flush of the damage, the cursor is the device's. This file is the [`kms::Gpu`] over the
//! driver's `MSG_GPU_*` calls (`src/ipc/protocol.rs`).

use alloc::vec::Vec;
use core::sync::atomic::{AtomicU64, Ordering};

use hydra_rt::mem::MemObj;
use hydra_rt::protocol::{
    MSG_GPU_I915_CTX, MSG_GPU_I915_EXEC, MSG_GPU_I915_HWS, MSG_GPU_I915_MAP, MSG_GPU_I915_TIMESTAMP, MSG_GPU_I915_VM, MSG_GPU_I915_WAIT, // wave14 GR
    ENDPOINT_GPU_DEV, MSG_GPU_ALLOC, MSG_GPU_CMD, MSG_GPU_STAGING, MSG_GPU_CURSOR, MSG_GPU_EDID, MSG_GPU_INFO, MSG_GPU_MODE, MSG_GPU_PRESENT, MSG_GPU_REPLY, MSG_GPU_RES_CREATE, MSG_GPU_RES_DESTROY,
};
use hydra_rt::{sys, Message};

use crate::kms;

const EIO: i64 = -5;
const EINVAL: i64 = -22;
const ENODEV: i64 = -19;

/// The driver's generation as of its last answer (shared: buffer allocations answer it too).
static GEN: AtomicU64 = AtomicU64::new(0);

/// One call to the driver: `[a, b]` of the answer, or the error. Every answer carries the
/// device's generation in its last word.
fn call(label: u32, args: [u64; 4]) -> Result<[u64; 2], i64> {
    match sys::svc_call(ENDPOINT_GPU_DEV, Message::new(label as u64, args), 0) {
        Ok(m) if m.label == MSG_GPU_REPLY as u64 => {
            if label != MSG_GPU_EDID {
                GEN.store(m.args[3], Ordering::Release);
            }
            if m.args[0] != 0 {
                Err(m.args[0] as i64)
            } else {
                Ok([m.args[1], m.args[2]])
            }
        }
        Ok(_) => Err(EIO),
        Err(e) => Err(if e == ENODEV { ENODEV } else { EIO }),
    }
}

/// New buffer memory the GPU reaches: (our handle to it, its device address).
pub fn alloc(size: u64) -> Result<(u32, u64), i64> {
    call(MSG_GPU_ALLOC, [size, 0, 0, 0]).map(|[h, dev]| (h as u32, dev))
}

/// The driver as the DRM layer's device; 3D: its staging memory (our view), got at the
/// first 3D command.
pub struct Dev {
    staging: Option<(MemObj, *mut u8)>,
    // wave14 GI: the device does not see the CPU's caches (`GPU_F_CPU_FLUSH`: the Intel display)
    cpu_flush: bool,
}

// SAFETY: the staging mapping is used under the DRM layer's lock only
unsafe impl Send for Dev {}

/// The staging memory: the command at 0, its answer at [`RESP_AT`].
const STAGING: usize = 1 << 20;
const RESP_AT: usize = STAGING / 2;

impl Dev {
    fn staging(&mut self) -> Result<*mut u8, i64> {
        if let Some((_, p)) = self.staging {
            return Ok(p);
        }
        let [h, _dev] = call(MSG_GPU_STAGING, [0; 4])?;
        let obj = MemObj::from_raw(h as u32);
        let p = obj.map(0, STAGING as u64, hydra_rt::mem::PROT_RW)?;
        self.staging = Some((obj, p));
        Ok(p)
    }

    fn cmd3d_once(&mut self, c: &[u8], resp_len: usize) -> Result<Vec<u8>, i64> {
        if c.len() > RESP_AT || resp_len > STAGING - RESP_AT {
            return Err(EINVAL);
        }
        let p = self.staging()?;
        // SAFETY: inside our mapping of the staging memory
        unsafe { core::ptr::copy_nonoverlapping(c.as_ptr(), p, c.len()) };
        let [e, _ty] = call(MSG_GPU_CMD, [0, c.len() as u64, RESP_AT as u64, resp_len as u64])?;
        let _ = e;
        let mut a = alloc::vec![0u8; resp_len];
        // SAFETY: the answer, inside the mapping
        unsafe { core::ptr::copy_nonoverlapping(p.add(RESP_AT), a.as_mut_ptr(), resp_len) };
        Ok(a)
    }
}

impl kms::Gpu for Dev {
    fn create(&mut self, res: u32, w: u32, h: u32, format: u32, addr: u64) -> Result<(), i64> {
        call(MSG_GPU_RES_CREATE, [res as u64, (w as u64) << 32 | h as u64, format as u64, addr]).map(|_| ())
    }

    fn destroy(&mut self, res: u32) -> Result<(), i64> {
        call(MSG_GPU_RES_DESTROY, [res as u64, 0, 0, 0]).map(|_| ())
    }

    fn present(&mut self, res: u32, xy: (u32, u32), wh: (u32, u32), d: (u32, u32, u32, u32)) -> Result<(), i64> {
        let c = |v: u32| v.min(0xFFFF) as u64;
        let damage = c(d.0) | c(d.1) << 16 | c(d.2) << 32 | c(d.3) << 48;
        call(MSG_GPU_PRESENT, [res as u64, (xy.0 as u64) << 32 | xy.1 as u64, (wh.0 as u64) << 32 | wh.1 as u64, damage]).map(|_| ())
    }

    fn cursor(&mut self, res: u32, x: i32, y: i32, hot: (u32, u32), changed: bool) -> Result<(), i64> {
        call(MSG_GPU_CURSOR, [res as u64, (x as u32 as u64) << 32 | y as u32 as u64, (hot.0 as u64) << 32 | hot.1 as u64, changed as u64]).map(|_| ())
    }

    fn gen(&self) -> u64 {
        GEN.load(Ordering::Acquire)
    }

    // wave14 GI begin
    fn cpu_flush(&self) -> bool {
        self.cpu_flush
    }
    // wave14 GI end

    fn cmd3d(&mut self, c: &[u8], resp_len: usize) -> Result<Vec<u8>, i64> {
        match self.cmd3d_once(c, resp_len) {
            // A restarted driver has new staging memory
            Err(EINVAL) if self.staging.is_some() => {
                self.staging = None;
                self.cmd3d_once(c, resp_len)
            }
            r => r,
        }
    }
}

/// The driver, if it serves: its modes (the preferred one first), the EDID and the number
/// of 3D capability sets (0: no 3D).
pub fn probe() -> Option<(Dev, Vec<(u32, u32)>, Vec<u8>, u32)> {
    let [flags, _pref] = call(MSG_GPU_INFO, [0; 4]).ok()?;
    let n = (flags >> 8 & 0xFF) as usize;
    let mut modes = Vec::new();
    for i in 0..n {
        if let Ok([wh, _mhz]) = call(MSG_GPU_MODE, [i as u64, 0, 0, 0]) {
            modes.push(((wh >> 32) as u32, wh as u32));
        }
    }
    if modes.is_empty() {
        return None;
    }
    let mut edid = Vec::new();
    if flags & hydra_rt::protocol::GPU_F_EDID != 0 {
        let mut off = 0usize;
        loop {
            let Ok(m) = sys::svc_call(ENDPOINT_GPU_DEV, Message::new(MSG_GPU_EDID as u64, [off as u64, 0, 0, 0]), 0) else { break };
            let total = (m.args[1] as usize).min(1024);
            if m.args[0] != 0 || off >= total {
                break;
            }
            let mut b = [0u8; 16];
            b[..8].copy_from_slice(&m.args[2].to_le_bytes());
            b[8..].copy_from_slice(&m.args[3].to_le_bytes());
            edid.extend_from_slice(&b[..(total - off).min(16)]);
            off += 16;
        }
    }
    let capsets = if flags & hydra_rt::protocol::GPU_F_VIRGL != 0 { (flags >> 16 & 0xFF) as u32 } else { 0 };
    let cpu_flush = flags & hydra_rt::protocol::GPU_F_CPU_FLUSH != 0; // wave14 GI
    INFO_FLAGS.store(flags, Ordering::Release); // wave14 GR
    Some((Dev { staging: None, cpu_flush }, modes, edid, capsets))
}

// wave14 GR begin: the Intel render engine under the i915 render node
/// The driver's INFO flags at the probe.
static INFO_FLAGS: AtomicU64 = AtomicU64::new(0);

/// Waits up to `ms` for render ticket `seqno` in the driver's run `run` (-ETIME: not yet;
/// -ESTALE: the driver restarted). w31-g review 3: needs no [`I915Dev`]: display-server's
/// workers wait here without the KMS lock (main.rs `drm_call`; review 4: with the run
/// taken under the lock when the wait was handed over).
pub fn wait_ticket(seqno: u32, ms: u64, run: u64) -> Result<(), i64> {
    // wave14 GR: in slices: the driver serves one call at a time, and a long wait held
    // up every flip and cursor move (NUC run C: "call to 0x33 ... no reply" while a
    // batch hung); between slices the screen goes on. The driver watches for hangs in
    // each slice, as in one long wait.
    const SLICE_MS: u64 = 20;
    let mut left = ms;
    loop {
        let now = left.min(SLICE_MS);
        match call(MSG_GPU_I915_WAIT, [seqno as u64, now, run, 0]) {
            Ok(_) => return Ok(()),
            Err(-62) if left > now => left -= now,
            Err(e) => return Err(e),
        }
    }
}

/// wave14 GR: the run of the driver the render node's ids belong to (its process id, the
/// generation's top bits): the driver refuses a call for another run (ESTALE).
pub fn run() -> u64 {
    GEN.load(Ordering::Acquire) >> 40
}

/// The Intel driver's render engine (`GPU_F_I915`): the device, its PCI id and revision.
pub fn i915() -> Option<(I915Dev, u16, u8)> {
    let flags = INFO_FLAGS.load(Ordering::Acquire);
    if flags & hydra_rt::protocol::GPU_F_I915 == 0 {
        return None;
    }
    let mut d = I915Dev { staging: None, hws: None };
    d.attach().ok()?;
    Some((d, (flags >> 32) as u16, (flags >> 48) as u8))
}

/// The render engine through `MSG_GPU_I915_*`: batches through the staging memory, the
/// finished sequence number read from the shared status page.
pub struct I915Dev {
    staging: Option<(MemObj, *mut u8)>,
    hws: Option<(MemObj, *const u32)>,
}

// SAFETY: the mappings are used under the DRM layer's lock only
unsafe impl Send for I915Dev {}

impl I915Dev {
    /// The staging memory and the status page (again after a restart of the driver).
    fn attach(&mut self) -> Result<(), i64> {
        let [h, _] = call(MSG_GPU_STAGING, [0; 4])?;
        let obj = MemObj::from_raw(h as u32);
        let p = obj.map(0, STAGING as u64, hydra_rt::mem::PROT_RW)?;
        self.staging = Some((obj, p));
        let [h, off] = call(MSG_GPU_I915_HWS, [0; 4])?;
        let obj = MemObj::from_raw(h as u32);
        let p = obj.map(0, 4096, hydra_rt::mem::PROT_READ)?;
        // (w31-g: the ticket slots' byte offset in bits 16..31: 256 quadwords)
        let slots = (off >> 16) as usize & 0xFF8;
        if slots == 0 {
            return Err(EINVAL);
        }
        // SAFETY: inside the page (256 slots of 8 bytes from 0x800 at most)
        self.hws = Some((obj, unsafe { p.add(slots.min(0x800)) } as *const u32));
        Ok(())
    }
}

impl kms::i915::I915Hw for I915Dev {
    fn vm_new(&mut self) -> Result<u32, i64> {
        call(MSG_GPU_I915_VM, [0, 0, run(), 0]).map(|[v, _]| v as u32)
    }
    fn vm_free(&mut self, vm: u32) -> Result<(), i64> {
        call(MSG_GPU_I915_VM, [1, vm as u64, run(), 0]).map(|_| ())
    }
    fn vm_try_free(&mut self, vm: u32) -> Result<(), i64> {
        call(MSG_GPU_I915_VM, [2, vm as u64, run(), 0]).map(|_| ())
    }
    fn ctx_new(&mut self, vm: u32) -> Result<u32, i64> {
        call(MSG_GPU_I915_CTX, [0, vm as u64, run(), 0]).map(|[c, _]| c as u32)
    }
    fn ctx_free(&mut self, ctx: u32) -> Result<(), i64> {
        call(MSG_GPU_I915_CTX, [1, ctx as u64, run(), 0]).map(|_| ())
    }
    fn ctx_resets(&mut self, ctx: u32) -> Result<(u32, u32), i64> {
        call(MSG_GPU_I915_CTX, [2, ctx as u64, run(), 0]).map(|[g, i]| (g as u32, i as u32))
    }
    fn map(&mut self, vm: u32, va: u64, dev: u64, len: u64, cached: bool) -> Result<(), i64> {
        call(MSG_GPU_I915_MAP, [vm as u64 | (cached as u64) << 32 | run() << 40, va, dev, len]).map(|_| ())
    }
    fn unmap(&mut self, vm: u32, va: u64) -> Result<(), i64> {
        call(MSG_GPU_I915_MAP, [vm as u64 | 2 << 32 | run() << 40, va, 0, 0]).map(|_| ())
    }
    fn exec(&mut self, ctx: u32, batch: &[u32], deps: &[u32]) -> Result<u32, i64> {
        // (w31-g: the tickets to follow after the dwords)
        let deps = &deps[..deps.len().min(1024)];
        if (batch.len() + deps.len()) * 4 > STAGING {
            return Err(EINVAL);
        }
        if self.staging.is_none() {
            self.attach()?;
        }
        let (_, p) = self.staging.as_ref().unwrap();
        // SAFETY: inside our mapping of the staging memory
        unsafe {
            core::ptr::copy_nonoverlapping(batch.as_ptr(), *p as *mut u32, batch.len());
            core::ptr::copy_nonoverlapping(deps.as_ptr(), (*p as *mut u32).add(batch.len()), deps.len());
        }
        call(MSG_GPU_I915_EXEC, [ctx as u64, batch.len() as u64, run(), deps.len() as u64]).map(|[s, _]| s as u32)
    }
    fn done(&self, t: u32) -> bool {
        if t == 0 {
            return true;
        }
        match self.hws {
            // SAFETY: inside the shared status page (slot t % 256 of 8 bytes)
            Some((_, p)) => {
                let v = unsafe { core::ptr::read_volatile(p.add((t % 256) as usize * 2)) };
                v.wrapping_sub(t) as i32 >= 0
            }
            // (no status page: the driver went; its work went with it)
            None => true,
        }
    }
    fn ctx_priority(&mut self, ctx: u32, prio: i32) -> Result<(), i64> {
        call(MSG_GPU_I915_CTX, [3, ctx as u64, run(), prio as i64 as u64]).map(|_| ())
    }
    fn wait(&mut self, seqno: u32, ms: u64) -> Result<(), i64> {
        wait_ticket(seqno, ms, run())
    }
    fn timestamp(&mut self) -> Result<u64, i64> {
        call(MSG_GPU_I915_TIMESTAMP, [0; 4]).map(|[t, _]| t)
    }
    // wave14 GR begin: a restarted driver (NUC run B: KWin aborted after `service kill
    // intel_gpu`: batches went through the dead driver's staging memory)
    fn instance(&self) -> u64 {
        // (intel-gpu's generation: its process id from bit 40, console resets below)
        GEN.load(Ordering::Acquire) >> 40
    }
    fn reattach(&mut self) {
        self.staging = None;
        self.hws = None;
    }
    // wave14 GR end
}
// wave14 GR end
