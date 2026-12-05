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
    Some((Dev { staging: None, cpu_flush }, modes, edid, capsets))
}
