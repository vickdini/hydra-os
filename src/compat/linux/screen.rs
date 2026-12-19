//! # The screen as a picture (wave 16, group 16-R)
//!
//! Character device 1:250 (no node is made: `hydra-shot` makes one in a private directory
//! with `mknod`). Opening it, which needs `CAP_SYS_ADMIN` outside a user namespace, copies
//! the hardware framebuffer (the firmware's linear framebuffer, which the console and the
//! display service draw into) into a binary PPM (`P6`, 8-bit RGB); reads return that file
//! from the start, then end of file. Nothing is written to the screen.
//!
//! A GPU (virtio-gpu in QEMU, the Intel display on real computers) scans out the
//! compositor's own buffers, not the firmware framebuffer: there the picture is the firmware
//! framebuffer's last contents (often the boot logo). While a session or the login screen
//! shows, `hydra-shot` therefore asks the display service first (w19-b: DRM device 226:250,
//! `NR_HYDRA_SCREEN_SHOT` in display-server's `kms.rs`) and reads this device only for the
//! console and the boot logo.

use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use spin::Mutex;

use super::chardev::CharDevice;

/// The device number.
pub const RDEV: u64 = super::chardev::makedev(1, 250);

const EPERM: i64 = -1;
const ENODEV: i64 = -19;

/// One snapshot, read from the start.
struct Screen {
    data: Vec<u8>,
    pos: Mutex<usize>,
}

/// The PPM of a `w`x`h` picture whose rows of `stride` 32-bit pixels start at `fb`; `bgr`:
/// bytes B, G, R, x per pixel (otherwise R, G, B, x).
pub fn ppm(fb: &[u8], w: usize, h: usize, stride: usize, bgr: bool) -> Vec<u8> {
    let mut v = alloc::format!("P6\n{} {}\n255\n", w, h).into_bytes();
    v.reserve(w * h * 3);
    for y in 0..h {
        let row = &fb[y * stride * 4..y * stride * 4 + w * 4];
        for p in row.chunks_exact(4) {
            if bgr {
                v.extend_from_slice(&[p[2], p[1], p[0]]);
            } else {
                v.extend_from_slice(&[p[0], p[1], p[2]]);
            }
        }
    }
    v
}

/// Opens the device: the snapshot is taken now.
pub fn open(_flags: u32) -> Result<Arc<dyn CharDevice>, i64> {
    let admin = crate::task::with_current_task_mut(|t| t.caps.effective & (1u64 << 21) != 0 && !t.caps.in_userns).unwrap_or(false);
    if !admin {
        return Err(EPERM);
    }
    let info = crate::video::gop::get_video_info().ok_or(ENODEV)?;
    let (phys, bytes) = crate::video::gop::framebuffer_phys().ok_or(ENODEV)?;
    let (w, h, stride) = (info.width, info.height, info.stride);
    if w == 0 || h == 0 || stride < w || (stride * h * 4) as u64 > bytes {
        return Err(ENODEV);
    }
    // The framebuffer read in rows (it is device memory: one copy per row, then converted)
    let base = crate::memory::frame_allocator::phys_to_virt(phys) as *const u8;
    let mut fb = alloc::vec![0u8; stride * 4 * h];
    for y in 0..h {
        unsafe { core::ptr::copy_nonoverlapping(base.add(y * stride * 4), fb.as_mut_ptr().add(y * stride * 4), w * 4) };
    }
    Ok(Arc::new(Screen { data: ppm(&fb, w, h, stride, info.is_bgr), pos: Mutex::new(0) }))
}

impl CharDevice for Screen {
    fn read(&self, buf: &mut [u8]) -> i64 {
        let mut pos = self.pos.lock();
        let n = buf.len().min(self.data.len() - *pos);
        buf[..n].copy_from_slice(&self.data[*pos..*pos + n]);
        *pos += n;
        n as i64
    }
    fn poll_events(&self) -> u32 {
        0x41
    }
    fn add_wait_queues(&self, _waits: &mut crate::task::wait::WaitSet) {}
    fn rdev(&self) -> u64 {
        RDEV
    }
    fn path(&self) -> String {
        String::from("/dev/hydra-screen")
    }
    fn set_nonblock(&self, _on: bool) {}
    fn nonblock(&self) -> bool {
        false
    }
}
