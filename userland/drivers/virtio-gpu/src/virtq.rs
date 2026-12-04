//! # A split virtqueue (virtio 1.x, section 2.7)
//!
//! Three areas in memory the device reads and writes: the descriptor table (16 bytes per
//! descriptor: address, length, flags, next), the available ring (the driver's: flags, idx,
//! ring of heads) and the used ring (the device's: flags, idx, ring of (id, length)). The
//! driver here works in batches: it puts a batch of chains in, publishes the index, notifies
//! the device and waits until the device has used them all, so descriptors are simply taken
//! from the start of the table for every batch.
//!
//! The memory is reached through raw pointers with volatile accesses (shared with the
//! device); the host tests give it ordinary memory and play the device.

use core::sync::atomic::{fence, Ordering};

pub const DESC_F_NEXT: u16 = 1;
pub const DESC_F_WRITE: u16 = 2;

/// Byte offsets of the three areas for a queue of `size` entries and the bytes needed:
/// (descriptors, available ring, used ring, total).
pub fn layout(size: u16) -> (usize, usize, usize, usize) {
    let n = size as usize;
    let desc = 0;
    let avail = desc + 16 * n;
    let avail_end = avail + 4 + 2 * n + 2;
    let used = (avail_end + 3) & !3;
    let total = used + 4 + 8 * n + 2;
    (desc, avail, used, total)
}

/// One buffer of a chain: device address, length, whether the device writes it.
#[derive(Clone, Copy, Debug)]
pub struct Buf {
    pub addr: u64,
    pub len: u32,
    pub write: bool,
}

pub struct Vq {
    pub size: u16,
    mem: *mut u8,
    /// Device address of the memory (the areas' addresses for the device follow from it).
    pub dev: u64,
    avail_idx: u16,
    last_used: u16,
    /// Next free descriptor of the current batch.
    next_desc: u16,
}

// SAFETY: the queue memory belongs to this driver; one thread uses a queue at a time
unsafe impl Send for Vq {}

impl Vq {
    /// A queue of `size` entries over `mem` (at least `layout(size).3` bytes, zeroed),
    /// which the device reaches at `dev`.
    ///
    /// # Safety
    /// `mem` must stay valid and unused by anything else while the queue lives.
    pub unsafe fn new(size: u16, mem: *mut u8, dev: u64) -> Self {
        Self { size, mem, dev, avail_idx: 0, last_used: 0, next_desc: 0 }
    }

    /// The device addresses of the descriptor table, available ring and used ring.
    pub fn addrs(&self) -> (u64, u64, u64) {
        let (d, a, u, _) = layout(self.size);
        (self.dev + d as u64, self.dev + a as u64, self.dev + u as u64)
    }

    fn w16(&self, off: usize, v: u16) {
        // SAFETY: inside the queue memory (offsets from `layout`)
        unsafe { core::ptr::write_volatile(self.mem.add(off) as *mut u16, v.to_le()) }
    }

    fn r16(&self, off: usize) -> u16 {
        // SAFETY: as `w16`
        u16::from_le(unsafe { core::ptr::read_volatile(self.mem.add(off) as *const u16) })
    }

    fn r32(&self, off: usize) -> u32 {
        // SAFETY: as `w16`
        u32::from_le(unsafe { core::ptr::read_volatile(self.mem.add(off) as *const u32) })
    }

    fn write_desc(&self, i: u16, b: &Buf, next: Option<u16>) {
        let o = 16 * i as usize;
        // SAFETY: descriptor `i < size` inside the table
        unsafe {
            core::ptr::write_volatile(self.mem.add(o) as *mut u64, b.addr.to_le());
            core::ptr::write_volatile(self.mem.add(o + 8) as *mut u32, b.len.to_le());
        }
        let flags = if b.write { DESC_F_WRITE } else { 0 } | if next.is_some() { DESC_F_NEXT } else { 0 };
        self.w16(o + 12, flags);
        self.w16(o + 14, next.unwrap_or(0));
    }

    /// Room for a chain of `n` more buffers in the current batch.
    pub fn room(&self, n: usize) -> bool {
        self.next_desc as usize + n <= self.size as usize
    }

    /// Adds chain `bufs` to the batch (not yet visible to the device); its head.
    /// `None` when the batch has no room.
    pub fn add(&mut self, bufs: &[Buf]) -> Option<u16> {
        if bufs.is_empty() || !self.room(bufs.len()) {
            return None;
        }
        let head = self.next_desc;
        for (k, b) in bufs.iter().enumerate() {
            let i = head + k as u16;
            let next = (k + 1 < bufs.len()).then_some(i + 1);
            self.write_desc(i, b, next);
        }
        self.next_desc += bufs.len() as u16;
        let (_, a, _, _) = layout(self.size);
        let slot = self.avail_idx % self.size;
        self.w16(a + 4 + 2 * slot as usize, head);
        self.avail_idx = self.avail_idx.wrapping_add(1);
        Some(head)
    }

    /// Makes the batch visible to the device (the ring entries before the index).
    pub fn publish(&mut self) {
        let (_, a, _, _) = layout(self.size);
        fence(Ordering::SeqCst);
        self.w16(a + 2, self.avail_idx);
        fence(Ordering::SeqCst);
    }

    /// Chains given to the device and not used yet.
    pub fn outstanding(&self) -> u16 {
        self.avail_idx.wrapping_sub(self.last_used)
    }

    /// The next used chain: (head, bytes written), if the device used one.
    pub fn take_used(&mut self) -> Option<(u16, u32)> {
        let (_, _, u, _) = layout(self.size);
        fence(Ordering::SeqCst);
        let idx = self.r16(u + 2);
        if idx == self.last_used {
            return None;
        }
        let slot = (self.last_used % self.size) as usize;
        let id = self.r32(u + 4 + 8 * slot) as u16;
        let len = self.r32(u + 4 + 8 * slot + 4);
        self.last_used = self.last_used.wrapping_add(1);
        Some((id, len))
    }

    /// Ends a batch whose chains were all used: the descriptors are free again.
    pub fn batch_done(&mut self) {
        if self.outstanding() == 0 {
            self.next_desc = 0;
        }
    }

    /// Forgets everything (after a device reset the indices start at 0 again).
    pub fn reset(&mut self) {
        let (_, _, _, total) = layout(self.size);
        // SAFETY: the queue memory
        unsafe { core::ptr::write_bytes(self.mem, 0, total) };
        self.avail_idx = 0;
        self.last_used = 0;
        self.next_desc = 0;
    }
}
