//! The split virtqueue (`virtq.rs`) against a device played by the test.

use crate::virtq::*;

struct Mem(Vec<u64>); // 8-byte aligned

impl Mem {
    fn new(bytes: usize) -> Self {
        Mem(vec![0u64; bytes / 8 + 1])
    }
    fn ptr(&mut self) -> *mut u8 {
        self.0.as_mut_ptr() as *mut u8
    }
    fn b(&self) -> &[u8] {
        unsafe { core::slice::from_raw_parts(self.0.as_ptr() as *const u8, self.0.len() * 8) }
    }
    fn r16(&self, o: usize) -> u16 {
        u16::from_le_bytes(self.b()[o..o + 2].try_into().unwrap())
    }
    fn r32(&self, o: usize) -> u32 {
        u32::from_le_bytes(self.b()[o..o + 4].try_into().unwrap())
    }
    fn r64(&self, o: usize) -> u64 {
        u64::from_le_bytes(self.b()[o..o + 8].try_into().unwrap())
    }
    fn w16(&mut self, o: usize, v: u16) {
        let p = self.ptr();
        unsafe { core::ptr::write(p.add(o) as *mut u16, v.to_le()) }
    }
    fn w32(&mut self, o: usize, v: u32) {
        let p = self.ptr();
        unsafe { core::ptr::write(p.add(o) as *mut u32, v.to_le()) }
    }
}

/// The device uses the next available chain: writes (head, len) into the used ring.
fn device_use(m: &mut Mem, size: u16, used_idx: &mut u16, head: u16, len: u32) {
    let (_, _, u, _) = layout(size);
    let slot = (*used_idx % size) as usize;
    m.w32(u + 4 + 8 * slot, head as u32);
    m.w32(u + 4 + 8 * slot + 4, len);
    *used_idx = used_idx.wrapping_add(1);
    m.w16(u + 2, *used_idx);
}

#[test]
fn layout_follows_the_specification() {
    // 64 entries: 1024 bytes of descriptors, avail 4+128+2, used aligned to 4
    let (d, a, u, t) = layout(64);
    assert_eq!((d, a), (0, 1024));
    assert_eq!(u, (1024 + 134 + 3) & !3);
    assert_eq!(t, u + 4 + 8 * 64 + 2);
    assert_eq!(u % 4, 0);
    let (_, _, u, _) = layout(16);
    assert_eq!(u % 4, 0);
}

#[test]
fn chains_descriptors_and_publish() {
    let size = 16;
    let mut m = Mem::new(layout(size).3);
    let mut q = unsafe { Vq::new(size, m.ptr(), 0x10_0000) };
    let (da, aa, ua) = q.addrs();
    assert_eq!((da, aa, ua), (0x10_0000, 0x10_0000 + layout(size).1 as u64, 0x10_0000 + layout(size).2 as u64));
    let h = q.add(&[Buf { addr: 0xA000, len: 40, write: false }, Buf { addr: 0xB000, len: 24, write: true }]).unwrap();
    assert_eq!(h, 0);
    // Not visible before publish
    let (_, a, _, _) = layout(size);
    assert_eq!(m.r16(a + 2), 0);
    q.publish();
    assert_eq!(m.r16(a + 2), 1);
    assert_eq!(m.r16(a + 4), 0, "ring[0] = head 0");
    // Descriptor 0: read-only, NEXT -> 1; descriptor 1: device-writable, last
    assert_eq!((m.r64(0), m.r32(8), m.r16(12), m.r16(14)), (0xA000, 40, DESC_F_NEXT, 1));
    assert_eq!((m.r64(16), m.r32(24), m.r16(28)), (0xB000, 24, DESC_F_WRITE));
    assert_eq!(q.outstanding(), 1);
}

#[test]
fn used_chains_come_back_and_free_the_batch() {
    let size = 8;
    let mut m = Mem::new(layout(size).3);
    let mut q = unsafe { Vq::new(size, m.ptr(), 0) };
    let h1 = q.add(&[Buf { addr: 1, len: 1, write: false }, Buf { addr: 2, len: 2, write: true }]).unwrap();
    let h2 = q.add(&[Buf { addr: 3, len: 3, write: false }]).unwrap();
    assert_eq!((h1, h2), (0, 2));
    q.publish();
    assert!(q.take_used().is_none());
    let mut ui = 0;
    device_use(&mut m, size, &mut ui, h1, 24);
    assert_eq!(q.take_used(), Some((0, 24)));
    q.batch_done();
    // One outstanding: the descriptors stay taken
    assert!(!q.room(6));
    device_use(&mut m, size, &mut ui, h2, 0);
    assert_eq!(q.take_used(), Some((2, 0)));
    assert!(q.take_used().is_none());
    q.batch_done();
    assert_eq!(q.outstanding(), 0);
    assert!(q.room(8), "all descriptors free again");
}

#[test]
fn a_full_batch_refuses_more() {
    let size = 4;
    let mut m = Mem::new(layout(size).3);
    let mut q = unsafe { Vq::new(size, m.ptr(), 0) };
    let b = Buf { addr: 0, len: 1, write: false };
    assert!(q.add(&[b, b, b]).is_some());
    assert!(q.add(&[b, b]).is_none());
    assert!(q.add(&[b]).is_some());
    assert!(q.add(&[b]).is_none());
    assert!(q.add(&[]).is_none());
}

#[test]
fn indices_wrap_around_the_ring() {
    let size = 4;
    let mut m = Mem::new(layout(size).3);
    let mut q = unsafe { Vq::new(size, m.ptr(), 0) };
    let mut ui = 0u16;
    for i in 0..70_000u32 {
        let h = q.add(&[Buf { addr: i as u64, len: 4, write: true }]).unwrap();
        q.publish();
        device_use(&mut m, size, &mut ui, h, i & 0xFF);
        assert_eq!(q.take_used(), Some((h, i & 0xFF)));
        q.batch_done();
    }
    assert_eq!(q.outstanding(), 0);
}

#[test]
fn reset_forgets_everything() {
    let size = 8;
    let mut m = Mem::new(layout(size).3);
    let mut q = unsafe { Vq::new(size, m.ptr(), 0) };
    q.add(&[Buf { addr: 9, len: 9, write: false }]).unwrap();
    q.publish();
    q.reset();
    assert_eq!(q.outstanding(), 0);
    assert!(q.room(8));
    assert!(m.b()[..layout(size).3].iter().all(|&x| x == 0));
    assert!(q.take_used().is_none());
}
