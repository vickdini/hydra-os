//! wave14 GI: the CPU cache flushes display-server does for a device that does not snoop
//! (the Intel display, `GPU_F_CPU_FLUSH`).

use crate::kms::{flush_rect, rect_rows};

#[test]
fn the_damaged_rectangle_is_its_rows_clipped_to_the_picture_and_buffer() {
    // 100 x 50 picture, pitch 512, at offset 64
    let rows: Vec<_> = rect_rows(1 << 20, 64, 512, 100, 50, (10, 2, 20, 5)).collect();
    assert_eq!(rows, vec![(64 + 2 * 512 + 40, 40), (64 + 3 * 512 + 40, 40), (64 + 4 * 512 + 40, 40)]);
    // Clipped to the picture
    let rows: Vec<_> = rect_rows(1 << 20, 0, 512, 100, 50, (90, 48, 500, 500)).collect();
    assert_eq!(rows, vec![(48 * 512 + 360, 40), (49 * 512 + 360, 40)]);
    // Nothing outside the buffer, nothing for an empty rectangle
    assert_eq!(rect_rows(1024, 0, 512, 100, 50, (0, 0, 100, 50)).count(), 2);
    assert_eq!(rect_rows(1 << 20, 0, 512, 100, 50, (5, 5, 5, 9)).count(), 0);
}

#[test]
fn flushing_a_real_buffer_keeps_its_contents() {
    let mut buf = vec![0x5Au8; 64 * 1024];
    flush_rect(buf.as_mut_ptr(), buf.len() as u64, 0, 256, 64, 64, (0, 0, 64, 64));
    flush_rect(core::ptr::null_mut(), 0, 0, 256, 64, 64, (0, 0, 64, 64));
    assert!(buf.iter().all(|b| *b == 0x5A));
}
