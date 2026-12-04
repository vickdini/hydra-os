//! The kernel's console takeover (`src/arch/igfx.rs`): what it writes back.

use crate::igfx::{console_writes, PLANE_REGS};

#[test]
fn console_gets_the_firmware_planes_back_surface_last() {
    let mut saved = [[0u32; 5]; 3];
    // Pipe A as the firmware left it: enabled, BGRX, stride 7680, surface 0
    saved[0] = [0x9800_4000, 0, 7680, 0, 0];
    let w = console_writes(&saved);
    // Every pipe's cursor off
    for p in 0..3u32 {
        assert!(w.contains(&(0x70080 + 0x1000 * p, 0)));
        assert!(w.contains(&(0x70084 + 0x1000 * p, 0)));
    }
    // Pipe A's plane registers, the surface (which arms the change) after the others
    let a: Vec<_> = w.iter().filter(|(o, _)| PLANE_REGS.contains(o)).copied().collect();
    assert_eq!(a.len(), 5);
    assert_eq!(a.last(), Some(&(0x7019C, 0)));
    assert!(a.contains(&(0x70180, 0x9800_4000)));
    assert!(a.contains(&(0x70188, 7680)));
    // Disabled planes (B, C) are not touched
    assert!(!w.iter().any(|(o, _)| *o == 0x71180 || *o == 0x7219C));
}

#[test]
fn nothing_saved_enabled_means_cursors_only() {
    let w = console_writes(&[[0; 5]; 3]);
    assert_eq!(w.len(), 6);
    assert!(w.iter().all(|(_, v)| *v == 0));
}
