//! The kernel's reading of the adapter's virtio capabilities (`src/arch/virtio_gpu.rs`).

use crate::virtio_gpu::*;

fn cap(cfg: &mut [u8; 256], at: usize, next: u8, kind: u8, bar: u8, off: u32, len: u32) {
    cfg[at] = CAP_VENDOR;
    cfg[at + 1] = next;
    cfg[at + 2] = 16;
    cfg[at + 3] = kind;
    cfg[at + 4] = bar;
    cfg[at + 8..at + 12].copy_from_slice(&off.to_le_bytes());
    cfg[at + 12..at + 16].copy_from_slice(&len.to_le_bytes());
}

/// QEMU's virtio-vga: an MSI-X capability first, then common/isr/device/notify on BAR 2,
/// the configuration window last.
fn qemu() -> [u8; 256] {
    let mut c = [0u8; 256];
    c[6] = 0x10;
    c[0x34] = 0x98;
    c[0x98] = 0x11; // MSI-X
    c[0x99] = 0x84;
    cap(&mut c, 0x84, 0x70, CFG_PCI, 0, 0, 0);
    cap(&mut c, 0x70, 0x60, CFG_NOTIFY, 2, 0x3000, 0x1000);
    c[0x70 + 16..0x70 + 20].copy_from_slice(&4u32.to_le_bytes());
    c[0x70 + 2] = 20;
    cap(&mut c, 0x60, 0x50, CFG_DEVICE, 2, 0x2000, 0x1000);
    cap(&mut c, 0x50, 0x40, CFG_ISR, 2, 0x1000, 0x1000);
    cap(&mut c, 0x40, 0x00, CFG_COMMON, 2, 0x0000, 0x1000);
    c
}

#[test]
fn qemus_layout_is_read() {
    let c = parse_caps(&qemu());
    assert_eq!(c.common, Some(Region { bar: 2, offset: 0, length: 0x1000 }));
    assert_eq!(c.isr, Some(Region { bar: 2, offset: 0x1000, length: 0x1000 }));
    assert_eq!(c.device, Some(Region { bar: 2, offset: 0x2000, length: 0x1000 }));
    assert_eq!(c.notify, Some(Region { bar: 2, offset: 0x3000, length: 0x1000 }));
    assert_eq!(c.notify_mult, 4);
    assert_eq!(c.pci_cfg, Some(0x84));
}

#[test]
fn no_capability_list_or_a_broken_one() {
    let mut c = qemu();
    c[6] = 0;
    assert_eq!(parse_caps(&c), Caps::default());
    // A loop: the walk ends
    let mut c = qemu();
    c[0x41] = 0x98;
    let p = parse_caps(&c);
    assert!(p.common.is_some());
    // A pointer into the header or past the end
    let mut c = qemu();
    c[0x34] = 0x10;
    assert_eq!(parse_caps(&c), Caps::default());
    let mut c = qemu();
    c[0x34] = 0xF8;
    assert_eq!(parse_caps(&c), Caps::default());
}

#[test]
fn the_first_of_each_kind_wins_and_bad_bars_are_skipped() {
    let mut c = qemu();
    // A second common capability later in the list (ignored); a first one with BAR 7 (skipped)
    c[0x41] = 0xA0;
    cap(&mut c, 0xA0, 0xB0, CFG_COMMON, 4, 0x8000, 0x100);
    cap(&mut c, 0xB0, 0x00, CFG_COMMON, 3, 0x9000, 0x100);
    c[0x99] = 0xC0;
    cap(&mut c, 0xC0, 0x84, CFG_COMMON, 7, 0, 0x100);
    let p = parse_caps(&c);
    assert_eq!(p.common, Some(Region { bar: 2, offset: 0, length: 0x1000 }));
}

#[test]
fn arguments_need_every_region_and_its_bar() {
    let c = parse_caps(&qemu());
    let bars = [0, 0, 0xC000_0000, 0, 0, 0];
    let a = args(&c, &bars).unwrap();
    assert_eq!(a, vec!["common=0xc0000000", "notify=0xc0003000", "mult=4", "isr=0xc0001000", "device=0xc0002000"]);
    assert!(args(&c, &[0; 6]).is_none(), "BAR not assigned");
    let mut no_isr = c;
    no_isr.isr = None;
    assert!(args(&no_isr, &bars).is_none());
}

#[test]
fn grants_cover_the_pages_merged() {
    let c = parse_caps(&qemu());
    let g = grants(&c, &[0, 0, 0xC000_0000, 0, 0, 0]);
    assert_eq!(g, vec![(0xC000_0000, 0x4000)]);
    // Regions apart stay apart; a region not page-aligned covers its pages
    let mut c2 = c;
    c2.device = Some(Region { bar: 4, offset: 0x10, length: 0x20 });
    let g = grants(&c2, &[0, 0, 0xC000_0000, 0, 0xD000_0000, 0]);
    assert_eq!(g, vec![(0xC000_0000, 0x2000), (0xC000_3000, 0x1000), (0xD000_0000, 0x1000)]);
    assert!(grants(&c, &[0; 6]).is_empty());
}

#[test]
fn add_range_merges_overlapping_and_touching() {
    let mut v = Vec::new();
    add_range(&mut v, 0x3000, 0x4000);
    add_range(&mut v, 0x1000, 0x2000);
    add_range(&mut v, 0x2000, 0x3000);
    assert_eq!(v, vec![(0x1000, 0x3000)]);
    add_range(&mut v, 0x8000, 0x9000);
    add_range(&mut v, 0x5000, 0x5000);
    assert_eq!(v, vec![(0x1000, 0x3000), (0x8000, 0x1000)]);
    add_range(&mut v, 0x0, 0x10000);
    assert_eq!(v, vec![(0, 0x10000)]);
}
