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

#[test]
fn only_haswell_displays_and_the_gtt_size_from_ggc() {
    use crate::igfx::{ggms_mib, haswell_display};
    for id in [0x0A26u16, 0x0A16, 0x0A2E, 0x0402, 0x0412, 0x0416, 0x041E, 0x0D22, 0x0C16] {
        assert!(haswell_display(id), "{:04x}", id);
    }
    // Ivy Bridge, Broadwell, Skylake, made-up neighbours
    for id in [0x0166u16, 0x0162, 0x1616, 0x1916, 0x0A36, 0x0A21, 0x0B26] {
        assert!(!haswell_display(id), "{:04x}", id);
    }
    // The NUC's GGC 0x0209: 2 MiB of GTT
    assert_eq!(ggms_mib(0x0209), 2);
    assert_eq!(ggms_mib(0x0109), 1);
    assert_eq!(ggms_mib(0x0009), 0);
    assert_eq!(ggms_mib(0x0309), 0);
}

#[test]
fn the_console_writes_need_no_list() {
    let mut saved = [[0u32; 5]; 3];
    saved[0] = [0x9800_0000, 0, 7680, 0, 0];
    let mut n = 0;
    crate::igfx::for_console_writes(&saved, |_, _| n += 1);
    assert_eq!(n, crate::igfx::console_writes(&saved).len());
}

#[test]
fn the_driver_is_on_by_default_and_off_with_nointelgpu_or_safe() {
    use crate::igfx::driver_on;
    let words = |list: &'static [&'static str]| move |w: &[u8]| list.iter().any(|x| x.as_bytes() == w);
    assert!(driver_on(words(&[])));
    assert!(driver_on(words(&["intelgpu"])));
    assert!(driver_on(words(&["intelgpu=test", "verbose"])));
    assert!(!driver_on(words(&["nointelgpu"])));
    assert!(!driver_on(words(&["intelgpu", "nointelgpu"])));
    assert!(!driver_on(words(&["safe", "iommu=off", "cpus=1"])));
}

#[test]
fn with_the_default_on_every_boot_renders_unless_off_or_safe() {
    use crate::igfx::render_words_with;
    let words = |list: &'static [&'static str]| move |w: &[u8]| list.iter().any(|x| x.as_bytes() == w);
    let t = |w: crate::igfx::RenderWords| (w.on, w.test, w.quick);
    assert_eq!(t(render_words_with(true, words(&[]))), (true, false, true));
    assert_eq!(t(render_words_with(true, words(&["intelrender=off"]))), (false, false, false));
    assert_eq!(t(render_words_with(true, words(&["safe", "cpus=1"]))), (false, false, false));
    // the full self tests replace the quick check; the old word keeps its old meaning
    assert_eq!(t(render_words_with(true, words(&["intelrender=test"]))), (true, true, false));
    assert_eq!(t(render_words_with(true, words(&["intelrender=test", "intelrender=off"]))), (true, true, false));
    assert_eq!(t(render_words_with(true, words(&["intelrender"]))), (true, false, false));
}

#[test]
fn render_words_offer_the_engine_and_its_self_test() {
    use crate::igfx::render_words;
    let words = |list: &'static [&'static str]| move |w: &[u8]| list.iter().any(|x| x.as_bytes() == w);
    let t = |w: crate::igfx::RenderWords| (w.on, w.test, w.quick);
    assert_eq!(t(render_words(words(&[]))), (false, false, false));
    assert_eq!(t(render_words(words(&["intelrender"]))), (true, false, false));
    assert_eq!(t(render_words(words(&["intelrender=test"]))), (true, true, false));
    // w31-g: as committed the default is off; `intelrender=on` runs it with the quick check
    assert!(!crate::igfx::INTELRENDER_DEFAULT);
    assert_eq!(t(render_words(words(&["intelrender=on"]))), (true, false, true));
    assert_eq!(t(render_words(words(&["intelrender=off"]))), (false, false, false));
    assert_eq!(t(render_words(words(&["intelrender", "intelrender=off"]))), (false, false, false));
    assert_eq!(t(render_words(words(&["intelrender=on", "safe"]))), (false, false, false));
    // without the driver (MMIO unknown) stopping the engine does nothing
    crate::igfx::render_stop();
    assert_eq!(crate::igfx::RENDER_STOPS.load(core::sync::atomic::Ordering::Relaxed), 0);
}
