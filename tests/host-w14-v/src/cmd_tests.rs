//! The driver's command encoding, answers and EDID modes (`cmd.rs`).

use crate::cmd::*;

fn rd32(b: &[u8], o: usize) -> u32 {
    u32::from_le_bytes(b[o..o + 4].try_into().unwrap())
}
fn rd64(b: &[u8], o: usize) -> u64 {
    u64::from_le_bytes(b[o..o + 8].try_into().unwrap())
}

#[test]
fn headers_and_fences() {
    let h = hdr(CMD_RESOURCE_FLUSH, 0, 0);
    assert_eq!(h.len(), HDR);
    assert_eq!((rd32(&h, 0), rd32(&h, 4), rd64(&h, 8)), (CMD_RESOURCE_FLUSH, 0, 0));
    let h = hdr(CMD_TRANSFER_TO_HOST_2D, 77, 3);
    assert_eq!((rd32(&h, 4), rd64(&h, 8), rd32(&h, 16)), (FLAG_FENCE, 77, 3));
}

#[test]
fn command_sizes_match_virtio_gpu_h() {
    // struct sizes of the specification (header 24 + body)
    assert_eq!(get_display_info().len(), 24);
    assert_eq!(get_edid(0).len(), 32);
    assert_eq!(resource_create_2d(1, FORMAT_B8G8R8X8, 64, 32).len(), 40);
    assert_eq!(attach_backing(1, &[(0x1000, 4096)]).len(), 32 + 16);
    assert_eq!(attach_backing(1, &[(0x1000, 4096), (0x9000, 8192)]).len(), 32 + 32);
    assert_eq!(detach_backing(1).len(), 32);
    assert_eq!(resource_unref(1).len(), 32);
    assert_eq!(set_scanout(0, 1, &Rect::new(0, 0, 8, 8)).len(), 48);
    assert_eq!(transfer_to_host_2d(1, &Rect::new(0, 0, 8, 8), 8, 0).len(), 56);
    assert_eq!(resource_flush(1, &Rect::new(0, 0, 8, 8), 0).len(), 48);
    assert_eq!(cursor(true, 0, 1, 2, 3, 4, 5).len(), 56);
}

#[test]
fn fields_are_where_the_device_reads_them() {
    let c = resource_create_2d(7, FORMAT_B8G8R8A8, 640, 480);
    assert_eq!((rd32(&c, 24), rd32(&c, 28), rd32(&c, 32), rd32(&c, 36)), (7, FORMAT_B8G8R8A8, 640, 480));
    let a = attach_backing(7, &[(0x1234_5000, 0x2000)]);
    assert_eq!((rd32(&a, 24), rd32(&a, 28), rd64(&a, 32), rd32(&a, 40)), (7, 1, 0x1234_5000, 0x2000));
    let s = set_scanout(0, 7, &Rect::new(1, 2, 3, 4));
    assert_eq!((rd32(&s, 24), rd32(&s, 28), rd32(&s, 32), rd32(&s, 36), rd32(&s, 40), rd32(&s, 44)), (1, 2, 3, 4, 0, 7));
    let f = resource_flush(7, &Rect::new(5, 6, 7, 8), 0);
    assert_eq!((rd32(&f, 24), rd32(&f, 36), rd32(&f, 40)), (5, 8, 7));
    let m = cursor(false, 0, -3, 40, 9, 1, 2);
    assert_eq!(rd32(&m, 0), CMD_MOVE_CURSOR);
    assert_eq!((rd32(&m, 28) as i32, rd32(&m, 32), rd32(&m, 40), rd32(&m, 44), rd32(&m, 48)), (-3, 40, 9, 1, 2));
    assert_eq!(rd32(&cursor(true, 0, 0, 0, 9, 0, 0), 0), CMD_UPDATE_CURSOR);
}

#[test]
fn transfer_offset_is_the_rectangles_first_pixel() {
    let t = transfer_to_host_2d(3, &Rect::new(10, 20, 30, 40), 1280, 0);
    assert_eq!(rd64(&t, 40), (20 * 1280 + 10) * 4);
    assert_eq!(rd32(&t, 48), 3);
    // Large values do not overflow 32 bits
    let t = transfer_to_host_2d(3, &Rect::new(0, 4000, 1, 1), 4096, 0);
    assert_eq!(rd64(&t, 40), 4000 * 4096 * 4);
}

#[test]
fn errors_map_to_errnos() {
    assert_eq!(errno_of(RESP_OK_NODATA), 0);
    assert_eq!(errno_of(RESP_OK_EDID), 0);
    assert_eq!(errno_of(RESP_ERR_OUT_OF_MEMORY), -12);
    assert_eq!(errno_of(RESP_ERR_INVALID_RESOURCE_ID), -2);
    assert_eq!(errno_of(RESP_ERR_INVALID_PARAMETER), -22);
    assert_eq!(errno_of(RESP_ERR_INVALID_SCANOUT_ID), -22);
    assert_eq!(errno_of(RESP_ERR_UNSPEC), -5);
    assert_eq!(errno_of(0), -5, "no answer written: an I/O error");
}

#[test]
fn display_info_parses_and_rejects() {
    let mut b = vec![0u8; DISPLAY_INFO_LEN];
    b[0..4].copy_from_slice(&RESP_OK_DISPLAY_INFO.to_le_bytes());
    let o = HDR;
    b[o + 8..o + 12].copy_from_slice(&1280u32.to_le_bytes());
    b[o + 12..o + 16].copy_from_slice(&800u32.to_le_bytes());
    b[o + 16..o + 20].copy_from_slice(&1u32.to_le_bytes());
    let d = parse_display_info(&b).unwrap();
    assert_eq!(d.len(), 16);
    assert_eq!(d[0], (true, 1280, 800));
    assert_eq!(d[1], (false, 0, 0));
    assert!(parse_display_info(&b[..100]).is_none(), "short");
    b[0] = 0;
    assert!(parse_display_info(&b).is_none(), "wrong type");
}

#[test]
fn edid_answer_is_clamped() {
    let mut b = vec![0u8; HDR + 8 + 16];
    b[0..4].copy_from_slice(&RESP_OK_EDID.to_le_bytes());
    b[HDR..HDR + 4].copy_from_slice(&5000u32.to_le_bytes());
    b[HDR + 8] = 0xAB;
    let e = parse_edid_resp(&b).unwrap();
    assert_eq!(e.len(), 16, "no more than the answer holds");
    assert_eq!(e[0], 0xAB);
    assert!(parse_edid_resp(&b[..HDR]).is_none());
}

/// An EDID: detailed 1280x800 (71 MHz), standard 1920x1080@60, established 640x480,
/// 800x600, 1024x768.
fn edid() -> Vec<u8> {
    let mut e = vec![0u8; 128];
    e[0..8].copy_from_slice(&[0, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0]);
    e[35] = 0x20 | 0x01;
    e[36] = 0x08;
    for s in 0..8 {
        e[38 + s * 2] = 1;
        e[39 + s * 2] = 1;
    }
    e[38] = (1920 / 8 - 31) as u8;
    e[39] = 3 << 6;
    let o = 54;
    e[o..o + 2].copy_from_slice(&7100u16.to_le_bytes());
    e[o + 2] = 0x00;
    e[o + 3] = 0xA0;
    e[o + 4] = 0x50;
    e[o + 5] = 0x20;
    e[o + 6] = 23;
    e[o + 7] = 0x30;
    let sum = e[..127].iter().fold(0u8, |a, &b| a.wrapping_add(b));
    e[127] = 0u8.wrapping_sub(sum);
    e
}

#[test]
fn edid_modes_detailed_standard_established() {
    let m = edid_modes(&edid());
    let sizes: Vec<(u32, u32)> = m.iter().map(|m| (m.w, m.h)).collect();
    assert_eq!(sizes, vec![(1280, 800), (1920, 1080), (640, 480), (800, 600), (1024, 768)]);
    let hz = m[0].mhz;
    assert!((59_800..60_000).contains(&hz), "1280x800 at {hz} mHz");
    assert_eq!(m[1].mhz, 60_000);
}

#[test]
fn broken_edids_give_no_modes() {
    let mut e = edid();
    e[127] ^= 1;
    assert!(edid_modes(&e).is_empty(), "checksum");
    let mut e = edid();
    e[1] = 0;
    assert!(edid_modes(&e).is_empty(), "header");
    assert!(edid_modes(&e[..100]).is_empty(), "short");
    assert!(edid_modes(&[]).is_empty());
}

#[test]
fn mode_list_preferred_first_then_largest_and_within_limits() {
    let l = mode_list((1280, 800), &edid(), 16 << 20, 4096);
    let sizes: Vec<(u32, u32)> = l.iter().map(|m| (m.w, m.h)).collect();
    assert_eq!(sizes, vec![(1280, 800), (1920, 1080), (1024, 768), (800, 600), (640, 480)]);
    // One DMA buffer of 1024x768 at most: the preferred one does not fit either
    let l = mode_list((1280, 800), &edid(), 1024 * 768 * 4, 4096);
    let sizes: Vec<(u32, u32)> = l.iter().map(|m| (m.w, m.h)).collect();
    assert_eq!(sizes, vec![(1024, 768), (800, 600), (640, 480)]);
    // No EDID: only the scanout's size
    assert_eq!(mode_list((800, 600), &[], 16 << 20, 4096).len(), 1);
    assert!(mode_list((0, 0), &[], 16 << 20, 4096).is_empty());
    // Side limit
    let l = mode_list((1280, 800), &edid(), 16 << 20, 1280);
    assert!(l.iter().all(|m| m.w <= 1280 && m.h <= 1280));
}

#[test]
fn damage_round_trip_and_empty() {
    let d = pack_damage(1, 2, 300, 400);
    assert_eq!(unpack_damage(d), Rect::new(1, 2, 299, 398));
    assert!(unpack_damage(pack_damage(5, 5, 5, 9)).is_empty());
    assert!(unpack_damage(pack_damage(9, 5, 5, 9)).is_empty());
    assert_eq!(unpack_damage(pack_damage(0, 0, 70000, 70000)), Rect::new(0, 0, 0xFFFF, 0xFFFF), "saturated");
}

#[test]
fn clip_rectangles() {
    let screen = Rect::new(0, 0, 100, 50);
    assert_eq!(Rect::new(90, 40, 20, 20).clip(&screen), Rect::new(90, 40, 10, 10));
    assert!(Rect::new(200, 0, 5, 5).clip(&screen).is_empty());
    assert_eq!(Rect::new(0, 0, u32::MAX, u32::MAX).clip(&screen), screen, "no overflow");
}

#[test]
fn drm_formats() {
    assert_eq!(format_of_drm(DRM_XRGB8888), Some(FORMAT_B8G8R8X8));
    assert_eq!(format_of_drm(DRM_ARGB8888), Some(FORMAT_B8G8R8A8));
    assert_eq!(format_of_drm(0x3231_4752), None);
}

#[test]
fn three_d_command_sizes_and_fields() {
    let c = ctx_create(5, b"drm4");
    assert_eq!(c.len(), 24 + 8 + 64);
    assert_eq!((rd32(&c, 0), rd32(&c, 16), rd32(&c, 24)), (CMD_CTX_CREATE, 5, 4));
    assert_eq!(&c[32..36], b"drm4");
    let long = [b'x'; 100];
    assert_eq!(rd32(&ctx_create(1, &long), 24), 63, "name cut to 63 bytes");
    assert_eq!(ctx_destroy(5).len(), 24);
    let a = ctx_resource(true, 5, 9);
    assert_eq!((a.len(), rd32(&a, 0), rd32(&a, 16), rd32(&a, 24)), (32, CMD_CTX_ATTACH_RESOURCE, 5, 9));
    assert_eq!(rd32(&ctx_resource(false, 5, 9), 0), CMD_CTX_DETACH_RESOURCE);
    let r = Res3d { target: 2, format: 1, bind: 2, width: 64, height: 32, depth: 1, array_size: 1, last_level: 0, nr_samples: 0, flags: 0 };
    let c = resource_create_3d(7, &r);
    assert_eq!(c.len(), 72);
    assert_eq!((rd32(&c, 24), rd32(&c, 28), rd32(&c, 32), rd32(&c, 36), rd32(&c, 40), rd32(&c, 44)), (7, 2, 1, 2, 64, 32));
    let t = transfer_3d(false, 5, 7, &Box3 { x: 1, y: 2, z: 0, w: 3, h: 4, d: 1 }, 0x40, 0, 256, 0, 0);
    assert_eq!(t.len(), 72);
    assert_eq!((rd32(&t, 0), rd32(&t, 16), rd32(&t, 24), rd32(&t, 36), rd64(&t, 48), rd32(&t, 56), rd32(&t, 64)), (CMD_TRANSFER_FROM_HOST_3D, 5, 1, 3, 0x40, 7, 256));
    assert_eq!(rd32(&transfer_3d(true, 5, 7, &Box3::default(), 0, 0, 0, 0, 0), 0), CMD_TRANSFER_TO_HOST_3D);
    let s = submit_3d(5, 92, 0);
    assert_eq!((s.len(), rd32(&s, 0), rd32(&s, 16), rd32(&s, 24)), (32, CMD_SUBMIT_3D, 5, 92));
    assert_eq!(get_capset_info(1).len(), 32);
    let g = get_capset(2, 2);
    assert_eq!((g.len(), rd32(&g, 24), rd32(&g, 28)), (32, 2, 2));
}

#[test]
fn capset_info_answers() {
    let mut b = vec![0u8; CAPSET_INFO_LEN];
    b[0..4].copy_from_slice(&RESP_OK_CAPSET_INFO.to_le_bytes());
    b[24..28].copy_from_slice(&2u32.to_le_bytes());
    b[28..32].copy_from_slice(&2u32.to_le_bytes());
    b[32..36].copy_from_slice(&1408u32.to_le_bytes());
    assert_eq!(parse_capset_info(&b), Some((2, 2, 1408)));
    assert!(parse_capset_info(&b[..30]).is_none());
    b[0] = 0;
    assert!(parse_capset_info(&b).is_none());
}
