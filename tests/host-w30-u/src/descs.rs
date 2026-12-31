//! Configuration descriptors of USB cameras, built from the UVC 1.1/1.5 specification's
//! descriptor layouts (and its example device, "Desktop Video Camera", section 4 of the
//! 1.1 example document), with the shapes of public `lsusb -v` dumps of common webcams:
//! a high-speed UVC 1.0 webcam with a microphone (modelled on Logitech's C270: YUYV and
//! MJPEG at 160x120..1280x960, eleven isochronous alternates up to 3 x 1020 bytes), a
//! SuperSpeed UVC 1.5 camera (stepwise intervals, endpoint companions), a bulk-streaming
//! UVC 1.1 camera, and a camera whose first streaming interface carries only H.264
//! (frame-based, which this service does not take). No descriptor bytes were copied from
//! any program.

pub fn config(nifaces: u8, body: &[Vec<u8>]) -> Vec<u8> {
    let mut b: Vec<u8> = body.concat();
    let total = (9 + b.len()) as u16;
    let mut c = vec![9, 2, total as u8, (total >> 8) as u8, nifaces, 1, 0, 0x80, 250];
    c.append(&mut b);
    c
}

pub fn iad(first: u8, count: u8) -> Vec<u8> {
    vec![8, 11, first, count, 0x0E, 0x03, 0x00, 0x02]
}

pub fn iface(num: u8, alt: u8, neps: u8, class: u8, sub: u8, proto: u8, istr: u8) -> Vec<u8> {
    vec![9, 4, num, alt, neps, class, sub, proto, istr]
}

pub fn vc_header(bcd: u16, total: u16, clock: u32, ifaces: &[u8]) -> Vec<u8> {
    let mut v = vec![12 + ifaces.len() as u8, 0x24, 1, bcd as u8, (bcd >> 8) as u8, total as u8, (total >> 8) as u8];
    v.extend_from_slice(&clock.to_le_bytes());
    v.push(ifaces.len() as u8);
    v.extend_from_slice(ifaces);
    v
}

pub fn camera_terminal(id: u8, controls: &[u8]) -> Vec<u8> {
    let mut v = vec![15 + controls.len() as u8, 0x24, 2, id, 0x01, 0x02, 0, 0, 0, 0, 0, 0, 0, 0, controls.len() as u8];
    v.extend_from_slice(controls);
    v
}

pub fn processing_unit(id: u8, src: u8, controls: &[u8]) -> Vec<u8> {
    let mut v = vec![10 + controls.len() as u8, 0x24, 5, id, src, 0, 0, controls.len() as u8];
    v.extend_from_slice(controls);
    v.push(0); // iProcessing
    v.push(0); // bmVideoStandards (1.1)
    v
}

pub fn extension_unit(id: u8, src: u8) -> Vec<u8> {
    // a vendor extension unit (GUID, 1 control, 1 input pin, 2-byte bmControls)
    let mut v = vec![27, 0x24, 6, id];
    v.extend_from_slice(&[0x82, 0x06, 0x61, 0x63, 0x70, 0x50, 0xAB, 0x49, 0xB8, 0xCC, 0xB3, 0x85, 0x5E, 0x8D, 0x22, 0x1D]);
    v.extend_from_slice(&[1, 1, src, 2, 0xFF, 0xFF, 0]);
    v
}

pub fn output_terminal(id: u8, src: u8) -> Vec<u8> {
    vec![9, 0x24, 3, id, 0x01, 0x01, 0, src, 0]
}

pub fn int_ep(addr: u8) -> Vec<u8> {
    let mut v = vec![7, 5, addr, 3, 16, 0, 8];
    v.extend_from_slice(&[5, 0x25, 3, 16, 0]);
    v
}

pub fn vs_input_header(nformats: u8, total: u16, ep: u8, link: u8) -> Vec<u8> {
    let mut v = vec![13 + nformats, 0x24, 1, nformats, total as u8, (total >> 8) as u8, ep, 0, link, 0, 0, 0, 1];
    v.extend(std::iter::repeat_n(0, nformats as usize));
    v
}

pub fn fmt_uncompressed(index: u8, nframes: u8, fourcc: &[u8; 4], bpp: u8, default: u8) -> Vec<u8> {
    let mut v = vec![27, 0x24, 4, index, nframes];
    v.extend_from_slice(fourcc);
    v.extend_from_slice(&[0x00, 0x00, 0x10, 0x00, 0x80, 0x00, 0x00, 0xAA, 0x00, 0x38, 0x9B, 0x71]);
    v.extend_from_slice(&[bpp, default, 0, 0, 0, 0]);
    v
}

pub fn fmt_mjpeg(index: u8, nframes: u8, default: u8) -> Vec<u8> {
    vec![11, 0x24, 6, index, nframes, 1, default, 0, 0, 0, 0]
}

pub fn fmt_frame_based_h264(index: u8, nframes: u8) -> Vec<u8> {
    let mut v = vec![28, 0x24, 0x10, index, nframes];
    v.extend_from_slice(b"H264");
    v.extend_from_slice(&[0x00, 0x00, 0x10, 0x00, 0x80, 0x00, 0x00, 0xAA, 0x00, 0x38, 0x9B, 0x71]);
    v.extend_from_slice(&[16, 1, 0, 0, 0, 0, 1]);
    v
}

pub fn frame_frame_based(index: u8, w: u16, h: u16, iv: u32) -> Vec<u8> {
    let mut v = vec![30, 0x24, 0x11, index, 0];
    v.extend_from_slice(&w.to_le_bytes());
    v.extend_from_slice(&h.to_le_bytes());
    v.extend_from_slice(&[0; 8]);
    v.extend_from_slice(&iv.to_le_bytes());
    v.push(1);
    v.extend_from_slice(&0u32.to_le_bytes());
    v.extend_from_slice(&iv.to_le_bytes());
    v
}

/// A frame descriptor (`sub` 5: uncompressed, 7: MJPEG) with discrete intervals.
pub fn frame(sub: u8, index: u8, w: u16, h: u16, max_buf: u32, default: u32, intervals: &[u32]) -> Vec<u8> {
    let mut v = vec![26 + 4 * intervals.len() as u8, 0x24, sub, index, 0];
    v.extend_from_slice(&w.to_le_bytes());
    v.extend_from_slice(&h.to_le_bytes());
    let rate = w as u32 * h as u32 * 16 * 30;
    v.extend_from_slice(&(rate / 6).to_le_bytes());
    v.extend_from_slice(&rate.to_le_bytes());
    v.extend_from_slice(&max_buf.to_le_bytes());
    v.extend_from_slice(&default.to_le_bytes());
    v.push(intervals.len() as u8);
    for i in intervals {
        v.extend_from_slice(&i.to_le_bytes());
    }
    v
}

/// A frame descriptor with a continuous interval range.
pub fn frame_stepwise(sub: u8, index: u8, w: u16, h: u16, max_buf: u32, default: u32, min: u32, max: u32, step: u32) -> Vec<u8> {
    let mut v = frame(sub, index, w, h, max_buf, default, &[]);
    v[0] = 38;
    v.extend_from_slice(&min.to_le_bytes());
    v.extend_from_slice(&max.to_le_bytes());
    v.extend_from_slice(&step.to_le_bytes());
    v
}

pub fn color_matching() -> Vec<u8> {
    vec![6, 0x24, 0x0D, 1, 1, 4]
}

pub fn iso_ep(addr: u8, raw_mps: u16, interval: u8) -> Vec<u8> {
    vec![7, 5, addr, 0x05, raw_mps as u8, (raw_mps >> 8) as u8, interval]
}

pub fn bulk_ep(addr: u8, mps: u16) -> Vec<u8> {
    vec![7, 5, addr, 2, mps as u8, (mps >> 8) as u8, 0]
}

pub fn ss_companion(burst: u8, mult: u8, bpi: u16) -> Vec<u8> {
    vec![6, 0x30, burst, mult, bpi as u8, (bpi >> 8) as u8]
}

/// The intervals of the high-speed webcam (30 down to 5 frames a second).
pub const IV30: [u32; 7] = [333_333, 400_000, 500_000, 666_666, 1_000_000, 1_333_333, 2_000_000];

/// The isochronous alternates of the high-speed webcam (raw `wMaxPacketSize`).
pub const C270_ALTS: [u16; 11] = [0x00C0, 0x0180, 0x0200, 0x0280, 0x0320, 0x03B0, 0x0A80, 0x0B20, 0x0BE0, 0x1380, 0x13FC];

/// A high-speed UVC 1.0 webcam with a microphone.
pub fn c270_like() -> Vec<u8> {
    let sizes: [(u16, u16); 4] = [(640, 480), (160, 120), (320, 240), (1280, 960)];
    let mut vs: Vec<Vec<u8>> = Vec::new();
    vs.push(vs_input_header(2, 0, 0x81, 2));
    vs.push(fmt_uncompressed(1, sizes.len() as u8, b"YUY2", 16, 1));
    for (k, (w, h)) in sizes.iter().enumerate() {
        let ivs: &[u32] = if *w >= 1280 { &IV30[5..] } else { &IV30 };
        vs.push(frame(5, k as u8 + 1, *w, *h, *w as u32 * *h as u32 * 2, ivs[0], ivs));
    }
    vs.push(color_matching());
    vs.push(fmt_mjpeg(2, sizes.len() as u8, 1));
    for (k, (w, h)) in sizes.iter().enumerate() {
        vs.push(frame(7, k as u8 + 1, *w, *h, *w as u32 * *h as u32 * 2, IV30[0], &IV30));
    }
    vs.push(color_matching());
    let mut body = vec![
        iad(0, 2),
        iface(0, 0, 1, 0x0E, 1, 0, 0),
        vc_header(0x0100, 0x4D, 48_000_000, &[1]),
        output_terminal(4, 3),
        extension_unit(3, 2),
        camera_terminal(1, &[0x0A, 0x00, 0x00]),
        processing_unit(2, 1, &[0x5B, 0x16]),
        int_ep(0x87),
        iface(1, 0, 0, 0x0E, 2, 0, 0),
    ];
    body.extend(vs);
    for (k, raw) in C270_ALTS.iter().enumerate() {
        body.push(iface(1, k as u8 + 1, 1, 0x0E, 2, 0, 0));
        body.push(iso_ep(0x81, *raw, 1));
    }
    // the microphone: an audio function after the camera (UAC1 control + streaming)
    body.push(iad(2, 2));
    body.push(iface(2, 0, 0, 1, 1, 0, 0));
    body.push(vec![9, 0x24, 1, 0x00, 0x01, 0x26, 0x00, 1, 3]);
    body.push(iface(3, 0, 0, 1, 2, 0, 0));
    body.push(iface(3, 1, 1, 1, 2, 0, 0));
    body.push(vec![7, 0x24, 1, 5, 1, 1, 0]);
    body.push(vec![9, 5, 0x86, 5, 0x44, 0, 4, 0, 0]);
    config(4, &body)
}

/// A SuperSpeed UVC 1.5 camera: MJPEG 1920x1080 and 1280x720 (stepwise intervals), YUY2 and
/// NV12 640x480; three alternates with endpoint companions.
pub fn ss_uvc15() -> Vec<u8> {
    let mut body = vec![
        iad(0, 2),
        iface(0, 0, 0, 0x0E, 1, 0, 2),
        vc_header(0x0150, 0x40, 0, &[1]),
        camera_terminal(1, &[0x0E, 0x00, 0x02]),
        processing_unit(2, 1, &[0x7F, 0x17, 0x00]),
        output_terminal(3, 2),
        iface(1, 0, 0, 0x0E, 2, 0, 0),
        vs_input_header(3, 0, 0x83, 3),
        fmt_mjpeg(1, 2, 1),
        frame_stepwise(7, 1, 1920, 1080, 4_147_200, 333_333, 333_333, 10_000_000, 333_333),
        frame_stepwise(7, 2, 1280, 720, 1_843_200, 333_333, 333_333, 10_000_000, 333_333),
        fmt_uncompressed(2, 1, b"YUY2", 16, 1),
        frame(5, 1, 640, 480, 614_400, 333_333, &[333_333, 666_666]),
        fmt_uncompressed(3, 1, b"NV12", 12, 1),
        frame(5, 1, 640, 480, 460_800, 333_333, &[333_333]),
        color_matching(),
    ];
    for (k, (burst, mult, bpi)) in [(0u8, 0u8, 1024u16), (3, 0, 4096), (15, 2, 49152)].iter().enumerate() {
        body.push(iface(1, k as u8 + 1, 1, 0x0E, 2, 0, 0));
        body.push(iso_ep(0x83, 1024, 1));
        body.push(ss_companion(*burst, *mult, *bpi));
    }
    config(2, &body)
}

/// A UVC 1.1 camera that streams in bulk (no alternates).
pub fn bulk_uvc11() -> Vec<u8> {
    let body = vec![
        iad(0, 2),
        iface(0, 0, 1, 0x0E, 1, 0, 0),
        vc_header(0x0110, 0x33, 30_000_000, &[1]),
        camera_terminal(1, &[0x00, 0x00, 0x00]),
        processing_unit(2, 1, &[0x01, 0x00]),
        output_terminal(3, 2),
        int_ep(0x85),
        iface(1, 0, 1, 0x0E, 2, 0, 0),
        vs_input_header(2, 0, 0x82, 3),
        fmt_mjpeg(1, 1, 1),
        frame(7, 1, 1280, 720, 1_843_200, 333_333, &[333_333, 666_666]),
        fmt_uncompressed(2, 1, b"YUY2", 16, 1),
        frame(5, 1, 320, 240, 153_600, 333_333, &[333_333]),
        bulk_ep(0x82, 512),
    ];
    config(2, &body)
}

/// A camera whose first streaming interface carries only H.264 (frame-based) and whose
/// second carries MJPEG.
pub fn two_streams() -> Vec<u8> {
    let body = vec![
        iad(0, 3),
        iface(0, 0, 0, 0x0E, 1, 0, 0),
        vc_header(0x0110, 0x30, 0, &[1, 2]),
        camera_terminal(1, &[0, 0, 0]),
        processing_unit(2, 1, &[0x03, 0x00]),
        output_terminal(3, 2),
        iface(1, 0, 0, 0x0E, 2, 0, 0),
        vs_input_header(1, 0, 0x81, 3),
        fmt_frame_based_h264(1, 1),
        frame_frame_based(1, 1920, 1080, 333_333),
        iface(1, 1, 1, 0x0E, 2, 0, 0),
        iso_ep(0x81, 0x1400, 1),
        iface(2, 0, 0, 0x0E, 2, 0, 0),
        vs_input_header(1, 0, 0x82, 3),
        fmt_mjpeg(1, 1, 1),
        frame(7, 1, 640, 480, 614_400, 333_333, &[333_333]),
        iface(2, 1, 1, 0x0E, 2, 0, 0),
        iso_ep(0x82, 0x0400, 1),
    ];
    config(3, &body)
}

/// A USB headset (no camera).
pub fn headset() -> Vec<u8> {
    let body = vec![
        iface(0, 0, 0, 1, 1, 0, 0),
        vec![10, 0x24, 1, 0x00, 0x01, 0x27, 0x00, 2, 1, 2],
        iface(1, 0, 0, 1, 2, 0, 0),
        iface(1, 1, 1, 1, 2, 0, 0),
        vec![7, 0x24, 1, 1, 1, 1, 0],
        vec![9, 5, 0x01, 9, 0xC0, 0, 1, 0, 0],
        iface(3, 0, 1, 3, 0, 0, 0),
    ];
    config(3, &body)
}

/// Review 2 of w30-u: a camera whose configuration runs past 4 KiB (YUYV and MJPEG with 30
/// frame sizes each, 30 discrete intervals a frame: as some 4K webcams list them), its
/// alternates last.
pub fn big_camera() -> Vec<u8> {
    let ivs: Vec<u32> = (1..=30).map(|k| 10_000_000 / (31 - k)).collect();
    let sizes: Vec<(u16, u16)> = (1..=30u16).map(|k| (64 * k, 48 * k)).collect();
    let mut vs: Vec<Vec<u8>> = Vec::new();
    vs.push(vs_input_header(2, 0, 0x81, 2));
    vs.push(fmt_uncompressed(1, sizes.len() as u8, b"YUY2", 16, 1));
    for (k, (w, h)) in sizes.iter().enumerate() {
        vs.push(frame(5, k as u8 + 1, *w, *h, *w as u32 * *h as u32 * 2, ivs[0], &ivs));
    }
    vs.push(fmt_mjpeg(2, sizes.len() as u8, 1));
    for (k, (w, h)) in sizes.iter().enumerate() {
        vs.push(frame(7, k as u8 + 1, *w, *h, *w as u32 * *h as u32 * 2, ivs[0], &ivs));
    }
    vs.push(color_matching());
    let mut body = vec![
        iad(0, 2),
        iface(0, 0, 1, 0x0E, 1, 0, 0),
        vc_header(0x0110, 0x4D, 48_000_000, &[1]),
        output_terminal(4, 3),
        camera_terminal(1, &[0x0A, 0x00, 0x00]),
        processing_unit(2, 1, &[0x5B, 0x16]),
        int_ep(0x87),
        iface(1, 0, 0, 0x0E, 2, 0, 0),
    ];
    body.extend(vs);
    for (k, raw) in C270_ALTS.iter().enumerate() {
        body.push(iface(1, k as u8 + 1, 1, 0x0E, 2, 0, 0));
        body.push(iso_ep(0x81, *raw, 1));
    }
    config(2, &body)
}
