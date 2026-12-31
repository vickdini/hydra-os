//! Group 30-U's tests: the camera descriptors (`uvc::parse`), probe/commit, the alternate
//! choice, payload headers, frame assembly from isochronous packets and bulk payloads, and
//! the V4L2 device driven with the ioctl sequences of `v4l2-ctl --list-formats-ext`,
//! `v4l2-ctl --stream-mmap --stream-count=30` and PipeWire's V4L2 source, against a fake
//! camera that answers the class requests and a fake USB device that sends frames.

use std::collections::HashMap;

use crate::descs::*;
use crate::uvc::{self, Assembler, Probe, Sink};
use crate::v4l2::{self, Cam, Dev, BufState};

// ------------------------------------------------------------------------------------
// Descriptors
// ------------------------------------------------------------------------------------

#[test]
fn c270_like_parses() {
    let c = uvc::parse(&c270_like()).expect("a camera");
    assert_eq!(c.bcd_uvc, 0x0100);
    assert_eq!((c.vc_iface, c.vs_iface, c.config), (0, 1, 1));
    assert_eq!(c.clock_hz, 48_000_000);
    assert_eq!(c.ct, uvc::Unit { id: 1, controls: 0x0A });
    assert_eq!(c.pu, uvc::Unit { id: 2, controls: 0x165B });
    assert_eq!(c.formats.len(), 2);
    let y = &c.formats[0];
    assert_eq!((y.index, y.fourcc, y.bpp, y.compressed, y.default_frame), (1, uvc::PIX_YUYV, 16, false, 1));
    assert_eq!(y.frames.len(), 4);
    assert_eq!((y.frames[0].width, y.frames[0].height, y.frames[0].default_interval), (640, 480, 333_333));
    assert_eq!(y.frames[0].intervals, IV30.to_vec());
    assert_eq!(y.frames[3].intervals, IV30[5..].to_vec());
    let m = &c.formats[1];
    assert_eq!((m.index, m.fourcc, m.compressed, m.name), (2, uvc::PIX_MJPEG, true, "Motion-JPEG"));
    assert_eq!(m.frames.len(), 4);
    // the alternates by bandwidth (high-bandwidth bits: 2 and 3 transactions)
    let bytes: Vec<u32> = c.alts.iter().map(|a| a.bytes).collect();
    assert_eq!(bytes, vec![192, 384, 512, 640, 800, 944, 1280, 1600, 1984, 2688, 3060]);
    assert!(c.alts.iter().all(|a| a.ep == 0x81));
    assert_eq!(c.alts.last().unwrap().alt, 11);
    assert!(!c.is_bulk());
    assert_eq!(c.probe_len(), 26);
}

#[test]
fn superspeed_uvc15_parses() {
    let c = uvc::parse(&ss_uvc15()).expect("a camera");
    assert_eq!(c.bcd_uvc, 0x0150);
    assert_eq!(c.probe_len(), 48);
    assert_eq!(c.iface_string, 2);
    assert_eq!(c.formats.iter().map(|f| f.fourcc).collect::<Vec<_>>(), vec![uvc::PIX_MJPEG, uvc::PIX_YUYV, uvc::PIX_NV12]);
    let f = &c.formats[0].frames[0];
    assert!(f.stepwise);
    assert_eq!(f.intervals, vec![333_333, 10_000_000, 333_333]);
    assert_eq!(f.nearest_interval(500_000), 666_666);
    assert_eq!(f.nearest_interval(1), 333_333);
    assert_eq!(f.nearest_interval(u32::MAX), 9_999_990);
    // companions: wBytesPerInterval
    assert_eq!(c.alts.iter().map(|a| a.bytes).collect::<Vec<_>>(), vec![1024, 4096, 49152]);
    assert_eq!(c.formats[2].bytes_per_line(640), 640);
    assert_eq!(c.formats[2].image_size(&c.formats[2].frames[0]), 460_800);
}

#[test]
fn bulk_camera_parses() {
    let c = uvc::parse(&bulk_uvc11()).expect("a camera");
    assert_eq!(c.bcd_uvc, 0x0110);
    assert_eq!(c.probe_len(), 34);
    assert!(c.alts.is_empty());
    assert_eq!(c.bulk, Some((0x82, 512)));
    assert!(c.is_bulk());
    assert_eq!(c.formats.len(), 2);
}

#[test]
fn h264_only_stream_is_skipped_for_the_next() {
    let c = uvc::parse(&two_streams()).expect("a camera");
    assert_eq!(c.vs_iface, 2);
    assert_eq!(c.formats.len(), 1);
    assert_eq!(c.formats[0].fourcc, uvc::PIX_MJPEG);
    assert_eq!(c.alts.len(), 1);
    assert_eq!((c.alts[0].ep, c.alts[0].bytes), (0x82, 1024));
}

#[test]
fn no_camera_and_garbage() {
    assert!(uvc::parse(&headset()).is_none());
    assert!(uvc::parse(&[]).is_none());
    // every truncation of a camera's descriptors parses without a panic
    let full = c270_like();
    for n in 0..full.len() {
        let _ = uvc::parse(&full[..n]);
    }
    // random bytes
    let mut x: u32 = 12345;
    for _ in 0..200 {
        let v: Vec<u8> = (0..300)
            .map(|_| {
                x = x.wrapping_mul(1_103_515_245).wrapping_add(12345);
                (x >> 16) as u8
            })
            .collect();
        let _ = uvc::parse(&v);
    }
    // a frame with zero size is dropped, a format left without frames goes
    let mut body = vec![iface(0, 0, 0, 0x0E, 1, 0, 0), vc_header(0x0100, 0, 0, &[1]), iface(1, 0, 0, 0x0E, 2, 0, 0)];
    body.push(fmt_mjpeg(1, 1, 1));
    body.push(frame(7, 1, 0, 480, 0, 333_333, &[333_333]));
    body.push(iface(1, 1, 1, 0x0E, 2, 0, 0));
    body.push(iso_ep(0x81, 512, 1));
    assert!(uvc::parse(&config(2, &body)).is_none());
}

#[test]
fn pick_lowest_handle() {
    let c = uvc::parse(&c270_like()).unwrap();
    assert_eq!(uvc::pick(&[(7, c.clone()), (3, c.clone()), (0, c.clone())]), Some(1));
    assert_eq!(uvc::pick(&[]), None);
}

// ------------------------------------------------------------------------------------
// Probe and commit, alternates
// ------------------------------------------------------------------------------------

#[test]
fn probe_encode_decode() {
    let p = Probe { hint: 1, format: 2, frame: 3, interval: 333_333, max_frame: 614_400, max_payload: 3060, clock: 48_000_000, framing: 3, preferred: 1, min_version: 1, max_version: 1, ..Probe::default() };
    for len in [26usize, 34, 48] {
        let b = p.encode(len);
        assert_eq!(b.len(), len);
        assert_eq!(&b[0..4], &[1, 0, 2, 3]);
        assert_eq!(u32::from_le_bytes(b[4..8].try_into().unwrap()), 333_333);
        assert_eq!(u32::from_le_bytes(b[18..22].try_into().unwrap()), 614_400);
        assert_eq!(u32::from_le_bytes(b[22..26].try_into().unwrap()), 3060);
        let d = Probe::decode(&b).unwrap();
        assert_eq!((d.format, d.frame, d.interval, d.max_frame, d.max_payload), (2, 3, 333_333, 614_400, 3060));
        if len >= 34 {
            assert_eq!(d, p);
        } else {
            assert_eq!(d.clock, 0);
        }
    }
    assert!(Probe::decode(&[0; 25]).is_none());
    assert_eq!(uvc::probe_len(0x0100), 26);
    assert_eq!(uvc::probe_len(0x0110), 34);
    assert_eq!(uvc::probe_len(0x0150), 48);
    // setup packets: class, interface, CS in the high byte of wValue
    assert_eq!(uvc::vs_setup(uvc::SET_CUR, uvc::VS_PROBE_CONTROL, 1, 26), [0x21, 0x01, 0, 1, 1, 0, 26, 0]);
    assert_eq!(uvc::vs_setup(uvc::GET_CUR, uvc::VS_COMMIT_CONTROL, 1, 34), [0xA1, 0x81, 0, 2, 1, 0, 34, 0]);
    assert_eq!(uvc::vc_setup(uvc::GET_MIN, 0x02, 2, 0, 2), [0xA1, 0x82, 0, 2, 0, 2, 2, 0]);
}

#[test]
fn probe_answers_fixed() {
    let c = uvc::parse(&c270_like()).unwrap();
    let ask = Probe::ask(1, 1, 333_333);
    // a device that answers zero sizes: the frame's size, the largest alternate
    let p = Probe { format: 1, frame: 1, ..Probe::default() }.fixed(&ask, &c);
    assert_eq!((p.interval, p.max_frame, p.max_payload), (333_333, 614_400, 3060));
    // an answer naming another frame keeps ours
    let p = Probe { format: 2, frame: 4, interval: 666_666, max_frame: 1000, max_payload: 944, ..Probe::default() }.fixed(&ask, &c);
    assert_eq!((p.format, p.frame, p.interval, p.max_payload), (1, 1, 666_666, 944));
    // uncompressed: a too small frame size becomes the image's
    assert_eq!(p.max_frame, 614_400);
    // bulk: the payload is the frame
    let b = uvc::parse(&bulk_uvc11()).unwrap();
    let p = Probe { format: 1, frame: 1, max_frame: 1_843_200, ..Probe::default() }.fixed(&Probe::ask(1, 1, 333_333), &b);
    assert_eq!(p.max_payload, 1_843_200);
}

#[test]
fn alternate_choice() {
    let c = uvc::parse(&c270_like()).unwrap();
    assert_eq!(uvc::pick_alt(&c.alts, 800).unwrap().alt, 5);
    assert_eq!(uvc::pick_alt(&c.alts, 801).unwrap().alt, 6);
    assert_eq!(uvc::pick_alt(&c.alts, 1).unwrap().alt, 1);
    assert_eq!(uvc::pick_alt(&c.alts, 3060).unwrap().alt, 11);
    // more than any: the largest
    assert_eq!(uvc::pick_alt(&c.alts, 5000).unwrap().alt, 11);
    let a5 = uvc::pick_alt(&c.alts, 800).unwrap();
    assert_eq!(uvc::next_alt(&c.alts, &a5).unwrap().alt, 6);
    assert!(uvc::next_alt(&c.alts, c.alts.last().unwrap()).is_none());
    assert!(uvc::pick_alt(&[], 10).is_none());
}

// ------------------------------------------------------------------------------------
// Payloads and frames
// ------------------------------------------------------------------------------------

#[test]
fn payload_headers() {
    assert_eq!(uvc::header(&[2, 0x83]), Some(uvc::Header { len: 2, fid: true, eof: true, err: false, pts: None }));
    let mut p = vec![12, 0x8C | 0x40, 1, 2, 3, 4, 0, 0, 0, 0, 0, 0, 9, 9];
    let h = uvc::header(&p).unwrap();
    assert_eq!((h.len, h.fid, h.eof, h.err, h.pts), (12, false, false, true, Some(0x0403_0201)));
    // PTS + SCR claimed in a 6-byte header: invalid
    p[0] = 6;
    assert!(uvc::header(&p).is_none());
    assert!(uvc::header(&[1, 0x80]).is_none());
    assert!(uvc::header(&[0, 0x80]).is_none());
    assert!(uvc::header(&[13, 0x80, 0, 0]).is_none());
    assert!(uvc::header(&[2]).is_none());
}

/// A sink over a few buffers: queued indexes, the finished frames.
struct TestSink {
    mem: Vec<Vec<u8>>,
    queue: std::collections::VecDeque<usize>,
    done: Vec<(usize, Vec<u8>)>,
    bad: Vec<usize>,
}

impl TestSink {
    fn new(n: usize, size: usize) -> Self {
        TestSink { mem: vec![vec![0; size]; n], queue: (0..n).collect(), done: Vec::new(), bad: Vec::new() }
    }
}

impl Sink for TestSink {
    fn take(&mut self) -> Option<usize> {
        self.queue.pop_front()
    }
    fn mem(&mut self, idx: usize) -> &mut [u8] {
        &mut self.mem[idx]
    }
    fn done(&mut self, idx: usize, used: usize, ok: bool) {
        if ok {
            self.done.push((idx, self.mem[idx][..used].to_vec()));
            // the program takes it and queues it again at once
            self.queue.push_back(idx);
        } else {
            self.bad.push(idx);
            self.queue.push_front(idx);
        }
    }
}

/// The packets a camera sends for `frames`: each frame's data in packets of at most `pkt`
/// bytes with a `hdr`-byte header (2, or 12 with PTS and SCR), the FID toggling per frame,
/// EOF on the last; `idle` header-only packets after each frame (same FID).
fn iso_stream(frames: &[Vec<u8>], pkt: usize, hdr: usize, first_fid: bool, idle: usize) -> Vec<Vec<u8>> {
    let mut v = Vec::new();
    let mut fid = first_fid;
    for f in frames {
        let chunks: Vec<&[u8]> = f.chunks(pkt - hdr).collect();
        for (k, c) in chunks.iter().enumerate() {
            let mut bits = 0x80 | fid as u8;
            if k + 1 == chunks.len() {
                bits |= uvc::HDR_EOF;
            }
            let mut p = vec![hdr as u8, bits];
            if hdr == 12 {
                p[1] |= uvc::HDR_PTS | uvc::HDR_SCR;
                p.extend_from_slice(&[0; 10]);
            }
            p.extend_from_slice(c);
            v.push(p);
        }
        for _ in 0..idle {
            v.push(vec![2, 0x80 | fid as u8]);
        }
        fid = !fid;
    }
    v
}

fn pattern(n: usize, seed: u8) -> Vec<u8> {
    (0..n).map(|i| (i as u8).wrapping_mul(31).wrapping_add(seed)).collect()
}

#[test]
fn frames_from_fid_and_eof() {
    let frames: Vec<Vec<u8>> = (0..6).map(|k| pattern(5000, k as u8)).collect();
    let mut s = TestSink::new(3, 8192);
    let mut a = Assembler::new(0);
    for p in iso_stream(&frames, 1024, 12, true, 3) {
        a.packet(&p, &mut s);
    }
    // the first frame is skipped (the stream may have begun inside it); the rest come whole
    assert_eq!(s.done.len(), 5);
    for (k, (_, d)) in s.done.iter().enumerate() {
        assert_eq!(d, &frames[k + 1], "frame {}", k + 1);
    }
    assert_eq!(a.stats.frames, 5);
    assert_eq!(a.stats.errors, 0);
    assert_eq!(a.stats.bad_headers, 0);
}

#[test]
fn lost_eof_ends_frame_at_fid_toggle() {
    let frames: Vec<Vec<u8>> = (0..4).map(|k| pattern(3000, k as u8)).collect();
    let mut pk = iso_stream(&frames, 1000, 2, false, 0);
    // drop frame 2's EOF packet (its last one)
    let eofs: Vec<usize> = pk.iter().enumerate().filter(|(_, p)| p[1] & uvc::HDR_EOF != 0).map(|(i, _)| i).collect();
    let cut = eofs[2];
    let lost = pk.remove(cut);
    let mut s = TestSink::new(4, 4096);
    let mut a = Assembler::new(0);
    for p in &pk {
        a.packet(p, &mut s);
    }
    // frames 1, 2 (cut short, ended by frame 3's FID), 3
    assert_eq!(s.done.len(), 3);
    assert_eq!(s.done[0].1, frames[1]);
    assert_eq!(s.done[1].1.len(), 3000 - (lost.len() - 2));
    assert_eq!(s.done[2].1, frames[3]);
}

#[test]
fn error_bit_and_size_mismatch_requeue() {
    let frames: Vec<Vec<u8>> = (0..5).map(|k| pattern(2000, k as u8)).collect();
    let mut pk = iso_stream(&frames, 500, 2, true, 1);
    // frame 2 carries an error bit in one packet
    let starts: Vec<usize> = (0..pk.len()).filter(|&i| i == 0 || (pk[i][1] & 1) != (pk[i - 1][1] & 1)).collect();
    pk[starts[2] + 1][1] |= uvc::HDR_ERR;
    // uncompressed, exact size 2000: frame 3 loses a data packet (short)
    let drop_at = starts[3] + 1;
    pk.remove(drop_at);
    let mut s = TestSink::new(2, 4096);
    let mut a = Assembler::new(2000);
    for p in &pk {
        a.packet(p, &mut s);
    }
    assert_eq!(s.done.iter().map(|d| d.1.clone()).collect::<Vec<_>>(), vec![frames[1].clone(), frames[4].clone()]);
    assert_eq!(s.bad.len(), 2);
    assert_eq!(a.stats.errors, 2);
    assert_eq!(a.stats.frames, 2);
}

#[test]
fn no_buffer_drops_frame_and_overflow_is_bad() {
    let frames: Vec<Vec<u8>> = (0..4).map(|k| pattern(3000, k as u8)).collect();
    // no buffers at all: every frame counted as lost
    let mut s = TestSink::new(0, 0);
    let mut a = Assembler::new(0);
    for p in iso_stream(&frames, 800, 2, true, 0) {
        a.packet(&p, &mut s);
    }
    assert_eq!(a.stats.no_buffer, 3);
    assert!(s.done.is_empty());
    // buffers too small: overflow, the frame is bad
    let mut s = TestSink::new(2, 1000);
    let mut a = Assembler::new(0);
    for p in iso_stream(&frames, 800, 2, true, 0) {
        a.packet(&p, &mut s);
    }
    assert!(s.done.is_empty());
    assert_eq!(a.stats.overflows, 3);
    assert_eq!(s.bad.len(), 3);
}

#[test]
fn bad_headers_and_empty_packets_are_skipped() {
    let frames: Vec<Vec<u8>> = (0..3).map(|k| pattern(1500, k as u8)).collect();
    let mut pk = iso_stream(&frames, 600, 2, true, 2);
    pk.insert(3, vec![0xFF, 0x80, 1, 2, 3]); // header longer than the packet
    pk.insert(4, vec![]);
    let mut s = TestSink::new(2, 4096);
    let mut a = Assembler::new(0);
    for p in &pk {
        a.packet(p, &mut s);
    }
    assert_eq!(s.done.len(), 2);
    assert_eq!(a.stats.bad_headers, 1);
    // a reset gives the frame being filled back
    let mut a = Assembler::new(0);
    let mut s = TestSink::new(2, 4096);
    let p = iso_stream(&frames, 600, 2, true, 0);
    for x in &p[..5] {
        a.packet(x, &mut s);
    }
    assert!(a.busy());
    a.reset(&mut s);
    assert!(!a.busy());
    assert_eq!(s.bad.len(), 1);
}

#[test]
fn bulk_payloads_span_transfers() {
    // payloads of 40000 bytes (header + data) in transfers of 16384: 3 transfers each, the
    // last short; the frame ends at the payload with EOF
    let payload = 40000usize;
    let xfer = 16384usize;
    let frames: Vec<Vec<u8>> = (0..4).map(|k| pattern(100_000, k as u8)).collect();
    let mut transfers: Vec<Vec<u8>> = Vec::new();
    let mut fid = false;
    for f in &frames {
        let chunks: Vec<&[u8]> = f.chunks(payload - 12).collect();
        for (k, c) in chunks.iter().enumerate() {
            let mut p = vec![12, 0x80 | 0x0C | fid as u8];
            if k + 1 == chunks.len() {
                p[1] |= uvc::HDR_EOF;
            }
            p.extend_from_slice(&[0; 10]);
            p.extend_from_slice(c);
            for t in p.chunks(xfer) {
                transfers.push(t.to_vec());
            }
            if p.len() % xfer == 0 {
                transfers.push(Vec::new());
            }
        }
        fid = !fid;
    }
    let mut s = TestSink::new(2, 131072);
    let mut a = Assembler::new(0);
    for t in &transfers {
        a.bulk(t, xfer, payload, &mut s);
    }
    assert_eq!(s.done.len(), 3);
    for (k, d) in s.done.iter().enumerate() {
        assert_eq!(d.1, frames[k + 1]);
    }
    // payloads that fit one transfer (bulk payload <= transfer)
    let mut s = TestSink::new(2, 8192);
    let mut a = Assembler::new(0);
    for p in iso_stream(&(0..4).map(|k| pattern(3000, k)).collect::<Vec<_>>(), 1024, 2, true, 0) {
        a.bulk(&p, 1024, 1024, &mut s);
    }
    assert_eq!(s.done.len(), 3);
}

// ------------------------------------------------------------------------------------
// Controls
// ------------------------------------------------------------------------------------

#[test]
fn control_values() {
    let b = uvc::CTRLS.iter().find(|c| c.name == "Brightness").unwrap();
    assert_eq!(b.from_raw(&(-64i16).to_le_bytes()), -64);
    assert_eq!(b.to_raw(-64), (-64i16).to_le_bytes().to_vec());
    let ae = uvc::CTRLS.iter().find(|c| c.cid == uvc::CID_EXPOSURE_AUTO).unwrap();
    // UVC mode 8 (aperture priority) is V4L2's 3; V4L2's manual (1) is UVC's 1
    assert_eq!(ae.from_raw(&[8]), 3);
    assert_eq!(ae.to_raw(1), vec![1]);
    assert_eq!(ae.to_raw(0), vec![2]);
    let e = uvc::CTRLS.iter().find(|c| c.name == "Exposure Time, Absolute").unwrap();
    assert_eq!(e.from_raw(&156u32.to_le_bytes()), 156);
    let c = uvc::parse(&c270_like()).unwrap();
    let names: Vec<&str> = uvc::CTRLS.iter().filter(|d| d.present(&c)).map(|d| d.name).collect();
    assert_eq!(names, vec!["Brightness", "Contrast", "Saturation", "White Balance, Automatic", "Gain", "Power Line Frequency", "White Balance Temperature", "Sharpness", "Auto Exposure", "Exposure Time, Absolute"]);
}

// ------------------------------------------------------------------------------------
// The V4L2 device against a fake camera
// ------------------------------------------------------------------------------------

#[derive(Default)]
struct FakeCam {
    probes: Vec<Probe>,
    /// What the device answers for the frame size and payload (0: what it was asked).
    max_frame: u32,
    payload: u32,
    started: Option<Probe>,
    stops: u32,
    /// (unit, cs, request) -> bytes
    values: HashMap<(u8, u8, u8), Vec<u8>>,
    sets: Vec<(u8, u8, Vec<u8>)>,
    mem: usize,
    fail_start: Option<i64>,
    /// Review 2: the payload the probe answers per frame index (empty: `payload`), and
    /// the largest payload a start takes (more: `ENOSPC`, as all alternates refused).
    payload_by_frame: Vec<u32>,
    start_max: Option<u32>,
    starts: u32,
    fail_alloc: bool,
}

impl Cam for FakeCam {
    fn probe(&mut self, ask: &Probe) -> Result<Probe, i64> {
        self.probes.push(*ask);
        let payload = self.payload_by_frame.get(ask.frame as usize).copied().unwrap_or(self.payload);
        Ok(Probe { max_frame: self.max_frame, max_payload: payload, hint: 0, ..*ask })
    }
    fn start(&mut self, p: &Probe) -> Result<(), i64> {
        self.starts += 1;
        if let Some(e) = self.fail_start {
            return Err(e);
        }
        if self.start_max.is_some_and(|m| p.max_payload > m) {
            return Err(-28);
        }
        self.started = Some(*p);
        Ok(())
    }
    fn stop(&mut self) {
        self.stops += 1;
        self.started = None;
    }
    fn ctrl_get(&mut self, unit: u8, cs: u8, req: u8, len: usize) -> Result<Vec<u8>, i64> {
        match self.values.get(&(unit, cs, req)) {
            Some(v) => Ok(v[..len.min(v.len())].to_vec()),
            None => Err(-32),
        }
    }
    fn ctrl_set(&mut self, unit: u8, cs: u8, data: &[u8]) -> Result<(), i64> {
        self.sets.push((unit, cs, data.to_vec()));
        self.values.insert((unit, cs, uvc::GET_CUR), data.to_vec());
        Ok(())
    }
    fn alloc(&mut self, bytes: usize) -> Result<(), i64> {
        if self.fail_alloc && bytes != 0 {
            self.mem = 0;
            return Err(v4l2::ENOMEM);
        }
        self.mem = bytes;
        Ok(())
    }
    fn now_ns(&self) -> u64 {
        1_500_000_000
    }
}

fn fake() -> FakeCam {
    let mut f = FakeCam { payload: 3060, ..FakeCam::default() };
    // processing unit 2: brightness -64..64 step 1 def 0, contrast 0..95 def 32, gain, ...
    let mut set = |unit: u8, cs: u8, min: i32, max: i32, res: i32, def: i32, size: usize| {
        for (req, v) in [(uvc::GET_MIN, min), (uvc::GET_MAX, max), (uvc::GET_RES, res), (uvc::GET_DEF, def), (uvc::GET_CUR, def)] {
            f.values.insert((unit, cs, req), v.to_le_bytes()[..size].to_vec());
        }
    };
    set(2, 0x02, -64, 64, 1, 0, 2);
    set(2, 0x03, 0, 95, 1, 32, 2);
    set(2, 0x07, 0, 100, 1, 64, 2);
    set(2, 0x0B, 0, 1, 1, 1, 1);
    set(2, 0x04, 0, 255, 1, 0, 2);
    set(2, 0x05, 0, 2, 1, 1, 1);
    set(2, 0x0A, 2800, 6500, 10, 4600, 2);
    // sharpness answers nothing: it is left out
    set(1, 0x02, 0, 0, 0x09, 8, 1); // AE mode: GET_RES = the modes, manual (1) and aperture priority (8)
    set(1, 0x04, 1, 10000, 1, 156, 4);
    f
}

fn dev() -> Dev {
    Dev::new(uvc::parse(&c270_like()).unwrap(), String::from("C270 like"), String::from("usb-hydra-1-2"))
}

fn rec(cmd: u32) -> Vec<u8> {
    vec![0u8; ((cmd >> 16) & 0x3FFF) as usize]
}

fn put(b: &mut [u8], o: usize, v: u32) {
    b[o..o + 4].copy_from_slice(&v.to_le_bytes());
}

fn get(b: &[u8], o: usize) -> u32 {
    u32::from_le_bytes(b[o..o + 4].try_into().unwrap())
}

fn cstr(b: &[u8]) -> String {
    let n = b.iter().position(|&c| c == 0).unwrap_or(b.len());
    String::from_utf8_lossy(&b[..n]).into()
}

#[test]
fn ioctl_sizes_are_linuxs() {
    // _IOC(dir, 'V', nr, size) of x86-64's records
    let ioc = |dir: u32, nr: u32, size: u32| dir << 30 | size << 16 | 0x56 << 8 | nr;
    assert_eq!(v4l2::VIDIOC_QUERYCAP, ioc(2, 0, 104));
    assert_eq!(v4l2::VIDIOC_ENUM_FMT, ioc(3, 2, 64));
    assert_eq!(v4l2::VIDIOC_G_FMT, ioc(3, 4, 208));
    assert_eq!(v4l2::VIDIOC_S_FMT, ioc(3, 5, 208));
    assert_eq!(v4l2::VIDIOC_REQBUFS, ioc(3, 8, 20));
    assert_eq!(v4l2::VIDIOC_QUERYBUF, ioc(3, 9, 88));
    assert_eq!(v4l2::VIDIOC_QBUF, ioc(3, 15, 88));
    assert_eq!(v4l2::VIDIOC_DQBUF, ioc(3, 17, 88));
    assert_eq!(v4l2::VIDIOC_STREAMON, ioc(1, 18, 4));
    assert_eq!(v4l2::VIDIOC_STREAMOFF, ioc(1, 19, 4));
    assert_eq!(v4l2::VIDIOC_G_PARM, ioc(3, 21, 204));
    assert_eq!(v4l2::VIDIOC_S_PARM, ioc(3, 22, 204));
    assert_eq!(v4l2::VIDIOC_ENUMINPUT, ioc(3, 26, 80));
    assert_eq!(v4l2::VIDIOC_G_CTRL, ioc(3, 27, 8));
    assert_eq!(v4l2::VIDIOC_S_CTRL, ioc(3, 28, 8));
    assert_eq!(v4l2::VIDIOC_QUERYCTRL, ioc(3, 36, 68));
    assert_eq!(v4l2::VIDIOC_QUERYMENU, ioc(3, 37, 44));
    assert_eq!(v4l2::VIDIOC_G_INPUT, ioc(2, 38, 4));
    assert_eq!(v4l2::VIDIOC_S_INPUT, ioc(3, 39, 4));
    assert_eq!(v4l2::VIDIOC_TRY_FMT, ioc(3, 64, 208));
    assert_eq!(v4l2::VIDIOC_G_PRIORITY, ioc(2, 67, 4));
    assert_eq!(v4l2::VIDIOC_S_PRIORITY, ioc(1, 68, 4));
    assert_eq!(v4l2::VIDIOC_ENUM_FRAMESIZES, ioc(3, 74, 44));
    assert_eq!(v4l2::VIDIOC_ENUM_FRAMEINTERVALS, ioc(3, 75, 52));
}

/// `v4l2-ctl --all --list-formats-ext`: capabilities, inputs, formats, sizes, intervals,
/// the current format and rate, the controls.
#[test]
fn v4l2_ctl_list_formats_ext() {
    let mut d = dev();
    let mut c = fake();
    let mut b = rec(v4l2::VIDIOC_QUERYCAP);
    assert_eq!(d.ioctl(1, v4l2::VIDIOC_QUERYCAP, &mut b, &mut c), Ok(0));
    assert_eq!(cstr(&b[0..16]), "uvcvideo");
    assert_eq!(cstr(&b[16..48]), "C270 like");
    assert_eq!(cstr(&b[48..80]), "usb-hydra-1-2");
    assert_eq!(get(&b, 84), 0x8420_0001);
    assert_eq!(get(&b, 88), 0x0420_0001);
    let mut b = rec(v4l2::VIDIOC_ENUMINPUT);
    assert_eq!(d.ioctl(1, v4l2::VIDIOC_ENUMINPUT, &mut b, &mut c), Ok(0));
    assert_eq!((cstr(&b[4..36]).as_str(), get(&b, 36)), ("Camera 1", 2));
    put(&mut b, 0, 1);
    assert_eq!(d.ioctl(1, v4l2::VIDIOC_ENUMINPUT, &mut b, &mut c), Err(v4l2::EINVAL));
    // formats, sizes, intervals: what --list-formats-ext prints
    let mut listing = Vec::new();
    for i in 0.. {
        let mut f = rec(v4l2::VIDIOC_ENUM_FMT);
        put(&mut f, 0, i);
        put(&mut f, 4, 1);
        if d.ioctl(1, v4l2::VIDIOC_ENUM_FMT, &mut f, &mut c).is_err() {
            break;
        }
        let pf = get(&f, 44);
        let mut sizes = Vec::new();
        for j in 0.. {
            let mut s = rec(v4l2::VIDIOC_ENUM_FRAMESIZES);
            put(&mut s, 0, j);
            put(&mut s, 4, pf);
            if d.ioctl(1, v4l2::VIDIOC_ENUM_FRAMESIZES, &mut s, &mut c).is_err() {
                break;
            }
            assert_eq!(get(&s, 8), 1);
            let (w, h) = (get(&s, 12), get(&s, 16));
            let mut ivs = Vec::new();
            for k in 0.. {
                let mut iv = rec(v4l2::VIDIOC_ENUM_FRAMEINTERVALS);
                put(&mut iv, 0, k);
                put(&mut iv, 4, pf);
                put(&mut iv, 8, w);
                put(&mut iv, 12, h);
                if d.ioctl(1, v4l2::VIDIOC_ENUM_FRAMEINTERVALS, &mut iv, &mut c).is_err() {
                    break;
                }
                assert_eq!(get(&iv, 16), 1);
                ivs.push((get(&iv, 20), get(&iv, 24)));
            }
            sizes.push((w, h, ivs));
        }
        listing.push((cstr(&f[12..44]), get(&f, 8), pf, sizes));
    }
    assert_eq!(listing.len(), 2);
    assert_eq!((listing[0].0.as_str(), listing[0].1, listing[0].2), ("YUYV 4:2:2", 0, uvc::PIX_YUYV));
    assert_eq!((listing[1].0.as_str(), listing[1].1, listing[1].2), ("Motion-JPEG", 1, uvc::PIX_MJPEG));
    assert_eq!(listing[0].3.iter().map(|s| (s.0, s.1)).collect::<Vec<_>>(), vec![(640, 480), (160, 120), (320, 240), (1280, 960)]);
    // 1/30 s, 1/25 s, 1/20 s, ... as reduced fractions
    assert_eq!(listing[0].3[0].2[..3], [(333_333, 10_000_000), (1, 25), (1, 20)]);
    assert_eq!(listing[0].3[3].2, vec![(1_333_333, 10_000_000), (1, 5)]);
    // the current format and rate
    let mut g = rec(v4l2::VIDIOC_G_FMT);
    put(&mut g, 0, 1);
    assert_eq!(d.ioctl(1, v4l2::VIDIOC_G_FMT, &mut g, &mut c), Ok(0));
    assert_eq!((get(&g, 8), get(&g, 12), get(&g, 16), get(&g, 20), get(&g, 24), get(&g, 28), get(&g, 32)), (640, 480, uvc::PIX_YUYV, 1, 1280, 614_400, 8));
    let mut p = rec(v4l2::VIDIOC_G_PARM);
    put(&mut p, 0, 1);
    assert_eq!(d.ioctl(1, v4l2::VIDIOC_G_PARM, &mut p, &mut c), Ok(0));
    assert_eq!((get(&p, 4), get(&p, 12), get(&p, 16)), (0x1000, 333_333, 10_000_000));
    // the controls (QUERYCTRL with NEXT_CTRL until EINVAL)
    let mut ctrls = Vec::new();
    let mut id = v4l2::CTRL_FLAG_NEXT_CTRL;
    loop {
        let mut q = rec(v4l2::VIDIOC_QUERYCTRL);
        put(&mut q, 0, id);
        match d.ioctl(1, v4l2::VIDIOC_QUERYCTRL, &mut q, &mut c) {
            Ok(_) => {
                ctrls.push((get(&q, 0), cstr(&q[8..40]), get(&q, 4), get(&q, 40) as i32, get(&q, 44) as i32, get(&q, 48) as i32, get(&q, 52) as i32));
                id = get(&q, 0) | v4l2::CTRL_FLAG_NEXT_CTRL;
            }
            Err(e) => {
                assert_eq!(e, v4l2::EINVAL);
                break;
            }
        }
    }
    let names: Vec<&str> = ctrls.iter().map(|c| c.1.as_str()).collect();
    // (sharpness answered no range: left out)
    assert_eq!(names, vec!["Brightness", "Contrast", "Saturation", "White Balance, Automatic", "Gain", "Power Line Frequency", "White Balance Temperature", "Auto Exposure", "Exposure Time, Absolute"]);
    assert_eq!(ctrls[0], (0x0098_0900, String::from("Brightness"), 1, -64, 64, 1, 0));
    assert_eq!((ctrls[6].3, ctrls[6].4, ctrls[6].5, ctrls[6].6), (2800, 6500, 10, 4600));
    // menus: power line 0..2; auto exposure: only manual and aperture priority
    let menu = |d: &mut Dev, c: &mut FakeCam, id: u32, i: u32| {
        let mut m = rec(v4l2::VIDIOC_QUERYMENU);
        put(&mut m, 0, id);
        put(&mut m, 4, i);
        d.ioctl(1, v4l2::VIDIOC_QUERYMENU, &mut m, c).map(|_| cstr(&m[8..40]))
    };
    assert_eq!(menu(&mut d, &mut c, 0x0098_0918, 1).unwrap(), "50 Hz");
    assert!(menu(&mut d, &mut c, 0x0098_0918, 3).is_err());
    assert!(menu(&mut d, &mut c, uvc::CID_EXPOSURE_AUTO, 0).is_err());
    assert_eq!(menu(&mut d, &mut c, uvc::CID_EXPOSURE_AUTO, 1).unwrap(), "Manual Mode");
    assert_eq!(menu(&mut d, &mut c, uvc::CID_EXPOSURE_AUTO, 3).unwrap(), "Aperture Priority Mode");
    assert!(menu(&mut d, &mut c, 0x0098_0900, 0).is_err());
    // G_CTRL / S_CTRL
    let mut x = rec(v4l2::VIDIOC_G_CTRL);
    put(&mut x, 0, 0x0098_0900);
    assert_eq!(d.ioctl(1, v4l2::VIDIOC_G_CTRL, &mut x, &mut c), Ok(0));
    assert_eq!(get(&x, 4), 0);
    put(&mut x, 4, (-20i32) as u32);
    assert_eq!(d.ioctl(1, v4l2::VIDIOC_S_CTRL, &mut x, &mut c), Ok(0));
    assert_eq!(c.sets.last().unwrap(), &(2, 0x02, (-20i16).to_le_bytes().to_vec()));
    put(&mut x, 4, 0);
    assert_eq!(d.ioctl(1, v4l2::VIDIOC_G_CTRL, &mut x, &mut c), Ok(0));
    assert_eq!(get(&x, 4) as i32, -20);
    put(&mut x, 4, 65);
    assert_eq!(d.ioctl(1, v4l2::VIDIOC_S_CTRL, &mut x, &mut c), Err(v4l2::ERANGE));
    put(&mut x, 0, uvc::CID_EXPOSURE_AUTO);
    put(&mut x, 4, 1);
    assert_eq!(d.ioctl(1, v4l2::VIDIOC_S_CTRL, &mut x, &mut c), Ok(0));
    assert_eq!(c.sets.last().unwrap(), &(1, 0x02, vec![1]));
    put(&mut x, 4, 0);
    assert_eq!(d.ioctl(1, v4l2::VIDIOC_S_CTRL, &mut x, &mut c), Err(v4l2::EINVAL));
    put(&mut x, 0, 0x0098_091b); // sharpness: not offered
    assert_eq!(d.ioctl(1, v4l2::VIDIOC_G_CTRL, &mut x, &mut c), Err(v4l2::EINVAL));
    // unknown ioctls
    let mut z = vec![0u8; 64];
    assert_eq!(d.ioctl(1, 0x8008_5617, &mut z, &mut c), Err(v4l2::ENOTTY)); // G_STD
}

#[test]
fn s_fmt_nearest_and_parm() {
    let mut d = dev();
    let mut c = fake();
    c.max_frame = 200_000;
    let mut f = rec(v4l2::VIDIOC_S_FMT);
    put(&mut f, 0, 1);
    put(&mut f, 8, 1920);
    put(&mut f, 12, 1080);
    put(&mut f, 16, uvc::PIX_MJPEG);
    // TRY: no change, no probe
    assert_eq!(d.ioctl(1, v4l2::VIDIOC_TRY_FMT, &mut f.clone(), &mut c), Ok(0));
    assert!(c.probes.is_empty());
    assert_eq!(d.ioctl(1, v4l2::VIDIOC_S_FMT, &mut f, &mut c), Ok(0));
    assert_eq!((get(&f, 8), get(&f, 12), get(&f, 16), get(&f, 24)), (1280, 960, uvc::PIX_MJPEG, 0));
    // MJPEG: the size the device answered in the probe
    assert_eq!(get(&f, 28), 200_000);
    assert_eq!(c.probes.last().map(|p| (p.format, p.frame, p.interval)), Some((2, 4, 333_333)));
    // an unknown pixel format: the first format
    put(&mut f, 8, 300);
    put(&mut f, 12, 200);
    put(&mut f, 16, uvc::fourcc(b'R', b'G', b'B', b'3'));
    assert_eq!(d.ioctl(1, v4l2::VIDIOC_S_FMT, &mut f, &mut c), Ok(0));
    assert_eq!((get(&f, 8), get(&f, 12), get(&f, 16), get(&f, 28)), (320, 240, uvc::PIX_YUYV, 153_600));
    // S_PARM 15 fps -> 1/15 is not offered: the nearest (1/15 ~ 666666)
    let mut p = rec(v4l2::VIDIOC_S_PARM);
    put(&mut p, 0, 1);
    put(&mut p, 12, 1);
    put(&mut p, 16, 15);
    assert_eq!(d.ioctl(1, v4l2::VIDIOC_S_PARM, &mut p, &mut c), Ok(0));
    assert_eq!((get(&p, 12), get(&p, 16)), (333_333, 5_000_000));
    assert_eq!(d.interval, 666_666);
    // a wrong buffer type
    put(&mut p, 0, 2);
    assert_eq!(d.ioctl(1, v4l2::VIDIOC_G_PARM, &mut p, &mut c), Err(v4l2::EINVAL));
}

/// A fake USB camera: frames of the current format as isochronous packets, fed to the
/// device as the service's reaper does.
struct FakeUsb {
    fid: bool,
    seed: u8,
}

impl FakeUsb {
    /// The packets of one frame of `size` bytes (packets of `pkt` bytes).
    fn frame(&mut self, size: usize, pkt: usize) -> (Vec<u8>, Vec<Vec<u8>>) {
        let data = pattern(size, self.seed);
        self.seed = self.seed.wrapping_add(1);
        let pk = iso_stream(&[data.clone()], pkt, 12, self.fid, 2);
        self.fid = !self.fid;
        (data, pk)
    }
}

/// `v4l2-ctl --set-fmt-video=width=640,height=480,pixelformat=YUYV --stream-mmap
/// --stream-count=30 --stream-to=f.raw`: REQBUFS 4, QUERYBUF + mmap each, QBUF all,
/// STREAMON, then DQBUF / write / QBUF 30 times, STREAMOFF, REQBUFS 0.
#[test]
fn stream_mmap_30_frames() {
    let mut d = dev();
    let mut c = fake();
    let mut f = rec(v4l2::VIDIOC_S_FMT);
    put(&mut f, 0, 1);
    put(&mut f, 8, 640);
    put(&mut f, 12, 480);
    put(&mut f, 16, uvc::PIX_YUYV);
    assert_eq!(d.ioctl(7, v4l2::VIDIOC_S_FMT, &mut f, &mut c), Ok(0));
    let size = get(&f, 28) as usize;
    assert_eq!(size, 614_400);
    // DQBUF before buffers: EINVAL
    let mut b = rec(v4l2::VIDIOC_DQBUF);
    put(&mut b, 4, 1);
    put(&mut b, 60, 1);
    assert_eq!(d.ioctl(7, v4l2::VIDIOC_DQBUF, &mut b, &mut c), Err(v4l2::EINVAL));
    // STREAMON without buffers: EINVAL
    let mut on = 1u32.to_le_bytes().to_vec();
    assert_eq!(d.ioctl(7, v4l2::VIDIOC_STREAMON, &mut on, &mut c), Err(v4l2::EINVAL));
    let mut r = rec(v4l2::VIDIOC_REQBUFS);
    put(&mut r, 0, 4);
    put(&mut r, 4, 1);
    put(&mut r, 8, 1);
    assert_eq!(d.ioctl(7, v4l2::VIDIOC_REQBUFS, &mut r, &mut c), Ok(0));
    assert_eq!((get(&r, 0), get(&r, 12)), (4, 1));
    let page_size = size.div_ceil(4096) * 4096;
    assert_eq!(c.mem, 4 * page_size);
    // another file may not use the queue
    let mut r2 = r.clone();
    assert_eq!(d.ioctl(8, v4l2::VIDIOC_REQBUFS, &mut r2, &mut c), Err(v4l2::EBUSY));
    // a format change with buffers: EBUSY
    assert_eq!(d.ioctl(7, v4l2::VIDIOC_S_FMT, &mut f.clone(), &mut c), Err(v4l2::EBUSY));
    let mut offsets = Vec::new();
    for i in 0..4u32 {
        let mut q = rec(v4l2::VIDIOC_QUERYBUF);
        put(&mut q, 0, i);
        put(&mut q, 4, 1);
        put(&mut q, 60, 1);
        assert_eq!(d.ioctl(7, v4l2::VIDIOC_QUERYBUF, &mut q, &mut c), Ok(0));
        let (off, len) = (get(&q, 64) as usize, get(&q, 72) as usize);
        assert_eq!(len, page_size);
        assert_eq!(off % 4096, 0);
        assert_eq!(d.map(off, len), Ok(i as usize));
        offsets.push(off);
    }
    assert_eq!(d.map(1, page_size), Err(v4l2::EINVAL));
    assert_eq!(d.map(4 * page_size, page_size), Err(v4l2::EINVAL));
    for i in 0..4u32 {
        let mut q = rec(v4l2::VIDIOC_QBUF);
        put(&mut q, 0, i);
        put(&mut q, 4, 1);
        put(&mut q, 60, 1);
        assert_eq!(d.ioctl(7, v4l2::VIDIOC_QBUF, &mut q, &mut c), Ok(0));
        assert_eq!(get(&q, 12) & (v4l2::BUF_FLAG_QUEUED | v4l2::BUF_FLAG_MAPPED), v4l2::BUF_FLAG_QUEUED | v4l2::BUF_FLAG_MAPPED);
        // twice: EINVAL
        assert_eq!(d.ioctl(7, v4l2::VIDIOC_QBUF, &mut q, &mut c), Err(v4l2::EINVAL));
    }
    assert_eq!(d.poll_bits(), v4l2::POLLERR);
    assert_eq!(d.ioctl(7, v4l2::VIDIOC_STREAMON, &mut on, &mut c), Ok(0));
    // probe then commit with the device's payload size
    let started = c.started.unwrap();
    assert_eq!((started.format, started.frame, started.interval, started.max_frame, started.max_payload), (1, 1, 333_333, 614_400, 3060));
    assert_eq!(d.poll_bits(), 0);
    assert_eq!(d.ioctl(7, v4l2::VIDIOC_DQBUF, &mut b, &mut c), Err(v4l2::EAGAIN));
    // the camera sends 31 frames (the first is skipped as possibly partial) in packets
    let mut mem = vec![0u8; c.mem];
    let mut usb = FakeUsb { fid: false, seed: 0 };
    let mut sent: Vec<Vec<u8>> = Vec::new();
    let mut got: Vec<(u32, Vec<u8>)> = Vec::new();
    let mut lost = 0;
    while got.len() < 30 {
        let (data, packets) = usb.frame(size, 3060);
        sent.push(data);
        for p in &packets {
            d.packet(p, &mut mem, 1_000_000_000);
        }
        // the program: every done buffer is written out and queued again
        while d.poll_bits() & v4l2::POLLIN != 0 {
            let mut b = rec(v4l2::VIDIOC_DQBUF);
            put(&mut b, 4, 1);
            put(&mut b, 60, 1);
            assert_eq!(d.ioctl(7, v4l2::VIDIOC_DQBUF, &mut b, &mut c), Ok(0));
            let (i, used, flags, seq) = (get(&b, 0) as usize, get(&b, 8) as usize, get(&b, 12), get(&b, 56));
            assert_eq!(used, size);
            assert_eq!(flags & v4l2::BUF_FLAG_ERROR, 0);
            assert_ne!(flags & v4l2::BUF_FLAG_TIMESTAMP_MONOTONIC, 0);
            assert_eq!(u64::from_le_bytes(b[24..32].try_into().unwrap()), 1);
            let at = offsets[i];
            got.push((seq, mem[at..at + used].to_vec()));
            let mut q = rec(v4l2::VIDIOC_QBUF);
            put(&mut q, 0, i as u32);
            put(&mut q, 4, 1);
            put(&mut q, 60, 1);
            assert_eq!(d.ioctl(7, v4l2::VIDIOC_QBUF, &mut q, &mut c), Ok(0));
        }
        lost += 1;
        assert!(lost < 100);
    }
    assert_eq!(got.len(), 30);
    for (k, (seq, data)) in got.iter().enumerate() {
        assert_eq!(*seq, k as u32);
        assert_eq!(data, &sent[k + 1], "frame {}", k);
    }
    assert_eq!(d.asm.stats.frames, 30);
    // STREAMOFF: the buffers are the program's again, the stream stopped
    let mut off = 1u32.to_le_bytes().to_vec();
    assert_eq!(d.ioctl(7, v4l2::VIDIOC_STREAMOFF, &mut off, &mut c), Ok(0));
    assert_eq!(c.stops, 1);
    assert!(d.bufs.iter().all(|b| b.state == BufState::Dequeued));
    assert_eq!(d.poll_bits(), v4l2::POLLERR);
    let mut r0 = rec(v4l2::VIDIOC_REQBUFS);
    put(&mut r0, 4, 1);
    put(&mut r0, 8, 1);
    assert_eq!(d.ioctl(7, v4l2::VIDIOC_REQBUFS, &mut r0, &mut c), Ok(0));
    assert_eq!(get(&r0, 0), 0);
    assert_eq!(c.mem, 0);
    assert_eq!(d.owner, None);
    // now another file may
    assert_eq!(d.ioctl(8, v4l2::VIDIOC_REQBUFS, &mut r2, &mut c), Ok(0));
}

/// PipeWire's V4L2 source: S_FMT (MJPEG), S_PARM, REQBUFS, QUERYBUF + mmap, QBUF,
/// STREAMON, poll + DQBUF/QBUF; the program closes without STREAMOFF.
#[test]
fn pipewire_sequence_and_close() {
    let mut d = dev();
    let mut c = fake();
    c.max_frame = 150_000;
    c.payload = 944;
    let mut f = rec(v4l2::VIDIOC_S_FMT);
    put(&mut f, 0, 1);
    put(&mut f, 8, 640);
    put(&mut f, 12, 480);
    put(&mut f, 16, uvc::PIX_MJPEG);
    assert_eq!(d.ioctl(3, v4l2::VIDIOC_S_FMT, &mut f, &mut c), Ok(0));
    assert_eq!(get(&f, 28), 150_000);
    let mut p = rec(v4l2::VIDIOC_S_PARM);
    put(&mut p, 0, 1);
    put(&mut p, 12, 1);
    put(&mut p, 16, 30);
    assert_eq!(d.ioctl(3, v4l2::VIDIOC_S_PARM, &mut p, &mut c), Ok(0));
    assert_eq!((get(&p, 12), get(&p, 16)), (333_333, 10_000_000));
    let mut r = rec(v4l2::VIDIOC_REQBUFS);
    put(&mut r, 0, 1); // fewer than 2: 2
    put(&mut r, 4, 1);
    put(&mut r, 8, 1);
    assert_eq!(d.ioctl(3, v4l2::VIDIOC_REQBUFS, &mut r, &mut c), Ok(0));
    assert_eq!(get(&r, 0), 2);
    // USERPTR is refused
    let mut ru = r.clone();
    put(&mut ru, 8, 2);
    assert_eq!(d.ioctl(3, v4l2::VIDIOC_REQBUFS, &mut ru, &mut c), Err(v4l2::EINVAL));
    for i in 0..2u32 {
        let mut q = rec(v4l2::VIDIOC_QBUF);
        put(&mut q, 0, i);
        put(&mut q, 4, 1);
        put(&mut q, 60, 1);
        assert_eq!(d.ioctl(3, v4l2::VIDIOC_QBUF, &mut q, &mut c), Ok(0));
    }
    let mut on = 1u32.to_le_bytes().to_vec();
    assert_eq!(d.ioctl(3, v4l2::VIDIOC_STREAMON, &mut on, &mut c), Ok(0));
    assert_eq!(c.started.unwrap().max_payload, 944);
    // S_PARM / S_FMT while streaming: EBUSY
    assert_eq!(d.ioctl(3, v4l2::VIDIOC_S_PARM, &mut p, &mut c), Err(v4l2::EBUSY));
    // MJPEG frames of varying sizes (any size is fine)
    let mut mem = vec![0u8; c.mem];
    let frames: Vec<Vec<u8>> = (0..4).map(|k| pattern(20_000 + 3000 * k, k as u8)).collect();
    for pk in iso_stream(&frames, 944, 12, true, 1) {
        d.packet(&pk, &mut mem, 5);
    }
    assert_eq!(d.poll_bits(), v4l2::POLLIN | v4l2::POLLRDNORM);
    assert_eq!(d.done.len(), 2);
    let mut b = rec(v4l2::VIDIOC_DQBUF);
    put(&mut b, 4, 1);
    put(&mut b, 60, 1);
    assert_eq!(d.ioctl(3, v4l2::VIDIOC_DQBUF, &mut b, &mut c), Ok(0));
    assert_eq!(get(&b, 8), 23_000);
    // the third frame found no queued buffer (both done, one now dequeued)
    assert_eq!(d.asm.stats.no_buffer, 1);
    // the program closes: the stream stops and the buffers go
    d.closed(3, &mut c);
    assert!(!d.streaming);
    assert_eq!(c.stops, 1);
    assert!(d.bufs.is_empty());
    assert_eq!(c.mem, 0);
    // a close of another file changes nothing
    d.closed(9, &mut c);
    assert_eq!(c.stops, 1);
}

#[test]
fn start_failure_and_unplug() {
    let mut d = dev();
    let mut c = fake();
    c.fail_start = Some(-28);
    let mut r = rec(v4l2::VIDIOC_REQBUFS);
    put(&mut r, 0, 3);
    put(&mut r, 4, 1);
    put(&mut r, 8, 1);
    assert_eq!(d.ioctl(1, v4l2::VIDIOC_REQBUFS, &mut r, &mut c), Ok(0));
    let mut on = 1u32.to_le_bytes().to_vec();
    assert_eq!(d.ioctl(1, v4l2::VIDIOC_STREAMON, &mut on, &mut c), Err(-28));
    assert!(!d.streaming);
    c.fail_start = None;
    for i in 0..3u32 {
        let mut q = rec(v4l2::VIDIOC_QBUF);
        put(&mut q, 0, i);
        put(&mut q, 4, 1);
        put(&mut q, 60, 1);
        assert_eq!(d.ioctl(1, v4l2::VIDIOC_QBUF, &mut q, &mut c), Ok(0));
    }
    assert_eq!(d.ioctl(1, v4l2::VIDIOC_STREAMON, &mut on, &mut c), Ok(0));
    // STREAMON twice is fine
    assert_eq!(d.ioctl(1, v4l2::VIDIOC_STREAMON, &mut on, &mut c), Ok(0));
    // unplugged
    d.disconnect();
    assert_eq!(d.poll_bits(), v4l2::POLLERR | v4l2::POLLHUP);
    let mut b = rec(v4l2::VIDIOC_DQBUF);
    put(&mut b, 4, 1);
    put(&mut b, 60, 1);
    assert_eq!(d.ioctl(1, v4l2::VIDIOC_DQBUF, &mut b, &mut c), Err(v4l2::ENODEV));
    let mut g = rec(v4l2::VIDIOC_G_FMT);
    put(&mut g, 0, 1);
    assert_eq!(d.ioctl(1, v4l2::VIDIOC_G_FMT, &mut g, &mut c), Err(v4l2::ENODEV));
    // QUERYCAP still answers; STREAMOFF and REQBUFS 0 clean up
    let mut q = rec(v4l2::VIDIOC_QUERYCAP);
    assert_eq!(d.ioctl(1, v4l2::VIDIOC_QUERYCAP, &mut q, &mut c), Ok(0));
    let mut off = 1u32.to_le_bytes().to_vec();
    assert_eq!(d.ioctl(1, v4l2::VIDIOC_STREAMOFF, &mut off, &mut c), Ok(0));
    let mut r0 = rec(v4l2::VIDIOC_REQBUFS);
    put(&mut r0, 4, 1);
    put(&mut r0, 8, 1);
    assert_eq!(d.ioctl(1, v4l2::VIDIOC_REQBUFS, &mut r0, &mut c), Ok(0));
    // a new REQBUFS: ENODEV
    assert_eq!(d.ioctl(1, v4l2::VIDIOC_REQBUFS, &mut r, &mut c), Err(v4l2::ENODEV));
    // packets after the unplug are ignored
    let mut mem = vec![0u8; 4096];
    d.packet(&[2, 0x83], &mut mem, 0);
}

#[test]
fn fractions() {
    assert_eq!(v4l2::fract(333_333), (333_333, 10_000_000));
    assert_eq!(v4l2::fract(400_000), (1, 25));
    assert_eq!(v4l2::fract(1_000_000), (1, 10));
    assert_eq!(v4l2::interval_of(1, 30), 333_333);
    assert_eq!(v4l2::interval_of(1001, 30000), 333_667);
    assert_eq!(v4l2::interval_of(0, 30), 0);
    assert_eq!(v4l2::interval_of(1, 0), 0);
    let fmt = &uvc::parse(&c270_like()).unwrap().formats[0];
    assert_eq!(v4l2::nearest_frame(fmt, 640, 480).width, 640);
    assert_eq!(v4l2::nearest_frame(fmt, 1920, 1080).width, 1280);
    assert_eq!(v4l2::nearest_frame(fmt, 1, 1).width, 160);
    assert_eq!(v4l2::nearest_frame(fmt, 352, 288).width, 320);
}

// ------------------------------------------------------------------------------------
// Review round 1
// ------------------------------------------------------------------------------------

#[test]
fn ext_ctrls_and_next_compound() {
    let mut d = dev();
    let mut c = fake();
    // NEXT_CTRL | NEXT_COMPOUND (v4l2-ctl's enumeration): the same first control
    let mut q = rec(v4l2::VIDIOC_QUERYCTRL);
    put(&mut q, 0, 0xC000_0000);
    assert_eq!(d.ioctl(1, v4l2::VIDIOC_QUERYCTRL, &mut q, &mut c), Ok(0));
    assert_eq!(get(&q, 0), 0x0098_0900);
    let ctl = |id: u32, v: i64| {
        let mut r = vec![0u8; v4l2::EXT_CTRL_LEN];
        put(&mut r, 0, id);
        r[12..20].copy_from_slice(&v.to_le_bytes());
        r
    };
    // G: brightness and contrast
    let mut arr = [ctl(0x0098_0900, 0), ctl(0x0098_0901, 0)].concat();
    assert_eq!(d.ext_ctrls(v4l2::VIDIOC_G_EXT_CTRLS, &mut arr, &mut c), Ok(()));
    assert_eq!(i64::from_le_bytes(arr[12..20].try_into().unwrap()), 0);
    assert_eq!(i64::from_le_bytes(arr[32..40].try_into().unwrap()), 32);
    // S with one out of range: nothing set, error_idx = count
    let mut arr = [ctl(0x0098_0900, 10), ctl(0x0098_0901, 500)].concat();
    assert_eq!(d.ext_ctrls(v4l2::VIDIOC_S_EXT_CTRLS, &mut arr, &mut c), Err((v4l2::ERANGE, 2)));
    assert!(c.sets.is_empty());
    let mut arr = [ctl(0x0098_0900, 10), ctl(0x0098_0901, 50)].concat();
    assert_eq!(d.ext_ctrls(v4l2::VIDIOC_TRY_EXT_CTRLS, &mut arr, &mut c), Ok(()));
    assert!(c.sets.is_empty());
    assert_eq!(d.ext_ctrls(v4l2::VIDIOC_S_EXT_CTRLS, &mut arr, &mut c), Ok(()));
    assert_eq!(c.sets, vec![(2, 0x02, 10i16.to_le_bytes().to_vec()), (2, 0x03, 50i16.to_le_bytes().to_vec())]);
    // an unknown control in G: its index
    let mut arr = [ctl(0x0098_0900, 0), ctl(0x0098_09ff, 0)].concat();
    assert_eq!(d.ext_ctrls(v4l2::VIDIOC_G_EXT_CTRLS, &mut arr, &mut c), Err((v4l2::EINVAL, 1)));
}

#[test]
fn damaged_and_aborted_frames_are_bad() {
    let frames: Vec<Vec<u8>> = (0..4).map(|k| pattern(3000, k as u8)).collect();
    let pk = iso_stream(&frames, 1000, 2, true, 0);
    let mut s = TestSink::new(2, 4096);
    let mut a = Assembler::new(0);
    for (i, p) in pk.iter().enumerate() {
        a.packet(p, &mut s);
        // a lost packet inside frame 2 (MJPEG: any size would pass)
        if i == 9 {
            a.damage();
        }
    }
    assert_eq!(s.done.iter().map(|d| d.1.clone()).collect::<Vec<_>>(), vec![frames[1].clone(), frames[3].clone()]);
    // bulk: a failed transfer in the middle of a payload ends it, the frame is bad
    let mut s = TestSink::new(2, 8192);
    let mut a = Assembler::new(0);
    let mut fid = false;
    for k in 0..4u8 {
        let mut p = vec![2, 0x80 | uvc::HDR_EOF | fid as u8];
        p.extend(pattern(5000, k));
        a.bulk(&p[..4096], 4096, 8192, &mut s);
        if k == 2 {
            a.bulk_abort();
        } else {
            a.bulk(&p[4096..], 4096, 8192, &mut s);
        }
        fid = !fid;
    }
    assert_eq!(s.done.len(), 2);
    assert_eq!(s.bad.len(), 1);
}

#[test]
fn failed_stream_tells_waiters() {
    let mut d = dev();
    let mut c = fake();
    let mut r = rec(v4l2::VIDIOC_REQBUFS);
    put(&mut r, 0, 2);
    put(&mut r, 4, 1);
    put(&mut r, 8, 1);
    assert_eq!(d.ioctl(1, v4l2::VIDIOC_REQBUFS, &mut r, &mut c), Ok(0));
    let mut on = 1u32.to_le_bytes().to_vec();
    assert_eq!(d.ioctl(1, v4l2::VIDIOC_STREAMON, &mut on, &mut c), Ok(0));
    d.failed = true;
    assert_eq!(d.poll_bits(), v4l2::POLLERR);
    let mut b = rec(v4l2::VIDIOC_DQBUF);
    put(&mut b, 4, 1);
    put(&mut b, 60, 1);
    assert_eq!(d.ioctl(1, v4l2::VIDIOC_DQBUF, &mut b, &mut c), Err(v4l2::EIO));
    let mut off = 1u32.to_le_bytes().to_vec();
    assert_eq!(d.ioctl(1, v4l2::VIDIOC_STREAMOFF, &mut off, &mut c), Ok(0));
    assert!(!d.failed);
}

// ------------------------------------------------------------------------------------
// Review round 2
// ------------------------------------------------------------------------------------

/// usb-driver's streaming interface as `MSG_USBDEV_CLAIM` treats it: a claim again gives
/// the old one up first, a refused one leaves none.
struct FakeClaims {
    held: Option<u8>,
    /// Alternates refused (bandwidth).
    refuse: Vec<u8>,
    tried: Vec<u8>,
    gone: bool,
}

impl FakeClaims {
    fn claim(&mut self, alt: u8) -> Result<(), i64> {
        self.tried.push(alt);
        self.held = None;
        if self.gone {
            return Err(-19);
        }
        if self.refuse.contains(&alt) {
            return Err(-28);
        }
        self.held = Some(alt);
        Ok(())
    }
}

#[test]
fn all_alternates_refused_keeps_the_interface_claimed() {
    let c = uvc::parse(&c270_like()).unwrap();
    // every streaming alternate refused: alternate 0 is claimed again
    let mut u = FakeClaims { held: Some(0), refuse: (1..=11).collect(), tried: Vec::new(), gone: false };
    assert_eq!(uvc::claim_alt(&c.alts, 2000, |a| u.claim(a)), Err((-28, true)));
    assert_eq!(u.tried, vec![10, 11, 0]); // (2000 bytes: alternate 10, 2688, first)
    assert_eq!(u.held, Some(0));
    // a smaller size on the same interface: alternate 5 is taken
    u.refuse = vec![9, 10, 11];
    u.tried.clear();
    assert_eq!(uvc::claim_alt(&c.alts, 800, |a| u.claim(a)).map(|a| a.alt), Ok(5));
    assert_eq!(u.held, Some(5));
    // even alternate 0 refused: not held (the service gives the control interface up and
    // claims both again at the next request)
    u.refuse = (0..=11).collect();
    assert_eq!(uvc::claim_alt(&c.alts, 3060, |a| u.claim(a)), Err((-28, false)));
    assert_eq!(u.held, None);
    // the camera went: nothing more tried
    u.gone = true;
    u.tried.clear();
    assert_eq!(uvc::claim_alt(&c.alts, 800, |a| u.claim(a)), Err((-19, false)));
    assert_eq!(u.tried, vec![5]);
    // no alternate fits: EIO, alternate 0 again
    u.gone = false;
    u.refuse.clear();
    u.tried.clear();
    assert_eq!(uvc::claim_alt(&[], 800, |a| u.claim(a)), Err((-5, true)));
    assert_eq!(u.tried, vec![0]);
}

#[test]
fn streamon_refused_then_a_smaller_size_on_the_same_fd() {
    let mut d = dev();
    let mut c = fake();
    // frames 1..4: 640x480, 160x120, 320x240, 1280x960; the bus takes 1000 bytes a packet
    c.payload_by_frame = vec![0, 3060, 384, 800, 3060];
    c.start_max = Some(1000);
    let req = |d: &mut Dev, c: &mut FakeCam, n: u32| {
        let mut r = rec(v4l2::VIDIOC_REQBUFS);
        put(&mut r, 0, n);
        put(&mut r, 4, 1);
        put(&mut r, 8, 1);
        d.ioctl(1, v4l2::VIDIOC_REQBUFS, &mut r, c)
    };
    let fmt = |d: &mut Dev, c: &mut FakeCam, w: u32, h: u32| {
        let mut f = rec(v4l2::VIDIOC_S_FMT);
        put(&mut f, 0, 1);
        put(&mut f, 8, w);
        put(&mut f, 12, h);
        put(&mut f, 16, uvc::PIX_YUYV);
        d.ioctl(1, v4l2::VIDIOC_S_FMT, &mut f, c)
    };
    let mut on = 1u32.to_le_bytes().to_vec();
    assert_eq!(fmt(&mut d, &mut c, 640, 480), Ok(0));
    assert_eq!(req(&mut d, &mut c, 3), Ok(0));
    assert_eq!(d.ioctl(1, v4l2::VIDIOC_STREAMON, &mut on, &mut c), Err(-28));
    assert!(!d.streaming);
    assert!(c.started.is_none());
    // the program frees its buffers, asks for 320x240 and starts again
    assert_eq!(req(&mut d, &mut c, 0), Ok(0));
    assert_eq!(fmt(&mut d, &mut c, 320, 240), Ok(0));
    assert_eq!(req(&mut d, &mut c, 3), Ok(0));
    assert_eq!(d.ioctl(1, v4l2::VIDIOC_STREAMON, &mut on, &mut c), Ok(0));
    assert!(d.streaming);
    assert_eq!(c.started.map(|p| (p.frame, p.max_payload)), Some((3, 800)));
    assert_eq!(c.starts, 2);
}

#[test]
fn a_restarted_usb_driver_means_the_camera_is_gone() {
    let want = (0x046D, 0x0825);
    // the same instance, the same device
    assert!(uvc::still_there(77, Some(77), Ok(Some(want)), want));
    // usb-driver restarted: its handle 1 may be the same camera, but its claims and
    // transfers are gone (DQBUF would wait for ever)
    assert!(!uvc::still_there(77, Some(78), Ok(Some(want)), want));
    // another device behind the handle; no such handle
    assert!(!uvc::still_there(77, Some(77), Ok(Some((0x046D, 0x0826))), want));
    assert!(!uvc::still_there(77, Some(77), Err(-19), want));
    // no sure answer: still there (asked again at the next stall)
    assert!(uvc::still_there(77, None, Err(-110), want));
    assert!(uvc::still_there(77, Some(77), Ok(None), want));
    // an epoch never known is not compared
    assert!(uvc::still_there(0, Some(78), Ok(Some(want)), want));
}

#[test]
fn reqbufs_failing_allocation_leaves_no_queue() {
    let mut d = dev();
    let mut c = fake();
    let mut r = rec(v4l2::VIDIOC_REQBUFS);
    put(&mut r, 0, 4);
    put(&mut r, 4, 1);
    put(&mut r, 8, 1);
    assert_eq!(d.ioctl(1, v4l2::VIDIOC_REQBUFS, &mut r, &mut c), Ok(0));
    assert_eq!(d.bufs.len(), 4);
    c.fail_alloc = true;
    put(&mut r, 0, 4);
    assert_eq!(d.ioctl(1, v4l2::VIDIOC_REQBUFS, &mut r, &mut c), Err(v4l2::ENOMEM));
    assert!(d.bufs.is_empty());
    assert_eq!((d.buf_size, d.owner), (0, None));
    let mut q = rec(v4l2::VIDIOC_QUERYBUF);
    put(&mut q, 4, 1);
    assert_eq!(d.ioctl(1, v4l2::VIDIOC_QUERYBUF, &mut q, &mut c), Err(v4l2::EINVAL));
    // another file may have the queue now
    c.fail_alloc = false;
    put(&mut r, 0, 2);
    assert_eq!(d.ioctl(2, v4l2::VIDIOC_REQBUFS, &mut r, &mut c), Ok(0));
}

#[test]
fn frame_sizes_do_not_overflow() {
    let huge = uvc::Frame { width: 65535, height: 65535, ..uvc::Frame::default() };
    let c = uvc::parse(&c270_like()).unwrap();
    let (y, m) = (&c.formats[0], &c.formats[1]);
    assert_eq!(y.image_size(&huge), uvc::FRAME_MAX);
    assert_eq!(m.image_size(&huge), uvc::FRAME_MAX);
    assert_eq!(m.image_size(&uvc::Frame { max_buf: u32::MAX, ..huge.clone() }), uvc::FRAME_MAX);
    assert_eq!(y.image_size(&y.frames[0]), 640 * 480 * 2);
    // a device answering 4 GiB frames and payloads
    let ask = Probe { format: 2, frame: 1, interval: 333_333, ..Probe::default() };
    let p = Probe { max_frame: u32::MAX, max_payload: u32::MAX, ..ask }.fixed(&ask, &c);
    assert_eq!((p.max_frame, p.max_payload), (uvc::FRAME_MAX, uvc::FRAME_MAX));
}

#[test]
fn configurations_past_4k_are_read_whole() {
    let conf = big_camera();
    assert!(conf.len() > 8192, "{}", conf.len());
    assert_eq!(crate::udesc::config_total(&conf), conf.len());
    assert_eq!(crate::udesc::config_total(&conf[..3]), 0);
    assert_eq!(crate::udesc::config_total(&[9, 4, 0, 0x10]), 0);
    let c = uvc::parse(&conf).expect("a camera");
    assert_eq!(c.formats.len(), 2);
    assert!(c.formats.iter().all(|f| f.frames.len() == 30 && f.frames.iter().all(|fr| fr.intervals.len() == 30)));
    assert_eq!(c.alts.len(), 11);
    assert_eq!(c.alts.last().map(|a| (a.alt, a.bytes)), Some((11, 3060)));
    // usb-driver's own look at the interface finds the last alternate (its claims)
    assert!(crate::udesc::find_alt(&conf, 1, 11).is_some());
    // cut at 4096 bytes, as it was: the alternates were lost, so no camera
    assert!(uvc::parse(&conf[..4096]).is_none_or(|c| c.alts.is_empty()));
    // the long buffer: a part crossing no 64 KiB boundary
    let size = crate::udesc::LONG_PAGES * 4096;
    for phys in [0x10_0000u64, 0x10_F000, 0x10_8000, 0x1F_FFF0 & !0xFFF, 0x12_3000] {
        for len in [conf.len(), 4097, 65535] {
            let off = crate::udesc::long_at(phys, size, len).unwrap();
            let start = phys + off as u64;
            assert_eq!(start >> 16, (start + len as u64 - 1) >> 16, "{:#x} {}", phys, len);
            assert!(off + len <= size);
        }
    }
    assert_eq!(crate::udesc::long_at(0x10_F000, 8192, 8192), None);
    assert_eq!(crate::udesc::long_at(0x10_0000, 8192, 8192), Some(0));
}

#[test]
fn buffers_are_kept_to_256_mib() {
    let mut d = dev();
    let mut c = fake();
    let mut r = rec(v4l2::VIDIOC_REQBUFS);
    put(&mut r, 0, 16);
    put(&mut r, 4, 1);
    put(&mut r, 8, 1);
    // 40 MiB frames: 6 buffers (240 MiB), not 16
    d.sizeimage = 40 << 20;
    assert_eq!(d.ioctl(1, v4l2::VIDIOC_REQBUFS, &mut r, &mut c), Ok(0));
    assert_eq!(get(&r, 0), 6);
    assert_eq!(c.mem, 6 * (40 << 20));
    // the largest frames: still two
    put(&mut r, 0, 0);
    assert_eq!(d.ioctl(1, v4l2::VIDIOC_REQBUFS, &mut r, &mut c), Ok(0));
    d.sizeimage = uvc::FRAME_MAX;
    put(&mut r, 0, 16);
    assert_eq!(d.ioctl(1, v4l2::VIDIOC_REQBUFS, &mut r, &mut c), Ok(0));
    assert_eq!(get(&r, 0), 4);
    assert!(c.mem <= v4l2::BUFFERS_MAX_BYTES);
    // small frames: as many as asked
    put(&mut r, 0, 0);
    assert_eq!(d.ioctl(1, v4l2::VIDIOC_REQBUFS, &mut r, &mut c), Ok(0));
    d.sizeimage = 614_400;
    put(&mut r, 0, 16);
    assert_eq!(d.ioctl(1, v4l2::VIDIOC_REQBUFS, &mut r, &mut c), Ok(0));
    assert_eq!(get(&r, 0), 16);
}
