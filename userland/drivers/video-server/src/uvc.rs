// w30-u begin (the whole file)
//! # USB Video Class cameras, the pure part (docs/uvc.md)
//!
//! What the video service needs to stream from a USB webcam, without any controller
//! access, so the host crate `tests/host-w30-u` tests it (the kernel includes it too, for
//! `/dev/video0`'s sysfs files and udev records):
//! - [`parse`]: the camera in a configuration descriptor (UVC 1.0, 1.1 and 1.5): the
//!   VideoControl interface (its version, the camera terminal and the processing unit with
//!   their control bitmaps), the first VideoStreaming interface with a format this service
//!   takes (uncompressed YUY2/UYVY/NV12/I420/Y800 and MJPEG), its frame sizes and
//!   intervals, the isochronous alternate settings and their bandwidth, or the bulk
//!   endpoint;
//! - [`Probe`]: the probe/commit control (`VS_PROBE_CONTROL`, `VS_COMMIT_CONTROL`: 26, 34
//!   or 48 bytes by the version), [`pick_alt`]: the alternate setting for the committed
//!   `dwMaxPayloadTransferSize`;
//! - [`header`] and [`Assembler`]: the payload headers (frame id toggle, end of frame,
//!   error bit) and the frames assembled from isochronous packets or bulk payloads into
//!   the program's buffers;
//! - [`CTRLS`]: the V4L2 controls mapped to the processing unit's and the camera
//!   terminal's controls.
//!
//! Written from the UVC 1.5 specification (USB-IF, "Universal Serial Bus Device Class
//! Definition for Video Devices", 2012) and its payload specifications; no code of Linux's
//! uvcvideo was used.

use alloc::string::String;
use alloc::vec::Vec;

/// The video interface class.
pub const CLASS_VIDEO: u8 = 0x0E;
const SC_VIDEOCONTROL: u8 = 1;
const SC_VIDEOSTREAMING: u8 = 2;
const CS_INTERFACE: u8 = 0x24;
const DESC_INTERFACE: u8 = 4;
const DESC_ENDPOINT: u8 = 5;
/// SuperSpeed endpoint companion.
const DESC_SS_COMPANION: u8 = 0x30;

const VC_HEADER: u8 = 1;
const VC_INPUT_TERMINAL: u8 = 2;
const VC_PROCESSING_UNIT: u8 = 5;
const VS_INPUT_HEADER: u8 = 1;
const VS_FORMAT_UNCOMPRESSED: u8 = 4;
const VS_FRAME_UNCOMPRESSED: u8 = 5;
const VS_FORMAT_MJPEG: u8 = 6;
const VS_FRAME_MJPEG: u8 = 7;
const VS_FORMAT_FRAME_BASED: u8 = 0x10;
/// The camera terminal type (`ITT_CAMERA`).
const ITT_CAMERA: u16 = 0x0201;

/// Class requests.
pub const SET_CUR: u8 = 0x01;
pub const GET_CUR: u8 = 0x81;
pub const GET_MIN: u8 = 0x82;
pub const GET_MAX: u8 = 0x83;
pub const GET_RES: u8 = 0x84;
pub const GET_DEF: u8 = 0x87;
/// VideoStreaming control selectors.
pub const VS_PROBE_CONTROL: u8 = 1;
pub const VS_COMMIT_CONTROL: u8 = 2;

/// A V4L2 pixel format code.
pub const fn fourcc(a: u8, b: u8, c: u8, d: u8) -> u32 {
    a as u32 | (b as u32) << 8 | (c as u32) << 16 | (d as u32) << 24
}
pub const PIX_YUYV: u32 = fourcc(b'Y', b'U', b'Y', b'V');
pub const PIX_UYVY: u32 = fourcc(b'U', b'Y', b'V', b'Y');
pub const PIX_NV12: u32 = fourcc(b'N', b'V', b'1', b'2');
pub const PIX_YUV420: u32 = fourcc(b'Y', b'U', b'1', b'2');
pub const PIX_GREY: u32 = fourcc(b'G', b'R', b'E', b'Y');
pub const PIX_MJPEG: u32 = fourcc(b'M', b'J', b'P', b'G');

/// The tail every UVC uncompressed format GUID shares (`XXXXXXXX-0000-0010-8000-00AA00389B71`).
const GUID_TAIL: [u8; 12] = [0x00, 0x00, 0x10, 0x00, 0x80, 0x00, 0x00, 0xAA, 0x00, 0x38, 0x9B, 0x71];

/// The V4L2 format of an uncompressed format GUID, its bits per pixel, its name.
pub fn guid_format(g: &[u8]) -> Option<(u32, u8, &'static str)> {
    if g.len() < 16 || g[4..16] != GUID_TAIL {
        return None;
    }
    match &g[0..4] {
        b"YUY2" => Some((PIX_YUYV, 16, "YUYV 4:2:2")),
        b"UYVY" => Some((PIX_UYVY, 16, "UYVY 4:2:2")),
        b"NV12" => Some((PIX_NV12, 12, "Y/UV 4:2:0")),
        b"I420" => Some((PIX_YUV420, 12, "Planar YUV 4:2:0")),
        b"Y800" => Some((PIX_GREY, 8, "8-bit Greyscale")),
        _ => None,
    }
}

/// One frame size of a format.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Frame {
    pub index: u8,
    pub width: u16,
    pub height: u16,
    /// `dwMaxVideoFrameBufferSize` (0 when the descriptor has none).
    pub max_buf: u32,
    /// Frame intervals in 100 ns units: the default, and the discrete list (or the
    /// continuous range `min, max, step` when [`Frame::stepwise`]).
    pub default_interval: u32,
    pub intervals: Vec<u32>,
    pub stepwise: bool,
}

impl Frame {
    /// The supported interval nearest to `want` (100 ns units).
    pub fn nearest_interval(&self, want: u32) -> u32 {
        if self.stepwise && self.intervals.len() == 3 {
            let (lo, hi, step) = (self.intervals[0], self.intervals[1], self.intervals[2].max(1));
            let w = want.clamp(lo, hi.max(lo));
            let k = (w - lo + step / 2) / step;
            return (lo + k * step).min(hi.max(lo));
        }
        let mut best = self.default_interval;
        let mut d = u32::MAX;
        for &i in &self.intervals {
            let e = i.abs_diff(want);
            if e < d {
                d = e;
                best = i;
            }
        }
        best
    }
}

/// One format of the streaming interface.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Format {
    pub index: u8,
    pub fourcc: u32,
    /// Bits per pixel (0: compressed).
    pub bpp: u8,
    pub compressed: bool,
    pub name: &'static str,
    pub default_frame: u8,
    pub frames: Vec<Frame>,
}

impl Format {
    /// The frame whose index is `index` (the first if none).
    pub fn frame(&self, index: u8) -> Option<&Frame> {
        self.frames.iter().find(|f| f.index == index).or(self.frames.first())
    }

    /// Bytes of one line (0 for compressed formats; planar 4:2:0: the luma line).
    pub fn bytes_per_line(&self, width: u32) -> u32 {
        match self.fourcc {
            _ if self.compressed => 0,
            PIX_NV12 | PIX_YUV420 | PIX_GREY => width,
            _ => width * self.bpp as u32 / 8,
        }
    }

    /// Bytes of one frame of `f` (uncompressed: exact; MJPEG: the descriptor's buffer size,
    /// or two bytes a pixel when it gives none).
    /// (Review 2: counted in u64 and kept to [`FRAME_MAX`]: a descriptor's 65535x65535 frame
    /// overflowed u32.)
    pub fn image_size(&self, f: &Frame) -> u32 {
        let (w, h) = (f.width as u64, f.height as u64);
        let n = if self.compressed {
            if f.max_buf != 0 {
                f.max_buf as u64
            } else {
                w * h * 2
            }
        } else {
            w * h * self.bpp as u64 / 8
        };
        n.min(FRAME_MAX as u64) as u32
    }
}

/// The largest frame (bytes) a buffer is made for: a device's or a descriptor's larger
/// size is taken as this (review 2; 4K YUYV is 16 MiB).
pub const FRAME_MAX: u32 = 64 << 20;

/// One isochronous alternate setting of the streaming interface.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Alt {
    pub alt: u8,
    pub ep: u8,
    /// `wMaxPacketSize` as in the descriptor (with the high-bandwidth bits).
    pub raw_mps: u16,
    /// Bytes per service interval (high speed: mps x transactions; SuperSpeed: the
    /// companion's `wBytesPerInterval`).
    pub bytes: u32,
    pub interval: u8,
}

/// A camera's VideoControl unit with controls.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Unit {
    pub id: u8,
    /// `bmControls` (at most 4 bytes read).
    pub controls: u32,
}

/// What the video service needs to know of a camera.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Camera {
    /// `bcdUVC` of the VideoControl header (0x0100, 0x0110, 0x0150).
    pub bcd_uvc: u16,
    pub clock_hz: u32,
    pub config: u8,
    pub vc_iface: u8,
    pub vs_iface: u8,
    /// The camera terminal and the processing unit (id 0: none).
    pub ct: Unit,
    pub pu: Unit,
    pub formats: Vec<Format>,
    /// Isochronous alternate settings of the streaming interface, by bandwidth.
    pub alts: Vec<Alt>,
    /// The bulk IN endpoint (alternate 0) and its `wMaxPacketSize`, if the camera streams in
    /// bulk.
    pub bulk: Option<(u8, u16)>,
    /// The interface string index (for the card name).
    pub iface_string: u8,
}

impl Camera {
    /// Bytes of the probe/commit control for this camera's version.
    pub fn probe_len(&self) -> usize {
        probe_len(self.bcd_uvc)
    }

    /// The format of index `i`.
    pub fn format(&self, index: u8) -> Option<&Format> {
        self.formats.iter().find(|f| f.index == index)
    }

    /// Whether the camera streams over a bulk endpoint.
    pub fn is_bulk(&self) -> bool {
        self.alts.is_empty() && self.bulk.is_some()
    }
}

fn u16_at(b: &[u8], o: usize) -> u16 {
    if o + 2 > b.len() {
        return 0;
    }
    u16::from_le_bytes([b[o], b[o + 1]])
}

fn u32_at(b: &[u8], o: usize) -> u32 {
    if o + 4 > b.len() {
        return 0;
    }
    u32::from_le_bytes([b[o], b[o + 1], b[o + 2], b[o + 3]])
}

/// Up to four bytes of a little-endian bitmap of `n` bytes at `o`.
fn bitmap(b: &[u8], o: usize, n: usize) -> u32 {
    let mut v = 0u32;
    for k in 0..n.min(4) {
        v |= (*b.get(o + k).unwrap_or(&0) as u32) << (8 * k);
    }
    v
}

/// The descriptors of a configuration, each as a slice (a zero or short length ends it).
pub fn descriptors(conf: &[u8]) -> Vec<&[u8]> {
    let mut v = Vec::new();
    let mut i = 0;
    while i + 2 <= conf.len() {
        let l = conf[i] as usize;
        if l < 2 || i + l > conf.len() {
            break;
        }
        v.push(&conf[i..i + l]);
        i += l;
    }
    v
}

/// The camera of configuration descriptor `conf`: the first VideoControl interface and
/// the first VideoStreaming interface of its collection that has a format this service
/// takes. `None`: no camera, or no usable stream.
pub fn parse(conf: &[u8]) -> Option<Camera> {
    let mut cam = Camera { config: *conf.get(5).unwrap_or(&1), ..Camera::default() };
    let mut have_vc = false;
    let mut collection: Vec<u8> = Vec::new();
    // the interface being read: number, alternate, class, subclass
    let mut cur: Option<(u8, u8, u8, u8)> = None;
    // the streaming interface being read, and its formats/alternates so far
    let mut vs: Option<u8> = None;
    let mut formats: Vec<Format> = Vec::new();
    let mut alts: Vec<Alt> = Vec::new();
    let mut bulk: Option<(u8, u16)> = None;
    let mut done_vs = false;
    let mut last_alt_ep: Option<usize> = None;
    let mut skip_format = false;
    for d in descriptors(conf) {
        match d[1] {
            DESC_INTERFACE if d.len() >= 9 => {
                let (num, alt, class, sub) = (d[2], d[3], d[5], d[6]);
                cur = Some((num, alt, class, sub));
                last_alt_ep = None;
                if class == CLASS_VIDEO && sub == SC_VIDEOCONTROL && !have_vc && alt == 0 {
                    have_vc = true;
                    cam.vc_iface = num;
                    cam.iface_string = d[8];
                }
                if class == CLASS_VIDEO && sub == SC_VIDEOSTREAMING && !done_vs {
                    if vs.is_some_and(|n| n != num) {
                        // the previous streaming interface ended: kept if it has a format
                        if !formats.is_empty() {
                            done_vs = true;
                        } else {
                            formats.clear();
                            alts.clear();
                            bulk = None;
                            vs = None;
                        }
                    }
                    if !done_vs && (collection.is_empty() || collection.contains(&num)) {
                        vs = Some(num);
                    }
                }
            }
            CS_INTERFACE if d.len() >= 3 => {
                let Some((num, _, class, sub)) = cur else { continue };
                if class != CLASS_VIDEO {
                    continue;
                }
                if sub == SC_VIDEOCONTROL && have_vc && num == cam.vc_iface {
                    match d[2] {
                        VC_HEADER if d.len() >= 12 => {
                            cam.bcd_uvc = u16_at(d, 3);
                            cam.clock_hz = u32_at(d, 7);
                            let n = d[11] as usize;
                            collection = d.get(12..12 + n).unwrap_or(&[]).to_vec();
                        }
                        VC_INPUT_TERMINAL if d.len() >= 8 && u16_at(d, 4) == ITT_CAMERA && cam.ct.id == 0 => {
                            // camera terminal: bControlSize at 14, bmControls at 15
                            let n = *d.get(14).unwrap_or(&0) as usize;
                            cam.ct = Unit { id: d[3], controls: bitmap(d, 15, n) };
                        }
                        VC_PROCESSING_UNIT if d.len() >= 8 && cam.pu.id == 0 => {
                            // bUnitID 3, bSourceID 4, wMaxMultiplier 5, bControlSize 7, bmControls 8
                            let n = d[7] as usize;
                            cam.pu = Unit { id: d[3], controls: bitmap(d, 8, n) };
                        }
                        _ => {}
                    }
                } else if sub == SC_VIDEOSTREAMING && vs == Some(num) && !done_vs {
                    match d[2] {
                        VS_INPUT_HEADER => {}
                        VS_FORMAT_UNCOMPRESSED if d.len() >= 27 => {
                            skip_format = true;
                            if let Some((fcc, bpp, name)) = guid_format(&d[5..21]) {
                                skip_format = false;
                                formats.push(Format { index: d[3], fourcc: fcc, bpp, compressed: false, name, default_frame: d[22], frames: Vec::new() });
                            }
                        }
                        VS_FORMAT_MJPEG if d.len() >= 11 => {
                            skip_format = false;
                            formats.push(Format { index: d[3], fourcc: PIX_MJPEG, bpp: 0, compressed: true, name: "Motion-JPEG", default_frame: d[6], frames: Vec::new() });
                        }
                        VS_FORMAT_FRAME_BASED => skip_format = true,
                        VS_FRAME_UNCOMPRESSED | VS_FRAME_MJPEG if d.len() >= 26 && !skip_format => {
                            let Some(f) = formats.last_mut() else { continue };
                            let want = if d[2] == VS_FRAME_MJPEG { PIX_MJPEG } else { f.fourcc };
                            if (want == PIX_MJPEG) != f.compressed {
                                continue;
                            }
                            if let Some(fr) = parse_frame(d) {
                                f.frames.push(fr);
                            }
                        }
                        _ => {}
                    }
                }
            }
            DESC_ENDPOINT if d.len() >= 7 => {
                let Some((num, alt, class, sub)) = cur else { continue };
                if class != CLASS_VIDEO || sub != SC_VIDEOSTREAMING || vs != Some(num) || done_vs {
                    continue;
                }
                let (addr, attrs, raw, interval) = (d[2], d[3], u16_at(d, 4), d[6]);
                if addr & 0x80 == 0 {
                    continue;
                }
                match attrs & 3 {
                    1 if alt != 0 => {
                        let bytes = (raw & 0x7FF) as u32 * (1 + ((raw >> 11) & 3) as u32);
                        alts.push(Alt { alt, ep: addr, raw_mps: raw, bytes, interval });
                        last_alt_ep = Some(alts.len() - 1);
                    }
                    2 if alt == 0 && bulk.is_none() => bulk = Some((addr, raw & 0x7FF)),
                    _ => {}
                }
            }
            DESC_SS_COMPANION if d.len() >= 6 => {
                // SuperSpeed: the bytes per interval of the endpoint just read
                if let Some(i) = last_alt_ep.take() {
                    let bpi = u16_at(d, 4) as u32;
                    let (burst, mult) = (d[2] as u32 + 1, (d[3] & 3) as u32 + 1);
                    alts[i].bytes = if bpi != 0 { bpi } else { (alts[i].raw_mps & 0x7FF) as u32 * burst * mult };
                }
            }
            _ => {}
        }
    }
    if !have_vc {
        return None;
    }
    formats.retain(|f| !f.frames.is_empty());
    let vs = vs?;
    if formats.is_empty() || (alts.is_empty() && bulk.is_none()) {
        return None;
    }
    alts.sort_by_key(|a| (a.bytes, a.alt));
    cam.vs_iface = vs;
    cam.formats = formats;
    cam.alts = alts;
    cam.bulk = bulk;
    Some(cam)
}

/// A frame descriptor (uncompressed or MJPEG: the same layout).
fn parse_frame(d: &[u8]) -> Option<Frame> {
    let n = d[25] as usize;
    let mut f = Frame {
        index: d[3],
        width: u16_at(d, 5),
        height: u16_at(d, 7),
        max_buf: u32_at(d, 17),
        default_interval: u32_at(d, 21),
        intervals: Vec::new(),
        stepwise: n == 0,
    };
    if f.width == 0 || f.height == 0 {
        return None;
    }
    if n == 0 {
        if d.len() < 38 {
            return None;
        }
        f.intervals = alloc::vec![u32_at(d, 26), u32_at(d, 30), u32_at(d, 34)];
        if f.intervals[0] == 0 || f.intervals[1] < f.intervals[0] {
            return None;
        }
    } else {
        for k in 0..n {
            let v = u32_at(d, 26 + 4 * k);
            if 26 + 4 * k + 4 <= d.len() && v != 0 {
                f.intervals.push(v);
            }
        }
        if f.intervals.is_empty() {
            if f.default_interval == 0 {
                return None;
            }
            f.intervals.push(f.default_interval);
        }
    }
    if f.default_interval == 0 {
        f.default_interval = f.intervals[0];
    }
    Some(f)
}

/// The camera to use of a device list `(handle, camera)`: the lowest handle (the device
/// plugged in first), as the kernel announces it.
pub fn pick(cands: &[(u32, Camera)]) -> Option<usize> {
    let mut best: Option<usize> = None;
    for (i, (h, _)) in cands.iter().enumerate() {
        if *h != 0 && best.is_none_or(|b| *h < cands[b].0) {
            best = Some(i);
        }
    }
    best
}

// ------------------------------------------------------------------------------------
// Probe and commit
// ------------------------------------------------------------------------------------

/// Bytes of the probe/commit control for `bcdUVC` (1.0: 26, 1.1: 34, 1.5: 48).
pub fn probe_len(bcd: u16) -> usize {
    if bcd >= 0x0150 {
        48
    } else if bcd >= 0x0110 {
        34
    } else {
        26
    }
}

/// The probe/commit control's fields this service uses (the rest are sent as zero, or
/// as the device answered).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Probe {
    pub hint: u16,
    pub format: u8,
    pub frame: u8,
    pub interval: u32,
    pub key_rate: u16,
    pub p_rate: u16,
    pub quality: u16,
    pub window: u16,
    pub delay: u16,
    pub max_frame: u32,
    pub max_payload: u32,
    pub clock: u32,
    pub framing: u8,
    pub preferred: u8,
    pub min_version: u8,
    pub max_version: u8,
}

impl Probe {
    /// A request for format `format`, frame `frame`, interval `interval` (bmHint: the frame
    /// interval is fixed).
    pub fn ask(format: u8, frame: u8, interval: u32) -> Self {
        Probe { hint: 1, format, frame, interval, ..Probe::default() }
    }

    pub fn encode(&self, len: usize) -> Vec<u8> {
        let mut b = alloc::vec![0u8; len.max(26)];
        b[0..2].copy_from_slice(&self.hint.to_le_bytes());
        b[2] = self.format;
        b[3] = self.frame;
        b[4..8].copy_from_slice(&self.interval.to_le_bytes());
        b[8..10].copy_from_slice(&self.key_rate.to_le_bytes());
        b[10..12].copy_from_slice(&self.p_rate.to_le_bytes());
        b[12..14].copy_from_slice(&self.quality.to_le_bytes());
        b[14..16].copy_from_slice(&self.window.to_le_bytes());
        b[16..18].copy_from_slice(&self.delay.to_le_bytes());
        b[18..22].copy_from_slice(&self.max_frame.to_le_bytes());
        b[22..26].copy_from_slice(&self.max_payload.to_le_bytes());
        if b.len() >= 34 {
            b[26..30].copy_from_slice(&self.clock.to_le_bytes());
            b[30] = self.framing;
            b[31] = self.preferred;
            b[32] = self.min_version;
            b[33] = self.max_version;
        }
        b
    }

    /// The control as the device answered (`None`: shorter than 26 bytes).
    pub fn decode(b: &[u8]) -> Option<Self> {
        if b.len() < 26 {
            return None;
        }
        let mut p = Probe {
            hint: u16_at(b, 0),
            format: b[2],
            frame: b[3],
            interval: u32_at(b, 4),
            key_rate: u16_at(b, 8),
            p_rate: u16_at(b, 10),
            quality: u16_at(b, 12),
            window: u16_at(b, 14),
            delay: u16_at(b, 16),
            max_frame: u32_at(b, 18),
            max_payload: u32_at(b, 22),
            ..Probe::default()
        };
        if b.len() >= 34 {
            p.clock = u32_at(b, 26);
            p.framing = b[30];
            p.preferred = b[31];
            p.min_version = b[32];
            p.max_version = b[33];
        }
        Some(p)
    }

    /// The answer made usable: a device that leaves the frame size or the payload size out
    /// (some answer 0) gets the frame's buffer size and, for a bulk stream, the whole frame
    /// in one payload; an answer naming another format or frame keeps ours.
    pub fn fixed(mut self, asked: &Probe, cam: &Camera) -> Self {
        if self.format != asked.format || self.frame != asked.frame {
            self.format = asked.format;
            self.frame = asked.frame;
        }
        if self.interval == 0 {
            self.interval = asked.interval;
        }
        let size = cam.format(self.format).and_then(|f| f.frame(self.frame).map(|fr| f.image_size(fr))).unwrap_or(0);
        if self.max_frame == 0 || (self.max_frame < size && !cam.format(self.format).is_some_and(|f| f.compressed)) {
            self.max_frame = size;
        }
        self.max_frame = self.max_frame.min(FRAME_MAX);
        if self.max_payload == 0 {
            self.max_payload = if cam.is_bulk() { self.max_frame } else { cam.alts.last().map_or(0, |a| a.bytes) };
        }
        self.max_payload = self.max_payload.min(FRAME_MAX);
        self
    }
}

/// The setup packet of a class request to the streaming interface (`get`: device to host).
pub fn vs_setup(req: u8, cs: u8, iface: u8, len: usize) -> [u8; 8] {
    let rt = if req & 0x80 != 0 { 0xA1 } else { 0x21 };
    let l = (len as u16).to_le_bytes();
    [rt, req, 0, cs, iface, 0, l[0], l[1]]
}

/// The setup packet of a class request to unit `unit` of the VideoControl interface.
pub fn vc_setup(req: u8, cs: u8, unit: u8, vc_iface: u8, len: usize) -> [u8; 8] {
    let rt = if req & 0x80 != 0 { 0xA1 } else { 0x21 };
    let l = (len as u16).to_le_bytes();
    [rt, req, 0, cs, vc_iface, unit, l[0], l[1]]
}

/// The alternate setting for a committed payload size: the smallest whose bytes per
/// interval hold it, else the largest (the device then may drop data; logged by the
/// caller). `None`: no isochronous alternate.
pub fn pick_alt(alts: &[Alt], payload: u32) -> Option<Alt> {
    alts.iter().copied().filter(|a| a.bytes >= payload).min_by_key(|a| (a.bytes, a.alt)).or_else(|| alts.iter().copied().max_by_key(|a| (a.bytes, a.alt)))
}

/// The next larger alternate setting than `a` (a claim refused for bandwidth tries the
/// next: `None` when there is none).
pub fn next_alt(alts: &[Alt], a: &Alt) -> Option<Alt> {
    alts.iter().copied().filter(|x| x.bytes > a.bytes).min_by_key(|x| (x.bytes, x.alt))
}

/// Review 2: the alternate setting of a stream, claimed through `claim` (usb-driver's
/// `MSG_USBDEV_CLAIM` of the streaming interface in that alternate: it gives the old claim
/// up first and keeps none when it refuses the new one). The smallest alternate holding
/// `payload` first, then the next larger ones. When all are refused, alternate 0 is
/// claimed again: `Err((errno, held))`, `held` telling whether the interface is still
/// claimed (`ENOSPC`: no bandwidth; the refusal's own errno when none was tried;
/// `ENODEV`: the camera went, nothing more is tried).
pub fn claim_alt(alts: &[Alt], payload: u32, mut claim: impl FnMut(u8) -> Result<(), i64>) -> Result<Alt, (i64, bool)> {
    const ENODEV: i64 = -19;
    const EIO: i64 = -5;
    const ENOSPC: i64 = -28;
    let mut a = pick_alt(alts, payload);
    let mut last = 0;
    while let Some(alt) = a {
        match claim(alt.alt) {
            Ok(()) => return Ok(alt),
            Err(ENODEV) => return Err((ENODEV, false)),
            Err(e) => {
                last = e;
                a = next_alt(alts, &alt);
            }
        }
    }
    let held = match claim(0) {
        Ok(()) => true,
        Err(ENODEV) => return Err((ENODEV, false)),
        Err(_) => false,
    };
    Err((if last == 0 { EIO } else { ENOSPC }, held))
}

/// Review 2: whether usb-driver still has the camera found in its instance `epoch` (0: not
/// known): `now` is its epoch as `MSG_USBDEV_EVENTS` tells it (`None`: no answer), `ids`
/// the vendor and product of the camera's handle (`Ok(None)`: too short an answer). A
/// restarted usb-driver (another epoch) gives handles anew: the same handle may name
/// another device, or the same one with none of the old claims and transfers, so the
/// camera counts as gone. Only a sure answer says gone.
pub fn still_there(epoch: u64, now: Option<u64>, ids: Result<Option<(u16, u16)>, i64>, want: (u16, u16)) -> bool {
    const ENODEV: i64 = -19;
    if epoch != 0 && now.is_some_and(|n| n != epoch) {
        return false;
    }
    match ids {
        Err(ENODEV) => false,
        Ok(Some(ids)) => ids == want,
        _ => true,
    }
}

// ------------------------------------------------------------------------------------
// Payloads and frames
// ------------------------------------------------------------------------------------

/// A payload header's bits.
pub const HDR_FID: u8 = 0x01;
pub const HDR_EOF: u8 = 0x02;
pub const HDR_PTS: u8 = 0x04;
pub const HDR_SCR: u8 = 0x08;
pub const HDR_STI: u8 = 0x20;
pub const HDR_ERR: u8 = 0x40;
pub const HDR_EOH: u8 = 0x80;

/// A payload header.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Header {
    /// Bytes of the header (the data follows).
    pub len: usize,
    pub fid: bool,
    pub eof: bool,
    pub err: bool,
    pub pts: Option<u32>,
}

/// The header at the start of payload `p`: `None` when it is no valid header (shorter than
/// two bytes, a length below 2 or past the payload, PTS/SCR fields that do not fit).
pub fn header(p: &[u8]) -> Option<Header> {
    if p.len() < 2 {
        return None;
    }
    let (len, info) = (p[0] as usize, p[1]);
    if len < 2 || len > p.len() {
        return None;
    }
    let need = 2 + if info & HDR_PTS != 0 { 4 } else { 0 } + if info & HDR_SCR != 0 { 6 } else { 0 };
    if len < need {
        return None;
    }
    let pts = (info & HDR_PTS != 0).then(|| u32_at(p, 2));
    Some(Header { len, fid: info & HDR_FID != 0, eof: info & HDR_EOF != 0, err: info & HDR_ERR != 0, pts })
}

/// Where assembled frames go: the program's queued buffers.
pub trait Sink {
    /// The next queued buffer to fill (it becomes the active one): its index, or `None`
    /// (the program queued none: the frame is dropped).
    fn take(&mut self) -> Option<usize>;
    /// Buffer `idx`'s memory.
    fn mem(&mut self, idx: usize) -> &mut [u8];
    /// Buffer `idx` is finished with `used` bytes; `ok == false`: it is given back to the
    /// queue's head (a frame with an error, or cut short).
    fn done(&mut self, idx: usize, used: usize, ok: bool);
}

/// Counts of an assembler (the service's log line at stream off).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Stats {
    pub packets: u64,
    pub bad_headers: u64,
    pub frames: u64,
    pub errors: u64,
    /// Frames lost for want of a queued buffer.
    pub no_buffer: u64,
    pub overflows: u64,
}

#[derive(Clone, Copy, Debug)]
struct Cur {
    buf: usize,
    used: usize,
    err: bool,
    /// Data went past the buffer (counted once a frame).
    over: bool,
    fid: bool,
}

/// Assembles frames from payloads (docs/uvc.md, "Frame assembly"):
/// - a frame is the payloads with one frame id (FID); it ends at a payload with the end of
///   frame bit (EOF) or when the FID toggles (the EOF payload was lost);
/// - after an EOF, payloads with the same FID belong to the frame just ended (empty
///   payloads between frames, which many cameras send) and are skipped;
/// - the data before the first frame boundary after the start is skipped (a frame begun
///   before the stream was ours);
/// - a payload with the error bit, data past the buffer, or an uncompressed frame whose
///   size is not the image size make the frame bad: its buffer goes back to the queue.
pub struct Assembler {
    /// The uncompressed image size (0: compressed, any size).
    pub exact: usize,
    cur: Option<Cur>,
    /// The FID of the frame that ended last (by EOF), or that is being skipped.
    skip_fid: Option<bool>,
    /// The FID of the last payload (to see the first boundary).
    last_fid: Option<bool>,
    synced: bool,
    /// Bulk: within a payload that spans several transfers (its EOF bit, bytes so far).
    bulk_mid: bool,
    bulk_eof: bool,
    bulk_got: usize,
    pub stats: Stats,
}

impl Assembler {
    pub const fn new(exact: usize) -> Self {
        Assembler { exact, cur: None, skip_fid: None, last_fid: None, synced: false, bulk_mid: false, bulk_eof: false, bulk_got: 0, stats: Stats { packets: 0, bad_headers: 0, frames: 0, errors: 0, no_buffer: 0, overflows: 0 } }
    }

    /// The stream stopped: a frame being filled goes back to the queue.
    pub fn reset(&mut self, sink: &mut dyn Sink) {
        if let Some(c) = self.cur.take() {
            sink.done(c.buf, c.used, false);
        }
        self.skip_fid = None;
        self.last_fid = None;
        self.synced = false;
        self.bulk_mid = false;
    }

    /// A payload of the frame being filled was lost (a USB error): the frame is bad.
    pub fn damage(&mut self) {
        if let Some(c) = self.cur.as_mut() {
            c.err = true;
        }
    }

    /// A bulk transfer failed: the payload it was part of ends, the frame is bad.
    pub fn bulk_abort(&mut self) {
        self.damage();
        self.bulk_mid = false;
    }

    /// Whether a frame is being filled.
    pub fn busy(&self) -> bool {
        self.cur.is_some()
    }

    fn finish(&mut self, sink: &mut dyn Sink) {
        let Some(c) = self.cur.take() else { return };
        let ok = !c.err && c.used > 0 && (self.exact == 0 || c.used == self.exact);
        if ok {
            self.stats.frames += 1;
        } else {
            self.stats.errors += 1;
        }
        sink.done(c.buf, c.used, ok);
    }

    fn append(&mut self, data: &[u8], sink: &mut dyn Sink) {
        let Some(c) = self.cur.as_mut() else { return };
        if data.is_empty() {
            return;
        }
        let mem = sink.mem(c.buf);
        let room = mem.len().saturating_sub(c.used);
        let n = data.len().min(room);
        mem[c.used..c.used + n].copy_from_slice(&data[..n]);
        c.used += n;
        if n < data.len() {
            c.err = true;
            if !c.over {
                c.over = true;
                self.stats.overflows += 1;
            }
        }
    }

    /// One payload with its header; `end`: the payload is whole (its EOF counts now).
    fn payload(&mut self, p: &[u8], end: bool, sink: &mut dyn Sink) -> Option<Header> {
        self.stats.packets += 1;
        let Some(h) = header(p) else {
            self.stats.bad_headers += 1;
            return None;
        };
        // the first boundary after the start: a FID toggle, or an EOF
        if !self.synced {
            let toggled = self.last_fid.is_some_and(|f| f != h.fid);
            self.last_fid = Some(h.fid);
            if toggled {
                self.synced = true;
            } else {
                if h.eof && end {
                    self.synced = true;
                    self.skip_fid = Some(h.fid);
                }
                return Some(h);
            }
        }
        self.last_fid = Some(h.fid);
        // the FID toggled while a frame was filled: it ended without its EOF payload
        if self.cur.is_some_and(|c| c.fid != h.fid) {
            self.finish(sink);
        }
        if self.cur.is_none() {
            if self.skip_fid == Some(h.fid) {
                return Some(h);
            }
            self.skip_fid = None;
            match sink.take() {
                Some(buf) => self.cur = Some(Cur { buf, used: 0, err: false, over: false, fid: h.fid }),
                None => {
                    self.stats.no_buffer += 1;
                    self.skip_fid = Some(h.fid);
                    return Some(h);
                }
            }
        }
        if let Some(c) = self.cur.as_mut() {
            c.err |= h.err;
        }
        self.append(&p[h.len..], sink);
        if h.eof && end {
            self.finish(sink);
            self.skip_fid = Some(h.fid);
        }
        Some(h)
    }

    /// One isochronous packet (its actual bytes; an empty packet is nothing).
    pub fn packet(&mut self, p: &[u8], sink: &mut dyn Sink) {
        if !p.is_empty() {
            self.payload(p, true, sink);
        }
    }

    /// One finished bulk transfer of `asked` bytes; payloads are `payload` bytes (a
    /// payload longer than one transfer spans several; a short transfer ends it).
    pub fn bulk(&mut self, data: &[u8], asked: usize, payload: usize, sink: &mut dyn Sink) {
        let short = data.len() < asked;
        if !self.bulk_mid {
            if data.is_empty() {
                return;
            }
            self.bulk_got = data.len();
            let end = short || self.bulk_got >= payload;
            let h = self.payload(data, end, sink);
            if !end {
                match h {
                    Some(h) => {
                        self.bulk_mid = true;
                        self.bulk_eof = h.eof;
                    }
                    // (a bad header: the rest of this payload is skipped)
                    None => {
                        self.bulk_mid = true;
                        self.bulk_eof = false;
                    }
                }
            }
            return;
        }
        self.bulk_got += data.len();
        self.append(data, sink);
        if short || self.bulk_got >= payload {
            self.bulk_mid = false;
            if self.bulk_eof && self.cur.is_some() {
                let fid = self.cur.map(|c| c.fid);
                self.finish(sink);
                self.skip_fid = fid;
            }
        }
    }
}

// ------------------------------------------------------------------------------------
// Controls
// ------------------------------------------------------------------------------------

/// Which unit a control belongs to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UnitKind {
    Camera,
    Processing,
}

/// V4L2 control types.
pub const CTRL_INTEGER: u32 = 1;
pub const CTRL_BOOLEAN: u32 = 2;
pub const CTRL_MENU: u32 = 3;

/// A V4L2 control on a UVC control.
#[derive(Clone, Copy, Debug)]
pub struct CtrlDef {
    pub cid: u32,
    pub name: &'static str,
    pub unit: UnitKind,
    /// The bit of the unit's `bmControls`.
    pub bit: u8,
    /// The control selector.
    pub cs: u8,
    /// Bytes of its value.
    pub size: u8,
    pub signed: bool,
    pub kind: u32,
    /// Menu items (index = V4L2 value).
    pub menu: &'static [&'static str],
}

const CID_BASE: u32 = 0x0098_0900;
const CID_CAMERA_BASE: u32 = 0x009A_0900;
/// `V4L2_CID_EXPOSURE_AUTO` (a menu whose values map to UVC's AE mode bits).
pub const CID_EXPOSURE_AUTO: u32 = CID_CAMERA_BASE + 1;

/// The controls this service offers, by CID (each only when the camera has it).
pub const CTRLS: [CtrlDef; 14] = [
    CtrlDef { cid: CID_BASE, name: "Brightness", unit: UnitKind::Processing, bit: 0, cs: 0x02, size: 2, signed: true, kind: CTRL_INTEGER, menu: &[] },
    CtrlDef { cid: CID_BASE + 1, name: "Contrast", unit: UnitKind::Processing, bit: 1, cs: 0x03, size: 2, signed: false, kind: CTRL_INTEGER, menu: &[] },
    CtrlDef { cid: CID_BASE + 2, name: "Saturation", unit: UnitKind::Processing, bit: 3, cs: 0x07, size: 2, signed: false, kind: CTRL_INTEGER, menu: &[] },
    CtrlDef { cid: CID_BASE + 3, name: "Hue", unit: UnitKind::Processing, bit: 2, cs: 0x06, size: 2, signed: true, kind: CTRL_INTEGER, menu: &[] },
    CtrlDef { cid: CID_BASE + 12, name: "White Balance, Automatic", unit: UnitKind::Processing, bit: 12, cs: 0x0B, size: 1, signed: false, kind: CTRL_BOOLEAN, menu: &[] },
    CtrlDef { cid: CID_BASE + 16, name: "Gamma", unit: UnitKind::Processing, bit: 5, cs: 0x09, size: 2, signed: false, kind: CTRL_INTEGER, menu: &[] },
    CtrlDef { cid: CID_BASE + 19, name: "Gain", unit: UnitKind::Processing, bit: 9, cs: 0x04, size: 2, signed: false, kind: CTRL_INTEGER, menu: &[] },
    CtrlDef { cid: CID_BASE + 24, name: "Power Line Frequency", unit: UnitKind::Processing, bit: 10, cs: 0x05, size: 1, signed: false, kind: CTRL_MENU, menu: &["Disabled", "50 Hz", "60 Hz", "Auto"] },
    CtrlDef { cid: CID_BASE + 25, name: "Hue, Automatic", unit: UnitKind::Processing, bit: 11, cs: 0x10, size: 1, signed: false, kind: CTRL_BOOLEAN, menu: &[] },
    CtrlDef { cid: CID_BASE + 26, name: "White Balance Temperature", unit: UnitKind::Processing, bit: 6, cs: 0x0A, size: 2, signed: false, kind: CTRL_INTEGER, menu: &[] },
    CtrlDef { cid: CID_BASE + 27, name: "Sharpness", unit: UnitKind::Processing, bit: 4, cs: 0x08, size: 2, signed: false, kind: CTRL_INTEGER, menu: &[] },
    CtrlDef { cid: CID_BASE + 28, name: "Backlight Compensation", unit: UnitKind::Processing, bit: 8, cs: 0x01, size: 2, signed: false, kind: CTRL_INTEGER, menu: &[] },
    CtrlDef { cid: CID_EXPOSURE_AUTO, name: "Auto Exposure", unit: UnitKind::Camera, bit: 1, cs: 0x02, size: 1, signed: false, kind: CTRL_MENU, menu: &["Auto Mode", "Manual Mode", "Shutter Priority Mode", "Aperture Priority Mode"] },
    CtrlDef { cid: CID_CAMERA_BASE + 2, name: "Exposure Time, Absolute", unit: UnitKind::Camera, bit: 3, cs: 0x04, size: 4, signed: false, kind: CTRL_INTEGER, menu: &[] },
];

/// The UVC auto-exposure mode bit of a V4L2 `V4L2_CID_EXPOSURE_AUTO` value, and back.
pub const AE_BITS: [u8; 4] = [2, 1, 4, 8];

impl CtrlDef {
    /// Whether camera `cam` has this control: its unit and its bit.
    pub fn present(&self, cam: &Camera) -> bool {
        let u = match self.unit {
            UnitKind::Camera => cam.ct,
            UnitKind::Processing => cam.pu,
        };
        u.id != 0 && u.controls & (1 << self.bit) != 0
    }

    /// The unit id on `cam`.
    pub fn unit_id(&self, cam: &Camera) -> u8 {
        match self.unit {
            UnitKind::Camera => cam.ct.id,
            UnitKind::Processing => cam.pu.id,
        }
    }

    /// A value the device sent (`size` bytes, little endian) as V4L2's.
    pub fn from_raw(&self, b: &[u8]) -> i32 {
        let mut v: u32 = 0;
        for k in 0..(self.size as usize).min(b.len()).min(4) {
            v |= (b[k] as u32) << (8 * k);
        }
        let raw = match (self.signed, self.size) {
            (true, 1) => v as u8 as i8 as i32,
            (true, 2) => v as u16 as i16 as i32,
            _ => v as i32,
        };
        if self.cid == CID_EXPOSURE_AUTO {
            return AE_BITS.iter().position(|&m| m as i32 == raw).map_or(0, |i| i as i32);
        }
        raw
    }

    /// A V4L2 value as the bytes sent to the device.
    pub fn to_raw(&self, v: i32) -> Vec<u8> {
        let v = if self.cid == CID_EXPOSURE_AUTO { *AE_BITS.get(v as usize).unwrap_or(&2) as i32 } else { v };
        v.to_le_bytes()[..self.size as usize].to_vec()
    }
}

/// The camera's name for V4L2's `card` (the product string, else "UVC Camera (VVVV:PPPP)").
pub fn card_name(product: &str, vid: u16, pid: u16) -> String {
    let p = product.trim();
    if p.is_empty() {
        alloc::format!("UVC Camera ({:04x}:{:04x})", vid, pid)
    } else {
        String::from(p)
    }
}
// w30-u end
