// w30-u begin (the whole file)
//! # The V4L2 capture device, the pure part (docs/uvc.md, "The V4L2 device")
//!
//! `/dev/video0` as `v4l2-ctl`, PipeWire's V4L2 source, Firefox (libwebrtc), ffmpeg and
//! Kamoso (through PipeWire or GStreamer's v4l2src) use it: the ioctls with x86-64's record
//! layouts, the format state, the buffer queue (MMAP only) and the controls. The camera
//! itself is behind [`Cam`] (the service's `usbcam`, the host tests' fake), the frames come
//! in through [`Dev::fill`] (a [`crate::uvc::Sink`]).
//!
//! The queue follows Linux's videobuf2: `REQBUFS` makes the file that called it the
//! queue's owner (other files get `EBUSY` for the queue's calls until it frees them or
//! closes); a buffer is dequeued (the program's), queued, being filled, or done; `DQBUF`
//! takes the oldest done buffer (`EAGAIN` when none: the service parks a blocking caller);
//! `STREAMOFF` gives every buffer back to the program. Readiness: `POLLIN | POLLRDNORM`
//! while a buffer is done, `POLLERR` while not streaming or once the camera went.

use alloc::collections::VecDeque;
use alloc::string::String;
use alloc::vec::Vec;

use crate::uvc::{self, Camera, CtrlDef, Probe, CTRLS};

pub const EPERM: i64 = -1;
pub const EIO: i64 = -5;
pub const EAGAIN: i64 = -11;
pub const ENOMEM: i64 = -12;
pub const EBUSY: i64 = -16;
pub const ENODEV: i64 = -19;
pub const EINVAL: i64 = -22;
pub const ENOTTY: i64 = -25;
pub const ERANGE: i64 = -34;

pub const POLLIN: u32 = 0x1;
pub const POLLERR: u32 = 0x8;
pub const POLLHUP: u32 = 0x10;
pub const POLLRDNORM: u32 = 0x40;

// ioctl numbers (x86-64 layouts; 'V' = 0x56)
pub const VIDIOC_QUERYCAP: u32 = 0x8068_5600;
pub const VIDIOC_ENUM_FMT: u32 = 0xC040_5602;
pub const VIDIOC_G_FMT: u32 = 0xC0D0_5604;
pub const VIDIOC_S_FMT: u32 = 0xC0D0_5605;
pub const VIDIOC_REQBUFS: u32 = 0xC014_5608;
pub const VIDIOC_QUERYBUF: u32 = 0xC058_5609;
pub const VIDIOC_QBUF: u32 = 0xC058_560F;
pub const VIDIOC_DQBUF: u32 = 0xC058_5611;
pub const VIDIOC_STREAMON: u32 = 0x4004_5612;
pub const VIDIOC_STREAMOFF: u32 = 0x4004_5613;
pub const VIDIOC_G_PARM: u32 = 0xC0CC_5615;
pub const VIDIOC_S_PARM: u32 = 0xC0CC_5616;
pub const VIDIOC_ENUMINPUT: u32 = 0xC050_561A;
pub const VIDIOC_G_CTRL: u32 = 0xC008_561B;
pub const VIDIOC_S_CTRL: u32 = 0xC008_561C;
pub const VIDIOC_QUERYCTRL: u32 = 0xC044_5624;
pub const VIDIOC_QUERYMENU: u32 = 0xC02C_5625;
pub const VIDIOC_G_INPUT: u32 = 0x8004_5626;
pub const VIDIOC_S_INPUT: u32 = 0xC004_5627;
pub const VIDIOC_TRY_FMT: u32 = 0xC0D0_5640;
pub const VIDIOC_G_PRIORITY: u32 = 0x8004_5643;
pub const VIDIOC_S_PRIORITY: u32 = 0x4004_5644;
pub const VIDIOC_ENUM_FRAMESIZES: u32 = 0xC02C_564A;
pub const VIDIOC_ENUM_FRAMEINTERVALS: u32 = 0xC034_564B;

/// `V4L2_BUF_TYPE_VIDEO_CAPTURE`, `V4L2_MEMORY_MMAP`, `V4L2_FIELD_NONE`,
/// `V4L2_COLORSPACE_SRGB`.
pub const BUF_TYPE_CAPTURE: u32 = 1;
pub const MEMORY_MMAP: u32 = 1;
pub const FIELD_NONE: u32 = 1;
pub const COLORSPACE_SRGB: u32 = 8;
/// `v4l2_buffer.flags`.
pub const BUF_FLAG_MAPPED: u32 = 0x1;
pub const BUF_FLAG_QUEUED: u32 = 0x2;
pub const BUF_FLAG_DONE: u32 = 0x4;
pub const BUF_FLAG_ERROR: u32 = 0x40;
pub const BUF_FLAG_TIMESTAMP_MONOTONIC: u32 = 0x2000;
/// `capabilities` of `QUERYCAP`.
pub const CAP_VIDEO_CAPTURE: u32 = 0x1;
pub const CAP_EXT_PIX_FORMAT: u32 = 0x0020_0000;
pub const CAP_STREAMING: u32 = 0x0400_0000;
pub const CAP_DEVICE_CAPS: u32 = 0x8000_0000;
/// `V4L2_CAP_TIMEPERFRAME`.
pub const CAP_TIMEPERFRAME: u32 = 0x1000;
/// `V4L2_BUF_CAP_SUPPORTS_MMAP`.
pub const BUF_CAP_MMAP: u32 = 0x1;
/// `V4L2_FMT_FLAG_COMPRESSED`.
pub const FMT_FLAG_COMPRESSED: u32 = 0x1;
/// `V4L2_CTRL_FLAG_NEXT_CTRL`, `V4L2_CTRL_ID_MASK`.
pub const CTRL_FLAG_NEXT_CTRL: u32 = 0x8000_0000;
pub const CTRL_ID_MASK: u32 = 0x0FFF_FFFF;
/// `VIDIOC_G/S/TRY_EXT_CTRLS` (`struct v4l2_ext_controls`, 32 bytes; its array of
/// `struct v4l2_ext_control`, 20 bytes each, is at the pointer at offset 24).
pub const VIDIOC_G_EXT_CTRLS: u32 = 0xC020_5647;
pub const VIDIOC_S_EXT_CTRLS: u32 = 0xC020_5648;
pub const VIDIOC_TRY_EXT_CTRLS: u32 = 0xC020_5649;
/// Bytes of one `struct v4l2_ext_control`.
pub const EXT_CTRL_LEN: usize = 20;
/// The kernel version programs are told (`KERNEL_VERSION(6, 8, 0)`).
pub const VERSION: u32 = 0x0006_0800;
/// Most buffers of a queue.
pub const MAX_BUFFERS: usize = 16;
/// Review 3: the most memory all buffers take (frames of up to `uvc::FRAME_MAX`, 64 MiB:
/// at least two buffers still fit).
pub const BUFFERS_MAX_BYTES: usize = 256 << 20;
pub const PAGE: usize = 4096;
/// The `v4l2_buffer` record's size.
pub const BUFFER_LEN: usize = 88;

/// What the device behind `/dev/video0` does for the queue (the service: usb-driver; the
/// host tests: a fake).
pub trait Cam {
    /// Probe: sends `ask` (`SET_CUR` of `VS_PROBE_CONTROL`) and gives the device's answer
    /// (`GET_CUR`).
    fn probe(&mut self, ask: &Probe) -> Result<Probe, i64>;
    /// Commits `p` and starts the stream (the alternate setting, the transfers).
    fn start(&mut self, p: &Probe) -> Result<(), i64>;
    /// Stops the stream (alternate 0 again).
    fn stop(&mut self);
    /// A class request to unit `unit` (`GET_*`): the value's bytes.
    fn ctrl_get(&mut self, unit: u8, cs: u8, req: u8, len: usize) -> Result<Vec<u8>, i64>;
    /// `SET_CUR` of unit `unit`.
    fn ctrl_set(&mut self, unit: u8, cs: u8, data: &[u8]) -> Result<(), i64>;
    /// Memory for `bytes` of buffers (all of them, one object; 0: none).
    fn alloc(&mut self, bytes: usize) -> Result<(), i64>;
    /// The monotonic clock (ns).
    fn now_ns(&self) -> u64;
}

/// A buffer's state.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BufState {
    Dequeued,
    Queued,
    Active,
    Done,
}

#[derive(Clone, Copy, Debug)]
pub struct Buf {
    pub state: BufState,
    pub used: u32,
    pub seq: u32,
    pub ts_ns: u64,
    pub mapped: bool,
}

/// A control's range, read once from the device.
#[derive(Clone, Copy, Debug, Default)]
pub struct Range {
    pub min: i32,
    pub max: i32,
    pub step: i32,
    pub def: i32,
}

/// The device's state.
pub struct Dev {
    pub cam: Camera,
    /// For `QUERYCAP`: the product's name and the USB path.
    pub card: String,
    pub bus_info: String,
    /// The current format (an index into `cam.formats`), frame index, interval.
    pub fmt: usize,
    pub frame: u8,
    pub interval: u32,
    /// The image size of the format (`sizeimage`; MJPEG: the probe's answer).
    pub sizeimage: u32,
    pub bufs: Vec<Buf>,
    /// Bytes of one buffer (page aligned).
    pub buf_size: usize,
    /// The file that owns the queue (its object slot).
    pub owner: Option<u32>,
    pub streaming: bool,
    pub queued: VecDeque<usize>,
    pub done: VecDeque<usize>,
    pub seq: u32,
    pub gone: bool,
    /// The stream ended by itself (the USB side took no transfer): `EIO`, `POLLERR` until
    /// `STREAMOFF`.
    pub failed: bool,
    pub committed: Option<Probe>,
    pub asm: uvc::Assembler,
    ranges: Vec<(u32, Option<Range>)>,
    priority: u32,
}

/// An ioctl's answer: the result, and whether the record goes back to the program.
pub type Res = Result<i64, i64>;

fn put_u32(b: &mut [u8], o: usize, v: u32) {
    if o + 4 <= b.len() {
        b[o..o + 4].copy_from_slice(&v.to_le_bytes());
    }
}

fn get_u32(b: &[u8], o: usize) -> u32 {
    if o + 4 > b.len() {
        return 0;
    }
    u32::from_le_bytes([b[o], b[o + 1], b[o + 2], b[o + 3]])
}

fn put_str(b: &mut [u8], s: &str) {
    let n = s.len().min(b.len().saturating_sub(1));
    b[..n].copy_from_slice(&s.as_bytes()[..n]);
    for x in b[n..].iter_mut() {
        *x = 0;
    }
}

fn gcd(a: u32, b: u32) -> u32 {
    if b == 0 {
        a.max(1)
    } else {
        gcd(b, a % b)
    }
}

/// An interval in 100 ns units as a reduced fraction of a second.
pub fn fract(interval: u32) -> (u32, u32) {
    let (n, d) = (interval.max(1), 10_000_000u32);
    let g = gcd(n, d);
    (n / g, d / g)
}

/// A fraction of a second as an interval in 100 ns units (0 for 0/x or x/0).
pub fn interval_of(num: u32, den: u32) -> u32 {
    if num == 0 || den == 0 {
        return 0;
    }
    ((num as u64 * 10_000_000 + den as u64 / 2) / den as u64).min(u32::MAX as u64) as u32
}

impl Dev {
    pub fn new(cam: Camera, card: String, bus_info: String) -> Self {
        let mut d = Dev {
            cam,
            card,
            bus_info,
            fmt: 0,
            frame: 0,
            interval: 0,
            sizeimage: 0,
            bufs: Vec::new(),
            buf_size: 0,
            owner: None,
            streaming: false,
            queued: VecDeque::new(),
            done: VecDeque::new(),
            seq: 0,
            gone: false,
            failed: false,
            committed: None,
            asm: uvc::Assembler::new(0),
            ranges: Vec::new(),
            priority: 2,
        };
        d.default_format();
        d
    }

    /// The first format, its default frame and interval.
    fn default_format(&mut self) {
        self.fmt = 0;
        let Some(f) = self.cam.formats.first() else { return };
        let fr = f.frame(f.default_frame).cloned().unwrap_or_default();
        self.frame = fr.index;
        self.interval = fr.default_interval;
        self.sizeimage = f.image_size(&fr);
    }

    pub fn format(&self) -> &uvc::Format {
        &self.cam.formats[self.fmt]
    }

    pub fn frame(&self) -> uvc::Frame {
        self.format().frame(self.frame).cloned().unwrap_or_default()
    }

    /// The readiness bits.
    pub fn poll_bits(&self) -> u32 {
        if self.gone {
            return POLLERR | POLLHUP;
        }
        if !self.streaming || (self.failed && self.done.is_empty()) {
            return POLLERR;
        }
        if self.done.is_empty() {
            0
        } else {
            POLLIN | POLLRDNORM
        }
    }

    /// The camera went: a stream stops, waiting programs are told (`ENODEV`).
    pub fn disconnect(&mut self) {
        self.gone = true;
        self.streaming = false;
    }

    /// File `slot` closed: its queue goes.
    pub fn closed(&mut self, slot: u32, cam: &mut dyn Cam) {
        if self.owner == Some(slot) {
            self.stream_off(cam);
            self.free(cam);
        }
    }

    fn free(&mut self, cam: &mut dyn Cam) {
        self.bufs.clear();
        self.queued.clear();
        self.done.clear();
        self.buf_size = 0;
        self.owner = None;
        let _ = cam.alloc(0);
    }

    fn stream_off(&mut self, cam: &mut dyn Cam) {
        if self.streaming || self.committed.is_some() {
            cam.stop();
        }
        self.streaming = false;
        self.failed = false;
        self.committed = None;
        let mut s = Sinkless;
        self.asm.reset(&mut s);
        for b in self.bufs.iter_mut() {
            b.state = BufState::Dequeued;
        }
        self.queued.clear();
        self.done.clear();
    }

    /// Whether file `slot` may use the queue (none owns it, or it does).
    fn may_queue(&self, slot: u32) -> bool {
        self.owner.is_none_or(|o| o == slot)
    }

    /// Byte offset of buffer `i` in the buffers' memory (and its `mmap` offset).
    pub fn offset_of(&self, i: usize) -> usize {
        i * self.buf_size
    }

    /// The buffer an `mmap` at `offset` of `len` bytes names (it becomes mapped).
    pub fn map(&mut self, offset: usize, len: usize) -> Result<usize, i64> {
        if self.buf_size == 0 || offset % self.buf_size != 0 || len == 0 || len > self.buf_size {
            return Err(EINVAL);
        }
        let i = offset / self.buf_size;
        let b = self.bufs.get_mut(i).ok_or(EINVAL)?;
        b.mapped = true;
        Ok(i)
    }

    /// One ioctl from file `slot`: `arg` holds the record (as copied in; the service
    /// copies it back out when the call succeeded and the command reads).
    pub fn ioctl(&mut self, slot: u32, cmd: u32, arg: &mut [u8], cam: &mut dyn Cam) -> Res {
        let need = ((cmd >> 16) & 0x3FFF) as usize;
        if arg.len() < need {
            return Err(EINVAL);
        }
        if self.gone && !matches!(cmd, VIDIOC_QUERYCAP | VIDIOC_STREAMOFF | VIDIOC_REQBUFS) {
            return Err(ENODEV);
        }
        match cmd {
            VIDIOC_QUERYCAP => {
                for x in arg.iter_mut() {
                    *x = 0;
                }
                put_str(&mut arg[0..16], "uvcvideo");
                put_str(&mut arg[16..48], &self.card);
                put_str(&mut arg[48..80], &self.bus_info);
                put_u32(arg, 80, VERSION);
                let dev = CAP_VIDEO_CAPTURE | CAP_STREAMING | CAP_EXT_PIX_FORMAT;
                put_u32(arg, 84, dev | CAP_DEVICE_CAPS);
                put_u32(arg, 88, dev);
                Ok(0)
            }
            VIDIOC_ENUM_FMT => {
                let (index, ty) = (get_u32(arg, 0) as usize, get_u32(arg, 4));
                if ty != BUF_TYPE_CAPTURE {
                    return Err(EINVAL);
                }
                let f = self.cam.formats.get(index).ok_or(EINVAL)?;
                for x in arg[8..].iter_mut() {
                    *x = 0;
                }
                put_u32(arg, 8, if f.compressed { FMT_FLAG_COMPRESSED } else { 0 });
                put_str(&mut arg[12..44], f.name);
                put_u32(arg, 44, f.fourcc);
                Ok(0)
            }
            VIDIOC_G_FMT => {
                if get_u32(arg, 0) != BUF_TYPE_CAPTURE {
                    return Err(EINVAL);
                }
                let (fi, fr, size) = (self.fmt, self.frame(), self.sizeimage);
                self.pix_out(arg, fi, &fr, size);
                Ok(0)
            }
            VIDIOC_TRY_FMT | VIDIOC_S_FMT => {
                if get_u32(arg, 0) != BUF_TYPE_CAPTURE {
                    return Err(EINVAL);
                }
                let (w, h, pf) = (get_u32(arg, 8), get_u32(arg, 12), get_u32(arg, 16));
                let fi = self.cam.formats.iter().position(|f| f.fourcc == pf).unwrap_or(0);
                let fr = nearest_frame(&self.cam.formats[fi], w, h);
                let mut size = self.cam.formats[fi].image_size(&fr);
                if cmd == VIDIOC_S_FMT {
                    if self.streaming || (!self.bufs.is_empty() && !self.may_queue(slot)) {
                        return Err(EBUSY);
                    }
                    if !self.bufs.is_empty() {
                        // (Linux: a format change while buffers are allocated is EBUSY)
                        return Err(EBUSY);
                    }
                    let interval = fr.nearest_interval(if self.interval != 0 { self.interval } else { fr.default_interval });
                    // the device says how large a frame of the new format may be (MJPEG)
                    let f = &self.cam.formats[fi];
                    if let Ok(ans) = cam.probe(&Probe::ask(f.index, fr.index, interval)) {
                        let p = ans.fixed(&Probe::ask(f.index, fr.index, interval), &self.cam);
                        if f.compressed && p.max_frame != 0 {
                            size = p.max_frame;
                        }
                    }
                    self.fmt = fi;
                    self.frame = fr.index;
                    self.interval = interval;
                    self.sizeimage = size;
                }
                self.pix_out(arg, fi, &fr, size);
                Ok(0)
            }
            VIDIOC_G_PARM | VIDIOC_S_PARM => {
                if get_u32(arg, 0) != BUF_TYPE_CAPTURE {
                    return Err(EINVAL);
                }
                if cmd == VIDIOC_S_PARM {
                    if self.streaming {
                        return Err(EBUSY);
                    }
                    let want = interval_of(get_u32(arg, 12), get_u32(arg, 16));
                    let fr = self.frame();
                    self.interval = fr.nearest_interval(if want == 0 { fr.default_interval } else { want });
                }
                for x in arg[4..].iter_mut() {
                    *x = 0;
                }
                let (n, d) = fract(self.interval);
                put_u32(arg, 4, CAP_TIMEPERFRAME);
                put_u32(arg, 12, n);
                put_u32(arg, 16, d);
                Ok(0)
            }
            VIDIOC_ENUM_FRAMESIZES => {
                let (index, pf) = (get_u32(arg, 0) as usize, get_u32(arg, 4));
                let f = self.cam.formats.iter().find(|f| f.fourcc == pf).ok_or(EINVAL)?;
                let fr = f.frames.get(index).ok_or(EINVAL)?;
                for x in arg[8..].iter_mut() {
                    *x = 0;
                }
                put_u32(arg, 8, 1); // V4L2_FRMSIZE_TYPE_DISCRETE
                put_u32(arg, 12, fr.width as u32);
                put_u32(arg, 16, fr.height as u32);
                Ok(0)
            }
            VIDIOC_ENUM_FRAMEINTERVALS => {
                let (index, pf, w, h) = (get_u32(arg, 0) as usize, get_u32(arg, 4), get_u32(arg, 8), get_u32(arg, 12));
                let f = self.cam.formats.iter().find(|f| f.fourcc == pf).ok_or(EINVAL)?;
                let fr = f.frames.iter().find(|x| x.width as u32 == w && x.height as u32 == h).ok_or(EINVAL)?;
                for x in arg[16..].iter_mut() {
                    *x = 0;
                }
                if fr.stepwise {
                    if index != 0 {
                        return Err(EINVAL);
                    }
                    put_u32(arg, 16, 3); // V4L2_FRMIVAL_TYPE_STEPWISE
                    for (k, v) in fr.intervals.iter().take(3).enumerate() {
                        let (n, d) = fract(*v);
                        put_u32(arg, 20 + 8 * k, n);
                        put_u32(arg, 24 + 8 * k, d);
                    }
                } else {
                    let v = *fr.intervals.get(index).ok_or(EINVAL)?;
                    let (n, d) = fract(v);
                    put_u32(arg, 16, 1); // V4L2_FRMIVAL_TYPE_DISCRETE
                    put_u32(arg, 20, n);
                    put_u32(arg, 24, d);
                }
                Ok(0)
            }
            VIDIOC_ENUMINPUT => {
                if get_u32(arg, 0) != 0 {
                    return Err(EINVAL);
                }
                for x in arg[4..].iter_mut() {
                    *x = 0;
                }
                put_str(&mut arg[4..36], "Camera 1");
                put_u32(arg, 36, 2); // V4L2_INPUT_TYPE_CAMERA
                Ok(0)
            }
            VIDIOC_G_INPUT => {
                put_u32(arg, 0, 0);
                Ok(0)
            }
            VIDIOC_S_INPUT => {
                if get_u32(arg, 0) != 0 {
                    return Err(EINVAL);
                }
                Ok(0)
            }
            VIDIOC_G_PRIORITY => {
                put_u32(arg, 0, self.priority);
                Ok(0)
            }
            VIDIOC_S_PRIORITY => {
                let p = get_u32(arg, 0);
                if p > 3 {
                    return Err(EINVAL);
                }
                self.priority = if p == 0 { 2 } else { p };
                Ok(0)
            }
            VIDIOC_REQBUFS => self.reqbufs(slot, arg, cam),
            VIDIOC_QUERYBUF => {
                let i = self.buf_index(arg)?;
                self.buf_out(arg, i);
                Ok(0)
            }
            VIDIOC_QBUF => {
                if !self.may_queue(slot) {
                    return Err(EBUSY);
                }
                let i = self.buf_index(arg)?;
                if get_u32(arg, 60) != MEMORY_MMAP {
                    return Err(EINVAL);
                }
                if self.bufs[i].state != BufState::Dequeued {
                    return Err(EINVAL);
                }
                self.bufs[i].state = BufState::Queued;
                self.bufs[i].used = 0;
                self.queued.push_back(i);
                self.buf_out(arg, i);
                Ok(0)
            }
            VIDIOC_DQBUF => {
                if !self.may_queue(slot) {
                    return Err(EBUSY);
                }
                if get_u32(arg, 4) != BUF_TYPE_CAPTURE || get_u32(arg, 60) != MEMORY_MMAP {
                    return Err(EINVAL);
                }
                if !self.streaming {
                    return Err(EINVAL);
                }
                let Some(i) = self.done.pop_front() else { return Err(if self.failed { EIO } else { EAGAIN }) };
                self.bufs[i].state = BufState::Dequeued;
                self.buf_out(arg, i);
                Ok(0)
            }
            VIDIOC_STREAMON => {
                if get_u32(arg, 0) != BUF_TYPE_CAPTURE {
                    return Err(EINVAL);
                }
                if !self.may_queue(slot) {
                    return Err(EBUSY);
                }
                if self.bufs.is_empty() {
                    return Err(EINVAL);
                }
                if self.streaming {
                    return Ok(0);
                }
                let f = self.format().clone();
                let fr = self.frame();
                let ask = Probe::ask(f.index, fr.index, self.interval);
                let p = cam.probe(&ask)?.fixed(&ask, &self.cam);
                cam.start(&p)?;
                self.committed = Some(p);
                self.asm = uvc::Assembler::new(if f.compressed { 0 } else { f.image_size(&fr) as usize });
                self.streaming = true;
                self.seq = 0;
                Ok(0)
            }
            VIDIOC_STREAMOFF => {
                if get_u32(arg, 0) != BUF_TYPE_CAPTURE {
                    return Err(EINVAL);
                }
                if !self.may_queue(slot) {
                    return Err(EBUSY);
                }
                self.stream_off(cam);
                Ok(0)
            }
            VIDIOC_QUERYCTRL => self.queryctrl(arg, cam),
            VIDIOC_QUERYMENU => {
                let (id, index) = (get_u32(arg, 0), get_u32(arg, 4) as usize);
                let def = self.usable_ctrl(id, cam).ok_or(EINVAL)?;
                if def.kind != uvc::CTRL_MENU {
                    return Err(EINVAL);
                }
                let name = def.menu.get(index).ok_or(EINVAL)?;
                if !self.menu_valid(&def, index, cam) {
                    return Err(EINVAL);
                }
                for x in arg[8..].iter_mut() {
                    *x = 0;
                }
                put_str(&mut arg[8..40], name);
                Ok(0)
            }
            VIDIOC_G_CTRL => {
                let def = self.usable_ctrl(get_u32(arg, 0), cam).ok_or(EINVAL)?;
                let raw = cam.ctrl_get(def.unit_id(&self.cam), def.cs, uvc::GET_CUR, def.size as usize).map_err(|e| if e == ENODEV { ENODEV } else { EIO })?;
                put_u32(arg, 4, def.from_raw(&raw) as u32);
                Ok(0)
            }
            VIDIOC_S_CTRL => {
                let def = self.usable_ctrl(get_u32(arg, 0), cam).ok_or(EINVAL)?;
                let v = get_u32(arg, 4) as i32;
                let r = self.range(&def, cam).ok_or(EIO)?;
                if def.kind == uvc::CTRL_MENU {
                    if v < 0 || v as usize >= def.menu.len() || !self.menu_valid(&def, v as usize, cam) {
                        return Err(EINVAL);
                    }
                } else if v < r.min || v > r.max {
                    return Err(ERANGE);
                }
                cam.ctrl_set(def.unit_id(&self.cam), def.cs, &def.to_raw(v)).map_err(|e| if e == ENODEV { ENODEV } else { EIO })?;
                Ok(0)
            }
            _ => Err(ENOTTY),
        }
    }

    /// `v4l2_pix_format` of format `fi`, frame `fr` into a `v4l2_format` record.
    fn pix_out(&self, arg: &mut [u8], fi: usize, fr: &uvc::Frame, size: u32) {
        let f = &self.cam.formats[fi];
        for x in arg[4..].iter_mut() {
            *x = 0;
        }
        put_u32(arg, 8, fr.width as u32);
        put_u32(arg, 12, fr.height as u32);
        put_u32(arg, 16, f.fourcc);
        put_u32(arg, 20, FIELD_NONE);
        put_u32(arg, 24, f.bytes_per_line(fr.width as u32));
        put_u32(arg, 28, size);
        put_u32(arg, 32, COLORSPACE_SRGB);
    }

    fn reqbufs(&mut self, slot: u32, arg: &mut [u8], cam: &mut dyn Cam) -> Res {
        let (count, ty, mem) = (get_u32(arg, 0) as usize, get_u32(arg, 4), get_u32(arg, 8));
        if ty != BUF_TYPE_CAPTURE || mem != MEMORY_MMAP {
            return Err(EINVAL);
        }
        if !self.may_queue(slot) {
            return Err(EBUSY);
        }
        if self.streaming {
            return Err(EBUSY);
        }
        put_u32(arg, 12, BUF_CAP_MMAP);
        if count == 0 {
            if !self.bufs.is_empty() || self.owner.is_some() {
                self.stream_off(cam);
                self.free(cam);
            }
            put_u32(arg, 0, 0);
            return Ok(0);
        }
        if self.gone {
            return Err(ENODEV);
        }
        let size = (self.sizeimage as usize).max(1).div_ceil(PAGE) * PAGE;
        // (review 3: at most BUFFERS_MAX_BYTES in all, fewer buffers for large frames)
        let n = count.clamp(2, MAX_BUFFERS).min((BUFFERS_MAX_BYTES / size).max(2));
        self.stream_off(cam);
        // (review 2: the old queue goes first, so a failed allocation leaves none behind
        // whose memory is gone)
        self.bufs.clear();
        self.queued.clear();
        self.done.clear();
        self.buf_size = 0;
        self.owner = None;
        cam.alloc(n * size).map_err(|e| if e == ENOMEM { ENOMEM } else { e })?;
        self.bufs = (0..n).map(|_| Buf { state: BufState::Dequeued, used: 0, seq: 0, ts_ns: 0, mapped: false }).collect();
        self.buf_size = size;
        self.owner = Some(slot);
        put_u32(arg, 0, n as u32);
        Ok(0)
    }

    fn buf_index(&self, arg: &[u8]) -> Result<usize, i64> {
        let (i, ty) = (get_u32(arg, 0) as usize, get_u32(arg, 4));
        if ty != BUF_TYPE_CAPTURE || i >= self.bufs.len() {
            return Err(EINVAL);
        }
        Ok(i)
    }

    /// Buffer `i` as a `v4l2_buffer` record.
    fn buf_out(&self, arg: &mut [u8], i: usize) {
        let b = self.bufs[i];
        for x in arg[..BUFFER_LEN].iter_mut() {
            *x = 0;
        }
        put_u32(arg, 0, i as u32);
        put_u32(arg, 4, BUF_TYPE_CAPTURE);
        put_u32(arg, 8, if b.state == BufState::Dequeued || b.state == BufState::Done { b.used } else { 0 });
        let mut flags = BUF_FLAG_TIMESTAMP_MONOTONIC;
        if b.mapped {
            flags |= BUF_FLAG_MAPPED;
        }
        match b.state {
            BufState::Queued | BufState::Active => flags |= BUF_FLAG_QUEUED,
            BufState::Done => flags |= BUF_FLAG_DONE,
            BufState::Dequeued => {}
        }
        put_u32(arg, 12, flags);
        put_u32(arg, 16, FIELD_NONE);
        // timestamp (struct timeval: seconds, microseconds, 8 bytes each)
        arg[24..32].copy_from_slice(&(b.ts_ns / 1_000_000_000).to_le_bytes());
        arg[32..40].copy_from_slice(&(b.ts_ns % 1_000_000_000 / 1000).to_le_bytes());
        put_u32(arg, 56, b.seq);
        put_u32(arg, 60, MEMORY_MMAP);
        put_u32(arg, 64, self.offset_of(i) as u32);
        put_u32(arg, 72, self.buf_size as u32);
    }

    /// The control `id` names, if the camera has it.
    fn ctrl(&self, id: u32) -> Option<CtrlDef> {
        CTRLS.iter().find(|c| c.cid == id && c.present(&self.cam)).copied()
    }

    /// The control `id` names, if the camera has it and answered its range (a control
    /// whose range it does not answer is not offered: `EINVAL`, as an unknown one).
    fn usable_ctrl(&mut self, id: u32, cam: &mut dyn Cam) -> Option<CtrlDef> {
        let def = self.ctrl(id)?;
        self.range(&def, cam).map(|_| def)
    }

    /// Control `def`'s range (read from the device once; `None`: it answered none).
    fn range(&mut self, def: &CtrlDef, cam: &mut dyn Cam) -> Option<Range> {
        if let Some((_, r)) = self.ranges.iter().find(|(c, _)| *c == def.cid) {
            return *r;
        }
        let unit = def.unit_id(&self.cam);
        let mut get = |req| cam.ctrl_get(unit, def.cs, req, def.size as usize).ok().map(|b| def.from_raw(&b));
        let r = if def.kind == uvc::CTRL_MENU && def.cid == uvc::CID_EXPOSURE_AUTO {
            // (the AE mode's GET_RES is a bitmap of the modes it has)
            let def_v = get(uvc::GET_DEF).unwrap_or(0);
            Some(Range { min: 0, max: def.menu.len() as i32 - 1, step: 1, def: def_v })
        } else if def.kind == uvc::CTRL_MENU {
            let (min, max) = (get(uvc::GET_MIN).unwrap_or(0), get(uvc::GET_MAX).unwrap_or(def.menu.len() as i32 - 1));
            let d = get(uvc::GET_DEF).unwrap_or(min);
            Some(Range { min, max: max.min(def.menu.len() as i32 - 1), step: 1, def: d })
        } else if def.kind == uvc::CTRL_BOOLEAN {
            let d = get(uvc::GET_DEF).unwrap_or(1);
            Some(Range { min: 0, max: 1, step: 1, def: d.clamp(0, 1) })
        } else {
            match (get(uvc::GET_MIN), get(uvc::GET_MAX)) {
                (Some(min), Some(max)) if max >= min => {
                    let step = get(uvc::GET_RES).unwrap_or(1).max(1);
                    let d = get(uvc::GET_DEF).unwrap_or(min).clamp(min, max);
                    Some(Range { min, max, step, def: d })
                }
                _ => None,
            }
        };
        self.ranges.push((def.cid, r));
        r
    }

    /// Whether menu item `index` of `def` is one the camera has.
    fn menu_valid(&mut self, def: &CtrlDef, index: usize, cam: &mut dyn Cam) -> bool {
        if def.cid == uvc::CID_EXPOSURE_AUTO {
            let unit = def.unit_id(&self.cam);
            let modes = cam.ctrl_get(unit, def.cs, uvc::GET_RES, 1).ok().and_then(|b| b.first().copied()).unwrap_or(0x0F);
            return modes & uvc::AE_BITS.get(index).copied().unwrap_or(0) != 0;
        }
        match self.range(def, cam) {
            Some(r) => index as i32 >= r.min && index as i32 <= r.max,
            None => false,
        }
    }

    fn queryctrl(&mut self, arg: &mut [u8], cam: &mut dyn Cam) -> Res {
        let id = get_u32(arg, 0);
        let mut cands: Vec<CtrlDef> = CTRLS.iter().filter(|c| c.present(&self.cam)).copied().collect();
        cands.sort_by_key(|c| c.cid);
        let def = if id & CTRL_FLAG_NEXT_CTRL != 0 {
            // (review 1 F2: the ID part only, NEXT_COMPOUND masked off as Linux does)
            let after = id & CTRL_ID_MASK;
            let mut found = None;
            for c in cands {
                if c.cid > after && self.range(&c, cam).is_some() {
                    found = Some(c);
                    break;
                }
            }
            found.ok_or(EINVAL)?
        } else {
            cands.into_iter().find(|c| c.cid == id).ok_or(EINVAL)?
        };
        let r = self.range(&def, cam).ok_or(EINVAL)?;
        for x in arg.iter_mut() {
            *x = 0;
        }
        put_u32(arg, 0, def.cid);
        put_u32(arg, 4, def.kind);
        put_str(&mut arg[8..40], def.name);
        put_u32(arg, 40, r.min as u32);
        put_u32(arg, 44, r.max as u32);
        put_u32(arg, 48, r.step as u32);
        put_u32(arg, 52, r.def as u32);
        Ok(0)
    }

    /// `G/S/TRY_EXT_CTRLS` on the array `ctrls` (`count` records of [`EXT_CTRL_LEN`]):
    /// `Err((errno, index))` names the record that failed (`error_idx`; `count` when the
    /// check before any change failed, as Linux).
    pub fn ext_ctrls(&mut self, cmd: u32, ctrls: &mut [u8], cam: &mut dyn Cam) -> Result<(), (i64, u32)> {
        let n = ctrls.len() / EXT_CTRL_LEN;
        // every control is checked first (TRY: only that)
        for k in 0..n {
            let r = &ctrls[k * EXT_CTRL_LEN..(k + 1) * EXT_CTRL_LEN];
            let (id, v) = (get_u32(r, 0), get_u32(r, 12) as i32);
            let def = self.usable_ctrl(id, cam).ok_or((EINVAL, if cmd == VIDIOC_G_EXT_CTRLS { k as u32 } else { n as u32 }))?;
            if cmd != VIDIOC_G_EXT_CTRLS {
                let rg = self.range(&def, cam).ok_or((EIO, n as u32))?;
                let bad = if def.kind == uvc::CTRL_MENU { v < 0 || v as usize >= def.menu.len() || !self.menu_valid(&def, v as usize, cam) } else { v < rg.min || v > rg.max };
                if bad {
                    return Err((if def.kind == uvc::CTRL_MENU { EINVAL } else { ERANGE }, n as u32));
                }
            }
        }
        if cmd == VIDIOC_TRY_EXT_CTRLS {
            return Ok(());
        }
        for k in 0..n {
            let r = &mut ctrls[k * EXT_CTRL_LEN..(k + 1) * EXT_CTRL_LEN];
            let id = get_u32(r, 0);
            let Some(def) = self.usable_ctrl(id, cam) else { return Err((EINVAL, k as u32)) };
            let unit = def.unit_id(&self.cam);
            let io = |e: i64| (if e == ENODEV { ENODEV } else { EIO }, k as u32);
            if cmd == VIDIOC_G_EXT_CTRLS {
                let raw = cam.ctrl_get(unit, def.cs, uvc::GET_CUR, def.size as usize).map_err(io)?;
                let v = def.from_raw(&raw);
                r[12..20].copy_from_slice(&(v as i64).to_le_bytes());
            } else {
                let v = get_u32(r, 12) as i32;
                cam.ctrl_set(unit, def.cs, &def.to_raw(v)).map_err(io)?;
            }
        }
        Ok(())
    }

    /// A packet of the frame being filled was lost (a USB error): the frame is bad.
    pub fn damaged(&mut self) {
        self.asm.damage();
    }

    /// A bulk transfer failed: its payload is dropped and the frame is bad.
    pub fn bulk_abort(&mut self) {
        self.asm.bulk_abort();
    }

    /// The frames' sink for the assembler, over the buffers' memory `mem`.
    pub fn fill<'a>(&'a mut self, mem: &'a mut [u8], now_ns: u64) -> Fill<'a> {
        Fill { bufs: &mut self.bufs, queued: &mut self.queued, done: &mut self.done, seq: &mut self.seq, buf_size: self.buf_size, mem, now_ns }
    }

    /// Feeds one isochronous packet into the queue's buffers.
    pub fn packet(&mut self, p: &[u8], mem: &mut [u8], now_ns: u64) {
        if !self.streaming {
            return;
        }
        let mut asm = core::mem::replace(&mut self.asm, uvc::Assembler::new(0));
        {
            let mut f = self.fill(mem, now_ns);
            asm.packet(p, &mut f);
        }
        self.asm = asm;
    }

    /// Feeds one finished bulk transfer.
    pub fn bulk(&mut self, data: &[u8], asked: usize, payload: usize, mem: &mut [u8], now_ns: u64) {
        if !self.streaming {
            return;
        }
        let mut asm = core::mem::replace(&mut self.asm, uvc::Assembler::new(0));
        {
            let mut f = self.fill(mem, now_ns);
            asm.bulk(data, asked, payload, &mut f);
        }
        self.asm = asm;
    }
}

/// The nearest frame size of format `f` to `w` x `h` (the smallest difference of areas
/// with the overlap counted once).
pub fn nearest_frame(f: &uvc::Format, w: u32, h: u32) -> uvc::Frame {
    let mut best: Option<(u64, &uvc::Frame)> = None;
    for fr in &f.frames {
        let (fw, fh) = (fr.width as u64, fr.height as u64);
        let ov = fw.min(w as u64) * fh.min(h as u64);
        let score = fw * fh + w as u64 * h as u64 - 2 * ov;
        if best.is_none_or(|(s, _)| score < s) {
            best = Some((score, fr));
        }
    }
    best.map(|(_, f)| f.clone()).unwrap_or_default()
}

/// A sink with no buffers (to drop a frame being filled).
struct Sinkless;

impl uvc::Sink for Sinkless {
    fn take(&mut self) -> Option<usize> {
        None
    }
    fn mem(&mut self, _idx: usize) -> &mut [u8] {
        &mut []
    }
    fn done(&mut self, _idx: usize, _used: usize, _ok: bool) {}
}

/// The queue's buffers as the assembler's sink.
pub struct Fill<'a> {
    bufs: &'a mut Vec<Buf>,
    queued: &'a mut VecDeque<usize>,
    done: &'a mut VecDeque<usize>,
    seq: &'a mut u32,
    buf_size: usize,
    mem: &'a mut [u8],
    now_ns: u64,
}

impl uvc::Sink for Fill<'_> {
    fn take(&mut self) -> Option<usize> {
        let i = self.queued.pop_front()?;
        self.bufs[i].state = BufState::Active;
        Some(i)
    }

    fn mem(&mut self, idx: usize) -> &mut [u8] {
        let (a, b) = (idx * self.buf_size, (idx + 1) * self.buf_size);
        if b > self.mem.len() {
            return &mut [];
        }
        &mut self.mem[a..b]
    }

    fn done(&mut self, idx: usize, used: usize, ok: bool) {
        let Some(b) = self.bufs.get_mut(idx) else { return };
        if b.state != BufState::Active {
            return;
        }
        if ok {
            b.state = BufState::Done;
            b.used = used as u32;
            b.seq = *self.seq;
            b.ts_ns = self.now_ns;
            *self.seq = self.seq.wrapping_add(1);
            self.done.push_back(idx);
        } else {
            // (a bad frame: the buffer is filled again with the next one; the sequence
            // number still counts the lost frame, as Linux's)
            b.state = BufState::Queued;
            b.used = 0;
            *self.seq = self.seq.wrapping_add(1);
            self.queued.push_front(idx);
        }
    }
}
// w30-u end
