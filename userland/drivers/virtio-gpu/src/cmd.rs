//! # virtio-gpu commands: encoding, answers, EDID modes (pure)
//!
//! The control and cursor queues carry little-endian C structures (`virtio_gpu.h`, the
//! virtio 1.2 specification, section 5.7). Every command starts with a 24-byte header
//! (`type`, `flags`, `fence_id`, `ctx_id`, `ring_idx`); answers start with the same header,
//! whose type is an `OK_*` or `ERR_*` code. This module builds the commands as byte vectors,
//! reads the answers and the display information, and turns an EDID into a mode list.
//! No hardware here: tested on the host (`tests/host-w14-v`); display-server uses it too.

#![allow(dead_code)]

use alloc::vec::Vec;

// Commands (2D)
pub const CMD_GET_DISPLAY_INFO: u32 = 0x0100;
pub const CMD_RESOURCE_CREATE_2D: u32 = 0x0101;
pub const CMD_RESOURCE_UNREF: u32 = 0x0102;
pub const CMD_SET_SCANOUT: u32 = 0x0103;
pub const CMD_RESOURCE_FLUSH: u32 = 0x0104;
pub const CMD_TRANSFER_TO_HOST_2D: u32 = 0x0105;
pub const CMD_RESOURCE_ATTACH_BACKING: u32 = 0x0106;
pub const CMD_RESOURCE_DETACH_BACKING: u32 = 0x0107;
pub const CMD_GET_CAPSET_INFO: u32 = 0x0108;
pub const CMD_GET_CAPSET: u32 = 0x0109;
pub const CMD_GET_EDID: u32 = 0x010A;
// Cursor queue
pub const CMD_UPDATE_CURSOR: u32 = 0x0300;
pub const CMD_MOVE_CURSOR: u32 = 0x0301;
// Answers
pub const RESP_OK_NODATA: u32 = 0x1100;
pub const RESP_OK_DISPLAY_INFO: u32 = 0x1101;
pub const RESP_OK_CAPSET_INFO: u32 = 0x1102;
pub const RESP_OK_CAPSET: u32 = 0x1103;
pub const RESP_OK_EDID: u32 = 0x1104;
pub const RESP_ERR_UNSPEC: u32 = 0x1200;
pub const RESP_ERR_OUT_OF_MEMORY: u32 = 0x1201;
pub const RESP_ERR_INVALID_SCANOUT_ID: u32 = 0x1202;
pub const RESP_ERR_INVALID_RESOURCE_ID: u32 = 0x1203;
pub const RESP_ERR_INVALID_CONTEXT_ID: u32 = 0x1204;
pub const RESP_ERR_INVALID_PARAMETER: u32 = 0x1205;

/// `flags` bit: the command carries a fence (its answer comes when the host is done).
pub const FLAG_FENCE: u32 = 1;

/// Formats (`VIRTIO_GPU_FORMAT_*`).
pub const FORMAT_B8G8R8A8: u32 = 1;
pub const FORMAT_B8G8R8X8: u32 = 2;

/// Feature bits.
pub const F_VIRGL: u64 = 1 << 0;
pub const F_EDID: u64 = 1 << 1;
pub const F_VERSION_1: u64 = 1 << 32;
pub const F_ACCESS_PLATFORM: u64 = 1 << 33;

/// Header size.
pub const HDR: usize = 24;
/// Size of the display-information answer (16 scanouts).
pub const DISPLAY_INFO_LEN: usize = HDR + 16 * 24;
/// Size of the EDID answer.
pub const EDID_RESP_LEN: usize = HDR + 8 + 1024;

/// DRM's `XRGB8888` / `ARGB8888` (bytes B, G, R, X/A in memory).
pub const DRM_XRGB8888: u32 = 0x3432_5258;
pub const DRM_ARGB8888: u32 = 0x3432_5241;

/// The virtio format for a DRM format (`None`: not supported).
pub fn format_of_drm(fourcc: u32) -> Option<u32> {
    match fourcc {
        DRM_XRGB8888 => Some(FORMAT_B8G8R8X8),
        DRM_ARGB8888 => Some(FORMAT_B8G8R8A8),
        _ => None,
    }
}

fn put32(v: &mut Vec<u8>, x: u32) {
    v.extend_from_slice(&x.to_le_bytes());
}

fn put64(v: &mut Vec<u8>, x: u64) {
    v.extend_from_slice(&x.to_le_bytes());
}

/// A command header (`fence`: 0 for none).
pub fn hdr(ty: u32, fence: u64, ctx: u32) -> Vec<u8> {
    let mut v = Vec::with_capacity(64);
    put32(&mut v, ty);
    put32(&mut v, if fence != 0 { FLAG_FENCE } else { 0 });
    put64(&mut v, fence);
    put32(&mut v, ctx);
    put32(&mut v, 0);
    v
}

/// A rectangle (x, y, width, height).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Rect {
    pub x: u32,
    pub y: u32,
    pub w: u32,
    pub h: u32,
}

impl Rect {
    pub const fn new(x: u32, y: u32, w: u32, h: u32) -> Self {
        Self { x, y, w, h }
    }

    pub fn is_empty(&self) -> bool {
        self.w == 0 || self.h == 0
    }

    /// The part of `self` inside `other`.
    pub fn clip(&self, other: &Rect) -> Rect {
        let x0 = self.x.max(other.x);
        let y0 = self.y.max(other.y);
        let x1 = (self.x as u64 + self.w as u64).min(other.x as u64 + other.w as u64);
        let y1 = (self.y as u64 + self.h as u64).min(other.y as u64 + other.h as u64);
        if x1 <= x0 as u64 || y1 <= y0 as u64 {
            return Rect::default();
        }
        Rect { x: x0, y: y0, w: (x1 - x0 as u64) as u32, h: (y1 - y0 as u64) as u32 }
    }
}

fn put_rect(v: &mut Vec<u8>, r: &Rect) {
    put32(v, r.x);
    put32(v, r.y);
    put32(v, r.w);
    put32(v, r.h);
}

pub fn get_display_info() -> Vec<u8> {
    hdr(CMD_GET_DISPLAY_INFO, 0, 0)
}

pub fn get_edid(scanout: u32) -> Vec<u8> {
    let mut v = hdr(CMD_GET_EDID, 0, 0);
    put32(&mut v, scanout);
    put32(&mut v, 0);
    v
}

pub fn resource_create_2d(res: u32, format: u32, w: u32, h: u32) -> Vec<u8> {
    let mut v = hdr(CMD_RESOURCE_CREATE_2D, 0, 0);
    put32(&mut v, res);
    put32(&mut v, format);
    put32(&mut v, w);
    put32(&mut v, h);
    v
}

/// `RESOURCE_ATTACH_BACKING` with its memory entries (device address, length) following.
pub fn attach_backing(res: u32, entries: &[(u64, u32)]) -> Vec<u8> {
    let mut v = hdr(CMD_RESOURCE_ATTACH_BACKING, 0, 0);
    put32(&mut v, res);
    put32(&mut v, entries.len() as u32);
    for &(addr, len) in entries {
        put64(&mut v, addr);
        put32(&mut v, len);
        put32(&mut v, 0);
    }
    v
}

pub fn detach_backing(res: u32) -> Vec<u8> {
    let mut v = hdr(CMD_RESOURCE_DETACH_BACKING, 0, 0);
    put32(&mut v, res);
    put32(&mut v, 0);
    v
}

pub fn resource_unref(res: u32) -> Vec<u8> {
    let mut v = hdr(CMD_RESOURCE_UNREF, 0, 0);
    put32(&mut v, res);
    put32(&mut v, 0);
    v
}

pub fn set_scanout(scanout: u32, res: u32, r: &Rect) -> Vec<u8> {
    let mut v = hdr(CMD_SET_SCANOUT, 0, 0);
    put_rect(&mut v, r);
    put32(&mut v, scanout);
    put32(&mut v, res);
    v
}

/// `TRANSFER_TO_HOST_2D` of rectangle `r` of resource `res` (`width` pixels per line, 4
/// bytes each): the backing offset of the rectangle's first pixel.
pub fn transfer_to_host_2d(res: u32, r: &Rect, width: u32, fence: u64) -> Vec<u8> {
    let mut v = hdr(CMD_TRANSFER_TO_HOST_2D, fence, 0);
    put_rect(&mut v, r);
    put64(&mut v, (r.y as u64 * width as u64 + r.x as u64) * 4);
    put32(&mut v, res);
    put32(&mut v, 0);
    v
}

pub fn resource_flush(res: u32, r: &Rect, fence: u64) -> Vec<u8> {
    let mut v = hdr(CMD_RESOURCE_FLUSH, fence, 0);
    put_rect(&mut v, r);
    put32(&mut v, res);
    put32(&mut v, 0);
    v
}

/// `UPDATE_CURSOR` (`update`: a new image `res` with hot spot) or `MOVE_CURSOR`.
pub fn cursor(update: bool, scanout: u32, x: i32, y: i32, res: u32, hot_x: u32, hot_y: u32) -> Vec<u8> {
    let mut v = hdr(if update { CMD_UPDATE_CURSOR } else { CMD_MOVE_CURSOR }, 0, 0);
    put32(&mut v, scanout);
    put32(&mut v, x as u32);
    put32(&mut v, y as u32);
    put32(&mut v, 0);
    put32(&mut v, res);
    put32(&mut v, hot_x);
    put32(&mut v, hot_y);
    put32(&mut v, 0);
    v
}

fn rd32(b: &[u8], off: usize) -> u32 {
    if off + 4 > b.len() {
        return 0;
    }
    u32::from_le_bytes([b[off], b[off + 1], b[off + 2], b[off + 3]])
}

/// The answer's type.
pub fn resp_type(b: &[u8]) -> u32 {
    rd32(b, 0)
}

/// The errno for an answer type (0 for the `OK_*` ones).
pub fn errno_of(ty: u32) -> i64 {
    match ty {
        0x1100..=0x11FF => 0,
        RESP_ERR_OUT_OF_MEMORY => -12,
        RESP_ERR_INVALID_RESOURCE_ID => -2,
        RESP_ERR_INVALID_PARAMETER | RESP_ERR_INVALID_SCANOUT_ID => -22,
        RESP_ERR_INVALID_CONTEXT_ID => -9,
        _ => -5,
    }
}

/// The display information: per scanout (enabled, width, height); `None` for a wrong answer.
pub fn parse_display_info(b: &[u8]) -> Option<Vec<(bool, u32, u32)>> {
    if resp_type(b) != RESP_OK_DISPLAY_INFO || b.len() < DISPLAY_INFO_LEN {
        return None;
    }
    Some((0..16).map(|i| {
        let o = HDR + i * 24;
        (rd32(b, o + 16) != 0, rd32(b, o + 8), rd32(b, o + 12))
    }).collect())
}

/// The EDID of an `OK_EDID` answer.
pub fn parse_edid_resp(b: &[u8]) -> Option<Vec<u8>> {
    if resp_type(b) != RESP_OK_EDID || b.len() < HDR + 8 {
        return None;
    }
    let n = (rd32(b, HDR) as usize).min(1024).min(b.len() - HDR - 8);
    Some(b[HDR + 8..HDR + 8 + n].to_vec())
}

/// A display mode: size and refresh rate in millihertz.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Mode {
    pub w: u32,
    pub h: u32,
    pub mhz: u32,
}

/// The modes an EDID lists (detailed timings, standard timings, established timings), in
/// that order, without repeats. Bad checksums or headers give none.
pub fn edid_modes(e: &[u8]) -> Vec<Mode> {
    let mut out: Vec<Mode> = Vec::new();
    if e.len() < 128 || e[0..8] != [0, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0] {
        return out;
    }
    if e[..128].iter().fold(0u8, |a, &b| a.wrapping_add(b)) != 0 {
        return out;
    }
    let mut add = |m: Mode| {
        if m.w > 0 && m.h > 0 && !out.iter().any(|o| o.w == m.w && o.h == m.h) {
            out.push(m);
        }
    };
    // Detailed timing descriptors (bytes 54..126, 18 each; pixel clock 0: another kind)
    for d in 0..4 {
        let o = 54 + d * 18;
        let clock = u16::from_le_bytes([e[o], e[o + 1]]) as u64 * 10_000;
        if clock == 0 {
            continue;
        }
        let ha = e[o + 2] as u32 | ((e[o + 4] as u32 >> 4) << 8);
        let hb = e[o + 3] as u32 | ((e[o + 4] as u32 & 0xF) << 8);
        let va = e[o + 5] as u32 | ((e[o + 7] as u32 >> 4) << 8);
        let vb = e[o + 6] as u32 | ((e[o + 7] as u32 & 0xF) << 8);
        let total = (ha + hb) as u64 * (va + vb) as u64;
        let mhz = if total > 0 { (clock * 1000 / total) as u32 } else { 60_000 };
        add(Mode { w: ha, h: va, mhz });
    }
    // Standard timings (bytes 38..54): width (x+31)*8, aspect in the top bits
    for s in 0..8 {
        let (a, b) = (e[38 + s * 2], e[39 + s * 2]);
        if a == 1 && b == 1 || a == 0 {
            continue;
        }
        let w = (a as u32 + 31) * 8;
        let h = match b >> 6 {
            0 => w * 10 / 16,
            1 => w * 3 / 4,
            2 => w * 4 / 5,
            _ => w * 9 / 16,
        };
        add(Mode { w, h, mhz: ((b & 0x3F) as u32 + 60) * 1000 });
    }
    // Established timings (bytes 35..37): the 60 Hz-ish ones that matter
    const EST: [(usize, u8, u32, u32, u32); 6] =
        [(35, 0x20, 640, 480, 60_000), (35, 0x01, 800, 600, 60_000), (36, 0x08, 1024, 768, 60_000), (36, 0x01, 1280, 1024, 75_000), (35, 0x02, 800, 600, 56_000), (36, 0x04, 1024, 768, 70_000)];
    for &(byte, bit, w, h, mhz) in EST.iter() {
        if e[byte] & bit != 0 {
            add(Mode { w, h, mhz });
        }
    }
    out
}

/// The mode list offered: the scanout's preferred size first, then the EDID's modes, only
/// those whose 32-bit picture fits in `max_bytes` (one DMA buffer) and `max_dim` per side,
/// largest first after the preferred one.
pub fn mode_list(preferred: (u32, u32), edid: &[u8], max_bytes: u64, max_dim: u32) -> Vec<Mode> {
    let fits = |w: u32, h: u32| w > 0 && h > 0 && w <= max_dim && h <= max_dim && w as u64 * h as u64 * 4 <= max_bytes;
    let mut out = Vec::new();
    if fits(preferred.0, preferred.1) {
        out.push(Mode { w: preferred.0, h: preferred.1, mhz: 60_000 });
    }
    let mut rest: Vec<Mode> = edid_modes(edid).into_iter().filter(|m| fits(m.w, m.h) && !(m.w == preferred.0 && m.h == preferred.1)).collect();
    rest.sort_by(|a, b| (b.w as u64 * b.h as u64).cmp(&(a.w as u64 * a.h as u64)).then(b.w.cmp(&a.w)));
    out.extend(rest);
    out
}

/// Damage packed as four 16-bit fields (x0, y0, x1, y1) into a rectangle.
pub fn unpack_damage(d: u64) -> Rect {
    let (x0, y0, x1, y1) = ((d & 0xFFFF) as u32, (d >> 16 & 0xFFFF) as u32, (d >> 32 & 0xFFFF) as u32, (d >> 48 & 0xFFFF) as u32);
    if x1 <= x0 || y1 <= y0 {
        return Rect::default();
    }
    Rect::new(x0, y0, x1 - x0, y1 - y0)
}

/// The inverse of [`unpack_damage`] (each field saturated at 0xFFFF).
pub fn pack_damage(x0: u32, y0: u32, x1: u32, y1: u32) -> u64 {
    let c = |v: u32| v.min(0xFFFF) as u64;
    c(x0) | c(y0) << 16 | c(x1) << 32 | c(y1) << 48
}

// ----------------------------------------------------------------------
// 3D (virgl): contexts, 3D resources, transfers, command submission, capability sets
// ----------------------------------------------------------------------

pub const CMD_CTX_CREATE: u32 = 0x0200;
pub const CMD_CTX_DESTROY: u32 = 0x0201;
pub const CMD_CTX_ATTACH_RESOURCE: u32 = 0x0202;
pub const CMD_CTX_DETACH_RESOURCE: u32 = 0x0203;
pub const CMD_RESOURCE_CREATE_3D: u32 = 0x0204;
pub const CMD_TRANSFER_TO_HOST_3D: u32 = 0x0205;
pub const CMD_TRANSFER_FROM_HOST_3D: u32 = 0x0206;
pub const CMD_SUBMIT_3D: u32 = 0x0207;

/// Capability sets (`VIRTIO_GPU_CAPSET_VIRGL`, `..._VIRGL2`).
pub const CAPSET_VIRGL: u32 = 1;
pub const CAPSET_VIRGL2: u32 = 2;
/// `GET_CAPSET_INFO`'s answer length.
pub const CAPSET_INFO_LEN: usize = HDR + 16;

/// `CTX_CREATE` for context `ctx` (named `name`, at most 63 bytes).
pub fn ctx_create(ctx: u32, name: &[u8]) -> Vec<u8> {
    let mut v = hdr(CMD_CTX_CREATE, 0, ctx);
    let n = name.len().min(63);
    put32(&mut v, n as u32);
    put32(&mut v, 0);
    let mut dn = [0u8; 64];
    dn[..n].copy_from_slice(&name[..n]);
    v.extend_from_slice(&dn);
    v
}

pub fn ctx_destroy(ctx: u32) -> Vec<u8> {
    hdr(CMD_CTX_DESTROY, 0, ctx)
}

/// `CTX_ATTACH_RESOURCE` (`attach`) or `CTX_DETACH_RESOURCE`.
pub fn ctx_resource(attach: bool, ctx: u32, res: u32) -> Vec<u8> {
    let mut v = hdr(if attach { CMD_CTX_ATTACH_RESOURCE } else { CMD_CTX_DETACH_RESOURCE }, 0, ctx);
    put32(&mut v, res);
    put32(&mut v, 0);
    v
}

/// The fields of `RESOURCE_CREATE_3D` (and of `DRM_IOCTL_VIRTGPU_RESOURCE_CREATE`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Res3d {
    pub target: u32,
    pub format: u32,
    pub bind: u32,
    pub width: u32,
    pub height: u32,
    pub depth: u32,
    pub array_size: u32,
    pub last_level: u32,
    pub nr_samples: u32,
    pub flags: u32,
}

pub fn resource_create_3d(res: u32, r: &Res3d) -> Vec<u8> {
    let mut v = hdr(CMD_RESOURCE_CREATE_3D, 0, 0);
    for x in [res, r.target, r.format, r.bind, r.width, r.height, r.depth, r.array_size, r.last_level, r.nr_samples, r.flags, 0] {
        put32(&mut v, x);
    }
    v
}

/// A 3D box (x, y, z, w, h, d).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Box3 {
    pub x: u32,
    pub y: u32,
    pub z: u32,
    pub w: u32,
    pub h: u32,
    pub d: u32,
}

/// `TRANSFER_TO_HOST_3D` (`to_host`) or `TRANSFER_FROM_HOST_3D` of `b` at `level`, the
/// backing at `offset` with the given strides, in context `ctx`.
#[allow(clippy::too_many_arguments)]
pub fn transfer_3d(to_host: bool, ctx: u32, res: u32, b: &Box3, offset: u64, level: u32, stride: u32, layer_stride: u32, fence: u64) -> Vec<u8> {
    let mut v = hdr(if to_host { CMD_TRANSFER_TO_HOST_3D } else { CMD_TRANSFER_FROM_HOST_3D }, fence, ctx);
    for x in [b.x, b.y, b.z, b.w, b.h, b.d] {
        put32(&mut v, x);
    }
    put64(&mut v, offset);
    put32(&mut v, res);
    put32(&mut v, level);
    put32(&mut v, stride);
    put32(&mut v, layer_stride);
    v
}

/// `SUBMIT_3D`'s header for `size` bytes of commands (which follow in their own buffer).
pub fn submit_3d(ctx: u32, size: u32, fence: u64) -> Vec<u8> {
    let mut v = hdr(CMD_SUBMIT_3D, fence, ctx);
    put32(&mut v, size);
    put32(&mut v, 0);
    v
}

pub fn get_capset_info(index: u32) -> Vec<u8> {
    let mut v = hdr(CMD_GET_CAPSET_INFO, 0, 0);
    put32(&mut v, index);
    put32(&mut v, 0);
    v
}

pub fn get_capset(id: u32, version: u32) -> Vec<u8> {
    let mut v = hdr(CMD_GET_CAPSET, 0, 0);
    put32(&mut v, id);
    put32(&mut v, version);
    v
}

/// A capability set's (id, highest version, size) from `GET_CAPSET_INFO`'s answer.
pub fn parse_capset_info(b: &[u8]) -> Option<(u32, u32, u32)> {
    if resp_type(b) != RESP_OK_CAPSET_INFO || b.len() < CAPSET_INFO_LEN {
        return None;
    }
    Some((rd32(b, HDR), rd32(b, HDR + 4), rd32(b, HDR + 8)))
}
