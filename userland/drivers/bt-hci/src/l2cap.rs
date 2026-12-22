// w24-t begin (the whole file)
//! L2CAP (Bluetooth Core volume 3 part A): basic-mode frames and the BR/EDR signalling
//! commands the host stack uses. Written for Hydra from the specification; every length is
//! checked.

use alloc::vec::Vec;

/// Fixed channels.
pub const CID_SIGNALING: u16 = 0x0001;
pub const CID_ATT: u16 = 0x0004;
pub const CID_LE_SIGNALING: u16 = 0x0005;
pub const CID_SMP: u16 = 0x0006;
/// The first dynamically allocated channel id.
pub const CID_DYN_START: u16 = 0x0040;

/// Signalling command codes.
pub const CMD_REJECT: u8 = 0x01;
pub const CONN_REQ: u8 = 0x02;
pub const CONN_RSP: u8 = 0x03;
pub const CONF_REQ: u8 = 0x04;
pub const CONF_RSP: u8 = 0x05;
pub const DISCONN_REQ: u8 = 0x06;
pub const DISCONN_RSP: u8 = 0x07;
pub const ECHO_REQ: u8 = 0x08;
pub const ECHO_RSP: u8 = 0x09;
pub const INFO_REQ: u8 = 0x0A;
pub const INFO_RSP: u8 = 0x0B;

/// Connection response results.
pub const CR_SUCCESS: u16 = 0;
pub const CR_PENDING: u16 = 1;
pub const CR_BAD_PSM: u16 = 2;
pub const CR_SEC_BLOCK: u16 = 3;
pub const CR_NO_MEM: u16 = 4;
/// The source CID is already in use (a repeated Connection Request).
pub const CR_SCID_IN_USE: u16 = 7;

/// Configuration option: MTU.
pub const OPT_MTU: u8 = 0x01;
/// The default MTU (and the least a BR/EDR channel must take).
pub const DEFAULT_MTU: u16 = 672;

/// A basic-mode frame: length, channel id, payload.
pub fn frame(cid: u16, payload: &[u8]) -> Vec<u8> {
    let mut v = Vec::with_capacity(4 + payload.len());
    v.extend_from_slice(&(payload.len() as u16).to_le_bytes());
    v.extend_from_slice(&cid.to_le_bytes());
    v.extend_from_slice(payload);
    v
}

/// A whole frame's `(cid, payload)`.
pub fn parse_frame(f: &[u8]) -> Option<(u16, &[u8])> {
    if f.len() < 4 {
        return None;
    }
    let len = u16::from_le_bytes([f[0], f[1]]) as usize;
    if f.len() != 4 + len {
        return None;
    }
    Some((u16::from_le_bytes([f[2], f[3]]), &f[4..]))
}

/// One signalling command (a frame on [`CID_SIGNALING`] may hold several).
pub fn sig(code: u8, ident: u8, data: &[u8]) -> Vec<u8> {
    let mut v = Vec::with_capacity(4 + data.len());
    v.push(code);
    v.push(ident);
    v.extend_from_slice(&(data.len() as u16).to_le_bytes());
    v.extend_from_slice(data);
    v
}

/// The commands in signalling payload `p`: `(code, ident, data)` each; stops at the first
/// that does not fit.
pub fn parse_sigs(p: &[u8]) -> Vec<(u8, u8, &[u8])> {
    let mut v = Vec::new();
    let mut at = 0;
    while at + 4 <= p.len() {
        let len = u16::from_le_bytes([p[at + 2], p[at + 3]]) as usize;
        if at + 4 + len > p.len() {
            break;
        }
        v.push((p[at], p[at + 1], &p[at + 4..at + 4 + len]));
        at += 4 + len;
    }
    v
}

/// Little-endian u16 at `at` of `d` (0 past the end).
pub fn u16_at(d: &[u8], at: usize) -> u16 {
    if at + 2 <= d.len() {
        u16::from_le_bytes([d[at], d[at + 1]])
    } else {
        0
    }
}

/// A Connection Request's data.
pub fn conn_req(psm: u16, scid: u16) -> Vec<u8> {
    let mut v = Vec::with_capacity(4);
    v.extend_from_slice(&psm.to_le_bytes());
    v.extend_from_slice(&scid.to_le_bytes());
    v
}

/// A Connection Response's data.
pub fn conn_rsp(dcid: u16, scid: u16, result: u16, status: u16) -> Vec<u8> {
    let mut v = Vec::with_capacity(8);
    for x in [dcid, scid, result, status] {
        v.extend_from_slice(&x.to_le_bytes());
    }
    v
}

/// A Configuration Request's data with an MTU option (`mtu` 0: no option).
pub fn conf_req(dcid: u16, mtu: u16) -> Vec<u8> {
    let mut v = Vec::with_capacity(8);
    v.extend_from_slice(&dcid.to_le_bytes());
    v.extend_from_slice(&0u16.to_le_bytes());
    if mtu != 0 {
        v.push(OPT_MTU);
        v.push(2);
        v.extend_from_slice(&mtu.to_le_bytes());
    }
    v
}

/// A Configuration Response's data (no options).
pub fn conf_rsp(scid: u16, result: u16) -> Vec<u8> {
    let mut v = Vec::with_capacity(6);
    v.extend_from_slice(&scid.to_le_bytes());
    v.extend_from_slice(&0u16.to_le_bytes());
    v.extend_from_slice(&result.to_le_bytes());
    v
}

/// The MTU option of a Configuration Request's options (`None`: not given).
pub fn conf_mtu(opts: &[u8]) -> Option<u16> {
    let mut at = 0;
    while at + 2 <= opts.len() {
        let (ty, len) = (opts[at] & 0x7F, opts[at + 1] as usize);
        if at + 2 + len > opts.len() {
            break;
        }
        if ty == OPT_MTU && len == 2 {
            return Some(u16_at(opts, at + 2));
        }
        at += 2 + len;
    }
    None
}

/// Joins the ACL fragments of one connection into L2CAP frames.
#[derive(Default, Debug)]
pub struct Rx {
    buf: Vec<u8>,
}

impl Rx {
    /// An ACL payload with packet boundary flag `pb` (2 or 0: a start, 1: a continuation) ->
    /// the frame it completes.
    pub fn push(&mut self, pb: u8, data: &[u8]) -> Option<Vec<u8>> {
        if pb != 1 {
            self.buf.clear();
        } else if self.buf.is_empty() {
            return None; // a continuation without a start
        }
        self.buf.extend_from_slice(data);
        if self.buf.len() < 4 {
            return None;
        }
        let want = 4 + u16::from_le_bytes([self.buf[0], self.buf[1]]) as usize;
        if self.buf.len() > want {
            self.buf.clear();
            return None;
        }
        (self.buf.len() == want).then(|| core::mem::take(&mut self.buf))
    }
}

/// Splits frame `f` into ACL payloads of at most `mtu` bytes: `(packet boundary, bytes)`.
pub fn fragment(f: &[u8], mtu: usize) -> Vec<(u8, &[u8])> {
    let mtu = mtu.max(16);
    f.chunks(mtu).enumerate().map(|(i, c)| (if i == 0 { 2 } else { 1 }, c)).collect()
}
// w24-t end
