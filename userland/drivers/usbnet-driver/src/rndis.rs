// wave16 GN begin (the whole file)
//! RNDIS messages (Microsoft's Remote NDIS, as Android phones' USB tethering and QEMU's
//! `usb-net` speak it): the control messages sent with `SEND_ENCAPSULATED_COMMAND` and
//! answered through `GET_ENCAPSULATED_RESPONSE`, and the data packets on the bulk
//! endpoints. Little-endian 32-bit fields throughout. Pure; every length a device sends is
//! checked before use (`tests/host-w16-n`).

use alloc::vec::Vec;

pub const MSG_PACKET: u32 = 1;
pub const MSG_INIT: u32 = 2;
pub const MSG_QUERY: u32 = 4;
pub const MSG_SET: u32 = 5;
pub const MSG_RESET: u32 = 6;
pub const MSG_INDICATE: u32 = 7;
pub const MSG_KEEPALIVE: u32 = 8;
/// A completion's type: the request's with this bit.
pub const CMPLT: u32 = 0x8000_0000;

pub const OID_GEN_MEDIA_CONNECT_STATUS: u32 = 0x0001_0114;
pub const OID_GEN_CURRENT_PACKET_FILTER: u32 = 0x0001_010E;
pub const OID_802_3_PERMANENT_ADDRESS: u32 = 0x0101_0101;

/// Packet filter: directed, all multicast, broadcast.
pub const FILTER_DEFAULT: u32 = 0x1 | 0x4 | 0x8;

/// `RNDIS_STATUS_MEDIA_CONNECT` / `_DISCONNECT` (an indication's status).
pub const STATUS_MEDIA_CONNECT: u32 = 0x4001_000B;
pub const STATUS_MEDIA_DISCONNECT: u32 = 0x4001_000C;

/// Bytes of a data packet's header.
pub const PACKET_HEADER: usize = 44;

fn put(v: &mut Vec<u8>, x: u32) {
    v.extend_from_slice(&x.to_le_bytes());
}

fn get(d: &[u8], at: usize) -> Option<u32> {
    d.get(at..at + 4).map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
}

/// `REMOTE_NDIS_INITIALIZE_MSG`: version 1.0, the largest transfer we take.
pub fn init(id: u32, max_transfer: u32) -> Vec<u8> {
    let mut v = Vec::new();
    for x in [MSG_INIT, 24, id, 1, 0, max_transfer] {
        put(&mut v, x);
    }
    v
}

/// `REMOTE_NDIS_QUERY_MSG` of `oid` with an input buffer of `in_len` zero bytes (as Linux
/// sends: 48 for the MAC address, 4 for a counter; devices, QEMU's among them, refuse a query
/// whose buffer offset points at or past its end).
pub fn query(id: u32, oid: u32, in_len: u32) -> Vec<u8> {
    let mut v = Vec::new();
    for x in [MSG_QUERY, 28 + in_len, id, oid, in_len, 20, 0] {
        put(&mut v, x);
    }
    v.resize(28 + in_len as usize, 0);
    v
}

/// `REMOTE_NDIS_SET_MSG` of `oid` to a 32-bit `value`.
pub fn set_u32(id: u32, oid: u32, value: u32) -> Vec<u8> {
    let mut v = Vec::new();
    for x in [MSG_SET, 32, id, oid, 4, 20, 0, value] {
        put(&mut v, x);
    }
    v
}

/// `REMOTE_NDIS_KEEPALIVE_CMPLT` answering keepalive `id`.
pub fn keepalive_cmplt(id: u32) -> Vec<u8> {
    let mut v = Vec::new();
    for x in [MSG_KEEPALIVE | CMPLT, 16, id, 0] {
        put(&mut v, x);
    }
    v
}

/// A control message from the device.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Reply {
    /// `INITIALIZE_CMPLT`: request ID, status, largest transfer it takes, packets per
    /// transfer, alignment (a power of two exponent).
    Init { id: u32, status: u32, max_transfer: u32, max_packets: u32, align: u32 },
    /// `QUERY_CMPLT`: request ID, status, the information buffer.
    Query { id: u32, status: u32, info: Vec<u8> },
    /// `SET_CMPLT`, `RESET_CMPLT`, `KEEPALIVE_CMPLT`: request ID (0 for a reset) and status.
    Done { id: u32, status: u32 },
    /// The device's keepalive (answer with [`keepalive_cmplt`]).
    Keepalive { id: u32 },
    /// `INDICATE_STATUS_MSG`: media connect or disconnect, and others.
    Indicate { status: u32 },
    /// Anything else (ignored).
    Other(u32),
}

/// Parses one control message (`None`: shorter than it says, or than its fields).
pub fn parse_reply(d: &[u8]) -> Option<Reply> {
    let ty = get(d, 0)?;
    let len = get(d, 4)? as usize;
    if len < 8 || len > d.len() {
        return None;
    }
    let d = &d[..len];
    Some(match ty {
        x if x == MSG_INIT | CMPLT => Reply::Init { id: get(d, 8)?, status: get(d, 12)?, max_packets: get(d, 32)?, max_transfer: get(d, 36)?, align: get(d, 40)? },
        x if x == MSG_QUERY | CMPLT => {
            let (n, off) = (get(d, 16)? as usize, get(d, 20)? as usize);
            // The buffer's offset counts from the request ID (byte 8)
            let start = 8usize.checked_add(off)?;
            let info = if n == 0 { Vec::new() } else { d.get(start..start.checked_add(n)?)?.to_vec() };
            Reply::Query { id: get(d, 8)?, status: get(d, 12)?, info }
        }
        x if x == MSG_SET | CMPLT || x == MSG_KEEPALIVE | CMPLT => Reply::Done { id: get(d, 8)?, status: get(d, 12)? },
        x if x == MSG_RESET | CMPLT => Reply::Done { id: 0, status: get(d, 8)? },
        MSG_KEEPALIVE => Reply::Keepalive { id: get(d, 8)? },
        MSG_INDICATE => Reply::Indicate { status: get(d, 8)? },
        other => Reply::Other(other),
    })
}

/// Appends the data packet carrying Ethernet `frame` to `out`.
pub fn wrap(frame: &[u8], out: &mut Vec<u8>) {
    let total = (PACKET_HEADER + frame.len()) as u32;
    for x in [MSG_PACKET, total, 36, frame.len() as u32, 0, 0, 0, 0, 0, 0, 0] {
        put(out, x);
    }
    out.extend_from_slice(frame);
}

/// The Ethernet frames in one bulk IN transfer (one or several data packets): `(offset,
/// length)` of each in `d`. Stops at the first malformed packet (its length past the
/// transfer, its data outside its own message).
pub fn unwrap(d: &[u8]) -> Vec<(usize, usize)> {
    let mut v = Vec::new();
    let mut at = 0usize;
    while at + PACKET_HEADER <= d.len() {
        let (Some(ty), Some(len), Some(off), Some(n)) = (get(d, at), get(d, at + 4), get(d, at + 8), get(d, at + 12)) else { break };
        let (len, off, n) = (len as usize, off as usize, n as usize);
        if ty != MSG_PACKET || len < PACKET_HEADER || at + len > d.len() {
            break;
        }
        // The data offset counts from the DataOffset field (byte 8 of the message)
        let start = at + 8 + off;
        if off < 36 || start.checked_add(n).map_or(true, |e| e > at + len) || n == 0 {
            at += len;
            continue;
        }
        v.push((start, n));
        at += len;
    }
    v
}
// wave16 GN end
