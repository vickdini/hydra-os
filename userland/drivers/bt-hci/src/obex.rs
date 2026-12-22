// w25-t begin (the whole file)
//! OBEX (IrDA OBEX 1.5 / Bluetooth GOEP) for the fake phone of the test mode: an Object
//! Push server (what `obexd`'s "send file" reaches) and an Object Push client (the phone
//! sending a file to the host's `obexd`). Packets: opcode, 16-bit big-endian length,
//! headers (ID high bits: 00 Unicode text, 01 bytes, 10 one byte, 11 four bytes). Written
//! for Hydra from the specification.

use alloc::string::String;
use alloc::vec::Vec;

pub const CONNECT: u8 = 0x80;
pub const DISCONNECT: u8 = 0x81;
pub const PUT: u8 = 0x02;
pub const PUT_FINAL: u8 = 0x82;
pub const ABORT: u8 = 0xFF;

pub const CONTINUE: u8 = 0x90;
pub const SUCCESS: u8 = 0xA0;
pub const BAD_REQUEST: u8 = 0xC0;
pub const FORBIDDEN: u8 = 0xC3;
pub const NOT_IMPLEMENTED: u8 = 0xD1;

pub const H_NAME: u8 = 0x01;
pub const H_TYPE: u8 = 0x42;
pub const H_LENGTH: u8 = 0xC3;
pub const H_BODY: u8 = 0x48;
pub const H_END_OF_BODY: u8 = 0x49;
pub const H_CONNECTION_ID: u8 = 0xCB;

/// The largest packet the fake takes (and asks for).
pub const MAX_PACKET: u16 = 0x2000;

/// A packet: opcode and its rest (`pre`: the CONNECT response's or request's version,
/// flags and maximum length).
pub fn packet(op: u8, pre: &[u8], headers: &[u8]) -> Vec<u8> {
    let n = 3 + pre.len() + headers.len();
    let mut v = Vec::with_capacity(n);
    v.push(op);
    v.extend_from_slice(&(n as u16).to_be_bytes());
    v.extend_from_slice(pre);
    v.extend_from_slice(headers);
    v
}

/// One header.
pub fn header(id: u8, val: &[u8]) -> Vec<u8> {
    let mut v = alloc::vec![id];
    match id >> 6 {
        0 | 1 => {
            v.extend_from_slice(&((val.len() + 3) as u16).to_be_bytes());
            v.extend_from_slice(val);
        }
        2 => v.push(val.first().copied().unwrap_or(0)),
        _ => {
            let mut b = [0u8; 4];
            let n = val.len().min(4);
            b[4 - n..].copy_from_slice(&val[..n]);
            v.extend_from_slice(&b);
        }
    }
    v
}

/// A Name header's value: UTF-16BE with its terminating zero.
pub fn name(s: &str) -> Vec<u8> {
    let mut v = Vec::new();
    for u in s.encode_utf16() {
        v.extend_from_slice(&u.to_be_bytes());
    }
    v.extend_from_slice(&[0, 0]);
    v
}

/// A Name header's text.
pub fn name_text(v: &[u8]) -> String {
    let u: Vec<u16> = v.chunks_exact(2).map(|c| u16::from_be_bytes([c[0], c[1]])).take_while(|&c| c != 0).collect();
    String::from_utf16_lossy(&u)
}

/// The headers of `d` (after the opcode, length and any `pre` bytes): `(id, value)`;
/// `None` if one runs past the end.
pub fn headers(mut d: &[u8]) -> Option<Vec<(u8, &[u8])>> {
    let mut v = Vec::new();
    while !d.is_empty() {
        let id = d[0];
        let (val, n) = match id >> 6 {
            0 | 1 => {
                if d.len() < 3 {
                    return None;
                }
                let n = u16::from_be_bytes([d[1], d[2]]) as usize;
                if n < 3 || n > d.len() {
                    return None;
                }
                (&d[3..n], n)
            }
            2 => (d.get(1..2)?, 2),
            _ => (d.get(1..5)?, 5),
        };
        v.push((id, val));
        d = &d[n..];
        if v.len() > 64 {
            return None;
        }
    }
    Some(v)
}

/// A whole packet at the start of `buf`: its length, once all of it came.
pub fn complete(buf: &[u8]) -> Option<usize> {
    if buf.len() < 3 {
        return None;
    }
    let n = u16::from_be_bytes([buf[1], buf[2]]) as usize;
    (n >= 3 && buf.len() >= n).then_some(n)
}

/// CRC-32 (IEEE) of a received file, for the log.
pub fn crc32(d: &[u8]) -> u32 {
    let mut c = 0xFFFF_FFFFu32;
    for &b in d {
        c ^= b as u32;
        for _ in 0..8 {
            c = if c & 1 != 0 { c >> 1 ^ 0xEDB8_8320 } else { c >> 1 };
        }
    }
    !c
}

/// The fake phone's test file of `n` bytes.
pub fn test_file(n: usize) -> Vec<u8> {
    let line = b"Hydra fake phone test file: the quick brown fox jumps over the lazy dog.\n";
    line.iter().copied().cycle().take(n).collect()
}

/// An Object Push server: takes PUTs, keeps the last object.
#[derive(Default, Debug)]
pub struct PushServer {
    buf: Vec<u8>,
    pub connected: bool,
    pub name: String,
    pub declared: Option<u32>,
    pub body: Vec<u8>,
    /// Objects received whole.
    pub received: u32,
    /// The last one's name, length and CRC-32 (for the log).
    pub last: Option<(String, usize, u32)>,
}

impl PushServer {
    /// Bytes from the client: the responses.
    pub fn input(&mut self, d: &[u8]) -> Vec<Vec<u8>> {
        self.buf.extend_from_slice(d);
        let mut out = Vec::new();
        if self.buf.len() > MAX_PACKET as usize * 2 {
            self.buf.clear();
            out.push(packet(BAD_REQUEST, &[], &[]));
            return out;
        }
        while let Some(n) = complete(&self.buf) {
            let p: Vec<u8> = self.buf.drain(..n).collect();
            out.push(self.request(&p));
        }
        out
    }

    fn request(&mut self, p: &[u8]) -> Vec<u8> {
        match p[0] {
            CONNECT => {
                if p.len() < 7 {
                    return packet(BAD_REQUEST, &[], &[]);
                }
                self.connected = true;
                let m = MAX_PACKET.to_be_bytes();
                packet(SUCCESS, &[0x10, 0x00, m[0], m[1]], &[])
            }
            DISCONNECT => {
                self.connected = false;
                packet(SUCCESS, &[], &[])
            }
            ABORT => {
                self.reset();
                packet(SUCCESS, &[], &[])
            }
            PUT | PUT_FINAL => {
                let Some(hs) = headers(&p[3..]) else { return packet(BAD_REQUEST, &[], &[]) };
                for (id, v) in hs {
                    match id {
                        H_NAME => self.name = name_text(v),
                        H_LENGTH if v.len() == 4 => self.declared = Some(u32::from_be_bytes([v[0], v[1], v[2], v[3]])),
                        H_BODY | H_END_OF_BODY => {
                            if self.body.len() + v.len() > 1 << 20 {
                                self.reset();
                                return packet(FORBIDDEN, &[], &[]);
                            }
                            self.body.extend_from_slice(v);
                        }
                        _ => {}
                    }
                }
                if p[0] == PUT {
                    return packet(CONTINUE, &[], &[]);
                }
                self.received += 1;
                self.last = Some((core::mem::take(&mut self.name), self.body.len(), crc32(&self.body)));
                self.reset();
                packet(SUCCESS, &[], &[])
            }
            _ => packet(NOT_IMPLEMENTED, &[], &[]),
        }
    }

    fn reset(&mut self) {
        self.name.clear();
        self.declared = None;
        self.body.clear();
    }
}

/// Where an Object Push client is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PushState {
    Connect,
    Put,
    Disconnect,
    Done,
    Failed(u8),
}

/// An Object Push client: CONNECT, the PUTs of one object, DISCONNECT.
#[derive(Debug)]
pub struct PushClient {
    buf: Vec<u8>,
    pub state: PushState,
    name: String,
    data: Vec<u8>,
    sent: usize,
    peer_max: usize,
}

impl PushClient {
    pub fn new(name: &str, data: Vec<u8>) -> PushClient {
        PushClient { buf: Vec::new(), state: PushState::Connect, name: String::from(name), data, sent: 0, peer_max: 255 }
    }

    /// The CONNECT request.
    pub fn start(&mut self) -> Vec<u8> {
        let m = MAX_PACKET.to_be_bytes();
        packet(CONNECT, &[0x10, 0x00, m[0], m[1]], &[])
    }

    /// Bytes from the server: the next requests.
    pub fn input(&mut self, d: &[u8]) -> Vec<Vec<u8>> {
        self.buf.extend_from_slice(d);
        let mut out = Vec::new();
        while let Some(n) = complete(&self.buf) {
            let p: Vec<u8> = self.buf.drain(..n).collect();
            if let Some(r) = self.response(&p) {
                out.push(r);
            }
        }
        out
    }

    fn response(&mut self, p: &[u8]) -> Option<Vec<u8>> {
        let code = p[0];
        match self.state {
            PushState::Connect if code == SUCCESS && p.len() >= 7 => {
                self.peer_max = (u16::from_be_bytes([p[5], p[6]]) as usize).clamp(255, MAX_PACKET as usize);
                self.state = PushState::Put;
                Some(self.next_put())
            }
            PushState::Put if code == CONTINUE => Some(self.next_put()),
            PushState::Put if code == SUCCESS && self.sent >= self.data.len() => {
                self.state = PushState::Disconnect;
                Some(packet(DISCONNECT, &[], &[]))
            }
            PushState::Disconnect => {
                self.state = PushState::Done;
                None
            }
            PushState::Done | PushState::Failed(_) => None,
            _ => {
                self.state = PushState::Failed(code);
                None
            }
        }
    }

    fn next_put(&mut self) -> Vec<u8> {
        let mut h = Vec::new();
        if self.sent == 0 {
            h.extend(header(H_NAME, &name(&self.name)));
            h.extend(header(H_TYPE, b"text/plain\0"));
            h.extend(header(H_LENGTH, &(self.data.len() as u32).to_be_bytes()));
        }
        let room = self.peer_max.saturating_sub(3 + h.len() + 3).max(1);
        let n = room.min(self.data.len() - self.sent);
        let last = self.sent + n >= self.data.len();
        h.extend(header(if last { H_END_OF_BODY } else { H_BODY }, &self.data[self.sent..self.sent + n]));
        self.sent += n;
        packet(if last { PUT_FINAL } else { PUT }, &[], &h)
    }
}
// w25-t end
