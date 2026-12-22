// w25-t begin (the whole file)
//! SDP (Bluetooth Core volume 3 part B) for the fake devices' SDP servers (`fake.rs`): data
//! elements, service records, the three request PDUs (ServiceSearch, ServiceAttribute,
//! ServiceSearchAttribute) with continuation states. Big-endian, as SDP is. Written for
//! Hydra from the specification; every length is checked.

use alloc::vec::Vec;

/// The Bluetooth base UUID's last 12 bytes (`0000xxxx-0000-1000-8000-00805F9B34FB`).
const BASE_TAIL: [u8; 12] = [0x00, 0x00, 0x10, 0x00, 0x80, 0x00, 0x00, 0x80, 0x5F, 0x9B, 0x34, 0xFB];

/// A data element.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum El {
    U8(u8),
    U16(u16),
    U32(u32),
    Uuid16(u16),
    Uuid128([u8; 16]),
    Str(Vec<u8>),
    Bool(bool),
    Seq(Vec<El>),
}

impl El {
    pub fn text(s: &[u8]) -> El {
        El::Str(s.to_vec())
    }

    /// Appends the element's encoding.
    pub fn encode(&self, v: &mut Vec<u8>) {
        match self {
            El::U8(x) => v.extend_from_slice(&[0x08, *x]),
            El::U16(x) => {
                v.push(0x09);
                v.extend_from_slice(&x.to_be_bytes());
            }
            El::U32(x) => {
                v.push(0x0A);
                v.extend_from_slice(&x.to_be_bytes());
            }
            El::Uuid16(x) => {
                v.push(0x19);
                v.extend_from_slice(&x.to_be_bytes());
            }
            El::Uuid128(x) => {
                v.push(0x1C);
                v.extend_from_slice(x);
            }
            El::Bool(b) => v.extend_from_slice(&[0x28, *b as u8]),
            El::Str(s) => {
                head(v, 4, s.len());
                v.extend_from_slice(s);
            }
            El::Seq(items) => {
                let mut inner = Vec::new();
                for i in items {
                    i.encode(&mut inner);
                }
                head(v, 6, inner.len());
                v.extend_from_slice(&inner);
            }
        }
    }

    pub fn bytes(&self) -> Vec<u8> {
        let mut v = Vec::new();
        self.encode(&mut v);
        v
    }

    /// Every UUID in the element (as 128-bit values).
    fn uuids(&self, out: &mut Vec<[u8; 16]>) {
        match self {
            El::Uuid16(x) => out.push(uuid128(*x as u32)),
            El::Uuid128(x) => out.push(*x),
            El::Seq(items) => items.iter().for_each(|i| i.uuids(out)),
            _ => {}
        }
    }
}

/// A variable-size element's header: type `ty` with a 1- or 2-byte length.
fn head(v: &mut Vec<u8>, ty: u8, len: usize) {
    if len < 256 {
        v.push(ty << 3 | 5);
        v.push(len as u8);
    } else {
        v.push(ty << 3 | 6);
        v.extend_from_slice(&(len as u16).to_be_bytes());
    }
}

/// A 16- or 32-bit UUID as its 128-bit value.
pub fn uuid128(short: u32) -> [u8; 16] {
    let mut u = [0u8; 16];
    u[..4].copy_from_slice(&short.to_be_bytes());
    u[4..].copy_from_slice(&BASE_TAIL);
    u
}

/// One element at the start of `d`: `(type, value bytes, whole length)`.
pub fn parse_el(d: &[u8]) -> Option<(u8, &[u8], usize)> {
    let b = *d.first()?;
    let (ty, size) = (b >> 3, b & 7);
    let (hl, len) = match size {
        0..=4 if ty == 0 => (1, 0),
        0..=4 => (1, 1usize << size),
        5 => (2, *d.get(1)? as usize),
        6 => (3, u16::from_be_bytes([*d.get(1)?, *d.get(2)?]) as usize),
        _ => (5, u32::from_be_bytes([*d.get(1)?, *d.get(2)?, *d.get(3)?, *d.get(4)?]) as usize),
    };
    if d.len() < hl + len {
        return None;
    }
    Some((ty, &d[hl..hl + len], hl + len))
}

/// The members of a sequence's value bytes.
pub fn members(mut d: &[u8]) -> Option<Vec<(u8, &[u8])>> {
    let mut v = Vec::new();
    while !d.is_empty() {
        let (ty, val, n) = parse_el(d)?;
        v.push((ty, val));
        d = &d[n..];
        if v.len() > 256 {
            return None;
        }
    }
    Some(v)
}

/// A UUID element's value as 128 bits.
fn uuid_of(val: &[u8]) -> Option<[u8; 16]> {
    match val.len() {
        2 => Some(uuid128(u16::from_be_bytes([val[0], val[1]]) as u32)),
        4 => Some(uuid128(u32::from_be_bytes([val[0], val[1], val[2], val[3]]))),
        16 => Some(val.try_into().ok()?),
        _ => None,
    }
}

/// A service record: its handle and its attributes in ascending order.
#[derive(Clone, Debug)]
pub struct Record {
    pub handle: u32,
    pub attrs: Vec<(u16, El)>,
}

impl Record {
    pub fn new(handle: u32, mut attrs: Vec<(u16, El)>) -> Record {
        attrs.insert(0, (0x0000, El::U32(handle)));
        attrs.sort_by_key(|a| a.0);
        Record { handle, attrs }
    }

    fn uuids(&self) -> Vec<[u8; 16]> {
        let mut v = Vec::new();
        for (_, e) in &self.attrs {
            e.uuids(&mut v);
        }
        v
    }

    /// Whether every UUID of `pattern` is in the record.
    pub fn matches(&self, pattern: &[[u8; 16]]) -> bool {
        let have = self.uuids();
        !pattern.is_empty() && pattern.iter().all(|u| have.contains(u))
    }

    /// The attribute list (a sequence of id, value) of the ids in `ranges`.
    pub fn attr_list(&self, ranges: &[(u16, u16)]) -> Vec<u8> {
        let mut inner = Vec::new();
        for (id, e) in &self.attrs {
            if ranges.iter().any(|&(lo, hi)| (lo..=hi).contains(id)) {
                El::U16(*id).encode(&mut inner);
                e.encode(&mut inner);
            }
        }
        let mut v = Vec::new();
        head(&mut v, 6, inner.len());
        v.extend_from_slice(&inner);
        v
    }
}

/// A protocol descriptor list: L2CAP on `psm`, then `upper` (protocol UUID, its parameter).
pub fn protocols(psm: u16, upper: &[(u16, Option<El>)]) -> El {
    let mut l = alloc::vec![El::Seq(alloc::vec![El::Uuid16(0x0100), El::U16(psm)])];
    for (u, p) in upper {
        let mut s = alloc::vec![El::Uuid16(*u)];
        if let Some(p) = p {
            s.push(p.clone());
        }
        l.push(El::Seq(s));
    }
    El::Seq(l)
}

/// The parsed parts of a request: the UUID pattern, the attribute ranges, the handle (for a
/// ServiceAttributeRequest), the largest reply, the continuation offset.
#[derive(Debug, Default)]
pub struct Req {
    pub pattern: Vec<[u8; 16]>,
    pub ranges: Vec<(u16, u16)>,
    pub handle: u32,
    pub max: u16,
    pub cont: usize,
}

fn parse_ranges(val: &[u8]) -> Option<Vec<(u16, u16)>> {
    let mut v = Vec::new();
    for (ty, x) in members(val)? {
        if ty != 1 {
            return None;
        }
        match x.len() {
            2 => {
                let a = u16::from_be_bytes([x[0], x[1]]);
                v.push((a, a));
            }
            4 => v.push((u16::from_be_bytes([x[0], x[1]]), u16::from_be_bytes([x[2], x[3]]))),
            _ => return None,
        }
    }
    Some(v)
}

/// A continuation state of ours: 2 bytes, the offset into the whole reply.
fn parse_cont(d: &[u8]) -> Option<usize> {
    match d.first()? {
        0 => Some(0),
        2 if d.len() >= 3 => Some(u16::from_be_bytes([d[1], d[2]]) as usize),
        _ => None,
    }
}

/// Parses request PDU `pdu`'s parameters.
pub fn parse_req(pdu: u8, p: &[u8]) -> Option<Req> {
    let mut r = Req::default();
    let mut at;
    if pdu == 0x02 || pdu == 0x06 {
        let (ty, val, n) = parse_el(p)?;
        if ty != 6 {
            return None;
        }
        for (t, u) in members(val)? {
            if t != 3 {
                return None;
            }
            r.pattern.push(uuid_of(u)?);
        }
        if r.pattern.is_empty() || r.pattern.len() > 12 {
            return None;
        }
        at = n;
    } else {
        r.handle = u32::from_be_bytes(p.get(..4)?.try_into().ok()?);
        at = 4;
    }
    r.max = u16::from_be_bytes([*p.get(at)?, *p.get(at + 1)?]);
    at += 2;
    if pdu != 0x02 {
        let (ty, val, n) = parse_el(&p[at..])?;
        if ty != 6 {
            return None;
        }
        r.ranges = parse_ranges(val)?;
        at += n;
    }
    r.cont = parse_cont(&p[at..])?;
    Some(r)
}

fn pdu(code: u8, tid: [u8; 2], params: &[u8]) -> Vec<u8> {
    let mut v = alloc::vec![code, tid[0], tid[1]];
    v.extend_from_slice(&(params.len() as u16).to_be_bytes());
    v.extend_from_slice(params);
    v
}

fn error(tid: [u8; 2], code: u16) -> Vec<u8> {
    pdu(0x01, tid, &code.to_be_bytes())
}

/// The answer of an SDP server holding `records` to request `req`, each reply at most `mtu`
/// bytes (the requester's L2CAP MTU).
pub fn answer(records: &[Record], req: &[u8], mtu: usize) -> Option<Vec<u8>> {
    if req.len() < 5 {
        return None;
    }
    let (code, tid) = (req[0], [req[1], req[2]]);
    let len = u16::from_be_bytes([req[3], req[4]]) as usize;
    if req.len() != 5 + len {
        return Some(error(tid, 0x0004)); // invalid PDU size
    }
    let Some(r) = parse_req(code, &req[5..]).filter(|_| matches!(code, 0x02 | 0x04 | 0x06)) else {
        return Some(error(tid, 0x0003)); // invalid request syntax
    };
    match code {
        0x02 => {
            let hs: Vec<u32> = records.iter().filter(|x| x.matches(&r.pattern)).map(|x| x.handle).take(r.max as usize).collect();
            let mut p = Vec::new();
            p.extend_from_slice(&(hs.len() as u16).to_be_bytes());
            p.extend_from_slice(&(hs.len() as u16).to_be_bytes());
            for h in hs {
                p.extend_from_slice(&h.to_be_bytes());
            }
            p.push(0);
            Some(pdu(0x03, tid, &p))
        }
        _ => {
            let whole = if code == 0x04 {
                match records.iter().find(|x| x.handle == r.handle) {
                    Some(x) => x.attr_list(&r.ranges),
                    None => return Some(error(tid, 0x0002)), // invalid record handle
                }
            } else {
                let mut inner = Vec::new();
                for x in records.iter().filter(|x| x.matches(&r.pattern)) {
                    inner.extend_from_slice(&x.attr_list(&r.ranges));
                }
                let mut v = Vec::new();
                head(&mut v, 6, inner.len());
                v.extend_from_slice(&inner);
                v
            };
            if r.cont > whole.len() {
                return Some(error(tid, 0x0005)); // invalid continuation state
            }
            // (header 5, byte count 2, continuation 3)
            let room = (r.max as usize).min(mtu.saturating_sub(10)).max(1);
            let end = (r.cont + room).min(whole.len());
            let part = &whole[r.cont..end];
            let mut p = Vec::new();
            p.extend_from_slice(&(part.len() as u16).to_be_bytes());
            p.extend_from_slice(part);
            if end < whole.len() {
                p.push(2);
                p.extend_from_slice(&(end as u16).to_be_bytes());
            } else {
                p.push(0);
            }
            Some(pdu(if code == 0x04 { 0x05 } else { 0x07 }, tid, &p))
        }
    }
}
// w25-t end
