// w25-t begin (the whole file)
//! RFCOMM frames (Bluetooth RFCOMM 1.2 on the TS 07.10 basic option): the frame format with
//! its FCS, the multiplexer control commands (PN, MSC, RPN, RLS, Test, NSC) and credit-based
//! flow control's credit byte. Used by the host stack's RFCOMM sockets (`rfhost.rs`) and the
//! fake phone (`peer.rs`). Written for Hydra from the specifications; every length is
//! checked.

use alloc::vec::Vec;

/// The L2CAP PSM of RFCOMM.
pub const PSM: u16 = 0x0003;

/// Frame types (the control field without the P/F bit).
pub const SABM: u8 = 0x2F;
pub const UA: u8 = 0x63;
pub const DM: u8 = 0x0F;
pub const DISC: u8 = 0x43;
pub const UIH: u8 = 0xEF;
/// The poll/final bit of the control field.
pub const PF: u8 = 0x10;

/// Multiplexer control command types (the type octet's 6-bit code).
pub const MCC_PN: u8 = 0x20;
pub const MCC_MSC: u8 = 0x38;
pub const MCC_RPN: u8 = 0x24;
pub const MCC_RLS: u8 = 0x14;
pub const MCC_TEST: u8 = 0x08;
pub const MCC_FCON: u8 = 0x28;
pub const MCC_FCOFF: u8 = 0x18;
pub const MCC_NSC: u8 = 0x04;

/// PN's convergence layer values: a request for credit-based flow control, its acceptance.
pub const CL_CFC_REQ: u8 = 0xF0;
pub const CL_CFC_RSP: u8 = 0xE0;
/// The default frame size without PN (TS 07.10), and the most this host uses.
pub const DEFAULT_MTU: u16 = 127;
pub const MAX_MTU: u16 = 1011;
/// Credits given at a time.
pub const CREDITS: u8 = 7;
/// MSC's V.24 signals sent: EA, RTC, RTR, DV (as Linux and phones send them).
pub const V24: u8 = 0x8D;

/// The TS 07.10 CRC-8 table (polynomial x^8 + x^2 + x + 1, reflected).
const CRC: [u8; 256] = {
    let mut t = [0u8; 256];
    let mut i = 0;
    while i < 256 {
        let mut c = i as u8;
        let mut k = 0;
        while k < 8 {
            c = if c & 1 != 0 { (c >> 1) ^ 0xE0 } else { c >> 1 };
            k += 1;
        }
        t[i] = c;
        i += 1;
    }
    t
};

/// The frame check sequence of the bytes it covers.
pub fn fcs(b: &[u8]) -> u8 {
    let mut f = 0xFFu8;
    for &x in b {
        f = CRC[(f ^ x) as usize];
    }
    0xFF - f
}

/// Whether `want` is the right FCS for `b`.
pub fn fcs_ok(b: &[u8], want: u8) -> bool {
    let mut f = 0xFFu8;
    for &x in b {
        f = CRC[(f ^ x) as usize];
    }
    CRC[(f ^ want) as usize] == 0xCF
}

/// The address octet: EA, C/R, DLCI.
pub fn addr(cr: bool, dlci: u8) -> u8 {
    1 | (cr as u8) << 1 | (dlci & 0x3F) << 2
}

/// A frame: `ctrl` one of the types (with `pf` the P/F bit), `credits` the credit byte of
/// a UIH frame with P/F set under credit-based flow control.
pub fn frame(cr: bool, dlci: u8, ctrl: u8, pf: bool, credits: Option<u8>, info: &[u8]) -> Vec<u8> {
    let mut v = Vec::with_capacity(info.len() + 6);
    let c = ctrl | if pf || credits.is_some() { PF } else { 0 };
    v.push(addr(cr, dlci));
    v.push(c);
    let n = info.len();
    if n < 128 {
        v.push((n as u8) << 1 | 1);
    } else {
        v.push((n as u8) << 1);
        v.push((n >> 7) as u8);
    }
    if let Some(k) = credits {
        v.push(k);
    }
    v.extend_from_slice(info);
    // (UIH: address and control only; the others: the length too)
    let covered = if ctrl == UIH { 2 } else { if n < 128 { 3 } else { 4 } };
    let f = fcs(&v[..covered]);
    v.push(f);
    v
}

/// A parsed frame.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Frame<'a> {
    pub cr: bool,
    pub dlci: u8,
    /// The type, without P/F.
    pub ctrl: u8,
    pub pf: bool,
    /// The information field (a UIH frame's credit byte not removed: see [`split_credits`]).
    pub info: &'a [u8],
}

/// Parses one frame (an L2CAP SDU holds exactly one); `None` if malformed or its FCS is
/// wrong.
pub fn parse(p: &[u8]) -> Option<Frame<'_>> {
    if p.len() < 4 || p[0] & 1 == 0 {
        return None;
    }
    let (cr, dlci, ctrl, pf) = (p[0] & 2 != 0, p[0] >> 2, p[1] & !PF, p[1] & PF != 0);
    let (len, hl) = if p[2] & 1 != 0 { ((p[2] >> 1) as usize, 3) } else { ((p[2] >> 1) as usize | (*p.get(3)? as usize) << 7, 4) };
    // (a UIH frame with P/F on a data channel carries one credit byte before its data)
    let extra = (ctrl == UIH && pf && dlci != 0) as usize;
    if p.len() != hl + extra + len + 1 {
        return None;
    }
    let covered = if ctrl == UIH { 2 } else { hl };
    if !fcs_ok(&p[..covered], p[p.len() - 1]) {
        return None;
    }
    if !matches!(ctrl, SABM | UA | DM | DISC | UIH) {
        return None;
    }
    Some(Frame { cr, dlci, ctrl, pf, info: &p[hl..p.len() - 1] })
}

/// A UIH data frame's credits and data (credit byte present when P/F is set on a data
/// channel: then `info` starts with it).
pub fn split_credits<'a>(f: &Frame<'a>) -> (u8, &'a [u8]) {
    if f.ctrl == UIH && f.pf && f.dlci != 0 && !f.info.is_empty() {
        (f.info[0], &f.info[1..])
    } else {
        (0, f.info)
    }
}

/// A multiplexer control message (`cmd`: a command, else a response).
pub fn mcc(cmd: bool, ty: u8, val: &[u8]) -> Vec<u8> {
    let mut v = Vec::with_capacity(val.len() + 3);
    v.push(ty << 2 | (cmd as u8) << 1 | 1);
    if val.len() < 128 {
        v.push((val.len() as u8) << 1 | 1);
    } else {
        v.push((val.len() as u8) << 1);
        v.push((val.len() >> 7) as u8);
    }
    v.extend_from_slice(val);
    v
}

/// The messages of a DLCI 0 UIH frame's information: `(type, command, value)`.
pub fn parse_mcc(mut d: &[u8]) -> Vec<(u8, bool, &[u8])> {
    let mut v = Vec::new();
    while d.len() >= 2 {
        let (ty, cmd) = (d[0] >> 2, d[0] & 2 != 0);
        let (len, hl) = if d[1] & 1 != 0 {
            ((d[1] >> 1) as usize, 2)
        } else if d.len() >= 3 {
            ((d[1] >> 1) as usize | (d[2] as usize) << 7, 3)
        } else {
            break;
        };
        if d.len() < hl + len {
            break;
        }
        v.push((ty, cmd, &d[hl..hl + len]));
        d = &d[hl + len..];
        if v.len() >= 16 {
            break;
        }
    }
    v
}

/// PN's parameters.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Pn {
    pub dlci: u8,
    pub cl: u8,
    pub priority: u8,
    pub mtu: u16,
    pub credits: u8,
}

impl Pn {
    pub fn bytes(&self) -> [u8; 8] {
        let m = self.mtu.to_le_bytes();
        [self.dlci & 0x3F, self.cl, self.priority & 0x3F, 0, m[0], m[1], 0, self.credits & 7]
    }

    pub fn parse(v: &[u8]) -> Option<Pn> {
        if v.len() != 8 {
            return None;
        }
        Some(Pn { dlci: v[0] & 0x3F, cl: v[1] & 0xF0, priority: v[2] & 0x3F, mtu: u16::from_le_bytes([v[4], v[5]]), credits: v[7] & 7 })
    }
}

/// An MSC value: the DLCI's address octet and V.24 signals.
pub fn msc(dlci: u8, signals: u8) -> [u8; 2] {
    [addr(true, dlci), signals | 1]
}

/// The DLCI of server channel `channel` on a session we started (`initiator`) or the peer
/// did (TS 07.10 / RFCOMM 5.4: the direction bit is the inverse of the initiator's role).
pub fn dlci(initiator: bool, channel: u8) -> u8 {
    (channel & 0x1F) << 1 | (!initiator) as u8
}
// w25-t end
