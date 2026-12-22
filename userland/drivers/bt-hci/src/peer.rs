// w25-t begin (the whole file)
//! The fake devices' audio profiles (Bluetooth step 2, `fake.rs`): an A2DP sink's AVDTP
//! signalling (one SBC stream end point) and its media channel, and an AVRCP target on
//! AVCTP (capabilities, the volume notification, absolute volume, pass-through). These are
//! the *remote* sides bluetoothd and PipeWire talk to in the VM; the host stack itself does
//! not speak AVDTP or AVCTP (bluetoothd does, on L2CAP sockets). Written for Hydra from the
//! AVDTP 1.3, A2DP 1.4 and AVRCP 1.6 specifications.

use alloc::vec::Vec;

/// L2CAP PSMs.
pub const PSM_AVDTP: u16 = 0x0019;
pub const PSM_AVCTP: u16 = 0x0017;
pub const PSM_AVCTP_BROWSE: u16 = 0x001B;

/// AVDTP signals.
pub const AVDTP_DISCOVER: u8 = 0x01;
pub const AVDTP_GET_CAPABILITIES: u8 = 0x02;
pub const AVDTP_SET_CONFIGURATION: u8 = 0x03;
pub const AVDTP_GET_CONFIGURATION: u8 = 0x04;
pub const AVDTP_RECONFIGURE: u8 = 0x05;
pub const AVDTP_OPEN: u8 = 0x06;
pub const AVDTP_START: u8 = 0x07;
pub const AVDTP_CLOSE: u8 = 0x08;
pub const AVDTP_SUSPEND: u8 = 0x09;
pub const AVDTP_ABORT: u8 = 0x0A;
pub const AVDTP_GET_ALL_CAPABILITIES: u8 = 0x0C;
pub const AVDTP_DELAY_REPORT: u8 = 0x0D;

/// The sink's one stream end point.
pub const SEID: u8 = 1;
/// SBC: every frequency and channel mode, every block length, subband count and
/// allocation, bitpool 2..53 (A2DP 1.4 4.3.2).
pub const SBC_CAPS: [u8; 4] = [0xFF, 0xFF, 2, 53];

/// The stream end point's state (AVDTP 1.3 6.1).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Sep {
    Idle,
    Configured,
    /// OPEN accepted: the next L2CAP channel on PSM 25 is the media channel.
    Open,
    Streaming,
}

/// An A2DP sink (headphones).
#[derive(Clone, Debug)]
pub struct Sink {
    pub sep: Sep,
    /// The configuration SET_CONFIGURATION chose (the codec element's bytes).
    pub config: Vec<u8>,
    pub media_packets: u64,
    pub media_bytes: u64,
    /// Media packets whose payload was well-formed RTP + SBC (sync word 0x9C).
    pub sbc_frames: u64,
    pub bad_packets: u64,
    pub starts: u32,
    /// The AVRCP absolute volume (0..127).
    pub volume: u8,
    /// A REGISTER_NOTIFICATION for volume changes waits (its transaction label).
    pub vol_notify: Option<u8>,
    pub volume_sets: u32,
    pub passthrough: Vec<u8>,
    /// w25-t: the stream end point is an A2DP source (a phone's music) rather than a sink.
    pub source: bool,
}

impl Default for Sink {
    fn default() -> Self {
        Sink { sep: Sep::Idle, config: Vec::new(), media_packets: 0, media_bytes: 0, sbc_frames: 0, bad_packets: 0, starts: 0, volume: 0x40, vol_notify: None, volume_sets: 0, passthrough: Vec::new(), source: false }
    }
}

/// An AVDTP signalling message (single packet): label, message type, signal, body.
pub fn avdtp_msg(label: u8, mtype: u8, signal: u8, body: &[u8]) -> Vec<u8> {
    let mut v = alloc::vec![(label & 0x0F) << 4 | (mtype & 3), signal & 0x3F];
    v.extend_from_slice(body);
    v
}

/// Message types.
pub const MT_COMMAND: u8 = 0;
pub const MT_GENERAL_REJECT: u8 = 1;
pub const MT_ACCEPT: u8 = 2;
pub const MT_REJECT: u8 = 3;

/// A parsed single-packet signalling message: `(label, message type, signal, body)`.
pub fn parse_avdtp(p: &[u8]) -> Option<(u8, u8, u8, &[u8])> {
    if p.len() < 2 || (p[0] >> 2) & 3 != 0 {
        return None; // (fragmented messages are not used by the sink's short answers)
    }
    Some((p[0] >> 4, p[0] & 3, p[1] & 0x3F, &p[2..]))
}

/// The sink's service capabilities: media transport, SBC, delay reporting (for
/// GET_ALL_CAPABILITIES).
pub fn sink_caps(all: bool) -> Vec<u8> {
    let mut v = alloc::vec![0x01, 0x00, 0x07, 0x06, 0x00, 0x00];
    v.extend_from_slice(&SBC_CAPS);
    if all {
        v.extend_from_slice(&[0x08, 0x00]);
    }
    v
}

/// The media codec element in a capability list: `(media type, codec, codec info)`.
pub fn codec_of(caps: &[u8]) -> Option<(u8, u8, &[u8])> {
    let mut at = 0;
    while at + 2 <= caps.len() {
        let (cat, len) = (caps[at], caps[at + 1] as usize);
        if at + 2 + len > caps.len() {
            return None;
        }
        if cat == 0x07 && len >= 2 {
            let d = &caps[at + 2..at + 2 + len];
            return Some((d[0] >> 4, d[1], &d[2..]));
        }
        at += 2 + len;
    }
    None
}

/// Whether `info` is one valid SBC configuration within [`SBC_CAPS`] (one bit in each field).
pub fn sbc_config_ok(info: &[u8]) -> bool {
    if info.len() != 4 {
        return false;
    }
    let one = |x: u8| x.count_ones() == 1;
    one(info[0] >> 4) && one(info[0] & 0x0F) && one(info[1] >> 4) && one((info[1] >> 2) & 3) && one(info[1] & 3) && info[2] >= SBC_CAPS[2] && info[3] <= SBC_CAPS[3] && info[2] <= info[3]
}

impl Sink {
    /// One signalling message from the source: the answer.
    pub fn signal(&mut self, p: &[u8]) -> Option<Vec<u8>> {
        let (label, mt, sig, body) = parse_avdtp(p)?;
        if mt != MT_COMMAND {
            return None;
        }
        let seid_ok = |b: &[u8]| b.first().is_some_and(|x| x >> 2 == SEID);
        let acc = |b: &[u8]| Some(avdtp_msg(label, MT_ACCEPT, sig, b));
        // (error codes: BAD_ACP_SEID 0x12, SEP_IN_USE 0x13, BAD_STATE 0x31, UNSUPPORTED_CONFIGURATION 0x29)
        let rej = |code: u8| Some(avdtp_msg(label, MT_REJECT, sig, &[code]));
        match sig {
            AVDTP_DISCOVER => acc(&[SEID << 2 | ((self.sep != Sep::Idle) as u8) << 1, 0x00 << 4 | (!self.source as u8) << 3]),
            AVDTP_GET_CAPABILITIES | AVDTP_GET_ALL_CAPABILITIES => {
                if !seid_ok(body) {
                    return rej(0x12);
                }
                acc(&sink_caps(sig == AVDTP_GET_ALL_CAPABILITIES))
            }
            AVDTP_SET_CONFIGURATION | AVDTP_RECONFIGURE => {
                if !seid_ok(body) {
                    return rej(0x12);
                }
                let caps = if sig == AVDTP_SET_CONFIGURATION { body.get(2..).unwrap_or(&[]) } else { body.get(1..).unwrap_or(&[]) };
                if sig == AVDTP_SET_CONFIGURATION && self.sep != Sep::Idle {
                    return Some(avdtp_msg(label, MT_REJECT, sig, &[0x00, 0x13]));
                }
                match codec_of(caps) {
                    Some((0, 0, info)) if sbc_config_ok(info) => {
                        self.config = info.to_vec();
                        self.sep = Sep::Configured;
                        acc(&[])
                    }
                    _ => Some(avdtp_msg(label, MT_REJECT, sig, &[0x07, 0x29])),
                }
            }
            AVDTP_GET_CONFIGURATION => {
                if self.sep == Sep::Idle {
                    return rej(0x31);
                }
                let mut v = alloc::vec![0x01, 0x00, 0x07, 0x06, 0x00, 0x00];
                v.extend_from_slice(&self.config);
                acc(&v)
            }
            AVDTP_OPEN => {
                if !seid_ok(body) {
                    return rej(0x12);
                }
                if self.sep != Sep::Configured {
                    return rej(0x31);
                }
                self.sep = Sep::Open;
                acc(&[])
            }
            AVDTP_START => {
                if !seid_ok(body) {
                    return Some(avdtp_msg(label, MT_REJECT, sig, &[body.first().copied().unwrap_or(0), 0x12]));
                }
                if !matches!(self.sep, Sep::Open | Sep::Streaming) {
                    return Some(avdtp_msg(label, MT_REJECT, sig, &[SEID << 2, 0x31]));
                }
                self.sep = Sep::Streaming;
                self.starts += 1;
                acc(&[])
            }
            AVDTP_SUSPEND => {
                if self.sep == Sep::Streaming {
                    self.sep = Sep::Open;
                }
                acc(&[])
            }
            AVDTP_CLOSE | AVDTP_ABORT => {
                self.sep = Sep::Idle;
                self.config.clear();
                acc(&[])
            }
            AVDTP_DELAY_REPORT => acc(&[]),
            _ => Some(avdtp_msg(label, MT_GENERAL_REJECT, sig, &[])),
        }
    }

    /// A packet on the media channel: RTP (12 bytes, more with CSRCs), the SBC payload
    /// header (frame count), frames starting with the sync word 0x9C.
    pub fn media(&mut self, p: &[u8]) {
        self.media_packets += 1;
        self.media_bytes += p.len() as u64;
        let ok = p.len() >= 14 && p[0] >> 6 == 2 && {
            let at = 12 + 4 * (p[0] & 0x0F) as usize;
            p.len() > at + 1 && p[at] & 0x0F != 0 && p[at + 1] == 0x9C
        };
        if ok {
            let at = 12 + 4 * (p[0] & 0x0F) as usize;
            self.sbc_frames += (p[at] & 0x0F) as u64;
        } else {
            self.bad_packets += 1;
        }
    }

    /// The media channel went: the stream is closed (as a real sink sees it).
    pub fn media_gone(&mut self) {
        if matches!(self.sep, Sep::Open | Sep::Streaming) {
            self.sep = Sep::Idle;
        }
    }
}

// -------------------------------------------------------------------------------------
// AVRCP target on AVCTP
// -------------------------------------------------------------------------------------

/// AVCTP's profile id for AVRCP.
pub const PID_AVRCP: u16 = 0x110E;
/// AV/C command types and response codes.
pub const CT_CONTROL: u8 = 0x00;
pub const CT_STATUS: u8 = 0x01;
pub const CT_NOTIFY: u8 = 0x03;
pub const RSP_NOT_IMPLEMENTED: u8 = 0x08;
pub const RSP_ACCEPTED: u8 = 0x09;
pub const RSP_REJECTED: u8 = 0x0A;
pub const RSP_STABLE: u8 = 0x0C;
pub const RSP_CHANGED: u8 = 0x0D;
pub const RSP_INTERIM: u8 = 0x0F;
/// AV/C opcodes.
pub const OP_VENDOR: u8 = 0x00;
pub const OP_UNIT_INFO: u8 = 0x30;
pub const OP_SUBUNIT_INFO: u8 = 0x31;
pub const OP_PASSTHROUGH: u8 = 0x7C;
/// The panel subunit.
pub const SUBUNIT_PANEL: u8 = 0x48;
/// The Bluetooth SIG's company id (AVRCP vendor-dependent commands).
pub const BT_SIG: [u8; 3] = [0x00, 0x19, 0x58];
/// AVRCP PDUs.
pub const PDU_GET_CAPABILITIES: u8 = 0x10;
pub const PDU_REGISTER_NOTIFICATION: u8 = 0x31;
pub const PDU_SET_ABSOLUTE_VOLUME: u8 = 0x50;
pub const EVENT_VOLUME_CHANGED: u8 = 0x0D;

/// An AVCTP frame: label, command (false) or response (true), PID, AV/C bytes.
pub fn avctp(label: u8, response: bool, pid: u16, avc: &[u8]) -> Vec<u8> {
    let mut v = alloc::vec![(label & 0x0F) << 4 | (response as u8) << 1];
    v.extend_from_slice(&pid.to_be_bytes());
    v.extend_from_slice(avc);
    v
}

/// A vendor-dependent AV/C frame (AVRCP PDU) with response or command code `code`.
pub fn avrcp_pdu(code: u8, pdu: u8, params: &[u8]) -> Vec<u8> {
    let mut v = alloc::vec![code, SUBUNIT_PANEL, OP_VENDOR];
    v.extend_from_slice(&BT_SIG);
    v.push(pdu);
    v.push(0); // single packet
    v.extend_from_slice(&(params.len() as u16).to_be_bytes());
    v.extend_from_slice(params);
    v
}

impl Sink {
    /// One AVCTP frame from the controller (bluetoothd): the answer.
    pub fn avctp(&mut self, p: &[u8]) -> Option<Vec<u8>> {
        if p.len() < 3 || (p[0] >> 2) & 3 != 0 || p[0] & 2 != 0 {
            return None; // (only single command packets)
        }
        let label = p[0] >> 4;
        let pid = u16::from_be_bytes([p[1], p[2]]);
        if pid != PID_AVRCP {
            // IPID set: no such profile
            let mut v = avctp(label, true, pid, &[]);
            v[0] |= 1;
            return Some(v);
        }
        let avc = &p[3..];
        if avc.len() < 3 {
            return None;
        }
        let (ctype, op) = (avc[0] & 0x0F, avc[2]);
        let reply = |avc: &[u8]| Some(avctp(label, true, PID_AVRCP, avc));
        match op {
            OP_UNIT_INFO => reply(&[RSP_STABLE, 0xFF, OP_UNIT_INFO, 0x07, SUBUNIT_PANEL, BT_SIG[0], BT_SIG[1], BT_SIG[2]]),
            OP_SUBUNIT_INFO => reply(&[RSP_STABLE, 0xFF, OP_SUBUNIT_INFO, 0x07, SUBUNIT_PANEL, 0xFF, 0xFF, 0xFF]),
            OP_PASSTHROUGH => {
                let mut v = avc.to_vec();
                v[0] = RSP_ACCEPTED;
                if let Some(&k) = avc.get(3) {
                    if k & 0x80 == 0 && self.passthrough.len() < 64 {
                        self.passthrough.push(k & 0x7F);
                    }
                }
                reply(&v)
            }
            OP_VENDOR => {
                if avc.len() < 10 || avc[3..6] != BT_SIG {
                    let mut v = avc.to_vec();
                    v[0] = RSP_NOT_IMPLEMENTED;
                    return reply(&v);
                }
                let pdu = avc[6];
                let plen = u16::from_be_bytes([avc[8], avc[9]]) as usize;
                let params = avc.get(10..10 + plen).unwrap_or(&[]);
                match (ctype, pdu) {
                    (CT_STATUS, PDU_GET_CAPABILITIES) => match params.first() {
                        Some(2) => reply(&avrcp_pdu(RSP_STABLE, pdu, &[2, 1, BT_SIG[0], BT_SIG[1], BT_SIG[2]])),
                        Some(3) => reply(&avrcp_pdu(RSP_STABLE, pdu, &[3, 1, EVENT_VOLUME_CHANGED])),
                        _ => reply(&avrcp_pdu(RSP_REJECTED, pdu, &[0x01])),
                    },
                    (CT_NOTIFY, PDU_REGISTER_NOTIFICATION) if params.first() == Some(&EVENT_VOLUME_CHANGED) => {
                        self.vol_notify = Some(label);
                        reply(&avrcp_pdu(RSP_INTERIM, pdu, &[EVENT_VOLUME_CHANGED, self.volume]))
                    }
                    (CT_CONTROL, PDU_SET_ABSOLUTE_VOLUME) if !params.is_empty() => {
                        self.volume = params[0] & 0x7F;
                        self.volume_sets += 1;
                        reply(&avrcp_pdu(RSP_ACCEPTED, pdu, &[self.volume]))
                    }
                    // (an unknown PDU: "invalid command")
                    _ => reply(&avrcp_pdu(RSP_REJECTED, pdu, &[0x00])),
                }
            }
            _ => {
                let mut v = avc.to_vec();
                v[0] = RSP_NOT_IMPLEMENTED;
                reply(&v)
            }
        }
    }

    /// The headset's own volume buttons: the volume changes; a waiting notification gets
    /// CHANGED.
    pub fn volume_button(&mut self, up: bool) -> Option<Vec<u8>> {
        self.volume = if up { (self.volume + 8).min(127) } else { self.volume.saturating_sub(8) };
        let label = self.vol_notify.take()?;
        Some(avctp(label, true, PID_AVRCP, &avrcp_pdu(RSP_CHANGED, PDU_REGISTER_NOTIFICATION, &[EVENT_VOLUME_CHANGED, self.volume])))
    }
}
// w25-t end
