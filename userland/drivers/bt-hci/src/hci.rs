// w24-t begin (the whole file)
//! HCI packets (Bluetooth Core specification, volume 4 part E): command, event and ACL data
//! encodings, the opcodes and events the host stack uses, and Bluetooth device addresses.
//! Written for Hydra from the specification; every length is checked.

use alloc::vec::Vec;

/// HCI packet types (the first byte of a packet on a raw socket, H4 framing).
pub const PKT_COMMAND: u8 = 0x01;
pub const PKT_ACL: u8 = 0x02;
pub const PKT_SCO: u8 = 0x03;
pub const PKT_EVENT: u8 = 0x04;

/// An opcode from its group and command fields.
pub const fn op(ogf: u16, ocf: u16) -> u16 {
    ogf << 10 | ocf
}

// Link control (OGF 1)
pub const INQUIRY: u16 = op(1, 0x0001);
pub const INQUIRY_CANCEL: u16 = op(1, 0x0002);
pub const CREATE_CONN: u16 = op(1, 0x0005);
pub const DISCONNECT: u16 = op(1, 0x0006);
pub const CREATE_CONN_CANCEL: u16 = op(1, 0x0008);
pub const ACCEPT_CONN: u16 = op(1, 0x0009);
pub const REJECT_CONN: u16 = op(1, 0x000A);
pub const LINK_KEY_REPLY: u16 = op(1, 0x000B);
pub const LINK_KEY_NEG_REPLY: u16 = op(1, 0x000C);
pub const PIN_CODE_REPLY: u16 = op(1, 0x000D);
pub const PIN_CODE_NEG_REPLY: u16 = op(1, 0x000E);
pub const AUTH_REQUESTED: u16 = op(1, 0x0011);
pub const SET_CONN_ENCRYPT: u16 = op(1, 0x0013);
pub const REMOTE_NAME_REQ: u16 = op(1, 0x0019);
pub const REMOTE_NAME_REQ_CANCEL: u16 = op(1, 0x001A);
pub const READ_REMOTE_FEATURES: u16 = op(1, 0x001B);
pub const READ_REMOTE_EXT_FEATURES: u16 = op(1, 0x001C);
pub const IO_CAP_REPLY: u16 = op(1, 0x002B);
pub const USER_CONFIRM_REPLY: u16 = op(1, 0x002C);
pub const USER_CONFIRM_NEG_REPLY: u16 = op(1, 0x002D);
pub const USER_PASSKEY_REPLY: u16 = op(1, 0x002E);
pub const USER_PASSKEY_NEG_REPLY: u16 = op(1, 0x002F);
pub const IO_CAP_NEG_REPLY: u16 = op(1, 0x0034);
// Controller and baseband (OGF 3)
pub const SET_EVENT_MASK: u16 = op(3, 0x0001);
pub const RESET: u16 = op(3, 0x0003);
pub const SET_EVENT_FILTER: u16 = op(3, 0x0005);
pub const WRITE_LOCAL_NAME: u16 = op(3, 0x0013);
pub const READ_LOCAL_NAME: u16 = op(3, 0x0014);
pub const WRITE_PAGE_TIMEOUT: u16 = op(3, 0x0018);
pub const WRITE_SCAN_ENABLE: u16 = op(3, 0x001A);
pub const READ_CLASS_OF_DEV: u16 = op(3, 0x0023);
pub const WRITE_CLASS_OF_DEV: u16 = op(3, 0x0024);
pub const WRITE_INQUIRY_MODE: u16 = op(3, 0x0045);
pub const WRITE_EIR: u16 = op(3, 0x0052);
pub const WRITE_SSP_MODE: u16 = op(3, 0x0056);
pub const WRITE_LE_HOST_SUPPORTED: u16 = op(3, 0x006D);
// Informational (OGF 4)
pub const READ_LOCAL_VERSION: u16 = op(4, 0x0001);
pub const READ_LOCAL_COMMANDS: u16 = op(4, 0x0002);
pub const READ_LOCAL_FEATURES: u16 = op(4, 0x0003);
pub const READ_LOCAL_EXT_FEATURES: u16 = op(4, 0x0004);
pub const READ_BUFFER_SIZE: u16 = op(4, 0x0005);
pub const READ_BD_ADDR: u16 = op(4, 0x0009);
// Status (OGF 5)
pub const READ_RSSI: u16 = op(5, 0x0005);
/// 24-T review 2: the encryption key size of a link (KNOB).
pub const READ_ENC_KEY_SIZE: u16 = op(5, 0x0008);
// LE (OGF 8)
pub const LE_SET_EVENT_MASK: u16 = op(8, 0x0001);
pub const LE_READ_BUFFER_SIZE: u16 = op(8, 0x0002);
pub const LE_READ_LOCAL_FEATURES: u16 = op(8, 0x0003);
pub const LE_SET_SCAN_PARAMS: u16 = op(8, 0x000B);
pub const LE_SET_SCAN_ENABLE: u16 = op(8, 0x000C);
// Realtek vendor commands (OGF 0x3F)
pub const RTL_DOWNLOAD: u16 = op(0x3F, 0x0020);
pub const RTL_READ_ROM_VERSION: u16 = op(0x3F, 0x006D);

// Events
pub const EV_INQUIRY_COMPLETE: u8 = 0x01;
pub const EV_INQUIRY_RESULT: u8 = 0x02;
pub const EV_CONN_COMPLETE: u8 = 0x03;
pub const EV_CONN_REQUEST: u8 = 0x04;
pub const EV_DISCONN_COMPLETE: u8 = 0x05;
pub const EV_AUTH_COMPLETE: u8 = 0x06;
pub const EV_REMOTE_NAME: u8 = 0x07;
pub const EV_ENCRYPT_CHANGE: u8 = 0x08;
pub const EV_REMOTE_FEATURES: u8 = 0x0B;
pub const EV_REMOTE_VERSION: u8 = 0x0C;
pub const EV_CMD_COMPLETE: u8 = 0x0E;
pub const EV_CMD_STATUS: u8 = 0x0F;
pub const EV_HARDWARE_ERROR: u8 = 0x10;
pub const EV_ROLE_CHANGE: u8 = 0x12;
pub const EV_NUM_COMP_PKTS: u8 = 0x13;
pub const EV_PIN_CODE_REQ: u8 = 0x16;
pub const EV_LINK_KEY_REQ: u8 = 0x17;
pub const EV_LINK_KEY_NOTIFY: u8 = 0x18;
pub const EV_INQUIRY_RESULT_RSSI: u8 = 0x22;
pub const EV_REMOTE_EXT_FEATURES: u8 = 0x23;
pub const EV_EXT_INQUIRY_RESULT: u8 = 0x2F;
pub const EV_IO_CAP_REQUEST: u8 = 0x31;
pub const EV_IO_CAP_RESPONSE: u8 = 0x32;
pub const EV_USER_CONFIRM_REQ: u8 = 0x33;
pub const EV_USER_PASSKEY_REQ: u8 = 0x34;
pub const EV_SSP_COMPLETE: u8 = 0x36;
pub const EV_USER_PASSKEY_NOTIFY: u8 = 0x3B;
pub const EV_LE_META: u8 = 0x3E;
pub const EV_VENDOR: u8 = 0xFF;
/// LE meta sub-events.
pub const LE_CONN_COMPLETE: u8 = 0x01;
pub const LE_ADV_REPORT: u8 = 0x02;

/// HCI error codes the host uses.
pub const ERR_UNKNOWN_CONN: u8 = 0x02;
pub const ERR_AUTH_FAILURE: u8 = 0x05;
pub const ERR_PIN_OR_KEY_MISSING: u8 = 0x06;
pub const ERR_PAGE_TIMEOUT: u8 = 0x04;
pub const ERR_CONN_TIMEOUT: u8 = 0x08;
pub const ERR_REJ_LIMITED_RESOURCES: u8 = 0x0D;
pub const ERR_REJ_BAD_ADDR: u8 = 0x0F;
pub const ERR_REMOTE_USER_TERM: u8 = 0x13;
pub const ERR_LOCAL_HOST_TERM: u8 = 0x16;
pub const ERR_PAIRING_NOT_ALLOWED: u8 = 0x18;
pub const ERR_UNSPECIFIED: u8 = 0x1F;

/// A Bluetooth device address, as it travels (little-endian: the last printed byte first).
pub type Bdaddr = [u8; 6];

/// `bdaddr` as Linux prints it (`AA:BB:CC:DD:EE:FF`, the most significant byte first).
pub fn addr_text(a: &Bdaddr) -> alloc::string::String {
    alloc::format!("{:02X}:{:02X}:{:02X}:{:02X}:{:02X}:{:02X}", a[5], a[4], a[3], a[2], a[1], a[0])
}

/// A command packet (no H4 type byte): opcode, parameter length, parameters (at most 255).
pub fn command(opcode: u16, params: &[u8]) -> Vec<u8> {
    let n = params.len().min(255);
    let mut v = Vec::with_capacity(3 + n);
    v.extend_from_slice(&opcode.to_le_bytes());
    v.push(n as u8);
    v.extend_from_slice(&params[..n]);
    v
}

/// The opcode and parameters of command packet `p` (no H4 type byte).
pub fn parse_command(p: &[u8]) -> Option<(u16, &[u8])> {
    if p.len() < 3 || p.len() != 3 + p[2] as usize {
        return None;
    }
    Some((u16::from_le_bytes([p[0], p[1]]), &p[3..]))
}

/// An event packet (no H4 type byte).
pub fn event(code: u8, params: &[u8]) -> Vec<u8> {
    let n = params.len().min(255);
    let mut v = Vec::with_capacity(2 + n);
    v.push(code);
    v.push(n as u8);
    v.extend_from_slice(&params[..n]);
    v
}

/// The code and parameters of event packet `p` (exactly one event).
pub fn parse_event(p: &[u8]) -> Option<(u8, &[u8])> {
    if p.len() < 2 || p.len() != 2 + p[1] as usize {
        return None;
    }
    Some((p[0], &p[2..]))
}

/// A Command Complete event's parts: `(credits, opcode, return parameters)`.
pub fn cmd_complete(params: &[u8]) -> Option<(u8, u16, &[u8])> {
    if params.len() < 3 {
        return None;
    }
    Some((params[0], u16::from_le_bytes([params[1], params[2]]), &params[3..]))
}

/// A Command Status event's parts: `(status, credits, opcode)`.
pub fn cmd_status(params: &[u8]) -> Option<(u8, u8, u16)> {
    if params.len() < 4 {
        return None;
    }
    Some((params[0], params[1], u16::from_le_bytes([params[2], params[3]])))
}

/// An ACL data packet: handle (12 bits), packet boundary and broadcast flags, payload.
pub fn acl(handle: u16, pb: u8, data: &[u8]) -> Vec<u8> {
    let mut v = Vec::with_capacity(4 + data.len());
    v.extend_from_slice(&((handle & 0x0FFF) | (pb as u16 & 3) << 12).to_le_bytes());
    v.extend_from_slice(&(data.len() as u16).to_le_bytes());
    v.extend_from_slice(data);
    v
}

/// An ACL packet's parts: `(handle, packet boundary flag, payload)`.
pub fn parse_acl(p: &[u8]) -> Option<(u16, u8, &[u8])> {
    if p.len() < 4 {
        return None;
    }
    let hf = u16::from_le_bytes([p[0], p[1]]);
    let len = u16::from_le_bytes([p[2], p[3]]) as usize;
    if p.len() != 4 + len {
        return None;
    }
    Some((hf & 0x0FFF, (hf >> 12 & 3) as u8, &p[4..]))
}

/// Joins the transfers of a USB pipe into whole packets (an event or ACL packet may come in
/// pieces; several may not share one transfer, as Linux's btusb also assumes).
#[derive(Default)]
pub struct Reassembly {
    buf: Vec<u8>,
    /// The pipe carries events (2-byte header) or ACL data (4-byte header).
    pub acl: bool,
}

impl Reassembly {
    pub fn new(acl: bool) -> Self {
        Self { buf: Vec::new(), acl }
    }

    /// Bytes of a transfer; whole packets come out. A packet whose length cannot be (longer
    /// than any the host accepts) drops what was gathered.
    pub fn push(&mut self, data: &[u8], out: &mut Vec<Vec<u8>>) {
        self.buf.extend_from_slice(data);
        loop {
            let (hdr, len) = if self.acl {
                if self.buf.len() < 4 {
                    return;
                }
                (4, u16::from_le_bytes([self.buf[2], self.buf[3]]) as usize)
            } else {
                if self.buf.len() < 2 {
                    return;
                }
                (2, self.buf[1] as usize)
            };
            if len > 4096 {
                self.buf.clear();
                return;
            }
            if self.buf.len() < hdr + len {
                return;
            }
            let rest = self.buf.split_off(hdr + len);
            out.push(core::mem::replace(&mut self.buf, rest));
        }
    }

    /// Forgets a partial packet (a failed transfer).
    pub fn reset(&mut self) {
        self.buf.clear();
    }
}

/// The class of device and name fields of extended inquiry response data `eir` (a list of
/// `length, type, data` fields): `(complete or shortened name, class of device)`.
pub fn eir_name(eir: &[u8]) -> Option<&[u8]> {
    let mut at = 0;
    let mut short = None;
    while at < eir.len() {
        let len = eir[at] as usize;
        if len == 0 || at + 1 + len > eir.len() {
            break;
        }
        let ty = eir[at + 1];
        let d = &eir[at + 2..at + 1 + len];
        match ty {
            0x09 => return Some(d),
            0x08 => short = Some(d),
            _ => {}
        }
        at += 1 + len;
    }
    short
}

/// Appends an EIR field.
pub fn eir_push(v: &mut Vec<u8>, ty: u8, data: &[u8]) {
    let n = data.len().min(253);
    v.push(n as u8 + 1);
    v.push(ty);
    v.extend_from_slice(&data[..n]);
}
// w24-t end
