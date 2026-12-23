// w26-d begin (the whole file)
//! Finding a USB printer function (interface class 7, subclass 1) in a configuration
//! descriptor, and the printer class's own data: the IEEE 1284 device ID (`GET_DEVICE_ID`)
//! and the port status (`GET_PORT_STATUS`). Pure, every length checked (descriptors and
//! device IDs come from the device and may be hostile), tested by `tests/host-w26-d`.
//!
//! Protocols (bInterfaceProtocol): 1 unidirectional (bulk OUT only), 2 bidirectional (bulk
//! OUT and IN), 3 IEEE 1284.4 (bulk OUT and IN; used like 2), 4 IPP over USB (several
//! interfaces; `ipp-usb` speaks HTTP over them). As Linux's usblp and CUPS' usb backend,
//! 2 is preferred, then 1, then 3; an IPP-over-USB interface is taken only when the device
//! has nothing else.

use alloc::string::String;
use alloc::vec::Vec;

const DESC_CONFIG: u8 = 2;
const DESC_INTERFACE: u8 = 4;
const DESC_ENDPOINT: u8 = 5;

/// The printer class (bInterfaceClass) and subclass.
pub const CLASS_PRINTER: u8 = 7;
pub const SUBCLASS_PRINTER: u8 = 1;
/// Class requests (bRequest; bmRequestType 0xA1 for the first two, 0x21 for the third).
pub const GET_DEVICE_ID: u8 = 0;
pub const GET_PORT_STATUS: u8 = 1;
pub const SOFT_RESET: u8 = 2;
/// Largest device ID read (Linux's usblp uses 1024 too).
pub const DEVICE_ID_MAX: usize = 1024;

/// A printer interface (one alternate setting of one interface).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PrinterIf {
    pub config_value: u8,
    pub iface: u8,
    pub alt: u8,
    pub protocol: u8,
    pub ep_out: u8,
    pub mps_out: u16,
    /// Bulk IN endpoint (0: none, a unidirectional printer).
    pub ep_in: u8,
    pub mps_in: u16,
}

/// The printer interfaces of configuration descriptor `conf` (a whole configuration as
/// `GET_DESCRIPTOR` returned it): every alternate setting of class 7 subclass 1 with a
/// bulk OUT endpoint. Protocol 1 settings keep no IN endpoint even if one is listed.
pub fn find_interfaces(conf: &[u8]) -> Vec<PrinterIf> {
    let mut out = Vec::new();
    if conf.len() < 9 || conf[1] != DESC_CONFIG || (conf[0] as usize) < 9 {
        return out;
    }
    let total = (u16::from_le_bytes([conf[2], conf[3]]) as usize).min(conf.len());
    let value = conf[5];
    let mut cur: Option<PrinterIf> = None;
    let mut at = conf[0] as usize;
    let push = |c: Option<PrinterIf>, out: &mut Vec<PrinterIf>| {
        if let Some(mut p) = c {
            if p.ep_out != 0 && out.len() < 32 {
                if p.protocol == 1 {
                    p.ep_in = 0;
                    p.mps_in = 0;
                }
                out.push(p);
            }
        }
    };
    while at + 2 <= total {
        let len = conf[at] as usize;
        if len < 2 || at + len > total {
            break;
        }
        let d = &conf[at..at + len];
        match d[1] {
            DESC_INTERFACE if len >= 9 => {
                push(cur.take(), &mut out);
                if d[5] == CLASS_PRINTER && d[6] == SUBCLASS_PRINTER {
                    cur = Some(PrinterIf { config_value: value, iface: d[2], alt: d[3], protocol: d[7], ep_out: 0, mps_out: 0, ep_in: 0, mps_in: 0 });
                }
            }
            DESC_ENDPOINT if len >= 7 => {
                if let Some(p) = cur.as_mut() {
                    let (addr, attr) = (d[2], d[3] & 3);
                    let mps = u16::from_le_bytes([d[4], d[5]]) & 0x7FF;
                    if attr == 2 && mps > 0 {
                        if addr & 0x80 == 0 && p.ep_out == 0 {
                            p.ep_out = addr;
                            p.mps_out = mps;
                        } else if addr & 0x80 != 0 && p.ep_in == 0 {
                            p.ep_in = addr;
                            p.mps_in = mps;
                        }
                    }
                }
            }
            _ => {}
        }
        at += len;
    }
    push(cur.take(), &mut out);
    out
}

/// The interface a driver takes (the order of usblp and CUPS: bidirectional, then
/// unidirectional, then 1284.4, then IPP over USB), or `None`.
pub fn choose(found: &[PrinterIf]) -> Option<PrinterIf> {
    let rank = |p: &PrinterIf| match p.protocol {
        2 if p.ep_in != 0 => 0,
        1 => 1,
        2 => 2, // (bidirectional without an IN endpoint: used as unidirectional)
        3 if p.ep_in != 0 => 3,
        4 => 5,
        _ => 4,
    };
    found.iter().min_by_key(|p| (rank(p), p.iface, p.alt)).copied()
}

/// The interface the printer driver really takes: [`choose`] among the protocols it speaks
/// (1 unidirectional, 2 bidirectional, 3 IEEE 1284.4), or `None` (IPP over USB only, vendor
/// protocols). usb-driver asks this too: it leaves such a device's HID and storage
/// interfaces to the printer driver only then.
pub fn drivable(found: &[PrinterIf]) -> Option<PrinterIf> {
    let ours: Vec<PrinterIf> = found.iter().copied().filter(|p| (1..=3).contains(&p.protocol)).collect();
    choose(&ours)
}

/// Whether every printer interface of `found` is IPP over USB (the device needs ipp-usb).
pub fn ipp_usb_only(found: &[PrinterIf]) -> bool {
    !found.is_empty() && found.iter().all(|p| p.protocol == 4)
}

/// The text of a device ID as the device answered `GET_DEVICE_ID` (`raw`: a big-endian
/// length that counts its own two bytes, then the text): at most [`DEVICE_ID_MAX`] - 2
/// bytes, stopped at the length, the reply's end or a NUL; `None` when shorter than 2.
/// Some printers send the length little-endian: a length that does not fit but whose
/// byte-swap does is taken swapped, as CUPS does.
pub fn device_id_text(raw: &[u8]) -> Option<&[u8]> {
    if raw.len() < 2 {
        return None;
    }
    let be = u16::from_be_bytes([raw[0], raw[1]]) as usize;
    let le = u16::from_le_bytes([raw[0], raw[1]]) as usize;
    let len = if (2..=raw.len()).contains(&be) {
        be
    } else if (2..=raw.len()).contains(&le) {
        le
    } else {
        raw.len().min(DEVICE_ID_MAX)
    };
    let t = &raw[2..len.min(DEVICE_ID_MAX)];
    Some(match t.iter().position(|&c| c == 0) {
        Some(n) => &t[..n],
        None => t,
    })
}

/// The device ID's value for `keys` (the first key found, compared without case: e.g.
/// `["MFG", "MANUFACTURER"]`), trimmed; empty when absent.
pub fn id_field(text: &[u8], keys: &[&str]) -> String {
    for part in text.split(|&c| c == b';') {
        let Some(colon) = part.iter().position(|&c| c == b':') else { continue };
        let k = trim(&part[..colon]);
        if keys.iter().any(|want| k.eq_ignore_ascii_case(want.as_bytes())) {
            return trim(&part[colon + 1..]).iter().map(|&c| if (0x20..0x7F).contains(&c) { c as char } else { '?' }).collect();
        }
    }
    String::new()
}

fn trim(b: &[u8]) -> &[u8] {
    let s = b.iter().position(|c| !c.is_ascii_whitespace()).unwrap_or(b.len());
    let e = b.iter().rposition(|c| !c.is_ascii_whitespace()).map_or(s, |e| e + 1);
    &b[s..e.max(s)]
}

/// The manufacturer, model and command set of a device ID text.
pub fn id_summary(text: &[u8]) -> (String, String, String) {
    (id_field(text, &["MFG", "MANUFACTURER"]), id_field(text, &["MDL", "MODEL"]), id_field(text, &["CMD", "COMMAND SET"]))
}

/// A string descriptor (`bLength`, 3, UTF-16LE) as printable ASCII (others: `?`), at most
/// 126 characters; empty when it is not one.
pub fn string_ascii(d: &[u8]) -> String {
    if d.len() < 2 || d[1] != 3 {
        return String::new();
    }
    let n = (d[0] as usize).min(d.len());
    let mut s = String::new();
    let mut i = 2;
    while i + 1 < n && s.len() < 126 {
        let c = u16::from_le_bytes([d[i], d[i + 1]]);
        s.push(if (0x20..0x7F).contains(&c) { c as u8 as char } else { '?' });
        i += 2;
    }
    String::from(s.trim())
}

// w26-d end
