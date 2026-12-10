// wave16 GN begin (the whole file)
//! Finding a USB network function in a configuration descriptor: CDC-ECM (class 2,
//! subclass 6), CDC-NCM (class 2, subclass 0x0D) or RNDIS (Microsoft's: class 0xE0
//! subclass 1 protocol 3 as Android phones say it, or class 2 subclass 2 protocol 0xFF as
//! Windows CE and Linux gadgets say it), each a communication interface (with its
//! notification endpoint) plus a data interface (class 0x0A) whose alternate setting has a
//! bulk IN and a bulk OUT endpoint. Pure, and checked against hostile descriptors (every
//! length bounded) by `tests/host-w16-n`.

use alloc::vec::Vec;

/// The protocol of a function.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    Ecm = 1,
    Ncm = 2,
    Rndis = 3,
}

impl Kind {
    pub fn name(self) -> &'static str {
        match self {
            Kind::Ecm => "CDC-ECM",
            Kind::Ncm => "CDC-NCM",
            Kind::Rndis => "RNDIS",
        }
    }
}

/// A network function found in a configuration.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NetFunc {
    pub kind: Kind,
    pub config_value: u8,
    pub comm_iface: u8,
    /// The communication interface's interrupt IN endpoint (0: none) and its packet size.
    pub notify_ep: u8,
    pub notify_mps: u16,
    pub data_iface: u8,
    pub data_alt: u8,
    pub ep_in: u8,
    pub ep_out: u8,
    pub mps_in: u16,
    pub mps_out: u16,
    /// `iMACAddress` of the Ethernet functional descriptor (ECM, NCM; 0: none).
    pub mac_string: u8,
    /// `wMaxSegmentSize` of the Ethernet functional descriptor (0: not given).
    pub max_segment: u16,
}

const DESC_CONFIG: u8 = 2;
const DESC_INTERFACE: u8 = 4;
const DESC_ENDPOINT: u8 = 5;
const DESC_CS_INTERFACE: u8 = 0x24;
const CDC_UNION: u8 = 0x06;
const CDC_ETHERNET: u8 = 0x0F;

fn comm_kind(class: u8, sub: u8, proto: u8) -> Option<Kind> {
    match (class, sub, proto) {
        (2, 6, _) => Some(Kind::Ecm),
        (2, 0x0D, _) => Some(Kind::Ncm),
        (0xE0, 1, 3) | (2, 2, 0xFF) | (0xEF, 4, 1) => Some(Kind::Rndis),
        _ => None,
    }
}

/// One interface alternate setting as parsed.
struct If {
    num: u8,
    alt: u8,
    class: u8,
    sub: u8,
    proto: u8,
    eps: Vec<(u8, u8, u16)>,
    /// From the class-specific descriptors after it: union slave interface, MAC string,
    /// max segment.
    union_slave: Option<u8>,
    mac_string: u8,
    max_segment: u16,
}

fn parse(conf: &[u8]) -> (u8, Vec<If>) {
    let mut value = 0;
    let mut ifs: Vec<If> = Vec::new();
    let mut at = 0;
    while at + 2 <= conf.len() {
        let len = conf[at] as usize;
        if len < 2 || at + len > conf.len() {
            break;
        }
        let d = &conf[at..at + len];
        match d[1] {
            DESC_CONFIG if len >= 9 => value = d[5],
            DESC_INTERFACE if len >= 9 => {
                if ifs.len() < 32 {
                    ifs.push(If { num: d[2], alt: d[3], class: d[5], sub: d[6], proto: d[7], eps: Vec::new(), union_slave: None, mac_string: 0, max_segment: 0 });
                }
            }
            DESC_ENDPOINT if len >= 7 => {
                if let Some(i) = ifs.last_mut() {
                    if i.eps.len() < 16 {
                        i.eps.push((d[2], d[3] & 3, u16::from_le_bytes([d[4], d[5]]) & 0x7FF));
                    }
                }
            }
            DESC_CS_INTERFACE if len >= 3 => {
                if let Some(i) = ifs.last_mut() {
                    match d[2] {
                        CDC_UNION if len >= 5 => i.union_slave = Some(d[4]),
                        CDC_ETHERNET if len >= 13 => {
                            i.mac_string = d[3];
                            i.max_segment = u16::from_le_bytes([d[8], d[9]]);
                        }
                        _ => {}
                    }
                }
            }
            _ => {}
        }
        at += len;
    }
    (value, ifs)
}

/// The network functions of configuration `conf`, in the order found.
pub fn find_functions(conf: &[u8]) -> Vec<NetFunc> {
    let (value, ifs) = parse(conf);
    let mut out = Vec::new();
    for c in ifs.iter() {
        let Some(kind) = comm_kind(c.class, c.sub, c.proto) else { continue };
        if c.alt != 0 || out.iter().any(|f: &NetFunc| f.comm_iface == c.num) {
            continue;
        }
        // The data interface: the union's slave, else the next interface number
        let data_num = c.union_slave.unwrap_or(c.num.wrapping_add(1));
        // Its first alternate setting with a bulk IN and a bulk OUT endpoint
        let data = ifs.iter().filter(|d| d.num == data_num && d.class == 0x0A).find_map(|d| {
            let i = d.eps.iter().find(|e| e.1 == 2 && e.0 & 0x80 != 0)?;
            let o = d.eps.iter().find(|e| e.1 == 2 && e.0 & 0x80 == 0)?;
            Some((d.alt, *i, *o))
        });
        let Some((alt, i, o)) = data else { continue };
        let notify = c.eps.iter().find(|e| e.1 == 3 && e.0 & 0x80 != 0).copied();
        out.push(NetFunc {
            kind,
            config_value: value,
            comm_iface: c.num,
            notify_ep: notify.map_or(0, |e| e.0),
            notify_mps: notify.map_or(0, |e| e.2),
            data_iface: data_num,
            data_alt: alt,
            ep_in: i.0,
            ep_out: o.0,
            mps_in: i.2.max(8),
            mps_out: o.2.max(8),
            mac_string: c.mac_string,
            max_segment: c.max_segment,
        });
    }
    out
}

/// Which function to use of those found in all configurations: ECM and NCM before RNDIS
/// (as Linux, whose RNDIS support is a fallback), unless `prefer` names one.
pub fn choose(found: &[NetFunc], prefer: Option<Kind>) -> Option<NetFunc> {
    if let Some(p) = prefer {
        if let Some(f) = found.iter().find(|f| f.kind == p) {
            return Some(*f);
        }
    }
    found.iter().find(|f| f.kind == Kind::Ncm).or_else(|| found.iter().find(|f| f.kind == Kind::Ecm)).or_else(|| found.first()).copied()
}

/// The MAC address in an `iMACAddress` string (12 hex digits).
pub fn mac_of_string(s: &[u8]) -> Option<[u8; 6]> {
    if s.len() < 12 {
        return None;
    }
    let hex = |c: u8| (c as char).to_digit(16).map(|v| v as u8);
    let mut mac = [0u8; 6];
    for (i, m) in mac.iter_mut().enumerate() {
        *m = hex(s[2 * i])? << 4 | hex(s[2 * i + 1])?;
    }
    Some(mac)
}

/// A string descriptor (UTF-16LE) as ASCII: its characters (bounded by its length byte).
pub fn string_ascii(d: &[u8]) -> Vec<u8> {
    let end = d.len().min(d.first().copied().unwrap_or(0) as usize);
    d.get(2..end).unwrap_or(&[]).chunks_exact(2).map(|c| if c[1] == 0 && (0x20..0x7F).contains(&c[0]) { c[0] } else { b'?' }).collect()
}

/// A usable MAC address: not all zeros, not multicast.
pub fn mac_ok(m: &[u8; 6]) -> bool {
    m != &[0; 6] && m[0] & 1 == 0
}

/// A locally administered address made from the device's location (an adapter that gives
/// none).
pub fn made_up_mac(seed: u32) -> [u8; 6] {
    let b = seed.to_le_bytes();
    [0x02, 0x48, b[0], b[1], b[2], b[3]]
}

/// Notification codes on the communication interface's interrupt endpoint (CDC 6.3).
pub const NOTIFY_NETWORK_CONNECTION: u8 = 0x00;

/// A CDC notification: `(code, wValue)` (8-byte header; bounded).
pub fn notification(d: &[u8]) -> Option<(u8, u16)> {
    (d.len() >= 8 && d[0] == 0xA1).then(|| (d[1], u16::from_le_bytes([d[2], d[3]])))
}
// wave16 GN end
