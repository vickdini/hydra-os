// w24-t begin (the whole file)
//! The controller's USB function: the Bluetooth HCI interface (class e0, subclass 01,
//! protocol 01, alternate setting 0, as the Bluetooth core specification's USB transport
//! describes it) with its interrupt IN endpoint (events), bulk IN (ACL data from the
//! controller) and bulk OUT (ACL data to it). Commands go to the default control pipe
//! (class request to the device: `bmRequestType` 0x20, `bRequest` 0, `wValue` 0, `wIndex`
//! 0). The second interface (isochronous SCO audio) is not used yet. Written for Hydra;
//! every length is checked.

/// The HCI function found in a configuration descriptor.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Func {
    pub config_value: u8,
    pub iface: u8,
    pub ev_in: u8,
    pub ev_mps: u16,
    pub acl_in: u8,
    pub acl_out: u8,
    pub acl_mps: u16,
}

/// The setup packet of an HCI command of `len` bytes (as `MSG_USBDEV_CONTROL` takes it).
pub fn command_setup(len: u16) -> u64 {
    0x20 | (len as u64) << 48
}

/// The first interface of class e0/01/01 (alternate 0) with an interrupt IN, a bulk IN and
/// a bulk OUT endpoint in configuration descriptor `c` (a whole `GET_DESCRIPTOR`).
pub fn find(c: &[u8]) -> Option<Func> {
    if c.len() < 9 || c[1] != 2 {
        return None;
    }
    let config_value = c[5];
    let total = (u16::from_le_bytes([c[2], c[3]]) as usize).min(c.len());
    let mut at = 0usize;
    let mut cur: Option<Func> = None;
    let mut best: Option<Func> = None;
    let finish = |f: Option<Func>, best: &mut Option<Func>| {
        if let Some(f) = f {
            if best.is_none() && f.ev_in != 0 && f.acl_in != 0 && f.acl_out != 0 {
                *best = Some(f);
            }
        }
    };
    while at + 2 <= total {
        let len = c[at] as usize;
        if len < 2 || at + len > total {
            break;
        }
        let d = &c[at..at + len];
        match d[1] {
            4 if len >= 9 => {
                finish(cur.take(), &mut best);
                if d[3] == 0 && d[5] == 0xe0 && d[6] == 0x01 && d[7] == 0x01 {
                    cur = Some(Func { config_value, iface: d[2], ..Func::default() });
                }
            }
            5 if len >= 7 => {
                if let Some(f) = cur.as_mut() {
                    let (addr, attr) = (d[2], d[3] & 3);
                    let mps = u16::from_le_bytes([d[4], d[5]]) & 0x7ff;
                    let input = addr & 0x80 != 0;
                    if attr == 3 && input && f.ev_in == 0 {
                        f.ev_in = addr;
                        f.ev_mps = mps;
                    } else if attr == 2 && input && f.acl_in == 0 {
                        f.acl_in = addr;
                        f.acl_mps = mps;
                    } else if attr == 2 && !input && f.acl_out == 0 {
                        f.acl_out = addr;
                    }
                }
            }
            _ => {}
        }
        at += len;
    }
    finish(cur.take(), &mut best);
    best
}

// w27-f begin
/// Why [`find`] found no HCI function in configuration descriptor `c`: one line for the log
/// and the status (the descriptor's length, its interfaces with class and endpoint counts).
pub fn why_not(c: &[u8]) -> alloc::string::String {
    use alloc::format;
    use alloc::string::String;
    if c.len() < 9 || c[1] != 2 {
        return format!("not a configuration descriptor ({} bytes read{})", c.len(), if c.len() >= 2 { format!(", type {}", c[1]) } else { String::new() });
    }
    let total = u16::from_le_bytes([c[2], c[3]]) as usize;
    let mut s = format!("no interface e0/01/01 with interrupt IN, bulk IN and bulk OUT endpoints ({} of {} bytes read; interfaces:", c.len(), total);
    let end = total.min(c.len());
    let mut at = 0usize;
    let mut cur: Option<(u8, u8, [u8; 3], u8)> = None;
    let mut n = 0;
    let flush = |s: &mut String, cur: &mut Option<(u8, u8, [u8; 3], u8)>| {
        if let Some((i, alt, cl, eps)) = cur.take() {
            s.push_str(&format!(" {}/{} {:02x}/{:02x}/{:02x} {} ep", i, alt, cl[0], cl[1], cl[2], eps));
        }
    };
    while at + 2 <= end {
        let len = c[at] as usize;
        if len < 2 || at + len > end {
            s.push_str(&format!(" [bad descriptor at byte {}]", at));
            break;
        }
        let d = &c[at..at + len];
        if d[1] == 4 && len >= 9 {
            flush(&mut s, &mut cur);
            cur = Some((d[2], d[3], [d[5], d[6], d[7]], 0));
            n += 1;
        } else if d[1] == 5 {
            if let Some(x) = cur.as_mut() {
                x.3 += 1;
            }
        }
        at += len;
    }
    flush(&mut s, &mut cur);
    if n == 0 {
        s.push_str(" none");
    }
    s.push(')');
    s
}
// w27-f end
// w24-t end
