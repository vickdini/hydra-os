//! The adapter's USB function: the vendor-specific interface Linux rtw88 binds to
//! (`USB_DEVICE_AND_INTERFACE_INFO(.., 0xff, 0xff, 0xff)`) and its endpoints in descriptor
//! order (`rtw_usb_parse`: the bulk IN endpoint, up to four bulk OUT endpoints; the
//! interrupt IN endpoint is not used). Written for Hydra; every length is checked.

/// The Wi-Fi function found in a configuration descriptor.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Func {
    pub config_value: u8,
    pub iface: u8,
    pub bulk_in: u8,
    pub bulk_in_mps: u16,
    pub bulk_out: [u8; 4],
    pub bulk_out_mps: [u16; 4],
    pub n_out: usize,
}

/// The first interface of class ff/ff/ff (alternate 0) with a bulk IN and 2..=4 bulk OUT
/// endpoints in configuration descriptor `c` (a whole `GET_DESCRIPTOR(CONFIGURATION)`).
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
            if best.is_none() && f.bulk_in != 0 && (2..=4).contains(&f.n_out) {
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
                if d[3] == 0 && d[5] == 0xff && d[6] == 0xff && d[7] == 0xff {
                    cur = Some(Func { config_value, iface: d[2], ..Func::default() });
                }
            }
            5 if len >= 7 => {
                if let Some(f) = cur.as_mut() {
                    let (addr, attr) = (d[2], d[3] & 3);
                    let mps = u16::from_le_bytes([d[4], d[5]]) & 0x7ff;
                    if attr == 2 && addr & 0x80 != 0 && f.bulk_in == 0 {
                        f.bulk_in = addr;
                        f.bulk_in_mps = mps;
                    } else if attr == 2 && addr & 0x80 == 0 && f.n_out < 4 {
                        f.bulk_out[f.n_out] = addr;
                        f.bulk_out_mps[f.n_out] = mps;
                        f.n_out += 1;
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
