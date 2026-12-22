// w25-t begin (the whole file)
//! # `/dev/uhid`'s translation (Bluetooth step 2, group 25-T): pure parts
//!
//! The user-space HID device (`uhid`, Linux's `include/uapi/linux/uhid.h` ABI, written here
//! from that header's layout) lets bluetoothd's HID-over-GATT profile hand LE keyboards',
//! mice' and media remotes' reports to the kernel. Hydra has no HID core: a device's report
//! descriptor is read once (`UHID_CREATE2`) for a keyboard (the keyboard page's modifier
//! bits and key array, any report ID), a pointer and consumer keys (the USB driver's
//! parsers, `usb-driver/src/hid.rs`, shared by path), and each `UHID_INPUT2` report becomes
//! the input records the USB driver makes for the same report: set-1 scancodes for keys,
//! motion or absolute records for pointers. `uhid.rs` is the character device around it.
//! Kept free of kernel types so the host tests compile it (`tests/host-w25-t`).

use alloc::vec::Vec;

#[path = "../../../userland/drivers/usb-driver/src/hid.rs"]
#[allow(dead_code, missing_docs)]
pub mod hid;

/// Event types (`enum uhid_event_type`).
pub const UHID_DESTROY: u32 = 1;
/// `UHID_START`.
pub const UHID_START: u32 = 2;
/// `UHID_STOP`.
pub const UHID_STOP: u32 = 3;
/// `UHID_OPEN`.
pub const UHID_OPEN: u32 = 4;
/// `UHID_CLOSE`.
pub const UHID_CLOSE: u32 = 5;
/// `UHID_OUTPUT`.
pub const UHID_OUTPUT: u32 = 6;
/// `UHID_GET_REPORT`.
pub const UHID_GET_REPORT: u32 = 9;
/// `UHID_GET_REPORT_REPLY`.
pub const UHID_GET_REPORT_REPLY: u32 = 10;
/// `UHID_CREATE2`.
pub const UHID_CREATE2: u32 = 11;
/// `UHID_INPUT2`.
pub const UHID_INPUT2: u32 = 12;
/// `UHID_SET_REPORT`.
pub const UHID_SET_REPORT: u32 = 13;
/// `UHID_SET_REPORT_REPLY`.
pub const UHID_SET_REPORT_REPLY: u32 = 14;

/// `UHID_DATA_MAX`, `HID_MAX_DESCRIPTOR_SIZE`.
pub const DATA_MAX: usize = 4096;
/// `sizeof(struct uhid_event)` (packed: the type and the largest member, `create2_req`).
pub const EVENT_SIZE: usize = 4 + 128 + 64 + 64 + 2 + 2 + 4 + 4 + 4 + 4 + DATA_MAX;

/// `UHID_START`'s flags: the device numbers its feature, output, input reports.
pub const DEV_NUMBERED_FEATURE: u64 = 1;
/// `DEV_NUMBERED_OUTPUT`.
pub const DEV_NUMBERED_OUTPUT: u64 = 2;
/// `DEV_NUMBERED_INPUT`.
pub const DEV_NUMBERED_INPUT: u64 = 4;

/// Offsets in `create2_req` (after the type).
const C2_NAME: usize = 4;
const C2_RD_SIZE: usize = 4 + 256;
const C2_BUS: usize = C2_RD_SIZE + 2;
const C2_VENDOR: usize = C2_BUS + 2;
const C2_PRODUCT: usize = C2_VENDOR + 4;
const C2_RD_DATA: usize = C2_PRODUCT + 4 + 4 + 4;

/// Where a keyboard's keys are in its reports.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Keyboard {
    /// `report_id`.
    pub report_id: Option<u8>,
    /// Bit offset of the eight modifier bits (usages 0xE0..0xE7).
    pub mods: Option<u32>,
    /// Bit offset and count of the 8-bit key array.
    pub keys: Option<(u32, u32)>,
}

/// Reads a report descriptor for a keyboard: the first input report that has keyboard-page
/// fields (modifier bits, an array of key usages).
pub fn parse_keyboard(desc: &[u8]) -> Option<Keyboard> {
    #[derive(Clone, Copy, Default)]
    struct G {
        page: u32,
        size: u32,
        count: u32,
        id: u8,
    }
    let mut g = G::default();
    let mut stack: Vec<G> = Vec::new();
    let (mut umin, mut umax) = (None::<u32>, None::<u32>);
    let mut usages: Vec<u32> = Vec::new();
    let mut offsets: Vec<(u8, u32)> = Vec::new();
    let mut uses_ids = false;
    let mut found: Option<Keyboard> = None;
    let mut at = 0;
    while at < desc.len() {
        let prefix = desc[at];
        if prefix == 0xFE {
            at += 3 + *desc.get(at + 1)? as usize;
            continue;
        }
        let size = [0, 1, 2, 4][(prefix & 3) as usize];
        if at + 1 + size > desc.len() {
            break;
        }
        let raw = desc[at + 1..at + 1 + size].iter().rev().fold(0u32, |v, &b| v << 8 | b as u32);
        let (ty, tag) = ((prefix >> 2) & 3, prefix >> 4);
        at += 1 + size;
        match (ty, tag) {
            (0, 8) => {
                // Input
                let pos = match offsets.iter().position(|o| o.0 == g.id) {
                    Some(p) => p,
                    None => {
                        offsets.push((g.id, 0));
                        offsets.len() - 1
                    }
                };
                let off = offsets[pos].1;
                let bits = g.size.saturating_mul(g.count.min(64));
                let constant = raw & 1 != 0;
                let variable = raw & 2 != 0;
                let id = if uses_ids { Some(g.id) } else { None };
                if g.page == 7 && !constant {
                    let lo = umin.or(usages.first().map(|u| u & 0xFFFF)).unwrap_or(0);
                    let hi = umax.or(usages.last().map(|u| u & 0xFFFF)).unwrap_or(0);
                    let k = found.get_or_insert(Keyboard { report_id: id, mods: None, keys: None });
                    if k.report_id == id {
                        if variable && g.size == 1 && lo == 0xE0 && hi >= 0xE7 && k.mods.is_none() {
                            k.mods = Some(off);
                        } else if !variable && g.size == 8 && k.keys.is_none() {
                            k.keys = Some((off, g.count.min(16)));
                        }
                    }
                }
                offsets[pos].1 = off.saturating_add(bits);
                usages.clear();
                umin = None;
                umax = None;
            }
            (0, _) => {
                usages.clear();
                umin = None;
                umax = None;
            }
            (1, 0) => g.page = raw,
            (1, 7) => g.size = raw,
            (1, 8) => {
                g.id = raw as u8;
                uses_ids = true;
            }
            (1, 9) => g.count = raw,
            (1, 10) if stack.len() < 32 => stack.push(g), // (25-T review 1, m6: bounded)
            (1, 11) => g = stack.pop().unwrap_or_default(),
            (2, 0) => usages.push(if size == 4 { raw } else { g.page << 16 | raw }),
            (2, 1) => umin = Some(raw & 0xFFFF),
            (2, 2) => umax = Some(raw & 0xFFFF),
            _ => {}
        }
    }
    found.filter(|k| k.keys.is_some() || k.mods.is_some())
}

impl Keyboard {
    /// The report in boot form (modifiers, reserved, six keys), if it is this keyboard's.
    pub fn boot(&self, report: &[u8]) -> Option<[u8; 8]> {
        let data = match self.report_id {
            Some(id) if report.first() == Some(&id) => &report[1..],
            Some(_) => return None,
            None => report,
        };
        let byte_at = |bit: u32| -> Option<u8> {
            let (i, s) = ((bit / 8) as usize, bit % 8);
            let lo = *data.get(i)? as u16;
            let hi = data.get(i + 1).copied().unwrap_or(0) as u16;
            Some(((lo | hi << 8) >> s) as u8)
        };
        let mut b = [0u8; 8];
        if let Some(m) = self.mods {
            b[0] = byte_at(m)?;
        }
        if let Some((off, n)) = self.keys {
            let mut j = 2;
            for i in 0..n {
                let k = byte_at(off.saturating_add(8 * i))?;
                // (1..3: rollover and errors: the report says nothing about the keys)
                if (1..=3).contains(&k) {
                    return None;
                }
                if k != 0 && j < 8 {
                    b[j] = k;
                    j += 1;
                }
            }
        }
        Some(b)
    }
}

/// Bits of the input records (`[1, code, ..]` key, `[2, ..]` motion, `[3, ..]` absolute),
/// as the USB driver's.
pub type Rec = [u8; 8];

/// One user-space HID device.
pub struct Device {
    /// `name`.
    pub name: Vec<u8>,
    /// `bus`.
    pub bus: u16,
    /// `vendor`.
    pub vendor: u32,
    /// `product`.
    pub product: u32,
    /// `numbered`.
    pub numbered: bool,
    /// `keyboard`.
    pub keyboard: Option<Keyboard>,
    /// `pointer`.
    pub pointer: Option<hid::Layout>,
    /// `consumer`.
    pub consumer: Option<hid::Consumer>,
    keys: [u8; 8],
    media: Vec<u16>,
    /// `reports`.
    pub reports: u64,
}

impl Device {
    /// The device of a `UHID_CREATE2` event (`ev`: the bytes written).
    pub fn create2(ev: &[u8]) -> Result<Device, i64> {
        if ev.len() < C2_RD_DATA {
            return Err(-22);
        }
        let u16_at = |at: usize| u16::from_le_bytes([ev[at], ev[at + 1]]);
        let u32_at = |at: usize| u32::from_le_bytes([ev[at], ev[at + 1], ev[at + 2], ev[at + 3]]);
        let rd = u16_at(C2_RD_SIZE) as usize;
        if rd == 0 || rd > DATA_MAX || ev.len() < C2_RD_DATA + rd {
            return Err(-22);
        }
        let desc = &ev[C2_RD_DATA..C2_RD_DATA + rd];
        let name_end = ev[C2_NAME..C2_NAME + 128].iter().position(|&b| b == 0).unwrap_or(128);
        let numbered = has_report_ids(desc);
        Ok(Device {
            name: ev[C2_NAME..C2_NAME + name_end].to_vec(),
            bus: u16_at(C2_BUS),
            vendor: u32_at(C2_VENDOR),
            product: u32_at(C2_PRODUCT),
            numbered,
            keyboard: parse_keyboard(desc),
            pointer: hid::parse(desc),
            consumer: hid::parse_consumer(desc),
            keys: [0; 8],
            media: Vec::new(),
            reports: 0,
        })
    }

    /// `UHID_START`'s flags.
    pub fn start_flags(&self) -> u64 {
        if self.numbered {
            DEV_NUMBERED_FEATURE | DEV_NUMBERED_OUTPUT | DEV_NUMBERED_INPUT
        } else {
            0
        }
    }

    /// One input report: the records it makes.
    pub fn input(&mut self, report: &[u8]) -> Vec<Rec> {
        self.reports += 1;
        let mut out = Vec::new();
        if let Some(k) = self.keyboard {
            if let Some(cur) = k.boot(report) {
                let prev = self.keys;
                hid::keyboard_changes(&prev, &cur, |c| out.push([1, c, 0, 0, 0, 0, 0, 0]));
                self.keys = cur;
            }
        }
        if let Some(c) = self.consumer.as_ref() {
            if let Some(cur) = c.pressed(report) {
                let prev = core::mem::take(&mut self.media);
                hid::consumer_changes(&prev, &cur, |c| out.push([1, c, 0, 0, 0, 0, 0, 0]));
                self.media = cur;
            }
        }
        if let Some(p) = self.pointer.as_ref() {
            if let Some(r) = p.decode(report) {
                out.push(r);
            }
        }
        out
    }

    /// The device goes: every key it holds is let go.
    pub fn release_all(&mut self) -> Vec<Rec> {
        let mut out = Vec::new();
        let prev = self.keys;
        hid::keyboard_changes(&prev, &[0; 8], |c| out.push([1, c, 0, 0, 0, 0, 0, 0]));
        self.keys = [0; 8];
        let prev = core::mem::take(&mut self.media);
        hid::consumer_changes(&prev, &[], |c| out.push([1, c, 0, 0, 0, 0, 0, 0]));
        out
    }
}

/// Whether a descriptor uses report IDs.
pub fn has_report_ids(desc: &[u8]) -> bool {
    let mut at = 0;
    while at < desc.len() {
        let prefix = desc[at];
        if prefix == 0xFE {
            at += 3 + desc.get(at + 1).copied().unwrap_or(0) as usize;
            continue;
        }
        if prefix & 0xFC == 0x84 {
            return true;
        }
        at += 1 + [0, 1, 2, 4][(prefix & 3) as usize];
    }
    false
}

/// The type of an event written (its first four bytes).
pub fn event_type(ev: &[u8]) -> Option<u32> {
    (ev.len() >= 4).then(|| u32::from_le_bytes([ev[0], ev[1], ev[2], ev[3]]))
}

/// An `UHID_INPUT2` event's report.
pub fn input2(ev: &[u8]) -> Option<&[u8]> {
    if ev.len() < 6 {
        return None;
    }
    let n = u16::from_le_bytes([ev[4], ev[5]]) as usize;
    if n > DATA_MAX {
        return None;
    }
    ev.get(6..6 + n)
}

/// An event for the reader (`EVENT_SIZE` bytes): `ty` with its first eight payload bytes.
pub fn event(ty: u32, payload: &[u8]) -> Vec<u8> {
    let mut e = alloc::vec![0u8; EVENT_SIZE];
    e[..4].copy_from_slice(&ty.to_le_bytes());
    let n = payload.len().min(EVENT_SIZE - 4);
    e[4..4 + n].copy_from_slice(&payload[..n]);
    e
}
// w25-t end
