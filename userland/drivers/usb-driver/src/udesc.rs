// wave16 GN begin (the whole file)
//! The pure pieces of the USB device protocol (`MSG_USBDEV_*`, `usbdev.rs`), with no
//! controller access, so the host crate `tests/host-w16-n` tests them:
//! - [`find_alt`]: an interface's alternate setting and its endpoints in a configuration
//!   descriptor (every length checked: a hostile device's descriptors cannot make it read
//!   out of bounds);
//! - [`control_allowed`]: which control requests a client may send to a device it claimed;
//! - [`out_entries`]: the bulk OUT batch layout of the window;
//! - [`in_record`]: the header of a finished IN transfer in the window;
//! - [`modeswitch`]: the USB IDs that start as a "CD-ROM" holding the Windows driver and
//!   become a network adapter after an eject, and [`EJECT_CBWS`], the messages
//!   `usb_modeswitch -K` (StandardEject) sends for it;
//! - [`pow2_buffer`]: transfer buffer sizes that never cross a 64 KiB boundary.

use alloc::vec::Vec;

const DESC_CONFIG: u8 = 2;
const DESC_INTERFACE: u8 = 4;
const DESC_ENDPOINT: u8 = 5;

/// An endpoint descriptor's fields.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EpDesc {
    /// Address (bit 7: IN).
    pub addr: u8,
    /// Transfer type: 0 control, 1 isochronous, 2 bulk, 3 interrupt.
    pub kind: u8,
    /// Largest packet (bits 0..10).
    pub mps: u16,
    pub interval: u8,
}

/// An interface's alternate setting found in a configuration.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Alt {
    pub class: u8,
    pub subclass: u8,
    pub protocol: u8,
    pub eps: Vec<EpDesc>,
    /// The interface has more than one alternate setting (`SET_INTERFACE` selects one).
    pub has_alternates: bool,
}

/// `bConfigurationValue` of configuration descriptor `conf` (0 if it is not one).
pub fn config_value(conf: &[u8]) -> u8 {
    if conf.len() >= 9 && conf[1] == DESC_CONFIG {
        conf[5]
    } else {
        0
    }
}

/// Interface `iface`, alternate setting `alt`, of configuration `conf`.
pub fn find_alt(conf: &[u8], iface: u8, alt: u8) -> Option<Alt> {
    let mut found: Option<Alt> = None;
    let mut alts = 0;
    let mut inside = false;
    let mut at = 0;
    while at + 2 <= conf.len() {
        let len = conf[at] as usize;
        if len < 2 || at + len > conf.len() {
            break;
        }
        let d = &conf[at..at + len];
        match d[1] {
            DESC_INTERFACE if len >= 9 => {
                inside = false;
                if d[2] == iface {
                    alts += 1;
                    if d[3] == alt && found.is_none() {
                        found = Some(Alt { class: d[5], subclass: d[6], protocol: d[7], eps: Vec::new(), has_alternates: false });
                        inside = true;
                    }
                }
            }
            DESC_ENDPOINT if inside && len >= 7 => {
                if let Some(f) = found.as_mut() {
                    // (at most 30 endpoints: the DCIs)
                    if f.eps.len() < 30 && d[2] & 0x0F != 0 {
                        f.eps.push(EpDesc { addr: d[2], kind: d[3] & 3, mps: u16::from_le_bytes([d[4], d[5]]) & 0x7FF, interval: d[6] });
                    }
                }
            }
            _ => {}
        }
        at += len;
    }
    let mut f = found?;
    f.has_alternates = alts > 1;
    Some(f)
}

/// The controller's Device Context Index of endpoint address `addr`.
pub fn dci_of(addr: u8) -> u32 {
    (addr as u32 & 0xF) * 2 + (addr >> 7) as u32
}

/// The fields of a setup packet (as the protocol carries it, a little-endian u64).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Setup {
    pub req_type: u8,
    pub req: u8,
    pub value: u16,
    pub index: u16,
    pub len: u16,
}

impl Setup {
    pub fn of(w: u64) -> Setup {
        let b = w.to_le_bytes();
        Setup { req_type: b[0], req: b[1], value: u16::from_le_bytes([b[2], b[3]]), index: u16::from_le_bytes([b[4], b[5]]), len: u16::from_le_bytes([b[6], b[7]]) }
    }
}

/// Largest control data stage (the device's control buffer).
pub const CONTROL_MAX: usize = 4096;

/// Whether a client that claimed interfaces `ifaces` (with endpoints `eps`) of a device may
/// send it request `s`:
/// - standard requests to the device: only `GET_STATUS`, `GET_DESCRIPTOR` and
///   `GET_CONFIGURATION` (never `SET_ADDRESS`, `SET_CONFIGURATION`, `SET_FEATURE`: usb-driver
///   keeps the device's address and configuration);
/// - standard requests to an interface: its own interfaces, never `SET_INTERFACE` (the claim
///   selects the alternate setting, with the controller's endpoints);
/// - standard requests to an endpoint (`CLEAR_FEATURE(ENDPOINT_HALT)`, `GET_STATUS`): its own
///   endpoints;
/// - class and vendor requests: to the device (the Realtek chips' register access), to its
///   own interfaces and endpoints;
/// - nothing to "other" recipients, nothing longer than [`CONTROL_MAX`].
pub fn control_allowed(s: &Setup, ifaces: &[u8], eps: &[u8]) -> bool {
    if s.len as usize > CONTROL_MAX {
        return false;
    }
    let recipient = s.req_type & 0x1F;
    let kind = (s.req_type >> 5) & 3;
    let low = s.index as u8;
    match (kind, recipient) {
        (0, 0) => matches!(s.req, 0 | 6 | 8),
        (0, 1) => s.req != 11 && ifaces.contains(&low),
        (0, 2) => eps.contains(&low),
        (1 | 2, 0) => true,
        (1 | 2, 1) => ifaces.contains(&low),
        (1 | 2, 2) => eps.contains(&low),
        _ => false,
    }
}

// w26-d begin
/// The printer class's `GET_DEVICE_ID` (bmRequestType 0xA1, bRequest 0) names its interface
/// in the index's high byte (the low byte is the alternate setting): allowed to the client of
/// that interface when it is a printer interface (class 7). `classes[i]` is `ifaces[i]`'s.
pub fn printer_request(s: &Setup, ifaces: &[u8], classes: &[u8]) -> bool {
    s.req_type == 0xA1 && s.req == 0 && (s.len as usize) <= CONTROL_MAX && ifaces.iter().zip(classes).any(|(&i, &c)| c == 7 && i == (s.index >> 8) as u8)
}
// w26-d end

// w24-t begin: composite devices (the RTL8821CU's Bluetooth and Wi-Fi halves)
/// A function of a device: an interface's alternate setting 0 in its first configuration.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Func {
    pub iface: u8,
    pub class: u8,
    pub subclass: u8,
    pub protocol: u8,
    /// It has bulk or interrupt endpoints (a driver claims it; an isochronous-only or
    /// endpoint-less interface, like Bluetooth's SCO audio one, does not count).
    pub data: bool,
}

/// The functions of configuration `conf` (at most 32; every length checked).
pub fn functions(conf: &[u8]) -> Vec<Func> {
    let mut v: Vec<Func> = Vec::new();
    let total = if conf.len() >= 4 && conf[1] == DESC_CONFIG { (u16::from_le_bytes([conf[2], conf[3]]) as usize).min(conf.len()) } else { return v };
    let mut at = 0;
    let mut cur: Option<usize> = None;
    while at + 2 <= total {
        let len = conf[at] as usize;
        if len < 2 || at + len > total {
            break;
        }
        let d = &conf[at..at + len];
        match d[1] {
            DESC_INTERFACE if len >= 9 => {
                cur = None;
                if d[3] == 0 && v.len() < 32 && !v.iter().any(|f| f.iface == d[2]) {
                    v.push(Func { iface: d[2], class: d[5], subclass: d[6], protocol: d[7], data: false });
                    cur = Some(v.len() - 1);
                }
            }
            DESC_ENDPOINT if len >= 7 => {
                if let Some(i) = cur {
                    if matches!(d[3] & 3, 2 | 3) {
                        v[i].data = true;
                    }
                }
            }
            _ => {}
        }
        at += len;
    }
    v
}

/// Whether a device with functions `funcs` counts as claimed (`USBDEV_F_CLAIMED`) with
/// interfaces `claimed` taken: every function with data endpoints is (so a composite
/// device stays open to the driver of its other half); a device whose functions are not
/// known: any claim.
pub fn all_claimed(funcs: &[Func], claimed: &[u8]) -> bool {
    if claimed.is_empty() {
        return false;
    }
    let data: Vec<u8> = funcs.iter().filter(|f| f.data).map(|f| f.iface).collect();
    data.is_empty() || data.iter().all(|i| claimed.contains(i))
}

/// Whether a device with functions `funcs` has a Bluetooth HCI interface (e0/01/01).
pub fn has_bt(funcs: &[Func]) -> bool {
    funcs.iter().any(|f| f.class == 0xE0 && f.subclass == 0x01 && f.protocol == 0x01 && f.data)
}

/// [`control_allowed`] on a device whose interfaces several clients claimed (`shared`):
/// class and vendor requests to the device itself (which name no interface) go only to the
/// half they belong to: class requests (the Bluetooth HCI commands) from a client owning an
/// interface of a standard class (not ff), vendor requests (the Realtek Wi-Fi registers) from
/// one owning a vendor-specific (ff) interface. `classes`: the classes of the caller's
/// interfaces.
pub fn control_allowed_shared(s: &Setup, ifaces: &[u8], eps: &[u8], classes: &[u8], shared: bool) -> bool {
    if !control_allowed(s, ifaces, eps) {
        return false;
    }
    let (kind, recipient) = ((s.req_type >> 5) & 3, s.req_type & 0x1F);
    if !shared || recipient != 0 {
        return true;
    }
    match kind {
        1 => classes.iter().any(|&c| c != 0xFF),
        2 => classes.contains(&0xFF),
        _ => true,
    }
}
// w24-t end

/// The entries of a bulk OUT batch in window `w` (`count` of them: `u32 length`, the bytes,
/// the next at a multiple of 4): `(offset, length)` each; stops at the first that does not
/// fit the window or is longer than `max`.
pub fn out_entries(w: &[u8], count: usize, max: usize) -> Vec<(usize, usize)> {
    let mut v = Vec::new();
    let mut at = 0usize;
    for _ in 0..count {
        let Some(h) = w.get(at..at + 4) else { break };
        let len = u32::from_le_bytes([h[0], h[1], h[2], h[3]]) as usize;
        if len > max || at + 4 + len > w.len() {
            break;
        }
        v.push((at + 4, len));
        at = (at + 4 + len + 3) & !3;
    }
    v
}

/// Bytes of a finished IN transfer's header in the window.
pub const IN_HEADER: usize = 12;

/// The header of a finished IN transfer: handle, endpoint, status, length.
pub fn in_record(handle: u32, ep: u8, status: u8, len: u32) -> [u8; IN_HEADER] {
    let mut b = [0u8; IN_HEADER];
    b[0..4].copy_from_slice(&handle.to_le_bytes());
    b[4] = ep;
    b[5] = status;
    b[8..12].copy_from_slice(&len.to_le_bytes());
    b
}

/// Where the record after one of `len` bytes at `at` starts.
pub fn next_record(at: usize, len: usize) -> usize {
    (at + IN_HEADER + len + 3) & !3
}

/// The size of a transfer buffer for transfers of up to `size` bytes: a power of two (so
/// buffers aligned to it never cross a 64 KiB boundary, which one TRB must not), at least 512.
pub fn pow2_buffer(size: usize) -> usize {
    size.clamp(512, 65536).next_power_of_two()
}

/// w27-f: the transfer (and buffer) size of an IN queue's transfers on an endpoint with
/// packets of `mps` bytes, asked for `size`. Interrupt endpoints (`interrupt`) may have
/// transfers as small as one packet: a transfer of several packets ends only at a short
/// packet, so an HCI event of exactly a multiple of 16 bytes on the RTL8821CU's event
/// endpoint (no zero-length packet follows it) stayed in its transfer until the next event
/// (Linux's btusb queues one packet per transfer for the same reason). Bulk queues keep at
/// least 512 bytes. The length is a whole number of packets (review 1: a power of two above
/// a 10-byte packet size made a 16-byte transfer of two packets); the buffers themselves are
/// [`in_stride`] apart.
pub fn in_buffer(size: usize, mps: usize, interrupt: bool) -> usize {
    if interrupt {
        let mps = mps.clamp(1, 1024 * 3);
        let packets = size.max(1).div_ceil(mps).clamp(1, 65536 / mps);
        packets * mps
    } else {
        pow2_buffer(size.max(mps))
    }
}

/// w27-f review 1: the distance between an IN queue's buffers for transfers of `len` bytes:
/// a power of two, so that buffers aligned to it never cross a 64 KiB boundary (xHCI).
pub fn in_stride(len: usize) -> usize {
    len.clamp(8, 65536).next_power_of_two()
}

/// Devices that start as a USB "CD-ROM" with their Windows driver and switch to their real
/// function after a SCSI eject (`usb_modeswitch -K`, usb-modeswitch-data's `StandardEject=1`
/// entries for Realtek Wi-Fi: `0bda:1a2b` (RTL8821CU / RTL8811CU sticks, also D-Link
/// DWA-171) and `0bda:a192` (RTL8192FU)).
pub fn modeswitch(vendor: u16, product: u16) -> bool {
    matches!((vendor, product), (0x0BDA, 0x1A2B) | (0x0BDA, 0xA192))
}

/// The Bulk-Only command blocks `usb_modeswitch -K` sends, in order (usb_modeswitch 2.6.2,
/// `StandardEject`): PREVENT ALLOW MEDIUM REMOVAL (allow) and START STOP UNIT (eject) to
/// LUN 0, then the same to LUN 1. Each is followed by reading the 13-byte status.
pub const EJECT_CBWS: [&str; 4] = [
    "5553424387654321000000000000061e000000000000000000000000000000",
    "5553424397654321000000000000061b000000020000000000000000000000",
    "5553424387654321000000000001061e000000000000000000000000000000",
    "5553424397654321000000000001061b000000020000000000000000000000",
];

/// A hex string as bytes (31 for each of [`EJECT_CBWS`]).
pub fn hex_bytes(s: &str) -> Vec<u8> {
    let d = |c: u8| (c as char).to_digit(16).unwrap_or(0) as u8;
    s.as_bytes().chunks_exact(2).map(|p| d(p[0]) << 4 | d(p[1])).collect()
}

/// `(off, off + len)`, if that fits in a window of `size` bytes (a client's offset is not
/// trusted to be small: no overflow, no wrap).
pub fn span(off: u64, len: usize, size: usize) -> Option<(usize, usize)> {
    let off = usize::try_from(off).ok()?;
    let end = off.checked_add(len)?;
    (end <= size).then_some((off, end))
}
// wave16 GN end

// w30-u begin: whole configuration descriptors (review 2: a webcam's many formats and frames
// run past 4 KiB, and a configuration cut there lost its alternates: "no camera")
/// Longest configuration descriptor read (`wTotalLength` is 16 bits).
pub const CONFIG_MAX: usize = 65535;
/// Pages of the buffer for configurations longer than a page: twice the longest, so a part
/// of it never crossing a 64 KiB boundary (which one TRB must not) holds it ([`long_at`]).
pub const LONG_PAGES: usize = 32;

/// `wTotalLength` of a configuration descriptor's first bytes (0: too short, not one).
pub fn config_total(head: &[u8]) -> usize {
    if head.len() < 4 || head[1] != DESC_CONFIG {
        return 0;
    }
    (u16::from_le_bytes([head[2], head[3]]) as usize).min(CONFIG_MAX)
}

/// Where in a buffer of `size` bytes at physical address `phys` a transfer of `len` bytes
/// starts so that it crosses no 64 KiB boundary (`None`: it does not fit). A buffer of
/// twice `len` (at most 64 KiB) always has such a place: if a boundary falls within its
/// first `len` bytes, the boundary itself is one.
pub fn long_at(phys: u64, size: usize, len: usize) -> Option<usize> {
    if len == 0 || len > 65536 || len > size {
        return (len == 0).then_some(0);
    }
    let cross = |p: u64| (p >> 16) != ((p + len as u64 - 1) >> 16);
    if !cross(phys) {
        return Some(0);
    }
    let next = (phys | 0xFFFF) + 1;
    let off = (next - phys) as usize;
    (off + len <= size).then_some(off)
}
// w30-u end
