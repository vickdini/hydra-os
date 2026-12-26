// w28-s begin (the whole file)
//! The pure pieces of transfers one at a time (`MSG_USBDEV_XFER`, `xfer.rs`) and of
//! isochronous endpoints, with no controller access, so the host crate `tests/host-w28-s`
//! tests them (docs/usbfs.md):
//! - [`ep_extra`]: an endpoint's raw `wMaxPacketSize` (with the high-bandwidth bits) and its
//!   SuperSpeed companion descriptor;
//! - [`ep_context`]: the xHCI endpoint context words of a bulk, interrupt or isochronous
//!   endpoint (type, interval, Max Burst, Mult, Max ESIT Payload);
//! - [`iso_counts`]: an isochronous TD's Transfer Burst Count and Last Burst Packet Count;
//! - [`errno_of`]: a completion code as Linux's URB status;
//! - [`parse_xfer`] / [`reap_header`]: the window layout of a request and of a finished one;
//! - [`ring_next`]: the TRB after another on a transfer ring (the cancel's dequeue pointer).

use alloc::vec::Vec;

const DESC_INTERFACE: u8 = 4;
const DESC_ENDPOINT: u8 = 5;
const DESC_SS_COMPANION: u8 = 0x30;

/// What [`crate::udesc::EpDesc`] leaves out: the raw `wMaxPacketSize` (bits 11..12: extra
/// transactions per microframe of a high-speed periodic endpoint) and the SuperSpeed
/// companion's `bMaxBurst`, `bmAttributes` (Mult of an isochronous endpoint) and
/// `wBytesPerInterval`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct EpExtra {
    pub raw_mps: u16,
    pub ss_burst: u8,
    pub ss_attr: u8,
    pub ss_bytes: u16,
}

/// The extra fields of endpoint `addr` in interface `iface`, alternate `alt`, of configuration
/// `conf` (zero when not found; every length checked).
pub fn ep_extra(conf: &[u8], iface: u8, alt: u8, addr: u8) -> EpExtra {
    let mut inside = false;
    let mut found: Option<EpExtra> = None;
    let mut at = 0;
    while at + 2 <= conf.len() {
        let len = conf[at] as usize;
        if len < 2 || at + len > conf.len() {
            break;
        }
        let d = &conf[at..at + len];
        match d[1] {
            DESC_INTERFACE if len >= 9 => {
                if found.is_some() {
                    break;
                }
                inside = d[2] == iface && d[3] == alt;
            }
            DESC_ENDPOINT if len >= 7 => {
                if found.is_some() {
                    break;
                }
                if inside && d[2] == addr {
                    found = Some(EpExtra { raw_mps: u16::from_le_bytes([d[4], d[5]]), ..Default::default() });
                }
            }
            DESC_SS_COMPANION if len >= 6 => {
                if let Some(f) = found.as_mut() {
                    f.ss_burst = d[2].min(15);
                    f.ss_attr = d[3];
                    f.ss_bytes = u16::from_le_bytes([d[4], d[5]]);
                    break;
                }
            }
            _ => {}
        }
        at += len;
    }
    found.unwrap_or_default()
}

/// The xHCI Interval of a periodic endpoint (2^Interval x 125 us) from its `bInterval`, for
/// usb-driver's speed IDs (1 full, 2 low, 3 high, 4+ super). `kind` 1 isochronous, 3
/// interrupt. Full-speed isochronous and high/super-speed endpoints count `bInterval` as an
/// exponent (2^(bInterval-1) frames or microframes); full and low speed interrupt endpoints
/// in frames (1 ms = 8 x 125 us), rounded down to a power of two.
pub fn xhci_interval(speed: u32, kind: u8, binterval: u8) -> u32 {
    let fs_or_ls = speed == 1 || speed == 2;
    if kind == 3 && fs_or_ls {
        // (as the existing interrupt endpoints: log2 of bInterval x 8, 3..10)
        (31 - (binterval.max(1) as u32 * 8).leading_zeros()).clamp(3, 10)
    } else if fs_or_ls {
        binterval.clamp(1, 16) as u32 - 1 + 3
    } else {
        binterval.clamp(1, 16) as u32 - 1
    }
}

/// The endpoint context words an endpoint gets (dwords 0, 1 and 4; the dequeue pointer is
/// dwords 2..3).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EpCtx {
    pub dw0: u32,
    pub dw1: u32,
    pub dw4: u32,
    /// Max Burst Size (packets per burst - 1), for [`iso_counts`].
    pub max_burst: u32,
    /// Bytes per service interval (Max ESIT Payload).
    pub esit: u32,
}

/// The context of endpoint `addr` (`kind` 1 isochronous, 2 bulk, 3 interrupt) of a device at
/// `speed`, from its descriptor fields.
pub fn ep_context(speed: u32, kind: u8, addr: u8, binterval: u8, x: &EpExtra) -> EpCtx {
    let is_in = addr & 0x80 != 0;
    let mps = (x.raw_mps & 0x7FF).max(1) as u32;
    let (max_burst, mult) = if speed >= 4 {
        let mult = if kind == 1 { (x.ss_attr & 3) as u32 } else { 0 };
        (x.ss_burst as u32, mult)
    } else if speed == 3 && (kind == 1 || kind == 3) {
        // high-bandwidth: 1 or 2 more transactions per microframe (xHCI 6.2.3.4: Max Burst)
        (((x.raw_mps >> 11) & 3).min(2) as u32, 0)
    } else {
        (0, 0)
    };
    let esit = if kind == 2 {
        0
    } else if speed >= 4 && x.ss_bytes != 0 {
        x.ss_bytes as u32
    } else {
        mps * (max_burst + 1) * (mult + 1)
    };
    let ty = match (kind, is_in) {
        (1, false) => 1,
        (2, false) => 2,
        (3, false) => 3,
        (1, true) => 5,
        (2, true) => 6,
        _ => 7,
    };
    // Error Count: 3 retries, none for isochronous endpoints (xHCI 4.10.2.7)
    let cerr = if kind == 1 { 0 } else { 3 };
    let interval = if kind == 2 { 0 } else { xhci_interval(speed, kind, binterval) };
    let dw0 = mult << 8 | interval << 16 | (esit >> 16) << 24;
    let dw1 = cerr << 1 | ty << 3 | max_burst << 8 | mps << 16;
    // Average TRB Length: a packet's worth for periodic endpoints, 3 KiB for bulk (xHCI
    // 4.14.1.1's suggestions)
    let avg = if kind == 2 { 3072 } else { esit.clamp(1, 0xFFFF) };
    let dw4 = avg | (esit & 0xFFFF) << 16;
    EpCtx { dw0, dw1, dw4, max_burst, esit }
}

/// Transfer Burst Count and Last Burst Packet Count of an isochronous TD of `len` bytes on an
/// endpoint with packets of `mps` bytes and bursts of `max_burst + 1` packets (xHCI 4.11.2.3).
pub fn iso_counts(len: u32, mps: u32, max_burst: u32) -> (u32, u32) {
    let tdpc = len.div_ceil(mps.max(1)).max(1);
    let burst = max_burst + 1;
    let tbc = tdpc.div_ceil(burst) - 1;
    let r = tdpc % burst;
    let tlbpc = if r == 0 { burst - 1 } else { r - 1 };
    (tbc, tlbpc)
}

/// The control word of an isochronous TRB (type 5) of `len` bytes: TBC, TLBPC, Start
/// Isoch ASAP, ISP (IN), IOC, BEI (`quiet`: the event is written but raises no interrupt).
pub fn iso_trb_control(len: u32, mps: u32, max_burst: u32, is_in: bool, quiet: bool) -> u32 {
    let (tbc, tlbpc) = iso_counts(len, mps, max_burst);
    const TRB_ISOCH: u32 = 5;
    // (review 1: the fields masked: TBC is 2 bits, TLBPC 4; a packet longer than the
    // endpoint's interval payload is refused before this, `iso_packet_fits`)
    let mut c = TRB_ISOCH << 10 | (tbc & 3) << 7 | (tlbpc & 0xF) << 16 | 1 << 31 | 1 << 5;
    if is_in {
        c |= 1 << 2;
    }
    if quiet {
        c |= 1 << 9;
    }
    c
}

/// Whether an isochronous packet of `len` bytes fits endpoint's interval payload `esit`
/// (Max ESIT Payload: packet size x burst x mult; Linux's usbfs refuses longer packets with
/// `-EMSGSIZE`, and here a longer one would need more than TBC's 2 bits).
pub fn iso_packet_fits(len: u32, esit: u32) -> bool {
    len <= esit.max(1)
}

pub const EMSGSIZE: i64 = -90;

pub const EPIPE: i32 = -32;
pub const EPROTO: i32 = -71;
pub const EOVERFLOW: i32 = -75;
pub const EXDEV: i32 = -18;
pub const ECONNRESET: i32 = -104;
pub const EIO: i32 = -5;
pub const ENOSR: i32 = -63;
pub const ECOMM: i32 = -70;

/// A transfer event's completion code as a Linux URB status (0: done).
pub fn errno_of(code: u32) -> i32 {
    match code {
        1 | 13 => 0,       // success, short packet
        6 => EPIPE,        // stall
        3 => EOVERFLOW,    // babble
        4 => EPROTO,       // USB transaction error
        23 => EXDEV,       // missed service (isochronous)
        14 => ECOMM,       // ring underrun (an OUT stream ran dry)
        15 => ENOSR,       // ring overrun (an IN stream had no buffer)
        26 | 27 => ECONNRESET, // stopped (our own cancel)
        _ => EIO,
    }
}

/// A transfer request's fields (`MSG_USBDEV_XFER`'s arguments).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct XferReq {
    pub handle: u32,
    pub ep: u8,
    pub kind: u8,
    pub flags: u8,
    pub tag: u32,
    pub len: usize,
    pub off: usize,
    pub packets: usize,
}

/// The arguments as a request (no checks of the values).
pub fn parse_xfer(a: [u64; 4]) -> XferReq {
    XferReq {
        handle: a[0] as u32,
        ep: (a[0] >> 32) as u8,
        kind: (a[0] >> 40) as u8,
        flags: (a[0] >> 48) as u8,
        tag: a[1] as u32,
        len: (a[1] >> 32) as u32 as usize,
        off: a[2] as u32 as usize,
        packets: (a[2] >> 32) as u32 as usize,
    }
}

/// The arguments of a request (the inverse of [`parse_xfer`]; `args[3]` is 0).
pub fn xfer_args(r: &XferReq) -> [u64; 4] {
    [
        r.handle as u64 | (r.ep as u64) << 32 | (r.kind as u64) << 40 | (r.flags as u64) << 48,
        r.tag as u64 | (r.len as u64) << 32,
        r.off as u64 | (r.packets as u64) << 32,
        0,
    ]
}

/// The packet lengths of an isochronous request at `off` of window part `w`, and where its
/// data starts: `None` when they do not fit, a packet is empty, there are none or too many,
/// or their sum is not `len`.
pub fn iso_layout(w: &[u8], off: usize, packets: usize, len: usize, max_packets: usize) -> Option<(Vec<u32>, usize)> {
    if packets == 0 || packets > max_packets {
        return None;
    }
    let end = off.checked_add(packets * 4)?;
    let b = w.get(off..end)?;
    let lens: Vec<u32> = b.chunks_exact(4).map(|c| u32::from_le_bytes([c[0], c[1], c[2], c[3]])).collect();
    let total: u64 = lens.iter().map(|&l| l as u64).sum();
    if total != len as u64 {
        return None;
    }
    let data = (end + 3) & !3;
    Some((lens, data))
}

/// A finished transfer's record header. `actual`: bytes transferred; for an isochronous
/// record the bytes of data the record carries instead (IN: the transfer's whole length, OUT:
/// 0; review 1: the reader no longer needs to remember it), the packets say what came.
pub fn reap_header(tag: u32, status: i32, actual: u32, packets: u16, ep: u8, kind: u8) -> [u8; 16] {
    let mut h = [0u8; 16];
    h[0..4].copy_from_slice(&tag.to_le_bytes());
    h[4..8].copy_from_slice(&status.to_le_bytes());
    h[8..12].copy_from_slice(&actual.to_le_bytes());
    h[12..14].copy_from_slice(&packets.to_le_bytes());
    h[14] = ep;
    h[15] = kind;
    h
}

/// Bytes a finished transfer's record takes (header, packets, data; to a multiple of 4).
pub fn reap_record_len(packets: usize, data: usize) -> usize {
    (16 + packets * 8 + data + 3) & !3
}

/// One finished transfer as read back from the window (the kernel's side).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Reaped {
    pub tag: u32,
    pub status: i32,
    pub actual: u32,
    pub ep: u8,
    pub kind: u8,
    pub packets: Vec<(u32, i32)>,
    pub data: Vec<u8>,
}

/// The records of a reap reply (`records` of them in `w`). An isochronous record's `actual`
/// is the sum of its packets' (its header's field is the record's data length). Stops at the
/// first record that does not fit.
pub fn parse_reaped(w: &[u8], records: usize) -> Vec<Reaped> {
    let mut v = Vec::new();
    let mut at = 0usize;
    for _ in 0..records {
        let Some(h) = w.get(at..at + 16) else { break };
        let le32 = |b: &[u8], i: usize| u32::from_le_bytes([b[i], b[i + 1], b[i + 2], b[i + 3]]);
        let tag = le32(h, 0);
        let status = le32(h, 4) as i32;
        let actual = le32(h, 8);
        let np = u16::from_le_bytes([h[12], h[13]]) as usize;
        let (ep, kind) = (h[14], h[15]);
        let Some(pk) = w.get(at + 16..at + 16 + np * 8) else { break };
        let packets: Vec<(u32, i32)> = pk.chunks_exact(8).map(|c| (le32(c, 0), le32(c, 4) as i32)).collect();
        // (OUT records carry no data; IN: isochronous the header's length, else what came)
        let dlen = if ep & 0x80 == 0 { 0 } else { (actual as usize).min(w.len()) };
        let actual = if kind == 1 { packets.iter().map(|p| p.0).fold(0u32, |a, b| a.saturating_add(b)) } else { actual };
        let ds = at + 16 + np * 8;
        let Some(data) = w.get(ds..ds + dlen) else { break };
        v.push(Reaped { tag, status, actual, ep, kind, packets, data: data.to_vec() });
        at += reap_record_len(np, dlen);
    }
    v
}

/// The TRB after the one at index `i` of a transfer ring of `trbs` entries (the last a
/// link): its index and whether the cycle state toggles on the way (through the link).
pub fn ring_next(i: usize, trbs: usize) -> (usize, bool) {
    if i + 1 >= trbs - 1 {
        (0, true)
    } else {
        (i + 1, false)
    }
}

/// Whether the kernel's usbfs may send control request `req_type`/`req` (`len` data bytes)
/// to a device without a claim (Linux's usbfs lets any opener talk to the device itself):
/// the standard reads (`GET_STATUS`, `GET_DESCRIPTOR`, `GET_CONFIGURATION`) always; class
/// and vendor requests to the device while no other client (a native driver) has one of its
/// interfaces. Never to interfaces or endpoints (those need the claim), never longer than a
/// page.
///
/// Review 1: `others` counts the interfaces usb-driver drives itself (a headset's HID
/// buttons) as well; and a usbfs caller with claims of its own gets no class or vendor
/// request to the device while others hold interfaces ([`usbfs_shared_refused`]): a claimed
/// SCO interface of a Bluetooth controller must not let a program send HCI commands (class
/// requests to the device) under the native stack.
pub fn usbfs_device_request(req_type: u8, req: u8, len: usize, others: bool) -> bool {
    if len > 4096 || req_type & 0x1F != 0 {
        return false;
    }
    match (req_type >> 5) & 3 {
        0 => req_type & 0x80 != 0 && matches!(req, 0 | 6 | 8),
        1 | 2 => !others,
        _ => false,
    }
}

/// Whether usbfs (`owner_is_usbfs`) is refused control request `req_type` on a device whose
/// other interfaces others hold (`others`): class and vendor requests to the device itself.
pub fn usbfs_shared_refused(owner_is_usbfs: bool, req_type: u8, others: bool) -> bool {
    owner_is_usbfs && others && req_type & 0x1F == 0 && (req_type >> 5) & 3 != 0
}

/// Review 1 (headsets): which interfaces of a device usb-driver drives itself. A hub or a
/// disk is all its own (`whole`); HID interfaces it set up (`hid`) are its own, and when every
/// function is one of them the device is (`internal`); a composite device's other functions
/// (a headset's audio interfaces next to its HID buttons) stay claimable.
/// `funcs`: the configuration's interface numbers. Returns `(internal, native interfaces)`.
pub fn native_ifaces(whole: bool, funcs: &[u8], hid: &[u8]) -> (bool, Vec<u8>) {
    if whole {
        return (true, funcs.to_vec());
    }
    let native: Vec<u8> = funcs.iter().copied().filter(|f| hid.contains(f)).collect();
    let internal = !hid.is_empty() && funcs.iter().all(|f| hid.contains(f));
    (internal, native)
}

/// Whether a client may claim interface `iface` of a device (`internal`, `native` from
/// [`native_ifaces`]): `Err(errno)` when not (EPERM: the device is usb-driver's; EBUSY: the
/// interface is).
pub fn claim_check(internal: bool, native: &[u8], iface: u8) -> Result<(), i64> {
    if internal {
        return Err(-1);
    }
    if native.contains(&iface) {
        return Err(-16);
    }
    Ok(())
}

/// TRBs between the dequeue index `deq` and the enqueue index `enq` (the ring's live part).
pub fn ring_used(deq: usize, enq: usize, trbs: usize) -> usize {
    let usable = trbs - 1;
    (enq + usable - deq) % usable
}
// w28-s end
