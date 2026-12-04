//! EDID (VESA E-EDID 1.3/1.4 and the CTA-861 extension) to display modes with full
//! timings: the detailed timing descriptors of block 0 and of CTA extension blocks, plus
//! the established and standard timings that match a VESA DMT mode of [`DMT`] (whose
//! timings are the published DMT/CTA values).

use alloc::vec::Vec;

/// A display mode: pixel clock and the horizontal/vertical timings (counts in pixels and
/// lines, as DRM's `drm_mode_modeinfo`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Mode {
    /// Pixel clock in kHz.
    pub clock: u32,
    pub hdisplay: u16,
    pub hsync_start: u16,
    pub hsync_end: u16,
    pub htotal: u16,
    pub vdisplay: u16,
    pub vsync_start: u16,
    pub vsync_end: u16,
    pub vtotal: u16,
    /// Positive horizontal sync.
    pub phsync: bool,
    /// Positive vertical sync.
    pub pvsync: bool,
    /// The monitor marks it preferred (the first detailed timing).
    pub preferred: bool,
}

impl Mode {
    /// Refresh rate in mHz.
    pub fn refresh_mhz(&self) -> u32 {
        let t = self.htotal as u64 * self.vtotal as u64;
        if t == 0 {
            return 0;
        }
        ((self.clock as u64 * 1_000_000 + t / 2) / t) as u32
    }

    /// Whether the timings make sense (ordered, non-zero).
    pub fn sane(&self) -> bool {
        self.clock > 0
            && self.hdisplay > 0
            && self.hdisplay <= self.hsync_start
            && self.hsync_start < self.hsync_end
            && self.hsync_end <= self.htotal
            && self.vdisplay > 0
            && self.vdisplay <= self.vsync_start
            && self.vsync_start < self.vsync_end
            && self.vsync_end <= self.vtotal
    }

    /// Same picture and timings (ignoring the preferred mark).
    pub fn same_timing(&self, o: &Mode) -> bool {
        let mut a = *self;
        let mut b = *o;
        a.preferred = false;
        b.preferred = false;
        a == b
    }
}

/// A DMT/CTA mode: (width, height, refresh Hz, clock kHz, h sync start, h sync end, h
/// total, v sync start, v sync end, v total, +hsync, +vsync).
type Dmt = (u16, u16, u16, u32, u16, u16, u16, u16, u16, u16, bool, bool);

/// The DMT/CTA modes established and standard timings are matched against.
pub const DMT: &[Dmt] = &[
    (640, 480, 60, 25175, 656, 752, 800, 490, 492, 525, false, false),
    (800, 600, 60, 40000, 840, 968, 1056, 601, 605, 628, true, true),
    (1024, 768, 60, 65000, 1048, 1184, 1344, 771, 777, 806, false, false),
    (1280, 720, 60, 74250, 1390, 1430, 1650, 725, 730, 750, true, true),
    (1280, 800, 60, 83500, 1352, 1480, 1680, 803, 809, 831, false, true),
    (1280, 1024, 60, 108000, 1328, 1440, 1688, 1025, 1028, 1066, true, true),
    (1360, 768, 60, 85500, 1424, 1536, 1792, 771, 777, 795, true, true),
    (1440, 900, 60, 106500, 1520, 1672, 1904, 903, 909, 934, false, true),
    (1600, 900, 60, 108000, 1624, 1704, 1800, 901, 904, 1000, true, true),
    (1680, 1050, 60, 146250, 1784, 1960, 2240, 1053, 1059, 1089, false, true),
    (1920, 1080, 60, 148500, 2008, 2052, 2200, 1084, 1089, 1125, true, true),
];

fn dmt_mode(d: &Dmt) -> Mode {
    Mode {
        clock: d.3,
        hdisplay: d.0,
        hsync_start: d.4,
        hsync_end: d.5,
        htotal: d.6,
        vdisplay: d.1,
        vsync_start: d.7,
        vsync_end: d.8,
        vtotal: d.9,
        phsync: d.10,
        pvsync: d.11,
        preferred: false,
    }
}

/// The DMT mode `w` x `h` at about `hz`.
pub fn dmt(w: u16, h: u16, hz: u16) -> Option<Mode> {
    DMT.iter().find(|d| d.0 == w && d.1 == h && d.2.abs_diff(hz) <= 1).map(dmt_mode)
}

/// Whether `e` starts with a valid EDID block 0 (header and checksum).
pub fn valid(e: &[u8]) -> bool {
    e.len() >= 128 && e[..8] == [0, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0] && e[..128].iter().fold(0u8, |a, x| a.wrapping_add(*x)) == 0
}

/// One 18-byte detailed timing descriptor (`None` for other descriptors, interlaced or
/// broken timings).
pub fn detailed(d: &[u8]) -> Option<Mode> {
    if d.len() < 18 {
        return None;
    }
    let clock = u16::from_le_bytes([d[0], d[1]]) as u32 * 10;
    if clock == 0 {
        return None;
    }
    let ha = d[2] as u16 | ((d[4] as u16 & 0xF0) << 4);
    let hb = d[3] as u16 | ((d[4] as u16 & 0x0F) << 8);
    let va = d[5] as u16 | ((d[7] as u16 & 0xF0) << 4);
    let vb = d[6] as u16 | ((d[7] as u16 & 0x0F) << 8);
    let hso = d[8] as u16 | ((d[11] as u16 & 0xC0) << 2);
    let hsw = d[9] as u16 | ((d[11] as u16 & 0x30) << 4);
    let vso = (d[10] as u16 >> 4) | ((d[11] as u16 & 0x0C) << 2);
    let vsw = (d[10] as u16 & 0x0F) | ((d[11] as u16 & 0x03) << 4);
    let flags = d[17];
    if flags & 0x80 != 0 {
        return None; // interlaced
    }
    // Digital separate sync (bits 4:3 = 11): bit 2 vertical, bit 1 horizontal polarity
    let (ph, pv) = if flags & 0x18 == 0x18 { (flags & 0x02 != 0, flags & 0x04 != 0) } else { (false, false) };
    let m = Mode {
        clock,
        hdisplay: ha,
        hsync_start: ha + hso,
        hsync_end: ha + hso + hsw,
        htotal: ha + hb,
        vdisplay: va,
        vsync_start: va + vso,
        vsync_end: va + vso + vsw,
        vtotal: va + vb,
        phsync: ph,
        pvsync: pv,
        preferred: false,
    };
    m.sane().then_some(m)
}

/// Every mode of EDID `e` (all its blocks), the preferred (first detailed) one first,
/// without duplicates; modes above `max_clock` kHz left out.
pub fn modes(e: &[u8], max_clock: u32) -> Vec<Mode> {
    let mut out: Vec<Mode> = Vec::new();
    if !valid(e) {
        return out;
    }
    let push = |m: Mode, out: &mut Vec<Mode>| {
        if m.clock <= max_clock && !out.iter().any(|o| o.same_timing(&m)) {
            out.push(m);
        }
    };
    for i in 0..4 {
        if let Some(mut m) = detailed(&e[54 + 18 * i..72 + 18 * i]) {
            m.preferred = out.is_empty();
            push(m, &mut out);
        }
    }
    // CTA-861 extensions: their detailed timings
    for b in 1..=(e[126] as usize) {
        let blk = match e.get(128 * b..128 * (b + 1)) {
            Some(x) => x,
            None => break,
        };
        if blk[0] != 0x02 {
            continue;
        }
        let start = blk[2] as usize;
        if start < 4 {
            continue;
        }
        let mut o = start;
        while o + 18 <= 127 {
            if let Some(m) = detailed(&blk[o..o + 18]) {
                push(m, &mut out);
            }
            o += 18;
        }
    }
    // Established timings I/II
    let est: [(usize, u8, u16, u16, u16); 4] = [(35, 0x20, 640, 480, 60), (35, 0x01, 800, 600, 60), (36, 0x08, 1024, 768, 60), (36, 0x01, 1280, 1024, 75)];
    for (byte, bit, w, h, hz) in est {
        if e[byte] & bit != 0 {
            if let Some(m) = dmt(w, h, hz) {
                push(m, &mut out);
            }
        }
    }
    // Standard timings
    for i in 0..8 {
        let (b0, b1) = (e[38 + 2 * i], e[39 + 2 * i]);
        if b0 <= 1 && b1 <= 1 {
            continue;
        }
        let w = (b0 as u16 + 31) * 8;
        let h = match b1 >> 6 {
            0 => {
                if e[18] == 1 && e[19] < 3 {
                    w
                } else {
                    w * 10 / 16
                }
            }
            1 => w * 3 / 4,
            2 => w * 4 / 5,
            _ => w * 9 / 16,
        };
        let hz = (b1 & 0x3F) as u16 + 60;
        if let Some(m) = dmt(w, h, hz) {
            push(m, &mut out);
        }
    }
    out
}

/// The monitor's name (display product name descriptor), if it has one.
pub fn name(e: &[u8]) -> Option<&str> {
    if !valid(e) {
        return None;
    }
    (0..4).find_map(|i| {
        let d = &e[54 + 18 * i..72 + 18 * i];
        if d[0] == 0 && d[1] == 0 && d[3] == 0xFC {
            let s = &d[5..18];
            let end = s.iter().position(|c| *c == b'\n').unwrap_or(13);
            core::str::from_utf8(&s[..end]).ok().map(|x| x.trim_end())
        } else {
            None
        }
    })
}

/// Builds an 18-byte detailed timing descriptor for `m` (tests, and a made-up EDID when a
/// monitor gives none).
pub fn descriptor(m: &Mode) -> [u8; 18] {
    let mut d = [0u8; 18];
    let c = (m.clock / 10) as u16;
    d[0..2].copy_from_slice(&c.to_le_bytes());
    let (ha, hb) = (m.hdisplay, m.htotal - m.hdisplay);
    let (va, vb) = (m.vdisplay, m.vtotal - m.vdisplay);
    let (hso, hsw) = (m.hsync_start - m.hdisplay, m.hsync_end - m.hsync_start);
    let (vso, vsw) = (m.vsync_start - m.vdisplay, m.vsync_end - m.vsync_start);
    d[2] = ha as u8;
    d[3] = hb as u8;
    d[4] = ((ha >> 8) << 4 | (hb >> 8)) as u8;
    d[5] = va as u8;
    d[6] = vb as u8;
    d[7] = ((va >> 8) << 4 | (vb >> 8)) as u8;
    d[8] = hso as u8;
    d[9] = hsw as u8;
    d[10] = ((vso & 0xF) << 4 | (vsw & 0xF)) as u8;
    d[11] = ((hso >> 8) << 6 | (hsw >> 8) << 4 | (vso >> 4) << 2 | (vsw >> 4)) as u8;
    d[17] = 0x18 | if m.pvsync { 0x04 } else { 0 } | if m.phsync { 0x02 } else { 0 };
    d
}
