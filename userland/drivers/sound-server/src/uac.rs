// w28-s begin (the whole file)
//! # USB audio devices (UAC1 and UAC2), the pure part (docs/usbfs.md, "USB audio")
//!
//! What the sound service needs to play on a USB audio device (a headset, a USB DAC,
//! QEMU's `usb-audio`) as ALSA card 1, without any controller access, so the host crate
//! `tests/host-w28-s` tests it (the kernel includes it too, for the card's sysfs files):
//! - [`find_playback`]: the device's playback stream in its configuration descriptor: the
//!   AudioStreaming interface and alternate setting with 16-bit stereo PCM on an isochronous
//!   OUT endpoint, its sample rates (UAC1: in the format descriptor; UAC2: asked from the
//!   clock source, [`parse_ranges`]), the AudioControl interface and clock of UAC2;
//! - [`rate_request`]: the control request that sets the sample rate;
//! - [`Pacer`]: frames per packet at the device's packet rate (44.1 kHz in 1 ms packets is
//!   44 frames nine times and 45 the tenth).
//!
//! Only what the sound engine plays is taken: 16-bit stereo, 44.1 or 48 kHz. Asynchronous
//! endpoints (a feedback endpoint tells the rate the device consumes) are played at the
//! nominal rate: the device's clock and ours drift apart slowly, a rare click.

use alloc::vec::Vec;

const CS_INTERFACE: u8 = 0x24;
const CS_ENDPOINT: u8 = 0x25;
const DESC_INTERFACE: u8 = 4;
const DESC_ENDPOINT: u8 = 5;
const CLASS_AUDIO: u8 = 1;
const SUB_CONTROL: u8 = 1;
const SUB_STREAMING: u8 = 2;
/// UAC2's interface protocol.
const IP_V2: u8 = 0x20;

/// The rates the sound engine plays (as `params::RATES`).
pub const RATES: [u32; 2] = [44100, 48000];

/// A device's playback stream.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct UacOut {
    /// Audio Device Class 2.0 (else 1.0).
    pub uac2: bool,
    /// The AudioControl interface (UAC2's rate requests go to its clock).
    pub ac_iface: u8,
    /// UAC2: the clock source of the stream's terminal (0: none found).
    pub clock: u8,
    pub iface: u8,
    pub alt: u8,
    /// The isochronous OUT endpoint, its `wMaxPacketSize` (with the high-bandwidth bits),
    /// `bInterval` and synchronization type (1 asynchronous, 2 adaptive, 3 synchronous).
    pub ep: u8,
    pub raw_mps: u16,
    pub interval: u8,
    pub sync: u8,
    /// UAC1: the endpoint takes a sampling frequency request.
    pub freq_ctl: bool,
    /// UAC1: the rates of the format descriptor, of [`RATES`] (UAC2: empty, asked later).
    pub rates: Vec<u32>,
    /// The terminal the stream feeds (`bTerminalLink`).
    pub terminal: u8,
}

impl UacOut {
    /// Bytes one packet may carry (with the extra transactions of a high-speed endpoint).
    pub fn max_packet(&self) -> u32 {
        (self.raw_mps & 0x7FF) as u32 * (1 + ((self.raw_mps >> 11) & 3) as u32)
    }

    /// Packets per second at usb-driver's `speed` (1 full, 2 low, 3 high, 4+ super).
    pub fn packets_per_second(&self, speed: u8) -> u32 {
        let exp = self.interval.clamp(1, 16) as u32 - 1;
        if speed >= 3 {
            8000 >> exp.min(3)
        } else {
            // (full speed: bInterval 1 for audio endpoints; 1 ms frames)
            1000 >> exp.min(3)
        }
    }

    /// Whether `rate` fits: listed (UAC1, or the ranges a UAC2 clock answered in `rates`) and
    /// one packet holds the most frames [`Pacer`] puts in one.
    pub fn takes(&self, rate: u32, speed: u8) -> bool {
        let pps = self.packets_per_second(speed).max(1);
        let frames = rate.div_ceil(pps);
        self.rates.contains(&rate) && frames * 4 <= self.max_packet()
    }
}

/// The playback stream of configuration `conf`: the first AudioStreaming alternate setting
/// with 16-bit stereo PCM on an isochronous OUT endpoint (`None`: no such stream).
pub fn find_playback(conf: &[u8]) -> Option<UacOut> {
    let mut ac: Option<(u8, bool)> = None;
    // UAC2: input terminals (USB streaming) and the clock each names; the clock sources
    let mut terminals: Vec<(u8, u8)> = Vec::new();
    let mut clocks: Vec<u8> = Vec::new();
    // The alternate setting being read
    let mut cur: Option<UacOut> = None;
    let mut cur_class = (0u8, 0u8);
    let mut pcm = false;
    let mut stereo16 = false;
    let mut found: Option<UacOut> = None;
    let mut at = 0;
    let finish = |c: &Option<UacOut>, pcm: bool, ok: bool, found: &mut Option<UacOut>| {
        if found.is_none() {
            if let Some(c) = c {
                if pcm && ok && c.ep != 0 {
                    *found = Some(c.clone());
                }
            }
        }
    };
    while at + 2 <= conf.len() {
        let len = conf[at] as usize;
        if len < 2 || at + len > conf.len() {
            break;
        }
        let d = &conf[at..at + len];
        match d[1] {
            DESC_INTERFACE if len >= 9 => {
                finish(&cur, pcm, stereo16, &mut found);
                cur = None;
                pcm = false;
                stereo16 = false;
                cur_class = (d[5], d[6]);
                if d[5] == CLASS_AUDIO && d[6] == SUB_CONTROL && ac.is_none() {
                    ac = Some((d[2], d[7] == IP_V2));
                }
                if d[5] == CLASS_AUDIO && d[6] == SUB_STREAMING && d[3] != 0 && d[4] > 0 {
                    let uac2 = d[7] == IP_V2;
                    cur = Some(UacOut { uac2, iface: d[2], alt: d[3], ..Default::default() });
                }
            }
            CS_INTERFACE if len >= 3 => {
                if cur_class == (CLASS_AUDIO, SUB_CONTROL) {
                    // UAC2 input terminal: bTerminalID, wTerminalType, bAssocTerminal,
                    // bCSourceID; clock source: bClockID
                    if d[2] == 2 && len >= 8 && ac.is_some_and(|a| a.1) {
                        terminals.push((d[3], d[7]));
                    }
                    if d[2] == 0x0A && len >= 4 {
                        clocks.push(d[3]);
                    }
                }
                if let Some(c) = cur.as_mut() {
                    match d[2] {
                        // AS_GENERAL
                        1 if len >= 7 => {
                            c.terminal = d[3];
                            pcm = if c.uac2 { len >= 10 && d[5] == 1 && d[6] & 1 != 0 } else { u16::from_le_bytes([d[5], d[6]]) == 1 };
                            if c.uac2 && len >= 11 && d[10] != 2 {
                                pcm = false;
                            }
                        }
                        // FORMAT_TYPE (type I)
                        2 if len >= 6 && d[3] == 1 => {
                            if c.uac2 {
                                stereo16 = d[4] == 2 && d[5] == 16;
                            } else if len >= 8 {
                                stereo16 = d[4] == 2 && d[5] == 2 && d[6] == 16;
                                let n = d[7] as usize;
                                let mut rates = Vec::new();
                                if n == 0 && len >= 14 {
                                    let lo = u32::from_le_bytes([d[8], d[9], d[10], 0]);
                                    let hi = u32::from_le_bytes([d[11], d[12], d[13], 0]);
                                    rates.extend(RATES.iter().copied().filter(|&r| (lo..=hi).contains(&r)));
                                } else {
                                    for k in 0..n {
                                        let o = 8 + k * 3;
                                        if o + 3 <= len {
                                            let r = u32::from_le_bytes([d[o], d[o + 1], d[o + 2], 0]);
                                            if RATES.contains(&r) && !rates.contains(&r) {
                                                rates.push(r);
                                            }
                                        }
                                    }
                                }
                                rates.sort_unstable();
                                c.rates = rates;
                            }
                        }
                        _ => {}
                    }
                }
            }
            DESC_ENDPOINT if len >= 7 => {
                if let Some(c) = cur.as_mut() {
                    let attr = d[3];
                    // isochronous OUT data endpoint (not a feedback one)
                    if attr & 3 == 1 && d[2] & 0x80 == 0 && (attr >> 4) & 3 == 0 && c.ep == 0 {
                        c.ep = d[2];
                        c.raw_mps = u16::from_le_bytes([d[4], d[5]]);
                        c.interval = d[6];
                        c.sync = (attr >> 2) & 3;
                    }
                }
            }
            CS_ENDPOINT if len >= 4 => {
                if let Some(c) = cur.as_mut() {
                    // UAC1 EP_GENERAL: bmAttributes bit 0, sampling frequency control
                    if d[2] == 1 && !c.uac2 && c.ep != 0 {
                        c.freq_ctl = d[3] & 1 != 0;
                    }
                }
            }
            _ => {}
        }
        at += len;
    }
    finish(&cur, pcm, stereo16, &mut found);
    let mut f = found?;
    if let Some((ac_iface, _)) = ac {
        f.ac_iface = ac_iface;
    }
    if f.uac2 {
        f.clock = terminals.iter().find(|t| t.0 == f.terminal).map(|t| t.1).filter(|c| clocks.contains(c)).or_else(|| clocks.first().copied()).unwrap_or(0);
    }
    Some(f)
}

/// The rates of [`RATES`] in a UAC2 `RANGE` answer of the sampling frequency control
/// (`wNumSubRanges`, then `dMIN`, `dMAX`, `dRES` per range).
pub fn parse_ranges(b: &[u8]) -> Vec<u32> {
    let mut v = Vec::new();
    if b.len() < 2 {
        return v;
    }
    let n = u16::from_le_bytes([b[0], b[1]]) as usize;
    for k in 0..n {
        let o = 2 + k * 12;
        let Some(r) = b.get(o..o + 12) else { break };
        let w = |i: usize| u32::from_le_bytes([r[i], r[i + 1], r[i + 2], r[i + 3]]);
        let (lo, hi, res) = (w(0), w(4), w(8));
        for &rate in &RATES {
            let on_step = res == 0 || (rate - lo.min(rate)) % res == 0;
            if (lo..=hi).contains(&rate) && on_step && !v.contains(&rate) {
                v.push(rate);
            }
        }
    }
    v.sort_unstable();
    v
}

/// UAC2: the request that asks the clock for its rates (`RANGE` of the sampling frequency
/// control, 2 + 12 x 8 bytes).
pub fn range_request(o: &UacOut) -> [u8; 8] {
    let index = (o.clock as u16) << 8 | o.ac_iface as u16;
    let len = 2u16 + 12 * 8;
    let i = index.to_le_bytes();
    let l = len.to_le_bytes();
    [0xA1, 0x02, 0x00, 0x01, i[0], i[1], l[0], l[1]]
}

/// The request that sets the sample rate, and its data: UAC1 to the endpoint (3 bytes),
/// UAC2 to the clock source (4 bytes). `None`: a UAC1 endpoint without the control (its one
/// rate needs no request).
pub fn rate_request(o: &UacOut, rate: u32) -> Option<([u8; 8], Vec<u8>)> {
    let r = rate.to_le_bytes();
    if o.uac2 {
        if o.clock == 0 {
            return None;
        }
        let index = (o.clock as u16) << 8 | o.ac_iface as u16;
        let i = index.to_le_bytes();
        Some(([0x21, 0x01, 0x00, 0x01, i[0], i[1], 4, 0], r.to_vec()))
    } else {
        if !o.freq_ctl && o.rates.len() <= 1 {
            return None;
        }
        Some(([0x22, 0x01, 0x00, 0x01, o.ep, 0, 3, 0], r[..3].to_vec()))
    }
}

/// Frames per packet at `rate` and `pps` packets per second, spread evenly.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Pacer {
    pub rate: u32,
    pub pps: u32,
    acc: u32,
}

impl Pacer {
    pub const ZERO: Pacer = Pacer { rate: 0, pps: 1, acc: 0 };

    pub fn new(rate: u32, pps: u32) -> Self {
        Pacer { rate, pps: pps.max(1), acc: 0 }
    }

    /// The next packet's frames.
    pub fn next(&mut self) -> u32 {
        self.acc += self.rate;
        let n = self.acc / self.pps;
        self.acc -= n * self.pps;
        n
    }
}

/// The ALSA card id of a product name (as Linux: letters and digits, at most 15).
pub fn card_id(product: &str) -> alloc::string::String {
    let mut s: alloc::string::String = product.chars().filter(|c| c.is_ascii_alphanumeric()).take(15).collect();
    if s.is_empty() {
        s.push_str("Device");
    }
    s
}

/// Card 1 among `cands` (a device's handle and its playback stream): the lowest handle with
/// a rate of [`RATES`] (review round 2, R1: the sound service gave up at the first device
/// without one, the kernel took the next: B announced, A tried). `uac2_unread`: a UAC2
/// stream whose rates were not asked counts (the kernel, which does not ask them; the sound
/// service asks first and passes `false`).
pub fn pick(cands: &[(u32, UacOut)], uac2_unread: bool) -> Option<usize> {
    let mut best: Option<usize> = None;
    for (i, (h, o)) in cands.iter().enumerate() {
        let usable = !o.rates.is_empty() || (uac2_unread && o.uac2);
        if usable && *h != 0 && best.is_none_or(|b| *h < cands[b].0) {
            best = Some(i);
        }
    }
    best
}
// w28-s end
// w30-n begin: the UAC2 announce gap (docs/usbfs.md section 2). The kernel does not ask a
// UAC2 device its rates; the sound service does, and tells the kernel what it found
// (`LX_SND_USB_RATES`, a [`rate_mask`]), so the kernel announces the card the service
// plays on: a UAC2 device whose rates could not be read, or that takes none of
// [`RATES`], is no longer announced as card 1 while the service skips it.

/// [`rate_mask`]'s mark that the service looked at the device (with no rate bit: it is
/// skipped, its rates unreadable or none of [`RATES`]).
pub const RATES_READ: u64 = 1 << 63;

/// The sound service's report of a UAC2 stream's rates: bit `k` = [`RATES`]`[k]`, with
/// [`RATES_READ`].
pub fn rate_mask(rates: &[u32]) -> u64 {
    RATES.iter().enumerate().filter(|(_, r)| rates.contains(r)).fold(RATES_READ, |m, (k, _)| m | 1 << k)
}

/// The rates of a [`rate_mask`].
pub fn mask_rates(mask: u64) -> Vec<u32> {
    RATES.iter().enumerate().filter(|(k, _)| mask & 1 << k != 0).map(|(_, r)| *r).collect()
}

/// The kernel's candidates with the sound service's reports (`(handle, rate_mask)`) applied:
/// a UAC2 stream it read gets those rates, one it skipped (no rate) goes; one it has not
/// looked at yet stays as it was (counted by [`pick`] with `uac2_unread`).
pub fn apply_reports(cands: &mut Vec<(u32, UacOut)>, reports: &[(u32, u64)]) {
    cands.retain_mut(|(h, o)| {
        if !o.uac2 || !o.rates.is_empty() {
            return true;
        }
        match reports.iter().find(|(rh, _)| rh == h) {
            Some((_, m)) if m & RATES_READ != 0 => {
                o.rates = mask_rates(*m);
                !o.rates.is_empty()
            }
            _ => true,
        }
    });
}
// w30-n end

