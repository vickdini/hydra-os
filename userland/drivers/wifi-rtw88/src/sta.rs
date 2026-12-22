// w21-w begin (the whole file)
//! The 802.11 station (step W2): joining an open network (open-system authentication,
//! association), the frames that go with it, leaving (deauthentication), what the access
//! point may send (deauthentication, disassociation, Block Ack requests), and noticing a
//! lost access point (beacon loss). Written for Hydra from IEEE 802.11-2020 (no ported
//! code). Pure: frames in, frames and events out; time is the caller's (milliseconds), so
//! the host tests drive it against a scripted access point.
//!
//! Every frame the station builds goes to the one access point it joins (`addr1` its
//! BSSID). Every frame it parses is bounds-checked; anything malformed or from another
//! address is ignored.

use alloc::vec::Vec;

use crate::ieee80211::Bss;

/// Frame control (first byte: subtype << 4 | type << 2).
pub const FC_ASSOC_REQ: u8 = 0x00;
pub const FC_ASSOC_RESP: u8 = 0x10;
pub const FC_REASSOC_RESP: u8 = 0x30;
/// w25-w: reassociation request (roaming).
pub const FC_REASSOC_REQ: u8 = 0x20;
pub const FC_PROBE_REQ: u8 = 0x40;
pub const FC_PROBE_RESP: u8 = 0x50;
pub const FC_BEACON: u8 = 0x80;
pub const FC_DISASSOC: u8 = 0xa0;
pub const FC_AUTH: u8 = 0xb0;
pub const FC_DEAUTH: u8 = 0xc0;
pub const FC_ACTION: u8 = 0xd0;

/// Status codes.
pub const STATUS_SUCCESS: u16 = 0;
pub const STATUS_REQUEST_DECLINED: u16 = 37;
/// Reason codes.
pub const REASON_LEAVING: u16 = 3;
pub const REASON_INACTIVITY: u16 = 4;

/// Element IDs.
const EID_SSID: u8 = 0;
const EID_RATES: u8 = 1;
const EID_EXT_RATES: u8 = 50;
const EID_HT_CAP: u8 = 45;
const EID_HT_OP: u8 = 61;
const EID_VENDOR: u8 = 221;

/// The legacy rates the RTL8821C sends and receives (500 kbit/s units).
pub const RATES_2G: [u8; 12] = [2, 4, 11, 22, 12, 18, 24, 36, 48, 72, 96, 108];
pub const RATES_5G: [u8; 8] = [12, 18, 24, 36, 48, 72, 96, 108];

/// Timeouts and tries (mac80211: 200 ms and 3 tries; USB adds latency).
pub const AUTH_TIMEOUT_MS: u64 = 300;
pub const ASSOC_TIMEOUT_MS: u64 = 300;
pub const TRIES: u8 = 3;
/// No beacon from the access point for this long: probe it; no answer within
/// [`PROBE_WAIT_MS`]: it is gone.
pub const BEACON_LOSS_MS: u64 = 3000;
pub const PROBE_WAIT_MS: u64 = 1000;
/// w24-w: SAE: the wait for each answer (the access point does the same elliptic-curve work
/// we do), tries.
pub const SAE_TIMEOUT_MS: u64 = 600;
pub const SAE_TRIES: u8 = 4;
/// w24-w: association comeback (status 30) waits at most this long, and this often.
pub const COMEBACK_MAX_MS: u64 = 3000;
pub const COMEBACKS: u8 = 3;

/// The station's capabilities for the association request.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Caps {
    /// Send the HT Capabilities element (20 MHz, one stream) if the network has HT.
    pub ht: bool,
    /// Accept Block Ack (A-MPDU receive) agreements.
    pub ampdu: bool,
    /// Reorder buffer size offered (frames, at most 64).
    pub ba_size: u16,
}

impl Default for Caps {
    fn default() -> Caps {
        Caps { ht: true, ampdu: true, ba_size: 64 }
    }
}

/// What the association agreed.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Assoc {
    pub aid: u16,
    /// QoS (WMM) data frames.
    pub qos: bool,
    /// HT: the access point's HT capability field.
    pub ht: Option<u16>,
    /// The access point's MCS 0..7 receive mask (one stream).
    pub ht_mcs: u8,
    /// The legacy rates of the association response (or the network's).
    pub rates: Vec<u8>,
    /// WMM parameters per access category (BE, BK, VI, VO): (AIFSN, ECWmin, ECWmax, TXOP).
    pub wmm: Option<[(u8, u8, u8, u16); 4]>,
    pub short_slot: bool,
}

/// What the station tells its caller.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Event {
    /// Send this management frame (to the access point).
    Send(Vec<u8>),
    /// Associated.
    Associated(Assoc),
    /// The link is over (or joining failed): why, and the 802.11 code if the access point
    /// gave one.
    Down(&'static str, u16),
    /// A Block Ack agreement for `tid`: starting sequence number, buffer size.
    BaStart { tid: u8, ssn: u16, size: u16 },
    /// The agreement for `tid` is over.
    BaStop { tid: u8 },
    // w24-w begin
    /// SAE finished (the PMK is in [`Sta::sae`]); the association request follows.
    SaeDone,
    /// SAE failed (before the [`Event::Down`] that follows).
    SaeFailed(&'static str, u16, crate::sae::FailKind),
    /// The association was refused for now (status 30); tried again after this many ms.
    Comeback(u64),
    /// An SA Query request from the access point (transaction ID): answer it.
    SaQuery([u8; 2]),
    /// An SA Query response (transaction ID).
    SaQueryResp([u8; 2]),
    // w24-w end
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum State {
    Idle,
    Auth,
    Assoc,
    Connected,
}

pub struct Sta {
    pub me: [u8; 6],
    pub bss: Option<Bss>,
    pub state: State,
    pub caps: Caps,
    tries: u8,
    deadline: u64,
    /// Last beacon from the access point, last frame of any kind from it.
    pub last_beacon: u64,
    pub last_heard: u64,
    probing: Option<u64>,
    pub assoc: Option<Assoc>,
    /// Signal of the access point's beacons (dBm, smoothed).
    pub signal: Option<i8>,
    /// Beacons from the access point since joining.
    pub beacons: u64,
    /// w22-f: the RSN element of the association request (WPA2-PSK), if any.
    pub rsn_ie: Option<Vec<u8>>,
    // w24-w begin
    /// The RSN Extension element of the association request (SAE with H2E).
    pub rsnxe: Option<[u8; 3]>,
    /// The security being joined with (the RSN element is rebuilt with the PMKID after SAE).
    pub sec: Option<crate::eapol::Sec>,
    /// The SAE exchange while authenticating with SAE (its keys stay until the link takes
    /// them).
    pub sae: Option<alloc::boxed::Box<crate::sae::Sae>>,
    /// The last SAE frame sent (sent again on a timeout).
    sae_last: Option<Vec<u8>>,
    /// The association comeback waits taken (status 30, PMF).
    pub comebacks: u8,
    // w24-w end
    /// w25-w: roaming: the access point we leave (a reassociation request names it).
    pub reassoc_from: Option<[u8; 6]>,
}

/// Little-endian u16 at `b[o..]`.
fn le16(b: &[u8], o: usize) -> Option<u16> {
    Some(u16::from_le_bytes([*b.get(o)?, *b.get(o + 1)?]))
}

/// The 24-byte management header to `da` (BSSID `bssid`) from `me`. The sequence number
/// is the hardware's (the descriptor asks for it).
pub fn mgmt_header(fc: u8, da: &[u8; 6], me: &[u8; 6], bssid: &[u8; 6]) -> Vec<u8> {
    let mut f = Vec::with_capacity(128);
    f.extend_from_slice(&[fc, 0, 0, 0]);
    f.extend_from_slice(da);
    f.extend_from_slice(me);
    f.extend_from_slice(bssid);
    f.extend_from_slice(&[0, 0]);
    f
}

/// Authentication frame, open system, transaction 1.
pub fn auth_frame(me: &[u8; 6], bssid: &[u8; 6]) -> Vec<u8> {
    let mut f = mgmt_header(FC_AUTH, bssid, me, bssid);
    f.extend_from_slice(&[0, 0, 1, 0, 0, 0]);
    f
}

/// Deauthentication with `reason`.
pub fn deauth_frame(me: &[u8; 6], bssid: &[u8; 6], reason: u16) -> Vec<u8> {
    let mut f = mgmt_header(FC_DEAUTH, bssid, me, bssid);
    f.extend_from_slice(&reason.to_le_bytes());
    f
}

/// A unicast probe request to the access point (beacon loss check).
pub fn probe_frame(me: &[u8; 6], bss: &Bss) -> Vec<u8> {
    let mut f = mgmt_header(FC_PROBE_REQ, &bss.bssid, me, &bss.bssid);
    f.push(EID_SSID);
    f.push(bss.ssid_len);
    f.extend_from_slice(bss.ssid());
    push_rates(&mut f, &own_rates(bss));
    f
}

/// The rates of `bss` the chip has (basic flags kept); the band's own if the network
/// lists none.
pub fn own_rates(bss: &Bss) -> Vec<u8> {
    let band: &[u8] = if bss.channel > 14 { &RATES_5G } else { &RATES_2G };
    let mut v: Vec<u8> = bss.rates[..bss.n_rates as usize].iter().copied().filter(|r| band.contains(&(r & 0x7f))).collect();
    if v.is_empty() {
        v = band.to_vec();
    }
    v
}

fn push_rates(f: &mut Vec<u8>, rates: &[u8]) {
    let (a, b) = rates.split_at(rates.len().min(8));
    f.push(EID_RATES);
    f.push(a.len() as u8);
    f.extend_from_slice(a);
    if !b.is_empty() {
        f.push(EID_EXT_RATES);
        f.push(b.len() as u8);
        f.extend_from_slice(b);
    }
}

/// The HT Capabilities element body (26 bytes) for the RTL8821C at 20 MHz, one stream:
/// short GI at 20 MHz, receive STBC one stream, SM power save off, A-MPDU 64 KiB with
/// 1 µs spacing (`rtw_init_ht_cap` without 40 MHz), MCS 0..7.
pub fn ht_cap_body() -> [u8; 26] {
    let mut b = [0u8; 26];
    let cap: u16 = 1 << 5 | 1 << 8 | 3 << 2;
    b[0..2].copy_from_slice(&cap.to_le_bytes());
    b[2] = 3 | 2 << 2; // max A-MPDU 64 KiB (exponent 3), density 1 us (2)
    b[3] = 0xff; // MCS 0..7
    b[15] = 1; // TX MCS set defined (same as RX)
    b
}

/// Association request for `bss`.
pub fn assoc_frame(me: &[u8; 6], bss: &Bss, caps: &Caps) -> Vec<u8> {
    assoc_frame_rsn(me, bss, caps, None)
}

/// w22-f: association request for `bss` with RSN element `rsn` (ID and length included;
/// it follows the rates, IEEE 802.11-2020 Table 9-35).
pub fn assoc_frame_rsn(me: &[u8; 6], bss: &Bss, caps: &Caps, rsn: Option<&[u8]>) -> Vec<u8> {
    let mut f = mgmt_header(FC_ASSOC_REQ, &bss.bssid, me, &bss.bssid);
    // capability: ESS, short preamble (2.4 GHz), short slot time if the network uses it
    let mut cap: u16 = 1;
    if bss.channel <= 14 {
        cap |= 1 << 5;
    }
    cap |= bss.capability & (1 << 10);
    f.extend_from_slice(&cap.to_le_bytes());
    f.extend_from_slice(&5u16.to_le_bytes()); // listen interval (no power save)
    f.push(EID_SSID);
    f.push(bss.ssid_len);
    f.extend_from_slice(bss.ssid());
    push_rates(&mut f, &own_rates(bss));
    if let Some(ie) = rsn {
        f.extend_from_slice(ie);
    }
    if caps.ht && bss.ht_cap.is_some() {
        f.push(EID_HT_CAP);
        f.push(26);
        f.extend_from_slice(&ht_cap_body());
    }
    if bss.wmm.is_some() {
        // WMM Information element: version 1, no U-APSD
        f.extend_from_slice(&[EID_VENDOR, 7, 0x00, 0x50, 0xf2, 2, 0, 1, 0]);
    }
    f
}

/// w25-w: a Null data frame to the access point (to DS) with the Power Management bit `pm`:
/// set before the radio leaves the channel (the access point buffers our frames), clear when
/// it is back (IEEE 802.11-2020 11.2.3; mac80211's `ieee80211_offchannel_ps_enable`).
pub fn null_frame(me: &[u8; 6], bssid: &[u8; 6], pm: bool) -> Vec<u8> {
    let mut f = alloc::vec![0x48, 0x01 | if pm { 0x10 } else { 0 }, 0, 0];
    f.extend_from_slice(bssid);
    f.extend_from_slice(me);
    f.extend_from_slice(bssid);
    f.extend_from_slice(&[0, 0]);
    f
}

/// ADDBA Response (Block Ack action, IEEE 802.11-2020 9.6.4.3) for the request's dialog
/// token, TID, buffer size and timeout.
pub fn addba_resp(me: &[u8; 6], bssid: &[u8; 6], token: u8, tid: u8, size: u16, timeout: u16, status: u16) -> Vec<u8> {
    let mut f = mgmt_header(FC_ACTION, bssid, me, bssid);
    f.extend_from_slice(&[3, 1, token]);
    f.extend_from_slice(&status.to_le_bytes());
    // A-MSDU in A-MPDU allowed (bit 0), immediate policy (bit 1), TID, buffer size
    let param: u16 = 1 | 1 << 1 | ((tid as u16 & 0xf) << 2) | (size & 0x3ff) << 6;
    f.extend_from_slice(&param.to_le_bytes());
    f.extend_from_slice(&timeout.to_le_bytes());
    f
}

/// The standard EDCA parameters of a station (IEEE 802.11-2020 Table 9-155) per AC (BE,
/// BK, VI, VO): AIFSN, ECWmin, ECWmax, TXOP (32 us units).
pub const WMM_DEFAULTS: [(u8, u8, u8, u16); 4] = [(3, 4, 10, 0), (7, 4, 10, 0), (2, 3, 4, 94), (2, 2, 3, 47)];

/// The WMM Parameter element body (after OUI and type 2, subtype 1): per AC (BE, BK, VI,
/// VO) AIFSN, ECWmin, ECWmax, TXOP. The access point's values are not trusted (review 1
/// L3, review 2): AIFSN at least 2, ECWmax at least 1, ECWmin at most ECWmax, and an AC that is missing or given twice
/// keeps the standard defaults.
pub fn wmm_params(body: &[u8]) -> Option<[(u8, u8, u8, u16); 4]> {
    // OUI(3) type(1) subtype(1) version(1) qos info(1) reserved(1), 4 records of 4 bytes
    if body.len() < 24 || body[4] != 1 {
        return None;
    }
    let mut out = WMM_DEFAULTS;
    let mut seen = [0u8; 4];
    let mut got = [(0u8, 0u8, 0u8, 0u16); 4];
    for i in 0..4 {
        let r = &body[8 + 4 * i..12 + 4 * i];
        let aci = ((r[0] >> 5) & 3) as usize;
        seen[aci] += 1;
        let (aifsn, ecw_min, ecw_max) = ((r[0] & 0xf).max(2), r[1] & 0xf, (r[1] >> 4).max(1));
        got[aci] = (aifsn, ecw_min.min(ecw_max), ecw_max, u16::from_le_bytes([r[2], r[3]]));
    }
    for ac in 0..4 {
        if seen[ac] == 1 {
            out[ac] = got[ac];
        }
    }
    Some(out)
}

/// Parses an association response body (after the 24-byte header).
pub fn parse_assoc_resp(body: &[u8], bss: &Bss, caps: &Caps) -> Result<Assoc, u16> {
    let capability = le16(body, 0).ok_or(1u16)?;
    let status = le16(body, 2).ok_or(1u16)?;
    if status != STATUS_SUCCESS {
        return Err(status);
    }
    let aid = le16(body, 4).ok_or(1u16)? & 0x3fff;
    let mut a = Assoc { aid, short_slot: capability & (1 << 10) != 0, ..Assoc::default() };
    crate::ieee80211::elements(&body[6..], |id, b| match id {
        EID_RATES | EID_EXT_RATES => a.rates.extend_from_slice(b),
        EID_HT_CAP if b.len() >= 26 && caps.ht && bss.ht_cap.is_some() => {
            a.ht = Some(u16::from_le_bytes([b[0], b[1]]));
            a.ht_mcs = b[3];
        }
        EID_HT_OP => {}
        EID_VENDOR if b.len() >= 5 && b[..3] == [0x00, 0x50, 0xf2] && b[3] == 2 => {
            a.qos = true;
            if b[4] == 1 {
                a.wmm = wmm_params(b);
            }
        }
        _ => {}
    });
    // QoS only if we asked for it (the network has WMM)
    a.qos &= bss.wmm.is_some();
    // HT needs QoS
    if !a.qos {
        a.ht = None;
    }
    if a.rates.is_empty() {
        a.rates = own_rates(bss);
    }
    Ok(a)
}

impl Sta {
    pub fn new(me: [u8; 6]) -> Sta {
        Sta { me, bss: None, state: State::Idle, caps: Caps::default(), tries: 0, deadline: 0, last_beacon: 0, last_heard: 0, probing: None, assoc: None, signal: None, beacons: 0, rsn_ie: None, rsnxe: None, sec: None, sae: None, sae_last: None, comebacks: 0, reassoc_from: None }
    }

    // w24-w begin
    /// The association request with our RSN element and RSN Extension element.
    fn assoc_req(&self, bss: &Bss) -> Vec<u8> {
        let mut f = assoc_frame_rsn(&self.me, bss, &self.caps, self.rsn_ie.as_deref());
        // w25-w: roaming: a reassociation request, the current access point after the listen
        // interval (IEEE 802.11-2020 9.3.3.8)
        if let Some(old) = self.reassoc_from {
            f[0] = FC_REASSOC_REQ;
            f.splice(28..28, old.iter().copied());
        }
        if let Some(x) = &self.rsnxe {
            // (before the vendor-specific WMM element, after HT capabilities)
            let at = if bss.wmm.is_some() { f.len() - 9 } else { f.len() };
            f.splice(at..at, x.iter().copied());
        }
        f
    }

    /// Starts joining `bss` with SAE authentication (exchange `sae`, its commit first).
    pub fn join_sae(&mut self, bss: Bss, sae: alloc::boxed::Box<crate::sae::Sae>, now: u64) -> Vec<Event> {
        let mut ev = self.join(bss, now);
        ev.clear();
        let mut f = mgmt_header(FC_AUTH, &sae.ap(), &self.me, &sae.ap());
        f.extend_from_slice(&sae.commit_frame());
        self.sae = Some(sae);
        self.sae_last = Some(f.clone());
        self.deadline = now + SAE_TIMEOUT_MS;
        ev.push(Event::Send(f));
        ev
    }

    /// An SAE authentication frame from the access point (state Auth).
    fn on_sae(&mut self, body: &[u8], bss: &Bss, now: u64) -> Vec<Event> {
        let Some(s) = self.sae.as_mut() else { return Vec::new() };
        match s.on_frame_at(body, now) {
            crate::sae::Step::Send(b) => {
                let mut f = mgmt_header(FC_AUTH, &bss.bssid, &self.me, &bss.bssid);
                f.extend_from_slice(&b);
                self.sae_last = Some(f.clone());
                self.tries = 1;
                self.deadline = now + SAE_TIMEOUT_MS;
                alloc::vec![Event::Send(f)]
            }
            crate::sae::Step::Done => {
                self.sae_last = None;
                let pmkid = s.keys.as_ref().map(|k| k.pmkid);
                if let (Some(sec), Some(id)) = (self.sec, pmkid) {
                    self.rsn_ie = Some(crate::eapol::rsn_ie_for(&sec, Some(&id)));
                }
                self.state = State::Assoc;
                self.tries = 1;
                self.deadline = now + ASSOC_TIMEOUT_MS;
                alloc::vec![Event::SaeDone, Event::Send(self.assoc_req(bss))]
            }
            crate::sae::Step::Nothing => Vec::new(),
            crate::sae::Step::Fail(why, code) => {
                let mut ev = alloc::vec![Event::SaeFailed(why, code, crate::sae::status_kind(code))];
                ev.extend(self.down(why, code));
                ev
            }
        }
    }
    // w24-w end

    /// Starts joining `bss` (the radio is already on its channel): authentication first.
    pub fn join(&mut self, bss: Bss, now: u64) -> Vec<Event> {
        let f = auth_frame(&self.me, &bss.bssid);
        self.bss = Some(bss);
        self.state = State::Auth;
        self.tries = 1;
        self.deadline = now + AUTH_TIMEOUT_MS;
        self.assoc = None;
        self.signal = None;
        self.beacons = 0;
        self.probing = None;
        self.last_beacon = now;
        self.last_heard = now;
        alloc::vec![Event::Send(f)]
    }

    /// Leaves the network (deauthentication if associated or joining).
    pub fn leave(&mut self) -> Vec<Event> {
        self.leave_with(REASON_LEAVING)
    }

    /// w22-f: leaves with deauthentication reason `reason` (the 4-way handshake failed: 15).
    pub fn leave_with(&mut self, reason: u16) -> Vec<Event> {
        let mut ev = Vec::new();
        if let Some(b) = &self.bss {
            if self.state != State::Idle {
                ev.push(Event::Send(deauth_frame(&self.me, &b.bssid, reason)));
            }
        }
        self.reset();
        ev
    }

    fn reset(&mut self) {
        self.state = State::Idle;
        self.bss = None;
        self.assoc = None;
        self.probing = None;
        // w24-w
        self.sae = None;
        self.sae_last = None;
        self.comebacks = 0;
        self.reassoc_from = None; // w25-w
    }

    fn down(&mut self, why: &'static str, code: u16) -> Vec<Event> {
        self.reset();
        alloc::vec![Event::Down(why, code)]
    }

    pub fn bssid(&self) -> Option<[u8; 6]> {
        self.bss.as_ref().map(|b| b.bssid)
    }

    /// Timeouts: authentication and association retries, beacon loss.
    pub fn tick(&mut self, now: u64) -> Vec<Event> {
        let Some(bss) = self.bss.clone() else { return Vec::new() };
        match self.state {
            // w24-w: SAE: the last commit or confirm again
            State::Auth if now >= self.deadline && self.sae.is_some() => {
                if self.tries >= SAE_TRIES {
                    // review 1: silence is no evidence of a wrong password; only a confirm
                    // that did not check is
                    use crate::sae::FailKind;
                    let (why, kind) = match self.sae.as_ref() {
                        Some(s) if s.bad_confirms > 0 => ("the access point's SAE confirm did not check (wrong password?)", FailKind::BadConfirm),
                        Some(s) if s.phase == crate::sae::Phase::Confirmed => ("no SAE confirm from the access point", FailKind::NoConfirm),
                        _ => ("no answer to the SAE commit", FailKind::NoAnswer),
                    };
                    let mut ev = alloc::vec![Event::SaeFailed(why, 0, kind)];
                    ev.extend(self.down(why, 0));
                    return ev;
                }
                self.tries += 1;
                self.deadline = now + SAE_TIMEOUT_MS;
                self.sae_last.clone().map(|f| alloc::vec![Event::Send(f)]).unwrap_or_default()
            }
            State::Auth | State::Assoc if now >= self.deadline => {
                if self.tries >= TRIES {
                    return self.down(if self.state == State::Auth { "no answer to authentication" } else { "no answer to association" }, 0);
                }
                self.tries += 1;
                let (f, t) = if self.state == State::Auth { (auth_frame(&self.me, &bss.bssid), AUTH_TIMEOUT_MS) } else { (self.assoc_req(&bss), ASSOC_TIMEOUT_MS) };
                self.deadline = now + t;
                alloc::vec![Event::Send(f)]
            }
            State::Connected => {
                if let Some(at) = self.probing {
                    if now >= at + PROBE_WAIT_MS {
                        return self.down("the access point is gone (no beacons, no answer)", 0);
                    }
                } else if now >= self.last_beacon + BEACON_LOSS_MS && now >= self.last_heard + BEACON_LOSS_MS {
                    self.probing = Some(now);
                    return alloc::vec![Event::Send(probe_frame(&self.me, &bss))];
                }
                Vec::new()
            }
            _ => Vec::new(),
        }
    }

    /// Any frame from the access point counts as hearing it.
    pub fn heard(&mut self, now: u64) {
        self.last_heard = now;
        self.probing = None;
    }

    /// A management frame (without FCS) received with `signal` dBm.
    pub fn on_mgmt(&mut self, f: &[u8], signal: Option<i8>, now: u64) -> Vec<Event> {
        let Some(bss) = self.bss.clone() else { return Vec::new() };
        if f.len() < 24 || f[0] & 0x0c != 0 || f[0] & 3 != 0 {
            return Vec::new();
        }
        let (a1, a2, a3) = (&f[4..10], &f[10..16], &f[16..22]);
        // only from our access point, to us (or broadcast for beacons, deauth/disassoc)
        if a2 != bss.bssid || a3 != bss.bssid {
            return Vec::new();
        }
        let to_us = a1 == self.me;
        let bcast = a1 == [0xff; 6];
        let fc = f[0] & 0xf0;
        let body = &f[24..];
        match fc {
            FC_BEACON => {
                self.last_beacon = now;
                self.heard(now);
                self.beacons += 1;
                if let Some(s) = signal {
                    self.signal = Some(match self.signal {
                        Some(o) => ((o as i32 * 7 + s as i32) / 8) as i8,
                        None => s,
                    });
                }
                Vec::new()
            }
            FC_PROBE_RESP if to_us => {
                self.heard(now);
                Vec::new()
            }
            // w24-w: SAE
            FC_AUTH if to_us && self.state == State::Auth && self.sae.is_some() => {
                if le16(body, 0) != Some(crate::sae::ALG_SAE) {
                    return Vec::new();
                }
                self.heard(now);
                self.on_sae(body, &bss, now)
            }
            FC_AUTH if to_us && self.state == State::Auth => {
                let (Some(alg), Some(seq), Some(status)) = (le16(body, 0), le16(body, 2), le16(body, 4)) else { return Vec::new() };
                if alg != 0 || seq != 2 {
                    return Vec::new();
                }
                self.heard(now);
                if status != STATUS_SUCCESS {
                    return self.down("authentication refused", status);
                }
                self.state = State::Assoc;
                self.tries = 1;
                self.deadline = now + ASSOC_TIMEOUT_MS;
                alloc::vec![Event::Send(self.assoc_req(&bss))]
            }
            FC_ASSOC_RESP | FC_REASSOC_RESP if to_us && self.state == State::Assoc => {
                self.heard(now);
                // w24-w: status 30 (PMF): the access point still holds our old association
                // and checks it with an SA Query; try again after the comeback time
                if le16(body, 2) == Some(crate::pmf::STATUS_TRY_LATER) && self.comebacks < COMEBACKS {
                    self.comebacks += 1;
                    let wait = body.get(6..).and_then(crate::pmf::comeback_ms).unwrap_or(1000).clamp(100, COMEBACK_MAX_MS);
                    self.tries = 0;
                    self.deadline = now + wait;
                    return alloc::vec![Event::Comeback(wait)];
                }
                match parse_assoc_resp(body, &bss, &self.caps) {
                    Ok(a) => {
                        self.state = State::Connected;
                        self.assoc = Some(a.clone());
                        self.last_beacon = now;
                        alloc::vec![Event::Associated(a)]
                    }
                    Err(code) => self.down("association refused", code),
                }
            }
            FC_DEAUTH | FC_DISASSOC if (to_us || bcast) && self.state != State::Idle => {
                let code = le16(body, 0).unwrap_or(0);
                self.down(if fc == FC_DEAUTH { "deauthenticated by the access point" } else { "disassociated by the access point" }, code)
            }
            FC_ACTION if to_us && self.state == State::Connected => {
                self.heard(now);
                self.on_action(body, &bss)
            }
            _ => Vec::new(),
        }
    }

    /// Block Ack action frames: ADDBA Request (answered), DELBA.
    fn on_action(&mut self, b: &[u8], bss: &Bss) -> Vec<Event> {
        // w24-w: SA Query (the link checked the frame's protection)
        if b.len() >= 4 && b[0] == crate::pmf::CAT_SA_QUERY {
            return match b[1] {
                crate::pmf::SA_QUERY_REQUEST => alloc::vec![Event::SaQuery([b[2], b[3]])],
                crate::pmf::SA_QUERY_RESPONSE => alloc::vec![Event::SaQueryResp([b[2], b[3]])],
                _ => Vec::new(),
            };
        }
        if b.len() < 2 || b[0] != 3 {
            return Vec::new();
        }
        match b[1] {
            0 if b.len() >= 9 => {
                let token = b[2];
                let param = u16::from_le_bytes([b[3], b[4]]);
                let timeout = u16::from_le_bytes([b[5], b[6]]);
                let ssn = u16::from_le_bytes([b[7], b[8]]) >> 4;
                let tid = ((param >> 2) & 0xf) as u8;
                let asked = (param >> 6) & 0x3ff;
                let qos = self.assoc.as_ref().is_some_and(|a| a.qos);
                if !self.caps.ampdu || !qos || tid > 7 {
                    return alloc::vec![Event::Send(addba_resp(&self.me, &bss.bssid, token, tid, 0, timeout, STATUS_REQUEST_DECLINED))];
                }
                let size = if asked == 0 { self.caps.ba_size } else { asked.min(self.caps.ba_size) }.max(1);
                alloc::vec![Event::Send(addba_resp(&self.me, &bss.bssid, token, tid, size, timeout, STATUS_SUCCESS)), Event::BaStart { tid, ssn, size }]
            }
            2 if b.len() >= 4 => {
                let param = u16::from_le_bytes([b[2], b[3]]);
                let initiator = param & (1 << 11) != 0;
                let tid = ((param >> 12) & 0xf) as u8;
                // (the originator of the frames we receive is the access point; TIDs above
                // 7 are no data TIDs: ignored, review 1 L5)
                if initiator && tid <= 7 {
                    alloc::vec![Event::BaStop { tid }]
                } else {
                    Vec::new()
                }
            }
            _ => Vec::new(),
        }
    }
}
// w21-w end
