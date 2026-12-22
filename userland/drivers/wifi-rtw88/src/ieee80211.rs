//! 802.11 beacon and probe-response parsing (IEEE 802.11-2020 9.3.3.3, 9.3.3.11, 9.4.2):
//! the BSSID, SSID, channel, and the security from the privacy bit, the RSN element and
//! Microsoft's WPA element. Written for Hydra (no ported code). Every read is bounds-checked;
//! a malformed element ends the element walk (what was read before it is kept).

/// A frame's management subtype.
pub const SUBTYPE_PROBE_RESP: u8 = 5;
pub const SUBTYPE_BEACON: u8 = 8;

const EID_SSID: u8 = 0;
const EID_DS: u8 = 3;
const EID_RSN: u8 = 48;
const EID_HT_OP: u8 = 61;
const EID_VENDOR: u8 = 221;
// w21-w begin
const EID_RATES: u8 = 1;
const EID_TIM: u8 = 5;
const EID_EXT_RATES: u8 = 50;
const EID_HT_CAP: u8 = 45;
// w21-w end
pub const EID_RSNXE: u8 = 244; // w24-w

/// The capability bits we use.
const CAP_ESS: u16 = 1 << 0;
const CAP_PRIVACY: u16 = 1 << 4;

/// The longest SSID (9.4.2.2).
pub const SSID_MAX: usize = 32;

/// Cipher/AKM suite selectors (OUI 00-0F-AC, or 00-50-F2 in the WPA element).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub struct Rsn {
    /// The group cipher (suite type) and its pairwise ciphers (bit n = suite type n).
    pub group: u8,
    pub pairwise: u32,
    /// AKM suite types (bit n = suite type n, types ≤ 31).
    pub akm: u32,
    /// RSN capabilities (MFP required = bit 6, capable = bit 7).
    pub caps: u16,
    /// w24-w: the group management cipher (suite type; 6, BIP-CMAC-128, when absent).
    pub group_mgmt: u8,
}

/// Cipher suite types.
pub const CIPHER_TKIP: u8 = 2;
pub const CIPHER_CCMP: u8 = 4;
pub const CIPHER_GCMP: u8 = 8;
pub const CIPHER_GCMP256: u8 = 9;
pub const CIPHER_CCMP256: u8 = 10;
/// w24-w: group management (BIP) ciphers.
pub const CIPHER_BIP_CMAC128: u8 = 6;
/// AKM suite types.
pub const AKM_8021X: u8 = 1;
pub const AKM_PSK: u8 = 2;
pub const AKM_FT_8021X: u8 = 3;
pub const AKM_FT_PSK: u8 = 4;
pub const AKM_8021X_SHA256: u8 = 5;
pub const AKM_PSK_SHA256: u8 = 6;
pub const AKM_SAE: u8 = 8;
pub const AKM_FT_SAE: u8 = 9;
pub const AKM_8021X_SUITEB: u8 = 11;
pub const AKM_8021X_SUITEB192: u8 = 12;
pub const AKM_OWE: u8 = 18;
pub const AKM_SAE_EXT: u8 = 24;

/// What a scan reports about one network.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Bss {
    pub bssid: [u8; 6],
    pub ssid: [u8; SSID_MAX],
    pub ssid_len: u8,
    /// From the DS Parameter Set or HT Operation element; 0 when neither is present.
    pub channel: u8,
    pub beacon_interval: u16,
    pub capability: u16,
    pub rsn: Option<Rsn>,
    pub wpa: Option<Rsn>,
    /// A beacon (else a probe response).
    pub beacon: bool,
    // w21-w begin: what joining needs
    /// Supported and extended supported rates (500 kbit/s units, bit 7: basic), in order.
    pub rates: [u8; 16],
    pub n_rates: u8,
    /// The HT Capabilities element's capability field, if the network has one.
    pub ht_cap: Option<u16>,
    /// The HT Operation element's primary channel, if any.
    pub ht_primary: u8,
    /// A WMM (QoS) element: the AP's QoS info byte.
    pub wmm: Option<u8>,
    /// The DTIM period (TIM element), 0 if none.
    pub dtim: u8,
    // w21-w end
    // w24-w begin
    /// The RSN Extension element's first octet (bit 5: SAE hash-to-element), if any.
    pub rsnxe: Option<u8>,
    /// The "SAE hash-to-element only" BSS membership selector (123) is in the rates.
    pub h2e_only: bool,
    // w24-w end
}

/// The security a network asks for, for `wifi scan`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Security {
    Open,
    Owe,
    Wep,
    Wpa,
    Wpa2,
    Wpa2Wpa3,
    Wpa3,
    Wpa2Enterprise,
    Wpa3Enterprise,
    /// An RSN element with AKMs we do not name.
    Other,
}

impl Security {
    pub fn name(self) -> &'static str {
        match self {
            Security::Open => "open",
            Security::Owe => "OWE",
            Security::Wep => "WEP",
            Security::Wpa => "WPA",
            Security::Wpa2 => "WPA2-PSK",
            Security::Wpa2Wpa3 => "WPA2/WPA3",
            Security::Wpa3 => "WPA3-SAE",
            Security::Wpa2Enterprise => "WPA2-EAP",
            Security::Wpa3Enterprise => "WPA3-EAP",
            Security::Other => "RSN?",
        }
    }
}

fn bit(t: u8) -> u32 {
    if t < 32 { 1 << t } else { 0 }
}

impl Bss {
    pub fn ssid(&self) -> &[u8] {
        &self.ssid[..self.ssid_len as usize]
    }

    /// Whether the SSID is hidden (empty or all NUL).
    pub fn hidden(&self) -> bool {
        self.ssid().iter().all(|&b| b == 0)
    }

    pub fn security(&self) -> Security {
        if let Some(r) = &self.rsn {
            let psk = r.akm & (bit(AKM_PSK) | bit(AKM_FT_PSK) | bit(AKM_PSK_SHA256)) != 0;
            let sae = r.akm & (bit(AKM_SAE) | bit(AKM_FT_SAE) | bit(AKM_SAE_EXT)) != 0;
            let eap3 = r.akm & (bit(AKM_8021X_SUITEB) | bit(AKM_8021X_SUITEB192)) != 0;
            let eap = r.akm & (bit(AKM_8021X) | bit(AKM_FT_8021X) | bit(AKM_8021X_SHA256)) != 0;
            return match (psk, sae) {
                (true, true) => Security::Wpa2Wpa3,
                (false, true) => Security::Wpa3,
                (true, false) => Security::Wpa2,
                _ if eap3 => Security::Wpa3Enterprise,
                _ if eap => Security::Wpa2Enterprise,
                _ if r.akm & bit(AKM_OWE) != 0 => Security::Owe,
                _ => Security::Other,
            };
        }
        if self.wpa.is_some() {
            Security::Wpa
        } else if self.capability & CAP_PRIVACY != 0 {
            Security::Wep
        } else {
            Security::Open
        }
    }
}

/// A little-endian cursor that never reads past its slice.
struct Cur<'a> {
    b: &'a [u8],
}

impl<'a> Cur<'a> {
    fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        if self.b.len() < n {
            return None;
        }
        let (h, t) = self.b.split_at(n);
        self.b = t;
        Some(h)
    }
    fn u16(&mut self) -> Option<u16> {
        self.take(2).map(|x| u16::from_le_bytes([x[0], x[1]]))
    }
}

/// Parses an RSN element body (9.4.2.24) or a WPA element body after its OUI and type
/// (`oui` = 00-0F-AC or 00-50-F2). Fields may end after any complete field; defaults then
/// apply (CCMP group and pairwise, 802.1X AKM) as the standard says. `None`: a truncated
/// field or a version other than 1.
pub fn parse_rsn(body: &[u8], oui: [u8; 3]) -> Option<Rsn> {
    let mut c = Cur { b: body };
    if c.u16()? != 1 {
        return None;
    }
    let mut r = Rsn { group: CIPHER_CCMP, pairwise: bit(CIPHER_CCMP), akm: bit(AKM_8021X), caps: 0, group_mgmt: CIPHER_BIP_CMAC128 };
    if c.b.is_empty() {
        return Some(r);
    }
    let suite = |s: &[u8]| -> u8 { if s[..3] == oui { s[3] } else { 0xff } };
    r.group = suite(c.take(4)?);
    if c.b.is_empty() {
        return Some(r);
    }
    let n = c.u16()? as usize;
    r.pairwise = 0;
    for _ in 0..n {
        r.pairwise |= bit(suite(c.take(4)?));
    }
    if c.b.is_empty() {
        return Some(r);
    }
    let n = c.u16()? as usize;
    r.akm = 0;
    for _ in 0..n {
        r.akm |= bit(suite(c.take(4)?));
    }
    if c.b.len() >= 2 {
        r.caps = c.u16()?;
    }
    // w24-w: the PMKID list, then the group management cipher (a truncated tail keeps
    // the defaults)
    if c.b.len() >= 2 {
        let n = c.u16()? as usize;
        if c.take(16 * n).is_some() && c.b.len() >= 4 {
            r.group_mgmt = suite(c.take(4)?);
        }
    }
    Some(r)
}

const OUI_IEEE: [u8; 3] = [0x00, 0x0f, 0xac];
const OUI_MS: [u8; 3] = [0x00, 0x50, 0xf2];

/// The elements of a beacon or probe-response body, given to `f(id, body)`. Stops at the
/// first element whose length runs past the end; returns whether the walk was clean.
pub fn elements(mut ies: &[u8], mut f: impl FnMut(u8, &[u8])) -> bool {
    while !ies.is_empty() {
        if ies.len() < 2 {
            return false;
        }
        let (id, len) = (ies[0], ies[1] as usize);
        let Some(body) = ies.get(2..2 + len) else { return false };
        f(id, body);
        ies = &ies[2 + len..];
    }
    true
}

/// Parses an 802.11 frame (without the FCS). `None` unless it is a beacon or a probe
/// response from an ESS (infrastructure) network with a well-formed fixed part.
pub fn parse(frame: &[u8]) -> Option<Bss> {
    let fc = *frame.first()?;
    let (ftype, sub) = ((fc >> 2) & 3, fc >> 4);
    if fc & 3 != 0 || ftype != 0 || (sub != SUBTYPE_BEACON && sub != SUBTYPE_PROBE_RESP) {
        return None;
    }
    // FC 2, duration 2, addr1..3, sequence 2; then timestamp 8, interval 2, capability 2.
    let fixed = frame.get(24..36)?;
    let mut b = Bss { beacon: sub == SUBTYPE_BEACON, ..Bss::default() };
    b.bssid.copy_from_slice(&frame[16..22]);
    b.beacon_interval = u16::from_le_bytes([fixed[8], fixed[9]]);
    b.capability = u16::from_le_bytes([fixed[10], fixed[11]]);
    if b.capability & CAP_ESS == 0 {
        return None;
    }
    let mut ssid_seen = false;
    let mut ht_channel = 0u8;
    elements(&frame[36..], |id, body| match id {
        EID_SSID if !ssid_seen => {
            ssid_seen = true;
            let n = body.len().min(SSID_MAX);
            b.ssid[..n].copy_from_slice(&body[..n]);
            b.ssid_len = n as u8;
        }
        EID_DS if body.len() == 1 && b.channel == 0 => b.channel = body[0],
        EID_HT_OP if !body.is_empty() && ht_channel == 0 => {
            ht_channel = body[0];
            b.ht_primary = body[0]; // w21-w
        }
        // w21-w begin
        EID_RATES | EID_EXT_RATES => {
            // w24-w: BSS membership selector 123 (SAE H2E only), not a rate
            if body.contains(&(0x80 | 123)) {
                b.h2e_only = true;
            }
            for &r in body.iter().filter(|&&r| r != 0x80 | 123) {
                if (b.n_rates as usize) < b.rates.len() {
                    b.rates[b.n_rates as usize] = r;
                    b.n_rates += 1;
                }
            }
        }
        EID_HT_CAP if body.len() >= 2 && b.ht_cap.is_none() => b.ht_cap = Some(u16::from_le_bytes([body[0], body[1]])),
        EID_TIM if body.len() >= 2 => b.dtim = body[1],
        EID_VENDOR if b.wmm.is_none() && body.len() >= 7 && body[..3] == OUI_MS && body[3] == 2 && (body[4] == 0 || body[4] == 1) && body[5] == 1 => b.wmm = Some(body[6]),
        // w21-w end
        EID_RSN if b.rsn.is_none() => b.rsn = parse_rsn(body, OUI_IEEE),
        EID_RSNXE if b.rsnxe.is_none() => b.rsnxe = Some(body.first().copied().unwrap_or(0)), // w24-w
        EID_VENDOR if b.wpa.is_none() && body.len() >= 4 && body[..3] == OUI_MS && body[3] == 1 => {
            b.wpa = parse_rsn(&body[4..], OUI_MS)
        }
        _ => {}
    });
    if b.channel == 0 {
        b.channel = ht_channel;
    }
    Some(b)
}

/// The probe request frame for an active scan (9.3.3.9): broadcast, wildcard SSID (or
/// `ssid`), and the supported-rates elements for `band5`. W1 never sends it (the radio
/// stays receive-only); kept for W2 and covered by the host tests.
pub fn probe_request(src: [u8; 6], ssid: &[u8], band5: bool, seq: u16) -> Option<alloc::vec::Vec<u8>> {
    if ssid.len() > SSID_MAX {
        return None;
    }
    let mut f = alloc::vec::Vec::with_capacity(64);
    f.extend_from_slice(&[0x40, 0x00, 0x00, 0x00]);
    f.extend_from_slice(&[0xff; 6]);
    f.extend_from_slice(&src);
    f.extend_from_slice(&[0xff; 6]);
    f.extend_from_slice(&(seq << 4).to_le_bytes());
    f.push(EID_SSID);
    f.push(ssid.len() as u8);
    f.extend_from_slice(ssid);
    if band5 {
        f.extend_from_slice(&[1, 8, 0x8c, 0x12, 0x98, 0x24, 0xb0, 0x48, 0x60, 0x6c]);
    } else {
        f.extend_from_slice(&[1, 8, 0x82, 0x84, 0x8b, 0x96, 0x0c, 0x12, 0x18, 0x24]);
        f.extend_from_slice(&[50, 4, 0x30, 0x48, 0x60, 0x6c]);
    }
    Some(f)
}
