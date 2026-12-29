// w22-f begin (the whole file)
//! WPA2-Personal in the driver (step W3): choosing the security of a network, the RSN
//! element of the association request, and the supplicant's side of the 4-way handshake
//! and the group key handshake (IEEE 802.11-2020 12.7.6, 12.7.7) over EAPOL-Key frames
//! (IEEE 802.1X-2020, ethertype 0x888E). Written for Hydra from the standard (no ported
//! code). Pure: frames in, frames and key installs out; time and randomness are the
//! caller's, so the host tests drive it against a scripted authenticator.
//!
//! Only AKM 00-0F-AC:2 (PSK, SHA-1), key descriptor version 2 (HMAC-SHA1-128 MIC, AES key
//! wrap), pairwise CCMP and a CCMP or TKIP group key. The PMK is the only long-lived secret;
//! every key is wiped when it is dropped. Nothing here logs key material.
//!
//! Defences: the replay counter must grow (12.7.2), message 3 must carry the ANonce of
//! message 1 and an RSN element equal to the beacon's (else deauthentication, reason 17),
//! keys are never installed twice (a retransmitted message 3 or group message 1 with the
//! same key gets its answer but does not reset the packet numbers: the KRACK attacks).

use alloc::vec::Vec;

use crate::crypto::{self, wipe};
use crate::ieee80211::{self, Bss, Rsn};

/// The EAPOL ethertype.
pub const ETHERTYPE_EAPOL: u16 = 0x888e;
/// Reason codes (IEEE 802.11-2020 Table 9-49).
pub const REASON_UNSPECIFIED: u16 = 1;
pub const REASON_MIC_FAILURE: u16 = 14;
pub const REASON_4WAY_TIMEOUT: u16 = 15;
pub const REASON_GROUP_TIMEOUT: u16 = 16;
pub const REASON_IE_DIFFERENT: u16 = 17;

/// Each step of the handshake waits this long for the access point (ms); after
/// [`TRIES`] waits without progress the handshake fails (reason 15).
pub const STAGE_MS: u64 = 1000;
pub const TRIES: u8 = 3;
/// Message 1 retransmissions after which the handshake is given up (the access point keeps
/// refusing our message 2: the passphrase does not match).
pub const MAX_MSG1: u32 = 6;
/// How long to wait for the first message 1 after the association (review 1 L9: some
/// access points take a few seconds to start the handshake).
pub const MSG1_WAIT_MS: u64 = 6000;
/// How long after a pairwise key is installed a message 3 may still come unprotected
/// (the access point did not get our message 4 and sends message 3 again, review 1 L2).
pub const MSG3_CLEAR_MS: u64 = 5000;

/// Key information bits.
pub const KI_VERSION: u16 = 7;
pub const KI_PAIRWISE: u16 = 1 << 3;
pub const KI_INSTALL: u16 = 1 << 6;
pub const KI_ACK: u16 = 1 << 7;
pub const KI_MIC: u16 = 1 << 8;
pub const KI_SECURE: u16 = 1 << 9;
pub const KI_ERROR: u16 = 1 << 10;
pub const KI_REQUEST: u16 = 1 << 11;
pub const KI_ENCRYPTED: u16 = 1 << 12;
/// Key descriptor version 2: HMAC-SHA1-128 and AES key wrap.
pub const VERSION_AES: u16 = 2;
/// Descriptor type of RSN EAPOL-Key frames.
pub const DESC_RSN: u8 = 2;
/// The EAPOL-Key body before the key data (95) and the EAPOL header (4).
pub const KEY_FIXED: usize = 95;
pub const EAPOL_HDR: usize = 4;

fn bit(t: u8) -> u32 {
    if t < 32 {
        1 << t
    } else {
        0
    }
}

/// How Hydra joins a network.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Sec {
    Open,
    /// WPA2-Personal: AKM PSK, pairwise CCMP, this group cipher (CCMP or TKIP).
    Psk { group: u8 },
    // w24-w begin
    /// WPA2-Personal with protected management frames (the access point is PMF capable or
    /// requires it).
    PskPmf { group: u8, required: bool },
    /// WPA3-Personal: AKM SAE (8), pairwise CCMP, H2E or hunting and pecking, PMF (unless
    /// the access point is not even PMF capable).
    Sae { group: u8, h2e: bool, pmf: bool, required: bool },
    // w24-w end
}

impl Sec {
    pub fn name(&self) -> &'static str {
        match self {
            Sec::Open => "open",
            Sec::Psk { group: ieee80211::CIPHER_TKIP } => "WPA2-PSK (CCMP, TKIP group key)",
            Sec::Psk { .. } => "WPA2-PSK (CCMP)",
            // w24-w begin
            Sec::PskPmf { group: ieee80211::CIPHER_TKIP, .. } => "WPA2-PSK (CCMP, TKIP group key, PMF)",
            Sec::PskPmf { .. } => "WPA2-PSK (CCMP, PMF)",
            Sec::Sae { h2e: true, pmf: true, .. } => "WPA3-SAE (CCMP, H2E, PMF)",
            Sec::Sae { h2e: false, pmf: true, .. } => "WPA3-SAE (CCMP, hunting and pecking, PMF)",
            Sec::Sae { h2e: true, .. } => "WPA3-SAE (CCMP, H2E, no PMF)",
            Sec::Sae { .. } => "WPA3-SAE (CCMP, hunting and pecking, no PMF)",
            // w24-w end
        }
    }

    // w24-w begin
    /// Whether keys are negotiated (not open).
    pub fn secured(&self) -> bool {
        !matches!(self, Sec::Open)
    }

    /// The group cipher.
    pub fn group(&self) -> u8 {
        match *self {
            Sec::Open => 0,
            Sec::Psk { group } | Sec::PskPmf { group, .. } | Sec::Sae { group, .. } => group,
        }
    }

    /// The AKM suite type.
    pub fn akm(&self) -> u8 {
        match self {
            Sec::Open => 0,
            Sec::Psk { .. } | Sec::PskPmf { .. } => ieee80211::AKM_PSK,
            Sec::Sae { .. } => ieee80211::AKM_SAE,
        }
    }

    /// Whether management frames are protected on the link.
    pub fn pmf(&self) -> bool {
        matches!(self, Sec::PskPmf { .. } | Sec::Sae { pmf: true, .. })
    }

    /// Whether the access point requires PMF (our MFPR bit too).
    pub fn pmf_required(&self) -> bool {
        matches!(self, Sec::PskPmf { required: true, .. } | Sec::Sae { required: true, .. })
    }

    pub fn is_sae(&self) -> bool {
        matches!(self, Sec::Sae { .. })
    }

    /// The short word programs see (`akm=`).
    pub fn word(&self) -> &'static str {
        match self {
            Sec::Open => "open",
            Sec::Psk { .. } | Sec::PskPmf { .. } => "psk",
            Sec::Sae { .. } => "sae",
        }
    }
    // w24-w end
}

// w24-w begin
/// What the driver may use: WPA3-SAE, PMF (knobs `no-sae`, `no-pmf` turn them off).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Policy {
    pub sae: bool,
    pub pmf: bool,
}

impl Policy {
    /// Step W3's behaviour: WPA2-PSK only, no PMF.
    pub const WPA2: Policy = Policy { sae: false, pmf: false };
    pub const FULL: Policy = Policy { sae: true, pmf: true };
}

/// The driver's policy (bit 0: SAE, bit 1: PMF). The driver sets it at start
/// ([`set_policy`]); until then, and in the older host tests, it is step W3's.
static POLICY: core::sync::atomic::AtomicU8 = core::sync::atomic::AtomicU8::new(0);

pub fn set_policy(p: Policy) {
    POLICY.store(p.sae as u8 | (p.pmf as u8) << 1, core::sync::atomic::Ordering::Relaxed);
}

pub fn policy() -> Policy {
    let v = POLICY.load(core::sync::atomic::Ordering::Relaxed);
    Policy { sae: v & 1 != 0, pmf: v & 2 != 0 }
}

/// How to join `b` with the driver's policy, or why Hydra cannot.
pub fn choose(b: &Bss) -> Result<Sec, &'static str> {
    choose_with(b, &policy())
}

/// The `caps=` words of `MSG_WIFI_INFO` for a policy.
pub fn caps_words(p: &Policy) -> &'static str {
    match (p.sae, p.pmf) {
        (true, true) => "sae h2e pmf",
        (true, false) => "sae h2e",
        (false, true) => "pmf",
        (false, false) => "",
    }
}
// w24-w end

/// How to join `b` under policy `p`, or why Hydra cannot.
pub fn choose_with(b: &Bss, p: &Policy) -> Result<Sec, &'static str> {
    let Some(r) = &b.rsn else {
        if b.wpa.is_some() {
            return Err("the network uses WPA (version 1, TKIP) only: not supported; set the router to WPA2 (AES/CCMP)");
        }
        if b.capability & (1 << 4) != 0 {
            return Err("the network uses WEP: not supported");
        }
        return Ok(Sec::Open);
    };
    let psk = r.akm & bit(ieee80211::AKM_PSK) != 0;
    // w24-w: SAE (AKM 8) when the policy allows it, preferred over PSK (transition mode)
    let sae8 = p.sae && r.akm & bit(ieee80211::AKM_SAE) != 0;
    if !psk && !sae8 {
        let sae = r.akm & (bit(ieee80211::AKM_SAE) | bit(ieee80211::AKM_FT_SAE) | bit(ieee80211::AKM_SAE_EXT)) != 0;
        let eap = r.akm & (bit(ieee80211::AKM_8021X) | bit(ieee80211::AKM_FT_8021X) | bit(ieee80211::AKM_8021X_SHA256) | bit(ieee80211::AKM_8021X_SUITEB) | bit(ieee80211::AKM_8021X_SUITEB192)) != 0;
        return Err(if sae && p.sae {
            "the network offers only WPA3-SAE variants Hydra does not have (FT-SAE or SAE with a larger group, AKM 24)"
        } else if sae {
            "WPA3 not supported yet here: the network is WPA3-SAE only and SAE is off (boot word rtwnosae)"
        } else if eap {
            "the network is WPA2/WPA3-Enterprise (802.1X): not supported"
        } else if r.akm & bit(ieee80211::AKM_PSK_SHA256) != 0 {
            "the network asks for PSK-SHA256 with protected management frames only: not supported yet (step W4)"
        } else if r.akm & bit(ieee80211::AKM_FT_PSK) != 0 {
            "the network offers fast transition (802.11r) PSK only: not supported"
        } else if r.akm & bit(ieee80211::AKM_OWE) != 0 {
            "the network uses OWE (enhanced open): not supported yet"
        } else {
            "the network asks for an authentication Hydra does not know"
        });
    }
    if r.pairwise & bit(ieee80211::CIPHER_CCMP) == 0 {
        return Err("the network offers no CCMP (AES) pairwise cipher (TKIP only): set the router to WPA2-AES");
    }
    if r.group != ieee80211::CIPHER_CCMP && r.group != ieee80211::CIPHER_TKIP {
        return Err("the network's group cipher is neither CCMP nor TKIP: not supported");
    }
    // w24-w: PMF (MFPC bit 7, MFPR bit 6) with BIP-CMAC-128 only
    let mfpr = r.caps & (1 << 6) != 0;
    let mfpc = r.caps & (1 << 7) != 0 || mfpr;
    let bip_ok = r.group_mgmt == ieee80211::CIPHER_BIP_CMAC128;
    if mfpr && !p.pmf {
        // (MFP required (bit 6): needs protected management frames, step W4)
        return Err(if p.sae { "the network requires protected management frames (PMF), which are switched off (boot word rtwnopmf)" } else { "the network requires protected management frames (PMF): not supported yet (comes with WPA3 in step W4)" });
    }
    if mfpr && !bip_ok {
        return Err("the network requires protected management frames with a group management cipher other than BIP-CMAC-128: not supported");
    }
    let pmf = p.pmf && mfpc && bip_ok;
    if sae8 {
        let h2e = b.rsnxe.is_some_and(|x| x & (1 << 5) != 0) || b.h2e_only;
        return Ok(Sec::Sae { group: r.group, h2e, pmf, required: mfpr });
    }
    if b.h2e_only {
        return Err("the network takes only WPA3-SAE with hash-to-element, which is switched off");
    }
    if pmf {
        return Ok(Sec::PskPmf { group: r.group, required: mfpr });
    }
    Ok(Sec::Psk { group: r.group })
}

/// Our RSN element (with its ID and length) for group cipher `group`: version 1, pairwise
/// CCMP, AKM PSK, capabilities 0 (no PMF; one replay counter each).
pub fn rsn_ie(group: u8) -> [u8; 22] {
    [48, 20, 1, 0, 0x00, 0x0f, 0xac, group, 1, 0, 0x00, 0x0f, 0xac, ieee80211::CIPHER_CCMP, 1, 0, 0x00, 0x0f, 0xac, ieee80211::AKM_PSK, 0, 0]
}

// w24-w begin
/// Our RSN element (with its ID and length) for `sec`: version 1, its group cipher,
/// pairwise CCMP, its AKM, capabilities (MFPC, and MFPR when the network requires PMF), and
/// the PMKID of an SAE exchange (or a cached PMKSA) when given. [`rsn_ie`] for WPA2-PSK
/// without PMF (step W3's bytes).
pub fn rsn_ie_for(sec: &Sec, pmkid: Option<&[u8; 16]>) -> Vec<u8> {
    let caps: u16 = if sec.pmf() { 1 << 7 | if sec.pmf_required() { 1 << 6 } else { 0 } } else { 0 };
    let mut v = alloc::vec![48, 0, 1, 0, 0x00, 0x0f, 0xac, sec.group(), 1, 0, 0x00, 0x0f, 0xac, ieee80211::CIPHER_CCMP, 1, 0, 0x00, 0x0f, 0xac, sec.akm()];
    v.extend_from_slice(&caps.to_le_bytes());
    if let Some(id) = pmkid {
        v.extend_from_slice(&[1, 0]);
        v.extend_from_slice(id);
    }
    v[1] = (v.len() - 2) as u8;
    v
}

/// Our RSN Extension element for SAE with hash-to-element (bit 5), or `None`.
pub fn rsnxe_for(sec: &Sec) -> Option<[u8; 3]> {
    match sec {
        Sec::Sae { h2e: true, .. } => Some([244, 1, 1 << 5]),
        _ => None,
    }
}

/// The PTK of AKM 8 (SAE): KDF-SHA256-384(PMK, "Pairwise key expansion", the same data as
/// [`derive_ptk`]) (12.7.1.3, the SHA-256 KDF of 12.7.1.6.2).
pub fn derive_ptk_sha256(pmk: &[u8; 32], aa: &[u8; 6], spa: &[u8; 6], anonce: &[u8; 32], snonce: &[u8; 32]) -> Ptk {
    let (a1, a2) = min_max(aa, spa);
    let (n1, n2) = min_max(anonce, snonce);
    let mut data = [0u8; 76];
    data[..6].copy_from_slice(a1);
    data[6..12].copy_from_slice(a2);
    data[12..44].copy_from_slice(n1);
    data[44..76].copy_from_slice(n2);
    let mut out = [0u8; 48];
    crate::kdf::kdf_sha256(pmk, b"Pairwise key expansion", &data, 384, &mut out);
    let mut p = Ptk { kck: [0; 16], kek: [0; 16], tk: [0; 16] };
    p.kck.copy_from_slice(&out[..16]);
    p.kek.copy_from_slice(&out[16..32]);
    p.tk.copy_from_slice(&out[32..48]);
    wipe(&mut out);
    p
}

/// The MIC of EAPOL frame `f` for key descriptor version 0 (AKM-defined; AKM 8: AES-128-CMAC
/// with the KCK, 16 bytes).
pub fn mic_cmac(kck: &[u8; 16], f: &[u8]) -> [u8; 16] {
    let mut z = f.to_vec();
    if z.len() >= EAPOL_HDR + KEY_FIXED {
        z[EAPOL_HDR + 77..EAPOL_HDR + 93].fill(0);
    }
    crate::kdf::cmac(kck, &[&z])
}
// w24-w end

/// The pairwise transient key for CCMP (PRF-384): KCK, KEK, TK.
pub struct Ptk {
    pub kck: [u8; 16],
    pub kek: [u8; 16],
    pub tk: [u8; 16],
}

impl Drop for Ptk {
    fn drop(&mut self) {
        wipe(&mut self.kck);
        wipe(&mut self.kek);
        wipe(&mut self.tk);
    }
}

fn min_max<'a>(a: &'a [u8], b: &'a [u8]) -> (&'a [u8], &'a [u8]) {
    if a <= b {
        (a, b)
    } else {
        (b, a)
    }
}

/// PTK = PRF-384(PMK, "Pairwise key expansion", Min(AA, SPA) || Max(AA, SPA) ||
/// Min(ANonce, SNonce) || Max(ANonce, SNonce)) (12.7.1.3).
pub fn derive_ptk(pmk: &[u8; 32], aa: &[u8; 6], spa: &[u8; 6], anonce: &[u8; 32], snonce: &[u8; 32]) -> Ptk {
    let (a1, a2) = min_max(aa, spa);
    let (n1, n2) = min_max(anonce, snonce);
    let mut data = [0u8; 76];
    data[..6].copy_from_slice(a1);
    data[6..12].copy_from_slice(a2);
    data[12..44].copy_from_slice(n1);
    data[44..76].copy_from_slice(n2);
    let mut out = [0u8; 48];
    crypto::prf(pmk, b"Pairwise key expansion", &data, &mut out);
    let mut p = Ptk { kck: [0; 16], kek: [0; 16], tk: [0; 16] };
    p.kck.copy_from_slice(&out[..16]);
    p.kek.copy_from_slice(&out[16..32]);
    p.tk.copy_from_slice(&out[32..48]);
    wipe(&mut out);
    p
}

/// An EAPOL-Key frame (the EAPOL header included).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Key<'a> {
    pub eapol_version: u8,
    pub info: u16,
    pub key_len: u16,
    pub replay: u64,
    pub nonce: [u8; 32],
    pub rsc: u64,
    pub mic: [u8; 16],
    pub data: &'a [u8],
    /// The whole EAPOL frame (for the MIC check).
    pub raw: &'a [u8],
}

/// Parses an EAPOL frame that is an RSN EAPOL-Key frame; `None` otherwise or if malformed.
pub fn parse_key(f: &[u8]) -> Option<Key<'_>> {
    if f.len() < EAPOL_HDR + KEY_FIXED || f[1] != 3 || !(1..=3).contains(&f[0]) {
        return None;
    }
    let body_len = u16::from_be_bytes([f[2], f[3]]) as usize;
    let f = f.get(..EAPOL_HDR + body_len)?;
    let b = &f[EAPOL_HDR..];
    if b.len() < KEY_FIXED || b[0] != DESC_RSN {
        return None;
    }
    let dlen = u16::from_be_bytes([b[93], b[94]]) as usize;
    let data = b.get(KEY_FIXED..KEY_FIXED + dlen)?;
    let mut nonce = [0u8; 32];
    nonce.copy_from_slice(&b[13..45]);
    let mut mic = [0u8; 16];
    mic.copy_from_slice(&b[77..93]);
    Some(Key {
        eapol_version: f[0],
        info: u16::from_be_bytes([b[1], b[2]]),
        key_len: u16::from_be_bytes([b[3], b[4]]),
        replay: u64::from_be_bytes(b[5..13].try_into().unwrap()),
        nonce,
        rsc: u64::from_le_bytes(b[61..69].try_into().unwrap()),
        mic,
        data,
        raw: f,
    })
}

/// The MIC of EAPOL frame `f` (its MIC field taken as zero): HMAC-SHA1-128 with `kck`.
pub fn mic(kck: &[u8; 16], f: &[u8]) -> [u8; 16] {
    let mut z = f.to_vec();
    if z.len() >= EAPOL_HDR + KEY_FIXED {
        z[EAPOL_HDR + 77..EAPOL_HDR + 93].fill(0);
    }
    let h = crypto::hmac_sha1(kck, &[&z]);
    let mut m = [0u8; 16];
    m.copy_from_slice(&h[..16]);
    m
}

/// Builds an EAPOL-Key frame; with `kck` its MIC is filled in.
pub fn build_key(eapol_version: u8, info: u16, key_len: u16, replay: u64, nonce: &[u8; 32], rsc: u64, data: &[u8], kck: Option<&[u8; 16]>) -> Vec<u8> {
    let body = KEY_FIXED + data.len();
    let mut f = Vec::with_capacity(EAPOL_HDR + body);
    f.extend_from_slice(&[eapol_version, 3]);
    f.extend_from_slice(&(body as u16).to_be_bytes());
    f.push(DESC_RSN);
    f.extend_from_slice(&info.to_be_bytes());
    f.extend_from_slice(&key_len.to_be_bytes());
    f.extend_from_slice(&replay.to_be_bytes());
    f.extend_from_slice(nonce);
    f.extend_from_slice(&[0; 16]); // key IV
    f.extend_from_slice(&rsc.to_le_bytes());
    f.extend_from_slice(&[0; 8]); // reserved
    f.extend_from_slice(&[0; 16]); // MIC
    f.extend_from_slice(&(data.len() as u16).to_be_bytes());
    f.extend_from_slice(data);
    if let Some(k) = kck {
        let m = mic(k, &f);
        f[EAPOL_HDR + 77..EAPOL_HDR + 93].copy_from_slice(&m);
    }
    f
}

/// A GTK from the key data: key ID and key.
pub struct Gtk {
    pub id: u8,
    pub key: Vec<u8>,
}

impl Drop for Gtk {
    fn drop(&mut self) {
        wipe(&mut self.key);
    }
}

/// The plaintext key data's elements: the RSN element (body) and the GTK KDE
/// (00-0F-AC:1). Padding (0xDD then zeros) ends the walk.
pub fn parse_kdes(d: &[u8]) -> (Option<&[u8]>, Option<Gtk>) {
    let (mut rsn, mut gtk) = (None, None);
    let mut i = 0;
    while i + 2 <= d.len() {
        let (id, len) = (d[i], d[i + 1] as usize);
        if id == 0xdd && len == 0 {
            break;
        }
        let Some(body) = d.get(i + 2..i + 2 + len) else { break };
        match id {
            48 if rsn.is_none() => rsn = Some(body),
            0xdd if body.len() >= 6 && body[..4] == [0x00, 0x0f, 0xac, 1] && gtk.is_none() => {
                let k = &body[6..];
                if k.len() == 16 || k.len() == 32 {
                    gtk = Some(Gtk { id: body[4] & 3, key: k.to_vec() });
                }
            }
            _ => {}
        }
        i += 2 + len;
    }
    (rsn, gtk)
}

// w25-w begin
/// The failure text of a message 1 whose PMKID is not ours (`link.rs` matches it).
pub const PMKID_MISMATCH: &str = "the access point's message 1 names another PMKID (it forgot our cached PMKSA)";
/// The PMKID KDE (00-0F-AC:4) of message 1's key data, if any.
pub fn parse_pmkid_kde(d: &[u8]) -> Option<[u8; 16]> {
    let mut i = 0;
    while i + 2 <= d.len() {
        let (id, len) = (d[i], d[i + 1] as usize);
        if id == 0xdd && len == 0 {
            break;
        }
        let body = d.get(i + 2..i + 2 + len)?;
        if id == 0xdd && body.len() == 20 && body[..4] == [0x00, 0x0f, 0xac, 4] {
            return body[4..20].try_into().ok();
        }
        i += 2 + len;
    }
    None
}
// w25-w end

// w24-w begin
/// w24-w review 1: the first octet of the RSNXE (element 244) in the plaintext key data, if
/// any (an empty one counts as 0).
pub fn parse_rsnxe(d: &[u8]) -> Option<u8> {
    let mut i = 0;
    while i + 2 <= d.len() {
        let (id, len) = (d[i], d[i + 1] as usize);
        if id == 0xdd && len == 0 {
            break;
        }
        let body = d.get(i + 2..i + 2 + len)?;
        if id == ieee80211::EID_RSNXE {
            return Some(body.first().copied().unwrap_or(0));
        }
        i += 2 + len;
    }
    None
}

/// w24-w review 2: the Transition Disable KDE of the plaintext key data: its first bitmap
/// octet (bit 0 WPA3-Personal), if any. w29-w: its selector is the Wi-Fi Alliance's
/// 50-6F-9A:0x20 (WPA3 Specification 3.x, hostapd's `WFA_KEY_DATA_TRANSITION_DISABLE`), not
/// 00-0F-AC:0x20 as wave 24 had it: a real access point's KDE was never seen.
pub fn parse_td_kde(d: &[u8]) -> Option<u8> {
    const TD_KDE: [u8; 4] = [0x50, 0x6f, 0x9a, 0x20];
    let mut i = 0;
    while i + 2 <= d.len() {
        let (id, len) = (d[i], d[i + 1] as usize);
        if id == 0xdd && len == 0 {
            break;
        }
        let body = d.get(i + 2..i + 2 + len)?;
        if id == 0xdd && body.len() >= 5 && body[..4] == TD_KDE {
            return Some(body[4]);
        }
        i += 2 + len;
    }
    None
}

/// The IGTK KDE (00-0F-AC:9) of the plaintext key data, if any.
pub fn parse_igtk_kde(d: &[u8]) -> Option<crate::pmf::Igtk> {
    let mut i = 0;
    while i + 2 <= d.len() {
        let (id, len) = (d[i], d[i + 1] as usize);
        if id == 0xdd && len == 0 {
            break;
        }
        let body = d.get(i + 2..i + 2 + len)?;
        if id == 0xdd && body.len() >= 4 && body[..4] == [0x00, 0x0f, 0xac, 9] {
            return crate::pmf::parse_igtk(&body[4..]);
        }
        i += 2 + len;
    }
    None
}
// w24-w end

/// Whether the RSN element of message 3 says what the beacon said (12.7.6.4: "bitwise
/// identical", compared field by field as wpa_supplicant does when the bytes differ only
/// in defaults).
pub fn same_rsn(body: &[u8], ap: &Rsn) -> bool {
    match ieee80211::parse_rsn(body, [0x00, 0x0f, 0xac]) {
        // (w24-w review 1: the group management cipher too)
        Some(r) => r.group == ap.group && r.pairwise == ap.pairwise && r.akm == ap.akm && (r.caps & 0x00c0) == (ap.caps & 0x00c0) && r.group_mgmt == ap.group_mgmt,
        None => false,
    }
}

/// What the supplicant asks its caller to do.
#[derive(Debug, PartialEq, Eq)]
pub enum Out {
    /// Send this EAPOL frame to the access point (protected if a pairwise key is installed).
    Send(Vec<u8>),
    /// Install this CCMP temporal key as the pairwise key.
    Pairwise([u8; 16]),
    /// Install this group key (16 bytes for CCMP, 32 for TKIP) with key ID and receive
    /// sequence counter.
    Group { id: u8, key: Vec<u8>, rsc: u64 },
    /// w24-w: the integrity group key (PMF): key ID 4 or 5, IPN, key.
    Igtk { id: u16, ipn: u64, key: [u8; 16] },
    /// w24-w review 2: a line for the log (details of a refusal).
    Note(alloc::string::String),
    /// w24-w review 2: message 3's Transition Disable KDE (bit 0: WPA3-Personal).
    TransitionDisable(u8),
    /// The first 4-way handshake finished: the port opens.
    Done,
    /// A later handshake (pairwise or group rekey) finished.
    Rekeyed { group: bool },
    /// Give up: deauthenticate with this reason.
    Fail(&'static str, u16),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Phase {
    /// Waiting for message 1.
    Msg1,
    /// Message 2 sent, waiting for message 3.
    Msg3,
    /// Keys installed.
    Done,
}

pub struct Supplicant {
    pmk: [u8; 32],
    aa: [u8; 6],
    spa: [u8; 6],
    own_ie: Vec<u8>,
    /// w24-w: the AKM (2 PSK, 8 SAE: key descriptor version 0, AES-CMAC, the SHA-256 KDF)
    /// and whether PMF is on (message 3 must carry an IGTK).
    pub akm: u8,
    pub pmf: bool,
    installed_igtk: Option<(u16, [u8; 16])>,
    /// Review 1: the first octet of the access point's RSNXE in its beacon (message 3 must
    /// repeat it).
    pub ap_rsnxe: Option<u8>,
    ap: Rsn,
    pub group: u8,
    pub phase: Phase,
    anonce: Option<[u8; 32]>,
    snonce: [u8; 32],
    /// A new handshake takes a new SNonce (message 1 retransmissions keep it).
    new_snonce: bool,
    tptk: Option<Ptk>,
    ptk: Option<Ptk>,
    /// The highest replay counter of a frame whose MIC was good.
    replay: Option<u64>,
    deadline: u64,
    tries: u8,
    last_sent: Option<Vec<u8>>,
    pub msg1s: u32,
    pub sent_msg2: bool,
    /// The replay counter of the message 1 whose ANonce we answered (review 1 L4: message
    /// 3 must have a higher one).
    msg1_replay: u64,
    /// The replay counter of this association's first message 1 (review 2 M-C).
    first_msg1: Option<u64>,
    /// Review 1 M3: evidence that the access point refused our message 2 (it sent message
    /// 1 again after it, before any message 3): a wrong passphrase, or a lost frame.
    pub suspect: bool,
    /// What is installed (the KRACK checks): the TK, the group key and its ID.
    installed_tk: Option<[u8; 16]>,
    installed_gtk: Option<(u8, Vec<u8>)>,
    /// The port is open (the first handshake finished).
    pub authorized: bool,
    pub gtk_id: u8,
    pub group_rekeys: u32,
    pub ptk_rekeys: u32,
    /// w25-w: the PMKID of the cached PMKSA this association used (none for a fresh SAE):
    /// a message 1 naming another PMKID means the access point does not use our PMK.
    pub cached_pmkid: Option<[u8; 16]>,
}

impl Drop for Supplicant {
    fn drop(&mut self) {
        self.wipe();
    }
}

impl Supplicant {
    /// After the association with `aa` (our address `spa`), whose beacon's RSN element was
    /// `ap`; `group` is the group cipher of our RSN element.
    pub fn new(pmk: &[u8; 32], aa: [u8; 6], spa: [u8; 6], ap: Rsn, group: u8, now: u64) -> Supplicant {
        Supplicant::new_for(pmk, aa, spa, ap, &Sec::Psk { group }, rsn_ie(group).to_vec(), now)
    }

    /// w24-w: for any [`Sec`], with the RSN element of our association request.
    pub fn new_for(pmk: &[u8; 32], aa: [u8; 6], spa: [u8; 6], ap: Rsn, sec: &Sec, own_ie: Vec<u8>, now: u64) -> Supplicant {
        let group = sec.group();
        Supplicant {
            pmk: *pmk,
            aa,
            spa,
            own_ie,
            akm: sec.akm(),
            pmf: sec.pmf(),
            installed_igtk: None,
            ap_rsnxe: None,
            ap,
            group,
            phase: Phase::Msg1,
            anonce: None,
            snonce: [0; 32],
            new_snonce: true,
            tptk: None,
            ptk: None,
            replay: None,
            deadline: now + MSG1_WAIT_MS,
            // (one long wait for the first message 1, review 1 L9)
            tries: TRIES - 1,
            last_sent: None,
            msg1s: 0,
            sent_msg2: false,
            msg1_replay: 0,
            first_msg1: None,
            suspect: false,
            installed_tk: None,
            installed_gtk: None,
            authorized: false,
            gtk_id: 0,
            group_rekeys: 0,
            ptk_rekeys: 0,
            cached_pmkid: None,
        }
    }

    /// Wipes every secret (the link went down).
    pub fn wipe(&mut self) {
        wipe(&mut self.pmk);
        wipe(&mut self.snonce);
        self.tptk = None;
        self.ptk = None;
        if let Some(t) = self.installed_tk.as_mut() {
            wipe(t);
        }
        self.installed_tk = None;
        if let Some((_, g)) = self.installed_gtk.as_mut() {
            wipe(g);
        }
        self.installed_gtk = None;
        if let Some((_, k)) = self.installed_igtk.as_mut() {
            wipe(k);
        }
        self.installed_igtk = None;
        self.last_sent = None;
    }

    // w24-w begin
    /// The key descriptor version this AKM uses (2: HMAC-SHA1 and AES key wrap; 0: AKM
    /// defined, for SAE AES-CMAC and AES key wrap).
    pub fn version(&self) -> u16 {
        if self.akm == ieee80211::AKM_SAE {
            0
        } else {
            VERSION_AES
        }
    }

    fn mic_of(&self, kck: &[u8; 16], f: &[u8]) -> [u8; 16] {
        if self.akm == ieee80211::AKM_SAE {
            mic_cmac(kck, f)
        } else {
            mic(kck, f)
        }
    }

    fn ptk_of(&self, anonce: &[u8; 32]) -> Ptk {
        if self.akm == ieee80211::AKM_SAE {
            derive_ptk_sha256(&self.pmk, &self.aa, &self.spa, anonce, &self.snonce)
        } else {
            derive_ptk(&self.pmk, &self.aa, &self.spa, anonce, &self.snonce)
        }
    }

    /// An EAPOL-Key frame with our MIC.
    fn key_frame(&self, eapol_version: u8, info: u16, replay: u64, nonce: &[u8; 32], data: &[u8], kck: &[u8; 16]) -> Vec<u8> {
        let mut f = build_key(eapol_version, info, 0, replay, nonce, 0, data, None);
        let m = self.mic_of(kck, &f);
        f[EAPOL_HDR + 77..EAPOL_HDR + 93].copy_from_slice(&m);
        f
    }

    /// The IGTK of decrypted key data `plain`, installed unless it is the one we have.
    fn take_igtk(&mut self, k: crate::pmf::Igtk, out: &mut Vec<Out>) -> bool {
        if self.installed_igtk.as_ref().is_some_and(|(i, key)| *i == k.id && *key == k.key) {
            return true;
        }
        out.push(Out::Igtk { id: k.id, ipn: k.ipn, key: k.key });
        if let Some((_, old)) = self.installed_igtk.as_mut() {
            wipe(old);
        }
        self.installed_igtk = Some((k.id, k.key));
        true
    }
    // w24-w end

    /// Whether a pairwise key is installed (frames to the access point are protected).
    pub fn pairwise_installed(&self) -> bool {
        self.installed_tk.is_some()
    }

    fn progress(&mut self, now: u64) {
        self.deadline = now + STAGE_MS;
        self.tries = 0;
    }

    fn send(&mut self, f: Vec<u8>, out: &mut Vec<Out>) {
        self.last_sent = Some(f.clone());
        out.push(Out::Send(f));
    }

    /// Timeouts: a handshake step without progress. Nothing while keys are installed and
    /// no handshake runs (the access point starts rekeys).
    pub fn tick(&mut self, now: u64) -> Vec<Out> {
        let mut out = Vec::new();
        if self.phase == Phase::Done || now < self.deadline {
            return out;
        }
        self.tries += 1;
        if self.tries >= TRIES {
            let why = if self.sent_msg2 && !self.authorized && self.suspect {
                "4-way handshake timed out after message 2 (the access point sent message 1 again): wrong passphrase?"
            } else if self.sent_msg2 && !self.authorized {
                "4-way handshake timed out after message 2 (no message 3)"
            } else if self.authorized {
                "pairwise rekey handshake timed out"
            } else {
                "the access point did not start the 4-way handshake"
            };
            self.deadline = u64::MAX;
            out.push(Out::Fail(why, REASON_4WAY_TIMEOUT));
            return out;
        }
        self.deadline = now + STAGE_MS;
        if let Some(f) = self.last_sent.clone() {
            out.push(Out::Send(f));
        }
        out
    }

    /// An EAPOL frame from the access point (`f`: the EAPOL header and body).
    /// `rng` fills nonces.
    pub fn on_eapol(&mut self, f: &[u8], now: u64, rng: &mut dyn FnMut(&mut [u8])) -> Vec<Out> {
        let mut out = Vec::new();
        let Some(k) = parse_key(f) else { return out };
        // (the AP's frames have Ack set; requests and errors are ours to send)
        if k.info & KI_ACK == 0 || k.info & (KI_REQUEST | KI_ERROR) != 0 || k.info & KI_VERSION != self.version() {
            return out;
        }
        if let Some(r) = self.replay {
            if k.replay <= r {
                return out; // (12.7.2: the counter did not grow)
            }
        }
        let pairwise = k.info & KI_PAIRWISE != 0;
        let has_mic = k.info & KI_MIC != 0;
        if pairwise && !has_mic {
            self.msg1(&k, now, rng, &mut out);
        } else if pairwise {
            self.msg3(&k, now, &mut out);
        } else if has_mic {
            self.group1(&k, now, &mut out);
        }
        out
    }

    /// Message 1: ANonce; answer message 2 with SNonce, our RSN element and the MIC.
    fn msg1(&mut self, k: &Key, now: u64, rng: &mut dyn FnMut(&mut [u8]), out: &mut Vec<Out>) {
        // (message 1 is neither installing nor carrying encrypted key data)
        if k.info & (KI_INSTALL | KI_ENCRYPTED) != 0 {
            return;
        }
        // w25-w: PMKSA caching: the access point names the PMK it uses (PMKID KDE); not
        // ours: it forgot our PMKSA (a full SAE next). No KDE: go on (the MIC of message 3
        // tells)
        if let (Some(ours), Some(theirs), false) = (self.cached_pmkid, parse_pmkid_kde(k.data), self.authorized) {
            if !crypto::ct_eq(&ours, &theirs) {
                self.deadline = u64::MAX;
                out.push(Out::Fail(PMKID_MISMATCH, REASON_UNSPECIFIED));
                return;
            }
        }
        self.msg1s += 1;
        // review 2 M-C: evidence only from a message 1 after our message 2 with a replay
        // counter above the first message 1's (an access point's own retransmission). It
        // stays forgeable without PMF: see docs/wifi-plan.md 12.2
        let first = *self.first_msg1.get_or_insert(k.replay);
        if self.phase == Phase::Msg3 && !self.authorized && k.replay > first {
            self.suspect = true;
        }
        if self.msg1s > MAX_MSG1 && !self.authorized {
            self.deadline = u64::MAX;
            out.push(Out::Fail("the access point keeps repeating message 1 of the 4-way handshake: wrong passphrase?", REASON_4WAY_TIMEOUT));
            return;
        }
        if self.phase == Phase::Done {
            // a new handshake (pairwise rekey): a new SNonce
            self.new_snonce = true;
        }
        if self.new_snonce {
            rng(&mut self.snonce);
            self.new_snonce = false;
        }
        self.anonce = Some(k.nonce);
        self.msg1_replay = k.replay;
        self.tptk = Some(self.ptk_of(&k.nonce));
        let mut kck = self.tptk.as_ref().map(|p| p.kck).unwrap();
        let ie = self.own_ie.clone();
        let f = self.key_frame(k.eapol_version, self.version() | KI_PAIRWISE | KI_MIC, k.replay, &self.snonce, &ie, &kck);
        wipe(&mut kck);
        self.send(f, out);
        self.sent_msg2 = true;
        self.phase = Phase::Msg3;
        self.progress(now);
    }

    /// Message 3: check it, answer message 4, install the keys (once).
    fn msg3(&mut self, k: &Key, now: u64, out: &mut Vec<Out>) {
        if self.phase == Phase::Msg1 {
            return;
        }
        // (review 1 L4: Install, Encrypted and Secure, and a replay counter above the one
        // of the message 1 we answered)
        if k.info & (KI_INSTALL | KI_ENCRYPTED | KI_SECURE) != (KI_INSTALL | KI_ENCRYPTED | KI_SECURE) || k.replay <= self.msg1_replay {
            return;
        }
        // (after the handshake: a retransmitted message 3, checked with the installed PTK)
        let Some(ptk) = self.tptk.as_ref().or(self.ptk.as_ref()) else { return };
        if !crypto::ct_eq(&self.mic_of(&ptk.kck, k.raw), &k.mic) {
            return; // (a forged or damaged frame: dropped, as wpa_supplicant does)
        }
        if self.anonce != Some(k.nonce) {
            return;
        }
        if k.key_len != 16 {
            return;
        }
        let Some(mut plain) = crypto::key_unwrap(&ptk.kek, k.data) else { return };
        let (mut kck, mut tk) = (ptk.kck, ptk.tk);
        self.replay = Some(k.replay);
        let (rsn, gtk) = parse_kdes(&plain);
        // (w24-w review 1: and the RSNXE as the beacon had it, 12.7.6.4: one present and
        // the other not is a difference too; stripping the H2E bit from the beacon would
        // otherwise force hunting and pecking)
        let rsn_ok = rsn.is_some_and(|r| same_rsn(r, &self.ap));
        let m3_rsnxe = parse_rsnxe(&plain);
        let rsnxe_ok = m3_rsnxe == self.ap_rsnxe;
        let td = parse_td_kde(&plain);
        let gtk = gtk.map(|g| (g.id, g.key.clone()));
        // w24-w: PMF: the IGTK KDE (checked below, installed after the pairwise key)
        let igtk = if self.pmf { parse_igtk_kde(&plain) } else { None };
        wipe(&mut plain);
        if !rsn_ok {
            wipe(&mut kck);
            wipe(&mut tk);
            self.deadline = u64::MAX;
            out.push(Out::Fail("the access point's RSN element in message 3 differs from its beacon's (an attack, or the router changed its settings)", REASON_IE_DIFFERENT));
            return;
        }
        if !rsnxe_ok {
            // (review 2: both values in the log: an access point that leaves the RSNXE out
            // of message 3 is told from an attack by them; still refused)
            wipe(&mut kck);
            wipe(&mut tk);
            self.deadline = u64::MAX;
            let t = |x: Option<u8>| x.map_or(alloc::string::String::from("absent"), |b| alloc::format!("{:02x}", b));
            out.push(Out::Note(alloc::format!("RSNXE (first octet): beacon {}, message 3 {}", t(self.ap_rsnxe), t(m3_rsnxe))));
            out.push(Out::Fail("the access point's RSNXE in message 3 differs from its beacon's (an attack stripping H2E, or an access point that leaves it out)", REASON_IE_DIFFERENT));
            return;
        }
        let Some((gid, gkey)) = gtk else {
            wipe(&mut kck);
            wipe(&mut tk);
            self.deadline = u64::MAX;
            out.push(Out::Fail("message 3 of the 4-way handshake has no group key", REASON_UNSPECIFIED));
            return;
        };
        if (self.group == ieee80211::CIPHER_CCMP && gkey.len() != 16) || (self.group == ieee80211::CIPHER_TKIP && gkey.len() != 32) || gid == 0 {
            wipe(&mut kck);
            wipe(&mut tk);
            self.deadline = u64::MAX;
            out.push(Out::Fail("message 3 of the 4-way handshake has a group key of the wrong length or key ID", REASON_UNSPECIFIED));
            return;
        }
        if self.pmf && igtk.is_none() {
            wipe(&mut kck);
            wipe(&mut tk);
            self.deadline = u64::MAX;
            out.push(Out::Fail("message 3 of the 4-way handshake has no integrity group key (IGTK) although PMF was agreed", REASON_UNSPECIFIED));
            return;
        }
        let f = self.key_frame(k.eapol_version, self.version() | KI_PAIRWISE | KI_MIC | KI_SECURE, k.replay, &[0; 32], &[], &kck);
        wipe(&mut kck);
        self.send(f, out);
        // the keys, unless this very key is installed already (a retransmitted message 3:
        // message 4 again, nothing else, review 1 L3)
        let new_ptk = self.installed_tk.as_ref() != Some(&tk);
        if new_ptk {
            out.push(Out::Pairwise(tk));
            if let Some(old) = self.installed_tk.as_mut() {
                wipe(old);
            }
            self.installed_tk = Some(tk);
            if self.authorized {
                self.ptk_rekeys += 1;
            }
        }
        wipe(&mut tk);
        self.install_gtk(gid, gkey, k.rsc, out);
        if let Some(i) = igtk {
            self.take_igtk(i, out);
        }
        if self.tptk.is_some() {
            self.ptk = self.tptk.take();
        }
        self.phase = Phase::Done;
        self.progress(now);
        self.last_sent = None;
        if let Some(b) = td {
            out.push(Out::TransitionDisable(b));
        }
        if !self.authorized {
            self.authorized = true;
            self.suspect = false;
            out.push(Out::Done);
        } else if new_ptk {
            out.push(Out::Rekeyed { group: false });
        }
    }

    fn install_gtk(&mut self, id: u8, key: Vec<u8>, rsc: u64, out: &mut Vec<Out>) {
        if self.installed_gtk.as_ref().is_some_and(|(i, g)| *i == id && *g == key) {
            return;
        }
        self.gtk_id = id;
        out.push(Out::Group { id, key: key.clone(), rsc });
        if let Some((_, g)) = self.installed_gtk.as_mut() {
            wipe(g);
        }
        self.installed_gtk = Some((id, key));
    }

    /// Group key message 1 (rekeying): check it, answer message 2, install the new key.
    fn group1(&mut self, k: &Key, _now: u64, out: &mut Vec<Out>) {
        if !self.authorized || k.info & (KI_SECURE | KI_ENCRYPTED) != (KI_SECURE | KI_ENCRYPTED) {
            return;
        }
        let Some(ptk) = self.ptk.as_ref() else { return };
        if !crypto::ct_eq(&self.mic_of(&ptk.kck, k.raw), &k.mic) {
            return;
        }
        let Some(mut plain) = crypto::key_unwrap(&ptk.kek, k.data) else { return };
        let mut kck = ptk.kck;
        let (_, gtk) = parse_kdes(&plain);
        let gtk = gtk.map(|g| (g.id, g.key.clone()));
        // w24-w: a group rekey may carry a new IGTK (or only one)
        let igtk = if self.pmf { parse_igtk_kde(&plain) } else { None };
        wipe(&mut plain);
        let Some((gid, gkey)) = gtk.filter(|(gid, gkey)| !((self.group == ieee80211::CIPHER_CCMP && gkey.len() != 16) || (self.group == ieee80211::CIPHER_TKIP && gkey.len() != 32) || *gid == 0)) else {
            wipe(&mut kck);
            return;
        };
        self.replay = Some(k.replay);
        let f = self.key_frame(k.eapol_version, self.version() | KI_MIC | KI_SECURE, k.replay, &[0; 32], &[], &kck);
        wipe(&mut kck);
        out.push(Out::Send(f));
        self.install_gtk(gid, gkey, k.rsc, out);
        if let Some(i) = igtk {
            self.take_igtk(i, out);
        }
        if out.iter().any(|o| matches!(o, Out::Group { .. })) {
            self.group_rekeys += 1;
        }
        out.push(Out::Rekeyed { group: true });
    }
}
// w22-f end
