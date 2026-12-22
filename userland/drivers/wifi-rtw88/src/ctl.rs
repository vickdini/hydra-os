// w23-n begin (the whole file)
//! The driver's state and scan table for programs (step W5, `docs/wifi-plan.md` section 13):
//! the answers of `MSG_WIFI_INFO` and `MSG_WIFI_LIST`, which the kernel's `/dev/hydra-wifi`
//! passes to the NetworkManager stand-in (`hydra-nm`). Written for Hydra.
//!
//! Plain `key=value` lines (`MSG_WIFI_INFO`) and one `bss ...` line per network
//! (`MSG_WIFI_LIST`), so a reader in C needs no record layouts. SSIDs are arbitrary bytes:
//! they are written in hex. Never a passphrase, a PMK or a key: only whether one is known.

use alloc::string::String;
use core::fmt::Write;

use crate::ieee80211::{Bss, Security, AKM_8021X, AKM_8021X_SHA256, AKM_8021X_SUITEB, AKM_8021X_SUITEB192, AKM_FT_8021X, AKM_FT_PSK, AKM_FT_SAE, AKM_OWE, AKM_PSK, AKM_PSK_SHA256, AKM_SAE, AKM_SAE_EXT, CIPHER_CCMP, CIPHER_TKIP};
use crate::scan::Table;

/// Format version (the `v=` line).
pub const VERSION: u32 = 1;

// NetworkManager's access point flags (`NM80211ApFlags`, `NM80211ApSecurityFlags`), so the
// stand-in passes them on as they are.
pub const AP_PRIVACY: u32 = 0x1;
pub const SEC_PAIR_WEP40: u32 = 0x1;
pub const SEC_PAIR_WEP104: u32 = 0x2;
pub const SEC_PAIR_TKIP: u32 = 0x4;
pub const SEC_PAIR_CCMP: u32 = 0x8;
pub const SEC_GROUP_WEP40: u32 = 0x10;
pub const SEC_GROUP_WEP104: u32 = 0x20;
pub const SEC_GROUP_TKIP: u32 = 0x40;
pub const SEC_GROUP_CCMP: u32 = 0x80;
pub const SEC_KEY_MGMT_PSK: u32 = 0x100;
pub const SEC_KEY_MGMT_802_1X: u32 = 0x200;
pub const SEC_KEY_MGMT_SAE: u32 = 0x400;
pub const SEC_KEY_MGMT_OWE: u32 = 0x800;
pub const SEC_KEY_MGMT_EAP_SUITE_B_192: u32 = 0x2000;

const CAP_PRIVACY: u16 = 1 << 4;

fn bit(t: u8) -> u32 {
    if t < 32 {
        1 << t
    } else {
        0
    }
}

/// NetworkManager's flags of an RSN or WPA element.
fn sec_flags(r: &crate::ieee80211::Rsn) -> u32 {
    let mut f = 0;
    if r.pairwise & bit(CIPHER_TKIP) != 0 {
        f |= SEC_PAIR_TKIP;
    }
    if r.pairwise & bit(CIPHER_CCMP) != 0 {
        f |= SEC_PAIR_CCMP;
    }
    match r.group {
        1 => f |= SEC_GROUP_WEP40,
        5 => f |= SEC_GROUP_WEP104,
        CIPHER_TKIP => f |= SEC_GROUP_TKIP,
        CIPHER_CCMP => f |= SEC_GROUP_CCMP,
        _ => {}
    }
    if r.akm & (bit(AKM_PSK) | bit(AKM_FT_PSK) | bit(AKM_PSK_SHA256)) != 0 {
        f |= SEC_KEY_MGMT_PSK;
    }
    if r.akm & (bit(AKM_8021X) | bit(AKM_FT_8021X) | bit(AKM_8021X_SHA256) | bit(AKM_8021X_SUITEB)) != 0 {
        f |= SEC_KEY_MGMT_802_1X;
    }
    if r.akm & bit(AKM_8021X_SUITEB192) != 0 {
        f |= SEC_KEY_MGMT_EAP_SUITE_B_192;
    }
    if r.akm & (bit(AKM_SAE) | bit(AKM_FT_SAE) | bit(AKM_SAE_EXT)) != 0 {
        f |= SEC_KEY_MGMT_SAE;
    }
    if r.akm & bit(AKM_OWE) != 0 {
        f |= SEC_KEY_MGMT_OWE;
    }
    f
}

/// `(Flags, WpaFlags, RsnFlags)` of a network as NetworkManager's access point objects
/// carry them.
pub fn ap_flags(b: &Bss) -> (u32, u32, u32) {
    let privacy = if b.capability & CAP_PRIVACY != 0 || b.rsn.is_some() || b.wpa.is_some() { AP_PRIVACY } else { 0 };
    (privacy, b.wpa.as_ref().map_or(0, sec_flags), b.rsn.as_ref().map_or(0, sec_flags))
}

/// Short name of the security for the `security=` line.
pub fn security_word(s: Security) -> &'static str {
    match s {
        Security::Open => "open",
        Security::Owe => "owe",
        Security::Wep => "wep",
        Security::Wpa => "wpa",
        Security::Wpa2 => "wpa2-psk",
        Security::Wpa2Wpa3 => "wpa2-wpa3",
        Security::Wpa3 => "wpa3-sae",
        Security::Wpa2Enterprise => "wpa2-eap",
        Security::Wpa3Enterprise => "wpa3-eap",
        Security::Other => "other",
    }
}

/// Bytes in lowercase hex.
pub fn hex(s: &mut String, b: &[u8]) {
    for x in b {
        let _ = write!(s, "{:02x}", x);
    }
}

pub fn mac(m: &[u8; 6]) -> String {
    alloc::format!("{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}", m[0], m[1], m[2], m[3], m[4], m[5])
}

/// One line of free text: control characters (a newline would start a new key) as spaces,
/// at most 200 bytes (on a character boundary).
pub fn one_line(t: &str) -> String {
    let mut s = String::new();
    for c in t.chars() {
        if s.len() + c.len_utf8() > 200 {
            break;
        }
        s.push(if c.is_control() { ' ' } else { c });
    }
    s
}

/// The `MSG_WIFI_LIST` text: `bss BSSID CHANNEL SIGNAL FLAGS WPA RSN JOINABLE AGE SSIDHEX`
/// per network (flags in hex as [`ap_flags`]; `JOINABLE` 1 if Hydra can join it; `AGE` 0:
/// heard in the last scan), then `end N`.
pub fn list(t: &Table) -> String {
    let mut s = String::new();
    let _ = writeln!(s, "v={}", VERSION);
    for e in &t.entries {
        let b = &e.bss;
        let (f, w, r) = ap_flags(b);
        let ch = crate::link::channel_of(e);
        let _ = write!(s, "bss {} {} {} {:x} {:x} {:x} {} 0 ", mac(&b.bssid), ch, e.signal, f, w, r, crate::link::joinable(b) as u8);
        if b.hidden() {
            s.push('-');
        } else {
            hex(&mut s, b.ssid());
        }
        s.push('\n');
    }
    let _ = writeln!(s, "end {}", t.entries.len());
    s
}

/// What `MSG_WIFI_INFO` reports (the driver fills it from its state).
#[derive(Default)]
pub struct Info<'a> {
    pub state: u64,
    pub mac: Option<[u8; 6]>,
    pub scanning: bool,
    /// Seconds since the last scan ended.
    pub last_scan: Option<u64>,
    /// `idle`, `joining`, `associated` (handshake running), `authorized` (the port is open).
    pub link: &'a str,
    pub bss: Option<&'a Bss>,
    pub channel: u8,
    pub signal: Option<i8>,
    pub generation: u32,
    pub target: Option<&'a [u8]>,
    pub from_conf: bool,
    pub need_key: bool,
    /// A PMK is known for this SSID (never the PMK).
    pub psk_for: Option<&'a [u8]>,
    pub tx_kbps: u32,
    pub connected_s: u64,
    pub error: &'a str,
    // w24-w begin
    /// What the driver can do (`caps=`: `sae`, `h2e`, `pmf`).
    pub caps: &'a str,
    /// While linked: the method (`open`, `psk`, `sae`), PMF on the link, a transition
    /// network that fell back from SAE to PSK.
    pub akm: Option<&'a str>,
    pub pmf: Option<bool>,
    pub sae_fallback: bool,
    /// Review 2: the link's message 3 had Transition Disable (WPA3-Personal): `td=1`.
    pub td: bool,
    /// Review 2: SAE confirms keep failing: the password may be wrong (`pw_doubt=1`).
    pub pw_doubt: bool,
    // w24-w end
    // w25-w begin
    /// Random per driver start (`instance=`): hydra-nm sees a restarted driver by it.
    pub instance: u64,
    /// The country in force (`country=`, `00` none) and who set it (`country_from=`:
    /// `conf` wifi.conf, `nm` hydra-nm, empty: none).
    pub country: Option<[u8; 2]>,
    pub country_from: &'a str,
    /// The link joined with a cached PMKSA (`pmksa=1`); roams so far (`roams=`).
    pub pmksa: bool,
    pub roams: u32,
    /// LPS on now (`lps=1`), the antenna shared with Bluetooth (`coex=shared`).
    pub lps: bool,
    pub coex_shared: bool,
    // w25-w end
}

/// The `MSG_WIFI_INFO` text.
pub fn info(i: &Info) -> String {
    let mut s = String::new();
    let _ = writeln!(s, "v={}", VERSION);
    let _ = writeln!(s, "state={}", i.state);
    let _ = writeln!(s, "adapter={}", i.mac.is_some() as u8);
    // w24-w
    if !i.caps.is_empty() {
        let _ = writeln!(s, "caps={}", i.caps);
    }
    if let Some(m) = &i.mac {
        let _ = writeln!(s, "mac={}", mac(m));
    }
    let _ = writeln!(s, "scanning={}", i.scanning as u8);
    if let Some(t) = i.last_scan {
        let _ = writeln!(s, "last_scan={}", t);
    }
    let _ = writeln!(s, "link={}", i.link);
    if let Some(b) = i.bss {
        s.push_str("ssid=");
        hex(&mut s, b.ssid());
        s.push('\n');
        let _ = writeln!(s, "bssid={}", mac(&b.bssid));
        let _ = writeln!(s, "channel={}", i.channel);
        if let Some(x) = i.signal {
            let _ = writeln!(s, "signal={}", x);
        }
        let _ = writeln!(s, "security={}", security_word(b.security()));
        let (f, w, r) = ap_flags(b);
        let _ = writeln!(s, "flags={:x} {:x} {:x}", f, w, r);
        let _ = writeln!(s, "connected_s={}", i.connected_s);
        // w24-w
        if let Some(a) = i.akm {
            let _ = writeln!(s, "akm={}", a);
        }
        if let Some(p) = i.pmf {
            let _ = writeln!(s, "pmf={}", p as u8);
        }
        if i.sae_fallback {
            let _ = writeln!(s, "sae_fallback=1");
        }
        if i.td {
            let _ = writeln!(s, "td=1");
        }
        // w25-w
        if i.pmksa {
            let _ = writeln!(s, "pmksa=1");
        }
        if i.lps {
            let _ = writeln!(s, "lps=1");
        }
    }
    // w25-w
    if i.instance != 0 {
        let _ = writeln!(s, "instance={:016x}", i.instance);
    }
    match i.country {
        Some(c) if c.iter().all(|x| x.is_ascii_alphanumeric()) => {
            let _ = writeln!(s, "country={}{}", c[0] as char, c[1] as char);
        }
        _ => {
            let _ = writeln!(s, "country=00");
        }
    }
    if !i.country_from.is_empty() {
        let _ = writeln!(s, "country_from={}", i.country_from);
    }
    if i.roams > 0 {
        let _ = writeln!(s, "roams={}", i.roams);
    }
    let _ = writeln!(s, "coex={}", if i.coex_shared { "shared" } else { "wifi-only" });
    let _ = writeln!(s, "gen={}", i.generation);
    if let Some(t) = i.target {
        s.push_str("target=");
        hex(&mut s, t);
        s.push('\n');
    }
    let _ = writeln!(s, "from_conf={}", i.from_conf as u8);
    // w24-w review 2
    if i.pw_doubt {
        let _ = writeln!(s, "pw_doubt=1");
    }
    let _ = writeln!(s, "need_key={}", i.need_key as u8);
    if let Some(p) = i.psk_for {
        s.push_str("psk_for=");
        hex(&mut s, p);
        s.push('\n');
    }
    if i.tx_kbps > 0 {
        let _ = writeln!(s, "tx_kbps={}", i.tx_kbps);
    }
    if !i.error.is_empty() {
        let _ = writeln!(s, "error={}", one_line(i.error));
    }
    s
}

/// The rate in kbit/s of a descriptor rate (`DESC_RATE*`: 0..11 legacy, 12.. HT MCS 0-7 at
/// 20 MHz); 0 if unknown.
pub fn rate_kbps(r: u8, sgi: bool) -> u32 {
    const LEGACY: [u32; 12] = [1000, 2000, 5500, 11000, 6000, 9000, 12000, 18000, 24000, 36000, 48000, 54000];
    const MCS: [u32; 8] = [6500, 13000, 19500, 26000, 39000, 52000, 58500, 65000];
    match r {
        0..=11 => LEGACY[r as usize],
        12..=19 => {
            let k = MCS[(r - 12) as usize];
            if sgi {
                k * 10 / 9
            } else {
                k
            }
        }
        _ => 0,
    }
}
// w23-n end
