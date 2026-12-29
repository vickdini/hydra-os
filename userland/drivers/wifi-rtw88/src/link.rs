// w21-w begin (the whole file)
//! The station's link (step W2): joining an open network, the frames on the way in and
//! out, the link's state for `wifi status` and net-server. Written for Hydra.
//!
//! It sits between the chip ([`Chip`], any [`Bus`]: the USB device protocol in the driver,
//! a register model with a scripted access point in the host tests) and the pure parts:
//! [`Sta`] (authentication, association, Block Ack, beacon loss), `data.rs` (802.11 data
//! frames to Ethernet and back) and `reorder.rs` (A-MPDU reordering). Time is in
//! milliseconds.

use alloc::collections::VecDeque;
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::fmt::Write;

use crate::chip::Chip;
use crate::crypto::{self, wipe};
use crate::data::{self, Drop, Dups};
use crate::eapol::{self, Sec, Supplicant};
use crate::hw::Bus;
use crate::ieee80211::Bss;
use crate::join::{self, Rates};
use crate::reorder::Reorder;
use crate::scan::{self, Entry, Table};
use crate::sta::{Assoc, Caps, Event, Sta, State};
use crate::txdesc;
use crate::{ieee80211, sec};

/// Ethernet frames kept for net-server (older ones are dropped).
pub const RX_QUEUE: usize = 256;
/// How long a scan's results serve a `wifi connect` without a new scan (ms).
pub const FRESH_SCAN_MS: u64 = 30_000;
/// `C2H_RA_RPT`: the firmware's rate report.
pub const C2H_RA_RPT: u8 = 0x0c;
/// How long data frames are dropped at once after a failed bulk OUT transfer (ms).
pub const TX_STALL_MS: u64 = 1000;
/// The privacy bit of the capability field (WEP or better).
pub const CAP_PRIVACY: u16 = 1 << 4;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Counters {
    pub tx: u64,
    pub tx_bytes: u64,
    pub tx_dropped: u64,
    pub rx: u64,
    pub rx_bytes: u64,
    pub rx_dropped: u64,
    pub rx_dups: u64,
    pub mgmt_tx: u64,
    pub mgmt_tx_errors: u64,
    pub protected: u64,
    // w22-f begin
    /// Protected frames that did not decrypt (no key, bad MIC, malformed).
    pub decrypt_errors: u64,
    /// Protected frames whose packet number did not grow (replays).
    pub replays: u64,
    /// Unprotected data frames dropped once keys were installed (or before the port opened).
    pub unprotected: u64,
    /// TKIP group frames whose Michael MIC did not match.
    pub mic_failures: u64,
    /// EAPOL frames received and sent.
    pub eapol_rx: u64,
    pub eapol_tx: u64,
    // w22-f end
}

// w22-f begin
/// The passphrase's PMK for one network (the only key that outlives a link; wiped when
/// dropped).
pub struct Psk {
    pub ssid: Vec<u8>,
    pub pmk: [u8; 32],
    /// w24-w: the passphrase itself, for WPA3-SAE (SAE derives its key from the password
    /// and both addresses with each exchange); `None` when only a PMK was given.
    pub password: Option<Vec<u8>>,
    /// Review 1: `pmk` is a WPA2 PSK (a passphrase of 8..63 characters or 64 hex digits);
    /// otherwise it is only the password's digest (to recognize it again) and the
    /// password is good for SAE only.
    pub psk_ok: bool,
}

impl core::ops::Drop for Psk {
    fn drop(&mut self) {
        wipe(&mut self.pmk);
        if let Some(p) = self.password.as_mut() {
            wipe(p);
        }
    }
}

/// A received frame on its way to net-server (or the supplicant): the Ethernet frame and,
/// if it came protected, its packet number's counter (0..=8: pairwise per TID, 8 without
/// QoS; then 9 per group key ID 0..=3, one per TID and non-QoS: [`group_slot`]) and number, and whether it is the MPDU's first frame (an
/// A-MSDU's frames share one).
pub struct RxItem {
    pub eth: Vec<u8>,
    pub pn: Option<(u8, u64)>,
    pub first: bool,
}

/// The installed keys, kept for the software path (`sw-crypto`) and Michael (TKIP group).
#[derive(Default)]
struct Keys {
    tk: Option<[u8; 16]>,
    gtk: [Option<Vec<u8>>; 4],
    /// w24-w: the IGTK (PMF): key ID, key, the highest IPN taken.
    igtk: Option<(u16, [u8; 16], u64)>,
}

impl Keys {
    fn clear(&mut self) {
        if let Some(t) = self.tk.as_mut() {
            wipe(t);
        }
        self.tk = None;
        if let Some((_, k, _)) = self.igtk.as_mut() {
            wipe(k);
        }
        self.igtk = None;
        for g in self.gtk.iter_mut() {
            if let Some(k) = g.as_mut() {
                wipe(k);
            }
            *g = None;
        }
    }
}

impl core::ops::Drop for Keys {
    fn drop(&mut self) {
        self.clear();
    }
}

/// The message `wifi status` gives when a secured network needs a passphrase.
pub const NEED_KEY: &str = "the network is secured (WPA2-PSK or WPA3-SAE): a passphrase is needed (wifi connect asks for it)";

/// The replay counters: 9 pairwise (TIDs 0..=7 and non-QoS), 9 for each group key ID.
pub const RX_PN_SLOTS: usize = 9 + 4 * 9;

/// The replay counter of group key `kid`'s frames on TID `tid` (8: non-QoS). Group frames
/// of different access categories may arrive out of packet-number order (review 1 M4).
pub fn group_slot(kid: u8, tid: u8) -> usize {
    9 + (kid as usize & 3) * 9 + (tid as usize).min(8)
}

/// Handshakes in a row with signs of a wrong passphrase after which the PMK is given up.
pub const WRONG_TRIES: u8 = 2;

/// Review 1: a WPA2/WPA3 network where SAE failed is joined with WPA2-PSK for this long
/// (ms), then SAE is tried again.
pub const SAE_FALLBACK_MS: u64 = 5 * 60 * 1000;

/// Review 1/2: strict SSIDs remembered (as hashes; the least recently heard unpinned one
/// goes).
pub const SAE_STRICT_MAX: usize = 1024;

/// Review 2: the SSIDs never joined with WPA2-PSK: 16 bytes of each SSID's SHA-256, most
/// recently heard last; `pinned` ones (joined with PMF required, or Transition Disable) are
/// never evicted.
#[derive(Default)]
pub struct StrictSet {
    v: Vec<([u8; 16], bool)>,
}

fn ssid_hash(ssid: &[u8]) -> [u8; 16] {
    let d = crate::sha256::digest(ssid);
    let mut h = [0u8; 16];
    h.copy_from_slice(&d[..16]);
    h
}

impl StrictSet {
    pub fn len(&self) -> usize {
        self.v.len()
    }

    pub fn contains(&self, ssid: &[u8]) -> bool {
        let h = ssid_hash(ssid);
        self.v.iter().any(|e| e.0 == h)
    }

    /// The SSID was heard again: it becomes the most recent (if strict).
    pub fn touch(&mut self, ssid: &[u8]) {
        let h = ssid_hash(ssid);
        if let Some(i) = self.v.iter().position(|e| e.0 == h) {
            let e = self.v.remove(i);
            self.v.push(e);
        }
    }

    /// Adds (or refreshes; `pin` sticks) an SSID.
    pub fn add(&mut self, ssid: &[u8], pin: bool) {
        if ssid.is_empty() {
            return;
        }
        let h = ssid_hash(ssid);
        let mut pinned = pin;
        if let Some(i) = self.v.iter().position(|e| e.0 == h) {
            pinned |= self.v.remove(i).1;
        } else if self.v.len() >= SAE_STRICT_MAX {
            match self.v.iter().position(|e| !e.1) {
                Some(i) => {
                    self.v.remove(i);
                }
                // (all pinned: a pinned newcomer takes the oldest pinned place)
                None if pin => {
                    self.v.remove(0);
                }
                None => return,
            }
        }
        self.v.push((h, pinned));
    }

    pub fn pinned(&self, ssid: &[u8]) -> bool {
        let h = ssid_hash(ssid);
        self.v.iter().any(|e| e.0 == h && e.1)
    }
}

/// Review 2 M-B: failed handshakes (no evidence) tried again after 2 s; after that many the
/// usual 30 s, doubling up to 5 minutes.
pub const BLIND_QUICK: u8 = 3;

/// The wait (ms) before joining again after the `n`-th failed handshake in a row.
pub fn blind_backoff(n: u8) -> u64 {
    if n <= BLIND_QUICK {
        2000
    } else {
        (30_000u64 << (n - BLIND_QUICK - 1).min(4)).min(300_000)
    }
}

/// Review 2 M-A: an unchanged `wifi.conf` whose passphrase was refused is tried again after
/// this long (a forged refusal cannot disable it for good).
pub const CONF_RETRY_MS: u64 = 30 * 60 * 1000;

// w25-w begin
/// Status code 53: invalid PMKID (IEEE 802.11-2020 Table 9-50).
pub const STATUS_INVALID_PMKID: u16 = 53;
/// A join whose cached PMKSA the access point did not take is tried again (with SAE) after
/// this many ms.
pub const PMKSA_REJOIN_MS: u64 = 200;
// w25-w end
// w22-f end

pub struct Link {
    pub sta: Sta,
    dups: Dups,
    pub reorder: Reorder<RxItem>,
    /// Ethernet frames received for net-server.
    pub rx: VecDeque<Vec<u8>>,
    pub rates: Option<Rates>,
    /// Moves on with each association (net-server: a fresh DHCP lease).
    pub generation: u32,
    pub channel: u8,
    seq_qos: u16,
    seq: u16,
    pub last_error: String,
    /// Knob `fix-rate`: data at the band's lowest rate, no rate adaptation.
    pub fix_rate: bool,
    /// The bulk OUT packet size (descriptor padding).
    pub mps: usize,
    pub n: Counters,
    pub connected_at: u64,
    pub iqk_fail: u8,
    /// The firmware's last rate report: descriptor rate, short GI.
    pub tx_rate: Option<(u8, bool)>,
    /// A bulk OUT transfer failed (the pipe stays full or is wedged): frames are dropped at
    /// once until then (review 2), so a batch does not wait 300 ms per frame.
    pub tx_stalled_until: u64,
    /// Log lines for the driver to print (the host tests read them too).
    pub log: Vec<String>,
    // w22-f begin
    /// The PMK of the network to join (from `wifi connect` or `wifi.conf`).
    pub psk: Option<Psk>,
    /// The joined network's security, and the supplicant of its handshakes.
    pub sec: Option<Sec>,
    pub sup: Option<Supplicant>,
    keys: Keys,
    /// The next CCMP packet number we send (from 1 with each pairwise key).
    tx_pn: u64,
    /// The highest packet number received per counter (see [`RxItem::pn`]).
    rx_pn: [Option<u64>; RX_PN_SLOTS],
    /// The MPDU whose frames are being delivered passed its replay check.
    mpdu_ok: bool,
    /// Knob `sw-crypto`: CCMP in software (no keys in the chip).
    pub sw_crypto: bool,
    /// The last join stopped for want of a passphrase.
    pub need_key: bool,
    /// When the port opened (the first handshake finished), 0 if not.
    pub authorized_at: u64,
    /// Review 1 M3: handshakes in a row that showed signs of a wrong passphrase (the PMK is
    /// given up after [`WRONG_TRIES`]).
    pub wrong_tries: u8,
    /// A failed handshake is to be tried again in this many ms (the main loop's rejoin
    /// timer; review 2 M-B: quick at first, then backing off).
    pub rejoin_ms: Option<u64>,
    /// Review 2 M-B: handshakes in a row that failed without evidence of a wrong passphrase.
    pub blind_failures: u8,
    /// Review 2 M-A: SHA-256 of the PMK given up as wrong (never the PMK) and when, so an
    /// unchanged `wifi.conf` is not tried again and again.
    failed_pmk: Option<[u8; 32]>,
    failed_at: u64,
    failed_logged: bool,
    /// Review 2 M-C: this association's failure was counted already.
    counted: bool,
    /// Review 2 L1: the EAPOL frame being answered came unprotected (answer in kind).
    reply_clear: bool,
    /// When the pairwise key was last installed (review 1 L2: a message 3 may still come
    /// unprotected for a short while after it).
    pairwise_at: u64,
    /// Random bytes (the SNonce): RDRAND through SHA-256 (`rand.rs`); tests may replace it.
    pub rng: fn(&mut [u8]),
    // w22-f end
    // w24-w begin
    /// The PMK of the last SAE exchange (for the 4-way handshake after the association).
    sae_pmk: Option<[u8; 32]>,
    /// An access point (BSSID) of a transition-mode network where SAE failed: joined with
    /// WPA2-PSK until a manual `wifi connect`, a new passphrase or a restart.
    /// Review 1: with the time it failed (ms); after [`SAE_FALLBACK_MS`] SAE is tried again.
    pub sae_failed: Option<([u8; 6], u64)>,
    /// Review 1: SSIDs heard in this boot as WPA3-only or with PMF required, or joined
    /// with PMF required: never joined with WPA2-PSK, whatever a later beacon says (a
    /// forged "transition" beacon must not get a message 2 for an offline attack).
    pub sae_strict: StrictSet,
    /// Review 2: the current link's message 3 carried Transition Disable (WPA3-Personal).
    pub td: bool,
    /// Review 2: SAE confirms of the access point did not check in [`WRONG_TRIES`] joins in
    /// a row: the password may be wrong. It is kept (never wiped for SAE); hydra-nm may ask
    /// for a new one (`pw_doubt=1`).
    pub pw_doubt: bool,
    sae_bad_runs: u8,
    /// The current link fell back from SAE to PSK.
    pub sae_fallback: bool,
    /// The SAE join under way: the access point and whether its network is WPA2/WPA3
    /// transition (kept here: the station forgets its BSS before a failure reaches us).
    sae_join: Option<([u8; 6], bool)>,
    /// The highest packet number of protected unicast management frames (PMF).
    mgmt_rx_pn: Option<u64>,
    /// An SA Query we started (an unprotected deauthentication or disassociation came while
    /// PMF is on): transaction ID, when it started, when it was last sent, why.
    sa_query: Option<([u8; 2], u64, u64, &'static str)>,
    /// Review 1: every transaction ID of that SA Query (a fresh one per retransmission;
    /// an answer to any of them counts, as in wpa_supplicant).
    sa_ids: Vec<[u8; 2]>,
    /// Review 1: a chip-decrypted management frame failed our MIC check (logged once).
    chip_mic_logged: bool,
    /// PMF counters: robust frames protected out, in; dropped (unprotected or bad MIC);
    /// SA Queries answered and started.
    pub pmf_n: PmfCounters,
    // w24-w end
    // w25-w begin
    /// PMKSA caching (`pmksa.rs`): the PMKs of finished SAE joins.
    pub pmksa: crate::pmksa::Cache,
    /// Knob `no-pmksa` (boot word `rtwnopmksa`): every SAE join runs SAE.
    pub no_pmksa: bool,
    /// The join under way uses a cached PMKSA: the access point and the PMKID.
    pmksa_join: Option<([u8; 6], [u8; 16])>,
    /// The PMKID of the last SAE exchange and when it finished (for the cache).
    sae_pmkid: Option<([u8; 16], u64)>,
    /// The current link came from a cached PMKSA (SAE skipped).
    pub pmksa_used: bool,
    /// Joins with a cached PMKSA that worked, and those the access point did not take.
    pub pmksa_hits: u32,
    pub pmksa_misses: u32,
    /// Roaming (`roam.rs`): its timers and counts, knob `no-roam` (boot word `rtwnoroam`).
    pub roam: crate::roam::Roam,
    pub no_roam: bool,
    /// The background scan under way.
    pub bg: Option<Bg>,
    /// What the background scans heard.
    pub roam_table: Table,
    /// Ethernet frames for the access point while off its channel (sent when back).
    held: VecDeque<Vec<u8>>,
    /// A roam is under way: the generation the new association keeps (net-server: the
    /// same network, no fresh DHCP lease).
    roaming: Option<u32>,
    /// w25-w review 1: our address and the gateway from the last DHCP ACK net-server got
    /// on this network (snooped: nothing else of it is kept).
    pub lease: Option<Lease>,
    /// Review 2: the transaction IDs of the last DHCP requests net-server sent (an ACK is
    /// taken only for one of them).
    dhcp_xids: [u32; 4],
    dhcp_xid_next: usize,
    /// After a roam: the gateway asked with ARP ([`ArpCheck`]); no answer means another
    /// network behind the same SSID (an extender on its own subnet): a new generation.
    pub arp_check: Option<ArpCheck>,
    /// The firmware's leisure power save (`lps.rs`, knob `lps`).
    pub lps: crate::lps::Lps,
    /// Bluetooth shares the antenna with TDMA slots now (`coex.rs`): no LPS then (rtw88
    /// leaves LPS for the native TDMA of the shared-antenna tables).
    pub coex_tdma: bool,
    /// Bluetooth coexistence's run-time state (`coex.rs`).
    pub coex: crate::coex::Coex,
    // w25-w end
}

/// w25-w review 1: what a snooped DHCP ACK said: our address, the gateway, and (review 2)
/// the gateway's MAC address once known: the ACK's Ethernet source when the gateway sent it
/// itself, or the sender of an ARP packet from the gateway's address.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Lease {
    pub ip: [u8; 4],
    pub gw: [u8; 4],
    pub gw_mac: Option<[u8; 6]>,
}

/// w25-w review 1: the gateway check after a roam: ARP requests sent, the next one, the
/// end of the wait (from the first request).
#[derive(Clone, Copy, Debug, Default)]
pub struct ArpCheck {
    pub sent: u8,
    pub next: u64,
    pub until: u64,
}

/// ARP requests of the gateway check, [`ARP_EVERY_MS`] apart; no answer [`ARP_WAIT_MS`]
/// after the first: a fresh DHCP lease.
pub const ARP_TRIES: u8 = 3;
pub const ARP_EVERY_MS: u64 = 300;
pub const ARP_WAIT_MS: u64 = 1000;

/// w25-w: a background scan (roaming): the channels, the next one, the channel the radio
/// is on now if not at home, until when (ms).
#[derive(Clone, Debug)]
pub struct Bg {
    pub chans: Vec<u8>,
    pub i: usize,
    pub off: Option<u8>,
    pub until: u64,
}

// w24-w begin
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PmfCounters {
    pub protected_tx: u64,
    pub protected_rx: u64,
    pub bip_ok: u64,
    pub dropped: u64,
    pub sa_answered: u64,
    pub sa_started: u64,
    pub sa_ok: u64,
}
// w24-w end

/// Open network or not.
pub fn is_open(b: &Bss) -> bool {
    b.rsn.is_none() && b.wpa.is_none() && b.capability & CAP_PRIVACY == 0
}

/// w22-f: whether Hydra can join `b` (open or WPA2-PSK, `eapol::choose`).
pub fn joinable(b: &Bss) -> bool {
    eapol::choose(b).is_ok()
}

/// The channel a scan entry's network is on.
pub fn channel_of(e: &Entry) -> u8 {
    if e.bss.channel != 0 {
        e.bss.channel
    } else {
        e.tuned
    }
}

/// The network to join for `ssid`: the strongest open or WPA2-PSK one (w22-f) Hydra may
/// transmit to.
pub fn pick<'a>(t: &'a Table, ssid: &[u8]) -> Result<&'a Entry, &'static str> {
    let named: Vec<&Entry> = t.entries.iter().filter(|e| &e.bss.ssid[..e.bss.ssid_len as usize] == ssid).collect();
    if named.is_empty() {
        return Err("network not found (not heard in the scan)");
    }
    let open: Vec<&&Entry> = named.iter().filter(|e| joinable(&e.bss)).collect();
    if open.is_empty() {
        // (why the strongest one cannot be joined)
        let best = named.iter().max_by_key(|e| e.signal).unwrap();
        return Err(eapol::choose(&best.bss).err().unwrap_or("the network cannot be joined"));
    }
    open.iter()
        .filter(|e| scan::tx_allowed(channel_of(e), e.tuned == channel_of(e)))
        .max_by_key(|e| e.signal)
        .map(|e| **e)
        .ok_or("the network is on a channel where the world regulatory domain does not allow transmitting (12-14 or DFS 52-144)")
}

/// `ssid=NAME` of `/etc/hydra/wifi.conf` (lines with `#` are comments). The name is the
/// bytes after `ssid=` up to the end of the line, without trailing spaces, tabs or `\r`
/// (review 1 L4; an SSID that ends in a space cannot be named here).
pub fn parse_conf(text: &[u8]) -> Option<Vec<u8>> {
    let t = core::str::from_utf8(text).ok()?;
    for l in t.lines() {
        let l = l.trim_end_matches([' ', '\t', '\r']);
        if l.trim_start().starts_with('#') {
            continue;
        }
        if let Some(v) = l.trim_start().strip_prefix("ssid=") {
            if !v.is_empty() && v.len() <= 32 {
                return Some(v.as_bytes().to_vec());
            }
        }
    }
    None
}

/// w22-f: the `psk=` line of `/etc/hydra/wifi.conf`: a passphrase (8..63 printable ASCII
/// characters, in double quotes or bare up to the end of the line without trailing blanks)
/// or 64 hex digits (the PMK itself, as wpa_supplicant takes it). `None`: no such line;
/// `Err`: one that cannot be a passphrase. The caller wipes the result.
pub fn parse_conf_psk(text: &[u8]) -> Option<Result<Vec<u8>, &'static str>> {
    let t = core::str::from_utf8(text).ok()?;
    for l in t.lines() {
        let l = l.trim_end_matches([' ', '\t', '\r']);
        if l.trim_start().starts_with('#') {
            continue;
        }
        if let Some(v) = l.trim_start().strip_prefix("psk=") {
            let v = v.as_bytes();
            let v = if v.len() >= 2 && v[0] == b'"' && v[v.len() - 1] == b'"' { &v[1..v.len() - 1] } else { v };
            return Some(if passphrase_ok(v) || hex_pmk(v).is_some() { Ok(v.to_vec()) } else { Err("not a passphrase of 8 to 63 characters (or 64 hex digits)") });
        }
    }
    None
}

/// w22-f: whether `p` can be a WPA2 passphrase: 8..63 ASCII characters 32..126 (IEEE
/// 802.11-2020 J.4.1).
pub fn passphrase_ok(p: &[u8]) -> bool {
    (8..=63).contains(&p.len()) && p.iter().all(|&c| (32..=126).contains(&c))
}

/// w22-f: 64 hex digits as a PMK.
pub fn hex_pmk(p: &[u8]) -> Option<[u8; 32]> {
    if p.len() != 64 {
        return None;
    }
    let mut out = [0u8; 32];
    for i in 0..32 {
        let h = (p[2 * i] as char).to_digit(16)?;
        let l = (p[2 * i + 1] as char).to_digit(16)?;
        out[i] = (h << 4 | l) as u8;
    }
    Some(out)
}

/// w22-f: the PMK of `secret` (a passphrase, or 64 hex digits) for `ssid`.
pub fn secret_pmk(secret: &[u8], ssid: &[u8]) -> Option<[u8; 32]> {
    if let Some(p) = hex_pmk(secret) {
        return Some(p);
    }
    if passphrase_ok(secret) && !ssid.is_empty() && ssid.len() <= 32 {
        return Some(crypto::psk_pmk(secret, ssid));
    }
    None
}

/// w24-w review 1: `secret`'s PSK and `true` where WPA2's rules make one, else (an SAE
/// password of 1..=128 bytes) its SHA-256 and `false`.
pub fn secret_key(secret: &[u8], ssid: &[u8]) -> Option<([u8; 32], bool)> {
    if let Some(p) = secret_pmk(secret, ssid) {
        return Some((p, true));
    }
    if (1..=128).contains(&secret.len()) {
        return Some((crate::sha256::digest(secret), false));
    }
    None
}

/// The name of descriptor rate `r` (`DESC_RATE*`).
pub fn rate_name(r: u8, sgi: bool) -> String {
    const LEGACY: [&str; 12] = ["1", "2", "5.5", "11", "6", "9", "12", "18", "24", "36", "48", "54"];
    match r {
        0..=11 => format!("{} Mbit/s", LEGACY[r as usize]),
        0x0c..=0x2b => format!("HT MCS {}{}", r - 0x0c, if sgi { " SGI" } else { "" }),
        0x2c..=0x53 => format!("VHT {}SS MCS {}{}", (r - 0x2c) / 10 + 1, (r - 0x2c) % 10, if sgi { " SGI" } else { "" }),
        _ => format!("rate {:#x}", r),
    }
}

fn mac_text(m: &[u8; 6]) -> String {
    format!("{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}", m[0], m[1], m[2], m[3], m[4], m[5])
}

impl Link {
    pub fn new(me: [u8; 6], mps: usize) -> Link {
        Link {
            sta: Sta::new(me),
            dups: Dups::default(),
            reorder: Reorder::default(),
            rx: VecDeque::new(),
            rates: None,
            generation: 0,
            channel: 0,
            seq_qos: 0,
            seq: 0,
            last_error: String::new(),
            fix_rate: false,
            mps,
            n: Counters::default(),
            connected_at: 0,
            iqk_fail: 0,
            tx_rate: None,
            tx_stalled_until: 0,
            log: Vec::new(),
            psk: None,
            sec: None,
            sup: None,
            keys: Keys::default(),
            tx_pn: 1,
            rx_pn: [None; RX_PN_SLOTS],
            mpdu_ok: false,
            sw_crypto: false,
            need_key: false,
            authorized_at: 0,
            wrong_tries: 0,
            rejoin_ms: None,
            blind_failures: 0,
            failed_pmk: None,
            failed_at: 0,
            failed_logged: false,
            counted: false,
            reply_clear: false,
            pairwise_at: 0,
            rng: crate::rand::fill,
            sae_pmk: None,
            sae_failed: None,
            sae_strict: StrictSet::default(),
            td: false,
            pw_doubt: false,
            sae_bad_runs: 0,
            sae_fallback: false,
            sae_join: None,
            mgmt_rx_pn: None,
            sa_query: None,
            sa_ids: Vec::new(),
            chip_mic_logged: false,
            pmf_n: PmfCounters::default(),
            pmksa: crate::pmksa::Cache::default(),
            no_pmksa: false,
            pmksa_join: None,
            sae_pmkid: None,
            pmksa_used: false,
            pmksa_hits: 0,
            pmksa_misses: 0,
            roam: crate::roam::Roam::default(),
            no_roam: false,
            bg: None,
            roam_table: Table::default(),
            held: VecDeque::new(),
            roaming: None,
            lease: None,
            dhcp_xids: [0; 4],
            dhcp_xid_next: 0,
            arp_check: None,
            lps: crate::lps::Lps::default(),
            coex_tdma: false,
            coex: crate::coex::Coex::default(),
        }
    }

    // w24-w begin
    /// The PMK and passphrase of `secret` (a passphrase, or 64 hex digits: then no SAE) for
    /// network `ssid`; `false` if it is neither.
    pub fn set_secret(&mut self, ssid: &[u8], secret: &[u8]) -> bool {
        // review 1: the password is kept for SAE whenever it is one (1 to 128 bytes, 64
        // hex digits included); the PSK only where WPA2's rules make one
        let Some((mut pmk, psk_ok)) = secret_key(secret, ssid) else { return false };
        self.set_psk(ssid, &pmk);
        wipe(&mut pmk);
        if let Some(p) = self.psk.as_mut() {
            p.password = Some(secret.to_vec());
            p.psk_ok = psk_ok;
        }
        true
    }

    /// `wifi.conf`'s secret (see [`Link::set_psk_from_conf`]).
    pub fn set_secret_from_conf(&mut self, ssid: &[u8], secret: &[u8], now: u64) -> bool {
        let Some((mut pmk, psk_ok)) = secret_key(secret, ssid) else { return false };
        let ok = self.set_psk_from_conf(ssid, &pmk, now);
        wipe(&mut pmk);
        if ok {
            if let Some(p) = self.psk.as_mut() {
                p.password = Some(secret.to_vec());
                p.psk_ok = psk_ok;
            }
        }
        ok
    }

    /// Review 1: notes a network heard (any beacon or probe response): a WPA3-only one,
    /// or one requiring PMF, makes its SSID strict.
    pub fn note_bss(&mut self, b: &ieee80211::Bss) {
        let Some(r) = b.rsn else { return };
        // (only networks offering SAE matter for the fallback)
        if r.akm & (1 << ieee80211::AKM_SAE) == 0 {
            return;
        }
        let sae_only = r.akm & (1 << ieee80211::AKM_PSK) == 0;
        if sae_only || r.caps & (1 << 6) != 0 {
            self.sae_strict.add(b.ssid(), false);
        } else {
            self.sae_strict.touch(b.ssid());
        }
    }

    /// Review 1: whether `b` may be joined with WPA2-PSK instead of SAE: it offers both,
    /// does not require PMF, and its SSID was never seen strict.
    pub fn psk_fallback_ok(&self, b: &ieee80211::Bss) -> bool {
        b.rsn.is_some_and(|r| r.akm & (1 << ieee80211::AKM_PSK) != 0 && r.akm & (1 << ieee80211::AKM_SAE) != 0 && r.caps & (1 << 6) == 0) && !self.sae_strict.contains(b.ssid())
    }

    /// Whether management frames are protected on the link now (PMF agreed and the
    /// pairwise key installed).
    pub fn pmf_active(&self) -> bool {
        self.sec.is_some_and(|s| s.pmf()) && self.keys.tk.is_some()
    }
    // w24-w end

    // w25-w begin
    /// A join with a cached PMKSA ended before the port opened (`code`: the access point's
    /// status or reason, 53 = invalid PMKID): the entry goes, SAE runs next. `false` if the
    /// join did not use the cache.
    fn pmksa_miss(&mut self, code: u16, why: &str) -> bool {
        if self.authorized_at != 0 {
            return false;
        }
        let Some((bssid, _)) = self.pmksa_join.take() else { return false };
        // review 1 (major): a roam that ends here is over; the next join is a new association
        // (a new generation: a fresh DHCP lease), and roaming and LPS are not held back
        self.roaming = None;
        self.sta.reassoc_from = None;
        self.arp_check = None;
        // review 1: the first failure keeps the entry for one more try (one forged status 53,
        // refusal or PMKID does not cost the cache); the second drops it
        // (review 2: without the passphrase's SSID, every entry of the access point goes)
        let dropped = match self.psk.as_ref().map(|p| p.ssid.clone()) {
            Some(ssid) => self.pmksa.strike(&bssid, &ssid),
            None => {
                self.pmksa.remove_bssid(&bssid);
                true
            }
        };
        self.pmksa_misses += 1;
        self.rejoin_ms = Some(PMKSA_REJOIN_MS);
        let t = if code == STATUS_INVALID_PMKID {
            String::from("the access point does not know our cached PMKSA (status 53, invalid PMKID)")
        } else if code != 0 {
            format!("{} (802.11 code {}) with a cached PMKSA", why, code)
        } else {
            format!("{} (cached PMKSA)", why)
        };
        if dropped {
            self.log.push(format!("not connected: {}: dropped from the cache, joining with a full SAE next", t));
        } else {
            self.log.push(format!("not connected: {}: kept for one more try with the cached PMKSA (dropped if that fails too)", t));
        }
        self.last_error = t;
        true
    }

    /// The port opened after an SAE join: a fresh exchange's PMKSA goes into the cache, a
    /// cached one counts as a hit.
    fn pmksa_done(&mut self, now: u64) {
        if let Some((bssid, _)) = self.pmksa_join.take() {
            if let Some(ssid) = self.psk.as_ref().map(|p| p.ssid.clone()) {
                self.pmksa.good(&bssid, &ssid);
            }
            self.pmksa_used = true;
            self.pmksa_hits += 1;
            self.log.push(String::from("PMKSA caching: the access point took our cached PMKID (no SAE needed)"));
            return;
        }
        if self.no_pmksa {
            return;
        }
        let (Some((pmkid, at)), Some(mut pmk), Some(b), Some(p)) = (self.sae_pmkid.take(), self.sae_pmk, self.sta.bss.as_ref(), self.psk.as_ref()) else { return };
        let t = crate::pmksa::tag(&p.pmk);
        let (bssid, ssid) = (b.bssid, b.ssid().to_vec());
        self.pmksa.add(bssid, &ssid, t, &pmk, &pmkid, at.min(now));
        wipe(&mut pmk);
    }
    // w25-w end

    /// w22-f: the PMK for network `ssid` (the old one wiped).
    pub fn set_psk(&mut self, ssid: &[u8], pmk: &[u8; 32]) {
        self.pmksa.forget_other(ssid, &crate::pmksa::tag(pmk)); // w25-w: a new password
        self.psk = Some(Psk { ssid: ssid.to_vec(), pmk: *pmk, password: None, psk_ok: true });
        self.need_key = false;
        self.sae_failed = None; // w24-w: a new passphrase: SAE again
        self.pw_doubt = false; // (review 2)
        self.sae_bad_runs = 0;
        self.reset_failures();
        self.failed_pmk = None;
        self.failed_logged = false;
    }

    /// w22-f (review 2 M-A): the PMK of `wifi.conf`'s `psk=` at `now` (ms). Not taken
    /// (`false`) while the same PMK was given up as wrong less than [`CONF_RETRY_MS`] ago:
    /// the file did not change, the shell's `wifi connect` or an edited file is needed (a
    /// forged refusal cannot disable an unchanged file for good: it is tried again later).
    pub fn set_psk_from_conf(&mut self, ssid: &[u8], pmk: &[u8; 32], now: u64) -> bool {
        if self.need_key && self.failed_pmk == Some(crate::sha256::digest(pmk)) && now.saturating_sub(self.failed_at) < CONF_RETRY_MS {
            if !self.failed_logged {
                self.failed_logged = true;
                self.log.push(String::from("wifi.conf: psk= is the passphrase the access point refused; not tried again until the file changes (or in 30 minutes)"));
            }
            return false;
        }
        self.set_psk(ssid, pmk);
        true
    }

    /// w22-f (review 2 M-B): a manual `wifi connect`: the failure counts start again.
    pub fn reset_failures(&mut self) {
        self.wrong_tries = 0;
        self.blind_failures = 0;
        self.sae_failed = None; // w24-w
    }

    /// w22-f: the handshake failed after our message 2 (the access point did not take our
    /// MIC): the PMK is forgotten (its hash kept, review 2 M-A), `wifi connect` asks for the
    /// passphrase again and the driver stops trying it every 30 s.
    fn wrong_passphrase(&mut self, now: u64) {
        if let Some(p) = &self.psk {
            self.failed_pmk = Some(crate::sha256::digest(&p.pmk));
            self.failed_at = now;
            self.failed_logged = false;
        }
        self.psk = None;
        self.need_key = true;
    }

    /// w22-f (review 1 M3): a handshake that ended after our message 2, before the port
    /// opened. `evidence`: the access point sent message 1 again after our message 2, or
    /// deauthenticated us with a reason that says the handshake failed (15, 16, 23); a
    /// lost message 3 or a deauthentication for another reason is no evidence (and both can
    /// be forged). The PMK is given up only after [`WRONG_TRIES`] such handshakes in a row;
    /// otherwise it is kept and the join is tried again soon. The text for `last error`.
    /// Review 2: one count per association (M-C); failures without evidence back off (M-B).
    fn handshake_failed(&mut self, evidence: bool, now: u64) -> &'static str {
        if self.counted {
            return "";
        }
        self.counted = true;
        if !evidence {
            self.blind_failures = self.blind_failures.saturating_add(1);
            self.rejoin_ms = Some(blind_backoff(self.blind_failures));
            return if self.blind_failures <= BLIND_QUICK { " (the passphrase is kept; trying again)" } else { " (the passphrase is kept; trying again later)" };
        }
        self.wrong_tries = self.wrong_tries.saturating_add(1);
        self.rejoin_ms = Some(blind_backoff(0));
        if self.wrong_tries >= WRONG_TRIES {
            self.wrong_passphrase(now);
            self.rejoin_ms = None;
            " (wrong passphrase? the access point refused our handshake twice in a row; wifi connect asks for it again)"
        } else {
            " (wrong passphrase? trying once more)"
        }
    }

    /// w22-f: forgets the PMK (`wifi disconnect`).
    pub fn clear_psk(&mut self) {
        // w25-w: the cached PMKSAs of the network go with its password
        if let Some(p) = self.psk.take() {
            self.pmksa.forget_ssid(&p.ssid);
        }
    }

    /// w22-f: the port is open: associated, and for WPA2 the 4-way handshake finished.
    /// net-server sees the link up only then, and data frames go out only then.
    pub fn authorized(&self) -> bool {
        self.connected()
            && match self.sec {
                Some(s) if s.secured() => self.sup.as_ref().is_some_and(|s| s.authorized),
                _ => true,
            }
    }

    pub fn set_caps(&mut self, c: Caps) {
        self.sta.caps = c;
    }

    pub fn connected(&self) -> bool {
        self.sta.state == State::Connected
    }

    pub fn joining(&self) -> bool {
        matches!(self.sta.state, State::Auth | State::Assoc)
    }

    /// Starts joining the network of scan entry `e`.
    pub fn connect<B: Bus>(&mut self, chip: &mut Chip<B>, e: &Entry, now: u64) -> Result<(), String> {
        if self.sta.state != State::Idle {
            self.disconnect(chip, "joining another network");
        }
        // w25-w review 1: only roam_to's join is a roam (it set reassoc_from)
        if self.sta.reassoc_from.is_none() {
            self.roaming = None;
        }
        self.last_error.clear();
        // w22-f: open or WPA2-PSK, with the passphrase's PMK for this SSID
        let mut sec = match eapol::choose(&e.bss) {
            Ok(s) => s,
            Err(why) => return Err(self.fail(why)),
        };
        // w24-w: WPA3-SAE, or WPA2-PSK on a transition network where SAE failed (or where
        // only a 64-hex PSK is known: SAE needs the passphrase)
        // review 1: only on a network that may fall back (never one seen WPA3-only or with
        // PMF required), only after a failure that says the access point does not do SAE,
        // and only for SAE_FALLBACK_MS
        self.note_bss(&e.bss);
        let transition = self.psk_fallback_ok(&e.bss) && self.psk.as_ref().is_none_or(|p| p.psk_ok);
        let no_password = self.psk.as_ref().is_some_and(|p| p.ssid == e.bss.ssid() && p.password.is_none());
        let failed = self.sae_failed.is_some_and(|(b, at)| b == e.bss.bssid && now.saturating_sub(at) < SAE_FALLBACK_MS);
        if self.sae_failed.is_some() && !failed {
            self.sae_failed = None;
        }
        self.sae_fallback = false;
        self.td = false;
        if sec.is_sae() && transition && (failed || no_password) {
            let p = eapol::Policy { sae: false, ..eapol::policy() };
            if let Ok(s) = eapol::choose_with(&e.bss, &p) {
                self.log.push(String::from(if no_password { "WPA2/WPA3 network and only a 64-hex PSK is known (SAE needs the passphrase): joining with WPA2-PSK" } else { "SAE failed on this WPA2/WPA3 transition network: falling back to WPA2-PSK" }));
                sec = s;
                self.sae_fallback = true;
            }
        }
        if sec.secured() {
            if !self.psk.as_ref().is_some_and(|p| p.ssid == e.bss.ssid()) {
                self.need_key = true;
                return Err(self.fail(NEED_KEY));
            }
            if sec.is_sae() && no_password {
                return Err(self.fail("the network is WPA3-SAE only: SAE needs the passphrase, not a 64-hex PSK"));
            }
            if !sec.is_sae() && !self.psk.as_ref().is_some_and(|p| p.psk_ok) {
                return Err(self.fail("the password is good for WPA3-SAE only: WPA2-PSK needs 8 to 63 characters or 64 hex digits"));
            }
            self.sta.rsn_ie = Some(eapol::rsn_ie_for(&sec, None));
        } else {
            self.sta.rsn_ie = None;
        }
        self.sta.rsnxe = eapol::rsnxe_for(&sec);
        self.sta.sec = Some(sec);
        self.need_key = false;
        self.sec = Some(sec);
        let ch = channel_of(e);
        let ok = scan::tx_allowed(ch, e.tuned == ch);
        match chip.join_prepare(ch, &e.bss.bssid, ok) {
            Ok(fail) => self.iqk_fail = fail,
            Err(err) => {
                let _ = chip.left();
                return Err(self.fail(&format!("{}", err)));
            }
        }
        self.channel = ch;
        self.n = Counters::default();
        self.tx_rate = None;
        let mut s = String::new();
        scan::ssid_text(&mut s, &e.bss.ssid[..e.bss.ssid_len as usize]);
        self.log.push(format!("joining {} ({}) on channel {}, signal {} dBm, {}", s, mac_text(&e.bss.bssid), ch, e.signal, sec.name()));
        // w25-w: a cached PMKSA of this access point: open-system authentication and the
        // PMKID in the association request, SAE skipped
        self.pmksa_join = None;
        self.sae_pmkid = None;
        self.pmksa_used = false;
        let cached = match (&sec, &self.psk) {
            (Sec::Sae { .. }, Some(p)) if !self.no_pmksa => {
                let t = crate::pmksa::tag(&p.pmk);
                self.pmksa.get(&e.bss.bssid, e.bss.ssid(), &t, now).map(|c| (c.pmk, c.pmkid, c.at))
            }
            _ => None,
        };
        if let Some((mut pmk, pmkid, at)) = cached {
            self.sta.rsn_ie = Some(eapol::rsn_ie_for(&sec, Some(&pmkid)));
            self.sae_pmk = Some(pmk);
            wipe(&mut pmk);
            self.pmksa_join = Some((e.bss.bssid, pmkid));
            self.sae_join = None;
            self.log.push(format!("PMKSA cached for this access point ({} min old): SAE skipped, the PMKID goes in the association request", now.saturating_sub(at) / 60_000));
            let ev = self.sta.join(e.bss.clone(), now);
            self.handle(chip, ev, now);
            return Ok(());
        }
        // w24-w: SAE first (the password element, our commit)
        let ev = if let Sec::Sae { h2e, .. } = sec {
            let rng = self.rng;
            let mut r = |b: &mut [u8]| rng(b);
            let pw = self.psk.as_ref().and_then(|p| p.password.clone());
            let Some(mut pw) = pw else { return Err(self.fail("SAE needs the passphrase")) };
            let pt = if h2e { crate::sae::derive_pt(e.bss.ssid(), &pw, None) } else { None };
            let x = crate::sae::Sae::new(self.sta.me, e.bss.bssid, &pw, pt.as_ref(), &mut r);
            wipe(&mut pw);
            let Some(x) = x else {
                let _ = chip.left();
                return Err(self.fail("SAE: no password element (cannot happen with a valid password)"));
            };
            self.sae_join = Some((e.bss.bssid, transition));
            self.sta.join_sae(e.bss.clone(), alloc::boxed::Box::new(x), now)
        } else {
            self.sae_join = None;
            self.sta.join(e.bss.clone(), now)
        };
        self.handle(chip, ev, now);
        Ok(())
    }

    fn fail(&mut self, why: &str) -> String {
        self.last_error = String::from(why);
        self.log.push(format!("not connected: {}", why));
        String::from(why)
    }

    /// Leaves the network (`wifi disconnect`, the adapter going, another network).
    pub fn disconnect<B: Bus>(&mut self, chip: &mut Chip<B>, why: &str) {
        self.roaming = None; // w25-w
        let was = self.sta.state;
        let ev = self.sta.leave();
        // (the deauthentication goes out before the queues close)
        self.handle(chip, ev, 0);
        self.down(chip);
        self.connected_at = 0;
        if was != State::Idle {
            self.log.push(format!("left the network: {}", why));
        }
    }

    fn down<B: Bus>(&mut self, chip: &mut Chip<B>) {
        // w22-f: the keys go first (rtw88's DISABLE_KEY), then the supplicant and its secrets
        if chip.cam_used != 0 {
            if let Err(e) = chip.clear_keys() {
                self.log.push(format!("clearing the key table: {}", e));
            }
        }
        self.sup = None;
        self.keys.clear();
        // w24-w
        if let Some(p) = self.sae_pmk.as_mut() {
            wipe(p);
        }
        self.sae_pmk = None;
        self.mgmt_rx_pn = None;
        self.sa_query = None;
        self.rx_pn = [None; RX_PN_SLOTS];
        self.pairwise_at = 0;
        self.tx_pn = 1;
        self.authorized_at = 0;
        // w25-w: out of LPS first, the pages are this association's
        self.lps_off(chip);
        self.lps.pages = false;
        self.lps.at = 0;
        self.arp_check = None; // w25-w review 1
        if let Err(e) = chip.left() {
            self.log.push(format!("leaving: {}", e));
        }
        self.reorder.clear();
        self.dups.clear();
        self.rates = None;
        self.rx.clear();
        self.tx_rate = None;
        // w25-w: a background scan ends with the link
        self.bg = None;
        self.held.clear();
    }

    fn handle<B: Bus>(&mut self, chip: &mut Chip<B>, ev: Vec<Event>, now: u64) {
        for e in ev {
            match e {
                Event::Send(f) => self.send_mgmt(chip, &f),
                Event::Associated(a) => self.associated(chip, &a, now),
                Event::Down(why, code) => {
                    // w25-w: the access point did not take our cached PMKSA (status 53, a
                    // refused open-system authentication, or the handshake failed): the
                    // entry goes and SAE runs next, soon; nothing counts against the password
                    if self.pmksa_miss(code, why) {
                        self.down(chip);
                        self.connected_at = 0;
                        continue;
                    }
                    let was = self.connected_at != 0;
                    self.roaming = None; // w25-w
                    // w22-f: down during the 4-way handshake after our message 2: the access
                    // point did not take our MIC (the passphrase)
                    let mid = self.sup.as_ref().filter(|s| !s.authorized && s.sent_msg2).map(|s| s.suspect);
                    self.down(chip);
                    self.connected_at = 0;
                    let mut t = if code != 0 { format!("{} (802.11 code {})", why, code) } else { String::from(why) };
                    if let Some(suspect) = mid {
                        t.push_str(" during the 4-way handshake, after our message 2");
                        let tail = self.handshake_failed(suspect || matches!(code, 15 | 16 | 23), now);
                        t.push_str(tail);
                    }
                    self.log.push(format!("{}: {}", if was { "link down" } else { "not connected" }, t));
                    self.last_error = t;
                }
                Event::BaStart { tid, ssn, size } => {
                    self.log.push(format!("block ack for TID {}: window {} from {}", tid, size, ssn));
                    let f = self.reorder.start(tid, ssn, size);
                    self.deliver(chip, f, now);
                }
                Event::BaStop { tid } => {
                    let f = self.reorder.stop(tid);
                    self.deliver(chip, f, now);
                }
                // w24-w begin
                Event::SaeDone => {
                    // w25-w: the PMKID for the cache
                    self.sae_pmkid = self.sta.sae.as_ref().and_then(|x| x.keys.as_ref().map(|k| (k.pmkid, now)));
                    let k = self.sta.sae.as_ref().and_then(|x| x.keys.as_ref().map(|k| k.pmk));
                    let h2e = self.sta.sae.as_ref().is_some_and(|x| x.h2e);
                    if let Some(mut pmk) = k {
                        self.sae_pmk = Some(pmk);
                        wipe(&mut pmk);
                    }
                    // (the exchange's secrets go; the PMK is kept for the handshake)
                    self.sta.sae = None;
                    self.log.push(format!("SAE authentication done ({}, group 19); associating", if h2e { "hash-to-element" } else { "hunting and pecking" }));
                }
                Event::SaeFailed(why, code, kind) => {
                    use crate::sae::FailKind;
                    let (bssid, transition) = match self.sae_join.take() {
                        Some((b, t)) => (Some(b), t),
                        None => (None, false),
                    };
                    // review 1: WPA2-PSK next only when the access point did not answer
                    // SAE at all or said it does not do it; a wrong-password sign (a bad
                    // confirm), silence after its commit or another refusal never
                    if let (true, Some(b), FailKind::NoAnswer | FailKind::Unsupported) = (transition, bssid, kind) {
                        self.sae_failed = Some((b, now));
                        self.rejoin_ms = Some(500);
                        self.log.push(format!("SAE failed ({}{}): this WPA2/WPA3 transition network is joined with WPA2-PSK next", why, if code != 0 { format!(", code {}", code) } else { String::new() }));
                    } else {
                        // (review 1: only a confirm of the access point's that did not check
                        // is evidence of a wrong password, as a refused message 2 is for
                        // WPA2; silence or a refusal is retried with the passphrase kept)
                        // review 2: for SAE the password is never given up by itself (a
                        // forged confirm could do it): failures back off; after WRONG_TRIES
                        // bad confirms in a row `pw_doubt` lets hydra-nm ask for a new one
                        self.counted = false;
                        let tail = self.handshake_failed(false, now);
                        if kind == FailKind::BadConfirm {
                            self.sae_bad_runs = self.sae_bad_runs.saturating_add(1);
                            if self.sae_bad_runs >= WRONG_TRIES {
                                self.pw_doubt = true;
                            }
                            self.log.push(format!("SAE confirm failed \u{2014} the password may be wrong ({}{}){}", why, if self.pw_doubt { "; kept, a new one may be given (wifi connect, or KDE asks)" } else { "" }, tail));
                        } else {
                            self.log.push(format!("SAE failed ({}{}){}", why, if code != 0 { format!(", code {}", code) } else { String::new() }, tail));
                        }
                    }
                }
                Event::Comeback(ms) => self.log.push(format!("association refused for now (status 30, PMF): asking again in {} ms", ms)),
                Event::SaQuery(id) => {
                    if self.pmf_active() {
                        if let Some(b) = self.sta.bssid() {
                            let f = crate::pmf::sa_query(&self.sta.me, &b, crate::pmf::SA_QUERY_RESPONSE, id);
                            self.send_mgmt(chip, &f);
                            self.pmf_n.sa_answered += 1;
                        }
                    }
                }
                Event::SaQueryResp(id) => {
                    if self.sa_query.is_some() && self.sa_ids.contains(&id) {
                        let why = self.sa_query.map(|q| q.3).unwrap_or("");
                        self.sa_query = None;
                        self.pmf_n.sa_ok += 1;
                        self.log.push(format!("SA Query answered: the access point still has us; the unprotected {} was ignored", why));
                    }
                }
                // w24-w end
            }
        }
    }

    fn send_mgmt<B: Bus>(&mut self, chip: &mut Chip<B>, f: &[u8]) {
        // w24-w: PMF: robust unicast frames (deauthentication, action frames of robust
        // categories) go CCMP-protected with the pairwise key, encrypted here (the chip's
        // key table is not used for management frames, as rtw88 asks mac80211 for
        // `SW_MGMT_TX`)
        let prot;
        let f = if self.pmf_active() && f.len() >= 24 && f[4] & 1 == 0 && crate::pmf::robust(f) {
            let mut tk = self.keys.tk.unwrap_or([0; 16]);
            let pn = self.tx_pn;
            self.tx_pn += 1;
            let r = crypto::ccmp_encrypt(&tk, f, pn, 0);
            wipe(&mut tk);
            match r {
                Some(x) => {
                    self.pmf_n.protected_tx += 1;
                    prot = x;
                    &prot[..]
                }
                None => f,
            }
        } else {
            f
        };
        let band5 = self.channel > 14;
        let bmc = f.len() > 4 && f[4] & 1 != 0;
        let pkt = txdesc::packet(txdesc::mgmt_pkt(f.len(), band5, bmc), f, self.mps);
        match chip.send(&pkt, txdesc::QSEL_MGMT) {
            Ok(()) => self.n.mgmt_tx += 1,
            Err(e) => {
                self.n.mgmt_tx_errors += 1;
                self.log.push(format!("management frame not sent: {}", e));
            }
        }
    }

    fn associated<B: Bus>(&mut self, chip: &mut Chip<B>, a: &Assoc, now: u64) {
        let band5 = self.channel > 14;
        let sgi = a.ht.is_some_and(|c| c & (1 << 5) != 0);
        let r = join::rates_for(band5, &a.rates, a.ht.map(|_| a.ht_mcs), sgi);
        if let Err(e) = chip.joined(a.aid, &r, band5, a.wmm, a.short_slot) {
            self.log.push(format!("association set-up: {}", e));
        }
        self.rates = Some(r);
        self.counted = false; // w22-f (review 2 M-C)
        // w25-w: a roam keeps the generation (the same network for net-server)
        self.generation = match self.roaming.take() {
            Some(g) if self.lease.is_some() => {
                // review 1: is the gateway still there? (asked once the port is open)
                self.arp_check = Some(ArpCheck::default());
                g
            }
            Some(_) => {
                // review 2: no lease seen to check the gateway with: not silently kept
                self.log.push(String::from("roaming: no DHCP lease seen on this network to check the gateway with: a fresh DHCP lease after the roam"));
                self.generation.wrapping_add(1)
            }
            None => {
                self.lease = None;
                self.generation.wrapping_add(1)
            }
        };
        self.roam.joined(now);
        self.connected_at = now.max(1);
        self.seq = 0;
        self.seq_qos = 0;
        // w25-w: LPS's reserved pages (only with knob `lps`: nothing changes without it)
        if self.lps.enabled {
            if let Some(b) = self.sta.bssid() {
                match chip.lps_pages(a.aid, &b, &self.sta.me, band5) {
                    Ok(()) => self.lps.pages = true,
                    Err(e) => self.log.push(format!("LPS: reserved pages not written ({}): no power save on this link", e)),
                }
            }
        }
        self.log.push(format!("connected: AID {}, {}{}, rate mask {:#x}", a.aid, if a.ht.is_some() { "HT20" } else { "legacy" }, if a.qos { ", QoS" } else { "" }, r.mask));
        // w22-f: WPA2: the 4-way handshake starts (the access point sends message 1)
        // w24-w: with SAE's PMK for WPA3, and AKM 8's handshake
        if let (Some(sec), Some(p), Some(b)) = (self.sec, self.psk.as_ref(), self.sta.bss.as_ref()) {
            if let (true, Some(ap)) = (sec.secured(), b.rsn) {
                let pmk = if sec.is_sae() { self.sae_pmk } else { Some(p.pmk) };
                if let Some(mut pmk) = pmk {
                    let mut ie = self.sta.rsn_ie.clone().unwrap_or_else(|| eapol::rsn_ie_for(&sec, None));
                    // w29-w: message 2 repeats the RSNXE of our association request too
                    // (IEEE 802.11-2020 12.7.6.3); hostapd drops a station whose message 2
                    // lacks it ("RSNXE in EAPOL-Key msg 2/4 ... [NULL]", reason 2), so every
                    // H2E join failed against a hostapd access point (Android hotspots)
                    if let Some(x) = self.sta.rsnxe {
                        ie.extend_from_slice(&x);
                    }
                    let mut sp = Supplicant::new_for(&pmk, b.bssid, self.sta.me, ap, &sec, ie, now);
                    sp.ap_rsnxe = b.rsnxe; // w24-w review 1
                    sp.cached_pmkid = self.pmksa_join.map(|j| j.1); // w25-w
                    self.sup = Some(sp);
                    wipe(&mut pmk);
                    self.log.push(format!("waiting for the 4-way handshake ({})", if sec.is_sae() { "WPA3-SAE, AKM 8" } else { "WPA2-PSK" }));
                }
            }
        }
    }

    /// w22-f: frames in sequence order (after the reorder window): the replay check of
    /// protected ones, the port's rules, EAPOL to the supplicant, the rest to net-server.
    fn deliver<B: Bus>(&mut self, chip: &mut Chip<B>, items: Vec<RxItem>, now: u64) {
        for it in items {
            match it.pn {
                Some((slot, pn)) => {
                    let slot = slot as usize % self.rx_pn.len();
                    if it.first {
                        self.mpdu_ok = self.rx_pn[slot].is_none_or(|last| pn > last);
                        if self.mpdu_ok {
                            self.rx_pn[slot] = Some(pn);
                        } else {
                            self.n.replays += 1;
                        }
                    }
                    if !self.mpdu_ok {
                        continue;
                    }
                }
                None => {}
            }
            let f = it.eth;
            let secured = self.sec.is_some_and(|s| s.secured());
            let eapol_frame = f.len() >= 14 && u16::from_be_bytes([f[12], f[13]]) == eapol::ETHERTYPE_EAPOL;
            // (review 1 L8: on open networks EAPOL goes to net-server as in W2)
            if eapol_frame && secured {
                // review 1 L2: once a pairwise key is installed EAPOL must be protected; only
                // a message 3 may still come in the clear for a short while (the access point
                // did not get our message 4 and has not installed the key yet)
                // (review 2 L-2: or a message 1, the access point starting over after losing
                // message 4; wpa_supplicant refuses that only with PMF)
                if it.pn.is_none() && self.keys.tk.is_some() {
                    let restart = eapol::parse_key(&f[14..]).is_some_and(|k| {
                        let ack = k.info & (eapol::KI_PAIRWISE | eapol::KI_ACK) == eapol::KI_PAIRWISE | eapol::KI_ACK;
                        let msg3 = k.info & eapol::KI_INSTALL != 0;
                        let msg1 = k.info & (eapol::KI_MIC | eapol::KI_ENCRYPTED | eapol::KI_INSTALL) == 0;
                        ack && (msg3 || msg1)
                    });
                    if !restart || now.saturating_sub(self.pairwise_at) > eapol::MSG3_CLEAR_MS {
                        self.n.unprotected += 1;
                        continue;
                    }
                }
                // review 2 L1: the answer goes as the question came (an access point that
                // has no pairwise key yet drops protected frames)
                self.reply_clear = it.pn.is_none();
                self.on_eapol(chip, &f, now);
                self.reply_clear = false;
                continue;
            }
            // WPA2: nothing but EAPOL before the port opens, nothing unprotected once a
            // pairwise key is installed
            if secured && (!self.authorized() || it.pn.is_none()) {
                self.n.unprotected += 1;
                continue;
            }
            self.n.rx += 1;
            self.n.rx_bytes += f.len() as u64;
            self.snoop(&f); // w25-w review 1
            if self.rx.len() >= RX_QUEUE {
                self.rx.pop_front();
                self.n.rx_dropped += 1;
            }
            self.rx.push_back(f);
        }
    }

    /// w22-f: an EAPOL frame (as an Ethernet frame) from the access point.
    fn on_eapol<B: Bus>(&mut self, chip: &mut Chip<B>, f: &[u8], now: u64) {
        let Some(bssid) = self.sta.bssid() else { return };
        if f[6..12] != bssid[..] || f[0..6] != self.sta.me[..] {
            return;
        }
        let rng = self.rng;
        let Some(s) = self.sup.as_mut() else { return };
        self.n.eapol_rx += 1;
        let mut r = |b: &mut [u8]| rng(b);
        let out = s.on_eapol(&f[14..], now, &mut r);
        self.sup_out(chip, out, now);
    }

    /// w22-f: what the supplicant asked for.
    fn sup_out<B: Bus>(&mut self, chip: &mut Chip<B>, mut out: Vec<eapol::Out>, now: u64) {
        // (the keys are wiped where they lie in `out`, review 1 L6)
        for o in out.iter_mut() {
            match o {
                eapol::Out::Send(f) => {
                    let f = core::mem::take(f);
                    self.send_eapol(chip, &f)
                }
                eapol::Out::Pairwise(key) => {
                    let mut tk = *key;
                    wipe(key);
                    let Some(bssid) = self.sta.bssid() else {
                        wipe(&mut tk);
                        continue;
                    };
                    self.pairwise_at = now;
                    self.tx_pn = 1;
                    for s in 0..9 {
                        self.rx_pn[s] = None;
                    }
                    // w24-w review 1: a new pairwise key starts its management frames'
                    // packet numbers anew too
                    self.mgmt_rx_pn = None;
                    if !self.sw_crypto {
                        if let Err(e) = chip.set_pairwise_key(&bssid, &tk) {
                            self.log.push(format!("pairwise key not written to the chip: {}", e));
                        }
                    }
                    self.keys.tk = Some(tk);
                    wipe(&mut tk);
                }
                eapol::Out::Group { id, key, rsc } => {
                    let mut key = core::mem::take(key);
                    let (id, rsc) = (*id, *rsc);
                    let tkip = key.len() == 32;
                    let id = id & 3;
                    // (one counter per key ID and TID, review 1 M4)
                    for t in 0..9 {
                        self.rx_pn[group_slot(id, t)] = Some(rsc);
                    }
                    if !self.sw_crypto || tkip {
                        let mut k16 = [0u8; 16];
                        k16.copy_from_slice(&key[..16]);
                        if let Err(e) = chip.set_group_key(id, &k16, tkip) {
                            self.log.push(format!("group key not written to the chip: {}", e));
                        }
                        wipe(&mut k16);
                    }
                    if let Some(old) = self.keys.gtk[id as usize].as_mut() {
                        wipe(old);
                    }
                    self.keys.gtk[id as usize] = Some(key.clone());
                    wipe(&mut key);
                }
                // w24-w: the integrity group key (PMF)
                eapol::Out::Igtk { id, ipn, key } => {
                    let mut k = *key;
                    wipe(key);
                    if let Some((_, old, _)) = self.keys.igtk.as_mut() {
                        wipe(old);
                    }
                    self.keys.igtk = Some((*id, k, *ipn));
                    wipe(&mut k);
                }
                eapol::Out::Done => {
                    self.authorized_at = now.max(1);
                    let fb = self.sae_failed; // w24-w: (kept: the fallback stays for this network)
                    self.reset_failures();
                    self.sae_failed = fb;
                    let g = self.sup.as_ref().map_or(0, |s| s.gtk_id);
                    let sec = self.sec.unwrap_or(Sec::Open);
                    // review 1: a network joined with PMF required is never joined with PSK
                    if sec.pmf_required() {
                        if let Some(ssid) = self.sta.bss.as_ref().map(|b| b.ssid().to_vec()) {
                            self.sae_strict.add(&ssid, true);
                        }
                    }
                    if sec.is_sae() {
                        self.sae_bad_runs = 0;
                        self.pw_doubt = false;
                        self.pmksa_done(now); // w25-w
                    }
                    // w24-w: the method and PMF in the log (the NUC test reads them)
                    let pmf = if sec.pmf() { format!(", PMF on (IGTK {})", self.keys.igtk.map_or(0, |k| k.0)) } else { String::from(", PMF off") };
                    self.log.push(format!("{} 4-way handshake done: pairwise and group key {} installed ({}){}{}; the link is up", if sec.is_sae() { "WPA3-SAE" } else { "WPA2" }, g, if self.sw_crypto { "software CCMP" } else { "the chip's CCMP" }, pmf, if self.sae_fallback { "; SAE had failed: WPA2-PSK fallback" } else { "" }));
                }
                eapol::Out::Rekeyed { group } => {
                    let g = self.sup.as_ref().map_or(0, |s| s.gtk_id);
                    if *group {
                        self.log.push(format!("group key handshake done (key {})", g));
                    } else {
                        self.log.push(String::from("pairwise key renewed (4-way handshake)"));
                    }
                }
                // w24-w review 2
                eapol::Out::Note(t) => self.log.push(core::mem::take(t)),
                eapol::Out::TransitionDisable(bits) => {
                    // w29-w review 1: only on a link that used SAE. On a WPA2-PSK link (SAE
                    // off, or the fallback) pinning the SSID strict would leave a PSK-only
                    // station unable to rejoin until reboot
                    if *bits & 1 != 0 && !self.sec.is_some_and(|s| s.is_sae()) {
                        self.log.push(String::from("the access point sent Transition Disable on a WPA2-PSK link: not applied (this link does not use WPA3-SAE)"));
                    } else if *bits & 1 != 0 {
                        self.td = true;
                        if let Some(ssid) = self.sta.bss.as_ref().map(|b| b.ssid().to_vec()) {
                            self.sae_strict.add(&ssid, true);
                        }
                        self.log.push(String::from("the access point disables WPA2/WPA3 transition for this network (Transition Disable): WPA3-SAE only from now on"));
                    }
                }
                eapol::Out::Fail(why, reason) => {
                    let (why, reason) = (*why, *reason);
                    // w25-w: a cached PMKSA's handshake failed (message 1 names another PMKID,
                    // no message 1, a MIC that does not check): SAE next
                    if self.pmksa_join.is_some() && !self.sup.as_ref().is_some_and(|s| s.authorized) {
                        let ev = self.sta.leave_with(reason);
                        self.pmksa_miss(0, why);
                        self.handle(chip, ev, now);
                        self.down(chip);
                        self.connected_at = 0;
                        return;
                    }
                    let mid = self.sup.as_ref().filter(|s| !s.authorized && s.sent_msg2).map(|s| s.suspect);
                    let ev = self.sta.leave_with(reason);
                    self.handle(chip, ev, now);
                    self.down(chip);
                    self.connected_at = 0;
                    let mut t = format!("{} (deauthenticated, reason {})", why, reason);
                    if let Some(suspect) = mid {
                        t.push_str(self.handshake_failed(suspect, now));
                    }
                    self.log.push(format!("not connected: {}", t));
                    self.last_error = t;
                    return;
                }
            }
        }
    }

    /// w22-f: an EAPOL frame to the access point, at the band's lowest rate (as the
    /// management frames), protected once a pairwise key is installed, unless it answers an
    /// unprotected frame (review 2 L1).
    fn send_eapol<B: Bus>(&mut self, chip: &mut Chip<B>, eapol_frame: &[u8]) {
        let (Some(bssid), true) = (self.sta.bssid(), self.connected()) else { return };
        let mut eth = Vec::with_capacity(14 + eapol_frame.len());
        eth.extend_from_slice(&bssid);
        eth.extend_from_slice(&self.sta.me);
        eth.extend_from_slice(&eapol::ETHERTYPE_EAPOL.to_be_bytes());
        eth.extend_from_slice(eapol_frame);
        let qos = self.sta.assoc.as_ref().is_some_and(|a| a.qos);
        let seq = if qos { &mut self.seq_qos } else { &mut self.seq };
        let s = *seq;
        let Some(f) = data::to_80211(&eth, &self.sta.me, &bssid, qos, s) else { return };
        *seq = (s + 1) & 0xfff;
        let (f, sec_type) = if self.reply_clear { (f, 0) } else { self.protect(f) };
        let band5 = self.channel > 14;
        let rate_id = self.rates.map_or(if band5 { txdesc::RATEID_G } else { txdesc::RATEID_B_20M }, |r| r.ra.rate_id);
        let mut p = txdesc::data_pkt(f.len(), 0, rate_id, 0, s);
        p.use_rate = true;
        p.dis_rate_fallback = true;
        p.rate = if band5 { 0x04 } else { 0x00 };
        p.sec_type = sec_type;
        let pkt = txdesc::packet(p, &f, self.mps);
        match chip.send(&pkt, 0) {
            Ok(()) => self.n.eapol_tx += 1,
            Err(e) => self.log.push(format!("EAPOL frame not sent: {}", e)),
        }
    }

    /// w22-f: a data frame to the access point protected with the pairwise key (when one is
    /// installed): the frame and the descriptor's `sec_type`. The chip's CCMP gets the frame
    /// with the CCMP header (our packet number, as rtw88 asks mac80211 for, `GENERATE_IV`)
    /// and adds the MIC; `sw-crypto` encrypts here.
    fn protect(&mut self, f: Vec<u8>) -> (Vec<u8>, u8) {
        let Some(tk) = self.keys.tk else { return (f, 0) };
        let pn = self.tx_pn;
        self.tx_pn += 1;
        if self.sw_crypto {
            let mut tk = tk;
            let r = crypto::ccmp_encrypt(&tk, &f, pn, 0);
            wipe(&mut tk);
            return (r.unwrap_or(f), 0);
        }
        let Some(hl) = crypto::data_hdr_len(&f) else { return (f, 0) };
        let mut out = Vec::with_capacity(f.len() + crypto::CCMP_HDR);
        out.extend_from_slice(&f[..hl]);
        out[1] |= 0x40;
        out.extend_from_slice(&crypto::ccmp_header(pn, 0));
        out.extend_from_slice(&f[hl..]);
        (out, sec::SEC_TYPE_CCMP)
    }

    /// w22-f: a protected data frame from the access point: the plaintext frame (Protected
    /// clear, no security header or MIC) and its packet number's counter and number.
    /// `decrypted`: the chip's RX descriptor says it decrypted it (its CCMP header and MIC,
    /// or TKIP IV, MIC and ICV, are still there); else CCMP is tried in software.
    fn unprotect(&mut self, f: &[u8], decrypted: bool) -> Option<(Vec<u8>, u8, u64)> {
        let hl = crypto::data_hdr_len(f)?;
        let group = f[4] & 1 != 0;
        let iv = f.get(hl..hl + 8)?;
        let kid = iv[3] >> 6;
        let tid = if f[0] & 0x80 != 0 { f[hl - 2 - if f[1] & 0x80 != 0 { 4 } else { 0 }] & 7 } else { 8 };
        let slot = if group { group_slot(kid, tid) as u8 } else { tid };
        let group_cipher = match self.sec {
            Some(s) if s.secured() => s.group(),
            _ => return None,
        };
        if group && group_cipher == ieee80211::CIPHER_TKIP {
            // TKIP group key: the chip decrypts (RC4 is not done here), Michael is ours
            let key = self.keys.gtk[kid as usize].as_ref()?;
            if !decrypted || f.len() < hl + 8 + 8 + 4 {
                return None;
            }
            let (tsc, _) = crypto::tkip_tsc(iv)?;
            let msdu = &f[hl + 8..f.len() - 4];
            let (data, mic) = msdu.split_at(msdu.len() - 8);
            let mut mk = [0u8; 8];
            mk.copy_from_slice(&key[16..24]);
            let da: [u8; 6] = f[4..10].try_into().unwrap();
            let sa: [u8; 6] = f[16..22].try_into().unwrap();
            let prio = if tid == 8 { 0 } else { tid };
            let want = crypto::michael_msdu(&mk, &da, &sa, prio, data);
            wipe(&mut mk);
            if !crypto::ct_eq(&want, mic) {
                self.n.mic_failures += 1;
                return None;
            }
            let mut out = f[..hl].to_vec();
            out[1] &= !0x40;
            out.extend_from_slice(data);
            return Some((out, slot, tsc));
        }
        let key: [u8; 16] = if group {
            let k = self.keys.gtk[kid as usize].as_ref()?;
            k[..16].try_into().ok()?
        } else {
            if kid != 0 {
                return None;
            }
            self.keys.tk?
        };
        let mut key = key;
        let r = if decrypted {
            let (pn, _) = crypto::ccmp_pn(iv)?;
            if f.len() < hl + crypto::CCMP_HDR + crypto::CCMP_MIC {
                None
            } else {
                let mut out = f[..hl].to_vec();
                out[1] &= !0x40;
                out.extend_from_slice(&f[hl + crypto::CCMP_HDR..f.len() - crypto::CCMP_MIC]);
                Some((out, slot, pn))
            }
        } else {
            crypto::ccmp_decrypt(&key, f).map(|(out, pn, _)| (out, slot, pn))
        };
        wipe(&mut key);
        r
    }

    /// A received 802.11 frame (without FCS) at `signal` dBm.
    pub fn on_frame<B: Bus>(&mut self, chip: &mut Chip<B>, f: &[u8], signal: Option<i8>, now: u64) {
        self.on_frame_rx(chip, f, signal, false, now)
    }

    /// w22-f: a received frame and whether the chip decrypted it (the RX descriptor).
    pub fn on_frame_rx<B: Bus>(&mut self, chip: &mut Chip<B>, f: &[u8], signal: Option<i8>, decrypted: bool, now: u64) {
        if f.len() < 2 || self.sta.state == State::Idle {
            return;
        }
        // w25-w: a background scan records every network heard
        if self.bg.is_some() {
            if let Some(b) = ieee80211::parse(f) {
                if self.roam_table.entries.len() < scan::MAX_ENTRIES || self.roam_table.entries.iter().any(|e| e.bss.bssid == b.bssid) {
                    self.roam_table.add(b, signal, chip.channel);
                }
            }
        }
        match (f[0] >> 2) & 3 {
            0 => {
                // w24-w: PMF's rules first
                let plain;
                let f = match self.pmf_rx(chip, f, decrypted, now) {
                    Some(Some(p)) => {
                        plain = p;
                        &plain[..]
                    }
                    Some(None) => f,
                    None => return,
                };
                let ev = self.sta.on_mgmt(f, signal, now);
                self.handle(chip, ev, now);
            }
            2 if self.connected() => {
                let Some(bssid) = self.sta.bssid() else { return };
                let me = self.sta.me;
                // w22-f: a protected frame from our access point is decrypted (or its
                // security header taken off) first
                let secured = self.sec.is_some_and(|s| s.secured());
                // review 1 L5: no reassembly: fragments are dropped on secured links
                if secured && f.len() >= 24 && (f[1] & 0x04 != 0 || f[22] & 0x0f != 0) {
                    self.n.rx_dropped += 1;
                    return;
                }
                let mut pn = None;
                let plain;
                let f = if secured && f.len() >= 24 && f[1] & 0x40 != 0 && f[10..16] == bssid[..] && (f[4..10] == me[..] || f[4] & 1 != 0) && (f[0] >> 4) & 4 == 0 {
                    match self.unprotect(f, decrypted) {
                        Some((p, slot, n)) => {
                            pn = Some((slot, n));
                            plain = p;
                            &plain[..]
                        }
                        None => {
                            self.n.decrypt_errors += 1;
                            return;
                        }
                    }
                } else {
                    f
                };
                // review 1 M1: on a secured link an unprotected data frame is EAPOL or
                // nothing, and it does not touch the link-alive timer, the duplicate
                // check or the reorder windows (anyone can send it)
                if secured && pn.is_none() {
                    if let Ok(rx) = data::parse(f, &me, &bssid) {
                        let eapol_llc = !rx.amsdu && rx.body.len() >= 8 && rx.body[..6] == data::SNAP && rx.body[6..8] == eapol::ETHERTYPE_EAPOL.to_be_bytes();
                        if !eapol_llc {
                            self.n.unprotected += 1;
                            return;
                        }
                        match data::to_ethernet(&rx, &me) {
                            Ok(frames) => {
                                let items = frames.into_iter().map(|eth| RxItem { eth, pn: None, first: true }).collect();
                                self.deliver(chip, items, now);
                            }
                            _ => self.n.unprotected += 1,
                        }
                        return;
                    }
                }
                match data::parse(f, &me, &bssid) {
                    Ok(rx) => {
                        self.sta.heard(now);
                        if self.dups.duplicate(&rx) {
                            self.n.rx_dups += 1;
                            return;
                        }
                        let frames = match data::to_ethernet(&rx, &me) {
                            Ok(v) => v,
                            Err(_) => {
                                self.n.rx_dropped += 1;
                                return;
                            }
                        };
                        // group frames carry the access point's own sequence space: never
                        // through a Block Ack window (review 1 M1, as mac80211)
                        let group = rx.da[0] & 1 != 0;
                        let items: Vec<RxItem> = frames.into_iter().enumerate().map(|(i, eth)| RxItem { eth, pn, first: i == 0 }).collect();
                        let out = match (rx.qos && !group, self.reorder.window(rx.tid)) {
                            (true, Some(w)) => w.add(rx.seq, items, now),
                            _ => items,
                        };
                        self.deliver(chip, out, now);
                    }
                    Err(Drop::Protected) => self.n.protected += 1,
                    Err(Drop::Malformed) => self.n.rx_dropped += 1,
                    Err(_) => {}
                }
            }
            _ => {}
        }
    }

    /// A firmware message (C2H) from the receive path: the rate report.
    pub fn on_c2h(&mut self, b: &[u8]) {
        if b.len() >= 4 && b[0] == C2H_RA_RPT && b[3] == join::MAC_ID {
            self.tx_rate = Some((b[2] & 0x7f, b[2] & 0x80 != 0));
        }
    }

    /// Whether data frames are dropped at once now (see [`Link::tx_stalled_until`]).
    pub fn tx_stalled(&self, now: u64) -> bool {
        now < self.tx_stalled_until
    }

    /// An Ethernet frame from net-server at `now` (ms). `false`: dropped (not connected, bad
    /// frame, the chip refused it, TX stalled).
    pub fn send_eth<B: Bus>(&mut self, chip: &mut Chip<B>, eth: &[u8], now: u64) -> bool {
        self.snoop_out(eth); // w25-w review 2
        // w25-w: off the channel (background scan): held until the radio is back
        if self.bg.as_ref().is_some_and(|b| b.off.is_some()) && self.authorized() {
            if self.held.len() < crate::roam::HELD_MAX {
                self.held.push_back(eth.to_vec());
                return true;
            }
            self.n.tx_dropped += 1;
            return false;
        }
        if self.tx_stalled(now) {
            self.n.tx_dropped += 1;
            return false;
        }
        let (Some(bssid), Some(r), true) = (self.sta.bssid(), self.rates, self.authorized()) else {
            self.n.tx_dropped += 1;
            return false;
        };
        let qos = self.sta.assoc.as_ref().is_some_and(|a| a.qos);
        let seq = if qos { &mut self.seq_qos } else { &mut self.seq };
        let s = *seq;
        let Some(f) = data::to_80211(eth, &self.sta.me, &bssid, qos, s) else {
            self.n.tx_dropped += 1;
            return false;
        };
        *seq = (s + 1) & 0xfff;
        let (f, sec_type) = self.protect(f); // w22-f
        let mut p = txdesc::data_pkt(f.len(), 0, r.ra.rate_id, r.top, s);
        p.sec_type = sec_type;
        if self.fix_rate {
            p.use_rate = true;
            p.dis_rate_fallback = true;
            p.rate = if self.channel > 14 { 0x04 } else { 0x00 };
        }
        let pkt = txdesc::packet(p, &f, self.mps);
        match chip.send(&pkt, 0) {
            Ok(()) => {
                self.n.tx += 1;
                self.n.tx_bytes += eth.len() as u64;
                true
            }
            Err(e) => {
                self.n.tx_dropped += 1;
                // (at most once per TX_STALL_MS: frames in the stall do not get here)
                self.log.push(format!("TX stalled ({}): data frames dropped for {} ms", e, TX_STALL_MS));
                self.tx_stalled_until = now + TX_STALL_MS;
                false
            }
        }
    }

    // w25-w begin: roaming
    /// The background scan's next step, or a new one if due (`roam.rs`'s rules).
    fn roam_work<B: Bus>(&mut self, chip: &mut Chip<B>, now: u64) {
        if let Some(mut bg) = self.bg.take() {
            if !self.authorized() {
                self.held.clear();
                return;
            }
            if now < bg.until {
                self.bg = Some(bg);
                return;
            }
            if bg.off.is_some() {
                bg.off = None;
                bg.i += 1;
                bg.until = now + crate::roam::HOME_MS;
                self.bg = Some(bg);
                self.bg_home(chip, now);
                return;
            }
            if bg.i < bg.chans.len() {
                let ch = bg.chans[bg.i];
                // (the access point buffers our frames while we are away)
                if let Some(b) = self.sta.bssid() {
                    let f = crate::sta::null_frame(&self.sta.me, &b, true);
                    self.send_mgmt(chip, &f);
                    // review 1: the Null frame (and what was queued before it) must have left
                    // the chip before the radio leaves, as mac80211 flushes; bounded (100 ms):
                    // if it did not leave, the access point may not know we sleep: no scan
                    match chip.tx_drained(crate::roam::DRAIN_POLLS) {
                        Ok(true) => {}
                        r => {
                            let why = match r {
                                Err(e) => format!("{}", e),
                                _ => String::from("the frames were not seen leaving the chip (bulk transfers finished, TX queues empty twice) in time"),
                            };
                            self.log.push(format!("roaming: background scan stopped before channel {}: {}", ch, why));
                            let f = crate::sta::null_frame(&self.sta.me, &b, false);
                            self.send_mgmt(chip, &f);
                            while let Some(f) = self.held.pop_front() {
                                self.send_eth(chip, &f, now);
                            }
                            self.roam.nothing(None, now);
                            return;
                        }
                    }
                }
                if let Err(e) = chip.off_channel(ch) {
                    self.log.push(format!("roaming: background scan of channel {} failed: {}", ch, e));
                    self.bg = Some(Bg { off: None, until: now, i: bg.chans.len(), ..bg });
                    self.bg_home(chip, now);
                    return;
                }
                bg.off = Some(ch);
                bg.until = now + crate::roam::DWELL_MS;
                self.bg = Some(bg);
                return;
            }
            self.roam_decide(chip, now);
            return;
        }
        if self.no_roam || !self.authorized() || self.sa_query.is_some() || self.sae_fallback || self.roaming.is_some() {
            return;
        }
        if !self.roam.due(self.sta.signal, now) {
            return;
        }
        self.lps_off(chip); // (the firmware must not sleep while we are away)
        self.roam.started(now);
        self.roam_table.clear();
        let chans = crate::roam::channels(self.channel);
        self.log.push(format!("roaming: signal {} dBm is weak (at or below {} dBm): background scan of {} channels", self.sta.signal.unwrap_or(0), crate::roam::WEAK_DBM, chans.len()));
        self.bg = Some(Bg { chans, i: 0, off: None, until: now });
    }

    /// Back on the link's channel after a background-scan channel: the TX queues open, the
    /// Null frame without Power Management (the access point sends what it held), our held
    /// frames.
    fn bg_home<B: Bus>(&mut self, chip: &mut Chip<B>, now: u64) {
        if let Err(e) = chip.home(self.channel) {
            self.log.push(format!("roaming: back to channel {} failed: {}", self.channel, e));
            self.disconnect(chip, "the radio did not come back from the background scan");
            return;
        }
        if let Some(b) = self.sta.bssid() {
            let f = crate::sta::null_frame(&self.sta.me, &b, false);
            self.send_mgmt(chip, &f);
        }
        while let Some(f) = self.held.pop_front() {
            self.send_eth(chip, &f, now);
        }
    }

    /// The background scan is over: roam to a clearly better access point of the network,
    /// if one was heard.
    fn roam_decide<B: Bus>(&mut self, chip: &mut Chip<B>, now: u64) {
        let (Some(b), Some(sec), Some(sig)) = (self.sta.bss.clone(), self.sec, self.sta.signal) else { return };
        let (cand, best) = crate::roam::candidate(&self.roam_table, b.ssid(), &b.bssid, &sec, sig);
        let Some(e) = cand.map(|e| Entry { bss: e.bss.clone(), signal: e.signal, tuned: e.tuned, frames: e.frames }) else {
            self.roam.nothing(best, now);
            self.log.push(format!(
                "roaming: no clearly better access point (ours {} dBm, {}; at least {} dB more needed); next background scan in {} s",
                sig,
                best.map_or(String::from("no other one of the network heard"), |x| format!("the best other {} dBm", x)),
                crate::roam::HYSTERESIS_DB,
                self.roam.interval / 1000
            ));
            return;
        };
        self.roam_to(chip, &e, now);
    }

    /// Moves the link to `e` (same network): deauthentication from the current access
    /// point, a reassociation request to the new one (SAE or its cached PMKSA first for
    /// WPA3), the 4-way handshake; net-server keeps its lease (same generation).
    pub fn roam_to<B: Bus>(&mut self, chip: &mut Chip<B>, e: &Entry, now: u64) {
        let Some(old) = self.sta.bssid() else { return };
        let g = self.generation;
        let sig = self.sta.signal.unwrap_or(0);
        self.log.push(format!("roaming: {} ({} dBm) to {} ({} dBm) on channel {}", mac_text(&old), sig, mac_text(&e.bss.bssid), e.signal, channel_of(e)));
        let ev = self.sta.leave();
        self.handle(chip, ev, now);
        self.down(chip);
        self.connected_at = 0;
        self.roam.roamed(old, e.bss.bssid, now);
        self.roaming = Some(g);
        self.sta.reassoc_from = Some(old);
        if self.connect(chip, e, now).is_err() {
            self.roaming = None;
            self.sta.reassoc_from = None;
            self.rejoin_ms = Some(500);
        }
    }

    /// review 1: a frame for net-server: a DHCP ACK to us (our address, the router) or the
    /// gateway's ARP answer while [`Link::arp_check`] waits. Review 2: the ACK must answer
    /// one of net-server's requests (its xid), and the answer must come from the gateway's
    /// MAC address (when known) and be addressed to ours.
    fn snoop(&mut self, f: &[u8]) {
        if f.len() < 14 {
            return;
        }
        let src: [u8; 6] = f[6..12].try_into().unwrap_or([0; 6]);
        match u16::from_be_bytes([f[12], f[13]]) {
            0x0800 => {
                let Some(a) = dhcp_ack(&f[14..], &self.sta.me) else { return };
                if a.xid == 0 || !self.dhcp_xids.contains(&a.xid) {
                    return;
                }
                let gw_mac = (a.server == a.gw && src[0] & 1 == 0).then_some(src);
                self.lease = Some(Lease { ip: a.ip, gw: a.gw, gw_mac });
            }
            0x0806 => {
                let a = &f[14..];
                if a.len() < 28 || a[..6] != [0, 1, 8, 0, 6, 4] {
                    return;
                }
                let Some(l) = self.lease.as_mut() else { return };
                let sha: [u8; 6] = a[8..14].try_into().unwrap_or([0; 6]);
                if a[14..18] != l.gw || sha != src || sha[0] & 1 != 0 {
                    return;
                }
                // (any ARP packet of the gateway's, before a check: its MAC address)
                if l.gw_mac.is_none() && self.arp_check.is_none() {
                    l.gw_mac = Some(sha);
                    return;
                }
                // (the answer to our probe: a reply from the gateway's MAC to ours)
                let reply = a[6..8] == [0, 2] && a[18..24] == self.sta.me;
                if self.arp_check.is_some() && reply && l.gw_mac.is_none_or(|m| m == sha) {
                    let gw = l.gw;
                    l.gw_mac = Some(sha);
                    self.arp_check = None;
                    self.log.push(format!("roaming: the gateway {} answered: the same network, the DHCP lease stays", ip_text(&gw)));
                }
            }
            _ => {}
        }
    }

    /// review 2: a frame from net-server: a DHCP request's transaction ID is remembered.
    fn snoop_out(&mut self, f: &[u8]) {
        if f.len() >= 14 && f[12..14] == [0x08, 0x00] {
            if let Some(x) = dhcp_request_xid(&f[14..], &self.sta.me) {
                self.dhcp_xids[self.dhcp_xid_next % 4] = x;
                self.dhcp_xid_next = (self.dhcp_xid_next + 1) % 4;
            }
        }
    }

    /// review 1: the gateway check after a roam (once the port is open). Review 2: an RFC
    /// 5227 probe (sender address 0.0.0.0), so no neighbour's cache learns anything from
    /// it, and the old address is not announced on what may be another network.
    fn arp_work<B: Bus>(&mut self, chip: &mut Chip<B>, now: u64) {
        let (Some(mut c), Some(l)) = (self.arp_check, self.lease) else { return };
        if !self.authorized() {
            return;
        }
        if c.sent > 0 && now >= c.until {
            self.arp_check = None;
            self.lease = None;
            self.generation = self.generation.wrapping_add(1);
            self.log.push(format!("roaming: the gateway {} did not answer ARP after the roam: another network behind this SSID? a fresh DHCP lease", ip_text(&l.gw)));
            return;
        }
        if c.sent < ARP_TRIES && now >= c.next {
            let mut e = Vec::with_capacity(42);
            // (to the gateway's MAC address when known, else broadcast)
            e.extend_from_slice(&l.gw_mac.unwrap_or([0xff; 6]));
            e.extend_from_slice(&self.sta.me);
            e.extend_from_slice(&[0x08, 0x06, 0, 1, 8, 0, 6, 4, 0, 1]);
            e.extend_from_slice(&self.sta.me);
            e.extend_from_slice(&[0; 4]);
            e.extend_from_slice(&[0; 6]);
            e.extend_from_slice(&l.gw);
            self.send_eth(chip, &e, now);
            if c.sent == 0 {
                c.until = now + ARP_WAIT_MS;
            }
            c.sent += 1;
            c.next = now + ARP_EVERY_MS;
            self.arp_check = Some(c);
        }
    }

    /// The `pmksa:` line of `wifi status` (WPA3 links; no key material).
    pub fn pmksa_text(&self, s: &mut String) {
        if !self.sec.is_some_and(|x| x.is_sae()) {
            return;
        }
        let _ = writeln!(s, "pmksa: {}; {} cached, {} joins without SAE, {} not taken by the access point{}", if self.no_pmksa { "off (no-pmksa)" } else if self.pmksa_used { "this link uses a cached PMKSA (SAE skipped)" } else { "this link ran SAE" }, self.pmksa.len(), self.pmksa_hits, self.pmksa_misses, if self.no_pmksa { "" } else { " (12 h lifetime)" });
    }

    /// Bluetooth coexistence's watchdog (every 2 s, as rtw88's): Bluetooth's scoreboard, the
    /// link's band and traffic choose the antenna's mode (`coex.rs`).
    fn coex_work<B: Bus>(&mut self, chip: &mut Chip<B>, now: u64) {
        if self.coex.at != 0 && now < self.coex.at + crate::lps::WATCHDOG_MS {
            return;
        }
        self.coex.at = now.max(1);
        let busy = self.n.tx.saturating_sub(self.coex.tx_at) > crate::lps::THRESHOLD || self.n.rx.saturating_sub(self.coex.rx_at) > crate::lps::THRESHOLD;
        self.coex.tx_at = self.n.tx;
        self.coex.rx_at = self.n.rx;
        let Ok(bt) = crate::coex::bt_on(&mut chip.hw) else { return };
        if bt != self.coex.bt_on {
            self.log.push(format!("coex: Bluetooth is {} (its scoreboard)", if bt { "on" } else { "off" }));
        }
        self.coex.bt_on = bt;
        let m = crate::coex::choose(bt, self.coex.wifi_only, chip.p.efuse.share_ant, self.authorized(), self.channel, busy);
        if m == self.coex.mode {
            return;
        }
        if m.tdma() {
            self.lps_off(chip);
        }
        match chip.coex_apply(m) {
            Ok(()) => {
                self.coex.mode = m;
                self.coex.changes += 1;
                self.coex_tdma = m.tdma();
                self.log.push(format!("coex: antenna {}", m.name()));
            }
            Err(e) => self.log.push(format!("coex: setting the antenna failed: {}", e)),
        }
    }

    /// The `coex:` line of `wifi status`.
    pub fn coex_text(&self, s: &mut String) {
        let c = &self.coex;
        let _ = writeln!(s, "coex: {}{}; {} changes", c.mode.name(), if c.wifi_only { " (knob coex-wifi-only)" } else if c.bt_on { "" } else { "" }, c.changes);
    }

    /// The LPS watchdog (`lps.rs`): in when the link is quiet, out when busy or not allowed.
    fn lps_work<B: Bus>(&mut self, chip: &mut Chip<B>, now: u64) {
        if !self.lps.enabled {
            return;
        }
        let why = if !self.authorized() {
            "not associated"
        } else if self.bg.is_some() || self.roaming.is_some() {
            "background scan or roam"
        } else if self.coex_tdma {
            "Bluetooth shares the antenna (TDMA)"
        } else if now.saturating_sub(self.sta.last_beacon) > 1000 || self.sa_query.is_some() {
            "beacons missed"
        } else {
            ""
        };
        match self.lps.watchdog(now, self.n.tx, self.n.rx, why.is_empty(), why) {
            crate::lps::Step::Enter => match chip.lps_enter() {
                Ok(()) => {
                    self.lps.active = true;
                    self.lps.enters += 1;
                    if self.lps.enters == 1 {
                        self.log.push(String::from("LPS: the firmware's power save is on (radio off between beacons while the link is quiet)"));
                    }
                }
                Err(e) => self.log.push(format!("LPS: entering failed: {}", e)),
            },
            crate::lps::Step::Leave => self.lps_off(chip),
            crate::lps::Step::Nothing => {}
        }
    }

    /// Out of LPS now (if in).
    pub fn lps_off<B: Bus>(&mut self, chip: &mut Chip<B>) {
        if !self.lps.active {
            return;
        }
        self.lps.active = false;
        self.lps.leaves += 1;
        match chip.lps_leave() {
            Ok(true) => {}
            Ok(false) => {
                self.lps.leave_warnings += 1;
                self.log.push(String::from("LPS: the firmware did not leave power save in 100 ms (REG_TCR cleared by the driver)"));
            }
            Err(e) => self.log.push(format!("LPS: leaving failed: {}", e)),
        }
    }

    /// The `lps:` line of `wifi status`.
    pub fn lps_text(&self, s: &mut String) {
        let l = &self.lps;
        if !l.enabled {
            let _ = writeln!(s, "lps: off (boot word rtwlps or knob lps turns it on)");
            return;
        }
        let _ = writeln!(s, "lps: {}; entered {} times, left {} times{}", if l.active { String::from("on (radio off between beacons)") } else if l.why_not.is_empty() { String::from("awake") } else { format!("awake: {}", l.why_not) }, l.enters, l.leaves, if l.leave_warnings > 0 { format!(", {} slow leaves", l.leave_warnings) } else { String::new() });
    }

    /// The `roam:` line of `wifi status`.
    pub fn roam_text(&self, s: &mut String, now: u64) {
        let r = &self.roam;
        let mut l = if self.no_roam { String::from("off (no-roam)") } else { format!("below {} dBm, {} dB better needed", crate::roam::WEAK_DBM, crate::roam::HYSTERESIS_DB) };
        let _ = write!(l, "; {} background scans, {} roams", r.scans, r.roams);
        if let Some((at, from, to)) = r.last {
            let _ = write!(l, " (last {} s ago, {} to {})", now.saturating_sub(at) / 1000, mac_text(&from), mac_text(&to));
        }
        if let Some(bg) = &self.bg {
            let _ = write!(l, "; scanning ({} of {} channels)", bg.i, bg.chans.len());
        } else if !self.no_roam && self.authorized() {
            let _ = write!(l, "; next scan possible in {} s", r.next_scan.saturating_sub(now) / 1000);
        }
        let _ = writeln!(s, "roam: {}", l);
    }
    // w25-w end

    /// Timeouts: joining retries, beacon loss, the reorder windows.
    pub fn tick<B: Bus>(&mut self, chip: &mut Chip<B>, now: u64) {
        let ev = self.sta.tick(now);
        self.handle(chip, ev, now);
        self.roam_work(chip, now); // w25-w
        self.arp_work(chip, now); // w25-w review 1
        self.coex_work(chip, now);
        self.lps_work(chip, now);
        if self.reorder.waiting() {
            let f = self.reorder.timeouts(now);
            self.deliver(chip, f, now);
        }
        // w22-f: the handshake's timeouts
        if let Some(s) = self.sup.as_mut() {
            let out = s.tick(now);
            if !out.is_empty() {
                self.sup_out(chip, out, now);
            }
        }
        // w24-w: the SA Query we started
        if let Some((_, start, last, why)) = self.sa_query {
            if now >= start + crate::pmf::SA_QUERY_MAX_MS {
                self.sa_query = None;
                let ev = self.sta.leave();
                self.handle(chip, ev, now);
                self.down(chip);
                self.connected_at = 0;
                let t = format!("{} (unprotected) and no answer to our SA Query: the access point lost the association", why);
                self.log.push(format!("link down: {}", t));
                self.last_error = t;
            } else if now >= last + crate::pmf::SA_QUERY_RETRY_MS {
                let mut fresh = [0u8; 2];
                (self.rng)(&mut fresh);
                self.sa_query = Some((fresh, start, now, why));
                self.send_sa_query(chip, fresh);
            }
        }
    }

    // w24-w begin
    fn send_sa_query<B: Bus>(&mut self, chip: &mut Chip<B>, id: [u8; 2]) {
        if self.sa_ids.len() < crate::pmf::SA_IDS_MAX {
            self.sa_ids.push(id);
        }
        if let Some(b) = self.sta.bssid() {
            let f = crate::pmf::sa_query(&self.sta.me, &b, crate::pmf::SA_QUERY_REQUEST, id);
            self.send_mgmt(chip, &f);
        }
    }

    /// PMF's receive rules for management frame `f` (IEEE 802.11-2020 12.6.19, 11.13):
    /// `None`: drop it; `Some(None)`: pass it as it is; `Some(Some(p))`: pass plaintext `p`
    /// (a protected unicast frame decrypted, Protected cleared).
    fn pmf_rx<B: Bus>(&mut self, chip: &mut Chip<B>, f: &[u8], decrypted: bool, now: u64) -> Option<Option<Vec<u8>>> {
        if !self.pmf_active() || f.len() < 24 {
            return Some(None);
        }
        let Some(bssid) = self.sta.bssid() else { return Some(None) };
        if f[10..16] != bssid[..] {
            return Some(None);
        }
        let group = f[4] & 1 != 0;
        let fc = f[0] & 0xfc;
        if f[1] & 0x40 != 0 {
            // a protected unicast management frame to us: CCMP with the pairwise key
            if group || f[4..10] != self.sta.me[..] {
                return None;
            }
            // review 1: a frame the chip decrypted is not taken on the chip's word: its MIC
            // is checked here with our pairwise key (management frames decide whether the
            // link stays; docs/wifi-plan.md 14.2)
            let r = if decrypted {
                let mut tk = self.keys.tk?;
                let r = crypto::ccmp_check_decrypted(&tk, f).map(|(p, pn, _)| (p, pn));
                wipe(&mut tk);
                if r.is_none() && !self.chip_mic_logged {
                    self.chip_mic_logged = true;
                    self.log.push(String::from("a protected management frame the chip decrypted has no MIC that checks with our key: dropped (boot word rtwswcrypto decrypts in software)"));
                }
                r
            } else {
                let mut tk = self.keys.tk?;
                let r = crypto::ccmp_decrypt(&tk, f).map(|(p, pn, _)| (p, pn));
                wipe(&mut tk);
                r
            };
            let Some((p, pn)) = r else {
                self.n.decrypt_errors += 1;
                self.pmf_n.dropped += 1;
                return None;
            };
            if self.mgmt_rx_pn.is_some_and(|l| pn <= l) {
                self.n.replays += 1;
                self.pmf_n.dropped += 1;
                return None;
            }
            self.mgmt_rx_pn = Some(pn);
            // (only robust frames come protected)
            if !crate::pmf::robust(&p) {
                self.pmf_n.dropped += 1;
                return None;
            }
            self.pmf_n.protected_rx += 1;
            return Some(Some(p));
        }
        if !crate::pmf::robust(f) {
            return Some(None);
        }
        if group {
            // group-addressed: BIP (an MMIE with the IGTK)
            let ok = match self.keys.igtk {
                Some((id, key, last)) => {
                    let k = crate::pmf::Igtk { id, ipn: last, key };
                    crate::pmf::bip_check(&k, f, last)
                }
                None => None,
            };
            match ok {
                Some(ipn) => {
                    if let Some(g) = self.keys.igtk.as_mut() {
                        g.2 = ipn;
                    }
                    self.pmf_n.bip_ok += 1;
                    Some(Some(f[..f.len() - crate::pmf::MMIE_LEN].to_vec()))
                }
                None => {
                    self.pmf_n.dropped += 1;
                    None
                }
            }
        } else {
            // unprotected unicast robust frame: never acted on; a deauthentication or
            // disassociation starts an SA Query (the access point may really have lost us,
            // or the frame is forged)
            self.pmf_n.dropped += 1;
            if (fc == crate::sta::FC_DEAUTH || fc == crate::sta::FC_DISASSOC) && f[4..10] == self.sta.me[..] && self.sa_query.is_none() {
                let mut id = [0u8; 2];
                (self.rng)(&mut id);
                let why = if fc == crate::sta::FC_DEAUTH { "deauthentication" } else { "disassociation" };
                self.sa_query = Some((id, now, now, why));
                self.sa_ids.clear();
                self.pmf_n.sa_started += 1;
                self.log.push(format!("unprotected {} from the access point while PMF is on: asking it with an SA Query", why));
                self.send_sa_query(chip, id);
            }
            None
        }
    }
    // w24-w end

    /// w22-f: the `security:` line of `wifi status`.
    pub fn security_text(&self, s: &mut String, now: u64) {
        let Some(sec) = self.sec else { return };
        if self.sta.state == State::Idle {
            return;
        }
        let mut l = String::from(sec.name());
        if let Some(sp) = &self.sup {
            if sp.authorized {
                let _ = write!(l, ", keys installed {} s ago (group key {}, {}), {} group rekeys, {} pairwise rekeys", now.saturating_sub(self.authorized_at) / 1000, sp.gtk_id, if self.sw_crypto { "software CCMP" } else { "the chip's CCMP" }, sp.group_rekeys, sp.ptk_rekeys);
            } else {
                let _ = write!(l, ", 4-way handshake: {} (message 1 heard {} times)", match sp.phase {
                    eapol::Phase::Msg1 => "waiting for message 1",
                    eapol::Phase::Msg3 => "message 2 sent, waiting for message 3",
                    eapol::Phase::Done => "done",
                }, sp.msg1s);
            }
        } else if sec.secured() && self.connected() {
            l.push_str(", no handshake");
        }
        let _ = writeln!(s, "security: {}", l);
        // w24-w
        if sec.secured() && self.connected() {
            let p = &self.pmf_n;
            if sec.pmf() {
                let _ = writeln!(s, "pmf: {} ({}), IGTK {}, {} protected frames out, {} in, {} BIP-checked, {} dropped, SA Query {} answered, {} started ({} answered by the access point)", if sec.pmf_required() { "required" } else { "capable" }, if self.pmf_active() { "active" } else { "keys not installed yet" }, self.keys.igtk.map_or(String::from("none"), |k| format!("{}", k.0)), p.protected_tx, p.protected_rx, p.bip_ok, p.dropped, p.sa_answered, p.sa_started, p.sa_ok);
            } else {
                let _ = writeln!(s, "pmf: off (the access point is not PMF capable{})", if eapol::policy().pmf { "" } else { ", or rtwnopmf" });
            }
            if self.sae_fallback {
                let _ = writeln!(s, "sae: failed on this WPA2/WPA3 network; joined with WPA2-PSK");
            }
        }
    }

    /// The link's lines of `wifi status` (`link:` first when connected).
    pub fn status(&self, s: &mut String, now: u64) {
        let Some(b) = &self.sta.bss else {
            let _ = writeln!(s, "link: not connected");
            return;
        };
        let mut name = String::new();
        scan::ssid_text(&mut name, &b.ssid[..b.ssid_len as usize]);
        match self.sta.state {
            State::Connected => {
                let sig = self.sta.signal.map(|x| format!("{} dBm", x)).unwrap_or_else(|| String::from("?"));
                let _ = writeln!(s, "link: connected to {} ({}), channel {} ({} GHz, 20 MHz), signal {}, {} s", name, mac_text(&b.bssid), self.channel, if self.channel > 14 { "5" } else { "2.4" }, sig, now.saturating_sub(self.connected_at) / 1000);
                if let Some(a) = &self.sta.assoc {
                    let mut l = String::new();
                    for r in &a.rates {
                        let v = r & 0x7f;
                        let _ = write!(l, "{}{} ", v / 2, if v % 2 == 1 { ".5" } else { "" });
                    }
                    let _ = writeln!(s, "rates: {}Mbit/s{}{}", l, if a.ht.is_some() { format!(", HT MCS 0-7 (mask {:#04x})", a.ht_mcs) } else { String::new() }, if self.fix_rate { "; data at the lowest rate (fix-rate)" } else { "" });
                    let _ = writeln!(s, "association: AID {}, {}{}", a.aid, if a.qos { "QoS (WMM)" } else { "no QoS" }, if self.sta.caps.ampdu { "" } else { ", A-MPDU declined (no-ampdu)" });
                }
                if let Some((r, g)) = self.tx_rate {
                    let _ = writeln!(s, "tx rate: {} (firmware's rate adaptation)", rate_name(r, g));
                }
                self.security_text(s, now); // w22-f
                // w25-w
                self.pmksa_text(s);
                self.roam_text(s, now);
                self.lps_text(s);
                self.coex_text(s);
                let n = &self.n;
                let _ = writeln!(s, "traffic: sent {} frames ({} bytes, {} dropped), received {} frames ({} bytes, {} dropped, {} duplicates, {} protected ignored), {} beacons", n.tx, n.tx_bytes, n.tx_dropped, n.rx, n.rx_bytes, n.rx_dropped, n.rx_dups, n.protected, self.sta.beacons);
                if self.sec.is_some_and(|x| x != Sec::Open) {
                    let _ = writeln!(s, "protection: {} EAPOL frames in, {} out; {} not decrypted, {} replays, {} unprotected dropped, {} Michael MIC failures", n.eapol_rx, n.eapol_tx, n.decrypt_errors, n.replays, n.unprotected, n.mic_failures);
                }
            }
            State::Auth | State::Assoc => {
                let _ = writeln!(s, "link: joining {} ({}), channel {} ({})", name, mac_text(&b.bssid), self.channel, if self.sta.state == State::Auth { "authentication" } else { "association" });
            }
            State::Idle => {
                let _ = writeln!(s, "link: not connected");
            }
        }
    }
}
// w21-w end
// w25-w begin (review 1)
fn ip_text(a: &[u8; 4]) -> String {
    format!("{}.{}.{}.{}", a[0], a[1], a[2], a[3])
}

/// A snooped DHCP ACK ([`dhcp_ack`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Ack {
    pub ip: [u8; 4],
    pub gw: [u8; 4],
    /// The packet's IPv4 source (the server, or the relay).
    pub server: [u8; 4],
    pub xid: u32,
}

/// The UDP payload of an unfragmented IPv4 packet from port `sport` to `dport` (review 2:
/// header length at least 20, total length within the packet, the UDP length within it).
fn udp_payload(p: &[u8], sport: u16, dport: u16) -> Option<(&[u8], [u8; 4], [u8; 4])> {
    if p.len() < 20 || p[0] >> 4 != 4 || p[9] != 17 {
        return None;
    }
    let ihl = (p[0] & 0xf) as usize * 4;
    let total = u16::from_be_bytes([p[2], p[3]]) as usize;
    // (no fragment: MF clear and offset 0)
    if ihl < 20 || total < ihl + 8 || total > p.len() || u16::from_be_bytes([p[6], p[7]]) & 0x3fff != 0 {
        return None;
    }
    let u = &p[ihl..total];
    let ulen = u16::from_be_bytes([u[4], u[5]]) as usize;
    if ulen < 8 || ulen > u.len() || u16::from_be_bytes([u[0], u[1]]) != sport || u16::from_be_bytes([u[2], u[3]]) != dport {
        return None;
    }
    Some((&u[8..ulen], p[12..16].try_into().ok()?, p[16..20].try_into().ok()?))
}

/// The BOOTP part of a DHCP packet for hardware address `me` (`op` 1 request, 2 reply),
/// with the magic cookie: the fixed part and its options.
fn bootp<'a>(b: &'a [u8], op: u8, me: &[u8; 6]) -> Option<(&'a [u8], &'a [u8])> {
    if b.len() < 240 || b[0] != op || b[1] != 1 || b[2] != 6 || b[28..34] != me[..] || b[236..240] != [99, 130, 83, 99] {
        return None;
    }
    Some((&b[..240], &b[240..]))
}

/// Each DHCP option (`tag`, value) until the end option or the data's end (`None` if one
/// runs past it).
fn dhcp_options(mut o: &[u8], mut f: impl FnMut(u8, &[u8])) -> Option<()> {
    while let Some(&t) = o.first() {
        match t {
            0 => {
                o = &o[1..];
                continue;
            }
            255 => return Some(()),
            _ => {}
        }
        let n = *o.get(1)? as usize;
        let v = o.get(2..2 + n)?;
        f(t, v);
        o = &o[2 + n..];
    }
    Some(())
}

/// An IPv4 packet that is a DHCP ACK (BOOTREPLY, server port 67 to client port 68, option
/// 53 = 5) for hardware address `me`, with a usable router option. Review 2: the first
/// router option counts; a router of 0.0.0.0, 255.255.255.255 or our own address, and a
/// multicast or broadcast address for us, are refused.
pub fn dhcp_ack(p: &[u8], me: &[u8; 6]) -> Option<Ack> {
    let (b, server, _) = udp_payload(p, 67, 68)?;
    let (fixed, opts) = bootp(b, 2, me)?;
    let ip: [u8; 4] = fixed[16..20].try_into().ok()?;
    let xid = u32::from_be_bytes(fixed[4..8].try_into().ok()?);
    let (mut ack, mut router) = (false, None);
    dhcp_options(opts, |t, v| match t {
        53 if v.len() == 1 => ack = v[0] == 5,
        3 if v.len() >= 4 && router.is_none() => router = Some([v[0], v[1], v[2], v[3]]),
        _ => {}
    })?;
    let gw = router?;
    let bad = |a: &[u8; 4]| *a == [0; 4] || *a == [255; 4] || (224..=239).contains(&a[0]);
    if !ack || bad(&ip) || ip[0] >= 240 || bad(&gw) || gw == ip {
        return None;
    }
    Some(Ack { ip, gw, server, xid })
}

/// The transaction ID of a DHCP request (BOOTREQUEST, client port 68 to server port 67)
/// from hardware address `me`.
pub fn dhcp_request_xid(p: &[u8], me: &[u8; 6]) -> Option<u32> {
    let (b, _, _) = udp_payload(p, 68, 67)?;
    let (fixed, _) = bootp(b, 1, me)?;
    Some(u32::from_be_bytes(fixed[4..8].try_into().ok()?))
}
// w25-w end
