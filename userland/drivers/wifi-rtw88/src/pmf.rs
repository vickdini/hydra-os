// w24-w begin (the whole file)
//! Protected management frames (PMF, IEEE 802.11w, now IEEE 802.11-2020 12.6.19, 11.13) for
//! the station (step W4). Written for Hydra from the standard (no ported code).
//!
//! - Which management frames are robust (deauthentication, disassociation, action frames of
//!   the robust categories, Table 9-51): only those are protected.
//! - BIP-CMAC-128 (12.5.4): the integrity group key (IGTK, from the 4-way handshake's IGTK
//!   KDE) checks the Management MIC element (MMIE) of group-addressed robust frames from
//!   the access point (a broadcast deauthentication): AAD = masked frame control and the
//!   three addresses, the body with the MIC field zeroed, AES-128-CMAC truncated to 64 bits;
//!   the IGTK packet number (IPN) must grow.
//! - Unicast robust frames are CCMP-protected with the pairwise key (`crypto::ccmp_*` with
//!   the management nonce flag); that part is in `link.rs`.
//! - SA Query (11.13): requests and responses (action category 8), so an unprotected
//!   deauthentication cannot end a PMF link: the station asks the access point first.
//!
//! The RTL8821C's key table does not take BIP keys (rtw88 refuses `AES_CMAC` in its
//! `set_key` and leaves BIP to mac80211), so BIP is done here in software.

use alloc::vec::Vec;

use crate::crypto::wipe;

/// Element ID of the Management MIC element and its length for BIP-CMAC-128.
pub const EID_MMIE: u8 = 76;
pub const MMIE_LEN: usize = 18;
/// Action categories (Table 9-51).
pub const CAT_SA_QUERY: u8 = 8;
/// SA Query actions.
pub const SA_QUERY_REQUEST: u8 = 0;
pub const SA_QUERY_RESPONSE: u8 = 1;
/// The SA Query procedure's timeouts (dot11AssociationSAQueryRetryTimeout 201 TU,
/// dot11AssociationSAQueryMaximumTimeout 1000 TU), in ms.
pub const SA_QUERY_RETRY_MS: u64 = 206;
pub const SA_QUERY_MAX_MS: u64 = 1024;

/// Review 2: transaction IDs one SA Query can use: the first request and one per retry
/// (a retry needs SA_QUERY_RETRY_MS since the last one, before SA_QUERY_MAX_MS).
pub const SA_IDS_MAX: usize = 1 + (SA_QUERY_MAX_MS / SA_QUERY_RETRY_MS) as usize;
const _: () = assert!(SA_IDS_MAX >= 1 + (SA_QUERY_MAX_MS / SA_QUERY_RETRY_MS) as usize && SA_IDS_MAX <= 16);
/// Status 30: association refused temporarily, try again after the comeback time (the
/// access point still holds a PMF association and runs an SA Query toward the old one).
pub const STATUS_TRY_LATER: u16 = 30;
/// Element ID of the Timeout Interval element (type 3: association comeback time, in TUs).
pub const EID_TIMEOUT_INTERVAL: u8 = 56;

/// Whether an action frame of `category` is robust (Table 9-51: the categories marked
/// "yes"). Not robust: public (4), HT (7), unprotected WNM (11), self-protected (15), VHT
/// (21), vendor-specific (127) and others.
pub fn robust_category(category: u8) -> bool {
    matches!(category, 0 | 1 | 2 | 3 | 5 | 6 | 8 | 9 | 10 | 12 | 13 | 16 | 17 | 18 | 19 | 20 | 22 | 126)
}

/// Whether management frame `f` (with its header) is robust: deauthentication,
/// disassociation, or an action frame of a robust category. (A protected action frame's
/// category is encrypted: `f` must be the plaintext.)
pub fn robust(f: &[u8]) -> bool {
    match f.first().map(|b| b & 0xfc) {
        Some(0xa0) | Some(0xc0) => true,
        Some(0xd0) => f.get(24).is_some_and(|&c| robust_category(c)),
        _ => false,
    }
}

/// The integrity group key from the IGTK KDE: key ID (4 or 5), IPN, key.
pub struct Igtk {
    pub id: u16,
    pub ipn: u64,
    pub key: [u8; 16],
}

impl Drop for Igtk {
    fn drop(&mut self) {
        wipe(&mut self.key);
    }
}

/// The IGTK KDE body (after the OUI and type 00-0F-AC:9): key ID (2 bytes, 4 or 5), IPN
/// (6 bytes, little-endian), the IGTK (16 bytes for BIP-CMAC-128).
pub fn parse_igtk(body: &[u8]) -> Option<Igtk> {
    if body.len() != 24 {
        return None;
    }
    let id = u16::from_le_bytes([body[0], body[1]]);
    if id != 4 && id != 5 {
        return None;
    }
    let mut ipn = [0u8; 8];
    ipn[..6].copy_from_slice(&body[2..8]);
    let mut key = [0u8; 16];
    key.copy_from_slice(&body[8..24]);
    Some(Igtk { id, ipn: u64::from_le_bytes(ipn), key })
}

/// BIP's AAD (12.5.4.4.3): frame control with Retry, Power Management and More Data
/// masked, then addresses 1, 2, 3.
fn bip_aad(f: &[u8]) -> [u8; 20] {
    let mut a = [0u8; 20];
    a[0] = f[0];
    a[1] = f[1] & !(0x08 | 0x10 | 0x20);
    a[2..20].copy_from_slice(&f[4..22]);
    a
}

/// The MMIE at the end of management frame `f`: key ID, IPN, MIC.
pub fn mmie(f: &[u8]) -> Option<(u16, u64, [u8; 8])> {
    if f.len() < 24 + MMIE_LEN {
        return None;
    }
    let m = &f[f.len() - MMIE_LEN..];
    if m[0] != EID_MMIE || m[1] as usize != MMIE_LEN - 2 {
        return None;
    }
    let mut ipn = [0u8; 8];
    ipn[..6].copy_from_slice(&m[4..10]);
    let mut mic = [0u8; 8];
    mic.copy_from_slice(&m[10..18]);
    Some((u16::from_le_bytes([m[2], m[3]]), u64::from_le_bytes(ipn), mic))
}

/// The BIP-CMAC-128 MIC of `f` (its MMIE's MIC field taken as zero).
pub fn bip_mic(igtk: &[u8; 16], f: &[u8]) -> [u8; 8] {
    let aad = bip_aad(f);
    let body = &f[24..f.len() - 8];
    let m = crate::kdf::cmac(igtk, &[&aad, body, &[0u8; 8]]);
    let mut o = [0u8; 8];
    o.copy_from_slice(&m[..8]);
    o
}

/// Checks a group-addressed robust frame `f` with the IGTK: `Some(ipn)` when its MMIE names
/// our key, the MIC matches and the IPN is above `last` (the caller then keeps it).
pub fn bip_check(k: &Igtk, f: &[u8], last: u64) -> Option<u64> {
    let (id, ipn, mic) = mmie(f)?;
    if id != k.id || ipn <= last {
        return None;
    }
    if !crate::crypto::ct_eq(&bip_mic(&k.key, f), &mic) {
        return None;
    }
    Some(ipn)
}

/// Adds an MMIE to `f` with key ID `id` and IPN `ipn` (the access point's side; the
/// host tests' scripted access point uses it).
pub fn bip_protect(igtk: &[u8; 16], id: u16, ipn: u64, f: &[u8]) -> Vec<u8> {
    let mut o = f.to_vec();
    o.push(EID_MMIE);
    o.push((MMIE_LEN - 2) as u8);
    o.extend_from_slice(&id.to_le_bytes());
    o.extend_from_slice(&ipn.to_le_bytes()[..6]);
    o.extend_from_slice(&[0; 8]);
    let m = bip_mic(igtk, &o);
    let n = o.len();
    o[n - 8..].copy_from_slice(&m);
    o
}

/// An SA Query action frame (request or response) with transaction ID `id`, to `bssid`.
pub fn sa_query(me: &[u8; 6], bssid: &[u8; 6], action: u8, id: [u8; 2]) -> Vec<u8> {
    let mut f = crate::sta::mgmt_header(crate::sta::FC_ACTION, bssid, me, bssid);
    f.extend_from_slice(&[CAT_SA_QUERY, action, id[0], id[1]]);
    f
}

/// The association comeback time of a Timeout Interval element among `ies` (ms).
pub fn comeback_ms(ies: &[u8]) -> Option<u64> {
    let mut i = 0;
    while i + 2 <= ies.len() {
        let (id, len) = (ies[i], ies[i + 1] as usize);
        let body = ies.get(i + 2..i + 2 + len)?;
        if id == EID_TIMEOUT_INTERVAL && len == 5 && body[0] == 3 {
            let tu = u32::from_le_bytes([body[1], body[2], body[3], body[4]]) as u64;
            return Some(tu * 1024 / 1000);
        }
        i += 2 + len;
    }
    None
}
// w24-w end
