// w25-w begin (the whole file)
//! The regulatory domain (wave 25, step W6): the country the user chose (`country=` in
//! `/etc/hydra/wifi.conf`, or hydra-nm's `K` request from `/etc/default/crda`) narrows or
//! opens the channels Hydra may transmit on and picks the TX power limit table.
//!
//! - [`COUNTRIES`]: each ISO 3166 code and its TX power limit domains (2.4 GHz, 5 GHz), the
//!   table of Linux rtw88's `regd.c` (`rtw_reg_map`), ported under the BSD-3-Clause licence
//!   (Copyright(c) 2018-2019 Realtek Corporation; see `THIRD-PARTY.md`). The limits
//!   themselves are rtw8821c's `TXPWR_LMT` table (`txpower.rs`).
//! - The channel rules ([`rule`]) are Hydra's own, a simplified and conservative reading of
//!   wireless-regdb's `db.txt` (ISC licence; no text copied) by domain family. A channel the
//!   family does not list is never transmitted on. DFS channels (52-144) are passive: Hydra
//!   transmits there only to join an access point whose beacon it heard on that channel
//!   (the access point did the channel availability check; a station never starts a
//!   transmission there by itself). Without a country the world domain of step W2 holds.
//!
//! Hydra is a client only (no access point, no ad-hoc): radar detection is the access
//! point's job.

/// TX power limit domains (`enum rtw_regulatory_domains`).
pub const FCC: u8 = 0;
pub const MKK: u8 = 1;
pub const ETSI: u8 = 2;
pub const IC: u8 = 3;
pub const KCC: u8 = 4;
pub const ACMA: u8 = 5;
pub const CHILE: u8 = 6;
pub const UKRAINE: u8 = 7;
pub const MEXICO: u8 = 8;
pub const CN: u8 = 9;
pub const QATAR: u8 = 10;
pub const UK: u8 = 11;
pub const WW: u8 = 12;

/// The name of limit domain `r`.
pub fn domain_name(r: u8) -> &'static str {
    match r {
        FCC => "FCC",
        MKK => "MKK",
        ETSI => "ETSI",
        IC => "IC",
        KCC => "KCC",
        ACMA => "ACMA",
        CHILE => "CHILE",
        UKRAINE => "UKRAINE",
        MEXICO => "MEXICO",
        CN => "CN",
        QATAR => "QATAR",
        UK => "UK",
        _ => "world",
    }
}

/// `rtw_reg_map` (rtw88 `regd.c`): country, 2.4 GHz domain, 5 GHz domain.
pub static COUNTRIES: &[([u8; 2], u8, u8)] = &[
(*b"AD", 2, 2), (*b"AE", 2, 2), (*b"AF", 2, 2), (*b"AG", 0, 0), (*b"AI", 2, 2), (*b"AL", 2, 2), (*b"AM", 2, 2), (*b"AN", 0, 0),
(*b"AO", 2, 2), (*b"AQ", 2, 2), (*b"AR", 8, 8), (*b"AS", 0, 0), (*b"AT", 2, 2), (*b"AU", 5, 5), (*b"AW", 0, 0), (*b"AZ", 2, 2),
(*b"BA", 2, 2), (*b"BB", 0, 0), (*b"BD", 2, 2), (*b"BE", 2, 2), (*b"BF", 2, 2), (*b"BG", 2, 2), (*b"BH", 2, 2), (*b"BI", 2, 2),
(*b"BJ", 2, 2), (*b"BM", 0, 0), (*b"BN", 2, 2), (*b"BO", 0, 0), (*b"BR", 0, 0), (*b"BS", 0, 0), (*b"BT", 2, 2), (*b"BV", 2, 2),
(*b"BW", 2, 2), (*b"BY", 2, 2), (*b"BZ", 0, 0), (*b"CA", 3, 3), (*b"CC", 5, 5), (*b"CD", 2, 2), (*b"CF", 2, 2), (*b"CG", 2, 2),
(*b"CH", 2, 2), (*b"CI", 2, 2), (*b"CK", 2, 2), (*b"CL", 6, 6), (*b"CM", 2, 2), (*b"CN", 9, 9), (*b"CO", 0, 0), (*b"CR", 0, 0),
(*b"CV", 2, 2), (*b"CX", 5, 5), (*b"CY", 2, 2), (*b"CZ", 2, 2), (*b"DE", 2, 2), (*b"DJ", 2, 2), (*b"DK", 2, 2), (*b"DM", 0, 0),
(*b"DO", 0, 0), (*b"DZ", 2, 2), (*b"EC", 0, 0), (*b"EE", 2, 2), (*b"EG", 2, 2), (*b"EH", 2, 2), (*b"ER", 2, 2), (*b"ES", 2, 2),
(*b"ET", 2, 2), (*b"FI", 2, 2), (*b"FJ", 0, 0), (*b"FK", 2, 2), (*b"FM", 0, 0), (*b"FO", 2, 2), (*b"FR", 2, 2), (*b"GA", 2, 2),
(*b"GB", 11, 11), (*b"GD", 0, 0), (*b"GE", 2, 2), (*b"GF", 2, 2), (*b"GG", 2, 2), (*b"GH", 2, 2), (*b"GI", 2, 2), (*b"GL", 2, 2),
(*b"GM", 2, 2), (*b"GN", 2, 2), (*b"GP", 2, 2), (*b"GQ", 2, 2), (*b"GR", 2, 2), (*b"GS", 2, 2), (*b"GT", 0, 0), (*b"GU", 0, 0),
(*b"GW", 2, 2), (*b"GY", 0, 0), (*b"HK", 2, 2), (*b"HM", 5, 5), (*b"HN", 0, 0), (*b"HR", 2, 2), (*b"HT", 0, 0), (*b"HU", 2, 2),
(*b"ID", 2, 2), (*b"IE", 2, 2), (*b"IL", 2, 2), (*b"IM", 2, 2), (*b"IN", 2, 2), (*b"IO", 2, 2), (*b"IQ", 2, 2), (*b"IR", 2, 2),
(*b"IS", 2, 2), (*b"IT", 2, 2), (*b"JE", 2, 2), (*b"JM", 0, 0), (*b"JO", 2, 2), (*b"JP", 1, 1), (*b"KE", 2, 2), (*b"KG", 2, 2),
(*b"KH", 2, 2), (*b"KI", 2, 2), (*b"KM", 2, 2), (*b"KN", 0, 0), (*b"KR", 4, 4), (*b"KW", 2, 2), (*b"KY", 0, 0), (*b"KZ", 2, 2),
(*b"LA", 2, 2), (*b"LB", 2, 2), (*b"LC", 0, 0), (*b"LI", 2, 2), (*b"LK", 2, 2), (*b"LR", 2, 2), (*b"LS", 2, 2), (*b"LT", 2, 2),
(*b"LU", 2, 2), (*b"LV", 2, 2), (*b"LY", 2, 2), (*b"MA", 2, 2), (*b"MC", 2, 2), (*b"MD", 2, 2), (*b"ME", 2, 2), (*b"MF", 0, 0),
(*b"MG", 2, 2), (*b"MH", 0, 0), (*b"MK", 2, 2), (*b"ML", 2, 2), (*b"MM", 2, 2), (*b"MN", 2, 2), (*b"MO", 2, 2), (*b"MP", 0, 0),
(*b"MQ", 2, 2), (*b"MR", 2, 2), (*b"MS", 2, 2), (*b"MT", 2, 2), (*b"MU", 2, 2), (*b"MV", 2, 2), (*b"MW", 2, 2), (*b"MX", 8, 8),
(*b"MY", 2, 2), (*b"MZ", 2, 2), (*b"NA", 2, 2), (*b"NC", 2, 2), (*b"NE", 2, 2), (*b"NF", 5, 5), (*b"NG", 2, 2), (*b"NI", 0, 0),
(*b"NL", 2, 2), (*b"NO", 2, 2), (*b"NP", 2, 2), (*b"NR", 2, 2), (*b"NU", 5, 5), (*b"NZ", 5, 5), (*b"OM", 2, 2), (*b"PA", 0, 0),
(*b"PE", 0, 0), (*b"PF", 2, 2), (*b"PG", 2, 2), (*b"PH", 2, 2), (*b"PK", 2, 2), (*b"PL", 2, 2), (*b"PM", 2, 2), (*b"PR", 0, 0),
(*b"PS", 2, 2), (*b"PT", 2, 2), (*b"PW", 0, 0), (*b"PY", 0, 0), (*b"QA", 10, 10), (*b"RE", 2, 2), (*b"RO", 2, 2), (*b"RS", 2, 2),
(*b"RU", 2, 2), (*b"RW", 2, 2), (*b"SA", 2, 2), (*b"SB", 2, 2), (*b"SC", 0, 0), (*b"SE", 2, 2), (*b"SG", 2, 2), (*b"SH", 2, 2),
(*b"SI", 2, 2), (*b"SJ", 2, 2), (*b"SK", 2, 2), (*b"SL", 2, 2), (*b"SM", 2, 2), (*b"SN", 2, 2), (*b"SO", 2, 2), (*b"SR", 0, 0),
(*b"ST", 2, 2), (*b"SV", 0, 0), (*b"SX", 0, 0), (*b"SZ", 2, 2), (*b"TC", 2, 2), (*b"TD", 2, 2), (*b"TF", 2, 2), (*b"TG", 2, 2),
(*b"TH", 2, 2), (*b"TJ", 2, 2), (*b"TK", 5, 5), (*b"TM", 2, 2), (*b"TN", 2, 2), (*b"TO", 2, 2), (*b"TR", 2, 2), (*b"TT", 0, 0),
(*b"TV", 2, 12), (*b"TW", 0, 0), (*b"TZ", 2, 2), (*b"UA", 7, 7), (*b"UG", 2, 2), (*b"US", 0, 0), (*b"UY", 0, 0), (*b"UZ", 2, 2),
(*b"VA", 2, 2), (*b"VC", 0, 0), (*b"VE", 0, 0), (*b"VG", 0, 0), (*b"VI", 0, 0), (*b"VN", 2, 2), (*b"VU", 2, 2), (*b"WF", 2, 2),
(*b"WS", 0, 0), (*b"XK", 2, 2), (*b"YE", 2, 2), (*b"YT", 2, 2), (*b"ZA", 2, 2), (*b"ZM", 2, 2), (*b"ZW", 2, 2), 
];

/// The country's domains, if it is known.
pub fn lookup(cc: [u8; 2]) -> Option<(u8, u8)> {
    let cc = [cc[0].to_ascii_uppercase(), cc[1].to_ascii_uppercase()];
    COUNTRIES.iter().find(|e| e.0 == cc).map(|e| (e.1, e.2))
}

/// What may be done on a channel.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Rule {
    /// Transmitting is allowed at all (to join, or while joined).
    pub tx: bool,
    /// Radar channel: passive, transmitting only after a beacon heard on it.
    pub dfs: bool,
}

const NO: Rule = Rule { tx: false, dfs: false };
const YES: Rule = Rule { tx: true, dfs: false };
const DFS: Rule = Rule { tx: true, dfs: true };

/// The channel rules of a country (`None`: the world domain of step W2: 2.4 GHz 1-11, and 5
/// GHz 36-48 and 149-165 only after a beacon, no DFS).
pub fn rule(country: Option<(u8, u8)>, ch: u8) -> Rule {
    let Some((d2, d5)) = country else { return world(ch) };
    match ch {
        1..=11 => YES,
        12 | 13 => match d2 {
            FCC | IC | MEXICO | CHILE | WW => NO,
            _ => YES,
        },
        // (channel 14 is 802.11b-only in Japan: Hydra joins OFDM networks only)
        14 => NO,
        36..=48 => match d5 {
            WW => world(ch),
            _ => YES,
        },
        52..=64 => match d5 {
            WW => NO,
            _ => DFS,
        },
        100..=144 => match d5 {
            FCC | IC | MEXICO | CHILE | MKK | KCC => DFS,
            // (ETSI: 100-140; 144 is not in its band)
            ETSI | UK | UKRAINE | QATAR if ch <= 140 => DFS,
            // (Australia: 120-128 were long excluded; left out to be safe)
            ACMA if !(120..=128).contains(&ch) => DFS,
            _ => NO,
        },
        149..=165 => match d5 {
            FCC | IC | MEXICO | CHILE | KCC | ACMA | CN => YES,
            WW => world(ch),
            // (ETSI's 5.8 GHz short-range-device band and Japan: not used, to be safe)
            _ => NO,
        },
        _ => NO,
    }
}

/// The world domain (step W2's rules: 2.4 GHz 1-11; 5 GHz 36-48 and 149-165 only after the
/// network's beacon was heard there, counted as "DFS" here for that reason).
fn world(ch: u8) -> Rule {
    match ch {
        1..=11 => YES,
        36..=48 | 149..=165 => Rule { tx: true, dfs: true },
        _ => NO,
    }
}

/// The country in force: 0 none (world), else its two letters (`b0 << 8 | b1`).
#[cfg(not(test))]
static CUR: core::sync::atomic::AtomicU16 = core::sync::atomic::AtomicU16::new(0);
#[cfg(test)]
std::thread_local! {
    static CUR: core::cell::Cell<u16> = const { core::cell::Cell::new(0) };
}

fn load() -> u16 {
    #[cfg(not(test))]
    return CUR.load(core::sync::atomic::Ordering::Relaxed);
    #[cfg(test)]
    return CUR.with(|c| c.get());
}

fn store(v: u16) {
    #[cfg(not(test))]
    CUR.store(v, core::sync::atomic::Ordering::Relaxed);
    #[cfg(test)]
    CUR.with(|c| c.set(v));
}

/// Sets the country (`None`, "00" or an empty code: the world domain). `Err` for a code
/// the table does not know.
pub fn set(cc: Option<[u8; 2]>) -> Result<(), &'static str> {
    match cc {
        None | Some([b'0', b'0']) => {
            store(0);
            Ok(())
        }
        Some(c) => {
            lookup(c).ok_or("unknown country code (two letters, ISO 3166-1, e.g. DE, US, GB)")?;
            store((c[0].to_ascii_uppercase() as u16) << 8 | c[1].to_ascii_uppercase() as u16);
            Ok(())
        }
    }
}

/// The country in force, if one is set.
pub fn country() -> Option<[u8; 2]> {
    let v = load();
    (v != 0).then(|| [(v >> 8) as u8, v as u8])
}

/// The domains in force (`None`: world).
pub fn current() -> Option<(u8, u8)> {
    country().and_then(lookup)
}

/// The TX power limit domain for channel `ch` (WW: the lowest of all, step W2's).
pub fn power_domain(ch: u8) -> u8 {
    match current() {
        Some((d2, _)) if ch <= 14 => d2,
        Some((_, d5)) => d5,
        None => WW,
    }
}

/// Whether Hydra may transmit on `ch` now: the rule of the country in force; on a passive
/// (DFS, or world NO-IR) channel only if the network's beacon was heard there.
pub fn tx_allowed(ch: u8, beacon_heard: bool) -> bool {
    let r = rule(current(), ch);
    r.tx && (!r.dfs || beacon_heard)
}

/// The `regulatory:` line of `wifi status`.
pub fn text() -> alloc::string::String {
    use alloc::format;
    match (country(), current()) {
        (Some(c), Some((d2, d5))) => {
            let mut chans = alloc::vec::Vec::new();
            for c5 in crate::scan::WORLD {
                if rule(Some((d2, d5)), c5.number).tx {
                    chans.push(c5.number);
                }
            }
            format!(
                "country {}{} (TX power limits {}{}; transmitting on {} channels: {}; DFS channels passive, joined only after their beacon)",
                c[0] as char,
                c[1] as char,
                domain_name(d2),
                if d2 != d5 { format!("/{}", domain_name(d5)) } else { alloc::string::String::new() },
                chans.len(),
                ranges(&chans)
            )
        }
        _ => alloc::string::String::from("world domain (passive scan; transmitting only to join or while joined, on 2.4 GHz 1-11 and 5 GHz 36-48/149-165 after the network's beacon; no DFS; a country: country= in /etc/hydra/wifi.conf)"),
    }
}

/// "1-13, 36-48, 52-64" for a sorted channel list (channels 4 apart at 5 GHz are a run).
fn ranges(v: &[u8]) -> alloc::string::String {
    use core::fmt::Write;
    let mut s = alloc::string::String::new();
    let mut i = 0;
    while i < v.len() {
        let step = if v[i] > 14 { 4 } else { 1 };
        let mut j = i;
        while j + 1 < v.len() && v[j + 1] == v[j] + step {
            j += 1;
        }
        if !s.is_empty() {
            s.push_str(", ");
        }
        if j > i {
            let _ = write!(s, "{}-{}", v[i], v[j]);
        } else {
            let _ = write!(s, "{}", v[i]);
        }
        i = j + 1;
    }
    s
}

/// `country=XX` of `/etc/hydra/wifi.conf` (`#` lines are comments): `None` no such line,
/// `Some(Err)` a bad one.
pub fn parse_conf(text: &[u8]) -> Option<Result<[u8; 2], &'static str>> {
    let t = core::str::from_utf8(text).ok()?;
    for l in t.lines() {
        let l = l.trim_matches([' ', '\t', '\r']);
        if l.starts_with('#') {
            continue;
        }
        if let Some(v) = l.strip_prefix("country=") {
            let v = v.trim_matches('"').as_bytes();
            if v.len() == 2 && v.iter().all(|c| c.is_ascii_alphanumeric()) {
                let c = [v[0].to_ascii_uppercase(), v[1].to_ascii_uppercase()];
                if c == *b"00" || lookup(c).is_some() {
                    return Some(Ok(c));
                }
            }
            return Some(Err("country= must be a known two-letter country code (ISO 3166-1, e.g. DE) or 00"));
        }
    }
    None
}
// w25-w end
