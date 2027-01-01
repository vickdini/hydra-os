//! # Device-mapper tables (wave 20, group 20-K)
//!
//! The targets a mapped device's table may hold, parsed from the `DM_TABLE_LOAD` lines
//! (`start length type params`) and shown again for `DM_TABLE_STATUS`, as Linux does:
//!
//! - `linear <dev> <offset>`: the device's sectors from `offset`;
//! - `zero`: reads zeros, writes are dropped;
//! - `error`: every request fails (`EIO`);
//! - `crypt <cipher> <key> <iv_offset> <dev> <offset> [<#opts> <opt>...]` (see [`super::crypt`];
//!   options `sector_size:N`, `iv_large_sectors`, and the performance switches Linux takes,
//!   which change nothing here: `allow_discards`, `same_cpu_crypt`, `high_priority`,
//!   `submit_from_crypt_cpus`, `no_read_workqueue`, `no_write_workqueue`).
//!
//! `<dev>` is `major:minor` or a path; sectors are 512 bytes. Pure code, host-tested
//! (`tests/host-w20-k`).

use alloc::string::String;
use alloc::vec::Vec;

use super::crypt::{self, CipherSpec, Secret};

/// The versions Hydra reports for its targets (`DM_LIST_VERSIONS`): Linux 6.x's. crypt 1.27
/// tells cryptsetup that `eboiv`, `elephant`, `sector_size` and `iv_large_sectors` work.
pub const TARGETS: &[(&str, [u32; 3])] = &[("crypt", [1, 27, 0]), ("linear", [1, 5, 0]), ("zero", [1, 2, 0]), ("error", [1, 7, 0])];

/// A device a target maps to, as the table names it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DevRef {
    /// `major:minor`.
    Number(u32, u32),
    /// A path (`/dev/sdb1`).
    Path(String),
}

/// Parses `<dev>`.
pub fn parse_dev(s: &str) -> Result<DevRef, &'static str> {
    if s.is_empty() {
        return Err("no device");
    }
    if let Some((a, b)) = s.split_once(':') {
        if let (Ok(ma), Ok(mi)) = (a.parse::<u32>(), b.parse::<u32>()) {
            return Ok(DevRef::Number(ma, mi));
        }
    }
    if s.starts_with('/') {
        return Ok(DevRef::Path(String::from(s)));
    }
    Err("bad device")
}

/// A crypt target's parameters.
pub struct CryptParams {
    /// The cipher text as given (shown again by the status).
    pub cipher: String,
    /// The parsed cipher.
    pub spec: CipherSpec,
    /// The key (empty for a null cipher; for a keyring key, empty until the table load fetches
    /// it, [`CryptParams::keyring`]).
    pub key: Secret,
    /// w31-s: the key is a key of the kernel keyring (`:<size>:<type>:<description>`, what
    /// cryptsetup gives for LUKS2): fetched from the loading caller's keyrings.
    pub keyring: Option<KeyringKey>,
    /// The IV sector of the target's first sector.
    pub iv_offset: u64,
    /// The device it reads and writes.
    pub dev: DevRef,
    /// Its first sector on the device.
    pub offset: u64,
    /// Bytes per crypt sector.
    pub sector_size: u32,
    /// `iv_large_sectors`.
    pub iv_large: bool,
    /// The performance switches as given (shown again).
    pub flags: Vec<&'static str>,
}

/// w31-s: a crypt key named by the kernel keyring (`:<size>:<type>:<description>`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KeyringKey {
    /// The key's size in bytes (the key's payload must be exactly this long).
    pub size: u32,
    /// `logon` or `user`.
    pub ktype: String,
    /// The key's description (it may hold colons: `cryptsetup:<uuid>-d0`).
    pub desc: String,
}

impl KeyringKey {
    /// The key text as the table gives it, and as the status shows it again.
    pub fn text(&self) -> String {
        alloc::format!(":{}:{}:{}", self.size, self.ktype, self.desc)
    }
}

/// w31-s: parses a keyring key (`:<size>:<type>:<description>`), as Linux's dm-crypt: the
/// size a decimal number of bytes, the type `logon` or `user` (Linux also has `encrypted` and
/// `trusted`, which Hydra does not), a description that is not empty; a `logon` key's
/// description has a `prefix:` (the rule of the `logon` type).
pub fn parse_keyring_key(s: &str) -> Result<KeyringKey, &'static str> {
    let rest = s.strip_prefix(':').ok_or("crypt: bad keyring key")?;
    let (size, rest) = rest.split_once(':').ok_or("crypt: bad keyring key")?;
    let (ktype, desc) = rest.split_once(':').ok_or("crypt: bad keyring key")?;
    if size.is_empty() || !size.bytes().all(|b| b.is_ascii_digit()) {
        return Err("crypt: bad keyring key size");
    }
    let size: u32 = size.parse().map_err(|_| "crypt: bad keyring key size")?;
    if size == 0 || size > 1024 {
        return Err("crypt: bad keyring key size");
    }
    match ktype {
        "logon" | "user" => {}
        "encrypted" | "trusted" => return Err("crypt: encrypted and trusted keys are not supported"),
        _ => return Err("crypt: unknown key type"),
    }
    if desc.is_empty() || desc.len() > 4095 || desc.bytes().any(|b| b.is_ascii_whitespace() || b == 0) {
        return Err("crypt: bad key description");
    }
    if ktype == "logon" && desc.find(':').map_or(true, |i| i == 0) {
        return Err("crypt: bad key description");
    }
    Ok(KeyringKey { size, ktype: String::from(ktype), desc: String::from(desc) })
}

/// What a target does.
pub enum Kind {
    /// `linear`.
    Linear {
        /// The device.
        dev: DevRef,
        /// Its first sector there.
        offset: u64,
    },
    /// `zero`.
    Zero,
    /// `error`.
    Error,
    /// `crypt`.
    Crypt(CryptParams),
}

/// One parsed table line.
pub struct TargetSpec {
    /// First sector of the mapped device it covers.
    pub start: u64,
    /// Sectors.
    pub len: u64,
    /// What it does.
    pub kind: Kind,
}

const SWITCHES: [&str; 6] = ["allow_discards", "same_cpu_crypt", "high_priority", "submit_from_crypt_cpus", "no_read_workqueue", "no_write_workqueue"];

/// Parses one target: its type and parameter string.
pub fn parse_target(start: u64, len: u64, ty: &str, params: &str) -> Result<TargetSpec, &'static str> {
    if len == 0 {
        return Err("zero-length target");
    }
    let words: Vec<&str> = params.split_ascii_whitespace().collect();
    let kind = match ty {
        "zero" => Kind::Zero,
        "error" => Kind::Error,
        "linear" => {
            if words.len() != 2 {
                return Err("linear: <dev> <offset>");
            }
            Kind::Linear { dev: parse_dev(words[0])?, offset: words[1].parse().map_err(|_| "linear: bad offset")? }
        }
        "crypt" => Kind::Crypt(parse_crypt(&words)?),
        _ => return Err("unknown target type"),
    };
    Ok(TargetSpec { start, len, kind })
}

fn parse_crypt(w: &[&str]) -> Result<CryptParams, &'static str> {
    if w.len() < 5 {
        return Err("crypt: <cipher> <key> <iv_offset> <dev> <offset> [opts]");
    }
    let spec = crypt::parse_cipher(w[0])?;
    let mut keyring = None;
    let key = if w[1] == "-" {
        Vec::new()
    } else if w[1].starts_with(':') {
        // w31-s: a key of the kernel keyring, fetched at the table load
        keyring = Some(parse_keyring_key(w[1])?);
        Vec::new()
    } else {
        crypt::unhex(w[1]).ok_or("crypt: bad key")?
    };
    let key = Secret::new(key);
    let iv_offset = w[2].parse().map_err(|_| "crypt: bad iv_offset")?;
    let dev = parse_dev(w[3])?;
    let offset = w[4].parse().map_err(|_| "crypt: bad offset")?;
    let mut sector_size = 512u32;
    let mut iv_large = false;
    let mut flags = Vec::new();
    if w.len() > 5 {
        let n: usize = w[5].parse().map_err(|_| "crypt: bad option count")?;
        if w.len() != 6 + n {
            return Err("crypt: option count does not match");
        }
        for o in &w[6..] {
            if let Some(v) = o.strip_prefix("sector_size:") {
                sector_size = v.parse().map_err(|_| "crypt: bad sector_size")?;
            } else if *o == "iv_large_sectors" {
                iv_large = true;
            } else if let Some(s) = SWITCHES.iter().find(|s| *s == o) {
                if !flags.contains(s) {
                    flags.push(*s);
                }
            } else {
                return Err("crypt: unsupported option");
            }
        }
    }
    if !(512..=crypt::MAX_SECTOR as u32).contains(&sector_size) || !sector_size.is_power_of_two() {
        return Err("crypt: bad sector_size");
    }
    Ok(CryptParams { cipher: String::from(w[0]), spec, key, keyring, iv_offset, dev, offset, sector_size, iv_large, flags })
}

/// Checks a whole table: the targets follow each other from sector 0 without gaps or
/// overlaps; crypt targets start and end on their crypt sectors. Returns the size in sectors.
pub fn check_layout(targets: &[TargetSpec]) -> Result<u64, &'static str> {
    let mut next = 0u64;
    for t in targets {
        if t.start != next {
            return Err("targets must be contiguous from sector 0");
        }
        if let Kind::Crypt(c) = &t.kind {
            let per = (c.sector_size / 512) as u64;
            if t.start % per != 0 || t.len % per != 0 || c.offset % per != 0 {
                return Err("crypt: target not aligned to its sector size");
            }
        }
        next = t.start.checked_add(t.len).ok_or("table too large")?;
        // (review 1: every byte offset of the device fits in 64 bits, so the I/O paths'
        // sector * 512 cannot overflow)
        if next > u64::MAX / 512 {
            return Err("table too large");
        }
    }
    if targets.is_empty() {
        return Err("empty table");
    }
    Ok(next)
}

/// The status line of a crypt target (`STATUSTYPE_TABLE`), as Linux shows it; `dev` is the
/// device's `major:minor`. Review 1: the line holds the key in hex, so it is built in one
/// allocation that never grows (no copy left behind in freed memory) and the hex copy is
/// wiped; the caller wipes the line.
pub fn crypt_status(c: &CryptParams, dev: &str) -> String {
    use core::fmt::Write;
    let mut opts: Vec<String> = SWITCHES.iter().filter(|o| c.flags.contains(o)).map(|o| String::from(*o)).collect();
    if c.sector_size != 512 {
        opts.push(alloc::format!("sector_size:{}", c.sector_size));
    }
    if c.iv_large {
        opts.push(String::from("iv_large_sectors"));
    }
    // (w31-s: a keyring key is shown by its name, as Linux does: never the key)
    let mut key = match &c.keyring {
        Some(k) => k.text(),
        None if c.key.bytes().is_empty() => String::from("-"),
        None => crypt::hex(c.key.bytes()),
    };
    // (two u64 numbers of 20 digits, the option count, the spaces)
    let room = c.cipher.len() + key.len() + dev.len() + 2 * 20 + 24 + opts.iter().map(|o| o.len() + 1).sum::<usize>();
    let mut s = String::with_capacity(room);
    let _ = write!(s, "{} {} {} {} {}", c.cipher, key, c.iv_offset, dev, c.offset);
    if !opts.is_empty() {
        let _ = write!(s, " {}", opts.len());
        for o in opts {
            s.push(' ');
            s.push_str(&o);
        }
    }
    crypt::wipe(unsafe { key.as_bytes_mut() });
    s
}
