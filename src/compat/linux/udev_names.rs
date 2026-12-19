//! # udev's encoding of names in its device records (wave 13, Group 13-C)
//!
//! The kernel writes the udev database records of the disks (`devices.rs`, `block_tree`).
//! udev's blkid builtin stores a GPT partition name (`ID_PART_ENTRY_NAME`) and a file system
//! label (`ID_FS_LABEL_ENC`) with `blkid_encode_string`: ASCII letters and digits,
//! `#+-.:=@_` and non-ASCII UTF-8 characters stay, every other byte becomes `\xNN`. UDisks
//! decodes them (`udisks_decode_udev_string`) for its `Name` and `IdLabel` properties,
//! which Solid and System Monitor show. Hydra wrote the name with `_` for every space, so a
//! Windows data partition showed as "Basic_data_partition".

use alloc::string::String;

/// `s` encoded as `blkid_encode_string` does.
pub fn encode(s: &str) -> String {
    let mut out = String::new();
    for c in s.chars() {
        if c.is_ascii_alphanumeric() || "#+-.:=@_".contains(c) || (!c.is_ascii() && !c.is_control()) {
            out.push(c);
        } else {
            let mut b = [0u8; 4];
            for x in c.encode_utf8(&mut b).bytes() {
                out.push_str(&alloc::format!("\\x{:02x}", x));
            }
        }
    }
    out
}

/// `s` decoded as UDisks does (`\xNN` sequences to bytes; an invalid result: `s` itself).
pub fn decode(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = alloc::vec::Vec::new();
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'\\' && i + 3 < b.len() && b[i + 1] == b'x' {
            if let Some(v) = core::str::from_utf8(&b[i + 2..i + 4]).ok().and_then(|h| u8::from_str_radix(h, 16).ok()) {
                out.push(v);
                i += 4;
                continue;
            }
        }
        out.push(b[i]);
        i += 1;
    }
    String::from_utf8(out).unwrap_or_else(|_| String::from(s))
}

/// Whether GPT partition name `name` is only the default a partitioning tool gives the
/// partition's type (Windows', gdisk's, parted's), not a name someone chose.
pub fn generic_part_name(name: &str) -> bool {
    const GENERIC: [&str; 9] = [
        "basic data partition",
        "microsoft basic data",
        "microsoft reserved partition",
        "efi system partition",
        "efi system",
        "linux filesystem",
        "linux filesystem data",
        "linux swap",
        "primary",
    ];
    let n = name.trim().to_ascii_lowercase();
    GENERIC.iter().any(|g| *g == n)
}

// w19-b begin: udisks2-inhibit's rule
/// Whether udev rules text `rules` has a rule that sets `ENV{UDISKS_IGNORE}="1"` on every
/// block device: matched on `SUBSYSTEM=="block"` alone (any other match key and the rule is
/// not taken), as udisks2-inhibit writes it (`/run/udev/rules.d/90-udisks-inhibit.rules`:
/// `SUBSYSTEM=="block", ENV{UDISKS_IGNORE}="1"`) while GParted runs, so udisks mounts
/// nothing meanwhile. Hydra has no udev rules engine: the kernel adds the property to the
/// block devices' announcements while such a rule exists (`devices.rs`).
pub fn sets_udisks_ignore(rules: &str) -> bool {
    rules.lines().any(|line| {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            return false;
        }
        let (mut block, mut ignore, mut other_match) = (false, false, false);
        for tok in line.split(',') {
            let tok = tok.trim();
            if tok.is_empty() {
                continue;
            }
            // KEY OP "VALUE": the operator is the first of == != += -= := =
            let Some(op_at) = tok.find(['=', '!', '+', '-', ':']) else {
                other_match = true;
                continue;
            };
            let (key, rest) = tok.split_at(op_at);
            let (op, value) = if let Some(v) = rest.strip_prefix("==") {
                ("==", v)
            } else if let Some(v) = rest.strip_prefix("!=") {
                ("!=", v)
            } else if let Some(v) = rest.strip_prefix("+=").or_else(|| rest.strip_prefix("-=")).or_else(|| rest.strip_prefix(":=")) {
                ("+=", v)
            } else if let Some(v) = rest.strip_prefix('=') {
                ("=", v)
            } else {
                other_match = true;
                continue;
            };
            let (key, value) = (key.trim(), value.trim().trim_matches('"'));
            match op {
                "==" if key == "SUBSYSTEM" && value == "block" => block = true,
                "==" | "!=" => other_match = true,
                "=" if key == "ENV{UDISKS_IGNORE}" && value == "1" => ignore = true,
                _ => {}
            }
        }
        block && ignore && !other_match
    })
}
// w19-b end
