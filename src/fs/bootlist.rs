//! # Boot-file listing (pure logic, w24-b)
//!
//! The kernel imports the programs of the boot volume's `\bin` into the pool
//! ([`super::client::ZfsClient::read_boot_files`]). It used to find them only by listing the
//! directory through the firmware (`EFI_FILE_PROTOCOL.Read` on a directory), and the first
//! error ended the listing without a word: on the NUC (Intel Visual BIOS) nothing after the
//! first long-name (LFN) entry, entry 56 of 257, was imported.
//!
//! This module holds what does not need the firmware, so the host tests can drive it with a
//! fake directory:
//! - [`list`]: the listing loop. Each entry is tried with the normal buffer, then a bigger
//!   one (the size the firmware asked for on `EFI_BUFFER_TOO_SMALL`, else 4 KiB, then
//!   8 KiB); every failed read is recorded ([`Failure`]); an entry that fails every try is
//!   skipped, and the listing only stops after [`MAX_BAD_IN_A_ROW`] such entries in a row.
//! - [`parse_info`]: an `EFI_FILE_INFO` record, read leniently (the name's NUL may lie past
//!   the size the firmware reported, which the `uefi` crate refuses).
//! - [`parse_files_txt`]: `\bin\FILES.TXT`, the list the build writes
//!   (`tools/bootfiles/files_txt.py`): per line the CRC-32 (hex), the size and the long name.
//! - [`merge`]: the listing and FILES.TXT together (FAT names compare without case).
//! - [`short_aliases`]: the 8.3 names Windows and mtools give a long name (`FC_STA~1.ELF`),
//!   a last try when opening the long name fails.
//! - [`crc32`]: table-driven CRC-32 (IEEE), the hash in FILES.TXT.

use alloc::string::String;
use alloc::vec::Vec;

/// Offset of the name in an `EFI_FILE_INFO` record (after Size, FileSize, PhysicalSize,
/// three `EFI_TIME`s and Attribute).
pub const NAME_OFFSET: usize = 80;
/// `EFI_BUFFER_TOO_SMALL`.
pub const EFI_BUFFER_TOO_SMALL: usize = 0x8000_0000_0000_0005;
/// `EFI_DEVICE_ERROR` (also what the test switch `bootfiles-failat=K` answers).
pub const EFI_DEVICE_ERROR: usize = 0x8000_0000_0000_0007;
/// Not a firmware status: the read succeeded but the record could not be read.
pub const BAD_RECORD: usize = usize::MAX;
/// `EFI_FILE_DIRECTORY`.
pub const ATTR_DIRECTORY: u64 = 0x10;
/// The normal buffer's size (`bootfs::InfoBuf`).
pub const FIRST_BUF: usize = 1024;
/// The largest buffer tried for one entry.
pub const MAX_BUF: usize = 64 * 1024;
/// Entries in a row that fail every try before the listing gives up.
pub const MAX_BAD_IN_A_ROW: usize = 16;
/// Listing failures [`ReadReport::lines`] prints one by one (the rest in one line).
pub const MAX_FAILURE_LINES: usize = 9;
/// Tries per entry at most (review 1: the size the firmware asks for counts as a try too).
pub const MAX_TRIES: u8 = 4;
/// The most directory records read (a firmware that never says "end" stops here).
pub const MAX_RECORDS: usize = 8192;

/// A file (or directory) of the listing.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Entry {
    /// The name the firmware gave (the long name when there is one).
    pub name: String,
    /// FileSize.
    pub size: u64,
    /// Whether it is a directory.
    pub dir: bool,
}

/// One failed read of the listing.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Failure {
    /// The entry's position: the records read before it.
    pub index: usize,
    /// The try (0: the normal buffer).
    pub attempt: u8,
    /// The buffer's size for that try.
    pub buf: usize,
    /// The firmware's status ([`BAD_RECORD`]: success, but an unreadable record).
    pub status: usize,
    /// The size the firmware reported (on `EFI_BUFFER_TOO_SMALL`: the size it wants).
    pub reported: usize,
}

/// What [`list`] found.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Listing {
    /// The files, in directory order (no directories, no `.`/`..`).
    pub files: Vec<Entry>,
    /// Records read (files, directories, unreadable records).
    pub records: usize,
    /// Every failed read.
    pub failures: Vec<Failure>,
    /// Entries skipped because every try failed (or the record was unreadable).
    pub skipped: usize,
    /// Whether the firmware said "end" (false: the listing gave up).
    pub complete: bool,
}

/// One read of the directory, as the firmware answered it.
pub struct ReadOut {
    /// The status (0: success).
    pub status: usize,
    /// The size the firmware reported (0 with success: the end of the directory).
    pub reported: usize,
    /// The whole buffer after the read (zeroed before it).
    pub data: Vec<u8>,
}

/// A directory to list: the firmware's, or a fake one in the host tests.
pub trait DirReader {
    /// One `Read` of the next entry into a zeroed buffer of `size` bytes; `fallback`: the
    /// spare buffer (page memory at an identity address) instead of the normal one.
    fn read(&mut self, size: usize, fallback: bool) -> ReadOut;
}

/// Reads an `EFI_FILE_INFO` record from `buf` (`None`: not one). The name is taken up to
/// its NUL anywhere in the buffer, not only within `reported` bytes.
pub fn parse_info(buf: &[u8], reported: usize) -> Option<Entry> {
    if reported == 0 || buf.len() < NAME_OFFSET + 2 {
        return None;
    }
    let le64 = |at: usize| u64::from_le_bytes(buf[at..at + 8].try_into().unwrap());
    let size = le64(8);
    let attr = le64(72);
    let mut units = Vec::new();
    let mut nul = false;
    for c in buf[NAME_OFFSET..].chunks_exact(2) {
        let u = u16::from_le_bytes([c[0], c[1]]);
        if u == 0 {
            nul = true;
            break;
        }
        units.push(u);
    }
    if !nul || units.is_empty() {
        return None;
    }
    let name: String = char::decode_utf16(units.iter().copied()).map(|c| c.unwrap_or('?')).collect();
    Some(Entry { name, size, dir: attr & ATTR_DIRECTORY != 0 })
}

/// The buffer sizes to try for one entry after a failed try with `prev` bytes that asked
/// for `wanted` (0: nothing asked): the size asked (rounded up to 8, at most [`MAX_BUF`]),
/// else 4 KiB, then 8 KiB.
fn next_size(attempt: u8, prev: usize, status: usize, wanted: usize) -> Option<usize> {
    if attempt >= MAX_TRIES - 1 {
        return None;
    }
    if status == EFI_BUFFER_TOO_SMALL && wanted > prev && wanted <= MAX_BUF {
        return Some((wanted + 7) & !7);
    }
    match attempt {
        0 => Some(4096),
        1 => Some(8192.max(prev)),
        _ => None,
    }
}

/// Lists the directory `r`: every entry it gives, with up to [`MAX_TRIES`] tries each.
pub fn list(r: &mut dyn DirReader) -> Listing {
    let mut out = Listing::default();
    let mut bad_in_a_row = 0;
    // The entry's position: records read and entries skipped before it
    let pos = |o: &Listing| o.records + o.skipped - o.failures.iter().filter(|f| f.status == BAD_RECORD).count();
    'entries: while out.records < MAX_RECORDS {
        let (mut size, mut fallback, mut attempt) = (FIRST_BUF, false, 0u8);
        loop {
            let got = r.read(size, fallback);
            if got.status == 0 {
                if got.reported == 0 {
                    out.complete = true;
                    break 'entries;
                }
                out.records += 1;
                match parse_info(&got.data, got.reported) {
                    Some(e) => {
                        bad_in_a_row = 0;
                        if !e.dir && e.name != "." && e.name != ".." && !is_list_file(&e.name) {
                            out.files.push(e);
                        }
                    }
                    None => {
                        // The firmware moved on: the next read is the next entry
                        let index = pos(&out) - 1;
                        out.failures.push(Failure { index, attempt, buf: size, status: BAD_RECORD, reported: got.reported });
                        out.skipped += 1;
                        bad_in_a_row += 1;
                    }
                }
                break;
            }
            let index = pos(&out);
            out.failures.push(Failure { index, attempt, buf: size, status: got.status, reported: got.reported });
            match next_size(attempt, size, got.status, got.reported) {
                Some(s) => {
                    size = s;
                    fallback = true;
                    attempt += 1;
                }
                None => {
                    // Every try failed: on to the next entry (the firmware may have moved on)
                    out.skipped += 1;
                    bad_in_a_row += 1;
                    break;
                }
            }
        }
        if bad_in_a_row >= MAX_BAD_IN_A_ROW {
            break;
        }
    }
    out
}

/// One line of `\bin\FILES.TXT`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ManEntry {
    /// The long name.
    pub name: String,
    /// The size in bytes.
    pub size: u64,
    /// The CRC-32 of the contents.
    pub crc: u32,
}

/// Reads `\bin\FILES.TXT`: lines `CRC32HEX SIZE NAME` (`#` comments, CR LF or LF). Returns
/// the entries and the number of lines that could not be read.
pub fn parse_files_txt(text: &[u8]) -> (Vec<ManEntry>, usize) {
    let text = text.strip_prefix(&[0xEF, 0xBB, 0xBF]).unwrap_or(text);
    let (mut out, mut bad) = (Vec::new(), 0);
    for line in text.split(|&b| b == b'\n') {
        let line = line.strip_suffix(b"\r").unwrap_or(line);
        let Ok(line) = core::str::from_utf8(line) else {
            bad += 1;
            continue;
        };
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let mut w = line.splitn(3, ' ');
        let (Some(c), Some(s), Some(n)) = (w.next(), w.next(), w.next()) else {
            bad += 1;
            continue;
        };
        let n = n.trim();
        match (u32::from_str_radix(c, 16), s.parse::<u64>()) {
            (Ok(crc), Ok(size)) if !n.is_empty() && !n.contains(['\\', '/']) => out.push(ManEntry { name: String::from(n), size, crc }),
            _ => bad += 1,
        }
    }
    (out, bad)
}

/// A file to read from `\bin`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Candidate {
    /// The name (the listing's spelling, unless [`merge`] says otherwise).
    pub name: String,
    /// Whether the listing had it.
    pub listed: bool,
    /// Its FILES.TXT line, if it has one.
    pub expect: Option<(u64, u32)>,
}

/// Whether `name` is the build's list or a leftover of its writer (`FILES.TXT.new`): not a
/// boot file, not counted as listed.
pub fn is_list_file(name: &str) -> bool {
    same_name(name, "FILES.TXT") || same_name(name, "FILES.TXT.new")
}

/// Whether two FAT names are the same file (FAT compares without case).
pub fn same_name(a: &str, b: &str) -> bool {
    a.eq_ignore_ascii_case(b)
}

/// The listing's files and FILES.TXT's together, the listing's first (in its order), then
/// those only FILES.TXT names; only names `want` takes.
///
/// A listed name keeps the listing's spelling (the pool path it always had) when `want` takes
/// it; a listed name `want` refuses (a firmware that lists upper case, `HELLO.ELF`) is left
/// to FILES.TXT's spelling (`hello.elf`). A listed name without a FILES.TXT line that is the
/// 8.3 alias of a FILES.TXT name with the same size (`FC_STA~1.ELF` for `fc_static.elf`, a
/// firmware that cannot give the long name) is dropped, because FILES.TXT's long name brings
/// the file in once; each drop is noted in `notes`. One whose size differs (`FC_STA~2.ELF` of a
/// new `fc_static_new.elf` FILES.TXT does not know) stays a candidate under its 8.3 name.
pub fn merge(listed: &[Entry], manifest: &[ManEntry], want: &dyn Fn(&str) -> bool) -> Vec<Candidate> {
    merge_noted(listed, manifest, want, &mut Vec::new())
}

/// [`merge`], with a line per dropped alias in `notes`.
pub fn merge_noted(listed: &[Entry], manifest: &[ManEntry], want: &dyn Fn(&str) -> bool, notes: &mut Vec<String>) -> Vec<Candidate> {
    let mut out: Vec<Candidate> = Vec::new();
    for e in listed {
        if !want(&e.name) || out.iter().any(|c| same_name(&c.name, &e.name)) {
            continue;
        }
        let m = manifest.iter().find(|m| same_name(&m.name, &e.name));
        if m.is_none() {
            if let Some(long) = manifest.iter().find(|m| m.size == e.size && short_aliases(&m.name, 4).iter().any(|a| same_name(a, &e.name))) {
                notes.push(alloc::format!("{} listed: taken as the 8.3 alias of {} ({} bytes), not imported twice", e.name, long.name, e.size));
                continue;
            }
        }
        out.push(Candidate { name: e.name.clone(), listed: true, expect: m.map(|m| (m.size, m.crc)) });
    }
    for m in manifest {
        if want(&m.name) && !out.iter().any(|c| same_name(&c.name, &m.name)) {
            let listed = listed.iter().any(|e| same_name(&e.name, &m.name));
            out.push(Candidate { name: m.name.clone(), listed, expect: Some((m.size, m.crc)) });
        }
    }
    out
}

/// Whether `name` is a valid 8.3 name as it is (upper case aside): then it has no alias.
fn is_83(name: &str) -> bool {
    let ok = |s: &str, max: usize| !s.is_empty() && s.len() <= max && s.bytes().all(|b| b.is_ascii_alphanumeric() || b"!#$%&'()-@^_`{}~".contains(&b));
    match name.rsplit_once('.') {
        Some((base, ext)) => ok(base, 8) && (ext.is_empty() || ok(ext, 3)),
        None => ok(name, 8),
    }
}

/// The 8.3 aliases a long name gets on FAT (Windows' and mtools' rule: the first six
/// valid characters of the base in upper case, `~N`, the first three of the extension), for
/// N = 1..=`n`. Empty for a name that is 8.3 already.
pub fn short_aliases(name: &str, n: u32) -> Vec<String> {
    if is_83(name) {
        return Vec::new();
    }
    let map = |s: &str| -> String {
        s.chars()
            .filter(|&c| c != ' ' && c != '.')
            .map(|c| {
                let c = c.to_ascii_uppercase();
                if c.is_ascii_alphanumeric() || "!#$%&'()-@^_`{}~".contains(c) { c } else { '_' }
            })
            .collect()
    };
    let trimmed = name.trim_start_matches('.');
    let (base, ext) = match trimmed.rsplit_once('.') {
        Some((b, e)) => (map(b), map(e)),
        None => (map(trimmed), String::new()),
    };
    let base: String = base.chars().take(6).collect();
    let ext: String = ext.chars().take(3).collect();
    if base.is_empty() {
        return Vec::new();
    }
    (1..=n)
        .map(|i| if ext.is_empty() { alloc::format!("{}~{}", base, i) } else { alloc::format!("{}~{}.{}", base, i, ext) })
        .collect()
}

/// CRC-32 (IEEE, reflected; zlib's `crc32`), table-driven.
pub fn crc32(data: &[u8]) -> u32 {
    static TABLE: spin::Once<[u32; 256]> = spin::Once::new();
    let t = TABLE.call_once(|| {
        let mut t = [0u32; 256];
        for (i, e) in t.iter_mut().enumerate() {
            let mut c = i as u32;
            for _ in 0..8 {
                c = if c & 1 != 0 { (c >> 1) ^ 0xEDB8_8320 } else { c >> 1 };
            }
            *e = c;
        }
        t
    });
    let mut crc = 0xFFFF_FFFFu32;
    for &b in data {
        crc = t[((crc ^ b as u32) & 0xFF) as usize] ^ (crc >> 8);
    }
    !crc
}

/// What [`super::client::ZfsClient::read_boot_files`] read, for the boot-log lines.
#[derive(Clone, Debug, Default)]
pub struct ReadReport {
    /// The listing of `\bin` (none: it could not be opened).
    pub listing: Option<Listing>,
    /// FILES.TXT's entries (none: no FILES.TXT).
    pub manifest: Option<usize>,
    /// FILES.TXT lines that could not be read.
    pub manifest_bad: usize,
    /// FILES.TXT names the listing did not have.
    pub not_listed: usize,
    /// Files of `\bin` to read (the listing's and FILES.TXT's).
    pub wanted: usize,
    /// Of those, read.
    pub read: usize,
    /// One line per file that could not be read or was not as FILES.TXT says.
    pub problems: Vec<String>,
    /// The test switch `bootfiles-failat=K`, if it was on.
    pub fail_at: Option<usize>,
}

impl ReadReport {
    /// The boot-log lines: one per listing failure and problem, then the summary
    /// (`[boot] boot files: N listed, M in FILES.TXT, ...`).
    pub fn lines(&self) -> Vec<String> {
        let mut v = Vec::new();
        if let Some(k) = self.fail_at {
            v.push(alloc::format!("[boot] boot files: TEST SWITCH bootfiles-failat={}: the listing of \\bin fails from entry {} on", k, k));
        }
        match &self.listing {
            None => v.push(String::from("[boot] boot files: \\bin could not be opened for listing")),
            Some(l) => {
                // (the first ones; a firmware that stops answering repeats itself)
                for f in l.failures.iter().take(MAX_FAILURE_LINES) {
                    let what = match f.status {
                        BAD_RECORD => String::from("an unreadable record"),
                        EFI_BUFFER_TOO_SMALL => alloc::format!("EFI_BUFFER_TOO_SMALL, {} bytes asked", f.reported),
                        s => alloc::format!("status {:#x}", s),
                    };
                    v.push(alloc::format!("[boot] boot files: listing entry {} try {} ({}-byte buffer): {}", f.index + 1, f.attempt + 1, f.buf, what));
                }
                if let Some(last) = l.failures.last().filter(|_| l.failures.len() > MAX_FAILURE_LINES) {
                    v.push(alloc::format!(
                        "[boot] boot files: ... {} more failed reads, the last at entry {} (status {:#x})",
                        l.failures.len() - MAX_FAILURE_LINES, last.index + 1, last.status
                    ));
                }
            }
        }
        for p in &self.problems {
            v.push(alloc::format!("[boot] boot files: {}", p));
        }
        let listed = self.listing.as_ref().map_or(0, |l| l.files.len());
        let how = match &self.listing {
            None => String::from("no listing"),
            Some(l) if l.complete && l.skipped == 0 => alloc::format!("listing complete, {} records", l.records),
            Some(l) if l.complete => alloc::format!("listing complete, {} records, {} skipped", l.records, l.skipped),
            Some(l) => alloc::format!("LISTING STOPPED after {} records, {} skipped", l.records, l.skipped),
        };
        let man = match self.manifest {
            None => String::from("no FILES.TXT"),
            Some(n) => alloc::format!("{} in FILES.TXT ({} not listed{})", n, self.not_listed, if self.manifest_bad > 0 { alloc::format!(", {} bad lines", self.manifest_bad) } else { String::new() }),
        };
        v.push(alloc::format!(
            "[boot] boot files: {} listed, {}, {} wanted, {} read, {} failed ({})",
            listed, man, self.wanted, self.read, self.wanted - self.read.min(self.wanted), how
        ));
        v
    }
}

// w28-u begin: the kernel's stamp and its own boot-file directory (docs/updater.md)
//
// A kernel packaged by `tools/updater/build-packages.sh` carries a stamp: the bytes after
// [`KSTAMP`]'s 16-byte head are rewritten in the .efi file to "ID VERSION" (ID: 8 upper-case
// hex digits, the first of SHA-256 over the unstamped file, the version and the digest of
// its boot files (`tools/updater/kstamp.py` bin_digest); VERSION: the package's; the kernel
// only parses it). Such a kernel imports its boot files from `\hydra\kbin\ID` when that directory
// has a FILES.TXT (the package writes it before the kernel), so a kernel and its `\bin`
// programs are one unit: a trial kernel, its fallback and `previous.efi` each bring their own.
// An unstamped kernel (the build's `bootx64.efi`, an install stick) uses `\bin` as before.

/// The stamp's length: a 16-byte head, then the payload.
pub const KSTAMP_LEN: usize = 80;
/// The head's length (`HYDRA-KSTAMP-01:`).
pub const KSTAMP_HEAD: usize = 16;

const fn kstamp_init() -> [u8; KSTAMP_LEN] {
    let mut a = [0u8; KSTAMP_LEN];
    let h = *b"HYDRA-KSTAMP-01:";
    let mut i = 0;
    while i < KSTAMP_HEAD {
        a[i] = h[i];
        i += 1;
    }
    a
}

/// The stamp as built (head, then zeros: "not stamped"). Read it with [`kstamp_payload`]
/// only (a volatile read: the compiler must not fold the zeros the build left).
#[used]
pub static KSTAMP: [u8; KSTAMP_LEN] = kstamp_init();

/// This kernel's stamp payload (the bytes after the head), as the file holds them.
pub fn kstamp_payload() -> [u8; KSTAMP_LEN - KSTAMP_HEAD] {
    // SAFETY: a plain read of an immutable static; volatile so the stamped bytes count
    let all = unsafe { core::ptr::read_volatile(core::ptr::addr_of!(KSTAMP)) };
    let mut p = [0u8; KSTAMP_LEN - KSTAMP_HEAD];
    p.copy_from_slice(&all[KSTAMP_HEAD..]);
    p
}

/// A stamp's payload read: `(ID, VERSION)`, or `None` (not stamped, or not a valid stamp).
/// ID: exactly 8 of `0-9A-F`; then one space; VERSION: 1 to 48 of `A-Za-z0-9.+~:-`; then
/// NULs up to the end.
pub fn parse_kstamp(payload: &[u8]) -> Option<(String, String)> {
    let end = payload.iter().position(|&b| b == 0).unwrap_or(payload.len());
    if payload[end..].iter().any(|&b| b != 0) {
        return None;
    }
    let s = core::str::from_utf8(&payload[..end]).ok()?;
    let (id, ver) = s.split_once(' ')?;
    let id_ok = id.len() == 8 && id.bytes().all(|b| b.is_ascii_digit() || (b'A'..=b'F').contains(&b));
    let ver_ok = (1..=48).contains(&ver.len()) && ver.bytes().all(|b| b.is_ascii_alphanumeric() || b".+~:-".contains(&b));
    if id_ok && ver_ok {
        Some((String::from(id), String::from(ver)))
    } else {
        None
    }
}

/// The boot-file directory of a kernel with stamp ID `id`.
pub fn kbin_dir(id: &str) -> String {
    alloc::format!(r"\hydra\kbin\{}", id)
}

/// Which boot-file directory to use: the stamped kernel's own when its FILES.TXT is there
/// (`has_files_txt(dir)`), else `\bin`. Also the boot-log line saying so.
pub fn choose_bin_dir(stamp: Option<&(String, String)>, has_files_txt: &mut dyn FnMut(&str) -> bool) -> (String, String) {
    match stamp {
        None => (String::from(r"\bin"), String::from(r"[boot] boot files: an unstamped kernel: \bin")),
        Some((id, ver)) => {
            let dir = kbin_dir(id);
            if has_files_txt(&dir) {
                let line = alloc::format!(r"[boot] boot files: this kernel's own {} (kernel {} version {})", dir, id, ver);
                (dir, line)
            } else {
                let line = alloc::format!(r"[boot] boot files: kernel {} version {}: no {}\FILES.TXT, so \bin (its boot files may not match it)", id, ver, dir);
                (String::from(r"\bin"), line)
            }
        }
    }
}

/// A fixed boot file's path (`\bin\NAME`) moved into directory `dir` (other paths, and
/// `dir` = `\bin`, unchanged).
pub fn in_bin_dir(path: &str, dir: &str) -> String {
    match path.strip_prefix(r"\bin\") {
        Some(rest) if dir != r"\bin" => alloc::format!(r"{}\{}", dir, rest),
        _ => String::from(path),
    }
}
// w28-u end
