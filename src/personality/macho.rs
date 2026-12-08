//! # Mach-O files: the parser (wave 15, Group M; wave15 GM)
//!
//! The kernel loads a macOS program and its dynamic linker (`/usr/lib/dyld`) itself, as it
//! loads an ELF program and `ld.so` (`docs/personality-design.md` section 6.1). This file is
//! the part that reads the untrusted file: pure (no kernel state), so the host unit tests
//! compile it as it is and feed it malformed headers. The loader that maps what it returns
//! is `task::macho_exec`.
//!
//! What is accepted (XNU's `bsd/kern/mach_loader.c` rules, reduced to what Hydra needs):
//! - a 64-bit little-endian Mach-O (`MH_MAGIC_64`) for x86_64, of the expected file type
//!   (`MH_EXECUTE` for a program, `MH_DYLINKER` for dyld), or a universal ("fat") file whose
//!   x86_64 slice is one ([`fat_slice`]);
//! - load commands inside `sizeofcmds`, each at least 8 bytes, 8-byte multiples, at most
//!   [`MAX_CMDS`];
//! - `LC_SEGMENT_64`: file range inside the slice, page-aligned file offset and address, no
//!   wrap, at most [`MAX_SPAN`] in all, no two segments overlapping; `initprot` is cut to
//!   `maxprot`;
//! - `__PAGEZERO` (address 0, no file data, no access): for a program it must cover at least
//!   [`PAGEZERO_FLOOR`] (4 GiB) and nothing else may lie below it, as XNU's "hard page zero"
//!   for 64-bit programs;
//! - exactly one entry: `LC_MAIN` (needs a dynamic linker) or `LC_UNIXTHREAD`
//!   (`x86_THREAD_STATE64`); the entry must lie in an executable segment;
//! - at most one `LC_LOAD_DYLINKER`, its name NUL-terminated inside the command.
//!
//! Anything else is an error ([`MachError`]); the exec path turns every one into `ENOEXEC`.

use alloc::string::String;
use alloc::vec::Vec;

/// `MH_MAGIC_64`.
pub const MH_MAGIC_64: u32 = 0xFEED_FACF;
/// `FAT_MAGIC` (big-endian on disk).
pub const FAT_MAGIC: u32 = 0xCAFE_BABE;
/// `FAT_MAGIC_64` (big-endian on disk).
pub const FAT_MAGIC_64: u32 = 0xCAFE_BABF;
/// `CPU_TYPE_X86_64`.
pub const CPU_TYPE_X86_64: u32 = 0x0100_0007;
/// `MH_EXECUTE`: a program.
pub const MH_EXECUTE: u32 = 2;
/// `MH_DYLINKER`: the dynamic linker.
pub const MH_DYLINKER: u32 = 7;
/// `MH_PIE`: the program may be placed anywhere.
pub const MH_PIE: u32 = 0x20_0000;
/// `LC_SEGMENT_64`.
pub const LC_SEGMENT_64: u32 = 0x19;
/// `LC_UNIXTHREAD`.
pub const LC_UNIXTHREAD: u32 = 0x5;
/// `LC_MAIN` (`0x28 | LC_REQ_DYLD`).
pub const LC_MAIN: u32 = 0x8000_0028;
/// `LC_LOAD_DYLINKER`.
pub const LC_LOAD_DYLINKER: u32 = 0xE;
/// `x86_THREAD_STATE64`.
pub const X86_THREAD_STATE64: u32 = 4;
/// `x86_THREAD_STATE64_COUNT` (32-bit words).
pub const X86_THREAD_STATE64_COUNT: u32 = 42;
/// `VM_PROT_EXECUTE`.
pub const VM_PROT_EXECUTE: u32 = 4;

/// The lowest address a macOS program may use: its `__PAGEZERO` covers everything below.
pub const PAGEZERO_FLOOR: u64 = 0x1_0000_0000;
/// At most this many load commands.
pub const MAX_CMDS: u32 = 4096;
/// At most this many segments.
pub const MAX_SEGMENTS: usize = 64;
/// The most address space one image may span (64 GiB: dyld and the biggest programs are far
/// below; a header asking for more is broken or hostile).
pub const MAX_SPAN: u64 = 64 << 30;
/// The end of the user half (a segment must end below it).
pub const USER_END: u64 = 0x0000_8000_0000_0000;
/// At most this many slices in a universal file.
pub const MAX_FAT_ARCHS: u32 = 32;
/// The longest dynamic linker path.
pub const MAX_DYLINKER_PATH: usize = 1024;
const PAGE: u64 = 4096;

/// Why a Mach-O file was refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MachError {
    /// Shorter than its headers say.
    Short,
    /// Not a 64-bit Mach-O (or universal) file.
    BadMagic,
    /// No x86_64 code (macOS's `EBADARCH`).
    BadArch,
    /// Not the expected file type (a library where a program was expected...).
    BadType,
    /// Load commands malformed (sizes, counts, alignment).
    BadCommands,
    /// A segment outside the file, misaligned, wrapping or outside user space.
    BadSegment,
    /// Two segments overlap.
    Overlap,
    /// A program without a 4 GiB `__PAGEZERO`, or a segment below it.
    PageZero,
    /// The image spans more than [`MAX_SPAN`], or has too many segments.
    TooBig,
    /// No entry, two entries, or an entry outside the executable segments.
    BadEntry,
    /// A malformed thread state.
    BadThread,
    /// A malformed or repeated `LC_LOAD_DYLINKER`.
    BadDylinker,
    /// `LC_MAIN` without a dynamic linker.
    NeedsDylinker,
}

/// One `LC_SEGMENT_64` to map.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Segment {
    /// The segment's name (`__TEXT`, `__DATA`...), NUL-padded.
    pub name: [u8; 16],
    /// Its address before the slide.
    pub vmaddr: u64,
    /// Its size in memory.
    pub vmsize: u64,
    /// Its offset in the slice.
    pub fileoff: u64,
    /// Its size in the file (the rest of `vmsize` reads as zero).
    pub filesize: u64,
    /// The most access it may ever have (`VM_PROT_*`: 1 read, 2 write, 4 execute).
    pub maxprot: u32,
    /// The access it starts with (within `maxprot`).
    pub initprot: u32,
}

impl Segment {
    /// The name as text (up to the first NUL).
    pub fn name_str(&self) -> &str {
        let n = self.name.iter().position(|&b| b == 0).unwrap_or(16);
        core::str::from_utf8(&self.name[..n]).unwrap_or("?")
    }
}

/// How the image starts.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Entry {
    /// `LC_MAIN`: dyld calls `main` at this offset from the header (`__TEXT`'s start).
    Main {
        /// Offset of `main` from the Mach-O header.
        entryoff: u64,
        /// The stack size asked for (0: the default).
        stacksize: u64,
    },
    /// `LC_UNIXTHREAD`: the kernel starts the thread at this address (before the slide).
    Thread {
        /// The initial `rip`.
        rip: u64,
    },
}

/// A parsed Mach-O image (one slice).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MachImage {
    /// `MH_EXECUTE` or `MH_DYLINKER`.
    pub filetype: u32,
    /// The header's flags (`MH_PIE`...).
    pub flags: u32,
    /// The segments to map (no `__PAGEZERO`, no empty ones), sorted by address.
    pub segments: Vec<Segment>,
    /// `__PAGEZERO`'s size (0: none).
    pub pagezero: u64,
    /// The entry.
    pub entry: Entry,
    /// The dynamic linker's path (`LC_LOAD_DYLINKER`).
    pub dylinker: Option<String>,
    /// The address (before the slide) where the Mach-O header itself is mapped: the segment
    /// holding file offset 0.
    pub header_vmaddr: u64,
    /// The lowest segment address (page-aligned, before the slide).
    pub min_vmaddr: u64,
    /// The end of the highest segment (page-aligned, before the slide).
    pub max_vmaddr: u64,
}

impl MachImage {
    /// Whether the image may be placed anywhere: a program marked `MH_PIE`, or dyld.
    pub fn slidable(&self) -> bool {
        self.filetype == MH_DYLINKER || self.flags & MH_PIE != 0
    }

    /// The entry address before the slide (`LC_MAIN`: the header's address plus the offset).
    pub fn entry_vmaddr(&self) -> u64 {
        match self.entry {
            Entry::Main { entryoff, .. } => self.header_vmaddr.wrapping_add(entryoff),
            Entry::Thread { rip } => rip,
        }
    }
}

fn u32le(b: &[u8], o: usize) -> Option<u32> {
    Some(u32::from_le_bytes(b.get(o..o.checked_add(4)?)?.try_into().ok()?))
}
fn u64le(b: &[u8], o: usize) -> Option<u64> {
    Some(u64::from_le_bytes(b.get(o..o.checked_add(8)?)?.try_into().ok()?))
}
fn u32be(b: &[u8], o: usize) -> Option<u32> {
    Some(u32::from_be_bytes(b.get(o..o.checked_add(4)?)?.try_into().ok()?))
}
fn u64be(b: &[u8], o: usize) -> Option<u64> {
    Some(u64::from_be_bytes(b.get(o..o.checked_add(8)?)?.try_into().ok()?))
}

/// The x86_64 slice of a file of `file_len` bytes whose first bytes are `head`: `(offset,
/// size)`. A thin 64-bit Mach-O is its own slice `(0, file_len)`.
pub fn fat_slice(head: &[u8], file_len: u64) -> Result<(u64, u64), MachError> {
    let magic_be = u32be(head, 0).ok_or(MachError::Short)?;
    if magic_be != FAT_MAGIC && magic_be != FAT_MAGIC_64 {
        if u32le(head, 0) == Some(MH_MAGIC_64) {
            return Ok((0, file_len));
        }
        return Err(MachError::BadMagic);
    }
    let n = u32be(head, 4).ok_or(MachError::Short)?;
    if n == 0 || n > MAX_FAT_ARCHS {
        return Err(MachError::BadCommands);
    }
    let wide = magic_be == FAT_MAGIC_64;
    let esz = if wide { 32 } else { 20 };
    for i in 0..n as usize {
        let o = 8 + i * esz;
        let cpu = u32be(head, o).ok_or(MachError::Short)?;
        let (off, size) = if wide {
            (u64be(head, o + 8).ok_or(MachError::Short)?, u64be(head, o + 16).ok_or(MachError::Short)?)
        } else {
            (u32be(head, o + 8).ok_or(MachError::Short)? as u64, u32be(head, o + 12).ok_or(MachError::Short)? as u64)
        };
        if cpu != CPU_TYPE_X86_64 {
            continue;
        }
        // The slice must lie inside the file, start on a page and not overlap the fat header
        let end = off.checked_add(size).ok_or(MachError::BadSegment)?;
        if end > file_len || off % PAGE != 0 || off < (8 + n as u64 * esz as u64) || size < 32 {
            return Err(MachError::BadSegment);
        }
        return Ok((off, size));
    }
    Err(MachError::BadArch)
}

/// Parses the slice whose first bytes are `head` (at least the header and all load
/// commands), `slice_len` bytes long in the file, expecting file type `want`.
pub fn parse(head: &[u8], slice_len: u64, want: u32) -> Result<MachImage, MachError> {
    if u32le(head, 0).ok_or(MachError::Short)? != MH_MAGIC_64 {
        return Err(MachError::BadMagic);
    }
    let cpu = u32le(head, 4).ok_or(MachError::Short)?;
    if cpu != CPU_TYPE_X86_64 {
        return Err(MachError::BadArch);
    }
    let filetype = u32le(head, 12).ok_or(MachError::Short)?;
    if filetype != want {
        return Err(MachError::BadType);
    }
    let ncmds = u32le(head, 16).ok_or(MachError::Short)?;
    let sizeofcmds = u32le(head, 20).ok_or(MachError::Short)? as usize;
    let flags = u32le(head, 24).ok_or(MachError::Short)?;
    if ncmds > MAX_CMDS {
        return Err(MachError::BadCommands);
    }
    let cmds_end = 32usize.checked_add(sizeofcmds).ok_or(MachError::BadCommands)?;
    if cmds_end as u64 > slice_len {
        return Err(MachError::BadCommands);
    }
    if cmds_end > head.len() {
        return Err(MachError::Short);
    }

    let mut segments: Vec<Segment> = Vec::new();
    let mut pagezero = 0u64;
    let mut entry: Option<Entry> = None;
    let mut dylinker: Option<String> = None;
    let mut off = 32usize;
    for _ in 0..ncmds {
        let cmd = u32le(head, off).ok_or(MachError::BadCommands)?;
        let cmdsize = u32le(head, off + 4).ok_or(MachError::BadCommands)? as usize;
        if cmdsize < 8 || cmdsize % 8 != 0 || off.checked_add(cmdsize).map_or(true, |e| e > cmds_end) {
            return Err(MachError::BadCommands);
        }
        let c = &head[off..off + cmdsize];
        off += cmdsize; // (before the match: its arms may `continue`)
        match cmd {
            LC_SEGMENT_64 => {
                if cmdsize < 72 {
                    return Err(MachError::BadCommands);
                }
                let nsects = u32le(c, 64).unwrap_or(0) as usize;
                if nsects.checked_mul(80).and_then(|s| s.checked_add(72)).map_or(true, |need| need > cmdsize) {
                    return Err(MachError::BadCommands);
                }
                let mut name = [0u8; 16];
                name.copy_from_slice(&c[8..24]);
                let s = Segment {
                    name,
                    vmaddr: u64le(c, 24).unwrap(),
                    vmsize: u64le(c, 32).unwrap(),
                    fileoff: u64le(c, 40).unwrap(),
                    filesize: u64le(c, 48).unwrap(),
                    maxprot: u32le(c, 56).unwrap() & 7,
                    initprot: u32le(c, 60).unwrap() & 7,
                };
                // The file part inside the slice; no wrap; page-aligned offset and address
                let fend = s.fileoff.checked_add(s.filesize).ok_or(MachError::BadSegment)?;
                if fend > slice_len {
                    return Err(MachError::BadSegment);
                }
                let vend = s.vmaddr.checked_add(s.vmsize).ok_or(MachError::BadSegment)?;
                if vend > USER_END - PAGE {
                    return Err(MachError::BadSegment);
                }
                if s.vmsize == 0 {
                    continue; // nothing to map (XNU skips it too)
                }
                if s.fileoff % PAGE != 0 || s.vmaddr % PAGE != 0 || s.filesize > s.vmsize {
                    return Err(MachError::BadSegment);
                }
                if s.vmaddr == 0 && s.filesize == 0 && s.initprot == 0 && s.maxprot == 0 {
                    if pagezero != 0 {
                        return Err(MachError::PageZero);
                    }
                    pagezero = s.vmsize;
                    continue;
                }
                if segments.len() >= MAX_SEGMENTS {
                    return Err(MachError::TooBig);
                }
                segments.push(Segment { initprot: s.initprot & s.maxprot, ..s });
            }
            LC_MAIN => {
                if cmdsize < 24 || entry.is_some() {
                    return Err(MachError::BadEntry);
                }
                entry = Some(Entry::Main { entryoff: u64le(c, 8).unwrap(), stacksize: u64le(c, 16).unwrap() });
            }
            LC_UNIXTHREAD => {
                if entry.is_some() {
                    return Err(MachError::BadEntry);
                }
                // (flavor, count, state) entries; the x86_64 one gives rip (word 16 of 21)
                let mut p = 8usize;
                let mut rip = None;
                while p < cmdsize {
                    let flavor = u32le(c, p).ok_or(MachError::BadThread)?;
                    let count = u32le(c, p + 4).ok_or(MachError::BadThread)? as usize;
                    let bytes = count.checked_mul(4).ok_or(MachError::BadThread)?;
                    let end = p.checked_add(8 + bytes).ok_or(MachError::BadThread)?;
                    if end > cmdsize {
                        return Err(MachError::BadThread);
                    }
                    if flavor == X86_THREAD_STATE64 {
                        if count != X86_THREAD_STATE64_COUNT as usize || rip.is_some() {
                            return Err(MachError::BadThread);
                        }
                        rip = Some(u64le(c, p + 8 + 16 * 8).ok_or(MachError::BadThread)?);
                    }
                    if bytes == 0 && flavor == 0 {
                        break; // padding
                    }
                    p = end;
                }
                entry = Some(Entry::Thread { rip: rip.ok_or(MachError::BadThread)? });
            }
            LC_LOAD_DYLINKER => {
                if dylinker.is_some() || cmdsize < 12 {
                    return Err(MachError::BadDylinker);
                }
                let o = u32le(c, 8).unwrap() as usize;
                if o < 12 || o >= cmdsize {
                    return Err(MachError::BadDylinker);
                }
                let s = &c[o..];
                let n = s.iter().position(|&b| b == 0).ok_or(MachError::BadDylinker)?;
                if n == 0 || n > MAX_DYLINKER_PATH || s[0] != b'/' {
                    return Err(MachError::BadDylinker);
                }
                dylinker = Some(String::from(core::str::from_utf8(&s[..n]).map_err(|_| MachError::BadDylinker)?));
            }
            _ => {}
        }
    }
    if segments.is_empty() {
        return Err(MachError::BadSegment);
    }
    segments.sort_by_key(|s| s.vmaddr);
    // No overlap (page-rounded ends), nothing below __PAGEZERO
    for w in segments.windows(2) {
        let end = round_up(w[0].vmaddr + w[0].vmsize);
        if end > w[1].vmaddr {
            return Err(MachError::Overlap);
        }
    }
    let min_vmaddr = segments[0].vmaddr;
    let last = segments.last().unwrap();
    let max_vmaddr = round_up(last.vmaddr + last.vmsize);
    if max_vmaddr - min_vmaddr > MAX_SPAN {
        return Err(MachError::TooBig);
    }
    if filetype == MH_EXECUTE {
        // XNU's hard page zero for 64-bit programs: 4 GiB at least, nothing below it
        if pagezero < PAGEZERO_FLOOR || min_vmaddr < pagezero {
            return Err(MachError::PageZero);
        }
    } else if pagezero != 0 && min_vmaddr < pagezero {
        return Err(MachError::Overlap);
    }
    let header_vmaddr = segments.iter().find(|s| s.fileoff == 0 && s.filesize > 0).map(|s| s.vmaddr).ok_or(MachError::BadSegment)?;
    let entry = entry.ok_or(MachError::BadEntry)?;
    if matches!(entry, Entry::Main { .. }) && dylinker.is_none() {
        return Err(MachError::NeedsDylinker);
    }
    if filetype == MH_DYLINKER && (dylinker.is_some() || matches!(entry, Entry::Main { .. })) {
        return Err(MachError::BadEntry);
    }
    let img = MachImage { filetype, flags, segments, pagezero, entry, dylinker, header_vmaddr, min_vmaddr, max_vmaddr };
    // The entry inside an executable segment
    let e = img.entry_vmaddr();
    if !img.segments.iter().any(|s| s.initprot & VM_PROT_EXECUTE != 0 && e >= s.vmaddr && e < s.vmaddr + s.vmsize) {
        return Err(MachError::BadEntry);
    }
    Ok(img)
}

fn round_up(v: u64) -> u64 {
    v.saturating_add(PAGE - 1) & !(PAGE - 1)
}

/// The slide that places an image whose segments start at `min_vmaddr` at `base`.
pub fn slide_for(min_vmaddr: u64, base: u64) -> u64 {
    base.wrapping_sub(min_vmaddr)
}
