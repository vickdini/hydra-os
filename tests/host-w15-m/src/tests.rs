//! The Mach-O parser (`src/personality/macho.rs`): well-formed images, each refusal, fat
//! files, and a fuzz pass over mutated and random inputs.
use crate::personality::macho::*;
use alloc::vec::Vec;

const G4: u64 = 0x1_0000_0000;

/// A load command list builder for one 64-bit x86_64 image.
#[derive(Clone)]
struct B {
    filetype: u32,
    flags: u32,
    cmds: Vec<Vec<u8>>,
}

fn seg(name: &str, vmaddr: u64, vmsize: u64, fileoff: u64, filesize: u64, maxprot: u32, initprot: u32) -> Vec<u8> {
    let mut c = Vec::new();
    c.extend_from_slice(&LC_SEGMENT_64.to_le_bytes());
    c.extend_from_slice(&72u32.to_le_bytes());
    let mut n = [0u8; 16];
    n[..name.len()].copy_from_slice(name.as_bytes());
    c.extend_from_slice(&n);
    for v in [vmaddr, vmsize, fileoff, filesize] {
        c.extend_from_slice(&v.to_le_bytes());
    }
    for v in [maxprot, initprot, 0, 0] {
        c.extend_from_slice(&v.to_le_bytes());
    }
    c
}

fn unixthread(rip: u64) -> Vec<u8> {
    let mut c = Vec::new();
    c.extend_from_slice(&LC_UNIXTHREAD.to_le_bytes());
    c.extend_from_slice(&(16u32 + 168).to_le_bytes());
    c.extend_from_slice(&X86_THREAD_STATE64.to_le_bytes());
    c.extend_from_slice(&X86_THREAD_STATE64_COUNT.to_le_bytes());
    for i in 0..21u64 {
        c.extend_from_slice(&(if i == 16 { rip } else { 0 }).to_le_bytes());
    }
    c
}

fn main_cmd(entryoff: u64, stacksize: u64) -> Vec<u8> {
    let mut c = Vec::new();
    c.extend_from_slice(&LC_MAIN.to_le_bytes());
    c.extend_from_slice(&24u32.to_le_bytes());
    c.extend_from_slice(&entryoff.to_le_bytes());
    c.extend_from_slice(&stacksize.to_le_bytes());
    c
}

fn dylinker(path: &str) -> Vec<u8> {
    let mut c = Vec::new();
    c.extend_from_slice(&LC_LOAD_DYLINKER.to_le_bytes());
    let size = (12 + path.len() + 1 + 7) & !7;
    c.extend_from_slice(&(size as u32).to_le_bytes());
    c.extend_from_slice(&12u32.to_le_bytes());
    c.extend_from_slice(path.as_bytes());
    c.resize(size, 0);
    c
}

impl B {
    /// rawmac's shape: page zero, text, data, LC_UNIXTHREAD.
    fn static_exe() -> B {
        B {
            filetype: MH_EXECUTE,
            flags: 0,
            cmds: vec![
                seg("__PAGEZERO", 0, G4, 0, 0, 0, 0),
                seg("__TEXT", G4, 0x1000, 0, 0x1000, 5, 5),
                seg("__DATA", G4 + 0x1000, 0x2000, 0x1000, 0x1000, 3, 3),
                unixthread(G4 + 0x500),
            ],
        }
    }
    /// A clang-linked PIE program: LC_MAIN plus dyld.
    fn dyld_exe() -> B {
        B {
            filetype: MH_EXECUTE,
            flags: MH_PIE,
            cmds: vec![
                seg("__PAGEZERO", 0, G4, 0, 0, 0, 0),
                seg("__TEXT", G4, 0x1000, 0, 0x1000, 5, 5),
                seg("__LINKEDIT", G4 + 0x1000, 0x1000, 0x1000, 0x800, 1, 1),
                dylinker("/usr/lib/dyld"),
                main_cmd(0x600, 0),
            ],
        }
    }
    /// dyld itself: no page zero, starts at 0, LC_UNIXTHREAD.
    fn dyld() -> B {
        B {
            filetype: MH_DYLINKER,
            flags: 0,
            cmds: vec![seg("__TEXT", 0, 0x3000, 0, 0x3000, 5, 5), seg("__DATA", 0x3000, 0x1000, 0x3000, 0x1000, 3, 3), unixthread(0x1234)],
        }
    }
    fn bytes(&self) -> Vec<u8> {
        let size: usize = self.cmds.iter().map(|c| c.len()).sum();
        let mut b = Vec::new();
        for v in [MH_MAGIC_64, CPU_TYPE_X86_64, 3, self.filetype, self.cmds.len() as u32, size as u32, self.flags, 0] {
            b.extend_from_slice(&v.to_le_bytes());
        }
        for c in &self.cmds {
            b.extend_from_slice(c);
        }
        b
    }
    fn parse(&self, slice: u64) -> Result<MachImage, MachError> {
        parse(&self.bytes(), slice, self.filetype)
    }
}

#[test]
fn static_program_parses() {
    let i = B::static_exe().parse(0x2000).unwrap();
    assert_eq!(i.pagezero, G4);
    assert_eq!(i.segments.len(), 2, "__PAGEZERO is not a segment to map");
    assert_eq!(i.segments[0].name_str(), "__TEXT");
    assert_eq!((i.min_vmaddr, i.max_vmaddr, i.header_vmaddr), (G4, G4 + 0x3000, G4));
    assert_eq!(i.entry, Entry::Thread { rip: G4 + 0x500 });
    assert_eq!(i.entry_vmaddr(), G4 + 0x500);
    assert!(!i.slidable());
    assert_eq!(i.dylinker, None);
}

#[test]
fn dyld_program_and_dyld_parse() {
    let i = B::dyld_exe().parse(0x1800).unwrap();
    assert_eq!(i.dylinker.as_deref(), Some("/usr/lib/dyld"));
    assert_eq!(i.entry, Entry::Main { entryoff: 0x600, stacksize: 0 });
    assert_eq!(i.entry_vmaddr(), G4 + 0x600);
    assert!(i.slidable());
    let d = B::dyld().parse(0x4000).unwrap();
    assert_eq!((d.filetype, d.pagezero, d.min_vmaddr, d.max_vmaddr), (MH_DYLINKER, 0, 0, 0x4000));
    assert!(d.slidable());
    // A PIE program slid to the macOS PIE base
    assert_eq!(i.min_vmaddr.wrapping_add(slide_for(i.min_vmaddr, 0x1000_0000_0000)), 0x1000_0000_0000);
}

#[test]
fn wrong_type_magic_arch_or_short() {
    let b = B::static_exe().bytes();
    assert_eq!(parse(&b, 0x2000, MH_DYLINKER), Err(MachError::BadType));
    let mut m = b.clone();
    m[0] ^= 1;
    assert_eq!(parse(&m, 0x2000, MH_EXECUTE), Err(MachError::BadMagic));
    let mut m = b.clone();
    m[4..8].copy_from_slice(&0x0100_000Cu32.to_le_bytes()); // arm64
    assert_eq!(parse(&m, 0x2000, MH_EXECUTE), Err(MachError::BadArch));
    for n in [0, 3, 20, 31, 40, b.len() - 1] {
        assert!(parse(&b[..n], 0x2000, MH_EXECUTE).is_err(), "cut at {n}");
    }
    assert_eq!(parse(&b[..40], 0x2000, MH_EXECUTE), Err(MachError::Short));
}

#[test]
fn page_zero_rules() {
    // Below the 4 GiB floor
    let mut b = B::static_exe();
    b.cmds[0] = seg("__PAGEZERO", 0, 0x1000, 0, 0, 0, 0);
    b.cmds[1] = seg("__TEXT", 0x1000, 0x1000, 0, 0x1000, 5, 5);
    b.cmds[2] = seg("__DATA", 0x2000, 0x2000, 0x1000, 0x1000, 3, 3);
    b.cmds[3] = unixthread(0x1500);
    assert_eq!(b.parse(0x2000), Err(MachError::PageZero));
    // None at all
    let mut b = B::static_exe();
    b.cmds.remove(0);
    assert_eq!(b.parse(0x2000), Err(MachError::PageZero));
    // A segment inside the page zero
    let mut b = B::static_exe();
    b.cmds[0] = seg("__PAGEZERO", 0, 2 * G4, 0, 0, 0, 0);
    assert_eq!(b.parse(0x2000), Err(MachError::PageZero));
    // Two of them
    let mut b = B::static_exe();
    b.cmds.insert(0, seg("__PAGEZERO", 0, G4, 0, 0, 0, 0));
    assert_eq!(b.parse(0x2000), Err(MachError::PageZero));
}

#[test]
fn overlapping_and_bad_segments() {
    let mut b = B::static_exe();
    b.cmds[2] = seg("__DATA", G4, 0x2000, 0x1000, 0x1000, 3, 3); // on top of __TEXT
    assert_eq!(b.parse(0x2000), Err(MachError::Overlap));
    // Unaligned address, unaligned file offset, file bigger than memory, file past the slice
    for s in [
        seg("__DATA", G4 + 0x1800, 0x1000, 0x1000, 0x1000, 3, 3),
        seg("__DATA", G4 + 0x1000, 0x2000, 0x1800, 0x100, 3, 3),
        seg("__DATA", G4 + 0x1000, 0x1000, 0x1000, 0x2000, 3, 3),
        seg("__DATA", G4 + 0x1000, 0x2000, 0x1000, 0x5000, 3, 3),
        seg("__DATA", u64::MAX - 0xFFF, 0x2000, 0x1000, 0x1000, 3, 3),
        seg("__DATA", 0x7FFF_FFFF_F000, 0x2000, 0x1000, 0x1000, 3, 3),
        seg("__DATA", G4 + 0x1000, 0x2000, u64::MAX, 2, 3, 3),
    ] {
        let mut b = B::static_exe();
        b.cmds[2] = s;
        assert_eq!(b.parse(0x2000), Err(MachError::BadSegment));
    }
    // Huge: a 1 TiB span
    let mut b = B::static_exe();
    b.cmds[2] = seg("__DATA", G4 + (1 << 40), 0x1000, 0x1000, 0x1000, 3, 3);
    assert_eq!(b.parse(0x2000), Err(MachError::TooBig));
    // An empty segment is skipped, not mapped
    let mut b = B::static_exe();
    b.cmds.push(seg("__EMPTY", G4, 0, 0, 0, 3, 3));
    assert_eq!(b.parse(0x2000).unwrap().segments.len(), 2);
    // Too many segments
    let mut b = B::static_exe();
    for i in 0..MAX_SEGMENTS as u64 {
        b.cmds.push(seg("__X", 2 * G4 + i * 0x1000, 0x1000, 0, 0, 1, 1));
    }
    assert_eq!(b.parse(0x2000), Err(MachError::TooBig));
    // initprot is clipped to maxprot
    let mut b = B::static_exe();
    b.cmds[2] = seg("__DATA", G4 + 0x1000, 0x2000, 0x1000, 0x1000, 1, 7);
    assert_eq!(b.parse(0x2000).unwrap().segments[1].initprot, 1);
}

#[test]
fn entry_rules() {
    // No entry
    let mut b = B::static_exe();
    b.cmds.pop();
    assert_eq!(b.parse(0x2000), Err(MachError::BadEntry));
    // Two entries
    let mut b = B::static_exe();
    b.cmds.push(unixthread(G4 + 0x500));
    assert_eq!(b.parse(0x2000), Err(MachError::BadEntry));
    // Entry in the (non-executable) data segment, or outside every segment
    for rip in [G4 + 0x1500, 0x10, 2 * G4] {
        let mut b = B::static_exe();
        b.cmds[3] = unixthread(rip);
        assert_eq!(b.parse(0x2000), Err(MachError::BadEntry), "rip {rip:#x}");
    }
    // LC_MAIN without dyld
    let mut b = B::dyld_exe();
    b.cmds.remove(3);
    assert_eq!(b.parse(0x1800), Err(MachError::NeedsDylinker));
    // dyld with LC_MAIN or its own LC_LOAD_DYLINKER
    let mut d = B::dyld();
    d.cmds.push(dylinker("/usr/lib/dyld"));
    assert_eq!(d.parse(0x4000), Err(MachError::BadEntry));
    // A thread state of the wrong size
    let mut b = B::static_exe();
    let mut t = unixthread(G4 + 0x500);
    t[12..16].copy_from_slice(&40u32.to_le_bytes());
    b.cmds[3] = t;
    assert_eq!(b.parse(0x2000), Err(MachError::BadThread));
    // No x86_64 thread state at all
    let mut b = B::static_exe();
    let mut t = unixthread(G4 + 0x500);
    t[8..12].copy_from_slice(&7u32.to_le_bytes());
    b.cmds[3] = t;
    assert_eq!(b.parse(0x2000), Err(MachError::BadThread));
}

#[test]
fn dylinker_rules() {
    for (path, ok) in [("/usr/lib/dyld", true), ("usr/lib/dyld", false), ("", false)] {
        let mut b = B::dyld_exe();
        b.cmds[3] = dylinker(path);
        assert_eq!(b.parse(0x1800).is_ok(), ok, "{path:?}");
    }
    // Offset outside the command, no NUL, twice
    let mut b = B::dyld_exe();
    let mut c = dylinker("/usr/lib/dyld");
    c[8..12].copy_from_slice(&200u32.to_le_bytes());
    b.cmds[3] = c;
    assert_eq!(b.parse(0x1800), Err(MachError::BadDylinker));
    let mut b = B::dyld_exe();
    let mut c = dylinker("/usr/lib/dyld");
    let n = c.len();
    for x in &mut c[12..n] {
        *x = b'a';
    }
    b.cmds[3] = c;
    assert_eq!(b.parse(0x1800), Err(MachError::BadDylinker));
    let mut b = B::dyld_exe();
    b.cmds.push(dylinker("/usr/lib/dyld"));
    assert_eq!(b.parse(0x1800), Err(MachError::BadDylinker));
}

#[test]
fn bad_load_commands() {
    let b = B::static_exe().bytes();
    // sizeofcmds past the slice or past what was read
    let mut m = b.clone();
    m[20..24].copy_from_slice(&0xFFFF_FFF0u32.to_le_bytes());
    assert_eq!(parse(&m, 0x2000, MH_EXECUTE), Err(MachError::BadCommands));
    assert_eq!(parse(&b, 0x2000, MH_EXECUTE).map(|_| ()), Ok(()));
    assert_eq!(parse(&b, 100, MH_EXECUTE), Err(MachError::BadCommands));
    // Too many commands
    let mut m = b.clone();
    m[16..20].copy_from_slice(&(MAX_CMDS + 1).to_le_bytes());
    assert_eq!(parse(&m, 0x2000, MH_EXECUTE), Err(MachError::BadCommands));
    // More commands than fit
    let mut m = b.clone();
    m[16..20].copy_from_slice(&5u32.to_le_bytes());
    assert_eq!(parse(&m, 0x2000, MH_EXECUTE), Err(MachError::BadCommands));
    // cmdsize 0, unaligned, or past the end
    for cs in [0u32, 4, 73, 0x10000] {
        let mut m = b.clone();
        m[36..40].copy_from_slice(&cs.to_le_bytes());
        assert_eq!(parse(&m, 0x2000, MH_EXECUTE), Err(MachError::BadCommands), "cmdsize {cs}");
    }
    // A segment command claiming more sections than it holds
    let mut m = b.clone();
    m[32 + 64..32 + 68].copy_from_slice(&1u32.to_le_bytes());
    assert_eq!(parse(&m, 0x2000, MH_EXECUTE), Err(MachError::BadCommands));
    let mut m = b.clone();
    m[32 + 64..32 + 68].copy_from_slice(&u32::MAX.to_le_bytes());
    assert_eq!(parse(&m, 0x2000, MH_EXECUTE), Err(MachError::BadCommands));
}

fn fat(entries: &[(u32, u64, u64)], wide: bool) -> Vec<u8> {
    let mut b = Vec::new();
    b.extend_from_slice(&(if wide { FAT_MAGIC_64 } else { FAT_MAGIC }).to_be_bytes());
    b.extend_from_slice(&(entries.len() as u32).to_be_bytes());
    for &(cpu, off, size) in entries {
        b.extend_from_slice(&cpu.to_be_bytes());
        b.extend_from_slice(&3u32.to_be_bytes());
        if wide {
            b.extend_from_slice(&off.to_be_bytes());
            b.extend_from_slice(&size.to_be_bytes());
            b.extend_from_slice(&12u32.to_be_bytes());
            b.extend_from_slice(&0u32.to_be_bytes());
        } else {
            b.extend_from_slice(&(off as u32).to_be_bytes());
            b.extend_from_slice(&(size as u32).to_be_bytes());
            b.extend_from_slice(&12u32.to_be_bytes());
        }
    }
    b
}

#[test]
fn fat_files() {
    let thin = B::static_exe().bytes();
    assert_eq!(fat_slice(&thin, 0x2000), Ok((0, 0x2000)));
    let arm = 0x0100_000Cu32;
    for wide in [false, true] {
        assert_eq!(fat_slice(&fat(&[(arm, 0x1000, 0x1000), (CPU_TYPE_X86_64, 0x4000, 0x2000)], wide), 0x6000), Ok((0x4000, 0x2000)));
        assert_eq!(fat_slice(&fat(&[(arm, 0x1000, 0x1000)], wide), 0x6000), Err(MachError::BadArch));
        // Past the file, unaligned, over the header, wrapping
        for (off, size) in [(0x4000, 0x3000), (0x4100, 0x100), (0, 0x2000), (u64::MAX & !0xFFF, 0x2000)] {
            let r = fat_slice(&fat(&[(CPU_TYPE_X86_64, off, size)], wide), 0x6000);
            assert!(r.is_err(), "{off:#x}+{size:#x} wide={wide}: {r:?}");
        }
    }
    assert_eq!(fat_slice(&fat(&[], false), 0x6000), Err(MachError::BadCommands));
    let mut many = fat(&[(arm, 0x1000, 0x1000)], false);
    many[4..8].copy_from_slice(&1000u32.to_be_bytes());
    assert_eq!(fat_slice(&many, 0x6000), Err(MachError::BadCommands));
    assert_eq!(fat_slice(b"\x7fELF", 100), Err(MachError::BadMagic));
    assert_eq!(fat_slice(b"\xca", 100), Err(MachError::Short));
}

/// Checks what the loader relies on for every image the parser accepts.
fn check_invariants(i: &MachImage, slice: u64) {
    assert!(!i.segments.is_empty());
    for s in &i.segments {
        assert!(s.vmsize > 0 && s.vmaddr % 4096 == 0 && s.fileoff % 4096 == 0);
        assert!(s.filesize <= s.vmsize);
        assert!(s.fileoff.checked_add(s.filesize).unwrap() <= slice);
        assert!(s.vmaddr.checked_add(s.vmsize).unwrap() <= USER_END);
        assert!(s.initprot & !s.maxprot == 0);
    }
    for w in i.segments.windows(2) {
        assert!(w[0].vmaddr + w[0].vmsize <= w[1].vmaddr);
    }
    assert!(i.segments.len() <= MAX_SEGMENTS);
    assert!(i.max_vmaddr - i.min_vmaddr <= MAX_SPAN);
    if i.filetype == MH_EXECUTE {
        assert!(i.pagezero >= PAGEZERO_FLOOR && i.min_vmaddr >= i.pagezero);
    }
    let e = i.entry_vmaddr();
    assert!(i.segments.iter().any(|s| s.initprot & VM_PROT_EXECUTE != 0 && e >= s.vmaddr && e < s.vmaddr + s.vmsize));
}

/// xorshift64*: a fixed seed, so a failure repeats.
struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }
}

#[test]
fn fuzz_mutations_never_panic_and_accepted_images_are_sane() {
    let mut r = Rng(0x15_4D_00_00_C0FF_EE);
    let seeds = [(B::static_exe(), 0x2000u64), (B::dyld_exe(), 0x1800), (B::dyld(), 0x4000)];
    let interesting = [0u64, 1, 0xFFF, 0x1000, G4, G4 - 1, u64::MAX, u64::MAX - 0xFFF, 0x8000_0000_0000, 0x7FFF_FFFF_F000];
    let mut accepted = 0;
    for round in 0..200_000u32 {
        let (b, slice) = &seeds[round as usize % seeds.len()];
        let ft = b.filetype;
        let mut m = b.bytes();
        let n = 1 + r.next() % 6;
        for _ in 0..n {
            let at = (r.next() as usize) % m.len();
            match r.next() % 5 {
                0 => m[at] = r.next() as u8,
                1 => m[at] ^= 1 << (r.next() % 8),
                2 if at + 8 <= m.len() => {
                    let v = interesting[(r.next() as usize) % interesting.len()];
                    m[at..at + 8].copy_from_slice(&v.to_le_bytes());
                }
                3 if at + 4 <= m.len() => {
                    let v = interesting[(r.next() as usize) % interesting.len()] as u32;
                    m[at..at + 4].copy_from_slice(&v.to_le_bytes());
                }
                _ => m.truncate(at.max(1)),
            }
        }
        let sl = if r.next() % 4 == 0 { r.next() % 0x10000 } else { *slice };
        if let Ok(i) = parse(&m, sl, ft) {
            check_invariants(&i, sl);
            accepted += 1;
        }
        let _ = fat_slice(&m, sl);
    }
    assert!(accepted > 100, "the mutations keep some images valid ({accepted})");
    // Pure noise
    for _ in 0..50_000 {
        let len = (r.next() % 600) as usize;
        let mut m: Vec<u8> = (0..len).map(|_| r.next() as u8).collect();
        if len >= 32 && r.next() % 2 == 0 {
            m[0..4].copy_from_slice(&MH_MAGIC_64.to_le_bytes());
            m[4..8].copy_from_slice(&CPU_TYPE_X86_64.to_le_bytes());
            m[12..16].copy_from_slice(&MH_EXECUTE.to_le_bytes());
            let nc = (r.next() % 6) as u32;
            m[16..20].copy_from_slice(&nc.to_le_bytes());
            m[20..24].copy_from_slice(&((len - 32) as u32).to_le_bytes());
        }
        let sl = r.next() % 0x10_0000;
        if let Ok(i) = parse(&m, sl, MH_EXECUTE) {
            check_invariants(&i, sl);
        }
        let _ = fat_slice(&m, r.next());
    }
}


/// The real test programs, when built (scratch/gm/ holds copies from build-mac-gm.sh).
#[test]
fn built_programs_parse() {
    for f in ["rawmac", "macstatic", "hello"] {
        let Ok(b) = std::fs::read(format!("../../scratch/gm/{f}")) else { continue };
        let i = parse(&b, b.len() as u64, MH_EXECUTE).unwrap_or_else(|e| panic!("{f}: {e:?}"));
        check_invariants(&i, b.len() as u64);
        assert!(i.pagezero >= G4, "{f}");
    }
}
