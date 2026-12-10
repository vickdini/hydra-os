//! # 32-bit (i386) ELF programs: parsing and loading (wave 16, group 16-I)
//!
//! The ELF32 counterpart of [`super::exec::load_linux_exec`] for Linux i386 programs
//! (`ELFCLASS32`, `EM_386`): maps an `ET_EXEC` program at its link address or an `ET_DYN`
//! (PIE) one at Linux's 32-bit `ELF_ET_DYN_BASE`, its `PT_INTERP` (`/lib/ld-linux.so.2`)
//! wherever the 32-bit `mmap` placement puts it, an 8 MiB stack at the top of the low
//! window, and writes the i386 initial stack (`argc`, `argv`, `envp` and the auxiliary
//! vector as 32-bit words). The address space comes back with `Mm::limit32` set: that is
//! what makes the task a 32-bit one at exec (`compat::linux::execve`). See
//! `docs/ia32-design.md`.
//!
//! The parsing half ([`Elf32`]) is pure and widens what it reads into
//! [`Elf64ProgramHeader`]s, so the checks of the 64-bit loader apply unchanged.

use alloc::string::String;
use alloc::vec::Vec;

use super::elf::{Elf64ProgramHeader, ElfError};

/// `e_ident[EI_CLASS]` of a 32-bit file.
pub const ELFCLASS32: u8 = 1;
/// `e_machine` of an i386 program.
pub const EM_386: u16 = 3;
/// `ET_EXEC`.
const ET_EXEC: u16 = 2;
/// `ET_DYN`.
const ET_DYN: u16 = 3;
/// `PT_LOAD`.
pub const PT_LOAD: u32 = 1;
/// `PT_INTERP`.
pub const PT_INTERP: u32 = 3;
/// `PT_PHDR`.
pub const PT_PHDR: u32 = 6;
/// `PT_GNU_STACK`.
pub const PT_GNU_STACK: u32 = 0x6474_e551;
/// Size of an `Elf32_Ehdr`.
const EHDR_SIZE: usize = 52;
/// Size of an `Elf32_Phdr`.
pub const PHDR_SIZE: usize = 32;
/// Most program headers looked at (Linux's limit is 64 KiB of them).
const MAX_PHNUM: usize = 2048;
/// Load base of a 32-bit PIE in a low window ending at `end`: two thirds up, as Linux's
/// `ELF_ET_DYN_BASE` for ia32 tasks (0x5655_6000 with 3 GiB; Hydra's window is 1 or 2 GiB).
pub fn pie_base32(end: u64) -> u64 {
    (end / 3 * 2) & !0xFFF
}

fn u16_at(b: &[u8], o: usize) -> Option<u16> {
    Some(u16::from_le_bytes(b.get(o..o + 2)?.try_into().ok()?))
}
fn u32_at(b: &[u8], o: usize) -> Option<u32> {
    Some(u32::from_le_bytes(b.get(o..o + 4)?.try_into().ok()?))
}

/// Whether `head` starts a little-endian ELF32 i386 file (what [`Elf32::parse`] takes).
pub fn is_elf32_i386(head: &[u8]) -> bool {
    head.len() >= EHDR_SIZE && head[..4] == [0x7F, b'E', b'L', b'F'] && head[4] == ELFCLASS32 && head[5] == 1 && u16_at(head, 18) == Some(EM_386)
}

/// The parts of an ELF32 i386 file the loader uses.
#[derive(Debug, Clone)]
pub struct Elf32 {
    /// `e_type`: `ET_EXEC` or `ET_DYN`.
    pub e_type: u16,
    /// Entry point (link address).
    pub entry: u64,
    /// File offset of the program header table.
    pub phoff: u64,
    /// Number of program headers.
    pub phnum: u16,
    /// Every program header, widened.
    pub phdrs: Vec<Elf64ProgramHeader>,
    /// The `PT_INTERP` path, if any.
    pub interp: Option<String>,
}

impl Elf32 {
    /// Parses the ELF32 header and program header table found in `head` (the file's leading
    /// bytes). Errors as the 64-bit parser's: wrong class or machine, a type other than
    /// `ET_EXEC`/`ET_DYN`, a program header table or interpreter path outside `head`.
    pub fn parse(head: &[u8]) -> Result<Elf32, ElfError> {
        if head.len() < EHDR_SIZE {
            return Err(ElfError::BufferTooSmall);
        }
        if head[..4] != [0x7F, b'E', b'L', b'F'] {
            return Err(ElfError::InvalidMagic);
        }
        if head[4] != ELFCLASS32 {
            return Err(ElfError::Not64Bit);
        }
        if head[5] != 1 {
            return Err(ElfError::NotLittleEndian);
        }
        if u16_at(head, 18) != Some(EM_386) {
            return Err(ElfError::UnsupportedMachine);
        }
        let e_type = u16_at(head, 16).unwrap_or(0);
        if e_type != ET_EXEC && e_type != ET_DYN {
            return Err(ElfError::UnsupportedType);
        }
        let entry = u32_at(head, 24).unwrap_or(0) as u64;
        let phoff = u32_at(head, 28).unwrap_or(0) as usize;
        let phentsize = u16_at(head, 42).unwrap_or(0) as usize;
        let phnum = u16_at(head, 44).unwrap_or(0) as usize;
        if phnum > MAX_PHNUM || (phnum > 0 && phentsize != PHDR_SIZE) {
            return Err(ElfError::ProgramHeaderOutOfBounds);
        }
        let end = phoff.checked_add(phnum * PHDR_SIZE).ok_or(ElfError::ProgramHeaderOutOfBounds)?;
        if end > head.len() {
            return Err(ElfError::ProgramHeaderOutOfBounds);
        }
        let mut phdrs = Vec::with_capacity(phnum);
        let mut interp = None;
        for i in 0..phnum {
            let o = phoff + i * PHDR_SIZE;
            let w = |k: usize| u32_at(head, o + k * 4).unwrap_or(0) as u64;
            let ph = Elf64ProgramHeader {
                p_type: w(0) as u32,
                p_offset: w(1),
                p_vaddr: w(2),
                p_paddr: w(3),
                p_filesz: w(4),
                p_memsz: w(5),
                p_flags: w(6) as u32,
                p_align: w(7),
            };
            if ph.p_type == PT_INTERP && interp.is_none() {
                let (off, len) = (ph.p_offset as usize, ph.p_filesz as usize);
                if len == 0 || len > 4096 {
                    return Err(ElfError::SegmentOutOfBounds);
                }
                let bytes = head.get(off..off.checked_add(len).ok_or(ElfError::SegmentOutOfBounds)?).ok_or(ElfError::SegmentOutOfBounds)?;
                let bytes = &bytes[..bytes.iter().position(|&c| c == 0).unwrap_or(bytes.len())];
                interp = Some(String::from(core::str::from_utf8(bytes).map_err(|_| ElfError::SegmentOutOfBounds)?));
            }
            phdrs.push(ph);
        }
        Ok(Elf32 { e_type, entry, phoff: phoff as u64, phnum: phnum as u16, phdrs, interp })
    }

    /// Position independent (`ET_DYN`).
    pub fn is_pie(&self) -> bool {
        self.e_type == ET_DYN
    }

    /// The `PT_LOAD` headers.
    pub fn load_segments(&self) -> Vec<Elf64ProgramHeader> {
        self.phdrs.iter().filter(|p| p.p_type == PT_LOAD).copied().collect()
    }

    /// Whether the program needs an executable stack: `PT_GNU_STACK` with `PF_X`, or no
    /// `PT_GNU_STACK` at all (Linux's default for i386 programs).
    pub fn exec_stack(&self) -> bool {
        match self.phdrs.iter().find(|p| p.p_type == PT_GNU_STACK) {
            Some(p) => p.p_flags & 1 != 0,
            None => true,
        }
    }

    /// The span `[min, max)` of the loadable segments, pages rounded (`None`: no segment,
    /// or one that wraps 32 bits).
    pub fn span(&self) -> Option<(u64, u64)> {
        let segs = self.load_segments();
        let min = segs.iter().map(|p| p.p_vaddr).min()? & !0xFFF;
        let mut max = 0u64;
        for p in &segs {
            let e = p.p_vaddr.checked_add(p.p_memsz)?;
            if e > 0x1_0000_0000 {
                return None;
            }
            max = max.max(e);
        }
        Some((min, (max + 0xFFF) & !0xFFF))
    }
}

/// The i386 initial stack: the words and strings block written at `sp`, as Linux's
/// `create_elf_tables` for a compat task (all words 32 bits).
///
/// # Arguments
/// * `top` - Address just past the block (the stack top, 16-byte aligned).
/// * `argv`, `envp` - The strings.
/// * `execfn` - `AT_EXECFN`'s string.
/// * `random` - `AT_RANDOM`'s 16 bytes.
/// * `aux` - The auxiliary vector entries without the pointers to the strings above
///   (`AT_EXECFN`, `AT_PLATFORM`, `AT_RANDOM` are added) and without `AT_NULL`.
///
/// # Returns
/// The stack pointer (16-byte aligned, at `argc`), the bytes from `sp` to `top`, the
/// auxiliary vector as 32-bit pairs (for `/proc/<pid>/auxv`), and where the argument
/// strings, the environment strings and `AT_EXECFN` start (`Mm::args`).
pub fn build_stack(top: u64, argv: &[&str], envp: &[&str], execfn: &str, random: [u8; 16], aux: &[(u32, u32)]) -> Stack32 {
    let mut strings: Vec<u8> = Vec::new();
    let push = |s: &[u8], strings: &mut Vec<u8>| {
        let off = strings.len();
        strings.extend_from_slice(s);
        strings.push(0);
        off
    };
    let argv_offs: Vec<usize> = argv.iter().map(|a| push(a.as_bytes(), &mut strings)).collect();
    let envp_offs: Vec<usize> = envp.iter().map(|e| push(e.as_bytes(), &mut strings)).collect();
    let execfn_off = push(execfn.as_bytes(), &mut strings);
    let platform_off = push(b"i686", &mut strings);
    let random_off = strings.len();
    strings.extend_from_slice(&random);
    let strings_base = (top - 16 - strings.len() as u64) & !0xF;
    let addr = |off: usize| (strings_base + off as u64) as u32;

    let mut words: Vec<u32> = Vec::new();
    words.push(argv.len() as u32);
    words.extend(argv_offs.iter().map(|&o| addr(o)));
    words.push(0);
    words.extend(envp_offs.iter().map(|&o| addr(o)));
    words.push(0);
    let mut auxv: Vec<u8> = Vec::new();
    let mut all: Vec<(u32, u32)> = aux.to_vec();
    all.push((crate::compat::linux::types::AT_RANDOM as u32, addr(random_off)));
    all.push((crate::compat::linux::types::AT_EXECFN as u32, addr(execfn_off)));
    all.push((crate::compat::linux::types::AT_PLATFORM as u32, addr(platform_off)));
    all.push((0, 0));
    for (k, v) in all {
        words.push(k);
        words.push(v);
        auxv.extend_from_slice(&k.to_le_bytes());
        auxv.extend_from_slice(&v.to_le_bytes());
    }
    let sp = (strings_base - words.len() as u64 * 4) & !0xF;
    let mut block: Vec<u8> = Vec::with_capacity((top - sp) as usize);
    for w in &words {
        block.extend_from_slice(&w.to_le_bytes());
    }
    block.resize((strings_base - sp) as usize, 0);
    block.extend_from_slice(&strings);
    block.resize((top - sp) as usize, 0);
    let execfn_at = addr(execfn_off) as u64;
    let env_at = envp_offs.first().map_or(execfn_at, |&o| addr(o) as u64);
    let arg_at = argv_offs.first().map_or(env_at, |&o| addr(o) as u64);
    Stack32 { sp, block, auxv, args: (arg_at, env_at, execfn_at) }
}

/// What [`build_stack`] built.
#[derive(Debug, Clone, PartialEq)]
pub struct Stack32 {
    /// Initial stack pointer (at `argc`).
    pub sp: u64,
    /// The bytes from `sp` to the top.
    pub block: Vec<u8>,
    /// The auxiliary vector as 32-bit pairs.
    pub auxv: Vec<u8>,
    /// `(argument strings, environment strings, AT_EXECFN string)` addresses.
    pub args: (u64, u64, u64),
}

/// Whether the file can be loaded as a 32-bit program: an i386 ELF whose fixed segments
/// (`ET_EXEC`) lie in the low window the program gets.
pub fn is_loadable(head: &[u8]) -> bool {
    let Ok(e) = Elf32::parse(head) else { return false };
    let Some((min, max)) = e.span() else { return false };
    if e.is_pie() {
        return max - min < crate::memory::vm::low_user_end() / 2;
    }
    min >= crate::memory::vm::LOW_USER_START && max <= crate::memory::vm::mmap_top32() && crate::memory::vm::is_user_range(min, (max - min).max(1))
}

#[cfg(target_os = "uefi")]
pub use loader::load_ia32_exec;

/// The loader proper (kernel only: it builds an address space).
#[cfg(target_os = "uefi")]
mod loader {
    use super::*;
    use crate::memory::vm::{Backing, Mm, PAGE_SIZE, PROT_EXEC, PROT_READ, PROT_WRITE, STACK_SIZE};
    use crate::task::exec::{ElfSource, ExecCreds, LinuxExecImage};

    /// Where one mapped object landed.
    struct Mapped {
        bias: u64,
        entry: u64,
        phdr: u64,
        end: u64,
    }

    fn prot_of(ph: &Elf64ProgramHeader) -> u32 {
        (if ph.p_flags & 4 != 0 { PROT_READ } else { 0 }) | (if ph.p_flags & 2 != 0 { PROT_WRITE } else { 0 }) | (if ph.p_flags & 1 != 0 { PROT_EXEC } else { 0 })
    }

    /// Maps the `PT_LOAD` segments of `src` (`base`: where a PIE goes; `None`: where the
    /// 32-bit placement finds room). As the 64-bit `map_elf`.
    fn map32(mm: &mut Mm, src: &ElfSource, base: Option<u64>, name: &str) -> Result<Mapped, ElfError> {
        let elf = Elf32::parse(&src.head)?;
        let segs = elf.load_segments();
        if segs.is_empty() {
            return Err(ElfError::NoLoadableSegments);
        }
        for ph in &segs {
            ph.check_load(src.len)?;
        }
        let (min, max) = elf.span().ok_or(ElfError::SegmentOutOfBounds)?;
        let bias = if elf.is_pie() {
            match base {
                // (a program too large for the usual base goes where mmap finds room)
                Some(b) if b + (max - min) <= crate::memory::vm::mmap_top32() => b.wrapping_sub(min),
                _ => {
                    let b = mm.mmap(0, max - min, 0, false, false, false, Backing::Anon).map_err(|_| ElfError::AllocationFailed)?;
                    b.wrapping_sub(min)
                }
            }
        } else {
            0
        };
        // Everything must land below 4 GiB, in the window the program has
        if bias.wrapping_add(max) > crate::memory::vm::low_user_end() || bias.wrapping_add(min) < crate::memory::vm::LOW_USER_START {
            return Err(ElfError::SegmentOutOfBounds);
        }
        for ph in &segs {
            let prot = prot_of(ph);
            let seg_start = bias.wrapping_add(ph.p_vaddr);
            let map_start = seg_start & !(PAGE_SIZE - 1);
            let file_end = seg_start + ph.p_filesz;
            let mem_end = (seg_start + ph.p_memsz + PAGE_SIZE - 1) & !(PAGE_SIZE - 1);
            let mut anon_start = map_start;
            if ph.p_filesz > 0 {
                let file_map_end = (file_end + PAGE_SIZE - 1) & !(PAGE_SIZE - 1);
                mm.mmap(map_start, file_map_end - map_start, prot, false, true, false, Backing::Object { obj: src.obj.clone(), pgoff: (ph.p_offset & !(PAGE_SIZE - 1)) / PAGE_SIZE })
                    .map_err(|_| ElfError::AllocationFailed)?;
                mm.set_name(map_start, file_map_end, Some(name));
                anon_start = file_map_end;
                if ph.p_memsz > ph.p_filesz && file_end & (PAGE_SIZE - 1) != 0 && prot & PROT_WRITE != 0 {
                    let zeros = alloc::vec![0u8; (file_map_end - file_end) as usize];
                    mm.write_bytes(file_end, &zeros).map_err(|_| ElfError::AllocationFailed)?;
                }
            }
            if mem_end > anon_start {
                mm.mmap(anon_start, mem_end - anon_start, prot, false, true, false, Backing::Anon).map_err(|_| ElfError::AllocationFailed)?;
            }
        }
        let mut phdr = elf.phdrs.iter().find(|p| p.p_type == PT_PHDR).map_or(0, |p| bias.wrapping_add(p.p_vaddr));
        if phdr == 0 {
            for ph in &segs {
                if elf.phoff >= ph.p_offset && elf.phoff < ph.p_offset + ph.p_filesz {
                    phdr = bias.wrapping_add(ph.p_vaddr + (elf.phoff - ph.p_offset));
                }
            }
        }
        // The entry must be a 32-bit address (an iretq to 32-bit code with a higher rip faults in
        // the kernel)
        let entry = bias.wrapping_add(elf.entry);
        if entry >= crate::memory::vm::low_user_end() {
            return Err(ElfError::SegmentOutOfBounds);
        }
        Ok(Mapped { bias, entry, phdr, end: bias.wrapping_add(max) })
    }

    /// Loads the i386 program `exe` (and its interpreter, read through `read_file`) into a
    /// new 32-bit address space (`Mm::limit32`). Arguments as `load_linux_exec`.
    pub fn load_ia32_exec(exe: ElfSource, exec_path: &str, argv: &[&str], envp: &[&str], creds: ExecCreds, read_file: &dyn Fn(&str) -> Option<ElfSource>) -> Result<LinuxExecImage, ElfError> {
        let mut mm = Mm::new().map_err(ElfError::PagingError)?;
        mm.limit32 = true;
        let elf = Elf32::parse(&exe.head)?;
        let main = map32(&mut mm, &exe, Some(pie_base32(crate::memory::vm::low_user_end())), exec_path)?;
        mm.brk_start = main.end;
        mm.brk = main.end;
        let (entry, interp_base) = match &elf.interp {
            Some(path) => {
                let src = read_file(path).ok_or(ElfError::InterpreterNotFound)?;
                if !is_elf32_i386(&src.head) {
                    crate::kprintln!("[exec] interpreter {} of a 32-bit program is not an i386 ELF: refused, ENOEXEC", path);
                    return Err(ElfError::UnsupportedType);
                }
                let i = map32(&mut mm, &src, None, path)?;
                (i.entry, i.bias)
            }
            None => (main.entry, 0),
        };
        let top = crate::memory::vm::stack_top32();
        let stack_base = top - STACK_SIZE;
        let stack_prot = PROT_READ | PROT_WRITE | if elf.exec_stack() { PROT_EXEC } else { 0 };
        mm.mmap(stack_base, STACK_SIZE, stack_prot as u32, false, true, false, Backing::Anon).map_err(|_| ElfError::AllocationFailed)?;
        mm.set_name(stack_base, top, Some("[stack]"));

        let seed = unsafe { core::arch::x86_64::_rdtsc() };
        let mut random = [0u8; 16];
        for (i, b) in random.iter_mut().enumerate() {
            let v = seed.wrapping_mul(0x9E37_79B9_7F4A_7C15).wrapping_add((i as u64).wrapping_mul(0xBF58_476D_1CE4_E5B9));
            *b = (v >> 29) as u8 ^ (v >> 7) as u8;
        }
        use crate::compat::linux::types::*;
        let hwcap = core::arch::x86_64::__cpuid(1).edx;
        let aux: [(u32, u32); 14] = [
            (AT_HWCAP as u32, hwcap),
            (AT_PAGESZ as u32, PAGE_SIZE as u32),
            (AT_CLKTCK as u32, 100),
            (AT_PHDR as u32, main.phdr as u32),
            (AT_PHENT as u32, PHDR_SIZE as u32),
            (AT_PHNUM as u32, elf.phnum as u32),
            (AT_BASE as u32, interp_base as u32),
            (AT_FLAGS as u32, 0),
            (AT_ENTRY as u32, main.entry as u32),
            (AT_UID as u32, creds.uid),
            (AT_EUID as u32, creds.euid),
            (AT_GID as u32, creds.gid),
            (AT_EGID as u32, creds.egid),
            (AT_SECURE as u32, (creds.uid != creds.euid || creds.gid != creds.egid || creds.secure) as u32),
        ];
        let st = build_stack(top, argv, envp, exec_path, random, &aux);
        mm.write_bytes(st.sp, &st.block).map_err(|_| ElfError::AllocationFailed)?;
        mm.auxv = st.auxv;
        mm.args = st.args;
        Ok(LinuxExecImage { mm, entry, rsp: st.sp, pers: crate::task::TaskPersonality::Linux, rdi: 0 })
    }
}
