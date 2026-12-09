//! # Task Subsystem: the Mach-O loader (macOS programs; wave 15, Group M; wave15 GM)
//!
//! Builds a macOS process image in a fresh address space, as `exec` does for ELF programs
//! (`docs/personality-design.md` sections 2.6 and 6): the main program's segments, its
//! dynamic linker (`LC_LOAD_DYLINKER`, `/usr/lib/dyld`), the commpage, the stack and the
//! initial stack contents. The file is parsed by `personality::macho` (pure, host-tested);
//! anything it refuses is `ENOEXEC` with one kernel log line.
//!
//! **The layout** (design 2.6):
//! - `__PAGEZERO`: nothing is mapped below 4 GiB; the user-owned parts of that range are
//!   reserved without access, so no hint-less mapping lands there either;
//! - a position-independent program (`MH_PIE`) is placed at [`m::PIE_BASE`] (16 TiB, the
//!   main user area: never a low slot the kernel keeps); a fixed one at its own addresses,
//!   which must be user addresses (else `ENOEXEC`); dyld wherever the mmap allocator finds room;
//! - segments are mapped from the file's pages copy-on-write (`initprot`), the rest of
//!   `vmsize` zero-filled; a writable segment's last file page is zeroed past `filesize`;
//! - the commpage at [`m::COMMPAGE_ADDR`], read-only: the machine's description and the
//!   nanotime data `mach_absolute_time` reads ([`m::commpage`]);
//! - the main stack ends at [`m::STACK_TOP`] (below the commpage), 8 MiB or `LC_MAIN`'s
//!   stack size (at most 512 MiB);
//! - the stack holds the main program's header address (only when dyld runs), `argc`,
//!   `argv`, `envp` and the `apple[]` strings ([`m::initial_stack`]); `rsp` points at its
//!   first word, `rip` at dyld's entry (`LC_UNIXTHREAD` of `MH_DYLINKER`) or the program's own
//!   `LC_UNIXTHREAD` (a static program).

use alloc::format;

use alloc::vec::Vec;

use super::elf::ElfError;
use super::exec::{ElfSource, ExecCreds, LinuxExecImage};
use crate::memory::vm::{Backing, Mm, PAGE_SIZE, PROT_READ, PROT_WRITE};
use crate::personality::mac_abi as m;
use crate::personality::macho::{self, MachImage};

/// The main stack's default size.
pub const STACK_SIZE: u64 = 8 * 1024 * 1024;
/// The largest main stack `LC_MAIN` may ask for.
pub const STACK_MAX: u64 = 512 * 1024 * 1024;

fn page_up(v: u64) -> u64 {
    (v + PAGE_SIZE - 1) & !(PAGE_SIZE - 1)
}

/// Logs why a Mach-O file was refused (one line; `ENOEXEC` follows).
fn refuse(path: &str, what: &str, e: macho::MachError) -> ElfError {
    crate::kprintln!("[exec] {}: Mach-O {} refused ({:?}): ENOEXEC", path, what, e);
    ElfError::UnsupportedType
}

/// Parses the x86_64 slice of `src` as file type `want`: (slice offset, image).
fn parse(src: &ElfSource, want: u32, path: &str) -> Result<(u64, MachImage), ElfError> {
    let (off, len) = macho::fat_slice(&src.head, src.len).map_err(|e| refuse(path, "file", e))?;
    // (stage 1: the slice's load commands must be within the first bytes read)
    let head = src.head.get(off as usize..).ok_or_else(|| refuse(path, "slice", macho::MachError::Short))?;
    let img = macho::parse(head, len, want).map_err(|e| refuse(path, if want == macho::MH_DYLINKER { "dynamic linker" } else { "program" }, e))?;
    Ok((off, img))
}

/// Maps image `img` (slice at `off` in `src`) at slide `slide`.
fn map_image(mm: &mut Mm, src: &ElfSource, off: u64, img: &MachImage, slide: u64, name: &str) -> Result<(), ElfError> {
    for s in &img.segments {
        let start = s.vmaddr.wrapping_add(slide);
        let mem_end = page_up(start + s.vmsize);
        if !crate::memory::vm::is_user_range(start, mem_end - start) {
            crate::kprintln!("[exec] {}: Mach-O segment {} at {:#x}..{:#x} is not a user address here: ENOEXEC", name, s.name_str(), start, mem_end);
            return Err(ElfError::UnsupportedType);
        }
        let prot = s.initprot & 7; // VM_PROT_* = PROT_*
        let mut anon_start = start;
        if s.filesize > 0 {
            let file_map_end = page_up(start + s.filesize);
            mm.mmap(start, file_map_end - start, prot, false, true, false, Backing::Object { obj: src.obj.clone(), pgoff: (off + s.fileoff) / PAGE_SIZE })
                .map_err(|_| ElfError::AllocationFailed)?;
            mm.set_name(start, file_map_end, Some(name));
            anon_start = file_map_end;
            let file_end = start + s.filesize;
            if s.vmsize > s.filesize && file_end & (PAGE_SIZE - 1) != 0 {
                // (review: read-only segments too: the file's bytes past filesize are not the
                // program's; the page is made writable for the copy, then set back)
                let page = file_end & !(PAGE_SIZE - 1);
                if prot & PROT_WRITE == 0 {
                    mm.mprotect(page, PAGE_SIZE, prot | PROT_WRITE).map_err(|_| ElfError::AllocationFailed)?;
                }
                let zeros = alloc::vec![0u8; (file_map_end - file_end) as usize];
                mm.write_bytes(file_end, &zeros).map_err(|_| ElfError::AllocationFailed)?;
                if prot & PROT_WRITE == 0 {
                    mm.mprotect(page, PAGE_SIZE, prot).map_err(|_| ElfError::AllocationFailed)?;
                }
            }
        }
        if mem_end > anon_start {
            mm.mmap(anon_start, mem_end - anon_start, prot, false, true, false, Backing::Anon).map_err(|_| ElfError::AllocationFailed)?;
            mm.set_name(anon_start, mem_end, Some(name));
        }
    }
    Ok(())
}

/// Reserves (no access) the user-owned parts of `[64 KiB, floor)`: `__PAGEZERO`.
fn reserve_pagezero(mm: &mut Mm, floor: u64) {
    let mut a = crate::memory::vm::LOW_USER_START;
    while a < floor {
        let slot_end = ((a >> 30) + 1) << 30;
        let end = slot_end.min(floor);
        if crate::memory::vm::is_user_range(a, end - a) && mm.mmap(a, end - a, 0, false, true, true, Backing::Anon).is_ok() {
            mm.set_name(a, end, Some("__PAGEZERO"));
        }
        a = end;
    }
}

/// A random 64-bit value (stack guard, pointer munging, malloc entropy) from the kernel's
/// CSPRNG (the one behind `getrandom`).
fn entropy() -> u64 {
    let mut b = [0u8; 8];
    crate::arch::random::fill(&mut b);
    u64::from_le_bytes(b)
}

/// A fixed mapping that overlaps the image (EEXIST) is a layout the loader refuses (ENOEXEC);
/// anything else is out of memory.
fn collision(e: i64) -> ElfError {
    if e == -17 { ElfError::UnsupportedType } else { ElfError::AllocationFailed }
}

/// Does the signal frame save the AVX state (`x86_avx_state64`)? Not yet (stage 2).
const AVX_IN_FRAME: bool = false;

/// The commpage's `_cpu_capabilities` from `cpuid`.
fn cpu_caps(ncpus: u8) -> u64 {
    let l1 = core::arch::x86_64::__cpuid(1);
    let l7 = core::arch::x86_64::__cpuid_count(7, 0);
    let mut c: u64 = 0x20 | 0x80 | 0x200; // kCache64, kFastThreadLocalStorage, k64Bit
    let bit = |r: u32, b: u32| r >> b & 1 == 1;
    for (on, k) in [
        (bit(l1.edx, 23), 0x1u64),          // kHasMMX
        (bit(l1.edx, 25), 0x2),             // kHasSSE
        (bit(l1.edx, 26), 0x4),             // kHasSSE2
        (bit(l1.ecx, 0), 0x8),              // kHasSSE3
        (bit(l1.ecx, 9), 0x100),            // kHasSupplementalSSE3
        (bit(l1.ecx, 19), 0x400),           // kHasSSE4_1
        (bit(l1.ecx, 20), 0x800),           // kHasSSE4_2
        (bit(l1.ecx, 25), 0x1000),          // kHasAES
        (bit(l1.ecx, 30), 0x200_0000),      // kHasRDRAND
    ] {
        if on {
            c |= k;
        }
    }
    // AVX, F16C, FMA, AVX2: not advertised in stage 1 (review): the signal frame carries
    // FXSAVE's 512 bytes only (no x86_avx_state64), so the upper YMM halves would not survive
    // a handler; libSystem then takes its SSE paths. Stage 2: the AVX frame flavour.
    if AVX_IN_FRAME && bit(l1.ecx, 27) && bit(l1.ecx, 28) {
        c |= 0x100_0000; // kHasAVX1_0
        if bit(l1.ecx, 29) {
            c |= 0x400_0000; // kHasF16C
        }
        if bit(l1.ecx, 12) {
            c |= 0x1000_0000; // kHasFMA
        }
        if bit(l7.ebx, 5) {
            c |= 0x2000_0000; // kHasAVX2_0
        }
    }
    if bit(l7.ebx, 3) {
        c |= 0x4000_0000; // kHasBMI1
    }
    if bit(l7.ebx, 8) {
        c |= 0x8000_0000; // kHasBMI2
    }
    c | (ncpus as u64) << 16
}

/// Maps the commpage (read-only) into `mm`.
fn map_commpage(mm: &mut Mm) -> Result<(), ElfError> {
    let ncpus = crate::arch::smp::online().clamp(1, 255) as u8;
    let (ns_base, _frac, tsc_base, mult) = crate::arch::pit::clock_state();
    let info = m::CommInfo {
        caps: cpu_caps(ncpus),
        ncpus,
        memsize: crate::memory::frame_allocator::FRAME_ALLOCATOR.lock().total_usable_memory(),
        tsc_base,
        ns_base,
        mult,
    };
    let page = m::commpage(&info);
    // (no replace: an image segment there is refused, ENOEXEC)
    mm.mmap(m::COMMPAGE_ADDR, PAGE_SIZE, PROT_READ | PROT_WRITE, false, true, true, Backing::Anon).map_err(collision)?;
    mm.write_bytes(m::COMMPAGE_ADDR, &page).map_err(|_| ElfError::AllocationFailed)?;
    mm.mprotect(m::COMMPAGE_ADDR, PAGE_SIZE, PROT_READ).map_err(|_| ElfError::AllocationFailed)?;
    mm.set_name(m::COMMPAGE_ADDR, m::COMMPAGE_ADDR + PAGE_SIZE, Some("[commpage]"));
    Ok(())
}

/// Loads Mach-O program `exe` (and its dynamic linker, read through `read_file`) into a new
/// address space.
///
/// # Errors
/// [`ElfError::UnsupportedType`] for anything the parser or the layout refuses (`ENOEXEC`),
/// [`ElfError::InterpreterNotFound`] without the dynamic linker, [`ElfError::AllocationFailed`]
/// when memory runs out.
pub fn load_macho_exec(exe: ElfSource, exec_path: &str, argv: &[&str], envp: &[&str], creds: ExecCreds, read_file: &dyn Fn(&str) -> Option<ElfSource>) -> Result<LinuxExecImage, ElfError> {
    // Secure exec (set-ID or file capabilities, as Linux's AT_SECURE): issetugid answers 1
    // (sticky for the process) and dyld's DYLD_* variables are dropped
    let secure = creds.uid != creds.euid || creds.gid != creds.egid || creds.secure;
    let (off, img) = parse(&exe, macho::MH_EXECUTE, exec_path)?;
    let mut mm = Mm::new().map_err(ElfError::PagingError)?;
    reserve_pagezero(&mut mm, macho::PAGEZERO_FLOOR);
    let slide = if img.slidable() { macho::slide_for(img.min_vmaddr, m::PIE_BASE) } else { 0 };
    map_image(&mut mm, &exe, off, &img, slide, exec_path)?;
    let end = img.max_vmaddr.wrapping_add(slide);
    mm.brk_start = end;
    mm.brk = end;
    let mh = img.header_vmaddr.wrapping_add(slide);

    // The commpage and the stack before the dynamic linker (its mapping goes elsewhere);
    // the program's own segments there are refused
    map_commpage(&mut mm)?;

    // The main stack, below the commpage
    let size = match img.entry {
        macho::Entry::Main { stacksize, .. } if stacksize > STACK_SIZE => page_up(stacksize.min(STACK_MAX)),
        _ => STACK_SIZE,
    };
    let stack_base = m::STACK_TOP - size;
    // (no replace: an image segment there is refused, ENOEXEC)
    mm.mmap(stack_base, size, PROT_READ | PROT_WRITE, false, true, true, Backing::Anon).map_err(collision)?;
    mm.set_name(stack_base, m::STACK_TOP, Some("[stack]"));

    let (entry, dyld) = match &img.dylinker {
        Some(path) => {
            let src = read_file(path).ok_or(ElfError::InterpreterNotFound)?;
            if crate::personality::abi::classify(&src.head) != crate::personality::abi::Kind::MachO {
                crate::kprintln!("[exec] {}: dynamic linker {} is not a Mach-O file: ENOEXEC", exec_path, path);
                return Err(ElfError::UnsupportedType);
            }
            let (doff, dimg) = parse(&src, macho::MH_DYLINKER, path)?;
            let span = dimg.max_vmaddr - dimg.min_vmaddr;
            let base = mm.mmap(0, span, 0, false, false, false, Backing::Anon).map_err(|_| ElfError::AllocationFailed)?;
            let dslide = macho::slide_for(dimg.min_vmaddr, base);
            map_image(&mut mm, &src, doff, &dimg, dslide, path)?;
            (dimg.entry_vmaddr().wrapping_add(dslide), Some(path.clone()))
        }
        None => match img.entry {
            macho::Entry::Thread { rip } => (rip.wrapping_add(slide), None),
            macho::Entry::Main { .. } => return Err(ElfError::UnsupportedType),
        },
    };

    // apple[]: what libSystem and dyld read (XNU's exec_add_apple_strings)
    let tid = crate::compat::linux::proc::current_ids().0;
    let mut apple: Vec<Vec<u8>> = Vec::new();
    apple.push(format!("executable_path={}", exec_path).into_bytes());
    let mut s = Vec::from(&b"ptr_munge="[..]);
    m::hex(&mut s, entropy());
    apple.push(s);
    let mut s = Vec::from(&b"main_stack="[..]);
    for (i, v) in [m::STACK_TOP, size, stack_base, size].iter().enumerate() {
        if i > 0 {
            s.push(b',');
        }
        m::hex(&mut s, *v);
    }
    apple.push(s);
    let mut s = Vec::from(&b"stack_guard="[..]);
    m::hex(&mut s, entropy() & !0xFF); // (a zero low byte stops string overruns)
    apple.push(s);
    let mut s = Vec::from(&b"malloc_entropy="[..]);
    m::hex(&mut s, entropy());
    s.push(b',');
    m::hex(&mut s, entropy());
    apple.push(s);
    let mut s = Vec::from(&b"th_port="[..]);
    m::hex(&mut s, crate::personality::mach_traps::thread_port(tid) as u64);
    apple.push(s);
    let argv_b: Vec<&[u8]> = argv.iter().map(|a| a.as_bytes()).collect();
    let envp_b: Vec<&[u8]> = envp.iter().filter(|e| !(secure && e.starts_with("DYLD_"))).map(|e| e.as_bytes()).collect();
    let apple_b: Vec<&[u8]> = apple.iter().map(|a| a.as_slice()).collect();
    let (sp, block, args) = m::initial_stack(m::STACK_TOP, dyld.as_ref().map(|_| mh), exec_path.as_bytes(), &argv_b, &envp_b, &apple_b);
    if m::STACK_TOP - sp > size / 2 {
        return Err(ElfError::AllocationFailed); // (E2BIG territory: the caller limits it first)
    }
    mm.write_bytes(sp, &block).map_err(|_| ElfError::AllocationFailed)?;
    mm.args = args;
    crate::personality::macos::set_secure_exec(crate::compat::linux::proc::current_ids().1, secure);
    crate::personality::mac_thread::on_exec(crate::compat::linux::proc::current_ids().1); // wave15 GN: libpthread registers again
    crate::personality::mac_workq::on_exit(crate::compat::linux::proc::current_ids().1); // wave15 GO: no workqueue after exec
    Ok(LinuxExecImage { mm, entry, rsp: sp, pers: crate::task::TaskPersonality::MacOs, rdi: 0 })
}
