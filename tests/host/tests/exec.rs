//! Tests for the Linux `execve` loader in `src/task/exec.rs`: segment
//! mapping into a real `Mm` (protections, .bss zeroing, PIE bias), the
//! dynamic linker, the 8 MiB stack, and the initial stack the C library
//! starts from (argc/argv/envp/auxv).
//!
//! Everything runs on the real address-space code (see tests/vm.rs) backed
//! by the shared frame pool, so the tests read the new process's memory
//! through its own page tables.

mod common;

use common::elf::*;
use hydra_hosttests::compat::linux::types::{
    AT_BASE, AT_CLKTCK, AT_EGID, AT_ENTRY, AT_EUID, AT_EXECFN, AT_GID, AT_HWCAP, AT_NULL, AT_PAGESZ, AT_PHDR,
    AT_PHENT, AT_PHNUM, AT_PLATFORM, AT_RANDOM, AT_SECURE, AT_SYSINFO_EHDR, AT_UID,
};
use hydra_hosttests::fake;
use hydra_hosttests::memory::frame_allocator::FRAME_ALLOCATOR;
use hydra_hosttests::memory::vm::*;
use hydra_hosttests::task::elf::ElfError;
use hydra_hosttests::task::exec::*;
use hydra_hosttests::task::TaskPersonality;

const P: u64 = PAGE_SIZE;
const PF_X: u32 = 1;
const PF_W: u32 = 2;
const PF_R: u32 = 4;
const INTERP: &str = "/lib64/ld-linux-x86-64.so.2";

fn used() -> u64 {
    FRAME_ALLOCATOR.lock().allocated_memory()
}

/// Run `f` with exclusive use of the frame pool; check nothing leaks.
fn isolated(f: impl FnOnce()) {
    let _g = common::serial();
    common::global_frames();
    fake::reset();
    warm_vdso();
    let before = used();
    f();
    assert_eq!(used(), before, "frames leaked by this exec");
}

/// The vDSO's pages are made once, on first use, and kept for good (as at
/// boot): make them before measuring, so no test is blamed for them.
fn warm_vdso() {
    let mut mm = Mm::new().unwrap();
    let _ = hydra_hosttests::arch::vdso::map(&mut mm);
}

fn src(bytes: Vec<u8>) -> ElfSource {
    ElfSource::from_bytes(bytes.into_boxed_slice())
}

const USER: ExecCreds = ExecCreds { uid: 1000, gid: 1000, euid: 1000, egid: 1000, secure: false };

fn no_files(_: &str) -> Option<ElfSource> {
    None
}

/// Static PIE: text (R+X) with headers at 0, data (R+W) at 0x2000 whose
/// file part ends mid-page and is followed by .bss. The file bytes after the
/// data segment are non-zero, so .bss zeroing is observable.
fn static_pie() -> Elf {
    Elf::new(
        ET_DYN,
        0x100,
        &[
            load_with(PF_R | PF_X, 0, 0, 0x1000, 0x1000),
            load_with(PF_R | PF_W, 0x1000, 0x2000, 0x80, 0x3000),
            Ph { ty: PT_GNU_STACK, flags: PF_R | PF_W, offset: 0, vaddr: 0, filesz: 0, memsz: 0 },
        ],
        0x2000,
    )
    .put(0x100, b"TEXT")
    .put(0x1000, &[0xDD; 0x80])
    .put(0x1080, &[0xEE; 0xF80]) // file bytes past p_filesz: must not leak into .bss
}

fn dynamic_pie() -> Elf {
    let mut path = INTERP.as_bytes().to_vec();
    path.push(0);
    Elf::new(
        ET_DYN,
        0x200,
        &[
            Ph { ty: PT_PHDR, flags: PF_R, offset: 64, vaddr: 64, filesz: 56 * 3, memsz: 56 * 3 },
            Ph { ty: PT_INTERP, flags: PF_R, offset: 0x800, vaddr: 0x800, filesz: path.len() as u64, memsz: path.len() as u64 },
            load_with(PF_R | PF_X, 0, 0, 0x1000, 0x1000),
        ],
        0x1000,
    )
    .put(0x800, &path)
}

fn ld_so() -> Vec<u8> {
    Elf::new(ET_DYN, 0x400, &[load_with(PF_R | PF_X, 0, 0, 0x800, 0x2000)], 0x800).put(0x400, b"LDSO").bytes
}

// --------------------------------------------------------- stack reading

fn peek(mm: &mut Mm, addr: u64, len: usize) -> Vec<u8> {
    (0..len as u64)
        .map(|i| {
            let phys = mm.translate(addr + i).expect("stack page not present");
            unsafe { *(phys.as_u64() as *const u8) }
        })
        .collect()
}

fn word(mm: &mut Mm, addr: u64) -> u64 {
    u64::from_le_bytes(peek(mm, addr, 8).try_into().unwrap())
}

fn cstr(mm: &mut Mm, addr: u64) -> String {
    let mut out = Vec::new();
    let mut a = addr;
    loop {
        let b = peek(mm, a, 1)[0];
        if b == 0 {
            break;
        }
        out.push(b);
        a += 1;
    }
    String::from_utf8(out).unwrap()
}

struct Stack {
    argv: Vec<String>,
    envp: Vec<String>,
    auxv: Vec<(u64, u64)>,
}

fn stack(img: &mut LinuxExecImage) -> Stack {
    let mm = &mut img.mm;
    let sp = img.rsp;
    let argc = word(mm, sp);
    let mut at = sp + 8;
    let mut argv = Vec::new();
    for _ in 0..argc {
        let p = word(mm, at);
        argv.push(cstr(mm, p));
        at += 8;
    }
    assert_eq!(word(mm, at), 0, "argv NULL");
    at += 8;
    let mut envp = Vec::new();
    while word(mm, at) != 0 {
        let p = word(mm, at);
        envp.push(cstr(mm, p));
        at += 8;
    }
    at += 8;
    let mut auxv = Vec::new();
    loop {
        let (k, v) = (word(mm, at), word(mm, at + 8));
        auxv.push((k, v));
        at += 16;
        if k == AT_NULL {
            break;
        }
    }
    Stack { argv, envp, auxv }
}

fn aux(s: &Stack, key: u64) -> u64 {
    s.auxv.iter().find(|(k, _)| *k == key).unwrap_or_else(|| panic!("auxv {key} missing")).1
}

fn exec(bytes: Vec<u8>, argv: &[&str], envp: &[&str]) -> LinuxExecImage {
    load_linux_exec(src(bytes), TaskPersonality::Linux, "/usr/bin/app", argv, envp, USER, &no_files).unwrap()
}

// ------------------------------------------------------------- segments

#[test]
fn static_pie_is_mapped_in_the_mmap_area_with_segment_protections() {
    isolated(|| {
        let img = exec(static_pie().bytes, &["app"], &[]);
        // w31-q: a PIE without an interpreter (static PIE, or ld.so run directly: Proton's
        // wine-preloader) goes where mmap puts it, not at PIE_BASE (Linux's binfmt_elf)
        let base = img.entry - 0x100;
        assert!(base > PIE_BASE && base % P == 0, "static PIE at {base:#x}");
        let text = img.mm.find_vma(base).unwrap();
        assert_eq!((text.start, text.end, text.prot), (base, base + P, PROT_READ | PROT_EXEC));
        assert_eq!(text.name.as_deref(), Some("/usr/bin/app"), "/proc/<pid>/maps shows the path");
        assert!(img.mm.find_vma(base + P).map_or(true, |v| v.prot == 0), "gap between segments stays inaccessible (the span's reservation, as for ld.so)");
        let data = img.mm.find_vma(base + 0x2000).unwrap();
        assert_eq!(data.prot, PROT_READ | PROT_WRITE);
        assert_eq!(img.mm.find_vma(base + 0x4FFF).unwrap().prot, PROT_READ | PROT_WRITE, ".bss pages");
        assert!(img.mm.find_vma(base + 0x5000).is_none());
    });
}

#[test]
fn text_comes_from_the_file() {
    isolated(|| {
        let mut img = exec(static_pie().bytes, &["app"], &[]);
        let base = img.entry - 0x100;
        img.mm.handle_fault(base, false, true).unwrap();
        assert_eq!(peek(&mut img.mm, base + 0x100, 4), b"TEXT");
        assert_eq!(peek(&mut img.mm, base, 4), b"\x7fELF");
    });
}

#[test]
fn bss_is_zero_including_the_tail_of_the_last_file_page() {
    isolated(|| {
        let mut img = exec(static_pie().bytes, &["app"], &[]);
        let data = img.entry - 0x100 + 0x2000;
        img.mm.prefault(data, 0x3000, false).unwrap();
        assert_eq!(peek(&mut img.mm, data, 0x80), vec![0xDD; 0x80], "initialised data");
        let tail = peek(&mut img.mm, data + 0x80, (P - 0x80) as usize);
        assert!(tail.iter().all(|&b| b == 0), "file bytes after p_filesz must read as zero");
        assert!(peek(&mut img.mm, data + P, (2 * P) as usize).iter().all(|&b| b == 0));
    });
}

#[test]
fn brk_of_a_static_pie_is_at_pie_base() {
    isolated(|| {
        let img = exec(static_pie().bytes, &["app"], &[]);
        // w31-q review: a static PIE's heap is at PIE_BASE (Linux: ELF_ET_DYN_BASE), not
        // after the image just below the stack
        assert!(img.entry - 0x100 > PIE_BASE);
        assert_eq!((img.mm.brk_start, img.mm.brk), (PIE_BASE, PIE_BASE));
    });
}

#[test]
fn fixed_address_executable_in_the_low_window() {
    isolated(|| {
        let exe = Elf::new(ET_EXEC, 0x40_0100, &[load_with(PF_R | PF_X, 0, 0x40_0000, 0x200, 0x200)], 0x200);
        let mut img = exec(exe.bytes, &["app"], &[]);
        assert_eq!(img.entry, 0x40_0100, "no bias for ET_EXEC");
        let s = stack(&mut img);
        assert_eq!(aux(&s, AT_PHDR), 0x40_0040, "program headers found through the segment that maps them");
        assert_eq!(aux(&s, AT_BASE), 0);
    });
}

#[test]
fn kernel_addresses_are_refused() {
    isolated(|| {
        let exe = Elf::new(ET_EXEC, 0xFFFF_8000_0000_0100, &[load(0, 0xFFFF_8000_0000_0000, 0x100, 0x100)], 0x100);
        assert!(!is_vm_loadable(&exe.bytes));
        let r = load_linux_exec(src(exe.bytes), TaskPersonality::Linux, "/x", &[], &[], USER, &no_files);
        assert_eq!(r.err(), Some(ElfError::AllocationFailed));
    });
}

#[test]
fn is_vm_loadable_classification() {
    assert!(is_vm_loadable(&static_pie().bytes));
    let low = Elf::new(ET_EXEC, 0x40_0000, &[load(0, 0x40_0000, 0x100, 0x100)], 0x100);
    assert!(is_vm_loadable(&low.bytes));
    assert!(!is_vm_loadable(b"#!/bin/sh\n"));
}

#[test]
fn malformed_executables() {
    isolated(|| {
        let r = |b: Vec<u8>| load_linux_exec(src(b), TaskPersonality::Linux, "/x", &[], &[], USER, &no_files).err();
        assert_eq!(r(b"\x7fELF".to_vec()), Some(ElfError::BufferTooSmall));
        let no_load = Elf::new(ET_DYN, 0, &[Ph { ty: PT_PHDR, flags: 4, offset: 64, vaddr: 64, filesz: 56, memsz: 56 }], 0x100);
        assert_eq!(r(no_load.bytes), Some(ElfError::NoLoadableSegments));
        let past_eof = Elf::new(ET_DYN, 0, &[load(0x100, 0, 0x1000, 0x1000)], 0x200);
        assert_eq!(r(past_eof.bytes), Some(ElfError::SegmentOutOfBounds));
    });
}

#[test]
fn crafted_huge_vaddr_fails_cleanly() {
    isolated(|| {
        let exe = Elf::new(ET_DYN, 0, &[load(0, u64::MAX - 0x100, 0x100, 0x1000)], 0x200);
        let r = std::panic::catch_unwind(|| load_linux_exec(src(exe.bytes), TaskPersonality::Linux, "/x", &[], &[], USER, &no_files).err());
        assert!(matches!(r, Ok(Some(_))), "expected an ElfError, not a panic or success");
    });
}

#[test]
fn segment_with_filesz_above_memsz_is_rejected() {
    // Linux: p_filesz > p_memsz is -EINVAL.
    isolated(|| {
        let exe = Elf::new(ET_DYN, 0, &[load_with(PF_R | PF_W, 0, 0, 0x2000, 0x1000)], 0x2000);
        let r = std::panic::catch_unwind(|| load_linux_exec(src(exe.bytes), TaskPersonality::Linux, "/x", &[], &[], USER, &no_files).err());
        assert!(matches!(r, Ok(Some(_))), "expected an ElfError");
    });
}

// ------------------------------------------------------------------ stack

#[test]
fn stack_area_is_8_mib_read_write_and_named() {
    isolated(|| {
        let img = exec(static_pie().bytes, &["app"], &[]);
        let v = img.mm.find_vma(STACK_TOP - 1).unwrap();
        assert_eq!((v.start, v.end), (STACK_TOP - STACK_SIZE, STACK_TOP));
        assert_eq!(v.prot, PROT_READ | PROT_WRITE, "PT_GNU_STACK without PF_X: no exec");
        assert_eq!(v.name.as_deref(), Some("[stack]"));
        assert!(img.rsp < STACK_TOP && img.rsp > STACK_TOP - P, "initial frame sits in the top page");
    });
}

#[test]
fn executable_stack_when_requested() {
    isolated(|| {
        let exe = Elf::new(
            ET_DYN,
            0,
            &[load(0, 0, 0x100, 0x100), Ph { ty: PT_GNU_STACK, flags: PF_R | PF_W | PF_X, offset: 0, vaddr: 0, filesz: 0, memsz: 0 }],
            0x100,
        );
        let img = exec(exe.bytes, &[], &[]);
        assert_ne!(img.mm.find_vma(STACK_TOP - 1).unwrap().prot & PROT_EXEC, 0);
    });
}

#[test]
fn initial_stack_layout() {
    isolated(|| {
        let mut img = exec(static_pie().bytes, &["app", "-v", ""], &["HOME=/root", "LANG=C.UTF-8"]);
        assert_eq!(img.rsp % 16, 0, "ABI: rsp 16-byte aligned at entry, argc at rsp");
        let s = stack(&mut img);
        assert_eq!(s.argv, vec!["app", "-v", ""]);
        assert_eq!(s.envp, vec!["HOME=/root", "LANG=C.UTF-8"], "exactly the caller's environment");
        assert_eq!(s.auxv.last(), Some(&(AT_NULL, 0)));
    });
}

#[test]
fn auxiliary_vector() {
    isolated(|| {
        let mut img = exec(static_pie().bytes, &["app"], &[]);
        let base = img.entry - 0x100;
        let s = stack(&mut img);
        assert_eq!(aux(&s, AT_PAGESZ), 4096);
        assert_eq!(aux(&s, AT_CLKTCK), 100);
        assert_eq!(aux(&s, AT_PHENT), 56);
        assert_eq!(aux(&s, AT_PHNUM), 3);
        assert_eq!(aux(&s, AT_PHDR), base + 64);
        assert_eq!(aux(&s, AT_ENTRY), base + 0x100);
        assert_eq!(aux(&s, AT_BASE), 0, "static: no interpreter");
        assert_eq!((aux(&s, AT_UID), aux(&s, AT_EUID), aux(&s, AT_GID), aux(&s, AT_EGID)), (1000, 1000, 1000, 1000));
        assert_eq!(aux(&s, AT_SECURE), 0);
        assert_ne!(aux(&s, AT_HWCAP) & (1 << 25), 0, "CPUID.1:EDX (SSE) reported");
        let execfn = aux(&s, AT_EXECFN);
        assert_eq!(cstr(&mut img.mm, execfn), "/usr/bin/app");
        let platform = aux(&s, AT_PLATFORM);
        assert_eq!(cstr(&mut img.mm, platform), "x86_64");
        let random = aux(&s, AT_RANDOM);
        assert!(random > img.rsp && random + 16 <= STACK_TOP, "AT_RANDOM bytes live on the stack");
        let bytes = peek(&mut img.mm, random, 16);
        assert!(bytes.iter().any(|&b| b != bytes[0]), "16 random bytes, not a constant fill");
    });
}

#[test]
fn auxv_is_saved_for_proc_self_auxv() {
    isolated(|| {
        let mut img = exec(static_pie().bytes, &["app"], &[]);
        let s = stack(&mut img);
        let mut expected = Vec::new();
        for (k, v) in &s.auxv {
            expected.extend_from_slice(&k.to_le_bytes());
            expected.extend_from_slice(&v.to_le_bytes());
        }
        assert_eq!(img.mm.auxv, expected);
    });
}

#[test]
fn secure_mode_for_set_id_programs() {
    isolated(|| {
        let cases = [
            (ExecCreds { euid: 0, ..USER }, 1),
            (ExecCreds { egid: 0, ..USER }, 1),
            (ExecCreds { secure: true, ..USER }, 1),
            (USER, 0),
        ];
        for (creds, want) in cases {
            let mut img = load_linux_exec(src(static_pie().bytes), TaskPersonality::Linux, "/x", &["x"], &[], creds, &no_files).unwrap();
            assert_eq!(aux(&stack(&mut img), AT_SECURE), want);
            assert_eq!(aux(&stack(&mut img), AT_EUID), creds.euid as u64);
        }
    });
}

#[test]
fn stack_alignment_for_any_number_of_strings() {
    isolated(|| {
        for n in 0..7 {
            let args: Vec<String> = (0..n).map(|i| "a".repeat(i * 5 + 1)).collect();
            let refs: Vec<&str> = args.iter().map(String::as_str).collect();
            let mut img = exec(static_pie().bytes, &refs, &refs[..n / 2]);
            assert_eq!(img.rsp % 16, 0, "{n} arguments");
            assert_eq!(stack(&mut img).argv, args);
        }
    });
}

#[test]
fn large_environment() {
    isolated(|| {
        let env: Vec<String> = (0..500).map(|i| format!("VAR_{i}={}", "x".repeat(i % 40))).collect();
        let refs: Vec<&str> = env.iter().map(String::as_str).collect();
        let mut img = exec(static_pie().bytes, &["app"], &refs);
        assert_eq!(stack(&mut img).envp, env, "spills over several stack pages");
    });
}

// ----------------------------------------------------------- interpreter

#[test]
fn dynamic_executable_starts_in_the_interpreter() {
    isolated(|| {
        let ld = ld_so();
        let read = |p: &str| (p == INTERP).then(|| src(ld.clone()));
        let mut img = load_linux_exec(src(dynamic_pie().bytes), TaskPersonality::Linux, "/usr/bin/app", &["app"], &[], USER, &read).unwrap();
        let s = stack(&mut img);
        let base = aux(&s, AT_BASE);
        assert_ne!(base, 0);
        assert_eq!(base % P, 0);
        assert!(base < MMAP_TOP && base >= USER_SPACE_START, "placed by the mmap allocator");
        assert_eq!(img.entry, base + 0x400, "process starts in ld.so");
        assert_eq!(aux(&s, AT_ENTRY), PIE_BASE + 0x200, "ld.so learns where the program starts");
        assert_eq!(aux(&s, AT_PHDR), PIE_BASE + 64, "from PT_PHDR");
        assert_eq!(aux(&s, AT_PHNUM), 3, "the program's headers, not ld.so's");
        img.mm.handle_fault(base + 0x400, false, true).unwrap();
        assert_eq!(peek(&mut img.mm, base + 0x400, 4), b"LDSO");
        let ld_vma = img.mm.find_vma(base).unwrap();
        assert_eq!(ld_vma.name.as_deref(), Some(INTERP));
        assert_eq!(img.mm.find_vma(base + P).unwrap().prot, PROT_READ | PROT_EXEC, "ld.so .bss part of its span");
    });
}

// w21-p begin
/// A dynamic PIE whose `PT_INTERP` (offset `at`, `filesz` bytes) holds `bytes`, in a file
/// of `len` bytes.
fn interp_at(at: u64, filesz: u64, bytes: &[u8], len: usize) -> Vec<u8> {
    Elf::new(
        ET_DYN,
        0x200,
        &[
            Ph { ty: PT_PHDR, flags: PF_R, offset: 64, vaddr: 64, filesz: 56 * 3, memsz: 56 * 3 },
            load_with(PF_R | PF_X, 0, 0, 0x1000, 0x1000),
            Ph { ty: PT_INTERP, flags: PF_R, offset: at, vaddr: at, filesz, memsz: filesz },
        ],
        len,
    )
    .put(at as usize, bytes)
    .bytes
}

fn nul_path() -> Vec<u8> {
    let mut path = INTERP.as_bytes().to_vec();
    path.push(0);
    path
}

/// Loads `prog` with ld.so available; `Ok(entry - AT_BASE)` or the loader's error.
fn load_with_ld(prog: Vec<u8>) -> Result<u64, ElfError> {
    let ld = ld_so();
    let read = |p: &str| (p == INTERP).then(|| src(ld.clone()));
    let mut img = load_linux_exec(src(prog), TaskPersonality::Linux, "/usr/bin/big", &["big"], &[], USER, &read)?;
    let st = stack(&mut img);
    let base = aux(&st, AT_BASE);
    assert_ne!(base, 0, "the interpreter is mapped");
    Ok(img.entry - base)
}

/// A program whose `PT_INTERP` path lies past the leading 64 KiB the loader keeps (as in
/// Antigravity's 370 MB `agy`): it still starts in the interpreter.
#[test]
fn interpreter_path_past_the_leading_bytes_is_read() {
    isolated(|| {
        let path = nul_path();
        let prog = interp_at(0x11000, path.len() as u64, &path, 0x12000);
        assert_eq!(src(prog.clone()).far_interp, Some(Ok(INTERP.to_string())));
        assert_eq!(load_with_ld(prog), Ok(0x400), "process starts in ld.so");
        // a path within the leading bytes is not repeated here
        assert_eq!(src(dynamic_pie().bytes).far_interp, None);
        assert_eq!(hydra_hosttests::task::exec::far_interp(&dynamic_pie().bytes), None);
    });
}

/// Review 1 M1: a path that starts in the head and runs past its end is read whole, not
/// cut at the head's end.
#[test]
fn interpreter_path_straddling_the_head_end_is_read_whole() {
    isolated(|| {
        let path = nul_path();
        let at = 0x10000 - 10;
        let prog = interp_at(at, path.len() as u64, &path, 0x12000);
        assert_eq!(hydra_hosttests::task::exec::far_interp(&prog[..0x10000]), Some((at, path.len() as u64)));
        assert_eq!(src(prog.clone()).far_interp, Some(Ok(INTERP.to_string())));
        assert_eq!(load_with_ld(prog), Ok(0x400));
    });
}

/// Review 1 L1: Linux's rules for the path: at most 4096 bytes, the last a NUL, the file
/// long enough; else ENOEXEC (any error but InterpreterNotFound/AllocationFailed).
#[test]
fn malformed_interpreter_paths_are_refused() {
    isolated(|| {
        let path = nul_path();
        let no_nul = INTERP.as_bytes();
        // far: too long, no NUL, file too short
        let r = load_with_ld(interp_at(0x11000, 5000, &path, 0x13000));
        assert_eq!(r, Err(ElfError::SegmentOutOfBounds), "filesz > 4096");
        let r = load_with_ld(interp_at(0x11000, no_nul.len() as u64, no_nul, 0x12000));
        assert_eq!(r, Err(ElfError::SegmentOutOfBounds), "no NUL (far)");
        let r = load_with_ld(interp_at(0x11000, 0x2000, &path, 0x12000));
        assert_eq!(r, Err(ElfError::SegmentOutOfBounds), "file shorter than the segment");
        // within the head: no NUL
        let r = load_with_ld(interp_at(0x800, no_nul.len() as u64, no_nul, 0x1000));
        assert_eq!(r, Err(ElfError::SegmentOutOfBounds), "no NUL (head)");
        // a well-formed one in the head still works
        assert_eq!(load_with_ld(interp_at(0x800, path.len() as u64, &path, 0x1000)), Ok(0x400));
    });
}

/// Review 1 L2: the file read of a far path (`mm::inode_source`'s use): a failed or short
/// read is an error (the exec fails with it), not a static program.
#[test]
fn far_interpreter_read_errors_fail() {
    use hydra_hosttests::task::exec::load_far_interp;
    let path = nul_path();
    let prog = interp_at(0x11000, path.len() as u64, &path, 0x12000);
    let head = &prog[..0x10000];
    assert_eq!(load_far_interp(head, &mut |_, _| Err(-5)), Err(-5), "the read's error");
    assert_eq!(load_far_interp(head, &mut |_, l| Ok(vec![b'/'; l as usize - 1])), Err(-hydra_hosttests::compat::linux::types::EIO), "short read: -EIO (negative, as the read's errors)");
    let ok = load_far_interp(head, &mut |o, l| Ok(prog[o as usize..(o + l) as usize].to_vec()));
    assert_eq!(ok, Ok(Some(Ok(INTERP.to_string()))));
    // nothing past the head: nothing read
    assert_eq!(load_far_interp(&dynamic_pie().bytes, &mut |_, _| panic!("no read")), Ok(None));
}

/// Review 2 L-B: of two `PT_INTERP`s, the first counts, whether it is in the head and the
/// second past it, or the other way round.
#[test]
fn the_first_interpreter_counts() {
    isolated(|| {
        let path = nul_path();
        let other = b"/other/ld.so\0";
        let two = |first: (u64, &[u8]), second: (u64, &[u8])| {
            Elf::new(
                ET_DYN,
                0x200,
                &[
                    Ph { ty: PT_PHDR, flags: PF_R, offset: 64, vaddr: 64, filesz: 56 * 4, memsz: 56 * 4 },
                    load_with(PF_R | PF_X, 0, 0, 0x1000, 0x1000),
                    Ph { ty: PT_INTERP, flags: PF_R, offset: first.0, vaddr: first.0, filesz: first.1.len() as u64, memsz: first.1.len() as u64 },
                    Ph { ty: PT_INTERP, flags: PF_R, offset: second.0, vaddr: second.0, filesz: second.1.len() as u64, memsz: second.1.len() as u64 },
                ],
                0x12000,
            )
            .put(first.0 as usize, first.1)
            .put(second.0 as usize, second.1)
            .bytes
        };
        // only INTERP is found: the other path would fail with InterpreterNotFound
        assert_eq!(load_with_ld(two((0x800, &path), (0x11000, other))), Ok(0x400), "head first");
        assert_eq!(load_with_ld(two((0x11000, &path), (0x800, other))), Ok(0x400), "far first");
        assert_eq!(load_with_ld(two((0x800, other), (0x11000, &path))), Err(ElfError::InterpreterNotFound));
        assert_eq!(load_with_ld(two((0x11000, other), (0x800, &path))), Err(ElfError::InterpreterNotFound));
    });
}
// w21-p end

#[test]
fn interpreter_path_is_looked_up_verbatim() {
    isolated(|| {
        let mut asked = std::cell::RefCell::new(Vec::new());
        let read = |p: &str| {
            asked.borrow_mut().push(p.to_string());
            None
        };
        let r = load_linux_exec(src(dynamic_pie().bytes), TaskPersonality::Linux, "/x", &[], &[], USER, &read);
        assert_eq!(r.err(), Some(ElfError::InterpreterNotFound));
        assert_eq!(asked.get_mut().as_slice(), [INTERP.to_string()]);
    });
}

#[test]
fn broken_interpreter_is_an_error() {
    isolated(|| {
        // Long enough to pass the size check, so the magic is what fails.
        let read = |_: &str| Some(src([&b"#!/bin/sh\n"[..], &[b' '; 100]].concat()));
        let r = load_linux_exec(src(dynamic_pie().bytes), TaskPersonality::Linux, "/x", &[], &[], USER, &read);
        assert_eq!(r.err(), Some(ElfError::InvalidMagic));
    });
}

// ------------------------------------------------------------ ElfSource

#[test]
fn elf_source_keeps_a_64k_head() {
    isolated(|| {
        let big = src(vec![1u8; 100_000]);
        assert_eq!((big.head.len(), big.len), (65_536, 100_000));
        let small = src(vec![2u8; 10]);
        assert_eq!((small.head.len(), small.len), (10, 10));
    });
}

#[test]
fn program_headers_beyond_the_64k_head_are_not_seen() {
    // The loader parses only the first 64 KiB, as Linux reads only the first page or so:
    // a valid file whose program headers sit past the head is reported, not misread.
    isolated(|| {
        let mut exe = static_pie().bytes;
        exe.resize(70_000, 0);
        let headers = exe[64..64 + 3 * 56].to_vec();
        exe[66_000..66_000 + headers.len()].copy_from_slice(&headers);
        exe[32..40].copy_from_slice(&66_000u64.to_le_bytes());
        let r = load_linux_exec(src(exe), TaskPersonality::Linux, "/x", &[], &[], USER, &no_files);
        assert_eq!(r.err(), Some(ElfError::ProgramHeaderOutOfBounds));
    });
}

// ------------------------------------------------------------------ vDSO

#[test]
fn the_vdso_is_mapped_and_announced_in_the_auxiliary_vector() {
    isolated(|| {
        let mut img = exec(static_pie().bytes, &["app"], &[]);
        let vdso = aux(&stack(&mut img), AT_SYSINFO_EHDR);
        assert!(vdso >= USER_SPACE_START && vdso < MMAP_TOP, "{vdso:#x}");
        let code = img.mm.find_vma(vdso).unwrap();
        assert_eq!((code.prot, code.shared, code.name.as_deref()), (PROT_READ | PROT_EXEC, false, Some("[vdso]")), "private, as Linux's r-xp");
        let vvar = img.mm.find_vma(vdso - P).unwrap();
        assert_eq!((vvar.prot, vvar.shared, vvar.may_write, vvar.name.as_deref()), (PROT_READ, true, false, Some("[vvar]")), "the data page just below, shared and never writable");
        img.mm.prefault(vdso, P, false).unwrap();
        assert_eq!(peek(&mut img.mm, vdso, 4), b"\x7fELF", "AT_SYSINFO_EHDR points at the vDSO's ELF header");
    });
}

#[test]
fn the_vvar_page_carries_the_clock() {
    isolated(|| {
        let mut img = exec(static_pie().bytes, &["app"], &[]);
        let vdso = aux(&stack(&mut img), AT_SYSINFO_EHDR);
        img.mm.prefault(vdso - P, P, false).unwrap();
        let vvar = peek(&mut img.mm, vdso - P, 48);
        let word = |i: usize| u64::from_le_bytes(vvar[i * 8..i * 8 + 8].try_into().unwrap());
        assert_eq!(word(0) % 2, 0, "sequence count even: not in the middle of an update");
        assert_eq!(word(5) as i64, 1_767_225_600 * 1_000_000_000, "wall_ns: the clock's boot time");
    });
}

#[test]
fn every_process_shares_one_copy_of_the_vdso() {
    isolated(|| {
        let mut a = exec(static_pie().bytes, &["a"], &[]);
        let mut b = exec(static_pie().bytes, &["b"], &[]);
        let (va, vb) = (aux(&stack(&mut a), AT_SYSINFO_EHDR), aux(&stack(&mut b), AT_SYSINFO_EHDR));
        a.mm.prefault(va, P, false).unwrap();
        b.mm.prefault(vb, P, false).unwrap();
        assert_eq!(a.mm.translate(va), b.mm.translate(vb), "same physical page");
    });
}

#[test]
fn one_process_cannot_change_another_processs_vdso() {
    isolated(|| {
        let mut a = exec(static_pie().bytes, &["attacker"], &[]);
        let mut b = exec(static_pie().bytes, &["victim"], &[]);
        let (va, vb) = (aux(&stack(&mut a), AT_SYSINFO_EHDR), aux(&stack(&mut b), AT_SYSINFO_EHDR));
        b.mm.prefault(vb, P, false).unwrap();
        let original = peek(&mut b.mm, vb + 0x100, 4);
        let patched = a.mm.mprotect(va, P, PROT_READ | PROT_WRITE | PROT_EXEC).is_ok() && a.mm.write_bytes(va + 0x100, &[0xCC; 4]).is_ok();
        let seen = peek(&mut b.mm, vb + 0x100, 4);
        if patched {
            let _ = a.mm.write_bytes(va + 0x100, &original); // undo, for the other tests in this binary
        }
        assert_eq!(seen, original, "the attacker's write reached the victim's vDSO code");
    });
}

// ------------------------------------------------- personalities (wave 5)

/// A FreeBSD program (OS/ABI 9) gets FreeBSD's layout: rdi = &argc, rsp = ((stack - 8) &
/// ~15) + 8, FreeBSD's auxiliary vector numbers, the signal trampoline page, no vDSO.
#[test]
fn freebsd_exec_layout() {
    use hydra_hosttests::personality::abi::{freebsd_at as at, FREEBSD_OSRELDATE, FREEBSD_SIGCODE, FREEBSD_SIGCODE_ADDR};
    isolated(|| {
        let mut bytes = static_pie().bytes;
        bytes[7] = 9;
        let mut img = load_linux_exec(src(bytes), TaskPersonality::FreeBsd, "/bin/fb", &["fb", "one"], &["A=1"], USER, &no_files).unwrap();
        assert_eq!(img.pers, TaskPersonality::FreeBsd);
        assert_eq!(img.rdi % 16, 0, "argc 16-byte aligned");
        assert_eq!(img.rsp, ((img.rdi - 8) & !15) + 8, "rsp as after a call");
        assert_eq!(img.rsp % 16, 8);
        img.rsp = img.rdi;
        let s = stack(&mut img);
        assert_eq!(s.argv, ["fb", "one"]);
        assert_eq!(s.envp, ["A=1"]);
        assert_eq!(aux(&s, at::OSRELDATE), FREEBSD_OSRELDATE);
        assert_eq!(aux(&s, at::ARGC), 2);
        assert_eq!(aux(&s, at::ARGV), img.rdi + 8);
        assert_eq!(aux(&s, at::ENVC), 1);
        assert_eq!(aux(&s, at::ENVV), img.rdi + 8 * 4);
        assert_eq!(aux(&s, at::PAGESZ), P);
        assert_eq!(aux(&s, at::BSDFLAGS), 0, "no sigfastblock");
        assert_eq!(cstr(&mut img.mm, aux(&s, at::EXECPATH)), "/bin/fb");
        let ps = aux(&s, at::PS_STRINGS);
        assert_eq!(ps % 8, 0);
        assert_eq!(word(&mut img.mm, ps), img.rdi + 8, "ps_argvstr");
        assert_eq!(word(&mut img.mm, ps + 8), 2, "ps_nargvstr");
        assert_eq!(word(&mut img.mm, ps + 16), img.rdi + 8 * 4, "ps_envstr");
        let sizes = aux(&s, at::PAGESIZES);
        assert_eq!(aux(&s, at::PAGESIZESLEN), 24);
        assert_eq!(word(&mut img.mm, sizes), P);
        // No vDSO: Linux's AT_SYSINFO_EHDR (33) would be AT_FXRNG to FreeBSD
        assert!(s.auxv.iter().all(|(k, _)| *k != AT_SYSINFO_EHDR));
        let vma = img.mm.find_vma(FREEBSD_SIGCODE_ADDR).expect("signal trampoline mapped");
        assert_eq!(vma.prot, PROT_READ | PROT_EXEC);
        img.mm.handle_fault(FREEBSD_SIGCODE_ADDR, false, true).unwrap();
        assert_eq!(peek(&mut img.mm, FREEBSD_SIGCODE_ADDR, FREEBSD_SIGCODE.len()), FREEBSD_SIGCODE);
    });
}

/// A Linux program keeps Linux's entry: rdi = 0, rsp at argc.
#[test]
fn linux_exec_entry_unchanged() {
    isolated(|| {
        let img = exec(static_pie().bytes, &["app"], &[]);
        assert_eq!(img.pers, TaskPersonality::Linux);
        assert_eq!(img.rdi, 0);
        assert_eq!(img.rsp % 16, 0);
    });
}

/// A program and its interpreter must be of the same system.
#[test]
fn interpreter_must_have_the_programs_personality() {
    isolated(|| {
        let ld = ld_so();
        let read = |p: &str| (p == INTERP).then(|| src(ld.clone()));
        // A FreeBSD-marked program with a Linux ld.so
        let mut b = dynamic_pie().bytes;
        b[7] = 9;
        let r = load_linux_exec(src(b), TaskPersonality::FreeBsd, "/x", &[], &[], USER, &read);
        assert_eq!(r.err(), Some(ElfError::UnsupportedType));
        // A Linux program with a FreeBSD-marked interpreter
        let mut fb_ld = ld_so();
        fb_ld[7] = 9;
        let read_fb = |p: &str| (p == INTERP).then(|| src(fb_ld.clone()));
        let r = load_linux_exec(src(dynamic_pie().bytes), TaskPersonality::Linux, "/x", &[], &[], USER, &read_fb);
        assert_eq!(r.err(), Some(ElfError::UnsupportedType));
        // Both FreeBSD: loads
        let mut b = dynamic_pie().bytes;
        b[7] = 9;
        assert!(load_linux_exec(src(b), TaskPersonality::FreeBsd, "/x", &[], &[], USER, &read_fb).is_ok());
    });
}
