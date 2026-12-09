//! The macOS call classes, flag and signal translation, structure layouts, the commpage and
//! the initial stack (`src/personality/mac_abi.rs`), and the name table (`mac_names.rs`).
use crate::personality::mac_abi::*;
use crate::personality::mac_names;
use alloc::vec::Vec;

#[test]
fn call_classes_decode() {
    assert_eq!(decode(0x200_0004), Some(4), "BSD write");
    assert_eq!(decode(0x200_0000 + 639), Some(639));
    assert_eq!(decode(0x200_0000 + 640), None, "past the BSD table");
    assert_eq!(decode(0x100_001C), Some(MACH_BASE + 28), "mach_task_self_trap (-28)");
    assert_eq!(decode(0x100_0000 + 128), None);
    assert_eq!(decode(0x300_0003), Some(MDEP_BASE + MDEP_SET_CTHREAD_SELF), "thread_fast_set_cthread_self");
    assert_eq!(decode(0x300_0010), None);
    // Class 0 (none), 4 (diagnostics), anything else: ENOSYS
    for rax in [0u64, 4, 0x400_0000, 0x500_0001, 0xFF00_0000] {
        assert_eq!(decode(rax), None, "{rax:#x}");
    }
    // The high 32 bits are ignored, as XNU does
    assert_eq!(decode(0xDEAD_BEEF_0200_0005), Some(5));
    // class_of is decode's inverse
    for idx in 0..MDEP_BASE + MDEP_LEN {
        let (c, n) = class_of(idx);
        assert_eq!(decode((c << 24) | n), Some(idx));
    }
    assert!(BSD_BASE + BSD_LEN <= MACH_BASE && MACH_BASE + MACH_LEN <= MDEP_BASE && MDEP_BASE + MDEP_LEN <= 1024, "inside the 1,024-entry table");
    let mut rax = 0;
    encode_mach(&mut rax, -1);
    assert_eq!(rax, u64::MAX);
}

#[test]
fn errno_map_is_macos() {
    use crate::personality::abi::{bsd_errno, MACOS_ERRNO};
    // macOS numbers: EAGAIN 35, ENOSYS 78, EOPNOTSUPP 102 (Linux has one number for both), ETIMEDOUT 60, ENOTEMPTY 66
    for (linux, mac) in [(1u64, 1u64), (2, 2), (11, 35), (38, 78), (95, 102), (110, 60), (39, 66), (36, 63), (40, 62)] {
        assert_eq!(bsd_errno(&MACOS_ERRNO, linux), mac, "Linux errno {linux}");
    }
}

#[test]
fn flags_translate() {
    assert_eq!(at_fd(-2i64 as u64), -100i64 as u64);
    assert_eq!(at_fd(0xFFFF_FFFE), -100i64 as u64, "a 32-bit -2 too");
    assert_eq!(at_fd(5), 5);
    assert_eq!(at_flags(0x20), 0x100);
    assert_eq!(at_flags(0x80), 0x200);
    assert_eq!(at_flags(0x40), 0x400);
    // O_RDWR|O_CREAT|O_TRUNC|O_CLOEXEC|O_DIRECTORY|O_NONBLOCK|O_APPEND|O_EXCL
    assert_eq!(open_flags(0x2 | 0x200 | 0x400 | 0x100_0000), 0x2 | 0x40 | 0x200 | 0x8_0000);
    assert_eq!(open_flags(0x10_0000 | 0x4 | 0x8 | 0x800), 0x1_0000 | 0x800 | 0x400 | 0x80);
    assert_eq!(open_flags(0x20_0000) & 0x20_0000, 0x20_0000, "O_SYMLINK opens the link (O_PATH)");
    assert_eq!(open_flags(0x1000), 0, "O_SHLOCK has no Linux bit");
    assert_eq!(fl_to_mac(0x2 | 0x800 | 0x400), 0x2 | 0x4 | 0x8);
    assert_eq!(fl_from_mac(0x4 | 0x8 | 0x2), 0x800 | 0x400);
    assert_eq!(fcntl_cmd(50), Fcntl::GetPath);
    assert_eq!(fcntl_cmd(67), Fcntl::Same(1030));
    assert_eq!(fcntl_cmd(3), Fcntl::GetFl);
    assert_eq!(fcntl_cmd(51), Fcntl::Fsync);
    assert_eq!(fcntl_cmd(48), Fcntl::Zero);
    assert_eq!(fcntl_cmd(7), Fcntl::Unknown, "F_GETLK is not translated here");
    // MAP_PRIVATE|MAP_ANON|MAP_FIXED|MAP_JIT
    assert_eq!(mmap_flags(0x2 | 0x1000 | 0x10 | 0x800), (0x2 | 0x20 | 0x10, true));
    assert_eq!(mmap_flags(0x1), (0x1, false));
}

#[test]
fn signals_translate() {
    // SIGUSR1 30 -> 10, SIGCHLD 20 -> 17, SIGBUS 10 -> 7, SIGINFO 29 -> internal 30 (SIGPWR)
    assert_eq!(sig_in(30), Some(10));
    assert_eq!(sig_in(20), Some(17));
    assert_eq!(sig_in(10), Some(7));
    assert_eq!(sig_in(0), None);
    assert_eq!(sig_in(32), None, "macOS has 31 signals");
    for s in 1..=31u64 {
        let i = sig_in(s).unwrap();
        assert_eq!(sig_out(i) as u64, s, "signal {s} round trip");
    }
    assert_eq!(sig_out(34), 0, "real-time signals do not exist on macOS");
    for m in [0u32, 1, 0x8000_0000 >> 1, 0x7FFF_FFFF, 0x1234_5678 & 0x7FFF_FFFF] {
        assert_eq!(mask_to_mac(mask_from_mac(m)), m, "{m:#x}");
    }
    assert_eq!(mask_from_mac(1 << 29), 1 << 9, "SIGUSR1");
    assert_eq!(mask_to_mac(1 << 40), 0);
    assert_eq!(sigprocmask_how(1), Some(0));
    assert_eq!(sigprocmask_how(3), Some(2));
    assert_eq!(sigprocmask_how(0), None);
    for (m, _) in SA_FLAGS {
        assert_eq!(sa_flags_out(sa_flags_in(m)), m);
    }
    assert_eq!(sa_flags_in(0x40 | 0x2), 0x4 | 0x1000_0000);
}

fn put64(b: &mut [u8], o: usize, v: u64) {
    b[o..o + 8].copy_from_slice(&v.to_le_bytes());
}
fn put32(b: &mut [u8], o: usize, v: u32) {
    b[o..o + 4].copy_from_slice(&v.to_le_bytes());
}
fn get64(b: &[u8], o: usize) -> u64 {
    u64::from_le_bytes(b[o..o + 8].try_into().unwrap())
}
fn get32(b: &[u8], o: usize) -> u32 {
    u32::from_le_bytes(b[o..o + 4].try_into().unwrap())
}
fn get16(b: &[u8], o: usize) -> u16 {
    u16::from_le_bytes(b[o..o + 2].try_into().unwrap())
}

#[test]
fn stat64_layout() {
    let mut l = [0u8; LINUX_STAT_LEN];
    put64(&mut l, 0, (8 << 8) | 1); // dev 8:1
    put64(&mut l, 8, 0x1234_5678_9A);
    put64(&mut l, 16, 3);
    put32(&mut l, 24, 0o100644);
    put32(&mut l, 28, 1000);
    put32(&mut l, 32, 100);
    put64(&mut l, 40, (4 << 8) | 64); // rdev 4:64
    put64(&mut l, 48, 12345);
    put64(&mut l, 56, 4096);
    put64(&mut l, 64, 24);
    for (i, o) in [72usize, 88, 104].iter().enumerate() {
        put64(&mut l, *o, 1_700_000_000 + i as u64);
        put64(&mut l, o + 8, 500 + i as u64);
    }
    let m = stat64_from_linux(&l);
    assert_eq!(get32(&m, 0), (8 << 24) | 1);
    assert_eq!(get16(&m, 4), 0o100644);
    assert_eq!(get16(&m, 6), 3);
    assert_eq!(get64(&m, 8), 0x1234_5678_9A);
    assert_eq!((get32(&m, 16), get32(&m, 20)), (1000, 100));
    assert_eq!(get32(&m, 24), (4 << 24) | 64);
    assert_eq!((get64(&m, 32), get64(&m, 40)), (1_700_000_000, 500), "atime");
    assert_eq!((get64(&m, 48), get64(&m, 56)), (1_700_000_001, 501), "mtime");
    assert_eq!((get64(&m, 64), get64(&m, 72)), (1_700_000_002, 502), "ctime");
    assert_eq!((get64(&m, 80), get64(&m, 88)), (1_700_000_002, 502), "birthtime = ctime");
    assert_eq!((get64(&m, 96), get64(&m, 104), get32(&m, 112)), (12345, 24, 4096));
    assert_eq!(dev_to_mac((259 << 8) | 5), (3 << 24) | 5, "majors above 255 wrap");
}

#[test]
fn statfs64_layout() {
    let mut l = [0u8; LINUX_STATFS_LEN];
    put64(&mut l, 0, 0x2fc1_2fc1);
    put64(&mut l, 8, 131072);
    put64(&mut l, 16, 1000);
    put64(&mut l, 24, 600);
    put64(&mut l, 32, 500);
    put64(&mut l, 80, 1 | 2);
    let m = statfs64_from_linux(&l, b"/", b"hydrapool/root");
    assert_eq!(m.len(), STATFS64_LEN);
    assert_eq!((get32(&m, 0), get64(&m, 8), get64(&m, 16), get64(&m, 24)), (131072, 1000, 600, 500));
    assert_eq!(get32(&m, 64), 0x1000 | 1 | 8);
    assert_eq!(&m[72..76], b"zfs\0");
    assert_eq!(&m[88..90], b"/\0");
    assert_eq!(&m[1112..1127], b"hydrapool/root\0");
    // Paths longer than the fields are cut, never overflow
    let long = alloc::vec![b'a'; 5000];
    let m = statfs64_from_linux(&l, &long, &long);
    assert_eq!(m.len(), STATFS64_LEN);
    assert_eq!((m[88 + 1022], m[88 + 1023]), (b'a', 0));
}

fn linux_dirent(ino: u64, off: u64, ty: u8, name: &str) -> Vec<u8> {
    let rl = (19 + name.len() + 1 + 7) & !7;
    let mut d = alloc::vec![0u8; rl];
    put64(&mut d, 0, ino);
    put64(&mut d, 8, off);
    d[16..18].copy_from_slice(&(rl as u16).to_le_bytes());
    d[18] = ty;
    d[19..19 + name.len()].copy_from_slice(name.as_bytes());
    d
}

#[test]
fn dirents_layout() {
    assert_eq!(dirent64_reclen(1), 24);
    assert_eq!(dirent64_reclen(2), 24);
    assert_eq!(dirent64_reclen(3), 32);
    let mut buf = linux_dirent(1, 10, 4, ".");
    buf.extend(linux_dirent(2, 20, 4, ".."));
    buf.extend(linux_dirent(77, 30, 8, "hello.txt"));
    let (out, used, last) = dirents_from_linux(&buf, 4096);
    assert_eq!((used, last), (buf.len(), Some(30)));
    let mut p = 0;
    let mut names = Vec::new();
    while p < out.len() {
        let rl = get16(&out, p + 16) as usize;
        let n = get16(&out, p + 18) as usize;
        assert_eq!(rl, dirent64_reclen(n));
        assert_eq!(out[p + 21 + n], 0, "NUL-terminated");
        names.push((get64(&out, p), get64(&out, p + 8), out[p + 20], core::str::from_utf8(&out[p + 21..p + 21 + n]).unwrap().to_string()));
        p += rl;
    }
    assert_eq!(names, vec![(1, 10, 4, ".".into()), (2, 20, 4, "..".into()), (77, 30, 8, "hello.txt".into())]);
    // Room for two: the third is left (its Linux offset is where to continue)
    let (out, used, last) = dirents_from_linux(&buf, 50);
    assert_eq!((out.len(), last), (48, Some(20)));
    assert_eq!(used, linux_dirent(1, 10, 4, ".").len() + linux_dirent(2, 20, 4, "..").len());
    // Malformed: reclen 0 or past the end stops the conversion
    let mut bad = buf.clone();
    bad[16] = 0;
    bad[17] = 0;
    assert_eq!(dirents_from_linux(&bad, 4096), (Vec::new(), 0, None));
    assert_eq!(dirents_from_linux(&buf[..buf.len() - 1], 4096).1, buf.len() - linux_dirent(77, 30, 8, "hello.txt").len());
}

#[test]
fn timeval_and_siginfo() {
    let mut m = [0u8; 16];
    put64(&mut m, 0, 7);
    put32(&mut m, 8, 250_000);
    put32(&mut m, 12, 0xDEAD_BEEF); // padding: not part of tv_usec
    let l = timeval_to_linux(&m);
    assert_eq!((get64(&l, 0), get64(&l, 8)), (7, 250_000));
    // SIGSEGV at an address
    let mut li = [0u8; 128];
    put32(&mut li, 0, 11);
    put32(&mut li, 8, 1); // SEGV_MAPERR
    put64(&mut li, 16, 0xdead_0000);
    let s = siginfo_from_linux(&li);
    assert_eq!((get32(&s, 0), get32(&s, 8), get64(&s, 24)), (11, 1, 0xdead_0000));
    // kill() from pid 42: SI_USER
    let mut li = [0u8; 128];
    put32(&mut li, 0, 10); // SIGUSR1
    put32(&mut li, 16, 42);
    put32(&mut li, 20, 1000);
    let s = siginfo_from_linux(&li);
    assert_eq!((get32(&s, 0), get32(&s, 8), get32(&s, 12), get32(&s, 16)), (30, 0x10001, 42, 1000));
    // SIGCHLD with a status
    let mut li = [0u8; 128];
    put32(&mut li, 0, 17);
    put32(&mut li, 8, 1); // CLD_EXITED
    put32(&mut li, 16, 99);
    put32(&mut li, 24, 3);
    let s = siginfo_from_linux(&li);
    assert_eq!((get32(&s, 0), get32(&s, 12), get32(&s, 20)), (20, 99, 3));
}

#[test]
fn signal_frame_round_trip() {
    let mut ss = [0u64; 21];
    for (i, r) in ss.iter_mut().enumerate() {
        *r = 0x1000 + i as u64;
    }
    let mut fx = [0u8; 512];
    for (i, b) in fx.iter_mut().enumerate() {
        *b = i as u8;
    }
    fx[26..28].fill(0); // (MXCSR's reserved bits: sigreturn clears them)
    let m = pack_mcontext(14, 6, 0xbad, &ss, &fx);
    assert_eq!(m.len(), 708);
    assert_eq!((get16(&m, 0), get32(&m, 4), get64(&m, 8)), (14, 6, 0xbad));
    assert_eq!(get64(&m, MC_SS + 16 * 8), 0x1010, "rip is word 16");
    assert_eq!(unpack_mcontext(&m), Some((ss, Some(fx))));
    assert_eq!(unpack_mcontext(&m[..MC_SS + 168]), Some((ss, None)), "a thread-state-only context");
    assert_eq!(unpack_mcontext(&m[..100]), None);
    let u = pack_ucontext(false, 0x55, 0, 0, 4, 708, 0x7000);
    assert_eq!(u.len(), 56);
    assert_eq!(unpack_ucontext(&u), Some((0x55, 708, 0x7000)));
    assert_eq!(unpack_ucontext(&u[..40]), None);
    for sp in [0x7FF7_FFFF_E000u64, 0x7FF7_FFFF_E008, 0x7FF7_FFFF_E00F] {
        let (uctx, sinfo, mctx, fp) = frame_layout(sp).unwrap();
        assert!(uctx + UCONTEXT64_LEN as u64 <= sp - REDZONE, "below the red zone");
        assert_eq!(sinfo + SIGINFO_LEN as u64, uctx);
        assert!(mctx + MCONTEXT64_LEN as u64 <= sinfo && mctx % 16 == 0);
        assert_eq!(fp % 16, 8, "as after a call");
        assert!(fp < mctx);
    }
}

#[test]
fn commpage_contents() {
    let p = commpage(&CommInfo { caps: 0x1234_5678_9ABC, ncpus: 4, memsize: 8 << 30, tsc_base: 1000, ns_base: 5000, mult: 1 << 31 });
    assert_eq!(&p[0..16], b"commpage 64-bit\0");
    assert_eq!(get64(&p, 0x10), 0x1234_5678_9ABC);
    assert_eq!(get16(&p, 0x1E), COMMPAGE_VERSION);
    assert_eq!((p[0x22], p[0x34], p[0x35], p[0x36]), (4, 4, 4, 4));
    assert_eq!(get64(&p, 0x38), 8 << 30);
    assert_eq!(p[0x4E], 12);
    assert_eq!((get64(&p, CP_NT_TSC_BASE), get64(&p, CP_NT_NS_BASE)), (1000, 5000));
    assert_ne!(get32(&p, CP_NT_GENERATION), 0, "generation 0 makes mach_absolute_time spin");
    // nanotime as libc computes it: ((tsc - base) << shift) * scale >> 32 + ns_base
    let nt = |p: &[u8; 4096], tsc: u64| ((((tsc - get64(p, CP_NT_TSC_BASE)) << get32(p, CP_NT_SHIFT)) as u128 * get32(p, CP_NT_SCALE) as u128) >> 32) as u64 + get64(p, CP_NT_NS_BASE);
    assert_eq!(nt(&p, 3000), 5000 + 1000, "a 2 GHz counter: 0.5 ns per tick");
    // A counter slower than 1 GHz (more than one nanosecond per tick): the shift carries it
    let p = commpage(&CommInfo { caps: 0, ncpus: 1, memsize: 0, tsc_base: 0, ns_base: 0, mult: 10 << 32 });
    assert_eq!(nt(&p, 100), 1000);
    assert_ne!(get32(&p, CP_NT_GENERATION), 0);
    let p = commpage(&CommInfo { caps: 0, ncpus: 1, memsize: 0, tsc_base: 0, ns_base: 0, mult: 0 });
    assert_eq!(get32(&p, CP_NT_GENERATION), 0);
    // The stack ends below the commpage; the commpage is in the user half
    assert!(STACK_TOP < COMMPAGE_ADDR && COMMPAGE_ADDR + 4096 <= 0x8000_0000_0000);
}

fn cstr(block: &[u8], sp: u64, addr: u64) -> &str {
    let o = (addr - sp) as usize;
    let n = block[o..].iter().position(|&b| b == 0).unwrap();
    core::str::from_utf8(&block[o..o + n]).unwrap()
}

#[test]
fn initial_stack_layout() {
    let top = STACK_TOP;
    let argv: [&[u8]; 2] = [b"/macos/bin/echo", b"hi"];
    let envp: [&[u8]; 1] = [b"HOME=/root"];
    let apple: [&[u8]; 2] = [b"executable_path=/macos/bin/echo", b"ptr_munge=0x1"];
    for mh in [None, Some(0x1_0000_0000u64)] {
        let (sp, block, (a0, a1, e1)) = initial_stack(top, mh, b"/macos/bin/echo", &argv, &envp, &apple);
        assert_eq!(sp % 16, 0);
        assert!(sp + block.len() as u64 <= top);
        let w = |i: usize| get64(&block, i * 8);
        let mut i = 0;
        if let Some(h) = mh {
            assert_eq!(w(0), h, "dyld finds the main program's header first");
            i = 1;
        }
        assert_eq!(w(i), 2, "argc");
        assert_eq!(cstr(&block, sp, w(i + 1)), "/macos/bin/echo");
        assert_eq!(cstr(&block, sp, w(i + 2)), "hi");
        assert_eq!(w(i + 3), 0);
        assert_eq!(cstr(&block, sp, w(i + 4)), "HOME=/root");
        assert_eq!(w(i + 5), 0);
        assert_eq!(cstr(&block, sp, w(i + 6)), "executable_path=/macos/bin/echo");
        assert_eq!(cstr(&block, sp, w(i + 7)), "ptr_munge=0x1");
        assert_eq!(w(i + 8), 0);
        assert_eq!((a0, a1, e1), (w(i + 1), w(i + 4), w(i + 6)), "/proc cmdline and environ ranges");
    }
    let mut h = Vec::new();
    hex(&mut h, 0);
    hex(&mut h, b' ' as u64);
    hex(&mut h, 0xDEAD_BEEF_0000_0001);
    assert_eq!(&h, b"0x00x200xdeadbeef00000001");
}

#[test]
fn termios_round_trip() {
    // A typical Linux terminal: ICRNL IXON | OPOST ONLCR | CS8 CREAD B38400 | ISIG ICANON ECHO ECHOE ECHOK IEXTEN ECHOCTL ECHOKE
    let mut l = [0u8; LINUX_TERMIOS_LEN];
    put32(&mut l, 0, 0x100 | 0x400);
    put32(&mut l, 4, 0x1 | 0x4);
    put32(&mut l, 8, 0x30 | 0x80 | 15);
    put32(&mut l, 12, 0x1 | 0x2 | 0x8 | 0x10 | 0x20 | 0x8000 | 0x200 | 0x800);
    for (i, b) in l[17..36].iter_mut().enumerate() {
        *b = i as u8 + 1;
    }
    let m = termios_to_mac(&l);
    assert_eq!(get64(&m, 0), 0x100 | 0x200, "ICRNL IXON");
    assert_eq!(get64(&m, 8), 0x1 | 0x2, "OPOST ONLCR");
    assert_eq!(get64(&m, 16), 0x300 | 0x800, "CS8 CREAD");
    assert_eq!((get64(&m, 56), get64(&m, 64)), (38400, 38400));
    assert_eq!(m[32 + 8], l[17], "VINTR");
    assert_eq!(m[32 + 16], l[17 + 6], "VMIN");
    let mut back = [0u8; LINUX_TERMIOS_LEN];
    back[16] = 0;
    termios_from_mac(&m, &mut back);
    assert_eq!(&back[0..16], &l[0..16]);
    for (mi, li) in [(0usize, 4usize), (8, 0), (16, 6), (17, 5)] {
        assert_eq!(back[17 + li], m[32 + mi]);
    }
}

#[test]
fn names_table() {
    assert!(mac_names::NAMES.windows(2).all(|w| w[0].0 < w[1].0), "sorted, unique");
    assert_eq!(mac_names::name(4), Some("write"));
    assert_eq!(mac_names::name(5), Some("open"));
    assert_eq!(mac_names::name(338), Some("stat64"));
    assert_eq!(mac_names::name(344), Some("getdirentries64"));
    assert_eq!(mac_names::name(184), Some("sigreturn"));
    assert_eq!(mac_names::name(9999), None);
    assert!(mac_names::NAMES.iter().all(|e| (e.0 as u64) < BSD_LEN));
    assert!(mac_names::F_TO_FBSD.windows(2).all(|w| w[0].0 < w[1].0));
    // The F rows name the same call on both sides (write 4 = FreeBSD write 4)
    assert!(mac_names::F_TO_FBSD.contains(&(4, 4)));
}

// --- wave15 GM review fixes ---

#[test]
fn review_frame_layout_low_stack_is_refused() {
    // A program's rsp too low for a frame: no frame (SIGSEGV), no wrap to a high address
    for sp in [0u64, 8, 0x80, REDZONE + UCONTEXT64_LEN as u64, 0x200, 0x300] {
        assert_eq!(frame_layout(sp), None, "{sp:#x}");
    }
    let (_, _, _, fp) = frame_layout(0x10000).unwrap();
    assert!(fp < 0x10000);
}

#[test]
fn review_sigreturn_mxcsr_reserved_bits_cleared() {
    // Item 1: reserved MXCSR bits would make FXRSTOR fault in ring 0
    let ss = [7u64; 21];
    let mut fx = [0u8; 512];
    fx[24..28].copy_from_slice(&0xFFFF_1F80u32.to_le_bytes());
    let m = pack_mcontext(0, 0, 0, &ss, &fx);
    let (_, got) = unpack_mcontext(&m).unwrap();
    let got = got.unwrap();
    assert_eq!(u32::from_le_bytes(got[24..28].try_into().unwrap()), 0x1F80);
    assert_eq!(&got[..24], &fx[..24]);
    assert_eq!(&got[28..], &fx[28..]);
    let mut f2 = [0xFFu8; 512];
    sanitize_fx(&mut f2);
    assert_eq!(u32::from_le_bytes(f2[24..28].try_into().unwrap()), 0xFFFF);
}

#[test]
fn review_sigaction_targets() {
    // Item 2: handler and trampoline must be user addresses (entered by iretq)
    let end = 0x0000_8000_0000_0000u64;
    assert!(sigaction_targets_ok(0, 0, end), "SIG_DFL, no trampoline");
    assert!(sigaction_targets_ok(1, 0x1000_0000_1000, end), "SIG_IGN");
    assert!(sigaction_targets_ok(0x1000_0000_2000, 0x1000_0000_1000, end));
    assert!(!sigaction_targets_ok(0x1000, end, end), "trampoline at the end");
    assert!(!sigaction_targets_ok(0x8000_0000_0000_1000, 0x1000, end), "non-canonical handler");
    assert!(!sigaction_targets_ok(0x1000, 0xFFFF_8000_0000_0000, end), "kernel trampoline");
    assert!(!sigaction_targets_ok(u64::MAX, u64::MAX, end));
}

#[test]
fn review_overflow_helpers() {
    // Item 6: page spans, vm_map masks, dynamic sysctl numbers
    assert_eq!(page_span(0x1234, 0x10), Some((0x1000, 0x1000)));
    assert_eq!(page_span(0x1FFF, 2), Some((0x1000, 0x2000)));
    assert_eq!(page_span(0x1000, 0), Some((0x1000, 0)));
    assert_eq!(page_span(0x1FFF, u64::MAX), None);
    assert_eq!(page_span(0, u64::MAX - 0xFFE), None);
    assert_eq!(page_span(0, u64::MAX - 0x1000), Some((0, u64::MAX - 0xFFF)));
    for m in [0u64, 0xFFF, 0xFFFF, (1 << 40) - 1, u64::MAX] {
        assert!(vm_mask_ok(m), "{m:#x}");
    }
    for m in [0x1000u64, 0xFFE, 0x1FFE, 0x5FFF, 1 << 63] {
        assert!(!vm_mask_ok(m), "{m:#x}");
    }
    assert_eq!(sysctl_dyn_index(0x1000, 0x1000, 3), Some(0));
    assert_eq!(sysctl_dyn_index(0x1002, 0x1000, 3), Some(2));
    assert_eq!(sysctl_dyn_index(0x1003, 0x1000, 3), None);
    assert_eq!(sysctl_dyn_index(0xFFF, 0x1000, 3), None);
    assert_eq!(sysctl_dyn_index(i32::MIN, 0x1000, 3), None, "no overflow");
    assert_eq!(sysctl_dyn_index(i32::MAX, 0x1000, 3), None);
}

#[test]
fn review_mach_msg_32bit_args() {
    // Item 7: send_size, rcv_size, rcv_name, timeout (and option) are 32-bit
    let a = [0x1000_0000_1000u64, 0xDEAD_0000_0000_0003, 0x1_0000_0018, 0xFFFF_FFFF_0000_0040, 0x7_0000_0103, 0x1_0000_0000];
    assert_eq!(mach_msg_args(a), [0x1000_0000_1000, 3, 0x18, 0x40, 0x103, 0]);
}
