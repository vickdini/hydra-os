//! 32-bit programs' pure parts: the entry decode (table, widening), every structure
//! translation, the signal frames, and the ELF32 parser and initial stack.
use crate::compat::linux::ia32::frame::*;
use crate::compat::linux::ia32::table::{self, Entry, Xc};
use crate::compat::linux::ia32::xlat::*;
use crate::task::elf::ElfError;
use crate::task::elf32::*;
use alloc::vec;
use alloc::vec::Vec;

// ---------------------------------------------------------------------------------------
// The entry decode
// ---------------------------------------------------------------------------------------

#[test]
fn table_known_numbers() {
    let same = |nr: u32| match table::lookup(nr) {
        Entry::Same(n, s) => Some((n, s)),
        _ => None,
    };
    let x = |nr: u32| match table::lookup(nr) {
        Entry::X(x) => Some(x),
        _ => None,
    };
    assert_eq!(same(3), Some((0, "SUU"))); // read
    assert_eq!(same(4), Some((1, "SUU"))); // write
    assert_eq!(same(20), Some((39, ""))); // getpid
    assert_eq!(x(1), Some(Xc::Exit));
    assert_eq!(x(2), Some(Xc::Fork));
    assert_eq!(x(11), Some(Xc::Execve));
    assert_eq!(x(102), Some(Xc::Socketcall));
    assert_eq!(x(117), Some(Xc::Ipc));
    assert_eq!(x(119), Some(Xc::Sigreturn));
    assert_eq!(x(173), Some(Xc::RtSigreturn));
    assert_eq!(x(192), Some(Xc::Mmap2));
    assert_eq!(x(195), Some(Xc::Stat64));
    assert_eq!(x(240), Some(Xc::Futex));
    assert_eq!(x(243), Some(Xc::SetThreadArea));
    assert_eq!(x(244), Some(Xc::GetThreadArea));
    assert_eq!(x(172), Some(Xc::Prctl));
    assert_eq!(x(384), Some(Xc::Quiet)); // arch_prctl
    assert_eq!(x(0), Some(Xc::Quiet)); // restart_syscall
    assert!(matches!(table::lookup(182), Entry::Nosys)); // chown16: no 16-bit ids
    assert!(matches!(table::lookup(470), Entry::Nosys));
    assert!(matches!(table::lookup(u32::MAX), Entry::Nosys));
}

#[test]
fn table_every_number_decodes_and_specs_are_sane() {
    let mut same = 0;
    for nr in 0..table::NR_MAX + 64 {
        if let Entry::Same(n64, spec) = table::lookup(nr) {
            same += 1;
            assert!(n64 < 512, "i386 {} -> 64-bit {}", nr, n64);
            assert!(spec.len() <= 6, "i386 {}: spec {:?}", nr, spec);
            assert!(spec.bytes().all(|b| b == b'S' || b == b'U'), "i386 {}: spec {:?}", nr, spec);
            // The 64-bit-only calls are never reached by number from i386
            assert!(!matches!(n64, 15 | 56 | 57 | 58 | 59 | 322 | 435 | 158), "i386 {} goes to 64-bit {} directly", nr, n64);
        }
    }
    assert!(same > 150, "only {} direct calls", same);
}

#[test]
fn widening_never_leaks_upper_bits() {
    assert_eq!(table::widen(b'S', 0xFFFF_FF9C), (-100i64) as u64);
    assert_eq!(table::widen(b'U', 0xFFFF_FF9C), 0xFFFF_FF9C);
    assert_eq!(table::widen(b'S', 5), 5);
    let a = [0xFFFF_FFFF, 0x8000_0000, 7, 1, 2, 3];
    let w = table::widen_all("SU", a);
    assert_eq!(w, [u64::MAX, 0x8000_0000, 0, 0, 0, 0]);
    // Whatever the spec, a widened value has its upper half all zeros or a sign copy
    for spec in ["SSSSSS", "UUUUUU", "SUSUSU"] {
        for v in [0u32, 1, 0x7FFF_FFFF, 0x8000_0000, 0xFFFF_FFFF] {
            for x in table::widen_all(spec, [v; 6]) {
                assert!(x >> 32 == 0 || x >> 31 == 0x1_FFFF_FFFF, "{:#x}", x);
            }
        }
    }
}

// ---------------------------------------------------------------------------------------
// stat and statfs
// ---------------------------------------------------------------------------------------

fn stat64(ino: u64, size: i64, nlink: u64, dev: u64) -> Vec<u8> {
    let mut s = vec![0u8; STAT64_SIZE];
    wr64(&mut s, 0, dev);
    wr64(&mut s, 8, ino);
    wr64(&mut s, 16, nlink);
    wr32(&mut s, 24, 0o100644);
    wr32(&mut s, 28, 1000);
    wr32(&mut s, 32, 100_000);
    wr64(&mut s, 40, 0);
    wr64(&mut s, 48, size as u64);
    wr64(&mut s, 56, 4096);
    wr64(&mut s, 64, 9);
    for i in 0..6 {
        wr64(&mut s, 72 + i * 8, 1_700_000_000 + i as u64);
    }
    s
}

#[test]
fn stat64_layout() {
    let s = stat64(0x1_2345_6789, 0x1_0000_0001, 3, 0x803);
    let o = stat64_to_32(&s);
    assert_eq!(o.len(), 96);
    assert_eq!(rd64(&o, 0), 0x803);
    assert_eq!(rd32(&o, 12), 0x2345_6789); // __st_ino
    assert_eq!(rd32(&o, 16), 0o100644);
    assert_eq!(rd32(&o, 20), 3);
    assert_eq!(rd32(&o, 24), 1000);
    assert_eq!(rd32(&o, 28), 100_000);
    assert_eq!(rd64(&o, 44), 0x1_0000_0001); // st_size (packed: offset 44)
    assert_eq!(rd32(&o, 52), 4096);
    assert_eq!(rd64(&o, 56), 9);
    assert_eq!(rd32(&o, 64), 1_700_000_000); // atime
    assert_eq!(rd32(&o, 72), 1_700_000_002); // mtime
    assert_eq!(rd32(&o, 84), 1_700_000_005); // ctime_nsec
    assert_eq!(rd64(&o, 88), 0x1_2345_6789); // st_ino
}

#[test]
fn old_stat_overflows() {
    let ok = stat64_to_old32(&stat64(5, 100, 1, 0x803)).unwrap();
    assert_eq!(rd32(&ok, 0), 0x803);
    assert_eq!(rd32(&ok, 4), 5);
    assert_eq!(rd16(&ok, 12), 1000);
    assert_eq!(rd16(&ok, 14), 65534); // a uid past 16 bits: the overflow id
    assert_eq!(rd32(&ok, 20), 100);
    assert_eq!(stat64_to_old32(&stat64(1 << 32, 100, 1, 0x803)), Err(EOVERFLOW));
    assert_eq!(stat64_to_old32(&stat64(5, 1 << 31, 1, 0x803)), Err(EOVERFLOW));
    assert_eq!(stat64_to_old32(&stat64(5, 1, 0x1_0000, 0x803)), Err(EOVERFLOW));
    // major 259 (does not fit 8 bits)
    assert_eq!(stat64_to_old32(&stat64(5, 1, 1, (259 << 8) | 1)), Err(EOVERFLOW));
}

#[test]
fn statfs_layouts() {
    let mut s = vec![0u8; STATFS64_SIZE];
    wr64(&mut s, 0, 0x2fc12fc1);
    wr64(&mut s, 8, 4096);
    for i in 0..5 {
        wr64(&mut s, 16 + i * 8, 1000 + i as u64);
    }
    wr64(&mut s, 56, 0xAABB_CCDD_1122_3344);
    wr64(&mut s, 64, 255);
    wr64(&mut s, 72, 4096);
    wr64(&mut s, 80, 0x20);
    let o = statfs_to_64_32(&s);
    assert_eq!(rd32(&o, 0), 0x2fc12fc1);
    assert_eq!(rd64(&o, 8), 1000);
    assert_eq!(rd64(&o, 40), 1004);
    assert_eq!(rd64(&o, 48), 0xAABB_CCDD_1122_3344);
    assert_eq!(rd32(&o, 56), 255);
    assert_eq!(rd32(&o, 64), 0x20);
    let o = statfs_to_32(&s).unwrap();
    assert_eq!(rd32(&o, 8), 1000);
    assert_eq!(rd32(&o, 24), 1004);
    assert_eq!(rd32(&o, 36), 255);
    wr64(&mut s, 16, 1 << 33);
    assert_eq!(statfs_to_32(&s), Err(EOVERFLOW));
    wr64(&mut s, 16, u64::MAX); // "unknown" passes
    assert_eq!(rd32(&statfs_to_32(&s).unwrap(), 8), u32::MAX);
}

// ---------------------------------------------------------------------------------------
// Times, resources
// ---------------------------------------------------------------------------------------

#[test]
fn time_pairs() {
    let mut b = [0u8; 8];
    wr32(&mut b, 0, (-5i32) as u32);
    wr32(&mut b, 4, 999_999);
    let w = pair32_to64(&b);
    assert_eq!(rd64(&w, 0) as i64, -5);
    assert_eq!(rd64(&w, 8), 999_999);
    assert_eq!(pair64_to32(&w), b);
    let two = pairs32_to64(&[b, b].concat(), 2);
    assert_eq!(two.len(), 32);
    assert_eq!(pairs64_to32(&two, 2), [b, b].concat());
    let mut u = [0u8; 8];
    wr32(&mut u, 0, 10);
    wr32(&mut u, 4, 20);
    let ts = utimbuf32_to_ts64(&u);
    assert_eq!((rd64(&ts, 0), rd64(&ts, 8), rd64(&ts, 16), rd64(&ts, 24)), (10, 0, 20, 0));
    let mut t = [0u8; 32];
    for i in 0..4 {
        wr64(&mut t, i * 8, 100 + i as u64);
    }
    let o = tms64_to32(&t);
    assert_eq!((rd32(&o, 0), rd32(&o, 12)), (100, 103));
}

#[test]
fn rusage_layout() {
    let mut r = vec![0u8; RUSAGE64_SIZE];
    wr64(&mut r, 0, 3);
    wr64(&mut r, 8, 4);
    wr64(&mut r, 16, 5);
    wr64(&mut r, 24, 6);
    for i in 0..14 {
        wr64(&mut r, 32 + i * 8, 1000 + i as u64);
    }
    let o = rusage64_to32(&r);
    assert_eq!(o.len(), 72);
    assert_eq!((rd32(&o, 0), rd32(&o, 4), rd32(&o, 8), rd32(&o, 12)), (3, 4, 5, 6));
    assert_eq!(rd32(&o, 16), 1000); // ru_maxrss
    assert_eq!(rd32(&o, 68), 1013); // ru_nivcsw
}

#[test]
fn rlimits() {
    let mut b = [0u8; 8];
    wr32(&mut b, 0, 1024);
    wr32(&mut b, 4, u32::MAX);
    let w = rlimit32_to64(&b);
    assert_eq!((rd64(&w, 0), rd64(&w, 8)), (1024, u64::MAX));
    assert_eq!(rlimit64_to32(&w, u32::MAX), b);
    let old = rlimit64_to32(&w, 0x7FFF_FFFF);
    assert_eq!((rd32(&old, 0), rd32(&old, 4)), (1024, 0x7FFF_FFFF));
    let mut big = [0u8; 16];
    wr64(&mut big, 0, 1 << 40);
    wr64(&mut big, 8, 5);
    let o = rlimit64_to32(&big, u32::MAX);
    assert_eq!((rd32(&o, 0), rd32(&o, 4)), (u32::MAX, 5));
}

#[test]
fn sysinfo_scales_memory() {
    let mut s = vec![0u8; SYSINFO64_SIZE];
    wr64(&mut s, 0, 77);
    wr64(&mut s, 32, 16 << 30); // 16 GiB of RAM in bytes: too large for 32 bits
    wr64(&mut s, 40, 8 << 30);
    wr16(&mut s, 80, 123);
    wr32(&mut s, 104, 1);
    let o = sysinfo64_to32(&s);
    let unit = rd32(&o, 52) as u64;
    assert!(unit > 1);
    assert_eq!(rd32(&o, 16) as u64 * unit, 16 << 30);
    assert_eq!(rd32(&o, 20) as u64 * unit, 8 << 30);
    assert_eq!(rd32(&o, 0), 77);
    assert_eq!(rd16(&o, 40), 123);
    // Small values keep unit 1
    wr64(&mut s, 32, 1 << 20);
    wr64(&mut s, 40, 1 << 19);
    let o = sysinfo64_to32(&s);
    assert_eq!((rd32(&o, 52), rd32(&o, 16)), (1, 1 << 20));
}

// ---------------------------------------------------------------------------------------
// iovec, msghdr, control messages, dirents
// ---------------------------------------------------------------------------------------

#[test]
fn iovecs_and_msghdr() {
    let mut b = [0u8; 16];
    wr32(&mut b, 0, 0x1000);
    wr32(&mut b, 4, 10);
    wr32(&mut b, 8, 0xFFFF_F000);
    wr32(&mut b, 12, 20);
    let o = iovec32_to64(&b, 2);
    assert_eq!((rd64(&o, 0), rd64(&o, 8), rd64(&o, 16), rd64(&o, 24)), (0x1000, 10, 0xFFFF_F000, 20));
    let mut m = [0u8; MSGHDR32_SIZE];
    for i in 0..7 {
        wr32(&mut m, i * 4, 100 + i as u32);
    }
    assert_eq!(msghdr32_fields(&m), [100, 101, 102, 103, 104, 105, 106]);
    let h = msghdr64(1, 2, 3, 4, 5, 6, 7);
    assert_eq!((rd64(&h, 0), rd32(&h, 8), rd64(&h, 16), rd64(&h, 24), rd64(&h, 32), rd64(&h, 40), rd32(&h, 48)), (1, 2, 3, 4, 5, 6, 7));
}

fn cmsg32(level: u32, ty: u32, data: &[u8]) -> Vec<u8> {
    let mut c = Vec::new();
    c.extend_from_slice(&(12 + data.len() as u32).to_le_bytes());
    c.extend_from_slice(&level.to_le_bytes());
    c.extend_from_slice(&ty.to_le_bytes());
    c.extend_from_slice(data);
    while c.len() % 4 != 0 {
        c.push(0);
    }
    c
}

#[test]
fn cmsg_round_trip() {
    // SCM_RIGHTS with three descriptors, then SCM_CREDENTIALS (12 bytes)
    let fds: Vec<u8> = [3u32, 4, 5].iter().flat_map(|v| v.to_le_bytes()).collect();
    let cred: Vec<u8> = [100u32, 1000, 1000].iter().flat_map(|v| v.to_le_bytes()).collect();
    let b32 = [cmsg32(1, 1, &fds), cmsg32(1, 2, &cred)].concat();
    let b64 = cmsg32_to64(&b32).unwrap();
    assert_eq!(rd64(&b64, 0), 16 + 12);
    assert_eq!((rd32(&b64, 8), rd32(&b64, 12)), (1, 1));
    assert_eq!(&b64[16..28], &fds[..]);
    let second = 32; // CMSG_ALIGN(28) on x86_64
    assert_eq!(rd64(&b64, second), 16 + 12);
    assert_eq!(rd32(&b64, second + 12), 2);
    let (back, cut, drop) = cmsg64_to32(&b64, 1024);
    assert!(!cut && drop.is_empty());
    assert_eq!(back, b32);
    // A buffer with room for the first message only: cut (no descriptors lost)
    let (part, cut, drop) = cmsg64_to32(&b64, 24);
    assert!(cut && drop.is_empty());
    assert_eq!(part, cmsg32(1, 1, &fds));
    // Malformed: a length past the buffer, or below the header
    let mut bad = cmsg32(1, 1, &fds);
    wr32(&mut bad, 0, 200);
    assert_eq!(cmsg32_to64(&bad), Err(EINVAL));
    wr32(&mut bad, 0, 4);
    assert_eq!(cmsg32_to64(&bad), Err(EINVAL));
}

fn dirent64(ino: u64, off: i64, ty: u8, name: &str) -> Vec<u8> {
    let len = (19 + name.len() + 1 + 7) & !7;
    let mut d = vec![0u8; len];
    wr64(&mut d, 0, ino);
    wr64(&mut d, 8, off as u64);
    wr16(&mut d, 16, len as u16);
    d[18] = ty;
    d[19..19 + name.len()].copy_from_slice(name.as_bytes());
    d
}

#[test]
fn dirents() {
    let b = [dirent64(11, 1, 4, "."), dirent64(12, 2, 8, "file.txt")].concat();
    let o = dirents64_to32(&b).unwrap();
    let r0 = rd16(&o, 8) as usize;
    assert_eq!(r0 % 4, 0);
    assert_eq!((rd32(&o, 0), rd32(&o, 4)), (11, 1));
    assert_eq!(o[10], b'.');
    assert_eq!(o[r0 - 1], 4); // d_type in the last byte
    let r1 = rd16(&o, r0 + 8) as usize;
    assert_eq!(rd32(&o, r0), 12);
    assert_eq!(&o[r0 + 10..r0 + 18], b"file.txt");
    assert_eq!(o[r0 + 18], 0);
    assert_eq!(o[r0 + r1 - 1], 8);
    assert_eq!(o.len(), r0 + r1);
    assert_eq!(dirents64_to32(&dirent64(1 << 32, 1, 8, "x")), Err(EOVERFLOW));
    assert_eq!(dirents64_to32(&dirent64(1, 1 << 40, 8, "x")), Err(EOVERFLOW));
    let mut bad = dirent64(1, 1, 8, "x");
    wr16(&mut bad, 16, 5);
    assert_eq!(dirents64_to32(&bad), Err(EINVAL));
}

// ---------------------------------------------------------------------------------------
// Signals: structures
// ---------------------------------------------------------------------------------------

#[test]
fn sigactions() {
    let mut a = [0u8; SIGACTION32_SIZE];
    wr32(&mut a, 0, 0x0804_9000);
    wr32(&mut a, 4, 0x0400_0004);
    wr32(&mut a, 8, 0x0804_8000);
    wr64(&mut a, 12, 0x8000_0000_0000_0001);
    let w = sigaction32_to64(&a);
    assert_eq!((rd64(&w, 0), rd64(&w, 8), rd64(&w, 16), rd64(&w, 24)), (0x0804_9000, 0x0400_0004, 0x0804_8000, 0x8000_0000_0000_0001));
    assert_eq!(sigaction64_to32(&w), a);
    // The old one: handler, mask, flags, restorer
    let mut o = [0u8; 16];
    wr32(&mut o, 0, 0x1111);
    wr32(&mut o, 4, 0x2222);
    wr32(&mut o, 8, 0x3333);
    wr32(&mut o, 12, 0x4444);
    let w = old_sigaction32_to64(&o);
    assert_eq!((rd64(&w, 0), rd64(&w, 8), rd64(&w, 16), rd64(&w, 24)), (0x1111, 0x3333, 0x4444, 0x2222));
    assert_eq!(sigaction64_to_old32(&w), o);
}

#[test]
fn stacks() {
    let mut s = [0u8; 12];
    wr32(&mut s, 0, 0x7000_0000);
    wr32(&mut s, 4, 1);
    wr32(&mut s, 8, 65536);
    let w = stack32_to64(&s);
    assert_eq!((rd64(&w, 0), rd32(&w, 8), rd64(&w, 16)), (0x7000_0000, 1, 65536));
    assert_eq!(stack64_to32(&w), s);
}

fn info64(sig: u32, code: i32) -> [u8; 128] {
    let mut b = [0u8; 128];
    wr32(&mut b, 0, sig);
    wr32(&mut b, 4, 0);
    wr32(&mut b, 8, code as u32);
    b
}

#[test]
fn siginfos() {
    // A kill: pid, uid, value
    let mut k = info64(10, 0);
    wr32(&mut k, 16, 42);
    wr32(&mut k, 20, 1000);
    wr64(&mut k, 24, 0xDEAD);
    let o = siginfo64_to32(&k);
    assert_eq!((rd32(&o, 0), rd32(&o, 12), rd32(&o, 16), rd32(&o, 20)), (10, 42, 1000, 0xDEAD));
    // SIGCHLD: pid, uid, status, utime, stime
    let mut c = info64(17, 1);
    wr32(&mut c, 16, 7);
    wr32(&mut c, 20, 0);
    wr32(&mut c, 24, 3);
    wr64(&mut c, 32, 11);
    wr64(&mut c, 40, 12);
    let o = siginfo64_to32(&c);
    assert_eq!((rd32(&o, 12), rd32(&o, 20), rd32(&o, 24), rd32(&o, 28)), (7, 3, 11, 12));
    // SIGSEGV: the address
    let mut s = info64(11, 1);
    wr64(&mut s, 16, 0x10);
    assert_eq!(rd32(&siginfo64_to32(&s), 12), 0x10);
    // SIGSYS (seccomp): call address, number, arch
    let mut y = info64(31, 1);
    wr64(&mut y, 16, 0x0804_8123);
    wr32(&mut y, 24, 20);
    wr32(&mut y, 28, 0x4000_0003);
    let o = siginfo64_to32(&y);
    assert_eq!((rd32(&o, 12), rd32(&o, 16), rd32(&o, 20)), (0x0804_8123, 20, 0x4000_0003));
    // A timer (SI_TIMER): tid, overrun, value
    let mut t = info64(14, -2);
    wr32(&mut t, 16, 5);
    wr32(&mut t, 20, 2);
    wr64(&mut t, 24, 9);
    let o = siginfo64_to32(&t);
    assert_eq!((rd32(&o, 12), rd32(&o, 16), rd32(&o, 20)), (5, 2, 9));
    // From a program (rt_sigqueueinfo): pid, uid, value
    let mut q = [0u8; 128];
    wr32(&mut q, 0, 12);
    wr32(&mut q, 8, (-1i32) as u32);
    wr32(&mut q, 12, 99);
    wr32(&mut q, 16, 1000);
    wr32(&mut q, 20, 0xBEEF);
    let w = siginfo32_to64(&q);
    assert_eq!((rd32(&w, 16), rd32(&w, 20), rd64(&w, 24)), (99, 1000, 0xBEEF));
}

#[test]
fn sigevent() {
    let mut e = [0u8; 64];
    wr32(&mut e, 0, 0x1234); // value
    wr32(&mut e, 4, 10); // signo
    wr32(&mut e, 8, 4); // SIGEV_THREAD_ID
    wr32(&mut e, 12, 77); // tid
    let w = sigevent32_to64(&e);
    assert_eq!((rd64(&w, 0), rd32(&w, 8), rd32(&w, 12), rd32(&w, 16)), (0x1234, 10, 4, 77));
}

// ---------------------------------------------------------------------------------------
// Locks, IPC, filters
// ---------------------------------------------------------------------------------------

#[test]
fn flocks() {
    // flock64 for i386 (packed: type, whence, start, len, pid)
    let mut f = [0u8; FLOCK64_32_SIZE];
    wr16(&mut f, 0, 1);
    wr16(&mut f, 2, 0);
    wr64(&mut f, 4, 1 << 33);
    wr64(&mut f, 12, 100);
    wr32(&mut f, 20, 55);
    let w = flock64_32_to64(&f);
    assert_eq!((rd16(&w, 0), rd64(&w, 8), rd64(&w, 16), rd32(&w, 24)), (1, 1 << 33, 100, 55));
    assert_eq!(flock64_to_64_32(&w), f);
    // the old flock: 32-bit start and length
    let mut o = [0u8; FLOCK32_SIZE];
    wr16(&mut o, 0, 1);
    wr32(&mut o, 4, (-10i32) as u32);
    wr32(&mut o, 8, 20);
    wr32(&mut o, 12, 9);
    let w = flock32_to64(&o);
    assert_eq!((rd64(&w, 8) as i64, rd64(&w, 16), rd32(&w, 24)), (-10, 20, 9));
    assert_eq!(flock64_to32(&w).unwrap(), o);
    let mut big = w;
    wr64(&mut big, 8, 1 << 40);
    assert_eq!(flock64_to32(&big), Err(EOVERFLOW));
}

#[test]
fn shmid() {
    let mut s = vec![0u8; SHMID64_64_SIZE];
    for i in 0..7 {
        wr32(&mut s, i * 4, 10 + i as u32); // ipc64_perm: key, uid, gid, cuid, cgid, mode, seq...
    }
    wr64(&mut s, 48, 8192); // shm_segsz
    wr64(&mut s, 56, 1_700_000_000); // atime
    wr64(&mut s, 64, 1_700_000_001); // dtime
    wr64(&mut s, 72, 1_700_000_002); // ctime
    wr32(&mut s, 80, 5); // cpid
    wr32(&mut s, 84, 6); // lpid
    wr64(&mut s, 88, 2); // nattch
    let o = shmid64_to32(&s);
    assert_eq!(rd32(&o, 0), 10);
    assert_eq!(rd32(&o, 36), 8192);
    assert_eq!(rd32(&o, 40), 1_700_000_000);
    assert_eq!(rd32(&o, 48), 1_700_000_001);
    assert_eq!(rd32(&o, 56), 1_700_000_002);
    assert_eq!((rd32(&o, 64), rd32(&o, 68), rd32(&o, 72)), (5, 6, 2));
    let back = shmid32_to64(&o);
    assert_eq!(&back[0..28], &s[0..28]);
}

#[test]
fn sock_fprog() {
    let mut p = [0u8; 8];
    wr16(&mut p, 0, 12);
    wr32(&mut p, 4, 0x0804_A000);
    let w = sock_fprog32_to64(&p);
    assert_eq!((rd16(&w, 0), rd64(&w, 8)), (12, 0x0804_A000));
}

// ---------------------------------------------------------------------------------------
// Signal frames
// ---------------------------------------------------------------------------------------

fn regs() -> Regs32 {
    Regs32 {
        eax: 1,
        ebx: 2,
        ecx: 3,
        edx: 4,
        esi: 5,
        edi: 6,
        ebp: 7,
        esp: 0x7FF0_0000,
        eip: 0x0804_9100,
        eflags: 0x246 | 0x400,
        cs: 0x23,
        ss: 0x2b,
        ds: 0x2b,
        es: 0x2b,
        fs: 0,
        gs: 0x63,
    }
}

fn input<'a>(fpu: &'a [u8], flags: u64) -> FrameIn<'a> {
    FrameIn {
        regs: regs(),
        sig: 10,
        handler: 0x0804_9500,
        restorer: 0x0804_9600,
        flags,
        old_mask: 0x1_0000_0002,
        info: [0x5A; 128],
        fpu,
        xstate: false,
        xcr0: 3,
        alt: (0, 0),
        fault: (14, 6, 0xdead),
    }
}

#[test]
fn rt_frame() {
    let fpu = vec![0u8; 512];
    let out = build(&input(&fpu, SA_SIGINFO | SA_RESTORER)).unwrap();
    let r = out.regs;
    assert_eq!((r.esp + 4) % 16, 0, "esp+4 aligned at the handler");
    assert_eq!((r.eip, r.eax), (0x0804_9500, 10));
    assert_eq!(r.eflags & 0x400, 0, "DF cleared");
    let (fx_addr, area) = &out.writes[0];
    assert_eq!((fx_addr + FREGS_SIZE as u64) % 64, 0, "FXSAVE image 64-byte aligned");
    assert_eq!(area.len(), FREGS_SIZE + 512);
    let (fa, f) = &out.writes[1];
    assert_eq!(*fa, r.esp as u64);
    assert_eq!(f.len(), RT_SIGFRAME_SIZE);
    assert!(*fa + RT_SIGFRAME_SIZE as u64 <= *fx_addr, "frame below the FPU area");
    assert_eq!(rd32(f, 0), 0x0804_9600); // pretcode = restorer
    assert_eq!(rd32(f, 4), 10);
    assert_eq!(rd32(f, 8) as u64, fa + 16); // &info
    assert_eq!(rd32(f, 12) as u64, fa + RT_UC as u64); // &uc
    assert_eq!((r.edx as u64, r.ecx as u64), (fa + 16, fa + RT_UC as u64));
    assert_eq!(&f[16..144], &[0x5A; 128][..]);
    let sc = &f[RT_UC + UC_MCONTEXT..RT_UC + UC_MCONTEXT + SC_SIZE];
    assert_eq!(rd32(sc, 76) as u64, *fx_addr); // fpstate
    assert_eq!(rd64(f, RT_UC + UC_SIGMASK), 0x1_0000_0002);
    assert_eq!(rd32(f, RT_UC + 12), SS_DISABLE);
    // what rt_sigreturn finds: esp after the handler's ret
    assert_eq!(rt_sigreturn_uc(r.esp + 4), fa + RT_UC as u64);
    // retcode: mov $173, %eax; int $0x80
    let rc = RT_UC + UC_SIZE;
    assert_eq!(&f[rc..rc + 7], &[0xb8, 173, 0, 0, 0, 0xcd, 0x80]);
}

#[test]
fn plain_frame_and_sigreturn_offsets() {
    let fpu = vec![0u8; 512];
    let out = build(&input(&fpu, SA_RESTORER)).unwrap();
    let r = out.regs;
    let (fa, f) = &out.writes[1];
    assert_eq!(f.len(), SIGFRAME_SIZE);
    assert_eq!((r.esp + 4) % 16, 0);
    assert_eq!((r.edx, r.ecx), (0, 0));
    // sigcontext at +8; the extra mask word
    let sc = &f[8..8 + SC_SIZE];
    assert_eq!(rd32(sc, 80), 2); // oldmask: the low half
    assert_eq!(rd32(f, 720), 1); // extramask: the high half
    // The restorer's popl %eax then int 0x80 (esp = frame + 8)
    assert_eq!(sigreturn_sc(r.esp + 8), fa + 8);
    assert_eq!(sigreturn_sc(r.esp + 8) + EXTRAMASK_FROM_SC, fa + 720);
    assert_eq!(&f[724..732], &[0x58, 0xb8, 119, 0, 0, 0, 0xcd, 0x80]);
}

#[test]
fn frame_refusals_and_alt_stack() {
    let fpu = vec![0u8; 512];
    assert!(build(&input(&fpu, SA_SIGINFO)).is_none(), "no SA_RESTORER");
    let mut i = input(&fpu, SA_SIGINFO | SA_RESTORER);
    i.restorer = 0;
    assert!(build(&i).is_none());
    let mut i = input(&fpu, SA_SIGINFO | SA_RESTORER);
    i.regs.esp = 0x100; // below 0 after the frame
    assert!(build(&i).is_none());
    // The alternate stack: used with SA_ONSTACK
    let mut i = input(&fpu, SA_SIGINFO | SA_RESTORER | SA_ONSTACK);
    i.alt = (0x1000_0000, 0x10000);
    let out = build(&i).unwrap();
    assert!(out.regs.esp >= 0x1000_0000 && out.regs.esp < 0x1001_0000);
    let f = &out.writes[1].1;
    assert_eq!(rd32(f, RT_UC + 8), 0x1000_0000);
    assert_eq!(rd32(f, RT_UC + 16), 0x10000);
    // already on it: below the current esp
    let mut i = input(&fpu, SA_SIGINFO | SA_RESTORER | SA_ONSTACK);
    i.alt = (0x1000_0000, 0x10000);
    i.regs.esp = 0x1000_8000;
    let out = build(&i).unwrap();
    assert!(out.regs.esp < 0x1000_8000);
    assert_eq!(rd32(&out.writes[1].1, RT_UC + 12), SS_ONSTACK);
    // An alternate stack whose top is past 4 GiB: no frame (its pointers would be cut)
    let mut i = input(&fpu, SA_SIGINFO | SA_RESTORER | SA_ONSTACK);
    i.alt = (0xFFFF_0000, 0x20000);
    assert!(build(&i).is_none());
    // ending exactly at 4 GiB is fine
    i.alt = (0xFFFF_0000, 0x10000);
    assert!(build(&i).is_some());
}

#[test]
fn sigcontext_round_trip_and_eflags() {
    let r = regs();
    let sc = sigcontext(&r, 0x1234, 7, (14, 6, 0xdead));
    let back = restore_sigcontext(&sc, 0x202, 0x23, 0x2b);
    assert_eq!(back.fpstate, 0x1234);
    assert_eq!(back.oldmask, 7);
    let b = back.regs;
    assert_eq!((b.eax, b.ebx, b.ecx, b.edx, b.esi, b.edi, b.ebp, b.esp, b.eip), (1, 2, 3, 4, 5, 6, 7, 0x7FF0_0000, 0x0804_9100));
    assert_eq!((b.gs, b.ds), (0x63, 0x2b));
    assert_eq!((rd32(&sc, 48), rd32(&sc, 52), rd32(&sc, 84)), (14, 6, 0xdead));
    // A frame asking for IOPL 3, VM86 or a kernel code segment gets neither
    let mut evil = sc;
    wr32(&mut evil, 64, 0xFFFF_FFFF);
    wr16(&mut evil, 60, 0x10);
    wr16(&mut evil, 72, 0x18);
    let e = restore_sigcontext(&evil, 0x202, 0x23, 0x2b).regs;
    assert_eq!(e.eflags & 0x3000, 0, "IOPL");
    assert_eq!(e.eflags & 0x2_0000, 0, "VM");
    assert_eq!(e.eflags & 0x200, 0x200, "IF stays on");
    assert_eq!(e.eflags & 0x4000, 0, "NT");
    assert_eq!(e.eflags & 0x20_0000, 0, "ID");
    assert_eq!(FIX_EFLAGS, 0x50DD5, "Linux's FIX_EFLAGS");
    // the flags user code may set come back
    assert_eq!(e.eflags & 0x50DD5, 0x50DD5);
    assert_eq!((e.cs, e.ss), (0x23, 0x2b));
}

#[test]
fn fpu_area_headers() {
    let mut fx = vec![0u8; 512];
    wr16(&mut fx, 0, 0x37f); // fcw
    wr16(&mut fx, 2, 0x1234); // fsw
    fx[4] = 0b0000_0001; // st0 valid
    let a = fpu_area(&fx, false, 3);
    assert_eq!(a.len(), FREGS_SIZE + 512);
    assert_eq!(rd32(&a, 0), 0xffff_037f);
    assert_eq!(rd32(&a, 4) & 0xffff, 0x1234);
    assert_eq!(rd32(&a, 8) & 0xffff, 0xfffc, "tag word: st0 valid, the rest empty");
    assert_eq!(rd16(&a, 110), 0, "X86_FXSR_MAGIC");
    // An XSAVE image: the software-reserved words and the trailing magic
    let xs = vec![0u8; 832];
    let a = fpu_area(&xs, true, 7);
    assert_eq!(a.len(), FREGS_SIZE + 832 + 4);
    let img = &a[FREGS_SIZE..];
    assert_eq!(rd32(img, 464), FP_XSTATE_MAGIC1);
    assert_eq!(rd32(img, 468) as usize, FREGS_SIZE + 832 + 4);
    assert_eq!(rd64(img, 472), 7);
    assert_eq!(rd32(img, 480), 832);
    assert_eq!(rd32(img, 832), FP_XSTATE_MAGIC2);
}

// ---------------------------------------------------------------------------------------
// ELF32
// ---------------------------------------------------------------------------------------

/// A minimal i386 ELF: type, entry, and program headers `(type, offset, vaddr, filesz,
/// memsz, flags)`; an interpreter path appended when given.
fn elf(e_type: u16, entry: u32, phs: &[(u32, u32, u32, u32, u32, u32)], interp: Option<&str>) -> Vec<u8> {
    let phoff = 52usize;
    let mut f = vec![0u8; phoff + phs.len() * 32];
    f[..4].copy_from_slice(b"\x7fELF");
    f[4] = 1;
    f[5] = 1;
    f[6] = 1;
    wr16(&mut f, 16, e_type);
    wr16(&mut f, 18, 3);
    wr32(&mut f, 20, 1);
    wr32(&mut f, 24, entry);
    wr32(&mut f, 28, phoff as u32);
    wr16(&mut f, 40, 52);
    wr16(&mut f, 42, 32);
    wr16(&mut f, 44, phs.len() as u16);
    let interp_off = f.len() as u32;
    for (i, p) in phs.iter().enumerate() {
        let o = phoff + i * 32;
        let off = if p.0 == PT_INTERP { interp_off } else { p.1 };
        let fsz = if p.0 == PT_INTERP { interp.map_or(0, |s| s.len() as u32 + 1) } else { p.3 };
        for (k, v) in [p.0, off, p.2, p.2, fsz, p.4, p.5, 0x1000].iter().enumerate() {
            wr32(&mut f, o + k * 4, *v);
        }
    }
    if let Some(s) = interp {
        f.extend_from_slice(s.as_bytes());
        f.push(0);
    }
    f.resize(f.len().max(0x2000), 0);
    f
}

#[test]
fn elf32_exec_and_pie() {
    let e = elf(2, 0x0804_9000, &[(PT_LOAD, 0, 0x0804_8000, 0x1000, 0x1000, 5), (PT_LOAD, 0x1000, 0x0804_9000, 0x100, 0x3000, 6), (PT_GNU_STACK, 0, 0, 0, 0, 6)], None);
    assert!(is_elf32_i386(&e));
    let p = Elf32::parse(&e).unwrap();
    assert!(!p.is_pie());
    assert_eq!(p.entry, 0x0804_9000);
    assert_eq!(p.load_segments().len(), 2);
    assert_eq!(p.span(), Some((0x0804_8000, 0x0804_c000)));
    assert!(!p.exec_stack());
    assert!(p.interp.is_none());
    assert!(is_loadable(&e));
    let d = elf(3, 0x1000, &[(PT_INTERP, 0, 0, 0, 0, 4), (PT_LOAD, 0, 0, 0x2000, 0x2000, 5)], Some("/lib/ld-linux.so.2"));
    let p = Elf32::parse(&d).unwrap();
    assert!(p.is_pie());
    assert_eq!(p.interp.as_deref(), Some("/lib/ld-linux.so.2"));
    assert!(p.exec_stack(), "no PT_GNU_STACK: executable, as Linux for i386");
    assert!(is_loadable(&d));
    assert_eq!(pie_base32(0x8000_0000), 0x5555_5000);
    assert_eq!(pie_base32(0x4000_0000) % 4096, 0);
}

#[test]
fn elf32_refusals() {
    let good = elf(2, 0x0804_8000, &[(PT_LOAD, 0, 0x0804_8000, 0x1000, 0x1000, 5)], None);
    let mut b = good.clone();
    b[4] = 2;
    assert_eq!(Elf32::parse(&b).unwrap_err(), ElfError::Not64Bit);
    assert!(!is_elf32_i386(&b));
    let mut b = good.clone();
    wr16(&mut b, 18, 62);
    assert_eq!(Elf32::parse(&b).unwrap_err(), ElfError::UnsupportedMachine);
    let mut b = good.clone();
    wr16(&mut b, 16, 4);
    assert_eq!(Elf32::parse(&b).unwrap_err(), ElfError::UnsupportedType);
    let mut b = good.clone();
    wr32(&mut b, 28, 0x7FFF_0000);
    assert_eq!(Elf32::parse(&b).unwrap_err(), ElfError::ProgramHeaderOutOfBounds);
    let mut b = good.clone();
    wr16(&mut b, 42, 56);
    assert_eq!(Elf32::parse(&b).unwrap_err(), ElfError::ProgramHeaderOutOfBounds);
    assert_eq!(Elf32::parse(&good[..20]).unwrap_err(), ElfError::BufferTooSmall);
    // Fixed segments outside the low window (above 2 GiB here) or a span wrapping 4 GiB
    let high = elf(2, 0x9000_0000, &[(PT_LOAD, 0, 0x9000_0000, 0x1000, 0x1000, 5)], None);
    assert!(Elf32::parse(&high).is_ok());
    assert!(!is_loadable(&high));
    let wrap = elf(2, 0x1000, &[(PT_LOAD, 0, 0xFFFF_F000, 0x1000, 0x2000, 5)], None);
    assert_eq!(Elf32::parse(&wrap).unwrap().span(), None);
    assert!(!is_loadable(&wrap));
    let low = elf(2, 0x1000, &[(PT_LOAD, 0, 0x1000, 0x1000, 0x1000, 5)], None);
    assert!(!is_loadable(&low), "below mmap_min_addr");
    // An interpreter path outside the file
    let mut b = elf(3, 0x1000, &[(PT_INTERP, 0, 0, 0, 0, 4), (PT_LOAD, 0, 0, 0x1000, 0x1000, 5)], Some("/lib/ld-linux.so.2"));
    wr32(&mut b, 52 + 4, 0x10_0000);
    assert_eq!(Elf32::parse(&b).unwrap_err(), ElfError::SegmentOutOfBounds);
    // A 64-bit file is not an i386 one
    let mut b64 = good.clone();
    b64[4] = 2;
    wr16(&mut b64, 18, 62);
    assert!(!is_elf32_i386(&b64));
}

#[test]
fn elf32_stack() {
    let top = 0x7FFF_F000u64;
    let st = build_stack(top, &["prog", "-x"], &["A=1"], "/tmp/prog", [7; 16], &[(6, 4096), (9, 0x0804_9000)]);
    assert_eq!(st.sp % 16, 0);
    assert_eq!(st.sp + st.block.len() as u64, top);
    let w = |i: usize| rd32(&st.block, i * 4);
    let s = |a: u32| {
        let off = (a as u64 - st.sp) as usize;
        let end = st.block[off..].iter().position(|&c| c == 0).unwrap();
        alloc::string::String::from_utf8(st.block[off..off + end].to_vec()).unwrap()
    };
    assert_eq!(w(0), 2); // argc
    assert_eq!(s(w(1)), "prog");
    assert_eq!(s(w(2)), "-x");
    assert_eq!(w(3), 0);
    assert_eq!(s(w(4)), "A=1");
    assert_eq!(w(5), 0);
    // auxv: the given entries, then AT_RANDOM, AT_EXECFN, AT_PLATFORM, AT_NULL
    let mut aux = Vec::new();
    let mut i = 6;
    loop {
        aux.push((w(i), w(i + 1)));
        if w(i) == 0 {
            break;
        }
        i += 2;
    }
    assert_eq!(aux[0], (6, 4096));
    assert_eq!(aux[1], (9, 0x0804_9000));
    assert_eq!(aux[2].0, 25);
    let r = (aux[2].1 as u64 - st.sp) as usize;
    assert_eq!(&st.block[r..r + 16], &[7; 16]);
    assert_eq!((aux[3].0, s(aux[3].1).as_str()), (31, "/tmp/prog"));
    assert_eq!((aux[4].0, s(aux[4].1).as_str()), (15, "i686"));
    assert_eq!(aux[5], (0, 0));
    assert_eq!(st.auxv.len(), aux.len() * 8);
    assert_eq!(st.args.0, w(1) as u64);
    assert_eq!(st.args.1, w(4) as u64);
    // Every pointer is a 32-bit address inside the block
    for &(_, v) in &aux[2..5] {
        assert!(v as u64 >= st.sp && (v as u64) < top);
    }
}

// ---- wave 16 review round 1 ----

#[test]
fn cmsg_cut_rights_are_returned_for_closing() {
    let fds = |v: &[u32]| v.iter().flat_map(|x| x.to_le_bytes()).collect::<Vec<u8>>();
    let b32 = [cmsg32(1, 1, &fds(&[3, 4, 5])), cmsg32(1, 1, &fds(&[6, 7]))].concat();
    let b64 = cmsg32_to64(&b32).unwrap();
    // Room for the first message only: the second's descriptors are to be closed
    let (v, cut, drop) = cmsg64_to32(&b64, 24);
    assert!(cut);
    assert_eq!(v, cmsg32(1, 1, &fds(&[3, 4, 5])));
    assert_eq!(drop, vec![6, 7]);
    // Room for two descriptors of the first: they stay (as Linux), the rest close
    let (v, cut, drop) = cmsg64_to32(&b64, 20);
    assert!(cut);
    assert_eq!(v, cmsg32(1, 1, &fds(&[3, 4])));
    assert_eq!(drop, vec![5, 6, 7]);
    // No room for a header: everything closes, nothing is written
    let (v, cut, drop) = cmsg64_to32(&b64, 8);
    assert!(cut && v.is_empty());
    assert_eq!(drop, vec![3, 4, 5, 6, 7]);
    // A cut message that is not SCM_RIGHTS carries no descriptors
    let cred = fds(&[100, 1000, 1000]);
    let b64 = cmsg32_to64(&[cmsg32(1, 2, &cred), cmsg32(1, 1, &fds(&[9]))].concat()).unwrap();
    let (v, cut, drop) = cmsg64_to32(&b64, 16);
    assert!(cut);
    assert_eq!(drop, vec![9]);
    assert!(v.len() <= 16);
}

#[test]
fn group_req_layouts() {
    let mut g = vec![0u8; GROUP_REQ32_SIZE];
    wr32(&mut g, 0, 7); // interface
    wr16(&mut g, 4, 2); // AF_INET
    g[8..12].copy_from_slice(&[224, 0, 0, 251]);
    let o = group_req32_to64(&g);
    assert_eq!(o.len(), 136);
    assert_eq!(rd32(&o, 0), 7);
    assert_eq!(rd32(&o, 4), 0);
    assert_eq!(rd16(&o, 8), 2);
    assert_eq!(&o[12..16], &[224, 0, 0, 251]);
    let mut s = vec![0u8; GROUP_SOURCE_REQ32_SIZE];
    wr16(&mut s, 132, 2);
    s[136..140].copy_from_slice(&[10, 0, 0, 1]);
    let o = group_req32_to64(&s);
    assert_eq!(o.len(), 264);
    assert_eq!(rd16(&o, 136), 2);
    assert_eq!(&o[140..144], &[10, 0, 0, 1]);
}

#[test]
fn ioctl_allowlist() {
    // Terminals pass unchanged
    for cmd in [0x5401u32, 0x5413, 0x541B, 0x5421, 0x8004_5430, 0x4004_5431, 0x5451, 0x545D] {
        assert_eq!(table::ioctl64(cmd), Some(cmd), "{cmd:#x}");
    }
    // serial_struct holds a pointer: refused
    for cmd in [0x541Eu32, 0x541F, 0x5458, 0x545A, 0x545B] {
        assert_eq!(table::ioctl64(cmd), None, "{cmd:#x}");
    }
    // FS_IOC32_GETFLAGS/SETFLAGS map to the 64-bit numbers; other 'f' ones are refused
    assert_eq!(table::ioctl64(0x8004_6601), Some(0x8008_6601));
    assert_eq!(table::ioctl64(0x4004_6602), Some(0x4008_6602));
    assert_eq!(table::ioctl64(0xC020_660B), None); // FS_IOC_FIEMAP
    assert_eq!(table::ioctl64(0x8008_6601), None); // the 64-bit number from 32-bit code
    // Sockets: the int ones only
    assert_eq!(table::ioctl64(0x8903), Some(0x8903));
    assert_eq!(table::ioctl64(0x8906), None); // SIOCGSTAMP
    assert_eq!(table::ioctl64(0x8915), None); // SIOCGIFADDR (ifreq)
    // Anything else (DRM, evdev, ALSA): not yet
    assert_eq!(table::ioctl64(0xC010_6400), None);
    assert_eq!(table::ioctl64(0x8018_4502), None);
}

// ---- wave 16 review round 2 ----

#[test]
fn ioctl_allowlist_block_and_perf() {
    // Same layout on both ABIs
    for cmd in [0x125Du32, 0x125E, 0x125F, 0x1261, 0x1268, 0x1277, 0x1278, 0x1279, 0x127A, 0x127B, 0x127C, 0x127D, 0x127E, 0x127F, 0x8004_1284, 0x8004_1285] {
        assert_eq!(table::ioctl64(cmd), Some(cmd), "{cmd:#x}");
    }
    // size_t-numbered: the 64-bit numbers
    assert_eq!(table::ioctl64(0x8004_1272), Some(0x8008_1272)); // BLKGETSIZE64
    assert_eq!(table::ioctl64(0x8004_1270), Some(0x8008_1270)); // BLKBSZGET
    // A long or pointers: refused
    assert_eq!(table::ioctl64(0x1260), None); // BLKGETSIZE
    assert_eq!(table::ioctl64(0x1269), None); // BLKPG
    assert_eq!(table::ioctl64(0x0301), None); // HDIO_GETGEO
    // perf_event: ENABLE, DISABLE, RESET only
    for cmd in [0x2400u32, 0x2401, 0x2403] {
        assert_eq!(table::ioctl64(cmd), Some(cmd));
    }
    assert_eq!(table::ioctl64(0x2402), None); // REFRESH
    assert_eq!(table::ioctl64(0x8008_2407), None); // ID (a u64 pointer, 64-bit number)
}

#[test]
fn rights_kept_for_the_program() {
    let fds = |v: &[u32]| v.iter().flat_map(|x| x.to_le_bytes()).collect::<Vec<u8>>();
    let cred = fds(&[100, 1000, 1000]);
    let b = [cmsg32(1, 1, &fds(&[3, 4])), cmsg32(1, 2, &cred), cmsg32(1, 1, &fds(&[9]))].concat();
    assert_eq!(rights_of32(&b), vec![3, 4, 9]);
    assert!(rights_of32(&cmsg32(1, 2, &cred)).is_empty());
    // What cmsg64_to32 keeps is what rights_of32 finds: with the cut ones, every descriptor
    let b64 = cmsg32_to64(&[cmsg32(1, 1, &fds(&[3, 4, 5])), cmsg32(1, 1, &fds(&[6]))].concat()).unwrap();
    let (v, _, drop) = cmsg64_to32(&b64, 20);
    let mut all = rights_of32(&v);
    all.extend(drop);
    assert_eq!(all, vec![3, 4, 5, 6]);
    // A truncated header ends the walk
    let mut bad = cmsg32(1, 1, &fds(&[7]));
    wr32(&mut bad, 0, 400);
    assert!(rights_of32(&bad).is_empty());
}
