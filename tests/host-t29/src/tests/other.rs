//! The brief's files that `tests/host` already covers well (mm.rs, seccomp.rs,
//! userfaultfd.rs, types.rs): checks of them as this crate builds them, through the system
//! call table (mod.rs) and directly.

use super::common::*;
use crate::arch::syscall::SyscallFrame;
use crate::compat::linux::{self as lx, dispatch_checked, dispatch_linux_syscall};
use crate::memory::vm::{Mm, PAGE_SIZE};
use std::sync::Arc;

fn sc(nr: u64, a: [u64; 6]) -> i64 {
    let mut f = SyscallFrame { rax: nr, rdi: a[0], rsi: a[1], rdx: a[2], r10: a[3], r8: a[4], r9: a[5], ..Default::default() };
    dispatch_checked(&mut f)
}

#[test]
fn memory_calls_go_to_the_address_space() {
    let _g = setup();
    global_frames();
    spawn(6000, 0);
    run(6000);
    let mm = Arc::new(crate::sync::YieldLock::new(Mm::new().unwrap()));
    fake::task(6000, |t| t.mm = Some(mm.clone()));
    let before = lx::LINUX_STATS.lock().memory_calls;
    let a = sc(9, [0, 3 * PAGE_SIZE, 3, 0x22, -1i64 as u64, 0]);
    assert!(a > 0 && a as u64 % PAGE_SIZE == 0, "mmap");
    assert!(mm.lock().find_vma(a as u64).is_some());
    assert_eq!(sc(10, [a as u64, PAGE_SIZE, 1, 0, 0, 0]), 0, "mprotect");
    assert_eq!(sc(28, [a as u64, PAGE_SIZE, 4, 0, 0, 0]), 0, "madvise(DONTNEED)");
    let mut vec = [9u8; 3];
    assert_eq!(sc(27, [a as u64, 3 * PAGE_SIZE, mptr(&mut vec), 0, 0, 0]), 0, "mincore");
    assert_eq!(sc(26, [a as u64, PAGE_SIZE, 4, 0, 0, 0]), 0, "msync");
    let b = sc(25, [a as u64 + PAGE_SIZE, 2 * PAGE_SIZE, 4 * PAGE_SIZE, 1, 0, 0]);
    assert!(b > 0, "mremap: {b}");
    assert_eq!(sc(11, [b as u64, 4 * PAGE_SIZE, 0, 0, 0, 0]), 0, "munmap");
    assert!(mm.lock().find_vma(b as u64).is_none());
    assert!(sc(12, [0, 0, 0, 0, 0, 0]) >= 0, "brk(0): the current break");
    assert_eq!(lx::LINUX_STATS.lock().memory_calls, before + 8);
    assert!(lx::mm::current_mm().is_some());
    // The legacy path of a task without an address space
    fake::task(6000, |t| t.mm = None);
    assert_eq!(sc(9, [0, 0, 3, 0x22, -1i64 as u64, 0]), -22);
    let p = sc(9, [0, 100, 3, 0x22, -1i64 as u64, 0]);
    assert!(p > 0);
    assert_eq!(fake::USER_RANGES.with_borrow(|v| v.last().copied()), Some((p as u64, 4096)));
    assert_eq!(sc(10, [0; 6]), 0);
    assert_eq!(sc(11, [0; 6]), 0);
    fake::task(6000, |t| t.brk = 0x1000);
    assert_eq!(sc(12, [0x3000, 0, 0, 0, 0, 0]), 0x3000);
    assert_eq!(sc(12, [0x2000, 0, 0, 0, 0, 0]), 0x3000, "never shrinks");
    assert_eq!(sc(13, [0; 6]), -22, "rt_sigaction goes to proc.rs first");
}

#[test]
fn seccomp_through_the_table() {
    let _g = setup();
    spawn(6010, 0);
    run(6010);
    // SECCOMP_SET_MODE_STRICT: afterwards only read/write/exit/sigreturn
    assert_eq!(sc(157, [38, 1, 0, 0, 0, 0]), 0, "no_new_privs");
    assert_eq!(lx::seccomp::status_of(6010).0, true);
    assert_eq!(sc(317, [0, 0, 0, 0, 0, 0]), 0, "strict mode");
    assert_eq!(lx::seccomp::status_of(6010).1, 1);
    let mut f = SyscallFrame { rax: 39, ..Default::default() };
    panics_with("task::exit_group", || {
        dispatch_linux_syscall(&mut f);
    });
    let mut w = SyscallFrame { rax: 1, rdi: 99, rsi: 0, rdx: 0, ..Default::default() };
    assert_eq!(dispatch_linux_syscall(&mut w), 0, "write is allowed (0 bytes)");
}

#[test]
fn userfaultfd_through_the_table() {
    let _g = setup();
    spawn(6020, 0);
    run(6020);
    assert_eq!(sc(323, [1 << 20, 0, 0, 0, 0, 0]), -22, "unknown flag");
    assert!(!lx::userfaultfd::active());
}

#[test]
fn abi_types() {
    let _g = setup();
    let u = lx::types::LinuxUtsname::default();
    assert_eq!(&u.sysname[..6], b"Linux\0");
    assert_eq!(&u.machine[..7], b"x86_64\0");
    assert_eq!(core::mem::size_of::<lx::types::LinuxStat>(), 144, "struct stat");
    assert_eq!(core::mem::size_of::<lx::types::LinuxIovec>(), 16);
    assert_eq!(core::mem::size_of::<lx::types::LinuxTimespec>(), 16);
    assert_eq!(core::mem::size_of::<lx::types::LinuxMsghdr>(), 56, "struct msghdr");
    let st = lx::types::LinuxStat::default();
    assert_eq!(st.st_size, 0);
}

// w19-a begin: `compat::linux::argnorm`
mod argnorm {
    use crate::compat::linux::argnorm::{normalize, restore, spec};

    #[test]
    fn descriptors_are_ints() {
        // ioctl(fd, unsigned cmd, arg): the descriptor sign-extended, the command
        // zero-extended (musl passes `int req`: 0xffff_ffff_8004_5430 is TIOCGPTN)
        let mut a = [0x9_0000_0008, 0xffff_ffff_8004_5430, 0x7fff_0000_1234, 7, 8, 9];
        let old = normalize(16, &mut a).expect("changed");
        assert_eq!(a, [8, 0x8004_5430, 0x7fff_0000_1234, 7, 8, 9], "the pointer argument stays");
        assert_eq!(old[0], 0x9_0000_0008);
        // -1 as an int in a 64-bit register, or only in the low half: -1 both times
        let mut a = [0xffff_ffff, 0, 0, 0, 0, 0];
        normalize(3, &mut a);
        assert_eq!(a[0], u64::MAX);
        let mut a = [u64::MAX, 0, 0, 0, 0, 0];
        assert!(normalize(3, &mut a).is_none(), "nothing to change");
        // AT_FDCWD in the low half only
        let mut a = [0xffff_ff9c, 0x1000, 0x80000, 0o644, 0, 0];
        normalize(257, &mut a);
        assert_eq!(a[0] as i64, -100);
        // mmap: only the descriptor (argument 4); the length and offset are 64-bit
        let mut a = [0, 1 << 40, 3, 0x22, 0xffff_ffff, 1 << 33];
        normalize(9, &mut a);
        assert_eq!(a, [0, 1 << 40, 3, 0x22, u64::MAX, 1 << 33]);
    }

    #[test]
    fn calls_without_32_bit_arguments_are_untouched() {
        for nr in [2u64, 4, 6, 10, 11, 12, 56, 57, 59, 60, 61, 62, 202, 231, 322, 436, 1000] {
            let mut a = [u64::MAX - 1, 0xdead_beef_0000_0001, 3, 4, 5, 6];
            if spec(nr) == 0 {
                assert!(normalize(nr, &mut a).is_none(), "{nr}");
                assert_eq!(a[1], 0xdead_beef_0000_0001);
            }
        }
        assert_eq!(spec(59), 0, "execve");
        assert_eq!(spec(322), 0, "execveat (the call replaces the registers)");
        assert_eq!(spec(93) >> 2, 0, "fchown's uid and gid stay (-1: unchanged)");
    }

    #[test]
    fn review_1_calls() {
        // futex(uaddr, int op, u32 val, timeout, uaddr2, u32 val3)
        let mut a = [0x7f00_0000_1000, 0xffff_0000_0080, 0x1_0000_0002, 0x7f00_0000_2000, 0x7f00_0000_3000, 0xdead_ffff_ffff];
        assert!(normalize(202, &mut a).is_some());
        assert_eq!(a, [0x7f00_0000_1000, 0x80, 2, 0x7f00_0000_2000, 0x7f00_0000_3000, 0xffff_ffff]);
        // kill(-1, sig) with a dirty upper half: still -1, the signal cut
        let mut a = [0x0000_0005_ffff_ffff, 0x3_0000_000f, 0, 0, 0, 0];
        normalize(62, &mut a);
        assert_eq!(a[..2], [u64::MAX, 15]);
        // eventfd2(unsigned count, int flags), pipe2(fds, int flags)
        let mut a = [0x1_0000_0000, 0x2_0008_0800, 0, 0, 0, 0];
        normalize(290, &mut a);
        assert_eq!(a[..2], [0, 0x80800]);
        let mut a = [0x7f00_0000_1000, 0x2_0008_0800, 0, 0, 0, 0];
        normalize(293, &mut a);
        assert_eq!(a[..2], [0x7f00_0000_1000, 0x80800]);
        // mprotect's prot is unsigned long in Linux: as it is
        assert_eq!(spec(10), 0);
    }

    #[test]
    fn restore_gives_the_registers_back() {
        let orig = [0x9_0000_0008, 0x1_0000_5421, 5, 6, 7, 8];
        let mut a = orig;
        let old = normalize(16, &mut a).unwrap();
        restore(16, &mut a, &old);
        assert_eq!(a, orig);
        // A register the call set itself keeps its new value
        let mut a = orig;
        let old = normalize(16, &mut a).unwrap();
        a[0] = 42;
        restore(16, &mut a, &old);
        assert_eq!(a[0], 42);
        assert_eq!(a[1], 0x1_0000_5421);
    }
}
// w19-a end
