//! Tests for the Linux memory syscalls in `src/compat/linux/mm.rs`: argument
//! validation in `mmap`/`munmap`/`mprotect`/`brk`/`mremap`/`madvise`/
//! `mincore`, mapping each kind of file descriptor, and the shared
//! per-inode page cache (`InodeObject`).
//!
//! These wrappers sit in front of the real `Mm` (tests/vm.rs). Descriptors,
//! inode contents and the current task's address space come from the fakes
//! in `src/fake.rs`.

mod common;

use std::sync::Arc;

use hydra_hosttests::compat::linux::chardev::CharDevice;
use hydra_hosttests::compat::linux::memfd::MemFd;
use hydra_hosttests::compat::linux::mm::*;
use hydra_hosttests::fake;
use hydra_hosttests::fs::FileDescriptor;
use hydra_hosttests::memory::frame_allocator::{frame_refcount, FRAME_ALLOCATOR};
use hydra_hosttests::memory::vm::{MappedObject, Mm, BufferObject, LOW_USER_END, LOW_USER_START, PAGE_SIZE, PROT_READ, PROT_WRITE, USER_SPACE_START};
use spin::Mutex;

const P: u64 = PAGE_SIZE;
const RW: u64 = (PROT_READ | PROT_WRITE) as u64;
const A: u64 = USER_SPACE_START + 0x2000_0000;
#[allow(dead_code)]
const EBADF: i64 = -9;
const ENOMEM: i64 = -12;
const EACCES: i64 = -13;
const ENODEV: i64 = -19;
const EINVAL: i64 = -22;
const ANON_PRIVATE: u64 = MAP_ANONYMOUS | MAP_PRIVATE;

fn used() -> u64 {
    FRAME_ALLOCATOR.lock().allocated_memory()
}

/// Fresh address space and fakes; checks for leaked frames afterwards.
fn with_mm(f: impl FnOnce(&hydra_hosttests::sync::YieldLock<Mm>)) {
    let _g = common::serial();
    common::global_frames();
    fake::reset();
    let before = used();
    {
        let mm = hydra_hosttests::sync::YieldLock::new(Mm::new().unwrap());
        f(&mm);
        fake::FDS.with_borrow_mut(|f| f.open.clear()); // drop descriptors before the pool check
    }
    // The page cache keeps files after their last mapping: let go of them before the count
    cache_drop_all();
    assert_eq!(used(), before, "frames leaked");
}

fn peek(mm: &hydra_hosttests::sync::YieldLock<Mm>, addr: u64, len: usize) -> Vec<u8> {
    let mut m = mm.lock();
    m.prefault(addr, len as u64, false).unwrap();
    (0..len as u64).map(|i| unsafe { *(m.translate(addr + i).unwrap().as_u64() as *const u8) }).collect()
}

fn install(fd: usize, d: FileDescriptor) {
    fake::FDS.with_borrow_mut(|f| f.install(fd, d));
}

// ------------------------------------------------------------------ mmap

#[test]
fn mmap_validates_arguments() {
    with_mm(|mm| {
        assert_eq!(sys_mmap(mm, 0, 0, RW, ANON_PRIVATE, -1, 0), EINVAL, "zero length");
        assert_eq!(sys_mmap(mm, 0, P, RW, ANON_PRIVATE, -1, 100), EINVAL, "unaligned offset");
        assert_eq!(sys_mmap(mm, 0, P, RW, MAP_ANONYMOUS, -1, 0), EINVAL, "neither SHARED nor PRIVATE");
        assert_eq!(sys_mmap(mm, A + 1, P, RW, ANON_PRIVATE | MAP_FIXED, -1, 0), EINVAL);
    });
}

#[test]
fn anonymous_mappings() {
    with_mm(|mm| {
        let a = sys_mmap(mm, 0, 3 * P, RW, ANON_PRIVATE, -1, 0);
        assert!(a > 0 && a as u64 % P == 0);
        assert!(!mm.lock().find_vma(a as u64).unwrap().shared);
        let s = sys_mmap(mm, 0, P, RW, MAP_ANONYMOUS | MAP_SHARED, -1, 0);
        assert!(mm.lock().find_vma(s as u64).unwrap().shared);
        assert_eq!(sys_mmap(mm, A, P, RW, ANON_PRIVATE | MAP_FIXED, -1, 0), A as i64);
        assert_eq!(sys_mmap(mm, A, P, RW, ANON_PRIVATE | MAP_FIXED_NOREPLACE, -1, 0), -17, "EEXIST");
    });
}

/// w22-c: a MAP_SHARED|MAP_ANONYMOUS page first touched after fork is the same page in
/// parent and child (each got its own zero page before), and MADV_DONTNEED keeps it.
#[test]
fn shared_anonymous_memory_stays_shared_across_fork() {
    with_mm(|mm| {
        let s = sys_mmap(mm, 0, 2 * P, RW, MAP_ANONYMOUS | MAP_SHARED, -1, 0) as u64;
        // (page 0 touched before the fork, page 1 not)
        mm.lock().write_bytes(s, b"pre").unwrap();
        let child = hydra_hosttests::sync::YieldLock::new(mm.lock().fork().unwrap());
        child.lock().write_bytes(s + P, b"kid").unwrap();
        assert_eq!(peek(mm, s + P, 3), b"kid", "the parent sees the child's write to an untouched page");
        mm.lock().write_bytes(s, b"par").unwrap();
        assert_eq!(peek(&child, s, 3), b"par", "the child sees the parent's write");
        assert_eq!(sys_madvise(mm, s, 2 * P, MADV_DONTNEED), 0);
        assert_eq!(peek(mm, s + P, 3), b"kid", "MADV_DONTNEED keeps shared contents (Linux shmem)");
        // private anonymous memory stays private
        let p = sys_mmap(mm, 0, P, RW, ANON_PRIVATE, -1, 0) as u64;
        let child2 = hydra_hosttests::sync::YieldLock::new(mm.lock().fork().unwrap());
        child2.lock().write_bytes(p, b"own").unwrap();
        assert_eq!(peek(mm, p, 3), [0; 3]);
        drop(child2);
        drop(child);
    });
}

#[test]
fn map_32bit_places_mappings_in_the_low_window() {
    // Below 2 GiB: Hydra's low user window [64 KiB, 1 GiB) (Linux uses [1 GiB, 2 GiB),
    // which is kernel space here); a free hint is used first
    const LO: u64 = LOW_USER_START;
    const HI: u64 = LOW_USER_END;
    with_mm(|mm| {
        let a = sys_mmap(mm, 0, 4 * P, RW, ANON_PRIVATE | MAP_32BIT, -1, 0) as u64;
        assert!(a >= LO && a + 4 * P <= HI, "{a:#x} outside the window");
        let b = sys_mmap(mm, 0, P, RW, ANON_PRIVATE | MAP_32BIT, -1, 0) as u64;
        assert!(b >= LO && b + P <= HI && (b + P <= a || b >= a + 4 * P), "second mapping overlaps or escapes");
        assert_eq!(sys_mmap(mm, A, P, RW, ANON_PRIVATE | MAP_32BIT, -1, 0), A as i64, "free hint taken as is");
        // A taken hint falls back to the window, not to the top of the address space
        let c = sys_mmap(mm, A, P, RW, ANON_PRIVATE | MAP_32BIT, -1, 0) as u64;
        assert!(c >= LO && c + P <= HI, "{c:#x}");
        // The window full: ENOMEM rather than a high address
        assert_eq!(sys_mmap(mm, LO, HI - LO, RW, ANON_PRIVATE | MAP_FIXED, -1, 0), LO as i64);
        assert_eq!(sys_mmap(mm, 0, P, RW, ANON_PRIVATE | MAP_32BIT, -1, 0), ENOMEM);
    });
}

#[test]
fn fixed_maps_over_kernel_slots_look_occupied() {
    // In the host tests' layout every low slot but the first GiB is the kernel's
    const KERNEL_SLOT: u64 = 0x4000_0000;
    with_mm(|mm| {
        assert_eq!(sys_mmap(mm, KERNEL_SLOT, P, RW, ANON_PRIVATE | MAP_FIXED_NOREPLACE, -1, 0), -17, "EEXIST: taken");
        assert_eq!(sys_mmap(mm, KERNEL_SLOT, P, RW, ANON_PRIVATE | MAP_FIXED, -1, 0), ENOMEM, "MAP_FIXED cannot replace it");
        // Straddling the end of the program's window into the kernel's slot: the same
        assert_eq!(sys_mmap(mm, KERNEL_SLOT - P, 2 * P, RW, ANON_PRIVATE | MAP_FIXED_NOREPLACE, -1, 0), -17);
        // Not user addresses at all: EINVAL as before
        assert_eq!(sys_mmap(mm, 0xFFFF_8000_0000_0000, P, RW, ANON_PRIVATE | MAP_FIXED, -1, 0), EINVAL);
        // A hint there is just ignored
        let a = sys_mmap(mm, KERNEL_SLOT, P, RW, ANON_PRIVATE, -1, 0);
        assert!(a > 0 && a as u64 != KERNEL_SLOT);
    });
}

#[test]
fn fd_minus_one_without_map_anonymous_is_anonymous() {
    // What Linux does too: a private mapping of fd -1 is treated as anonymous.
    with_mm(|mm| {
        assert!(sys_mmap(mm, 0, P, RW, MAP_PRIVATE, -1, 0) > 0);
    });
}

#[test]
fn mapping_a_memfd_shares_its_pages() {
    with_mm(|mm| {
        let m = MemFd::new("pool");
        m.lock().write_at(0, &vec![5u8; 2 * P as usize]);
        install(4, FileDescriptor::MemFd { memfd: m.clone(), flags: 2 });
        let a = sys_mmap(mm, 0, 2 * P, RW, MAP_SHARED, 4, P) as u64;
        mm.lock().write_bytes(a, b"hi").unwrap();
        let mut buf = [0u8; 3];
        m.lock().read_at(P as usize, &mut buf);
        assert_eq!(&buf, b"hi\x05", "offset P maps the second page, writes reach the memfd");
        let name = mm.lock().find_vma(a).unwrap().name.clone();
        assert_eq!(name.as_deref(), Some("/memfd:pool (deleted)"), "as /proc/<pid>/maps shows it");
    });
}

#[test]
fn mapping_a_zfs_file() {
    with_mm(|mm| {
        let ino = 9001;
        let content: Vec<u8> = (0..P as usize + 100).map(|i| i as u8).collect();
        fake::INODES.with_borrow_mut(|m| m.insert(ino, content.clone()));
        let vnode = Arc::new(Mutex::new(fake::Vnode { ino, path: "/usr/lib/libz.so".into(), readable: true, writable: false }));
        install(5, FileDescriptor::Vnode(vnode));
        let a = sys_mmap(mm, 0, 2 * P, PROT_READ as u64, MAP_PRIVATE, 5, 0) as u64;
        assert_eq!(peek(mm, a + P, 100), &content[P as usize..], "page cache filled from ZFS");
        assert_eq!(mm.lock().find_vma(a).unwrap().name.as_deref(), Some("/usr/lib/libz.so"));
        assert_eq!(fake::INODE_REFS.with_borrow(|r| r[&ino]), 1, "mapping holds the inode open");
    });
}

/// Writes `data` at `addr` as a program would: a write fault, then the store.
fn poke(mm: &hydra_hosttests::sync::YieldLock<Mm>, addr: u64, data: &[u8]) {
    let mut m = mm.lock();
    m.prefault(addr, data.len() as u64, true).unwrap();
    for (i, b) in data.iter().enumerate() {
        unsafe { *(m.translate(addr + i as u64).unwrap().as_u64() as *mut u8) = *b };
    }
}

/// A writable file of `len` bytes (`i as u8` at offset i) on descriptor 5.
fn writable_file(ino: u64, len: usize) -> Vec<u8> {
    let content: Vec<u8> = (0..len).map(|i| i as u8).collect();
    fake::INODES.with_borrow_mut(|m| m.insert(ino, content.clone()));
    let vnode = Arc::new(Mutex::new(fake::Vnode { ino, path: "/tmp/section".into(), readable: true, writable: true }));
    install(5, FileDescriptor::Vnode(vnode));
    content
}

#[test]
fn a_mapping_of_a_partial_last_page_stays_one_page_aligned_area() {
    with_mm(|mm| {
        writable_file(9201, 2 * P as usize + 14);
        let a = sys_mmap(mm, 0, 2 * P + 14, RW, MAP_PRIVATE, 5, 0) as u64;
        let m = mm.lock();
        let v = m.find_vma(a + 2 * P + 0x200).expect("the tail of the last page is mapped");
        assert_eq!((v.start, v.end), (a, a + 3 * P), "one area over whole pages, not split at the file's end");
    });
}

#[test]
fn shared_file_mappings_write_their_written_pages_back() {
    with_mm(|mm| {
        let ino = 9202;
        let size = 3 * P as usize + 100;
        let mut want = writable_file(ino, size);
        let a = sys_mmap(mm, 0, size as u64, RW, MAP_SHARED, 5, 0) as u64;
        poke(mm, a + 5, b"WINE");                     // page 0 written
        let _ = peek(mm, a + P, 8);                    // page 1 only read
        poke(mm, a + 3 * P + 90, b"0123456789AB");     // across the end of the file
        // Someone writes page 1 with write() meanwhile: an unwritten page must not undo it
        fake::INODES.with_borrow_mut(|m| m.get_mut(&ino).unwrap()[P as usize] = 0xEE);
        want[P as usize] = 0xEE;
        assert_eq!(sys_munmap(mm, a, size as u64), 0);
        want[5..9].copy_from_slice(b"WINE");
        want[3 * P as usize + 90..size].copy_from_slice(b"0123456789");
        let got = fake::INODES.with_borrow(|m| m[&ino].clone());
        assert_eq!(got.len(), size, "the file does not grow");
        assert!(got == want, "written pages went back, the page only read did not");
    });
}

#[test]
fn msync_writes_back_while_mapped_and_checks_its_arguments() {
    with_mm(|mm| {
        let ino = 9203;
        writable_file(ino, 2 * P as usize);
        let a = sys_mmap(mm, 0, 2 * P, RW, MAP_SHARED, 5, 0) as u64;
        poke(mm, a + P + 1, b"sync");
        assert_eq!(sys_msync(mm, a + 1, P, 4), EINVAL, "unaligned address");
        assert_eq!(sys_msync(mm, a, P, 1 | 4), EINVAL, "MS_ASYNC with MS_SYNC");
        assert_eq!(sys_msync(mm, a, P, 8), EINVAL, "unknown flag");
        assert_eq!(sys_msync(mm, a, 2 * P, 4), 0);
        assert_eq!(fake::INODES.with_borrow(|m| m[&ino][P as usize + 1..P as usize + 5].to_vec()), b"sync");
        assert_eq!(sys_msync(mm, a, 4 * P, 4), ENOMEM, "part of the range is unmapped");
        // Written again after the sync, through the mapping that stayed writable, and a
        // page written for the first time: both go back at munmap
        poke(mm, a + P + 1, b"SYNC");
        poke(mm, a, b"x");
        sys_munmap(mm, a, 2 * P);
        assert_eq!(fake::INODES.with_borrow(|m| m[&ino][0]), b'x');
        assert_eq!(fake::INODES.with_borrow(|m| m[&ino][P as usize + 1..P as usize + 5].to_vec()), b"SYNC");
    });
}

#[test]
fn private_file_mappings_never_write_the_file() {
    with_mm(|mm| {
        let ino = 9204;
        let want = writable_file(ino, P as usize);
        let a = sys_mmap(mm, 0, P, RW, MAP_PRIVATE, 5, 0) as u64;
        poke(mm, a, b"private");
        assert_eq!(sys_msync(mm, a, P, 4), 0);
        sys_munmap(mm, a, P);
        assert!(fake::INODES.with_borrow(|m| m[&ino] == want));
    });
}

#[test]
fn write_only_files_cannot_be_mapped() {
    with_mm(|mm| {
        fake::INODES.with_borrow_mut(|m| m.insert(9002, vec![0; 10]));
        let vnode = Arc::new(Mutex::new(fake::Vnode { ino: 9002, path: "/tmp/w".into(), readable: false, writable: true }));
        install(5, FileDescriptor::Vnode(vnode));
        assert_eq!(sys_mmap(mm, 0, P, PROT_READ as u64, MAP_SHARED, 5, 0), EACCES);
        install(6, FileDescriptor::File { path: "/tmp/w".into(), readable: false, writable: false });
        assert_eq!(sys_mmap(mm, 0, P, PROT_READ as u64, MAP_SHARED, 6, 0), EACCES);
    });
}

#[test]
fn path_based_file_descriptors_resolve_their_inode() {
    with_mm(|mm| {
        fake::INODES.with_borrow_mut(|m| m.insert(9003, b"legacy".to_vec()));
        fake::INODE_PATHS.with_borrow_mut(|m| m.insert("/etc/motd".into(), 9003));
        install(6, FileDescriptor::File { path: "/etc/motd".into(), readable: true, writable: false });
        let a = sys_mmap(mm, 0, P, PROT_READ as u64, MAP_PRIVATE, 6, 0) as u64;
        assert_eq!(peek(mm, a, 6), b"legacy");
        install(7, FileDescriptor::File { path: "/gone".into(), readable: true, writable: false });
        assert_eq!(sys_mmap(mm, 0, P, PROT_READ as u64, MAP_PRIVATE, 7, 0), ENODEV);
    });
}

struct FrameBuffer(Arc<BufferObject>);

/// Boilerplate `CharDevice` methods these mmap tests do not exercise.
macro_rules! device_basics {
    () => {
        fn read(&self, _buf: &mut [u8]) -> i64 {
            0
        }
        fn poll_events(&self) -> u32 {
            0
        }
        fn add_wait_queues(&self, _waits: &mut hydra_hosttests::task::wait::WaitSet) {}
        fn rdev(&self) -> u64 {
            0
        }
        fn set_nonblock(&self, _on: bool) {}
        fn nonblock(&self) -> bool {
            false
        }
    };
}

impl CharDevice for FrameBuffer {
    device_basics!();
    fn path(&self) -> String {
        "/dev/fb0".into()
    }
    fn mmap_object(&self) -> Result<Arc<dyn MappedObject>, i64> {
        Ok(self.0.clone())
    }
}

struct NoMmap;

impl CharDevice for NoMmap {
    device_basics!();
    fn path(&self) -> String {
        "/dev/null".into()
    }
    // mmap_object: the trait default (ENODEV)
}

#[test]
fn device_mappings() {
    with_mm(|mm| {
        let fb = BufferObject::new(vec![0xAB; P as usize].into_boxed_slice());
        install(3, FileDescriptor::Device(Arc::new(FrameBuffer(fb))));
        let a = sys_mmap(mm, 0, P, RW, MAP_SHARED, 3, 0) as u64;
        assert_eq!(peek(mm, a, 2), [0xAB, 0xAB]);
        assert_eq!(mm.lock().find_vma(a).unwrap().name.as_deref(), Some("/dev/fb0"));
        install(4, FileDescriptor::Device(Arc::new(NoMmap)));
        assert_eq!(sys_mmap(mm, 0, P, RW, MAP_SHARED, 4, 0), ENODEV);
    });
}

// ------------------------------------------------------------ inode cache

#[test]
fn inode_objects_are_shared_and_release_the_inode() {
    with_mm(|_| {
        let ino = 9100;
        fake::INODES.with_borrow_mut(|m| m.insert(ino, vec![1; 3 * P as usize]));
        let a = inode_object(ino);
        let b = inode_object(ino);
        assert!(Arc::ptr_eq(&a, &b), "one page cache per inode");
        assert_eq!(fake::INODE_REFS.with_borrow(|r| r[&ino]), 1);
        let p = a.get_page(2).unwrap();
        assert_eq!(b.get_page(2), Some(p), "cached");
        assert!(a.get_page(3).is_none(), "past EOF");
        drop((a, b));
        assert_eq!(fake::INODE_REFS.with_borrow(|r| r[&ino]), 1, "the page cache keeps a file after its last mapping");
        cache_drop_all();
        assert_eq!(fake::INODE_REFS.with_borrow(|r| r[&ino]), 0, "released when the cache lets go");
    });
}

#[test]
fn inode_read_errors_do_not_leak_frames() {
    with_mm(|_| {
        fake::INODES.with_borrow_mut(|m| m.insert(9101, vec![1; 100]));
        fake::INODE_READ_FAILS.set(true);
        let o = inode_object(9101);
        assert!(o.get_page(0).is_none());
    });
}

#[test]
fn inode_source_for_exec() {
    with_mm(|_| {
        fake::INODES.with_borrow_mut(|m| m.insert(9102, vec![7; 100_000]));
        let src = inode_source(9102).unwrap();
        assert_eq!((src.head.len(), src.len), (65_536, 100_000));
        assert_eq!(inode_source(424242).err(), Some(-2));
    });
}

#[test]
fn current_mm_comes_from_the_task() {
    with_mm(|_| {
        assert!(current_mm().is_none());
        let mm = Arc::new(hydra_hosttests::sync::YieldLock::new(Mm::new().unwrap()));
        fake::TASK_MM.with_borrow_mut(|m| *m = Some(mm.clone()));
        assert!(Arc::ptr_eq(&current_mm().unwrap(), &mm));
        fake::TASK_MM.with_borrow_mut(|m| *m = None);
    });
}

// ------------------------------------------------- munmap, mprotect, brk

#[test]
fn munmap_validation() {
    with_mm(|mm| {
        sys_mmap(mm, A, 2 * P, RW, ANON_PRIVATE | MAP_FIXED, -1, 0);
        assert_eq!(sys_munmap(mm, A + 1, P), EINVAL);
        assert_eq!(sys_munmap(mm, A, 0), EINVAL);
        assert_eq!(sys_munmap(mm, 0xFFFF_8000_0000_0000, P), EINVAL, "kernel range");
        assert_eq!(sys_munmap(mm, A, u64::MAX), EINVAL, "overflow");
        assert_eq!(sys_munmap(mm, A, 1), 0, "length rounds up to a page");
        assert!(mm.lock().find_vma(A).is_none());
        assert!(mm.lock().find_vma(A + P).is_some());
    });
}

#[test]
fn mprotect_and_brk_pass_through() {
    with_mm(|mm| {
        sys_mmap(mm, A, P, RW, ANON_PRIVATE | MAP_FIXED, -1, 0);
        assert_eq!(sys_mprotect(mm, A, P, PROT_READ as u64), 0);
        assert_eq!(mm.lock().find_vma(A).unwrap().prot, PROT_READ);
        assert_eq!(sys_mprotect(mm, A + 8 * P, P, PROT_READ as u64), ENOMEM);
        {
            let mut m = mm.lock();
            m.brk_start = A + 16 * P;
            m.brk = A + 16 * P;
        }
        assert_eq!(sys_brk(mm, 0), (A + 16 * P) as i64);
        assert_eq!(sys_brk(mm, A + 18 * P), (A + 18 * P) as i64);
    });
}

#[test]
fn mremap_flag_validation() {
    with_mm(|mm| {
        sys_mmap(mm, A, P, RW, ANON_PRIVATE | MAP_FIXED, -1, 0);
        assert_eq!(sys_mremap(mm, A, P, 2 * P, 4, 0), EINVAL, "unknown flag");
        assert_eq!(sys_mremap(mm, A, P, P, MREMAP_FIXED, A + 64 * P), EINVAL, "FIXED needs MAYMOVE");
        assert_eq!(sys_mremap(mm, A, P, 2 * P, 0, 0), A as i64, "grow in place");
        let to = A + 64 * P;
        assert_eq!(sys_mremap(mm, A, 2 * P, 2 * P, MREMAP_MAYMOVE | MREMAP_FIXED, to), to as i64);
    });
}

// -------------------------------------------------------- madvise, mincore

#[test]
fn madvise_dontneed_drops_pages() {
    with_mm(|mm| {
        sys_mmap(mm, A, 2 * P, RW, ANON_PRIVATE | MAP_FIXED, -1, 0);
        mm.lock().write_bytes(A, b"data").unwrap();
        assert_eq!(sys_madvise(mm, A + 1, P, MADV_DONTNEED), EINVAL);
        assert_eq!(sys_madvise(mm, A, P, 3 /* MADV_WILLNEED */), 0, "hints are accepted");
        assert_eq!(peek(mm, A, 4), b"data", "and change nothing");
        assert_eq!(sys_madvise(mm, A, P, MADV_DONTNEED), 0);
        assert_eq!(peek(mm, A, 4), [0; 4], "anonymous pages read back as zero");
        assert_eq!(sys_madvise(mm, A, P, MADV_FREE), 0);
    });
}

#[test]
fn madvise_range_checks_follow_linux() {
    with_mm(|mm| {
        sys_mmap(mm, A, P, RW, ANON_PRIVATE | MAP_FIXED, -1, 0);
        mm.lock().write_bytes(A, b"data").unwrap();
        assert_eq!(sys_madvise(mm, A, 0, MADV_DONTNEED), 0, "an empty range does nothing");
        assert_eq!(peek(mm, A, 4), b"data");
        assert_eq!(sys_madvise(mm, A, u64::MAX - 10, MADV_DONTNEED), EINVAL, "a range that wraps");
        assert_eq!(sys_madvise(mm, A, 2 * P, MADV_DONTNEED), ENOMEM, "the second page is not mapped");
        assert_eq!(peek(mm, A, 4), [0; 4], "the mapped part was still discarded");
    });
}

#[test]
fn madvise_cannot_touch_kernel_memory() {
    let _g = common::serial();
    common::global_frames();
    let mm = hydra_hosttests::sync::YieldLock::new(Mm::new().unwrap());
    // Build a stand-in for the shared kernel half: PML4[256] -> PDPT -> PD -> PT -> one page,
    // mapped at 0xffff_8000_0000_0000 like the kernel's own mappings (no USER bit).
    let (pdpt, pd, pt, page) = {
        let mut fa = FRAME_ALLOCATOR.lock();
        let mut f = || fa.allocate_zeroed_frame().unwrap().start_address().as_u64();
        (f(), f(), f(), f())
    };
    let link = |table: u64, idx: usize, to: u64| unsafe { *(table as *mut u64).add(idx) = to | 0x3 };
    link(mm.lock().cr3(), 256, pdpt);
    link(pdpt, 0, pd);
    link(pd, 0, pt);
    link(pt, 0, page);
    unsafe { *(page as *mut u64) = 0x4B45_524E_454C }; // "KERNEL"
    let kernel = 0xFFFF_8000_0000_0000u64;

    let r = sys_madvise(&mm, kernel, P, MADV_DONTNEED);

    let pte = unsafe { *(pt as *const u64) };
    let intact = pte & 1 == 1 && pte & !0xFFF == page;
    let refs = frame_refcount(x86_64::structures::paging::PhysFrame::containing_address(x86_64::PhysAddr::new(page)));
    // Detach the fake kernel half before `mm` drops (it only frees the user half).
    unsafe { *(mm.lock().cr3() as *mut u64).add(256) = 0 };
    assert!(intact, "madvise from user space cleared a kernel page-table entry (returned {r})");
    assert_eq!(refs, 1, "kernel frame refcount changed");
    assert_ne!(r, 0, "Linux rejects ranges outside the user address space (EINVAL/ENOMEM)");
}

#[test]
fn mincore_reports_mapped_pages() {
    with_mm(|mm| {
        sys_mmap(mm, A, 3 * P, RW, ANON_PRIVATE | MAP_FIXED, -1, 0);
        let mut vec = [0u8; 3];
        // No current Mm (`vm::CURRENT_MM` is null), so the result is written straight to `vec`.
        assert_eq!(sys_mincore(mm, A, 3 * P, vec.as_mut_ptr() as u64), 0);
        assert_eq!(vec, [1, 1, 1]);
        assert_eq!(sys_mincore(mm, A + 1, P, vec.as_mut_ptr() as u64), EINVAL);
        assert_eq!(sys_mincore(mm, A, 4 * P, vec.as_mut_ptr() as u64), ENOMEM, "last page unmapped");
        assert_eq!(sys_mincore(mm, A, u64::MAX - 10, vec.as_mut_ptr() as u64), ENOMEM, "a range that wraps");
        assert_eq!(sys_mincore(mm, 0xffff_8000_0000_0000, P, vec.as_mut_ptr() as u64), ENOMEM, "kernel addresses");
    });
}

#[test]
fn map_32bit_uses_the_first_2_gib_when_the_kernel_leaves_slot_1() {
    let _g = common::serial();
    common::global_frames();
    fake::reset();
    let _l = common::LowLayout::kernel_at(&[(2 << 30, 5 << 30)]);
    let before = used();
    {
        let mm = hydra_hosttests::sync::YieldLock::new(Mm::new().unwrap());
        let a = sys_mmap(&mm, 0, P, RW, ANON_PRIVATE | MAP_32BIT, -1, 0) as u64;
        assert_eq!(a, (2 << 30) - P, "the top of the [64 KiB, 2 GiB) window");
        mm.lock().write_bytes(a, b"x").unwrap();
    }
    assert_eq!(used(), before);
}

/// A root-owned file opened read-only at fd 5; returns its inode.
fn read_only_binary(ino: u64) -> u64 {
    fake::INODES.with_borrow_mut(|m| m.insert(ino, b"\x7fELF root-owned code".to_vec()));
    let v = fake::Vnode { ino, path: "/usr/bin/sudo".into(), readable: true, writable: false };
    install(5, FileDescriptor::Vnode(Arc::new(Mutex::new(v))));
    ino
}

#[test]
fn read_only_files_map_privately_or_shared_read_only() {
    with_mm(|mm| {
        read_only_binary(9300);
        assert!(sys_mmap(mm, 0, P, RW, MAP_PRIVATE, 5, 0) > 0, "private writable copy");
        assert!(sys_mmap(mm, 0, P, PROT_READ as u64, MAP_SHARED, 5, 0) > 0, "shared read-only");
    });
}

#[test]
fn shared_writable_mappings_need_a_writable_descriptor() {
    with_mm(|mm| {
        let ino = read_only_binary(9301);
        let r = sys_mmap(mm, 0, P, RW, MAP_SHARED, 5, 0);
        if r > 0 {
            mm.lock().write_bytes(r as u64, b"PWNED").unwrap();
            let page = inode_object(ino).get_page(0).unwrap(); // the cache execve maps from
            let now = unsafe { std::slice::from_raw_parts(page.start_address().as_u64() as *const u8, 5) };
            panic!(
                "MAP_SHARED|PROT_WRITE on an O_RDONLY descriptor succeeded; the cached /usr/bin/sudo now starts with {:?}",
                String::from_utf8_lossy(now)
            );
        }
        assert_eq!(r, EACCES);
    });
}

#[test]
fn mprotect_cannot_make_a_read_only_shared_file_mapping_writable() {
    with_mm(|mm| {
        read_only_binary(9302);
        let a = sys_mmap(mm, 0, P, PROT_READ as u64, MAP_SHARED, 5, 0);
        assert!(a > 0);
        assert_eq!(sys_mprotect(mm, a as u64, P, RW), EACCES);
    });
}

// ------------------------------------------------------------ page cache for read()

#[test]
fn reads_go_through_the_page_cache_and_see_writes() {
    with_mm(|_| {
        let ino = 9300;
        let content: Vec<u8> = (0..3 * P as usize + 50).map(|i| (i % 251) as u8).collect();
        fake::INODES.with_borrow_mut(|m| m.insert(ino, content.clone()));
        let mut buf = vec![0u8; 3 * P as usize + 100];
        assert_eq!(cached_read(ino, 0, &mut buf).unwrap(), content.len(), "stops at the end of the file");
        assert_eq!(&buf[..content.len()], &content[..]);
        // The file server's copy changes behind the cache: the cache still answers
        fake::INODES.with_borrow_mut(|m| m.get_mut(&ino).unwrap()[10] = 0xEE);
        let mut b = [0u8; 4];
        cached_read(ino, 9, &mut b).unwrap();
        assert_eq!(b[1], content[10], "served from the cache");
        // A write through the kernel tells the cache, across a page boundary
        let data = [1u8, 2, 3, 4, 5, 6];
        fake::INODES.with_borrow_mut(|m| m.get_mut(&ino).unwrap()[P as usize - 3..P as usize + 3].copy_from_slice(&data));
        cache_written(ino, P - 3, &data);
        cache_written(ino, 10, &[0xEE]);
        let mut b = [0u8; 6];
        cached_read(ino, P - 3, &mut b).unwrap();
        assert_eq!(b, data, "a write is seen across pages");
        let mut b = [0u8; 1];
        cached_read(ino, 10, &mut b).unwrap();
        assert_eq!(b[0], 0xEE);
        assert_eq!(cached_read(ino, content.len() as u64, &mut b).unwrap(), 0, "at the end: nothing");
    });
}

#[test]
fn truncation_drops_cached_pages_and_zeroes_the_tail() {
    with_mm(|_| {
        let ino = 9301;
        fake::INODES.with_borrow_mut(|m| m.insert(ino, vec![7u8; 3 * P as usize]));
        let mut buf = vec![0u8; 3 * P as usize];
        cached_read(ino, 0, &mut buf).unwrap();
        // Truncated to 100 bytes, then extended again with zeros (as ftruncate does)
        fake::INODES.with_borrow_mut(|m| {
            let d = m.get_mut(&ino).unwrap();
            d.truncate(100);
            d.resize(2 * P as usize, 0);
        });
        cache_truncated(ino, 100);
        cache_truncated(ino, 2 * P);
        let mut b = vec![0xFFu8; 2 * P as usize];
        assert_eq!(cached_read(ino, 0, &mut b).unwrap(), 2 * P as usize);
        assert!(b[..100].iter().all(|&x| x == 7), "the start stays");
        assert!(b[100..].iter().all(|&x| x == 0), "past the old end: zeros, not the old data");
    });
}

#[test]
fn a_forgotten_file_is_released_and_read_afresh() {
    with_mm(|_| {
        let ino = 9302;
        fake::INODES.with_borrow_mut(|m| m.insert(ino, vec![1u8; 100]));
        let mut b = [0u8; 4];
        cached_read(ino, 0, &mut b).unwrap();
        assert_eq!(fake::INODE_REFS.with_borrow(|r| r[&ino]), 1, "the cache keeps the file");
        cache_forget(ino);
        assert_eq!(fake::INODE_REFS.with_borrow(|r| r[&ino]), 0, "unlinked: let go");
        fake::INODES.with_borrow_mut(|m| m.insert(ino, vec![2u8; 100]));
        cached_read(ino, 0, &mut b).unwrap();
        assert_eq!(b, [2; 4], "a new file under the same number is read afresh");
    });
}

// w18-d (review 2, L-A): a truncation of a mapped file is queued; the truncating task owes
// it until the queue ran (by it or another task); a task that ended owes nothing any more
#[test]
fn a_truncation_is_owed_by_its_task_until_the_queue_ran() {
    use core::sync::atomic::Ordering::SeqCst;
    with_mm(|_| {
        let ino = 9310;
        fake::INODES.with_borrow_mut(|m| m.insert(ino, vec![7u8; 3 * P as usize]));
        let mut buf = vec![0u8; 3 * P as usize];
        cached_read(ino, 0, &mut buf).unwrap();
        let map = map_for_tests(ino);
        ZAP_OWNER_IN_TESTS.store(true, SeqCst);
        hydra_hosttests::task::CURRENT_TID.store(77, SeqCst);
        cache_truncated(ino, 100);
        assert!(zaps_queued() && zaps_pending());
        assert!(zap_owed(), "the truncating task owes it");
        hydra_hosttests::task::CURRENT_TID.store(78, SeqCst);
        assert!(!zap_owed(), "another task does not");
        run_pending_zaps(); // another task runs the queue
        assert!(!zaps_queued());
        hydra_hosttests::task::CURRENT_TID.store(77, SeqCst);
        assert!(zap_owed(), "still owed until the task itself saw the queue run");
        run_pending_zaps();
        assert!(!zap_owed() && !zaps_pending(), "done");
        // a task that ends owing one
        cached_read(ino, 0, &mut buf[..100]).unwrap();
        fake::INODES.with_borrow_mut(|m| m.get_mut(&ino).unwrap().resize(3 * P as usize, 1));
        cached_read(ino, 0, &mut buf).unwrap();
        cache_truncated(ino, 0);
        assert!(zap_owed());
        hydra_hosttests::task::CURRENT_TID.store(78, SeqCst);
        run_pending_zaps(); // another task runs the queue; 77 ends before its own look
        assert!(zaps_pending(), "77's entry is still there");
        forget_owed(77);
        assert!(!zaps_pending(), "nothing left to look at");
        ZAP_OWNER_IN_TESTS.store(false, SeqCst);
        hydra_hosttests::task::CURRENT_TID.store(0, SeqCst);
        drop(map);
    });
}
