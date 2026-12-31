//! # Virtual Memory: Per-Process Address Spaces
//!
//! Implements Linux-compatible user address spaces on top of x86_64 4-level paging.
//!
//! ## Architectural Role & Design Rationale
//!
//! Each Linux process owns an `Mm`: a private PML4 plus an ordered set of virtual memory
//! areas (`Vma`). Pages are populated lazily by the page-fault handler, private pages are
//! shared copy-on-write, and file or shared-memory pages come from a `MappedObject`
//! (an ELF image, a page-cache file, a memfd).
//!
//! ## Key Types & Interfaces
//!
//! - `Mm`: Per-process virtual memory descriptor managing a private `PML4` and `BTreeMap` of `Vma`s.
//! - `Vma` & `Backing`: Contiguous user virtual memory area and its backing store (`Anon` or `Object`).
//! - `MappedObject` & `BufferObject`: Trait and in-memory implementation for file/shared page sources.
//! - `FaultError` & `handle_current_fault`: Demand-paging and copy-on-write page fault resolution.
//!
//! ## Hardware & Dependency Context
//!
//! - **Paging & NX**: Manipulates 4-level x86_64 page tables, checking `IA32_EFER.NXE` (`0xC000_0080`)
//!   before setting `PageTableFlags::NO_EXECUTE`, and uses software bit 9 (`PTE_HELD`) for `PROT_NONE` pages.
//! - **Physical Frames**: Relies on `super::frame_allocator` reference counting for copy-on-write sharing.
//!
//! ## Address Space Layout
//!
//! ```text
//! 0x0000_0000_0000 .. 0x0080_0000_0000   PML4[0]: 1 GiB slots, each the process's or the
//!                                          kernel's (identity map, shared, supervisor):
//!     0x0001_0000 .. 0x4000_0000           slot 0: always the process's (0x400000 executables)
//!     0x4000_0000 .. 0x8000_0000           slot 1: the process's unless kernel memory is there
//!                                          (32-bit code, Wine's 0x7ffe0000, MAP_32BIT)
//!     0x8000_0000 .. 0x1_0000_0000         slots 2-3: the kernel's (its image, firmware, devices)
//!     0x1_0000_0000 ..                     the process's but where the kernel heap, firmware
//!                                          or device memory is (see KERNEL_LOW_SLOTS)
//! 0x0080_0000_0000 .. 0x8000_0000_0000   PML4[1..256]: private user space
//!     0x5555_5555_4000                   PIE executable load base
//!     brk heap                           grows up after the executable
//!     ... mmap area grows down from MMAP_TOP ...
//!     STACK_TOP - STACK_SIZE .. STACK_TOP  main thread stack
//! 0xFFFF_8000_0000_0000 ..               PML4[256..512]: kernel half (shared)
//! ```
//!
//! ## Locking
//!
//! The page-fault handler reaches the running process's `Mm` through `CURRENT_MM`
//! without taking the scheduler lock, so kernel code may touch user memory while holding
//! the scheduler or file-descriptor locks. Kernel code must never touch user memory while
//! holding an `Mm` lock or the frame allocator lock.

use alloc::boxed::Box;
use alloc::collections::BTreeMap;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::Ordering;
use spin::Mutex;
use x86_64::structures::paging::page_table::PageTableEntry;
use x86_64::structures::paging::{PageTable, PageTableFlags, PhysFrame, Size4KiB};
use x86_64::PhysAddr;

use super::frame_allocator::{alloc_user_frame, frame_ref_dec, frame_ref_inc, frame_refcount, FRAME_ALLOCATOR};

/// Size of a standard 4 KiB virtual page in bytes.
pub const PAGE_SIZE: u64 = 4096;

/// Lowest user virtual address of the main user area (start of PML4 entry 1).
pub const USER_SPACE_START: u64 = 0x0000_0080_0000_0000;
/// Lowest address of the low user window (Linux's default `mmap_min_addr`).
pub const LOW_USER_START: u64 = 0x1_0000;
/// End of the low user window: the first GiB, where non-PIE executables are linked. Each
/// address space has its own page tables here, so the kernel never uses physical memory
/// below this address (see `frame_allocator::init_memory_from_uefi`).
pub const LOW_USER_END: u64 = 0x4000_0000;
/// One past the highest user virtual address (end of the canonical lower half).
pub const USER_SPACE_END: u64 = 0x0000_8000_0000_0000;

/// The 1 GiB slots of the first 512 GiB (PML4 entry 0) the kernel keeps in every address
/// space (bit `i`: `[i GiB, i+1 GiB)`): where it runs and what it reaches at its physical
/// address (its image, heap and boot stack, firmware and ACPI tables, device memory). The
/// others belong to the process. Slot 0 is always the process's. Until
/// [`init_low_layout`] runs (and in host tests): all slots but 0, the original layout.
static KERNEL_LOW_SLOTS: [core::sync::atomic::AtomicU64; 8] = [
    core::sync::atomic::AtomicU64::new(!1),
    core::sync::atomic::AtomicU64::new(!0),
    core::sync::atomic::AtomicU64::new(!0),
    core::sync::atomic::AtomicU64::new(!0),
    core::sync::atomic::AtomicU64::new(!0),
    core::sync::atomic::AtomicU64::new(!0),
    core::sync::atomic::AtomicU64::new(!0),
    core::sync::atomic::AtomicU64::new(!0),
];

/// Whether 1 GiB slot `i` of the first 512 GiB is the kernel's in every address space.
pub fn kernel_low_slot(i: usize) -> bool {
    i < 512 && KERNEL_LOW_SLOTS[i / 64].load(Ordering::Relaxed) >> (i % 64) & 1 == 1
}

/// Sets which low slots are the kernel's: those overlapping any of `ranges` (physical =
/// identity-mapped `[start, end)`), never slot 0. Called once at the hardware takeover,
/// before the first process.
pub fn init_low_layout(ranges: &[(u64, u64)]) {
    let mut bits = [0u64; 8];
    for &(start, end) in ranges {
        if end <= start || start >= USER_SPACE_START {
            continue;
        }
        let first = (start >> 30) as usize;
        let last = ((end.min(USER_SPACE_START) - 1) >> 30) as usize;
        for i in first.max(1)..=last {
            bits[i / 64] |= 1 << (i % 64);
        }
    }
    for (slot, b) in KERNEL_LOW_SLOTS.iter().zip(bits) {
        slot.store(b, Ordering::SeqCst);
    }
}

/// End of the low user window: the first slot the kernel keeps, at most 2 GiB (what
/// `MAP_32BIT` and 32-bit code get). 1 GiB in the original layout.
pub fn low_user_end() -> u64 {
    (1..2).find(|&i| kernel_low_slot(i)).unwrap_or(2) as u64 * 0x4000_0000
}
/// Load base for position-independent executables (matches Linux `ELF_ET_DYN_BASE`).
pub const PIE_BASE: u64 = 0x0000_5555_5555_4000;
/// Top of the main thread stack (one guard page below the end of user space).
pub const STACK_TOP: u64 = 0x0000_7FFF_FFFF_F000;
/// Size of the main thread stack area (matches the default 8 MiB `RLIMIT_STACK`).
pub const STACK_SIZE: u64 = 8 * 1024 * 1024;
/// Top of the top-down mmap area, leaving a 1 GiB gap below the stack.
pub const MMAP_TOP: u64 = STACK_TOP - STACK_SIZE - 0x4000_0000;

// wave16 GI begin
/// Top of a 32-bit program's stack: the end of the low window (its 4 GiB are what the
/// kernel leaves of the first 4 GiB: `[LOW_USER_START, low_user_end())`).
pub fn stack_top32() -> u64 {
    low_user_end() - PAGE_SIZE
}

/// Top of a 32-bit program's top-down mmap area: below its 8 MiB stack and a 64 MiB gap.
pub fn mmap_top32() -> u64 {
    stack_top32() - STACK_SIZE - 0x400_0000
}
// wave16 GI end

/// Page may be read (`PROT_READ`).
pub const PROT_READ: u32 = 0x1;
/// Page may be written (`PROT_WRITE`).
pub const PROT_WRITE: u32 = 0x2;
/// Page may be executed (`PROT_EXEC`).
pub const PROT_EXEC: u32 = 0x4;

/// Out of memory (`ENOMEM`).
const ENOMEM: i64 = 12;
/// Permission denied (`EACCES`).
const EACCES: i64 = 13;
/// Bad address (`EFAULT`).
const EFAULT: i64 = 14;
/// File or mapping already exists (`EEXIST`).
const EEXIST: i64 = 17;
/// Invalid argument (`EINVAL`).
const EINVAL: i64 = 22;

/// Software PTE bit marking a page that holds a frame but is currently inaccessible
/// (`PROT_NONE`). The PTE keeps its frame address with `PRESENT` cleared.
const PTE_HELD: PageTableFlags = PageTableFlags::BIT_9;

/// Source of pages for file-backed and shared mappings.
///
/// `get_page` returns a frame that the object keeps a reference to; callers that map the
/// frame take their own reference with `frame_ref_inc`.
pub trait MappedObject: Send + Sync {
    /// Returns the frame holding page `pgoff` of the object, or `None` past its end.
    ///
    /// # Arguments
    ///
    /// * `pgoff` - Page offset within the backing object.
    ///
    /// # Returns
    ///
    /// `Some(PhysFrame)` containing the backing frame; `None` if offset exceeds object length.
    fn get_page(&self, pgoff: u64) -> Option<PhysFrame<Size4KiB>>;

    /// w18-d: whether page `pgoff` is in memory already, so that [`Self::get_page`] will not
    /// wait for the disk (memory objects always are; a file's page cache says). A fault
    /// reads a missing page before it takes the address space's lock ([`Mm::page_to_read`]).
    fn page_cached(&self, _pgoff: u64) -> bool {
        true
    }

    /// Whether shared mappings must report each page's first write ([`Self::page_written`]):
    /// their pages are then mapped read-only until written. Files do (written pages go back
    /// to the file); memory-only objects need not.
    fn tracks_writes(&self) -> bool {
        false
    }

    /// Page `pgoff` is about to be written through a shared mapping.
    fn page_written(&self, _pgoff: u64) {}

    /// Writes the pages written through shared mappings back to where they came from
    /// (`msync`; files also do it when the last mapping goes).
    fn sync(&self) {}

    /// wave10 GV1: the pool object (inode) whose pages these are, for a file's mapping (a
    /// truncation unmaps the pages past the new end: [`Mm::zap_file_from`]).
    fn inode(&self) -> Option<u64> {
        None
    }

    // wave11 GG begin
    /// Whether `frame` (a page this object gave) is device memory to map write-combining
    /// (`arch::pat`): the framebuffer's pages of the screen object. Other pages (and every
    /// object by default) keep the normal memory type.
    fn write_combining(&self, _frame: PhysFrame<Size4KiB>) -> bool {
        false
    }
    // wave11 GG end
}

/// What a `Vma`'s pages are populated from.
#[derive(Clone)]
pub enum Backing {
    /// Zero-filled anonymous memory.
    Anon,
    /// Pages of a mapped object; `pgoff` is the object page that maps at `Vma::start`.
    Object {
        /// Shared reference to the underlying backing object.
        obj: Arc<dyn MappedObject>,
        /// Page offset within `obj` corresponding to `Vma::start`.
        pgoff: u64,
    },
}

/// wave11 GG: faults on page-table entries that already allowed the access.
pub static SPURIOUS_FAULTS: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);

/// A contiguous range of user virtual memory with uniform protection and backing.
#[derive(Clone)]
pub struct Vma {
    /// Page-aligned inclusive start virtual address of the area.
    pub start: u64,
    /// Page-aligned exclusive end virtual address of the area.
    pub end: u64,
    /// Protection flags (`PROT_READ`, `PROT_WRITE`, `PROT_EXEC`).
    pub prot: u32,
    /// True for shared mappings (`MAP_SHARED`), false for private copy-on-write mappings (`MAP_PRIVATE`).
    pub shared: bool,
    /// Backing store from which pages in this area are populated.
    pub backing: Backing,
    /// What `/proc/<pid>/maps` shows for it: a file's path, `[stack]`, `[heap]`, or none.
    pub name: Option<Arc<str>>,
    /// The userfaultfd its missing pages are reported to (0: none).
    pub uffd: u64,
    /// Whether `mprotect` may add `PROT_WRITE` (Linux's `VM_MAYWRITE`). Off for shared
    /// mappings of descriptors that cannot write the file, and for pages such as `[vvar]`
    /// that every process shares.
    pub may_write: bool,
}

impl Vma {
    /// Splits this VMA at page-aligned address `at`, truncating `self` to `[start, at)`
    /// and returning the upper half `[at, end)`.
    ///
    /// # Arguments
    ///
    /// * `at` - Virtual address split boundary.
    ///
    /// # Returns
    ///
    /// The upper half `Vma` covering `[at, end)`.
    fn split_off(&mut self, at: u64) -> Vma {
        let mut upper = self.clone();
        upper.start = at;
        if let Backing::Object { pgoff, .. } = &mut upper.backing {
            *pgoff += (at - self.start) / PAGE_SIZE;
        }
        self.end = at;
        upper
    }
}

/// Why a page fault could not be resolved.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FaultError {
    /// No mapping, or the access violates the mapping's protection (`SIGSEGV`).
    Segv,
    /// The backing object has no page at that offset (`SIGBUS`).
    Bus,
    /// Physical memory exhausted.
    OutOfMemory,
}

/// A user address space: page tables plus the areas mapped in them.
pub struct Mm {
    /// Physical address of this address space's root `PML4` page table.
    pml4: PhysAddr,
    /// Non-overlapping virtual memory areas keyed by their starting virtual address.
    vmas: BTreeMap<u64, Vma>,
    /// Initial program break address at the end of the loaded executable image.
    pub brk_start: u64,
    /// Current program break (`brk`) address.
    pub brk: u64,
    /// The process's auxiliary vector as passed at exec (`prctl(PR_GET_AUXV)`, `/proc/self/auxv`).
    pub auxv: Vec<u8>,
    /// Where exec put the argument strings and the environment strings after them:
    /// `(arg_start, arg_end, env_end)` (all 0 when unknown). `/proc/<pid>/cmdline` reads
    /// the arguments there, as the program may have rewritten them (Wine shows the Windows
    /// program's path; setproctitle).
    pub args: (u64, u64, u64),
    // wave16 GI begin
    /// A 32-bit (i386) program's address space: `mmap` without a usable hint (and `mremap`)
    /// place below [`mmap_top32`], and hints past the low window are not taken.
    pub limit32: bool,
    // wave16 GI end
}

/// The address space of the task currently running on the CPU (null for kernel tasks).
/// Points into an `Arc<crate::sync::YieldLock<Mm>>` kept alive by the running task.
pub static CURRENT_MM: crate::arch::percpu::PerCpuPtr<crate::sync::YieldLock<Mm>> = crate::arch::percpu::PerCpuPtr::new();

/// Address spaces of exited tasks, released later from a context where no locks are held.
/// Fixed-size so the scheduler can park an address space here without allocating.
static RETIRED_MMS: Mutex<[Option<Arc<crate::sync::YieldLock<Mm>>>; 64]> = Mutex::new([const { None }; 64]);

/// Returns true if `NX` (execute-disable) is enabled in `IA32_EFER`.
///
/// # Returns
///
/// `true` if CPU execute-disable bit 11 is enabled in EFER; `false` otherwise.
// wave11 GH begin: the NUC's state without the fix, under QEMU (nxe=fw-off nxe=nofix)
/// While set, [`nx_enabled`] says no: the boot processor builds its entries without NX, as
/// with the NUC's firmware's EFER. Cleared by `arch::cpu::sim_nx_off_now`.
pub static NX_SIM_OFF: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);
// wave11 GH end

pub(crate) fn nx_enabled() -> bool {
    // wave11 GH: the NUC's boot processor without the fix, simulated (nxe=fw-off nxe=nofix)
    if NX_SIM_OFF.load(core::sync::atomic::Ordering::Relaxed) {
        return false;
    }
    let efer = unsafe { crate::arch::syscall::rdmsr(0xC000_0080) };
    efer & (1 << 11) != 0
}

/// Returns a mutable reference to the identity-mapped page table at physical address `phys`.
///
/// # Arguments
///
/// * `phys` - Physical address of the page table frame.
///
/// # Returns
///
/// Mutable reference to the `PageTable`.
#[inline]
fn table_at<'a>(phys: PhysAddr) -> &'a mut PageTable {
    unsafe { &mut *(crate::memory::frame_allocator::phys_to_virt(phys.as_u64()) as *mut PageTable) }
}

/// Calls `f` for each page-table entry holding a frame in `[start, end)`, under the table at
/// `table` (`level` 4 for the PML4, covering addresses from `base`); missing tables are
/// skipped whole.
fn count_frames(table: PhysAddr, level: u32, base: u64, start: u64, end: u64, f: &mut impl FnMut(&PageTableEntry)) {
    let span = 1u64 << (12 + 9 * (level - 1));
    let t = table_at(table);
    let first = (start.saturating_sub(base) / span) as usize;
    for i in first..512 {
        let lo = base + i as u64 * span;
        if lo >= end {
            break;
        }
        let e = &t[i];
        if level == 1 {
            if pte_holds_frame(e) {
                f(e);
            }
        } else if e.flags().contains(PageTableFlags::PRESENT) {
            count_frames(e.addr(), level - 1, lo, start.max(lo), end, f);
        }
    }
}

/// Rounds `addr` down to the nearest 4 KiB page boundary.
///
/// # Arguments
///
/// * `addr` - Virtual address to truncate.
///
/// # Returns
///
/// Page-aligned address truncated to 4096-byte boundary.
#[inline]
fn page_down(addr: u64) -> u64 {
    addr & !(PAGE_SIZE - 1)
}

/// Rounds `addr` up to the nearest 4 KiB page boundary.
///
/// # Arguments
///
/// * `addr` - Virtual address to round upward.
///
/// # Returns
///
/// Smallest 4096-byte aligned address greater than or equal to `addr`.
#[inline]
fn page_up(addr: u64) -> u64 {
    (addr + PAGE_SIZE - 1) & !(PAGE_SIZE - 1)
}

/// Returns true if `[start, start + len)` lies entirely inside user space.
///
/// # Arguments
///
/// * `start` - Inclusive start address of the virtual range.
/// * `len` - Length of the range in bytes.
///
/// # Returns
///
/// `true` if the entire range is within unprivileged user space; `false` otherwise.
pub fn is_user_range(start: u64, len: u64) -> bool {
    let end = match start.checked_add(len) {
        Some(e) => e,
        None => return false,
    };
    if start < LOW_USER_START || end > USER_SPACE_END {
        return false;
    }
    // Below the main user area: no slot the kernel keeps
    if start < USER_SPACE_START {
        let last = ((end.min(USER_SPACE_START) - 1) >> 30) as usize;
        if ((start >> 30) as usize..=last).any(kernel_low_slot) {
            return false;
        }
    }
    true
}

/// True if `addr` is a user address (low window or main user area).
///
/// # Arguments
///
/// * `addr` - Virtual address to test.
///
/// # Returns
///
/// `true` if `addr` resides within the valid user virtual memory windows.
fn is_user_addr(addr: u64) -> bool {
    (USER_SPACE_START..USER_SPACE_END).contains(&addr)
        || ((LOW_USER_START..USER_SPACE_START).contains(&addr) && !kernel_low_slot((addr >> 30) as usize))
}

/// Computes the hardware [`PageTableFlags`] for a user page with VMA protection `prot`.
///
/// # Arguments
///
/// * `prot` - Protection bitmask (`PROT_READ`, `PROT_WRITE`, `PROT_EXEC`).
/// * `writable` - Whether the PTE should be marked writable (false for CoW pages).
///
/// # Returns
///
/// Formatted `PageTableFlags`.
fn pte_flags_for(prot: u32, writable: bool) -> PageTableFlags {
    let mut flags = PageTableFlags::USER_ACCESSIBLE;
    if prot & (PROT_READ | PROT_WRITE | PROT_EXEC) != 0 {
        flags |= PageTableFlags::PRESENT;
    } else {
        flags |= PTE_HELD;
    }
    if writable && prot & PROT_WRITE != 0 {
        flags |= PageTableFlags::WRITABLE;
    }
    if prot & PROT_EXEC == 0 && nx_enabled() {
        flags |= PageTableFlags::NO_EXECUTE;
    }
    flags
}

/// Returns true if `entry` owns a physical frame (either `PRESENT` or `PTE_HELD`).
///
/// # Arguments
///
/// * `entry` - Page table entry to query.
///
/// # Returns
///
/// `true` if the entry currently references an active physical memory frame.
fn pte_holds_frame(entry: &PageTableEntry) -> bool {
    entry.flags().intersects(PageTableFlags::PRESENT | PTE_HELD)
}

/// Invalidates the TLB entry for virtual address `addr` of the address space with root
/// `pml4`, on every CPU that has it loaded (threads of a process run on several CPUs).
///
/// # Arguments
///
/// * `pml4` - Physical address of the address space's root table.
/// * `addr` - Virtual address whose cached translation must be flushed.
fn flush(pml4: PhysAddr, addr: u64) {
    crate::arch::smp::shootdown(Some(pml4.as_u64()), Some(addr));
}

/// w27-f: this CPU's translation of `addr` only (an entry that was not present: no other
/// CPU can hold one; this one is invalidated anyway, cheaply).
fn local_flush(addr: u64) {
    x86_64::instructions::tlb::flush(x86_64::VirtAddr::new(addr));
}

/// w27-f: pages [`Mm::anon_fault_around`] maps after a first touch (128 KiB with the
/// faulting one).
pub const ANON_AROUND: u64 = 32;
/// w27-f: pages mapped ahead by [`Mm::anon_fault_around`] (diagnostics: `linux prof show`).
pub static AROUND_PAGES: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);
/// w27-f: time spent mapping pages ahead (ns), and of it in taking zeroed frames
pub static AROUND_NS: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);
/// w27-f: of [`AROUND_NS`], the time taking zeroed frames (ns).
pub static AROUND_ALLOC_NS: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);
#[cfg(target_os = "uefi")]
fn around_clock() -> u64 {
    crate::arch::pit::now_ns()
}
#[cfg(not(target_os = "uefi"))]
fn around_clock() -> u64 {
    0
}

impl Mm {
    // wave10 GV1 begin
    /// Unmaps the pages of file `ino` from file page `first` on, in every area that maps it
    /// (a truncation: the next touch faults, `SIGBUS` past the end, or a fresh page). Shared
    /// areas lose every page of the range; private areas keep the pages already copied into
    /// them (writable ones: the file's own pages are mapped read-only there until written),
    /// so a program's own data survives a truncation of the file it was mapped from (review
    /// of V1: Linux's private copies are anonymous memory then). One TLB flush for the whole
    /// address space at the end. Returns how many areas mapped it.
    pub fn zap_file_from(&mut self, ino: u64, first: u64) -> usize {
        let ranges: Vec<(u64, u64, bool)> = self
            .vmas
            .values()
            .filter_map(|v| match &v.backing {
                Backing::Object { obj, pgoff } if obj.inode() == Some(ino) => {
                    let pages = (v.end - v.start) / PAGE_SIZE;
                    if pgoff + pages <= first {
                        return None;
                    }
                    let skip = first.saturating_sub(*pgoff);
                    Some((v.start + skip * PAGE_SIZE, v.end, v.shared))
                }
                _ => None,
            })
            .collect();
        let mut freed = Vec::new();
        for &(s, e, shared) in &ranges {
            let mut addr = s;
            while addr < e {
                match self.pte(addr, false) {
                    Some(entry) => {
                        if pte_holds_frame(entry) && (shared || !entry.flags().contains(PageTableFlags::WRITABLE)) {
                            freed.push(PhysFrame::containing_address(entry.addr()));
                            entry.set_unused();
                        }
                        addr += PAGE_SIZE;
                    }
                    None => addr = (addr + 0x20_0000) & !0x1F_FFFF,
                }
            }
        }
        if !freed.is_empty() {
            // (every CPU running this address space forgets it before the frames go)
            crate::arch::smp::shootdown(Some(self.pml4.as_u64()), None);
            for f in freed {
                frame_ref_dec(f);
            }
        }
        ranges.len()
    }

    /// Whether this address space runs file `ino` as its program: an area of it named
    /// `exe` (the task's executable path) maps that file (`ETXTBSY` for writing it).
    pub fn runs_file(&self, ino: u64, exe: &str) -> bool {
        self.vmas.values().any(|v| matches!(&v.backing, Backing::Object { obj, .. } if obj.inode() == Some(ino)) && v.name.as_deref() == Some(exe))
    }
    // wave10 GV1 end

    /// Creates an empty address space sharing the kernel mappings.
    ///
    /// # Returns
    ///
    /// Newly allocated `Mm` structure on success, or an error string on memory exhaustion.
    pub fn new() -> Result<Self, &'static str> {
        let space = {
            let mut alloc = FRAME_ALLOCATOR.lock();
            super::paging::AddressSpace::create_user_space(&mut alloc)?
        };
        Ok(Self {
            pml4: space.pml4_physical_address(),
            vmas: BTreeMap::new(),
            brk_start: 0,
            brk: 0,
            auxv: Vec::new(),
            args: (0, 0, 0),
            limit32: false, // wave16 GI
        })
    }

    /// Physical address of this address space's PML4 (the value loaded into CR3).
    ///
    /// # Returns
    ///
    /// The 64-bit physical address of the root PML4 table for this address space.
    pub fn cr3(&self) -> u64 {
        self.pml4.as_u64()
    }

    /// Duplicates this address space for `fork`. Private pages become shared copy-on-write
    /// (read-only in both, copied on the first write by either); shared mappings stay
    /// shared and writable.
    ///
    /// # Returns
    ///
    /// A new cloned [`Mm`] instance with duplicate VMAs and copy-on-write page table mappings.
    ///
    /// # Errors
    ///
    /// Returns a static string slice describing the failure if page table frame allocation fails.
    pub fn fork(&mut self) -> Result<Mm, &'static str> {
        let mut child = Mm::new()?;
        child.vmas = self.vmas.clone();
        // userfaultfd registrations stay with the parent
        for v in child.vmas.values_mut() {
            v.uffd = 0;
        }
        child.brk_start = self.brk_start;
        child.brk = self.brk;
        child.auxv = self.auxv.clone();
        child.args = self.args;
        child.limit32 = self.limit32; // wave16 GI
        let areas: Vec<(u64, u64, bool)> = self.vmas.values().map(|v| (v.start, v.end, v.shared)).collect();
        for (start, end, shared) in areas {
            let mut addr = start;
            while addr < end {
                let (frame_addr, flags) = match self.pte(addr, false) {
                    Some(e) if pte_holds_frame(e) => {
                        let flags = if shared { e.flags() } else { e.flags() - PageTableFlags::WRITABLE };
                        let frame_addr = e.addr();
                        e.set_addr(frame_addr, flags);
                        (frame_addr, flags)
                    }
                    Some(_) => {
                        addr += PAGE_SIZE;
                        continue;
                    }
                    None => {
                        addr = (addr + 0x20_0000) & !0x1F_FFFF;
                        continue;
                    }
                };
                frame_ref_inc(PhysFrame::containing_address(frame_addr));
                let entry = child.pte(addr, true).ok_or("Out of memory while forking address space")?;
                entry.set_addr(frame_addr, flags);
                addr += PAGE_SIZE;
            }
        }
        // Parent PTEs lost their write bit: drop stale TLB entries (its other threads'
        // CPUs too)
        crate::arch::smp::shootdown(Some(self.pml4.as_u64()), None);
        Ok(child)
    }

    /// Returns the area containing `addr`, if any.
    ///
    /// # Arguments
    ///
    /// * `addr` - Virtual memory address to query.
    ///
    /// # Returns
    ///
    /// `Some(&Vma)` containing the given address, or `None` if `addr` is unmapped.
    pub fn find_vma(&self, addr: u64) -> Option<&Vma> {
        self.vmas
            .range(..=addr)
            .next_back()
            .map(|(_, v)| v)
            .filter(|v| addr < v.end)
    }

    /// Memory use for `/proc/<pid>/status` and `statm`: bytes mapped, and resident pages
    /// that are the process's own (anonymous memory and private copies) and file pages.
    pub fn memory_usage(&self) -> (u64, u64, u64) {
        let (mut size, mut anon, mut file) = (0, 0, 0);
        for v in self.vmas.values() {
            size += v.end - v.start;
            let (mut own, mut obj) = (0, 0);
            count_frames(self.pml4, 4, 0, v.start, v.end, &mut |e| {
                // A private file mapping's written pages are copies: the process's own
                let copy = !v.shared && e.flags().contains(PageTableFlags::WRITABLE);
                if matches!(v.backing, Backing::Anon) || copy { own += 1 } else { obj += 1 }
            });
            anon += own;
            file += obj;
        }
        (size, anon, file)
    }

    /// Start of the first area above `addr`, if any.
    pub fn next_vma_start(&self, addr: u64) -> Option<u64> {
        self.vmas.range(addr + 1..).next().map(|(&k, _)| k)
    }

    /// Iterates over all areas in address order.
    ///
    /// # Returns
    ///
    /// An iterator yielding references to all active [`Vma`] descriptors in increasing order.
    pub fn vmas(&self) -> impl Iterator<Item = &Vma> {
        self.vmas.values()
    }

    /// Returns true if any existing VMA overlaps the half-open interval `[start, end)`.
    ///
    /// # Arguments
    ///
    /// * `start` - Inclusive start virtual address.
    /// * `end` - Exclusive end virtual address.
    ///
    /// # Returns
    ///
    /// `true` if an active area intersects `[start, end)`, `false` otherwise.
    pub(crate) fn overlaps(&self, start: u64, end: u64) -> bool {
        if let Some((_, v)) = self.vmas.range(..end).next_back() {
            return v.end > start;
        }
        false
    }

    /// Finds a free, page-aligned range of `len` bytes, searching down from `MMAP_TOP`.
    ///
    /// # Arguments
    ///
    /// * `len` - Length of the requested range in bytes.
    ///
    /// # Returns
    ///
    /// `Some(u64)` base virtual address if an unallocated hole is found, `None` if address space is full.
    /// The highest free, page-aligned range of `len` bytes within `[lo, hi)` (for
    /// `MAP_32BIT`).
    ///
    /// # Returns
    /// Its start, or `None` when no gap that large exists in the window.
    pub fn find_free_in(&self, len: u64, lo: u64, hi: u64) -> Option<u64> {
        let len = page_up(len);
        let mut top = hi;
        for (_, v) in self.vmas.range(..hi).rev() {
            if v.end <= top && top - v.end >= len && top - len >= lo {
                return Some(top - len);
            }
            top = top.min(v.start);
            if top < lo.saturating_add(len) {
                return None;
            }
        }
        if top >= lo.saturating_add(len) {
            Some(top - len)
        } else {
            None
        }
    }

    fn find_free(&self, len: u64) -> Option<u64> {
        // wave16 GI: a 32-bit program's mappings stay below its stack in the low window
        if self.limit32 {
            return self.find_free_in(len, LOW_USER_START, mmap_top32());
        }
        self.find_free_high(len)
    }

    // wave16 GI begin
    /// Whether `[addr, addr + len)` leaves a 32-bit program's window (`limit32`): such calls
    /// fail (the kernel's scratch area above 4 GiB is not the program's to touch).
    pub fn outside32(&self, addr: u64, len: u64) -> bool {
        self.limit32 && addr.saturating_add(page_up(len.min(USER_SPACE_END))) > low_user_end()
    }

    /// The 64-bit placement (top-down from [`MMAP_TOP`] in the main user area), whatever the
    /// address space: also the kernel's own mappings above 4 GiB in a 32-bit program's
    /// (the translation scratch area of `compat::linux::ia32`).
    pub fn find_free_high(&self, len: u64) -> Option<u64> {
        let len = page_up(len);
        let mut top = MMAP_TOP;
        for (_, v) in self.vmas.range(..MMAP_TOP).rev() {
            if v.end <= top && top - v.end >= len {
                return Some(top - len);
            }
            top = top.min(v.start);
        }
        if top >= USER_SPACE_START + len {
            Some(top - len)
        } else {
            None
        }
    }
    // wave16 GI end

    /// Walks the page tables to the leaf entry for `addr`, optionally creating tables.
    ///
    /// # Arguments
    ///
    /// * `addr` - Virtual address whose page table entry is looked up.
    /// * `create` - If `true`, missing intermediate page directory levels are allocated.
    ///
    /// # Returns
    ///
    /// `Some(&mut PageTableEntry)` to the leaf PTE if present or created, `None` otherwise.
    fn pte(&mut self, addr: u64, create: bool) -> Option<&'static mut PageTableEntry> {
        let indices = [
            (addr >> 39) & 0x1FF,
            (addr >> 30) & 0x1FF,
            (addr >> 21) & 0x1FF,
        ];
        let mut table = table_at(self.pml4);
        for idx in indices {
            let entry = &mut table[idx as usize];
            if !entry.flags().contains(PageTableFlags::PRESENT) {
                if !create {
                    return None;
                }
                let frame = alloc_user_frame()?;
                entry.set_addr(
                    frame.start_address(),
                    PageTableFlags::PRESENT | PageTableFlags::WRITABLE | PageTableFlags::USER_ACCESSIBLE,
                );
            }
            table = table_at(entry.addr());
        }
        Some(&mut table[((addr >> 12) & 0x1FF) as usize])
    }

    /// Returns the frame mapped at `addr`, if one is held.
    ///
    /// # Arguments
    ///
    /// * `addr` - Virtual address to translate.
    ///
    /// # Returns
    ///
    /// `Some(PhysAddr)` if `addr` is mapped to a physical frame, `None` if unmapped or non-frame.
    pub fn translate(&mut self, addr: u64) -> Option<PhysAddr> {
        let entry = self.pte(addr, false)?;
        if pte_holds_frame(entry) {
            Some(entry.addr() + (addr & (PAGE_SIZE - 1)))
        } else {
            None
        }
    }

    /// The physical address of user address `addr` if its page is present for user mode
    /// now (and writable, for `write`), without faulting anything in: the copy-in table of
    /// `crate::lx` copies through the direct map while holding this address space's lock,
    /// and faults pages in the ordinary way only when this says no.
    pub fn present_user(&mut self, addr: u64, write: bool) -> Option<PhysAddr> {
        let entry = self.pte(addr, false)?;
        let f = entry.flags();
        if !f.contains(PageTableFlags::PRESENT | PageTableFlags::USER_ACCESSIBLE) || (write && !f.contains(PageTableFlags::WRITABLE)) {
            return None;
        }
        Some(entry.addr() + (addr & (PAGE_SIZE - 1)))
    }

    /// Unmaps every page in `[start, end)`, dropping frame references. Areas are untouched.
    ///
    /// # Arguments
    ///
    /// * `start` - Inclusive start virtual address.
    /// * `end` - Exclusive end virtual address.
    fn zap_range(&mut self, start: u64, end: u64) {
        let mut addr = start;
        while addr < end {
            // Skip whole missing page tables quickly
            match self.pte(addr, false) {
                Some(entry) => {
                    if pte_holds_frame(entry) {
                        let frame = PhysFrame::containing_address(entry.addr());
                        entry.set_unused();
                        flush(self.pml4, addr);
                        frame_ref_dec(frame);
                    }
                    addr += PAGE_SIZE;
                }
                None => {
                    addr = (addr + 0x20_0000) & !0x1F_FFFF;
                }
            }
        }
    }

    /// Splits areas so that `addr` falls on an area boundary.
    ///
    /// # Arguments
    ///
    /// * `addr` - Virtual address boundary to split existing VMAs on.
    fn split_at(&mut self, addr: u64) {
        let key = match self.vmas.range(..addr).next_back() {
            Some((&k, v)) if v.end > addr => k,
            _ => return,
        };
        let upper = self.vmas.get_mut(&key).unwrap().split_off(addr);
        self.vmas.insert(addr, upper);
    }

    /// Removes all mappings in `[start, end)`.
    ///
    /// # Arguments
    ///
    /// * `start` - Inclusive start virtual address.
    /// * `end` - Exclusive end virtual address.
    pub fn unmap(&mut self, start: u64, end: u64) {
        self.split_at(start);
        self.split_at(end);
        let keys: Vec<u64> = self.vmas.range(start..end).map(|(&k, _)| k).collect();
        for k in keys {
            self.vmas.remove(&k);
        }
        self.zap_range(start, end);
    }

    /// Creates a mapping and returns its address (Linux `mmap` semantics).
    ///
    /// `fixed` replaces existing mappings at `addr`; `noreplace` fails with `EEXIST` instead.
    /// Without either, `addr` is used as a hint.
    ///
    /// # Arguments
    ///
    /// * `addr` - Requested virtual memory address or placement hint.
    /// * `len` - Size of the mapping in bytes.
    /// * `prot` - Protection flags (`PROT_READ`, `PROT_WRITE`, `PROT_EXEC`).
    /// * `shared` - `true` if changes are visible across mappings, `false` for private COW.
    /// * `fixed` - Overwrite any existing mappings at `addr`.
    /// * `noreplace` - Fail if existing mappings overlap with `addr`.
    /// * `backing` - The underlying source of bytes ([`Backing::Anon`] or [`Backing::Object`]).
    ///
    /// # Returns
    ///
    /// The starting virtual address of the allocated mapping.
    ///
    /// # Errors
    ///
    /// - `-EINVAL`: Invalid length, misaligned fixed address, or non-user address.
    /// - `-EEXIST`: Mapping overlaps and `noreplace` was set.
    /// - `-ENOMEM`: No free virtual address range available.
    pub fn mmap(
        &mut self,
        addr: u64,
        len: u64,
        prot: u32,
        shared: bool,
        fixed: bool,
        noreplace: bool,
        backing: Backing,
    ) -> Result<u64, i64> {
        if len == 0 {
            return Err(-EINVAL);
        }
        // Larger than the address space (Linux: ENOMEM), and rounding up must not wrap
        if len > USER_SPACE_END {
            return Err(-ENOMEM);
        }
        let len = page_up(len);
        let start = if fixed || noreplace {
            if addr & (PAGE_SIZE - 1) != 0 {
                return Err(-EINVAL);
            }
            if !is_user_range(addr, len) {
                // Within user addresses but over a slot the kernel keeps: to the program
                // that range is occupied (EEXIST, which address-space scanners such as
                // Wine's skip quietly; ENOMEM for MAP_FIXED, which cannot replace it)
                let in_user_span = addr >= LOW_USER_START && addr.checked_add(len).map_or(false, |e| e <= USER_SPACE_END);
                return Err(if !in_user_span {
                    -EINVAL
                } else if noreplace {
                    -EEXIST
                } else {
                    -ENOMEM
                });
            }
            if self.overlaps(addr, addr + len) {
                if noreplace {
                    return Err(-EEXIST);
                }
                self.unmap(addr, addr + len);
            }
            addr
        } else {
            let hint = page_down(addr);
            // (wave16 GI: a 32-bit program's hint must leave the mapping in its window)
            let hint_ok = !self.limit32 || hint.checked_add(len).map_or(false, |e| e <= low_user_end());
            if hint != 0 && hint_ok && is_user_range(hint, len) && !self.overlaps(hint, hint + len) {
                hint
            } else {
                self.find_free(len).ok_or(-ENOMEM)?
            }
        };
        self.vmas.insert(
            start,
            Vma {
                start,
                end: start + len,
                prot,
                shared,
                backing,
                name: None,
                uffd: 0,
                may_write: true,
            },
        );
        self.merge_around(start);
        Ok(start)
    }

    /// Changes protection on `[start, start + len)` (Linux `mprotect`).
    ///
    /// # Arguments
    ///
    /// * `start` - Starting page-aligned virtual address.
    /// * `len` - Length of the region in bytes.
    /// * `prot` - New protection flags (`PROT_READ`, `PROT_WRITE`, `PROT_EXEC`).
    ///
    /// # Returns
    ///
    /// `Ok(())` on success.
    ///
    /// # Errors
    ///
    /// - `-EINVAL`: `start` is not page-aligned.
    /// - `-ENOMEM`: Part of the specified range is unmapped.
    pub fn mprotect(&mut self, start: u64, len: u64, prot: u32) -> Result<(), i64> {
        if start & (PAGE_SIZE - 1) != 0 {
            return Err(-EINVAL);
        }
        if len == 0 {
            return Ok(());
        }
        // As Linux: a range that wraps is ENOMEM
        let end = len.checked_add(PAGE_SIZE - 1).and_then(|l| start.checked_add(l & !(PAGE_SIZE - 1))).ok_or(-ENOMEM)?;
        // Every page of the range must be mapped, and may be made writable if asked (EACCES)
        let mut cursor = start;
        while cursor < end {
            match self.find_vma(cursor) {
                Some(v) if prot & PROT_WRITE != 0 && !v.may_write => return Err(-EACCES),
                Some(v) => cursor = v.end,
                None => return Err(-ENOMEM),
            }
        }
        self.split_at(start);
        self.split_at(end);
        let keys: Vec<u64> = self.vmas.range(start..end).map(|(&k, _)| k).collect();
        for k in keys {
            let (shared, tracks) = {
                let v = self.vmas.get_mut(&k).unwrap();
                v.prot = prot;
                (v.shared, v.shared && matches!(&v.backing, Backing::Object { obj, .. } if obj.tracks_writes()))
            };
            let vend = self.vmas[&k].end;
            let mut addr = k;
            while addr < vend {
                if let Some(entry) = self.pte(addr, false) {
                    if pte_holds_frame(entry) {
                        let frame = PhysFrame::<Size4KiB>::containing_address(entry.addr());
                        // Private pages shared with others stay read-only until a write copies them
                        // and a file's shared pages stay read-only until written (their writes are recorded)
                        let exclusive = if tracks {
                            entry.flags().contains(PageTableFlags::WRITABLE)
                        } else {
                            shared || frame_refcount(frame) == 1
                        };
                        // wave11 GG: a write-combining page (the framebuffer) stays one
                        let wc = entry.flags() & PageTableFlags::WRITE_THROUGH;
                        entry.set_addr(frame.start_address(), pte_flags_for(prot, exclusive) | wc);
                        flush(self.pml4, addr);
                    }
                }
                addr += PAGE_SIZE;
            }
        }
        self.merge_around(start);
        self.merge_around(end);
        Ok(())
    }

    /// Grows or shrinks the program break (Linux `brk`). Returns the resulting break.
    ///
    /// # Arguments
    ///
    /// * `new_brk` - Desired new break address.
    ///
    /// # Returns
    ///
    /// The updated program break address (unchanged if the request fails or is invalid).
    pub fn set_brk(&mut self, new_brk: u64) -> u64 {
        if new_brk < self.brk_start || new_brk == 0 {
            return self.brk;
        }
        let old_top = page_up(self.brk);
        let new_top = page_up(new_brk);
        if new_top > old_top {
            if self.overlaps(old_top, new_top) {
                return self.brk;
            }
            self.vmas.insert(
                old_top,
                Vma {
                    start: old_top,
                    end: new_top,
                    prot: PROT_READ | PROT_WRITE,
                    shared: false,
                    backing: Backing::Anon,
                    name: Some(Arc::from("[heap]")),
                    uffd: 0,
                    may_write: true,
                },
            );
            self.merge_around(old_top);
        } else if new_top < old_top {
            self.unmap(new_top, old_top);
        }
        self.brk = new_brk;
        self.brk
    }

    /// Returns true if `upper` directly continues `lower` with identical attributes and
    /// backing, so the two can be one area (as Linux's `vma_merge`).
    ///
    /// # Arguments
    ///
    /// * `lower` - The earlier VMA descriptor in address order.
    /// * `upper` - The subsequent VMA descriptor immediately following `lower`.
    ///
    /// # Returns
    ///
    /// `true` if both VMAs have identical permissions and contiguous backing and can merge, `false` otherwise.
    fn can_merge(lower: &Vma, upper: &Vma) -> bool {
        if lower.end != upper.start || lower.prot != upper.prot || lower.shared != upper.shared || lower.name != upper.name || lower.uffd != upper.uffd || lower.may_write != upper.may_write {
            return false;
        }
        match (&lower.backing, &upper.backing) {
            (Backing::Anon, Backing::Anon) => true,
            (Backing::Object { obj: a, pgoff: pa }, Backing::Object { obj: b, pgoff: pb }) => {
                core::ptr::addr_eq(Arc::as_ptr(a), Arc::as_ptr(b)) && pa + (lower.end - lower.start) / PAGE_SIZE == *pb
            }
            _ => false,
        }
    }

    /// Names the mappings in `[start, end)` (splitting those that reach outside it), for
    /// `/proc/<pid>/maps`.
    pub fn set_name(&mut self, start: u64, end: u64, name: Option<&str>) {
        let name: Option<Arc<str>> = name.map(Arc::from);
        self.modify(start, end, |v| v.name = name.clone());
    }

    /// Forbids `mprotect` from ever making `[start, end)` writable (clears Linux's
    /// `VM_MAYWRITE`), splitting the mappings that reach outside it.
    pub fn deny_write(&mut self, start: u64, end: u64) {
        self.modify(start, end, |v| v.may_write = false);
    }

    /// Applies `f` to the mappings in `[start, end)`, splitting those that reach outside
    /// it, then merges what became alike.
    fn modify(&mut self, start: u64, end: u64, f: impl Fn(&mut Vma)) {
        // Mappings split only at page boundaries
        let (start, end) = (page_down(start), page_up(end));
        let keys: Vec<u64> = self.vmas.range(..end).filter(|(_, v)| v.end > start).map(|(k, _)| *k).collect();
        for k in keys {
            let Some(mut v) = self.vmas.remove(&k) else { continue };
            if v.start < start {
                let upper = v.split_off(start);
                self.vmas.insert(v.start, v);
                v = upper;
            }
            if v.end > end {
                let upper = v.split_off(end);
                self.vmas.insert(upper.start, upper);
            }
            f(&mut v);
            let at = v.start;
            self.vmas.insert(at, v);
            self.merge_around(at);
        }
    }

    /// Registers `[start, end)` with userfaultfd `id` (or, with `id` 0, unregisters what is
    /// registered with `only`). Registering needs anonymous memory all the way (`EINVAL`) not
    /// registered elsewhere (`EBUSY`).
    pub fn set_uffd(&mut self, start: u64, end: u64, id: u64, only: Option<u64>) -> Result<(), i64> {
        if id != 0 {
            let mut at = start;
            for v in self.vmas.range(..end).map(|(_, v)| v).filter(|v| v.end > start) {
                if v.start > at || !matches!(v.backing, Backing::Anon) {
                    return Err(-EINVAL);
                }
                if v.uffd != 0 && v.uffd != id {
                    return Err(-16);
                }
                at = v.end;
            }
            if at < end {
                return Err(-EINVAL);
            }
        }
        let keys: Vec<u64> = self.vmas.range(..end).filter(|(_, v)| v.end > start).map(|(k, _)| *k).collect();
        for k in keys {
            let Some(mut v) = self.vmas.remove(&k) else { continue };
            if only.is_some_and(|o| v.uffd != o) {
                self.vmas.insert(k, v);
                continue;
            }
            if v.start < start {
                let upper = v.split_off(start);
                self.vmas.insert(v.start, v);
                v = upper;
            }
            if v.end > end {
                let upper = v.split_off(end);
                self.vmas.insert(upper.start, upper);
            }
            v.uffd = id;
            let at = v.start;
            self.vmas.insert(at, v);
            self.merge_around(at);
        }
        Ok(())
    }

    /// The userfaultfd to report a fault at `addr` to: the page is not in memory and its
    /// area is registered.
    pub fn uffd_missing(&mut self, addr: u64) -> Option<u64> {
        let id = self.find_vma(addr)?.uffd;
        if id == 0 {
            return None;
        }
        let present = self.pte(page_down(addr), false).map_or(false, |e| pte_holds_frame(e));
        (!present).then_some(id)
    }

    /// Fills missing page `addr` of an area registered with userfaultfd `id` with `data`
    /// (zeros if none): `UFFDIO_COPY` / `UFFDIO_ZEROPAGE`.
    pub fn fill_page(&mut self, addr: u64, data: Option<&[u8]>, id: u64) -> Result<(), i64> {
        if self.find_vma(addr).map_or(true, |v| v.uffd != id) {
            return Err(-2); // ENOENT: not in a range of this descriptor
        }
        if self.uffd_missing(addr).is_none() {
            return Err(-17); // EEXIST
        }
        self.handle_fault(addr, false, false).map_err(|_| -12)?;
        if let Some(d) = data {
            let phys = self.translate(page_down(addr)).ok_or(-14i64)?;
            unsafe { core::ptr::copy_nonoverlapping(d.as_ptr(), crate::memory::frame_allocator::phys_to_virt(phys.as_u64()), (PAGE_SIZE as usize).min(d.len())) };
        }
        Ok(())
    }

    // wave7 G7-4 begin
    /// The mappings as [`maps_text`](Self::maps_text) lists them, for `LX_INFO_MAPS`
    /// (`crate::lx::info`): start, end, offset in bytes, protection, shared, name.
    pub fn maps_entries(&self) -> alloc::vec::Vec<(u64, u64, u64, u32, bool, Option<Arc<str>>)> {
        self.vmas
            .values()
            .map(|v| {
                let off = match &v.backing {
                    Backing::Object { pgoff, .. } => pgoff * PAGE_SIZE,
                    Backing::Anon => 0,
                };
                (v.start, v.end, off, v.prot, v.shared, v.name.clone())
            })
            .collect()
    }
    // wave7 G7-4 end

    /// The mappings as `/proc/<pid>/maps` lists them.
    pub fn maps_text(&self) -> alloc::string::String {
        use core::fmt::Write;
        let mut out = alloc::string::String::new();
        for v in self.vmas.values() {
            let off = match &v.backing {
                Backing::Object { pgoff, .. } => pgoff * PAGE_SIZE,
                Backing::Anon => 0,
            };
            let mut line = alloc::format!(
                "{:08x}-{:08x} {}{}{}{} {:08x} 00:00 0",
                v.start,
                v.end,
                if v.prot & PROT_READ != 0 { 'r' } else { '-' },
                if v.prot & PROT_WRITE != 0 { 'w' } else { '-' },
                if v.prot & PROT_EXEC != 0 { 'x' } else { '-' },
                if v.shared { 's' } else { 'p' },
                off
            );
            if let Some(n) = &v.name {
                // The name starts at a fixed column, as on Linux
                while line.len() < 72 {
                    line.push(' ');
                }
                let _ = write!(line, " {}", n);
            }
            line.push('\n');
            out.push_str(&line);
        }
        out
    }

    /// Merges the area starting at `start` with compatible neighbours on either side.
    ///
    /// # Arguments
    ///
    /// * `start` - Virtual address identifying the target VMA.
    fn merge_around(&mut self, start: u64) {
        let mut start = start;
        if let Some((&prev_key, prev)) = self.vmas.range(..start).next_back() {
            if let Some(cur) = self.vmas.get(&start) {
                if Self::can_merge(prev, cur) {
                    let cur = self.vmas.remove(&start).unwrap();
                    self.vmas.get_mut(&prev_key).unwrap().end = cur.end;
                    start = prev_key;
                }
            }
        }
        let end = match self.vmas.get(&start) {
            Some(v) => v.end,
            None => return,
        };
        if let Some(next) = self.vmas.get(&end) {
            if Self::can_merge(&self.vmas[&start], next) {
                let next = self.vmas.remove(&end).unwrap();
                self.vmas.get_mut(&start).unwrap().end = next.end;
            }
        }
    }

    /// Resizes or moves a mapping (Linux `mremap`).
    ///
    /// # Arguments
    ///
    /// * `old` - Current starting address of the mapping.
    /// * `old_len` - Current length in bytes.
    /// * `new_len` - Requested new length in bytes.
    /// * `may_move` - Whether mapping can be relocated if cannot expand in place.
    /// * `fixed_to` - Explicit fixed destination address (if `MREMAP_FIXED` specified).
    ///
    /// # Returns
    ///
    /// The starting virtual address of the resized or relocated mapping.
    ///
    /// # Errors
    ///
    /// - `-EINVAL`: Invalid alignment or zero length.
    /// - `-EFAULT`: Source mapping not found or spans across boundaries.
    /// - `-ENOMEM`: Cannot expand in place and `may_move` is false, or no free space.
    pub fn mremap(&mut self, old: u64, old_len: u64, new_len: u64, may_move: bool, fixed_to: Option<u64>) -> Result<u64, i64> {
        if old & (PAGE_SIZE - 1) != 0 || new_len == 0 || new_len > USER_SPACE_END {
            return Err(-EINVAL);
        }
        // An old range longer than any mapping reaches past its area (Linux: EFAULT); the
        // checks keep the sums below from wrapping
        if old_len > USER_SPACE_END {
            return Err(-EFAULT);
        }
        let old_len = page_up(old_len);
        let new_len = page_up(new_len);
        let vma = self.find_vma(old).cloned().ok_or(-EFAULT)?;
        if old + old_len > vma.end {
            return Err(-EFAULT);
        }

        if fixed_to.is_none() {
            if new_len <= old_len {
                self.unmap(old + new_len, old + old_len);
                return Ok(old);
            }
            // Grow in place when the area ends here and the space after it is free
            if old + old_len == vma.end && is_user_range(old, new_len) && !self.overlaps(vma.end, old + new_len) && !self.outside32(old, new_len) {
                self.vmas.get_mut(&vma.start).unwrap().end = old + new_len;
                return Ok(old);
            }
            if !may_move {
                return Err(-ENOMEM);
            }
        }

        let dest = match fixed_to {
            Some(d) => {
                if d & (PAGE_SIZE - 1) != 0 || !is_user_range(d, new_len) || self.outside32(d, new_len) {
                    return Err(-EINVAL);
                }
                // A destination overlapping the source is EINVAL, as Linux: unmapping it
                // first would destroy what is being moved
                if d < old + old_len && old < d + new_len {
                    return Err(-EINVAL);
                }
                self.unmap(d, d + new_len);
                d
            }
            None => self.find_free(new_len).ok_or(-ENOMEM)?,
        };

        // Detach the source range as its own area, then move it with its page table entries
        self.split_at(old);
        self.split_at(old + old_len);
        let mut moved = self.vmas.remove(&old).ok_or(-EFAULT)?;
        let copy_len = old_len.min(new_len);
        let mut offset = 0;
        while offset < copy_len {
            if let Some(src) = self.pte(old + offset, false) {
                if pte_holds_frame(src) {
                    let (addr, flags) = (src.addr(), src.flags());
                    src.set_unused();
                    flush(self.pml4, old + offset);
                    let dst = self.pte(dest + offset, true).ok_or(-ENOMEM)?;
                    dst.set_addr(addr, flags);
                    flush(self.pml4, dest + offset);
                }
            }
            offset += PAGE_SIZE;
        }
        self.zap_range(old + copy_len, old + old_len);
        moved.start = dest;
        moved.end = dest + new_len;
        self.vmas.insert(dest, moved);
        Ok(dest)
    }

    /// Discards the contents of `[start, end)` (Linux `MADV_DONTNEED`): later accesses see
    /// zeroes (anonymous) or the object's contents (file-backed).
    ///
    /// # Arguments
    ///
    /// * `start` - Inclusive start virtual address.
    /// * `end` - Exclusive end virtual address.
    ///
    /// Only this address space's own mappings are touched: the page tables also lead to
    /// the kernel's (shared by every process), which must never be zapped.
    pub fn discard(&mut self, start: u64, end: u64) {
        let (start, end) = (page_down(start), page_up(end.min(USER_SPACE_END)));
        let ranges: Vec<(u64, u64)> = self
            .vmas
            .range(..end)
            .map(|(_, v)| (v.start.max(start), v.end.min(end)))
            .filter(|(s, e)| s < e)
            .collect();
        for (s, e) in ranges {
            self.zap_range(s, e);
        }
    }

    /// Resolves a page fault at `addr`. `write`/`exec` describe the faulting access.
    ///
    /// # Arguments
    ///
    /// * `addr` - Virtual address that caused the fault.
    /// * `write` - Whether the access was a write attempt.
    /// * `exec` - Whether the access was instruction execution.
    ///
    /// # Returns
    ///
    /// `Ok(())` on successful fault resolution and mapping installation.
    ///
    /// # Errors
    ///
    /// - [`FaultError::Segv`]: Address not in a valid VMA or violates protection flags.
    /// - [`FaultError::Bus`]: Object page retrieval failed.
    /// - [`FaultError::OutOfMemory`]: Physical frame allocation failed.
    pub fn handle_fault(&mut self, addr: u64, write: bool, exec: bool) -> Result<(), FaultError> {
        self.handle_fault_as(addr, write, exec, false)
    }

    /// w27-f: [`Self::handle_fault`] for a program's own access (the page fault handler):
    /// `around` maps the next pages of an anonymous area walked forward too
    /// ([`Self::anon_fault_around`]); the kernel's own touches (prefaults of system call
    /// buffers, copies) map exactly their pages.
    pub fn handle_fault_as(&mut self, addr: u64, write: bool, exec: bool, around: bool) -> Result<(), FaultError> {
        let vma = self.find_vma(addr).cloned().ok_or(FaultError::Segv)?;
        if (write && vma.prot & PROT_WRITE == 0)
            || (exec && vma.prot & PROT_EXEC == 0)
            || vma.prot == 0
        {
            return Err(FaultError::Segv);
        }
        let page = page_down(addr);
        let entry = self.pte(page, true).ok_or(FaultError::OutOfMemory)?;

        if pte_holds_frame(entry) {
            // wave11 GG: a fault on an entry that already allows the access is a stale
            // translation of this CPU (a permission upgrade not flushed, or worse: the NUC, run 9):
            // counted (shown in the `[uaccess]` lines)
            let f = entry.flags();
            if f.contains(PageTableFlags::PRESENT) && (!write || f.contains(PageTableFlags::WRITABLE)) && !(exec && f.contains(PageTableFlags::NO_EXECUTE)) {
                SPURIOUS_FAULTS.fetch_add(1, Ordering::Relaxed);
            }
            let frame = PhysFrame::<Size4KiB>::containing_address(entry.addr());
            // wave11 GG: a write-combining page (the framebuffer) keeps its type
            let wc = entry.flags() & PageTableFlags::WRITE_THROUGH;
            if !write {
                let writable = entry.flags().contains(PageTableFlags::WRITABLE);
                entry.set_addr(frame.start_address(), pte_flags_for(vma.prot, writable) | wc);
            } else if vma.shared || frame_refcount(frame) == 1 {
                if let (true, Backing::Object { obj, pgoff }) = (vma.shared, &vma.backing) {
                    obj.page_written(pgoff + (page - vma.start) / PAGE_SIZE);
                }
                entry.set_addr(frame.start_address(), pte_flags_for(vma.prot, true) | wc);
            } else {
                // Copy-on-write: take a private copy of a shared page
                let copy = alloc_user_frame().ok_or(FaultError::OutOfMemory)?;
                unsafe {
                    core::ptr::copy_nonoverlapping(
                        crate::memory::frame_allocator::phys_to_virt(frame.start_address().as_u64()) as *const u8,
                        crate::memory::frame_allocator::phys_to_virt(copy.start_address().as_u64()),
                        PAGE_SIZE as usize,
                    );
                }
                entry.set_addr(copy.start_address(), pte_flags_for(vma.prot, true));
                frame_ref_dec(frame);
            }
            flush(self.pml4, page);
            return Ok(());
        }

        match &vma.backing {
            Backing::Anon => {
                let frame = alloc_user_frame().ok_or(FaultError::OutOfMemory)?;
                entry.set_addr(frame.start_address(), pte_flags_for(vma.prot, true));
                // w27-f: an entry that held no frame is in no TLB (a CPU caches no
                // translation of a not-present entry): no shootdown, whose IPIs reached every
                // CPU running another thread of the process on each first touch of a page
                local_flush(page);
                if around {
                    self.anon_fault_around(&vma, page);
                }
                return Ok(());
            }
            Backing::Object { obj, pgoff } => {
                let index = pgoff + (page - vma.start) / PAGE_SIZE;
                let source = obj.get_page(index).ok_or(FaultError::Bus)?;
                if vma.shared {
                    frame_ref_inc(source);
                    // A file's page stays read-only until written, so the write is known
                    let tracks = obj.tracks_writes();
                    if write && tracks {
                        obj.page_written(index);
                    }
                    // wave11 GG: the framebuffer's pages write-combining
                    let wc = if obj.write_combining(source) { PageTableFlags::WRITE_THROUGH } else { PageTableFlags::empty() };
                    entry.set_addr(source.start_address(), pte_flags_for(vma.prot, write || !tracks) | wc);
                } else if write {
                    let copy = alloc_user_frame().ok_or(FaultError::OutOfMemory)?;
                    unsafe {
                        core::ptr::copy_nonoverlapping(
                            crate::memory::frame_allocator::phys_to_virt(source.start_address().as_u64()) as *const u8,
                            crate::memory::frame_allocator::phys_to_virt(copy.start_address().as_u64()),
                            PAGE_SIZE as usize,
                        );
                    }
                    entry.set_addr(copy.start_address(), pte_flags_for(vma.prot, true));
                } else {
                    // Map the object's page read-only; a later write takes a private copy
                    frame_ref_inc(source);
                    entry.set_addr(source.start_address(), pte_flags_for(vma.prot, false));
                }
            }
        }
        // w27-f: (the entry held no frame: see the anonymous case)
        local_flush(page);
        Ok(())
    }

    /// w27-f: after a first touch of page `page` of private anonymous area `vma`, the next
    /// pages are mapped too when the area is walked forward (the page before is there):
    /// up to [`ANON_AROUND`] pages, within the area, the page table and before the first
    /// page that is there already. A big buffer filled from its start (an image decoder's
    /// 59 MB of pixels, memset, a calloc) then takes one fault per 128 KiB instead of one per
    /// 4 KiB: those faults cost about 9 us each, 150 ms per 64 MiB (Linux maps such areas
    /// with 2 MiB pages: 6 ms). Random touches (the page before is missing) map one page as
    /// before, so a sparse area does not grow. Not for areas a userfaultfd watches (their
    /// handler supplies each missing page) or while memory is short.
    fn anon_fault_around(&mut self, vma: &Vma, page: u64) {
        if vma.shared || vma.uffd != 0 || vma.prot & PROT_WRITE == 0 || page < vma.start + PAGE_SIZE {
            return;
        }
        if !self.pte(page - PAGE_SIZE, false).is_some_and(|e| pte_holds_frame(e)) {
            return;
        }
        let table_end = (page | (2 * 1024 * 1024 - 1)) + 1;
        let end = vma.end.min(table_end).min(page + ANON_AROUND * PAGE_SIZE);
        if end <= page + PAGE_SIZE || crate::memory::frame_allocator::memory_low() {
            return;
        }
        // (review 1, f9: while a control group has a memory.max, none: pages mapped ahead
        // count for the group, and one near its limit could be OOM-killed for pages it
        // never touched)
        #[cfg(target_os = "uefi")]
        if crate::compat::linux::cgroup::MEM_LIMITED.load(Ordering::Relaxed) {
            return;
        }
        let mut p = page + PAGE_SIZE;
        let mut added = 0u64;
        let t0 = around_clock();
        let mut alloc_ns = 0;
        // (the entries up to `end` are in one table: walked once)
        let Some(first) = self.pte(p, false) else { return };
        let first: *mut PageTableEntry = first;
        while p < end {
            // SAFETY: `p` is below `end`, within the 2 MiB that `first`'s table maps
            let e = unsafe { &mut *first.add(((p - page - PAGE_SIZE) / PAGE_SIZE) as usize) };
            if pte_holds_frame(e) || !e.is_unused() {
                break;
            }
            let a0 = around_clock();
            let frame = alloc_user_frame();
            alloc_ns += around_clock() - a0;
            let Some(frame) = frame else { break };
            e.set_addr(frame.start_address(), pte_flags_for(vma.prot, true));
            added += 1;
            p += PAGE_SIZE;
        }
        AROUND_PAGES.fetch_add(added, Ordering::Relaxed);
        AROUND_NS.fetch_add(around_clock() - t0, Ordering::Relaxed);
        AROUND_ALLOC_NS.fetch_add(alloc_ns, Ordering::Relaxed);
        // (w27-c: the pages count for a control group's memory.max like faulted ones)
        #[cfg(target_os = "uefi")]
        {
            crate::compat::linux::cgroup::note_populated(added);
            crate::compat::linux::perf::faults_ahead(added);
            crate::task::note_faults(added); // w30-n: as perf counts them
        }
    }

    /// Copies `data` into this address space at `addr`, faulting pages in as needed.
    /// Works whether or not this address space is active.
    ///
    /// # Arguments
    ///
    /// * `addr` - Virtual destination address in this address space.
    /// * `data` - Source byte slice to copy.
    ///
    /// # Returns
    ///
    /// `Ok(())` on successful write of all bytes.
    ///
    /// # Errors
    ///
    /// Returns [`FaultError`] if page allocation or access validation fails.
    pub fn write_bytes(&mut self, addr: u64, data: &[u8]) -> Result<(), FaultError> {
        let mut done = 0usize;
        while done < data.len() {
            let va = addr + done as u64;
            let in_page = (PAGE_SIZE - (va & (PAGE_SIZE - 1))) as usize;
            let n = in_page.min(data.len() - done);
            let writable = self
                .pte(va, false)
                .map_or(false, |e| e.flags().contains(PageTableFlags::PRESENT | PageTableFlags::WRITABLE));
            if !writable {
                self.handle_fault(va, true, false)?;
            }
            let phys = self.translate(va).ok_or(FaultError::Segv)?;
            unsafe {
                core::ptr::copy_nonoverlapping(data[done..].as_ptr(), crate::memory::frame_allocator::phys_to_virt(phys.as_u64()), n);
            }
            done += n;
        }
        Ok(())
    }

    /// Writes `data` at `addr` even where the mapping is read-only (a debugger's breakpoint
    /// in program text): a private page gets a copy of its own first and keeps its
    /// protection. Shared mappings are not written through a read-only view.
    ///
    /// # Errors
    ///
    /// Returns [`FaultError`] if a page is unmapped, shared and read-only, or memory runs out.
    pub fn force_write(&mut self, addr: u64, data: &[u8]) -> Result<(), FaultError> {
        let mut done = 0usize;
        while done < data.len() {
            let va = addr + done as u64;
            let n = ((PAGE_SIZE - (va & (PAGE_SIZE - 1))) as usize).min(data.len() - done);
            let vma = self.find_vma(va).cloned().ok_or(FaultError::Segv)?;
            if vma.prot & PROT_WRITE != 0 {
                self.write_bytes(va, &data[done..done + n])?;
                done += n;
                continue;
            }
            if vma.shared {
                return Err(FaultError::Segv);
            }
            // Present first (a read fault maps file pages shared with the page cache)
            let page = page_down(va);
            if !self.pte(page, false).map_or(false, |e| e.flags().contains(PageTableFlags::PRESENT)) {
                let prot = vma.prot;
                // A PROT_NONE page can still be read by a debugger: fault it in as readable
                if prot == 0 {
                    return Err(FaultError::Segv);
                }
                self.handle_fault(page, false, false)?;
            }
            let entry = self.pte(page, false).ok_or(FaultError::Segv)?;
            let frame = PhysFrame::<Size4KiB>::containing_address(entry.addr());
            let target = if frame_refcount(frame) == 1 {
                frame
            } else {
                let copy = alloc_user_frame().ok_or(FaultError::OutOfMemory)?;
                unsafe {
                    core::ptr::copy_nonoverlapping(crate::memory::frame_allocator::phys_to_virt(frame.start_address().as_u64()) as *const u8, crate::memory::frame_allocator::phys_to_virt(copy.start_address().as_u64()), PAGE_SIZE as usize);
                }
                entry.set_addr(copy.start_address(), pte_flags_for(vma.prot, false));
                frame_ref_dec(frame);
                flush(self.pml4, page);
                copy
            };
            unsafe {
                core::ptr::copy_nonoverlapping(data[done..].as_ptr(), crate::memory::frame_allocator::phys_to_virt(target.start_address().as_u64() + (va & (PAGE_SIZE - 1))), n);
            }
            done += n;
        }
        Ok(())
    }

    /// w18-d: the object page a fault at `addr` would have to read from a file, as `(object,
    /// page index)`: the page is not mapped there and the object does not hold it in memory.
    /// The fault handlers read it ([`MappedObject::get_page`]) without this address space's
    /// lock and then fault again, as Linux drops `mmap_lock` for the I/O and retries: the
    /// lock was held across the disk read, and the process's other threads (and anyone
    /// looking at its memory) waited for the disk too.
    pub fn page_to_read(&mut self, addr: u64) -> Option<(Arc<dyn MappedObject>, u64)> {
        let page = page_down(addr);
        let (obj, index) = {
            let vma = self.find_vma(addr)?;
            let Backing::Object { obj, pgoff } = &vma.backing else { return None };
            (obj.clone(), pgoff + (page - vma.start) / PAGE_SIZE)
        };
        if self.pte(page, false).is_some_and(|e| pte_holds_frame(e)) || obj.page_cached(index) {
            return None;
        }
        Some((obj, index))
    }

    /// w18-d: [`Self::page_to_read`] for every page of `[addr, addr + len)` (at most `max`).
    pub fn pages_to_read(&mut self, addr: u64, len: u64, max: usize) -> Vec<(Arc<dyn MappedObject>, u64)> {
        let mut out: Vec<(Arc<dyn MappedObject>, u64)> = Vec::new();
        let Some(end) = addr.checked_add(len) else { return out };
        let mut page = page_down(addr);
        while page < end && out.len() < max {
            if let Some(p) = self.page_to_read(page) {
                out.push(p);
            }
            page += PAGE_SIZE;
        }
        out
    }

    /// Faults in every page of `[addr, addr + len)` so kernel code can access it directly
    /// without page faults (used before I/O into user buffers).
    ///
    /// # Arguments
    ///
    /// * `addr` - Starting virtual address to prefault.
    /// * `len` - Length in bytes of the region to prefault.
    /// * `write` - `true` if write access is required, `false` for read-only.
    ///
    /// # Returns
    ///
    /// `Ok(())` on successful fault resolution for the entire span.
    ///
    /// # Errors
    ///
    /// Returns [`FaultError`] if any page in the span fails to fault in.
    pub fn prefault(&mut self, addr: u64, len: u64, write: bool) -> Result<(), FaultError> {
        if len == 0 {
            return Ok(());
        }
        let mut page = page_down(addr);
        let end = addr.checked_add(len).ok_or(FaultError::Segv)?;
        while page < end {
            let ok = self.pte(page, false).map_or(false, |e| {
                let f = e.flags();
                f.contains(PageTableFlags::PRESENT) && (!write || f.contains(PageTableFlags::WRITABLE))
            });
            if !ok {
                self.handle_fault(page, write, false)?;
            }
            page += PAGE_SIZE;
        }
        Ok(())
    }

    /// Recursively releases page tables and decrements frame reference counts starting at `level`.
    ///
    /// # Arguments
    ///
    /// * `table_phys` - Physical address of the page table to free.
    /// * `level` - Paging hierarchy level (1 for PT, 2 for PD, 3 for PDPT, 4 for PML4).
    fn free_tables(table_phys: PhysAddr, level: u8) {
        let table = table_at(table_phys);
        for entry in table.iter_mut() {
            if level == 1 {
                if pte_holds_frame(entry) {
                    frame_ref_dec(PhysFrame::containing_address(entry.addr()));
                }
            } else if entry.flags().contains(PageTableFlags::PRESENT) {
                Self::free_tables(entry.addr(), level - 1);
            }
            entry.set_unused();
        }
        frame_ref_dec(PhysFrame::containing_address(table_phys));
    }
}

impl Drop for Mm {
    /// Tears down the address space, decrementing reference counts on mapped frames and freeing page tables.
    fn drop(&mut self) {
        // No CPU has it loaded (see reap_retired_mms): with PCID, every CPU drops its
        // cached translations' claim before the tables can be reused
        crate::arch::pcid::forget(self.pml4.as_u64());
        // Owned: the user half, and in PML4[0] the private PDPT with the low slots that are
        // the process's (the others are the kernel's shared identity map, see
        // KERNEL_LOW_SLOTS). The kernel half is shared.
        let pml4 = table_at(self.pml4);
        if pml4[0].flags().contains(PageTableFlags::PRESENT) {
            let pdpt_phys = pml4[0].addr();
            let pdpt = table_at(pdpt_phys);
            for i in 0..512 {
                if !kernel_low_slot(i) && pdpt[i].flags().contains(PageTableFlags::PRESENT) {
                    Self::free_tables(pdpt[i].addr(), 2);
                    pdpt[i].set_unused();
                }
            }
            pml4[0].set_unused();
            frame_ref_dec(PhysFrame::containing_address(pdpt_phys));
        }
        for i in 1..256 {
            if pml4[i].flags().contains(PageTableFlags::PRESENT) {
                Self::free_tables(pml4[i].addr(), 3);
                pml4[i].set_unused();
            }
        }
        frame_ref_dec(PhysFrame::containing_address(self.pml4));
    }
}

/// Per CPU: the address space (a `*const crate::sync::YieldLock<Mm>`, as a number; 0: none) whose lock the
/// lock-free copy-in of `crate::lx` holds or is about to take. It holds it only for a short
/// copy with interrupts off and never waits for anything meanwhile, so a fault handler
/// finding the lock busy for that reason waits instead of reporting a recursive lock.
pub static LX_COPY_MM: [core::sync::atomic::AtomicU64; crate::arch::smp::MAX_CPUS] =
    [const { core::sync::atomic::AtomicU64::new(0) }; crate::arch::smp::MAX_CPUS];

/// The lock of address space `mm` for a fault handler: taken at once, or after waiting for
/// its holder; `None` if the faulting task holds it itself (a recursive fault).
///
/// w18-d: another task's hold is waited out (`YieldLock`: outside the kernel lock once it
/// lasts), a thread of the process that waits for the disk with it among them. Before, only
/// another CPU's lock-free copy-in ([`LX_COPY_MM`]) was waited for, and any other holder was
/// reported as a recursive lock (a panic): the scheduler's hand-off exclusion kept the
/// process's other threads out of the kernel while one waited for the disk.
fn fault_lock(mm: &crate::sync::YieldLock<Mm>) -> Option<crate::sync::YieldGuard<'_, Mm>> {
    if let Some(g) = mm.try_lock() {
        return Some(g);
    }
    if mm.held_by_me() {
        return None;
    }
    Some(mm.lock())
}

/// Waits while `addr` is a missing page of a range registered with a userfaultfd, until its
/// handler supplies it (`kernel`: an access by a system call). `false` if the descriptor
/// refuses such accesses.
pub fn uffd_resolve_current(addr: u64, write: bool, kernel: bool) -> bool {
    use crate::compat::linux::userfaultfd::{wait_fault, Waited};
    let ptr = CURRENT_MM.load(Ordering::Acquire);
    if ptr.is_null() || !is_user_addr(addr) || !crate::compat::linux::userfaultfd::active() {
        return true;
    }
    let mm = unsafe { &*ptr };
    loop {
        let id = match fault_lock(mm) {
            Some(mut g) => g.uffd_missing(addr),
            None => return true,
        };
        let Some(id) = id else { return true };
        match wait_fault(id, page_down(addr), write, kernel) {
            Waited::Again => continue,
            Waited::Proceed => return true,
            Waited::Refuse => return false,
        }
    }
}

/// Resolves a page fault against the running process's address space.
/// Returns `None` if the current task has no address space.
///
/// # Arguments
///
/// * `addr` - Virtual address that faulted.
/// * `write` - `true` if the access was a write.
/// * `exec` - `true` if the access was instruction execution.
///
/// # Returns
///
/// `Some(Ok(()))` on successful resolution, `Some(Err(FaultError))` on fault failure,
/// or `None` if current task has no active address space or `addr` is not user-accessible.
///
/// # Panics
///
/// Panics if the current task's `Mm` mutex is already held when the page fault occurs.
pub fn handle_current_fault(addr: u64, write: bool, exec: bool) -> Option<Result<(), FaultError>> {
    let ptr = CURRENT_MM.load(Ordering::Acquire);
    if ptr.is_null() || !is_user_addr(addr) {
        return None;
    }
    let mm = unsafe { &*ptr };
    // w18-d: a file page is read before the address space is locked for the fault (again
    // if it went from the cache meanwhile, a few times: then under the lock as before)
    let mut tries = 0;
    let locked = loop {
        // (a page that cannot be read, past the file's end: no retry, the fault under the
        // lock decides, SIGBUS: review 1, L1)
        let read = read_ahead_unlocked(mm, addr, 0);
        let g = fault_lock(mm);
        tries += 1;
        match g {
            Some(mut g) => {
                if read && tries < 3 && g.page_to_read(addr).is_some() {
                    continue;
                }
                break Some(g);
            }
            None => break None,
        }
    };
    match locked {
        Some(mut guard) => {
            let t0 = crate::compat::linux::prof::start();
            // For the profile: whether the page was there already (copy-on-write, upgrade)
            let present = t0 != 0 && guard.pte(page_down(addr), false).map_or(false, |e| pte_holds_frame(e));
            let r = guard.handle_fault_as(addr, write, exec, true); // w27-f
            if t0 != 0 {
                use crate::compat::linux::prof::{FAULT_ANON, FAULT_FAILED, FAULT_OBJECT, FAULT_PRESENT};
                let kind = match (&r, guard.find_vma(addr).map(|v| matches!(v.backing, Backing::Anon))) {
                    (Err(_), _) => FAULT_FAILED,
                    _ if present => FAULT_PRESENT,
                    (_, Some(true)) => FAULT_ANON,
                    _ => FAULT_OBJECT,
                };
                crate::compat::linux::prof::fault(kind, t0);
                crate::compat::linux::prof::slow(u64::MAX, 0, addr, kind as u64, 0, t0);
            }
            Some(r)
        }
        None => panic!(
            "page fault at {:#x} while the faulting process's Mm is locked (tid {}, cpu {}, kernel lock owner {}, copy marks {:?}, mm {:#x})",
            addr,
            crate::task::CURRENT_TID.load(Ordering::Relaxed),
            crate::arch::percpu::cpu(),
            crate::arch::smp::bkl_owner(),
            LX_COPY_MM.iter().map(|v| v.load(Ordering::Relaxed)).collect::<alloc::vec::Vec<_>>(),
            ptr as u64
        ),
    }
}

/// Physical address of `addr` in the running process if it lies in a shared mapping
/// (`MAP_SHARED`: memory other processes may map too); `None` for private memory or an
/// unmapped page. Used to key futexes shared between processes.
///
/// # Arguments
///
/// * `addr` - Virtual address to translate.
///
/// # Returns
///
/// `Some(u64)` physical address if `addr` is mapped as shared, `None` otherwise.
pub fn shared_phys_current(addr: u64) -> Option<u64> {
    let ptr = CURRENT_MM.load(Ordering::Acquire);
    if ptr.is_null() {
        return None;
    }
    let mm = unsafe { &*ptr };
    let mut guard = mm.lock();
    if !guard.find_vma(addr)?.shared {
        return None;
    }
    guard.translate(addr).map(|p| p.as_u64())
}

/// Validates and faults in a user buffer of the running process before kernel I/O into it.
/// Returns false if the range is not mapped with the required access.
///
/// # Arguments
///
/// * `addr` - Virtual address start of user buffer.
/// * `len` - Length of buffer in bytes.
/// * `write` - Whether write access is required.
///
/// # Returns
///
/// `true` if the entire range is valid and faulted in, `false` otherwise.
pub fn prefault_current(addr: u64, len: u64, write: bool) -> bool {
    let ptr = CURRENT_MM.load(Ordering::Acquire);
    if ptr.is_null() {
        // Legacy tasks share the kernel address space: nothing to fault in
        return true;
    }
    if len == 0 {
        return true;
    }
    if !is_user_range(addr, len) {
        return false;
    }
    // Pages a userfaultfd handler must supply first
    if crate::compat::linux::userfaultfd::active() {
        let mut page = page_down(addr);
        while page < addr + len {
            if !uffd_resolve_current(page, write, true) {
                return false;
            }
            page += PAGE_SIZE;
        }
    }
    let mm = unsafe { &*ptr };
    // w18-d: the file pages of the range are read before the address space is locked
    let _ = read_ahead_unlocked(mm, addr, len);
    let ok = mm.lock().prefault(addr, len, write).is_ok();
    // w27-c review 1 (K2): pages a system call fills in count for memory.max (checked at the
    // call's end, `cgroup::syscall_end`)
    #[cfg(target_os = "uefi")]
    if ok && write {
        crate::compat::linux::cgroup::note_populated((page_down(addr + len - 1) - page_down(addr)) / PAGE_SIZE + 1);
    }
    ok
}

/// w27-c review 1: a number for the calling task's address space (0 for none), read without a
/// lock (`cgroup`'s per-process fault counters).
pub fn current_mm_key() -> usize {
    (CURRENT_MM.load(Ordering::Acquire) as usize) >> 6
}

/// Faults that read a file page without the address space's lock (w18-d, diagnostics).
pub static UNLOCKED_READS: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);

/// w18-d: reads the file pages a fault at `addr` (`len` 0), or a prefault of `[addr, addr +
/// len)`, needs into their objects' page caches without `mm`'s lock (see
/// [`Mm::page_to_read`]); the fault that follows finds them in memory. Nothing if the
/// calling task holds the lock itself (a recursive fault: its handler reports it).
fn read_ahead_unlocked(mm: &crate::sync::YieldLock<Mm>, addr: u64, len: u64) -> bool {
    let want = {
        let Some(mut g) = fault_lock(mm) else { return false };
        if len == 0 {
            g.page_to_read(addr).into_iter().collect::<Vec<_>>()
        } else {
            g.pages_to_read(addr, len, 64)
        }
    };
    let mut all = true;
    for (obj, index) in want {
        // (a page an earlier read brought in with its read-ahead window is not read again)
        if !obj.page_cached(index) {
            UNLOCKED_READS.fetch_add(1, Ordering::Relaxed);
            // w30-n: a fault that reads its file page is a major fault (`majflt`)
            #[cfg(target_os = "uefi")]
            if len == 0 {
                crate::task::note_major_fault();
            }
            all &= obj.get_page(index).is_some();
        }
    }
    all
}

/// Makes `mm` the address space the page-fault handler resolves against.
///
/// # Arguments
///
/// * `mm` - Optional reference to the new active address space [`Arc<crate::sync::YieldLock<Mm>>`].
pub fn set_current_mm(mm: Option<&Arc<crate::sync::YieldLock<Mm>>>) {
    let ptr = mm.map_or(core::ptr::null_mut(), |m| Arc::as_ptr(m) as *mut crate::sync::YieldLock<Mm>);
    CURRENT_MM.store(ptr, Ordering::Release);
}

/// Parks an exited task's address space for later release. Never allocates, so it is
/// safe to call from the scheduler. Returns the address space back if the queue is full
/// or busy, in which case the caller keeps it and retries later.
///
/// # Arguments
///
/// * `mm` - Address space handle to retire.
///
/// # Returns
///
/// `Ok(())` if parked successfully, or `Err(mm)` returning ownership if slots are full or locked.
pub fn retire_mm(mm: Arc<crate::sync::YieldLock<Mm>>) -> Result<(), Arc<crate::sync::YieldLock<Mm>>> {
    let mut slots = match RETIRED_MMS.try_lock() {
        Some(s) => s,
        None => return Err(mm),
    };
    for slot in slots.iter_mut() {
        if slot.is_none() {
            *slot = Some(mm);
            return Ok(());
        }
    }
    Err(mm)
}

/// Releases parked address spaces. Call only where no frame-allocator or heap locks are
/// held and none of the parked address spaces is active.
pub fn reap_retired_mms() {
    let mut taken: [Option<Arc<crate::sync::YieldLock<Mm>>>; 64] = [const { None }; 64];
    if let Some(mut slots) = RETIRED_MMS.try_lock() {
        for (dst, src) in taken.iter_mut().zip(slots.iter_mut()) {
            *dst = src.take();
        }
    }
    drop(taken);
}

/// Next free address in the window used to map shared frames for legacy tasks that run in
/// the kernel address space (PML4 entry 32, never present in private address spaces).
static LEGACY_WINDOW_NEXT: Mutex<u64> = Mutex::new(0x0000_1000_0000_0000);

/// Maps `frames` contiguously and user-accessibly into the kernel address space and
/// returns the start address. Used by legacy (non-`Mm`) tasks for `mmap` of shared memory.
///
/// # Arguments
///
/// * `frames` - Slice of physical 4 KiB frames to map.
/// * `writable` - Whether the user mapping should be writable.
///
/// # Returns
///
/// `Some(u64)` virtual address of the start of the window, or `None` on allocation failure.
pub fn map_into_kernel_space(frames: &[PhysFrame<Size4KiB>], writable: bool) -> Option<u64> {
    let start = {
        let mut next = LEGACY_WINDOW_NEXT.lock();
        let start = *next;
        *next += (frames.len() as u64 + 1) * PAGE_SIZE;
        start
    };
    let mut guard = super::paging::KERNEL_SPACE.lock();
    let space = guard.as_mut()?;
    let mut flags = PageTableFlags::PRESENT | PageTableFlags::USER_ACCESSIBLE;
    if writable {
        flags |= PageTableFlags::WRITABLE;
    }
    for (i, frame) in frames.iter().enumerate() {
        let page = x86_64::structures::paging::Page::containing_address(x86_64::VirtAddr::new(start + i as u64 * PAGE_SIZE));
        frame_ref_inc(*frame);
        let mut alloc = FRAME_ALLOCATOR.lock();
        unsafe { space.map_page(page, *frame, flags, &mut alloc).ok()? };
    }
    Some(start)
}

/// A mapped object backed by an in-memory byte buffer (an ELF image read into memory).
/// Pages are materialised into frames on first use and kept for the object's lifetime.
pub struct BufferObject {
    /// Raw byte slice holding the complete backing image in memory.
    data: Box<[u8]>,
    /// Materialised 4 KiB physical frames indexed by page offset (`pgoff`).
    pages: Mutex<BTreeMap<u64, PhysFrame<Size4KiB>>>,
}

impl BufferObject {
    /// Creates a new shared `BufferObject` wrapping `data`.
    ///
    /// # Arguments
    ///
    /// * `data` - Boxed slice containing raw object data.
    ///
    /// # Returns
    ///
    /// An [`Arc<BufferObject>`] wrapping the data buffer.
    pub fn new(data: Box<[u8]>) -> Arc<Self> {
        Arc::new(Self {
            data,
            pages: Mutex::new(BTreeMap::new()),
        })
    }

    /// Returns the total size of the underlying byte buffer in bytes.
    ///
    /// # Returns
    ///
    /// Size in bytes as `usize`.
    pub fn len(&self) -> usize {
        self.data.len()
    }

    /// Returns a read-only slice of the underlying byte buffer.
    ///
    /// # Returns
    ///
    /// Slice reference `&[u8]` of the data payload.
    pub fn bytes(&self) -> &[u8] {
        &self.data
    }
}

impl MappedObject for BufferObject {
    /// Retrieves or materialises the 4 KiB physical frame corresponding to `pgoff`.
    ///
    /// # Arguments
    ///
    /// * `pgoff` - Page offset index into the backing buffer.
    ///
    /// # Returns
    ///
    /// `Some(PhysFrame)` containing the page data, or `None` if `pgoff` is out of bounds or allocation fails.
    fn get_page(&self, pgoff: u64) -> Option<PhysFrame<Size4KiB>> {
        let offset = (pgoff * PAGE_SIZE) as usize;
        if offset >= page_up(self.data.len() as u64) as usize {
            return None;
        }
        let mut pages = self.pages.lock();
        if let Some(&frame) = pages.get(&pgoff) {
            return Some(frame);
        }
        let frame = alloc_user_frame()?;
        let n = (self.data.len() - offset).min(PAGE_SIZE as usize);
        unsafe {
            core::ptr::copy_nonoverlapping(
                self.data[offset..].as_ptr(),
                crate::memory::frame_allocator::phys_to_virt(frame.start_address().as_u64()),
                n,
            );
        }
        pages.insert(pgoff, frame);
        Some(frame)
    }
}

impl Drop for BufferObject {
    /// Releases physical frames held by this buffer object.
    fn drop(&mut self) {
        for (_, frame) in self.pages.lock().iter() {
            frame_ref_dec(*frame);
        }
    }
}

// wave6 G23 begin: memory objects (`crate::lx::mem`)

/// A memory object: pages a service shares with programs and with other services (the
/// design's `obj_anon` and `obj_dma`, `docs/display-input-design.md` section 6). Its size
/// is fixed at creation. Whoever maps it or holds a handle to it keeps it alive (an
/// `Arc`), not the service that made it: mappings outlive their service.
pub struct MemObject {
    /// Size in pages.
    pages: u64,
    store: MemStore,
}

/// Where a [`MemObject`]'s pages come from.
enum MemStore {
    /// Zero-filled pages, each allocated on first use (sparse, as memfd).
    Anon(Mutex<BTreeMap<u64, PhysFrame<Size4KiB>>>),
    /// Physically contiguous frames at `base` (DMA memory), present for the object's
    /// whole life. `owned`: the object holds one reference per frame (dropped with it);
    /// otherwise the frames belong to someone who outlives every mapping (a kernel
    /// driver's rings). `on_drop` runs first (the IOMMU forgets the range).
    Frames { base: u64, owned: bool, on_drop: Option<Box<dyn Fn(u64, u64) + Send + Sync>> },
}

impl MemObject {
    /// A new anonymous object of `pages` zeroed pages (allocated when first touched).
    pub fn anon(pages: u64) -> Arc<Self> {
        Arc::new(Self { pages, store: MemStore::Anon(Mutex::new(BTreeMap::new())) })
    }

    /// An object over the contiguous frames `[base, base + pages * 4096)`. With `owned`,
    /// the object takes over one reference per frame and drops it at its end, after
    /// `on_drop(base, bytes)`.
    pub fn frames(base: u64, pages: u64, owned: bool, on_drop: Option<Box<dyn Fn(u64, u64) + Send + Sync>>) -> Arc<Self> {
        Arc::new(Self { pages, store: MemStore::Frames { base, owned, on_drop } })
    }

    /// Size in pages.
    pub fn pages(&self) -> u64 {
        self.pages
    }

    /// The physical address of the first page, for contiguous (DMA) objects.
    pub fn phys_base(&self) -> Option<u64> {
        match &self.store {
            MemStore::Frames { base, .. } => Some(*base),
            MemStore::Anon(_) => None,
        }
    }

    /// Pages that hold a frame now.
    pub fn resident(&self) -> u64 {
        match &self.store {
            MemStore::Anon(m) => m.lock().len() as u64,
            MemStore::Frames { .. } => self.pages,
        }
    }
}

// wave9 GM begin
impl MemObject {
    /// Frees the pages of an anonymous object past `size` bytes and zeroes the rest of the
    /// last page (`LX_MEM_TRUNC`; a mapping that still maps a freed page keeps its own
    /// reference). `-EINVAL` for contiguous (DMA) objects or a size past the object.
    pub fn truncate(&self, size: u64) -> Result<(), i64> {
        let MemStore::Anon(m) = &self.store else { return Err(-22) };
        if size > self.pages * PAGE_SIZE {
            return Err(-22);
        }
        let gone: Vec<PhysFrame<Size4KiB>> = {
            let mut m = m.lock();
            let gone = m.split_off(&size.div_ceil(PAGE_SIZE)).into_values().collect();
            if size % PAGE_SIZE != 0 {
                if let Some(f) = m.get(&(size / PAGE_SIZE)) {
                    let k = (size % PAGE_SIZE) as usize;
                    // SAFETY: a frame of this object, through the direct map
                    unsafe { core::ptr::write_bytes(crate::memory::frame_allocator::phys_to_virt(f.start_address().as_u64()).add(k), 0, PAGE_SIZE as usize - k) };
                }
            }
            gone
        };
        for f in gone {
            frame_ref_dec(f);
        }
        Ok(())
    }
}
// wave9 GM end

impl MappedObject for MemObject {
    fn get_page(&self, pgoff: u64) -> Option<PhysFrame<Size4KiB>> {
        if pgoff >= self.pages {
            return None;
        }
        match &self.store {
            MemStore::Anon(m) => {
                let mut m = m.lock();
                if let Some(&f) = m.get(&pgoff) {
                    return Some(f);
                }
                let f = alloc_user_frame()?;
                m.insert(pgoff, f);
                Some(f)
            }
            MemStore::Frames { base, .. } => Some(PhysFrame::containing_address(PhysAddr::new(base + pgoff * PAGE_SIZE))),
        }
    }
}

impl Drop for MemObject {
    fn drop(&mut self) {
        let pages = self.pages;
        match &mut self.store {
            MemStore::Anon(m) => {
                for (_, f) in core::mem::take(&mut *m.lock()) {
                    frame_ref_dec(f);
                }
            }
            MemStore::Frames { base, owned, on_drop } => {
                if let Some(f) = on_drop.take() {
                    f(*base, pages * PAGE_SIZE);
                }
                if *owned {
                    for i in 0..pages {
                        frame_ref_dec(PhysFrame::containing_address(PhysAddr::new(*base + i * PAGE_SIZE)));
                    }
                }
            }
        }
    }
}
// wave6 G23 end

/// Reads the word at `v` through the loaded page tables (and the TLB).
#[cfg(target_os = "uefi")]
unsafe fn read_mapped(v: u64) -> u64 {
    core::ptr::read_volatile(v as *const u64)
}

/// Host build (unit tests): a walk of the loaded tables (the test thread's fake CR3), with
/// no TLB.
#[cfg(not(target_os = "uefi"))]
unsafe fn read_mapped(v: u64) -> u64 {
    const ADDR: u64 = 0x000F_FFFF_FFFF_F000;
    let mut table = x86_64::registers::control::Cr3::read().0.start_address().as_u64();
    for shift in [39u64, 30, 21, 12] {
        let e = core::ptr::read_volatile(crate::memory::frame_allocator::phys_to_virt(table + ((v >> shift) & 511) * 8) as *const u64);
        assert!(e & 1 != 0, "page fault at {:#x}", v);
        if shift == 12 || (shift != 39 && e & 0x80 != 0) {
            let mask = (1u64 << shift) - 1;
            return core::ptr::read_volatile(crate::memory::frame_allocator::phys_to_virt((e & ADDR & !mask) | (v & mask)) as *const u64);
        }
        table = e & ADDR;
    }
    unreachable!()
}

/// Global pages' self-test, run once at boot on the boot processor before the others start
/// (see `arch::pcid`, "Global kernel pages"): a kernel-half page V is mapped global and read
/// with the kernel's tables loaded, another address space is loaded, V's entry is pointed at
/// another frame, and each kernel invalidation is tried before V is read again: nothing (the
/// control: the old frame must still show, proof that the entry outlived the CR3 write),
/// `shootdown(None, ..)` of the page and of everything, with and without `INVPCID`.
///
/// Returns a line for the boot log; `Err` if a stale entry was used after an invalidation.
pub fn global_self_test() -> Result<alloc::string::String, alloc::string::String> {
    use crate::arch::pcid;
    use alloc::format;
    // An unused kernel-half page below the kernel image (its tables are shared by every
    // address space, as all of the kernel half's)
    const V: u64 = 0xFFFF_FFFF_7FE0_0000;
    if !pcid::global_enabled() {
        return Ok("skipped (global pages off)".into());
    }
    let (f1, f2) = match (alloc_user_frame(), alloc_user_frame()) {
        (Some(x), Some(y)) => (x, y),
        _ => return Err("no memory".into()),
    };
    let put = |f: PhysFrame<Size4KiB>, v: u64| unsafe {
        core::ptr::write_volatile(crate::memory::frame_allocator::phys_to_virt(f.start_address().as_u64()) as *mut u64, v)
    };
    put(f1, 0x1111);
    put(f2, 0x2222);
    let flags = PageTableFlags::PRESENT | PageTableFlags::WRITABLE | PageTableFlags::GLOBAL;
    let space = {
        let mut guard = super::paging::KERNEL_SPACE.lock();
        let Some(space) = guard.as_mut() else { return Err("no kernel address space".into()) };
        let mut alloc = FRAME_ALLOCATOR.lock();
        let page = x86_64::structures::paging::Page::containing_address(x86_64::VirtAddr::new(V));
        unsafe { space.map_page(page, f1, flags, &mut alloc) }.map_err(|e| format!("cannot map the test page: {}", e))?;
        super::paging::AddressSpace::from_pml4(space.pml4_physical_address())
    };
    // SAFETY: the test page's own entry, changed only here, with the shootdowns below
    let Some(pte) = (unsafe { space.leaf_entry(V) }) else { return Err("no test entry".into()) };
    let other = Mm::new().map_err(|e| format!("no memory ({})", e))?;
    let ro = other.cr3();
    let orig = x86_64::registers::control::Cr3::read().0.start_address().as_u64();
    let read = || unsafe { read_mapped(V) };
    let result = x86_64::instructions::interrupts::without_interrupts(|| {
        let mut out = alloc::vec::Vec::new();
        let mut tries: alloc::vec::Vec<(&str, &dyn Fn())> = alloc::vec![
            ("control (no invalidation)", &|| {}),
            ("kernel shootdown of the page", &|| crate::arch::smp::shootdown(None, Some(V))),
            ("kernel shootdown of everything", &|| crate::arch::smp::shootdown(None, None)),
        ];
        if pcid::enabled() {
            tries.push(("kernel shootdown of the page, without INVPCID", &|| pcid::without_invpcid(|| crate::arch::smp::shootdown(None, Some(V)))));
            tries.push(("kernel shootdown of everything, without INVPCID", &|| pcid::without_invpcid(|| crate::arch::smp::shootdown(None, None))));
        }
        for (name, invalidate) in tries.iter() {
            // V -> f1, cached (global) while the kernel's tables are loaded
            pte.set_addr(f1.start_address(), flags);
            crate::arch::smp::shootdown(None, Some(V));
            pcid::load_cr3(orig);
            let before = read();
            // Another address space: V -> f2, then the invalidation under test
            pcid::load_cr3(ro);
            pte.set_addr(f2.start_address(), flags);
            invalidate();
            let after = read();
            pcid::load_cr3(orig);
            out.push((*name, before, after));
        }
        pte.set_unused();
        crate::arch::smp::shootdown(None, Some(V));
        out
    });
    drop(other);
    frame_ref_dec(f1);
    frame_ref_dec(f2);
    let mut kept = false;
    let mut bad = alloc::vec::Vec::new();
    for (i, (name, before, after)) in result.iter().enumerate() {
        if *before != 0x1111 {
            bad.push(format!("{}: first read {:#x}", name, before));
        } else if i == 0 {
            kept = *after == 0x1111;
        } else if *after != 0x2222 {
            bad.push(format!("{}: read {:#x} (stale)", name, after));
        }
    }
    if !bad.is_empty() {
        return Err(bad.join("; "));
    }
    Ok(if kept {
        "passed (a global entry outlived a CR3 switch, and every kernel shootdown removed it)".into()
    } else {
        "passed, but inconclusive: the CPU (or hypervisor) dropped the global entry by itself".into()
    })
}

/// PCID self-test, run once at boot on the boot processor before the others start (see
/// `arch::pcid`). Two address spaces A and B; page V of A is read with A loaded (the TLB
/// caches it under A's ID), B is loaded, A's entry for V is pointed at another frame, and
/// then each way of invalidating is tried before A is loaded again and V read:
/// - nothing (the control: with PCID the old frame must still show, or the CPU did not keep
///   the entries and the test proves nothing);
/// - a shootdown of V in A, and of all of A (INVPCID, or the stale mark without it);
/// - another CPU's stale mark (`pcid::mark_remote` on this CPU's slot);
/// - the teardown's `pcid::forget`;
/// - a flush of every ID (kernel-table changes), with and without `INVPCID`.
///
/// Returns a line for the boot log; `Err` if a stale entry was used after an invalidation.
pub fn tlb_self_test() -> Result<alloc::string::String, alloc::string::String> {
    use crate::arch::pcid;
    use alloc::format;
    const V: u64 = 0x0000_7E00_0000_0000;
    if !pcid::enabled() {
        return Ok("skipped (PCID off)".into());
    }
    let mut a = Mm::new().map_err(|e| format!("no memory ({})", e))?;
    let b = Mm::new().map_err(|e| format!("no memory ({})", e))?;
    let (f1, f2) = match (alloc_user_frame(), alloc_user_frame()) {
        (Some(x), Some(y)) => (x, y),
        _ => return Err("no memory".into()),
    };
    let put = |f: PhysFrame<Size4KiB>, v: u64| unsafe {
        core::ptr::write_volatile(crate::memory::frame_allocator::phys_to_virt(f.start_address().as_u64()) as *mut u64, v)
    };
    put(f1, 0x1111);
    put(f2, 0x2222);
    // Kernel-only leaf (no SMAP concerns), present, writable
    let flags = PageTableFlags::PRESENT | PageTableFlags::WRITABLE;
    if a.pte(V, true).is_none() {
        return Err("no memory".into());
    }
    let (ra, rb) = (a.cr3(), b.cr3());
    let orig = x86_64::registers::control::Cr3::read().0.start_address().as_u64();
    let read = || unsafe { read_mapped(V) };
    let result = x86_64::instructions::interrupts::without_interrupts(|| {
        let mut out = alloc::vec::Vec::new();
        let tries: [(&str, &dyn Fn()); 8] = [
            ("control (no invalidation)", &|| {}),
            ("shootdown of the page", &|| crate::arch::smp::shootdown(Some(ra), Some(V))),
            ("shootdown of the address space", &|| crate::arch::smp::shootdown(Some(ra), None)),
            ("shootdown of the page, without INVPCID", &|| pcid::without_invpcid(|| crate::arch::smp::shootdown(Some(ra), Some(V)))),
            ("another CPU's stale mark", &|| pcid::mark_remote(crate::arch::percpu::cpu(), ra)),
            ("teardown (forget)", &|| pcid::forget(ra)),
            ("flush of every ID", &|| pcid::flush_all_ids()),
            ("flush of every ID, without INVPCID", &|| pcid::without_invpcid(pcid::flush_all_ids)),
        ];
        for (name, invalidate) in tries.iter() {
            // V -> f1, cached under A's ID
            pcid::load_cr3(rb);
            a.pte(V, false).unwrap().set_addr(f1.start_address(), flags);
            crate::arch::smp::shootdown(Some(ra), Some(V));
            pcid::load_cr3(ra);
            let before = read();
            // A not loaded: V -> f2, then the invalidation under test
            pcid::load_cr3(rb);
            a.pte(V, false).unwrap().set_addr(f2.start_address(), flags);
            invalidate();
            pcid::load_cr3(ra);
            let after = read();
            out.push((*name, before, after));
        }
        pcid::load_cr3(rb);
        // Leave V -> f1 for the teardown (f2 freed below), flushed
        a.pte(V, false).unwrap().set_addr(f1.start_address(), flags);
        crate::arch::smp::shootdown(Some(ra), Some(V));
        pcid::load_cr3(orig);
        out
    });
    drop(a);
    drop(b);
    frame_ref_dec(f2);
    let mut kept = false;
    let mut bad = alloc::vec::Vec::new();
    for (i, (name, before, after)) in result.iter().enumerate() {
        if *before != 0x1111 {
            bad.push(format!("{}: first read {:#x}", name, before));
        } else if i == 0 {
            kept = *after == 0x1111;
        } else if *after != 0x2222 {
            bad.push(format!("{}: read {:#x} (stale)", name, after));
        }
    }
    if !bad.is_empty() {
        return Err(bad.join("; "));
    }
    Ok(if kept {
        "passed (the CPU kept a switched-away address space's entries, and every invalidation removed them)".into()
    } else {
        "passed, but inconclusive: the CPU (or hypervisor) dropped the cached entries by itself".into()
    })
}
