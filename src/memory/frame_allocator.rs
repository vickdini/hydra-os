//! # Memory Subsystem: Physical Frame Allocator
//!
//! Manages physical RAM at 4 KiB page frame granularity, providing bump allocation over UEFI
//! conventional memory regions, an intrusive O(1) free list for recycled frames, and a 16-bit
//! per-frame reference count table for shared and copy-on-write user pages.
//!
//! ## Architectural Role & Design Rationale
//!
//! Physical memory is the lowest layer of the memory hierarchy. Rather than relying on dynamic
//! heap structures that do not yet exist during early boot, `PhysicalMemoryManager` stores
//! up to 64 contiguous memory descriptors harvested from the UEFI memory map and allocates
//! single or contiguous frames via a bump pointer. When managed user frames are freed, their
//! first 8 bytes (accessible via the kernel's identity map) store the next-pointer of an
//! intrusive singly-linked free list so subsequent allocations reuse freed frames in O(1) time.
//!
//! ## Key Types & Interfaces
//!
//! - `MemoryRegion`: Descriptor for a contiguous range of usable physical page frames.
//! - `PhysicalMemoryManager`: Core frame allocator and reference-count tracker.
//! - `FRAME_ALLOCATOR`: Global spinlock-protected `PhysicalMemoryManager` instance.
//! - `alloc_user_frame`, `frame_ref_inc`, `frame_ref_dec`: High-level helpers for reference-counted frames.
//!
//! ## Hardware & Dependency Context
//!
//! - **Page Granularity**: Standard x86_64 4 KiB (`4096`-byte) frames (`Size4KiB`).
//! - **Low Memory Reservation**: Physical addresses below `0x100000` (1 MiB) are reserved to protect
//!   legacy BIOS/UEFI structures and prevent null physical frame allocation.
//! - **Direct Physical Access**: Relies on the identity mapping of physical RAM to read/write intrusive
//!   free-list pointers and the contiguous reference-count array.

use spin::Mutex;
use uefi::mem::memory_map::MemoryMap;
use x86_64::structures::paging::{FrameAllocator, PhysFrame, Size4KiB};
use x86_64::PhysAddr;

/// Size of a standard x86_64 physical page frame in bytes (4 KiB).
pub const PAGE_SIZE: u64 = 4096;
/// Maximum number of discontiguous UEFI conventional memory regions tracked.
const MAX_REGIONS: usize = 256;

/// Describes a contiguous region of usable physical RAM discovered from the firmware memory map.
#[derive(Debug, Clone, Copy)]
pub struct MemoryRegion {
    /// Starting physical address of the memory region (4 KiB aligned).
    pub start: PhysAddr,
    /// Number of 4 KiB page frames contained within this region.
    pub page_count: u64,
}

/// Physical frame manager.
///
/// Frames are carved from UEFI conventional memory with a bump pointer; frames returned
/// through [`ref_dec`](Self::ref_dec) go onto an intrusive free list (the next-pointer
/// is stored in the first 8 bytes of the freed frame, which is reachable through the
/// identity map) and are reused first.
///
/// Every frame handed out by [`allocate_frame`](Self::allocate_frame) carries a 16-bit
/// reference count so that user pages can be shared (page cache, copy-on-write, shared
/// mappings). A count of 0 means "unmanaged": contiguous allocations (kernel heap, DMA
/// buffers) and firmware memory are never reference counted or freed.
pub struct PhysicalMemoryManager {
    /// Fixed table of usable physical memory regions registered at boot.
    regions: [Option<MemoryRegion>; MAX_REGIONS],
    /// Number of valid entries currently populated in `regions`.
    region_count: usize,
    /// Index of the region currently being carved by the bump allocator.
    current_region_idx: usize,
    /// Page offset within `regions[current_region_idx]` for the next bump allocation.
    next_page_in_region: u64,
    /// Total usable conventional RAM in bytes across all registered regions.
    total_usable_bytes: u64,
    /// Total number of 4 KiB frames currently allocated and in use.
    allocated_frames_count: u64,
    /// Physical address of the head of the intrusive free list (`0` when empty).
    free_list_head: u64,
    /// Number of frames currently linked in the intrusive free list.
    free_list_len: u64,
    /// Physical address of the 16-bit per-frame reference count table (0: none yet),
    /// reached through [`phys_to_virt`].
    refcounts: u64,
    /// Total number of frame entries covered by the `refcounts` array.
    refcount_entries: u64,
}

unsafe impl Send for PhysicalMemoryManager {}

impl PhysicalMemoryManager {
    /// Creates an empty, uninitialized physical memory manager with no regions registered.
    ///
    /// # Returns
    ///
    /// A new `PhysicalMemoryManager` ready to receive memory regions via [`Self::add_region`].
    pub const fn new() -> Self {
        Self {
            regions: [None; MAX_REGIONS],
            region_count: 0,
            current_region_idx: 0,
            next_page_in_region: 0,
            total_usable_bytes: 0,
            allocated_frames_count: 0,
            free_list_head: 0,
            free_list_len: 0,
            refcounts: 0,
            refcount_entries: 0,
        }
    }

    /// Registers a contiguous region of usable conventional physical memory.
    ///
    /// # Arguments
    ///
    /// * `start` - Starting physical address of the usable region.
    /// * `page_count` - Number of 4 KiB pages in the region.
    pub fn add_region(&mut self, start: PhysAddr, page_count: u64) {
        if self.region_count < MAX_REGIONS && page_count > 0 {
            self.regions[self.region_count] = Some(MemoryRegion { start, page_count });
            self.region_count += 1;
            self.total_usable_bytes += page_count * PAGE_SIZE;
        }
    }

    /// Allocates the per-frame reference count table covering every registered region.
    /// Must run once, after all regions are added and before any frame is allocated.
    pub fn init_refcounts(&mut self) {
        let mut max_end = 0u64;
        for region in self.regions.iter().flatten() {
            max_end = max_end.max(region.start.as_u64() + region.page_count * PAGE_SIZE);
        }
        let entries = max_end / PAGE_SIZE;
        let table_pages = ((entries * 2 + PAGE_SIZE - 1) / PAGE_SIZE) as usize;
        if let Some(frame) = self.allocate_contiguous_frames(table_pages) {
            let pa = frame.start_address().as_u64();
            unsafe {
                core::ptr::write_bytes(phys_to_virt(pa), 0, table_pages * PAGE_SIZE as usize);
            }
            self.refcounts = pa;
            self.refcount_entries = entries;
        }
    }

    /// Resolves the mutable pointer to the 16-bit reference count slot for `frame`.
    ///
    /// # Arguments
    ///
    /// * `frame` - Physical 4 KiB frame whose reference count entry should be located.
    ///
    /// # Returns
    ///
    /// `Some(*mut u16)` pointing to the array slot if within bounds; `None` otherwise.
    fn refcount_slot(&self, frame: PhysFrame<Size4KiB>) -> Option<*mut u16> {
        let idx = frame.start_address().as_u64() / PAGE_SIZE;
        if self.refcounts == 0 || idx >= self.refcount_entries {
            None
        } else {
            Some(unsafe { (phys_to_virt(self.refcounts) as *mut u16).add(idx as usize) })
        }
    }

    /// Returns the reference count of a frame (`0` = unmanaged).
    ///
    /// # Arguments
    ///
    /// * `frame` - The 4 KiB physical frame to query.
    ///
    /// # Returns
    ///
    /// The current reference count, or `0` if the frame is unmanaged or out of range.
    pub fn refcount(&self, frame: PhysFrame<Size4KiB>) -> u16 {
        self.refcount_slot(frame).map(|p| unsafe { *p }).unwrap_or(0)
    }

    /// Adds a reference to a managed frame. Unmanaged frames are left untouched.
    ///
    /// # Arguments
    ///
    /// * `frame` - The managed 4 KiB physical frame whose reference count should be incremented.
    pub fn ref_inc(&mut self, frame: PhysFrame<Size4KiB>) {
        if let Some(p) = self.refcount_slot(frame) {
            unsafe {
                if *p != 0 && *p != u16::MAX {
                    *p += 1;
                }
            }
        }
    }

    /// Gives a frame from [`Self::allocate_contiguous_frames`] (which hands out frames
    /// without a reference count) a count of 1, so [`Self::ref_dec`] frees it later.
    ///
    /// # Arguments
    ///
    /// * `frame` - The contiguous 4 KiB frame to adopt into reference counting.
    pub fn adopt(&mut self, frame: PhysFrame<Size4KiB>) {
        if let Some(p) = self.refcount_slot(frame) {
            unsafe {
                if *p == 0 {
                    *p = 1;
                }
            }
        }
    }

    /// Drops a reference to a managed frame, returning it to the free list when the last
    /// reference goes away. Unmanaged frames are never freed.
    ///
    /// # Arguments
    ///
    /// * `frame` - The managed 4 KiB physical frame whose reference count should be decremented.
    pub fn ref_dec(&mut self, frame: PhysFrame<Size4KiB>) {
        if let Some(p) = self.refcount_slot(frame) {
            unsafe {
                match *p {
                    0 | u16::MAX => {}
                    1 => {
                        *p = 0;
                        self.push_free(frame);
                    }
                    _ => *p -= 1,
                }
            }
        }
    }

    /// Pushes an unreferenced 4 KiB frame onto the head of the intrusive free list.
    ///
    /// # Arguments
    ///
    /// * `frame` - Free 4 KiB frame to recycle.
    fn push_free(&mut self, frame: PhysFrame<Size4KiB>) {
        let addr = frame.start_address().as_u64();
        if POISON_FREE.load(core::sync::atomic::Ordering::Relaxed) {
            poison(addr);
        }
        unsafe {
            *(phys_to_virt(addr) as *mut u64) = self.free_list_head;
        }
        self.free_list_head = addr;
        self.free_list_len += 1;
        self.allocated_frames_count = self.allocated_frames_count.saturating_sub(1);
    }

    /// Allocates a managed frame (reference count 1) and fills it with zeroes.
    ///
    /// # Returns
    ///
    /// `Some(frame)` on success, or `None` if physical memory is exhausted.
    pub fn allocate_zeroed_frame(&mut self) -> Option<PhysFrame<Size4KiB>> {
        let frame = self.allocate_frame()?;
        unsafe {
            core::ptr::write_bytes(phys_to_virt(frame.start_address().as_u64()), 0, PAGE_SIZE as usize);
        }
        Some(frame)
    }

    /// One past the highest physical address of usable RAM (0 before any region).
    pub fn max_phys_end(&self) -> u64 {
        let regions = self.regions.iter().flatten().map(|r| r.start.as_u64() + r.page_count * PAGE_SIZE).max().unwrap_or(0);
        // wave11 GH: before ExitBootServices only the firmware's blocks are regions; the
        // reference counts cover all RAM, which joins after it (the direct map must reach it:
        // NUC run 11 stopped right after ExitBootServices when it covered only 4 GiB)
        regions.max(self.refcount_entries * PAGE_SIZE)
    }

    /// w30-a: whether physical address `pa` is in a region this allocator manages (the AML
    /// interpreter's firmware methods may not touch it).
    pub fn owns(&self, pa: u64) -> bool {
        self.regions[..self.region_count].iter().flatten().any(|r| pa >= r.start.as_u64() && pa < r.start.as_u64() + r.page_count * PAGE_SIZE)
    }

    /// Returns the total usable physical memory registered in bytes.
    ///
    /// # Returns
    ///
    /// Sum of all available physical frame bytes parsed from UEFI conventional memory descriptors.
    pub fn total_usable_memory(&self) -> u64 {
        self.total_usable_bytes
    }

    /// Returns the total physical memory currently allocated in bytes.
    ///
    /// # Returns
    ///
    /// Total bytes consumed by currently active physical memory frames.
    pub fn allocated_memory(&self) -> u64 {
        self.allocated_frames_count * PAGE_SIZE
    }

    /// Returns the remaining free physical memory in bytes.
    ///
    /// # Returns
    ///
    /// Available unallocated physical memory in bytes.
    pub fn free_memory(&self) -> u64 {
        self.total_usable_bytes.saturating_sub(self.allocated_memory())
    }

    /// Allocates a single 4 KiB physical frame and initializes its reference count to `1`.
    ///
    /// # Returns
    ///
    /// `Some(frame)` if a free or bump-allocated frame is available, or `None` if out of memory.
    pub fn allocate_frame(&mut self) -> Option<PhysFrame<Size4KiB>> {
        let frame = self.allocate_frame_raw()?;
        if let Some(p) = self.refcount_slot(frame) {
            unsafe {
                *p = 1;
            }
        }
        Some(frame)
    }

    /// Pops a frame from the intrusive free list or carves one from the current bump region.
    ///
    /// # Returns
    ///
    /// `Some(PhysFrame)` on success, or `None` if physical memory is exhausted.
    fn allocate_frame_raw(&mut self) -> Option<PhysFrame<Size4KiB>> {
        if self.free_list_head != 0 {
            let addr = self.free_list_head;
            self.free_list_head = unsafe { *(phys_to_virt(addr) as *const u64) };
            if POISON_FREE.load(core::sync::atomic::Ordering::Relaxed) {
                check_poison(addr);
            }
            self.free_list_len -= 1;
            self.allocated_frames_count += 1;
            return Some(PhysFrame::containing_address(PhysAddr::new(addr)));
        }
        while self.current_region_idx < self.region_count {
            if let Some(region) = self.regions[self.current_region_idx] {
                if self.next_page_in_region < region.page_count {
                    let frame_addr = region.start + (self.next_page_in_region * PAGE_SIZE);
                    self.next_page_in_region += 1;
                    self.allocated_frames_count += 1;
                    return Some(PhysFrame::containing_address(frame_addr));
                }
            }
            self.current_region_idx += 1;
            self.next_page_in_region = 0;
        }
        // wave11 GH: before ExitBootServices, another block from the firmware
        if early_grow(self) {
            return self.allocate_frame_raw();
        }
        None
    }

    /// Takes `count` physically contiguous frames from the top of the highest region that
    /// has them at or above `min_addr` (the kernel heap: above the addresses programs need).
    ///
    /// # Returns
    ///
    /// The first frame, or `None` when no region has such a block.
    pub fn allocate_contiguous_high(&mut self, count: usize, min_addr: u64) -> Option<PhysFrame<Size4KiB>> {
        let bytes = count as u64 * PAGE_SIZE;
        let mut best: Option<(usize, u64)> = None;
        for i in self.current_region_idx..self.region_count {
            let Some(r) = self.regions[i] else { continue };
            // What the bump allocator has not handed out yet: [free_start, end)
            let used = if i == self.current_region_idx { self.next_page_in_region } else { 0 };
            let free_start = r.start.as_u64() + used * PAGE_SIZE;
            let end = r.start.as_u64() + r.page_count * PAGE_SIZE;
            if end < bytes || end - bytes < free_start.max(min_addr) {
                continue;
            }
            let start = end - bytes;
            if best.map_or(true, |(_, b)| start > b) {
                best = Some((i, start));
            }
        }
        let (i, start) = best?;
        // Taken from the top of the region: the bump allocator never reaches it
        if let Some(r) = self.regions[i].as_mut() {
            r.page_count -= count as u64;
        }
        self.allocated_frames_count += count as u64;
        Some(PhysFrame::containing_address(PhysAddr::new(start)))
    }

    /// Allocates a contiguous block of physical frames (e.g. for the kernel heap or DMA buffers).
    ///
    /// # Arguments
    ///
    /// * `count` - Number of contiguous 4 KiB frames required.
    ///
    /// # Returns
    ///
    /// The starting [`PhysFrame`] of the contiguous block, or `None` if no region has sufficient space.
    pub fn allocate_contiguous_frames(&mut self, count: usize) -> Option<PhysFrame<Size4KiB>> {
        let count_u64 = count as u64;
        // The bump cursor stays where it is: a region that is too small keeps its pages for
        // single frames, and a request nothing can serve changes nothing
        for i in self.current_region_idx..self.region_count {
            let Some(region) = self.regions[i].as_mut() else { continue };
            let used = if i == self.current_region_idx { self.next_page_in_region } else { 0 };
            if region.page_count.saturating_sub(used) < count_u64 {
                continue;
            }
            let frame_addr = region.start + used * PAGE_SIZE;
            if i == self.current_region_idx {
                self.next_page_in_region += count_u64;
            } else {
                // A region the cursor has not reached: taken from its start, so the
                // region begins after the block
                region.start += count_u64 * PAGE_SIZE;
                region.page_count -= count_u64;
            }
            self.allocated_frames_count += count_u64;
            return Some(PhysFrame::containing_address(frame_addr));
        }
        None
    }
}

unsafe impl FrameAllocator<Size4KiB> for PhysicalMemoryManager {
    /// Delegates single frame allocation to [`PhysicalMemoryManager::allocate_frame`].
    ///
    /// # Returns
    ///
    /// `Some(PhysFrame)` containing a valid 4 KiB frame with refcount 1, or `None` if out of memory.
    fn allocate_frame(&mut self) -> Option<PhysFrame<Size4KiB>> {
        self.allocate_frame()
    }
}

/// Base of the kernel's direct map of physical memory: once [`enable_direct_map`] ran,
/// physical address `p` is at virtual `DIRECT_MAP_BASE + p` in every address space
/// (PML4 entry 256 and up, kernel-only). Built by `paging::AddressSpace::create_kernel_space`.
pub const DIRECT_MAP_BASE: u64 = 0xFFFF_8000_0000_0000;

/// What [`phys_to_virt`] adds: 0 while the firmware's identity-mapped tables are loaded,
/// [`DIRECT_MAP_BASE`] once Hydra's own are.
static DIRECT_MAP_OFFSET: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);

/// The kernel virtual address of physical address `pa`: in the direct map once it is
/// enabled, the identity address before. Every access to memory known by its physical
/// address (page tables, frames, page cache, DMA buffers) goes through this, so it works
/// in any address space, whatever user mappings occupy the low addresses.
#[inline]
pub fn phys_to_virt(pa: u64) -> *mut u8 {
    pa.wrapping_add(DIRECT_MAP_OFFSET.load(core::sync::atomic::Ordering::Relaxed)) as *mut u8
}

/// Switches [`phys_to_virt`] to the direct map. Called once Hydra's page tables, which
/// contain it, are loaded, before the other processors start.
pub fn enable_direct_map() {
    DIRECT_MAP_OFFSET.store(DIRECT_MAP_BASE, core::sync::atomic::Ordering::SeqCst);
}

/// Global spinlock-protected physical memory manager instance.
pub static FRAME_ALLOCATOR: Mutex<PhysicalMemoryManager> = Mutex::new(PhysicalMemoryManager::new());

/// Harvests usable `CONVENTIONAL` memory regions from the UEFI boot services memory map
/// and initializes the global `FRAME_ALLOCATOR` and its per-frame reference count table.
pub fn init_memory_from_uefi() {
    // wave12 GV: the late path's floor (2 GiB when there is room above it)
    if crate::arch::relocate::image_phys().is_none() && !crate::arch::relocate::off_word() {
        if let Ok(memory_map) = uefi::boot::memory_map(uefi::boot::MemoryType::LOADER_DATA) {
            let above = free_above(memory_map.entries().filter(|d| d.ty == uefi::boot::MemoryType::CONVENTIONAL).map(|d| (d.phys_start, d.page_count)), 2 << 30);
            let floor = late_floor(above);
            EARLY_FLOOR.store(floor, core::sync::atomic::Ordering::SeqCst);
            crate::kprintln!("[mem] late path: {} MiB free above 2 GiB; frames before the direct map from {:#x}{}", above >> 20, floor, if floor < 2 << 30 { " (GiB slot 1 stays the kernel's)" } else { "" });
        }
    }
    // wave11 GH: the default (since NUC run 13): all free memory at once, as up to run 10;
    // the firmware-block way below only with the boot word fwmem=new
    if OLD_PATH.load(core::sync::atomic::Ordering::SeqCst) {
        let mut allocator = FRAME_ALLOCATOR.lock();
        if let Ok(memory_map) = uefi::boot::memory_map(uefi::boot::MemoryType::LOADER_DATA) {
            let floor = early_floor();
            for desc in memory_map.entries() {
                let end = desc.phys_start + desc.page_count * PAGE_SIZE;
                if desc.ty == uefi::boot::MemoryType::CONVENTIONAL && end > floor {
                    let start = desc.phys_start.max(floor);
                    allocator.add_region(PhysAddr::new(start), (end - start) / PAGE_SIZE);
                }
            }
        }
        allocator.init_refcounts();
        return;
    }
    // wave11 GH (boot word fwmem=new): until ExitBootServices the firmware owns its free
    // memory and keeps allocating from it (its USB stack, its file reads): the frames handed out before then
    // come from blocks the firmware allocated for Hydra ([`EARLY_BLOCK_PAGES`] at a time),
    // and the free memory of the final memory map is added after it ([`add_after_firmware`]).
    // Writing to free memory the firmware had not given stopped the NUC in its boot-file
    // reads, now and then (wave 11, run 9)
    let floor = early_floor();
    let mut total = 0u64;
    let mut ram_end = 0u64;
    if let Ok(memory_map) = uefi::boot::memory_map(uefi::boot::MemoryType::LOADER_DATA) {
        use uefi::boot::MemoryType as T;
        for desc in memory_map.entries() {
            let end = desc.phys_start + desc.page_count * PAGE_SIZE;
            if matches!(desc.ty, T::CONVENTIONAL | T::BOOT_SERVICES_CODE | T::BOOT_SERVICES_DATA | T::LOADER_CODE | T::LOADER_DATA) {
                ram_end = ram_end.max(end);
            }
            if desc.ty == T::CONVENTIONAL && end > floor {
                total += end - desc.phys_start.max(floor);
            }
        }
    }
    // The reference counts cover all RAM (the final map's free memory too), in a block of
    // their own from the firmware
    let entries = ram_end / PAGE_SIZE;
    let table_pages = (entries * 2).div_ceil(PAGE_SIZE);
    let table = firmware_block(table_pages, floor, u64::MAX);
    let mut allocator = FRAME_ALLOCATOR.lock();
    EARLY.store(true, core::sync::atomic::Ordering::SeqCst);
    if let Some(pa) = table {
        unsafe { core::ptr::write_bytes(phys_to_virt(pa), 0, (table_pages * PAGE_SIZE) as usize) };
        allocator.refcounts = pa;
        allocator.refcount_entries = entries;
    }
    early_grow(&mut allocator);
    // What the kernel will have after the firmware (the heap's size is chosen from it)
    allocator.total_usable_bytes = total;
}

// wave11 GH begin
/// Set by `main` before [`init_memory_from_uefi`] unless the boot word `fwmem=new`: the
/// frame allocator takes all of the firmware's free memory at once and the heap is carved
/// from it, as up to NUC run 10 (the default again since run 13).
pub static OLD_PATH: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);

/// Set from [`init_memory_from_uefi`] to [`add_after_firmware`]: boot services run, and new
/// frames come from blocks the firmware allocated.
static EARLY: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);

/// Whether new frames still come from the firmware (boot services run).
pub fn is_early() -> bool {
    EARLY.load(core::sync::atomic::Ordering::SeqCst)
}

/// The size of one block of frames from the firmware before `ExitBootServices` (64 MiB).
pub const EARLY_BLOCK_PAGES: u64 = 16 * 1024;

/// Below this the frame allocator hands out nothing: the first MiB in the higher half (all
/// is reached through the direct map), else the programs' low window (frames are reached
/// at identity addresses).
fn early_floor() -> u64 {
    if crate::arch::relocate::image_phys().is_some() {
        return 0x10_0000;
    }
    // wave12 GV: the late path's choice (late_floor), else the programs' old 1 GiB window
    match EARLY_FLOOR.load(core::sync::atomic::Ordering::SeqCst) {
        0 => crate::memory::vm::LOW_USER_END,
        f => f,
    }
}

// wave12 GV begin
/// The late path's floor (0: not chosen: the programs' old 1 GiB window).
static EARLY_FLOOR: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);

/// Free memory the late path needs above 2 GiB to keep every frame handed out before the
/// direct map there (the heap, the page tables, the reference counts).
pub const LATE_MIN_ABOVE_2G: u64 = 192 << 20;

/// Bytes of the free `(start, pages)` regions above `floor` (pure).
pub fn free_above(regions: impl Iterator<Item = (u64, u64)>, floor: u64) -> u64 {
    regions.map(|(s, p)| (s + p * PAGE_SIZE).saturating_sub(s.max(floor))).sum()
}

/// The late path's floor for `above` free bytes above 2 GiB (pure): 2 GiB with enough room,
/// so nothing the kernel reaches at its identity address before the direct map is on lies
/// in programs' low 2 GiB (at QEMU 2.5 GB a frame in GiB slot 1 reached that way broke
/// the login screen); else the 1 GiB window as before, and slot 1 stays the kernel's.
pub fn late_floor(above: u64) -> u64 {
    if above >= LATE_MIN_ABOVE_2G {
        2 << 30
    } else {
        crate::memory::vm::LOW_USER_END
    }
}

/// Whether frames before the direct map came from below 2 GiB (no late-path floor, or not
/// enough room above it): then GiB slot 1 must stay the kernel's.
pub fn early_frames_in_slot1() -> bool {
    early_floor() < 2 << 30
}
// wave12 GV end

/// Before `ExitBootServices`: one more block of [`EARLY_BLOCK_PAGES`] from the firmware
/// added to `alloc` (false after it, or when the firmware has none).
fn early_grow(alloc: &mut PhysicalMemoryManager) -> bool {
    // (review: no block when the region table is full, else allocate_frame_raw would take
    // block after block it cannot use)
    if !may_grow_early(EARLY.load(core::sync::atomic::Ordering::SeqCst), alloc) {
        return false;
    }
    // Below 4 GiB first, where the frames came from before (the kernel's first page tables
    // and structures; frames above it first made legacy interrupts of the restick VM late)
    let Some(pa) = firmware_block(EARLY_BLOCK_PAGES, early_floor(), 4 << 30).or_else(|| firmware_block(EARLY_BLOCK_PAGES, early_floor(), u64::MAX)) else { return false };
    let total = alloc.total_usable_bytes;
    alloc.add_region(PhysAddr::new(pa), EARLY_BLOCK_PAGES);
    alloc.total_usable_bytes = total;
    crate::kprintln!("[mem] {} MiB from the firmware at {:#x} (frames before ExitBootServices)", EARLY_BLOCK_PAGES * PAGE_SIZE >> 20, pa);
    true
}

// wave11 GK begin
/// Whether free memory is under the reserve tmpfs and shared memory keep (1/64 of memory,
/// at least 16 MiB): a page they need is refused then (`SIGBUS` for a mapping).
pub fn memory_low() -> bool {
    let fa = FRAME_ALLOCATOR.lock();
    fa.free_memory() < (fa.total_usable_memory() / 64).max(16 << 20)
}

/// Usable memory (MiB) under which the boot log warns that the
/// KDE desktop may not fit (measured: QEMU 2.5 GB = 2,503 MiB usable runs KDE, Firefox and
/// Dolphin with 335 MiB free).
pub const DESKTOP_MIN_MB: u64 = 1400;

/// Free RAM below the frame allocator's floor in the low layout (the kernel image stayed in
/// the 2-4 GiB slot, wave 11 H's option B): until the direct map is on, frames are reached
/// at their identity addresses, which lie in the programs' low window, so this memory was
/// never used (a 2.5 GB machine had 1.5 GB). Kept here at `ExitBootServices`, added by
/// [`add_low_late`] once every frame is reached through the direct map.
static LOW_HELD: Mutex<([(u64, u64); 128], usize)> = Mutex::new(([(0, 0); 128], 0)); // (wave12 GV: 128, was 32: with the late path's 2 GiB floor it holds 1 MiB to 2 GiB; a fragmented firmware map has many free regions there)

/// The lowest frame ever handed out (the real-mode area and the processors' start code
/// below it).
const LOW_START: u64 = 0x10_0000;

/// The parts of the free `(start, pages)` regions below `floor` (from [`LOW_START`]):
/// pure, host-tested.
pub fn low_parts(regions: impl Iterator<Item = (u64, u64)>, floor: u64) -> alloc::vec::Vec<(u64, u64)> {
    let mut out = alloc::vec::Vec::new();
    if floor <= LOW_START {
        return out;
    }
    for (start, pages) in regions {
        let s = start.max(LOW_START);
        let e = (start + pages * PAGE_SIZE).min(floor);
        if e > s {
            out.push((s, (e - s) / PAGE_SIZE));
        }
    }
    out
}

/// Set by the first [`hold_low`]: a second final map (never expected) adds nothing twice.
static LOW_TAKEN: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);

fn hold_low(regions: impl Iterator<Item = (u64, u64)>, floor: u64) {
    // (not behind add_after_firmware's EARLY guard: the default path has EARLY off; review:
    // a guard of its own against a second call)
    if LOW_TAKEN.swap(true, core::sync::atomic::Ordering::SeqCst) {
        return;
    }
    let parts = low_parts(regions, floor);
    let mut h = LOW_HELD.lock();
    let mut dropped = 0u64;
    for p in parts {
        if h.1 < h.0.len() {
            let n = h.1;
            h.0[n] = p;
            h.1 += 1;
        } else {
            dropped += p.1;
        }
    }
    if dropped > 0 {
        crate::kprintln!("[mem] {} MiB ({} bytes) of free RAM below the floor {:#x} left out (more than {} regions)", dropped * PAGE_SIZE >> 20, dropped * PAGE_SIZE, floor, h.0.len());
    }
}

/// Once the direct map is on (takeover): the free memory under the floor joins the frame
/// allocator ([`LOW_HELD`]); then the boot log says if the desktop may not fit.
pub fn add_low_late() {
    let (held, n) = {
        let mut h = LOW_HELD.lock();
        let r = (h.0, h.1);
        h.1 = 0;
        r
    };
    let mut pages = 0;
    {
        let mut alloc = FRAME_ALLOCATOR.lock();
        let limit = if alloc.refcount_entries > 0 { alloc.refcount_entries * PAGE_SIZE } else { u64::MAX };
        let mut dropped = 0;
        for &(s, p) in &held[..n] {
            let p = p.min(limit.saturating_sub(s) / PAGE_SIZE);
            if p > 0 && alloc.region_count < MAX_REGIONS {
                alloc.add_region(PhysAddr::new(s), p);
                pages += p;
            } else {
                dropped += p;
            }
        }
        if dropped > 0 {
            crate::kprintln!("[mem] {} MiB of RAM below the floor {:#x} left out: the frame allocator holds at most {} regions", dropped * PAGE_SIZE >> 20, early_floor(), MAX_REGIONS);
        }
    }
    if pages > 0 {
        crate::kprintln!("[mem] {} MiB of RAM below the floor {:#x} added to the frame allocator (reached through the direct map)", pages * PAGE_SIZE >> 20, early_floor());
    }
    let usable = FRAME_ALLOCATOR.lock().total_usable_memory() >> 20;
    if usable < DESKTOP_MIN_MB {
        crate::kprintln!("[mem] only {} MiB usable: the KDE desktop needs about {} MiB; programs may be killed when memory runs out", usable, DESKTOP_MIN_MB);
    }
}

/// The log line for a program killed because memory ran out (at most one every 10 s).
pub fn log_out_of_memory(pid: u64, sig: &str) {
    static LAST: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);
    let now = crate::arch::pit::uptime_ms();
    let last = LAST.load(core::sync::atomic::Ordering::Relaxed);
    if last != 0 && now.saturating_sub(last) < 10_000 {
        return;
    }
    LAST.store(now.max(1), core::sync::atomic::Ordering::Relaxed);
    let (free, total) = {
        let fa = FRAME_ALLOCATOR.lock();
        (fa.free_memory(), fa.total_usable_memory())
    };
    crate::kprintln!("[mem] out of memory: process {} gets {} (free {} MiB of {} MiB usable)", pid, sig, free >> 20, total >> 20);
}

/// Whether [`early_grow`] may take one more block from the firmware: boot services still run
/// (`early`) and `alloc`'s region table has room to record it (a block it cannot record would
/// be lost, and the next allocation would take another). Host-tested (`tests/host-t32`).
pub fn may_grow_early(early: bool, alloc: &PhysicalMemoryManager) -> bool {
    early && alloc.region_count < MAX_REGIONS
}

/// The region table's size (host tests).
pub const REGION_SLOTS: usize = MAX_REGIONS;
// wave11 GK end

/// `pages` contiguous pages the firmware allocates for Hydra (loader data) in
/// [`floor`, `ceiling`): the top of the highest free region that has them. Boot services only.
pub fn firmware_block(pages: u64, floor: u64, ceiling: u64) -> Option<u64> {
    use uefi::boot::{allocate_pages, AllocateType, MemoryType as T};
    let bytes = pages * PAGE_SIZE;
    // Highest first: where the free regions end, as the firmware's map says now
    let mut tops: [u64; 64] = [0; 64];
    let mut n = 0;
    if let Ok(map) = uefi::boot::memory_map(T::LOADER_DATA) {
        for d in map.entries() {
            let end = (d.phys_start + d.page_count * PAGE_SIZE).min(ceiling);
            if d.ty == T::CONVENTIONAL && end >= bytes && end - bytes >= d.phys_start.max(floor) {
                // The highest 64 candidates (review: not the first 64 of the map)
                let top = end - bytes;
                if n < tops.len() {
                    tops[n] = top;
                    n += 1;
                } else if let Some((i, _)) = tops.iter().enumerate().min_by_key(|(_, v)| **v).filter(|(_, v)| **v < top) {
                    tops[i] = top;
                }
            }
        }
    }
    tops[..n].sort_unstable_by(|a, b| b.cmp(a));
    for &start in &tops[..n] {
        if allocate_pages(AllocateType::Address(start), T::LOADER_DATA, pages as usize).is_ok() {
            return Some(start);
        }
    }
    None
}

/// After `ExitBootServices`: the free memory of the firmware's final memory map
/// (`entries`: type, start, pages) joins the frame allocator; the blocks taken before are
/// loader data there and stay as they are.
pub fn add_after_firmware(entries: impl Iterator<Item = (uefi::boot::MemoryType, u64, u64)>) {
    // wave11 GK: the free memory under the floor is kept for [`add_low_late`]
    let entries: alloc::vec::Vec<(uefi::boot::MemoryType, u64, u64)> = entries.collect();
    hold_low(entries.iter().filter(|e| e.0 == uefi::boot::MemoryType::CONVENTIONAL).map(|e| (e.1, e.2)), early_floor());
    let entries = entries.into_iter();
    let mut alloc = FRAME_ALLOCATOR.lock();
    if !EARLY.swap(false, core::sync::atomic::Ordering::SeqCst) {
        return;
    }
    let floor = early_floor();
    let limit = alloc.refcount_entries * PAGE_SIZE;
    let (mut dropped, mut dropped_pages) = (0u64, 0u64);
    for (ty, start, pages) in entries {
        let end = (start + pages * PAGE_SIZE).min(if limit > 0 { limit } else { u64::MAX });
        if ty == uefi::boot::MemoryType::CONVENTIONAL && end > floor {
            let s = start.max(floor);
            if end > s {
                if alloc.region_count >= MAX_REGIONS {
                    dropped += 1;
                    dropped_pages += (end - s) / PAGE_SIZE;
                } else {
                    alloc.add_region(PhysAddr::new(s), (end - s) / PAGE_SIZE);
                }
            }
        }
    }
    let mut total = 0;
    for r in alloc.regions.iter().flatten() {
        total += r.page_count * PAGE_SIZE;
    }
    alloc.total_usable_bytes = total;
    drop(alloc);
    if dropped > 0 {
        crate::kprintln!("[mem] {} free regions ({} MiB) left out: the frame allocator holds at most {}", dropped, dropped_pages * PAGE_SIZE >> 20, MAX_REGIONS);
    }
}
// wave11 GH end

// w24-b begin: freed-frame poisoning (diagnostics, off by default)
/// Whether freed frames are filled with [`POISON`] and checked when they are handed out
/// again (boot word `poisonfree`): a write into a frame after it was freed (a mapping or a
/// TLB entry left behind, a DMA into a freed buffer) is then logged
/// (`[memdebug] frame ... written after it was freed`).
pub static POISON_FREE: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);
/// Frames found written after they were freed (with [`POISON_FREE`] on).
pub static POISON_HITS: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);
/// Frames checked (with [`POISON_FREE`] on).
pub static POISON_CHECKS: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);
/// The pattern of a freed frame (past its first 8 bytes, the free list's link).
pub const POISON: u64 = 0xF4EE_F4EE_DEAD_F4EE;

/// Turns [`POISON_FREE`] on or off (frames freed before are not checked: only those that
/// carry the pattern's marker).
pub fn set_poison_free(on: bool) {
    POISON_FREE.store(on, core::sync::atomic::Ordering::Relaxed);
    if on {
        crate::kprintln!("[memdebug] poisonfree: freed frames are filled with {:#x} and checked when reused", POISON);
    }
}

/// Fills frame `addr` past its first 8 bytes with [`POISON`].
fn poison(addr: u64) {
    // SAFETY: a free frame of ours, reached through the direct map
    let w = unsafe { core::slice::from_raw_parts_mut(phys_to_virt(addr) as *mut u64, PAGE_SIZE as usize / 8) };
    w[1..].fill(POISON);
}

/// Checks frame `addr` (just taken off the free list) for [`POISON`]: a frame whose second
/// word has it was poisoned at its free, and every other word must still have it. Logs the
/// first changed word and how many changed.
fn check_poison(addr: u64) {
    // SAFETY: a free frame of ours, reached through the direct map
    let w = unsafe { core::slice::from_raw_parts(phys_to_virt(addr) as *const u64, PAGE_SIZE as usize / 8) };
    if w[1] != POISON && w[2] != POISON {
        return; // freed before poisoning was on (or written over as a whole)
    }
    POISON_CHECKS.fetch_add(1, core::sync::atomic::Ordering::Relaxed);
    let mut first = None;
    let mut changed = 0;
    for (i, &v) in w.iter().enumerate().skip(1) {
        if v != POISON {
            changed += 1;
            first.get_or_insert((i * 8, v));
        }
    }
    if let Some((off, v)) = first {
        let n = POISON_HITS.fetch_add(1, core::sync::atomic::Ordering::Relaxed);
        if n < 64 {
            crate::kprintln!("[memdebug] frame {:#x} written after it was freed: {} words changed, first at +{:#x} = {:#018x}", addr, changed, off, v);
        }
    }
}
// w24-b end

/// Allocates a zeroed, reference-counted frame from the global allocator.
///
/// # Returns
///
/// `Some(frame)` with reference count 1 and zeroed contents, or `None` if out of memory.
pub fn alloc_user_frame() -> Option<PhysFrame<Size4KiB>> {
    let (frame, low) = {
        let mut fa = FRAME_ALLOCATOR.lock();
        let frame = fa.allocate_zeroed_frame();
        // Below 1/32 of memory free: the page cache gives back files nothing maps
        (frame, fa.free_memory() < fa.total_usable_memory() / 32)
    };
    if low || frame.is_none() {
        crate::compat::linux::mm::cache_shrink(4096);
        if frame.is_none() {
            return FRAME_ALLOCATOR.lock().allocate_zeroed_frame();
        }
    }
    frame
}

/// Adds a reference to a frame in the global allocator.
///
/// # Arguments
///
/// * `frame` - Physical frame whose reference count should be incremented.
pub fn frame_ref_inc(frame: PhysFrame<Size4KiB>) {
    FRAME_ALLOCATOR.lock().ref_inc(frame);
}

/// Drops a reference to a frame in the global allocator, freeing it at zero.
///
/// # Arguments
///
/// * `frame` - Physical frame whose reference count should be decremented.
pub fn frame_ref_dec(frame: PhysFrame<Size4KiB>) {
    FRAME_ALLOCATOR.lock().ref_dec(frame);
}

/// Returns a frame's reference count (`0` = unmanaged).
///
/// # Arguments
///
/// * `frame` - Physical frame to query.
///
/// # Returns
///
/// Current 16-bit reference count for `frame`.
pub fn frame_refcount(frame: PhysFrame<Size4KiB>) -> u16 {
    FRAME_ALLOCATOR.lock().refcount(frame)
}
