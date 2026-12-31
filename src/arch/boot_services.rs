//! # Architecture Layer: UEFI Boot Services Exit & Hardware Takeover
//!
//! Orchestrates the one-way transition from UEFI firmware boot services to autonomous
//! Hydra OS microkernel hardware control.
//!
//! ## Architectural Role & Design Rationale
//!
//! When Hydra OS is launched by the UEFI firmware loader, the CPU executes with firmware-owned
//! descriptor tables (GDT/IDT), firmware page tables (`CR3`), and firmware-managed timer/console
//! protocols. To become a true standalone operating system, Hydra OS must call `ExitBootServices`
//! to reclaim all boot-service memory and install its own architectural tables and device drivers.
//!
//! `take_hardware_ownership` performs this transition atomically:
//! 1. Switches console output to the autonomous GOP framebuffer (`VideoConsole`) and `COM1` serial port.
//! 2. Terminates UEFI Boot Services via `uefi::boot::exit_boot_services`.
//! 3. Loads Hydra's 64-bit GDT, TSS (with IST 1 for Double Faults), IDT, and 4-level PML4 page table (`CR3`).
//! 4. Remaps the dual-8259 PIC, starts the 100 Hz 8254 PIT timer, initializes the CMOS RTC, 8042 PS/2 keyboard, and `SYSCALL` MSRs.
//! 5. Enables CPU interrupts (`sti`) and brings up the Intel E1000 network stack via DHCP if present.
//!
//! ## Key Types & Interfaces
//!
//! - `HardwareTakeoverStats`: Diagnostic snapshot of descriptor selectors, `CR3`, and memory map size captured during takeover.
//! - `take_hardware_ownership`: Executes the irreversible UEFI exit and bare-metal initialization sequence.
//! - `is_hardware_takeover_complete`: Queries whether the kernel has already exited UEFI Boot Services.
//!
//! ## Hardware & Dependency Context
//!
//! - **CPU Privilege Level**: Ring 0 (Kernel supervisor mode).
//! - **Hardware Interaction**: `CR3`, `CR4`, `GDTR`, `IDTR`, `TR`, `EFER`/`STAR`/`LSTAR`/`FMASK` MSRs, 8259 PIC, 8254 PIT, CMOS RTC, 8042 PS/2, and E1000 NIC.
//! - **Concurrency**: Guarded by the static `TAKEOVER_DONE` [`spin::Mutex`] to guarantee single execution.

use spin::Mutex;
use uefi::mem::memory_map::MemoryMap;
use uefi::proto::console::text::Color;
use x86_64::registers::control::Cr3;

use crate::console::{clear_screen, enable_standalone_video, set_color, set_hardware_mode};
use crate::println;

/// Statistics and architectural register values captured during bare-metal hardware takeover.
///
/// # Concurrency & Thread Safety
/// Immutable `Copy` value returned once upon completion of `take_hardware_ownership`.
#[derive(Debug, Clone, Copy)]
pub struct HardwareTakeoverStats {
    /// Total number of UEFI memory map descriptors returned by `ExitBootServices`.
    pub memory_map_entries: usize,
    /// Loaded 64-bit kernel code segment selector (`CS`, typically `0x08`).
    pub gdt_code_selector: u16,
    /// Loaded kernel data/stack segment selector (`DS`/`SS`, typically `0x10`).
    pub gdt_data_selector: u16,
    /// Loaded Task State Segment selector (`TR`, `0x40`).
    pub tss_selector: u16,
    /// Physical address of the active 4-level PML4 root page table in `CR3`.
    pub active_cr3_pml4: u64,
    /// Virtual base address of the linear GOP video framebuffer.
    pub framebuffer_virt: u64,
}

/// Ensures `take_hardware_ownership` can only be executed once per boot.
static TAKEOVER_DONE: Mutex<bool> = Mutex::new(false);

/// Checks if hardware ownership has already been taken from UEFI firmware.
///
/// # Returns
///
/// `true` if `ExitBootServices` and bare-metal initialization have completed, `false` otherwise.
pub fn is_hardware_takeover_complete() -> bool {
    *TAKEOVER_DONE.lock()
}

/// The physical ranges the kernel keeps reachable in every address space's low 512 GiB
/// (step 3a of the takeover): every non-free region of the final memory map (in the
/// higher half, below 2 GiB only device memory), the heap when it is not in the direct
/// map, always [2 GiB, 4 GiB), the 64 KiB around the boot stack `sp`, and the
/// framebuffer `fb`. `entries` are (type, start, pages). wave12 GV: `high` is also set on
/// the late path (`relocate::HighPath::Late`), which passes the image's load range as
/// `image` (an image loaded below 2 GiB, `nohigh`/`high=late`, stays reachable).
pub fn kernel_low_ranges(
    entries: impl Iterator<Item = (uefi::boot::MemoryType, u64, u64)>,
    high: bool,
    heap: Option<(u64, u64)>,
    sp: u64,
    fb: Option<u64>,
    image: Option<(u64, u64)>,
) -> alloc::vec::Vec<(u64, u64)> {
    kernel_low_ranges_fw(entries, high, heap, sp, fb, image, false)
}

// wave13 GFW begin: GiB slot 2 for programs
/// The memory types that are RAM (never device memory): what the firmware's map may say
/// about an address in GiB slot 2 for the slot to be given to programs.
fn is_ram_type(ty: uefi::boot::MemoryType) -> bool {
    use uefi::boot::MemoryType as T;
    matches!(
        ty,
        T::CONVENTIONAL
            | T::LOADER_CODE
            | T::LOADER_DATA
            | T::BOOT_SERVICES_CODE
            | T::BOOT_SERVICES_DATA
            | T::RUNTIME_SERVICES_CODE
            | T::RUNTIME_SERVICES_DATA
            | T::ACPI_RECLAIM
            | T::ACPI_NON_VOLATILE
    )
}

/// Whether GiB slot 2 (`[2 GiB, 3 GiB)`) can belong to programs: on the early higher-half
/// path (the image, its stack, the heap and every frame the kernel reaches by its physical
/// address are in the direct map), when the firmware's map covers the whole slot with RAM
/// (no device memory, nothing undescribed: PCI windows, ECAM, the APICs are not RAM) and
/// the framebuffer is not in it. The kernel reaches RAM only through the direct map and
/// firmware memory only with its own tables loaded, so nothing it does needs the slot's
/// identity mapping. FreeBSD's Wine needs it: its WoW64 mode keeps a copy of the LDT in
/// `[2 GiB, 4 GiB)` (top-down), and slot 3 stays the kernel's (PCI hole, APICs).
pub fn slot2_for_programs(entries: impl Iterator<Item = (uefi::boot::MemoryType, u64, u64)>, early_high: bool, fb: Option<u64>) -> bool {
    const LO: u64 = 2 << 30;
    const HI: u64 = 3 << 30;
    if !early_high || fb.is_some_and(|f| (LO..HI).contains(&f)) {
        return false;
    }
    let mut ram: alloc::vec::Vec<(u64, u64)> = alloc::vec::Vec::new();
    // Firmware-reserved RAM (OVMF keeps 512 KiB at the top of the RAM below 3 GiB): taken
    // only with RAM after it in the slot, i.e. inside the RAM window, never in a PCI hole
    // (ECAM is sometimes reported as reserved)
    let mut reserved: alloc::vec::Vec<(u64, u64)> = alloc::vec::Vec::new();
    let mut ram_end = 0;
    for (ty, start, pages) in entries {
        let end = start.saturating_add(pages.saturating_mul(4096));
        if end <= LO || start >= HI {
            continue;
        }
        if is_ram_type(ty) {
            ram_end = ram_end.max(end);
        } else if ty == uefi::boot::MemoryType::RESERVED {
            reserved.push((start, end));
        } else {
            return false;
        }
        ram.push((start.max(LO), end.min(HI)));
    }
    if reserved.iter().any(|&(_, e)| e >= ram_end) {
        return false;
    }
    ram.sort_unstable();
    let mut at = LO;
    for (s, e) in ram {
        if s > at {
            return false; // a hole: undescribed addresses may be devices
        }
        at = at.max(e);
    }
    at >= HI
}

/// [`kernel_low_ranges`], with GiB slot 2 left to programs when `slot2_free`
/// ([`slot2_for_programs`]): `[3 GiB, 4 GiB)` is always kept instead of `[2 GiB, 4 GiB)`,
/// and in the higher half firmware RAM below 3 GiB does not count.
pub fn kernel_low_ranges_fw(
    entries: impl Iterator<Item = (uefi::boot::MemoryType, u64, u64)>,
    high: bool,
    heap: Option<(u64, u64)>,
    sp: u64,
    fb: Option<u64>,
    image: Option<(u64, u64)>,
    slot2_free: bool,
) -> alloc::vec::Vec<(u64, u64)> {
    use uefi::boot::MemoryType as T;
    let kept_from: u64 = if slot2_free { 3 << 30 } else { 2 << 30 };
    let mut ranges: alloc::vec::Vec<(u64, u64)> = alloc::vec::Vec::new();
    for (ty, start, pages) in entries {
        let device = matches!(ty, T::MMIO | T::MMIO_PORT_SPACE);
        if ty != T::CONVENTIONAL && !(high && !device && start < kept_from) {
            ranges.push((start, start + pages * 4096));
        }
    }
    if let Some(h) = heap {
        ranges.push(h);
    }
    ranges.push((kept_from, 4 << 30));
// wave13 GFW end
    ranges.push((sp & !0xFFFF, (sp | 0xFFFF) + 1));
    if let Some(fb) = fb {
        ranges.push((fb, fb + 1));
    }
    if let Some((start, size)) = image {
        ranges.push((start, start + size));
    }
    ranges
}

/// Takes full hardware ownership from UEFI firmware and initializes all bare-metal kernel subsystems.
///
/// Performs the following ordered sequence:
/// 1. Activates autonomous linear framebuffer console (`VideoConsole`).
/// 2. Enables standalone hardware mode for console I/O and PS/2 keyboard.
/// 3. Calls `uefi::boot::exit_boot_services` to terminate UEFI firmware control.
/// 4. Loads Hydra's 64-bit GDT into `GDTR` and reloads `CS` (`0x08`), `DS`/`ES`/`FS`/`GS`/`SS` (`0x10`).
/// 5. Loads Hydra's TSS into `TR` (`0x40`) and enables IST 1 on IDT Double Fault.
/// 6. Switches CPU `CR3` to Hydra's autonomous 4-level PML4 paging table.
/// 7. Updates IDT entries with Hydra's kernel code selector, initializes PIC/PIT/RTC/PS2/SYSCALL, and enables interrupts.
///
/// # Returns
///
/// * `Ok(HardwareTakeoverStats)` - Summary of active selectors, `CR3`, and memory map entries.
/// * `Err(&'static str)` - If takeover was already performed (w18-c: no framebuffer is no error:
///   the start goes on without a screen, [`headless`]).
///
/// # Errors
///
/// - Returns `Err("Hardware takeover (ExitBootServices) has already been executed.")` on duplicate invocation.
// wave11 GH begin
/// The firmware's final memory map, from [`leave_firmware`] to [`take_hardware_ownership`]
/// (handed over between two stacks: see `main::boot`).
struct FinalMap(uefi::mem::memory_map::MemoryMapOwned);
// (only the boot processor touches it, once, before anything else runs)
unsafe impl Send for FinalMap {}
static FINAL_MAP: Mutex<Option<FinalMap>> = Mutex::new(None);

/// w18-c: the start found no framebuffer and runs without a screen.
static HEADLESS: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);

/// Whether this start runs without a screen (no GOP framebuffer was found).
pub fn headless() -> bool {
    HEADLESS.load(core::sync::atomic::Ordering::Acquire)
}

/// w30-d: a screen came after the start (`video::late`): it counts as a start with one.
pub fn screen_came() {
    HEADLESS.store(false, core::sync::atomic::Ordering::Release);
}

/// The first half of the takeover (steps 1 to 3): the console on the framebuffer, the
/// ACPI tables read, and `ExitBootServices`. Runs on the firmware's stack: firmware code
/// must never run on a higher-half stack (the NUC's firmware stopped there, wave 11);
/// `main::boot` moves to the kernel's own stack only after this.
pub fn leave_firmware() -> Result<(), &'static str> {
    if *TAKEOVER_DONE.lock() || FINAL_MAP.lock().is_some() {
        return Err("Hardware takeover (ExitBootServices) has already been executed.");
    }
    // 1. No framebuffer (w18-c): the start goes on without a screen (headless), the console
    // on the serial port and in the boot log only. Before wave 18 this returned an error
    // and the firmware was never left: no driver started, the ZFS file server answered
    // error -5 (NUC trial starts, 2026-12-18), or the boot log's first firmware call from
    // the kernel's own stack stopped the machine
    if crate::video::get_video_info().is_none() {
        crate::arch::crumb::step("takeover: no framebuffer: a start without a screen (serial console and boot log only)");
        HEADLESS.store(true, core::sync::atomic::Ordering::Release);
    }

    // 2. Route all console printing to VideoConsole
    enable_standalone_video(true);
    set_hardware_mode(true);

    // 2b. The processors (ACPI MADT) and the start-up pages for the others
    crate::arch::crumb::step("takeover: console on the framebuffer; reading the MADT"); // wave11 GH
    crate::arch::smp::discover();
    crate::arch::crumb::step("takeover: MADT read; DMAR next"); // wave11 GH
    // 2c. The IOMMU's ACPI table (DMAR) and boot options
    crate::arch::iommu::discover();
    // 2d. PCID's off switches
    crate::arch::pcid::discover();
    crate::arch::crumb::step("takeover: DMAR and PCID read; FADT next"); // wave11 GH
    // 2e. ACPI power-off and reset values (wave11 GH)
    crate::arch::power::discover();

    crate::arch::crumb::end("takeover: ExitBootServices next (last breadcrumb)"); // wave11 GH
    // 3. Terminate UEFI Boot Services
    let memory_map = unsafe { uefi::boot::exit_boot_services(None) };
    mark(1, "ExitBootServices returned");
    // Hydra's own gates for the hardware vectors (the firmware's served until here)
    x86_64::instructions::interrupts::disable();
    crate::arch::idt::take_hardware_vectors();
    mark(2, "interrupts off, Hydra's hardware gates");
    // The firmware's free memory is Hydra's now: the frame allocator takes it
    crate::memory::frame_allocator::add_after_firmware(memory_map.entries().map(|d| (d.ty, d.phys_start, d.page_count)));
    mark(3, "the final map's free memory added to the frame allocator");
    // w30-a: the map's (type, start, pages), for the AML interpreter's memory policy
    crate::arch::acpi_aml::note_boot_map(memory_map.entries().map(|d| (d.ty.0, d.phys_start, d.page_count)));
    *FINAL_MAP.lock() = Some(FinalMap(memory_map));
    Ok(())
}

/// A screen line (and the serial port) for one step from `ExitBootServices` to the takeover
/// banner: the framebuffer console directly, no heap, no boot log (NUC run 11 stopped
/// somewhere in there with nothing on the screen).
pub fn mark(n: u32, what: &str) {
    let mut line = crate::console::FixedBuf::new();
    let _ = core::fmt::Write::write_fmt(&mut line, format_args!("[takeover] {:02} {}\n", n, what));
    crate::console::print_raw(line.as_str());
}
// wave11 GH end

/// The takeover ([`leave_firmware`] first, if it has not run), then everything after
/// `ExitBootServices`: the low layout, GDT, IDT, page tables, interrupts, the other
/// processors, the driver programs.
pub fn take_hardware_ownership() -> Result<HardwareTakeoverStats, &'static str> {
    // wave11 GH begin
    if FINAL_MAP.lock().is_none() {
        leave_firmware()?;
    }
    let mut done = TAKEOVER_DONE.lock();
    if *done {
        return Err("Hardware takeover (ExitBootServices) has already been executed.");
    }
    let Some(FinalMap(memory_map)) = FINAL_MAP.lock().take() else {
        return Err("the firmware's memory map is gone");
    };
    let fb_virt = crate::video::get_video_info().map_or(0, |info| info.base_ptr as u64);
    mark(5, "on the kernel's stack; the low layout next");
    // wave11 GH end
    let entries_count = memory_map.entries().count();

    // 3a. Which GiB slots of the low 512 GiB the kernel keeps in every address space: all
    // it reaches at physical addresses (anything but free RAM in the final memory map:
    // its image, firmware data, ACPI, devices; its heap and boot stack), and always
    // [2 GiB, 4 GiB) (image, PCI hole, APICs). Programs get the rest.
    {
        // In the higher half (arch::relocate) the image, its stack, the heap and the page
        // tables are reached at high addresses, and the firmware's own memory (runtime
        // services, ACPI tables, reserved RAM) only with the kernel's tables loaded
        // (power::firmware_call): below 2 GiB, the low window, only device memory counts
        // wave12 GV: the late path too (the image stays where the firmware loaded it, its
        // range passed on; the stack is on the heap by now)
        let path = crate::arch::relocate::path();
        let high = path != crate::arch::relocate::HighPath::Off;
        let image = (path == crate::arch::relocate::HighPath::Late).then(crate::arch::relocate::load_range).flatten();
        let heap = (!crate::memory::heap::in_direct_map()).then(crate::memory::heap::range);
        let sp: u64;
        unsafe { core::arch::asm!("mov {}, rsp", out(reg) sp, options(nomem, nostack, preserves_flags)) };
        let fb = crate::video::get_video_info().map(|info| info.base_ptr as u64);
        // wave13 GFW: GiB slot 2 to programs where nothing but RAM is there (early path)
        let slot2 = slot2_for_programs(memory_map.entries().map(|d| (d.ty, d.phys_start, d.page_count)), path == crate::arch::relocate::HighPath::Early && heap.is_none(), fb);
        if !slot2 {
            // What keeps it (the map's entries there; non-RAM ones or a hole decide)
            let mut line = alloc::string::String::new();
            for d in memory_map.entries().filter(|d| d.phys_start < (3 << 30) && d.phys_start + d.page_count * 4096 > (2 << 30) && !is_ram_type(d.ty)).take(12) {
                line += &alloc::format!(" {:?}@{:#x}+{:#x}", d.ty, d.phys_start, d.page_count * 4096);
            }
            let last = memory_map.entries().filter(|d| d.phys_start < (3 << 30) && is_ram_type(d.ty)).map(|d| d.phys_start + d.page_count * 4096).max().unwrap_or(0);
            crate::kprintln!(
                "[vm] GiB slot 2 (2-3 GiB) stays the kernel's: 32-bit Windows programs (FreeBSD Wine's WoW64) cannot run here; it needs the early higher-half path and only RAM in the slot (path {:?}, heap {:?}, framebuffer {:?}; RAM below 3 GiB ends at {:#x}; not RAM there:{})",
                path,
                heap,
                fb,
                last,
                if line.is_empty() { alloc::string::String::from(" none") } else { line }
            );
        } else {
            crate::kprintln!("[vm] GiB slot 2 (2-3 GiB) is left to programs (FreeBSD Wine's WoW64 keeps its LDT copy there)");
        }
        let mut ranges = kernel_low_ranges_fw(memory_map.entries().map(|d| (d.ty, d.phys_start, d.page_count)), high, heap, sp, fb, image, slot2);
        // wave12 GV: frames handed out before the direct map below 2 GiB (late path without
        // room above 2 GiB): reached at identity addresses, so GiB slot 1 stays the kernel's
        if path == crate::arch::relocate::HighPath::Late && crate::memory::frame_allocator::early_frames_in_slot1() {
            ranges.push((1 << 30, 2 << 30));
        }
        crate::memory::vm::init_low_layout(&ranges);
        let kept: alloc::vec::Vec<usize> = (1..512).filter(|&i| crate::memory::vm::kernel_low_slot(i)).collect();
        crate::kprintln!(
            "[vm] programs' low window [0x10000, {:#x}); kernel keeps GiB slots {:?} (heap at {:#x}, image at {:#x} -> {:#x})",
            crate::memory::vm::low_user_end(),
            kept,
            crate::memory::heap::range().0,
            crate::arch::relocate::image_phys().map_or(0, |i| i.0),
            crate::arch::relocate::KERNEL_BASE
        );
        crate::kprintln!("{}", crate::arch::relocate::path_line(path, crate::arch::relocate::load_range())); // wave12 GV
    }

    mark(6, "low layout set; XSAVE next"); // wave11 GH
    // 3b. XSAVE and the AVX registers where the CPU has them (task switches, system calls
    // and signals then save and restore them); otherwise FXSAVE and no AVX
    crate::arch::idt::enable_xsave(true);

    mark(7, "XSAVE on; GDT next"); // wave11 GH
    // 4. Load Hydra's GDT and reload segments
    crate::arch::gdt::load_and_switch();
    let selectors = crate::arch::gdt::get_selectors();

    mark(8, "GDT loaded; IDT next"); // wave11 GH
    // 5. Update IDT with kernel CS (0x08) and enable IST 1 for Double Fault
    crate::arch::idt::enable_double_fault_ist();
    crate::arch::idt::reload_with_kernel_cs(selectors.kernel_code_selector.0);
    // wave13 GFW: the NMI/#MC/#DB/#DF entry's GS check, once (a kernel-half GS base at CPL0)
    crate::kprintln!(
        "[idt] paranoid entry check (NMI on its IST stack with a foreign GS base at CPL0: replaced, then put back): {}",
        if crate::arch::idt::paranoid_selftest() { "ok" } else { "FAILED" }
    );

    mark(9, "IDT loaded; Hydra's page tables next"); // wave11 GH
    // 6. Switch CR3 to Hydra's autonomous PML4 table
    if let Some(ref space) = *crate::memory::paging::KERNEL_SPACE.lock() {
        unsafe {
            space.switch();
        }
    }
    mark(10, "Hydra's page tables loaded; PCID next"); // wave11 GH
    crate::arch::cpu::sim_nx_off_now(); // wave11 GH: the NXE debug words
    let cr3_frame = Cr3::read().0.start_address().as_u64();
    // Tagged TLB entries (before the other processors start: they copy this CPU's CR4)
    crate::arch::pcid::init();
    mark(11, "PCID set; direct map next"); // wave11 GH
    crate::task::update_cr3(cr3_frame);
    crate::memory::paging::KERNEL_PML4.store(cr3_frame, core::sync::atomic::Ordering::SeqCst);
    // Hydra's tables hold the direct map of physical memory: use it from now on
    crate::memory::frame_allocator::enable_direct_map();
    crate::memory::frame_allocator::add_low_late(); // wave11 GK: RAM under the low layout's floor
    mark(12, "direct map on; global pages next"); // wave11 GH
    // Global kernel pages (wave 4): the kernel half's TLB entries survive CR3 writes
    crate::arch::pcid::enable_global();
    mark(13, "global pages on; PAT next"); // wave11 GH
    // wave11 GG: write-combining for the framebuffer (PAT entry 1), the console's view first
    crate::arch::pat::init_bsp();
    crate::video::gop::use_write_combining();

    mark(14, "write-combining on; PIC next"); // wave11 GH
    // 7. Initialize and remap legacy 8259 dual-PIC (Master: IRQ 0..7 -> 32..39, Slave: IRQ 8..15 -> 40..47)
    crate::arch::pic::init();

    mark(15, "PIC set; PIT and RTC next"); // wave11 GH
    // 8. Initialize 8254 PIT timer to 100 Hz (10ms tick interval on IRQ 0)
    crate::arch::pit::init(100);
    crate::arch::rtc::init();

    mark(16, "PIT and RTC set; PS/2 next"); // wave11 GH
    // 8b. Initialize 8042 PS/2 Keyboard Controller for IRQ 1 interrupts
    crate::arch::keyboard::init();
    crate::arch::mouse::enable_irq();

    mark(17, "PS/2 set; system calls next"); // wave11 GH
    // 8c. Initialize fast x86_64 hardware system call MSRs (EFER, STAR, LSTAR, FMASK)
    crate::arch::syscall::init();

    mark(18, "system calls set; the takeover banner next"); // wave11 GH
    *done = true;

    // Clear display buffer and scrollback history so takeover begins on a clean screen
    crate::console::clear_scrollback();
    clear_screen();

    // Display takeover banner on standalone framebuffer
    set_color(Color::LightGreen, Color::Black);
    println!("\n============================================================");
    println!(" [+] HYDRA MICROKERNEL: FULL HARDWARE TAKEOVER COMPLETE!    ");
    println!("============================================================");
    println!("  - UEFI Boot Services : TERMINATED (ExitBootServices invoked)");
    println!("  - Memory Map Entries : {} descriptors captured", entries_count);
    println!("  - GDT & TSS Status   : Hydra Ring 0 CS={:#x}, DS={:#x}, TR={:#x}",
        selectors.kernel_code_selector.0,
        selectors.kernel_data_selector.0,
        selectors.tss_selector.0
    );
    println!("  - System Calls (MSR) : Hardware SYSCALL/SYSRET (LSTAR/STAR configured)");
    println!("  - Interrupts & IDT   : Hydra 256 gates (Double Fault on TSS IST1)");
    println!("  - IRQ & Hardware     : 8259 PIC Remapped [32..47], PIT Timer @ 100 Hz (STI active)");
    println!("  - Virtual Memory     : Autonomous PML4 Root at PhysAddr {:#x}", cr3_frame);
    println!("  - Display & Input    : {}", crate::video::gop::banner_text()); // wave11 GG
    println!("============================================================\n");

    // 9. Enable CPU hardware interrupts (sti) after banner rendering completes
    x86_64::instructions::interrupts::enable();
    // 9a. PCID's self-test (one CPU yet): stale TLB entries must never be used
    match crate::memory::vm::tlb_self_test() {
        Ok(s) => crate::kprintln!("[pcid] self-test {}", s),
        Err(e) => {
            crate::kprintln!("[pcid] SELF-TEST FAILED: {}", e);
            crate::arch::pcid::disable("its boot self-test failed");
        }
    }
    // 9a'. Global kernel pages' self-test: kept across a CR3 switch, removed by shootdowns
    match crate::memory::vm::global_self_test() {
        Ok(s) => crate::kprintln!("[pge] self-test {}", s),
        Err(e) => {
            crate::kprintln!("[pge] SELF-TEST FAILED: {}", e);
            crate::arch::pcid::disable_global("its boot self-test failed");
        }
    }
    // 9b. The other processors come online (and wait)
    crate::arch::cpu::paging_report(0); // wave11 GG: the boot processor's MAXPHYADDR and EFER
    crate::arch::cpu::check_tables(x86_64::registers::control::Cr3::read().0.start_address().as_u64());
    crate::arch::smp::start_aps();
    // Driver programs run from here on (the takeover lock is released first: they run
    // while their registration is awaited)
    drop(done);
    // wave11 GG: the firmware's EHCI controllers stopped before DMA remapping starts
    crate::arch::ehci::quiesce_all();
    // DMA remapping on before any driver programs its device
    crate::arch::iommu::init();
    crate::task::supervisor::start_all();

    // 10. The network: net-server (started above) brings the card up and runs DHCP;
    // report it once the lease is there
    crate::net::init();
    println!();
    crate::fs::client::start_txg_sync();

    Ok(HardwareTakeoverStats {
        memory_map_entries: entries_count,
        gdt_code_selector: selectors.kernel_code_selector.0,
        gdt_data_selector: selectors.kernel_data_selector.0,
        tss_selector: selectors.tss_selector.0,
        active_cr3_pml4: cr3_frame,
        framebuffer_virt: fb_virt,
    })
}
