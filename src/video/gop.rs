//! # Video Subsystem: UEFI Graphics Output Protocol (GOP) Framebuffer Driver
//!
//! Discovers the hardware display controller via UEFI GOP, extracts the physical linear framebuffer,
//! identity-maps Video RAM in Hydra's autonomous PML4 page table, and initializes the graphical console.
//!
//! ## Architectural Role & Design Rationale
//!
//! UEFI firmware exposes display hardware through the Graphics Output Protocol (GOP). Because UEFI boot
//! services are terminated upon calling `ExitBootServices`, the kernel queries GOP during early boot,
//! obtains the physical base pointer and pixel geometry, maps the entire frame buffer into conventional
//! kernel virtual memory, and stores mode parameters in [`VideoModeInfo`].
//!
//! ## Key Types & Interfaces
//!
//! - [`VideoModeInfo`]: Encapsulates resolution, stride, pixel format, and text matrix dimensions.
//! - [`init_gop()`]: Protocol discovery and framebuffer mapping entry point.
//! - [`get_video_info()`]: Retrieves the cached display parameters.

use uefi::proto::console::gop::{GraphicsOutput, PixelFormat};
use x86_64::structures::paging::{Page, PageTableFlags, PhysFrame};
use x86_64::{PhysAddr, VirtAddr};

use crate::memory;
use super::console::{VideoConsole, VIDEO_CONSOLE};
use super::framebuffer::Framebuffer;

/// Display hardware mode parameters and linear framebuffer dimensions.
#[derive(Debug, Clone, Copy)]
pub struct VideoModeInfo {
    /// Virtual base address pointer to the linear pixel framebuffer memory.
    pub base_ptr: *mut u8,
    /// Total size of the video framebuffer in bytes.
    pub size: usize,
    /// Horizontal resolution in pixels (e.g. 1024).
    pub width: usize,
    /// Vertical resolution in pixels (e.g. 768).
    pub height: usize,
    /// Number of 32-bit pixel strides per scanline (may include padding).
    pub stride: usize,
    /// True if pixel format is Little-Endian BGR888; false if standard RGB888.
    pub is_bgr: bool,
    /// Text console width in character columns (using 8-pixel font).
    pub text_cols: usize,
    /// Text console height in character rows (using 16-pixel font).
    pub text_rows: usize,
}

/// Physical address of the hardware framebuffer (0: none installed).
static FB_PHYS: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);
/// Its size in bytes.
static FB_BYTES: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);

/// The hardware framebuffer's physical address and size in bytes, if one was installed.
pub fn framebuffer_phys() -> Option<(u64, u64)> {
    let base = FB_PHYS.load(core::sync::atomic::Ordering::Acquire);
    (base != 0).then(|| (base, FB_BYTES.load(core::sync::atomic::Ordering::Acquire)))
}

/// Discovers the hardware Graphics Output Protocol (GOP), extracts the linear framebuffer,
/// maps the physical video memory into Hydra's autonomous kernel PML4 table, and initializes
/// the autonomous video console.
///
/// # Returns
///
/// The discovered [`VideoModeInfo`] on success, or an error description string on failure.
pub fn init_gop() -> Result<VideoModeInfo, &'static str> {
    // wave11 GH: the output that drives a display with a real framebuffer, not just the
    // first handle (EDK2's console splitter offers one without a framebuffer)
    // w18-c: and when there is none, the display controllers connected first (the NUC's
    // fast boot leaves them without their GOP driver: `gop_connect`)
    let handle = match find_screen() {
        Some(h) => h,
        None => uefi::boot::get_handle_for_protocol::<GraphicsOutput>().map_err(|_| "Failed to find GraphicsOutput protocol handle")?,
    };

    let params = uefi::boot::OpenProtocolParams {
        handle,
        agent: uefi::boot::image_handle(),
        controller: None,
    };
    let mut gop = unsafe {
        uefi::boot::open_protocol::<GraphicsOutput>(
            params,
            uefi::boot::OpenProtocolAttributes::GetProtocol,
        )
        .map_err(|_| "Failed to open GraphicsOutput protocol")?
    };

    let mode_info = gop.current_mode_info();
    let (width, height) = mode_info.resolution();
    let mut fb = gop.frame_buffer();
    // w18-c: never a framebuffer at 0 (an output without one: EDK2's console splitter with
    // nothing behind it): the start goes on without a screen instead
    if fb.as_mut_ptr().is_null() || fb.size() == 0 || width == 0 || height == 0 {
        return Err("the only GraphicsOutput handle has no framebuffer");
    }
    let info = mode_info_for(fb.as_mut_ptr(), fb.size(), width, height, mode_info.stride(), mode_info.pixel_format());
    install(info);
    Ok(info)
}

// w18-c begin
/// How the screen was found ([`find_screen`]), reported once the clock is known.
static REPORT: spin::Mutex<Option<super::gop_connect::ConnectReport>> = spin::Mutex::new(None);

/// EFI_PCI_IO_PROTOCOL, as far as `Pci.Read` (the uefi crate has no wrapper for it).
#[repr(C)]
#[uefi::proto::unsafe_protocol("4cf5b200-68b8-4ca5-9eec-b23e3f50029a")]
struct PciIo {
    /// PollMem, PollIo, Mem.Read, Mem.Write, Io.Read, Io.Write.
    _before: [usize; 6],
    /// Pci.Read(This, Width, Offset, Count, Buffer).
    pci_read: unsafe extern "efiapi" fn(*mut PciIo, u32, u32, usize, *mut core::ffi::c_void) -> uefi::Status,
}

/// The firmware's handles of PCI functions of the display class.
fn display_controllers() -> alloc::vec::Vec<uefi::Handle> {
    let mut out = alloc::vec::Vec::new();
    let Ok(handles) = uefi::boot::locate_handle_buffer(uefi::boot::SearchType::from_proto::<PciIo>()) else {
        return out;
    };
    for &h in handles.iter() {
        let params = uefi::boot::OpenProtocolParams { handle: h, agent: uefi::boot::image_handle(), controller: None };
        let Ok(mut pci) = (unsafe { uefi::boot::open_protocol::<PciIo>(params, uefi::boot::OpenProtocolAttributes::GetProtocol) }) else {
            continue;
        };
        let mut class_rev: u32 = 0;
        let p: *mut PciIo = &mut *pci;
        // SAFETY: the firmware's PciIo instance; width 2 = EfiPciIoWidthUint32, one dword
        let st = unsafe { ((*p).pci_read)(p, 2, 0x08, 1, &mut class_rev as *mut u32 as *mut core::ffi::c_void) };
        if st.is_success() && super::gop_connect::is_display_class(class_rev) {
            out.push(h);
        }
    }
    out
}

/// Connects every driver to `handles` (recursive: the GOP sits on a child handle).
/// Returns how many connects succeeded.
fn connect(handles: &[uefi::Handle]) -> u32 {
    handles.iter().filter(|&&h| uefi::boot::connect_controller(h, &[], None, true).is_ok()).count() as u32
}

/// The output to use ([`crate::arch::crumb::pick_gop`]); when the firmware offers none with
/// a framebuffer, the display controllers are connected and it looks again. When the
/// firmware has no PCI function of the display class at all (its PCI bus driver did not
/// enumerate), the PCI root bridges are connected without recursion (only the bus driver:
/// it makes the functions' handles, no device driver starts), then the display controllers
/// as before. Review 1: never a connect on any other device (a firmware USB, disk or network
/// driver would set up a controller Hydra's own driver takes over later). The QEMU fw_cfg file `opt/hydra/gop` or the boot word `gop=...`
/// (`disconnect`, `noretry`, `none`) take the firmware's GOP away on purpose (tests).
fn find_screen() -> Option<uefi::Handle> {
    use super::gop_connect::{ConnectReport, GopTest};
    let mut buf = [0u8; 16];
    let fw = crate::arch::fwcfg::read_file_into("opt/hydra/gop", &mut buf).map(|n| &buf[..n]);
    let test = GopTest::from(fw, |w| super::gop_connect::has_word(crate::arch::bootopts::words().text(), w));
    let mut report = ConnectReport::default();
    if test.disconnect {
        for h in display_controllers() {
            if uefi::boot::disconnect_controller(h, None, None).is_ok() {
                report.disconnected += 1;
            }
        }
        crate::arch::crumb::step_fmt(format_args!("GOP test: {} display controller(s) disconnected", report.disconnected));
    }
    if let Some(h) = crate::arch::crumb::pick_gop() {
        report.first_look = true;
        *REPORT.lock() = Some(report);
        return Some(h);
    }
    if test.no_retry {
        crate::arch::crumb::step("GOP: none, and the test word says no retry");
        report.no_retry = true;
        *REPORT.lock() = Some(report);
        return None;
    }
    crate::arch::boottime::mark("GOP retry: connecting the display controllers");
    let t0 = unsafe { core::arch::x86_64::_rdtsc() };
    let mut displays = display_controllers();
    if displays.is_empty() {
        // The PCI bus driver only (not recursive): the functions' PciIo handles
        if let Ok(bridges) = uefi::boot::locate_handle_buffer(uefi::boot::SearchType::from_proto::<uefi::proto::pci::root_bridge::PciRootBridgeIo>()) {
            let ok = bridges.iter().filter(|&&h| uefi::boot::connect_controller(h, &[], None, false).is_ok()).count() as u32;
            report.bridges = Some((bridges.len() as u32, ok));
            crate::arch::crumb::step_fmt(format_args!("GOP retry: no display-class PCI function; {} PCI root bridge(s) connected ({} ok)", bridges.len(), ok));
            displays = display_controllers();
        }
    }
    report.displays = displays.len() as u32;
    report.displays_ok = connect(&displays);
    crate::arch::crumb::step_fmt(format_args!("GOP retry: ConnectController on {} display controller(s), {} ok", report.displays, report.displays_ok));
    // w19-c: gop=late: the first connect does not count (its screen goes again)
    if test.late {
        report.late = true;
        for &h in displays.iter() {
            let _ = uefi::boot::disconnect_controller(h, None, None);
        }
    }
    let mut found = crate::arch::crumb::pick_gop();
    // w19-c: reconnect rounds (`gop_connect::RECONNECT_WAITS_MS`): wait, disconnect, connect
    if found.is_none() && !displays.is_empty() {
        for (i, &ms) in super::gop_connect::RECONNECT_WAITS_MS.iter().enumerate() {
            uefi::boot::stall(core::time::Duration::from_millis(ms));
            for &h in displays.iter() {
                let _ = uefi::boot::disconnect_controller(h, None, None);
            }
            let ok = connect(&displays);
            report.rounds = i as u32 + 1;
            found = crate::arch::crumb::pick_gop();
            crate::arch::crumb::step_fmt(format_args!("GOP reconnect round {}: {} ok, screen {}", i + 1, ok, if found.is_some() { "found" } else { "not found" }));
            if found.is_some() {
                report.found_round = i as u32 + 1;
                break;
            }
        }
    }
    if found.is_some() {
        report.found = true;
    }
    report.cycles = unsafe { core::arch::x86_64::_rdtsc() } - t0;
    crate::arch::boottime::mark("GOP retry done");
    *REPORT.lock() = Some(report);
    found
}

/// The boot log's line on how the screen was found (after the clock's calibration).
pub fn report_connect() {
    let Some(r) = *REPORT.lock() else { return };
    let (_, _, _, mult) = crate::arch::pit::clock_state();
    let ms = (r.retried() && mult != 0).then(|| ((r.cycles as u128 * mult as u128) >> 32) as u64 / 1_000_000);
    crate::kprintln!("{}", r.line(ms));
}
// w18-c end

/// The mode parameters of a framebuffer at `base_ptr` (`size` bytes) of `width`x`height`
/// pixels, `stride` pixels per line, in `pixel_format`.
pub fn mode_info_for(base_ptr: *mut u8, size: usize, width: usize, height: usize, stride: usize, pixel_format: PixelFormat) -> VideoModeInfo {
    let is_bgr = match pixel_format {
        PixelFormat::Bgr => true,
        PixelFormat::Rgb => false,
        _ => false,
    };

    let text_cols = width / super::font::FONT_WIDTH;
    let text_rows = height / super::font::FONT_HEIGHT;

    VideoModeInfo {
        base_ptr,
        size,
        width,
        height,
        stride,
        is_bgr,
        text_cols,
        text_rows,
    }
}

/// Maps the framebuffer of `info` into Hydra's kernel page table (once it exists) and
/// makes it the autonomous video console.
pub fn install(info: VideoModeInfo) {
    let (base_ptr, size) = (info.base_ptr, info.size);
    // wave8 GD: the framebuffer is identity-mapped: its address is the physical one, which
    // the display service's mapping needs (`ipc::screen`) also while the console draws into
    // its off-screen copy (then `get_video_info().base_ptr` names the copy)
    FB_BYTES.store(size as u64, core::sync::atomic::Ordering::Release);
    FB_PHYS.store(base_ptr as u64, core::sync::atomic::Ordering::Release);
    // Map the hardware framebuffer into Hydra's autonomous kernel page table
    let page_count = (size + 4095) / 4096;
    let start_phys = PhysAddr::new(base_ptr as u64);
    let start_virt = VirtAddr::new(base_ptr as u64);

    let start_page = Page::containing_address(start_virt);
    let start_frame = PhysFrame::containing_address(start_phys);

    {
        let mut guard = memory::paging::KERNEL_SPACE.lock();
        if let Some(ref mut space) = *guard {
            let mut alloc = memory::frame_allocator::FRAME_ALLOCATOR.lock();
            let _ = unsafe {
                space.map_range(
                    start_page,
                    start_frame,
                    page_count,
                    PageTableFlags::PRESENT | PageTableFlags::WRITABLE,
                    &mut alloc,
                )
            };
        }
    }

    // Initialize the autonomous framebuffer and video console
    let framebuffer = Framebuffer::new(info);
    let console = VideoConsole::new(framebuffer);
    *VIDEO_CONSOLE.lock() = Some(console);
}

// w30-d begin
/// The screen that came after the start (`video::late`): the framebuffer at `phys`
/// (`bytes`; the Intel display's aperture, 32-bit BGR pixels), `width` x `height`, `stride`
/// pixels per line, becomes the console's, reached through a write-combining view in the
/// direct map (no identity mapping: programs run already, the low half is theirs).
#[cfg(target_os = "uefi")]
pub fn install_late(phys: u64, bytes: u64, width: usize, height: usize, stride: usize) {
    FB_BYTES.store(bytes, core::sync::atomic::Ordering::Release);
    FB_PHYS.store(phys, core::sync::atomic::Ordering::Release);
    // (every processor runs by now: the SMP-safe variant, direct map only, clflush
    // instead of a local wbinvd; `pat::alias_wc` is for the boot processor alone)
    let va = match crate::arch::pat::alias_wc_late(phys, bytes) {
        Some(v) => {
            FB_WC.store(true, core::sync::atomic::Ordering::Release);
            v as *mut u8
        }
        None => crate::memory::frame_allocator::phys_to_virt(phys),
    };
    // (other processors run now: none may keep an old translation of the view)
    crate::arch::smp::shootdown(None, None);
    let info = mode_info_for(va, bytes as usize, width, height, stride, PixelFormat::Bgr);
    let console = VideoConsole::new(Framebuffer::new(info));
    *VIDEO_CONSOLE.lock() = Some(console);
    crate::kprintln!("[video] late framebuffer at {:#x} ({} bytes, {}x{}, {} pixels per line): {}", phys, bytes, width, height, stride, if FB_WC.load(core::sync::atomic::Ordering::Acquire) { "write-combining view" } else { "the direct map (no write-combining view)" });
}
// w30-d end

/// Returns the detected video mode information if GOP is active.
///
/// # Returns
///
/// `Some(VideoModeInfo)` if GOP is initialized, or `None` otherwise.
pub fn get_video_info() -> Option<VideoModeInfo> {
    let guard = VIDEO_CONSOLE.lock();
    guard.as_ref().map(|console| {
        let fb = console.framebuffer();
        VideoModeInfo {
            base_ptr: fb.base_ptr(),
            size: fb.size(),
            width: fb.width(),
            height: fb.height(),
            stride: fb.stride(),
            is_bgr: fb.is_bgr(),
            text_cols: console.cols(),
            text_rows: console.rows(),
        }
    })
}

// wave11 GG begin
/// Whether the console reaches the framebuffer write-combining ([`use_write_combining`]).
static FB_WC: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);

/// At takeover (Hydra's tables loaded, the PAT set up): the console draws on a
/// write-combining view of the framebuffer (`arch::pat::alias_wc`) instead of the
/// firmware's identity mapping, which real hardware makes uncacheable (each line of text
/// and each scroll was a slow bus write per pixel). Without that view nothing changes.
pub fn use_write_combining() {
    let Some((phys, bytes)) = framebuffer_phys() else { return };
    let Some(va) = crate::arch::pat::alias_wc(phys, bytes) else {
        crate::kprintln!("[video] framebuffer at {:#x}: no write-combining view, the console keeps the firmware's mapping", phys);
        return;
    };
    super::console::move_framebuffer(va as *mut u8);
    FB_WC.store(true, core::sync::atomic::Ordering::Release);
    crate::kprintln!(
        "[video] framebuffer at {:#x}: write-combining view at {:#x}; {} of its pages' identity mapping write-combining too",
        phys,
        va,
        crate::arch::pat::identity_wc_pages()
    );
}

/// The banner's "Display & Input" text: the real mode and input devices.
pub fn banner_text() -> alloc::string::String {
    let mode = match (get_video_info(), framebuffer_phys()) {
        (Some(i), Some((phys, _))) => alloc::format!(
            "{}x{} framebuffer at {:#x} ({} pixels per line, {}{})",
            i.width,
            i.height,
            phys,
            i.stride,
            if i.is_bgr { "BGR" } else { "RGB" },
            if FB_WC.load(core::sync::atomic::Ordering::Acquire) { ", write-combining" } else { "" }
        ),
        _ => alloc::string::String::from("no framebuffer"),
    };
    // A legacy-free machine has no 8042 controller (its status port reads 0xFF)
    let ps2 = unsafe { x86_64::instructions::port::Port::<u8>::new(0x64).read() } != 0xFF;
    alloc::format!("{}; input: {}USB keyboards and pointers (listed by usb-driver)", mode, if ps2 { "8042 PS/2 keyboard (IRQ 1), " } else { "" })
}
// wave11 GG end
