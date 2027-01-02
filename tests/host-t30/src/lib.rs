//! Group 30 (test wave): host build of the lx forwarding core (`src/lx`) and IPC (`src/ipc`).
//!
//! `ipc` and `lx` are the kernel's own directories, compiled through `#[path]` with their
//! `mod.rs` (so every file of theirs comes along, unchanged). What they call elsewhere in the
//! kernel is a stand-in below, at the same `crate::` path:
//!
//! - the scheduler is [`world`]: a one-CPU simulation where every task runs on a thread of
//!   its own and gives the CPU up exactly where the kernel's would (the yield and
//!   direct-switch vectors, `wait`), so request-table races run step by step;
//! - memory, descriptor tables, the process table and the hardware hooks are [`fake`] (and
//!   the small modules here), which record what they are asked.
//!
//! The tests are `#[cfg(test)]` child modules of the kernel files (`tests/host-t30/unit/`),
//! so they reach the files' private items, plus `tests/*.rs` for the public API.

#![allow(dead_code, unused_imports, unused_variables, clippy::all)]

extern crate alloc;

pub mod fake;
pub mod world;

/// *stub* The personality hook: the personality word of a forwarded call (wave 12).
pub mod personality {
    /// Linux and native callers: 0.
    pub fn lx_pers() -> u32 {
        0
    }
    /// *stub* wave13 GFX: Capsicum's descriptor passing (no rights on the host).
    pub mod fbsd_cap {
        pub fn on_take(_token: u64, _e: Option<()>) {}
        pub fn on_give(_token: u64, _fds: &mut crate::fs::FdTable, _fd: usize) {}
        pub fn on_drop(_token: u64) {}
    }
    /// *stub* wave13 GFX: jails (none on the host).
    pub mod fbsd_jail {
        pub fn sees(_caller: u64, _pid: u64) -> bool {
            true
        }
        pub fn view_of(_caller: u64) -> Option<alloc::vec::Vec<u32>> {
            None
        }
        pub fn jail_of(_pid: u64) -> u32 {
            0
        }
        pub fn jail_of_task(_tid: u64) -> u32 {
            0
        }
        pub fn dir_taken(_token: u64, _from: u32) {}
        pub fn dir_refused(_token: u64, _to: u32) -> bool {
            false
        }
    }
}

/// *stub* Kernel log: recorded in `fake::Rec::log`.
#[macro_export]
macro_rules! kprintln {
    ($($arg:tt)*) => {{
        let s = format!($($arg)*);
        $crate::fake::rec(|r| r.log.push(s));
    }};
}

/// *stub* Console output: recorded like `kprintln!`.
#[macro_export]
macro_rules! println {
    ($($arg:tt)*) => {{
        let s = format!($($arg)*);
        $crate::fake::rec(|r| r.log.push(s));
    }};
}

// ----------------------------------------------------------------------
// The code under test
// ----------------------------------------------------------------------

#[path = "../../../src/ipc/mod.rs"]
pub mod ipc;

#[path = "../../../src/lx/mod.rs"]
pub mod lx;

// ----------------------------------------------------------------------
// Stand-ins
// ----------------------------------------------------------------------

/// *stub* The host side of the hardware-only stubs the kernel files call on the host
/// (`#[cfg(not(target_os = "uefi"))]` branches): the yield and direct-switch vectors and the
/// user-copy routines.
pub mod host {
    /// *stub* wave17 G17-A: the process view's kernel adapter (`crate::lx::procview_kernel`
    /// on the host): every caller has the host view.
    #[path = "../../../host-w17-a/src/host_adapter.rs"]
    pub mod procview_kernel;
    // wave10 G8-2 begin
    /// *stub* `crate::lx::shm` (System V shared memory's attachments, `src/lx/shm.rs`; its
    /// table is tested in host-w10-82): the `SYS_LX_OBJ` op answers ENOSYS.
    pub mod lx_shm {
        pub fn ctl(_h: crate::ipc::protocol::SvcId, _sub: u64, _b: u64, _c: u64) -> i64 {
            -38
        }
        /// No shmat answer is ever kept here.
        pub fn forward_kept() -> bool {
            false
        }
        /// A redirect to `LX_REDIR_SHM`: EIO (no IPC service on the host).
        pub fn answer(_x: &crate::lx::svc::Host, _c: &crate::ipc::protocol::LxCall, _redir: (u64, u64)) -> i64 {
            -5
        }
    }
    // wave10 G8-2 end
    // wave13 GKW begin
    /// *stub* `crate::lx::magic` (magic links lx-proc follows, `src/lx/magic.rs`; its rules are
    /// tested in host-w13-kw): every redirect to `LX_REDIR_MAGIC` answers EIO.
    pub mod lx_magic {
        /// What a magic redirect turns into.
        pub enum Follow {
            /// The answer.
            Answer(i64),
            /// The call for a service and its copies (never made on the host).
            To(crate::ipc::protocol::SvcId, crate::ipc::protocol::LxCall, alloc::boxed::Box<crate::lx::copy::CopyBuf>),
        }
        pub fn follow(_c: &crate::ipc::protocol::LxCall, _redir: (u64, u64), _kpath: Option<&[u8]>) -> Follow {
            Follow::Answer(-5)
        }
        pub fn retext(_c: &crate::ipc::protocol::LxCall, _redir: (u64, u64)) -> Follow {
            Follow::Answer(-5)
        }
        pub fn path_arg(_nr: u64) -> Option<usize> {
            None
        }
        pub fn kernel_path(_kb: &crate::lx::copy::CopyBuf, _pi: usize) -> Option<&[u8]> {
            None
        }
        pub fn keep_text(_tid: u64, _svc: u8, _text: alloc::vec::Vec<u8>) -> i64 {
            -38
        }
        pub fn stash(_tid: u64, _nr: u64, _args: &[u64; 6], _redir: (u64, u64)) {}
        pub fn take_stash(_tid: u64, _nr: u64, _args: &[u64; 6]) -> Option<(u64, u64)> {
            None
        }
        pub fn copy_of(_text: &[u8], _pi: usize) -> Result<alloc::boxed::Box<crate::lx::copy::CopyBuf>, i64> {
            Err(-5)
        }
        pub fn done(_tid: u64) {}
        pub const SLOW: i64 = -4120;
        /// *mirror* of the kernel's note of a magic call.
        #[derive(Clone)]
        pub struct Note {
            pub base: alloc::string::String,
            pub foreign: Option<(u64, u64, usize)>,
            pub cap_from: Option<usize>,
        }
        pub fn note(_tid: u64) -> Option<Note> {
            None
        }
        pub fn shown(base: &str, rel: &[u8]) -> alloc::string::String {
            crate::lx::fileh::join_path(if base.is_empty() { "/" } else { base }, rel)
        }
    }
    // wave13 GKW end
    // wave9 G7a begin
    /// *stub* `crate::lx::proc` (the kernel's process-identity primitives, `src/lx/proc.rs`,
    /// tested in host-t29): the call context from the fake process table.
    pub mod lx_proc {
        pub use crate::compat::linux::proc::PROCS;
        /// *stub* wave10 G7b-1: lx-proc's approval marks (none on the host).
        pub fn clear_approval(_tid: u64) {}
        /// *stub* wave10 G8-1: a tracing call's verdict carried by lx-proc's redirect (dropped).
        pub fn approve(_tid: u64, _nr: u64, _key: u64) -> bool {
            false
        }
        /// *mirror* of the kernel's call context.
        #[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
        pub struct CallCtx {
            pub pgid: u64,
            pub sid: u64,
            pub mnt: u64,
            pub net: u64,
            pub pid: u64,
            pub user: bool,
        }
        /// As the kernel's: `Err(())` busy (and not waiting), `Ok(None)` no such process.
        pub fn call_ctx(tgid: u64, wait: bool) -> Result<Option<CallCtx>, ()> {
            let procs = if wait { PROCS.lock() } else { PROCS.try_lock().ok_or(())? };
            Ok(procs.get(&tgid).map(|p| CallCtx { pgid: p.pgid, sid: p.sid, mnt: p.ns.mnt, net: p.ns.net, pid: p.ns.pid, user: p.ns.user.is_some() }))
        }
    }
    // wave9 G7a end
    /// `int 0x81`.
    pub fn yield_vector() {
        crate::world::yield_cpu();
    }
    /// `int 0x82`: 0 after a switch (this task runs again), 1 when refused.
    pub fn direct_vector() -> u64 {
        crate::world::direct_vector()
    }
    /// `hydra_uaccess_copy`.
    pub fn uaccess_copy(dst: *mut u8, src: *const u8, n: usize) -> usize {
        crate::fake::uaccess_copy(dst, src, n)
    }
    /// `hydra_uaccess_str`.
    pub fn uaccess_str(dst: *mut u8, src: *const u8, max: usize) -> isize {
        crate::fake::uaccess_str(dst, src, max)
    }
}

pub mod arch {
    /// w29-n review 1: *stub* the `rtcwrite=off` boot word `lx/mod.rs` hands on
    pub mod rtc {
        pub fn boot_words(_words: &[u8]) {}
    }
    // wave14 GR: *stub* the render engine's stop when intel_gpu or display-server goes
    pub mod igfx {
        pub fn render_stop() {}
    }
    // wave12 CK begin
    /// *stub* The keyboard lights `ipc/input.rs` sets and reads (`LX_OBJ_INPUT_CTL`).
    pub mod keyboard {
        pub static LEDS: core::sync::atomic::AtomicU8 = core::sync::atomic::AtomicU8::new(0);
        pub fn set_leds(leds: u8) {
            LEDS.store(leds & 7, core::sync::atomic::Ordering::Relaxed);
        }
        pub fn leds() -> u8 {
            LEDS.load(core::sync::atomic::Ordering::Relaxed)
        }
        pub static LED_UPDATES: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);
        pub fn update_leds() {
            LED_UPDATES.fetch_add(1, core::sync::atomic::Ordering::Relaxed);
        }
    }
    // wave12 CK end
    pub mod smp {
        pub const MAX_CPUS: usize = 16;
        pub use crate::world::{bkl_enter, bkl_exit, bkl_held};
        /// Counts spins; a spin lock held across a switch would spin forever: fail instead.
        pub fn serve_tlb() {
            let n = crate::fake::SPINS.fetch_add(1, core::sync::atomic::Ordering::Relaxed);
            assert!(n < 50_000_000, "spinning on a lock nobody can release (held across a switch?)");
        }
        pub fn online() -> usize {
            crate::fake::ONLINE_CPUS.load(core::sync::atomic::Ordering::Relaxed)
        }
        pub fn boot_apic_id() -> u32 {
            3
        }
        pub fn bkl_owner() -> usize {
            0
        }
    }
    pub mod percpu {
        /// wave24 24-O: the CPU the test says it runs on (0 by default).
        pub static CPU: core::sync::atomic::AtomicUsize = core::sync::atomic::AtomicUsize::new(0);
        pub fn cpu() -> usize {
            CPU.load(core::sync::atomic::Ordering::Relaxed)
        }
        pub fn leaving_of(_c: usize) -> u64 {
            0
        }
    }
    pub mod pit {
        use core::sync::atomic::Ordering;
        pub fn ticks() -> u64 {
            crate::world::NOW_NS.load(Ordering::Acquire) / crate::world::TICK_NS
        }
        pub fn now_ns() -> u64 {
            let step = crate::world::CLOCK_STEP_NS.load(Ordering::Relaxed);
            crate::world::NOW_NS.fetch_add(step, Ordering::AcqRel) + step
        }
        pub fn frequency_hz() -> u64 {
            100
        }
        pub fn is_active() -> bool {
            true
        }
        pub fn tick_ns() -> u64 {
            crate::world::TICK_NS
        }
    }
    pub mod syscall {
        pub const SYS_LX_REPLY_RECV: u64 = 52;
        pub const SYS_SVC_DCALL: u64 = 70;
        /// The saved user registers at syscall entry (same fields and order as the kernel).
        #[repr(C)]
        #[derive(Default, Clone, Debug)]
        pub struct SyscallFrame {
            pub r9: u64,
            pub r8: u64,
            pub r10: u64,
            pub rdx: u64,
            pub rsi: u64,
            pub rdi: u64,
            pub rax: u64,
            pub r15: u64,
            pub r14: u64,
            pub r13: u64,
            pub r12: u64,
            pub rbp: u64,
            pub rbx: u64,
            pub rip: u64,
            pub rflags: u64,
            pub rsp: u64,
        }
    }
    /// *stub* wave11 GG: the PCID state the `[uaccess]` lines show.
    pub mod pcid {
        /// *stub* wave11 GG
        pub fn must_reload(_pml4: u64) -> bool {
            false
        }
        pub static LAST_CR3_WRITE: [core::sync::atomic::AtomicU64; 16] = [const { core::sync::atomic::AtomicU64::new(0) }; 16];
        pub static REUSED_ROOT_FLUSHES: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);
        pub fn flush_current(_addr: Option<u64>) {}
        pub fn slot_state(_pml4: u64) -> (usize, u64) {
            (0, 0)
        }
    }
    pub mod idt {
        pub static UACCESS_FAULTS: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);
        /// *stub* wave11 GG: the last user-copy fault per CPU.
        pub static LAST_UACCESS_FAULT: [core::sync::atomic::AtomicU64; 16] = [const { core::sync::atomic::AtomicU64::new(0) }; 16];
        pub static LAST_UACCESS_ERR: [core::sync::atomic::AtomicU64; 16] = [const { core::sync::atomic::AtomicU64::new(0) }; 16];
        pub const MSI_VECTOR_BASE: u64 = 0x50;
    }
    pub mod fwcfg {
        pub fn read_file_into(name: &str, buf: &mut [u8]) -> Option<usize> {
            crate::fake::rec(|r| {
                let d = r.fwcfg.get(name)?;
                let n = d.len().min(buf.len());
                buf[..n].copy_from_slice(&d[..n]);
                Some(n)
            })
        }
    }
    pub mod iommu {
        pub fn map_dma(endpoint: u32, phys: u64, len: u64) -> Result<(), ()> {
            crate::fake::rec(|r| {
                if r.dma_fail > 0 {
                    r.dma_fail -= 1;
                    return Err(());
                }
                r.dma.push((true, endpoint, phys, len));
                Ok(())
            })
        }
        pub fn unmap_dma(endpoint: u32, phys: u64, len: u64) {
            crate::fake::rec(|r| r.dma.push((false, endpoint, phys, len)));
        }
    }
    pub mod pic {
        pub fn mask_irq(irq: u8) {
            crate::fake::rec(|r| r.pic.push((true, irq)));
        }
        pub fn unmask_irq(irq: u8) {
            crate::fake::rec(|r| r.pic.push((false, irq)));
        }
    }
    pub mod pci {
        pub struct PciDevice {
            pub bus: u8,
            pub device: u8,
            pub function: u8,
        }
        pub fn enable_msi(_dev: &PciDevice, _apic_id: u32, _vector: u8) -> bool {
            crate::fake::rec(|r| r.msi_ok)
        }
        pub fn enable_msix(_dev: &PciDevice) -> Option<u64> {
            crate::fake::rec(|r| r.msix_table)
        }
    }
    pub mod vdso {
        pub fn map_vvar(_mm: &mut crate::memory::vm::Mm) -> Option<u64> {
            crate::fake::rec(|r| r.vvar)
        }
    }
}

pub mod capability {
    /// *stub* An object capability (only carried by messages here).
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct Capability(pub u64);
}

pub mod console {
    pub fn serial_write(s: &str) {
        crate::fake::rec(|r| r.serial.push_str(s));
    }
}

// wave15 GU begin: lx::desktop reveals the console when lx-ipc does not come back
pub mod video {
    pub mod splash {
        pub fn fatal_reveal() {}
    }
}
// wave15 GU end

pub mod admin {
    pub mod linux {
        pub fn plasma(_root: &str, _nologin: bool) {
            crate::fake::rec(|r| r.plasma += 1);
        }
        pub fn display_manager_started() -> bool {
            crate::fake::rec(|r| r.display_manager)
        }
    }
}

pub mod net {
    pub mod client {
        pub fn raw_word(sid: u32) -> u64 {
            crate::fake::rec(|r| r.net_words.get(&sid).copied().unwrap_or(0))
        }
    }
}

pub mod sync {
    // w18-d: the kernel's lock whose waiters give up the kernel lock
    #[path = "../../../../src/sync/ylock.rs"]
    pub mod ylock;
    pub use ylock::{YieldGuard, YieldLock};
    use crate::task::TaskId;
    use alloc::collections::VecDeque;

    /// *stub* The scheduler-backed FIFO of blocked tasks (`src/sync/wait_queue.rs`): the same
    /// methods, waking through the world's `unblock_task`.
    pub struct WaitQueue {
        q: VecDeque<TaskId>,
    }
    impl WaitQueue {
        pub const fn new() -> Self {
            Self { q: VecDeque::new() }
        }
        pub fn enqueue(&mut self, id: TaskId) {
            if !self.q.contains(&id) {
                self.q.push_back(id);
            }
        }
        pub fn wake_one(&mut self) -> Option<TaskId> {
            while let Some(id) = self.q.pop_front() {
                if crate::task::unblock_task(id) {
                    return Some(id);
                }
            }
            None
        }
        pub fn wake_all(&mut self) -> usize {
            let mut n = 0;
            while self.wake_one().is_some() {
                n += 1;
            }
            n
        }
        pub fn len(&self) -> usize {
            self.q.len()
        }
    }
}

pub mod memory {
    // wave22 22-C: *stub* the heap's range (the path cache sizes its tables by it)
    pub mod heap {
        pub fn range() -> (u64, u64) {
            (0, 0)
        }
    }
    pub mod frame_allocator {
        use x86_64::structures::paging::{PhysFrame, Size4KiB};
        use x86_64::PhysAddr;

        pub const PAGE_SIZE: u64 = 4096;

        /// *stub* Hands out host memory ("physical" address = host address).
        pub struct FrameAllocator;
        impl FrameAllocator {
            pub fn allocate_contiguous_frames(&mut self, n: usize) -> Option<PhysFrame<Size4KiB>> {
                if crate::fake::ALLOC_FAIL.load(core::sync::atomic::Ordering::Acquire) > 0 {
                    crate::fake::ALLOC_FAIL.fetch_sub(1, core::sync::atomic::Ordering::AcqRel);
                    return None;
                }
                let base = crate::fake::alloc_pages(n);
                Some(PhysFrame::containing_address(PhysAddr::new(base)))
            }
            pub fn adopt(&mut self, f: PhysFrame<Size4KiB>) {
                crate::fake::FRAME_REFS.lock().unwrap().insert(f.start_address().as_u64(), 1);
            }
        }
        pub static FRAME_ALLOCATOR: spin::Mutex<FrameAllocator> = spin::Mutex::new(FrameAllocator);

        /// Identity: the host's memory is its own "direct map".
        pub fn phys_to_virt(phys: u64) -> *mut u8 {
            phys as *mut u8
        }
        pub fn frame_ref_inc(f: PhysFrame<Size4KiB>) {
            *crate::fake::FRAME_REFS.lock().unwrap().entry(f.start_address().as_u64()).or_insert(0) += 1;
        }
        pub fn frame_ref_dec(f: PhysFrame<Size4KiB>) {
            *crate::fake::FRAME_REFS.lock().unwrap().entry(f.start_address().as_u64()).or_insert(0) -= 1;
        }
    }

    pub mod vm {
        /// *stub* wave11 GG
        pub static SPURIOUS_FAULTS: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);
        use alloc::sync::Arc;
        use x86_64::structures::paging::{PhysFrame, Size4KiB};
        use x86_64::PhysAddr;

        pub const PAGE_SIZE: u64 = 4096;

        /// *stub* What a mapping's pages come from.
        pub trait MappedObject: Send + Sync {
            fn get_page(&self, pgoff: u64) -> Option<PhysFrame<Size4KiB>>;
        }

        /// *stub* A mapping's backing (only objects here).
        pub enum Backing {
            Object { obj: Arc<dyn MappedObject>, pgoff: u64 },
        }

        /// *stub* Why a fault failed.
        #[derive(Debug)]
        pub struct FaultError;

        /// One mapping a fake address space made.
        pub struct Mapping {
            pub addr: u64,
            pub len: u64,
            pub prot: u32,
            pub shared: bool,
            pub fixed: bool,
            pub obj: Arc<dyn MappedObject>,
            pub pgoff: u64,
            pub name: Option<String>,
        }

        /// *stub* An address space: records mappings; user pages are host memory (their
        /// "physical" address is their host address) unless marked bad.
        pub struct Mm {
            pub maps: Vec<Mapping>,
            pub next: u64,
            /// `mmap` fails with this.
            pub mmap_err: Option<i64>,
            /// `uffd_missing` answers (a page waiting for a handler: its uffd id).
            pub uffd: Vec<(u64, u64)>,
        }

        impl Mm {
            pub fn new() -> Self {
                Self { maps: Vec::new(), next: 0x7000_0000_0000, mmap_err: None, uffd: Vec::new() }
            }
            pub fn shared() -> Arc<crate::sync::YieldLock<Mm>> {
                Arc::new(crate::sync::YieldLock::new(Mm::new()))
            }
            #[allow(clippy::too_many_arguments)]
            pub fn mmap(&mut self, addr: u64, len: u64, prot: u32, shared: bool, fixed: bool, _x: bool, backing: Backing) -> Result<u64, i64> {
                if let Some(e) = self.mmap_err {
                    return Err(e);
                }
                let a = if fixed { addr } else { self.next };
                if !fixed {
                    self.next += (len + 0xFFFF) & !0xFFFF;
                }
                let Backing::Object { obj, pgoff } = backing;
                self.maps.push(Mapping { addr: a, len, prot, shared, fixed, obj, pgoff, name: None });
                Ok(a)
            }
            pub fn set_name(&mut self, start: u64, _end: u64, name: Option<&str>) {
                if let Some(m) = self.maps.iter_mut().find(|m| m.addr == start) {
                    m.name = name.map(|s| s.to_string());
                }
            }
            pub fn handle_fault(&mut self, addr: u64, _write: bool, _exec: bool) -> Result<(), FaultError> {
                if crate::fake::prefault(addr, 1) { Ok(()) } else { Err(FaultError) }
            }
            pub fn translate(&mut self, addr: u64) -> Option<PhysAddr> {
                if crate::fake::BAD.lock().unwrap().contains(&crate::fake::page(addr)) {
                    return None;
                }
                Some(PhysAddr::new(addr))
            }
            pub fn prefault(&mut self, addr: u64, len: u64, _write: bool) -> Result<(), FaultError> {
                if crate::fake::prefault(addr, len) { Ok(()) } else { Err(FaultError) }
            }
            pub fn uffd_missing(&mut self, addr: u64) -> Option<u64> {
                let p = addr & !0xFFF;
                let i = self.uffd.iter().position(|&(a, _)| a == p)?;
                Some(self.uffd.remove(i).1)
            }
        }

        /// *stub* The current task's address space for user copies (non-null: it has one).
        pub static CURRENT_MM: core::sync::atomic::AtomicPtr<u8> = core::sync::atomic::AtomicPtr::new(core::ptr::null_mut());

        /// As the kernel's: below the user top, no wrap.
        pub fn is_user_range(start: u64, len: u64) -> bool {
            start != 0 && start.checked_add(len).is_some_and(|e| e <= 0x0000_8000_0000_0000)
        }

        pub fn prefault_current(addr: u64, len: u64, _write: bool) -> bool {
            crate::fake::prefault(addr, len)
        }

        /// *stub* A memory object (`vm::MemObject`): pages, optionally contiguous frames.
        pub struct MemObject {
            pages: u64,
            base: Option<u64>,
            owned: bool,
            on_drop: Option<Box<dyn Fn(u64, u64) + Send + Sync>>,
            pub resident: core::sync::atomic::AtomicU64,
        }
        impl MemObject {
            pub fn anon(pages: u64) -> Arc<Self> {
                Arc::new(Self { pages, base: None, owned: false, on_drop: None, resident: core::sync::atomic::AtomicU64::new(0) })
            }
            pub fn frames(base: u64, pages: u64, owned: bool, on_drop: Option<Box<dyn Fn(u64, u64) + Send + Sync>>) -> Arc<Self> {
                Arc::new(Self { pages, base: Some(base), owned, on_drop, resident: core::sync::atomic::AtomicU64::new(pages) })
            }
            pub fn pages(&self) -> u64 {
                self.pages
            }
            pub fn phys_base(&self) -> Option<u64> {
                self.base
            }
            /// *stub* `LX_MEM_TRUNC` (wave9 GM): no pages here; the size checks only.
            pub fn truncate(&self, size: u64) -> Result<(), i64> {
                if self.base.is_some() || size > self.pages * 4096 { Err(-22) } else { Ok(()) }
            }
            pub fn resident(&self) -> u64 {
                self.resident.load(core::sync::atomic::Ordering::Relaxed)
            }
        }
        impl MappedObject for MemObject {
            fn get_page(&self, pgoff: u64) -> Option<PhysFrame<Size4KiB>> {
                let b = self.base?;
                (pgoff < self.pages).then(|| PhysFrame::containing_address(PhysAddr::new(b + pgoff * 4096)))
            }
        }
        impl Drop for MemObject {
            fn drop(&mut self) {
                if let (Some(b), Some(f)) = (self.base, self.on_drop.as_ref()) {
                    f(b, self.pages * 4096);
                }
            }
        }
    }
}

pub mod fs {
    /// wave9 GM: *stub* of `src/fs/tmem.rs`
    pub mod tmem {
        include!("../../tmem_stub.rs");
    }
    use alloc::string::String;
    use alloc::sync::Arc;
    use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};

    /// *stub* A pipe end's counts.
    #[derive(Default)]
    pub struct Pipe {
        pub readers: i64,
        pub writers: i64,
    }
    impl Pipe {
        pub fn add_reader(&mut self) {
            self.readers += 1;
        }
        pub fn add_writer(&mut self) {
            self.writers += 1;
        }
        pub fn drop_reader(&mut self) {
            self.readers -= 1;
        }
        pub fn drop_writer(&mut self) {
            self.writers -= 1;
        }
    }

    /// *stub* A file's vnode (an open file: what `lx::fileh` reads and sets).
    #[derive(Default)]
    pub struct Vnode {
        pub path: String,
        pub ino: u64,
        pub offset: u64,
        pub flags: u32,
        pub mnt: usize,
        pub is_dir: bool,
        pub foreign: Option<(u64, u64, usize)>,
        /// wave9 G6b-1: a fanotify event's descriptor (no events).
        pub nonotify: bool,
        /// wave9 G6b-3: Landlock refused truncating it at the open.
        pub no_truncate: bool,
    }
    impl Vnode {
        /// *stub* `OpenFile::new` (the open reference is recorded).
        pub fn new(ino: u64, flags: u32, path: String) -> Arc<crate::sync::YieldLock<Self>> {
            crate::fake::rec(|r| r.open_refs.push(ino));
            Arc::new(crate::sync::YieldLock::new(Self { path, ino, flags, ..Self::default() }))
        }
        /// *stub* wave24 24-O: `OpenFile::new_checked`: the generation is recorded; the one
        /// in [`STALE_GEN`] is refused (`ESTALE`).
        pub fn new_checked(ino: u64, gen: u64, flags: u32, path: String) -> Result<Arc<crate::sync::YieldLock<Self>>, i64> {
            if gen != 0 && gen == STALE_GEN.load(core::sync::atomic::Ordering::Relaxed) {
                return Err(-116);
            }
            crate::fake::rec(|r| r.open_gens.push((ino, gen)));
            Ok(Self::new(ino, flags, path))
        }
    }
    /// *stub* wave24 24-O: the generation `Vnode::new_checked` refuses (0: none).
    pub static STALE_GEN: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);
    /// *stub* `fs/fd.rs`: the open file type.
    pub mod fd {
        pub type OpenFile = super::Vnode;
    }
    /// *stub* The ZFS client's cache hooks (`lx::fileh`'s `LX_FH_CHANGED`): recorded.
    pub mod zfs {
        include!("../../linger_stub.rs"); // wave22 22-C
        // wave23 23-D: the wire types `lx::pcache`'s readdir-plus names (the real files)
        #[path = "../../../../../src/fs/zfs/types.rs"]
        pub mod types;
        #[path = "../../../../../src/fs/zfs/fsproto.rs"]
        pub mod fsproto;
        pub mod zpl {
            pub use super::fsproto::Attr;
        }
        pub fn forget_names() {
            crate::fake::rec(|r| r.fs_forgot.push((u64::MAX, 1)));
        }
        pub fn forget_all_attrs() {
            crate::fake::rec(|r| r.fs_forgot.push((u64::MAX, 2)));
        }
        pub fn forget_attr_of(ino: u64) {
            crate::fake::rec(|r| r.fs_forgot.push((ino, 3)));
        }
        /// *stub* wave10 GV1: recorded as fs_forgot (ino, 7).
        pub fn tmem_unlinked(ino: u64) {
            crate::fake::rec(|r| r.fs_forgot.push((ino, 7)));
        }
    }

    /// *stub* wave23 23-D: the lookups `lx::pcache`'s listing makes (no file service here;
    /// the listing itself is tested in host-w22-c)
    pub struct ZfsClient;
    impl ZfsClient {
        pub fn lookup_in(_dir: u64, _name: &[u8]) -> Result<u64, i64> {
            Err(-2)
        }
        /// *stub* wave24 24-O review 1: the open reference with the generation check (the
        /// one in [`STALE_GEN`] is refused); recorded as `Vnode::new_checked`'s.
        pub fn open_ref_gen(ino: u64, want: u64) -> Result<(), i64> {
            if want != 0 && want == STALE_GEN.load(core::sync::atomic::Ordering::Relaxed) {
                return Err(-116);
            }
            crate::fake::rec(|r| r.open_gens.push((ino, want)));
            Ok(())
        }
        /// *stub* the reference let go (recorded).
        pub fn release(ino: u64) {
            crate::fake::rec(|r| r.released.push(ino));
        }
    }

    /// *stub* The descriptor variants the code under test matches on.
    #[derive(Clone)]
    pub enum FileDescriptor {
        Device(Arc<dyn crate::compat::linux::chardev::CharDevice>),
        PipeRead(Arc<spin::Mutex<Pipe>>),
        PipeWrite(Arc<spin::Mutex<Pipe>>),
        Vnode(Arc<crate::sync::YieldLock<Vnode>>),
        File { path: String, readable: bool, writable: bool },
    }
    impl FileDescriptor {
        /// *stub* wave13 GFX: no directories on the host.
        pub fn is_directory(&self) -> bool {
            false
        }
    }

    /// *mirror* of the kernel's server-object bits (`fs/fd.rs`).
    pub struct SrvBits {
        low: [AtomicU64; 16],
        high: AtomicBool,
    }
    impl SrvBits {
        pub fn maybe(&self, fd: u64) -> bool {
            if (fd as usize) < 1024 {
                self.low[fd as usize / 64].load(Ordering::Acquire) & (1 << (fd % 64)) != 0
            } else {
                self.high.load(Ordering::Acquire)
            }
        }
        fn set(&self, fd: usize) {
            if fd < 1024 {
                self.low[fd / 64].fetch_or(1 << (fd % 64), Ordering::AcqRel);
            } else {
                self.high.store(true, Ordering::Release);
            }
        }
    }
    /// *stub* (`None` until the table held a server object)
    pub struct SrvPtr {
        bits: SrvBits,
        used: AtomicBool,
    }
    impl SrvPtr {
        pub fn get(&self) -> Option<&SrvBits> {
            self.used.load(Ordering::Acquire).then_some(&self.bits)
        }
    }

    /// *stub* A descriptor table.
    pub struct FdTable {
        pub fds: alloc::vec::Vec<Option<FileDescriptor>>,
        pub cloexec: alloc::collections::BTreeSet<usize>,
        pub umask: u32,
        pub max: usize,
        srv: SrvPtr,
        /// The root and working directory (wave7 G7-1: `lx::vfs_ctx` reads them; G7-2: `lx::fileh`).
        pub root_ino: u64,
        pub root_mnt: usize,
        pub cwd_ino: u64,
        pub cwd_mnt: usize,
        pub cwd_path: String,
    }
    pub type SharedFdTable = Arc<crate::sync::YieldLock<FdTable>>;

    impl FdTable {
        pub fn new() -> Self {
            Self {
                fds: alloc::vec::Vec::new(),
                cloexec: Default::default(),
                umask: 0o022,
                max: 1024,
                srv: SrvPtr { bits: SrvBits { low: Default::default(), high: AtomicBool::new(false) }, used: AtomicBool::new(false) },
                root_ino: 0,
                root_mnt: 0,
                cwd_ino: 0,
                cwd_mnt: 0,
                cwd_path: String::from("/"),
            }
        }
        pub fn srv_bits(&self) -> &SrvPtr {
            &self.srv
        }
        fn mark(&self, fd: usize, d: &FileDescriptor) {
            if let FileDescriptor::Device(dev) = d {
                if dev.as_server().is_some() {
                    self.srv.bits.set(fd);
                    self.srv.used.store(true, Ordering::Release);
                }
            }
        }
        pub fn alloc_fd(&mut self, d: FileDescriptor) -> Result<usize, &'static str> {
            let fd = match self.fds.iter().position(|s| s.is_none()) {
                Some(i) => i,
                None if self.fds.len() < self.max => {
                    self.fds.push(None);
                    self.fds.len() - 1
                }
                None => return Err("EMFILE"),
            };
            self.mark(fd, &d);
            self.fds[fd] = Some(d);
            Ok(fd)
        }
        /// *stub* w31-q: the real one also caps the slot below the client's RLIMIT_NOFILE.
        pub fn alloc_fd_limit(&mut self, d: FileDescriptor, _limit: usize) -> Result<usize, &'static str> {
            self.alloc_fd(d)
        }
        pub fn get(&self, fd: usize) -> Option<&FileDescriptor> {
            self.fds.get(fd)?.as_ref()
        }
        /// *stub* wave13 GFX: no Capsicum rights on the host.
        pub fn cap_get(&self, _fd: usize) -> Option<&()> {
            None
        }
        pub fn set_fd(&mut self, fd: usize, d: Option<FileDescriptor>) -> Option<FileDescriptor> {
            if fd >= self.fds.len() {
                self.fds.resize(fd + 1, None);
            }
            if let Some(d) = &d {
                self.mark(fd, d);
            }
            core::mem::replace(&mut self.fds[fd], d)
        }
        /// *stub* wave13 GKW: Capsicum rights (none on the host).
        pub fn cap_copy(&mut self, _from: usize, _to: usize) {}
        pub fn set_cloexec(&mut self, fd: usize, on: bool) {
            if on {
                self.cloexec.insert(fd);
            } else {
                self.cloexec.remove(&fd);
            }
        }
        pub fn close(&mut self, fd: usize) -> Result<(), &'static str> {
            match self.fds.get_mut(fd).and_then(|s| s.take()) {
                Some(_) => Ok(()),
                None => Err("EBADF"),
            }
        }
    }
}

pub mod compat {
    pub mod linux {
        use core::sync::atomic::Ordering;

        /// *stub* w31-q: the name calls `magic2` makes again on the locked path.
        pub mod magic2 {
            pub const NUMBERS: [u64; 14] = [82, 86, 264, 265, 316, 88, 266, 83, 258, 84, 87, 263, 133, 259];
        }
        /// *stub* w31-q: a client's RLIMIT_NOFILE soft limit (descriptor installs by services).
        pub mod limits {
            pub fn nofile_of(_tid: u64) -> usize {
                1024
            }
        }
        /// *stub* wave9 G6b-2: FUSE inodes of vfs-server's (`lx::fileh` accepts them for a handle).
        pub mod fuse_svc {
            pub fn is_remote(ino: u64) -> bool {
                ino >> 62 == 1 && (ino >> 40) & 0x8000 != 0
            }
        }

        // w19-a: the kernel's own rule for 32-bit arguments (`lx::fast_entry` applies it)
        #[path = "../../../../../src/compat/linux/argnorm.rs"]
        pub mod argnorm;
        /// The six argument registers of a call (the kernel's `compat::linux::frame_args`).
        pub fn frame_args(f: &crate::arch::syscall::SyscallFrame) -> [u64; 6] {
            [f.rdi, f.rsi, f.rdx, f.r10, f.r8, f.r9]
        }
        /// Sets the six argument registers (the kernel's `compat::linux::set_frame_args`).
        pub fn set_frame_args(f: &mut crate::arch::syscall::SyscallFrame, a: &[u64; 6]) {
            f.rdi = a[0];
            f.rsi = a[1];
            f.rdx = a[2];
            f.r10 = a[3];
            f.r8 = a[4];
            f.r9 = a[5];
        }

        /// *stub* System call tracing switch.
        pub static TRACE_SYSCALLS: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);
        /// *stub* The identity epoch (bumped by credential changes).
        pub fn ident_epoch() -> u64 {
            crate::fake::EPOCH.load(Ordering::Acquire)
        }

        pub mod chardev {
            use alloc::string::String;
            use crate::task::wait::WaitSet;

            /// *stub* The kernel's `CharDevice`, cut down to what the code under test calls
            /// or implements.
            pub trait CharDevice: Send + Sync {
                fn read(&self, buf: &mut [u8]) -> i64;
                fn write(&self, _data: &[u8]) -> i64 {
                    -22
                }
                fn ioctl(&self, _cmd: u64, _arg: u64) -> i64 {
                    -25
                }
                fn poll_events(&self) -> u32;
                fn add_wait_queues(&self, waits: &mut WaitSet);
                fn rdev(&self) -> u64;
                fn path(&self) -> String;
                fn edges(&self) -> Option<u64> {
                    None
                }
                fn set_nonblock(&self, on: bool);
                fn nonblock(&self) -> bool;
                fn stat(&self) -> crate::compat::linux::types::LinuxStat {
                    crate::compat::linux::types::LinuxStat::default()
                }
                fn deliver_notification(&self, _data: &[u8]) -> bool {
                    false
                }
                fn as_server(&self) -> Option<&crate::lx::obj::ServerObject> {
                    None
                }
                fn socket_call(&self, _num: u64, _a: [u64; 6]) -> Option<i64> {
                    None
                }
                // wave7 G7-4: positions (a pseudo file of linux-server)
                fn pread(&self, _buf: &mut [u8], _offset: u64) -> Option<i64> {
                    None
                }
                fn seek(&self, _offset: i64, _whence: u32) -> Option<i64> {
                    None
                }
            }
        }

        /// *stub* (wave8 GI) The hot keys' screen switch `ipc/input.rs` calls.
        pub mod drm {
            pub fn request_vt_switch(_to_session: bool) {}
            pub fn session_hidden() -> bool {
                false
            }
        }

        pub mod types {
            /// *stub* The `stat` fields the code under test sets.
            #[derive(Default, Debug, Clone)]
            pub struct LinuxStat {
                pub st_mode: u32,
                pub st_uid: u32,
                pub st_gid: u32,
                pub st_nlink: u64,
                pub st_ino: u64,
                pub st_size: i64,
                pub st_blksize: i64,
                /// wave7 G7-4: a pseudo file's device.
                pub st_dev: u64,
                /// wave8 GD/GI/GT/GS: a device service's character device number.
                pub st_rdev: u64,
            }
        }

        // wave8 GH begin
        /// *stub* The device records `lx::hotplug` announces (none here).
        pub mod devices {
            pub const INIT_USEC: u64 = 1_000_000;
            pub fn input_records(_usec: u64) -> alloc::vec::Vec<crate::lx::uevent::DevRecord> {
                alloc::vec::Vec::new()
            }
            pub fn sound_records(_usec: u64) -> alloc::vec::Vec<crate::lx::uevent::DevRecord> {
                alloc::vec::Vec::new()
            }
            /// *stub* (w19-b: `lx::magic` opens a uevent file reached through /proc/self/fd)
            pub fn uevent_file(_abs: &str) -> Result<alloc::sync::Arc<dyn super::chardev::CharDevice>, i64> {
                Err(-13)
            }
        }
        /// *stub* The kernel's uevent sockets.
        pub mod netlink {
            pub fn uevent_all(msgs: &[(u32, alloc::vec::Vec<u8>)]) -> usize {
                msgs.len().min(0)
            }
        }
        // wave8 GH end
        // wave8 GS begin
        /// *stub* The in-kernel ALSA layer, as the sound service's kernel side uses it.
        /// *stub* w30-n: the kernel's USB audio card (a UAC2 device's rates, as the service read them).
        pub mod usbdevfs {
            pub fn uac2_report(_handle: u32, _mask: u64) -> i64 {
                0
            }
        }
        pub mod snd {
            pub fn card() -> Option<(u32, u32, [u32; 2], alloc::string::String, u64)> {
                None
            }
            pub fn boost_thread(_dir: usize, _tid: u64) {}
            pub fn unboost(_dir: usize) {}
            pub fn wall_base_ns() -> i64 {
                0
            }
            pub fn program_stream(_dir: usize, _bytes: u64, _period: u64, _fmt: u64) -> Result<usize, i64> {
                Err(-19)
            }
            pub fn stop_streams() {}
        }
        // wave8 GS end

        pub mod proc {
            use alloc::collections::BTreeMap;
            use alloc::vec::Vec;

            /// *stub* wave11 GG: (pid, tid) of the caller.
            pub fn current_ids() -> (u64, u64) {
                (0, 0)
            }
            /// *stub* w31-s: thread liveness for `lx::proc_info`.
            pub fn thread_alive(tgid: u64, tid: u64) -> bool {
                PROCS.lock().get(&tgid).is_some() && tid == tgid
            }
            // wave8 GX2 begin: *stub* signals and exits for `lx::desktop`
            pub fn has_exited(pid: u64) -> bool {
                crate::fake::rec(|r| r.posted.iter().any(|p| p.0 == pid && p.2 == 9))
            }
            pub fn post_process(pid: u64, sig: u32) -> bool {
                crate::fake::rec(|r| r.posted.push((pid, pid, sig, 0, 0, 0, 0)));
                true
            }
            // wave8 GX2 end

            /// *stub* A thread's process (wave 7, Group 7-3's chroot peers): itself.
            pub fn tgid_of(tid: u64) -> Option<u64> {
                Some(tid)
            }

            /// *stub* A process's namespaces (as the forwarding core reads them).
            #[derive(Default, Clone)]
            pub struct Ns {
                pub mnt: u64,
                pub net: u64,
                pub pid: u64,
                pub user: Option<u64>,
                pub ipc: u64,
            }
            /// *stub* A process.
            #[derive(Default, Clone)]
            pub struct Process {
                pub ppid: u64,
                pub pgid: u64,
                pub sid: u64,
                pub groups: Vec<u32>,
                pub ns: Ns,
                pub exited: bool,
                /// Pending signals of the process (bit `s - 1`), for `pending_for`/`take`.
                pub pending: u64,
                /// wave7 G7-2: `lx::fileh`'s `pivot_root` walk.
                pub pid: u64,
                pub zombie: bool,
            }
            pub static PROCS: spin::Mutex<BTreeMap<u64, Process>> = spin::Mutex::new(BTreeMap::new());

            pub const SIGCHLD: u32 = 17;
            pub const ERESTARTSYS: i64 = -512;

            /// The current thread has a signal pending (`fake::set_signal`).
            pub fn signal_pending() -> bool {
                let tid = crate::task::CURRENT_TID.load(core::sync::atomic::Ordering::Acquire);
                crate::fake::SIGNALS.lock().unwrap().contains(&tid)
            }
            pub fn signal_pending_for(tid: u64, _pid: u64) -> bool {
                crate::fake::SIGNALS.lock().unwrap().contains(&tid)
            }
            pub fn delivery_maybe(tid: u64, _pid: u64) -> bool {
                crate::fake::SIGNALS.lock().unwrap().contains(&tid)
            }
            pub fn pending_for(pid: u64, mask: u64) -> bool {
                PROCS.lock().get(&pid).is_some_and(|p| p.pending & mask != 0)
            }
            pub fn post_with_info(pid: u64, sig: u32, code: i32, spid: u32, suid: u32, value: u64) -> bool {
                crate::fake::rec(|r| r.posted.push((pid, 0, sig, code, spid, suid, value)));
                process_exists(pid)
            }
            pub fn post_thread(pid: u64, tid: u64, sig: u32) -> bool {
                crate::fake::rec(|r| r.posted.push((pid, tid, sig, 0, 0, 0, 0)));
                process_exists(pid)
            }
            pub fn process_exists(pid: u64) -> bool {
                PROCS.lock().contains_key(&pid)
            }
            pub fn has_exited_locked(pid: u64) -> bool {
                PROCS.lock().get(&pid).is_some_and(|p| p.exited)
            }
            /// *mirror* of the kernel's taken signal.
            pub struct TakenSignal {
                pub signo: u32,
                pub code: i32,
                pub pid: u32,
                pub uid: u32,
                pub value: u64,
            }
            /// Takes the lowest pending process signal in `mask` (fake: code 0, pid 7, uid 8).
            pub fn take_signal_info_of(_tid: u64, pid: u64, mask: u64) -> Option<TakenSignal> {
                let mut procs = PROCS.lock();
                let p = procs.get_mut(&pid)?;
                if p.pending & mask == 0 {
                    return None;
                }
                let sig = (p.pending & mask).trailing_zeros() + 1;
                p.pending &= !(1 << (sig - 1));
                Some(TakenSignal { signo: sig, code: -1, pid: 7, uid: 8, value: 0x1122_3344_5566_7788 })
            }
            pub fn sigchld_details(_parent: u64) -> (i32, u64, i32) {
                (1, 4242, 9)
            }
        }

        pub mod vfs {
            const EFAULT: i64 = -14;
            /// *stub* vfs-server's chroot moves the caller's CLONE_FS peers (wave 7, Group
            /// 7-3): no peers on the host.
            pub fn chroot_peers(_pid: u64, _root: u64, _root_mnt: usize) {}
            /// *stub* wave12 GFS: a Linux `struct stat` (only `st_ino`, `st_mode` set).
            pub struct LinuxStat(pub [u8; 144]);
            /// *stub* wave12 GFS: the kernel's stat of a descriptor: a vnode's inode as
            /// `st_ino`, a pipe end as a FIFO; no descriptor: `EBADF`.
            pub fn fstat_desc(desc: Option<crate::fs::FileDescriptor>) -> Option<Result<LinuxStat, i64>> {
                let mut b = [0u8; 144];
                match desc {
                    Some(crate::fs::FileDescriptor::Vnode(f)) => {
                        b[8..16].copy_from_slice(&f.lock().ino.to_le_bytes());
                        b[24..28].copy_from_slice(&0o100644u32.to_le_bytes());
                    }
                    Some(_) => b[24..28].copy_from_slice(&0o010600u32.to_le_bytes()),
                    None => return Some(Err(-9)),
                }
                Some(Ok(LinuxStat(b)))
            }
            /// *stub* wave12 GFS: the bytes of a [`LinuxStat`].
            pub fn stat_bytes(st: &LinuxStat) -> &[u8] {
                &st.0
            }
            /// *stub* wave10 GV2: a device opened by its number (no devices on the host).
            pub fn open_device(_rdev: u64, _block: bool, _flags: u32, _shown: &str) -> Result<usize, i64> {
                Err(-6)
            }
            /// Host memory is user memory; null and bad pages fault.
            pub fn copy_in(ptr: u64, len: usize) -> Result<alloc::vec::Vec<u8>, i64> {
                if ptr < 0x10000 || !crate::fake::prefault(ptr, len as u64) {
                    return Err(EFAULT);
                }
                let mut v = alloc::vec![0u8; len];
                // SAFETY: tests pass host buffers
                unsafe { core::ptr::copy_nonoverlapping(ptr as *const u8, v.as_mut_ptr(), len) };
                Ok(v)
            }
            pub fn copy_out(ptr: u64, data: &[u8]) -> Result<(), i64> {
                if ptr < 0x10000 || !crate::fake::prefault(ptr, data.len() as u64) {
                    return Err(EFAULT);
                }
                // SAFETY: tests pass host buffers
                unsafe { core::ptr::copy_nonoverlapping(data.as_ptr(), ptr as *mut u8, data.len()) };
                Ok(())
            }
            /// wave13 GKW: a NUL-terminated string of the caller (a host buffer in the tests).
            pub fn user_cstr(ptr: u64) -> Result<alloc::vec::Vec<u8>, i64> {
                if ptr < 0x10000 {
                    return Err(EFAULT);
                }
                let mut v = alloc::vec::Vec::new();
                // SAFETY: tests pass NUL-terminated host buffers
                unsafe {
                    let mut p = ptr as *const u8;
                    while *p != 0 && v.len() < 4096 {
                        v.push(*p);
                        p = p.add(1);
                    }
                }
                Ok(v)
            }
        }

        pub mod ns {
            /// w29-a: *stub* (no user namespaces own anything here): the effective set,
            /// unless it is a namespace's.
            pub fn caps_over(_tid: u64, _id: u64) -> u64 {
                crate::task::with_current_task_mut(|t| if t.caps.in_userns { 0 } else { t.caps.effective }).unwrap_or(0)
            }
            /// w26-k review 2: *stub* (no thread has a mount namespace of its own).
            pub fn thread_reroot(_ns: u64, _old: (u64, usize), _new: (u64, usize)) {}
            /// w27-c: *stub* (no thread has a file system state of its own).
            pub fn thread_chroot(_tid: u64, _pid: u64, _ino: u64, _mnt: usize) -> bool {
                false
            }
            /// w27-c review 1: *stub*
            pub fn thread_chdir(_tid: u64, _ino: u64, _mnt: usize) -> bool {
                false
            }
            /// w27-c review 1: *stub*
            pub fn thread_cwd(_tid: u64, _wait: bool) -> Result<Option<(u64, usize)>, ()> {
                Ok(None)
            }
            /// w26-k review 1: *stub* no thread has a mount namespace of its own.
            pub fn thread_mnt(_tid: u64, _wait: bool) -> Result<Option<(u64, u64, usize)>, ()> {
                Ok(None)
            }
            pub fn net_isolated() -> bool {
                crate::fake::NET_ISOLATED.load(core::sync::atomic::Ordering::Acquire)
            }
            /// wave13 GFX: the namespace id (a fixed one when "isolated").
            // wave16 GS: *stub* network capabilities through an own user namespace (none)
            pub fn net_caps_current() -> u64 {
                0
            }
            pub fn net_caps_in_own<T>(_net: u64, _user: Option<&T>, _effective: u64, _in_userns: bool) -> u64 {
                0
            }
            pub fn net_caps_in_own_try<T>(_net: u64, _user: Option<&T>, _effective: u64, _in_userns: bool) -> Option<u64> {
                Some(0)
            }
            pub fn net_id() -> u64 {
                if net_isolated() { 4026532300 } else { 0 }
            }
            /// *stub* w26-k: a thread's own network namespace: `Some(None)` (none; never busy).
            pub fn thread_net_try(_tid: u64) -> Option<Option<u64>> {
                Some(None)
            }
            pub fn ipc_ns() -> u64 {
                crate::fake::IPC_NS.load(core::sync::atomic::Ordering::Acquire)
            }
            /// wave7 G7-6: as the kernel's (the fake process table's live namespaces).
            pub fn live_mntns() -> alloc::vec::Vec<u64> {
                let set: alloc::collections::BTreeSet<u64> = super::proc::PROCS.lock().values().filter(|p| !p.zombie).map(|p| p.ns.mnt).collect();
                set.into_iter().collect()
            }
        }

        pub mod userfaultfd {
            pub enum Waited {
                Again,
                Proceed,
                Refuse,
            }
            pub fn active() -> bool {
                crate::fake::UFFD.load(core::sync::atomic::Ordering::Acquire)
            }
            /// Fake: uffd id 1 says "again", 2 "proceed", anything else "refuse".
            pub fn wait_fault(id: u64, _page: u64, _write: bool, _kernel: bool) -> Waited {
                match id {
                    1 => Waited::Again,
                    2 => Waited::Proceed,
                    _ => Waited::Refuse,
                }
            }
        }

        pub mod ptrace {
            pub fn is_traced(tid: u64) -> bool {
                crate::fake::TRACED.lock().unwrap().contains(&tid)
            }
        }

        pub mod bpf {
            /// *stub* wave10 GV1: device programs attached when switch 64 is set.
            pub fn any_device_programs() -> bool {
                crate::fake::FS_FLAGS.load(core::sync::atomic::Ordering::Acquire) & 64 != 0
            }
            /// *stub* wave11 GR: the last list handed over.
            pub fn server_device_programs_raw() -> alloc::vec::Vec<u8> {
                crate::fake::rec(|r| r.bpf_programs.last().cloned().unwrap_or_default())
            }
            pub fn set_server_device_programs(raw: &[u8]) -> i64 {
                crate::fake::rec(|r| {
                    r.bpf_programs.push(raw.to_vec());
                    raw.len() as i64
                })
            }
        }

        /// *stub* The switches `lx::fileh` reads (`fake::FS_FLAGS` bits: landlock 1,
        /// fanotify 2, inotify 4, abac 8, FUSE mounts 16).
        pub mod fanotify {
            pub fn active() -> bool {
                crate::fake::FS_FLAGS.load(core::sync::atomic::Ordering::Acquire) & 2 != 0
            }
        }
        pub mod inotify {
            pub fn active() -> bool {
                crate::fake::FS_FLAGS.load(core::sync::atomic::Ordering::Acquire) & 4 != 0
            }
        }
        pub mod abac {
            pub fn active() -> bool {
                crate::fake::FS_FLAGS.load(core::sync::atomic::Ordering::Acquire) & 8 != 0
            }
            // wave9 G6b-3 begin: *stub* app rules: never here
            pub fn apps_active() -> bool {
                false
            }
            /// *stub* wave10 GV1: label caches forgotten (recorded as fs_forgot (0, 64)).
            pub fn labels_changed() {
                crate::fake::rec(|r| r.fs_forgot.push((0, 64)));
            }
            /// *stub* the caller has a subject unless switch 32 is set
            pub fn applies_to_current() -> bool {
                crate::fake::FS_FLAGS.load(core::sync::atomic::Ordering::Acquire) & 32 == 0
            }
            /// *stub* Refused for inode 666 only.
            pub fn check_for(_tid: u64, ino: u64, _gen: u64, _mode: u32, _want: u32, _delete: bool, _path: Option<&str>) -> bool {
                ino != 666
            }
            // wave9 G6b-3 end
        }
        /// *stub* wave7 G7-7: the mount tables' generations and the file service's view
        /// (`fake::MNT_TABLES`: `(ns, generation, root mount, mounts)`; the initial namespace
        /// has generation 0 unless listed).
        pub mod mount {
            pub const VFS_HOLE: u32 = 0;
            pub const VFS_TREE: u32 = 1;
            pub const VFS_TMPFS: u32 = 2;
            pub const VFS_KERNEL: u32 = 3;
            #[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
            pub struct VfsMount {
                pub kind: u32,
                pub flags: u32,
                pub parent: u32,
                pub mountpoint: u64,
                pub root: u64,
                pub dev: u32,
            }
            /// *stub* wave10 GV1: mount 7 of namespace 5 is tmpfs 3.
            pub fn tmpfs_of(ns: u64, mnt: usize) -> Option<u32> {
                (ns == 5 && mnt == 7).then_some(3)
            }
            pub fn vfs_gen(ns: u64) -> Option<u64> {
                let t = crate::fake::MNT_TABLES.lock();
                match t.iter().find(|e| e.0 == ns) {
                    Some(e) => Some(e.1),
                    None if ns == 0 => Some(0),
                    None => None,
                }
            }
            pub fn vfs_table(ns: u64) -> Result<(u64, u32, alloc::vec::Vec<VfsMount>), i64> {
                crate::fake::MNT_TABLES.lock().iter().find(|e| e.0 == ns).map(|e| (e.1, e.2, e.3.clone())).ok_or(-3)
            }
            // wave8 GF begin: *stub* the whole table for vfs-server's mount calls (none here)
            pub fn full_table(_ns: u64) -> Result<super::mntrec::MntTable, i64> {
                Err(-3)
            }
            pub fn put_table(_ns: u64, _t: &super::mntrec::MntTable) -> Result<u32, i64> {
                Err(-3)
            }
            pub fn vfs_gen_wait(ns: u64) -> Option<u64> {
                vfs_gen(ns)
            }
            pub fn tmpfs_new() -> Result<(u32, u64), i64> {
                Err(-5)
            }
            // wave8 GF end
        }
        // wave8 GF: the table format (pure)
        #[path = "../../../../../src/compat/linux/mntrec.rs"]
        pub mod mntrec;
        pub mod fuse {
            // wave23 23-D: what `lx::pcache`'s listing asks (as `src/compat/linux/fuse.rs`)
            pub fn is_fuse(ino: u64) -> bool {
                ino >> 62 == 1
            }
            pub struct Ns0Mount {
                pub mountpoint: u64,
            }
            pub fn ns0_snapshot() -> alloc::vec::Vec<Ns0Mount> {
                alloc::vec::Vec::new()
            }
            pub fn ns0_any() -> bool {
                crate::fake::FS_FLAGS.load(core::sync::atomic::Ordering::Acquire) & 16 != 0
            }
            /// *stub* wave10 GV2: the ns-0 FUSE list vfs-server writes through (recorded
            /// for the tests).
            pub static NS0_RECORDS: spin::Mutex<alloc::vec::Vec<(u64, u64, alloc::string::String)>> = spin::Mutex::new(alloc::vec::Vec::new());
            pub fn ns0_record(mountpoint: u64, root: u64, path: alloc::string::String, _fstype: alloc::string::String, _source: alloc::string::String, _flags: u64, _owner: (u32, u32, bool), _blk: u64) {
                NS0_RECORDS.lock().push((mountpoint, root, path));
            }
            pub fn ns0_forget(root: u64) -> bool {
                let mut l = NS0_RECORDS.lock();
                let n = l.len();
                l.retain(|r| r.1 != root);
                l.len() != n
            }
        }
        pub mod landlock {
            pub fn active() -> bool {
                crate::fake::FS_FLAGS.load(core::sync::atomic::Ordering::Acquire) & 1 != 0
            }
            pub fn check_port_of(_tid: u64, _port: u16, _want: u64) -> Result<(), i64> {
                crate::fake::rec(|r| match r.landlock { Some(e) => Err(e), None => Ok(()) })
            }
            // wave9 G6b-3 begin: *stub* domain 7 while landlocked
            pub fn domain_id() -> u64 {
                if active() {
                    7
                } else {
                    0
                }
            }
            pub fn serialized_of(_tid: u64) -> Option<alloc::vec::Vec<u8>> {
                None
            }
            // wave9 G6b-3 end
        }

        pub mod fs {
            pub fn proc_pid_file_text(rest: &str) -> Option<alloc::vec::Vec<u8>> {
                crate::fake::rec(|r| r.proc_files.get(rest).cloned())
            }
        }

        pub mod unix {
            pub fn server_call(_dev: &alloc::sync::Arc<dyn super::chardev::CharDevice>, num: u64, a: [u64; 6]) -> i64 {
                crate::fake::rec(|r| {
                    r.unix_calls.push((num, a));
                    r.unix_answer
                })
            }
        }

        pub mod mm {
            /// *stub* wave7 G7-5: page-cache reads (nothing cached).
            pub fn cached_read(_ino: u64, _off: u64, _buf: &mut [u8]) -> Result<usize, i64> {
                Err(-5)
            }
            pub fn cache_forget(ino: u64) {
                crate::fake::rec(|r| r.fs_truncated.push((ino, u64::MAX)));
            }
            /// *stub* wave10 GV1: no program runs from inode 4242 only.
            pub fn text_busy(ino: u64) -> bool {
                ino == 4242
            }
            pub fn cache_truncated(ino: u64, size: u64) {
                crate::fake::rec(|r| r.fs_truncated.push((ino, size)));
            }
            pub fn sys_munmap(_mm: &crate::sync::YieldLock<crate::memory::vm::Mm>, addr: u64, len: u64) -> i64 {
                crate::fake::rec(|r| r.munmaps.push((addr, len)));
                0
            }
        }

        pub mod prof {
            pub const DISK_READ: usize = 0;
            pub const DISK_READV: usize = 1;
            pub const DISK_OTHER: usize = 2;
            pub fn start() -> u64 {
                0
            }
            pub fn disk_call(kind: usize, blocks: u64, _t0: u64) {
                crate::fake::rec(|r| r.disk_calls.push((kind, blocks)));
            }
        }
    }
}

pub mod task {
    use core::sync::atomic::{AtomicU64, Ordering};

    pub use crate::world::{Scheduler, Task};

    /// The running thread (`percpu` in the kernel; one CPU here).
    pub static CURRENT_TID: AtomicU64 = AtomicU64::new(0);
    /// w18-d: the system call in progress (`u64::MAX`: none); diagnostics only here.
    pub static CURRENT_SYSCALL: AtomicU64 = AtomicU64::new(u64::MAX);
    pub static SCHEDULER: Scheduler = Scheduler;

    #[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
    pub struct TaskId(pub u64);

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum TaskState {
        Running,
        Ready,
        Blocked,
        Sleeping { wake_tick: u64 },
        Dead,
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
    pub enum TaskPriority {
        Idle,
        Normal,
        High,
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum TaskPersonality {
        Hydra,
        Linux,
        FreeBsd,
        MacOs,
    }

    pub fn is_active() -> bool {
        crate::world::active()
    }
    pub fn current_service() -> Option<u32> {
        with_current_task_mut(|t| t.service).flatten()
    }
    pub fn with_current_task_mut<R>(f: impl FnOnce(&mut Task) -> R) -> Option<R> {
        SCHEDULER.lock().current_task_mut(f)
    }
    pub fn with_current_fds_mut<R>(f: impl FnOnce(&mut crate::fs::FdTable) -> R) -> R {
        let fds = SCHEDULER.lock().current_fds().expect("a current task");
        let mut t = fds.lock();
        f(&mut t)
    }
    pub fn yield_now() {
        if !is_active() {
            return;
        }
        crate::world::yield_cpu();
    }
    pub fn block_current() -> TaskId {
        if !is_active() {
            return TaskId(0);
        }
        // A timer tick right here (tests ask for it): the others run first
        if crate::world::PREEMPT_BEFORE_BLOCK.load(Ordering::Acquire) > 0 {
            crate::world::PREEMPT_BEFORE_BLOCK.fetch_sub(1, Ordering::AcqRel);
            yield_now();
        }
        let id = SCHEDULER.lock().block_current();
        yield_now();
        id
    }
    pub fn unblock_task(id: TaskId) -> bool {
        SCHEDULER.lock().unblock_task(id)
    }
    pub fn is_task_alive(id: TaskId) -> bool {
        SCHEDULER.lock().is_task_alive(id)
    }
    pub fn preemptible<R>(f: impl FnOnce() -> R) -> R {
        f()
    }
    /// Kernel tasks are recorded, not run.
    pub fn spawn(name: &'static str, _entry: fn(), _priority: TaskPriority) -> TaskId {
        crate::world::note_spawn(name);
        TaskId(0)
    }
    pub fn spawn_service(_name: &'static str, _image: &[u8], _args: &[&str], _endpoint: u32) -> Result<TaskId, &'static str> {
        Err("no services on the host")
    }
    /// The clock moves instead.
    pub fn sleep_ms(ms: u64) {
        crate::world::NOW_NS.fetch_add(ms * 1_000_000, Ordering::AcqRel);
    }
    /// The clock moves to `deadline_ns` (wave17 GB).
    pub fn sleep_until_ns(deadline_ns: u64) {
        crate::world::NOW_NS.fetch_max(deadline_ns, Ordering::AcqRel);
    }
    pub fn exit() -> ! {
        panic!("task::exit")
    }
    pub fn close_retired() {}
    /// (wave7 GB) A thread tests mark as retired (ended by the supervisor, still running).
    pub static RETIRED_TID: AtomicU64 = AtomicU64::new(0);
    pub fn current_retired() -> bool {
        let r = RETIRED_TID.load(Ordering::Acquire);
        r != 0 && SCHEDULER.lock().current_task_id().0 == r
    }

    pub mod scheduler {
        use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};
        pub static CURRENT_IDX: AtomicU64 = AtomicU64::new(0);
        pub static HANDOFF_ACTIVE: AtomicBool = AtomicBool::new(false);
        pub static BLOCK_NOBKL: AtomicU64 = AtomicU64::new(0);
        pub static DIRECT_TO: AtomicU64 = AtomicU64::new(0);
        pub static DIRECT_HINT: AtomicU64 = AtomicU64::new(0);
        pub static DIRECT_GUARD: AtomicU64 = AtomicU64::new(0);
        pub const DIRECT_EVENT: usize = 1 << 62;
        /// w19-a: the caller of a forwarded call blocks waiting for its answer.
        pub const DIRECT_LXWAIT: usize = 1 << 61;
        pub fn handoff_active() -> bool {
            HANDOFF_ACTIVE.load(Ordering::Acquire)
        }
        /// One CPU: nothing to wait out.
        pub fn wait_out_handoff() {}
        pub fn call_ended() {}
    }

    pub mod supervisor {
        /// The test's answer for `endpoint` (`fake::Rec::revive`), recorded.
        /// A successful revival waits for the new server to register (as
        /// `await_registration`): the other tasks run meanwhile.
        pub fn revive(endpoint: u32) -> bool {
            let ok = crate::fake::rec(|r| {
                r.revived.push(endpoint);
                r.revive.get(&endpoint).copied().unwrap_or(false)
            });
            if ok {
                for _ in 0..5 {
                    crate::task::yield_now();
                }
            }
            ok
        }
    }

    pub mod wait {
        use alloc::sync::Arc;
        use alloc::vec::Vec;

        /// wave16 GK: *stub* of `task::wait::recheck_current`.
        pub fn recheck_current() {}

        /// *mirror* of `task/wait.rs`'s queue: registered tasks are woken (deferred) by
        /// `wake_all`.
        pub struct WaitQueue {
            waiters: spin::Mutex<Vec<u64>>,
            wakes: core::sync::atomic::AtomicU64,
        }
        impl WaitQueue {
            pub const fn new() -> Self {
                Self { waiters: spin::Mutex::new(Vec::new()), wakes: core::sync::atomic::AtomicU64::new(0) }
            }
            pub fn new_shared() -> Arc<Self> {
                Arc::new(Self::new())
            }
            pub fn wakes(&self) -> u64 {
                self.wakes.load(core::sync::atomic::Ordering::Acquire)
            }
            pub fn register(&self) {
                let id = super::SCHEDULER.lock().current_task_id().0;
                self.register_id(id);
            }
            fn register_id(&self, id: u64) {
                let mut w = self.waiters.lock();
                if !w.contains(&id) {
                    w.push(id);
                }
            }
            pub fn unregister(&self) {
                let id = super::SCHEDULER.lock().current_task_id().0;
                self.waiters.lock().retain(|&w| w != id);
            }
            pub fn wake_all(&self) {
                self.wakes.fetch_add(1, core::sync::atomic::Ordering::AcqRel);
                let ids: Vec<u64> = core::mem::take(&mut *self.waiters.lock());
                if !ids.is_empty() {
                    crate::world::defer_wakes(ids);
                }
            }
            /// Tasks registered now (tests).
            pub fn waiters(&self) -> Vec<u64> {
                self.waiters.lock().clone()
            }
        }

        #[derive(Clone)]
        pub enum QueueRef {
            Static(&'static WaitQueue),
            Shared(Arc<WaitQueue>),
        }
        impl core::ops::Deref for QueueRef {
            type Target = WaitQueue;
            fn deref(&self) -> &WaitQueue {
                match self {
                    QueueRef::Static(q) => q,
                    QueueRef::Shared(q) => q,
                }
            }
        }

        /// *mirror* of `task/wait.rs`'s set (no deadlines objects).
        pub struct WaitSet {
            pub queues: Vec<QueueRef>,
            pub polled: bool,
        }
        impl WaitSet {
            pub fn new() -> Self {
                Self { queues: Vec::new(), polled: false }
            }
            pub fn add(&mut self, q: QueueRef) {
                self.queues.push(q);
            }
            pub fn register(&self) {
                if self.queues.is_empty() {
                    return;
                }
                let id = super::SCHEDULER.lock().current_task_id().0;
                for q in &self.queues {
                    q.register_id(id);
                }
            }
            pub fn wait(&self, deadline: Option<u64>) {
                wait(deadline);
            }
        }
        impl Drop for WaitSet {
            fn drop(&mut self) {
                if crate::world::active() {
                    for q in &self.queues {
                        q.unregister();
                    }
                }
            }
        }

        /// *mirror* of `task/wait.rs`'s `wait`.
        pub fn wait(deadline: Option<u64>) {
            if !super::is_active() {
                crate::world::NOW_NS.fetch_add(crate::world::TICK_NS, core::sync::atomic::Ordering::AcqRel);
                return;
            }
            if deadline.is_some_and(|d| crate::arch::pit::ticks() >= d) {
                return;
            }
            let sleeping = super::SCHEDULER.lock().event_wait_current(deadline);
            if sleeping {
                super::yield_now();
            }
        }
    }
}
