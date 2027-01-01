//! Host build of the hardware-independent Hydra kernel modules.
//!
//! Each module below compiles the kernel's own source file through `#[path]`,
//! laid out under the same module path the kernel uses, so `crate::` and
//! `super::` references inside those files resolve unchanged. Nothing is
//! copied: the tests in `tests/` exercise exactly the code that ships.
//!
//! Where a kernel file calls into the scheduler, fd table, ZFS client, NIC
//! or page tables, the callee is replaced by a stub from [`fake`], placed at
//! the same `crate::` path. Items marked *stub* below are those stand-ins;
//! everything else is real kernel code. Hardware drivers, interrupt and
//! paging code are left to the QEMU harness (`tools/hydra_run.py`) and the
//! Linux ABI programs in `tests/linux/`.
//!
//! Paths inside an inline `mod` block are resolved relative to a directory
//! named after that module, hence the extra `../` per nesting level.

#![allow(dead_code, unused_imports, clippy::all)]

extern crate alloc;

pub mod fake;

/// *stub* Kernel console output; discarded on the host.
#[macro_export]
macro_rules! println {
    ($($arg:tt)*) => {{
        let _ = format_args!($($arg)*);
    }};
}

/// *stub* Kernel log output; discarded on the host.
#[macro_export]
macro_rules! kprintln {
    ($($arg:tt)*) => {{
        let _ = format_args!($($arg)*);
    }};
}

pub mod arch {
    /// *stub*
    pub mod pit {
        pub use crate::fake::{clock_state, frequency_hz, now_ns, sleep_ms, tick_ns, ticks, uptime_ms};
    }
    /// *stub* Deterministic bytes instead of RDRAND.
    pub mod random {
        pub use crate::fake::random_fill as fill;
    }
    /// *stub* The kernel indexes per-CPU slots by `gs:[8]`, which a host
    /// process cannot use; the host behaves as a single CPU.
    pub mod percpu {
        pub use crate::fake::PerCpuPtr;
        /// The host behaves as CPU 0.
        pub fn cpu() -> usize {
            0
        }
    }
    /// *stub* TLB shootdown on a single CPU: the local flush only (the kernel's
    /// `smp::shootdown` returns after it when one CPU is online). Flushes go to
    /// the counting shim in `shim/x86_64`.
    pub mod smp {
        /// *stub* No kernel lock on the host.
        pub fn bkl_exit() {}
        /// *stub* (Group 13: vm.rs's fault message) No kernel lock owner on the host.
        pub fn bkl_owner() -> usize {
            0
        }
        /// *stub* No other CPU to wake on the host.
        pub fn flush_kick() {}
        /// *stub* One CPU on the host.
        pub fn online() -> usize {
            1
        }
        /// *mirror* of the kernel's CPU limit.
        pub const MAX_CPUS: usize = 16;
        /// *stub* No flush requests on the host.
        pub fn serve_tlb() {}
        pub fn shootdown(_cr3: Option<u64>, addr: Option<u64>) {
            match addr {
                Some(a) => x86_64::instructions::tlb::flush(x86_64::VirtAddr::new(a)),
                None => x86_64::instructions::tlb::flush_all(),
            }
        }
    }
    /// *stub* PCID (tagged TLB) is off on the host: CR3 is never loaded, and
    /// shootdowns are the single-CPU stub above.
    pub mod pcid {
        /// *stub* wave11 GG
        pub fn must_reload(_pml4: u64) -> bool {
            false
        }
        pub fn enabled() -> bool {
            false
        }
        /// *stub* No global pages on the host (wave 4).
        pub fn global_enabled() -> bool {
            false
        }
        pub fn load_cr3(_pml4: u64) {}
        pub fn forget(_pml4: u64) {}
        pub fn mark_remote(_cpu: usize, _pml4: u64) {}
        pub fn flush_all_ids() {}
        pub fn without_invpcid<R>(f: impl FnOnce() -> R) -> R {
            f()
        }
        pub fn summary() -> alloc::string::String {
            "PCID off (host)".into()
        }
    }
    /// *stub* The kernel's user code and data selectors.
    pub mod gdt {
        pub const USER_CS: u16 = 0x2b;
        pub const USER32_CS: u16 = 0x23;
        pub const USER_DS: u16 = 0x1b;
        // wave13 GFW: FreeBSD's layout (mirror of src/arch/gdt.rs)
        pub const FBSD_UCODE: u16 = 0x43;
        pub const FBSD_UDATA: u16 = 0x3b;
        pub const fn user_cs_ss(fbsd: bool) -> (u16, u16) {
            if fbsd { (FBSD_UCODE, FBSD_UDATA) } else { (USER_CS, USER_DS) }
        }
    }
    /// *stub* wave13 GFW: the per-CPU segment state (no segments on the host).
    pub mod segments {
        pub fn layout_fbsd() -> bool {
            false
        }
        pub fn current_selectors() -> (u16, u16, u16, u16) {
            (0, 0, 0, 0)
        }
        pub fn current_bases() -> (u64, u64) {
            (0, 0)
        }
    }
    /// *mirror* of the kernel's exception frame and FXSAVE area (the signal code builds
    /// and reads them; nothing traps on the host).
    pub mod idt {
        #[repr(C)]
        pub struct ExceptionContext {
            pub r15: u64,
            pub r14: u64,
            pub r13: u64,
            pub r12: u64,
            pub rbp: u64,
            pub rbx: u64,
            pub r11: u64,
            pub r10: u64,
            pub r9: u64,
            pub r8: u64,
            pub rdi: u64,
            pub rsi: u64,
            pub rdx: u64,
            pub rcx: u64,
            pub rax: u64,
            pub vector: u64,
            pub error_code: u64,
            pub rip: u64,
            pub cs: u64,
            pub rflags: u64,
            pub rsp: u64,
            pub ss: u64,
        }
        #[repr(C, align(16))]
        #[derive(Clone)]
        #[repr(C, align(64))]
        pub struct FpuState(pub [u8; 1024]);
        impl FpuState {
            pub fn new() -> Self {
                let mut area = [0u8; 1024];
                area[0..2].copy_from_slice(&0x037Fu16.to_le_bytes());
                area[24..28].copy_from_slice(&0x1F80u32.to_le_bytes());
                Self(area)
            }
            pub fn legacy_written(&mut self) {
                self.0[512] |= 0b011;
            }
        }
        /// *stub* The host has no XSAVE in use (FXSAVE-format signal frames).
        pub fn use_xsave() -> bool {
            false
        }
        pub fn xsave_size() -> usize {
            512
        }
        pub fn xcr0() -> u64 {
            0
        }
    }
    /// *stub*
    pub mod rtc {
        pub use crate::fake::{rtc_now as now, wall_base_ns};
        /// *stub* w26-p: never asleep on the host.
        pub fn slept_ns() -> u64 {
            0
        }
    }
    /// *stub* The kernel's move to the higher half happens at boot; on the host
    /// it never did.
    pub mod relocate {
        pub fn image_phys() -> Option<(u64, u64)> {
            None
        }
        /// *stub* wave12 GV: the late path's floor is never chosen on the host (as before wave 12).
        pub fn off_word() -> bool {
            true
        }
    }
    #[path = "../../../../src/arch/vdso.rs"]
    pub mod vdso;
    #[path = "../../../../src/arch/dmar.rs"]
    pub mod dmar;
    /// *stub*
    pub mod syscall {
        pub use crate::fake::rdmsr;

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
}

#[path = "../../../src/capability/mod.rs"]
pub mod capability;

#[path = "../../../src/compress/mod.rs"]
pub mod compress;

pub mod compat {
    pub mod linux {
        #[path = "../../../../../src/compat/linux/abac_core.rs"]
        pub mod abac_core;
        /// *stub* The kernel glue of the access-control engine: what proc.rs calls.
        pub mod abac {
            /// *stub* No console login on the host.
            pub fn console_subject() -> u32 {
                0
            }
        }
        #[path = "../../../../../src/compat/linux/bpf.rs"]
        pub mod bpf;
        #[path = "../../../../../src/compat/linux/epoll.rs"]
        pub mod epoll;

        /// *stub* The two items bpf.rs reads from the kernel's pseudo-file module.
        pub mod fs {
            pub const CGROUP_ROOT: &str = "/sys/fs/cgroup";
            pub fn proc_pid_file_text(rest: &str) -> Option<alloc::vec::Vec<u8>> {
                (rest == "self/comm").then(|| b"hydra-test\n".to_vec())
            }
        }
        #[path = "../../../../../src/compat/linux/landlock.rs"]
        pub mod landlock;
        #[path = "../../../../../src/compat/linux/memfd.rs"]
        pub mod memfd;
        #[path = "../../../../../src/compat/linux/mm.rs"]
        pub mod mm;
        #[path = "../../../../../src/compat/linux/prof.rs"]
        pub mod prof;
        #[path = "../../../../../src/compat/linux/seccomp.rs"]
        pub mod seccomp;
        /// wave16 GI: *stub* the 32-bit program path (`src/compat/linux/ia32`, kernel only): no
        /// task here runs a 32-bit program.
        pub mod ia32 {
            pub fn is_current() -> bool {
                false
            }
            pub mod signal {
                pub fn build(_regs: &mut crate::compat::linux::proc_real::UserRegs, _fpu: &crate::arch::idt::FpuState, _sig: u32, _act: &crate::compat::linux::proc_real::SigAction, _old_mask: u64) -> bool {
                    false
                }
            }
        }

        /// *stub*
        pub mod ptrace {
            //! *stub* Nothing is traced on the host: every hook is a no-op.
            pub fn is_traced(_tid: u64) -> bool {
                false
            }
            pub fn interrupt_pending() -> bool {
                false
            }
            pub fn interrupt_stop<F>(_frame: &mut F, _fpu: *mut crate::arch::idt::FpuState, _orig: u64) {}
            pub fn signal_stop<F>(_frame: &mut F, _fpu: *mut crate::arch::idt::FpuState, _orig: u64, _sig: u32, _info: &[u8; 128]) -> u32 {
                0
            }
            pub fn group_stop<F>(_frame: &mut F, _fpu: *mut crate::arch::idt::FpuState, _orig: u64, _sig: u32) {}
            pub fn sigreturn_exit<F>(_frame: &mut F, _fpu: *mut crate::arch::idt::FpuState) {}
            pub fn on_sigcont(_tgid: u64) {}
            pub fn on_thread_exit(_tgid: u64, _tid: u64, _status: i32, _parent: u64) -> Option<u64> {
                None
            }
            pub fn on_tracer_exit(_pid: u64) -> alloc::vec::Vec<(u64, u64)> {
                alloc::vec::Vec::new()
            }
            pub fn wait_report(_me: u64, _sel: i64, _keep: bool) -> Option<(u64, i32)> {
                None
            }
            pub fn has_tracee(_me: u64, _sel: i64) -> bool {
                false
            }
            pub use crate::fake::seccomp_stop;
        }
        #[path = "../../../../../src/compat/linux/sysv.rs"]
        pub mod sysv;
        #[path = "../../../../../src/compat/linux/types.rs"]
        pub mod types;

        #[path = "../../../../../src/compat/linux/userfaultfd.rs"]
        pub mod userfaultfd;
        #[path = "../../../../../src/compat/linux/futex.rs"]
        pub mod futex;
        /// *stub* System call tracing switch (`linux trace`).
        pub static TRACE_SYSCALLS: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);
        /// *stub* Identity caches of the system call fast path (none on the host).
        pub fn ident_changed() {}

        /// *stub* Per-process hooks the process table calls at exit; nothing to forget on
        /// the host.
        pub mod ptimer {
            pub const SI_TIMER: i32 = -2;
            pub fn forget_process(_pid: u64) {}
        }
        /// *stub*
        pub mod misc {
            pub fn forget_process(_pid: u64) {}
        }
        /// *stub*
        pub mod aio {
            pub fn forget_process(_pid: u64) {}
        }
        /// *stub*
        pub mod locks {
            pub fn process_exited(_pid: u64) {}
        }
        /// *stub*
        pub mod limits {
            pub fn on_exit(_pid: u64) {}
        }
        /// *stub* No process accounting on the host.
        pub mod admin {
            pub fn acct_on() -> bool {
                false
            }
            pub fn on_exit(_pid: u64, _ppid: u64, _start: u64, _status: i32, _cpu_ticks: u64, _faults: u64) {}
        }
        /// *stub* No perf events on the host.
        pub mod perf {
            pub fn own_ticks(_tgid: u64) -> (u64, u64) {
                (0, 0)
            }
            pub fn active() -> bool {
                false
            }
            pub fn exited(_pid: u64, _ancestors: &[u64]) {}
        }
        /// *stub*
        pub mod mount {
            pub fn forget_thread(_tid: u64) {}
        }

        /// The real signal and process-table code. (`proc` below stays a stub: the other
        /// modules' tests record the signals they send through it.)
        #[path = "../../../../../src/compat/linux/proc.rs"]
        pub mod proc_real;

        /// *stub* Only `install`, the call `SO_PEERPIDFD` makes.
        pub mod pidfd {
            /// *stub* Woken when a process exits (waits never sleep on the host).
            pub static EXIT_WQ: crate::task::wait::WaitQueue = crate::task::wait::WaitQueue::new();
            /// *stub* No pidfd descriptors on the host.
            pub fn pid_of(_fd: u64) -> Result<u64, i64> {
                Err(-9) // EBADF
            }
            /// Not supported on the host: no `PidFd` descriptor variant.
            pub fn install(_pid: u64, _nonblock: bool) -> i64 {
                -38 // ENOSYS
            }
        }

        /// *stub* The kernel's `CharDevice` trait, cut down to the methods the
        /// code under test calls or implements. The real `chardev.rs` pulls in
        /// most of the Linux layer (DRM, FUSE, io_uring, BPF...).
        pub mod chardev {
            use alloc::string::String;
            use alloc::sync::Arc;

            use crate::memory::vm::MappedObject;
            use crate::task::wait::WaitSet;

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
                /// Edge count for edge-triggered epoll (linux-server objects, wave 4).
                fn edges(&self) -> Option<u64> {
                    None
                }
                fn mmap_object(&self) -> Result<Arc<dyn MappedObject>, i64> {
                    Err(-19)
                }
                fn mmap_object_at(&self, _pgoff: u64) -> Result<Arc<dyn MappedObject>, i64> {
                    self.mmap_object()
                }
                fn set_nonblock(&self, on: bool);
                fn nonblock(&self) -> bool;
                fn stat(&self) -> crate::compat::linux::types::LinuxStat {
                    crate::compat::linux::types::LinuxStat::default()
                }
                fn deliver_notification(&self, _data: &[u8]) -> bool {
                    false
                }
                /// *stub* (Group 13) No linux-server objects on the host.
                fn as_server(&self) -> Option<&crate::lx::obj::ServerObject> {
                    None
                }
                fn as_landlock(&self) -> Option<&crate::compat::linux::landlock::Ruleset> {
                    None
                }
            }
        }

        /// *stub*
        pub mod proc {
            pub use crate::fake::{current_ids, die_by_signal, force_seccomp_sigsys, seccomp_kill_thread, Process, PROCS};
            pub fn sigkill_pending() -> bool {
                crate::fake::SIGKILL_PENDING.get()
            }
            /// Verbatim from the kernel.
            pub fn in_supplementary_groups(gid: u32) -> bool {
                let (_, pid) = current_ids();
                PROCS.lock().get(&pid).map_or(false, |p| p.groups.contains(&gid))
            }
            pub fn process_exists(pid: u64) -> bool {
                PROCS.lock().contains_key(&pid)
            }
            /// Records the signal in `fake::POSTED` instead of delivering it.
            pub fn post_with_info(pid: u64, sig: u32, code: i32, spid: u32, suid: u32, value: u64) -> bool {
                crate::fake::POSTED.with_borrow_mut(|v| v.push((pid, sig, code, spid, suid, value)));
                process_exists(pid)
            }
            pub const ERESTARTSYS: i64 = -512;
            pub fn signal_pending() -> bool {
                crate::fake::SIGNAL_PENDING.get()
            }
            pub const SIGPIPE: u32 = 13;
            /// Records the signal in `fake::POSTED` (with code 0) instead of delivering it.
            pub fn post_thread(pid: u64, _tid: u64, sig: u32) -> bool {
                crate::fake::POSTED.with_borrow_mut(|v| v.push((pid, sig, 0, 0, 0, 0)));
                process_exists(pid)
            }
        }

        /// *stub*
        pub mod ns {
            /// *stub* A process's namespaces: only the PID namespace chain the process
            /// table reads (always the initial namespace on the host).
            #[derive(Clone, Default)]
            pub struct Ns {
                pub pid_inits: alloc::vec::Vec<u64>,
                /// The mount namespace (wave 7, Group 7-3: exits tell vfs-server).
                pub mnt: u64,
                /// wave13 GFX: the network namespace (exits tell lx-net).
                pub net: u64,
            }
            /// *stub* vfs-server's namespace notes (wave 7, Group 7-3): nothing on the host.
            pub fn note_mntns(_new: u64, _from: u64) {}
            /// *stub* wave13 GFX: lx-net's namespace notes: nothing on the host.
            pub fn note_netns_gone(_ns: u64) {}
            /// *stub* w26-k: a thread's own network namespace goes (none on the host).
            pub fn thread_gone(_tid: u64) {}
            /// *stub* w26-k: whether something besides processes holds network namespace `net`.
            pub fn net_held_extra(_net: u64) -> bool {
                false
            }
            impl Ns {
                pub fn for_child(&self, _child: u64) -> Ns {
                    self.clone()
                }
            }
            pub fn ipc_ns() -> u64 {
                crate::fake::IPC_NS.get()
            }
        }

        /// *stub* Only the user-memory copy helpers, written exactly like the
        /// kernel's: with no current `Mm`, user pointers are host pointers.
        pub mod vfs {
            const EFAULT: i64 = -14;

            /// *mirror* of the kernel's credential snapshot.
            pub(crate) struct Creds {
                pub uid: u32,
                pub gid: u32,
                pub euid: u32,
                pub egid: u32,
            }
            /// The current fake task's ids (root when there is none), as the kernel's.
            pub(crate) fn creds() -> Creds {
                crate::task::with_current_task_mut(|t| Creds { uid: t.uid, gid: t.gid, euid: t.euid, egid: t.egid })
                    .unwrap_or(Creds { uid: 0, gid: 0, euid: 0, egid: 0 })
            }
            /// Socket names in the file system are not supported on the host: binding or
            /// connecting to a path fails as if the directory were missing.
            pub(crate) fn socket_key(_path: &[u8]) -> Result<alloc::vec::Vec<u8>, i64> {
                Err(-2) // ENOENT
            }
            /// Verbatim from the kernel.
            pub(crate) fn socket_ino_key(ino: u64) -> alloc::vec::Vec<u8> {
                alloc::format!("ino:{}", ino).into_bytes()
            }
            pub(crate) fn make_socket_node(_path: &[u8]) -> Result<(u64, u64), i64> {
                Err(-2) // ENOENT
            }
            pub(crate) fn path_exists(_path: &[u8]) -> bool {
                false
            }
            /// *stub* (Group 13) No socket nodes on the host.
            pub(crate) fn socket_node_for_connect(_path: &[u8]) -> Result<(u64, u64), i64> {
                Err(-2) // ENOENT
            }
            /// *stub* (Group 13)
            pub(crate) fn unlink_socket_node(_path: &[u8]) {}
            pub(crate) fn copy_out(ptr: u64, data: &[u8]) -> Result<(), i64> {
                if ptr == 0 || !crate::memory::vm::prefault_current(ptr, data.len() as u64, true) {
                    return Err(EFAULT);
                }
                unsafe { core::ptr::copy_nonoverlapping(data.as_ptr(), ptr as *mut u8, data.len()) };
                Ok(())
            }
            /// Verbatim from the kernel.
            pub(crate) fn user_cstr(ptr: u64) -> Result<alloc::vec::Vec<u8>, i64> {
                if ptr == 0 {
                    return Err(EFAULT);
                }
                let mut out = alloc::vec::Vec::new();
                let mut addr = ptr;
                loop {
                    let page_end = (addr | 0xFFF) + 1;
                    if !crate::memory::vm::prefault_current(addr, page_end - addr, false) {
                        return Err(EFAULT);
                    }
                    while addr < page_end {
                        let b = unsafe { *(addr as *const u8) };
                        if b == 0 {
                            return Ok(out);
                        }
                        out.push(b);
                        if out.len() >= 4096 {
                            return Err(-36); // ENAMETOOLONG
                        }
                        addr += 1;
                    }
                }
            }
            /// Verbatim from the kernel.
            pub(crate) fn user_path(ptr: u64) -> Result<alloc::vec::Vec<u8>, i64> {
                let p = user_cstr(ptr)?;
                if p.is_empty() {
                    return Err(-2); // ENOENT
                }
                Ok(p)
            }
            /// Path lookup goes straight to the (fake) ZFS client; the real one
            /// also handles mount namespaces and /proc/<pid>/root.
            pub(crate) fn resolve(base: u64, path: &[u8], follow: bool) -> Result<u64, i64> {
                crate::fake::ZfsClient::resolve(base, path, follow)
            }
            /// Plain path join (the real one also maps proc/devpts mounts).
            pub(crate) fn join_path(base: &str, path: &[u8]) -> alloc::string::String {
                let p = alloc::string::String::from_utf8_lossy(path);
                if p.starts_with('/') {
                    p.into_owned()
                } else {
                    alloc::format!("{}/{}", base.trim_end_matches('/'), p)
                }
            }
            pub(crate) fn copy_in(ptr: u64, len: usize) -> Result<alloc::vec::Vec<u8>, i64> {
                if ptr == 0 || !crate::memory::vm::prefault_current(ptr, len as u64, false) {
                    return Err(EFAULT);
                }
                let mut v = alloc::vec![0u8; len];
                unsafe { core::ptr::copy_nonoverlapping(ptr as *const u8, v.as_mut_ptr(), len) };
                Ok(v)
            }
        }
    }
}

pub mod fs {
    /// wave9 GM: *stub* of `src/fs/tmem.rs`
    pub mod tmem {
        include!("../../tmem_stub.rs");
        include!("../../tmem_stub_map.rs");
    }
    /// *stub*: boot-volume files (`src/fs/bootfs.rs`)
    pub mod bootfs {
        pub use crate::fake::read_boot_file;
    }

    #[path = "../../../../src/fs/pipe.rs"]
    pub mod pipe;

    #[path = "../../../../src/fs/gpt.rs"]
    pub mod gpt;

    /// *stub* The kernel's descriptor enum has many more variants; these are
    /// the ones the code under test matches on, with the fields it reads.
    #[derive(Clone)]
    pub enum FileDescriptor {
        MemFd { memfd: alloc::sync::Arc<spin::Mutex<crate::compat::linux::memfd::MemFd>>, flags: u32 },
        Vnode(alloc::sync::Arc<spin::Mutex<crate::fake::Vnode>>),
        File { path: alloc::string::String, readable: bool, writable: bool },
        Device(alloc::sync::Arc<dyn crate::compat::linux::chardev::CharDevice>),
        PipeRead(alloc::sync::Arc<spin::Mutex<crate::fs::pipe::PipeBuffer>>),
        PipeWrite(alloc::sync::Arc<spin::Mutex<crate::fs::pipe::PipeBuffer>>),
    }

    impl FileDescriptor {
        /// *mirror* of the kernel's `FileDescriptor::object_id` for these variants.
        pub fn object_id(&self) -> usize {
            fn of<T: ?Sized>(a: &alloc::sync::Arc<T>) -> usize {
                alloc::sync::Arc::as_ptr(a) as *const u8 as usize
            }
            match self {
                FileDescriptor::MemFd { memfd, .. } => of(memfd),
                FileDescriptor::Vnode(a) => of(a),
                FileDescriptor::File { path, .. } => path.as_ptr() as usize,
                FileDescriptor::Device(a) => of(a),
                FileDescriptor::PipeRead(a) | FileDescriptor::PipeWrite(a) => of(a),
            }
        }
    }

    /// *stub*
    pub mod client {
        pub use crate::fake::{FileStat, ZfsClient};
        /// *stub* (never called: `with_server` fails first)
        pub fn resolve_parent_in(
            _s: &mut crate::fs::zfs::ZfsServer,
            _root: u64,
            _base: u64,
            _path: &[u8],
        ) -> Result<(u64, alloc::vec::Vec<u8>), i64> {
            Err(-5)
        }
    }
    pub use client::ZfsClient;

    pub mod zfs {
        include!("../../linger_stub.rs"); // wave22 22-C
        /// *stub* No pool on the host: the server is never reached.
        pub struct ZfsServer;
        impl ZfsServer {
            pub fn unlink(&mut self, _dir: u64, _name: &[u8]) -> Result<(), i64> {
                Err(-5)
            }
            pub fn mknod(&mut self, _dir: u64, _name: &[u8], _mode: u32, _rdev: u64, _uid: u32, _gid: u32) -> Result<u64, i64> {
                Err(-5)
            }
        }
        /// *stub* Fails with `EIO`, as the kernel's does before the pool is mounted.
        pub fn with_server<R>(_f: impl FnOnce(&mut ZfsServer) -> Result<R, i64>) -> Result<R, i64> {
            Err(-5)
        }
        #[path = "../../../../../src/fs/zfs/fsproto.rs"]
        pub mod fsproto;
        #[path = "../../../../../src/fs/zfs/types.rs"]
        pub mod types;
    }
}

pub mod ipc {
    #[path = "../../../../src/ipc/message.rs"]
    pub mod message;
    #[path = "../../../../src/ipc/protocol.rs"]
    pub mod protocol;
}

/// The personality hook (wave 5, `src/personality`): its pure tables, and no other
/// personality's signal frames on the host.
pub mod personality {
    #[path = "../../../../src/personality/abi.rs"]
    pub mod abi;
    /// *stub* (wave12 GFN) The kqueue hooks of `fd.rs` and `proc.rs`: no kqueues here.
    pub mod fbsd_kq {
        pub fn fork_kqueue<T>(_d: &T) -> Option<Option<T>> {
        None
    }
    pub fn is_kqueue<T>(_d: &T) -> bool {
            false
        }
        pub fn count_signal(_pid: u64, _sig: u32) {}
        pub fn on_exit(_pid: u64, _status: i32) {}
        // wave13 FC: EVFILT_PROC NOTE_FORK/NOTE_EXEC hooks
        pub fn on_fork(_parent: u64, _child: u64) {}
        pub fn on_exec(_pid: u64) {}
    pub fn on_close(_fd: usize, _id: usize) {}
    }
    /// *stub* wave13 GFX: jails (none on the host).
    /// *stub* (wave15 GN) The macOS thread tables: nothing kept here.
    pub mod mac_thread {
        pub fn on_exit(_pid: u64) {}
    }
    /// *stub* (wave15 GO) The macOS workqueues: none here.
    pub mod mac_workq {
        pub fn on_exit(_pid: u64) {}
        pub fn thread_gone(_pid: u64, _tid: u64) {}
    }
    pub mod fbsd_jail {
        pub fn holds_net(_ns: u64) -> bool {
            false
        }
    }
    /// *stub* A frame builder of another personality.
    pub type FrameFn = fn(&mut crate::compat::linux::proc_real::UserRegs, &crate::arch::idt::FpuState, u32, &crate::compat::linux::proc_real::SigAction, u64, u16) -> bool;
    /// *stub* Host tasks are Linux tasks: Linux's frame.
    pub fn frame_builder() -> Option<FrameFn> {
        None
    }
    /// *stub* (wave15 GM) Host tasks are Linux tasks: their frames leave by the normal path.
    pub fn leave_signal_frame(_: &crate::compat::linux::proc_real::UserRegs, _: &crate::arch::idt::FpuState, _: u16) {}
    /// *mirror* of the kernel's check (without its log line).
    pub fn interp_agrees(pers: crate::task::TaskPersonality, interp_head: &[u8], _interp: &str) -> bool {
        let k = abi::classify(interp_head);
        match pers {
            crate::task::TaskPersonality::FreeBsd => k == abi::Kind::FreeBsd,
            _ => k == abi::Kind::Linux,
        }
    }
}

/// *stub* The forwarding to the ring-3 Linux server (wave 3, `src/lx`): the process
/// events it is told about go nowhere on the host.
pub mod lx {
    /// w31-s: *stub* of the key service's thread-keyring notice (`src/lx/sec.rs`)
    pub mod sec {
        pub fn thread_gone(_tid: u64, _tgid: u64) {}
    }
    pub mod pcache {
        include!("../../pcache_stub.rs"); // wave22 22-C
    }
    /// wave17 G17-A: the process view's core, and the host stand-in for its kernel adapter.
    #[path = "../../../../src/lx/procview.rs"]
    pub mod procview;
    #[path = "../../../host-w17-a/src/host_adapter.rs"]
    pub mod procview_kernel;
    // wave10 G8-2 begin: *stub* System V shared memory in lx-ipc (`src/lx/shm.rs`, its table
    // tested in host-w10-82): never active on the host (the in-kernel copy answers)
    pub mod shm {
        pub fn active() -> bool {
            false
        }
        pub fn shmat(_id: i32, _addr: u64, _flags: u64) -> i64 {
            -38
        }
        pub fn shmdt(_addr: u64) -> i64 {
            -38
        }
        pub fn on_fork(_parent: u64, _child: u64) {}
        pub fn forget(_pid: u64) {}
        pub fn after_unmap(_start: u64, _end: u64) {}
    }
    // wave10 G8-2 end
    // wave9 G7a begin: *stub* the process-identity primitives (`src/lx/proc.rs`, tested in
    // host-t29) over the real process table; the real rules
    /// *stub* wave13 GKW `lx::magic`: nothing kept per thread on the host.
    pub mod magic {
        pub fn forget_thread(_tid: u64) {}
        pub fn on_fork(_parent: u64, _child: u64) {}
    }
    pub mod proc {
        use crate::compat::linux::proc_real::PROCS;
        use alloc::vec::Vec;
        #[path = "../../../../../src/lx/proc_rules.rs"]
        pub mod rules;
        /// *stub* wave11 GD: the executable's file name as `comm`.
        pub fn comm_or_exe(_tid: u64, exe: &str) -> [u8; 16] {
            let mut out = [0u8; 16];
            let name = exe.rsplit('/').next().unwrap_or("").as_bytes();
            let n = name.len().min(15);
            out[..n].copy_from_slice(&name[..n]);
            out
        }
        /// *stub* wave10 G7b-1: lx-proc's prctl records (none on the host).
        pub fn attrs_on_exit(_tgid: u64) {}
        /// *stub* wave13 FC: no subreapers on the host (orphans go to init).
        pub struct ProcAttrs {
            pub subreaper: bool,
        }
        pub fn proc_attrs(_tgid: u64) -> ProcAttrs {
            ProcAttrs { subreaper: false }
        }
        pub fn clear_approval(_tid: u64) {}
        pub fn attrs_on_fork(_parent_tid: u64, _parent: u64, _child: u64) {}
        pub fn attrs_on_exec(_tid: u64, _tgid: u64) {}
        /// *stub* wave10 G7b-2.
        pub fn attrs_exec_secure(_tgid: u64) {}
        /// *mirror* of the kernel's.
        #[derive(Clone, Copy, Debug, PartialEq, Eq)]
        pub struct Pgrp {
            pub pid: u64,
            pub ppid: u64,
            pub pgid: u64,
            pub sid: u64,
            pub zombie: bool,
        }
        pub fn task_pgrp(pid: u64) -> Option<Pgrp> {
            PROCS.lock().get(&pid).map(|p| Pgrp { pid: p.pid, ppid: p.ppid, pgid: p.pgid, sid: p.sid, zombie: p.zombie })
        }
        /// As the kernel's (one hold of the table for the rule and the change).
        pub fn task_pgrp_update(pid: u64, rule: impl FnOnce(Option<Pgrp>, &dyn Fn(u64, u64) -> bool) -> Result<(u64, bool), i64>) -> Result<u64, i64> {
            let mut procs = PROCS.lock();
            let me = procs.get(&pid).map(|p| Pgrp { pid: p.pid, ppid: p.ppid, pgid: p.pgid, sid: p.sid, zombie: p.zombie });
            let (pgid, new_session) = {
                let table = &*procs;
                rule(me, &|g, except| table.values().any(|p| p.pgid == g && p.pid != except))?
            };
            let p = procs.get_mut(&pid).ok_or(-3)?;
            p.pgid = pgid;
            if new_session {
                p.sid = pid;
            }
            Ok(pgid)
        }
        pub fn task_pgrp_set(pid: u64, pgid: u64, new_session: bool) -> bool {
            match PROCS.lock().get_mut(&pid) {
                Some(p) => {
                    p.pgid = pgid;
                    if new_session {
                        p.sid = pid;
                    }
                    true
                }
                None => false,
            }
        }
        pub fn pgrp_members(pgid: u64, sid: Option<u64>) -> Vec<u64> {
            PROCS.lock().values().filter(|p| p.pgid == pgid && !p.zombie && sid.map_or(true, |s| p.sid == s)).map(|p| p.pid).collect()
        }
        pub fn pgrp_used(pgid: u64, except: u64) -> bool {
            PROCS.lock().values().any(|p| p.pgid == pgid && p.pid != except)
        }
        pub fn pgrp_signal(pgid: u64, sid: Option<u64>, sig: u32) -> usize {
            let m = pgrp_members(pgid, sid);
            for &pid in &m {
                crate::compat::linux::proc_real::post_process(pid, sig);
            }
            m.len()
        }
    }
    // wave9 G7a end
    // wave8 GX2 begin: *stub* the desktop set (`src/lx/desktop.rs`)
    pub mod desktop {
        pub fn inherit(_parent: u64, _child: u64) {}
        pub fn mark(_pid: u64) {}
        pub fn root_started(_pid: u64) {}
        pub fn expect_root() {}
        pub fn cancel_root() {}
    }
    // wave8 GX2 end
    // wave6 G21: the restart decisions (classes, ladder, idempotent marks)
    #[path = "../../../../src/lx/restart_policy.rs"]
    pub mod restart_policy;
    /// *stub* A notification for the Linux server.
    pub fn note(_kind: u64, _a: u64, _b: u64, _c: u64) {}
    /// *stub* No forwarding on the host.
    pub fn summary() -> alloc::string::String {
        alloc::string::String::new()
    }
    /// *stub* wave7 G7-7: the `[prof] vfs:` and `[prof] execve` lines.
    pub mod fileh {
        // wave9 G9-C: *stub* the prof line of calls by number
        pub fn kernel_by_nr(_n: usize) -> alloc::string::String {
            alloc::string::String::new()
        }
        /// *stub* wave24 24-O: the stale-open line.
        pub fn stale_summary() -> alloc::string::String {
            alloc::string::String::new()
        }
        pub fn summary() -> alloc::string::String {
            alloc::string::String::new()
        }
    }
    /// *stub* See [`fileh`].
    pub mod xexec {
        pub fn summary() -> alloc::string::String {
            alloc::string::String::new()
        }
    }
    /// *stub* (Group 13) No server objects on the host: nothing is forwarded.
    pub fn call_obj(_nr: u64, _args: [u64; 6], _dev: &alloc::sync::Arc<dyn crate::compat::linux::chardev::CharDevice>) -> i64 {
        -9 // EBADF
    }
    /// *stub* (Group 13)
    pub fn call_obj_ino(_nr: u64, _args: [u64; 6], _dev: &alloc::sync::Arc<dyn crate::compat::linux::chardev::CharDevice>, _ino: u64) -> i64 {
        -9 // EBADF
    }
    /// *stub* (w26-n review 1)
    pub fn call_obj_node(_nr: u64, _args: [u64; 6], _dev: &alloc::sync::Arc<dyn crate::compat::linux::chardev::CharDevice>, _ino: u64, _gen: u64) -> i64 {
        -9 // EBADF
    }
    /// *stub* (Group 13) Step 4's descriptors are the kernel's on the host.
    pub fn step4() -> bool {
        false
    }
    /// *stub* (wave 6, Group 23) No server objects on the host, so no service memory.
    pub mod mem {
        /// *stub* An mmap of a server object (none exist on the host).
        pub fn server_mmap(
            _dev: &alloc::sync::Arc<dyn crate::compat::linux::chardev::CharDevice>,
            _args: [u64; 6],
        ) -> Result<(alloc::sync::Arc<dyn crate::memory::vm::MappedObject>, i64, u64), i64> {
            Err(-19) // ENODEV
        }
    }
    /// *stub* (Group 13)
    pub mod obj {
        /// *stub* A linux-server object (none exist on the host).
        pub struct ServerObject;
        impl ServerObject {
            /// *stub*
            pub fn kind(&self) -> u32 {
                0
            }
            /// *stub*
            pub fn tag(&self) -> u64 {
                0
            }
        }
    }
}

pub mod memory {
    #[path = "../../../../src/memory/frame_allocator.rs"]
    pub mod frame_allocator;

    #[path = "../../../../src/memory/vm.rs"]
    pub mod vm;

    /// *stub*
    pub mod paging {
        pub use crate::fake::{make_user_accessible, AddressSpace};
        /// The kernel's own address space does not exist on the host.
        pub static KERNEL_SPACE: spin::Mutex<Option<AddressSpace>> = spin::Mutex::new(None);
    }
}

pub mod net {
    // The packet formats moved with the protocols into net-server (Ring 3)
    #[path = "../../../../userland/drivers/net-server/src/net/dns.rs"]
    pub mod dns;
    #[path = "../../../../userland/drivers/net-server/src/net/arp.rs"]
    pub mod arp;
    #[path = "../../../../userland/drivers/net-server/src/net/dhcp.rs"]
    pub mod dhcp;
    #[path = "../../../../userland/drivers/net-server/src/net/ethernet.rs"]
    pub mod ethernet;
    #[path = "../../../../userland/drivers/net-server/src/net/icmp.rs"]
    pub mod icmp;
    #[path = "../../../../userland/drivers/net-server/src/net/ipv4.rs"]
    pub mod ipv4;
    #[path = "../../../../userland/drivers/net-server/src/net/tcp.rs"]
    pub mod tcp;
    #[path = "../../../../userland/drivers/net-server/src/net/udp.rs"]
    pub mod udp;
}

pub mod pkg {
    #[path = "../../../../src/pkg/ar.rs"]
    pub mod ar;
    #[path = "../../../../src/pkg/tar.rs"]
    pub mod tar;
}

pub mod shell {
    //! The console shell's pure parts, now in the ring-3 `hydra-shell` (wave 2, group 4):
    //! the argument parsers and the command-history ring, moved there unchanged.
    #[path = "../../../../userland/drivers/hydra-shell/src/parse.rs"]
    pub mod command;
    #[path = "../../../../userland/drivers/hydra-shell/src/history.rs"]
    pub mod history;
}

pub mod task {
    /// *stub* (w27-c: proc.rs's signal state of a retired thread) Never retired here.
    pub fn current_retired() -> bool {
        false
    }
    /// *stub* (Group 13: vm.rs's fault message) The running thread (none on the host).
    pub static CURRENT_TID: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);
    #[path = "../../../../src/task/elf.rs"]
    pub mod elf;
    #[path = "../../../../src/task/exec.rs"]
    pub mod exec;

    /// *stub*
    pub mod scheduler {
        pub const DEFAULT_STACK_SIZE: usize = 65536;
        pub static MAX_KSTACK_USE: core::sync::atomic::AtomicUsize = core::sync::atomic::AtomicUsize::new(0);
    }
    /// *stub*
    pub use crate::fake::wait;
    /// *stub*
    pub mod tcb {
        pub use crate::fake::Caps;
    }
    /// *mirror* of `src/task/tcb.rs`'s personalities.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum TaskPersonality {
        Hydra,
        Linux,
        FreeBsd,
        MacOs,
    }
    impl TaskPersonality {
        /// *mirror*
        pub fn as_str(&self) -> &'static str {
            match self {
                TaskPersonality::Hydra => "Hydra",
                TaskPersonality::Linux => "Linux",
                TaskPersonality::FreeBsd => "FreeBSD",
                TaskPersonality::MacOs => "macOS",
            }
        }
    }
    /// *stub* The fake clock moves instead (nothing sleeps on the host).
    pub fn sleep_ticks(ticks: u64) {
        crate::fake::TICKS.set(crate::fake::TICKS.get() + ticks);
    }
    /// *stub* A thread group's exit ends the test with a panic it can catch.
    pub fn exit() -> ! {
        panic!("exit")
    }

    pub fn exit_group() -> ! {
        panic!("exit_group")
    }
    /// *stub*
    pub use crate::fake::{is_task_alive, with_current_fds_mut, with_current_task_mut, Task, TaskId, SCHEDULER};
}

pub mod video {
    #[path = "../../../../src/video/font.rs"]
    pub mod font;
}

/// wave6 G21: hydra-rt's kept-state format (plain `core`).
#[path = "../../../userland/drivers/hydra-rt/src/kept.rs"]
pub mod kept;

// w18-d: the kernel's lock whose waiters give up the kernel lock (Mm, FdTable, OpenFile)
pub mod sync {
    #[path = "../../../../src/sync/ylock.rs"]
    pub mod ylock;
    pub use ylock::{YieldGuard, YieldLock};
}
