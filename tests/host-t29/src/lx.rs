//! *stub* `crate::lx`: the forwarding to the ring-3 Linux server. Notes and calls are
//! recorded; nothing is forwarded.

use crate::arch::syscall::SyscallFrame;

pub mod pcache {
    include!("../../pcache_stub.rs"); // wave22 22-C
}

/// *stub* A notification for the Linux server (recorded).
// wave8 GX2 begin: *stub* the desktop set (`src/lx/desktop.rs`)
// wave10 G8-2 begin: *stub* System V shared memory's attachments (`src/lx/shm.rs`)
pub mod shm {
    pub fn after_unmap(_start: u64, _end: u64) {}
}
// wave10 G8-2 end
pub mod desktop {
    pub fn inherit(_parent: u64, _child: u64) {}
    pub fn mark(_pid: u64) {}
    pub fn root_started(_pid: u64) {}
    pub fn expect_root() {}
    pub fn cancel_root() {}
}
// wave8 GX2 end
pub fn note(kind: u64, a: u64, b: u64, c: u64) {
    crate::fake::rec(alloc::format!("lx::note({kind},{a},{b},{c})"));
}
/// *stub* Nothing is forwarded unless a test sets `fake::LX_FORWARD`.
pub fn forward(frame: &SyscallFrame) -> Option<i64> {
    crate::fake::LX_FORWARD.with_borrow(|m| m.get(&frame.rax).copied())
}
pub fn call_plain(nr: u64, args: [u64; 6]) -> i64 {
    crate::fake::rec(alloc::format!("lx::call_plain({nr},{:?})", args));
    crate::fake::ret("lx::call_plain")
}
/// *stub* wave10 G10-C: lx-ipc can take calls (a clone's pidfd), unless a test says not.
pub fn ipc_usable() -> bool {
    crate::fake::ret("lx::ipc_usable") == 0
}
pub fn summary() -> alloc::string::String {
    alloc::string::String::new()
}
pub mod mem {
    pub fn server_mmap(
        _dev: &alloc::sync::Arc<dyn crate::compat::linux::chardev::CharDevice>,
        _args: [u64; 6],
    ) -> Result<(alloc::sync::Arc<dyn crate::memory::vm::MappedObject>, i64, u64), i64> {
        Err(-19) // ENODEV
    }
}
pub mod obj {
    /// *stub* (w28-v) the kind of the server object at a descriptor: none.
    pub fn current_kind(_fd: u64) -> Option<u32> {
        None
    }
    pub struct ServerObject;
    impl ServerObject {
        pub fn kind(&self) -> u32 {
            0
        }
        pub fn tag(&self) -> u64 {
            0
        }
    }
}
/// *stub* `crate::lx::svc` (wave 7, Group 7-3's namespace notes ask who hosts vfs-server):
/// nothing hosts anything, unless a test sets `fake::set_ret("lx::vfs_host", host)` (then
/// vfs-server, endpoint 0x2D, hosts the file service on that host).
pub mod svc {
    pub fn host_of(_svc: crate::ipc::protocol::SvcId) -> crate::ipc::protocol::SvcId {
        crate::fake::ret("lx::vfs_host") as crate::ipc::protocol::SvcId
    }
    pub fn endpoint_of(_svc: crate::ipc::protocol::SvcId) -> u32 {
        if crate::fake::ret("lx::vfs_host") != 0 { crate::ipc::protocol::ENDPOINT_VFS_SERVER } else { 0 }
    }
}
/// *stub* A notification for one host (recorded).
pub fn note_to(h: crate::ipc::protocol::SvcId, kind: u64, a: u64, b: u64, c: u64) {
    crate::fake::rec(alloc::format!("lx::note_to({h},{kind},{a},{b},{c})"));
}

/// wave7 G7-5: `crate::lx::xexec`: the real plan type (`xplan.rs`); the front half answers
/// what a test put in `fake::EXEC_FRONT` (recorded).
#[path = "../../../src/lx/xplan.rs"]
pub mod xplan;
/// w25-s: compat/linux/extra.rs's `uts_write` uses the pure rule.
#[path = "../../../src/lx/uts_rules.rs"]
pub mod uts_rules;
pub mod xexec {
    pub use super::xplan::{decode_plan, ExecPlan};
    pub fn front(dirfd: i64, path: &[u8], flags: u64) -> Option<Result<ExecPlan, i64>> {
        crate::fake::rec(alloc::format!("xexec::front({dirfd},{},{flags})", alloc::string::String::from_utf8_lossy(path)));
        crate::fake::EXEC_FRONT.with_borrow(|m| m.clone())
    }
    /// *stub* wave7 G7-7: the `[prof] execve` line.
    pub fn summary() -> alloc::string::String {
        alloc::string::String::new()
    }
}
/// *stub* wave7 G7-7: the `[prof] vfs:` line.
pub mod fileh {
    pub fn summary() -> alloc::string::String {
        alloc::string::String::new()
    }
    /// *stub* wave24 24-O: the stale-open line.
    pub fn stale_summary() -> alloc::string::String {
        alloc::string::String::new()
    }
    /// *stub* wave24 24-O: opens made again / given up.
    pub static STALE_RETRIES: [core::sync::atomic::AtomicU64; 2] = [const { core::sync::atomic::AtomicU64::new(0) }; 2];
    /// *stub* wave9 G9-C: the prof line of calls by number.
    pub fn kernel_by_nr(_n: usize) -> alloc::string::String {
        alloc::string::String::new()
    }
}

// wave9 G7a: the kernel's process-identity primitives, compiled for real
#[path = "../../../src/lx/proc.rs"]
pub mod proc;
/// wave17 G17-A: the process view: its core and its kernel adapter, both real (the
/// process table here is the real one).
#[path = "../../../src/lx/procview.rs"]
pub mod procview;
#[path = "../../../src/lx/procview_kernel.rs"]
pub mod procview_kernel;
/// *stub* No per-CPU identity cache on the host: the view is computed from the table.
pub(crate) fn cached_view() -> Option<procview::ProcView> {
    None
}
/// *stub* wave17 G17-A review: no identity cache on the host.
pub(crate) fn cached_tgid() -> Option<u64> {
    None
}
// wave10 G8-1: the tracing calls' rule and the kernel's half of their decisions (real)
#[path = "../../../src/lx/ptrace_rules.rs"]
pub mod ptrace_rules;
#[path = "../../../src/lx/trace.rs"]
pub mod trace;
/// *stub* (marks set, marks taken) of `crate::lx` (the forwarding is not here).
pub static TRACE_MARKS: (core::sync::atomic::AtomicU64, core::sync::atomic::AtomicU64) = (core::sync::atomic::AtomicU64::new(0), core::sync::atomic::AtomicU64::new(0));
// wave9 G6b-1 begin: *stub* the kernel's events for vfs-server's inotify/fanotify
// (`lx::notifyfwd`): vfs-server wants none here
pub mod notifyfwd {
    pub fn want_zfs() -> bool {
        false
    }
    pub fn want_close_write() -> bool {
        false
    }
    pub fn want_fan() -> bool {
        false
    }
    pub fn zfs_event(_ino: u64, _mask: u32, _cookie: u32, _name: &[u8]) {}
    pub fn file_event(_ino: u64, _dir: u64, _path: &str, _mask: u64, _is_dir: bool) {}
    pub fn on_open(_ino: u64, _dir: u64, _path: &str, _is_dir: bool, _exec: bool) -> Result<(), i64> {
        Ok(())
    }
    pub fn parent_of(_path: &str) -> u64 {
        0
    }
}
// wave9 G6b-1 end
/// *stub* wave13 GKW: lx-proc's magic links (nothing to note on the host).
pub mod magic {
    pub fn note_exe(_pid: u64, _ino: u64) {}
    pub fn on_fork(_parent: u64, _child: u64) {}
    pub fn forget_thread(_tid: u64) {}
}

/// w31-s: *stub* of the key service's thread-keyring notice (`src/lx/sec.rs`)
pub mod sec {
    pub fn thread_gone(_tid: u64, _tgid: u64) {}
}
