//! # FreeBSD calls for graphical programs (wave 13, Group FG)
//!
//! POSIX shared memory for FreeBSD callers, which Wayland clients use for their `wl_shm`
//! buffers (Qt's `QWaylandShmBuffer`, Mesa's llvmpipe through `os_create_anonymous_file`,
//! both via FreeBSD's `memfd_create`, which is the C library over `shm_open2(SHM_ANON)`).
//! Rows are [`ROWS`] (looped in `freebsd::entries` in one `// wave13 GFG` block), handler
//! ids 240-269 (FK 1-82 and 200-204, CT 100-119, FN 120-149, FS 150-199, FC 210-239).
//!
//! | FreeBSD | Here |
//! |---|---|
//! | `shm_open2(path, flags, mode, shmflags, name)` | a kernel memory file ([`MemFd`], the object Linux's `memfd_create` makes): `SHM_ANON` makes a new one; a path opens or makes a named one in [`NAMES`] |
//! | `shm_unlink(path)` | removes the name |
//! | `shm_rename(from, to, flags)` | renames, `SHM_RENAME_NOREPLACE`, `SHM_RENAME_EXCHANGE` |
//! | `__specialfd(type, req, len)` | FreeBSD's `eventfd()` and `inotify_init1()`: Linux `eventfd2` (290) / `inotify_init1` (294) with the flags translated (glib's main loop, Mesa and libwayland's epoll-shim use eventfds) |
//!
//! **Why the kernel owns these objects** (decision 39 puts a layout in the service that
//! owns the object): memory files are kernel objects on Hydra (Linux's `memfd_create` is
//! not forwarded; `FileDescriptor::MemFd` is mapped by the kernel's VM and passed with
//! `SCM_RIGHTS` like any descriptor), and FreeBSD's named objects are not files either
//! (a flat name table, per jail on FreeBSD). Everything after the open is the same object
//! as Linux's: `ftruncate` (480 -> Linux 77), `mmap` (FK's `L_MMAP`), `fstat` (FS's path:
//! vfs-server asks the kernel's `LX_FH_KSTAT`), `fcntl(F_ADD_SEALS/F_GET_SEALS)` (FK's
//! fcntl: FreeBSD's seal numbers are Linux's), `close`, `SCM_RIGHTS` (lx-ipc).
//!
//! The rules (flags, paths, permissions, the table) are pure: [`super::fbsd_fg_xlat`].

use alloc::sync::Arc;
use spin::Mutex;

use super::fbsd_fg_xlat as gx;
use super::{local, Ret};
use crate::arch::syscall::SyscallFrame;
use crate::compat::linux::memfd::MemFd;
use crate::fs::FileDescriptor;

const EMFILE: i64 = -24;

/// Handler id: `shm_open2`.
pub const L_FG_SHM_OPEN2: u16 = 240;
/// Handler id: `shm_unlink`.
pub const L_FG_SHM_UNLINK: u16 = 241;
/// Handler id: `shm_rename`.
pub const L_FG_SHM_RENAME: u16 = 242;

/// Handler id: `__specialfd`.
pub const L_FG_SPECIALFD: u16 = 243;

/// The rows (FreeBSD number, entry).
pub const ROWS: [(u16, u32); 4] = [
    (577, local(L_FG_SPECIALFD, 0)),
    (571, local(L_FG_SHM_OPEN2, 0)),
    (483, local(L_FG_SHM_UNLINK, 0)),
    (572, local(L_FG_SHM_RENAME, 0)),
];

/// FreeBSD's named shared memory objects (one table for the system: Hydra has no jails
/// yet).
pub static NAMES: Mutex<gx::Names<Arc<Mutex<MemFd>>>> = Mutex::new(gx::Names::new());

/// A handler of this file (ids 240-269).
pub fn local_call(id: u16, _f: &mut SyscallFrame, a: [u64; 6]) -> Ret {
    Ret::of(
        match id {
            L_FG_SHM_OPEN2 => shm_open2(a),
            L_FG_SHM_UNLINK => shm_unlink(a[0]),
            L_FG_SHM_RENAME => shm_rename(a[0], a[1], a[2]),
            L_FG_SPECIALFD => specialfd(a[0], a[1], a[2]),
            _ => Err(-38),
        }
        .unwrap_or_else(|e| e),
    )
}

fn who() -> gx::Who {
    let c = crate::compat::linux::vfs::creds();
    gx::Who { euid: c.euid, egid: c.egid }
}

/// A path argument (`ENAMETOOLONG` past `MAXPATHLEN`, `EINVAL` without a leading `/`).
fn path_arg(p: u64) -> Result<alloc::vec::Vec<u8>, i64> {
    let v = crate::compat::linux::vfs::user_cstr(p)?;
    gx::check_path(&v)?;
    Ok(v)
}

fn shm_open2(a: [u64; 6]) -> Result<i64, i64> {
    let (path_ptr, flags, mode, shmflags, name_ptr) = (a[0], a[1], a[2] as u32, a[3], a[4]);
    let r = gx::check_open(path_ptr, flags, shmflags)?;
    // (the name is only shown; a bad pointer is ignored, as FreeBSD ignores a bad name)
    let name = if name_ptr != 0 { crate::compat::linux::vfs::user_cstr(name_ptr).ok() } else { None };
    let (memfd, made) = if r.anon {
        let shown = gx::shown_name(None, name.as_deref());
        let m = MemFd::new(core::str::from_utf8(&shown).unwrap_or("shm anon"));
        m.lock().seals = r.seals;
        (m, true)
    } else {
        let path = path_arg(path_ptr)?;
        let umask = crate::task::with_current_fds_mut(|fds| fds.umask);
        let who = who();
        let mut names = NAMES.lock();
        // (a cap on what names keep alive: new names wait until the others shrink or go)
        if r.create && !names.contains(&path) && names.objects().map(|m| m.lock().size()).sum::<usize>() >= gx::MAX_NAMED_BYTES {
            return Err(-28); // ENOSPC
        }
        names.open(&path, &r, mode, umask, who, || {
            let shown = gx::shown_name(Some(&path), None);
            let m = MemFd::new(core::str::from_utf8(&shown).unwrap_or("shm"));
            m.lock().seals = r.seals;
            m
        })?
    };
    if r.trunc && !made {
        let mut m = memfd.lock();
        let size = m.size();
        if gx::trunc_allowed(m.seals, size)? {
            m.truncate(0)?;
        }
    }
    let desc = FileDescriptor::MemFd { memfd, flags: if r.write { 2 } else { 0 } };
    crate::task::with_current_fds_mut(|fds| match fds.alloc_fd(desc) {
        Ok(fd) => {
            if r.cloexec {
                fds.set_cloexec(fd, true);
            }
            Ok(fd as i64)
        }
        Err(_) => Err(EMFILE),
    })
}

fn shm_unlink(p: u64) -> Result<i64, i64> {
    let path = path_arg(p)?;
    let who = who();
    // (the object itself is dropped outside the table's lock: its frames are freed then)
    let obj = NAMES.lock().unlink(&path, who)?;
    drop(obj);
    Ok(0)
}

fn shm_rename(from: u64, to: u64, flags: u64) -> Result<i64, i64> {
    let from = path_arg(from)?;
    let to = path_arg(to)?;
    let who = who();
    NAMES.lock().rename(&from, &to, flags, who)?;
    Ok(0)
}

fn specialfd(ty: u64, req: u64, len: u64) -> Result<i64, i64> {
    if len > 64 {
        return Err(-22);
    }
    let b = crate::compat::linux::vfs::copy_in(req, len as usize).map_err(|_| -14i64)?;
    let (nr, a) = gx::specialfd(ty, &b)?;
    Ok(super::linux_call(nr, [a[0], a[1], 0, 0, 0, 0]))
}
