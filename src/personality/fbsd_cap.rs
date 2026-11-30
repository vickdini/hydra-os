//! # Capsicum (wave 13, Group FX): descriptor rights and capability mode for FreeBSD programs
//!
//! FreeBSD's Capsicum, enforced by the kernel for FreeBSD processes (design:
//! `docs/personality-design.md` 4.13; decision 46):
//!
//! - **Rights per descriptor** live in the kernel's descriptor table
//!   ([`crate::fs::FdTable::cap_get`]): a descriptor without an entry has every right, so
//!   tables that never limited one carry nothing. `dup`, `dup2`, `F_DUPFD`, `fork` and
//!   `SCM_RIGHTS` ([`on_take`], [`on_give`]) copy them; `accept` and a strict-relative
//!   `openat` give the new descriptor the rights of the one it came from ([`after`]).
//! - **Capability mode** (`cap_enter`) is a process flag ([`crate::compat::linux::ns::Ns::cap_mode`]),
//!   inherited by every child and kept by `execve`.
//! - **The gate** ([`gate`]) runs in [`super::syscall`] before a FreeBSD call, only once some
//!   process used Capsicum ([`ACTIVE`]; one relaxed load until then): the call must be
//!   allowed in capability mode ([`super::fbsd_cap_rules::CAP_ENABLED`] and its extra
//!   rules), each descriptor it takes must hold the rights the call needs
//!   ([`super::fbsd_cap_rules::need`]), and a lookup below a directory descriptor must stay
//!   below it when the process is in capability mode or the descriptor is limited (no
//!   absolute path, no `..` above it, no symbolic link out of it: openat2's
//!   `RESOLVE_BENEATH` walk). Refusals are `ENOTCAPABLE` and `ECAPMODE`.
//! - **Linux programs** never pass the gate (their calls do not take the personality path),
//!   so they pay nothing. A FreeBSD process in capability mode cannot `execve` (only
//!   `fexecve`); a Linux program it starts that way runs unconfined (not refused yet).
//! - **Not checked yet:** `CAP_EVENT` on the descriptors handed to `poll`/`select`/`kevent`,
//!   rights inside `sendmsg`'s address, and a lookup's symbolic link swapped between the
//!   check and the call (the check walks before the call runs).

use super::fbsd_cap_rules::{self as r, CapEntry, Rights, ECAPMODE, ENOTCAPABLE};
use super::Ret;
use crate::arch::syscall::SyscallFrame;
use core::sync::atomic::{AtomicBool, Ordering};

const EBADF: i64 = -9;
const ENOENT: i64 = -2;
const ENOTDIR: i64 = -20;
const EINVAL: i64 = -22;
const EFAULT: i64 = -14;
const EXDEV: i64 = -18;

/// Set once a process entered capability mode or limited a descriptor: until then the gate
/// costs one relaxed load per FreeBSD call.
pub static ACTIVE: AtomicBool = AtomicBool::new(false);

/// Handler id: `cap_enter`.
pub const L_CAP_ENTER: u16 = 270;
/// Handler id: `cap_getmode`.
pub const L_CAP_GETMODE: u16 = 271;
/// Handler id: `__cap_rights_get`.
pub const L_CAP_RIGHTS_GET: u16 = 272;
/// Handler id: `cap_rights_limit`.
pub const L_CAP_RIGHTS_LIMIT: u16 = 273;
/// Handler id: `cap_ioctls_limit`.
pub const L_CAP_IOCTLS_LIMIT: u16 = 274;
/// Handler id: `cap_ioctls_get`.
pub const L_CAP_IOCTLS_GET: u16 = 275;
/// Handler id: `cap_fcntls_limit`.
pub const L_CAP_FCNTLS_LIMIT: u16 = 276;
/// Handler id: `cap_fcntls_get`.
pub const L_CAP_FCNTLS_GET: u16 = 277;
/// Handler id: `pdwait`.
pub const L_PDWAIT: u16 = 278;
/// Handler id: `bindat`.
pub const L_BINDAT: u16 = 291;
/// Handler id: `connectat`.
pub const L_CONNECTAT: u16 = 292;

/// This group's Capsicum rows of the FreeBSD table (they replace FK's `ENOSYS` stubs).
pub const ROWS: [(u16, u32); 11] = [
    (538, super::local(L_BINDAT, 0)),
    (539, super::local(L_CONNECTAT, 0)),
    (516, super::local(L_CAP_ENTER, 0)),
    (517, super::local(L_CAP_GETMODE, 0)),
    (515, super::local(L_CAP_RIGHTS_GET, 0)),
    (533, super::local(L_CAP_RIGHTS_LIMIT, 0)),
    (534, super::local(L_CAP_IOCTLS_LIMIT, 0)),
    (535, super::local(L_CAP_IOCTLS_GET, 0)),
    (536, super::local(L_CAP_FCNTLS_LIMIT, 0)),
    (537, super::local(L_CAP_FCNTLS_GET, 0)),
    (601, super::local(L_PDWAIT, 0)),
];

/// Whether the calling process is in capability mode (its descriptor table's flag: shared
/// by its threads, copied by `fork`, kept by `execve`).
pub fn in_capmode() -> bool {
    crate::task::with_current_fds_mut(|fds| fds.cap_mode())
}

/// Runs `f` on descriptor `fd`'s Capsicum entry (all rights when it has none), stores the
/// result back; `EBADF` when `fd` is not open.
fn update(fd: u64, f: impl FnOnce(&mut CapEntry) -> Result<i64, i64>) -> i64 {
    let fd = fd as i32;
    if fd < 0 {
        return EBADF;
    }
    let r = crate::task::with_current_fds_mut(|fds| {
        fds.get(fd as usize)?;
        let mut e = fds.cap_get(fd as usize).cloned().unwrap_or(CapEntry::ALL);
        let r = f(&mut e);
        if r.is_ok() {
            fds.cap_set(fd as usize, e);
        }
        Some(r)
    });
    ACTIVE.store(true, Ordering::Relaxed);
    match r {
        None => EBADF,
        Some(Ok(v)) => v,
        Some(Err(e)) => e,
    }
}

/// Descriptor `fd`'s entry (`Err(EBADF)` if not open).
fn entry(fd: u64) -> Result<CapEntry, i64> {
    let fd = fd as i32;
    if fd < 0 {
        return Err(EBADF);
    }
    crate::task::with_current_fds_mut(|fds| {
        fds.get(fd as usize)?;
        Some(fds.cap_get(fd as usize).cloned().unwrap_or(CapEntry::ALL))
    })
    .ok_or(EBADF)
}

fn put(addr: u64, b: &[u8]) -> i64 {
    if crate::compat::linux::vfs::copy_out(addr, b).is_ok() {
        0
    } else {
        EFAULT
    }
}

/// One of the Capsicum calls.
pub fn local_call(id: u16, f: &mut SyscallFrame, a: [u64; 6]) -> Ret {
    Ret::of(match id {
        L_CAP_ENTER => {
            crate::task::with_current_fds_mut(|fds| fds.set_cap_mode());
            ACTIVE.store(true, Ordering::Relaxed);
            0
        }
        L_CAP_GETMODE => put(a[0], &(in_capmode() as u32).to_le_bytes()),
        L_CAP_RIGHTS_GET => {
            // __cap_rights_get(version, fd, rightsp)
            if a[0] != 0 {
                EINVAL
            } else {
                match entry(a[1]) {
                    Ok(e) => {
                        let mut b = [0u8; 16];
                        b[0..8].copy_from_slice(&e.rights.0[0].to_le_bytes());
                        b[8..16].copy_from_slice(&e.rights.0[1].to_le_bytes());
                        put(a[2], &b)
                    }
                    Err(e) => e,
                }
            }
        }
        L_CAP_RIGHTS_LIMIT => {
            // cap_rights_limit(fd, rightsp): the version (top bits of word 0) first
            match crate::compat::linux::vfs::copy_in(a[1], 8) {
                Err(_) => EFAULT,
                Ok(b) if u64::from_le_bytes(b[0..8].try_into().unwrap()) >> 62 != 0 => EINVAL,
                Ok(_) => match crate::compat::linux::vfs::copy_in(a[1], 16) {
                    Err(_) => EFAULT,
                    Ok(b) => {
                        let rights = Rights([u64::from_le_bytes(b[0..8].try_into().unwrap()), u64::from_le_bytes(b[8..16].try_into().unwrap())]);
                        update(a[0], |e| e.limit_rights(rights).map(|_| 0))
                    }
                },
            }
        }
        L_CAP_IOCTLS_LIMIT => {
            // cap_ioctls_limit(fd, cmds, ncmds)
            let n = a[2] as usize;
            if n > r::IOCTLS_MAX_COUNT {
                EINVAL
            } else {
                let cmds = if n == 0 {
                    Ok(alloc::vec::Vec::new())
                } else {
                    crate::compat::linux::vfs::copy_in(a[1], n * 8).map(|b| b.chunks_exact(8).map(|c| u64::from_le_bytes(c.try_into().unwrap())).collect())
                };
                match cmds {
                    Err(_) => EFAULT,
                    Ok(cmds) => update(a[0], |e| e.limit_ioctls(&cmds).map(|_| 0)),
                }
            }
        }
        L_CAP_IOCTLS_GET => {
            // cap_ioctls_get(fd, cmds, maxcmds): the count, or CAP_IOCTLS_ALL
            match entry(a[0]) {
                Err(e) => e,
                Ok(CapEntry { ioctls: None, .. }) => r::CAP_IOCTLS_ALL,
                Ok(CapEntry { ioctls: Some(l), .. }) => {
                    let n = l.len().min(a[2] as usize);
                    if a[1] != 0 && n > 0 {
                        let b: alloc::vec::Vec<u8> = l[..n].iter().flat_map(|c| c.to_le_bytes()).collect();
                        match put(a[1], &b) {
                            0 => l.len() as i64,
                            e => e,
                        }
                    } else {
                        l.len() as i64
                    }
                }
            }
        }
        L_CAP_FCNTLS_LIMIT => {
            let fl = a[1];
            if fl >> 32 != 0 {
                EINVAL
            } else {
                update(a[0], |e| e.limit_fcntls(fl as u32).map(|_| 0))
            }
        }
        L_CAP_FCNTLS_GET => match entry(a[0]) {
            Err(e) => e,
            Ok(e) => put(a[1], &e.fcntls.to_le_bytes()),
        },
        L_PDWAIT => pdwait(f, a),
        L_BINDAT | L_CONNECTAT => at_socket(id == L_BINDAT, a),
        _ => -38,
    })
}

/// `bindat(fd, s, addr, len)` / `connectat(...)`: Unix sockets only (`EAFNOSUPPORT` else);
/// from `AT_FDCWD` they are `bind`/`connect` (the gate refuses `AT_FDCWD` in capability
/// mode). A path relative to another directory descriptor is not supported yet
/// (`EOPNOTSUPP`).
fn at_socket(bind: bool, a: [u64; 6]) -> i64 {
    let fam = match crate::compat::linux::vfs::copy_in(a[2], 2) {
        Ok(b) => b[1],
        Err(_) => return EFAULT,
    };
    if fam != 1 {
        return -97; // EAFNOSUPPORT
    }
    if a[0] as i32 != r::AT_FDCWD {
        return -95; // EOPNOTSUPP
    }
    super::linux_call(if bind { 49 } else { 42 }, [a[1], a[2], a[3], 0, 0, 0])
}

/// `pdwait(fd, status, options, wrusage, info)` (FreeBSD 15): `wait4` on the descriptor's
/// process; 0 on success. The resource usage and `siginfo` come back zeroed.
fn pdwait(f: &mut SyscallFrame, a: [u64; 6]) -> i64 {
    let id = crate::task::with_current_fds_mut(|fds| fds.get(a[0] as i32 as usize).map(|d| d.object_id()));
    let Some(id) = id else { return EBADF };
    let Some(pid) = super::fbsd_kq::procdesc_pid(id) else { return EINVAL };
    let r = super::fbsd_calls::local_call(super::fbsd_calls::L_WAIT4, f, [pid, a[1], a[2], 0, 0, 0]).r;
    if r < 0 {
        return r;
    }
    if a[3] != 0 && put(a[3], &[0u8; 288]) != 0 {
        return EFAULT;
    }
    if a[4] != 0 && put(a[4], &[0u8; 80]) != 0 {
        return EFAULT;
    }
    0
}

/// What [`gate`] learned for [`after`]: the descriptor whose rights a new one takes.
#[derive(Clone, Copy, Default)]
pub struct Passed {
    /// Descriptor whose Capsicum entry the call's new descriptor copies.
    inherit: Option<usize>,
}

/// Reads a user path (`None`: unreadable, the call itself fails on it).
fn user_path(p: u64) -> Option<alloc::vec::Vec<u8>> {
    crate::compat::linux::vfs::user_cstr(p).ok()
}

/// What the gate saw under the descriptor table's lock.
#[derive(Default)]
struct Seen {
    /// Lookups that are strict-relative.
    strict: [bool; 2],
    /// A path naming one of the caller's limited descriptors (`/dev/fd/N`): `(N, its rights)`.
    reopen: Option<(usize, Rights)>,
}

/// The capability-mode and rights check of FreeBSD call `nr` with arguments `a`, before it
/// runs ([`ACTIVE`] is set). `Err` with `ENOTCAPABLE` or `ECAPMODE` refuses it.
pub fn gate(nr: u64, a: &[u64; 6], frame: &SyscallFrame) -> Result<Passed, i64> {
    // (review: capability mode is the descriptor table's flag: no process-table lock; a
    // table with no limit and no capability mode costs this one look)
    let (capmode, limited) = crate::task::with_current_fds_mut(|fds| (fds.cap_mode(), fds.caps_used()));
    if !capmode && !limited {
        return Ok(Passed::default());
    }
    if capmode {
        if !r::cap_enabled(nr) {
            return Err(ECAPMODE);
        }
        let own = if nr == 37 { super::linux_call(39, [0; 6]) as u64 } else { 0 };
        r::capmode_rule(nr, a, own)?;
    }
    let mut need = r::need(nr, a);
    // sendmsg with an address (msghdr.msg_name): refused in capability mode, CAP_CONNECT
    // otherwise (review)
    if nr == 28 {
        let named = crate::compat::linux::vfs::copy_in(a[1], 8).is_ok_and(|b| u64::from_le_bytes(b[..8].try_into().unwrap()) != 0);
        if named {
            if capmode {
                return Err(ECAPMODE);
            }
            need = r::Need::default();
            need.fds.push((0, Rights::of(r::CAP_WRITE | r::CAP_CONNECT, 0)));
        }
    }
    // open/openat of /dev/fd/N or /proc/self/fd/N: the reopened descriptor keeps N's limits
    let reopen_path = match nr {
        5 => Some((a[0], a[1])),
        499 => Some((a[1], a[2])),
        _ => None,
    }
    .and_then(|(p, fl)| user_path(p).map(|p| (p, fl)))
    .and_then(|(p, fl)| r::reopened_fd(&p, crate::compat::linux::proc::current_ids().1).map(|n| (n, fl)));
    if need.fds.is_empty() && reopen_path.is_none() {
        return Ok(Passed::default());
    }
    let seen: Result<Seen, i64> = crate::task::with_current_fds_mut(|fds| {
        let mut seen = Seen::default();
        for (arg, want) in need.fds.iter() {
            let fd = a[*arg] as i32;
            if fd < 0 {
                continue; // AT_FDCWD (a lookup, below) or an error of the call's own
            }
            let Some(e) = fds.cap_get(fd as usize) else { continue };
            if !e.rights.contains(want) {
                return Err(ENOTCAPABLE);
            }
            if need.fcntl_bit != 0 && e.fcntls & need.fcntl_bit == 0 {
                return Err(ENOTCAPABLE);
            }
            if let Some(cmd) = need.ioctl {
                if !e.ioctl_ok(cmd) {
                    return Err(ENOTCAPABLE);
                }
            }
        }
        for (i, l) in need.lookups.iter().enumerate().take(2) {
            let fd = a[l.dirfd] as i32;
            seen.strict[i] = capmode || (fd >= 0 && fds.cap_get(fd as usize).is_some());
        }
        if let Some((n, _)) = reopen_path {
            seen.reopen = fds.cap_get(n).map(|e| (n, e.rights));
        }
        Ok(seen)
    });
    let seen = seen?;
    let mut passed = Passed::default();
    if let (Some((n, rights)), Some((_, flags))) = (seen.reopen, reopen_path) {
        // (the open asks no more than the descriptor has; CAP_LOOKUP is the path's, not N's)
        let mut want = r::open_rights(flags);
        want.0[0] &= !(r::CAP_LOOKUP & 0x01FF_FFFF_FFFF_FFFF);
        if !rights.contains(&want) {
            return Err(ENOTCAPABLE);
        }
        passed.inherit = Some(n);
    }
    for (i, l) in need.lookups.iter().enumerate().take(2) {
        if !seen.strict[i] {
            continue;
        }
        let dirfd = a[l.dirfd] as i32;
        if dirfd == r::AT_FDCWD {
            return Err(ECAPMODE);
        }
        let Some(path) = user_path(a[l.path]) else { continue };
        if r::empty_path(l, a, path.is_empty()) {
            continue;
        }
        r::beneath_lexical(&path)?;
        let p = alloc::string::String::from_utf8_lossy(&path);
        // (review: fail closed: only a missing last part or a non-directory lets the call go
        // on to give its own error; an escape is ENOTCAPABLE, anything else the walk's error)
        match crate::compat::linux::recent::beneath_ok(frame, dirfd as i64 as u64, &p, r::follows(l, a)) {
            Ok(()) | Err(ENOENT) | Err(ENOTDIR) => {}
            Err(EXDEV) => return Err(ENOTCAPABLE),
            Err(e) => return Err(e),
        }
        if r::inherits_from(nr) == Some(l.dirfd) {
            passed.inherit = Some(dirfd as usize);
        }
    }
    if nr == 30 || nr == 541 {
        passed.inherit = Some(a[0] as i32 as usize);
    }
    Ok(passed)
}

/// After FreeBSD call `nr` succeeded with result `ret`: a new descriptor takes the rights
/// of the one it came from (`accept`, a strict-relative `openat`, a reopened `/dev/fd/N`).
pub fn after(_nr: u64, p: Passed, ret: i64) {
    let Some(from) = p.inherit else { return };
    if ret < 0 {
        return;
    }
    crate::task::with_current_fds_mut(|fds| {
        if fds.cap_get(from).is_some() {
            fds.cap_copy(from, ret as usize);
        }
    });
}

// ----------------------------------------------------------------------
// Process descriptors: the last close kills the process (FreeBSD's procdesc), unless it was
// made with PD_DAEMON
// ----------------------------------------------------------------------

/// Processes made by `pdfork(PD_DAEMON)`.
static PD_DAEMONS: spin::Mutex<alloc::collections::BTreeSet<u64>> = spin::Mutex::new(alloc::collections::BTreeSet::new());
/// Set once a FreeBSD process made a process descriptor: until then a close costs one
/// relaxed load.
static PD_USED: AtomicBool = AtomicBool::new(false);

/// After `pdfork(fdp, flags)` returned `ret`: a `PD_DAEMON` child is noted.
pub fn pdfork_after(a: &[u64; 6], ret: i64) {
    const PD_DAEMON: u64 = 1;
    if ret <= 0 {
        return;
    }
    PD_USED.store(true, Ordering::Relaxed);
    if a[1] & PD_DAEMON != 0 {
        x86_64::instructions::interrupts::without_interrupts(|| {
            let mut s = PD_DAEMONS.lock();
            if s.len() < 4096 {
                s.insert(ret as u64);
            }
        });
    }
}

/// A descriptor is being closed (every path: `close`, `dup2` over it, `close_range`,
/// close-on-exec, the process's exit): the last reference to a process descriptor kills its
/// process (FreeBSD's procdesc), unless it was made with `PD_DAEMON`. Review: the
/// descriptor must still be the pidfd of that pid, and the process the closer's child, so a
/// stale entry (a recycled address, a recycled pid) kills nobody; the entry goes either way.
pub fn on_fd_close(d: &crate::fs::FileDescriptor) {
    if !PD_USED.load(Ordering::Relaxed) {
        return;
    }
    let crate::fs::FileDescriptor::Device(dev) = d else { return };
    if alloc::sync::Arc::strong_count(dev) != 1 {
        return;
    }
    let id = alloc::sync::Arc::as_ptr(dev) as *const u8 as usize;
    let Some(pid) = super::fbsd_kq::procdesc_forget(id) else { return };
    let pidfd = dev.as_server().is_some_and(|o| o.kind() == crate::ipc::protocol::LX_OBJ_KIND_PIDFD && o.tag() == pid);
    let daemon = x86_64::instructions::interrupts::without_interrupts(|| PD_DAEMONS.lock().remove(&pid));
    if !pidfd || daemon {
        return;
    }
    let (_, me) = crate::compat::linux::proc::current_ids();
    let child = crate::compat::linux::proc::PROCS.try_lock().is_some_and(|p| p.get(&pid).is_some_and(|q| q.ppid == me && !q.zombie));
    if child {
        crate::compat::linux::proc::post_process(pid, 9);
    }
}

// ----------------------------------------------------------------------
// SCM_RIGHTS: a descriptor passed over a Unix socket keeps its rights
// ----------------------------------------------------------------------

/// Rights of descriptors in flight (kept by `LX_OBJ_TAKE` under a token, installed by
/// `LX_OBJ_GIVE`), only for limited ones.
static IN_FLIGHT: spin::Mutex<alloc::collections::BTreeMap<u64, CapEntry>> = spin::Mutex::new(alloc::collections::BTreeMap::new());

/// `LX_OBJ_TAKE` kept a reference to descriptor `fd` of table `fds` under `token`.
pub fn on_take(token: u64, e: Option<CapEntry>) {
    if let Some(e) = e {
        x86_64::instructions::interrupts::without_interrupts(|| IN_FLIGHT.lock().insert(token, e));
    }
}

/// `LX_OBJ_GIVE` installed kept descriptor `token` as `fd` in table `fds`.
pub fn on_give(token: u64, fds: &mut crate::fs::FdTable, fd: usize) {
    if !ACTIVE.load(Ordering::Relaxed) {
        return;
    }
    if let Some(e) = x86_64::instructions::interrupts::without_interrupts(|| IN_FLIGHT.lock().remove(&token)) {
        fds.cap_set(fd, e);
    }
}

/// A kept descriptor went without being installed.
pub fn on_drop(token: u64) {
    super::fbsd_jail::dir_forget(token); // (lead review: directories in flight)
    if ACTIVE.load(Ordering::Relaxed) {
        x86_64::instructions::interrupts::without_interrupts(|| IN_FLIGHT.lock().remove(&token));
    }
}
