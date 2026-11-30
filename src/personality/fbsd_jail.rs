//! # FreeBSD jails (wave 13, Group FX): the kernel glue
//!
//! `jail_set`, `jail_get`, `jail_attach`, `jail_remove` for FreeBSD programs (`jail(8)`,
//! `jexec`, `jls`, `ps -J`), on Hydra's namespaces (decision 46; design
//! `docs/personality-design.md` 4.13). The table and the parameter rules are pure
//! ([`super::fbsd_jail_rules`]); this file reads the callers' `iovec`s and moves processes.
//!
//! **Why in the kernel:** attaching changes the caller's namespaces, root and capability
//! bound, which the kernel's namespace code owns (under the process table's lock); the
//! parameters' types (`security.jail.param.*`) and `security.jail.jailed` are answered by
//! lx-proc's `sysctl` tree (the jailed flag from `LXP_NS_GET`'s `a[13]`).
//!
//! A jail is:
//! - **its own root**: `jail_attach` runs `chroot(path)` and `chdir("/")` as the caller (the
//!   path as the caller's root sees it);
//! - **its own process view**: a jailed process sees only the processes of its jail and the
//!   jails below it ([`sees`], used by `lx::info`/`lx::procx` and the signal check), so `ps`
//!   inside shows only the jail; process ids are not renumbered (as on FreeBSD);
//! - **its own host and domain names** (a UTS namespace) and **SysV IPC** (an IPC namespace);
//! - with `vnet`, **its own network stack** (a network namespace: net-server's stack instance);
//! - **limits on its root**: the capability bound of [`super::fbsd_jail_rules::jailed_bound`]
//!   (no mount, no module or raw I/O, no clock, no raw sockets without `allow.raw_sockets`, no
//!   interface changes without `vnet`, no `sysctl` writes or `sethostname`, which need
//!   `CAP_SYS_ADMIN`), kept across `execve` and id changes ([`crate::task::tcb::Caps::bound`]).
//!
//! Not yet: jail descriptors (`jail_attach_jd`, `JAIL_*_DESC`), `ip4.addr` limits of a jail
//! without `vnet` (kept and reported only), `securelevel`, `enforce_statfs` (kept), another
//! thread of an attaching process keeps its capabilities until it calls `execve`.

use super::fbsd_jail_rules::{self as r, Param, Table};
use super::Ret;
use crate::arch::syscall::SyscallFrame;
use alloc::string::String;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, Ordering};

const EINVAL: i64 = -22;
const EFAULT: i64 = -14;
const EPERM: i64 = -1;
const ENOENT: i64 = -2;

/// Set once a jail exists: until then [`sees`] costs one relaxed load.
pub static USED: AtomicBool = AtomicBool::new(false);

/// Directory descriptors in flight over `SCM_RIGHTS` (lx-ipc's kept tokens) and the jail of
/// the process that sent each (lead review: a jailed process receives a directory only from
/// inside its jail; one from outside would reach above the jail's root).
static DIR_FROM: spin::Mutex<alloc::collections::BTreeMap<u64, u32>> = spin::Mutex::new(alloc::collections::BTreeMap::new());

/// The jail of the process task `tid` belongs to (0: none).
pub fn jail_of_task(tid: u64) -> u32 {
    crate::compat::linux::proc::tgid_of(tid).map_or(0, jail_of)
}

/// `LX_OBJ_TAKE` kept directory descriptor `token`, sent from jail `from`.
pub fn dir_taken(token: u64, from: u32) {
    x86_64::instructions::interrupts::without_interrupts(|| DIR_FROM.lock().insert(token, from));
}

/// Whether kept descriptor `token` must not be installed in a process of jail `to`: a
/// directory sent from outside that jail (neither it nor one below it). Forgets the token
/// when it may be installed.
pub fn dir_refused(token: u64, to: u32) -> bool {
    let from = x86_64::instructions::interrupts::without_interrupts(|| DIR_FROM.lock().get(&token).copied());
    let Some(from) = from else { return false };
    let refused = to != 0 && from != to && !with_table(|t| t.jails.get(&from).is_some_and(|j| t.visible(to, j)));
    if !refused {
        dir_forget(token);
    }
    refused
}

/// Kept descriptor `token` went (installed or dropped).
pub fn dir_forget(token: u64) {
    x86_64::instructions::interrupts::without_interrupts(|| DIR_FROM.lock().remove(&token));
}

/// FreeBSD's `kern.chroot_allow_open_directories` (default 1): no jail_attach while the
/// caller holds an open directory descriptor (the cwd and root are not descriptors).
fn holds_open_dir() -> bool {
    crate::task::with_current_fds_mut(|fds| fds.holds_dir())
}

/// The jails.
static TABLE: spin::Mutex<Table> = spin::Mutex::new(Table { jails: alloc::collections::BTreeMap::new(), last: 0 });

/// Handler id: `jail_set`.
pub const L_JAIL_SET: u16 = 280;
/// Handler id: `jail_get`.
pub const L_JAIL_GET: u16 = 281;
/// Handler id: `jail_attach`.
pub const L_JAIL_ATTACH: u16 = 282;
/// Handler id: `jail_remove`.
pub const L_JAIL_REMOVE: u16 = 283;
/// Handler id: `modfind` (kyua's `require.kmods`: the modules Hydra has built in).
pub const L_MODFIND: u16 = 284;
/// Handler id: `kldnext`.
pub const L_KLDNEXT: u16 = 285;
/// Handler id: `kldstat`.
pub const L_KLDSTAT: u16 = 286;
/// Handler id: `kldfirstmod`.
pub const L_KLDFIRSTMOD: u16 = 287;
/// Handler id: `modfnext`.
pub const L_MODFNEXT: u16 = 288;
/// Handler id: `modstat`.
pub const L_MODSTAT: u16 = 289;
/// Handler id: `modnext`.
pub const L_MODNEXT: u16 = 290;

/// This group's jail rows of the FreeBSD table (they replace FK's stubs), and the module
/// list kyua's `require.kmods` reads through libutil's `kld_isloaded`.
pub const ROWS: [(u16, u32); 11] = [
    (507, super::local(L_JAIL_SET, 0)),
    (506, super::local(L_JAIL_GET, 0)),
    (436, super::local(L_JAIL_ATTACH, 0)),
    (508, super::local(L_JAIL_REMOVE, 0)),
    (303, super::local(L_MODFIND, 0)),
    (307, super::local(L_KLDNEXT, 0)),
    (308, super::local(L_KLDSTAT, 0)),
    (309, super::local(L_KLDFIRSTMOD, 0)),
    (302, super::local(L_MODFNEXT, 0)),
    (301, super::local(L_MODSTAT, 0)),
    (300, super::local(L_MODNEXT, 0)),
];

/// The modules the one "file" (`kernel`, id 1) holds, ids 1..: FreeBSD names of what
/// Hydra's services have built in and that work (POSIX message queues, SysV IPC).
const MODULES: &[&str] = &["mqueuefs", "sysvmsg", "sysvsem", "sysvshm"];

/// `kldstat`/`modstat` answers: the structure with its version word, the name at offset
/// 4, and the id at `id_at`.
fn stat_out(ptr: u64, max: usize, name: &str, id_at: usize, id: i32) -> i64 {
    let Ok(v) = crate::compat::linux::vfs::copy_in(ptr, 4) else { return EFAULT };
    let version = i32::from_le_bytes(v[..4].try_into().unwrap()) as usize;
    if version < id_at + 4 || version > max {
        return EINVAL;
    }
    let mut b = alloc::vec![0u8; version];
    b[..4].copy_from_slice(&(version as i32).to_le_bytes());
    b[4..4 + name.len()].copy_from_slice(name.as_bytes());
    b[id_at - 4..id_at].copy_from_slice(&1i32.to_le_bytes()); // refs
    b[id_at..id_at + 4].copy_from_slice(&id.to_le_bytes());
    if crate::compat::linux::vfs::copy_out(ptr, &b).is_err() {
        EFAULT
    } else {
        0
    }
}

fn with_table<R>(f: impl FnOnce(&mut Table) -> R) -> R {
    x86_64::instructions::interrupts::without_interrupts(|| f(&mut TABLE.lock()))
}

/// The jail of process `pid` (0: none).
pub fn jail_of(pid: u64) -> u32 {
    crate::compat::linux::proc::PROCS.lock().get(&pid).map_or(0, |p| p.ns.jail)
}

/// Live processes per jail, counted before the jail table is locked (lock order: the process
/// table is never taken while the jail table is held).
fn member_counts() -> alloc::collections::BTreeMap<u32, usize> {
    let mut m = alloc::collections::BTreeMap::new();
    for p in crate::compat::linux::proc::PROCS.lock().values().filter(|p| !p.zombie && p.ns.jail != 0) {
        *m.entry(p.ns.jail).or_insert(0) += 1;
    }
    m
}

/// Drops the jails nobody needs any more; the network namespaces of the VNET ones that went.
fn prune() {
    let counts = member_counts();
    let gone_nets = with_table(|t| {
        let before: Vec<(u32, u64)> = t.jails.values().map(|j| (j.jid, j.net)).collect();
        t.prune(|j| counts.get(&j).copied().unwrap_or(0));
        before.into_iter().filter(|(j, n)| *n != 0 && !t.jails.contains_key(j)).map(|(_, n)| n).collect::<Vec<u64>>()
    });
    for n in gone_nets {
        crate::compat::linux::ns::net_maybe_gone(n);
    }
}

/// Whether network namespace `ns` belongs to a jail that still exists.
pub fn holds_net(ns: u64) -> bool {
    USED.load(Ordering::Relaxed) && ns != 0 && with_table(|t| t.jails.values().any(|j| j.net == ns))
}

/// Whether a process of jail `caller_jail` sees a process of jail `target_jail`.
pub fn jail_sees(caller_jail: u32, target_jail: u32) -> bool {
    caller_jail == 0 || with_table(|t| t.within(target_jail, caller_jail))
}

/// Whether the calling process sees thread or process `id` (review: every target lookup:
/// ptrace, process_vm_*, priorities, scheduling, limits, kqueue's `EVFILT_PROC`).
pub fn sees_id(id: u64) -> bool {
    if !USED.load(Ordering::Relaxed) {
        return true;
    }
    let (_, me) = crate::compat::linux::proc::current_ids();
    let pid = crate::compat::linux::proc::tgid_of(id).unwrap_or(id);
    sees(me, pid)
}

/// [`sees`] with the process table already in hand (`procs`): for callers that hold it or
/// must not wait for it.
pub fn sees_in(procs: &alloc::collections::BTreeMap<u64, alloc::boxed::Box<crate::compat::linux::proc::Process>>, caller: u64, pid: u64) -> bool {
    if !USED.load(Ordering::Relaxed) || caller == pid {
        return true;
    }
    let cj = procs.get(&caller).map_or(0, |p| p.ns.jail);
    let tj = procs.get(&pid).map_or(0, |p| p.ns.jail);
    cj == 0 || jail_sees(cj, tj)
}

/// Whether process `caller` (a process id) sees process `pid` (the jail rule of `ps`,
/// `/proc`, `kill`). One relaxed load while no jail exists.
pub fn sees(caller: u64, pid: u64) -> bool {
    if !USED.load(Ordering::Relaxed) || caller == pid {
        return true;
    }
    let (cj, tj) = {
        let procs = crate::compat::linux::proc::PROCS.lock();
        (procs.get(&caller).map_or(0, |p| p.ns.jail), procs.get(&pid).map_or(0, |p| p.ns.jail))
    };
    jail_sees(cj, tj)
}

/// The jails whose processes process `caller` sees (`None`: every process; it is not
/// jailed), for listings made with the process table locked.
pub fn view_of(caller: u64) -> Option<Vec<u32>> {
    if !USED.load(Ordering::Relaxed) {
        return None;
    }
    let me = jail_of(caller);
    if me == 0 {
        return None;
    }
    Some(with_table(|t| t.jails.keys().copied().filter(|&k| t.within(k, me)).collect()))
}

/// The caller may manage jails: root with `CAP_SYS_ADMIN` outside a user namespace, or
/// (as FreeBSD: `children.max` > 0) root of a jail that may have jails below it.
fn may_admin() -> bool {
    if crate::task::with_current_task_mut(|t| t.caps.has(1 << 21)).unwrap_or(false) {
        return true;
    }
    let (_, pid) = crate::compat::linux::proc::current_ids();
    let me = jail_of(pid);
    let root = crate::task::with_current_task_mut(|t| t.euid == 0 && !t.caps.in_userns).unwrap_or(false);
    me != 0 && root && with_table(|t| t.jails.get(&me).is_some_and(|j| j.children_max > 0))
}

/// Whether directory `path` exists for the caller (a jail's path, checked at `jail_set`).
fn dir_exists(f: &SyscallFrame, path: &[u8]) -> bool {
    let mut p = path.to_vec();
    p.push(0);
    let s = scratch(f, p.len() + 160);
    let st = s + ((p.len() as u64 + 15) & !15);
    if crate::compat::linux::vfs::copy_out(s, &p).is_err() {
        return false;
    }
    // newfstatat(AT_FDCWD, path, st, 0): st_mode at 24
    if super::linux_call(262, [(-100i64) as u64, s, st, 0, 0, 0]) != 0 {
        return false;
    }
    crate::compat::linux::vfs::copy_in(st + 24, 4).is_ok_and(|m| u32::from_le_bytes(m[..4].try_into().unwrap()) & 0o170000 == 0o040000)
}

/// The `iovec` pairs of a `jail_set`/`jail_get`: each parameter and where its value lives
/// (`(base, len)` of the value's iovec).
fn read_iov(iov: u64, niov: u64) -> Result<(Vec<Param>, Vec<(u64, u64)>), i64> {
    if niov % 2 != 0 || niov > 1024 {
        return Err(EINVAL);
    }
    if niov == 0 {
        return Ok((Vec::new(), Vec::new()));
    }
    let raw = crate::compat::linux::vfs::copy_in(iov, niov as usize * 16).map_err(|_| EFAULT)?;
    let w = |i: usize| u64::from_le_bytes(raw[i * 8..i * 8 + 8].try_into().unwrap());
    let mut params = Vec::with_capacity(niov as usize / 2);
    let mut where_ = Vec::with_capacity(niov as usize / 2);
    for k in 0..niov as usize / 2 {
        let (nb, nl, vb, vl) = (w(k * 4), w(k * 4 + 1), w(k * 4 + 2), w(k * 4 + 3));
        if nb == 0 || nl == 0 || nl > 1024 || vl > 65536 {
            return Err(EINVAL);
        }
        let name = crate::compat::linux::vfs::copy_in(nb, nl as usize).map_err(|_| EFAULT)?;
        let end = name.iter().position(|&c| c == 0).unwrap_or(name.len());
        let name = String::from_utf8_lossy(&name[..end]).into_owned();
        // (errmsg's and jail_get's value buffers are written, not read)
        let value = if vb != 0 && vl > 0 && name != "errmsg" { crate::compat::linux::vfs::copy_in(vb, vl as usize).map_err(|_| EFAULT)? } else { Vec::new() };
        params.push(Param { name, value });
        where_.push((vb, vl));
    }
    Ok((params, where_))
}

/// Writes `msg` into the `errmsg` parameter's buffer, if the caller passed one.
fn put_errmsg(params: &[Param], where_: &[(u64, u64)], msg: &str) {
    if let Some(i) = params.iter().position(|p| p.name == "errmsg") {
        let (b, l) = where_[i];
        if b != 0 && l > 0 {
            let mut v = msg.as_bytes().to_vec();
            v.truncate(l as usize - 1);
            v.push(0);
            let _ = crate::compat::linux::vfs::copy_out(b, &v);
        }
    }
}

/// Room on the caller's stack below its red zone, for strings handed to Linux calls.
fn scratch(f: &SyscallFrame, len: usize) -> u64 {
    (f.rsp.wrapping_sub(512 + len as u64)) & !0xF
}

/// One of the jail calls.
pub fn local_call(id: u16, f: &mut SyscallFrame, a: [u64; 6]) -> Ret {
    Ret::of(match id {
        L_JAIL_SET => jail_set(f, a[0], a[1], a[2] as u32),
        L_JAIL_GET => jail_get(a[0], a[1], a[2] as u32),
        L_JAIL_ATTACH => {
            if !may_admin() {
                EPERM
            } else {
                attach(f, a[0] as i32 as i64)
            }
        }
        L_JAIL_REMOVE => remove(a[0] as i32 as i64),
        // (one file, `kernel`; `struct kld_file_stat`: id at 1032, up to 2080 bytes;
        // `struct module_stat`: name[MAXPATHLEN], refs, id at 1032, 1048 bytes)
        L_KLDNEXT => if a[0] == 0 { 1 } else if a[0] == 1 { 0 } else { ENOENT },
        L_KLDSTAT => if a[0] == 1 { stat_out(a[1], 2080, "kernel", 1032, 1) } else { ENOENT },
        L_KLDFIRSTMOD => if a[0] == 1 { 1 } else { ENOENT },
        L_MODFNEXT | L_MODNEXT => match a[0] as usize {
            0 if id == L_MODNEXT => 1,
            m if m >= 1 && m < MODULES.len() => m as i64 + 1,
            m if m >= 1 && m <= MODULES.len() => 0,
            _ => ENOENT,
        },
        L_MODSTAT => match (a[0] as usize).checked_sub(1).and_then(|i| MODULES.get(i)) {
            // (version 3: name[MAXPATHLEN], id at 1032, 1048 bytes; version 2: name[32], 56)
            Some(n) => {
                let v2 = crate::compat::linux::vfs::copy_in(a[1], 4).is_ok_and(|v| i32::from_le_bytes(v[..4].try_into().unwrap()) == 56);
                if v2 { stat_out(a[1], 56, n, 40, a[0] as i32) } else { stat_out(a[1], 1048, n, 1032, a[0] as i32) }
            }
            None => ENOENT,
        },
        L_MODFIND => match crate::compat::linux::vfs::user_cstr(a[0]) {
            Ok(n) => match MODULES.iter().position(|m| m.as_bytes() == n.as_slice()) {
                Some(i) => 1 + i as i64,
                None => ENOENT,
            },
            Err(e) => e,
        },
        _ => -38,
    })
}

/// `jail_set(iov, niov, flags)`.
fn jail_set(f: &mut SyscallFrame, iov: u64, niov: u64, flags: u32) -> i64 {
    let (params, where_) = match read_iov(iov, niov) {
        Ok(v) => v,
        Err(e) => return e,
    };
    if !may_admin() {
        put_errmsg(&params, &where_, "not permitted");
        return EPERM;
    }
    // (lead review) JAIL_ATTACH with an open directory descriptor: refused before anything is
    // made
    if flags & r::JAIL_ATTACH != 0 && holds_open_dir() {
        put_errmsg(&params, &where_, "an open directory descriptor would reach outside the jail");
        return EPERM;
    }
    // (review) a jail's path is an absolute directory that exists
    if let Some(p) = params.iter().find(|p| p.name == "path") {
        let end = p.value.iter().position(|&c| c == 0).unwrap_or(p.value.len());
        if p.value.first() == Some(&b'/') && !dir_exists(f, &p.value[..end]) {
            put_errmsg(&params, &where_, "path is not a directory");
            return -2; // ENOENT
        }
    }
    let (_, pid) = crate::compat::linux::proc::current_ids();
    let me = jail_of(pid);
    let (host, dom) = crate::compat::linux::extra::uts_names();
    prune();
    let done = with_table(|t| t.set(me, (&host, &dom), &params, flags, crate::lx::proc::ns_new_id));
    let done = match done {
        Ok(d) => d,
        Err((e, msg)) => {
            put_errmsg(&params, &where_, &msg);
            return e;
        }
    };
    USED.store(true, Ordering::Relaxed);
    if done.names_changed {
        if let Some((uts, h, d)) = with_table(|t| t.jails.get(&done.jid).map(|j| (j.uts, j.host.clone(), j.domain.clone()))) {
            crate::compat::linux::extra::uts_set(uts, h, d);
        }
    }
    if done.attach {
        let r = attach(f, done.jid as i64);
        if r < 0 {
            return r;
        }
    }
    done.jid as i64
}

/// `jail_get(iov, niov, flags)`: the values go into the caller's buffers; each value
/// iovec's length becomes the value's (strings with their NUL).
fn jail_get(iov: u64, niov: u64, flags: u32) -> i64 {
    let (params, where_) = match read_iov(iov, niov) {
        Ok(v) => v,
        Err(e) => return e,
    };
    let (_, pid) = crate::compat::linux::proc::current_ids();
    let me = jail_of(pid);
    prune();
    let got = with_table(|t| t.get(me, &params, flags));
    let (jid, values) = match got {
        Ok(v) => v,
        Err((e, msg)) => {
            put_errmsg(&params, &where_, &msg);
            return e;
        }
    };
    for (i, v) in values.iter().enumerate() {
        let Some(v) = v else { continue };
        let (b, l) = where_[i];
        let n = v.len().min(l as usize);
        if b != 0 && n > 0 {
            let mut out = v[..n].to_vec();
            // (a string cut short keeps its NUL)
            if n < v.len() && v.last() == Some(&0) {
                out[n - 1] = 0;
            }
            if crate::compat::linux::vfs::copy_out(b, &out).is_err() {
                return EFAULT;
            }
        }
        // the value iovec's length: the value's own
        let len_at = iov + (i as u64 * 2 + 1) * 16 + 8;
        if crate::compat::linux::vfs::copy_out(len_at, &(if b == 0 { v.len() } else { n } as u64).to_le_bytes()).is_err() {
            return EFAULT;
        }
    }
    jid as i64
}

/// `jail_attach(jid)`: the caller enters the jail's root, namespaces and limits.
fn attach(f: &mut SyscallFrame, jid: i64) -> i64 {
    if jid <= 0 || jid > u32::MAX as i64 {
        return EINVAL;
    }
    let (_, pid) = crate::compat::linux::proc::current_ids();
    let me = jail_of(pid);
    prune();
    let j = with_table(|t| t.jails.get(&(jid as u32)).filter(|j| !j.dying && t.visible(me, j)).cloned());
    let Some(j) = j else { return EINVAL };
    if holds_open_dir() {
        return EPERM; // (lead review: an open directory would reach outside the jail)
    }
    // The root first: a refused chroot leaves the caller where it was
    let mut p = j.path.as_bytes().to_vec();
    p.push(0);
    let s = scratch(f, p.len() + 2);
    if crate::compat::linux::vfs::copy_out(s, &p).is_err() {
        return EFAULT;
    }
    let r = super::linux_call(161, [s, 0, 0, 0, 0, 0]);
    if r < 0 {
        return r;
    }
    let _ = crate::compat::linux::vfs::copy_out(s, b"/\0");
    let _ = super::linux_call(80, [s, 0, 0, 0, 0, 0]);
    if let Some(proc_) = crate::compat::linux::proc::PROCS.lock().get_mut(&pid) {
        proc_.ns.jail = j.jid;
        proc_.ns.uts = j.uts;
        proc_.ns.ipc = j.ipc;
        if j.vnet {
            proc_.ns.net = j.net;
        }
    }
    // (review: every thread of the process, not only the caller)
    let bound = r::jailed_bound(&j);
    for tid in crate::compat::linux::proc::thread_ids_of(pid) {
        crate::task::SCHEDULER.lock().with_task_mut(crate::task::TaskId(tid), |t| t.caps.limit_bound(bound));
    }
    crate::task::with_current_task_mut(|t| t.caps.limit_bound(bound));
    crate::compat::linux::ident_changed();
    USED.store(true, Ordering::Relaxed);
    0
}

/// `jail_remove(jid)`: the jail (and those below it) die; their processes get `SIGKILL`.
fn remove(jid: i64) -> i64 {
    if !may_admin() {
        return EPERM;
    }
    if jid <= 0 || jid > u32::MAX as i64 {
        return EINVAL;
    }
    let (_, pid) = crate::compat::linux::proc::current_ids();
    let me = jail_of(pid);
    let gone = match with_table(|t| t.remove(me, jid as u32)) {
        Ok(g) => g,
        Err(e) => return e,
    };
    let victims: Vec<u64> = crate::compat::linux::proc::PROCS.lock().values().filter(|p| !p.zombie && gone.contains(&p.ns.jail) && p.pid != pid).map(|p| p.pid).collect();
    for v in victims {
        crate::compat::linux::proc::post_process(v, 9);
    }
    prune();
    0
}

/// `ioctl(s, SIOCSIFVNET / SIOCSIFRVNET, ifreq)`: `ifr_jid` (offset 16) becomes the jail's
/// network namespace before lx-net moves the interface (`None`: another ioctl).
pub fn if_vnet(f: &SyscallFrame, a: [u64; 6]) -> Option<i64> {
    const SIOCSIFVNET: u32 = 0xc020_695a;
    const SIOCSIFRVNET: u32 = 0xc020_695b;
    let cmd = a[1] as u32;
    if cmd != SIOCSIFVNET && cmd != SIOCSIFRVNET {
        return None;
    }
    let Ok(mut b) = crate::compat::linux::vfs::copy_in(a[2], 32) else { return Some(EFAULT) };
    let jid = i32::from_le_bytes(b[16..20].try_into().unwrap());
    let (_, pid) = crate::compat::linux::proc::current_ids();
    let me = jail_of(pid);
    let visible = jid > 0 && with_table(|t| t.jails.get(&(jid as u32)).is_some_and(|j| t.visible(me, j)));
    let Some(ns) = vnet_of(jid as u32).filter(|_| visible) else { return Some(-6) }; // ENXIO
    b[16..20].copy_from_slice(&(ns as u32).to_le_bytes());
    let s = scratch(f, 32);
    if crate::compat::linux::vfs::copy_out(s, &b).is_err() {
        return Some(EFAULT);
    }
    Some(super::linux_call(16, [a[0], cmd as u64, s, 0, 0, 0]))
}

/// Whether the jail `jid` has its own network stack, and its namespace (lx-net, jls).
pub fn vnet_of(jid: u32) -> Option<u64> {
    with_table(|t| t.jails.get(&jid).filter(|j| j.vnet).map(|j| j.net))
}
