//! # The file calls (wave 7, Group 7-2)
//!
//! The path calls and the calls on handles that vfs-server answers, on top of the core's
//! walk, caches and zfs-server client (Group 7-1). The kernel sends a call here only once
//! vfs-server claimed its number ([`claim_all`], `LX_FH_CLAIM`); it carries the caller's
//! context (`LxCall::root`/`cwd` and mounts, the directory descriptor of an `*at` call as
//! `at_kind`/`at_ino`, a handle's offset and flags, `fs_flags`). Handles are the kernel's: an
//! `open` makes one with `LX_FH_INSTALL` and vfs-server keeps nothing of it.
//!
//! **What goes back to the kernel** (the answer "redirect to service 0", [`KERNEL`]): what
//! vfs-server does not serve yet, decided before anything is changed:
//! - a walk that ends in `/proc`, `/sys` or `/dev` (the kernel serves them by name until
//!   group 7-4), a descriptor that is not a pool handle, a root or working directory outside
//!   the pool, a mount namespace of its own or FUSE mounts (until group 7-3);
//! - callers whose calls make events or checks only the kernel has: Landlock, fanotify,
//!   ABAC (and inotify for the changes);
//! - `open` of anything but an existing regular file or directory, `O_PATH`, `O_TMPFILE`,
//!   creating and truncating opens.
//!
//! The modules: [`enc`] (result layouts), `ctxt` (the caller's context), `stat` (the `stat`
//! family, `access`, `readlink`, `statfs`), `dir` (`getdents64`, `getdents`), `open`,
//! `change` (attributes and names), `rules` (decisions, host-tested).

pub mod enc;
// wave10 GV1: ACL changes (pure), mknod/link and open's making half, the xattr calls
pub mod acl;
mod make;
mod xattr;
pub mod change;
// wave10 GV2: chdir, fchdir; the names other services serve in `/sys` and `/dev`
mod cwd;
pub mod served;
// (crate-visible: 7-3's mount calls use the same caller context)
pub(crate) mod ctxt;
mod dir;
mod open;
pub mod rules;
mod stat;
// wave12 GFS: FreeBSD's file calls (`pers` 2): the layouts and the calls without a Linux twin
pub mod fbsd;

use core::sync::atomic::{AtomicU64, Ordering};

use hydra_rt::svcrt::{self, Answer, Cx};
use hydra_rt::sys;

use crate::proto::{LX_FH_CLAIM};

pub use ctxt::KERNEL;
pub use change::tell_kernel; // wave11 GF

/// The calls this module serves (x86-64 numbers): stat, lstat, newfstatat, statx, access,
/// faccessat, faccessat2, readlink, readlinkat, statfs, open, openat;
/// chmod, fchmodat, fchmod, chown, lchown, fchownat, fchown, truncate, ftruncate,
/// utimensat; mkdir, mkdirat, symlink, symlinkat, unlink, rmdir, unlinkat, rename,
/// renameat, renameat2; (wave10 GV1) creat, mknod, mknodat, link, linkat, the twelve xattr
/// calls, utime, utimes, futimesat, fchmodat2, fstatfs.
pub const CLAIMED: &[u64] = &[
    // read-only. getdents64/getdents (217, 78) are served by `dir.rs` but not claimed: with
    // them a warm `find /usr` took 0.87-0.93 s against the kernel's 0.46-0.52 s; without,
    // 0.44-0.48 s (budget runs bA5/bA6/bG1, 2026-11-21). `calls=...` can claim them for tests.
    4, 6, 262, 332, 21, 269, 439, 89, 267, 137, 2, 257,
    90, 268, 91, 92, 94, 260, 93, 76, 77, 280, // attributes
    83, 258, 88, 266, 87, 84, 263, 82, 264, 316, // names
    // wave10 GV1: creat, mknod, mknodat, link, linkat, the xattr calls, utime, utimes,
    // futimesat, fchmodat2, fstatfs
    85, 133, 259, 86, 265, 188, 189, 190, 191, 192, 193, 194, 195, 196, 197, 198, 199, 132, 235, 261, 452, 138,
    // wave10 GV2: chdir, fchdir
    80, 81,
    // wave12 GFS: FreeBSD's getfsstat, pathconf/lpathconf, fpathconf, __realpathat,
    // getdirentries (Hydra-private numbers; only FreeBSD programs make them)
    crate::proto::LX_FBSD_GETFSSTAT,
    crate::proto::LX_FBSD_PATHCONF,
    crate::proto::LX_FBSD_FPATHCONF,
    crate::proto::LX_FBSD_REALPATHAT,
    crate::proto::LX_FBSD_GETDIRENTRIES,
];

/// Calls served here but claimed only on request (`calls=...`): getdents64, getdents.
pub const EXTRA: &[u64] = &[217, 78];

// wave7 G7-4 begin: redirects to the Linux services' pseudo file systems
/// Calls redirected to linux-server (`/proc`, `/sys`) since start.
pub static TO_PSEUDO: AtomicU64 = AtomicU64::new(0);
/// `pseudo=0` among the program's arguments: `/proc` and `/sys` stay the kernel's.
static PSEUDO_OFF: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);
/// The tag of a [`pseudo_redirect`] error (bits 60..64 = 0b1001; `KERNEL` is `i64::MIN`).
const PSEUDO_TAG: u64 = 0x9 << 60;

/// The error a walk that ended in a served mount answers: a redirect to linux-server for
/// `/proc` and `/sys` (when the rest of the path is the argument's suffix), else [`KERNEL`].
/// [`answer`] makes the redirect, for the calls linux-server serves.
pub fn pseudo_redirect(c: &crate::proto::LxCall, r: &crate::walk::Redirect) -> i64 {
    use crate::proto::{LXS_LINUX, LXS_PROC, LXS_TTY, LX_VFS_PSEUDO_DEVPTS, LX_VFS_PSEUDO_PROC, LX_VFS_PSEUDO_SYS};
    let obj = r.obj & 0xFFFF_FFFF;
    // (wave10 GV2: and `/dev/pts`, the terminal service's)
    let known = ((r.svc == LXS_PROC || r.svc == LXS_LINUX) && (obj == LX_VFS_PSEUDO_PROC || obj == LX_VFS_PSEUDO_SYS)) || (r.svc == LXS_TTY && obj & 0xFF == LX_VFS_PSEUDO_DEVPTS);
    match r.tail {
        Some(t) if !PSEUDO_OFF.load(Ordering::Relaxed) && known && t < 1 << 20 => {
            (PSEUDO_TAG | (r.svc as u64) << 48 | obj << 36 | t as u64) as i64
        }
        // wave13 GKW: symbolic links led there (`/dev/stdin`, `/etc/mtab`): the kernel keeps
        // the rest of the path for the call and sends it on with it (`LX_REDIR_TEXT`)
        None if !PSEUDO_OFF.load(Ordering::Relaxed) && known && retext_call(c.nr) => {
            let w = r.text.len() as u64 | (r.svc as u64) << 32;
            match hydra_rt::sys::lx_obj(crate::proto::LX_FH_RETEXT, c.id, r.text.as_ptr() as u64, w) {
                Ok(_) => (PSEUDO_TAG | (r.svc as u64) << 48 | obj << 36 | TEXT_TAIL as u64) as i64,
                Err(e) => e,
            }
        }
        _ => KERNEL,
    }
}

// wave13 GKW begin
/// The tail in the caller's path of a walk's redirect `e` (`None`: not one, or a kept text).
pub fn pseudo_tail(e: i64) -> Option<u32> {
    pseudo_of(e).map(|(_, _, t)| t).filter(|&t| t != TEXT_TAIL)
}

/// Whether `e` is a walk's redirect to lx-proc (`/proc`).
pub fn proc_redirect(e: i64) -> bool {
    pseudo_of(e).is_some_and(|(s, _, _)| s == crate::proto::LXS_PROC)
}

/// A landlocked caller's open below the mount another service serves (`tail` where its part
/// starts): the open's rights on the directory the mount is in (`EACCES` when refused; a path
/// that symbolic links led there: refused).
fn landlock_above(cx: &Cx, tail: u32) -> Result<(), i64> {
    let c = &cx.c;
    let Some(d) = crate::policy::domain(c)? else { return Ok(()) };
    if tail == TEXT_TAIL {
        return Err(-13);
    }
    let (ptr, flags) = if cx.nr == 2 { (cx.args[0], cx.args[1] as u32) } else { (cx.args[1], cx.args[2] as u32) };
    let path = cx.user_cstr(ptr)?;
    let mut prefix = path.get(..tail as usize).ok_or(-13i64)?;
    while prefix.len() > 1 && prefix.last() == Some(&b'/') {
        prefix = &prefix[..prefix.len() - 1];
    }
    let k = ctxt::call(c)?;
    let start = k.start(c, prefix)?;
    match crate::walk::walk_parent(&k.w, &k.who, start, prefix)? {
        crate::walk::ParentWalked::Found(p) => {
            let want = crate::policy::ll::open_rights(flags, flags & rules::O_DIRECTORY != 0);
            if crate::policy::refused_below(&d, p.dir, want) != 0 {
                return Err(-13);
            }
            Ok(())
        }
        crate::walk::ParentWalked::Redirect(_) => Err(-13),
    }
}

/// Magic links of the caller's own process followed from here since start.
pub static MAGIC_SELF: AtomicU64 = AtomicU64::new(0);

/// The path argument of call `cx` for [`self_link`], and whether the call follows a last
/// magic link (`None`: not a call that may follow one).
fn follow_arg(cx: &Cx) -> Option<(u64, bool)> {
    const NOFOLLOW: u64 = 0x100;
    const O_NOFOLLOW: u64 = 0o400000;
    let a = cx.args;
    Some(match cx.nr {
        2 => (a[0], a[1] & O_NOFOLLOW == 0),
        257 => (a[1], a[2] & O_NOFOLLOW == 0),
        4 | 21 | 137 | 191 | 194 => (a[0], true),
        262 => (a[1], a[3] & NOFOLLOW == 0),
        332 => (a[1], a[2] & NOFOLLOW == 0),
        439 => (a[1], a[3] & NOFOLLOW == 0),
        269 => (a[1], true),
        6 | 192 | 195 | 89 => (a[0], false),
        267 => (a[1], false),
        _ => return None,
    })
}

/// A path whose part below the proc mount (from byte `tail`) goes through a magic link of
/// the caller's own process (`self`, `thread-self` or its own ID: `fd/N`, `exe`, `cwd`,
/// `root`), with something after it or followed by the call: the redirect's object
/// (`LX_MAGIC_SELF`) and where the part below the link starts in the path. Anything less
/// plain (`.`/`..` before the link, another process) is lx-proc's.
fn self_link(cx: &Cx, tail: u32) -> Option<(u64, u32)> {
    use crate::proto::{lx_magic_obj, LX_MAGIC_CWD, LX_MAGIC_EXE, LX_MAGIC_FD, LX_MAGIC_ROOT, LX_MAGIC_SELF};
    let (ptr, follows) = follow_arg(cx)?;
    let p = cx.user_cstr(ptr).ok()?;
    let t = p.get(tail as usize..)?;
    let mut comps: alloc::vec::Vec<(&[u8], usize)> = alloc::vec::Vec::new();
    let mut at = 0;
    for x in t.split(|&b| b == b'/') {
        let end = at + x.len();
        at = end + 1;
        if !x.is_empty() {
            comps.push((x, end));
        }
        if comps.len() == 3 {
            break;
        }
    }
    // (wave17 G17-A: its own number in its process view, not its system-wide ID)
    if comps.is_empty() || !cx.c.names_self(comps[0].0) || comps.len() < 2 {
        return None;
    }
    let (kind, fd, end) = match comps[1].0 {
        b"fd" if comps.len() == 3 => {
            let n = comps[2].0;
            if n.is_empty() || n.len() > 9 || !n.iter().all(|b| b.is_ascii_digit()) || (n.len() > 1 && n[0] == b'0') {
                return None;
            }
            (LX_MAGIC_FD, core::str::from_utf8(n).ok()?.parse::<u64>().ok()?, comps[2].1)
        }
        b"exe" => (LX_MAGIC_EXE, 0, comps[1].1),
        b"cwd" => (LX_MAGIC_CWD, 0, comps[1].1),
        b"root" => (LX_MAGIC_ROOT, 0, comps[1].1),
        _ => return None,
    };
    // (the link itself: only for a call that follows it; something below it: any call the
    // kernel can send on)
    let below = t[end..].iter().any(|&b| b != b'/');
    if !below && !follows {
        return None;
    }
    if below && !crate::calls::magic_walk_call(cx.nr) {
        return None;
    }
    Some((lx_magic_obj(kind, fd) | LX_MAGIC_SELF, tail + end as u32))
}

/// Whether call `nr` may walk below a magic link (`lx::magic`'s path calls).
pub fn magic_walk_call(nr: u64) -> bool {
    retext_call(nr)
}

/// The tail of a [`pseudo_redirect`] whose rest the kernel keeps as text.
const TEXT_TAIL: u32 = 0xF_FFFF;

/// The calls whose path the kernel can send on as a kept text (`magic::path_arg`'s).
fn retext_call(nr: u64) -> bool {
    matches!(nr, 2 | 85 | 4 | 6 | 21 | 89 | 76 | 80 | 90 | 92 | 94 | 132 | 235 | 188 | 189 | 191 | 192 | 194 | 195 | 197 | 198 | 137 | 83 | 84 | 87 | 133)
        || matches!(nr, 257 | 262 | 332 | 269 | 439 | 267 | 268 | 452 | 260 | 261 | 280 | 258 | 263 | 259)
}

/// The redirect of a walk's answer: to the service, with the tail in the caller's path or
/// (`TEXT_TAIL`) the kernel's kept text.
fn redirect_to(cx: &Cx, svc: u8, obj: u64, tail: u32) -> Answer {
    if tail == TEXT_TAIL {
        return svcrt::redirect(cx.page(), crate::proto::LX_REDIR_TEXT, obj, 0);
    }
    svcrt::redirect(cx.page(), svc, obj, tail)
}
// wave13 GKW end

/// wave12 GFS: whether error `e` is a [`pseudo_redirect`] (a walk that ended where another
/// service serves the names).
pub fn is_redirect(e: i64) -> bool {
    pseudo_of(e).is_some()
}

/// The redirect a [`pseudo_redirect`] error names: `(service, object, tail)`.
fn pseudo_of(e: i64) -> Option<(u8, u64, u32)> {
    let v = e as u64;
    (e != KERNEL && v >> 60 == PSEUDO_TAG >> 60).then(|| (((v >> 48) & 0xFF) as u8, (v >> 36) & 0xFFF, (v & 0xF_FFFF) as u32))
}

/// Calls linux-server serves under `/proc` and `/sys` (stat family, access, readlink,
/// open); the others go to the kernel straight away.
fn pseudo_served(nr: u64) -> bool {
    matches!(nr, 4 | 6 | 262 | 332 | 21 | 269 | 439 | 89 | 267 | 2 | 257)
}

/// wave10 GV2: calls the terminal service serves under `/dev/pts` (also chmod, chown); the
/// others are refused there (`EPERM`, as devpts refuses making and removing names).
fn pts_served(nr: u64) -> bool {
    pseudo_served(nr) || matches!(nr, 90 | 268 | 452 | 92 | 94 | 260 | 137)
}
// wave7 G7-4 end

/// Calls answered here, and sent back to the kernel, since start.
pub static SERVED: AtomicU64 = AtomicU64::new(0);
/// See [`SERVED`].
pub static TO_KERNEL: AtomicU64 = AtomicU64::new(0);
/// wave10 GV2: device opens answered with the device's number (`LX_REDIR_DEV`) since start.
pub static DEV_OPENS: AtomicU64 = AtomicU64::new(0);
/// wave24 24-O: walk steps whose object's attributes were of another generation than its
/// lookup saw (looked up again), and opens whose handle the kernel refused for that reason
/// (`ESTALE`: made again).
pub static STALE_WALKS: AtomicU64 = AtomicU64::new(0);
/// See [`STALE_WALKS`].
pub static STALE_INSTALLS: AtomicU64 = AtomicU64::new(0);

/// Claims every call of [`CLAIMED`] (once online; `calls=0` among the program's arguments
/// leaves them all to the kernel). `calls=4,6,...`: only these (also [`EXTRA`]). Returns how many the kernel took.
pub fn claim_all(args: &[&str]) -> usize {
    if args.iter().any(|a| *a == "pseudo=0") {
        PSEUDO_OFF.store(true, Ordering::Relaxed); // wave7 G7-4
    }
    if args.iter().any(|a| *a == "calls=0") {
        return 0;
    }
    // `calls=4,6,...`: only these
    let only: Option<alloc::vec::Vec<u64>> = args.iter().find_map(|a| a.strip_prefix("calls=")).map(|l| l.split(',').filter_map(|n| n.parse().ok()).collect());
    let list: alloc::vec::Vec<u64> = match only {
        // (also the calls served here but not claimed by default)
        Some(o) => o.into_iter().filter(|nr| CLAIMED.contains(nr) || EXTRA.contains(nr)).collect(),
        None => CLAIMED.to_vec(),
    };
    list.iter().filter(|&&nr| sys::lx_obj(LX_FH_CLAIM, nr, 1, 0).is_ok()).count()
}

/// Serves forwarded call `cx` if it is one of this module's (`None`: not one).
pub fn serve(cx: &Cx) -> Option<Answer> {
    let r = match cx.nr {
        4 | 6 | 262 | 332 => stat::stat(cx),
        21 | 269 | 439 => stat::access(cx),
        89 | 267 => stat::readlink(cx),
        137 => stat::statfs(cx),
        217 | 78 => dir::getdents(cx),
        2 | 257 | 85 => return Some(open::serve(cx)), // (wave7 G7-5: FIFOs redirect to LXS_IPC)
        90 | 268 | 91 | 92 | 94 | 260 | 93 | 76 | 77 | 280 | 132 | 235 | 261 | 452 => change::attrs(cx),
        // wave10 GV1 begin
        133 | 259 => make::mknod(cx),
        86 | 265 => make::link(cx),
        188..=199 => xattr::serve(cx),
        138 => stat::fstatfs(cx),
        // wave10 GV1 end
        // wave10 GV2: chdir, fchdir
        80 => cwd::chdir(cx),
        81 => cwd::fchdir(cx),
        83 | 258 => change::mkdir(cx),
        // wave12 GFS: FreeBSD's calls without a Linux twin
        // (review: a Linux task reaching these numbers gets ENOSYS, not the FreeBSD code)
        n if n >= crate::proto::LX_FBSD_FS_BASE && n < crate::proto::LX_FBSD_FS_BASE + 32 && !hydra_rt::fbsd::private_call_allowed(n, cx.c.pers) => Err(-38),
        n if n >= crate::proto::LX_FBSD_FS_BASE && n < crate::proto::LX_FBSD_FS_BASE + 32 => match fbsd::serve(cx) {
            Some(r) => r,
            None => return None,
        },
        88 | 266 => change::symlink(cx),
        87 | 84 | 263 => change::unlink(cx),
        82 | 264 | 316 => change::rename(cx),
        _ => return None,
    };
    Some(answer(cx, r))
}

/// The answer for result `r` (`Err(KERNEL)`: the kernel's code answers the call).
pub fn answer(cx: &Cx, r: Result<i64, i64>) -> Answer {
    // wave9 G6b-2 begin: the walk has to ask a FUSE daemon: the call waits and runs again
    // from the reply (`crate::fuse`); a call that cannot is the kernel's
    // wave11 GF: a change went to the daemon: its reply answers the call
    if r == Err(crate::fuse::STARTED) {
        SERVED.fetch_add(1, Ordering::Relaxed);
        return (0, crate::proto::LX_REPLY_PENDING);
    }
    let r = match r {
        Err(e) if crate::fuse::is_miss(e) => {
            if crate::fuse::wait_miss(e, &cx.c) {
                return (0, crate::proto::LX_REPLY_PENDING);
            }
            Err(KERNEL)
        }
        r => r,
    };
    // A call run again after a FUSE reply has no page: "the kernel answers" is told with
    // the result (`crate::rerun`)
    if cx.page().is_null() {
        if let Err(e) = r {
            if e == KERNEL || pseudo_of(e).is_some() {
                TO_KERNEL.fetch_add(1, Ordering::Relaxed);
                return (0, crate::proto::LX_REPLY_REDIRECT);
            }
        }
    }
    // wave9 G6b-2 end
    // wave7 G7-4: a walk into `/proc` or `/sys`: linux-server serves the call
    if let Err(e) = r {
        if let Some((svc, obj, tail)) = pseudo_of(e) {
            // wave13 GKW: the caller's own magic links (`self/fd/N`, `self/exe`, ...): followed
            // from here, without lx-proc (no rule to check for its own process)
            if svc == crate::proto::LXS_PROC && obj == crate::proto::LX_VFS_PSEUDO_PROC && tail != TEXT_TAIL && cx.c.ll_dom == 0 {
                if let Some((o, at)) = self_link(cx, tail) {
                    MAGIC_SELF.fetch_add(1, Ordering::Relaxed);
                    SERVED.fetch_add(1, Ordering::Relaxed);
                    return svcrt::redirect(cx.page(), crate::proto::LX_REDIR_MAGIC, o, at);
                }
            }
            // wave10 GV2: under /dev/pts: the terminal service's calls, the others refused
            let pts = svc == crate::proto::LXS_TTY;
            if pts && !pts_served(cx.nr) && !(cx.c.ll_dom != 0 && matches!(cx.nr, 2 | 257)) {
                SERVED.fetch_add(1, Ordering::Relaxed);
                return (-1, 0);
            }
            // (wave9 G6b-3: a landlocked caller's open there is the kernel's: its lexical chain)
            // (wave11 GF: and an efivars unlink, linux-server's)
            // (review 2: not for a landlocked caller, as its opens there)
            let efi_unlink = svc == crate::proto::LXS_LINUX && obj == crate::proto::LX_VFS_PSEUDO_SYS && matches!(cx.nr, 87 | 263) && cx.c.ll_dom == 0;
            // (wave13 GKW: lx-proc answers every path call under /proc)
            let proc_more = svc == crate::proto::LXS_PROC;
            // wave13 GKW: a landlocked caller's open there: its Landlock rules on the
            // directories above the mount (no rule can name a directory below it: those are
            // the service's names), then the service's
            let ll_open = cx.c.ll_dom != 0 && matches!(cx.nr, 2 | 257);
            if ll_open && (pseudo_served(cx.nr) || proc_more) {
                if let Err(e) = landlock_above(cx, tail) {
                    SERVED.fetch_add(1, Ordering::Relaxed);
                    return (e, 0);
                }
            }
            if pseudo_served(cx.nr) || (pts && pts_served(cx.nr)) || efi_unlink || proc_more {
                let n = TO_PSEUDO.fetch_add(1, Ordering::Relaxed) + 1;
                if n == 1 || (n >= 1024 && n.is_power_of_two()) {
                    hydra_rt::println!("[vfs-server] {} calls redirected to the Linux services (/proc, /sys, /dev/pts)", n);
                }
                return redirect_to(cx, svc, obj, tail);
            }
            // wave13 GKW: the calls /sys's service does not take (it serves the stat family,
            // access, readlink, open): no extended attributes, no changes there
            SERVED.fetch_add(1, Ordering::Relaxed);
            return (match cx.nr {
                191 | 192 => -95, // EOPNOTSUPP
                194 | 195 => 0,
                188 | 189 | 197 | 198 => -95,
                _ => -13, // EACCES
            }, 0);
        }
    }
    match r {
        Err(KERNEL) => {
            TO_KERNEL.fetch_add(1, Ordering::Relaxed);
            svcrt::redirect(cx.page(), 0, 0, 0)
        }
        Ok(v) | Err(v) => {
            SERVED.fetch_add(1, Ordering::Relaxed);
            (v, 0)
        }
    }
}
