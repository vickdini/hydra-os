//! # `/proc` served by lx-proc (wave 10, Group 7b-2; from linux-server's wave 7 Group 7-4)
//!
//! The file service (vfs-server) answers a path call whose walk ends under `/proc` with a
//! redirect to `LXS_PROC` (`docs/vfs-design.md` section 5): the same call arrives here with
//! `redir_obj` = the mount's object (`LX_VFS_PSEUDO_PROC`) and `redir_tail` = where the
//! part below the mount starts in the path argument.
//!
//! - [`path::classify`] decides what the tail names. What lx-proc does not serve goes on to
//!   the kernel (the redirect to service 0): its in-kernel code answers as before.
//! - `stat`/`lstat`/`newfstatat`/`statx`, `access`/`faccessat`/`faccessat2`, `readlink`
//!   (`/proc/self`, `/proc/thread-self`) and `open`/`openat` (read-only) are served.
//! - An open file is a **kernel-held snapshot** (`src/lx/procsnap.rs`): its text is made
//!   here at open from the kernel's info primitives (`LX_INFO_TASK`, `_SYS`, `_ARGS`,
//!   `_MAPS`; op 75 for the limits; lx-ipc's info call for `sysvipc`) and handed to the
//!   kernel with `LX_OBJ_PSNAP(LX_PSNAP_INSTALL)`. Reads, seeks, `fstat` and close never come
//!   here; a rewind or a `pread` at 0 comes back as `LX_KCALL_PREMAKE` with the file's
//!   identity ([`remake`]), so nothing is kept here per open file (restarts lose nothing).
//! - wave11 GP: also `/proc` itself and the process directories (listed into a kernel-held
//!   *directory snapshot*: `getdents64` and `rewinddir` as a file's reads and rewinds), the
//!   `/proc/sys` directories, the magic links (`readlink`, `lstat`; following one is the
//!   kernel's: it holds the handle), `fdinfo/N`, `auxv`, `cgroup`, `mountinfo`, `mounts`,
//!   the namespace maps, the OOM numbers, `filesystems`, `swaps`, `locks`, `asound`, the
//!   random UUIDs; and callers in a PID or user namespace of their own (the primitives
//!   translate their IDs). Calls relative to a `/proc` directory descriptor come here
//!   straight from the kernel (`LX_PROC_AT_DIRFD`).
//!
//! `pseudo=0` among the program's arguments sends every redirected call to the kernel.

pub mod path;
pub mod text;

use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use hydra_rt::protocol::*;
use hydra_rt::svcrt::{self, Answer, Cx};
use hydra_rt::sys;

use path::{Dir, File, Link, PidFile, Target, Who};

const ENOENT: i64 = -2;
const ESRCH: i64 = -3;
const EIO: i64 = -5;
const EACCES: i64 = -13;
const EINVAL: i64 = -22;
const ENOTDIR: i64 = -20;

const S_IFREG: u32 = 0o100000;
const S_IFLNK: u32 = 0o120000;
const S_IFDIR: u32 = 0o040000;
const O_ACCMODE: u64 = 3;
const O_CREAT: u64 = 0o100;

const O_DIRECTORY: u64 = 0o200000;
const O_PATH: u64 = 0o10000000;
const O_TMPFILE: u64 = 0o20000000 | O_DIRECTORY;
const O_NONBLOCK: u64 = 0o4000;
const O_CLOEXEC: u64 = 0o2000000;
/// The size `stat` reports for a generated file (as the in-kernel copy does).
const GEN_SIZE: u64 = 512;

/// `pseudo=0`: everything goes to the kernel.
static OFF: AtomicBool = AtomicBool::new(false);
/// Redirected calls served here, and sent on to the kernel.
pub static SERVED: AtomicU64 = AtomicU64::new(0);
/// See [`SERVED`].
pub static TO_KERNEL: AtomicU64 = AtomicU64::new(0);

/// Reads the program's arguments (`pseudo=0`).
pub fn init(args: &[&str]) {
    if args.iter().any(|a| *a == "pseudo=0") {
        OFF.store(true, Ordering::Relaxed);
    }
}

/// Whether `nr` is a path call this module serves when redirected here.
pub fn is_path_call(nr: u64) -> bool {
    // (wave13 GKW: and statfs, getxattr, lgetxattr, listxattr, llistxattr)
    matches!(nr, 4 | 6 | 262 | 332 | 21 | 269 | 439 | 89 | 267 | 2 | 257 | 137 | 191 | 192 | 194 | 195)
}

/// The answer that sends the call on to the kernel's own code.
fn kernel(cx: &Cx) -> Answer {
    TO_KERNEL.fetch_add(1, Ordering::Relaxed);
    svcrt::redirect(cx.page(), 0, 0, 0)
}

fn done(r: i64) -> Answer {
    let n = SERVED.fetch_add(1, Ordering::Relaxed) + 1;
    // (the first one, then at every power of two from 1024: the logs show the split)
    if n == 1 || (n >= 1024 && n.is_power_of_two()) {
        hydra_rt::println!("[lx-proc] /proc: {} calls served, {} sent to the kernel", n, TO_KERNEL.load(Ordering::Relaxed));
    }
    (r, 0)
}

/// The path argument of path call `cx`.
fn path_arg(cx: &Cx) -> u64 {
    match cx.nr {
        4 | 6 | 21 | 89 | 2 | 137 | 191 | 192 | 194 | 195 => cx.args[0],
        // (wave13 GKW: the other calls under /proc)
        80 | 83 | 84 | 85 | 87 | 90 | 92 | 94 | 76 | 132 | 133 | 235 | 188 | 189 | 197 | 198 => cx.args[0],
        88 => cx.args[1],
        266 => cx.args[2],
        _ => cx.args[1],
    }
}

// wave13 GKW begin
/// The other file calls the file service sends here under `/proc` (since wave 13 every path
/// call there is lx-proc's): chdir, the changes, making and removing names.
pub fn is_other_call(nr: u64) -> bool {
    matches!(nr, 80 | 83 | 84 | 85 | 87 | 88 | 90 | 92 | 94 | 76 | 132 | 133 | 235 | 188 | 189 | 197 | 198 | 258 | 259 | 260 | 261 | 263 | 266 | 268 | 280 | 452)
}

/// `chdir` into `/proc` (a directory: the working directory is that `/proc` directory, which
/// the kernel keeps by its path; relative calls from it come here) or through a magic link.
fn chdir(cx: &Cx, target: Target, plen: usize) -> Answer {
    let me = own_pid(cx);
    let d = match target {
        Target::Link(who, l) if !matches!(l, Link::Ns(..)) => return follow(cx, who, l, plen),
        Target::SelfLink(false) => Dir::Pid(Who::Pid(me)),
        Target::Dir(d) => match d {
            Dir::Pid(Who::Caller) => Dir::Pid(Who::Pid(me)),
            Dir::Task(Who::Caller) => Dir::Task(Who::Pid(me)),
            Dir::Thread(Who::Caller, t) => Dir::Thread(Who::Pid(me), t),
            Dir::Fd(Who::Caller) => Dir::Fd(Who::Pid(me)),
            Dir::FdInfo(Who::Caller) => Dir::FdInfo(Who::Pid(me)),
            Dir::Ns(Who::Caller) => Dir::Ns(Who::Pid(me)),
            d => d,
        },
        Target::SelfLink(true) => match own_tid(cx) {
            Ok(t) => Dir::Thread(Who::Pid(me), t),
            Err(e) => return done(e),
        },
        Target::Missing | Target::Kernel => return done(ENOENT),
        _ => return done(ENOTDIR),
    };
    // (the process must be there; its directories are 0555, the fd directories 0500)
    if let Err(e) = dir_facts(cx.id, d) {
        return done(e);
    }
    let name = if d == Dir::Root { alloc::string::String::from("/proc") } else { alloc::format!("/proc/{}", path::dir_tail(d)) };
    let mut s = LxSnapIo::EMPTY;
    let n = name.len().min(LX_OBJ_NAME_MAX);
    s.name[..n].copy_from_slice(&name.as_bytes()[..n]);
    s.name_len = n as u32;
    done(match sys::lx_obj(LX_OBJ_PSNAP, cx.id, LX_PSNAP_CHDIR, &s as *const LxSnapIo as u64) {
        Ok(_) => 0,
        Err(e) => e,
    })
}

/// The changes, and making or removing names, under `/proc`: through a magic link the file
/// service does them on the link's object (or below it); procfs itself takes none (`EACCES`;
/// extended attributes `EOPNOTSUPP`; a name that is not there `ENOENT`).
fn change(cx: &Cx, target: Target, plen: usize) -> Answer {
    const EOPNOTSUPP: i64 = -95;
    const EEXIST: i64 = -17;
    const AT_SYMLINK_NOFOLLOW: u64 = 0x100;
    let nofollow_flag = match cx.nr {
        268 | 452 | 280 => cx.args[3] & AT_SYMLINK_NOFOLLOW != 0,
        260 => cx.args[4] & AT_SYMLINK_NOFOLLOW != 0,
        _ => false,
    };
    // (the calls that follow a last magic link: chmod, chown, truncate, utime(s), setxattr,
    // removexattr, and the *at forms without AT_SYMLINK_NOFOLLOW)
    let follows_last = matches!(cx.nr, 90 | 92 | 76 | 132 | 235 | 188 | 197 | 261) || (matches!(cx.nr, 268 | 452 | 260 | 280) && !nofollow_flag);
    let making = matches!(cx.nr, 83 | 258 | 133 | 259 | 88 | 266); // (w22-s: creat is open's)
    match target {
        Target::Link(who, l) if follows_last && !matches!(l, Link::Ns(..)) => follow(cx, who, l, plen),
        Target::Missing | Target::Kernel if making => done(EACCES),
        Target::Missing | Target::Kernel => done(ENOENT),
        _ if making => done(EEXIST),
        _ if matches!(cx.nr, 188 | 189 | 197 | 198) => done(EOPNOTSUPP),
        _ => done(EACCES),
    }
}
// wave13 GKW end

/// Serves a path call the file service redirected here (wave11 GP: or the kernel sent here,
/// relative to a `/proc` directory descriptor).
pub fn redirected(cx: &Cx) -> Answer {
    let c = &cx.c;
    if OFF.load(Ordering::Relaxed) || c.redir_tail == u32::MAX {
        return kernel(cx);
    }
    let Ok(p) = cx.user_cstr(path_arg(cx)) else { return kernel(cx) };
    // wave11 GP: relative to a `/proc` directory snapshot: its path, then the call's
    let owned;
    // (wave13 GKW: or to a working directory under /proc, `LX_PROC_AT_CWD`)
    let tail: &[u8] = if c.redir_obj & (LX_PROC_AT_DIRFD | LX_PROC_AT_CWD) != 0 {
        let mut d = LxSnapIo::EMPTY;
        d.ident[0] = if c.redir_obj & LX_PROC_AT_CWD != 0 { (-100i64) as u64 } else { cx.args[0] };
        if let Err(e) = sys::lx_obj(LX_OBJ_PSNAP, cx.id, LX_PSNAP_IDENT, &mut d as *mut LxSnapIo as u64) {
            return done(e);
        }
        // (wave13 GKW: a directory snapshot names its directory by its identity, whatever the
        // mount point it was opened under)
        let base = match path::dir_of_ident(d.ident) {
            Some((dir, _)) if c.redir_obj & LX_PROC_AT_DIRFD != 0 => {
                let t = path::dir_tail(dir);
                if t.is_empty() { alloc::string::String::from("/proc") } else { alloc::format!("/proc/{}", t) }
            }
            _ => alloc::string::String::from_utf8_lossy(&d.name[..(d.name_len as usize).min(d.name.len())]).into_owned(),
        };
        match path::relative_tail(base.as_bytes(), &p) {
            Some(t) => {
                owned = t;
                &owned
            }
            None => return done(ENOENT),
        }
    } else {
        match p.get(c.redir_tail as usize..) {
            Some(t) => t,
            None => return kernel(cx),
        }
    };
    let obj = c.redir_obj & 0xFFFF_FFFF;
    let target = path::classify(obj, tail);
    // wave13 GKW begin: a walk through a magic link: decided here, the rest walked by the
    // file service from the link's object (the offset in the caller's own path)
    if let Target::Through(who, link, off) = target {
        let lead = tail.len().saturating_sub(p.len());
        let user_off = if c.redir_obj & LX_PROC_AT_DIRFD != 0 { off.checked_sub(lead) } else { Some(c.redir_tail as usize + off) };
        return match (link, user_off) {
            (Link::Ns(..), _) => done(ENOTDIR),
            (_, Some(u)) => follow(cx, who, link, u),
            (_, None) => done(ENOENT),
        };
    }
    // wave13 GKW: a magic link followed by the stat family, access or open
    if let Target::Link(who, l) = target {
        const O_NOFOLLOW: u64 = 0o400000;
        let oflags = path::open_flags(cx.nr, &cx.args).unwrap_or(0); // (w22-s: creat too)
        let access_nofollow = cx.nr == 439 && cx.args[3] & 0x100 != 0;
        match (cx.nr, l) {
            // (a namespace's file: nsfs's, 0444)
            (21 | 269 | 439, Link::Ns(..)) if !access_nofollow => {
                let mode = if cx.nr == 21 { cx.args[1] } else { cx.args[2] };
                return done(if mode & !4 & 7 != 0 { EACCES } else { 0 });
            }
            // (the link itself: always there for its process)
            (21 | 269 | 439, _) if access_nofollow => return done(0),
            // (a namespace's file opened: the kernel's namespace descriptor)
            (2 | 257 | 85, Link::Ns(..)) => return follow(cx, who, l, p.len()),
            (_, Link::Ns(..)) => {}
            (4 | 262 | 332, _) if follows(cx) => return follow(cx, who, l, p.len()),
            (21 | 269 | 439, _) => return follow(cx, who, l, p.len()),
            // (w26-k: O_PATH | O_NOFOLLOW: a descriptor of the link itself, as Linux; runc's
            // pathrs reads /proc/thread-self/fd/N through one, readlinkat(fd, ""))
            (2 | 257, _) if oflags & O_NOFOLLOW != 0 && oflags & O_PATH != 0 => return done(open_link(cx, obj, tail, link_text(cx.id, who, l), 0o120700, oflags)),
            // (O_NOFOLLOW on a magic link without O_PATH: ELOOP, as Linux)
            (2 | 257 | 85, _) if oflags & O_NOFOLLOW != 0 => return done(-40),
            (2 | 257 | 85, _) => return follow(cx, who, l, p.len()),
            _ => {}
        }
    }
    // wave13 GKW: statfs, the xattr calls, chdir, the changes
    match cx.nr {
        80 => return chdir(cx, target, p.len()),
        // w22-s: creat is an open (O_CREAT | O_WRONLY | O_TRUNC), not the making of a name:
        // creat("/proc/<pid>/oom_score_adj") opened for writing on Linux and said EEXIST here
        85 if matches!(target, Target::Missing | Target::Kernel) => return done(EACCES),
        85 => {}
        n if is_other_call(n) => return change(cx, target, p.len()),
        137 => return statfs(cx, target, p.len()),
        191 | 192 | 194 | 195 => return xattr(cx, target, p.len()),
        _ => {}
    }
    // wave13 GKW end
    // (wave13 GKW: what names nothing here is not there: a path above /proc through `..`)
    if target == Target::Missing || target == Target::Kernel {
        return done(ENOENT);
    }
    if target == Target::NotDir {
        return done(ENOTDIR);
    }
    // wave10 G8-2: /proc/sysvipc/* only while an IPC service answers the info call
    // (wave13 GKW: without one there is no such file)
    if matches!(target, Target::File(File::SysvIpc(_))) && hydra_rt::svccall::dcall(LXS_IPC, LX_DCALL_OP_NULL, &[], &mut []) < 0 {
        return done(ENOENT);
    }
    // wave13 GKW: /proc/<pid>/mem: opened through the kernel's mechanism (the ptrace rule)
    if let Target::Mem(who) = target {
        if matches!(cx.nr, 2 | 257 | 85) {
            let obj = lx_magic_obj(LX_MAGIC_MEM, 0);
            return match procx(cx.id, LX_PX_MAYFOLLOW, pid_word(who), obj, &[]) {
                Ok(_) => svcrt::redirect(cx.page(), LX_REDIR_MAGIC, obj, p.len() as u32),
                Err(ESRCH) => done(ENOENT),
                Err(e) => done(e),
            };
        }
    }
    let r = match cx.nr {
        4 | 6 | 262 | 332 => stat(cx, obj, tail, target),
        21 | 269 | 439 => access(cx, target),
        89 | 267 => readlink(cx, target),
        2 | 257 | 85 => open(cx, obj, tail, target),
        _ => None,
    };
    match r {
        Some(v) => done(v),
        // (wave13 GKW: nothing goes on to the kernel)
        None => done(ENOENT),
    }
}

// wave13 GKW begin
/// The mount point of `/proc` as the caller's absolute path named it (`/proc`, or bubblewrap's
/// `/newroot/proc`), for the paths an opened descriptor shows; `/proc` for a relative path.
fn mount_shown(cx: &Cx) -> alloc::string::String {
    let c = &cx.c;
    if c.redir_obj & (LX_PROC_AT_DIRFD | LX_PROC_AT_CWD) == 0 {
        if let Ok(p) = cx.user_cstr(path_arg(cx)) {
            if p.first() == Some(&b'/') {
                if let Some(pre) = p.get(..c.redir_tail as usize) {
                    // (lexically: `.`, `..`, repeated slashes)
                    let mut parts: Vec<&[u8]> = Vec::new();
                    for x in pre.split(|&b| b == b'/') {
                        match x {
                            b"" | b"." => {}
                            b".." => {
                                parts.pop();
                            }
                            x => parts.push(x),
                        }
                    }
                    if !parts.is_empty() {
                        let mut s = alloc::string::String::new();
                        for x in parts {
                            s.push('/');
                            s.push_str(&alloc::string::String::from_utf8_lossy(x));
                        }
                        return s;
                    }
                }
            } else if c.redir_tail > 0 {
                // w26-k: a relative path that led into a /proc mount (openat(rootfd, "proc"),
                // runc's re-open of its mount point): the base directory's path, then the path
                if let Some(s) = relative_mount(cx, &p) {
                    return s;
                }
            }
        }
    }
    alloc::string::String::from("/proc")
}

/// w26-k: the mount point a relative path `p` of call `cx` names before its redirect tail,
/// made absolute with the path of the call's base directory (`LX_PSNAP_IDENT` with
/// `ident[1]` 1: a pool descriptor's or working directory's path); `None` when unknown.
fn relative_mount(cx: &Cx, p: &[u8]) -> Option<alloc::string::String> {
    let pre = p.get(..cx.c.redir_tail as usize)?;
    let at_cwd = matches!(cx.nr, 4 | 6 | 21 | 89 | 2 | 137 | 191 | 192 | 194 | 195 | 80 | 83 | 84 | 85 | 87 | 90 | 92 | 94 | 76 | 132 | 133 | 235 | 188 | 189 | 197 | 198 | 88);
    let dirfd = if at_cwd { (-100i64) as u64 } else if cx.nr == 266 { cx.args[1] } else { cx.args[0] };
    let mut d = LxSnapIo::EMPTY;
    d.ident[0] = dirfd;
    d.ident[1] = 1;
    if sys::lx_obj(LX_OBJ_PSNAP, cx.id, LX_PSNAP_IDENT, &mut d as *mut LxSnapIo as u64).ok()? != 1 {
        return None;
    }
    let base = &d.name[..(d.name_len as usize).min(d.name.len())];
    if base.first() != Some(&b'/') {
        return None;
    }
    let mut parts: Vec<&[u8]> = Vec::new();
    for x in base.split(|&b| b == b'/').chain(pre.split(|&b| b == b'/')) {
        match x {
            b"" | b"." => {}
            b".." => {
                parts.pop();
            }
            x => parts.push(x),
        }
    }
    let mut s = alloc::string::String::new();
    for x in parts {
        s.push('/');
        s.push_str(&alloc::string::String::from_utf8_lossy(x));
    }
    (!s.is_empty()).then_some(s)
}

/// The kernel mechanism writes to `file` go to (`LX_PSNAP_W_*`; 0: none).
fn write_kind(file: File) -> u32 {
    match file {
        File::Pid { tid: 0, file: PidFile::UidMap, .. } => LX_PSNAP_W_UIDMAP,
        File::Pid { tid: 0, file: PidFile::GidMap, .. } => LX_PSNAP_W_GIDMAP,
        File::Pid { tid: 0, file: PidFile::Setgroups, .. } => LX_PSNAP_W_SETGROUPS,
        File::Pid { tid: 0, file: PidFile::OomScoreAdj, .. } => LX_PSNAP_W_OOMADJ,
        File::MaxUserNs => LX_PSNAP_W_MAXUSERNS,
        File::Uts(false) => LX_PSNAP_W_HOSTNAME, // w25-s
        File::Uts(true) => LX_PSNAP_W_DOMAINNAME,
        File::IpForward => LX_PSNAP_W_IPFWD, // w26-k
        _ => 0,
    }
}

/// Follows magic link `link` of `who` for call `cx`: the `ptrace` read rule (the kernel's
/// info primitive, which leaves the approval mark), then the redirect that sends the call on
/// from the link's object; `user_off`: where the part below the link starts in the caller's
/// path (its end: the object itself).
fn follow(cx: &Cx, who: Who, link: Link, user_off: usize) -> Answer {
    let (kind, fd) = match link {
        Link::Fd(n) => (LX_MAGIC_FD, n),
        Link::Exe => (LX_MAGIC_EXE, 0),
        Link::Cwd => (LX_MAGIC_CWD, 0),
        Link::Root => (LX_MAGIC_ROOT, 0),
        Link::Ns(k, t) => (LX_MAGIC_NS, k as u64 | (t as u64) << 8), // (w26-k: a thread's)
    };
    let obj = lx_magic_obj(kind, fd);
    match procx(cx.id, LX_PX_MAYFOLLOW, pid_word(who), obj, &[]) {
        Ok(_) => {
            FOLLOWED.fetch_add(1, Ordering::Relaxed);
            svcrt::redirect(cx.page(), LX_REDIR_MAGIC, obj, user_off as u32)
        }
        // (no such process: no such file)
        Err(ESRCH) => done(ENOENT),
        Err(e) => done(e),
    }
}

/// Magic links followed (redirected to the file service through the kernel) since start.
pub static FOLLOWED: AtomicU64 = AtomicU64::new(0);

/// Whether call `cx` (a `stat`-family call) follows its last link.
fn follows(cx: &Cx) -> bool {
    match cx.nr {
        6 => false,
        262 => cx.args[3] & 0x100 == 0,
        332 => cx.args[2] & 0x100 == 0,
        _ => true,
    }
}

/// `statfs` of a `/proc` name: procfs's numbers (a magic link followed: its object's file
/// system).
fn statfs(cx: &Cx, target: Target, plen: usize) -> Answer {
    const PROC_SUPER_MAGIC: u64 = 0x9fa0;
    match target {
        Target::Link(who, l) if !matches!(l, Link::Ns(..)) => follow(cx, who, l, plen),
        Target::Missing | Target::Kernel => done(ENOENT),
        _ => {
            // struct statfs: type, bsize, blocks, bfree, bavail, files, ffree, fsid, namelen,
            // frsize, flags (ST_NOSUID | ST_NODEV | ST_NOEXEC | ST_RELATIME), spare
            let mut b = [0u8; 120];
            let w = |b: &mut [u8; 120], i: usize, v: u64| b[i * 8..i * 8 + 8].copy_from_slice(&v.to_le_bytes());
            w(&mut b, 0, PROC_SUPER_MAGIC);
            w(&mut b, 1, 4096);
            w(&mut b, 8, 255);
            w(&mut b, 9, 4096);
            w(&mut b, 10, 2 | 4 | 8 | 1024);
            done(cx.copy_out(cx.args[1], &b).err().unwrap_or(0))
        }
    }
}

/// `getxattr`, `lgetxattr`, `listxattr`, `llistxattr` of a `/proc` name: procfs keeps no
/// extended attributes (`EOPNOTSUPP`; an empty list); a magic link followed: its object's.
fn xattr(cx: &Cx, target: Target, plen: usize) -> Answer {
    const EOPNOTSUPP: i64 = -95;
    let follow_last = matches!(cx.nr, 191 | 194);
    match target {
        Target::Link(who, l) if follow_last && !matches!(l, Link::Ns(..)) => follow(cx, who, l, plen),
        Target::Missing | Target::Kernel => done(ENOENT),
        _ if matches!(cx.nr, 194 | 195) => done(0),
        _ => done(EOPNOTSUPP),
    }
}
// wave13 GKW end

/// The `stat` family: a served file is a read-only regular file; `/proc/self` a link
/// (`lstat`; followed it is a directory: the kernel's).
fn stat(cx: &Cx, obj: u64, tail: &[u8], target: Target) -> Option<i64> {
    let a = cx.args;
    let (flags, out, x) = match cx.nr {
        4 => (0, a[1], false),
        6 => (0x100, a[1], false),
        262 => (a[3], a[2], false),
        _ => (a[2], a[4], true),
    };
    let nofollow = flags & 0x100 != 0;
    // (`/proc/self` followed: the caller's directory)
    let target = match target {
        Target::SelfLink(false) if !nofollow => Target::Dir(path::Dir::Pid(Who::Caller)),
        t => t,
    };
    let (mode, size) = match target {
        Target::File(f) => (S_IFREG | f.mode(), size_of(f)),
        Target::SelfLink(_) if nofollow => (S_IFLNK | 0o777, 0),
        // (wave11 GP: a magic link itself; followed it is the kernel's: the handle's file,
        // except a namespace: it stats as the namespace, an nsfs file)
        Target::Link(..) if nofollow => (S_IFLNK | 0o777, 0),
        Target::Link(who, Link::Ns(k, _)) => {
            return Some(match link_ino(cx.id, who, k) {
                Ok(ino) => {
                    let st = Stat { dev: NSFS_DEV, ino, mode: S_IFREG | 0o444, size: 0, uid: 0, gid: 0, nlink: 1 };
                    let r = if x { cx.copy_out(out, &st.statx()) } else { out_stat(cx, out, &st.stat()) };
                    r.err().unwrap_or(0)
                }
                Err(e) => e,
            });
        }
        // (the kernel's numbers for a /proc directory: 0555, 4096 bytes)
        Target::Dir(d) => (S_IFDIR | d.mode(), 4096),
        // (wave13 GKW: a process's memory: 0600, as Linux)
        Target::Mem(_) => (S_IFREG | 0o600, 0),
        _ => return None,
    };
    // A process's files and directories: the process must exist; they belong to its
    // effective user and group
    let (uid, gid, nlink) = match target {
        Target::Dir(d) => match dir_facts(cx.id, d) {
            Ok(f) => f,
            Err(e) => return Some(e),
        },
        // wave11 GP: a link belongs to its process (which must exist); an `fd/N` link to a
        // descriptor that is open
        // (review 11-P 6: `lstat` of `cwd`, `exe`, `root`, `ns/*` needs only the process, as
        // Linux: reading the link is what the ptrace rule guards; `fd/N` must be open, and its
        // directory is the owner's alone anyway)
        Target::Mem(who) => match task(cx.id, who, LX_INFO_TASK_NOMEM >> 32) {
            Ok(i) => (i.ids[1], i.ids[4], 1),
            Err(_) => return Some(ENOENT),
        },
        Target::Link(who, l) => {
            if let Link::Fd(_) = l {
                if let Err(e) = link_text(cx.id, who, l) {
                    return Some(e);
                }
            }
            match task(cx.id, who, LX_INFO_TASK_NOMEM >> 32) {
                Ok(i) => (i.ids[1], i.ids[4], 1),
                Err(_) => return Some(ENOENT),
            }
        }
        _ => match owner(cx.id, target) {
            Ok((u, g)) => (u, g, 1),
            Err(e) => return Some(e),
        },
    };
    let st = Stat { dev: LX_PSEUDO_DEV_PROC, ino: path::ino_of(obj, tail), mode, size, uid, gid, nlink };
    let r = if x { cx.copy_out(out, &st.statx()) } else { out_stat(cx, out, &st.stat()) };
    Some(r.err().unwrap_or(0))
}

/// The size `stat` (and `fstat`) report for `f`.
fn size_of(f: File) -> u64 {
    match f {
        File::Static(t) => t.len() as u64,
        // (wave11 GP: the files added in wave 11 say 0, as Linux's `/proc`)
        File::Filesystems | File::Swaps | File::Partitions | File::InputDevices | File::Locks | File::BootId | File::Uuid | File::Asound(_) | File::Uts(_) | File::IpForward | File::FdInfo { .. } => 0,
        File::Pid { file: PidFile::Auxv | PidFile::Cgroup | PidFile::Mountinfo | PidFile::Mounts | PidFile::UidMap | PidFile::GidMap | PidFile::Setgroups | PidFile::OomScoreAdj | PidFile::OomScore | PidFile::Io, .. } => 0,
        _ => GEN_SIZE,
    }
}

/// A process directory's owner and link count (2; `task/`: 2 + the threads, which Chromium
/// counts this way); the process (and the thread) must exist: `ENOENT`. wave11 GP: the
/// directories of no process are root's.
fn dir_facts(id: u64, d: path::Dir) -> Result<(u32, u32, u64), i64> {
    if !d.of_process() {
        return Ok((0, 0, 2));
    }
    let tid = match d {
        path::Dir::Thread(_, t) => t,
        _ => 0,
    };
    match task(id, d.who(), tid | LX_INFO_TASK_NOMEM >> 32) {
        Ok(i) => Ok((i.ids[1], i.ids[4], if matches!(d, path::Dir::Task(_)) { 2 + i.threads } else { 2 })),
        Err(_) => Err(ENOENT),
    }
}

/// The owner of a served file: a process's files are its effective user's and group's (and
/// the process must exist: `ENOENT`); the others are root's.
fn owner(id: u64, target: Target) -> Result<(u32, u32), i64> {
    match target {
        Target::File(File::Pid { who, tid, .. }) => match task(id, who, tid | LX_INFO_TASK_NOMEM >> 32) {
            Ok(i) => Ok((i.ids[1], i.ids[4])),
            Err(_) => Err(ENOENT),
        },
        _ => Ok((0, 0)),
    }
}

/// `access`, `faccessat`, `faccessat2` of a served file or of `/proc/self` (a directory,
/// 0555): `path::access_rule`, after the process exists. A magic link is followed: the
/// kernel's (`None`).
fn access(cx: &Cx, target: Target) -> Option<i64> {
    if matches!(target, Target::Link(..)) {
        return None;
    }
    Some(access_of(cx, target))
}

fn access_of(cx: &Cx, target: Target) -> i64 {
    let a = cx.args;
    let (mode, flags) = match cx.nr {
        21 => (a[1], 0),
        269 => (a[2], 0),
        _ => (a[2], a[3]),
    };
    let c = &cx.c;
    // (faccessat2's AT_EACCESS: the effective ids)
    let mut uid = if flags & 0x200 != 0 { c.euid } else { c.uid };
    // (review 11-P 3: in a user namespace of its own the owners come back as that namespace
    // shows them: the caller's ids the same way)
    if c.user_ns != 0 {
        match task(cx.id, Who::Caller, LX_INFO_TASK_NOMEM >> 32) {
            Ok(i) => uid = if flags & 0x200 != 0 { i.ids[1] } else { i.ids[0] },
            Err(e) => return e,
        }
    }
    // (wave11 GF, merge with GP: root of a user namespace of its own has no capability over
    // the system's own `/proc` directories, whose owner its namespace does not map — Linux's
    // `capable_wrt_inode_uidgid`: bubblewrap's `access("/newroot/proc/sys", W_OK)` is EACCES,
    // so it leaves them alone)
    if c.user_ns != 0 && mode & 2 != 0 && matches!(target, Target::Dir(Dir::Static(_)) | Target::Dir(Dir::Root)) {
        return EACCES;
    }
    // The process must exist; its files and directories are its effective user's
    let (perm, owner_uid) = match target {
        Target::Dir(d) => match dir_facts(cx.id, d) {
            Ok((u, _, _)) => (d.mode(), u),
            Err(e) => return e,
        },
        Target::SelfLink(_) => (0o555, uid),
        // (wave13 GKW: a process's memory, 0600)
        Target::Mem(w) => match task(cx.id, w, LX_INFO_TASK_NOMEM >> 32) {
            Ok(i) => (0o600, i.ids[1]),
            Err(_) => return ENOENT,
        },
        Target::File(f) => match owner(cx.id, target) {
            Ok((u, _)) => (f.mode(), u),
            Err(e) => return e,
        },
        _ => return EINVAL,
    };
    path::access_rule(mode, if cx.nr == 439 { flags } else { 0 }, uid, perm, owner_uid).err().unwrap_or(0)
}

/// The fields of a pseudo file's `stat`.
struct Stat {
    dev: u64,
    ino: u64,
    mode: u32,
    size: u64,
    uid: u32,
    gid: u32,
    nlink: u64,
}

impl Stat {
    /// `struct stat` (x86-64, 144 bytes).
    fn stat(&self) -> [u8; 144] {
        let mut b = [0u8; 144];
        b[0..8].copy_from_slice(&self.dev.to_le_bytes());
        b[8..16].copy_from_slice(&self.ino.to_le_bytes());
        b[16..24].copy_from_slice(&self.nlink.to_le_bytes());
        b[24..28].copy_from_slice(&self.mode.to_le_bytes());
        b[28..32].copy_from_slice(&self.uid.to_le_bytes());
        b[32..36].copy_from_slice(&self.gid.to_le_bytes());
        b[48..56].copy_from_slice(&self.size.to_le_bytes());
        b[56..64].copy_from_slice(&4096u64.to_le_bytes());
        b
    }

    /// `struct statx` (256 bytes), as the kernel's `write_statx` fills it.
    fn statx(&self) -> [u8; 256] {
        let mut b = [0u8; 256];
        b[0..4].copy_from_slice(&0x17FFu32.to_le_bytes());
        b[4..8].copy_from_slice(&4096u32.to_le_bytes());
        b[16..20].copy_from_slice(&(self.nlink as u32).to_le_bytes());
        b[20..24].copy_from_slice(&self.uid.to_le_bytes());
        b[24..28].copy_from_slice(&self.gid.to_le_bytes());
        b[28..30].copy_from_slice(&(self.mode as u16).to_le_bytes());
        b[32..40].copy_from_slice(&self.ino.to_le_bytes());
        b[40..48].copy_from_slice(&self.size.to_le_bytes());
        b[136..140].copy_from_slice(&(((self.dev >> 8) & 0xFFF) as u32).to_le_bytes());
        b[140..144].copy_from_slice(&((self.dev & 0xFF) as u32).to_le_bytes());
        b[144..152].copy_from_slice(&(20 + (self.dev & 0xFFFF)).to_le_bytes());
        b
    }
}

/// `readlink` of `/proc/self` (`<pid>`) and `/proc/thread-self` (`<pid>/task/<tid>`);
/// wave11 GP: and of the magic links (`fd/N`, `exe`, `cwd`, `root`, `ns/<kind>`), under the
/// `ptrace` read rule; anything else is not a link (`EINVAL`).
fn readlink(cx: &Cx, target: Target) -> Option<i64> {
    let (buf, size) = if cx.nr == 89 { (cx.args[1], cx.args[2]) } else { (cx.args[2], cx.args[3]) };
    if (size as i64) <= 0 {
        return Some(EINVAL);
    }
    let t = match target {
        Target::SelfLink(thread) => {
            // (the IDs as the caller's PID namespace shows them)
            let pid = own_pid(cx);
            if thread {
                let tid = match own_tid(cx) {
                    Ok(t) => t,
                    Err(e) => return Some(e),
                };
                alloc::format!("{}/task/{}", pid, tid).into_bytes()
            } else {
                alloc::format!("{}", pid).into_bytes()
            }
        }
        Target::Link(who, l) => match link_text(cx.id, who, l) {
            Ok(t) => t,
            // (wave17 G17-A: a process that is not there, or outside the caller's view: its
            // directory is missing, as for every other call under it)
            Err(ESRCH) => return Some(ENOENT),
            Err(e) => return Some(e),
        },
        Target::File(_) | Target::Dir(_) | Target::Mem(_) => return Some(EINVAL),
        _ => return None,
    };
    let n = t.len().min(size as usize);
    Some(cx.copy_out(buf, &t[..n]).err().unwrap_or(n as i64))
}

// wave11 GP begin
/// The caller's process ID as its PID namespace shows it.
fn own_pid(cx: &Cx) -> u64 {
    // wave16 GS: the kernel's own number of the caller (its getpid): in a PID namespace it
    // differs from the system-wide one, also on calls that carry no namespace ids
    if cx.c.in_own_view() {
        return cx.c.own_pid();
    }
    if cx.c.pid_ns == 0 {
        return cx.c.tgid;
    }
    match task(cx.id, Who::Caller, LX_INFO_TASK_NOMEM >> 32) {
        Ok(i) => i.pid,
        Err(_) => cx.c.tgid,
    }
}

/// wave16 GS: the caller's thread ID as its PID namespace shows it (`/proc/thread-self`);
/// an error rather than the system-wide ID when the kernel cannot tell (review).
fn own_tid(cx: &Cx) -> Result<u64, i64> {
    if !cx.c.in_own_view() && cx.c.pid_ns == 0 {
        return Ok(cx.c.tid);
    }
    match hydra_rt::sys::lx_obj(LX_INFO_PIDVIEW, cx.id, cx.c.tid, 0) {
        Ok(0) => Err(ESRCH),
        Ok(v) => Ok(v),
        Err(e) => Err(e),
    }
}

/// A buffer answer of `LX_INFO_PROCX` operation `what` about `pid` (as the caller names
/// it), with `arg`: the bytes and the words.
fn procx(id: u64, what: u64, pid: u64, arg: u64, input: &[u8]) -> Result<(Vec<u8>, [u64; 11]), i64> {
    let mut cap = 4096usize.max(input.len());
    loop {
        let mut v = alloc::vec![0u8; cap];
        v[..input.len()].copy_from_slice(input);
        let mut io = LxProcxIo { pid, tid: 0, arg, buf: v.as_mut_ptr() as u64, cap: cap as u64, out: [0; 11] };
        let n = sys::lx_obj(LX_INFO_PROCX, id, what, &mut io as *mut LxProcxIo as u64)? as usize;
        if n <= cap {
            v.truncate(n);
            return Ok((v, io.out));
        }
        if n > 16 << 20 {
            return Err(EINVAL);
        }
        cap = n.next_power_of_two();
    }
}

/// `st_dev` of a namespace file (Linux's nsfs, 0:4; the kernel's descriptor of an opened
/// one says the same).
const NSFS_DEV: u64 = 4;

/// The inode number of namespace `k` of `who` (`ENOENT`: none of that kind).
fn link_ino(id: u64, who: Who, k: u8) -> Result<u64, i64> {
    let out = procx(id, LX_PX_NSINO, pid_word(who), 0, &[])?.1;
    match out[k as usize] {
        0 => Err(ENOENT),
        ino => Ok(ino),
    }
}

/// The text of magic link `l` of `who` (`fd/N`: `ENOENT` when not open).
fn link_text(id: u64, who: Who, l: Link) -> Result<Vec<u8>, i64> {
    let pid = pid_word(who);
    match l {
        Link::Fd(fd) => Ok(procx(id, LX_PX_FDLINK, pid, fd, &[])?.0),
        Link::Exe => Ok(procx(id, LX_PX_LINK, pid, 0, &[])?.0),
        Link::Cwd => Ok(procx(id, LX_PX_LINK, pid, 1, &[])?.0),
        Link::Root => Ok(procx(id, LX_PX_LINK, pid, 2, &[])?.0),
        Link::Ns(k, _) => Ok(text::ns_link(LX_PX_NS_NAMES[k as usize], link_ino(id, who, k)?).into_bytes()),
    }
}

/// The inode numbers of a directory's entries (as `stat` shows them: [`path::ino_of`] of
/// the entry's tail).
fn entry_ino(dir_tail: &str, name: &str) -> u64 {
    if dir_tail.is_empty() {
        path::ino_of(LX_VFS_PSEUDO_PROC, name.as_bytes())
    } else {
        path::ino_of(LX_VFS_PSEUDO_PROC, alloc::format!("{}/{}", dir_tail, name).as_bytes())
    }
}

/// The names a process directory lists (besides `fd`, `fdinfo`, `ns`, `task`).
const PID_NAMES: [(&str, u8); 24] = [
    ("fd", text::DT_DIR),
    ("fdinfo", text::DT_DIR),
    ("ns", text::DT_DIR),
    ("task", text::DT_DIR),
    ("net", text::DT_DIR),
    ("auxv", text::DT_REG),
    ("cgroup", text::DT_REG),
    ("cmdline", text::DT_REG),
    ("comm", text::DT_REG),
    ("environ", text::DT_REG),
    ("gid_map", text::DT_REG),
    ("io", text::DT_REG), // wave13 G13C
    ("limits", text::DT_REG),
    ("maps", text::DT_REG),
    ("mountinfo", text::DT_REG),
    ("mounts", text::DT_REG),
    ("oom_score", text::DT_REG),
    ("oom_score_adj", text::DT_REG),
    ("setgroups", text::DT_REG),
    ("stat", text::DT_REG),
    ("statm", text::DT_REG),
    ("status", text::DT_REG),
    ("uid_map", text::DT_REG),
    ("exe", text::DT_LNK),
];

/// The listing of directory `d` (its tail `tail`, IDs as the opener names them).
fn list(id: u64, d: Dir) -> Result<Vec<u8>, i64> {
    let tail = path::dir_tail(d);
    let mut names: Vec<(alloc::string::String, u8)> = Vec::new();
    let mut push = |n: &str, t: u8| names.push((alloc::string::String::from(n), t));
    match d {
        Dir::Root => {
            for p in text::u32s(&procx(id, LX_PX_PIDS, 0, 0, &[])?.0) {
                names.push((alloc::format!("{}", p), text::DT_DIR));
            }
            let mut push = |n: &str, t: u8| names.push((alloc::string::String::from(n), t));
            push("self", text::DT_LNK);
            push("thread-self", text::DT_LNK);
            for n in ["asound", "bus", "fs", "irq", "net", "sys", "sysvipc"] { // (w22-s: bus; w26-k: fs, irq)
                push(n, text::DT_DIR);
            }
            for n in ["cpuinfo", "devices", "filesystems", "loadavg", "locks", "meminfo", "misc", "mounts", "partitions", "stat", "swaps", "sysrq-trigger", "uptime", "version"] { // (w20-k: misc; w26-k: sysrq-trigger)
                push(n, text::DT_REG);
            }
        }
        Dir::Pid(_) => {
            for (n, t) in PID_NAMES {
                push(n, t);
            }
            push("cwd", text::DT_LNK);
            push("root", text::DT_LNK);
        }
        Dir::Task(w) => {
            for t in text::u32s(&procx(id, LX_PX_TASKS, pid_word(w), 0, &[])?.0) {
                names.push((alloc::format!("{}", t), text::DT_DIR));
            }
        }
        Dir::Thread(..) => {
            for n in ["comm", "stat", "status"] {
                push(n, text::DT_REG);
            }
            // w26-k: the process's descriptors and namespaces (a thread's view)
            for n in ["fd", "fdinfo", "ns"] {
                push(n, text::DT_DIR);
            }
            for n in ["cwd", "exe", "root"] {
                push(n, text::DT_LNK);
            }
        }
        // wave13 GKW: net/ and the sound card's directories
        Dir::Named(0) => {
            for n in LX_PX_NET_NAMES {
                push(n, text::DT_REG);
            }
        }
        Dir::Named(i) => {
            let here = path::NAMED_DIRS.get(i as usize).copied().ok_or(ENOENT)?;
            let here = here.strip_prefix("asound/").unwrap_or(here);
            for f in path::ASOUND {
                if let Some(n) = f.strip_prefix(here).and_then(|r| r.strip_prefix('/')).filter(|n| !n.contains('/')) {
                    push(n, text::DT_REG);
                }
            }
            for d in path::NAMED_DIRS {
                if let Some(n) = d.strip_prefix("asound/").and_then(|d| d.strip_prefix(here)).and_then(|r| r.strip_prefix('/')).filter(|n| !n.contains('/')) {
                    push(n, text::DT_DIR);
                }
            }
        }
        Dir::Fd(w) | Dir::FdInfo(w) => {
            let t = if matches!(d, Dir::Fd(_)) { text::DT_LNK } else { text::DT_REG };
            for fd in text::u32s(&procx(id, LX_PX_FDS, pid_word(w), 0, &[])?.0) {
                names.push((alloc::format!("{}", fd), t));
            }
        }
        Dir::Ns(w) => match procx(id, LX_PX_NSINO, pid_word(w), 0, &[]) {
            Ok((_, out)) => {
                for (k, n) in LX_PX_NS_NAMES.iter().enumerate() {
                    if out[k] != 0 {
                        push(n, text::DT_LNK);
                    }
                }
            }
            // (another user's process: the names are listed, reading them is refused)
            Err(EACCES) => {
                for n in ["cgroup", "ipc", "mnt", "net", "pid", "pid_for_children", "user", "uts"] {
                    push(n, text::DT_LNK);
                }
            }
            Err(e) => return Err(e),
        },
        Dir::Static(i) => {
            let dirs = path::static_dirs();
            let here = dirs.get(i as usize).copied().ok_or(ENOENT)?;
            let mut seen: Vec<&str> = Vec::new();
            for (p, _) in path::STATIC.iter().chain(path::MORE_SYS.iter()) {
                let Some(rest) = p.strip_prefix(here).and_then(|r| r.strip_prefix('/')) else { continue };
                let (first, deeper) = match rest.find('/') {
                    Some(k) => (&rest[..k], true),
                    None => (rest, false),
                };
                if !seen.contains(&first) {
                    seen.push(first);
                    names.push((alloc::string::String::from(first), if deeper { text::DT_DIR } else { text::DT_REG }));
                }
            }
        }
        Dir::SysvIpc => {
            for n in ["msg", "sem", "shm"] {
                push(n, text::DT_REG);
            }
        }
        Dir::Asound => {
            for n in path::ASOUND {
                if !n.contains('/') && make(id, File::Asound(path::ASOUND.iter().position(|x| *x == n).unwrap_or(0) as u8), u64::MAX).is_ok() {
                    push(n, text::DT_REG);
                }
            }
            // (wave13 GKW: the card's directory, when there is a card)
            if make(id, File::Asound(4), u64::MAX).is_ok() {
                push("card0", text::DT_DIR);
            }
            // w28-s: card 1 (a USB audio device), when there is one
            if let Some(i) = path::ASOUND.iter().position(|x| *x == "card1/id") {
                if make(id, File::Asound(i as u8), u64::MAX).is_ok() {
                    push("card1", text::DT_DIR);
                }
            }
        }
    }
    let entries: Vec<(u64, u8, &[u8])> = names.iter().map(|(n, t)| (entry_ino(&tail, n), *t, n.as_bytes())).collect();
    Ok(text::dir_text(&entries))
}
// wave11 GP end

/// wave12 GFS: Linux `struct stat` bytes `l` to the caller's `out` (FreeBSD's layout for a
/// FreeBSD caller, `pers` 2).
fn out_stat(cx: &Cx, out: u64, l: &[u8]) -> Result<(), i64> {
    if cx.c.pers == LX_PERS_FREEBSD {
        cx.copy_out(out, &hydra_rt::fbsd::stat_from_linux(l))
    } else {
        cx.copy_out(out, l)
    }
}

/// The process facts for `who`/`tid` as the caller of request `id` names them.
fn task(id: u64, who: Who, tid: u64) -> Result<LxTaskInfo, i64> {
    let pid = pid_word(who);
    // (IDs travel in 32-bit halves; `path::classify` keeps them below 2^31)
    if pid > i32::MAX as u64 || (tid & !(LX_INFO_TASK_NOMEM >> 32)) > i32::MAX as u64 {
        return Err(EINVAL);
    }
    let mut i = LxTaskInfo::default();
    // (w29-a review 1: LX_INFO_TASK_CAPS: this struct has the `caps` tail, `status`'s Cap*)
    // (w30-n: LX_INFO_TASK_FAULTS: and the `faults` tail, `stat`'s minflt..cmajflt; a
    // kernel from before wave 30 reads bit 60 as part of the thread ID and finds no such
    // thread: asked again without it, the counts stay 0)
    let w = pid | tid << 32 | crate::proto::LX_INFO_TASK_CAPS;
    if sys::lx_obj(LX_INFO_TASK, id, w | crate::proto::LX_INFO_TASK_FAULTS, &mut i as *mut LxTaskInfo as u64).is_err() {
        i = LxTaskInfo::default();
        sys::lx_obj(LX_INFO_TASK, id, w, &mut i as *mut LxTaskInfo as u64)?;
    }
    Ok(i)
}

/// The system facts `what` names (`LX_INFO_SYS_MEM`, `LX_INFO_SYS_CPU`; the time and the
/// CPU count always).
fn sysinfo(what: u64) -> Result<LxSysInfo, i64> {
    let mut s = LxSysInfo::default();
    sys::lx_obj(LX_INFO_SYS, &mut s as *mut LxSysInfo as u64, what, core::mem::size_of::<LxSysInfo>() as u64)?; // wave15 GD: our size
    Ok(s)
}

/// A buffer answer of an info primitive taking `(id, pid | len << 32, buf)` (`pid` may carry
/// `LX_INFO_ARGS_ENV`): grows the buffer until the answer fits.
fn buffer(op: u64, id: u64, pid: u64) -> Result<Vec<u8>, i64> {
    if pid > u32::MAX as u64 {
        return Err(EINVAL);
    }
    let mut cap = 4096usize;
    loop {
        let mut v = alloc::vec![0u8; cap];
        let n = sys::lx_obj(op, id, pid | (cap as u64) << 32, v.as_mut_ptr() as u64)? as usize;
        if n <= cap {
            v.truncate(n);
            return Ok(v);
        }
        if n > 16 << 20 {
            return Err(EINVAL);
        }
        cap = n.next_power_of_two();
    }
}

/// The resource limits of `who` (soft, hard), through the process primitives (op 75).
fn limits(id: u64, who: Who) -> Result<[(u64, u64); text::NLIMITS], i64> {
    let mut l = [(0u64, 0u64); text::NLIMITS];
    // (review 11-P 8: the process as the reader names it, made system-wide: in a PID
    // namespace of its own, 1 is that namespace's init)
    let pid = match who {
        Who::Caller => 0,
        Who::Pid(p) => {
            let mut io = LxProcIo::EMPTY;
            io.a[0] = p;
            sys::lx_obj(LX_OBJ_PROCID, id, LXP_PID_GET, &mut io as *mut LxProcIo as u64)?;
            io.a[0]
        }
    };
    for (r, v) in l.iter_mut().enumerate() {
        let mut io = LxProcIo::EMPTY;
        io.a[0] = pid;
        io.a[1] = r as u64;
        sys::lx_obj(LX_OBJ_PROCID, id, LXP_LIMIT_GET, &mut io as *mut LxProcIo as u64)?;
        *v = (io.a[0], io.a[1]);
    }
    Ok(l)
}

// wave10 G8-2 begin
/// `/proc/sysvipc/<kind>` for the caller of the request being served: the IPC service's
/// info call (`LX_IPC_OP_SYSVIPC`, a delegated direct call: lx-ipc finds the reader's IPC
/// namespace), chunk by chunk. `ENOENT` when the IPC calls are the kernel's (`lx.ipc=kernel`:
/// `ipcs` then asks with `shmctl`).
fn sysvipc(kind: u8, ns: u64) -> Result<Vec<u8>, i64> {
    let mut text = Vec::new();
    let mut cursor = 0u64;
    let mut out = alloc::vec![0u8; 2048];
    for _ in 0..4096 {
        let mut input = [0u8; 24];
        input[..8].copy_from_slice(&(kind as u64).to_le_bytes());
        input[8..16].copy_from_slice(&cursor.to_le_bytes());
        input[16..].copy_from_slice(&ns.to_le_bytes());
        let n = hydra_rt::svccall::dcall(LXS_IPC, LX_IPC_OP_SYSVIPC, &input, &mut out);
        if n < 8 {
            return Err(ENOENT);
        }
        let n = (n as usize).min(out.len());
        text.extend_from_slice(&out[8..n]);
        cursor = u64::from_le_bytes(out[..8].try_into().unwrap());
        if cursor == 0 {
            break;
        }
    }
    Ok(text)
}
// wave10 G8-2 end

/// The text of `file` for the caller of request `id` (`ipc_ns`: the IPC namespace for
/// `sysvipc`, `u64::MAX`: the caller's).
fn make(id: u64, file: File, ipc_ns: u64) -> Result<Vec<u8>, i64> {
    Ok(match file {
        File::Static(t) => t.to_vec(),
        File::Version => text::VERSION.to_vec(),
        // wave13 GKW: the kernel's tables
        File::Net(i) => procx(id, LX_PX_TEXT, 0, LX_PX_T_NET + i as u64, &[])?.0,
        File::Keys => procx(id, LX_PX_TEXT, 0, LX_PX_T_KEYS, &[])?.0,
        File::MaxUserNs => procx(id, LX_PX_TEXT, 0, LX_PX_T_MAXUSERNS, &[])?.0,
        File::IpForward => procx(id, LX_PX_TEXT, 0, LX_PX_T_IPFWD, &[])?.0, // w26-k
        // w25-s: the caller's UTS names, as Linux shows them (the name and a newline)
        File::Uts(domain) => {
            let mut io = LxProcIo::EMPTY;
            sys::lx_obj(LX_OBJ_PROCID, id, LXP_UTS_GET, &mut io as *mut LxProcIo as u64)?;
            let b = if domain { &io.b[65..130] } else { &io.b[0..65] };
            let mut t = b[..b.iter().position(|&c| c == 0).unwrap_or(b.len())].to_vec();
            t.push(b'\n');
            t
        }
        File::Uptime | File::Loadavg | File::Stat => {
            let s = sysinfo(LX_INFO_SYS_CPU)?;
            match file {
                File::Uptime => text::uptime(&s),
                File::Loadavg => text::loadavg(&s),
                _ => text::proc_stat(&s),
            }
        }
        File::Meminfo => text::meminfo(&sysinfo(LX_INFO_SYS_MEM)?),
        File::SysvIpc(kind) => sysvipc(kind, ipc_ns)?,
        File::Cpuinfo => {
            // wave15 GD: the measured clock rate and the microcode revision from the kernel
            let si = sysinfo(0)?;
            text::cpuinfo_full(si.ncpu.max(1), si.tsc_khz, si.ucode, &text::host_cpuid)
        }
        // wave11 GP begin
        File::Filesystems => procx(id, LX_PX_TEXT, 0, LX_PX_T_FILESYSTEMS, &[])?.0,
        File::Swaps => procx(id, LX_PX_TEXT, 0, LX_PX_T_SWAPS, &[])?.0,
        File::Partitions => procx(id, LX_PX_TEXT, 0, LX_PX_T_PARTITIONS, &[])?.0, // wave16 GD
        File::InputDevices => procx(id, LX_PX_TEXT, 0, LX_PX_T_INPUTDEV, &[])?.0, // w22-s
        File::Locks => procx(id, LX_PX_TEXT, 0, LX_PX_T_LOCKS, &[])?.0,
        File::BootId => procx(id, LX_PX_TEXT, 0, LX_PX_T_BOOTID, &[])?.0,
        File::Uuid => procx(id, LX_PX_TEXT, 0, LX_PX_T_UUID, &[])?.0,
        File::Asound(i) => {
            let mut name = path::ASOUND.get(i as usize).ok_or(ENOENT)?.as_bytes().to_vec();
            name.push(0);
            procx(id, LX_PX_TEXT, 0, LX_PX_T_ASOUND, &name)?.0
        }
        File::FdInfo { who, fd } => {
            let (extra, out) = procx(id, LX_PX_FDINFO, pid_word(who), fd, &[])?;
            let mut t = text::fdinfo(&out);
            t.extend_from_slice(&extra);
            t
        }
        // wave11 GP end
        File::Pid { who, tid, file } => match file {
            PidFile::Stat => text::stat(&task(id, who, tid)?),
            PidFile::Status => text::status(&task(id, who, tid)?),
            PidFile::Statm => text::statm(&task(id, who, tid)?),
            PidFile::Comm => text::comm_file(&task(id, who, tid | LX_INFO_TASK_NOMEM >> 32)?),
            PidFile::Cmdline => buffer(LX_INFO_ARGS, id, pid_word(who))?,
            PidFile::Environ => buffer(LX_INFO_ARGS, id, pid_word(who) | LX_INFO_ARGS_ENV)?,
            PidFile::Maps => text::maps(&buffer(LX_INFO_MAPS, id, pid_word(who))?),
            PidFile::Limits => text::limits(&limits(id, who)?),
            // wave11 GP begin
            PidFile::Auxv => procx(id, LX_PX_AUXV, pid_word(who), 0, &[])?.0,
            PidFile::Cgroup => text::cgroup(&procx(id, LX_PX_CGROUP, pid_word(who), 0, &[])?.0),
            PidFile::Mountinfo => procx(id, LX_PX_TEXT, pid_word(who), LX_PX_T_MOUNTINFO, &[])?.0,
            PidFile::Mounts => procx(id, LX_PX_TEXT, pid_word(who), LX_PX_T_MOUNTS, &[])?.0,
            PidFile::UidMap => procx(id, LX_PX_IDMAP, pid_word(who), 0, &[])?.0,
            PidFile::GidMap => procx(id, LX_PX_IDMAP, pid_word(who), 1, &[])?.0,
            PidFile::Setgroups => procx(id, LX_PX_IDMAP, pid_word(who), 2, &[])?.0,
            PidFile::OomScoreAdj => text::number_line(procx(id, LX_PX_OOM, pid_word(who), 0, &[])?.1[0] as i64),
            PidFile::OomScore => text::number_line(procx(id, LX_PX_OOM, pid_word(who), 0, &[])?.1[1] as i64),
            // wave11 GP end
            // wave13 G13C: the kernel's counters (a thread: its process's, as the kernel
            // keeps them per process)
            PidFile::Io => text::io(&procx(id, LX_PX_IO, pid_word(who), 0, &[])?.1),
        },
    })
}

fn pid_word(who: Who) -> u64 {
    match who {
        Who::Caller => 0,
        Who::Pid(p) => p,
    }
}

// w26-k begin
/// `O_PATH | O_NOFOLLOW` open of a link (`tail` below the mount, object `obj`): a snapshot
/// whose text is the link's target (`text`), with the link's mode; named by the link's path
/// with `self` and `thread-self` made the caller's IDs, so that `readlinkat(fd, "")` comes
/// back here (the kernel: `proc_dirfd_call`) and finds the link.
/// It names no file to remake (identity `[63, 3, 0, 0]`).
fn open_link(cx: &Cx, obj: u64, tail: &[u8], text: Result<Vec<u8>, i64>, mode: u32, flags: u64) -> i64 {
    let text = match text {
        Ok(t) => t,
        Err(ESRCH) => return ENOENT,
        Err(e) => return e,
    };
    // (named under /proc whatever the mount point: calls relative to the descriptor find the
    // link by that name, `path::relative_tail`)
    let mp = "/proc";
    let mut shown = alloc::format!("{}/{}", mp, alloc::string::String::from_utf8_lossy(tail));
    let pid = own_pid(cx);
    let (s1, s2) = (alloc::format!("{}/self/", mp), alloc::format!("{}/thread-self/", mp));
    if let Some(rest) = shown.strip_prefix(s2.as_str()) {
        match own_tid(cx) {
            Ok(t) => shown = alloc::format!("{}/{}/task/{}/{}", mp, pid, t, rest),
            Err(e) => return e,
        }
    } else if let Some(rest) = shown.strip_prefix(s1.as_str()) {
        shown = alloc::format!("{}/{}/{}", mp, pid, rest);
    }
    let mut d = LxSnapIo::EMPTY;
    d.text = text.as_ptr() as u64;
    d.len = text.len() as u64;
    d.ident = [63, 3, 0, 0];
    d.flags = (flags & O_CLOEXEC) as u32;
    d.mode = mode;
    d.uid = cx.c.euid;
    d.gid = cx.c.egid;
    d.ino = path::ino_of(obj, tail);
    d.dev = LX_PSEUDO_DEV_PROC;
    d.size = text.len() as u64;
    let n = shown.len().min(LX_OBJ_NAME_MAX);
    d.name[..n].copy_from_slice(&shown.as_bytes()[..n]);
    d.name_len = n as u32;
    match sys::lx_obj(LX_OBJ_PSNAP, cx.id, LX_PSNAP_INSTALL, &d as *const LxSnapIo as u64) {
        Ok(fd) => fd as i64,
        Err(e) => e,
    }
}
// w26-k end

/// `open`/`openat` of a served file, read-only: a kernel-held snapshot of its text.
/// wave11 GP: a directory: a snapshot of its listing; a magic link (followed) and a write
/// open of a file the kernel's mechanism takes writes for: the kernel's.
fn open(cx: &Cx, obj: u64, tail: &[u8], target: Target) -> Option<i64> {
    let flags = path::open_flags(cx.nr, &cx.args).unwrap_or(0);
    if let Target::Dir(d) = target {
        return open_dir(cx, obj, tail, d, flags);
    }
    // (`/proc/self` and `/proc/thread-self` followed: the caller's directory; the link
    // itself, `O_NOFOLLOW`, is the kernel's)
    const O_NOFOLLOW: u64 = 0o400000;
    if let Target::SelfLink(thread) = target {
        // (wave13 GKW: the link itself is not opened: ELOOP, as Linux without O_PATH; w26-k:
        // with O_PATH a descriptor of the link)
        if flags & O_NOFOLLOW != 0 {
            if flags & O_PATH != 0 && cx.nr != 85 {
                let pid = own_pid(cx);
                let text = if thread { own_tid(cx).map(|t| alloc::format!("{}/task/{}", pid, t).into_bytes()) } else { Ok(alloc::format!("{}", pid).into_bytes()) };
                return Some(open_link(cx, obj, tail, text, 0o120777, flags));
            }
            return Some(-40);
        }
        let d = if thread {
            match own_tid(cx) {
                Ok(t) => Dir::Thread(Who::Caller, t),
                Err(e) => return Some(e),
            }
        } else {
            Dir::Pid(Who::Caller)
        };
        return open_dir(cx, obj, tail, d, flags);
    }
    // (wave13 GKW: every open under /proc is answered here)
    let Target::File(mut file) = target else {
        return Some(if target == Target::NotDir { ENOTDIR } else { ENOENT });
    };
    const O_EXCL: u64 = 0o200;
    // (wave11 GP: opening a file as a directory: ENOTDIR, as Linux; wave13 GKW: an existing
    // file with O_CREAT opens, with O_EXCL it exists; O_TMPFILE makes nothing here)
    if flags & O_TMPFILE == O_TMPFILE {
        return Some(-95); // EOPNOTSUPP
    }
    if flags & O_DIRECTORY != 0 {
        return Some(ENOTDIR);
    }
    if flags & O_CREAT != 0 && flags & O_EXCL != 0 {
        return Some(-17); // EEXIST
    }
    // wave13 GKW: an O_PATH descriptor of the file: its snapshot, not read through
    let opath = flags & O_PATH != 0;
    let flags = if opath { flags & !O_ACCMODE } else { flags };
    // wave13 GKW (was the kernel's after a redirect): the files whose writes the kernel's
    // mechanism takes: the writes are checked there, in the writer's context (its rules for
    // the namespace maps and oom_score_adj, as the kernel's open let anyone open them)
    let wkind = if flags & O_ACCMODE != 0 && file.writable() { write_kind(file) } else { 0 };
    // w25-s: hostname and domainname are root's 0644 files: others' opens for writing are
    // refused here (EACCES, as Linux's mode check), not later at the write (EPERM)
    if matches!(file, File::Uts(_) | File::IpForward) && flags & O_ACCMODE != 0 && cx.c.euid != 0 {
        return Some(EACCES);
    }
    if wkind == 0 && flags & O_ACCMODE != 0 && cx.c.euid != 0 {
        // Writing: the files are read-only (0444, `environ` 0400): refused for everyone but
        // root (as Linux: root's open works, its writes fail with `EIO`)
        return Some(EACCES);
    }
    // A process's file: the process (its start time pins it for later remakes) and owner;
    // no such process: the kernel answers (as before). `stat`, `status` and `statm` are made
    // from the same facts (one request, with the memory figures; wave9 GP2)
    let once = match file {
        File::Pid { who, tid, file: pf @ (PidFile::Stat | PidFile::Status | PidFile::Statm) } => task(cx.id, who, tid).ok().map(|i| {
            let t = match pf {
                PidFile::Stat => text::stat(&i),
                PidFile::Status => text::status(&i),
                _ => text::statm(&i),
            };
            (i.start.max(1), i.ids[1], i.ids[4], Some(t))
        }),
        _ => None,
    };
    let (start, uid, gid, made) = match (once, file) {
        (Some(o), _) => o,
        // (wave11 GP: `/proc/1/cgroup` without a process 1: the kernel's `init.scope`)
        (None, File::Pid { who: Who::Pid(1), tid: 0, file: PidFile::Cgroup }) if task(cx.id, Who::Pid(1), LX_INFO_TASK_NOMEM >> 32).is_err() => (0, 0, 0, None),
        (None, File::Pid { who, tid, .. }) => {
            // (wave13 GKW: no such process: no such file)
            let Ok(i) = task(cx.id, who, tid | LX_INFO_TASK_NOMEM >> 32) else { return Some(ENOENT) };
            (i.start.max(1), i.ids[1], i.ids[4], None)
        }
        // (wave11 GP: fdinfo: the process's, pinned as its other files)
        (None, File::FdInfo { who, .. }) => {
            let Ok(i) = task(cx.id, who, LX_INFO_TASK_NOMEM >> 32) else { return Some(ENOENT) };
            (i.start.max(1), i.ids[1], i.ids[4], None)
        }
        _ => (0, 0, 0, None),
    };
    // Denied (maps or environ of a process the ptrace read rule hides): answered here, never
    // left to a laxer rule; other errors (the process went meanwhile) are the kernel's
    let text = match made {
        Some(t) => t,
        None => match make(cx.id, file, u64::MAX) {
            Ok(t) => t,
            Err(EACCES) => return Some(EACCES),
            // (wave11 GP: no such descriptor, not a sound card: as Linux)
            Err(ENOENT) if matches!(file, File::FdInfo { .. } | File::Asound(_)) => return Some(ENOENT),
            // (wave13 GKW: the process went meanwhile: no such file)
            Err(ESRCH) | Err(ENOENT) => return Some(ENOENT),
            Err(e) => return Some(e),
        },
    };
    // The process by its ID from now on (reads may come from another process): the
    // system-wide one, or (wave11 GP) the one the caller's PID namespace shows, as the
    // remake asks with the opener's rights
    // (wave13 GKW: under the mount point as the caller named it: bubblewrap's /newroot/proc)
    let mp = mount_shown(cx);
    let mut shown = alloc::format!("{}/", mp);
    shown.push_str(&alloc::string::String::from_utf8_lossy(tail));
    let me = own_pid(cx);
    let named = match file {
        File::Pid { who: Who::Caller, tid, file: f } => {
            file = File::Pid { who: Who::Pid(me), tid, file: f };
            true
        }
        File::FdInfo { who: Who::Caller, fd } => {
            file = File::FdInfo { who: Who::Pid(me), fd };
            true
        }
        _ => false,
    };
    if named {
        let (s1, s2) = (alloc::format!("{}/self/", mp), alloc::format!("{}/thread-self/", mp));
        if let Some(rest) = shown.strip_prefix(s1.as_str()).or_else(|| shown.strip_prefix(s2.as_str())) {
            shown = alloc::format!("{}/{}/{}", mp, me, rest);
        }
    }
    let mut d = LxSnapIo::EMPTY;
    d.text = text.as_ptr() as u64;
    d.len = text.len() as u64;
    d.ident = path::ident(file, start);
    d.flags = (flags & (O_NONBLOCK | O_CLOEXEC | O_ACCMODE)) as u32 | wkind << LX_PSNAP_W_SHIFT; // wave13 GKW
    d.mode = S_IFREG | file.mode();
    d.uid = uid;
    d.gid = gid;
    d.ino = path::ino_of(obj, tail);
    d.dev = LX_PSEUDO_DEV_PROC;
    // (wave11 GP: an open file's `fstat` says the length of its text: D-Bus reads
    // `/proc/self/fdinfo/N` up to `st_size` and takes an early end as an error)
    d.size = text.len() as u64;
    let n = shown.len().min(LX_OBJ_NAME_MAX);
    d.name[..n].copy_from_slice(&shown.as_bytes()[..n]);
    d.name_len = n as u32;
    Some(match sys::lx_obj(LX_OBJ_PSNAP, cx.id, LX_PSNAP_INSTALL, &d as *const LxSnapIo as u64) {
        Ok(fd) => fd as i64,
        Err(e) => e,
    })
}

// wave11 GP begin
/// `open` of a directory: a snapshot of its listing (`O_PATH` too: a descriptor to walk
/// from); writing: `EISDIR`. A process's directory pins its process (start time).
fn open_dir(cx: &Cx, obj: u64, tail: &[u8], d: Dir, flags: u64) -> Option<i64> {
    // (`O_TMPFILE` holds `O_DIRECTORY`: only the whole of it is a temporary file)
    // (wave13 GKW: O_CREAT or O_TMPFILE on a directory, or writing it: EISDIR)
    if flags & O_CREAT != 0 || flags & O_TMPFILE == O_TMPFILE || flags & O_ACCMODE != 0 {
        return Some(-21); // EISDIR
    }
    // The process (its start time pins it) and its ids; the caller's own by its ID
    let me = own_pid(cx);
    let resolve = |w: Who| match w {
        Who::Caller => Who::Pid(me),
        p => p,
    };
    let d = match d {
        Dir::Pid(w) => Dir::Pid(resolve(w)),
        Dir::Task(w) => Dir::Task(resolve(w)),
        Dir::Thread(w, t) => Dir::Thread(resolve(w), t),
        Dir::Fd(w) => Dir::Fd(resolve(w)),
        Dir::FdInfo(w) => Dir::FdInfo(resolve(w)),
        Dir::Ns(w) => Dir::Ns(resolve(w)),
        other => other,
    };
    let (start, uid, gid) = if d.of_process() {
        let tid = if let Dir::Thread(_, t) = d { t } else { 0 };
        match task(cx.id, d.who(), tid | LX_INFO_TASK_NOMEM >> 32) {
            Ok(i) => (i.start.max(1), i.ids[1], i.ids[4]),
            Err(_) => return Some(ENOENT),
        }
    } else {
        (0, 0, 0)
    };
    let text = match list(cx.id, d) {
        Ok(t) => t,
        Err(EACCES) => return Some(EACCES),
        Err(ENOENT) | Err(ESRCH) => return Some(ENOENT),
        Err(e) => return Some(e),
    };
    let mp = mount_shown(cx); // wave13 GKW
    let shown = if d == Dir::Root { mp } else { alloc::format!("{}/{}", mp, path::dir_tail(d)) };
    let mut s = LxSnapIo::EMPTY;
    s.text = text.as_ptr() as u64;
    s.len = text.len() as u64;
    s.ident = path::dir_ident(d, start);
    s.flags = (flags & (O_NONBLOCK | O_CLOEXEC | O_ACCMODE)) as u32;
    s.mode = S_IFDIR | d.mode();
    s.uid = uid;
    s.gid = gid;
    s.ino = path::ino_of(obj, tail);
    s.dev = LX_PSEUDO_DEV_PROC;
    s.size = 0;
    let n = shown.len().min(LX_OBJ_NAME_MAX);
    s.name[..n].copy_from_slice(&shown.as_bytes()[..n]);
    s.name_len = n as u32;
    Some(match sys::lx_obj(LX_OBJ_PSNAP, cx.id, LX_PSNAP_INSTALL, &s as *const LxSnapIo as u64) {
        Ok(fd) => fd as i64,
        Err(e) => e,
    })
}
// wave11 GP end

/// `LX_KCALL_PREMAKE`: the text of a snapshot made again for the reader (a rewind, a
/// `pread` at 0), from its identity in `args[0]`, `args[3..6]`: written to the kernel's
/// buffer (`args[1]`, `args[2]` bytes) when it fits (answer: its length + 1), else given
/// with `LX_PSNAP_FILL` (answer 0). A process file whose process ended, or
/// whose ID now names another process (start time), fails with `ESRCH`; a reader the
/// primitives do not answer for (another namespace) gets their error.
pub fn remake(cx: &Cx) -> Answer {
    let ident = [cx.args[0], cx.args[3], cx.args[4], cx.args[5]];
    // wave11 GP: a directory's listing (rewinddir), its process pinned
    if let Some((d, start)) = path::dir_of_ident(ident) {
        if d.of_process() {
            let tid = if let Dir::Thread(_, t) = d { t } else { 0 };
            match task(cx.id, d.who(), tid | LX_INFO_TASK_NOMEM >> 32) {
                Ok(i) if i.start.max(1) == start => {}
                Ok(_) => return (ESRCH, 0),
                Err(e) => return (e, 0),
            }
        }
        return match list(cx.id, d) {
            Ok(t) => give(cx, t),
            Err(e) => (e, 0),
        };
    }
    let Some((file, start)) = path::of_ident(ident) else { return (EINVAL, 0) };
    // wave11 GP: fdinfo: the process pinned (before and after)
    if let File::FdInfo { who, .. } = file {
        let pinned = |cx: &Cx| matches!(task(cx.id, who, LX_INFO_TASK_NOMEM >> 32), Ok(i) if i.start.max(1) == start);
        if !pinned(cx) {
            return (ESRCH, 0);
        }
        let t = match make(cx.id, file, cx.c.ipc_ns) {
            Ok(t) => t,
            Err(e) => return (e, 0),
        };
        if !pinned(cx) {
            return (ESRCH, 0);
        }
        return give(cx, t);
    }
    // (the kernel answers this request with the rights of the process that opened the file,
    // and names the opener's IPC namespace in the call)
    let text = match file {
        // A process's file: pinned by its start time. stat/status/statm/comm are made from
        // the very lookup that checks it; the others check it before and after making the
        // text (process and thread IDs are never reused: the kernel counts them up, so a
        // thread of `task/<tid>` is the one opened while the lookup finds it in the process)
        File::Pid { who, tid, file: pf } => {
            let mem = matches!(pf, PidFile::Stat | PidFile::Status | PidFile::Statm);
            let i = match task(cx.id, who, if mem { tid } else { tid | LX_INFO_TASK_NOMEM >> 32 }) {
                Ok(i) if i.start.max(1) == start => i,
                Ok(_) => return (ESRCH, 0),
                Err(e) => return (e, 0),
            };
            let made = match pf {
                PidFile::Stat => Ok(text::stat(&i)),
                PidFile::Status => Ok(text::status(&i)),
                PidFile::Statm => Ok(text::statm(&i)),
                PidFile::Comm => Ok(text::comm_file(&i)),
                _ => make(cx.id, file, cx.c.ipc_ns),
            };
            let t = match made {
                Ok(t) => t,
                Err(e) => return (e, 0),
            };
            if !mem && pf != PidFile::Comm {
                match task(cx.id, who, tid | LX_INFO_TASK_NOMEM >> 32) {
                    Ok(j) if j.start.max(1) == start => {}
                    Ok(_) => return (ESRCH, 0),
                    Err(e) => return (e, 0),
                }
            }
            t
        }
        _ => match make(cx.id, file, cx.c.ipc_ns) {
            Ok(t) => t,
            Err(e) => return (e, 0),
        },
    };
    give(cx, text)
}

/// The answer of a remake: `text` in the kernel's buffer when it fits, else handed over.
fn give(cx: &Cx, text: Vec<u8>) -> Answer {
    if text.len() as u64 <= cx.args[2] {
        return match cx.copy_out_any(cx.args[1], &text) {
            Ok(()) => (text.len() as i64 + 1, 0),
            Err(e) => (e, 0),
        };
    }
    let mut d = LxSnapIo::EMPTY;
    d.text = text.as_ptr() as u64;
    d.len = text.len() as u64;
    match sys::lx_obj(LX_OBJ_PSNAP, cx.id, LX_PSNAP_FILL, &d as *const LxSnapIo as u64) {
        Ok(_) => (0, 0),
        Err(e) => (if e == 0 { EIO } else { e }, 0),
    }
}
