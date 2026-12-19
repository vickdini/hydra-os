//! # The plain rules of following `/proc` magic links (wave 13, Group KW)
//!
//! Which calls may follow a link and where their path is, the part of a path below a link,
//! the path the file service walks from the link's object, and the answers an object without
//! a node gives (`lx::magic`). Host-tested in `tests/host-w13-kw`.

const ENXIO: i64 = -6;
const ENOTDIR: i64 = -20;
const EINVAL: i64 = -22;
const ENODATA: i64 = -61;
const EOPNOTSUPP: i64 = -95;

use alloc::vec::Vec;

/// The index of call `nr`'s path argument, for the calls a magic link may be followed by
/// (`None`: no such call).
pub fn path_arg(nr: u64) -> Option<usize> {
    Some(match nr {
        // open, creat, stat, lstat, access, readlink, truncate, chdir, chmod, chown, lchown,
        // utime, utimes, the xattrs by path, statfs, mkdir, rmdir, unlink, mknod
        2 | 85 | 4 | 6 | 21 | 89 | 76 | 80 | 90 | 92 | 94 | 132 | 235 | 188 | 189 | 191 | 192 | 194 | 195 | 197 | 198 | 137 | 83 | 84 | 87 | 133 => 0,
        // openat, newfstatat, statx, faccessat, faccessat2, readlinkat, fchmodat, fchmodat2,
        // fchownat, futimesat, utimensat, mkdirat, unlinkat, mknodat
        257 | 262 | 332 | 269 | 439 | 267 | 268 | 452 | 260 | 261 | 280 | 258 | 263 | 259 => 1,
        _ => return None,
    })
}

/// The part of `path` below a magic link whose name ends at byte `tail`: the rest without its
/// leading slashes (empty: the link's object itself). `None`: `tail` is not in `path`.
pub fn below(path: &[u8], tail: usize) -> Option<&[u8]> {
    let mut rest = path.get(tail..)?;
    while rest.first() == Some(&b'/') {
        rest = &rest[1..];
    }
    Some(rest)
}

/// The path the file service walks for the part `rest` below a link: from a directory, `rest`
/// (`.` for the directory itself, kept with a trailing slash); from a file, the empty path (the
/// file itself) or, with a rest, the rest (the walk says `ENOTDIR`); from an object known by
/// its absolute `name`, `name/rest`.
pub fn magic_text(name: Option<&str>, is_dir: bool, rest: &[u8]) -> Vec<u8> {
    match name {
        Some(n) => {
            let mut t = Vec::from(n.as_bytes());
            if !rest.is_empty() {
                if t.last() != Some(&b'/') {
                    t.push(b'/');
                }
                t.extend_from_slice(rest);
            }
            t
        }
        None if rest.is_empty() && is_dir => Vec::from(&b"."[..]),
        None => Vec::from(rest),
    }
}

// wave16 GS begin: a /proc path a handle keeps names its process by the system-wide number
/// The process number in a `/proc/<pid>` path a handle keeps (the system-wide number) and the
/// byte range it takes: `/proc/58/fd` gives `(58, 6..8)`. `None`: not such a path.
pub fn proc_pid_in(path: &str) -> Option<(u64, core::ops::Range<usize>)> {
    let rest = path.strip_prefix("/proc/")?;
    let n = rest.bytes().take_while(|b| b.is_ascii_digit()).count();
    if n == 0 || n > 10 || (n > 1 && rest.starts_with('0')) {
        return None;
    }
    if !matches!(rest.as_bytes().get(n), None | Some(b'/')) {
        return None;
    }
    Some((rest[..n].parse().ok()?, 6..6 + n))
}

/// `path` with its `/proc/<pid>` number replaced by `view` (the caller's number of the same
/// process); unchanged when it names no process; `None` when `view` is 0 (the process is
/// not visible to the caller).
pub fn proc_path_in_view(path: &str, view: impl FnOnce(u64) -> u64) -> Option<alloc::string::String> {
    match proc_pid_in(path) {
        // (review: never the system-wide number, which may be another process's in the view)
        Some((pid, r)) => match view(pid) {
            0 => None,
            v => Some(alloc::format!("{}{}{}", &path[..r.start], v, &path[r.end..])),
        },
        None => Some(alloc::string::String::from(path)),
    }
}
// wave16 GS end

/// The answer a call `nr` (with access mode `acc` for an open) gets from an object without a
/// node in the file system when nothing below the link is named: `Some(errno)` when the
/// kernel answers with an error at once, `None` when the object answers (re-open, `fstat`, ...).
pub fn anon_rule(nr: u64, socket: bool) -> Option<i64> {
    match nr {
        // (a socket cannot be opened through its link, as Linux: ENXIO)
        2 | 85 | 257 if socket => Some(ENXIO),
        2 | 85 | 257 | 4 | 262 | 332 | 21 | 269 | 439 | 137 => None,
        // the xattrs: none on a pipe or memfd
        191 | 192 => Some(ENODATA),
        194 | 195 => Some(0),
        188 | 189 | 197 | 198 => Some(EOPNOTSUPP),
        // the changes need a file: chdir needs a directory
        80 => Some(ENOTDIR),
        _ => Some(EINVAL),
    }
}

/// w19-b: the open flags of call `nr` (`args`) when it opens (`open`/`openat`, write-only,
/// not `O_PATH`/`O_EXCL`/`O_CREAT`) the node itself (`rest` empty) and the node is a
/// device's `uevent` file below `/sys/devices` (`shown`): the kernel's event request
/// (systemd 259's `udevadm trigger` reopens it through /proc/self/fd). `ll_dom`: the
/// caller's Landlock domain (review 1: a landlocked caller is walked by the path instead,
/// so Landlock's rules see the file's place as for an open by its path, which opens the
/// event request too).
pub fn uevent_reopen_flags(nr: u64, args: &[u64; 6], ll_dom: u64, rest: &[u8], shown: &str) -> Option<u32> {
    let flags = match nr {
        2 => args[1],
        257 => args[2],
        _ => return None,
    } as u32;
    const O_WRONLY: u32 = 1;
    const O_CREAT_EXCL: u32 = 0o300;
    const O_PATH: u32 = 0o10000000;
    let ok = ll_dom == 0 && rest.is_empty() && flags & 3 == O_WRONLY && flags & (O_PATH | O_CREAT_EXCL) == 0 && shown.starts_with("/sys/devices/") && shown.ends_with("/uevent");
    ok.then_some(flags)
}
