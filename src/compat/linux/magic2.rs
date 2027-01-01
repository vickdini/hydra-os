// w31-q begin (the whole file)
//! # Name calls through the caller's own `/proc/self/fd/N/...` (wave 31, group 31-Q)
//!
//! `rename`, `link`, `symlink`, `mkdir`, `rmdir`, `unlink`, `mknod` and their `*at` forms
//! whose path goes through a magic
//! link of the caller's own descriptor table (`/proc/self/fd/N/rest`, `/proc/thread-self/fd/N/
//! rest`, `/proc/<own pid>/fd/N/rest`) are made again as the `*at` call relative to
//! descriptor `N` with path `rest`: the same object on Linux, where the link names the
//! directory `N` is. Without it the file service sees a name under `/proc` and answers
//! `EXDEV` for a rename, `EINVAL` for a symlink (pressure-vessel, the Steam Linux Runtime's
//! container tool, renames `/proc/self/fd/N/from-host/bin/x.TMP` to `.../x` and makes links
//! there so). Other processes' descriptors keep
//! the ordinary path (lx-proc's ptrace rule).

use alloc::vec::Vec;

const AT_FDCWD: u64 = -100i64 as u64;
const NR_RENAME: u64 = 82;
const NR_LINK: u64 = 86;
const NR_RENAMEAT: u64 = 264;
const NR_LINKAT: u64 = 265;
const NR_RENAMEAT2: u64 = 316;
const NR_SYMLINK: u64 = 88;
const NR_SYMLINKAT: u64 = 266;
const NR_MKDIR: u64 = 83;
const NR_MKDIRAT: u64 = 258;
const NR_RMDIR: u64 = 84;
const NR_UNLINK: u64 = 87;
const NR_UNLINKAT: u64 = 263;
const NR_MKNOD: u64 = 133;
const NR_MKNODAT: u64 = 259;
const AT_REMOVEDIR: u64 = 0x200;
const PATH_MAX: usize = 4096;

/// `rest` and `N` of a path `/proc/{self,thread-self,<pid>}/fd/N/rest` (`own`: the caller's
/// pid as its namespace shows it); `None`: another path, or `rest` empty.
pub fn split_own_fd(path: &[u8], own: u64) -> Option<(u32, &[u8])> {
    let p = path.strip_prefix(b"/proc/")?;
    let slash = p.iter().position(|&b| b == b'/')?;
    let who = &p[..slash];
    let ok = who == b"self" || who == b"thread-self" || (!who.is_empty() && who.iter().all(u8::is_ascii_digit) && parse(who) == Some(own));
    if !ok {
        return None;
    }
    let p = p[slash + 1..].strip_prefix(b"fd/")?;
    let slash = p.iter().position(|&b| b == b'/')?;
    let n = parse(&p[..slash])?;
    let rest = &p[slash + 1..];
    // (a trailing "/" alone, or "." and ".." at the start, stay the ordinary path's)
    let rest_trim = rest.iter().position(|&b| b != b'/').map(|i| &rest[i..])?;
    if rest_trim.is_empty() || rest_trim == b"." || rest_trim == b".." || rest_trim.starts_with(b"../") || rest_trim.starts_with(b"./") {
        return None;
    }
    u32::try_from(n).ok().map(|n| (n, rest_trim))
}

fn parse(d: &[u8]) -> Option<u64> {
    if d.is_empty() || d.len() > 10 || (d.len() > 1 && d[0] == b'0') {
        return None;
    }
    d.iter().try_fold(0u64, |a, &b| if b.is_ascii_digit() { Some(a * 10 + (b - b'0') as u64) } else { None })
}

/// The numbers [`two_path`] may make again (the lock-free path leaves them to the locked one).
pub const NUMBERS: [u64; 14] = [NR_RENAME, NR_LINK, NR_RENAMEAT, NR_LINKAT, NR_RENAMEAT2, NR_SYMLINK, NR_SYMLINKAT, NR_MKDIR, NR_MKDIRAT, NR_RMDIR, NR_UNLINK, NR_UNLINKAT, NR_MKNOD, NR_MKNODAT];

/// Call `num` with arguments `a` as its `*at` form: the number, its arguments and the
/// (dirfd argument, path argument) slots of its paths.
pub fn at_form(num: u64, a: [u64; 6]) -> Option<(u64, [u64; 6], &'static [(usize, usize)])> {
    const TWO: &[(usize, usize)] = &[(0, 1), (2, 3)];
    const ONE: &[(usize, usize)] = &[(0, 1)];
    const SYM: &[(usize, usize)] = &[(1, 2)];
    Some(match num {
        NR_RENAME => (NR_RENAMEAT2, [AT_FDCWD, a[0], AT_FDCWD, a[1], 0, 0], TWO),
        NR_RENAMEAT => (NR_RENAMEAT2, [a[0], a[1], a[2], a[3], 0, 0], TWO),
        NR_RENAMEAT2 => (NR_RENAMEAT2, [a[0], a[1], a[2], a[3], a[4], 0], TWO),
        NR_LINK => (NR_LINKAT, [AT_FDCWD, a[0], AT_FDCWD, a[1], 0, 0], TWO),
        NR_LINKAT => (NR_LINKAT, [a[0], a[1], a[2], a[3], a[4], 0], TWO),
        // (the target is the link's text, never a path of the call)
        NR_SYMLINK => (NR_SYMLINKAT, [a[0], AT_FDCWD, a[1], 0, 0, 0], SYM),
        NR_SYMLINKAT => (NR_SYMLINKAT, [a[0], a[1], a[2], 0, 0, 0], SYM),
        NR_MKDIR => (NR_MKDIRAT, [AT_FDCWD, a[0], a[1], 0, 0, 0], ONE),
        NR_MKDIRAT => (NR_MKDIRAT, [a[0], a[1], a[2], 0, 0, 0], ONE),
        NR_RMDIR => (NR_UNLINKAT, [AT_FDCWD, a[0], AT_REMOVEDIR, 0, 0, 0], ONE),
        NR_UNLINK => (NR_UNLINKAT, [AT_FDCWD, a[0], 0, 0, 0, 0], ONE),
        NR_UNLINKAT => (NR_UNLINKAT, [a[0], a[1], a[2], 0, 0, 0], ONE),
        NR_MKNOD => (NR_MKNODAT, [AT_FDCWD, a[0], a[1], a[2], 0, 0], ONE),
        NR_MKNODAT => (NR_MKNODAT, [a[0], a[1], a[2], a[3], 0, 0], ONE),
        _ => return None,
    })
}

/// The call made again if one of its paths goes through an own descriptor's magic link;
/// `None`: not such a call (the ordinary path runs it).
#[cfg(target_os = "uefi")]
pub fn two_path(frame: &crate::arch::syscall::SyscallFrame, num: u64) -> Option<i64> {
    if crate::personality::lx_pers() != 0 {
        return None;
    }
    let (nr, mut args, slots) = at_form(num, [frame.rdi, frame.rsi, frame.rdx, frame.r10, frame.r8, frame.r9])?;
    let tgid = crate::task::with_current_task_mut(|t| t.tgid)?;
    let own = crate::lx::procview_kernel::own_number(tgid);
    let mut paths: Vec<Vec<u8>> = Vec::new();
    let mut hit = false;
    for &(d, pi) in slots {
        let p = super::vfs::user_cstr(args[pi]).ok()?;
        if p.len() >= PATH_MAX {
            return None;
        }
        match split_own_fd(&p, own) {
            // (a descriptor that is no file: the ordinary path's answer)
            Some((n, rest)) if is_vnode(n) => {
                hit = true;
                args[d] = n as u64;
                paths.push(rest.to_vec());
            }
            _ => paths.push(p),
        }
    }
    if !hit {
        return None;
    }
    let b = match super::xfer::Bounce::new(2 * PATH_MAX as u64 + 4096) {
        Ok(b) => b,
        Err(e) => return Some(e),
    };
    // (w31-q review: only when /proc at the caller's root is procfs; another file system
    // there is asked as the path says)
    if !proc_is_procfs(frame, b.addr + 2 * PATH_MAX as u64) {
        return None;
    }
    for (i, (&(_, pi), p)) in slots.iter().zip(paths.iter()).enumerate() {
        let mut z = p.clone();
        z.push(0);
        let at = b.addr + (i * PATH_MAX) as u64;
        if let Err(e) = super::vfs::copy_out(at, &z) {
            return Some(e);
        }
        args[pi] = at;
    }
    Some(super::nested_fs(frame, nr, args))
}

/// (host builds: never)
#[cfg(not(target_os = "uefi"))]
pub fn two_path(_frame: &crate::arch::syscall::SyscallFrame, _num: u64) -> Option<i64> {
    None
}

/// Whether `/proc`, as the caller's root and mount namespace show it, is procfs
/// (`statfs`'s `f_type` PROC_SUPER_MAGIC), asked through the caller's own file calls with
/// scratch memory at `at` (4096 bytes of the caller's).
#[cfg(target_os = "uefi")]
fn proc_is_procfs(frame: &crate::arch::syscall::SyscallFrame, at: u64) -> bool {
    const NR_STATFS: u64 = 137;
    const PROC_SUPER_MAGIC: u64 = 0x9fa0;
    let (path, buf) = (at + 256, at);
    if super::vfs::copy_out(path, b"/proc\0").is_err() {
        return false;
    }
    if super::nested_fs(frame, NR_STATFS, [path, buf, 0, 0, 0, 0]) != 0 {
        return false;
    }
    super::vfs::copy_in(buf, 8).map_or(false, |v| u64::from_le_bytes(v[..8].try_into().unwrap()) == PROC_SUPER_MAGIC)
}

#[cfg(target_os = "uefi")]
fn is_vnode(fd: u32) -> bool {
    crate::task::with_current_fds_mut(|t| matches!(t.get(fd as usize), Some(crate::fs::FileDescriptor::Vnode(_))))
}
// w31-q end
