//! # `execve`'s front half (wave 7, Group 7-5; `docs/vfs-design.md` 12.2, B.4.4)
//!
//! The kernel builds the new image (its ELF loader, the commit in the caller's trap: the
//! back half), but it asks here first which files to run (`LX_KCALL_EXEC`): the program, the
//! interpreters of `#!` scripts (up to [`LX_EXEC_DEPTH`] levels, `ELOOP` past them) and the
//! ELF interpreter (`PT_INTERP`). Each file is walked, permission-checked and read by
//! vfs-server in the program's own context (direct calls `LX_VFS_OP_EXEC`/`LX_VFS_OP_READ`,
//! carrying the program's `LxCall`). The answer is an `LxExecPlan`
//! ([`crate::execplan::encode_plan`]) in the kernel's output buffer, or
//! [`LX_EXEC_KERNEL`]: the kernel resolves the files itself (paths into `/proc`, `/sys`,
//! `/dev`, mounts, vfs-server down or restarting, paths too long for a direct call).
//!
//! Set-user-ID, file capabilities, `nosuid`, `no_new_privs` and tracing stay the kernel's:
//! they are process state it still owns (step 7 moves them).

use alloc::vec::Vec;

use hydra_rt::protocol::*;
use hydra_rt::svccall::dcall;

use crate::client::Cx;
use crate::execplan::{self, Interp};

const ELOOP: i64 = -40;
const EACCES: i64 = -13;
const ENOEXEC: i64 = -8;
/// `AT_SYMLINK_NOFOLLOW`.
const AT_SYMLINK_NOFOLLOW: u64 = 0x100;
/// Bytes of a file's head asked for (the `#!` line, the ELF and program headers).
const HEAD: usize = 1024;
/// A direct call's room for input and output together.
const DCALL_ROOM: usize = 3072;

/// Front halves answered with a plan, handed to the kernel, and failed, since start.
pub static PLANS: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);
/// See [`PLANS`].
pub static TO_KERNEL: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);

/// Why the front half stops: the kernel does it, or `execve` fails.
enum Stop {
    Kernel,
    Fail(i64),
}

/// A dcall answer that means "the kernel does it" (vfs-server's own, or vfs-server not
/// running, restarting, not allowed, or a call that did not fit).
fn kernel_answer(r: i64) -> bool {
    const EPERM: i64 = -1;
    const EIO: i64 = -5;
    const E2BIG: i64 = -7;
    const EINTR: i64 = -4;
    const ENOSYS: i64 = -38;
    matches!(r, LX_VFS_KERNEL | EPERM | EIO | E2BIG | EINTR | ENOSYS)
}

/// The bytes of a plain repr(C) struct.
fn bytes_of<T: Copy>(v: &T) -> &[u8] {
    // SAFETY: a plain repr(C) struct of integers
    unsafe { core::slice::from_raw_parts(v as *const T as *const u8, core::mem::size_of::<T>()) }
}

/// What vfs-server found for one file.
struct Found {
    /// wave13 GKW: the flags of the mount it is in (`LX_VFS_EXEC_MF_*`).
    mnt_flags: u32,
    ino: u64,
    head: Vec<u8>,
    real: Vec<u8>,
    /// wave24 24-O: its generation as vfs-server's walk saw it (0: not given).
    gen: u64,
}

/// Walks `path` for the program (`c`) with vfs-server.
fn walk(c: &LxCall, flags: u32, path: &[u8], abs: &[u8], head_max: usize) -> Result<Found, Stop> {
    let mut input = Vec::with_capacity(core::mem::size_of::<LxCall>() + 16 + path.len() + abs.len());
    input.extend_from_slice(bytes_of(c));
    let e = LxVfsExecIn { flags, path_len: path.len() as u32, abs_len: abs.len() as u32, head_max: head_max as u32 };
    input.extend_from_slice(bytes_of(&e));
    input.extend_from_slice(path);
    input.extend_from_slice(abs);
    let os = core::mem::size_of::<LxVfsExecOut>();
    if input.len() + os + 64 > DCALL_ROOM {
        return Err(Stop::Kernel);
    }
    let mut out = alloc::vec![0u8; DCALL_ROOM - input.len()];
    let r = dcall(LXS_VFS, LX_VFS_OP_EXEC, &input, &mut out);
    if kernel_answer(r) {
        return Err(Stop::Kernel);
    }
    if r < 0 {
        return Err(Stop::Fail(r));
    }
    // SAFETY: the output starts with an LxVfsExecOut (plain data)
    let o: LxVfsExecOut = unsafe { core::ptr::read_unaligned(out.as_ptr() as *const LxVfsExecOut) };
    let (h, rl) = (o.head_len as usize, o.real_len as usize);
    if os + h + rl > out.len() {
        return Err(Stop::Kernel);
    }
    // (a head cut short by a long path could hide a `#!` line's end: the kernel reads it)
    if (h as u64) < o.size.min(256).min(head_max as u64) {
        return Err(Stop::Kernel);
    }
    Ok(Found { mnt_flags: o.mnt_flags, ino: o.ino, head: out[os..os + h].to_vec(), real: out[os + h..os + h + rl].to_vec(), gen: o.gen })
}

/// `len` bytes of pool object `ino` at `off`.
fn read(ino: u64, off: u64, len: u64) -> Option<Vec<u8>> {
    let mut input = [0u8; 24];
    input[..8].copy_from_slice(&ino.to_le_bytes());
    input[8..16].copy_from_slice(&off.to_le_bytes());
    input[16..].copy_from_slice(&len.to_le_bytes());
    let mut out = alloc::vec![0u8; len as usize];
    let r = dcall(LXS_VFS, LX_VFS_OP_READ, &input, &mut out);
    if r < 0 || r as u64 != len {
        return None;
    }
    Some(out)
}

/// `LX_KCALL_EXEC(dirfd, out, path, flags, in, in_len)`: the input holds the base path of
/// `dirfd`, the working directory's path and the path to run, each NUL-terminated.
pub fn front(cx: &Cx) -> (i64, u64) {
    let r = match plan(cx) {
        Ok(()) => {
            PLANS.fetch_add(1, core::sync::atomic::Ordering::Relaxed);
            0
        }
        Err(Stop::Kernel) => {
            TO_KERNEL.fetch_add(1, core::sync::atomic::Ordering::Relaxed);
            LX_EXEC_KERNEL
        }
        Err(Stop::Fail(e)) => e,
    };
    (r, 0)
}

fn plan(cx: &Cx) -> Result<(), Stop> {
    let a = cx.args;
    // The kernel's copy of the path (not the caller's memory: read once)
    let bases = cx.copy_in(a[4], a[5] as usize).map_err(|_| Stop::Kernel)?;
    let mut parts = bases.split(|&b| b == 0);
    let base = parts.next().unwrap_or(b"/").to_vec();
    let cwd = parts.next().unwrap_or(b"/").to_vec();
    let path = parts.next().unwrap_or(b"").to_vec();
    if path.is_empty() {
        return Err(Stop::Kernel);
    }
    let mut c = cx.c;
    let mut nofollow = a[3] & AT_SYMLINK_NOFOLLOW != 0;
    let mut cur = path;
    let mut cur_base = base;
    let mut pre: Vec<Vec<u8>> = Vec::new();
    let mut depth = 0;
    let (found, abs) = loop {
        let abs = execplan::join_path(&cur_base, &cur);
        let flags = LX_VFS_EXEC_REAL | if nofollow { LX_VFS_EXEC_NOFOLLOW } else { 0 };
        let f = walk(&c, flags, &cur, &abs, HEAD)?;
        // (a NUL in the `#!` line: the kernel's own front half decides)
        if execplan::shebang_has_nul(&f.head) {
            return Err(Stop::Kernel);
        }
        let Some((interp, arg)) = execplan::parse_shebang(&f.head) else { break (f, abs) };
        depth += 1;
        if depth > LX_EXEC_DEPTH {
            return Err(Stop::Fail(ELOOP));
        }
        pre = execplan::script_prefix(&pre, &interp, arg.as_deref(), &cur);
        // Interpreters are looked up as with AT_FDCWD
        cur = interp;
        cur_base = cwd.clone();
        c.at_kind = LX_AT_CWD;
        nofollow = false;
    };
    // The ELF interpreter (from the root, no exec permission asked: the kernel's rule)
    let interp_path = match execplan::elf_interp(&found.head) {
        Interp::None => Vec::new(),
        Interp::Path(p) => p,
        // w21-p: a short read or a malformed path: ENOEXEC, as the kernel's loader
        Interp::At(off, len) => match read(found.ino, off, len).ok_or(Stop::Kernel)? {
            b if b.len() as u64 == len => execplan::interp_bytes(&b).ok_or(Stop::Fail(ENOEXEC))?,
            _ => return Err(Stop::Fail(ENOEXEC)),
        },
        Interp::Bad => return Err(Stop::Fail(ENOEXEC)),
    };
    let mut interp_ino = 0;
    let mut interp_gen = 0; // wave24 24-O
    if !interp_path.is_empty() {
        // (a regular file the caller may execute, as Linux's open_exec: EACCES otherwise)
        match walk(&c, LX_VFS_EXEC_FROM_ROOT, &interp_path, &[], 0) {
            Ok(f) => {
                interp_ino = f.ino;
                interp_gen = f.gen;
            }
            Err(Stop::Fail(EACCES)) => return Err(Stop::Fail(EACCES)),
            // (not found: the kernel fails the exec with ENOENT, as its loader does)
            Err(Stop::Fail(_)) => {}
            Err(Stop::Kernel) => return Err(Stop::Kernel),
        }
    }
    let lexical = found.real.is_empty();
    let shown = if lexical { abs } else { found.real };
    // (the kernel's copy area: the input, then the room for the plan)
    let room = (LX_DATA_SIZE).saturating_sub(a[5] as usize);
    let Some(mut bytes) = execplan::encode_plan(found.ino, interp_ino, &shown, lexical, &pre, &interp_path, room.saturating_sub(LX_EXEC_PLAN_GENS)) else { return Err(Stop::Kernel) };
    // wave13 GKW: the program's mount flags, from the walk that found it (head bytes 36..40)
    bytes[36..40].copy_from_slice(&found.mnt_flags.to_le_bytes());
    // wave24 24-O: the generations the walks saw, after the strings (the kernel loads only
    // those objects)
    bytes.extend_from_slice(&found.gen.to_le_bytes());
    bytes.extend_from_slice(&interp_gen.to_le_bytes());
    cx.copy_out(a[1], &bytes).map_err(|_| Stop::Kernel)?;
    Ok(())
}
