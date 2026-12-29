//! # Linux Compatibility: Program Execution (`execve` / `execveat`)
//!
//! Replaces the calling process's program image with a new ELF binary or `#!` interpreter
//! script while preserving process identity, credentials, and open non-`CLOEXEC` descriptors.
//!
//! ## Architectural Role & Design Rationale
//! The new image (executable, dynamic linker `PT_INTERP`, and initial user stack populated
//! with `argv`, `envp`, and the ELF auxiliary vector) is constructed inside a fresh virtual
//! address space ([`Mm`](crate::memory::vm::Mm)) while the caller's existing address space is
//! still active. Consequently, any failure prior to the commit point (missing file, bad ELF
//! header, out of memory, `E2BIG`) cleanly returns an error code to the calling process just
//! like Linux. Once committed, peer threads in the thread group are terminated, `O_CLOEXEC`
//! files are closed, `CR3` is switched to the new page table, and the [`SyscallFrame`] is
//! rewritten to enter the new program's entry point in Ring 3.
//!
//! ## Key Types & Interfaces
//! - [`sys_execve()`]: Unified system call handler for both `execve(2)` and `execveat(2)`.
//!
//! ## Hardware & Dependency Context
//! - CPU Privilege Level: Ring 0 (Kernel syscall context preparing Ring 3 transition)
//! - Hardware Interaction: Reloads `CR3` (Page Directory Base Register), clears `IA32_FS_BASE`
//!   MSR (`0xC000_0100`), and resets x87/SSE [`FpuState`].
//! - Concurrency: Acquires [`SCHEDULER`](crate::task::SCHEDULER) lock during the commit phase
//!   to atomically terminate sibling threads and swap the task's `Mm`.

use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;

use super::vfs::{base_dir, creds, join_path, may_access, proc_root, resolve, user_cstr};
use crate::arch::idt::FpuState;
use crate::arch::syscall::SyscallFrame;
use crate::fs::zfs::types::{S_IFMT, S_IFREG};
use crate::fs::ZfsClient;

/// The absolute path `abs` with every symlink in it resolved and `.`/`..` removed, as
/// Linux shows a program's path in `/proc/<pid>/exe` (`/usr/bin/firefox`, a link to
/// `../lib/firefox/firefox`, runs as `/usr/lib/firefox/firefox`).
///
/// # Returns
/// `None` when `abs` has no symlink in it, or when the walk does not end at `ino` (the file
/// being run): the lexical path is kept then.
fn real_path(abs: &str, ino: u64) -> Option<String> {
    if !abs.starts_with('/') || super::vfs::served_by_name(abs) {
        return None;
    }
    let root = resolve(0, b"/", true).ok()?;
    // Components still to walk, the last one on top
    let mut todo: Vec<Vec<u8>> = abs.split('/').rev().filter(|c| !c.is_empty()).map(|c| c.as_bytes().to_vec()).collect();
    // The canonical path so far, with the inode of each component
    let mut out: Vec<(Vec<u8>, u64)> = Vec::new();
    let mut links = 0;
    while let Some(c) = todo.pop() {
        match c.as_slice() {
            b"." => continue,
            b".." => {
                out.pop();
                continue;
            }
            _ => {}
        }
        let dir = out.last().map_or(root, |&(_, i)| i);
        let next = resolve(dir, &c, false).ok()?;
        if ZfsClient::getattr(next).ok()?.mode & S_IFMT == super::types::S_IFLNK {
            links += 1;
            if links > 40 {
                return None;
            }
            let target = ZfsClient::readlink(next).ok()?;
            if target.first() == Some(&b'/') {
                out.clear();
            }
            todo.extend(target.split(|&b| b == b'/').rev().filter(|c| !c.is_empty()).map(|c| c.to_vec()));
            continue;
        }
        out.push((c, next));
    }
    if links == 0 || out.last().map(|&(_, i)| i) != Some(ino) {
        return None;
    }
    let mut p = String::new();
    for (name, _) in &out {
        p.push('/');
        p.push_str(&String::from_utf8_lossy(name));
    }
    Some(p)
}

/// Negative errno for file or interpreter not found.
const ENOENT: i64 = -2;
/// Negative errno for argument and environment list exceeding [`ARG_MAX`].
const E2BIG: i64 = -7;
/// Negative errno for invalid ELF format or unsupported binary architecture.
const ENOEXEC: i64 = -8;
/// Negative errno for insufficient memory when building the new address space.
const ENOMEM: i64 = -12;
/// Negative errno for permission denied or non-regular file target.
const EACCES: i64 = -13;
/// Negative errno for invalid userland pointer in path, `argv`, or `envp`.
const EFAULT: i64 = -14;
/// Negative errno for too many nested `#!` interpreter scripts or symbolic links.
const ELOOP: i64 = -40;
/// wave24 24-O: the object number was given to a newer file since the walk.
const ESTALE: i64 = -116;

/// `execveat` flag: execute the file descriptor `dirfd` itself when `pathname` is empty.
const AT_EMPTY_PATH: u64 = 0x1000;
/// `execveat` flag: do not dereference the terminal symbolic link component.
const AT_SYMLINK_NOFOLLOW: u64 = 0x100;

/// Maximum combined byte length of argument and environment strings accepted (Linux's `ARG_MAX` default: 2 MiB).
const ARG_MAX: usize = 2 * 1024 * 1024;

/// Reads a `NULL`-terminated array of `NUL`-terminated C string pointers (`argv` or `envp`)
/// from the calling process's user memory.
///
/// # Arguments
/// * `ptr` - User virtual address of the `const char *const *` array (0 is treated as empty).
/// * `total` - Running byte counter across `argv` and `envp`; checked against [`ARG_MAX`].
///
/// # Returns
/// * `Ok(Vec<Vec<u8>>)` containing each copied byte string (excluding trailing `NUL`).
/// * `Err(EFAULT)` if any pointer slot or string resides in unmapped user memory.
/// * `Err(E2BIG)` if `*total` exceeds [`ARG_MAX`].
fn read_string_array(ptr: u64, total: &mut usize) -> Result<Vec<Vec<u8>>, i64> {
    let mut out = Vec::new();
    if ptr == 0 {
        return Ok(out);
    }
    // wave16 GI: a 32-bit program's arrays hold 32-bit pointers
    let w: u64 = if crate::task::with_current_task_mut(|t| t.ia32.in_call).unwrap_or(false) { 4 } else { 8 };
    for i in 0.. {
        let slot = ptr + i * w;
        if !crate::memory::vm::prefault_current(slot, w, false) {
            return Err(EFAULT);
        }
        let p = if w == 4 { unsafe { core::ptr::read_unaligned(slot as *const u32) as u64 } } else { unsafe { *(slot as *const u64) } };
        if p == 0 {
            break;
        }
        let s = super::vfs::user_cstr_max(p, 32 * 4096, E2BIG)?; // (MAX_ARG_STRLEN)
        *total += s.len() + 1;
        if *total > ARG_MAX {
            return Err(E2BIG);
        }
        out.push(s);
    }
    Ok(out)
}

/// Parses a `#!interpreter [optional-arg]` shebang line from the beginning of an executable file.
///
/// # Arguments
/// * `data` - Initial bytes of the executable file.
///
/// # Returns
/// * `Some((interpreter_path, optional_single_arg))` if `data` begins with `#!` followed by a non-empty path.
/// * `None` if `data` does not start with `#!` or the interpreter path is empty.
fn parse_shebang(data: &[u8]) -> Option<(Vec<u8>, Option<Vec<u8>>)> {
    if !data.starts_with(b"#!") {
        return None;
    }
    let end = data.iter().position(|&b| b == b'\n').unwrap_or(data.len()).min(256);
    let line = &data[2..end];
    let line: Vec<u8> = line.iter().copied().skip_while(|b| *b == b' ' || *b == b'\t').collect();
    let line = {
        let mut l = line;
        while matches!(l.last(), Some(b' ' | b'\t' | b'\r')) {
            l.pop();
        }
        l
    };
    if line.is_empty() {
        return None;
    }
    match line.iter().position(|&b| b == b' ' || b == b'\t') {
        Some(i) => {
            let arg: Vec<u8> = line[i..].iter().copied().skip_while(|b| *b == b' ' || *b == b'\t').collect();
            Some((line[..i].to_vec(), if arg.is_empty() { None } else { Some(arg) }))
        }
        None => Some((line, None)),
    }
}

/// Converts a raw byte slice into a UTF-8 [`String`], replacing invalid sequences with U+FFFD.
///
/// # Arguments
///
/// * `v` - Byte slice to convert.
///
/// # Returns
///
/// An owned UTF-8 string with lossy replacements for invalid sequences.
fn lossy(v: &[u8]) -> String {
    String::from_utf8_lossy(v).into_owned()
}

/// One file of the chain `execve` runs (the program, or a `#!` script on the way): its
/// attributes and bytes, and what running it would grant.
struct Level {
    /// Its head and object.
    source: crate::task::exec::ElfSource,
    /// Set-user-ID / set-group-ID owner (never applied for a script).
    set_uid: Option<u32>,
    /// See [`Level::set_uid`].
    set_gid: Option<u32>,
    /// File capabilities `(permitted, effective)`.
    file_caps: Option<(u64, bool)>,
    /// The effective bit of the file capabilities (secure mode even if not granted).
    caps_secure: bool,
    /// wave13 GKW: the program's object (`/proc/<pid>/exe` follows it).
    ino: u64,
}

/// The checks and the bytes of file `ino`, run as `abs_path` (`follow`: how its last
/// component was looked up, for Landlock): regular, executable for the caller, allowed by
/// app control, Landlock and fanotify, then the set-ID bits and file capabilities as
/// `nosuid`, tracing, `no_new_privs` and user namespaces leave them.
fn level(ino: u64, abs_path: &str, follow: bool) -> Result<Level, i64> {
    level_with(ino, abs_path, follow, 0, 0)
}

/// wave24 24-O: a reference on an object of a checked generation, held while an exec reads
/// it (the object cannot be freed and its number given to a newer file meanwhile).
struct GenHold(u64);

impl GenHold {
    /// `gen` 0: no check and no reference; an object of another generation (or free):
    /// `ESTALE`.
    fn take(ino: u64, gen: u64) -> Result<GenHold, i64> {
        if gen == 0 {
            return Ok(GenHold(0));
        }
        ZfsClient::open_ref_gen(ino, gen)?;
        Ok(GenHold(ino))
    }
}

impl Drop for GenHold {
    fn drop(&mut self) {
        if self.0 != 0 {
            ZfsClient::release(self.0);
        }
    }
}

/// wave24 24-O: tries of an exec whose program or interpreter number was reused between the
/// services' walk and the load (`ESTALE`).
const EXEC_STALE_TRIES: usize = 4;

/// [`level`] with the flags of the mount the services' walk found the program in
/// (`LX_VFS_EXEC_MF_*`, wave13 GKW; 0: not given, the kernel's own notes and the path's
/// mount decide).
fn level_with(ino: u64, abs_path: &str, follow: bool, mnt_flags: u32, gen: u64) -> Result<Level, i64> {
    // wave24 24-O: the object the walk saw (gen 0: no check); the load's own references
    // keep it afterwards
    let _hold = GenHold::take(ino, gen)?;
    let c = creds();
    let attr = ZfsClient::getattr(ino)?;
    if attr.mode & S_IFMT != S_IFREG || !may_access(&attr, c.euid, c.egid, 1) || attr.mode & 0o111 == 0 {
        super::abac::note_path(ino, abs_path);
        return Err(EACCES);
    }
    // App control (access policies): may this user run this program?
    {
        let dir = abs_path.rsplit_once('/').map(|(d, _)| if d.is_empty() { String::from("/") } else { String::from(d) });
        let mut parent = || dir.as_ref().and_then(|d| resolve(0, d.as_bytes(), true).ok()).and_then(|i| ZfsClient::getattr(i).ok());
        if !super::abac::exec_check(abs_path, &attr, &mut parent) {
            return Err(EACCES);
        }
    }
    if super::landlock::check_at(abs_path, ino, false, follow, super::landlock::EXECUTE).is_err() {
        return Err(EACCES);
    }
    // wave9 G6b-1: vfs-server's fanotify groups (FAN_OPEN_EXEC_PERM, FAN_OPEN_EXEC; wave9
    // G9-C: the kernel has no groups of its own)
    if crate::lx::notifyfwd::want_fan() {
        crate::lx::notifyfwd::on_open(ino, crate::lx::notifyfwd::parent_of(abs_path), abs_path, false, true)?;
    }
    let source = super::mm::inode_source(ino)?;
    let mut set_uid = (attr.mode & 0o4000 != 0).then_some(attr.uid);
    // File capabilities (security.capability) of the program that will run; with the
    // effective bit the program runs in secure mode even if they are not granted
    let mut file_caps = super::vfs::file_caps(ino);
    let caps_secure = file_caps.is_some_and(|(_, e)| e);
    let mut set_gid = (attr.mode & 0o2010 == 0o2010).then_some(attr.gid);
    // A noexec mount refuses to run anything; a nosuid one ignores the set-ID bits
    // wave13 GKW: from the services' plan, the mount of the very walk that fixed the object
    // (a set-ID program runs from the plan); else the kernel's own lookup's notes
    use crate::ipc::protocol::{LX_VFS_EXEC_MF_NOEXEC, LX_VFS_EXEC_MF_NOSUID, LX_VFS_EXEC_MF_VALID};
    let (noexec, nosuid) = if mnt_flags & LX_VFS_EXEC_MF_VALID != 0 {
        (mnt_flags & LX_VFS_EXEC_MF_NOEXEC != 0, mnt_flags & LX_VFS_EXEC_MF_NOSUID != 0)
    } else {
        let (noexec, nosuid) = super::mount::exec_flags();
        // wave9 G6b-1: also the mount the path lies in (the lookup may have been the services')
        let (noexec2, nosuid2) = super::mount::exec_flags_of_path(abs_path);
        (noexec || noexec2, nosuid || nosuid2)
    };
    if noexec {
        return Err(EACCES);
    }
    let traced = super::ptrace::is_traced(super::proc::current_ids().0);
    let nnp = crate::task::with_current_task_mut(|t| t.seccomp.no_new_privs).unwrap_or(false);
    if nosuid || traced || nnp {
        // set-user/group-ID bits are ignored
        set_uid = None;
        set_gid = None;
        // w29-a: with no_new_privs, file capabilities are weighed at the commit: the program
        // keeps only what the process held before (Linux's cap_bprm_creds_from_file)
        if nosuid || traced {
            file_caps = None;
        }
    }
    // w29-a: in a user namespace the set-ID bits count only when the file's owner and its
    // group are both mapped there (Linux's bprm_fill_uid: either unmapped and neither bit
    // counts; a set-user-ID-root program run where root is not mapped keeps the caller's
    // ids). File capabilities (a v2 or root-id-0 v3 attribute: the initial namespace's root
    // owns every namespace) are honoured, as capabilities of the caller's namespace.
    if (set_uid.is_some() || set_gid.is_some()) && !(super::ns::id_mapped_current(attr.uid, false) && super::ns::id_mapped_current(attr.gid, true)) {
        set_uid = None;
        set_gid = None;
    }
    Ok(Level { source, set_uid, set_gid, file_caps, caps_secure, ino })
}

/// A new image, built and not yet committed.
struct Ready {
    image: crate::task::exec::LinuxExecImage,
    abs_path: String,
    argv: Vec<Vec<u8>>,
    set_uid: Option<u32>,
    set_gid: Option<u32>,
    file_caps: Option<(u64, bool)>,
    via_script: bool,
    /// wave13 GKW: the program's object.
    exe_ino: u64,
}

/// Loads the program of `lv` (shown as `abs_path`) into a new address space (`task_exec`'s
/// loading part). `interp`: the ELF interpreter linux-server looked up (`(path, ino)`, ino 0:
/// not found); any other interpreter path is looked up here.
fn load(lv: Level, abs_path: String, argv: Vec<Vec<u8>>, envp: &[Vec<u8>], via_script: bool, interp: Option<(String, u64)>, interp_gen: u64) -> Result<Ready, i64> {
    let c = creds();
    let data = &lv.source.head;
    // The personality the program runs with: FreeBSD and Mach-O programs, and ELF files
    // of other systems, are refused until a front end exists (crate::personality)
    let pers = crate::personality::choose(data, &abs_path)?;
    // wave13 GFX (review): a process in Capsicum capability mode runs only FreeBSD programs
    // (fexecve of a Linux program would leave the Capsicum gate behind)
    if pers != crate::task::TaskPersonality::FreeBsd && crate::task::with_current_fds_mut(|f| f.cap_mode()) {
        crate::kprintln!("[exec] {}: capability mode: only FreeBSD programs, ECAPMODE", abs_path);
        return Err(crate::personality::fbsd_cap_rules::ECAPMODE);
    }
    // A seccomp filter judges Linux system call numbers: it cannot follow a program
    // into another personality
    if pers != crate::task::TaskPersonality::Linux && crate::task::with_current_task_mut(|t| t.seccomp.mode != 0).unwrap_or(false) {
        crate::kprintln!("[exec] {}: a seccomp filter is installed: refused, ENOEXEC", abs_path);
        return Err(ENOEXEC);
    }
    // wave15 GM: (a Mach-O program is checked by its own loader below)
    let macos = pers == crate::task::TaskPersonality::MacOs;
    // wave16 GI begin: a 32-bit (i386) Linux program: the ELF32 loader
    let ia32 = pers == crate::task::TaskPersonality::Linux && crate::task::elf32::is_elf32_i386(data);
    if ia32 && !crate::task::elf32::is_loadable(data) {
        return Err(ENOEXEC);
    }
    // wave16 GI end
    if !macos && !ia32 && crate::task::elf::ElfBinary::parse(data).is_err() {
        return Err(ENOEXEC);
    }
    if !macos && !ia32 && !crate::task::exec::is_vm_loadable(data) {
        return Err(ENOEXEC);
    }

    let root = proc_root();
    // Landlock refusing EXECUTE on the dynamic loader fails the exec with EACCES
    let interp_refused = core::cell::Cell::new(false);
    // wave24 24-O: the interpreter's number was given to a newer object since the walk
    let interp_stale = core::cell::Cell::new(false);
    let read_in_root = |p: &str| -> Option<crate::task::exec::ElfSource> {
        if root == super::vfs::EMPTY_ROOT {
            return None;
        }
        // wave7 G7-5: the interpreter linux-server found (vfs-server's walk); 0: not found
        let (ino, igen) = match interp.as_ref().filter(|(ip, _)| ip == p) {
            Some(&(_, 0)) => return None,
            Some(&(_, i)) => (i, interp_gen),
            // Through the mount table in a mount namespace of its own (a sandbox's /usr)
            None => (match super::mount::resolve(0, p.as_bytes(), true) {
                Some(r) => r.ok()?,
                None => ZfsClient::resolve_in(root, 0, p.as_bytes(), true).ok()?,
            }, 0),
        };
        let _hold = match GenHold::take(ino, igen) {
            Ok(h) => h,
            Err(_) => {
                interp_stale.set(true);
                return None;
            }
        };
        if super::landlock::check_at(p, ino, false, true, super::landlock::EXECUTE).is_err() {
            interp_refused.set(true);
            return None;
        }
        // wave7 G7-5: the interpreter must be a regular file the caller may execute (Linux's
        // open_exec): EACCES otherwise
        let a = ZfsClient::getattr(ino).ok()?;
        if a.mode & S_IFMT != S_IFREG || !may_access(&a, c.euid, c.egid, 1) || a.mode & 0o111 == 0 {
            interp_refused.set(true);
            return None;
        }
        super::mm::inode_source(ino).ok()
    };
    let argv_s: Vec<String> = argv.iter().map(|a| lossy(a)).collect();
    let envp_s: Vec<String> = envp.iter().map(|e| lossy(e)).collect();
    let argv_r: Vec<&str> = argv_s.iter().map(|s| s.as_str()).collect();
    let envp_r: Vec<&str> = envp_s.iter().map(|s| s.as_str()).collect();
    let creds = crate::task::exec::ExecCreds {
        uid: c.uid,
        gid: c.gid,
        euid: if via_script { c.euid } else { lv.set_uid.unwrap_or(c.euid) },
        egid: if via_script { c.egid } else { lv.set_gid.unwrap_or(c.egid) },
        secure: (lv.caps_secure || lv.file_caps.is_some_and(|(p, _)| p != 0)) && c.euid != 0,
    };
    // wave15 GM begin: a Mach-O program: the kernel's Mach-O loader
    let loaded = if macos {
        crate::task::macho_exec::load_macho_exec(lv.source, &abs_path, &argv_r, &envp_r, creds, &read_in_root)
    } else if ia32 {
        crate::task::elf32::load_ia32_exec(lv.source, &abs_path, &argv_r, &envp_r, creds, &read_in_root) // wave16 GI
    } else {
        crate::task::exec::load_linux_exec(lv.source, pers, &abs_path, &argv_r, &envp_r, creds, &read_in_root)
    };
    // wave15 GM end
    let image = match loaded {
        Ok(img) => img,
        Err(crate::task::elf::ElfError::InterpreterNotFound) => return Err(if interp_stale.get() { ESTALE } else if interp_refused.get() { EACCES } else { ENOENT }),
        Err(crate::task::elf::ElfError::AllocationFailed) => return Err(ENOMEM),
        Err(_) => return Err(ENOEXEC),
    };
    Ok(Ready { image, abs_path, argv, set_uid: lv.set_uid, set_gid: lv.set_gid, file_caps: lv.file_caps, via_script, exe_ino: lv.ino })
}

/// wave7 G7-5: plans of programs that gain privileges ([`from_plan`]; wave13 GKW: run from
/// the plan, no longer handed to the kernel's own front half).
pub static PRIVILEGED_TO_KERNEL: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);

/// wave7 G7-5: the front half by the services (`crate::lx::xexec`): linux-server and
/// vfs-server looked up the program, its `#!` interpreters and its ELF interpreter; here the
/// same checks as for the kernel's own lookup, then the load. `None`: the kernel's own front
/// half runs instead (the file turned into a script meanwhile).
fn from_plan(plan: crate::lx::xexec::ExecPlan, argv: &[Vec<u8>], envp: &[Vec<u8>], flags: u64) -> Option<Result<Ready, i64>> {
    // (checks only the kernel's own lookup makes at every `#!` level: Landlock, fanotify, app
    // control; such callers get no plan, but the rules may have come meanwhile)
    // (wave9 G6b-1: also vfs-server's fanotify groups; wave9 G6b-3: and app rules alone)
    if super::landlock::active() || super::abac::active() || crate::lx::notifyfwd::want_fan() || super::abac::apps_active() {
        return None;
    }
    let follow = flags & AT_SYMLINK_NOFOLLOW == 0 || !plan.prefix.is_empty();
    // (a plan without the mount's flags, from an older linux-server: the kernel's own lookup)
    if plan.mnt_flags & crate::ipc::protocol::LX_VFS_EXEC_MF_VALID == 0 {
        return None;
    }
    let lv = match level_with(plan.ino, &plan.shown, follow, plan.mnt_flags, plan.gen) {
        Ok(l) => l,
        Err(e) => return Some(Err(e)),
    };
    if parse_shebang(&lv.source.head).is_some() {
        return None;
    }
    // A program that gains privileges (set-user/group-ID, file capabilities): wave13 GKW: the
    // services' plan runs it too (the kernel's walk is gone; the file is fixed by its inode,
    // which level() checked, and the file service decides every other open of the caller's
    // anyway); counted
    if lv.set_uid.is_some() || lv.set_gid.is_some() || lv.file_caps.is_some() {
        PRIVILEGED_TO_KERNEL.fetch_add(1, core::sync::atomic::Ordering::Relaxed);
    }
    let via_script = !plan.prefix.is_empty();
    let argv: Vec<Vec<u8>> = if via_script { plan.prefix.iter().cloned().chain(argv.iter().skip(1).cloned()).collect() } else { argv.to_vec() };
    Some(load(lv, plan.shown, argv, envp, via_script, plan.interp, plan.interp_gen))
}

/// Executes a new program image in the current process (`execve(2)` and `execveat(2)`).
///
/// Resolves `path_ptr` relative to `dirfd`, expands up to 4 levels of `#!` shebang scripts,
/// maps the target ELF binary and optional dynamic linker into a new [`Mm`](crate::memory::vm::Mm),
/// and—once past the point of no return—switches `CR3`, resets signal handlers and `CLOEXEC`
/// descriptors, and updates `frame` so `SYSRET` jumps directly to the new entry point.
///
/// wave7 G7-5: the lookup of the files (the front half) is linux-server's and vfs-server's
/// when they can do it for this caller ([`crate::lx::xexec::front`]); otherwise, and with
/// `lx=kernel` / `lx.vfs=kernel`, the kernel's own ([`front_kernel`]).
///
/// # Arguments
/// * `frame` - Mutable reference to the saved [`SyscallFrame`] on the kernel stack.
/// * `fpu` - Pointer to the saved [`FpuState`] to reinitialize on commit (may be null).
/// * `dirfd` - Directory file descriptor for relative paths (`-100` / `AT_FDCWD` for `execve`).
/// * `path_ptr` - User virtual address of the `NUL`-terminated path string.
/// * `argv_ptr` - User virtual address of the `NULL`-terminated argument string array.
/// * `envp_ptr` - User virtual address of the `NULL`-terminated environment string array.
/// * `flags` - `execveat` flags (`AT_EMPTY_PATH`, `AT_SYMLINK_NOFOLLOW`).
///
/// # Returns
/// * `0` on success (with `frame.rip` and `frame.rsp` updated to the new image's entry and stack).
/// * Negative errno (`-ENOENT`, `-EACCES`, `-ENOEXEC`, `-ENOMEM`, `-E2BIG`, `-EFAULT`, `-ELOOP`) on failure.
pub fn sys_execve(frame: &mut SyscallFrame, fpu: *mut FpuState, dirfd: i64, path_ptr: u64, argv_ptr: u64, envp_ptr: u64, flags: u64) -> i64 {
    let path = match user_cstr(path_ptr) {
        Ok(p) => p,
        Err(e) => return e,
    };
    let mut total = 0;
    let argv = match read_string_array(argv_ptr, &mut total) {
        Ok(a) => a,
        Err(e) => return e,
    };
    let envp = match read_string_array(envp_ptr, &mut total) {
        Ok(e) => e,
        Err(e) => return e,
    };
    // w26-k: a memfd run by its descriptor (runc's sealed copy of itself)
    if let Some(r) = memfd_exec(dirfd, &path, flags, &argv, &envp) {
        return match r {
            Ok(ready) => commit(frame, fpu, ready),
            Err(e) => e,
        };
    }
    // wave7 G7-5 begin: the front half by the services
    // wave24 24-O: a plan whose program or interpreter was replaced by a newer object of the
    // same number (ESTALE) is asked for again; then ENOENT, as for a file unlinked meanwhile
    let mut tries = 0;
    while !path.is_empty() {
        if let Some(plan) = crate::lx::xexec::front(dirfd, &path, flags) {
            let r = match plan {
                Ok(p) => from_plan(p, &argv, &envp, flags),
                Err(e) => Some(Err(e)),
            };
            match r {
                Some(Ok(ready)) => return commit(frame, fpu, ready),
                Some(Err(e)) if e == ESTALE => {
                    tries += 1;
                    crate::lx::fileh::STALE_RETRIES[0].fetch_add(1, core::sync::atomic::Ordering::Relaxed);
                    if tries >= EXEC_STALE_TRIES {
                        crate::lx::fileh::STALE_RETRIES[1].fetch_add(1, core::sync::atomic::Ordering::Relaxed);
                        return ENOENT;
                    }
                    continue;
                }
                Some(Err(e)) => return e,
                None => {}
            }
        }
        break;
    }
    // wave7 G7-5 end
    match front_kernel(dirfd, path, argv, &envp, flags) {
        Ok(ready) => commit(frame, fpu, ready),
        Err(e) => e,
    }
}

// w26-k begin
/// The memfd an exec names, if it names one: `execveat(fd, "", AT_EMPTY_PATH)` of a memfd,
/// or `/proc/self/fd/N` (`thread-self` too) of one (runc 1.4 runs `runc init` from a sealed
/// memfd copy of itself). `None`: another program (the usual ways).
fn memfd_exec(dirfd: i64, path: &[u8], flags: u64, argv: &[Vec<u8>], envp: &[Vec<u8>]) -> Option<Result<Ready, i64>> {
    let fd = if path.is_empty() {
        if flags & AT_EMPTY_PATH == 0 {
            return None;
        }
        usize::try_from(dirfd).ok()?
    } else {
        let rest = core::str::from_utf8(path).ok()?.strip_prefix("/proc/")?;
        let (who, n) = rest.split_once("/fd/")?;
        if who != "self" && who != "thread-self" {
            return None;
        }
        n.parse::<usize>().ok()?
    };
    let memfd = crate::task::with_current_fds_mut(|f| match f.get(fd) {
        Some(crate::fs::FileDescriptor::MemFd { memfd, .. }) => Some(memfd.clone()),
        _ => None,
    })?;
    // (review 1: one made with MFD_NOEXEC_SEAL is never run; under app control (access
    // policies), whose rules name programs by their files, a memfd is not run either: a copy
    // in memory would get round them. As on Linux, Landlock's and fanotify's rules, which
    // name files in the tree, do not reach a memfd.)
    if memfd.lock().noexec {
        return Some(Err(EACCES));
    }
    if (super::abac::active() || super::abac::apps_active()) && super::abac::applies_to_current() {
        return Some(Err(EACCES));
    }
    Some(memfd_load(memfd, argv, envp))
}

/// Loads the ELF program in `memfd` (no set-ID bits, no file capabilities: a memfd has none).
fn memfd_load(memfd: Arc<spin::Mutex<super::memfd::MemFd>>, argv: &[Vec<u8>], envp: &[Vec<u8>]) -> Result<Ready, i64> {
    let (head, len, name) = {
        let mut m = memfd.lock();
        let len = m.size();
        let mut head = alloc::vec![0u8; len.min(64 * 1024)];
        let n = m.read_at(0, &mut head);
        head.truncate(n);
        (head, len as u64, m.name.clone())
    };
    if parse_shebang(&head).is_some() {
        return Err(ENOEXEC); // (a script in a memfd: not run here)
    }
    let far_interp = crate::task::exec::load_far_interp(&head, &mut |off, l| {
        let mut b = alloc::vec![0u8; l as usize];
        let n = memfd.lock().read_at(off as usize, &mut b);
        b.truncate(n);
        Ok(b)
    })?;
    let obj: Arc<dyn crate::memory::vm::MappedObject> = memfd.clone();
    let lv = Level { source: crate::task::exec::ElfSource { head, len, obj, far_interp }, set_uid: None, set_gid: None, file_caps: None, caps_secure: false, ino: 0 };
    load(lv, alloc::format!("/memfd:{} (deleted)", name), argv.to_vec(), envp, false, None, 0)
}
// w26-k end

/// The kernel's own front half: resolves the program (and `#!` interpreters) itself, then
/// [`level`] and [`load`].
fn front_kernel(dirfd: i64, mut path: Vec<u8>, mut argv: Vec<Vec<u8>>, envp: &[Vec<u8>], flags: u64) -> Result<Ready, i64> {
    let mut abs_path;
    let mut follow = flags & AT_SYMLINK_NOFOLLOW == 0;
    let mut via_script = false;
    let mut dirfd = dirfd;
    let mut depth = 0;
    loop {
        let ino = if path.is_empty() {
            if flags & AT_EMPTY_PATH == 0 {
                return Err(ENOENT);
            }
            let (ino, p) = base_dir(dirfd, b"x")?;
            abs_path = p;
            ino
        } else {
            let (base, base_path) = base_dir(dirfd, &path)?;
            abs_path = join_path(&base_path, &path);
            // /proc/self/exe and friends name the file they link to
            if let Some(target) = super::fs::proc_link(&abs_path) {
                // (a link: AT_SYMLINK_NOFOLLOW does not follow it, wave7 G7-5)
                if !follow {
                    return Err(ELOOP);
                }
                abs_path = target.clone();
                path = target.into_bytes();
            }
            let ino = resolve(base, &path, follow)?;
            // wave7 G7-5: execveat(AT_SYMLINK_NOFOLLOW) of a symbolic link is ELOOP (Linux's
            // open_exec; it was EACCES, from the type check in `level`)
            if !follow && ZfsClient::getattr(ino)?.mode & S_IFMT == super::types::S_IFLNK {
                return Err(ELOOP);
            }
            // Linux's /proc/self/exe names the file itself, every symlink resolved: Firefox's
            // launcher execs firefox-bin from the directory /proc/self/exe names
            if let Some(real) = real_path(&abs_path, ino) {
                abs_path = real;
            }
            ino
        };
        let lv = level(ino, &abs_path, follow)?;
        if let Some((interp, arg)) = parse_shebang(&lv.source.head) {
            via_script = true;
            depth += 1;
            if depth > 4 {
                return Err(ELOOP);
            }
            // argv becomes: interpreter [arg] script original-argv[1..]
            let script = if path.is_empty() { abs_path.clone().into_bytes() } else { path.clone() };
            let mut new_argv = alloc::vec![interp.clone()];
            if let Some(a) = arg {
                new_argv.push(a);
            }
            new_argv.push(script);
            new_argv.extend(argv.iter().skip(1).cloned());
            argv = new_argv;
            path = interp;
            dirfd = -100; // AT_FDCWD: interpreters are resolved normally
            follow = true;
            continue;
        }
        return load(lv, abs_path, argv, envp, via_script, None, 0);
    }
}

/// The point of no return: the new image `r` replaces the caller's (`task_exec`'s commit).
fn commit(frame: &mut SyscallFrame, fpu: *mut FpuState, r: Ready) -> i64 {
    let Ready { image, abs_path, argv, set_uid, set_gid, file_caps, via_script, exe_ino } = r;
    let ia32 = image.mm.limit32; // wave16 GI: a 32-bit program
    // wave13 GKW: the program's object, for /proc/<pid>/exe followed (lx::magic)
    crate::lx::magic::note_exe(super::proc::current_ids().1, exe_ino);
    // wave10 G8-1 begin: Linux's cred_guard_mutex: a thread that became traced after its
    // set-ID bits and file capabilities were weighed (`level`) gains nothing
    // (LSM_UNSAFE_PTRACE); the attach and this test both run under the kernel lock
    let (set_uid, set_gid, file_caps) = if super::ptrace::is_traced(super::proc::current_ids().0) { (None, None, None) } else { (set_uid, set_gid, file_caps) };
    // A program that gains privileges is not dumpable (see below; wave10 G7b-2's rule, now
    // Linux's: the effective ids changed or permitted capabilities were gained)
    let before = crate::task::with_current_task_mut(|t| (t.euid, t.egid, t.caps.permitted)).unwrap_or((0, 0, 0));
    // wave10 G8-1 end
    // w29-a: who is root where the program runs (its user namespace's uid 0), and
    // no_new_privs (read before the scheduler lock below)
    let userns = super::ns::exec_user_ns();
    let nnp = crate::task::with_current_task_mut(|t| t.seccomp.no_new_privs).unwrap_or(false);
    // ---- Point of no return ----
    // Robust mutexes the old image holds are released as at exit (Linux's
    // futex_exec_release), while it is still mapped
    super::futex::exit_robust_list_current();
    let (_, pid) = super::proc::current_ids();
    let new_mm = Arc::new(crate::sync::YieldLock::new(image.mm));
    let cr3 = new_mm.lock().cr3();
    let exe: Arc<str> = Arc::from(abs_path.as_str());
    let cmdline = crate::task::Task::join_cmdline(argv.iter().map(|a| a.as_slice()));
    // The old program's LDT, dropped once the scheduler lock is released
    let mut old_ldt = None;
    let old_mm = {
        let mut sched = crate::task::SCHEDULER.lock();
        sched.terminate_current_group();
        sched.current_task_mut(|t| {
            t.regs.cr3 = cr3;
            // The new program's personality (a FreeBSD program may exec a Linux one, and back)
            t.personality = image.pers;
            crate::personality::set_current(image.pers);
            t.exe = Some(exe);
            t.cmdline = Some(cmdline);
            t.fs_base = 0;
            t.segs = Default::default();
            // In the CPU too: null selectors and bases, no TLS descriptors, no LDT
            // wave13 GFW begin: the new program's selector layout first (FreeBSD's for a
            // FreeBSD program: sysretq returns to 0x43/0x3b), and FreeBSD's data selectors in
            // ds and es (its exec_setregs; FreeBSD's Wine takes its 64-bit data selector from them)
            let fbsd = image.pers == crate::task::TaskPersonality::FreeBsd;
            if fbsd {
                t.segs.ds = crate::arch::gdt::FBSD_UDATA;
                t.segs.es = crate::arch::gdt::FBSD_UDATA;
            }
            // wave16 GI begin: a 32-bit program runs with ds = es = the user data segment
            // (Linux's start_thread_ia32; a null ds faults in compatibility mode)
            t.ia32 = crate::task::tcb::Ia32State { on: ia32, in_call: t.ia32.in_call, ..Default::default() };
            if ia32 {
                t.segs.ds = crate::arch::gdt::USER_DS;
                t.segs.es = crate::arch::gdt::USER_DS;
            }
            // wave16 GI end
            let segs = t.segs;
            x86_64::instructions::interrupts::without_interrupts(|| {
                crate::arch::segments::set_layout(fbsd);
                crate::arch::segments::reset_current();
                if fbsd || ia32 {
                    crate::arch::segments::load(&segs, 0, None);
                }
            });
            // wave13 GFW end
            old_ldt = t.ldt.take();
            // A set-ID program runs with the file's owner (group) as its effective and
            // saved id; capabilities follow the new effective user
            if !via_script {
                if let Some(u) = set_uid {
                    t.euid = u;
                    t.suid = u;
                }
                if let Some(g) = set_gid {
                    t.egid = g;
                    t.sgid = g;
                }
            }
            let (uid, euid) = (t.uid, t.euid);
            let old_permitted = t.caps.permitted;
            // w29-a: root is the namespace's uid 0 (the 28-V finding: a user namespace's root
            // lost its capabilities across execve, the system's uid 0 was asked)
            t.caps.on_exec_as(uid, euid, userns.root);
            if userns.inside {
                t.caps.in_userns = true;
            }
            // File capabilities: permitted = the file's permitted set (every capability is
            // in the bounding set); effective = all of them if the file's effective bit is
            // set. Root already holds everything.
            if let Some((fp, fe)) = file_caps {
                if userns.root != Some(euid) {
                    t.caps.permitted |= fp & crate::task::tcb::Caps::FULL & t.caps.bound; // wave13 GFX: the bound
                    if fe {
                        t.caps.effective = t.caps.permitted;
                    }
                }
            }
            // w29-a: no_new_privs: no capability the process did not hold before the exec
            // (Linux intersects the new permitted set with the old one)
            if nnp && t.caps.permitted & !old_permitted != 0 {
                t.caps.permitted &= old_permitted;
                t.caps.effective &= t.caps.permitted;
            }
            t.clear_child_tid = 0;
            t.robust_list = 0;
            // The new image gets a descriptor table of its own (as Linux's unshare_files)
            if alloc::sync::Arc::strong_count(&t.fds) > 1 {
                let copy = t.fds.lock().fork_copy();
                t.fds = copy.into_shared();
            }
            core::mem::replace(&mut t.mm, Some(new_mm.clone()))
        })
        .flatten()
    };
    unsafe {
        crate::arch::syscall::wrmsr(0xC000_0100, 0);
    }
    crate::arch::pcid::load_cr3(cr3);
    // This CPU has the new address space loaded (no other CPU may run it meanwhile)
    crate::task::SCHEDULER.lock().note_loaded_cr3(cr3);
    crate::memory::vm::set_current_mm(Some(&new_mm));
    // Close-on-exec descriptors close outside the scheduler lock: releasing a file is a
    // request to the file server
    crate::task::with_current_fds_mut(|fds| fds.close_on_exec());
    let (tid, tgid) = super::proc::current_ids();
    crate::lx::note(crate::ipc::protocol::LX_NOTE_EXEC, tid, tgid, 0);
    // wave10 G7b-1: the new program's name; dumpable again
    crate::lx::proc::attrs_on_exec(tid, tgid);
    // wave10 G8-1: (compared with the effective ids and capabilities before the exec)
    let after = crate::task::with_current_task_mut(|t| (t.euid, t.egid, t.caps.permitted)).unwrap_or(before);
    if crate::lx::ptrace_rules::creds_clear_dumpable(before, after) {
        crate::lx::proc::attrs_exec_secure(tgid);
    }
    super::limits::on_exec(tgid);
    super::ptrace::on_exec(tgid, tid);
    super::perf::on_exec(tgid);
    super::admin::note_exec(tgid);
    // Hardware breakpoints do not survive exec
    if crate::task::with_current_task_mut(|t| core::mem::take(&mut t.debugregs)[7] != 0).unwrap_or(false) {
        crate::arch::debugregs::switch_to(&[0; 8]);
    }
    // The old address space is no longer loaded; release it (unless a vfork parent shares it)
    drop(old_mm);
    super::proc::exec_reset(pid);

    if !fpu.is_null() {
        unsafe { *fpu = FpuState::new() };
    }
    frame.rip = image.entry;
    frame.rsp = image.rsp;
    frame.rflags = 0x202;
    // (FreeBSD: the address of argc)
    frame.rdi = image.rdi;
    frame.rsi = 0;
    frame.rdx = 0;
    frame.r8 = 0;
    frame.r9 = 0;
    frame.r10 = 0;
    frame.r12 = 0;
    frame.r13 = 0;
    frame.r14 = 0;
    frame.r15 = 0;
    frame.rbp = 0;
    frame.rbx = 0;
    0
}
