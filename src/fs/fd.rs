//! # Filesystem Subsystem: Per-Process File Descriptor Table & Polymorphic Handles
//!
//! Manages per-process file descriptor tables ([`FdTable`]), shared open file descriptions
//! ([`OpenFile`]), and polymorphic I/O dispatch across all kernel resource types (`FileDescriptor`).
//!
//! ## Architectural Role & Design Rationale
//! In POSIX and Linux, almost every kernel resource—regular ZFS files, console streams,
//! anonymous pipes, Unix/Internet sockets, pseudo-terminals (`pty`), `epoll` instances,
//! `eventfd`, `timerfd`, `signalfd`, `inotify`, and `pidfd`—is referenced by a small
//! non-negative integer index (`0..MAX_FDS`). [`FdTable`] acts as a process's keycard holder,
//! mapping integer descriptors to reference-counted `FileDescriptor` variants and tracking
//! per-descriptor `FD_CLOEXEC` flags alongside the process working directory (`cwd`) and `chroot`.
//!
//! ## Key Types & Interfaces
//! - `FileDescriptor`: Tagged union representing every openable kernel I/O object.
//! - [`OpenFile`]: Shared file description (`ino`, `offset`, `flags`, `path`) across `dup`/`fork`.
//! - [`FdTable`] & [`SharedFdTable`]: Per-process descriptor table and thread-shared `Arc<crate::sync::YieldLock<FdTable>>`.
//! - [`MAX_FDS`]: Per-process file descriptor limit (`1024`, matching Linux `RLIMIT_NOFILE`).
//!
//! ## Hardware & Dependency Context
//! - CPU Privilege Level: Ring 0 (Kernel)
//! - Hardware Interaction: Reads/writes UEFI console keys/text on `ConsoleIn`/`ConsoleOut` and ZFS blocks on `Vnode`/`File`.
//! - Concurrency: [`SharedFdTable`] and [`OpenFile`] are synchronized via [`spin::Mutex`].

use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use spin::Mutex;

use crate::fs::pipe::PipeBuffer;
use crate::fs::ZfsClient;

/// Highest number of file descriptors a process may hold: Linux's `fs.nr_open` (1048576), the
/// ceiling of `RLIMIT_NOFILE` (wave16 GS: was 1024; the default limits are 1024 soft and
/// 524288 hard, as systemd sets them, so Proton and Steam may raise the soft one). The table
/// grows only as far as the descriptors in use.
pub const MAX_FDS: usize = 1 << 20;

/// Bitmask extracting the read/write access mode from `open(2)` flags (`0o3`).
pub const O_ACCMODE: u32 = 0o3;
/// `open(2)` access mode: open for reading only (`0o0`).
pub const O_RDONLY: u32 = 0o0;
/// `open(2)` access mode: open for writing only (`0o1`).
pub const O_WRONLY: u32 = 0o1;
/// `open(2)` access mode: open for both reading and writing (`0o2`).
pub const O_RDWR: u32 = 0o2;
/// `open(2)` status flag: reposition the file offset to the end of the file prior to each write (`0o2000`).
pub const O_APPEND: u32 = 0o2000;
/// `O_PATH`: a descriptor naming a file, not open for reading or writing.
pub const O_PATH: u32 = 0o10000000;

/// Shared open file description for a ZFS inode (`struct file` in Linux VFS).
///
/// # Concurrency & Thread Safety
/// Wrapped in `Arc<crate::sync::YieldLock<OpenFile>>` inside [`FileDescriptor::Vnode`]. Duplicated descriptors
/// (`dup`, `dup2`, `fork`) share the same [`OpenFile`] instance so that offset updates and
/// status flag changes (`O_APPEND`, `O_NONBLOCK`) are immediately visible across all aliases.
///
/// # Lifetime & Cleanup
/// Increments the ZFS server's open reference count on creation ([`ZfsClient::open_ref`])
/// so unlinked files remain allocated while open. When the last `Arc` drops, [`Drop::drop`]
/// emits `IN_CLOSE_WRITE` (if writable) and releases the inode reference ([`ZfsClient::release`]).
pub struct OpenFile {
    /// Target ZFS object / inode number.
    pub ino: u64,
    /// Current byte read/write cursor, or the `getdents64` directory cookie for open directories.
    pub offset: u64,
    /// Active `open(2)` status flags (access mode, `O_APPEND`, `O_NONBLOCK`, etc.).
    pub flags: u32,
    /// Normalized absolute path recorded at open time (used for `/proc/self/fd` and diagnostics).
    pub path: String,
    /// The mount the file was opened in (mount namespaces; 0: none).
    pub mnt: usize,
    /// Opened through `/proc/<pid>/root`: lookups relative to this directory are in that
    /// process's root and mount namespace `(namespace, root, root mount)`.
    pub foreign: Option<(u64, u64, usize)>,
    /// Landlock refused `TRUNCATE` when it was opened (`ftruncate` fails with `EACCES`).
    pub no_truncate: bool,
    /// Makes no fanotify events (a descriptor fanotify gave its reader).
    pub nonotify: bool,
    /// For fanotify: the directory it was opened in (0: unknown).
    pub fan_dir: u64,
    /// Whether it is a directory (fanotify reports `FAN_ONDIR`).
    pub is_dir: bool,
}

impl OpenFile {
    /// Creates a new shared [`OpenFile`] description and registers an open reference with ZFS.
    ///
    /// # Arguments
    ///
    /// * `ino` - ZFS inode number of the opened object.
    /// * `flags` - `open(2)` access and status flags.
    /// * `path` - Absolute path string through which the file was opened.
    ///
    /// # Returns
    ///
    /// A reference-counted `Arc<crate::sync::YieldLock<OpenFile>>` initialized at byte offset `0`.
    pub fn new(ino: u64, flags: u32, path: String) -> Arc<crate::sync::YieldLock<Self>> {
        ZfsClient::open_ref(ino);
        Self::made(ino, flags, path)
    }

    /// wave24 24-O: [`Self::new`] for an open whose lookup saw generation `gen` of `ino` (0:
    /// not checked): `ESTALE` and no description when the object number holds another object
    /// now (the file was removed and its number given to a new one since the lookup:
    /// docs/path-cache-design.md 9).
    pub fn new_checked(ino: u64, gen: u64, flags: u32, path: String) -> Result<Arc<crate::sync::YieldLock<Self>>, i64> {
        ZfsClient::open_ref_gen(ino, gen)?;
        Ok(Self::made(ino, flags, path))
    }

    /// The description, its open reference taken.
    fn made(ino: u64, flags: u32, path: String) -> Arc<crate::sync::YieldLock<Self>> {
        Arc::new(crate::sync::YieldLock::new(Self { ino, offset: 0, flags, path, mnt: 0, foreign: None, no_truncate: false, nonotify: false, fan_dir: 0, is_dir: false }))
    }

    /// Reports a file event (`FAN_ACCESS`, `FAN_MODIFY`, `FAN_CLOSE_*`) to fanotify.
    pub fn fan(&self, mask: u64) {
        // (wave9 G6b-1: and to vfs-server's fanotify groups)
        let fwd = crate::lx::notifyfwd::want_fan();
        // (wave9 G9-C: the kernel's own groups are gone)
        if fwd && !self.nonotify && self.flags & O_PATH == 0 {
            crate::lx::notifyfwd::file_event(self.ino, self.fan_dir, &self.path, mask, self.is_dir);
        }
    }

    /// Checks whether this open file description permits read operations.
    ///
    /// # Returns
    ///
    /// `true` if the access mode is [`O_RDONLY`] or [`O_RDWR`].
    pub fn readable(&self) -> bool {
        self.flags & O_ACCMODE != O_WRONLY && self.flags & O_PATH == 0
    }

    /// Checks whether this open file description permits write operations.
    ///
    /// # Returns
    ///
    /// `true` if the access mode is [`O_WRONLY`] or [`O_RDWR`].
    pub fn writable(&self) -> bool {
        self.flags & O_ACCMODE != O_RDONLY && self.flags & O_PATH == 0
    }
}

impl Drop for OpenFile {
    /// Drops the open file reference, notifying ZFS if write access was enabled and releasing the inode handle.
    fn drop(&mut self) {
        // Its flock and open file description locks go with it
        crate::compat::linux::locks::release_file(self as *const OpenFile as usize);
        let mask = if self.writable() { crate::compat::linux::fanotify::FAN_CLOSE_WRITE } else { crate::compat::linux::fanotify::FAN_CLOSE_NOWRITE };
        // (the same test as `fan`)
        let fan = (crate::lx::notifyfwd::want_fan() && !self.nonotify && self.flags & O_PATH == 0)
            .then(|| (self.fan_dir, core::mem::take(&mut self.path), self.is_dir));
        let job = Released { ino: self.ino, writable: self.writable(), mask, fan };
        // w18-d: the file server is told after the locks are released (see `Released`)
        if defer_release() {
            RELEASED.lock().push((me(), job));
            RELEASED_ANY.store(true, core::sync::atomic::Ordering::Release);
        } else {
            job.run();
        }
    }
}

// w18-d begin: the last close tells the file server after the caller's locks are released
//
// The last reference of an open file description often goes while the descriptor table
// that held it is locked (close, dup2, close_range, close-on-exec), or a client's table
// that a service changes. Its release is a file-server request (and a close event for
// fanotify), which waits for the disk: the table stayed locked meanwhile, and every thread
// of the process (and services installing descriptors into it) waited too. As Linux defers
// `fput`'s work to the return to user mode (`task_work`), the release is queued and done at
// the end of the system call (or by the next one that ends), with no lock held.

/// What a dropped open file description still has to tell the file server.
struct Released {
    ino: u64,
    writable: bool,
    /// `FAN_CLOSE_WRITE` or `FAN_CLOSE_NOWRITE`.
    mask: u64,
    /// For fanotify (when it wanted the event): `(directory, path, is a directory)`.
    fan: Option<(u64, String, bool)>,
}

impl Released {
    fn run(self) {
        if let Some((dir, path, is_dir)) = &self.fan {
            crate::lx::notifyfwd::file_event(self.ino, *dir, path, self.mask, *is_dir);
        }
        if self.writable {
            ZfsClient::notify_close_write(self.ino);
        }
        ZfsClient::release(self.ino);
    }
}

/// Releases waiting for [`run_released`].
/// (each with the task whose close dropped it)
static RELEASED: Mutex<Vec<(u64, Released)>> = Mutex::new(Vec::new());
/// Whether [`RELEASED`] may hold any (a lock-free check at every system call's end).
static RELEASED_ANY: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);
/// Releases deferred so far (diagnostics).
pub static RELEASES_DEFERRED: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);

/// Whether a dropped description's release waits for [`run_released`]: in the kernel proper,
/// once tasks run (the boot's own closes, and the host tests, release at once).
#[cfg(target_os = "uefi")]
fn defer_release() -> bool {
    let on = crate::task::is_active() && crate::console::is_hardware_mode();
    if on {
        RELEASES_DEFERRED.fetch_add(1, core::sync::atomic::Ordering::Relaxed);
    }
    on
}

#[cfg(not(target_os = "uefi"))]
fn defer_release() -> bool {
    false
}

/// Whether releases wait to be done.
pub fn releases_pending() -> bool {
    RELEASED_ANY.load(core::sync::atomic::Ordering::Acquire)
}

/// Does the deferred releases. Call with no lock held, from a task that may call the file
/// server (not the file server or a disk driver itself, nor a task serving a driver call).
/// `only` (an urgent task's id: review 1, M1): just that task's own, so the input and
/// display threads do not pay for other processes' releases and flushes.
pub fn run_released(only: Option<u64>) {
    loop {
        let (jobs, later) = {
            let mut r = RELEASED.lock();
            let mut l = LATER.lock();
            match only {
                None => {
                    if !RELEASED_ANY.swap(false, core::sync::atomic::Ordering::AcqRel) {
                        return;
                    }
                    (core::mem::take(&mut *r), core::mem::take(&mut *l))
                }
                Some(me) => {
                    let jobs: Vec<(u64, Released)> = r.extract_if(.., |(t, _)| *t == me).collect();
                    let later: Vec<(u64, alloc::boxed::Box<dyn FnOnce() + Send>)> = l.extract_if(.., |(t, _)| *t == me).collect();
                    RELEASED_ANY.store(!r.is_empty() || !l.is_empty(), core::sync::atomic::Ordering::Release);
                    if jobs.is_empty() && later.is_empty() {
                        return;
                    }
                    (jobs, later)
                }
            }
        };
        for (_, j) in jobs {
            j.run();
        }
        for (_, f) in later {
            f();
        }
    }
}

/// Whether task `me` has releases of its own waiting.
pub fn releases_of(me: u64) -> bool {
    releases_pending() && (RELEASED.lock().iter().any(|(t, _)| *t == me) || LATER.lock().iter().any(|(t, _)| *t == me))
}

fn me() -> u64 {
    crate::task::CURRENT_TID.load(core::sync::atomic::Ordering::Relaxed)
}

/// Other work of a last close that calls a driver (a block device's cache flush, 18-B),
/// done like the releases.
static LATER: Mutex<Vec<(u64, alloc::boxed::Box<dyn FnOnce() + Send>)>> = Mutex::new(Vec::new());

/// Runs `f`, the driver call of a last close, after the caller's locks are released (at the
/// end of the system call, as the file releases), or at once where those run at once.
pub fn after_close(f: alloc::boxed::Box<dyn FnOnce() + Send>) {
    if defer_release() {
        LATER.lock().push((me(), f));
        RELEASED_ANY.store(true, core::sync::atomic::Ordering::Release);
    } else {
        f();
    }
}
// w18-d end

/// Polymorphic kernel handle representing an open file descriptor slot in an [`FdTable`].
///
/// # Concurrency & Thread Safety
/// Cloning a `FileDescriptor` clones its underlying `Arc` handle, sharing the open file
/// description across duplicated descriptors or forked child processes.
#[derive(Clone)]
pub enum FileDescriptor {
    /// Standard console keyboard input stream (default `fd 0` / `stdin`).
    ConsoleIn,
    /// Standard console text output stream (default `fd 1` / `stdout`).
    ConsoleOut,
    /// Standard console error output stream (default `fd 2` / `stderr`).
    ConsoleErr,
    /// Read end of an anonymous unidirectional [`PipeBuffer`].
    PipeRead(Arc<Mutex<PipeBuffer>>),
    /// Write end of an anonymous unidirectional [`PipeBuffer`].
    PipeWrite(Arc<Mutex<PipeBuffer>>),
    /// Linux `epoll` readiness multiplexing instance (`epoll_create1`).
    Epoll(Arc<Mutex<crate::compat::linux::epoll::EpollInstance>>),
    /// Anonymous RAM-backed file created via `memfd_create`.
    MemFd {
        /// Reference-counted shared memory buffer.
        memfd: Arc<Mutex<crate::compat::linux::memfd::MemFd>>,
        /// Access mode and status flags (`O_RDONLY`, `O_RDWR`, etc.).
        flags: u32,
    },
    /// Open ZFS inode managed through the Linux VFS layer (`openat`).
    Vnode(Arc<crate::sync::YieldLock<OpenFile>>),
    /// Character device driven by a kernel driver (DRM, evdev) or a netlink socket.
    Device(Arc<dyn crate::compat::linux::chardev::CharDevice>),
    /// Path-addressed file handle used for synthetic pseudo-files (`/dev`, `/proc`) and native opens.
    File {
        /// Normalized absolute path of the target file.
        path: String,
        /// Current sequential read/write byte cursor, shared by the description's `dup`s
        /// (wave7 G7-7: it was held by value, so a dup got its own).
        cursor: super::cursor::FileCursor,
        /// Whether read operations are permitted on this descriptor.
        readable: bool,
        /// Whether write operations are permitted on this descriptor.
        writable: bool,
        /// Whether writes always append to the current end of the file.
        append: bool,
        /// The path it was opened by, when that differs from `path` (a by-name file reached
        /// through a mount elsewhere): what `/proc/self/fd/N` shows.
        shown: Option<String>,
        /// The node it was opened through (a memory device's `/dev/null`), resolved when it
        /// was opened: what `fstat` answers from; 0 none (17-C).
        node: u64,
    },
}

/// Reads bytes from a synthetic pseudo-file or ZFS path at `offset` into `buf`.
///
/// # Arguments
///
/// * `path` - Filesystem path to read from.
/// * `offset` - Byte offset into the file.
/// * `buf` - Destination buffer.
///
/// # Returns
///
/// `Ok(usize)` bytes read into `buf`.
///
/// # Errors
///
/// Returns static string error if file resolution or read fails.
fn read_path_at(path: &str, offset: usize, buf: &mut [u8]) -> Result<usize, &'static str> {
    if let Some(pseudo) = crate::compat::linux::fs::match_pseudo_path(path) {
        return Ok(pseudo.read(offset, buf));
    }
    let ino = ZfsClient::resolve(0, path.as_bytes(), true).map_err(|_| "File not found")?;
    ZfsClient::read_at(ino, offset as u64, buf).map_err(|_| "ZFS read error")
}

/// Writes `data` to a synthetic pseudo-file or ZFS path at `offset` (or EOF when `offset` is `None`).
///
/// # Arguments
///
/// * `path` - Destination file path.
/// * `offset` - Optional explicit byte offset, or `None` to append at EOF.
/// * `data` - Data buffer to write.
///
/// # Returns
///
/// `Ok((bytes_written, new_offset))`.
///
/// # Errors
///
/// Returns static string error if file resolution, stat, or write fails.
/// Error message of a write to `/dev/full` (the write calls turn it into `ENOSPC`).
pub const ENOSPC_MSG: &str = "No space left on device";
/// Write error: the file-size limit (`RLIMIT_FSIZE`) is reached (`EFBIG`).
pub const EFBIG_MSG: &str = "File too large";

/// Errors of file I/O that keep their errno through the string-typed descriptor calls (a
/// FUSE daemon's answers): `(errno, message)`.
const IO_ERRORS: [(i64, &str); 15] = [
    (-14, "Bad address"), // w30-n review 3 (a write's buffer unmapped while it waited)
    (-3, "No such process"), // wave13 GSA (cgroup.procs)
    (-1, "Operation not permitted"),
    (-9, EBADF_MSG),
    (-2, "No such file or directory"),
    (-4, "Interrupted system call"),
    (-11, "Resource temporarily unavailable"),
    (-13, "Permission denied"),
    (-22, "Invalid argument"),
    (-28, ENOSPC_MSG),
    (-30, "Read-only file system"),
    (-95, "Operation not supported"),
    (-107, "Transport endpoint is not connected"),
    (-122, "Disk quota exceeded"),
    (-5, "Input/output error"),
];

/// The message of an I/O errno (see [`io_errno`]).
pub fn io_error(e: i64) -> &'static str {
    IO_ERRORS.iter().find(|x| x.0 == e).map_or("Input/output error", |x| x.1)
}

/// The errno of an I/O error message from [`io_error`], if it is one.
pub fn io_errno(m: &str) -> Option<i64> {
    IO_ERRORS.iter().find(|x| x.1 == m).map(|x| x.0)
}

/// `data` cut to the file-size limit for a write at `offset`, or `EFBIG_MSG` past it.
/// A read from a descriptor not open for reading, or a write to one not open for writing.
pub const EBADF_MSG: &str = "Bad file descriptor";

fn fsize_cut(data: &[u8], offset: u64) -> Result<&[u8], &'static str> {
    let limit = crate::compat::linux::limits::fsize();
    if limit == u64::MAX {
        return Ok(data);
    }
    if offset >= limit {
        return Err(EFBIG_MSG);
    }
    Ok(&data[..data.len().min((limit - offset) as usize)])
}

fn write_path_at(path: &str, offset: Option<usize>, data: &[u8]) -> Result<(usize, usize), &'static str> {
    if let Some(pseudo) = crate::compat::linux::fs::match_pseudo_path(path) {
        if matches!(pseudo, crate::compat::linux::fs::PseudoFile::DevFull) && !data.is_empty() {
            return Err(ENOSPC_MSG);
        }
        // wave13 GSA: a control group's file says why a write failed
        if let crate::compat::linux::fs::PseudoFile::Cgroup(group, kind) = &pseudo {
            return crate::compat::linux::cgroup::write(group, *kind, data).map(|n| (n, offset.unwrap_or(0))).map_err(io_error);
        }
        return Ok((pseudo.write(data), offset.unwrap_or(0)));
    }
    let ino = ZfsClient::resolve(0, path.as_bytes(), true).map_err(|_| "File not found")?;
    let offset = match offset {
        Some(o) => o,
        None => ZfsClient::getattr(ino).map_err(|_| "ZFS stat error")?.size as usize,
    };
    let n = ZfsClient::write_at(ino, offset as u64, data).map_err(|_| "ZFS write error")?;
    Ok((n, offset + n))
}

impl FileDescriptor {
    /// wave13 GFX: whether it is an open directory (`O_PATH` ones too).
    pub fn is_directory(&self) -> bool {
        matches!(self, FileDescriptor::Vnode(f) if f.lock().is_dir)
    }

    /// Identifies the open file behind this descriptor (never 0): equal for descriptors that
    /// share it (`dup`), different once the number names another file. epoll keys its
    /// watches by it, as Linux keys them by `struct file`.
    pub fn object_id(&self) -> usize {
        fn of<T: ?Sized>(a: &Arc<T>) -> usize {
            Arc::as_ptr(a) as *const u8 as usize
        }
        match self {
            FileDescriptor::ConsoleIn => 1,
            FileDescriptor::ConsoleOut => 2,
            FileDescriptor::ConsoleErr => 3,
            FileDescriptor::PipeRead(a) => of(a),
            // The two ends share one buffer: the low bit (Arcs are aligned) tells them apart
            FileDescriptor::PipeWrite(a) => of(a) | 1,
            FileDescriptor::Epoll(a) => of(a),
            FileDescriptor::MemFd { memfd, .. } => of(memfd),
            FileDescriptor::Vnode(a) => of(a),
            FileDescriptor::Device(a) => of(a),
            // Held by value: the description is its shared cursor (wave7 G7-7)
            FileDescriptor::File { cursor, .. } => cursor.id(),
        }
    }

    /// wave13 G13C: as [`Self::read_desc`]; bytes moved through a file in a file system
    /// count for `/proc/<pid>/io` (`read_bytes`/`write_bytes`) of the running thread, whatever its
    /// personality (see `compat::linux::ioacct` for how that differs from `syscr`/`syscw`).
    pub fn read(&mut self, buf: &mut [u8]) -> Result<usize, &'static str> {
        let file = matches!(self, FileDescriptor::Vnode(_));
        let r = self.read_desc(buf);
        #[cfg(target_os = "uefi")]
        if let (true, Ok(n)) = (file, &r) {
            crate::compat::linux::ioacct::file_bytes(true, *n);
        }
        #[cfg(not(target_os = "uefi"))]
        let _ = file;
        r
    }

    /// Reads up to `buf.len()` bytes from the descriptor and advances its stream cursor if applicable.
    ///
    /// # Arguments
    ///
    /// * `buf` - Destination buffer for read bytes.
    ///
    /// # Returns
    ///
    /// * `Ok(usize)` - Number of bytes read (`0` on EOF or when `buf` is empty).
    ///
    /// # Errors
    ///
    /// Returns a static error description if the descriptor is write-only, does not support
    /// direct `read` (e.g., `Epoll`, `PidFd`), or encounters a backing ZFS I/O error.
    fn read_desc(&mut self, buf: &mut [u8]) -> Result<usize, &'static str> {
        if buf.is_empty() {
            return Ok(0);
        }

        match self {
            FileDescriptor::ConsoleIn => {
                let mut read_bytes = 0;
                while read_bytes < buf.len() {
                    if let Some(key) = crate::console::read_key() {
                        match key {
                            uefi::proto::console::text::Key::Printable(ch) => {
                                let c = char::from(ch);
                                if (c as u32) <= 127 {
                                    buf[read_bytes] = c as u8;
                                    read_bytes += 1;
                                    // If newline, stop line-buffered read
                                    if c == '\n' || c == '\r' {
                                        break;
                                    }
                                }
                            }
                            _ => {}
                        }
                    } else {
                        break;
                    }
                }
                Ok(read_bytes)
            }
            FileDescriptor::ConsoleOut | FileDescriptor::ConsoleErr => {
                Err("Cannot read from write-only console stream")
            }
            FileDescriptor::PipeRead(pipe) => {
                let mut p = pipe.lock();
                let bytes = p.read(buf);
                Ok(bytes)
            }
            FileDescriptor::PipeWrite(_) => {
                Err("Cannot read from write end of pipe")
            }
            FileDescriptor::Epoll(_) => {
                Err("Cannot read from epoll file descriptor")
            }
            FileDescriptor::MemFd { memfd, flags } => {
                if *flags & 3 == 1 {
                    return Err("File not opened for reading");
                }
                let mut m = memfd.lock();
                m.read(buf)
            }
            FileDescriptor::Device(_) => Err("devices are read through the Linux layer"),
            FileDescriptor::Vnode(file) => {
                let mut f = file.lock();
                if !f.readable() {
                    return Err("File not opened for reading");
                }
                let n = ZfsClient::read_at(f.ino, f.offset, buf).map_err(io_error)?;
                f.offset += n as u64;
                if n > 0 {
                    f.fan(crate::compat::linux::fanotify::FAN_ACCESS);
                }
                Ok(n)
            }
            FileDescriptor::File { path, cursor, readable, .. } => {
                if !*readable {
                    return Err("File not opened for reading");
                }
                // (the description's reads and writes one at a time — wave7 G7-7 review)
                cursor.io(|pos| read_path_at(path, pos, buf).map(|n| (n, None)))
            }
        }
    }

    /// wave13 G13C: as [`Self::pread_desc`]; bytes moved through a file in a file system
    /// count for `/proc/<pid>/io` (`read_bytes`/`write_bytes`) of the running thread, whatever its
    /// personality (see `compat::linux::ioacct` for how that differs from `syscr`/`syscw`).
    pub fn pread(&mut self, buf: &mut [u8], offset: usize) -> Result<usize, &'static str> {
        let file = matches!(self, FileDescriptor::Vnode(_));
        let r = self.pread_desc(buf, offset);
        #[cfg(target_os = "uefi")]
        if let (true, Ok(n)) = (file, &r) {
            crate::compat::linux::ioacct::file_bytes(true, *n);
        }
        #[cfg(not(target_os = "uefi"))]
        let _ = file;
        r
    }

    /// Reads up to `buf.len()` bytes at an explicit byte `offset` without modifying the file cursor (`pread64`).
    ///
    /// # Arguments
    ///
    /// * `buf` - Destination buffer to populate.
    /// * `offset` - Absolute byte offset from the start of the file.
    ///
    /// # Returns
    ///
    /// * `Ok(usize)` - Number of bytes read.
    ///
    /// # Errors
    ///
    /// * `Err("Descriptor is not seekable")` - Descriptor is a pipe, socket, console, or special fd.
    /// * `Err("ZFS read error")` / `Err("File not found")` - Underlying storage read failed.
    fn pread_desc(&mut self, buf: &mut [u8], offset: usize) -> Result<usize, &'static str> {
        match self {
            FileDescriptor::MemFd { memfd, flags } => {
                if *flags & 3 == 1 {
                    return Err(EBADF_MSG);
                }
                Ok(memfd.lock().read_at(offset, buf))
            }
            FileDescriptor::Vnode(file) => {
                // The access mode of the descriptor, as for read(): a write-only one cannot
                // read the file
                let (ino, readable) = {
                    let f = file.lock();
                    (f.ino, f.readable())
                };
                if !readable {
                    return Err(EBADF_MSG);
                }
                let n = ZfsClient::read_at(ino, offset as u64, buf).map_err(io_error)?;
                if n > 0 {
                    file.lock().fan(crate::compat::linux::fanotify::FAN_ACCESS);
                }
                Ok(n)
            }
            FileDescriptor::File { readable: false, .. } => Err(EBADF_MSG),
            FileDescriptor::File { path, .. } => read_path_at(path, offset, buf),
            _ => Err("Descriptor is not seekable"),
        }
    }

    /// wave13 G13C: as [`Self::pwrite_desc`]; bytes moved through a file in a file system
    /// count for `/proc/<pid>/io` (`read_bytes`/`write_bytes`) of the running thread, whatever its
    /// personality (see `compat::linux::ioacct` for how that differs from `syscr`/`syscw`).
    pub fn pwrite(&mut self, data: &[u8], offset: usize) -> Result<usize, &'static str> {
        let file = matches!(self, FileDescriptor::Vnode(_));
        let r = self.pwrite_desc(data, offset);
        #[cfg(target_os = "uefi")]
        if let (true, Ok(n)) = (file, &r) {
            crate::compat::linux::ioacct::file_bytes(false, *n);
        }
        #[cfg(not(target_os = "uefi"))]
        let _ = file;
        r
    }

    /// Writes `data` at an explicit byte `offset` without modifying the file cursor (`pwrite64`).
    ///
    /// # Arguments
    ///
    /// * `data` - Source byte slice to write.
    /// * `offset` - Absolute byte offset from the start of the file.
    ///
    /// # Returns
    ///
    /// * `Ok(usize)` - Number of bytes written.
    ///
    /// # Errors
    ///
    /// * `Err("Descriptor is not seekable")` - Descriptor is not a seekable regular/memory file.
    /// * `Err("ZFS write error")` / `Err("File not found")` - Underlying storage write failed.
    fn pwrite_desc(&mut self, data: &[u8], offset: usize) -> Result<usize, &'static str> {
        match self {
            FileDescriptor::MemFd { memfd, flags } => {
                if *flags & 3 == 0 {
                    return Err(EBADF_MSG);
                }
                Ok(memfd.lock().write_at(offset, data))
            }
            FileDescriptor::Vnode(file) => {
                // A read-only descriptor cannot write the file (it was checked against the
                // file's permissions only for reading)
                let (ino, writable, append) = {
                    let f = file.lock();
                    (f.ino, f.writable(), f.flags & O_APPEND != 0)
                };
                if !writable {
                    return Err(EBADF_MSG);
                }
                // Linux: with O_APPEND, pwrite appends whatever the offset says
                let offset = if append { ZfsClient::getattr(ino).map(|a| a.size as usize).map_err(io_error)? } else { offset };
                let data = fsize_cut(data, offset as u64)?;
                let n = ZfsClient::write_at(ino, offset as u64, data).map_err(io_error)?;
                if n > 0 {
                    file.lock().fan(crate::compat::linux::fanotify::FAN_MODIFY);
                }
                Ok(n)
            }
            FileDescriptor::File { writable: false, .. } => Err(EBADF_MSG),
            FileDescriptor::File { path, .. } => write_path_at(path, Some(offset), data).map(|(n, _)| n),
            _ => Err("Descriptor is not seekable"),
        }
    }

    /// wave13 G13C: as [`Self::write_desc`]; bytes moved through a file in a file system
    /// count for `/proc/<pid>/io` (`read_bytes`/`write_bytes`) of the running thread, whatever its
    /// personality (see `compat::linux::ioacct` for how that differs from `syscr`/`syscw`).
    pub fn write(&mut self, data: &[u8]) -> Result<usize, &'static str> {
        let file = matches!(self, FileDescriptor::Vnode(_));
        let r = self.write_desc(data);
        #[cfg(target_os = "uefi")]
        if let (true, Ok(n)) = (file, &r) {
            crate::compat::linux::ioacct::file_bytes(false, *n);
        }
        #[cfg(not(target_os = "uefi"))]
        let _ = file;
        r
    }

    /// Writes `data` to the file descriptor and advances its stream cursor if applicable.
    ///
    /// # Arguments
    ///
    /// * `data` - Payload bytes to write.
    ///
    /// # Returns
    ///
    /// * `Ok(usize)` - Number of bytes written.
    ///
    /// # Errors
    ///
    /// Returns a static error string if the descriptor is read-only, broken (`EPIPE`), or un-writable.
    fn write_desc(&mut self, data: &[u8]) -> Result<usize, &'static str> {
        if data.is_empty() {
            return Ok(0);
        }

        match self {
            FileDescriptor::ConsoleIn => {
                Err("Cannot write to read-only console input")
            }
            FileDescriptor::ConsoleOut | FileDescriptor::ConsoleErr => {
                if let Ok(s) = core::str::from_utf8(data) {
                    crate::console::print_raw(s);
                } else {
                    for &b in data {
                        let ch = [b];
                        if let Ok(s) = core::str::from_utf8(&ch) {
                            crate::console::print_raw(s);
                        }
                    }
                }
                Ok(data.len())
            }
            FileDescriptor::PipeRead(_) => {
                Err("Cannot write to read end of pipe")
            }
            FileDescriptor::PipeWrite(pipe) => {
                let mut p = pipe.lock();
                p.write(data)
            }
            FileDescriptor::Epoll(_) => {
                Err("Cannot write to epoll file descriptor")
            }
            FileDescriptor::MemFd { memfd, flags } => {
                if *flags & 3 == 0 {
                    return Err("File not opened for writing");
                }
                let mut m = memfd.lock();
                m.write(data)
            }
            FileDescriptor::Device(_) => Err("devices are written through the Linux layer"),
            FileDescriptor::Vnode(file) => {
                let mut f = file.lock();
                if !f.writable() {
                    return Err("File not opened for writing");
                }
                if f.flags & O_APPEND != 0 {
                    f.offset = ZfsClient::getattr(f.ino).map_err(|_| "ZFS stat error")?.size;
                }
                let data = fsize_cut(data, f.offset)?;
                let n = ZfsClient::write_at(f.ino, f.offset, data).map_err(io_error)?;
                f.offset += n as u64;
                if n > 0 {
                    f.fan(crate::compat::linux::fanotify::FAN_MODIFY);
                }
                Ok(n)
            }
            FileDescriptor::File { path, cursor, writable, append, .. } => {
                if !*writable {
                    return Err("File not opened for writing");
                }
                let append = *append;
                cursor.io(|pos| {
                    let (n, end) = write_path_at(path, if append { None } else { Some(pos) }, data)?;
                    Ok((n, Some(end)))
                })
            }
        }
    }

    /// Registers the wait queues that announce readiness changes for this descriptor into `waits`.
    ///
    /// Used by `poll`, `ppoll`, `select`, and `epoll_wait`. Marks `waits.polled = true` when
    /// readiness transitions are not pushed via a dedicated wait queue (e.g., nested `epoll`).
    /// Never acquires the global scheduler lock because callers may already hold it.
    ///
    /// # Arguments
    ///
    /// * `waits` - Accumulator of wait queues and timer deadlines for the current blocking multiplexer call.
    pub fn add_wait_queues(&self, waits: &mut crate::task::wait::WaitSet) {
        use crate::task::wait::QueueRef;
        match self {
            FileDescriptor::ConsoleIn | FileDescriptor::ConsoleOut | FileDescriptor::ConsoleErr => {
                waits.add(QueueRef::Static(&crate::compat::linux::tty::INPUT_WQ));
            }
            FileDescriptor::PipeRead(p) | FileDescriptor::PipeWrite(p) => {
                waits.add(QueueRef::Shared(p.lock().wq.clone()));
            }
            FileDescriptor::Device(d) => d.add_wait_queues(waits),
            // Always ready
            FileDescriptor::Vnode(_) | FileDescriptor::MemFd { .. } | FileDescriptor::File { .. } => {}
            // A nested epoll instance's readiness changes are not announced
            FileDescriptor::Epoll(_) => waits.polled = true,
        }
    }

    /// Queries the current non-blocking readiness bitmask (`EPOLLIN`, `EPOLLOUT`, `EPOLLERR`, `EPOLLHUP`) of this descriptor.
    ///
    /// # Returns
    ///
    /// Bitwise OR of Linux `EPOLL*` / `POLL*` event flags (`0x0001` readable, `0x0004` writable,
    /// `0x0008` error, `0x0010` hangup).
    pub fn poll_events(&self) -> u32 {
        match self {
            FileDescriptor::ConsoleIn | FileDescriptor::ConsoleOut | FileDescriptor::ConsoleErr => {
                // Callers pump the keyboard first; this may run under the scheduler lock
                let readable = !crate::compat::linux::tty::attached() || crate::compat::linux::tty::has_input();
                0x0004 | if readable { 0x0001 } else { 0 }
            }
            FileDescriptor::PipeRead(pipe) => {
                let p = pipe.lock();
                let mut ev = 0;
                if p.available_read() > 0 { ev |= 0x0001; } // EPOLLIN
                if p.writers_count() == 0 { ev |= 0x0010; } // EPOLLHUP
                ev
            }
            FileDescriptor::PipeWrite(pipe) => {
                let p = pipe.lock();
                let mut ev = 0;
                if p.available_write() > 0 { ev |= 0x0004; } // EPOLLOUT
                if p.readers_count() == 0 { ev |= 0x0008; }  // EPOLLERR
                ev
            }
            FileDescriptor::File { readable, writable, .. } => {
                let mut ev = 0;
                if *readable { ev |= 0x0001; }
                if *writable { ev |= 0x0004; }
                ev
            }
            FileDescriptor::Device(d) => d.poll_events(),
            // Regular and anonymous files are always ready
            FileDescriptor::Vnode(_) => 0x0001 | 0x0004,
            FileDescriptor::MemFd { flags, .. } => {
                let acc = *flags & 3;
                let mut ev = 0;
                if acc != 1 { ev |= 0x0001; } // EPOLLIN
                if acc != 0 { ev |= 0x0004; } // EPOLLOUT
                ev
            }
            FileDescriptor::Epoll(_) => 0,
        }
    }
}

/// Thread-shared file descriptor table (`Arc<crate::sync::YieldLock<FdTable>>`) used by threads created with `CLONE_FILES`.
pub type SharedFdTable = Arc<crate::sync::YieldLock<FdTable>>;

/// Per-process File Descriptor Table and filesystem context (working directory, `umask`, and `chroot`).
///
/// # Concurrency & Thread Safety
/// Wrapped in [`SharedFdTable`] (`Arc<crate::sync::YieldLock<FdTable>>`) on each task so threads sharing
/// `CLONE_FILES` observe descriptor allocations and closures atomically.
///
/// # Lifetime & Cleanup
/// On `fork`, [`FdTable::fork_copy()`] clones the table and increments pipe reader/writer
/// counts. On `execve`, [`FdTable::close_on_exec()`] closes descriptors with `FD_CLOEXEC`.
/// On task exit, [`FdTable::close_all()`] releases all remaining descriptors when the last
/// thread sharing the table exits.
#[derive(Clone)]
pub struct FdTable {
    /// Open descriptors indexed by file descriptor number (`0..MAX_FDS`), with their
    /// close-on-exec (`FD_CLOEXEC`) flags (wave16 GS: in chunks made when used).
    fds: super::fdslots::Slots<FileDescriptor>,
    /// Current working directory ZFS inode number (`0` denotes the filesystem root).
    pub cwd_ino: u64,
    /// Normalized current working directory path string returned by `getcwd(2)`.
    pub cwd_path: String,
    /// File mode creation mask (`umask(2)`), initialized to `0o022`.
    pub umask: u32,
    /// Root directory ZFS inode for path resolution (`chroot(2)`; `0` denotes the pool root).
    pub root_ino: u64,
    /// The mounts the root and working directory lie in (mount namespaces; 0: none).
    pub root_mnt: usize,
    /// See `root_mnt`.
    pub cwd_mnt: usize,
    /// Which descriptors hold a server object (null until the first one comes): read without
    /// the table's lock by the forwarding trap ([`SrvBits`]).
    srv: SrvPtr,
    // wave13 GFX begin: Capsicum: the descriptors whose rights are limited (None: none is;
    // every other descriptor has all rights). Copied by fork, dup, dup2 and F_DUPFD; a slot
    // that gets a new descriptor loses its entry.
    caps: Option<alloc::boxed::Box<alloc::collections::BTreeMap<usize, crate::personality::fbsd_cap_rules::CapEntry>>>,
    /// Capsicum capability mode of the process(es) using this table (`cap_enter`): copied by
    /// `fork`, kept by `execve`, never left.
    cap_mode: bool,
    // wave13 GFX end
}

/// Descriptors below this number have a bit each in [`SrvBits`]; above it one flag covers all.
pub const SRV_LOW: usize = 1024;

/// Which descriptors of one table hold a server object (wave 5, Group 12): `crate::lx` routes
/// the socket calls on such a descriptor to linux-server and leaves every other descriptor's
/// to the kernel. The forwarding trap reads it without the table's lock (only atomics); a
/// set bit may be stale (the trap then looks under the lock), a server object never lacks its
/// bit. Kept by every method that stores or removes a descriptor.
pub struct SrvBits {
    low: [core::sync::atomic::AtomicU64; SRV_LOW / 64],
    /// Some descriptor at or above [`SRV_LOW`] held a server object (never cleared).
    high: core::sync::atomic::AtomicBool,
}

impl SrvBits {
    /// Whether descriptor `fd` may hold a server object (`false`: it surely does not).
    pub fn maybe(&self, fd: u64) -> bool {
        use core::sync::atomic::Ordering::Acquire;
        if (fd as usize) < SRV_LOW {
            self.low[fd as usize / 64].load(Acquire) & (1 << (fd % 64)) != 0
        } else {
            self.high.load(Acquire)
        }
    }
}

/// The table's [`SrvBits`], allocated with its first server object and freed with the table.
pub struct SrvPtr(core::sync::atomic::AtomicPtr<SrvBits>);

impl SrvPtr {
    const fn new() -> Self {
        Self(core::sync::atomic::AtomicPtr::new(core::ptr::null_mut()))
    }

    /// The bits (`None`: the table never held a server object).
    pub fn get(&self) -> Option<&SrvBits> {
        let p = self.0.load(core::sync::atomic::Ordering::Acquire);
        // SAFETY: set once from a leaked Box, freed only in `drop` (no reader then: readers
        // hold the table)
        (!p.is_null()).then(|| unsafe { &*p })
    }

    /// Marks descriptor `fd` as holding `desc` (with the table's lock held).
    fn note(&self, fd: usize, desc: Option<&FileDescriptor>) {
        use core::sync::atomic::Ordering::{AcqRel, Release};
        let server = matches!(desc, Some(FileDescriptor::Device(d)) if d.as_server().is_some());
        let bits = match self.get() {
            Some(b) => b,
            None if !server => return,
            None => {
                let b = alloc::boxed::Box::into_raw(alloc::boxed::Box::new(SrvBits {
                    low: [const { core::sync::atomic::AtomicU64::new(0) }; SRV_LOW / 64],
                    high: core::sync::atomic::AtomicBool::new(false),
                }));
                self.0.store(b, Release);
                // SAFETY: just made
                unsafe { &*b }
            }
        };
        if fd < SRV_LOW {
            let w = &bits.low[fd / 64];
            if server {
                w.fetch_or(1 << (fd % 64), AcqRel);
            } else {
                w.fetch_and(!(1 << (fd % 64)), AcqRel);
            }
        } else if server {
            bits.high.store(true, Release);
        }
    }
}

impl Clone for SrvPtr {
    fn clone(&self) -> Self {
        let n = Self::new();
        if let Some(b) = self.get() {
            let c = alloc::boxed::Box::new(SrvBits {
                low: core::array::from_fn(|i| core::sync::atomic::AtomicU64::new(b.low[i].load(core::sync::atomic::Ordering::Acquire))),
                high: core::sync::atomic::AtomicBool::new(b.high.load(core::sync::atomic::Ordering::Acquire)),
            });
            n.0.store(alloc::boxed::Box::into_raw(c), core::sync::atomic::Ordering::Release);
        }
        n
    }
}

impl Drop for SrvPtr {
    fn drop(&mut self) {
        let p = *self.0.get_mut();
        if !p.is_null() {
            // SAFETY: from Box::into_raw, dropped once
            drop(unsafe { alloc::boxed::Box::from_raw(p) });
        }
    }
}

impl FdTable {
    /// The table's server-object bits, for the forwarding trap (`crate::lx`), which reads them
    /// without the lock: the address stays valid while the table lives.
    pub fn srv_bits(&self) -> &SrvPtr {
        &self.srv
    }

    /// Constructs a completely empty [`FdTable`] with no allocated descriptors (`const`-compatible).
    ///
    /// # Returns
    ///
    /// An empty [`FdTable`] with `umask = 0o022` and root working directory.
    pub const fn empty() -> Self {
        Self {
            fds: super::fdslots::Slots::new(),
            cwd_ino: 0,
            cwd_path: String::new(),
            umask: 0o022,
            root_ino: 0,
            root_mnt: 0,
            cwd_mnt: 0,
            srv: SrvPtr::new(),
            caps: None, // wave13 GFX
            cap_mode: false,
        }
    }

    /// Populates standard streams (`0` = `ConsoleIn`, `1` = `ConsoleOut`, `2` = `ConsoleErr`)
    /// and sets `cwd_path = "/"` if they are not already initialized.
    pub fn init_default(&mut self) {
        if self.fds.get(0).is_none() {
            self.fds.set(0, Some(FileDescriptor::ConsoleIn));
        }
        if self.fds.get(1).is_none() {
            self.fds.set(1, Some(FileDescriptor::ConsoleOut));
        }
        if self.fds.get(2).is_none() {
            self.fds.set(2, Some(FileDescriptor::ConsoleErr));
        }
        if self.cwd_path.is_empty() {
            self.cwd_path = String::from("/");
        }
    }

    /// Constructs a new [`FdTable`] pre-populated with standard console streams (`stdin`, `stdout`, `stderr`).
    ///
    /// # Returns
    ///
    /// A ready-to-use [`FdTable`] with descriptors `0`, `1`, and `2` open.
    pub fn new_default() -> Self {
        let mut table = Self::empty();
        table.init_default();
        table
    }

    /// Allocates the lowest available file descriptor slot at or above `min` (`fcntl` `F_DUPFD`).
    ///
    /// Clears the `FD_CLOEXEC` flag on the newly allocated slot.
    ///
    /// # Arguments
    ///
    /// * `desc` - `FileDescriptor` to install.
    /// * `min` - Minimum acceptable descriptor index (`0..MAX_FDS`).
    ///
    /// # Returns
    ///
    /// * `Ok(usize)` - Allocated descriptor index in `min..MAX_FDS`.
    ///
    /// # Errors
    ///
    /// * `Err("Process file descriptor table is full (EMFILE)")` - No free slot exists in `min..MAX_FDS`.
    pub fn alloc_fd_from(&mut self, desc: FileDescriptor, min: usize) -> Result<usize, &'static str> {
        self.alloc_fd_below(desc, min, crate::compat::linux::limits::nofile())
    }

    // w31-q begin
    /// As [`FdTable::alloc_fd`], below descriptor `limit` (the owner's soft
    /// `RLIMIT_NOFILE`): for a service installing a descriptor in its client's table, where
    /// the limit that counts is the client's, not the service's own
    /// ([`crate::compat::linux::limits::nofile_of`]). Before, SCM_RIGHTS, server objects and
    /// vfs-server's opens stopped at 1024 descriptors whatever the client's limit was:
    /// wineserver with ntsync, which holds a descriptor per object, failed its `recvmsg`
    /// with EMFILE and killed Windows programs.
    pub fn alloc_fd_limit(&mut self, desc: FileDescriptor, limit: usize) -> Result<usize, &'static str> {
        self.alloc_fd_below(desc, 0, limit)
    }
    // w31-q end

    fn alloc_fd_below(&mut self, desc: FileDescriptor, min: usize, limit: usize) -> Result<usize, &'static str> {
        // wave16 GS: the lowest free slot from the table's hint and bitmaps
        match self.fds.alloc(min, limit, desc) {
            Ok(i) => {
                self.srv.note(i, self.fds.get(i));
                self.cap_clear(i); // wave13 GFX
                Ok(i)
            }
            Err(_) => Err("Process file descriptor table is full (EMFILE)"),
        }
    }

    /// Allocates the lowest available file descriptor index starting from `0`.
    ///
    /// # Arguments
    ///
    /// * `desc` - `FileDescriptor` to install.
    ///
    /// # Returns
    ///
    /// * `Ok(usize)` - Allocated descriptor index.
    ///
    /// # Errors
    ///
    /// * `Err("Process file descriptor table is full (EMFILE)")` - All `MAX_FDS` slots are occupied.
    pub fn alloc_fd(&mut self, desc: FileDescriptor) -> Result<usize, &'static str> {
        self.alloc_fd_from(desc, 0)
    }

    /// Readiness of `desc` for `poll`/`select`/`epoll`. An `epoll` descriptor is readable when
    /// one of the descriptors it watches (in this table) is ready, as on Linux.
    ///
    /// # Arguments
    ///
    /// * `desc` - Target [`FileDescriptor`] to query.
    ///
    /// # Returns
    ///
    /// Bitmask of poll events (such as `POLLIN`, `POLLOUT`, `POLLERR`).
    pub fn readiness(&self, desc: &FileDescriptor) -> u32 {
        self.readiness_at(desc, 0)
    }

    /// Syscall-trace description of descriptor `fd`: kind and readiness, and for an
    /// `epoll` descriptor each watch inside it.
    ///
    /// # Arguments
    ///
    /// * `fd` - File descriptor index to describe.
    ///
    /// # Returns
    ///
    /// Formatted diagnostic description string.
    pub fn trace_describe(&self, fd: usize) -> String {
        let desc = match self.get(fd) {
            Some(d) => d,
            None => return alloc::format!("{}:closed", fd),
        };
        let kind = match desc {
            FileDescriptor::ConsoleIn | FileDescriptor::ConsoleOut | FileDescriptor::ConsoleErr => "console",
            FileDescriptor::PipeRead(_) => "pipe-r",
            FileDescriptor::PipeWrite(_) => "pipe-w",
            FileDescriptor::Epoll(_) => "epoll",
            FileDescriptor::MemFd { .. } => "memfd",
            FileDescriptor::Vnode(_) => "vnode",
            FileDescriptor::Device(_) => "device",
            FileDescriptor::File { .. } => "file",
        };
        let mut s = alloc::format!("{}:{}={:#x}", fd, kind, self.readiness(desc));
        if let FileDescriptor::Epoll(ep) = desc {
            let watches: Vec<(i32, u32)> = ep.lock().watches.values().map(|w| (w.fd, w.events)).collect();
            s.push_str(" [");
            for (wfd, events) in watches {
                s.push_str(&alloc::format!(" {}(want {:#x})", self.trace_describe_flat(wfd as usize), events));
            }
            s.push_str(" ]");
        }
        s
    }

    /// Formats a flattened trace description without internal nested epoll watches.
    ///
    /// # Arguments
    ///
    /// * `fd` - Descriptor index to describe.
    ///
    /// # Returns
    ///
    /// Short trace string without bracketed watch lists.
    fn trace_describe_flat(&self, fd: usize) -> String {
        let s = self.trace_describe(fd);
        match s.find(" [") {
            Some(i) => String::from(&s[..i]),
            None => s,
        }
    }

    /// Internal recursive helper evaluating readiness with cycle/recursion limits.
    ///
    /// # Arguments
    ///
    /// * `desc` - File descriptor to check.
    /// * `depth` - Current recursion depth (capped at 4).
    ///
    /// # Returns
    ///
    /// Event bitmask.
    fn readiness_at(&self, desc: &FileDescriptor, depth: u32) -> u32 {
        match desc {
            FileDescriptor::Epoll(ep) if depth < 4 => {
                use crate::compat::linux::epoll::{EPOLLERR, EPOLLET, EPOLLHUP, EPOLLONESHOT};
                // wave11 GD: ready exactly when epoll_wait would report something
                // (`epoll_collect_ready`): not for an edge-triggered watch whose object saw
                // no new edge, nor for a watch whose file is gone. Otherwise a poll on the
                // epoll descriptor says "ready" while epoll_wait finds nothing, forever:
                // kded6, plasmashell and udisksd spun at 80,000 ppoll + epoll_wait calls a
                // second each on an idle desktop (System Monitor's constant 100 %)
                let watches: Vec<crate::compat::linux::epoll::EpollWatch> =
                    ep.lock().watches.values().filter(|w| w.events != EPOLLONESHOT && !w.reported).copied().collect();
                let ready = watches.iter().any(|w| {
                    self.get(w.fd as usize).map_or(false, |d| {
                        if w.file != 0 && d.object_id() != w.file {
                            return false;
                        }
                        if w.events & EPOLLET != 0 {
                            if let FileDescriptor::Device(dev) = d {
                                if dev.edges().is_some_and(|e| e == w.seen) {
                                    return false;
                                }
                            }
                        }
                        self.readiness_at(d, depth + 1) & (w.events | EPOLLERR | EPOLLHUP) != 0
                    })
                });
                if ready { 0x0001 } else { 0 }
            }
            _ => desc.poll_events(),
        }
    }

    /// Adds the wait queues that announce readiness changes of `desc`; for an `epoll`
    /// descriptor, those of the descriptors it watches.
    ///
    /// # Arguments
    ///
    /// * `desc` - Monitored file descriptor.
    /// * `waits` - Mutable [`crate::task::wait::WaitSet`] collecting wait queues.
    pub fn add_wait_queues_for(&self, desc: &FileDescriptor, waits: &mut crate::task::wait::WaitSet) {
        self.add_wait_queues_at(desc, waits, 0)
    }

    /// Recursive helper gathering wait queues down to depth 4.
    ///
    /// # Arguments
    ///
    /// * `desc` - Monitored descriptor.
    /// * `waits` - Destination [`crate::task::wait::WaitSet`].
    /// * `depth` - Current recursion level.
    fn add_wait_queues_at(&self, desc: &FileDescriptor, waits: &mut crate::task::wait::WaitSet, depth: u32) {
        match desc {
            FileDescriptor::Epoll(ep) if depth < 4 => {
                let fds: Vec<i32> = ep.lock().watches.values().map(|w| w.fd).collect();
                for fd in fds {
                    if let Some(d) = self.get(fd as usize) {
                        self.add_wait_queues_at(d, waits, depth + 1);
                    }
                }
            }
            _ => desc.add_wait_queues(waits),
        }
    }

    /// Retrieves an immutable reference to the `FileDescriptor` at index `fd`.
    ///
    /// # Arguments
    ///
    /// * `fd` - File descriptor index to look up.
    ///
    /// # Returns
    ///
    /// `Some(&FileDescriptor)` if `fd` is within bounds and open, or `None` otherwise.
    pub fn get(&self, fd: usize) -> Option<&FileDescriptor> {
        self.fds.get(fd)
    }

    /// Retrieves a mutable reference to the `FileDescriptor` at index `fd`.
    ///
    /// # Arguments
    ///
    /// * `fd` - File descriptor index to look up.
    ///
    /// # Returns
    ///
    /// `Some(&mut FileDescriptor)` if `fd` is within bounds and open, or `None` otherwise.
    pub fn get_mut(&mut self, fd: usize) -> Option<&mut FileDescriptor> {
        self.fds.get_mut(fd)
    }

    /// Replaces the descriptor at `fd` with `desc`, returning whatever descriptor was previously stored there.
    ///
    /// Resets `FD_CLOEXEC` for `fd` to `false`.
    ///
    /// # Arguments
    ///
    /// * `fd` - Target descriptor index (`0..MAX_FDS`).
    /// * `desc` - New `FileDescriptor` (or `None` to clear the slot).
    ///
    /// # Returns
    ///
    /// The previous `Option<FileDescriptor>`, or `None` if `fd >= MAX_FDS`.
    pub fn set_fd(&mut self, fd: usize, desc: Option<FileDescriptor>) -> Option<FileDescriptor> {
        if fd >= MAX_FDS {
            return None;
        }
        self.srv.note(fd, desc.as_ref());
        self.cap_clear(fd); // wave13 GFX
        self.fds.set(fd, desc)
    }

    // wave16 GS begin
    /// One past the highest slot that may hold a descriptor (every open one is below it).
    pub fn slots(&self) -> usize {
        self.fds.len()
    }

    /// The open descriptors' numbers, lowest first.
    pub fn open_fds(&self) -> Vec<usize> {
        self.fds.indices()
    }
    // wave16 GS end

    /// Queries the close-on-exec (`FD_CLOEXEC`) flag for descriptor `fd`.
    ///
    /// # Arguments
    ///
    /// * `fd` - File descriptor index.
    ///
    /// # Returns
    ///
    /// `true` if `FD_CLOEXEC` is set on `fd`, `false` otherwise.
    pub fn cloexec(&self, fd: usize) -> bool {
        self.fds.cloexec(fd)
    }

    /// Sets or clears the close-on-exec (`FD_CLOEXEC`) flag for descriptor `fd`.
    ///
    /// # Arguments
    ///
    /// * `fd` - File descriptor index.
    /// * `on` - `true` to close `fd` on `execve`, `false` to preserve it across `execve`.
    pub fn set_cloexec(&mut self, fd: usize, on: bool) {
        self.fds.set_cloexec(fd, on);
    }

    /// Closes the file descriptor at index `fd` and decrements pipe/socket endpoint counts as needed.
    ///
    /// # Arguments
    ///
    /// * `fd` - File descriptor index to close.
    ///
    /// # Returns
    ///
    /// * `Ok(())` - Descriptor was open and has now been closed.
    ///
    /// # Errors
    ///
    /// * `Err("File descriptor not open (EBADF)")` - `fd` was out of bounds or not open.
    pub fn close(&mut self, fd: usize) -> Result<(), &'static str> {
        self.close_as(fd, true)
    }

    /// Closes `fd`; `by_owner` when the calling process closes it (its POSIX locks on the
    /// file go), not when a dead process's table is torn down (that process's locks went
    /// with it, and the caller is someone else).
    fn close_as(&mut self, fd: usize, by_owner: bool) -> Result<(), &'static str> {
        let desc = match self.fds.take(fd) {
            Some(d) => d,
            None => return Err("File descriptor not open (EBADF)"),
        };
        self.srv.note(fd, None);
        self.cap_clear(fd); // wave13 GFX
        crate::personality::fbsd_cap::on_fd_close(&desc); // wave13 GFX: procdesc's last close
        if by_owner {
            crate::personality::fbsd_kq::on_close(fd, desc.object_id()); // wave12 GFN: knotes go
        }
        match desc {
            FileDescriptor::PipeRead(pipe) => {
                pipe.lock().drop_reader();
            }
            FileDescriptor::PipeWrite(pipe) => {
                pipe.lock().drop_writer();
            }
            FileDescriptor::Vnode(f) if by_owner => {
                let ino = f.lock().ino;
                crate::compat::linux::locks::closed(ino);
            }
            // wave16 GD: a device's locks (ntfs-3g's on /dev/sdXN) go as a file's do
            // (and at the process's end, review 16-D N1: its flock and OFD locks still go)
            FileDescriptor::Device(d) => {
                if by_owner {
                    crate::compat::linux::locks::device_closed(&d)
                } else {
                    crate::compat::linux::locks::device_released(&d)
                }
            }
            _ => {}
        }
        Ok(())
    }

    /// Duplicates `oldfd` onto `newfd`, closing `newfd` first if it was already open (POSIX `dup2`).
    ///
    /// If `oldfd == newfd` and `oldfd` is open, returns `Ok(newfd)` without closing or changing
    /// `FD_CLOEXEC`. Otherwise clears `FD_CLOEXEC` on `newfd` and increments pipe reader/writer
    /// reference counts if `oldfd` refers to a pipe.
    ///
    /// # Arguments
    ///
    /// * `oldfd` - Open source file descriptor index.
    /// * `newfd` - Target file descriptor index (`0..MAX_FDS`).
    ///
    /// # Returns
    ///
    /// * `Ok(newfd)` - Target descriptor index on success.
    ///
    /// # Errors
    ///
    /// * `Err("Bad file descriptor (EBADF)")` - `newfd >= MAX_FDS`.
    /// * `Err("Source file descriptor not open (EBADF)")` - `oldfd` is not open.
    pub fn dup2(&mut self, oldfd: usize, newfd: usize) -> Result<usize, &'static str> {
        if newfd >= crate::compat::linux::limits::nofile() {
            return Err("Bad file descriptor (EBADF)");
        }
        let desc = self.get(oldfd).cloned().ok_or("Source file descriptor not open (EBADF)")?;
        if oldfd == newfd {
            return Ok(newfd);
        }
        match &desc {
            FileDescriptor::PipeRead(pipe) => pipe.lock().add_reader(),
            FileDescriptor::PipeWrite(pipe) => pipe.lock().add_writer(),
            _ => {}
        }
        let _ = self.close(newfd);
        self.srv.note(newfd, Some(&desc));
        self.fds.set(newfd, Some(desc));
        self.cap_copy(oldfd, newfd); // wave13 GFX
        Ok(newfd)
    }

    /// Clones the entire descriptor table for a child process (`fork` / `clone` without `CLONE_FILES`).
    ///
    /// Increments reader and writer reference counts on all open [`PipeBuffer`] descriptors so
    /// pipes remain open until both parent and child close their ends.
    ///
    /// # Returns
    ///
    /// An independent [`FdTable`] sharing the underlying open file descriptions.
    pub fn fork_copy(&self) -> Self {
        for (_, desc) in self.fds.iter() {
            match desc {
                FileDescriptor::PipeRead(pipe) => pipe.lock().add_reader(),
                FileDescriptor::PipeWrite(pipe) => pipe.lock().add_writer(),
                _ => {}
            }
        }
        // wave12 GFN begin: a FreeBSD kqueue is not inherited by fork's child (a
        // KQUEUE_CPONFORK one is copied)
        let mut child = self.clone();
        for fd in child.fds.indices() {
            match child.fds.get(fd).and_then(crate::personality::fbsd_kq::fork_kqueue) {
                Some(None) => {
                    let _ = child.close_as(fd, false);
                }
                Some(Some(copy)) => {
                    if let Some(d) = child.fds.get_mut(fd) {
                        *d = copy;
                    }
                }
                None => {}
            }
        }
        child
        // wave12 GFN end
    }

    /// Closes every open descriptor in the table (invoked during process termination).
    pub fn close_all(&mut self) {
        for fd in self.fds.indices() {
            let _ = self.close_as(fd, false);
        }
    }

    /// Wraps this [`FdTable`] in an `Arc<crate::sync::YieldLock<FdTable>>` ([`SharedFdTable`]) for thread sharing.
    ///
    /// # Returns
    ///
    /// A reference-counted [`SharedFdTable`].
    pub fn into_shared(self) -> SharedFdTable {
        Arc::new(crate::sync::YieldLock::new(self))
    }

    /// Closes all descriptors marked with `FD_CLOEXEC` during an `execve(2)` transition.
    pub fn close_on_exec(&mut self) {
        for fd in self.fds.indices() {
            if self.cloexec(fd) {
                let _ = self.close(fd);
            }
        }
    }

    /// Duplicates `oldfd` into the lowest available descriptor slot at or above `min` (`dup` / `F_DUPFD`).
    ///
    /// Increments pipe reader/writer reference counts if `oldfd` refers to a pipe.
    ///
    /// # Arguments
    ///
    /// * `oldfd` - Open source file descriptor index.
    /// * `min` - Minimum descriptor index to allocate (`0` for `dup(2)`).
    ///
    /// # Returns
    ///
    /// * `Ok(usize)` - Newly allocated duplicate descriptor index.
    ///
    /// # Errors
    ///
    /// * `Err("Source file descriptor not open (EBADF)")` - `oldfd` is not open.
    /// * `Err("Process file descriptor table is full (EMFILE)")` - No free slot at or above `min`.
    pub fn dup_from(&mut self, oldfd: usize, min: usize) -> Result<usize, &'static str> {
        let desc = self.get(oldfd).cloned().ok_or("Source file descriptor not open (EBADF)")?;
        match &desc {
            FileDescriptor::PipeRead(pipe) => pipe.lock().add_reader(),
            FileDescriptor::PipeWrite(pipe) => pipe.lock().add_writer(),
            _ => {}
        }
        // wave13 GFX: the copy keeps the original's Capsicum rights
        let n = self.alloc_fd_from(desc, min)?;
        self.cap_copy(oldfd, n);
        Ok(n)
    }

    // wave13 GFX begin: Capsicum rights (`crate::personality::fbsd_cap`)
    /// Descriptor `fd`'s limited rights (`None`: all rights).
    pub fn cap_get(&self, fd: usize) -> Option<&crate::personality::fbsd_cap_rules::CapEntry> {
        self.caps.as_ref().and_then(|m| m.get(&fd))
    }

    /// Whether the process is in capability mode.
    #[inline]
    pub fn cap_mode(&self) -> bool {
        self.cap_mode
    }

    /// Enters capability mode.
    pub fn set_cap_mode(&mut self) {
        self.cap_mode = true;
    }

    /// Whether some descriptor has limited rights.
    pub fn caps_used(&self) -> bool {
        self.caps.as_ref().is_some_and(|m| !m.is_empty())
    }

    /// Whether some descriptor is an open directory (FreeBSD's jail_attach and chroot refuse
    /// then: such a descriptor would reach outside the new root; the cwd is not one).
    pub fn holds_dir(&self) -> bool {
        self.fds.iter().any(|(_, d)| d.is_directory())
    }

    /// Sets descriptor `fd`'s rights (all rights: the entry goes).
    pub fn cap_set(&mut self, fd: usize, e: crate::personality::fbsd_cap_rules::CapEntry) {
        if e.is_all() {
            self.cap_clear(fd);
        } else {
            self.caps.get_or_insert_with(Default::default).insert(fd, e);
        }
    }

    /// Gives `to` the rights of `from`.
    pub fn cap_copy(&mut self, from: usize, to: usize) {
        match self.cap_get(from).cloned() {
            Some(e) if from != to => self.cap_set(to, e),
            Some(_) => {}
            None => self.cap_clear(to),
        }
    }

    /// Descriptor `fd` has all rights again (its slot got a new descriptor or was closed).
    #[inline]
    fn cap_clear(&mut self, fd: usize) {
        if let Some(m) = self.caps.as_mut() {
            m.remove(&fd);
        }
    }
    // wave13 GFX end
}

impl Default for FdTable {
    /// Constructs a default descriptor table pre-populated with standard streams.
    ///
    /// # Returns
    ///
    /// A initialized [`FdTable`] with stdin, stdout, and stderr open.
    fn default() -> Self {
        Self::new_default()
    }
}
