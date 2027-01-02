//! # Kernel-held snapshots of open `/proc` files (wave 10, Group 7b-2)
//!
//! lx-proc serves `/proc` (`docs/src/linux-server.md`, "lx-proc"): the file service
//! redirects a lookup under `/proc` to it, and it makes an opened file's text from the
//! kernel's info primitives. The text is then handed to the kernel, which keeps it in a
//! descriptor of its own ([`ProcSnap`], a [`CharDevice`] that is *not* a server object):
//!
//! - `read`/`readv`, `lseek` (except a rewind), `pread` (except at 0), `fstat`, `poll` and
//!   close are answered here: no call reaches lx-proc, and lx-proc keeps nothing per open
//!   file (so an open `/proc` file outlives lx-proc's restarts).
//! - A **rewind** (`lseek(fd, 0, SEEK_SET)`, what `top` does with `/proc/stat`) and a `pread`
//!   at 0 make the text again, as Linux's seq_file does (a rewind at the next read, so
//!   `lseek` never fails; a remake's error comes with that read): the kernel sends
//!   [`LX_KCALL_PREMAKE`] with the snapshot's identity to lx-proc from the reader's context,
//!   and lx-proc gives the fresh text with `LX_OBJ_PSNAP(req, LX_PSNAP_FILL, ..)`.
//!   A rewind keeps the new text; a `pread` at 0 reads from it once. The remake is made
//!   with the *opener's* rights (kept with the snapshot: user, capabilities, PID and IPC
//!   namespace), as Linux checks access at open.
//! - Snapshot text is counted against [`TOTAL_CAP`] and a per-user [`USER_CAP`] and
//!   allocated fallibly (`-ENOMEM`, never an abort).
//!
//! The rules of positions ([`seek_to`], [`piece`]) are plain functions (host-tested in
//! `tests/host-w10-7b2`); the descriptor and the operations are in [`glue`] (kernel only).
//!
//! [`CharDevice`]: crate::compat::linux::chardev::CharDevice
//! [`LX_KCALL_PREMAKE`]: crate::ipc::protocol::LX_KCALL_PREMAKE

const EINVAL: i64 = -22;

/// The new position of an `lseek(offset, whence)` from `pos` in a text of `len` bytes
/// (`SEEK_SET` 0, `SEEK_CUR` 1, `SEEK_END` 2; `SEEK_DATA` 3 and `SEEK_HOLE` 4 as on a
/// regular file without holes); `-EINVAL` for a negative result or another `whence`,
/// `-ENXIO` for `SEEK_DATA`/`SEEK_HOLE` at or past the end.
pub fn seek_to(pos: u64, len: u64, offset: i64, whence: u32) -> Result<u64, i64> {
    const ENXIO: i64 = -6;
    let new = match whence {
        0 => Some(offset),
        1 => (pos as i64).checked_add(offset),
        2 => (len as i64).checked_add(offset),
        3 | 4 => {
            if offset < 0 {
                return Err(EINVAL);
            }
            if offset as u64 >= len {
                return Err(ENXIO);
            }
            Some(if whence == 3 { offset } else { len as i64 })
        }
        _ => return Err(EINVAL),
    };
    match new {
        Some(n) if n >= 0 => Ok(n as u64),
        _ => Err(EINVAL),
    }
}

/// The byte range of a `len`-byte text that a read of `want` bytes at `pos` returns.
pub fn piece(len: usize, pos: u64, want: usize) -> core::ops::Range<usize> {
    let start = (pos.min(usize::MAX as u64) as usize).min(len);
    start..start.saturating_add(want).min(len)
}

// wave11 GP begin: directory snapshots
/// The length of a directory snapshot entry's head (`ino`, type, name length).
pub const DIRENT_HEAD: usize = 10;

/// The entries of a directory snapshot's text (`ino`, `DT_*` type, name); a cut-off entry
/// at the end is left out.
pub fn dir_entries(text: &[u8]) -> alloc::vec::Vec<(u64, u8, &[u8])> {
    let mut v = alloc::vec::Vec::new();
    let mut at = 0;
    while at + DIRENT_HEAD <= text.len() {
        let ino = u64::from_le_bytes(text[at..at + 8].try_into().unwrap_or([0; 8]));
        let (t, n) = (text[at + 8], text[at + 9] as usize);
        let Some(name) = text.get(at + DIRENT_HEAD..at + DIRENT_HEAD + n) else { break };
        v.push((ino, t, name));
        at += DIRENT_HEAD + n;
    }
    v
}

/// The `linux_dirent64` records of `text`'s entries from index `from` (with `.` and `..`
/// first: indexes 0 and 1, inode `dot`) that fit in `count` bytes, and the index after the
/// last one (`d_off` of each record is the index after it). `-EINVAL` when not even the
/// first record fits.
pub fn dirent64(text: &[u8], dot: u64, from: u64, count: usize) -> Result<(alloc::vec::Vec<u8>, u64), i64> {
    let entries = dir_entries(text);
    let total = entries.len() as u64 + 2;
    let mut out = alloc::vec::Vec::new();
    let mut i = from;
    while i < total {
        let (ino, t, name): (u64, u8, &[u8]) = match i {
            0 => (dot, 4, b"."),
            1 => (dot, 4, b".."),
            k => entries[(k - 2) as usize],
        };
        let reclen = (19 + name.len() + 1 + 7) & !7;
        if out.len() + reclen > count {
            if out.is_empty() {
                return Err(EINVAL);
            }
            break;
        }
        let start = out.len();
        out.extend_from_slice(&ino.to_le_bytes());
        out.extend_from_slice(&(i + 1).to_le_bytes());
        out.extend_from_slice(&(reclen as u16).to_le_bytes());
        out.push(t);
        out.extend_from_slice(name);
        out.push(0);
        out.resize(start + reclen, 0);
        i += 1;
    }
    Ok((out, i))
}
// wave11 GP end

/// Whether a seek is a rewind that makes the text again (`lseek(fd, 0, SEEK_SET)`) for a
/// snapshot of identity code `code` (0: fixed text, never made again).
pub fn remakes_on_seek(code: u64, offset: i64, whence: u32) -> bool {
    code != 0 && offset == 0 && whence == 0
}

/// The most snapshot text the kernel keeps for all open `/proc` files together (bytes).
pub const TOTAL_CAP: usize = 256 << 20;
/// The most snapshot text kept for the open files of one user (bytes; root too).
pub const USER_CAP: usize = 64 << 20;

/// Whether `n` more bytes of snapshot text may be kept when `total` bytes are kept in all
/// and `mine` for the user (`-ENOMEM` otherwise, as a failed allocation).
pub fn may_charge(total: usize, mine: usize, n: usize) -> bool {
    total.checked_add(n).is_some_and(|t| t <= TOTAL_CAP) && mine.checked_add(n).is_some_and(|m| m <= USER_CAP)
}

// wave16 GM begin
/// Whether the `/proc` file shown as `name` is a mount table (`.../mountinfo`, `.../mounts`,
/// `/proc/mounts`): its descriptors report mount table changes (POLLPRI | POLLERR).
pub fn is_mount_table(name: &str) -> bool {
    name.ends_with("/mountinfo") || name.ends_with("/mounts")
}
// wave16 GM end

// w21-p begin
/// `(may read, may write)` of an open with access mode `acc` (`O_ACCMODE`: 0 read only, 1
/// write only, 2 both), for record locks and `F_GETFL`.
pub fn access_of(acc: u32) -> (bool, bool) {
    match acc & 3 {
        0 => (true, false),
        1 => (false, true),
        _ => (true, true),
    }
}
// w21-p end

/// The kernel's side: the descriptor, the install and the remake.
#[cfg(target_os = "uefi")]
pub mod glue {
    use alloc::collections::BTreeMap;
    use alloc::string::String;
    use alloc::sync::Arc;
    use alloc::vec::Vec;
    use core::sync::atomic::{AtomicBool, Ordering};
    use spin::Mutex;

    use super::*;
    use crate::compat::linux::chardev::CharDevice;
    use crate::fs::FileDescriptor;
    use crate::ipc::protocol::{lx_req_svc, LxSnapIo, SvcId, LXS_PROC, LX_KCALL_PREMAKE, LX_OBJ_NAME_MAX, LX_PSNAP_FILL, LX_PSNAP_IDENT, LX_PSNAP_INSTALL, LX_PSNAP_MAX};
    use crate::task::wait::WaitSet;
    use crate::task::TaskId;

    const EPERM: i64 = -1;
    const ESRCH: i64 = -3;
    const EIO: i64 = -5;
    const EBADF: i64 = -9;
    const ENOMEM: i64 = -12;
    const EFAULT: i64 = -14;
    const EMFILE: i64 = -24;
    const ENOTTY: i64 = -25;
    const ENODEV: i64 = -19;
    const EISDIR: i64 = -21; // wave11 GP
    const ENOTDIR: i64 = -20; // wave11 GP
    /// wave11 GP: `S_IFMT`, `S_IFDIR`.
    const S_IFMT: u32 = 0o170000;
    const S_IFDIR: u32 = 0o040000;

    const O_RDONLY: u32 = 0;
    const O_WRONLY: u32 = 1;
    const O_NONBLOCK: u32 = 0o4000;
    const O_CLOEXEC: u32 = 0o2000000;
    /// `POLLIN | POLLOUT | POLLRDNORM | POLLWRNORM`: a regular file is always ready.
    const READY: u32 = 0x1 | 0x4 | 0x40 | 0x100;

    /// The rights of the process that opened a snapshot: a remake is answered with them (as
    /// Linux checks a `/proc` file's access at open), not with the reader's.
    #[derive(Clone, Copy, Debug)]
    pub struct Opener {
        /// Its process.
        pub tgid: u64,
        /// Its effective user and group.
        pub euid: u32,
        /// See [`Opener::euid`].
        pub egid: u32,
        /// Its effective capabilities (0 in a user namespace of its own).
        pub caps: u64,
        /// wave17 G17-A: its process view (PID namespace and jail).
        pub view: crate::lx::procview::ProcView,
        /// It is in a user namespace of its own.
        pub in_userns: bool,
        /// Its IPC namespace (`/proc/sysvipc`).
        pub ipc_ns: u64,
    }

    /// The text and the position, shared by the descriptor's `dup`s.
    struct Text {
        text: Vec<u8>,
        pos: u64,
        /// Rewound: the next read makes the text again first (seq_file's rule, done lazily
        /// so `lseek` itself never fails for a remake).
        stale: bool,
    }

    // wave16 GM begin
    /// Woken at every mount table change (`compat::linux::mount::bump`): pollers of
    /// `/proc/*/mountinfo` and `mounts`.
    static MOUNTS_WQ: crate::task::wait::WaitQueue = crate::task::wait::WaitQueue::new();

    /// A mount table changed: wakes the pollers of mountinfo/mounts descriptors.
    pub fn mounts_changed() {
        MOUNTS_WQ.wake_all();
    }

    fn mount_events() -> u64 {
        crate::compat::linux::mount::MOUNT_EVENTS.load(Ordering::Acquire)
    }
    // wave16 GM end

    /// An open `/proc` file served by lx-proc: its text, kept by the kernel.
    pub struct ProcSnap {
        inner: Mutex<Text>,
        /// lx-proc's identity of the file (`LxSnapIo::ident`).
        ident: [u64; 4],
        /// Who opened it.
        opener: Opener,
        mode: u32,
        uid: u32,
        gid: u32,
        ino: u64,
        dev: u64,
        size: u64,
        name: String,
        nonblock: AtomicBool,
        /// The open's access mode (`O_ACCMODE`).
        acc: u32,
        /// wave13 GKW: the kernel's mechanism its writes go to (`LX_PSNAP_W_*`; 0: none).
        wkind: u32,
        /// wave16 GM: a `mountinfo`/`mounts` file: the mount events (`MOUNT_EVENTS`) it has
        /// seen (at open, and when it is read again from the start); `None` for other files.
        mounts_seen: Option<core::sync::atomic::AtomicU64>,
    }

    impl ProcSnap {
        /// wave13 GKW: a write the kernel's mechanism takes (the namespace maps,
        /// `oom_score_adj`, `max_user_namespaces`): in the writer's context, which the
        /// mechanism checks, for the process the snapshot names (as its opener named it).
        fn mech_write(&self, data: &[u8]) -> i64 {
            use crate::ipc::protocol::{LX_PSNAP_W_GIDMAP, LX_PSNAP_W_MAXUSERNS, LX_PSNAP_W_OOMADJ, LX_PSNAP_W_SETGROUPS, LX_PSNAP_W_UIDMAP};
            // (wave17 G17-A: as the opener named it: inward; one outside its view, none)
            let pid = match self.ident[1] {
                0 => self.opener.tgid,
                who => match self.opener.view.inward_with(|| crate::compat::linux::proc::PROCS.lock(), who) {
                    Some(p) => p,
                    None => return -3, // ESRCH
                },
            };
            // (review: the process the file was opened for, not another under its ID)
            let start = crate::compat::linux::proc::PROCS.lock().get(&pid).filter(|p| !p.zombie).map_or(0, |p| p.start_time);
            if self.ident[3] != 0 && start != self.ident[3] {
                return -3; // ESRCH
            }
            match self.wkind {
                LX_PSNAP_W_UIDMAP => crate::compat::linux::ns::write_pid_file(pid, "uid_map", data),
                LX_PSNAP_W_GIDMAP => crate::compat::linux::ns::write_pid_file(pid, "gid_map", data),
                LX_PSNAP_W_SETGROUPS => crate::compat::linux::ns::write_pid_file(pid, "setgroups", data),
                LX_PSNAP_W_OOMADJ => crate::compat::linux::proc::write_oom_score_adj(pid, data),
                LX_PSNAP_W_MAXUSERNS => crate::compat::linux::ns::set_max_user_namespaces(data),
                // w25-s: the host and domain names
                // (at the file's offset, which a write moves on, as Linux's sysctl files)
                k @ (crate::ipc::protocol::LX_PSNAP_W_HOSTNAME | crate::ipc::protocol::LX_PSNAP_W_DOMAINNAME) => {
                    let off = self.inner.lock().pos;
                    let r = crate::compat::linux::extra::uts_write(k == crate::ipc::protocol::LX_PSNAP_W_DOMAINNAME, data, off);
                    if r > 0 {
                        self.inner.lock().pos = off + r as u64;
                    }
                    r
                }
                // w26-k: the writer's network namespace's forwarding switch
                crate::ipc::protocol::LX_PSNAP_W_IPFWD => crate::compat::linux::ns::write_ip_forward(data),
                _ => EIO,
            }
        }
    }

    /// Remakes under way: the reader's thread -> the opener whose rights apply and the text
    /// lx-proc gave (`None`: not yet).
    static PENDING: Mutex<BTreeMap<u64, (Opener, Option<Vec<u8>>)>> = Mutex::new(BTreeMap::new());

    fn pending<R>(f: impl FnOnce(&mut BTreeMap<u64, (Opener, Option<Vec<u8>>)>) -> R) -> R {
        x86_64::instructions::interrupts::without_interrupts(|| f(&mut PENDING.lock()))
    }

    /// Snapshot bytes kept: in all, and per opener's user.
    static CHARGED: Mutex<(usize, BTreeMap<u32, usize>)> = Mutex::new((0, BTreeMap::new()));

    /// Counts `n` more bytes for user `uid`; `-ENOMEM` past the caps.
    fn charge(uid: u32, n: usize) -> Result<(), i64> {
        x86_64::instructions::interrupts::without_interrupts(|| {
            let mut c = CHARGED.lock();
            let mine = c.1.get(&uid).copied().unwrap_or(0);
            if !may_charge(c.0, mine, n) {
                return Err(ENOMEM);
            }
            c.0 += n;
            c.1.insert(uid, mine + n);
            Ok(())
        })
    }

    /// Counts `n` bytes of user `uid` no more.
    fn uncharge(uid: u32, n: usize) {
        x86_64::instructions::interrupts::without_interrupts(|| {
            let mut c = CHARGED.lock();
            c.0 = c.0.saturating_sub(n);
            let left = c.1.get(&uid).copied().unwrap_or(0).saturating_sub(n);
            if left == 0 {
                c.1.remove(&uid);
            } else {
                c.1.insert(uid, left);
            }
        })
    }

    /// A zeroed buffer of `n` bytes, or `-ENOMEM` (never an abort of the kernel).
    fn buffer(n: usize) -> Result<Vec<u8>, i64> {
        let mut v = Vec::new();
        v.try_reserve_exact(n).map_err(|_| ENOMEM)?;
        v.resize(n, 0);
        Ok(v)
    }

    /// The opener whose rights apply to the remake thread `tid` is waiting for (the info
    /// primitives ask: `lx::info`'s caller).
    pub fn opener_of(tid: u64) -> Option<Opener> {
        pending(|p| p.get(&tid).map(|e| e.0))
    }

    impl ProcSnap {
        /// Fresh text from lx-proc for the current thread (the reader), made with the
        /// opener's rights, or its error.
        fn remake(&self) -> Result<Vec<u8>, i64> {
            // (a text that fits comes back in the call's kernel buffer; a longer one
            // through `LX_PSNAP_FILL`)
            let me = crate::task::CURRENT_TID.load(Ordering::Relaxed);
            pending(|p| p.insert(me, (self.opener, None)));
            let mut kbuf = match buffer(crate::ipc::protocol::LX_DATA_SIZE) {
                Ok(b) => b,
                Err(e) => {
                    pending(|p| p.remove(&me));
                    return Err(e);
                }
            };
            let r = crate::lx::call_kbuf_plain(LX_KCALL_PREMAKE, self.ident, self.opener.ipc_ns, &mut kbuf);
            let text = pending(|p| p.remove(&me)).and_then(|e| e.1);
            match (r, text) {
                (r, _) if r < 0 => Err(r),
                (r, _) if r > 0 && (r - 1) as usize <= kbuf.len() => {
                    kbuf.truncate((r - 1) as usize);
                    Ok(kbuf)
                }
                (0, Some(t)) => Ok(t),
                // (lx-proc answered without giving the text)
                _ => Err(EIO),
            }
        }

        /// Makes the text again if the file was rewound; the error of the remake otherwise
        /// (reported by the read, as Linux's seq_file).
        fn refresh(&self) -> Result<(), i64> {
            if !self.inner.lock().stale {
                return Ok(());
            }
            let fresh = self.remake()?;
            charge(self.opener.euid, fresh.len())?;
            let old = {
                let mut t = self.inner.lock();
                if t.stale {
                    t.stale = false;
                    core::mem::replace(&mut t.text, fresh).len()
                } else {
                    // (another reader made it meanwhile)
                    fresh.len()
                }
            };
            uncharge(self.opener.euid, old);
            Ok(())
        }

        /// wave11 GP: a directory snapshot (its text is a list of entries).
        fn is_dir(&self) -> bool {
            self.mode & S_IFMT == S_IFDIR
        }

        /// A read at the position, after a pending remake.
        fn read_at_pos(&self, buf: &mut [u8]) -> i64 {
            if self.acc == O_WRONLY {
                return EBADF;
            }
            if self.is_dir() {
                return EISDIR; // wave11 GP
            }
            // (the piece is taken and the position moved under one lock: two readers of
            // one open file never get the same bytes)
            let chunk = {
                let mut t = self.inner.lock();
                let r = piece(t.text.len(), t.pos, buf.len());
                t.pos += r.len() as u64;
                t.text[r].to_vec()
            };
            buf[..chunk.len()].copy_from_slice(&chunk);
            chunk.len() as i64
        }
    }

    impl Drop for ProcSnap {
        fn drop(&mut self) {
            let n = self.inner.lock().text.len();
            uncharge(self.opener.euid, n);
        }
    }

    impl CharDevice for ProcSnap {
        fn read(&self, buf: &mut [u8]) -> i64 {
            // (the kernel's own reads, inside the descriptor table's lock: no remake there;
            // programs' reads come through `read_unlocked`)
            self.read_at_pos(buf)
        }

        // w21-p: the open's access mode, for record locks and F_GETFL
        fn lock_access(&self) -> (bool, bool) {
            super::access_of(self.acc)
        }

        fn read_unlocked(&self, buf: &mut [u8]) -> Option<i64> {
            if self.acc == O_WRONLY {
                return Some(EBADF);
            }
            if self.is_dir() {
                return Some(EISDIR); // wave11 GP
            }
            // wave16 GM: mountinfo/mounts read again from the start: the change is seen
            if let Some(s) = &self.mounts_seen {
                let t = self.inner.lock();
                if t.pos == 0 || t.stale {
                    s.store(mount_events(), Ordering::Release);
                }
            }
            if let Err(e) = self.refresh() {
                return Some(e);
            }
            Some(self.read_at_pos(buf))
        }

        fn write(&self, data: &[u8]) -> i64 {
            // (opened for writing, which only root may: the file takes no writes, as Linux's
            // `/proc` files without a write handler)
            if self.acc == O_RDONLY {
                return EBADF;
            }
            // wave13 GKW: the files whose writes the kernel's mechanism takes
            if self.wkind != 0 {
                return self.mech_write(data);
            }
            EIO
        }

        fn ioctl(&self, _cmd: u64, _arg: u64) -> i64 {
            ENOTTY
        }

        fn poll_events(&self) -> u32 {
            // wave11 GP: readable; writable only when opened for writing (as the kernel's
            // own `/proc` files: a watcher of `mountinfo` must not see it ready for writing)
            let base = if self.acc == O_RDONLY { 0x1 | 0x40 } else { READY };
            // wave16 GM: a mount table changed since this mountinfo/mounts last reported it:
            // POLLPRI | POLLERR, once, as Linux's (`mounts_poll` takes the event it reports:
            // a watcher that rereads through a new descriptor, as udisksd and glib do, must
            // not be woken again and again; edge-triggered epoll goes by `edges`)
            match &self.mounts_seen {
                Some(s) => {
                    let now = mount_events();
                    if s.swap(now, Ordering::AcqRel) != now { base | 0x2 | 0x8 } else { base }
                }
                None => base,
            }
        }

        fn add_wait_queues(&self, waits: &mut WaitSet) {
            // wave16 GM: mountinfo/mounts wake at mount table changes
            if self.mounts_seen.is_some() {
                waits.add(crate::task::wait::QueueRef::Static(&MOUNTS_WQ));
            }
        }

        fn rdev(&self) -> u64 {
            0
        }

        fn path(&self) -> String {
            self.name.clone()
        }

        fn mmap_object(&self) -> Result<Arc<dyn crate::memory::vm::MappedObject>, i64> {
            Err(ENODEV)
        }

        fn set_nonblock(&self, on: bool) {
            self.nonblock.store(on, Ordering::Relaxed);
        }

        fn nonblock(&self) -> bool {
            self.nonblock.load(Ordering::Relaxed)
        }

        // wave11 GP begin
        fn edges(&self) -> Option<u64> {
            // (always ready, as a file: an edge-triggered watch fires once, as the epoll code
            // treats the kernel's own files; level-triggered, a watcher of `mountinfo` - the
            // SDDM greeter's - spun and starved the compositor)
            // wave16 GM: mountinfo/mounts: a new edge at every mount table change
            Some(if self.mounts_seen.is_some() { mount_events() } else { 0 })
        }

        fn proc_ident(&self) -> Option<([u64; 4], u32, String)> {
            Some((self.ident, self.mode, self.name.clone()))
        }

        fn getdents64(&self, count: usize) -> Option<Result<Vec<u8>, i64>> {
            if !self.is_dir() {
                return Some(Err(ENOTDIR));
            }
            if let Err(e) = self.refresh() {
                return Some(Err(e));
            }
            let mut t = self.inner.lock();
            Some(dirent64(&t.text, self.ino, t.pos, count).map(|(out, next)| {
                t.pos = next;
                out
            }))
        }
        // wave11 GP end

        fn stat(&self) -> crate::compat::linux::types::LinuxStat {
            let mut st = crate::compat::linux::types::LinuxStat::default();
            st.st_mode = self.mode;
            st.st_uid = self.uid;
            st.st_gid = self.gid;
            st.st_nlink = if self.is_dir() { 2 } else { 1 };
            st.st_ino = self.ino;
            st.st_dev = self.dev;
            st.st_size = self.size as i64;
            st.st_blksize = 4096;
            st
        }

        fn seek(&self, offset: i64, whence: u32) -> Option<i64> {
            // A rewind marks the text for remaking at the next read (lseek itself always
            // works, as on Linux)
            let mut t = self.inner.lock();
            // wave11 GP: a directory's position is an entry index (`d_off`, `seekdir`)
            if self.is_dir() {
                return Some(match whence {
                    0 if offset >= 0 => {
                        if remakes_on_seek(self.ident[0], offset, whence) {
                            t.stale = true;
                        }
                        t.pos = offset as u64;
                        offset
                    }
                    1 if offset == 0 => t.pos as i64,
                    _ => EINVAL,
                });
            }
            Some(match seek_to(t.pos, t.text.len() as u64, offset, whence) {
                Ok(new) => {
                    if remakes_on_seek(self.ident[0], offset, whence) {
                        t.stale = true;
                    }
                    t.pos = new;
                    new as i64
                }
                Err(e) => e,
            })
        }

        fn pread(&self, buf: &mut [u8], offset: u64) -> Option<i64> {
            if self.acc == O_WRONLY {
                return Some(EBADF);
            }
            if self.is_dir() {
                return Some(EISDIR); // wave11 GP
            }
            // wave16 GM: mountinfo/mounts read again from the start: the change is seen
            if let (Some(s), 0) = (&self.mounts_seen, offset) {
                s.store(mount_events(), Ordering::Release);
            }
            // (at 0: fresh text for this read only; the open's own text and position stay)
            let chunk = if offset == 0 && self.ident[0] != 0 {
                match self.remake() {
                    Ok(t) => t[piece(t.len(), 0, buf.len())].to_vec(),
                    Err(e) => return Some(e),
                }
            } else {
                let t = self.inner.lock();
                t.text[piece(t.text.len(), offset, buf.len())].to_vec()
            };
            buf[..chunk.len()].copy_from_slice(&chunk);
            Some(chunk.len() as i64)
        }
    }

    /// `SYS_LX_OBJ(LX_OBJ_PSNAP, req, sub, io)` from host `h`.
    pub fn ctl(h: SvcId, req: u64, sub: u64, io: u64) -> i64 {
        if h == 0 || h != crate::lx::svc::host_of(LXS_PROC) {
            return EPERM;
        }
        if lx_req_svc(req) != h {
            return ESRCH;
        }
        let Some(client) = crate::lx::client_of(req) else { return ESRCH };
        let mut d = LxSnapIo::EMPTY;
        // SAFETY: a plain repr(C) struct of integers: any bytes are a valid value
        if crate::lx::copy::read_user(io, unsafe { core::slice::from_raw_parts_mut(&mut d as *mut LxSnapIo as *mut u8, core::mem::size_of::<LxSnapIo>()) }).is_err() {
            return EFAULT;
        }
        if d.len as usize > LX_PSNAP_MAX || d.name_len as usize > LX_OBJ_NAME_MAX {
            return EINVAL;
        }
        // wave11 GP: the identity of one of the caller's descriptors (`d.ident[0]`)
        if sub == LX_PSNAP_IDENT {
            return ident_of(client, d.ident[0], d.ident[1] == 1, io);
        }
        // wave13 GKW: the caller's working directory becomes a /proc directory
        if sub == crate::ipc::protocol::LX_PSNAP_CHDIR {
            let name = String::from_utf8_lossy(&d.name[..d.name_len as usize]).into_owned();
            if !(name == "/proc" || name.starts_with("/proc/")) {
                return EINVAL;
            }
            let Some(fds) = crate::task::SCHEDULER.lock().with_task_mut(TaskId(client), |t| t.fds.clone()) else { return ESRCH };
            let mut t = fds.lock();
            t.cwd_ino = PROC_CWD;
            t.cwd_mnt = 0;
            t.cwd_path = name;
            return 0;
        }
        // (a FILL only for a remake this thread is waiting for: nothing is allocated otherwise)
        if sub == LX_PSNAP_FILL && pending(|p| !p.contains_key(&client)) {
            return EINVAL;
        }
        let mut text = match buffer(d.len as usize) {
            Ok(t) => t,
            Err(e) => return e,
        };
        if !text.is_empty() && crate::lx::copy::read_user(d.text, &mut text).is_err() {
            return EFAULT;
        }
        match sub {
            LX_PSNAP_INSTALL => install(client, &d, text),
            LX_PSNAP_FILL => pending(|p| match p.get_mut(&client) {
                Some(slot) => {
                    slot.1 = Some(text);
                    0
                }
                None => EINVAL,
            }),
            _ => EINVAL,
        }
    }

    // wave11 GP begin
    /// `LX_PSNAP_IDENT`: the identity, mode and shown path of thread `client`'s descriptor
    /// `fd`, written to lx-proc's `io`.
    /// w26-k: `pool_too` (`ident[1]` 1): a working directory or descriptor of the pool
    /// answers 1 with mode 0 and the path the kernel keeps for it (lx-proc names a /proc
    /// mounted below it so: runc's re-open of `<rootfs>/proc` checks the path).
    fn ident_of(client: u64, fd: u64, pool_too: bool, io: u64) -> i64 {
        let Some(fds) = crate::task::SCHEDULER.lock().with_task_mut(TaskId(client), |t| t.fds.clone()) else { return ESRCH };
        // wave13 GKW: AT_FDCWD: a working directory under /proc (by its path)
        if fd as i32 == -100 {
            let cwd = fds.lock().cwd_path.clone();
            if !crate::lx::fileh::pseudo_path(&cwd) {
                if pool_too {
                    let r = ident_out(io, [0; 4], 0, &cwd);
                    return if r < 0 { r } else { 1 };
                }
                return ENOTDIR;
            }
            return ident_out(io, [0; 4], 0o040000, &cwd);
        }
        let dev = match fds.lock().get(fd as i32 as usize) {
            Some(FileDescriptor::Device(d)) if (fd as i32) >= 0 => d.clone(),
            Some(FileDescriptor::Vnode(f)) if pool_too && (fd as i32) >= 0 => {
                let p = f.lock().path.clone();
                let r = ident_out(io, [0; 4], 0, &p);
                return if r < 0 { r } else { 1 };
            }
            Some(_) => return ENOTDIR,
            None => return EBADF,
        };
        let Some((ident, mode, name)) = dev.proc_ident() else { return ENOTDIR };
        ident_out(io, ident, mode, &name)
    }

    /// Writes an identity, mode and shown path to lx-proc's `io`.
    fn ident_out(io: u64, ident: [u64; 4], mode: u32, name: &str) -> i64 {
        let mut d = LxSnapIo::EMPTY;
        d.ident = ident;
        d.mode = mode;
        let n = name.len().min(LX_OBJ_NAME_MAX);
        d.name[..n].copy_from_slice(&name.as_bytes()[..n]);
        d.name_len = n as u32;
        // SAFETY: a plain repr(C) struct of integers
        let raw = unsafe { core::slice::from_raw_parts(&d as *const LxSnapIo as *const u8, core::mem::size_of::<LxSnapIo>()) };
        match crate::compat::linux::vfs::copy_out(io, raw) {
            Ok(()) => 0,
            Err(_) => EFAULT,
        }
    }
    // wave11 GP end

    /// wave13 GKW: the inode a working directory under `/proc` has in a descriptor table (not
    /// a pool object: relative calls from it go to lx-proc, `fileh`).
    pub use crate::lx::fileh::PROC_CWD;

    /// The rights of thread `client` (a request's caller), kept with its snapshots.
    fn opener(client: u64) -> Option<Opener> {
        let (tgid, euid, egid, caps, in_userns) = crate::task::SCHEDULER
            .lock()
            .with_task_mut(TaskId(client), |t| (t.tgid, t.euid, t.egid, if t.caps.in_userns { 0 } else { t.caps.effective }, t.caps.in_userns))?;
        let (view, ipc_ns) = {
            let procs = crate::compat::linux::proc::PROCS.lock();
            (crate::lx::procview::ProcView::of(&*procs, tgid), procs.get(&tgid).map_or(0, |p| p.ns.ipc))
        };
        Some(Opener { tgid, euid, egid, caps, view, in_userns, ipc_ns })
    }

    /// Installs a snapshot descriptor with `text` in thread `client`'s table.
    fn install(client: u64, d: &LxSnapIo, text: Vec<u8>) -> i64 {
        let Some(opener) = opener(client) else { return ESRCH };
        let Some(fds) = crate::task::SCHEDULER.lock().with_task_mut(TaskId(client), |t| t.fds.clone()) else { return ESRCH };
        if let Err(e) = charge(opener.euid, text.len()) {
            return e;
        }
        // (from here the snapshot's Drop gives the bytes back)
        let snap = Arc::new(ProcSnap {
            inner: Mutex::new(Text { text, pos: 0, stale: false }),
            ident: d.ident,
            opener,
            mode: d.mode,
            uid: d.uid,
            gid: d.gid,
            ino: d.ino,
            dev: d.dev,
            size: d.size,
            name: String::from_utf8_lossy(&d.name[..d.name_len as usize]).into_owned(),
            nonblock: AtomicBool::new(d.flags & O_NONBLOCK != 0),
            acc: d.flags & 3,
            wkind: (d.flags >> crate::ipc::protocol::LX_PSNAP_W_SHIFT) & 0xF, // wave13 GKW (w26-k: four bits, kind 8)
            // wave16 GM
            mounts_seen: is_mount_table(&String::from_utf8_lossy(&d.name[..d.name_len as usize])).then(|| core::sync::atomic::AtomicU64::new(mount_events())),
        });
        let dev: Arc<dyn CharDevice> = snap;
        let r = {
            let limit = crate::compat::linux::limits::nofile_of(client); // w31-q: the client's limit
            let mut t = fds.lock();
            match t.alloc_fd_limit(FileDescriptor::Device(dev), limit) {
                Ok(fd) => {
                    t.set_cloexec(fd, d.flags & O_CLOEXEC != 0);
                    Ok(fd)
                }
                Err(_) => Err(EMFILE),
            }
        };
        match r {
            Ok(fd) => {
                // (remembered in case the answer is lost in a restart, as server objects)
                crate::lx::restart::installed(client, fd as i32);
                fd as i64
            }
            Err(e) => e,
        }
    }
}
