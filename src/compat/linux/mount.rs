//! # Mounts and mount namespaces
//!
//! The initial mount namespace is Hydra's fixed layout: the pool, with `/proc`, `/dev/pts`
//! and `/sys/fs/cgroup` served by name ([`super::fs::match_pseudo_path`]). A process that
//! creates a new mount namespace (`unshare`/`clone` with `CLONE_NEWNS`) gets a mount table
//! of its own, starting with its root and the standard pseudo file systems, and can change
//! it with `mount`, `umount2` and `pivot_root`:
//!
//! - **Bind mounts** (`MS_BIND`, with `MS_REC` the submounts too) and **tmpfs** (a fresh
//!   hidden directory of the pool, removed when its last mount goes) are trees of the pool:
//!   path lookups go through the mount table in the file server ([`ZfsServer::resolve_mnt`]),
//!   so symbolic links and `..` cross mounts as on Linux.
//! - **proc, devpts, cgroup2, mqueue** mounts are recorded (and listed); their files are
//!   served by name, so they appear where Linux puts them (`/proc`, `/dev/pts`, ...).
//!   **sysfs** and **devtmpfs** are binds of the system's `/sys` and `/dev`.
//! - Per-mount `MS_RDONLY` (`EROFS` for writes), `MS_NOEXEC` and `MS_NOSUID` are enforced;
//!   `MS_REMOUNT` changes them; `MS_MOVE` moves a mount; `pivot_root` swaps the root.
//! - Propagation flags (`MS_SHARED`, `MS_PRIVATE`, `MS_SLAVE`, `MS_UNBINDABLE`) are accepted
//!   and listed, but mounts never propagate between namespaces (as if all were private).
//!
//! - **The new mount API** (`fsopen`, `fsconfig`, `fsmount`, `open_tree`, `move_mount`,
//!   `fspick`, `mount_setattr`) builds the same mounts through [`mount_core`]: a context
//!   collects the type, source and options, `fsmount` and `open_tree` with
//!   `OPEN_TREE_CLONE` give a detached mount that `move_mount` attaches (it is made then),
//!   and `mount_setattr` changes per-mount flags and propagation (also before attaching).
//!
//! Not yet: overlayfs and other file system types, id-mapped mounts.

use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use spin::Mutex;

use crate::fs::ZfsClient;

const EPERM: i64 = -1;
const EACCES: i64 = -13; // w27-c review 1
const EBUSY: i64 = -16;
const ENOTDIR: i64 = -20;
const ENOENT: i64 = -2; // w26-k
const EINVAL: i64 = -22;
const EROFS: i64 = -30;
const ENODEV: i64 = -19;
const EFAULT: i64 = -14;

const MS_RDONLY: u64 = 1;
const MS_NOSUID: u64 = 2;
const MS_NODEV: u64 = 4;
const MS_NOEXEC: u64 = 8;
const MS_REMOUNT: u64 = 32;
const MS_NOSYMFOLLOW: u64 = 256;
const MS_NOATIME: u64 = 1024;
const MS_NODIRATIME: u64 = 2048;
const MS_BIND: u64 = 4096;
const MS_MOVE: u64 = 8192;
const MS_REC: u64 = 16384;
const MS_UNBINDABLE: u64 = 1 << 17;
const MS_PRIVATE: u64 = 1 << 18;
const MS_SLAVE: u64 = 1 << 19;
const MS_SHARED: u64 = 1 << 20;
const MS_RELATIME: u64 = 1 << 21;
/// The flags kept per mount.
const PER_MOUNT: u64 = MS_RDONLY | MS_NOSUID | MS_NODEV | MS_NOEXEC | MS_NOSYMFOLLOW | MS_NOATIME | MS_NODIRATIME | MS_RELATIME;
const PROPAGATION: u64 = MS_UNBINDABLE | MS_PRIVATE | MS_SLAVE | MS_SHARED;

const MNT_DETACH: u64 = 2;
const UMOUNT_NOFOLLOW: u64 = 8;

/// `CAP_SYS_ADMIN`, needed in the caller's user namespace.
const CAP_SYS_ADMIN: u64 = 1 << 21;
/// Hidden pool directory holding the trees of tmpfs mounts.
const TMPFS_DIR: &[u8] = b".hydra-tmpfs";

/// What a mount is.
#[derive(Clone, PartialEq)]
enum Kind {
    /// A tree of the pool: a bind mount, the namespace root or a tmpfs (with its backing id).
    Tree { tmpfs: Option<u32> },
    /// A file system served by name (proc, devpts, cgroup2, mqueue): listed only.
    Named,
}

/// One mount.
#[derive(Clone)]
struct Mount {
    /// Mount ID (`mountinfo`).
    id: u32,
    /// Index of the parent mount in the table, 1-based (0: none, the root).
    parent: usize,
    /// Directory mounted on (in the parent's tree).
    mountpoint: u64,
    /// Root of the mounted tree.
    root: u64,
    kind: Kind,
    flags: u64,
    propagation: u64,
    fstype: String,
    source: String,
    /// Mount point path in the namespace (from its root).
    path: String,
    /// For a named mount: the path Hydra serves its files at (`/proc` for proc, `/dev/null`
    /// for a bind of that device...); `None` when it is shown where it is.
    serves: Option<String>,
}

/// A mount namespace's table. Slots are never reused (mount indices stay valid).
struct MountNs {
    mounts: Vec<Option<Mount>>,
    /// The root mount (1-based).
    root: usize,
    /// The system root (`/` of the initial namespace as this namespace's first process saw
    /// it), for sysfs and devtmpfs mounts.
    system_root: u64,
}

impl MountNs {
    fn get(&self, i: usize) -> Option<&Mount> {
        self.mounts.get(i.wrapping_sub(1)).and_then(|m| m.as_ref())
    }

    /// `(mountpoint, root, parent)` for every tree mount, by index (named ones are holes).
    fn server_list(&self) -> Vec<(u64, u64, usize)> {
        self.mounts
            .iter()
            .map(|m| match m {
                Some(m) if m.kind != Kind::Named => (m.mountpoint, m.root, m.parent),
                _ => (u64::MAX, u64::MAX, usize::MAX),
            })
            .collect()
    }

    fn push(&mut self, m: Mount) -> usize {
        self.mounts.push(Some(m));
        self.mounts.len()
    }

    /// Indices of `i` and every mount below it.
    fn subtree(&self, i: usize) -> Vec<usize> {
        let mut out = alloc::vec![i];
        let mut k = 0;
        while k < out.len() {
            let p = out[k];
            for (j, m) in self.mounts.iter().enumerate() {
                if m.as_ref().is_some_and(|m| m.parent == p) && !out.contains(&(j + 1)) {
                    out.push(j + 1);
                }
            }
            k += 1;
        }
        out
    }
}

/// Holds (`take`) or lets go of the pool objects at the roots of tree mounts: a mounted
/// file stays alive while mounted even after it is deleted and closed (bubblewrap binds
/// such files), as on Linux. Called outside the table locks (it talks to the file server).
fn hold_roots(roots: &[u64], take: bool) {
    for &r in roots {
        if r != 0 && r != u64::MAX {
            if take {
                ZfsClient::open_ref(r);
            } else {
                ZfsClient::release(r);
            }
        }
    }
}

/// The roots of the tree mounts of a table.
fn tree_roots<'a>(mounts: impl Iterator<Item = &'a Mount>) -> Vec<u64> {
    mounts.filter(|m| matches!(m.kind, Kind::Tree { .. })).map(|m| m.root).collect()
}

/// Mount namespaces by namespace id ([`super::ns::Ns::mnt`]).
static NAMESPACES: Mutex<BTreeMap<u64, Arc<Mutex<MountNs>>>> = Mutex::new(BTreeMap::new());
static NEXT_ID: AtomicU32 = AtomicU32::new(100);
static NEXT_TMPFS: AtomicU32 = AtomicU32::new(1);
/// The tmpfs directory has been emptied of a previous boot's trees.
static TMPFS_CLEAN: AtomicBool = AtomicBool::new(false);
/// Per thread: the mount the next lookup starts in (`base_dir`), and the mount and table
/// of the last one, for the write, exec and statfs checks.
static NOTES: Mutex<BTreeMap<u64, (usize, usize, u64)>> = Mutex::new(BTreeMap::new());

fn new_id() -> u32 {
    NEXT_ID.fetch_add(1, Ordering::Relaxed)
}

fn tid() -> u64 {
    super::proc::current_ids().0
}

/// The calling process's mount namespace id (0: the initial one).
fn current_ns_id() -> u64 {
    let (tid, pid) = super::proc::current_ids();
    // w26-k (review 1): a thread's own (`ns::thread_mnt`)
    if let Ok(Some((ns, _, _))) = super::ns::thread_mnt(tid, true) {
        return ns;
    }
    super::proc::PROCS.lock().get(&pid).map_or(0, |p| p.ns.mnt)
}

fn table(id: u64) -> Option<Arc<Mutex<MountNs>>> {
    NAMESPACES.lock().get(&id).cloned()
}

/// w26-k: the pool node of `served` (a path Hydra serves a named file system at, as
/// [`canonical`] made it) in the system tree of the caller's mount namespace; `None` in the
/// initial one or when there is none. An open of a devpts mounted below a container's /dev
/// tmpfs (runc's re-open of `<rootfs>/dev/pts`) walked the tmpfs, which the kernel's walk
/// does not see, and failed with ENOENT.
pub fn served_node(served: &str) -> Option<u64> {
    let id = current_ns_id();
    if id == 0 {
        return None;
    }
    let system_root = table(id)?.lock().system_root;
    ZfsClient::resolve_in(system_root, system_root, served.as_bytes(), true).ok()
}

// (wave13 GKW: lookups in another process's root are the file service's: `lx::magic`)

/// The base mount noted for this thread's next lookup.
pub fn noted_base() -> usize {
    NOTES.lock().get(&tid()).map_or(0, |n| n.0)
}

/// Records the mount a lookup from a directory descriptor (or the working directory)
/// starts in.
pub fn note_base(mnt: usize) {
    NOTES.lock().entry(tid()).or_insert((0, 0, 0)).0 = mnt;
}

/// The mount of the last lookup of the calling thread (for a new descriptor, `chdir`).
pub fn last_mount() -> usize {
    NOTES.lock().get(&tid()).map_or(0, |n| n.1)
}

/// Forgets a thread's notes (it exited).
pub fn forget_thread(tid: u64) {
    NOTES.lock().remove(&tid);
}

/// Resolves `path` from `base` through the caller's mount table, if it has one.
///
/// # Returns
/// `None` in the initial namespace (the caller resolves as before), otherwise the result.
pub fn resolve(base: u64, path: &[u8], follow: bool) -> Option<Result<u64, i64>> {
    let id = current_ns_id();
    if id == 0 {
        return None;
    }
    let ns = table(id)?;
    let (root, root_mnt, cwd, cwd_mnt) = crate::task::with_current_fds_mut(|f| (f.root_ino, f.root_mnt, f.cwd_ino, f.cwd_mnt));
    let (list, ns_root) = {
        let t = ns.lock();
        (t.server_list(), t.get(t.root).map_or(0, |m| m.root))
    };
    let root = if root == 0 { ns_root } else { root };
    let root_mnt = if root_mnt == 0 { ns.lock().root } else { root_mnt };
    let noted = NOTES.lock().get(&tid()).map_or(0, |n| n.0);
    let base_mnt = if base == 0 || base == root {
        root_mnt
    } else if base == cwd && cwd_mnt != 0 {
        cwd_mnt
    } else {
        noted
    };
    let base = if base == 0 { root } else { base };
    let r = crate::fs::zfs::with_server(|s| s.resolve_mnt(root, root_mnt, base, base_mnt, path, follow, &list));
    Some(r.map(|(ino, mnt)| {
        NOTES.lock().insert(tid(), (0, mnt, id));
        ino
    }))
}

/// Resolves the parent directory of `path` through the caller's mount table, if it has one.
///
/// # Returns
/// `None` in the initial namespace, otherwise `(parent, name)` or an errno.
pub fn resolve_parent(base: u64, path: &[u8]) -> Option<Result<(u64, Vec<u8>), i64>> {
    if current_ns_id() == 0 {
        return None;
    }
    let mut end = path.len();
    while end > 1 && path[end - 1] == b'/' {
        end -= 1;
    }
    let trimmed = &path[..end];
    let (dir, name) = match trimmed.iter().rposition(|&c| c == b'/') {
        Some(i) => (&trimmed[..i.max(1)], &trimmed[i + 1..]),
        None => (&b"."[..], trimmed),
    };
    if name.is_empty() || name == b"/" || name == b"." || name == b".." {
        return Some(Err(-17)); // EEXIST, as the file server answers
    }
    Some(resolve(base, dir, true)?.map(|ino| (ino, name.to_vec())))
}

/// The flags of the mount the calling thread's last lookup ended in.
fn last_flags() -> u64 {
    let Some((_, mnt, id)) = NOTES.lock().get(&tid()).copied() else { return 0 };
    if id == 0 || id != current_ns_id() {
        return 0;
    }
    table(id).and_then(|t| t.lock().get(mnt).map(|m| m.flags)).unwrap_or(0)
}

/// wave10 GV2 (review 1): whether the last lookup ended in a `nodev` mount of the caller's
/// namespace (a device node there does not open).
pub fn last_nodev() -> bool {
    last_flags() & MS_NODEV != 0
}

/// `0`, or `-EROFS` if the last lookup ended in a read-only mount (call after resolving
/// what a write changes).
pub fn check_write() -> i64 {
    if last_flags() & MS_RDONLY != 0 { EROFS } else { 0 }
}

// wave9 G6b-1 begin
/// `(noexec, nosuid)` of the mount that holds absolute path `abs` (as the caller sees it)
/// in the caller's own mount namespace, by the longest mount path that is a prefix of it
/// (`execve` when the lookup was the services': the kernel's last-lookup note is not about
/// the program then). The initial namespace: `(false, false)`.
pub fn exec_flags_of_path(abs: &str) -> (bool, bool) {
    let id = current_ns_id();
    if id == 0 {
        // wave10 GV2 (review 1): the initial namespace's FUSE mounts (fusermount3 mounts them
        // nosuid,nodev for users)
        let f = super::fuse::ns0_flags_for_path(abs);
        return (f & MS_NOEXEC != 0, f & MS_NOSUID != 0);
    }
    let Some(t) = table(id) else { return (false, false) };
    let t = t.lock();
    let mut best: Option<(usize, u64)> = None;
    for m in t.mounts.iter().flatten() {
        let p = m.path.trim_end_matches('/');
        let inside = abs == p || abs.strip_prefix(p).is_some_and(|r| r.starts_with('/')) || p.is_empty();
        if inside && best.map_or(true, |(l, _)| p.len() >= l) {
            best = Some((p.len(), m.flags));
        }
    }
    let f = best.map_or(0, |b| b.1);
    (f & MS_NOEXEC != 0, f & MS_NOSUID != 0)
}
// wave9 G6b-1 end

/// `(noexec, nosuid)` of the mount the last lookup ended in (for `execve`).
pub fn exec_flags() -> (bool, bool) {
    let f = last_flags();
    (f & MS_NOEXEC != 0, f & MS_NOSUID != 0)
}

/// Whether the last lookup ended in a tmpfs (for `statfs`).
pub fn last_is_tmpfs() -> bool {
    let Some((_, mnt, id)) = NOTES.lock().get(&tid()).copied() else { return false };
    // (as last_flags: a note from another namespace than the caller's now says nothing)
    id != 0 && id == current_ns_id() && table(id).and_then(|t| t.lock().get(mnt).map(|m| matches!(m.kind, Kind::Tree { tmpfs: Some(_) }))).unwrap_or(false)
}

// wave10 GV1 begin
/// The tmpfs id of mount `mnt` of namespace `ns`, if it is a tmpfs (vfs-server made a file
/// there: `LX_TMEM_MNT`, `LX_TMEM_CREATED`).
pub fn tmpfs_of(ns: u64, mnt: usize) -> Option<u32> {
    if ns == 0 {
        return None;
    }
    table(ns).and_then(|t| t.lock().get(mnt).and_then(|m| if let Kind::Tree { tmpfs: Some(n) } = m.kind { Some(n) } else { None }))
}
// wave10 GV1 end

// wave9 GM begin
/// The tmpfs id of the mount the calling thread's last lookup ended in, if a tmpfs (where a
/// file the kernel makes keeps its data in memory: `fs::tmem`).
pub fn last_tmpfs() -> Option<u32> {
    let (_, mnt, id) = NOTES.lock().get(&tid()).copied()?;
    if id == 0 || id != current_ns_id() {
        return None;
    }
    table(id).and_then(|t| t.lock().get(mnt).and_then(|m| if let Kind::Tree { tmpfs: Some(n) } = m.kind { Some(n) } else { None }))
}
// wave9 GM end

/// Where Hydra serves the files of a named file system type.
fn serves_of(fstype: &str) -> Option<&'static str> {
    match fstype {
        "proc" => Some("/proc"),
        "devpts" => Some("/dev/pts"),
        "cgroup2" | "cgroup" => Some("/sys/fs/cgroup"),
        _ => None,
    }
}

/// The standard table of a new namespace made from the initial one: the caller's root and
/// the file systems Hydra serves, listed where they are.
fn initial_table(root: u64) -> MountNs {
    let lookup = |p: &[u8]| ZfsClient::resolve_in(root, root, p, true).unwrap_or(0);
    let mut ns = MountNs { mounts: Vec::new(), root: 1, system_root: root };
    ns.push(Mount {
        id: new_id(),
        parent: 0,
        mountpoint: 0,
        root,
        kind: Kind::Tree { tmpfs: None },
        flags: MS_RELATIME,
        propagation: MS_SHARED,
        fstype: String::from("zfs"),
        source: String::from("hydrapool/root"),
        path: String::from("/"),
        serves: None,
    });
    for (path, fstype, source, parent) in [
        ("/proc", "proc", "proc", 1),
        ("/sys", "sysfs", "sysfs", 1),
        ("/sys/fs/cgroup", "cgroup2", "cgroup2", 3),
        ("/dev", "devtmpfs", "udev", 1),
        ("/dev/pts", "devpts", "devpts", 5),
        ("/run", "tmpfs", "tmpfs", 1),
    ] {
        let mountpoint = lookup(path.as_bytes());
        ns.push(Mount {
            id: new_id(),
            parent,
            mountpoint,
            // wave11 GF: the pool's `/dev` (its devices are pool nodes since wave 10): the
            // file service walks it wherever a pivot_root puts it (`vfs_mount`)
            // (review 4: and the system's devpts is told from a sandbox's own: root not 0)
            root: if fstype == "devtmpfs" || fstype == "devpts" { mountpoint.max(1) } else { 0 },
            kind: Kind::Named,
            flags: MS_NOSUID | MS_NOEXEC | MS_RELATIME,
            propagation: MS_SHARED,
            fstype: String::from(fstype),
            source: String::from(source),
            path: String::from(path),
            serves: serves_of(fstype).map(String::from),
        });
    }
    // The initial namespace's FUSE mounts
    for m in super::fuse::ns0_snapshot() {
        ns.push(Mount {
            id: new_id(),
            parent: 1,
            mountpoint: m.mountpoint,
            root: m.root,
            kind: Kind::Tree { tmpfs: None },
            flags: MS_NOSUID | MS_NODEV | MS_RELATIME,
            propagation: MS_SHARED,
            fstype: m.fstype,
            source: m.source,
            path: m.path,
            serves: None,
        });
    }
    ns
}

/// Gives the calling process's new mount namespace `new_id` a copy of namespace `from`'s
/// table (or the standard table if `from` is the initial namespace), and points the
/// process's root and working directory at its mounts.
///
/// # Arguments
/// * `from` - The namespace being copied.
/// * `ns_id` - The new namespace's id.
/// * `fds` - The descriptor table (root, working directory) of the process moving.
pub fn copy_ns(from: u64, ns_id: u64, fds: &crate::fs::SharedFdTable) {
    let (root, cwd) = {
        let f = fds.lock();
        (f.root_ino, f.cwd_ino)
    };
    let root = if root == 0 { ZfsClient::root_ino() } else { root };
    let root_mnt = copy_table(from, ns_id, root);
    let mut f = fds.lock();
    if from == 0 {
        f.root_mnt = root_mnt;
        if cwd == 0 || cwd == root {
            f.cwd_mnt = root_mnt;
        }
    }
}

/// w27-c: `unshare(CLONE_NEWNS)` by a thread with a file system state of its own: the table
/// of namespace `from` copied as `ns_id`, the process's descriptor table `fds` unchanged.
/// Returns the thread's root in the copy `(inode, mount)`.
pub fn copy_ns_for_thread(from: u64, ns_id: u64, fds: &crate::fs::SharedFdTable) -> (u64, usize) {
    let (root, root_mnt) = {
        let f = fds.lock();
        (f.root_ino, f.root_mnt)
    };
    let root = if root == 0 { ZfsClient::root_ino() } else { root };
    let top = copy_table(from, ns_id, root);
    // (the copy keeps the mounts' places; from the initial namespace the root is the copy's)
    (root, if from == 0 || root_mnt == 0 { top } else { root_mnt })
}

/// The table of namespace `from` copied as `ns_id` (`root`: the root inode for a first table
/// made from the initial layout). Returns the copy's root mount.
fn copy_table(from: u64, ns_id: u64, root: u64) -> usize {
    let copy = match table(from) {
        Some(t) => {
            let t = t.lock();
            MountNs {
                mounts: t.mounts.iter().map(|m| m.clone().map(|mut m| {
                    m.id = new_id();
                    m
                })).collect(),
                root: t.root,
                system_root: t.system_root,
            }
        }
        None => initial_table(root),
    };
    let root_mnt = copy.root;
    let held = tree_roots(copy.mounts.iter().flatten());
    NAMESPACES.lock().insert(ns_id, Arc::new(Mutex::new(copy)));
    bump(ns_id); // wave7 G7-7
    hold_roots(&held, true);
    root_mnt
}

/// Drops the tables of namespaces no live process uses, and the tmpfs trees only they held.
fn collect() {
    // (review 2: and those a thread of its own is in, `ns::thread_mnt`)
    let live: Vec<u64> = super::ns::live_mntns();
    let dead: Vec<Arc<Mutex<MountNs>>> = {
        let mut all = NAMESPACES.lock();
        let ids: Vec<u64> = all.keys().copied().filter(|id| !live.contains(id)).collect();
        ids.into_iter().filter_map(|id| all.remove(&id)).collect()
    };
    forget_gens(); // wave7 G7-7
    for ns in dead {
        let held = tree_roots(ns.lock().mounts.iter().flatten());
        hold_roots(&held, false);
        let ids: Vec<u32> = ns.lock().mounts.iter().flatten().filter_map(|m| match m.kind {
            Kind::Tree { tmpfs: Some(t) } => Some(t),
            _ => None,
        }).collect();
        for t in ids {
            release_tmpfs(t);
        }
    }
    pins_sweep_all(); // w26-k
}

/// Whether any namespace still has a mount of tmpfs `t`.
fn tmpfs_in_use(t: u32) -> bool {
    NAMESPACES.lock().values().any(|ns| ns.lock().mounts.iter().flatten().any(|m| m.kind == Kind::Tree { tmpfs: Some(t) }))
}

/// The pool directory holding tmpfs trees (made, and emptied of a previous boot's, on
/// first use).
fn tmpfs_dir() -> Result<u64, i64> {
    crate::fs::zfs::with_server(|s| {
        let root = s.root_obj();
        let dir = match s.lookup(root, TMPFS_DIR) {
            Ok(d) => d,
            Err(_) => s.mkdir(root, TMPFS_DIR, 0o700, 0, 0)?,
        };
        if !TMPFS_CLEAN.swap(true, Ordering::AcqRel) {
            let _ = remove_contents(s, dir, 0);
        }
        Ok(dir)
    })
}

/// Deletes everything in directory `dir` (depth-limited).
fn remove_contents(s: &mut crate::fs::zfs::ZfsServer, dir: u64, depth: u32) -> Result<(), i64> {
    if depth > 64 {
        return Ok(());
    }
    loop {
        let batch = s.readdir(dir, 2, 64)?;
        let entries: Vec<_> = batch.into_iter().filter(|e| e.name != b"." && e.name != b"..").collect();
        if entries.is_empty() {
            return Ok(());
        }
        for e in entries {
            if e.dtype == 4 {
                remove_contents(s, e.ino, depth + 1)?;
                s.rmdir(dir, &e.name)?;
            } else {
                s.unlink(dir, &e.name)?;
            }
        }
    }
}

/// Removes tmpfs `t`'s tree once no mount uses it.
fn release_tmpfs(t: u32) {
    if tmpfs_in_use(t) {
        return;
    }
    let name = alloc::format!("{}", t);
    let _ = crate::fs::zfs::with_server(|s| {
        let parent = s.lookup(s.root_obj(), TMPFS_DIR)?;
        let dir = s.lookup(parent, name.as_bytes())?;
        remove_contents(s, dir, 0)?;
        s.rmdir(parent, name.as_bytes())
    });
    crate::fs::tmem::drop_instance(t); // wave9 GM
}

/// Parses `mode=`, `uid=` and `gid=` from tmpfs mount data. The root belongs to the
/// mounting process unless they say otherwise, as on Linux.
fn tmpfs_options(data: Option<&str>) -> (u32, u32, u32) {
    let (euid, egid) = crate::task::with_current_task_mut(|t| (t.euid, t.egid)).unwrap_or((0, 0));
    let (mut mode, mut uid, mut gid) = (0o1777, euid, egid);
    if let Some(raw) = data {
        for opt in raw.split(',') {
            if let Some(v) = opt.strip_prefix("mode=") {
                mode = u32::from_str_radix(v, 8).unwrap_or(mode) & 0o7777;
            } else if let Some(v) = opt.strip_prefix("uid=") {
                uid = v.parse().unwrap_or(uid);
            } else if let Some(v) = opt.strip_prefix("gid=") {
                gid = v.parse().unwrap_or(gid);
            }
        }
    }
    (mode, uid, gid)
}

/// The absolute path (in the caller's view) and resolved `(inode, mount)` of a user path.
/// `/proc/self/fd/N` names what descriptor N is open on.
fn locate(ptr: u64, follow: bool) -> Result<(String, u64, usize), i64> {
    locate_in(-100, &super::vfs::user_path(ptr)?, follow)
}

/// [`locate`] for `path` relative to `dirfd`; an empty path names what `dirfd` is open on.
fn locate_in(dirfd: i64, path: &[u8], follow: bool) -> Result<(String, u64, usize), i64> {
    if path.is_empty() {
        let (ino, p) = super::vfs::base_dir(dirfd, b"x")?;
        return Ok((normalize(&p), ino, last_mount()));
    }
    let path = path.to_vec();
    let (base, base_path) = super::vfs::base_dir(dirfd, &path)?;
    let abs = normalize(&super::vfs::join_path_raw(&base_path, &path));
    if let Some((ino, mnt, p)) = super::vfs::magic_fd_target(&super::vfs::join_path(&base_path, &path)) {
        return Ok((normalize(&p), ino, mnt));
    }
    let ino = super::vfs::resolve(base, &path, follow)?;
    Ok((abs, ino, last_mount()))
}

/// The path Hydra serves a bind mount's source at, when it is a file served by name (such
/// as `/dev/null`, given by path or by an open `/proc/self/fd/N`).
fn served_source_in(dirfd: i64, path: &[u8]) -> Option<(String, bool)> {
    let (_, base_path) = super::vfs::base_dir(dirfd, path).ok()?;
    let abs = super::vfs::join_path(&base_path, path);
    // (w26-k review 1: whether the path is the kernel's, a descriptor's, or as written)
    let (abs, kernel_made) = match super::vfs::open_file_path(&abs) {
        Some(p) => (p, true),
        None => (abs, false),
    };
    super::vfs::served_by_name(&abs).then_some((abs, kernel_made))
}

// wave17 GB begin
/// Whether directory `ino` is a mount point in the caller's mount namespace: `rmdir`,
/// `unlink` and `rename` of it (or over it) fail with `EBUSY`, as Linux's
/// `is_local_mountpoint` (before, the pool's directory went and the mount stayed on a name
/// nobody could unmount any more). The initial namespace's mounts are its FUSE mounts and
/// the fixed layout's (`/proc`, `/sys`, `/sys/fs/cgroup`, `/dev`, `/dev/pts`, `/run`); a
/// mount that went (also `umount -l`: its record goes at once) leaves its directory free.
pub fn is_local_mountpoint(ino: u64) -> bool {
    if ino == 0 {
        return false;
    }
    let id = current_ns_id();
    if id == 0 {
        return super::fuse::ns0_is_mountpoint(ino) || is_fixed_mountpoint(ino);
    }
    let Some(t) = table(id) else { return false };
    let t = t.lock();
    t.mounts.iter().flatten().any(|m| m.parent != 0 && m.mountpoint == ino)
}

/// wave17 GB: the block device (as `stat` encodes it) of FUSE connection `conn` mounted as
/// `fuseblk` in some namespace other than the initial one (0: none).
pub fn fuse_blk_dev(conn: u16) -> u64 {
    let tables: Vec<Arc<Mutex<MountNs>>> = NAMESPACES.lock().values().cloned().collect();
    for t in tables {
        let t = t.lock();
        if let Some(m) = t.mounts.iter().flatten().find(|m| super::fuse::is_fuse(m.root) && super::fuse::conn_of(m.root) == conn) {
            return super::fuse::blk_dev(&m.fstype, &m.source);
        }
    }
    0
}

/// Whether `ino` is the pool directory of one of the initial namespace's fixed mounts
/// (each looked up until found, then kept: the layout never changes, and none of them can
/// go; review 2: a lookup that failed early, before the tree was there, is tried again).
fn is_fixed_mountpoint(ino: u64) -> bool {
    use core::sync::atomic::AtomicU64;
    const PATHS: [&str; 6] = ["/proc", "/sys", "/sys/fs/cgroup", "/dev", "/dev/pts", "/run"];
    static FIXED: [AtomicU64; 6] = [const { AtomicU64::new(0) }; 6];
    PATHS.iter().zip(FIXED.iter()).any(|(p, f)| {
        let mut v = f.load(Ordering::Relaxed);
        if v == 0 {
            v = ZfsClient::lookup(p).map_or(0, |r| r.0);
            f.store(v, Ordering::Relaxed);
        }
        v != 0 && v == ino
    })
}
// wave17 GB end

/// Whether `raw` (a path as the caller wrote it) is the mount point of a named mount: the
/// mounted object is there itself, so it is not a link even when it shows a `/proc` link.
pub fn is_named_mountpoint(raw: &str) -> bool {
    let id = current_ns_id();
    if id == 0 {
        return false;
    }
    let Some(t) = table(id) else { return false };
    let t = t.lock();
    t.mounts.iter().flatten().any(|m| m.kind == Kind::Named && m.path == raw)
}

/// [`locate`] for a mount point that may be a named file system's (served by name, with no
/// directory in the pool): when the path does not resolve, inode and mount are 0.
fn locate_mountpoint(ptr: u64, follow: bool) -> Result<(String, u64, usize), i64> {
    locate_mountpoint_in(-100, &super::vfs::user_path(ptr)?, follow)
}

/// [`locate_mountpoint`] for `path` relative to `dirfd`.
fn locate_mountpoint_in(dirfd: i64, path: &[u8], follow: bool) -> Result<(String, u64, usize), i64> {
    match locate_in(dirfd, path, follow) {
        Ok(v) => Ok(v),
        Err(e) if e == -2 || e == -20 => {
            let (_, base_path) = super::vfs::base_dir(dirfd, path)?;
            Ok((normalize(&super::vfs::join_path_raw(&base_path, path)), 0, 0))
        }
        Err(e) => Err(e),
    }
}

/// The path Hydra serves `abs` by when a named mount of the caller's mount namespace (a
/// proc, devpts or cgroup2 mount, or a bind of a device Hydra serves by name) holds it, or a
/// devtmpfs mount holds one of those devices, somewhere else than where Hydra serves it.
///
/// # Returns
/// `None` when nothing changes (the initial namespace, or no such mount above `abs`).
pub fn canonical(abs: &str) -> Option<String> {
    let id = current_ns_id();
    if id == 0 {
        return None;
    }
    let t = table(id)?;
    let t = t.lock();
    // The deepest mount at or above the path (the latest on the same path): a mount on top
    // hides the named one beneath it
    let m = t
        .mounts
        .iter()
        .enumerate()
        .filter_map(|(i, m)| m.as_ref().map(|m| (i, m)))
        .filter(|(_, m)| rebase(abs, &m.path, "/").is_some())
        .max_by_key(|(i, m)| (m.path.len(), *i))
        .map(|(_, m)| m)?;
    if m.kind != Kind::Named {
        return None;
    }
    match (&m.serves, m.fstype.as_str()) {
        (Some(served), _) if *served != m.path => rebase(abs, &m.path, served),
        (None, "devtmpfs") if m.path != "/dev" => {
            // Only the devices Hydra serves by name; the others are files of the pool
            let candidate = rebase(abs, &m.path, "/dev")?;
            super::vfs::served_by_name(&candidate).then_some(candidate)
        }
        _ => None,
    }
}


/// Normalizes an absolute path lexically (`.`, `..`, repeated `/`).
fn normalize(p: &str) -> String {
    let mut parts: Vec<&str> = Vec::new();
    for c in p.split('/') {
        match c {
            "" | "." => {}
            ".." => {
                parts.pop();
            }
            c => parts.push(c),
        }
    }
    if parts.is_empty() { String::from("/") } else { alloc::format!("/{}", parts.join("/")) }
}

/// Paths below `prefix` (or `prefix` itself) rewritten under `to`.
fn rebase(path: &str, prefix: &str, to: &str) -> Option<String> {
    let rest = if prefix == "/" {
        path.trim_start_matches('/')
    } else if path == prefix {
        ""
    } else {
        path.strip_prefix(prefix)?.strip_prefix('/')?
    };
    Some(normalize(&alloc::format!("{}/{}", to, rest)))
}

/// The mount whose mount point `path` (resolved to `ino` in mount `mnt`) is: a tree mount
/// by its root, a named one (proc, devpts...) by its path.
fn mount_at(t: &MountNs, path: &str, ino: u64, mnt: usize) -> Option<usize> {
    if t.get(mnt).is_some_and(|m| m.root == ino) {
        return Some(mnt);
    }
    t.mounts.iter().rposition(|m| m.as_ref().is_some_and(|m| m.kind == Kind::Named && m.path == path)).map(|i| i + 1)
}

/// Whether the caller may change its mount namespace (`CAP_SYS_ADMIN`, in its user
/// namespace), and the namespace.
fn admin_ns() -> Result<Arc<Mutex<MountNs>>, i64> {
    let id = current_ns_id();
    // w29-a: in the user namespace that owns the mount namespace (or one above it): the
    // capabilities of a user namespace made after the mount namespace reach nothing in it
    if super::ns::caps_over(0, id) & CAP_SYS_ADMIN == 0 {
        return Err(EPERM);
    }
    // The initial namespace's layout is fixed
    if id == 0 {
        return Err(EPERM);
    }
    table(id).ok_or(EINVAL)
}

/// `mount(2)` of a FUSE file system (`fuse`, `fuse.<name>`; `fusermount3` mounts them for
/// users), in any namespace: `None` for other types.
fn fuse_mount(source: u64, target: u64, fstype: u64, flags: u64, data: u64) -> Option<i64> {
    let fs = String::from_utf8_lossy(&super::vfs::user_path(fstype).ok()?).into_owned();
    if !super::fuse::is_fuse_type(&fs) || flags & (MS_REMOUNT | MS_BIND | MS_MOVE) != 0 {
        return None;
    }
    // w29-a: over the caller's mount namespace (the initial one: real capabilities only)
    if super::ns::caps_over(0, current_ns_id()) & CAP_SYS_ADMIN == 0 {
        return Some(EPERM);
    }
    let (tpath, tino, tmnt) = match locate(target, true) {
        Ok(v) => v,
        Err(e) => return Some(e),
    };
    if !ZfsClient::getattr(tino).map(|a| a.is_dir()).unwrap_or(false) {
        return Some(ENOTDIR);
    }
    let data = if data != 0 { super::vfs::user_path(data).ok().map(|d| String::from_utf8_lossy(&d).into_owned()) } else { None };
    let Some(data) = data else { return Some(EINVAL) };
    let source = super::vfs::user_path(source).ok().map(|s| String::from_utf8_lossy(&s).into_owned()).unwrap_or_else(|| fs.clone());
    let id = current_ns_id();
    let root = match super::fuse::mount(&tpath, tino, &fs, &source, flags, &data, id == 0) {
        Ok(r) => r,
        Err(e) => return Some(e),
    };
    if id != 0 {
        let Some(ns) = table(id) else { return Some(EINVAL) };
        ns.lock().push(Mount {
            id: new_id(),
            parent: tmnt,
            mountpoint: tino,
            root,
            kind: Kind::Tree { tmpfs: None },
            flags: flags & PER_MOUNT,
            propagation: 0,
            fstype: fs,
            source,
            path: tpath,
            serves: None,
        });
    }
    Some(0)
}

// w27-c begin: overlayfs
/// The overlay's option parser (vfs-server's overlay logic, the same source).
#[allow(missing_docs, dead_code)]
#[path = "../../../userland/drivers/vfs-server/src/overlay.rs"]
mod overlay_rules;

/// `mount(2)` of an overlay (`overlay`) in a mount namespace of its own: the layers are pool
/// directories (`lowerdir=` top first, `upperdir=`, `workdir=`; relative to the working
/// directory), served by vfs-server's internal overlay daemon as a FUSE connection; `None`
/// for other types. The initial namespace's layout is fixed (vfs-server refuses it there).
fn overlay_mount(source: u64, target: u64, fstype: u64, flags: u64, data: u64) -> Option<i64> {
    let fs = super::vfs::user_path(fstype).ok()?;
    if fs != b"overlay" || flags & (MS_REMOUNT | MS_BIND | MS_MOVE) != 0 {
        return None;
    }
    // (review 1, O8: the system-wide capability, not one valid inside a user namespace only:
    // the overlay daemon works with the file service's rights and copies files up with their
    // owners and set-ID bits, which a user namespace's root must not get to place)
    let (admin, dac) = crate::task::with_current_task_mut(|t| (t.caps.has(CAP_SYS_ADMIN), t.caps.has(1 << 1))).unwrap_or((false, false));
    if !admin {
        return Some(EPERM);
    }
    let id = current_ns_id();
    if id == 0 {
        return Some(EPERM);
    }
    let (tpath, tino, tmnt) = match locate(target, true) {
        Ok(v) => v,
        Err(e) => return Some(e),
    };
    if !ZfsClient::getattr(tino).map(|a| a.is_dir()).unwrap_or(false) {
        return Some(ENOTDIR);
    }
    let data = if data != 0 { super::vfs::user_path(data).ok() } else { None };
    let Some(data) = data else { return Some(EINVAL) };
    let (lower, upper, work) = match overlay_rules::parse_options(&String::from_utf8_lossy(&data)) {
        Ok(v) => v,
        Err(e) => return Some(e),
    };
    // (every layer a pool directory: not a FUSE file system's, not another overlay)
    let dir_of = |p: &[u8]| -> Result<u64, i64> {
        let (_, ino, _) = locate_in(-100, p, true)?;
        if super::fuse::is_fuse(ino) {
            return Err(EINVAL);
        }
        if !ZfsClient::getattr(ino)?.is_dir() {
            return Err(ENOTDIR);
        }
        Ok(ino)
    };
    let mut kin = Vec::with_capacity(lower.len() * 8);
    for l in &lower {
        match dir_of(l) {
            Ok(i) => kin.extend_from_slice(&i.to_le_bytes()),
            Err(e) => return Some(e),
        }
    }
    let (up, wk) = match (&upper, &work) {
        (Some(u), Some(w)) => match (dir_of(u), dir_of(w)) {
            (Ok(u), Ok(w)) => (u, w),
            (Err(e), _) | (_, Err(e)) => return Some(e),
        },
        _ => (0, 0),
    };
    // (review 1, O8: the mounter needs write and search on upperdir and workdir, unless it
    // overrides file permissions)
    if up != 0 && !dac {
        let c = super::vfs::creds();
        for d in [up, wk] {
            match ZfsClient::getattr(d) {
                Ok(a) if super::vfs::may_access(&a, c.euid, c.egid, 3) => {}
                Ok(_) => return Some(EACCES),
                Err(e) => return Some(e),
            }
        }
    }
    let conn = match super::fuse_svc::overlay(&kin, up, wk) {
        Ok(c) => c,
        Err(e) => return Some(e),
    };
    let root = super::fuse_svc::root_of(conn);
    let source = super::vfs::user_path(source).ok().map(|s| String::from_utf8_lossy(&s).into_owned()).unwrap_or_else(|| String::from("overlay"));
    let Some(ns) = table(id) else { return Some(EINVAL) };
    ns.lock().push(Mount {
        id: new_id(),
        parent: tmnt,
        mountpoint: tino,
        root,
        kind: Kind::Tree { tmpfs: None },
        flags: flags & PER_MOUNT,
        propagation: 0,
        fstype: String::from("overlay"),
        source,
        path: tpath,
        serves: None,
    });
    Some(0)
}
// w27-c end

/// `mount(2)`.
fn mount(source: u64, target: u64, fstype: u64, flags: u64, data: u64) -> i64 {
    if fstype != 0 {
        if let Some(r) = overlay_mount(source, target, fstype, flags, data) {
            return r;
        }
        if let Some(r) = fuse_mount(source, target, fstype, flags, data) {
            return r;
        }
    }
    let ns = match admin_ns() {
        Ok(n) => n,
        Err(e) => return e,
    };
    collect();
    let lenient = flags & (MS_REMOUNT | PROPAGATION) != 0 && flags & (MS_BIND | MS_MOVE) == 0 || flags & MS_REMOUNT != 0;
    let found = if lenient { locate_mountpoint(target, true) } else { locate(target, true) };
    let target = match found {
        Ok(v) => v,
        Err(e) => return e,
    };
    let src = super::vfs::user_path(source).ok().map(|p| (-100i64, p));
    let fs = super::vfs::user_path(fstype).ok().map(|f| String::from_utf8_lossy(&f).into_owned());
    let data = if data != 0 { super::vfs::user_path(data).ok().map(|d| String::from_utf8_lossy(&d).into_owned()) } else { None };
    mount_core(&ns, src, target, fs, flags, data)
}

/// The source of a bind or move, located (`EFAULT` when there is none).
fn locate_src(src: &Option<(i64, Vec<u8>)>) -> Result<(String, u64, usize), i64> {
    match src {
        Some((dirfd, path)) => locate_in(*dirfd, path, true),
        None => Err(EFAULT),
    }
}

/// What `mount` does, on located arguments: `src` is the source `(dirfd, path)`, `target`
/// the located target, `fs` the file system type, `data` its options.
fn mount_core(ns: &Arc<Mutex<MountNs>>, src: Option<(i64, Vec<u8>)>, target: (String, u64, usize), fs: Option<String>, flags: u64, data: Option<String>) -> i64 {
    let (tpath, tino, tmnt) = target;
    let per = flags & PER_MOUNT;
    // Propagation changes (alone): recorded, never acted on (no propagation between
    // namespaces)
    if flags & PROPAGATION != 0 && flags & (MS_BIND | MS_MOVE | MS_REMOUNT) == 0 {
        let mut t = ns.lock();
        let at = mount_at(&t, &tpath, tino, tmnt).unwrap_or(tmnt);
        let targets = if flags & MS_REC != 0 { t.subtree(at) } else { alloc::vec![at] };
        for i in targets {
            if let Some(Some(m)) = t.mounts.get_mut(i.wrapping_sub(1)) {
                m.propagation = flags & PROPAGATION;
            }
        }
        return 0;
    }
    if flags & MS_REMOUNT != 0 {
        let mut t = ns.lock();
        let Some(idx) = mount_at(&t, &tpath, tino, tmnt) else { return EINVAL }; // not a mount point
        if let Some(Some(m)) = t.mounts.get_mut(idx - 1) {
            m.flags = per;
        }
        return 0;
    }
    if flags & MS_MOVE != 0 {
        let (spath, sino, smnt) = match locate_src(&src) {
            Ok(v) => v,
            Err(e) => return e,
        };
        let mut t = ns.lock();
        if t.get(smnt).map_or(true, |m| m.root != sino) || smnt == t.root {
            return EINVAL;
        }
        let moved = t.subtree(smnt);
        if moved.contains(&tmnt) {
            return EINVAL; // into itself
        }
        for i in moved {
            if let Some(Some(m)) = t.mounts.get_mut(i - 1) {
                if let Some(p) = rebase(&m.path, &spath, &tpath) {
                    m.path = p;
                }
            }
        }
        if let Some(Some(m)) = t.mounts.get_mut(smnt - 1) {
            m.mountpoint = tino;
            m.parent = tmnt;
        }
        return 0;
    }
    let attr = match ZfsClient::getattr(tino) {
        Ok(a) => a,
        Err(e) => return e,
    };
    if flags & MS_BIND != 0 {
        // A device (or other file) Hydra serves by name: the target shows it
        if let Some((served, kernel_made)) = src.as_ref().and_then(|(d, p)| served_source_in(*d, p)) {
            // w26-k: a namespace file: the namespaces it names are pinned (kept alive while
            // a table holds the mount), the mount serves the pin
            let _pin_guard = PIN_GUARD.lock();
            let nsfs = served.strip_prefix("/proc/").is_some_and(super::ns::is_ns_file);
            let served = if nsfs {
                if attr.is_dir() {
                    return ENOTDIR; // (a namespace file goes on a file, as on Linux)
                }
                // (review 1: a pin's or an opened network namespace's number only as the
                // kernel wrote it, through a descriptor: one typed names no process)
                if !kernel_made && super::ns::names_kernel_number(&served[6..]) {
                    return ENOENT;
                }
                match super::ns::pin_path(&served[6..]) {
                    Some(p) => p,
                    None => return ENOENT,
                }
            } else {
                served
            };
            // wave11 GF: the device's pool node, if it has one (the file service walks to it)
            let system_root = ns.lock().system_root;
            let node = ZfsClient::resolve_in(system_root, system_root, served.as_bytes(), true).unwrap_or(0);
            ns.lock().push(Mount {
                id: new_id(),
                parent: tmnt,
                mountpoint: tino,
                root: node,
                kind: Kind::Named,
                flags: per,
                propagation: 0,
                fstype: String::from(if nsfs { "nsfs" } else { "devtmpfs" }),
                source: String::from(if nsfs { "nsfs" } else { "udev" }),
                path: tpath,
                serves: Some(served),
            });
            return 0;
        }
        let (spath, sino, smnt) = match locate_src(&src) {
            Ok(v) => v,
            Err(e) => return e,
        };
        if ZfsClient::getattr(sino).map(|a| a.is_dir()).unwrap_or(false) != attr.is_dir() {
            return ENOTDIR;
        }
        let mut t = ns.lock();
        let Some(src) = t.get(smnt).cloned() else { return EINVAL };
        let tmpfs = match src.kind {
            Kind::Tree { tmpfs } => tmpfs,
            Kind::Named => None,
        };
        let new = t.push(Mount {
            id: new_id(),
            parent: tmnt,
            mountpoint: tino,
            root: sino,
            kind: Kind::Tree { tmpfs },
            flags: per,
            propagation: 0,
            fstype: src.fstype.clone(),
            source: src.source.clone(),
            path: tpath.clone(),
            serves: None,
        });
        let mut held = alloc::vec![sino];
        if flags & MS_REC != 0 {
            // The source's submounts, under the new mount at the same places
            let below: Vec<usize> = t.subtree(smnt).into_iter().filter(|i| *i != smnt).collect();
            let mut map: BTreeMap<usize, usize> = BTreeMap::new();
            map.insert(smnt, new);
            for i in below {
                let Some(m) = t.get(i).cloned() else { continue };
                let (Some(&parent), Some(path)) = (map.get(&m.parent), rebase(&m.path, &spath, &tpath)) else { continue };
                if matches!(m.kind, Kind::Tree { .. }) {
                    held.push(m.root);
                }
                let copy = t.push(Mount { id: new_id(), parent, path, propagation: 0, ..m });
                map.insert(i, copy);
            }
        }
        drop(t);
        hold_roots(&held, true);
        return 0;
    }
    if !attr.is_dir() {
        return ENOTDIR;
    }
    let Some(fs) = fs else { return EFAULT };
    let source_name = src.as_ref().map(|(_, s)| String::from_utf8_lossy(s).into_owned()).unwrap_or_else(|| fs.clone());
    let system_root = ns.lock().system_root;
    let (kind, root) = match fs.as_str() {
        "tmpfs" | "ramfs" => {
            let (mode, uid, gid) = tmpfs_options(data.as_deref());
            let n = NEXT_TMPFS.fetch_add(1, Ordering::Relaxed);
            let made = tmpfs_dir().and_then(|dir| crate::fs::zfs::with_server(|s| s.mkdir(dir, alloc::format!("{}", n).as_bytes(), mode, uid, gid)));
            match made {
                Ok(ino) => {
                    // wave9 GM: `size=` limits its in-memory files
                    crate::fs::tmem::set_limit(n, data.as_deref().and_then(crate::fs::tmem::parse_size).unwrap_or(0));
                    (Kind::Tree { tmpfs: Some(n) }, ino)
                }
                Err(e) => return e,
            }
        }
        "sysfs" | "devtmpfs" => {
            let dir: &[u8] = if fs == "sysfs" { b"/sys" } else { b"/dev" };
            match ZfsClient::resolve_in(system_root, system_root, dir, true) {
                Ok(ino) => (Kind::Tree { tmpfs: None }, ino),
                Err(e) => return e,
            }
        }
        "proc" | "devpts" | "cgroup2" | "cgroup" | "mqueue" | "binfmt_misc" | "debugfs" | "tracefs" | "securityfs" | "pstore" | "bpf" | "fusectl" | "configfs" => {
            (Kind::Named, 0)
        }
        _ => return ENODEV,
    };
    let serves = if kind == Kind::Named { serves_of(&fs).map(String::from) } else { None };
    if matches!(kind, Kind::Tree { .. }) {
        hold_roots(&[root], true);
    }
    ns.lock().push(Mount {
        id: new_id(),
        parent: tmnt,
        mountpoint: tino,
        root,
        kind,
        flags: per,
        propagation: 0,
        fstype: fs,
        source: source_name,
        path: tpath,
        serves,
    });
    0
}

/// `umount2(2)`.
fn umount2(target: u64, flags: u64) -> i64 {
    // A FUSE mount of the initial namespace (fusermount3 -u)
    if current_ns_id() == 0 && super::ns::caps_over(0, 0) & CAP_SYS_ADMIN != 0 {
        if let Ok((_, ino, _)) = locate(target, flags & UMOUNT_NOFOLLOW == 0) {
            if super::fuse::is_fuse(ino) && super::fuse::ns0_remove(ino) {
                return 0;
            }
        }
    }
    let ns = match admin_ns() {
        Ok(n) => n,
        Err(e) => return e,
    };
    if flags & !(1 | MNT_DETACH | 4 | UMOUNT_NOFOLLOW) != 0 {
        return EINVAL;
    }
    let (tpath, tino, tmnt) = match locate_mountpoint(target, flags & UMOUNT_NOFOLLOW == 0) {
        Ok(v) => v,
        Err(e) => return e,
    };
    let mut t = ns.lock();
    let Some(idx) = mount_at(&t, &tpath, tino, tmnt).filter(|i| *i != t.root) else { return EINVAL };
    let gone = t.subtree(idx);
    if gone.len() > 1 && flags & MNT_DETACH == 0 {
        return EBUSY;
    }
    let mut tmpfs = Vec::new();
    let mut held = Vec::new();
    for i in gone {
        if let Some(Some(m)) = t.mounts.get(i - 1) {
            if let Kind::Tree { tmpfs: t } = m.kind {
                held.push(m.root);
                if let Some(n) = t {
                    tmpfs.push(n);
                }
            }
        }
        t.mounts[i - 1] = None;
    }
    drop(t);
    hold_roots(&held, false);
    for n in tmpfs {
        release_tmpfs(n);
    }
    pins_sweep_all(); // w26-k
    0
}

// w26-k begin: pinned namespaces (`ns::pin_path`) live while a mount table serves them
/// Held from a pin's making until its mount is in the table, and through a sweep.
static PIN_GUARD: Mutex<()> = Mutex::new(());

/// Drops the pinned namespaces no mount table serves any more (the tables of mount
/// namespaces no live process uses do not count: `ip netns exec` leaves one per command,
/// which goes at the next [`collect`], as Linux frees a namespace with its last process).
fn pins_sweep_all() {
    if !super::ns::any_pins() {
        return;
    }
    let _g = PIN_GUARD.lock();
    let live: alloc::collections::BTreeSet<u64> = super::ns::live_mntns().into_iter().collect(); // (review 2: threads' too)
    let tables: Vec<Arc<Mutex<MountNs>>> = NAMESPACES.lock().iter().filter(|(id, _)| live.contains(id)).map(|(_, t)| t.clone()).collect();
    let mut held = alloc::collections::BTreeSet::new();
    for t in tables {
        for m in t.lock().mounts.iter().flatten() {
            if let Some(n) = m.serves.as_deref().and_then(super::ns::pin_of_path) {
                held.insert(n);
            }
        }
    }
    super::ns::pins_sweep(&held);
}
// w26-k end

/// `pivot_root(2)`: `new_root` (a mount) becomes the root; the old root moves to `put_old`.
fn pivot_root(new_root: u64, put_old: u64) -> i64 {
    let ns = match admin_ns() {
        Ok(n) => n,
        Err(e) => return e,
    };
    let (npath, nino, nmnt) = match locate(new_root, true) {
        Ok(v) => v,
        Err(e) => return e,
    };
    let (ppath, pino, pmnt) = match locate(put_old, true) {
        Ok(v) => v,
        Err(e) => return e,
    };
    let id = current_ns_id();
    let mut t = ns.lock();
    let old = t.root;
    let Some(old_root) = t.get(old).map(|m| m.root) else { return EINVAL };
    if t.get(nmnt).map_or(true, |m| m.root != nino) || nmnt == old {
        return EINVAL; // new_root must be a mount, not the current root
    }
    if rebase(&ppath, &npath, "/").is_none() {
        return EINVAL; // put_old must be at or under new_root
    }
    let put_rel = rebase(&ppath, &npath, "/").unwrap();
    for (i, slot) in t.mounts.iter_mut().enumerate() {
        let Some(m) = slot else { continue };
        if i + 1 == old {
            continue;
        }
        m.path = match rebase(&m.path, &npath, "/") {
            Some(p) => p,
            None => normalize(&alloc::format!("{}/{}", put_rel, m.path)),
        };
    }
    if let Some(Some(m)) = t.mounts.get_mut(old - 1) {
        m.mountpoint = pino;
        m.parent = pmnt;
        m.path = put_rel;
    }
    if let Some(Some(m)) = t.mounts.get_mut(nmnt - 1) {
        m.mountpoint = 0;
        m.parent = 0;
        m.path = String::from("/");
    }
    t.root = nmnt;
    drop(t);
    // Every process of the namespace rooted (or working) at the old root moves
    let pids: Vec<u64> = super::proc::PROCS.lock().values().filter(|p| p.ns.mnt == id && !p.zombie).map(|p| p.pid).collect();
    for pid in pids {
        let Some(fds) = crate::task::SCHEDULER.lock().with_process(pid, |t| t.fds.clone()) else { continue };
        let mut f = fds.lock();
        if f.root_ino == old_root || f.root_ino == 0 {
            f.root_ino = nino;
            f.root_mnt = nmnt;
        }
        if f.cwd_ino == old_root || f.cwd_ino == 0 {
            f.cwd_ino = nino;
            f.cwd_mnt = nmnt;
            f.cwd_path = String::from("/");
        }
    }
    0
}

/// `/proc/<pid>/mountinfo` of a process in a mount namespace of its own (`None` for the
/// initial one).
pub fn mountinfo(pid: u64) -> Option<String> {
    let id = super::proc::PROCS.lock().get(&pid).map(|p| p.ns.mnt)?;
    let t = table(id)?;
    let t = t.lock();
    let mut out = String::new();
    for m in t.mounts.iter().flatten() {
        let parent = t.get(m.parent).map_or(m.id, |p| p.id);
        let mut opts = String::from(if m.flags & MS_RDONLY != 0 { "ro" } else { "rw" });
        for (bit, name) in [(MS_NOSUID, "nosuid"), (MS_NODEV, "nodev"), (MS_NOEXEC, "noexec"), (MS_NOATIME, "noatime"), (MS_RELATIME, "relatime")] {
            if m.flags & bit != 0 {
                opts.push(',');
                opts.push_str(name);
            }
        }
        let prop = if m.propagation & MS_SHARED != 0 { alloc::format!(" shared:{}", m.id) } else { String::new() };
        // wave16 GM: a fuseblk mount names its block device
        let devs = super::fuse::fuseblk_dev(&m.fstype, &m.source).map_or_else(|| alloc::format!("0:{}", m.id), |(a, b)| alloc::format!("{a}:{b}"));
        out.push_str(&alloc::format!("{} {} {} / {} {}{} - {} {} {}\n", m.id, parent, devs, m.path, opts, prop, m.fstype, m.source, if m.flags & MS_RDONLY != 0 { "ro" } else { "rw" }));
    }
    Some(out)
}

/// `/proc/<pid>/mounts` (fstab format) of a process in a mount namespace of its own.
pub fn mounts(pid: u64) -> Option<String> {
    let id = super::proc::PROCS.lock().get(&pid).map(|p| p.ns.mnt)?;
    let t = table(id)?;
    let t = t.lock();
    let mut out = String::new();
    for m in t.mounts.iter().flatten() {
        out.push_str(&alloc::format!("{} {} {} {} 0 0\n", m.source, m.path, m.fstype, if m.flags & MS_RDONLY != 0 { "ro" } else { "rw" }));
    }
    Some(out)
}

// ----------------------------------------------------------------------
// The new mount API: fsopen, fsconfig, fsmount, open_tree, move_mount, fspick,
// mount_setattr
// ----------------------------------------------------------------------

const FSCONFIG_SET_FLAG: u64 = 0;
const FSCONFIG_SET_STRING: u64 = 1;
const FSCONFIG_SET_BINARY: u64 = 2;
const FSCONFIG_SET_PATH: u64 = 3;
const FSCONFIG_SET_PATH_EMPTY: u64 = 4;
const FSCONFIG_SET_FD: u64 = 5;
const FSCONFIG_CMD_CREATE: u64 = 6;
const FSCONFIG_CMD_RECONFIGURE: u64 = 7;
const FSCONFIG_CMD_CREATE_EXCL: u64 = 8;

const MOUNT_ATTR_RDONLY: u64 = 1;
const MOUNT_ATTR_NOSUID: u64 = 2;
const MOUNT_ATTR_NODEV: u64 = 4;
const MOUNT_ATTR_NOEXEC: u64 = 8;
const MOUNT_ATTR_ATIME: u64 = 0x70;
const MOUNT_ATTR_NOATIME: u64 = 0x10;
const MOUNT_ATTR_STRICTATIME: u64 = 0x20;
const MOUNT_ATTR_NODIRATIME: u64 = 0x80;
const MOUNT_ATTR_IDMAP: u64 = 0x10_0000;
const MOUNT_ATTR_NOSYMFOLLOW: u64 = 0x20_0000;
const MOUNT_ATTR_ALL: u64 = MOUNT_ATTR_RDONLY | MOUNT_ATTR_NOSUID | MOUNT_ATTR_NODEV | MOUNT_ATTR_NOEXEC | MOUNT_ATTR_ATIME | MOUNT_ATTR_NODIRATIME | MOUNT_ATTR_IDMAP | MOUNT_ATTR_NOSYMFOLLOW;

const AT_SYMLINK_NOFOLLOW: u64 = 0x100;
const AT_NO_AUTOMOUNT: u64 = 0x800;
const AT_EMPTY_PATH: u64 = 0x1000;
const AT_RECURSIVE: u64 = 0x8000;
const O_CLOEXEC: u64 = 0o2000000;
const E2BIG: i64 = -7;
const EBADF: i64 = -9;
const EMFILE: i64 = -24;

/// File system types `fsopen` knows (those `mount` does).
fn known_fs(fs: &str) -> bool {
    matches!(
        fs,
        "tmpfs" | "ramfs" | "sysfs" | "devtmpfs" | "proc" | "devpts" | "cgroup2" | "cgroup" | "mqueue" | "binfmt_misc" | "debugfs" | "tracefs" | "securityfs" | "pstore" | "bpf" | "fusectl" | "configfs"
    )
}

/// `MOUNT_ATTR_*` as per-mount `MS_*` flags.
fn attr_to_ms(attr: u64) -> u64 {
    let mut f = 0;
    if attr & MOUNT_ATTR_RDONLY != 0 {
        f |= MS_RDONLY;
    }
    if attr & MOUNT_ATTR_NOSUID != 0 {
        f |= MS_NOSUID;
    }
    if attr & MOUNT_ATTR_NODEV != 0 {
        f |= MS_NODEV;
    }
    if attr & MOUNT_ATTR_NOEXEC != 0 {
        f |= MS_NOEXEC;
    }
    if attr & MOUNT_ATTR_NODIRATIME != 0 {
        f |= MS_NODIRATIME;
    }
    if attr & MOUNT_ATTR_NOSYMFOLLOW != 0 {
        f |= MS_NOSYMFOLLOW;
    }
    match attr & MOUNT_ATTR_ATIME {
        MOUNT_ATTR_NOATIME => f |= MS_NOATIME,
        MOUNT_ATTR_STRICTATIME => {}
        _ => f |= MS_RELATIME,
    }
    f
}

/// A file system context (`fsopen`, `fspick`).
pub struct FsCtx {
    fs: String,
    source: Option<String>,
    options: Vec<String>,
    /// `MS_RDONLY` from the "ro" flag.
    ro: bool,
    created: bool,
    mounted: bool,
    /// `fspick`: the mount being reconfigured (its path).
    reconfigure: Option<String>,
}

/// What a detached mount (`fsmount`, `open_tree` with `OPEN_TREE_CLONE`) will be.
#[derive(Clone)]
enum Spec {
    New { fs: String, source: Option<String>, data: String },
    Clone { source: String, recursive: bool },
}

/// A mount object not (yet) attached anywhere.
pub struct Detached {
    spec: Spec,
    /// Per-mount `MS_*` flags and propagation.
    flags: u64,
    propagation: u64,
    /// Where it was attached (then `move_mount` moves it).
    attached: Option<String>,
}

/// The objects behind the new API's descriptors.
pub enum MountObj {
    /// A file system context.
    Ctx(Mutex<FsCtx>),
    /// A mount object (detached until `move_mount`).
    Mnt(Mutex<Detached>),
}

impl super::chardev::CharDevice for MountObj {
    fn read(&self, _buf: &mut [u8]) -> i64 {
        EINVAL
    }
    fn poll_events(&self) -> u32 {
        0
    }
    fn add_wait_queues(&self, _waits: &mut crate::task::wait::WaitSet) {}
    fn rdev(&self) -> u64 {
        0
    }
    fn path(&self) -> String {
        match self {
            MountObj::Ctx(_) => String::from("anon_inode:[fscontext]"),
            MountObj::Mnt(m) => m.lock().attached.clone().unwrap_or_else(|| String::from("/")),
        }
    }
    fn set_nonblock(&self, _on: bool) {}
    fn nonblock(&self) -> bool {
        false
    }
    fn as_mount_obj(&self) -> Option<&MountObj> {
        Some(self)
    }
}

fn install(obj: MountObj, cloexec: bool) -> i64 {
    let dev: Arc<dyn super::chardev::CharDevice> = Arc::new(obj);
    crate::task::with_current_fds_mut(|fds| match fds.alloc_fd(crate::fs::FileDescriptor::Device(dev)) {
        Ok(fd) => {
            fds.set_cloexec(fd, cloexec);
            fd as i64
        }
        Err(_) => EMFILE,
    })
}

/// The new API's object behind descriptor `fd` (`Err(EBADF)` if none, `Err(EINVAL)` if
/// another kind of descriptor).
fn obj_of(fd: u64) -> Result<Arc<dyn super::chardev::CharDevice>, i64> {
    let d = crate::task::with_current_fds_mut(|fds| fds.get(fd as i32 as usize).cloned());
    match d {
        Some(crate::fs::FileDescriptor::Device(d)) if d.as_mount_obj().is_some() => Ok(d),
        Some(_) => Err(EINVAL),
        None => Err(EBADF),
    }
}

/// A path argument that may be empty (the `AT_EMPTY_PATH` style calls check that).
fn path_arg(ptr: u64) -> Result<Vec<u8>, i64> {
    if ptr == 0 {
        Ok(Vec::new())
    } else {
        super::vfs::user_cstr(ptr)
    }
}

/// `fsopen(fsname, flags)`.
fn fsopen(name: u64, flags: u64) -> i64 {
    if flags & !1 != 0 {
        return EINVAL;
    }
    if let Err(e) = admin_ns() {
        return e;
    }
    let fs = match super::vfs::user_path(name) {
        Ok(f) => String::from_utf8_lossy(&f).into_owned(),
        Err(e) => return e,
    };
    if !known_fs(&fs) {
        return ENODEV;
    }
    let ctx = FsCtx { fs, source: None, options: Vec::new(), ro: false, created: false, mounted: false, reconfigure: None };
    install(MountObj::Ctx(Mutex::new(ctx)), flags & 1 != 0)
}

/// `fsconfig(fd, cmd, key, value, aux)`.
fn fsconfig(fd: u64, cmd: u64, key: u64, value: u64, aux: u64) -> i64 {
    let obj = match obj_of(fd) {
        Ok(o) => o,
        Err(e) => return e,
    };
    let MountObj::Ctx(ctx) = obj.as_mount_obj().unwrap() else { return EINVAL };
    let key = if key != 0 {
        match super::vfs::user_path(key) {
            Ok(k) => Some(String::from_utf8_lossy(&k).into_owned()),
            Err(e) => return e,
        }
    } else {
        None
    };
    let mut c = ctx.lock();
    match cmd {
        FSCONFIG_SET_FLAG => {
            let Some(k) = key else { return EINVAL };
            if value != 0 || aux != 0 {
                return EINVAL;
            }
            match k.as_str() {
                "ro" => c.ro = true,
                "rw" => c.ro = false,
                _ => c.options.push(k),
            }
            0
        }
        FSCONFIG_SET_STRING | FSCONFIG_SET_PATH | FSCONFIG_SET_PATH_EMPTY => {
            let Some(k) = key else { return EINVAL };
            if value == 0 || (cmd == FSCONFIG_SET_STRING && aux != 0) {
                return EINVAL;
            }
            let v = match super::vfs::user_path(value) {
                Ok(v) => String::from_utf8_lossy(&v).into_owned(),
                Err(e) => return e,
            };
            if k == "source" {
                if c.source.is_some() {
                    return EINVAL;
                }
                c.source = Some(v);
            } else {
                c.options.push(alloc::format!("{}={}", k, v));
            }
            0
        }
        FSCONFIG_SET_BINARY | FSCONFIG_SET_FD => EINVAL,
        FSCONFIG_CMD_CREATE | FSCONFIG_CMD_CREATE_EXCL => {
            if key.is_some() || value != 0 || aux != 0 {
                return EINVAL;
            }
            if c.created || c.reconfigure.is_some() {
                return EBUSY;
            }
            c.created = true;
            0
        }
        FSCONFIG_CMD_RECONFIGURE => {
            let Some(target) = c.reconfigure.clone() else { return EINVAL };
            let ro = c.ro;
            drop(c);
            set_attrs(&target, if ro { MS_RDONLY } else { 0 }, if ro { 0 } else { MS_RDONLY }, false, 0)
        }
        _ => EOPNOTSUPP,
    }
}

const EOPNOTSUPP: i64 = -95;

/// `fsmount(fs_fd, flags, attr_flags)`.
fn fsmount(fd: u64, flags: u64, attr: u64) -> i64 {
    if flags & !1 != 0 || attr & !MOUNT_ATTR_ALL != 0 || attr & MOUNT_ATTR_IDMAP != 0 {
        return EINVAL;
    }
    if let Err(e) = admin_ns() {
        return e;
    }
    let obj = match obj_of(fd) {
        Ok(o) => o,
        Err(e) => return e,
    };
    let MountObj::Ctx(ctx) = obj.as_mount_obj().unwrap() else { return EINVAL };
    let mut c = ctx.lock();
    if !c.created || c.reconfigure.is_some() {
        return EINVAL;
    }
    if c.mounted {
        return EBUSY;
    }
    c.mounted = true;
    let mut ms = attr_to_ms(attr);
    if c.ro {
        ms |= MS_RDONLY;
    }
    let spec = Spec::New { fs: c.fs.clone(), source: c.source.clone(), data: c.options.join(",") };
    drop(c);
    install(MountObj::Mnt(Mutex::new(Detached { spec, flags: ms, propagation: 0, attached: None })), flags & 1 != 0)
}

/// Where `(dirfd, path)` leads with `AT_EMPTY_PATH`-style `empty` handling.
fn target_of(dirfd: u64, path: &[u8], follow: bool) -> Result<(String, u64, usize), i64> {
    locate_in(dirfd as i32 as i64, path, follow)
}

// w26-k begin
/// `open_tree(dirfd, path, flags)` without `OPEN_TREE_CLONE` and with a path: an `O_PATH`
/// open of it, made as the program's own `openat` is (forwarded to the file service and
/// lx-proc). The kernel's own open saw the pool's `/proc` directory instead of lx-proc's root
/// (inode 2518, not 1), and runc's procfs check (pathrs: `open_tree("/proc")`) failed in every
/// container. `None`: [`open_tree`]'s case (a clone, or an empty path).
pub fn open_tree_plain(frame: &crate::arch::syscall::SyscallFrame, dirfd: u64, path: u64, flags: u64) -> Option<i64> {
    const OPEN_TREE_CLONE: u64 = 1;
    const O_PATH: u64 = 0o10000000;
    const O_NOFOLLOW: u64 = 0o400000;
    const NR_OPENAT: u64 = 257;
    if flags & OPEN_TREE_CLONE != 0 || flags & !(O_CLOEXEC | AT_EMPTY_PATH | AT_NO_AUTOMOUNT | AT_RECURSIVE | AT_SYMLINK_NOFOLLOW) != 0 || flags & AT_RECURSIVE != 0 {
        return None; // (open_tree answers these, EINVAL included)
    }
    match path_arg(path) {
        Ok(p) if p.is_empty() => None,
        Ok(_) => {
            let fl = O_PATH | (flags & O_CLOEXEC) | if flags & AT_SYMLINK_NOFOLLOW != 0 { O_NOFOLLOW } else { 0 };
            Some(super::nested_fs(frame, NR_OPENAT, [dirfd, path, fl, 0, 0, 0]))
        }
        Err(e) => Some(e),
    }
}
// w26-k end

/// `open_tree(dirfd, path, flags)`.
fn open_tree(dirfd: u64, path: u64, flags: u64) -> i64 {
    const OPEN_TREE_CLONE: u64 = 1;
    if flags & !(OPEN_TREE_CLONE | O_CLOEXEC | AT_EMPTY_PATH | AT_NO_AUTOMOUNT | AT_RECURSIVE | AT_SYMLINK_NOFOLLOW) != 0 {
        return EINVAL;
    }
    if flags & AT_RECURSIVE != 0 && flags & OPEN_TREE_CLONE == 0 {
        return EINVAL;
    }
    let p = match path_arg(path) {
        Ok(p) => p,
        Err(e) => return e,
    };
    if p.is_empty() && flags & AT_EMPTY_PATH == 0 {
        return -2; // ENOENT
    }
    if flags & OPEN_TREE_CLONE == 0 {
        // A plain O_PATH descriptor on the path
        let fl = 0o10000000 | (flags & O_CLOEXEC) as u32 | if flags & AT_SYMLINK_NOFOLLOW != 0 { 0o400000 } else { 0 };
        // (wave13 GKW: an empty path: the descriptor's own object, a new O_PATH descriptor of it;
        // the kernel no longer re-opens /proc/self/fd/N by path)
        if p.is_empty() {
            let f = crate::task::with_current_fds_mut(|t| match t.get(dirfd as i32 as usize) {
                Some(crate::fs::FileDescriptor::Vnode(f)) if dirfd as i32 >= 0 => Ok(f.clone()),
                Some(_) => Err(-22i64),
                None => Err(-9),
            });
            let f = match f {
                Ok(f) => f,
                Err(e) => return e,
            };
            let (ino, path, mnt, is_dir, foreign) = {
                let g = f.lock();
                (g.ino, g.path.clone(), g.mnt, g.is_dir, g.foreign)
            };
            let file = crate::fs::fd::OpenFile::new(ino, 0o10000000, path);
            {
                let mut g = file.lock();
                g.mnt = mnt;
                g.is_dir = is_dir;
                g.foreign = foreign;
            }
            return crate::task::with_current_fds_mut(|t| match t.alloc_fd(crate::fs::FileDescriptor::Vnode(file)) {
                Ok(fd) => {
                    t.set_cloexec(fd, flags & O_CLOEXEC != 0);
                    fd as i64
                }
                Err(_) => -24, // EMFILE
            });
        }
        let dirfd = if p.first() == Some(&b'/') { -100 } else { dirfd as i32 as i64 };
        return super::vfs::open_path(dirfd, &p, fl, 0).map_or_else(|e| e, |fd| fd as i64);
    }
    if let Err(e) = admin_ns() {
        return e;
    }
    let (abs, _, _) = match target_of(dirfd, &p, flags & AT_SYMLINK_NOFOLLOW == 0) {
        Ok(v) => v,
        Err(e) => return e,
    };
    let d = Detached { spec: Spec::Clone { source: abs, recursive: flags & AT_RECURSIVE != 0 }, flags: 0, propagation: 0, attached: None };
    install(MountObj::Mnt(Mutex::new(d)), flags & O_CLOEXEC != 0)
}

/// `move_mount(from_dirfd, from_path, to_dirfd, to_path, flags)`.
fn move_mount(from_dfd: u64, from_path: u64, to_dfd: u64, to_path: u64, flags: u64) -> i64 {
    const F_SYMLINKS: u64 = 1;
    const F_EMPTY_PATH: u64 = 4;
    const T_SYMLINKS: u64 = 0x10;
    const T_EMPTY_PATH: u64 = 0x40;
    if flags & !(F_SYMLINKS | 2 | F_EMPTY_PATH | T_SYMLINKS | 0x20 | T_EMPTY_PATH) != 0 {
        return EINVAL; // MOVE_MOUNT_SET_GROUP, _BENEATH: not supported
    }
    let ns = match admin_ns() {
        Ok(n) => n,
        Err(e) => return e,
    };
    collect();
    let (fp, tp) = match (path_arg(from_path), path_arg(to_path)) {
        (Ok(f), Ok(t)) => (f, t),
        (Err(e), _) | (_, Err(e)) => return e,
    };
    if (fp.is_empty() && flags & F_EMPTY_PATH == 0) || (tp.is_empty() && flags & T_EMPTY_PATH == 0) {
        return -2; // ENOENT
    }
    let target = match target_of(to_dfd, &tp, flags & T_SYMLINKS != 0 || !tp.is_empty()) {
        Ok(v) => v,
        Err(e) => return e,
    };
    let tpath = target.0.clone();
    // A detached mount's descriptor
    if fp.is_empty() {
        if let Ok(obj) = obj_of(from_dfd) {
            let MountObj::Mnt(m) = obj.as_mount_obj().unwrap() else { return EINVAL };
            let (attached, spec, dflags, prop) = {
                let d = m.lock();
                (d.attached.clone(), d.spec.clone(), d.flags, d.propagation)
            };
            let r = match (attached, spec) {
                (Some(at), _) => mount_core(&ns, Some((-100, at.into_bytes())), target, None, MS_MOVE, None),
                (None, Spec::New { fs, source, data }) => {
                    let src = source.map(|s| (-100, s.into_bytes()));
                    let data = (!data.is_empty()).then_some(data);
                    mount_core(&ns, src, target, Some(fs), dflags, data)
                }
                (None, Spec::Clone { source, recursive }) => {
                    let fl = MS_BIND | if recursive { MS_REC } else { 0 };
                    let r = mount_core(&ns, Some((-100, source.into_bytes())), target, None, fl, None);
                    // The clone's own flags (set with mount_setattr while detached)
                    if r == 0 && dflags != 0 {
                        set_attrs(&tpath, dflags, 0, recursive, 0);
                    }
                    r
                }
            };
            if r == 0 {
                if prop != 0 {
                    set_attrs(&tpath, 0, 0, false, prop);
                }
                m.lock().attached = Some(tpath);
            }
            return r;
        }
    }
    // An attached mount, by path: moved
    mount_core(&ns, Some((from_dfd as i32 as i64, fp)), target, None, MS_MOVE, None)
}

/// `fspick(dirfd, path, flags)`: a context for reconfiguring the mount at `path`.
fn fspick(dirfd: u64, path: u64, flags: u64) -> i64 {
    const FSPICK_CLOEXEC: u64 = 1;
    const FSPICK_SYMLINK_NOFOLLOW: u64 = 2;
    const FSPICK_EMPTY_PATH: u64 = 8;
    if flags & !0xf != 0 {
        return EINVAL;
    }
    let ns = match admin_ns() {
        Ok(n) => n,
        Err(e) => return e,
    };
    let p = match path_arg(path) {
        Ok(p) => p,
        Err(e) => return e,
    };
    if p.is_empty() && flags & FSPICK_EMPTY_PATH == 0 {
        return -2;
    }
    let (abs, ino, mnt) = match target_of(dirfd, &p, flags & FSPICK_SYMLINK_NOFOLLOW == 0) {
        Ok(v) => v,
        Err(e) => return e,
    };
    let t = ns.lock();
    let Some(idx) = mount_at(&t, &abs, ino, mnt) else { return EINVAL };
    let Some(m) = t.get(idx) else { return EINVAL };
    let ctx = FsCtx { fs: m.fstype.clone(), source: Some(m.source.clone()), options: Vec::new(), ro: m.flags & MS_RDONLY != 0, created: true, mounted: false, reconfigure: Some(abs) };
    drop(t);
    install(MountObj::Ctx(Mutex::new(ctx)), flags & FSPICK_CLOEXEC != 0)
}

/// Sets `set` and clears `clear` (per-mount `MS_*` flags) and sets propagation `prop` (if
/// not 0) on the mount at `path` (and those below it with `recursive`).
fn set_attrs(path: &str, set: u64, clear: u64, recursive: bool, prop: u64) -> i64 {
    let ns = match admin_ns() {
        Ok(n) => n,
        Err(e) => return e,
    };
    let (abs, ino, mnt) = match locate_in(-100, path.as_bytes(), true) {
        Ok(v) => v,
        Err(e) if e == -2 || e == -20 => (String::from(path), 0, 0),
        Err(e) => return e,
    };
    let mut t = ns.lock();
    let Some(idx) = mount_at(&t, &abs, ino, mnt) else { return EINVAL };
    let targets = if recursive { t.subtree(idx) } else { alloc::vec![idx] };
    for i in targets {
        if let Some(Some(m)) = t.mounts.get_mut(i - 1) {
            m.flags = (m.flags & !clear) | set;
            if prop != 0 {
                m.propagation = prop;
            }
        }
    }
    0
}

/// `mount_setattr(dirfd, path, flags, attr, size)`.
fn mount_setattr(dirfd: u64, path: u64, flags: u64, uattr: u64, size: u64) -> i64 {
    if flags & !(AT_EMPTY_PATH | AT_RECURSIVE | AT_SYMLINK_NOFOLLOW | AT_NO_AUTOMOUNT) != 0 {
        return EINVAL;
    }
    if size < 32 {
        return EINVAL;
    }
    if size > 4096 {
        return E2BIG;
    }
    let raw = match super::vfs::copy_in(uattr, size as usize) {
        Ok(r) => r,
        Err(e) => return e,
    };
    if raw[32..].iter().any(|&b| b != 0) {
        return E2BIG;
    }
    let field = |i: usize| u64::from_le_bytes(raw[i * 8..i * 8 + 8].try_into().unwrap());
    let (attr_set, attr_clr, prop) = (field(0), field(1), field(2));
    if (attr_set | attr_clr) & !MOUNT_ATTR_ALL != 0 || (attr_set | attr_clr) & MOUNT_ATTR_IDMAP != 0 {
        return EINVAL;
    }
    if prop != 0 && !matches!(prop, MS_PRIVATE | MS_SHARED | MS_SLAVE | MS_UNBINDABLE) {
        return EINVAL;
    }
    // Setting an atime mode replaces the current one
    let mut set = attr_to_ms(attr_set & !MOUNT_ATTR_ATIME) & !MS_RELATIME;
    let mut clear = attr_to_ms(attr_clr & !MOUNT_ATTR_ATIME) & !MS_RELATIME;
    if (attr_set | attr_clr) & MOUNT_ATTR_ATIME != 0 {
        clear |= MS_NOATIME | MS_RELATIME;
        set |= attr_to_ms(attr_set & MOUNT_ATTR_ATIME) & (MS_NOATIME | MS_RELATIME);
    }
    let p = match path_arg(path) {
        Ok(p) => p,
        Err(e) => return e,
    };
    if p.is_empty() {
        if flags & AT_EMPTY_PATH == 0 {
            return -2;
        }
        // A detached mount: its flags for when it is attached
        if let Ok(obj) = obj_of(dirfd) {
            let MountObj::Mnt(m) = obj.as_mount_obj().unwrap() else { return EINVAL };
            let mut d = m.lock();
            if let Some(at) = d.attached.clone() {
                drop(d);
                return set_attrs(&at, set, clear, flags & AT_RECURSIVE != 0, prop);
            }
            d.flags = (d.flags & !clear) | set;
            if prop != 0 {
                d.propagation = prop;
            }
            return 0;
        }
    }
    if let Err(e) = admin_ns() {
        return e;
    }
    let (abs, _, _) = match target_of(dirfd, &p, flags & AT_SYMLINK_NOFOLLOW == 0) {
        Ok(v) => v,
        Err(e) => return e,
    };
    set_attrs(&abs, set, clear, flags & AT_RECURSIVE != 0, prop)
}

// ----------------------------------------------------------------------
// statmount, listmount
// ----------------------------------------------------------------------

/// A mount as `mountinfo` lists it for the caller.
struct Listed {
    id: u32,
    parent: u32,
    root: String,
    point: String,
    opts: String,
    optional: String,
    fstype: String,
    source: String,
    super_opts: String,
}

/// Unique (64-bit) mount IDs: the `mountinfo` ID above 2^32, as Linux numbers them apart.
const UNIQUE_BASE: u64 = 1 << 32;

fn listed() -> Vec<Listed> {
    let text = super::fs::mountinfo_text();
    let mut out = Vec::new();
    for line in text.lines() {
        let (front, back) = match line.split_once(" - ") {
            Some(p) => p,
            None => continue,
        };
        let f: Vec<&str> = front.split(' ').collect();
        let b: Vec<&str> = back.split(' ').collect();
        if f.len() < 6 || b.len() < 3 {
            continue;
        }
        out.push(Listed {
            id: f[0].parse().unwrap_or(0),
            parent: f[1].parse().unwrap_or(0),
            root: String::from(f[3]),
            point: String::from(f[4]),
            opts: String::from(f[5]),
            optional: f[6..].join(" "),
            fstype: String::from(b[0]),
            source: String::from(b[1]),
            super_opts: String::from(b[2]),
        });
    }
    out
}

/// `listmount(req, mnt_ids, nr_mnt_ids, flags)`: the mounts below `req.mnt_id` (all of them
/// for `LSMT_ROOT`), by ID, after `req.param`.
fn listmount(req: u64, ids: u64, nr: u64, flags: u64) -> i64 {
    const LSMT_ROOT: u64 = u64::MAX;
    const LISTMOUNT_REVERSE: u64 = 1;
    if flags & !LISTMOUNT_REVERSE != 0 {
        return EINVAL;
    }
    let hdr = match super::vfs::copy_in(req, 24) {
        Ok(h) => h,
        Err(e) => return e,
    };
    let size = u32::from_le_bytes(hdr[0..4].try_into().unwrap());
    if size < 24 {
        return EINVAL;
    }
    let mnt_id = u64::from_le_bytes(hdr[8..16].try_into().unwrap());
    let last = u64::from_le_bytes(hdr[16..24].try_into().unwrap());
    let all = listed();
    let mut found: Vec<u64> = if mnt_id == LSMT_ROOT {
        all.iter().map(|m| UNIQUE_BASE + m.id as u64).collect()
    } else {
        if !all.iter().any(|m| UNIQUE_BASE + m.id as u64 == mnt_id) {
            return -2; // ENOENT
        }
        all.iter().filter(|m| UNIQUE_BASE + m.parent as u64 == mnt_id && m.id != m.parent).map(|m| UNIQUE_BASE + m.id as u64).collect()
    };
    found.sort_unstable();
    if flags & LISTMOUNT_REVERSE != 0 {
        found.reverse();
        if last != 0 {
            found.retain(|&i| i < last);
        }
    } else {
        found.retain(|&i| i > last);
    }
    found.truncate(nr.min(1_000_000) as usize);
    let bytes: Vec<u8> = found.iter().flat_map(|v| v.to_le_bytes()).collect();
    if super::vfs::copy_out(ids, &bytes).is_err() {
        return EFAULT;
    }
    found.len() as i64
}

/// The superblock magic of a file system type.
fn fs_magic(fstype: &str) -> u64 {
    match fstype {
        "zfs" => 0x2fc1_2fc1,
        "proc" => 0x9fa0,
        "sysfs" => 0x6265_6572,
        "tmpfs" | "devtmpfs" | "ramfs" => 0x0102_1994,
        "devpts" => 0x1cd1,
        "cgroup2" => 0x6367_7270,
        "mqueue" => 0x1980_2202,
        _ => 0,
    }
}

/// `statmount(req, buf, bufsize, flags)`: what `req.param` asks about mount `req.mnt_id`.
fn statmount(req: u64, buf: u64, bufsize: u64, flags: u64) -> i64 {
    const SB_BASIC: u64 = 1;
    const MNT_BASIC: u64 = 2;
    const PROPAGATE_FROM: u64 = 4;
    const MNT_ROOT: u64 = 8;
    const MNT_POINT: u64 = 0x10;
    const FS_TYPE: u64 = 0x20;
    const MNT_NS_ID: u64 = 0x40;
    const MNT_OPTS: u64 = 0x80;
    const SB_SOURCE: u64 = 0x200;
    const HDR: usize = 512;
    if flags != 0 {
        return EINVAL;
    }
    let hdr = match super::vfs::copy_in(req, 24) {
        Ok(h) => h,
        Err(e) => return e,
    };
    if u32::from_le_bytes(hdr[0..4].try_into().unwrap()) < 24 {
        return EINVAL;
    }
    let mnt_id = u64::from_le_bytes(hdr[8..16].try_into().unwrap());
    let mask = u64::from_le_bytes(hdr[16..24].try_into().unwrap());
    let all = listed();
    let Some(m) = all.iter().find(|m| UNIQUE_BASE + m.id as u64 == mnt_id) else { return -2 };
    let mut out = alloc::vec![0u8; HDR];
    let mut strings: Vec<u8> = Vec::new();
    let mut done = 0u64;
    let put_str = |strings: &mut Vec<u8>, s: &str| -> u32 {
        let at = strings.len() as u32;
        strings.extend_from_slice(s.as_bytes());
        strings.push(0);
        at
    };
    let p64 = |out: &mut [u8], o: usize, v: u64| out[o..o + 8].copy_from_slice(&v.to_le_bytes());
    let p32 = |out: &mut [u8], o: usize, v: u32| out[o..o + 4].copy_from_slice(&v.to_le_bytes());
    let ro = m.super_opts.split(',').any(|o| o == "ro");
    if mask & SB_BASIC != 0 {
        p32(&mut out, 16, 0);
        p32(&mut out, 20, m.id);
        p64(&mut out, 24, fs_magic(&m.fstype));
        p32(&mut out, 32, if ro { 1 } else { 0 }); // SB_RDONLY
        done |= SB_BASIC;
    }
    if mask & MNT_BASIC != 0 {
        p64(&mut out, 40, UNIQUE_BASE + m.id as u64);
        p64(&mut out, 48, UNIQUE_BASE + m.parent as u64);
        p32(&mut out, 56, m.id);
        p32(&mut out, 60, m.parent);
        let mut attr = 0u64;
        for o in m.opts.split(',') {
            attr |= match o {
                "ro" => 1,
                "nosuid" => 2,
                "nodev" => 4,
                "noexec" => 8,
                "noatime" => 0x10,
                "strictatime" => 0x20,
                "nodiratime" => 0x80,
                "nosymfollow" => 0x20_0000,
                _ => 0,
            };
        }
        p64(&mut out, 64, attr);
        // Propagation: MS_SHARED with a peer group, else MS_PRIVATE
        let peer = m.optional.split(' ').find_map(|o| o.strip_prefix("shared:")).and_then(|v| v.parse::<u64>().ok());
        p64(&mut out, 72, if peer.is_some() { MS_SHARED } else { MS_PRIVATE });
        p64(&mut out, 80, peer.unwrap_or(0));
        done |= MNT_BASIC;
    }
    if mask & PROPAGATE_FROM != 0 {
        p64(&mut out, 96, 0);
        done |= PROPAGATE_FROM;
    }
    if mask & MNT_ROOT != 0 {
        let at = put_str(&mut strings, &m.root);
        p32(&mut out, 104, at);
        done |= MNT_ROOT;
    }
    if mask & MNT_POINT != 0 {
        let at = put_str(&mut strings, &m.point);
        p32(&mut out, 108, at);
        done |= MNT_POINT;
    }
    if mask & FS_TYPE != 0 {
        let at = put_str(&mut strings, &m.fstype);
        p32(&mut out, 36, at);
        done |= FS_TYPE;
    }
    if mask & MNT_NS_ID != 0 {
        let ns = super::proc::PROCS.lock().get(&super::proc::current_ids().1).map_or(0, |p| p.ns.mnt);
        p64(&mut out, 112, ns);
        done |= MNT_NS_ID;
    }
    if mask & MNT_OPTS != 0 {
        // The file system's own options (rw/ro are flags, not options)
        let opts: Vec<&str> = m.super_opts.split(',').filter(|o| *o != "rw" && *o != "ro").collect();
        let at = put_str(&mut strings, &opts.join(","));
        p32(&mut out, 4, at);
        done |= MNT_OPTS;
    }
    if mask & SB_SOURCE != 0 {
        let at = put_str(&mut strings, &m.source);
        p32(&mut out, 124, at);
        done |= SB_SOURCE;
    }
    let total = HDR + strings.len();
    p32(&mut out, 0, total as u32);
    p64(&mut out, 8, done);
    out.extend_from_slice(&strings);
    if (bufsize as usize) < total {
        return -75; // EOVERFLOW
    }
    if super::vfs::copy_out(buf, &out).is_err() {
        return EFAULT;
    }
    0
}

/// The new mount API's system calls: open_tree (428), move_mount (429), fsopen (430),
/// fsconfig (431), fsmount (432), fspick (433), mount_setattr (442).
pub fn dispatch_new(num: u64, a: [u64; 6]) -> i64 {
    let _ = EROFS;
    // wave7 G7-7: the file service's copy follows every change (statmount/listmount read only)
    let r = dispatch_new_inner(num, a);
    // (the new API's descriptors may name another namespace's mounts: every namespace)
    if !matches!(num, 457 | 458) {
        bump_all();
    }

    r
}

fn dispatch_new_inner(num: u64, a: [u64; 6]) -> i64 {
    match num {
        428 => open_tree(a[0], a[1], a[2]),
        429 => move_mount(a[0], a[1], a[2], a[3], a[4]),
        430 => fsopen(a[0], a[1]),
        431 => fsconfig(a[0], a[1], a[2], a[3], a[4]),
        432 => fsmount(a[0], a[1], a[2]),
        433 => fspick(a[0], a[1], a[2]),
        457 => statmount(a[0], a[1], a[2], a[3]),
        458 => listmount(a[0], a[1], a[2], a[3]),
        _ => mount_setattr(a[0], a[1], a[2], a[3], a[4]),
    }
}

/// Handles `pivot_root` (155), `mount` (165) and `umount2` (166).
///
/// # Arguments
/// * `num` - System call number.
/// * `a` - Argument registers.
///
/// # Returns
/// `Some(result)` for these calls, `None` otherwise.
pub fn dispatch(num: u64, a: [u64; 6]) -> Option<i64> {
    let r = match num {
        155 => pivot_root(a[0], a[1]),
        165 => mount(a[0], a[1], a[2], a[3], a[4]),
        166 => umount2(a[0], a[1]),
        _ => return None,
    };
    // wave7 G7-7: the file service's copy follows every change
    bump(current_ns_id());
    Some(r)
}

// wave7 G7-7 begin: the mounts step — vfs-server's copy of these tables
//
// This table stays the one owner of every namespace's mounts (wave 7); the file service
// walks with a copy it takes by generation (`LX_FH_MNTTAB`, `crate::lx::fileh`). Every change
// moves the namespace's generation on ([`bump`]): after each mount system call, a namespace
// copy and a FUSE mount or unmount of the initial namespace. A call carries its namespace's
// generation (`LxCall::mnt_gen`); the service takes the table again when its copy is older.

/// The last generation handed out (each change takes the next one).
static MNT_GEN: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);
/// The initial namespace's generation (its FUSE mounts; 0: none ever).
static NS0_GEN: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);
/// The other namespaces: `(generation, whether the file service can walk the table)`.
static GENS: Mutex<BTreeMap<u64, (u64, bool)>> = Mutex::new(BTreeMap::new());

/// [`VfsMount::kind`]: as `LX_MNT_HOLE`, `LX_MNT_TREE`, `LX_MNT_TMPFS`, `LX_MNT_KERNEL`.
pub const VFS_HOLE: u32 = 0;
/// See [`VFS_HOLE`].
pub const VFS_TREE: u32 = 1;
/// See [`VFS_HOLE`].
pub const VFS_TMPFS: u32 = 2;
/// See [`VFS_HOLE`].
pub const VFS_KERNEL: u32 = 3;

/// One mount as the file service sees it (`LxMntRec`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub struct VfsMount {
    /// `VFS_*`.
    pub kind: u32,
    /// `MS_*` flags.
    pub flags: u32,
    /// Its parent mount (1-based, 0: none).
    pub parent: u32,
    /// The directory it covers.
    pub mountpoint: u64,
    /// Its root object.
    pub root: u64,
    /// wave17 GB: a FUSE mount of a block device (`fuseblk`): the device's number as
    /// `stat` shows it (0: none). Linux's fuseblk files have the block device's `st_dev`;
    /// KDE (`KFileSystemType`) looks it up in udev to tell a stick from a network mount.
    pub dev: u32,
}

/// Whether named mount `m` is served somewhere else than where it is (what [`canonical`]
/// rebases): the file service hands everything below it to the kernel.
fn named_elsewhere(m: &Mount) -> bool {
    match (&m.serves, m.fstype.as_str()) {
        (Some(served), _) => *served != m.path,
        (None, "devtmpfs") => m.path != "/dev",
        _ => false,
    }
}

/// Mount `m` as the file service sees it; `None`: it cannot walk this table.
fn vfs_mount(m: &Mount) -> Option<VfsMount> {
    let flags = m.flags as u32;
    // (a nosymfollow mount changes the walk's rules: the kernel walks such tables)
    if m.flags & MS_NOSYMFOLLOW != 0 {
        return None;
    }
    let mut root = m.root; // wave11 GF
    let located = m.mountpoint != 0 && m.mountpoint != u64::MAX;
    let kind = match m.kind {
        // wave11 GF begin: what the file service walks or redirects itself, wherever the mount
        // is (a mount on top of one of these is seen too, as on Linux): the pool's `/dev`
        // (and a device node bound from it: its devices are pool nodes since wave 10), proc
        // and devpts by their services
        Kind::Named if located && m.fstype == "devtmpfs" && m.root != 0 && m.root >> 62 == 0 && m.root < u64::MAX - 1 => VFS_TREE,
        Kind::Named if located && m.serves.as_deref() == Some("/proc") => crate::ipc::protocol::LX_MNT_PROC,
        Kind::Named if located && m.serves.as_deref() == Some("/dev/pts") => crate::ipc::protocol::LX_MNT_DEVPTS,
        // wave11 GF end
        // wave13 GKW: a bind of a directory below a proc mount onto itself or elsewhere below
        // one (bubblewrap's /proc/sys made read-only): lx-proc serves that whole tree, the walk
        // never meets it
        Kind::Named if !located && m.serves.as_deref().is_some_and(|s| s.starts_with("/proc/")) => VFS_HOLE,
        Kind::Named if named_elsewhere(m) => {
            // (a mount point the kernel could not locate: only its path names it)
            if !located {
                return None;
            }
            root = 0; // wave11 GF
            VFS_KERNEL
        }
        Kind::Named => VFS_HOLE,
        Kind::Tree { .. } if m.root == 0 || m.root == u64::MAX => return None,
        // (a mount on something the kernel could not locate: only its path names it)
        Kind::Tree { .. } if m.parent != 0 && (m.mountpoint == 0 || m.mountpoint == u64::MAX) => return None,
        // wave9 G6b-2: a connection of vfs-server's: it walks into it itself
        Kind::Tree { .. } if super::fuse_svc::is_remote(m.root) => crate::ipc::protocol::LX_MNT_FUSE,
        Kind::Tree { .. } if super::fuse::is_fuse(m.root) => VFS_KERNEL,
        Kind::Tree { tmpfs: Some(_) } => VFS_TMPFS,
        Kind::Tree { tmpfs: None } => VFS_TREE,
    };
    let dev = super::fuse::blk_dev(&m.fstype, &m.source) as u32; // wave17 GB
    Some(VfsMount { kind, flags, parent: m.parent as u32, mountpoint: m.mountpoint, root, dev })
}

/// The file service's view of table `t`; `None` when it cannot walk it.
fn vfs_mounts(t: &MountNs) -> Option<Vec<VfsMount>> {
    t.mounts.iter().map(|m| match m {
        Some(m) => vfs_mount(m),
        None => Some(VfsMount::default()),
    }).collect()
}

// wave16 GM begin
/// Every change of any mount table (`bump`): `/proc/*/mountinfo` and `mounts` descriptors
/// report `POLLPRI | POLLERR` once it moved past what they last saw, as Linux's do (udisks2
/// and libmount's monitor reread the table only then).
pub static MOUNT_EVENTS: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);
// wave16 GM end

/// Namespace `ns` changed (0: the initial namespace's FUSE mounts): its generation moves on.
pub fn bump(ns: u64) {
    // wave16 GM begin: watchers of mountinfo hear of it
    MOUNT_EVENTS.fetch_add(1, Ordering::AcqRel);
    #[cfg(target_os = "uefi")]
    crate::lx::procsnap::glue::mounts_changed();
    // wave16 GM end
    if ns == 0 {
        // (never backwards, whatever order concurrent bumps finish in)
        let gen = MNT_GEN.fetch_add(1, Ordering::AcqRel) + 1;
        NS0_GEN.fetch_max(gen, Ordering::AcqRel);
        return;
    }
    // Under the generations' lock (order: GENS, then NAMESPACES and the table): the
    // generation and whether the table can be walked are taken together, and a later bump
    // always stores a later generation
    let mut g = GENS.lock();
    let ok = match table(ns) {
        Some(t) => vfs_mounts(&t.lock()).is_some(),
        None => {
            g.remove(&ns);
            return;
        }
    };
    let gen = MNT_GEN.fetch_add(1, Ordering::AcqRel) + 1;
    g.insert(ns, (gen, ok));
}

/// Every namespace's generation moves on (a call of the new mount API may have acted on a
/// mount object of another namespace).
pub fn bump_all() {
    bump(0);
    let ids: Vec<u64> = NAMESPACES.lock().keys().copied().collect();
    for ns in ids {
        bump(ns);
    }
}

/// The generation of namespace `ns`'s table for a call to the file service; `None` when
/// the service cannot walk it (or the answer is not at hand without waiting: the kernel
/// answers the call then).
pub fn vfs_gen(ns: u64) -> Option<u64> {
    if ns == 0 {
        return Some(NS0_GEN.load(Ordering::Acquire));
    }
    let g = GENS.try_lock()?;
    g.get(&ns).and_then(|&(gen, ok)| ok.then_some(gen))
}

/// Namespace `ns`'s table for the file service: `(generation, root mount, mounts)` (slot
/// `i` = mount `i + 1`). `Err(-ESRCH)`: no such namespace; `Err(-EOPNOTSUPP)`: one it cannot
/// walk. The generation is read before the table, so the table is at least that new.
pub fn vfs_table(ns: u64) -> Result<(u64, u32, Vec<VfsMount>), i64> {
    const ESRCH: i64 = -3;
    const EOPNOTSUPP: i64 = -95;
    if ns == 0 {
        let gen = NS0_GEN.load(Ordering::Acquire);
        // (wave10 GV2, review 1: with their flags: nodev for device opens there)
        // (wave17 GB: and a stick's block device)
        let list = super::fuse::ns0_snapshot();
        let mounts = list.iter().map(|m| VfsMount { kind: if super::fuse_svc::is_remote(m.root) { crate::ipc::protocol::LX_MNT_FUSE } else { VFS_KERNEL }, flags: m.flags as u32, parent: 0, mountpoint: m.mountpoint, root: m.root, dev: m.blk_dev() as u32 }).collect();
        return Ok((gen, 0, mounts));
    }
    let gen = GENS.lock().get(&ns).map(|g| g.0).ok_or(ESRCH)?;
    let t = table(ns).ok_or(ESRCH)?;
    let t = t.lock();
    let mounts = vfs_mounts(&t).ok_or(EOPNOTSUPP)?;
    Ok((gen, t.root as u32, mounts))
}

/// Forgets the generations of namespaces that have no table any more.
fn forget_gens() {
    // (under the generations' lock, each checked against the namespaces then: one made
    // meanwhile keeps its generation)
    let mut g = GENS.lock();
    g.retain(|ns, _| table(*ns).is_some());
}
// wave7 G7-7 end

// wave8 GF begin: vfs-server decides the mount changes; this table is its write-through copy
//
// vfs-server (wave 8, Group F) serves `mount`, `umount2` and `pivot_root` of the programs it
// serves: it reads a namespace's whole table (`LX_FH_MNTGET`, [`full_table`]), decides the
// change, and writes the table back (`LX_FH_MNTPUT`, [`put_table`]) before it answers. The
// kernel keeps the table because its own code still walks it (FUSE, `/dev`, every call
// vfs-server sends back, exec's nosuid/noexec, statfs) and because it is the switch back
// (`lx.vfs=kernel`, `lx=kernel`, vfs-server down for good). The kernel's own changes (FUSE
// mounts, the new mount API, namespace copies, dead namespaces) stay; vfs-server takes the
// table again before each change, and a write whose table changed meanwhile is refused
// (compare and set on the table's hash, `mntrec`).

use super::mntrec::{self, MntRec, MntTable, MK_NAMED, MK_TREE};

const EAGAIN: i64 = -11;
const ESRCH_: i64 = -3;

/// Mount `m` as a record.
fn to_rec(m: &Mount) -> MntRec {
    let (kind, tmpfs) = match m.kind {
        Kind::Tree { tmpfs } => (MK_TREE, tmpfs.unwrap_or(0)),
        Kind::Named => (MK_NAMED, 0),
    };
    MntRec {
        id: m.id,
        parent: m.parent as u32,
        kind,
        tmpfs,
        mountpoint: m.mountpoint,
        root: m.root,
        flags: m.flags,
        propagation: m.propagation,
        fstype: m.fstype.clone(),
        source: m.source.clone(),
        path: m.path.clone(),
        serves: m.serves.clone(),
    }
}

/// A record as a mount.
fn from_rec(r: &MntRec) -> Mount {
    Mount {
        id: r.id,
        parent: r.parent as usize,
        mountpoint: r.mountpoint,
        root: r.root,
        kind: if r.kind == MK_NAMED { Kind::Named } else { Kind::Tree { tmpfs: (r.tmpfs != 0).then_some(r.tmpfs) } },
        flags: r.flags & PER_MOUNT,
        propagation: r.propagation & PROPAGATION,
        fstype: r.fstype.clone(),
        source: r.source.clone(),
        path: r.path.clone(),
        serves: r.serves.clone(),
    }
}

/// Table `t` as records (no generation, its hash set).
fn as_table(t: &MountNs) -> MntTable {
    let mut out = MntTable {
        gen: 0,
        hash: 0,
        root: t.root as u32,
        system_root: t.system_root,
        slots: t.mounts.iter().map(|m| m.as_ref().map(to_rec)).collect(),
    };
    out.hash = mntrec::hash_of(&out);
    out
}

/// [`LX_FH_MNTGET`](crate::ipc::protocol::LX_FH_MNTGET): namespace `ns`'s whole table
/// (`-ESRCH`: none; the initial namespace has none, its layout is fixed).
pub fn full_table(ns: u64) -> Result<MntTable, i64> {
    // (order as `bump`: the generations, then the namespaces and the table)
    let g = GENS.lock();
    let gen = g.get(&ns).map_or(0, |e| e.0);
    let t = table(ns).ok_or(ESRCH_)?;
    let mut out = as_table(&t.lock());
    drop(g);
    out.gen = gen;
    Ok(out)
}

/// [`LX_FH_MNTPUT`](crate::ipc::protocol::LX_FH_MNTPUT): namespace `ns`'s table becomes
/// `new` if it still is the one `new.hash` names (`-EAGAIN` otherwise: someone changed it
/// since it was read). Mount roots are held and let go by difference, tmpfs trees no table
/// holds any more are removed, the generation moves on. Returns how many trees were
/// removed (the kernel's removals on the file service's thread post no change notes: the
/// service forgets its caches itself).
pub fn put_table(ns: u64, new: &MntTable) -> Result<u32, i64> {
    new.check()?;
    if ns == 0 {
        return Err(EPERM);
    }
    let (old_roots, old_tmpfs, new_roots) = {
        let g = GENS.lock();
        let t = table(ns).ok_or(ESRCH_)?;
        let mut t = t.lock();
        let cur = as_table(&t);
        if cur.hash != new.hash {
            return Err(EAGAIN);
        }
        // (the system root is the namespace's, never the writer's)
        if new.system_root != cur.system_root {
            return Err(EINVAL);
        }
        let old_roots = mntrec::tree_roots(&cur);
        let old_tmpfs: Vec<u32> = cur.live().filter(|(_, m)| m.kind == MK_TREE && m.tmpfs != 0).map(|(_, m)| m.tmpfs).collect();
        // (a new mount comes with id 0: it gets the next one, as the kernel's own)
        t.mounts = new
            .slots
            .iter()
            .map(|s| {
                s.as_ref().map(|r| {
                    let mut m = from_rec(r);
                    if m.id == 0 {
                        m.id = new_id();
                    }
                    m
                })
            })
            .collect();
        t.root = new.root as usize;
        drop(t);
        drop(g);
        (old_roots, old_tmpfs, mntrec::tree_roots(new))
    };
    bump(ns);
    let (take, release) = mntrec::root_changes(&old_roots, &new_roots);
    hold_roots(&take, true);
    hold_roots(&release, false);
    let mut removed = 0;
    for n in old_tmpfs {
        if !tmpfs_in_use(n) {
            removed += 1;
        }
        release_tmpfs(n);
    }
    pins_sweep_all(); // w26-k
    Ok(removed)
}

/// [`vfs_gen`] waiting for the generations' lock (the mount calls, on the ordinary path:
/// a busy lock must not send them to the kernel's copy of the rules).
pub fn vfs_gen_wait(ns: u64) -> Option<u64> {
    if ns == 0 {
        return Some(NS0_GEN.load(Ordering::Acquire));
    }
    GENS.lock().get(&ns).and_then(|&(gen, ok)| ok.then_some(gen))
}

/// [`LX_FH_TMPFSID`](crate::ipc::protocol::LX_FH_TMPFSID): a new tmpfs id and the hidden
/// pool directory its tree goes in (named by the id), made and emptied of a previous
/// boot's trees on first use. The kernel's own tmpfs mounts take ids from the same counter.
pub fn tmpfs_new() -> Result<(u32, u64), i64> {
    let dir = tmpfs_dir()?;
    Ok((NEXT_TMPFS.fetch_add(1, Ordering::Relaxed), dir))
}
// wave8 GF end
