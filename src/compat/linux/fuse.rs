//! # FUSE
//!
//! File systems served by user-space daemons through `/dev/fuse` (char 10:229), with the
//! Linux FUSE protocol (7.14): the daemon reads requests from its descriptor and writes the
//! replies back. `fusermount3` mounts a connection (`mount(2)` with `fd=N`); the files below
//! the mount point are then the daemon's.
//!
//! A daemon's files have inode numbers of their own: [`FUSE_BIT`], the connection and an
//! index into the connection's node table (`1` is the root). The file server client
//! ([`crate::fs::zfs::ZfsServer`]) sends every operation on such an inode here, and path
//! lookups cross between the pool and FUSE mounts at mount points ([`walk`]).
//!
//! Since wave 9 (Group 6b-2) vfs-server is the FUSE client: `/dev/fuse` is its object, it
//! speaks the protocol, keeps the node tables and the daemon's handles. Its files' inode
//! numbers carry a connection of [`super::fuse_svc`] (`FUSE_SVC_CONN` and above), and every
//! operation on one that reaches the kernel (handle I/O, calls vfs-server sends back) is
//! forwarded there. Wave 9's closing (Group 9-C) deleted the kernel's own client (protocol
//! engine, node tables, its `/dev/fuse`; the switch back `lx.fuse=kernel`/`lx.vfs=kernel`).
//! Left here: the inode numbering, the initial namespace's FUSE mount list, the walk across
//! FUSE mounts, `mount(2)` of a vfs-server connection, and the forwarders.

use alloc::string::String;
use alloc::vec::Vec;

use spin::Mutex;

use crate::fs::zfs::fsproto::{Attr, ReaddirEntry, SetAttr};

const EBADF: i64 = -9;
const EXDEV: i64 = -18;
const ENOTDIR: i64 = -20;
const EINVAL: i64 = -22;
const ELOOP: i64 = -40;
const ENOTCONN: i64 = -107;

/// Marks a FUSE inode (bit 63 clear: `u64::MAX` and its neighbours are Hydra's own).
pub const FUSE_BIT: u64 = 1 << 62;
const CONN_SHIFT: u32 = 40;
const LOCAL_MASK: u64 = (1 << CONN_SHIFT) - 1;

/// `/dev/fuse`.
pub const RDEV: u64 = super::chardev::makedev(10, 229);

// setattr `valid` bits
const FATTR_MODE: u32 = 1;
const FATTR_UID: u32 = 2;
const FATTR_GID: u32 = 4;
const FATTR_SIZE: u32 = 8;
const FATTR_ATIME: u32 = 16;
const FATTR_MTIME: u32 = 32;

const S_IFMT: u32 = 0o170000;
const S_IFLNK: u32 = 0o120000;
const S_IFDIR: u32 = 0o040000;


/// Whether `ino` is a file of a FUSE daemon.
pub fn is_fuse(ino: u64) -> bool {
    ino >> 62 == 1
}

/// wave17 GB: the connection of FUSE inode `ino`.
pub fn conn_of(ino: u64) -> u16 {
    split(ino).0
}

fn split(ino: u64) -> (u16, u64) {
    (((ino & !FUSE_BIT) >> CONN_SHIFT) as u16, ino & LOCAL_MASK)
}

// ----------------------------------------------------------------------
// Mounts in the initial namespace (other namespaces keep theirs in their tables)
// ----------------------------------------------------------------------

/// A FUSE mount of the initial mount namespace.
#[derive(Clone)]
pub struct Ns0Mount {
    /// The directory mounted on.
    pub mountpoint: u64,
    /// The mount's root inode.
    pub root: u64,
    /// Mount point path.
    pub path: String,
    /// File system type (`fuse.<name>`).
    pub fstype: String,
    /// Source (the daemon's name).
    pub source: String,
    /// Options as `/proc/mounts` shows them.
    pub opts: String,
    /// wave10 GV2 (review 1): `mount(2)`'s per-mount flags (`MS_RDONLY`, `MS_NOSUID`,
    /// `MS_NODEV`, `MS_NOEXEC`), enforced: exec's nosuid/noexec, device opens' nodev.
    pub flags: u64,
    /// w20-k (review 1): a `fuseblk` mount's block device as `stat` encodes it, from
    /// vfs-server's walk of the source (links followed); 0: none ([`Ns0Mount::blk_dev`]
    /// falls back to the source's name).
    pub blk: u64,
}

impl Ns0Mount {
    /// The block device (as `stat` encodes it) the mount reads: the device vfs-server found
    /// at the source, else the one the source names ([`blk_dev`]); 0: not a fuseblk mount.
    pub fn blk_dev(&self) -> u64 {
        if self.blk != 0 && (self.fstype == "fuseblk" || self.fstype.starts_with("fuseblk.")) {
            return self.blk;
        }
        blk_dev(&self.fstype, &self.source)
    }
}

static NS0: Mutex<Vec<Ns0Mount>> = Mutex::new(Vec::new());

/// The initial namespace's FUSE mounts as a mount list for the file server:
/// `(mountpoint, root, parent mount 0)`.
pub fn ns0_list() -> Vec<(u64, u64, usize)> {
    NS0.lock().iter().map(|m| (m.mountpoint, m.root, 0)).collect()
}

/// wave17 GB (review 1): whether `ino` is the mount point of one of the initial
/// namespace's FUSE mounts.
pub fn ns0_is_mountpoint(ino: u64) -> bool {
    NS0.lock().iter().any(|m| m.mountpoint == ino)
}

/// Whether the initial namespace has FUSE mounts.
pub fn ns0_any() -> bool {
    !NS0.lock().is_empty()
}

/// The mount (1-based index in [`ns0_list`]) a FUSE inode of the initial namespace lies in.
pub fn ns0_mnt_of(ino: u64) -> usize {
    if !is_fuse(ino) {
        return 0;
    }
    let c = split(ino).0;
    NS0.lock().iter().position(|m| split(m.root).0 == c).map_or(0, |i| i + 1)
}

/// The initial namespace's FUSE mounts.
pub fn ns0_snapshot() -> Vec<Ns0Mount> {
    NS0.lock().clone()
}

/// Records a FUSE mount of the initial namespace.
pub fn ns0_add(m: Ns0Mount) {
    NS0.lock().push(m);
    super::mount::bump(0); // wave7 G7-7: vfs-server's copy follows
}

/// Unmounts the initial namespace's FUSE mount whose root is `root`; the daemon's reads
/// end with `ENODEV`.
pub fn ns0_remove(root: u64) -> bool {
    let mut l = NS0.lock();
    let Some(i) = l.iter().position(|m| m.root == root) else { return false };
    l.remove(i);
    drop(l);
    super::mount::bump(0); // wave7 G7-7: vfs-server's copy follows
    super::fuse_svc::abort(split(root).0); // wave9 G6b-2
    true
}

/// `/proc/mounts` lines of the initial namespace's FUSE mounts.
pub fn ns0_mounts_text() -> String {
    let mut out = String::new();
    for m in NS0.lock().iter() {
        out.push_str(&alloc::format!("{} {} {} {} 0 0\n", m.source, m.path, m.fstype, m.opts));
    }
    out
}

// wave16 GM begin
/// The device numbers Linux's mountinfo shows for a `fuseblk` mount: its block device's
/// (`/dev/sdXN`: 8, disk index * 16 + partition, as Hydra numbers SCSI disks). udisks2 finds
/// the mount of a USB stick (ntfs-3g, fusefatfs, exfat-fuse) only through them. `None` for
/// other mounts and sources.
pub fn fuseblk_dev(fstype: &str, source: &str) -> Option<(u32, u32)> {
    if fstype != "fuseblk" && !fstype.starts_with("fuseblk.") {
        return None;
    }
    let n = source.strip_prefix("/dev/")?;
    // w20-k: a mapped device (an unlocked BitLocker volume), by its node or by its
    // /dev/mapper name (udisks2 mounts the latter, and finds the mount by the number)
    if let Some(m) = n.strip_prefix("dm-") {
        return m.parse::<u32>().ok().filter(|&m| m < 256).map(|m| (253, m));
    }
    if let Some(name) = n.strip_prefix("mapper/") {
        #[cfg(target_os = "uefi")]
        return super::dm::minor_by_name(name).map(|m| (253, m));
        #[cfg(not(target_os = "uefi"))]
        return {
            let _ = name;
            None
        };
    }
    let cut = n.find(|c: char| c.is_ascii_digit()).unwrap_or(n.len());
    let (disk, part) = n.split_at(cut);
    let index = crate::fs::blockdev::sd_index(disk)? as u32;
    let part: u32 = if part.is_empty() { 0 } else { part.parse().ok()? };
    (part <= 15 && index <= 255).then_some((8, index * 16 + part))
}
// wave16 GM end

/// wave17 GB: the device number (as `stat` encodes it) of the block device a `fuseblk`
/// mount of type `fstype` from `source` reads (0: not one).
pub fn blk_dev(fstype: &str, source: &str) -> u64 {
    fuseblk_dev(fstype, source).map_or(0, |(a, b)| super::chardev::makedev(a as u64, b as u64))
}

/// `/proc/self/mountinfo` lines of the initial namespace's FUSE mounts.
pub fn ns0_mountinfo_text() -> String {
    let mut out = String::new();
    for (i, m) in NS0.lock().iter().enumerate() {
        let id = 4000 + i;
        // wave16 GM: a fuseblk mount names its block device (udisks finds a stick's mount by it)
        // (w20-k, review 1: the device the source resolves to, as vfs-server walked it)
        let blk = m.blk_dev();
        let devs = if blk != 0 { alloc::format!("{}:{}", (blk >> 8) & 0xFFF, (blk & 0xFF) | ((blk >> 12) & !0xFF)) } else { alloc::format!("0:{}", 60 + split(m.root).0 as u32) };
        out.push_str(&alloc::format!("{} 2069 {} / {} {} - {} {} {}\n", id, devs, m.path, m.opts.split(',').take(4).collect::<Vec<_>>().join(","), m.fstype, m.source, m.opts));
    }
    out
}

/// The directory a FUSE inode was found in and its name there (`None` for a root).
pub fn name_of(ino: u64) -> Option<(u64, Vec<u8>)> {
    if super::fuse_svc::is_remote(ino) {
        return super::fuse_svc::name_of(ino); // wave9 G6b-2
    }
    None
}

/// The mount point of the initial namespace's FUSE mount whose root is `ino`.
pub fn ns0_mountpoint(ino: u64) -> Option<u64> {
    NS0.lock().iter().find(|m| m.root == ino).map(|m| m.mountpoint)
}

/// Device number `stat` reports for a FUSE file.
pub fn dev(ino: u64) -> u64 {
    // wave17 GB: a stick's FUSE mount (`fuseblk`) shows its block device, as on Linux
    let c = split(ino).0;
    // (review 2: a mount of the initial namespace, fuseblk or not, needs no look at the
    // other namespaces' tables: a portal's or sshfs's stat stays cheap)
    let blk = match NS0.lock().iter().find(|m| split(m.root).0 == c) {
        Some(m) => m.blk_dev(),
        None => super::mount::fuse_blk_dev(c),
    };
    if blk != 0 {
        return blk;
    }
    super::chardev::makedev(0, 60 + c as u64)
}

/// The inode number the daemon gave `ino`.
pub fn user_ino(ino: u64) -> u64 {
    if super::fuse_svc::is_remote(ino) {
        return super::fuse_svc::user_ino(ino); // wave9 G6b-2
    }
    split(ino).1
}

// ----------------------------------------------------------------------
// Path lookup across FUSE mounts
// ----------------------------------------------------------------------

/// How a walk in a FUSE file system ended.
pub enum Walk {
    /// At `(ino, mount)`.
    Done(u64, usize),
    /// It left the file system: go on from `(ino, mount)` (a pool directory) with `rest`.
    Out(u64, usize, Vec<u8>),
}

fn components(path: &[u8]) -> Vec<Vec<u8>> {
    path.split(|&b| b == b'/').filter(|c| !c.is_empty() && *c != b".").map(|c| c.to_vec()).collect()
}

fn join(stack: &[Vec<u8>]) -> Vec<u8> {
    // `stack` is reversed (the next component last)
    let mut out = Vec::new();
    for c in stack.iter().rev() {
        if !out.is_empty() {
            out.push(b'/');
        }
        out.extend_from_slice(c);
    }
    out
}

/// Walks `rest` from FUSE directory `(cur, mnt)` within mount list `mounts`
/// (`(mountpoint, root, parent)`, 1-based). `..` at a mount's root leaves the mount; a
/// symbolic link to an absolute path goes on from `(root, root_mnt)`.
#[allow(clippy::too_many_arguments)]
pub fn walk(cur: u64, mnt: usize, rest: &[u8], follow: bool, mounts: &[(u64, u64, usize)], root: u64, root_mnt: usize, links: &mut u32) -> Result<Walk, i64> {
    let (mut cur, mut mnt) = (cur, mnt);
    let mut stack = components(rest);
    stack.reverse();
    while let Some(c) = stack.pop() {
        if c == b".." {
            if (cur, mnt) == (root, root_mnt) {
                continue;
            }
            if mnt != 0 && mounts.get(mnt - 1).is_some_and(|m| m.1 == cur) {
                let m = mounts[mnt - 1];
                stack.push(c);
                if !is_fuse(m.0) {
                    return Ok(Walk::Out(m.0, m.2, join(&stack)));
                }
                cur = m.0;
                mnt = m.2;
                continue;
            }
            cur = parent(cur)?;
            continue;
        }
        let (next, attr) = lookup_attr(cur, &c)?;
        let last = stack.is_empty();
        if attr.mode & S_IFMT == S_IFLNK && (!last || follow) {
            *links += 1;
            if *links > 40 {
                return Err(ELOOP);
            }
            let target = readlink(next)?;
            let mut more = components(&target);
            more.reverse();
            if target.first() == Some(&b'/') {
                stack.extend(more);
                return Ok(Walk::Out(root, root_mnt, join(&stack)));
            }
            stack.extend(more);
            continue;
        }
        if !last && attr.mode & S_IFMT != S_IFDIR {
            return Err(ENOTDIR);
        }
        let (mut n, mut m) = (next, mnt);
        for _ in 0..=mounts.len() {
            match mounts.iter().rposition(|x| x.0 == n && x.2 == m) {
                Some(i) => {
                    n = mounts[i].1;
                    m = i + 1;
                }
                None => break,
            }
        }
        if !is_fuse(n) {
            return Ok(Walk::Out(n, m, join(&stack)));
        }
        cur = n;
        mnt = m;
    }
    Ok(Walk::Done(cur, mnt))
}

fn parent(ino: u64) -> Result<u64, i64> {
    remote(ino)?;
    super::fuse_svc::parent(ino) // wave9 G6b-2
}

/// `ENOTCONN` for a FUSE inode that is not of a vfs-server connection (wave9 G9-C: the
/// kernel's own client is gone, so no such inode is handed out any more).
fn remote(ino: u64) -> Result<(), i64> {
    if super::fuse_svc::is_remote(ino) { Ok(()) } else { Err(ENOTCONN) }
}

// ----------------------------------------------------------------------
// Operations
// ----------------------------------------------------------------------

pub(super) fn u32_at(b: &[u8], o: usize) -> u32 {
    b.get(o..o + 4).map_or(0, |s| u32::from_le_bytes(s.try_into().unwrap()))
}

pub(super) fn u64_at(b: &[u8], o: usize) -> u64 {
    b.get(o..o + 8).map_or(0, |s| u64::from_le_bytes(s.try_into().unwrap()))
}

/// `struct fuse_attr` at `b` as Hydra's attributes of inode `ino`.
pub(super) fn attr_of(ino: u64, b: &[u8]) -> Attr {
    Attr {
        ino,
        size: u64_at(b, 8),
        blocks: u64_at(b, 16),
        atime: (u64_at(b, 24) as i64, u32_at(b, 48)),
        mtime: (u64_at(b, 32) as i64, u32_at(b, 52)),
        ctime: (u64_at(b, 40) as i64, u32_at(b, 56)),
        mode: u32_at(b, 60),
        nlink: u32_at(b, 64),
        uid: u32_at(b, 68),
        gid: u32_at(b, 72),
        rdev: u32_at(b, 76) as u64,
        ..Attr::default()
    }
}

/// Looks `name` up in FUSE directory `dir`: the inode and its attributes.
pub fn lookup_attr(dir: u64, name: &[u8]) -> Result<(u64, Attr), i64> {
    remote(dir)?;
    super::fuse_svc::lookup_attr(dir, name) // wave9 G6b-2
}

/// Looks `name` up in FUSE directory `dir`.
pub fn lookup(dir: u64, name: &[u8]) -> Result<u64, i64> {
    lookup_attr(dir, name).map(|r| r.0)
}

/// Attributes of FUSE inode `ino`.
pub fn getattr(ino: u64) -> Result<Attr, i64> {
    remote(ino)?;
    super::fuse_svc::getattr(ino) // wave9 G6b-2
}

/// Changes attributes of FUSE inode `ino`; returns the new ones.
pub fn setattr(ino: u64, set: SetAttr) -> Result<Attr, i64> {
    remote(ino)?;
    super::fuse_svc::setattr(ino, &setattr_in(set)) // wave9 G6b-2
}

/// `struct fuse_setattr_in` for `set`.
fn setattr_in(set: SetAttr) -> Vec<u8> {
    let mut valid = 0;
    let mode = set.mode.map(|m| {
        valid |= FATTR_MODE;
        m
    });
    let uid = set.uid.map(|u| {
        valid |= FATTR_UID;
        u
    });
    let gid = set.gid.map(|g| {
        valid |= FATTR_GID;
        g
    });
    let size = set.size.map(|s| {
        valid |= FATTR_SIZE;
        s
    });
    let atime = set.atime.map(|t| {
        valid |= FATTR_ATIME;
        t
    });
    let mtime = set.mtime.map(|t| {
        valid |= FATTR_MTIME;
        t
    });
    let mut a = Vec::with_capacity(88);
    a.extend_from_slice(&valid.to_le_bytes());
    a.extend_from_slice(&0u32.to_le_bytes());
    a.extend_from_slice(&0u64.to_le_bytes()); // fh
    a.extend_from_slice(&size.unwrap_or(0).to_le_bytes());
    a.extend_from_slice(&0u64.to_le_bytes()); // lock_owner
    a.extend_from_slice(&(atime.map_or(0, |t| t.0) as u64).to_le_bytes());
    a.extend_from_slice(&(mtime.map_or(0, |t| t.0) as u64).to_le_bytes());
    a.extend_from_slice(&0u64.to_le_bytes()); // ctime
    a.extend_from_slice(&atime.map_or(0, |t| t.1).to_le_bytes());
    a.extend_from_slice(&mtime.map_or(0, |t| t.1).to_le_bytes());
    a.extend_from_slice(&0u32.to_le_bytes()); // ctimensec
    a.extend_from_slice(&mode.unwrap_or(0).to_le_bytes());
    a.extend_from_slice(&0u32.to_le_bytes());
    a.extend_from_slice(&uid.unwrap_or(0).to_le_bytes());
    a.extend_from_slice(&gid.unwrap_or(0).to_le_bytes());
    a.extend_from_slice(&0u32.to_le_bytes());
    a
}

/// Target of FUSE symbolic link `ino`.
pub fn readlink(ino: u64) -> Result<Vec<u8>, i64> {
    remote(ino)?;
    super::fuse_svc::readlink(ino) // wave9 G6b-2
}

// wave17 GB (review 1) begin: inotify events of the kernel's changes to FUSE files
//
// The daemon's file system makes no events, and vfs-server sees only the name changes it
// decides itself: the kernel's writes, attribute changes and closes of written files post
// theirs here (`IN_MODIFY`, `IN_ATTRIB`, `IN_CLOSE_WRITE`), for a watch on the file and,
// with its name, for one on its directory, as Linux's VFS does. Before, a file copied to a
// USB stick showed in Dolphin with size 0 and never changed.

/// `(ino, directory and name, until ms)` of files events were posted for lately (the
/// directory is asked of vfs-server once a second per file, not for every write; review 2:
/// `None`, an unlinked file's, is kept as well).
#[cfg(target_os = "uefi")]
static NAMES: Mutex<Vec<(u64, Option<(u64, alloc::sync::Arc<[u8]>)>, u64)>> = Mutex::new(Vec::new());

/// Posts inotify event `mask` for FUSE inode `ino` (and its directory), when vfs-server
/// serves inotify and someone watches.
pub fn changed(ino: u64, mask: u32) {
    #[cfg(target_os = "uefi")]
    changed_live(ino, mask);
    #[cfg(not(target_os = "uefi"))]
    let _ = (ino, mask);
}

#[cfg(target_os = "uefi")]
fn changed_live(ino: u64, mask: u32) {
    if !is_fuse(ino) || !crate::lx::notifyfwd::want_close_write() {
        return;
    }
    crate::lx::notifyfwd::zfs_event(ino, mask, 0, b"");
    let now = crate::arch::pit::uptime_ms();
    // (the name shared, not copied: an `Arc`)
    let known = x86_64::instructions::interrupts::without_interrupts(|| NAMES.lock().iter().find(|e| e.0 == ino && e.2 > now).map(|e| e.1.clone()));
    let entry = known.unwrap_or_else(|| {
        let found = name_of(ino).map(|(dir, name)| (dir, alloc::sync::Arc::<[u8]>::from(name)));
        x86_64::instructions::interrupts::without_interrupts(|| {
            let mut v = NAMES.lock();
            v.retain(|e| e.0 != ino && e.2 > now);
            if v.len() >= 32 {
                v.remove(0);
            }
            v.push((ino, found.clone(), now + 1000));
        });
        found
    });
    let Some((dir, name)) = entry else { return };
    crate::lx::notifyfwd::zfs_event(dir, mask, 0, &name);
}

/// [`changed`] for attribute change `set` of `ino` (`attr`: the new attributes).
pub fn set_changed(ino: u64, set: &SetAttr, attr: &Attr) {
    const IN_MODIFY: u32 = 0x2;
    const IN_ATTRIB: u32 = 0x4;
    const IN_ISDIR: u32 = 0x4000_0000;
    let other = set.mode.is_some() || set.uid.is_some() || set.gid.is_some() || set.atime.is_some() || set.mtime.is_some();
    let m = if set.size.is_some() { IN_MODIFY } else { 0 } | if other { IN_ATTRIB } else { 0 };
    if m != 0 {
        changed(ino, if attr.mode & 0o170000 == 0o040000 { m | IN_ISDIR } else { m });
    }
}
// wave17 GB (review 1) end

/// Reads `ino` at `offset` into `buf`.
pub fn read(ino: u64, offset: u64, buf: &mut [u8]) -> Result<usize, i64> {
    remote(ino)?;
    super::fuse_svc::read(ino, offset, buf) // wave9 G6b-2
}

/// Writes `data` to `ino` at `offset`.
pub fn write(ino: u64, offset: u64, data: &[u8]) -> Result<usize, i64> {
    remote(ino)?;
    super::fuse_svc::write(ino, offset, data) // wave9 G6b-2
}

/// Up to `max` entries of directory `dir` from `cookie` (the daemon's offset) on.
pub fn readdir(dir: u64, cookie: u64, max: usize) -> Result<Vec<ReaddirEntry>, i64> {
    remote(dir)?;
    super::fuse_svc::readdir(dir, cookie, max) // wave9 G6b-2
}

/// The daemon's `fuse_dirent` records `r` as entries (at most `max`).
pub(super) fn dirents(r: &[u8], max: usize) -> Vec<ReaddirEntry> {
    let mut out = Vec::new();
    let mut o = 0;
    while o + 24 <= r.len() && out.len() < max {
        let ino = u64_at(&r, o);
        let off = u64_at(&r, o + 8);
        let namelen = u32_at(&r, o + 16) as usize;
        let dtype = u32_at(&r, o + 20) as u8;
        if o + 24 + namelen > r.len() {
            break;
        }
        out.push(ReaddirEntry { name: r[o + 24..o + 24 + namelen].to_vec(), ino, dtype, next_cookie: off });
        o += (24 + namelen + 7) & !7;
    }
    out
}

/// A file created in `dir`: the daemon's `create` (keeping the handle for writing), or
/// `mknod` when it has none.
pub fn create(dir: u64, name: &[u8], perm: u32) -> Result<u64, i64> {
    remote(dir)?;
    super::fuse_svc::create(dir, name, perm) // wave9 G6b-2
}

/// A node made in `dir`.
pub fn mknod(dir: u64, name: &[u8], mode: u32, rdev: u64) -> Result<u64, i64> {
    remote(dir)?;
    super::fuse_svc::mknod(dir, name, mode, rdev) // wave9 G6b-2
}

/// A directory made in `dir`.
pub fn mkdir(dir: u64, name: &[u8], perm: u32) -> Result<u64, i64> {
    remote(dir)?;
    super::fuse_svc::mkdir(dir, name, perm) // wave9 G6b-2
}

/// A symbolic link made in `dir`.
pub fn symlink(dir: u64, name: &[u8], to: &[u8]) -> Result<u64, i64> {
    remote(dir)?;
    super::fuse_svc::symlink(dir, name, to) // wave9 G6b-2
}

/// A hard link to `ino` made in `dir` (same file system only).
pub fn link(ino: u64, dir: u64, name: &[u8]) -> Result<(), i64> {
    if super::fuse_svc::is_remote(ino) && super::fuse_svc::is_remote(dir) {
        return super::fuse_svc::link(ino, dir, name); // wave9 G6b-2
    }
    Err(EXDEV)
}

/// Removes `name` from `dir`.
pub fn unlink(dir: u64, name: &[u8]) -> Result<(), i64> {
    remote(dir)?;
    super::fuse_svc::unlink(dir, name) // wave9 G6b-2
}

/// Removes directory `name` from `dir`.
pub fn rmdir(dir: u64, name: &[u8]) -> Result<(), i64> {
    remote(dir)?;
    super::fuse_svc::rmdir(dir, name) // wave9 G6b-2
}

/// Renames within one FUSE file system.
pub fn rename(sdir: u64, sname: &[u8], ddir: u64, dname: &[u8]) -> Result<(), i64> {
    if super::fuse_svc::is_remote(sdir) && super::fuse_svc::is_remote(ddir) {
        return super::fuse_svc::rename(sdir, sname, ddir, dname); // wave9 G6b-2
    }
    Err(EXDEV)
}

/// Extended attribute `name` of `ino`.
pub fn getxattr(ino: u64, name: &[u8]) -> Result<Vec<u8>, i64> {
    remote(ino)?;
    super::fuse_svc::getxattr(ino, name) // wave9 G6b-2
}

/// Names of `ino`'s extended attributes.
pub fn listxattr(ino: u64) -> Result<Vec<u8>, i64> {
    remote(ino)?;
    super::fuse_svc::listxattr(ino) // wave9 G6b-2
}

/// Sets extended attribute `name` of `ino`.
pub fn setxattr(ino: u64, name: &[u8], value: &[u8], flags: u32) -> Result<(), i64> {
    remote(ino)?;
    super::fuse_svc::setxattr(ino, name, value, flags) // wave9 G6b-2
}

/// Removes extended attribute `name` of `ino`.
pub fn removexattr(ino: u64, name: &[u8]) -> Result<(), i64> {
    remote(ino)?;
    super::fuse_svc::removexattr(ino, name) // wave9 G6b-2
}

/// The file system `ino` is in as `statfs` reports it (`struct statfs`, 120 bytes); a
/// daemon without `statfs` gets Linux's defaults.
pub fn statfs(ino: u64) -> Result<[u8; 120], i64> {
    remote(ino)?;
    super::fuse_svc::statfs(ino) // wave9 G6b-2
}

/// `struct statfs` of `ino`'s file system from the daemon's `fuse_statfs_out` `r` (empty:
/// Linux's defaults).
pub(super) fn statfs_of(ino: u64, r: &[u8]) -> [u8; 120] {
    let bsize = match u32_at(r, 40) {
        0 => 512,
        b => b,
    };
    let namelen = match u32_at(r, 44) {
        0 => 255,
        n => n,
    };
    let frsize = match u32_at(r, 48) {
        0 => bsize,
        f => f,
    };
    let vals: [u64; 7] = [0x6573_5546, bsize as u64, u64_at(r, 0), u64_at(r, 8), u64_at(r, 16), u64_at(r, 24), u64_at(r, 32)];
    let mut b = [0u8; 120];
    for (i, v) in vals.iter().enumerate() {
        b[i * 8..i * 8 + 8].copy_from_slice(&v.to_le_bytes());
    }
    b[56..60].copy_from_slice(&(dev(ino) as u32).to_le_bytes()); // f_fsid
    b[64..72].copy_from_slice(&(namelen as u64).to_le_bytes());
    b[72..80].copy_from_slice(&(frsize as u64).to_le_bytes());
    b
}

/// A descriptor opened `ino`.
pub fn open_ref(ino: u64) {
    if super::fuse_svc::is_remote(ino) {
        super::fuse_svc::open_ref(ino); // wave9 G6b-2
    }
}

/// A descriptor of `ino` closed: with the last, the daemon's handles are released (without
/// waiting for the daemon).
pub fn release(ino: u64) {
    if super::fuse_svc::is_remote(ino) {
        super::fuse_svc::release(ino); // wave9 G6b-2
    }
}

// ----------------------------------------------------------------------
// mount
// ----------------------------------------------------------------------

/// Options of a FUSE mount: `(fd, rootmode, user_id, group_id, allow_other)`.
fn options(data: &str) -> Result<(i32, u32, u32, u32, bool), i64> {
    let (mut fd, mut rootmode, mut uid, mut gid, mut other) = (None, None, None, None, false);
    for o in data.split(',') {
        let (k, v) = o.split_once('=').unwrap_or((o, ""));
        match k {
            "fd" => fd = v.parse::<i32>().ok(),
            "rootmode" => rootmode = u32::from_str_radix(v, 8).ok(),
            "user_id" => uid = v.parse::<u32>().ok(),
            "group_id" => gid = v.parse::<u32>().ok(),
            "allow_other" => other = true,
            _ => {}
        }
    }
    match (fd, rootmode, uid, gid) {
        (Some(f), Some(r), Some(u), Some(g)) => Ok((f, r, u, g, other)),
        _ => Err(EINVAL),
    }
}

/// The connection behind descriptor `fd` (an open `/dev/fuse`).
// wave9 G6b-2 begin
/// The slot of descriptor `fd` when it is an open `/dev/fuse` of vfs-server's (`None`: some
/// other descriptor, the kernel's own client decides).
fn remote_slot_of_fd(fd: i32) -> Result<u64, i64> {
    let d = crate::task::with_current_fds_mut(|fds| match fds.get(fd as usize) {
        Some(crate::fs::FileDescriptor::Device(d)) => Some(d.clone()),
        _ => None,
    })
    .ok_or(EBADF)?;
    // (wave9 G9-C: only vfs-server's `/dev/fuse`; the kernel's own is gone)
    let Some(o) = d.as_server() else { return Err(EINVAL) };
    if o.kind() != crate::ipc::protocol::LX_OBJ_KIND_FUSE {
        return Err(EINVAL);
    }
    o.slot().map(|s| s as u64).ok_or(EBADF)
}
// wave9 G6b-2 end

/// Mounts the connection named by `data`'s `fd=` on `(path, mountpoint)`.
///
/// # Returns
/// The connection's root directory, to enter in the caller's mount table (initial
/// namespace: `ns0` records the mount here).
pub fn mount(path: &str, mountpoint: u64, fstype: &str, source: &str, flags: u64, data: &str, ns0: bool) -> Result<u64, i64> {
    let (fd, _rootmode, uid, gid, other) = options(data)?;
    // wave9 G6b-2: a /dev/fuse of vfs-server's: it starts the connection (INIT)
    let slot = remote_slot_of_fd(fd);
    if let Err(e) = slot {
        crate::kprintln!("[fuse] mount: fd {} is not a /dev/fuse: {}", fd, e);
    }
    let id = super::fuse_svc::mount(slot?, uid, gid, other)?;
    let root = super::fuse_svc::root_of(id);
    if ns0 {
        // (wave10 GV2: the options as vfs-server's mounts get them)
        ns0_add(Ns0Mount { mountpoint, root, path: String::from(path), fstype: String::from(fstype), source: String::from(source), opts: ns0_opts(flags, (uid, gid, other)), flags: flags & NS0_FLAGS, blk: 0 });
    }
    Ok(root)
}

// wave10 GV2 begin: the initial namespace's FUSE mounts vfs-server decides (`LX_FH_NS0FUSE`)
/// The options `/proc/mounts` shows for a FUSE mount with `mount(2)` flags `flags` and
/// owner `(uid, gid, allow_other)` (as [`mount`] makes them).
pub fn ns0_opts(flags: u64, (uid, gid, other): (u32, u32, bool)) -> String {
    let mut opts = String::from(if flags & 1 != 0 { "ro" } else { "rw" });
    for (bit, name) in [(2u64, "nosuid"), (4, "nodev"), (8, "noexec")] {
        if flags & bit != 0 {
            opts.push(',');
            opts.push_str(name);
        }
    }
    opts.push_str(&alloc::format!(",relatime,user_id={},group_id={}", uid, gid));
    if other {
        opts.push_str(",allow_other");
    }
    opts
}

/// vfs-server mounted connection root `root` on `mountpoint` (`path`) in the initial
/// namespace: the list follows (vfs-server's copy follows it by the generation). `blk`: a
/// fuseblk mount's block device as vfs-server found it at the source (`stat` encoding, 0:
/// none).
#[allow(clippy::too_many_arguments)]
pub fn ns0_record(mountpoint: u64, root: u64, path: String, fstype: String, source: String, flags: u64, owner: (u32, u32, bool), blk: u64) {
    ns0_add(Ns0Mount { mountpoint, root, path, fstype, source, opts: ns0_opts(flags, owner), flags: flags & NS0_FLAGS, blk });
}

/// The per-mount flags an initial-namespace FUSE mount keeps (`MS_RDONLY`, `MS_NOSUID`,
/// `MS_NODEV`, `MS_NOEXEC`).
const NS0_FLAGS: u64 = 1 | 2 | 4 | 8;

/// The flags of the initial namespace's FUSE mount whose path is the longest prefix of
/// absolute path `abs` (0: none): exec's nosuid/noexec there.
pub fn ns0_flags_for_path(abs: &str) -> u64 {
    let l = NS0.lock();
    let mut best: Option<(usize, u64)> = None;
    for m in l.iter() {
        let p = m.path.trim_end_matches('/');
        let inside = abs == p || abs.strip_prefix(p).is_some_and(|r| r.starts_with('/'));
        if inside && best.map_or(true, |(n, _)| p.len() >= n) {
            best = Some((p.len(), m.flags));
        }
    }
    best.map_or(0, |b| b.1)
}

/// The flags of the initial namespace's FUSE mount FUSE inode `ino` lies in (0: none).
pub fn ns0_flags_of(ino: u64) -> u64 {
    if !is_fuse(ino) {
        return 0;
    }
    let c = split(ino).0;
    NS0.lock().iter().find(|m| split(m.root).0 == c).map_or(0, |m| m.flags)
}

/// `(mountpoint, root, flags)` of the initial namespace's FUSE mounts (for vfs-server's copy
/// of the table, `mount::vfs_table`).
pub fn ns0_list_flags() -> Vec<(u64, u64, u64)> {
    NS0.lock().iter().map(|m| (m.mountpoint, m.root, m.flags)).collect()
}

/// vfs-server unmounted the initial namespace's FUSE mount whose root is `root` (it ended
/// the connection itself): whether there was one.
pub fn ns0_forget(root: u64) -> bool {
    let mut l = NS0.lock();
    let Some(i) = l.iter().position(|m| m.root == root) else { return false };
    l.remove(i);
    drop(l);
    super::mount::bump(0);
    true
}
// wave10 GV2 end

/// Whether `fstype` is a FUSE file system type (`fuse`, `fuse.<name>`; wave16 GD: also
/// `fuseblk`, `fuseblk.<name>`: ntfs-3g and fuse2fs on a block device, which they open
/// themselves).
pub fn is_fuse_type(fstype: &str) -> bool {
    fstype == "fuse" || fstype.starts_with("fuse.") || fstype == "fuseblk" || fstype.starts_with("fuseblk.") // wave16 GD
}
