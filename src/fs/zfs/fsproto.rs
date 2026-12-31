//! # File System Protocol: the kernel's requests to the ZFS file server
//!
//! The OpenZFS implementation runs as a Ring 3 program (`userland/drivers/zfs-server`); the
//! kernel's file layer asks it for ZPL operations (POSIX-style, by inode) over
//! `ENDPOINT_ZFS_SERVER`. This module is shared by both sides
//! (the server includes it with `#[path]`): the operation codes, the types they carry, and
//! their encoding in the service window.
//!
//! ## Wire format
//!
//! A request is a message whose label is the operation; its parameters are encoded in the
//! window from offset 0 (`Writer`: little-endian `u64`s and length-prefixed byte strings).
//! The reply carries `args = [status (value or -errno), value, reply bytes, events]`: reply
//! data is in the window from offset 0, and the inotify events the operation caused are at
//! `EVENT_OFFSET` (the kernel delivers them to its watchers).

use alloc::string::String;
use alloc::vec::Vec;

use super::types::{DnodeType, S_IFDIR, S_IFMT};

/// Largest data transfer of one read or write request.
pub const MAX_IO: usize = 128 * 1024;
/// Where inotify events start in the window of a reply.
pub const EVENT_OFFSET: usize = 192 * 1024;
/// Space for inotify events in the window.
pub const EVENT_SPACE: usize = 64 * 1024;

/// Reply label.
pub const FS_REPLY: u32 = 0x31FF;
/// `() -> root directory inode`.
pub const FS_ROOT: u32 = 0x3101;
/// `(dir, name) -> inode`; the reply's data (wave24 24-O): the object's generation (one
/// `u64`, read under the same lock as the name: see [`gen_ok`]). Older clients ignore it.
pub const FS_LOOKUP: u32 = 0x3102;
/// `(root, base, follow, path) -> inode`: path resolution inside `root` (symlinks expanded).
pub const FS_RESOLVE: u32 = 0x3103;
/// `(ino) -> Attr`.
pub const FS_GETATTR: u32 = 0x3104;
/// `(ino, SetAttr) -> Attr`.
pub const FS_SETATTR: u32 = 0x3105;
/// `(ino, offset, len) -> bytes`.
pub const FS_READ: u32 = 0x3106;
/// `(ino, offset, bytes) -> count`.
pub const FS_WRITE: u32 = 0x3107;
/// `(dir, name, perm, uid, gid) -> inode`.
pub const FS_CREATE: u32 = 0x3108;
/// `(dir, name, mode, rdev, uid, gid) -> inode`.
pub const FS_MKNOD: u32 = 0x3109;
/// `(dir, name, perm, uid, gid) -> inode`.
pub const FS_MKDIR: u32 = 0x310A;
/// `(dir, name, target, uid, gid) -> inode`.
pub const FS_SYMLINK: u32 = 0x310B;
/// `(ino) -> bytes`.
pub const FS_READLINK: u32 = 0x310C;
/// `(ino, dir, name)`.
pub const FS_LINK: u32 = 0x310D;
/// `(dir, name)`.
pub const FS_UNLINK: u32 = 0x310E;
/// `(dir, name)`.
pub const FS_RMDIR: u32 = 0x310F;
/// `(sdir, sname, ddir, dname)`.
pub const FS_RENAME: u32 = 0x3110;
/// `(dir, cookie, max) -> entries`.
pub const FS_READDIR: u32 = 0x3111;
/// `() -> (total, free, files)` as three `u64`s.
pub const FS_STATFS: u32 = 0x3112;
/// `(ino, generation)`: a descriptor opened it; returns the object's generation. wave24
/// 24-O: a generation word other than 0 is checked first ([`gen_ok`]): an object that is free
/// or of another generation (its number was given to a newer object since the caller looked
/// it up) gets no reference: [`ESTALE`]. A record without the word (older logs) checks
/// nothing.
pub const FS_OPEN_REF: u32 = 0x3113;
/// `(ino)`: a descriptor on it was closed.
pub const FS_RELEASE: u32 = 0x3114;
/// `(ino, mask)`: report an inotify event for it.
pub const FS_NOTIFY: u32 = 0x3115;
/// `() -> txg`: commit the open transaction group.
pub const FS_SYNC: u32 = 0x3116;
/// `() -> committed`: commit if there are changes (the kernel's `txgd` sends it every 5 s).
pub const FS_SYNC_IF_DIRTY: u32 = 0x3117;
/// `(dataset index, name) -> txg`.
pub const FS_SNAPSHOT: u32 = 0x3118;
/// `() -> (total bytes, allocated, free, txg, open txg)` as five `u64`s.
pub const FS_POOL_STATUS: u32 = 0x3119;
/// `(ino) -> (birth txg, allocated, checksum[4])` as six `u64`s.
pub const FS_OBJECT_INFO: u32 = 0x311A;
/// `() -> count`, then per dataset or snapshot: name, mount point, txg, is snapshot.
pub const FS_DATASETS: u32 = 0x311B;
/// `()`: runs the self test (output on the console).
pub const FS_SELFTEST: u32 = 0x311C;
/// `()`: verifies every block of the pool (output on the console).
pub const FS_VERIFY: u32 = 0x311D;
/// `(path, repair)`: checks (and repairs) a directory tree (output on the console).
pub const FS_FSCK: u32 = 0x311E;
/// Resolve a path through a mount table: `root`, its mount, `base`, its mount, `follow`,
/// path, then the mount count and `(mountpoint, mounted root, parent mount)` triples. Replies with the object ID, and in its
/// top 16 bits the 1-based index of the mount it lies in (0: the root's own tree).
pub const FS_RESOLVE_MNT: u32 = 0x311F;
/// Reads extended attribute `name` of an inode.
pub const FS_GETXATTR: u32 = 0x3120;
/// Sets extended attribute `name` of an inode (flags: `XATTR_CREATE` 1, `XATTR_REPLACE` 2).
pub const FS_SETXATTR: u32 = 0x3121;
/// Lists an inode's extended attribute names (each NUL-terminated).
pub const FS_LISTXATTR: u32 = 0x3122;
/// Removes extended attribute `name` of an inode.
pub const FS_REMOVEXATTR: u32 = 0x3123;
// wave14 GR begin: NUC run B: the kernel's own disk requests (the boot log on the stick's EFI
// partition) and this server's shared the disk driver's one window: each overwrote the
// other's data (28 KiB of the log held a file this server was writing; a block of the pool
// failed its checksum). A disk request of the kernel's to the disk this server uses goes
// through this server, one request at a time with its own.
/// The kernel's disk request: `args[0]` the bytes (whole 4 KiB blocks, at most [`RAW_MAX`],
/// at the window's start), `args[2]` the first block, `args[3]` the driver's endpoint << 32
/// | the unit << 1 | 1 for a write. `ENXIO`: not this server's disk (the kernel calls the
/// driver itself, no window is shared then).
pub const FS_RAW_BLOCK: u32 = 0x3124;
/// The largest [`FS_RAW_BLOCK`] request.
pub const RAW_MAX: usize = 128 * 1024;
// wave14 GR end
// wave15 GR begin: the live session copied into RAM. zfs-server keeps the RAM disk in two
// kept memory objects (they outlive its restarts); page 0 of the first is the status page the
// kernel reads (`lx::mem::kept_of_endpoint`) for the line under the boot logo, the boot log,
// `/run/hydra/toram` and the stick's removal. Little-endian u64 words at the `TS_*` offsets,
// text fields NUL-terminated.
/// Kept object: the status page, then the block table (one u32 per pool block at
/// [`TS_TABLE`]: the RAM slot + 1, 0 = not in RAM).
pub const TORAM_KEY_STATE: u64 = 0x5452_414D_0001;
/// Kept object (sparse, `LX_MEM_BIG`): the RAM slots, 4 KiB each.
pub const TORAM_KEY_DATA: u64 = 0x5452_414D_0002;
/// [`TS_MAGIC`]'s value: "HYTORAM1".
pub const TORAM_MAGIC: u64 = u64::from_le_bytes(*b"HYTORAM1");
/// Status page word: [`TORAM_MAGIC`].
pub const TS_MAGIC: usize = 0;
/// Status page word: the state (`TORAM_ST_*`).
pub const TS_STATE: usize = 8;
/// Status page word: the mode (`TORAM_MODE_*`): chosen, or running.
pub const TS_MODE: usize = 16;
/// Status page word: blocks copied so far.
pub const TS_DONE: usize = 24;
/// Status page word: blocks to copy (an estimate until the copy ends).
pub const TS_TOTAL: usize = 32;
/// Status page word: bumped at every change (the kernel sees progress).
pub const TS_SEQ: usize = 40;
/// Status page word: the pool device's blocks (the block table's length).
pub const TS_TOTAL_BLOCKS: usize = 48;
/// Status page word: the pool's GUID.
pub const TS_POOL_GUID: usize = 56;
/// Status page word: bytes of pool blocks held in RAM now.
pub const TS_RAM_BYTES: usize = 64;
/// Status page word: milliseconds the copy took.
pub const TS_COPY_MS: usize = 72;
/// Status page word: milliseconds the check took.
pub const TS_VERIFY_MS: usize = 80;
/// Status page word: blocks checked against their checksums.
pub const TS_CHECKED: usize = 88;
/// Status page word: blocks checked by reading them again from the stick.
pub const TS_READBACK: usize = 96;
/// Status page word: the RAM the kernel reported (MiB).
pub const TS_RAM_MIB: usize = 104;
/// Status page word: the stick's size in 512-byte sectors.
pub const TS_DISK_SECTORS: usize = 112;
/// Status page word: the most slots the RAM disk may hold (its budget; 0: no limit).
pub const TS_SLOT_LIMIT: usize = 120;
/// Status page text (256 bytes): the line for the screen.
pub const TS_LINE: usize = 512;
/// Status page text (256 bytes): why this mode (or why the copy was given up).
pub const TS_WHY: usize = 768;
/// Status page text (64 bytes): the stick's model.
pub const TS_MODEL: usize = 1024;
/// Length of the text fields [`TS_LINE`] and [`TS_WHY`].
pub const TS_TEXT_LEN: usize = 256;
/// Where the block table starts in the state object.
pub const TS_TABLE: usize = 4096;
/// State: nothing done (no live session, or not asked).
pub const TORAM_ST_NONE: u64 = 0;
/// State: copying.
pub const TORAM_ST_COPYING: u64 = 1;
/// State: checking the copy.
pub const TORAM_ST_VERIFYING: u64 = 2;
/// State: the pool runs from RAM ([`TS_MODE`] says how much of it is there).
pub const TORAM_ST_ACTIVE: u64 = 3;
/// State: the copy was given up; the pool runs from the stick ([`TS_WHY`] says why).
pub const TORAM_ST_FELL_BACK: u64 = 4;
/// State: no copy was chosen; the pool runs from the stick ([`TS_WHY`] says why).
pub const TORAM_ST_OFF: u64 = 5;
/// Mode: from the stick.
pub const TORAM_MODE_OFF: u64 = 0;
/// Mode: the whole pool in RAM (the stick can be removed).
pub const TORAM_MODE_FULL: u64 = 1;
/// Mode: the installer's files and all metadata in RAM, the rest on the stick.
pub const TORAM_MODE_INSTALL: u64 = 2;
// wave15 GR end
// wave25 GL begin: the full copy in the background (docs/live-toram.md)
/// Mode: a background copy that did not finish: the session's writes are in RAM, the rest
/// is read from the stick (it must stay in).
pub const TORAM_MODE_PARTIAL: u64 = 3;
/// Status page word: 1 when the copy runs in the background: the pool runs on the RAM disk
/// (over the stick) from the start, while the blocks are copied between requests.
pub const TS_BACKGROUND: usize = 128;
/// Status page word: milliseconds from the copy's start to its end (background: the
/// stick's release), 0 until then.
pub const TS_DONE_MS: usize = 136;
/// Status page word: 1 while a background copy waits for the USB stick (it stopped
/// answering: pulled), 0 else. The copy goes on when the stick is back.
pub const TS_STICK_GONE: usize = 144;
/// wave25 GL review 2: the stick's identity (zfs-server's `toram::stick_id`: its label and
/// uberblock ring when the pool came to run on the RAM disk; 0 not known), so that a
/// restarted server takes back only the same stick.
pub const TS_STICK_ID: usize = 152;
// wave25 GL end
// wave15 GD begin: an ATA command of the kernel's (SMART, IDENTIFY: `MSG_BLOCK_ATA`) for
// a disk on the driver this server uses goes through this server too (the same window)
/// The kernel's ATA command: `args[0]` the bytes it can take (at most 64 KiB), `args[3]`
/// the driver's endpoint << 32 | the unit << 1. The window holds `MSG_BLOCK_ATA`'s layout
/// (register set at 0, the registers left at 16, data at 4096); the reply's `args[0]` is
/// the driver's status, `args[1]` the bytes read. `ENXIO`: not this server's driver.
pub const FS_RAW_ATA: u32 = 0x3125;
// wave15 GD end
// wave15 GE begin: an NVMe admin command of the kernel's (`MSG_BLOCK_NVME`) for the
// controller this server uses, the same way: `args[0]` the bytes it can take, `args[3]` the
// driver's endpoint << 32 | the unit << 1; the window holds `MSG_BLOCK_NVME`'s layout
// (command at 0, completion at 64, data at 4096). `ENXIO`: not this server's driver.
/// The kernel's NVMe admin command (see above).
pub const FS_RAW_NVME: u32 = 0x3126;
// wave15 GE end
// wave23 23-D begin: readdir-plus (docs/path-cache-design.md section 8)
/// `(dir, cookie, max, dirent bytes, flags) -> entries`, each followed by its object's
/// attributes and, for a symbolic link stored in its dnode, its target ([`PlusEntry`]). The
/// entries stop before the one whose `linux_dirent64` record would take the total past
/// `dirent bytes` (0: no such limit; the first entry always comes). `flags`:
/// [`PLUS_ATTRS`], [`PLUS_LINKS`].
pub const FS_READDIR_PLUS: u32 = 0x3127;
// w30-n begin: no pool write during a suspend to RAM (docs/sleep-power.md)
/// `() -> txg` (the kernel's sleep path only): commit the open transaction group, then
/// write nothing to the pool until [`FS_SLEEP_RELEASE`]: requests are still served (in
/// memory, in the intent log's RAM), a commit is not made (`FS_SYNC` with changes
/// answers `EAGAIN`, which the kernel's client waits out; `FS_SYNC_IF_DIRTY` commits
/// nothing). The server lets go by itself after [`SLEEP_HOLD_MAX_S`] of uptime.
pub const FS_SLEEP_HOLD: u32 = 0x3128;
/// `() -> txg`: the hold of [`FS_SLEEP_HOLD`] ends (after the wake, the disks' drivers
/// resumed; also when the sleep was given up); what changed meanwhile is committed.
pub const FS_SLEEP_RELEASE: u32 = 0x3129;
/// See [`FS_SLEEP_HOLD`]: the longest hold, in seconds of uptime (the time asleep does not
/// count).
pub const SLEEP_HOLD_MAX_S: u64 = 180;
// w30-n end
/// [`FS_READDIR_PLUS`] flag: each entry's attributes.
pub const PLUS_ATTRS: u64 = 1;
/// [`FS_READDIR_PLUS`] flag: the target of each symbolic link kept in its dnode (no data
/// block is read for it).
pub const PLUS_LINKS: u64 = 2;
/// Link targets longer than this are not sent with a listing.
pub const PLUS_LINK_MAX: usize = 255;
/// The kernel's own answer (never a server's) to a readdir-plus it does not send (a FUSE
/// directory): list the plain way this time.
pub const PLUS_NOT_HERE: i64 = -(1 << 40);

// wave23 23-D (review 1) begin: the names other services serve, one source for the kernel's
// path cache (`lx::pcache`) and vfs-server (`calls/served.rs`)
/// The interface files of a control group directory (the kernel's cgroup files,
/// `src/compat/linux/cgroup_rules.rs` `FILES`).
pub const CGROUP_FILES: [&[u8]; 26] = [
    b"cgroup.procs",
    b"cgroup.threads",
    b"cgroup.events",
    b"cgroup.controllers",
    b"cgroup.subtree_control",
    b"cgroup.type",
    // w27-c: the controllers' files (the kernel's `cgroup_rules::FILES`, same order)
    b"cgroup.kill",
    b"cgroup.stat",
    b"memory.current",
    b"memory.max",
    b"memory.high",
    b"memory.low",
    b"memory.min",
    b"memory.peak",
    b"memory.events",
    b"memory.stat",
    b"memory.swap.current",
    b"memory.swap.max",
    b"memory.oom.group",
    b"pids.current",
    b"pids.max",
    b"pids.peak",
    b"pids.events",
    b"cpu.max",
    b"cpu.weight",
    b"cpu.stat",
];

/// Whether `name` is a control group's interface file.
pub fn is_cgroup_file(name: &[u8]) -> bool {
    CGROUP_FILES.contains(&name)
}

/// Whether `name` is a decimal number (a pseudo-terminal slave's name).
pub fn is_pts_number(name: &[u8]) -> bool {
    !name.is_empty() && name.len() <= 7 && name.iter().all(|b| b.is_ascii_digit())
}

/// Whether another service may serve a name `name` (in `/sys`, `/dev`, `/dev/pts` or a
/// control group directory): vfs-server's walk asks only for these.
pub fn may_serve(name: &[u8]) -> bool {
    matches!(name, b"devices" | b"firmware" | b"fs" | b"pts" | b"ptmx") || is_cgroup_file(name) || is_pts_number(name)
}

/// For a [`may_serve`] name: the name of the directory (in the parent of the directory the
/// name is in) where another service serves it (`pts`, `dev`, `sys`); in any other directory
/// the name is a plain entry for every caller. `None`: never plain (a control group file).
pub fn served_under(name: &[u8]) -> Option<&'static [u8]> {
    if is_cgroup_file(name) {
        None
    } else if name == b"ptmx" || is_pts_number(name) {
        Some(b"pts")
    } else if name == b"pts" {
        Some(b"dev")
    } else {
        Some(b"sys")
    }
}
// wave23 23-D (review 1) end

/// The size of entry `name`'s `linux_dirent64` record.
pub const fn dirent64_len(name_len: usize) -> usize {
    (19 + name_len + 1 + 7) & !7
}

/// The wire size of a readdir-plus entry with a name of `name_len` bytes, with attributes
/// (`attrs`) and a link target of `link_len` bytes (`None`: no target).
pub const fn plus_entry_len(name_len: usize, attrs: bool, link_len: Option<usize>) -> usize {
    8 * 3 + 4 + name_len + 8 + if attrs { ATTR_WIRE } else { 0 } + match link_len {
        Some(l) => 4 + l,
        None => 0,
    }
}

/// One [`FS_READDIR_PLUS`] entry.
pub struct PlusEntry {
    /// The entry.
    pub e: ReaddirEntry,
    /// Its object's attributes (`None`: not asked for, or not readable).
    pub attr: Option<Attr>,
    /// A symbolic link's target, when it was sent.
    pub link: Option<Vec<u8>>,
}
// wave23 23-D end
/// Bit position of the mount index in an [`FS_RESOLVE_MNT`] reply.
pub const MNT_SHIFT: u32 = 48;

// wave7 G7-1 begin: vfs-server as zfs-server's second client
/// `args[1]` of a request from vfs-server: its parameters, reply data and events are in
/// vfs-server's own window (which zfs-server attaches), at [`FS_VFS_OFF`] and
/// [`FS_VFS_EVENTS`], not in zfs-server's window (the kernel's).
pub const FS_CLIENT_VFS: u64 = 1;
/// Where vfs-server's requests and replies start in its window (after its notification ring).
pub const FS_VFS_OFF: usize = 0x21000;
/// Where the events of a vfs-server request go in its window.
pub const FS_VFS_EVENTS: usize = 0x3C000;
/// The end of vfs-server's part of its window.
pub const FS_VFS_END: usize = 0x40000;
// wave7 G7-1 end

/// Operation not permitted.
pub const EPERM: i64 = -1;
/// No such file or directory.
pub const ENOENT: i64 = -2;
/// Input/output error.
pub const EIO: i64 = -5;
/// File exists.
pub const EEXIST: i64 = -17;
/// Cross-device link.
pub const EXDEV: i64 = -18;
/// Not a directory.
pub const ENOTDIR: i64 = -20;
/// Is a directory.
pub const EISDIR: i64 = -21;
/// Invalid argument.
pub const EINVAL: i64 = -22;
/// File too large.
pub const EFBIG: i64 = -27;
/// No space left on device.
pub const ENOSPC: i64 = -28;
/// Too many links.
pub const EMLINK: i64 = -31;
/// File name too long.
pub const ENAMETOOLONG: i64 = -36;
/// Directory not empty.
pub const ENOTEMPTY: i64 = -39;
/// Too many levels of symbolic links.
pub const ELOOP: i64 = -40;
/// Argument list too long (an extended attribute value over 64 KiB).
pub const E2BIG: i64 = -7;
/// Result too large (an extended attribute name over 255 bytes).
pub const ERANGE: i64 = -34;
/// No such extended attribute.
pub const ENODATA: i64 = -61;
/// Operation not supported (extended attributes of symbolic links).
pub const EOPNOTSUPP: i64 = -95;
/// wave24 24-O: stale file handle: [`FS_OPEN_REF`] of an object number that no longer
/// holds the object the caller looked up.
pub const ESTALE: i64 = -116;

// wave24 24-O begin: the generation an open checks (docs/path-cache-design.md 9)
/// The bits of an object's generation an open's check compares (the kernel's open answer
/// carries 32 of them; a false match needs 2^32 reuses of one object number between a
/// lookup and its open).
pub const GEN_MASK: u64 = 0xFFFF_FFFF;

/// The check word of generation `g` (0: no check; a generation whose low 32 bits are 0 is
/// not checked).
pub fn gen_word(g: u64) -> u64 {
    g & GEN_MASK
}

/// Whether an object of generation `actual` is the one a lookup that saw `want` found
/// (`want` 0: not checked).
pub fn gen_ok(actual: u64, want: u64) -> bool {
    let w = gen_word(want);
    w == 0 || gen_word(actual) == w
}
// wave24 24-O end

/// wave23 23-D: bytes of an [`Attr`] on the wire ([`Writer::attr`]).
pub const ATTR_WIRE: usize = 8 * 14;

/// Attributes of an inode (the fields of Linux `struct stat`).
#[derive(Debug, Clone, Copy, Default)]
pub struct Attr {
    /// Inode / object identifier.
    pub ino: u64,
    /// File mode and permission bits (e.g. `S_IFREG | 0o644`).
    pub mode: u32,
    /// Number of hard links pointing to this inode.
    pub nlink: u32,
    /// Owner user ID.
    pub uid: u32,
    /// Owner group ID.
    pub gid: u32,
    /// Device ID for character / block special files.
    pub rdev: u64,
    /// Logical size of the file in bytes.
    pub size: u64,
    /// Allocated size in 512-byte units.
    pub blocks: u64,
    /// Last access timestamp as (seconds, nanoseconds).
    pub atime: (i64, u32),
    /// Last modification timestamp as (seconds, nanoseconds).
    pub mtime: (i64, u32),
    /// Status change timestamp as (seconds, nanoseconds).
    pub ctime: (i64, u32),
    /// Inode generation counter for NFS / stale handle detection.
    pub generation: u64,
    /// Transaction group in which this inode was created.
    pub birth_txg: u64,
    /// The inode has extended attributes (so possibly an ACL).
    pub has_xattr: bool,
}

impl Attr {
    /// Determines the dnode type from the mode bits.
    ///
    /// # Returns
    ///
    /// The mapped [`DnodeType`].
    pub fn kind(&self) -> DnodeType {
        DnodeType::from_mode(self.mode)
    }

    /// Returns true if this inode represents a directory.
    ///
    /// # Returns
    ///
    /// `true` if this inode is a directory, `false` otherwise.
    pub fn is_dir(&self) -> bool {
        self.mode & S_IFMT == S_IFDIR
    }
}

/// `mode` after a write or truncation by a task lacking `CAP_FSETID` with `groups`:
/// without set-user-ID, and without set-group-ID if group execute is set or the file's
/// group `gid` is not one of the writer's (Linux's `setattr_should_drop_sgid`).
pub fn suid_killed(mode: u32, gid: u32, groups: &[u32]) -> u32 {
    let mut m = mode & !0o4000;
    if m & 0o2000 != 0 && (m & 0o010 != 0 || !groups.contains(&gid)) {
        m &= !0o2000;
    }
    m
}

/// Attribute changes for `setattr`; `None` leaves a field unchanged.
#[derive(Debug, Clone, Copy, Default)]
pub struct SetAttr {
    /// Optional updated file mode and permissions.
    pub mode: Option<u32>,
    /// Optional updated owner user ID.
    pub uid: Option<u32>,
    /// Optional updated owner group ID.
    pub gid: Option<u32>,
    /// Optional updated file size (truncates or extends).
    pub size: Option<u64>,
    /// Optional updated access time (seconds, nanoseconds).
    pub atime: Option<(i64, u32)>,
    /// Optional updated modification time (seconds, nanoseconds).
    pub mtime: Option<(i64, u32)>,
    /// Clear set-user-ID, and set-group-ID if group execute is set (non-directories): a
    /// chown, or a truncation by a caller without `CAP_FSETID`.
    pub kill_suid: bool,
}

/// One entry returned by `readdir`.
pub struct ReaddirEntry {
    /// Name of the directory entry as a byte vector.
    pub name: Vec<u8>,
    /// Inode number of the target object.
    pub ino: u64,
    /// Directory entry type identifier (`DT_REG`, `DT_DIR`, etc.).
    pub dtype: u8,
    /// Cookie to pass to `readdir` to continue after this entry.
    pub next_cookie: u64,
}

/// A directory entry as the shell lists it.
#[derive(Debug, Clone)]
pub struct ZapEntry {
    /// Name of the directory entry.
    pub name: String,
    /// Inode / target object ID.
    pub object_id: u64,
    /// Dnode type representation (e.g. file, directory, symlink).
    pub obj_type: DnodeType,
    /// Whether this directory entry represents a valid record.
    pub is_valid: bool,
}

impl ZapEntry {
    /// Creates a new directory entry record.
    ///
    /// # Arguments
    /// * `name` - Raw byte slice of the file name.
    /// * `object_id` - Target object identifier.
    /// * `obj_type` - Dnode type of the target.
    ///
    /// # Returns
    ///
    /// A new [`ZapEntry`] instance.
    pub fn new(name: &[u8], object_id: u64, obj_type: DnodeType) -> Self {
        Self { name: String::from_utf8_lossy(name).into_owned(), object_id, obj_type, is_valid: true }
    }

    /// Returns a string slice of the entry name.
    ///
    /// # Returns
    ///
    /// The entry name as a `&str`.
    pub fn name_str(&self) -> &str {
        &self.name
    }
}

/// An inotify event caused by an operation.
pub struct Event {
    /// Inode the event is about.
    pub ino: u64,
    /// `IN_*` mask.
    pub mask: u32,
    /// Pairs `IN_MOVED_FROM` with `IN_MOVED_TO`.
    pub cookie: u32,
    /// Entry name, for events on a directory about one of its entries.
    pub name: Vec<u8>,
}

/// Encodes parameters or results into the window.
pub struct Writer<'a> {
    buf: &'a mut [u8],
    pos: usize,
}

impl<'a> Writer<'a> {
    /// Writes from the start of `buf`.
    ///
    /// # Arguments
    /// * `buf` - The destination buffer to write encoded data into.
    ///
    /// # Returns
    ///
    /// A new [`Writer`] instance.
    pub fn new(buf: &'a mut [u8]) -> Self {
        Self { buf, pos: 0 }
    }

    /// Bytes written so far.
    ///
    /// # Returns
    ///
    /// The number of bytes written to the buffer.
    pub fn len(&self) -> usize {
        self.pos
    }

    /// Appends a `u64`; returns false if it does not fit.
    ///
    /// # Arguments
    /// * `v` - The 64-bit integer to append.
    ///
    /// # Returns
    ///
    /// `true` if written successfully, `false` if the buffer is full.
    pub fn u64(&mut self, v: u64) -> bool {
        self.raw(&v.to_le_bytes())
    }

    /// Appends a length-prefixed byte string; returns false if it does not fit.
    ///
    /// # Arguments
    /// * `b` - The byte slice to append.
    ///
    /// # Returns
    ///
    /// `true` if written successfully, `false` if insufficient capacity.
    pub fn bytes(&mut self, b: &[u8]) -> bool {
        self.pos + 4 + b.len() <= self.buf.len() && self.raw(&(b.len() as u32).to_le_bytes()) && self.raw(b)
    }

    /// Appends raw bytes without length prefix.
    ///
    /// # Arguments
    /// * `b` - Raw bytes to append.
    ///
    /// # Returns
    ///
    /// `true` on success, `false` if insufficient space.
    fn raw(&mut self, b: &[u8]) -> bool {
        if self.pos + b.len() > self.buf.len() {
            return false;
        }
        self.buf[self.pos..self.pos + b.len()].copy_from_slice(b);
        self.pos += b.len();
        true
    }

    /// Appends an attribute record.
    ///
    /// # Arguments
    /// * `a` - File attributes to encode.
    ///
    /// # Returns
    ///
    /// `true` if all attributes were written successfully, `false` otherwise.
    pub fn attr(&mut self, a: &Attr) -> bool {
        self.u64(a.ino)
            && self.u64((a.mode | (a.has_xattr as u32) << 31) as u64 | (a.nlink as u64) << 32)
            && self.u64(a.uid as u64 | (a.gid as u64) << 32)
            && self.u64(a.rdev)
            && self.u64(a.size)
            && self.u64(a.blocks)
            && self.time(a.atime)
            && self.time(a.mtime)
            && self.time(a.ctime)
            && self.u64(a.generation)
            && self.u64(a.birth_txg)
    }

    /// Appends a timestamp tuple (seconds, nanoseconds).
    ///
    /// # Arguments
    /// * `t` - Timestamp tuple to encode.
    ///
    /// # Returns
    ///
    /// `true` on success, `false` if insufficient space.
    fn time(&mut self, t: (i64, u32)) -> bool {
        self.u64(t.0 as u64) && self.u64(t.1 as u64)
    }

    /// Appends an attribute change record (a presence mask, then the values).
    ///
    /// # Arguments
    /// * `s` - Attribute changes to encode.
    ///
    /// # Returns
    ///
    /// `true` on success, `false` if insufficient space.
    pub fn setattr(&mut self, s: &SetAttr) -> bool {
        let mask = s.mode.is_some() as u64
            | (s.uid.is_some() as u64) << 1
            | (s.gid.is_some() as u64) << 2
            | (s.size.is_some() as u64) << 3
            | (s.atime.is_some() as u64) << 4
            | (s.mtime.is_some() as u64) << 5
            | (s.kill_suid as u64) << 6;
        self.u64(mask)
            && self.u64(s.mode.unwrap_or(0) as u64)
            && self.u64(s.uid.unwrap_or(0) as u64)
            && self.u64(s.gid.unwrap_or(0) as u64)
            && self.u64(s.size.unwrap_or(0))
            && self.time(s.atime.unwrap_or((0, 0)))
            && self.time(s.mtime.unwrap_or((0, 0)))
    }

    /// Appends a directory entry.
    ///
    /// # Arguments
    /// * `e` - Directory entry to encode.
    ///
    /// # Returns
    ///
    /// `true` on success, `false` if insufficient space.
    pub fn entry(&mut self, e: &ReaddirEntry) -> bool {
        self.u64(e.ino) && self.u64(e.dtype as u64) && self.u64(e.next_cookie) && self.bytes(&e.name)
    }

    // wave23 23-D begin
    /// Bytes not written yet.
    pub fn room(&self) -> usize {
        self.buf.len() - self.pos
    }

    /// Appends a readdir-plus entry whole, or nothing (false) when it does not fit.
    pub fn plus_entry(&mut self, e: &ReaddirEntry, attr: Option<&Attr>, link: Option<&[u8]>) -> bool {
        let need = plus_entry_len(e.name.len(), attr.is_some(), link.map(|l| l.len()));
        if need > self.room() {
            return false;
        }
        let has = attr.is_some() as u64 | (link.is_some() as u64) << 1;
        self.entry(e) && self.u64(has) && attr.is_none_or(|a| self.attr(a)) && link.is_none_or(|l| self.bytes(l))
    }
    // wave23 23-D end

    /// Appends an inotify event.
    ///
    /// # Arguments
    /// * `e` - Event record to encode.
    ///
    /// # Returns
    ///
    /// `true` on success, `false` if insufficient space.
    pub fn event(&mut self, e: &Event) -> bool {
        self.u64(e.ino) && self.u64(e.mask as u64 | (e.cookie as u64) << 32) && self.bytes(&e.name)
    }
}

/// Decodes what a [`Writer`] encoded.
pub struct Reader<'a> {
    buf: &'a [u8],
    pos: usize,
}

// wave7 G7-7 begin
impl Reader<'_> {
    /// Bytes not read yet (0 once a read went past the end): a decoder of counted records
    /// stops when a record no longer fits, whatever the count says.
    pub fn remaining(&self) -> usize {
        self.buf.len().saturating_sub(self.pos)
    }

    /// Whether a read went past the end (a record cut short: its last field was not whole).
    pub fn overrun(&self) -> bool {
        self.pos > self.buf.len()
    }
}
// wave7 G7-7 end

impl<'a> Reader<'a> {
    /// Reads from the start of `buf`.
    ///
    /// # Arguments
    /// * `buf` - The buffer to read encoded protocol data from.
    ///
    /// # Returns
    ///
    /// A new [`Reader`] instance.
    pub fn new(buf: &'a [u8]) -> Self {
        Self { buf, pos: 0 }
    }

    /// Next `u64` (0 past the end).
    ///
    /// # Returns
    ///
    /// The decoded `u64` value.
    pub fn u64(&mut self) -> u64 {
        let v = self.buf.get(self.pos..self.pos + 8).map_or(0, |b| u64::from_le_bytes(b.try_into().unwrap()));
        self.pos += 8;
        v
    }

    /// Next byte string (empty past the end).
    ///
    /// # Returns
    ///
    /// The decoded byte slice.
    pub fn bytes(&mut self) -> &'a [u8] {
        let len = self.buf.get(self.pos..self.pos + 4).map_or(0, |b| u32::from_le_bytes(b.try_into().unwrap()) as usize);
        self.pos += 4;
        let b = self.buf.get(self.pos..self.pos + len).unwrap_or(&[]);
        self.pos += len;
        b
    }

    /// Decodes a timestamp tuple.
    ///
    /// # Returns
    ///
    /// A `(seconds, nanoseconds)` tuple.
    fn time(&mut self) -> (i64, u32) {
        (self.u64() as i64, self.u64() as u32)
    }

    /// Next attribute record.
    ///
    /// # Returns
    ///
    /// The decoded [`Attr`] record.
    pub fn attr(&mut self) -> Attr {
        let ino = self.u64();
        let mode_nlink = self.u64();
        let ids = self.u64();
        Attr {
            ino,
            mode: mode_nlink as u32 & 0x7fff_ffff,
            has_xattr: mode_nlink & (1 << 31) != 0,
            nlink: (mode_nlink >> 32) as u32,
            uid: ids as u32,
            gid: (ids >> 32) as u32,
            rdev: self.u64(),
            size: self.u64(),
            blocks: self.u64(),
            atime: self.time(),
            mtime: self.time(),
            ctime: self.time(),
            generation: self.u64(),
            birth_txg: self.u64(),
        }
    }

    /// Next attribute change record.
    ///
    /// # Returns
    ///
    /// The decoded [`SetAttr`] record.
    pub fn setattr(&mut self) -> SetAttr {
        let mask = self.u64();
        let (mode, uid, gid, size) = (self.u64() as u32, self.u64() as u32, self.u64() as u32, self.u64());
        let (atime, mtime) = (self.time(), self.time());
        SetAttr {
            mode: (mask & 1 != 0).then_some(mode),
            uid: (mask & 2 != 0).then_some(uid),
            gid: (mask & 4 != 0).then_some(gid),
            size: (mask & 8 != 0).then_some(size),
            atime: (mask & 16 != 0).then_some(atime),
            mtime: (mask & 32 != 0).then_some(mtime),
            kill_suid: mask & 64 != 0,
        }
    }

    /// Next directory entry.
    ///
    /// # Returns
    ///
    /// The decoded [`ReaddirEntry`] record.
    pub fn entry(&mut self) -> ReaddirEntry {
        let ino = self.u64();
        let dtype = self.u64() as u8;
        let next_cookie = self.u64();
        ReaddirEntry { name: self.bytes().to_vec(), ino, dtype, next_cookie }
    }

    // wave23 23-D
    /// Next readdir-plus entry ([`Writer::plus_entry`]).
    pub fn plus_entry(&mut self) -> PlusEntry {
        let e = self.entry();
        let has = self.u64();
        let attr = (has & 1 != 0).then(|| self.attr());
        let link = (has & 2 != 0).then(|| self.bytes().to_vec());
        PlusEntry { e, attr, link }
    }

    /// Next inotify event.
    ///
    /// # Returns
    ///
    /// The decoded [`Event`] record.
    pub fn event(&mut self) -> Event {
        let ino = self.u64();
        let mc = self.u64();
        Event { ino, mask: mc as u32, cookie: (mc >> 32) as u32, name: self.bytes().to_vec() }
    }
}
