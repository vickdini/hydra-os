//! # FreeBSD `struct kinfo_file` (wave 13, Group FC)
//!
//! The descriptor record of `fcntl(F_KINFO)` (the kernel) and of the `kern.proc.filedesc`
//! sysctl (lx-proc, which includes this file by `#[path]`; `kinfo_getfile`, `procstat -f`,
//! `fstat`, `closefrom`'s tests). FreeBSD 15.1 amd64: 1,392 bytes, `kf_path` at 368; the
//! sysctl packs each record to `kf_path`'s string (rounded up to 8), `F_KINFO` gives the whole
//! structure. Plain data and logic (no kernel state): host-tested in `tests/host-w13-fc`.
//!
//! What a descriptor is comes from its `/proc/<pid>/fd` link text (the same words Linux uses:
//! a path, `pipe:[...]`, `socket:[...]`, `anon_inode:[kqueue]`, ...) and, for a file, its
//! mode, size, link count and inode.

use alloc::vec::Vec;

/// `sizeof(struct kinfo_file)`.
pub const KINFO_FILE_SIZE: usize = 1392;
/// `offsetof(struct kinfo_file, kf_path)`.
pub const PATH_OFF: usize = 368;
/// `PATH_MAX`.
pub const PATH_MAX: usize = 1024;
/// `KERN_PROC_FILEDESC` (`kern.proc.filedesc.<pid>`).
pub const KERN_PROC_FILEDESC: u32 = 33;

/// `KF_TYPE_*`.
#[allow(missing_docs)]
pub mod ty {
    pub const NONE: i32 = 0;
    pub const VNODE: i32 = 1;
    pub const SOCKET: i32 = 2;
    pub const PIPE: i32 = 3;
    pub const FIFO: i32 = 4;
    pub const KQUEUE: i32 = 5;
    pub const MQUEUE: i32 = 7;
    pub const SHM: i32 = 8;
    pub const PTS: i32 = 10;
    pub const PROCDESC: i32 = 11;
    pub const DEV: i32 = 12;
    pub const EVENTFD: i32 = 13;
    pub const TIMERFD: i32 = 14;
    pub const INOTIFY: i32 = 15;
    pub const UNKNOWN: i32 = 255;
}

/// `KF_VTYPE_*`.
#[allow(missing_docs)]
pub mod vt {
    pub const VNON: i32 = 0;
    pub const VREG: i32 = 1;
    pub const VDIR: i32 = 2;
    pub const VBLK: i32 = 3;
    pub const VCHR: i32 = 4;
    pub const VLNK: i32 = 5;
    pub const VSOCK: i32 = 6;
    pub const VFIFO: i32 = 7;
    pub const UNKNOWN: i32 = 255;
}

/// `KF_FD_TYPE_*` (the records that are no descriptor).
#[allow(missing_docs)]
pub mod fdt {
    pub const CWD: i32 = -1;
    pub const ROOT: i32 = -2;
    pub const TEXT: i32 = -5;
}

/// `KF_FLAG_*`.
#[allow(missing_docs)]
pub mod fl {
    pub const READ: i32 = 0x1;
    pub const WRITE: i32 = 0x2;
    pub const APPEND: i32 = 0x4;
    pub const ASYNC: i32 = 0x8;
    pub const FSYNC: i32 = 0x10;
    pub const NONBLOCK: i32 = 0x20;
    pub const DIRECT: i32 = 0x40;
    pub const EXEC: i32 = 0x4000;
}

/// `KF_ATTR_VALID`: the file fields (`kf_file_*`) are filled.
pub const KF_ATTR_VALID: u16 = 1;

/// One descriptor record.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct KinfoFile {
    /// `KF_TYPE_*`.
    pub kftype: i32,
    /// The descriptor (or a `KF_FD_TYPE_*`).
    pub fd: i32,
    /// `KF_FLAG_*`.
    pub flags: i32,
    /// The file position.
    pub offset: i64,
    /// `KF_VTYPE_*` (vnodes).
    pub vtype: i32,
    /// Sockets: domain, type, protocol (FreeBSD numbers).
    pub sock: [i32; 3],
    /// Files: link count, file system id, device, inode, size, mode.
    pub nlink: u64,
    /// See `nlink`.
    pub fsid: u64,
    /// See `nlink`.
    pub rdev: u64,
    /// See `nlink`.
    pub fileid: u64,
    /// See `nlink`.
    pub size: u64,
    /// See `nlink`.
    pub mode: u16,
    /// A process descriptor's process.
    pub pid: i32,
    /// `KF_ATTR_VALID` when the file fields are known.
    pub status: u16,
    /// The path (no NUL), if any.
    pub path: Vec<u8>,
}

impl KinfoFile {
    /// The record's bytes: the whole structure (`F_KINFO`), or packed as the sysctl gives it
    /// (`kf_structsize` = up to `kf_path`'s NUL, rounded up to 8).
    pub fn bytes(&self, packed: bool) -> Vec<u8> {
        let mut b = alloc::vec![0u8; KINFO_FILE_SIZE];
        let path = &self.path[..self.path.len().min(PATH_MAX - 1)];
        let size = if packed { (PATH_OFF + path.len() + 1).div_ceil(8) * 8 } else { KINFO_FILE_SIZE };
        let w32 = |b: &mut [u8], o: usize, v: i32| b[o..o + 4].copy_from_slice(&v.to_le_bytes());
        let w64 = |b: &mut [u8], o: usize, v: u64| b[o..o + 8].copy_from_slice(&v.to_le_bytes());
        w32(&mut b, 0, size as i32);
        w32(&mut b, 4, self.kftype);
        w32(&mut b, 8, self.fd);
        w32(&mut b, 12, 1); // kf_ref_count
        w32(&mut b, 16, self.flags);
        w64(&mut b, 24, self.offset as u64);
        const U: usize = 32; // the union
        match self.kftype {
            ty::SOCKET => {
                w32(&mut b, U + 4, self.sock[0]);
                w32(&mut b, U + 8, self.sock[1]);
                w32(&mut b, U + 12, self.sock[2]);
            }
            ty::PTS => {
                w32(&mut b, U + 272, self.rdev as u32 as i32);
                w64(&mut b, U + 280, self.rdev);
            }
            ty::PROCDESC => w32(&mut b, U + 272, self.pid),
            ty::VNODE | ty::FIFO | ty::SHM => {
                w32(&mut b, U, self.vtype);
                // (offsets from FreeBSD 15.1's sys/user.h, offsetof by clang: kf_file_nlink
                // 280, fsid 288, rdev 296, fileid 304, size 312, *_freebsd11 320/324, mode 328)
                w64(&mut b, U + 248, self.nlink);
                w64(&mut b, U + 256, self.fsid);
                w64(&mut b, U + 264, self.rdev);
                w64(&mut b, U + 272, self.fileid);
                w64(&mut b, U + 280, self.size);
                w32(&mut b, U + 288, self.fsid as u32 as i32);
                w32(&mut b, U + 292, self.rdev as u32 as i32);
                b[U + 296..U + 298].copy_from_slice(&self.mode.to_le_bytes());
            }
            _ => {}
        }
        b[336..338].copy_from_slice(&self.status.to_le_bytes());
        b[PATH_OFF..PATH_OFF + path.len()].copy_from_slice(path);
        b.truncate(size);
        b
    }
}

/// `KF_FLAG_*` of Linux open flags `o` (`F_GETFL`'s word; `O_PATH` counts as neither read nor
/// write, FreeBSD's `O_PATH` descriptor has `FEXEC` when opened for it).
pub fn flags_from_linux(o: u64) -> i32 {
    const O_PATH: u64 = 0o10000000;
    let mut f = 0;
    if o & O_PATH == 0 {
        match o & 3 {
            0 => f |= fl::READ,
            1 => f |= fl::WRITE,
            _ => f |= fl::READ | fl::WRITE,
        }
    }
    if o & 0o2000 != 0 {
        f |= fl::APPEND;
    }
    if o & 0o20000 != 0 {
        f |= fl::ASYNC;
    }
    if o & 0o4010000 == 0o4010000 {
        f |= fl::FSYNC;
    }
    if o & 0o4000 != 0 {
        f |= fl::NONBLOCK;
    }
    if o & 0o40000 != 0 {
        f |= fl::DIRECT;
    }
    f
}

/// `KF_VTYPE_*` of a file mode.
pub fn vtype_of_mode(mode: u32) -> i32 {
    match mode & 0o170000 {
        0o100000 => vt::VREG,
        0o040000 => vt::VDIR,
        0o060000 => vt::VBLK,
        0o020000 => vt::VCHR,
        0o120000 => vt::VLNK,
        0o140000 => vt::VSOCK,
        0o010000 => vt::VFIFO,
        _ => vt::VNON,
    }
}

/// The record of descriptor `fd` from its link text `link`, open flags `oflags` (Linux) and
/// position `offset`; the file fields stay unset (see [`KinfoFile::set_attr`]).
pub fn from_link(fd: i32, link: &[u8], oflags: u64, offset: u64) -> KinfoFile {
    let mut k = KinfoFile { fd, flags: flags_from_linux(oflags), offset: offset as i64, ..Default::default() };
    let starts = |p: &[u8]| link.starts_with(p);
    k.kftype = if starts(b"pipe:[") {
        ty::PIPE
    } else if starts(b"socket:[") {
        k.sock = [1, 1, 0]; // (the domain is not in the link text: AF_UNIX, SOCK_STREAM)
        ty::SOCKET
    } else if link == b"anon_inode:[kqueue]" {
        ty::KQUEUE
    } else if link == b"anon_inode:[eventfd]" {
        ty::EVENTFD
    } else if link == b"anon_inode:inotify" {
        ty::INOTIFY
    } else if link == b"anon_inode:[timerfd]" {
        ty::TIMERFD
    } else if link == b"anon_inode:[pidfd]" {
        ty::PROCDESC
    } else if starts(b"/memfd:") {
        k.path = link[1..].to_vec();
        if let Some(p) = k.path.windows(10).position(|w| w == b" (deleted)") {
            k.path.truncate(p);
        }
        ty::SHM
    } else if starts(b"/dev/pts/") {
        k.path = link.to_vec();
        ty::PTS
    } else if starts(b"/") {
        k.path = link.to_vec();
        if let Some(p) = k.path.windows(10).position(|w| w == b" (deleted)") {
            k.path.truncate(p);
        }
        k.vtype = vt::VNON;
        ty::VNODE
    } else {
        ty::UNKNOWN
    };
    k
}

impl KinfoFile {
    /// Fills the file fields of a vnode record from its attributes; a fifo becomes
    /// `KF_TYPE_FIFO`, a character device keeps `KF_TYPE_VNODE` with `KF_VTYPE_VCHR`.
    pub fn set_attr(&mut self, mode: u32, size: u64, nlink: u64, ino: u64, rdev: u64, fsid: u64) {
        self.vtype = vtype_of_mode(mode);
        self.mode = mode as u16;
        self.size = size;
        self.nlink = nlink;
        self.fileid = ino;
        self.rdev = rdev;
        self.fsid = fsid;
        self.status = KF_ATTR_VALID;
        if self.kftype == ty::VNODE && self.vtype == vt::VFIFO {
            self.kftype = ty::FIFO;
        }
        if self.kftype == ty::PTS {
            self.status = 0;
        }
    }
}

/// A record for a directory or program that is no descriptor (`KF_FD_TYPE_CWD`, `ROOT`,
/// `TEXT`).
pub fn special(fd: i32, path: &[u8]) -> KinfoFile {
    KinfoFile { kftype: ty::VNODE, fd, flags: fl::READ, vtype: if fd == fdt::TEXT { vt::VREG } else { vt::VDIR }, path: path.to_vec(), ..Default::default() }
}
