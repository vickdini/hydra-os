//! # FreeBSD layouts for the services (wave 12, Group FS)
//!
//! Decision 39 puts each FreeBSD translation into the service that owns the object; a
//! forwarded call says whose layouts the caller's memory uses in `LxCall::pers`
//! ([`crate::protocol::LX_PERS_FREEBSD`]). This module holds the plain byte layouts the
//! services share (FreeBSD 15.1, amd64; offsets checked with clang's FreeBSD target against
//! the release's headers, `offsetof`/`sizeof`):
//!
//! | Layout | Size | Used by |
//! |---|---:|---|
//! | `struct stat` ([`stat_from_linux`]) | 224 | vfs-server (`fstat`, `fstatat`) |
//! | `struct statfs` ([`statfs_from_linux`]) | 2,344 | vfs-server (`statfs`, `fstatfs`, `getfsstat`) |
//! | `struct dirent` ([`push_dirent`]) | 24 + name, 8-aligned | vfs-server (`getdirentries`) |
//! | `struct termios` ([`termios_from_linux`], [`termios_to_linux`]) | 44 | tty-server |
//! | `struct kinfo_proc` ([`KinfoProc`]) | 1,088 | lx-proc (`kern.proc`) |
//!
//! Pure functions of their inputs (no system calls): the host tests (`tests/host-w12-fs`)
//! compile this file as it is.

use alloc::vec::Vec;

/// The Hydra-private numbers of the FreeBSD calls the services answer (Groups FS and FN:
/// `LX_FBSD_*`, 0x6740..0x6780).
pub const PRIVATE_NRS: core::ops::Range<u64> = 0x6740..0x6780;
/// `LxCall::pers` of a FreeBSD caller (`LX_PERS_FREEBSD`).
pub const PERS_FREEBSD: u32 = 2;

/// Whether a service may serve call `nr` for a caller of personality `pers`: the FreeBSD
/// private numbers only for FreeBSD callers (a Linux program that makes one gets `ENOSYS`);
/// every other number as before.
pub fn private_call_allowed(nr: u64, pers: u32) -> bool {
    !PRIVATE_NRS.contains(&nr) || pers == PERS_FREEBSD
}

fn u64_at(b: &[u8], o: usize) -> u64 {
    u64::from_le_bytes(b[o..o + 8].try_into().unwrap())
}
fn u32_at(b: &[u8], o: usize) -> u32 {
    u32::from_le_bytes(b[o..o + 4].try_into().unwrap())
}
fn put(b: &mut [u8], o: usize, v: &[u8]) {
    b[o..o + v.len()].copy_from_slice(v);
}

/// A Linux `dev_t` (glibc's encoding: major bits 8-19 and 32-63, minor bits 0-7 and 20-31)
/// as FreeBSD's (`makedev`: major bits 8-15 and 32-63, minor bits 0-7, 16-31 and 24...).
pub fn dev_to_fbsd(d: u64) -> u64 {
    let major = ((d >> 8) & 0xfff) | ((d >> 32) & !0xfff);
    let minor = (d & 0xff) | ((d >> 12) & !0xff);
    ((major & 0xffff_ff00) << 32) | ((major & 0xff) << 8) | ((minor & 0xff00) << 24) | (minor & 0xffff_00ff)
}

// ----------------------------------------------------------------------
// struct stat
// ----------------------------------------------------------------------

/// `sizeof(struct stat)` on FreeBSD/amd64 (64-bit inode numbers, FreeBSD 12 and later).
pub const STAT_SIZE: usize = 224;
/// `sizeof(struct stat)` on Linux/x86_64.
pub const LINUX_STAT_SIZE: usize = 144;

/// A Linux `struct stat` (144 bytes) as FreeBSD's (224): `st_dev` 0, `st_ino` 8,
/// `st_nlink` 16 (64-bit), `st_mode` 24 (16-bit), `st_bsdflags` 26, `st_uid` 28, `st_gid`
/// 32, `st_rdev` 40 (FreeBSD's encoding), `st_atim` 48, `st_mtim` 64, `st_ctim` 80,
/// `st_birthtim` 96 (= the change time), `st_size` 112, `st_blocks` 120, `st_blksize` 128,
/// `st_flags` 132, `st_gen` 136, `st_filerev` 144.
pub fn stat_from_linux(l: &[u8]) -> [u8; STAT_SIZE] {
    let mut b = [0u8; STAT_SIZE];
    put(&mut b, 0, &dev_to_fbsd(u64_at(l, 0)).to_le_bytes());
    put(&mut b, 8, &u64_at(l, 8).to_le_bytes());
    put(&mut b, 16, &u64_at(l, 16).to_le_bytes());
    put(&mut b, 24, &(u32_at(l, 24) as u16).to_le_bytes());
    put(&mut b, 28, &u32_at(l, 28).to_le_bytes());
    put(&mut b, 32, &u32_at(l, 32).to_le_bytes());
    put(&mut b, 40, &dev_to_fbsd(u64_at(l, 40)).to_le_bytes());
    // Linux: st_atim 72, st_mtim 88, st_ctim 104
    put(&mut b, 48, &l[72..88]);
    put(&mut b, 64, &l[88..104]);
    put(&mut b, 80, &l[104..120]);
    put(&mut b, 96, &l[104..120]);
    put(&mut b, 112, &u64_at(l, 48).to_le_bytes());
    put(&mut b, 120, &u64_at(l, 64).to_le_bytes());
    put(&mut b, 128, &(u64_at(l, 56) as u32).to_le_bytes());
    b
}

// ----------------------------------------------------------------------
// struct statfs
// ----------------------------------------------------------------------

/// `sizeof(struct statfs)` (`STATFS_VERSION` 0x20140518).
pub const STATFS_SIZE: usize = 2344;
/// `MNAMELEN`: `f_mntfromname` and `f_mntonname`.
pub const MNAMELEN: usize = 1024;
/// `MNT_RDONLY`.
pub const MNT_RDONLY: u64 = 1;
/// `MNT_LOCAL`.
pub const MNT_LOCAL: u64 = 0x1000;
/// `MNT_ROOTFS`.
pub const MNT_ROOTFS: u64 = 0x4000;

/// A file system's FreeBSD type name from Linux's magic number.
pub fn fstypename(magic: u64) -> &'static [u8] {
    match magic {
        0x2fc1_2fc1 => b"zfs",
        0x0102_1994 => b"tmpfs",
        0x9fa0 => b"procfs",
        0x6265_6572 => b"sysfs",
        0x1cd1 => b"devfs",
        0x6573_5546 => b"fusefs",
        0xEF53 => b"ext2fs",
        0x6367_7270 => b"cgroup2",
        0xde5e_81e4 => b"efivarfs",
        _ => b"unknown",
    }
}

/// A Linux `struct statfs` (120 bytes) as FreeBSD's (2,344): `f_version` 0, `f_type` 4,
/// `f_flags` 8 (`ST_RDONLY` -> `MNT_RDONLY`, `ST_NOSUID` -> `MNT_NOSUID` 8, `ST_NOEXEC` ->
/// `MNT_NOEXEC` 4, `ST_SYNCHRONOUS` -> 2, `ST_NOATIME` -> `MNT_NOATIME`; plus `MNT_LOCAL`
/// and `extra` flags), `f_bsize` 16 (the fragment size), `f_iosize` 24, block and file
/// counts 32-64, `f_namemax` 184, `f_owner` 188, `f_fsid` 192, `f_fstypename` 280,
/// `f_mntfromname` 296, `f_mntonname` 1320.
pub fn statfs_from_linux(l: &[u8], from: &[u8], on: &[u8], extra: u64) -> Vec<u8> {
    let mut out = alloc::vec![0u8; STATFS_SIZE];
    let magic = u64_at(l, 0);
    let bsize = u64_at(l, 8);
    let frsize = if u64_at(l, 72) != 0 { u64_at(l, 72) } else { bsize };
    let lf = u64_at(l, 80);
    let mut f = MNT_LOCAL | extra;
    for (lb, b) in [(1u64, 1u64), (2, 8), (8, 4), (16, 2), (1024, 0x1000_0000)] {
        if lf & lb != 0 {
            f |= b;
        }
    }
    put(&mut out, 0, &0x2014_0518u32.to_le_bytes());
    put(&mut out, 4, &(magic as u32).to_le_bytes());
    put(&mut out, 8, &f.to_le_bytes());
    put(&mut out, 16, &frsize.to_le_bytes());
    put(&mut out, 24, &bsize.to_le_bytes());
    for (i, o) in [16usize, 24, 32, 40, 48].iter().enumerate() {
        put(&mut out, 32 + 8 * i, &u64_at(l, *o).to_le_bytes());
    }
    put(&mut out, 184, &(u64_at(l, 64) as u32).to_le_bytes());
    put(&mut out, 192, &l[56..64]);
    let ty = fstypename(magic);
    put(&mut out, 280, ty);
    let cut = |s: &[u8]| s.len().min(MNAMELEN - 1);
    put(&mut out, 296, &from[..cut(from)]);
    put(&mut out, 1320, &on[..cut(on)]);
    out
}

// ----------------------------------------------------------------------
// struct dirent
// ----------------------------------------------------------------------

/// The size of a FreeBSD `struct dirent` with a name of `namlen` bytes (`_GENERIC_DIRSIZ`:
/// the 24-byte head, the name and its NUL, rounded up to 8).
pub fn dirent_size(namlen: usize) -> usize {
    (24 + namlen + 1 + 7) & !7
}

/// Appends one `struct dirent` (`d_fileno` 0, `d_off` 8, `d_reclen` 16, `d_type` 18,
/// `d_namlen` 20, `d_name` 24) if it fits in `cap` bytes of `out`; whether it did.
pub fn push_dirent(out: &mut Vec<u8>, cap: usize, ino: u64, off: u64, dtype: u8, name: &[u8]) -> bool {
    let name = &name[..name.len().min(255)];
    let size = dirent_size(name.len());
    if out.len() + size > cap {
        return false;
    }
    let at = out.len();
    out.resize(at + size, 0);
    put(out, at, &ino.to_le_bytes());
    put(out, at + 8, &off.to_le_bytes());
    put(out, at + 16, &(size as u16).to_le_bytes());
    out[at + 18] = dtype;
    put(out, at + 20, &(name.len() as u16).to_le_bytes());
    put(out, at + 24, name);
    true
}

// ----------------------------------------------------------------------
// pathconf
// ----------------------------------------------------------------------

/// FreeBSD's `_PC_*` value `name` for an object of mode `mode` (`Err(-22)`: no such
/// variable).
pub fn pathconf_value(name: u64, mode: u32) -> Result<i64, i64> {
    let _ = mode; // (the same values for every kind of object here)
    Ok(match name {
        1 => 32767,                     // _PC_LINK_MAX
        2 | 3 => 255,                   // _PC_MAX_CANON, _PC_MAX_INPUT
        4 => 255,                       // _PC_NAME_MAX
        5 => 1024,                      // _PC_PATH_MAX
        6 => 512,                       // _PC_PIPE_BUF (FreeBSD's PIPE_BUF)
        7 | 8 => 1,                     // _PC_CHOWN_RESTRICTED, _PC_NO_TRUNC
        9 => 0xff,                      // _PC_VDISABLE
        10 => 4096,                     // _PC_ALLOC_SIZE_MIN
        12 => 64,                       // _PC_FILESIZEBITS
        14 | 16 | 17 => 4096,           // _PC_REC_INCR/MIN_XFER_SIZE, _PC_REC_XFER_ALIGN
        15 => 1 << 20,                  // _PC_REC_MAX_XFER_SIZE
        18 => 1024,                     // _PC_SYMLINK_MAX
        53..=55 => -1,                  // _PC_ASYNC_IO, _PC_PRIO_IO, _PC_SYNC_IO: no limit
        59 | 64 => 0,                   // _PC_ACL_EXTENDED, _PC_ACL_NFS4: no ACLs to show
        60 => 0,                        // _PC_ACL_PATH_MAX
        61..=63 => 0,                   // _PC_CAP_PRESENT, _PC_INF_PRESENT, _PC_MAC_PRESENT
        _ => return Err(-22),
    })
}

// ----------------------------------------------------------------------
// struct termios
// ----------------------------------------------------------------------

/// `sizeof(struct termios)`: four flag words, `c_cc[20]`, `c_ispeed`, `c_ospeed`.
pub const TERMIOS_SIZE: usize = 44;
/// Size of Linux's `struct termios` as `TCGETS` writes it (no speeds).
pub const LINUX_TERMIOS_SIZE: usize = 36;
/// FreeBSD's `_POSIX_VDISABLE`.
pub const VDISABLE: u8 = 0xff;

/// `(Linux bit, FreeBSD bit)` of the input flags.
const IFLAGS: &[(u32, u32)] = &[
    (0x1, 0x1),       // IGNBRK
    (0x2, 0x2),       // BRKINT
    (0x4, 0x4),       // IGNPAR
    (0x8, 0x8),       // PARMRK
    (0x10, 0x10),     // INPCK
    (0x20, 0x20),     // ISTRIP
    (0x40, 0x40),     // INLCR
    (0x80, 0x80),     // IGNCR
    (0x100, 0x100),   // ICRNL
    (0x400, 0x200),   // IXON
    (0x1000, 0x400),  // IXOFF
    (0x800, 0x800),   // IXANY
    (0x2000, 0x2000), // IMAXBEL
    (0x4000, 0x4000), // IUTF8
];
/// Output flags.
const OFLAGS: &[(u32, u32)] = &[
    (0x1, 0x1),     // OPOST
    (0x4, 0x2),     // ONLCR
    (0x1800, 0x4),  // TAB3 (XTABS)
    (0x8, 0x10),    // OCRNL
    (0x10, 0x20),   // ONOCR
    (0x20, 0x40),   // ONLRET
];
/// Control flags (the character size is a field: CS5..CS8, Linux 0x00..0x30, FreeBSD
/// 0x000..0x300, handled apart).
const CFLAGS: &[(u32, u32)] = &[
    (0x40, 0x400),        // CSTOPB
    (0x80, 0x800),        // CREAD
    (0x100, 0x1000),      // PARENB
    (0x200, 0x2000),      // PARODD
    (0x400, 0x4000),      // HUPCL
    (0x800, 0x8000),      // CLOCAL
    (0x8000_0000, 0x30000), // CRTSCTS = CCTS_OFLOW | CRTS_IFLOW
];
/// Local flags.
const LFLAGS: &[(u32, u32)] = &[
    (0x800, 0x1),          // ECHOKE
    (0x10, 0x2),           // ECHOE
    (0x20, 0x4),           // ECHOK
    (0x8, 0x8),            // ECHO
    (0x40, 0x10),          // ECHONL
    (0x400, 0x20),         // ECHOPRT
    (0x200, 0x40),         // ECHOCTL
    (0x1, 0x80),           // ISIG
    (0x2, 0x100),          // ICANON
    (0x8000, 0x400),       // IEXTEN
    (0x10000, 0x800),      // EXTPROC
    (0x100, 0x40_0000),    // TOSTOP
    (0x1000, 0x80_0000),   // FLUSHO
    (0x4000, 0x2000_0000), // PENDIN
    (0x80, 0x8000_0000),   // NOFLSH
];
/// `(Linux index, FreeBSD index)` of the control characters.
const CC: &[(usize, usize)] = &[
    (0, 8),   // VINTR
    (1, 9),   // VQUIT
    (2, 3),   // VERASE
    (3, 5),   // VKILL
    (4, 0),   // VEOF
    (5, 17),  // VTIME
    (6, 16),  // VMIN
    (8, 12),  // VSTART
    (9, 13),  // VSTOP
    (10, 10), // VSUSP
    (11, 1),  // VEOL
    (12, 6),  // VREPRINT
    (13, 15), // VDISCARD
    (14, 4),  // VWERASE
    (15, 14), // VLNEXT
    (16, 2),  // VEOL2
];
/// `(Linux CBAUD code, bits per second)`.
const SPEEDS: &[(u32, u32)] = &[
    (0, 0),
    (1, 50),
    (2, 75),
    (3, 110),
    (4, 134),
    (5, 150),
    (6, 200),
    (7, 300),
    (8, 600),
    (9, 1200),
    (10, 1800),
    (11, 2400),
    (12, 4800),
    (13, 9600),
    (14, 19200),
    (15, 38400),
    (0x1001, 57600),
    (0x1002, 115200),
    (0x1003, 230400),
    (0x1004, 460800),
    (0x1005, 500000),
    (0x1006, 576000),
    (0x1007, 921600),
    (0x1008, 1000000),
];
/// Linux `CBAUD` (with `CBAUDEX`).
const CBAUD: u32 = 0x100f;

fn map_bits(v: u32, table: &[(u32, u32)], to_fbsd: bool) -> u32 {
    table.iter().filter(|(l, f)| if to_fbsd { v & l == *l } else { v & f == *f }).fold(0, |a, (l, f)| a | if to_fbsd { *f } else { *l })
}

/// The bits per second of Linux speed code `code` (`B38400` if unknown).
pub fn speed_of_code(code: u32) -> u32 {
    SPEEDS.iter().find(|s| s.0 == code).map_or(38400, |s| s.1)
}

/// The Linux speed code of `bps` (the nearest lower known speed).
pub fn code_of_speed(bps: u32) -> u32 {
    SPEEDS.iter().filter(|s| s.1 <= bps).last().map_or(0, |s| s.0)
}

/// A Linux `struct termios` (`TCGETS`, 36 bytes: four flag words, `c_line`, `c_cc[19]`) as
/// FreeBSD's (44 bytes); the speeds from the `CBAUD` code.
pub fn termios_from_linux(l: &[u8]) -> [u8; TERMIOS_SIZE] {
    let mut b = [0u8; TERMIOS_SIZE];
    let (i, o, c, lf) = (u32_at(l, 0), u32_at(l, 4), u32_at(l, 8), u32_at(l, 12));
    put(&mut b, 0, &map_bits(i, IFLAGS, true).to_le_bytes());
    put(&mut b, 4, &map_bits(o, OFLAGS, true).to_le_bytes());
    let cf = map_bits(c, CFLAGS, true) | ((c & 0x30) << 4);
    put(&mut b, 8, &cf.to_le_bytes());
    put(&mut b, 12, &map_bits(lf, LFLAGS, true).to_le_bytes());
    let cc = &l[17..36];
    for x in b[16..36].iter_mut() {
        *x = VDISABLE;
    }
    for &(li, fi) in CC {
        let v = cc[li];
        b[16 + fi] = if v == 0 && li != 5 && li != 6 { VDISABLE } else { v };
    }
    // VERASE2: ^H (FreeBSD's default), VSTATUS ^T, VDSUSP ^Y as FreeBSD's ttydefaults
    b[16 + 7] = 0x08;
    b[16 + 18] = 0x14;
    b[16 + 11] = 0x19;
    let sp = speed_of_code(c & CBAUD);
    put(&mut b, 36, &sp.to_le_bytes());
    put(&mut b, 40, &sp.to_le_bytes());
    b
}

/// A FreeBSD `struct termios` as Linux's (36 bytes for `TCSETS*`); `old` is the terminal's
/// current Linux termios (its `c_line` and the characters FreeBSD has no slot for stay).
pub fn termios_to_linux(f: &[u8], old: &[u8]) -> [u8; LINUX_TERMIOS_SIZE] {
    let mut b = [0u8; LINUX_TERMIOS_SIZE];
    b.copy_from_slice(&old[..LINUX_TERMIOS_SIZE]);
    let (i, o, c, lf) = (u32_at(f, 0), u32_at(f, 4), u32_at(f, 8), u32_at(f, 12));
    put(&mut b, 0, &map_bits(i, IFLAGS, false).to_le_bytes());
    put(&mut b, 4, &map_bits(o, OFLAGS, false).to_le_bytes());
    let code = code_of_speed(u32_at(f, 40));
    let lc = map_bits(c, CFLAGS, false) | ((c >> 4) & 0x30) | code;
    put(&mut b, 8, &lc.to_le_bytes());
    put(&mut b, 12, &map_bits(lf, LFLAGS, false).to_le_bytes());
    for &(li, fi) in CC {
        let v = f[16 + fi];
        b[17 + li] = if v == VDISABLE { 0 } else { v };
    }
    b
}

// ----------------------------------------------------------------------
// struct kinfo_proc
// ----------------------------------------------------------------------

/// `sizeof(struct kinfo_proc)` (`KINFO_PROC_SIZE` on amd64).
pub const KINFO_PROC_SIZE: usize = 1088;

/// The `ki_stat` values.
pub mod kstat {
    /// Being created.
    pub const SIDL: u8 = 1;
    /// Running or runnable.
    pub const SRUN: u8 = 2;
    /// Sleeping.
    pub const SSLEEP: u8 = 3;
    /// Stopped.
    pub const SSTOP: u8 = 4;
    /// A zombie.
    pub const SZOMB: u8 = 5;
    /// Waiting for an interrupt (FreeBSD's kernel threads).
    pub const SWAIT: u8 = 6;
}

/// `P_CONTROLT`: the process has a controlling terminal.
pub const P_CONTROLT: u64 = 2;
/// `P_INMEM`: loaded (every process here).
pub const P_INMEM: u64 = 0x1000_0000;
/// `P_SYSTEM`: a kernel process.
pub const P_SYSTEM: u64 = 0x200;
/// `KI_CTTY` (`ki_kiflag`): has a controlling terminal.
pub const KI_CTTY: u64 = 1;
/// `KI_SLEADER`: session leader.
pub const KI_SLEADER: u64 = 2;
/// `FSCALE` (`ki_pctcpu`, `vm.loadavg`'s scale).
pub const FSCALE: u32 = 2048;
/// `NODEV`.
pub const NODEV: u64 = u64::MAX;

/// What lx-proc knows of one process, for its `struct kinfo_proc`.
#[derive(Clone, Default, Debug)]
pub struct KinfoProc {
    /// Process id, parent, process group, terminal's foreground group, session.
    pub pid: u32,
    /// Parent.
    pub ppid: u32,
    /// Process group.
    pub pgid: u32,
    /// The controlling terminal's foreground process group (0: none).
    pub tpgid: u32,
    /// Session.
    pub sid: u32,
    /// Effective, real, saved user id.
    pub uid: u32,
    /// Real user id.
    pub ruid: u32,
    /// Saved user id.
    pub svuid: u32,
    /// Real group id.
    pub rgid: u32,
    /// Saved group id.
    pub svgid: u32,
    /// Groups (the effective group first, as FreeBSD's `cr_groups[0]`).
    pub groups: Vec<u32>,
    /// Virtual size in bytes.
    pub size: u64,
    /// Resident pages.
    pub rssize: u64,
    /// Text, data, stack pages.
    pub tsize: u64,
    /// Data pages.
    pub dsize: u64,
    /// Stack pages.
    pub ssize: u64,
    /// CPU share (`FSCALE` = 100 %).
    pub pctcpu: u32,
    /// CPU time used, microseconds.
    pub runtime_us: u64,
    /// Start time (seconds, microseconds since the epoch).
    pub start: (u64, u64),
    /// User and system time, microseconds.
    pub utime_us: u64,
    /// System time.
    pub stime_us: u64,
    /// Maximum resident set, kilobytes.
    pub maxrss_kb: u64,
    /// `P_*` flags.
    pub flag: u64,
    /// `KI_*` flags.
    pub kiflag: u64,
    /// `ki_stat`.
    pub stat: u8,
    /// Nice value.
    pub nice: i8,
    /// Wait message (what it sleeps on).
    pub wmesg: Vec<u8>,
    /// Login name of the session.
    pub login: Vec<u8>,
    /// Command name (at most 19 bytes).
    pub comm: Vec<u8>,
    /// The controlling terminal (FreeBSD `dev_t`, [`NODEV`] if none).
    pub tdev: u64,
    /// Threads.
    pub numthreads: u32,
    /// wave13 GFX: the jail (`ki_jid`, 0: none).
    pub jid: u32,
    /// The (first) thread's id.
    pub tid: u32,
    /// Last CPU it ran on.
    pub lastcpu: u32,
    /// Priority (`struct priority`: class, level, native, user).
    pub pri: [u8; 4],
    /// Thread name.
    pub tdname: Vec<u8>,
    /// `TDF_*` flags of the thread (`TDF_SINTR`: an interruptible sleep, `ps`'s `S`).
    pub tdflags: u64,
}

/// `TDF_SINTR`: the thread sleeps interruptibly.
pub const TDF_SINTR: u64 = 0x8;

impl KinfoProc {
    /// The 1,088 bytes.
    pub fn bytes(&self) -> [u8; KINFO_PROC_SIZE] {
        let mut b = [0u8; KINFO_PROC_SIZE];
        let p32 = |b: &mut [u8], o: usize, v: u32| put(b, o, &v.to_le_bytes());
        let p64 = |b: &mut [u8], o: usize, v: u64| put(b, o, &v.to_le_bytes());
        let pstr = |b: &mut [u8], o: usize, max: usize, s: &[u8]| {
            let n = s.len().min(max - 1);
            put(b, o, &s[..n]);
        };
        p32(&mut b, 0, KINFO_PROC_SIZE as u32); // ki_structsize
        p32(&mut b, 4, 1); // ki_layout
        p32(&mut b, 72, self.pid);
        p32(&mut b, 76, self.ppid);
        p32(&mut b, 80, self.pgid);
        p32(&mut b, 84, self.tpgid);
        p32(&mut b, 88, self.sid);
        p32(&mut b, 92, self.sid); // ki_tsid: the terminal's session
        p32(&mut b, 100, self.tdev as u32); // ki_tdev_freebsd11
        p32(&mut b, 168, self.uid);
        p32(&mut b, 172, self.ruid);
        p32(&mut b, 176, self.svuid);
        p32(&mut b, 180, self.rgid);
        p32(&mut b, 184, self.svgid);
        let ng = self.groups.len().min(16);
        b[188..190].copy_from_slice(&(ng as u16).to_le_bytes());
        for (i, g) in self.groups.iter().take(16).enumerate() {
            p32(&mut b, 192 + 4 * i, *g);
        }
        p64(&mut b, 256, self.size);
        p64(&mut b, 264, self.rssize);
        p64(&mut b, 280, self.tsize);
        p64(&mut b, 288, self.dsize);
        p64(&mut b, 296, self.ssize);
        p32(&mut b, 308, self.pctcpu);
        p64(&mut b, 328, self.runtime_us);
        p64(&mut b, 336, self.start.0);
        p64(&mut b, 344, self.start.1);
        p64(&mut b, 368, self.flag);
        p64(&mut b, 376, self.kiflag);
        b[388] = self.stat;
        b[389] = self.nice as u8;
        pstr(&mut b, 394, 17, &self.tdname);
        pstr(&mut b, 411, 9, &self.wmesg);
        pstr(&mut b, 420, 18, &self.login);
        pstr(&mut b, 447, 20, &self.comm);
        pstr(&mut b, 467, 17, b"FreeBSD ELF64");
        p64(&mut b, 560, self.tdev);
        p32(&mut b, 568, u32::MAX); // ki_oncpu: NOCPU
        p32(&mut b, 572, self.lastcpu);
        p32(&mut b, 596, self.numthreads.max(1));
        p32(&mut b, 592, self.jid); // wave13 GFX: ki_jid
        p32(&mut b, 600, self.tid);
        put(&mut b, 604, &self.pri);
        // ki_rusage: ru_utime, ru_stime (timeval), ru_maxrss
        let tv = |us: u64| [(us / 1_000_000).to_le_bytes(), (us % 1_000_000).to_le_bytes()].concat();
        put(&mut b, 608, &tv(self.utime_us));
        put(&mut b, 624, &tv(self.stime_us));
        p64(&mut b, 640, self.maxrss_kb);
        p64(&mut b, 1080, self.tdflags);
        b
    }
}

/// The `ki_stat` of a Linux process state letter (`/proc/<pid>/stat`'s third field).
pub fn kstat_of(state: u8) -> u8 {
    match state {
        b'R' => kstat::SRUN,
        b'S' | b'D' | b'I' | b'W' => kstat::SSLEEP,
        b'T' | b't' => kstat::SSTOP,
        b'Z' | b'X' => kstat::SZOMB,
        _ => kstat::SSLEEP,
    }
}

// wave13 FC begin
/// FreeBSD's decayed CPU share (`ki_pctcpu`, in [`FSCALE`] units of one CPU) after a process
/// used `run_ns` of CPU time by `now_ns` (both since boot; it started at `start_ns`), given
/// what was seen last (`prev`: runtime, time, share). The share decays toward the recent rate
/// with a time constant of 20 s, as the 4BSD scheduler's `ccpu` (`top`'s WCPU, `ps`'s %CPU);
/// a process seen for the first time gets its lifetime average.
pub fn pctcpu_next(prev: Option<(u64, u64, u32)>, run_ns: u64, start_ns: u64, now_ns: u64) -> u32 {
    const T: u128 = 20_000_000_000;
    let v = match prev {
        Some((prun, pat, ppct)) if now_ns > pat => {
            let drun = run_ns.saturating_sub(prun) as u128;
            let dt = (now_ns - pat) as u128;
            (ppct as u128 * T + drun * FSCALE as u128) / (T + dt)
        }
        Some((_, _, p)) => p as u128,
        None => {
            let life = now_ns.saturating_sub(start_ns).max(1) as u128;
            run_ns as u128 * FSCALE as u128 / life
        }
    };
    v.min(u32::MAX as u128) as u32
}
// wave13 FC end
