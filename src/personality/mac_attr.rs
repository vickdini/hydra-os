//! # The macOS personality: `getattrlist` basics (wave 15 stage 1, Group M; wave15 GM)
//!
//! `getattrlist(path, attrlist, buf, size, options)`, `fgetattrlist` and `getattrlistat`:
//! Foundation, CoreServices and the C library's `realpath` ask for a file's metadata in one
//! call, packed in attribute-bit order ([`pack`], pure, host-tested). Stage 1 answers the
//! common, directory, file and the volume attributes those callers use from one `stat`;
//! attribute bits it does not know are refused with `EINVAL` (as XNU does for invalid bits).
//! Stage 2: `setattrlist`, `getattrlistbulk`, `getdirentriesattr`, in vfs-server.

use alloc::vec::Vec;

use crate::arch::syscall::SyscallFrame;
use crate::compat::linux::vfs::{copy_in, copy_out};

const EFAULT: i64 = -14;
const EINVAL: i64 = -22;
const ERANGE: i64 = -34;

/// Internal option: the descriptor alone (`fgetattrlist`).
pub const FD_ONLY: u64 = 1 << 40;
/// `FSOPT_NOFOLLOW`.
pub const FSOPT_NOFOLLOW: u64 = 1;
/// `FSOPT_REPORT_FULLSIZE`.
pub const FSOPT_REPORT_FULLSIZE: u64 = 4;
/// wave15 GM review: the `FSOPT_*` bits a program may pass (NOFOLLOW 1, NOINMEMUPDATE 2,
/// REPORT_FULLSIZE 4, PACK_INVAL_ATTRS 8, ATTR_CMN_EXTENDED 0x20, RETURN_REALDEV 0x200,
/// NOFOLLOW_ANY 0x800); the internal [`FD_ONLY`] is not among them.
pub const FSOPT_KNOWN: u64 = 0xA2F;
/// `ATTR_CMN_RETURNED_ATTRS`.
pub const ATTR_CMN_RETURNED_ATTRS: u32 = 0x8000_0000;
/// `ATTR_VOL_INFO`.
pub const ATTR_VOL_INFO: u32 = 0x8000_0000;

/// What a file is, for packing: the Linux `stat` fields that matter and its name.
#[derive(Clone, Debug, Default)]
pub struct Obj {
    /// `st_dev` (Linux encoding).
    pub dev: u64,
    /// `st_ino`.
    pub ino: u64,
    /// `st_mode`.
    pub mode: u32,
    /// `st_nlink`.
    pub nlink: u64,
    /// `st_uid`, `st_gid`.
    pub uid: u32,
    /// See `uid`.
    pub gid: u32,
    /// `st_size`.
    pub size: u64,
    /// `st_blocks` (512-byte units).
    pub blocks: u64,
    /// `st_blksize`.
    pub blksize: u64,
    /// atime, mtime, ctime: (seconds, nanoseconds).
    pub times: [(u64, u64); 3],
    /// The last path component.
    pub name: Vec<u8>,
}

impl Obj {
    /// From Linux `struct stat` bytes and a name.
    pub fn from_linux(l: &[u8], name: &[u8]) -> Self {
        let r = |o: usize| u64::from_le_bytes(l[o..o + 8].try_into().unwrap());
        Obj {
            dev: r(0),
            ino: r(8),
            nlink: r(16),
            mode: u32::from_le_bytes(l[24..28].try_into().unwrap()),
            uid: u32::from_le_bytes(l[28..32].try_into().unwrap()),
            gid: u32::from_le_bytes(l[32..36].try_into().unwrap()),
            size: r(48),
            blksize: r(56),
            blocks: r(64),
            times: [(r(72), r(80)), (r(88), r(96)), (r(104), r(112))],
            name: Vec::from(name),
        }
    }

    fn objtype(&self) -> u32 {
        match self.mode & 0o170000 {
            0o100000 => 1, // VREG
            0o040000 => 2, // VDIR
            0o060000 => 3, // VBLK
            0o020000 => 4, // VCHR
            0o120000 => 5, // VLNK
            0o140000 => 6, // VSOCK
            0o010000 => 7, // VFIFO
            _ => 0,
        }
    }
}

/// Bits [`pack`] knows, per group (common, volume, directory, file, fork).
pub const KNOWN: [u32; 5] = [
    0x8000_0000 | 0x0000_0001 | 0x2 | 0x4 | 0x8 | 0x10 | 0x20 | 0x40 | 0x80 | 0x100 | 0x200 | 0x400 | 0x800 | 0x1000 | 0x2000 | 0x4000 | 0x8000 | 0x1_0000 | 0x2_0000 | 0x4_0000 | 0x8_0000 | 0x10_0000 | 0x20_0000 | 0x200_0000 | 0x400_0000 | 0x1000_0000,
    0x8000_0000 | 0x1 | 0x2 | 0x4 | 0x8 | 0x10 | 0x20 | 0x40 | 0x80 | 0x2_0000,
    0x1 | 0x2 | 0x4 | 0x8 | 0x10 | 0x20,
    0x1 | 0x2 | 0x4 | 0x8 | 0x10 | 0x20 | 0x40 | 0x200 | 0x400 | 0x1000 | 0x2000,
    0,
];

/// Packs the attributes `want` (common, volume, directory, file, fork bitmaps) of `o` as
/// `getattrlist` returns them: the total length, the returned bitmaps if asked for, the
/// fixed part in bit order (4-byte aligned), names after it. `None`: a bit [`KNOWN`] lacks.
pub fn pack(o: &Obj, want: [u32; 5], fullsize: bool, room: usize) -> Option<Vec<u8>> {
    for i in 0..5 {
        if want[i] & !KNOWN[i] != 0 {
            return None;
        }
    }
    let is_dir = o.objtype() == 2;
    // Directory attributes only for directories, file attributes only for the rest
    let (dir, file) = if is_dir { (want[2], 0) } else { (0, want[3]) };
    let mut fixed: Vec<u8> = alloc::vec![0, 0, 0, 0];
    let mut names: Vec<(usize, Vec<u8>)> = Vec::new(); // (attrreference position, bytes)
    let returned = [want[0] & !ATTR_CMN_RETURNED_ATTRS, want[1], dir, file, 0];
    let c = want[0];
    if c & ATTR_CMN_RETURNED_ATTRS != 0 {
        for r in returned {
            fixed.extend_from_slice(&r.to_le_bytes());
        }
    }
    let u32v = |f: &mut Vec<u8>, v: u32| f.extend_from_slice(&v.to_le_bytes());
    let u64v = |f: &mut Vec<u8>, v: u64| f.extend_from_slice(&v.to_le_bytes());
    let ts = |f: &mut Vec<u8>, t: (u64, u64)| {
        f.extend_from_slice(&t.0.to_le_bytes());
        f.extend_from_slice(&t.1.to_le_bytes());
    };
    let devid = super::mac_abi::dev_to_mac(o.dev);
    for bit in 0..31 {
        let b = 1u32 << bit;
        if c & b == 0 {
            continue;
        }
        match b {
            0x1 => {
                names.push((fixed.len(), o.name.clone()));
                fixed.extend_from_slice(&[0; 8]);
            }
            0x2 => u32v(&mut fixed, devid),
            0x4 => {
                u32v(&mut fixed, devid);
                u32v(&mut fixed, 0);
            }
            0x8 => u32v(&mut fixed, o.objtype()),
            0x10 => u32v(&mut fixed, 0), // VT_NON
            0x20 | 0x40 => {
                u32v(&mut fixed, o.ino as u32);
                u32v(&mut fixed, (o.ino >> 32) as u32);
            }
            0x80 => {
                u32v(&mut fixed, 2); // (the parent: unknown here, the root's number)
                u32v(&mut fixed, 0);
            }
            0x100 => u32v(&mut fixed, 0x7E), // kTextEncodingMacUnicode
            0x200 => ts(&mut fixed, o.times[2]),
            0x400 => ts(&mut fixed, o.times[1]),
            0x800 => ts(&mut fixed, o.times[2]),
            0x1000 => ts(&mut fixed, o.times[0]),
            0x2000 => ts(&mut fixed, (0, 0)),
            0x4000 => fixed.extend_from_slice(&[0; 32]),
            0x8000 => u32v(&mut fixed, o.uid),
            0x1_0000 => u32v(&mut fixed, o.gid),
            0x2_0000 => u32v(&mut fixed, o.mode & 0o7777 | (o.mode & 0o170000)),
            0x4_0000 => u32v(&mut fixed, 0), // st_flags
            0x8_0000 | 0x10_0000 => u32v(&mut fixed, 0),
            0x20_0000 => u32v(&mut fixed, 7), // R_OK | W_OK | X_OK (the caller's checks decide)
            0x200_0000 => u64v(&mut fixed, o.ino),
            0x400_0000 => u64v(&mut fixed, 2),
            0x1000_0000 => ts(&mut fixed, o.times[2]),
            _ => {}
        }
    }
    for bit in 0..31 {
        let b = 1u32 << bit;
        if want[1] & b == 0 {
            continue;
        }
        match b {
            0x1 => u32v(&mut fixed, 0x1D), // a file system type number
            0x2 => u32v(&mut fixed, 0x482B), // 'H+'
            0x4 | 0x8 | 0x10 => u64v(&mut fixed, 0),
            0x20 | 0x40 => u32v(&mut fixed, 4096),
            0x80 => u32v(&mut fixed, 4096),
            0x2_0000 => {
                // vol_capabilities_attr_t: capabilities[4], valid[4]. Format: persistent
                // object ids, symlinks, hard links, case-sensitive, case-preserving, 2 TB
                // files, sparse files; interfaces: none claimed
                let fmt = 0x1 | 0x2 | 0x4 | 0x100 | 0x200 | 0x400 | 0x800;
                for v in [fmt, 0, 0, 0, 0xFFFF_FFFF, 0xFFFF_FFFF, 0, 0] {
                    u32v(&mut fixed, v);
                }
            }
            _ => {}
        }
    }
    for bit in 0..31 {
        let b = 1u32 << bit;
        if dir & b == 0 {
            continue;
        }
        match b {
            0x1 => u32v(&mut fixed, o.nlink as u32),
            0x2 => u32v(&mut fixed, o.nlink.saturating_sub(2) as u32),
            0x4 => u32v(&mut fixed, 0),
            0x8 | 0x20 => u64v(&mut fixed, o.blocks * 512),
            0x10 => u32v(&mut fixed, o.blksize as u32),
            _ => {}
        }
    }
    for bit in 0..31 {
        let b = 1u32 << bit;
        if file & b == 0 {
            continue;
        }
        match b {
            0x1 => u32v(&mut fixed, o.nlink as u32),
            0x2 | 0x200 => u64v(&mut fixed, o.size),
            0x4 | 0x400 => u64v(&mut fixed, o.blocks * 512),
            0x8 | 0x10 => u32v(&mut fixed, o.blksize as u32),
            0x20 => u32v(&mut fixed, 0),
            0x40 => u32v(&mut fixed, 0),
            0x1000 | 0x2000 => u64v(&mut fixed, 0),
            _ => {}
        }
    }
    // Names after the fixed part: attrreference = (offset from itself, length with NUL)
    let mut out = fixed;
    for (pos, name) in names {
        let off = out.len() - pos;
        let len = name.len() + 1;
        out[pos..pos + 4].copy_from_slice(&(off as i32).to_le_bytes());
        out[pos + 4..pos + 8].copy_from_slice(&(len as u32).to_le_bytes());
        out.extend_from_slice(&name);
        out.push(0);
        while out.len() % 4 != 0 {
            out.push(0);
        }
    }
    let total = out.len();
    // The length word: what was packed (FSOPT_REPORT_FULLSIZE: even if more than room)
    let shown = if fullsize || total <= room { total } else { room };
    out[0..4].copy_from_slice(&(shown as u32).to_le_bytes());
    Some(out)
}

fn scratch(f: &SyscallFrame, len: usize) -> u64 {
    (f.rsp.wrapping_sub(512 + len as u64)) & !0xF
}

/// The `getattrlist` family: `dfd`/`path` (path 0: the descriptor itself), the `attrlist` at
/// `alist`, the result into `buf` (`size` bytes), `options`.
pub fn getattrlist(f: &SyscallFrame, dfd: u64, path: u64, alist: u64, buf: u64, size: u64, options: u64) -> Result<i64, i64> {
    let al = copy_in(alist, 24).map_err(|_| EFAULT)?;
    let rd = |o: usize| u32::from_le_bytes(al[o..o + 4].try_into().unwrap());
    if u16::from_le_bytes([al[0], al[1]]) != 5 {
        return Err(EINVAL);
    }
    let want = [rd(4), rd(8), rd(12), rd(16), rd(20)];
    if want[1] != 0 && want[1] & ATTR_VOL_INFO == 0 {
        return Err(EINVAL);
    }
    let want = [want[0], want[1] & !ATTR_VOL_INFO, want[2], want[3], want[4]];
    // stat it
    let s = scratch(f, 160);
    let (r, name) = if options & FD_ONLY != 0 || path == 0 {
        let e = s + 152;
        copy_out(e, &[0u8; 8]).map_err(|_| EFAULT)?;
        (super::linux_call(262, [dfd, e, s, 0x1000, 0, 0]), Vec::from(&b"."[..]))
    } else {
        let p = crate::compat::linux::vfs::copy_in(path, 1024).unwrap_or_default();
        let n = p.iter().position(|&b| b == 0).unwrap_or(p.len());
        let full = &p[..n];
        let base = full.rsplit(|&b| b == b'/').find(|c| !c.is_empty()).unwrap_or(b"/");
        let nofollow = if options & FSOPT_NOFOLLOW != 0 { 0x100 } else { 0 };
        (super::linux_call(262, [dfd, path, s, nofollow, 0, 0]), Vec::from(base))
    };
    if r != 0 {
        return Err(r);
    }
    let l = copy_in(s, 144).map_err(|_| EFAULT)?;
    let o = Obj::from_linux(&l, &name);
    let Some(out) = pack(&o, want, options & FSOPT_REPORT_FULLSIZE != 0, size as usize) else {
        crate::kprintln!("[persona] macOS getattrlist: attributes {:#x?} not here (EINVAL)", want);
        return Err(EINVAL);
    };
    if size < 4 {
        return Err(ERANGE);
    }
    let n = out.len().min(size as usize);
    copy_out(buf, &out[..n]).map_err(|_| EFAULT)?;
    Ok(0)
}
