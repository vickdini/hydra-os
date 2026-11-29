//! # FreeBSD callers of the DRM device (wave 13, Group FG)
//!
//! FreeBSD's Mesa and libdrm talk to `/dev/dri/card0` (and the render node) with the same
//! DRM structures as Linux (`drm.h` is shared, and amd64's layouts are equal), but encode
//! the `ioctl` command word the BSD way (`sys/ioccom.h`):
//!
//! | | FreeBSD | Linux |
//! |---|---|---|
//! | no argument | `IOC_VOID` 0x2000_0000 | direction 0 |
//! | copied out (`_IOR`) | `IOC_OUT` 0x4000_0000 | direction 2 (bit 31) |
//! | copied in (`_IOW`) | `IOC_IN` 0x8000_0000 | direction 1 (bit 30) |
//! | both (`_IOWR`) | 0xC000_0000 | direction 3 |
//! | length | bits 16-28 (13 bits) | bits 16-29 (14 bits) |
//!
//! The group (`'d'`) and number are in the low 16 bits on both. The kernel sends a FreeBSD
//! caller's `ioctl` here unchanged with `LxCall.pers` = 2 (wave 12 FN's split); [`to_linux`]
//! turns it into the Linux command the DRM layer (`kms.rs`) decodes, so the Linux path does
//! not change at all.
//!
//! Pure: tested on the host (`tests/host-w13-fg`).

/// `LxCall.pers` of a FreeBSD caller.
pub const PERS_FREEBSD: u32 = 2;

const IOC_VOID: u32 = 0x2000_0000;
const IOC_OUT: u32 = 0x4000_0000;
const IOC_IN: u32 = 0x8000_0000;
const IOC_DIRMASK: u32 = 0xE000_0000;
const IOCPARM_MASK: u32 = 0x1FFF;

/// The Linux command for FreeBSD command `cmd` (`None`: not a BSD-encoded command, e.g. a
/// direction of 0 or `IOC_VOID` with a length, FreeBSD's `_IOWINT`, which DRM never uses).
pub fn to_linux(cmd: u64) -> Option<u64> {
    if cmd >> 32 != 0 {
        return None;
    }
    let c = cmd as u32;
    let len = (c >> 16) & IOCPARM_MASK;
    let dir: u32 = match c & IOC_DIRMASK {
        IOC_VOID if len == 0 => 0,
        IOC_OUT => 2,
        IOC_IN => 1,
        x if x == IOC_IN | IOC_OUT => 3,
        _ => return None,
    };
    Some(((dir << 30) | (len << 16) | (c & 0xFFFF)) as u64)
}

/// The command a call on a DRM file carries, as the Linux layer reads it: a FreeBSD
/// caller's translated (an undecodable one becomes 0, which `kms.rs` answers `ENOTTY`).
pub fn command(pers: u32, cmd: u64) -> u64 {
    if pers == PERS_FREEBSD {
        to_linux(cmd).unwrap_or(0)
    } else {
        cmd
    }
}
