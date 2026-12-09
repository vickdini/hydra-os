//! # The macOS personality, stage 2: `kqueue` and the three `kevent` layouts (wave 15,
//! Group N; wave15 GN)
//!
//! macOS's kqueue is FreeBSD's engine ([`super::fbsd_kq::kevent_core`]): a macOS change list
//! (`struct kevent` 32 bytes, `kevent64_s` 48, `kevent_qos_s` 72) is read with a bounded count
//! ([`super::mac_layouts::kev_count`]), each record turned into FreeBSD's 64-byte one
//! ([`super::mac_layouts::mac_to_fbsd`]: `EVFILT_USER` -10 to -11, the timer units, only the
//! `EV_*` flags both systems share), and the events come back in the caller's layout. Filters
//! with no source in Hydra (`EVFILT_MACHPORT`, `EVFILT_VM`, `EVFILT_EXCEPT`) answer an
//! `EV_ERROR` record with `ENOTSUP`, as for any change that fails. Of the `kevent64` and
//! `kevent_qos` flags only `KEVENT_FLAG_IMMEDIATE` and `KEVENT_FLAG_ERROR_EVENTS` are done; the
//! workqueue and workloop ones (and `kevent_id`) answer `ENOTSUP` until mach-server has them.

use alloc::vec::Vec;

use super::mac_layouts::{self as ml, KevKind, MacKev};
use crate::arch::syscall::SyscallFrame;
use crate::compat::linux::vfs::{copy_in, copy_out};

const EFAULT: i64 = -14;
const EINVAL: i64 = -22;
const ENOTSUP: i64 = -95;

/// `kqueue()`: a kqueue of the shared engine (not kept across `fork`, as on macOS).
pub fn kqueue() -> i64 {
    super::fbsd_kq::kqueue(0)
}

fn word(f: &SyscallFrame, n: u64) -> Result<u64, i64> {
    let p = ml::stack_arg_addr(f.rsp, n).ok_or(EFAULT)?;
    let b = copy_in(p, 8).map_err(|_| EFAULT)?;
    Ok(u64::from_le_bytes(b[..8].try_into().unwrap()))
}

/// The deadline of a `struct timespec *` (0: none).
fn deadline_of(ts: u64) -> Result<Option<u64>, i64> {
    if ts == 0 {
        return Ok(None);
    }
    let b = copy_in(ts, 16).map_err(|_| EFAULT)?;
    let (s, ns) = (i64::from_le_bytes(b[0..8].try_into().unwrap()), i64::from_le_bytes(b[8..16].try_into().unwrap()));
    if s < 0 || !(0..1_000_000_000).contains(&ns) {
        return Err(EINVAL);
    }
    Ok(Some(crate::arch::pit::now_ns().saturating_add((s as u64).saturating_mul(1_000_000_000)).saturating_add(ns as u64)))
}

/// `kevent` (363), `kevent64` (369) and `kevent_qos` (374) with the caller's frame (their
/// 7th and 8th arguments are on its stack).
pub fn kevent(f: &SyscallFrame, nr: u64, a: [u64; 6]) -> i64 {
    match kevent_inner(f, nr, a) {
        Ok(n) => n,
        Err(e) => e,
    }
}

fn kevent_inner(f: &SyscallFrame, nr: u64, a: [u64; 6]) -> Result<i64, i64> {
    let (kind, flags, deadline) = match nr {
        // kevent(kq, changelist, nchanges, eventlist, nevents, timeout)
        363 => (KevKind::Kevent, 0u32, deadline_of(a[5])?),
        // kevent64(kq, changelist, nchanges, eventlist, nevents, flags, timeout)
        369 => (KevKind::Kevent64, a[5] as u32, deadline_of(word(f, 7)?)?),
        // kevent_qos(kq, changelist, nchanges, eventlist, nevents, data_out, data_available,
        // flags): no timeout (KEVENT_FLAG_IMMEDIATE polls)
        374 => {
            let fl = word(f, 8)? as u32;
            if a[5] != 0 {
                return Err(ENOTSUP); // data_out: KEVENT_FLAG_STACK_DATA's buffer
            }
            (KevKind::Qos, fl, None)
        }
        _ => return Err(ENOTSUP),
    };
    if flags & !ml::kflag::SUPPORTED != 0 {
        super::macos::note_missing(nr, Some(flags as u64));
        return Err(ENOTSUP);
    }
    let deadline = if flags & ml::kflag::IMMEDIATE != 0 { Some(0) } else { deadline };
    let nchanges = ml::kev_count(a[2])?;
    let nevents = ml::kev_count(a[4])?;
    let kq = super::fbsd_kq::kqueue_of(a[0])?;
    let sz = kind.size();

    // The change list, in macOS's layout
    let changes: Vec<MacKev> = if nchanges > 0 {
        let b = copy_in(a[1], nchanges * sz).map_err(|_| EFAULT)?;
        b.chunks_exact(sz).map(|c| MacKev::decode(kind, c)).collect()
    } else {
        Vec::new()
    };
    // Records with no FreeBSD twin fail here; the rest go to the engine
    let mut out: Vec<MacKev> = Vec::new();
    let mut raw: Vec<u8> = Vec::with_capacity(changes.len() * ml::FBSD_KEVENT_SIZE);
    for c in &changes {
        match ml::mac_to_fbsd(c) {
            Ok(b) => raw.extend_from_slice(&b),
            Err(e) => {
                if out.len() < nevents {
                    let mac_errno = super::abi::bsd_errno(&super::abi::MACOS_ERRNO, (-e) as u64) as i64;
                    out.push(ml::error_record(c, mac_errno));
                } else {
                    return Err(e);
                }
            }
        }
    }
    let errors_only = flags & ml::kflag::ERROR_EVENTS != 0 || !out.is_empty();
    let list = super::fbsd_kq::kevent_core(&kq, &raw, nevents - out.len(), deadline, f.rsp.wrapping_sub(512 + 16) & !0xF, errors_only, &super::abi::MACOS_ERRNO)?;
    for e in &list {
        let b = e.encode();
        // (an answer to a change gets its macOS-only fields back)
        let orig = changes.iter().find(|c| c.ident == e.ident && (c.filter == e.filter || (c.filter == ml::mfilt::USER && e.filter == -11)));
        out.push(ml::fbsd_to_mac(&b, orig));
    }
    if out.is_empty() {
        return Ok(0);
    }
    let mut b = Vec::with_capacity(out.len() * sz);
    for e in &out {
        b.extend_from_slice(&e.encode(kind));
    }
    copy_out(a[3], &b).map_err(|_| EFAULT)?;
    Ok(out.len() as i64)
}
