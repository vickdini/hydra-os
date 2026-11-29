//! # FreeBSD sockets in lx-net: what needs the call and net-server (wave 12, Group FN)
//!
//! The pure layouts are in [`crate::fbsd`]; here: whether a call is a FreeBSD one, its
//! scalar arguments made Linux's before it is served, and `sysctl net.route` from
//! net-server's interface state.

use alloc::vec::Vec;

use hydra_rt::protocol::LxCall;

use crate::client::Cx;
use crate::fbsd::{IfInfo, IFF_ETHER_UP, IFF_LOOP_UP, PERS_FREEBSD};

const EPERM: i64 = -1;
const ENOENT: i64 = -2;
const EFAULT: i64 = -14;
const EINVAL: i64 = -22;

/// Whether call `cx` comes from a FreeBSD program.
#[inline]
pub fn is_fbsd(cx: &Cx) -> bool {
    cx.c.pers == PERS_FREEBSD
}

/// A FreeBSD caller's scalar arguments (`MSG_*`, option numbers) as Linux's.
pub fn pre(c: &mut LxCall) {
    crate::fbsd::pre_args(c.pers, c.nr, &mut c.args);
}

/// The interfaces now (the loopback, and the Ethernet card when net-server has one).
fn interfaces(isolated: bool) -> (Vec<IfInfo>, [u8; 4]) {
    let traffic = crate::netc::traffic();
    let mut v = alloc::vec![IfInfo {
        index: 1,
        name: b"lo0",
        mac: None,
        flags: IFF_LOOP_UP,
        mtu: 16384,
        addr: Some(([127, 0, 0, 1], [255, 0, 0, 0], [127, 0, 0, 1])),
        traffic: traffic[0],
    }];
    let i = crate::netc::iface();
    let mut gw = [0; 4];
    if !isolated && i.present {
        let addr = (i.ip != [0; 4]).then(|| {
            let brd = [i.ip[0] | !i.mask[0], i.ip[1] | !i.mask[1], i.ip[2] | !i.mask[2], i.ip[3] | !i.mask[3]];
            (i.ip, i.mask, brd)
        });
        gw = i.gateway;
        v.push(IfInfo { index: 2, name: b"em0", mac: Some(i.mac), flags: IFF_ETHER_UP, mtu: 1500, addr, traffic: traffic[1] });
    }
    (v, gw)
}

/// `LX_FBSD_SYSCTL_NET` (by MIB) and `LX_FBSD_SYSCTLBYNAME_NET` (by name): FreeBSD's
/// `sysctl` for `net.*`, arguments `(name, namelen, old, oldlenp, new, newlen)`.
pub fn sysctl(cx: &Cx, by_name: bool) -> i64 {
    let [name, namelen, old, oldlenp, new, _newlen] = cx.args;
    let isolated = cx.c.obj_flags & hydra_rt::protocol::LX_OBJ_FLAGS_NETNS != 0;
    // wave12 CT: a few named nodes (crate::fbsd::named)
    let mut named: Option<Vec<u8>> = None;
    let mib: Vec<u32> = if by_name {
        if namelen == 0 || namelen > 256 {
            return EINVAL;
        }
        let n = match cx.copy_in(name, namelen as usize) {
            Ok(b) => b,
            Err(_) => return EFAULT,
        };
        match crate::fbsd::named(&n) {
            Some(v) => named = Some(v),
            None => return ENOENT,
        }
        Vec::new()
    } else {
        if !(2..=24).contains(&namelen) {
            return EINVAL;
        }
        match cx.copy_in(name, namelen as usize * 4) {
            Ok(b) => b.chunks_exact(4).map(|c| u32::from_le_bytes(c.try_into().unwrap())).collect(),
            Err(_) => return EFAULT,
        }
    };
    let value = if let Some(v) = named {
        v
    } else {
        let (ifs, gw) = interfaces(isolated);
        match crate::fbsd::node(&mib, &ifs, gw) {
            Ok(v) => v,
            Err(e) => return e,
        }
    };
    if new != 0 {
        return EPERM;
    }
    if oldlenp == 0 {
        return 0;
    }
    if old == 0 {
        // The size only (with room to grow, as FreeBSD's estimate has)
        return cx.copy_out(oldlenp, &((value.len() + value.len() / 8) as u64).to_le_bytes()).map_or(EFAULT, |_| 0);
    }
    let cap = match cx.copy_in(oldlenp, 8) {
        Ok(b) => u64::from_le_bytes(b[..8].try_into().unwrap()) as usize,
        Err(_) => return EFAULT,
    };
    let (part, r) = crate::fbsd::sysctl_cut(&value, cap);
    if cx.copy_out_any(old, part).is_err() || cx.copy_out(oldlenp, &(part.len() as u64).to_le_bytes()).is_err() {
        return EFAULT;
    }
    r
}
