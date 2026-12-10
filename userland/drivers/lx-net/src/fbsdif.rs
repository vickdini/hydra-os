//! # FreeBSD's interface ioctls on a socket (wave 13, Group FX; decision 46)
//!
//! What FreeBSD's `ifconfig` sends to configure interfaces, served from the caller's network
//! namespace's stack in net-server: `SIOCIFCREATE2`/`SIOCIFCREATE` (`epair`: a pair, both
//! ends in the caller's namespace; the name of the `a` end comes back), `SIOCIFDESTROY`,
//! `SIOCGIFFLAGS`/`SIOCSIFFLAGS` (up/down), `SIOCAIFADDR`/`SIOCDIFADDR` (IPv4 addresses),
//! `SIOCGIFADDR`/`SIOCGIFNETMASK`, `SIOCGIFINDEX`, `SIOCGIFMTU`/`SIOCSIFMTU`,
//! `SIOCSIFNAME`, `SIOCSIFVNET`/`SIOCSIFRVNET` (move an interface into a VNET jail and back:
//! the kernel has put the jail's network namespace where FreeBSD has the jail id).
//! Changes need `CAP_NET_ADMIN` (a VNET jail's root has it for its own stack).

use alloc::vec::Vec;

use hydra_rt::protocol::*;

use crate::client::Cx;
use crate::netc::{self, IfRec};

const EPERM: i64 = -1;
const ENXIO: i64 = -6;
const EFAULT: i64 = -14;
const EINVAL: i64 = -22;
const EADDRNOTAVAIL: i64 = -99;

/// `_IOWR('i', n, struct ifreq)` and friends (32-byte `ifreq`, 68-byte `ifaliasreq`).
pub const SIOCSIFADDR: u32 = 0x8020_690c;
pub const SIOCSIFFLAGS: u32 = 0x8020_6910;
pub const SIOCGIFFLAGS: u32 = 0xc020_6911;
pub const SIOCDIFADDR: u32 = 0x8020_6919;
pub const SIOCGIFINDEX: u32 = 0xc020_6920;
pub const SIOCGIFADDR: u32 = 0xc020_6921;
pub const SIOCGIFNETMASK: u32 = 0xc020_6925;
pub const SIOCSIFNAME: u32 = 0x8020_6928;
pub const SIOCAIFADDR: u32 = 0x8044_692b;
pub const SIOCGIFMTU: u32 = 0xc020_6933;
pub const SIOCSIFMTU: u32 = 0x8020_6934;
pub const SIOCSIFVNET: u32 = 0xc020_695a;
pub const SIOCSIFRVNET: u32 = 0xc020_695b;
pub const SIOCIFDESTROY: u32 = 0x8020_6979;
pub const SIOCIFCREATE: u32 = 0xc020_697a;
pub const SIOCIFCREATE2: u32 = 0xc020_697c;

const CAP_NET_ADMIN: u32 = 12;

/// Whether `cmd` is one of the interface ioctls served here.
pub fn is_if_ioctl(cmd: u32) -> bool {
    matches!(
        cmd,
        SIOCSIFADDR | SIOCSIFFLAGS | SIOCGIFFLAGS | SIOCDIFADDR | SIOCGIFINDEX | SIOCGIFADDR | SIOCGIFNETMASK | SIOCSIFNAME | SIOCAIFADDR | SIOCGIFMTU | SIOCSIFMTU | SIOCSIFVNET | SIOCSIFRVNET | SIOCIFDESTROY | SIOCIFCREATE | SIOCIFCREATE2
    )
}

fn name_of(b: &[u8]) -> alloc::string::String {
    let end = b[..16].iter().position(|&c| c == 0).unwrap_or(16);
    alloc::string::String::from_utf8_lossy(&b[..end]).into_owned()
}

/// FreeBSD's names for the first namespace's loopback and card.
fn find(ifs: &[IfRec], name: &str) -> Option<IfRec> {
    let want = match name {
        "lo0" => "lo",
        "em0" => "eth0",
        n => n,
    };
    ifs.iter().find(|i| i.name == want).cloned()
}

/// FreeBSD's `IFF_*` of an interface (`IFF_UP` 1, `BROADCAST` 2, `LOOPBACK` 8, `RUNNING`
/// 0x40, `SIMPLEX` 0x800, `MULTICAST` 0x8000).
fn fbsd_flags(i: &IfRec) -> u32 {
    if i.kind == NETS_LINK_LO {
        0x1 | 0x8 | 0x40 | 0x8000
    } else {
        (i.flags & 1) | 0x2 | (i.flags & 0x40) | 0x800 | 0x8000
    }
}

/// A FreeBSD `sockaddr_in` with `ip`.
fn sin(ip: [u8; 4]) -> [u8; 16] {
    let mut b = [0u8; 16];
    b[0] = 16;
    b[1] = 2;
    b[4..8].copy_from_slice(&ip);
    b
}

/// The prefix length of a FreeBSD `sockaddr_in` netmask.
fn prefix_of(sa: &[u8]) -> u8 {
    u32::from_be_bytes(sa[4..8].try_into().unwrap()).count_ones() as u8
}

/// One interface ioctl `cmd` with its structure at `arg`, by a caller in namespace `ns`.
pub fn ioctl(cx: &Cx, ns: u32, cmd: u32, arg: u64) -> i64 {
    let len = if cmd == SIOCAIFADDR { 68 } else { 32 };
    let mut b: Vec<u8> = match cx.copy_in_any(arg, len) {
        Ok(v) => v,
        Err(_) => return EFAULT,
    };
    let setting = !matches!(cmd, SIOCGIFFLAGS | SIOCGIFINDEX | SIOCGIFADDR | SIOCGIFNETMASK | SIOCGIFMTU);
    if setting && !crate::inet::cap_over(cx, CAP_NET_ADMIN, ns) { // wave16 GS
        return EPERM;
    }
    let name = name_of(&b);
    let ifs = netc::iflist(ns);
    if cmd == SIOCIFCREATE2 || cmd == SIOCIFCREATE {
        // only epair clones ("epair" or "epairN")
        if !name.starts_with("epair") {
            return EINVAL;
        }
        return match netc::link_add(NETS_LINK_EPAIR, ns, "", ns, "") {
            Ok((ia, _)) => {
                let made = netc::iflist(ns).into_iter().find(|i| i.index == ia).map(|i| i.name).unwrap_or_default();
                b[..16].fill(0);
                b[..made.len().min(15)].copy_from_slice(&made.as_bytes()[..made.len().min(15)]);
                cx.copy_out_any(arg, &b[..32]).map_or(EFAULT, |()| 0)
            }
            Err(e) => e,
        };
    }
    if cmd == SIOCSIFRVNET {
        // (the kernel put the jail's namespace at offset 16): back to the caller's
        let from = u32::from_le_bytes(b[16..20].try_into().unwrap());
        let Some(i) = find(&netc::iflist(from), &name) else { return ENXIO };
        return netc::link_set(0, i.index, 2, ns as u64).map_or_else(|e| e, |()| 0);
    }
    let Some(i) = find(&ifs, &name) else { return ENXIO };
    let virt = i.kind == NETS_LINK_EPAIR || i.kind == NETS_LINK_VETH;
    let out = |b: &[u8]| cx.copy_out_any(arg, b).map_or(EFAULT, |()| 0);
    match cmd {
        SIOCGIFFLAGS => {
            let f = fbsd_flags(&i);
            b[16..18].copy_from_slice(&(f as u16).to_le_bytes());
            b[18..20].copy_from_slice(&((f >> 16) as u16).to_le_bytes());
            out(&b)
        }
        SIOCSIFFLAGS => {
            if !virt {
                return 0;
            }
            let up = u16::from_le_bytes([b[16], b[17]]) & 1 != 0;
            netc::link_set(ns, i.index, 1, up as u64).map_or_else(|e| e, |()| 0)
        }
        SIOCGIFINDEX => {
            b[16..18].copy_from_slice(&(i.index as u16).to_le_bytes());
            out(&b)
        }
        SIOCGIFADDR | SIOCGIFNETMASK => {
            let Some(&(ip, p)) = i.addrs.first() else { return EADDRNOTAVAIL };
            let v = if cmd == SIOCGIFADDR { ip } else { (if p == 0 { 0 } else { u32::MAX << (32 - p as u32) }).to_be_bytes() };
            b[16..32].copy_from_slice(&sin(v));
            out(&b)
        }
        SIOCGIFMTU => {
            b[16..20].copy_from_slice(&i.mtu.to_le_bytes());
            out(&b)
        }
        SIOCSIFMTU if virt => netc::link_set(ns, i.index, 4, u32::from_le_bytes(b[16..20].try_into().unwrap()) as u64).map_or_else(|e| e, |()| 0),
        SIOCAIFADDR | SIOCSIFADDR if virt => {
            // ifaliasreq: name, addr (16), broadaddr (32), mask (48); ifreq: addr (16)
            if b[17] != 2 {
                return EINVAL;
            }
            let ip: [u8; 4] = b[20..24].try_into().unwrap();
            let prefix = if cmd == SIOCAIFADDR { prefix_of(&b[48..64]) } else { 0 };
            let prefix = if prefix == 0 { 24 } else { prefix };
            let r = netc::address(ns, i.index, ip, prefix, true);
            // FreeBSD brings an interface up when it gets an address
            let _ = netc::link_set(ns, i.index, 1, 1);
            r.map_or_else(|e| e, |()| 0)
        }
        SIOCDIFADDR if virt => {
            let ip: [u8; 4] = b[20..24].try_into().unwrap();
            let ip = if ip == [0; 4] { i.addrs.first().map_or([0; 4], |a| a.0) } else { ip };
            netc::address(ns, i.index, ip, 0, false).map_or_else(|e| e, |()| 0)
        }
        SIOCSIFNAME if virt => {
            let p = u64::from_le_bytes(b[16..24].try_into().unwrap());
            match cx.copy_in_any(p, 16) {
                Ok(n) => netc::link_rename(ns, i.index, &name_of(&n)).map_or_else(|e| e, |()| 0),
                Err(_) => EFAULT,
            }
        }
        SIOCSIFVNET if virt => {
            // (the kernel put the jail's network namespace at offset 16)
            let to = u32::from_le_bytes(b[16..20].try_into().unwrap());
            netc::link_set(ns, i.index, 2, to as u64).map_or_else(|e| e, |()| 0)
        }
        SIOCIFDESTROY if virt => netc::link_del(ns, i.index).map_or_else(|e| e, |()| 0),
        _ => EINVAL,
    }
}
