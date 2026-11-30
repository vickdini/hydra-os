//! # FreeBSD sockets in lx-net (wave 12, Group FN)
//!
//! Decision 39: the socket layouts of FreeBSD programs live in the service that owns the
//! socket, chosen by `LxCall::pers` (2 = FreeBSD). The kernel translated only what it routes
//! on (`socket`'s family and type flags, `accept4`'s flags, the file `ioctl`s); everything a
//! socket call carries in the caller's memory is FreeBSD's and is read and written here:
//!
//! - **`sockaddr`** with `sa_len` first and a one-byte `sa_family` (`AF_INET6` 28):
//!   [`sa_in`] (to the Linux form lx-net parses) and [`sa_out`] (back, with `sa_len`);
//! - **numbers**: `SOL_SOCKET` 0xffff and its `SO_*`, the `IP_*`, `TCP_*` and `IPV6_*`
//!   options ([`sockopt_in`]), `MSG_*` flags ([`msg_in`], [`msg_out`]), errno values a
//!   socket option returns (`SO_ERROR`, [`errno_out`]);
//! - **`struct msghdr`** (48 bytes: `int msg_iovlen`, `socklen_t msg_controllen`) and
//!   **`struct cmsghdr`** (`socklen_t cmsg_len`, data at 16): [`msghdr_in`],
//!   [`msghdr_out`], [`cmsgs_out`];
//! - **`SO_NOSIGPIPE`** (no Linux twin): kept as option `(0xffff, 0x800)`, honoured by sends;
//! - **`sysctl` `net.route`** ([`sysctl`]): `NET_RT_IFLIST`/`NET_RT_IFLISTL` (what
//!   `getifaddrs(3)` reads: `if_msghdr(l)` with a `sockaddr_dl`, `ifa_msghdr(l)` with the
//!   addresses) and `NET_RT_DUMP` (`rt_msghdr` per route, for `netstat -rn`), built from
//!   net-server's interface state.
//!
//! The scalar arguments are turned into Linux's once, before the call is served
//! ([`pre_args`]), so blocked calls retried later (they keep the translated `LxCall`) see
//! them too. This file is pure (host-tested by `tests/host-w12-fn`); what needs the call and
//! net-server is in `fbsdsvc.rs`.

use alloc::vec::Vec;

/// `LxCall::pers` of a FreeBSD caller.
pub const PERS_FREEBSD: u32 = 2;

const ENOENT: i64 = -2;
const EINVAL: i64 = -22;

/// An option name no level knows (lx-net answers `ENOPROTOOPT`).
const UNKNOWN_OPT: u64 = 0x7fff_0000;

/// FreeBSD `SOL_SOCKET`.
pub const FBSD_SOL_SOCKET: u64 = 0xffff;
/// FreeBSD `SO_NOSIGPIPE`.
pub const FBSD_SO_NOSIGPIPE: u64 = 0x800;
/// wave13 GFX: FreeBSD `SO_TS_CLOCK` (ping sets it): kept like `SO_NOSIGPIPE`, not acted on.
pub const FBSD_SO_TS_CLOCK: u64 = 0x1017;

/// Whether `SOL_SOCKET` option `n` is one lx-net keeps under FreeBSD's own numbers.
pub fn kept_option(n: u64) -> bool {
    n == FBSD_SO_NOSIGPIPE || n == FBSD_SO_TS_CLOCK
}

/// FreeBSD `(level, optname)` as Linux's. `SO_NOSIGPIPE` keeps FreeBSD's numbers (lx-net
/// keeps it as an option of its own); unknown names become one no level knows.
pub fn sockopt_in(level: u64, name: u64) -> (u64, u64) {
    let l = level as u32 as u64;
    let n = name as u32 as u64;
    let map: &[(u64, u64)] = match l {
        FBSD_SOL_SOCKET => {
            if kept_option(n) {
                return (FBSD_SOL_SOCKET, n);
            }
            &[
                (0x1, 1),     // SO_DEBUG
                (0x2, 30),    // SO_ACCEPTCONN
                (0x4, 2),     // SO_REUSEADDR
                (0x8, 9),     // SO_KEEPALIVE
                (0x10, 5),    // SO_DONTROUTE
                (0x20, 6),    // SO_BROADCAST
                (0x80, 13),   // SO_LINGER
                (0x100, 10),  // SO_OOBINLINE
                (0x200, 15),  // SO_REUSEPORT
                (0x400, 29),  // SO_TIMESTAMP
                (0x1001, 7),  // SO_SNDBUF
                (0x1002, 8),  // SO_RCVBUF
                (0x1003, 19), // SO_SNDLOWAT
                (0x1004, 18), // SO_RCVLOWAT
                (0x1005, 21), // SO_SNDTIMEO
                (0x1006, 20), // SO_RCVTIMEO
                (0x1007, 4),  // SO_ERROR
                (0x1008, 3),  // SO_TYPE
                (0x1016, 38), // SO_PROTOCOL
                (0x1019, 39), // SO_DOMAIN
            ]
        }
        0 => &[
            (1, 4),   // IP_OPTIONS
            (2, 3),   // IP_HDRINCL
            (3, 1),   // IP_TOS
            (4, 2),   // IP_TTL
            (9, 32),  // IP_MULTICAST_IF
            (10, 33), // IP_MULTICAST_TTL
            (11, 34), // IP_MULTICAST_LOOP
            (12, 35), // IP_ADD_MEMBERSHIP
            (13, 36), // IP_DROP_MEMBERSHIP
            (65, 12), // IP_RECVTTL
            (66, 21), // IP_MINTTL
            (68, 13), // IP_RECVTOS
        ],
        6 => &[
            (1, 1),     // TCP_NODELAY
            (2, 2),     // TCP_MAXSEG
            (4, 3),     // TCP_NOPUSH (Linux: TCP_CORK)
            (64, 13),   // TCP_CONGESTION
            (256, 4),   // TCP_KEEPIDLE
            (512, 5),   // TCP_KEEPINTVL
            (1024, 6),  // TCP_KEEPCNT
            (1025, 23), // TCP_FASTOPEN
        ],
        41 => &[
            (4, 16),  // IPV6_UNICAST_HOPS
            (9, 17),  // IPV6_MULTICAST_IF
            (10, 18), // IPV6_MULTICAST_HOPS
            (11, 19), // IPV6_MULTICAST_LOOP
            (12, 20), // IPV6_JOIN_GROUP
            (13, 21), // IPV6_LEAVE_GROUP
            (27, 26), // IPV6_V6ONLY
            (36, 49), // IPV6_RECVPKTINFO
            (37, 51), // IPV6_RECVHOPLIMIT
            (46, 50), // IPV6_PKTINFO
            (47, 52), // IPV6_HOPLIMIT
            (57, 66), // IPV6_RECVTCLASS
            (61, 67), // IPV6_TCLASS
        ],
        _ => return (l, UNKNOWN_OPT | n),
    };
    let ll = if l == FBSD_SOL_SOCKET { 1 } else { l };
    match map.iter().find(|&&(f, _)| f == n) {
        Some(&(_, x)) => (ll, x),
        None => (ll, UNKNOWN_OPT | n),
    }
}

/// FreeBSD `MSG_*` flags and Linux's.
const MSG: [(u64, u64); 11] = [
    (0x1, 0x1),           // MSG_OOB
    (0x2, 0x2),           // MSG_PEEK
    (0x4, 0x4),           // MSG_DONTROUTE
    (0x8, 0x80),          // MSG_EOR
    (0x10, 0x20),         // MSG_TRUNC
    (0x20, 0x8),          // MSG_CTRUNC
    (0x40, 0x100),        // MSG_WAITALL
    (0x80, 0x40),         // MSG_DONTWAIT
    (0x20000, 0x4000),    // MSG_NOSIGNAL
    (0x40000, 0x4000_0000), // MSG_CMSG_CLOEXEC
    (0x80000, 0x10000),   // MSG_WAITFORONE
];
/// FreeBSD `MSG_NBIO` (as `MSG_DONTWAIT`).
const FBSD_MSG_NBIO: u64 = 0x4000;

/// FreeBSD `MSG_*` flags of a send or receive as Linux's (unknown ones are dropped, as
/// FreeBSD ignores what a protocol does not use).
pub fn msg_in(f: u64) -> u64 {
    let mut l = MSG.iter().filter(|(b, _)| f & b != 0).fold(0, |a, (_, x)| a | x);
    if f & FBSD_MSG_NBIO != 0 {
        l |= 0x40;
    }
    l
}

/// Linux `msg_flags` (a receive's result) as FreeBSD's.
pub fn msg_out(l: u64) -> u64 {
    MSG.iter().filter(|(_, x)| l & x != 0).fold(0, |a, (b, _)| a | b)
}

/// Scalar arguments of a FreeBSD socket call (`pers`, Linux number `nr`) turned into
/// Linux's, before it is served.
pub fn pre_args(pers: u32, nr: u64, args: &mut [u64; 6]) {
    if pers != PERS_FREEBSD {
        return;
    }
    match nr {
        44 | 45 => args[3] = msg_in(args[3]),
        46 | 47 => args[2] = msg_in(args[2]),
        54 | 55 => {
            let (l, n) = sockopt_in(args[1], args[2]);
            args[1] = l;
            args[2] = n;
        }
        _ => {}
    }
}

/// Linux's address family `f` as FreeBSD's (`AF_INET6` 10 is 28).
pub fn family_out(f: u16) -> u8 {
    match f {
        10 => 28,
        f => f as u8,
    }
}

/// FreeBSD's address family `f` as Linux's.
pub fn family_in(f: u8) -> u16 {
    match f {
        28 => 10,
        f => f as u16,
    }
}

/// A FreeBSD `sockaddr` (`sa_len`, `sa_family`, ...) in Linux's form (a two-byte family).
pub fn sa_in(raw: &[u8]) -> Vec<u8> {
    if raw.len() < 2 {
        return raw.to_vec();
    }
    let mut v = raw.to_vec();
    v[0..2].copy_from_slice(&family_in(raw[1]).to_le_bytes());
    v
}

/// A Linux `sockaddr` in FreeBSD's form, `sa_len` its length.
pub fn sa_out(l: &[u8]) -> Vec<u8> {
    if l.len() < 2 {
        return l.to_vec();
    }
    let mut v = l.to_vec();
    v[0] = l.len().min(255) as u8;
    v[1] = family_out(u16::from_le_bytes([l[0], l[1]]));
    v
}

/// FreeBSD's `struct msghdr` (48 bytes) in Linux's form (56 bytes).
pub fn msghdr_in(f: &[u8]) -> Vec<u8> {
    let mut l = alloc::vec![0u8; 56];
    l[0..8].copy_from_slice(&f[0..8]); // msg_name
    l[8..12].copy_from_slice(&f[8..12]); // msg_namelen
    l[16..24].copy_from_slice(&f[16..24]); // msg_iov
    l[24..32].copy_from_slice(&(i32::from_le_bytes(f[24..28].try_into().unwrap()).max(0) as u64).to_le_bytes()); // msg_iovlen
    l[32..40].copy_from_slice(&f[32..40]); // msg_control
    l[40..48].copy_from_slice(&(u32::from_le_bytes(f[40..44].try_into().unwrap()) as u64).to_le_bytes()); // msg_controllen
    l[48..52].copy_from_slice(&f[44..48]); // msg_flags
    l
}

/// Linux's `struct msghdr` (as a receive left it) back in FreeBSD's form, `msg_flags`
/// translated.
pub fn msghdr_out(l: &[u8]) -> Vec<u8> {
    let mut f = alloc::vec![0u8; 48];
    f[0..8].copy_from_slice(&l[0..8]);
    f[8..12].copy_from_slice(&l[8..12]);
    f[16..24].copy_from_slice(&l[16..24]);
    f[24..28].copy_from_slice(&(u64::from_le_bytes(l[24..32].try_into().unwrap()) as u32).to_le_bytes());
    f[32..40].copy_from_slice(&l[32..40]);
    f[40..44].copy_from_slice(&(u64::from_le_bytes(l[40..48].try_into().unwrap()) as u32).to_le_bytes());
    let flags = msg_out(u32::from_le_bytes(l[48..52].try_into().unwrap()) as u64) as u32;
    f[44..48].copy_from_slice(&flags.to_le_bytes());
    f
}

/// Linux control messages (`size_t cmsg_len; int level; int type;` data at 16) in FreeBSD's
/// form (`socklen_t cmsg_len; int level; int type;` data at 16: the same lengths): levels
/// and the types lx-net sends (`SO_TIMESTAMP` as `SCM_TIMESTAMP`, `IP_TTL` as `IP_RECVTTL`).
pub fn cmsgs_out(l: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(l.len());
    let mut off = 0;
    while off + 16 <= l.len() {
        let len = u64::from_le_bytes(l[off..off + 8].try_into().unwrap()) as usize;
        if len < 16 || off + len > l.len() {
            break;
        }
        let level = u32::from_le_bytes(l[off + 8..off + 12].try_into().unwrap());
        let ty = u32::from_le_bytes(l[off + 12..off + 16].try_into().unwrap());
        let (fl, ft) = match (level, ty) {
            (1, 29) => (0xffff, 2),  // SCM_TIMESTAMP
            (1, 35) => (0xffff, 5),  // SCM_REALTIME (timespec)
            (1, 1) => (0xffff, 1),   // SCM_RIGHTS
            (0, 2) => (0, 65),       // IP_RECVTTL
            (41, 52) => (41, 47),    // IPV6_HOPLIMIT
            (l, t) => (if l == 1 { 0xffff } else { l }, t),
        };
        let mut h = [0u8; 16];
        h[0..4].copy_from_slice(&(len as u32).to_le_bytes());
        h[4..8].copy_from_slice(&fl.to_le_bytes());
        h[8..12].copy_from_slice(&ft.to_le_bytes());
        out.extend_from_slice(&h);
        out.extend_from_slice(&l[off + 16..off + len]);
        while out.len() % 8 != 0 {
            out.push(0);
        }
        off += (len + 7) & !7;
    }
    out
}

/// FreeBSD control messages (`socklen_t cmsg_len; int level; int type;` data at 16) in
/// Linux's form (`size_t cmsg_len`): `SOL_SOCKET` 0xffff is 1; `SCM_RIGHTS` 1 stays;
/// `SCM_CREDS` (3, the kernel fills in the sender) is dropped: the receiver's side attaches
/// credentials itself. `None`: a malformed buffer.
pub fn cmsgs_in(f: &[u8]) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(f.len());
    let mut off = 0;
    while off + 16 <= f.len() {
        let len = u32::from_le_bytes(f[off..off + 4].try_into().unwrap()) as usize;
        if len < 16 || off + len > f.len() {
            return None;
        }
        let level = u32::from_le_bytes(f[off + 4..off + 8].try_into().unwrap());
        let ty = u32::from_le_bytes(f[off + 8..off + 12].try_into().unwrap());
        let l = if level == 0xffff { 1 } else { level };
        if !(l == 1 && ty == 3) {
            out.extend_from_slice(&(len as u64).to_le_bytes());
            out.extend_from_slice(&l.to_le_bytes());
            out.extend_from_slice(&ty.to_le_bytes());
            out.extend_from_slice(&f[off + 16..off + len]);
            while out.len() % 8 != 0 {
                out.push(0);
            }
        }
        off += (len + 7) & !7;
    }
    Some(out)
}

/// FreeBSD's `struct xucred` (`LOCAL_PEERCRED`, 88 bytes) for `uid`, its groups, `pid`.
pub fn xucred(uid: u32, groups: &[u32], pid: u32) -> Vec<u8> {
    let mut b = alloc::vec![0u8; 88];
    b[4..8].copy_from_slice(&uid.to_le_bytes());
    let n = groups.len().min(16);
    b[8..10].copy_from_slice(&(n as i16).to_le_bytes());
    for (i, g) in groups.iter().take(n).enumerate() {
        b[12 + i * 4..16 + i * 4].copy_from_slice(&g.to_le_bytes());
    }
    b[80..84].copy_from_slice(&pid.to_le_bytes());
    b
}

/// Linux errno (positive) to FreeBSD's (`docs/personality-errno.md`; the kernel's
/// `abi::FREEBSD_ERRNO`): what `SO_ERROR` hands back.
pub fn errno_out(e: u32) -> u32 {
    const MAP: [u8; 134] = [
        0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 35, 12, 13, 14, 15, //
        16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31, //
        32, 33, 34, 11, 63, 77, 78, 66, 62, 22, 83, 82, 22, 5, 5, 5, //
        22, 6, 5, 5, 22, 22, 28, 2, 22, 22, 22, 22, 22, 87, 60, 55, //
        50, 2, 71, 91, 5, 5, 5, 92, 90, 5, 89, 84, 22, 9, 5, 8, //
        8, 8, 8, 8, 86, 4, 32, 68, 38, 39, 40, 41, 42, 43, 44, 45, //
        46, 47, 48, 49, 50, 51, 52, 53, 54, 55, 56, 57, 58, 59, 60, 61, //
        64, 65, 37, 36, 70, 5, 22, 22, 22, 5, 69, 6, 6, 85, 2, 13, //
        13, 13, 96, 95, 50, 5,
    ];
    MAP.get(e as usize).map_or(22, |&v| v as u32)
}

// ----------------------------------------------------------------------
// sysctl net.route: getifaddrs(3) and netstat -rn
// ----------------------------------------------------------------------

/// One interface as the routing messages describe it.
#[derive(Clone, Debug, Default)]
pub struct IfInfo {
    /// `ifm_index`.
    pub index: u16,
    /// Name (`lo0`, `em0`).
    pub name: &'static [u8],
    /// Link address (none for the loopback).
    pub mac: Option<[u8; 6]>,
    /// `IFF_*`.
    pub flags: u32,
    /// MTU.
    pub mtu: u32,
    /// IPv4 address, netmask, broadcast (or the loopback's own address).
    pub addr: Option<([u8; 4], [u8; 4], [u8; 4])>,
    /// `(rx packets, rx bytes, tx packets, tx bytes)`.
    pub traffic: (u64, u64, u64, u64),
}

const AF_INET: u8 = 2;
const AF_LINK: u8 = 18;
const RTM_VERSION: u8 = 5;
const RTM_GET: u8 = 0x4;
const RTM_NEWADDR: u8 = 0xc;
const RTM_IFINFO: u8 = 0xe;
const RTA_DST: i32 = 0x1;
const RTA_GATEWAY: i32 = 0x2;
const RTA_NETMASK: i32 = 0x4;
const RTA_IFP: i32 = 0x10;
const RTA_IFA: i32 = 0x20;
const RTA_BRD: i32 = 0x80;
const IFT_ETHER: u8 = 0x6;
const IFT_LOOP: u8 = 0x18;
/// `sizeof(struct if_data)`.
const IF_DATA: usize = 152;

/// FreeBSD `IFF_UP | IFF_BROADCAST | IFF_RUNNING | IFF_SIMPLEX | IFF_MULTICAST`.
pub const IFF_ETHER_UP: u32 = 0x1 | 0x2 | 0x40 | 0x800 | 0x8000;
/// FreeBSD `IFF_UP | IFF_LOOPBACK | IFF_RUNNING | IFF_MULTICAST`.
pub const IFF_LOOP_UP: u32 = 0x1 | 0x8 | 0x40 | 0x8000;

/// `SA_SIZE`: a sockaddr's room in a routing message (a multiple of 8, at least 8).
fn sa_size(len: usize) -> usize {
    if len == 0 {
        8
    } else {
        1 + ((len - 1) | 7)
    }
}

/// Appends sockaddr `sa` (its first byte is its length) padded to [`sa_size`].
fn put_sa(b: &mut Vec<u8>, sa: &[u8]) {
    let n = sa_size(sa.len());
    b.extend_from_slice(sa);
    b.resize(b.len() + n - sa.len(), 0);
}

/// A FreeBSD `sockaddr_in` for `ip`.
pub fn sin(ip: [u8; 4]) -> [u8; 16] {
    let mut s = [0u8; 16];
    s[0] = 16;
    s[1] = AF_INET;
    s[4..8].copy_from_slice(&ip);
    s
}

/// The `sockaddr_dl` of interface `i`.
pub fn sdl(i: &IfInfo) -> Vec<u8> {
    let alen = if i.mac.is_some() { 6 } else { 0 };
    let len = (8 + i.name.len() + alen).max(20);
    let mut s = alloc::vec![0u8; len];
    s[0] = len as u8;
    s[1] = AF_LINK;
    s[2..4].copy_from_slice(&i.index.to_le_bytes());
    s[4] = if i.mac.is_some() { IFT_ETHER } else { IFT_LOOP };
    s[5] = i.name.len() as u8;
    s[6] = alen as u8;
    s[8..8 + i.name.len()].copy_from_slice(i.name);
    if let Some(m) = i.mac {
        s[8 + i.name.len()..8 + i.name.len() + 6].copy_from_slice(&m);
    }
    s
}

/// The `struct if_data` of interface `i`.
fn if_data(i: &IfInfo) -> [u8; IF_DATA] {
    let mut d = [0u8; IF_DATA];
    let ether = i.mac.is_some();
    d[0] = if ether { IFT_ETHER } else { IFT_LOOP };
    d[2] = if ether { 6 } else { 0 };
    d[3] = if ether { 14 } else { 0 };
    d[4] = 2; // LINK_STATE_UP
    d[6..8].copy_from_slice(&(IF_DATA as u16).to_le_bytes());
    d[8..12].copy_from_slice(&i.mtu.to_le_bytes());
    d[16..24].copy_from_slice(&(if ether { 1_000_000_000u64 } else { 0 }).to_le_bytes());
    let (rp, rb, tp, tb) = i.traffic;
    d[24..32].copy_from_slice(&rp.to_le_bytes()); // ifi_ipackets
    d[40..48].copy_from_slice(&tp.to_le_bytes()); // ifi_opackets
    d[64..72].copy_from_slice(&rb.to_le_bytes()); // ifi_ibytes
    d[72..80].copy_from_slice(&tb.to_le_bytes()); // ifi_obytes
    d
}

/// Sets a message's `msglen` (its first two bytes) from its length.
fn seal(mut m: Vec<u8>) -> Vec<u8> {
    let n = m.len() as u16;
    m[0..2].copy_from_slice(&n.to_le_bytes());
    m
}

/// `NET_RT_IFLIST` (`long` = false: `if_msghdr`/`ifa_msghdr`) or `NET_RT_IFLISTL`
/// (`if_msghdrl`/`ifa_msghdrl`) for interfaces `ifs` (only index `only` unless 0).
pub fn iflist(ifs: &[IfInfo], long: bool, only: u16) -> Vec<u8> {
    let mut out = Vec::new();
    for i in ifs.iter().filter(|i| only == 0 || i.index == only) {
        // RTM_IFINFO
        let mut m = Vec::new();
        m.extend_from_slice(&[0, 0, RTM_VERSION, RTM_IFINFO]);
        m.extend_from_slice(&RTA_IFP.to_le_bytes());
        m.extend_from_slice(&(i.flags as i32).to_le_bytes());
        m.extend_from_slice(&i.index.to_le_bytes());
        m.extend_from_slice(&[0, 0]);
        if long {
            m.extend_from_slice(&((24 + IF_DATA) as u16).to_le_bytes()); // ifm_len
            m.extend_from_slice(&24u16.to_le_bytes()); // ifm_data_off
            m.extend_from_slice(&[0; 4]);
        }
        m.extend_from_slice(&if_data(i));
        put_sa(&mut m, &sdl(i));
        out.extend_from_slice(&seal(m));
        // RTM_NEWADDR per address
        if let Some((ip, mask, brd)) = i.addr {
            let mut m = Vec::new();
            m.extend_from_slice(&[0, 0, RTM_VERSION, RTM_NEWADDR]);
            m.extend_from_slice(&(RTA_NETMASK | RTA_IFA | RTA_BRD).to_le_bytes());
            m.extend_from_slice(&0i32.to_le_bytes()); // ifam_flags
            m.extend_from_slice(&i.index.to_le_bytes());
            m.extend_from_slice(&[0, 0]);
            if long {
                m.extend_from_slice(&((24 + IF_DATA) as u16).to_le_bytes()); // ifam_len
                m.extend_from_slice(&24u16.to_le_bytes()); // ifam_data_off
                m.extend_from_slice(&0i32.to_le_bytes()); // ifam_metric
                m.extend_from_slice(&if_data(i));
            } else {
                m.extend_from_slice(&0i32.to_le_bytes()); // ifam_metric
            }
            put_sa(&mut m, &sin(mask));
            put_sa(&mut m, &sin(ip));
            put_sa(&mut m, &sin(brd));
            out.extend_from_slice(&seal(m));
        }
    }
    out
}

/// One `rt_msghdr` route: destination, gateway (an address, or the interface's link
/// address for a directly reached network), netmask, `RTF_*` flags.
fn route_msg(index: u16, flags: i32, dst: [u8; 4], gw: Result<[u8; 4], Vec<u8>>, mask: Option<[u8; 4]>, mtu: u64) -> Vec<u8> {
    let mut m = alloc::vec![0u8; 152];
    m[2] = RTM_VERSION;
    m[3] = RTM_GET;
    m[4..6].copy_from_slice(&index.to_le_bytes());
    m[8..12].copy_from_slice(&flags.to_le_bytes());
    let addrs = RTA_DST | RTA_GATEWAY | if mask.is_some() { RTA_NETMASK } else { 0 };
    m[12..16].copy_from_slice(&addrs.to_le_bytes());
    m[40 + 8..40 + 16].copy_from_slice(&mtu.to_le_bytes()); // rmx_mtu
    put_sa(&mut m, &sin(dst));
    match gw {
        Ok(ip) => put_sa(&mut m, &sin(ip)),
        Err(dl) => put_sa(&mut m, &dl),
    }
    if let Some(k) = mask {
        put_sa(&mut m, &sin(k));
    }
    seal(m)
}

/// `NET_RT_DUMP`: the routes (default, the local network, the loopback host).
pub fn rtdump(ifs: &[IfInfo], gateway: [u8; 4]) -> Vec<u8> {
    const UP: i32 = 0x1;
    const GATEWAY: i32 = 0x2;
    const HOST: i32 = 0x4;
    const DONE: i32 = 0x40;
    const STATIC: i32 = 0x800;
    let mut out = Vec::new();
    for i in ifs {
        let Some((ip, mask, _)) = i.addr else { continue };
        if i.mac.is_some() {
            if gateway != [0; 4] {
                out.extend_from_slice(&route_msg(i.index, UP | GATEWAY | STATIC | DONE, [0; 4], Ok(gateway), Some([0; 4]), i.mtu as u64));
            }
            let net = [ip[0] & mask[0], ip[1] & mask[1], ip[2] & mask[2], ip[3] & mask[3]];
            out.extend_from_slice(&route_msg(i.index, UP | DONE, net, Err(sdl(i)), Some(mask), i.mtu as u64));
        } else {
            out.extend_from_slice(&route_msg(i.index, UP | HOST | DONE, ip, Err(sdl(i)), None, i.mtu as u64));
        }
    }
    out
}

/// The answer of a `net.*` node: `Ok(bytes)` or an errno.
pub fn node(mib: &[u32], ifs: &[IfInfo], gw: [u8; 4]) -> Result<Vec<u8>, i64> {
    // net.route.0.<af>.<op>.<arg>: CTL_NET 4, PF_ROUTE 17
    if mib.len() >= 5 && mib[0] == 4 && mib[1] == 17 && mib[2] == 0 {
        let af = mib[3];
        if af != 0 && af != AF_INET as u32 {
            return Ok(Vec::new()); // (no IPv6 addresses or routes)
        }
        let arg = mib.get(5).copied().unwrap_or(0) as u16;
        return match mib[4] {
            1 => Ok(rtdump(ifs, gw)),
            3 => Ok(iflist(ifs, false, arg)),
            5 => Ok(iflist(ifs, true, arg)),
            4 => Ok(Vec::new()), // NET_RT_IFMALIST: no multicast memberships
            _ => Err(EINVAL),
        };
    }
    Err(ENOENT)
}

// wave12 CT begin: named net.* nodes (kyua's sendfile/connect/listen tests read the port range)
/// The answer of a `net.*` node asked for by name (`sysctlbyname`; `name` without its NUL),
/// `None`: no such name. The port range is net-server's ephemeral one (49152-65535; FreeBSD's
/// own default starts at 10000); the low range is FreeBSD's (600-1023, reserved ports).
pub fn named(name: &[u8]) -> Option<Vec<u8>> {
    let name = name.strip_suffix(b"\0").unwrap_or(name);
    let v: i32 = match name {
        b"net.inet.ip.portrange.first" | b"net.inet.ip.portrange.hifirst" => 49152,
        b"net.inet.ip.portrange.last" | b"net.inet.ip.portrange.hilast" => 65535,
        b"net.inet.ip.portrange.lowfirst" => 1023,
        b"net.inet.ip.portrange.lowlast" => 600,
        b"net.inet.ip.forwarding" => 0,
        b"net.inet.tcp.sendspace" | b"net.inet.tcp.recvspace" => 65536,
        _ => return None,
    };
    Some(v.to_le_bytes().to_vec())
}
// wave12 CT end

/// The `sysctl` answer `value` for a buffer of `cap` bytes: what is copied, and the
/// result (`ENOMEM` when it is cut).
pub fn sysctl_cut(value: &[u8], cap: usize) -> (&[u8], i64) {
    let n = cap.min(value.len());
    (&value[..n], if n < value.len() { -12 } else { 0 })
}
