// w27-m begin (the whole file)
//! Multicast socket options and the control messages of `AF_INET`/`AF_INET6` datagram
//! sockets (wave 27, group 27-M; docs/net-discovery.md): `ip_mreq`/`ip_mreqn`,
//! `group_req`, `ipv6_mreq` as Linux reads them (lengths, families, errnos),
//! `IP_PKTINFO`/`IPV6_PKTINFO`/`IP_TTL`/`IPV6_HOPLIMIT` control messages in and out, IPv6
//! socket addresses on the link (link-local with a scope, multicast), and a socket's
//! memberships in its kept record. Pure (tested by `tests/host-w27-m`).

use alloc::vec::Vec;

pub const EINVAL: i64 = -22;
pub const EADDRNOTAVAIL: i64 = -99;

const AF_INET: u16 = 2;
const AF_INET6: u16 = 10;

/// `IPPROTO_IP` options.
pub const IP_TTL: u32 = 2;
pub const IP_PKTINFO: u32 = 8;
pub const IP_MULTICAST_IF: u32 = 32;
pub const IP_MULTICAST_TTL: u32 = 33;
pub const IP_MULTICAST_LOOP: u32 = 34;
pub const IP_ADD_MEMBERSHIP: u32 = 35;
pub const IP_DROP_MEMBERSHIP: u32 = 36;
pub const IP_MULTICAST_ALL: u32 = 49;
/// `MCAST_JOIN_GROUP` and `MCAST_LEAVE_GROUP` (both levels).
pub const MCAST_JOIN_GROUP: u32 = 42;
pub const MCAST_LEAVE_GROUP: u32 = 45;
/// `IPPROTO_IPV6` options.
pub const IPV6_MULTICAST_IF: u32 = 17;
pub const IPV6_MULTICAST_HOPS: u32 = 18;
pub const IPV6_MULTICAST_LOOP: u32 = 19;
pub const IPV6_ADD_MEMBERSHIP: u32 = 20;
pub const IPV6_DROP_MEMBERSHIP: u32 = 21;
pub const IPV6_MULTICAST_ALL: u32 = 29;
pub const IPV6_RECVPKTINFO: u32 = 49;
pub const IPV6_PKTINFO: u32 = 50;
pub const IPV6_HOPLIMIT: u32 = 52;

/// The level and name the kept memberships are stored under in a socket's options
/// (`sockopt::Options`; no option of Linux's has that level).
pub const KEPT_LEVEL: u32 = 0x2700;
pub const KEPT_NAME: u32 = 1;

/// `struct group_req`'s size on x86-64 (`gr_interface`, padding, `sockaddr_storage`).
pub const GROUP_REQ_LEN: usize = 136;

fn u32_at(b: &[u8], o: usize) -> u32 {
    u32::from_le_bytes(b[o..o + 4].try_into().unwrap())
}

fn a4(b: &[u8], o: usize) -> [u8; 4] {
    b[o..o + 4].try_into().unwrap()
}

/// `IP_ADD_MEMBERSHIP`/`IP_DROP_MEMBERSHIP`'s value: `ip_mreq` (8 bytes) or `ip_mreqn` (12 and
/// more: with an interface index): `(group, interface address, interface index)`.
pub fn mreq4(v: &[u8]) -> Result<([u8; 4], [u8; 4], u32), i64> {
    if v.len() < 8 {
        return Err(EINVAL);
    }
    let ifindex = if v.len() >= 12 { u32_at(v, 8) } else { 0 };
    Ok((a4(v, 0), a4(v, 4), ifindex))
}

/// `IP_MULTICAST_IF`'s value: an `in_addr`, an `ip_mreq` or an `ip_mreqn` (Linux takes the
/// longest that fits): `(interface address, interface index)`.
pub fn mc_if4(v: &[u8]) -> Result<([u8; 4], u32), i64> {
    if v.len() >= 12 {
        Ok((a4(v, 4), u32_at(v, 8)))
    } else if v.len() >= 8 {
        Ok((a4(v, 4), 0))
    } else if v.len() >= 4 {
        Ok((a4(v, 0), 0))
    } else {
        Err(EINVAL)
    }
}

/// `IPV6_ADD_MEMBERSHIP`/`IPV6_DROP_MEMBERSHIP`'s `ipv6_mreq`: `(group, interface index)`.
pub fn mreq6(v: &[u8]) -> Result<([u8; 16], u32), i64> {
    if v.len() < 20 {
        return Err(EINVAL);
    }
    Ok((v[..16].try_into().unwrap(), u32_at(v, 16)))
}

/// A group of either family from `MCAST_JOIN_GROUP`'s `group_req`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Group {
    V4([u8; 4]),
    V6([u8; 16]),
}

/// `MCAST_JOIN_GROUP`/`MCAST_LEAVE_GROUP`'s `group_req` at level `v6` (IPPROTO_IPV6) or
/// IPPROTO_IP: `(group, interface index)`; the group's family must be the level's
/// (otherwise `EINVAL` at IPPROTO_IP, `EADDRNOTAVAIL` at IPPROTO_IPV6, as Linux).
pub fn group_req(v: &[u8], v6: bool) -> Result<(Group, u32), i64> {
    if v.len() < GROUP_REQ_LEN {
        return Err(EINVAL);
    }
    let ifindex = u32_at(v, 0);
    let sa = &v[8..];
    let fam = u16::from_le_bytes([sa[0], sa[1]]);
    match (v6, fam) {
        (false, AF_INET) => Ok((Group::V4(a4(sa, 4)), ifindex)),
        (true, AF_INET6) => Ok((Group::V6(sa[8..24].try_into().unwrap()), ifindex)),
        // (Linux: `do_mcast_group` EINVAL, `ipv6_mcast_join_leave` EADDRNOTAVAIL)
        (false, _) => Err(EINVAL),
        _ => Err(EADDRNOTAVAIL),
    }
}

/// Whether IPv4 `a` is a multicast address.
pub fn is_mcast4(a: [u8; 4]) -> bool {
    (224..=239).contains(&a[0])
}

// ----------------------------------------------------------------------
// Control messages
// ----------------------------------------------------------------------

/// One control message (`struct cmsghdr`, 16 bytes, then `data`, padded to 8).
pub fn cmsg(level: u32, ty: u32, data: &[u8]) -> Vec<u8> {
    let len = 16 + data.len();
    let mut c = Vec::with_capacity((len + 7) & !7);
    c.extend_from_slice(&(len as u64).to_le_bytes());
    c.extend_from_slice(&level.to_le_bytes());
    c.extend_from_slice(&ty.to_le_bytes());
    c.extend_from_slice(data);
    c.resize((len + 7) & !7, 0);
    c
}

/// `IP_PKTINFO`'s `in_pktinfo`: interface, the local address a reply would come from, the
/// datagram's destination.
pub fn pktinfo4(ifindex: u32, spec_dst: [u8; 4], dst: [u8; 4]) -> Vec<u8> {
    let mut d = Vec::with_capacity(12);
    d.extend_from_slice(&ifindex.to_le_bytes());
    d.extend_from_slice(&spec_dst);
    d.extend_from_slice(&dst);
    cmsg(0, IP_PKTINFO, &d)
}

/// `IPV6_PKTINFO`'s `in6_pktinfo`: the destination and the interface.
pub fn pktinfo6(dst: [u8; 16], ifindex: u32) -> Vec<u8> {
    let mut d = Vec::with_capacity(20);
    d.extend_from_slice(&dst);
    d.extend_from_slice(&ifindex.to_le_bytes());
    cmsg(41, IPV6_PKTINFO, &d)
}

/// An `int` control message (`IP_TTL`, `IPV6_HOPLIMIT`).
pub fn cmsg_int(level: u32, ty: u32, v: i32) -> Vec<u8> {
    cmsg(level, ty, &v.to_le_bytes())
}

/// What a send's control messages ask for.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SendCtl {
    pub oif: u32,
    pub src: [u8; 4],
    pub src6: Option<[u8; 16]>,
    /// `IP_TTL`/`IPV6_HOPLIMIT` (`None`: none, or a hop limit of -1: the socket's).
    pub ttl: Option<u8>,
}

/// The control messages of a `sendmsg` (`IP_PKTINFO`, `IP_TTL`, `IPV6_PKTINFO`,
/// `IPV6_HOPLIMIT`; others are ignored, as Linux's UDP ignores what it does not know at
/// these levels... except a short `IP_PKTINFO`/`IPV6_PKTINFO`, a TTL out of range and a
/// cut header: `EINVAL`). `v6`: an `AF_INET6` socket (IPv6 messages count only there).
pub fn send_ctl(c: &[u8], v6: bool) -> Result<SendCtl, i64> {
    let mut out = SendCtl::default();
    let mut o = 0;
    while o + 16 <= c.len() {
        let len = u64::from_le_bytes(c[o..o + 8].try_into().unwrap()) as usize;
        if len < 16 || len > c.len() - o {
            return Err(EINVAL);
        }
        let (level, ty) = (u32_at(c, o + 8), u32_at(c, o + 12));
        let d = &c[o + 16..o + len];
        match (level, ty) {
            (0, IP_PKTINFO) => {
                if d.len() != 12 {
                    return Err(EINVAL);
                }
                out.oif = u32_at(d, 0);
                out.src = a4(d, 4);
            }
            (0, IP_TTL) => {
                if d.len() != 4 {
                    return Err(EINVAL);
                }
                let t = u32_at(d, 0) as i32;
                if !(1..=255).contains(&t) {
                    return Err(EINVAL);
                }
                out.ttl = Some(t as u8);
            }
            (41, IPV6_PKTINFO) if v6 => {
                if d.len() != 20 {
                    return Err(EINVAL);
                }
                let a: [u8; 16] = d[..16].try_into().unwrap();
                out.oif = u32_at(d, 16);
                if a != [0; 16] {
                    out.src6 = Some(a);
                }
            }
            (41, IPV6_HOPLIMIT) if v6 => {
                if d.len() != 4 {
                    return Err(EINVAL);
                }
                let t = u32_at(d, 0) as i32;
                if !(-1..=255).contains(&t) {
                    return Err(EINVAL);
                }
                // (review 2: -1 is the default, 0 a real hop limit, as Linux)
                out.ttl = if t < 0 { None } else { Some(t as u8) };
            }
            _ => {}
        }
        o += (len + 7) & !7;
    }
    Ok(out)
}

// ----------------------------------------------------------------------
// IPv6 addresses on the link
// ----------------------------------------------------------------------

/// A `sockaddr_in6` naming an address on the link (link-local unicast or multicast):
/// `(address, port, scope id)`; `None` for any other.
pub fn sa6_link(raw: &[u8]) -> Option<([u8; 16], u16, u32)> {
    if raw.len() < 24 || u16::from_le_bytes([raw[0], raw[1]]) != AF_INET6 {
        return None;
    }
    let a: [u8; 16] = raw[8..24].try_into().unwrap();
    let ll = a[0] == 0xfe && a[1] & 0xc0 == 0x80;
    if !(ll || a[0] == 0xff) {
        return None;
    }
    let scope = if raw.len() >= 28 { u32_at(raw, 24) } else { 0 };
    Some((a, u16::from_be_bytes([raw[2], raw[3]]), scope))
}

/// The `sockaddr_in6` of `a:port` (a link-local address gets its scope).
pub fn sa6_bytes(a: [u8; 16], port: u16, scope: u32) -> Vec<u8> {
    let mut sa = alloc::vec![0u8; 28];
    sa[0..2].copy_from_slice(&AF_INET6.to_le_bytes());
    sa[2..4].copy_from_slice(&port.to_be_bytes());
    sa[8..24].copy_from_slice(&a);
    let scoped = (a[0] == 0xfe && a[1] & 0xc0 == 0x80) || (a[0] == 0xff && a[1] & 0x0f <= 2);
    if scoped {
        sa[24..28].copy_from_slice(&scope.to_le_bytes());
    }
    sa
}

/// `::ffff:a.b.c.d`.
pub fn mapped(a: [u8; 4]) -> [u8; 16] {
    [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, a[0], a[1], a[2], a[3]]
}

// ----------------------------------------------------------------------
// Memberships in the kept record
// ----------------------------------------------------------------------

/// One membership of a socket: the group and the interface it was joined on.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Member {
    pub group: Group,
    pub ifindex: u32,
}

/// The memberships as option bytes (IPv4 ones 9 bytes, IPv6 ones 21; as many as fit in
/// 255 bytes: a socket with more keeps only those across an lx-net restart).
pub fn encode(m: &[Member]) -> Vec<u8> {
    let mut b = Vec::new();
    for x in m {
        let one: Vec<u8> = match x.group {
            Group::V4(a) => [&[4u8][..], &a, &x.ifindex.to_le_bytes()].concat(),
            Group::V6(a) => [&[6u8][..], &a, &x.ifindex.to_le_bytes()].concat(),
        };
        if b.len() + one.len() > 255 {
            break;
        }
        b.extend_from_slice(&one);
    }
    b
}

/// The memberships of [`encode`]'s bytes (what is cut short is dropped).
pub fn decode(mut b: &[u8]) -> Vec<Member> {
    let mut out = Vec::new();
    while let Some(&k) = b.first() {
        let n = if k == 4 { 9 } else if k == 6 { 21 } else { break };
        if b.len() < n {
            break;
        }
        let group = if k == 4 { Group::V4(a4(b, 1)) } else { Group::V6(b[1..17].try_into().unwrap()) };
        out.push(Member { group, ifindex: u32_at(b, n - 4) });
        b = &b[n..];
    }
    out
}
// w27-m end
