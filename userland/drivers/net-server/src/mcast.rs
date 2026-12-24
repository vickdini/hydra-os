// w27-m begin (the whole file)
//! Multicast (wave 27, group 27-M; docs/net-discovery.md): the host's group memberships per
//! interface, the IGMP (v2, v3) and MLD (v1, v2) messages that announce them, the answers
//! to queries, and the rules that say which UDP sockets get a datagram (multicast,
//! broadcast and unicast with several sockets on one port: `SO_REUSEADDR`,
//! `SO_REUSEPORT`), as Linux's `net/ipv4/igmp.c`, `net/ipv6/mcast.c` and `udp.c` do.
//! Pure: no I/O, no clock (the caller passes ticks of 10 ms and random numbers); tested by
//! `tests/host-w27-m`. The glue that sends the reports and delivers the datagrams is
//! `mcnet.rs` and `stack.rs`.

use alloc::vec::Vec;

/// Linux errnos.
pub const EADDRINUSE: i64 = -98;
pub const EADDRNOTAVAIL: i64 = -99;
pub const ENOBUFS: i64 = -105;
pub const EINVAL: i64 = -22;

/// Most memberships of one socket (`net.ipv4.igmp_max_memberships`, Linux's default 20;
/// IPv6 has no such limit but the same one is used here).
pub const MAX_MEMBERSHIPS: usize = 20;

/// Ticks a second (net-server's clock: 100 Hz).
pub const HZ: u64 = 100;
/// The robustness variable: unsolicited reports are sent this many times.
pub const ROBUSTNESS: u8 = 2;
/// How long after an older querier was heard the older version is spoken (RFC 3376 8.12:
/// robustness * query interval + query response interval, 260 s; Linux 400 s for IGMPv2).
pub const OLDER_QUERIER_TICKS: u64 = 400 * HZ;

/// 224.0.0.1, all hosts (never reported).
pub const ALL_HOSTS: [u8; 4] = [224, 0, 0, 1];
/// 224.0.0.2, all routers (IGMPv2 leaves go there).
pub const ALL_ROUTERS: [u8; 4] = [224, 0, 0, 2];
/// 224.0.0.22, IGMPv3 reports.
pub const IGMPV3_ROUTERS: [u8; 4] = [224, 0, 0, 22];
/// ff02::1, all nodes (never reported).
pub const ALL_NODES6: [u8; 16] = [0xff, 2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
/// ff02::2, all routers (MLDv1 done messages).
pub const ALL_ROUTERS6: [u8; 16] = [0xff, 2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2];
/// ff02::16, MLDv2 reports.
pub const MLDV2_ROUTERS: [u8; 16] = [0xff, 2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x16];

/// IGMPv3 / MLDv2 record types.
pub const MODE_IS_INCLUDE: u8 = 1;
pub const MODE_IS_EXCLUDE: u8 = 2;
pub const CHANGE_TO_INCLUDE: u8 = 3;
pub const CHANGE_TO_EXCLUDE: u8 = 4;

/// A group address of either family.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
pub enum Group {
    V4([u8; 4]),
    V6([u8; 16]),
}

impl Group {
    /// Whether it is a multicast address (224.0.0.0/4, ff00::/8).
    pub fn is_multicast(&self) -> bool {
        match self {
            Group::V4(a) => is_mcast4(*a),
            Group::V6(a) => a[0] == 0xff,
        }
    }

    /// Its Ethernet address (RFC 1112: 01:00:5e + the low 23 bits; RFC 2464: 33:33 + the
    /// low 32 bits).
    pub fn mac(&self) -> [u8; 6] {
        match self {
            Group::V4(a) => [0x01, 0x00, 0x5E, a[1] & 0x7F, a[2], a[3]],
            Group::V6(a) => [0x33, 0x33, a[12], a[13], a[14], a[15]],
        }
    }

    /// Whether the host announces it: never all-hosts / all-nodes, nor IPv6 groups of
    /// node-local (interface) scope (Linux: `igmp_link_local_mcast_reports` is on, so
    /// 224.0.0.x groups are reported; MLD skips `ff01::/16` and `ff02::1`).
    pub fn reported(&self) -> bool {
        match self {
            Group::V4(a) => *a != ALL_HOSTS,
            Group::V6(a) => *a != ALL_NODES6 && (a[1] & 0x0F) > 1,
        }
    }

    pub fn is_v6(&self) -> bool {
        matches!(self, Group::V6(_))
    }
}

/// Whether IPv4 `a` is a multicast address.
pub fn is_mcast4(a: [u8; 4]) -> bool {
    (224..=239).contains(&a[0])
}

/// The solicited-node group of IPv6 address `a` (ff02::1:ffXX:XXXX).
pub fn solicited_node(a: [u8; 16]) -> [u8; 16] {
    [0xff, 2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0xff, a[13], a[14], a[15]]
}

// ----------------------------------------------------------------------
// The host's memberships and their reports
// ----------------------------------------------------------------------

/// One group joined on one interface.
#[derive(Clone, Debug)]
pub struct Membership {
    /// The network namespace and interface index.
    pub ns: u32,
    pub ifindex: u32,
    pub group: Group,
    /// Sockets (and the stack itself: solicited-node groups) holding it.
    pub users: u32,
    /// Unsolicited reports still to send, and when the next one is due.
    pub unsolicited: u8,
    pub next_at: u64,
    /// A query asked for it: the report is due then.
    pub query_due: Option<u64>,
}

/// A message to send: on interface `ifindex` to `dst`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Out {
    /// An IGMP message (the IP header is the sender's: TTL 1, router alert, TOS 0xc0).
    Igmp { ifindex: u32, dst: [u8; 4], msg: Vec<u8> },
    /// An MLD message (the ICMPv6 checksum is the sender's: it needs the source address;
    /// hop limit 1, hop-by-hop router alert).
    Mld { ifindex: u32, dst: [u8; 16], msg: Vec<u8> },
}

/// Per interface: the older querier versions heard lately.
#[derive(Clone, Copy, Debug)]
struct Compat {
    ifindex: u32,
    /// IGMPv1/v2 querier heard: v2 reports until then.
    igmp_v2_until: u64,
    /// MLDv1 querier heard: v1 reports until then.
    mld_v1_until: u64,
    /// A general query asked for a whole report (IGMPv3/MLDv2) due then.
    general4_due: Option<u64>,
    general6_due: Option<u64>,
}

/// The host's memberships (every namespace; reports go out only for the cards of the first
/// namespace: the caller drops the others' messages).
#[derive(Default)]
pub struct Table {
    pub m: Vec<Membership>,
    compat: Vec<Compat>,
    /// Leave messages still to send again: `(namespace, ifindex, group, count left, due)`
    /// (review 1: the namespace too; only namespace 0's go out, as its reports).
    leaving: Vec<(u32, u32, Group, u8, u64)>,
}

/// A pseudo-random delay in `0..max` ticks from `rand`.
fn delay(rand: u32, max: u64) -> u64 {
    if max == 0 {
        0
    } else {
        rand as u64 % max
    }
}

impl Table {
    pub const fn new() -> Self {
        Table { m: Vec::new(), compat: Vec::new(), leaving: Vec::new() }
    }

    fn compat_of(&mut self, ifindex: u32) -> &mut Compat {
        if let Some(i) = self.compat.iter().position(|c| c.ifindex == ifindex) {
            return &mut self.compat[i];
        }
        self.compat.push(Compat { ifindex, igmp_v2_until: 0, mld_v1_until: 0, general4_due: None, general6_due: None });
        self.compat.last_mut().unwrap()
    }

    /// Whether the host is a member of `g` on interface `ifindex` of namespace `ns`
    /// (all-hosts and all-nodes always).
    pub fn is_member(&self, ns: u32, ifindex: u32, g: Group) -> bool {
        match g {
            Group::V4(a) if a == ALL_HOSTS => return true,
            Group::V6(a) if a == ALL_NODES6 => return true,
            _ => {}
        }
        self.m.iter().any(|m| m.ns == ns && m.ifindex == ifindex && m.group == g)
    }

    /// Groups joined on `ifindex` (namespace `ns`).
    pub fn groups_on(&self, ns: u32, ifindex: u32) -> Vec<Group> {
        self.m.iter().filter(|m| m.ns == ns && m.ifindex == ifindex).map(|m| m.group).collect()
    }

    /// One more user of `g` on `ifindex`; the first one sends the unsolicited reports
    /// (`true`: the group is new on the interface). `rand`: a random number.
    pub fn join(&mut self, ns: u32, ifindex: u32, g: Group, now: u64, rand: u32) -> bool {
        if let Some(m) = self.m.iter_mut().find(|m| m.ns == ns && m.ifindex == ifindex && m.group == g) {
            m.users += 1;
            return false;
        }
        // (a leave still being repeated for it stops)
        self.leaving.retain(|l| !(l.0 == ns && l.1 == ifindex && l.2 == g));
        let _ = rand;
        let unsolicited = if g.reported() { ROBUSTNESS } else { 0 };
        self.m.push(Membership { ns, ifindex, group: g, users: 1, unsolicited, next_at: now, query_due: None });
        true
    }

    /// One user fewer; the last one sends the leave (`true`: the group left the interface).
    /// `false` also when nobody held it.
    pub fn leave(&mut self, ns: u32, ifindex: u32, g: Group, now: u64) -> bool {
        let Some(i) = self.m.iter().position(|m| m.ns == ns && m.ifindex == ifindex && m.group == g) else { return false };
        self.m[i].users -= 1;
        if self.m[i].users > 0 {
            return false;
        }
        self.m.remove(i);
        if g.reported() && ns == 0 {
            self.leaving.push((ns, ifindex, g, ROBUSTNESS, now));
        }
        true
    }

    /// Every membership of interface `ifindex` (namespace `ns`) goes (the interface went);
    /// no leaves are sent.
    pub fn drop_interface(&mut self, ns: u32, ifindex: u32) {
        self.m.retain(|m| !(m.ns == ns && m.ifindex == ifindex));
        self.leaving.retain(|l| !(l.0 == ns && l.1 == ifindex));
    }

    /// Every membership of namespace `ns` goes (the namespace went).
    pub fn drop_ns(&mut self, ns: u32) {
        self.m.retain(|m| m.ns != ns);
    }

    /// An IGMP message arrived on `ifindex` (namespace 0): a query schedules the reports it
    /// asks for. `rand`: random numbers for the delays.
    pub fn igmp_input(&mut self, ifindex: u32, msg: &[u8], now: u64, rand: u32) {
        if msg.len() < 8 || msg[0] != 0x11 {
            return;
        }
        let group = [msg[4], msg[5], msg[6], msg[7]];
        // Version (RFC 3376 7.1): 8 bytes with code 0 = v1, 8 bytes = v2, 12 and more = v3
        let (v3, max_ticks) = if msg.len() >= 12 {
            // (review 1: tenths of a second, the exponent form from 128: RFC 3376 4.1.1)
            (true, code_ticks(msg[1] as u32, 4, 3) * HZ / 10)
        } else if msg[1] == 0 {
            (false, 10 * HZ)
        } else {
            (false, msg[1] as u64 * HZ / 10)
        };
        let max_ticks = max_ticks.max(1);
        if !v3 {
            self.compat_of(ifindex).igmp_v2_until = now + OLDER_QUERIER_TICKS;
        }
        let v2 = !v3 || self.compat_of(ifindex).igmp_v2_until > now;
        if group == [0; 4] && !v2 {
            // A general query, answered by one report of every group
            let c = self.compat_of(ifindex);
            let due = now + delay(rand, max_ticks);
            c.general4_due = Some(c.general4_due.map_or(due, |d| d.min(due)));
            return;
        }
        let mut r = rand;
        for m in self.m.iter_mut() {
            if m.ns != 0 || m.ifindex != ifindex || !m.group.reported() {
                continue;
            }
            let Group::V4(a) = m.group else { continue };
            if group != [0; 4] && a != group {
                continue;
            }
            r = r.wrapping_mul(1_103_515_245).wrapping_add(12_345);
            let due = now + delay(r >> 8, max_ticks);
            m.query_due = Some(m.query_due.map_or(due, |d| d.min(due)));
        }
    }

    /// An MLD message (ICMPv6 type 130..) arrived on `ifindex`: a query schedules reports.
    pub fn mld_input(&mut self, ifindex: u32, msg: &[u8], now: u64, rand: u32) {
        if msg.len() < 24 || msg[0] != 130 {
            return;
        }
        let code = u16::from_be_bytes([msg[4], msg[5]]) as u32;
        let mut group = [0u8; 16];
        group.copy_from_slice(&msg[8..24]);
        let v2 = msg.len() >= 28;
        // (MLDv2 maximum response code in ms, exponential from 32768: RFC 3810 5.1.3)
        let ms = if v2 { code_ticks(code, 12, 3) } else { code as u64 };
        let max_ticks = (ms * HZ / 1000).max(1);
        if !v2 {
            self.compat_of(ifindex).mld_v1_until = now + OLDER_QUERIER_TICKS;
        }
        let v1 = !v2 || self.compat_of(ifindex).mld_v1_until > now;
        if group == [0; 16] && !v1 {
            let c = self.compat_of(ifindex);
            let due = now + delay(rand, max_ticks);
            c.general6_due = Some(c.general6_due.map_or(due, |d| d.min(due)));
            return;
        }
        let mut r = rand;
        for m in self.m.iter_mut() {
            if m.ns != 0 || m.ifindex != ifindex || !m.group.reported() {
                continue;
            }
            let Group::V6(a) = m.group else { continue };
            if group != [0; 16] && a != group {
                continue;
            }
            r = r.wrapping_mul(1_103_515_245).wrapping_add(12_345);
            let due = now + delay(r >> 8, max_ticks);
            m.query_due = Some(m.query_due.map_or(due, |d| d.min(due)));
        }
    }

    /// Whether a report is waiting (the main loop then wakes at the timer rate).
    pub fn busy(&self) -> bool {
        !self.leaving.is_empty()
            || self.m.iter().any(|m| m.ns == 0 && (m.unsolicited > 0 || m.query_due.is_some()))
            || self.compat.iter().any(|c| c.general4_due.is_some() || c.general6_due.is_some())
    }

    /// The messages due at `now` (namespace 0's interfaces only); later repeats scheduled
    /// with `rand`.
    pub fn due(&mut self, now: u64, rand: u32) -> Vec<Out> {
        let mut out = Vec::new();
        let mut r = rand;
        let mut next = || {
            r = r.wrapping_mul(1_103_515_245).wrapping_add(12_345);
            r >> 8
        };
        let compat: Vec<Compat> = self.compat.clone();
        let v2_on = |ifindex: u32| compat.iter().any(|c| c.ifindex == ifindex && c.igmp_v2_until > now);
        let v1_on = |ifindex: u32| compat.iter().any(|c| c.ifindex == ifindex && c.mld_v1_until > now);
        // Unsolicited reports (joins) and query answers of single groups
        let mut v3_changes: Vec<(u32, Group)> = Vec::new();
        for m in self.m.iter_mut().filter(|m| m.ns == 0) {
            let mut send = false;
            let mut change = false;
            if m.unsolicited > 0 && m.next_at <= now {
                m.unsolicited -= 1;
                // (RFC 3376 8.11 / Linux: repeats at random within the unsolicited report
                // interval, 1 s for v3 and MLDv2, 10 s for v2 and MLDv1)
                let old = if m.group.is_v6() { v1_on(m.ifindex) } else { v2_on(m.ifindex) };
                m.next_at = now + 1 + delay(next(), if old { 10 * HZ } else { HZ });
                send = true;
                change = true;
            }
            if m.query_due.is_some_and(|d| d <= now) {
                m.query_due = None;
                send = true;
            }
            if !send {
                continue;
            }
            match m.group {
                Group::V4(a) if v2_on(m.ifindex) => out.push(Out::Igmp { ifindex: m.ifindex, dst: a, msg: igmp_v2(0x16, a) }),
                Group::V6(a) if v1_on(m.ifindex) => out.push(Out::Mld { ifindex: m.ifindex, dst: a, msg: mld_v1(131, a) }),
                g if change => v3_changes.push((m.ifindex, g)),
                g => {
                    // a group-specific query's answer: current state
                    match g {
                        Group::V4(a) => out.push(Out::Igmp { ifindex: m.ifindex, dst: IGMPV3_ROUTERS, msg: igmp_v3(&[(MODE_IS_EXCLUDE, a)]) }),
                        Group::V6(a) => out.push(Out::Mld { ifindex: m.ifindex, dst: MLDV2_ROUTERS, msg: mld_v2(&[(MODE_IS_EXCLUDE, a)]) }),
                    }
                }
            }
        }
        // Joins of one interface in one report each family (state change: TO_EX {})
        let mut ifs: Vec<u32> = v3_changes.iter().map(|c| c.0).collect();
        ifs.sort_unstable();
        ifs.dedup();
        for i in ifs {
            let v4: Vec<(u8, [u8; 4])> = v3_changes.iter().filter_map(|&(x, g)| match g { Group::V4(a) if x == i => Some((CHANGE_TO_EXCLUDE, a)), _ => None }).collect();
            let v6: Vec<(u8, [u8; 16])> = v3_changes.iter().filter_map(|&(x, g)| match g { Group::V6(a) if x == i => Some((CHANGE_TO_EXCLUDE, a)), _ => None }).collect();
            if !v4.is_empty() {
                out.push(Out::Igmp { ifindex: i, dst: IGMPV3_ROUTERS, msg: igmp_v3(&v4) });
            }
            if !v6.is_empty() {
                out.push(Out::Mld { ifindex: i, dst: MLDV2_ROUTERS, msg: mld_v2(&v6) });
            }
        }
        // General query answers: every reported group of the interface
        for c in self.compat.iter_mut() {
            if c.general4_due.is_some_and(|d| d <= now) {
                c.general4_due = None;
                let recs: Vec<(u8, [u8; 4])> = self.m.iter().filter(|m| m.ns == 0 && m.ifindex == c.ifindex && m.group.reported()).filter_map(|m| match m.group { Group::V4(a) => Some((MODE_IS_EXCLUDE, a)), _ => None }).collect();
                if !recs.is_empty() {
                    out.push(Out::Igmp { ifindex: c.ifindex, dst: IGMPV3_ROUTERS, msg: igmp_v3(&recs) });
                }
            }
            if c.general6_due.is_some_and(|d| d <= now) {
                c.general6_due = None;
                let recs: Vec<(u8, [u8; 16])> = self.m.iter().filter(|m| m.ns == 0 && m.ifindex == c.ifindex && m.group.reported()).filter_map(|m| match m.group { Group::V6(a) => Some((MODE_IS_EXCLUDE, a)), _ => None }).collect();
                if !recs.is_empty() {
                    out.push(Out::Mld { ifindex: c.ifindex, dst: MLDV2_ROUTERS, msg: mld_v2(&recs) });
                }
            }
        }
        // Leaves (state change TO_IN {}, or v2 leave / MLDv1 done), sent ROBUSTNESS times
        let mut keep = Vec::new();
        for (ns, ifindex, g, left, due) in core::mem::take(&mut self.leaving) {
            if due > now {
                keep.push((ns, ifindex, g, left, due));
                continue;
            }
            match g {
                Group::V4(a) if v2_on(ifindex) => out.push(Out::Igmp { ifindex, dst: ALL_ROUTERS, msg: igmp_v2(0x17, a) }),
                Group::V4(a) => out.push(Out::Igmp { ifindex, dst: IGMPV3_ROUTERS, msg: igmp_v3(&[(CHANGE_TO_INCLUDE, a)]) }),
                Group::V6(a) if v1_on(ifindex) => out.push(Out::Mld { ifindex, dst: ALL_ROUTERS6, msg: mld_v1(132, a) }),
                Group::V6(a) => out.push(Out::Mld { ifindex, dst: MLDV2_ROUTERS, msg: mld_v2(&[(CHANGE_TO_INCLUDE, a)]) }),
            }
            // (an IGMPv2 leave goes once, as Linux's)
            let once = matches!(g, Group::V4(_)) && v2_on(ifindex) || matches!(g, Group::V6(_)) && v1_on(ifindex);
            if left > 1 && !once {
                keep.push((ns, ifindex, g, left - 1, now + 1 + delay(next(), HZ)));
            }
        }
        self.leaving = keep;
        out
    }

    /// The earliest tick something is due (`None`: nothing waits).
    pub fn next_due(&self) -> Option<u64> {
        let a = self.m.iter().filter(|m| m.ns == 0).flat_map(|m| [(m.unsolicited > 0).then_some(m.next_at), m.query_due]).flatten().min();
        let b = self.compat.iter().flat_map(|c| [c.general4_due, c.general6_due]).flatten().min();
        let c = self.leaving.iter().map(|l| l.4).min();
        [a, b, c].into_iter().flatten().min()
    }
}

/// A maximum response code in tenths of a second (IGMPv3, `mant` 4 bits `exp` 3 bits) or
/// milliseconds (MLDv2, 12/3 bits): codes below `1 << (mant_bits + exp_bits)` are the value
/// itself, else `(mant | 1 << mant_bits) << (exp + 3)`.
fn code_ticks(code: u32, mant_bits: u32, exp_bits: u32) -> u64 {
    if code < 1 << (mant_bits + exp_bits) {
        return code as u64;
    }
    let mant = code & ((1 << mant_bits) - 1);
    let exp = (code >> mant_bits) & ((1 << exp_bits) - 1);
    ((mant | 1 << mant_bits) as u64) << (exp + 3)
}

// ----------------------------------------------------------------------
// Messages
// ----------------------------------------------------------------------

/// The Internet checksum (RFC 1071) of `data`.
pub fn checksum(data: &[u8]) -> u16 {
    let mut sum: u32 = 0;
    for c in data.chunks(2) {
        sum += (c[0] as u32) << 8 | c.get(1).copied().unwrap_or(0) as u32;
    }
    while sum >> 16 != 0 {
        sum = (sum & 0xFFFF) + (sum >> 16);
    }
    !(sum as u16)
}

/// An IGMPv2 message: `ty` 0x16 report, 0x17 leave.
pub fn igmp_v2(ty: u8, group: [u8; 4]) -> Vec<u8> {
    let mut m = alloc::vec![ty, 0, 0, 0, group[0], group[1], group[2], group[3]];
    let c = checksum(&m);
    m[2..4].copy_from_slice(&c.to_be_bytes());
    m
}

/// An IGMPv3 membership report (type 0x22) of `records` (type, group), no sources.
pub fn igmp_v3(records: &[(u8, [u8; 4])]) -> Vec<u8> {
    let mut m = alloc::vec![0x22, 0, 0, 0, 0, 0];
    m.extend_from_slice(&(records.len() as u16).to_be_bytes());
    for &(t, g) in records {
        m.extend_from_slice(&[t, 0, 0, 0]);
        m.extend_from_slice(&g);
    }
    let c = checksum(&m);
    m[2..4].copy_from_slice(&c.to_be_bytes());
    m
}

/// An MLDv1 message: `ty` 131 report, 132 done (checksum left 0: see [`Out::Mld`]).
pub fn mld_v1(ty: u8, group: [u8; 16]) -> Vec<u8> {
    let mut m = alloc::vec![ty, 0, 0, 0, 0, 0, 0, 0];
    m.extend_from_slice(&group);
    m
}

/// An MLDv2 report (ICMPv6 type 143) of `records` (type, group), no sources; checksum 0.
pub fn mld_v2(records: &[(u8, [u8; 16])]) -> Vec<u8> {
    let mut m = alloc::vec![143, 0, 0, 0, 0, 0];
    m.extend_from_slice(&(records.len() as u16).to_be_bytes());
    for &(t, g) in records {
        m.extend_from_slice(&[t, 0, 0, 0]);
        m.extend_from_slice(&g);
    }
    m
}

/// An IPv4 header for a `len`-byte payload of protocol `proto`, with TTL `ttl`, TOS `tos`,
/// DF set, and (with `router_alert`) the Router Alert option (RFC 2113; IHL 6), as IGMP
/// messages carry. Identification `id`.
pub fn ipv4_header(src: [u8; 4], dst: [u8; 4], proto: u8, ttl: u8, tos: u8, router_alert: bool, len: usize, id: u16) -> Vec<u8> {
    let hl = if router_alert { 24 } else { 20 };
    let total = (hl + len) as u16;
    let mut h = alloc::vec![if router_alert { 0x46 } else { 0x45 }, tos];
    h.extend_from_slice(&total.to_be_bytes());
    h.extend_from_slice(&id.to_be_bytes());
    h.extend_from_slice(&[0x40, 0, ttl, proto, 0, 0]);
    h.extend_from_slice(&src);
    h.extend_from_slice(&dst);
    if router_alert {
        h.extend_from_slice(&[0x94, 0x04, 0, 0]);
    }
    let c = checksum(&h);
    h[10..12].copy_from_slice(&c.to_be_bytes());
    h
}

// ----------------------------------------------------------------------
// A socket's multicast settings and memberships
// ----------------------------------------------------------------------

/// What one UDP socket set about multicast (`IP_MULTICAST_*`, `IPV6_MULTICAST_*`) and
/// which groups it joined.
#[derive(Clone, Debug)]
pub struct SockMc {
    /// `(ifindex, group)` joined (`IP_ADD_MEMBERSHIP`, `IPV6_JOIN_GROUP`, `MCAST_JOIN_GROUP`).
    pub joined: Vec<(u32, Group)>,
    /// `IP_MULTICAST_TTL` (default 1), `IPV6_MULTICAST_HOPS` (default 1).
    pub ttl: u8,
    pub hops6: u8,
    /// `IP_MULTICAST_LOOP`, `IPV6_MULTICAST_LOOP` (default on).
    pub loop4: bool,
    pub loop6: bool,
    /// `IP_MULTICAST_IF`: an interface index (0: the route's) and a source address.
    pub if4: u32,
    pub if4_addr: [u8; 4],
    /// `IPV6_MULTICAST_IF` (0: the route's).
    pub if6: u32,
    /// `IP_MULTICAST_ALL`, `IPV6_MULTICAST_ALL` (default on: a datagram of a group the host
    /// joined goes to every socket on its port, not only to the joiners).
    pub all4: bool,
    pub all6: bool,
}

impl Default for SockMc {
    fn default() -> Self {
        SockMc { joined: Vec::new(), ttl: 1, hops6: 1, loop4: true, loop6: true, if4: 0, if4_addr: [0; 4], if6: 0, all4: true, all6: true }
    }
}

impl SockMc {
    /// Joins `g` on `ifindex`: `EADDRINUSE` if joined already, `ENOBUFS` past
    /// [`MAX_MEMBERSHIPS`], `EINVAL` for a non-multicast address.
    pub fn join(&mut self, ifindex: u32, g: Group) -> Result<(), i64> {
        if !g.is_multicast() {
            return Err(EINVAL);
        }
        if self.joined.contains(&(ifindex, g)) {
            return Err(EADDRINUSE);
        }
        if self.joined.len() >= MAX_MEMBERSHIPS {
            return Err(ENOBUFS);
        }
        self.joined.push((ifindex, g));
        Ok(())
    }

    /// Leaves `g` on `ifindex` (0: the first membership of `g`, as Linux's drop without an
    /// interface): the interface it was joined on, or `EADDRNOTAVAIL`.
    pub fn leave(&mut self, ifindex: u32, g: Group) -> Result<u32, i64> {
        let i = self.joined.iter().position(|&(x, y)| y == g && (ifindex == 0 || x == ifindex)).ok_or(EADDRNOTAVAIL)?;
        Ok(self.joined.remove(i).0)
    }

    /// Whether a datagram for `g` that came in on `ifindex` may go to this socket (Linux's
    /// `ip_mc_sf_allow`: its own membership, else `IP_MULTICAST_ALL`).
    pub fn allows(&self, ifindex: u32, g: Group) -> bool {
        self.joined.contains(&(ifindex, g)) || if g.is_v6() { self.all6 } else { self.all4 }
    }
}

// ----------------------------------------------------------------------
// Which sockets get a datagram; which binds collide
// ----------------------------------------------------------------------

/// A UDP socket as the delivery and bind rules see it.
#[derive(Clone, Copy, Debug, Default)]
pub struct Sock {
    pub id: u32,
    pub port: u16,
    /// Bound address (0.0.0.0: any; IPv6 ones in net-server's internal form).
    pub ip: [u8; 4],
    /// Takes IPv4 / IPv6 datagrams.
    pub v4: bool,
    pub v6: bool,
    /// Bound device (0: none).
    pub dev: u32,
    pub reuse_addr: bool,
    pub reuse_port: bool,
    pub uid: u32,
    /// Bind order (later binds win unicast ties, as Linux's hash chains put them first).
    pub order: u64,
    /// The connected peer (`connect`), if any.
    pub peer: Option<([u8; 4], u16)>,
}

/// A datagram as the rules see it.
#[derive(Clone, Copy, Debug)]
pub struct Dgram {
    pub src: [u8; 4],
    pub sport: u16,
    pub dst: [u8; 4],
    pub dport: u16,
    /// Arrived on this interface.
    pub iif: u32,
    /// An IPv6 datagram.
    pub v6: bool,
}

/// Whether socket `s` matches datagram `d` apart from its address (port, family, device,
/// connected peer).
fn matches_base(s: &Sock, d: &Dgram) -> bool {
    s.port == d.dport
        && if d.v6 { s.v6 } else { s.v4 }
        && (s.dev == 0 || s.dev == d.iif)
        && s.peer.is_none_or(|(ip, port)| ip == d.src && port == d.sport)
}

/// The sockets a multicast or broadcast datagram goes to (Linux's
/// `__udp4_lib_mcast_deliver`): every socket on the port bound to any address or to the
/// destination itself, whose filter (`allow`) lets it in. In bind order.
pub fn mcast_receivers(socks: &[Sock], d: &Dgram, allow: impl Fn(u32) -> bool) -> Vec<u32> {
    let mut v: Vec<&Sock> = socks.iter().filter(|s| matches_base(s, d) && (s.ip == [0; 4] || s.ip == d.dst) && allow(s.id)).collect();
    v.sort_by_key(|s| s.order);
    v.into_iter().map(|s| s.id).collect()
}

/// The socket a unicast datagram goes to (Linux's `udp4_lib_lookup` scoring): exact address
/// over any, a bound device and a connected peer count more; ties go to the latest bind;
/// among a `SO_REUSEPORT` group the source picks one (`hash`).
pub fn unicast_receiver(socks: &[Sock], d: &Dgram, hash: u32) -> Option<u32> {
    let score = |s: &Sock| -> Option<u32> {
        if !matches_base(s, d) || (s.ip != [0; 4] && s.ip != d.dst) {
            return None;
        }
        Some(1 + (s.ip != [0; 4]) as u32 * 4 + (s.dev != 0) as u32 * 4 + s.peer.is_some() as u32 * 4)
    };
    let best = socks.iter().filter_map(|s| score(s).map(|x| (x, s))).max_by(|a, b| a.0.cmp(&b.0).then(a.1.order.cmp(&b.1.order)))?;
    let (top, s) = best;
    if s.reuse_port && s.peer.is_none() {
        let mut group: Vec<&Sock> = socks.iter().filter(|o| o.reuse_port && o.uid == s.uid && o.peer.is_none() && score(o) == Some(top)).collect();
        group.sort_by_key(|o| o.order);
        if !group.is_empty() {
            return Some(group[hash as usize % group.len()].id);
        }
    }
    Some(s.id)
}

/// A source hash for [`unicast_receiver`].
pub fn source_hash(src: [u8; 4], sport: u16) -> u32 {
    let x = u32::from_be_bytes(src) ^ (sport as u32).wrapping_mul(0x9E37_79B9);
    x.wrapping_mul(0x85EB_CA6B) ^ (x >> 13)
}

/// Whether binding `new` collides with bound socket `old` (Linux's `udp_lib_lport_inuse`
/// with `inet_rcv_saddr_equal`): same port, overlapping families and addresses, overlapping
/// devices, and not both `SO_REUSEADDR` nor both `SO_REUSEPORT` of one user.
pub fn bind_conflict(old: &Sock, new: &Sock) -> bool {
    if old.port != new.port || old.id == new.id {
        return false;
    }
    if (old.dev != 0 && new.dev != 0 && old.dev != new.dev) || (old.reuse_addr && new.reuse_addr) || (old.reuse_port && new.reuse_port && old.uid == new.uid) {
        return false;
    }
    let fam = (old.v4 && new.v4) || (old.v6 && new.v6);
    if !fam {
        return false;
    }
    old.ip == [0; 4] || new.ip == [0; 4] || old.ip == new.ip
}
// w27-m end
