//! # One route as net-server and lx-net exchange it (w23-r)
//!
//! [`ROUTE_RECORD`] bytes, little-endian, addresses as the other protocol words carry them
//! (`u32::from_le_bytes(ip)`): the records of `MSG_NETS_ROUTES2` and of an extended
//! `MSG_NETS_ROUTE`, and the matching route of `MSG_NETS_ROUTE_GET`. lx-net builds this
//! file too (`#[path]`); pure, host-tested in `tests/host-w23-r`.
//!
//! | bytes | field |
//! |---|---|
//! | 0..4 | destination |
//! | 4..8 | gateway (0: on the link) |
//! | 8..12 | preferred source (0: none) |
//! | 12..16 | interface index (0: none or chosen by the gateway) |
//! | 16..20 | metric |
//! | 20 | prefix length |
//! | 21 | protocol (`RTPROT_*`) |
//! | 22 | scope (`RT_SCOPE_*`) |
//! | 23 | type (`RTN_*`) |
//! | 24..26 | the request's netlink flags (`NLM_F_REPLACE`, `EXCL`, `CREATE`, `APPEND`) |
//! | 26 | next-hop flags (`RTNH_F_ONLINK` 4, `RTNH_F_LINKDOWN` 16) |
//! | 27 | bit 0: a replay (no checks); bit 1 (dumps): made by net-server, not the user; bit 2: net-server wrote back the route as kept (or as deleted) |
//! | 28..32 | table (`RT_TABLE_MAIN` 254) |

/// Bytes per record.
pub const ROUTE_RECORD: usize = 32;
/// `RTNH_F_ONLINK`, `RTNH_F_LINKDOWN`.
pub const RTNH_F_ONLINK: u8 = 4;
pub const RTNH_F_LINKDOWN: u8 = 16;
/// Byte 27's bits.
pub const R_REPLAY: u8 = 1;
pub const R_DERIVED: u8 = 2;
/// Review 1: an extended `MSG_NETS_ROUTE` that net-server took has the route as it was
/// kept (its card resolved) or deleted written back over the request's record, with this
/// bit: lx-net's journal keeps that one (a replay then needs no lease, and a deletion
/// cancels exactly the route the server deleted).
pub const R_RESOLVED: u8 = 4;
/// `RT_TABLE_MAIN`.
pub const RT_TABLE_MAIN: u32 = 254;

/// One route record.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Rec {
    pub dst: [u8; 4],
    pub gw: [u8; 4],
    pub src: [u8; 4],
    pub oif: u32,
    pub metric: u32,
    pub prefix: u8,
    pub proto: u8,
    pub scope: u8,
    pub kind: u8,
    pub nlflags: u16,
    pub nhflags: u8,
    pub rflags: u8,
    pub table: u32,
}

impl Rec {
    /// The record's bytes.
    pub fn bytes(&self) -> [u8; ROUTE_RECORD] {
        let mut b = [0u8; ROUTE_RECORD];
        b[0..4].copy_from_slice(&self.dst);
        b[4..8].copy_from_slice(&self.gw);
        b[8..12].copy_from_slice(&self.src);
        b[12..16].copy_from_slice(&self.oif.to_le_bytes());
        b[16..20].copy_from_slice(&self.metric.to_le_bytes());
        b[20] = self.prefix;
        b[21] = self.proto;
        b[22] = self.scope;
        b[23] = self.kind;
        b[24..26].copy_from_slice(&self.nlflags.to_le_bytes());
        b[26] = self.nhflags;
        b[27] = self.rflags;
        b[28..32].copy_from_slice(&self.table.to_le_bytes());
        b
    }

    /// The record in `b` (`None`: too short).
    pub fn parse(b: &[u8]) -> Option<Rec> {
        if b.len() < ROUTE_RECORD {
            return None;
        }
        let u = |o: usize| u32::from_le_bytes([b[o], b[o + 1], b[o + 2], b[o + 3]]);
        let ip = |o: usize| [b[o], b[o + 1], b[o + 2], b[o + 3]];
        Some(Rec {
            dst: ip(0),
            gw: ip(4),
            src: ip(8),
            oif: u(12),
            metric: u(16),
            prefix: b[20],
            proto: b[21],
            scope: b[22],
            kind: b[23],
            nlflags: u16::from_le_bytes([b[24], b[25]]),
            nhflags: b[26],
            rflags: b[27],
            table: u(28),
        })
    }
}
