//! Group R's host build (wave 23): net-server's routing table and route records, lx-net's
//! route/neighbour encodings and its journal, compiled from their own sources. Tests in
//! `tests.rs`.
#![allow(dead_code)]
extern crate alloc;

/// net-server's card view (wave 16) and routing table (w23-r).
#[path = "../../../userland/drivers/net-server/src/route.rs"]
pub mod route;
#[path = "../../../userland/drivers/net-server/src/rtable.rs"]
pub mod rtable;

/// lx-net's client stand-in: the route record (shared with net-server) and the journal with
/// the message numbers it reads.
pub mod netc {
    pub const MSG_NETS_LINK_ADD: u32 = 0x9042;
    pub const MSG_NETS_LINK_SET: u32 = 0x9043;
    pub const MSG_NETS_LINK_DEL: u32 = 0x9044;
    pub const MSG_NETS_ADDR: u32 = 0x9045;
    pub const MSG_NETS_ROUTE: u32 = 0x9046;
    pub const MSG_NETS_NS_GONE: u32 = 0x9047;
    #[path = "../../../../userland/drivers/net-server/src/rtrec.rs"]
    pub mod rtrec;
    #[path = "../../../../userland/drivers/lx-net/src/netjournal.rs"]
    pub mod netjournal;
}

/// lx-net's rtnetlink encodings.
#[path = "../../../userland/drivers/lx-net/src/rtroute.rs"]
pub mod rtroute;

#[cfg(test)]
mod tests;
