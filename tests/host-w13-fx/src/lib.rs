//! Group FX's host build (wave 13): the pure files of Capsicum, jails and VNET, compiled
//! from their own sources. Tests in `tests.rs` (Capsicum) and `jail_tests.rs`.
#![allow(dead_code)]

extern crate alloc;

/// The personality module's pure files, under their kernel names.
pub mod personality {
    #[path = "../../../../src/personality/fbsd_cap_rules.rs"]
    pub mod fbsd_cap_rules;
    #[path = "../../../../src/personality/fbsd_jail_rules.rs"]
    pub mod fbsd_jail_rules;
}

/// wave17 G17-A: the process view's core (the jail rule "can this jail see that one").
pub mod lx {
    #[path = "../../../../src/lx/procview.rs"]
    pub mod procview;
}

/// net-server's virtual links and routes (VNET).
#[path = "../../../userland/drivers/net-server/src/vnet.rs"]
pub mod vnet;

/// lx-net's journal, inside a stand-in of `netc` with the message numbers it reads.
pub mod netc {
    pub const MSG_NETS_LINK_ADD: u32 = 0x9042;
    pub const MSG_NETS_LINK_SET: u32 = 0x9043;
    pub const MSG_NETS_LINK_DEL: u32 = 0x9044;
    pub const MSG_NETS_ADDR: u32 = 0x9045;
    pub const MSG_NETS_ROUTE: u32 = 0x9046;
    pub const MSG_NETS_NS_GONE: u32 = 0x9047;
    #[path = "../../../../userland/drivers/lx-net/src/netjournal.rs"]
    pub mod netjournal;
}

#[cfg(test)]
mod tests;
#[cfg(test)]
mod review_tests;
#[cfg(test)]
mod vnet_tests;
#[cfg(test)]
mod jail_tests;
