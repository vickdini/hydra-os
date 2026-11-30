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

/// net-server's virtual links and routes (VNET).
#[path = "../../../userland/drivers/net-server/src/vnet.rs"]
pub mod vnet;

#[cfg(test)]
mod tests;
#[cfg(test)]
mod vnet_tests;
#[cfg(test)]
mod jail_tests;
