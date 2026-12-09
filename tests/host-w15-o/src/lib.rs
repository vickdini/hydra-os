//! Group O's host build (wave 15, macOS stage 2 step 2; wave15 GO): the pure files
//! `src/personality/mach_msg.rs` (shared by the kernel and mach-server) and
//! `userland/drivers/mach-server/src/ipc.rs` (the rights tables), compiled from their own
//! sources at the paths they use (`crate::mach_msg`), and `mac_layouts.rs` for the
//! region-path record.
#![allow(dead_code)]

extern crate alloc;

#[path = "../../../src/personality/mach_msg.rs"]
pub mod mach_msg;

#[path = "../../../userland/drivers/mach-server/src/ipc.rs"]
pub mod ipc;

/// The personality module's pure files.
pub mod personality {
    #[path = "../../../../src/personality/mac_layouts.rs"]
    pub mod mac_layouts;
    #[path = "../../../../src/personality/mac_workq_rules.rs"]
    pub mod mac_workq_rules;
}

#[cfg(test)]
mod tests;
