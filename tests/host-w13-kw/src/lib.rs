//! Group KW's host build (wave 13: the kernel's path walk goes): the plain rules of following
//! `/proc` magic links (`src/lx/magic_rules.rs`), lx-proc's `/proc` names
//! (`userland/drivers/lx-proc/src/procfs/path.rs`) and vfs-server's mount rules
//! (`ktab.rs` on `compat/linux/mntrec.rs`), compiled from their own sources through `#[path]`.

#![allow(dead_code)]

extern crate alloc;

/// The kernel's protocol, where the kernel's files find it.
pub mod ipc {
    #[path = "../../../../src/ipc/protocol.rs"]
    pub mod protocol;
}

/// lx-proc's name for it (`crate::proto`).
pub use ipc::protocol as proto;

/// The kernel's `src/lx` files under test.
pub mod lx {
    #[path = "../../../../src/lx/magic_rules.rs"]
    pub mod magic_rules;
}

/// lx-proc's `/proc` names.
pub mod pseudo {
    #[path = "../../../../userland/drivers/lx-proc/src/procfs/path.rs"]
    pub mod path;
}

#[path = "../../../src/compat/linux/mntrec.rs"]
pub mod mntrec;
#[path = "../../../userland/drivers/vfs-server/src/ktab.rs"]
pub mod ktab;

#[cfg(test)]
mod tests;
