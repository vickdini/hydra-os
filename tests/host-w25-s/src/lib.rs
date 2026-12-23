//! Group 25-S's host build (wave 25): lx-proc's `/proc` names
//! (`userland/drivers/lx-proc/src/procfs/path.rs`) for `/proc/sys/kernel/hostname` and
//! `domainname`, and the kernel's rule for writes to them (`src/lx/uts_rules.rs`), compiled
//! from their own sources through `#[path]`.

#![allow(dead_code)]

extern crate alloc;

/// The kernel's protocol, where the kernel's files find it.
pub mod ipc {
    #[path = "../../../../src/ipc/protocol.rs"]
    pub mod protocol;
}

/// lx-proc's name for it (`crate::proto`).
pub use ipc::protocol as proto;

/// lx-proc's `/proc` names.
pub mod pseudo {
    #[path = "../../../../userland/drivers/lx-proc/src/procfs/path.rs"]
    pub mod path;
}

/// The kernel's `src/lx` file under test.
pub mod lx {
    #[path = "../../../../src/lx/uts_rules.rs"]
    pub mod uts_rules;
}

#[cfg(test)]
mod tests;
