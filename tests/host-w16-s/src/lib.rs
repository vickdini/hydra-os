//! Group S's host build (wave 16): the PID namespace numbering table, compiled from its
//! own source (`src/lx/pidview.rs`); the descriptor table's slots (`src/fs/fdslots.rs`) and
//! the protocol's namespace rules (`src/ipc/protocol.rs`).
#![allow(dead_code)]

extern crate alloc;

#[path = "../../../src/lx/pidview.rs"]
pub mod pidview;

// review round 1: the descriptor table's chunked slots and the kernel/service protocol's
// namespace rules (network capabilities over a namespace, the call's own process number)
#[path = "../../../src/fs/fdslots.rs"]
pub mod fdslots;
#[path = "../../../src/ipc/protocol.rs"]
#[allow(clippy::all, missing_docs)]
pub mod protocol;

#[cfg(test)]
mod pidview_tests;
#[cfg(test)]
mod review_tests;
