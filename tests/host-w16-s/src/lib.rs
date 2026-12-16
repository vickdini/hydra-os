//! Group S's host build (wave 16): the descriptor table's slots (`src/fs/fdslots.rs`) and
//! the protocol's namespace rules (`src/ipc/protocol.rs`). (wave17 G17-A: the PID
//! namespace numbering table's tests moved to `tests/host-w17-a`, onto the process view.)
#![allow(dead_code)]

extern crate alloc;

// review round 1: the descriptor table's chunked slots and the kernel/service protocol's
// namespace rules (network capabilities over a namespace, the call's own process number)
#[path = "../../../src/fs/fdslots.rs"]
pub mod fdslots;
#[path = "../../../src/ipc/protocol.rs"]
#[allow(clippy::all, missing_docs)]
pub mod protocol;

#[cfg(test)]
mod review_tests;
