//! Group 31-Q's host build (Steam stage S4): the kernel's `/dev/ntsync` state machine
//! (`src/compat/linux/ntsync_core.rs`) compiled from its own source. Tests in `tests.rs`.
#![allow(dead_code)]
extern crate alloc;

#[path = "../../../src/compat/linux/ntsync_core.rs"]
pub mod ntsync_core;

#[cfg(test)]
mod tests;
