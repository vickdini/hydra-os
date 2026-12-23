//! Group 26-N's host build (wave 26): lx-ipc's datagram arena quota compiled from its own
//! source. Tests in `tests.rs`.
#![allow(dead_code)]

extern crate alloc;

#[path = "../../../userland/drivers/lx-ipc/src/dgquota.rs"]
pub mod dgquota;

#[cfg(test)]
mod tests;
