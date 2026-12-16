//! Group F's host build (wave 17): net-server's `ifseq.rs`, compiled from its own source
//! against the kernel's `ipc/protocol.rs`, which net-server sees as `hydra_rt::protocol`
//! (this crate names itself `hydra_rt` for that). Tests in `tests.rs`.
#![allow(dead_code)]

extern crate self as hydra_rt;

#[path = "../../../src/ipc/protocol.rs"]
pub mod protocol;

#[path = "../../../userland/drivers/net-server/src/ifseq.rs"]
pub mod ifseq;

#[cfg(test)]
mod tests;
