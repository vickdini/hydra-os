// SPDX-License-Identifier: GPL-3.0-only
//! Group 30-P's host build (wave 30): net-server's tcpseq.rs, compiled from its own source.
//! Tests in `tests.rs`.
#![allow(dead_code)]

#[path = "../../../userland/drivers/net-server/src/tcpseq.rs"]
pub mod tcpseq;

#[cfg(test)]
mod tests;
