// SPDX-License-Identifier: GPL-3.0-only
//! Group 29-P's host build (wave 29): lx-net's per-app tunnel table and net-server's egress
//! policy, compiled from their own sources. Tests in `tests.rs`.
#![allow(dead_code)]
extern crate alloc;

#[path = "../../../userland/drivers/lx-net/src/appns.rs"]
pub mod appns;
#[path = "../../../userland/drivers/net-server/src/egress.rs"]
pub mod egress;

#[cfg(test)]
mod tests;
