//! Group 27-M's host build (wave 27): net-server's multicast core (`mcast.rs`), its IPv6 on
//! the link (`ip6.rs`) and lx-net's multicast option parsing (`mcopt.rs`), compiled from
//! their own sources through `#[path]`.

#![allow(dead_code)]

extern crate alloc;

#[path = "../../../userland/drivers/net-server/src/mcast.rs"]
pub mod mcast;
#[path = "../../../userland/drivers/net-server/src/ip6.rs"]
pub mod ip6;
#[path = "../../../userland/drivers/lx-net/src/mcopt.rs"]
pub mod mcopt;

#[cfg(test)]
mod tests;
