//! Group V's host build (wave 28): net-server's tun/tap interfaces, policy routing rules and
//! egress policy, and lx-net's rule and route encodings, compiled from their own sources.
//! Tests in `tests.rs`.
#![allow(dead_code)]
extern crate alloc;

#[path = "../../../userland/drivers/net-server/src/vnet.rs"]
pub mod vnet;
#[path = "../../../userland/drivers/net-server/src/tun.rs"]
pub mod tun;
#[path = "../../../userland/drivers/net-server/src/policy.rs"]
pub mod policy;
#[path = "../../../userland/drivers/net-server/src/egress.rs"]
pub mod egress;

/// lx-net's client stand-in: the route record.
pub mod netc {
    #[path = "../../../../userland/drivers/net-server/src/rtrec.rs"]
    pub mod rtrec;
}

#[path = "../../../userland/drivers/lx-net/src/rtroute.rs"]
pub mod rtroute;
#[path = "../../../userland/drivers/lx-net/src/rtrule.rs"]
pub mod rtrule;
#[path = "../../../userland/drivers/lx-net/src/gso.rs"]
pub mod gso;

#[cfg(test)]
mod tests;
