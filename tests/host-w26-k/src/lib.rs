//! Group 26-K's host build (wave 26): net-server's netfilter (`nft/`), compiled from its own
//! sources. Tests in `tests.rs`; fixtures (netlink datagrams of iptables-nft and nft against
//! Linux 5.15, recorded with strace in a private network namespace) in `fixtures/`.
#![allow(dead_code)]
extern crate alloc;

/// net-server's nf_tables modules.
pub mod nft {
    #[path = "../../../../userland/drivers/net-server/src/nft/wire.rs"]
    pub mod wire;
    #[path = "../../../../userland/drivers/net-server/src/nft/expr.rs"]
    pub mod expr;
    #[path = "../../../../userland/drivers/net-server/src/nft/rules.rs"]
    pub mod rules;
    #[path = "../../../../userland/drivers/net-server/src/nft/eval.rs"]
    pub mod eval;
    #[path = "../../../../userland/drivers/net-server/src/nft/ct.rs"]
    pub mod ct;
    #[path = "../../../../userland/drivers/net-server/src/nft/path.rs"]
    pub mod path;
}

#[cfg(test)]
mod tests;
