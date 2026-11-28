//! Group FN's host build (wave 12): kqueue's pure core and the FreeBSD socket constants
//! (`src/personality/fbsd_fnx.rs`), lx-net's FreeBSD layouts (`lx-net/src/fbsd.rs`),
//! compiled from their own sources. Tests in `tests.rs`.
#![allow(dead_code)]

extern crate alloc;

/// The kernel's pure file, under its kernel name.
pub mod personality {
    #[path = "../../../../src/personality/fbsd_fnx.rs"]
    pub mod fbsd_fnx;
    #[path = "../../../../src/personality/abi.rs"]
    pub mod abi;
    #[path = "../../../../src/personality/fbsd_xlat.rs"]
    pub mod fbsd_xlat;
}

/// lx-net's pure file.
#[path = "../../../userland/drivers/lx-net/src/fbsd.rs"]
pub mod lxnet_fbsd;

#[cfg(test)]
mod tests;
