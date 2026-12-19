//! Group 20-K's host build (wave 20): the kernel's device-mapper pieces that are pure code
//! (`compat/linux/dm/{crypt,table,ioctl}.rs`) and the file system probe
//! (`compat/linux/fsprobe.rs`, BitLocker), compiled from their own sources. Tests in `tests.rs`.
#![allow(dead_code)]

extern crate alloc;

/// `compat::linux::dm`'s pure modules, under the names they use for each other.
pub mod dm {
    #[path = "../../../../src/compat/linux/dm/crypt.rs"]
    pub mod crypt;
    #[path = "../../../../src/compat/linux/dm/ioctl.rs"]
    pub mod ioctl;
    #[path = "../../../../src/compat/linux/dm/table.rs"]
    pub mod table;
}

#[path = "../../../src/compat/linux/fsprobe.rs"]
pub mod fsprobe;

#[cfg(test)]
mod tests;
