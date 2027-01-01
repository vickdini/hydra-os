//! Group 31-S's host build (wave 31): dm-crypt's AES-NI (`compat/linux/dm/aesni.rs`), its
//! ciphers (`crypt.rs`) table lines with keyring keys (`table.rs`) and
//! the LUKS probe (`fsprobe.rs`), compiled from their
//! own sources. Tests in `tests.rs`.
#![allow(dead_code)]

extern crate alloc;

/// `compat::linux::dm`'s pure modules, under the names they use for each other.
pub mod dm {
    #[path = "../../../../src/compat/linux/dm/aesni.rs"]
    pub mod aesni;
    #[path = "../../../../src/compat/linux/dm/crypt.rs"]
    pub mod crypt;
    #[path = "../../../../src/compat/linux/dm/table.rs"]
    pub mod table;
}

/// The partition probe (`compat/linux/fsprobe.rs`): LUKS headers.
#[path = "../../../src/compat/linux/fsprobe.rs"]
pub mod fsprobe;

#[cfg(test)]
mod tests;
