//! Group M's host build (wave 15, macOS personality stage 1): the pure files compiled from
//! their own sources under their kernel names. Tests in `tests.rs` (parser, fuzzing) and
//! `abi_tests.rs` (classes, results, layouts).
#![allow(dead_code)]

extern crate alloc;

/// The personality module's pure files.
pub mod personality {
    #[path = "../../../../src/personality/abi.rs"]
    pub mod abi;
    #[path = "../../../../src/personality/macho.rs"]
    pub mod macho;
    #[path = "../../../../src/personality/mac_abi.rs"]
    pub mod mac_abi;
    #[path = "../../../../src/personality/mac_names.rs"]
    pub mod mac_names;
}

#[cfg(test)]
mod tests;
#[cfg(test)]
mod abi_tests;
