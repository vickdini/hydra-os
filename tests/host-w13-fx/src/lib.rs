//! Group FX's host build (wave 13): the pure files of Capsicum, jails and VNET, compiled
//! from their own sources. Tests in `tests.rs`.
#![allow(dead_code)]

extern crate alloc;

/// The personality module's pure files, under their kernel names.
pub mod personality {
    #[path = "../../../../src/personality/fbsd_cap_rules.rs"]
    pub mod fbsd_cap_rules;
}

#[cfg(test)]
mod tests;
