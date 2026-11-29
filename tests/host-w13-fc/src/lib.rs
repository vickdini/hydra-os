//! Group FC's host build (wave 13): the kernel's pure FreeBSD files compiled from their own
//! sources. Tests in `tests.rs`.
#![allow(dead_code)]

extern crate alloc;

/// The kernel's pure files, under their kernel names.
pub mod personality {
    #[path = "../../../../src/personality/fbsd_fnx.rs"]
    pub mod fbsd_fnx;
}

#[cfg(test)]
mod tests;
