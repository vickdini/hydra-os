//! Group N's host build (wave 15, macOS personality stage 2 step 1; wave15 GN): the pure
//! file `src/personality/mac_layouts.rs` compiled from its own source under its kernel name.
#![allow(dead_code)]

extern crate alloc;

/// The personality module's pure files.
pub mod personality {
    #[path = "../../../../src/personality/mac_layouts.rs"]
    pub mod mac_layouts;
}

#[cfg(test)]
mod tests;
