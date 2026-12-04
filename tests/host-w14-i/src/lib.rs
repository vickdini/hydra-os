//! Group I's host build (wave 14, Intel Haswell display): the pure files compiled from
//! their own sources at the module paths they use.
//! - the kernel's read-only probe of the Intel display (`src/arch/igfx_probe.rs`), run
//!   against a register model of the GMBUS controller, the DisplayPort AUX channels, a
//!   sink, the OpRegion and the GTT ([`model`]).
#![allow(dead_code)]

extern crate alloc;

#[path = "../../../src/arch/igfx_probe.rs"]
pub mod igfx_probe;

#[cfg(test)]
pub mod model;
#[cfg(test)]
mod probe_tests;
