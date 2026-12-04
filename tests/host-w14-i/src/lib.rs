//! Group I's host build (wave 14, Intel Haswell display): the pure files compiled from
//! their own sources at the module paths they use.
//! - the kernel's read-only probe of the Intel display (`src/arch/igfx_probe.rs`), run
//!   against a register model of the GMBUS controller, the DisplayPort AUX channels, a
//!   sink, the OpRegion and the GTT ([`model`]).
#![allow(dead_code)]

extern crate alloc;

#[path = "../../../src/arch/igfx_probe.rs"]
pub mod igfx_probe;

/// The driver's view of the probe's register access and AUX/GMBUS code.
pub use igfx_probe as probe;

#[path = "../../../userland/drivers/intel-gpu/src/regs.rs"]
pub mod regs;
#[path = "../../../userland/drivers/intel-gpu/src/edid.rs"]
pub mod edid;
#[path = "../../../userland/drivers/intel-gpu/src/wrpll.rs"]
pub mod wrpll;
#[path = "../../../userland/drivers/intel-gpu/src/gtt.rs"]
pub mod gtt;
#[path = "../../../userland/drivers/intel-gpu/src/dp.rs"]
pub mod dp;
#[path = "../../../userland/drivers/intel-gpu/src/modeset.rs"]
pub mod modeset;

#[path = "../../../src/arch/igfx.rs"]
pub mod igfx;

#[cfg(test)]
pub mod model;
#[cfg(test)]
mod probe_tests;
#[cfg(test)]
mod driver_tests;
#[cfg(test)]
mod igfx_tests;
