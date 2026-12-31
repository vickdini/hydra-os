//! Group 30-D's host build (wave 30, display): the Intel display driver's dark start
//! (`userland/drivers/intel-gpu/src/dark.rs`: when the firmware lit no monitor, the driver
//! waits for one and lights it from cold), with the modules it uses, run against the
//! register model of `tests/host-w14-i` (`model.rs`, included as source).
#![allow(dead_code)]

extern crate alloc;

#[path = "../../../src/arch/igfx_probe.rs"]
pub mod igfx_probe;
pub use igfx_probe as probe;

#[path = "../../../userland/drivers/intel-gpu/src/regs.rs"]
pub mod regs;
#[path = "../../../userland/drivers/intel-gpu/src/edid.rs"]
pub mod edid;
#[path = "../../../userland/drivers/intel-gpu/src/wrpll.rs"]
pub mod wrpll;
#[path = "../../../userland/drivers/intel-gpu/src/dp.rs"]
pub mod dp;
#[path = "../../../userland/drivers/intel-gpu/src/gtt.rs"]
pub mod gtt;
#[path = "../../../userland/drivers/intel-gpu/src/modeset.rs"]
pub mod modeset;
#[path = "../../../userland/drivers/intel-gpu/src/resume.rs"]
pub mod resume;
#[path = "../../../userland/drivers/intel-gpu/src/dark.rs"]
pub mod dark;

#[cfg(test)]
#[path = "../../host-w14-i/src/model.rs"]
pub mod model;
#[cfg(test)]
mod tests;
