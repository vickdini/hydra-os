//! Group 27-A's host build (wave 27, power): the pure files compiled from their own sources.
//! - the Intel display driver's bring-up after S3 (`userland/drivers/intel-gpu/src/resume.rs`)
//!   and its hot plug watch (`watch.rs`), with the modules they use, run against the
//!   register model of `tests/host-w14-i` (`model.rs`, included as source);
//! - the sleep path's plain logic (`src/arch/acpi_s5.rs`): the w27-a test words, the RTC
//!   alarm's sums and the display check's steps.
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
#[path = "../../../userland/drivers/intel-gpu/src/modeset.rs"]
pub mod modeset;
#[path = "../../../userland/drivers/intel-gpu/src/resume.rs"]
pub mod resume;
#[path = "../../../userland/drivers/intel-gpu/src/watch.rs"]
pub mod watch;

#[path = "../../../src/arch/acpi_s5.rs"]
pub mod acpi_s5;

#[cfg(test)]
#[path = "../../host-w14-i/src/model.rs"]
pub mod model;
#[cfg(test)]
mod tests;
