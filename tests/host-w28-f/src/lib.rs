//! Group 28-F's host build (wave 28, NUC fixes): the pure files compiled from their sources.
//! - the e1000 driver's receive-path watchdog (`userland/drivers/e1000-driver/src/rxwatch.rs`);
//! - the sleep path's `rxdead=NAME` test word (`src/arch/acpi_s5.rs`).
#![allow(dead_code)]

extern crate alloc;

#[path = "../../../userland/drivers/e1000-driver/src/rxwatch.rs"]
pub mod rxwatch;

#[path = "../../../src/arch/acpi_s5.rs"]
pub mod acpi_s5;

#[cfg(test)]
mod tests;
