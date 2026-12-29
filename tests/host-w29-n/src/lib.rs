//! Group 29-N's host build (wave 29, NUC fixes): the pure files compiled from their sources.
//! - the e1000 driver's watchdog and the replug after a wake (`userland/drivers/e1000-driver/src/rxwatch.rs`);
//! - the battery clock's UTC encoding (`src/arch/acpi_s5.rs`).
#![allow(dead_code)]

extern crate alloc;

#[path = "../../../userland/drivers/e1000-driver/src/rxwatch.rs"]
pub mod rxwatch;

#[path = "../../../src/arch/acpi_s5.rs"]
pub mod acpi_s5;

#[cfg(test)]
mod tests;
