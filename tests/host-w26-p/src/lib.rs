//! Group 26-P's host build (wave 26): the sleep path's plain logic (`arch/acpi_s5.rs`),
//! compiled from its own source. Tests in `tests.rs`.
#![allow(dead_code)]

extern crate alloc;

#[path = "../../../src/arch/acpi_s5.rs"]
pub mod acpi_s5;

/// Review 2: the sums of timers on clocks that jump.
#[path = "../../../src/compat/linux/clockjump.rs"]
pub mod clockjump;

#[cfg(test)]
mod tests;
