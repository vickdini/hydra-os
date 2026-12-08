//! Group U's host build (wave 15): usb-driver's `ports.rs` and the kernel's
//! `arch/acpi_s5.rs`, compiled from their own sources. Tests in `tests.rs`.
#![allow(dead_code)]

extern crate alloc;

#[path = "../../../userland/drivers/usb-driver/src/ports.rs"]
pub mod ports;
#[path = "../../../src/arch/acpi_s5.rs"]
pub mod acpi_s5;

#[cfg(test)]
mod tests;
