//! Group 18-C's host build (wave 18): the kernel's `video/gop_connect.rs` and
//! `arch/acpi_s5.rs`, compiled from their own sources. Tests in `tests.rs`.
#![allow(dead_code)]

extern crate alloc;

#[path = "../../../src/video/gop_connect.rs"]
pub mod gop_connect;
#[path = "../../../src/arch/acpi_s5.rs"]
pub mod acpi_s5;

#[cfg(test)]
mod tests;
