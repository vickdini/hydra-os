//! Group 19-C's host build (wave 19): the kernel's `arch/igfx_off.rs`, `arch/acpi_s5.rs`
//! and `video/gop_connect.rs`, compiled from their own sources. Tests in `tests.rs`.
#![allow(dead_code)]

extern crate alloc;

#[path = "../../../src/arch/igfx_off.rs"]
pub mod igfx_off;
#[path = "../../../src/arch/acpi_s5.rs"]
pub mod acpi_s5;
#[path = "../../../src/video/gop_connect.rs"]
pub mod gop_connect;

#[cfg(test)]
mod tests;
