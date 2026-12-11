//! Group M's host build (wave 16, USB drives): the kernel's `src/compat/linux/fsprobe.rs`
//! and usb-driver's `ports.rs`, compiled from their own sources. Tests in `tests.rs`.
#![allow(dead_code)]

extern crate alloc;

#[path = "../../../src/compat/linux/fsprobe.rs"]
pub mod fsprobe;
#[path = "../../../userland/drivers/usb-driver/src/ports.rs"]
pub mod ports;

#[cfg(test)]
mod tests;
