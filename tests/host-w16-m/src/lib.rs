//! Group M's host build (wave 16, USB drives): the kernel's `src/compat/linux/fsprobe.rs`
//! and `src/fs/usblist.rs`, usb-driver's `ports.rs` and `identity.rs`, compiled from their
//! own sources. Tests in `tests.rs`.
#![allow(dead_code)]

extern crate alloc;

#[path = "../../../src/compat/linux/fsprobe.rs"]
pub mod fsprobe;
#[path = "../../../userland/drivers/usb-driver/src/ports.rs"]
pub mod ports;
#[path = "../../../userland/drivers/usb-driver/src/identity.rs"]
pub mod identity;
#[path = "../../../src/fs/usblist.rs"]
pub mod usblist;

#[cfg(test)]
mod tests;
