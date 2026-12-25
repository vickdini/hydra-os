//! Group 27-F's host build (wave 27): pure pieces of usb-driver, bt-hci and the kernel's
//! protocol compiled from their own sources. Tests in `tests.rs`.
#![allow(dead_code)]
extern crate alloc;

#[path = "../../../src/ipc/protocol.rs"]
#[allow(clippy::all)]
pub mod protocol;
#[path = "../../../userland/drivers/bt-hci/src/usb.rs"]
pub mod usb;
#[path = "../../../userland/drivers/usb-driver/src/udesc.rs"]
pub mod udesc;

#[cfg(test)]
mod tests;
