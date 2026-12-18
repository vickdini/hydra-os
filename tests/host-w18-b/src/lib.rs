//! Group B's host build (wave 18, the USB plug-in hang): usb-driver's `nest.rs` (which
//! requests a wait serves at once), compiled from its own source. Tests in `tests.rs`.
#![allow(dead_code)]

#[path = "../../../userland/drivers/usb-driver/src/nest.rs"]
pub mod nest;

#[cfg(test)]
mod tests;
