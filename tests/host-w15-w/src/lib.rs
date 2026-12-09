//! Group W's host build (wave 15): usb-driver's `ecm.rs` (the Wi-Fi plan's proof step),
//! compiled from its own source. Tests in `tests.rs`.
#![allow(dead_code)]

#[path = "../../../userland/drivers/usb-driver/src/ecm.rs"]
pub mod ecm;

#[cfg(test)]
mod tests;
