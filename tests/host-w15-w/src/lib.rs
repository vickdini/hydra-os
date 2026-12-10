//! Group W's host build (wave 15): usb-driver's `ecm.rs` (the Wi-Fi plan's proof step),
//! compiled from its own source. Tests in `tests.rs`.
#![allow(dead_code)]

// wave16 GN: the proof step left usb-driver (U1 replaced it); its pure pieces stay here
pub mod ecm;

#[cfg(test)]
mod tests;
