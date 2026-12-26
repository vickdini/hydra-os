//! Group 28-S's host build (wave 28): usb-driver's `isoch.rs` (through the kernel's
//! `usbgen.rs`, which includes it with `udesc.rs`) and the kernel's generic usbfs URB machine
//! (`src/compat/linux/usbgen.rs`, with the printer machine `usbfs.rs` it shares the memory
//! trait with), compiled from their own sources through `#[path]`.

#![allow(dead_code)]

extern crate alloc;

pub mod ipc {
    #[path = "../../../../src/ipc/protocol.rs"]
    #[allow(missing_docs, clippy::all)]
    pub mod protocol;
}

pub mod linux {
    #[path = "../../../../src/compat/linux/usbfs.rs"]
    pub mod usbfs;
    #[path = "../../../../src/compat/linux/usbgen.rs"]
    pub mod usbgen;
}

#[cfg(test)]
mod tests;
