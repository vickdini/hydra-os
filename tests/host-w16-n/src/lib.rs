//! Group N's host build (wave 16): the pure modules of usb-driver's device protocol, of the
//! USB network class driver and of net-server's route choice, compiled from their own
//! sources. Tests in `tests.rs`.
#![allow(dead_code)]
extern crate alloc;

#[path = "../../../userland/drivers/usb-driver/src/udesc.rs"]
pub mod udesc;
#[path = "../../../userland/drivers/usbnet-driver/src/class.rs"]
pub mod class;
#[path = "../../../userland/drivers/usbnet-driver/src/rndis.rs"]
pub mod rndis;
#[path = "../../../userland/drivers/usbnet-driver/src/ncm.rs"]
pub mod ncm;
#[path = "../../../userland/drivers/net-server/src/route.rs"]
pub mod route;

#[cfg(test)]
mod tests;
