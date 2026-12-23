//! Group 26-D's host build (wave 26): the USB printer class driver's pure parts
//! (`userland/drivers/usb-printer/src/{class,lp}.rs`), the kernel's usbfs URB machine
//! (`src/compat/linux/usbfs.rs`), usb-driver's control filter (`udesc.rs`) and net-server's
//! link-layer destinations (`l2dst.rs`), compiled from their own sources through `#[path]`.

#![allow(dead_code)]

extern crate alloc;

#[path = "../../../userland/drivers/usb-printer/src/class.rs"]
pub mod class;
#[path = "../../../userland/drivers/usb-printer/src/lp.rs"]
pub mod lp;
#[path = "../../../src/compat/linux/usbfs.rs"]
pub mod usbfs;
#[path = "../../../userland/drivers/usb-driver/src/udesc.rs"]
pub mod udesc;
#[path = "../../../userland/drivers/net-server/src/l2dst.rs"]
pub mod l2dst;

#[cfg(test)]
mod tests;
