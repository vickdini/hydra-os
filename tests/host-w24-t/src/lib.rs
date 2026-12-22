//! Group 24-T's host build: the Bluetooth service's pure modules
//! (`userland/drivers/bt-hci`) compiled from their own sources. Tests in `tests.rs`.
#![allow(dead_code)]
extern crate alloc;

#[path = "../../../userland/drivers/bt-hci/src/sha256.rs"]
pub mod sha256;
#[path = "../../../userland/drivers/bt-hci/src/hci.rs"]
pub mod hci;
#[path = "../../../userland/drivers/bt-hci/src/l2cap.rs"]
pub mod l2cap;
#[path = "../../../userland/drivers/bt-hci/src/mgmt.rs"]
pub mod mgmt;
#[path = "../../../userland/drivers/bt-hci/src/rtl.rs"]
pub mod rtl;
#[path = "../../../userland/drivers/bt-hci/src/host.rs"]
pub mod host;
#[path = "../../../userland/drivers/bt-hci/src/fake.rs"]
pub mod fake;
// w25-t: the fake devices' profiles (fake.rs uses them)
#[path = "../../../userland/drivers/bt-hci/src/peer.rs"]
pub mod peer;
#[path = "../../../userland/drivers/bt-hci/src/rfcomm.rs"]
mod rfcomm;
#[path = "../../../userland/drivers/bt-hci/src/rfpeer.rs"]
mod rfpeer;
#[path = "../../../userland/drivers/bt-hci/src/obex.rs"]
mod obex;
// w25-t: LE (SMP, the fake keyboard)
#[path = "../../../userland/drivers/bt-hci/src/smpcrypto.rs"]
mod smpcrypto;
#[path = "../../../userland/drivers/bt-hci/src/smp.rs"]
mod smp;
#[path = "../../../userland/drivers/bt-hci/src/lepeer.rs"]
mod lepeer;
#[path = "../../../userland/drivers/bt-hci/src/sdp.rs"]
pub mod sdp;

#[path = "../../../userland/drivers/bt-hci/src/usb.rs"]
pub mod usb;
#[path = "../../../userland/drivers/usb-driver/src/udesc.rs"]
pub mod udesc;

#[cfg(test)]
mod tests;
