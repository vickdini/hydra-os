//! Group 25-T's host build (Bluetooth step 2): the Bluetooth service's pure modules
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
#[path = "../../../userland/drivers/bt-hci/src/host.rs"]
pub mod host;
#[path = "../../../userland/drivers/bt-hci/src/fake.rs"]
pub mod fake;
#[path = "../../../userland/drivers/bt-hci/src/peer.rs"]
pub mod peer;
#[path = "../../../userland/drivers/bt-hci/src/smpcrypto.rs"]
pub mod smpcrypto;
#[path = "../../../userland/drivers/bt-hci/src/smp.rs"]
pub mod smp;
#[path = "../../../userland/drivers/bt-hci/src/lepeer.rs"]
pub mod lepeer;
#[path = "../../../userland/drivers/bt-hci/src/rfcomm.rs"]
mod rfcomm;
#[path = "../../../userland/drivers/bt-hci/src/rfpeer.rs"]
mod rfpeer;
#[path = "../../../userland/drivers/bt-hci/src/obex.rs"]
mod obex;
#[path = "../../../userland/drivers/bt-hci/src/sdp.rs"]
pub mod sdp;
// the kernel's /dev/uhid translation (with the USB driver's HID parsers)
#[path = "../../../src/compat/linux/uhid_xlate.rs"]
pub mod uhid_xlate;

#[cfg(test)]
mod tests;
