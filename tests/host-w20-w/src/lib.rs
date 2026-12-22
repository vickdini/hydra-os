//! Group 20-W's host build: the Wi-Fi driver's modules (`userland/drivers/wifi-rtw88`)
//! compiled from their own sources. Tests in `tests.rs` and `chipmodel.rs`.
#![allow(dead_code)]
extern crate alloc;

#[path = "../../../userland/drivers/wifi-rtw88/src/regs.rs"]
pub mod regs;
#[path = "../../../userland/drivers/wifi-rtw88/src/tables.rs"]
pub mod tables;
#[path = "../../../userland/drivers/wifi-rtw88/src/sha256.rs"]
pub mod sha256;
#[path = "../../../userland/drivers/wifi-rtw88/src/hw.rs"]
pub mod hw;
#[path = "../../../userland/drivers/wifi-rtw88/src/pwrseq.rs"]
pub mod pwrseq;
#[path = "../../../userland/drivers/wifi-rtw88/src/efuse.rs"]
pub mod efuse;
#[path = "../../../userland/drivers/wifi-rtw88/src/fw.rs"]
pub mod fw;
#[path = "../../../userland/drivers/wifi-rtw88/src/txdesc.rs"]
pub mod txdesc;
#[path = "../../../userland/drivers/wifi-rtw88/src/phy.rs"]
pub mod phy;
#[path = "../../../userland/drivers/wifi-rtw88/src/mac.rs"]
pub mod mac;
#[path = "../../../userland/drivers/wifi-rtw88/src/coex.rs"]
pub mod coex;
#[path = "../../../userland/drivers/wifi-rtw88/src/rx.rs"]
pub mod rx;
#[path = "../../../userland/drivers/wifi-rtw88/src/ieee80211.rs"]
pub mod ieee80211;
#[path = "../../../userland/drivers/wifi-rtw88/src/scan.rs"]
pub mod scan;
#[path = "../../../userland/drivers/wifi-rtw88/src/chip.rs"]
pub mod chip;
#[path = "../../../userland/drivers/wifi-rtw88/src/usb.rs"]
pub mod usb;
// w21-w: the chip keeps the efuse's TX power table
#[path = "../../../userland/drivers/wifi-rtw88/src/txpower.rs"]
pub mod txpower;

/// The kernel's protocol constants (the USB device protocol's argument decoding).
#[path = "../../../src/ipc/protocol.rs"]
#[allow(clippy::all, unused)]
pub mod protocol;

// w25-w: the regulatory domains (scan.rs and txpower.rs ask them)
#[path = "../../../userland/drivers/wifi-rtw88/src/regd.rs"]
pub mod regd;

#[cfg(test)]
mod model;
#[cfg(test)]
mod tests;
