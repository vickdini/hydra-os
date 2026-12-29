//! Group 29-W's host build (copied from group 25-W's): the Wi-Fi driver's modules (`userland/drivers/wifi-rtw88`)
//! compiled from their own sources, with group 20-W's register model of the chip. Tests in
//! `vectors.rs` (hostapd's vectors) and `interop.rs` (live, against hostapd's code).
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
#[path = "../../../userland/drivers/wifi-rtw88/src/txpower.rs"]
pub mod txpower;
#[path = "../../../userland/drivers/wifi-rtw88/src/sta.rs"]
pub mod sta;
#[path = "../../../userland/drivers/wifi-rtw88/src/data.rs"]
pub mod data;
#[path = "../../../userland/drivers/wifi-rtw88/src/reorder.rs"]
pub mod reorder;
#[path = "../../../userland/drivers/wifi-rtw88/src/join.rs"]
pub mod join;
#[path = "../../../userland/drivers/wifi-rtw88/src/link.rs"]
pub mod link;
#[path = "../../../userland/drivers/wifi-rtw88/src/plan.rs"]
pub mod plan;
// w22-f: WPA2-PSK (the link uses them)
#[path = "../../../userland/drivers/wifi-rtw88/src/crypto.rs"]
pub mod crypto;
#[path = "../../../userland/drivers/wifi-rtw88/src/eapol.rs"]
pub mod eapol;
#[path = "../../../userland/drivers/wifi-rtw88/src/rand.rs"]
pub mod rand;
#[path = "../../../userland/drivers/wifi-rtw88/src/sec.rs"]
pub mod sec;

// w24-w: WPA3-SAE and PMF
#[path = "../../../userland/drivers/wifi-rtw88/src/kdf.rs"]
pub mod kdf;
#[path = "../../../userland/drivers/wifi-rtw88/src/sae.rs"]
pub mod sae;
#[path = "../../../userland/drivers/wifi-rtw88/src/pmf.rs"]
pub mod pmf;
#[path = "../../../userland/drivers/wifi-rtw88/src/ctl.rs"]
pub mod ctl;

// w25-w: PMKSA cache, regulatory domains, roaming, LPS
#[path = "../../../userland/drivers/wifi-rtw88/src/pmksa.rs"]
pub mod pmksa;
#[path = "../../../userland/drivers/wifi-rtw88/src/regd.rs"]
pub mod regd;
#[path = "../../../userland/drivers/wifi-rtw88/src/roam.rs"]
pub mod roam;
#[path = "../../../userland/drivers/wifi-rtw88/src/lps.rs"]
pub mod lps;

#[cfg(test)]
#[path = "../../host-w20-w/src/model.rs"]
mod model;
#[cfg(test)]
mod vectors;
#[cfg(test)]
mod interop;
