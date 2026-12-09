//! Group E's host build (wave 15, diagnostics stick D2): the pure files compiled from their
//! own sources.
//! - `src/fs/nvmecmd.rs`: the NVMe admin allow list, `nvme_passthru_cmd` parsing, queue
//!   rings and phase, completions, PRPs, Identify parsing (also built into nvme-driver);
//! - zfs-server's `rawata.rs`: the relay of the kernel's NVMe command (`serve_sized`);
//! - lx-net's `bpf.rs` and `pktfmt.rs`: AF_PACKET's socket filters, `TPACKET_V2` ring
//!   geometry and frame layouts;
//! - linux-server's `pseudo/hwmon.rs`: the CPU temperature files' names and text.
#![allow(dead_code)]

extern crate alloc;

pub mod fs {
    #[path = "../../../../src/fs/nvmecmd.rs"]
    pub mod nvmecmd;
}

#[path = "../../../userland/drivers/zfs-server/src/rawata.rs"]
pub mod rawata;

pub mod lxnet {
    #[path = "../../../../userland/drivers/lx-net/src/bpf.rs"]
    pub mod bpf;
    #[path = "../../../../userland/drivers/lx-net/src/pktfmt.rs"]
    pub mod pktfmt;
}

pub mod pseudo {
    #[path = "../../../../userland/drivers/linux-server/src/pseudo/hwmon.rs"]
    pub mod hwmon;
}

#[cfg(test)]
mod nvme_tests;
#[cfg(test)]
mod packet_tests;
#[cfg(test)]
mod hwmon_tests;
