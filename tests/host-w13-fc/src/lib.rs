//! Group FC's host build (wave 13): the kernel's pure FreeBSD files compiled from their own
//! sources. Tests in `tests.rs`.
#![allow(dead_code)]

extern crate alloc;

/// The kernel's pure files, under their kernel names.
pub mod personality {
    #[path = "../../../../src/personality/fbsd_fnx.rs"]
    pub mod fbsd_fnx;
    #[path = "../../../../src/personality/fbsd_kinfo.rs"]
    pub mod fbsd_kinfo;
    #[path = "../../../../src/personality/fbsd_reap.rs"]
    pub mod fbsd_reap;
}

/// hydra-rt's FreeBSD layouts (the services' shared file).
#[path = "../../../userland/drivers/hydra-rt/src/fbsd.rs"]
pub mod rt_fbsd;

/// lx-ipc's FIFO hang-up rule.
#[path = "../../../userland/drivers/lx-ipc/src/fifo_rules.rs"]
pub mod fifo_rules;

#[cfg(test)]
mod tests;
