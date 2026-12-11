//! Group R's host build (wave 16, remote access): the plain-logic parts of the kernel's
//! `src/arch/tco.rs` (the chipset watchdog), `src/arch/trial.rs` (trial boots, feeding) and
//! `src/arch/netlog.rs` (the UDP boot log, over `src/arch/logring.rs`), compiled from their
//! own sources at the module paths they use. Their hardware parts are `target_os = "uefi"`.
#![allow(dead_code)]

extern crate alloc;

pub mod arch {
    #[path = "../../../../src/arch/logring.rs"]
    pub mod logring;
    #[path = "../../../../src/arch/netlog.rs"]
    pub mod netlog;
    #[path = "../../../../src/arch/tco.rs"]
    pub mod tco;
    #[path = "../../../../src/arch/trial.rs"]
    pub mod trial;
}

#[cfg(test)]
mod netlog_tests;
#[cfg(test)]
mod tco_tests;
#[cfg(test)]
mod trial_tests;
