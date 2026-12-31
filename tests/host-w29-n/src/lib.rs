//! Group 29-N's host build (wave 29, NUC fixes): the pure files compiled from their sources.
//! - the e1000 driver's watchdog and the replug after a wake (`userland/drivers/e1000-driver/src/rxwatch.rs`);
//! - the battery clock's UTC encoding (`src/arch/acpi_s5.rs`);
//! - the e1000 driver's PCH PHY reachable sequence (`userland/drivers/e1000-driver/src/pchseq.rs`);
//! - w30-n: the e1000 driver's NVM reads through the flash registers (`userland/drivers/e1000-driver/src/pchnvm.rs`).
#![allow(dead_code)]

extern crate alloc;

#[path = "../../../userland/drivers/e1000-driver/src/rxwatch.rs"]
pub mod rxwatch;

// w29-n review 3: the PCH PHY's reachable sequence (e1000-driver)
#[path = "../../../userland/drivers/e1000-driver/src/pchseq.rs"]
pub mod pchseq;

// w30-n: the PCH NVM read path through the flash registers (e1000-driver)
#[path = "../../../userland/drivers/e1000-driver/src/pchnvm.rs"]
pub mod pchnvm;

#[path = "../../../src/arch/acpi_s5.rs"]
pub mod acpi_s5;

#[cfg(test)]
mod tests;
