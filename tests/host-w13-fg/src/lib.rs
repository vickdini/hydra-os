//! Group FG's host build (wave 13): the pure files of the FreeBSD graphics work, compiled
//! from their own sources. Tests in `tests.rs`.
#![allow(dead_code)]

extern crate alloc;

/// The personality module's pure file, under its kernel name.
pub mod personality {
    #[path = "../../../../src/personality/fbsd_fg_xlat.rs"]
    pub mod fbsd_fg_xlat;
}

/// display-server's FreeBSD ioctl encoding.
#[path = "../../../userland/drivers/display-server/src/fbsd.rs"]
pub mod display_fbsd;

#[cfg(test)]
mod tests;
