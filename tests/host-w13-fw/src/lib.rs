//! Group FW's host build (wave 13): the pure file of FreeBSD's Wine support, compiled from
//! its own source. Tests in `tests.rs`.
#![allow(dead_code)]

/// The personality module's pure file, under its kernel name.
pub mod personality {
    #[path = "../../../../src/personality/fbsd_fw_xlat.rs"]
    pub mod fbsd_fw_xlat;
}

#[cfg(test)]
mod tests;
