//! Group 13-C's host build (wave 13): the `/proc/<pid>/io` counters and udev's name
//! encoding, compiled from their kernel sources. Tests in `tests.rs`.
#![allow(dead_code)]

extern crate alloc;

#[path = "../../../src/compat/linux/ioacct.rs"]
pub mod ioacct;

#[path = "../../../src/compat/linux/udev_names.rs"]
pub mod udev_names;

#[cfg(test)]
mod tests;
