//! Group SA's host build (wave 13): the cgroup v2 rules, compiled from their kernel source.
//! Tests in `tests.rs`.
#![allow(dead_code)]

extern crate alloc;

/// The kernel's cgroup rules, under their kernel name.
#[path = "../../../src/compat/linux/cgroup_rules.rs"]
pub mod cgroup_rules;

#[cfg(test)]
mod tests;
