//! Group 27-C's host build (wave 27): the cgroup v2 controller rules, compiled from their
//! kernel source, and vfs-server's overlayfs logic. Tests in `cgroups.rs` and `ovl.rs`.
#![allow(dead_code)]

extern crate alloc;

/// The kernel's cgroup rules, under their kernel name.
#[path = "../../../src/compat/linux/cgroup_rules.rs"]
pub mod cgroup_rules;

/// vfs-server's overlay file system logic.
#[path = "../../../userland/drivers/vfs-server/src/overlay.rs"]
pub mod overlay;

#[cfg(test)]
mod cgroups;
#[cfg(test)]
mod ovl;
