//! Group FS's host build (wave 12 stage 2): the pure FreeBSD translations of the services,
//! compiled from their own sources:
//! - `userland/drivers/hydra-rt/src/fbsd.rs` (stat, statfs, dirent, termios, kinfo_proc,
//!   pathconf values: vfs-server, tty-server, lx-proc);
//! - `userland/drivers/lx-proc/src/fbsd_tree.rs` (the sysctl tree);
//! - `userland/drivers/tty-server/src/fbsd_tty.rs` (the terminal ioctl plans);
//! - `src/personality/fbsd_svc_xlat.rs` with `abi.rs` (the kernel's routing of `sysctl`
//!   names, `struct flock`, `wait6`).
//! Tests in `tests.rs`.
#![allow(dead_code)]

extern crate alloc;

/// `hydra_rt::fbsd`.
#[path = "../../../userland/drivers/hydra-rt/src/fbsd.rs"]
pub mod fbsd;

/// lx-proc's sysctl tree.
#[path = "../../../userland/drivers/lx-proc/src/fbsd_tree.rs"]
pub mod fbsd_tree;

/// tty-server's ioctl plans.
#[path = "../../../userland/drivers/tty-server/src/fbsd_tty.rs"]
pub mod fbsd_tty;

/// The kernel's personality files, under the names they have there.
pub mod personality {
    #[path = "../../../../src/personality/abi.rs"]
    pub mod abi;
    #[path = "../../../../src/personality/fbsd_svc_xlat.rs"]
    pub mod fbsd_svc_xlat;
}

#[cfg(test)]
mod tests;
