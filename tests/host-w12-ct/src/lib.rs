//! Group CT's host build (wave 12, 12-C): plain parts of the services that the kyua fixes
//! touched, compiled from their own sources through `#[path]`:
//!
//! - `lx-ipc/src/fbsdipc.rs`: FreeBSD's `msqid_ds`/`shmid_ds`/`semid_ds`/`ipc_perm` and
//!   `__semctl`'s command numbers;
//! - `src/personality/fbsd_ct_xlat.rs` (with `abi.rs`, which it uses): `ktimer_create`'s
//!   `struct sigevent`;
//! - `lx-net/src/fbsd.rs`: the `net.*` nodes asked for by name;
//! - `lx-proc/src/fbsd_tree.rs`: `vfs.conflist` (`getvfsbyname`);
//! - `src/arch/fpe.rs`: a floating-point exception's `si_code`; `src/personality/fbsd_xlat.rs`
//!   (with `abi.rs`): SIGFPE's codes in a FreeBSD `siginfo_t`.
//!
//! The tests are in `tests.rs`.

#![allow(dead_code)]

extern crate alloc;

#[path = "../../../userland/drivers/lx-ipc/src/fbsdipc.rs"]
pub mod fbsdipc;

#[path = "../../../userland/drivers/lx-net/src/fbsd.rs"]
pub mod netfbsd;

#[path = "../../../userland/drivers/lx-proc/src/fbsd_tree.rs"]
pub mod fbsd_tree;

/// The personality module's pure files, under the names they have in the kernel.
pub mod personality {
    #[path = "../../../../src/personality/abi.rs"]
    pub mod abi;
    #[path = "../../../../src/personality/fbsd_ct_xlat.rs"]
    pub mod fbsd_ct_xlat;
    #[path = "../../../../src/personality/fbsd_xlat.rs"]
    pub mod fbsd_xlat;
}

/// The kernel's `src/arch` file under test.
pub mod arch {
    #[path = "../../../../src/arch/fpe.rs"]
    pub mod fpe;
}

#[cfg(test)]
mod tests;
