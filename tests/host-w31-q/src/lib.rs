//! Group 31-Q's host build (Steam stage S4): the kernel's `/dev/ntsync` state machine
//! (`src/compat/linux/ntsync_core.rs`) and `magic2`'s path rule compiled from its own source. Tests in `tests.rs`.
#![allow(dead_code)]
extern crate alloc;

#[path = "../../../src/compat/linux/ntsync_core.rs"]
pub mod ntsync_core;

/// *stub*: the register frame type `magic2::two_path` names (its host build answers None).
pub mod arch {
    pub mod syscall {
        pub struct SyscallFrame;
    }
}

#[path = "../../../src/compat/linux/magic2.rs"]
pub mod magic2;

#[cfg(test)]
mod tests;
