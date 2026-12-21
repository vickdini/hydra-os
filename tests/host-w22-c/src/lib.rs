//! Group 22-C's host build (wave 22): the kernel's path and attribute cache
//! (`src/lx/pcache_core.rs`) compiled from its own source, and vfs-server's result encoders
//! (`calls/enc.rs`) to compare the cache's `stat`/`statx` bytes with. Tests in `tests.rs`.

#![allow(dead_code)]

extern crate alloc;

/// The ZFS request protocol (attributes) and the on-disk types it uses.
pub mod fs {
    #[path = "../../../../src/fs/zfs/types.rs"]
    pub mod types;
    #[path = "../../../../src/fs/zfs/fsproto.rs"]
    pub mod fsproto;
    /// (the kernel's path to it, which `pcache_core` names)
    pub mod zfs {
        pub use super::fsproto;
    }
}

/// vfs-server's result layouts.
pub mod calls {
    #[path = "../../../../userland/drivers/vfs-server/src/calls/enc.rs"]
    pub mod enc;
}

#[path = "../../../src/lx/pcache_core.rs"]
pub mod pcache_core;

#[cfg(test)]
mod tests;
#[cfg(test)]
mod tests_plus; // wave23 23-D
