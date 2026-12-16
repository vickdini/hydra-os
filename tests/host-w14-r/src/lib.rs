//! Group R's host build (wave 14, Intel Haswell rendering): the driver's pure render files
//! compiled from their own sources at the module paths they use, run against a model GPU
//! ([`model`]) that executes the ring and batches through the global GTT and the PPGTT.
#![allow(dead_code)]

extern crate alloc;

#[path = "../../../userland/drivers/intel-gpu/src/gtt.rs"]
pub mod gtt;
#[path = "../../../userland/drivers/intel-gpu/src/render.rs"]
pub mod render;
#[path = "../../../userland/drivers/intel-gpu/src/engine.rs"]
pub mod engine;
#[path = "../../../userland/drivers/intel-gpu/src/selftest.rs"]
pub mod selftest;

// display-server's DRM layer with its i915 render node (`kms.rs` + `i915.rs`)
pub mod ipc {
    #[path = "../../../../src/ipc/protocol.rs"]
    pub mod protocol;
}
/// display-server's view of the protocol.
pub mod proto {
    pub use crate::ipc::protocol::*;
}
#[path = "../../../userland/drivers/display-server/src/native.rs"]
pub mod native;
#[path = "../../../userland/drivers/display-server/src/kms.rs"]
pub mod kms;
#[path = "../../../userland/drivers/virtio-gpu/src/cmd.rs"]
pub mod vcmd;
#[path = "../../host-w8-d/src/fakes.rs"]
pub mod fakes;

#[cfg(test)]
pub mod model;
#[cfg(test)]
mod i915_tests;
#[cfg(test)]
mod render_tests;
#[cfg(test)]
mod engine_tests;
#[cfg(test)]
mod capture_tests;

// the kernel's disk requests made through zfs-server (run B's window race)
pub mod zfs {
    #[path = "../../../../src/fs/zfs/types.rs"]
    pub mod types;
    #[path = "../../../../src/fs/zfs/fsproto.rs"]
    pub mod fsproto;
}
#[path = "../../../userland/drivers/zfs-server/src/rawblock.rs"]
pub mod rawblock;
#[cfg(test)]
mod rawblock_tests;
/// w17-d: display-server's pointer latency log (kms.rs records to it); a no-op here.
pub mod latlog {
    pub const CURSOR: u64 = 1;
    pub const FLIP: u64 = 2;
    pub const COPIED: u64 = 3;
    pub const IMAGE: u64 = 4;
    pub fn push(_t: u64, _kind: u64, _a: i64, _b: i64) {}
}
