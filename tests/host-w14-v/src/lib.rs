//! Group V's host build (wave 14, virtio-gpu): the pure files compiled from their own
//! sources at the module paths they use.
//! - the driver's commands (`cmd.rs`) and split virtqueue (`virtq.rs`);
//! - the kernel's virtio capability parsing (`src/arch/virtio_gpu.rs`, its non-UEFI part);
//! - display-server's DRM layer (`kms.rs`, with `native.rs` and the protocol) in GPU mode,
//!   against a fake GPU ([`gpu_tests`]) and the wave 8 fake screen.
#![allow(dead_code)]

extern crate alloc;

#[path = "../../../userland/drivers/virtio-gpu/src/cmd.rs"]
pub mod cmd;
#[path = "../../../userland/drivers/virtio-gpu/src/virtq.rs"]
pub mod virtq;
#[path = "../../../src/arch/virtio_gpu.rs"]
pub mod virtio_gpu;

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
/// kms.rs's name for the commands.
pub use cmd as vcmd;

/// The wave 8 fakes (a caller and a screen in memory).
#[path = "../../host-w8-d/src/fakes.rs"]
pub mod fakes;

#[cfg(test)]
mod cmd_tests;
#[cfg(test)]
mod virtq_tests;
#[cfg(test)]
mod caps_tests;
#[cfg(test)]
mod gpu_tests;
// wave14 GI: the CPU cache flushes (Intel display)
#[cfg(test)]
mod gi_flush_tests;
/// w17-d: display-server's pointer latency log (kms.rs records to it); a no-op here.
pub mod latlog {
    pub const CURSOR: u64 = 1;
    pub const FLIP: u64 = 2;
    pub const COPIED: u64 = 3;
    pub const IMAGE: u64 = 4;
    pub fn push(_t: u64, _kind: u64, _a: i64, _b: i64) {}
}
