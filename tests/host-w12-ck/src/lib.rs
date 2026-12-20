//! Group CK's host build (wave 12): the pure parts of the keyboard lights and of vfs-server's
//! caches, compiled from their own sources through `#[path]` under the module names their
//! programs use, so `crate::`/`super::` references resolve unchanged:
//!
//! - `src/arch/kbd_led.rs` (the kernel's LED bytes and PS/2 command exchange);
//! - input-server's `xlate.rs` (`EV_LED` writes, `EVIOCGLED`);
//! - usb-driver's `hid.rs` (the `SET_REPORT` request and report byte);
//! - vfs-server's `cache.rs` (forgetting a reused object number).
//!
//! Tests in `led_tests.rs` and `cache_tests.rs`.

#![allow(dead_code)]

extern crate alloc;

/// wave22 22-C: *stub* vfs-server's path cache fills.
pub mod pcfill {
    include!("../../pcfill_stub.rs");
}

/// The kernel's protocol (service ids, `LxCall`, input records).
#[path = "../../../src/ipc/protocol.rs"]
pub mod proto;
/// input-server's name for the same protocol (`super::protocol`).
pub use proto as protocol;

/// The ZFS request protocol (attributes, request numbers) and the on-disk types it uses.
pub mod fs {
    #[path = "../../../../src/fs/zfs/types.rs"]
    pub mod types;
    #[path = "../../../../src/fs/zfs/fsproto.rs"]
    pub mod fsproto;
}

/// A plain spin lock of vfs-server's `YLock` shape.
pub mod lock {
    pub struct YLock<T> {
        inner: spin::Mutex<T>,
    }
    impl<T> YLock<T> {
        pub const fn new(v: T) -> Self {
            Self { inner: spin::Mutex::new(v) }
        }
        pub fn lock(&self) -> spin::MutexGuard<'_, T> {
            self.inner.lock()
        }
    }
}

#[path = "../../../src/arch/kbd_led.rs"]
pub mod kbd_led;

#[path = "../../../userland/drivers/input-server/src/xlate.rs"]
pub mod xlate;

#[path = "../../../userland/drivers/usb-driver/src/hid.rs"]
pub mod hid;

#[path = "../../../userland/drivers/vfs-server/src/cache.rs"]
pub mod cache;
#[path = "../../../userland/drivers/vfs-server/src/ctx.rs"]
pub mod ctx;

#[cfg(test)]
mod cache_tests;
#[cfg(test)]
mod led_tests;
#[cfg(test)]
mod media_tests;
