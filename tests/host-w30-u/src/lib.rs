//! Group 30-U's host build (wave 30): video-server's pure parts, compiled from their own
//! sources through `#[path]`: `uvc.rs` (the camera's descriptors, probe/commit, payload
//! headers, frame assembly; the kernel includes it too) and `v4l2.rs` (the ioctls, the
//! formats, the buffer queue, the controls); usb-driver's `udesc.rs` (review 2: long
//! configuration descriptors).

#![allow(dead_code)]

extern crate alloc;

#[path = "../../../userland/drivers/video-server/src/uvc.rs"]
pub mod uvc;
#[path = "../../../userland/drivers/video-server/src/v4l2.rs"]
pub mod v4l2;
// review 2: usb-driver's pure descriptor helpers (whole configurations past 4 KiB)
#[path = "../../../userland/drivers/usb-driver/src/udesc.rs"]
pub mod udesc;

#[cfg(test)]
mod descs;
#[cfg(test)]
mod tests;
