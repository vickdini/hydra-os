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

#[cfg(test)]
pub mod model;
#[cfg(test)]
mod render_tests;
#[cfg(test)]
mod engine_tests;
