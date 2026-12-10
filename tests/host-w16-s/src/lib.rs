//! Group S's host build (wave 16): the PID namespace numbering table, compiled from its
//! own source (`src/lx/pidview.rs`).
#![allow(dead_code)]

extern crate alloc;

#[path = "../../../src/lx/pidview.rs"]
pub mod pidview;

#[cfg(test)]
mod pidview_tests;
