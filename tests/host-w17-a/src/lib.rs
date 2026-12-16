//! Group 17-A's host build (wave 17): the process view's pure core (`src/lx/procview.rs`),
//! compiled from its own source and tested through its interface ([`lx::procview::ProcView`]
//! on a [`lx::procview::World`] built here: a process table, the numbering table and the
//! jails' parents, as the kernel adapter reads them).
#![allow(dead_code)]

extern crate alloc;

/// The kernel's `lx` module: the view, under its kernel name.
pub mod lx {
    #[path = "../../../../src/lx/procview.rs"]
    pub mod procview;
}

#[cfg(test)]
mod world;
#[cfg(test)]
mod view_tests;
