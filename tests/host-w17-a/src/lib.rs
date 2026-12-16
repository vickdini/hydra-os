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

/// The kernel/service protocol: what a forwarded call tells a service of its caller's
/// view (`LxCall::own_pid`, `in_own_view`, `names_self`).
pub mod ipc {
    #[path = "../../../../src/ipc/protocol.rs"]
    #[allow(clippy::all, missing_docs)]
    pub mod protocol;
}

#[cfg(test)]
mod world;
#[cfg(test)]
mod seam_tests;
#[cfg(test)]
mod view_tests;
