//! # Inter-Process Communication (IPC) Subsystem
//!
//! Provides microkernel message passing primitives, fixed-size inline message buffers,
//! capability delegation, and wait-queue backed rendezvous communication endpoints.
//!
//! ## Architectural Role & Design Rationale
//!
//! In a microkernel architecture, services (such as filesystems, device drivers, and display servers)
//! reside in isolated protection domains. The IPC subsystem enables these decoupled tasks to communicate
//! via structured message passing. Hydra OS provides both synchronous blocking and non-blocking
//! message passing through `SharedEndpoint` queues, transmitting compact 4-word inline register
//! arguments and delegating object-capability tokens ([`crate::capability::Capability`]).
//!
//! ## Key Types & Interfaces
//!
//! - [`Message`]: 32-byte structured message payload with 4 inline arguments and optional capability.
//! - [`Endpoint`]: Single-threaded bounded circular FIFO ring-buffer communication port.
//! - `SharedEndpoint`: Thread-safe wrapper around [`Endpoint`] protected by a spinlock.
//! - `endpoint::SYSTEM_ENDPOINTS`: Global pool of system-wide shared rendezvous endpoints (0..15).
//!
//! ## Hardware & Dependency Context
//!
//! - Concurrency: Thread-safe via [`spin::Mutex`] and scheduler wait queues ([`crate::sync::WaitQueue`]).
//! - Performance: Zero-allocation message passing with register-sized arrays.

/// Endpoint ring-buffer queues and thread-safe shared endpoints.
pub mod endpoint;
/// Inline register message definitions and capability delegation containers.
pub mod message;
/// Microkernel service protocol operation codes and serialization formats.
pub mod protocol;
/// Request/reply calls to Ring 3 driver and server processes, with shared data windows.
pub mod service;
// wave8 GI begin: the raw input ring (the input service's kernel side)
/// The raw input ring fed by the keyboard and pointer interrupts, and input routing.
pub mod input;
/// The raw input ring's layout (shared with the input service and the host tests).
pub mod input_ring;
// wave8 GI end
// wave8 GD begin: the screen lent to the display service (`screen.rs`, wave 8); the host
// builds of `ipc` (tests/host-t30) get a stand-in of the entry point `lx` calls
#[cfg(target_os = "uefi")]
pub mod screen;
#[cfg(not(target_os = "uefi"))]
pub mod screen {
    /// Host stand-in.
    pub fn service_gone() {}
}
// wave8 GD end
// wave8 GS: the sound service's kernel side (its DMA memory, status page, LX_OBJ_SND)
pub mod sound;
pub mod sound_page;
// w20-w: device firmware for ring-3 drivers (`SYS_FIRMWARE`)
#[cfg(target_os = "uefi")]
pub mod firmware;

pub use endpoint::{get_system_endpoint, Endpoint, SharedEndpoint, SYSTEM_ENDPOINTS};
pub use endpoint::{
    ENDPOINT_BLOCK_DEV, ENDPOINT_DISPLAY_DEV, ENDPOINT_NET_DEV, ENDPOINT_SUPERVISOR,
    ENDPOINT_ZFS_SERVER,
};
pub use message::Message;
pub use protocol::*;
