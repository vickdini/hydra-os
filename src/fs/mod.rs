//! # Filesystem Subsystem: Virtual File Layer, Pipes, and OpenZFS Integration
//!
//! Coordinates per-process file descriptor management, anonymous streaming pipes,
//! and client/server access to Hydra OS's copy-on-write OpenZFS storage pool.
//!
//! ## Architectural Role & Design Rationale
//! In Hydra OS's microkernel-inspired architecture, userland processes and kernel
//! subsystems interact with storage and I/O channels through uniform file descriptor
//! indices (`FdTable`) or path-level RPC facade calls (`ZfsClient`). This root
//! module re-exports the core primitives needed by the system call dispatcher, ELF
//! loader, and interactive shell without exposing low-level storage internals.
//!
//! ## Key Types & Interfaces
//! - `ZfsClient`: High-level path and inode facade for querying and mutating the ZFS pool.
//! - `FdTable` & `FileDescriptor`: Per-process descriptor table and polymorphic I/O handle.
//! - `PipeBuffer`: Lock-protected ring buffer backing unidirectional POSIX pipes.
//! - `ZfsServer` & `init_server`: The ZFS file server (a Ring 3 program) as the kernel calls it.
//!
//! ## Hardware & Dependency Context
//! - CPU Privilege Level: Ring 0 (Kernel)
//! - Hardware Interaction: None: the ZFS file server and the disk driver are Ring 3 programs.
//! - Concurrency: Requests to the file server run it in the caller's place; descriptors are shared `Arc<Mutex<...>>`.

pub mod atacmd; // wave15 GD: ATA command pass-through (allow list, SG_IO/HDIO parsing)
pub mod nvmecmd; // wave15 GE: NVMe admin pass-through allow list, queue logic
pub mod blockdev;
pub mod wbuf; // w23-u: gathered writes of a removable disk (pure logic)
pub mod bootlist; // w24-b: the listing of the boot volume's \bin, FILES.TXT (pure logic)
pub mod bootfs; // boot-volume (UEFI FAT) files, moved out of the shell (group 4)
pub mod client;
pub mod firstboot; // Group G: installer first-boot settings
pub mod cursor; // wave7 G7-7: the shared offset of by-path descriptors
pub mod fat32; // wave11 GH: the boot log file's clusters
pub mod fd;
pub mod fdslots; // wave16 GS: the descriptor table's chunked slots
pub mod gpt;
pub mod pipe;
pub mod tmem; // wave9 GM: tmpfs data in memory
pub mod usblist; // wave16 GM: the USB driver's disk list (pure logic)
pub mod toram; // wave15 GR: the live session copied into RAM (zfs-server's status page)
pub mod zfs;

pub use client::ZfsClient;
pub use cursor::FileCursor; // wave7 G7-7
pub use fd::{FdTable, FileDescriptor, SharedFdTable, SrvPtr, MAX_FDS};
pub use pipe::{PipeBuffer, PIPE_BUFFER_SIZE};
pub use zfs::{init_server, ZfsServer};


