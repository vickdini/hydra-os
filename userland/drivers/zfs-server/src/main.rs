//! # Hydra ZFS file server
//!
//! Hydra's OpenZFS implementation (pool, DMU, ZAP directories, POSIX layer), in Ring 3 in
//! an address space of its own. It owns the pool: it imports it at startup through the disk
//! driver (`ata-driver`, whose service window it attaches) and answers the kernel's file
//! system requests on [`ENDPOINT_ZFS_SERVER`] (see `zfs/fsproto.rs` for the protocol).
//!
//! The ZFS sources were the kernel's; the modules below this comment give them what the
//! kernel gave them: 4 KiB buffers for the block cache (heap pages instead of physical
//! frames), the clock, the disk driver, and inotify (events are collected per request and
//! handed back to the kernel, which delivers them to its watchers).

#![no_std]
#![no_main]

extern crate alloc;

use alloc::vec::Vec;
use hydra_rt::protocol::ENDPOINT_ZFS_SERVER;
use hydra_rt::{sys, Message, Server};

hydra_rt::entry!(main);

/// Prints to the console (the ZFS sources' `println!`).
#[macro_export]
macro_rules! println {
    ($($arg:tt)*) => { hydra_rt::println!($($arg)*) };
}

/// Prints to the console (the ZFS sources' `kprintln!`).
#[macro_export]
macro_rules! kprintln {
    ($($arg:tt)*) => { hydra_rt::println!($($arg)*) };
}

/// The OpenZFS implementation.
pub mod zfs {
    /// On-disk structures, shared with the kernel.
    #[path = "../../../../../src/fs/zfs/types.rs"]
    pub mod types;
    /// The kernel's requests and their encoding, shared with the kernel.
    #[path = "../../../../../src/fs/zfs/fsproto.rs"]
    pub mod fsproto;
    pub mod dmu;
    pub mod selftest;
    pub mod server;
    pub mod spa;
    pub mod zap;
    pub mod zpl;
    pub mod toram; // wave15 GR: the live session copied into RAM
}

/// Path resolution over the server (the kernel's `fs::client` helpers).
pub mod fs {
    #[path = "../client.rs"]
    pub mod client;
}

/// 4 KiB buffers for the block cache and dirty data. In the kernel these were physical
/// frames reached through its identity mapping; here they are page-aligned heap blocks,
/// named by their address, with the same reference counting.
pub mod memory {
    /// Userland page buffer frame allocator compatibility shim.
    #[path = "../frames.rs"]
    pub mod frame_allocator;
}

/// The clock.
pub mod arch {
    /// Real-time clock interface.
    pub mod rtc {
        /// Wall-clock time: `(seconds since 1970, nanoseconds)`.
        ///
        /// # Returns
        /// Tuple of `(seconds, nanoseconds)`.
        pub fn now() -> (u64, u32) {
            // wave8 GZ: frozen for the request being served (and replayed)
            crate::durable::frozen().unwrap_or_else(hydra_rt::sys::clock)
        }

        /// w27-f: the clock itself, never frozen (durations inside a request).
        pub fn real() -> (u64, u32) {
            hydra_rt::sys::clock()
        }
    }
}

/// Calls to the disk driver, as the kernel's `ipc` module made them.
mod rawblock; // wave14 GR
/// The RAM disk's memory and status page (the live session copied into RAM).
mod ramdisk; // wave15 GR
mod rawata; // wave15 GD

pub mod ipc {
    pub use hydra_rt::protocol;

    /// A service message.
    #[derive(Clone, Copy, Debug)]
    pub struct Message {
        /// Operation or reply code.
        pub label: u32,
        /// Arguments.
        pub args: [u64; 4],
    }

    impl Message {
        /// A message with no arguments.
        ///
        /// # Arguments
        /// * `label` - Message operation label.
        ///
        /// # Returns
        /// Initialized [`Message`] with zeroed arguments.
        pub fn new(label: u32) -> Self {
            Self { label, args: [0; 4] }
        }

        /// A message with arguments.
        ///
        /// # Arguments
        /// * `label` - Message operation label.
        /// * `args` - Array of 4 argument words.
        ///
        /// # Returns
        /// Initialized [`Message`].
        pub fn with_args(label: u32, args: [u64; 4]) -> Self {
            Self { label, args }
        }
    }

    /// Service communications and shared window operations.
    pub mod service {
        use super::Message;
        use core::sync::atomic::{AtomicU64, Ordering};

        /// Pages in a service window.
        pub const WINDOW_PAGES: u64 = 64;
        /// Bytes in a service window.
        pub const WINDOW_SIZE: usize = (WINDOW_PAGES * 4096) as usize;
        /// How long the disk driver may take (5 s).
        pub const CALL_TIMEOUT_TICKS: u64 = 500;

        /// The disk driver's window, attached at startup.
        static BLOCK_WINDOW: AtomicU64 = AtomicU64::new(0);
        /// The endpoint the pool's disk is served on (the ATA/AHCI disk endpoint, or the
        /// USB disks'), and the disk's number there (`args[3]` of block requests).
        static DISK_ENDPOINT: core::sync::atomic::AtomicU32 = core::sync::atomic::AtomicU32::new(super::protocol::ENDPOINT_BLOCK_DEV);
        static DISK_NUMBER: AtomicU64 = AtomicU64::new(0);

        /// Uses disk `number` of the disks served on `endpoint` from now on (the pool code
        /// keeps calling it [`super::protocol::ENDPOINT_BLOCK_DEV`]).
        ///
        /// # Arguments
        /// * `endpoint` - Endpoint serving the disk.
        /// * `number` - The disk's number there.
        pub fn use_disk(endpoint: u32, number: u64) {
            DISK_ENDPOINT.store(endpoint, Ordering::Release);
            DISK_NUMBER.store(number, Ordering::Release);
        }

        /// wave14 GR: the endpoint of the disk this server uses (its window attached).
        pub fn disk_endpoint() -> Option<u32> {
            (BLOCK_WINDOW.load(Ordering::Acquire) != 0).then(|| DISK_ENDPOINT.load(Ordering::Acquire))
        }

        /// Forgets the disk driver: the pool goes to a RAM disk.
        pub fn detach_block() {
            BLOCK_WINDOW.store(0, Ordering::Release);
        }

        /// Maps the disk driver's window into this server.
        ///
        /// # Returns
        /// `Ok(())` on success.
        ///
        /// # Errors
        /// Returns negative error code on attachment failure.
        pub fn attach_block() -> Result<(), i64> {
            let addr = hydra_rt::sys::svc_attach(DISK_ENDPOINT.load(Ordering::Acquire))?;
            BLOCK_WINDOW.store(addr, Ordering::Release);
            Ok(())
        }

        /// Whether `endpoint` (the disk driver) can be called.
        ///
        /// # Arguments
        /// * `endpoint` - Target endpoint ID.
        ///
        /// # Returns
        /// `true` if online, `false` otherwise.
        pub fn is_online(endpoint: u32) -> bool {
            endpoint == super::protocol::ENDPOINT_BLOCK_DEV && BLOCK_WINDOW.load(Ordering::Acquire) != 0
        }

        /// The disk driver's window.
        ///
        /// # Arguments
        /// * `endpoint` - Target endpoint ID.
        ///
        /// # Returns
        /// `Some(&mut [u8])` slice of shared window memory, or `None`.
        pub fn window(endpoint: u32) -> Option<&'static mut [u8]> {
            let addr = BLOCK_WINDOW.load(Ordering::Acquire);
            (is_online(endpoint)).then(|| unsafe { core::slice::from_raw_parts_mut(addr as *mut u8, WINDOW_SIZE) })
        }

        /// How long before this server's own timeout a vectored request's deadline ends
        /// (5 s: the driver's check before each window copy and the reply's way back).
        const WINDOW_MARGIN_TICKS: u64 = 500;

        /// Calls the disk driver.
        ///
        /// # Arguments
        /// * `endpoint` - Target endpoint ID.
        /// * `request` - Request message.
        /// * `timeout_ticks` - Timeout in ticks.
        ///
        /// # Returns
        /// Reply [`Message`] on success.
        ///
        /// # Errors
        /// Returns negative error code on failure or timeout.
        pub fn call(endpoint: u32, request: Message, timeout_ticks: u64) -> Result<Message, i64> {
            let (mut endpoint, mut args) = (endpoint, request.args);
            if endpoint == super::protocol::ENDPOINT_BLOCK_DEV {
                // The pool's disk, wherever it is served
                endpoint = DISK_ENDPOINT.load(Ordering::Acquire);
                args[3] = DISK_NUMBER.load(Ordering::Acquire);
                // w27-f review 2: a vectored request carries this call's deadline less a
                // margin (args[2]): a driver serving it after that touches the window no more,
                // since this server gives up then and may write the window again (its runs one
                // by one) while the driver would still be in the request
                let label = request.label as u32;
                if label == hydra_rt::protocol::MSG_BLOCK_READV || label == hydra_rt::protocol::MSG_BLOCK_WRITEV {
                    args[2] = hydra_rt::sys::uptime_ticks() + timeout_ticks.saturating_sub(WINDOW_MARGIN_TICKS).max(1);
                }
            }
            let r = hydra_rt::sys::svc_call(endpoint, hydra_rt::Message::new(request.label as u64, args), timeout_ticks)?;
            Ok(Message::with_args(r.label as u32, r.args))
        }

        /// Calls the disk driver lending it `len` bytes at `addr` of this server's memory
        /// for the request (a page grant: the disk's DMA goes straight to or from them).
        ///
        /// # Arguments
        /// * `server_writes` - The driver fills the memory (a read from the disk).
        ///
        /// # Errors
        /// Returns negative error code on failure or timeout.
        pub fn call_grant(endpoint: u32, request: Message, timeout_ticks: u64, addr: u64, len: u64, server_writes: bool) -> Result<Message, i64> {
            let (mut endpoint, mut args) = (endpoint, request.args);
            if endpoint == super::protocol::ENDPOINT_BLOCK_DEV {
                endpoint = DISK_ENDPOINT.load(Ordering::Acquire);
                args[3] = DISK_NUMBER.load(Ordering::Acquire);
            }
            let m = hydra_rt::Message::new(request.label as u64, args);
            let r = hydra_rt::sys::svc_call_grant(endpoint, m, timeout_ticks, &[(addr, len)], server_writes)?;
            Ok(Message::with_args(r.label as u32, r.args))
        }
    }
}

/// Restarting the disk driver is the kernel's business: a call to a dead driver restarts it.
pub mod task {
    /// Supervisor interface shim.
    pub mod supervisor {
        /// Not available here (the kernel restarts the driver when this server calls it).
        ///
        /// # Arguments
        /// * `_endpoint` - Service endpoint ID.
        ///
        /// # Returns
        /// Always returns `false`.
        pub fn revive(_endpoint: u32) -> bool {
            false
        }
    }
}

/// inotify, as the ZPL reports to it: events are collected during a request and returned
/// to the kernel with the reply.
pub mod compat {
    /// Linux compatibility shims.
    pub mod linux {
        /// Inotify event definitions and buffer collector.
        #[path = "../../events.rs"]
        pub mod inotify;
    }
}

pub mod commitstat; // w27-f
pub mod durable;
pub mod sleephold; // w30-n
pub mod serve;
pub mod zil;

use serve::serve;
use zfs::fsproto::*;
use zfs::server::{ZfsServer, ZFS_SERVER};

/// Entry point of the ZFS userspace file server daemon.
///
/// # Arguments
/// * `_args` - Command-line argument strings.
fn main(args: &[&str]) {
    // cache_blocks=N: the block cache's size, which the kernel sets from the RAM
    for a in args {
        if let Some(n) = a.strip_prefix("cache_blocks=").and_then(|n| n.parse().ok()) {
            zfs::spa::set_cache_blocks(n);
        }
        // new_guid=<id>: a new pool GUID, once per id (the first boot of an installation)
        if let Some(n) = a.strip_prefix("new_guid=").and_then(|n| u64::from_str_radix(n, 16).ok()) {
            zfs::spa::set_new_guid_for(n);
        }
    }
    // disk=usb: the pool is on a USB disk (there is no ATA or SATA disk)
    let usb = args.iter().any(|a| *a == "disk=usb");
    // wave15 GE: disk=nvme: the pool is on an NVMe namespace
    if args.iter().any(|a| *a == "disk=nvme") {
        ipc::service::use_disk(ipc::protocol::ENDPOINT_NVME_DISK, 0);
        hydra_rt::println!("[zfs-server] the pool is on an NVMe disk");
    }
    // wave15 GR: toram=... ram_mib=N: a live stick (the pool may be copied into RAM)
    let toram = ramdisk::Args::parse(args);
    if let Err(e) = zfs_init(usb, &toram) {
        hydra_rt::println!("[zfs-server] {}", e);
        return;
    }
    // wave8 GZ: the intent log of the instance before this one (if it was killed), replayed
    // before the endpoint is registered (the clients wait for the restart meanwhile)
    recover_log();
    let mut server = match Server::register(ENDPOINT_ZFS_SERVER) {
        Ok(s) => s,
        Err(e) => {
            hydra_rt::println!("[zfs-server] cannot register on endpoint {:#x}: error {}", ENDPOINT_ZFS_SERVER, e);
            return;
        }
    };
    // The request is copied out (the reply overwrites it) into one buffer kept across
    // requests: only the bytes the kernel encoded (args[0]; all before the event area
    // when it does not say)
    let mut req: Vec<u8> = Vec::with_capacity(EVENT_OFFSET);
    let mut handle = |srv: &mut Server, msg: &Message| -> Message {
        // wave7 G7-1 begin: vfs-server's requests are in its own window (attached here
        // the first time), the kernel's in this server's
        let vfs = msg.args[1] == FS_CLIENT_VFS;
        // wave14 GR: a disk request of the kernel's (never vfs-server's). The IPC layer does
        // not tell this server who sent a request, so "the kernel" is args[1] alone: only the
        // kernel and vfs-server may call this endpoint, and vfs-server could pose as the
        // kernel. Its data would still be what the kernel left in this server's window
        // (vfs-server writes only its own), and the pool view (unit 0) is refused: a trusted
        // service misbehaving, not a program's reach.
        if msg.label as u32 == FS_RAW_BLOCK {
            let status = if vfs { -1 } else { raw_block(srv.window(), msg.args) };
            return Message::new(FS_REPLY as u64, [status as u64, 0, 0, 0]);
        }
        // wave15 GD: the kernel's ATA command (SMART) for a disk on this server's driver
        if msg.label as u32 == FS_RAW_ATA {
            let (status, n) = if vfs { (-1, 0) } else { raw_ata(srv.window(), msg.args) };
            return Message::new(FS_REPLY as u64, [status as u64, n, 0, 0]);
        }
        // wave15 GE: the kernel's NVMe admin command (SMART log) for this server's controller
        if msg.label as u32 == FS_RAW_NVME {
            let (status, n) = if vfs { (-1, 0) } else { raw_nvme(srv.window(), msg.args) };
            return Message::new(FS_REPLY as u64, [status as u64, n, 0, 0]);
        }
        // w30-n: the sleep's hold of the pool is the kernel's (as the raw disk requests)
        if vfs && matches!(msg.label as u32, FS_SLEEP_HOLD | FS_SLEEP_RELEASE) {
            return Message::new(FS_REPLY as u64, [-1i64 as u64, 0, 0, 0]);
        }
        // SAFETY (vfs_window): used only within this request, while vfs-server waits for it
        let (window, base, data_end, events_end): (&mut [u8], usize, usize, usize) = if vfs {
            match unsafe { vfs_window() } {
                Some(w) => (w, 0, FS_VFS_EVENTS - FS_VFS_OFF, FS_VFS_END - FS_VFS_OFF),
                None => return Message::new(FS_REPLY as u64, [EIO as u64, 0, 0, 0]),
            }
        } else {
            (srv.window(), 0, EVENT_OFFSET, EVENT_OFFSET + EVENT_SPACE)
        };
        let room = data_end - base;
        let len = match msg.args[0] as usize {
            0 => room,
            n => n.min(room),
        };
        req.clear();
        req.extend_from_slice(&window[base..base + len]);
        compat::linux::inotify::take();
        // wave8 GZ: a change is in the intent log before its answer leaves
        let op = msg.label as u32;
        let before = durable::before(sys::clock());
        let (status, value, len) = serve(op, &req, &mut window[base..data_end]);
        durable::after(before, op, &req, status, value);
        let events = compat::linux::inotify::take();
        let mut w = Writer::new(&mut window[data_end..events_end]);
        // wave7 G7-1 end
        let mut sent = 0u64;
        for e in &events {
            if !w.event(e) {
                break;
            }
            sent += 1;
        }
        Message::new(FS_REPLY as u64, [status as u64, value, len as u64, sent])
    };
    // wave7 G7-1 begin: the answer goes with the next wait (`reply_recv`, one system call):
    // a caller on the kernel's direct path (vfs-server) gets the CPU back as this server
    // parks, and its next request finds it parked (Group 20's note for wave 7)
    let mut answer: Option<(u64, Message)> = None;
    // wave25 GL: while a full copy runs in the background the desktop's requests come first:
    // the copy goes on when no request came for IDLE_MS (a step of one 1 MiB run, then the
    // next look for a request without waiting), and under a steady stream of requests one
    // run every PACE_MS all the same. (The first try, 8 MiB at every gap between requests,
    // held the desktop back until the whole copy was done: measured 330 s on a 9 GB pool.)
    const IDLE_MS: u64 = 100;
    const PACE_MS: u64 = 250;
    let mut last_step = 0u64;
    let mut last_req = 0u64;
    loop {
        let bg = ramdisk::background();
        let got = if bg {
            // (the answer first, so no step delays it)
            if let Some((id, r)) = answer.take() {
                let _ = sys::svc_reply(ENDPOINT_ZFS_SERVER, id, &r);
            }
            let now = clock_ms();
            if now.wrapping_sub(last_step) >= PACE_MS {
                ramdisk::step(false);
                last_step = clock_ms();
            }
            let idle = now.wrapping_sub(last_req) >= IDLE_MS;
            // (ticks of 10 ms: wait up to IDLE_MS for a request, unless idle already and the
            // copy has work now: a copy waiting for the stick does not make this loop spin)
            let poll = idle && !ramdisk::waiting();
            sys::svc_recv_notify(ENDPOINT_ZFS_SERVER, if poll { hydra_rt::protocol::RECV_POLL } else { IDLE_MS / 10 })
        } else {
            match answer.take() {
                Some((id, r)) => hydra_rt::svccall::reply_recv(ENDPOINT_ZFS_SERVER, id, &r, 0),
                None => sys::svc_recv(ENDPOINT_ZFS_SERVER),
            }
        };
        if bg {
            match &got {
                Ok((0, _)) | Err(_) => {
                    if got.is_err() {
                        // (never spin on a failing receive)
                        sys::sleep_ms(1);
                    }
                    if clock_ms().wrapping_sub(last_req) >= IDLE_MS {
                        ramdisk::step(false);
                        last_step = clock_ms();
                    }
                    continue;
                }
                Ok(_) => last_req = clock_ms(),
            }
        }
        match got {
            Ok((0, _)) => {}
            // (never spin on a failing receive)
            Err(_) => sys::sleep_ms(1),
            Ok((id, m)) => {
                let r = if m.label == hydra_rt::protocol::MSG_SUPERVISOR_PING as u64 {
                    Message::new(hydra_rt::protocol::MSG_SUPERVISOR_PONG as u64, [m.args[0], 1, 0, 0])
                } else {
                    handle(&mut server, &m)
                };
                answer = Some((id, r));
            }
        }
    }
    // wave7 G7-1 end
}

// wave8 GZ begin
/// Maps the intent log's kept object and replays it ([`durable::recover`]). Without a kept
/// object (an older kernel) the server runs as before: changes since the last commit are
/// lost when it is killed.
fn recover_log() {
    let (obj, existed) = match hydra_rt::mem::MemObj::kept(durable::LOG_KEY, durable::LOG_BYTES as u64) {
        Ok(x) => x,
        Err(e) => {
            hydra_rt::println!("[zfs-server] no intent log (kept object: error {}): changes since the last commit are lost on a kill", e);
            return;
        }
    };
    let addr = match obj.map(0, durable::LOG_BYTES as u64, hydra_rt::mem::PROT_RW) {
        Ok(a) => a,
        Err(e) => {
            hydra_rt::println!("[zfs-server] no intent log (mapping: error {})", e);
            return;
        }
    };
    // (the handle stays open for the process's life: the mapping is its view of the log)
    let _ = obj.into_raw();
    // SAFETY: the mapping is this process's for its whole life and only the log uses it
    let buf = unsafe { core::slice::from_raw_parts_mut(addr, durable::LOG_BYTES) };
    let r = durable::recover(buf, existed);
    if r.matched {
        hydra_rt::println!(
            "[zfs-server] intent log: replayed {} changes ({} differed{}){}{}; committed TXG #{}",
            r.replayed.applied,
            r.replayed.mismatches,
            if r.replayed.mismatches > 0 { alloc::format!(" at #{}, {} after it NOT replayed", r.replayed.first_mismatch, r.replayed.skipped) } else { alloc::string::String::new() },
            if r.torn { ", a torn last record ignored" } else { "" },
            if r.given_up { alloc::format!(", GIVEN UP after repeated failed starts: {} changes since the last commit LOST (open handles kept)", r.dropped) } else { alloc::string::String::new() },
            r.txg
        );
        if r.bad_state {
            hydra_rt::println!("[zfs-server] intent log: its state record is unreadable; nothing replayed ({} changes since the last commit LOST)", r.dropped);
        }
        if r.log_off {
            hydra_rt::println!("[zfs-server] intent log: the replay differed and the commit after it failed; log off until the next commit");
        }
    } else if r.handles_from_older {
        hydra_rt::println!("[zfs-server] intent log: killed right after a commit; open handles taken from the log, nothing to replay");
    }
}
// wave8 GZ end

// wave7 G7-1 begin
/// vfs-server's part for its requests to this server (`FS_VFS_OFF..FS_VFS_END` of its
/// window, attached the first time one comes; the supervisor allows it:
/// `allow_client(ENDPOINT_VFS_SERVER, ENDPOINT_ZFS_SERVER)`). The window outlives
/// vfs-server's restarts, so the mapping stays valid.
///
/// # Safety
/// The slice is for one request of vfs-server's, which holds its part for it (and waits);
/// the caller must not keep it beyond that request.
unsafe fn vfs_window<'a>() -> Option<&'a mut [u8]> {
    use core::sync::atomic::{AtomicU64, Ordering};
    static VFS_WINDOW: AtomicU64 = AtomicU64::new(0);
    let mut a = VFS_WINDOW.load(Ordering::Acquire);
    if a == 0 {
        a = sys::svc_attach(hydra_rt::protocol::ENDPOINT_VFS_SERVER).ok().filter(|&a| a != 0)?;
        VFS_WINDOW.store(a, Ordering::Release);
    }
    // SAFETY: inside the mapped 256 KiB window; see the function's contract
    Some(core::slice::from_raw_parts_mut((a as usize + FS_VFS_OFF) as *mut u8, FS_VFS_END - FS_VFS_OFF))
}
// wave7 G7-1 end

// wave14 GR begin
/// [`FS_RAW_BLOCK`]: the kernel's disk request, made through the disk driver's window
/// between this server's own (see `rawblock.rs`).
fn raw_block(kwin: &mut [u8], a: [u64; 4]) -> i64 {
    let disk = ipc::service::disk_endpoint();
    let dw = ipc::service::window(ipc::protocol::ENDPOINT_BLOCK_DEV);
    rawblock::serve(kwin, a, disk, dw, ipc::protocol::MSG_BLOCK_READ, ipc::protocol::MSG_BLOCK_WRITE, |ep, label, args| {
        match sys::svc_call(ep, hydra_rt::Message::new(label as u64, args), 6000) {
            Ok(r) if r.label == ipc::protocol::MSG_BLOCK_REPLY as u64 => Ok(r.args[0] as i64),
            Ok(_) => Err(rawblock::EIO),
            Err(e) => Err(e),
        }
    })
}
// wave14 GR end

// wave15 GD begin
/// [`FS_RAW_ATA`]: the kernel's ATA command, made through the disk driver's window between
/// this server's own (see `rawata.rs`).
fn raw_ata(kwin: &mut [u8], a: [u64; 4]) -> (i64, u64) {
    let disk = ipc::service::disk_endpoint();
    let dw = ipc::service::window(ipc::protocol::ENDPOINT_BLOCK_DEV);
    rawata::serve(kwin, a, disk, dw, ipc::protocol::MSG_BLOCK_ATA, |ep, label, args| {
        match sys::svc_call(ep, hydra_rt::Message::new(label as u64, args), 6000) {
            Ok(r) if r.label == ipc::protocol::MSG_BLOCK_REPLY as u64 => Ok((r.args[0] as i64, r.args[1])),
            Ok(_) => Err(rawata::EIO),
            Err(e) => Err(e),
        }
    })
}
// wave15 GD end

// wave15 GE begin
/// [`FS_RAW_NVME`]: the kernel's NVMe admin command, made through the driver's window.
fn raw_nvme(kwin: &mut [u8], a: [u64; 4]) -> (i64, u64) {
    let disk = ipc::service::disk_endpoint();
    let dw = ipc::service::window(ipc::protocol::ENDPOINT_BLOCK_DEV);
    rawata::serve_sized(kwin, a, disk, dw, ipc::protocol::MSG_BLOCK_NVME, rawata::NVME_CMD_LEN, rawata::NVME_OUT, |ep, label, args| {
        match sys::svc_call(ep, hydra_rt::Message::new(label as u64, args), 6000) {
            Ok(r) if r.label == ipc::protocol::MSG_BLOCK_REPLY as u64 => Ok((r.args[0] as i64, r.args[1])),
            Ok(_) => Err(rawata::EIO),
            Err(e) => Err(e),
        }
    })
}
// wave15 GE end

/// Attaches the disk driver's window and imports the pool.
///
/// # Returns
/// `Ok(())` on success.
///
/// # Errors
/// Static error string if disk driver is unavailable.
fn zfs_init(usb: bool, toram: &ramdisk::Args) -> Result<(), &'static str> {
    if usb {
        ipc::service::use_disk(ipc::protocol::ENDPOINT_USB_DISK, 0);
    }
    // The disk driver starts first; it may still be coming up
    let mut tries = 0;
    while ipc::service::attach_block().is_err() {
        tries += 1;
        if tries > 50 {
            return Err("the disk driver is not running");
        }
        sys::sleep_ms(100);
    }
    if usb {
        // The USB driver's pool view (unit 0), which it chose from the boot partition or
        // as the first USB disk holding a pool
        hydra_rt::println!("[zfs-server] the pool is on a USB disk");
    }
    // wave15 GR begin: on a live stick, the pool may be in RAM already (this server was
    // restarted: never the stick then), or be copied there now (before this server registers:
    // the kernel waits while the copy makes progress and shows it under the boot logo)
    let server = if toram.ask.is_some() {
        match ramdisk::resume() {
            // (a pool in RAM that cannot be imported is given up for good: the stick, not a
            // restart that tries the RAM disk again; wave15 GR review)
            ramdisk::Resume::Ram(vdev) => match ZfsServer::try_on(vdev) {
                Ok(mut s) => {
                    ramdisk::after_resume(&mut s); // wave25 GL
                    s
                }
                Err(v) => {
                    drop(v);
                    ramdisk::import_failed();
                    stick_or_stop()
                }
            },
            ramdisk::Resume::Stick => stick_or_stop(),
            ramdisk::Resume::Fresh => {
                let mut s = ZfsServer::new();
                ramdisk::start(&mut s, toram);
                s
            }
        }
    } else {
        ZfsServer::new()
    };
    // wave15 GR end
    *ZFS_SERVER.lock() = Some(server);
    Ok(())
}

// wave15 GR begin (review): the stick, when the RAM disk is given up or was never used. If
// the stick was pulled meanwhile there is no pool to import: `ZfsServer::on` would panic
// ("not blank"), the supervisor would restart this server, and it would panic again. Say what
// happened and wait instead (the pool in RAM is gone; the stick must come back).
fn stick_or_stop() -> ZfsServer {
    let vdev = zfs::spa::Vdev::open();
    if zfs::spa::Spa::probe(&vdev) == Some(zfs::spa::DiskContents::Pool) {
        return ZfsServer::on(vdev);
    }
    drop(vdev);
    hydra_rt::println!(
        "[zfs-server] toram: the copy in RAM cannot be used and the USB stick holding the pool is gone: put the stick back in and restart the computer (nothing was written to the stick)"
    );
    loop {
        sys::sleep_ms(60_000);
    }
}
// wave15 GR end

/// wave25 GL: milliseconds of the wall clock (the background copy's pace).
fn clock_ms() -> u64 {
    let (s, ns) = sys::clock();
    s * 1000 + ns as u64 / 1_000_000
}
