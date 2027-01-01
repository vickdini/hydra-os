//! # IPC Subsystem: Microkernel Service Protocols
//!
//! ## Subsystem Role & Architecture
//! Defines standard operation codes (labels), argument conventions, and response
//! envelopes for user-space driver daemons and decoupled microkernel services.
//!
//! ## Key Protocols
//! - **Block Device Protocol** (`0x2000..0x200F`): Read, write, flush, and capacity queries for Ring 3 disk drivers.
//! - **Filesystem Protocol** (`0x3000..0x300F`): Open, read, write, close, and stat for user-space storage servers.
//! - **Network Interface Protocol** (`0x4000..0x400F`): Transmit, receive, MAC query, and link status for unprivileged NIC drivers.
//! - **Display & Compositor Protocol** (`0x5000..0x500F`): Framebuffer geometry, damage flushes, and input event routing for user-space window servers.
//! - **Supervisor & Reincarnation Protocol** (`0x6000..0x600F`): Heartbeat ping/pong, vitality queries, and driver restart coordination for MINIX 3-style fault tolerance.
//!
//! ## Concurrency & Performance
//! All operations fit within the 4-argument `Message` structure, ensuring zero heap allocation
//! across client-server IPC boundaries.

/// Well-known endpoint of the OpenZFS file server (0x20 = 32).
pub const ENDPOINT_ZFS_SERVER: u32 = 0x20;
/// Well-known endpoint of the block device (ATA) driver (0x21 = 33).
pub const ENDPOINT_BLOCK_DEV: u32 = 0x21;
/// Well-known endpoint of the network interface (e1000) driver (0x22 = 34).
pub const ENDPOINT_NET_DEV: u32 = 0x22;
/// Well-known endpoint of the display server (0x23 = 35).
pub const ENDPOINT_DISPLAY_DEV: u32 = 0x23;
/// Well-known endpoint of the process supervisor (0x24 = 36).
pub const ENDPOINT_SUPERVISOR: u32 = 0x24;

/// Protocol label for a block device read operation.
///
/// Inline arguments:
/// - `args[0]`: Logical block address (LBA).
/// - `args[1]`: Number of 4 KiB blocks to read.
/// - `args[2]`: Virtual address of the target buffer in the caller's address space.
/// - `args[3]`: Reserved (must be 0).
pub const MSG_BLOCK_READ: u32 = 0x2001;

/// Protocol label for a block device write operation.
///
/// Inline arguments:
/// - `args[0]`: Logical block address (LBA).
/// - `args[1]`: Number of 4 KiB blocks to write.
/// - `args[2]`: Virtual address of the source buffer in the caller's address space.
/// - `args[3]`: Reserved (must be 0).
pub const MSG_BLOCK_WRITE: u32 = 0x2002;

/// Protocol label for a block device cache flush operation.
///
/// Inline arguments:
/// - `args[0..3]`: Reserved (must be 0).
pub const MSG_BLOCK_FLUSH: u32 = 0x2003;

/// Protocol label to query total addressable blocks on the block device.
///
/// Inline arguments:
/// - `args[0..3]`: Reserved (must be 0).
pub const MSG_BLOCK_GET_SIZE: u32 = 0x2004;

/// Protocol label for a vectored block device read: several runs of blocks in one
/// request, which the driver may have in flight at once (AHCI native command queueing).
///
/// Inline arguments:
/// - `args[0]`: Number of runs `n` (1..=[`BLOCK_READV_MAX`]).
/// - `args[1]`: Unit (drivers with several disks).
/// - `args[2]`: w27-f review 2: the caller's deadline in uptime ticks (100 Hz), 0 none: a
///   driver honouring it (ahci-driver) touches the window no more after it and answers
///   `-ETIMEDOUT` (the caller may have reused the window); zfs-server sets it.
/// - `args[3]`: Reserved.
///
/// The run table is in the service window at [`BLOCK_READV_TABLE`]: `n` entries of three
/// little-endian `u64`s, `[first block, block count, window byte offset]` (offsets are
/// multiples of 4096; runs end at or before the table). The reply is
/// [`MSG_BLOCK_REPLY`] `[status, blocks read]`, all runs or none; a driver without it
/// answers `-ENOSYS` (-38).
pub const MSG_BLOCK_READV: u32 = 0x2005;

/// w27-f: a vectored block device write: [`MSG_BLOCK_READV`]'s request and table, the
/// runs' data in the window at their offsets; all in flight at once where the driver queues
/// (AHCI NCQ). The blocks of one fsync's transaction group were written one request at a
/// time, each waiting for the disk (docs/nuc-fixes-w27.md item 2). `-ENOSYS` from a driver
/// without it (the caller writes the runs one by one).
pub const MSG_BLOCK_WRITEV: u32 = 0x200A;

/// w31-s: discard (TRIM) `args[1]` 4 KiB blocks at block `args[0]` of unit `args[3]`: the
/// disk may forget them (ATA DATA SET MANAGEMENT with TRIM, SCSI UNMAP), reads of them then
/// give whatever the disk says (zeros on most SSDs). Writes' rules apply (the pool view's
/// blocks refused, `-EBUSY`, unless the unit is the pool view). A count of 0 asks only
/// whether the disk takes discards: reply `args[1]` the most blocks one request takes, or
/// `-EOPNOTSUPP` (-95). A driver without it answers `-ENOSYS` (-38). Reply
/// [`MSG_BLOCK_REPLY`] `[status, blocks discarded]`.
pub const MSG_BLOCK_DISCARD: u32 = 0x200B;

/// Most runs in one [`MSG_BLOCK_READV`] request (the AHCI command slots).
pub const BLOCK_READV_MAX: usize = 32;

/// Window offset of a [`MSG_BLOCK_READV`] run table: the window's last 4 KiB page (the
/// data before it).
pub const BLOCK_READV_TABLE: usize = 63 * 4096;

/// Protocol label for a block device operation reply.
///
/// Inline arguments:
/// - `args[0]`: Status code (0 for success, negative for standard POSIX errno).
/// - `args[1]`: Total blocks successfully transferred or total capacity in blocks.
/// - `args[2..3]`: Reserved.
pub const MSG_BLOCK_REPLY: u32 = 0x200F;

/// Protocol label for filesystem file open.
///
/// Inline arguments:
/// - `args[0]`: Pointer to UTF-8 path string.
/// - `args[1]`: Length of path string.
/// - `args[2]`: Open flags (e.g. `O_RDONLY`, `O_WRONLY`, `O_RDWR`).
/// - `args[3]`: Reserved.
pub const MSG_FS_OPEN: u32 = 0x3001;

/// Protocol label for filesystem file read.
///
/// Inline arguments:
/// - `args[0]`: File descriptor or object identifier.
/// - `args[1]`: Virtual address of destination buffer.
/// - `args[2]`: Buffer capacity in bytes.
/// - `args[3]`: Reserved.
pub const MSG_FS_READ: u32 = 0x3002;

/// Protocol label for filesystem file write.
///
/// Inline arguments:
/// - `args[0]`: File descriptor or object identifier.
/// - `args[1]`: Virtual address of source buffer.
/// - `args[2]`: Buffer length in bytes.
/// - `args[3]`: Reserved.
pub const MSG_FS_WRITE: u32 = 0x3003;

/// Protocol label for filesystem file close.
///
/// Inline arguments:
/// - `args[0]`: File descriptor or object identifier.
/// - `args[1..3]`: Reserved.
pub const MSG_FS_CLOSE: u32 = 0x3004;

/// Protocol label for querying file metadata (stat).
///
/// Inline arguments:
/// - `args[0]`: Pointer to UTF-8 path string.
/// - `args[1]`: Length of path string.
/// - `args[2]`: Destination pointer for serialized `FileStat` structure.
/// - `args[3]`: Reserved.
pub const MSG_FS_STAT: u32 = 0x3005;

/// Protocol label for committing transaction groups (sync).
///
/// Inline arguments:
/// - `args[0..3]`: Reserved.
pub const MSG_FS_SYNC: u32 = 0x3006;

/// Protocol label for filesystem operation reply.
///
/// Inline arguments:
/// - `args[0]`: Return code (non-negative on success, negative errno on failure).
/// - `args[1]`: Operation-specific secondary result (e.g. bytes read or written).
/// - `args[2..3]`: Reserved.
pub const MSG_FS_REPLY: u32 = 0x300F;

/// Protocol label to transmit an Ethernet frame via the network driver.
///
/// Inline arguments:
/// - `args[0]`: Virtual pointer to raw Ethernet frame bytes.
/// - `args[1]`: Length of Ethernet frame in bytes.
/// - `args[2..3]`: Reserved.
pub const MSG_NET_TRANSMIT: u32 = 0x4001;

/// Protocol label to receive an Ethernet frame from the network driver.
///
/// Inline arguments:
/// - `args[0]`: Virtual pointer to destination buffer in caller's space.
/// - `args[1]`: Maximum buffer capacity in bytes.
/// - `args[2..3]`: Reserved.
pub const MSG_NET_RECEIVE: u32 = 0x4002;

/// Protocol label to query the network adapter's 48-bit hardware MAC address.
///
/// Inline arguments:
/// - `args[0..3]`: Reserved.
pub const MSG_NET_GET_MAC: u32 = 0x4003;

/// Protocol label to query link carrier status and link speed.
///
/// Inline arguments:
/// - `args[0..3]`: Reserved.
pub const MSG_NET_GET_STATUS: u32 = 0x4004;

/// Test only (IOMMU, Group 1): makes the adapter read physical address `args[0]` by DMA, as
/// a rogue driver would (one transmit descriptor pointing there). The driver accepts it
/// only when started with `dma_test=1` (QEMU `opt/hydra/iommu=test`). Reply `[0]` once
/// the descriptor completed, or a negative errno.
pub const MSG_NET_DMA_TEST: u32 = 0x4005;

/// Protocol label for network driver operation reply.
///
/// Inline arguments:
/// - `args[0]`: Return status code (0 for success, negative for standard POSIX errno).
/// - `args[1]`: Primary return value (e.g. bytes transferred, or low 32 bits of MAC).
/// - `args[2]`: Secondary return value (e.g. high 16 bits of MAC).
/// - `args[3]`: Link state bitmask (bit 0 = Link Up, bit 1 = Full Duplex, bit 2 = 1 Gbps).
pub const MSG_NET_REPLY: u32 = 0x400F;

/// Transmit several frames in one request (net-server's batches): the window holds
/// `args[0]` frames, each a 16-bit little-endian length and the frame (as
/// [`MSG_NET_RECEIVE`] returns them). Reply `[0, frames sent]`, or a negative errno with
/// `args[1]` the frames sent before the failure.
pub const MSG_NET_TRANSMIT_BATCH: u32 = 0x4006;

// ----------------------------------------------------------------------------------------
// Server notifications (any server)
// ----------------------------------------------------------------------------------------

/// What `SYS_SVC_RECV` returns (request ID 0) to a server that asked for notifications
/// ([`RECV_NOTIFY`] in `arg2`) when it has no request to take: `args[0]` holds the
/// notification bits that were raised ([`NOTIFY_IRQ`], ...), 0 if its timeout (the low
/// bits of `arg2`, in ticks) ran out first. A notification needs no reply.
pub const MSG_SVC_NOTIFY: u32 = 0x6010;

/// Notification bit: the interrupt of a device another driver owns arrived (the kernel
/// forwards it, `ipc::service::forward_irq`): net-server learns that the network driver
/// has frames for it.
pub const NOTIFY_IRQ: u64 = 1;

/// `SYS_SVC_RECV` `arg2` flag: also return notifications (the low bits: a timeout in
/// ticks, 0 for none).
pub const RECV_NOTIFY: u64 = 1 << 63;

// ----------------------------------------------------------------------------------------
// Network server (net-server): sockets over Ethernet, IPv4, ICMP, UDP and TCP
// ----------------------------------------------------------------------------------------
//
// net-server (`userland/drivers/net-server`) owns the protocols; its clients (the kernel's
// Linux socket layer today, a ring-3 Linux server later) hold socket handles (u32) and
// make every blocking wait themselves: no request waits for the network, each answers at
// once (except [`MSG_NETS_DHCP`] and [`MSG_NETS_RESOLVE`], which answer later and must be
// queued calls).
//
// Addresses: an IPv4 address `[a, b, c, d]` travels as `u32::from_le_bytes([a, b, c,
// d])`; with a port, `addr << 16 | port`. IPv6 `::1` and the card's `fe80::` address are
// carried as `0.0.0.1` and `0.0.0.2` (see net-server's `stack.rs`).
//
// Payloads are in the server's window: requests name an offset in its data area
// ([`NETS_DATA_LEN`] bytes from 0) where the client put or wants the bytes.
//
// The window's last 64 KiB is the status area, written only by the server: the status
// page ([`NETS_STATUS_OFF`], words below), the event ring ([`NETS_EVENTS_OFF`]) and the
// readiness table ([`NETS_SOCKS_OFF`]). A client reads readiness from the table instead of
// asking; when words change the server appends the handles to the ring and rings the
// doorbell (`SYS_SVC_SIGNAL`), whose kernel hook wakes the waiters of those sockets.
//
// Every reply is [`MSG_NETS_REPLY`] with `args[0]` the result (>= 0) or a negative errno.

/// Well-known endpoint of the network server (0x28 = 40).
pub const ENDPOINT_NET_SERVER: u32 = 0x28;

/// Bytes of the window's data area (offset 0): payloads of requests and replies.
pub const NETS_DATA_LEN: usize = 0x30000;
/// The kernel's part of the data area: `[0, NETS_KERNEL_DATA_LEN)`, and its DNS name page
/// at `NETS_DATA_LEN - 4096` (wave 5: two clients share the window).
pub const NETS_KERNEL_DATA_LEN: usize = 0x10000;
/// linux-server's part of the data area (wave 5, step 3): `NETS_LX_DATA_LEN` bytes at
/// `NETS_LX_DATA_OFF`, which it divides among its threads.
pub const NETS_LX_DATA_OFF: usize = 0x10000;
/// See [`NETS_LX_DATA_OFF`].
pub const NETS_LX_DATA_LEN: usize = 0x1E000;
/// Client tags (wave 5): the requests that make a handle (`TCP_CONNECT`, `TCP_BIND`,
/// `UDP_OPEN`, `ICMP_OPEN`) carry the client's tag in `args[3]`; listeners and accepted
/// connections take their parent's. [`MSG_NETS_CLIENT_RESET`] closes all of one tag's
/// handles (a restarted linux-server's predecessor's). The kernel's tag is 0.
pub const NETS_CLIENT_KERNEL: u64 = 0;
/// The tag of linux-server (see [`NETS_CLIENT_KERNEL`]).
pub const NETS_CLIENT_LX: u64 = 1;
// wave8 GX2 begin
/// The tag of lx-net (wave 8: the network service of its own; see [`NETS_CLIENT_KERNEL`]).
/// A restarted lx-net keeps the handles of the sockets it adopted
/// ([`MSG_NETS_CLIENT_RESET`] with a keep list).
pub const NETS_CLIENT_LXNET: u64 = 2;
// wave8 GX2 end
/// Offset of the status page: little-endian u64 words `NETS_ST_*`.
pub const NETS_STATUS_OFF: usize = 0x30000;
/// Offset of the event ring: [`NETS_EVENTS`] u32 handles; entry `n % NETS_EVENTS` is the
/// `n`-th event, and the status word [`NETS_ST_EVENT_HEAD`] counts the events written.
pub const NETS_EVENTS_OFF: usize = 0x31000;
/// Entries of the event ring.
pub const NETS_EVENTS: usize = 4096;
/// Offset of the readiness table: [`NETS_SLOTS`] u64 words, one per socket slot (a
/// handle's low 12 bits): bits 0..32 the handle (0: free slot), 32..40 readiness
/// (`NETS_R_*`), 40..48 the TCP state (`NETS_TCP_*`, 0 for others), 48..64 a pending
/// socket error (a positive errno).
pub const NETS_SOCKS_OFF: usize = 0x38000;
/// Socket slots (a handle is `generation << 12 | slot`).
pub const NETS_SLOTS: usize = 4096;

/// Status word: [`NETS_MAGIC`] once the server has set the area up.
pub const NETS_ST_MAGIC: usize = 0;
/// The value of [`NETS_ST_MAGIC`] ("NETSRV01").
pub const NETS_MAGIC: u64 = u64::from_le_bytes(*b"NETSRV01");
/// Status word: flags `NETS_F_*`.
pub const NETS_ST_FLAGS: usize = 1;
/// Status word: the card's MAC address (bytes 0..6).
pub const NETS_ST_MAC: usize = 2;
/// Status word: the IPv4 address (as above; 0 while unconfigured).
pub const NETS_ST_IP: usize = 3;
/// Status word: the subnet mask.
pub const NETS_ST_MASK: usize = 4;
/// Status word: the default gateway.
pub const NETS_ST_GATEWAY: usize = 5;
/// Status word: the DNS server.
pub const NETS_ST_DNS: usize = 6;
/// Status word: the DHCP server that gave the lease.
pub const NETS_ST_DHCP_SERVER: usize = 7;
/// Status word: events written to the ring so far.
pub const NETS_ST_EVENT_HEAD: usize = 8;
/// Status words: card traffic: packets received, bytes received, packets sent, bytes sent.
pub const NETS_ST_ETH_COUNTERS: usize = 9;
/// Status words: loopback traffic: bytes, packets.
pub const NETS_ST_LO_COUNTERS: usize = 13;
/// Status words: receive requests made to the network driver and frames they returned.
pub const NETS_ST_RX_CALLS: usize = 15;
/// Status word: bumped whenever the interface changes (a lease).
pub const NETS_ST_IFACE_SEQ: usize = 17;

/// Flag: a network card (and its driver) is present.
pub const NETS_F_NIC: u64 = 1;
/// Flag: the card has a carrier link.
pub const NETS_F_LINK: u64 = 2;
/// Flag: DHCP gave an address (the interface is configured).
pub const NETS_F_CONFIGURED: u64 = 4;
/// Flag: a DHCP exchange is in progress.
pub const NETS_F_DHCP_BUSY: u64 = 8;

/// Readiness: data (or end of stream, or an error) to read.
pub const NETS_R_IN: u64 = 1;
/// Readiness: room to write.
pub const NETS_R_OUT: u64 = 2;
/// Readiness: hung up.
pub const NETS_R_HUP: u64 = 4;
/// Readiness: an error is pending.
pub const NETS_R_ERR: u64 = 8;
/// Readiness (listeners): a connection waits to be accepted.
pub const NETS_R_ACCEPT: u64 = 16;

/// TCP state `SynSent` (readiness words, [`MSG_NETS_TCP_INFO`]).
pub const NETS_TCP_SYN_SENT: u64 = 1;
/// TCP state `SynReceived`.
pub const NETS_TCP_SYN_RECEIVED: u64 = 2;
/// TCP state `Established`.
pub const NETS_TCP_ESTABLISHED: u64 = 3;
/// TCP state `FinWait1`.
pub const NETS_TCP_FIN_WAIT1: u64 = 4;
/// TCP state `FinWait2`.
pub const NETS_TCP_FIN_WAIT2: u64 = 5;
/// TCP state `CloseWait`.
pub const NETS_TCP_CLOSE_WAIT: u64 = 6;
/// TCP state `LastAck`.
pub const NETS_TCP_LAST_ACK: u64 = 7;
/// TCP state `Closing`.
pub const NETS_TCP_CLOSING: u64 = 8;
/// TCP state `TimeWait`.
pub const NETS_TCP_TIME_WAIT: u64 = 9;
/// TCP state `Closed`.
pub const NETS_TCP_CLOSED: u64 = 10;

/// TCP: connect `[addr, port, local port (0: any)]` -> `[handle]` (in `SynSent`; the
/// state in the readiness word tells when it is established or failed).
pub const MSG_NETS_TCP_CONNECT: u32 = 0x9001;
/// TCP: send `[handle, offset, length]` -> `[bytes taken]` (0: no room yet).
pub const MSG_NETS_TCP_SEND: u32 = 0x9002;
/// TCP: receive `[handle, offset, capacity, peek]` -> `[bytes, end of stream]`.
pub const MSG_NETS_TCP_RECV: u32 = 0x9003;
/// TCP: shut down writing (`FIN` after the buffered data) `[handle]`.
pub const MSG_NETS_TCP_SHUTDOWN: u32 = 0x9004;
/// TCP: close `[handle]` (the connection finishes in the background).
pub const MSG_NETS_TCP_CLOSE: u32 = 0x9005;
/// TCP: take the pending error `[handle]` -> `[positive errno, or 0]`.
pub const MSG_NETS_TCP_TAKE_ERROR: u32 = 0x9006;
/// TCP: endpoints `[handle]` -> `[0, local addr << 16 | port, remote addr << 16 | port,
/// state]`.
pub const MSG_NETS_TCP_INFO: u32 = 0x9007;
/// TCP: reserve a port `[addr, port (0: any), flags]` (flags bit 0 `SO_REUSEADDR`, 1
/// `SO_REUSEPORT`, 2 IPv4, 3 IPv6) -> `[handle, port]`.
pub const MSG_NETS_TCP_BIND: u32 = 0x9008;
/// TCP: release a reservation `[handle]`.
pub const MSG_NETS_TCP_UNBIND: u32 = 0x9009;
/// TCP: listen on a reservation `[bind handle, backlog]` -> `[listener handle]`.
pub const MSG_NETS_TCP_LISTEN: u32 = 0x900A;
/// TCP: change a listener's backlog `[handle, backlog]`.
pub const MSG_NETS_TCP_BACKLOG: u32 = 0x900B;
/// TCP: accept `[listener]` -> `[connection handle]` or `-EAGAIN`.
pub const MSG_NETS_TCP_ACCEPT: u32 = 0x900C;
/// TCP: stop listening `[listener]` (waiting connections are reset).
pub const MSG_NETS_TCP_UNLISTEN: u32 = 0x900D;
/// UDP: open `[port (0: any)]` -> `[handle]`.
pub const MSG_NETS_UDP_OPEN: u32 = 0x9010;
/// UDP: move to a port `[handle, port]`.
pub const MSG_NETS_UDP_REBIND: u32 = 0x9011;
/// UDP: its port `[handle]` -> `[port]`.
pub const MSG_NETS_UDP_PORT: u32 = 0x9012;
/// UDP: send `[handle, addr << 16 | port, offset, length]` -> `[length]`.
pub const MSG_NETS_UDP_SEND: u32 = 0x9013;
/// UDP: receive `[handle, offset, peek, capacity (0: the data area's end)]` -> `[length,
/// addr << 16 | port, arrival time (ns since 1970), bytes copied]` with the datagram (at
/// most `capacity` bytes of it) at the offset, or `-EAGAIN`.
pub const MSG_NETS_UDP_RECV: u32 = 0x9014;
/// UDP: close `[handle]`.
pub const MSG_NETS_UDP_CLOSE: u32 = 0x9015;
/// ICMP: open `[raw, IPv6]` -> `[handle]` (a ping socket unless raw).
pub const MSG_NETS_ICMP_OPEN: u32 = 0x9020;
/// ICMP: echo identifier `[handle]` -> `[identifier]`.
pub const MSG_NETS_ICMP_IDENT: u32 = 0x9021;
/// ICMP: set the echo identifier (`bind`) `[handle, identifier]`.
pub const MSG_NETS_ICMP_SET_IDENT: u32 = 0x9022;
/// ICMP: send `[handle, addr, offset, length]` -> `[length]`.
pub const MSG_NETS_ICMP_SEND: u32 = 0x9023;
/// ICMP: receive `[handle, offset, peek, capacity (0: the data area's end)]` -> `[length,
/// addr, arrival time, bytes copied]`, or `-EAGAIN`.
pub const MSG_NETS_ICMP_RECV: u32 = 0x9024;
/// ICMP: close `[handle]`.
pub const MSG_NETS_ICMP_CLOSE: u32 = 0x9025;
/// Tables `[kind, offset, capacity]` -> `[records]`, each [`NETS_LIST_RECORD`] bytes of
/// little-endian u64 words: kind 0 TCP connections `[handle, local addr << 16 | port,
/// remote addr << 16 | port, state, bytes queued to send, bytes unread]`; 1 listeners
/// `[handle, addr << 16 | port, waiting, backlog]`; 2 UDP sockets `[handle, port, bytes
/// queued]`; 3 the ARP cache `[addr, MAC]`.
pub const MSG_NETS_LIST: u32 = 0x9030;
/// Bytes per record of [`MSG_NETS_LIST`].
pub const NETS_LIST_RECORD: usize = 64;
/// Run DHCP again (deferred reply, a queued call): `[0, lease address]` once it is bound,
/// or an error. wave16 GN: `args[0]` the card's interface index (0: the first card without
/// an address, else the default route's card).
pub const MSG_NETS_DHCP: u32 = 0x9031;
/// Look a name up (DNS A record) `[offset, length]` (the name in the data area) (deferred
/// reply, a queued call) -> `[0, address]`.
pub const MSG_NETS_RESOLVE: u32 = 0x9032;
/// Close every handle made by the client with tag `[tag]` (wave 5: a restarted linux-server
/// clears what its predecessor left). wave8 GX2: `[tag, offset, count]` with `count != 0`
/// keeps the `count` u32 handles at data-area `offset` (a restarted lx-net's adopted ones).
pub const MSG_NETS_CLIENT_RESET: u32 = 0x9033;
/// The network server's reply.
pub const MSG_NETS_REPLY: u32 = 0x90FF;

/// Protocol label to query linear framebuffer hardware properties and dimensions.
///
/// Inline arguments:
/// - `args[0..3]`: Reserved (must be 0).
///
/// Reply ([`MSG_FB_REPLY`]):
/// - `args[0]`: Physical base address of the GOP linear framebuffer.
/// - `args[1]`: Packed `(width as u64) | ((height as u64) << 32)`.
/// - `args[2]`: Packed `(stride as u64) | ((if is_bgr { 1 } else { 0 }) << 32)`.
/// - `args[3]`: Total size of the framebuffer in bytes.
pub const MSG_FB_GET_INFO: u32 = 0x5001;

/// Protocol label to flush/flip an off-screen canvas to the hardware display.
///
/// Inline arguments:
/// - `args[0]`: Virtual address of the source pixel buffer (or 0 for current compositor canvas).
/// - `args[1]`: Packed `(dirty_x as u64) | ((dirty_y as u64) << 32)` damage rectangle origin.
/// - `args[2]`: Packed `(dirty_w as u64) | ((dirty_h as u64) << 32)` damage rectangle dimensions.
/// - `args[3]`: Flush flags (bit 0 = full frame sync, bit 1 = wait vsync).
pub const MSG_FB_FLUSH: u32 = 0x5002;

/// Protocol label to route reflected hardware input events (mouse / keyboard) to the display server.
///
/// Inline arguments:
/// - `args[0]`: Input event type:
///   - `1`: Mouse motion (`args[1]` = packed `(x as u64) | ((y as u64) << 32)`).
///   - `2`: Mouse button transition (`args[1]` = packed `(x as u64) | ((y as u64) << 32)`,
///     `args[2]` = bitmask with bit 0 = left pressed, bit 1 = left held, bit 2 = right pressed).
///   - `3`: Key character input (`args[1]` = Unicode code point, `args[2]` = modifier mask).
/// - `args[1..3]`: Event-specific payloads as defined above.
pub const MSG_FB_INPUT_EVENT: u32 = 0x5003;

/// Protocol label for display server operation reply.
///
/// Inline arguments:
/// - `args[0]`: Return status code (0 for success, negative for standard POSIX errno).
/// - `args[1..3]`: Operation-specific return payloads.
pub const MSG_FB_REPLY: u32 = 0x500F;

/// Protocol label for a supervisor heartbeat ping sent to a driver daemon.
///
/// Inline arguments:
/// - `args[0]`: Monotonically increasing sequence number.
/// - `args[1]`: Timestamp or PIT timer ticks at dispatch.
/// - `args[2..3]`: Reserved (must be 0).
pub const MSG_SUPERVISOR_PING: u32 = 0x6001;

/// Protocol label for a driver heartbeat pong response sent back to the supervisor.
///
/// Inline arguments:
/// - `args[0]`: Echoed sequence number from the matching [`MSG_SUPERVISOR_PING`].
/// - `args[1]`: Driver health bitmask (bit 0 = Healthy, bit 1 = Busy, bit 2 = Degraded).
/// - `args[2..3]`: Driver-specific operational telemetry.
pub const MSG_SUPERVISOR_PONG: u32 = 0x6002;

/// Protocol label to query driver status and telemetry from the supervisor.
///
/// Inline arguments:
/// - `args[0]`: Service index or identifier (or 0 for summary).
/// - `args[1..3]`: Reserved.
pub const MSG_SUPERVISOR_STATUS: u32 = 0x6003;

/// Protocol label to explicitly request reincarnation/restart of a service.
///
/// Inline arguments:
/// - `args[0]`: Service endpoint ID or numeric identifier.
/// - `args[1]`: Flags (bit 0 = force kill, bit 1 = preserve state).
/// - `args[2..3]`: Reserved.
pub const MSG_SUPERVISOR_RESTART: u32 = 0x6004;

/// Protocol label for supervisor operation reply.
///
/// Inline arguments:
/// - `args[0]`: Status code (0 for success, negative for standard POSIX errno).
/// - `args[1]`: New process ID (if restarted) or service count.
/// - `args[2..3]`: Reserved.
pub const MSG_SUPERVISOR_REPLY: u32 = 0x600F;




/// Well-known endpoint of the USB input driver (xHCI host controller, HID keyboards and
/// pointers) (0x25 = 37).
pub const ENDPOINT_INPUT_DEV: u32 = 0x25;

/// Protocol label to collect input from the USB driver: it services its controller's
/// events, then fills the service window with 8-byte records:
/// - `[1, scancode, 0...]`: one set-1 keyboard scancode byte (0xE0 prefixes are records too);
/// - `[2, buttons, dx lo, dx hi, dy lo, dy hi, wheel, 0]`: relative pointer motion (dy down,
///   wheel positive away from the user, buttons bit 0 left, 1 right, 2 middle);
/// - `[3, buttons, x lo, x hi, y lo, y hi, wheel, 0]`: absolute pointer, x and y 0..=0xFFFF.
///
/// Reply ([`MSG_INPUT_REPLY`]): `args[0]` status, `args[1]` record count, `args[2]` devices.
pub const MSG_INPUT_READ: u32 = 0x7001;

// wave12 GCK begin
/// `MSG_INPUT_READ` `args[0]`: this bit set means bits 0..2 are the keyboard lights' state
/// (Num Lock 1, Caps Lock 2, Scroll Lock 4, the boot keyboard's output report): the driver
/// sends a HID `SET_REPORT` to every keyboard whose lights show something else (a keyboard
/// plugged in later gets it at the next request). 0 (older kernels): lights untouched.
pub const INPUT_READ_LEDS: u64 = 0x100;
/// [`LX_OBJ_INPUT_CTL`] `a` = 1: set the keyboard lights to `b` (the
/// [`INPUT_READ_LEDS`] bit order; an `EV_LED` write on the keyboard's event device).
pub const INPUT_CTL_SET_LEDS: u64 = 1;
/// [`LX_OBJ_INPUT_CTL`] `a` = 2: the keyboard lights' state (`EVIOCGLED`).
pub const INPUT_CTL_GET_LEDS: u64 = 2;
// wave12 GCK end

/// Protocol label for the USB input driver's reply.
pub const MSG_INPUT_REPLY: u32 = 0x700F;

/// Well-known endpoint of the USB disks (USB mass storage: sticks, card readers, USB
/// hard disks) (0x27 = 39). Served by the USB driver (the process owning the xHCI
/// controller), which also serves [`ENDPOINT_INPUT_DEV`]: the two endpoints share one
/// call slot, so a call to either may find the driver busy with the other (`-EBUSY`; the
/// kernel's `ipc::service::call` waits and retries for this endpoint).
///
/// The block protocol of the disk drivers (`MSG_BLOCK_READ`, `_WRITE`, `_READV`, `_FLUSH`,
/// `_GET_SIZE`, 4 KiB blocks, data in this endpoint's own window), with `args[3]` the USB
/// disk number (0, 1, ... as [`MSG_BLOCK_LIST`] reports them; `-ENODEV` for none).
/// More replies: `-ENOMEDIUM` (-123: a card reader without a card), `-EROFS` (-30: a
/// write-protected medium).
pub const ENDPOINT_USB_DISK: u32 = 0x27;

/// Protocol label to describe the disks a multi-disk driver serves (the USB driver).
///
/// Reply ([`MSG_BLOCK_REPLY`]): `args[0]` status, `args[1]` the number of disks `n`,
/// `args[2]` a generation counter that changes whenever a disk is plugged in or out.
/// The window holds `n` records of [`BLOCK_LIST_RECORD`] bytes (little-endian):
/// - `0..4` disk number (`args[3]` of the other requests), `4..8` its generation (a new
///   disk under a reused number has a new one);
/// - `8..16` size in 4 KiB blocks (0: no medium), `16..20` sector size in bytes;
/// - `20` root port of the xHCI controller (1-based), `21` hubs between it and the root
///   port (its tier), `22` speed (xHCI protocol speed ID: 1 full, 2 low, 3 high, 4 Super-
///   Speed, 5 SuperSpeedPlus), `23` flags (bit 0 removable medium, bit 1 write-protected,
///   bit 2 medium present);
/// - `24..28` route string (hub port at each tier below the root port, 4 bits each,
///   tier 1 in bits 0..3; ports above 15 read 15);
/// - `28..30` USB vendor ID, `30..32` product ID;
/// - `32..72` model: SCSI INQUIRY vendor (8), space, product (16), space, revision (4),
///   space padded; `72..104` USB serial number string (ASCII, space padded);
/// - `104` USB interface number, `105` LUN; the rest is 0.
///
/// A UEFI device path of the disk reads `PciRoot(..)/Pci(<xHCI>)/USB(<root port - 1>, i)`
/// for a disk on a root port, `.../USB(<root port - 1>, 0)/USB(<tier 1 hub port - 1>,
/// i)` behind one hub, and so on: one USB node per tier, the root port and then each
/// route nibble minus one (UEFI numbers ports from 0), the last node carrying the
/// interface number `i`.
pub const MSG_BLOCK_LIST: u32 = 0x2006;

/// Bytes per disk record of [`MSG_BLOCK_LIST`].
pub const BLOCK_LIST_RECORD: usize = 128;

// w23-u begin
/// Protocol label (USB driver): "power off" a USB disk, what Linux does when udisks2 writes
/// `1` into the USB device's sysfs `remove` (Dolphin's eject, `udisksctl power-off`):
/// SYNCHRONIZE CACHE and START STOP UNIT (stop), then the device's port is disabled and the
/// device forgotten (the disk leaves the list as if unplugged; the stick comes back only when
/// it is plugged in again). `args[3]` the unit (`1 + disk`, with the disk's generation as in
/// the other requests). Reply ([`MSG_BLOCK_REPLY`]): `args[0]` 0 or a negative errno; a
/// driver without it answers `-ENOSYS`.
pub const MSG_BLOCK_EJECT: u32 = 0x2009;
// w23-u end

// wave15 GD begin: ATA command pass-through (diagnostics stick D1)
/// Protocol label for one ATA command sent to a disk as it is (SMART, IDENTIFY: the
/// diagnostics tools' `SG_IO` ATA PASS-THROUGH and `HDIO_DRIVE_CMD`). `args[3]` the unit
/// (as the other requests; the disk the unit names), `args[1]` the bytes the caller can take
/// (a multiple of 512, at most 64 KiB). The window holds the register set at byte 0
/// (16 bytes, `fs/atacmd.rs` `TaskFile`); data the command reads is put at byte 4096.
/// The driver checks the command against the allow list (`atacmd::allowed`: read-only and
/// status commands only) and answers `-EPERM` for any other.
///
/// Reply ([`MSG_BLOCK_REPLY`]): `args[0]` status (0; `-EIO` when the disk reported an
/// error, its registers still written; `-EPERM`, `-EINVAL`), `args[1]` bytes read. The
/// registers the command left are at window byte 16 (`atacmd::TaskOut`). A driver without
/// it answers `-ENOSYS` (-38).
pub const MSG_BLOCK_ATA: u32 = 0x2007;
// wave15 GD end

// wave15 GE begin: the NVMe driver (diagnostics stick D2)
/// Well-known endpoint of the NVMe disk driver (`userland/drivers/nvme-driver`, 0x36).
/// The block protocol of the other disk drivers (`MSG_BLOCK_READ`, `_WRITE`, `_READV`,
/// `_FLUSH`, `_GET_SIZE`; 4 KiB blocks; `args[3]` the unit: 0 the pool view, `1 + i` the
/// controller's active namespace `i` whole), plus [`MSG_BLOCK_NVME`]. One controller (the
/// first NVMe function on the PCI bus).
pub const ENDPOINT_NVME_DISK: u32 = 0x36;

/// Protocol label for one NVMe admin command (Identify, Get Log Page, Get Features: the
/// diagnostics tools' `NVME_IOCTL_ADMIN_CMD`). `args[1]` the bytes the caller can take (at
/// most 64 KiB), `args[3]` a unit of the driver (any: admin commands are the controller's).
/// The window holds the command at byte 0 (32 bytes, `fs/nvmecmd.rs` `AdminCmd`: opcode,
/// namespace, dwords 10..15); the driver builds the submission entry itself and checks the
/// command against the allow list (`nvmecmd::allowed`), answering `-EPERM` for any other.
/// Data the command reads is put at byte 4096.
///
/// Reply ([`MSG_BLOCK_REPLY`]): `args[0]` status (0; `-EIO` when the controller answered
/// with an error status, `-EPERM`, `-EINVAL`), `args[1]` bytes read, `args[2]` completion
/// dword 0, `args[3]` the NVMe status field (0 on success). The completion is also at
/// window byte 64 (`nvmecmd::AdminOut`).
pub const MSG_BLOCK_NVME: u32 = 0x2008;
// wave15 GE end
// wave16 GN begin: the USB device protocol (step U1 of docs/wifi-plan.md) and the USB
// network class driver (step D1)
/// Well-known endpoint of the USB device protocol (`MSG_USBDEV_*`, 0x37): drivers in other
/// processes use USB devices that usb-driver has no driver of its own for (network
/// adapters, later Wi-Fi). Served by usb-driver next to [`ENDPOINT_INPUT_DEV`] (one call
/// slot). Only clients the supervisor allowed (`service::allow_client`) may call it; the
/// kernel refuses the others (`-EPERM`) and writes the caller's endpoint into bits 32..63 of
/// `args[3]` ([`USBDEV_CALLER_SHIFT`]), so usb-driver knows who owns a claim. Data travels
/// in this endpoint's window at the offsets the requests name. Every reply is
/// [`MSG_USBDEV_REPLY`], `args[0]` a result or a negative errno.
pub const ENDPOINT_USB_DEV: u32 = 0x37;
/// Where the kernel puts the calling service's endpoint in `args[3]` of a `MSG_USBDEV_*`.
pub const USBDEV_CALLER_SHIFT: u32 = 32;
/// The devices `[offset, capacity]` -> count (all of them; at most `capacity` records of
/// [`USBDEV_RECORD`] bytes written): `handle u32, vendor u16, product u16, class u8, subclass
/// u8, protocol u8, speed u8, root port u8, tier u8, configurations u8, flags u8
/// ([`USBDEV_F_INTERNAL`], [`USBDEV_F_CLAIMED`]), route u32, configuration value u8 (0: not
/// configured), pad[3], bcdDevice u16, pad[2], claim owner u32 (endpoint), pad to 32`.
pub const MSG_USBDEV_LIST: u32 = 0xB101;
/// Bytes per [`MSG_USBDEV_LIST`] record.
pub const USBDEV_RECORD: usize = 32;
/// [`MSG_USBDEV_LIST`] flag: usb-driver drives this device itself (hub, HID, disk): not
/// claimable.
pub const USBDEV_F_INTERNAL: u8 = 1;
/// [`MSG_USBDEV_LIST`] flag: an interface of it is claimed (w24-t: every interface with bulk
/// or interrupt endpoints is, when its functions are known: a composite device such as the
/// RTL8821CU, Bluetooth and Wi-Fi, stays open to the driver of its other half).
pub const USBDEV_F_CLAIMED: u8 = 2;
/// Hot-plug events after sequence number `[after, offset, capacity]` -> `[count, last
/// sequence, driver epoch, events lost]`; records of [`USBDEV_EVENT_RECORD`] bytes: `seq u32,
/// kind u32 ([`USBDEV_EV_ADD`], [`USBDEV_EV_REMOVE`]), handle u32, vendor u16, product u16`.
/// The epoch changes when usb-driver restarts (its handles and sequence numbers start anew).
pub const MSG_USBDEV_EVENTS: u32 = 0xB102;
/// Bytes per [`MSG_USBDEV_EVENTS`] record.
pub const USBDEV_EVENT_RECORD: usize = 16;
/// Event kind: a device was set up.
pub const USBDEV_EV_ADD: u32 = 1;
/// Event kind: a device went away (its claims went with it).
pub const USBDEV_EV_REMOVE: u32 = 2;
/// A descriptor of device `[handle, type << 8 | index, offset]` (`GET_DESCRIPTOR`: the device
/// descriptor, a whole configuration (w30-u: up to `wTotalLength`, 64 KiB; it was cut at
/// 4096 bytes), a string in language 0x0409) -> bytes written.
pub const MSG_USBDEV_DESCRIPTOR: u32 = 0xB103;
/// Claims interface `[handle, configuration value, interface | alternate << 8]`: the first
/// claim of a device selects the configuration (`SET_CONFIGURATION`); the interface's
/// endpoints in that alternate setting are set up on the controller (`SET_INTERFACE` when the
/// interface has alternates). `-EBUSY`: claimed by another client, or the device is in
/// another configuration; `-EPERM`: usb-driver drives the device itself; `-ENODEV`: no such
/// handle (unplugged). A client claiming its own interface again starts it afresh.
pub const MSG_USBDEV_CLAIM: u32 = 0xB104;
/// Releases interface `[handle, interface]` (or every claim of the caller with `handle` 0).
pub const MSG_USBDEV_RELEASE: u32 = 0xB105;
/// A control transfer on device `[handle, setup packet (8 bytes, little-endian u64), data
/// offset]` -> bytes moved (IN data written at the offset, OUT data read from it; at most
/// 4096). Only on a device with a claimed interface; `SET_ADDRESS`, `SET_CONFIGURATION` and
/// requests to another client's interface or endpoint are refused (`-EPERM`).
/// w20-w: the low 32 bits of `args[3]` are the timeout in ms (0: 2000, the most; a register
/// bus gives up fast); the kernel stamps the caller into the high half
/// ([`USBDEV_CALLER_SHIFT`]). See [`usbdev_control_timeout_ms`].
pub const MSG_USBDEV_CONTROL: u32 = 0xB106;
/// w20-w: the timeout of a [`MSG_USBDEV_CONTROL`] from its stamped `args[3]`: the low 32
/// bits (the caller's endpoint above them is ignored), 0 meaning 2000 ms, at most 2000 ms.
pub const fn usbdev_control_timeout_ms(arg3: u64) -> u64 {
    let ms = arg3 & 0xFFFF_FFFF;
    if ms == 0 || ms > 2000 {
        2000
    } else {
        ms
    }
}
/// Bulk OUT transfers `[handle, endpoint address, count]`: the window holds `count` entries
/// at 0, each `u32 length` then the bytes, the next entry at the next multiple of 4; at most
/// [`USBDEV_OUT_MAX`] bytes each. -> transfers accepted (queued on the controller; fewer
/// than `count` when its queue is full: send the rest later). Completions are counted in
/// [`MSG_USBDEV_POLL`].
pub const MSG_USBDEV_BULK_OUT: u32 = 0xB107;
/// Largest bulk OUT transfer.
pub const USBDEV_OUT_MAX: usize = 16384;
/// Starts a queue of IN transfers on a bulk or interrupt IN endpoint `[handle, endpoint
/// address, size | depth << 32]`: `depth` (at most 16) transfers of `size` bytes (at most
/// [`USBDEV_IN_MAX`]) are kept queued; finished ones come out through [`MSG_USBDEV_POLL`] and
/// are queued again.
pub const MSG_USBDEV_IN_START: u32 = 0xB108;
/// Largest IN transfer of an IN queue.
pub const USBDEV_IN_MAX: usize = 32768;
/// Finished IN transfers of the caller's claims `[offset, capacity]` -> `[records, bytes,
/// event sequence, OUT transfers finished since the last poll]`: records at the offset,
/// each `handle u32, endpoint u8, status u8 (0 done, 1 error, 2 stall), pad u16, length u32`
/// then the bytes, the next at the next multiple of 4. Also runs usb-driver's housekeeping
/// (plugged and unplugged devices). `args[3]` of the reply's low half also counts OUT
/// transfers that failed (bits 32..63).
pub const MSG_USBDEV_POLL: u32 = 0xB109;
/// The protocol's reply.
pub const MSG_USBDEV_REPLY: u32 = 0xB1FF;
// w27-f begin: one part of the window per client
/// Bytes of the window each client of the USB device protocol has to itself
/// ([`usbdev_region`]). The window is one shared mapping and the clients write their requests
/// into it before they call, and read the answers after: with one part for all of them, the
/// Wi-Fi driver's register transfers and received frames overwrote the Bluetooth service's
/// HCI commands and descriptors in between (the RTL8821CU's two halves, NUC 2026-12-25).
/// Every offset of a `MSG_USBDEV_*` request is within the caller's part, which usb-driver
/// picks by the caller's stamped endpoint.
pub const USBDEV_REGION: usize = 64 * 1024;
/// Where in the window client `caller`'s part starts: the USB network driver, the Wi-Fi
/// driver, the Bluetooth service and the printer driver have one each (any other client
/// shares the last one).
pub const fn usbdev_region(caller: u32) -> usize {
    let i = match caller {
        ENDPOINT_USB_NET => 0,
        ENDPOINT_WIFI => 1,
        ENDPOINT_BT => 2,
        // w28-s: the kernel's usbfs and the sound service (USB audio) have one each too
        ENDPOINT_USBFS => 4,
        ENDPOINT_LX_SOUND => 5,
        // w30-u: the video service (USB cameras)
        ENDPOINT_LX_VIDEO => 6,
        _ => 3,
    };
    i * USBDEV_REGION
}
// w27-f end
// w28-s begin: transfers one at a time (usbfs URBs, isochronous streams: docs/usbfs.md)
/// w28-s: pages of [`ENDPOINT_USB_DEV`]'s window (512 KiB: eight [`USBDEV_REGION`] parts;
/// the other services' windows stay at 256 KiB).
pub const USBDEV_WINDOW_PAGES: u64 = 128;
/// The caller the kernel's usbfs (`compat/linux/usbdevfs.rs`, `/dev/bus/usb/BBB/DDD` of Linux
/// programs) is stamped as in `MSG_USBDEV_*` requests: no service has this endpoint, the
/// kernel alone stamps it ([`USBDEV_CALLER_SHIFT`]).
pub const ENDPOINT_USBFS: u32 = 0x7E;
/// Queues one transfer on a claimed bulk, interrupt or isochronous endpoint `[handle | endpoint
/// address << 32 | kind << 40 (1 isochronous, 2 bulk, 3 interrupt) | flags << 48
/// ([`USBDEV_XF_ZERO`]), tag | length << 32, offset | packets << 32]`: OUT data at the
/// offset of the caller's part of the window; an isochronous transfer has `packets` (at most
/// [`USBDEV_ISO_PACKETS`]) `u32` packet lengths there first, the data after them (the next
/// multiple of 4). At most [`USBDEV_XFER_MAX`] bytes. -> 0, `-EAGAIN` (no room now: the
/// endpoint has [`USBDEV_XFER_SLOTS`] transfers in flight, or its ring is full; ask again after
/// a reap), or an error. The tag is the caller's name for it in [`MSG_USBDEV_REAP`].
pub const MSG_USBDEV_XFER: u32 = 0xB10A;
/// Finished transfers of the caller `[offset, capacity]` -> `[records, bytes, more]`: each
/// record [`USBDEV_XFER_HEADER`] bytes (`tag u32, status i32 (0 or a negative errno), actual
/// u32, packets u16, endpoint u8, kind u8`), `packets` times `actual u32, status i32`, then the
/// IN data (bulk and interrupt: `actual` bytes; isochronous: the whole length, each packet at
/// its place), the next record at the next multiple of 4. `more` is 1 when finished transfers
/// did not fit. Also recovers halted endpoints (as [`MSG_USBDEV_POLL`]).
pub const MSG_USBDEV_REAP: u32 = 0xB10B;
/// Cancels transfer `[handle, tag]`: it is reaped with `-ECONNRESET` (`-ENOENT`: no such
/// transfer in flight).
pub const MSG_USBDEV_CANCEL: u32 = 0xB10C;
/// Clears endpoint `[handle, address | host_only << 8]`: its transfers in flight end
/// (`-ECONNRESET`), the controller's data toggle (sequence) is reset and, unless `host_only`
/// (`USBDEVFS_RESETEP`), the device's halt is cleared (`CLEAR_FEATURE(ENDPOINT_HALT)`).
pub const MSG_USBDEV_CLEAR_HALT: u32 = 0xB10D;
/// The claims of device `[handle, offset]` -> count; records of 8 bytes at the offset:
/// `interface u8, alternate u8, flags u8 (1: usb-driver drives the device itself), pad u8,
/// owner u32 (endpoint)`. For a device usb-driver drives itself, its interfaces (owner 0).
pub const MSG_USBDEV_CLAIMS: u32 = 0xB10E;
/// [`MSG_USBDEV_XFER`] flag: an OUT transfer that fills its last packet is followed by a
/// zero-length packet (`USBDEVFS_URB_ZERO_PACKET`).
pub const USBDEV_XF_ZERO: u64 = 1;
/// Largest transfer of [`MSG_USBDEV_XFER`] (the kernel splits larger URBs).
pub const USBDEV_XFER_MAX: usize = 32768;
/// Most packets of one isochronous transfer.
pub const USBDEV_ISO_PACKETS: usize = 32;
/// Transfers one endpoint may have in flight (finished and not reaped included).
pub const USBDEV_XFER_SLOTS: usize = 8;
/// Bytes of a [`MSG_USBDEV_REAP`] record's header.
pub const USBDEV_XFER_HEADER: usize = 16;
/// usb-driver's doorbell bit: transfers of [`MSG_USBDEV_XFER`] finished (the kernel wakes the
/// usbfs waiters and notifies the sound service, [`NOTIFY_USB_XFER`]).
pub const USBDEV_SIGNAL_URB: u64 = 4;
/// usb-driver's doorbell bit: a device came or went (the kernel rewrites `/sys/bus/usb` and
/// `/dev/bus/usb` and announces it).
pub const USBDEV_SIGNAL_PLUG: u64 = 8;
/// Notification bit for the sound service: transfers it queued on usb-driver finished.
pub const NOTIFY_USB_XFER: u64 = 1 << 20;
/// Notification bit for the sound service (review 1, A4): a USB device came or went (or
/// usb-driver restarted): card 1's device is looked at again.
pub const NOTIFY_USB_PLUG: u64 = 1 << 21;
// w28-s end
// w30-u begin: the video service (USB webcams as `/dev/video0`, docs/uvc.md)
/// Endpoint of video-server (`userland/drivers/video-server`): the V4L2 devices (character
/// major 81), a Linux service ([`LXS_VIDEO`]) and a client of usb-driver's device protocol
/// (its part 6 of the window). The kernel passes usb-driver's doorbell on to it as to the
/// sound service ([`NOTIFY_USB_XFER`], [`NOTIFY_USB_PLUG`]).
pub const ENDPOINT_LX_VIDEO: u32 = 0x3F;
/// The kind of video-server's objects (`/dev/videoN` files).
pub const LX_OBJ_KIND_V4L2: u32 = 90;
// w30-u end

/// Well-known endpoint of the USB network class driver (`usbnet-driver`, 0x38): CDC-ECM,
/// CDC-NCM and RNDIS adapters (USB Ethernet, phone tethering) as net-server's `usb0`. It
/// speaks the network driver protocol of [`ENDPOINT_NET_DEV`] (`MSG_NET_GET_MAC`,
/// `MSG_NET_GET_STATUS`, `MSG_NET_RECEIVE`, `MSG_NET_TRANSMIT_BATCH`) with frames in its
/// window. `MSG_NET_GET_STATUS` `args[2]` (and `MSG_NET_RECEIVE`'s reply `args[2]`) is its
/// status word: bit 0 an adapter is there, bits 8..15 its protocol (1 ECM, 2 NCM, 3 RNDIS),
/// bits 16..31 a count of state changes (adapter, link: a batch with another word makes
/// net-server ask for the status), bits 32..63 the adapter's generation (another adapter, or
/// the same after usb-driver restarted; the same after a restart of usbnet-driver). It rings its doorbell
/// (`SYS_SVC_SIGNAL`) when frames arrived or the adapter came, went or changed its link;
/// the kernel hook passes that on to net-server as [`NOTIFY_NIC2`].
pub const ENDPOINT_USB_NET: u32 = 0x38;
/// Notification bit for net-server: the USB network driver has frames or news for it.
pub const NOTIFY_NIC2: u64 = 32;
/// net-server's doorbell bit (`SYS_SVC_SIGNAL` argument): its interfaces changed (a card came
/// or went, a link, an address); the kernel hook tells lx-net (routing netlink notifications).
pub const NETS_SIGNAL_IFACE: u64 = 2;
/// net-server's interface index of the USB network card (`usb0`; `eth0` is 2).
pub const NETS_USB0_INDEX: u32 = 3;
// wave16 GN end
// w20-w begin: the Wi-Fi driver (step W1 of docs/wifi-plan.md: RTL8821CU, receive only)
/// Well-known endpoint of the Wi-Fi driver (`wifi-rtw88`, 0x39): the RTL8821CU USB adapters
/// (rtw88's `rtw8821cu` device list, [`RTW8821CU_IDS`]). A client of the USB device protocol
/// ([`ENDPOINT_USB_DEV`]); started by the supervisor when usb-driver reports such a device
/// ([`USBDEV_SIGNAL_WIFI`]). Requests (`MSG_WIFI_*`) answer [`MSG_WIFI_REPLY`] with text in
/// this endpoint's window.
pub const ENDPOINT_WIFI: u32 = 0x39;
/// The adapter's state as text `[]` -> `[0, bytes, state, 0]` (state: [`WIFI_STATE_NONE`]...).
pub const MSG_WIFI_STATUS: u32 = 0xB201;
/// Starts a scan of the world domain's channels (receive only) `[]` -> `[0, milliseconds
/// it takes, 0, 0]`; `-ENODEV` without an adapter, `-EAGAIN` while it is being set up.
pub const MSG_WIFI_SCAN: u32 = 0xB202;
/// The last scan's networks as text `[]` -> `[0, bytes, 1 while a scan runs, 0]`.
pub const MSG_WIFI_RESULTS: u32 = 0xB203;
/// The Wi-Fi protocol's reply (`args[0]` 0 or a negative errno).
pub const MSG_WIFI_REPLY: u32 = 0xB2FF;
/// Wi-Fi driver state: no adapter.
pub const WIFI_STATE_NONE: u64 = 0;
/// Wi-Fi driver state: the adapter is being set up.
pub const WIFI_STATE_SETUP: u64 = 1;
/// Wi-Fi driver state: the adapter is ready (it scans).
pub const WIFI_STATE_READY: u64 = 2;
/// Wi-Fi driver state: the adapter's set-up failed.
pub const WIFI_STATE_FAILED: u64 = 3;
/// usb-driver's doorbell bit on [`ENDPOINT_USB_DEV`] (`SYS_SVC_SIGNAL`): a device of
/// [`RTW8821CU_IDS`] was set up (the kernel hook starts the Wi-Fi driver).
pub const USBDEV_SIGNAL_WIFI: u64 = 1;
/// The RTL8821CU's USB IDs (vendor, product), as Linux rtw88's `rtw_8821cu_id_table`
/// (each with a vendor-specific ff/ff/ff interface). 0bda:c820 is TP-Link's Archer T2UB Nano.
pub const RTW8821CU_IDS: &[(u16, u16)] = &[
    (0x0bda, 0x2006),
    (0x0bda, 0x8731),
    (0x0bda, 0x8811),
    (0x0bda, 0xb820),
    (0x0bda, 0xb82b),
    (0x0bda, 0xc80c),
    (0x0bda, 0xc811),
    (0x0bda, 0xc820),
    (0x0bda, 0xc821),
    (0x0bda, 0xc82a),
    (0x0bda, 0xc82b),
    (0x2001, 0x331d),
    (0x7392, 0xc811),
    (0x7392, 0xd811),
    (0x2c4e, 0x0105),
];
/// Native system call `SYS_FIRMWARE(name, buf, cap)` (the Wi-Fi driver only): reads
/// firmware file `name` (a NUL-terminated path below `lib/firmware`, e.g.
/// `rtw88/rtw8821c_fw.bin`; letters, digits, `_-.` and one `/`) from the pool's Ubuntu root,
/// or the same name with `.zst` (Ubuntu's compressed copies), into `buf` -> its size (bytes
/// written: at most `cap`; a larger size means the buffer was too small). `-ENOENT` when
/// neither exists, `-EAGAIN` before the file server runs, `-EPERM` for any other caller.
/// The driver checks the file (a SHA-256 allow list).
pub const SYS_FIRMWARE: u64 = 75;
// w20-w end
// w21-w begin: Wi-Fi step W2 (802.11 station: open networks, wlan0 in net-server)
/// [`SYS_FIRMWARE`]'s name for the Wi-Fi settings file `/etc/hydra/wifi.conf` of the pool's
/// Ubuntu root (at most [`WIFI_CONF_MAX`] bytes; lines `ssid=NAME`: the open network the
/// driver joins by itself while it is not told otherwise; w22-f: `psk=` its passphrase,
/// taken only from a file of root's that nobody else may read: bit 32 of the answer says so; bits 33..35 say why not: 1 owner, 2 mode, 3 symbolic link (not read), 4 a directory on the way not root-only writable).
pub const WIFI_CONF_NAME: &str = "@wifi.conf";
/// Largest Wi-Fi settings file read.
pub const WIFI_CONF_MAX: usize = 4096;
/// Joins an open network `[ssid length]`, the SSID (1..=32 bytes) at the start of the
/// endpoint's window -> `[0, milliseconds the scan before it takes (0: none needed), 0, 0]`;
/// joining goes on in the background (`MSG_WIFI_STATUS`'s state: [`WIFI_STATE_CONNECTING`],
/// then [`WIFI_STATE_CONNECTED`], or back to [`WIFI_STATE_READY`] with the reason in the
/// text). `-ENODEV` without an adapter, `-EAGAIN` while it is being set up, `-EINVAL` for a
/// bad SSID. w22-f: `args[1]` > 0: a passphrase of that length (8..=63 characters, or 64 hex
/// digits) follows the SSID in the window (the driver keeps its PMK and wipes the window's
/// copy); `-EKEYREJECTED` (129) if it cannot be one.
pub const MSG_WIFI_CONNECT: u32 = 0xB204;
/// Leaves the network (deauthentication) and stops joining by itself `[]` -> `[0, ..]`.
pub const MSG_WIFI_DISCONNECT: u32 = 0xB205;
/// Wi-Fi driver state: joining a network (scan, authentication, association).
pub const WIFI_STATE_CONNECTING: u64 = 4;
/// Wi-Fi driver state: associated with a network (`wlan0` has a carrier; w22-f: for WPA2
/// once the 4-way handshake installed the keys).
pub const WIFI_STATE_CONNECTED: u64 = 5;
/// w22-f: Wi-Fi driver state: the wanted network is secured (WPA2-PSK) and the driver has no
/// passphrase for it (or the access point refused the last one): `MSG_WIFI_CONNECT` again
/// with the passphrase.
pub const WIFI_STATE_NEED_KEY: u64 = 6;
/// Well-known endpoint of the Wi-Fi driver's network card (0x3A, served by the Wi-Fi driver
/// next to [`ENDPOINT_WIFI`]): net-server's `wlan0`. It speaks the network driver protocol
/// of [`ENDPOINT_USB_NET`] (`MSG_NET_GET_MAC`, `MSG_NET_GET_STATUS`, `MSG_NET_RECEIVE`,
/// `MSG_NET_TRANSMIT_BATCH`, Ethernet frames in this endpoint's window) with the same
/// status word: bit 0 an adapter is ready, bits 16..31 a count of state changes, bits
/// 32..63 a generation that moves with each association (a new network gets a new lease).
/// `MSG_NET_GET_STATUS` `args[1]` is 1 while associated. The driver rings this endpoint's
/// doorbell (`SYS_SVC_SIGNAL`) when it has frames or news; the kernel hook passes that on to
/// net-server as [`NOTIFY_NIC3`].
pub const ENDPOINT_WIFI_NET: u32 = 0x3A;
/// Notification bit for net-server: the Wi-Fi driver has frames or news for it.
pub const NOTIFY_NIC3: u64 = 64;
/// net-server's interface index of the Wi-Fi card (`wlan0`).
pub const NETS_WLAN0_INDEX: u32 = 4;
// w21-w end
// w23-n begin: Wi-Fi step W5 (the NetworkManager stand-in's control path, docs/wifi-plan.md 13)
/// The driver's state for programs, as `key=value` lines (SSIDs in hex; never a key or a
/// passphrase) `[]` -> `[0, bytes, state, 0]`. See `wifi-rtw88/src/ctl.rs`.
pub const MSG_WIFI_INFO: u32 = 0xB206;
/// The last scan's networks for programs, one `bss ...` line each (`wifi-rtw88/src/ctl.rs`)
/// `[]` -> `[0, bytes, 1 while a scan runs, 0]`.
pub const MSG_WIFI_LIST: u32 = 0xB207;
// w23-n end
// w24-t begin: Bluetooth step 1 (docs/bluetooth-plan.md): the Bluetooth service `bt-hci`
/// Well-known endpoint of the Bluetooth service (`userland/drivers/bt-hci`, 0x3B): the USB
/// Bluetooth controllers (interface class e0/01/01; Realtek ones get their firmware patch),
/// the host stack (HCI core, the management protocol of Linux's `HCI_CHANNEL_CONTROL`,
/// L2CAP signalling) and the sockets' far ends. A client of [`ENDPOINT_USB_DEV`]; started by
/// the supervisor when usb-driver reports such an interface ([`USBDEV_SIGNAL_BT`]), or at boot
/// with the boot word `bt` / fw_cfg `opt/hydra/bt` (`btfake`, `opt/hydra/btfake`: its fake
/// controller for tests). Its clients are lx-net (the `AF_BLUETOOTH` sockets) and the kernel
/// (`/dev/rfkill`, the shell's `bt`). Requests `MSG_BT_*` answer [`MSG_BT_REPLY`] (`args[0]` a
/// result or a negative errno; `args[3]` the socket's readiness bits where a socket is named:
/// [`BT_POLL_IN`]...). It rings its doorbell (`SYS_SVC_SIGNAL`) with [`BT_SIGNAL_SOCKETS`] when
/// a socket's readiness changed and [`BT_SIGNAL_RFKILL`] when the adapter came, went or its
/// rfkill state changed; the kernel hook passes the first on to lx-net as [`NOTIFY_LX_BT`].
pub const ENDPOINT_BT: u32 = 0x3B;
/// usb-driver's doorbell bit on [`ENDPOINT_USB_DEV`]: a device with a Bluetooth HCI interface
/// (class e0/01/01) was set up (the kernel hook starts the Bluetooth service).
pub const USBDEV_SIGNAL_BT: u64 = 2;
/// The Bluetooth service's doorbell bit: some socket's readiness changed ([`MSG_BT_PENDING`]).
pub const BT_SIGNAL_SOCKETS: u64 = 1;
/// The Bluetooth service's doorbell bit: the adapter or its rfkill state changed.
pub const BT_SIGNAL_RFKILL: u64 = 2;
/// Notification bit for lx-net: the Bluetooth service has news for its sockets.
pub const NOTIFY_LX_BT: u64 = 128;
/// The service's state as text `[]` -> `[0, bytes, adapter ready, offset]` (the text at that
/// offset of the window: its second half, which the socket requests do not use).
pub const MSG_BT_STATUS: u32 = 0xB301;
/// Opens a socket's far end `[kind, dev | channel << 16, flags, caller]` -> `[0, socket id,
/// 0, readiness]`. kind [`BT_K_HCI`] (`dev` 0xFFFF: none; channel: Linux's `HCI_CHANNEL_*`)
/// or [`BT_K_L2CAP`]; flags [`BT_F_ADMIN`] (the caller has `CAP_NET_ADMIN`), [`BT_F_RAW`]
/// (`CAP_NET_RAW`); caller: the process (for logs). `-ENODEV`: no such adapter, `-EBUSY`:
/// the user channel of an adapter in use, `-EPERM`: a channel the flags do not allow.
/// `args[2]` of the reply: the service instance's nonce (another after a restart: the old
/// socket ids are dead).
pub const MSG_BT_OPEN: u32 = 0xB302;
/// Closes socket `[id]`.
pub const MSG_BT_CLOSE: u32 = 0xB303;
/// Sends `[id, bytes]` bytes at the start of the window (one packet / mgmt command / L2CAP
/// SDU) -> `[bytes taken, 0, 0, readiness]`; `-EAGAIN` when its queue is full.
pub const MSG_BT_SEND: u32 = 0xB304;
/// Receives `[id, capacity, peek]` the next packet into the window -> `[bytes copied, its
/// whole length, packet flags, readiness]`; `-EAGAIN` when none waits (a failed connection:
/// its error).
pub const MSG_BT_RECV: u32 = 0xB305;
/// The sockets whose readiness changed since the last call `[capacity]` -> `[count, nonce, 0,
/// 0]`, records of `id u32, readiness u32` at the start of the window.
pub const MSG_BT_PENDING: u32 = 0xB306;
/// A control operation on socket `[id, op, argument]` with its structure in the window
/// (`BT_OP_*`: ioctls, options, the L2CAP calls) -> `[result, bytes written, 0, readiness]`.
pub const MSG_BT_CTL: u32 = 0xB307;
/// rfkill `[op, value]`: op 0 reads, 1 sets the soft block to `value` -> `[0, present | soft
/// << 1 | powered << 3, index, the adapter's address (6 bytes, little-endian)]`. The doorbell's
/// [`BT_SIGNAL_RFKILL`] carries the state in bits 8..15 too: bit 15 valid, 8 an adapter is
/// there, 9 soft blocked, 10 powered (`/dev/rfkill` takes it from there).
pub const MSG_BT_RFKILL: u32 = 0xB308;
/// The Bluetooth protocol's reply.
pub const MSG_BT_REPLY: u32 = 0xB3FF;
/// Socket kind: an HCI socket (`BTPROTO_HCI`).
pub const BT_K_HCI: u64 = 1;
/// Socket kind: an L2CAP socket (`BTPROTO_L2CAP`; argument bits 16..23 its type).
pub const BT_K_L2CAP: u64 = 2;
// w25-t begin
/// Socket kind: an RFCOMM socket (`BTPROTO_RFCOMM`, stream; Bluetooth step 2, group 25-T).
pub const BT_K_RFCOMM: u64 = 3;
// w25-t end
/// [`MSG_BT_OPEN`] flag: the caller has `CAP_NET_ADMIN`.
pub const BT_F_ADMIN: u64 = 1;
/// [`MSG_BT_OPEN`] flag: the caller has `CAP_NET_RAW`.
pub const BT_F_RAW: u64 = 2;
/// Readiness bits (as `poll`'s): data to read.
pub const BT_POLL_IN: u64 = 1;
/// Readiness: room to send.
pub const BT_POLL_OUT: u64 = 4;
/// Readiness: an error is pending (`SO_ERROR`).
pub const BT_POLL_ERR: u64 = 8;
/// Readiness: the far end went (the adapter, the connection).
pub const BT_POLL_HUP: u64 = 16;
/// [`MSG_BT_CTL`]: the adapters (`HCIGETDEVLIST`): window `u16 count` then `u16 id, u32 flags`
/// each (Linux's `struct hci_dev_req`) for at most `argument` of them.
pub const BT_OP_DEVLIST: u64 = 1;
/// [`MSG_BT_CTL`]: adapter `argument`'s `struct hci_dev_info` (92 bytes) into the window.
pub const BT_OP_DEVINFO: u64 = 2;
/// [`MSG_BT_CTL`]: `HCIDEVUP` (power on) of adapter `argument`.
pub const BT_OP_DEVUP: u64 = 3;
/// [`MSG_BT_CTL`]: `HCIDEVDOWN` of adapter `argument`.
pub const BT_OP_DEVDOWN: u64 = 4;
/// [`MSG_BT_CTL`]: L2CAP bind; window: Linux's `struct sockaddr_l2` (14 bytes).
pub const BT_OP_L2_BIND: u64 = 16;
/// [`MSG_BT_CTL`]: L2CAP listen (backlog `argument`).
pub const BT_OP_L2_LISTEN: u64 = 17;
/// [`MSG_BT_CTL`]: L2CAP connect to the `struct sockaddr_l2` in the window (it goes on in
/// the background: readiness OUT when connected, ERR when it failed).
pub const BT_OP_L2_CONNECT: u64 = 18;
/// [`MSG_BT_CTL`]: takes a connection a listening socket accepted -> `[new socket id, ..]`
/// with the peer's `struct sockaddr_l2` in the window; `-EAGAIN` when none waits.
pub const BT_OP_L2_ACCEPT: u64 = 19;
/// [`MSG_BT_CTL`]: the socket's own (`argument` 0) or peer's (1) `struct sockaddr_l2`.
pub const BT_OP_L2_NAME: u64 = 20;
/// [`MSG_BT_CTL`]: the pending error (`SO_ERROR`, cleared) -> `[0, 0, errno, ..]` in `args[2]`.
pub const BT_OP_ERROR: u64 = 21;
/// [`MSG_BT_CTL`]: L2CAP options `argument`: 0 reads `imtu u16, omtu u16, security u8, mode
/// u8` into the window, 1 sets them from it.
pub const BT_OP_L2_OPTS: u64 = 22;
/// [`MSG_BT_CTL`]: shutdown.
pub const BT_OP_SHUTDOWN: u64 = 23;
/// [`MSG_BT_CTL`]: HCI socket filter (`HCI_FILTER`, 16 bytes in the window; `argument` 1
/// sets it, 0 reads it).
pub const BT_OP_HCI_FILTER: u64 = 24;
/// [`SYS_FIRMWARE`]: the Bluetooth service may read firmware too (`rtl_bt/...`).
pub const BT_FIRMWARE_DIR: &str = "rtl_bt/";
/// lx-net object kind: an `AF_BLUETOOTH` socket.
pub const LX_OBJ_KIND_BT: u32 = 77;
// w24-t end
// w25-w begin: Wi-Fi step W6 (regulatory domain, docs/wifi-plan.md 15)
/// The country for the Wi-Fi regulatory rules from the system (hydra-nm reads
/// `/etc/default/crda`): `[letter0 | letter1 << 8, 0, 0, 0]` -> `[0, 0, 0, 0]`; "00" the world
/// domain. `country=` in `/etc/hydra/wifi.conf` takes precedence (then `EBUSY`); an unknown
/// code `EINVAL`.
pub const MSG_WIFI_COUNTRY: u32 = 0xB208;
// w25-w end
// w26-p begin: sleep (suspend to RAM, ACPI S3; docs/sleep-power.md). The kernel's sleep
// task (`arch::sleep`) talks to each hardware driver on its endpoint.
/// Kernel -> hardware driver: stop the device for a sleep: no DMA in flight, its rings and
/// interrupts off (a disk's write cache flushed first). Answer [`MSG_POWER_REPLY`] `[0]`, or
/// `[-errno]` to refuse (the sleep is given up). `args[0]`: 1 = the test switch (`fail=NAME`):
/// refuse without touching the device; 2 = the cache flush fails (`flushfail=`); 3 = w28-f
/// `rxdead=`: a network driver leaves its receive path dead after the wake (its watchdog's
/// test). w28-f: a network driver answers other requests that come while the machine is
/// still suspending at once, without its device (no link, no frames, `EAGAIN` to send). A request that comes while the driver is suspended
/// waits for the hardware ([`SYS_POWER`] [`POWER_OP_WAIT`]) and brings the device up first.
pub const MSG_POWER_SUSPEND: u32 = 0x6A01;
/// Kernel -> hardware driver, after the wake (the PCI configuration is back; the device may
/// have lost every register): bring the device up again. Answer [`MSG_POWER_REPLY`] `[0]`
/// (also when it is up already) or `[-errno]` (the kernel then restarts the driver).
pub const MSG_POWER_RESUME: u32 = 0x6A02;
/// A driver's answer to [`MSG_POWER_SUSPEND`] / [`MSG_POWER_RESUME`]: `[status]`.
pub const MSG_POWER_REPLY: u32 = 0x6A0F;
/// Native system call `SYS_POWER(op)` (88; drivers): the sleep's phase.
pub const SYS_POWER: u64 = 88;
/// [`SYS_POWER`]: the phase now, `phase | sleeps << 8` (completed sleeps since boot).
pub const POWER_OP_STATE: u64 = 0;
/// [`SYS_POWER`]: waits while the phase is [`POWER_PHASE_SUSPENDING`] (the hardware may be
/// powered off), at most 120 s; returns as [`POWER_OP_STATE`].
pub const POWER_OP_WAIT: u64 = 1;
/// Phase: no sleep in progress.
pub const POWER_PHASE_RUNNING: u64 = 0;
/// Phase: drivers are being suspended, or the machine sleeps.
pub const POWER_PHASE_SUSPENDING: u64 = 1;
/// Phase: the machine woke (or the sleep was given up); drivers are being resumed.
pub const POWER_PHASE_RESUMING: u64 = 2;
// w26-p end
// w27-a begin: the display check after a sleep (docs/sleep-power.md section 12)
/// Kernel -> display driver (intel-gpu), after the drivers' resume: `args[0]` 0 = the
/// display's state: [`MSG_POWER_REPLY`] `[status, frames, hot plug edges, mode sets]`
/// (status 0 the picture is out and steady, 1 not settled yet, 2 no monitor on the port,
/// -5 it did not come back); 1 = one full re-init of the display: `[0]` or `[-5]`.
pub const MSG_POWER_DISPLAY: u32 = 0x6A03;
// w27-a end
// w26-d begin: the USB printer class driver (docs/printing.md)
/// Well-known endpoint of the USB printer class driver (`userland/drivers/usb-printer`,
/// 0x3C): printers (interface class 7) for Linux programs. A client of [`ENDPOINT_USB_DEV`];
/// its only client is the kernel (`src/compat/linux/usblp.rs`: `/dev/usb/lpN` and usbfs on
/// the printers' `/dev/bus/usb` nodes). Requests `MSG_USBLP_*` name a printer by the
/// driver's number for it (`args[0]`, from [`MSG_USBLP_LIST`]; never reused while the driver
/// runs) and answer [`MSG_USBLP_REPLY`] (`args[0]` a result or a negative errno: `-ENODEV`
/// for a printer that went). Data travels at the start of this endpoint's window. It rings
/// its doorbell with [`USBLP_SIGNAL_LIST`] when a printer came or went.
pub const ENDPOINT_USB_LP: u32 = 0x3C;
/// The printers `[]` -> `[count, generation, 0, 0]`, records of [`USBLP_RECORD`] bytes:
/// `id u32, vendor u16, product u16, bcdDevice u16, interface u8, alternate u8, protocol u8,
/// bulk OUT u8, bulk IN u8 (0: none), configuration value u8, speed u8, root port u8, tier
/// u8, pad u8, route u32, OUT packet size u16, IN packet size u16, usb-driver handle u32`,
/// then zeros. The generation changes with the list.
pub const MSG_USBLP_LIST: u32 = 0xB401;
/// Bytes per [`MSG_USBLP_LIST`] record.
pub const USBLP_RECORD: usize = 64;
/// The descriptors of printer `[id]` -> `[bytes, configurations, 0, 0]`: the device
/// descriptor, then each configuration descriptor whole (as usbfs reads them).
pub const MSG_USBLP_DESC: u32 = 0xB402;
/// The IEEE 1284 device ID of printer `[id, fresh]` -> `[bytes]` as `GET_DEVICE_ID`
/// answered (two length bytes first); `fresh` != 0 asks the printer again.
pub const MSG_USBLP_DEVID: u32 = 0xB403;
/// Print data `[id, bytes]` at the window's start -> `[bytes taken, written, queued,
/// flags]` (`written` and `queued`: totals since the printer was set up; a write is done
/// when `written` reaches the `queued` it left; flags as [`MSG_USBLP_STATE`]). Fewer bytes
/// (or none) are taken while the driver's queue is full.
pub const MSG_USBLP_WRITE: u32 = 0xB404;
/// Polls usb-driver; the state of printer `[id]` -> `[written, queued, bytes to read,
/// flags]`: bit 0 gone (with `-ENODEV`), bit 1 an OUT transfer failed, bit 2 no print data
/// in the driver.
pub const MSG_USBLP_STATE: u32 = 0xB405;
/// What printer `[id, capacity]` sent -> `[bytes]` at the window's start (0: nothing).
pub const MSG_USBLP_READ: u32 = 0xB406;
/// A control transfer to printer `[id, setup packet (8 bytes, little-endian u64), timeout
/// ms]`, OUT data at the window's start, IN data put there -> `[bytes]`. Only the requests
/// a printer's user may send (`usb-printer/src/lp.rs` `control_allowed`), else `-EPERM`;
/// `-EPIPE` for a stall.
pub const MSG_USBLP_CONTROL: u32 = 0xB407;
/// Drops the print data of printer `[id]` not yet sent -> `[bytes dropped]` (they count as
/// written).
pub const MSG_USBLP_FLUSH: u32 = 0xB408;
/// The strings of printer `[id]` -> `[bytes]`: manufacturer, product and serial number,
/// each ended by a NUL.
pub const MSG_USBLP_STRINGS: u32 = 0xB409;
/// The printer protocol's reply.
pub const MSG_USBLP_REPLY: u32 = 0xB4FF;
/// The printer driver's doorbell bit: the list of printers changed.
pub const USBLP_SIGNAL_LIST: u64 = 1;
// w26-d end

/// Well-known endpoint of the sound driver (Intel High Definition Audio) (0x26 = 38).
pub const ENDPOINT_SOUND_DEV: u32 = 0x26;

/// Sound: describe the card. Reply ([`MSG_SND_REPLY`]): `args[0]` status, `args[1]` codec
/// vendor and device ID, `args[2]` directions (bit 0 playback, bit 1 capture), `args[3]`
/// amplifiers: bits 0..32 the playback volume's, 32..64 the capture volume's, each
/// `steps | offset << 8 | step size << 16 | present << 24 | can mute << 25` (the HDA
/// amplifier capabilities: gain `offset` is 0 dB, each step is `(step size + 1) / 4` dB).
/// The window holds a NUL-terminated description of the codec.
pub const MSG_SND_INFO: u32 = 0x8001;

/// Sound: program a stream. The window holds six little-endian u64: direction (0
/// playback, 1 capture), the ring buffer's physical address, its length in bytes, the
/// period length in bytes (the buffer holds a whole number of them, at most 256), the HDA
/// stream format word, and the physical address of the 4 KiB position buffer the
/// controller writes each stream's position into. Reply: `args[0]` status, `args[1]` the
/// stream's slot in the position buffer (its u64 at `8 * slot`, low 32 bits = byte
/// position in the ring).
pub const MSG_SND_SETUP: u32 = 0x8002;

/// Sound: start (`args[1]` = 1) or stop (0) the stream of direction `args[0]`; the
/// position is kept across a stop (pause). Reply: `args[0]` status, `args[1]` position.
pub const MSG_SND_TRIGGER: u32 = 0x8003;

/// Sound: the stream of direction `args[0]`'s byte position in its ring. Reply: `args[0]`
/// status, `args[1]` position.
pub const MSG_SND_POSITION: u32 = 0x8004;

/// Sound: set the volume of direction `args[0]`: `args[1]` left and `args[2]` right gain
/// (amplifier steps), `args[3]` bit 0 mutes left, bit 1 right.
pub const MSG_SND_VOLUME: u32 = 0x8005;

/// Protocol label for the sound driver's reply.
pub const MSG_SND_REPLY: u32 = 0x800F;

// wave8 GS begin: the sound service (`userland/drivers/sound-server`, kernel `ipc/sound.rs`)
/// Endpoint of the sound service: the ALSA devices (`/dev/snd/*`, major 116), a client of
/// the sound driver ([`ENDPOINT_SOUND_DEV`]); Linux service [`LXS_SOUND`].
pub const ENDPOINT_LX_SOUND: u32 = 0x2B;
/// `SYS_LX_OBJ` operation (the sound service only): `(sub-op, x, y)` with the `LX_SND_*`
/// sub-ops below (kernel `ipc/sound.rs`).
pub const LX_OBJ_SND: u64 = 64;
/// [`LX_OBJ_SND`]: `(LX_SND_GET, *LxSndInfo)`: fills an [`LxSndInfo`]: new memory-object
/// handles for the position page, the status page and the rings (kernel memory in the
/// sound driver's IOMMU domain, which lives as long as the kernel) and the card the kernel
/// found. Each call makes new handles: ask once per instance.
pub const LX_SND_GET: u64 = 0;
/// [`LX_OBJ_SND`]: `(LX_SND_BOOST, dir, tid)`: Linux thread `tid` drives direction `dir`'s
/// stream: it runs at the scheduler's high priority (the previous driver gets its own back).
pub const LX_SND_BOOST: u64 = 1;
/// [`LX_OBJ_SND`]: `(LX_SND_UNBOOST, dir)`: direction `dir` has no driving thread any more.
pub const LX_SND_UNBOOST: u64 = 2;
/// [`LX_OBJ_SND`]: `(LX_SND_DRVGEN)`: the sound driver's server task id now (0: none). It
/// changes when the driver restarts: the service then sets its streams up again.
pub const LX_SND_DRVGEN: u64 = 3;
/// [`LX_OBJ_SND`]: `(LX_SND_NOW, which)`: the kernel's clock in ns: `which` 0 the monotonic
/// clock (`CLOCK_MONOTONIC`, the PCM timestamps), 1 the wall clock's offset from it.
pub const LX_SND_NOW: u64 = 4;
/// [`LX_OBJ_SND`]: `(LX_SND_SETUP, dir | format << 8, bytes | period << 32)`: the kernel programs
/// direction `dir`'s stream on its own ring and position page (`MSG_SND_SETUP`, after
/// checking the sizes); the stream's position slot. The service never names a physical
/// address.
pub const LX_SND_SETUP: u64 = 5;
/// w30-n: [`LX_OBJ_SND`]: `(LX_SND_USB_RATES, handle, mask)`: the sound service read the
/// rates of USB audio device `handle`'s UAC2 stream (`uac::rate_mask`: a bit per rate it
/// plays, bit 63 = looked at; no rate bit = it skips the device; 0 = forget): the kernel
/// announces as card 1 the device the service plays on (the kernel does not ask UAC2
/// devices their rates itself).
pub const LX_SND_USB_RATES: u64 = 6;
/// Kind of the sound service's control device objects (`controlC0`).
pub const LX_OBJ_KIND_SND_CTL: u32 = 66;
/// Kind of the sound service's PCM device objects (`pcmC0D0p`, `pcmC0D0c`).
pub const LX_OBJ_KIND_SND_PCM: u32 = 71;
/// Bytes of each direction's ring (the largest buffer a program may ask for).
pub const SND_RING_BYTES: u64 = 128 * 4096;
/// Bytes of the card description in [`LxSndInfo`].
pub const SND_DESC_MAX: usize = 256;

/// What [`LX_SND_GET`] fills.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct LxSndInfo {
    /// Handle of the DMA position page (the controller writes each stream's position).
    pub pos_handle: u32,
    /// Handle of the status page ([`SndStatus`] per direction, read by `/proc/asound`).
    pub status_handle: u32,
    /// Handles of the rings, per direction (0: none).
    pub ring_handle: [u32; 2],
    /// Device (physical) address of the position page, for `MSG_SND_SETUP`.
    pub pos_phys: u64,
    /// Device addresses of the rings.
    pub ring_phys: [u64; 2],
    /// Bytes of each ring.
    pub ring_bytes: u64,
    /// Codec vendor and device id (`MSG_SND_INFO`).
    pub vendor: u32,
    /// Directions with a ring: bit 0 playback, bit 1 capture.
    pub dirs: u32,
    /// Volume amplifiers per direction (`MSG_SND_INFO`'s `args[3]` halves).
    pub amps: [u32; 2],
    /// The controller's register address (the card's long name).
    pub mmio: u64,
    /// Bytes of `desc` used.
    pub desc_len: u32,
    /// Padding.
    pub pad: u32,
    /// The driver's description of the codec.
    pub desc: [u8; SND_DESC_MAX],
}

impl LxSndInfo {
    /// All zero.
    pub const ZERO: Self = Self { pos_handle: 0, status_handle: 0, ring_handle: [0; 2], pos_phys: 0, ring_phys: [0; 2], ring_bytes: 0, vendor: 0, dirs: 0, amps: [0; 2], mmio: 0, desc_len: 0, pad: 0, desc: [0; SND_DESC_MAX] };
}

/// One direction's stream as `/proc/asound/card0/pcm0X/sub0/*` shows it: written by the
/// sound service into the status page (direction `d` at `d * SND_STATUS_STRIDE`), read by
/// the kernel. `seq` is odd while the service writes the record.
#[repr(C)]
#[derive(Clone, Copy, Default, Debug, PartialEq, Eq)]
pub struct SndStatus {
    /// Odd while the service writes the record.
    pub seq: u32,
    /// Someone has the device open.
    pub open: u32,
    /// `SNDRV_PCM_STATE_*`.
    pub state: u32,
    /// Hardware parameters are set (the fields below them are valid).
    pub has_hw: u32,
    /// `SNDRV_PCM_ACCESS_*`.
    pub access: u32,
    /// Rate (frames per second).
    pub rate: u32,
    /// `SNDRV_PCM_TSTAMP_*`.
    pub tstamp_mode: u32,
    /// Process that opened it.
    pub owner: u32,
    /// Frames per period.
    pub period_size: u64,
    /// Frames in the buffer.
    pub buffer_size: u64,
    /// The hardware pointer (frames).
    pub hw_ptr: u64,
    /// The application pointer (frames).
    pub appl_ptr: u64,
    /// Software parameters (`SW_PARAMS`).
    pub avail_min: u64,
    /// See `avail_min`.
    pub start_threshold: u64,
    /// See `avail_min`.
    pub stop_threshold: u64,
    /// See `avail_min`.
    pub silence_threshold: u64,
    /// See `avail_min`.
    pub silence_size: u64,
    /// See `avail_min`.
    pub boundary: u64,
    /// Underruns (playback) or overruns (capture) since the device was opened.
    pub xruns: u64,
}

/// Distance between the two directions' [`SndStatus`] records in the status page.
pub const SND_STATUS_STRIDE: usize = 256;
// wave8 GS end

// ----------------------------------------------------------------------------------------
// Linux server (linux-server): Linux system calls forwarded out of the kernel (wave 3, step 1)
// ----------------------------------------------------------------------------------------
//
// The kernel's system-call trap forwards the calls its forwarding table gives to the server
// (`src/lx`) to the ring-3 `linux-server` (`userland/drivers/linux-server`). Each worker
// thread of the server has a syscall page ([`LxCall`] at offset 0), mapped in both the
// kernel and the server: the kernel writes a call into it and the worker answers with
// `SYS_LX_REPLY_RECV`, which also waits for the next call. The design is in
// `docs/linux-server-design.md` (sections 5.2 and 6.3) and `docs/src/linux-server.md`.
//
// The server's main thread serves [`ENDPOINT_LINUX_SERVER`] as an ordinary service:
// supervisor heartbeats, kernel requests made while the kernel may hold locks
// ([`MSG_LX_PROC_KEYS`]), and the notification ring in its window ([`LX_NOTES_OFF`]).

/// Well-known endpoint of the Linux server (0x29 = 41).
pub const ENDPOINT_LINUX_SERVER: u32 = 0x29;

/// Hydra's test call (a Linux system call number of its own): forwarded to the server when
/// the forwarding is on, answered in the kernel otherwise. `arg0` = [`LX_NULL_RETURN`] (0)
/// answers 0 at once; [`LX_NULL_PENDING`] answers 42 later, from the main thread, after
/// `arg1` ms (`lx_complete`); [`LX_NULL_COPY`] reads `arg2` bytes at `arg1` of the caller,
/// adds 1 to each and writes them back (client memory primitives), returning the length.
pub const LX_NULL_NR: u64 = 0x6710;
/// [`LX_NULL_NR`] operation: return 0.
pub const LX_NULL_RETURN: u64 = 0;
/// [`LX_NULL_NR`] operation: answer later (pending), then 42.
pub const LX_NULL_PENDING: u64 = 1;
/// [`LX_NULL_NR`] operation: read, change and write back the caller's buffer.
pub const LX_NULL_COPY: u64 = 2;
/// [`LX_NULL_NR`] operation (Group 9): a new test server object; `arg1` = `O_CLOEXEC` /
/// `O_NONBLOCK`; returns its descriptor. Writing `r` / `w` to it makes it readable /
/// writable, `c` clears both; reading it gives `slot N\n`.
pub const LX_NULL_OBJ: u64 = 3;
/// [`LX_NULL_NR`] operation (Group 9): how many test objects the server has seen closed
/// (their last descriptor went) since it started.
pub const LX_NULL_OBJ_CLOSES: u64 = 4;

/// Size of a worker's syscall page.
pub const LX_PAGE_SIZE: usize = 4096;
/// Most supplementary groups passed with a call (more are cut off).
pub const LX_GROUPS: usize = 32;

/// A forwarded call, at offset 0 of the worker's syscall page. The kernel fills it before
/// the worker returns from `SYS_LX_REPLY_RECV`; only `flags` changes while the worker
/// serves it (the kernel sets [`LX_CALL_INTERRUPTED`]).
#[repr(C)]
#[derive(Clone, Copy)]
pub struct LxCall {
    /// The request's ID (for `SYS_LX_COMPLETE` and the client memory primitives).
    pub id: u64,
    /// The calling thread.
    pub tid: u64,
    /// The calling thread's process.
    pub tgid: u64,
    /// Linux system call number.
    pub nr: u64,
    /// The system call's arguments.
    pub args: [u64; 6],
    /// Real user ID.
    pub uid: u32,
    /// Effective user ID.
    pub euid: u32,
    /// Saved user ID.
    pub suid: u32,
    /// Real group ID.
    pub gid: u32,
    /// Effective group ID.
    pub egid: u32,
    /// Saved group ID.
    pub sgid: u32,
    /// Effective capabilities (0 when they hold only inside a user namespace of its own).
    pub caps: u64,
    /// Notifications posted before this call: the server takes the ring up to here before
    /// serving it ([`LX_NOTES_OFF`]).
    pub note_seq: u64,
    /// [`LX_CALL_INTERRUPTED`].
    pub flags: u64,
    /// How many of `groups` are used.
    pub ngroups: u64,
    /// Supplementary groups.
    pub groups: [u32; LX_GROUPS],
    // Group 9 (wave 4, step 2): server-object descriptors. Appended; filled only for calls
    // whose forwarding-table entry asks for them.
    /// The slot of the server object at descriptor `args[0]` ([`LX_OBJ_NONE`]: not one of
    /// this server's objects, or the call does not take a descriptor first).
    pub obj: u64,
    /// That descriptor's status flags (`O_NONBLOCK`).
    pub obj_flags: u64,
    /// The caller's IPC namespace (System V IPC, POSIX message queues).
    pub ipc_ns: u64,
    /// The caller's umask.
    pub umask: u64,
    // Group 13 (wave 5, step 4). Appended.
    /// **Temporary** (until the VFS moves, step 6a): for `bind`/`connect` on a Unix socket
    /// path name, the socket node's inode the kernel resolved (or created, for `bind`) in
    /// the caller's context at trap time; a negative errno if that failed; 0 otherwise.
    pub ino: u64,
    // wave6 G19 begin: routing to several services (docs/linux-services-design.md 3.8). Appended.
    /// The caller's personality (Group 14's; 0 = Linux).
    pub pers: u32,
    /// The logical service the call was routed to ([`LXS_LINUX`], [`LXS_SEC`], ...): a process
    /// hosting several services (co-located) may dispatch by it.
    pub svc: u32,
    /// A second result (Group 14's, for BSD/macOS `fork`/`pipe`; unused yet).
    pub result2: u64,
    /// The caller's root and current directory as kernel directory-handle keys (0 until the
    /// kernel has directory handles, wave 7).
    pub root: u64,
    /// See [`LxCall::root`].
    pub cwd: u64,
    /// The caller's process group and session (entries with `T_FSCTX`).
    pub pgid: u32,
    /// See [`LxCall::pgid`].
    pub sid: u32,
    /// The caller's mount, network, PID and user namespace ids (entries with `T_FSCTX`).
    pub mnt_ns: u32,
    /// See [`LxCall::mnt_ns`].
    pub net_ns: u32,
    /// See [`LxCall::mnt_ns`].
    pub pid_ns: u32,
    /// See [`LxCall::mnt_ns`].
    pub user_ns: u32,
    /// The device number of a forwarded device `open` ([`LX_KCALL_DEVOPEN`]).
    pub dev: u64,
    /// The object a redirect named ([`LX_REPLY_REDIRECT`]); 0 if the call was not redirected.
    pub redir_obj: u64,
    /// Where the redirected service's part of a path starts (the redirect's `tail`).
    pub redir_tail: u32,
    /// How many times this call was redirected.
    pub redirs: u32,
    /// Group 20: the request a call between services is made for (delegation).
    pub on_behalf: u64,
    /// Group 20: the calling service of a call between services.
    pub from_svc: u32,
    /// Group 20: the operation of a call between services.
    pub dcall_op: u32,
    // wave6 G19 end
    // wave7 G7-2 begin: the file service's call context (`crate::lx::fileh`). Appended.
    /// The mount of the caller's root ([`LxCall::root`] is its inode) and of its current
    /// directory ([`LxCall::cwd`]); filled for calls routed to the file service.
    pub root_mnt: u32,
    /// See [`LxCall::root_mnt`].
    pub cwd_mnt: u32,
    /// The object at the call's descriptor argument: the directory descriptor of an `*at`
    /// call, or the descriptor of a call on a handle (its inode; [`LxCall::at_kind`] says
    /// which kind it is).
    pub at_ino: u64,
    /// The mount of [`LxCall::at_ino`].
    pub at_mnt: u32,
    /// [`LX_AT_CWD`], [`LX_AT_FILE`], [`LX_AT_DIR`] or [`LX_AT_OTHER`].
    pub at_kind: u32,
    /// The second directory descriptor (`renameat`, `linkat`): inode, mount, kind.
    pub at2_ino: u64,
    /// See [`LxCall::at2_ino`].
    pub at2_mnt: u32,
    /// See [`LxCall::at2_ino`].
    pub at2_kind: u32,
    /// For a call on a handle ([`LX_AT_FILE`]/[`LX_AT_DIR`]): its offset (a directory's
    /// `getdents64` cookie).
    pub fh_off: u64,
    /// For a call on a handle: its open flags (access mode, `O_APPEND`, `O_NONBLOCK`,
    /// `O_PATH`, `O_DIRECTORY`).
    pub fh_flags: u32,
    /// `LX_FS_*`: the caller's state the file service cannot see itself.
    pub fs_flags: u32,
    // wave7 G7-2 end
    // wave7 G7-7 begin: the mounts step. Appended.
    /// The generation of the caller's mount table (`crate::compat::linux::mount::vfs_gen`):
    /// the file service walks with its copy of that table ([`LX_FH_MNTTAB`]) once its copy is
    /// at least this new. 0: the initial namespace without mounts.
    pub mnt_gen: u64,
    // wave7 G7-7 end
    // wave9 G6b-3 begin: Landlock in the file service. Appended.
    /// The caller's Landlock domain ([`LX_FH_LANDLOCK`] gives the file service a copy by
    /// this id); 0: the caller is not landlocked. Ids are never reused.
    pub ll_dom: u64,
    // wave9 G6b-3 end
    // wave16 GS begin: the caller's own process number (what its getpid says: the number in
    // its PID namespace; equal to `tgid` outside one). Appended. 0: not filled (use `tgid`).
    /// The calling process as it numbers itself ([`LxCall::tgid`] in its PID namespace),
    /// with [`LX_VTGID_VIEW`] when its process view is not the host's (a PID namespace below
    /// the first, or a jail): read it with [`LxCall::own_pid`] and [`LxCall::in_own_view`].
    pub vtgid: u64,
    // wave16 GS end
}

// wave16 GS begin
/// [`LxCall::vtgid`] bit: the caller's process view is not the host's (wave17 G17-A: a PID
/// namespace below the first, or a jail): the IDs it names and reads are not simply
/// system-wide ones, and [`LX_INFO_PIDVIEW`] shows a system-wide one to it.
pub const LX_VTGID_VIEW: u64 = 1 << 63;

/// `SYS_LX_OBJ(LX_INFO_PIDVIEW, request id, pid, 0)`: system-wide process or thread id
/// `pid` as the request's caller sees it (wave17 G17-A: the process view's outward rule:
/// its view ID, 0 when it is outside the caller's PID namespace; a jail does not hide it),
/// for the services that report other processes' ids (lx-ipc's `SO_PEERCRED`,
/// `SCM_CREDENTIALS` and `IPC_STAT` pids, lx-proc's `/proc/thread-self`, vfs-server's FUSE
/// request pids as the mounter sees them). Services keep system-wide IDs and ask at reply
/// time; they never translate themselves.
/// Only linux-server's, lx-proc's, lx-ipc's, lx-net's and vfs-server's hosts may ask. With
/// [`LX_PIDVIEW_OF_PROCESS`] in the first word, the rest of it is a process (a delegated
/// call's reader: `/proc/sysvipc`) instead of a request id.
pub const LX_INFO_PIDVIEW: u64 = 88;
/// [`LX_INFO_PIDVIEW`]'s first word names process `word & !LX_PIDVIEW_OF_PROCESS`.
pub const LX_PIDVIEW_OF_PROCESS: u64 = 1 << 63;
/// wave17 G17-A review: [`LX_INFO_PIDVIEW`]'s first word is `flag | req`: the answer is
/// request `req`'s caller's process view as one word ([`pidview_word`]; 0: the host's),
/// for a service that must answer for a view later than its process lives (vfs-server's
/// FUSE mounter: `fusermount3` exits right after the mount). The second word is unused.
pub const LX_PIDVIEW_GET_VIEW: u64 = 1 << 62;
/// wave17 G17-A review: [`LX_INFO_PIDVIEW`]'s first word is `flag | view word` (as
/// [`LX_PIDVIEW_GET_VIEW`] gave it): `pid` as that view shows it (outward).
pub const LX_PIDVIEW_IN_VIEW: u64 = 1 << 61;

/// A process view as one word: the init of its PID namespace (a system-wide ID, below
/// 2^32) and its jail (below 2^29) above it; 0: the host's view.
pub const fn pidview_word(init: u64, jail: u32) -> u64 {
    // (an init past 32 bits is not aliased onto another: the view of nobody instead)
    let init = if init > 0xFFFF_FFFF { LX_PIDVIEW_NOBODY } else { init };
    init | ((jail as u64 & 0x1FFF_FFFF) << 32)
}

/// An init no task is ([`pidview_word`]): a view in which nothing has a number (every pid
/// shown as 0).
pub const LX_PIDVIEW_NOBODY: u64 = 0x3FFF_FFFF;

/// [`pidview_word`]'s parts: `(init, jail)`.
pub const fn pidview_parts(word: u64) -> (u64, u32) {
    (word & 0xFFFF_FFFF, ((word >> 32) & 0x1FFF_FFFF) as u32)
}

impl LxCall {
    /// The caller's own process number ([`LxCall::vtgid`] without its flag; `tgid` when
    /// not filled).
    pub fn own_pid(&self) -> u64 {
        match self.vtgid & !LX_VTGID_VIEW {
            0 => self.tgid,
            v => v,
        }
    }

    /// Whether the caller's process view is not the host's ([`LX_VTGID_VIEW`]: a PID
    /// namespace below the first, or a jail).
    pub fn in_own_view(&self) -> bool {
        self.vtgid & LX_VTGID_VIEW != 0
    }

    /// wave17 G17-A: whether `/proc/<who>` names the caller's own process: `self`,
    /// `thread-self`, or its own number ([`LxCall::own_pid`]: its view ID, as its `getpid`
    /// says; a decimal without leading zeros). Never its system-wide ID when that differs:
    /// inside a PID namespace that number is another process, or none. A call from a PID
    /// namespace that does not carry its own number names itself by `self` only.
    pub fn names_self(&self, who: &[u8]) -> bool {
        if who == b"self" || who == b"thread-self" {
            return true;
        }
        if who.is_empty() || who.len() > 10 || who[0] == b'0' || !who.iter().all(u8::is_ascii_digit) {
            return false;
        }
        if self.pid_ns != 0 && !self.in_own_view() {
            return false;
        }
        core::str::from_utf8(who).ok().and_then(|s| s.parse::<u64>().ok()) == Some(self.own_pid())
    }
}
// wave16 GS end

impl LxCall {
    /// A call with every field zero.
    pub const EMPTY: Self = Self {
        id: 0,
        tid: 0,
        tgid: 0,
        nr: 0,
        args: [0; 6],
        uid: 0,
        euid: 0,
        suid: 0,
        gid: 0,
        egid: 0,
        sgid: 0,
        caps: 0,
        note_seq: 0,
        flags: 0,
        ngroups: 0,
        groups: [0; LX_GROUPS],
        obj: LX_OBJ_NONE,
        obj_flags: 0,
        ipc_ns: 0,
        umask: 0,
        ino: 0,
        pers: 0,
        svc: 0,
        result2: 0,
        root: 0,
        cwd: 0,
        pgid: 0,
        sid: 0,
        mnt_ns: 0,
        net_ns: 0,
        pid_ns: 0,
        user_ns: 0,
        dev: 0,
        redir_obj: 0,
        redir_tail: 0,
        redirs: 0,
        on_behalf: 0,
        from_svc: 0,
        dcall_op: 0,
        // wave7 G7-2 begin
        root_mnt: 0,
        cwd_mnt: 0,
        at_ino: 0,
        at_mnt: 0,
        at_kind: 0,
        at2_ino: 0,
        at2_mnt: 0,
        at2_kind: 0,
        fh_off: 0,
        fh_flags: 0,
        fs_flags: 0,
        // wave7 G7-2 end
        mnt_gen: 0, // wave7 G7-7
        ll_dom: 0,  // wave9 G6b-3
        vtgid: 0,   // wave16 GS
    };
}

/// [`LxCall::flags`]: a signal arrived for the caller while the call was being served (the
/// server may answer `-EINTR`).
pub const LX_CALL_INTERRUPTED: u64 = 1;
/// [`LxCall::flags`] bit (Group 12): the call is made again after its net wait ended
/// (`LX_OBJ_NETWAIT`): a `connect` then waits for its handshake instead of starting one.
pub const LX_CALL_RETRIED: u64 = 2;
// wave9 GP2 begin: open's handle made from the answer
/// [`LxCall::flags`] bit: the kernel makes the handle of this `open` from a redirect to
/// [`LX_REDIR_FH`] (vfs-server then needs no `LX_FH_INSTALL` round).
pub const LX_CALL_FHANSWER: u64 = 4;
/// Redirect target that is no service: the answer of an `open` with [`LX_CALL_FHANSWER`]
/// names the handle the kernel puts in the caller's table: `redir_obj` = the inode (below
/// 2^46), tail = its mount (16 bits) `| 1 << 16` for a directory; the descriptor's flags
/// and shown path come from the call's own arguments, as `LX_FH_INSTALL` would get them.
/// wave24 24-O: and the generation the lookup saw (its low 32 bits, [`LxFhDesc::gen`]):
/// bits 0..18 in `redir_obj` bits 45..63 (the inode is below 2^45 then), bits 19..31 in
/// tail bits 17..29 ([`fh_gen_pack`], [`fh_gen_unpack`]).
pub const LX_REDIR_FH: SvcId = 0xFE;

// wave24 24-O begin
/// The `(redir_obj, tail)` of an [`LX_REDIR_FH`] answer for inode `ino` (below 2^45), mount
/// `mnt`, a directory or not, generation `gen` (its low 32 bits).
pub const fn fh_gen_pack(ino: u64, mnt: u16, dir: bool, gen: u64) -> (u64, u32) {
    let g = gen & 0xFFFF_FFFF;
    (ino | (g & 0x7FFFF) << 45, mnt as u32 | (dir as u32) << 16 | ((g >> 19) as u32) << 17)
}

/// `(inode, mount, directory, generation)` of an [`LX_REDIR_FH`] answer's `(redir_obj,
/// tail)`.
pub const fn fh_gen_unpack(obj: u64, tail: u32) -> (u64, u16, bool, u64) {
    let g = obj >> 45 | ((tail >> 17) as u64 & 0x1FFF) << 19;
    (obj & ((1 << 45) - 1), tail as u16, (tail >> 16) & 1 != 0, g)
}

/// [`LxCall::flags`] bit: the call is made again because the kernel refused the handle of
/// its first answer (the object number held another object by then: `ESTALE`, see
/// [`LxFhDesc::gen`]): the file service walks without its caches.
pub const LX_CALL_NOCACHE: u64 = 1 << 10;
// wave24 24-O end
// wave9 GP2 end
// wave8 GX2 begin
/// Offset in the worker's syscall page (after [`LxCall`], before the copy header) of a word
/// the worker writes: the id of the call it serves while that call has had no effect yet
/// (it may be sent again if the service dies now: a Transparent restart re-sends it instead
/// of failing it with `EIO`), 0 once the effect begins. lx-net marks a receive until it
/// takes the data from net-server.
pub const LX_CALL_RESEND_OFF: usize = 0x1F8;
/// Offset of two words the worker writes when the call it serves has done part of its work
/// that cannot be undone (a stream send that handed net-server some of its bytes): the id of
/// the call, then the answer it would give if it stopped now (the bytes sent). If the
/// service dies meanwhile the caller gets that answer (a short write) instead of `EIO`.
pub const LX_CALL_PARTIAL_OFF: usize = 0x1E8;
const _: () = assert!(core::mem::size_of::<LxCall>() <= LX_CALL_PARTIAL_OFF);
/// `SYS_LX_OBJ` op 71 `LX_OBJ_PARTIAL(request id, answer)`: the request (served or waiting) has
/// done part of its work that cannot be undone; `answer` (> 0) is what its caller gets if
/// the service dies before answering it (a blocking stream send waiting with bytes sent).
/// (wave11 GF: a negative errno marks a call whose effect may have begun outside the service
/// — a FUSE change sent to its daemon —: it answers that errno instead of being resent.)
pub const LX_OBJ_PARTIAL: u64 = 71;
/// net-server's status word (`NETS_ST_*`) with its instance's epoch (a number new at every
/// start, never 0): lx-net keeps it with its sockets and trusts kept handles only when it
/// is the same after a restart.
pub const NETS_ST_EPOCH: usize = 18;
// wave8 GX2 end

// The copy-in/copy-out table (wave 4, Group 10). For the calls the kernel's table
// (`src/lx/copy.rs`) describes, the kernel copies pointer arguments (paths, small structures,
// buffers) into the syscall page at trap time, and copies results the server leaves in the
// page back to the caller after the answer: most calls then need no client memory call.

/// Offset of the [`LxCopy`] header in the syscall page.
pub const LX_COPY_OFF: usize = 0x200;
/// Offset of the copy area in the syscall page: the copied-in bytes and the space for output.
pub const LX_DATA_OFF: usize = 0x400;
/// Size of the copy area.
pub const LX_DATA_SIZE: usize = LX_PAGE_SIZE - LX_DATA_OFF;

/// Where the kernel put each pointer argument's bytes, at [`LX_COPY_OFF`] of the syscall page.
/// Offsets count from the start of the page; 0 means none. Valid until the worker answers.
///
/// - `in_off[i]`/`in_len[i]`: the bytes `args[i]` points to (a string: its length, without
///   the NUL that follows it). 0: not copied (a NULL pointer, too long, or no table entry):
///   the server uses `SYS_LX_READ` / `SYS_LX_READ_STR`.
/// - `out_off[i]`/`out_cap[i]`: space for output to `args[i]`'s pointer (0: none: the server
///   uses `SYS_LX_WRITE`). For in/out arguments it is the same place as the input.
/// - `out_len[i]`: written by the server before an immediate answer: bytes the kernel copies
///   from `out_off[i]` to `args[i]` after the answer (not after `LX_REPLY_PENDING`). A copy
///   that faults makes the call's result `-EFAULT`.
#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct LxCopy {
    /// See the type.
    pub in_off: [u16; 6],
    /// See the type.
    pub in_len: [u16; 6],
    /// See the type.
    pub out_off: [u16; 6],
    /// See the type.
    pub out_cap: [u16; 6],
    /// See the type.
    pub out_len: [u16; 6],
    /// Reserved (0).
    pub reserved: [u16; 2],
}

impl LxCopy {
    /// No copies.
    pub const EMPTY: Self = Self { in_off: [0; 6], in_len: [0; 6], out_off: [0; 6], out_cap: [0; 6], out_len: [0; 6], reserved: [0; 2] };
}

const _: () = assert!(core::mem::size_of::<LxCall>() <= LX_COPY_OFF);
const _: () = assert!(LX_COPY_OFF + core::mem::size_of::<LxCopy>() <= LX_DATA_OFF);

/// `SYS_LX_REPLY_RECV` flag: the call blocks; the caller keeps sleeping until some thread
/// answers it with `SYS_LX_COMPLETE`.
pub const LX_REPLY_PENDING: u64 = 1;
/// `SYS_LX_REPLY_RECV` flag: no answer (the worker's first call).
pub const LX_REPLY_NONE: u64 = 2;
/// `SYS_LX_REPLY_RECV` flag (wave 6, Group 19): a redirect: `result` = target service id
/// `| tail << 32`, the object in the page's [`LxCall::redir_obj`]. The kernel forwards the same
/// call to that service in the same trap.
pub const LX_REPLY_REDIRECT: u64 = 4;

/// `SYS_LX_CTL` operation: register the calling thread as a worker; returns the address of
/// its syscall page.
pub const LX_CTL_ATTACH: u64 = 0;
/// `SYS_LX_CTL` operation: every worker is attached and the endpoint registered: the kernel
/// starts forwarding.
pub const LX_CTL_ONLINE: u64 = 1;
/// `SYS_LX_CTL` operation: wake the server's main thread ([`NOTIFY_LX_NOTES`]), which then
/// looks at its timed work (a worker queued some).
pub const LX_CTL_WAKE: u64 = 2;
/// `SYS_LX_CTL` operation (wave 6, Group 19): maps the calling service's object area
/// (readiness slots and bitmaps, [`LX_OBJ_OFF`]) into it and returns its address.
pub const LX_CTL_OBJAREA: u64 = 3;

/// Notification ring in the server's window: u64 words at this offset: `[0]` head (the
/// kernel's next sequence number), `[1]` tail (the server's: everything before it is
/// taken), `[2]` notifications dropped because the ring was full. Entries follow at
/// [`LX_NOTES_ENTRY_OFF`]: entry `seq % LX_NOTES` is four u64 `[kind, a, b, c]`.
pub const LX_NOTES_OFF: usize = 0;
/// Offset of the first ring entry.
pub const LX_NOTES_ENTRY_OFF: usize = 64;
/// Ring entries.
pub const LX_NOTES: u64 = 4096;
/// Notification: process `a` forked process `b` (a new process, not a thread).
pub const LX_NOTE_FORK: u64 = 1;
/// Notification: thread `a` of process `b` called `execve`.
pub const LX_NOTE_EXEC: u64 = 2;
/// Notification: the last thread of process `a` ended.
pub const LX_NOTE_EXIT: u64 = 3;
/// Notification: a signal arrived for the caller of pending request `a` (answered later
/// with `SYS_LX_COMPLETE`); the server may answer it `-EINTR`.
pub const LX_NOTE_INTERRUPT: u64 = 4;
/// Notification: the last descriptor of server object `a` (a slot) went away (closed,
/// its process ended, or close-on-exec); `b` is the object's kind ([`LX_OBJ_KIND_MQ`], ...).
pub const LX_NOTE_CLOSE: u64 = 5;
/// Notification bit ([`MSG_SVC_NOTIFY`]): notifications were posted to the ring.
pub const NOTIFY_LX_NOTES: u64 = 2;

/// Kernel to linux-server's main thread: the text of `/proc/keys` for the caller. `args`:
/// `[0]` tid, `[1]` tgid, `[2]` `euid | egid << 32`, `[3]` effective capabilities. The
/// window holds the caller's supplementary groups at [`LX_PROC_KEYS_GROUPS_OFF`] (u32
/// count, then the IDs); the text goes to [`LX_PROC_KEYS_TEXT_OFF`]. Reply
/// [`MSG_LX_REPLY`] with `args[0]` the text's length or a negative errno.
pub const MSG_LX_PROC_KEYS: u32 = 0xA001;
/// Reply label of the Linux server's endpoint requests.
pub const MSG_LX_REPLY: u32 = 0xA00F;
/// Window offset of the groups of [`MSG_LX_PROC_KEYS`].
pub const LX_PROC_KEYS_GROUPS_OFF: usize = 0x30000;
/// Window offset of the text of [`MSG_LX_PROC_KEYS`] (up to [`LX_PROC_KEYS_TEXT_MAX`] bytes).
pub const LX_PROC_KEYS_TEXT_OFF: usize = 0x31000;
/// Most bytes of `/proc/keys` text.
pub const LX_PROC_KEYS_TEXT_MAX: usize = 0xF000;
/// w31-s: kernel to the key service's main thread: the payload of a `logon` or `user` key
/// the caller finds through its keyrings (dm-crypt's `:<size>:logon:<desc>` table keys,
/// Linux's in-kernel `request_key(type, desc, NULL)`). `args` and the groups in the window
/// as [`MSG_LX_PROC_KEYS`]; at [`LX_PROC_KEYS_TEXT_OFF`] `u32` type length, `u32` description
/// length, the type, the description. The payload comes back at [`LX_PROC_KEYS_TEXT_OFF`];
/// reply [`MSG_LX_REPLY`] with `args[0]` its length or a negative errno. Both sides wipe the
/// window's copy after use.
pub const MSG_LX_KEY_PAYLOAD: u32 = 0xA00A;
/// w31-s: kernel to the key service's main thread: a crypt device whose key was the
/// `logon` key `desc` (`cryptsetup:...` only) went and no other table names it; the keys of
/// that name owned by the caller's user (uid, no administrator override) are invalidated (cryptsetup leaves the volume key in the activating thread's keyring).
/// Request as [`MSG_LX_KEY_PAYLOAD`]; reply `args[0]` how many went or a negative errno.
pub const MSG_LX_KEY_DROP: u32 = 0xA00B;

// Server-object descriptors (Group 9, wave 4, step 2)
// ----------------------------------------------------------------------------------------
//
// A descriptor whose object lives in linux-server (a POSIX message queue, a bpf map, ...).
// The kernel keeps the descriptor table: the descriptor is a kernel object naming the
// server's *slot*; `dup`, `fork`, close-on-exec and exit share and drop it as any other
// descriptor, and when the last reference goes the server gets [`LX_NOTE_CLOSE`]. The
// server keeps each object's readiness in its window ([`LX_OBJ_OFF`]): `poll`, `select` and
// `epoll` read it without a call; when words change the server marks the slots in
// [`LX_OBJ_CHANGED_OFF`] and rings `SYS_SVC_SIGNAL(ENDPOINT_LINUX_SERVER, LX_SIGNAL_OBJS)`,
// and the kernel wakes the waiters.

/// [`LxCall::obj_flags`] bit: `obj` is the object of the descriptor `args[1]` points to (its
/// number in bits 32..61, `& 0x3FFF_FFFF`; descriptors stay below 2^20, clear of the flag
/// bits 58..61), not of `args[0]`.
pub const LX_OBJ_FLAGS_AT1: u64 = 1 << 63;

/// Number of server-object slots of one service (wave 6, Group 19: was 2048; Wine used half).
pub const LX_OBJ_SLOTS: usize = 8192;
/// [`LxCall::obj`]: no server object.
pub const LX_OBJ_NONE: u64 = u64::MAX;
/// Offset of the readiness slots **in the service's object area** (wave 6, Group 19: no longer
/// in the window; `LX_CTL_OBJAREA` maps the area): slot `s` is 16 bytes at `LX_OBJ_OFF + 16 * s`:
/// `[u32 poll bits (POLLIN, POLLOUT, POLLERR, POLLHUP, ...), u32 edge count (+1 whenever
/// bits are added: edge-triggered epoll), u64 size (st_size)]`.
pub const LX_OBJ_OFF: usize = 0;
/// Object-area offset of the changed-slot bitmap (`LX_OBJ_SLOTS` bits, u64 words): the server
/// sets bit `s` (atomic or) after changing slot `s`; the kernel takes the words (atomic swap
/// with 0) and wakes the objects' waiters.
pub const LX_OBJ_CHANGED_OFF: usize = 16 * LX_OBJ_SLOTS;
/// Object-area offset of the watched-slot bitmap (`LX_OBJ_SLOTS` bits): the kernel sets bit `s`
/// (atomic or) the first time a task waits for slot `s` (`poll`, `select`, `epoll`) and never
/// clears it; the server clears it when it hands the slot out again. The server rings the
/// doorbell only for watched slots (an object nobody ever waited on costs no doorbell).
/// Ordering: the kernel sets the bit before it reads the word; the server writes the word,
/// then (after a full fence) reads the bit.
pub const LX_OBJ_WATCHED_OFF: usize = LX_OBJ_CHANGED_OFF + LX_OBJ_SLOTS / 8;
/// Pages of a service's object area (the readiness slots and both bitmaps).
pub const LX_OBJ_AREA_PAGES: u64 = ((LX_OBJ_WATCHED_OFF + LX_OBJ_SLOTS / 8 + 4095) / 4096) as u64;
/// `SYS_SVC_SIGNAL` bits from the server: readiness words changed.
pub const LX_SIGNAL_OBJS: u64 = 1;

/// Kind of a server object (told to the kernel at install, given back in [`LX_NOTE_CLOSE`]).
pub const LX_OBJ_KIND_TEST: u32 = 1;
/// A POSIX message queue descriptor.
pub const LX_OBJ_KIND_MQ: u32 = 2;
/// A bpf map.
pub const LX_OBJ_KIND_BPF_MAP: u32 = 3;
/// A bpf program.
pub const LX_OBJ_KIND_BPF_PROG: u32 = 4;
/// A bpf link.
pub const LX_OBJ_KIND_BPF_LINK: u32 = 5;
/// A bpf BTF object.
pub const LX_OBJ_KIND_BPF_BTF: u32 = 6;

/// `SYS_LX_OBJ` operation: `(request id, *LxObjDesc) -> fd`: installs a new descriptor for
/// the server object the description names in the table of request `id`'s caller.
pub const LX_OBJ_INSTALL: u64 = 0;
/// `SYS_LX_OBJ` operation: `(request id, fd) -> slot | kind << 32 | nonblock << 62`: the
/// server object behind descriptor `fd` of the caller (`-EBADF`: none of this server's).
pub const LX_OBJ_FD: u64 = 1;
/// `SYS_LX_OBJ` operation: `(slot, flags)`: sets the object's `O_NONBLOCK` (`mq_setattr`).
pub const LX_OBJ_SETFL: u64 = 2;
/// `SYS_LX_OBJ` operation: `(request id, fd) -> token`: keeps the caller's (kernel)
/// descriptor `fd` for the server (glibc's `SIGEV_THREAD` netlink socket).
pub const LX_OBJ_PIN: u64 = 3;
/// `SYS_LX_OBJ` operation: `(token)`: lets a kept descriptor go.
pub const LX_OBJ_UNPIN: u64 = 4;
/// `SYS_LX_OBJ` operation: `(token, buf, len)`: queues `len` bytes as a notification
/// message on a kept descriptor (a netlink socket).
pub const LX_OBJ_NOTIFY: u64 = 5;
/// `SYS_LX_OBJ` operation: `(request id, buf, len)`: the caller's `comm` (bpf's
/// `get_current_comm`), NUL-padded to `len` (at most 16) bytes.
pub const LX_OBJ_COMM: u64 = 6;
/// `SYS_LX_OBJ` operation, **temporary** (until the VFS moves, step 6): `(request id, fd,
/// buf) -> length`: the path of the caller's file descriptor `fd` (at most 4096 bytes; a bpf
/// cgroup attachment names its cgroup by a directory descriptor).
pub const LX_OBJ_FDPATH: u64 = 7;
/// `SYS_LX_OBJ` operation: `(buf, len)`: the complete list of bpf device programs attached
/// to cgroups, which the kernel runs itself on device opens and `mknod`s: entries of
/// `[u32 cgroup length, cgroup path below /sys/fs/cgroup, u32 instruction count, the
/// instructions (8 bytes each)]`. `-EINVAL` if one is refused (it uses maps, or fails the
/// kernel's checks); the kernel then keeps its previous list.
pub const LX_OBJ_BPF_DEVICE: u64 = 8;

/// Most bytes of an object's name in [`LxObjDesc`].
pub const LX_OBJ_NAME_MAX: usize = 104;

/// The description of a new server object for [`LX_OBJ_INSTALL`].
#[repr(C)]
#[derive(Clone, Copy)]
pub struct LxObjDesc {
    /// Its slot (`0..LX_OBJ_SLOTS`; the server initializes the readiness slot first).
    pub slot: u32,
    /// `LX_OBJ_KIND_*`.
    pub kind: u32,
    /// Linux `O_CLOEXEC` and `O_NONBLOCK` bits.
    pub flags: u32,
    /// `st_mode` (file type and permissions).
    pub mode: u32,
    /// `st_uid`.
    pub uid: u32,
    /// `st_gid`.
    pub gid: u32,
    /// Bytes of `name` used.
    pub name_len: u32,
    /// Unused (0).
    pub pad: u32,
    /// What `/proc/<pid>/fd/N` shows (`/name` for a message queue, `anon_inode:bpf-map`).
    pub name: [u8; LX_OBJ_NAME_MAX],
    /// Group 13: a value the kernel may read back from the descriptor (a pidfd's process;
    /// a Unix socket's or pipe's inode number for `fstat`; 0: none).
    pub tag: u64,
    /// wave6 G21: the service's own key for the object (never read by the kernel), given
    /// back by `LX_SVC_LIST` so that a restarted instance can rebind the object (design
    /// 5.1: vfs-server's objset/object/generation, lx-net's net-server handle, ...).
    pub key: u64,
}

// Group 13 (wave 5, step 4): Unix sockets, pipes, eventfd, timerfd, signalfd, pidfd
// ----------------------------------------------------------------------------------------

/// The read end of a pipe (or a FIFO opened for reading).
pub const LX_OBJ_KIND_PIPE_R: u32 = 16;
/// The write end of a pipe (or a FIFO opened for writing).
pub const LX_OBJ_KIND_PIPE_W: u32 = 17;
/// A Unix socket.
pub const LX_OBJ_KIND_UNIX: u32 = 18;
/// An eventfd.
pub const LX_OBJ_KIND_EVENTFD: u32 = 19;
/// A timerfd.
pub const LX_OBJ_KIND_TIMERFD: u32 = 20;
/// A signalfd.
pub const LX_OBJ_KIND_SIGNALFD: u32 = 21;
/// A pidfd.
pub const LX_OBJ_KIND_PIDFD: u32 = 22;
/// A FIFO opened `O_RDWR` (a read and a write end in one).
pub const LX_OBJ_KIND_PIPE_RW: u32 = 23;

/// [`LxCall::obj_flags`] bit: a transfer the kernel makes with its own buffer (`splice`,
/// `sendfile`, io_uring, aio's eventfd): `args[1]` is [`LX_KBUF_ADDR`], whose bytes are all in
/// the copy area (in for a write, out for a read). The server must answer at once (never
/// `LX_REPLY_PENDING`: `-EAGAIN` instead; the kernel waits on the readiness word) and posts
/// no `SIGPIPE` (the kernel does).
pub const LX_OBJ_FLAGS_KBUF: u64 = 1 << 60;
/// `args[1]` of a kernel-buffer call: not a user address (a fallback to the client memory
/// primitives fails with `-EFAULT`).
pub const LX_KBUF_ADDR: u64 = 0xFFFF_FF80_0000_0000;

/// `SYS_LX_OBJ` operation (descriptor passing, `SCM_RIGHTS`): `(request id, buf, n)`: keeps
/// `n` descriptors of the caller for the server. `buf` (server memory) holds `n` entries of
/// three u64: in `[0]` the descriptor; out `[1]` a token, `[2]` what it is:
/// `slot | kind << 32 | 1 << 63` for one of this server's objects, 0 for a kernel
/// descriptor. All or nothing (`-EBADF` names no entry).
pub const LX_OBJ_TAKE: u64 = 9;
/// `SYS_LX_OBJ` operation: `(request id, buf, n | flags << 32)`: installs kept descriptors
/// in the caller's table (`flags`: `O_CLOEXEC`). Entries of two u64: in `[0]` a token, out
/// `[1]` the new descriptor. Installed tokens are used up; on an error (`-EMFILE`) the
/// entries not installed keep their tokens and their `[1]` is `u64::MAX`.
pub const LX_OBJ_GIVE: u64 = 10;
/// `SYS_LX_OBJ` operation: `(buf, n)`: lets `n` kept descriptors go (u64 tokens).
pub const LX_OBJ_DROP: u64 = 11;
/// `SYS_LX_OBJ` operation: `(slot)`: how many kernel references hold the server object in
/// `slot` (descriptors, kept descriptors, calls in flight); 0 if none.
pub const LX_OBJ_REFS: u64 = 12;
/// `SYS_LX_OBJ` operation: `(pid)`: 1 if Linux process `pid` runs, 2 if it has exited (a
/// zombie), `-ESRCH` if there is none (pidfd).
/// wave17 G17-A review: `(id, LX_OBJ_PROC_NAMED | req)`: `id` as request `req`'s caller
/// names it (`pidfd_open`: its process view's inward rule; one outside its view, `-ESRCH`);
/// the answer is then `sys << 2 | state` (the system-wide ID and 1 or 2 as above).
pub const LX_OBJ_PROC: u64 = 13;
/// [`LX_OBJ_PROC`]'s second word: the first is a view ID of request `word & !flag`'s caller.
pub const LX_OBJ_PROC_NAMED: u64 = 1 << 63;
/// `SYS_LX_OBJ` operation: `(slot, mask)`: the signals signalfd `slot` takes (the kernel
/// answers `poll` on it from the process's pending signals).
pub const LX_OBJ_SIGMASK: u64 = 14;

/// Native system call `SYS_LX_TIMER` (62) operation: `(cookie, ns)`: notify
/// [`LX_NOTE_TIMER`] once the kernel's monotonic clock reaches `ns` (re-arming a cookie
/// replaces its deadline). Checked at every timer tick (10 ms).
pub const LX_TIMER_ARM: u64 = 0;
/// `SYS_LX_TIMER` operation: `(cookie)`: forget the timer.
pub const LX_TIMER_CANCEL: u64 = 1;
/// `SYS_LX_TIMER` operation: returns the kernel's monotonic clock (ns since boot).
pub const LX_TIMER_NOW: u64 = 2;
// wave6 G25 begin
/// `SYS_LX_TIMER` operation: maps the clock's read-only state page (the vDSO's `[vvar]`,
/// layout [`LxVvar`]) into the caller and returns its address: the server reads the
/// monotonic clock without a system call.
pub const LX_TIMER_VVAR: u64 = 3;
/// w26-p: `SYS_LX_TIMER` operation `(cookie, ns)`: as [`LX_TIMER_ARM`], and the timer also
/// fires at once (an early [`LX_NOTE_TIMER`]) when the wall clock was set or the machine
/// woke from S3: for deadlines on the wall clock or `CLOCK_BOOTTIME`, which the server
/// works out again (and `TFD_TIMER_CANCEL_ON_SET`).
pub const LX_TIMER_ARM_CLOCK: u64 = 4;
/// w26-p review 2: `SYS_LX_TIMER` operation: returns the clock-set generation (moves on
/// at every `clock_was_set`, never 0). Passed back in bits 8.. of [`LX_TIMER_ARM_CLOCK`]
/// (`LX_TIMER_ARM_CLOCK | gen << 8`), it closes the gap between reading the clock and
/// arming: a generation that moved on meanwhile fires the timer at once (its deadline is
/// worked out again). 0 there: not checked.
pub const LX_TIMER_CLOCK_GEN: u64 = 5;

/// The clock's state page ([`LX_TIMER_VVAR`]; the vDSO's `[vvar]`): under sequence counter
/// `seq` (odd: being written), monotonic ns = `base_ns` + ((TSC - `base_tsc`) * `mult` +
/// `base_frac`) >> 32 (`mult` 0: `base_ns`); wall clock = monotonic + `wall_ns`.
#[repr(C)]
pub struct LxVvar {
    /// Sequence counter (odd while the kernel writes).
    pub seq: u64,
    /// Monotonic ns at `base_tsc`.
    pub base_ns: u64,
    /// Fraction of a ns at `base_tsc` (32 bits).
    pub base_frac: u64,
    /// TSC at `base_ns`.
    pub base_tsc: u64,
    /// ns per TSC tick (32.32 fixed point; 0: no TSC).
    pub mult: u64,
    /// Wall clock minus monotonic clock (ns).
    pub wall_ns: i64,
    /// w26-p: the time spent asleep (S3) since boot (ns): `CLOCK_BOOTTIME` = monotonic + this.
    pub slept_ns: u64,
}
// wave6 G25 end
/// Notification: timer `a` (a cookie) armed for `b` expired.
pub const LX_NOTE_TIMER: u64 = 6;
/// Notification (signalfd): a signal in mask `b` became pending for thread `a` (0: for
/// the process `c`).
pub const LX_NOTE_SIGNAL: u64 = 7;

/// Kernel to linux-server's main thread: the text of `/proc/net/unix`; the text goes to
/// [`LX_PROC_KEYS_TEXT_OFF`] (reply `args[0]`: its length).
pub const MSG_LX_PROC_NET_UNIX: u32 = 0xA003;

/// Hydra-private call numbers the kernel forwards on behalf of the current Linux thread
/// (not reachable from user mode: the table only routes numbers below 512 and
/// [`LX_NULL_NR`]). `LX_KCALL_REOPEN(fd, access)`: opening `/proc/self/fd/N` of a pipe: a
/// new descriptor for the same pipe (`args[1]`: `O_RDONLY` or `O_WRONLY`, plus
/// `O_CLOEXEC`/`O_NONBLOCK`), object in [`LxCall::obj`].
pub const LX_KCALL_REOPEN: u64 = 0x6780;
/// `LX_KCALL_PIDFD(pid, flags)`: a new pidfd for process `pid` in the caller's table
/// (`clone(CLONE_PIDFD)`, `SO_PEERPIDFD` of a kernel socket).
pub const LX_KCALL_PIDFD: u64 = 0x6781;
/// `LX_KCALL_FCNTL(fd, cmd, arg)`: `fcntl` commands of server objects
/// (`F_GETPIPE_SZ`, `F_SETPIPE_SZ`).
pub const LX_KCALL_FCNTL: u64 = 0x6782;
/// `LX_KCALL_FIFO(ino, flags, generation)`: `open` of FIFO node `ino` (permissions checked by
/// the kernel): a pipe end in the caller's table, waiting for the other side as Linux does.
/// wave24 24-O: `generation` (its low 32 bits; 0: not known) tells a newer node under a reused
/// number from the old one: each has a pipe of its own. vfs-server's redirected FIFO open
/// carries it in the redirect's tail.
pub const LX_KCALL_FIFO: u64 = 0x6783;
// Network sockets in linux-server (Group 12, wave 5, step 3)
// ----------------------------------------------------------------------------------------
//
// AF_INET, AF_INET6 and AF_NETLINK sockets are server objects; linux-server is
// net-server's second client (its part of the window: [`NETS_LX_DATA_OFF`], its tag
// [`NETS_CLIENT_LX`]). net-server's doorbell reaches it as a notification
// ([`NOTIFY_LX_NET`]), and it relays the readiness of its sockets to their objects'
// readiness words (`docs/linux-server-design.md`, step 3 as built).

/// Notification bit ([`MSG_SVC_NOTIFY`]): net-server rang its doorbell (socket readiness
/// changed: new entries in its event ring).
pub const NOTIFY_LX_NET: u64 = 4;
/// Notification bit: net-server went away (its sockets are dead; a new one may come).
pub const NOTIFY_LX_NET_GONE: u64 = 8;
/// Kind of a server object: an `AF_INET` or `AF_INET6` socket.
pub const LX_OBJ_KIND_INET: u32 = 7;
/// Kind of a server object: an `AF_NETLINK` socket (routing or uevent).
pub const LX_OBJ_KIND_NETLINK: u32 = 8;
/// [`LxCall::obj_flags`] bit of a socket call (routed by family or descriptor): the caller
/// is in a network namespace of its own (it sees only loopback). Never set together with
/// [`LX_OBJ_FLAGS_AT1`].
pub const LX_OBJ_FLAGS_NETNS: u64 = 1 << 61;
// wave16 GS begin
/// [`LxCall::obj_flags`] bit of a socket call: the network capabilities in
/// [`LxCall::caps`] hold only over the caller's own network namespace
/// ([`LxCall::net_ns`], which its user namespace made), not over another namespace's
/// socket or links.
pub const LX_OBJ_FLAGS_NSCAPS: u64 = 1 << 58;

/// The network capabilities: `CAP_NET_BIND_SERVICE`, `CAP_NET_BROADCAST`, `CAP_NET_ADMIN`,
/// `CAP_NET_RAW` (what [`LX_OBJ_FLAGS_NSCAPS`] scopes).
pub const LX_NET_CAPS: u64 = (1 << 10) | (1 << 11) | (1 << 12) | (1 << 13);

/// Capabilities `caps` of a socket call (with `obj_flags`) from network namespace
/// `own_ns`, over namespace `ns` (a socket's, or the target of a link change): without the
/// network ones when they hold only over the caller's own namespace
/// ([`LX_OBJ_FLAGS_NSCAPS`]) and `ns` is another (Linux's `ns_capable(net->user_ns, ...)`).
/// Stricter than Linux in one case: a second network namespace that the same user namespace
/// made is refused too (the service knows only the caller's own namespace, not who made
/// another; bubblewrap, Flatpak and Chromium use one).
pub const fn nscaps_over(caps: u64, obj_flags: u64, own_ns: u32, ns: u32) -> u64 {
    if obj_flags & LX_OBJ_FLAGS_NSCAPS != 0 && ns != own_ns {
        caps & !LX_NET_CAPS
    } else {
        caps
    }
}
// wave16 GS end
/// `SYS_LX_OBJ` operation: `(request id, port, access)`: Landlock's check of a TCP `bind`
/// (access 1) or `connect` (2) to `port` for the request's caller: 0 or `-EACCES`.
pub const LX_OBJ_NETCHECK: u64 = 16;
/// `SYS_LX_OBJ` operation: `(request id, signal)`: posts `signal` to the request's calling
/// thread (`SIGPIPE` of a send on a broken connection).
pub const LX_OBJ_SIGTHREAD: u64 = 17;
/// Kernel to linux-server's main thread: the text of `/proc/net/<file>` (`args[0]`: 0 `tcp`,
/// 1 `tcp6`, 2 `udp`, 3 `udp6`, w23-r: 4 `dev`, 5 `route`, 6 `arp`; `args[1]`: the reader's
/// network namespace) to [`LX_PROC_KEYS_TEXT_OFF`]. Reply [`MSG_LX_REPLY`], `args[0]` its
/// length.
pub const MSG_LX_PROC_NET: u32 = 0xA002;
// wave8 GH begin
/// Kernel to the main thread of the network service's host (lx-net, or linux-server when
/// co-located): device announcements for its uevent netlink sockets (`lx::hotplug`). The
/// window at [`LX_PROC_KEYS_TEXT_OFF`] holds `args[1]` messages, `[u32 group][u32 length]
/// [bytes]` each (little-endian), `args[0]` bytes in all; each goes to the uevent sockets
/// bound to its group (1: the kernel's format, 2: udev's). Reply [`MSG_LX_REPLY`],
/// `args[0]` the number of sockets reached (negative: an error).
pub const MSG_LX_UEVENT: u32 = 0xA004;
// wave8 GH end
/// `SYS_SVC_CALL` timeout bit: a hand-off call (only linux-server calling net-server: its
/// socket requests answer at once, like the kernel's own hand-off socket calls).
pub const SVC_CALL_HANDOFF: u64 = 1 << 62;
/// `SYS_LX_OBJ` operation: `(request id, net-server handle, readiness word seen)`: the
/// request waits on the handle (a socket call that must block). 1: the handle's readiness
/// word is no longer the one seen (try the call again now); 0: registered: the kernel's
/// net-server doorbell completes the request with [`LX_RETRY`] when the handle has an event,
/// and the caller makes the call again (the server answers it "pending" as usual).
pub const LX_OBJ_NETWAIT: u64 = 18;
/// `SYS_LX_OBJ` operation: `(request id)`: withdraws its net wait; 1 if it was still
/// registered (the server then answers the request itself), 0 if not.
pub const LX_OBJ_NETCANCEL: u64 = 19;
/// `SYS_LX_OBJ` operation: `(on)`: linux-server keeps socket calls that need net-server's
/// events relayed to its main thread (on), or none any more (the kernel then relays only
/// while an Internet socket is watched by `poll`/`select`/`epoll`).
pub const LX_OBJ_RELAY: u64 = 20;
/// The answer to a forwarded call that means "make the same call again" (a net wait ended):
/// handled by the kernel's forwarding, never seen by a Linux program (not an errno).
pub const LX_RETRY: i64 = -4097;

// wave6 G23 begin: memory objects (`SYS_LX_MEM`, native syscall 64; kernel side `crate::lx::mem`)
/// `SYS_LX_MEM` operation: `(size, flags, key) -> handle`: a new anonymous memory object of
/// `size` bytes (rounded up to pages), zero-filled, pages allocated on first touch. With
/// [`LX_MEM_KEPT`] it is a *kept* object: owned by the service registry, found again by
/// `(service, key)` after a restart (`key` 0 is reserved); the result then has
/// [`LX_MEM_EXISTED`] set when the object already existed (its contents survived).
pub const LX_MEM_ANON: u64 = 1;
/// `SYS_LX_MEM` operation: `(size, *dev_addr) -> handle`: physically contiguous, pinned,
/// zeroed memory the caller's device may reach (as `SYS_DMA_ALLOC`, at most 16 MiB); its
/// device address is stored at `dev_addr` (if not 0).
pub const LX_MEM_DMA: u64 = 2;
/// `SYS_LX_MEM` operation: `(handle, offset, len, prot) -> addr`: maps `len` bytes of the
/// object from byte `offset` (page-aligned) into the caller, shared.
pub const LX_MEM_MAP: u64 = 3;
/// `SYS_LX_MEM` operation: `(addr, len)`: unmaps a range of the caller.
pub const LX_MEM_UNMAP: u64 = 4;
/// `SYS_LX_MEM` operation: `(handle)`: drops the caller's handle (mappings stay).
pub const LX_MEM_CLOSE: u64 = 5;
/// `SYS_LX_MEM` operation: `(handle, peer endpoint) -> the peer's handle`: the design's
/// `LX_SVC_SHARE`: the same object in another service's table (the caller tells the peer
/// the number itself).
pub const LX_MEM_SHARE: u64 = 6;
/// `SYS_LX_MEM` operation: `(handle) -> pages | flags << 48` (bit 48: kept, bit 49: DMA).
pub const LX_MEM_INFO: u64 = 7;
/// `SYS_LX_MEM` operation: `(key)`: the caller's service drops its kept object `key`.
pub const LX_MEM_UNKEEP: u64 = 8;
/// [`LX_MEM_ANON`] flag: a kept object.
pub const LX_MEM_KEPT: u64 = 1;
/// [`LX_MEM_ANON`] result bit: the kept object existed already.
pub const LX_MEM_EXISTED: i64 = 1 << 32;
/// Largest anonymous memory object (1 GiB).
pub const LX_MEM_MAX: u64 = 1 << 30;
/// Most handles one service holds at once.
pub const LX_MEM_HANDLES: usize = 4096;

/// A service's answer to a forwarded `mmap` (nr 9) of one of its objects: map the memory
/// object `handle` (in the answering service's table), starting at object page `pgoff`;
/// `read_only` refuses a writable shared mapping (`EACCES`). Negative answers are errnos.
pub const fn lx_mmap_answer(handle: u32, pgoff: u64, read_only: bool) -> i64 {
    ((handle as u64 & 0x7FFF) | (read_only as u64) << 15 | (pgoff & 0x7FFF_FFFF_FFFF) << 16) as i64
}

/// The parts of an [`lx_mmap_answer`]: `(handle, pgoff, read_only)`.
pub const fn lx_mmap_parts(answer: i64) -> (u32, u64, bool) {
    let a = answer as u64;
    ((a & 0x7FFF) as u32, a >> 16 & 0x7FFF_FFFF_FFFF, a >> 15 & 1 == 1)
}
// wave6 G23 end
// ----------------------------------------------------------------------
// wave6 G20 begin: calls between services (design 4.2; Group 20)
// ----------------------------------------------------------------------

/// [`LX_NULL_NR`] operation (wave 6, Group 20): linux-server makes `arg1` null calls to
/// net-server (`MSG_SUPERVISOR_PING`) and returns the nanoseconds they took in all.
/// `arg2` bit 0: as hand-off calls ([`SVC_CALL_HANDOFF`], wave 5's way), else queued (the
/// direct path when net-server is parked).
pub const LX_NULL_SVC_RTT: u64 = 5;
/// [`LX_NULL_NR`] operation (wave 6, Group 20): linux-server makes `arg1` direct calls
/// (`SYS_SVC_DCALL`, op [`LX_DCALL_OP_NULL`]) to service `arg2` and returns the nanoseconds
/// they took in all.
pub const LX_NULL_DCALL_RTT: u64 = 6;
/// `SYS_SVC_RECV` flag (`arg2`, next to [`RECV_NOTIFY`]): first answer the request whose ID
/// is in `r10` with the message at `arg1` (as `SYS_SVC_REPLY`), then receive into the same
/// message, in one system call. A caller on the direct path gets the CPU back when the
/// server parks to wait (`ipc::service::reply_recv`).
pub const RECV_REPLY: u64 = 1 << 61;
/// With [`RECV_REPLY`]: answer only, without receiving (returns ID 0 with no bits): the
/// caller gets the CPU at once and the server stays ready to go on with work it has right
/// away (net-server's loopback frames), on another CPU or after the caller.
pub const RECV_YIELD: u64 = 1 << 60;
/// wave17 GB (review 1): `SYS_SVC_RECV` flag next to [`RECV_NOTIFY`]: do not wait (a request
/// or raised bits if there are some, else ID 0 with no bits at once): usb-driver without
/// an interrupt looks for input requests between looks at its event ring.
pub const RECV_POLL: u64 = 1 << 59;
/// The `nr` of a direct call between services (`SYS_SVC_DCALL`) in the callee's `LxCall`:
/// `args = [op, in, out, in_len, out_cap, from_svc]` (`lx::dcall`).
pub const LX_DCALL_NR: u64 = 0x6800;
/// The null operation of a direct call: answered at once (allowed between any two
/// services: it cannot wait).
pub const LX_DCALL_OP_NULL: u64 = 0;
/// Test operation of a direct call (linux-server, the test service): the input back as the
/// output; the result is its length.
pub const LX_DCALL_OP_ECHO: u64 = 1;
/// Test operation of a direct call: the result is the process id the call carries (the
/// program the caller served: delegation).
pub const LX_DCALL_OP_WHO: u64 = 2;
/// Test operation of a direct call (the test service): the input is an address in the
/// program the call is made for; the result is the 8 bytes there (read with that program's
/// request id: delegation), top bit cleared.
pub const LX_DCALL_OP_PEEK: u64 = 3;
/// Test operation of a direct call (the test service): sleeps the milliseconds in the input
/// (8 bytes), then answers 0 (kill tests).
pub const LX_DCALL_OP_SLOW: u64 = 4;
/// [`LX_NULL_NR`] operation (wave 6, Group 20): one direct call from linux-server to
/// service `arg1`, operation `arg2`, input the 8 bytes of `arg3`; returns the result (for
/// [`LX_DCALL_OP_ECHO`]: the 8 bytes that came back).
pub const LX_NULL_DCALL: u64 = 7;
/// Notification kind: a post from another service (`SYS_SVC_POST`): `a` = from svc | op <<
/// 32 | target svc << 56, `b`, `c` = up to 16 bytes of data.
pub const LX_NOTE_POST: u64 = 8;
// wave6 G20 end
// wave6 G21 begin: restart support (`crate::lx::restart`, design section 5)
// ----------------------------------------------------------------------------------------

/// Group 21's ops of `SYS_LX_SVC` (72, Group 19's): 16-23.
/// `SYS_LX_SVC` op: `(size) -> address`: maps the calling service's kept-state object
/// (created zeroed the first time, and again after the ladder reset it), at most 2 MiB.
/// Whether it is new: [`LX_SVC_INFO`] bit 24.
pub const LX_SVC_KEPT: u64 = 16;
/// `SYS_LX_SVC` op: `(buf, cap, start) -> n`: the live objects of the calling service from
/// slot `start` on, as [`LxSvcObj`] entries (at most `cap`).
pub const LX_SVC_LIST: u64 = 17;
/// `SYS_LX_SVC` op: `(slot)`: the restarted instance cannot rebind that object: it goes
/// stale (its calls fail with its kind's error, it polls `POLLERR | POLLHUP`).
pub const LX_SVC_DEAD: u64 = 18;
/// `SYS_LX_SVC` op: adopt every listed object not marked dead (Transparent restarts; before
/// `LX_CTL_ONLINE`; without it every old object goes stale at `LX_CTL_ONLINE`).
pub const LX_SVC_ADOPT: u64 = 19;
/// `SYS_LX_SVC` op: `-> configured class | current class << 4 | crashes << 8 (16 bits) |
/// kept-state new << 24` (classes: 0 Transparent, 1 FailObjects, 2 EndLinux).
pub const LX_SVC_INFO: u64 = 20;

/// One entry of [`LX_SVC_LIST`].
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct LxSvcObj {
    /// The object's slot.
    pub slot: u32,
    /// `LX_OBJ_KIND_*`.
    pub kind: u32,
    /// The key the service gave it at install ([`LxObjDesc::key`]).
    pub key: u64,
}
/// [`LX_TEST_NR`] operation (Group 21): adds 1 to the test service's counter in its kept
/// state and returns the new value (not idempotent: a crash while it is served gives `EIO`).
pub const LX_TEST_KEPT_INC: u64 = 20;
/// [`LX_TEST_NR`] operation (Group 21): the kept counter.
pub const LX_TEST_KEPT_GET: u64 = 21;
// wave6 G21 end
// ----------------------------------------------------------------------------------------
// wave6 G19 begin: services (wave 6, Group 19, docs/linux-services-design.md section 3)
// ----------------------------------------------------------------------------------------
//
// The kernel routes each forwarded call to the service that owns it. A service id names a
// Linux-facing service; several ids may be served by one process (co-located: their
// registry entries name the same endpoint). Request ids carry the id of the process's
// table (`id = host << 56 | sequence`).

/// A service id (0: the kernel).
pub type SvcId = u8;
/// The kernel (not forwarded).
pub const LXS_KERNEL: SvcId = 0;
/// linux-server: everything not split out yet.
pub const LXS_LINUX: SvcId = 1;
/// vfs-server (wave 7).
pub const LXS_VFS: SvcId = 2;
/// Internet and netlink sockets.
pub const LXS_NET: SvcId = 3;
/// Unix sockets, pipes, FIFOs, eventfd, timerfd, signalfd, pidfd, POSIX and System V IPC.
pub const LXS_IPC: SvcId = 4;
/// Process and signal policy, `/proc`.
pub const LXS_PROC: SvcId = 5;
/// Display (DRM).
pub const LXS_DISPLAY: SvcId = 6;
/// Input (evdev).
pub const LXS_INPUT: SvcId = 7;
/// Sound (ALSA).
pub const LXS_SOUND: SvcId = 8;
/// Terminals.
pub const LXS_TTY: SvcId = 9;
/// Keys and bpf (lx-sec).
pub const LXS_SEC: SvcId = 10;
/// The test service (`userland/drivers/svc-test`).
pub const LXS_TEST: SvcId = 11;
// wave15 GO begin: mach-server (macOS Mach IPC)
/// mach-server: Mach ports, messages and semaphores (`userland/drivers/mach-server`).
pub const LXS_MACH: SvcId = 12;
// wave15 GO end
/// w30-u: video-server (V4L2 cameras, `userland/drivers/video-server`).
pub const LXS_VIDEO: SvcId = 13;
/// Size of the registry.
pub const LXS_MAX: usize = 16;
/// The services' names (boot words `lx.<name>=kernel|linux`, logs).
pub const LXS_NAMES: [&str; LXS_MAX] = ["kernel", "linux", "vfs", "net", "ipc", "proc", "display", "input", "sound", "tty", "sec", "test", "mach", "video", "s14", "s15"];

/// Endpoint of vfs-server (wave 7).
pub const ENDPOINT_VFS_SERVER: u32 = 0x2D;
/// Endpoint of lx-net, once split out.
pub const ENDPOINT_LX_NET: u32 = 0x2E;
/// Endpoint of lx-ipc, once split out.
pub const ENDPOINT_LX_IPC: u32 = 0x2F;
/// Endpoint of lx-proc, once split out.
pub const ENDPOINT_LX_PROC: u32 = 0x30;
/// Endpoint of lx-sec (keys, bpf), once split out.
pub const ENDPOINT_LX_SEC: u32 = 0x31;
/// Endpoint of the test service.
pub const ENDPOINT_SVC_TEST: u32 = 0x32;
// wave15 GO begin
/// Endpoint of mach-server (wave 15: macOS Mach IPC).
pub const ENDPOINT_MACH_SERVER: u32 = 0x34;
/// mach-server's calls (Hydra-private numbers 0x6720..=0x672F, routed to [`LXS_MACH`]; the
/// layouts are in `userland/drivers/mach-server/src/main.rs`): `mach_msg`.
pub const LX_MACH_MSG: u64 = 0x6720;
/// mach-server: the receive of a set-aside message into out-of-line memory the kernel mapped.
pub const LX_MACH_MSG_OOL: u64 = 0x6721;
/// mach-server: the port-right traps (`args[0]` = the trap number).
pub const LX_MACH_PORT: u64 = 0x6722;
/// mach-server: the semaphore traps (`args[0]` = the trap number).
pub const LX_MACH_SEM: u64 = 0x6723;
/// mach-server: counts for tests.
pub const LX_MACH_INFO: u64 = 0x6724;
// wave15 GO end

/// Request ids: bits 56..63 hold the id of the table (the serving process's host id).
pub const LX_REQ_SVC_SHIFT: u32 = 56;

/// The host id of request `id`.
pub const fn lx_req_svc(id: u64) -> SvcId {
    (id >> LX_REQ_SVC_SHIFT) as SvcId
}

/// Most redirects of one call (then `-ELOOP`).
pub const LX_REDIR_MAX: u32 = 4;
/// Internal result of a redirected call (never seen by a program).
pub const LX_REDIRECTED: i64 = -4100;

/// `LX_KCALL_DEVOPEN(rdev, flags)`: `open` of a character device whose major a service
/// claimed ([`LX_SVC_CLAIM_MAJOR`]), with [`LxCall::dev`] = `rdev`: the service installs a
/// descriptor ([`LX_OBJ_INSTALL`]) and answers its number.
pub const LX_KCALL_DEVOPEN: u64 = 0x6784;

/// The test service's call (a Hydra-private number, routed to [`LXS_TEST`]). `arg0` is the
/// operation: [`LX_TEST_NULL`], [`LX_TEST_OBJ`], ...
pub const LX_TEST_NR: u64 = 0x6711;
/// [`LX_TEST_NR`]: return 0 at once.
pub const LX_TEST_NULL: u64 = 0;
/// [`LX_TEST_NR`]: a new test object (`arg1`: `O_CLOEXEC`/`O_NONBLOCK`); returns its descriptor.
/// Writing `r`/`w`/`c` makes it readable / writable / clears both; reading gives `svc-test N`.
pub const LX_TEST_OBJ: u64 = 1;
/// [`LX_TEST_NR`]: answer later (pending): `arg1` ms, then [`LX_TEST_PENDING_RESULT`].
pub const LX_TEST_PENDING: u64 = 2;
/// The answer of [`LX_TEST_PENDING`].
pub const LX_TEST_PENDING_RESULT: i64 = 4242;
/// [`LX_TEST_NR`]: redirect to linux-server (`arg1` = object, `arg2` = tail): linux-server's
/// answer to a redirected [`LX_TEST_NR`] is `0x5000 + redir_obj + 0x100 * redirs + redir_tail`.
pub const LX_TEST_REDIRECT: u64 = 3;
/// [`LX_TEST_NR`]: which process serves it (the test service's process id).
pub const LX_TEST_WHO: u64 = 4;
/// [`LX_TEST_NR`]: add 1 to each of `arg2` bytes at `arg1` of the caller (client memory).
pub const LX_TEST_COPY: u64 = 5;
/// [`LX_TEST_NR`]: redirect to itself `arg1` times more (a loop: `-ELOOP` beyond the limit).
pub const LX_TEST_REDIR_LOOP: u64 = 6;
/// A second test call of the test service, whose entry carries the caller's context
/// (`T_FSCTX`): it answers `pgid | sid << 32` as the kernel gave them in the call.
pub const LX_TEST_CTX_NR: u64 = 0x6712;
/// Hydra's routing query, answered by the kernel itself: `(nr, family)` -> the service id
/// that answers Linux call `nr` now (for `socket`/`socketpair`: of address family `family`),
/// 0 if the kernel does. Tests use it to tell which pieces are forwarded (the per-service
/// switch-back words, decision 17).
pub const LX_ROUTE_NR: u64 = 0x6713;
/// `LX_KCALL_NLDELIVER` (on a netlink socket object, `LxCall::obj`): queue the bytes of a
/// kernel buffer (`args[1]` = `LX_KBUF_ADDR`, `args[2]` bytes) on the socket as a received
/// message (an in-kernel message queue's `SIGEV_THREAD` cookie for glibc).
pub const LX_KCALL_NLDELIVER: u64 = 0x6785;
/// Kind of the test service's objects.
pub const LX_OBJ_KIND_SVCTEST: u32 = 30;
/// The character major the test service claims (Linux's "local/experimental" range).
pub const SVC_TEST_MAJOR: u64 = 240;

/// Native system call 72 `SYS_LX_SVC(op, a, b, c)`: a service's registry operations.
/// `(mask)`: the process events (bit k = notification kind k: FORK 1, EXEC 2, EXIT 3) the
/// calling service wants in its ring.
pub const LX_SVC_SUBSCRIBE: u64 = 0;
/// `SYS_LX_SVC`: `(major, svc)`: `open` of a character device of `major` goes to service
/// `svc` (one hosted by the caller; 0: the caller's own).
pub const LX_SVC_CLAIM_MAJOR: u64 = 1;
/// `SYS_LX_SVC`: the calling process's host id.
pub const LX_SVC_WHOAMI: u64 = 2;
// (ops 3-7: Group 20; 16-23: Group 21)
// wave6 G19 end

// wave7 G7-2 begin: path calls and the kernel's file handles (`crate::lx::fileh`;
// docs/vfs-design.md sections 5-7)
/// [`LxCall::at_kind`]: no descriptor (`AT_FDCWD`, or the call takes none): relative paths
/// start at the current directory ([`LxCall::cwd`]).
pub const LX_AT_CWD: u32 = 0;
/// [`LxCall::at_kind`]: a file handle on the pool (a regular file, link, device node: the
/// kernel's `Vnode`).
pub const LX_AT_FILE: u32 = 1;
/// [`LxCall::at_kind`]: a directory handle on the pool.
pub const LX_AT_DIR: u32 = 2;
/// [`LxCall::at_kind`]: a descriptor that is not a file-service object (a pipe, a socket, a
/// pseudo file of `/proc`, a FUSE file), or no descriptor at that number: the kernel
/// decides (the service answers "redirect to the kernel").
pub const LX_AT_OTHER: u32 = 3;
/// [`LxCall::fs_flags`]: the caller is restricted by Landlock.
pub const LX_FS_LANDLOCK: u32 = 1;
/// [`LxCall::fs_flags`]: fanotify watches exist (opens and changes make events).
pub const LX_FS_FANOTIFY: u32 = 2;
/// [`LxCall::fs_flags`]: the caller's root or current directory is not a plain pool
/// directory (reached through `/proc/<pid>/root`, a pseudo file system, FUSE, tmpfs).
pub const LX_FS_FOREIGN: u32 = 4;
/// [`LxCall::fs_flags`]: the caller's mount namespace has mounts the service does not know
/// yet (until group 7-3 moves the mount tables: any namespace but the initial one).
pub const LX_FS_MOUNTS: u32 = 8;
/// [`LxCall::fs_flags`]: ABAC rules are loaded (paths are noted and checked).
pub const LX_FS_ABAC: u32 = 16;
/// [`LxCall::fs_flags`]: inotify watches exist (changes make events in the kernel).
pub const LX_FS_INOTIFY: u32 = 32;

/// `SYS_LX_REPLY_RECV` with [`LX_REPLY_REDIRECT`] and this result (service 0): the kernel's
/// own code answers the call, in the same trap. The service must not have changed anything.
pub const LX_REDIRECT_KERNEL: i64 = 0;

/// `SYS_LX_OBJ` operation (file service): `(id, *LxFhDesc)`: a new handle in request `id`'s
/// caller's descriptor table; returns the descriptor.
pub const LX_FH_INSTALL: u64 = 32;
/// `SYS_LX_OBJ` operation: `(id, fd, pos)`: sets the offset (a directory's `getdents64`
/// cookie) of the handle at descriptor `fd` of request `id`'s caller.
pub const LX_FH_SEEK: u64 = 33;
/// `SYS_LX_OBJ` operation: `(ino, what, *LxFhChange)`: the service changed object `ino`
/// (or names) through zfs-server: the kernel's caches follow (`LX_FHC_*` in `what`).
pub const LX_FH_CHANGED: u64 = 34;
/// `SYS_LX_OBJ` operation: `(id, *LxFhDesc)`: request `id`'s caller's current directory
/// becomes the directory the descriptor names (its shown path is made as for an install).
pub const LX_FH_CHDIR: u64 = 35;
/// `SYS_LX_OBJ` operation: `(nr, on)`: the service answers Linux call `nr` (on = 1) or no
/// longer (0). Path calls and calls on handles go to the file service only for the numbers
/// it claimed.
pub const LX_FH_CLAIM: u64 = 36;
/// `SYS_LX_OBJ` operation: `(id, fd, *LxFhInfo)`: the handle at descriptor `fd` of request
/// `id`'s caller (for a descriptor inside a call's structure).
pub const LX_FH_INFO: u64 = 37;
/// `SYS_LX_OBJ` operation (for group 7-3's `chroot`): `(id, *LxFhDesc)`: request `id`'s
/// caller's root becomes the directory the descriptor names.
pub const LX_FH_CHROOT: u64 = 38;
/// `SYS_LX_OBJ` operation (for group 7-3's `pivot_root`): `(ns, *[old ino, old mnt, new ino,
/// new mnt])`: every process of mount namespace `ns` whose root or current directory is
/// the old directory moves to the new one; returns how many tables changed.
pub const LX_FH_REROOT: u64 = 39;

/// [`LX_FH_CHANGED`] `what`: names changed (created, removed, renamed, linked): forget
/// every cached lookup.
pub const LX_FHC_NAMES: u64 = 1;
/// [`LX_FH_CHANGED`] `what`: the object's attributes changed: forget them.
pub const LX_FHC_ATTR: u64 = 2;
/// [`LX_FH_CHANGED`] `what`: the object was truncated to [`LxFhChange::size`]: the page
/// cache drops what lies past it.
pub const LX_FHC_TRUNC: u64 = 4;
/// [`LX_FH_CHANGED`] `what`: every object's attributes may have changed (a name removed or
/// moved changes link counts).
pub const LX_FHC_ALL_ATTRS: u64 = 16;
/// [`LX_FH_CHANGED`] `what`: the object lost its last name (unlinked or replaced): the page
/// cache stops keeping it.
pub const LX_FHC_GONE: u64 = 32;

/// Notification to the file service: the kernel changed object `a` (a write, a truncation,
/// its own fallback paths, a name made, removed or moved in directory `a`): forget its
/// attributes, its link target and the names in it (the kernel notes every directory and
/// object a name change touched); `a` = 0: forget every lookup and attribute. A full ring
/// (its `dropped` counter grew) means: forget everything.
pub const LX_NOTE_FSCHANGE: u64 = 9;

/// Longest shown path of a handle ([`LxFhDesc::path`]).
pub const LX_FH_PATH_MAX: usize = 1024;

/// What [`LX_FH_INSTALL`] and [`LX_FH_CHDIR`] make.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct LxFhDesc {
    /// The object.
    pub ino: u64,
    /// Its mount (0: none).
    pub mnt: u32,
    /// Open flags kept with the handle (access mode, `O_APPEND`, `O_NONBLOCK`,
    /// `O_DIRECTORY`, `O_PATH`) plus `O_CLOEXEC` for the descriptor.
    pub flags: u32,
    /// 1: a directory.
    pub is_dir: u32,
    /// How the shown path (`/proc/self/fd`) is made: [`LX_FHP_ABS`] (`path` is absolute),
    /// [`LX_FHP_CWD`] (relative to the caller's current directory) or [`LX_FHP_AT`]
    /// (relative to descriptor `at_fd`).
    pub path_kind: u32,
    /// See [`LxFhDesc::path_kind`].
    pub at_fd: i32,
    /// Bytes used of `path`.
    pub path_len: u32,
    /// Reserved for tmpfs handles (group 7-3: the memory object holding the file's data);
    /// 0 now.
    pub mem: u32,
    /// The path.
    pub path: [u8; LX_FH_PATH_MAX],
    // wave24 24-O begin. Appended.
    /// The generation of the object the service's lookup found (`Attr::generation`; 0: not
    /// checked): the kernel refuses the handle (`ESTALE`) when the object number holds
    /// another object by now (docs/path-cache-design.md 9).
    pub gen: u64,
    // wave24 24-O end
}

impl LxFhDesc {
    /// A descriptor of nothing (every field zero).
    pub const EMPTY: Self = Self { ino: 0, mnt: 0, flags: 0, is_dir: 0, path_kind: 0, at_fd: 0, path_len: 0, mem: 0, path: [0; LX_FH_PATH_MAX], gen: 0 };
}

/// [`LxFhDesc::path_kind`]: the path is absolute (in the caller's root).
pub const LX_FHP_ABS: u32 = 0;
/// [`LxFhDesc::path_kind`]: relative to the current directory.
pub const LX_FHP_CWD: u32 = 1;
/// [`LxFhDesc::path_kind`]: relative to descriptor `at_fd`.
pub const LX_FHP_AT: u32 = 2;

/// [`LX_FH_CHANGED`]'s third argument (may be NULL when `what` has no [`LX_FHC_TRUNC`]).
#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct LxFhChange {
    /// The new size ([`LX_FHC_TRUNC`]).
    pub size: u64,
}

/// What [`LX_FH_INFO`] tells about a handle.
#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct LxFhInfo {
    /// The object.
    pub ino: u64,
    /// Its offset.
    pub off: u64,
    /// Its mount.
    pub mnt: u32,
    /// [`LX_AT_FILE`], [`LX_AT_DIR`] or [`LX_AT_OTHER`].
    pub kind: u32,
    /// Its open flags.
    pub flags: u32,
    /// Reserved.
    pub pad: u32,
}
// wave7 G7-2 end
// wave7 G7-1 begin: vfs-server, the file service (wave 7, docs/vfs-design.md sections 5-6)
// ----------------------------------------------------------------------------------------
//
// vfs-server (service `LXS_VFS`, endpoint `ENDPOINT_VFS_SERVER`) walks paths, caches names,
// attributes and links, and answers the file calls routed to it. Its test call
// `LX_VFS_WALK_NR` walks a path and describes what it found; services reach the walk with a
// direct call (`LX_DCALL_NR`, operation `LX_VFS_OP_WALK`).

/// vfs-server's test call (Hydra-private, routed to [`LXS_VFS`] with the caller's context):
/// `(dirfd, path, flags, out *LxVfsWalkOut)`: walks `path` from `dirfd` (`AT_FDCWD`: the
/// working directory) and writes what it found to `out`; returns 0 or `-errno`.
pub const LX_VFS_WALK_NR: u64 = 0x6714;
/// [`LX_VFS_WALK_NR`] flag: do not follow a symbolic link in the last component.
pub const LX_VFS_NOFOLLOW: u64 = 1;
/// [`LX_VFS_WALK_NR`] flag: report a redirect (to the service serving a mount) in the
/// answer instead of making it.
pub const LX_VFS_NOREDIR: u64 = 2;
/// [`LX_VFS_WALK_NR`] flag: bypass vfs-server's caches (every step asks zfs-server).
pub const LX_VFS_NOCACHE: u64 = 4;

/// What [`LX_VFS_WALK_NR`] and [`LX_VFS_OP_WALK`] found.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct LxVfsWalkOut {
    /// The object (inode) number.
    pub ino: u64,
    /// The mount it lies in (0: the root's own tree).
    pub mnt: u64,
    /// `st_mode`.
    pub mode: u64,
    /// `st_nlink`.
    pub nlink: u64,
    /// Owner.
    pub uid: u64,
    /// Group.
    pub gid: u64,
    /// `st_rdev`.
    pub rdev: u64,
    /// `st_size`.
    pub size: u64,
    /// With [`LX_VFS_NOREDIR`]: the service the path belongs to (0: none, `ino` is valid).
    pub redir_svc: u64,
    /// The redirect's object (see [`LX_VFS_TAIL_TEXT`]).
    pub redir_obj: u64,
    /// Where the other service's part of the path starts in the path argument.
    pub redir_tail: u64,
    /// zfs-server requests this walk made (cache misses).
    pub zfs_requests: u64,
}

/// A redirect's `tail` when the rest of the path is not a suffix of the path argument
/// (symbolic links led there): the redirect's object carries a ticket in bits 32..63, and the
/// target asks vfs-server for the text ([`LX_VFS_OP_REDIR_TEXT`]).
pub const LX_VFS_TAIL_TEXT: u32 = u32::MAX;
/// The redirect objects of vfs-server's boot table (names directly under the caller's
/// root): `proc`.
pub const LX_VFS_PSEUDO_PROC: u64 = 1;
/// See [`LX_VFS_PSEUDO_PROC`]: `sys`.
pub const LX_VFS_PSEUDO_SYS: u64 = 2;
/// See [`LX_VFS_PSEUDO_PROC`]: `dev`.
pub const LX_VFS_PSEUDO_DEV: u64 = 3;

/// Direct-call operation of vfs-server: walk a path. In: [`LxVfsWalkIn`] then the path; out:
/// [`LxVfsWalkOut`]. Result 0 or `-errno`.
pub const LX_VFS_OP_WALK: u64 = 16;
/// Direct-call operation of vfs-server: the rest of a redirected path (in: the ticket, 8
/// bytes; out: the text). Result: its length, or `-ENOENT` if the ticket expired.
pub const LX_VFS_OP_REDIR_TEXT: u64 = 17;

/// The fixed part of [`LX_VFS_OP_WALK`]'s input (the path follows it).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct LxVfsWalkIn {
    /// [`LX_VFS_NOFOLLOW`], [`LX_VFS_NOREDIR`], [`LX_VFS_NOCACHE`].
    pub flags: u64,
    /// The root (inode; 0: the pool root) and its mount.
    pub root: u64,
    /// See [`LxVfsWalkIn::root`].
    pub root_mnt: u64,
    /// Where a relative path starts (inode; 0: the root) and its mount.
    pub base: u64,
    /// See [`LxVfsWalkIn::base`].
    pub base_mnt: u64,
    /// Whose permissions the walk checks.
    pub uid: u32,
    /// See [`LxVfsWalkIn::uid`].
    pub gid: u32,
    /// Effective capabilities.
    pub caps: u64,
    /// Mount namespace.
    pub mnt_ns: u64,
    /// How many of `groups` are used.
    pub ngroups: u64,
    /// Supplementary groups (for the search permission checks).
    pub groups: [u32; LX_GROUPS],
}

// (`LX_NOTE_FSCHANGE`, which vfs-server takes, is in 7-2's block `wave7 G7-2`.)
// wave7 G7-1 end
// wave7 G7-3 begin: mount namespaces for vfs-server's mount tables
// ----------------------------------------------------------------------------------------
/// Notification kind (to vfs-server, the host of [`LXS_VFS`]): mount namespace `a` was made
/// as a copy of namespace `b` (`unshare`/`clone` with `CLONE_NEWNS`), or, with
/// `b` = [`LX_MNTNS_GONE`], namespace `a` has no live process left.
pub const LX_NOTE_MNTNS: u64 = 10;
/// See [`LX_NOTE_MNTNS`].
pub const LX_MNTNS_GONE: u64 = u64::MAX;
// wave7 G7-3 end
// wave7 G7-6 begin: restart without ending programs (vfs-server's kept state)
// ----------------------------------------------------------------------------------------
/// `SYS_LX_OBJ` op (the file service's host only): `LX_FH_NSLIST(buf, cap)` writes the ids
/// (u64) of the mount namespaces that have a live process, at most `cap` of them, to `buf`;
/// returns how many there are (more than `cap`: call again with room). A restarted
/// vfs-server compares them with its kept tables (notes posted while it was down are lost).
/// 7-6 has ops 48..=51.
pub const LX_FH_NSLIST: u64 = 48;
/// [`LX_VFS_WALK_NR`] flag (test hook): instead of a walk, `dirfd` = 1 writes the 64 bytes at
/// `out` to a file of vfs-server's test tmpfs instance (made the first time), 2 reads them
/// back to `out`; returns the number of restarts the instance has lived through. The test
/// shows tmpfs data crossing a vfs-server restart before the mount calls move.
pub const LX_VFS_KTEST: u64 = 0x100;
/// `SYS_LX_MEM` operation: `(buf, cap, from)`: writes the keys (u64, ascending) of the
/// caller's service's kept objects that are `>= from`, at most `cap` of them, to `buf`;
/// returns how many it wrote (fewer than `cap`: that was all). A restarted service frees
/// the kept objects its kept state no longer names.
pub const LX_MEM_KEPTKEYS: u64 = 9;
// wave7 G7-6 end

// wave7 G7-4 begin: pseudo file systems served by linux-server (`/proc`, `/sys`), and the
// kernel's info primitives for them (`crate::lx::info`)
// ----------------------------------------------------------------------------------------
/// Redirect object of a `devpts` mount (see [`LX_VFS_PSEUDO_PROC`]; served by [`LXS_LINUX`]).
pub const LX_VFS_PSEUDO_DEVPTS: u64 = 4;
/// Redirect object of a `cgroup2` (or `cgroup`) mount.
pub const LX_VFS_PSEUDO_CGROUP: u64 = 5;
/// Redirect object of an `mqueue` mount.
pub const LX_VFS_PSEUDO_MQUEUE: u64 = 6;
/// Redirect object of a `binfmt_misc` mount.
pub const LX_VFS_PSEUDO_BINFMT: u64 = 7;
/// Redirect object of a `securityfs` mount.
pub const LX_VFS_PSEUDO_SECURITYFS: u64 = 8;
/// Redirect object of a `debugfs` mount.
pub const LX_VFS_PSEUDO_DEBUGFS: u64 = 9;
/// Redirect object of a `tracefs` mount.
pub const LX_VFS_PSEUDO_TRACEFS: u64 = 10;
/// Redirect object of a `pstore` mount.
pub const LX_VFS_PSEUDO_PSTORE: u64 = 11;
/// Redirect object of a `bpf` mount.
pub const LX_VFS_PSEUDO_BPF: u64 = 12;
/// Redirect object of a `configfs` mount.
pub const LX_VFS_PSEUDO_CONFIGFS: u64 = 13;
/// Redirect object of a `fusectl` mount.
pub const LX_VFS_PSEUDO_FUSECTL: u64 = 14;
/// Redirect object of an `efivarfs` mount.
pub const LX_VFS_PSEUDO_EFIVARFS: u64 = 15;
/// The file system types the Linux services serve: `(type, service, redirect object)`
/// (what vfs-server's mount factory answers for a mount of that type; its root is "/").
pub const LX_VFS_PSEUDO_TYPES: &[(&str, SvcId, u64)] = &[
    ("proc", LXS_PROC, LX_VFS_PSEUDO_PROC),
    ("sysfs", LXS_LINUX, LX_VFS_PSEUDO_SYS),
    ("devtmpfs", LXS_LINUX, LX_VFS_PSEUDO_DEV),
    ("devpts", LXS_LINUX, LX_VFS_PSEUDO_DEVPTS),
    ("cgroup2", LXS_LINUX, LX_VFS_PSEUDO_CGROUP),
    ("cgroup", LXS_LINUX, LX_VFS_PSEUDO_CGROUP),
    ("mqueue", LXS_LINUX, LX_VFS_PSEUDO_MQUEUE),
    ("binfmt_misc", LXS_LINUX, LX_VFS_PSEUDO_BINFMT),
    ("securityfs", LXS_LINUX, LX_VFS_PSEUDO_SECURITYFS),
    ("debugfs", LXS_LINUX, LX_VFS_PSEUDO_DEBUGFS),
    ("tracefs", LXS_LINUX, LX_VFS_PSEUDO_TRACEFS),
    ("pstore", LXS_LINUX, LX_VFS_PSEUDO_PSTORE),
    ("bpf", LXS_LINUX, LX_VFS_PSEUDO_BPF),
    ("configfs", LXS_LINUX, LX_VFS_PSEUDO_CONFIGFS),
    ("fusectl", LXS_LINUX, LX_VFS_PSEUDO_FUSECTL),
    ("efivarfs", LXS_LINUX, LX_VFS_PSEUDO_EFIVARFS),
];

/// Server object kind (linux-server): an open pseudo file (`/proc`, `/sys`): its text is
/// made at open; `lseek` and `pread64` reach the server as [`LX_KCALL_PSEEK`] and
/// [`LX_KCALL_PREAD`]. Its install's `tag` is the inode number and `key` the device number
/// `fstat` reports.
pub const LX_OBJ_KIND_PSEUDO: u32 = 24;
/// The kernel's call on a pseudo-file object: `lseek(obj, offset, whence)` (`args[3]`,
/// `args[4]`); the answer is the new position.
pub const LX_KCALL_PSEEK: u64 = 0x6786;
/// The kernel's call on a pseudo-file object: `pread64` at offset `args[3]` into the
/// kernel buffer (`args[1]`, `args[2]` bytes); the answer is the length read.
pub const LX_KCALL_PREAD: u64 = 0x6787;
/// The `st_dev` of `/proc` pseudo-file objects (and what linux-server's `stat` reports for
/// its `/proc` files).
pub const LX_PSEUDO_DEV_PROC: u64 = 22;
/// See [`LX_PSEUDO_DEV_PROC`]: `/sys`.
pub const LX_PSEUDO_DEV_SYS: u64 = 23;

/// `SYS_LX_OBJ` operation (linux-server's host only): `(request id, pid | tid << 32, *out)`:
/// fills an [`LxTaskInfo`] for process `pid` as the request's caller names it (0: the
/// caller itself), thread `tid` (0: the process's main thread). `-ESRCH`: no such process
/// or thread.
pub const LX_INFO_TASK: u64 = 56;
/// `SYS_LX_OBJ` operation: `(*out, what)`: fills an [`LxSysInfo`]; the memory fields only
/// with [`LX_INFO_SYS_MEM`] in `what` (they cost a walk of the page cache), the CPU times,
/// load and task counts only with [`LX_INFO_SYS_CPU`]. (wave15 GD) `(*out, what, size)`:
/// `size` is the caller's `size_of::<LxSysInfo>()`; at most that much is written, and 0
/// (an older caller) gets the layout before `tsc_khz`/`ucode` were appended.
pub const LX_INFO_SYS: u64 = 57;
/// See [`LX_INFO_SYS`].
pub const LX_INFO_SYS_MEM: u64 = 1;
/// See [`LX_INFO_SYS`].
pub const LX_INFO_SYS_CPU: u64 = 2;
/// [`LX_INFO_TASK`]: in the `pid | tid << 32` word, leave out the memory figures (`vsize`,
/// `rss_*`: a walk of the page tables).
pub const LX_INFO_TASK_NOMEM: u64 = 1 << 63;
/// w26-k: [`LX_INFO_TASK`] with this bit in the word: the low 32 bits are a descriptor of
/// the caller's (a namespace file, `IFLA_NET_NS_FD`): only `net_ns` is filled in, the
/// network namespace it names (lx-net).
pub const LX_INFO_TASK_NSFD: u64 = 1 << 62;
/// w29-a review 1: [`LX_INFO_TASK`] with this bit in the word: the caller's [`LxTaskInfo`]
/// has the `caps` tail (its size is `size_of::<LxTaskInfo>()`). Without it the kernel
/// writes [`LX_TASK_INFO_V1`] bytes, the layout before `caps`, so a service built before
/// it is never overrun (it simply has no capability figures).
pub const LX_INFO_TASK_CAPS: u64 = 1 << 61;
/// See [`LX_INFO_TASK_CAPS`]: `LxTaskInfo`'s size without `caps` (and `faults`).
pub const LX_TASK_INFO_V1: usize = core::mem::size_of::<LxTaskInfo>() - 24 - 32;
/// w30-n: [`LX_INFO_TASK`] with this bit in the word: the caller's [`LxTaskInfo`] has the
/// `faults` tail too (its size is `size_of::<LxTaskInfo>()`; give it with
/// [`LX_INFO_TASK_CAPS`]). Without it the kernel writes at most [`LX_TASK_INFO_V2`] bytes,
/// the layout before `faults` (w29-a callers are never overrun).
pub const LX_INFO_TASK_FAULTS: u64 = 1 << 60;
/// See [`LX_INFO_TASK_FAULTS`]: `LxTaskInfo`'s size without `faults` (w29-a's layout).
pub const LX_TASK_INFO_V2: usize = core::mem::size_of::<LxTaskInfo>() - 32;
/// `SYS_LX_OBJ` operation: `(request id, pid | len << 32, buf)`: the arguments of process
/// `pid` (0: the caller) as `/proc/<pid>/cmdline` shows them (by Linux's rules: the whole argument
/// area, or up to the first NUL after a `setproctitle`). Answers the full length; writes at
/// most `len` bytes.
pub const LX_INFO_ARGS: u64 = 58;
/// `SYS_LX_OBJ` operation: `(request id, pid | len << 32, buf)`: the memory areas of process
/// `pid` (0: the caller) as [`LxMapEntry`] records, each followed by its name and padded to 8
/// bytes. Answers the full length (records that do not fit are left out whole); `-EACCES`
/// when the caller may not see them (the `ptrace` read rule).
pub const LX_INFO_MAPS: u64 = 59;
/// `SYS_LX_OBJ` operation: `(buf, n)`: the system-wide IDs of the Linux processes (for
/// callers in the first PID namespace; the others' `/proc` is the kernel's) (u64 each, at most
/// `n`, ascending); answers how many there are.
pub const LX_INFO_PIDS: u64 = 60;
/// `SYS_LX_OBJ` operation: `(name, name_len | len << 32, buf)`: the UEFI variable of efivarfs file
/// name `name` (`<Name>-<vendor GUID>`): the 4-byte attributes, then the data. Answers the
/// full length; writes at most `len` bytes.
pub const LX_INFO_EFIVAR: u64 = 61;
/// The CPUs [`LxSysInfo`] has room for.
pub const LX_INFO_CPUS: usize = 16;
/// The PID namespace levels [`LxTaskInfo`] has room for.
pub const LX_INFO_NS: usize = 4;

/// What [`LX_INFO_TASK`] tells about a process and one of its threads.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct LxTaskInfo {
    /// Process ID, as the caller sees it.
    pub pid: u64,
    /// Thread ID, as the caller sees it.
    pub tid: u64,
    /// Parent process ID (0: none).
    pub ppid: u64,
    /// Process group.
    pub pgid: u64,
    /// Session.
    pub sid: u64,
    /// The tracing process (0: none).
    pub tracer: u64,
    /// `R` (a thread runs or can run), `S` (all wait) or `Z` (exited, not reaped).
    pub state: u64,
    /// Live threads.
    pub threads: u64,
    /// Start time, in clock ticks since boot.
    pub start: u64,
    /// User CPU time, in clock ticks.
    pub utime: u64,
    /// System CPU time, in clock ticks.
    pub stime: u64,
    /// Waited-for children's user CPU time, in clock ticks.
    pub cutime: u64,
    /// Waited-for children's system CPU time, in clock ticks.
    pub cstime: u64,
    /// Nice value of the thread (-20..19).
    pub nice: i64,
    /// Virtual memory size, in bytes.
    pub vsize: u64,
    /// Resident anonymous pages.
    pub rss_anon: u64,
    /// Resident file pages.
    pub rss_file: u64,
    /// Locked memory, in KiB.
    pub locked_kib: u64,
    /// Real, effective and saved user IDs, then the same for groups.
    pub ids: [u32; 6],
    /// `no_new_privs`.
    pub nnp: u32,
    /// Seccomp mode (0, 1 strict, 2 filter) in the low byte; w27-c: the number of attached
    /// filters above it (`Seccomp_filters:`).
    pub seccomp: u32,
    /// How many of `ns_inits` are used.
    pub ns_depth: u64,
    /// The init process of each PID namespace the process is in below the first (outermost
    /// first): in that namespace that process is 1.
    pub ns_inits: [u64; LX_INFO_NS],
    /// The executable's file name, at most 15 bytes, NUL-padded (`comm`).
    pub comm: [u8; 16],
    // wave13 GFX begin
    /// The FreeBSD jail the process is in (0: none; `ki_jid`).
    pub jail: u32,
    /// Its network namespace (0: the first one; the id net-server's stacks go by).
    pub net_ns: u32,
    // wave13 GFX end
    // wave16 GS begin
    /// How many of `ns_tgids`/`ns_tids` are used (0: an older kernel, read `ns_inits`).
    pub ns_ids_n: u64,
    /// The process's number in each PID namespace it is in, from the caller's down to its
    /// own (`NStgid`).
    pub ns_tgids: [u64; LX_INFO_NS + 1],
    /// The same for the thread (`NSpid`).
    pub ns_tids: [u64; LX_INFO_NS + 1],
    // wave16 GS end
    // w29-a begin
    /// The thread's capability sets (`CapEff`, `CapPrm`, `CapBnd`: effective, permitted,
    /// bounding; inheritable and ambient are always empty). Capabilities valid only inside
    /// the thread's user namespace are shown as they are, as Linux does.
    pub caps: [u64; 3],
    // w29-a end
    // w30-n begin
    /// Page faults (`/proc/<pid>/stat` fields 10-13, `getrusage`): minor and major of the
    /// process (its live and exited threads; one thread's for a thread query), then those of
    /// its waited-for children (and theirs). Major = the fault read a file page from its
    /// object (not in the page cache). Only with [`LX_INFO_TASK_FAULTS`].
    pub faults: [u64; 4],
    // w30-n end
}

/// What [`LX_INFO_SYS`] tells about the system.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LxSysInfo {
    /// Time since boot, in nanoseconds.
    pub now_ns: u64,
    /// CPUs online.
    pub ncpu: u64,
    /// Per CPU: user, system and idle time, in clock ticks.
    pub cpu: [[u64; 3]; LX_INFO_CPUS],
    /// Load averages over 1, 5 and 15 minutes (fixed point, 11 fraction bits).
    pub load: [u64; 3],
    /// Tasks running or ready to run.
    pub running: u64,
    /// Tasks.
    pub tasks: u64,
    /// The highest process ID in use.
    pub last_pid: u64,
    /// Processes.
    pub procs: u64,
    /// Boot time, in seconds since the epoch.
    pub boot_time: u64,
    /// Usable memory, in KiB.
    pub mem_total: u64,
    /// Free memory, in KiB.
    pub mem_free: u64,
    /// The kernel's page cache, in KiB.
    pub cached: u64,
    /// The part of the page cache that can be given back, in KiB.
    pub reclaimable: u64,
    /// Swap, in KiB.
    pub swap_total: u64,
    /// Free swap, in KiB.
    pub swap_free: u64,
    // wave15 GD begin: /proc/cpuinfo
    /// The time stamp counter's rate in kHz (0: not measured yet).
    pub tsc_khz: u64,
    /// The boot CPU's microcode revision (`IA32_BIOS_SIGN_ID` bits 32..64; 0: unknown).
    pub ucode: u64,
    // wave15 GD end
    /// w26-p review 2: the time spent asleep (S3) since boot, ns (`/proc/uptime` counts it,
    /// as Linux's).
    pub slept_ns: u64,
}

impl Default for LxSysInfo {
    fn default() -> Self {
        Self {
            now_ns: 0,
            ncpu: 0,
            cpu: [[0; 3]; LX_INFO_CPUS],
            load: [0; 3],
            running: 0,
            tasks: 0,
            last_pid: 0,
            procs: 0,
            boot_time: 0,
            mem_total: 0,
            mem_free: 0,
            cached: 0,
            reclaimable: 0,
            swap_total: 0,
            swap_free: 0,
            tsc_khz: 0, // wave15 GD
            ucode: 0, // wave15 GD
            slept_ns: 0, // w26-p
        }
    }
}

/// One memory area in [`LX_INFO_MAPS`]'s answer (its name follows, `name_len` bytes, and the
/// record is padded to 8 bytes).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct LxMapEntry {
    /// First address.
    pub start: u64,
    /// Address after the last.
    pub end: u64,
    /// Offset in the mapped object, in bytes.
    pub offset: u64,
    /// [`LX_MAP_R`], [`LX_MAP_W`], [`LX_MAP_X`], [`LX_MAP_SHARED`].
    pub flags: u32,
    /// Length of the name that follows (0: none).
    pub name_len: u32,
}
/// [`LxMapEntry::flags`]: readable.
pub const LX_MAP_R: u32 = 1;
/// [`LxMapEntry::flags`]: writable.
pub const LX_MAP_W: u32 = 2;
/// [`LxMapEntry::flags`]: executable.
pub const LX_MAP_X: u32 = 4;
/// [`LxMapEntry::flags`]: shared.
pub const LX_MAP_SHARED: u32 = 8;
// wave7 G7-4 end

// wave7 G7-5 begin: execve's front half, socket files and FIFOs through the services
// ----------------------------------------------------------------------------------------
//
// `execve`/`execveat` stay the kernel's by number (the new image is built in the caller's
// trap), but the kernel first asks linux-server for the front half: `LX_KCALL_EXEC`. linux-
// server resolves the program, `#!` interpreters and the ELF interpreter with direct calls
// to vfs-server (`LX_VFS_OP_EXEC`, `LX_VFS_OP_READ`) and answers with an [`LxExecPlan`].
// Unix socket path names (`bind`, `connect`) are made and checked by vfs-server
// (`LX_VFS_OP_SOCK`), and vfs-server's `open` of a FIFO redirects to `LXS_IPC` with the
// node's object number as the redirect's object.

/// Kernel call to linux-server ([`LXS_LINUX`]): the front half of `execve`. Arguments:
/// `[dirfd, LX_KBUF_ADDR (out: LxExecPlan + strings), 0 (the path is in the input), flags
/// (AT_SYMLINK_NOFOLLOW), LX_KBUF_ADDR + 0x1000 (in: the base path, as the kernel shows the
/// directory, the working directory and the path, each NUL-terminated), their length]`; the caller's file context as for a file-service call.
/// Result: 0 = the plan was written, [`LX_EXEC_KERNEL`] = the kernel makes the front half
/// itself, `-errno` = `execve` fails with it.
pub const LX_KCALL_EXEC: u64 = 0x6790;
/// [`LX_KCALL_EXEC`]'s answer: the kernel resolves the files itself (paths into other
/// services, mounts, vfs-server down, paths too long for a direct call).
pub const LX_EXEC_KERNEL: i64 = 1;
/// The input buffer address of [`LX_KCALL_EXEC`] (`args[4]`).
pub const LX_KBUF_ADDR_IN: u64 = LX_KBUF_ADDR + 0x1000;
/// The most `#!` levels (`ELOOP` past them).
pub const LX_EXEC_DEPTH: usize = 4;

/// [`LX_KCALL_EXEC`]'s answer (then: `real` bytes of the program's path as
/// `/proc/self/exe` shows it, `npre` NUL-terminated argv strings that replace `argv[0]`,
/// `interp_len` bytes of the ELF interpreter's path).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct LxExecPlan {
    /// The program finally run (object number in the pool).
    pub ino: u64,
    /// The ELF interpreter's object (0: none or not found; see `interp_len`).
    pub interp_ino: u64,
    /// Bytes of the shown path.
    pub real: u32,
    /// argv strings that replace `argv[0]` (0: no script, argv unchanged).
    pub npre: u32,
    /// Bytes of all argv strings (with their NULs).
    pub pre_len: u32,
    /// Bytes of the ELF interpreter's path (0: the program has none, or it was not looked up).
    pub interp_len: u32,
    /// 1: the shown path is the lexical one (`real` is that, no link was resolved).
    pub lexical: u32,
    /// Reserved.
    pub pad: u32,
}

/// Direct-call operation of vfs-server: walk a program (or interpreter) for `execve`. In:
/// the caller's [`LxCall`], an [`LxVfsExecIn`], the path, the absolute path (for the real
/// path). Out: [`LxVfsExecOut`], the first bytes of the file, the real path. Result 0,
/// `-errno`, or [`LX_VFS_KERNEL`].
pub const LX_VFS_OP_EXEC: u64 = 24;
/// Direct-call operation of vfs-server: `(ino, offset, len)` as three u64s: the bytes of pool
/// object `ino` there (at most the output's room). Result: the count.
pub const LX_VFS_OP_READ: u64 = 25;
/// Direct-call operation of vfs-server: a socket node for a Unix socket path name. In: the
/// caller's [`LxCall`], the operation ([`LX_VFS_SOCK_MAKE`], ...) as a u64, then the path.
/// Result: the node's object number, `-errno`, or [`LX_VFS_KERNEL`].
pub const LX_VFS_OP_SOCK: u64 = 26;
/// [`LX_VFS_OP_SOCK`]: make the node (`bind`; `EADDRINUSE` if the name exists).
pub const LX_VFS_SOCK_MAKE: u64 = 1;
/// [`LX_VFS_OP_SOCK`]: the node `connect` names (`ECONNREFUSED` if not a socket, `EACCES`
/// without write permission).
pub const LX_VFS_SOCK_CHECK: u64 = 2;
/// [`LX_VFS_OP_SOCK`]: remove the node again (`bind` failed after making it).
pub const LX_VFS_SOCK_REMOVE: u64 = 3;
/// A direct call's answer: the kernel's own code must do it (nothing was changed).
pub const LX_VFS_KERNEL: i64 = -4103;
/// [`LxVfsExecIn::flags`]: do not follow a link in the last component.
pub const LX_VFS_EXEC_NOFOLLOW: u32 = 1;
/// [`LxVfsExecIn::flags`]: relative paths start at the root (the ELF interpreter).
pub const LX_VFS_EXEC_FROM_ROOT: u32 = 2;
/// [`LxVfsExecIn::flags`]: no exec permission check (the ELF interpreter, as the kernel).
pub const LX_VFS_EXEC_NOCHECK: u32 = 4;
/// [`LxVfsExecIn::flags`]: compute the real path (`abs` given).
pub const LX_VFS_EXEC_REAL: u32 = 8;

/// The fixed part of [`LX_VFS_OP_EXEC`]'s input, after the `LxCall`.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct LxVfsExecIn {
    /// `LX_VFS_EXEC_*`.
    pub flags: u32,
    /// Bytes of the path.
    pub path_len: u32,
    /// Bytes of the absolute path (0: no real path wanted).
    pub abs_len: u32,
    /// Most bytes of the file's head to return.
    pub head_max: u32,
}

/// [`LX_VFS_OP_EXEC`]'s answer (the head and the real path follow).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct LxVfsExecOut {
    /// The object.
    pub ino: u64,
    /// Its mount.
    pub mnt: u64,
    /// `st_mode`, owner, group.
    pub mode: u32,
    /// See [`LxVfsExecOut::mode`].
    pub uid: u32,
    /// See [`LxVfsExecOut::mode`].
    pub gid: u32,
    /// Bytes of the head that follow.
    pub head_len: u32,
    /// The file's size.
    pub size: u64,
    /// Bytes of the real path after the head (0: none, keep the lexical path).
    pub real_len: u32,
    /// wave13 GKW (was reserved): the flags of the mount the walk found the object in
    /// (`LX_VFS_EXEC_MF_*`; 0: not given), so `nosuid` and `noexec` come from the walk that
    /// fixed the object.
    pub mnt_flags: u32,
    /// wave24 24-O (appended): the object's generation as the walk saw it (0: not given):
    /// the kernel loads the program only from that object (`ESTALE` otherwise; the exec is
    /// made again). The exec plan carries it after its strings ([`LX_EXEC_PLAN_GENS`]).
    pub gen: u64,
}

/// wave24 24-O: bytes after an exec plan's strings: the generations of the program and of
/// the ELF interpreter (two `u64`s; 0: not given).
pub const LX_EXEC_PLAN_GENS: usize = 16;

// wave13 GKW begin
/// [`LxVfsExecOut::mnt_flags`] (and the exec plan's head, bytes 36..40): the flags are given.
pub const LX_VFS_EXEC_MF_VALID: u32 = 1;
/// See [`LX_VFS_EXEC_MF_VALID`]: the mount is `nosuid`.
pub const LX_VFS_EXEC_MF_NOSUID: u32 = 2;
/// See [`LX_VFS_EXEC_MF_VALID`]: the mount is `noexec`.
pub const LX_VFS_EXEC_MF_NOEXEC: u32 = 4;
// wave13 GKW end

/// [`LxCall::obj_flags`] of `bind`/`connect` on a Unix socket: the caller's file context is
/// filled (as for a file-service call) and the socket node is not resolved: the server asks
/// vfs-server ([`LX_VFS_OP_SOCK`]).
pub const LX_OBJ_FLAGS_VFSCTX: u64 = 1 << 59;
/// `SYS_LX_OBJ` operation (file service only): `(ino, buf, off << 16 | len)`: up to `len`
/// (< 65536) bytes of pool object `ino` from `off`, read through the kernel's page cache
/// (what the program's loader will read: no zfs-server round trip for a cached program, and
/// coherent with pages written through shared mappings). Returns the count.
pub const LX_FH_READ: u64 = 52;
// wave7 G7-5 end
// wave7 G7-7 begin: the mounts step (vfs-server's copy of the kernel's mount tables)
/// `SYS_LX_OBJ` op (the file service's host only): `LX_FH_MNTTAB(ns, buf, cap)` writes mount
/// namespace `ns`'s table to `buf`: an [`LxMntHead`] and then at most `cap` [`LxMntRec`]s (one
/// per slot, 1-based as the kernel's mount indices). Returns the number of slots;
/// `-ESRCH` for a namespace the kernel does not know, `-EOPNOTSUPP` for one the file service
/// cannot walk (the kernel answers its calls).
pub const LX_FH_MNTTAB: u64 = 53;
/// The head of an [`LX_FH_MNTTAB`] answer.
#[repr(C)]
#[derive(Clone, Copy, Default, Debug, PartialEq, Eq)]
pub struct LxMntHead {
    /// The table's generation (as [`LxCall::mnt_gen`]).
    pub gen: u64,
    /// The namespace's root mount (1-based; 0 for the initial namespace: the pool's own tree).
    pub root: u32,
    /// Slots in the table.
    pub n: u32,
}
/// One mount of an [`LX_FH_MNTTAB`] answer.
#[repr(C)]
#[derive(Clone, Copy, Default, Debug, PartialEq, Eq)]
pub struct LxMntRec {
    /// `LX_MNT_*`.
    pub kind: u32,
    /// Its `MS_*` flags (`MS_RDONLY`, `MS_NOSUID`, `MS_NOEXEC`, ...).
    pub flags: u32,
    /// The mount it is on (1-based; 0: none).
    pub parent: u32,
    /// wave17 GB: a `fuseblk` mount's block device as `stat` encodes it (0: none; was
    /// reserved).
    pub pad: u32,
    /// The directory it covers (an object of `parent`).
    pub mountpoint: u64,
    /// Its root object.
    pub root: u64,
}
/// [`LxMntRec::kind`]: an empty slot, or a mount the walk does not see (a named one the
/// kernel serves where it is: proc at `/proc`, ...).
pub const LX_MNT_HOLE: u32 = 0;
/// [`LxMntRec::kind`]: a tree of the pool (a bind mount, the namespace's root).
pub const LX_MNT_TREE: u32 = 1;
/// [`LxMntRec::kind`]: a tmpfs (a pool tree the kernel made; `statfs` differs).
pub const LX_MNT_TMPFS: u32 = 2;
/// [`LxMntRec::kind`]: a mount the kernel serves below its mount point (FUSE, a named mount
/// the kernel serves by another path): the walk answers "redirect to the kernel" there.
pub const LX_MNT_KERNEL: u32 = 3;
// wave7 G7-7 end

// wave8 GF begin: the mount calls in vfs-server (the kernel's table is its write-through copy)
/// `SYS_LX_OBJ` op (the file service's host only): `LX_FH_MNTGET(ns, buf, cap)` writes mount
/// namespace `ns`'s whole table to `buf` (`compat/linux/mntrec.rs` format: head with the
/// table's hash, then every slot with its strings), at most `cap` bytes. Returns the length
/// (larger than `cap`: nothing written, ask again with room); `-ESRCH`: no such table (the
/// initial namespace has none: its layout is fixed).
pub const LX_FH_MNTGET: u64 = 72;
/// `SYS_LX_OBJ` op (the file service's host only): `LX_FH_MNTPUT(ns, buf, len)`: namespace
/// `ns`'s table becomes the one in `buf` (same format) if the kernel's still hashes to the
/// head's hash; `-EAGAIN` otherwise (read it again). Mount roots are held/let go by
/// difference, tmpfs trees nobody holds are removed, the generation moves on. Returns how
/// many trees were removed (their removal posts no change notes to the file service: it
/// forgets its caches).
pub const LX_FH_MNTPUT: u64 = 73;
/// `SYS_LX_OBJ` op (the file service's host only): `LX_FH_TMPFSID(out)` writes `[id, dir]`
/// (two u64): a new tmpfs id and the hidden pool directory its tree is made in (named by
/// the id in decimal).
pub const LX_FH_TMPFSID: u64 = 74;
/// [`LxCall::fs_flags`] of `mount`, `umount2` and `pivot_root`: the caller may change its
/// mount namespace (the kernel's rule: `CAP_SYS_ADMIN` in its user namespace; `LxCall::caps`
/// is 0 inside a user namespace of its own).
pub const LX_FS_MNTADMIN: u32 = 64;
// wave8 GF end

// wave8 GI begin: the input service (`userland/drivers/input-server`, `src/ipc/input.rs`)
/// The input service's endpoint (`/dev/input/event*`, service [`LXS_INPUT`]).
pub const ENDPOINT_INPUT_SERVER: u32 = 0x2A;
/// Notification bit ([`MSG_SVC_NOTIFY`]) on [`ENDPOINT_INPUT_SERVER`]: raw input records were
/// appended to the input ring.
pub const NOTIFY_INPUT: u64 = 16;
/// `SYS_LX_OBJ` operation: the calling input service gets a memory-object handle to the raw
/// input ring (`hydra_rt::mem`, map it whole: [`INPUT_RING_BYTES`]).
pub const LX_OBJ_INPUT_RING: u64 = 62;
/// `SYS_LX_OBJ` operation: the input service's controls. `a` = 0: 1 if input is forwarded
/// to the service, 0 if the kernel serves it (`lx.input=kernel`); other values reserved
/// (LEDs, repeat).
pub const LX_OBJ_INPUT_CTL: u64 = 63;
/// Object kind: an open `/dev/input/event*` of the input service (key: its device number).
pub const LX_OBJ_KIND_EVDEV: u32 = 65;
/// The raw input ring's size: a header page and two pages of records.
pub const INPUT_RING_BYTES: usize = 12288;
/// Ring header word (u64, kernel-written): records appended since the ring was made.
pub const INPUT_RING_HEAD: usize = 0;
/// Ring header word (u64, consumer-written): records taken.
pub const INPUT_RING_TAIL: usize = 8;
/// Ring header word (u64, kernel-written): records dropped because the ring was full.
pub const INPUT_RING_DROPS: usize = 16;
/// Ring header word (u32): [`INPUT_RING_MAGIC`] once the kernel set the ring up.
pub const INPUT_RING_MAGIC_OFF: usize = 24;
/// "HYIN".
pub const INPUT_RING_MAGIC: u32 = 0x4E49_5948;
/// Where the records start.
pub const INPUT_RING_REC_OFF: usize = 4096;
/// One record's size.
pub const INPUT_REC_SIZE: usize = 16;
/// Records in the ring.
pub const INPUT_RING_RECS: usize = 512;
/// Records at the end of the ring kept for records that must not be lost (key releases,
/// button changes, the release record): ordinary records are dropped this much earlier.
pub const INPUT_RING_RESERVE: usize = 64;
/// Record kind: one set-1 scancode byte (`code`).
pub const INPUT_REC_KEY: u8 = 1;
/// Record kind: relative pointer motion (`x`, `y` as i16, right and down), wheel, buttons.
pub const INPUT_REC_REL: u8 = 2;
/// Record kind: absolute pointer position (`x`, `y` 0..=0xFFFF), wheel, buttons.
pub const INPUT_REC_ABS: u8 = 3;
/// Record kind: the session lost the keyboard: report every held key and button released.
pub const INPUT_REC_RELEASE: u8 = 4;
/// One raw input record: `time` is the kernel's monotonic clock (ns, `CLOCK_MONOTONIC`).
#[repr(C)]
#[derive(Clone, Copy, Default, Debug, PartialEq, Eq)]
pub struct InputRec {
    /// Nanoseconds since boot (the clock `CLOCK_MONOTONIC` reads).
    pub time: u64,
    /// `INPUT_REC_*`.
    pub kind: u8,
    /// A scancode byte ([`INPUT_REC_KEY`]).
    pub code: u8,
    /// Wheel clicks (positive: away from the user).
    pub wheel: i8,
    /// Buttons: bit 0 left, 1 right, 2 middle.
    pub buttons: u8,
    /// Relative x (as i16) or absolute x.
    pub x: u16,
    /// Relative y (as i16, down) or absolute y.
    pub y: u16,
}
// wave8 GI end

// ----------------------------------------------------------------------
// wave8 GD begin: the display service (Group D, `docs/display-input-design.md` section 5)
// ----------------------------------------------------------------------

/// Native system call `SYS_SCREEN(op, a, b)` (73): the display service's side of the
/// screen the kernel lends it (`src/ipc/screen.rs`). Only the process serving
/// [`ENDPOINT_DISPLAY_DEV`] may call it.
pub const SYS_SCREEN: u64 = 73;
/// `SYS_SCREEN` operation: `(*ScreenInfo) -> 0`: the screen's mode and state.
pub const SCREEN_INFO: u64 = 0;
/// `SYS_SCREEN` operation: `() -> address`: maps the screen into the caller: the
/// framebuffer's pages ([`ScreenInfo::fb_bytes`] rounded up to pages), then one status page
/// (`SCREEN_ST_*` words). While the console owns the screen the framebuffer pages lead to a
/// scratch page: writes go nowhere, and the kernel never waits for the service.
pub const SCREEN_MAP: u64 = 1;
/// `SYS_SCREEN` operation: `() -> state`: a desktop session wants the screen (its first
/// picture). [`SCREEN_SHOWN`]: lent, draw; [`SCREEN_HIDDEN`]: the console shows (Ctrl+Alt+F1)
/// and the session waits unseen; `-ENXIO`: no screen (or the kernel panicked).
pub const SCREEN_TAKE: u64 = 2;
/// `SYS_SCREEN` operation: `() -> 0`: no session needs the screen any more: the console
/// takes it back.
pub const SCREEN_GIVE: u64 = 3;
/// `SYS_SCREEN` operation: `(gen, deadline_ns) -> state | gen << 8`: waits until the
/// screen's generation differs from `gen` (a state change), a [`SCREEN_KICK`], or the
/// monotonic clock reaches `deadline_ns` (0: no deadline; every wait ends after 1 s at most).
pub const SCREEN_WAIT: u64 = 4;
/// `SYS_SCREEN` operation: `() -> ns`: the monotonic clock (`CLOCK_MONOTONIC`, nanoseconds).
pub const SCREEN_NOW: u64 = 5;
/// `SYS_SCREEN` operation: `() -> 0`: ends the service's current [`SCREEN_WAIT`] at once.
pub const SCREEN_KICK: u64 = 6;
// w30-d begin: the screen that comes late (`src/video/late.rs`)
/// `SYS_SCREEN` operation, **the Intel display driver's** (the process serving
/// [`ENDPOINT_GPU_DEV`] while the kernel runs it, not the display service): `(bytes) ->
/// physical address`: on a start without a screen, memory for the framebuffer the driver
/// will light a monitor with: contiguous, zeroed, out of the CPU's caches, kept by the
/// kernel for the whole boot (the console draws into it, a restarted driver finds it on the
/// screen). The driver maps it at graphics address 0 (where GOP puts its own). Asked again
/// with no more bytes: the same memory. `-ENXIO`: the start had a screen.
pub const SCREEN_LATE_FB: u64 = 7;
/// `SYS_SCREEN` operation, the Intel display driver's: `(width | height << 16 | stride in
/// pixels << 32) -> 0`: the driver lit a monitor showing the [`SCREEN_LATE_FB`] memory:
/// the console comes up on it (through the graphics aperture, as on GOP's framebuffer),
/// the planes are saved for the console, and the boot goes on as with a screen
/// (display-server, then the desktop the start held back). `0`: the driver lit a monitor
/// on the firmware's framebuffer (a start with one but no picture): only the planes are
/// saved for the console.
pub const SCREEN_LATE_SHOW: u64 = 8;
// w30-d end

/// Screen state: the console owns the screen (no desktop session shows).
pub const SCREEN_CONSOLE: u32 = 0;
/// Screen state: lent to the display service, its session shows.
pub const SCREEN_SHOWN: u32 = 1;
/// Screen state: a session exists but the console shows (Ctrl+Alt+F1); the service holds
/// its flip completions back so the desktop stops drawing.
pub const SCREEN_HIDDEN: u32 = 2;
/// Screen state: the kernel panicked; the console owns the screen for good.
pub const SCREEN_PANIC: u32 = 3;

/// Status page word (u32 index): the state (`SCREEN_*`), written by the kernel.
pub const SCREEN_ST_STATE: usize = 0;
/// Status page word: 1 while the service copies to the screen (it sets it, then reads
/// the state; the kernel's panic path sets the state, then waits a little for 0).
pub const SCREEN_ST_COPYING: usize = 1;
/// Status page word: the generation (low 32 bits), bumped by every state change.
pub const SCREEN_ST_GEN: usize = 2;
// wave15 GQ begin
/// Status page word: the boot logo is held for the session (the kernel writes 1 when it
/// lends the screen while the logo shows): the service draws nothing while its pictures are
/// all black; for its first other picture it writes 2 and waits (at most 200 ms) for the
/// kernel's 0 (the logo's dots have stopped). 0: nothing held.
pub const SCREEN_ST_LOGO: usize = 3;
// wave15 GQ end
/// Status page word (w17-e): diagnostics the display service should run, `SCREEN_DEBUG_*`
/// bits, written by the kernel (`linux prof ptrlat on|off`). 0 (the default): none.
pub const SCREEN_ST_DEBUG: usize = 4;
/// [`SCREEN_ST_DEBUG`] bit: record the pointer latency log (17-D's `[ptrlat]` lines,
/// `tools/ptrlat`) and print it when the console comes in front.
pub const SCREEN_DEBUG_PTRLAT: u32 = 1;

/// The refresh rate the firmware framebuffer is driven at (an emulated vertical blank), in
/// millihertz.
pub const SCREEN_REFRESH_MHZ: u32 = 60_000;

/// [`SCREEN_INFO`]'s answer.
#[repr(C)]
#[derive(Clone, Copy, Default, Debug)]
pub struct ScreenInfo {
    /// Visible pixels per line.
    pub width: u32,
    /// Lines.
    pub height: u32,
    /// Pixels per line in memory.
    pub stride: u32,
    /// 1: bytes B, G, R, X (DRM's XRGB8888 in memory); 0: R, G, B, X.
    pub bgr: u32,
    /// Bytes of the framebuffer mapping (before the status page).
    pub fb_bytes: u64,
    /// [`SCREEN_REFRESH_MHZ`].
    pub refresh_mhz: u32,
    /// The state now (`SCREEN_*`).
    pub state: u32,
    /// The generation now.
    pub gen: u64,
    /// The display adapter's PCI slot (`0000:00:02.0`), NUL-padded (DRM's `GET_UNIQUE`).
    pub slot: [u8; 16],
}

/// Server object kind (wave 8, device kinds are 64..: `ENODEV` once stale): an open
/// `/dev/dri/card0` of the display service.
pub const LX_OBJ_KIND_DRM: u32 = 64;
/// Server object kind: a DMA-BUF descriptor of the display service (a dumb buffer
/// exported with `PRIME_HANDLE_TO_FD`).
pub const LX_OBJ_KIND_DMABUF: u32 = 68;
// wave8 GD end
// w31-g begin: explicit sync between processes (docs/intel-render-design.md §7)
/// Server object kind: a sync file (a GPU fence: readable once it signalled; `SYNC_IOC_*`)
/// or a syncobj descriptor of the display service (the i915 render node's
/// `SYNCOBJ_HANDLE_TO_FD`, `EXECBUFFER2` `FENCE_OUT`, DMA-BUF `EXPORT_SYNC_FILE`).
pub const LX_OBJ_KIND_SYNCFILE: u32 = 88;
// w31-g end

// wave8 GT begin: the terminal service (tty-server, `docs/display-input-design.md` 3.2, 5)
// ----------------------------------------------------------------------------------------
// Pseudo-terminals (`/dev/ptmx`, `/dev/pts/N`) are tty-server's objects; the console
// terminal (the Linux programs' terminal on hydra-shell) keeps its kernel descriptors, whose
// read/write/ioctl the kernel forwards with `LX_KCALL_TTY`. tty-server reaches the console
// and the kernel's process identity through `SYS_LX_OBJ` op `LX_OBJ_TTY`.

/// Endpoint of tty-server (wave 8, service `LXS_TTY`).
pub const ENDPOINT_TTY_SERVER: u32 = 0x2C;
/// A pseudo-terminal's master end (`/dev/ptmx`).
pub const LX_OBJ_KIND_PTY_M: u32 = 67;
/// A pseudo-terminal's slave end (`/dev/pts/N`, or `/dev/tty` naming it).
pub const LX_OBJ_KIND_PTY_S: u32 = 69;

/// `SYS_LX_OBJ` op of tty-server (its host only): sub-op in `a` (`LX_TTY_*`), then `b`, `c`.
pub const LX_OBJ_TTY: u64 = 70;
/// `(buf, len)`: prints tty-server's bytes on the console (output processing done).
pub const LX_TTY_CONS_WRITE: u64 = 1;
/// `(buf, cap)`: waits (at most about 1 s) for console keys while a Linux program owns the
/// console, or for an attach/detach. `buf` starts with an [`LxConsState`] whose `gen` is the
/// generation the caller knows (in) and the current state (out), followed by the keys
/// (`u32` each, [`LX_CONS_KEY_SPECIAL`] for special keys). Returns the number of keys;
/// `-EPERM` when the console terminal is not forwarded (`lx.tty=kernel`).
pub const LX_TTY_CONS_WAIT: u64 = 2;
/// `(gen, readable)`: whether a console `read` would return now (for `poll`), for
/// attach generation `gen`.
pub const LX_TTY_CONS_READY: u64 = 3;
/// `(pid)`: process `pid`'s session and group: `sid | pgid << 32` (`-ESRCH`).
pub const LX_TTY_SESS: u64 = 4;
/// `(pgid, sid)`: 0 if process group `pgid` has a member in session `sid`, 1 if its members
/// are in another session, `-ESRCH` if it has none.
pub const LX_TTY_PGRP_IN: u64 = 5;
/// `(pgid | sid << 32, sig)`: posts terminal signal `sig` (HUP, INT, QUIT, CONT, TSTP, TTIN,
/// TTOU, WINCH) to the members of group `pgid` in session `sid`; how many (`-ESRCH`: none).
pub const LX_TTY_SIGGRP: u64 = 6;
/// `(pid, sig)`: posts `SIGHUP` or `SIGCONT` to `pid` if it leads its session (a hang-up).
pub const LX_TTY_SIGPROC: u64 = 7;
/// w27-f: `(tid, sig)`, `sig` `SIGTTIN` or `SIGTTOU`: thread `tid` (a caller in a
/// background group of a pseudo-terminal's session) reads or changes the terminal. 0: the
/// thread blocks or ignores `sig` (the read fails with EIO, the change is made); 1: `sig`
/// was posted to its group (the call answers ERESTARTSYS); 2: the thread is in a PID
/// namespace of its own (no job-control check: the terminal's group numbers are not
/// translated); `-EIO`: its group is orphaned.
pub const LX_TTY_JOBSIG: u64 = 8;

/// The console's state at the head of an [`LX_TTY_CONS_WAIT`] buffer.
#[repr(C)]
#[derive(Clone, Copy, Default, Debug, PartialEq, Eq)]
pub struct LxConsState {
    /// Attach generation (grows at every attach and detach).
    pub gen: u64,
    /// The session holding the console (0: hydra-shell has it).
    pub sid: u64,
    /// Its foreground group as the console was given (the program's own).
    pub pgrp: u64,
    /// Keys that follow.
    pub nkeys: u32,
    /// The console's size (`TIOCGWINSZ` until a program sets one).
    pub cols: u16,
    /// See [`LxConsState::cols`].
    pub rows: u16,
}
/// A console key that is not a character: the low bits are the UEFI scan code.
pub const LX_CONS_KEY_SPECIAL: u32 = 0x8000_0000;

/// `LX_KCALL_TTY(op, ...)`: the kernel's calls to tty-server for a program (its process
/// group and session in [`LxCall::pgid`]/[`LxCall::sid`]).
pub const LX_KCALL_TTY: u64 = 0x6788;
/// `(op, rdev, flags)`: open `/dev/ptmx` (5:2), `/dev/pts/N` (136+:N) or `/dev/tty` (5:0):
/// installs a descriptor in the caller's table and returns it; [`LX_TTY_NOTMINE`] for a
/// `/dev/tty` whose terminal is not a pseudo-terminal.
pub const LX_TTY_K_OPEN: u64 = 1;
/// `(op, buf, len, nonblock, gen, sid | pgrp << 32)`: `read` of the console terminal (the
/// last two: the console's attach state when the call was made, as `LxConsState` has it).
pub const LX_TTY_K_READ: u64 = 2;
/// `(op, buf, len, 0, gen, sid | pgrp << 32)`: `write` to the console terminal.
pub const LX_TTY_K_WRITE: u64 = 3;
/// `(op, request, arg, 0, gen, sid | pgrp << 32)`: a terminal `ioctl` on the console.
pub const LX_TTY_K_IOCTL: u64 = 4;
/// `(op, index)`: `/dev/pts/index`'s `mode & 0o7777 | gid << 12 | uid << 32` (`-ENOENT`).
pub const LX_TTY_K_STAT: u64 = 5;
/// `(op, index, mode, uid, gid)`: `chmod`/`chown` of `/dev/pts/index` (`u64::MAX`: unchanged).
pub const LX_TTY_K_SETATTR: u64 = 6;
/// `(op, sid)`: `vhangup` of session `sid`'s terminal: `fg | leader << 32` (`-ESRCH`: none).
pub const LX_TTY_K_HANGUP: u64 = 7;
/// [`LX_TTY_K_READ`]: the caller is in a background group (the kernel stops it: `SIGTTIN`).
pub const LX_TTY_BGREAD: i64 = -4110;
/// [`LX_TTY_K_OPEN`] of `/dev/tty`: not a pseudo-terminal (the kernel opens the console).
pub const LX_TTY_NOTMINE: i64 = -4111;
// wave8 GT end

// wave9 G7a begin: the process-identity primitives (`src/lx/proc.rs`)
/// `SYS_LX_OBJ` op reserved for the process service lx-proc (wave 10): its sub-ops will set
/// credentials, groups and sessions, limits and namespace ids through the kernel's
/// primitives (`task_creds_set`, `task_pgrp_set`, `task_limits_set`, `ns_set`). Not answered
/// yet (`EINVAL`).
pub const LX_OBJ_PROCID: u64 = 75;
// wave9 G7a end

// wave10 G7b-1 begin: lx-proc, the process service, and its primitives (op 75)
/// lx-proc's endpoint and service id are [`ENDPOINT_LX_PROC`] and [`LXS_PROC`].
///
/// `SYS_LX_OBJ(LX_OBJ_PROCID, req, sub, io)`: lx-proc (the host of [`LXS_PROC`] only, for
/// one of its own requests `req`, whose caller is "the caller" below) runs sub-op `sub`
/// (`LXP_*`) of the kernel's process-identity primitives (`src/lx/proc.rs`) with the
/// [`LxProcIo`] at `io` in its own memory, read before and written back after. Returns 0
/// or a count, or a negative errno; `EAGAIN` from a compare-and-set sub-op means "changed
/// meanwhile: decide again". The kernel decides nothing here: lx-proc's rules did.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct LxProcIo {
    /// Words in and out (per sub-op).
    pub a: [u64; 16],
    /// Bytes in and out (names).
    pub b: [u8; 256],
}

impl LxProcIo {
    /// All zero.
    pub const EMPTY: LxProcIo = LxProcIo { a: [0; 16], b: [0; 256] };
}

/// `a[0]` thread (0: the caller's; with `a[1]` = 1 a process, its first live thread) →
/// `a[0]` tid, `a[1]` tgid, `a[2..5]` uid/euid/suid,
/// `a[5..8]` gid/egid/sgid, `a[8]` effective capabilities, `a[9]` permitted, `a[10]`
/// `LXP_F_*`, `a[11]` dumpable, `a[12]` parent-death signal, `a[13]` live threads of its
/// process, `a[14]` supplementary groups, `b[0..16]` `comm`.
pub const LXP_TASK_GET: u64 = 1;
/// `a[0]` thread (0: the caller's), `a[1..4]` uid/euid/suid, `a[4..7]` gid/egid/sgid: sets
/// them (the capability rules of a uid change apply).
pub const LXP_CREDS_SET: u64 = 2;
/// `a[0]` process (0: the caller's), `a[1]` buffer of `u32` in lx-proc's memory, `a[2]` its
/// capacity: the supplementary groups (their number; `EINVAL` if more than fit).
pub const LXP_GROUPS_GET: u64 = 3;
/// `a[0]` process (0: the caller's), `a[1]` buffer of `u32`, `a[2]` count: sets them.
pub const LXP_GROUPS_SET: u64 = 4;
/// `a[0]` process (0: the caller's) → `a[0]` pid, `a[1]` ppid, `a[2]` pgid, `a[3]` sid,
/// `a[4]` zombie, `a[5]` 1 if a process other than it (zombies too) is in group `pid`.
/// `ESRCH`: no such process.
pub const LXP_PGRP_GET: u64 = 5;
/// `a[0]` process, `a[1]` its pgid and `a[2]` its sid as lx-proc saw them, `a[3]` the new
/// pgid, `a[4]` 1: it leads a new session, `a[5]` 1: only while no other process is in
/// group `a[0]`. `EAGAIN`: changed meanwhile; `EPERM`: the group is used.
pub const LXP_PGRP_SET: u64 = 6;
/// `a[0]` process (0: the caller's), `a[1]` resource → `a[0]` soft, `a[1]` hard, `a[2]`
/// the descriptor table's size (`fs.nr_open`).
pub const LXP_LIMIT_GET: u64 = 7;
/// `a[0]` process, `a[1]` resource, `a[2..4]` the old (soft, hard) lx-proc saw, `a[4..6]`
/// the new ones. `EAGAIN`: changed meanwhile.
pub const LXP_LIMIT_SET: u64 = 8;
/// `a[0]` thread (0: the caller's), `a[1]` `LXP_ATTR_*`, `a[2]` value (`LXP_ATTR_CAPS`:
/// `a[2]` effective, `a[3]` permitted; `LXP_ATTR_COMM`: the name in `b[0..16]`).
pub const LXP_ATTR_SET: u64 = 9;
/// `a[0]` process (0: the caller's) → `a[0..8]` its namespace ids (user, pid,
/// pid_for_children, net, mnt, ipc, uts, cgroup), `a[8]` its user namespace's owner
/// (0: the initial one), `a[9]` bit 0: that user namespace lies within the
/// caller's, bit 1: it is the caller's; `a[10]` its PID namespace against the caller's: 0
/// the same, 1 below it, 2 neither; `a[11]` live threads; `a[12]` 1: `setgroups` is denied
/// in its user namespace; (wave13 GFX) `a[13]` its FreeBSD jail (0: none).
pub const LXP_NS_GET: u64 = 10;
/// `a[0]` a descriptor of the caller (a pidfd or a `/proc/<pid>/ns/*` file), `a[1]` setns's
/// `nstype` → `a[0]` the process it names, `a[1]` the `CLONE_NEW*` kinds to join.
pub const LXP_NS_FD: u64 = 11;
/// `a[0]` a process id as the caller names it (its PID namespace) → `a[0]` the system-wide
/// id of its process. `ESRCH`: none (live).
pub const LXP_PID_GET: u64 = 12;
/// The caller's UTS namespace → `a[0]` its id, `b[0..65]` host name, `b[65..130]` domain
/// name (NUL-padded).
pub const LXP_UTS_GET: u64 = 14;
/// `a[0]` 0: host name, 1: domain name; `a[1]` length, `b` the name: sets it in the
/// caller's UTS namespace.
pub const LXP_UTS_SET: u64 = 15;
/// `a[0]` a system call number, `a[1]` the key of what lx-proc checked (0: nothing in
/// particular; `setns`: `proc_rules::setns_key` of target, kinds and its namespace ids;
/// `unshare`: the flags): lx-proc allowed the caller's call; it answers with a redirect to
/// the kernel, whose code then skips its own permission checks once, and only if the call
/// still means the same key. `EAGAIN`: the marks' table is full.
pub const LXP_APPROVE: u64 = 16;
/// `LXP_TASK_GET` flag: `PR_SET_KEEPCAPS`.
pub const LXP_F_KEEPCAPS: u64 = 1;
/// `LXP_TASK_GET` flag: the capabilities hold in a user namespace of its own only.
pub const LXP_F_USERNS: u64 = 2;
/// `LXP_TASK_GET` flag: `no_new_privs`.
pub const LXP_F_NNP: u64 = 4;
/// `LXP_TASK_GET` flag: `PR_SET_CHILD_SUBREAPER`.
pub const LXP_F_SUBREAPER: u64 = 8;
/// `LXP_TASK_GET` flag: a service process (Hydra's own: never another process's target).
pub const LXP_F_SERVICE: u64 = 16;
/// `LXP_ATTR_SET`: `comm` (`b[0..16]`).
pub const LXP_ATTR_COMM: u64 = 1;
/// `LXP_ATTR_SET`: dumpable (0, 1, 2).
pub const LXP_ATTR_DUMPABLE: u64 = 2;
/// `LXP_ATTR_SET`: keep capabilities across a uid change.
pub const LXP_ATTR_KEEPCAPS: u64 = 3;
/// `LXP_ATTR_SET`: `no_new_privs` (only ever set).
pub const LXP_ATTR_NNP: u64 = 4;
/// `LXP_ATTR_SET`: parent-death signal.
pub const LXP_ATTR_PDEATHSIG: u64 = 5;
/// `LXP_ATTR_SET`: child subreaper.
pub const LXP_ATTR_SUBREAPER: u64 = 6;
/// `LXP_ATTR_SET`: capability sets.
pub const LXP_ATTR_CAPS: u64 = 7;
// wave10 G7b-1 end
// wave10 G8-1 begin: the tracing calls' decisions in lx-proc
/// `a[0]` a system call number (`ptrace`, `perf_event_open`, `process_vm_readv`/`writev`,
/// `kcmp`, `pidfd_getfd`), `a[1..7]` the caller's arguments, `a[7]` `perf_event_open`'s
/// kernel-mode bit (from the attribute lx-proc read): the facts of the caller's call as the
/// kernel will run it (`ptrace_rules::Facts::encode`, 16 words) for `ptrace_rules::decide`;
/// lx-proc then redirects the call to the kernel (service 0) with the verdict's
/// `ptrace_rules::key` in the redirect's object word, which the kernel keeps as the call's
/// approval mark. Errors: those of the call before its permission check (`ESRCH`, `EBADF`,
/// ...): lx-proc redirects with key 0 (the kernel decides).
pub const LXP_TRACE_FACTS: u64 = 17;
/// [`LxCall::flags`] bit: a tracing call (lx-proc's) carries its facts, the 16 words of
/// `LXP_TRACE_FACTS`, in [`LxCall::groups`] (word `i` = `groups[2i] | groups[2i+1] << 32`;
/// the call has no use for the groups), so lx-proc needs no `LXP_TRACE_FACTS` round trip.
pub const LX_CALL_FACTS: u64 = 1 << 8;
// wave10 G8-1 end

// wave22 22-C begin: the kernel's path and attribute cache (`docs/path-cache-design.md`)
/// [`LxCall::flags`] bit: the kernel's path cache missed an entry this call's walk needs:
/// the file service sends the steps of its walk ([`LX_FH_PCACHE`] [`LX_PC_FILL`]) with the
/// generation in bits 32..63 of the flags.
pub const LX_CALL_PCFILL: u64 = 1 << 9;
/// `SYS_LX_OBJ(LX_FH_PCACHE, sub | len << 8, b, c)` (vfs-server's host only): the path
/// cache's fills and forgets.
pub const LX_FH_PCACHE: u64 = 96;
/// [`LX_FH_PCACHE`]: a fill: `b` = the records (`lx/pcache_core.rs`: header, then name,
/// attribute and link records), `len` bytes; `c` = the generation of the call's flags.
pub const LX_PC_FILL: u64 = 1;
/// [`LX_FH_PCACHE`]: forget name `c` (`len` bytes) in directory `b`.
pub const LX_PC_FORGET_NAME: u64 = 2;
/// [`LX_FH_PCACHE`]: forget every name in directory `b`.
pub const LX_PC_FORGET_DIR: u64 = 3;
/// [`LX_FH_PCACHE`]: forget the attributes and link target of object `b`.
pub const LX_PC_FORGET_ATTR: u64 = 4;
/// [`LX_FH_PCACHE`]: forget everything of object `b` (attributes, link, names in it).
pub const LX_PC_FORGET_OBJECT: u64 = 5;
/// [`LX_FH_PCACHE`]: forget every name.
pub const LX_PC_FORGET_NAMES: u64 = 6;
/// [`LX_FH_PCACHE`]: forget everything.
pub const LX_PC_FORGET_ALL: u64 = 7;
// wave22 22-C end

// wave10 G7b-2 begin: `/proc` in lx-proc: the kernel-held snapshot of an open `/proc` file
/// `SYS_LX_OBJ` op (the host of `LXS_PROC` only, for its own requests): `LX_OBJ_PSNAP(req,
/// sub, *LxSnapIo)`. [`LX_PSNAP_INSTALL`]: installs a descriptor holding the text in the
/// request's caller (its number); [`LX_PSNAP_FILL`]: the fresh text of a remake request
/// ([`LX_KCALL_PREMAKE`]). Reads, seeks, `fstat` and close of such a descriptor are the
/// kernel's alone (no call reaches lx-proc), so it outlives lx-proc's restarts.
pub const LX_OBJ_PSNAP: u64 = 80;
/// [`LX_OBJ_PSNAP`] sub-op: install a snapshot descriptor (all of [`LxSnapIo`]).
pub const LX_PSNAP_INSTALL: u64 = 1;
/// [`LX_OBJ_PSNAP`] sub-op: the text for a [`LX_KCALL_PREMAKE`] request (`text`, `len`).
pub const LX_PSNAP_FILL: u64 = 2;
/// The kernel's call to lx-proc: make a snapshot's text again (a rewind, `lseek(fd, 0,
/// SEEK_SET)`, or a `pread` at 0, as Linux's seq_file does) for the reader: `args[0]`,
/// `args[3..6]` the snapshot's identity ([`LxSnapIo::ident`]), `args[1]` a kernel buffer of
/// `args[2]` bytes. lx-proc writes a text that fits there and answers its length + 1; a
/// longer one it gives with [`LX_PSNAP_FILL`] and answers 0; or an error (`-ESRCH`: the
/// pinned process is gone). The info primitives answer such a request with the rights of the
/// process that opened the file, and `LxCall::ipc_ns` is the opener's IPC namespace.
pub const LX_KCALL_PREMAKE: u64 = 0x6793;
/// The largest snapshot text (bytes).
pub const LX_PSNAP_MAX: usize = 16 << 20;
/// [`LX_INFO_ARGS`]: in the `pid | len << 32` word, the process's environment instead
/// (`/proc/<pid>/environ`; the `ptrace` read rule applies: `-EACCES`).
pub const LX_INFO_ARGS_ENV: u64 = 1 << 31;

/// What lx-proc gives with [`LX_OBJ_PSNAP`] (in its own memory).
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct LxSnapIo {
    /// The text: address in lx-proc's memory, length.
    pub text: u64,
    /// See [`LxSnapIo::text`].
    pub len: u64,
    /// lx-proc's identity of the file, given back in a remake: `[file code, process,
    /// thread, process start time]` (code 0: fixed text, never made again).
    pub ident: [u64; 4],
    /// `O_CLOEXEC`/`O_NONBLOCK` and the access mode (`O_ACCMODE`) of the open (a file
    /// opened for writing, by root, answers `write` with `-EIO`, as Linux's read-only
    /// `/proc` files).
    pub flags: u32,
    /// `st_mode`.
    pub mode: u32,
    /// `st_uid`.
    pub uid: u32,
    /// `st_gid`.
    pub gid: u32,
    /// `st_ino`.
    pub ino: u64,
    /// `st_dev`.
    pub dev: u64,
    /// `st_size` (Linux reports 0 for most `/proc` files; Hydra reports what its `stat` says).
    pub size: u64,
    /// Bytes of `name` used.
    pub name_len: u32,
    /// Unused (0).
    pub pad: u32,
    /// What `/proc/self/fd/N` shows.
    pub name: [u8; LX_OBJ_NAME_MAX],
}

impl LxSnapIo {
    /// All zero.
    pub const EMPTY: Self = Self { text: 0, len: 0, ident: [0; 4], flags: 0, mode: 0, uid: 0, gid: 0, ino: 0, dev: 0, size: 0, name_len: 0, pad: 0, name: [0; LX_OBJ_NAME_MAX] };
}
// wave10 G7b-2 end

// wave11 GP begin: the rest of `/proc` in lx-proc (directories, links, fdinfo, auxv, ...)
/// [`LX_OBJ_PSNAP`] sub-op: the identity and shown path of descriptor `ident[0]` of the
/// request's caller, if it is a `/proc` snapshot (its [`LxSnapIo`] is filled: `ident`,
/// `mode`, `name`); `ENOTDIR`/`EBADF` otherwise. lx-proc asks it for a call relative to a
/// `/proc` directory descriptor ([`LX_PROC_AT_DIRFD`]).
pub const LX_PSNAP_IDENT: u64 = 3;
/// A directory snapshot ([`LxSnapIo::mode`] `S_IFDIR`): its text is a list of entries,
/// each `ino: u64` (little-endian), `type: u8` (`DT_*`), `len: u8`, then `len` name bytes;
/// the kernel's `getdents64` turns them into `linux_dirent64` records (`d_off` = the index
/// of the next entry + 1), `lseek(fd, 0, SEEK_SET)` (rewinddir) makes the list again.
pub const LX_PSNAP_DIRENT_HEAD: usize = 10;
/// [`LxCall::redir_obj`] bit of a call the kernel sends straight to lx-proc (a redirected
/// call, `redirs` 1, `redir_tail` 0): its path is relative to the `/proc` directory snapshot
/// at the call's `dirfd` (`args[0]`), which lx-proc reads with [`LX_PSNAP_IDENT`].
pub const LX_PROC_AT_DIRFD: u64 = 1 << 40;
/// `SYS_LX_OBJ` op (the host of `LXS_PROC` only, for one of its own requests):
/// `LX_INFO_PROCX(req, what, *LxProcxIo)`: more facts for `/proc` (`LX_PX_*`), for the
/// request's caller (in a remake: the opener; IDs as the caller's PID and user namespaces
/// show them). Returns the bytes a buffer answer needs (copied up to `cap`) or 0; `ESRCH`
/// no such process (or not visible from the caller's PID namespace), `ENOENT` no such
/// descriptor, `EACCES` the ptrace read rule refuses (`fd/`, `fdinfo/`, links, `auxv`).
pub const LX_INFO_PROCX: u64 = 82;
/// `LX_INFO_PROCX`: the process's open descriptors (`u32` each, ascending).
pub const LX_PX_FDS: u64 = 1;
/// `LX_INFO_PROCX`: what descriptor `arg` links to (`/proc/<pid>/fd/<arg>`'s text).
pub const LX_PX_FDLINK: u64 = 2;
/// `LX_INFO_PROCX`: descriptor `arg`'s `fdinfo` fields: `out[0]` position, `out[1]` open
/// flags (with `O_CLOEXEC`), `out[2]` mount id, `out[3]` inode, `out[4]` a pidfd's process +
/// 1 (`u64::MAX` gone, 0 not a pidfd); the buffer: extra lines the object adds.
pub const LX_PX_FDINFO: u64 = 3;
/// `LX_INFO_PROCX`: the text of link `arg` (0 `exe`, 1 `cwd`, 2 `root`).
pub const LX_PX_LINK: u64 = 4;
/// `LX_INFO_PROCX`: the auxiliary vector (bytes).
pub const LX_PX_AUXV: u64 = 5;
/// `LX_INFO_PROCX`: the control group's path (`/proc/<pid>/cgroup` is `0::<path>`).
pub const LX_PX_CGROUP: u64 = 6;
/// `LX_INFO_PROCX`: the namespace inode numbers `out[0..10]` in [`LX_PX_NS_NAMES`]'s order.
pub const LX_PX_NSINO: u64 = 7;
/// `LX_INFO_PROCX`: the process's threads (`u32` each, as the caller sees them).
pub const LX_PX_TASKS: u64 = 8;
/// `LX_INFO_PROCX`: the processes the caller sees in `/proc` (`u32` each, its IDs).
pub const LX_PX_PIDS: u64 = 9;
/// `LX_INFO_PROCX`: text of `uid_map` (`arg` 0), `gid_map` (1), `setgroups` (2).
pub const LX_PX_IDMAP: u64 = 10;
/// `LX_INFO_PROCX`: `out[0]` `oom_score_adj` (as `i64`), `out[1]` `oom_score`.
pub const LX_PX_OOM: u64 = 11;
/// `LX_INFO_PROCX`: the text of a table another part of the system keeps (`arg`,
/// `LX_PX_T_*`): the kernel relays it as it is (no `/proc` code of its own).
pub const LX_PX_TEXT: u64 = 12;
/// `LX_PX_TEXT`: `/proc/filesystems`.
pub const LX_PX_T_FILESYSTEMS: u64 = 0;
/// `LX_PX_TEXT`: `/proc/swaps`.
pub const LX_PX_T_SWAPS: u64 = 1;
/// `LX_PX_TEXT`: `/proc/locks`.
pub const LX_PX_T_LOCKS: u64 = 2;
/// `LX_PX_TEXT`: `/proc/keys` (the key service's, for the caller).
pub const LX_PX_T_KEYS: u64 = 3;
/// `LX_PX_TEXT`: `/proc/<pid>/mountinfo` of the process's mount namespace.
pub const LX_PX_T_MOUNTINFO: u64 = 4;
/// `LX_PX_TEXT`: `/proc/<pid>/mounts`.
pub const LX_PX_T_MOUNTS: u64 = 5;
/// `LX_PX_TEXT`: `/proc/sys/user/max_user_namespaces`.
pub const LX_PX_T_MAXUSERNS: u64 = 6;
/// `LX_PX_TEXT`: `/proc/asound/<path>` (the path in the buffer on the way in, NUL-ended).
pub const LX_PX_T_ASOUND: u64 = 7;
/// `LX_PX_TEXT`: `/proc/sys/kernel/random/boot_id` (one per boot).
pub const LX_PX_T_BOOTID: u64 = 8;
/// `LX_PX_TEXT`: `/proc/sys/kernel/random/uuid` (a new one each time).
pub const LX_PX_T_UUID: u64 = 9;
// wave16 GD begin
/// `LX_PX_TEXT`: `/proc/partitions` (the disks and partitions, as fdisk, inxi and
/// fsarchiver read them).
pub const LX_PX_T_PARTITIONS: u64 = 10;
// wave16 GD end
/// w22-s: `LX_PX_TEXT`: `/proc/bus/input/devices` (the event devices, as Linux lists them).
pub const LX_PX_T_INPUTDEV: u64 = 11;
/// `LX_PX_TEXT`: `/proc/net/<table>` (`LX_PX_T_NET + index` in `LX_PX_NET_NAMES`).
pub const LX_PX_T_NET: u64 = 16;
/// w26-k: `LX_PX_TEXT`: `/proc/sys/net/ipv4/ip_forward` of the reader's network namespace.
pub const LX_PX_T_IPFWD: u64 = 12;
/// The `/proc/net` tables, in `LX_PX_T_NET`'s order.
pub const LX_PX_NET_NAMES: [&str; 12] = ["tcp", "udp", "tcp6", "udp6", "dev", "unix", "route", "ipv6_route", "if_inet6", "arp", "snmp", "snmp6"];
/// The namespace kinds of `/proc/<pid>/ns`, in [`LX_PX_NSINO`]'s order.
pub const LX_PX_NS_NAMES: [&str; 10] = ["cgroup", "ipc", "mnt", "net", "pid", "pid_for_children", "time", "time_for_children", "user", "uts"];

/// What [`LX_INFO_PROCX`] takes and gives (in lx-proc's memory).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct LxProcxIo {
    /// The process as the caller names it (0: the caller's own).
    pub pid: u64,
    /// The thread (`/proc/<pid>/task/<tid>`: 0 the process).
    pub tid: u64,
    /// Per operation (a descriptor number, a link or table number).
    pub arg: u64,
    /// A buffer in lx-proc's memory, and its capacity.
    pub buf: u64,
    /// See [`LxProcxIo::buf`].
    pub cap: u64,
    /// Words out.
    pub out: [u64; 11],
}
// wave11 GP end

// wave9 G6b-3 begin: Landlock and ABAC checks in the file service
/// `SYS_LX_OBJ` op (the file service's host only): `LX_FH_LANDLOCK(req, buf, cap)` writes
/// the Landlock domain of request `req`'s caller to `buf`: [`LxLlHead`], then per layer a
/// [`LxLlLayer`] followed by its `n` rules as `(inode, rights)` pairs of `u64`. Returns the
/// bytes written; `ENOENT` if the caller is not landlocked, `E2BIG` if `cap` is too small.
pub const LX_FH_LANDLOCK: u64 = 76;
/// `SYS_LX_OBJ` op (the file service's host only): `LX_FH_ABAC(req, desc)`: may request
/// `req`'s caller access the object [`LxAbacDesc`] `desc` describes under the access
/// policies (the kernel's evaluator, caches and audit ring, as the caller)? 0: yes;
/// `EACCES`: no.
pub const LX_FH_ABAC: u64 = 77;
/// [`LxFhDesc::flags`] and [`LxCall::fh_flags`]: Landlock refused `TRUNCATE` when the
/// handle was opened (`ftruncate` answers `EACCES`).
pub const LX_FH_NOTRUNC: u32 = 1 << 30;

/// The head of an [`LX_FH_LANDLOCK`] answer.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct LxLlHead {
    /// The domain's id ([`LxCall::ll_dom`]).
    pub id: u64,
    /// How many layers follow.
    pub layers: u64,
}

/// One layer of an [`LX_FH_LANDLOCK`] answer.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct LxLlLayer {
    /// The file-system rights the layer handles.
    pub fs: u64,
    /// How many `(inode, rights)` rules follow.
    pub n: u64,
}

/// The object of an [`LX_FH_ABAC`] question.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct LxAbacDesc {
    /// Its inode.
    pub ino: u64,
    /// Its generation (the label cache's key).
    pub gen: u64,
    /// Its mode (type bits: a folder's `x` goes with its read right).
    pub mode: u32,
    /// `r` 4, `w` 2, `x` 1; or [`LX_ABAC_DELETE`].
    pub want: u32,
    /// The path the caller named (for the audit record; may be 0).
    pub path: u64,
    /// Its length.
    pub path_len: u64,
}

/// [`LxAbacDesc::want`]: the delete right (unlink, rmdir, moving out of the folder).
pub const LX_ABAC_DELETE: u32 = 0x100;
// wave9 G6b-3 end


// wave9 G6b-2 begin: FUSE served by vfs-server
/// Kernel call to vfs-server (Group 6b-2): an operation on a FUSE inode of vfs-server's
/// (connection numbers [`FUSE_SVC_CONN`]..), or a mount/abort of one of its connections.
/// `args[0]` = `FUSE_OP_*`, `args[1]` = the inode (or slot / connection), `args[2..6]` per
/// op. Data the kernel lends: in at [`FUSE_KBUF_IN`] (`args[5]` bytes where the op has
/// input), out at [`FUSE_KBUF_OUT`] (the kernel's buffer, [`FUSE_KBUF_MAX`] bytes at most);
/// the service reaches both with `SYS_LX_READ`/`SYS_LX_WRITE`. Result: `>= 0` per op, or
/// `-errno`.
pub const LX_KCALL_FUSE: u64 = 0x6791;
/// Where vfs-server writes a FUSE kernel call's output (see [`LX_KCALL_FUSE`]).
pub const FUSE_KBUF_OUT: u64 = LX_KBUF_ADDR + 0x10_0000;
/// Where vfs-server reads a FUSE kernel call's input.
pub const FUSE_KBUF_IN: u64 = LX_KBUF_ADDR + 0x20_0000;
/// Largest kernel buffer of a FUSE kernel call, each way.
pub const FUSE_KBUF_MAX: usize = 128 * 1024 + 4096;
/// The first connection number vfs-server gives (the kernel's own client: 1..0x3FFF).
pub const FUSE_SVC_CONN: u16 = 0x8000;
/// Object kind of an open `/dev/fuse` of vfs-server's.
pub const LX_OBJ_KIND_FUSE: u32 = 72;
/// `VfsMount::kind` / `LX_MNT_*` of a mount of a vfs-server FUSE connection: vfs-server
/// walks into it itself.
pub const LX_MNT_FUSE: u32 = 4;
/// `(dir; name in)` -> out `[ino u64][fuse_attr 88]`, 0.
pub const FUSE_OP_LOOKUP: u64 = 1;
/// `(ino)` -> out `fuse_attr` (88), 0.
pub const FUSE_OP_GETATTR: u64 = 2;
/// `(ino; fuse_setattr_in in)` -> out `fuse_attr`, 0.
pub const FUSE_OP_SETATTR: u64 = 3;
/// `(ino)` -> out the target, its length.
pub const FUSE_OP_READLINK: u64 = 4;
/// `(ino, offset, len)` -> out the bytes, how many.
pub const FUSE_OP_READ: u64 = 5;
/// `(ino, offset; data in)` -> bytes written.
pub const FUSE_OP_WRITE: u64 = 6;
/// `(dir, cookie)` -> out the daemon's `fuse_dirent` records, their length.
pub const FUSE_OP_READDIR: u64 = 7;
/// `(dir, perm; name in)` -> out the new inode (u64), 0.
pub const FUSE_OP_CREATE: u64 = 8;
/// `(dir, mode, rdev; name in)` -> out the new inode, 0.
pub const FUSE_OP_MKNOD: u64 = 9;
/// `(dir, perm; name in)` -> out the new inode, 0.
pub const FUSE_OP_MKDIR: u64 = 10;
/// `(dir; "name\0target" in)` -> out the new inode, 0.
pub const FUSE_OP_SYMLINK: u64 = 11;
/// `(ino, dir; name in)` -> 0.
pub const FUSE_OP_LINK: u64 = 12;
/// `(dir; name in)` -> 0.
pub const FUSE_OP_UNLINK: u64 = 13;
/// `(dir; name in)` -> 0.
pub const FUSE_OP_RMDIR: u64 = 14;
/// `(sdir, ddir; "sname\0dname" in)` -> 0.
pub const FUSE_OP_RENAME: u64 = 15;
/// `(ino; name in)` -> out the value, its length.
pub const FUSE_OP_GETXATTR: u64 = 16;
/// `(ino)` -> out the names, their length.
pub const FUSE_OP_LISTXATTR: u64 = 17;
/// `(ino, flags, name length; name + value in)` -> 0.
pub const FUSE_OP_SETXATTR: u64 = 18;
/// `(ino; name in)` -> 0.
pub const FUSE_OP_REMOVEXATTR: u64 = 19;
/// `(ino)` -> out the daemon's `fuse_statfs_out` (or nothing: none), its length.
pub const FUSE_OP_STATFS: u64 = 20;
/// `(ino)`: a descriptor opened it -> 0.
pub const FUSE_OP_OPEN_REF: u64 = 21;
/// `(ino)`: a descriptor of it closed -> 0.
pub const FUSE_OP_RELEASE: u64 = 22;
/// `(ino)` -> out `[parent u64][name]` (nothing for a root), the length.
pub const FUSE_OP_NAME_OF: u64 = 23;
/// `(slot of the caller's /dev/fuse object, uid | gid << 32, allow_other)` -> the
/// connection number (the mount's root is its local node 1).
pub const FUSE_OP_MOUNT: u64 = 24;
/// `(connection)`: unmounted -> 0 (the daemon reads ENODEV).
pub const FUSE_OP_ABORT: u64 = 25;
/// w27-c: `(_, upper, work, _, input length)` with the lower layers' pool object numbers
/// (8 bytes each, top first) as input -> the connection number of a new overlay (`mount -t
/// overlay`; vfs-server's internal daemon serves it; upper and work 0: read-only).
pub const FUSE_OP_OVERLAY: u64 = 26;
// wave9 G6b-2 end


// wave9 G6b-1 begin: inotify and fanotify in vfs-server (`userland/drivers/vfs-server/src/notify`)
/// Server-object kind (wave 9, Group 6b-1): an inotify instance of vfs-server.
pub const LX_OBJ_KIND_INOTIFY: u32 = 73;
/// Server-object kind (wave 9, Group 6b-1): a fanotify group of vfs-server.
pub const LX_OBJ_KIND_FANOTIFY: u32 = 74;
/// Kernel call (wave 9, Group 6b-1), to vfs-server: a fanotify permission decision for the
/// open whose event record (`LX_NOTE_FSEVENT` with [`LX_FSEV_PERM`]) the kernel posted just
/// before with id `args[0]`. Answers 0 (allowed, or nobody asked) or `EPERM`, after every
/// group that wanted the event answered (pending meanwhile).
pub const LX_KCALL_FANPERM: u64 = 0x6792;
/// Notification (wave 9, Group 6b-1): the head of one file-event record from the kernel:
/// `a` = inode, `b` = mask (low 32 bits) | cookie (high 32 bits), `c` = kind ([`LX_FSEV_ZFS`],
/// [`LX_FSEV_FILE`], [`LX_FSEV_PERM`]) | payload bytes << 8. The payload follows in
/// [`LX_NOTE_FSDATA`] entries, 24 bytes each: `dir` u64, `pid` u32, `tid` u32, `id` u64 (a
/// permission event's), then the name (zfs events) or path (file events).
pub const LX_NOTE_FSEVENT: u64 = 11;
/// Notification (wave 9, Group 6b-1): 24 payload bytes of the [`LX_NOTE_FSEVENT`] record
/// before it (`a`, `b`, `c` little-endian).
pub const LX_NOTE_FSDATA: u64 = 12;
/// [`LX_NOTE_FSEVENT`] kind: an event zfs-server reported for a change the kernel made
/// (inotify's masks: entry events on the directory with a name, self events without).
pub const LX_FSEV_ZFS: u64 = 0;
/// [`LX_NOTE_FSEVENT`] kind: an event on an open file (`FAN_ACCESS`, `FAN_MODIFY`,
/// `FAN_CLOSE_*`, `FAN_OPEN`, `FAN_OPEN_EXEC`; bit 30 = a directory).
pub const LX_FSEV_FILE: u64 = 1;
/// [`LX_NOTE_FSEVENT`] kind: a permission event (`FAN_OPEN_PERM`, `FAN_OPEN_EXEC_PERM`) the
/// kernel then waits for with [`LX_KCALL_FANPERM`].
pub const LX_FSEV_PERM: u64 = 2;
/// Word index in the note ring's header (`LX_NOTES_OFF`) that vfs-server writes for the
/// kernel: which events it wants ([`LX_NOTIFY_INO`] ...; 0 = none: nothing is posted).
pub const LX_NOTES_SVCWORD: usize = 3;
/// [`LX_NOTES_SVCWORD`] bit: inotify watches or fanotify marks for entry and attribute
/// events exist (zfs events of watched inodes; the close-write event is asked of
/// zfs-server).
pub const LX_NOTIFY_INO: u64 = 1;
/// [`LX_NOTES_SVCWORD`] bit: fanotify marks for descriptor or permission events exist
/// (open files' events of marked inodes; opens find the file's directory).
pub const LX_NOTIFY_FAN: u64 = 2;
/// [`LX_NOTES_SVCWORD`] bit: a mount or file-system mark: every inode counts as marked.
pub const LX_NOTIFY_ALL: u64 = 4;
/// [`LX_NOTES_SVCWORD`] bit: a permission mark exists (opens ask with [`LX_KCALL_FANPERM`]).
pub const LX_NOTIFY_PERM: u64 = 8;
/// Offset in vfs-server's window of the watched-inode map: bit `notify_hash(ino)` set =
/// inode `ino` may be watched or marked (a hash: false hits only cost a posted event).
pub const LX_VFS_NOTIFY_MAP_OFF: usize = 0x20400;
/// Bytes of the watched-inode map.
pub const LX_VFS_NOTIFY_MAP_LEN: usize = 0x800;
/// The bit of inode `ino` in the watched-inode map.
pub const fn notify_hash(ino: u64) -> usize {
    (ino.wrapping_mul(0x9E37_79B9_7F4A_7C15) >> 50) as usize % (LX_VFS_NOTIFY_MAP_LEN * 8)
}
/// `LxFhDesc::flags` bit (wave 9, Group 6b-1): the handle makes no fanotify events (a
/// fanotify event's descriptor).
pub const LX_FH_NONOTIFY: u32 = 1 << 31;
// wave9 G6b-1 end

// wave9 GM begin: tmpfs data in memory (`fs::tmem`)
/// `SYS_LX_OBJ` op of the file service's host: `(sub-op, a, b)`, sub-ops `LX_TMEM_*`.
pub const LX_FH_TMEM: u64 = 78;
/// `(ino, *LxTmemAttr)`: an in-memory tmpfs file's size, blocks and data time; `-ENOENT`
/// if `ino` is not one.
pub const LX_TMEM_ATTR: u64 = 1;
/// `(tmpfs id, bytes)`: the instance's `size=` (0: the default, half of the memory).
pub const LX_TMEM_LIMIT: u64 = 2;
/// `(tmpfs id, *[limit, used, files])`: an instance's use (bytes, bytes, count).
pub const LX_TMEM_USAGE: u64 = 3;
/// What [`LX_TMEM_ATTR`] answers.
#[repr(C)]
#[derive(Clone, Copy, Default, Debug)]
pub struct LxTmemAttr {
    /// Size in bytes.
    pub size: u64,
    /// 512-byte blocks it holds.
    pub blocks: u64,
    /// The last data change (ns since the epoch; 0: none since its times were set).
    pub mtime_ns: u64,
    /// Its tmpfs id (0: a `/dev/shm` file).
    pub inst: u64,
}
/// `LX_MEM` op: `(handle, size)`: frees an anonymous object's pages past `size` and zeroes
/// the rest of the last one (tmpfs truncation).
pub const LX_MEM_TRUNC: u64 = 10;
// wave9 GM end

// wave10 GV1 begin: the change calls served by vfs-server
/// [`LX_FH_TMEM`] sub-op: `(ns << 32 | mount, *u64)`: the tmpfs id of mount `mount` of mount
/// namespace `ns` (`-ENOENT`: not a tmpfs whose files keep their data in memory).
pub const LX_TMEM_MNT: u64 = 4;
/// [`LX_FH_TMEM`] sub-op: `(ino, *[dir, ns << 32 | mount])`: vfs-server made regular file
/// `ino` in directory `dir` of that mount: it becomes an in-memory file if its tmpfs (or
/// `/dev/shm`) keeps data in memory.
pub const LX_TMEM_CREATED: u64 = 5;
/// [`LX_FH_TMEM`] sub-op: `(ino, size)`: truncates in-memory file `ino` (`-ENOENT`: not one).
pub const LX_TMEM_TRUNC: u64 = 6;
/// [`LX_FH_TMEM`] sub-op: `(ino, 0)`: in-memory file `ino` lost a name (it goes when it has
/// none left and is not open).
pub const LX_TMEM_UNLINKED: u64 = 7;
/// [`LX_FH_TMEM`] sub-op: `(ino, dir)`: may file `ino` get a name in `dir` (`-EXDEV`: an
/// in-memory file's data cannot follow a name to another file system)?
pub const LX_TMEM_MAY_MOVE: u64 = 8;
/// [`LX_FH_TMEM`] sub-op: `(ino, 0)`: in-memory file `ino`'s data time was set
/// (`utimensat`): the pool's times are its own again.
pub const LX_TMEM_TIMES: u64 = 9;
/// [`LX_FH_TMEM`] sub-op (any file, not only in-memory ones: kept with the other file-data
/// questions so no new op number is needed): `(ino, 0)`: 1 if file `ino` runs as some
/// process's program (vfs-server answers `ETXTBSY` for writing or truncating it), else 0.
pub const LX_TMEM_TEXT_BUSY: u64 = 10;
/// [`LX_FH_CHANGED`] `what`: an access-control label attribute (`security.hydra.labels`)
/// changed: the kernel's ABAC caches forget their labels.
pub const LX_FHC_LABELS: u64 = 64;
/// [`LxCall::fs_flags`] of `mknod`/`mknodat`: device programs of the caller's control group
/// decide device nodes (the kernel makes those).
pub const LX_FS_DEVCG: u32 = 128;
// wave10 GV1 end
// wave10 G8-2 begin: System V shared memory in lx-ipc (`lx::shm`; lx-ipc `sysv.rs`)
/// `SYS_LX_OBJ` op of the IPC service's host: `(sub-op, b, c)`, sub-ops `LX_SHM_*`. The
/// kernel keeps the attachments of the segments (it maps them, and fork, exec and exit
/// change them) and what they decide (`shm_nattch`, `shm_atime`, `shm_dtime`, `shm_lpid`);
/// the service keeps the segments.
pub const LX_OBJ_SHM: u64 = 79;
/// `(id)`: how many attachments segment `id` has.
pub const LX_SHM_NATTCH: u64 = 1;
/// `(buf, n)`: `buf` holds `n` [`LxShmStat`]; the service fills `id`, the kernel the rest.
pub const LX_SHM_STAT: u64 = 2;
/// `()`: the service starts without segments (a first start, or the restart ladder dropped
/// its kept state): the attachments the kernel has stop counting for any id.
pub const LX_SHM_RESET: u64 = 3;
/// `(tgid)`: the IPC namespace id of process `tgid` (`/proc/sysvipc/*` for a reader).
pub const LX_SHM_IPCNS: u64 = 4;
/// `(id)`: the service removed segment `id` (`IPC_RMID`): returns its attachment count;
/// when that is not 0, the last attachment going is told ([`LX_NOTE_SHM`]).
pub const LX_SHM_RMID: u64 = 5;
/// `(id)`: segment `id` is gone in the service: the kernel forgets what it knew of it.
pub const LX_SHM_FORGET: u64 = 6;
/// One segment's attachment facts ([`LX_SHM_STAT`]).
#[repr(C)]
#[derive(Clone, Copy, Default, Debug)]
pub struct LxShmStat {
    /// The segment (filled by the service).
    pub id: i64,
    /// Attachments.
    pub nattch: u64,
    /// The last attach, seconds since 1970 (0: never).
    pub atime: i64,
    /// The last detach (0: never).
    pub dtime: i64,
    /// The process of the last attach or detach.
    pub lpid: u64,
}
/// Notification to the IPC host: the last attachment of removed segment `a` went (process
/// `b`): the segment can go.
pub const LX_NOTE_SHM: u64 = 13;
/// [`LX_MEM_ANON`] flag: the object may be up to [`LX_MEM_BIG_MAX`] (sparse: pages are
/// allocated when touched).
pub const LX_MEM_BIG: u64 = 2;
/// Largest object with [`LX_MEM_BIG`] (System V's `SHMMAX`).
pub const LX_MEM_BIG_MAX: u64 = 1 << 40;
/// Kept-object key of System V segment `id` in the IPC service (keys 1 and 2 are its
/// records and arena).
pub const fn lx_shm_key(id: i32) -> u64 {
    0x1_0000_0000 | id as u32 as u64
}
/// Direct-call op of the IPC service (the info call of `/proc/sysvipc/*`): input `[kind,
/// cursor, ipc_ns]` (u64 each; kind 0 shm, 1 sem, 2 msg; cursor 0 = with the header line),
/// output: whole lines of the reader's IPC namespace; the result is the length, and the
/// next cursor is written as the output's first 8 bytes (0: that was all).
pub const LX_IPC_OP_SYSVIPC: u64 = 32;
/// Redirect target of the IPC service's answer to `shmat`: `redir_obj` = the segment's kept
/// object key ([`lx_shm_key`]); the kernel maps that object into the caller (not a service).
pub const LX_REDIR_SHM: SvcId = 0xFD;
// wave10 G8-2 end
// wave10 GV2 begin: /dev, the non-pool walks and FUSE mount(2) in vfs-server
/// Redirect target of vfs-server's answer to an `open` of a device node it found and
/// checked: `redir_obj` = the device number (Linux encoding) `| 1 << 40` for a block
/// device; the kernel opens the device by number (`compat::linux::vfs::open_device`: the
/// number's owner makes the object) without walking the path again (not a service).
pub const LX_REDIR_DEV: SvcId = 0xFC;
/// [`LX_REDIR_DEV`]: the device is a block device.
pub const LX_REDIR_DEV_BLOCK: u64 = 1 << 40;
/// `SYS_LX_OBJ` operation (file service): `(sub-op, a, b)`: the initial mount namespace's
/// FUSE mounts, which vfs-server decides (`mount(2)`/`umount2` by fusermount3); the kernel's
/// list (`compat::linux::fuse::NS0`, what `/proc/mounts` shows) is the write-through copy.
pub const LX_FH_NS0FUSE: u64 = 81;
/// [`LX_FH_NS0FUSE`] sub-op: `(*LxNs0Fuse, 0)`: record the mount described.
pub const LX_NS0FUSE_ADD: u64 = 1;
/// [`LX_FH_NS0FUSE`] sub-op: `(root, 0)`: the mount whose root is `root` is gone (vfs-server
/// ended its connection already); 0, or `-ENOENT` when there is none.
pub const LX_NS0FUSE_REMOVE: u64 = 2;
/// Longest file system type and source of an [`LxNs0Fuse`].
pub const LX_NS0FUSE_NAME_MAX: usize = 128;

/// A FUSE mount of the initial namespace for [`LX_NS0FUSE_ADD`].
#[repr(C)]
#[derive(Clone, Copy)]
pub struct LxNs0Fuse {
    /// The request (`mount(2)`) the mount is made for: its caller's working directory is
    /// where a relative path starts.
    pub req: u64,
    /// The directory mounted on (a pool object).
    pub mountpoint: u64,
    /// The connection's root.
    pub root: u64,
    /// `mount(2)`'s flags (`MS_RDONLY`, `MS_NOSUID`, `MS_NODEV`, `MS_NOEXEC` are shown).
    pub flags: u64,
    /// `user_id=`, `group_id=` of the mount data.
    pub uid: u32,
    /// See [`LxNs0Fuse::uid`].
    pub gid: u32,
    /// `allow_other`.
    pub other: u32,
    /// How the path is made ([`LX_FHP_ABS`] or [`LX_FHP_CWD`], as for [`LxFhDesc`]).
    pub path_kind: u32,
    /// Bytes of `path`, `fstype`, `source`.
    pub path_len: u32,
    /// See [`LxNs0Fuse::path_len`].
    pub fstype_len: u32,
    /// See [`LxNs0Fuse::path_len`].
    pub source_len: u32,
    /// w20-k (review 1, was padding): a `fuseblk` mount's block device as `stat` encodes it
    /// (32 bits: major < 4096, minor < 2^20), from vfs-server's walk of the source (links
    /// followed: `/dev/mapper/NAME`, `/dev/disk/by-*`); 0: none or not found. mountinfo
    /// shows it (udisks2 finds the mount by it).
    pub blk: u32,
    /// The mount point's path (the walk's: links resolved).
    pub path: [u8; LX_FH_PATH_MAX],
    /// `fuse` or `fuse.<name>`.
    pub fstype: [u8; LX_NS0FUSE_NAME_MAX],
    /// `mount(2)`'s source (the daemon's name).
    pub source: [u8; LX_NS0FUSE_NAME_MAX],
}
// wave10 GV2 end

// wave11 GF begin: the last walks (named mounts of a namespace's table walked by the file
// service; UEFI variables written through linux-server)
/// [`LxMntRec::kind`]: a proc mounted somewhere else than where Hydra serves it (bubblewrap's
/// `/oldroot/proc`, `/newroot/proc`): the walk redirects to the process service
/// ([`LXS_PROC`], [`LX_VFS_PSEUDO_PROC`]) with the rest of the path below the mount.
pub const LX_MNT_PROC: u32 = 5;
/// [`LxMntRec::kind`]: a devpts mounted elsewhere (bubblewrap's `--dev`): the walk redirects
/// to the terminal service ([`LXS_TTY`], `LX_VFS_PSEUDO_DEVPTS` with its "below `pts`" bit).
pub const LX_MNT_DEVPTS: u32 = 6;
/// `SYS_LX_OBJ` operation (linux-server's host only): `(name, name_len | len << 32, buf)`:
/// sets the UEFI variable of efivarfs file name `name` (`<Name>-<vendor GUID>`) to `len`
/// bytes at `buf` (the 4-byte attributes, then the data, as an efivarfs write); `len` 0
/// deletes it. The pool's efivars files are written again afterwards. The caller decided
/// the permission (`CAP_SYS_ADMIN`).
pub const LX_INFO_EFIVAR_SET: u64 = 83;
/// `LX_KCALL_TTY` op `(op, buf, count, from)`: `getdents64` of a `/dev/pts` directory handle:
/// `.`, `..`, `ptmx` and the live slaves from entry index `from` into the caller's `buf` (at
/// most `count` bytes); answers the length `| next index << 32` (`-EINVAL`: no room for one).
pub const LX_TTY_K_LIST: u64 = 8;
// wave11 GF end

// wave12 GFS begin: FreeBSD calls in the services (wave 12 stage 2, Group FS; decision 39)
/// [`LxCall::pers`] of a FreeBSD caller: the caller's memory holds FreeBSD's layouts for the
/// call (`LxCall::nr` is the Linux twin, or one of the private `LX_FBSD_*` numbers below).
pub const LX_PERS_FREEBSD: u32 = 2;
/// Private call numbers of FreeBSD calls without a Linux twin (routed like
/// [`LX_VFS_WALK_NR`]; Group FS has 0x6740..=0x675F, Group FN 0x6760..=0x677F). The FreeBSD
/// arguments come unchanged, `pers` = [`LX_PERS_FREEBSD`].
pub const LX_FBSD_FS_BASE: u64 = 0x6740;
/// `__sysctl(name, namelen, old, oldlenp, new, newlen)` (lx-proc).
pub const LX_FBSD_SYSCTL: u64 = 0x6740;
/// `__sysctlbyname(name, namelen, old, oldlenp, new, newlen)` (lx-proc).
pub const LX_FBSD_SYSCTLBYNAME: u64 = 0x6741;
/// `getfsstat(buf, bufsize, mode)` (vfs-server; paths only: the caller's root and mounts).
pub const LX_FBSD_GETFSSTAT: u64 = 0x6742;
/// `pathconf(path, name)` and `lpathconf` (`args[2]` = 1: do not follow a last link)
/// (vfs-server, a path call).
pub const LX_FBSD_PATHCONF: u64 = 0x6743;
/// `fpathconf(fd, name)` (vfs-server; `args[0]` a directory-descriptor argument, so every
/// descriptor kind reaches it).
pub const LX_FBSD_FPATHCONF: u64 = 0x6744;
/// `__realpathat(fd, path, buf, size, flags)` (vfs-server, an `*at` call).
pub const LX_FBSD_REALPATHAT: u64 = 0x6745;
/// `procctl(idtype, id, cmd, data)` (lx-proc).
pub const LX_FBSD_PROCCTL: u64 = 0x6746;
/// `getdirentries(fd, buf, nbytes, basep)` (vfs-server, a call on a handle).
pub const LX_FBSD_GETDIRENTRIES: u64 = 0x6747;
/// `SYS_LX_OBJ` op (the file service's host): `LX_FH_KSTAT(req, fd, buf)`: the kernel's Linux
/// `struct stat` (144 bytes) of descriptor `fd` of request `req`'s caller, whatever kind it
/// is (a pipe, a terminal, a socket, a device, a memfd: what the kernel's own `fstat`
/// answers), to `buf` in the service. For FreeBSD's `fstat` on a descriptor that is not one
/// of the service's handles.
pub const LX_FH_KSTAT: u64 = 84;
// wave12 GFS end
// wave12 GFN begin: FreeBSD-only calls answered by lx-net (Hydra-private numbers 0x6760-0x677F, FS has 0x6740-0x675F)
/// FreeBSD `__sysctl(name, namelen, old, oldlenp, new, newlen)` for a name under `CTL_NET`
/// (`name[0] == 4`), with the FreeBSD arguments unchanged and `pers` = 2: lx-net answers
/// `net.route.0.*` (`NET_RT_IFLIST`, `NET_RT_IFLISTL`, `NET_RT_DUMP`) and a few `net.inet.*`.
/// The kernel's FreeBSD `__sysctl` sends `CTL_NET` names here.
pub const LX_FBSD_SYSCTL_NET: u64 = 0x6760;
/// FreeBSD `__sysctlbyname(name, namelen, old, oldlenp, new, newlen)` for a name starting
/// `net.` (as [`LX_FBSD_SYSCTL_NET`]).
pub const LX_FBSD_SYSCTLBYNAME_NET: u64 = 0x6761;
// wave12 GFN end

// wave13 GFC begin: kqueue's vnode notices through vfs-server's inotify (Group FC)
/// Kernel call (wave 13, Group FC), to vfs-server, on one of its inotify instances (the
/// call's object; one the kernel made for a FreeBSD kqueue and keeps outside every
/// descriptor table): add a watch on pool object `args[1]` (an inode the caller already
/// has open, so no path walk and no permission check) with mask `args[2]`; `args[3]` != 0:
/// it is a directory. Answers the watch descriptor (as `inotify_add_watch`) or an errno.
pub const LX_KCALL_KQWATCH: u64 = 0x6794;
/// Direct call (wave 13, Group FC), lx-proc to tty-server: the controlling terminal of session
/// `input[0..8]` (u64). Output: the terminal's device number (Linux encoding, u64; the console
/// is 5:1) and its foreground process group (u64); answers 16, or `ENOENT` (no terminal).
/// FreeBSD's `ki_tdev`/`ki_tpgid` (`ps`'s TT column).
pub const LX_TTY_OP_CTTY: u64 = 48;
// wave13 GFC end

// wave13 GFX begin: VNET: net-server's stacks per network namespace and their virtual links
// (decision 46; net-server `netns.rs`, `vnet.rs`). The creating requests (`TCP_CONNECT`,
// `TCP_BIND`, `UDP_OPEN`, `ICMP_OPEN`) carry the namespace in `a[3] >> 32` (the client tag
// stays in the low byte); `MSG_NETS_LIST` in `a[3]`; every other request is answered in the
// namespace its handle was made in. Namespace ids are the kernel's (`Ns::net`; 0 the first).
/// Interfaces of namespace `[ns, offset, capacity]` -> count; [`NETS_IF_RECORD`] bytes each:
/// `index u32, flags u32 (IFF_*), mtu u32, peer index u32, name[16], mac[8], naddr u32,
/// kind u32 (NETS_LINK_*), 4 x (addr u32 as in the other words, prefix u32), rx bytes u64,
/// rx packets u64, tx bytes u64, tx packets u64, peer namespace u32, bridge master u32
/// (w26-k), transmit queue length u32 (w27-m), pad u32`.
pub const MSG_NETS_IFLIST: u32 = 0x9040;
/// Bytes per [`MSG_NETS_IFLIST`] record.
pub const NETS_IF_RECORD: usize = 128;
/// Routes of namespace `[ns, offset, capacity]` -> count; [`NETS_ROUTE_RECORD`] bytes each:
/// `dst u32, gw u32, link index u32, prefix u8, flags u8 (1 the subnet of an address, 2 via
/// the card), pad`.
pub const MSG_NETS_ROUTES: u32 = 0x9041;
/// Bytes per [`MSG_NETS_ROUTES`] record.
pub const NETS_ROUTE_RECORD: usize = 16;
/// A pair of links `[ns, kind | peer ns << 32, offset of two 16-byte names (empty: chosen),
/// index (0: the next; else this one and the next, for a replay)]` -> `[0, index of the end
/// in ns, index of the peer]`.
pub const MSG_NETS_LINK_ADD: u32 = 0x9042;
/// Changes a link `[ns, index, op, value]`: op 1 up (value 1) or down, 2 move to namespace
/// `value`, 3 rename (16-byte name at data offset `value`), 4 MTU.
pub const MSG_NETS_LINK_SET: u32 = 0x9043;
/// Deletes a link and its peer `[ns, index]`.
pub const MSG_NETS_LINK_DEL: u32 = 0x9044;
/// An address `[ns, index, addr | prefix << 32, 1 add / 0 delete]`.
pub const MSG_NETS_ADDR: u32 = 0x9045;
/// A route `[ns, dst | prefix << 32, gateway, 1 add / 0 delete | link index << 32]`.
pub const MSG_NETS_ROUTE: u32 = 0x9046;
/// Namespace `[ns]` is gone: its stack goes, its links go back to the first one.
pub const MSG_NETS_NS_GONE: u32 = 0x9047;
/// Note to lx-net: network namespace `a` has no process left and no jail holds it (lx-net
/// sends [`MSG_NETS_NS_GONE`]).
pub const LX_NOTE_NETNS: u64 = 14;
/// w26-k: note to lx-net: network namespace `a`'s `ip_forward` is now `b` (lx-net tells
/// net-server, `MSG_NETS_FWD`).
pub const LX_NOTE_NETFWD: u64 = 15;
/// Most network stacks net-server keeps (namespace 0 included): a new namespace beyond them
/// gets `ENOBUFS` on its first socket.
pub const NETS_MAX_STACKS: usize = 256;
/// Link kinds: the loopback, the card, an `epair` end, a `veth` end.
pub const NETS_LINK_LO: u32 = 0;
/// See [`NETS_LINK_LO`].
pub const NETS_LINK_ETH: u32 = 1;
/// See [`NETS_LINK_LO`].
pub const NETS_LINK_EPAIR: u32 = 2;
/// See [`NETS_LINK_LO`].
pub const NETS_LINK_VETH: u32 = 3;
// wave13 GFX end
// wave15 GE begin: AF_PACKET (lx-net's `packet.rs`, net-server's `packet.rs`): raw Ethernet
// frames of the card (namespace 0 only), for tcpdump and the DHCP client tools
/// A packet tap `[ethertype (host order; 3 every frame, 0 none until set), 0, 0, client tag |
/// namespace << 32]` -> handle. Its readiness word is `NETS_R_IN` while frames wait.
pub const MSG_NETS_PKT_OPEN: u32 = 0x9050;
/// Sends one whole Ethernet frame `[handle, data offset, length]` -> length (`-ENETDOWN`
/// without a card, `-EMSGSIZE` past 1514 bytes, `-EINVAL` under 14).
pub const MSG_NETS_PKT_SEND: u32 = 0x9051;
/// Takes the next frame `[handle, data offset, capacity, 1 peek]` -> `[whole length, packet
/// type (Linux `PACKET_*`: 0 to us, 1 broadcast, 2 multicast, 3 another host's, 4 sent by
/// us), arrival time (ns), bytes written]`; `-EAGAIN` when none waits.
pub const MSG_NETS_PKT_RECV: u32 = 0x9052;
/// Closes a packet tap `[handle]`.
pub const MSG_NETS_PKT_CLOSE: u32 = 0x9053;
/// Sets a tap's ethertype `[handle, ethertype]` (a `bind` with a protocol).
pub const MSG_NETS_PKT_PROTO: u32 = 0x9054;
/// A tap's counters since the last call `[handle]` -> `[frames queued, frames dropped]`
/// (`PACKET_STATISTICS`).
pub const MSG_NETS_PKT_STATS: u32 = 0x9055;
/// lx-net object kind: an `AF_PACKET` socket.
pub const LX_OBJ_KIND_PACKET: u32 = 76;
// w23-r begin: the routing table of the first namespace (net-server `rtable.rs`, record
// layout in `rtrec.rs`; `docs/net-routing.md`)
/// Routes of namespace `[ns, offset, capacity]` -> count; [`NETS_ROUTE2_RECORD`] bytes each
/// (destination, gateway, source, interface index, metric, prefix, protocol, scope, type,
/// next-hop flags with `RTNH_F_LINKDOWN`, table): what `ip route` lists.
pub const MSG_NETS_ROUTES2: u32 = 0x9068;
/// Bytes per [`MSG_NETS_ROUTES2`] record (and per extended [`MSG_NETS_ROUTE`] record:
/// `args[3]` bit 1 set, `args[2]` the record's data offset).
pub const NETS_ROUTE2_RECORD: usize = 32;
/// The route to an address `[ns, dst | device index << 32, source (0: any), record offset + 1
/// (0: none)]` -> `[0, interface index | type << 32 | linkdown << 40, source, next hop (0:
/// on the link)]`, or `-ENETUNREACH` and the table's other answers (`ip route get`, a UDP
/// socket's source after `connect`). With a record offset the matching route goes there.
/// (w28-v: `args[0]` bits 32..64 the packet mark, `SO_MARK` / `ip route get ... mark M`, for
/// the routing rules.)
pub const MSG_NETS_ROUTE_GET: u32 = 0x9069;
/// A UDP or ICMP socket's routing hint `[handle, bound address (0: none), device index (0:
/// none)]`: its sends leave through that device's routes with that source
/// (`SO_BINDTODEVICE`, `IP_UNICAST_IF`, `bind` to an address). TCP's goes with
/// [`MSG_NETS_TCP_CONNECT`]: `args[1]` bits 16..48 the bound address, `args[2]` bits 32..64
/// the device index. (w28-v: `args[3]` the socket's mark; on [`MSG_NETS_TCP_CONNECT`] the
/// mark's low 16 bits are `args[1]` bits 48..64 and its high 16 bits `args[2]` bits 16..32.)
pub const MSG_NETS_SOCK_ROUTE: u32 = 0x906A;
// w26-k begin: netfilter (0x9070..=0x907F are w26-k's; net-server `nft/`, lx-net `nfnl.rs`)
/// One `NETLINK_NETFILTER` datagram `[ns | admin << 32, data offset, length | capacity << 32,
/// pid | port << 32]` (admin: the sender holds `CAP_NET_ADMIN` over namespace `ns`) ->
/// `[reply length, rule set changed, reply bytes written at the offset, ticket]`: a reply
/// longer than the capacity is fetched with [`MSG_NETS_NFT_MORE`].
pub const MSG_NETS_NFT: u32 = 0x9070;
/// More of a long [`MSG_NETS_NFT`] reply `[ticket, data offset, from, capacity]` -> `[bytes
/// written]` (the reply is forgotten once its end was fetched).
pub const MSG_NETS_NFT_MORE: u32 = 0x9071;
/// `net.ipv4.ip_forward` of a namespace `[ns, set, value]` -> `[0, value before]`.
pub const MSG_NETS_FWD: u32 = 0x9072;
/// A Linux bridge (`MSG_NETS_LINK_ADD` kind: one link, no peer; [`MSG_NETS_LINK_SET`] op 5
/// makes a link its port: value the bridge's index, 0 none). [`MSG_NETS_IFLIST`] records
/// carry a link's bridge (its master, 0: none) in the pad word at byte 116.
pub const NETS_LINK_BRIDGE: u32 = 4;
// w26-k end
// w27-m begin: UDP binds, multicast, receive and send details (0x9080..=0x908F are w27-m's;
// net-server `mcast.rs`, `mcnet.rs`, `ip6.rs`; lx-net `mcopt.rs`; docs/net-discovery.md)
/// Binds a UDP socket `[handle, address << 16 | port (0: keep), flags, uid | device << 32]`
/// -> `[port]`; flags [`NETS_UBIND_REUSEADDR`] .. [`NETS_UBIND_V6`]. `-EADDRINUSE` when
/// another socket holds the port in a way Linux's rules refuse.
pub const MSG_NETS_UDP_BIND: u32 = 0x9080;
/// `SO_REUSEADDR` (a [`MSG_NETS_UDP_BIND`] flag).
pub const NETS_UBIND_REUSEADDR: u64 = 1;
/// `SO_REUSEPORT` (a [`MSG_NETS_UDP_BIND`] flag).
pub const NETS_UBIND_REUSEPORT: u64 = 2;
/// Takes IPv4 datagrams (a [`MSG_NETS_UDP_BIND`] flag).
pub const NETS_UBIND_V4: u64 = 4;
/// Takes IPv6 datagrams (a [`MSG_NETS_UDP_BIND`] flag).
pub const NETS_UBIND_V6: u64 = 8;
/// Joins or leaves a multicast group `[handle, op, group, interface index | interface
/// address << 32]` -> `[interface index used]`; op [`NETS_MC_JOIN4`] .. [`NETS_MC_LEAVE6`];
/// an IPv6 group is 16 bytes at data offset `args[2]`. Index and address 0: the route's
/// interface.
pub const MSG_NETS_UDP_MCAST: u32 = 0x9081;
/// Joins an IPv4 group ([`MSG_NETS_UDP_MCAST`] op).
pub const NETS_MC_JOIN4: u64 = 1;
/// Leaves an IPv4 group ([`MSG_NETS_UDP_MCAST`] op).
pub const NETS_MC_LEAVE4: u64 = 2;
/// Joins an IPv6 group ([`MSG_NETS_UDP_MCAST`] op).
pub const NETS_MC_JOIN6: u64 = 3;
/// Leaves an IPv6 group ([`MSG_NETS_UDP_MCAST`] op).
pub const NETS_MC_LEAVE6: u64 = 4;
/// A UDP socket's option `[handle, kind, value, value2]`: kinds [`NETS_UOPT_MC_TTL`] ..
/// [`NETS_UOPT_TTL`].
pub const MSG_NETS_UDP_SETOPT: u32 = 0x9082;
/// `IP_MULTICAST_TTL` ([`MSG_NETS_UDP_SETOPT`] kind).
pub const NETS_UOPT_MC_TTL: u64 = 1;
/// `IP_MULTICAST_LOOP` ([`MSG_NETS_UDP_SETOPT`] kind).
pub const NETS_UOPT_MC_LOOP: u64 = 2;
/// value: interface index, value2: address (as `MSG_NETS_*` carry addresses).
pub const NETS_UOPT_MC_IF: u64 = 3;
/// `IP_MULTICAST_ALL` ([`MSG_NETS_UDP_SETOPT`] kind).
pub const NETS_UOPT_MC_ALL: u64 = 4;
/// `IPV6_MULTICAST_HOPS` ([`MSG_NETS_UDP_SETOPT`] kind).
pub const NETS_UOPT_MC_HOPS6: u64 = 5;
/// `IPV6_MULTICAST_LOOP` ([`MSG_NETS_UDP_SETOPT`] kind).
pub const NETS_UOPT_MC_LOOP6: u64 = 6;
/// `IPV6_MULTICAST_IF` ([`MSG_NETS_UDP_SETOPT`] kind; value: interface index).
pub const NETS_UOPT_MC_IF6: u64 = 7;
/// `IPV6_MULTICAST_ALL` ([`MSG_NETS_UDP_SETOPT`] kind).
pub const NETS_UOPT_MC_ALL6: u64 = 8;
/// value: address << 16 | port of the connected peer (0: none).
pub const NETS_UOPT_PEER: u64 = 9;
/// `IP_TTL` / `IPV6_UNICAST_HOPS` (0: 64).
pub const NETS_UOPT_TTL: u64 = 10;
/// [`MSG_NETS_UDP_RECV`] with where the datagram came in `[handle, data offset, peek,
/// capacity]` -> `[destination | length << 32 (the address low: a reply word with its top bit set reads as an
/// error), source << 16 | port, arrival, bytes copied |
/// IPv6 from the link (bit 20) | TTL << 24 | interface index << 32]`; with bit 20 the
/// 16-byte source and destination addresses follow the copied bytes (capacity - 32 bytes
/// of data at most are copied).
pub const MSG_NETS_UDP_RECV2: u32 = 0x9083;
/// [`MSG_NETS_UDP_RECV2`]: the IPv6 addresses follow the data.
pub const NETS_RX_V6WIRE: u64 = 1 << 20;
/// [`MSG_NETS_UDP_SEND`] with a header `[handle, port, data offset, length]`: the data
/// starts with [`NETS_SEND2_HDR`] bytes: destination (16; IPv4 in the last 4), source
/// address (4; 0: none), interface index (4; 0: none), TTL (1; the socket's unless
/// [`NETS_SEND2_TTL`]), flags (1: [`NETS_SEND2_V6WIRE`], [`NETS_SEND2_TTL`]), then 6 zero
/// bytes.
pub const MSG_NETS_UDP_SEND2: u32 = 0x9084;
/// Bytes of [`MSG_NETS_UDP_SEND2`]'s header.
pub const NETS_SEND2_HDR: usize = 32;
/// [`MSG_NETS_UDP_SEND2`] flag: the destination is an IPv6 address on the link.
pub const NETS_SEND2_V6WIRE: u8 = 1;
/// [`MSG_NETS_UDP_SEND2`] flag (w27-m review 2): the TTL byte is the message's own (0
/// included: an `IPV6_HOPLIMIT` of 0), not the socket's.
pub const NETS_SEND2_TTL: u8 = 2;
// w27-m end
// w23-r end
// w28-v begin: /dev/net/tun, policy routing, the egress policy (VPN kill switch, Tor mode)
// (0x90A0..=0x90AF are w28-v's; net-server `tun.rs`, `policy.rs`, `egress.rs`; lx-net
// `tun.rs`, `rtrule.rs`; docs/vpn.md)
/// A tun/tap interface for an open `/dev/net/tun` (`TUNSETIFF`) `[ns | admin << 32, flags
/// (Linux `IFF_TUN` 1, `IFF_TAP` 2, `IFF_NO_PI` 0x1000, `IFF_VNET_HDR` 0x4000) | euid << 32,
/// data offset of a 16-byte name (in: empty or a `%d` pattern or a name; out: the name) |
/// egid << 32, client tag]` -> `[handle, interface index, flags kept, 0]`. An existing tun
/// link of that name is attached (`EBUSY` when attached already, `EINVAL` when of the other
/// type, `EPERM` when the caller is neither admin nor its owner/group). The handle's
/// readiness word is `NETS_R_IN` while packets wait for the reader.
pub const MSG_NETS_TUN_OPEN: u32 = 0x90A0;
/// Writes one packet `[handle, data offset, length]` -> length (with the handle's PI or
/// vnet header first, as the program wrote it; a vnet GSO packet is cut in segments here):
/// `-EIO` while the link is down, `-EINVAL` for a bad packet (and for an empty one).
pub const MSG_NETS_TUN_SEND: u32 = 0x90A1;
/// Takes waiting packets `[handle, data offset, capacity]` -> `[packets, bytes written, 0,
/// 0]`: each as a little-endian u16 length and the packet as the reader gets it (PI or
/// vnet header first). `-EAGAIN` when none waits, `-EBADFD` when the link was deleted.
pub const MSG_NETS_TUN_RECV: u32 = 0x90A2;
/// Changes a handle's interface `[handle, op, value]`: [`NETS_TUN_PERSIST`] ..
/// [`NETS_TUN_CARRIER`].
pub const MSG_NETS_TUN_SET: u32 = 0x90A3;
/// Detaches handle `[handle]` (a link that is not persistent goes with it).
pub const MSG_NETS_TUN_CLOSE: u32 = 0x90A4;
/// The handle's interface `[handle, data offset (16-byte name out)]` -> `[interface index,
/// flags, owner | group << 32, vnet header size | offloads << 32]`.
pub const MSG_NETS_TUN_INFO: u32 = 0x90A5;
/// [`MSG_NETS_TUN_SET`] ops: persist (value 0/1), owner uid (`u32::MAX`: none), group gid,
/// offload flags (`TUN_F_*`: `-EINVAL` for those not offered), vnet header size, carrier.
pub const NETS_TUN_PERSIST: u64 = 1;
/// See [`NETS_TUN_PERSIST`].
pub const NETS_TUN_OWNER: u64 = 2;
/// See [`NETS_TUN_PERSIST`].
pub const NETS_TUN_GROUP: u64 = 3;
/// See [`NETS_TUN_PERSIST`].
pub const NETS_TUN_OFFLOAD: u64 = 4;
/// See [`NETS_TUN_PERSIST`].
pub const NETS_TUN_VNETHDR: u64 = 5;
/// See [`NETS_TUN_PERSIST`].
pub const NETS_TUN_CARRIER: u64 = 6;
/// Link kinds of tun and tap interfaces (`MSG_NETS_IFLIST`).
pub const NETS_LINK_TUN: u32 = 5;
/// See [`NETS_LINK_TUN`].
pub const NETS_LINK_TAP: u32 = 6;
/// Policy routing rules (`ip rule`) of a namespace `[ns, op (0 list, 1 add, 2 delete), data
/// offset, length or capacity]` -> list: count ([`NETS_RULE_RECORD`] bytes each); add and
/// delete: 0 or an errno (`-EEXIST`, `-ENOENT`).
pub const MSG_NETS_RULE: u32 = 0x90A6;
/// Bytes per [`MSG_NETS_RULE`] record: `priority u32, table u32, fwmark u32, fwmask u32,
/// suppress_prefixlength i32 (-1 none), src u32, dst u32, src_len u8, dst_len u8, action u8,
/// flags u8 (1 invert, 2 fwmark given, 4 priority given, 8 suppress given), protocol u8, pad
/// to 40`.
pub const NETS_RULE_RECORD: usize = 40;
/// The egress policy of the first namespace `[0, 1 set / 0 get, data offset, length]` -> the
/// record's length; [`NETS_EGRESS_RECORD`] bytes (net-server `egress.rs`): the VPN kill
/// switch and Tor mode.
pub const MSG_NETS_EGRESS: u32 = 0x90A7;
/// Bytes of an egress policy record.
pub const NETS_EGRESS_RECORD: usize = 256;
/// lx-net object kind: an open `/dev/net/tun`.
pub const LX_OBJ_KIND_TUN: u32 = 78;
// w28-v end
/// Native system call `SYS_MSR_READ(msr, cpu)` (services only): the last sample of
/// `IA32_THERM_STATUS` (0x19C, CPU `cpu`'s, its core number at bits 40..48),
/// `IA32_PACKAGE_THERM_STATUS` (0x1B1) or `MSR_TEMPERATURE_TARGET` (0x1A2); bit 62 set once
/// sampled. `-ENODEV` without sensors (another vendor, a hypervisor), `-EAGAIN` before the
/// first sample, `-EINVAL` for any other MSR. (`arch::thermal`)
pub const SYS_MSR_READ: u64 = 74;
// wave15 GE end
// wave13 GSA begin: the cgroup table (`compat::linux::cgroup`)
/// `SYS_LX_OBJ` op (the file service's host only): `LX_FH_CGROUP(sub | len << 8, path,
/// uid | gid << 32)`: control-group directory `path` (`len` bytes, below `/sys/fs/cgroup`,
/// e.g. `/user.slice/x`) was made by a caller with those ids (`LX_CG_MADE` 1), or is to be
/// removed (`LX_CG_REMOVE` 2: `EBUSY` while a process is in it or below it).
pub const LX_FH_CGROUP: u64 = 87;
/// See [`LX_FH_CGROUP`].
pub const LX_CG_MADE: u64 = 1;
/// See [`LX_FH_CGROUP`].
pub const LX_CG_REMOVE: u64 = 2;
/// [`LX_FH_CGROUP`]: the pool object number of the real tree's top (`/sys/fs/cgroup` of the
/// Linux root, made at boot). `LX_CG_MADE`/`LX_CG_REMOVE` name it in their buffer's first 8
/// bytes (little endian; the path follows), and the kernel refuses another (`EXDEV`).
pub const LX_CG_ROOT: u64 = 3;
// wave13 GSA end

// wave13 GKW begin: /proc magic links followed by lx-proc (docs/src/linux-server.md, "Magic
// links after wave 13")
/// A redirect target (not a service): lx-proc's answer for a call that follows a magic link
/// (`/proc/<pid>/fd/<n>`, `exe`, `cwd`, `root`, also with a path below them). The redirect's
/// object is [`lx_magic_obj`]`(kind, fd)`, its tail the offset in the call's path where the
/// part below the link starts. The kernel takes lx-proc's approval mark
/// ([`LX_PX_MAYFOLLOW`]) and sends the call on to the file service, starting at the object the
/// link names (in the target's mount namespace and root), or answers it from the object itself
/// when it has no node in the file system (a pipe, a memfd, a socket).
pub const LX_REDIR_MAGIC: SvcId = 0xFB;
/// [`LX_REDIR_MAGIC`] kinds: descriptor `fd/<n>`, `exe`, `cwd`, `root`.
pub const LX_MAGIC_FD: u64 = 1;
/// See [`LX_MAGIC_FD`].
pub const LX_MAGIC_EXE: u64 = 2;
/// See [`LX_MAGIC_FD`].
pub const LX_MAGIC_CWD: u64 = 3;
/// See [`LX_MAGIC_FD`].
pub const LX_MAGIC_ROOT: u64 = 4;
/// See [`LX_MAGIC_FD`]: `/proc/<pid>/mem` (opened through the kernel's mechanism).
pub const LX_MAGIC_MEM: u64 = 5;
/// See [`LX_MAGIC_FD`]: `/proc/<pid>/ns/<kind>` opened (`fd` = the index in
/// [`LX_PX_NS_NAMES`]): the kernel's namespace descriptor (for `setns`).
pub const LX_MAGIC_NS: u64 = 6;
/// [`lx_magic_obj`] flag: the caller's own process (`self`, `thread-self` or its own ID): no
/// rule to check, no approval mark; the file service answers such links itself when its walk
/// reaches them (no hop through lx-proc).
pub const LX_MAGIC_SELF: u64 = 0x80;
/// The object word of an [`LX_REDIR_MAGIC`] redirect.
pub const fn lx_magic_obj(kind: u64, fd: u64) -> u64 {
    kind | (fd & 0xFFFF_FFFF) << 8
}
/// `LX_INFO_PROCX` operation: may the caller follow magic link `arg` = [`lx_magic_obj`] of
/// process `pid` (the `ptrace` read rule, `PTRACE_MODE_READ_FSCREDS`, for every kind; the
/// descriptor must be open)? 0: yes, and the kernel keeps an approval mark for the caller's
/// thread that the next [`LX_REDIR_MAGIC`] redirect of its call takes.
pub const LX_PX_MAYFOLLOW: u64 = 13;
/// `LxCall::redir_obj` of a call the kernel sent on to the file service after an
/// [`LX_REDIR_MAGIC`] redirect: the walk starts at the call's `at_*` object, in the call's
/// namespace and root, and an empty path names that object itself.
pub const LX_VFS_MAGIC: u64 = 0x4D41_4749_4300;
/// `LxFhDesc::path_kind` of a handle installed for such a call: the shown path is the link
/// target's (kept by the kernel for the call) joined with `path`.
pub const LX_FHP_MAGIC: u32 = 3;
/// `SYS_LX_OBJ(LX_FH_RETEXT, req, text, len | svc << 32)` (the file service only): the rest of
/// request `req`'s path after symbolic links led its walk into a tree service `svc` serves
/// (`/dev/stdin` -> `/proc/self/fd/0`, `/etc/mtab` -> `../proc/self/mounts`). The kernel keeps
/// the text for the request's caller; the answer [`LX_REDIR_TEXT`] then sends the call on to
/// `svc` with that text as its path (tail 0) and the redirect's object.
pub const LX_FH_RETEXT: u64 = 85;
/// A redirect target (not a service): see [`LX_FH_RETEXT`].
pub const LX_REDIR_TEXT: SvcId = 0xFA;
/// `SYS_LX_OBJ(LX_FH_CWDPATH, req, buf, cap)` (the file service only): the shown path of
/// request `req`'s caller's working directory (as its root sees it) to `buf`; its length.
/// vfs-server makes the absolute paths of a mount call's relative arguments with it.
/// w26-k: `cap`'s high 32 bits nonzero (`fd + 1`): the path of the caller's descriptor `fd`
/// instead (`EBADF`: not a file of the pool); a mount on `/proc/self/fd/N` (runc) is there.
pub const LX_FH_CWDPATH: u64 = 86;
/// `LxCall::redir_obj` bit of a call the kernel sent to lx-proc because it is relative to a
/// working directory under `/proc` (lx-proc reads that path with `LX_PSNAP_IDENT` of
/// descriptor `AT_FDCWD`).
pub const LX_PROC_AT_CWD: u64 = 1 << 41;
/// `LX_OBJ_PSNAP` sub-op: makes the caller's working directory the `/proc` directory named
/// `LxSnapIo::name` (lx-proc checked it).
pub const LX_PSNAP_CHDIR: u64 = 4;
/// `LxSnapIo::flags` bits 28..31 of a snapshot opened for writing: the kernel's mechanism the
/// writes go to (by the snapshot's identity `[code, pid, tid, start]`, the pid as the opener
/// names it): `uid_map`, `gid_map`, `setgroups`, `oom_score_adj`, `max_user_namespaces`.
pub const LX_PSNAP_W_SHIFT: u32 = 28;
/// See [`LX_PSNAP_W_SHIFT`].
pub const LX_PSNAP_W_UIDMAP: u32 = 1;
/// See [`LX_PSNAP_W_SHIFT`].
pub const LX_PSNAP_W_GIDMAP: u32 = 2;
/// See [`LX_PSNAP_W_SHIFT`].
pub const LX_PSNAP_W_SETGROUPS: u32 = 3;
/// See [`LX_PSNAP_W_SHIFT`].
pub const LX_PSNAP_W_OOMADJ: u32 = 4;
/// See [`LX_PSNAP_W_SHIFT`].
pub const LX_PSNAP_W_MAXUSERNS: u32 = 5;
/// w25-s: `/proc/sys/kernel/hostname` (the writer's UTS namespace; `CAP_SYS_ADMIN`).
pub const LX_PSNAP_W_HOSTNAME: u32 = 6;
/// w25-s: `/proc/sys/kernel/domainname`.
pub const LX_PSNAP_W_DOMAINNAME: u32 = 7;
/// w26-k: `/proc/sys/net/ipv4/ip_forward` (the writer's network namespace, `CAP_NET_ADMIN`).
pub const LX_PSNAP_W_IPFWD: u32 = 8;
// wave13 GKW end

// wave13 G13C begin
/// `LX_INFO_PROCX` operation: process `pid`'s I/O counters for `/proc/<pid>/io` (the
/// `ptrace` read rule, as Linux): `out[0..7]` = rchar, wchar, syscr, syscw, read_bytes,
/// write_bytes, cancelled_write_bytes (`src/compat/linux/ioacct.rs`).
pub const LX_PX_IO: u64 = 14;
/// Test only (QEMU `opt/hydra/iommu=test`, driver argument `dma_test=1`): `[phys]`: the HDA
/// controller is made to read its command ring (CORB) from physical `phys`, a page it was
/// never given (the IOMMU must block it); the ring is put back after. Answer
/// [`MSG_SND_REPLY`] `[0]`.
pub const MSG_SND_DMA_TEST: u32 = 0x8006;
// wave13 G13C end

// wave14 GV begin
/// The virtio-gpu driver (`userland/drivers/virtio-gpu`, service `gpu_driver`): the
/// virtio 1.x graphics adapter (QEMU's `virtio-vga`, `virtio-vga-gl`). Its only client is
/// display-server, which keeps the DRM layer and the console logic and decides every
/// resource id; the driver keeps no state that display-server could not make again (after a
/// device reset or a restart of the driver it answers with a new generation, and
/// display-server creates its resources again). Every answer is [`MSG_GPU_REPLY`]
/// `[status (0 or a negative errno), a, b, generation]`.
pub const ENDPOINT_GPU_DEV: u32 = 0x33;
/// `[]`: answer `[0, flags, (preferred width << 32) | height, gen]`; flags: [`GPU_F_VIRGL`],
/// [`GPU_F_EDID`], the mode count in bits 8..15, the capability-set count (3D) in bits 16..23.
pub const MSG_GPU_INFO: u32 = 0xB001;
/// `[i]`: mode `i` (0 is the preferred one): answer `[0, (width << 32) | height, refresh mHz, gen]`.
pub const MSG_GPU_MODE: u32 = 0xB002;
/// `[offset]`: 16 bytes of the EDID at `offset`: answer `[0, total length, bytes 0..8, bytes 8..16]`
/// (the generation is not in this answer).
pub const MSG_GPU_EDID: u32 = 0xB003;
/// `[size]`: new buffer memory the device can reach (contiguous DMA memory in the driver's
/// IOMMU domain), shared with the caller: answer `[0, caller's handle, device address, gen]`.
pub const MSG_GPU_ALLOC: u32 = 0xB004;
/// `[res, (width << 32) | height, format, device address]`: a 2D host resource of the
/// virtio format (`VIRTIO_GPU_FORMAT_*`) whose backing is `width * 4 * height` bytes at the
/// device address. Answer `[0, 0, 0, gen]`.
pub const MSG_GPU_RES_CREATE: u32 = 0xB005;
/// `[res]`: the resource goes (its backing detached first).
pub const MSG_GPU_RES_DESTROY: u32 = 0xB006;
/// `[res, (x << 32) | y, (width << 32) | height, damage]`: scanout 0 shows the `width` x
/// `height` rectangle of resource `res` at (`x`, `y`) (0: blank); the damaged part, in
/// screen coordinates packed as four 16-bit fields x0 | y0 << 16 | x1 << 32 | y1 << 48, is
/// transferred to the host and flushed. Answered when the host has done it.
pub const MSG_GPU_PRESENT: u32 = 0xB007;
/// `[res, (x << 32) | y (signed), (hot_x << 32) | hot_y, flags]`: the cursor (64x64 resource
/// `res`, 0 hides it) at (x, y); flags bit 0: the image changed (transferred, then shown).
pub const MSG_GPU_CURSOR: u32 = 0xB008;
/// `[]`: resets the device (its VGA side shows the console again); the next call starts it
/// again with a new generation.
pub const MSG_GPU_RESET: u32 = 0xB009;
/// 3D (virgl): the driver's staging memory (1 MiB of DMA memory shared with display-server,
/// made once): answers `[0, handle, device address, generation]`.
pub const MSG_GPU_STAGING: u32 = 0xB00A;
/// 3D: runs the control command display-server built in the staging memory at
/// `[offset, length, answer offset, answer length]` (contexts, 3D resources, their
/// backing, transfers, submissions, capability sets only; fenced commands are answered when
/// the host is done): `[errno, answer type]`.
pub const MSG_GPU_CMD: u32 = 0xB00B;
/// The answer to every `MSG_GPU_*`.
pub const MSG_GPU_REPLY: u32 = 0xB0FF;
/// [`MSG_GPU_INFO`] flag: the host renders 3D (virgl).
pub const GPU_F_VIRGL: u64 = 1;
/// [`MSG_GPU_INFO`] flag: the display has an EDID.
pub const GPU_F_EDID: u64 = 2;
// wave14 GV end
// wave14 GI begin
/// [`MSG_GPU_INFO`] flag (wave 14, the Intel display): the device does not see the CPU's
/// caches. The client flushes them (`clflush`) for the damaged part of the picture before
/// [`MSG_GPU_PRESENT`] and for the cursor's 64 rows before a [`MSG_GPU_CURSOR`] with a
/// changed image. (The client has the mapping and the damage; a restarted driver has
/// neither.)
pub const GPU_F_CPU_FLUSH: u64 = 4;
/// `SYS_LX_MEM` op (wave 14, the Intel display driver's guard: no IOMMU domain checks its
/// scanout addresses): `(peer endpoint, address, length)`: 0 when service `peer` holds a
/// DMA object whose physical range contains `[address, address + length)`, else `-ENOENT`
/// (`-EINVAL` for an empty or wrapping range). Only the answer, no access.
pub const LX_MEM_DMA_HELD: u64 = 11;
// wave14 GI end
// wave14 GR begin
/// [`MSG_GPU_INFO`] flag (wave 14, Intel rendering): the driver runs the render engine for
/// the i915 render node (`MSG_GPU_I915_*`); bits 32..47 of the flags carry the PCI device
/// id, bits 48..55 the revision.
pub const GPU_F_I915: u64 = 8;
/// [`MSG_GPU_RES_CREATE`] format flag (the Intel display, with the render engine): the
/// buffer is X-tiled (crocus's scanout buffers); its start is page aligned and its pitch a
/// multiple of 512 bytes.
pub const GPU_RES_X_TILED: u32 = 1 << 8;
/// `[0, vm]`: a new address space, answer `[vm]`; `[1, vm]`: address space `vm` goes (its
/// contexts first).
pub const MSG_GPU_I915_VM: u32 = 0xB080;
/// `[0, vm]`: a new hardware context in `vm`, answer `[ctx]`; `[1, ctx]`: it goes;
/// `[2, ctx]`: its resets, answer `[hangs it caused, resets it saw]`; w31-g: `[3, ctx, run,
/// class]`: its scheduling class (> 0 the compositor's, first; < 0 last).
pub const MSG_GPU_I915_CTX: u32 = 0xB081;
/// `[vm | flags << 32, va, dev, len]`: maps `len` bytes of DMA memory display-server holds
/// at device address `dev` at `va` (flags bit 0: cached in the LLC); flags bit 1: unmaps
/// the mapping at `va` instead (its batches must have finished).
pub const MSG_GPU_I915_MAP: u32 = 0xB082;
/// `[ctx, dwords, run, deps]`: checks and queues the batch of `dwords` commands at the start
/// of the staging memory ([`MSG_GPU_STAGING`]) in `ctx`; answer `[ticket]` (`-EACCES`:
/// refused by the checker, `-EIO`: the context is banned after a hang). w31-g: `deps`
/// tickets follow the dwords: batches of other contexts that must reach the ring first (the
/// driver's scheduler picks contexts by class and in turn).
pub const MSG_GPU_I915_EXEC: u32 = 0xB083;
/// `[ticket, ms]`: waits up to `ms` for `ticket` (`-ETIME` when it is not done).
pub const MSG_GPU_I915_WAIT: u32 = 0xB084;
/// `[]`: the render engine's status page, shared read-only: answer `[handle, byte offset of
/// the finished sequence number | byte offset of the ticket slots << 16]` (w31-g: 256
/// quadwords; ticket `t` is finished when slot `t % 256` holds `t` or a later one).
pub const MSG_GPU_I915_HWS: u32 = 0xB085;
/// `[]`: the render engine's timestamp register (64 bits), answer `[value]`.
pub const MSG_GPU_I915_TIMESTAMP: u32 = 0xB086;
// w31-g begin
/// `[]` (the kernel, at boot): the render engine's state, answer `[bits, failed]`: bit 0 the
/// engine is up, bit 1 the start is decided (the check ran, `renderquick`:
/// `selftest::run_quick`, or the engine did not come up), bit 2 the check passed; `failed`: its failed tests. The kernel's GPU-compositing gate asks it.
pub const MSG_GPU_I915_STATE: u32 = 0xB087;
/// [`MSG_GPU_I915_STATE`]: the render engine is up.
pub const GPU_I915_UP: u64 = 1;
/// [`MSG_GPU_I915_STATE`]: the start is decided (checked, or no engine).
pub const GPU_I915_CHECKED: u64 = 2;
/// [`MSG_GPU_I915_STATE`]: the start's check passed.
pub const GPU_I915_PASSED: u64 = 4;
// w31-g end
// wave14 GR end
