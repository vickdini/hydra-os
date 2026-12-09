//! # Mach messages: the layouts (wave 15 stage 2 step 2, Group O; wave15 GO)
//!
//! Pure code (no kernel state), shared by the kernel's trap layer (`mach_traps.rs`), the
//! mach-server (`userland/drivers/mach-server`, compiled from this file with `#[path]`) and
//! the host tests (`tests/host-w15-o`): the message header, the body and its descriptors in
//! the 64-bit user layout (`mach_msg_*_descriptor64_t`), the receive trailer, and the
//! constants (`osfmk/mach/message.h`, `port.h`, `kern_return.h`, `notify.h`).
//!
//! Every length and count is checked against the message before it is used: a message is
//! at most [`MSG_MAX`] bytes, carries at most [`DESC_MAX`] descriptors, an out-of-line region
//! is at most [`OOL_MAX`] bytes, all of a message's regions together at most
//! [`OOL_TOTAL_MAX`], and an out-of-line port array at most [`OOL_PORTS_MAX`] names.

use alloc::vec::Vec;

// ----------------------------------------------------------------------
// Constants
// ----------------------------------------------------------------------

/// `MACH_SEND_MSG`.
pub const SEND_MSG: u64 = 0x1;
/// `MACH_RCV_MSG`.
pub const RCV_MSG: u64 = 0x2;
/// `MACH_RCV_LARGE`: a message too large stays queued.
pub const RCV_LARGE: u64 = 0x4;
/// `MACH_SEND_TIMEOUT`.
pub const SEND_TIMEOUT: u64 = 0x10;
/// `MACH_SEND_INTERRUPT`.
pub const SEND_INTERRUPT: u64 = 0x40;
/// `MACH_RCV_TIMEOUT`.
pub const RCV_TIMEOUT: u64 = 0x100;
/// `MACH_RCV_INTERRUPT`.
pub const RCV_INTERRUPT: u64 = 0x400;

/// `MACH_MSG_TYPE_MOVE_RECEIVE`.
pub const MOVE_RECEIVE: u8 = 16;
/// `MACH_MSG_TYPE_MOVE_SEND` (also `MACH_MSG_TYPE_PORT_SEND`, as received).
pub const MOVE_SEND: u8 = 17;
/// `MACH_MSG_TYPE_MOVE_SEND_ONCE` (also `MACH_MSG_TYPE_PORT_SEND_ONCE`).
pub const MOVE_SEND_ONCE: u8 = 18;
/// `MACH_MSG_TYPE_COPY_SEND`.
pub const COPY_SEND: u8 = 19;
/// `MACH_MSG_TYPE_MAKE_SEND`.
pub const MAKE_SEND: u8 = 20;
/// `MACH_MSG_TYPE_MAKE_SEND_ONCE`.
pub const MAKE_SEND_ONCE: u8 = 21;
/// `MACH_MSG_TYPE_PORT_RECEIVE` (as received).
pub const PORT_RECEIVE: u8 = 16;

/// `MACH_MSG_PORT_DESCRIPTOR`.
pub const D_PORT: u8 = 0;
/// `MACH_MSG_OOL_DESCRIPTOR`.
pub const D_OOL: u8 = 1;
/// `MACH_MSG_OOL_PORTS_DESCRIPTOR`.
pub const D_OOL_PORTS: u8 = 2;
/// `MACH_MSG_OOL_VOLATILE_DESCRIPTOR`.
pub const D_OOL_VOLATILE: u8 = 3;
/// `MACH_MSG_GUARDED_PORT_DESCRIPTOR`.
pub const D_GUARDED: u8 = 4;

/// `MACH_MSGH_BITS_COMPLEX`.
pub const BITS_COMPLEX: u32 = 0x8000_0000;

/// The largest message (header, body and inline data) the mach-server takes.
pub const MSG_MAX: usize = 64 * 1024;
/// The most descriptors in one message.
pub const DESC_MAX: usize = 256;
/// The largest out-of-line region.
pub const OOL_MAX: u64 = 16 << 20;
/// All out-of-line regions of one message together.
pub const OOL_TOTAL_MAX: u64 = 32 << 20;
/// The most names in one out-of-line port array.
pub const OOL_PORTS_MAX: u32 = 4096;

/// `MACH_PORT_RIGHT_SEND`.
pub const RIGHT_SEND: u32 = 0;
/// `MACH_PORT_RIGHT_RECEIVE`.
pub const RIGHT_RECEIVE: u32 = 1;
/// `MACH_PORT_RIGHT_SEND_ONCE`.
pub const RIGHT_SEND_ONCE: u32 = 2;
/// `MACH_PORT_RIGHT_PORT_SET`.
pub const RIGHT_PORT_SET: u32 = 3;
/// `MACH_PORT_RIGHT_DEAD_NAME`.
pub const RIGHT_DEAD_NAME: u32 = 4;

/// `MACH_PORT_TYPE(right)`.
pub const fn port_type(right: u32) -> u32 {
    1 << (right + 16)
}
/// `MACH_PORT_TYPE_DNREQUEST`.
pub const TYPE_DNREQUEST: u32 = 0x8000_0000;

/// `MACH_NOTIFY_PORT_DELETED`.
pub const NOTIFY_PORT_DELETED: i32 = 65;
/// `MACH_NOTIFY_PORT_DESTROYED`.
pub const NOTIFY_PORT_DESTROYED: i32 = 69;
/// `MACH_NOTIFY_NO_SENDERS`.
pub const NOTIFY_NO_SENDERS: i32 = 70;
/// `MACH_NOTIFY_SEND_ONCE`.
pub const NOTIFY_SEND_ONCE: i32 = 71;
/// `MACH_NOTIFY_DEAD_NAME`.
pub const NOTIFY_DEAD_NAME: i32 = 72;

/// kern_return_t values.
pub mod kr {
    #![allow(missing_docs)]
    pub const SUCCESS: i64 = 0;
    pub const INVALID_ADDRESS: i64 = 1;
    pub const NO_SPACE: i64 = 3;
    pub const INVALID_ARGUMENT: i64 = 4;
    pub const FAILURE: i64 = 5;
    pub const RESOURCE_SHORTAGE: i64 = 6;
    pub const NOT_RECEIVER: i64 = 7;
    pub const ALREADY_IN_SET: i64 = 11;
    pub const NOT_IN_SET: i64 = 12;
    pub const NAME_EXISTS: i64 = 13;
    pub const ABORTED: i64 = 14;
    pub const INVALID_NAME: i64 = 15;
    pub const INVALID_TASK: i64 = 16;
    pub const INVALID_RIGHT: i64 = 17;
    pub const INVALID_VALUE: i64 = 18;
    pub const UREFS_OVERFLOW: i64 = 19;
    pub const INVALID_CAPABILITY: i64 = 20;
    pub const RIGHT_EXISTS: i64 = 21;
    pub const TERMINATED: i64 = 37;
    pub const NOT_SUPPORTED: i64 = 46;
    pub const NOT_WAITING: i64 = 48;
    pub const OPERATION_TIMED_OUT: i64 = 49;
    pub const SEND_INVALID_DATA: i64 = 0x1000_0002;
    pub const SEND_INVALID_DEST: i64 = 0x1000_0003;
    pub const SEND_TIMED_OUT: i64 = 0x1000_0004;
    pub const SEND_INTERRUPTED: i64 = 0x1000_0007;
    pub const SEND_MSG_TOO_SMALL: i64 = 0x1000_0008;
    pub const SEND_INVALID_REPLY: i64 = 0x1000_0009;
    pub const SEND_INVALID_RIGHT: i64 = 0x1000_000A;
    pub const SEND_INVALID_MEMORY: i64 = 0x1000_000C;
    pub const SEND_NO_BUFFER: i64 = 0x1000_000D;
    pub const SEND_TOO_LARGE: i64 = 0x1000_000E;
    pub const SEND_INVALID_TYPE: i64 = 0x1000_000F;
    pub const SEND_INVALID_HEADER: i64 = 0x1000_0010;
    pub const RCV_INVALID_NAME: i64 = 0x1000_4002;
    pub const RCV_TIMED_OUT: i64 = 0x1000_4003;
    pub const RCV_TOO_LARGE: i64 = 0x1000_4004;
    pub const RCV_INTERRUPTED: i64 = 0x1000_4005;
    pub const RCV_PORT_CHANGED: i64 = 0x1000_4006;
    pub const RCV_INVALID_DATA: i64 = 0x1000_4008;
    pub const RCV_PORT_DIED: i64 = 0x1000_4009;
    pub const RCV_IN_SET: i64 = 0x1000_400A;
    pub const RCV_INVALID_TRAILER: i64 = 0x1000_400F;
    pub const MIG_BAD_ID: i64 = -303;
}

/// Positive answers of the mach-server's `mach_msg` that tell the kernel's trap layer what
/// to do next (never seen by a program): see `mach_traps.rs`.
pub mod next {
    /// The receive must be made again: a message is set aside for this thread.
    pub const RCV_READY: i64 = 0x7E00_0000_0000_0001;
    /// The send part is done (it had to wait for room); the receive part comes next.
    pub const SEND_DONE: i64 = 0x7E00_0000_0000_0002;
    /// Bits of "map `n` pages for the out-of-line regions, then call
    /// `LX_MACH_MSG_OOL`" (`STAGE | n`).
    pub const STAGE: i64 = 0x7F00_0000_0000_0000;
    /// The page count's mask in a [`STAGE`] answer.
    pub const STAGE_PAGES: i64 = 0x00FF_FFFF;
}

/// The NDR record of a little-endian machine (`NDR_record`).
pub const NDR: [u8; 8] = [0, 0, 0, 0, 1, 0, 0, 0];

// ----------------------------------------------------------------------
// Header
// ----------------------------------------------------------------------

/// A message header (`mach_msg_header_t`, 24 bytes).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Header {
    /// `msgh_bits`.
    pub bits: u32,
    /// `msgh_size`.
    pub size: u32,
    /// `msgh_remote_port` (the destination when sending).
    pub remote: u32,
    /// `msgh_local_port` (the reply port when sending).
    pub local: u32,
    /// `msgh_voucher_port`.
    pub voucher: u32,
    /// `msgh_id`.
    pub id: i32,
}

/// The header's size.
pub const HEADER: usize = 24;

fn u32_at(b: &[u8], o: usize) -> Option<u32> {
    Some(u32::from_le_bytes(b.get(o..o.checked_add(4)?)?.try_into().ok()?))
}

fn u64_at(b: &[u8], o: usize) -> Option<u64> {
    Some(u64::from_le_bytes(b.get(o..o.checked_add(8)?)?.try_into().ok()?))
}

impl Header {
    /// Reads a header.
    pub fn parse(b: &[u8]) -> Option<Self> {
        Some(Header { bits: u32_at(b, 0)?, size: u32_at(b, 4)?, remote: u32_at(b, 8)?, local: u32_at(b, 12)?, voucher: u32_at(b, 16)?, id: u32_at(b, 20)? as i32 })
    }

    /// Writes a header.
    pub fn bytes(&self) -> [u8; HEADER] {
        let mut b = [0u8; HEADER];
        for (i, v) in [self.bits, self.size, self.remote, self.local, self.voucher, self.id as u32].iter().enumerate() {
            b[i * 4..i * 4 + 4].copy_from_slice(&v.to_le_bytes());
        }
        b
    }

    /// The remote (destination) disposition.
    pub fn remote_disp(&self) -> u8 {
        (self.bits & 0x1F) as u8
    }

    /// The local (reply) disposition.
    pub fn local_disp(&self) -> u8 {
        ((self.bits >> 8) & 0x1F) as u8
    }

    /// The voucher disposition.
    pub fn voucher_disp(&self) -> u8 {
        ((self.bits >> 16) & 0x1F) as u8
    }

    /// `MACH_MSGH_BITS_COMPLEX`.
    pub fn complex(&self) -> bool {
        self.bits & BITS_COMPLEX != 0
    }
}

/// `MACH_MSGH_BITS(remote, local)` plus the complex bit.
pub fn bits(remote: u8, local: u8, complex: bool) -> u32 {
    (remote as u32 & 0x1F) | (local as u32 & 0x1F) << 8 | if complex { BITS_COMPLEX } else { 0 }
}

/// What the receiver's header says a right of disposition `d` became
/// (`ipc_object_copyin_type`): send for the send kinds, send-once for the send-once kinds,
/// receive for a moved receive right; 0 for none.
pub fn received_type(d: u8) -> u8 {
    match d {
        MOVE_RECEIVE => PORT_RECEIVE,
        MOVE_SEND | COPY_SEND | MAKE_SEND => MOVE_SEND,
        MOVE_SEND_ONCE | MAKE_SEND_ONCE => MOVE_SEND_ONCE,
        _ => 0,
    }
}

/// Whether `d` is a disposition a sender may use for a port (header or descriptor).
pub fn valid_disp(d: u8) -> bool {
    matches!(d, MOVE_RECEIVE | MOVE_SEND | MOVE_SEND_ONCE | COPY_SEND | MAKE_SEND | MAKE_SEND_ONCE)
}

/// Whether `d` sends something a message to a port can go to (a send or send-once right).
pub fn dest_disp(d: u8) -> bool {
    matches!(d, MOVE_SEND | MOVE_SEND_ONCE | COPY_SEND | MAKE_SEND | MAKE_SEND_ONCE)
}

// ----------------------------------------------------------------------
// Body and descriptors (64-bit user layout)
// ----------------------------------------------------------------------

/// One descriptor as the sender wrote it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Desc {
    /// `mach_msg_port_descriptor_t` (12 bytes): a right.
    Port {
        /// The name in the sender's space.
        name: u32,
        /// Its disposition.
        disp: u8,
    },
    /// `mach_msg_ool_descriptor64_t` (16 bytes): memory.
    Ool {
        /// Its address in the sender.
        addr: u64,
        /// Its size.
        size: u32,
        /// `deallocate`: the sender's region goes after the send.
        dealloc: bool,
        /// `copy` (`MACH_MSG_PHYSICAL_COPY` 0, `VIRTUAL_COPY` 1, ...).
        copy: u8,
        /// Volatile (`MACH_MSG_OOL_VOLATILE_DESCRIPTOR`).
        volatile: bool,
    },
    /// `mach_msg_ool_ports_descriptor64_t` (16 bytes): an array of rights.
    OolPorts {
        /// The array's address in the sender.
        addr: u64,
        /// Its names.
        count: u32,
        /// One disposition for all.
        disp: u8,
        /// `deallocate`: the sender's array goes after the send.
        dealloc: bool,
        /// `copy`.
        copy: u8,
    },
    /// `mach_msg_guarded_port_descriptor64_t` (16 bytes): a right with a guard.
    Guarded {
        /// The name in the sender's space.
        name: u32,
        /// Its disposition.
        disp: u8,
        /// `flags`.
        flags: u16,
        /// `context`.
        context: u64,
    },
}

impl Desc {
    /// Its size in the 64-bit user layout.
    pub fn size(&self) -> usize {
        match self {
            Desc::Port { .. } => 12,
            _ => 16,
        }
    }

    /// Writes it (the receiver's form: names and addresses in the receiver).
    pub fn bytes(&self) -> Vec<u8> {
        let mut b = Vec::with_capacity(16);
        match *self {
            Desc::Port { name, disp } => {
                b.extend_from_slice(&name.to_le_bytes());
                b.extend_from_slice(&0u32.to_le_bytes());
                b.extend_from_slice(&0u16.to_le_bytes());
                b.push(disp);
                b.push(D_PORT);
            }
            Desc::Ool { addr, size, dealloc, copy, volatile } => {
                b.extend_from_slice(&addr.to_le_bytes());
                b.push(dealloc as u8);
                b.push(copy);
                b.push(0);
                b.push(if volatile { D_OOL_VOLATILE } else { D_OOL });
                b.extend_from_slice(&size.to_le_bytes());
            }
            Desc::OolPorts { addr, count, disp, dealloc, copy } => {
                b.extend_from_slice(&addr.to_le_bytes());
                b.push(dealloc as u8);
                b.push(copy);
                b.push(disp);
                b.push(D_OOL_PORTS);
                b.extend_from_slice(&count.to_le_bytes());
            }
            Desc::Guarded { name, disp, flags, context } => {
                b.extend_from_slice(&context.to_le_bytes());
                b.extend_from_slice(&flags.to_le_bytes());
                b.push(disp);
                b.push(D_GUARDED);
                b.extend_from_slice(&name.to_le_bytes());
            }
        }
        b
    }
}

/// Reads descriptor `i`'s fields at offset `o` of `b` (the type is always the byte at `o + 11`).
fn parse_desc(b: &[u8], o: usize) -> Result<Desc, i64> {
    let ty = *b.get(o + 11).ok_or(kr::SEND_MSG_TOO_SMALL)?;
    let need = if ty == D_PORT { 12 } else { 16 };
    if o + need > b.len() {
        return Err(kr::SEND_MSG_TOO_SMALL);
    }
    Ok(match ty {
        D_PORT => {
            let disp = b[o + 10];
            Desc::Port { name: u32_at(b, o).unwrap(), disp }
        }
        D_OOL | D_OOL_VOLATILE => {
            let size = u32_at(b, o + 12).unwrap();
            if size as u64 > OOL_MAX {
                return Err(kr::SEND_TOO_LARGE);
            }
            Desc::Ool { addr: u64_at(b, o).unwrap(), size, dealloc: b[o + 8] != 0, copy: b[o + 9], volatile: ty == D_OOL_VOLATILE }
        }
        D_OOL_PORTS => {
            let count = u32_at(b, o + 12).unwrap();
            if count > OOL_PORTS_MAX {
                return Err(kr::SEND_TOO_LARGE);
            }
            Desc::OolPorts { addr: u64_at(b, o).unwrap(), count, disp: b[o + 10], dealloc: b[o + 8] != 0, copy: b[o + 9] }
        }
        D_GUARDED => Desc::Guarded { name: u32_at(b, o + 12).unwrap(), disp: b[o + 10], flags: u16::from_le_bytes([b[o + 8], b[o + 9]]), context: u64_at(b, o).unwrap() },
        _ => return Err(kr::SEND_INVALID_TYPE),
    })
}

/// A sent message's body split up: its descriptors and the inline data after them.
#[derive(Clone, Debug, PartialEq, Eq, Default)]
pub struct Body {
    /// The descriptors (none for a simple message).
    pub descs: Vec<Desc>,
    /// The bytes after the descriptors (after the header for a simple message).
    pub inline: Vec<u8>,
}

/// Splits the message `msg` (header included, `msg.len()` = the send size) into its header
/// and body. The send size must hold the header, be a multiple of 4 and at most
/// [`MSG_MAX`]; a complex message's descriptor count and descriptors must fit in it, and its
/// out-of-line regions together stay within [`OOL_TOTAL_MAX`].
pub fn parse(msg: &[u8]) -> Result<(Header, Body), i64> {
    if msg.len() < HEADER || msg.len() % 4 != 0 {
        return Err(kr::SEND_MSG_TOO_SMALL);
    }
    if msg.len() > MSG_MAX {
        return Err(kr::SEND_TOO_LARGE);
    }
    let h = Header::parse(msg).ok_or(kr::SEND_INVALID_HEADER)?;
    if !h.complex() {
        return Ok((h, Body { descs: Vec::new(), inline: msg[HEADER..].to_vec() }));
    }
    let count = u32_at(msg, HEADER).ok_or(kr::SEND_MSG_TOO_SMALL)? as usize;
    if count > DESC_MAX {
        return Err(kr::SEND_TOO_LARGE);
    }
    let mut o = HEADER + 4;
    let mut descs = Vec::with_capacity(count);
    let mut ool = 0u64;
    for _ in 0..count {
        let d = parse_desc(msg, o)?;
        match d {
            Desc::Ool { size, .. } => ool += size as u64,
            Desc::OolPorts { count, .. } => ool += count as u64 * 4,
            Desc::Port { disp, .. } | Desc::Guarded { disp, .. } if !valid_disp(disp) && disp != 0 => return Err(kr::SEND_INVALID_TYPE),
            _ => {}
        }
        if let Desc::OolPorts { disp, .. } = d {
            if !valid_disp(disp) {
                return Err(kr::SEND_INVALID_TYPE);
            }
        }
        if ool > OOL_TOTAL_MAX {
            return Err(kr::SEND_TOO_LARGE);
        }
        o += d.size();
        descs.push(d);
    }
    Ok((h, Body { descs, inline: msg[o..].to_vec() }))
}

/// The pages a receiver needs for out-of-line regions of sizes `sizes` (each region starts
/// on a page of its own), and each region's offset in that span.
pub fn ool_layout(sizes: &[u64]) -> (u64, Vec<u64>) {
    let mut off = 0u64;
    let mut offs = Vec::with_capacity(sizes.len());
    for &s in sizes {
        offs.push(off);
        off += s.div_ceil(4096) * 4096;
    }
    (off / 4096, offs)
}

// ----------------------------------------------------------------------
// The receive trailer
// ----------------------------------------------------------------------

/// The trailer elements a receiver asked for (`MACH_RCV_TRAILER_ELEMENTS`, option bits
/// 24-27) as a size (`REQUESTED_TRAILER_SIZE`): null 8, seqno 12, sender 20, audit 52,
/// context 60, the rest (av, labels) 68.
pub fn trailer_size(option: u64) -> usize {
    match (option >> 24) & 0xF {
        0 => 8,
        1 => 12,
        2 => 20,
        3 => 52,
        4 => 60,
        _ => 68,
    }
}

/// Whether the option asks for a trailer format other than 0 (`MACH_RCV_TRAILER_TYPE`).
pub fn trailer_type_ok(option: u64) -> bool {
    (option >> 28) & 0xF == 0
}

/// Who sent a message, for the trailer (`audit_token_t`: auid, euid, egid, ruid, rgid, pid,
/// asid, pidversion; the security token: euid, egid).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SenderIds {
    /// Real user.
    pub uid: u32,
    /// Effective user.
    pub euid: u32,
    /// Real group.
    pub gid: u32,
    /// Effective group.
    pub egid: u32,
    /// Process id.
    pub pid: u32,
}

/// The trailer of `size` bytes ([`trailer_size`]): format 0, the size, the sequence number,
/// the sender's ids and the port's context. The first eight bytes are always there.
pub fn trailer(size: usize, seqno: u32, s: &SenderIds, context: u64) -> Vec<u8> {
    let mut t = alloc::vec![0u8; 68];
    t[4..8].copy_from_slice(&(size as u32).to_le_bytes());
    t[8..12].copy_from_slice(&seqno.to_le_bytes());
    t[12..16].copy_from_slice(&s.euid.to_le_bytes());
    t[16..20].copy_from_slice(&s.egid.to_le_bytes());
    let audit = [s.euid, s.euid, s.egid, s.uid, s.gid, s.pid, 0, 0];
    for (i, v) in audit.iter().enumerate() {
        t[20 + i * 4..24 + i * 4].copy_from_slice(&v.to_le_bytes());
    }
    t[52..60].copy_from_slice(&context.to_le_bytes());
    t.truncate(size.clamp(8, 68));
    t
}

// ----------------------------------------------------------------------
// Port names
// ----------------------------------------------------------------------

/// The task's own port name in every space (`mach_task_self()`).
pub const TASK_SELF: u32 = 0x103;
/// The host port's name.
pub const HOST_SELF: u32 = 0x203;
/// The system clock's name.
pub const CLOCK_SYSTEM: u32 = 0x303;
/// The calendar clock's name.
pub const CLOCK_CALENDAR: u32 = 0x403;

/// Whether `name` is one of the kernel objects every space names the same way: the task,
/// the host, the two clocks, a thread (`tid << 8 | 7`). The mach-server never hands out
/// such a name (its names end in `0x0B`).
pub fn reserved_name(name: u32) -> bool {
    matches!(name, TASK_SELF | HOST_SELF | CLOCK_SYSTEM | CLOCK_CALENDAR) || (name & 0xFF == 0x07 && name >> 8 != 0)
}

/// The MIG requests on the task port that the mach-server serves (port rights, special
/// ports, semaphores): the rest of the kernel objects' requests are the kernel's.
pub fn server_task_request(id: i32) -> bool {
    (3200..=3299).contains(&id) || matches!(id, 3409 | 3410 | 3418 | 3419)
}
