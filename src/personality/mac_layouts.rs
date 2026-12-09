//! # The macOS personality, stage 2: pure layouts of the threading, kqueue and process calls
//! (wave 15, Group N; wave15 GN)
//!
//! Everything here is plain data and logic (no kernel state), so `tests/host-w15-n` compiles
//! the file as it is:
//!
//! - **libpthread's registration** (`bsdthread_register`'s `struct _pthread_registration_data`,
//!   [`parse_registration`], [`registration_reply`]) and the checks of `bsdthread_create`'s
//!   arguments ([`thread_start`]): the registers a new thread starts with, as XNU's
//!   `_bsdthread_create` sets them (`libpthread/kern/kern_support.c`);
//! - **the three kevent layouts** (`struct kevent` 32 bytes, `kevent64_s` 48, `kevent_qos_s`
//!   72) to and from FreeBSD's 64-byte `struct kevent`, which the shared kqueue core
//!   (`fbsd_kq.rs`) takes ([`mac_to_fbsd`], [`fbsd_to_mac`]): filters, flags and the timer and
//!   process filter flags differ;
//! - **`proc_info`**'s records (`struct proc_bsdinfo`, `proc_bsdshortinfo`, `proc_taskinfo`).

use alloc::vec::Vec;

// ----------------------------------------------------------------------
// libpthread: bsdthread_register / bsdthread_create
// ----------------------------------------------------------------------

/// `sizeof(struct _pthread_registration_data)` (packed): version, dispatch_queue_offset,
/// main_qos (8 each), tsd_offset, return_to_kernel_offset, mach_thread_self_offset (4 each),
/// stack_addr_hint (8), mutex_default_policy, joinable_offset_bits (4 each).
pub const REG_DATA_LEN: usize = 52;
/// XNU's `MAX_PTHREAD_SIZE` (64 KiB).
pub const MAX_PTHREAD_SIZE: i64 = 64 * 1024;
/// `_PTHREAD_REG_DEFAULT_USE_ULOCK`: libpthread's mutexes (and the condition variables used
/// with them) take `ulock_wait`/`ulock_wake`, not the psynch calls.
pub const REG_DEFAULT_USE_ULOCK: u32 = 0x100;

/// What a process registered (XNU keeps it in the proc: `p_threadstart`, `p_wqthread`, ...).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Registration {
    /// libpthread's `thread_start`: where `bsdthread_create`'s threads begin.
    pub threadstart: u64,
    /// libpthread's `start_wqthread`: where workqueue threads begin.
    pub wqthread: u64,
    /// `PTHREAD_SIZE`.
    pub pthsize: u32,
    /// `offsetof(struct pthread_s, tsd)`: a new thread's `%gs` base is `pthread + tsd_offset`.
    pub tsd_offset: u32,
    /// The TSD slot that holds the thread's own port (`__TSD_MACH_THREAD_SELF`).
    pub mach_thread_self_offset: u32,
    /// The TSD slot of libdispatch's queue key.
    pub dispatch_queue_offset: u64,
}

/// `bsdthread_register(threadstart, wqthread, pthsize, data, data_size, dispatchqueue_offset)`:
/// checks the arguments as XNU's `_bsdthread_register` does, plus (Hydra) that both entry
/// points are user addresses below `user_end` (a thread starts there by `iretq`). `data` is the
/// first `min(data_size, REG_DATA_LEN)` bytes of the caller's structure (empty when `data_size`
/// is 0, the old interface). Errors are negative Linux errno values.
pub fn parse_registration(threadstart: u64, wqthread: u64, pthsize: u64, data: &[u8], data_size: u64, dq_offset: u64, user_end: u64) -> Result<Registration, i64> {
    const EINVAL: i64 = -22;
    let pthsize = pthsize as i32 as i64;
    if !(0..=MAX_PTHREAD_SIZE).contains(&pthsize) {
        return Err(EINVAL);
    }
    if threadstart == 0 || threadstart >= user_end || wqthread >= user_end {
        return Err(EINVAL);
    }
    let mut r = Registration { threadstart, wqthread, pthsize: pthsize as u32, ..Default::default() };
    let (mut tsd, mut dq, mut mts) = (0u32, dq_offset, 0u32);
    if data_size != 0 {
        if data_size < 8 || data.len() < 8 {
            return Err(EINVAL);
        }
        let version = u64::from_le_bytes(data[0..8].try_into().unwrap());
        if version != data_size {
            return Err(EINVAL);
        }
        let mut d = [0u8; REG_DATA_LEN];
        let n = data.len().min(REG_DATA_LEN);
        d[..n].copy_from_slice(&data[..n]);
        dq = u64::from_le_bytes(d[8..16].try_into().unwrap());
        tsd = u32::from_le_bytes(d[24..28].try_into().unwrap());
        mts = u32::from_le_bytes(d[32..36].try_into().unwrap());
    }
    // XNU: the TSD must lie inside the pthread structure, the slots inside the TSD's room
    let max_tsd = if r.pthsize >= 8 && tsd <= r.pthsize - 8 {
        r.pthsize - tsd - 8
    } else {
        tsd = 0;
        0
    };
    if dq > max_tsd as u64 {
        dq = 0;
    }
    if mts > max_tsd {
        mts = 0;
    }
    r.tsd_offset = tsd;
    r.dispatch_queue_offset = dq;
    r.mach_thread_self_offset = mts;
    Ok(r)
}

/// The bytes `bsdthread_register` writes back over the caller's structure (`len` of them, as
/// it read): version, `main_qos` (unspecified), `stack_addr_hint`, `mutex_default_policy`
/// (ulock mutexes, [`REG_DEFAULT_USE_ULOCK`]); the copy-in fields as given.
pub fn registration_reply(data: &[u8], stack_hint: u64) -> Vec<u8> {
    let mut d = [0u8; REG_DATA_LEN];
    let n = data.len().min(REG_DATA_LEN);
    d[..n].copy_from_slice(&data[..n]);
    d[0..8].copy_from_slice(&(REG_DATA_LEN as u64).to_le_bytes());
    d[16..24].copy_from_slice(&0u64.to_le_bytes());
    d[36..44].copy_from_slice(&stack_hint.to_le_bytes());
    d[44..48].copy_from_slice(&REG_DEFAULT_USE_ULOCK.to_le_bytes());
    d[..n].to_vec()
}

/// `PTHREAD_START_CUSTOM`: the caller made the stack and the pthread structure.
pub const PTHREAD_START_CUSTOM: u32 = 0x0100_0000;
/// `PTHREAD_START_SETSCHED`.
pub const PTHREAD_START_SETSCHED: u32 = 0x0200_0000;
/// `PTHREAD_START_QOSCLASS`.
pub const PTHREAD_START_QOSCLASS: u32 = 0x0800_0000;
/// `PTHREAD_START_TSD_BASE_SET`: the kernel set the new thread's TSD base.
pub const PTHREAD_START_TSD_BASE_SET: u32 = 0x1000_0000;
/// `PTHREAD_START_SUSPENDED`.
pub const PTHREAD_START_SUSPENDED: u32 = 0x2000_0000;

/// The start of a thread made by `bsdthread_create`: its registers (the thread port in `rsi`
/// is filled in once the thread exists) and its `%gs` base.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ThreadStart {
    /// `rip`: libpthread's `thread_start`.
    pub rip: u64,
    /// `rsp`: the stack the caller made.
    pub rsp: u64,
    /// `rdi`: the pthread structure.
    pub rdi: u64,
    /// `rdx`: the thread's function.
    pub rdx: u64,
    /// `rcx`: its argument.
    pub rcx: u64,
    /// `r8`: the stack again ("golang wants this").
    pub r8: u64,
    /// `r9`: the flags, with [`PTHREAD_START_TSD_BASE_SET`] and without SUSPENDED.
    pub r9: u64,
    /// The `%gs` base: `pthread + tsd_offset` (0: none set).
    pub gs: u64,
    /// Where the kernel writes the new thread's port before it runs (the TSD slot
    /// `pthread + tsd_offset + mach_thread_self_offset`, 8 bytes; 0: none), as XNU does:
    /// libpthread's `_pthread_start` checks it.
    pub port_slot: u64,
}

/// `bsdthread_create(func, func_arg, stack, pthread, flags)`: the new thread's start, or an
/// errno. Only `PTHREAD_START_CUSTOM` threads (libpthread makes the stack and the structure
/// itself since macOS 10.10); every address the thread is given must be a user address
/// (checked like `clone`'s: they reach `iretq`).
pub fn thread_start(reg: Option<&Registration>, func: u64, arg: u64, stack: u64, pthread: u64, flags: u64, user_end: u64) -> Result<ThreadStart, i64> {
    const EINVAL: i64 = -22;
    const ENOTSUP: i64 = -95;
    let reg = reg.ok_or(EINVAL)?;
    let flags = flags as u32;
    if flags & PTHREAD_START_CUSTOM == 0 {
        return Err(EINVAL);
    }
    if flags & PTHREAD_START_SUSPENDED != 0 {
        return Err(ENOTSUP);
    }
    if stack == 0 || stack >= user_end || pthread >= user_end || func >= user_end || reg.threadstart >= user_end {
        return Err(EINVAL);
    }
    let gs = if reg.tsd_offset != 0 {
        match pthread.checked_add(reg.tsd_offset as u64 + 8) {
            Some(end) if end <= user_end && pthread != 0 => pthread + reg.tsd_offset as u64,
            _ => return Err(EINVAL),
        }
    } else {
        0
    };
    let port_slot = if gs != 0 && reg.mach_thread_self_offset != 0 {
        match gs.checked_add(reg.mach_thread_self_offset as u64) {
            Some(p) if p.checked_add(8).is_some_and(|e| e <= user_end) => p,
            _ => return Err(EINVAL),
        }
    } else {
        0
    };
    let out_flags = (flags & !PTHREAD_START_SUSPENDED) | if gs != 0 { PTHREAD_START_TSD_BASE_SET } else { 0 };
    Ok(ThreadStart { rip: reg.threadstart, rsp: stack, rdi: pthread, rdx: func, rcx: arg, r8: stack, r9: out_flags as u64, gs, port_slot })
}

// ----------------------------------------------------------------------
// kevent layouts
// ----------------------------------------------------------------------

/// The three layouts macOS's `kevent` calls take.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KevKind {
    /// `struct kevent` (`kevent`): 32 bytes.
    Kevent,
    /// `struct kevent64_s` (`kevent64`): 48 bytes, two `ext` words.
    Kevent64,
    /// `struct kevent_qos_s` (`kevent_qos`, `kevent_id`): 72 bytes, `qos`, `xflags`, four `ext`.
    Qos,
}

impl KevKind {
    /// The size of one record.
    pub fn size(self) -> usize {
        match self {
            KevKind::Kevent => 32,
            KevKind::Kevent64 => 48,
            KevKind::Qos => 72,
        }
    }
}

/// The size of FreeBSD's `struct kevent`.
pub const FBSD_KEVENT_SIZE: usize = 64;

/// macOS's filters (`EVFILT_*`).
#[allow(missing_docs)]
pub mod mfilt {
    pub const READ: i16 = -1;
    pub const WRITE: i16 = -2;
    pub const AIO: i16 = -3;
    pub const VNODE: i16 = -4;
    pub const PROC: i16 = -5;
    pub const SIGNAL: i16 = -6;
    pub const TIMER: i16 = -7;
    pub const MACHPORT: i16 = -8;
    pub const FS: i16 = -9;
    pub const USER: i16 = -10;
    pub const VM: i16 = -12;
    pub const EXCEPT: i16 = -15;
}

/// FreeBSD's `EVFILT_USER`.
const FBSD_USER: i16 = -11;

/// The `EV_*` flags both systems give the same meaning (ADD, DELETE, ENABLE, DISABLE,
/// ONESHOT, CLEAR, RECEIPT, DISPATCH). macOS's 0x100 (`EV_UDATA_SPECIFIC`), 0x200
/// (`EV_VANISHED`), 0x1000 (`EV_POLL`), 0x2000 (`EV_OOBAND`) mean other things on FreeBSD
/// (`EV_FORCEONESHOT`, `EV_KEEPUDATA`, the system flags) and are not passed on.
pub const EV_COMMON: u16 = 0x00FF;
/// `EV_ERROR`.
pub const EV_ERROR: u16 = 0x4000;
/// `EV_EOF`.
pub const EV_EOF: u16 = 0x8000;

/// One macOS kevent record, whatever its layout.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct MacKev {
    /// Identifier.
    pub ident: u64,
    /// `EVFILT_*`.
    pub filter: i16,
    /// `EV_*`.
    pub flags: u16,
    /// `kevent_qos_s::qos`.
    pub qos: i32,
    /// `NOTE_*`.
    pub fflags: u32,
    /// `kevent_qos_s::xflags`.
    pub xflags: u32,
    /// Filter data.
    pub data: i64,
    /// User data.
    pub udata: u64,
    /// `ext[]` (two in `kevent64_s`, four in `kevent_qos_s`).
    pub ext: [u64; 4],
}

fn q(b: &[u8], o: usize) -> u64 {
    u64::from_le_bytes(b[o..o + 8].try_into().unwrap())
}
fn d(b: &[u8], o: usize) -> u32 {
    u32::from_le_bytes(b[o..o + 4].try_into().unwrap())
}

impl MacKev {
    /// Reads one record of layout `k` (`b` holds at least `k.size()` bytes).
    pub fn decode(k: KevKind, b: &[u8]) -> MacKev {
        let mut e = MacKev { ident: q(b, 0), filter: i16::from_le_bytes([b[8], b[9]]), flags: u16::from_le_bytes([b[10], b[11]]), ..Default::default() };
        match k {
            KevKind::Kevent => {
                e.fflags = d(b, 12);
                e.data = q(b, 16) as i64;
                e.udata = q(b, 24);
            }
            KevKind::Kevent64 => {
                e.fflags = d(b, 12);
                e.data = q(b, 16) as i64;
                e.udata = q(b, 24);
                e.ext = [q(b, 32), q(b, 40), 0, 0];
            }
            KevKind::Qos => {
                e.qos = d(b, 12) as i32;
                e.udata = q(b, 16);
                e.fflags = d(b, 24);
                e.xflags = d(b, 28);
                e.data = q(b, 32) as i64;
                e.ext = [q(b, 40), q(b, 48), q(b, 56), q(b, 64)];
            }
        }
        e
    }

    /// Writes the record in layout `k`.
    pub fn encode(&self, k: KevKind) -> Vec<u8> {
        let mut b = alloc::vec![0u8; k.size()];
        b[0..8].copy_from_slice(&self.ident.to_le_bytes());
        b[8..10].copy_from_slice(&self.filter.to_le_bytes());
        b[10..12].copy_from_slice(&self.flags.to_le_bytes());
        match k {
            KevKind::Kevent | KevKind::Kevent64 => {
                b[12..16].copy_from_slice(&self.fflags.to_le_bytes());
                b[16..24].copy_from_slice(&self.data.to_le_bytes());
                b[24..32].copy_from_slice(&self.udata.to_le_bytes());
                if k == KevKind::Kevent64 {
                    b[32..40].copy_from_slice(&self.ext[0].to_le_bytes());
                    b[40..48].copy_from_slice(&self.ext[1].to_le_bytes());
                }
            }
            KevKind::Qos => {
                b[12..16].copy_from_slice(&self.qos.to_le_bytes());
                b[16..24].copy_from_slice(&self.udata.to_le_bytes());
                b[24..28].copy_from_slice(&self.fflags.to_le_bytes());
                b[28..32].copy_from_slice(&self.xflags.to_le_bytes());
                b[32..40].copy_from_slice(&self.data.to_le_bytes());
                for i in 0..4 {
                    b[40 + i * 8..48 + i * 8].copy_from_slice(&self.ext[i].to_le_bytes());
                }
            }
        }
        b
    }
}

/// macOS timer flags (`NOTE_SECONDS` 1, `NOTE_USECONDS` 2, `NOTE_NSECONDS` 4, `NOTE_ABSOLUTE`
/// 8, `NOTE_MACHTIME` 0x100) as FreeBSD's (`NOTE_SECONDS` 1, `NOTE_MSECONDS` 2, `NOTE_USECONDS`
/// 4, `NOTE_NSECONDS` 8, `NOTE_ABSTIME` 0x10); no unit: milliseconds on both. Mach time is
/// nanoseconds here (timebase 1/1). The leeway and criticality hints are dropped. `None` for
/// units that conflict.
pub fn timer_fflags_to_fbsd(f: u32) -> Option<u32> {
    let unit = match f & (0x7 | 0x100) {
        0 => 2,
        1 => 1,
        2 => 4,
        4 | 0x100 => 8,
        _ => return None,
    };
    Some(unit | if f & 0x8 != 0 { 0x10 } else { 0 })
}

/// A macOS kevent as FreeBSD's 64-byte record, for the shared kqueue core; or the errno
/// macOS gives for a filter Hydra has no source for (`EVFILT_MACHPORT`, `EVFILT_VM`,
/// `EVFILT_EXCEPT`: `ENOTSUP`; unknown ones `EINVAL`).
pub fn mac_to_fbsd(e: &MacKev) -> Result<[u8; FBSD_KEVENT_SIZE], i64> {
    const EINVAL: i64 = -22;
    const ENOTSUP: i64 = -95;
    let (filter, fflags) = match e.filter {
        mfilt::READ | mfilt::WRITE => (e.filter, e.fflags & 0x1), // NOTE_LOWAT
        mfilt::AIO => (e.filter, 0),
        mfilt::VNODE => (e.filter, e.fflags & 0x7F),
        mfilt::PROC => (e.filter, e.fflags & 0xE000_0000), // EXIT, FORK, EXEC
        mfilt::SIGNAL => (e.filter, 0),
        mfilt::TIMER => (e.filter, timer_fflags_to_fbsd(e.fflags).ok_or(EINVAL)?),
        mfilt::FS => (e.filter, e.fflags),
        mfilt::USER => (FBSD_USER, e.fflags),
        mfilt::MACHPORT | mfilt::VM | mfilt::EXCEPT => return Err(ENOTSUP),
        _ => return Err(EINVAL),
    };
    let mut b = [0u8; FBSD_KEVENT_SIZE];
    b[0..8].copy_from_slice(&e.ident.to_le_bytes());
    b[8..10].copy_from_slice(&filter.to_le_bytes());
    b[10..12].copy_from_slice(&(e.flags & EV_COMMON).to_le_bytes());
    b[12..16].copy_from_slice(&fflags.to_le_bytes());
    b[16..24].copy_from_slice(&e.data.to_le_bytes());
    b[24..32].copy_from_slice(&e.udata.to_le_bytes());
    // (ext[2..4] are the caller's on FreeBSD: macOS's ext words ride along)
    b[48..56].copy_from_slice(&e.ext[0].to_le_bytes());
    b[56..64].copy_from_slice(&e.ext[1].to_le_bytes());
    Ok(b)
}

/// FreeBSD's 64-byte record from the core as macOS's: the filter and flags back, macOS's
/// `ext` words from FreeBSD's caller words; `orig` (the change it answers, if any) gives
/// `qos` and the other macOS-only fields back.
pub fn fbsd_to_mac(b: &[u8], orig: Option<&MacKev>) -> MacKev {
    let filter = i16::from_le_bytes([b[8], b[9]]);
    let flags = u16::from_le_bytes([b[10], b[11]]);
    let mut e = MacKev {
        ident: q(b, 0),
        filter: if filter == FBSD_USER { mfilt::USER } else { filter },
        flags: flags & (EV_COMMON | EV_ERROR | EV_EOF),
        fflags: d(b, 12),
        data: q(b, 16) as i64,
        udata: q(b, 24),
        ext: [q(b, 48), q(b, 56), 0, 0],
        ..Default::default()
    };
    if let Some(o) = orig {
        e.qos = o.qos;
        e.xflags = o.xflags;
        e.ext[2] = o.ext[2];
        e.ext[3] = o.ext[3];
    }
    e
}

/// An error record for change `c` (`EV_ERROR`, `data` = macOS errno), in macOS's terms.
pub fn error_record(c: &MacKev, errno: i64) -> MacKev {
    MacKev { flags: c.flags | EV_ERROR, data: errno, ..*c }
}

/// `kevent64`/`kevent_qos` flags.
#[allow(missing_docs)]
pub mod kflag {
    pub const IMMEDIATE: u32 = 0x1;
    pub const ERROR_EVENTS: u32 = 0x2;
    pub const STACK_EVENTS: u32 = 0x4;
    pub const STACK_DATA: u32 = 0x8;
    pub const WORKQ: u32 = 0x20;
    pub const WORKQ_MANAGER: u32 = 0x200;
    pub const WORKLOOP: u32 = 0x400;
    pub const DYNAMIC_KQUEUE: u32 = 0x2000;
    /// What Hydra does (the rest needs workqueues and workloops: `ENOTSUP`).
    pub const SUPPORTED: u32 = IMMEDIATE | ERROR_EVENTS;
}

/// The most records one call copies in or out (the larger counts are cut, as a short read).
pub const KEVENT_MAX: usize = 4096;

/// A record count from a system call argument: negative is `EINVAL`, more than
/// [`KEVENT_MAX`] is cut.
pub fn kev_count(n: u64) -> Result<usize, i64> {
    let n = n as i32;
    if n < 0 {
        return Err(-22);
    }
    Ok((n as usize).min(KEVENT_MAX))
}

// ----------------------------------------------------------------------
// proc_info
// ----------------------------------------------------------------------

/// `PROC_INFO_CALL_*`.
#[allow(missing_docs)]
pub mod pcall {
    pub const LISTPIDS: u64 = 1;
    pub const PIDINFO: u64 = 2;
    pub const PIDFDINFO: u64 = 3;
    pub const SETCONTROL: u64 = 5;
    pub const PIDRUSAGE: u64 = 9;
}

/// `PROC_PID*` flavors of `PROC_INFO_CALL_PIDINFO`.
#[allow(missing_docs)]
pub mod pflavor {
    pub const LISTFDS: u64 = 1;
    pub const TASKALLINFO: u64 = 2;
    pub const TBSDINFO: u64 = 3;
    pub const TASKINFO: u64 = 4;
    pub const LISTTHREADS: u64 = 6;
    pub const PATHINFO: u64 = 11;
    pub const T_SHORTBSDINFO: u64 = 13;
    pub const UNIQIDENTIFIERINFO: u64 = 17;
    /// wave15 GO: `PROC_PIDREGIONPATH` (dyld asks for its own file at start).
    pub const REGIONPATH: u64 = 31;
}

/// `sizeof(struct proc_bsdinfo)`.
pub const BSDINFO_LEN: usize = 136;
/// `sizeof(struct proc_bsdshortinfo)`.
pub const SHORTBSDINFO_LEN: usize = 64;
/// `sizeof(struct proc_taskinfo)`.
pub const TASKINFO_LEN: usize = 96;
/// `sizeof(struct proc_uniqidentifierinfo)`: uuid (16), uniqueid (8), puniqueid (8), reserved (2 x 8).
pub const UNIQID_LEN: usize = 56;
/// `MAXPATHLEN`: `PROC_PIDPATHINFO_MAXSIZE` is 4 of them.
pub const PIDPATHINFO_MAXSIZE: usize = 4 * 1024;

/// What `proc_info` reports of a process.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ProcFacts {
    /// Process id.
    pub pid: u32,
    /// Parent.
    pub ppid: u32,
    /// Process group.
    pub pgid: u32,
    /// Real user id.
    pub ruid: u32,
    /// Effective user id.
    pub uid: u32,
    /// Saved user id.
    pub svuid: u32,
    /// Real group id.
    pub rgid: u32,
    /// Effective group id.
    pub gid: u32,
    /// Saved group id.
    pub svgid: u32,
    /// A zombie.
    pub zombie: bool,
    /// The program's name (the last path element, `MAXCOMLEN` 16 bytes kept).
    pub comm: Vec<u8>,
    /// Start time (seconds and microseconds since the epoch).
    pub start: (u64, u64),
    /// Threads.
    pub threads: u32,
    /// Open descriptors.
    pub nfiles: u32,
    /// Its controlling terminal's process group (0: none).
    pub tpgid: u32,
}

fn put32(b: &mut [u8], o: usize, v: u32) {
    b[o..o + 4].copy_from_slice(&v.to_le_bytes());
}
fn put64(b: &mut [u8], o: usize, v: u64) {
    b[o..o + 8].copy_from_slice(&v.to_le_bytes());
}

/// `PROC_FLAG_LP64`.
pub const PROC_FLAG_LP64: u32 = 0x10;
/// `SRUN`.
pub const SRUN: u32 = 2;
/// `SZOMB`.
pub const SZOMB: u32 = 5;

/// `struct proc_bsdinfo`.
pub fn bsdinfo(p: &ProcFacts) -> [u8; BSDINFO_LEN] {
    let mut b = [0u8; BSDINFO_LEN];
    put32(&mut b, 0, PROC_FLAG_LP64);
    put32(&mut b, 4, if p.zombie { SZOMB } else { SRUN });
    put32(&mut b, 12, p.pid);
    put32(&mut b, 16, p.ppid);
    put32(&mut b, 20, p.uid);
    put32(&mut b, 24, p.gid);
    put32(&mut b, 28, p.ruid);
    put32(&mut b, 32, p.rgid);
    put32(&mut b, 36, p.svuid);
    put32(&mut b, 40, p.svgid);
    let n = p.comm.len().min(15);
    b[48..48 + n].copy_from_slice(&p.comm[..n]);
    let n2 = p.comm.len().min(31);
    b[64..64 + n2].copy_from_slice(&p.comm[..n2]);
    put32(&mut b, 96, p.nfiles);
    put32(&mut b, 100, p.pgid);
    put32(&mut b, 112, p.tpgid);
    put64(&mut b, 120, p.start.0);
    put64(&mut b, 128, p.start.1);
    b
}

/// `struct proc_bsdshortinfo`.
pub fn shortbsdinfo(p: &ProcFacts) -> [u8; SHORTBSDINFO_LEN] {
    let mut b = [0u8; SHORTBSDINFO_LEN];
    put32(&mut b, 0, p.pid);
    put32(&mut b, 4, p.ppid);
    put32(&mut b, 8, p.pgid);
    put32(&mut b, 12, if p.zombie { SZOMB } else { SRUN });
    let n = p.comm.len().min(15);
    b[16..16 + n].copy_from_slice(&p.comm[..n]);
    put32(&mut b, 32, PROC_FLAG_LP64);
    put32(&mut b, 36, p.uid);
    put32(&mut b, 40, p.gid);
    put32(&mut b, 44, p.ruid);
    put32(&mut b, 48, p.rgid);
    put32(&mut b, 52, p.svuid);
    put32(&mut b, 56, p.svgid);
    b
}

/// `struct proc_taskinfo` (sizes and times not tracked per process here: zeros; the thread
/// count and a policy of `POLICY_TIMESHARE`).
pub fn taskinfo(p: &ProcFacts, vsize: u64, rss: u64, user_ns: u64, sys_ns: u64) -> [u8; TASKINFO_LEN] {
    let mut b = [0u8; TASKINFO_LEN];
    put64(&mut b, 0, vsize);
    put64(&mut b, 8, rss);
    put64(&mut b, 16, user_ns);
    put64(&mut b, 24, sys_ns);
    put32(&mut b, 48, 1); // POLICY_TIMESHARE
    put32(&mut b, 84, p.threads);
    put32(&mut b, 88, 1);
    put32(&mut b, 92, 31); // priority
    b
}

/// The last path element of `exe` (the `comm` name).
pub fn comm_of(exe: &[u8]) -> Vec<u8> {
    let name = exe.rsplit(|&c| c == b'/').next().unwrap_or(exe);
    name.iter().copied().take(31).collect()
}

/// `PROC_ALL_PIDS` and friends for `PROC_INFO_CALL_LISTPIDS`.
#[allow(missing_docs)]
pub mod ptype {
    pub const ALL_PIDS: u64 = 1;
    pub const PGRP_ONLY: u64 = 2;
    pub const TTY_ONLY: u64 = 3;
    pub const UID_ONLY: u64 = 4;
    pub const RUID_ONLY: u64 = 5;
    pub const PPID_ONLY: u64 = 6;
}

/// Whether process `p` belongs in a `LISTPIDS` answer of type `ty` with argument `arg`
/// (`None`: a type Hydra does not filter by, `EINVAL`).
pub fn listpids_match(ty: u64, arg: u64, p: &ProcFacts) -> Option<bool> {
    let a = arg as u32;
    Some(match ty {
        ptype::ALL_PIDS => true,
        ptype::PGRP_ONLY => p.pgid == a,
        ptype::TTY_ONLY => p.tpgid != 0,
        ptype::UID_ONLY => p.uid == a,
        ptype::RUID_ONLY => p.ruid == a,
        ptype::PPID_ONLY => p.ppid == a,
        _ => return None,
    })
}

/// The pid list `LISTPIDS` writes into a buffer of `room` bytes (whole `int`s only).
pub fn pid_list(pids: &[u32], room: usize) -> Vec<u8> {
    let n = pids.len().min(room / 4);
    let mut b = Vec::with_capacity(n * 4);
    for p in &pids[..n] {
        b.extend_from_slice(&p.to_le_bytes());
    }
    b
}

// ----------------------------------------------------------------------
// psynch and __semwait_signal
// ----------------------------------------------------------------------

/// `__semwait_signal`'s wait (no semaphores: Hydra's libsystem_kernel shim sleeps with it):
/// the deadline in boot-clock nanoseconds for `(timeout, relative, sec, nsec)` at `now` (boot
/// clock) and `now_rt` (realtime clock, nanoseconds since 1970: an absolute time is calendar
/// time, as XNU's `nanotime`), or an errno: a negative or over-long `nsec` is `EINVAL`; no
/// timeout at all is `EINVAL` too (nothing could wake it). An absolute time already passed is
/// `now`.
pub fn semwait_deadline(timeout: u64, relative: u64, sec: u64, nsec: u64, now: u64, now_rt: u64) -> Result<u64, i64> {
    const EINVAL: i64 = -22;
    if timeout == 0 {
        return Err(EINVAL);
    }
    let (sec, nsec) = (sec as i64, nsec as u32 as i32);
    if sec < 0 || !(0..1_000_000_000).contains(&nsec) {
        return Err(EINVAL);
    }
    let t = (sec as u64).saturating_mul(1_000_000_000).saturating_add(nsec as u64);
    Ok(now.saturating_add(if relative != 0 { t } else { t.saturating_sub(now_rt) }))
}

/// The 8th argument of an 8-argument BSD call (`psynch_cvwait`'s `nsec`, `kevent_qos`'s
/// `flags`): above the return address on the caller's stack, `rsp + 8 + 8 * (n - 7)` for
/// argument `n` (counted from 1), as XNU's munger reads it.
pub fn stack_arg_addr(rsp: u64, n: u64) -> Option<u64> {
    if n < 7 {
        return None;
    }
    rsp.checked_add(8 + 8 * (n - 7))
}

// wave15 GO begin
/// `sizeof(struct proc_regionpath)`: address, length, `MAXPATHLEN` bytes of path.
pub const REGIONPATH_LEN: usize = 16 + 1024;

/// `struct proc_regionpath` of the mapping `[start, end)` backed by file `path` (the path
/// cut to `MAXPATHLEN - 1` bytes, NUL-terminated; none for anonymous memory).
pub fn regionpath(start: u64, end: u64, path: Option<&[u8]>) -> Vec<u8> {
    let mut r = alloc::vec![0u8; REGIONPATH_LEN];
    r[0..8].copy_from_slice(&start.to_le_bytes());
    r[8..16].copy_from_slice(&end.saturating_sub(start).to_le_bytes());
    if let Some(p) = path {
        let n = p.len().min(1023);
        r[16..16 + n].copy_from_slice(&p[..n]);
    }
    r
}
// wave15 GO end
