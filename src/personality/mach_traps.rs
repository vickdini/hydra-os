//! # The macOS personality: Mach traps, stage 1 (wave 15, Group M; wave15 GM)
//!
//! Mach traps arrive as class 1 calls (`rax = 0x1000000 | n`) and return a `kern_return_t`
//! (or a port name) in `rax` with the carry flag untouched. Stage 1 answers in the kernel
//! what libSystem and dyld ask at start-up, with **fixed, documented port names** so that
//! mach-server (stage 2, design 5.4 and "6.6 As built") can take over the class-1 table
//! entries (route `R_MACH`) without anything else changing:
//!
//! | Name | Meaning |
//! |---|---|
//! | [`TASK_SELF`] `0x103` | the calling task (`task_self_trap`, `mach_task_self()`) |
//! | [`HOST_SELF`] `0x203` | the host (`host_self_trap`) |
//! | `tid << 8 \| 0x07` | a thread ([`thread_port`]; `thread_self_trap`, `th_port=` in `apple[]`) |
//! | `n << 8 \| 0x0B` | a receive right made by `mach_reply_port`, `mach_port_allocate`, `mach_port_construct` |
//!
//! - **Virtual memory** (`_kernelrpc_mach_vm_allocate/deallocate/protect/map`): kernel-local
//!   onto anonymous `mmap`, as the design says (they stay kernel-local in stage 2).
//! - **`mach_msg`**: a message sent to the task, host or thread port is a MIG request to the
//!   kernel; [`kernel_rpc`] answers the few libSystem's start-up sends (`host_info`,
//!   `task_info`, `task_get_special_port`...) and everything else with `MIG_BAD_ID`. A
//!   receive on a port with no sender ends at once (`MACH_RCV_TIMED_OUT`) when a timeout was
//!   given, else `MACH_RCV_INTERRUPTED`: real queues are mach-server's.
//! - **Port rights**: accepted and counted, not kept (stage 2).
//! - **Time**: the timebase is 1/1 (nanoseconds, as the commpage says); `mach_wait_until` sleeps.
//!
//! **Stage 2 step 2 (wave15 GO): mach-server.** Port rights, port sets, messages between
//! ports, notifications, the task port's port and special-port requests and the semaphores
//! are mach-server's (`userland/drivers/mach-server`, design 6.9): the trap entries below
//! forward them (`LX_MACH_*`, Hydra-private numbers routed to service `LXS_MACH`) and only
//! translate the answers. What stays here: the fixed self names, virtual memory, time,
//! yields, `pid_for_task`, and the kernel objects' requests that need kernel data
//! (`host_info`, `host_page_size`, `host_get_clock_service`, `task_info`, `clock_get_time`)
//! when they come as a send with the receive of the reply (MIG's form).

use alloc::vec::Vec;

use super::{linux_call, Ret};
use crate::arch::syscall::SyscallFrame;
use crate::compat::linux::vfs::{copy_in, copy_out};

/// The task port's name.
pub const TASK_SELF: u32 = 0x103;
/// The host port's name.
pub const HOST_SELF: u32 = 0x203;
/// wave15 GN: the system clock's port (`host_get_clock_service(SYSTEM_CLOCK)`): uptime.
pub const CLOCK_SYSTEM: u32 = 0x303;
/// wave15 GN: the calendar clock's port (`CALENDAR_CLOCK`): the time of day.
pub const CLOCK_CALENDAR: u32 = 0x403;

/// `KERN_SUCCESS`.
pub const KERN_SUCCESS: i64 = 0;
/// `KERN_INVALID_ADDRESS`.
pub const KERN_INVALID_ADDRESS: i64 = 1;
/// `KERN_NO_SPACE`.
pub const KERN_NO_SPACE: i64 = 3;
/// `KERN_INVALID_ARGUMENT`.
pub const KERN_INVALID_ARGUMENT: i64 = 4;
/// `KERN_FAILURE`.
pub const KERN_FAILURE: i64 = 5;
/// `KERN_RESOURCE_SHORTAGE`.
pub const KERN_RESOURCE_SHORTAGE: i64 = 6;
/// `KERN_NOT_SUPPORTED`.
pub const KERN_NOT_SUPPORTED: i64 = 46;
/// `MACH_SEND_INVALID_DEST`.
pub const MACH_SEND_INVALID_DEST: i64 = 0x1000_0003;
/// `MACH_SEND_INVALID_HEADER`.
pub const MACH_SEND_INVALID_HEADER: i64 = 0x1000_0010;
/// `MACH_RCV_TIMED_OUT`.
pub const MACH_RCV_TIMED_OUT: i64 = 0x1000_4003;
/// `MACH_RCV_INTERRUPTED`.
pub const MACH_RCV_INTERRUPTED: i64 = 0x1000_4005;
/// `MACH_RCV_TOO_LARGE`.
pub const MACH_RCV_TOO_LARGE: i64 = 0x1000_4004;
/// `MIG_BAD_ID`.
pub const MIG_BAD_ID: i32 = -303;

/// The first handler id of this file.
pub const L_FIRST: u16 = 1200;
macro_rules! ids {
    ($($n:ident = $v:expr),* $(,)?) => { $(#[allow(missing_docs)] pub const $n: u16 = $v;)* };
}
ids! {
    L_VM_ALLOCATE = 1200, L_VM_DEALLOCATE = 1201, L_VM_PROTECT = 1202, L_VM_MAP = 1203,
    L_PORT_ALLOCATE = 1204, L_PORT_OK = 1205, L_PORT_CONSTRUCT = 1206, L_PORT_TYPE = 1207,
    L_REPLY_PORT = 1208, L_THREAD_SELF = 1209, L_TASK_SELF = 1210, L_HOST_SELF = 1211,
    L_MSG = 1212, L_MSG2 = 1213, L_SEM_OK = 1214, L_TIMEBASE = 1215, L_WAIT_UNTIL = 1216,
    L_YIELD = 1217, L_PID_FOR_TASK = 1218, L_FAILURE = 1219, L_ATTRIBUTES = 1220,
    L_TASK_FOR_PID = 1221, L_NULL_PORT = 1222, L_CLOCK_SLEEP = 1223,
    // wave15 GN: Mach semaphores (mac_thread)
    L_SEM_SIGNAL = 1224, L_SEM_SIGNAL_ALL = 1225, L_SEM_WAIT = 1226, L_SEM_WAIT_SIGNAL = 1227,
    L_SEM_TIMEDWAIT = 1228, L_SEM_TIMEDWAIT_SIGNAL = 1229,
    // wave15 GO: forwarded to mach-server
    L_PORT_FWD = 1230, L_SEM_FWD = 1231,
}

/// The traps: (number, handler).
pub const ROWS: [(u16, u16); 42] = [
    (10, L_VM_ALLOCATE),
    (12, L_VM_DEALLOCATE),
    (14, L_VM_PROTECT),
    (15, L_VM_MAP),
    // wave15 GO: the port-right traps go to mach-server
    (16, L_PORT_FWD),  // _kernelrpc_mach_port_allocate
    (17, L_PORT_FWD),  // _kernelrpc_mach_port_destroy
    (18, L_PORT_FWD),  // _kernelrpc_mach_port_deallocate
    (19, L_PORT_FWD),  // _kernelrpc_mach_port_mod_refs
    (20, L_PORT_FWD),  // _kernelrpc_mach_port_move_member
    (21, L_PORT_FWD),  // _kernelrpc_mach_port_insert_right
    (22, L_PORT_FWD),  // _kernelrpc_mach_port_insert_member
    (23, L_PORT_FWD),  // _kernelrpc_mach_port_extract_member
    (24, L_PORT_FWD),  // _kernelrpc_mach_port_construct
    (25, L_PORT_FWD),  // _kernelrpc_mach_port_destruct
    (26, L_PORT_FWD),  // mach_reply_port
    (27, L_THREAD_SELF),
    (28, L_TASK_SELF),
    (29, L_HOST_SELF),
    (31, L_MSG),
    (32, L_MSG),       // mach_msg_overwrite_trap
    (33, L_SEM_FWD),   // semaphore_signal_trap (wave15 GO: mach-server's semaphores)
    (34, L_SEM_FWD),   // semaphore_signal_all_trap
    (35, L_SEM_FWD),   // semaphore_signal_thread_trap (any one waiter)
    (36, L_SEM_FWD),   // semaphore_wait_trap
    (37, L_SEM_FWD),   // semaphore_wait_signal_trap
    (38, L_SEM_FWD),   // semaphore_timedwait_trap
    (39, L_SEM_FWD),   // semaphore_timedwait_signal_trap
    (40, L_PORT_FWD),  // _kernelrpc_mach_port_get_attributes_trap
    (41, L_PORT_FWD),  // _kernelrpc_mach_port_guard_trap
    (42, L_PORT_FWD),  // _kernelrpc_mach_port_unguard_trap
    (45, L_TASK_FOR_PID),
    (46, L_PID_FOR_TASK),
    (47, L_MSG2),
    (50, L_PORT_FWD),  // thread_get_special_reply_port
    (59, L_YIELD),     // swtch_pri
    (60, L_YIELD),     // swtch
    (61, L_YIELD),     // syscall_thread_switch
    (62, L_CLOCK_SLEEP),
    (76, L_PORT_FWD),  // _kernelrpc_mach_port_type_trap
    (77, L_PORT_FWD),  // _kernelrpc_mach_port_request_notification_trap
    (89, L_TIMEBASE),
    (90, L_WAIT_UNTIL),
];

/// Names of the traps (`osfmk/kern/syscall_sw.c`) for the log.
pub fn name(nr: u64) -> &'static str {
    match nr {
        10 => "_kernelrpc_mach_vm_allocate_trap",
        11 => "_kernelrpc_mach_vm_purgable_control_trap",
        12 => "_kernelrpc_mach_vm_deallocate_trap",
        14 => "_kernelrpc_mach_vm_protect_trap",
        15 => "_kernelrpc_mach_vm_map_trap",
        16 => "_kernelrpc_mach_port_allocate_trap",
        18 => "_kernelrpc_mach_port_deallocate_trap",
        19 => "_kernelrpc_mach_port_mod_refs_trap",
        21 => "_kernelrpc_mach_port_insert_right_trap",
        24 => "_kernelrpc_mach_port_construct_trap",
        26 => "mach_reply_port",
        27 => "thread_self_trap",
        28 => "task_self_trap",
        29 => "host_self_trap",
        31 => "mach_msg_trap",
        32 => "mach_msg_overwrite_trap",
        33..=39 => "semaphore_*_trap",
        43 => "mach_generate_activity_id",
        44 => "task_name_for_pid",
        45 => "task_for_pid",
        46 => "pid_for_task",
        47 => "mach_msg2_trap",
        50 => "thread_get_special_reply_port",
        59 => "swtch_pri",
        60 => "swtch",
        61 => "syscall_thread_switch",
        62 => "clock_sleep_trap",
        70 => "host_create_mach_voucher_trap",
        76 => "_kernelrpc_mach_port_type_trap",
        77 => "_kernelrpc_mach_port_request_notification_trap",
        88 => "_exclaves_ctl_trap",
        89 => "mach_timebase_info_trap",
        90 => "mach_wait_until_trap",
        91..=95 => "mk_timer_*",
        100 => "iokit_user_client_trap",
        _ => "(Mach trap)",
    }
}

/// The name of thread `tid`'s port.
pub fn thread_port(tid: u64) -> u32 {
    (((tid & 0xFF_FFFF) as u32) << 8) | 0x07
}

/// The thread a thread port name stands for.
pub fn thread_port_tid(name: u64) -> Option<u64> {
    let n = name as u32;
    if n & 0xFF == 0x07 && n >> 8 != 0 {
        Some((n >> 8) as u64)
    } else {
        None
    }
}

fn lx(nr: u64, a: [u64; 6]) -> i64 {
    linux_call(nr, a)
}

fn put32(addr: u64, v: u32) -> bool {
    copy_out(addr, &v.to_le_bytes()).is_ok()
}

fn put64(addr: u64, v: u64) -> bool {
    copy_out(addr, &v.to_le_bytes()).is_ok()
}

/// A trap's target must be the calling task.
fn is_self(t: u64) -> bool {
    t as u32 == TASK_SELF
}

// (bsdthread_register: wave15 GN moved it to mac_thread, stage 2)

/// A Mach trap.
pub fn call(id: u16, f: &mut SyscallFrame, a: [u64; 6]) -> Ret {
    Ret::of(match id {
        L_TASK_SELF => TASK_SELF as i64,
        L_HOST_SELF => HOST_SELF as i64,
        L_THREAD_SELF => thread_port(crate::compat::linux::proc::current_ids().0) as i64,
        // wave15 GO begin: mach-server's
        L_PORT_FWD => port_fwd(f, a),
        L_SEM_FWD => sem_fwd(f, a),
        // wave15 GO end
        L_NULL_PORT => 0,
        L_VM_ALLOCATE => vm_allocate(a[0], a[1], a[2], a[3]),
        L_VM_MAP => vm_map(a[0], a[1], a[2], a[3], a[4], a[5]),
        L_VM_DEALLOCATE => {
            if !is_self(a[0]) {
                KERN_INVALID_ARGUMENT
            } else if a[2] == 0 {
                KERN_SUCCESS
            } else {
                // (wave15 GM review: the page span without overflow)
                match super::mac_abi::page_span(a[1], a[2]).map(|(p, n)| lx(11, [p, n, 0, 0, 0, 0])) {
                    None => KERN_INVALID_ARGUMENT,
                    Some(0) => KERN_SUCCESS,
                    Some(_) => KERN_INVALID_ADDRESS,
                }
            }
        }
        L_VM_PROTECT => {
            // (target, address, size, set_maximum, new_protection)
            if !is_self(a[0]) {
                KERN_INVALID_ARGUMENT
            } else if a[3] != 0 {
                KERN_SUCCESS // (no maximum protections: nothing to lower)
            } else {
                match super::mac_abi::page_span(a[1], a[2]).map(|(p, n)| lx(10, [p, n, a[4] & 7, 0, 0, 0])) {
                    None => KERN_INVALID_ARGUMENT,
                    Some(0) => KERN_SUCCESS,
                    Some(-12) => KERN_INVALID_ADDRESS,
                    Some(_) => 2, // KERN_PROTECTION_FAILURE
                }
            }
        }
        L_TIMEBASE => {
            // mach_timebase_info_data_t { numer, denom } = 1/1 (nanoseconds)
            if put32(a[0], 1) && put32(a[0] + 4, 1) {
                KERN_SUCCESS
            } else {
                KERN_INVALID_ADDRESS
            }
        }
        L_WAIT_UNTIL => wait_until(f, a[0]),
        L_CLOCK_SLEEP => {
            // (clock, sleep_type, sec, nsec, wakeup_time*): relative (TIME_RELATIVE 0) only
            let ns = a[2].saturating_mul(1_000_000_000).saturating_add(a[3] & 0xffff_ffff);
            if a[1] == 0 {
                sleep_ns(f, ns)
            } else {
                wait_until(f, ns)
            }
        }
        L_YIELD => {
            lx(24, [0; 6]);
            0
        }
        L_PID_FOR_TASK => {
            if !is_self(a[0]) {
                KERN_FAILURE
            } else if put32(a[1], crate::compat::linux::proc::current_ids().1 as u32) {
                KERN_SUCCESS
            } else {
                KERN_INVALID_ADDRESS
            }
        }
        L_TASK_FOR_PID => KERN_FAILURE,
        L_MSG => mach_msg(f, [a[0], a[1], a[2], a[3], a[4], a[5]]),
        L_MSG2 => {
            super::macos::note_missing(super::mac_abi::MACH_BASE + 47, None);
            KERN_NOT_SUPPORTED
        }
        L_FAILURE => KERN_FAILURE,
        _ => KERN_FAILURE,
    })
}

/// `_kernelrpc_mach_vm_allocate_trap(target, address*, size, flags)`: `VM_FLAGS_ANYWHERE`
/// (1) or at `*address`; zero-filled, read-write.
fn vm_allocate(target: u64, addrp: u64, size: u64, flags: u64) -> i64 {
    vm_map(target, addrp, size, 0, flags, 3)
}

/// `_kernelrpc_mach_vm_map_trap(target, address*, size, mask, flags, cur_protection)`: an
/// anonymous mapping aligned to `mask + 1`.
fn vm_map(target: u64, addrp: u64, size: u64, mask: u64, flags: u64, prot: u64) -> i64 {
    if !is_self(target) {
        return KERN_INVALID_ARGUMENT;
    }
    if size == 0 {
        return KERN_INVALID_ARGUMENT;
    }
    let Ok(b) = copy_in(addrp, 8) else { return KERN_INVALID_ADDRESS };
    let want = u64::from_le_bytes(b[0..8].try_into().unwrap());
    // (wave15 GM review: no overflow; the mask must be 2^n - 1)
    let Some(size) = size.checked_add(0xFFF).map(|s| s & !0xFFF) else { return KERN_INVALID_ARGUMENT };
    if !super::mac_abi::vm_mask_ok(mask) {
        return KERN_INVALID_ARGUMENT;
    }
    let anywhere = flags & 1 != 0;
    let align = (mask | 0xFFF).saturating_add(1);
    const PRIVATE_ANON: u64 = 0x02 | 0x20;
    // wave15 GO: VM_FLAGS_ANYWHERE searches from the hint (XNU); libmalloc's entropic range
    // depends on it (without, its region loop runs ~500k times shrinking the range)
    let hinted = if anywhere && want != 0 {
        let at = want.checked_add(align - 1).map(|a| a & !(align - 1));
        at.and_then(|at| {
            let r = lx(9, [at, size, prot & 7, PRIVATE_ANON | 0x10_0000, u64::MAX, 0]);
            (r >= 0 && r as u64 == at).then_some(at)
        })
    } else {
        None
    };
    let addr = if let Some(a) = hinted {
        a
    } else if !anywhere {
        // MAP_FIXED_NOREPLACE: XNU fails rather than replacing a mapping
        let r = lx(9, [want, size, prot & 7, PRIVATE_ANON | 0x10_0000, u64::MAX, 0]);
        if r < 0 {
            return KERN_NO_SPACE;
        }
        r as u64
    } else if align <= 0x1000 {
        let r = lx(9, [0, size, prot & 7, PRIVATE_ANON, u64::MAX, 0]);
        if r < 0 {
            return KERN_RESOURCE_SHORTAGE;
        }
        r as u64
    } else {
        let total = match size.checked_add(align) {
            Some(t) => t,
            None => return KERN_INVALID_ARGUMENT,
        };
        let r = lx(9, [0, total, prot & 7, PRIVATE_ANON, u64::MAX, 0]);
        if r < 0 {
            return KERN_RESOURCE_SHORTAGE;
        }
        let base = r as u64;
        let start = (base + align - 1) & !(align - 1);
        if start > base {
            lx(11, [base, start - base, 0, 0, 0, 0]);
        }
        let end = start + size;
        if base + total > end {
            lx(11, [end, base + total - end, 0, 0, 0, 0]);
        }
        start
    };
    if !put64(addrp, addr) {
        return KERN_INVALID_ADDRESS;
    }
    KERN_SUCCESS
}

fn now_ns() -> u64 {
    crate::arch::pit::now_ns()
}

fn sleep_ns(f: &SyscallFrame, ns: u64) -> i64 {
    let s = (f.rsp.wrapping_sub(512 + 16)) & !0xF;
    let mut b = [0u8; 16];
    b[0..8].copy_from_slice(&(ns / 1_000_000_000).to_le_bytes());
    b[8..16].copy_from_slice(&(ns % 1_000_000_000).to_le_bytes());
    if copy_out(s, &b).is_err() {
        return KERN_INVALID_ADDRESS;
    }
    match lx(35, [s, 0, 0, 0, 0, 0]) {
        0 => KERN_SUCCESS,
        _ => 14, // KERN_ABORTED
    }
}

/// `mach_wait_until(deadline)`: the deadline in `mach_absolute_time` units (nanoseconds since
/// boot, the commpage's clock).
fn wait_until(f: &SyscallFrame, deadline: u64) -> i64 {
    let now = now_ns();
    if deadline <= now {
        return KERN_SUCCESS;
    }
    sleep_ns(f, deadline - now)
}

// ----------------------------------------------------------------------
// mach_msg
// ----------------------------------------------------------------------

/// `MACH_SEND_MSG`.
const MACH_SEND_MSG: u64 = 1;
/// `MACH_RCV_MSG`.
const MACH_RCV_MSG: u64 = 2;

/// A message header (`mach_msg_header_t`).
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

impl Header {
    /// Reads a header.
    pub fn parse(b: &[u8]) -> Option<Self> {
        let r = |o: usize| -> Option<u32> { Some(u32::from_le_bytes(b.get(o..o + 4)?.try_into().ok()?)) };
        Some(Header { bits: r(0)?, size: r(4)?, remote: r(8)?, local: r(12)?, voucher: r(16)?, id: r(20)? as i32 })
    }

    /// Writes a header.
    pub fn bytes(&self) -> [u8; 24] {
        let mut b = [0u8; 24];
        for (i, v) in [self.bits, self.size, self.remote, self.local, self.voucher, self.id as u32].iter().enumerate() {
            b[i * 4..i * 4 + 4].copy_from_slice(&v.to_le_bytes());
        }
        b
    }
}

/// What the kernel's objects answer: the reply body after the header (NDR record, return
/// code, data); `MIG_BAD_ID` for requests stage 1 does not serve. `dest` 0: a thread port.
pub fn kernel_rpc(dest: u32, id: i32, body: &[u8], ncpu: u32, memsize: u64, pid: u32) -> Vec<u8> {
    let mut r = Vec::new();
    // NDR_record: (0, 0, 0, 0, 1 = little-endian integers, 0, 0, 0)
    r.extend_from_slice(&[0, 0, 0, 0, 1, 0, 0, 0]);
    let rd = |o: usize| body.get(o..o + 4).map(|v| u32::from_le_bytes(v.try_into().unwrap())).unwrap_or(0);
    match (dest, id) {
        // host_info(host, flavor, host_info_outCnt) -> (RetCode, outCnt, data)
        (HOST_SELF, 200) => {
            let flavor = rd(8);
            let want = rd(12) as usize;
            let data: Vec<u32> = match flavor {
                // HOST_BASIC_INFO: max_cpus, avail_cpus, memory_size (32-bit), cpu_type,
                // cpu_subtype, cpu_threadtype, physical_cpu, physical_cpu_max, logical_cpu,
                // logical_cpu_max, max_mem (64-bit)
                1 => alloc::vec![ncpu, ncpu, memsize.min(0x8000_0000) as u32, 0x0100_0007, 8, 1, ncpu, ncpu, ncpu, ncpu, memsize as u32, (memsize >> 32) as u32],
                // HOST_SCHED_INFO: min_timeout, min_quantum (ms)
                3 => alloc::vec![10, 10],
                // HOST_PRIORITY_INFO: kernel, system, server, user, depress, idle, minimum, maximum
                5 => alloc::vec![80, 64, 63, 31, 0, 0, 0, 127],
                _ => Vec::new(),
            };
            if data.is_empty() {
                r.extend_from_slice(&KERN_INVALID_ARGUMENT.to_le_bytes()[..4]);
            } else {
                let n = data.len().min(want);
                r.extend_from_slice(&0u32.to_le_bytes());
                r.extend_from_slice(&(n as u32).to_le_bytes());
                for v in &data[..n] {
                    r.extend_from_slice(&v.to_le_bytes());
                }
            }
        }
        // host_page_size(host) -> (RetCode, vm_size_t page size)
        (HOST_SELF, 202) => {
            r.extend_from_slice(&0u32.to_le_bytes());
            r.extend_from_slice(&4096u64.to_le_bytes());
        }
        // task_info(task, flavor, outCnt): TASK_BASIC_INFO_64 5 / MACH_TASK_BASIC_INFO 20 /
        // TASK_DYLD_INFO 17 (no all-image-infos registered: zeros)
        (TASK_SELF, 3405) => {
            let flavor = rd(8);
            let want = rd(12) as usize;
            let words = match flavor {
                17 => 5,     // task_dyld_info: addr (8), size (8), format (4)
                20 => 12,    // mach_task_basic_info
                5 => 10,     // task_basic_info_64
                _ => 0,
            };
            if words == 0 || want < words {
                r.extend_from_slice(&(KERN_INVALID_ARGUMENT as u32).to_le_bytes());
            } else {
                r.extend_from_slice(&0u32.to_le_bytes());
                r.extend_from_slice(&(words as u32).to_le_bytes());
                r.extend_from_slice(&alloc::vec![0u8; words * 4]);
            }
            let _ = pid;
        }
        // wave15 GN begin: libc's start-up (_init_clock_port) and clock_get_time
        // host_get_clock_service(host, clock_id) -> a send right to the clock (a complex
        // reply: descriptor count, mach_msg_port_descriptor_t {name, pad1, pad2, disposition
        // MACH_MSG_TYPE_PORT_SEND 17, type MACH_MSG_PORT_DESCRIPTOR 0}; no NDR or return code)
        (HOST_SELF, 206) => match rd(8) {
            0 | 1 => {
                r.clear();
                r.extend_from_slice(&1u32.to_le_bytes());
                r.extend_from_slice(&(if rd(8) == 0 { CLOCK_SYSTEM } else { CLOCK_CALENDAR }).to_le_bytes());
                r.extend_from_slice(&[0, 0, 0, 0, 0, 0, 17, 0]);
            }
            _ => r.extend_from_slice(&(KERN_INVALID_ARGUMENT as u32).to_le_bytes()),
        },
        // (wave15 GO: task_get_special_port, semaphore_create/destroy and the port requests
        // to the task port are mach-server's: `mach_msg::server_task_request`)
        // clock_get_time(clock) -> (RetCode, mach_timespec_t {u32 sec, i32 nsec})
        (CLOCK_SYSTEM | CLOCK_CALENDAR, 1000) => {
            let ns = if dest == CLOCK_SYSTEM {
                crate::arch::pit::now_ns()
            } else {
                let (s, n) = crate::arch::rtc::now();
                s.saturating_mul(1_000_000_000).saturating_add(n as u64)
            };
            r.extend_from_slice(&0u32.to_le_bytes());
            r.extend_from_slice(&((ns / 1_000_000_000) as u32).to_le_bytes());
            r.extend_from_slice(&((ns % 1_000_000_000) as u32).to_le_bytes());
        }
        // wave15 GN end
        _ => {
            r.extend_from_slice(&(MIG_BAD_ID as u32).to_le_bytes());
        }
    }
    r
}

/// wave15 GN: whether the kernel's reply to `(dest, id)` carries descriptors
/// (`MACH_MSGH_BITS_COMPLEX`): `host_get_clock_service`'s port.
fn reply_complex(dest: u32, id: i32, body: &[u8]) -> bool {
    dest == HOST_SELF && id == 206 && body.len() == 16
}

/// The trailer a receiver asked for: its size (wave15 GO: `mach_msg::trailer_size`, XNU's
/// `REQUESTED_TRAILER_SIZE`).
pub fn trailer_size(option: u64) -> usize {
    super::mach_msg::trailer_size(option)
}

/// Whether a message to `dest` with id `id` is the kernel's to answer (a kernel object
/// whose request needs kernel data), not mach-server's.
pub fn kernel_object(dest: u32, id: i32) -> bool {
    match dest {
        TASK_SELF => !super::mach_msg::server_task_request(id),
        HOST_SELF | CLOCK_SYSTEM | CLOCK_CALENDAR => true,
        d => thread_port_tid(d as u64).is_some(),
    }
}

/// `mach_msg_trap(msg, option, send_size, rcv_size, rcv_name, timeout, notify)`.
fn mach_msg(f: &SyscallFrame, a: [u64; 6]) -> i64 {
    let [msg, option, send_size, rcv_size, rcv_name, timeout] = super::mac_abi::mach_msg_args(a);
    if option & MACH_SEND_MSG != 0 {
        if send_size < 24 || send_size % 4 != 0 {
            return 0x1000_0008; // MACH_SEND_MSG_TOO_SMALL
        }
        let Ok(hb) = copy_in(msg, 24) else { return 0x1000_0002 }; // MACH_SEND_INVALID_DATA
        let Some(h) = Header::parse(&hb) else { return MACH_SEND_INVALID_HEADER };
        if kernel_object(h.remote, h.id) {
            return kernel_msg(f, [msg, option, send_size, rcv_size, rcv_name, timeout]);
        }
    }
    msg_fwd([msg, option, send_size, rcv_size, rcv_name, timeout])
}

/// wave15 GO: a message for mach-server: the send, the receive, out-of-line regions mapped
/// for the receiver, and the sender's regions given up after the send (`deallocate`).
fn msg_fwd(a: [u64; 6]) -> i64 {
    use super::mach_msg as mm;
    let [msg, mut option, send_size, rcv_size, rcv_name, timeout] = a;
    // The sender's regions to give up once sent: read before the call (a combined receive
    // overwrites the buffer)
    let mut dealloc: Vec<(u64, u64)> = Vec::new();
    if option & MACH_SEND_MSG != 0 && send_size as usize <= mm::MSG_MAX {
        let want = (send_size as usize).min(mm::HEADER + 4 + 16 * mm::DESC_MAX);
        if let Ok(b) = copy_in(msg, want) {
            if let Some(h) = mm::Header::parse(&b) {
                if h.complex() {
                    let mut padded = b.clone();
                    padded.resize(send_size as usize & !3, 0);
                    if let Ok((_, body)) = mm::parse(&padded) {
                        for d in body.descs {
                            match d {
                                mm::Desc::Ool { addr, size, dealloc: true, .. } if size > 0 => dealloc.push((addr, size as u64)),
                                mm::Desc::OolPorts { addr, count, dealloc: true, .. } if count > 0 => dealloc.push((addr, count as u64 * 4)),
                                _ => {}
                            }
                        }
                    }
                }
            }
        }
    }
    let mut sent = false;
    let mut r = lx(crate::ipc::protocol::LX_MACH_MSG, [msg, option, send_size, rcv_size, rcv_name, timeout]);
    loop {
        if option & MACH_SEND_MSG != 0 && !sent && r >= 0 && !(0x1000_0000..0x1000_4000).contains(&r) {
            sent = true;
            for &(addr, size) in &dealloc {
                if let Some((p, n)) = super::mac_abi::page_span(addr, size) {
                    lx(11, [p, n, 0, 0, 0, 0]);
                }
            }
        }
        if r < 0 {
            // the service could not answer (a signal, a restart): Mach's codes for it
            let interrupted = matches!(r, -4 | -512 | -513 | -514 | -516);
            return match (option & MACH_SEND_MSG != 0 && !sent, interrupted) {
                (true, true) => 0x1000_0007,  // MACH_SEND_INTERRUPTED
                (true, false) => 0x1000_0003, // MACH_SEND_INVALID_DEST
                (false, true) => MACH_RCV_INTERRUPTED,
                (false, false) => 0x1000_4009, // MACH_RCV_PORT_DIED
            };
        }
        if r == mm::next::RCV_READY || r == mm::next::SEND_DONE {
            option &= !MACH_SEND_MSG;
            if option & MACH_RCV_MSG == 0 {
                return KERN_SUCCESS;
            }
            r = lx(crate::ipc::protocol::LX_MACH_MSG, [msg, option, 0, rcv_size, rcv_name, timeout]);
            continue;
        }
        if r > 0 && r & mm::next::STAGE == mm::next::STAGE {
            // out-of-line regions: map them in this process, then take the message
            let pages = (r & mm::next::STAGE_PAGES) as u64;
            let len = pages * 4096;
            const PRIVATE_ANON: u64 = 0x02 | 0x20;
            let base = lx(9, [0, len, 3, PRIVATE_ANON, u64::MAX, 0]);
            let base = if base < 0 { 0 } else { base as u64 };
            let r2 = lx(crate::ipc::protocol::LX_MACH_MSG_OOL, [msg, option & !MACH_SEND_MSG, rcv_size, rcv_name, base, if base == 0 { 0 } else { len }]);
            if r2 != KERN_SUCCESS && base != 0 {
                lx(11, [base, len, 0, 0, 0, 0]);
            }
            return if r2 < 0 { 0x1000_4008 } else { r2 };
        }
        return r;
    }
}

/// wave15 GO: a port-right trap for mach-server (the trap number from `rax`); the 7-argument
/// `mach_port_request_notification` is packed into six.
fn port_fwd(f: &SyscallFrame, a: [u64; 6]) -> i64 {
    let trap = super::mac_abi::decode(f.rax).map_or(0, |i| i - super::mac_abi::MACH_BASE);
    let args = if trap == 77 {
        // (task, name, msgid, sync, notify, notifyPoly, previous*): previous on the stack
        let prev = super::mac_layouts::stack_arg_addr(f.rsp, 7).and_then(|p| copy_in(p, 8).ok()).map(|b| u64::from_le_bytes(b[..8].try_into().unwrap()));
        let Some(prev) = prev else { return KERN_INVALID_ADDRESS };
        [trap, (a[0] & 0xFFFF_FFFF) | a[1] << 32, (a[2] & 0xFFFF_FFFF) | a[3] << 32, (a[4] & 0xFFFF_FFFF) | (a[5] & 0xFF) << 32, prev, 0]
    } else {
        [trap, a[0], a[1], a[2], a[3], a[4]]
    };
    let r = lx(crate::ipc::protocol::LX_MACH_PORT, args);
    if r < 0 {
        KERN_FAILURE
    } else {
        r
    }
}

/// wave15 GO: a semaphore trap for mach-server.
fn sem_fwd(f: &SyscallFrame, a: [u64; 6]) -> i64 {
    let trap = super::mac_abi::decode(f.rax).map_or(0, |i| i - super::mac_abi::MACH_BASE);
    match lx(crate::ipc::protocol::LX_MACH_SEM, [trap, a[0], a[1], a[2], a[3], a[4]]) {
        -4 | -512 | -513 | -514 | -516 => 14, // KERN_ABORTED
        r if r < 0 => KERN_FAILURE,
        r => r,
    }
}

/// wave15 GO: signals Mach semaphore `name` of the calling process (`bsdthread_terminate`).
pub fn sem_signal(name: u32) {
    lx(crate::ipc::protocol::LX_MACH_SEM, [33, name as u64, 0, 0, 0, 0]);
}

/// A message to a kernel object (stage 1's answers): the reply goes straight to the
/// caller's receive of it.
fn kernel_msg(f: &SyscallFrame, a: [u64; 6]) -> i64 {
    let [msg, option, send_size, rcv_size, rcv_name, timeout] = a;
    let mut reply: Option<(Header, Vec<u8>)> = None;
    if option & MACH_SEND_MSG != 0 {
        if send_size < 24 || send_size > 64 * 1024 || send_size % 4 != 0 {
            return MACH_SEND_INVALID_HEADER;
        }
        let Ok(b) = copy_in(msg, send_size as usize) else { return MACH_SEND_INVALID_HEADER };
        let Some(h) = Header::parse(&b) else { return MACH_SEND_INVALID_HEADER };
        let dest = h.remote;
        let ncpu = crate::arch::smp::online() as u32;
        let memsize = crate::memory::frame_allocator::FRAME_ALLOCATOR.lock().total_usable_memory();
        let pid = crate::compat::linux::proc::current_ids().1 as u32;
        let body = kernel_rpc(if thread_port_tid(dest as u64).is_some() { 0 } else { dest }, h.id, &b[24..], ncpu, memsize, pid);
        if body.len() == 12 && i32::from_le_bytes(body[8..12].try_into().unwrap()) == MIG_BAD_ID {
            log_msg("kernel object", dest, h.id);
        }
        if h.local != 0 {
            let rh = Header {
                // local: MACH_MSG_TYPE_MOVE_SEND_ONCE (as received); wave15 GN: complex replies
                bits: (0x12 << 8) | if reply_complex(dest, h.id, &body) { 0x8000_0000 } else { 0 },
                size: 24 + body.len() as u32,
                remote: 0,
                local: h.local,
                voucher: 0,
                id: h.id.wrapping_add(100),
            };
            reply = Some((rh, body));
        }
    }
    if option & MACH_RCV_MSG != 0 {
        match reply {
            Some((rh, body)) if rh.local == rcv_name as u32 => {
                let tsize = trailer_size(option);
                let need = rh.size as usize;
                if (rcv_size as usize) < need + tsize {
                    return MACH_RCV_TOO_LARGE;
                }
                let mut out = Vec::with_capacity(need + tsize);
                out.extend_from_slice(&rh.bytes());
                out.extend_from_slice(&body);
                let ids = super::mach_msg::SenderIds::default();
                out.extend_from_slice(&super::mach_msg::trailer(tsize, 0, &ids, 0));
                if copy_out(msg, &out).is_err() {
                    return 0x1000_4008; // MACH_RCV_INVALID_DATA
                }
            }
            _ => {
                // (the reply went to the caller's buffer only in MIG's form; another receive
                // is mach-server's)
                if reply.is_some() {
                    log_msg("reply to another port", rcv_name as u32, 0);
                }
                return msg_fwd([msg, option & !MACH_SEND_MSG, 0, rcv_size, rcv_name, timeout]);
            }
        }
    }
    let _ = f;
    KERN_SUCCESS
}

/// Logs a message the stage 1 kernel cannot deliver (once per destination kind and id).
fn log_msg(what: &str, port: u32, id: i32) {
    static SEEN: spin::Mutex<Vec<(u8, i32)>> = spin::Mutex::new(Vec::new());
    let k = (what.len() as u8, id);
    {
        let mut s = SEEN.lock();
        if s.contains(&k) || s.len() > 256 {
            return;
        }
        s.push(k);
    }
    let prog = crate::task::with_current_task_mut(|t| alloc::string::String::from(t.exe_path())).unwrap_or_default();
    crate::kprintln!("[persona] macOS {}: mach_msg {} port {:#x} id {}: not served by the kernel", prog, what, port, id);
}
