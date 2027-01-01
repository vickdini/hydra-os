//! Native Hydra system calls (`syscall`: number in `rax`, arguments in `rdi`, `rsi`,
//! `rdx`; result in `rax`, negative errno on failure). Numbers as in the kernel's
//! `arch/syscall.rs`.

const SYS_YIELD: u64 = 1;
const SYS_SLEEP: u64 = 2;
const SYS_WRITE: u64 = 3;
const SYS_EXIT: u64 = 4;
const SYS_GETPID: u64 = 5;
const SYS_UPTIME: u64 = 6;
const SYS_IOPL: u64 = 20;
const SYS_PHYSMAP: u64 = 21;
const SYS_DMA_ALLOC: u64 = 22;
const SYS_IRQ_REGISTER: u64 = 23;
const SYS_SVC_REGISTER: u64 = 24;
const SYS_SVC_RECV: u64 = 25;
const SYS_SVC_REPLY: u64 = 26;
const SYS_SVC_CALL: u64 = 27;
const SYS_MAP_ANON: u64 = 28;
const SYS_IRQ_WAIT: u64 = 29;
const SYS_IRQ_ACK: u64 = 30;
const SYS_CLOCK: u64 = 31;
const SYS_SVC_ATTACH: u64 = 32;
const SYS_SVC_GRANT: u64 = 33;
const SYS_SVC_CALL_GRANT: u64 = 34;
const SYS_SVC_SIGNAL: u64 = 35;
const SYS_THREAD_CREATE: u64 = 50;
const SYS_LX_CTL: u64 = 51;
const SYS_LX_REPLY_RECV: u64 = 52;
const SYS_LX_COMPLETE: u64 = 53;
const SYS_LX_READ: u64 = 54;
const SYS_LX_WRITE: u64 = 55;
const SYS_LX_READ_STR: u64 = 56;
const SYS_LX_PROC_INFO: u64 = 57;
const SYS_LX_SVC: u64 = 72;
const SYS_LX_OBJ: u64 = 60;
const SYS_LX_SIG: u64 = 61;
const SYS_LX_TIMER: u64 = 62;
const SYS_LX_SIGTAKE: u64 = 63;
// wave6 G23
const SYS_LX_MEM: u64 = 64;
// wave8 GD
const SYS_SCREEN: u64 = 73;

/// A service message (the kernel's `ipc::service::WireMessage`).
#[repr(C)]
#[derive(Clone, Copy, Default, Debug)]
pub struct Message {
    /// Operation or reply code.
    pub label: u64,
    /// Arguments.
    pub args: [u64; 4],
}

impl Message {
    /// A message with `label` and `args`.
    pub const fn new(label: u64, args: [u64; 4]) -> Self {
        Self { label, args }
    }
}

/// Invokes a raw Hydra syscall with 3 arguments.
///
/// # Arguments
/// * `num` - Syscall number.
/// * `a0` - First argument.
/// * `a1` - Second argument.
/// * `a2` - Third argument.
///
/// # Returns
/// Raw integer return value from `rax`.
///
/// # Safety
/// Executing a syscall can violate memory safety or cause undefined behavior if passed invalid arguments.
#[inline(always)]
unsafe fn syscall3(num: u64, a0: u64, a1: u64, a2: u64) -> i64 {
    let ret: i64;
    core::arch::asm!(
        "syscall",
        inlateout("rax") num as i64 => ret,
        in("rdi") a0,
        in("rsi") a1,
        in("rdx") a2,
        out("rcx") _,
        out("r11") _,
        options(nostack)
    );
    ret
}

/// Invokes a raw Hydra syscall with 4 arguments (the fourth in `r10`).
///
/// # Safety
/// As [`syscall3`].
#[inline(always)]
unsafe fn syscall4(num: u64, a0: u64, a1: u64, a2: u64, a3: u64) -> i64 {
    let ret: i64;
    core::arch::asm!(
        "syscall",
        inlateout("rax") num as i64 => ret,
        in("rdi") a0,
        in("rsi") a1,
        in("rdx") a2,
        in("r10") a3,
        out("rcx") _,
        out("r11") _,
        options(nostack)
    );
    ret
}

/// Converts a raw syscall return integer into a `Result<u64, i64>`.
///
/// # Arguments
/// * `r` - Return code from syscall.
///
/// # Returns
/// `Ok(val)` on non-negative values, `Err(err)` on negative values.
///
/// # Errors
/// Returns `r` if `r < 0`.
fn check(r: i64) -> Result<u64, i64> {
    if r < 0 {
        Err(r)
    } else {
        Ok(r as u64)
    }
}

/// Writes `data` to descriptor `fd` (1: console).
///
/// # Arguments
/// * `fd` - Destination file descriptor.
/// * `data` - Byte slice to write.
pub fn write(fd: u64, data: &[u8]) {
    if !data.is_empty() {
        unsafe { syscall3(SYS_WRITE, fd, data.as_ptr() as u64, data.len() as u64) };
    }
}

/// Ends the process.
///
/// # Arguments
/// * `code` - Exit status code.
///
/// # Returns
/// Does not return (`!`).
pub fn exit(code: u64) -> ! {
    unsafe { syscall3(SYS_EXIT, code, 0, 0) };
    loop {
        core::hint::spin_loop();
    }
}

/// Ends every thread of the process (a program with threads that cannot go on).
///
/// # Returns
/// Does not return (`!`).
pub fn exit_group(code: u64) -> ! {
    unsafe { syscall3(SYS_EXIT, code, 1, 0) };
    loop {
        core::hint::spin_loop();
    }
}

/// Starts a thread of this process at `entry` with stack pointer `stack` and `arg` as its
/// argument (in `rdi`); `entry` must never return (it ends with [`exit`]).
///
/// # Returns
/// The new thread's task ID.
///
/// # Errors
/// Returns negative error code on failure.
///
/// # Safety
/// `stack` must point just past (16-byte aligned, minus 8 for the missing return address)
/// memory the thread alone uses for its stack, and `entry` must follow the C ABI.
pub unsafe fn thread_create(entry: extern "C" fn(u64) -> !, stack: u64, arg: u64) -> Result<u64, i64> {
    check(syscall3(SYS_THREAD_CREATE, entry as usize as u64, stack, arg))
}

/// Linux server: `op` ([`crate::protocol::LX_CTL_ATTACH`]: returns this worker's syscall
/// page; [`crate::protocol::LX_CTL_ONLINE`]: start forwarding).
///
/// # Errors
/// Returns negative error code on failure.
pub fn lx_ctl(op: u64) -> Result<u64, i64> {
    check(unsafe { syscall3(SYS_LX_CTL, op, 0, 0) })
}

/// Linux server: answers the call this worker serves with `result` (`flags`:
/// [`crate::protocol::LX_REPLY_PENDING`], [`crate::protocol::LX_REPLY_NONE`]) and waits for
/// the next call, which is in the syscall page when this returns `Ok`.
///
/// # Errors
/// Returns negative error code on failure.
pub fn lx_reply_recv(result: i64, flags: u64) -> Result<(), i64> {
    check(unsafe { syscall3(SYS_LX_REPLY_RECV, result as u64, flags, 0) }).map(|_| ())
}

/// Linux server: answers pending call `id` with `result`.
///
/// # Errors
/// `-EINVAL` if `id` is not a pending call.
pub fn lx_complete(id: u64, result: i64) -> Result<(), i64> {
    check(unsafe { syscall3(SYS_LX_COMPLETE, id, result as u64, 0) }).map(|_| ())
}

/// Linux server: copies `buf.len()` bytes at `addr` of the caller of call `id` into `buf`.
///
/// # Errors
/// `-EFAULT` for a bad address, `-ESRCH` if `id` is not being served.
pub fn lx_read(id: u64, addr: u64, buf: &mut [u8]) -> Result<(), i64> {
    check(unsafe { syscall4(SYS_LX_READ, id, addr, buf.len() as u64, buf.as_mut_ptr() as u64) }).map(|_| ())
}

/// Linux server: copies `data` to `addr` of the caller of call `id`.
///
/// # Errors
/// `-EFAULT` for a bad address, `-ESRCH` if `id` is not being served.
pub fn lx_write(id: u64, addr: u64, data: &[u8]) -> Result<(), i64> {
    check(unsafe { syscall4(SYS_LX_WRITE, id, addr, data.len() as u64, data.as_ptr() as u64) }).map(|_| ())
}

/// Linux server: copies the NUL-terminated string at `addr` of the caller of call `id`
/// into `buf` (without the NUL) and returns its length.
///
/// # Errors
/// `-EFAULT` for a bad address, `-ENAMETOOLONG` if no NUL is within `buf.len()` bytes.
pub fn lx_read_str(id: u64, addr: u64, buf: &mut [u8]) -> Result<usize, i64> {
    check(unsafe { syscall4(SYS_LX_READ_STR, id, addr, buf.len() as u64, buf.as_mut_ptr() as u64) }).map(|n| n as usize)
}

/// Linux server: process `tgid`'s `[ppid, uid, euid, suid, gid, egid, sgid]`.
///
/// # Errors
/// `-ESRCH` if there is no such process.
pub fn lx_proc_info(tgid: u64) -> Result<[u64; 7], i64> {
    let mut out = [0u64; 7];
    check(unsafe { syscall3(SYS_LX_PROC_INFO, tgid, out.as_mut_ptr() as u64, 0) })?;
    Ok(out)
}

/// w31-s review 1: whether thread `tid` of process `tgid` lives (`SYS_LX_PROC_INFO` with a
/// thread ID).
pub fn lx_thread_alive(tgid: u64, tid: u64) -> bool {
    tid != 0 && check(unsafe { syscall3(SYS_LX_PROC_INFO, tgid, 0, tid) }).is_ok()
}

/// Invokes a raw Hydra syscall with 5 arguments (`rdi`, `rsi`, `rdx`, `r10`, `r8`).
unsafe fn syscall5(num: u64, a0: u64, a1: u64, a2: u64, a3: u64, a4: u64) -> i64 {
    let ret: i64;
    core::arch::asm!(
        "syscall",
        inlateout("rax") num as i64 => ret,
        in("rdi") a0,
        in("rsi") a1,
        in("rdx") a2,
        in("r10") a3,
        in("r8") a4,
        out("rcx") _,
        out("r11") _,
        options(nostack)
    );
    ret
}

/// Linux server: a server-object operation (`SYS_LX_OBJ`, [`crate::protocol::LX_OBJ_INSTALL`]
/// and the others); returns its non-negative result.
///
/// # Errors
/// Returns the negative errno.
pub fn lx_obj(op: u64, a: u64, b: u64, c: u64) -> Result<u64, i64> {
    check(unsafe { syscall4(SYS_LX_OBJ, op, a, b, c) }).map(|v| v as u64)
}

/// Linux server: queues signal `sig` for process `tgid` with `si_code` `code`, the sender
/// `spid`/`suid` and `si_value` `value` (`sig_post`).
///
/// # Errors
/// `-ESRCH` if there is no such process.
pub fn lx_sig(tgid: u64, sig: u32, code: i32, spid: u32, suid: u32, value: u64) -> Result<(), i64> {
    check(unsafe { syscall5(SYS_LX_SIG, tgid, sig as u64, code as i64 as u64, spid as u64 | (suid as u64) << 32, value) }).map(|_| ())
}

/// Linux server (Group 13): `timer_arm` and friends (`op`: [`crate::protocol::LX_TIMER_ARM`],
/// `LX_TIMER_CANCEL`, `LX_TIMER_NOW`); returns the operation's value.
pub fn lx_timer(op: u64, cookie: u64, ns: u64) -> i64 {
    unsafe { syscall3(SYS_LX_TIMER, op, cookie, ns) }
}

/// Linux server (Group 13): `sig_take` (`SYS_LX_SIGTAKE`, signalfd); returns its value or the
/// negative errno.
pub fn lx_sigtake(op: u64, a: u64, b: u64, c: u64) -> i64 {
    unsafe { syscall4(SYS_LX_SIGTAKE, op, a, b, c) }
}

// wave6 G23 begin
/// Memory objects (`SYS_LX_MEM`, see [`crate::mem`]): operation `op` (`LX_MEM_*`); returns
/// its value or the negative errno.
pub fn lx_mem(op: u64, a: u64, b: u64, c: u64, d: u64) -> i64 {
    unsafe { syscall5(SYS_LX_MEM, op, a, b, c, d) }
}
// wave6 G23 end
// wave8 GD begin
/// The display service's screen (`SYS_SCREEN`, `SCREEN_*` in the protocol): operation `op`;
/// returns its value or the negative errno.
pub fn screen(op: u64, a: u64, b: u64) -> i64 {
    unsafe { syscall3(SYS_SCREEN, op, a, b) }
}
// wave8 GD end
/// wave15 GE: the last sample of CPU temperature MSR `msr` (`SYS_MSR_READ`: 0x19C of CPU
/// `cpu` with its core number at bits 40..48, 0x1B1, 0x1A2; services only).
pub fn msr_read(msr: u32, cpu: u32) -> Result<u64, i64> {
    check(unsafe { syscall3(crate::protocol::SYS_MSR_READ, msr as u64, cpu as u64, 0) }).map(|v| v as u64)
}

/// w20-w: firmware file `name` (below `lib/firmware`, or its `.zst` copy) from the pool's
/// Ubuntu root into `buf` (`SYS_FIRMWARE`, the Wi-Fi driver only) -> the file's size
/// (larger than `buf`: only `buf.len()` bytes were written).
pub fn firmware(name: &str, buf: &mut [u8]) -> Result<usize, i64> {
    let mut z = [0u8; 80];
    if name.len() >= z.len() {
        return Err(-36);
    }
    z[..name.len()].copy_from_slice(name.as_bytes());
    check(unsafe { syscall3(crate::protocol::SYS_FIRMWARE, z.as_ptr() as u64, buf.as_mut_ptr() as u64, buf.len() as u64) }).map(|v| v as usize)
}

/// A service's registry operation (`SYS_LX_SVC`, wave 6: [`crate::protocol::LX_SVC_SUBSCRIBE`],
/// `LX_SVC_CLAIM_MAJOR`, `LX_SVC_WHOAMI`, ...); returns its non-negative result.
///
/// # Errors
/// Returns the negative errno.
pub fn lx_svc(op: u64, a: u64, b: u64, c: u64) -> Result<u64, i64> {
    check(unsafe { syscall4(SYS_LX_SVC, op, a, b, c) }).map(|v| v as u64)
}

// w26-p begin: sleep (S3), `src/arch/sleep.rs`
/// The sleep's phase (`protocol::POWER_PHASE_*`) and the count of sleeps completed since
/// boot (`SYS_POWER`).
pub fn power_state() -> (u64, u64) {
    let v = unsafe { syscall3(crate::protocol::SYS_POWER, crate::protocol::POWER_OP_STATE, 0, 0) };
    if v < 0 {
        return (crate::protocol::POWER_PHASE_RUNNING, 0);
    }
    (v as u64 & 0xFF, v as u64 >> 8)
}

/// Waits while the machine is suspending or asleep (a request that came to a suspended
/// driver: the device is back when this returns), at most 120 s.
pub fn power_wait() {
    unsafe { syscall3(crate::protocol::SYS_POWER, crate::protocol::POWER_OP_WAIT, 0, 0) };
}

/// w28-f: for a driver that answered its suspend with 0 and does no work until the machine
/// is back (the USB function drivers, which the kernel starts afresh after the wake):
/// waits while the phase is suspending, answering every request on `endpoint` at once
/// meanwhile instead of leaving it unread: `MSG_NET_*` requests (net-server's) get
/// `MSG_NET_REPLY [-EAGAIN]`, the others `reply_label [-EAGAIN]`, sleep messages their usual
/// answer, the supervisor's ping its pong. (Before, such a driver sat in [`power_wait`] and
/// each caller waited out its deadline: net-server's status poll of `wlan0` on the NUC,
/// 2026-12-26, while linux-server waited on net-server inside a hand-off.)
pub fn power_wait_serving(endpoint: u32, reply_label: u32, name: &str) {
    let mut answered = 0u64;
    let start = uptime_ticks();
    loop {
        let (phase, _) = power_state();
        if phase != crate::protocol::POWER_PHASE_SUSPENDING || uptime_ticks() > start + 12_000 {
            break;
        }
        match svc_recv_notify(endpoint, 5) {
            Ok((0, _)) => {}
            Ok((id, m)) => {
                let label = m.label as u32;
                let r = if let Some(r) = power_reply(&m, name) {
                    r
                } else if label == crate::protocol::MSG_SUPERVISOR_PING {
                    Message::new(crate::protocol::MSG_SUPERVISOR_PONG as u64, [m.args[0], 1, 0, 0])
                } else {
                    answered += 1;
                    let l = if (crate::protocol::MSG_NET_TRANSMIT..crate::protocol::MSG_NET_REPLY).contains(&label) { crate::protocol::MSG_NET_REPLY } else { reply_label };
                    Message::new(l as u64, [(-11i64) as u64, 0, 0, 0])
                };
                let _ = svc_reply(endpoint, id, &r);
            }
            Err(_) => sleep_ms(5),
        }
    }
    if answered != 0 {
        crate::println!("[{}] {} request(s) answered EAGAIN while the machine slept", name, answered);
    }
}

/// Whether `m` is a sleep message (`MSG_POWER_SUSPEND` or `MSG_POWER_RESUME`).
pub fn is_power(m: &Message) -> bool {
    matches!(m.label as u32, crate::protocol::MSG_POWER_SUSPEND | crate::protocol::MSG_POWER_RESUME)
}

/// The sleep protocol of a driver whose device is reached through another driver (the USB
/// function drivers): its reply to `m` if `m` is a sleep message. After answering a
/// suspend with 0 the caller calls [`power_wait`] (it does no work while the machine is
/// asleep; after S3 the kernel starts it afresh). `name`: for the log.
pub fn power_reply(m: &Message, name: &str) -> Option<Message> {
    let label = m.label as u32;
    let status: i64 = if label == crate::protocol::MSG_POWER_SUSPEND {
        if m.args[0] == 1 {
            crate::println!("[{}] suspend refused (test switch)", name);
            -16
        } else {
            0
        }
    } else if label == crate::protocol::MSG_POWER_RESUME {
        0
    } else {
        return None;
    };
    Some(Message::new(crate::protocol::MSG_POWER_REPLY as u64, [status as u64, 0, 0, 0]))
}

/// The sleep protocol for a driver served by [`crate::Server::serve`] whose device the
/// kernel starts afresh after S3 (or always, `restart` drivers): [`PowerGate::before`] takes
/// the sleep messages; a request while asleep waits for the machine to be back and is
/// refused (-11) when it went through S3 (the device was reset: the new instance serves the
/// caller's retry), else served.
#[derive(Default)]
pub struct PowerGate {
    pub asleep: bool,
    sleeps_at: u64,
}

impl PowerGate {
    /// The reply to `m` if this gate answers it. `suspend`: stops the device's DMA (0, or a
    /// negative errno: the sleep is given up); `err_label`: the label of the driver's
    /// replies (for the refusal).
    pub fn before(&mut self, m: &Message, name: &str, err_label: u32, suspend: impl FnOnce() -> i64) -> Option<Message> {
        let label = m.label as u32;
        if label == crate::protocol::MSG_POWER_SUSPEND {
            let mut r = power_reply(m, name)?;
            if r.args[0] == 0 {
                let s = suspend();
                r.args[0] = s as u64;
                if s == 0 {
                    self.asleep = true;
                    self.sleeps_at = power_state().1;
                    crate::println!("[{}] suspended", name);
                }
            }
            return Some(r);
        }
        if label == crate::protocol::MSG_POWER_RESUME {
            self.asleep = false;
            return power_reply(m, name);
        }
        if !self.asleep || label == crate::protocol::MSG_SUPERVISOR_PING {
            return None;
        }
        power_wait();
        if power_state().1 != self.sleeps_at {
            return Some(Message::new(err_label as u64, [(-11i64) as u64, 0, 0, 0]));
        }
        self.asleep = false;
        None
    }
}
// w26-p end

/// Gives up the rest of the time slice.
pub fn yield_now() {
    unsafe { syscall3(SYS_YIELD, 0, 0, 0) };
}

/// Sleeps for `ms` milliseconds.
///
/// # Arguments
/// * `ms` - Duration to sleep in milliseconds.
pub fn sleep_ms(ms: u64) {
    unsafe { syscall3(SYS_SLEEP, ms, 0, 0) };
}

/// Process id.
///
/// # Returns
/// Current process ID.
pub fn getpid() -> u64 {
    unsafe { syscall3(SYS_GETPID, 0, 0, 0) as u64 }
}

/// Timer ticks since boot (100 Hz).
///
/// # Returns
/// Number of 100 Hz timer ticks since boot.
pub fn uptime_ticks() -> u64 {
    unsafe { syscall3(SYS_UPTIME, 0, 0, 0) as u64 }
}

/// Maps `len` bytes of zeroed private memory.
///
/// # Arguments
/// * `len` - Number of bytes to map.
///
/// # Returns
/// Virtual address of the mapped region on success.
///
/// # Errors
/// Returns negative error code on failure.
pub fn map_anon(len: usize) -> Result<u64, i64> {
    check(unsafe { syscall3(SYS_MAP_ANON, len as u64, 0, 0) })
}

/// Allows this driver to use I/O ports.
///
/// # Returns
/// `Ok(())` on success.
///
/// # Errors
/// Returns negative error code on failure.
pub fn iopl() -> Result<(), i64> {
    check(unsafe { syscall3(SYS_IOPL, 3, 0, 0) }).map(|_| ())
}

/// Maps device memory the supervisor granted this driver.
///
/// # Arguments
/// * `phys` - Physical address to map.
/// * `len` - Length of the physical memory range in bytes.
///
/// # Returns
/// Pointer to mapped virtual address on success.
///
/// # Errors
/// Returns negative error code on failure.
pub fn physmap(phys: u64, len: usize) -> Result<*mut u8, i64> {
    check(unsafe { syscall3(SYS_PHYSMAP, phys, len as u64, 0) }).map(|a| a as *mut u8)
}

/// Allocates physically contiguous memory for DMA: `(address, physical address)`.
///
/// # Arguments
/// * `len` - Number of bytes to allocate.
///
/// # Returns
/// Tuple of `(virtual_pointer, physical_address)` on success.
///
/// # Errors
/// Returns negative error code on failure.
pub fn dma_alloc(len: usize) -> Result<(*mut u8, u64), i64> {
    let mut phys = 0u64;
    let addr = check(unsafe { syscall3(SYS_DMA_ALLOC, len as u64, &mut phys as *mut u64 as u64, 0) })?;
    Ok((addr as *mut u8, phys))
}

/// Routes interrupt line `irq` to this driver.
///
/// # Arguments
/// * `irq` - Hardware IRQ line number.
///
/// # Returns
/// `Ok(())` on success.
///
/// # Errors
/// Returns negative error code on failure.
pub fn irq_register(irq: u8) -> Result<(), i64> {
    check(unsafe { syscall3(SYS_IRQ_REGISTER, irq as u64, 0, 0) }).map(|_| ())
}

/// Unmasks `irq` and waits up to `timeout_ticks` (0: forever) for it.
///
/// # Arguments
/// * `irq` - Hardware IRQ line number.
/// * `timeout_ticks` - Timeout in 100 Hz ticks (0 for indefinite wait).
///
/// # Returns
/// Count of interrupts that arrived (0 on timeout) on success.
///
/// # Errors
/// Returns negative error code on failure.
pub fn irq_wait(irq: u8, timeout_ticks: u64) -> Result<u32, i64> {
    check(unsafe { syscall3(SYS_IRQ_WAIT, irq as u64, timeout_ticks, 0) }).map(|n| n as u32)
}

/// Unmasks `irq` after servicing the device, without waiting.
///
/// # Arguments
/// * `irq` - Hardware IRQ line number.
///
/// # Returns
/// Count of interrupts that arrived since last wait/acknowledgement on success.
///
/// # Errors
/// Returns negative error code on failure.
pub fn irq_ack(irq: u8) -> Result<u32, i64> {
    check(unsafe { syscall3(SYS_IRQ_ACK, irq as u64, 0, 0) }).map(|n| n as u32)
}

/// Wall-clock time: `(seconds since 1970, nanoseconds)`.
///
/// # Returns
/// Tuple of `(seconds_since_epoch, nanoseconds)`.
pub fn clock() -> (u64, u32) {
    let mut t = [0u64; 2];
    unsafe { syscall3(SYS_CLOCK, t.as_mut_ptr() as u64, 0, 0) };
    (t[0], t[1] as u32)
}

/// Maps the window of service `endpoint`, which this driver uses.
///
/// # Arguments
/// * `endpoint` - Target service endpoint ID.
///
/// # Returns
/// Base virtual address of the attached service window on success.
///
/// # Errors
/// Returns negative error code on failure.
pub fn svc_attach(endpoint: u32) -> Result<u64, i64> {
    check(unsafe { syscall3(SYS_SVC_ATTACH, endpoint as u64, 0, 0) })
}

/// Becomes the server of `endpoint`; returns the service window's address.
///
/// # Arguments
/// * `endpoint` - Service endpoint ID.
///
/// # Returns
/// Base virtual address of the registered service window on success.
///
/// # Errors
/// Returns negative error code on failure.
pub fn svc_register(endpoint: u32) -> Result<u64, i64> {
    check(unsafe { syscall3(SYS_SVC_REGISTER, endpoint as u64, 0, 0) })
}

/// Waits for the next request to `endpoint`.
///
/// # Returns
/// `(request ID, request)`: the reply names the ID ([`svc_reply`]). Several requests may be
/// taken before answering them, and answered in any order.
///
/// # Errors
/// Returns negative error code on failure.
pub fn svc_recv(endpoint: u32) -> Result<(u64, Message), i64> {
    let mut m = Message::default();
    let id = check(unsafe { syscall3(SYS_SVC_RECV, endpoint as u64, &mut m as *mut Message as u64, 0) })?;
    Ok((id, m))
}

/// As [`svc_recv`], but also returns notifications raised for this server (the kernel's
/// `MSG_SVC_NOTIFY` with the bits in `args[0]`, request ID 0, no reply), and gives up after
/// `timeout_ticks` (0: never) with ID 0 and no bits.
///
/// # Errors
/// Returns negative error code on failure.
pub fn svc_recv_notify(endpoint: u32, timeout_ticks: u64) -> Result<(u64, Message), i64> {
    let mut m = Message::default();
    let flags = crate::protocol::RECV_NOTIFY | timeout_ticks;
    let id = check(unsafe { syscall3(SYS_SVC_RECV, endpoint as u64, &mut m as *mut Message as u64, flags) })?;
    Ok((id, m))
}

/// Rings the doorbell of the kernel client of `endpoint` (which this process serves) with
/// `bits` (net-server: socket readiness changed).
pub fn svc_signal(endpoint: u32, bits: u64) {
    unsafe { syscall3(SYS_SVC_SIGNAL, endpoint as u64, bits, 0) };
}

/// Answers request `id` taken on `endpoint` (0: the oldest one taken and unanswered).
///
/// # Errors
/// Returns negative error code on failure.
pub fn svc_reply(endpoint: u32, id: u64, reply: &Message) -> Result<(), i64> {
    check(unsafe { syscall3(SYS_SVC_REPLY, endpoint as u64, reply as *const Message as u64, id) }).map(|_| ())
}

/// Most address ranges lent with one call (the kernel's `ipc::service::GRANT_RANGES`).
pub const GRANT_RANGES: usize = 4;

/// Most physical segments one grant has (the kernel's `GRANT_PAGES`).
pub const GRANT_SEGMENTS_MAX: usize = 72;

/// The argument block of [`svc_call_grant`] (the kernel's `GrantCall`).
#[repr(C)]
struct GrantCall {
    msg: Message,
    timeout: u64,
    n: u64,
    flags: u64,
    ranges: [[u64; 2]; GRANT_RANGES],
}

/// Calls another service lending it `ranges` of this process's memory for the request
/// (the pages are pinned until it answers; a disk driver points its device's DMA at
/// them). `server_writes`: the server fills them (a read).
///
/// # Errors
/// Returns negative error code on failure or timeout (`-EINVAL` from a server that does
/// not take grants for this request).
pub fn svc_call_grant(endpoint: u32, request: Message, timeout_ticks: u64, ranges: &[(u64, u64)], server_writes: bool) -> Result<Message, i64> {
    let mut gc = GrantCall { msg: request, timeout: timeout_ticks, n: ranges.len().min(GRANT_RANGES) as u64, flags: server_writes as u64, ranges: [[0; 2]; GRANT_RANGES] };
    for (d, r) in gc.ranges.iter_mut().zip(ranges.iter()) {
        *d = [r.0, r.1];
    }
    check(unsafe { syscall3(SYS_SVC_CALL_GRANT, endpoint as u64, &mut gc as *mut GrantCall as u64, 0) })?;
    Ok(gc.msg)
}

/// The physical segments `(address, length)` lent with request `id` (being served on
/// `endpoint`), in the order of the lent bytes; returns how many were stored in `out`.
///
/// # Errors
/// `-EINVAL` if the request lends nothing or is not being served.
pub fn svc_grant(endpoint: u32, id: u64, out: &mut [(u64, u64); GRANT_SEGMENTS_MAX]) -> Result<usize, i64> {
    check(unsafe { syscall3(SYS_SVC_GRANT, endpoint as u64, id, out.as_mut_ptr() as u64) }).map(|n| n as usize)
}

/// Calls another service; `timeout_ticks` 0 means the kernel's default.
///
/// # Arguments
/// * `endpoint` - Target service endpoint ID.
/// * `request` - Request message payload.
/// * `timeout_ticks` - Timeout in ticks (0 for default).
///
/// # Returns
/// Reply [`Message`] on success.
///
/// # Errors
/// Returns negative error code on failure or timeout.
pub fn svc_call(endpoint: u32, request: Message, timeout_ticks: u64) -> Result<Message, i64> {
    let mut m = request;
    check(unsafe { syscall3(SYS_SVC_CALL, endpoint as u64, &mut m as *mut Message as u64, timeout_ticks) })?;
    Ok(m)
}

// wave6 G21 begin: restart support (`SYS_LX_SVC` ops 16..23, kernel `lx::restart`)

/// Linux service: maps this service's kept-state object of `size` bytes (at most 2 MiB),
/// zeroed the first time and after the restart ladder reset it; the same memory for every
/// later instance. Check it with [`crate::kept::Kept::open`] before use.
///
/// # Errors
/// `-EINVAL` (size), `-EBUSY` (another size than the existing object's), `-ENOMEM`.
pub fn lx_svc_kept(size: usize) -> Result<*mut u8, i64> {
    check(unsafe { syscall4(SYS_LX_SVC, crate::protocol::LX_SVC_KEPT, size as u64, 0, 0) }).map(|a| a as *mut u8)
}

/// Linux service: the live objects of this service from slot `start` on (a restarted
/// instance rebinds them), into `out`; returns how many.
///
/// # Errors
/// Returns the negative errno.
pub fn lx_svc_list(out: &mut [crate::protocol::LxSvcObj], start: u32) -> Result<usize, i64> {
    check(unsafe { syscall4(SYS_LX_SVC, crate::protocol::LX_SVC_LIST, out.as_mut_ptr() as u64, out.len() as u64, start as u64) }).map(|n| n as usize)
}

/// Linux service: the object in `slot` cannot be rebound (it goes stale).
///
/// # Errors
/// Returns the negative errno.
pub fn lx_svc_dead(slot: u32) -> Result<(), i64> {
    check(unsafe { syscall4(SYS_LX_SVC, crate::protocol::LX_SVC_DEAD, slot as u64, 0, 0) }).map(|_| ())
}

/// Linux service: adopt every listed object not marked dead (a Transparent restart; call
/// before `LX_CTL_ONLINE`).
///
/// # Errors
/// `-EINVAL` when there is nothing to adopt (a first start, or not a Transparent restart).
pub fn lx_svc_adopt() -> Result<(), i64> {
    check(unsafe { syscall4(SYS_LX_SVC, crate::protocol::LX_SVC_ADOPT, 0, 0, 0) }).map(|_| ())
}

/// Linux service: `configured class | current class << 4 | crashes << 8 | kept new << 24`
/// (classes: 0 Transparent, 1 FailObjects, 2 EndLinux).
///
/// # Errors
/// Returns the negative errno.
pub fn lx_svc_info() -> Result<u64, i64> {
    check(unsafe { syscall4(SYS_LX_SVC, crate::protocol::LX_SVC_INFO, 0, 0, 0) }).map(|v| v as u64)
}
// wave6 G21 end
