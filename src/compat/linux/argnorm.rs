//! # 32-bit system call arguments (w19-a)
//!
//! Linux declares many system call arguments as `int` or `unsigned int` (descriptors,
//! socket levels, `ioctl` and `fcntl` commands, flags). The x86-64 calling convention leaves
//! the upper half of a register that carries a 32-bit value undefined, and Linux's system
//! call wrappers (`SYSCALL_DEFINE`: `__SC_CAST` to the declared type) ignore it: only the
//! low 32 bits count, sign-extended for `int`, zero-extended for `unsigned int`.
//!
//! Hydra read such arguments as 64-bit values, so a caller whose register had garbage in
//! the upper half got another descriptor number. Seen on the NUC (wave 19, 19-A): glycin
//! (gdk-pixbuf's SVG loader, Rust) called `ioctl(8, FIONBIO, ..)` with `rdi` =
//! `0x9_0000_0008` (the `[8, 9]` pair of its `socketpair` loaded as one 64-bit word), and
//! the kernel answered `EBADF`: every SVG icon in GTK programs failed to load (GParted's
//! empty toolbar). musl's `ioctl(int fd, int req, ..)` likewise sign-extends a request with
//! bit 31 set (`0xffff_ffff_8004_5430` for `TIOCGPTN`), which Linux reads as `0x8004_5430`.
//!
//! [`normalize`] cuts the 32-bit arguments of the calls in [`spec`] to what Linux reads,
//! before the call is routed (`crate::lx`) or dispatched; the caller restores the
//! registers afterwards ([`restore`]): the program's registers other than `rax`, `rcx` and
//! `r11` must come back unchanged (inline-assembly callers keep values in them). Seccomp
//! filters and tracers see the registers as the program left them, as on Linux.
//!
//! Descriptors are read as `int` (sign-extended) even where Linux says `unsigned int`: the
//! two differ only for values at or above 2^31, never an open descriptor, and the kernel's
//! code compares descriptors with negative constants (`AT_FDCWD`, -1). Arguments a program
//! may pass as -1 meaning "none" in a 64-bit register (`uid_t` and `gid_t` of `fchown`,
//! `close_range`'s upper bound) are left as they are.

/// The argument is used as it is (64 bits, or not a number).
const W: u16 = 0;
/// `int`: the low 32 bits, sign-extended.
const I: u16 = 1;
/// `unsigned int`: the low 32 bits, zero-extended.
const U: u16 = 2;

/// Packs the six argument kinds (2 bits each, argument 0 lowest).
const fn s(a: [u16; 6]) -> u16 {
    a[0] | a[1] << 2 | a[2] << 4 | a[3] << 6 | a[4] << 8 | a[5] << 10
}

/// The 32-bit arguments of x86-64 Linux call `nr` (packed by [`s`]; 0: none are).
pub const fn spec(nr: u64) -> u16 {
    match nr {
        // read, write, pread64, pwrite64, readv, writev, close, fstat, fsync, fdatasync,
        // ftruncate, fchdir, fstatfs, readahead, the f*xattr calls, fadvise64, syncfs,
        // timerfd_gettime, signalfd, preadv, pwritev, preadv2, pwritev2, openat2,
        // landlock_add_rule, process_madvise, process_mrelease, accept, getsockname,
        // getpeername, select, pselect6, mkdirat, mknodat, futimesat, readlinkat, fchmodat
        0 | 1 | 17 | 18 | 19 | 20 | 3 | 5 | 74 | 75 | 77 | 81 | 138 | 187 | 190 | 193 | 196 | 199 | 221 | 306 | 287 | 282
        | 295 | 296 | 327 | 328 | 437 | 445 | 440 | 448 | 43 | 51 | 52 | 23 | 270 | 258 | 259 | 261 | 267 | 268 => s([I, W, W, W, W, W]),
        // poll(fds, unsigned nfds, int timeout)
        7 => s([W, U, I, W, W, W]),
        // ppoll(fds, unsigned nfds, ..)
        271 => s([W, U, W, W, W, W]),
        // lseek(fd, offset, unsigned whence)
        8 => s([I, W, U, W, W, W]),
        // mmap(.., fd, offset): the descriptor (ignored for an anonymous mapping)
        9 => s([W, W, W, W, I, W]),
        // ioctl(fd, unsigned cmd, arg), fcntl(fd, unsigned cmd, arg), flock(fd, unsigned
        // cmd), fchmod(fd, mode)
        16 | 72 | 73 | 91 => s([I, U, W, W, W, W]),
        // fchown(fd, uid, gid): the IDs stay (-1: unchanged)
        93 => s([I, W, W, W, W, W]),
        // dup, dup2, dup3
        32 => s([I, W, W, W, W, W]),
        33 => s([I, I, W, W, W, W]),
        292 => s([I, I, I, W, W, W]),
        // sendfile(out, in, ..), tee(in, out, len, unsigned flags)
        40 => s([I, I, W, W, W, W]),
        276 => s([I, I, W, U, W, W]),
        // socket, socketpair (family, type, protocol)
        41 | 53 => s([I, I, I, W, W, W]),
        // connect, bind (fd, addr, int len)
        42 | 49 => s([I, W, I, W, W, W]),
        // sendto(fd, buf, len, unsigned flags, addr, int len)
        44 => s([I, W, W, U, W, I]),
        // recvfrom(fd, buf, len, unsigned flags, ..)
        45 => s([I, W, W, U, W, W]),
        // sendmsg, recvmsg (fd, msg, unsigned flags)
        46 | 47 => s([I, W, U, W, W, W]),
        // shutdown, listen (fd, int)
        48 | 50 => s([I, I, W, W, W, W]),
        // setsockopt(fd, level, name, val, int len), getsockopt(fd, level, name, ..)
        54 => s([I, I, I, W, I, W]),
        55 => s([I, I, I, W, W, W]),
        // accept4(fd, addr, len, int flags)
        288 => s([I, W, W, I, W, W]),
        // recvmmsg, sendmmsg (fd, vec, unsigned vlen, unsigned flags, ..)
        299 | 307 => s([I, W, U, U, W, W]),
        // getdents, getdents64 (fd, buf, unsigned count)
        78 | 217 => s([I, W, U, W, W, W]),
        // epoll_wait, epoll_pwait (epfd, events, int max, int timeout, ..)
        232 | 281 => s([I, W, I, I, W, W]),
        // epoll_pwait2 (epfd, events, int max, ..)
        441 => s([I, W, I, W, W, W]),
        // epoll_ctl(epfd, op, fd, event)
        233 => s([I, I, I, W, W, W]),
        // inotify_add_watch(fd, path, u32 mask), inotify_rm_watch(fd, int wd)
        254 => s([I, W, U, W, W, W]),
        255 => s([I, I, W, W, W, W]),
        // openat(dfd, path, int flags, mode)
        257 => s([I, W, I, W, W, W]),
        // fchownat(dfd, path, uid, gid, int flags)
        260 => s([I, W, W, W, I, W]),
        // newfstatat(dfd, path, buf, int flags), utimensat(dfd, path, times, int flags)
        262 | 280 => s([I, W, W, I, W, W]),
        // unlinkat(dfd, path, int flags), faccessat(dfd, path, int mode)
        263 | 269 => s([I, W, I, W, W, W]),
        // renameat(olddfd, old, newdfd, new)
        264 => s([I, W, I, W, W, W]),
        // linkat(olddfd, old, newdfd, new, int flags)
        265 => s([I, W, I, W, I, W]),
        // symlinkat(old, newdfd, new)
        266 => s([W, I, W, W, W, W]),
        // faccessat2(dfd, path, int mode, int flags)
        439 => s([I, W, I, I, W, W]),
        // fchmodat2(dfd, path, mode, unsigned flags)
        452 => s([I, W, W, U, W, W]),
        // renameat2(olddfd, old, newdfd, new, unsigned flags)
        316 => s([I, W, I, W, U, W]),
        // statx(dfd, path, unsigned flags, unsigned mask, buf)
        332 => s([I, W, U, U, W, W]),
        // splice(in, off, out, off, len, unsigned flags), copy_file_range(in, off, out, off,
        // len, unsigned flags)
        275 | 326 => s([I, W, I, W, W, U]),
        // sync_file_range(fd, off, n, unsigned flags), vmsplice(fd, iov, n, unsigned flags)
        277 | 278 => s([I, W, W, U, W, W]),
        // fallocate(fd, int mode, ..), timerfd_settime(fd, int flags, ..), setns(fd, int
        // nstype)
        285 | 286 | 308 => s([I, I, W, W, W, W]),
        // signalfd4(fd, mask, size, int flags)
        289 => s([I, W, W, I, W, W]),
        // fanotify_mark(fd, unsigned flags, mask, dfd, path)
        301 => s([I, U, W, I, W, W]),
        // finit_module(fd, args, int flags)
        313 => s([I, W, I, W, W, W]),
        // pidfd_send_signal(pidfd, int sig, info, unsigned flags)
        424 => s([I, I, W, U, W, W]),
        // io_uring_enter(fd, unsigned to_submit, unsigned min, unsigned flags, ..)
        426 => s([I, U, U, U, W, W]),
        // io_uring_register(fd, unsigned op, arg, unsigned n)
        427 => s([I, U, W, U, W, W]),
        // open_tree(dfd, path, unsigned flags), fspick(dfd, path, unsigned flags)
        428 | 433 => s([I, W, U, W, W, W]),
        // move_mount(from_dfd, from, to_dfd, to, unsigned flags)
        429 => s([I, W, I, W, U, W]),
        // fsconfig(fd, unsigned cmd, key, value, int aux)
        431 => s([I, U, W, W, I, W]),
        // fsmount(fd, unsigned flags, unsigned attrs)
        432 => s([I, U, U, W, W, W]),
        // pidfd_getfd(pidfd, int fd, unsigned flags)
        438 => s([I, I, U, W, W, W]),
        // mount_setattr(dfd, path, unsigned flags, ..)
        442 => s([I, W, U, W, W, W]),
        // landlock_restrict_self(fd, u32 flags)
        446 => s([I, U, W, W, W, W]),
        // w19-a (review 1, M3): descriptor-making calls, signals, waits, clocks, limits
        // pipe2(fds, int flags), umount2(name, int flags)
        293 | 166 => s([W, I, W, W, W, W]),
        // eventfd(unsigned count), eventfd2(unsigned count, int flags)
        284 => s([U, W, W, W, W, W]),
        290 => s([U, I, W, W, W, W]),
        // epoll_create(int size), epoll_create1(int flags), inotify_init1(int flags),
        // clock_settime, clock_gettime, clock_getres (clockid_t), prctl(int option, ..),
        // arch_prctl(int code, addr)
        213 | 291 | 294 | 227 | 228 | 229 | 157 | 158 => s([I, W, W, W, W, W]),
        // timerfd_create(int clockid, int flags), kill(pid, int sig), tkill(tid, int sig),
        // clock_nanosleep(clockid, int flags, ..)
        283 | 62 | 200 | 230 => s([I, I, W, W, W, W]),
        // tgkill(tgid, pid, int sig)
        234 => s([I, I, I, W, W, W]),
        // memfd_create(name, unsigned flags)
        319 => s([W, U, W, W, W, W]),
        // getrandom(buf, count, unsigned flags)
        318 => s([W, W, U, W, W, W]),
        // pidfd_open(pid, unsigned flags), prlimit64(pid, unsigned resource, ..)
        434 | 302 => s([I, U, W, W, W, W]),
        // wait4(pid, status, int options, rusage)
        61 => s([I, W, I, W, W, W]),
        // rt_sigaction(int sig, ..), rt_sigprocmask(int how, ..)
        13 | 14 => s([I, W, W, W, W, W]),
        // madvise(start, len, int behavior) (mprotect's prot and mount's flags are unsigned
        // long in Linux: as they are)
        28 => s([W, W, I, W, W, W]),
        // futex(uaddr, int op, u32 val, timeout or val2, uaddr2, u32 val3) (val2 is cut
        // by the operations that take it, as Linux does)
        202 => s([W, I, U, W, W, U]),
        _ => 0,
    }
}

/// Argument `v` read as kind `k` ([`I`], [`U`], [`W`]).
#[inline]
const fn cut(v: u64, k: u16) -> u64 {
    match k {
        I => v as u32 as i32 as i64 as u64,
        U => v as u32 as u64,
        _ => v,
    }
}

/// Cuts the 32-bit arguments of call `nr` in `args` (as Linux reads them). Returns the
/// arguments as they were, if any changed (for [`restore`]).
#[inline]
pub fn normalize(nr: u64, args: &mut [u64; 6]) -> Option<[u64; 6]> {
    let sp = spec(nr);
    if sp == 0 {
        return None;
    }
    let old = *args;
    let mut changed = false;
    for (i, a) in args.iter_mut().enumerate() {
        let v = cut(*a, (sp >> (2 * i)) & 3);
        changed |= v != *a;
        *a = v;
    }
    changed.then_some(old)
}

/// Puts back the original arguments `old` ([`normalize`]'s answer) in `args` after the
/// call, where the call left the cut value in place (a call that set a register itself
/// keeps what it set).
#[inline]
pub fn restore(nr: u64, args: &mut [u64; 6], old: &[u64; 6]) {
    let sp = spec(nr);
    for (i, a) in args.iter_mut().enumerate() {
        if *a == cut(old[i], (sp >> (2 * i)) & 3) {
            *a = old[i];
        }
    }
}
