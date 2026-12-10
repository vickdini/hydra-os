# 32-bit (ia32) Linux programs: design

Wave 16, group 16-I (Steam stage S2, part 1). Status: part 1 is being built; this note
says what part 1 does and what is left for part 2. `docs/steam-plan.md` section 3 has
the S2 row; section 8 lists what existed before (no ELF32 loader, `int $0x80` served
only calls 243/244 for Wine).

## 1. What a 32-bit process is

- **A task flag, not a personality.** An i386 program is a Linux program: same process
  table, same services, same ABAC, Landlock, namespaces and seccomp. The task carries
  `Task::ia32` (`task::tcb::Ia32State`): `on` says the program is 32-bit; the rest is
  per-call scratch (below). `TaskPersonality` stays `Linux`, so every check that keys on
  the personality applies unchanged.
- **Set at exec.** `execve` loads an `ELFCLASS32`/`EM_386` file with the ELF32 loader
  (`task::elf32`). Its `Mm` comes back with `limit32` set, and `commit` turns `ia32.on` on
  (off for a 64-bit program). Clones and forks inherit it.
- **Code and data segments.** The task runs in compatibility mode on Hydra's existing
  32-bit user code segment `0x23` (the one Wine's WoW64 uses), with `ds`, `es` and `ss` =
  `0x2b` as Linux's `start_thread_ia32` sets them. `gs` holds the glibc TLS selector set
  with `set_thread_area` (GDT entries 12-14, already kept per thread by
  `arch::segments`).
- **Address-space limit.** A 32-bit process may only use addresses below 4 GiB, and of
  those only what Hydra leaves to programs: the low window `[64 KiB, low_user_end())`
  (2 GiB on current machines; the kernel keeps the slots above it identity-mapped). `Mm`
  gets `limit32`: an `mmap` without a usable hint is placed top-down below
  `low_user_end() - 8 MiB stack - 64 MiB gap`, `mremap` likewise, and a hint above the
  window is ignored. `MAP_FIXED` inside the 4 GiB range works where the slot is the
  program's. Large-address-aware 3-4 GiB layouts are not possible until the kernel stops
  identity-mapping slots 2-3 (a known limit since the Wine work).
- **Layout.** Non-PIE executables load at their link address (usually `0x08048000`), PIE
  ones two thirds up the window (`elf32::pie_base32`: `0x55555000` with 2 GiB, as Linux's
  32-bit `ELF_ET_DYN_BASE` is two thirds of its 3 GiB), or where `mmap` finds room for a
  very large one, the interpreter
  (`/lib/ld-linux.so.2`) wherever `mmap` puts it, the 8 MiB stack just below
  `low_user_end()`, `brk` after the executable.

## 2. Entry paths

| Path | Part 1 | Part 2 |
|---|---|---|
| `int $0x80` | **yes**: the i386 table for a 32-bit task | — |
| `sysenter` through a vDSO `__kernel_vsyscall` | no: `IA32_SYSENTER_CS` stays 0 (#GP, SIGSEGV) | 32-bit vDSO page with `__kernel_vsyscall`, `__vdso_clock_gettime(64)`, `gettimeofday`, `time`; `AT_SYSINFO` and `AT_SYSINFO_EHDR`; `SYSENTER_CS/ESP/EIP` per CPU |
| compat-mode `syscall` (AMD only; `#UD` on Intel) | stays `-ENOSYS` (`asm_syscall32_ignore`) | the same entry as `sysenter` |

glibc on i386 calls `*%gs:0x10` (`_dl_sysinfo`). Without `AT_SYSINFO` in the auxiliary
vector it stays `_dl_sysinfo_int80`, so every call is `int $0x80`; static and dynamic
programs behave the same. Calls are slower than with `sysenter` (an interrupt gate,
`iretq`), but correct.

`int $0x80` from a 64-bit task keeps the Wine behaviour (243/244, everything else
`-ENOSYS`; with a seccomp filter all `-ENOSYS`): `compat::linux::ldt::int80`, unchanged.
A 32-bit task's `int $0x80` goes to `compat::linux::ia32::int80` instead. The trap runs
under the kernel lock (taken by the trap entry), with interrupts on during the call, like
the `syscall` path's slow half. The fast lock-free path (`lx::fast_entry`) is never used
for 32-bit calls; 64-bit calls do not change at all (budget: `lx_null` and `getpgrp`
measured against the base).

The choice between the two is the task's (`ia32::is_current`), not the code segment of the
`int $0x80`: a 32-bit task that far-jumps to 64-bit code (`cs 0x33`) and executes
`int $0x80` there still gets the i386 table. That is Linux's rule too (`int $0x80` is
always the i386 ABI, whatever the mode), and the arguments are read as 32-bit registers
either way; the 64-bit task case keeps the Wine path above.

`execve` switches modes: a 32-bit program's `int $0x80` returns with `iretq`, so the
trap sets `cs`/`ss` from the new image (`0x23` or `0x33`). A 64-bit `syscall` that
starts a 32-bit program cannot leave by `sysretq` (it always returns to 64-bit code):
the `execve` arm returns through `proc::return_to_user` (`iretq`) with `cs = 0x23`.

## 3. How calls are translated

**In the kernel, before forwarding** (`compat::linux::ia32`), not as front ends in the
services. Reasons: the services, the copy table (`src/lx/copy.rs`) and every 64-bit
call stay exactly as they are; one place decides what a 32-bit argument may become; and
ABAC, Landlock and seccomp see the same 64-bit calls as for 64-bit programs.

- **The table** (`ia32/table.rs`) maps each i386 number to one of:
  - `Same(nr64, args)`: the 64-bit call with each argument widened by its kind: `U`
    (zero-extend: pointers, sizes, flags), `S` (sign-extend: `int` file descriptors
    such as `AT_FDCWD`, pids, `off_t`, clock ids, timeouts in ms). About 200 calls.
  - `X(id)`: a translator in `ia32/xlat.rs` and `ia32/calls.rs`, for calls whose
    structures differ (below) or whose arguments are split or reordered (`_llseek`,
    `pread64`, `ftruncate64`, `fadvise64_64`, `fallocate`, `clone`, `mmap2`,
    `socketcall`, `ipc`).
  - `Nosys`: `-ENOSYS`, logged once per number (`[ia32] ... not implemented`).
- **Arguments are always 32 bits.** The entry reads `ebx, ecx, edx, esi, edi, ebp` as
  `u32` and widens each per its kind; no upper half of a register ever reaches a 64-bit
  path. Every pointer is therefore a 32-bit address, checked by the 64-bit path as any
  user pointer.
- **Lengths are bounded before any copy.** A translator never reads or writes more than the
  scratch area (256 KiB, `ia32::read`); `sendmsg` control data over `optmem_max` (20480)
  is `-ENOMEM` (Linux's compat path) and a System V message over `msgmax` (8192) `-EINVAL`, as Linux; an
  `SCM_RIGHTS` message that does not fit the program's control buffer keeps the whole
  descriptors that fit and closes the rest (`MSG_CTRUNC`). Memory calls stay in the
  program's window: `MAP_FIXED`, `munmap`, `mprotect` and `mremap` (in place or
  `MREMAP_FIXED`) beyond `low_user_end` fail (`Mm::outside32`), so the scratch area above
  4 GiB is never the program's to unmap or remap. ioctls pass only from an allowlist
  (`table::ioctl64`).
- **Structures that differ** are converted through a **scratch area** the kernel maps
  per thread *above 4 GiB* (256 KiB, `tcb::IA32_SCRATCH_SIZE`, on first use; a 32-bit program cannot address it,
  and its own `mmap` never lands there). A translator reads the 32-bit input structure,
  writes its 64-bit form into the scratch area, runs the 64-bit call on the scratch
  address (forwarded to a service like any call: the service reads the caller's memory
  as always), then converts the 64-bit result back into the program's 32-bit buffer.
  This is Linux's old `compat_alloc_user_space` idea, kept out of the program's own
  stack. The area is freed with the thread (`exit`) or the address space.
- **Part 1 structures:** `stat64`/`fstat64`/`lstat64`/`fstatat64` (`struct stat64`, 96
  bytes, packed differently), old `stat`/`fstat` (`struct stat`, 64 bytes; `EOVERFLOW`
  past 32 bits), `statfs64`/`fstatfs64` and `statfs`, `getdents` (32-bit
  `linux_dirent`; `getdents64` is the same layout), `iovec` (`readv`, `writev`,
  `preadv`, `pwritev`), `sigaction` and `rt_sigaction` (32-bit handler, flags, restorer,
  mask), `sigaltstack`, `timespec`/`timeval`/`itimerval`/`itimerspec` (32-bit `time_t`;
  the `*_time64` calls take 64-bit structures and map straight through), `select`,
  `_newselect`, `pselect6`, `ppoll`, `futex` (timeout), `nanosleep`, `clock_*`,
  `gettimeofday`, `time`, `times`, `getrusage`, `wait4` (`rusage`), `waitid`, `sysinfo`,
  `getrlimit`/`setrlimit`/`ugetrlimit` (`prlimit64` is the same layout), `uname`,
  `fcntl64` (`flock64` is packed: 24 bytes against 32), `msghdr` and `cmsghdr`
  (`sendmsg`, `recvmsg`, `SCM_RIGHTS`), `socketcall`, `ipc` (shm/sem/msg, with the
  `*_64` structures), `old_mmap`, `mmap2` (offset in pages), `execve` (32-bit `argv`
  and `envp` arrays, read directly by the exec loader), `set_thread_area` and `clone`
  (TLS as a `user_desc`).
- **`ioctl`:** commands whose argument layout is the same on both ABIs pass through
  (terminals: `TCGETS`, `TCSETS*`, `TIOCGWINSZ`, `TIOCSPGRP`, `FIONREAD`, `FIONBIO`,
  ...). Everything else returns `-ENOTTY` for a 32-bit caller in part 1, logged once per
  command: a 64-bit layout must never be applied to a 32-bit buffer.
- **Results** go back in `eax` as 32 bits. A result that does not fit (an offset, an
  inode) is `-EOVERFLOW`, as on Linux.

**The copy table.** Part 1 does not change `src/lx/copy.rs`: the services only see the
64-bit calls the translators make. Part 2 may move hot translators into the services to
save the scratch copy: then a forwarded call carries the caller's ABI in `LxCall::pers`
(a new value `LX_PERS_IA32`), and a copy-table entry gets a 32-bit variant of its
layout (sizes and offsets per ABI, selected by `pers`).

## 4. Signals

- **Frames.** A 32-bit task's handler gets Linux's ia32 frames
  (`arch/x86/ia32/ia32_signal.c`): `sigframe_ia32` (`pretcode`, `sig`, `sigcontext_32`,
  the FPU state, `extramask`) for handlers without `SA_SIGINFO`, `rt_sigframe_ia32`
  (`pretcode`, `sig`, `pinfo`, `puc`, `compat_siginfo` (128 bytes), `ucontext_32`) with
  it. `sigcontext_32` holds `gs, fs, es, ds, edi, esi, ebp, esp, ebx, edx, ecx, eax,
  trapno, err, eip, cs, eflags, esp_at_signal, ss, fpstate, oldmask, cr2`. The FPU area
  is the 112-byte `fregs_state` header followed by the FXSAVE/XSAVE image (with the same
  `FP_XSTATE_MAGIC` words as the 64-bit frame), 64-byte aligned.
- **Return.** `pretcode` is the program's `SA_RESTORER` (glibc always sets it). Without
  one the frame is refused (SIGSEGV), as there is no 32-bit vDSO with `__kernel_sigreturn`
  in part 1. The handler runs at `cs 0x23`, `eax = sig`, `edx = &info`, `ecx = &uc`
  (`regparm(3)` handlers), stack 16-byte aligned minus 4 as Linux does.
- **`sigreturn` (119) and `rt_sigreturn` (173)** read the frame back, sanitise `eflags`,
  keep `cs = 0x23`, `ss = 0x2b`, reload `ds`/`es`/`fs`/`gs` only if loadable
  (`arch::segments::loadable`), restore the FPU state and the mask, and deliver a signal
  deliverable now.
- **Restarts.** `int $0x80` is two bytes, like `syscall`: an interrupted call restarts at
  `eip - 2` with `eax` = the 32-bit number. `-ERESTART_RESTARTBLOCK` (nanosleep,
  clock_nanosleep, poll) stays apart from `-ERESTARTSYS`, as on Linux: when a handler runs
  the call fails with `EINTR` whatever `SA_RESTART` says; with no handler (a stop, an
  ignored signal) it restarts as the same i386 call, with its full time (Linux restarts
  with the time left through `restart_syscall`; i386 `restart_syscall` (0) itself returns
  `ENOSYS` in part 1).
- **`siginfo`** is converted to `compat_siginfo` (32-bit pointers and `si_value`);
  `SIGSYS` from seccomp names `AUDIT_ARCH_I386` and the 32-bit number.

## 5. `personality()`

`personality()` is the 64-bit call (same argument and result). As on Linux, a 32-bit
program's `uname` says `x86_64` unless its persona is `PER_LINUX32` (8, what
`setarch i686` / `linux32` set): then the translator rewrites the machine field to
`i686`. `ADDR_LIMIT_3GB` and `ADDR_LIMIT_32BIT` are accepted and change nothing (the
limit is already lower). `READ_IMPLIES_EXEC` is kept as a flag only.

## 6. Seccomp

A 32-bit call is filtered before translation with Linux's data: `nr` = the i386 number,
`arch` = `AUDIT_ARCH_I386` (`0x40000003`), `instruction_pointer` = `eip`, `args` = the six
32-bit argument registers (zero-extended). The 64-bit call the translator makes is not
filtered again (it is the kernel acting for the program). `SECCOMP_RET_TRACE` returns
`-ENOSYS` for 32-bit calls in part 1 (no 32-bit ptrace: the call is not made). Strict mode
allows i386 `read` (3), `write` (4), `exit` (1) and `sigreturn` (119), as Linux's
`mode1_syscalls_32` (not `rt_sigreturn`).

**Ptrace (part 1: fail closed).** `int $0x80` makes no system-call stops yet. A thread
traced with `PTRACE_SYSCALL` (`ptrace::syscall_traced`) gets `-ENOSYS` for every 32-bit
call but `exit`/`exit_group` and `sigreturn`/`rt_sigreturn` (a handler must return), logged once, so a tracer's system-call sandbox cannot be
left by exec'ing an i386 program (the `execve` itself is a 64-bit call the tracer sees).
Part 2 adds the entry and exit stops with 32-bit registers.

## 7. Part 1 and part 2

**Part 1 (this group, ~10-12 days):** design; ELF32 loader; the `int $0x80` table with
the calls glibc's dynamic loader, coreutils, bash, threads (`set_thread_area`, `clone`,
futexes), signals, `mmap2`, `_llseek`, `stat64`, `fstatat64`, `statx`, `getdents64`,
`socketcall` and the direct socket calls, `ipc` need; i386 multiarch in a test overlay
(`dpkg --add-architecture i386`, `libc6:i386`) and an install script for the deploy;
host tests of every translator and of the entry decode; a suite test of `-m32` programs.

**Part 2 (later):**
- the 32-bit vDSO (`__kernel_vsyscall` with `sysenter`, clock calls), `AT_SYSINFO`,
  compat-mode `syscall` on AMD;
- `compat_ioctl`: DRM (`drm_*` structures with pointers: `DRM_IOCTL_VERSION`,
  `GEM`/`PRIME`, `MODE_*`, the i915 and virtio-gpu private ones), evdev (`input_event`
  with 32-bit `timeval`, `EVIOCG*`), ALSA (`snd_pcm_*` with `snd_pcm_sync_ptr`,
  `hw_params` is the same size, mmap of the status page), sound mixers, `SIOC*` network
  ioctls (`ifreq`, `ifconf`), `loop`, `blk*`, `vt`, `kd`;
- `time64` corners: `SO_TIMESTAMP_NEW`, `SIOCGSTAMP_NEW`, `timerfd`/`timer_*` 32-bit
  variants beyond the common ones, `utimensat_time64` already maps; `y2038` checks;
- ptrace of 32-bit tasks (`user_regs_struct` 32-bit, `PTRACE_GETREGS`), `/proc/<pid>/`
  views (`syscall`, `stat` fields), core dumps;
- robust futex lists with 32-bit pointers (`set_robust_list` returns `-ENOSYS` to 32-bit
  callers in part 1; glibc copes), `rseq` 32-bit, `io_uring` from 32-bit programs
  (`-ENOSYS` in part 1), `io_setup`/AIO (`iocb` is the same layout, but pointers);
- `sendmmsg`/`recvmmsg`, `process_vm_readv`, `move_pages` and the other iovec-heavy
  calls; `fanotify`; `perf_event_open`; `bpf` (`-ENOSYS` in part 1);
- the copy-table route (section 3) for hot calls, if the scratch copy shows in
  measurements; Mesa i386, the Vulkan loader, `glxgears` i386, `steam` with its required
  multilib.
