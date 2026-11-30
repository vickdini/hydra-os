# Personalities: programs of other systems

Source: `src/personality/` (`mod.rs`, `abi.rs`, `freebsd.rs`, `fbsd_calls.rs`, `fbsd_xlat.rs`,
`fbsd_thr.rs`, `umtx.rs`, `fbsd_svc.rs`, `fbsd_svc_xlat.rs`). The hook was built in microkernel
wave 5 (Group 14) from the design in [docs/personality-design.md](../personality-design.md),
section 2 (the "as built" notes are in its section 2.10); the FreeBSD kernel side in wave 12
(Group FK, design section 4; "as built" in section 4.7); the FreeBSD layouts in the file,
process and terminal services in wave 12 stage 2 (Group FS, "as built" in section 4.8).

A **personality** is a property of a process, chosen when it `exec`s a program: which
system the program was built for. Everything that differs between systems hangs off it: the
system call numbers, how results come back, signal numbers and signal frames, the initial
stack. Linux is the default and its path did not change. Native Hydra tasks (drivers,
servers, hydra-shell) have the `Hydra` personality.

## What it does today

| Program file | What happens |
|---|---|
| Linux ELF (OS/ABI 0 without a FreeBSD note, or 3) | runs as before |
| FreeBSD ELF (OS/ABI 9, or the "FreeBSD" ABI note) | runs with the FreeBSD personality and its call table (wave 12) |
| Mach-O (64-bit, 32-bit, universal) | `ENOEXEC`, `[exec] <path>: a Mach-O (macOS) program: refused, ...` |
| ELF of another system (NetBSD 2, Solaris 6, OpenBSD 12, ...) | `ENOEXEC`, `[exec] <path>: an ELF program for another system (OS/ABI n): refused, ENOEXEC` |
| A program whose `PT_INTERP` is of another system | `ENOEXEC`, `[exec] interpreter <path> is not a <system> program: refused, ENOEXEC` |

**Switches** (QEMU: `-fw_cfg name=opt/hydra/persona,string=...`; real machines: the boot
entry's option word `persona=...`):
- `persona=off`: FreeBSD programs are refused with `ENOEXEC` as before wave 12
  (`[exec] <path>: a FreeBSD program (ELF OS/ABI 9): refused, ENOEXEC (persona=off)`).
- `persona=fbsd-stub`: FreeBSD programs run on wave 5's small stub table (a test switch;
  the kernel logs `[persona] FreeBSD programs start with the stub table`).

## Running FreeBSD programs

The FreeBSD 15.1 root (`base.txz` without `/boot`, made by
`tools/personality/make-freebsd-root.sh`) is installed by
`tools/personality/install-freebsd-root.sh`, run **inside the Ubuntu root as root**:

```text
install-freebsd-root.sh [TARBALL-OR-URL [SHA256-FILE-OR-URL]]   # last line FREEBSD-ROOT-OK
```

It checks the SHA-256, unpacks with numeric owners into `/freebsd` of the Ubuntu root (the
pool's `/ubuntu/freebsd`: the Ubuntu root cannot see the pool's own root, so it could not
install or enter a root "next to /ubuntu"), and is idempotent (a second run with the same
tarball only checks it). It also installs the wrapper `/usr/local/bin/freebsd`.

| From | How |
|---|---|
| hydra-shell | `freebsd [program [args]]` (alias `fbsd`): runs it in the FreeBSD root like `linux chroot`; the root is the pool's `/freebsd` if it has one, else `/ubuntu/freebsd`; a bare name is looked up in `/bin`, `/usr/bin`, `/sbin`, `/usr/sbin`, `/rescue`; no program: `/bin/sh` |
| Linux (Ubuntu) | `freebsd program [args]` (the wrapper: `chroot /freebsd ...` for root; bubblewrap as the caller for other users, see below) |

Wave 13 (Group FG): the wrapper reaches the **desktop session** without ever running
anything as root for a user. Root (hydra-shell, the tests) gets a plain `chroot`. Any other
user runs **bubblewrap as themselves** (as Flatpak does on Hydra): a user and mount namespace
of the program's own, the FreeBSD root bound as `/` (bubblewrap mounts it `nosuid` and sets
`no_new_privs`, so no set-id program can raise privileges), a fresh `/run` with the caller's
own `/run/user/UID` bound in (Wayland's `wayland-0`, the D-Bus session bus, PipeWire),
`/tmp/.X11-unix`, and the caller's home at its own path under a fresh `/home`. The program
gets a clean environment: `HOME`, `PATH`, `XDG_RUNTIME_DIR` and the session variables the
caller had (`WAYLAND_DISPLAY`, `DISPLAY`, `DBUS_SESSION_BUS_ADDRESS`, `XDG_*`, `QT_*`, the
locale, a few Mesa/EGL debugging ones). A bind shows the same socket node, and lx-ipc finds a
Unix socket by its node, so a FreeBSD client's `connect` reaches KWin's own socket;
`SO_PEERCRED` (Linux side) and `LOCAL_PEERCRED` (FreeBSD side) answer with the real ids both
ways. The kernel's `bind`/`connect` path (`compat/linux/unix.rs`, which walks paths through
bind mounts) reads a FreeBSD caller's `sockaddr_un` (`sun_len`, one-byte family) too.

The installer clears every set-uid/set-gid bit in the FreeBSD root on every run (base.txz
unpacked with its modes has `su`, `login`, `passwd`, ... set-uid root, and FreeBSD's `root`
has no password), makes the bind targets (`/run`, `/home`, `/tmp/.X11-unix`, root-owned) itself
and puts right a symbolic link or a user-owned directory there, and removes the password-less
sudoers rule of wave 13's first try.


## How a system call finds its table

```text
syscall ─► hydra_syscall_dispatcher
             │ t = personality::CURRENT_TABLE[cpu]      (one per-CPU load)
             ├─ t != null ─► personality::syscall(frame, fpu, t)
             │                 e = t.entries[nr]        (one table load)
             │                 route: LINUX_AS(n) │ KERNEL(id) │ ENOSYS │ NOSYS (+ SIGSYS)
             │                 result in the personality's convention, signals, sysret
             └─ t == null (Linux, Hydra) ─► exactly the old path:
                   fast_syscall, lx::fast_entry (lx::route), dispatch ...
```

- `CURRENT_TABLE` is written by `Scheduler::switch_to` next to `CURRENT_TID` (both the
  normal and the direct switch go through it), and by `execve` when the personality
  changes. It is null for Linux and native tasks.
- **`lx::route(nr)` stays the one place that turns a Linux number into a route.** A
  `LINUX_AS(n)` entry runs Linux call `n` through `dispatch_linux_syscall`, which forwards
  it through `lx::forward` / `lx::route` like any Linux call.
- A table entry is `route | flags | arg << 16`. Flags: `F_RET2` (a second result in `rdx`),
  `F_INDIRECT` (FreeBSD's `syscall` 0 and `__syscall` 198: the number in `rdi`).
- **Services see the caller's personality:** `lx::place` (every forwarded call, from the
  lock-free and the locked path, file handles, calls between services) sets `LxCall::pers`
  from this CPU's table (`personality::lx_pers`: 0 for Linux and native callers, 2 FreeBSD,
  3 macOS) unless the caller set it. `LxCall::nr` stays the **Linux** number; `pers` tells
  a service whose layouts and constants the caller's memory uses (wave 12 stage 2 keys
  FreeBSD's `stat`, `dirent`, `sockaddr`, `termios`... on it).

## The FreeBSD table (`freebsd.rs`)

Every one of FreeBSD 15.1's 411 live numbers has an entry (decision 39: the kernel keeps
only mechanism; layouts of objects a service owns are the services' work):

| Kind | Route | Where |
|---|---|---|
| the "D" calls (106: same operation, errno only) | `LINUX_AS` | `fbsd_xlat::DIRECT` |
| flag and constant translations the kernel owns: `open`/`openat`, the `AT_*` calls, `mmap` (`MAP_ANON`, `MAP_STACK`, `MAP_GUARD`, `MAP_EXCL`, `MAP_ALIGNED(n)`, `MAP_32BIT`, `PROT_MAX`), `mprotect`, `madvise`, `minherit`, `msync`, `break`, clock ids, `RLIMIT_*` and `RLIM_INFINITY`, `wait4` options and status, `getpriority`, `posix_fallocate`/`posix_fadvise` (POSIX-style results), scheduling policies, `fcntl`'s descriptor commands, `pipe2`, `timerfd_create`, message queue names, `cpuset_getaffinity` | kernel-local | `fbsd_calls.rs` (pure parts: `fbsd_xlat.rs`) |
| signals: `sigaction`, `sigreturn`, `sigprocmask`, `sigsuspend`, `sigpending`, `sigtimedwait`/`sigwaitinfo`/`sigwait`, `sigaltstack`, `sigqueue`, `kill`, `thr_kill(2)`, `ppoll`, `pselect` | kernel-local | `fbsd_calls.rs`, `freebsd.rs` |
| contexts and threads: `getcontext`/`setcontext`/`swapcontext`, `thr_new`/`thr_exit`/`thr_self`/`thr_set_name`/`thr_suspend`/`thr_wake` | kernel-local | `fbsd_thr.rs`, `umtx.rs` |
| `_umtx_op` (`WAIT`, `WAIT_UINT(_PRIVATE)`, `WAKE(_PRIVATE)`, `NWAKE_PRIVATE`, `MUTEX_TRYLOCK/LOCK/UNLOCK/WAIT/WAKE/WAKE2`, `CV_WAIT/SIGNAL/BROADCAST`, `RW_RDLOCK/WRLOCK/UNLOCK`, `SEM2_WAIT/WAKE`, `ROBUST_LISTS` accepted, `GET/SET_MIN_TIMEOUT`) | kernel-local | `umtx.rs` |
| `sysarch` (`AMD64_GET/SET_FSBASE`, `GET/SET_GSBASE`, `GET/SET_TLSBASE`), `issetugid`, `__getcwd`, `utrace` (no-op) | kernel-local | `fbsd_calls.rs` |
| the services' calls (stage 2, Group FS): `fstat` (as `newfstatat(fd, NULL, sb, AT_EMPTY_PATH)`), `fstatat`, `statfs`, `fstatfs` (their Linux twins, `pers` 2), `getfsstat`, `pathconf`/`lpathconf`, `fpathconf`, `__realpathat`, `getdirentries` (Hydra-private numbers `LX_FBSD_*`, vfs-server), `__sysctl`, `__sysctlbyname`, `procctl` (private numbers, lx-proc; `net.*` names to lx-net's numbers 0x6760/0x6761), `pipe2` (lx-ipc: bidirectional for FreeBSD), `posix_openpt` (`/dev/ptmx`, unlocked), `ioctl` (the generic `'f'` commands here, the rest to the object's owner: tty-server decodes the terminal ones) | the Linux twin or a private number; the service writes FreeBSD's layout | `fbsd_svc.rs` (`ROWS`) |
| kernel-local in stage 2: the `fcntl` lock commands with FreeBSD's `struct flock` (the lock table is the kernel's), `F_DUP3FD`, `wait6` (on `waitid`), `getlogin`/`setlogin`, `rtprio`/`rtprio_thread` (the normal class), `exterrctl` (`ENOSYS` quietly) | kernel-local | `fbsd_svc.rs`, pure parts `fbsd_svc_xlat.rs` |
| (wave13 GFX) Capsicum (rights per descriptor in the kernel's table, capability mode, the gate in `syscall()`) and jails (on namespaces, a capability bound) | kernel-local | `fbsd_cap.rs`, `fbsd_jail.rs` (pure: `fbsd_cap_rules.rs`, `fbsd_jail_rules.rs`); design 4.14 |
| "S" stubs: kld/mod (`kldload` `EPERM`; `kld_isloaded` finds `mqueuefs` and SysV since wave 13), mount/unmount/nmount/reboot/swapon/swapoff `EPERM`, `chflags` family `EOPNOTSUPP`, MAC and audit getters `ENOSYS` quietly, `cpuset_setaffinity` accepted, `sigfastblock` `ENOSYS` (never asked for: `AT_BSDFLAGS` has no `SIGFASTBLK`) | fixed answers | `freebsd::STUBS` |
| every other live call (sockets, `kqueue` until Group FN's stage 2, `rfork`, `cpuset`, `timer_create`, ...) | `ENOSYS`, one kernel log line per call: `[persona] FreeBSD <prog>: <call> (<n>) not implemented yet: ENOSYS` | |
| a number that is no FreeBSD call | `ENOSYS` and `SIGSYS` (FreeBSD's `nosys`) | |

**Translated structures go through the caller's stack:** a call whose Linux form takes a
different structure (a 64-bit signal mask, Linux's `stack_t`, a `struct rlimit` with Linux's
infinity, a `timespec` pair with Linux's `UTIME_*`) writes the translated copy just below the
caller's stack pointer (past the red zone, 512 bytes down) and passes that address to the
Linux call. Calls whose Linux result is smaller than FreeBSD's structure (`fstat`, `fstatfs`,
`getdirentries`) let Linux write into the caller's own buffer and convert in place
(`getdirentries` asks for 3/4 of the buffer, so FreeBSD's longer records always fit).

### Threads and `_umtx_op`

- `thr_new` makes the thread with the Linux layer's `clone` (`CLONE_VM | CLONE_FS |
  CLONE_FILES | CLONE_SIGHAND | CLONE_THREAD | CLONE_SYSVSEM | CLONE_SETTLS |
  CLONE_PARENT_SETTID | CLONE_CHILD_SETTID`). The child would start with its creator's
  registers, so it starts at an 8-byte piece of code on the FreeBSD shared page
  (`abi::FREEBSD_THR_START` at `FREEBSD_SIGCODE_ADDR + 32`: `mov %r13,%rdi; xor %ebp,%ebp;
  jmp *%r12`) with `start_func` in `r12` and `arg` in `r13`, on the stack FreeBSD's
  `cpu_set_upcall` would give it. The thread id (the Linux thread id) is written as a full
  `long` to `child_tid` and `parent_tid`.
- `thr_exit(state)` stores 1 at `*state`, wakes its `UMTX_OP_WAKE` waiters (libthr's
  `pthread_join`), and ends the thread (the process when it is the last).
- `_umtx_op` follows FreeBSD's `kern_umtx.c` operation by operation over a wait queue of its
  own, keyed `(address space, address, kind)` (physical address for process-shared objects in
  shared memory). FreeBSD's per-key "busy" monitor is the kernel lock: every FreeBSD call runs
  under it and a sleeping thread lets go of it, exactly where FreeBSD unbusies. A sleep ends
  with 0 (woken), `ETIMEDOUT`, or `EINTR` for a signal (libthr loops). Priority-inheritance and
  -protection mutexes are handled as normal ones (libthr sends them to the kernel for every
  lock and unlock, so the word stays consistent); `UMTX_OP_SHM` (process-shared pthread
  objects) is `ENOSYS`; the robust list walk at a thread's death is not done.

### Contexts

`getcontext` saves the caller's state as it returns from the call (`rax`, `rdx` 0, carry
clear), its mask (FreeBSD's 128-bit set), alternate stack and FXSAVE area into FreeBSD's
`ucontext_t`; `setcontext` and `sigreturn` share one restore path (`freebsd::set_context`);
`swapcontext` is both. The `mcontext_t` layout (`fbsd_xlat::Mcontext`: `mc_rdi`..`mc_r15`,
`mc_rip`/`mc_cs`/`mc_rflags`/`mc_rsp`/`mc_ss`, `mc_len` 800, the FXSAVE area at 224,
`mc_fsbase` and `mc_tlsbase`) is the signal frame's too.

### kqueue, sockets, process descriptors (wave 12, Group FN)

| Calls | Where |
|---|---|
| `kqueue`, `kqueuex`, `kevent` | `fbsd_kq.rs` (descriptors, probes, waiting), `fbsd_fnx.rs` (the knote rules, `struct kevent`) |
| `socket`, `socketpair`, `accept4` (family and flag constants), `ioctl` (the `'f'` group in the kernel, the rest to the object's owner), `poll`/`ppoll` (event bits), `rfork`, `pdfork`/`pdkill`/`pdgetpid`; temporarily `fcntl` record locks and `statfs` | `fbsd_net.rs` (rows `fbsd_net::ROWS`, handler ids 120-149) |
| `connect`, `bind`, `accept`, `listen`, `shutdown`, `getsockname`, `getpeername`, `setsockopt`, `getsockopt`, `sendto`, `recvfrom`, `sendmsg`, `recvmsg` | `LINUX_AS`: the layouts are lx-net's (`fbsd.rs`, `fbsdsvc.rs`) and lx-ipc's (`unix.rs`), chosen by `LxCall::pers` |
| `sysctl` `net.*` | lx-net, private calls `LX_FBSD_SYSCTL_NET` 0x6760 / `LX_FBSD_SYSCTLBYNAME_NET` 0x6761 |

A kqueue is a character-device descriptor (`Kqueue`), dropped from the child by
`FdTable::fork_copy` (FreeBSD does not inherit kqueues). `kevent` gathers the watched
descriptors' readiness and wait queues as `epoll_wait` does, plus timers, the signal counts
(`count_signal`), process exits (`on_exit`) and a 100 ms look at files, vnodes and processes.
`linux trace on [filter]` also logs FreeBSD calls (`[ftrace] tid name(args) = result`).

### Shared memory, eventfd, the DRM device (wave 13, Group FG)

| Calls | Where |
|---|---|
| `shm_open2` (`SHM_ANON`, named), `shm_unlink`, `shm_rename`; FreeBSD's `memfd_create` is the C library over `shm_open2` | `fbsd_fg.rs` (rows `fbsd_fg::ROWS`, handler ids 240-269), rules in `fbsd_fg_xlat.rs`: a kernel memory file (`FileDescriptor::MemFd`, as Linux's `memfd_create`); named objects in a kernel name table (owner, group, mode; `O_CREAT`/`O_EXCL`/`O_TRUNC`; `EACCES`); without `SHM_ALLOW_SEALING` the object starts with `F_SEAL_SEAL` |
| `__specialfd` (`eventfd()`, `inotify_init1()`) | `fbsd_fg.rs`: Linux `eventfd2` / `inotify_init1` with the flags translated (glib's main loop, Mesa and libwayland's epoll-shim need eventfds) |
| `ioctl` on `/dev/dri/card0` | display-server (`fbsd.rs`): FreeBSD's command encoding (`IOC_IN`/`IOC_OUT` swapped, 13-bit length) turned into Linux's for `pers == 2`; the DRM structures are the same |

`ftruncate` of a memory file now honours `F_SEAL_SHRINK`/`F_SEAL_GROW` (`EPERM`) and refuses a
read-only descriptor (`EINVAL`), for Linux callers too.

### Windows programs: FreeBSD's Wine (wave 13, Group FW)

FreeBSD's `wine-devel` (11.18, a WoW64 build: 64-bit Unix side, 32- and 64-bit Windows
DLLs, no 32-bit FreeBSD libraries) runs as `freebsd wine PROGRAM`. What it needs beyond other
FreeBSD programs (`fbsd_fw.rs`, rules in `fbsd_fw_xlat.rs`):

| Need | How |
|---|---|
| FreeBSD's selectors | FreeBSD programs run with FreeBSD's GDT layout: 64-bit code 0x43, data 0x3b, 32-bit code 0x33 (`arch::gdt::FBSD_*`). Wine's WoW64 mode far-jumps to 0x33 for 32-bit Windows code and loads `%ss` = 0x3b; Linux's layout has 64-bit code at 0x33. GDT entry 6 is the one both layouts use: each CPU's entry 6, STAR's user base and `CR4.FSGSBASE` follow the running task (`arch::segments::set_layout`, at every switch to a user task and at `execve`); entries 7 and 8 are always there; the TSS moved to entries 16-17 |
| `wrfsbase` | FreeBSD allows it and its Wine uses it on every Windows system call when the CPU has it: `CR4.FSGSBASE` is on while a FreeBSD program runs, and a FreeBSD thread's FS and GS bases are kept whatever its selectors are (a context switch restores the selector, then the base) |
| Paranoid entries | with `CR4.FSGSBASE` a FreeBSD program can put any address in its GS base; an NMI, #MC, #DB or #DF arriving at CPL0 in a swapgs window (after `syscall`, before `sysretq`/`iretq`) compares the GS base with the CPU's own block (found from GDT entry 15's limit with `lsl`, not through GS), replaces it and puts it back on exit (bit 63 of the error-code word marks it); `percpu::cpu()` is clamped; checked at boot (`[idt] paranoid entry check ... ok`), counted in NMI dumps |
| `sysarch(I386_SET_LDT/GET_LDT)` | each WoW64 thread gets an LDT data segment for its 32-bit thread block (the LDT is the Linux layer's, `compat::linux::ldt::write_raw`); FreeBSD's `struct i386_ldt_args` (packed: the pointer at 4), `LDT_AUTO_ALLOC` from entry 16, NULL `descs` frees; Hydra's LDT rule stays: 32-bit data segments only (code `EACCES`, 16-bit `EINVAL`). Also `I386_GET/SET_FSBASE/GSBASE` and `AMD64_GET_TLSBASE` (the TLS base apart from the live FS base) |
| Signal contexts | a handler starts with FreeBSD's `sendsig` state: `ds`/`es` 0x3b, null `fs`/`gs`, the TLS base as FS base when one was set with `AMD64_SET_TLSBASE` or `thr_new` (FreeBSD's `pcb_tlsbase`; else the FS base stays), since 32-bit code runs with `fs` naming its thread block; the `mcontext_t` carries `mc_cs`/`mc_ss`, `mc_ds`..`mc_gs` (`_MC_HASSEGS`), `mc_fsbase`/`mc_gsbase` (live) and `mc_tlsbase`; `sigreturn` and `setcontext` check and restore them (`sigreturn` can resume 32-bit code); `mc_trapno` uses FreeBSD's trap numbers (`T_PAGEFLT` 12: Wine tells an access violation by it) |
| 2-4 GiB | Wine keeps a 64 KiB copy of the LDT top-down in `[2 GiB, 4 GiB)`: GiB slot 2 belongs to programs when the firmware's map has only RAM there and the kernel runs in the higher half from the start (`boot_services::slot2_for_programs`; QEMU's pc machine yes, q35 no; the NUC's late path no) |

Next to the Linux Wine (`/opt/wine`, the default): the `freebsd` launcher gives FreeBSD's Wine
the prefix `~/.wine-freebsd` unless the caller set `WINEPREFIX`; `install-freebsd-root.sh`
makes `/usr/local/bin/wine` a dispatcher (a prefix ending in `/.wine-freebsd` goes to
`freebsd wine`, everything else to the Linux Wine it replaced the link to), so the menu entries
FreeBSD's Wine writes (`Exec=env "WINEPREFIX=~/.wine-freebsd" wine ...`) start FreeBSD's Wine,
and installs `wine-freebsd.desktop`, a second "Open with" entry, **Wine (FreeBSD)** (it can open
files under `$HOME` only: the launcher binds the home and nothing else of the Ubuntu side into
the FreeBSD root), and `/etc/xdg/mimeapps.list` defaults for the `.exe` types to `wine.desktop`
where none is set (the Linux Wine stays the default). The prefix is `~/.wine-freebsd` only when
the launcher binds the caller's own home; otherwise `/run/user/UID/wine-freebsd`, or none
(never the FreeBSD root's shared `/tmp`); root gets `/root/.wine-freebsd` for Wine's programs
only. The two
Wines' servers are apart (`/freebsd/tmp/.wine-UID` and `/tmp/.wine-UID`).


## Results, restarts

The kernel's calls answer in the internal (Linux) convention: `-errno`. For a BSD
personality the trap then sets the **carry flag** in the saved `rflags` and returns the
**positive errno** of that system (`abi::FREEBSD_ERRNO`, `abi::MACOS_ERRNO`, generated from
[personality-errno.md](../personality-errno.md)), or clears the flag on success. FreeBSD's
"POSIX-style" calls (`posix_fallocate`, `posix_fadvise`, `clock_nanosleep`, `sigwait`)
return the error number as the value with the flag clear. `rdx` is written only for
`F_RET2` calls; the argument registers come back as the program passed them. A restarted
call gets back the program's own number and arguments, also inside a signal frame built
meanwhile (`Task::pers_call` keeps them during the return).

## Signals

The kernel numbers signals as Linux does. `abi` maps FreeBSD's numbers to the internal ones
and back (`SIGUSR1` 30 ↔ 10, `SIGSYS` 12 ↔ 31, `SIGINFO` 29 → `SIGPWR`, FreeBSD's real-time
signals 65–95 ↔ 34–64). `compat::linux::proc::build_frame` has one dispatch point at its top:
for a task whose personality has a table, the table's frame builder runs instead of Linux's.

FreeBSD's frame (`freebsd::build_frame`) is FreeBSD's `struct sigframe`: the handler, a
`ucontext_t` (128-bit signal mask, the 800-byte `mcontext_t` with the FXSAVE area) and a
`siginfo_t` (`si_code` is `SI_USER` for now). The program enters FreeBSD's signal trampoline
(`sigcode`, mapped read-only and executable at `abi::FREEBSD_SIGCODE_ADDR` in every FreeBSD
process), which calls the handler and then `sigreturn(&sf_uc)` (417).

## The exec layout

`task::exec::load_linux_exec` takes the personality. For FreeBSD: FreeBSD's auxiliary vector
numbers (`abi::freebsd_at`, `AT_OSRELDATE` 1501000, `AT_PS_STRINGS`, `AT_PAGESIZES`,
`AT_USRSTACKBASE`/`LIM`, `AT_BSDFLAGS` 0, ...), `struct ps_strings` at the stack top, no vDSO,
the shared page (trampoline and thread start), and FreeBSD's entry registers:
`rsp = ((stack - 8) & ~15) + 8`, `rdi` = the address of `argc`.

## Tests

- `tests/linux/fbsdrun_test.c` (`fbsdrun.elf`, suite test `fbsdrun`, run as root in the Ubuntu
  root): milestones 1–3 and libthr in the FreeBSD root: `rawsys` (static, raw calls),
  `/rescue/echo hi` (static, libc), `/bin/echo hi` (dynamic, rtld), `fbsdthr` (threads,
  mutexes, condition variables, semaphores, TLS, `SA_SIGINFO` with the FreeBSD `ucontext`,
  `sigaltstack`, `pthread_cancel`); since stage 2 (Group FS) also milestone 4 (`/bin/sh -c 'ls -l /;
  cat /etc/motd'`, the `ls -l` line of `/COPYRIGHT` checked against its stat; `/etc/motd`
  made from `motd.template` as FreeBSD's `rc.d/motd` does), milestone 5 (`fbsdinfo`), `ps aux`,
  `top -b -d 1`, `df -h`, `id`, `uname -a`, `date +%s`, and `vi` in a pseudo-terminal (insert
  a line, `:wq`, the file has it). DIR also holds `fbinfo`. Without a FreeBSD root it prints
  `SKIP` and passes. Wave 13: `fbsdshm` (Group FG) and `fbsdwine` (Group FW, `tests/freebsd/fbsdwine.c`,
  built by `tools/personality/build-fbsdwine.sh`: FreeBSD's selectors, the LDT, 32-bit code through an
  LDT `%fs`, a signal in 32-bit code and `sigreturn` back, `wrfsbase` across a switch, low `mmap`).
- `tests/windows/` (Group FW): `fwhello` (threads, TLS, exceptions, files), `fwgdi` (GDI frame
  rate), `fwlink` (an "installer": a copy in Program Files, a registry value, a Start Menu
  shortcut), each built 32- and 64-bit by `tools/personality/build-fwwin.sh` (mingw-w64 in
  the QEMU root) for both Wines.
- `tests/linux/persona_test.c` (`persona.elf`, suite test `persona`): FreeBSD on (the default,
  or the stub table) and `persona=off`; refusals of Mach-O and other systems in both.
- `tests/freebsd/fbhook.c` (static FreeBSD program, no C library): entry registers, carry
  flag and positive errno, `rdx`, FreeBSD numbers, indirect calls, `sigaction`, a signal
  frame round trip; modes for `SIGSYS` (number 999), a signal sent by FreeBSD number, and
  exec of a Linux program. Group 11's `tests/freebsd/rawsys.c` and `fbsdthr.c` pass too.
- Build: `tools/personality/build-freebsd-tests.sh`, then `tools/personality/build-fbhook.sh`
  (clang 15 in Group 11's build root; writes `esp/bin/{fbhook,fbrawsys,fbinfo,persona,fbsdrun,fbsdthr}.elf`).
- `tests/linux/fbsdnet_test.c` (`fbsdnet.elf`, suite test `fbsdnet`, as root): milestone 7
  (`fbsdkq`: every filter and flag, kqueue not inherited; FreeBSD `tail -f` following
  appends), FreeBSD sockets (`tests/freebsd/fbsdnet.c`: `getifaddrs`, TCP/UDP over the
  loopback with `sin_len`, `accept4` flags, `FIONREAD`/`FIONBIO`, errno values, `SO_ERROR`,
  `SO_NOSIGPIPE`, Unix sockets with `sun_len`, `SCM_RIGHTS`) and milestone 8's local part
  (`fetch` of 1 MiB from a server it runs on 127.0.0.1). Build the FreeBSD programs with
  `tools/personality/build-fbsdnet.sh` (writes `esp/bin/fbsdnetp.elf`, `fbsdkq.elf`).
- Host tests: `tests/host-w12-fn` (kevent codec, the knote rules, timers, user events,
  signals, processes, vnodes, socket constants, the ioctl split, poll bits, `struct flock`,
  lx-net's `sockaddr`/`msghdr`/`cmsghdr`/option/`MSG_*` translations and routing messages).
- Host tests: `tests/host/tests/personality.rs` (marking, errno and signal maps),
  `tests/host/tests/exec.rs` (the FreeBSD exec layout, interpreter agreement),
  `tests/host-w12-fk` (the call table's data, flag and constant translations, `mmap` plans,
  wait status, signal sets, `stack_t`, `siginfo_t`, the `mcontext_t` layout, `_umtx_op`
  decoding and word rules, `dev_t`);
  `tests/host-w12-fs` (the services' layouts in `hydra-rt/src/fbsd.rs`: `stat`, `statfs`,
  `dirent`, `termios`, `kinfo_proc`, `pathconf`; lx-proc's sysctl tree; tty-server's ioctl
  plans; `fbsd_svc_xlat.rs`: `net.*` routing, `struct flock`, `wait6`), `tests/host-t30`
  (`fileh`'s private-number shapes and claims, `LX_FH_KSTAT`).
