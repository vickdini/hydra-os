# Containers, step 2: the create-stage stall, seccomp, cgroup controllers, overlayfs (wave 27, group 27-C)

Step 1 (docs/containers-step1.md) got runc 1.4 and Docker's hello-world running, with a
stall in the create stage now and then. This step finds and fixes that stall, finishes
seccomp-bpf so Docker's default profile loads, adds the cgroup v2 memory, pids and cpu
controllers, and adds overlayfs so Docker can use its default `overlay2` storage driver.

## 1. The create-stage stall

### Symptom

`runc run` (and so `docker run`) now and then hung for good after `runc init` had been
started: the parent waited on its sync pipe or in `wait4`, the child was gone or parked on
a futex. Before the fix 18 of 32 runs of `tests/containers/runcloop.sh` stalled
(scratch evidence: `stall-before.txt`, one NMI task dump per stalled run).

### Root causes (two)

1. **Dead threads' futex waits were never removed.** A thread that ended while waiting in
   `FUTEX_WAIT` (killed by a group exit, `exit_group` from another thread, or `execve`
   ending the other threads) left its entry in the futex wait table. Futex keys recur:
   a new process's `Mm` is often allocated at the same heap address as a dead one's, and
   runc's non-PIE Go binary has its futex words at fixed addresses (e.g. `0xf2d7f8` for
   the scheduler's `sched.lock` note). A later `FUTEX_WAKE(1)` on the same key then woke
   the dead entry, the live waiter stayed asleep, and with Go's runtime that is a hang.
   Evidence: the waiter dumps (`futex::dump_waiters`, printed on the NMI dump) showed the
   dead entries growing from 28 to 270 over 32 runs, and every stalled run had a live
   waiter sharing its key with dead ones (run 3: live task 185 on space …4f90 uaddr
   0xf2d7f8, with dead entries of that space and address ahead of it in the queue).
   Fix: `futex::forget_task` in `retire_task` and `bury_current` for POSIX tasks.
2. **A retired thread could create a new signal state for itself.** A late signal path
   (`proc::thread_sig`) called for a thread that had already been retired made a fresh
   `ThreadSig`; the process then still had a "live" thread, so it never became a zombie,
   the parent never got `SIGCHLD`, and `wait4` waited for ever. Fix:
   `proc::own_thread_sig` refuses threads that are no longer members; `dump_signals`
   shows each process's thread signal states in the NMI dump.

Host tests: tests/host-* t29 (futex waits of a dead task are forgotten, a wake reaches
the live waiter) and t31 (no thread signal state for retired threads).

### Numbers after the fix (VM, 4 CPUs, KVM)

| test | result |
|---|---|
| `runcloop.sh` (runc run busybox true) | 60/60, mean 276 ms, max 844 ms |
| `dockerloop.sh` (docker run --rm hello-world, default seccomp profile) | 20/20, mean 2084 ms, max 2499 ms |
| docker pull hello-world / busybox | 6.0 s / 7.1 s |
| busybox wget through NAT | rc 0, 2.7 s |
| dockerd up (from start to `docker info`) | 10.1 s |

## 2. seccomp-bpf

`prctl(PR_SET_SECCOMP)` and `seccomp(2)`: `SECCOMP_SET_MODE_STRICT`,
`SECCOMP_SET_MODE_FILTER` with `SECCOMP_FILTER_FLAG_TSYNC`, `_LOG`, `_SPEC_ALLOW`,
`SECCOMP_GET_ACTION_AVAIL`; classic BPF checked with Linux's verifier rules (jumps forward
and inside the program, `RET` last, scratch words read only where stored on every path,
constant shifts below 32, no `NEG X`, division by a constant 0 refused, only the
`seccomp_data` loads Linux allows). Actions: `KILL_PROCESS`, `KILL_THREAD` (ends only the
calling thread while the process has others, as Linux; the first suite run of seccomptest
caught it killing the whole process, fixed), `TRAP`
(SIGSYS with `si_syscall`, `si_arch`, `si_errno` = data), `ERRNO`, `TRACE` (ENOSYS
without a tracer, as Linux), `LOG`, `ALLOW`. The lowest-precedence-wins rule over all
attached filters, filters inherited by fork/clone and kept over execve, `NO_NEW_PRIVS`
required without CAP_SYS_ADMIN, `/proc/<pid>/status` `Seccomp:` and `Seccomp_filters:`.

The support probe of Firefox and Chromium (`prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER,
NULL)` and the same with `SECCOMP_FILTER_FLAG_TSYNC`, made before `no_new_privs`) must get
EFAULT: Linux copies the `sock_fprog` header and checks its length before the permission
check. Hydra checked permission first and answered EACCES, so both browsers decided that
seccomp-bpf was missing and ran their content/renderer processes without a filter (seen in
the wave 27 sandbox VM run: every Firefox content process `Seccomp: 0`, `NoNewPrivs: 0`).
Fixed; seccomptest checks the probes in an unprivileged child.

Cost for unfiltered processes: one flag test on the syscall path (no filter: no work).

A filtered process cannot remove or loosen its filters: filters are only added; the
result is the strictest over all of them; `PR_SET_NO_NEW_PRIVS` cannot be cleared
(`prctl(PR_SET_NO_NEW_PRIVS, 0)` gives EINVAL).

Tests: tests/host-w26-*/w27-c known-answer BPF tests (29); tests/linux/seccomptest.c in the
VM suite (strict mode, filters, ERRNO/TRAP/KILL_THREAD/KILL_PROCESS, TSYNC, NO_NEW_PRIVS,
inheritance over execve, allow-all on top keeps a stricter filter).
Docker's default profile loads; `docker run` works with it (all dockerloop numbers above).

Not done: `SECCOMP_RET_USER_NOTIF` / `SECCOMP_FILTER_FLAG_NEW_LISTENER` (EOPNOTSUPP;
Docker does not use it), eBPF, `SECCOMP_FILTER_FLAG_WAIT_KILLABLE_RECV`.

## 3. cgroup v2 controllers

The `cpu`, `memory` and `pids` controllers, enabled per subtree with
`cgroup.subtree_control` (EINVAL unknown name, ENOENT not available in the parent,
EBUSY when a child still uses it). Files:

* memory: `memory.current`, `memory.max`, `memory.high`, `memory.low`, `memory.min`,
  `memory.peak`, `memory.events` (low/high/max/oom/oom_kill), `memory.stat`,
  `memory.swap.current`, `memory.swap.max`, `memory.oom.group`;
* pids: `pids.current`, `pids.max`, `pids.peak`, `pids.events`;
* cpu: `cpu.max`, `cpu.weight`, `cpu.stat`; plus `cgroup.kill` and `cgroup.stat`.

Enforcement: `memory.max` is checked on user page faults (every 256th fault while any group
has a limit); a group over its limit gets its largest process killed (SIGKILL), with
`oom`/`oom_kill` counted, logged as `[cgroup] <group>: memory <used> past memory.max <max>`.
`pids.max` is checked in clone/fork (EAGAIN). With no limit set anywhere, the cost is one
atomic load per fault and per clone. cgroup namespaces root at the maker's group;
a container's `/proc/self/cgroup` is `0::/` and its `/sys/fs/cgroup` files are its group's.

VM results (tests/containers/cgroups.sh, in dockerloop with dockerd up):

| check | result |
|---|---|
| memory.max 32M, 100 MB allocation | killed (rc 137), events `max 1 oom 1 oom_kill 1`, peak 34086912 |
| memory.max max, 20 MB | ok |
| pids.max 8 | 4 forks refused, `pids.events max 3`, peak 8 |
| cgroup.kill | group killed |
| nested group without `+memory` | `memory.max` ENOENT |
| `docker run --memory 64m`, 200 MB allocation | killed (rc 137); container sees memory.max 67108864 |
| `docker run --memory 256m`, 50 MB | ok |
| `docker run --pids-limit 10` | pids.max 10, "can't fork: Resource temporarily unavailable" |
| `docker run --cpus 0.5 --cpu-shares 512` | cpu.max `50000 100000`, cpu.weight 59 |

## 4. overlayfs

`mount -t overlay overlay -o lowerdir=L1:L2:...,upperdir=U,workdir=W TARGET` in any mount
namespace but the initial one (whose layout is fixed; Docker's daemons run in a private one).
Without upperdir/workdir the overlay is read-only (EROFS).

**Design.** vfs-server serves the overlay as an *internal FUSE connection*: the same
connection machinery as a user FUSE daemon (kernel inode numbers, page cache, the kernel's
FUSE paths for exec and mmap), but the requests are answered in vfs-server itself
(`fuse/internal.rs`) from pool directories through zfs requests. The overlay logic is pure
and host-tested (`userland/drivers/vfs-server/src/overlay.rs`, built by `tests/host-w27-c`):

* lookup through the layers top first; a whiteout (char device 0/0) hides lower names; a
  directory with `trusted.overlay.opaque=y` hides the lower directories of its name;
* readdir merges the layers (upper first, whiteouts dropped, an opaque dir stops the merge);
* copy-up on the first change (open for write, truncate, setattr, xattr change, link,
  rename): parents first, then data in 64 KiB pieces, xattrs (not `trusted.overlay.*`),
  owner, mode and times, built under `workdir/work` and renamed into place (no half copies
  are visible);
* unlink/rmdir of lower names leave whiteouts; a directory made over a whiteout or a lower
  name is opaque; rmdir needs an empty merged directory;
* rename of a file works across layers; rename of a directory that has lower parts gives
  EXDEV (as Linux without `redirect_dir`; `mv` then copies), an upper-only directory renames;
* `trusted.overlay.*` attributes are hidden and cannot be set through the overlay;
* the caller's rights are checked (owner/group/other bits, sticky directories, set-group-ID
  directories, chmod/chown rules, `trusted.*` for uid 0 only), since vfs-server acts with
  its own rights on the layers; new entries belong to the caller;
* `workdir/work` is made at mount time (Docker chowns it).

Kernel side: `mount.rs` `overlay_mount` checks CAP_SYS_ADMIN, resolves the layers (each a
pool directory, not another FUSE file system), asks vfs-server for the connection
(`FUSE_OP_OVERLAY`) and records a tree mount of type `overlay` (shown in mountinfo).

**Thread mount namespaces (needed by overlay2).** Moby unpacks a layer in a goroutine thread
that does `unshare(CLONE_FS|CLONE_NEWNS)`, bind-mounts the layer directory on itself,
`pivot_root`s into it, chdirs to `/` and detaches the old root. Hydra moved the *whole*
dockerd into the new namespace, so after the first layer the daemon saw the layer as `/`
(no `/etc/resolv.conf`: DNS went to `[::1]:53` and every later pull failed, "failed to
register layer: lstat .../diff: no such file or directory"). Now a thread with its own fs
state gets a mount namespace of its own (`ns::sys_unshare`, `mount::copy_ns_for_thread`),
pivot_root moves that thread's root (`ns::thread_reroot` matches by root object), and its
chdir to its own root leaves the process's working directory alone. As on Linux,
`unshare(CLONE_NEWNS)` now implies `CLONE_FS` in a process with other threads (only the
caller moves), and a `chroot` by such a thread moves only its own root. Before, `docker cp`
from a container (Moby's `unshare.Go(CLONE_NEWNS)` + chroot) moved dockerd's root into the
container: every later `docker run` failed with "failed to create temp dir: stat /tmp: no
such file or directory". Test: `tests/containers/pivotthread.c` (20 checks, phase `pivot`;
also the chroot case).

Tests: host `tests/host-w27-c` (12 overlay tests), VM `tests/containers/overlay.sh` (54
checks incl. non-root callers and mounts on overlay directories through descriptors), Docker with `"storage-driver": "overlay2"` (dockerovl.sh).

**Docker with `overlay2` (status: pulls work, `docker run` does not yet).** With
`"storage-driver": "overlay2"` dockerd starts (`docker info`: Storage Driver overlay2), its
overlay checks pass and pulls work: hello-world 8.2 s, busybox 9.9 s (native snapshotter:
6.0 s and 7.1 s; the overlay unpacks each layer through vfs-server and the work dir).
`docker run` fails in `runc create`: the mounts runc init makes on the overlay rootfs
through its descriptors (`/dev` tmpfs, `/proc`, then `/dev/pts`) do not take effect for
runc's own later lookups: the device nodes it binds and `dev/pts` land in the overlay's upper
directory, and the devpts mount then gives ENOENT ("error mounting devpts to rootfs at
/dev/pts"); with only /proc and /dev in the config, "unsafe procfs detected: incorrect
procfs root filesystem type 0x65735546" (FUSE). Reproducer: `tests/containers/runcovl.sh`
(runc on an overlay rootfs, no Docker). The same sequence done by hand
(`tests/containers/runcseq.py`: new mount/pid/net namespaces, rslave, rbind of the rootfs,
tmpfs through `/proc/thread-self/fd/N` with mount(2) or fsopen/fsmount/move_mount, mkdirat
through openat2(RESOLVE_IN_ROOT) descriptors, devpts) works, so the difference is in how
runc init's descriptors are made (next step: trace runc init's calls on Hydra). Until then
Docker keeps the native snapshotter (the default `daemon.json` that
`install-services.sh docker` writes); overlay2 is opt-in for testing only.

Found on the way: an rbind of an overlay mount onto its own mount point shows the overlay
three times in mountinfo (harmless for lookups; to check with pool trees too).

## 5. Weaker than Linux (known, documented)

* memory.current counts each process's own pages (anonymous and private copies); page
  cache, tmpfs, shared memory and kernel memory are not charged.
* memory.max is sampled per process (every 256 user faults or 256 kernel-prefaulted pages,
  checked at the next fault or syscall end: ~1 MiB overshoot per process possible); Hydra has
  no `MAP_POPULATE`; the victim is the largest
  process of the group (no `memory.oom.group` semantics beyond that).
* `memory.high`, `memory.low`, `memory.min`, `memory.swap.max` are kept but not applied;
  `docker inspect` shows `OOMKilled=false` (containerd does not see an event).
* `cpu.max` and `cpu.weight` are accounting only (stored, shown; the scheduler does not
  throttle); `cpu.stat` counts live processes only.
* pids: clones in flight are charged (pending) and zombies count, so concurrent clones do not
  overshoot pids.max.
* no "no internal processes" rule; no EBUSY for moving into a group with
  `subtree_control`; interface files are not listed by readdir (open by name works);
  a container's `/sys/fs/cgroup` listing shows the host's group directory names (the files
  map to its own group); `mkdir` there makes top-level groups; no `cgroup.freeze`.
* seccomp: no USER_NOTIF.
* /proc: root could not read `status` of some sandboxed Firefox processes (own namespaces);
  stricter than Linux, cause open (docs/apps-probe.md section 12).
* overlay: no `redirect_dir`, `metacopy`, `index`, `nfs_export`, `xino` (accepted, ignored);
  inode numbers change on copy-up; only the request's gid counts for group rights (no supplementary groups, no ACLs);
  the internal connection is not kept over a vfs-server restart (the mount then fails with
  ENOTCONN like a FUSE mount whose daemon died); set-user-ID files on an overlay were not
  tested; the vfs-server FUSE client never sends FORGET, so the overlay's node table grows
  with every looked-up name of a mount's life (removed names are dropped at their last
  close); one lock for all overlay requests (a throughput limit, no deadlock: the only call
  back into the kernel, LX_FH_CHANGED, touches kernel caches only); time-change rules
  (explicit times = owner, NOW = write right) and chmod/chown set-ID rules are enforced by
  the client before SETATTR, the daemon does not repeat them; `protected_hardlinks` is
  checked on overlays only (the pool has no such check).
* per-thread file system state (a thread that unshared CLONE_NEWNS or chrooted alone): its
  root and cwd follow it into threads, forks and exec, but `getcwd` and /proc/PID/cwd show
  the process's path.

## 6. Final numbers (VM, 4 CPUs, KVM, native snapshotter, all fixes in)

`tests/containers/vm-docker.sh dockerloop` with `W27C_DOCKER_EXTRA="dockerovl cgroups pivot"`:
dockerd up 7.9 s; pulls hello-world 6.0 s, busybox 6.1 s; `docker run --rm hello-world`
20/20, mean 1968 ms, max 2864 ms (default seccomp profile: a container's status shows
`Seccomp: 2`); busybox wget through NAT rc 0, 3.2 s; `docker diff` after copy-up and
whiteout `A /newdir A /newdir/f C /bin C /etc C /etc/passwd D /bin/sed`; `docker cp` out of
the container works and dockerd keeps working; `--memory 64m` kills a 200 MB allocation
(rc 137), `--cpus 0.5` gives cpu.max `50000 100000`, cpu.weight 59. One `--pids-limit 10`
run failed in containerd-shim ("failed to start io pipe copy ... DeadlineExceeded"); the
earlier run with the same kernel code for pids passed ("can't fork: Resource temporarily
unavailable"); to watch.

Application sandboxes (docs/apps-probe.md section 12): with the probe fix of section 2,
Firefox 160 applies its seccomp sandbox (`Sandbox: using seccomp tsync` for each of 8
processes; Socket Process `Seccomp: 2`, own user/IPC namespaces) where all its processes
ran with `Seccomp: 0` before; VS Code 1.151 renders without `--no-sandbox` (black window
before).

Suites at the end: std suite 121/121 (and 120/121 once: `fbsdrun`'s fxnetns sub-test,
`RTM_DELLINK fxv0` answered with an empty ack, not touched by 27-C, passed in the runs
before, and in the IOMMU suite after it: 121/121); host tests 4034 passed in 93 crates.

## 7. Deploy and NUC

Nothing new is installed by default. Docker stays opt-in: `install-services.sh docker`
as in step 1 (its `daemon.json` keeps the native snapshotter). overlay2 is not for use yet
(section 4). The kernel, drivers and test ELF (`esp/bin/seccomptest.elf`) come with the
normal deploy.

## 8. Review round 1 (fixes and decisions)

Fixed:
* overlay O1/O7: `forget` keeps nodes with open handles (detached); an unlinked or
  renamed-over open file is linked into `work/` first (orphan) and removed at its last
  RELEASE, so reads and writes through the handle keep working (Linux behaviour).
* O2: whiteouts are made in `work/` and renamed over the name in one step; a directory being
  replaced is moved into `work/` first and wiped there; `work/work` is emptied at mount.
* O3: a WRITE by uid != 0 drops set-user-ID, and set-group-ID with group execute, once per
  handle (chmod/chown set-ID rules were already applied by the client).
* O4: `system.*` xattrs need the owner (or root). O5: READ serves the full request (64 KiB
  pieces, up to 1 MiB) instead of capping at 64 KiB.
* O8: an overlay mount needs a real CAP_SYS_ADMIN (a user namespace's root could mount
  before); the mounter needs write and search on upper and work unless CAP_DAC_OVERRIDE.
  The FUSE header uid is the system-wide uid (kernel creds are not namespaced), checked.
* O9-O14: names are validated (no `/`, `.`, `..`, empty, > 255 bytes) on every name-taking
  request; LINK follows `protected_hardlinks`; truncation by the owner skips the write check;
  RENAME2 (NOREPLACE; other flags EINVAL); renames into the own subtree give EINVAL and keep
  the node number; a failed copy-up (short read, xattr error) leaves nothing behind; READDIR
  gives EINVAL if the first entry does not fit.
* K1/K4: per-thread fs state (own mount namespace or chroot of one thread) is inherited by
  that thread's new threads, forks and exec; a single-threaded process that already has it
  and unshares CLONE_NEWNS moves it to the process; per-thread cwd (`chdir` inside the
  thread's root works, relative lookups use it).
* K2: memory.max is checked per process (per address space counters), kernel prefaults are
  counted, and the check also runs at syscall end, not only at the next user fault.
* K3: setns/unshare EPERM before any per-thread state is made. K5: a new cgroup gets default
  controller values at once. K6: pids counts zombies and clones in flight (no overshoot).
* K8: SECCOMP_FILTER_FLAG_TSYNC checks and installs under one scheduler lock (no thread can
  appear in between). K9: when the last thread of a process dies by a KILL_THREAD filter,
  the process's status is SIGSYS (Linux can report 0 in that race; Hydra is deterministic;
  `seccomptest` accepts both on Linux).

Not changed (with reasons):
* O6 global overlay lock: no deadlock (the only call into the kernel under it, LX_FH_CHANGED,
  touches kernel caches only); a throughput limit, section 5.
* O7 FORGET: the vfs-server client never sends FORGET (its own node table grows the same
  way); removed names are dropped at their last close, section 5.
* O12 explicit-times rule in the daemon: the client already enforces owner for explicit times
  and write right for NOW, and sends NOW as explicit times; repeating the owner rule in the
  daemon would break `touch` by a writer.
* K7 seccomp error order: Linux checks the length (EINVAL), then NNP/CAP_SYS_ADMIN (EACCES),
  then verifies the program; Hydra already does the same.
* K10 (performance only): left for later.

Tests added: host `tests/host-w27-c` 28 tests (6 new overlay tests: open file after unlink,
rename keeps the node number, whiteout in one step, work dir emptied, failed copy-up, rename
into itself / NOREPLACE); VM `pivotthread` 25 checks (chdir in the thread's root, relative
lookup, forked child and new thread stay in the chroot); `seccomptest` KILL_THREAD-last case.

Numbers after review round 1 (VM, KVM): overlay unit 54/54, pivotthread 25/25, docker run
hello-world 20/20 mean 1911 ms (max 3125 ms), pulls 6.0 s / 5.4 s, busybox wget rc 0,
memory.max 32M kills a 100 MB allocation (peak 33685504), pids.max 8 refuses forks (peak 8),
`--pids-limit 10` refuses forks, `--memory 64m` rc 137, `--cpus 0.5` cpu.max `50000 100000`.
runc on an overlay rootfs still fails as in section 4 (devpts ENOENT): not caused by the
per-thread fs state fixed here.
Suites: std suite 121/121 (a first run had 119/121: the new K9 case raced the main thread's
exit, since fixed in the test, and `sigbusy` 69 % against its 70 % bar during a 1 s service
hand-off stall, passed in the rerun); host tests 4040 passed in 93 crates.
