# Capability checks and user namespaces: audit (wave 29, group 29-A, review 1)

Since w29-a a user namespace's root keeps its capabilities across execve (`unshare -Ur
prog`, Chromium's zygote, rootless containers). Before, every exec dropped them, which hid
checks that read the effective set without asking where the capabilities hold. This
document lists every capability check in the tree, classified by what it guards:

- **machine**: a resource of the whole machine or of the initial namespaces: Linux's
  `capable()`, CAP_X of the initial user namespace. In Hydra: `Caps::has` (not
  `in_userns`), `ptrace_rules::Who::capable`, lx-proc's `Task::has` / `Call::has`, or the
  caller's `LxCall` caps (the kernel sends 0 for a thread whose capabilities hold only in
  a user namespace).
- **namespace**: something a namespace owns: Linux's `ns_capable(owner, CAP_X)`. In
  Hydra: `ns::caps_over(tid, ns_id)` (mount, UTS, IPC, cgroup, PID; owner in `NS_OWNER`),
  the network rules (`NET_OWNER`, `net_caps_in_own`, lx-net's `cap_over`), or the
  caller's own user namespace for calls that only act inside it (`unshare`, `chroot`,
  seccomp/landlock's no_new_privs-or-CAP_SYS_ADMIN rule).

How the services see capabilities: every `LxCall` the kernel builds (`lx/mod.rs` call
paths, `xexec.rs`, `dcall.rs`, `info.rs`, `procsnap.rs`) carries `caps = 0` for an
`in_userns` thread, plus only the network capabilities the caller holds over its own
network namespace (`LX_OBJ_FLAGS_NSCAPS`, checked by lx-net). So vfs-server, lx-ipc,
lx-net, lx-sec (bpf), display-server and the other services see "machine" capabilities
only. The exception was lx-proc: `LXP_TASK_GET` gives it the raw effective set and the
`LXP_F_USERNS` flag, and it must pick `Task::has` (machine) or `Task::eff_has` (own
namespace) itself.

## Fixed in review 1

| Where | Guarded | Before | Now |
|---|---|---|---|
| `userland/drivers/lx-proc/src/policy.rs` `setrlimit`, `prlimit` (3 places) | machine (limits; another process's limits) | `eff_has(CAP_SYS_RESOURCE)`: `unshare -Ur prlimit --pid 1 --nofile=0:0` changed root's limits; raising one's own hard limit allowed | `has(CAP_SYS_RESOURCE)` |
| `src/compat/linux/limits.rs` `cap()` (setpriority/nice, sched_setscheduler/setattr, RLIMIT_NPROC at fork, mlock past RLIMIT_MEMLOCK, ioprio, prlimit's kernel copy) | machine | raw `effective`: `unshare -Ur chrt -f 99` got SCHED_FIFO 99, negative nice, unlimited mlock, no NPROC limit | `caps.has(1 << bit)` |
| `src/compat/linux/efivars.rs` `admin()` | machine (UEFI variables) | raw `effective` | `caps.has(CAP_SYS_ADMIN)` |
| `src/compat/linux/vfs.rs` anonymous-inode `fchown` (CAP_CHOWN) | machine | raw `effective` | 0 when `in_userns` |
| `src/compat/linux/ns.rs` `sys_setns` | namespace | mount/UTS/IPC/cgroup/PID namespaces joined with CAP_SYS_ADMIN of any namespace (only net was owner-checked); a pidfd skipped the ptrace check a `/proc/<pid>/ns` open makes | each joined namespace needs CAP_SYS_ADMIN over its owner (`may_join_owned`, `NS_OWNER` now also records PID namespaces; joining a user namespace in the same call counts its capabilities), and a pidfd target needs ptrace read access (`MODE_READ \| MODE_REALCREDS`), both also after lx-proc's approval |
| `src/compat/linux/execve.rs` set-ID bits in a user namespace | namespace (nit) | each bit dropped by its own owner/group | both dropped unless owner and group are both mapped (Linux's `bprm_fill_uid`) |
| `src/compat/linux/process.rs` `capget` | — (nit) | negative pid: ESRCH | EINVAL |

Tests: `tests/linux/usernsexec_test.c`, case "machine resources from a namespace's root":
after execve as a namespace's root, prlimit on root's process (set and read) EPERM, own
hard limit up EPERM (setrlimit and prlimit), SCHED_FIFO 99 EPERM, nice -1 EACCES, mlock
past RLIMIT_MEMLOCK 0 EPERM, fork past RLIMIT_NPROC 1 EAGAIN, creating a UEFI variable
refused (where efivars exist), `setns` with a pidfd of a host process of the same user
(mount, UTS, IPC+cgroup) EPERM, `/proc/<peer>/ns/mnt` refused, sethostname EPERM. Case
"rejoining namespaces made outside": root makes a mount namespace, then the user
namespace; a peer in the same user namespace (ptrace access holds, so only the owner rule
can refuse) keeps root's mount namespace and the initial UTS/IPC ones; after making its
own, `setns` through the peer's pidfd back into each is EPERM (and through its
`/proc/<pid>/ns` files on Linux), while rejoining a mount namespace it made itself works.
Both pass on Linux (WSL2 kernel) and on Hydra.

## Checked and right as they are

Kernel (`src/`):

| Where | Class | Check |
|---|---|---|
| `compat/linux/admin.rs` `capable` | machine | `effective && !in_userns` |
| `compat/linux/blockdev.rs` (3), `dm/mod.rs`, `devices.rs` (2: `/dev/mem`-like, CAP_DAC_OVERRIDE), `extra.rs:78` (CAP_SYS_TIME), `fanotify.rs`, `screen.rs`, `userfaultfd.rs`, `wifictl.rs` | machine | `effective && !in_userns` |
| `compat/linux/extra.rs` `has_cap` (ioprio, CAP_SYS_NICE), `abac.rs` `is_admin`, `cgroup.rs` `privileged` | machine | `caps.has` |
| `compat/linux/fs.rs:169`, `lx/mod.rs`, `xexec.rs`, `dcall.rs`, `info.rs:377`, `procsnap.rs` | machine | caps passed to services: 0 when `in_userns` |
| `lx/ptrace_rules.rs` (`Who::capable`, `cap_over`), `lx/trace.rs` | machine / namespace | `capable` for perf and system-wide things; CAP_SYS_PTRACE only over targets whose user namespace lies within the caller's (`within`) |
| `compat/linux/mount.rs` `admin_ns`, FUSE, `lx/fileh.rs` LX_FS_MNTADMIN | namespace | `caps_over(0, mount ns)` (w29-a) |
| `compat/linux/extra.rs` `uts_write`, `lx/procsvc.rs` LXP_UTS_SET | namespace | `caps_over(…, uts ns)` (w29-a) |
| `compat/linux/ns.rs` net (`may_join_net`, `net_caps_current`, `write_ip_forward`), `lx/mod.rs` NSCAPS | namespace | `NET_OWNER` |
| `compat/linux/ns.rs` `has_ns_admin` in `unshare`/`clone` | namespace (own) | Linux: `ns_capable(current_user_ns(), CAP_SYS_ADMIN)` for new namespaces |
| `compat/linux/ns.rs` `set_max_user_namespaces` | namespace (own) | the caller's own user namespace's limit |
| `compat/linux/vfs.rs:2554` chroot | namespace (own) | Linux: `ns_capable(current_user_ns(), CAP_SYS_CHROOT)` (Chromium chroots its sandboxed processes) |
| `compat/linux/landlock.rs:313`, `seccomp.rs:520` | namespace (own) | no_new_privs or CAP_SYS_ADMIN in the caller's namespace, as Linux |
| `compat/linux/vfs.rs:416` (socket write, root without CAP_DAC_OVERRIDE) | — | applies to system euid 0 only; a namespace's root has its system uid |
| `compat/linux/process.rs` capget/capset, `execve.rs` commit, `procsvc.rs` capset, `io_uring.rs` (credential comparison) | — | mechanism, not a permission check |

Services (`userland/drivers/`):

| Where | Class | Check |
|---|---|---|
| lx-proc `Call::has` (syslog, acct, setuid family) | machine | `LxCall` caps |
| lx-proc `Task::has` in `may_access` (CAP_SYS_PTRACE) | machine | init namespace |
| lx-proc `set_uts` (`eff_has`) | namespace | first gate only; the kernel's LXP_UTS_SET checks `caps_over` |
| lx-proc `unshare` (`eff_has`) | namespace (own) | as Linux |
| lx-proc `setns` (`eff_has`) | namespace | first gate only; the kernel checks each namespace's owner (above) |
| vfs-server `Ctx::has_cap`/`cap`, `perm.rs` | machine | `LxCall` caps; `uid == 0` is the system uid |
| lx-ipc `unix.rs` (CAP_SYS_RESOURCE, SCM_CREDENTIALS CAP_SETUID/SETGID/SYS_ADMIN, CAP_NET_ADMIN) | machine | `LxCall` caps (stricter than Linux for in-namespace credentials: a namespace's root cannot send mapped ids it is not; a gap, not a leak) |
| lx-net `cap_over`/`nscaps_over` | namespace | network namespace owner |
| lx-sec bpf, display-server `privileged`, hydra-rt `has_cap` | machine | `LxCall` caps |

Known gaps, not leaks (stricter than Linux):
- the setuid family in lx-proc (`Call::has(CAP_SETUID)`) refuses a namespace's root
  changing ids inside its namespace (Linux allows mapped ids); same for SCM_CREDENTIALS
  above;
- the ptrace read rule for `/proc/<pid>/ns/*` (and the other magic links, `lx::info`
  `may_read`) takes the caller's permitted set from its `LxCall` caps, 0 for a namespace's
  root: opening the ns files of a process in the same user namespace whose permitted set is
  not empty is refused (Linux: allowed, the caller's namespace caps are a superset). The
  pidfd route takes the caller's real sets (`lx::trace::may_access_mode`) and works.

## Deploy note

`LxTaskInfo` (`src/ipc/protocol.rs`) grew by `caps: [u64; 3]`. Its users are lx-proc
(`procfs`, `fbsd.rs`) and lx-net (`rtnl.rs`). Since review 1 the kernel writes the whole
struct only to callers that set `LX_INFO_TASK_CAPS` in the word (lx-proc's `procfs`);
everyone else gets `LX_TASK_INFO_V1` bytes (the layout before), so a service built
before w29-a is never overrun. Deploy kernel, lx-proc and lx-net together anyway (one
drivers build): an old lx-proc with the new kernel simply shows no `Cap*` values.
