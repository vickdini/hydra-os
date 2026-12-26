# NUC fixes, wave 28 (group 28-F)

The lead's NUC session of 2026-12-26 on f8bd66a6 (i5-4250U, I218-V e1000e, AHCI, xHCI,
RTL8821CU Wi-Fi + Bluetooth, HD 5000 on DP++ port C): six sleep cycles with
`hydra-sleep-test 20 --check 30`, then Docker after a cold boot. Three failures and three
small items. For each: what the logs show, what the VM proves, what only the NUC can show,
the fix and its test.

## 1. Wired network dead after S3 wake 5

### What the NUC's log shows

Going to sleep took 11 s (`RESUMED 5: to sleep 11181 ms (... drivers 11140 ms ...)`):

- Task 15 is net-server (process 15, endpoint 0x28). Task 10 is the e1000 driver (endpoint
  0x22). 0x3a is the Wi-Fi driver's network endpoint. Label 0x9040 is `MSG_NETS_IFLIST`
  (Linux asking for the interface list: `ip link`, NetworkManager), 0x4004
  `MSG_NET_GET_STATUS`.
- net-server's timer polls each card's link (`link_status()` -> `MSG_NET_GET_STATUS`).
  The poll ran inside linux-server's IFLIST call, a hand-off call. During a hand-off only the
  server runs: every other task waits until the call ends or its deadline passes.
- The e1000 was already suspended. A request to a suspended e1000 went through its
  "request while asleep" path, which called `sys::power_wait()`. That is a sleep until the
  wake, so the driver slept inside the hand-off. The whole machine, the sleep task
  included, stood still until the deadline (5 s). It happened twice: `[handoff] expired:
  server 10 caller 15`, `server 15 caller 72`, calls to 0x28 and 0x22 of 5-6 s. That made
  `suspend intel_gpu: Suspended (6034 ms)` and `ahci_driver: Suspended (5041 ms)`.
- The Wi-Fi driver, also in `power_wait()` after its suspend reply, left net-server's call
  to 0x3a unanswered for 1 s (`[service] call to 0x3a by task 15: no reply`). This also
  shows after the wake: the Wi-Fi driver is restarted from scratch after S3.

After the wake the e1000 logged `resumed: link down`, then `link up: 1000 Mb/s` and the K1
workaround. From then on the counters stayed at `rx 19408` with `rx ring head 0 tail 255
next 0`, while tx kept counting. No missed or no-buffer frames were counted, and there was no
IOMMU fault line (VT-d was active, faults polled). So the MAC took in nothing at all: its
receive unit was off, or the PHY-to-MAC path was dead. The hardware's counters are cleared
by the reset and by S3, so the log cannot tell when the last frame came in. The rx value was
the same since line 951.

The suspend stall is not the cause of the dead receive path. Wake 1 had the same pattern
(the e1000 woken early through the request-while-asleep path) and worked. Wakes 1-5 all had
the e1000 woken early. **Why the receive path stayed dead after wake 5 is not in the log:
only the NUC can show it.** The new driver logs everything needed next time (below).

### What the VM proves (`tests/sleep/vm-sleep.sh w28net`)

The test runs Linux programs that ask net-server all the time (`ip -o link`,
`/proc/net/dev`, ping) while the disk driver's suspend is made 4 s late
(`slowsuspend=ahci_driver:4000`), so the network drivers stay suspended a while.

- Before the fix (lead's f8bd66a6 ISO): the NUC's pattern reproduced: `[handoff] expired:
  server 12 caller 24`, `hand-off call to 0x28 (label 0x9040) by task 22 took 5000 ms`,
  `hand-off call to 0x2e (label 0xa002) ... took 5010 ms`, `suspend ahci_driver: Suspended
  (10056 ms)` (4 s asked for).
- After the fix, three runs. While suspending there was never a hand-off expiry or a call
  of a second or more. The disk's suspend took 4015-4050 ms, as asked.
- Open, seen once in three runs after the fix (and in none of the before runs, of which
  there was one): right after a wake, lx-net (process 24, endpoint 0x2e) stopped answering
  the kernel's `/proc/net/dev` requests (`MSG_LX_PROC_NET`, label 0xa002). That gave five
  hand-off expiries of 5 s, and then the supervisor restarted it (`service on endpoint 0x2e
  (process 24) stopped answering`, `restarted 'lx_net' as process 549`). No call by lx-net
  showed up in the log, so its main thread was not waiting in a service call. A worker
  holding a lock across a call is a guess. The machine was running again by then, so this
  is not a suspended driver. Evidence: `scratch/w28/w28net-after-1.log` (not in git).
- `suspend rxdead=net_driver` (new test word) shuts the e1000's receive filter after the
  wake (RAH0's valid bit, RCTL's UPE/MPE/BAM), the same picture as the NUC: link up, tx
  moving, nothing in. In every run the watchdog logged `RECEIVE PATH DEAD: nothing comes in
  (...)` with the register dump, `re-initialising the adapter (try 1)`, `re-init 1 done:
  link up` and `receive path back after 1 re-init(s)`. Last run: `12 frame(s) sent, none
  received in 36 s` (Linux sends only ARP requests once its gateway stops answering), then
  72 of ping's 80 answers. After that came the usual checks (disk, ping, USB, keyboard).

### Fixes

- e1000-driver: while the machine is suspending, a request is answered at once and never
  waits for the wake: RECEIVE gets "nothing", GET_MAC the address, everything else EAGAIN.
  A request after the suspend phase (the wake already under way) still wakes the card early.
- hydra-rt `sys::power_wait_serving()`: the Wi-Fi, Bluetooth and USB-network drivers wait
  for the wake by answering requests with EAGAIN, not by sleeping on them. They log `[wifi]
  N request(s) answered EAGAIN while the machine slept`.
- net-server: no link polls and no refresh calls to the drivers while the machine is
  suspending.
- Kernel (`src/arch/sleep.rs`): a task that waits for the wake inside a hand-off call is
  logged (`[sleep] task N (endpoint E) waits for the wake inside a hand-off call: every other
  task waits until the call's deadline`), so the next such bug is named at once.
- e1000-driver receive-path watchdog (`rxwatch.rs`, host-tested in `tests/host-w28-f`). The
  path counts as dead when the link is up, no frame has come in for 15 s (frames received
  and the ring's head both count), and at least 12 frames went out at that rate. It also
  counts as dead when the receive unit is found switched off. Then the driver:
  - logs `[e1000-driver] RECEIVE PATH DEAD: ...` with RCTL, CTRL, STATUS, CTRL_EXT, the
    ring's registers, RAH0, IMS, the counters' deltas, PHY BMCR/BMSR, and on PCH parts
    FEXTNVM6, FWSM and K1;
  - re-initialises the adapter (try 2 on also power-cycles the PHY on PCH parts through
    LANPHYPC);
  - tries again after 30 s, 2 min, 10 min, then every 30 min while the path stays dead;
  - logs `receive path back after N re-init(s)` at the first frame.
- The register dump on the NUC answers the open question: RCTL.EN off means our resume path
  lost the receive set-up; RCTL fine but the PHY's BMSR or K1 state odd means the PHY or
  LPLU/K1 path. Whether a re-init or the PHY cycle brings the path back says the same from
  the other side.

## 2. Docker broken after a boot

### What the VM proves (`tests/containers/vm-bootdocker.sh`: real reboots of an overlay with Docker installed)

- With the w26-k/w27-f install (drop-ins in place): two boots, each 3/3 `hello-world` and
  busybox. One containerd runs, a child of dockerd, in dockerd's mount namespace, and
  `containerd.service` is the drop-in's `/bin/true`. **The plain hypothesis ("containerd.service
  starts on its own despite the drop-in") does not reproduce in the VM.**
- With containerd.service's drop-in removed (`PRE='rm -f
  /etc/systemd/system/containerd.service.d/hydra.conf'`): at the next boot the manager
  starts a real containerd in the first mount namespace (parent hydra-systemd, cgroup
  `containerd.service`) next to hydra-docker-start's. The two fight over one root
  (`/var/lib/containerd`) and one socket (`/run/containerd/containerd.sock`): the socket is
  gone, dockerd never comes up, and `docker.service` hangs in `deactivating`. That is a
  broken Docker after a boot, but not the NUC's exact picture (there dockerd ran and images
  were listed). A containerd outside dockerd's namespace that dockerd reaches over the
  shared socket would explain the NUC's errors (not shown in the VM): its shims would make
  the rootfs mounts in a namespace where Hydra refuses them, so runc would see an empty
  rootfs (`exec: "/hello": stat /hello: no such file`).
- `/run` outlives a reboot on Hydra (it is the pool's directory, not a tmpfs). With two
  containers running at the power-off of boot 1, boot 2's containerd logged `failed to load
  shim /run/containerd/io.containerd.runtime.v2.task/moby/...` for each, but Docker worked
  (3/3, busybox). That is stale state, not the NUC's failure.
- The NUC's `systemctl stop docker docker.socket containerd` leaving one containerd behind
  fits both pictures: the leftover is hydra-docker-start's own (docker.service's KillMode
  leaves it). The next start removes it through the pid file, and then everything worked.

**NUC-only: the NUC's failure was not reproduced in the VM** (normal boots, a missing
drop-in, stale /run state). Which containerd dockerd talked to at the NUC's boot is the open
question. The likeliest cause is that containerd.service ran a real containerd there: its
drop-in was missing or not in effect, or a package upgrade replaced it. The fix closes that
path whatever the cause, and the new start log records it. Check on the NUC: `ls -l /etc/systemd/system/containerd.service*
/etc/systemd/system/containerd.service.d/`. Then right after a cold boot run `sudo bash
bootdocker.sh`, which prints each containerd's parent, unit and mount namespace.

### Fix (`tools/services/install-services.sh docker`)

- hydra-docker-start uses its own socket, `/run/hydra-docker/containerd.sock`. It replaces
  any `--containerd=` the unit passes, so no other containerd can take over dockerd's
  connection.
- It stops any other containerd before starting its own and logs it
  (`/var/log/hydra-docker/start.log`: time, namespace, `another containerd PID (parent ...,
  mount namespace ..., cgroup ...): stopped`, `containerd PID up after N s (socket ready)`).
- With no dockerd and no containerd shim running, the last boot's runtime state in `/run`
  is stale and is removed (`/run/containerd`, `/run/docker`, `/run/runc`, `/run/docker.pid`;
  logged `stale runtime state of an earlier boot removed: ...`). docker.sock stays: it is
  docker.socket's listening socket.
- containerd.service is not masked. In the VM a masked containerd.service made the manager
  stop docker.service right after its start (`deactivating`, no dockerd), so the drop-in
  (an "active" no-op) stays the way to keep it out. A mask left by a test build is removed.
- VM, the same broken state with the fix (drop-in and mask removed after installing it):
  at the next boot hydra-docker-start found containerd.service's containerd and stopped it
  (`start.log: another containerd 197 (parent 192 hydra-systemd-u, mount namespace
  mnt:[4026531841], 0::/system.slice/containerd.service ): stopped`). Its own containerd was
  `up after 1 s (socket ready)` on `/run/hydra-docker/containerd.sock`, and Docker worked: 3/3
  hello-world, busybox. The manager restarts the stopped containerd (`activating`, harmless:
  it waits for the database lock and nobody uses its socket). bootdocker.sh still says FAIL
  then (`containerd-count=2 containerd-outside`): a second containerd is not the intended
  state, and the drop-in is what keeps it away.
- Test: `tests/containers/bootdocker.sh` (boot-time check, also for the NUC) and
  `vm-bootdocker.sh` (two real boots, `PRE=` for a command in the first one). Last line
  `BOOTDOCKER PASS` or `BOOTDOCKER FAIL: why`.

## 3. A parent never woken after its child's SIGKILL

### What is known

On the NUC, `hydra-sleep-test` (bash, under sudo, from ssh without a terminal) waited on
`mmd`. mmd was asking about an existing folder and reading its answer from stdin (sshd's
pipe or socket). `kill -9` from another ssh session removed mmd, but bash stayed in state S
with no children. Killing bash then left sudo waiting the same way. (0b7bbd58 already stops
hydra-sleep-test from running mmd on an existing folder.)

### What the VM shows (`tests/linux/killwait_test.c`, `vm-sleep.sh w28kill`)

The test covers each blocking call for the child (empty pipe read, socketpair read as
sshd's stdin, pty read, read of its controlling terminal, nanosleep, its own wait4,
FUTEX_WAIT) against each way the parent waits (waitpid(pid), waitpid(-1, WUNTRACED) as
bash, sigsuspend with a SIGCHLD handler, a ppoll self-pipe as sudo). The killer is a third
process, not the parent's child, that lives on for 8 s, so no other exit wakes the waiters:
the kernel's exit wait queue is global. It also runs the real chain (`bash -c 'CHILD; echo
after'` with CHILD reading the terminal, with bash killed, under sudo) and a child stopped
by SIGTTIN, then killed. Results:

- Linux (WSL): PASS. Hydra VM: PASS with 2 and 4 CPUs, as user and root, 15 rounds.
- `killwait hold 40` across two S3 cycles (16 parents waiting while the machine sleeps,
  children killed after the wakes): PASS in two runs (`vm-sleep.sh w28kill`).

**Not reproduced in the VM.** What only the NUC had: the wait came after many sleep cycles
and sshd's own stdin. The next time it happens, these lines show the state without a kill:
`cat /proc/PID/status /proc/PID/stack /proc/PID/wchan` of the waiting parent and
`ps -o pid,ppid,stat,wchan -e`, plus `ls /proc/PID/task` and each thread's status (bash
and sudo are single-threaded; a second thread would point to a lost signal target).

## 4. intel-gpu: port E "READ BACK WRONG" on every wake

Haswell ULT/ULX (device ids 0x0Axx; the NUC's HD 5000 is 0x0A26) has no DDI E (the CRT/FDI
port). Linux's `intel_ddi_crt_present()` says the same, and also checks SFUSE_STRAP bit 7
(CRT fused off). Port E's DDI_BUF_TRANS does not keep what is written there, so the read-back
failed on every wake: a false failure. The driver now leaves port E alone when there is no
DDI E (`resume::ddi_e_present()`, from the `pciid` argument and SFUSE_STRAP). Step 5 logs
`E absent (no DDI E on this GPU: not written)`. At start it logs `[intel-gpu] no DDI E on
this GPU (device 0x0a26): port E's buffer translation is not restored on wake`. Host test:
`tests/host-w27-a` `port_e_is_left_alone_without_a_ddi_e`.

## 5. hydra-sleep-test: no `[intel-gpu]` lines in dmesg

Drivers print with `sys::write(1, ...)` (SYS_WRITE to the console). That reaches the
console and the boot log but not the kernel log ring behind `/dev/kmsg` and `dmesg`. Now
SYS_WRITE of a service to fds 0-2 also goes into the kernel log ring, and the ring grew from
64 KiB to 256 KiB (the drivers' 60 s stat lines included). hydra-sleep-test reads `dmesg`
as before and now finds `[intel-gpu]`, `[e1000-driver]`, `[sleep]` and the other lines.
VM check: `vm-sleep.sh w28kill`, line `driver lines in dmesg`.

## 6. tests/linux ptyjob: `sudo: unknown user hydra`

The sudo case now runs as the first user with a uid of 1000 or more (else `nobody`). Without
either it is skipped with a message. `ptyjob.elf` is rebuilt.
