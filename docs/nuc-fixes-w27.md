# NUC findings of 2026-12-24/25 (wave 27, group 27-F)

What the NUC session showed, what was found in the VM, what was changed, and what only the
NUC can confirm. Each item ends with its tests and the NUC check (over SSH unless noted).

## 1. Bluetooth never comes up on the RTL8821CU (0bda:c820)

**Seen on the NUC.** No Bluetooth controller at boot. After unplugging and plugging the adapter
back: `download fragment 2 of 139: command fc20 not answered`, then `fc6d not answered`,
`1001 not answered`, while Wi-Fi (the same USB device, interface 2) did ~7000 control
transfers.

**Root cause (from the code; the parts of it marked VM were run in the VM).** usb-driver serves
every client of the USB device protocol (`MSG_USBDEV_*`) through **one** 256 KiB window
shared by all of them (`src/ipc/service.rs` maps the same window to every client of an
endpoint), and every client wrote its request and read its answer at **offset 0** of it:

- bt-hci writes an HCI command packet (firmware fragment `fc20`, `fc6d`, Reset `1001`) into
  the window and sends `MSG_USBDEV_CONTROL`; wifi-rtw88, polling registers and taking receive
  frames thousands of times a second on the same combined device, writes its own bytes at the
  same place in between. The control transfer then sends Wi-Fi's bytes, or a mix, as the HCI
  command: the controller ignores it and the command is "not answered".
- At boot, bt-hci reads the configuration descriptor through the window too (`usb::find`); a
  Wi-Fi transfer in between gave it garbage, `find` saw no Bluetooth interface and bt-hci
  ignored the device **silently** until it was plugged in again (it only looks at new handles).
- Contributing: a re-claim after a failed set-up did not reset the endpoints' data toggles
  (the first event after it could be dropped by the controller as a duplicate: `1001 not
  answered` on retries), and the event IN transfer was several packets long, so an event of
  exactly 16, 32, ... bytes waited for the next one (no short packet ends the transfer).

**Fix.**
- `src/ipc/protocol.rs`: `USBDEV_REGION` (64 KiB) and `usbdev_region(caller)`: usb-net,
  Wi-Fi, Bluetooth and the rest (printer) each have their own 64 KiB part of the window;
  usb-driver uses the caller's part for the request and the answer (`usbdev.rs`; checked at
  compile time that 4 parts fit), and each client addresses its own part (bt-hci,
  wifi-rtw88, usbnet-driver, usb-printer).
- usb-driver: an interrupt IN transfer is one packet (`udesc::in_buffer`); a claim of a device
  that was configured already (a re-claim) without alternate settings sends
  CLEAR_FEATURE(ENDPOINT_HALT) to its endpoints (data toggles back to DATA0).
- bt-hci logs why it does not use a device, once per reason:
  `[bt] VID:PID (device H) not used until it is plugged in again: <descriptor summary>`
  (bytes read of the total, each interface `i/alt class/subclass/protocol N ep`, or
  `[bad descriptor at byte N]`), and failed LIST/descriptor reads.
- Review 1: an interrupt IN transfer is exactly a whole number of packets (a 10-byte packet
  size got 16-byte, two-packet transfers); wifi-rtw88 and usbnet-driver poll again while a
  poll returned transfers (one 64 KiB part holds one 32 KiB Wi-Fi transfer and its header,
  the rest of a burst waited for the next interrupt). Its status text
  (MSG_BT_STATUS) adds `ignored:` and `last look:` lines and the failed set-ups per device.
- `B` request on the Wi-Fi control device 1:251 (`src/compat/linux/wifictl.rs`) returns
  bt-hci's status text; `tools/bluetooth/hydra-bt-status.sh` prints it (root).

**Tests.** `tests/host-w27-f` (3 tests: the parts do not overlap and fit, one-packet interrupt
buffers, `why_not` texts). VM: usb-net (CDC-ECM, QEMU usb-net) through its part: claimed,
DHCP lease on usb0 (VM run 1). There is no RTL8821CU in QEMU: the Bluetooth part itself
needs the NUC.

**NUC check.** Boot with the adapter plugged in (no replug needed: the boot case is the one
that was broken), then over SSH:

```
sudo /usr/local/sbin/hydra-bt-status.sh      # (installed by the script below)
grep -a '\[bt\]' /var/log/hydra-boot.log      # or the console log the lead collects
bluetoothctl show                             # Powered: yes, the controller's address
```

Look for `[bt] 0bda:c820: Bluetooth controller (interface 0, ...)`, the firmware download
ending (`firmware ... loaded`), no `not answered`, and in the status text no `ignored:` line
for 0bda:c820. If the adapter is still ignored the new `not used until it is plugged in
again: ...` line says what the descriptor looked like. Then a replug test (a person unplugs
and plugs it back): the same lines again, Wi-Fi keeps working meanwhile.

## 2. `docker run --rm hello-world` takes ~9.3 s on the NUC (~2 s in the VM)

**Measured (VM, `tests/containers/dockertime.sh` through `vm-docker.sh dockertime`, 2 CPUs,
6 GiB; zfs-server's new commit lines).** A `docker run --rm hello-world` takes ~1.9-2.1 s in
the VM, and the transaction groups tell where it goes: TXG #103111 (warm-up) to #103518 (the
logged run) are ~407 commits for ~6.5 runs: **~62 commits per `docker run`, nearly all asked
for by fsync** (containerd's bolt database, dockerd's container files, the snapshotter). Each
fsync that has something new commits a whole transaction group: the dirty blocks (~8
scattered writes, each one request waiting for the disk), the bitmap, a cache flush, the
uberblock, a second flush.

| VM disk | commit (mean) | writes / commit | flush | docker run (mean of 5) |
|---|---|---|---|---|
| IDE, host cache (default) | 16.8-18.5 ms | ~8 | 3.5-5.2 ms | 1923 ms |
| AHCI, `cache=none` | 17.0-22.1 ms | ~8 | 3.2-3.5 ms | 2102 ms |
| AHCI, `cache=none`, vectored writes (fix) | 14.6-16.4 ms | ~5.5 requests | 3.1-3.5 ms | 1901 ms |

So ~1 s of each run is commits even in the VM, whose "disk" is the host's page cache. On the
NUC each write and flush goes to the real disk: at ~140 ms a commit (a few ms per random write
and per flush, more on a spinning disk) the same 62 commits are the 9.3 s seen there. That is
the root cause as far as the VM can show it; **the NUC's commit lines will confirm it** (they
give the mean commit time, the writes per commit and the flush time on its disk).

**Fix (the biggest cost: one disk wait per write).**
- `MSG_BLOCK_WRITEV` (`src/ipc/protocol.rs`, 0x200A): READV's run table for writes.
  ahci-driver serves it with queued writes (WRITE FPDMA QUEUED, as many runs in flight at
  once as the disk has NCQ slots, in batches); other drivers answer ENOSYS and zfs-server
  goes back to single writes for good. After a failed or timed-out queued batch (read or
  write) the driver always resets the link (COMRESET): a failed NCQ command leaves the disk
  refusing every command until its NCQ error log is read or the link is reset, and the
  older recovery reset the link only for a disk that stayed busy (review 1). Then the batch
  and the rest go one by one. Boot word `noncqwrite` turns queued writes off (a drive that
  misbehaves with them; `[ahci-driver] queued writes off (boot word noncqwrite)`). Test
  hook: QEMU fw_cfg `opt/hydra/ahci` = `failq=N` (`hydra_run.py --ahci-test failq=N`) makes
  the Nth queued write batch fail at the disk (one command past its end).
- Review 2: after 2 failed queued batches of a kind (reads, writes) a port stops queueing
  that kind and says so once (`port N: 2 failed queued write batches: writes are no longer
  queued on this port`): a bad drive or link does not pay a 30 s wait and a link reset on
  every commit. zfs-server's vectored requests carry its deadline (`args[2]`, uptime ticks:
  its 60 s call timeout less 5 s); ahci-driver answers ETIMEDOUT to one that arrives later and
  checks the deadline before every copy to or from the window, so once zfs-server has given
  up (and writes the runs again one by one through the same window) the driver never reads
  the new data as the old request's or writes into it: at most the one command in flight
  goes on, from the bounce buffer, and the request fails. (A hung queued write is 30 s, a
  link reset up to ~10 s, an unqueued redo 30 s + a 30 s retry: more than zfs-server's 60 s.)
  More hooks: `failqrep` (every queued write batch from the Nth fails) and `lateq=N` (the Nth
  queued write batch waits for its caller's deadline first). Regression test:
  `tests/zfs/writev_vm.sh all` (modes plain, failq, failqrep, lateq; `WV-MODE m PASS`).
- zfs-server `Vdev::write_runs`: a commit's coalesced runs go out a vectored request's worth
  (32 runs, 252 KiB) at a time (`Spa::write_blocks`).
- zfs-server `commitstat.rs`: `[zfs-server] commits: N (F for fsync) in T s: mean M ms, max X
  ms; writes W (B blocks, U us each); flushes K, V us each` every 256 commits or 30 s, and
  `[zfs-server] slow commit: TXG #n took X ms (fsync)` (over 250 ms, at most one per 10 s).

Left for later (bigger changes): one flush per commit (the uberblock written with FUA after
the data's flush), and an intent log so that an fsync writes one log block and a flush
instead of committing a transaction group (ZFS's ZIL).

**Tests.** `tests/zfs/writev_vm.sh` (AHCI with NCQ: 300 files of 1-200 KiB, each fsynced,
their sha256 recorded; a second boot of the same disk checks them: `WV-ALL-OK`; 256 commits
with 1,323 write requests for 8,747 blocks). The suite's IDE disk takes the ENOSYS path.
`tools/hydra_run.py --disk-opts` (e.g. `cache=none`, `throttling.iops-total=200`) and
`VM_HARGS` in `tests/containers/vm-docker.sh` reproduce a slower disk.

**NUC check (SSH).** After the kernel/driver install: `sudo hydra-docker-start` (if not
running), then `for i in 1 2 3 4 5; do /usr/bin/time -f %e docker run --rm hello-world
>/dev/null; done` and the console log's `[zfs-server] commits:` lines (`grep -a 'zfs-server\]
commits\|slow commit'` in the log the lead collects). The commit mean times 62 is the
expected docker run time; the flush time says what the disk costs.

## 3. The SDDM background (5120x2880 PNG) appears 3-5 s late on the NUC

**Measured (VM, `tests/linux/imgdecode_test.c`, the Next wallpaper 5120x2880, 8.3 MB).**

| | Hydra before | Hydra after | Linux (WSL, same CPU) |
|---|---|---|---|
| decode (libpng, 59 MB of pixels) | 414-469 ms | 346-401 ms | ~350 ms |
| scale to 1920x1080 | 113-139 ms | 101-109 ms | 87-95 ms |
| 64 MiB of fresh anonymous memory touched (`mmapfault`) | 151 ms | 106 ms | 5.6 ms |
| 5 x 59 MiB malloc + touch + free (`malloc5`) | 733-820 ms | 518-520 ms | 30 ms |
| first read of the file (cold) | 186 ms | 179-186 ms | |

The decode itself is as fast as Linux's; the kernel cost is the first touch of anonymous
memory: one page fault per 4 KiB page (Linux maps 2 MiB at once with transparent huge pages).

**Changes (`src/memory/vm.rs`).**
- Anonymous fault-around: a fault on a private anonymous page whose previous page is mapped
  (a forward walk: memset, a decoder filling rows, a malloc'd buffer) maps up to 32 more
  zeroed pages of the same page table at once. Only real user faults (`handle_current_fault`),
  not `prefault`/`write_bytes`; never into shared, userfaultfd or read-only mappings; stops
  at the first page already there and when memory is low. The pages count for the cgroup's
  memory.max like faulted ones, and as page faults for perf's software counters (a program
  touching N fresh pages sees N faults, as on Linux: the suite's perf test checks that).
  Review 1: no fault-around at all while any control group has a memory.max (pages mapped
  ahead but never touched would count for the group; one near its limit could be OOM-killed
  for them). Docker containers without `--memory` set none.
- A fault that fills an entry that held no frame flushes only the local TLB entry: no CPU can
  cache a translation of a not-present entry, so the shootdown IPIs to every CPU running
  another thread of the process (on each first touch of a page) were not needed.
- `linux prof show` prints `[prof] anonymous fault-around: N pages mapped ahead in T ms (X ns
  each, Y ns of it taking a zeroed frame)`.

**What the VM cannot show.** Splitting the remaining cost: one page-table entry write costs
~6.7 µs in this VM (measured inside the fault-around loop; taking and zeroing the frame
~1 µs). That is the nested virtualization of the test host (KVM inside WSL2's Hyper-V
VM), not Hydra: on the NUC the same write costs nanoseconds, so faults there are far cheaper
than in the VM and the kernel paths of the decode are not what takes 3-5 s. The likely NUC cost
is the greeter's own drawing: SDDM's Breeze theme scales (and blurs, behind the login form)
the 14.7-megapixel image with Qt's software renderer on the NUC's CPU. **Only the NUC can
tell**: run the decode test there (below); if it takes well under a second, the time is in
the greeter's QML/Qt Quick rendering, and a screen-sized copy of the background
(`/usr/share/sddm/themes/breeze/theme.conf.user`, `background=`) is the remedy.

**Tests.** `tests/host/tests/vm.rs`: `anon_fault_around_walks_forward_only`,
`anon_fault_around_stays_in_its_page_table_and_frees` (and the existing prefault/discard
tests). `esp/bin/imgdecode.elf` (`imgdecode FILE ROUNDS`: phases with wall/user/sys times).

**NUC check (SSH).**
```
cp /bin/imgdecode.elf /tmp/ 2>/dev/null || true     # in the Ubuntu root: /tmp/imgdecode
/tmp/imgdecode /usr/share/wallpapers/Next/contents/images/5120x2880.png 2
```
(as in the VM: `cat imgdecode.elf > imgdecode; chmod 755 imgdecode`). Compare `decode`,
`mmapfault`, `malloc5` with the table. For the greeter: `linux prof on` on the console before
a logout, `linux prof show 20` after the background appeared (the system calls and faults of
those seconds).

## 4. Two password screens after a logout

**Root cause (VM, proven).** `hydra-rdp autologin on` sets `LockOnStart=true` in the user's
`kscreenlockerrc` so that the session SDDM starts by itself at boot is locked at once. That
setting is the user's, for every session: a login at SDDM's greeter after a logout (password
typed) started a session that locked itself at once, so the password was asked again.

**Fix.** `tools/rdp/root/etc/xdg/plasma-workspace/env/hydra-rdp.sh` (runs at each Plasma
start, before the screen locker reads its settings), while the RDP autologin is on: the
session's PAM service from hydra-logind's session file (`/run/systemd/sessions/ID`,
`SERVICE=`; `loginctl` refuses to run without systemd as PID 1): `sddm-autologin` →
LockOnStart true, any other service (`sddm`: the greeter) → false, unknown → unchanged.

**Test.** `tools/test_session.py relogin` (new case: autologin, locked start, Log Out, a login
at the greeter; checks `unlocked-after-login` = ScreenSaver.GetActive false and no
kscreenlocker_greet, and `login-service` = sddm). Before the fix (the first run, whose
script still asked loginctl and so changed nothing): `CHECK unlocked-after-login FAIL
ScreenSaver active: 'true', kscreenlocker_greet '1407'`, LockOnStart=true. After:
`1/1 session cases passed`, `session 3 service 'sddm' LockOnStart=false`.

Review 1: the setting is persistent, so the script fails closed: only a session whose
service is known to be `sddm` gets LockOnStart false; any other service, or a session file
it cannot read, writes true. The session is `XDG_SESSION_ID` or the `session-N.scope` of the
process's own control group (not the newest session file: hydra-logind rewrites them all
at once).

**NUC check.** Install the env script (below). A person at the screen: Log Out, log in at the
greeter: one password only. Then a restart: the autologin session still starts locked. Over
SSH afterwards: `grep LockOnStart ~hydra/.config/kscreenlockerrc` (false after a greeter
login, true after the boot's autologin).

## 5. `bash -ic` in a background group, `timeout -s KILL` around it

**Root cause (VM, proven with `tests/linux/ptyjob_test.c`).** tty-server did no job control on
pseudo-terminals: a read by a process of a background group of the terminal's session
waited for input instead of stopping the group with SIGTTIN (or EIO when SIGTTIN is ignored or
blocked), and `tcsetpgrp`/`tcsetattr` from the background just worked instead of stopping the
group with SIGTTOU. An interactive bash that starts in a background group sends itself SIGTTIN
until it is in the foreground, and a shell expecting the stop never got it; the job-control
dance of a shell under sudo's pty went wrong in the same way. Before the fix in the VM:
`FAIL bgttou-default` (tcsetpgrp from the background returned instead of stopping),
`FAIL ttin-default` and `FAIL ttin-ignored` (the background read hung, 30 s watchdog).

The reported `timeout -s KILL 10 sudo -u hydra bash -ic 'echo ok' </dev/null` itself passes
on the current tree (`ok sudo`, rc 0). `timeout -s KILL` ends with 124 on Ubuntu 26.04: its
`timeout` is uutils' (Rust coreutils 0.8.0), which does that on Linux too (checked in the
26.04 root on WSL's Linux); GNU's ends with 137. Not a Hydra difference.

**Fix.** tty-server (`background()` in `main.rs`): for a slave's read and the
terminal-changing ioctls (TCSETS*, TCSETA*, TCXONC, TCFLSH, TIOCSPGRP), a caller of the
terminal's session outside its foreground group asks the kernel (`LX_TTY_JOBSIG`, new
`SYS_LX_OBJ` sub-op of tty-server): 0 = the calling thread blocks or ignores the signal (a
read answers EIO, a change goes ahead), 1 = the signal was posted to the caller's group (the
call answers ERESTARTSYS and runs again once continued), EIO = the group is orphaned (POSIX).
Review 1: also TOSTOP (a background write stops with SIGTTOU when the terminal has TOSTOP
set) and TCSBRK, TCSBRKP, TIOCSBRK, TIOCCBRK, TIOCSETD among the changes. A caller in a PID
namespace of its own is not checked (answer 2): TIOCSPGRP/TIOCGPGRP do not translate group
numbers between namespaces yet, so a job-control shell in `unshare -pf` or `docker run -it`
sets the terminal's group with its own numbers and comparing them with the caller's real
group would stop its foreground jobs.

**Tests.** `esp/bin/ptyjob.elf` (13 cases with `tostop` and `pidns` (root); all pass on Linux and now on Hydra:
`PTYJOB PASS`, also the root `sudo` case), in `scratch/run_suite.py` (`ptyjob`).

**NUC check (SSH).** `cd /tmp; cat /bin/ptyjob.elf > ptyjob; chmod 755 ptyjob; setsid ./ptyjob
</dev/null | cat` in the Ubuntu root, and as root for the `sudo` case: last line `PTYJOB PASS`.

## 6. The greeter's kwin_wayland SIGSEGV at the session handover (docs/kwin-segv-w24.md)

Not reproduced in this group's runs: 2 relogin cases (a greeter handover after a logout,
plus their autologin boots) and the earlier session runs had no `signal 11` of kwin_wayland.
At the documented rate (~1 in 25-30 logins) that says nothing either way; nothing in this
group's changes touches the handover (hydra-logind's pause of the greeter's session is
unchanged). The diagnostics left in by w24-b (`code ref` lines naming libraries and offsets)
stay the way to narrow it the next time it shows; on the NUC: `grep -a 'signal 11 at' ` in
the console log after logins, and the `code ref` lines after it.

## 7. obexd crash loop at session start

**Seen on the NUC.** obexd killed by signal 6 dozens of times a second at session start, before
install-bluetooth.sh's wrapper (no phonebook plugins while evolution-source-registry is
missing) took effect.

**Analysis.** The abort is obexd's phonebook plugin failing without evolution-data-server's
registry; the wrapper removes those plugins, so once it is the session bus's way to start obexd
(from the next login after install-bluetooth.sh) the abort is gone. The *rate* is the
respawner's: bluedevil asks the session bus for org.bluez.obex again as soon as obexd is gone,
with no pause, and the bus starts it each time (hydra-systemd-user's start limit does not apply:
obexd is bus-activated, not a unit).

**Fix.** The wrapper (`tools/bluetooth/install-bluetooth.sh`, `/usr/lib/hydra-bluetooth/obexd`)
counts its starts in `$XDG_RUNTIME_DIR/hydra-obexd-starts`: more than 3 within 60 s wait 1, 4,
9, ... at most 30 s before obexd runs (the bus keeps one start pending meanwhile, so the
further asks add none), logged as `hydra-obexd: start N within 60 s: waiting D s first`.

**Test.** `tests/bluetooth/obexd_wrapper_test.sh` (renders the wrapper from the install script with a fake
obexd: starts 1-3 at once, 4th waited 1 s, 5th 4 s). Not reproducible in the VM (no Bluetooth
controller: bluedevil does not start obexd there).

**NUC check (SSH).** Re-run `sudo bash tools/bluetooth/install-bluetooth.sh` (rewrites the
wrapper), log out and in; then `grep -c 'obexd' ~/.local/share/sddm/wayland-session.log` or the
console log: at most a few obexd starts, `pgrep -a obexd` shows one running with `-P irmc,pbap`.

## 8. hydra-docker-start read the caller's stdin

`tools/services/install-services.sh` writes `/usr/local/sbin/hydra-docker-start` with
`containerd </dev/null` and `exec dockerd ... </dev/null`: started from an SSH command or a
script, the daemons no longer hold (or eat) the caller's input.

NUC: re-run `sudo bash tools/services/install-services.sh docker` (rewrites the start script);
`ssh nuc 'sudo hydra-docker-start; echo done'` returns.

## Deploying (all items)

- **usb-driver and all its clients go together**: wifi-rtw88, bt-hci, usb-printer and
  usbnet-driver address their own part of usb-driver's window (`usbdev_region`), so an
  old client with a new usb-driver (or the other way round) reads and writes the wrong
  bytes. They are all in the boot files (one `nuc-stage-bin.sh` run); do not copy one alone.
- ahci-driver and zfs-server: a new zfs-server with an old ahci-driver works (ENOSYS: single
  writes); `noncqwrite` turns queued writes off without a new build.
- tty-server and the kernel: a new tty-server with an old kernel works (LX_TTY_JOBSIG
  answers EINVAL: no job-control stops, as before).
- Pool side: `tools/remote/w27f-nuc-install.sh` (env script, hydra-bt-status.sh, obexd
  wrapper, hydra-docker-start).

## Known limits (left for later)

- Job control in a PID namespace: TIOCSPGRP/TIOCGPGRP do not translate the namespace's
  numbers (tcsetpgrp fails with ESRCH there), so a caller in a PID namespace is never stopped
  by SIGTTIN/SIGTTOU (shells in containers: "no job control").
- FreeBSD personality: its tcsetattr requests are not counted among the terminal-changing
  requests of a background caller (no SIGTTOU there).
- wifi-rtw88/usbnet-driver: draining the USB IN backlog costs one more poll per interrupt
  when nothing is left; they stop draining at half their receive queue (the rest waits in
  usb-driver for the next interrupt).
- Fault-around is off for every process while any cgroup has a memory limit
  (`cgroup::MEM_LIMITED` is global, not per cgroup).
- Only vectored requests carry zfs-server's deadline: a single READ/WRITE through the window
  that outlasts zfs-server's 60 s (a 30 s timeout, a reset, a 30 s retry) has the same
  theoretical window race.
