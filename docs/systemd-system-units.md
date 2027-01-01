# systemd system units on Hydra

Wave 25, group 25-S. Hydra's PID 1 is Hydra's own, not systemd. Since wave 22 a stand-in
runs each user's **user** units (docs/systemd-user-units.md). This document covers the
**system** units that Debian and Ubuntu packages ship: avahi-daemon, cups, chrony,
docker and many more. On Ubuntu, `apt install cups` enables `cups.service` and its socket
and starts it at once. On Hydra, before this wave, the unit files were installed but
nothing ran them, and `systemctl start cups` said "System has not been booted with
systemd as init system (PID 1). Can't operate."

## What is reused

The system manager is the same program as the user manager, `/usr/libexec/hydra-systemd-user`,
started with `--system`. Most of it is the same code:

- the unit-file parser `sdunit.h`, extended with the system keys listed below and a
  `[Socket]` section;
- the job engine: dependencies (`Requires=`, `Wants=`, `BindsTo=`, `PartOf=`,
  `Conflicts=`, `After=`/`Before=`), start and stop jobs, conditions, start limits,
  `Restart=`, timeouts, `ExecStartPre/Post`, `ExecStop`, `ExecReload`, kill modes;
- the D-Bus interfaces `org.freedesktop.systemd1.{Manager,Unit,Service,Scope}` and the
  private socket that systemctl prefers;
- a cgroup for each unit (`/sys/fs/cgroup`), the per-unit output logs, `Type=notify` with
  `sd_notify`, `PIDFile=`.

New in `--system` mode (system-only code in `userland/hydra-logind/sdsystem.h`, the
parser additions in `sdunit.h`):

| | user mode (wave 22) | system mode (wave 25) |
|---|---|---|
| bus | session bus | system bus, name `org.freedesktop.systemd1` |
| private socket | `$XDG_RUNTIME_DIR/systemd/private` | `/run/systemd/private` (root only, 0600) |
| notify socket | `$XDG_RUNTIME_DIR/systemd/notify` | `/run/systemd/notify` |
| unit search path | `~/.config/systemd/user` ... | `/etc/systemd/system.control`, `/run/systemd/transient`, `/etc/systemd/system`, `/run/systemd/system`, `/usr/local/lib/systemd/system`, `/usr/lib/systemd/system`, `/lib/systemd/system` |
| cgroup | `user.slice/user-UID.slice/user@UID.service/app.slice/NAME` | `system.slice/NAME` (or the unit's `Slice=`) |
| output log | `$XDG_RUNTIME_DIR/hydra-systemd/log/UNIT.log` | `/var/log/hydra-systemd/UNIT.log` (root only, rotated at 1 MiB, one old copy) |
| what it starts | `default.target` at the user's first login | `default.target` at boot, filtered (below) |
| process credentials | the user's | root, or `User=`/`Group=` |
| default working directory | home | `/` |

## Where it runs

hydra-session (the boot-time script that runs before SDDM) starts the manager after the
system bus and hydra-logind, in the background, under a small supervisor like hydra-nm's
(restart with a doubling wait, up to 60 s; an exit with status 0 ends it). The
supervisor starts nothing if `/usr/libexec/hydra-systemd-user` is missing or
`/etc/hydra/systemd-system.conf` says `Manager=off` (that line alone, spaces around it
allowed; the manager reads the file the same way). The line must be exact: `Manager=off`,
`Manager=on` or `Manager=auto`, no comment after it on the same line (`Manager=off # x`
counts as no setting, i.e. auto); comments go on lines of their own. One supervisor at a time: it holds
`flock` on `/run/hydra-systemd/supervisor.lock` while it and its manager run (the manager
inherits it; its services do not), so `hydra-session --start-systemd-system` during the
boot's wait for the login screen, or from `install-services.sh`, starts no second one.

- With no enabled system unit to run (every enabled unit is in the baseline, provided by
  Hydra or one Hydra does not run; rules below), the manager leaves at once with status 0
  ("nothing to start" in its log) and the supervisor ends: nothing runs, and `systemctl`
  says "System has not been booted with systemd" as before. `Manager=on` in
  `/etc/hydra/systemd-system.conf` keeps it running anyway. It also writes the baseline
  at that first start, if there is none.
- It owns `org.freedesktop.systemd1` on the system bus (Ubuntu's
  `/usr/share/dbus-1/system.d/org.freedesktop.systemd1.conf` lets root own it and
  everyone call it), opens `/run/systemd/private`, and only then creates
  **`/run/systemd/system`**, the directory that `sd_booted()` checks. From then on
  `systemctl` (status, start, stop, enable ...), `deb-systemd-invoke` and the `dh`
  postinst snippets work as on Ubuntu. A marker `/run/hydra-systemd/manager` (holding the
  manager's pid) tells Hydra's own scripts that this "systemd" is Hydra's stand-in.
- At exit (shutdown) it stops every unit in reverse dependency order (at most 15 s in all)
  and removes `/run/systemd/system`.
- `/run` shows as a tmpfs on Hydra, but its contents survive a restart (the VM test found
  a `/run/systemd/system` from the boot before, after a `poweroff -f`). So hydra-session
  removes a `/run/systemd/system` and marker left by a manager that is gone (the marker's
  pid is not a running `hydra-systemd-user --system`) at every boot, also with
  `Manager=off`; the supervisor's next start makes them again. If the directory cannot be
  removed at exit (runtime units in it), the marker stays with it, so it is never taken
  for real systemd. A `/run/systemd/system` without a marker while no supervisor holds the
  lock (a crash between its `mkdir` and the marker) is removed the same way.

`/run/systemd/system` changes how some programs behave: they now believe systemd is PID 1.
The ones that matter on Hydra:

- `systemctl reboot|poweroff|halt` still go to hydra-logind: Hydra's `systemctl` wrapper
  (`hydra-power`) treats a systemd with the marker as "not real systemd".
- `systemctl --user` talks to the user manager over its private socket in both cases.
  With `/run/systemd/system`, `enable`/`disable` become bus calls (`EnableUnitFiles`),
  which both managers now answer (below).
- `pam_systemd` and polkit already use hydra-logind (login1). SDDM login, `sudo` and the
  KDE session were tested with the manager running (VM test, below).

## Which units start at boot

The manager starts `default.target` (`graphical.target` on Ubuntu desktops) at boot with
everything it pulls in through `Wants=`, `Requires=` and `*.wants/` links, but:

1. **Units Hydra already provides** are never started by the manager. They show as
   `active` (sub-state `running`, status text "provided by Hydra: ..."), and
   `start`/`stop`/`restart` on them succeed and do nothing (logged in the manager log):
   `dbus.service`, `dbus.socket`, `dbus-broker.service`, `systemd-logind.service`
   (hydra-logind), `display-manager.service` and `sddm.service`, `polkit.service`,
   `NetworkManager.service`, `NetworkManager-wait-online.service`,
   `NetworkManager-dispatcher.service`, `wpa_supplicant.service` (hydra-nm does Wi-Fi),
   `bluetooth.service` (hydra-session's bluetoothd supervisor), `systemd-udevd.service` and
   `systemd-udevd-*.socket` (hydra-udev), `systemd-journald.service` and
   `systemd-journald*.socket` (Hydra's log reader), `ssh.service`, `ssh.socket`,
   `sshd.service` (hydra-remote-start), `getty@*` and `serial-getty@*` (Hydra's console),
   `user@*.service`, `user-runtime-dir@*.service`, `systemd-user-sessions.service`,
   `polkit-agent-helper.socket` and `polkit-agent-helper@*.service`
   (hydra-socket-activate); the list is `sys_provided` in `sdsystem.h`. A `Type=dbus` unit whose `BusName=` already has an owner on
   the system bus (udisks2, accounts-daemon, upower, which dbus-daemon starts itself) is
   shown the same way. Their D-Bus names stay where they are: the manager never takes
   them.
2. **Units that do not run on Hydra** are not started: a start finishes "done" and the
   unit stays inactive, as when a `Condition` is not met, with a log line naming the
   rule (`sys_notrun` in `sdsystem.h`). These are: `systemd-*` except
   `systemd-timesyncd.service`, `plymouth*`, `apparmor.service`, `snapd*`, `snap.*`,
   `snap-*`, `ufw.service`, `lvm2-*`, `dm-event.*`, `mdmonitor*`, `mdcheck*`,
   `multipathd*`, `blk-availability.service`, `grub-*`, `grub2-*`, `nvmf-*`, `nvmefc-*`,
   `console-setup.service`, `keyboard-setup.service`, `setvtrgb.service`, `cryptdisks*`,
   `e2scrub*`, `rsyslog.service` and `syslog.socket` (Hydra's log reader owns `/dev/log`),
   `emergency.service`, `rescue.service`, `kmod-static-nodes.service`, `ifupdown*`,
   `networking.service`, `netplan-*`, `cloud-*`, `open-iscsi.service`, `iscsid*`,
   `finalrd.service`, `casper*`, `ModemManager.service`, and all `*.mount`, `*.automount`,
   `*.swap`, `*.device`, `*.path`, `*.timer` units (see "Not supported").
3. **Units enabled before the manager came** are not started at boot. When the manager
   first runs on a system, it writes the enabled units it finds to
   `/var/lib/hydra-systemd/baseline` (the pool enables cron, smartmontools, lm-sensors,
   uuidd, accounts-daemon, udisks2, hardinfo2 ..., which Hydra has not run so far). Only
   units enabled later, by a package's postinst or by `systemctl enable`, start at boot.
   This keeps the promise "nothing new starts unless a package is installed and
   enabled". `systemctl enable` on a baseline unit takes it out of the baseline;
   `systemctl start` starts it once.

The administrator can change rules 1 and 2 with `/etc/hydra/systemd-system.skip`
(patterns, one per line: never started) and `/etc/hydra/systemd-system.run` (patterns
that run even though rule 2 says no). The manager log is `/var/log/hydra-systemd/manager.log`.

Targets, `network-online.target` and `time-sync.target` included, are reached as soon as
what they pull in has started; nothing waits for the network or the clock
(`NetworkManager-wait-online.service` is "provided by Hydra"). Daemons that need the
network retry by themselves (chrony, cups-browsed, avahi do).

A package upgrade (`deb-systemd-invoke restart`, `invoke-rc.d`, a maintainer script) that
restarts a baseline unit which is not running leaves it alone (logged): the upgrade of
cron or smartmontools does not start them.

## Commands

`systemctl` talks to the manager over `/run/systemd/private` as root and over the system
bus otherwise.

| Command | Works | Note |
|---|---|---|
| `status`, `show`, `is-active`, `is-failed`, `is-enabled`, `list-units`, `list-unit-files`, `list-jobs`, `cat` | yes, for everyone | `status` also shows the unit's recent output for root (Hydra's wrapper, from `/var/log/hydra-systemd`) |
| `start`, `stop`, `restart`, `try-restart`, `reload`, `reload-or-restart`, `kill`, `reset-failed` | root; others through polkit (`org.freedesktop.systemd1.manage-units`) | |
| `enable`, `disable`, `reenable`, `mask`, `unmask`, `preset`, `link`, `set-default`, `get-default`, `add-wants` | root; others through polkit (`manage-unit-files`) | the manager runs `systemctl` in offline mode (`SYSTEMCTL_INSTALL_CLIENT_SIDE=1`) to make the links, so the rules are systemd's own; `--now` works |
| `daemon-reload` | root; polkit `reload-daemon` | reads all unit files again (`daemon-reexec` is not supported) |
| `deb-systemd-helper`, `deb-systemd-invoke`, `invoke-rc.d`, `service` | yes | the postinst snippets of `dh_installsystemd` work as on Ubuntu |
| `journalctl -u UNIT` | yes (root) | Hydra's `journalctl` wrapper shows `/var/log/hydra-systemd/UNIT.log` |
| `systemd-analyze`, `systemctl isolate`, `systemctl edit`, `systemd-run` | not supported | use drop-ins in `/etc/systemd/system/UNIT.d/` |

The enable state is the `*.wants`/`*.requires` links in `/etc/systemd/system`, read as
systemd reads them. The manager reads unit files again on `daemon-reload` and before
starting a unit that is not running.

## Unit types

| Type | Supported |
|---|---|
| `.service` | `Type=simple`, `exec`, `forking` (with `PIDFile=` or the main-process guess), `oneshot` (with `RemainAfterExit=`), `notify` and `notify-reload` (`sd_notify`: `READY=1`, `RELOADING=1`, `STOPPING=1`, `STATUS=`, `MAINPID=`, `ERRNO=`; `WATCHDOG=1` accepted, `WatchdogSec=` not enforced, logged), `dbus` (ready when `BusName=` has an owner), `idle` (as simple) |
| `.socket` | `ListenStream=`, `ListenDatagram=`, `ListenSequentialPacket=` on paths, abstract names and ports (`[addr]:port`, IPv4 and IPv6); `SocketMode=`, `SocketUser=`, `SocketGroup=`, `DirectoryMode=`, `RemoveOnStop=`, `Service=`, `Backlog=`, `FileDescriptorName=`, `PassCredentials=`, `ReusePort=`. The manager holds the listening sockets and starts the service when one becomes readable, passing them as `LISTEN_FDS`/`LISTEN_PID`/`LISTEN_FDNAMES`; a service started another way gets them too. `Accept=yes` (one service per connection) is refused, logged |
| `.target` | yes |
| `.slice` | as a cgroup directory only (no limits) |
| `.timer`, `.path`, `.mount`, `.automount`, `.swap`, `.device`, system `.scope` | not supported: never started; `systemctl start` says so |

### Directives that run the process

Supported: `ExecStart*`, `ExecStop*`, `ExecReload`, `ExecCondition`; the prefixes `-`
(failure ignored), `@` (argv0), `:` (no variable expansion), `+` (full privileges: no
`User=`, no sandbox) and `!` (no `User=` change; the program drops its own ids);
`User=`, `Group=`, `SupplementaryGroups=`, `DynamicUser=` (as `nobody`/`nogroup`,
logged: there are no dynamic ids), `WorkingDirectory=` (with `~` and `-`), `UMask=`,
`Nice=`, `OOMScoreAdjust=`, `Limit*=` (setrlimit), `Environment=`, `EnvironmentFile=`,
`PassEnvironment=`, `UnsetEnvironment=`, `StandardOutput=`/`StandardError=` (`journal`,
`syslog`, `kmsg`, `inherit` go to the unit log; `null`; `file:`, `append:`,
`truncate:`), `StandardInput=null`, `RuntimeDirectory=`, `StateDirectory=`,
`CacheDirectory=`, `LogsDirectory=`, `ConfigurationDirectory=` (made under `/run`,
`/var/lib`, `/var/cache`, `/var/log`, `/etc`, owned by `User=`/`Group=`, with the
`*Mode=`; `RuntimeDirectoryPreserve=`; the `RUNTIME_DIRECTORY` and other variables),
`KillMode=`, `KillSignal=`, `SendSIGKILL=`, `TimeoutStartSec=`, `TimeoutStopSec=`,
`TimeoutSec=`, `Restart=`, `RestartSec=`, `RestartPreventExitStatus=`,
`SuccessExitStatus=`, `StartLimitIntervalSec=`, `StartLimitBurst=`, `RemainAfterExit=`,
`PIDFile=`, `BusName=`, `NotifyAccess=`.

## Sandboxing

systemd units often lock their daemon down (`ProtectSystem=strict`, `PrivateTmp=yes`,
`NoNewPrivileges=yes`, `SystemCallFilter=` ...). A stand-in that ran them without that
would leave the daemon more exposed than on Ubuntu without anyone knowing. The rule:
**a sandboxing directive is either enforced, or the start is logged as weaker than asked,
every time**: in the manager log, in the unit's log, and in `systemctl status` (the unit's
status text says "sandbox: N directives not enforced", and
`systemctl show -p HydraSandboxNotEnforced UNIT` lists them). An administrator who
prefers a refusal sets `Sandboxing=strict` in `/etc/hydra/systemd-system.conf`. Then a
unit with any directive that is not enforced fails to start (result `resources`, with a
log line naming the directives), except for directives listed in `SandboxingAllow=` there.

Enforced (Hydra has mount namespaces, `prctl` and capabilities; the manager sets these up
in the child before `execve`):

| Directive | How |
|---|---|
| `NoNewPrivileges=` | `prctl(PR_SET_NO_NEW_PRIVS)` |
| `CapabilityBoundingSet=`, `AmbientCapabilities=` | `prctl(PR_CAPBSET_DROP)`; `PR_CAP_AMBIENT_RAISE` with `PR_SET_KEEPCAPS` across `User=`. If the kernel refuses a step, it is logged as not enforced |
| `User=`, `Group=`, `SupplementaryGroups=` | `initgroups`/`setgroups`, `setresgid`, `setresuid` |
| `PrivateTmp=` | a private mount namespace with its own `/tmp` and `/var/tmp`: `/run/hydra-systemd/private-tmp/UNIT/tmp` and `/var/lib/hydra-systemd/private-var-tmp/UNIT/tmp` (mode 1777, in root's 0700 directories, never in the world-writable `/tmp`, where anyone could plant a link or a directory of their own under the name; a name that is a link, someone else's or writable by others keeps the unit from starting, logged), shared by the unit's processes, removed at stop without following links or crossing into another file system, made afresh at each start that is no restart (one left by a crash or reboot is wiped); `ExecStop=`/`ExecStopPost=` still run when the checks fail, with the system's `/tmp` (logged) |
| `ProtectSystem=yes/full/strict` | read-only bind mounts of `/usr`, `/boot`, `/efi` (`yes`), plus `/etc` (`full`), or of `/` except `/dev`, `/proc`, `/sys`, `/run`, `/tmp`, `/var/tmp`, the unit's own directories and `ReadWritePaths=` (`strict`) |
| `ProtectHome=yes/read-only/tmpfs` | an empty tmpfs (`yes`, `tmpfs`) or a read-only bind over `/home`, `/root`, `/run/user` |
| `ReadOnlyPaths=`, `ReadWritePaths=`, `InaccessiblePaths=` | bind mounts; inaccessible directories get an empty mode-0 tmpfs |
| `UMask=`, `Limit*=`, `OOMScoreAdjust=` | as above |

Not enforced, logged at every start (`sd_sandbox_bool` and `sd_sandbox_any` in `sdunit.h`):
`PrivateDevices=`, `PrivateNetwork=`, `PrivateUsers=`, `PrivateIPC=`, `PrivatePIDs=`,
`ProtectKernelTunables=`, `ProtectKernelModules=`,
`ProtectKernelLogs=`, `ProtectControlGroups=`, `ProtectClock=`, `ProtectHostname=`,
`ProtectProc=`, `ProcSubset=`, `RestrictAddressFamilies=`, `RestrictNamespaces=`,
`RestrictRealtime=`, `RestrictSUIDSGID=`, `LockPersonality=`, `MemoryDenyWriteExecute=`,
`SystemCallFilter=`, `SystemCallArchitectures=`, `IPAddressDeny=`, `DeviceAllow=`,
`DevicePolicy=`, `RemoveIPC=`, `NoExecPaths=`, `TemporaryFileSystem=`, `BindPaths=`,
`BindReadOnlyPaths=`, `RootDirectory=`, `RootImage=`, `RestrictFileSystems=`,
`SocketBindDeny=`, `SecureBits=`, `NetworkNamespacePath=`, `WatchdogSec=`, `MemoryMax=`,
`TasksMax=`, `CPUQuota=` and the other resource limits, `Delegate=` (the cgroup is made
but nothing is delegated). The kernel's cgroups have had the `cpu`, `memory` and `pids`
controllers since w27-c (`src/compat/linux/cgroup.rs`), but the manager does not write a
unit's limits into them. Settings that only relax or tune a sandbox, or have no meaning
on Hydra (`SystemCallErrorNumber=`, `PrivateMounts=`, `MountAPIVFS=`, `IPAddressAllow=`,
`ExecPaths=`, `KeyringMode=`, the `*Accounting=` and `*Weight=` keys and others:
`sd_sandbox_quiet` in `sdunit.h`), are accepted silently.

Another directive that is not supported (for example `TTYReset=`) is logged once per start
as "not supported by Hydra's system manager, ignored", as the user manager does.

Candidates to enforce next, without changing units: `PrivateDevices=` (a small `/dev`
tmpfs), `ProtectKernelTunables=` (read-only `/proc/sys`, `/sys`),
`ProtectControlGroups=`, `RestrictSUIDSGID=`. The kernel has seccomp filters now
(`src/compat/linux/seccomp.rs`, classic BPF); `SystemCallFilter=` needs the manager to
turn systemd's syscall sets into such a filter.

## sd_notify

`sd_notify` sends a datagram to `$NOTIFY_SOCKET` (`/run/systemd/notify`). libsystemd opens
an unbound `SOCK_DGRAM` socket and sends with the address in `sendmsg`; chrony and others
use `sendto`; some `connect` first. Since w26-n Hydra's Unix sockets (lx-ipc) have Linux's
datagram sockets (`docs/unix-dgram.md`), so all of these arrive, with the sender's
credentials from the kernel (`SCM_CREDENTIALS`, the manager's socket has `SO_PASSCRED`).

The manager handles `sd_notify` completely (`READY=1`, `STATUS=`, `MAINPID=`, ...; the host
tests send real notifications under Linux). **`Type=notify` units are active only after
`READY=1`**: `systemctl start` waits for it, `systemctl is-active` says `activating` until
then (w26-n VM test `tests/unix-dgram/vm-test.sh`: cups, and a unit whose script runs
`systemd-notify --ready` after 6 s: `activating` at 3 s, the start returns after 6.1 s,
`Status: "w26n ready"`). The manager still tests its notify socket at start; if a datagram
sent to it does not arrive (an lx-ipc without datagrams), `Type=notify` units run as
`Type=simple` and it says so ("the notification socket ... takes no datagrams").

A datagram counts only for the service its sender belongs to (its main or control
process, a process below them, or one in its cgroup); one from any other process, or
without credentials, is dropped. A sender that is already gone when the datagram is read
(`systemd-notify --ready` from a script, which then exits) cannot be placed: its
datagram counts for the one notify service waiting for its start, if there is exactly one,
else it is dropped. The socket is open to every user, as systemd's.

Unconnected Unix datagrams (a bound `SOCK_DGRAM` socket with its own queue; `sendto`/
`sendmsg` with an address, resolved in the sender's file context) came with w26-n
(`docs/unix-dgram.md`). Before them `chronyc` fell back from `/run/chrony/chronyd.sock`
to UDP on the loopback port 323 (the VM test below, of 2026-12-22); that has not been
measured again since.

## Coexistence with Hydra's stand-ins

hydra-logind keeps `org.freedesktop.login1`, hydra-nm keeps
`org.freedesktop.NetworkManager`, the bluetoothd supervisor keeps running BlueZ's
`bluetoothd` (`org.bluez`), and dbus-daemon keeps activating what it activated before.
Their units (`systemd-logind`, `NetworkManager`, `bluetooth`) are "provided by Hydra"
(rule 1): a postinst that runs `deb-systemd-invoke restart bluetooth` succeeds and does
nothing; `systemctl status bluetooth` says who provides it. `systemctl mask` and
`disable` on them only change the links, as on Ubuntu.

The user manager keeps its name on each session bus. Its `ListUnitFilesByPatterns` still
answers empty, because startplasma relies on that to use its own startup path.

## Access control

Mutating calls from a client that is not root go to polkit (`CheckAuthorization` with the
caller's bus name, interactive when the client allows it). The actions are
`org.freedesktop.systemd1.manage-units`, `manage-unit-files` and `reload-daemon`, from
systemd's own policy file, which Ubuntu installs: admins (the sudo group) after their
password, others never. Without polkit on the bus (or no answer, or a call with no
sender) the call is refused: fail closed. The private socket is root's only (made with
umask 077; libdbus lets only root in). Reading (`status`, `list-units`, properties) is open
to everyone, as on Ubuntu; unit logs are root's. The host integration test runs a fake
`org.freedesktop.PolicyKit1` that answers allow, then deny, then is gone
(`tests/hydra-systemd-system/fake-polkit.c`). The names `SetDefaultTarget` and
`AddDependencyUnitFiles` get must be unit names (never taken as options of `systemctl`).
`User=`/`Group=` are looked up through NSS in the manager; Hydra's Ubuntu root has "files"
only there, so a lookup does not wait; a network source in `nsswitch.conf` could stall the
manager while it looks a name up. More than 1024 groups: the first 1024 are kept, logged.

## Host and domain name files

`/proc/sys/kernel/hostname` and `domainname` (lx-proc's `File::Uts`, 0644 root) read the
caller's UTS namespace's names with a newline (as `uname`); avahi, bluetoothd and
`hostnamectl`-less scripts read them. Writes go to the kernel (`uts_write`,
`src/lx/uts_rules.rs`), with Linux's `proc_dostring` rule: the text up to the first
newline or NUL, at most 64 bytes, the whole write counted; a write at an offset continues
the name there, one past its end changes nothing. Differences from Linux: the writer needs
`CAP_SYS_ADMIN` (Linux's sysctl only asks for root's euid at open). The capability is the
process's effective one, not checked against the user namespace that owns its UTS
namespace as Linux's `sethostname` does: a process with `CAP_SYS_ADMIN` only inside a user
namespace of its own, still in the initial UTS namespace, may set the system's name here,
which Linux refuses (noted in review 1, low severity, not changed). A name that is not UTF-8 is refused with `EINVAL` (Hydra keeps the
names as text), and a character cut at 64 bytes is left out. Others' opens for writing are
`EACCES`. Tested by `tests/host-w25-s`, `tests/host-t29` (`uts_names_through_proc_sys_kernel`)
and `tests/linux/w25s_uts_test.c` (`w25suts.elf` in the KVM suite).

## Install and deploy

The manager is part of the boot files (`hydra-systemd-user.elf` in `\bin`, copied to
`/usr/libexec` at boot), and hydra-session starts it; `hydra-session` and `hydra-power`
are embedded in the kernel. A deploy of the kernel and `\bin` is all the system needs:
the first boot writes the baseline and starts nothing.

Packages are the admin's choice: `tools/services/install-services.sh` (as root, on Hydra
or over SSH: `ssh USER@HOST sudo bash -s -- avahi cups chrony < install-services.sh`)

1. writes the baseline first if there is none (`hydra-systemd-user --record-baseline`),
   so that the new packages' units are not in it;
2. installs the chosen set (`avahi`: avahi-daemon, avahi-utils; `cups`: cups,
   printer-driver-cups-pdf; `chrony`; `timesyncd`; `docker`: docker.io, experimental, with
   `/usr/local/sbin/hydra-docker-start` and drop-ins for docker.service and
   containerd.service; `powerdevil`: powerdevil, upower; `none`: the baseline only;
   default `avahi cups chrony`) with `apt-get install --no-install-recommends`; their
   postinst scripts enable the units;
3. records them in `/var/lib/hydra-systemd/installed` before apt runs, so that a partial
   failure stays removable (`--remove` removes those that are installed, if apt would
   remove nothing else; its log is a `mktemp` file);
4. on a running Hydra, starts the manager (`hydra-session --start-systemd-system`) and
   shows `systemctl status` of each unit. The last line is `HYDRA-SERVICES OK`.

A package installed later with plain `apt` works the same way once the baseline exists
(the first boot after the deploy writes it): if the manager is not running, its unit
starts at the next boot, or at once with `sudo /usr/libexec/hydra-session
--start-systemd-system`.

## What the real packages do (VM test)

`tests/hydra-systemd-system/vm-test.sh` installs the packages in an overlay of the pool,
reboots the overlay and checks that they run after the reboot. Results of 2026-12-22 (QEMU,
KVM, 2 CPUs, user network; the pool after the wave-24 deploy):

- **First boot with the manager**: it wrote the baseline (37 units the pool enables: cron,
  smartmontools, accounts-daemon, udisks2, nvmf-*, sockets and timers ...) and left at once
  ("nothing to start"); no `/run/systemd/system`.
- **install-services.sh avahi cups chrony**: 107-122 s (apt over the network); avahi-daemon,
  cupsd and chronyd started through the manager, `HYDRA-SERVICES OK`.
- **After a reboot** of the same overlay, all three and containerd were running under
  `/system.slice`; the only failed unit is docker.service (below):
  - cups: `lpstat -r` "scheduler is running"; the web UI on `http://localhost:631/` answers
    200; `cups.service` is `Type=notify`, run as simple (logged).
    printer-driver-cups-pdf installs; no printer is set up by it (`lpstat -v`: none).
  - chrony: synchronised over NTP through QEMU's network within 20 s (`chronyc tracking`:
    stratum 3, offset under 50 ms; `chronyc sources` reaches 4 Ubuntu servers). `chronyc`
    used UDP 127.0.0.1:323 (no Unix datagrams, see sd_notify). chrony's unit asks for 16
    sandboxing directives Hydra does not enforce; each start logs them.
  - avahi: avahi-daemon runs (`avahi-daemon: running [linux.local]`, with its chroot helper).
    It names itself `linux.local` because Hydra's host name is `localhost.localdomain`, which
    avahi refuses. QEMU's user network carries no multicast, so nothing else on a network
    was seen here; seeing other hosts is a test for the NUC.
- **docker.io**: installs (containerd, runc, docker CLI). containerd runs
  (`ExecStartPre=-/sbin/modprobe overlay` fails, ignored). dockerd stops at startup:
  `failed to create NAT chain DOCKER: iptables failed: iptables --wait -t nat -N DOCKER:
  iptables: Failed to initialize nft: Address family not supported by protocol` - Hydra has no netfilter
  (iptables/nft). Next, it would need overlayfs (or the vfs storage driver), cgroup
  controllers (`Delegate=` is logged as not enforced) and network namespaces with veth
  bridges for containers. `LimitNOFILE=infinity` was refused (EPERM) before the manager
  learnt to clamp it to `fs.nr_open`, and docker's `StartLimitBurst=` in `[Service]`
  (its old place) was ignored, so dockerd restarted every 2 s; both fixed (it now gives up
  after 3 starts in 60 s: `failed (Result: start-limit-hit)`, also after a reboot). Not fixed here (kernel side): netfilter, overlayfs.
  Later waves made Docker run (`docs/containers-step1.md`, `docs/containers-step2.md`;
  `install-services.sh docker` writes `hydra-docker-start`).
- **KDE login** with the manager and the services running: `tools/test_session.py login`
  passed (SDDM login, the session's scope and processes, the polkit agent, pkexec, Restart).
- **Boot time** to KDE's login screen (the `sddm-greeter` start after the kernel's start,
  from its `/proc/PID/stat` start time; the same overlay, alternating boots):

  | | boots | greeter start (s) | mean |
  |---|---|---|---|
  | manager off (`Manager=off`) | 4 | 7.74, 7.62, 8.21, 7.79 | 7.84 |
  | manager running avahi, cups, chrony | 3 | 9.81, 7.89, 7.56 | 8.42 |

  +0.6 s on the mean (one slow boot; the median is +0.1 s). The manager's first start waits
  for the login session (the greeter's or autologin's, in `/run/systemd/sessions`) and 3 s
  more. Without that wait, starting the three daemons beside SDDM made the greeter 1.6 s
  later (means 10.2 s against 8.6 s); a first try that waited with `pgrep` (a `/proc` walk
  every 0.5 s) cost about as much. The services are up some seconds after the login
  screen. After review 1 (one VM run, the manager running the three services each time):
  greeter start 7.65, 7.97, 7.62 s.
- **Restart from KDE** (review 1; `tools/test_session.py login` after the boots above, the
  three services running): 6 s from KDE's Restart (`logoutAndReboot`) to the kernel's
  reset, hydra-logind's restart at +2 s (the serial lines stamped by a `tail -F` on the
  host, which polls each second: ±1 s). The manager's stop of its units (at most 15 s)
  does not hold the restart up.

## Not supported (yet)

- Timers (`*.timer`): apt-daily, logrotate, fstrim and the like stay off, as before. A
  timer unit type is the next step (`OnCalendar=`, `OnBootSec=`, `Persistent=`).
- `Accept=yes` sockets; `.path`, `.mount`, `.automount`, `.swap`, `.device` units;
  transient system units (`systemd-run`); `systemd-analyze`; the journal.
- D-Bus activation through the manager (`SystemdService=` in a bus service file whose
  `Exec=` is `/bin/false`, as avahi's and timesyncd's are): dbus-daemon runs without
  `--systemd-activation`, so such names appear only because their units are enabled and
  started at boot.
