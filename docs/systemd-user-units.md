# systemd user units on Hydra

Wave 22, group 22-S. Hydra has no systemd: PID 1 is Hydra's own, and there is no
`/run/systemd/system`. Programs that ship a systemd **user** unit (OneDrive's
`onedrive.service`, Syncthing, rclone mounts, many developer tools) still work, because the
user's manager is a stand-in: `/usr/libexec/hydra-systemd-user`
(`userland/hydra-logind/hydra-systemd-user.c`, the unit-file rules in `sdunit.h`).

## What happens

- **At login.** hydra-logind starts the user's session bus at the first session and has
  the bus activate `org.freedesktop.systemd1` (the stand-in). The manager watches
  hydra-logind's `/run/systemd/users/UID` (it exists while the user has a session). When it
  appears, the manager starts `default.target` and everything it pulls in: the user's
  enabled units, from `~/.config/systemd/user`, `/etc/systemd/user` and
  `/usr/lib/systemd/user`, with their `*.wants`/`*.requires` links. When the desktop has
  started, the autostart entry `/etc/xdg/autostart/hydra-graphical-session.desktop` runs
  `hydra-systemd-user --graphical`, which starts `graphical-session.target` too.
- **System accounts.** A user whose shell is `nologin` or `false` (the login screen's
  `sddm`) gets no units at login; `systemctl --user` still works for it. (Ubuntu with
  systemd would start the globally enabled units for the greeter too.)
- **At logout.** When the desktop ends, `/etc/xdg/plasma-workspace/shutdown/hydra-graphical-session-end.sh`
  stops `graphical-session.target`'s units. When the user's last session ends, the manager
  stops every unit: `ExecStop=`, then the stop signal, then SIGKILL after `TimeoutStopSec=`,
  with at most 8 s in all (it notices the logout within 2 s). hydra-logind at once ends the
  user's other programs (the desktop's application scopes), but not the units' groups
  (`app.slice/NAME.service`), nor the session bus and the manager, which stay for the next
  login. What is still running in a unit's group 15 s after the logout gets SIGKILL from
  hydra-logind, unless the user has logged in again.
- **Skipped at login.** Hydra already starts some things itself: PipeWire, WirePlumber and
  pipewire-pulse from XDG autostart, the session bus, the Plasma session's own services
  (startplasma without systemd), portals. So the login does not start these units
  (`sd_login_skip` in `sdunit.h`): `*.socket`, `*.timer`, `*.path`, `*.mount`,
  `*.automount`, `*.swap`, `*.device`, `*.slice`, `*.scope`; `dbus.service`,
  `dbus-broker.service`; `pipewire.service`, `pipewire-pulse.service`,
  `pipewire-session-manager.service`, `wireplumber.service`, `filter-chain.service`;
  `xdg-desktop-portal*.service`, `xdg-document-portal.service`,
  `xdg-permission-store.service`; `plasma-*`, `kde-*`, `kwin*`, `kded*`, `ksmserver*`,
  `kactivitymanagerd*`, `baloo*`; `at-spi-dbus-bus.service`, `gnome-keyring*`,
  `gpg-agent*`, `dirmngr*`, `ssh-agent*`, `keyboxd*`, `gcr-ssh-agent*`; `systemd-*`,
  `snap.*`, `snapd.*`, `obex.service`, `dconf.service`, `xdg-user-dirs*`,
  `session-migration.service`, `user-session-migration.service`, `speech-dispatcher*`, `tracker-*`, `evolution-*`,
  `gvfs-*`, `ubuntu-report*`, `update-notifier*`. An administrator can add patterns, one
  per line, in `/etc/hydra/systemd-user.skip`. `systemctl --user start` still starts such a
  unit when asked by name.

## Commands

`systemctl --user` works as on Ubuntu. systemctl 259 talks to the manager over
`$XDG_RUNTIME_DIR/systemd/private` (falling back to the session bus), and the stand-in
answers both.

| Command | Works | Note |
|---|---|---|
| `start`, `stop`, `restart`, `try-restart`, `reload`, `reload-or-restart` | yes | waits for the job, as with systemd |
| `status`, `show`, `is-active`, `is-failed`, `list-units`, `list-jobs`, `kill`, `reset-failed` | yes | `status` also shows the unit's recent output (Hydra's `systemctl` wrapper) |
| `enable`, `disable`, `is-enabled` | yes | systemctl does these itself (links in `~/.config/systemd/user`); the manager reads unit files again whenever a unit is idle. `list-unit-files`, `mask`, `unmask`, `preset` are systemctl's own offline work too (not tested) |
| `enable --now`, `disable --now` | yes | Hydra's wrapper (`/usr/local/bin/systemctl` → `hydra-power`) runs them as two steps, because systemctl ignores `--now` without systemd |
| `daemon-reload` | yes | |
| `set-environment`, `unset-environment`, `import-environment`, `show-environment` | yes (not tested) | for units started afterwards |
| `edit`, `cat` | systemctl's own (not tested) | |
| `journalctl --user -u UNIT` (`-n N`, `-f`, `-e`) | yes | `/usr/local/bin/journalctl` reads the unit's log; every other `journalctl` call goes to the real one |
| `systemctl --user` timers, sockets, paths, mounts | **no** | the units load and show, but nothing triggers them (see below) |

The log of each unit is `$XDG_RUNTIME_DIR/hydra-systemd/log/UNIT.log`: the program's
stdout and stderr, plus the manager's own lines ("Started ...", "Main process exited ...").
It keeps the last 1 MiB plus the 1 MiB before it (`UNIT.log.old`), and is gone at reboot.
A running unit's log is looked at every 2 s: past 1 MiB, its last 1 MiB goes to
`UNIT.log.old` and the file is emptied in place (the program keeps writing to it; a line
written in that moment may be lost). Hydra has no user journal.

## Unit features

Supported: `[Unit]` Description, Documentation, Wants, Requires, Requisite, BindsTo,
PartOf, After, Before, Conflicts, Condition*/Assert* PathExists, PathIsDirectory,
PathIsSymbolicLink, FileNotEmpty, FileIsExecutable, DirectoryNotEmpty, User, Environment
(the other conditions count as met), RefuseManualStart/Stop, StopWhenUnneeded,
StartLimitIntervalSec, StartLimitBurst. `[Service]` Type=simple, exec, forking (PIDFile= or
the only process left), oneshot (with RemainAfterExit=), notify (READY=1, MAINPID=,
STATUS=; if the notify socket cannot be made, it is treated as simple), dbus (as simple),
idle (as simple); ExecStartPre=, ExecStart=, ExecStartPost=, ExecReload=, ExecStop=,
ExecStopPost= with the `-`, `@`, `:` prefixes (`+`/`!` are accepted, since the manager has
no privileges to give or drop); `$VAR` and `${VAR}` expansion; Environment=,
EnvironmentFile= (with `-`); WorkingDirectory= (`~`, `-`); Restart= (no, on-success,
on-failure, on-abnormal, on-abort, on-watchdog, always) with RestartSec=,
RestartPreventExitStatus=, RestartForceExitStatus=, SuccessExitStatus=;
TimeoutStartSec=, TimeoutStopSec=, TimeoutSec=; KillMode= (control-group, mixed,
process, none), KillSignal=; PIDFile=; BusName=; all specifiers (`%h`,
`%t`, `%i`, `%I`, `%n`, `%u`, `%U`, `%E`, ...); templates (`name@.service`,
`name@instance.service`); drop-ins (`NAME.d/*.conf`, `name@.service.d`, `service.d`);
masking (links to `/dev/null`); aliases from `[Install] Alias=`.

Each service runs in its own cgroup, `user@UID.service/app.slice/NAME`, so `status` lists
its processes and a stop reaches all of them. A main process named by `PIDFile=` or
`MAINPID=` is taken only if it is in that group (as systemd does); the PID file is read
when the starting process exits and, if it is not there yet (a daemon that forks twice and
writes it later), once a second for 10 s more while the unit runs. `StartLimitBurst=` above 64 counts as 64. Unit-file lines
that are not UTF-8 are skipped (as systemd does), so every name and text the manager sends
over D-Bus is valid.

Behaviour as in systemd: a start asked for while the unit is still stopping waits for the
stop to end (the stop job is canceled and a restart job takes its place); `Requires=`
without `After=` starts both units together, and a failed start of the required unit does
not stop the other one (with `After=`, it does not start); a condition that fails when an
automatic restart is due leaves the unit inactive; a restart whose start half fails ends
failed (its job "failed"; `Restart=` then applies as for any failed start); a reload asked for
while the unit is stopping is refused (TransactionIsDestructive); `GetUnit` of a unit that is
not loaded answers NoSuchUnit without UnitNew/UnitRemoved signals.

The manager runs only with a runtime directory of the user's own that nobody else can
write (`$XDG_RUNTIME_DIR`, or `/run/user/UID`); it never falls back to `/tmp`.

Accepted and ignored: `StandardInput=`, `StandardOutput=`, `StandardError=`,
`SyslogIdentifier=` (the output always goes to the unit's log), `Slice=`, `NotifyAccess=`.
Every other key the manager does not know (sandboxing and resource keys such as
`ProtectSystem=`, `PrivateTmp=`, `MemoryMax=`, `Nice=`, `LimitNOFILE=`, also
`SendSIGKILL=`, `WatchdogSec=`) is skipped and named in the unit's log ("not supported by
Hydra's user manager, ignored") when the unit starts.

Not supported: `.socket`, `.timer`, `.path` and `.mount` activation (the units load, but
nothing starts them on their trigger), `systemd-run --user`, `loginctl enable-linger`
(the units run only while the user is logged in), user units started before any login.

## OneDrive

Ubuntu's `onedrive` package (2.5.10) enables its user unit for **every** user when it is
installed (`/etc/systemd/user/default.target.wants/onedrive.service`). On Hydra, as on
Ubuntu, it then starts at each login. For a user who has not signed in, `onedrive --monitor`
fails, and `Restart=on-failure` with `RestartSec=3` and a 15 s `ExecStartPre=` sleep starts
it again about every 20 s while the session lasts. `systemctl --user disable onedrive` only
removes the user's own link; systemctl says so, and the global link still starts it. A user
who does not want it runs `systemctl --user mask onedrive`. An administrator who wants it
for nobody runs `sudo systemctl --global disable onedrive` (systemctl removes the global
link itself and asks no manager; each user's manager reads the change at the next login;
tested in `tests/hydra-systemd-user/inner.sh` under `--root`). Hydra leaves the package's
choice as it is on Ubuntu. A user who wants it signs in once
(`onedrive` in a terminal, then paste the redirect URL), and the unit then syncs.

## System-wide services (not done)

System units (`/lib/systemd/system`, `systemctl start` without `--user`) are out of
scope. Doing them would need: a system manager (the same stand-in run as root, without the
login rules, with ordering against Hydra's own boot), unit search paths for the system,
`User=`/`Group=` and the other credential keys (which need privileges), socket activation
(Hydra already has `hydra-socket-activate` for D-Bus), and a decision about which of
Ubuntu's enabled system units Hydra already replaces (logind, udev, networkd, journald,
timesyncd, and others). Until then a package's postinst that runs `systemctl enable` keeps
working (systemctl makes the links offline), and `systemctl start` for a system unit says
that the system was not booted with systemd.

## Tests

- `tests/hydra-systemd-user/run.sh` (WSL, root): unit tests of `sdunit.h` (parser,
  drop-ins, specifiers, time spans, command lines, environment files, Restart= decisions,
  ordering, login skip list), then `integration.sh`: the stand-in on a private session
  bus in the Ubuntu 26.04 chroot `/opt/u2604`, driven by its real systemctl 259 (start,
  stop, restart, status, show, list-units, Restart= with RestartSec=, start limit,
  Requires+After with a oneshot, forking with PIDFile, notify, templates, missing
  programs, enable/disable, daemon-reload, login and logout, `enable --now` and
  `disable --now` through the wrapper, journalctl). The integration part needs nothing
  outside a temporary directory.
- `tests/hydra-systemd-user/vm-test.sh` (WSL, root): Hydra in KDE on an overlay of the
  pool: units at login, Restart=, OneDrive's unit with `enable --now`, logout and a new
  login, and the wave's other checks (the donation module, `/proc/bus/input/devices`, PCI
  `config`, prctl, IN_OPEN, `oom_score_adj`).
