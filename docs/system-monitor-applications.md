# KDE System Monitor's Applications view on Hydra (design note, wave 11 Group D)

**Status:** implemented in wave 13 (Group SA) as option A; see "As built (wave 13)" at the
end. Before that, System Monitor showed "Applications view is unsupported on your system".
This note says why, what it needs, and how Hydra provides it.

## What System Monitor checks

The Applications page (plasma-systemmonitor, libksysguard's `ApplicationDataModel`, a
`CGroupDataModel`) is built on cgroup v2 and systemd's per-application units:

1. Its root is the user's systemd manager group:
   `/sys/fs/cgroup/user.slice/user-<uid>.slice/user@<uid>.service` (or under
   `/sys/fs/cgroup/unified` on a hybrid hierarchy). If that directory does not exist the
   model reports "unavailable" and the page shows the message.
2. Under it, every application is a group of its own, named as systemd and KDE name them:
   `app.slice/app-<desktop id>-<random>.scope` or `app-<desktop id>@<random>.service`.
   The model lists the directories, reads each one's `cgroup.procs` for its processes,
   and turns the desktop id into a name and an icon (`KService`). CPU and memory per
   application are summed from the per-process data System Monitor already has (it does
   not need `cpu.stat` or `memory.current`, though it reads them when present).
3. The groups are made when an application starts: KDE's launcher (`KProcessRunner`)
   asks the **systemd user manager** on the session bus (`org.freedesktop.systemd1`,
   `StartTransientUnit`) to create the scope (with the new PID) or the service.

Hydra has a cgroup2 mount at `/sys/fs/cgroup` and per-process groups (moved by writing
`cgroup.procs`, as login managers do; root only), but no `user@<uid>.service` group, no
systemd user manager on the session bus, so KDE starts programs with a plain fork and no
group is ever made.

## Options

**A. A systemd user-manager shim (preferred).** A small D-Bus service on the session bus
named `org.freedesktop.systemd1` (like `hydra-logind` stands in for logind) that
implements only what KDE uses: `StartTransientUnit` for `app-*.scope` (properties
`PIDs`, `Description`, `Slice`) and the unit lookups (`GetUnit`, `GetUnitByPID`, the
unit's `Id`/`Description` properties), and emits `JobRemoved`. It creates the group under
`/sys/fs/cgroup/user.slice/user-<uid>.slice/user@<uid>.service/app.slice/` and moves the
PID into it. Needs from the kernel/services: `mkdir`/`rmdir` of cgroup directories by the
user's own manager (delegation: the user owns its `user@<uid>.service` subtree, as
systemd delegates it), `cgroup.procs` writes by that owner for its own processes, an
empty group removed when its last process exits (or by the shim on `cgroup.events`
"populated 0"). Children stay in their parent's group (already so: fork inherits).
Effort: about 2–3 agent-days (shim, delegation rules in the cgroup code, tests), more
than this wave's 1.5-day budget.

**B. A synthetic read-only tree.** `/sys/fs/cgroup/.../app.slice/app-<name>-<pid>.scope`
made up from the process table: every process started by plasmashell, krunner or kwin
(a desktop launcher) heads an application with its descendants. No D-Bus, but names are
guesses (no desktop id), groups cannot be written, and it breaks programs that trust
`/proc/<pid>/cgroup` to match the tree. Not recommended.

## Where the code would go

The cgroup files are served with the other `/sys` and `/proc` files (Group K of wave 11
is moving the kernel's remaining copy of these out); the shim would be a userland
program in the image started by the session (an autostart or D-Bus activation file
for `org.freedesktop.systemd1` on the session bus).

## The Disks view ("Basic data partition")

System Monitor's disk sensors (ksystemstats' disk plugin) list the storage volumes Solid
knows that are mounted, named by their label or else their GPT partition name. Hydra's
root is a ZFS dataset (`hydrapool/...`), not a block device Solid knows, so the system
disk is never listed: in QEMU the Disks box is empty. On the NUC the one entry is a
mounted FAT partition whose GPT name is Windows' default "Basic data partition" (on the
live stick that is the stick's data partition; not checked on the machine). So the entry
itself is right as far as Solid goes, but the list misses the disk that matters. Showing
it needs the root pool's partition reported as the volume mounted at `/` (on Linux,
UDisks2 does this through libblockdev's ZFS support, which Hydra does not have); left
for later.

## As built (wave 13, Group SA)

**The tree.** The group directories are ordinary pool directories under `/sys/fs/cgroup`
(vfs-server makes, lists, removes and chowns them). The interface files in every group
directory (`cgroup.procs`, `cgroup.threads`, `cgroup.events`, `cgroup.controllers`,
`cgroup.subtree_control`, `cgroup.type`) are names vfs-server redirects to the kernel
(`calls/served.rs`), served by the kernel's cgroup mechanism (`src/compat/linux/cgroup.rs`;
the rules in `cgroup_rules.rs`, host-tested in `tests/host-w13-sa`), which keeps each
process's group (`Process::cgroup`: inherited at fork; `/proc/N/cgroup`; bpf device
programs). `cgroup.events` says `populated 1` while the group or one below it has a live
process. Hydra has no controllers: `cgroup.controllers` is empty and enabling one in
`cgroup.subtree_control` is `ENOENT`.

**Delegation.** Root's `chown` of a group's `cgroup.procs` (as systemd chowns
`user@UID.service`) gives the group, and the groups made below it, to that user. Opening a
group's `cgroup.procs` for writing needs root or its owner; a user may move a process only
if it is its own (real or effective uid) and it owns both the target group and the common
ancestor of the process's group and the target (cgroup v2's rule). So a user moves its
processes freely inside its `user@UID.service` subtree and nowhere else. Not done: `rmdir`
of a populated group is not refused (vfs-server removes the directory; the processes keep
their group path, and the stand-in and hydra-logind remove only empty groups), and a
write naming a group whose directory does not exist is accepted for root.

**At login** hydra-logind makes `user.slice/user-UID.slice/user@UID.service/app.slice`
(given to the user), the session's `session-N.scope` (root's) and the session bus's
`app.slice/dbus.service`; it removes empty groups at start, at a session's end and every
30 s, and when a user's last session ends it ends the processes of the user's application
scopes (the session bus stays, as before). Its method `HydraAttachToUserGroup(s group, au
pids)` moves a caller's own processes from its session scope into a group of its subtree
(the user manager asks PID 1 for this on systemd).

**The stand-in** `hydra-systemd-user` (`userland/hydra-logind/hydra-systemd-user.c`;
`/usr/libexec/hydra-systemd-user`, started by D-Bus activation of
`org.freedesktop.systemd1` on the session bus; hydra-session writes the activation file in
place of systemd's diverted one) answers `Version` = 249, so KDE's launcher (KIO) starts a
program itself and asks for a scope: `StartTransientUnit("app-<desktop id>-<random>.scope",
"fail", [Slice, Description, SourcePath, PIDs])` while the new process waits. The stand-in
makes the directory, moves the PIDs (directly, or through hydra-logind for a process still
in the session scope) and answers with a job that is done (`JobNew`/`JobRemoved`). Also:
`GetUnit`, `LoadUnit`, `GetUnitByPID`, `ListUnits`, `StopUnit`, `KillUnit`, `Subscribe`,
`Unsubscribe`, `SetEnvironment`/`UnsetEnvironment`/`UnsetAndSetEnvironment` (the
activation environment startplasma sends), `ListUnitFiles(ByPatterns)` (empty: startplasma
keeps its own start), the Manager's `Version`, `Environment`, `ControlGroup`, and each
unit's `Id`, `Description`, `ControlGroup`, `Slice`, `ActiveState`; `UnitNew`/
`UnitRemoved`. Anything else gets a plain D-Bus error. Scopes whose processes have all
exited are removed within 2 s. A restarted stand-in takes over the scopes it finds (their
descriptions are kept in `$XDG_RUNTIME_DIR/hydra-systemd/`).

**Seen in a KDE session** (wave 13 SA): Plasma itself, Firefox, Dolphin, Konsole (which
makes its own `main.scope` and per-tab scopes below its scope, through delegation), System
Monitor, System Settings, the session's autostart programs and a FreeBSD program started
from Kickoff through a `.desktop` file are listed with their names, icons, CPU and memory;
"Quit Application" on one removes it. Programs started from the console or `linux chroot`
stay in their parent's group.

## Wave 13, Group 13-C: the missing sensors, Read/Write, the disk name

**Networks box and "This page is missing some sensors".** ksystemstats' network plugin
takes NetworkManager if it answers on the system bus, else its netlink backend (libnl:
link, address and route dumps). Hydra has no NetworkManager; the netlink dumps were fine
(`tests/linux/nlprobe.c` runs the plugin's calls through libnl: `eth0` kept, addresses,
counters). The cause is timing: the backend skips its first update (an invalid
`QElapsedTimer` gives a negative interval), so a ksystemstats started by D-Bus activation
has no interfaces for its first half second, and System Monitor's Overview, which starts
it and asks at once, marks its `network/(?!all).*/...` sensors missing for as long as the
page stays open (later instances, started while something else was subscribed, had them;
on Linux the NetworkManager backend adds the devices at start). Hydra now starts
`ksystemstats --remain` with the session (`/etc/xdg/autostart/hydra-ksystemstats.desktop`,
written by the kernel's image setup), so it has the interfaces long before System Monitor
opens and keeps them when the last client goes. Checked in QEMU: with a warm daemon the
Networks box shows `eth0` with IPv4/IPv6 addresses and rates; what the page still lists as
missing is `gpu/all/usage` (no supported GPU) and the disk sensors when no disk is mounted.

**Read/Write columns.** They are the rates of `/proc/<pid>/io`'s `read_bytes`/
`write_bytes`, which Hydra did not have. The kernel now counts per thread
(`src/compat/linux/ioacct.rs`): `rchar`/`wchar`/`syscr`/`syscw` from the results of the
read and write family (and `sendfile`, `copy_file_range`), `read_bytes`/`write_bytes` from
the bytes moved through files in a file system (`Vnode` descriptors; there is no page cache
to attribute storage reads to). A thread's counts go to its process when it exits and a
process's to its parent when it ends (both moves under one lock with the readers, so a total
never dips). lx-proc serves `/proc/<pid>/io` (mode 0400, the
`ptrace` read rule) from `LX_INFO_PROCX` op `LX_PX_IO` 14. Known differences from Linux:
`syscr`/`syscw`/`rchar`/`wchar` count Linux calls only, while `read_bytes`/`write_bytes` are
counted where file data moves, for whatever thread runs (a FreeBSD program's file reads count
there too); a zombie reads zero (its counts went to the parent at exit, Linux moves them at the
reap); a parent that is not a Linux process gets nothing; `task/<tid>/io` shows the whole process.

**Per-process Download/Upload.** Not done: System Monitor gets them from
`ksgrd_network_helper`, which captures every packet with libpcap on an `AF_PACKET` socket
(needs `CAP_NET_RAW`) and maps them to processes through `/proc/net/tcp|udp` socket inodes
and `/proc/<pid>/fd`. Hydra has no packet capture (`AF_PACKET` is in no service), and
adding a copy of every packet to a capturing socket is not cheap.

**The disk name.** The kernel wrote GPT partition names and labels into the udev records
with every space as `_`; udev stores them encoded (`\x20`), and UDisks decodes them, so a
Windows data partition showed as "Basic_data_partition". The records now use udev's
encoding (`src/compat/linux/udev_names.rs`), and a partition whose GPT name is only a
tool's default for its type ("Basic data partition", "Microsoft basic data", "Linux
filesystem", ...) and whose file system has no label gets no `ID_PART_ENTRY_NAME`: Solid
then names it by the drive ("<size> Internal Drive (<model>)"). Checked in QEMU on the
udev record and UDisks' `Name`/`IdLabel` of such a partition; the System Monitor entry
itself was not seen (a FAT partition could not be mounted from the console in that run).
