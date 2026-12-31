# Glossary

Terms the code, the docs and the reports use with one meaning. Add a term only when work
names a concept.

## Processes

**System-wide ID**
: The kernel's number for a process or thread (`Process::pid`, a task id); never reused.
  Services keep these and ask the kernel how to show them.
  *Avoid:* "real pid", "global pid", "kernel pid".

**View ID**
: A process's or thread's number as one caller sees it: its number in the caller's PID
  namespace (the system-wide ID in the first one; jails do not renumber).
  *Avoid:* "local pid", "virtual pid", "translated pid".

**Process view**
: Which processes a caller sees and by which view IDs: its innermost PID namespace and its
  jail (`lx::procview::ProcView`). Visibility and numbering only; permission rules (ptrace,
  signals) are asked after it.
  *Avoid:* "pid translation", "namespace check", "PID view" for the whole rule.

**Outward / inward**
: The process view's two return rules. Outward: an ID shown to the caller (ppid, sender,
  owner), 0 outside its PID namespace (a jail does not hide the numbers it shows, as on
  FreeBSD: a jailed process's parent outside the jail keeps its number). Inward: an ID
  the caller gave (kill, wait4, pidfd_open, `/proc/<n>`), not found outside its view
  (namespace and jail), so the call answers `ESRCH`.
  *Avoid:* "to_view"/"from_view", "translate" without saying which way.

**PID namespace**
: A Linux namespace that numbers its processes from 1 (its init) and hides those outside
  it; the kernel names it by the system-wide ID of its init.
  *Avoid:* "pidns" in prose, "container".

**Jail**
: A FreeBSD jail: its processes see those of the jail and of the jails below it, by their
  system-wide IDs; others are hidden from lookups and lists, not from the IDs shown. Jail management is `personality/fbsd_jail.rs`; which jail sees which is
  the process view's rule.
  *Avoid:* "container", "sandbox".

## Services

**Service**
: A ring-3 program that serves part of the system to others over IPC: a driver
  (`e1000-driver`), a Linux-layer service (`vfs-server`, `lx-net`) or a device service
  (`display-server`). The kernel's supervisor starts and restarts it.
  *Avoid:* "server" for the Linux-layer services in prose, "daemon".

**Restart class**
: What a service's crash does to its clients: *Transparent* (calls wait and go on),
  *FailObjects* (open objects fail, new ones work), *EndLinux* (the session ends). A second
  crash within 30 s drops the service one class (the restart *ladder*).

**Kept state**
: Memory a service asks the kernel to hold across its own crash, so that the next instance
  can adopt its objects (`LX_SVC_KEPT`, `LX_SVC_ADOPT`).

**Personality**
: The system call interface a process sees (Linux, FreeBSD, macOS), chosen at `execve` from
  the program file and kept per process. 32-bit Linux is a flag of the Linux personality,
  not a personality.

**Stand-in**
: A Hydra program that answers another project's interface so unmodified Ubuntu programs
  work: `hydra-logind` (systemd-logind), `hydra-systemd-user` (systemd's managers),
  `hydra-nm` (NetworkManager), `hydra-udev-control` (udev's control socket).
  *Avoid:* "emulator", "fake" (fakes are test doubles).

**Boot word**
: A kernel option (`toram=full`, `nointelgpu`, `rtwlps`), read from the boot entry's load
  options, `\hydra\options.txt` and the start menu's choice (`src/arch/bootwords.rs`).
  *Avoid:* "kernel parameter", "cmdline flag".

## Boot and updates

**Boot files**
: The files in `\bin` of the EFI system partition (or `\hydra\kbin\ID` for a stamped
  kernel) that the kernel imports into the pool's `/bin` at every start; listed with CRC32
  and size in `FILES.TXT` (`docs/boot-files.md`).

**Kernel stamp**
: The 80-byte block `HYDRA-KSTAMP-01:` in a kernel built for the updater, holding the
  kernel's ID and version; it selects the kernel's own boot-file directory
  (`\hydra\kbin\ID`). An *unstamped* kernel uses `\bin`.

**Trial boot**
: One start of a new kernel through UEFI `BootNext` (entry "Hydra trial", not in
  `BootOrder`) with the TCO watchdog armed. Any failure falls back to the default kernel,
  because the firmware clears `BootNext` when it uses it (`hydra-trial`, `docs/remote-access.md`).
  *Avoid:* "test boot", "A/B boot".

**trial-ok**
: The file `/run/hydra/trial-ok`, written when a trial boot proved healthy: sshd, the
  greeter or Plasma runs, and the network answered (inbound SSH or a gateway ping). Only
  then is the watchdog fed past the trial's waiting time.

**Promotion**
: Making a trial kernel the default after trial-ok and 120 s more of health; the old kernel
  becomes `previous.efi`. *Fallback* is the opposite outcome: the next start used
  `BootOrder` after a failed trial.

## Power

**Driver power protocol**
: `MSG_POWER_SUSPEND`, `MSG_POWER_RESUME` and `MSG_POWER_REPLY`: how the kernel asks each
  ring-3 driver to prepare for S3 and to come back; a refusal or a missing answer abandons
  the sleep (`docs/sleep-power.md`).

**PCH resume**
: The steps `e1000-driver` runs on every wake for the Intel network controllers inside the
  chipset (I217-I219): ULP off, the PHY made reachable, PHY reset, the I217/I218 settings;
  ported from FreeBSD's BSD-licensed `e1000_ich8lan` (`docs/nuc-fixes-w29.md`).

**Receive watchdog**
: `e1000-driver`'s check (`rxwatch.rs`) that declares the receive path dead when frames go
  out and none come in for 15 s, and re-initialises the adapter with growing pauses.

## Networking

**Egress policy**
: `net-server`'s rule of which packets may leave while a VPN mode is on: only the tunnel
  and the VPN's own marked packets; the rest fail with `EPERM`. It is what the desktop calls
  the *kill switch*.

**Per-app tunnel**
: A VPN tunnel in a network namespace of its own whose only way out is the tunnel; programs
  started through it (`hydra-vpn run --via NAME`, "Run through VPN...") use the VPN while the
  rest of the system does not (`docs/vpn.md`).
  *Avoid:* "split tunnel" (that routes by destination, not by program).

**Kept copy**
: The `hydra-vpn` configuration `nm-NAME` that `hydra-nm` writes for a VPN connection made in
  KDE's settings, marked with the connection's UUID, and forgets when the connection is
  deleted or renamed.

## Live stick

**Copy-to-RAM**
: The live stick's mode in which zfs-server copies the stick's pool into a RAM disk and
  works from it, so the stick can be removed (`toram=`, `docs/live-toram.md`). *Full* copies
  the whole pool, *install* only what the installer needs.
