# The Hydra updater (wave 28, group 28-U)

Hydra updates itself the Linux way: Hydra's own parts are `.deb` packages in a signed APT
repository, and `apt update && apt upgrade` (or `hydra-update upgrade`) installs them next to
Ubuntu's. What is special is the kernel: a new kernel is never made the default directly. It
is staged as a **trial** (the `hydra-trial` mechanism of wave 16), started once at the next
restart, and becomes the default only after that start came up; a kernel that does not come
up leaves the old one running, by itself.

Until wave 28 every update of the NUC was a manual lead session (`nuc-stage-bin.sh`,
`nuc-push.sh` + `hydra-trial promote`, install scripts run by hand). The manual tools still
work (section 9).

## 1. Packages

Built on the host from a built tree (`cargo` + `make build`), no stick image:
`tools/updater/build-packages.sh [--version V] [--kernel EFI] [--bin DIR] [--out DIR]`.

| Package | Contents | Maintainer scripts |
|---|---|---|
| `hydra-kernel` (amd64) | `/usr/lib/hydra/kernel/hydra.efi` (the kernel, **stamped**), `bin/*` (its boot files: `esp/bin`, `FILES.TXT` made anew), `STAMP` | postinst: `hydra-update kernel-stage` (section 3); prerm (remove): `kernel-unstage` |
| `hydra-tools` (all) | `hydra-update`, the notifier, APT's hook, `/etc/hydra/update.conf`; `hydra-trial`, `hydra-watchdog`, `hydra-remote-start`, `add-lab-key` and the rest of `tools/remote/root` (same paths as `install-remote.sh` put them); the feature scripts in `/usr/share/hydra/tools`; `/usr/lib/hydra/VERSION` | postinst: marks a **refresh** of the installed features (section 5) |
| `hydra-desktop-config` (all) | nothing but its postinst | postinst: `install-no-donate.sh`, `install-automount.sh` (both idempotent, no apt) |
| `hydra-system` (all) | depends on the three above (`>=` its version) | — |

**Versions** come from git: `0.YYYYMMDD.HHMMSS+gHASH` (the commit's UTC committer time, so
dpkg orders newer commits later), plus `.dEPOCH` for a tree with changes
(`tools/updater/version.sh`; run it in Git Bash for an `E:\os-NNN` worktree, whose `.git`
file WSL's git cannot follow, and pass `--version`).

Conffiles (`DEBIAN/conffiles`): `/etc/hydra/update.conf`, `/etc/hydra/remote/sshd_config`,
`/etc/apt/apt.conf.d/80hydra-update`, `/etc/xdg/autostart/hydra-update-notifier.desktop`.
A file that `install-remote.sh` put there earlier is taken over silently when it is the
same; `hydra-update upgrade` keeps the local one when both changed (`--force-confold`), a plain
`apt upgrade` asks, as Ubuntu does.

## 2. The kernel's stamp and its own boot files

The kernel and its `\bin` programs are one unit: a trial kernel must not run with the old
kernel's drivers, and the old kernel that a failed trial falls back to must not run with the
new ones. So each packaged kernel brings its own boot-file directory:

- The kernel holds an 80-byte block `HYDRA-KSTAMP-01:` + 64 NULs (`src/fs/bootlist.rs`,
  `KSTAMP`, read with a volatile read). `tools/updater/kstamp.py stamp` writes
  `"ID VERSION"` into the 64 bytes of the packaged copy; ID = the first 8 hex digits (upper
  case) of SHA-256 over the unstamped file, a NUL and the version. The build's own
  `bootx64.efi`, an install stick and every older kernel are unstamped.
- At boot a stamped kernel imports its boot files from `\hydra\kbin\ID` (an 8.3 name: no
  long-name trouble on the NUC's firmware, `docs/boot-files.md`) when that directory has a
  `FILES.TXT`; otherwise, and for an unstamped kernel, from `\bin` as before. Log lines:
  `[boot] boot files: this kernel's own \hydra\kbin\ID (kernel ID version V)`,
  `[boot] boot files: an unstamped kernel: \bin`, or
  `[boot] boot files: kernel ID version V: no \hydra\kbin\ID\FILES.TXT, so \bin (its boot files may not match it)`.
  The fixed files (`\bin\ld-hydra.so` → `/lib64`) come from the same directory.
- The pool's `/bin` copies follow whichever kernel booted (the import compares and rewrites),
  so after a fallback the old kernel's programs are back in `/bin`.
- `/run/hydra/kernel-stamp` (`id=`, `version=`, `bootbin=`) tells userland which kernel runs
  and which directory it used (`src/arch/trial.rs` `after_pool`). Kernels from before w28-u do
  not write it; `hydra-update` ignores a file more than 2 s older than this boot's
  `/run/hydra/boot-image` (written just before it; `/run` lives in the pool and outlives a
  restart). The staged kernel counts as adopted (promoted by hand) only when it is also
  `\EFI\hydra\hydra.efi`: a trial that panics at once leaves its stamp to the old kernel's
  boot, which must be a failure, not an adoption.
- The ID covers the kernel, the version **and the boot files** (`kstamp.py stamp ... BINDIR`:
  each file's name and SHA-256): repackaging the same kernel and version with other boot
  files gives another ID, so a kernel's live directory is never rewritten in place.

`FILES.TXT` is written last (as `FILES.NEW`, renamed): a directory without it is incomplete
and never used. Directories no kernel uses are removed (`hydra-update gc`, also after each
staging, promotion and failure); kept are those of every kernel file on the partition
(`hydra.efi`, `previous.efi`, `BOOTX64.EFI`, `trial.efi`, an interrupted promotion's
`.OLD`/`.NEW` twins), the running kernel, the staged one (state `pending`) and the one being
staged. When one of those files cannot be read nothing is removed. A cancelled or failed
trial's `trial.efi` is deleted, which frees its directory.

All changes of the state file or the EFI partition (staging, unstaging, `gc`, the boot step's
promotion or failure record, APT's hook) take one lock (`/var/lib/hydra-update/esp.lock`);
the boot step holds it only while it changes something, never during its waits, and reads
the state again each time. With three kernels
(default, previous, trial) of 14 MiB and their 38 MiB of boot files the EFI partition holds
about 160 MiB plus the legacy `\bin`; installed systems have 512 MiB.

## 3. Installing a kernel: stage, try, promote or fall back

`hydra-kernel`'s postinst runs `hydra-update kernel-stage /usr/lib/hydra/kernel`:

1. Not an installed system (no `/run/hydra/boot-disk` with an EFI partition holding
   `\EFI\hydra\hydra.efi`, or `/run/hydra/live` exists: a stick, a chroot, a live
   session; `find_esp`): the kernel stays in `/usr/lib/hydra/kernel`, nothing on any EFI
   partition changes.
2. The default kernel has this stamp already: its boot files are written and checked
   (`write_kbin`), the state says it is active, nothing else. A kernel staged before it
   is cancelled (`hydra-trial cancel`, its `trial.efi` goes; event `canceled V (kernel W,
   the default kernel, was installed again)`; `stage_locked`).
3. Space: the kernel three times (`trial.efi`, then at the promotion the old default kept as
   `previous.efi` and one `.NEW` copy at a time) and its boot files, in 32 KiB clusters, plus
   2 MiB, against the free space plus the old `trial.efi` (about 82 MiB with a 14 MiB kernel
   and 38 MiB of boot files). A kernel staged earlier and not tried yet keeps its boot files;
   only when there is no room for both, and cancelling it (its `trial.efi` and, when no
   other kernel uses them, its boot files) really makes enough room, is its trial cancelled
   first (event `canceled V (replaced by W; no room for both)`, the notifier's "Hydra kernel
   update replaced"), never left staged without them. Otherwise: refused before anything is
   written, and the earlier kernel stays staged (`... Nothing staged; kernel V stays staged.`).
4. `\hydra\kbin\ID`: every file copied, read back and compared, then `FILES.TXT`.
5. `hydra-trial install --wait TRIAL_WAIT KERNEL`: `\EFI\hydra\trial.efi`, the entry "Hydra
   trial" (not in BootOrder, boot words `trial trialwait=S watchdogtime=60`), BootNext once.
6. State `pending` in `/var/lib/hydra-update/state.json`, `/run/reboot-required` (Ubuntu's
   sign), the notifier's "Restart to finish the Hydra update".

The running kernel, `hydra.efi`, `BOOTX64.EFI` and BootOrder are not touched. A failure of
any step leaves them as they were; the postinst then prints how to retry and exits 0, so apt
is never left with a half-configured package. The failure is recorded: `hydra-update status`
shows `NOT STAGED: kernel V, WHEN: WHY`, and the notifier "Hydra kernel update could not be
prepared". Staging the same kernel again checks that the trial entry and BootNext are still
set (after a `hydra-trial cancel` or a used BootNext it sets them again).

**The next restart** (any: KDE's Restart, `reboot`, the power button) starts the trial once
(the firmware clears BootNext). The kernel arms the chipset watchdog on a trial boot and
feeds it only until `trialwait` (600 s) unless the trial comes up (`docs/remote-access.md`).
"Up" is `/run/hydra/trial-ok`, made by `hydra-remote-start` (run by the kernel and by
`hydra-session` at every boot) when sshd answers, SDDM's greeter runs, or — new in w28-u —
`plasmashell` runs (SDDM's autologin starts no greeter), and — since w29-n — the network is
proven: an inbound ssh connection is established, or the default gateway answers a ping
(`net_proof`; `/etc/hydra/remote/trial-net-proof` saying `off` drops the need, for a
machine with no network). A kernel whose network card is dead must not be promoted: SSH
would be lost for good.

**The boot step** (`hydra-update boot`, started detached by `hydra-remote-start`, once per
boot: `boot_id` or `btime`, under a lock; logic `boot_action`, host-tested):

| This boot | State | Action |
|---|---|---|
| a trial boot of the staged kernel (`/run/hydra/kernel-stamp` = its ID) | pending | wait (at most `trialwait` + 120 s) for `trial-ok` and the kernel's `up=1`, then `PROMOTE_SETTLE` seconds (120, monotonic clock) in which the kernel must stay well (`/run/hydra/watchdog`: `up=1`, `feeding=yes`; else no promotion, and the watchdog falls back), then — only if the staged kernel is still this one (an `apt upgrade` in the meantime may have staged another: `boot: kernel V is no longer the staged kernel (now: W): not promoted`) — `hydra-trial promote`: `hydra.efi` = the trial, the old default kept as `previous.efi` (entry "Hydra previous"), `BOOTX64.EFI` updated; state `active`; `gc` |
| a normal boot, BootNext still the trial entry | pending | nothing (the restart has not happened) |
| a normal boot, BootNext used, the old kernel runs | pending | **failed**: `hydra-trial cancel`, the reason (did not reach the Linux layer / did not come up in time / came up but did not stay well / the promotion failed), the trial boot's log lines into `/var/log/hydra-update.log`, `gc` (its boot files go), the notifier's "Hydra kernel update did not start" |
| a normal boot of the staged kernel, which is also `hydra.efi` | pending | promoted by hand (`hydra-trial promote`): recorded |
| the trial entry is gone | pending | cancelled by hand: forgotten |
| a trial boot of another kernel | any | nothing (a manual `nuc-push.sh` trial) |

The settle time came from the VM test: the broken test kernel (a panic 20 s into the boot)
reached sshd before its panic, so "up" alone would have promoted a kernel that dies a few
seconds later. A restart by hand within those seconds counts as a failure too (the old
kernel runs again; stage the kernel once more).

A failed kernel is not tried again by itself: the next version, `apt install --reinstall
hydra-kernel`, or `hydra-update kernel-stage /usr/lib/hydra/kernel` stages one again.

## 4. The repository, signing, the client

- `tools/updater/make-repo.sh REPO GNUPGHOME KEYID DEB...`: the debs into `REPO/pool/main`
  (append-only, so rollbacks find old versions; the same file name with other bytes is
  refused), `dists/hydra/main/binary-amd64/Packages{,.gz,.xz}` (`apt-ftparchive`),
  `dists/hydra/Release` (SHA-256, SHA-512; no MD5/SHA-1) signed as `InRelease` and
  `Release.gpg` (SHA-512 digest), and the public key as `hydra-archive-keyring.asc`. A plain
  directory tree: any static HTTP server, GitHub Pages or `file://` serves it. A real key's
  passphrase is asked by gpg-agent; only the test key signs without one
  (`HYDRA_REPO_TEST_KEY=1`). `VALID_DAYS=N` adds a `Valid-Until` N days ahead (clients then
  refuse an index older than that, against a frozen mirror; the repository must be signed
  again within N days): off by default, an open decision (section 7).
- `tools/updater/make-test-key.sh [GNUPGHOME]`: an ed25519 TEST key without a passphrase for
  the VM tests, refused inside a git work tree or on a Windows drive (default
  `/root/hydra-update-testkey` in WSL). Never for a real repository.
- The client: `hydra-update setup URL KEYFILE [FINGERPRINT]` puts the key into
  `/etc/apt/keyrings/hydra-archive.asc` and writes `/etc/apt/sources.list.d/hydra.sources`
  (deb822: `URIs: URL`, `Suites: hydra`, `Components: main`, `Signed-By:` that key only, so
  the key signs nothing else). Ubuntu 26.04's apt checks with `sqv`. With FINGERPRINT the
  check fails closed: `gpg` (a dependency of `hydra-tools`) must read a private copy of the
  exact bytes that are installed, the file must hold exactly one primary key, and that key's
  fingerprint must be FINGERPRINT (an empty FINGERPRINT argument is refused, not taken as
  "none"); otherwise nothing changes. Without FINGERPRINT the key's
  fingerprint is printed for checking by hand (and more than one key is refused).
- **Key rotation**: there is no delivery mechanism besides `hydra-update setup` again with
  the new key (by SSH, or a `hydra-tools` version that ships the new public key while the old
  one still signs). A key that is lost or leaked means running `setup` on every machine.

## 5. Pool-side updates, rollback

- Hydra's own files in the pool are package files now (dpkg replaces them on upgrade).
- **Refresh**: the features installed by hand earlier keep files outside the packages
  (Bluetooth's obexd wrapper, the remote desktop's session files, Docker's start script).
  `hydra-tools`' postinst marks a refresh; APT's hook (`DPkg::Post-Invoke`: `hydra-update
  apt-post`) starts `hydra-update refresh --after-apt` detached, which waits until APT has let
  go of its lock (a maintainer script cannot run apt itself) and runs
  `/usr/lib/hydra/update/refresh.d/*.sh`: each checks whether its feature is installed here
  and re-applies it from `/usr/share/hydra/tools` (what `w27f-nuc-install.sh` did by hand):
  `10-rdp.sh`, `20-bluetooth.sh`, `30-docker.sh`. Log: `refresh: NAME: rc N: ...`,
  `refresh: N step(s), F failed`. A refresh never installs packages (`HYDRA_NO_APT=1` for
  `install-bluetooth.sh` and `install-services.sh`; Docker's and Bluetooth's steps also check
  that `docker.io` / `bluez` are installed), so software removed by hand stays removed. A
  failed step keeps the refresh pending (the next APT run tries again) and is an event for
  the status and the notifier, once per new set of failing steps. While the steps run the
  marker is `refresh-running`, which counts as pending, so a refresh stopped half way (a
  restart) runs again. Docker's step is skipped while `Manager=off`. When APT's hook ran it already, `upgrade`/`rollback` do not run
  it a second time.
- **Rollback**: after each dpkg run APT's hook records the Hydra package versions when they
  changed (`pkg_history`, the last 20). `hydra-update rollback [-y]` installs the versions
  before the last change (`--allow-downgrades`, from the repository, which keeps them) and
  removes packages that came with it; their maintainer scripts and the refresh do the rest.
  A kernel that goes back is staged as a trial like any other (or nothing happens when it is
  the default already, the usual case after a failed trial). The versions rolled back from
  are pinned out (`/etc/apt/preferences.d/hydra-rollback`, `Pin-Priority: -1` per version):
  neither an upgrade by hand nor AUTO installs them again, newer versions are installed as
  usual; remove a block (or the file) to allow one again. A second rollback undoes the first
  (and takes the pins of the versions it goes back to out again).
- **ZFS snapshots: not used.** zfs-server has snapshots (`ADMIN_FS_OP` `FS_SNAPSHOT`, the
  Hydra shell) but no rollback, and nothing a Linux program can call. The rollback is
  therefore per package, which covers Hydra's own files but not what a buggy kernel or
  maintainer script could damage elsewhere. A pool snapshot before each upgrade and a
  `zfs rollback` (or boot environments) is follow-up work (`docs/feature-gaps.md`).

## 6. The desktop, automatic updates

- `hydra-update-notifier` (autostart in KDE, as the user): reads `state.json` and
  `available.json` every 10 minutes and shows each new message once (`notify-send`, else
  `kdialog`, else `gdbus`): updates available (N, M of Hydra's), "Restart to finish the Hydra
  update", "Hydra kernel V is now the default kernel", "Hydra kernel update did not start".
- The daily check: the boot step stays as a small loop (10 minutes after boot, then hourly):
  with `CHECK=on` (default) an `apt-get update` once a day and `available.json`.
- Automatic updates: `AUTO=off` by default (`hydra-update auto on|off`). On: once a day
  `apt-get upgrade --with-new-pkgs -y` (force-confdef, force-confold): every origin, new
  dependencies installed, never a package removed (`hydra-update upgrade` by hand uses
  `full-upgrade`, which shows what it removes and asks); the machine never restarts by itself.
- Discover: not set up. Discover's apt view needs PackageKit's daemon on the system bus; it
  would show Hydra's packages like any others. Not tested on Hydra (no systemd; D-Bus
  activation of packagekitd unknown).

## 7. Decisions still open (the user's)

1. **Hosting.** The repository is a static tree. Choices: GitHub Pages (a `gh-pages` branch
   or Pages from Actions; public), any static web space or object storage that serves a
   directory tree, or a LAN server (`python3 -m http.server`
   on the lead's machine, or a small NAS; the NUC reaches it by its LAN address). Nothing has
   been uploaded anywhere.
2. **Key custody.** Who holds the real signing key, where (an offline machine, a hardware
   token, a CI secret), with a passphrase, and its expiry/rotation. The fingerprint must reach
   each machine by a trusted way (the migration script takes it as an argument), never from
   the repository alone. Rotation: see section 4 (no automatic way). Also whether the
   Release file gets a `Valid-Until` (`VALID_DAYS`), which then needs a re-signing at least
   that often.
3. **Automatic updates' default.** Off now. Turned on it installs whatever the repositories
   offer without a person looking: it never removes packages (`upgrade --with-new-pkgs`), and
   it does not undo a rollback (the rolled-back versions are pinned out), but it does install
   any *newer* version, including a newer bad one. Also: whether AUTO should allow Ubuntu's
   packages or Hydra's only, and whether a staged kernel may restart the machine at night.
4. **Retention.** How many old versions the repository keeps (the rollback needs at least
   the previous one) and when the legacy `\bin` of the EFI partition may go (once no
   unstamped kernel is left in `hydra.efi`/`previous.efi`).

## 8. Moving the NUC to the updater

`tools/updater/nuc-migrate.sh [-p PORT] [-k KEY] [-K KNOWN_HOSTS] [-n] [-r REPO_DIR] HOST REPO_URL KEYFILE FINGERPRINT TOOLS_DEB`
from the lead's machine (WSL), over SSH like `nuc-push.sh`. With `-r REPO_DIR` (and `-` as
REPO_URL) the repository tree is copied onto the machine as `/var/lib/hydra-repo` and used
as `file:/var/lib/hydra-repo/`: no server and no hosting decision needed for the first
test (WSL's NAT network is not reachable from the LAN anyway). Later versions: run
`make-repo.sh` again and the same `-r` copy, or `nuc-migrate.sh` once more (each step is
safe to repeat).

1. `-n` first: checks only (installed system, EFI partition free space ≥ 90 MiB,
   `hydra-trial` there, current versions).
2. Then without `-n`: `hydra-tools` from the given file (`apt-get install ./FILE`),
   `hydra-update setup`, `apt-get update`, `apt-get install hydra-system`: the kernel is
   staged. Files for root go through a fresh `mktemp -d` directory on the machine; the
   repository copy is owned by root. A second run with the same version accepts a kernel
   that is staged or the default already. Last line `NUC-MIGRATE OK`.
3. Restart when ready (`nuc-run.sh HOST "sync; sudo reboot -f"`, or with the user at the
   screen). After it: `nuc-run.sh HOST sudo hydra-update status` must say
   `default kernel (packaged): V`; `/var/log/hydra-update.log` has
   `boot: kernel V came up and is now the default kernel`.

The first update replaces an unstamped default kernel: the old one stays as `previous.efi`
with the legacy `\bin` (its boot files), so the firmware's "Hydra previous" entry still starts
it with matching programs.

## 9. The manual tools afterwards

`nuc-push.sh` / `hydra-trial` still work: they try the build's unstamped `bootx64.efi`,
which uses `\bin`, so `nuc-stage-bin.sh` stages for it as before. A stamped default kernel
ignores `\bin` (its own directory wins): after a manual promotion of an unstamped kernel the
updater's next kernel is staged as usual. `hydra-update status` shows which kernel runs and
from which directory it took its boot files.

## 10. Tests

- Kernel (host): `cd tests/host-t33 && cargo test --offline --test bootlist` (the stamp's
  rules, the directory choice, the fixed files).
- Logic (host, Windows or Linux): `python tools/updater/test/test_hydra_update.py`: stamps
  (kstamp.py and hydra-update's reader agree with the kernel's rules), `boot_action` for every
  row of the table in section 3, the clean-up, the space, the version history and rollback
  plan, the configuration, the notifier's messages.
- EFI partition (WSL, root, no VM): `bash tools/updater/test/esp-test.sh DEBDIR` with real
  mtools on a FAT image and a stand-in `hydra-trial`: staging, staging again, promotion, the
  next version, a fallback, no space, a stick.
- End to end (WSL, root, one VM): `bash tools/updater/test/vm-test.sh`: an installed system
  (`tools/remote/test/trial-disk.py --all-bin`, the pool copied once), q35 + AHCI + writable
  UEFI variables + the TCO watchdog; version N installed from the signed repository over
  HTTP with apt, its trial promoted by itself, N+1 through `apt-get update && apt-get
  upgrade`, a deliberately broken N+2 (built with `HYDRA_TEST_BROKEN_KERNEL=1`: it panics
  20 s into the boot) falling back to N+1 by itself, `hydra-update rollback`, a last normal
  boot. `W28U-STEP` lines in `scratch/w28u/vm-result.txt`. `--migrate`: the NUC's way
  instead, `nuc-migrate.sh -n`, then `-r` with the repository tree, the trial's promotion
  and a normal restart.
