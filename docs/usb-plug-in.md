# USB sticks on plug-in (wave 21, group 21-U)

What the desktop does when a USB stick or memory card is plugged in, and why an unlocked
encrypted stick is listed once. Files: `tools/automount/` (the installer, the helper, the
KDE test), `src/compat/linux/devices.rs` (`cleartext_hidden`).

## What the user sees

- **A plain stick** (FAT, exFAT, NTFS): it is mounted and the file manager (Dolphin) opens on
  it.
- **An encrypted stick** (BitLocker To Go, LUKS): KDE's password dialog comes up by itself;
  after the password (or the 48-digit recovery key) the volume is unlocked and mounted, and
  Dolphin opens on it. Cancelling leaves it locked; it can be opened later from Dolphin or
  the device notifier as before.
- The device notifier also pops up on plug-in (KDE's default, "Show popup when new device is
  plugged in" in its settings).
- **Internal disks and the system pool are never mounted or opened**: only devices that
  appear while the session runs, on a removable drive or on USB, count as plugged in, and
  nothing is mounted at login.
- An unlocked encrypted stick is **one entry** in Dolphin's Places panel (Removable Devices,
  named as the stick was before unlocking); its eject unmounts, locks and powers it off.

## How

**Mounting and the unlock dialog: KDE's own automounter.** The kded module
`device_automounter` (plasma-desktop) mounts storage volumes on plug-in. For an encrypted
container it calls Solid's `StorageAccess::setup()`, which shows the same password dialog
(kded's `soliduiserver`) Dolphin shows when the stick is clicked, then unlocks it through
udisks2 and mounts the cleartext volume. It is off by default in Plasma (`AutomountEnabled`,
`AutomountOnPlugin`, `AutomountUnknownDevices` all false). `install-automount.sh` turns it
on for every user in `/etc/xdg/kded_device_automounterrc` (a user's own
`~/.config/kded_device_automounterrc`, written by System Settings, wins), never at login.

The module had also been switched off per user: when it starts with automounting off it
unloads itself and writes `autoload=false` under `[Module-device_automounter]` into the
user's `~/.config/kded5rc` (the pool's user `hydra` had that). So the installer also puts
`autoload[$i]=true` into `/etc/xdg/kded5rc`: `[$i]` makes the system value immutable, so
the module is loaded for every user, new or existing. Turning automounting off in System
Settings still works (the module then unloads itself again at each login). Because of
`[$i]`, the module's own toggle in System Settings > Background Services
(`device_automounter`) has no effect: the "Removable Devices" automount switches below are
the way to turn it off.

**Opening the file manager: `hydra-media-open`.** KDE has no setting that opens a window on a
stick when it is mounted (the device notifier only offers "Open with File Manager" in its
popup). `/usr/local/bin/hydra-media-open` (Python, python3-dbus and GLib, both in the pool),
started with the session by `/etc/xdg/autostart/hydra-media-open.desktop`, listens to
udisks2 on the system bus:

- a block device that appears after the session started, whose drive is removable or on USB
  and which is not a system device (`HintSystem`), is "plugged" at that time;
- when a file system below `/run/media/<the session's user>/` is mounted, on such a device or
  on the cleartext device of one (`CryptoBackingDevice`), within 3 minutes of the plug (time
  to type a password), it runs `xdg-open` on the mount point (Dolphin), once per plug of a
  drive (a stick with several partitions opens one window);
- only while `AutomountEnabled`, `AutomountOnPlugin` (KDE's automounter settings, the same
  files and defaults KDE reads) and its own `OpenFileManager` are all on. Mounts of other
  users, under `/media` or elsewhere, open nothing.

It mounts nothing itself. It does not tell the automounter's mounts from others: a stick
mounted by hand (from Dolphin or the device notifier) within 3 minutes of being plugged in
also opens a window, but only while automount on plug-in is on; later than 3 minutes, or with
automounting off, nothing opens. If udisks2 is not running yet it retries, waiting up to a
minute between tries; when udisksd restarts it reloads udisks2's objects. If the stick's
drive object is not known yet when its partition appears, it asks udisks2 for it without
waiting, and when the answer comes after the automounter already mounted the stick (or its
unlocked volume), it opens the window then; if the question fails, the partition's own
`HintSystem` (false only for removable, USB, SDIO or FireWire drives) decides.

The switches are read from the files themselves the way KConfig cascades them
(`$XDG_CONFIG_DIRS`, i.e. `/etc/xdg`, then `~/.config`; `[$i]` keys, groups and files; a
missing key has KDE's default, false for all four automounter keys in Plasma 6.6's
`AutomounterSettingsBase.kcfg`), without starting `kreadconfig6`.

## Switches

| What | Where |
|---|---|
| Everything (no mount, no dialog, no window on plug-in) | System Settings > Disks & Devices > Device Auto-Mount: untick "Automatically mount removable media when attached" (per user; the page then also writes `AutomountEnabled=false` unless another device is set to mount), or `AutomountEnabled=false` or `AutomountOnPlugin=false` in `/etc/xdg/kded_device_automounterrc` (everyone) |
| Only the file manager window | `kwriteconfig6 --file hydra-media-openrc --group General --key OpenFileManager false` (per user), or the same key in `/etc/xdg/hydra-media-openrc` |
| The device notifier's popup | its settings (right-click > Configure): "Show popup when new device is plugged in" |
| Remove all of it | `bash install-automount.sh --remove` as root |

The installer writes and removes only its own files (those whose first line is its
`# Hydra (21-U, ...)` mark, and its block in `/etc/xdg/kded5rc`): a file an administrator
wrote in its place is kept, on install and on `--remove`.

## The doubled entry of an unlocked stick

On the NUC an unlocked BitLocker stick showed twice in Dolphin's Places panel: the
encrypted partition (`sdb1`, under Removable Devices) and the unlocked file system (`dm-0`,
under Devices), and ejecting the `dm-0` entry only unmounted it, the mapping stayed open.

**Cause: KDE itself, the same on Linux.** Hydra's records for `dm-0` were already what
udisks2 and udev give on Linux (checked against udisks 2.10.91's `udiskslinuxblock.c`):
`CryptoBackingDevice` = the partition (from `dm/uuid` `CRYPT-BITLK-...` and `slaves/`),
`Drive` = `/` and `HintSystem` = true (udisks2 sets these for every device-mapper device, it has
no drive), `HintIgnore` = false. With those, the pool's KDE (Solid 6.24, KIO 6.24, Dolphin
25.12.3) lists both:

- KIO's places model (`kfileplacesmodel.cpp`) lists every Solid device matching
  `StorageVolume.ignored == false AND usage in (FileSystem, Encrypted)` or
  `StorageAccess.ignored == false`. The container matches (usage Encrypted), the cleartext
  device matches (usage FileSystem); nothing in KIO or Solid's udisks2 backend
  (`udisksstoragevolume.cpp`, `udisksstorageaccess.cpp`, `udisksmanager.cpp`) hides either.
  KDE bug [402690](https://bugs.kde.org/show_bug.cgi?id=402690) ("Duplicate entries in
  Location sidebar for encrypted volumes", reported on Kubuntu, Fedora 40/41 with Plasma
  6.3) is open; Solid merge request
  [!263](https://invent.kde.org/frameworks/solid/-/merge_requests/263) (August 2026, not
  merged) would hide an open container.
- Ejecting the cleartext entry: Solid's `StorageAccess::teardown` unmounts, then
  `slotDBusReply` locks only if `clearTextPath()` is set, and that reads the device's own
  `CleartextDevice` property, which only a container has; so the cleartext device is
  unmounted and nothing is locked (KDE bug
  [458934](https://bugs.kde.org/show_bug.cgi?id=458934), "Dolphin should cryptsetup-close
  ejected LUKS volumes"). The container's eject does unmount, lock and power off.

**What Hydra does about it (a record, not a KDE patch).** The udev record of a dm-crypt
cleartext device whose UUID udisks2 links to a container (`CRYPT-LUKS*`, `CRYPT-BITLK*`,
`CRYPT-TCRYPT*`) carries `UDISKS_IGNORE=1` (`devices::cleartext_hidden`, in `dm_props`: the
udev database file `/run/udev/data/b253:N` and the uevents), so udisks2 gives it
`HintIgnore` = true and Solid's `isIgnored()` hides it from the Places panel, the device
notifier and the automounter. It is written from the device's first `add` uevent on, so
Solid never lists it (Solid does not re-evaluate a listed device when a property changes).
What remains is the container: it is accessible while its cleartext device is mounted, it
opens that mount, and its eject unmounts, locks and powers the stick off. This is a
deliberate difference from Linux (where the same udev rule line would do the same:
`ENV{DM_UUID}=="CRYPT-BITLK-*", ENV{UDISKS_IGNORE}="1"`); command-line tools (`lsblk`,
`udisksctl`, `cryptsetup`) still see the device. The entry keeps the container's name (for a
BitLocker To Go stick Windows' description, "DESKTOP-NAME E: 19/12/2026", also in Dolphin's
title and location bar while it shows the stick; the inner file system's label is not used).
Plain dm-crypt mappings stay visible (udisks2 knows no
container for them). The rule is not limited to sticks: an internal LUKS or BitLocker
partition unlocked by hand (Dolphin, `udisksctl unlock`, `cryptsetup open`) is also listed
once, as its container, and its cleartext device is not in the Places panel either.

## Test

`tools/automount/kde-plug-test.sh` (WSL root, ~13 minutes; guest side
`tools/automount/plug-check.sh`, served over QEMU's user network): installs as the deploy
does, logs in through SDDM, plugs a plain FAT stick (mounted, Dolphin on it), plugs a
BitLocker To Go AES-CBC stick (the dialog by itself, the password, Dolphin on it, one Places
entry, `HintIgnore` on the cleartext device), ejects it from the Places panel (no mapping
left), switches `AutomountEnabled` off and plugs the FAT stick again (not mounted, no
window), checks that the installer keeps an administrator's file, and checks that the
internal disk's FAT partition was never mounted. Screens `scratch/plugtest-p1..p5.png`.

`tools/automount/test_hydra_media_open.py` (host, `python test_hydra_media_open.py`) tests
the helper's decisions with fake udisks2 records: one window per plug and drive, replug,
encrypted stick through its cleartext device, the 3-minute window, other users' and
`/media` mounts, devices present at start and internal disks, and the switches.

The device-mapper side: `load` re-checks its backing devices (a disk partition still there,
same start and length; a dm device still there, same one, large enough) under the same lock
as the store, and fails with `ENODEV` (as Linux's `dm_get_device`) or `EINVAL` (too small);
`BLKPG` and `BLKRRPART` take a partition guard that `load` also holds, and `BLKRRPART`
returns `EBUSY` while a partition of the disk is mapped. Host tests in `tests/host-w20-k`
(`claim_tests`) and `tests/host-t28`.

## Limits

- A dm-crypt mapping made outside the desktop (`cryptsetup open` in a terminal) of a
  removable drive's partition is also seen as "attached" by KDE's automounter, which then
  tries to mount it (a polkit password prompt for a device without a drive): KDE's own
  behaviour with these settings.
- **Hostile media.** Mounting on plug-in means the kernel's file system code reads whatever a
  stick brings as soon as it is plugged in, without a click, and `AutomountUnknownDevices=true`
  (set by the installer so a first-time stick mounts) extends this to every new stick, not
  only ones seen before. A crafted file system image then reaches the FAT/exFAT/NTFS parsers
  directly. Nothing on the stick is run (no autorun), but turn automounting off where sticks
  from unknown sources are common. The backlog item "open files or run programs from external
  drives in isolated environments (containers, jails, VMs)" in the user's feature backlog is the
  longer-term answer for the content itself.
- The window opens with `xdg-open`: the default file manager, Dolphin unless the user chose
  another.
- Plasma's automounter does not consult udisks2's `HintAuto`; what keeps internal disks out is
  that it acts only on devices added during the session (`AutomountOnLogin=false`).
