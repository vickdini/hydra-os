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
Settings still works (the module then unloads itself again at each login).

**Opening the file manager: `hydra-media-open`.** KDE has no setting that opens a window on a
stick when it is mounted (the device notifier only offers "Open with File Manager" in its
popup). `/usr/local/bin/hydra-media-open` (Python, python3-dbus and GLib, both in the pool),
started with the session by `/etc/xdg/autostart/hydra-media-open.desktop`, listens to
udisks2 on the system bus:

- a block device that appears after the session started, whose drive is removable or on USB
  and which is not a system device (`HintSystem`), is "plugged" at that time;
- when a file system below `/run/media` or `/media` is mounted, on such a device or on the
  cleartext device of one (`CryptoBackingDevice`), within 3 minutes of the plug (time to type
  a password), it runs `xdg-open` on the mount point (Dolphin), once per plug.

It mounts nothing itself. A stick mounted by hand later than 3 minutes after the plug opens
nothing.

## Switches

| What | Where |
|---|---|
| Everything (no mount, no dialog, no window on plug-in) | System Settings > Disks & Devices > Device Auto-Mount: untick "Automatically mount removable media when attached" (per user), or `AutomountOnPlugin=false` in `/etc/xdg/kded_device_automounterrc` (everyone) |
| Only the file manager window | `kwriteconfig6 --file hydra-media-openrc --group General --key OpenFileManager false` (per user), or the same key in `/etc/xdg/hydra-media-openrc` |
| The device notifier's popup | its settings (right-click > Configure): "Show popup when new device is plugged in" |
| Remove all of it | `bash install-automount.sh --remove` as root |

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
container for them).

## Test

`tools/automount/kde-plug-test.sh` (WSL root, ~12 minutes; guest side
`tools/automount/plug-check.sh`, served over QEMU's user network): installs as the deploy
does, logs in through SDDM, plugs a plain FAT stick (mounted, Dolphin on it), plugs a
BitLocker To Go AES-CBC stick (the dialog by itself, the password, Dolphin on it, one Places
entry, `HintIgnore` on the cleartext device), ejects it from the Places panel (no mapping
left) and checks that the internal disk's FAT partition was never mounted. Screens
`scratch/plugtest-p1..p4.png`.

## Limits

- A dm-crypt mapping made outside the desktop (`cryptsetup open` in a terminal) of a
  removable drive's partition is also seen as "attached" by KDE's automounter, which then
  tries to mount it (a polkit password prompt for a device without a drive): KDE's own
  behaviour with these settings.
- The window opens with `xdg-open`: the default file manager, Dolphin unless the user chose
  another.
- Plasma's automounter does not consult udisks2's `HintAuto`; what keeps internal disks out is
  that it acts only on devices added during the session (`AutomountOnLogin=false`).
