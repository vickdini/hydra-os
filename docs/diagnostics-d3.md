# Diagnostics stick, phase D3: tools, launcher, checkup report (wave 16, group 16-D)

The plan is `docs/diagnostics-live-plan.md`; D1 (raw disks, SMART, DMI/PCI/USB) and D2 (NVMe,
hwmon, `AF_PACKET`) are in `docs/diagnostics-d1.md` and NOTES.md. D3 puts the programs on the
stick and makes them usable.

## What D3 adds

| Part | Where |
|---|---|
| Install script run at deploy (packages + pinned downloads + Hydra's helper files) | `tools/diag/install-diag-tools.sh`, `packages.txt`, `downloads.txt`, payload from `tools/diag/make-payload.sh` |
| Memtest86+ 8.00 (EFI, GPL-2.0) as start menu letter **T** | `src/arch/bootopts.rs`, `src/arch/bootwords.rs`, `tools/diag/fetch-memtest.sh`, `tools/build-image/build-image.sh` (`esp_tree`) |
| "Diagnostics & Rescue" menu: 18 folders, 109 launchers | `tools/diag/catalogue.py` (generates the `.desktop`, `.directory` and `.menu` files) |
| Safety prompt | `hydra-diag-confirm`, `hydra-diag-run` |
| Foreign disks (read-only by default) | `hydra-diag-mount` |
| Full checkup report | `hydra-diag-checkup` |
| Windows repair | `hydra-diag-winreport` (read-only report), `hydra-diag-winpass` (chntpw behind the prompt) |
| Other helpers | `hydra-diag-bootrepair`, `-fsck`, `-image`, `-writeimage`, `-scan`, `-freshclam`, `-term`, `-wintool` |
| FUSE fix: `fuse`/`fuseblk` in `/proc/filesystems`, `fuseblk` mounts | `src/compat/linux/admin.rs`, `src/compat/linux/fuse.rs`, vfs-server `ktab.rs`/`mountcalls.rs` |

All helpers are in `tools/diag/root/usr/local/bin` and share `tools/diag/root/usr/local/lib/hydra-diag/lib.sh`.

## The start menu's memory test

When the boot volume has `\EFI\memtest\memtest86+x64.efi`, Hydra's start menu (the one shown when
`\hydra\menu` exists: the stick, installed systems) adds the line
`T  Memory test (Memtest86+): runs instead of Hydra; restart to leave it`. Pressing T reads the
file into firmware pages and starts it with the firmware's LoadImage/StartImage. Memtest86+ takes
the machine over (it leaves with a restart). If the file is missing or damaged, the menu says so
and waits for another key. Memtest86+ comes from Ubuntu 26.04's `memtest86+ 8.00-3` package
(the `.deb` is pinned by its SHA-256; `/boot/mt86+x64` in it is the 64-bit EFI image); its
copyright file and the source location go next to it in `\EFI\memtest\README.TXT`.
`build-image.sh`'s `esp_tree` adds it to the stick and to the install set; `MEMTEST=0` leaves it out.

## The safety prompt

`hydra-diag-confirm --action TEXT [--strict] DEVICE...` names every disk the tool can change:
model, size, the serial number the drive itself reports (SMART/identify; NVMe from sysfs),
removable or internal, the bus and the device name. Under KDE it is a warning window
(Continue/Cancel); `--strict` (wipes, overwriting a disk, Windows passwords, writing sticks)
also asks to type the disk's name. In a terminal the user types `yes` (or the disk name).
Anything else, Cancel, no answer or end of input refuses (status 1) and the tool is not started.
Hydra's own system disk is always refused. `hydra-diag-run` wraps a tool with it.

## Foreign disks

`hydra-diag-mount` mounts under `/media/hydra-diag/NAME`, read-only; `--rw` asks first and
mounts at `NAME-rw`. NTFS: ntfs-3g; BitLocker: dislocker-fuse with the recovery key typed in,
then ntfs-3g on the unlocked file; exFAT: exfat-fuse; ext2/3/4: fuse2fs; FAT: fusefat; ISO:
fuseiso; squashfs: squashfuse. HFS+: the hfsplus tools (no FUSE driver in Ubuntu). LVM and
mdraid members, LUKS: listed (pvs/lvs, mdadm --examine, luksDump), not opened (Hydra has no
device mapper or md driver).
