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

## Status of the catalogue (QEMU tests, December 2026)

Tested in QEMU/KVM on an overlay of the pool after `install-diag-tools.sh`, with a SATA test
disk (NTFS, ext4, FAT32 partitions) and an NVMe test disk (NTFS). "Works" means the tool ran on
Hydra and its output was checked; GUI tools were started under KDE where noted.

| Category | Tool | Status |
|---|---|---|
| Checkup | Full checkup (`hydra-diag-checkup`) | works: text + HTML report, copy to a USB stick (save flow), SMART of every disk, memory, sensors, battery, network, stress, memtester, boot errors |
| Checkup | Memtest86+ 8.00 (start menu T) | works (QEMU/OVMF; not tried on real hardware) |
| Checkup | memtester | works |
| Foreign disks | NTFS (ntfs-3g, SATA and NVMe) | works, read-only by default; `--rw` after the prompt (written file read back) |
| Foreign disks | ext2/3/4 (fuse2fs) | works (needed FUSE 7.18 with `FUSE_IOCTL_DIR`) |
| Foreign disks | FAT (fusefat) | works |
| Foreign disks | exFAT (exfat-fuse), ISO (fuseiso), squashfs (squashfuse) | installed, not tested with an image |
| Foreign disks | HFS+ | works with limits: hfsplus command-line tools only (no FUSE driver in Ubuntu 26.04; `hfsfuse` missing) |
| Foreign disks | BitLocker (dislocker) | installed, not tested: no BitLocker test image can be made on Linux |
| Foreign disks | LVM, mdraid, LUKS | works with limits: listed only (pvs, mdadm --examine, luksDump); not opened, Hydra has no device mapper/md |
| Antivirus | clamscan / ClamTk / freshclam | works: signatures fetched at install (about 110 MB), EICAR found on an NTFS disk |
| Antivirus | rkhunter, chkrootkit | installed (versions checked) |
| Backup | ddrescue, partclone (Clonezilla's engine), fsarchiver, rsync, rclone | works (partclone.ntfs image of the NVMe partition; fsarchiver probe needed `/proc/partitions`) |
| Backup | Clonezilla (ocs-sr) | installed; full runs not tested (needs a target disk) |
| Boot | efibootmgr | works |
| Boot | os-prober | works (device-mapper warnings) |
| Boot | rEFInd, grub-efi, mbr, wimtools | installed; `boot-repair` and `ms-sys` are not in Ubuntu 26.04 (replaced by `hydra-diag-bootrepair`) |
| Disk health | smartctl (SATA, NVMe), nvme-cli, hdparm -I, badblocks | works (QEMU's disk rejects READ LOG EXT, harmless) |
| Disk health | GSmartControl, KDiskMark, f3, fio | installed |
| Partitions | parted, gdisk, fdisk, e2fsck, fsck.fat, ntfsfix | works |
| Partitions | GParted, KDE Partition Manager | installed (GUI) |
| Recovery | TestDisk, PhotoRec, foremost, The Sleuth Kit | works |
| Recovery | scalpel, ext4magic, extundelete, ntfsundelete, safecopy, ddrescueview | installed |
| Hardware | inxi, lshw, hwinfo, dmidecode, lspci, cpu-x | works (cpu-x: no board data in QEMU, which has no DMI type 2) |
| Hardware | sensors | works; no sensors in a VM |
| Hardware | HardInfo2 | works with limits: its report takes over 2 minutes |
| Hardware | vulkaninfo (lavapipe), glxinfo | works (needs the desktop for glxinfo) |
| Stress | stress-ng, sysbench, 7-Zip benchmark | works (stress-ng warns that `/sys/devices/system/cpu/cpuN` is missing) |
| Stress | s-tui, glmark2, vkmark | installed |
| Network | ip, ping, tcpdump, tshark, speedtest-cli, curl | works |
| Network | nmap | works with limits: connect scans only (`NMAP_UNPRIVILEGED=1` in the launcher); Hydra has no raw IP sockets |
| Network | mtr | missing: needs raw ICMP sockets; the launcher falls back to ping |
| Network | ethtool | missing: Hydra does not answer `SIOCETHTOOL`; the launcher shows `ip -s link` |
| Network | Wireshark, Zenmap, FileZilla, Remmina, RustDesk 1.5.5, ssh, iperf3 | installed (GUI not tested) |
| Passwords | chntpw (behind the prompt), hivexsh, reged | works (help output; no Windows test disk) |
| Encryption | VeraCrypt 1.26.31, cryptsetup | installed (VeraCrypt volumes need device mapper: not usable) |
| Windows | Offline Windows report, RegRipper | works (no Windows install to read; error path checked) |
| Wipe | nwipe, blkdiscard (behind the prompt) | works (blkdiscard on NVMe) |
| Wipe | shred | replaced by GNU `gnushred`: Ubuntu's Rust `shred` refuses devices ("Not a file") |
| Cleanup | BleachBit, ncdu | works |
| Sticks | Ventoy 1.1.19, WoeUSB 5.2.4, ISO Image Writer, `hydra-diag-writeimage` | installed (no stick written) |
| Files | Dolphin, Ark, Kate, Okular, Gwenview, Konsole, mc, 7z, htop/btop | works |
| Windows tools (Wine) | NirSoft OfflineRegistryView, FullEventLogView, BlueScreenView, WinPrefetchView; 7-Zip for Windows | downloaded (licences allow passing them on) |
| Windows tools | ProduKey, R-Linux and others | listed with download links in `windows-tools.html` (ProduKey blocked by Windows Defender, R-Linux licence not checked) |
| Missing in Ubuntu 26.04 | ms-sys, boot-repair, hfsfuse, hddtemp, nvtop, apfs-fuse | not available; VeraCrypt and WoeUSB come as pinned downloads |

## Hydra fixes made for the tools

- `fuse` and `fuseblk` in `/proc/filesystems`; `fuseblk` mounts (ntfs-3g picks fuseblk).
- FUSE protocol 7.18 with `FUSE_IOCTL_DIR` (libfuse 3 reads it only from 7.18; fuse2fs stops without it).
- `fcntl` locks on device files succeed (no lock is kept): ntfs-3g, partclone and ntfsfix lock `/dev/sdXN`.
- `/proc/partitions` (fsarchiver, inxi, some partitioners).

## Deploy

1. `tools/diag/make-payload.sh` writes `scratch/hydra-diag-files.tar.gz` (+ `.sha256`).
2. Serve it and `tools/diag/install-diag-tools.sh` over HTTP; in the pool's Ubuntu root, as root:
   `bash install-diag-tools.sh http://HOST/hydra-diag-files.tar.gz [SHA256]`. It ends with
   `HYDRA-DIAG-TOOLS OK (+N MiB)` or `PARTIAL: ...`; running it again only fixes what is missing.
   First run about 35 minutes in QEMU; about 1.6 GB added to the root (ClamAV signatures included).
3. The stick build (`build-image.sh`) fetches Memtest86+ itself (needs `curl` and `dpkg-deb`;
   `MEMTEST=0` leaves it out).
