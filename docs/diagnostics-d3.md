# Diagnostics stick, phase D3: tools, launcher, checkup report (wave 16, group 16-D)

The plan is `docs/diagnostics-live-plan.md`; D1 (raw disks, SMART, DMI/PCI/USB) and D2 (NVMe,
hwmon, `AF_PACKET`) are in `docs/diagnostics-d1.md` and NOTES.md. D3 puts the programs on the
stick and makes them usable.

## What D3 adds

| Part | Where |
|---|---|
| Install script run at deploy (packages + pinned downloads + Hydra's helper files) | `tools/diag/install-diag-tools.sh`, `packages.txt`, `downloads.txt`, payload from `tools/diag/make-payload.sh` |
| Memtest86+ 8.00 (EFI, GPL-2.0) as start menu letter **T** | `src/arch/bootopts.rs`, `src/arch/bootwords.rs`, `tools/diag/fetch-memtest.sh`, `tools/build-image/build-image.sh` (`esp_tree`) |
| "Diagnostics & Rescue" menu: 18 folders, 108 launchers + one folder view | `tools/diag/catalogue.py` (generates the `.desktop`, `.directory` and `.menu` files) |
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

Hardening after review round 1:

- What a drive reports (model, serial) is cut to plain printable characters (letters, digits,
  space and `._:/+()#,=-`) before it is shown, put in a window or written into a report; the
  Full checkup passes it to its commands only as variables.
- The system disk test fails closed: a device that is not a plain disk (loop, device-mapper,
  ZFS volume), one without a readable udev record, one with a partition mounted at `/` or
  `/boot`, or one with a partition labelled with the name of the pool `/` comes from, counts
  as Hydra's own.
- `hydra-diag-confirm` notes each disk's device numbers, size and serial (a disk without a
  serial: also its partition table ID and a hash of its first 4 KiB) before the question and
  compares them after the answer; `hydra-diag-run` also from the disk's choice to the start.
  A disk swapped meanwhile refuses. Every caller (writing an image, restoring one, the
  password reset, opening for writing, the file system repair) goes through it.
- GParted and TestDisk are started for the one disk chosen. Clonezilla is started (`ocs-sr`)
  for one disk too: "save a disk as an image" and "restore an image onto a disk" (strict).
  "all" as the device is refused whenever Hydra's own system disk is among the disks.
- The file system check refuses Hydra's own disk and a partition that is open (mounted or
  held); a repair needs the name typed and is refused if the file system changed meanwhile.
  Writing a boot image or restoring an image refuses a target that is open or holds the image. The image tool refuses a device as target, a folder on the disk being
  imaged and one on Hydra's own system. The Windows password reset keeps its SAM copy in a
  root-only folder (`/var/lib/hydra-diag/sam-backup`), stops if the copy fails or the SAM file
  is a link, and the boot order repair takes only a four-hex-digit entry that exists.
- Root writes no file under a fixed name in `/var/tmp` (the checkup and Windows reports are
  new files only, a second one the same minute gets a suffix; virus scan logs and the
  installer's work folder come from `mktemp`). Other programs' output in reports and on the
  screen (os-prober, efibootmgr, lsblk labels, registry values) has its control characters
  removed.
- `tools/diag/test-diag.sh` tests the helpers in any Linux (WSL): cleaning, the fail-closed
  system disk test, the installer's hash refusals.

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
| Checkup | Full checkup (`hydra-diag-checkup`) | works: text + HTML report (saving to a USB stick is offered; not tried with a stick), SMART of every disk, memory, sensors, battery, network, stress, memtester, boot errors |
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
| Disk health | GSmartControl (`hydra-diag-asroot`), f3, fio | installed |
| Disk health | KDiskMark | installed; its cache-drop helper needs a polkit agent (not tested) |
| Partitions | parted, gdisk, fdisk, e2fsck, fsck.fat, ntfsfix | works |
| Partitions | GParted | works from the menu (password window, prompt, then GParted; started as `gpartedbin`, the `gparted` wrapper stops at its systemd/udisks steps) |
| Partitions | KDE Partition Manager | missing: needs a polkit agent (KAuth), which Hydra's session lacks; refuses to run as root. Replaced by GParted (launcher removed) |
| Recovery | TestDisk, PhotoRec, foremost, The Sleuth Kit | works |
| Recovery | scalpel, ext4magic, extundelete, ntfsundelete, safecopy, ddrescueview | installed |
| Hardware | inxi, lshw, hwinfo, dmidecode, lspci, cpu-x | works (cpu-x: no board data in QEMU, which has no DMI type 2) |
| Hardware | sensors | works; no sensors in a VM |
| Hardware | HardInfo2 | works with limits: its report takes over 2 minutes |
| Hardware | vulkaninfo (lavapipe), glxinfo | works (glxinfo under KDE: llvmpipe) |
| Stress | stress-ng, sysbench, 7-Zip benchmark | works (stress-ng warns that `/sys/devices/system/cpu/cpuN` is missing) |
| Stress | glmark2 | works under KDE (llvmpipe) |
| Stress | s-tui, vkmark | installed |
| Network | ip, ping, tcpdump, tshark, speedtest-cli, curl | works |
| Network | nmap | works with limits: connect scans only (`NMAP_UNPRIVILEGED=1` in the launcher); Hydra has no raw IP sockets |
| Network | mtr | missing: needs raw ICMP sockets; the launcher falls back to ping |
| Network | ethtool | missing: Hydra does not answer `SIOCETHTOOL`; the launcher shows `ip -s link` |
| Network | Wireshark (as root through `hydra-diag-asroot`), Zenmap, FileZilla, Remmina, RustDesk 1.5.5, ssh, iperf3 | installed (GUI not tested) |
| Passwords | chntpw (behind the prompt), hivexsh, reged | works (help output; no Windows test disk) |
| Encryption | VeraCrypt 1.26.31, cryptsetup | installed (VeraCrypt volumes need device mapper: not usable) |
| Windows | Offline Windows report, RegRipper | works (no Windows install to read; error path checked) |
| Wipe | nwipe, blkdiscard (behind the prompt) | works (blkdiscard on NVMe) |
| Wipe | shred | replaced by GNU `gnushred` (works on a partition): Ubuntu's Rust `shred` refuses devices ("Not a file") |
| Cleanup | BleachBit, ncdu | works |
| Sticks | Ventoy 1.1.19, WoeUSB 5.2.4, `hydra-diag-writeimage` | installed (no stick written) |
| Sticks | KDE ISO Image Writer | installed; writes through a polkit helper, so it probably fails without a polkit agent (not tested) |
| Files | Dolphin, Ark, Kate, Okular, Gwenview, Konsole, mc, 7z, htop/btop | works |
| Windows tools (Wine) | NirSoft BlueScreenView | works under Wine in KDE |
| Windows tools (Wine) | NirSoft OfflineRegistryView, FullEventLogView, WinPrefetchView; 7-Zip for Windows | downloaded (licences allow passing them on), not started |
| Windows tools | ProduKey, R-Linux and others | listed with download links in `windows-tools.html` (ProduKey blocked by Windows Defender, R-Linux licence not checked) |
| Missing in Ubuntu 26.04 | ms-sys, boot-repair, hfsfuse, hddtemp, nvtop, apfs-fuse | not available; VeraCrypt and WoeUSB come as pinned downloads |

## The menu under KDE

Kickoff shows "Diagnostics & Rescue" as one category; Plasma 6's Kickoff lists the tools of
its subfolders as one flat, alphabetical list (with each tool's description). The 18 folders
are there for the other menus and for Dolphin: the first entry, "Diagnostics & Rescue by
category", opens `applications:/HydraDiag/` in Dolphin, one folder per category. The
`.desktop` files are executable so Dolphin starts them without asking.

Tools that change disks become root once at the start (sudo in a terminal; from the menu a
KDE password window for sudo, `hd_become_root`), then show the prompt: a warning window with Continue/Cancel
and, for wipes, a second window where the disk's name must be typed.

## Hydra issues found (not fixed here)

- No polkit authentication agent runs in the KDE session: `pkexec` and KAuth programs (KDE
  Partition Manager, ISO Image Writer, KDiskMark's helper, `gsmartcontrol-root`, Discover's
  privileged steps) cannot ask for the password. The diagnostics use sudo with a kdialog
  password window instead.
- `/dev/tty` opens the console for a process without a controlling terminal while no Linux
  session holds the console (`console_is_ctty` with `attached == 0`); Linux gives ENXIO. sudo
  and pkexec's text agent then ask on the Hydra console, invisible under KDE.
- udev's `ID_SERIAL_SHORT` for SATA disks is made up (`HYDRA0`, `HYDRA1`), not the drive's
  serial; lsblk and udisks show it. The prompt reads the real one with smartctl/hdparm.

## Hydra fixes made for the tools

- `fuse` and `fuseblk` in `/proc/filesystems`; `fuseblk` mounts (ntfs-3g picks fuseblk).
- FUSE protocol 7.18 with `FUSE_IOCTL_DIR` (libfuse 3 reads it only from 7.18; fuse2fs stops without it).
- `fcntl` and `flock` locks on block and character devices: ntfs-3g, partclone and ntfsfix lock `/dev/sdXN`. Each device has its own entry in the lock table (by device number); flock and OFD locks go with the open's last descriptor, also when the process ends (a killed ntfs-3g leaves nothing locked); a read-only open cannot take a write lock (`EBADF`). Two programs cannot both hold a write lock on one partition.
- `/proc/partitions` (fsarchiver, inxi, some partitioners).

## Deploy

1. `tools/diag/make-payload.sh` writes `scratch/hydra-diag-files.tar.gz` (+ `.sha256`).
2. Serve it and `tools/diag/install-diag-tools.sh` over HTTP; in the pool's Ubuntu root, as root:
   `bash install-diag-tools.sh http://HOST/hydra-diag-files.tar.gz SHA256`, where SHA256 is the
   hash from `hydra-diag-files.tar.gz.sha256` (the 64 hex digits themselves, on the command
   line; no file or URL, since a fetched hash could be redirected). Without it nothing is installed. It ends with `HYDRA-DIAG-TOOLS OK (+N MiB)` or
   `PARTIAL: ...`; running it again only fixes what is missing.
   `PARTIAL: checksum:offlineregistryview ...` (or another NirSoft tool) is expected from time to
   time: NirSoft publishes new versions under the same unversioned URL, so the pinned hash goes
   stale. The tool is then left out (never installed unchecked); update its line in
   `downloads.txt` with the new hash after checking the file.
   First run about 35 minutes in QEMU; about 1.6 GB added to the root (ClamAV signatures included).
3. The stick build (`build-image.sh`) fetches Memtest86+ itself (needs `curl` and `dpkg-deb`;
   `MEMTEST=0` leaves it out). If the pinned URL is gone upstream, the build warns and goes on
   without it; letter T then says there is no memory test on the disk.
4. Network use: `freshclam` (ClamAV's signature update) runs once after every login when
   online (autostart `hydra-diag-freshclam`) and again when the virus scan starts, so the stick
   contacts ClamAV's mirrors at each login. Remove `/etc/xdg/autostart/hydra-diag-freshclam.desktop`
   to stop that.
