# USB drives (wave 16, group 16-M)

What happens between plugging a USB stick into the NUC and seeing it in Dolphin, and what
"Safely remove" does. Code: `userland/drivers/usb-driver` (ports, mass storage),
`src/fs/blockdev.rs` (disks that come and go), `src/compat/linux/{devices,hwinfo,blockdev,fsprobe}.rs`
(the Linux view), `src/lx/hotplug.rs` (uevents), `tools/usbdrives/install-usb-drives.sh`
(mount helpers in the Ubuntu root).

## 1. Hot-plug in usb-driver

xHCI reports a port change with a Port Status Change Event only when one of the change
bits of PORTSC (CSC, PEC, WRC, OCC, PRC, PLC, CEC) goes from 0 to 1. A change bit left
set (for example by firmware, or by a reset the driver did not finish) silences the
port for good. On the NUC (xHCI 8086:9c31) a stick in a front USB 3 port produced no
event at all. usb-driver now:

- looks at every root port once a second after start-up (`poll_ports`), not only on an
  event: a port whose change bits are set, whose connection differs from what the driver
  knows, or that is stuck in a link state needing a warm reset is handled as if an event
  had come (`ports::poll_wants`, host-tested). The log says
  `status ... changed without an event; looking at it` when this finds something;
- treats CAS (cold attach status, bit 24) and the Inactive/Compliance link states as
  "warm reset needed" (USB 3 ports), as Linux does;
- refills the warm-reset allowance of a port after a new connect change (at most once
  every 5 s) and once every 30 s, so a port whose first attempts failed is tried again
  (3 attach attempts per connection, then it waits for the next change);
- logs one line per distinct port status after start-up
  (`[usb-driver] port N (USB 3): status 0x...: connected, enabled, link U0, speed 4`) and
  the status of every port at `ready:` (`ports (s: USB 3): 1s:0x202a0 ...`), so a NUC log
  shows what the hardware said even when nothing attached.

USB 2 and USB 3 halves of a physical port are separate xHCI ports (Supported Protocol
capability); routing of the Intel ports to xHCI (XUSB2PR/USB3_PSSEN) is done by the
supervisor before usb-driver starts.

A disk's generation (a counter usb-driver raises whenever a mass-storage disk appears or
goes) rides in the input reply the kernel polls anyway (`MSG_INPUT_REPLY` args[3] =
1 + generation; 0 from an older driver). No new numbers.

## 2. Disks that come and go in the kernel

`fs::blockdev` used to scan disks once at boot. Now a changed generation starts the
`usb-disks` task, which reads `MSG_BLOCK_LIST`, compares it with the known USB disks
(`usb_diff`) and marks pulled disks `gone` / adds new ones (`usb_rescan`). A disk keeps its
slot and gets a never-reused `id` (also the Linux `diskseq`); open descriptors of a pulled
disk check `alive(idx, id)` and answer EIO, so a stick plugged in later in the same slot
is never written through an old descriptor. SCSI names are taken by number (sda, sdb, ...
sdz, sdaa): a new disk gets the first free name, and minors follow the name (sdb = 8:16).

**A restart of usb-driver** (crash, `service kill usb_driver`) must neither look like the
stick being pulled (a mounted stick would lose its file system mid-copy) nor send a block
to the wrong stick (the restarted driver may number the sticks differently). So:

- Every request names the disk it means: the unit word (`args[3]`, `args[1]` of
  `MSG_BLOCK_READV`) carries the disk's generation in its high 32 bits
  (`fs::usblist::unit_word`, usb-driver's `identity::split_unit`). usb-driver answers
  ENODEV when the number holds a disk of another generation; 0 (the ZFS file server, older
  kernels) means any.
- usb-driver's generation (`identity.rs`) is *strong* (bit 31 set) only for a stick with a
  real serial number (at least 4 printable characters, not one character repeated): FNV-1a
  of root port, route string, vendor/product ID and serial, the same after a restart. A
  stick without one (none, blank, zeros: often the same on every stick of a make) gets a
  fresh *weak* generation at every attach (time stamp counter): after a restart it is a
  new disk.
- The kernel notes which task served the USB endpoint when it last made its disk list
  (`USB_SERVER`). Another one answering (`usb_restarted`) means a restart: no USB disk
  request goes out, new or again, until the hot-plug task has made the list again with the
  new driver (`with_target`, at most 15 s; `devices::usb_generation` and `with_target` ask
  for that rescan even when the driver's list generation looks unchanged).
- The rescan keeps a disk under its new number only when `usb_rebind` pairs it (same
  strong generation) and its size and model are the same (`usblist::same_disk`, from the
  new number's `MSG_BLOCK_GET_SIZE`); its name, `id` and open descriptors stay. Any other
  disk is gone (its descriptors fail with ENODEV) and the listed one is new.

So a copy to a stick with a serial number survives a restart with a delay, not an error;
a stick without one is dropped and plugged in again (its mount fails, as when pulled).

The rescan also compares the partition table and disk GUID before keeping a disk (sticks
with a cloned serial), reads new disks' tables through their unit word without waiting
(the rescanning task never waits for itself), and gives up on a listed disk whose
`MSG_BLOCK_GET_SIZE` fails three times (then the list generation counts as seen; the
hot-plug task backs off between incomplete looks). A flush that finds the driver
restarting (a device file's close, `sync`) is left to the change task, which waits for it.
The `usbdisk` admin tool sends the disk's generation too.

## 3. The Linux view

On each change the task rewrites, in one pass, the sysfs tree of the USB devices
(`hwinfo::usb_part`) and the block tree (`devices::block_tree`), and announces kernel and
udev messages (`lx::hotplug::announce_now`: `remove` for what went, then `add`):

- `/sys/devices/pci0000:00/<xhci>/usb2/2-3/2-3:1.0/host1/target1:0:0/1:0:0:0/block/sdb/sdb1`,
  `removable` = 1, `size`, `device/{vendor,model,rev}` (SCSI INQUIRY), `events` =
  media_change, `capability`;
- `/run/udev/data/b8:16`: `ID_BUS=usb`, `ID_USB_DRIVER=usb-storage`, `ID_USB_INTERFACES=:080650:`,
  `ID_VENDOR/MODEL/REVISION(_ENC/_ID)`, `ID_SERIAL(_SHORT)`, `ID_PATH(_TAG)`, and per
  partition `ID_PART_ENTRY_*` and `ID_FS_TYPE/VERSION/UUID/LABEL(_ENC)`;
- file systems are recognised by `fsprobe.rs`: FAT12/16/32 (label from the root folder's
  volume entry, as blkid), NTFS (label from `$Volume`, MFT record 3, with update-sequence
  fixups), exFAT (label entry 0x83). A stick without a partition table is probed as a
  whole;
- `/sys/bus/usb/devices` and `/dev/bus/usb` (lsusb) follow the same pass.

Closing a written block device sends `MSG_BLOCK_FLUSH` (SCSI SYNCHRONIZE CACHE; not
waiting for a restarting USB driver) and a `change` uevent, as Linux's close of a written
disk does (udisks re-reads the device). The records and the event come from the change
task (`devices::written_closed`, one per device however often it was closed), so the close
does not wait for the disks' file systems to be read.

Two more Linux behaviours udisks depends on:

- **Synthetic uevents.** After every mount udisks writes `change <UUID> UDISKSSERIAL=0`
  into the partition's `/sys/devices/.../uevent` and waits (20 s) for an event carrying
  that `SYNTH_UUID`. The sysfs files are pool files, so the text used to overwrite
  `MAJOR=`/`MINOR=`; libudev then no longer found the partition by its number and udisks'
  cleanup unmounted the stick as "no longer exists". vfs-server now leaves every
  write-only open of a path whose last component is `uevent` to the kernel
  (`rules::uevent_write`, whatever the path's form); the kernel joins and normalises it
  and, for `/sys/devices/.../uevent`, opens `devices::uevent_file`, which parses
  `ACTION [UUID [KEY=VALUE ...]]` as `kobject_synth_uevent` does (no control characters)
  and announces the event with `SYNTH_UUID`/`SYNTH_ARG_*` for block devices; the file is
  left alone (other devices: the write is taken, nothing is sent; at most 64 events wait,
  then EAGAIN). `udevadm trigger` takes the same path.
- **Mount table events.** udisks (and libmount's monitor) reread `/proc/self/mountinfo`
  only when a poll on it reports `POLLPRI | POLLERR`. Every mount table change
  (`mount::bump`) now counts `MOUNT_EVENTS`; a mountinfo/mounts descriptor reports it once
  per change (the poll that reports it takes it, as Linux's `mounts_poll`) and is woken by
  it; edge-triggered epoll gets a new edge. FUSE mounts show the block device's number
  (`8:17`) and source `/dev/sdb1` in mountinfo, so udisks matches them to the drive.

## 4. Mounting: udisks2, polkit, FUSE

Hydra has no FAT, exFAT or NTFS code in the kernel; all three are FUSE daemons from
Ubuntu's packages, started by mount(8) helpers that `tools/usbdrives/install-usb-drives.sh`
writes into the Ubuntu root (idempotent, last line `HYDRA-USB-DRIVES OK`):

| udisks type | helper | daemon | mount type |
|---|---|---|---|
| vfat | `/usr/sbin/mount.vfat` | `fusefatfs` (package fusefat 0.3, ChaN's FatFs) | `fuseblk.vfat`, source `/dev/sdXN` |
| exfat | `/usr/sbin/mount.exfat` | `mount.exfat-fuse` (exfat-fuse 1.4) | `fuseblk` |
| ntfs | `mount.ntfs` (package) | `ntfs-3g` | `fuseblk` |

The install script takes Hydra's fusefat build (`--deb`, see below) and fails while
Ubuntu's build is installed. `/etc/udisks2/mount_options.conf` sets `ntfs_drivers=ntfs` (udisks would try the kernel's
ntfs3 first). The vfat and exfat helpers keep the owner and masks udisks asks for
(`uid=`, `gid=`, `umask/dmask/fmask`, `ro`, `nosuid,nodev`) and drop the kernel driver's
options the daemons refuse (`shortname`, `utf8`, `iocharset`, `flush`, `errors`). The
source of every mount is the device node, so udisks finds its mount (`MountPoints`) and
Dolphin shows the stick as mounted. The mount point is udisks 2.10's: `/run/media/USER/LABEL`
(Ubuntu 26.04's udisks moved removable media from `/media` to `/run/media`), a directory
owned by the user with the user's uid/gid on the files; `/run/media/USER` itself is root's
with an ACL for the user, as udisks makes it.

**Why fusefatfs for FAT.** The only FAT driver in Ubuntu that writes is fusefatfs
(package fusefat); a native FAT service would be faster but is a project of its own.
fusefatfs is a thin FUSE front of ChaN's FatFs, the FAT code of most embedded devices
for 15 years. It is conservative: every FUSE request opens the file, seeks, reads or
writes, syncs (FAT and directory entry) and closes it again under one lock, so a stick
pulled at any moment after a write request was answered is consistent. Its write
support is marked "experimental" because of that FUSE glue, not FatFs. What it lacks
compared with Linux's vfat: codepage 850 short names, timestamps no finer than FAT's 2 s.

**Hydra's build of fusefat.** The open-per-request model has a cost Ubuntu's build pays
in full: each seek walks the cluster chain from the file's first cluster, so reading or
writing a file is quadratic in its size (a 200 MB read through a USB stick had not
finished after 20 minutes). `tools/usbdrives/fusefat/apply.py` keeps the model and
remembers, per path, where the last transfer ended (position, cluster, first cluster);
the next request at or after that point starts FatFs's seek from that cluster. A hint is
used only if the file's first cluster still matches and the position is inside the file,
and hints are dropped at open, create, truncate and unlink of the path and all at rename
and rmdir. `build-fusefat.sh` rebuilds Ubuntu's package with it (version `...hydra1`);
`install-usb-drives.sh --deb DEB SHA256` installs and holds it.

**Safely remove.** Hydra's FUSE does not send DESTROY at unmount (Linux sends it for
fuseblk and waits for the answer), so a bare `umount` returns before ntfs-3g/fusefatfs/
exfat-fuse have written their last metadata. The install script adds `umount.fuseblk`
and `umount.fuseblk.vfat` (both `/usr/sbin/hydra-usb-umount`): they unmount, then wait (at
most 120 s) until the daemon serving that mount point has exited. The daemon's last
close of `/dev/sdXN` sends SYNCHRONIZE CACHE. udisks' unmount (and so Dolphin's "Safely
remove") returns only after that.

**Polkit.** udisks' own policy (`org.freedesktop.UDisks2.policy`) lets the user of the
active local session mount, unmount, eject and power off removable drives without a
password (`allow_active` = yes); hydra-logind provides the session, and Hydra's own rules
(`60-hydra-access.rules`, `60-hydra-install.rules`) do not touch udisks actions. The
install script checks this and adds no rule; other users and inactive or remote sessions
still need an administrator's password (`auth_admin`).

## 5. Limits

- One LUN per stick; card readers with several slots show the first.
- No UAS (USB Attached SCSI): sticks speaking only UAS are not seen (rare; most do BOT too).
- Power-off of the drive after unmount (udisks `PowerOff`) is not done: Hydra has no
  `/sys/.../remove` for USB devices yet, so udisks does not offer it and Dolphin only
  unmounts. Pulling the stick after "Safely remove" is safe (data flushed).

## 6. Wave 17 (group 17-B): input, speed, events

**USB input does not wait for the stick.** usb-driver serves one request at a time. A disk
command on a slow stick takes up to seconds (a flush, a 64 KiB write at 150 kB/s); before,
the driver slept in that command and the kernel's USB input task (mouse, keyboard) waited
for it: the mouse froze for as long as 13.8 s during a copy. Two changes:

- usb-driver's *request pump*: while it waits for a disk command it still receives
  requests and answers the input ones (reports, pings) at once; other requests wait for the
  disk command to end (`storage.rs`, `main.rs`). The controller's interrupt also wakes the
  driver's own receive (`service::irq_raised`, `IRQ_TO_OWN_SERVER`).
- The kernel's block requests to a USB disk from Linux programs (read, write, fsync of
  `/dev/sdX`, what fusefatfs and mkfs do) are *queued calls* (`blockdev::queued_io`,
  `service::call_queued_uninterruptible`): the system goes on while the stick works.
  Before, they were hand-offs holding the file server's window: every other CPU's kernel
  entries waited for the stick. Not for a disk holding the pool (zfs-server shares the
  window then). A hand-off to a pool-less disk takes only the driver's window, never the
  file server's (`blockdev::hold_windows`, decided once per call), and the kernel's
  partition probe reads a stick with queued calls too: a slow stick holds no file I/O
  back. A task that holds windows while it waits for a window a queued caller holds does
  not hold other tasks back meanwhile (`service::WINDOW_WAITERS`, looked at again whenever
  the holder changes): the holder and its driver must run to finish. A queued caller does
  not take a window before the task waiting longest for it (`WINDOW_WANTED`), so a program
  streaming queued writes cannot starve a hand-off caller (hand-off callers take a free
  window at once, as before: queueing them too left windows idle while the next in line
  was not running, and the pointer stalled for a second); a waiter yields 1024 times, then sleeps 250 us
  between looks (a tick of 10 ms left a free window idle); one in line that has not looked for 1 ms (not running) loses its turn to a queued caller. Before, a FUSE daemon's last flush at exit, or the kernel's change task
  (file server's window held, reading the disks after a writer closed one), against a
  program writing to the stick stalled the system (no progress at all, or about 1 MiB/s).
- Without a routed interrupt the pump only looks for requests (`RECV_POLL`) and yields,
  instead of a 10 ms tick; port changes it sees while a disk command waits are handled
  before the next request.

Test: `tools/usbdrives/usb-stall-test.sh` (KDE desktop, tablet moved every 20 ms by QEMU,
`tests/linux/usblat.c` measures the gaps between pointer events while it reads and writes
the stick). Throttled stick 2 MB/s read, 150 kB/s write: before max gap 1.6 s reading,
13.8 s writing; after 40 ms and 41 ms, none over 100 ms.

**FAT speed.** fusefat (FatFs) asks the device for one cluster (4 KiB) or one 512-byte
sector at a time; each is a USB command (and a 512-byte write a read-modify-write of a
4 KiB kernel block: two). The hydra2 package (`tools/usbdrives/fusefat/apply.py`, DISKIO
patch) batches in `diskio.c`: contiguous writes gathered up to 1 MiB, 512 KiB read-ahead
for sequential reads, a 64-block cache for sector-sized FAT and directory accesses.
Host test `tools/usbdrives/fusefat/diskio-test.sh` (orig vs patched FatFs on 256 MiB and
2 GiB FAT32 images, fsck.fat and mcopy compare): device reads 4001 -> 89, writes
2927 -> 778 for the 2 GiB image. VM numbers (64 MiB, desktop VM): writing 2.3-2.6 ->
13.1-14.4 MiB/s, reading 3.6-3.8 -> 81-82 MiB/s, small files 19 -> 85-87 written and
31-34 -> 930-980 read per second.

hydra3 (review 1): a write the device refuses is not lost silently: the caches are
dropped and every later write, `CTRL_SYNC` and `disk_status` report the error (the drive
shows write-protected) until the stick is mounted again; reads go on. fusefatfs runs every
FatFs call under its one mutex, so the batching layer needs no lock of its own. The
gathered writes are flushed when fusefatfs ends (`fff_destroy`, also after `SIGTERM`).
`diskio-test.sh` also runs a failing-device case.

**Folder views refresh.** udev events, UDisks2 signals and `/proc/self/mountinfo` POLLPRI
already worked (Dolphin's Places panel followed plug, unplug, mount, unmount). Missing were
inotify events for changes *inside* a FUSE mount (vfs-server did not raise any for FUSE
paths): Dolphin's view of a stick never showed new, deleted or renamed files. vfs-server
now queues `IN_CREATE`, `IN_DELETE`, `IN_DELETE_SELF`, `IN_MOVED_FROM/TO` (one cookie),
`IN_MOVE_SELF` at the FUSE request and sends them when the daemon answers OK
(`notify::fuse_started/fuse_done`). Review 1: a watch on a FUSE path walks into the
mount (asking the daemon when needed) and names the FUSE inode, whatever path, directory
descriptor or namespace it was made through; the kernel's writes, attribute changes and
closes of written FUSE files raise `IN_MODIFY`, `IN_ATTRIB`, `IN_CLOSE_WRITE` for the
file's watch and its directory's (`fuse::changed`), and vfs-server's own attribute
changes (chmod, utimensat, truncate, `O_TRUNC`) for the file's watch. Not yet:
`IN_UNMOUNT`.

KDE's KDirWatch watches with inotify unless `KFileSystemType` (KF6 6.24) calls the
folder's file system `Nfs`, which it polls every 5 s (a FAT folder's time never changes,
so the view never refreshed). For a FUSE mount (`statfs` type `FUSE_SUPER_MAGIC`) it asks
udev for the block device `st_dev` names: none means a network file system under FUSE
(sshfs) and polling; one means a local disk, typed by its `ID_FS_TYPE`. On Linux a stick's
`fuseblk` files have the block device's number as `st_dev`; Hydra gave every FUSE
connection a device `0:(60 + connection)`. Now a `fuseblk` mount from `/dev/sdXN` shows
that device (8:N) in `stat`, `statx` and `fstat` (kernel: `fuse::dev`, the mount tables'
`VfsMount::dev`, sent to vfs-server in `LxMntRec::pad`; vfs-server: `calls/stat.rs`
`blk_dev`), as `/proc/self/mountinfo` already did. KDE then uses inotify for sticks, and
still polls FUSE mounts without a block device (sshfs; a FAT image mounted with `fusefat`
from a file). The session-wide `KDIRWATCH_NFSMETHOD=INotify` of the first version is gone
(the kernel deletes `/etc/xdg/plasma-workspace/env/hydra-dirwatch.sh` at boot). Checked:
udisks2 mount, unmount and power-off, `df`, `findmnt`, `mountpoint`, Dolphin's Places
entry.

**rmdir of a mount point** (also `unlink`, `unlinkat(AT_REMOVEDIR)`, and `rename` of or
over one): `EBUSY` while mounted in the caller's namespace (`mount::is_local_mountpoint`:
the namespace's table, or the initial namespace's FUSE mounts and fixed layout), as Linux.
`umount -l` frees it at once. Before, rmdir
removed the directory under the mount, which then could not be unmounted (udisks'
unmount failed with "Unknown error").

**lsblk TRAN.** `/sys/class/scsi_host/hostN/proc_name` (`usb-storage`; `ahci` for an
AHCI controller, `ata_piix` for IDE) and `/sys/bus/scsi/devices/H:C:T:L` links: lsblk
shows `usb` for sticks and `sata`/`ata` for the other disks.
