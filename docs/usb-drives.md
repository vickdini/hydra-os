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
pulled at any moment after a write request was answered is consistent (since wave 23,
hydra4: once the kernel has written its gathered writes, at the latest a second later; see
section 8). Its write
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
- (Until wave 23) power-off of the drive after unmount (udisks `PowerOff`) was not done.
  Since 23-U (section 8) the USB device's sysfs `remove` powers the stick off.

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

## 7. Wave 18 (group 18-B): a slow stick no longer stops the system

**The NUC's hang (2026-12-18).** A stick (090c:1000 Silicon Motion, an MBR partition holding a
DOS-partitioned image without a file system) plugged into the NUC froze the desktop for about
30 s; the log showed `[service] call to 0x38/0x37/0x25 ... no reply` and "the supervisor's
sweeps stopped". The stick came up as "USB disk 2": its first set-up had failed (each attempt
counts the disk generation twice) after about 20 s of unanswered SCSI commands, the second
worked. Three things made a slow set-up stop everything:

1. usb-driver set new devices up *inside* requests (every input, disk and USB device protocol
   request began with `housekeeping`), and its waits answered only input requests and
   heartbeats (wave 17). The input request that found the port change waited for the whole
   set-up (`0x25 ... no reply`); usbnet-driver's requests to the USB device protocol (`0x37`)
   waited and timed out, and net-server's calls to usbnet-driver (`0x38`) with them.
2. The disk generation was counted when the set-up *began*, so the kernel's hot-plug task
   asked for the disk list while the stick still failed its first commands; the driver kept
   that request until the set-up ended.
3. The hot-plug task's requests (the disk list, a new disk's size and partition table, the
   USB list for sysfs) were hand-offs: until the driver answered, no other kernel task and
   no Hydra service ran (the scheduler's driver-call exclusion): the USB input task, the
   display service and the supervisor's sweeps stood still for as long as the set-up lasted.

**What changed.**
- usb-driver does its own work (port changes, set-ups, removals, failed endpoints) *between*
  requests (`Xhci::background`), never inside one; a request no longer waits for another
  device's set-up. Its receive ends at the controller's interrupt and every 500 ms.
- A wait serves a disk or USB device protocol request *inside* it (`nest.rs`, host-tested in
  `tests/host-w18-b`) when it cannot disturb the waiting work: another window than the
  waiting request's, not the device the work uses, not a hub, one at a time. Everything such a
  request may touch on the controller is keyed by its own device (command completions by TRB,
  control completions by slot, bulk ones by slot and endpoint), and only the driver's own work
  adds or removes devices. So a slow set-up, or a slow command on one stick, no longer holds
  the other devices' requests.
- A disk is listed, and the disk generation counted, only once it is set up (INQUIRY,
  capacity); a failed set-up counts nothing. Before the first SCSI command a new stick gets
  1 s (Linux's usb-storage `delay_use`; 100 ms at start-up).
- Port resets and hub port resets wait with the request pump (`pause`, `nap`) instead of
  sleeping.
- A set-up that takes 2 s or more is logged with what was answered meanwhile
  (`[usb-driver] slot N: the set-up took M ms (done|failed); meanwhile ...`).
- The kernel's hot-plug task makes its USB requests as queued calls (`fs::blockdev::queued_io`
  around `usb_hotplug`; `hwinfo::capture_usb` through `blockdev::usb_list_records`).
- The supervisor logs a sweep that ends more than 5 s after the last
  (`[supervisor] sweep N ms after the last`), at once rather than after the watchdog feeder's
  15 s.

**Tests.** `tools/usbdrives/usb-plug-test.sh` (KDE desktop; the NUC's stick with reads
throttled to 64 kB/s and a FAT32 stick plugged in and out through QMP while the tablet moves;
QEMU's `opt/hydra/usb-test` fw_cfg word `slowsetup=20000` makes every set-up 20 s slower, as
the NUC's stick); `NOPLUG=1` is the same run without sticks. `tools/usbdrives/usb-copy-test.sh`
(a 1 GiB file through udisks2 and fusefat to a FAT32 stick, read back and compared, the inotify
events of a folder made by another process in the stick's root, the pointer meanwhile).
- `sync()` and the change task's write-cache flush (after a driver restart) also make their
  USB disk requests as queued calls. The flush when the last writer closes a USB disk
  (`BlockFile::drop`) is still a hand-off: it runs under the descriptor table's lock.

**Numbers (QEMU KVM, 2 vCPUs, KDE, tablet moved every 20 ms).**

| run | no-reply calls | late sweeps | pointer gaps p50 / p99 / max |
|---|---|---|---|
| plug test before (slowsetup=20000) | 11 and 13 | 8 and 6 (up to 21 s) | max 20449 ms, 5 gaps over 1 s |
| plug test, driver fix only | 0 | 3 (about 6 s) | max 4984 ms |
| plug test after (driver + kernel) | 0 | 0 | 20.0 / 24.4 / 280 ms, none over 1 s |
| no sticks (control) | 0 | 0 | max 107 ms |
| plug test, final kernel (3 runs) | 0 | 0 | max 718, 2124, 294 ms; control 156 ms |
| copy test after (two runs) | 0 | 0 | 19.8 / 55.3 / 267 ms; 19.9 / 49.2 / 200 ms |

Copy test: 1 GiB written at 8.8 and 9.4 MiB/s, read at 32 and 27 MiB/s (QEMU's usb-storage on xHCI),
compared equal; mount 0.5-0.6 s, unmount 0.8 s; a folder made in the stick's root by another
process is seen by inotify after 9-10 ms (Dolphin watches folders through KDirWatch on inotify; Dolphin itself was not driven in the test), its removal
after 6 ms. An earlier copy run (before `sync()` was queued) had two late sweeps (10.5 and 5.3 s).

A hand-off call that takes 500 ms or more is logged (`[service] hand-off call to 0xNN (label
0xNNNN) by task N took M ms`). In the plug runs only the pool's calls showed up (zfs-server 0x20,
ata-driver 0x21, 0.5-1 s, while another group's VM loaded the host's disk), none to a USB driver;
the one gap over 1 s in the final runs (2.1 s, during a set-up) came with a 1.76 s stall of the
display service's cursor (a system-wide stop); that run had no hand-off log yet, so its cause is not known.

## 8. Wave 23 (group 23-U): formatting and copying at the stick's speed

**The NUC's slow format (2026-12-21).** GParted's `mkfs.fat -F32 -v -I /dev/sdb1` of a 3.8 GB
USB 2 stick took 2-3 minutes; Linux takes seconds. mkfs.fat writes the reserved sectors, then
each FAT one 512-byte sector at a time (`writebuf(blank_sector, ...)` per sector: 2 x 7,400
for 3.8 GB), about 15,200 `write` calls, all next to each other. Hydra had no page cache for
block devices: every write went to the stick before it returned, and a write of part of a
4 KiB block was a read and a write of the whole block, two USB commands. The kernel's new
log line shows it (`[blockdev] sdb1: closed after writing: 15205 writes (7606 KiB)`):
before, about 30,400 USB commands (a stick takes a few milliseconds for each small write).

Three more costs showed up in the measurements:

- **exFAT format**: `mkfs.exfat` discards the whole device first (`BLKDISCARD`); Hydra wrote
  3.8 GB of zeros for it (5.5 minutes). A USB stick does not discard on Linux
  (`queue/discard_max_bytes` 0, `EOPNOTSUPP`), and mkfs.exfat goes on without.
- **FAT copies**: fusefatfs opened the device with `O_SYNC`, and every FUSE write request
  (32 KiB) ended with three synchronous device writes (file data, FAT sector, directory
  entry): 2.7 MB/s onto a stick that writes 12.
- **exFAT reads**: exfat-fuse reads a file one cluster (32 KiB) at a time, each a USB command:
  8 MB/s from a stick that reads 30.

**What changed.**

- **Gathered writes** (`src/fs/wbuf.rs`, glue in `src/fs/blockdev.rs`). A Linux program's
  writes to a USB disk that does not hold the pool (`/dev/sdX`, `/dev/sdXN`, and what a
  mapped device writes to it) are gathered in runs of 4 KiB blocks with one bit per 512-byte
  sector: at most 16 runs of 1 MiB, 4 MiB together. A run is written as one request when a
  write does not fit it (a full run alone, so a FAT driver's FAT and directory blocks stay
  in memory while its file data streams out), at `fsync`, `fdatasync`, `sync`, `BLKFLSBUF`,
  the writer's close, before a direct write, and at the latest one second after the first
  write (the `blk-writeback` kernel task). Only blocks written in part are read before the
  run goes out (a whole sector write needs no read at all). Reads of the disk see the runs.
  `O_DIRECT`, `O_SYNC` and `O_DSYNC` opens, and block-aligned writes of 256 KiB or more, go
  to the stick at once as before. A run the background task fails to write is reported to
  the next write or flush of the disk (`EIO`), as Linux reports writeback errors at fsync.
  A stick pulled without "Safely remove" may lose up to a second of writes (Linux: up to
  30 s by default).
  Review 1 added these rules:
  - A write whose blocks are more than one run holds is not gathered. The runs are written
    first, then the write as it is. Before, such a write, for example 1 MiB + 512 bytes, made
    the kernel loop forever.
  - All USB disks together hold at most 12 MiB. Past that, a write sends its own disk's runs
    out first. With at most 8 USB disks this bounds the memory at 16 MiB plus read-ahead.
    (Review 2: the runs of the disk that gathered first go out instead, when no other task
    holds them; they are taken without waiting, so two writers never wait for each other's
    disk. Its own runs go out when that disk is the writer's own or busy. A failure is told to
    that disk's next write or flush.)
  - Restart and power-off flush every disk but the pool's before the pool commit. This waits
    15 s at most, so a dead stick cannot hold the shutdown. (Review 2: a flush that did not
    finish in time is not waited for again by a second shutdown or restart; one that finished
    is started anew.) Watchdog: an orderly restart or power-off disarms the TCO watchdog only
    after the pool commit, so the flush (15 s at most) and the commit (30 s at most) run
    while the feeder task still feeds it every 2 s; even with no feeding they take 45 s, less
    than the default `watchdogtime` of 60 s (a `watchdogtime` under about 50 s could reset a
    machine whose stick and pool both hang). The feeder's own restart of a trial that did not
    come up (`src/arch/trial.rs`) feeds no more: it now reloads the watchdog with its longest
    time (about 20 minutes) before the restart, not only after the commit.
  - A disk that was powered off (ejected) takes no more requests (`ENODEV`).
- **Read-ahead**: a read smaller than 120 KiB that continues the previous read of the disk
  fetches 240 KiB; any write to the disk drops it.
- **Request size**: requests to the USB driver are at most 240 KiB (two of its 120 KiB SCSI
  commands) instead of 256 KiB (which was three: 120 + 120 + 16).
- **No discard on removable disks**: `BLKDISCARD`/`BLKSECDISCARD` answer `EOPNOTSUPP`
  (`BLKZEROOUT` still writes zeros; other disks still take a discard as zeros).
- **fusefat hydra4** (`tools/usbdrives/fusefat/apply.py`): the device is opened without
  `O_SYNC`; a new fsync handler and the unmount write what diskio.c gathered and
  `fdatasync` the device (before, an fsync of a file on a FAT stick did nothing).
- The close of a written block device logs what it cost: `[blockdev] NAME: closed after
  writing: N writes (K KiB) in T ms; disk requests: W writes, R reads, F cache flushes`.

**Numbers** (`tools/usbdrives/usb-speed-test.sh slow`: QEMU usb-storage on xHCI, the stick's
file throttled like a cheap USB 2 stick: 250 requests/s, 12 MB/s written, 30 MB/s read;
guest side `tools/usbdrives/speed-check.sh`, which also runs on the NUC):

**`speed-check.sh` erases the stick it is given.** It picks the disk only from what it is
told: `DEV` (or `-` with a serial) and the expected serial or size. A disk that matches by
size alone is enough, so give the serial where the stick has one. It refuses a disk that is
not a whole USB disk, has anything mounted or used as swap, has an EFI system partition, a
Hydra or ZFS label, or the pool's label at its start. Since review 2 it also refuses a disk
where `blkid -p` finds any file system or other signature, on the disk or a partition, or
where a BitLocker volume's `-FVE-FS-` signature is (blkid's own BitLocker probe needs
util-linux 2.33 or newer), unless `--force` is given (`speed-check.sh --force DEV EXPECT`,
`nuc-w23u.sh HOST speed DEV EXP --force`). The FAT32 and exFAT file systems it makes itself
(labels `SPEEDFAT`, `SPEEDEXF`) do not count, so it can run again on the same stick. A disk
with no signature it knows (raw data, an unknown file system) is wiped without asking.

| what | before | after |
|---|---|---|
| `mkfs.fat -F32 -v -I` (3.8 GB) | 128.9 s | 0.7-0.9 s |
| `dd bs=512 count=4096 conv=fsync` | 33.4 s (0.06 MB/s) | 0.3-0.5 s |
| `mkfs.exfat` | 332 s | 0.2 s |
| `dd bs=1M count=200 oflag=direct` | 11.9 MB/s | 11.9 MB/s |
| `dd bs=1M count=200 conv=fsync` | 12.0 MB/s | 12.0 MB/s |
| `dd bs=1M count=200 iflag=direct` | 22.0 MB/s | 29.4 MB/s |
| 200 MiB file onto FAT32 (cp + umount) | 2.7 MB/s | 11.7 MB/s |
| the same read back | 21.6 MB/s | 16.7-19.8 MB/s |
| 200 MiB file onto exFAT | 8.0 MB/s | 12.1 MB/s |
| the same read back | 8.2 MB/s | 28.2 MB/s |

(The FAT32 read was 19.8 and 16.7 MB/s in two runs of the same build: the host was shared
with other VMs. "After" uses fusefat hydra4; with hydra3 the FAT32 write stays at 2.7 MB/s.)
Host tests: `tests/host-w23-u` (the runs against a model disk: mkfs.fat's pattern in 8 disk
writes with no read, the FAT driver's pattern, random writes and reads, limits, read-ahead),
`tests/host-t28` (`removable_disks_refuse_discard`).

### 8.1 One Places entry for a BitLocker stick, and its eject powers the stick off

The NUC's two entries (2026-12-19: `sdb1` and `dm-0`; ejecting `dm-0` only unmounted it)
came from a build before 21-U. Since 21-U the cleartext device of a BitLocker, LUKS or
TrueCrypt mapping carries `UDISKS_IGNORE=1` (`devices::cleartext_hidden`), so Solid lists
only the stick's partition, and its eject unmounts and locks. The 23-U plug test in KDE
(`tools/automount/kde-plug-test.sh`) checks this: one "Removable Devices" entry once unlocked,
no `/dev/mapper` entry and nothing mounted after the eject.

What was missing was the **power-off**. udisks2 offers `PowerOff` (`CanPowerOff`) for a drive
below a USB interface. It flushes, sends SYNCHRONIZE CACHE and START STOP UNIT through SG_IO,
and then writes `1` into the USB device's sysfs `remove`. Hydra had no such file. Now:

- `src/compat/linux/hwinfo.rs`: each USB disk's device directory has `remove` (mode 0200);
  `usb_disk_at(dir)` gives the driver's disk number for such a directory.
- `src/compat/linux/devices.rs` `remove_file`: opening it for writing needs
  `CAP_DAC_OVERRIDE` outside a user namespace (root's file, as on Linux). Writing `1` calls
  `fs::blockdev::eject` and has the hot-plug task rescan.
- `src/fs/blockdev.rs` `eject`: the gathered writes go out first, then `MSG_BLOCK_EJECT`
  (`src/ipc/protocol.rs`, 0x2009) goes to the USB driver. A disk of another driver or one
  that holds the pool gets `EINVAL`.
- usb-driver:
  1. It sends SYNCHRONIZE CACHE and START STOP UNIT (stop).
  2. Between requests, a device on a root port is switched off at its port. On USB 2 the
     port is disabled (PED). On USB 3 the link is suspended (U3), as Linux's
     `hub_port_disable` does: SS.Disabled would stop the port from noticing a replug. QEMU's
     usb-storage is USB 2 only, so the VM tests cover the USB 2 case only.
  3. The device is forgotten (the disk generation changes, so the kernel drops the disk as if
     it were unplugged).
  4. Such a port is left alone while the stick is still in it. Once the stick is pulled, the
     port is normal again, and plugging the stick back in sets it up again.
  5. A device behind a hub is only forgotten.
- `src/compat/linux/vfs.rs` and vfs-server `rules::uevent_write`: a write-only open of a
  `remove` file goes to the kernel, as `uevent` does.

Dolphin's eject does not call `PowerOff` for a stick that says its medium is removable
(most sticks do, and so does QEMU's `removable=on`). After unmounting and locking, Solid calls
udisks2's `Eject`. That runs `eject /dev/sdX`, which tries `CDROMEJECT` first and then
START STOP UNIT with LoEj through `SG_IO`. Neither did anything on Hydra, and the `eject`
program was not even installed. udisks2 answered "Failed to execute child process eject",
which Solid ignores. (The 23-U KDE test watched the system bus: Dolphin's eject called
`Drive.Eject`, and udisks2 answered with a GError. pkcheck showed the session's user is allowed
`eject-media`.) So the stick was unmounted and locked but stayed powered. Now:

- `tools/usbdrives/install-usb-drives.sh` installs the Ubuntu package `eject` (pool AND NUC
  deploy).
- Both of eject's methods power a USB disk off the same way
  (`src/compat/linux/blockdev.rs`): `CDROMEJECT` (0x5309) on a whole disk, and `SG_IO` START
  STOP UNIT with LoEj=1 and Start=0, call `diag::eject`, which calls `blockdev::eject`.
  (Hydra's `eject` reports "CD-ROM eject command failed" and then uses SCSI.)
- `SG_IO` SYNCHRONIZE CACHE flushes the disk. PREVENT ALLOW MEDIUM REMOVAL and other START
  STOP UNIT forms answer good status. Other disks only answer.
- `eject` sends BLKRRPART right after its SCSI eject. On a disk that was powered off,
  `blockdev::reread` answers `ENODEV` and keeps the partition list. An empty list there made
  the rescan announce the removal of `sdX` alone, and udisks2 kept a stale `sdX1`, which
  Places showed under "Devices".
- `blockdev::eject` remembers the disks it powered off, so udisks2's PowerOff
  (START STOP UNIT, then `remove`) powers a stick off once.

Review 1 changes:
- `CDROMEJECT` and the `SG_IO` eject and cache flush need a file opened for writing, or
  `CAP_SYS_RAWIO`, as on Linux. Otherwise they answer `EPERM`.
- The driver waits at most 10 s for SYNCHRONIZE CACHE and 5 s for START STOP. Other USB disks
  wait meanwhile.
- A powered-off root port is normal again once the stick is pulled. A connect change also
  counts, so a pull and replug between two looks is noticed.
- A device behind a hub is only forgotten: its hub port stays on. It comes back on a connect
  change at that port.

Review 2 changes:
- A stick plugged in again before the rescan after its power-off ran (same number,
  generation, size and model) was matched with the powered-off disk, and all its I/O failed
  with `ENODEV`. The rescan now marks every powered-off disk as gone first, so it never pairs
  with the new listing; usb-driver also stops listing and serving a disk as soon as its
  power-off is asked, not only once it is done between requests.
- While the driver powers a stick off (up to 15 s), writes went on being gathered and
  reported done, and were then thrown away without a word. `blockdev::eject` now writes the
  gathered runs with the disk's run held, marks the disk as being powered off before the
  driver's request, and from then on every read, write and flush of it fails (`ENODEV`)
  and nothing is gathered. Anything still gathered when the entry goes is logged
  (`[blockdev] disk N: K KiB of gathered writes lost`), as the `blk-writeback` task does.
- `SG_IO` SYNCHRONIZE CACHE to a disk that was powered off answers good status (its cache was
  flushed before the stop). udisks2's PowerOff sends it before START STOP UNIT and `eject`
  sends none after its eject, so this is only for a second PowerOff or another tool.
- Host tests (`tests/host-t33`): `a_stick_plugged_in_again_before_the_rescan_is_a_new_disk`,
  `writes_while_a_stick_is_powered_off_fail_instead_of_being_lost`,
  `past_the_shared_limit_the_oldest_sticks_writes_go_out`; `tests/host-t28` (SYNCHRONIZE
  CACHE after the eject); `tests/host-t32` (the second shutdown after a flush that timed out).

So Dolphin's eject, `udisksctl power-off -b /dev/sdX` or `eject /dev/sdX` makes the stick leave
`lsblk`. Linux keeps an ejected stick's empty `sdX`. On Hydra the stick is gone until it is
unplugged and plugged in again. Host tests: `tests/host-t28`
`eject_through_sg_io_powers_usb_disks_off`, `cdromeject_powers_usb_disks_off`.

VM test `tools/usbdrives/usb-eject-test.sh` (guest side `eject-check.sh`):
1. `eject -v /dev/sdb` → "SCSI eject succeeded", and the stick leaves `lsblk`.
2. The stick is pulled and plugged in again over QMP → it is back.
3. udisks2's `Drive.Eject` over D-Bus → gone again.
Result: USB-EJECT-TEST OK. The KDE test `tools/automount/kde-plug-test.sh` checks the same
through Dolphin's eject ("after eject: USB disks 0").
