# BitLocker drives (wave 20, group 20-K)

A BitLocker-encrypted volume — a BitLocker To Go USB stick or a BitLocker partition of an
internal disk — works from the KDE desktop as it does on Linux: Dolphin and the device
notifier show it, ask for the password or the 48-digit recovery key, and the NTFS, exFAT or
FAT volume inside mounts read-write; it can be unmounted and locked again. A wrong password
gives a message and nothing is mapped.

On Linux the path is: udisks2 sees a block device whose udev record says `ID_FS_TYPE=BitLocker`,
`ID_FS_USAGE=crypto`, so it gives it the `org.freedesktop.UDisks2.Encrypted` interface; KDE's
Solid shows it as an encrypted volume and, when it is opened, asks for the passphrase and calls
`Encrypted.Unlock`; udisks2 calls libblockdev's crypto plugin, which calls libcryptsetup's
BITLK code: it reads the FVE metadata, derives the volume key from the password or recovery
key (in user space, with OpenSSL), and asks the kernel's **device mapper** for a device
`/dev/dm-N` whose table maps the volume through **dm-crypt** (`aes-cbc-elephant`,
`aes-cbc-eboiv` or `aes-xts-plain64`) and zero targets over the metadata areas. udisks2 finds
the new device's backing device through sysfs (`dm/uuid` = `CRYPT-BITLK-...`, `slaves/`),
gives it `CryptoBackingDevice`, and Solid mounts the cleartext device (ntfs-3g, exfat, vfat).

All of that user space was already in the pool (cryptsetup 2.8.4, libcryptsetup12,
libblockdev-crypto3 3.4, udisks2 2.10.91, ntfs-3g, KDE Frameworks 6.24); what Hydra lacked was
the kernel part: the device mapper, its crypt target and BitLocker in the kernel's own block
device probe.

## Route

Two ways were possible.

**(a) The device mapper in Hydra** (chosen). `/dev/mapper/control` with the Linux ioctl ABI
(`struct dm_ioctl`, version 4.50), `dm-N` block devices (major 253), the targets crypt, linear,
zero and error, the sysfs and udev records libdevmapper, udisks2 and lsblk read, uevents.
Then every program that uses the device mapper works unchanged: cryptsetup (BitLocker, and
plain/LUKS1 too), udisks2/Solid/Dolphin, `dmsetup`, lsblk, GParted's view.
Estimated before starting: about 2,000 lines of kernel code (ioctl ABI ~400, device and table
handling ~900, crypt with Elephant ~500, sysfs/udev ~300). Actual: 2,434 lines
(`src/compat/linux/dm/`: `mod.rs` 1,375, `crypt.rs` 476, `ioctl.rs` 374, `table.rs` 209) plus
~400 in `devices.rs` (sysfs, udev records, uevents) and ~80 in `fsprobe.rs` (the probe).

**(b) dislocker over FUSE.** dislocker 0.7.3 is in the pool: it decrypts the volume in user space
and offers it as a FUSE file `dislocker-file`, which can be loop-mounted. But nothing in KDE
knows it: udisks2 has no dislocker support, Solid would show the stick as an unknown device,
the password dialog would have to be a new program, the mount would need loop devices (Hydra
has none), and it runs every block through a FUSE daemon. It is smaller in the kernel (only
the probe) but needs a desktop integration of its own that would never be as good as Linux's,
and fixes nothing else.

Route (a)'s size is in proportion: it is what Linux does, the same code paths as on Linux are
used above it, and it also gives Hydra `dmsetup`, LUKS (with `--disable-keyring`, below) and
plain dm-crypt volumes.

## The kernel side

`src/compat/linux/dm/`:

- `ioctl.rs` — the ABI: `struct dm_ioctl` (312 bytes) and `dm_target_spec` (40) at Linux's
  offsets, the commands (`DM_VERSION` .. `DM_GET_TARGET_VERSION`, 0..17), the flags, the
  result layouts (`dm_name_list`, `dm_target_versions`, `dm_target_deps`, status specs) with
  Linux's `DM_BUFFER_FULL_FLAG` retry when the caller's block is too small.
- `table.rs` — table lines: `linear DEV OFFSET`, `zero`, `error`, `crypt CIPHER KEY IV_OFFSET
  DEV OFFSET [n options]` with `sector_size:N`, `iv_large_sectors` and the switches cryptsetup
  sends (`allow_discards`, `same_cpu_crypt`, `no_read_workqueue`, ...). The status/table line
  is given back exactly as Linux does (cryptsetup reads it back). Keys in the kernel keyring
  (`:32:logon:...`, used by LUKS2) are refused with a message: Hydra's keyring does not hand
  logon keys to the kernel yet; `cryptsetup open --disable-keyring` works.
- `crypt.rs` — dm-crypt's ciphers on AES (the `aes` crate, constant-time bitsliced software
  AES: `--cfg aes_force_soft` in `.cargo/config.toml`, since the AES-NI backend does not build
  for the kernel's soft-float target): CBC, XTS and ECB; IVs `plain`, `plain64`, `plain64be`,
  `null`, `essiv:sha256`, `eboiv` (BitLocker, Windows 8+: the IV is the sector's byte offset
  encrypted with the volume key) and `elephant` (BitLocker, Vista/7: the sector key from the
  Elephant key, then the two diffusers A and B, then CBC with an EBOIV IV), 512 to 4,096-byte
  sectors, `iv_large_sectors`. Keys are wiped when dropped; table strings and ioctl buffers
  holding keys are wiped too, and a refused table's log line names only the reason.
- `mod.rs` — the devices: `/dev/mapper/control` (char 10:236, `CAP_SYS_ADMIN` as on Linux),
  devices created suspended, an inactive table loaded and swapped in by resume (as Linux;
  suspend waits for running I/O), rename, remove (`EBUSY` while open; deferred remove),
  `dm-N` block devices (pread/pwrite, BLKGETSIZE64, BLKSSZGET, ...) over disks, partitions or
  other dm devices (depth-limited, cycles refused), event numbers, `DM_DEV_WAIT`.
  Crypt I/O reads and decrypts whole crypt sectors and writes partial sectors by reading them
  first, in 256 KiB pieces.

Records (`devices.rs`, all pool files like the rest of Hydra's sysfs): `/sys/block/dm-N`
(`dev`, `size`, `ro`, `dm/name`, `dm/uuid`, `dm/suspended`, `queue/*`, `slaves/` and the
backing device's `holders/`), `/sys/class/block`, `/sys/dev/block/253:N`, `/dev/dm-N`,
`/dev/mapper/NAME`, `/dev/disk/by-id/dm-name-*`/`dm-uuid-*`, and the udev record
`/run/udev/data/b253:N` with what 55-dm.rules/10-dm.rules would put there (`DM_NAME`,
`DM_UUID`, `DM_UDEV_*` flags, `DM_SUSPENDED`, the file system inside). uevents `add` at
creation, `change` at resume/rename/after writing, `remove`. `/proc/misc` and
`/proc/devices` list device-mapper (`lx-proc`). At every `linux chroot` the records of devices
that no longer exist are removed.

The probe (`fsprobe.rs`): BitLocker volumes (Vista `-FVE-FS-` with the `\xeb\x52\x90` jump,
Windows 7+ `\xeb\x58\x90-FVE-FS-`, BitLocker To Go `\xeb\x58\x90MSWIN4.1` with the FVE block
offsets at 176 or 440) checked against the FVE block's `-FVE-FS-` signature, as blkid does;
`ID_FS_TYPE=BitLocker`, `ID_FS_USAGE=crypto`, version, the volume GUID as UUID, the
description ("DESKTOP-X F: 7/3/2019") as label.

## Tests

- Host tests `tests/host-w20-k` (21 tests): the ciphers against OpenSSL (`aes-xts-plain64`
  128/256, `aes-cbc-plain64`, `plain`, `essiv:sha256`, `eboiv`, `ecb`), the diffusers' and
  Elephant's round trips, real sectors of cryptsetup's BitLocker images (Elephant 128/256,
  EBOIV, XTS; decrypt and encrypt), table lines and status lines, layouts, the ioctl
  structures (Linux offsets, buffer full), the BitLocker probe.
- Suite test `tests/linux/dm_test.c` (`esp/bin/dm.elf`, root, with the suite's blank second
  disk): the control device, versions, a non-root caller refused, zero/error/linear devices
  and their records and uevents, rename, `EBUSY`, suspend holding I/O, bad tables refused,
  OpenSSL's XTS and EBOIV ciphertext written to the disk and decrypted by the kernel (and
  encrypted back identically), read-only devices, `dmsetup`, `cryptsetup open --type plain`.
- `tools/bitlocker/mkdisk.sh` + `tools/bitlocker/check.sh`: cryptsetup's own BitLocker test
  images (https://gitlab.com/cryptsetup/cryptsetup/-/raw/main/tests/bitlk-images.tar.xz) on one
  GPT disk (14 images and their `images.conf`), checked in a Hydra VM: the kernel's udev
  record and blkid say BitLocker, `bitlkOpen` with the password and with the recovery key, the
  decrypted volume's SHA-256 and UUID equal cryptsetup's, wrong passwords refused, the
  partially encrypted image refused by cryptsetup; then read-write on a To Go FAT volume, a
  fresh NTFS and an Elephant volume.
- KDE end to end: `tools/bitlocker/kde-test.sh` (WSL root, ~12 minutes): a To Go stick on
  QEMU's xHCI and an internal BitLocker partition on a second ATA disk; Dolphin shows both
  (internal under Devices, the stick under Removable Devices), a wrong password gives Dolphin's
  message "Error unlocking /dev/sdc1: Failed to activate device: Incorrect passphrase", the
  right one unlocks and mounts (the partition, a system device, also asks polkit for the
  administrator password, as on Linux), udisks2 knows the mounts, the user writes a file,
  Safely Remove unmounts and locks the stick, the stick is unplugged and plugged in again
  (QMP), unlocked again, and the file is the same.

One fix the desktop needed besides the device mapper: udisks2 mounts the cleartext device by
its `/dev/mapper/NAME`, and finds a mount by the device number in `/proc/self/mountinfo`; the
FUSE mounts (ntfs-3g, Hydra's FAT helper) named an anonymous `0:N` for that source, so udisks2
never saw the mount and Solid retried it (four mounts of one stick). Since review 1 vfs-server,
which makes the initial namespace's FUSE mounts, walks a `fuseblk` mount's source as the
caller (links followed: `/dev/mapper/NAME`, `/dev/disk/by-id/dm-name-*`, `/dev/disk/by-uuid/*`)
and hands the block device's number to the kernel with the mount (`LxNs0Fuse::blk`); the
kernel's mountinfo and `stat` show it (`Ns0Mount::blk_dev`), else the number the source's name
gives (`fuse.rs`'s `fuseblk_dev`: `/dev/sdXN`, `/dev/dm-N`, `/dev/mapper/NAME`). Mounts in other
namespaces (the kernel's tables; vfs-server's tables take no FUSE mount) go by the name only.

## Limits

- Volume keys in the kernel keyring (`:32:logon:...` in a crypt table, what cryptsetup does
  for LUKS2) are refused with a message, so LUKS2 needs `cryptsetup --disable-keyring`; udisks2's
  LUKS2 unlock is expected to fail for now (not tested). BitLocker and plain mode are tested;
  LUKS1 uses the same targets but was not tested.
- The partially encrypted ("encrypt on write") BitLocker state is refused by cryptsetup, as on
  Linux; Windows must finish encrypting first. Startup-key (.BEK) and smart-card protectors
  work only with cryptsetup on the command line (as on Linux).
- AES is software (bitsliced): ~20 MB/s per CPU for XTS/CBC, ~10 MB/s for Elephant in the
  VM (`check.sh` reads 100 MB in 5 s, Elephant in 9-10 s). AES-NI through inline assembly would
  be several times faster (the kernel saves the FPU state at traps).
- Discards (TRIM) are not passed through.
- A device's UUID may not hold `/` (Linux takes one and udev escapes it in
  `/dev/disk/by-id/dm-uuid-*`; cryptsetup and LVM never use one). A command naming a device
  by more than one of UUID, name and number is `ENXIO`, as Linux.
- A request on a suspended device waits; only `SIGKILL` ends the wait (`EINTR`), as Linux's
  killable wait. A deferred remove that a holding table blocked happens when that table goes.
  `BLKPG` does not delete or resize a partition a mapping reads (`EBUSY`); `BLKRRPART` is not
  checked.
- The kernel's AES is always the software one: `--cfg aes_force_soft` comes from
  `.cargo/config.toml`, and a build with `RUSTFLAGS` or `build.rustflags` (which replace it)
  stops with a `compile_error!` unless they add it.

## NUC (needs a person)

Ask whether the user has a real BitLocker To Go stick or a Windows disk with BitLocker; the
images are cryptsetup's (Windows 7/10/11 made), not the user's. With a stick, over SSH
(`hydra-lab@NUC`), after installing the build:

1. *Person*: plug the BitLocker stick into the NUC.
2. `lsblk -o NAME,FSTYPE,LABEL` shows the partition as `BitLocker`;
   `udisksctl info -b /dev/sdX1 | grep -E 'IdType|Encrypted'` shows `IdType: BitLocker` and the
   `Encrypted` interface.
3. Screenshot (hydra-shot) of Dolphin: the stick under Removable Devices.
4. *Person*: click it in Dolphin, type the password (or the 48-digit recovery key); the
   files show. Or over SSH: `udisksctl unlock -b /dev/sdX1` then `udisksctl mount -b
   /dev/dm-0` (the password typed by the person, or the lab account with
   `--key-file`); `ls /run/media/<user>/<label>`; `cat /sys/block/dm-0/dm/uuid` begins
   `CRYPT-BITLK-`.
5. Write a file, `sync`, *person*: Safely Remove in Dolphin; `ls /dev/mapper` has no mapping;
   the file opens in Windows afterwards (*person*, on a Windows PC).
6. Speed: `dd if=/dev/dm-0 of=/dev/null bs=1M count=200` (a real NUC with USB 3: expect it to
   be limited by the software AES, ~20-40 MB/s).
