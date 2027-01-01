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

## LUKS, AES-NI and discards (wave 31, group 31-S)

**LUKS.** cryptsetup opens LUKS1 as BitLocker: the volume key in hex in the crypt table.
For LUKS2 it adds the volume key to its thread keyring as a `logon` key
(`cryptsetup:<uuid>-d0`) and names it in the table (`:64:logon:cryptsetup:<uuid>-d0`), since
the kernel reports crypt target 1.27 and the keyring calls are lx-sec's. The kernel now takes
such keys: `table.rs` parses `:<size>:logon|user:<desc>` (Linux's rules: `logon` needs a
`prefix:`, `encrypted` and `trusted` are refused), `build_table` asks lx-sec for the payload
with the loading task's credentials and keyrings (`lx::sec::kernel_key`, `MSG_LX_KEY_PAYLOAD`),
so a key the caller cannot find or has revoked is `ENOKEY` and a size that differs is `EINVAL`.
The status line shows the keyring name, as on Linux. Before this, udisks2's LUKS2 unlock
failed. The kernel's block probe also knows LUKS now (`fsprobe.rs`: `TYPE=crypto_LUKS`,
`USAGE=crypto`, version, UUID, LUKS2 label). Without it udisks2 said "not an encrypted device"
and Dolphin offered nothing.

Key hygiene: lx-sec wipes payloads when a key goes (`Payload`), the copied-in `add_key`/update
argument page, the window's request/payload copies, and the old half of its kept-state. A
thread keyring goes within about a second of its thread's end (lx-sec asks the kernel
whether each thread-keyring owner still lives). Before, it went only with the process. cryptsetup 2.8.4 leaves the LUKS2
volume key in the activating thread's keyring, and udisksd's worker threads live on after a
lock, so on Linux the key stays there until that thread ends. Hydra goes further: when a crypt
device is removed and no other table names the same key (a cloned LUKS header has the same
UUID), the `cryptsetup:...` logon keys of that name owned by the remover's user are
invalidated (`MSG_LX_KEY_DROP`). Thread keyrings lx-sec kept across its own restart are
dropped when their thread is gone. Nothing is logged.

Tested in a VM (`tools/luks/luks-test.sh`, cryptsetup 2.8.4): LUKS2 with Argon2id (the
default; cryptsetup benchmarks it to ~100-200 MiB of memory in the VM, 1 s iteration time),
LUKS2 with PBKDF2, LUKS1 XTS and LUKS1 CBC-ESSIV; each volume was formatted, opened, given a
file system, written, closed, opened read-only and compared; a wrong passphrase was refused;
udisksctl unlock/mount/unmount/lock of the LUKS2 volume passed, and no key was left in the
keyring afterwards. The desktop test is `tools/luks/luks-kde-test.sh` (Dolphin, as
`kde-test.sh`). It has not passed yet: its prep step worked (LUKS2 stick, LUKS1
partition), but during wave 31, with other VMs sharing the host, the desktop had not drawn
by the time the test clicked (black or bare wallpaper screens), so Dolphin was never
reached. The unlock from Dolphin is a step for a person on the NUC. cryptsetup picks 4096-byte encryption sectors for LUKS2 here. FAT
(fusefatfs, ChaN's FatFs built for 512-byte sectors) does not mount on those ("Fuse init
error"); NTFS and exFAT do. LUKS2 volumes made with `--sector-size 512`, and all LUKS1
volumes, take FAT.

**AES-NI.** `dm/aesni.rs`: AESENC/AESDEC/AESKEYGENASSIST/AESIMC in inline assembly when
CPUID.1:ECX bit 25 says so (boot word `aesni=off` forces the software AES). It provides XTS
(4 blocks at a time, the tweak doubled in SSE2), CBC decrypt (4 at a time) and encrypt, and
single blocks for ESSIV and Elephant. The kernel is built soft-float, so the assembly names
xmm registers only in its template and clears xmm0-15 at the end. That is safe because every
trap and interrupt saves the whole FPU state, the syscall entry saves the user's, the
scheduler swaps it per task, and no assembly block waits or makes IPC. The kernel log says
`[dm] crypt: AES-NI` (or `software AES (no AES-NI)`) at the first crypt table. Checked
against FIPS-197 appendices B/C and IEEE 1619 vectors, and against the software AES for
every dm-crypt cipher (`tests/host-w31-s`).

Speed in the VM (KVM `-cpu host`, 2 CPUs, 120 MiB dd with O_DIRECT; "cipher only" is a crypt
table over a zero target, so no disk is involved):

| cipher | software AES (`-cpu host,-aes`) read / write | AES-NI read / write |
|---|---|---|
| aes-xts-plain64, 512-bit key, 4096-byte sectors | 21 / 20 MB/s | 317-1100 / 695-1200 MB/s |
| aes-xts-plain64, 512-byte sectors | 16 / 20 MB/s | 874-1200 / 796-1100 MB/s |
| aes-cbc-essiv:sha256, 256-bit key | 12 / 4.1 MB/s | 786-1200 / 366-440 MB/s |
| aes-cbc-elephant (BitLocker, old) | 9.5 / 6.9 MB/s | 36-186 / 26-126 MB/s |

(The ranges come from two runs while other groups' VMs shared the host. CBC encryption is
serial by design, one block after another. Elephant's diffusers are plain Rust and stay the
limit; they were rewritten without a modulo in the inner loops, ~3.5x on the host. The host
benchmark `cargo test --release -- --ignored speed` in `tests/host-w31-s`, kernel's software
AES vs AES-NI: XTS 66 vs 2113 MB/s, CBC-ESSIV decrypt 71 vs 2358 MB/s.)

Through the virtual AHCI disk (~140-150 MB/s raw), XTS reaches the disk's speed with AES-NI.

**Discards (TRIM).** New block request `MSG_BLOCK_DISCARD` (count 0 asks for the limit). The
AHCI driver sends ATA DATA SET MANAGEMENT/TRIM (IDENTIFY word 169 bit 0, LBA48) and the USB
driver sends SCSI UNMAP (SPC-3+, READ CAPACITY 16 LBPME, VPD B2 LBPU, B0 limits). The kernel
(`fs/blockdev.rs`) probes each disk at scan (`[disks] ... discards`, `[ahci-driver] ... TRIM`,
`[usb-driver] ... UNMAP`), refuses the pool's blocks, and discards only whole 4 KiB blocks.
`BLKDISCARD` works on disks and partitions; it is `EOPNOTSUPP` without TRIM (non-removable
disks used to get zeros written). `queue/discard_*` in sysfs and `lsblk -D` show the
limits. The device mapper passes discards as Linux does: only when every target takes them,
and crypt only with `allow_discards` (`cryptsetup open --allow-discards`, or
`--persistent` in the LUKS2 header). The default stays off, as on Linux (discards show which
blocks are free). Tested with blkdiscard on a QEMU disk with `discard=unmap`: the range
becomes a hole in the image and reads zeros, through dm-crypt only with allow_discards, and on
a USB stick (UNMAP). **No fstrim:** every block-device file system here is FUSE
(fusefatfs, ntfs-3g, exfat-fuse), and vfs-server sends no FUSE_IOCTL, so FITRIM does not
arrive. NVMe (Dataset Management) and the IDE driver have no discards yet.

## Limits

- (w31-s) LUKS1 and LUKS2 work, with keyring keys (see above). `luksSuspend`/`luksResume`
  (`DM_TARGET_MSG` `key wipe`/`key set`) are still `EINVAL`. LUKS2 with 4096-byte sectors
  cannot hold FAT (fusefatfs); LUKS2's second header is not probed when the first is damaged.
- The partially encrypted ("encrypt on write") BitLocker state is refused by cryptsetup, as on
  Linux; Windows must finish encrypting first. Startup-key (.BEK) and smart-card protectors
  work only with cryptsetup on the command line (as on Linux).
- (w31-s) AES-NI when the CPU has it; without it AES is software (bitsliced): ~20 MB/s per
  CPU for XTS/CBC, ~10 MB/s for Elephant in the VM.
- (w31-s) Discards pass through dm-crypt only with `allow_discards`; there is no fstrim (no
  FUSE_IOCTL/FITRIM to the FUSE file systems), no NVMe or IDE discards.
- A device's UUID may not hold `/` (Linux takes one and udev escapes it in
  `/dev/disk/by-id/dm-uuid-*`; cryptsetup and LVM never use one). A command naming a device
  by more than one of UUID, name and number is `ENXIO`, as Linux.
- A request on a suspended device waits; only `SIGKILL` ends the wait (`EINTR`), as Linux's
  killable wait. A deferred remove that a holding table blocked happens when that table goes.
  `BLKPG` does not delete or resize a partition a mapping reads (`EBUSY`); `BLKRRPART` is not
  checked.
- The `aes` crate (the kernel's AES without AES-NI, w31-s) is always its soft backend:
  `--cfg aes_force_soft` comes from `.cargo/config.toml`, and a build with `RUSTFLAGS` or `build.rustflags` (which replace it)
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
6. Speed: `dd if=/dev/dm-0 of=/dev/null bs=1M count=200 iflag=direct` (w31-s: the NUC's
   i5-4250U has AES-NI, the kernel log says `[dm] crypt: AES-NI`; expect the stick's speed
   for XTS, Elephant still ~40-100 MB/s; before wave 31 ~20 MB/s).
7. (w31-s) LUKS: a LUKS2 stick made on the lab side (`cryptsetup luksFormat --type luks2
   --sector-size 512 /dev/sdX1`, FAT or exFAT inside); *person*: click it in Dolphin, type the
   password; `dmsetup table` shows `:64:logon:cryptsetup:...`; Safely Remove; `grep -c
   cryptsetup: /proc/keys` is 0.
