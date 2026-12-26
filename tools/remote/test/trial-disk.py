#!/usr/bin/env python3
"""A QEMU test disk for trial boots (wave 16, group 16-R), laid out like an installed system.

    trial-disk.py POOL DISK KERNEL.efi BINDIR [ESP_MIB] [--all-bin]

Makes DISK, a new qcow2 file (no backing file), with the layout tools/build-image/hydra-install
gives a disk: a GPT with partition 1, an EFI partition of ESP_MIB (512, as installed: 4 KiB
clusters) MiB at 1 MiB
(\\EFI\\BOOT\\BOOTX64.EFI and \\EFI\\hydra\\hydra.efi = KERNEL.efi, \\bin = BINDIR's files, \\logs
= 4 boot log files) and partition 2, the Hydra pool, a copy of POOL (a whole-disk pool image,
only read; only its allocated data is copied, through a raw view at the partition's offset).
The firmware then boots Hydra from the disk through boot entries, and Hydra finds its pool
on the boot disk. Run inside the QEMU root (qemu-img, qemu-io, mkfs.vfat, mtools).
"""
import os, struct, subprocess, sys, uuid, zlib

SECTOR = 512
POOL_TYPE = uuid.UUID("7685A0B8-DF41-47EB-AF4F-02CE6FB01879")
ESP_TYPE = uuid.UUID("C12A7328-F81F-11D2-BA4B-00A0C93EC93B")
LOG_FILE = 2162688
ENTRIES = 4


def entry(type_guid, uniq, first, last, name):
    e = type_guid.bytes_le + uniq.bytes_le + struct.pack("<QQQ", first, last, 0)
    return e + name.encode("utf-16-le").ljust(72, b"\0")


def header(my, alt, first_usable, last_usable, disk_guid, entries_lba, entries_crc):
    h = bytearray(b"EFI PART" + struct.pack("<IIIIQQQQ", 0x00010000, 92, 0, 0, my, alt, first_usable, last_usable)
                  + disk_guid.bytes_le + struct.pack("<QIII", entries_lba, ENTRIES, 128, entries_crc))
    struct.pack_into("<I", h, 16, zlib.crc32(bytes(h)) & 0xFFFFFFFF)
    return bytes(h).ljust(SECTOR, b"\0")


def run(*a):
    subprocess.run(a, check=True)


def main():
    # w28-u: --all-bin: every file of BINDIR (FILES.TXT and the .so files too), as an installed
    # system's \\bin has them
    args = [a for a in sys.argv[1:] if a != "--all-bin"]
    all_bin = len(args) != len(sys.argv) - 1
    pool, disk, kernel, bindir = args[0:4]
    esp_mib = int(args[4]) if len(args) > 4 else 512
    work = os.path.dirname(os.path.abspath(disk))
    import json
    out = subprocess.run(["qemu-img", "info", "--output=json", pool], check=True, capture_output=True, text=True).stdout
    info = json.loads(out)
    pool_bytes = info["virtual-size"]
    assert pool_bytes % (1 << 20) == 0
    esp_first = 2048
    esp_lbas = esp_mib * 2048
    pool_first = esp_first + esp_lbas
    pool_lbas = pool_bytes // SECTOR
    total_lbas = pool_first + pool_lbas + 2048
    last = total_lbas - 1
    if os.path.exists(disk):
        os.remove(disk)
    run("qemu-img", "create", "-q", "-f", "qcow2", disk, str(total_lbas * SECTOR))
    # The EFI partition
    esp = os.path.join(work, "trial-esp.img")
    if os.path.exists(esp):
        os.remove(esp)
    run("mkfs.vfat", "-F", "32", "-n", "HYDRA-EFI", "-C", esp, str(esp_mib * 1024))
    env = dict(os.environ, MTOOLS_SKIP_CHECK="1")
    for d in ("::/EFI", "::/EFI/BOOT", "::/EFI/hydra", "::/bin", "::/logs"):
        subprocess.run(["mmd", "-i", esp, d], check=True, env=env)
    subprocess.run(["mcopy", "-i", esp, kernel, "::/EFI/BOOT/BOOTX64.EFI"], check=True, env=env)
    subprocess.run(["mcopy", "-i", esp, kernel, "::/EFI/hydra/hydra.efi"], check=True, env=env)
    files = [os.path.join(bindir, f) for f in sorted(os.listdir(bindir))
             if (f.endswith(".elf") or (all_bin and os.path.isfile(os.path.join(bindir, f))))]
    if files:
        subprocess.run(["mcopy", "-i", esp] + files + ["::/bin/"], check=True, env=env)
    fill = os.path.join(work, "trial-logfill.txt")
    with open(fill, "wb") as f:
        f.write(b"\r\n" * (LOG_FILE // 2))
    for n in range(1, 5):
        subprocess.run(["mcopy", "-i", esp, fill, "::/logs/boot%03d.txt" % n], check=True, env=env)
    os.remove(fill)
    # The partition tables
    disk_guid = uuid.uuid4()
    ents = (entry(ESP_TYPE, uuid.uuid4(), esp_first, esp_first + esp_lbas - 1, "EFI system partition")
            + entry(POOL_TYPE, uuid.uuid4(), pool_first, pool_first + pool_lbas - 1, "Hydra")
            + b"\0" * (128 * (ENTRIES - 2)))
    crc = zlib.crc32(ents) & 0xFFFFFFFF
    pmbr = bytearray(SECTOR)
    pmbr[446:462] = struct.pack("<BBBBBBBBII", 0, 0, 2, 0, 0xEE, 0xFF, 0xFF, 0xFF, 1, min(last, 0xFFFFFFFF))
    pmbr[510:512] = b"\x55\xaa"
    primary = bytes(pmbr) + header(1, last, 34, last - 33, disk_guid, 2, crc) + ents
    backup = ents + header(last, 1, 34, last - 33, disk_guid, last - 1, crc)
    head = os.path.join(work, "trial-gpt-head.bin")
    tail = os.path.join(work, "trial-gpt-tail.bin")
    open(head, "wb").write(primary)
    open(tail, "wb").write(backup)
    for src, off, n in ((head, 0, len(primary)), (tail, (last - 1) * SECTOR, len(backup)), (esp, esp_first * SECTOR, esp_lbas * SECTOR)):
        run("qemu-io", "-f", "qcow2", "-c", "write -q -s %s %d %d" % (src, off, n), disk)
    for f in (head, tail, esp):
        os.remove(f)
    # The pool, allocated data only, into partition 2
    target = "driver=raw,offset=%d,size=%d,file.driver=qcow2,file.file.driver=file,file.file.filename=%s" % (
        pool_first * SECTOR, pool_bytes, disk)
    run("qemu-img", "convert", "-n", "-S", "64k", "-f", info["format"], pool, "--target-image-opts", target)
    print("trial disk %s: EFI partition 1 at LBA %d (%d MiB), pool partition 2 at LBA %d (copy of %s), %d LBAs"
          % (disk, esp_first, esp_mib, pool_first, pool, total_lbas))


if __name__ == "__main__":
    main()
