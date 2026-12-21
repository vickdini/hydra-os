#!/bin/bash
# speed-check.sh [--force] DEV EXPECT [MIB]: USB stick speed inside Hydra's Ubuntu root, as root (wave 23,
# group 23-U). Guest side of tools/usbdrives/usb-speed-test.sh; also runs on the NUC over
# SSH. It ERASES the stick DEV (/dev/sdX; or "-": the USB disk whose serial is EXPECT).
# EXPECT is the stick's serial or its size in bytes, as `lsblk -dbo NAME,TRAN,SIZE,SERIAL`
# shows them: the stick must match it (review 1: this never picks a disk by itself).
# It refuses a disk that is not on USB, has anything mounted or used as swap, has an EFI
# system partition, a Hydra or ZFS label, or starts with the Hydra pool's label (the live or
# boot stick). Review 2: it also refuses, unless --force is given, a disk where blkid finds
# any file system, RAID/LVM member or other known signature (on the disk or a partition), or
# where a BitLocker volume's "-FVE-FS-" signature is found, other than the FAT32/exFAT
# file systems this script makes itself (labels SPEEDFAT, SPEEDEXF): data on the stick.
# Measures, one "SPEED <what> <seconds> <MB/s>" line each:
#   dd 200 MiB to the raw disk with oflag=direct, and buffered with conv=fsync; read back with
#   iflag=direct; mkfs.fat -F32 -v -I of a partition over the whole stick (GParted's command);
#   a MIB (default 200) file copied onto the mounted FAT32 file system (cp + umount, the
#   umount waiting for the FUSE daemon's last writes), read back after a fresh mount and
#   compared; the same on exFAT (mkfs.exfat, if installed).
# The kernel log has a "[blockdev] sdX...: closed after writing" line per writer with its
# disk request counts (dmesg, or the serial log in a VM).
set -u
FORCE=0
[ "${1:-}" = --force ] && { FORCE=1; shift; }
DEV=${1:-}
EXPECT=${2:-}
MIB=${3:-200}
no() { echo "SPEED-CHECK no: $*"; exit 2; }
[ -n "$DEV" ] && [ -n "$EXPECT" ] || no "usage: speed-check.sh [--force] DEV|- SERIAL|SIZE [MIB] (lsblk -dbo NAME,TRAN,SIZE,SERIAL)"
if [ "$DEV" = - ]; then
    DEV=$(lsblk -dnpo NAME,TRAN,SERIAL | awk -v s="$EXPECT" '$2=="usb" && $3==s {print $1}')
    [ "$(echo "$DEV" | grep -c .)" = 1 ] || no "not exactly one USB disk with serial $EXPECT"
fi
[ -b "$DEV" ] || no "$DEV is not a block device"
[ "$(lsblk -dno TYPE "$DEV")" = disk ] || no "$DEV is not a whole disk"
[ "$(lsblk -dno TRAN "$DEV")" = usb ] || no "$DEV is not a USB disk"
SER=$(lsblk -dno SERIAL "$DEV" | tr -d ' '); SIZE=$(lsblk -dbno SIZE "$DEV" | tr -d ' ')
[ "$EXPECT" = "$SER" ] || [ "$EXPECT" = "$SIZE" ] || no "$DEV is serial '$SER', $SIZE bytes: not $EXPECT"
[ -z "$(lsblk -nro MOUNTPOINT "$DEV" | grep .)" ] || no "$DEV has something mounted: $(lsblk -nro NAME,MOUNTPOINT "$DEV" | awk '$2!=""' | tr '\n' ' ')"
for n in $(lsblk -nrpo NAME "$DEV"); do
    grep -q "^$n " /proc/swaps && no "$n is used as swap"
    grep -q "^$n " /proc/self/mounts && no "$n is mounted"
    pt=$(lsblk -dno PARTTYPE "$n" 2>/dev/null | tr 'A-Z' 'a-z')
    [ "$pt" = c12a7328-f81f-11d2-ba4b-00a0c93ec93b ] || [ "$pt" = 0xef ] && no "$n is an EFI system partition"
    lsblk -dno LABEL,PARTLABEL,FSTYPE "$n" | grep -qiE 'hydra|zfs' && no "$n has a Hydra or ZFS label: $(lsblk -dno LABEL,PARTLABEL,FSTYPE "$n" | tr -s ' ')"
    [ "$(head -c 8 "$n" 2>/dev/null)" = HYDRAZF2 ] && no "$n starts with the Hydra pool's label"
    # (review 2: data on it; the file systems of an earlier run of this script are not data)
    if [ $FORCE = 0 ]; then
        what=$(blkid -p -o export "$n" 2>/dev/null | grep -E '^(TYPE|LABEL)=' | tr '\n' ' ')
        case "$what" in
            "" | "TYPE=vfat LABEL=SPEEDFAT " | "LABEL=SPEEDFAT TYPE=vfat " | "TYPE=exfat LABEL=SPEEDEXF " | "LABEL=SPEEDEXF TYPE=exfat ") ;;
            *) no "$n holds data ($what): give --force to erase it all the same" ;;
        esac
        [ "$(dd if="$n" bs=1 skip=3 count=8 status=none 2>/dev/null | tr -d '\0')" = -FVE-FS- ] && no "$n is a BitLocker volume: give --force to erase it all the same"
    fi
done
P1=${DEV}1
M=/run/speedcheck
now() { date +%s.%N; }
# report WHAT START BYTES
report() {
    awk -v a="$(now)" -v b="$2" -v n="$3" -v w="$1" 'BEGIN { t = a - b; printf "SPEED %-24s %8.2f s %8.2f MB/s\n", w, t, n / 1000000 / t }'
}
echo "SPEED-CHECK device $DEV $(lsblk -dn -o SIZE,MODEL "$DEV" | tr -s ' ')"
B=$((200 * 1048576))

# Raw disk
t=$(now); dd if=/dev/zero of="$DEV" bs=1M count=200 oflag=direct status=none; report "dd-write-direct" "$t" $B
t=$(now); dd if=/dev/zero of="$DEV" bs=1M count=200 conv=fsync status=none; report "dd-write-fsync" "$t" $B
t=$(now); dd if="$DEV" of=/dev/null bs=1M count=200 iflag=direct status=none; report "dd-read-direct" "$t" $B
t=$(now); dd if="$DEV" of=/dev/null bs=1M count=200 status=none; report "dd-read" "$t" $B
# small writes as mkfs does them: 4096 single sectors, then fsync
t=$(now); dd if=/dev/zero of="$DEV" bs=512 count=4096 conv=fsync status=none; report "dd-write-512" "$t" $((4096 * 512))

# Partition and FAT32 (GParted: mkfs.fat -F32 -v -I /dev/sdX1)
echo 'label: dos
start=2048, type=c' | sfdisk -q "$DEV" || { echo "SPEED-CHECK sfdisk failed"; exit 1; }
for i in $(seq 1 50); do [ -b "$P1" ] && break; sleep 0.2; done
t=$(now); mkfs.fat -F32 -v -I -n SPEEDFAT "$P1" > /tmp/speedcheck-mkfs.txt 2>&1; rc=$?
report "mkfs.fat-F32 (rc=$rc)" "$t" 0
grep -aE 'FAT size|cluster|sectors' /tmp/speedcheck-mkfs.txt | head -4 | sed 's/^/SPEED-INFO /'
fsck.fat -n "$P1" > /tmp/speedcheck-fsck.txt 2>&1 && echo "SPEED-INFO fsck.fat clean" || { echo "SPEED-INFO fsck.fat FAILED"; cat /tmp/speedcheck-fsck.txt | head -5; }

SRC=/var/tmp/speedcheck.src
[ -s $SRC ] && [ "$(stat -c %s $SRC)" = $((MIB * 1048576)) ] || head -c $((MIB * 1048576)) /dev/urandom > $SRC
SUM=$(md5sum < $SRC)
copy_test() {   # copy_test NAME TYPE
    mkdir -p $M
    mount -t "$2" "$P1" $M || { echo "SPEED-CHECK mount $2 failed"; return; }
    t=$(now); cp $SRC $M/big.bin && umount $M; report "$1-write" "$t" $((MIB * 1048576))
    mount -t "$2" "$P1" $M || { echo "SPEED-CHECK mount $2 failed"; return; }
    t=$(now); S2=$(md5sum < $M/big.bin); report "$1-read" "$t" $((MIB * 1048576))
    [ "$S2" = "$SUM" ] && echo "SPEED-INFO $1 compare equal" || echo "SPEED-INFO $1 compare DIFFERENT"
    umount $M
}
copy_test fat32 vfat
if command -v mkfs.exfat >/dev/null; then
    t=$(now); mkfs.exfat -L SPEEDEXF "$P1" > /dev/null 2>&1; report "mkfs.exfat (rc=$?)" "$t" 0
    copy_test exfat exfat
else
    echo "SPEED-INFO no mkfs.exfat"
fi
echo "SPEED-CHECK done"
