#!/bin/bash
# speed-check.sh [DEV] [MIB]: USB stick speed inside Hydra's Ubuntu root, as root (wave 23,
# group 23-U). Guest side of tools/usbdrives/usb-speed-test.sh; also runs on the NUC over
# SSH (sudo bash speed-check.sh /dev/sdX): it ERASES the stick DEV (default: the first USB
# disk lsblk shows).
# Measures, one "SPEED <what> <seconds> <MB/s>" line each:
#   dd 200 MiB to the raw disk with oflag=direct, and buffered with conv=fsync; read back with
#   iflag=direct; mkfs.fat -F32 -v -I of a partition over the whole stick (GParted's command);
#   a MIB (default 200) file copied onto the mounted FAT32 file system (cp + umount, the
#   umount waiting for the FUSE daemon's last writes), read back after a fresh mount and
#   compared; the same on exFAT (mkfs.exfat, if installed).
# The kernel log has a "[blockdev] sdX...: closed after writing" line per writer with its
# disk request counts (dmesg, or the serial log in a VM).
set -u
DEV=${1:-}
MIB=${2:-200}
if [ -z "$DEV" ]; then
    DEV=/dev/$(lsblk -dn -o NAME,TRAN | awk '$2=="usb"{print $1; exit}')
fi
[ -b "$DEV" ] || { echo "SPEED-CHECK no USB disk ($DEV)"; exit 2; }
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
