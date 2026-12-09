#!/bin/bash
# wave15 GD: the diagnostics tools on Hydra (run as root in the Ubuntu chroot of a test
# overlay; installs the packages first). Usage: d1tools.sh DISK [SECOND_DISK]
D=${1:-/dev/sda}; D2=${2:-/dev/sdb}
export DEBIAN_FRONTEND=noninteractive
if ! command -v smartctl >/dev/null; then
  timeout 600 apt-get update -qq >/tmp/apt.log 2>&1
  timeout 900 apt-get install -y -qq --no-install-recommends smartmontools hdparm dmidecode pciutils usbutils inxi lshw hwinfo parted gdisk testdisk >>/tmp/apt.log 2>&1
  echo "== apt rc=$?"; tail -3 /tmp/apt.log
fi
run() { echo "=== $*"; timeout 180 "$@" 2>&1 | head -${N:-120}; echo "=== rc=${PIPESTATUS[0]} ($1)"; }
N=200 run smartctl -a $D
run smartctl -H $D2
run smartctl -i -A $D2
run hdparm -I $D
run hdparm -i $D
N=200 run dmidecode
run dmidecode -t system
N=200 run lspci -vv
run lspci -k
run lsusb
run lsusb -t
N=200 run inxi -F -c 0
N=80 run lshw -short
N=60 run hwinfo --short
run parted -s -l
run gdisk -l $D2
run testdisk /list
N=40 run cat /proc/cpuinfo
# partitioning the blank second disk: the new partition shows (BLKRRPART / BLKPG)
run sgdisk -o -n 1:2048:+100M -t 1:8300 -n 2:0:+50M $D2
run blockdev --rereadpt $D2
run sh -c "ls -l ${D2}1 ${D2}2; grep ${D2#/dev/} /proc/partitions; lsblk $D2"
run gdisk -l $D2
# the pool disk: writing back its own bytes and re-reading its table must be refused
dd if=$D of=/tmp/blk bs=512 count=1 skip=4096 2>/dev/null
run dd if=/tmp/blk of=$D bs=512 count=1 seek=4096 conv=notrunc,fsync
run blockdev --rereadpt $D
echo "D1TOOLS DONE"
