#!/bin/bash
# Group FW (wave 13): builds tests/freebsd/fbsdwine.c (the suite's FreeBSD Wine-support test,
# run by fbsdrun) with clang's FreeBSD target in Group 11's build root, into esp/bin/fbsdwine.elf:
#   wsl -d Ubuntu-20.04 -u root -e bash /mnt/e/os-NN/tools/personality/build-fbsdwine.sh
set -euo pipefail
R=${R:-/opt/g11root}
V=${V:-15.1}
HERE=$(cd "$(dirname "$0")" && pwd)
TREE=$(cd "$HERE/../.." && pwd)
SYS=/opt/g11work/freebsd-$V/root
bash "$HERE/g11root.sh" mount
mkdir -p "$R/g11/sysroot" "$R/g11/fw"
mountpoint -q "$R/g11/sysroot" || mount --bind -o ro "$SYS" "$R/g11/sysroot"
cp "$TREE/tests/freebsd/fbsdwine.c" "$R/g11/fw/"
chroot "$R" /usr/bin/env -i PATH=/usr/bin:/bin bash -euc "
  cd /g11/fw
  clang-15 --target=x86_64-unknown-freebsd$V --sysroot=/g11/sysroot -fuse-ld=lld -O1 -Wall -Wno-unused -o fbsdwine fbsdwine.c
  readelf -h fbsdwine | grep -E 'OS/ABI|Type:'"
mkdir -p "$TREE/esp/bin"
cp "$R/g11/fw/fbsdwine" "$TREE/esp/bin/fbsdwine.elf"
echo FBSDWINE-BUILD-OK
