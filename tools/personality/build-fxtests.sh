#!/bin/bash
# Builds Group FX's FreeBSD test programs (wave 13: Capsicum, jails, VNET) into this tree's
# esp/bin: tests/freebsd/fx*.c -> esp/bin/fx*.elf (run by fbsdrun inside /freebsd), with
# clang-15's FreeBSD target in Group 11's build root (/opt/g11root), against the extracted
# base (read-only). Own mount points (src-fx, out-fx).
#   wsl -d Ubuntu-20.04 -u root -e bash /mnt/e/os-NN/tools/personality/build-fxtests.sh
set -euo pipefail
R=${R:-/opt/g11root}
V=${V:-15.1}
HERE=$(cd "$(dirname "$0")" && pwd)
TREE=$(cd "$HERE/../.." && pwd)
SYS=/opt/g11work/freebsd-$V/root
OUT=/tmp/fbsd-fx-out
bash "$HERE/g11root.sh" mount
for d in sysroot src-fx out-fx; do mkdir -p "$R/g11/$d"; done
mountpoint -q "$R/g11/sysroot" || mount --bind -o ro "$SYS" "$R/g11/sysroot"
umount "$R/g11/src-fx" 2>/dev/null || true
mount --bind -o ro "$TREE/tests/freebsd" "$R/g11/src-fx"
mkdir -p "$OUT"
mountpoint -q "$R/g11/out-fx" || mount --bind "$OUT" "$R/g11/out-fx"
T="--target=x86_64-unknown-freebsd$V"
PROGS=$(cd "$TREE/tests/freebsd" && ls fx*.c | sed 's/\.c$//' | tr '\n' ' ')
chroot "$R" /usr/bin/env -i PATH=/usr/bin:/bin bash -euc "
  cd /g11/out-fx
  CC='nice -n 19 clang-15 $T --sysroot=/g11/sysroot -fuse-ld=lld -O1 -Wall -Wno-unused'
  for p in $PROGS; do \$CC -o \$p /g11/src-fx/\$p.c -ljail -lutil; done
"
umount "$R/g11/src-fx"
for p in $PROGS; do cp "$OUT/$p" "$TREE/esp/bin/$p.elf"; file "$TREE/esp/bin/$p.elf"; done
