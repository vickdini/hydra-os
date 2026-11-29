#!/bin/bash
# Builds Group FG's FreeBSD test programs (wave 13) into this tree's esp/bin:
#   tests/freebsd/fbsdshm.c -> esp/bin/fbsdshm.elf (run by fbsdrun inside /freebsd)
# with clang-15's FreeBSD target in Group 11's build root (/opt/g11root), against the
# extracted base (read-only). Own mount points (src-fg, out-fg).
#   wsl -d Ubuntu-20.04 -u root -e bash /mnt/e/os-NN/tools/personality/build-fbsdfg.sh
set -euo pipefail
R=${R:-/opt/g11root}
V=${V:-15.1}
HERE=$(cd "$(dirname "$0")" && pwd)
TREE=$(cd "$HERE/../.." && pwd)
SYS=/opt/g11work/freebsd-$V/root
OUT=/tmp/fbsd-fg-out
bash "$HERE/g11root.sh" mount
for d in sysroot src-fg out-fg; do mkdir -p "$R/g11/$d"; done
mountpoint -q "$R/g11/sysroot" || mount --bind -o ro "$SYS" "$R/g11/sysroot"
umount "$R/g11/src-fg" 2>/dev/null || true
mount --bind -o ro "$TREE/tests/freebsd" "$R/g11/src-fg"
mkdir -p "$OUT"
mountpoint -q "$R/g11/out-fg" || mount --bind "$OUT" "$R/g11/out-fg"
T="--target=x86_64-unknown-freebsd$V"
chroot "$R" /usr/bin/env -i PATH=/usr/bin:/bin bash -euc "
  cd /g11/out-fg
  CC='nice -n 19 clang-15 $T --sysroot=/g11/sysroot -fuse-ld=lld -O1 -Wall -Wno-unused'
  for p in fbsdshm; do \$CC -o \$p /g11/src-fg/\$p.c; done
"
umount "$R/g11/src-fg"
cp "$OUT/fbsdshm" "$TREE/esp/bin/fbsdshm.elf"
file "$TREE/esp/bin/fbsdshm.elf"
