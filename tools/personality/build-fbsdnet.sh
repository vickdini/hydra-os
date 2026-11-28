#!/bin/bash
# Builds Group FN's FreeBSD test programs (wave 12) into this tree's esp/bin:
#   fbsdnet.c -> esp/bin/fbsdnetp.elf, fbsdkq.c -> esp/bin/fbsdkq.elf
# with clang-15's FreeBSD target in Group 11's build root (/opt/g11root), against the
# extracted base.txz (read-only). Own mount points (src-fn, out-fn), so a build of another
# tree at the same time does not clash.
#   wsl -d Ubuntu-20.04 -u root -e bash /mnt/e/os-NN/tools/personality/build-fbsdnet.sh
set -euo pipefail
R=${R:-/opt/g11root}
V=${V:-15.1}
HERE=$(cd "$(dirname "$0")" && pwd)
TREE=$(cd "$HERE/../.." && pwd)
SYS=/opt/g11work/freebsd-$V/root
OUT=/tmp/fbsd-fn-out
bash "$HERE/g11root.sh" mount
for d in sysroot src-fn out-fn; do mkdir -p "$R/g11/$d"; done
mountpoint -q "$R/g11/sysroot" || mount --bind -o ro "$SYS" "$R/g11/sysroot"
umount "$R/g11/src-fn" 2>/dev/null || true
mount --bind -o ro "$TREE/tests/freebsd" "$R/g11/src-fn"
mkdir -p "$OUT"
mountpoint -q "$R/g11/out-fn" || mount --bind "$OUT" "$R/g11/out-fn"
T="--target=x86_64-unknown-freebsd$V"
chroot "$R" /usr/bin/env -i PATH=/usr/bin:/bin bash -euc "
  cd /g11/out-fn
  CC='nice -n 19 clang-15 $T --sysroot=/g11/sysroot -fuse-ld=lld -O1 -Wall -Wno-unused'
  for p in fbsdnet fbsdkq; do \$CC -o \$p /g11/src-fn/\$p.c; done
"
umount "$R/g11/src-fn"
cp "$OUT/fbsdnet" "$TREE/esp/bin/fbsdnetp.elf"  # (fbsdnet.elf is the Linux runner, tests/linux/fbsdnet_test.c)
cp "$OUT/fbsdkq" "$TREE/esp/bin/fbsdkq.elf"
ls -la "$TREE"/esp/bin/fbsd{netp,kq}.elf 2>/dev/null
