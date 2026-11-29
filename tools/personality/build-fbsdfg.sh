#!/bin/bash
# Builds Group FG's FreeBSD test programs (wave 13) into this tree's esp/bin:
#   tests/freebsd/fbsdshm.c -> esp/bin/fbsdshm.elf (run by fbsdrun inside /freebsd)
#   tests/freebsd/fgqt.cpp  -> scratch/fgstage/fgqt (the Qt 6 test program; needs qt6-base's
#     headers and libraries: QT=<a directory where qt6-base's .pkg was unpacked>, default
#     /opt/u2604/tmp/os84qt/qt; skipped when missing. Not in esp/bin: it needs the packages.)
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
QT=${QT:-/opt/u2604/tmp/os84qt/qt}
if [ -d "$QT/usr/local/include/qt6" ]; then
  mkdir -p "$R/g11/qt-fg"
  mountpoint -q "$R/g11/qt-fg" || mount --bind -o ro "$QT" "$R/g11/qt-fg"
  chroot "$R" /usr/bin/env -i PATH=/usr/bin:/bin bash -euc "
    cd /g11/out-fg
    Q=/g11/qt-fg/usr/local
    nice -n 19 clang++-15 $T --sysroot=/g11/sysroot -fuse-ld=lld -O2 -std=c++17 -stdlib=libc++ \
      -isystem /g11/sysroot/usr/include/c++/v1 -fPIC -Wall -Wno-unused -I\$Q/include/qt6 -I\$Q/include \
      -L\$Q/lib/qt6 -Wl,-rpath,/usr/local/lib/qt6 -Wl,--allow-shlib-undefined \
      -o fgqt /g11/src-fg/fgqt.cpp -lQt6OpenGL -lQt6Widgets -lQt6Gui -lQt6Core
  "
  umount "$R/g11/qt-fg"
  mkdir -p "$TREE/scratch/fgstage"
  cp "$OUT/fgqt" "$TREE/scratch/fgstage/fgqt"
  file "$TREE/scratch/fgstage/fgqt"
fi
umount "$R/g11/src-fg"
cp "$OUT/fbsdshm" "$TREE/esp/bin/fbsdshm.elf"
file "$TREE/esp/bin/fbsdshm.elf"
