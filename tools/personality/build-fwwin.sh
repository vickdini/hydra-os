#!/bin/bash
# Group FW (wave 13): builds the Windows test programs (tests/windows/*.c) with mingw-w64 in
# the QEMU root (/opt/u2604 has i686-w64-mingw32-gcc and x86_64-w64-mingw32-gcc), 32-bit and
# 64-bit, into esp/bin/ (git-ignored; copied into the pool by the deploy scripts):
#   wsl -d Ubuntu-20.04 -u root -e bash /mnt/e/os-NN/tools/personality/build-fwwin.sh
set -euo pipefail
R=${R:-/opt/u2604}
TREE=$(cd "$(dirname "$0")/../.." && pwd)
W=$R/tmp/fwwin; rm -rf "$W"; mkdir -p "$W"
cp "$TREE"/tests/windows/*.c "$W"/
chroot "$R" /bin/bash -euc '
  cd /tmp/fwwin
  for p in fwhello fwgdi fwlink; do
    i686-w64-mingw32-gcc -O1 -Wall -Wno-unused -o ${p}32.exe $p.c -lgdi32 -luser32 -lole32 -luuid -lshell32 -ladvapi32
    x86_64-w64-mingw32-gcc -O1 -Wall -Wno-unused -o ${p}64.exe $p.c -lgdi32 -luser32 -lole32 -luuid -lshell32 -ladvapi32
  done
  ls -la *.exe'
mkdir -p "$TREE/esp/bin"
cp "$W"/*.exe "$TREE/esp/bin/"
echo FWWIN-OK
