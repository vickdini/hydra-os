#!/bin/bash
# w31-q: builds the Windows test programs (32- and 64-bit) with mingw-w64:
#   build.sh OUTDIR    (needs gcc-mingw-w64-i686 and gcc-mingw-w64-x86-64, as tools/build-wine.sh)
# Output: OUTDIR/{d3d9demo,d3d11demo,synctest}{32,64}.exe
set -e
D=$(cd "$(dirname "$0")" && pwd)
O=${1:?OUTDIR}
mkdir -p "$O"
for b in 32 64; do
    [ $b = 32 ] && CC=i686-w64-mingw32-gcc || CC=x86_64-w64-mingw32-gcc
    F="-O2 -Wall -Wno-unused -mconsole -static-libgcc"
    $CC $F -o "$O/d3d9demo$b.exe" "$D/d3d9demo.c" -ld3d9 -lm
    $CC $F -o "$O/d3d11demo$b.exe" "$D/d3d11demo.c" -ld3d11 -ldxgi -ldxguid -luuid
    $CC $F -o "$O/synctest$b.exe" "$D/synctest.c"
done
ls -l "$O"
