#!/bin/bash
# Builds Hydra's fusefat package: Ubuntu 26.04's fusefat (fusefatfs, the FAT driver for USB
# sticks) with seek hints (apply.py: reading or writing a large file is linear, not quadratic)
# and batched disk I/O (17-B: contiguous writes gathered, read-ahead, 4 KiB metadata blocks).
# Run as root in an Ubuntu 26.04 root (a throwaway one: a Hydra VM on an overlay will do):
#
#   bash build-fusefat.sh WORK_DIR [OUT_DIR]
#
# Adds deb-src lines if there are none, installs the build dependencies, builds with
# dpkg-buildpackage and copies fusefat_<version>hydra4_amd64.deb to OUT_DIR (default
# WORK_DIR), printing its SHA-256 (install-usb-drives.sh --deb DEB SHA256 installs it).
set -euo pipefail
HERE=$(cd "$(dirname "$0")" && pwd)
W=${1:?usage: build-fusefat.sh WORK_DIR [OUT_DIR]}
OUT=${2:-$W}
export DEBIAN_FRONTEND=noninteractive LC_ALL=C.UTF-8
mkdir -p "$W" "$OUT"
W=$(cd "$W" && pwd); OUT=$(cd "$OUT" && pwd)
cd "$W"
SRC=$(dpkg-query -W -f '${source:Package}' fusefat 2>/dev/null || true)
# (fusefat not installed: the source package apt names, else the binary's name)
[ -n "$SRC" ] || SRC=$(apt-cache show fusefat | sed -n 's/^Source: \([^ ]*\).*/\1/p' | head -1)
SRC=${SRC:-fusefat}
# (Ubuntu's version: not an installed Hydra build's)
VER=$(apt-cache show fusefat | sed -n 's/^Version: //p' | grep -v hydra | head -1)
[ -n "$VER" ] || { echo "build-fusefat: apt knows no fusefat"; exit 1; }
# deb-src (deb822 sources: add "deb-src" to the Types of the Ubuntu entries)
if ! grep -rqsE '^Types:.*deb-src|^deb-src ' /etc/apt/sources.list /etc/apt/sources.list.d/; then
    for f in /etc/apt/sources.list.d/*.sources; do
        [ -f "$f" ] && sed -i 's/^Types: deb$/Types: deb deb-src/' "$f"
    done
    if [ -f /etc/apt/sources.list ]; then
        sed -n 's/^deb \(.*\)/deb-src \1/p' /etc/apt/sources.list > /etc/apt/sources.list.d/hydra-src.list
    fi
    apt-get update -qq
fi
apt-get build-dep -y -q "$SRC=$VER" > build-deps.log 2>&1 || { tail -20 build-deps.log; exit 1; }
apt-get install -y -q --no-install-recommends dpkg-dev fakeroot >> build-deps.log 2>&1
rm -rf src && mkdir src && cd src
apt-get source -q "$SRC=$VER" > ../source.log 2>&1 || { tail -20 ../source.log; exit 1; }
D=$(find . -maxdepth 1 -mindepth 1 -type d | head -1)
python3 "$HERE/apply.py" "$D"
cd "$D"
NEW="${VER}hydra4"
{
    echo "$(dpkg-parsechangelog -S Source) ($NEW) UNRELEASED; urgency=medium"
    echo
    echo "  * Hydra (16-M): seek hints in fusefatfs.c, so reading or writing a large"
    echo "    file is linear in its size (tools/usbdrives/fusefat/apply.py)."
    echo "  * Hydra (17-B): batched disk I/O in diskio.c: contiguous writes gathered"
    echo "    (up to 1 MiB), 512 KiB read-ahead, FAT and directory sectors through a"
    echo "    cache of 4 KiB blocks (fewer and larger requests to a USB stick)."
    echo "  * Hydra (17-B review 1): a failed write is kept (later writes and syncs"
    echo "    fail, the volume reads as write-protected) and the caches dropped; what"
    echo "    is still gathered is written at unmount before the drive entry goes."
    echo "  * Hydra (23-U): the device opened without O_SYNC (Hydra's kernel gathers"
    echo "    a USB stick's writes); an fsync handler and the unmount write what is"
    echo "    gathered and fdatasync the device."
    echo
    echo " -- Hydra build <root@localhost>  $(date -R)"
    echo
    cat debian/changelog
} > debian/changelog.new && mv debian/changelog.new debian/changelog
DEB_BUILD_OPTIONS="nocheck parallel=$(nproc)" dpkg-buildpackage -b -uc -us -d > ../../build.log 2>&1 || { tail -40 ../../build.log; exit 1; }
cd ..
DEB=$(ls ./fusefat_*hydra4_amd64.deb | head -1)
cp "$DEB" "$OUT/"
ls -la "$OUT/$(basename "$DEB")"
sha256sum "$OUT/$(basename "$DEB")"
