#!/bin/bash
# Puts Memtest86+ (EFI build, GPL-2.0) into an EFI partition tree, for the start menu's
# letter T (src/arch/bootopts.rs: \EFI\memtest\memtest86+x64.efi).
#
#   fetch-memtest.sh DEST_TREE [CACHE_DIR]
#
# Source: Ubuntu 26.04's memtest86+ 8.00-3 package (pinned by its SHA-256 from the archive
# index); its /boot/mt86+x64 is the 64-bit EFI image (PE32+, EFI application). The package's
# copyright file and where to get the source go next to it (GPL-2.0, section 3).
# The download is kept in CACHE_DIR (default /var/cache/hydra-memtest) and checked each time.
set -euo pipefail
DEST=${1:?usage: fetch-memtest.sh DEST_TREE [CACHE_DIR]}
CACHE=${2:-/var/cache/hydra-memtest}
VER=8.00-3
URL="http://archive.ubuntu.com/ubuntu/pool/main/m/memtest86%2B/memtest86%2B_${VER}_amd64.deb"
SHA=8aaf23ceab202090967030280362c32f55b6e6af30cedfbb3c6ede41a4e81cbd
DEB=$CACHE/memtest86+_${VER}_amd64.deb
mkdir -p "$CACHE"
if ! echo "$SHA  $DEB" | sha256sum -c --status 2>/dev/null; then
    rm -f "$DEB"
    curl -fsSL --retry 3 -o "$DEB.part" "$URL"
    echo "$SHA  $DEB.part" | sha256sum -c --status || { rm -f "$DEB.part"; echo "fetch-memtest: checksum mismatch for $URL" >&2; exit 1; }
    mv "$DEB.part" "$DEB"
fi
X=$(mktemp -d)
trap 'rm -rf "$X"' EXIT
dpkg-deb -x "$DEB" "$X"
f=$X/boot/mt86+x64
[ "$(head -c 2 "$f")" = MZ ] || { echo "fetch-memtest: $f is not a PE image" >&2; exit 1; }
mkdir -p "$DEST/EFI/memtest"
cp "$f" "$DEST/EFI/memtest/memtest86+x64.efi"
{
    printf 'Memtest86+ %s (EFI, 64-bit), from the Ubuntu 26.04 package memtest86+ %s.\r\n' "${VER%-*}" "$VER"
    printf 'Licence: GPL-2.0. Source: https://github.com/memtest86plus/memtest86plus (tag v%s)\r\n' "${VER%-*}"
    printf 'and the Ubuntu source package memtest86+ %s (https://launchpad.net/ubuntu/+source/memtest86+).\r\n' "$VER"
    printf 'Hydra starts it from its start menu (letter T). It runs instead of Hydra; restart the\r\n'
    printf 'computer to leave it.\r\n\r\n'
    sed 's/$/\r/' "$X/usr/share/doc/memtest86+/copyright"
} > "$DEST/EFI/memtest/README.TXT"
echo "fetch-memtest: $DEST/EFI/memtest/memtest86+x64.efi ($(stat -c %s "$DEST/EFI/memtest/memtest86+x64.efi") bytes)"
