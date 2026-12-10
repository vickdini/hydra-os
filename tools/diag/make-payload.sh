#!/bin/bash
# Builds the diagnostics payload for install-diag-tools.sh: OUT/hydra-diag-files.tar.gz (+ .sha256)
# with packages.txt, downloads.txt and root/ (tools/diag/root plus the generated launcher).
#   bash tools/diag/make-payload.sh [OUT_DIR]      (default: the tree's scratch/)
set -euo pipefail
HERE=$(cd "$(dirname "$0")" && pwd)
OUT=${1:-$HERE/../../scratch}
S=$(mktemp -d)
trap 'rm -rf "$S"' EXIT
cp "$HERE/packages.txt" "$HERE/downloads.txt" "$S/"
cp -a "$HERE/root" "$S/root"
python3 "$HERE/catalogue.py" "$S/root"
find "$S/root" -type d -exec chmod 755 {} +
find "$S/root" -type f -exec chmod 644 {} +
chmod 755 "$S"/root/usr/local/bin/*
chmod 755 "$S"/root/usr/share/applications/hydra-diag-*.desktop   # Dolphin (applications:/) starts them without asking
chmod 440 "$S/root/etc/sudoers.d/hydra-diag"
mkdir -p "$OUT"
tar --owner=0 --group=0 -czf "$OUT/hydra-diag-files.tar.gz" -C "$S" .
(cd "$OUT" && sha256sum hydra-diag-files.tar.gz > hydra-diag-files.tar.gz.sha256)
echo "payload: $OUT/hydra-diag-files.tar.gz ($(stat -c %s "$OUT/hydra-diag-files.tar.gz") bytes)"
