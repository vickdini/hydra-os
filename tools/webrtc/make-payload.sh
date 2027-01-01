#!/bin/bash
# Builds the web remote desktop payload for install-webrtc.sh (wave 31, group 31-R):
# OUT/hydra-webrtc-files.tar.gz (+ .sha256) with tools/webrtc/root.
#   bash tools/webrtc/make-payload.sh [OUT_DIR]      (default: the tree's scratch/)
set -euo pipefail
HERE=$(cd "$(dirname "$0")" && pwd)
OUT=${1:-$HERE/../../scratch}
S=$(mktemp -d)
trap 'rm -rf "$S"' EXIT
cp -a "$HERE/root" "$S/root"
find "$S/root" -name __pycache__ -prune -exec rm -rf {} +
find "$S/root" -type d -exec chmod 755 {} +
find "$S/root" -type f -exec chmod 644 {} +
chmod 755 "$S"/root/usr/local/sbin/* "$S"/root/usr/local/libexec/* "$S"/root/etc/xdg/plasma-workspace/shutdown/*
mkdir -p "$OUT"
tar --owner=0 --group=0 --sort=name --mtime=@0 -czf "$OUT/hydra-webrtc-files.tar.gz" -C "$S" .
(cd "$OUT" && sha256sum hydra-webrtc-files.tar.gz > hydra-webrtc-files.tar.gz.sha256)
echo "payload: $OUT/hydra-webrtc-files.tar.gz ($(stat -c %s "$OUT/hydra-webrtc-files.tar.gz") bytes)"
cat "$OUT/hydra-webrtc-files.tar.gz.sha256"
