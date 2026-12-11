#!/bin/bash
# Builds the remote-access payload for install-remote.sh: OUT/hydra-remote-files.tar.gz (+ .sha256)
# with tools/remote/root (the commands, the sshd configuration) and add-lab-key.
#   bash tools/remote/make-payload.sh [OUT_DIR]      (default: the tree's scratch/)
set -euo pipefail
HERE=$(cd "$(dirname "$0")" && pwd)
OUT=${1:-$HERE/../../scratch}
S=$(mktemp -d)
trap 'rm -rf "$S"' EXIT
cp -a "$HERE/root" "$S/root"
cp "$HERE/add-lab-key.sh" "$S/root/usr/local/sbin/add-lab-key"
find "$S/root" -type d -exec chmod 755 {} +
find "$S/root" -type f -exec chmod 644 {} +
chmod 755 "$S"/root/usr/local/sbin/* "$S"/root/usr/local/libexec/*
mkdir -p "$OUT"
tar --owner=0 --group=0 -czf "$OUT/hydra-remote-files.tar.gz" -C "$S" .
(cd "$OUT" && sha256sum hydra-remote-files.tar.gz > hydra-remote-files.tar.gz.sha256)
echo "payload: $OUT/hydra-remote-files.tar.gz ($(stat -c %s "$OUT/hydra-remote-files.tar.gz") bytes)"
