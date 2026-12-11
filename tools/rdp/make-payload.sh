#!/bin/bash
# Builds the remote-desktop payload for install-rdp.sh: OUT/hydra-rdp-files.tar.gz (+ .sha256)
# with tools/rdp/root (hydra-rdp, hydra-rdp-session, hydra-rdp-gate, the autostart entry and the
# session's environment script) and pkgs/ with Hydra's KRdp package (tools/rdp/krdp/build-krdp.sh).
#   KRDP_DEB=path/krdp_6.6.4-0ubuntu1hydra3_amd64.deb bash tools/rdp/make-payload.sh [OUT_DIR]
#   (OUT_DIR default: the tree's scratch/)
set -euo pipefail
HERE=$(cd "$(dirname "$0")" && pwd)
OUT=${1:-$HERE/../../scratch}
S=$(mktemp -d)
trap 'rm -rf "$S"' EXIT
cp -a "$HERE/root" "$S/root"
DEB=${KRDP_DEB:?KRDP_DEB=path of krdp_6.6.4-0ubuntu1hydra3_amd64.deb (tools/rdp/krdp/build-krdp.sh)}
mkdir "$S/pkgs"
cp "$DEB" "$S/pkgs/"
find "$S/root" -type d -exec chmod 755 {} +
find "$S/root" "$S/pkgs" -type f -exec chmod 644 {} +
chmod 755 "$S"/root/usr/local/sbin/* "$S"/root/usr/local/libexec/* "$S"/root/etc/xdg/plasma-workspace/shutdown/*
mkdir -p "$OUT"
tar --owner=0 --group=0 -czf "$OUT/hydra-rdp-files.tar.gz" -C "$S" .
(cd "$OUT" && sha256sum hydra-rdp-files.tar.gz > hydra-rdp-files.tar.gz.sha256)
echo "payload: $OUT/hydra-rdp-files.tar.gz ($(stat -c %s "$OUT/hydra-rdp-files.tar.gz") bytes)"
cat "$OUT/hydra-rdp-files.tar.gz.sha256"
