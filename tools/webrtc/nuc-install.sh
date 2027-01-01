#!/bin/bash
# w31-r (docs/webrtc-stream.md): the web remote desktop on an installed Hydra (the NUC). Run as
# root in Hydra's Ubuntu root, online, from a copy of the tree's tools/ in a private directory
# of the lab user (not /tmp):
#
#   ssh USER@HOST 'rm -rf ~/w31r && mkdir -m 700 ~/w31r' &&
#       scp -r tools USER@HOST:w31r/ &&
#       ssh USER@HOST 'sudo bash ~/w31r/tools/webrtc/nuc-install.sh [DESKTOP_USER]'
#
# 1. the payload from the copied tools/webrtc (make-payload.sh) and install-webrtc.sh with it
#    (APT: GStreamer's WebRTC pieces, python3-gi; Hydra's files)
# 2. with DESKTOP_USER: `hydra-webrtc on DESKTOP_USER` (the desktop must start again once to
#    draw with OpenGL: log out and in, or restart)
# Ends with W31R-INSTALL-OK.
set -u
T=$(cd "$(dirname "$0")/.." && pwd)
[ "$(id -u)" = 0 ] || { echo "W31R-INSTALL-FAIL: run as root"; exit 1; }
W=$(mktemp -d /var/tmp/w31r.XXXXXX) || exit 1
trap 'rm -rf "$W"' EXIT
bash "$T/webrtc/make-payload.sh" "$W" >/dev/null || { echo "W31R-INSTALL-FAIL: payload"; exit 1; }
bash "$T/webrtc/install-webrtc.sh" "$W/hydra-webrtc-files.tar.gz" "$(cut -d' ' -f1 "$W/hydra-webrtc-files.tar.gz.sha256")" | tail -4
[ "${PIPESTATUS[0]}" = 0 ] || { echo "W31R-INSTALL-FAIL: install-webrtc.sh"; exit 1; }
if [ -n "${1:-}" ]; then
    /usr/local/sbin/hydra-webrtc on "$1" || echo "(hydra-webrtc on: see above)"
fi
/usr/local/sbin/hydra-webrtc status
echo W31R-INSTALL-OK
