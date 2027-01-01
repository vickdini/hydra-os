#!/bin/bash
# Hydra web remote desktop (wave 31, group 31-R; docs/webrtc-stream.md): installs GStreamer's
# WebRTC pieces from Ubuntu and Hydra's files into the Ubuntu root of a Hydra pool. Run as root
# inside Hydra's Ubuntu root (on the machine: sudo), online:
#
#   bash install-webrtc.sh PAYLOAD SHA256
#
# PAYLOAD is hydra-webrtc-files.tar.gz (tools/webrtc/make-payload.sh), a local path or an
# http(s) URL; SHA256 its hash. Nothing is turned on: nothing listens until someone runs
# `sudo hydra-webrtc on USER`. Safe to run again.
#   1. apt: GStreamer (webrtcbin, DTLS/SRTP, SCTP in plugins-bad; libnice's ICE; vp8enc and the
#      RTP payloader in plugins-good; videoconvert/videorate in plugins-base; pipewiresrc), the
#      Python bindings, openssl, gdbus
#   2. the payload's files into /: hydra-webrtc (/usr/local/sbin), hydra-webrtc-session and
#      hydra-webrtc-server (/usr/local/libexec), the page (/usr/local/share/hydra-webrtc), the
#      autostart entry, the session's environment and logout scripts, the portal app ID's
#      desktop file, /etc/pam.d/hydra-webrtc
#   3. a check that every GStreamer element it needs loads
#   4. the last line is HYDRA-WEBRTC OK (or HYDRA-WEBRTC FAILED with the reason)
set -u
set -o pipefail
export DEBIAN_FRONTEND=noninteractive LC_ALL=C
PAYLOAD=${1:?usage: install-webrtc.sh PAYLOAD SHA256}
SUM=${2:-}
fail() { echo "install-webrtc: $*"; echo "HYDRA-WEBRTC FAILED ($*)"; exit 1; }
[[ $SUM =~ ^[0-9a-fA-F]{64}$ ]] || fail "the second argument must be the payload's SHA-256 (64 hex digits)"
[ "$(id -u)" = 0 ] || fail "run as root"
umask 022
W=$(mktemp -d /var/tmp/hydra-webrtc-install.XXXXXX) || fail "work folder"
trap 'rm -rf "$W"' EXIT

# 1. Packages
PKGS="python3-gi gir1.2-gstreamer-1.0 gir1.2-gst-plugins-base-1.0 gir1.2-gst-plugins-bad-1.0
gstreamer1.0-plugins-base gstreamer1.0-plugins-good gstreamer1.0-plugins-bad gstreamer1.0-nice
gstreamer1.0-pipewire xdg-desktop-portal-kde openssl iproute2 libglib2.0-bin procps"
missing=""
for p in $PKGS; do dpkg -s "$p" >/dev/null 2>&1 || missing="$missing $p"; done
if [ -n "$missing" ]; then
    apt-get update -q >/dev/null 2>&1
    apt-get install -y -q --no-install-recommends $missing > "$W/apt.log" 2>&1 || { tail -5 "$W/apt.log"; fail "apt-get install$missing"; }
fi
for c in /usr/bin/openssl /usr/bin/gdbus /usr/bin/python3; do
    [ -x "$c" ] || fail "$c missing after the install"
done

# 2. The payload
case $PAYLOAD in
    http://*|https://*) curl -fsSL --retry 3 --connect-timeout 30 -o "$W/p.tgz" "$PAYLOAD" || fail "download $PAYLOAD" ;;
    *) cp "$PAYLOAD" "$W/p.tgz" || fail "no $PAYLOAD" ;;
esac
GOT=$(sha256sum "$W/p.tgz" | cut -d' ' -f1)
[ "${GOT,,}" = "${SUM,,}" ] || fail "payload checksum $GOT is not $SUM"
mkdir "$W/x"
tar -xzf "$W/p.tgz" -C "$W/x" || fail "unpacking the payload"
[ -f "$W/x/root/usr/local/libexec/hydra-webrtc-server" ] || fail "the payload has no hydra-webrtc-server"
# (enabled, user, port ... are hydra-webrtc on's: never in the payload)
cp -a "$W/x/root/." /
chmod 755 /usr/local/sbin/hydra-webrtc /usr/local/libexec/hydra-webrtc-session /usr/local/libexec/hydra-webrtc-server \
    /etc/xdg/plasma-workspace/shutdown/hydra-webrtc-stop.sh
/usr/bin/python3 -I -c 'import ast,sys; ast.parse(open("/usr/local/libexec/hydra-webrtc-server").read())' || fail "hydra-webrtc-server does not parse"
mkdir -p /etc/hydra/webrtc
chmod 755 /etc/hydra /etc/hydra/webrtc

# 3. Every piece loads
/usr/bin/python3 -I - <<'PY' || fail "GStreamer's WebRTC pieces do not load"
import gi
gi.require_version("Gst", "1.0"); gi.require_version("GstWebRTC", "1.0"); gi.require_version("GstSdp", "1.0")
from gi.repository import Gst, GstWebRTC, GstSdp
Gst.init(None)
need = ["pipewiresrc", "videorate", "videoconvert", "queue", "vp8enc", "rtpvp8pay", "tee", "webrtcbin",
        "nicesrc", "nicesink", "dtlssrtpenc", "dtlssrtpdec", "srtpenc", "sctpenc", "sctpdec"]
bad = [n for n in need if Gst.ElementFactory.find(n) is None]
if bad:
    raise SystemExit("missing GStreamer elements: " + " ".join(bad))
print("install-webrtc: " + Gst.version_string() + ": all elements there")
PY

if [ -f /etc/hydra/webrtc/enabled ]; then
    echo "install-webrtc: installed; web remote desktop stays ON for $(cat /etc/hydra/webrtc/user 2>/dev/null) (it was on before)"
else
    echo "install-webrtc: installed; web remote desktop is OFF until someone runs: sudo hydra-webrtc on USER"
fi
echo "HYDRA-WEBRTC OK"
