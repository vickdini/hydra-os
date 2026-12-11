#!/bin/bash
# Hydra remote desktop (wave 16, group 16-V): installs KRdp, Plasma's RDP server, and Hydra's
# remote-desktop files into the Ubuntu root of a Hydra pool. Run as root inside Hydra's Ubuntu
# chroot, online (the lead runs it at the deploy):
#
#   bash install-rdp.sh PAYLOAD SHA256
#
# PAYLOAD is hydra-rdp-files.tar.gz (tools/rdp/make-payload.sh), a local path or an http(s)
# URL; SHA256 is its hash (64 hex digits). Nothing is turned on: nothing listens until someone
# runs `sudo hydra-rdp on USER` on the machine. Each step is safe to run again.
#   1. apt: krdp (KRdp with FreeRDP's server library), openssl (the TLS certificate); then
#      Hydra's build of krdp from the payload (6.6.4-0ubuntu1hydra2: keyboard and mouse
#      through libei, so keys arrive in order), held so an update does not replace it
#   2. the payload's files into /: hydra-rdp (/usr/local/sbin), hydra-rdp-session and
#      hydra-rdp-gate (/usr/local/libexec), /etc/xdg/autostart/hydra-rdp.desktop,
#      /etc/xdg/plasma-workspace/env/hydra-rdp.sh
#   3. System Settings' "Remote Desktop" page is hidden: it turns KRdp on through systemd's
#      user manager, which Hydra does not have (hydra-rdp does it instead)
#   4. the last line is HYDRA-RDP OK (or HYDRA-RDP FAILED with the reason)
set -u
set -o pipefail
export DEBIAN_FRONTEND=noninteractive LC_ALL=C
PAYLOAD=${1:?usage: install-rdp.sh PAYLOAD SHA256}
SUM=${2:-}
fail() { echo "install-rdp: $*"; echo "HYDRA-RDP FAILED ($*)"; exit 1; }
[[ $SUM =~ ^[0-9a-fA-F]{64}$ ]] || fail "the second argument must be the payload's SHA-256 (64 hex digits)"
[ "$(id -u)" = 0 ] || fail "run as root"
umask 022
W=$(mktemp -d /var/tmp/hydra-rdp-install.XXXXXX) || fail "work folder"
trap 'rm -rf "$W"' EXIT

# 1. Packages
PKGS="krdp openssl iproute2 libglib2.0-bin"
missing=""
for p in $PKGS; do dpkg -s "$p" >/dev/null 2>&1 || missing="$missing $p"; done
if [ -n "$missing" ]; then
    apt-get update -q >/dev/null 2>&1
    apt-get install -y -q --no-install-recommends $missing > "$W/apt.log" 2>&1 || { tail -5 "$W/apt.log"; fail "apt-get install$missing"; }
fi
for c in /usr/bin/krdpserver /usr/bin/openssl /usr/bin/gdbus /usr/bin/python3 /usr/bin/kwriteconfig6; do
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
[ -f "$W/x/root/usr/local/sbin/hydra-rdp" ] || fail "the payload has no hydra-rdp"
DEB=$(ls "$W"/x/pkgs/krdp_*hydra*_amd64.deb 2>/dev/null | head -1)
[ -n "$DEB" ] || fail "the payload has no krdp package"
DEBV=$(dpkg-deb -f "$DEB" Version)
if [ "$(dpkg-query -W -f '${Version}' krdp 2>/dev/null)" != "$DEBV" ]; then
    apt-mark unhold krdp >/dev/null 2>&1
    apt-get install -y -q --no-install-recommends --allow-downgrades "$DEB" > "$W/apt2.log" 2>&1 || { tail -5 "$W/apt2.log"; fail "installing $DEBV"; }
fi
[ "$(dpkg-query -W -f '${Version}' krdp 2>/dev/null)" = "$DEBV" ] || fail "krdp $DEBV is not installed"
apt-mark hold krdp >/dev/null || fail "apt-mark hold krdp"
# (enabled, user and port are hydra-rdp on's: never in the payload)
cp -a "$W/x/root/." /
chmod 755 /usr/local/sbin/hydra-rdp /usr/local/libexec/hydra-rdp-session /usr/local/libexec/hydra-rdp-gate /etc/xdg/plasma-workspace/shutdown/hydra-rdp-stop.sh
python3 -c 'import ast,sys; ast.parse(open("/usr/local/libexec/hydra-rdp-gate").read())' || fail "hydra-rdp-gate does not parse"
mkdir -p /etc/hydra/rdp
chmod 755 /etc/hydra /etc/hydra/rdp

# 3. System Settings' page would offer a switch that cannot work here (systemd user units)
mkdir -p /usr/local/share/applications
printf '[Desktop Entry]\n# Written by install-rdp.sh: Hydra turns remote desktop on with hydra-rdp\nType=Application\nName=Remote Desktop\nHidden=true\nNoDisplay=true\n' > /usr/local/share/applications/kcm_krdpserver.desktop

if [ -f /etc/hydra/rdp/enabled ]; then
    echo "install-rdp: installed; remote desktop stays ON for $(cat /etc/hydra/rdp/user 2>/dev/null) (it was on before)"
else
    echo "install-rdp: installed; remote desktop is OFF until someone runs: sudo hydra-rdp on USER"
fi
echo "HYDRA-RDP OK"
