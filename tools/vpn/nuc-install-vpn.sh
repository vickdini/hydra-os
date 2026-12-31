#!/bin/bash
# w28-v (docs/vpn.md): installs the VPN modes on a Hydra machine over SSH (the NUC), from the
# tree (WSL or Linux), after the boot files with the w28-v kernel and drivers are staged
# (tools/remote/nuc-stage-bin.sh):
#
#   tools/vpn/nuc-install-vpn.sh [-k KEY] [-K KNOWN_HOSTS] HOST
#
# Sends tools/vpn/* and esp/bin/hydra-vpnctl.elf as one tar over tools/remote/nuc-run.sh into
# a fresh mktemp -d folder there (review 1: no fixed /tmp name) and runs install-vpn.sh as
# root (apt: wireguard-tools wireguard-go openvpn tor tor-geoipdb kdialog; needs the
# machine's internet). w29-p: the same kit also installs the per-app tunnels (hydra-vpn-tunnels,
# -hold, -exec, -appup, -run, the "Run through VPN..." menu and Dolphin entries, the polkit rule
# for "hydra-vpn enter/tunnel", /etc/hydra/vpn-tunnels.conf + vpn-apps.conf) and unpacks the
# NetworkManager OpenVPN plugin files hydra-nm's KDE settings need; the new lx-net and
# hydra-nm come with the boot files (nuc-stage-bin.sh). w30-p: also the start menu's
# right-click "Run through VPN..." (/usr/share/plasma/kickeractions: shown after the next
# login when the folder is new; this script never restarts plasmashell), new connections
# (hydra-vpn tunnel new / run --new) and the polkit rule's newnym. Ends with the remote
# "install-vpn: OK" and NUC-VPN-INSTALL-OK (exit 0), or NUC-VPN-INSTALL-FAIL.
set -u
KOPT=()
while getopts "k:K:" o; do case $o in k|K) KOPT+=(-$o "$OPTARG") ;; *) exit 2 ;; esac; done
shift $((OPTIND - 1))
[ $# -ge 1 ] || { sed -n '2,12p' "$0" | sed 's/^# \{0,1\}//'; exit 2; }
HOST=$1
TREE=$(cd "$(dirname "$0")/../.." && pwd)
[ -e "$TREE/esp/bin/hydra-vpnctl.elf" ] || { echo "NUC-VPN-INSTALL-FAIL: build first (make build: esp/bin/hydra-vpnctl.elf)"; exit 1; }
L=$(mktemp -d); trap 'rm -rf "$L"' EXIT
cp "$TREE"/tools/vpn/* "$L/"; cp "$TREE/esp/bin/hydra-vpnctl.elf" "$L/"
tar -C "$L" -cf - . | "$TREE/tools/remote/nuc-run.sh" "${KOPT[@]}" "$HOST" \
    'K=$(mktemp -d /tmp/hydra-vpn-kit.XXXXXX) && tar -C "$K" -xf - && sudo bash "$K/install-vpn.sh" "$K"; r=$?; rm -rf "$K"; exit $r' \
    | tee "$L/out.txt"
grep -q "after the next login" "$L/out.txt" && echo "NUC-VPN-NOTE: the start menu's \"Run through VPN...\" shows after the user's next login"
grep -q "install-vpn: OK" "$L/out.txt" && { echo NUC-VPN-INSTALL-OK; exit 0; }
echo NUC-VPN-INSTALL-FAIL; exit 1
