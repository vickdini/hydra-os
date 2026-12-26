#!/bin/bash
# Installs Hydra's VPN modes (w28-v; docs/vpn.md) into the Ubuntu root, as root:
#   bash install-vpn.sh [SRC]
# SRC: a directory with this script's neighbours (hydra-vpn, hydra-tor-ctl, resolvconf,
# openvpn-dns, hydra-vpn-switch, hydra-vpn.desktop) and hydra-vpnctl.elf (esp/bin);
# default: this script's directory. Packages (Ubuntu's): wireguard-tools wireguard-go
# openvpn tor tor-geoipdb (+ curl, iproute2, kdialog for the switch). NO_APT=1 skips apt.
# Prints "install-vpn: OK" at the end.
set -e
SRC=${1:-$(cd "$(dirname "$0")" && pwd)}
[ "$(id -u)" = 0 ] || { echo "install-vpn: run as root" >&2; exit 1; }
if [ "${NO_APT:-0}" != 1 ]; then
    export DEBIAN_FRONTEND=noninteractive
    apt-get update -q >/dev/null || echo "install-vpn: apt-get update failed (trying the install anyway)"
    apt-get install -y -q --no-install-recommends wireguard-tools wireguard-go openvpn tor tor-geoipdb curl iproute2 >/dev/null
    apt-get install -y -q --no-install-recommends kdialog >/dev/null 2>&1 || echo "install-vpn: kdialog not installed (the desktop switch needs it)"
fi
# Ubuntu's own Tor instance (tor.service, /etc/tor/torrc) stays off: Tor mode runs its own
systemctl disable --now tor.service tor@default.service >/dev/null 2>&1 || true
[ -e /run/tor/tor.pid ] && kill "$(cat /run/tor/tor.pid)" 2>/dev/null || true
install -d /usr/local/bin /usr/local/sbin /usr/local/lib/hydra-vpn /etc/hydra /usr/share/applications
install -m 755 "$SRC/hydra-vpn" "$SRC/hydra-tor-ctl" /usr/local/bin/
install -m 755 "$SRC/resolvconf" /usr/local/sbin/resolvconf
install -m 755 "$SRC/openvpn-dns" /usr/local/lib/hydra-vpn/openvpn-dns
# (wg-quick's firewall/sysctl commands, for wg-quick's PATH only: tools/vpn/wg-quick-fw)
install -d /usr/local/lib/hydra-vpn/fw
install -m 755 "$SRC/wg-quick-fw" /usr/local/lib/hydra-vpn/wg-quick-fw
for c in nft iptables-restore ip6tables-restore sysctl; do ln -sf ../wg-quick-fw /usr/local/lib/hydra-vpn/fw/$c; done
if [ -e "$SRC/hydra-vpnctl.elf" ]; then install -m 755 "$SRC/hydra-vpnctl.elf" /usr/local/bin/hydra-vpnctl
elif [ -e "$SRC/hydra-vpnctl" ]; then install -m 755 "$SRC/hydra-vpnctl" /usr/local/bin/hydra-vpnctl
else echo "install-vpn: hydra-vpnctl(.elf) missing in $SRC" >&2; exit 1; fi
[ -e "$SRC/hydra-vpn-switch" ] && install -m 755 "$SRC/hydra-vpn-switch" /usr/local/bin/
[ -e "$SRC/hydra-vpn.desktop" ] && install -m 644 "$SRC/hydra-vpn.desktop" /usr/share/applications/
install -d -m 700 /etc/wireguard /etc/openvpn/client
install -d -o debian-tor -g debian-tor -m 2750 /var/log/tor 2>/dev/null || true
# the switch asks for root through polkit (pkexec) without a password for the active
# desktop user, as NetworkManager's VPN switch does
install -d /etc/polkit-1/rules.d
cat > /etc/polkit-1/rules.d/49-hydra-vpn.rules <<'R'
// w28-v: the desktop's VPN switch (hydra-vpn-switch) for the active local session's user
polkit.addRule(function(action, subject) {
    if (action.id == "org.freedesktop.policykit.exec" &&
        action.lookup("program") == "/usr/local/bin/hydra-vpn" &&
        subject.local && subject.active && subject.isInGroup("sudo")) {
        return polkit.Result.YES;
    }
});
R
hydra-vpnctl show >/dev/null 2>&1 && echo "install-vpn: the egress policy answers" || echo "install-vpn: hydra-vpnctl cannot reach the policy (not Hydra, or an older kernel)"
echo "install-vpn: OK"
