#!/bin/bash
# Installs Hydra's VPN modes (w28-v; docs/vpn.md) into the Ubuntu root, as root:
#   bash install-vpn.sh [SRC]
# SRC: a directory with this script's neighbours (hydra-vpn, hydra-tor-ctl, resolvconf,
# openvpn-dns, wg-quick-fw, hydra-vpn-import, hydra-vpn-resolve, hydra-vpn-switch,
# hydra-vpn.desktop) and hydra-vpnctl.elf (esp/bin);
# default: this script's directory. Packages (Ubuntu's): wireguard-tools wireguard-go
# openvpn tor tor-geoipdb (+ curl, iproute2, kdialog for the switch). NO_APT=1 skips apt.
# Prints "install-vpn: OK" at the end.
set -e
SRC=${1:-$(cd "$(dirname "$0")" && pwd)}
[ "$(id -u)" = 0 ] || { echo "install-vpn: run as root" >&2; exit 1; }
if [ "${NO_APT:-0}" != 1 ]; then
    export DEBIAN_FRONTEND=noninteractive
    apt-get update -q >/dev/null || echo "install-vpn: apt-get update failed (trying the install anyway)"
    apt-get install -y -q --no-install-recommends wireguard-tools wireguard-go openvpn tor tor-geoipdb curl iproute2 python3 util-linux >/dev/null
    apt-get install -y -q --no-install-recommends kdialog >/dev/null 2>&1 || echo "install-vpn: kdialog not installed (the desktop switch needs it)"
fi
# Ubuntu's own Tor instance (tor.service, /etc/tor/torrc) stays off: Tor mode runs its own
systemctl disable --now tor.service tor@default.service >/dev/null 2>&1 || true
[ -e /run/tor/tor.pid ] && kill "$(cat /run/tor/tor.pid)" 2>/dev/null || true
install -d /usr/local/bin /usr/local/sbin /usr/local/lib/hydra-vpn /etc/hydra /usr/share/applications /etc/systemd/system/multi-user.target.wants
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
# (review 2, W7: a notice in the desktop session when the last choice did not connect at boot)
if [ -e "$SRC/hydra-vpn-notify" ]; then
    install -m 755 "$SRC/hydra-vpn-notify" /usr/local/bin/
    install -d /etc/xdg/autostart
    install -m 644 "$SRC/hydra-vpn-notify.desktop" /etc/xdg/autostart/
fi
install -d -m 700 /etc/wireguard /etc/openvpn/client
install -d -o debian-tor -g debian-tor -m 2750 /var/log/tor 2>/dev/null || true
install -m 755 "$SRC/hydra-vpn-import" "$SRC/hydra-vpn-resolve" /usr/local/lib/hydra-vpn/
install -d -m 700 /var/lib/hydra-vpn
# The switch asks for root through polkit (pkexec). Review 1, tools 1: without a password
# only for what cannot run a program or read a file: kept configurations by name, Tor, the
# kill switch, off, status; an import (a file's path) asks for an administrator's password
# (kept for a few minutes). hydra-vpn reads an imported file with the asking user's rights.
install -d /etc/polkit-1/rules.d
cat > /etc/polkit-1/rules.d/49-hydra-vpn.rules <<'R'
// w28-v: the desktop's VPN switch (hydra-vpn-switch) for the active local session's user
polkit.addRule(function(action, subject) {
    if (action.id != "org.freedesktop.policykit.exec" ||
        action.lookup("program") != "/usr/local/bin/hydra-vpn")
        return polkit.Result.NOT_HANDLED;
    if (!(subject.local && subject.active && subject.isInGroup("sudo")))
        return polkit.Result.NOT_HANDLED;
    var c = action.lookup("command_line") || "";
    var name = "[A-Za-z0-9_=+.-]{1,15}";
    var ok = new RegExp("^/usr/local/bin/hydra-vpn (" +
        "status( --check)?|list|off|down|tor exits|tor off|" +
        "tor on( --country [a-z]{2}| --country any)?|tor country ([a-z]{2}|any)|" +
        "killswitch (on|off)( --block-lan| --allow-lan)?|" +
        "(wg|openvpn) up " + name + "|openvpn credentials " + name + ")$");
    return ok.test(c) ? polkit.Result.YES : polkit.Result.AUTH_ADMIN_KEEP;
});
R
# Review 1, tools 4: at boot the last choice comes back (with the kill switch on, nothing
# leaves by the card until it is connected), and a VPN's DNS or Tor's Firefox settings left
# from before go (hydra-vpn boot). Hydra's system-unit manager starts units enabled after
# its baseline; the baseline is written first if there is none (install-services.sh does
# the same).
cat > /etc/systemd/system/hydra-vpn-boot.service <<'U'
[Unit]
Description=Hydra network privacy: the last VPN / Tor choice and its kill switch (hydra-vpn boot)
After=local-fs.target
Before=network-online.target

[Service]
Type=simple
ExecStart=/usr/local/bin/hydra-vpn boot

[Install]
WantedBy=multi-user.target
U
MGR=/usr/libexec/hydra-systemd-user
if [ -x $MGR ] && [ ! -f /var/lib/hydra-systemd/baseline ]; then
    $MGR --record-baseline 2>/dev/null || true
fi
systemctl enable hydra-vpn-boot.service >/dev/null 2>&1 ||
    ln -sf /etc/systemd/system/hydra-vpn-boot.service /etc/systemd/system/multi-user.target.wants/hydra-vpn-boot.service
[ -x $MGR ] && echo "install-vpn: hydra-vpn-boot.service enabled (the last choice comes back at boot)" ||
    echo "install-vpn: hydra-vpn-boot.service written; no Hydra system-unit manager here to start it at boot"
hydra-vpnctl show >/dev/null 2>&1 && echo "install-vpn: the egress policy answers" || echo "install-vpn: hydra-vpnctl cannot reach the policy (not Hydra, or an older kernel)"
echo "install-vpn: OK"
