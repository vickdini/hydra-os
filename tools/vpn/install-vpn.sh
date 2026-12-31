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
umask 022 # (w30-p review 2: the modes below whatever umask sudo passed on)
SRC=${1:-$(cd "$(dirname "$0")" && pwd)}
[ "$(id -u)" = 0 ] || { echo "install-vpn: run as root" >&2; exit 1; }
if [ "${NO_APT:-0}" != 1 ]; then
    export DEBIAN_FRONTEND=noninteractive
    apt-get update -q >/dev/null || echo "install-vpn: apt-get update failed (trying the install anyway)"
    apt-get install -y -q --no-install-recommends wireguard-tools wireguard-go openvpn tor tor-geoipdb curl iproute2 python3 util-linux >/dev/null
    apt-get install -y -q --no-install-recommends kdialog >/dev/null 2>&1 || echo "install-vpn: kdialog not installed (the desktop switch needs it)"
    # w29-p: KDE's / nmcli's OpenVPN import (hydra-nm): only the import plugin and its
    # .name file of network-manager-openvpn, unpacked (the package needs NetworkManager,
    # which hydra-nm stands in for)
    K=$(mktemp -d)
    if (cd "$K" && apt-get download -q network-manager-openvpn >/dev/null 2>&1 && dpkg -x network-manager-openvpn_*.deb x); then
        so=$(find "$K/x" -name 'libnm-vpn-plugin-openvpn.so' | head -1)
        nm=$(find "$K/x" -name 'nm-openvpn-service.name' | head -1)
        if [ -n "$so" ] && [ -n "$nm" ]; then
            install -D -m 644 "$so" "/usr/lib/x86_64-linux-gnu/NetworkManager/$(basename "$so")"
            install -D -m 644 "$nm" /usr/lib/NetworkManager/VPN/nm-openvpn-service.name
            echo "install-vpn: OpenVPN import plugin for KDE/nmcli unpacked"
        fi
    else
        echo "install-vpn: network-manager-openvpn could not be downloaded (KDE's OpenVPN import is missing; WireGuard import works)"
    fi
    rm -rf "$K"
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
# w29-p: per-app tunnels (hydra-vpn tunnel/run/apps; the chooser "Run through VPN..." in the
# menu and in Dolphin's context menu of programs and .desktop files)
install -m 644 "$SRC/hydra-vpn-tunnels" /usr/local/lib/hydra-vpn/
install -m 755 "$SRC/hydra-vpn-hold" "$SRC/hydra-vpn-exec" "$SRC/hydra-vpn-appup" /usr/local/lib/hydra-vpn/
install -m 755 "$SRC/hydra-vpn-run" /usr/local/bin/
install -m 644 "$SRC/hydra-vpn-run.desktop" /usr/share/applications/
install -d /usr/share/kio/servicemenus
install -m 755 "$SRC/hydra-vpn-run-servicemenu.desktop" /usr/share/kio/servicemenus/hydra-vpn-run.desktop
# w30-p: "Run through VPN..." in the right-click menu of every application in Plasma's
# launchers (Kickoff, Application Menu, Application Dashboard): kicker's plasma/kickeractions
kick_new=0; [ -d /usr/share/plasma/kickeractions ] || kick_new=1
install -d /usr/share/plasma/kickeractions
install -m 644 "$SRC/hydra-vpn-run-kickeraction.desktop" /usr/share/plasma/kickeractions/hydra-vpn-run.desktop
install -d /usr/local/share/applications /var/lib/hydra-vpn
[ -e /etc/hydra/vpn-tunnels.conf ] || printf '# hydra-vpn per-app tunnels: NAME wg|openvpn CONFIG, or NAME tor [CC|any]\n' > /etc/hydra/vpn-tunnels.conf
[ -e /etc/hydra/vpn-apps.conf ] || printf '# hydra-vpn: APP.desktop TUNNEL (the menu entry starts APP through TUNNEL, for every user)\n' > /etc/hydra/vpn-apps.conf
install -d -m 700 /var/lib/hydra-vpn
# w30-p review 2: the tunnels' profile ids, readable by every user ("run" reads them as the
# user); moved from round 1's /var/lib/hydra-vpn/store (root's only)
install -d -m 755 /var/lib/hydra-vpn-store
if [ -d /var/lib/hydra-vpn/store ]; then
    for f in /var/lib/hydra-vpn/store/*; do
        [ -f "$f" ] && [ ! -L "$f" ] && [ ! -e "/var/lib/hydra-vpn-store/${f##*/}" ] && install -m 644 "$f" "/var/lib/hydra-vpn-store/${f##*/}"
    done
    rm -rf /var/lib/hydra-vpn/store
fi
chmod 644 /var/lib/hydra-vpn-store/* 2>/dev/null || true
[ -e /run/hydra-vpn.lock ] && chmod 600 /run/hydra-vpn.lock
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
    // w29-p: per-app tunnels: a program run through one runs as the asking user
    // (hydra-vpn enter drops to PKEXEC_UID), so entering a defined tunnel needs no password;
    // adding or removing one (every user's: their bound programs' path changes) asks for an
    // administrator's password (review 1, 6); w30-p: so do a new connection made on the
    // spot and keeping one (not listed here); a Tor tunnel's new identity (newnym) does not
    var tun = "[a-z0-9][a-z0-9_-]{0,10}";
    if (new RegExp("^/usr/local/bin/hydra-vpn enter --via " + tun + " [\\s\\S]*$").test(c) ||
        new RegExp("^/usr/local/bin/hydra-vpn tunnel (list|(up|down|newnym) " + tun + ")$").test(c))
        return polkit.Result.YES;
    var ok = new RegExp("^/usr/local/bin/hydra-vpn (" +
        "status( --check)?|list|off|down|tor exits|tor off|tor newnym|" +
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
# (w30-p: plasmashell looks for kickeractions folders once, at its start)
if [ $kick_new = 1 ]; then
    echo "install-vpn: \"Run through VPN...\" appears in the start menu's right-click menu after the next login (plasmashell reads the new folder at its start)"
else
    echo "install-vpn: \"Run through VPN...\" is in the start menu's right-click menu"
fi
echo "install-vpn: OK"
