#!/bin/bash
# KDE's network applet (plasma-nm) and nmcli on Hydra (wave 23, group 23-N). Hydra has no
# NetworkManager daemon: hydra-nm, installed by the kernel at boot as /usr/libexec/hydra-nm,
# answers NetworkManager's D-Bus API in its place (docs/wifi-plan.md 13). This script installs
# the clients only. Run as root inside Hydra's Ubuntu root (needs the network for apt); safe
# to run again:
#
#   on Hydra (console, terminal or SSH):  sudo bash install-plasma-nm.sh
#   over SSH:                             ssh USER@HOST sudo bash -s < install-plasma-nm.sh
#   in a chroot of the pool:              chroot ROOT bash /tmp/install-plasma-nm.sh
#
# What it does:
#   1. Unless Ubuntu's network-manager package is installed already: builds and installs a
#      tiny local package, hydra-nm-provides (Provides and Conflicts network-manager), so apt
#      takes plasma-nm without the daemon (which needs systemd and would fight net-server).
#   2. apt-get install --no-install-recommends plasma-nm (with libnm0,
#      libkf6networkmanagerqt6, qml6-module-org-kde-networkmanager and what they need).
#   3. nmcli: Ubuntu's network-manager package is downloaded (not installed) and only its
#      /usr/bin/nmcli is copied to /usr/local/bin/nmcli.
#   4. Writes /usr/lib/hydra-nm/nm-version (the NetworkManager version libnm should see) and
#      /usr/lib/hydra-nm/installed (this script's mark and the files it added).
#   5. On a running Hydra: starts hydra-nm now (hydra-session starts it at every boot once
#      libnm is there). The applet shows in the tray after logging in again.
#
# Usage: bash install-plasma-nm.sh [--remove]
# --remove: removes plasma-nm, hydra-nm-provides and /usr/local/bin/nmcli (when this script
# put it there); a real network-manager package is never removed.
# The last line is HYDRA-PLASMA-NM OK (or FAILED with the reason).
set -u
umask 022
export DEBIAN_FRONTEND=noninteractive LC_ALL=C
fail() { echo "HYDRA-PLASMA-NM FAILED ($*)"; exit 1; }
say() { echo "[plasma-nm] $*"; }
[ "$(id -u)" = 0 ] || fail "not root"
command -v apt-get >/dev/null && command -v dpkg-deb >/dev/null || fail "not an Ubuntu root (no apt-get/dpkg-deb)"
D=/usr/lib/hydra-nm
MARK="# Hydra (23-N, tools/network-applet/install-plasma-nm.sh)"
installed() { dpkg-query -W -f='${Status}' "$1" 2>/dev/null | grep -q 'install ok installed'; }
real_nm() { installed network-manager && [ -x /usr/sbin/NetworkManager ]; }

if [ "${1:-}" = "--remove" ]; then
    if installed hydra-nm-provides; then
        # (plasma-nm depends on network-manager: it goes with the package that provided it)
        apt-get remove -y plasma-nm hydra-nm-provides >/dev/null 2>&1 || dpkg -r plasma-nm hydra-nm-provides >/dev/null 2>&1
        installed hydra-nm-provides && fail "could not remove hydra-nm-provides"
    elif installed plasma-nm; then
        apt-get remove -y plasma-nm >/dev/null 2>&1
    fi
    if [ -f $D/installed ] && grep -qx /usr/local/bin/nmcli $D/installed; then
        rm -f /usr/local/bin/nmcli
    fi
    rm -f $D/installed $D/nm-version
    rmdir $D 2>/dev/null
    echo "HYDRA-PLASMA-NM OK (removed)"
    exit 0
fi

mkdir -p $D
T=$(mktemp -d /tmp/hydra-plasma-nm.XXXXXX) || fail "no temporary directory"
trap 'rm -rf "$T"' EXIT
say "updating the package lists"
apt-get update -qq >/dev/null 2>&1 || say "apt-get update failed: the lists there are used"
NMVER=$(apt-cache policy network-manager 2>/dev/null | awk '/Candidate:/ {print $2}')
[ -n "$NMVER" ] && [ "$NMVER" != "(none)" ] || fail "apt does not know network-manager (no Ubuntu main repository?)"

# 1. the placeholder package
if real_nm; then
    say "Ubuntu's network-manager is installed: kept (its daemon does not run on Hydra; hydra-nm answers instead)"
elif ! installed hydra-nm-provides; then
    mkdir -p "$T/pkg/DEBIAN"
    cat >"$T/pkg/DEBIAN/control" <<EOC
Package: hydra-nm-provides
Version: 1.0
Architecture: all
Maintainer: Hydra <root@localhost>
Provides: network-manager (= $NMVER)
Conflicts: network-manager
Replaces: network-manager
Section: net
Priority: optional
Description: Hydra's NetworkManager stand-in (hydra-nm) in place of the daemon
 Hydra's kernel installs /usr/libexec/hydra-nm, which answers NetworkManager's D-Bus API
 for plasma-nm and nmcli. This empty package lets them be installed without the daemon.
EOC
    dpkg-deb --root-owner-group --build "$T/pkg" "$T/hydra-nm-provides.deb" >/dev/null 2>&1 ||
        dpkg-deb --build "$T/pkg" "$T/hydra-nm-provides.deb" >/dev/null || fail "dpkg-deb could not build the placeholder"
    dpkg -i "$T/hydra-nm-provides.deb" >/dev/null || fail "dpkg could not install the placeholder"
    say "hydra-nm-provides installed (Provides: network-manager (= $NMVER))"
fi

# 2. plasma-nm
if installed plasma-nm; then
    say "plasma-nm is installed already"
else
    say "installing plasma-nm (this takes a few minutes)"
    apt-get install -y --no-install-recommends plasma-nm >"$T/apt.log" 2>&1 || {
        tail -5 "$T/apt.log"
        fail "apt-get install plasma-nm"
    }
fi
installed plasma-nm || fail "plasma-nm not installed"
ls /usr/lib/x86_64-linux-gnu/libnm.so.0 >/dev/null 2>&1 || fail "libnm0 missing"

# 3. nmcli
added=""
if real_nm; then
    say "nmcli: Ubuntu's /usr/bin/nmcli"
else
    (cd "$T" && apt-get download "network-manager=$NMVER" >/dev/null 2>&1) || fail "could not download network-manager $NMVER"
    dpkg-deb -x "$T"/network-manager_*.deb "$T/x" || fail "could not unpack network-manager"
    [ -x "$T/x/usr/bin/nmcli" ] || fail "no nmcli in the package"
    install -m 755 "$T/x/usr/bin/nmcli" /usr/local/bin/nmcli
    added=/usr/local/bin/nmcli
    if [ -f "$T/x/usr/share/bash-completion/completions/nmcli" ] && [ -d /usr/share/bash-completion/completions ] &&
        ! [ -e /usr/share/bash-completion/completions/nmcli ]; then
        install -m 644 "$T/x/usr/share/bash-completion/completions/nmcli" /usr/share/bash-completion/completions/nmcli
        added="$added
/usr/share/bash-completion/completions/nmcli"
    fi
    say "nmcli $NMVER in /usr/local/bin"
fi

# 4. the version libnm sees, and the mark
echo "${NMVER#*:}" | sed 's/-.*//' >$D/nm-version
{
    echo "$MARK"
    echo "# $(date -u +%Y-%m-%dT%H:%M:%SZ) network-manager $NMVER"
    [ -n "$added" ] && echo "$added"
} >$D/installed

# 5. hydra-nm now (on a running Hydra)
bus_up() { dbus-send --system --print-reply --dest=org.freedesktop.DBus /org/freedesktop/DBus org.freedesktop.DBus.GetId >/dev/null 2>&1; }
if [ -x /usr/libexec/hydra-nm ] && grep -qi hydra /proc/version 2>/dev/null && ! bus_up; then
    say "the system bus is not running (the Hydra shell without the desktop): hydra-nm starts with the desktop"
elif [ -x /usr/libexec/hydra-nm ] && grep -qi hydra /proc/version 2>/dev/null; then
    if dbus-send --system --print-reply --dest=org.freedesktop.NetworkManager /org/freedesktop/NetworkManager \
        org.freedesktop.DBus.Peer.Ping >/dev/null 2>&1; then
        say "hydra-nm is running"
    else
        mkdir -p -m 700 /run/hydra-nm
        setsid nice /usr/libexec/hydra-nm --log /run/hydra-nm/log </dev/null >/dev/null 2>&1 &
        sleep 2
        dbus-send --system --print-reply --dest=org.freedesktop.NetworkManager /org/freedesktop/NetworkManager \
            org.freedesktop.DBus.Peer.Ping >/dev/null 2>&1 && say "hydra-nm started" || say "hydra-nm did not start: see /run/hydra-nm/log"
    fi
    nmcli -t -f DEVICE,TYPE,STATE dev 2>/dev/null | sed 's/^/[plasma-nm] nmcli dev: /'
elif ! [ -x /usr/libexec/hydra-nm ]; then
    say "/usr/libexec/hydra-nm is not there yet: the next boot of a kernel from wave 23 or later installs it"
fi
say "log in again: the network icon is in the system tray"
echo "HYDRA-PLASMA-NM OK"
