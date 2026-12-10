#!/bin/bash
# Installs what Steam stages S0 and S1 need into the pool's Ubuntu root (wave 16, group S;
# wave16 GS). Run INSIDE the Ubuntu root, as root, with network:
#
#   install-steam.sh [--no-steam]
#
# - S0: software Vulkan (lavapipe, Vulkan 1.4): mesa-vulkan-drivers, plus vulkan-tools
#   (vulkaninfo, vkcube) for checks.
# - S1: Valve's Steam launcher package (steam_latest.deb from repo.steampowered.com, 20 MB;
#   it unpacks a 74 MB bootstrap into the user's ~/.local/share/Steam on first start, and the
#   client then downloads a few hundred MB more). --no-steam skips it.
# - No i386 architecture is added. The Steam client (ubuntu12_32/steam) is a 32-bit i386
#   program, and the launcher asks for steam-libs-amd64:amd64 + steam-libs-i386:i386 from
#   Valve's repo; that needs Hydra's 32-bit Linux support first (group 16-I), and then
#   `dpkg --add-architecture i386; apt-get update; apt-get install steam-libs-amd64:amd64
#   steam-libs-i386:i386` (stage S1 continued).
# - Idempotent: packages already installed are left as they are.
# - The last line is STEAM-INSTALL-OK on success, STEAM-INSTALL-FAILED: <why> otherwise.
set -u
fail() { echo "STEAM-INSTALL-FAILED: $*"; exit 1; }
[ "$(id -u)" = 0 ] || fail "run as root"
WITH_STEAM=1
[ "${1:-}" = "--no-steam" ] && WITH_STEAM=0
export DEBIAN_FRONTEND=noninteractive
PKGS="mesa-vulkan-drivers vulkan-tools"
need=""
for p in $PKGS; do dpkg -s "$p" >/dev/null 2>&1 || need="$need $p"; done
if [ -n "$need" ]; then
    apt-get update >/var/tmp/steam-install-apt.log 2>&1 || fail "apt-get update (see /var/tmp/steam-install-apt.log)"
    apt-get install -y --no-install-recommends $need >>/var/tmp/steam-install-apt.log 2>&1 || fail "apt-get install$need"
fi
if [ "$WITH_STEAM" = 1 ] && ! dpkg -s steam-launcher >/dev/null 2>&1; then
    D=/var/tmp/steam_latest.deb
    curl -fsSL -o "$D" https://repo.steampowered.com/steam/archive/stable/steam_latest.deb || fail "cannot fetch steam_latest.deb"
    apt-get install -y "$D" >>/var/tmp/steam-install-apt.log 2>&1 || fail "installing steam_latest.deb"
    rm -f "$D"
fi
vulkaninfo --summary 2>/dev/null | grep -q "apiVersion *= *1\.[4-9]" || fail "vulkaninfo does not report Vulkan 1.4"
echo STEAM-INSTALL-OK
