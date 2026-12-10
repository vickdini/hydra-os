#!/bin/bash
# Adds i386 multiarch to the pool's Ubuntu root and installs the 32-bit base libraries, so
# dynamically linked 32-bit (i386) Linux programs run (wave 16, group 16-I; Steam stage S2).
# Run INSIDE the Ubuntu root, as root, with the network up:
#
#   install-i386.sh [EXTRA-PACKAGE...]
#
# - Installs the packages in PACKAGES below (plus any given), all :i386.
# - Idempotent: an architecture already added and packages already installed are left as
#   they are; apt only fetches what is missing.
# - Checks the result: the i386 loader (/lib/ld-linux.so.2) and libc are in place.
# - The last line is I386-OK on success, I386-FAILED: <why> otherwise.
set -u
# The 32-bit base: the C library and loader, the C++ runtime, zlib. (Steam's own list,
# libGL and friends, comes with stage S2 part 2.)
PACKAGES="libc6:i386 libgcc-s1:i386 libstdc++6:i386 zlib1g:i386"
fail() { echo "I386-FAILED: $*"; exit 1; }
[ "$(id -u)" = 0 ] || fail "run as root"
command -v dpkg >/dev/null && command -v apt-get >/dev/null || fail "no dpkg/apt-get: not the Ubuntu root?"
[ "$(dpkg --print-architecture)" = amd64 ] || fail "the root is not amd64"
for p in "$@"; do
    case "$p" in
    *[!A-Za-z0-9.+:-]*|-*) fail "bad package name '$p'" ;;
    *:i386) PACKAGES="$PACKAGES $p" ;;
    *) PACKAGES="$PACKAGES $p:i386" ;;
    esac
done
export DEBIAN_FRONTEND=noninteractive

if dpkg --print-foreign-architectures | grep -qx i386; then
    echo "i386 already a foreign architecture"
else
    dpkg --add-architecture i386 || fail "dpkg --add-architecture i386"
    echo "added i386"
fi

MISSING=""
for p in $PACKAGES; do
    dpkg-query -W -f='${Status}' "$p" 2>/dev/null | grep -q "install ok installed" || MISSING="$MISSING $p"
done
if [ -z "$MISSING" ]; then
    echo "already installed: $PACKAGES"
else
    echo "installing:$MISSING"
    apt-get update -q >/var/tmp/hydra-i386-update.log 2>&1 || { tail -5 /var/tmp/hydra-i386-update.log; fail "apt-get update"; }
    # shellcheck disable=SC2086
    apt-get install -y -q --no-install-recommends $MISSING >/var/tmp/hydra-i386-install.log 2>&1 || { tail -10 /var/tmp/hydra-i386-install.log; fail "apt-get install$MISSING"; }
fi

[ -e /lib/ld-linux.so.2 ] || fail "no /lib/ld-linux.so.2 after the install"
[ -e /usr/lib/i386-linux-gnu/libc.so.6 ] || [ -e /lib/i386-linux-gnu/libc.so.6 ] || fail "no i386 libc.so.6"
for p in $PACKAGES; do
    dpkg-query -W -f='${Status}' "$p" 2>/dev/null | grep -q "install ok installed" || fail "$p is not installed"
done
echo "i386 packages: $(dpkg-query -W -f='${binary:Package} ' $PACKAGES 2>/dev/null)"
echo I386-OK
