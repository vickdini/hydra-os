#!/bin/bash
# Integration test of hydra-nm against Ubuntu 26.04's real nmcli (wave 23, 23-N). Runs as
# root in WSL: builds the stand-in inside the chroot /opt/u2604, takes nmcli and libnm from
# Ubuntu's packages (apt-get download, cached in /var/cache/hydra-nm-test of the WSL disk,
# unpacked into the temporary directory: nothing is installed), starts a private bus as the
# "system bus" and hydra-nm with the fake Wi-Fi driver, then drives it (tests/hydra-nm/inner.sh).
# Nothing outside the temporary directory is changed (the chroot's /proc, /sys, /dev are
# mounted if they are not).
set -e
rc=0
R=/opt/u2604
SRC="$(cd "$(dirname "$0")/../.." && pwd)"
mountpoint -q $R/proc || mount -t proc proc $R/proc
for m in sys dev dev/pts; do mountpoint -q $R/$m || mount --bind /$m $R/$m; done
T=$(mktemp -d $R/tmp/w23n-int.XXXXXX)
IN=${T#$R}
cleanup() {
    for e in /proc/[0-9]*/exe; do
        case "$(readlink "$e" 2>/dev/null)" in
        "$T/hydra-nm" | "$R/usr/bin/dbus-daemon") ;;
        *) continue ;;
        esac
        p=$(basename "$(dirname "$e")")
        # (only the bus started for this test: its command line names the test's config)
        if [ "$(readlink "$e")" = "$T/hydra-nm" ] || tr '\0' ' ' <"/proc/$p/cmdline" 2>/dev/null | grep -q "$IN/bus.conf"; then
            kill -KILL "$p" 2>/dev/null
        fi
    done
    rm -rf "$T"
}
trap cleanup EXIT
CACHE=/var/cache/hydra-nm-test
mkdir -p $CACHE
if ! ls $CACHE/network-manager_*.deb $CACHE/libnm0_*.deb >/dev/null 2>&1; then
    mkdir -p "$T/dl"
    chroot $R bash -c "cd $IN/dl && apt-get download network-manager libnm0" >/dev/null
    cp "$T"/dl/*.deb $CACHE/
fi
mkdir -p "$T/nm"
for d in $CACHE/network-manager_*.deb $CACHE/libnm0_*.deb; do dpkg -x "$d" "$T/nm"; done
cp "$SRC/userland/hydra-nm/hydra-nm.c" "$SRC/userland/hydra-nm/nmcore.h" "$SRC/tests/hydra-nm/inner.sh" "$T/"
chroot $R gcc -O2 -Wno-format-truncation -o "$IN/hydra-nm" "$IN/hydra-nm.c" -I/usr/include/dbus-1.0 \
    -I/usr/lib/x86_64-linux-gnu/dbus-1.0/include -ldbus-1
chroot $R /usr/bin/env -i PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin LANG=C.UTF-8 \
    T="$IN" /bin/bash "$IN/inner.sh" || rc=$?
exit ${rc:-0}
