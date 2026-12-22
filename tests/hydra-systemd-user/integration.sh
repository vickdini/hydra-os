#!/bin/bash
# Integration test of hydra-systemd-user against Ubuntu 26.04's real systemctl 259
# (wave 22, 22-S). Runs as root in WSL: builds the stand-in inside the chroot /opt/u2604,
# starts a private session bus there (dbus-run-session) with HOME/XDG dirs in a temporary
# directory, and drives test units with `systemctl --user`. Nothing outside the temporary
# directory is changed (the chroot's /proc, /sys, /dev are mounted if they are not).
set -e
rc=0
R=/opt/u2604
SRC="$(cd "$(dirname "$0")/../.." && pwd)"
mountpoint -q $R/proc || mount -t proc proc $R/proc
for m in sys dev dev/pts; do mountpoint -q $R/$m || mount --bind /$m $R/$m; done
T=$(mktemp -d $R/tmp/w22s-int.XXXXXX)
IN=${T#$R}
cleanup() { # (a stand-in left running: found by its binary)
    for e in /proc/[0-9]*/exe; do
        [ "$(readlink "$e" 2>/dev/null)" = "$T/hsu" ] && kill -KILL "$(basename "$(dirname "$e")")" 2>/dev/null
    done
    rm -rf "$T"
}
trap cleanup EXIT
cp "$SRC/userland/hydra-logind/hydra-systemd-user.c" "$SRC/userland/hydra-logind/sdunit.h" "$SRC/userland/hydra-logind/sdsystem.h" "$T/"
cp "$SRC/userland/hydra-logind/hydra-journalctl" "$T/journalctl" 2>/dev/null || true
cp "$SRC/userland/hydra-logind/hydra-power" "$T/hydra-power"
cp "$SRC/tests/hydra-systemd-user/inner.sh" "$T/"
chroot $R gcc -O2 -Wno-format-truncation -o "$IN/hsu" "$IN/hydra-systemd-user.c" -I/usr/include/dbus-1.0 \
    -I/usr/lib/x86_64-linux-gnu/dbus-1.0/include -ldbus-1
mkdir -p "$T/home/.config/systemd/user" "$T/run"
chmod 700 "$T/run"
chroot $R /usr/bin/env -i PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin \
    HOME="$IN/home" XDG_RUNTIME_DIR="$IN/run" XDG_CONFIG_HOME="$IN/home/.config" LANG=C.UTF-8 \
    SYSTEMD_OFFLINE=0 SYSTEMD_PAGER= SYSTEMD_COLORS=0 T="$IN" \
    /usr/bin/dbus-run-session -- /bin/bash "$IN/inner.sh" || rc=$?
exit ${rc:-0}
