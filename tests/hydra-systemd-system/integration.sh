#!/bin/bash
# Integration test of Hydra's system manager (hydra-systemd-user --system, wave 25, 25-S)
# against Ubuntu 26.04's real systemctl 259. Runs as root in WSL: builds the stand-in inside
# the chroot /opt/u2604 and runs it in a mount namespace of its own, where /run, the
# chroot's /etc/systemd/system (a copy), /var/lib/hydra-systemd, /var/log/hydra-systemd and
# /sys/fs/cgroup are temporary, with a private system bus. Nothing outside the temporary
# directory changes (the chroot's /proc, /sys, /dev are mounted if they are not).
set -e
R=/opt/u2604
SRC="$(cd "$(dirname "$0")/../.." && pwd)"
mountpoint -q $R/proc || mount -t proc proc $R/proc
for m in sys dev dev/pts; do mountpoint -q $R/$m || mount --bind /$m $R/$m; done
T=$(mktemp -d $R/tmp/w25s-int.XXXXXX)
IN=${T#$R}
cleanup() { # (a manager or unit left running: found by the binary or the test directory)
    for e in /proc/[0-9]*; do
        x=$(readlink "$e/exe" 2>/dev/null || true)
        c=$( { tr '\0' ' ' <"$e/cmdline"; } 2>/dev/null || true)
        case "$x $c" in *"$T/hsu"* | *"$IN/"*) kill -KILL "${e#/proc/}" 2>/dev/null || true ;; esac
    done
    rm -rf "$T"
}
trap cleanup EXIT
cp "$SRC/userland/hydra-logind/hydra-systemd-user.c" "$SRC/userland/hydra-logind/sdunit.h" "$SRC/userland/hydra-logind/sdsystem.h" "$T/"
cp "$SRC/userland/hydra-logind/hydra-journalctl" "$T/journalctl"
cp "$SRC/userland/hydra-logind/hydra-power" "$T/hydra-power"
cp "$SRC/tests/hydra-systemd-system/inner.sh" "$T/"
chroot $R gcc ${HSU_CFLAGS:--O2} -Wall -Wno-format-truncation -o "$IN/hsu" "$IN/hydra-systemd-user.c" -I/usr/include/dbus-1.0 \
    -I/usr/lib/x86_64-linux-gnu/dbus-1.0/include -ldbus-1
# (review 1: a fake polkit answering allow or deny, with a bus policy that lets root own its name)
cp "$SRC/tests/hydra-systemd-system/fake-polkit.c" "$T/"
chroot $R gcc -O1 -Wall -o "$IN/fake-polkit" "$IN/fake-polkit.c" -I/usr/include/dbus-1.0 \
    -I/usr/lib/x86_64-linux-gnu/dbus-1.0/include -ldbus-1
mkdir -p "$T/etc-system" "$T/varlib" "$T/varlog" "$T/etc-hydra" "$T/dbus-system.d"
cat >"$T/dbus-system.d/w25s-fake-polkit.conf" <<'CONF'
<!DOCTYPE busconfig PUBLIC "-//freedesktop//DTD D-BUS Bus Configuration 1.0//EN"
 "http://www.freedesktop.org/standards/dbus/1.0/busconfig.dtd">
<busconfig>
  <policy user="root"><allow own="org.freedesktop.PolicyKit1"/></policy>
  <policy context="default"><allow send_destination="org.freedesktop.PolicyKit1"/></policy>
</busconfig>
CONF
cp -a $R/etc/systemd/system/. "$T/etc-system/"
mkdir -p $R/var/lib/hydra-systemd $R/var/log/hydra-systemd $R/etc/hydra
rc=0
unshare -m --propagation private /bin/bash -c "
    set -e
    mount -t tmpfs tmpfs $R/run
    mount --bind $T/etc-system $R/etc/systemd/system
    mount --bind $T/varlib $R/var/lib/hydra-systemd
    mount --bind $T/varlog $R/var/log/hydra-systemd
    mount --bind $T/etc-hydra $R/etc/hydra
    mkdir -p $R/etc/dbus-1/system.d
    mount --bind $T/dbus-system.d $R/etc/dbus-1/system.d
    mount -t tmpfs tmpfs $R/sys/fs/cgroup
    chroot $R /usr/bin/env -i PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin LANG=C.UTF-8 \
        SYSTEMD_IGNORE_CHROOT=1 SYSTEMD_PAGER= SYSTEMD_COLORS=0 T=$IN /bin/bash $IN/inner.sh
" || rc=$?
[ "${KEEP_LOGS:-0}" = 1 ] && cp "$T"/*.log /tmp/ 2>/dev/null
exit $rc
