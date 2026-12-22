#!/bin/bash
# Host tests of Hydra's system manager (wave 25, 25-S; docs/systemd-system-units.md).
#   unit:        tests/hydra-systemd-system/sdsystem_test.c (system unit settings, [Socket],
#                classes and the boot's baseline, conditions, the install calls' change
#                list, the dependency logic: transactions, ordering, stop propagation),
#                built inside /opt/u2604 (libdbus) or on the host when it has libdbus
#   integration: tests/hydra-systemd-system/integration.sh, only as root with /opt/u2604
#                (real systemctl 259 against the stand-in in a mount namespace)
# Run from WSL as root:  bash tests/hydra-systemd-system/run.sh
set -e
cd "$(dirname "$0")/../.."
R=/opt/u2604
CF="-O1 -g -Wall -Wextra -Wno-unused-parameter -Wno-unused-function -Wno-sign-compare -Wno-format-truncation -fsanitize=address,undefined"
DB="-I/usr/include/dbus-1.0 -I/usr/lib/x86_64-linux-gnu/dbus-1.0/include -ldbus-1"
if [ -d $R/usr/include/dbus-1.0 ] && [ "$(id -u)" = 0 ]; then
    # (the sanitizers need the chroot's /proc)
    mountpoint -q $R/proc || mount -t proc proc $R/proc
    T=$(mktemp -d $R/tmp/w25s-unit.XXXXXX)
    trap 'rm -rf "$T"' EXIT
    mkdir -p "$T/userland/hydra-logind" "$T/tests/hydra-systemd-system"
    cp userland/hydra-logind/{hydra-systemd-user.c,sdunit.h,sdsystem.h} "$T/userland/hydra-logind/"
    cp tests/hydra-systemd-system/sdsystem_test.c "$T/tests/hydra-systemd-system/"
    IN=${T#$R}
    chroot $R gcc $CF -o "$IN/sdsystem_test" "$IN/tests/hydra-systemd-system/sdsystem_test.c" $DB
    chroot $R "$IN/sdsystem_test"
else
    OUT=$(mktemp -d /tmp/w25s-unit.XXXXXX)
    trap 'rm -rf "$OUT"' EXIT
    gcc $CF -o "$OUT/sdsystem_test" tests/hydra-systemd-system/sdsystem_test.c $DB
    "$OUT/sdsystem_test"
fi
if [ -x $R/usr/bin/systemctl ] && [ "$(id -u)" = 0 ] && [ "${SKIP_INTEGRATION:-0}" != 1 ]; then
    bash tests/hydra-systemd-system/integration.sh
else
    echo "integration: skipped (needs root and /opt/u2604)"
fi
