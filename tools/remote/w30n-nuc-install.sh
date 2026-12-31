#!/bin/bash
# w30-n (docs/nuc-fixes-w30.md): the pool-side change of wave 30 group N on an installed
# Hydra (the NUC). Run as root in Hydra's Ubuntu root from a copy of the tree's tools/ in a
# private directory of the lab user (not /tmp):
#
#   ssh USER@HOST 'rm -rf ~/w30n && mkdir -m 700 ~/w30n' &&
#       scp -r tools USER@HOST:w30n/ &&
#       ssh USER@HOST 'sudo bash ~/w30n/tools/remote/w30n-nuc-install.sh'
#
# 1. /usr/local/sbin/hydra-trial: `status` reads an arming from before per-boot records as
#    the old records say (REACHED from an old-format trial up line, else UNKNOWN said plainly).
# Everything else of 30-N comes with the boot files: the kernel (nuc-push.sh) and \bin
# (nuc-stage-bin.sh: e1000-driver, zfs-server, sound-server, lx-proc). The old file is kept
# as *.w30n-old. Ends with W30N-INSTALL-OK.
set -u
H=$(cd "$(dirname "$0")/../.." && pwd)
T=$H/tools
[ "$(id -u)" = 0 ] || { echo "W30N-INSTALL-FAIL: run as root"; exit 1; }
put() { # $1 source, $2 target
    [ -f "$1" ] || { echo "W30N-INSTALL-FAIL: no $1"; exit 1; }
    [ -e "$2" ] && [ ! -e "$2.w30n-old" ] && cp -p "$2" "$2.w30n-old"
    install -D -m 755 "$1" "$2" || { echo "W30N-INSTALL-FAIL: $2"; exit 1; }
    echo "installed $2 ($(sha256sum "$2" | cut -c1-12))"
}
put "$T/remote/root/usr/local/sbin/hydra-trial" /usr/local/sbin/hydra-trial
/usr/local/sbin/hydra-trial status
echo W30N-INSTALL-OK
