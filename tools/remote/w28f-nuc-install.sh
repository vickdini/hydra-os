#!/bin/bash
# w28-f (docs/nuc-fixes-w28.md): the pool-side changes of wave 28 group F on an installed
# Hydra (the NUC). Run as root in Hydra's Ubuntu root from a copy of the tree's tools/ and
# tests/containers/bootdocker.sh:
#
#   scp -r tools tests/containers/bootdocker.sh USER@HOST:/tmp/w28f/ &&
#       ssh USER@HOST sudo bash /tmp/w28f/tools/remote/w28f-nuc-install.sh
#
# 1. Docker (if installed): hydra-docker-start with its own containerd socket, stopping any
#    other containerd; containerd.service's drop-in (an "active" no-op) written again
#    (re-runs install-services.sh docker). The old state is printed first (was the drop-in
#    there?).
# 2. /usr/local/sbin/hydra-bootdocker: the boot-time Docker check (tests/containers/bootdocker.sh).
# The kernel and the drivers (e1000, Wi-Fi, Bluetooth, USB network, intel-gpu, net-server)
# come with the boot files (nuc-stage-bin.sh), as do killwait.elf and ptyjob.elf (\bin).
# Ends with W28F-INSTALL-OK.
set -u
H=$(cd "$(dirname "$0")/../.." && pwd)
T=$H/tools
[ "$(id -u)" = 0 ] || { echo "W28F-INSTALL-FAIL: run as root"; exit 1; }
if [ -e /usr/local/sbin/hydra-docker-start ]; then
    echo "before: containerd.service: $(ls -l /etc/systemd/system/containerd.service 2>&1 | cut -c1-120)"
    echo "before: drop-in: $(ls /etc/systemd/system/containerd.service.d/ 2>&1 | tr '\n' ' ')"
    echo "before: hydra-docker-start socket: $(grep -o '^sock=.*' /usr/local/sbin/hydra-docker-start)"
    echo "before: containerd processes: $(pgrep -x containerd | while read -r p; do echo "$p(ns $(readlink /proc/$p/ns/mnt), $(tr '\n' ' ' </proc/$p/cgroup))"; done | tr '\n' ' ')"
    bash "$T/services/install-services.sh" docker || { echo "W28F-INSTALL-FAIL: install-services.sh docker"; exit 1; }
    systemctl daemon-reload 2>/dev/null
    echo "after: containerd.service: $(ls -l /etc/systemd/system/containerd.service 2>&1 | cut -c1-120)"
else
    echo "no hydra-docker-start (Docker not installed): skipped"
fi
B=$H/bootdocker.sh
[ -f "$B" ] || B=$H/tests/containers/bootdocker.sh
if [ -f "$B" ]; then
    install -m 755 "$B" /usr/local/sbin/hydra-bootdocker && echo "installed /usr/local/sbin/hydra-bootdocker" || { echo "W28F-INSTALL-FAIL: hydra-bootdocker"; exit 1; }
else
    echo "W28F-INSTALL-FAIL: no bootdocker.sh next to tools/"; exit 1
fi
echo W28F-INSTALL-OK
