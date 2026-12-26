#!/bin/bash
# w28-f (docs/nuc-fixes-w28.md): the pool-side changes of wave 28 group F on an installed
# Hydra (the NUC). Run as root in Hydra's Ubuntu root from a copy of the tree's tools/ and
# tests/containers/bootdocker.sh in a private directory of the lab user (not /tmp):
#
#   ssh USER@HOST 'rm -rf ~/w28f && mkdir -m 700 ~/w28f' &&
#       scp -r tools tests/containers/bootdocker.sh USER@HOST:w28f/ &&
#       ssh USER@HOST 'sudo bash ~/w28f/tools/remote/w28f-nuc-install.sh'
#
# 1. Docker (if installed): hydra-docker-start with its own containerd socket, stopping any
#    other containerd of Docker's; containerd.service's drop-in (an "active" no-op) written again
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
    # (review 1: a running docker.service keeps the old start; it is not restarted here, the
    # containers in it would go)
    if [ "$(systemctl is-active docker.service 2>/dev/null)" = active ]; then
        echo "NOTE: docker.service still runs the old hydra-docker-start: the new one takes effect at the next boot (reboot: in the VM a stop/start after a drop-in change and daemon-reload timed out)"
    fi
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
