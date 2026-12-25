#!/bin/bash
# w27-f (docs/nuc-fixes-w27.md): the pool-side changes of wave 27 group F on an installed Hydra
# (the NUC). Run as root in Hydra's Ubuntu root from a copy of the tree's tools/ directory:
#
#   scp -r tools USER@HOST:/tmp/w27f-tools && ssh USER@HOST sudo bash /tmp/w27f-tools/remote/w27f-nuc-install.sh
#
# 1. the Plasma start script of the remote desktop (LockOnStart only for the boot's autologin)
# 2. /usr/local/sbin/hydra-bt-status.sh (bt-hci's status text, through 1:251 request B)
# 3. the obexd wrapper with its start backoff (re-runs install-bluetooth.sh, if Bluetooth is
#    installed: it only rewrites what is there)
# 4. hydra-docker-start with the daemons' stdin from /dev/null (re-runs install-services.sh
#    docker, if Docker is installed)
# The kernel and the drivers come with the boot files (nuc-stage-bin.sh), as do ptyjob.elf and
# imgdecode.elf (\bin). Ends with W27F-INSTALL-OK.
set -u
T=$(cd "$(dirname "$0")/.." && pwd)
[ "$(id -u)" = 0 ] || { echo "W27F-INSTALL-FAIL: run as root"; exit 1; }
E=/etc/xdg/plasma-workspace/env/hydra-rdp.sh
if [ -f $E ]; then
    install -m 644 "$T/rdp/root$E" $E && echo "installed $E" || { echo "W27F-INSTALL-FAIL: $E"; exit 1; }
else
    echo "no $E (remote desktop not installed): skipped"
fi
install -m 755 "$T/bluetooth/hydra-bt-status.sh" /usr/local/sbin/hydra-bt-status.sh || { echo "W27F-INSTALL-FAIL: hydra-bt-status.sh"; exit 1; }
echo "installed /usr/local/sbin/hydra-bt-status.sh"
if [ -e /usr/lib/hydra-bluetooth/obexd ]; then
    bash "$T/bluetooth/install-bluetooth.sh" || { echo "W27F-INSTALL-FAIL: install-bluetooth.sh"; exit 1; }
else
    echo "no obexd wrapper (Bluetooth not installed by install-bluetooth.sh): skipped"
fi
if [ -e /usr/local/sbin/hydra-docker-start ]; then
    bash "$T/services/install-services.sh" docker || { echo "W27F-INSTALL-FAIL: install-services.sh docker"; exit 1; }
else
    echo "no hydra-docker-start (Docker not installed): skipped"
fi
echo W27F-INSTALL-OK
