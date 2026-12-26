#!/bin/bash
# hydra-update refresh (w28-u): Bluetooth's Hydra files (as w27f-nuc-install.sh did): the
# status tool always; install-bluetooth.sh again when it installed Bluetooth here (it only
# rewrites what is there; its packages are installed already, so no apt run).
T=/usr/share/hydra/tools
install -m 755 "$T/bluetooth/hydra-bt-status.sh" /usr/local/sbin/hydra-bt-status.sh || { echo "FAILED: hydra-bt-status.sh"; exit 1; }
if [ -e /usr/lib/hydra-bluetooth/obexd ]; then
    bash "$T/bluetooth/install-bluetooth.sh" > /var/log/hydra-update-bluetooth.log 2>&1 || { tail -3 /var/log/hydra-update-bluetooth.log; echo "FAILED: install-bluetooth.sh"; exit 1; }
    echo "bluetooth refreshed ($(tail -1 /var/log/hydra-update-bluetooth.log))"
else
    echo "hydra-bt-status.sh refreshed; Bluetooth not installed by install-bluetooth.sh: rest skipped"
fi
