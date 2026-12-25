#!/bin/bash
# The Bluetooth service's status text (MSG_BT_STATUS) from a root shell, e.g. over SSH on the
# NUC (wave 27, 27-F): the transport (usb VID:PID interface N, IN errors, OUT failures), the
# firmware the set-up loaded, the last set-up error, why a device was ignored, the failed
# set-ups and the host stack's state. Goes through the Wi-Fi control device (1:251, request
# B), which needs CAP_NET_ADMIN.
#   sudo bash tools/bluetooth/hydra-bt-status.sh
set -e
d=$(mktemp -d /run/hydra-bt-status.XXXXXX)
trap 'rm -rf "$d"' EXIT
mknod -m 600 "$d/w" c 1 251
exec 3<>"$d/w"
if ! printf 'B' >&3 2>/dev/null; then
    echo "no answer: the Bluetooth service does not run (ENODEV: no adapter seen yet, or a kernel before w27-f)" >&2
    exit 1
fi
cat <&3
