#!/bin/bash
# One request to the Wi-Fi driver over /dev/hydra-wifi (1:251) from a root shell, e.g. over
# SSH on the NUC (wave 25, 25-W; docs/wifi-plan.md 15.7). Prints the driver's answer.
#   sudo bash tools/wifi/hydra-wifi-req.sh S      the console's `wifi status` text
#   sudo bash tools/wifi/hydra-wifi-req.sh I      MSG_WIFI_INFO (key=value lines)
#   sudo bash tools/wifi/hydra-wifi-req.sh L      the networks heard (hydra-nm's list)
#   sudo bash tools/wifi/hydra-wifi-req.sh K DE   tell the driver the country (00: none)
#   sudo bash tools/wifi/hydra-wifi-req.sh B      the Bluetooth service's status (w27-f)
# Never send a passphrase with it (J): use nmcli, or the console's `wifi connect`.
set -e
case "${1:-}" in
S | I | L | R | C | D | B) req=$1 ;;
K) [[ "${2:-}" =~ ^[A-Za-z0-9]{2}$ ]] || { echo "usage: $0 K XX" >&2; exit 2; }; req=K$2 ;;
*) echo "usage: $0 S|I|L|R|C|D|K XX" >&2; exit 2 ;;
esac
d=$(mktemp -d /run/hydra-wifi-req.XXXXXX)
trap 'rm -rf "$d"' EXIT
mknod -m 600 "$d/w" c 1 251
exec 3<>"$d/w"
printf '%s' "$req" >&3
cat <&3
