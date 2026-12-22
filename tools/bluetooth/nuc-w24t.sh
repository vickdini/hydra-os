#!/bin/bash
# nuc-w24t.sh HOST install|check|scan|paired (wave 24, group 24-T): Bluetooth on the NUC over SSH. Run from
# the tree in WSL as root (tools/remote/nuc-run.sh as hydra-lab with sudo; key options as nuc-run.sh's:
# HYDRA_LAB_KEY, HYDRA_LAB_KNOWN_HOSTS). The RTL8821CU stick must be plugged in.
#   install  copies tools/bluetooth/install-bluetooth.sh and runs it (bluez, bluedevil, firmware check;
#            starts bluetoothd; last line HYDRA-BLUETOOTH OK)
#   check    the Bluetooth service's log lines (controller, Realtek firmware download, version), hci0 and
#            rfkill in sysfs, btmgmt info, hciconfig (if installed), bluetoothctl show, bluetoothd's log
#   scan     powers the adapter on and scans 15 s (bluetoothctl), lists what it found
#   paired   the paired devices and their link key types (keys not shown)
set -u
TREE=$(cd "$(dirname "$0")/../.." && pwd)
H=${1:?usage: nuc-w24t.sh HOST install|check|scan|paired}
RUN="$TREE/tools/remote/nuc-run.sh"
case ${2:-} in
install)
    s=$(sha256sum "$TREE/tools/bluetooth/install-bluetooth.sh" | cut -d' ' -f1)
    $RUN "$H" "mkdir -p ~/w24t && cat > ~/w24t/install-bluetooth.sh && sha256sum ~/w24t/install-bluetooth.sh" < "$TREE/tools/bluetooth/install-bluetooth.sh" | grep -q "^$s " || { echo "COPY FAILED"; exit 1; }
    $RUN "$H" "sudo bash ~/w24t/install-bluetooth.sh 2>&1 | tail -20"
    ;;
check)
    $RUN "$H" "sudo dmesg 2>/dev/null | grep -a -E '\[bt\]|bt_driver|Bluetooth' | tail -25; ls -l /sys/class/bluetooth/ /sys/class/rfkill/ 2>&1; cat /sys/class/rfkill/rfkill0/soft /sys/class/rfkill/rfkill0/hard 2>&1; sudo timeout 15 btmgmt info 2>&1 | head -12; command -v hciconfig >/dev/null && hciconfig -a 2>&1 | head -12; timeout 10 bluetoothctl show 2>&1 | head -14; sudo tail -15 /run/bluetooth/hydra-bluetoothd.log 2>&1"
    ;;
scan)
    $RUN "$H" "{ echo 'power on'; sleep 2; echo 'scan on'; sleep 15; echo 'scan off'; sleep 1; echo devices; sleep 1; echo quit; } | timeout 40 bluetoothctl 2>&1 | sed 's/\x1b\[[0-9;]*[a-zA-Z]//g' | tr -d '\r' | grep -E 'NEW|Device|Discovery|power|Failed|rror' | sort -u | head -40"
    ;;
paired)
    $RUN "$H" "timeout 10 bluetoothctl devices Paired; sudo sh -c 'grep -H -A2 \"^\\[LinkKey\\]\" /var/lib/bluetooth/*/*/info 2>/dev/null' | grep -v '^--' | sed 's/Key=.*/Key=(hidden)/'"
    ;;
*) echo "usage: nuc-w24t.sh HOST install|check|scan|paired"; exit 2 ;;
esac
