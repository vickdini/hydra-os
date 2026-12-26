#!/bin/bash
# hydra-update refresh (w28-u): the remote desktop's Hydra files (tools/rdp/root), when the
# remote desktop is installed here (install-rdp.sh). Its settings (/etc/hydra/rdp) stay.
T=/usr/share/hydra/tools
[ -e /usr/local/sbin/hydra-rdp ] || { echo "remote desktop not installed: skipped"; exit 0; }
cp -a "$T/rdp/root/." / || { echo "FAILED: copy"; exit 1; }
chmod 755 /usr/local/sbin/hydra-rdp /usr/local/libexec/hydra-rdp-session /usr/local/libexec/hydra-rdp-gate /etc/xdg/plasma-workspace/shutdown/hydra-rdp-stop.sh
echo "remote desktop files refreshed"
