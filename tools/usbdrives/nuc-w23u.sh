#!/bin/bash
# nuc-w23u.sh HOST install|speed DEV SERIAL|BYTES|info (wave 23, group 23-U): run from the tree in WSL as root,
# over SSH (tools/remote/nuc-run.sh as hydra-lab with sudo; key options as nuc-run.sh's:
# HYDRA_LAB_KEY, HYDRA_LAB_KNOWN_HOSTS).
#   install    copies install-usb-drives.sh and fusefat hydra4 (DEB=PATH, default
#              scratch/w23pay/fusefat_0.3+dfsg-1build2hydra4_amd64.deb) and installs it
#              (install-usb-drives.sh --deb ...; last line HYDRA-USB-DRIVES OK)
#   speed DEV EXP [--force]  runs speed-check.sh on the stick DEV (e.g. /dev/sdb): ERASES IT. A
#              person plugs in a stick that may be wiped; EXP is its serial or size in bytes from
#              `info`. Refused: not USB, anything mounted, an ESP, a Hydra/ZFS/pool label, EXP not
#              matching; without --force also a file system or BitLocker volume on it (review 2)
#   info       the USB disks, the kernel's "[blockdev] ... closed after writing" and eject/power-off lines, fusefat's
#              version
set -u
TREE=$(cd "$(dirname "$0")/../.." && pwd)
H=${1:?usage: nuc-w23u.sh HOST install|speed DEV SERIAL|BYTES|info}
RUN="$TREE/tools/remote/nuc-run.sh"
DEB=${DEB:-$TREE/scratch/w23pay/fusefat_0.3+dfsg-1build2hydra4_amd64.deb}
SUM=d5bdcc59fc8a26cee3c220e64fd664632c7de2c4337a3c0cddc03b9538769d9e
put() { # FILE: copied to ~/w23u on the NUC, checked
    local b s; b=$(basename "$1"); s=$(sha256sum "$1" | cut -d' ' -f1)
    $RUN "$H" "mkdir -p ~/w23u && cat > ~/w23u/$b && sha256sum ~/w23u/$b" < "$1" | grep -q "^$s " && echo "copied $b" || { echo "COPY FAILED $b"; exit 1; }
}
case ${2:-} in
install)
    [ "$(sha256sum "$DEB" | cut -d' ' -f1)" = $SUM ] || { echo "$DEB: not the hydra4 build ($SUM)"; exit 1; }
    put "$TREE/tools/usbdrives/install-usb-drives.sh"; put "$DEB"
    $RUN "$H" "cd ~/w23u && sudo bash install-usb-drives.sh --deb \$HOME/w23u/$(basename "$DEB") $SUM 2>&1 | tail -4; dpkg-query -W fusefat"
    ;;
speed)
    DEV=${3:?speed needs the stick's device and its serial or size: speed /dev/sdX SERIAL|BYTES (see info)}
    EXP=${4:?speed needs the stick's serial or size in bytes as info lists it (lsblk -dbo NAME,TRAN,SIZE,SERIAL)}
    [[ $DEV =~ ^/dev/sd[a-z]+$ ]] || { echo "$DEV: give the whole disk, /dev/sdX"; exit 1; }
    [[ $EXP =~ ^[A-Za-z0-9_.-]+$ ]] || { echo "$EXP: a serial or a size in bytes"; exit 1; }
    F=; [ "${5:-}" = --force ] && F=--force
    put "$TREE/tools/usbdrives/speed-check.sh"
    # (speed-check.sh refuses a non-USB disk, one with anything mounted, an ESP, a Hydra/ZFS
    # label or the pool's label, one whose serial and size both differ from EXP, and (review
    # 2) without --force one holding a file system or a BitLocker volume)
    $RUN "$H" "sudo bash ~/w23u/speed-check.sh $F $DEV $EXP 200 2>&1 | grep -E '^SPEED'; sudo dmesg 2>/dev/null | grep 'closed after writing' | tail -12"
    ;;
info)
    $RUN "$H" "lsblk -o NAME,TRAN,SIZE,MODEL,FSTYPE,MOUNTPOINT; lsblk -dbo NAME,TRAN,SIZE,SERIAL; dpkg-query -W fusefat; sudo dmesg 2>/dev/null | grep -E 'closed after writing|gathered writes|ejected:|power-off asked|powered off' | tail -20"
    ;;
*) echo "usage: nuc-w23u.sh HOST install|speed DEV SERIAL|BYTES|info"; exit 2 ;;
esac
