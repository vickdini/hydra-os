#!/bin/bash
# w21-u: the guest side of kde-plug-test.sh (root, Ubuntu chroot). plug-check.sh STAGE
# Every line starts with PLUGCHK.
o() { echo "PLUGCHK $*"; }
u() { sudo -u hydra DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/1000/bus "$@"; }
mnt() { grep -c " $1 " /proc/self/mounts; }
case "$1" in
install)
  # tools/automount from the test's HTTP server, installed as the deploy does; the screen
  # locker off for the test user (a locked screen would eat the clicks)
  mkdir -p /tmp/am && cd /tmp/am && for f in hydra-media-open install-automount.sh; do curl -s "http://10.0.2.2:$2/$f" -o $f; done
  bash /tmp/am/install-automount.sh 2>&1 | tail -1 | sed 's/^/PLUGCHK install: /'
  sudo -u hydra kwriteconfig6 --file kscreenlockerrc --group Daemon --key Autolock false
  sudo -u hydra kwriteconfig6 --file kscreenlockerrc --group Daemon --key LockOnResume false
  o "kded5rc of hydra: $(tr '\n' ' ' < /home/hydra/.config/kded5rc 2>/dev/null)";;
prep)
  # a fresh FAT inside the BitLocker stick (cryptsetup's test image's own is unusable)
  s=$(lsblk -nrpo NAME,FSTYPE | awk '$2=="BitLocker"{print $1}' | head -1)
  printf anaconda | cryptsetup bitlkOpen $s ps && mkfs.vfat -n BITLKSTICK /dev/mapper/ps >/dev/null && mkdir -p /tmp/pm && mount /dev/mapper/ps /tmp/pm && echo "hello from a BitLocker To Go stick" > /tmp/pm/hello-stick.txt && umount /tmp/pm; cryptsetup close ps
  o "prep $s done: mappings '$(ls /dev/mapper | grep -v control | tr '\n' ' ')'";;
session)
  o "automounter loaded: $(u qdbus6 org.kde.kded6 /kded org.kde.kded6.loadedModules | grep -c device_automounter)"
  o "helper running: $(pgrep -fc /usr/local/bin/hydra-media-open)";;
plain)
  # the plain FAT stick was plugged in: mounted by KDE, the file manager opened on it
  o "plain mounted: $(mnt /run/media/hydra/PLAINSTICK)"
  o "plain file: $(cat /run/media/hydra/PLAINSTICK/hello-plain.txt 2>&1)"
  o "file manager on it: $(pgrep -af dolphin | grep -c PLAINSTICK)"
  o "internal mounted: $(grep -c "^$(blkid -L INTERNALFS) " /proc/self/mounts)"
  # the stick removed for the next step (unmount + power off, as Safely Remove)
  d=$(blkid -L PLAINSTICK); timeout 30 udisksctl unmount --no-user-interaction -b $d >/dev/null 2>&1; timeout 30 udisksctl power-off --no-user-interaction -b ${d%1} >/dev/null 2>&1
  pkill -x dolphin
  o "plain removed: $(mnt /run/media/hydra/PLAINSTICK)";;
bitlk)
  # the BitLocker stick was plugged in, its unlock dialog came up by itself, the password
  # typed: unlocked, mounted, the file manager on it; the cleartext device hidden
  d=$(blkid -L BITLKSTICK)
  info=$(udisksctl info -b $d)
  o "unlocked: $d backing $(echo "$info" | sed -n "s/^ *CryptoBackingDevice: *'\(.*\)'/\1/p") mounted at '$(echo "$info" | sed -n 's/^ *MountPoints: *//p')'"
  o "cleartext HintIgnore: $(echo "$info" | sed -n 's/^ *HintIgnore: *//p')"
  o "bitlk file: $(cat /run/media/hydra/BITLKSTICK/hello-stick.txt 2>&1)"
  o "file manager on it: $(pgrep -af dolphin | grep -c BITLKSTICK)"
  o "internal mounted: $(grep -c "^$(blkid -L INTERNALFS) " /proc/self/mounts)";;
ejected)
  # after the stick's eject in Dolphin's Places panel: unmounted and locked (no mapping)
  o "after eject: mounted $(mnt /run/media/hydra/BITLKSTICK), mappings '$(ls /dev/mapper | grep -v control | tr '\n' ' ')'"
  # w23-u: and powered off (udisks2's PowerOff through the USB device's sysfs `remove`)
  o "after eject: USB disks $(lsblk -dn -o TRAN | grep -c usb)";;
disable)
  # review 1: automounting switched off as System Settings does it (AutomountEnabled), the
  # module reloaded (what the next login does: it unloads itself)
  sudo -u hydra kwriteconfig6 --file kded_device_automounterrc --group General --key AutomountEnabled false
  u qdbus6 org.kde.kded6 /kded org.kde.kded6.unloadModule device_automounter >/dev/null
  u qdbus6 org.kde.kded6 /kded org.kde.kded6.loadModule device_automounter >/dev/null; sleep 3
  o "switched off: automounter loaded $(u qdbus6 org.kde.kded6 /kded org.kde.kded6.loadedModules | grep -c device_automounter)";;
off)
  # the plain stick plugged in again with automounting off: not mounted, no window
  o "off: plain mounted $(mnt /run/media/hydra/PLAINSTICK), file manager $(pgrep -af dolphin | grep -c PLAINSTICK)";;
installer)
  # review 1, M3: an admin's own file in the installer's place is kept (install, --remove)
  cd /tmp/am
  printf '[General]\nOpenFileManager=false\n' > /etc/xdg/hydra-media-openrc
  bash install-automount.sh | grep -c "hydra-media-openrc is not this script's: kept" | sed 's/^/PLUGCHK installer kept on install: /'
  # the autostart entry as the first version wrote it (no mark): still removed
  printf '[Desktop Entry]\nType=Application\nName=Open plugged-in drives\nComment=Opens the file manager on a USB stick when it is plugged in (Hydra)\nExec=/usr/local/bin/hydra-media-open\nOnlyShowIn=KDE;\nNoDisplay=true\nX-KDE-autostart-phase=2\n' > /etc/xdg/autostart/hydra-media-open.desktop
  bash install-automount.sh --remove | tail -1 | sed 's/^/PLUGCHK installer: /'
  o "installer after remove: admin file $(grep -c OpenFileManager=false /etc/xdg/hydra-media-openrc), ours $(ls /etc/xdg/kded_device_automounterrc /usr/local/bin/hydra-media-open /etc/xdg/autostart/hydra-media-open.desktop 2>/dev/null | wc -l), kded5rc block $(cat /etc/xdg/kded5rc 2>/dev/null | grep -c device_automounter)";;
final)
  o "internal mounted: $(grep -c "^$(blkid -L INTERNALFS) " /proc/self/mounts)"
  o "end";;
esac
