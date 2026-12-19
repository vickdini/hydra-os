#!/bin/bash
# w20-k: the guest side of kde-test.sh (root, Ubuntu chroot). kde-check.sh prep|mounted|replugged
case "$1" in
prep)
  # fresh file systems in both BitLocker volumes (cryptsetup's test images' own are unusable)
  s=$(lsblk -nrpo NAME,TRAN | awk '$2=="usb"{print $1}')1
  printf anaconda | cryptsetup bitlkOpen $s ps && mkfs.vfat -n BITLKSTICK /dev/mapper/ps >/dev/null && mkdir -p /tmp/pm && mount /dev/mapper/ps /tmp/pm && echo "hello from a BitLocker To Go stick" > /tmp/pm/hello-stick.txt && umount /tmp/pm; cryptsetup close ps
  printf anaconda | cryptsetup bitlkOpen /dev/sdb1 pi && mkntfs -Q -F -L BITLKDISK /dev/mapper/pi >/dev/null && mount -t ntfs-3g /dev/mapper/pi /tmp/pm && echo "hello from a BitLocker partition" > /tmp/pm/hello-disk.txt && umount /tmp/pm; cryptsetup close pi
  # w21-u: no automount on plug-in for the test user (the replug step unlocks from Dolphin)
  sudo -u hydra kwriteconfig6 --file kded_device_automounterrc --group General --key AutomountOnPlugin false
  echo "KDECHK prep done";;
mounted)
  # both unlocked and mounted from Dolphin: udisks2 knows the mounts, the files read, the user writes
  for l in BITLKSTICK BITLKDISK; do
    d=$(blkid -L $l); mp=$(udisksctl info -b $d | sed -n 's/^ *MountPoints: *//p')
    back=$(udisksctl info -b $d | sed -n "s/^ *CryptoBackingDevice: *'\(.*\)'/\1/p")
    echo "KDECHK $l: $d backing $back mounted at '$mp'"
  done
  cat /run/media/hydra/BITLKSTICK/hello-stick.txt /run/media/hydra/BITLKDISK/hello-disk.txt | sed 's/^/KDECHK read: /'
  head -c 3000000 /dev/urandom > /tmp/kde.dat; sha256sum < /tmp/kde.dat | cut -c1-64 > /var/tmp/kde.sum
  sudo -u hydra cp /tmp/kde.dat /run/media/hydra/BITLKSTICK/written.dat && sudo -u hydra cp /tmp/kde.dat /run/media/hydra/BITLKDISK/written.dat && sync && echo "KDECHK written as hydra: $(cat /var/tmp/kde.sum)";;
removed)
  # after the stick's Safely Remove: its mapping is gone (locked), the partition's stays
  ls /dev/mapper | grep -q G:_10_18 && echo "KDECHK after Safely Remove: the stick is still mapped" || echo "KDECHK after Safely Remove: no stick mapping";;
replugged)
  # after Safely Remove, a replug and unlocking again in Dolphin: the file is there
  echo "KDECHK dm devices: $(ls /sys/block | grep dm- | tr '\n' ' ')"
  w=$(cat /var/tmp/kde.sum)
  for f in /run/media/hydra/BITLKSTICK/written.dat /run/media/hydra/BITLKDISK/written.dat; do
    [ "$(sha256sum < $f | cut -c1-64)" = "$w" ] && echo "KDECHK $f same" || echo "KDECHK $f DIFFERS"
  done;;
esac
