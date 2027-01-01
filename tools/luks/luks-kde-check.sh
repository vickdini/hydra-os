#!/bin/bash
# w31-s: the guest side of luks-kde-test.sh (root, Ubuntu chroot; esp/bin/lukskde.chk):
# luks-kde-check.sh prep|mounted|removed|replugged
keys() { grep -c 'cryptsetup:' /proc/keys; }
case "$1" in
prep)
  # a LUKS2 stick (Argon2id, FAT: 512-byte sectors, fusefatfs reads no others) and a LUKS1
  # partition (NTFS) on the second disk, password "anaconda"
  s=$(lsblk -nrpo NAME,TRAN | awk '$2=="usb"{print $1}')1
  d=$(lsblk -dnbpo NAME,SIZE,TRAN | awk '$2 == 268435456 && $3 != "usb" {print $1}')1
  printf anaconda > /tmp/pw
  cryptsetup luksFormat -q --type luks2 --pbkdf argon2id --iter-time 1000 --sector-size 512 --key-file /tmp/pw $s &&
    cryptsetup open --key-file /tmp/pw $s ps && mkfs.vfat -n LUKSSTICK /dev/mapper/ps >/dev/null && mkdir -p /tmp/pm && mount /dev/mapper/ps /tmp/pm && echo "hello from a LUKS2 stick" > /tmp/pm/hello-stick.txt && umount /tmp/pm; cryptsetup close ps
  cryptsetup luksFormat -q --type luks1 --iter-time 500 --key-file /tmp/pw $d &&
    cryptsetup open --key-file /tmp/pw $d pi && mkntfs -Q -F -L LUKSDISK /dev/mapper/pi >/dev/null && mount -t ntfs-3g /dev/mapper/pi /tmp/pm && echo "hello from a LUKS1 partition" > /tmp/pm/hello-disk.txt && umount /tmp/pm; cryptsetup close pi
  rm -f /tmp/pw
  cryptsetup luksUUID $s > /var/tmp/luks-stick.uuid
  echo "KDECHK stick $s: $(cryptsetup luksDump $s | sed -n 's/^Version:\s*/LUKS/p;s/^\s*PBKDF:\s*//p;s/^\s*Memory:\s*/memory /p' | head -3 | tr '\n' ' ')"
  echo "KDECHK disk $d: $(cryptsetup luksDump $d | sed -n 's/^Version:\s*/LUKS/p;s/^Hash spec:\s*/pbkdf2 /p' | head -2 | tr '\n' ' ')"
  sudo -u hydra kwriteconfig6 --file kded_device_automounterrc --group General --key AutomountOnPlugin false
  echo "KDECHK prep done";;
mounted)
  # both unlocked and mounted from Dolphin: udisks2 knows the mounts, the files read, the user
  # writes; the stick's table names its key in the keyring (LUKS2) and no key is left there
  for l in LUKSSTICK LUKSDISK; do
    d=$(blkid -L $l); mp=$(udisksctl info -b $d | sed -n 's/^ *MountPoints: *//p')
    back=$(udisksctl info -b $d | sed -n "s/^ *CryptoBackingDevice: *'\(.*\)'/\1/p")
    key=$(dmsetup table $(cat /sys/block/$(basename $(readlink -f $d))/dm/name) | awk '{print $5}')
    echo "KDECHK $l: $d backing $back mounted at '$mp', table key ${key:0:16}"
  done
  echo "KDECHK keyring: $(keys) cryptsetup keys left"
  cat /run/media/hydra/LUKSSTICK/hello-stick.txt /run/media/hydra/LUKSDISK/hello-disk.txt | sed 's/^/KDECHK read: /'
  head -c 3000000 /dev/urandom > /tmp/kde.dat; sha256sum < /tmp/kde.dat | cut -c1-64 > /var/tmp/kde.sum
  sudo -u hydra cp /tmp/kde.dat /run/media/hydra/LUKSSTICK/written.dat && sudo -u hydra cp /tmp/kde.dat /run/media/hydra/LUKSDISK/written.dat && sync && echo "KDECHK written as hydra: $(cat /var/tmp/kde.sum)";;
removed)
  ls /dev/mapper | grep -q "luks-$(cat /var/tmp/luks-stick.uuid)" && echo "KDECHK after Safely Remove: the stick is still mapped" || echo "KDECHK after Safely Remove: no stick mapping"
  echo "KDECHK keyring after lock: $(keys) cryptsetup keys left";;
replugged)
  echo "KDECHK dm devices: $(ls /sys/block | grep dm- | tr '\n' ' ')"
  w=$(cat /var/tmp/kde.sum)
  for f in /run/media/hydra/LUKSSTICK/written.dat /run/media/hydra/LUKSDISK/written.dat; do
    [ "$(sha256sum < $f | cut -c1-64)" = "$w" ] && echo "KDECHK $f same" || echo "KDECHK $f DIFFERS"
  done;;
esac
