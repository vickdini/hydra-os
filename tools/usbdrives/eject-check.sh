#!/bin/bash
# eject-check.sh STAGE (wave 23, group 23-U): the guest side of usb-eject-test.sh (root, Ubuntu
# root). Every line starts with EJECTCHK.
o() { echo "EJECTCHK $*"; }
usb() { lsblk -dnpo NAME,TRAN | awk '$2=="usb"{print $1}' | head -1; }
n() { lsblk -dn -o TRAN | grep -c usb; }
# what is left of stick $1 (sdb): sysfs block entries and udisks2 objects (sdb, sdb1)
left() { echo "sysfs $(ls /sys/class/block | grep -cE "^$1[0-9]*$"), udisks $(gdbus introspect --system --dest org.freedesktop.UDisks2 --object-path /org/freedesktop/UDisks2/block_devices 2>/dev/null | grep -cE "node $1[0-9]*( |$)")"; }
case "$1" in
eject)
  # (the Ubuntu package eject, which udisks2's Eject runs: install-usb-drives.sh installs it;
  # here from the test's HTTP server when missing)
  if ! command -v eject >/dev/null && [ -n "$2" ]; then
    curl -s "http://10.0.2.2:$2/eject.deb" -o /tmp/eject.deb && dpkg -i /tmp/eject.deb >/dev/null 2>&1
    o "eject installed: $(dpkg-query -W -f='${Version}' eject 2>&1)"
  fi
  # what udisks2's Eject runs (Solid's eject of a removable stick): eject DEVICE
  s=$(usb); o "before eject: USB disks $(n) ($s)"
  out=$(eject -v $s 2>&1); rc=$?
  o "eject rc $rc: $(echo "$out" | tr '\n' ' ')"
  sleep 4; o "after eject: USB disks $(n)"
  o "after eject: left of ${s##*/}: $(left ${s##*/})";;
replug)
  o "after replug: USB disks $(n)";;
udisks)
  # udisks2's Eject as Solid calls it (as root here: no polkit question)
  s=$(usb); drv=$(udisksctl info -b $s | sed -n "s/^ *Drive: *'\(.*\)'/\1/p")
  o "udisks Eject: $(timeout 60 gdbus call --system --dest org.freedesktop.UDisks2 --object-path $drv --method org.freedesktop.UDisks2.Drive.Eject '{}' 2>&1 | tr '\n' ' ')"
  sleep 4; o "after udisks Eject: USB disks $(n)"
  o "after udisks Eject: left of ${s##*/}: $(left ${s##*/})"
  o "done";;
esac
