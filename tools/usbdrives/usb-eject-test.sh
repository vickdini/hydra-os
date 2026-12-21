#!/bin/bash
# usb-eject-test.sh (wave 23, group 23-U): a USB stick's eject powers it off, in a VM. Runs in WSL
# as root. Boots this tree's ISO into the Hydra shell on an overlay of the pool with QEMU's xHCI
# and a small usb-storage stick (console login at the greeter); the guest side is tools/usbdrives/eject-check.sh (fetched over
# QEMU's user network):
#   1. `eject -v /dev/sdX` (what udisks2's Eject runs): the stick leaves lsblk
#   2. the stick pulled and plugged in again (QMP): it is back
#   3. udisks2's Eject over D-Bus (as Solid calls it after "Safely remove"): gone again
# Output: scratch/usbeject.log (serial log), EJECTCHK lines, USB-EJECT-TEST OK|FAIL.
R=/opt/u2604
TREE=$(cd "$(dirname "$0")/../.." && pwd)
TAG=$(basename "$TREE" | tr -d -c 'a-z0-9')eject
D=$R/tmp/$TAG
PORT=${PORT:-18942}
mountpoint -q $R/proc || mount -t proc proc $R/proc
for m in sys dev dev/pts; do mountpoint -q $R/$m || mount --bind /$m $R/$m; done
for m in d c e; do mkdir -p $R/mnt/$m; mountpoint -q $R/mnt/$m || mount --bind /mnt/$m $R/mnt/$m; done
rm -rf $D; mkdir -p $D/www
cp ${ISO:-$TREE/dist/x86_64/kernel.iso} $D/kernel.iso
tr -d '\r' < $TREE/tools/usbdrives/eject-check.sh > $D/www/eject-check.sh
# the Ubuntu package eject (udisks2's Eject runs it; install-usb-drives.sh installs it on the
# pool and the NUC): from the build root, installed by the guest side when missing
rm -rf $R/tmp/$TAG.deb; mkdir -p $R/tmp/$TAG.deb
chroot $R bash -c "cd /tmp/$TAG.deb && apt-get download eject" >/dev/null 2>&1
cp $R/tmp/$TAG.deb/eject_*.deb $D/www/eject.deb 2>/dev/null; rm -rf $R/tmp/$TAG.deb
truncate -s 64M $D/stick.img
echo "start=2048, type=c" | chroot $R sfdisk -q /tmp/$TAG/stick.img
chroot $R mkfs.vfat --offset 2048 -n EJECTSTICK /tmp/$TAG/stick.img 31744 >/dev/null
rm -f $R/root/pool/$TAG.qcow2
chroot $R qemu-img create -q -f qcow2 -F qcow2 -b /root/pool/hydrapool.qcow2 /root/pool/$TAG.qcow2
chroot $R bash -c "cd /tmp/$TAG/www && exec python3 -m http.server $PORT --bind 127.0.0.1" > $D/http.log 2>&1 &
HTTP=$!
USB="-device qemu-xhci,id=xhci -drive if=none,id=stk0,format=raw,file=/tmp/$TAG/stick.img -device usb-storage,bus=xhci.0,drive=stk0,id=stick0,removable=on,serial=HYDRAEJECT01"
RUN="cd $TREE && HYDRA_ISO=/tmp/$TAG/kernel.iso HYDRA_QEMU_EXTRA='$USB' timeout 1200 python3 tools/hydra_run.py --accel kvm --smp 2 --shared-host --disk /root/pool/$TAG.qcow2 --log /tmp/$TAG/vm.log --no-cancel --wait 40 --until 'EJECTCHK done|CPU EXCEPTION|KERNEL PANIC'"
C="linux chroot /ubuntu /usr/bin/bash -c 'curl -s http://10.0.2.2:$PORT/eject-check.sh -o /tmp/ec.sh;echo hydra|sudo -S bash /tmp/ec.sh"
STEPS=('~150' '%ctrl-alt-f1' '~4' '@hydra' '~2' '@hydra' '~4' "@$C eject $PORT 2>&1|grep EJECTCHK'" '~20'
  '?{"execute": "device_del", "arguments": {"id": "stick0"}}' '~6'
  "!drive_add 0 if=none,id=stk1,format=raw,file=/tmp/$TAG/stick.img"
  '?{"execute": "device_add", "arguments": {"driver": "usb-storage", "bus": "xhci.0", "drive": "stk1", "id": "stick1", "removable": true, "serial": "HYDRAEJECT01"}}' '~20'
  "@$C replug 2>&1|grep EJECTCHK'" '~8' "@$C udisks 2>&1|grep EJECTCHK'" '~30')
ARGS=""; for a in "${STEPS[@]}"; do ARGS="$ARGS $(printf '%q' "$a")"; done
chroot $R /usr/local/bin/vmslot /bin/bash -c "$RUN $ARGS > /tmp/$TAG/harness.txt 2>&1"
kill $HTTP 2>/dev/null
mkdir -p $TREE/scratch; cp $D/vm.log $TREE/scratch/usbeject.log
rm -f $R/root/pool/$TAG.qcow2; rm -rf $D
L=$(tr -d '\000\r' < $TREE/scratch/usbeject.log | grep -a 'EJECTCHK\|ejected:\|powered off\|CPU EXCEPTION\|PANIC' | grep -av 'grep EJECTCHK' | sed 's/.*EJECTCHK/EJECTCHK/')
echo "$L"
ok=1
chk() { echo "$L" | grep -q "$1" || { echo "missing: $1"; ok=0; }; }
chk "before eject: USB disks 1"
chk "eject rc 0"
chk "after eject: USB disks 0"
chk "after eject: left of sd[a-z]*: sysfs 0, udisks 0"
chk "after replug: USB disks 1"
chk "after udisks Eject: USB disks 0"
chk "after udisks Eject: left of sd[a-z]*: sysfs 0, udisks 0"
[ $ok = 1 ] && echo "USB-EJECT-TEST OK" || echo "USB-EJECT-TEST FAIL"
