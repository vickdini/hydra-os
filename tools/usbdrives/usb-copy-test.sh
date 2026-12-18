#!/bin/bash
# usb-copy-test.sh [MiB]: a big file copied to a FAT32 USB stick through the desktop's path
# (wave 18, group 18-B). Runs in WSL as root (like scratch/suite_kvm.sh). Boots this tree's ISO
# into the KDE desktop on an overlay of the pool with QEMU's xHCI, usb-tablet and a 2 GiB
# usb-storage stick (MBR, FAT32); logs in, starts from the console in the background:
# - tests/linux/usbcopy.c (esp/bin/usbcopy.elf): udisksctl mounts /dev/sdb1 (Hydra's
#   mount.vfat helper, fusefat), MiB (default 1024) are written in 1 MiB pieces and synced,
#   read back and compared, a folder is made and removed in the stick's root by another process
#   while an inotify watch looks on (Dolphin's view of the stick), udisksctl unmounts it;
# - tests/linux/usblat.c: the gaps between the tablet's reports (tools/usbdrives/usbmove.py moves
#   it every 20 ms) for 160 s, from the desktop's return to after the copy.
# Output: scratch/usbcopy.log (serial log), the results and USB-COPY-TEST OK|FAIL on stdout
# (OK: the copy, compare, inotify events and unmount worked, no "[service] ... no reply", no
# late supervisor sweep, the largest pointer gap under 500 ms).
# ISO=PATH: another boot ISO.
R=/opt/u2604
TREE=$(cd "$(dirname "$0")/../.." && pwd)
TAG=$(basename "$TREE" | tr -d -c 'a-z0-9')copy
MIB=${1:-1024}
D=$R/tmp/$TAG
mountpoint -q $R/proc || mount -t proc proc $R/proc
for m in sys dev dev/pts; do mountpoint -q $R/$m || mount --bind /$m $R/$m; done
mkdir -p $R/mnt/d $R/mnt/c $R/mnt/e
for m in d c e; do mountpoint -q $R/mnt/$m || mount --bind /mnt/$m $R/mnt/$m; done
mkdir -p $D; rm -f $D/vm.log $D/qmp.sock $D/harness.txt
cp ${ISO:-$TREE/dist/x86_64/kernel.iso} $D/kernel.iso
S=$D/stick.img
rm -f $S; truncate -s 2048M $S
echo "label: dos
,,c" | sfdisk -q $S
L=$(losetup -f --show -o $((2048*512)) --sizelimit $(( (2048*2048-2048)*512 )) $S)
mkfs.vfat -F 32 -n HYDRACOPY $L >/dev/null; losetup -d $L
chroot $R qemu-img create -q -f qcow2 -F qcow2 -b /root/pool/hydrapool.qcow2 /root/pool/$TAG.qcow2
USB="-qmp unix:/tmp/$TAG/qmp.sock,server,nowait -device qemu-xhci,id=xhci -device usb-tablet,bus=xhci.0,id=utab -drive if=none,id=stk,format=raw,file=/tmp/$TAG/stick.img -device usb-storage,bus=xhci.0,drive=stk,id=stick,removable=on,serial=HYDRACOPY1"
RUN="cd $TREE && HYDRA_ISO=/tmp/$TAG/kernel.iso HYDRA_QEMU_EXTRA='$USB' timeout 1500 python3 tools/hydra_run.py --accel kvm --smp 2 --shared-host --disk /root/pool/$TAG.qcow2 --log /tmp/$TAG/vm.log"
(chroot $R python3 $TREE/tools/usbdrives/usbmove.py /tmp/$TAG/qmp.sock 230 20 /tmp/$TAG/vm.log USBLAT-GO > $D/move.txt 2>&1 &)
# usbcopy: the source first, the copy 40 s after its start; usblat: 20 s to get back to the
# desktop, then 160 s
START="linux chroot /ubuntu /usr/bin/bash -c 'cd /var/tmp;cat usblat.elf>usblat;cat usbcopy.elf>usbcopy;chmod 755 usblat usbcopy;echo hydra|sudo -S setsid ./usbcopy /dev/sdb1 $MIB 40 >/var/tmp/usbcopy.out 2>&1 &sleep 1;echo hydra|sudo -S setsid ./usblat 160 abs idle none 0 20 >/var/tmp/usblat.out 2>&1 &sleep 3;echo USBLAT-GO'"
SHOW="linux chroot /ubuntu /usr/bin/bash -c 'cat /var/tmp/usbcopy.out /var/tmp/usblat.out;echo USBLAT-END;echo hydra|sudo -S /sbin/poweroff -f'"
chroot $R /usr/local/bin/vmslot /bin/bash -c "$RUN --no-cancel --wait 120 --until 'Powering off|CPU EXCEPTION|KERNEL PANIC' '~150' '%shift' '~2' '@hydra' '%ret' '~90' '%ctrl-alt-f1' '~4' '@hydra' '~2' '@hydra' '~4' '@cp /bin/usblat.elf /ubuntu/var/tmp/usblat.elf' '~3' '@cp /bin/usbcopy.elf /ubuntu/var/tmp/usbcopy.elf' '~3' \"@$START\" '~8' '%ctrl-alt-f2' '~230' '%ctrl-alt-f1' '~4' \"@$SHOW\" > /tmp/$TAG/harness.txt 2>&1"
sleep 2
rm -f $R/root/pool/$TAG.qcow2 $S
mkdir -p $TREE/scratch; cp $D/vm.log $TREE/scratch/usbcopy.log
LOGT=$(tr -d '\000\r' < $D/vm.log)
echo "$LOGT" | grep -aE '^USBLAT|^USBCOPY|^FSWATCH|^usbcopy:|\[service\] call|\[supervisor\] sweep|\[watchdog\]|\[handoff\] expired' | cut -c1-200
cat $D/move.txt
NR=$(echo "$LOGT" | grep -acE '\[service\] call to .*no reply')
SW=$(echo "$LOGT" | grep -acE '\[supervisor\] sweep [0-9]+ ms after|\[watchdog\] unhealthy')
MAX=$(echo "$LOGT" | grep -aE '^USBLAT idle reports' | sed -E 's/.* max ([0-9.]+).*/\1/' | head -1)
echo "no-reply calls $NR, late sweeps $SW, largest pointer gap ${MAX:-none} ms"
if echo "$LOGT" | grep -aq '^USBCOPY OK' && [ "$NR" = 0 ] && [ "$SW" = 0 ] && [ -n "$MAX" ] && awk "BEGIN{exit !($MAX < 500)}"; then
    echo "USB-COPY-TEST OK"
else
    echo "USB-COPY-TEST FAIL"
fi
